# -*- coding: utf-8 -*-
# ------------------------------------------------------------------------------
#
#   Copyright 2026 Valory AG
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
#
# ------------------------------------------------------------------------------

"""Mech marketplace requests driven through the signing choke point.

mech-client composes the flows (IPFS metadata, marketplace contract calls via
the service safe, delivery watching) and hands every transaction and digest to
our Signer through its ``Signer`` protocol — so mech requests pass the exact
same guardrail as any other signing request. In restricted mode the on-chain
flow works because the mech system contracts ship in the default whitelist;
the off-chain flow signs the safe's ERC-1271 SafeMessage wrap of the
request id (the safe is the requester of record in agent mode), which
restricted mode allows only through a scoped allowance, as does the prepaid
top-up (auto_deposit) that moves funds safe -> balance tracker. Both grants
are registered by `connect/mech_allowances.py`, which this drives at the two
points a request needs them; the reasoning for each lives there.
"""

import asyncio
import logging
import threading
import time
import typing as t
from collections.abc import Mapping
from functools import partial

from eth_typing import URI
from mech_client import (
    FAST_POLL_SCHEDULE,
    MechInfo,
    MechPriceExceeded,
    NonceRefused,
    PreSignHook,
    RULE_ANSWER_UNKNOWN,
    chat_report,
    is_chat_prompt,
    offchain_blocker,
    send_with_nonce,
)
from mech_client.infrastructure.config.payment_config import PaymentType
from mech_client.services.marketplace_service import MarketplaceService
from safe_eth.eth import EthereumClient

from connect import call_log
from connect.activity import ActivityLog, MECH_REQUEST_KIND
from connect.chains import mech_client_chain
from connect.config import AppConfig, MECH_NONCE_MODE_EXPLICIT
from connect.guard import Guard
from connect.idempotency import InFlightError, LedgerEntry, MechLedgers
from connect.mech_allowances import MechAllowances, TopUpBudget, read_map_nonces
from connect.mech_budget import (
    DEFAULT_MAX_PAYMENT,
    charged,
    offchain_priced,
    price_mech,
    replay_payment,
    result_charge,
    settle_payment,
)
from connect.mech_listing import (
    DetailCache,
    MechDetail,
    detail_of,
    listing,
    live_mechs,
    report_of,
)
from connect.mech_queue import MechQueue
from connect.mech_reads import MechReads
from connect.mech_signer import MechSigner
from connect.mech_stamp import canonical_context, metadata_extras, request_stamp
from connect.mech_timing import TimedMechCalls
from connect.mech_types import (
    ExplicitSend,
    MAX_DELIVERY_TIMEOUT,
    MechAnswerUnknown,
    MechDepositUnknown,
    MechError,
    MechNotSent,
    MechRefused,
    MechRequestIdReused,
    MechRequestInFlight,
    MechUnknownRequest,
    PendingDelivery,
    Prefunded,
    PricedMech,
    RequestPlan,
    SPEND_UNCERTAIN,
    check_chat_prompt,
    clamp_timeout,
    delivery_outcomes,
    lost_answer,
    merge_outcomes,
    not_bought,
    nothing_to_replay,
    over_cap,
    record_blocked,
    record_failed_runs,
    refusal,
    request_key,
    request_label,
    said,
    spend_uncertain,
    time_left,
    watch_delivery,
)
from connect.signer import Signer, SignerError
from connect.signer_errors import cause_of

logger = logging.getLogger("agent")

DEFAULT_MECH_CHAIN = "gnosis"
# how long an off-chain send waits for a delivery under the nonce lock;
# positive, since mech-client reads 0 as its 300 s default
ACK_WAIT_SECONDS = 1.0


def no_live_mechs(chain: str) -> str:
    """Return the refusal for a chain whose marketplace lists no mech."""
    return f"no live mechs found for '{chain}'"


class MechService(TimedMechCalls):  # pylint: disable=too-many-instance-attributes
    """Per-chain mech-client marketplace services over the guarded signer."""

    def __init__(
        self, signer: Signer, config: AppConfig, activity: ActivityLog, guard: Guard
    ) -> None:
        """Initialize."""
        super().__init__()
        self._signer = signer
        self._config = config
        self._activity = activity
        self._reads = MechReads()  # a 402 top-up drops the mech's reads
        self._allowances = MechAllowances(config, guard, activity, self._reads.drop)
        self._lock = threading.Lock()
        self._services_lock = threading.Lock()
        self._services: dict[str, MarketplaceService] = {}
        # read-only services, which need no safe: the listing's price and tool reads
        self._readers: dict[str, MarketplaceService] = {}
        # requests that returned without a delivery, keyed by request id, so
        # mech_result can resume the watch a paid-for request deserves
        self._pending: dict[str, PendingDelivery] = {}
        self._requests = MechLedgers()
        self._details = DetailCache()
        # the one allocator on STORE_PATH: the app's lifespan closes it
        self.queue = MechQueue(config, reports=signer.switches.mech_queue_reports)
        self._nonces = self.queue.allocator

    def _resolve_chain(self, chain: str | None, *, needs_safe: bool = True) -> str:
        """Resolve the chain: an explicit one wins, else one that has a safe.

        A fixed default strands an agent whose safe lives on another chain: it
        discovers the mismatch only when a request fails, having already been
        shown a listing of mechs it could never pay. An explicit chain is still
        honoured without a safe, because discovery alone needs none.

        `needs_safe=False` is discovery, which only queries the subgraph: with
        no safe anywhere it falls back to the default chain rather than
        refusing, since a listing was answerable before this method existed
        and is still answerable now.
        """
        if chain is not None:
            return chain.lower()
        funded = sorted(
            name
            for name, chain_config in self._config.chains.items()
            if chain_config.safe_address is not None
        )
        if DEFAULT_MECH_CHAIN in funded:
            return DEFAULT_MECH_CHAIN
        if funded:
            return funded[0]
        if not needs_safe:
            # a configured chain, not merely the default one: falling back to
            # a chain this deployment never configured swaps "no safe" for
            # "unknown chain" and still answers nothing
            if DEFAULT_MECH_CHAIN in self._config.chains:
                return DEFAULT_MECH_CHAIN
            if self._config.chains:
                return sorted(self._config.chains)[0]
        raise MechError(
            "no configured chain has a service safe, and mech requests are "
            f"paid by the safe (configured chains: {sorted(self._config.chains)})"
        )

    def _service(self, chain: str) -> MarketplaceService:
        """Lazily build the MarketplaceService for a configured chain."""
        chain = chain.lower()
        chain_config = self._config.chain(chain)  # raises ValueError on unknown
        safe = chain_config.safe_address
        if safe is None:
            raise MechError(
                f"no service safe is configured for chain '{chain}'; mech "
                "requests are paid by the safe"
            )
        with self._services_lock:
            service = self._services.get(chain)
            if service is None:
                # rpc_url, not the process-global MECHX_CHAIN_RPC: one RPC per chain
                service = MarketplaceService(
                    chain_config=mech_client_chain(chain),
                    agent_mode=True,
                    safe_address=safe,
                    ethereum_client=EthereumClient(URI(chain_config.rpc_url)),
                    signer=MechSigner(
                        self._signer, chain, self._allowances.check_top_up
                    ),
                    rpc_url=chain_config.rpc_url,
                )
                self._services[chain] = service
            return service

    def tools(
        self,
        *,
        chain: str | None = None,
        priority_mech: str | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> dict:
        """Discover live mechs (paginated), or one mech's tools and reachability.

        Both the tool list and the off-chain endpoint come from the same
        service metadata document, so a single mech report answers whether the
        mech can be reached off-chain (`offchain_capable`) and with which
        tools. An unreadable document degrades to notes rather than an error:
        the mech remains usable on-chain, which is what the notes say.

        Every report names the `chain` it describes, since an omitted one is
        resolved here and the caller would otherwise have no way to tell which
        chain the answer came from.
        """
        chain = self._resolve_chain(chain, needs_safe=priority_mech is not None)
        if priority_mech is None:
            self._config.chain(chain)
            return self._list_mechs(chain, limit=limit, offset=offset)
        return report_of(self._service(chain), chain, priority_mech)

    def _list_mechs(self, chain: str, *, limit: int | None, offset: int) -> dict:
        """Return the live marketplace mechs with their tools and price (B26).

        Every entry costs one contract read for the price and one metadata
        fetch for the tools; `mech_listing` says how they are read, cached
        and waited on. A mech that could not be read, or is still being
        read, is left off and logged.
        """
        addresses = live_mechs(chain, limit=limit, offset=offset)
        return listing(chain, addresses, partial(self._detail, chain), self._details)

    def _detail(self, chain: str, address: str) -> MechDetail:
        """Read one mech's price and tool list, through the read-only service."""
        return detail_of(self._read_service(chain), address)

    def priced_service_id(self, chain: str, mech: str) -> int:
        """Read `mech`'s price on `chain`, a free marketplace read; return its service id."""
        return price_mech(self._read_service(chain), chain, mech).service_id

    def has_answer(self, request_id: str) -> bool:
        """Whether `request_id` settled here, so a repeat replays it and pays nothing."""
        return self._requests.settled(request_id)

    def offchain_url(self, chain: str, service_id: int) -> str:
        """Read a mech's metadata on `chain`; return its off-chain endpoint.

        :raises ValueError: the metadata is unreadable or names no endpoint.
        """
        return self._read_service(chain).tool_manager.get_offchain_url(service_id)

    def _read_service(self, chain: str) -> MarketplaceService:
        """Lazily build the service the listing reads a mech's price and tools through.

        Both are contract and metadata reads, so discovery must not need a
        safe — only paying does, which is `_service`. Client mode takes none;
        the signer is Connect's own, so a read path that ever asked for a
        signature would still reach the choke point rather than a stub.
        """
        chain = chain.lower()
        chain_config = self._config.chain(chain)  # raises ValueError on unknown
        with self._services_lock:
            service = self._readers.get(chain)
            if service is None:
                service = MarketplaceService(
                    chain_config=mech_client_chain(chain),
                    agent_mode=False,
                    signer=MechSigner(
                        self._signer, chain, self._allowances.check_top_up
                    ),
                    rpc_url=chain_config.rpc_url,
                )
                self._readers[chain] = service
            return service

    def _request(  # pylint: disable=too-many-arguments,too-many-locals
        self,
        prompt: str,
        tool: str,
        *,
        chain: str | None,
        legacy_on_chain: bool,
        priority_mech: str | None,
        auto_deposit: bool,
        timeout: float,
        min_wait: float,
        max_payment: int | None,
        request_id: str | None,
        request_context: dict | None,
        top_up_budget: TopUpBudget | None,
        replay_only: bool = False,
    ) -> dict:
        """Send the request `request` times (`mech_timing`)."""
        started = time.monotonic()
        try:
            check_chat_prompt(  # before anything is reserved, deposited or signed
                prompt,
                tool,
                activity=self._activity,
                chain=chain,
                request_id=request_id,
            )
        except MechNotSent:
            call_log.note(refused=True)
            raise
        timeout = clamp_timeout(timeout)
        planned: RequestPlan | None = None

        def attempt() -> dict:
            nonlocal planned
            try:
                plan = self._prepare(
                    tool,
                    chain=chain,
                    legacy_on_chain=legacy_on_chain,
                    priority_mech=priority_mech,
                    auto_deposit=auto_deposit,
                    max_payment=max_payment,
                    request_context=request_context,
                    top_up_budget=top_up_budget,
                )
            except (MechNotSent, MechRefused):
                raise
            except MechError as e:  # every refusal in _prepare comes before payment
                raise MechNotSent(str(e)) from e
            call_log.note(chain=plan.chain, mech=plan.priced.mech)
            left = time_left(started + timeout, min_wait, self._activity, plan)
            # past this point a failure cannot be reported as "nothing was spent"
            planned = plan
            call_log.note(planned=True)
            wait = clamp_timeout(left)
            return self._dispatch(
                plan, prompt, timeout=wait, request_id=request_id, min_wait=min_wait
            )

        if request_id is None:
            return attempt()
        stamp = request_stamp(
            prompt,
            tool,
            chain=self._resolve_chain(chain),
            priority_mech=priority_mech,
            legacy_on_chain=legacy_on_chain,
            request_context=request_context,
        )
        try:
            entry = self._requests.reserve(request_id)
        except InFlightError:
            self._refused(request_id, "in-flight", "another call holds this id")
            raise MechRequestInFlight(
                f"mech request '{request_id}' is already in flight; retry shortly"
            ) from None
        if entry is None and replay_only:  # a caller that drew nothing pays nothing
            self._requests.release(request_id)
            raise nothing_to_replay(request_id)
        try:
            if entry is not None:
                merged = self._replay(request_id, entry, stamp, timeout=timeout)
                self._requests.complete(request_id, merged, stamp)
                self._activity.record(
                    "mech_request_replayed",
                    request_id=request_id,
                    pending_request_ids=merged.get("pending_request_ids") or [],
                )
                return merged
            payload = attempt()
        except BaseException as e:  # an exit too: never leave the id held
            if planned is not None and not isinstance(e, (MechNotSent, MechRefused)):
                self._requests.complete(
                    request_id,
                    self._uncertain(planned, e, request_id),
                    stamp,
                    spend_uncertain=True,
                )
            else:
                self._requests.release(request_id)
            raise
        self._requests.complete(request_id, payload, stamp)
        return payload

    def _uncertain(self, plan: RequestPlan, e: BaseException, request_id: str) -> dict:
        """Record that a request was sent and its outcome is unknown.

        Releasing the id here would be the friendly-looking mistake: the
        caller would retry, and mech-client pays before it watches, so the
        retry would buy a second answer to a question already paid for.
        """
        self._activity.record(
            "mech_request_uncertain",
            chain=plan.chain,
            tool=plan.tool,
            request_id=request_id,
            error=str(e),
        )
        # the ids a lost answer left pending, kept for a replay to name
        pending = list(getattr(e, "pending_request_ids", None) or [])
        return {
            "chain": plan.chain,
            "spend": SPEND_UNCERTAIN,
            "error": str(e),
            "uncertain_request_ids": pending,
        }

    def _replay(  # pylint: disable=too-many-locals
        self, request_id: str, entry: LedgerEntry, stamp: str, *, timeout: float
    ) -> dict:
        """Re-answer a request already sent, collecting any late delivery.

        Handing back the stored report unchanged would be the cheap thing and
        the wrong one: the first call may have returned before the mech
        answered, and the answer may have landed since. So this resumes each
        outstanding watch. What it must never do is send again.
        """
        if entry.stamp is not None and entry.stamp != stamp:
            self._refused(request_id, "stamp-mismatch", "reused for a different ask")
            raise MechRequestIdReused(
                f"request id '{request_id}' was already used for a different "
                "prompt, tool, chain, mech, flow or context; choose a new id "
                "rather than replaying this one, which would answer the wrong "
                "question"
            )
        payload = entry.payload
        if entry.spend_uncertain:
            self._refused(
                request_id, "spend-uncertain", str(payload.get("error") or "")
            )
            raise spend_uncertain(request_id, payload)
        waiting = list(payload.get("pending_request_ids") or [])
        if not waiting:
            return {**payload, "replayed": True}
        delivered = dict(payload.get("delivery_results") or {})
        urls = dict(payload.get("delivery_urls") or {})
        still_waiting: list[str] = []
        unrecoverable: list[str] = []
        errors: dict[str, str] = {}
        outcomes: dict = {}
        for key in waiting:
            try:
                report = self.result(key, timeout=timeout)
            except MechUnknownRequest:
                unrecoverable.append(key)
            except MechError as e:
                logger.warning("replay could not read delivery for %s: %s", key, e)
                errors[key] = str(e)
                still_waiting.append(key)
            else:
                merge_outcomes(outcomes, report)
                if report.get("url"):
                    urls[key] = report["url"]
                if report.get("delivered"):
                    delivered[key] = report["result"]
                else:
                    still_waiting.append(key)
        merged = {**payload, "delivery_results": delivered, "replayed": True}
        replay_payment(merged, outcomes)
        if urls:
            merged["delivery_urls"] = urls
        merged.pop("pending_request_ids", None)
        merged.pop("unrecoverable_request_ids", None)
        merged.pop("replay_errors", None)
        if still_waiting:
            merged["pending_request_ids"] = still_waiting
        if unrecoverable:
            merged["unrecoverable_request_ids"] = unrecoverable
        if errors:
            merged["replay_errors"] = errors
        return merged

    def _prepare(  # pylint: disable=too-many-arguments,too-many-locals
        self,
        tool: str,
        *,
        chain: str | None,
        legacy_on_chain: bool,
        priority_mech: str | None,
        auto_deposit: bool,
        max_payment: int | None,
        request_context: dict | None,
        top_up_budget: TopUpBudget | None,
    ) -> RequestPlan:
        """Settle everything a request needs before any payment can happen.

        Each refusal below is audited before it raises: the activity log is
        what an operator reconstructs an incident from, and a request blocked
        by policy must not look identical there to one never attempted.
        """
        canonical_context(request_context)
        chain = self._resolve_chain(chain)
        call_log.note(chain=chain)
        service = self._service(chain)
        with call_log.phase("price_lookup"):
            priced = self._priced_mech(service, chain, priority_mech)
        priority_mech, service_id = priced.mech, priced.service_id
        if max_payment is None:
            max_payment = DEFAULT_MAX_PAYMENT.get(PaymentType(priced.payment_type))
            if max_payment is None:
                self._blocked(
                    chain, tool, "no-default-max-payment", priced.payment_type
                )
                raise MechError(
                    f"mech {priority_mech} is paid in an asset this server has no "
                    "default budget for; pass max_payment to set one"
                )
        extra_attributes: dict | None
        read = None
        mech_info: MechInfo | None = None  # on-chain, send_request reads it
        if not legacy_on_chain:
            # mech-client discovers the endpoint mid-flow and fails there with
            # a message about metadata, which reads as a transient gateway
            # problem. Most listed mechs publish no endpoint at all, so decide
            # it here, before any payment, and name the flow that does work.
            with call_log.phase("price_lookup"):
                read = self._reads.metadata(service, chain, priced)
            blocker = offchain_blocker(read)
            if blocker is not None:
                self._blocked(chain, tool, "offchain-unreachable", blocker)
                raise MechError(
                    f"mech {priority_mech} (service {service_id}) cannot serve "
                    f"off-chain requests: {blocker}"
                )
            # passed only so `send_request` skips its own read; the signed cap
            # is `max_cost` as is, and this on-chain rate has no effect on it
            mech_info = MechInfo(
                priority_mech, service_id, PaymentType(priced.payment_type), priced.rate
            )
            try:
                with call_log.phase("price_lookup"):
                    priced = offchain_priced(service, priced, tool, read.document)
            except MechNotSent as e:
                self._blocked(chain, tool, "over-derived-cap", str(e))
                raise
        if priced.rate > max_payment:
            detail = f"{priced.rate} > {max_payment}"
            self._blocked(chain, tool, "over-max-payment", detail)
            self._reads.drop(chain, priority_mech)  # the next request reads again
            raise over_cap(priced.rate, max_payment)
        if read is not None:
            # before any allowance is armed, so a failure here spends nothing
            with call_log.phase("mech_report"):
                terms = self._reads.report(service, chain, priority_mech, read.document)
            # the pinned metadata salt: a resend of the allocator's nonce
            # signs the same request id
            extra_attributes = metadata_extras(request_context)
            if auto_deposit:
                auto_deposit = self._allowances.keeps_auto_deposit(chain, priced)
        else:
            # nothing reads the document on-chain, so no operator link here
            with call_log.phase("mech_report"):
                terms = service.tool_manager.terms_report(priority_mech, None)
            extra_attributes = (
                None
                if request_context is None
                else {"request_context": request_context}
            )
        return RequestPlan(
            chain=chain,
            service=service,
            priced=priced,
            extra_attributes=extra_attributes,
            offchain=read is not None,
            auto_deposit=auto_deposit,
            tool=tool,
            max_payment=max_payment,
            terms=terms,
            armed=[],
            top_up_budget=top_up_budget,
            prefunded=Prefunded(),
            mech_info=mech_info,
            tools_metadata=read,
        )

    def _dispatch(  # pylint: disable=too-many-locals,too-many-statements
        self,
        plan: RequestPlan,
        prompt: str,
        *,
        timeout: float,
        request_id: str | None,
        min_wait: float,
    ) -> dict:
        """Pay for the planned request, send it, and wait out its delivery.

        Everything here is past the point of no return: mech-client pays
        before it watches, so a failure below may still have spent funds.
        """
        deadline = time.monotonic() + timeout
        try:
            result = self._send(plan, prompt, timeout, min_wait)
        except MechAnswerUnknown as e:  # the mech may hold it: keep its id pending
            self._reads.drop(plan.chain, plan.priced.mech)  # its endpoint may move
            self._with_pending(  # the allocator holds that slot as unknown: no salt
                {"request_ids": e.pending_request_ids}, plan, salt=None
            )
            self._allowances.record_deposit(plan.chain, request_id, e.deposited)
            self._activity.record(
                "mech_request_failed",
                chain=plan.chain,
                tool=plan.tool,
                request_id=request_id,
                error=str(e),
                pending_request_ids=e.pending_request_ids,
            )
            raise
        except MechPriceExceeded as e:  # mech-client's cap: nothing was paid
            self._reads.drop(plan.chain, plan.priced.mech)
            self._blocked(plan.chain, plan.tool, "over-max-payment", str(e))
            raise over_cap(e.price, e.max_price) from e
        except NonceRefused as e:
            note = self.queue.note(plan.chain)
            deposited = getattr(e.__cause__, "deposited", 0)
            self._allowances.record_deposit(plan.chain, request_id, deposited)
            self._activity.record(
                "refusal",
                rule=e.rule,
                chain=plan.chain,
                tool=plan.tool,
                request_id=request_id,
                reason=str(e),
            )
            raise refusal(e, note) from e
        except (MechNotSent, MechRefused) as e:  # nothing was paid to the mech
            if refused := isinstance(e, MechRefused):  # its price may have moved
                self._reads.drop(plan.chain, plan.priced.mech)
            self._allowances.record_deposit(plan.chain, request_id, e.deposited)
            self._activity.record(
                "mech_request_rejected" if refused else "mech_request_not_sent",
                chain=plan.chain,
                tool=plan.tool,
                request_id=request_id,
                error=str(e),
            )
            raise
        except (MechError, SignerError):
            raise
        except Exception as e:
            self._activity.record(
                "mech_request_failed",
                chain=plan.chain,
                tool=plan.tool,
                request_id=request_id,
                error=cause_of(e),
            )
            what = request_label(plan.chain, plan.priced.mech, plan.tool, request_id)
            raise MechError(f"mech request failed: {said(e, what)}") from e
        finally:  # nothing more is signed for this request, sent or not
            self._allowances.revoke(plan.armed)
        self._activity.record(
            MECH_REQUEST_KIND,
            chain=plan.chain,
            tool=plan.tool,
            request_id=request_id,
            offchain=not plan.legacy_on_chain,
            rate=str(plan.priced.rate),
            max_payment=str(plan.max_payment),
            context_keys=sorted(
                (plan.extra_attributes or {}).get("request_context") or {}
            ),
            request_ids=list(result.get("request_ids") or []),
        )
        salt = (plan.extra_attributes or {}).get("nonce")
        payload = self._with_pending(dict(result), plan, salt=salt)
        payload.update(charged(plan.terms, plan.priced.rate, result))
        if plan.offchain:
            payload["expires"] = None
            payload.update(self.queue.report(plan.chain))
        # failures read in the send; result() audits those the resumed watch reads
        record_failed_runs(self._activity, plan.chain, payload)
        self._resume_watch(payload, deadline)
        settle_payment(payload, plan.priced.rate)
        if plan.offchain:
            self.queue.sent(plan.chain, result)
        try:  # paid and delivered by now: a delivery it cannot read loses nothing
            if is_chat_prompt(prompt):
                for data in (payload.get("delivery_results") or {}).values():
                    chat = chat_report(data)
                    if chat is not None:
                        payload.update(chat)
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.warning("could not read a chat completion: %s", e)
            payload["chat_error"] = str(e)
        return payload

    def _resume_watch(self, payload: dict, deadline: float) -> None:
        """Spend the rest of the caller's wait on deliveries, off the nonce lock.

        Both sends wait only ACK_WAIT_SECONDS under the queue's lock, so other
        requests from the safe queue for a send, not for its delivery. The
        request is paid for by now: a failed read keeps its id pending, with
        the cause in `watch_errors`, and never loses the payload.
        """
        for key in list(payload.get("pending_request_ids") or []):
            # float arithmetic on an unmoved clock can land a hair above the bound
            remaining = min(deadline - time.monotonic(), MAX_DELIVERY_TIMEOUT)
            if remaining < 1:
                break
            try:
                report = self.result(key, timeout=remaining)
            except MechError as e:
                logger.warning("could not read the delivery for %s: %s", key, e)
                payload.setdefault("watch_errors", {})[key] = str(e)
                continue
            merge_outcomes(payload, report)
            if report.get("url"):
                payload.setdefault("delivery_urls", {})[key] = report["url"]
            if report.get("delivered"):
                payload.setdefault("delivery_results", {})[key] = report["result"]
                payload["pending_request_ids"].remove(key)
        if not payload.get("pending_request_ids"):
            payload.pop("pending_request_ids", None)

    # too-many-statements: the phase blocks of its timing record
    def _send(  # pylint: disable=too-many-locals,too-many-statements
        self, plan: RequestPlan, prompt: str, timeout: float, min_wait: float
    ) -> dict:
        """Send the planned request, off-chain through mech-client's allocator."""
        safe = t.cast(str, self._config.chain(plan.chain).safe_address)
        deadline = time.monotonic() + timeout
        first_attempt = True

        def send(**extra: t.Any) -> dict:
            nonlocal first_attempt
            # rechecked past the prefund, lock and queue; a resend may follow a deposit
            if first_attempt:
                time_left(deadline, min_wait, self._activity, plan)
                first_attempt = False
            with call_log.phase("request_id" if plan.offchain else "send"):
                answer = asyncio.run(
                    plan.service.send_request(
                        prompts=(prompt,),
                        tools=(plan.tool,),
                        priority_mech=plan.priced.mech,
                        use_offchain=plan.offchain,
                        auto_deposit=plan.auto_deposit,
                        extra_attributes=plan.extra_attributes,
                        # a short wait under the queue's lock; _resume_watch
                        # spends the rest
                        timeout=min(timeout, ACK_WAIT_SECONDS),
                        max_price=plan.max_payment,
                        max_cost=plan.priced.rate,
                        on_phase=call_log.on_phase(),
                        # what _prepare read already, so it is not read again
                        mech_info=plan.mech_info,
                        tools_metadata=plan.tools_metadata,
                        terms_report=plan.terms,
                        poll_schedule=FAST_POLL_SCHEDULE,
                        **extra,
                    )
                )
            call_log.note(request_ids=answer.get("request_ids") or [])
            return answer

        try:
            contract = plan.service.marketplace_contract()
        except Exception as e:
            what = f"could not read the marketplace on {plan.chain}"
            raise MechNotSent(f"could not read the marketplace: {said(e, what)}") from e

        def read_map() -> int:
            try:
                with call_log.phase("nonce_wait"):
                    return read_map_nonces(contract, safe)
            except Exception as e:
                what = f"could not read the marketplace nonce on {plan.chain}"
                raise MechNotSent(
                    f"could not read the marketplace nonce: {said(e, what)}"
                ) from e

        def in_flight() -> int:
            return self.queue.in_flight(plan.chain, safe, read_map(), contract)

        time_left(deadline, min_wait, self._activity, plan)  # deposit nothing late
        with call_log.phase("balance_read"):
            self._allowances.prefund(plan, safe, in_flight)

        if not plan.offchain:  # on-chain takes mapNonces itself: none held
            with call_log.phase("nonce_wait"):
                with self._nonces.exclusive(
                    plan.chain, safe, read_map, timeout=timeout
                ):
                    return send()
        chain_id = int(plan.service.mech_config.ledger_config.chain_id)
        armed: dict[int, bytes] = {}
        sent: list[tuple[int, PreSignHook]] = []

        def arm(request_id: bytes, nonce: int) -> None:
            self._allowances.arm(
                chain=plan.chain,
                safe=safe,
                chain_id=chain_id,
                mech=plan.priced.mech,
                request_id=request_id,
                nonce=nonce,
                armed=plan.armed,
            )
            armed[nonce] = bytes(request_id)

        def send_one(nonce: int, hook: PreSignHook) -> dict:
            sent.append((nonce, hook))
            # under the queue's lock: no other request's top-up can spend it
            with self._allowances.auto_deposit_armed(plan, hook):
                return send(nonces=[nonce], on_request_id=hook)

        try:
            with call_log.phase("nonce_wait"):
                if self._config.mech_nonce_mode == MECH_NONCE_MODE_EXPLICIT:
                    explicit = ExplicitSend(arm, sent, self.queue, plan.chain)
                    with self._allowances.auto_deposit_armed(plan, explicit.hook):
                        return explicit(send)
                return send_with_nonce(
                    self._nonces,
                    chain=plan.chain,
                    sender=safe,
                    mech=plan.priced.mech,
                    salt=str((plan.extra_attributes or {})["nonce"]),
                    read_map_nonces=read_map,
                    send=send_one,
                    not_sent=(MechNotSent, SignerError, MechDepositUnknown),
                    timeout=timeout,
                    on_request_id=arm,
                )
        except MechPriceExceeded:
            raise
        except NonceRefused as e:
            if e.rule != RULE_ANSWER_UNKNOWN:
                raise
            raise lost_answer(plan, sent, armed, e, self.queue.note(plan.chain)) from e
        except Exception as e:
            # mech-client holds the nonce of a posted request whatever failed
            # (a SignerError after the POST is the 402 top-up's); a deposit
            # that may have landed is its own error
            if isinstance(e, (MechNotSent, MechDepositUnknown)):
                raise
            posted = bool(sent) and sent[-1][1].posting
            if posted and not isinstance(e, SignerError):
                raise lost_answer(
                    plan, sent, armed, e, self.queue.note(plan.chain)
                ) from e
            what = request_label(plan.chain, plan.priced.mech, plan.tool, None)
            note = self.queue.note(plan.chain)
            raise not_bought(e, what, posted=posted, note=note) from e

    def _with_pending(  # pylint: disable=too-many-locals
        self, result: dict, plan: RequestPlan, *, salt: str | None
    ) -> dict:
        """Record every request id the mech has not answered, and report them.

        A timed-out wait is not a failed request: it was paid for and the mech
        may still answer. Remembering where to look is what lets mech_result
        pick it up instead of the answer being stranded.
        """
        chain, mech = plan.chain, plan.priced.mech
        deliveries = result.get("deliveries") or {}
        delivered = {rid: d.data for rid, d in deliveries.items() if d.data is not None}
        urls = {rid: d.url for rid, d in deliveries.items() if d.url is not None}
        ids = list(result.get("request_ids") or [])
        receipt = result.get("receipt")
        block = receipt.get("blockNumber") if isinstance(receipt, Mapping) else None
        held = dict(zip(ids, result.get("nonces") or []))
        waiting = [key for key in ids if key not in delivered]
        with self._lock:
            for key in waiting:
                self._pending[key] = PendingDelivery(
                    chain=chain,
                    mech=mech,
                    service_id=plan.priced.service_id,
                    offchain=plan.offchain,
                    from_block=block,
                    nonce=held.get(key),
                    salt=salt,
                    rate=plan.priced.rate,
                    session_id=call_log.SESSION_ID.get(),
                    call_id=call_log.CALL_ID.get(),
                    offchain_url=plan.offchain_url,
                    tool=plan.tool,
                )
        payload = {"chain": chain, "mech": mech, **result}
        payload.pop("deliveries", None)
        if "deliveries" in result:
            payload["delivery_results"] = delivered
        if urls:
            payload["delivery_urls"] = urls
        if waiting:
            payload["pending_request_ids"] = waiting
        return {**payload, **delivery_outcomes(deliveries)}

    def _pending_for(self, key: str) -> PendingDelivery | None:
        """Return the pending request under `key`, if this run still waits on it."""
        with self._lock:
            return self._pending.get(key)

    def _result(self, pending: PendingDelivery, key: str, timeout: float) -> dict:
        """Watch for `pending`'s delivery, for `result` (`mech_timing`)."""
        service = self._service(pending.chain)
        try:
            delivered = asyncio.run(self._watch(service, pending, key, timeout))
        except Exception as e:
            what = f"could not read delivery for request {key}"
            raise MechError(f"{what}: {said(e, f'{what} on {pending.chain}')}") from e
        split = {request_key(k): v for k, v in (delivered or {}).items()}
        data = {k: d.data for k, d in split.items() if d.data is not None}
        report = {
            "request_id": key,
            "chain": pending.chain,
            "mech": pending.mech,
            "delivered": key in data,
        }
        if pending.offchain:
            report.update(self.queue.report(pending.chain))
        if key not in data:
            unreadable = split.get(key)
            if unreadable is None:
                report["note"] = (
                    "no delivery yet — the mech may still answer, or may never; "
                    "poll again or treat the payment as spent"
                )
            else:
                report["note"] = (
                    "delivered, but its result file could not be read yet — "
                    "poll again; the answer is at the url below"
                )
                if unreadable.url:
                    report["url"] = unreadable.url
            return report
        with self._lock:  # whoever takes the entry settles the delivery, once
            took = self._pending.pop(key, None) is not None
        if took and pending.nonce is not None and pending.salt is not None:
            self.queue.settle(
                pending.chain,
                [(pending.nonce, data[key], split[key].url)],
                salt=pending.salt,
            )
        self._activity.record("mech_result", chain=pending.chain, request_id=key)
        result_charge(report, delivery_outcomes({key: split[key]}), key, pending.rate)
        record_failed_runs(self._activity, pending.chain, report)
        url = split[key].url
        return {**report, "result": data[key], **({"url": url} if url else {})}

    _watch = staticmethod(watch_delivery)

    def _refused(self, request_id: str, reason: str, detail: str) -> None:
        """Audit a replay refused on its id, before raising it to the caller."""
        call_log.note(refused=True)
        self._activity.record(
            "mech_request_refused",
            request_id=request_id,
            reason=reason,
            detail=detail,
        )

    def _blocked(self, chain: str, tool: str, reason: str, detail: str) -> None:
        """Audit a policy refusal through `record_blocked`."""
        record_blocked(self._activity, chain, tool, reason, detail)

    def _priced_mech(
        self, service: MarketplaceService, chain: str, priority_mech: str | None
    ) -> PricedMech:
        """Resolve the mech to pay and its price here, so the cap binds the mech paid."""
        if priority_mech is None:
            # the addresses alone: pricing this one mech is the next line, and
            # reading every mech's tools to choose it would pay for nothing
            addresses = live_mechs(chain, limit=1, offset=0)
            if not addresses:
                raise MechError(no_live_mechs(chain))
            priority_mech = addresses[0]
        return self._reads.priced(service, chain, priority_mech)
