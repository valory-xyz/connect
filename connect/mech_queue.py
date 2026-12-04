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

"""The safe's off-chain marketplace queue on each chain, as Connect reports it.

The queue itself is mech-client's NonceAllocator; this holds it, reports a
stall and runs the operator's hard cancel (README, "One payer per safe").
"""

import asyncio
import logging
import time
import typing as t

from mech_client import MechPriceExceeded, NonceAllocator
from mech_client.nonces import DELIVERY_REJECTED
from mech_client.services.marketplace_service import (
    EXPLICIT_NONCE_DEADLINE_SECONDS,
    MarketplaceService,
)
from web3 import Web3

from connect.activity import ActivityLog
from connect.config import AppConfig, MECH_NONCE_MODE_EXPLICIT
from connect.guard import GuardError
from connect.mech_allowances import read_map_nonces
from connect.mech_budget import DEFAULT_MAX_PAYMENT
from connect.mech_types import MechError, published_tools, request_key
from connect.signer import SignerError
from connect.signer_errors import cause_of, logged_cause

logger = logging.getLogger("agent")

STALL_NOTE = (
    "; mech_queue_stalled: the mech is not settling this safe's requests in "
    "order, so only a request at the settled nonce is sent until one is "
    "accepted again"
)
HARD_CANCEL_AVAILABLE = (
    "available: the operator can confirm one on-chain request in Connect's UI"
)
# what the hard cancel's on-chain request asks; it exists to consume a nonce
HARD_CANCEL_PROMPT = "Connect hard cancel: consumes this safe's stuck marketplace nonce"
# the hard cancel only needs its transaction mined, not the mech's answer
HARD_CANCEL_WAIT_SECONDS = 1.0

# (nonce, inline data, result url or None)
DeliveredSlot = tuple[int, t.Any, str | None]


class HardCancelRefused(MechError):
    """The hard cancel will not send, for a reason Connect names (`rule`)."""

    def __init__(self, rule: str, detail: str) -> None:
        """Initialize."""
        super().__init__(rule, detail)
        self.rule = rule
        self.detail = detail

    def __str__(self) -> str:
        """Return the refusal a caller reads."""
        return self.detail


class HardCancelFailed(Exception):
    """The hard cancel's request failed after it was sent for; it is audited."""


class MechQueue:
    """mech-client's allocator for the safes, what a stall reports, its cancel."""

    def __init__(
        self,
        config: AppConfig,
        activity: ActivityLog,
        clock: t.Callable[[], float] = time.time,
        reports: bool = True,
    ) -> None:
        """Load the allocator's persisted queues from STORE_PATH.

        `reports` is the signer's `mech_queue_reports` (connect/switches.py).
        Off, `report` and `note` say nothing: the reference has no queue of
        its own, so a stall is not something it can report. The queue still
        orders every request, in both positions.

        :raises NonceRefused: mech-queue-locked, if another allocator holds it.
        """
        self._config = config
        self._activity = activity
        self._clock = clock
        self._reports = reports
        self.allocator = NonceAllocator(
            config.store_path,
            settle_timeout=config.mech_settle_timeout,
            gap_retries=config.mech_gap_retries,
            clock=clock,
        )
        # (chain, safe) -> explicit request id -> when its settle deadline passes
        self._explicit: dict[tuple[str, str], dict[str, float]] = {}

    def close(self) -> None:
        """Release STORE_PATH's queue store, so another allocator may take it."""
        self.allocator.close()

    def report(self, chain: str) -> dict:
        """Report whether the safe's queue on `chain` is stalled, and if cancellable."""
        if not self._reports:
            return {}
        safe = self._config.chain(chain).safe_address
        since = None if safe is None else self.allocator.stalled_since(chain, safe)
        if since is None:
            return {}
        report: dict = {"mech_queue_stalled": True}
        if self._clock() - since >= self._config.mech_hard_cancel_after:
            report["hard_cancel"] = HARD_CANCEL_AVAILABLE
        return report

    def note(self, chain: str) -> str:
        """Say, in a refusal, that the safe's queue on `chain` is stalled."""
        report = self.report(chain)
        if not report:
            return ""
        cancel = report.get("hard_cancel")
        return STALL_NOTE + (f"; hard_cancel: {cancel}" if cancel else "")

    def status(self) -> dict:
        """Report every safe's queue, per chain, for the operator's UI."""
        status = {}
        for chain in sorted(self._config.chains):
            safe = self._config.chains[chain].safe_address
            if safe is None:
                continue
            since = self.allocator.stalled_since(chain, safe)
            status[chain] = {
                "stalled": since is not None,
                "stalled_since": since,
                "hard_cancel_available": bool(self.report(chain).get("hard_cancel")),
            }
        return status

    def hard_cancel(self, service: MarketplaceService, chain: str) -> dict:
        """Consume the stuck mapNonces with one on-chain request, and audit it.

        The allocator's context restarts the stall clock on exit, so every
        refusal that needs nothing sent is settled before it is entered.

        :raises NonceRefused: the allocator's refusal, naming its rule.
        :raises HardCancelRefused: nothing to cancel, nothing to send it with,
            or the stuck slot moved once the queue was held.
        :raises MechPriceExceeded: mech-client's cap, before anything is paid.
        :raises SignerError: the guard refused the request.
        :raises HardCancelFailed: the request failed (audited, logged).
        """
        # MechService.hard_cancel refused a chain with no safe (`no-safe`)
        safe = t.cast(str, self._config.chain(chain).safe_address)
        contract = service.marketplace_contract()

        def read_map() -> int:
            return read_map_nonces(contract, safe)

        mech = self._stuck_mech(chain, safe, read_map())
        info = service.mech_info(mech)
        cap = DEFAULT_MAX_PAYMENT.get(info.payment_type)
        if cap is None or info.max_delivery_rate > cap:
            raise HardCancelRefused(
                "over-max-payment",
                f"mech {mech} charges {info.max_delivery_rate} per request, above "
                f"its default max_payment {cap}",
            )
        read = service.tool_manager.read_tools_metadata(info.service_id)
        tools = published_tools(read.document)
        if not tools:
            cause = (
                f" (metadata unreadable: {read.error})" if read.document is None else ""
            )
            raise HardCancelRefused(
                "hard-cancel-no-tool", f"mech {mech} publishes no tool to send{cause}"
            )
        with self.allocator.hard_cancel(
            chain, safe, read_map, stalled_for=self._config.mech_hard_cancel_after
        ) as nonce:
            if self._stuck_mech(chain, safe, nonce) != mech:  # it moved meanwhile
                raise HardCancelRefused(
                    "hard-cancel-moved", "the stuck slot changed; try again"
                )
            result = self._send(
                service, chain, nonce=nonce, mech=mech, tool=tools[0], cap=cap
            )
        report = {
            "tx_hash": str(result.get("tx_hash")),
            "nonce": nonce,
            "mech": mech,
            "paid": str(info.max_delivery_rate),
        }
        self._activity.record("mech_hard_cancel", chain=chain, **report)
        return report

    def _send(  # pylint: disable=too-many-arguments
        self,
        service: MarketplaceService,
        chain: str,
        *,
        nonce: int,
        mech: str,
        tool: str,
        cap: int,
    ) -> dict:
        """Send the hard cancel's on-chain request; audit a failure in full.

        A failure may have paid already, so its record names the nonce and the
        mech to check the safe against.
        """
        try:
            return dict(
                asyncio.run(
                    service.send_request(
                        prompts=(HARD_CANCEL_PROMPT,),
                        tools=(tool,),
                        priority_mech=mech,
                        use_offchain=False,
                        max_price=cap,
                        timeout=HARD_CANCEL_WAIT_SECONDS,
                    )
                )
            )
        except MechPriceExceeded:  # mech-client's cap: refused before paying
            raise
        except Exception as e:  # pylint: disable=broad-exception-caught
            refused = _guard_refusal(e)
            if refused is not None:  # refused before signing
                raise refused  # pylint: disable=raise-missing-from
            failure = e
        logger.error(
            "the hard cancel on %s (nonce %s, mech %s) failed: %s",
            chain,
            nonce,
            mech,
            logged_cause(failure),
        )
        self._activity.record(
            "mech_hard_cancel_failed",
            chain=chain,
            nonce=nonce,
            mech=mech,
            error=type(failure).__name__,
        )
        raise HardCancelFailed(chain) from failure

    def sent(self, chain: str, result: t.Mapping) -> None:
        """Stamp the slots of a sequential off-chain send's deliveries.

        An explicit request holds no slot: it is counted from its signing
        (`explicit_signed`) instead.
        """
        if self._config.mech_nonce_mode == MECH_NONCE_MODE_EXPLICIT:
            return
        ids = list(result.get("request_ids") or [])
        got = result.get("deliveries") or {}
        self.stamp(
            chain,
            [
                (nonce, got[key].data, got[key].url)
                for key, nonce in zip(ids, result.get("nonces") or [])
                if key in got and got[key].data is not None
            ],
        )

    def explicit_signed(self, chain: str, request_id: str) -> None:
        """Count an explicit request in flight from its signing (`_explicit_in_flight`)."""
        now = self._clock()
        held = self._explicit_held(chain)
        for key, expires in list(held.items()):
            if expires <= now:
                del held[key]
        held[request_key(request_id)] = now + EXPLICIT_NONCE_DEADLINE_SECONDS

    def explicit_dropped(self, chain: str, request_id: str) -> None:
        """Stop counting an explicit request the mech refused unadmitted."""
        self._explicit_held(chain).pop(request_key(request_id), None)

    def _explicit_held(self, chain: str) -> dict[str, float]:
        """Return the safe's explicit requests in flight: request id -> deadline."""
        safe = t.cast(str, self._config.chain(chain).safe_address)
        return self._explicit.setdefault((chain, safe.lower()), {})

    def stamp(self, chain: str, slots: t.Sequence[DeliveredSlot]) -> None:
        """Start the settle clock of the deliveries mech-client has not answered.

        `delivered` names a slot by its nonce alone, and a rejection that
        arrived inside the send was answered under the queue's lock, which
        this call is outside of: that nonce may be the next request's by now.
        """
        safe = t.cast(str, self._config.chain(chain).safe_address)
        rejected = _rejected_nonces(slots)
        self.allocator.delivered(
            chain, safe, [nonce for nonce, _, _ in slots if nonce not in rejected]
        )

    def settle(
        self, chain: str, slots: t.Sequence[DeliveredSlot], *, salt: str
    ) -> None:
        """Stamp delivered slots, then free the rejected ones the allocator allows.

        A kept slot keeps its stamp and a freed one takes it along, so the
        stamp goes first: a nonce freed here is the next request's, and
        `delivered` would name its slot.
        """
        safe = t.cast(str, self._config.chain(chain).safe_address)
        self.allocator.delivered(chain, safe, [nonce for nonce, _, _ in slots])
        self.allocator.rejected(
            chain, safe, [(nonce, salt) for nonce in _rejected_nonces(slots)]
        )

    def in_flight(
        self, chain: str, safe: str, settled: int, contract: t.Any = None
    ) -> int:
        """Count the safe's requests in flight: allocator slots, explicit ones.

        Slots are those the allocator holds at or above `settled`; with the
        marketplace `contract`, the explicit requests not yet settled count too
        (`_explicit_in_flight`).

        Those are the requests this safe has in flight: delivered but not yet
        settled on chain, and accepted and not yet delivered. Each will take
        its price out of the prepaid balance, which still shows it, so a
        balance that covers one call may owe several. Slots below `settled`
        are paid for, as the allocator's own sync will find.

        mech-client exposes no reader of a held slot, so this reads the
        allocator's persisted queue as `_stuck_mech` does, and so counts what
        a restart left behind too.
        """
        queue = self.allocator._queue(  # pylint: disable=protected-access
            self.allocator.key(chain, safe)
        )
        slots = sum(1 for nonce in dict(queue.slots) if nonce >= settled)
        if contract is None:
            return slots
        return slots + self._explicit_in_flight(chain, safe, contract)

    def _explicit_in_flight(self, chain: str, safe: str, contract: t.Any) -> int:
        """Count the explicit requests this process sent that may still settle.

        One leaves the count once the marketplace records it (its
        `mapRequestIdInfos` names a priority mech: it settled, and the balance
        no longer shows it) or its settle deadline has passed (it never
        will). A record that cannot be read keeps it counted: prepaying one
        call too many costs less than a 402 round trip.
        """
        held = self._explicit.get((chain, safe.lower()), {})
        now = self._clock()
        for key, expires in list(held.items()):
            if expires <= now or _settled(contract, key):
                del held[key]
        return len(held)

    def _stuck_mech(self, chain: str, safe: str, nonce: int) -> str:
        """Return the mech of the safe's slot at `nonce`, else its lowest held one.

        Slots below `nonce` are settled, as the allocator's own sync will find,
        so they are never the stuck one. mech-client exposes no reader of a
        held slot, so this reads the allocator's private queue (the one place).
        """
        queue = self.allocator._queue(  # pylint: disable=protected-access
            self.allocator.key(chain, safe)
        )
        slots = {n: slot for n, slot in dict(queue.slots).items() if n >= nonce}
        slot = slots.get(nonce) or (slots[min(slots)] if slots else None)
        if slot is None:
            raise HardCancelRefused(
                "hard-cancel-no-slot",
                f"this safe holds no off-chain slot on {chain}, so there is no "
                "stuck request's mech to send the hard cancel to",
            )
        return Web3.to_checksum_address(slot.mech)


def _settled(contract: t.Any, request_id: str) -> bool:
    """Whether the marketplace recorded the request (its priority mech is set).

    A record that cannot be read counts as unsettled, and is logged.
    """
    try:
        info = contract.functions.mapRequestIdInfos(bytes.fromhex(request_id)).call()
    except Exception as e:  # pylint: disable=broad-exception-caught
        logger.warning(
            "could not read whether request %s settled: %s", request_id, cause_of(e)
        )
        return False
    return int(str(info[0]), 16) != 0


def _rejected_nonces(slots: t.Sequence[DeliveredSlot]) -> list[int]:
    """Return the nonces whose delivery carried the mech's own rejection."""
    # copies mech_client.nonces._is_rejected (private)
    return [
        nonce
        for nonce, data, url in slots
        if url is None
        and isinstance(data, dict)
        and data.get("status") == DELIVERY_REJECTED
    ]


def _guard_refusal(error: BaseException) -> SignerError | None:
    """Return the guard's refusal in `error`'s cause chain, if there is one.

    mech-client's agent-mode executor wraps every Safe send failure in a bare
    Exception, so the signer's refusal sits below it.
    """
    cause: BaseException | None = error
    while cause is not None:
        if isinstance(cause, SignerError) and isinstance(cause.__cause__, GuardError):
            return cause
        cause = cause.__cause__
    return None
