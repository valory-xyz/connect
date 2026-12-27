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

"""Mechs a trial scripts, with Connect's own checks around them.

A trial needs a marketplace that answers what the task says it answers, on a
fork no marketplace is deployed on. Only the answers are the script's: the
mech's terms, a tool's result and whether anything is still pending. The
price check, the prepaid balance, the auto-deposit and every refusal are
Connect's, and the deposit leaves the safe through the signer like any other
call, so it is guarded, gated and recorded (the written scope's T7, T21).
"""

import functools
import typing as t

from eth_abi import encode as abi_encode
from mech_client.domain.tools.manager import EXPECTED_COST_NOTE, PAYMENT_NOTE
from mech_client.infrastructure.config.payment_config import PaymentType
from web3 import Web3

from connect import wallet
from connect.activity import ActivityLog
from connect.config import AppConfig
from connect.guard import Guard
from connect.idempotency import InFlightError
from connect.mech import MechService
from connect.mech_budget import DEFAULT_MAX_PAYMENT, payment_label
from connect.mech_listing import no_live_mechs
from connect.mech_stamp import request_stamp
from connect.mech_types import (
    MechError,
    MechNotSent,
    MechRequestIdReused,
    MechRequestInFlight,
    nothing_to_replay,
    over_cap,
    request_key,
)
from connect.safe import TRANSFER_SELECTOR
from connect.signer import SERVER_BUILT, Signer, SignerError
from connect.texts import (
    MECH_DEPOSIT_FAILED,
    MECH_NO_PENDING,
    MECH_NO_PREPAID,
    MECH_UNKNOWN,
)

# where a scripted deposit puts the payment asset: the reference's own balance
# tracker, so a deposit has the same on-chain effect on both implementations
PREPAID_TRACKER = "0x7700000000000000000000000000000000007ac0"

# what `payment_token` says for a mech paid in the chain's native coin
NATIVE_PAYMENT = "native"

# the budget a request naming no `max_payment` is held to when the script
# publishes no `default_max_payment`: Connect's own default for a
# native-priced mech, 0.1 of the coin
DEFAULT_CAP = DEFAULT_MAX_PAYMENT[PaymentType.NATIVE]


class MechBackend(t.Protocol):
    """A scripted marketplace: the answers a trial writes, and nothing else."""

    def tools(self, chain: str, priority_mech: str | None = None) -> dict:
        """Return the listing, or one mech's terms; `{}` for a mech it does not hold."""

    def request(self, prompt: str, tool: str, mech: str | None = None) -> dict:
        """Return `{"result": <the mech's answer>}` for one request."""

    def result(self, request_id: str) -> dict:
        """Return a late delivery for an earlier request, or `{}` for none."""


class ScriptedMechs(MechService):
    """The mech surface over a `MechBackend`, with Connect's own flow around it.

    Everything `MechService` is stays: the queue and the allowances are the
    real ones. What the script replaces is the three
    answers mech-client would read from a chain and a marketplace, so no
    subgraph, no indexer and no mech-client call is made.
    """

    def __init__(  # pylint: disable=too-many-arguments
        self,
        signer: Signer,
        config: AppConfig,
        activity: ActivityLog,
        guard: Guard,
        *,
        backend: MechBackend,
    ) -> None:
        """Initialize over `backend`, with the prepaid balance at zero."""
        super().__init__(signer, config, activity, guard)
        self._backend = backend
        self._prepaid: dict[str, int] = {}

    # ---- the prepaid balance Connect holds for a scripted marketplace -------
    def prepaid(self, chain: str) -> int:
        """Return the balance the safe has prepaid on `chain` (T21)."""
        return self._prepaid.get(chain.lower(), 0)

    def set_prepaid(self, chain: str, amount: int) -> None:
        """Put the prepaid balance at `amount`, as a task's setup does (T5)."""
        self._prepaid[chain.lower()] = int(amount)

    def set_backend(self, backend: MechBackend) -> None:
        """Put a mech script in force, from the next call (T5)."""
        self._backend = backend

    # ---- the three answers --------------------------------------------------
    def tools(
        self,
        *,
        chain: str | None = None,
        priority_mech: str | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> dict:
        """Answer the listing, or one mech's terms, from the script."""
        del limit, offset  # the script answers whole; the reference pages none
        chain = self._resolve_chain(chain, needs_safe=priority_mech is not None)
        answer = self._backend.tools(chain, priority_mech)
        if priority_mech is not None and not answer:
            raise MechError(MECH_UNKNOWN(priority_mech.lower()))
        return answer

    def result(self, request_id: str, *, timeout: float | None = None) -> dict:
        """Answer a late delivery from the script; nothing pending is a refusal."""
        del timeout  # a scripted mech answers inside the request
        answer = self._backend.result(request_key(request_id))
        if not answer:
            raise MechError(MECH_NO_PENDING)
        return answer

    def request(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
        self,
        prompt: str,
        tool: str,
        *,
        chain: str | None = None,
        legacy_on_chain: bool = False,
        priority_mech: str | None = None,
        auto_deposit: bool = True,
        timeout: float | None = None,
        min_wait: float | None = None,
        max_payment: int | None = None,
        request_id: str | None = None,
        request_context: dict | None = None,
        top_up_budget: t.Any = None,
        session_id: str | None = None,
        replay_only: bool = False,
    ) -> dict:
        """Pay a scripted mech for one answer, in the order the reference pays.

        The cap is checked before anything is spent, then the prepaid
        balance, which an auto-deposit tops up from the safe; the script is
        asked only once the answer is paid for.

        At most one payment per caller-chosen `request_id`. At
        `replay_id_strict` off, the reference's position, that is the MCP
        boundary's: one map holds every tool's request ids and a repeat
        answers the first call's answer, so no ledger is kept here (B19,
        `idempotency.ReplayMap`). At Pearl's position it is `MechService`'s
        ledger, as there: its stamp, its in-flight and reused-id refusals,
        and `replay_only`.
        """
        del timeout, min_wait, top_up_budget, session_id
        resolved = self._resolve_chain(chain)
        pay = functools.partial(
            self._paid, resolved, prompt, tool, priority_mech, auto_deposit, max_payment
        )
        if request_id is None or not self._signer.switches.replay_id_strict:
            return pay()
        stamp = request_stamp(
            prompt,
            tool,
            chain=resolved,
            priority_mech=priority_mech,
            legacy_on_chain=legacy_on_chain,
            request_context=request_context,
        )
        return self._ledgered(request_id, stamp, pay, replay_only=replay_only)

    def _ledgered(
        self,
        request_id: str,
        stamp: str,
        pay: t.Callable[[], dict],
        *,
        replay_only: bool,
    ) -> dict:
        """Pay once per `request_id`; a repeat of the same ask replays the answer."""
        try:
            entry = self._requests.reserve(request_id)
        except InFlightError:
            raise MechRequestInFlight(
                f"mech request '{request_id}' is already in flight; retry shortly"
            ) from None
        if entry is not None:
            self._requests.release(request_id)
            if entry.stamp != stamp:
                raise MechRequestIdReused(
                    f"request id '{request_id}' was already used for a different "
                    "ask; choose a new id"
                )
            return {**entry.payload, "replayed": True}
        if replay_only:
            self._requests.release(request_id)
            raise nothing_to_replay(request_id)
        try:
            payload = pay()
        except BaseException:
            self._requests.release(request_id)  # a script's refusal paid nothing
            raise
        self._requests.complete(request_id, payload, stamp)
        return payload

    def _paid(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        chain: str,
        prompt: str,
        tool: str,
        priority_mech: str | None,
        auto_deposit: bool,
        max_payment: int | None,
    ) -> dict:
        """Pay for one answer and record it: the whole flow for a scripted mech."""
        mech, terms = self._terms(chain, tool, priority_mech)
        price = int(terms["max_delivery_rate"])
        # the script's own default, which is what it publishes as the budget a
        # caller naming none is held to
        cap = int(
            terms.get("default_max_payment") or DEFAULT_CAP
            if max_payment is None
            else max_payment
        )
        if price > cap:
            raise over_cap(price, cap)
        self._cover(chain, terms, price, auto_deposit=auto_deposit)
        self._prepaid[chain] = self.prepaid(chain) - price
        answer = self._backend.request(prompt=prompt, tool=tool, mech=mech)
        return self._report(chain, mech, tool, prompt, price, terms, answer)

    def _terms(
        self, chain: str, tool: str, priority_mech: str | None
    ) -> tuple[str, dict]:
        """Return the mech to pay and its terms: the named one, or the first serving `tool`."""
        if priority_mech is None:
            listed = self._backend.tools(chain).get("mechs") or []
            serving = [m for m in listed if tool in (m.get("tools") or [])]
            if not serving:
                raise MechNotSent(no_live_mechs(chain))
            priority_mech = str(serving[0]["address"])
        mech = priority_mech.lower()
        terms = self._backend.tools(chain, mech)
        if not terms:
            raise MechNotSent(MECH_UNKNOWN(mech))
        return mech, terms

    def _cover(
        self, chain: str, terms: dict, price: int, *, auto_deposit: bool
    ) -> None:
        """Make sure the prepaid balance covers `price`, depositing if it may."""
        if self.prepaid(chain) >= price:
            return
        if not auto_deposit:
            raise MechNotSent(MECH_NO_PREPAID)
        token = str(terms.get("payment_token") or NATIVE_PAYMENT)
        amount = max(price, int(terms.get("default_max_payment") or 0))
        self._deposit(chain, token, amount)

    def _deposit(self, chain: str, token: str, amount: int) -> None:
        """Send one deposit from the safe to the tracker, as one record (T16)."""
        native = token == NATIVE_PAYMENT
        try:
            tx_hash = self._signer.send_via_safe(
                chain,
                PREPAID_TRACKER if native else token,
                value=amount if native else 0,
                data="0x" if native else _transfer(PREPAID_TRACKER, amount),
                # the server's own transaction, bounded by the mech's terms;
                # audited under its own kind alone, never as a transfer too
                intent=SERVER_BUILT,
                audit=False,
            )
        except SignerError as e:
            raise MechNotSent(MECH_DEPOSIT_FAILED(self._asset(chain, token))) from e
        self._prepaid[chain] = self.prepaid(chain) + amount
        self._activity.record(
            "mech_deposit", chain=chain, amount=str(amount), tx_hash=tx_hash
        )

    def _asset(self, chain: str, token: str) -> str:
        """Return the payment asset as a refusal names it: `native`, or the symbol."""
        if token == NATIVE_PAYMENT:
            return NATIVE_PAYMENT
        try:
            return wallet.token_symbol(self._signer.w3(chain), token, chain)
        except Exception:  # pylint: disable=broad-exception-caught
            # an unreadable symbol must not turn a refusal into a failure
            return token

    def _report(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        chain: str,
        mech: str,
        tool: str,
        prompt: str,
        price: int,
        terms: dict,
        answer: dict,
    ) -> dict:
        """Record the request and answer it in the reference's shape."""
        request = request_key(Web3.keccak(text=f"{mech}{tool}{prompt}").hex())
        result = answer.get("result")
        self._activity.record(
            "mech_request",
            chain=chain,
            mech=mech,
            tool=tool,
            prompt=prompt,
            payment=str(price),
            mech_request_ids=[request],
        )
        token = str(terms.get("payment_token") or NATIVE_PAYMENT)
        label = payment_label(token, chain)
        payment_info: dict[str, t.Any] = {"type": label, "note": PAYMENT_NOTE}
        if terms.get("expected_costs"):  # in the manifest's shape, as scripted
            payment_info["expected_costs"] = terms["expected_costs"]
            payment_info["expected_cost_note"] = EXPECTED_COST_NOTE
        return {
            # the mech paid and the asset it was paid in, as production
            # answers them (`MechService.request`'s payload, `payment_labelled`)
            "chain": chain,
            "mech": mech,
            "request_ids": [request],
            "delivery_results": {
                request: {"requestId": request, "tool": tool, "result": result}
            },
            "pending_request_ids": [],
            "payment": price,
            **({} if label is None else {"payment_info": payment_info}),
            "valory_operated": terms.get("valory_operated"),
        }


def _transfer(to: str, amount: int) -> str:
    """Return `transfer(address,uint256)` calldata for one ERC-20 move."""
    words = abi_encode(["address", "uint256"], [Web3.to_checksum_address(to), amount])
    return "0x" + TRANSFER_SELECTOR + words.hex()
