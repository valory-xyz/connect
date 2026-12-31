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

"""The single signing choke point.

Every on-chain action of the Claude agent reduces to one EOA transaction that
Signer._send_guarded() checks (guard, then intent gate) and broadcasts — send()
and send_via_safe() are its two callers; off-chain mech requests use
Signer.sign_digest(). The gate holds the safe's calls alone, as the reference
does, so send() passes none. The key never leaves this module's LocalAccount.
"""

import functools
import logging
import typing as t
from dataclasses import dataclass
from functools import partial

from eth_abi.exceptions import EncodingError
from eth_account.signers.local import LocalAccount
from eth_typing import Hash32
from web3 import Web3
from web3.types import TxParams

from connect import intent as intent_module
from connect import safe as safe_module
from connect.activity import ActivityLog, TRANSACTION_KIND
from connect.chain_pool import _ChainPool, _ChainState, sending
from connect.config import AppConfig
from connect.guard import Guard, GuardError, checked_exec, floor
from connect.safe import OPERATION_CALL, Operation
from connect.send_cache import (
    IdempotencyCache,
    call_stamp,
    safe_request_key,
)
from connect.settings import prepaid_balance_trackers
from connect.signer_errors import (
    ReplayRefused,
    SEND_UNKNOWN,
    SendUnknown,
    SignerError,
    cause_of,
    logged_cause,
    node_knows,
    send_failure,
)
from connect.switches import PRODUCTION, Switches
from connect.texts import GateRule, VALUE_REFUSED, bounded, unknown_chain
from connect.tokens import token_by_symbol

logger = logging.getLogger("agent")

GAS_ESTIMATE_BUFFER = 1.2


class _ServerBuilt:
    """Marks a transaction the server built itself, which the intent gate skips.

    The mech flow and the agent top-up build their own transactions, already
    bounded by their own caps and, while restricted, by single-use guard
    allowances; no session intent describes them. This is a private object, so
    no request body or tool argument can produce it: every agent surface
    reaches the gate.
    """

    def __repr__(self) -> str:
        """Repr."""
        return "SERVER_BUILT"


SERVER_BUILT = _ServerBuilt()


class _GateRefused(Exception):
    """A call the intent gate refuses before simulating it: `problem` says why."""

    def __init__(self, rule: GateRule, detail: str) -> None:
        """Initialize."""
        super().__init__(rule, detail)
        self.problem = intent_module.Problem(rule=rule, detail=detail)


GateFactory = t.Callable[[], "_GateCall"]


@dataclass(frozen=True)
class _GateCall:
    """The call the intent gate simulates: what `sender` itself does."""

    sender: str
    to: str
    value: int
    data: str


@dataclass(frozen=True)
class SendHooks:
    """Hooks around every broadcast, for a caller checking what Connect sent.

    Constructor-only, like every switch (D14): `connect.testing` sets them
    (T10) and Pearl leaves them unset, so the shipped server calls neither.
    `on_send` sees every hash Connect broadcasts, including one whose receipt
    is never read; `before_send` runs immediately before the broadcast, so a
    checkpoint taken in it sees pre-send state.
    """

    on_send: t.Callable[[str], None] | None = None
    before_send: t.Callable[[], None] | None = None


NO_SEND_HOOKS = SendHooks()


COMPOSE_FAILED = (
    "cannot compose the safe call: the target must be an address, the value a "
    "whole amount and the data hex"
)


class Signer:  # pylint: disable=too-many-instance-attributes
    """Signer."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount | None,
        config: AppConfig,
        activity: ActivityLog,
        guard: Guard | None = None,
        *,
        switches: Switches = PRODUCTION,
        impersonate: str | None = None,
        intent_gate: bool = True,
        hooks: SendHooks = NO_SEND_HOOKS,
    ) -> None:
        """Initialize; see `connect.switches` for `switches`.

        `impersonate` sends from that address through the chain's own
        `anvil_impersonateAccount` instead of signing, so no key is needed and
        none is held; `account` may be None only then. `intent_gate` off holds
        a send to nothing but a revert check (S8), and `hooks` are the
        integrity hooks around a broadcast. All three are the test interface's
        (`connect.testing`); Pearl passes none.
        """
        if account is None and impersonate is None:
            raise ValueError("a signer needs an account, or an address to impersonate")
        self._account = account
        self._impersonate = impersonate
        self._intent_gate = intent_gate
        self._hooks = hooks
        self._switches = switches
        self._activity = activity
        self._config = config
        self._chains = _ChainPool(config)
        self._requests = IdempotencyCache()
        self._guard = guard

    @property
    def switches(self) -> Switches:
        """Return the switch set this build runs, the one source of it."""
        return self._switches

    def set_guard(self, guard: Guard) -> None:
        """Attach the guardrail; the boot path passes it to the constructor."""
        self._guard = guard

    @property
    def address(self) -> str:
        """Address."""
        return self._impersonate or self._key().address

    def _key(self) -> LocalAccount:
        """Return the account that signs, :raises SignerError: when there is none.

        An impersonated sender holds no key: the chain accepts its
        transactions unsigned, and nothing else it could be asked to sign.
        """
        if self._account is None:
            raise SignerError(
                f"this signer impersonates {self._impersonate}, which holds no "
                "key, so it can sign nothing"
            )
        return self._account

    def call_as_sent(
        self, chain: str, target: str, value: int, data: str, *, via_safe: bool
    ) -> TxParams:
        """Return a call as its sender makes it: the safe's call, or the EOA's."""
        return {
            "from": Web3.to_checksum_address(self._sender(chain, via_safe)),
            "to": Web3.to_checksum_address(target),
            "value": value,
            "data": t.cast(t.Any, "0x" + safe_module.calldata_hex(data)),
        }

    def holds_request(self, request_id: str, via_safe: bool) -> bool:
        """Whether a send under this request id completed or is still sending.

        Either way a call repeating it sends nothing new: it replays the hash,
        re-raises `SendUnknown` with that hash for a broadcast that may not
        have landed, or is refused as in flight. `via_safe` picks
        send_via_safe's namespace.
        """
        return self._requests.holds(
            safe_request_key(request_id) if via_safe else request_id
        )

    def w3(self, chain: str) -> Web3:
        """W3."""
        return self._chains.get(chain).w3

    @sending()  # a send's reads keep the send budget too (`chain_pool`)
    def send(  # pylint: disable=too-many-arguments
        self,
        chain: str,
        to: str,
        *,
        value: int = 0,
        data: str = "0x",
        request_id: str | None = None,
        gas: int | None = None,
        audit: bool = True,
        intent: t.Any = None,
        replay_only: bool = False,
    ) -> str:
        """Fill, sign and broadcast one EOA transaction; returns the tx hash.

        With a request_id the call is idempotent: repeating a completed send
        returns the original tx hash without rebroadcasting. audit=False is for
        a caller that audits the outcome itself, under its own kind. `intent`
        is what the transaction may do; without one, the `no_intent_policy`
        switch decides (`SERVER_BUILT` is for the server's own transactions).
        `replay_only` answers only from the request id's completed send (see
        `_send_guarded`). The intent gate holds the safe's calls, so it does
        not run here — except for a value-capped token, whose cap is Connect's
        own and binds every surface it reaches (README, "Scoped tokens").
        """
        return self._send_guarded(
            chain,
            to,
            value=value,
            data=data,
            request_id=request_id,
            gas=gas,
            audit=audit,
            gate=self._eoa_gate_factory(chain, to, value, data, intent=intent),
            intent=intent,
            replay_only=replay_only,
            via_safe=False,
        )

    def _send_guarded(  # pylint: disable=too-many-arguments,too-many-locals
        self,
        chain: str,
        to: str,
        *,
        value: int,
        data: str,
        request_id: str | None,
        gas: int | None,
        audit: bool,
        gate: GateFactory | None,
        intent: t.Any,
        replay_only: bool = False,
        via_safe: bool,
    ) -> str:
        """Replay, guard, intent gate, then broadcast: the one path to signing.

        `gate` builds the call the intent gate simulates, after the guard has
        answered, so a gate refusal and a guard refusal are audited alike. It
        is None for an EOA send, the one kind the gate never holds (`send`),
        and `SERVER_BUILT`, a private object no request body can produce, skips
        it for the server's own calls. `replay_only` is a retry whose token
        draw was spared because the id was held: it is answered from the id's
        completed send or refused, never sent fresh, since the hold may have
        ended since.
        """
        if replay_only and request_id is None:
            raise SignerError("a replay-only send needs the request id it replays")
        problem = intent_module.calldata_problem(data)
        if problem is not None:  # before any RPC: a typo is the caller's, not its
            self._refuse(chain, to, value, [problem], audit=audit)
        stamp = call_stamp(chain, to, value, data)
        if request_id is not None:
            # a completed send stays answerable even if the guardrail has
            # tightened since — the transaction already happened; nothing
            # new is signed by returning its hash again
            cached = self._requests.cached(request_id, stamp)
            if cached is not None:
                return cached
            if replay_only:
                self._refuse_lost_replay(request_id)
        self._check_transaction(
            chain=chain,
            to=to,
            value=value,
            data=data,
            audit=audit,
            server_built=intent is SERVER_BUILT,
            via_safe=via_safe,
        )
        if gate is not None and intent is not SERVER_BUILT:
            # after the guard, so the cheap static rules answer first and the
            # simulation only ever runs on a call the guard already permits
            gated_to, gated_value = to, value
            try:
                call = gate()
                gated_to, gated_value = call.to, call.value
                problems = self._gate_problems(chain, call, intent)
            except _GateRefused as e:
                problems = [e.problem]
            if problems:
                self._refuse(chain, gated_to, gated_value, problems, audit=audit)

        def broadcast() -> str:
            return self._send(
                chain=chain,
                to=to,
                value=value,
                data=data,
                gas=gas,
                request_id=request_id,
                audit=audit,
            )

        if request_id is None:
            return broadcast()
        return self._requests.run(request_id, stamp, broadcast)

    def _refuse_lost_replay(self, request_id: str) -> t.NoReturn:
        """Refuse a spared retry that has no completed send to answer from."""
        if self._requests.holds(request_id):
            raise ReplayRefused(
                f"request '{request_id}' is already in flight; retry shortly"
            )
        raise ReplayRefused(
            f"request '{request_id}' was authorized as a retry of a send that has "
            "since failed (or whose result was forgotten); nothing was sent for "
            "this retry. Retry again to send "
            "it, which is charged as a new send"
        )

    def _refuse(  # pylint: disable=too-many-arguments
        self,
        chain: str,
        to: str,
        value: int,
        problems: list[intent_module.Problem],
        *,
        audit: bool,
    ) -> t.NoReturn:
        """Audit a gate refusal (unless the caller audits its own), then raise it."""
        if audit:
            self._activity.record(
                "refusal",
                chain=chain,
                to=to,
                value=str(value),
                rule=problems[0]["rule"],
                rules=[p["rule"] for p in problems],
                reason=intent_module.refusal_message(problems),
            )
        raise SignerError(intent_module.refusal_message(problems))

    def _compose_safe_call(
        self,
        chain: str,
        target: str,
        value: int,
        data: str,
        *,
        operation: Operation = OPERATION_CALL,
    ) -> tuple[str, str]:
        """Wrap one inner call for the safe; returns (safe address, calldata).

        One home for the composition so the send and the dry run cannot answer
        about different bytes, and one home for the two refusals so their
        wording cannot drift apart.

        :raises SignerError: no safe on this chain, or the call cannot encode.
        """
        safe = self._config.chain(chain).safe_address
        if safe is None:
            raise SignerError(
                f"no service safe is configured for chain '{chain}', so the "
                "agent cannot act there"
            )
        try:
            calldata = safe_module.exec_transaction(
                target, value, data, self.address, operation
            )
        except (EncodingError, ValueError, TypeError, OverflowError) as e:
            # composition fails on the caller's input, not the chain — a 400, the
            # same answer send() gives for a malformed EOA transaction, not a 500
            raise SignerError(COMPOSE_FAILED) from e
        return safe, calldata

    @sending()
    def send_via_safe(  # pylint: disable=too-many-arguments
        self,
        chain: str,
        target: str,
        *,
        value: int = 0,
        data: str = "0x",
        request_id: str | None = None,
        gas: int | None = None,
        audit: bool = True,
        intent: t.Any = None,
        replay_only: bool = False,
        operation: Operation = OPERATION_CALL,
    ) -> str:
        """Act as the service safe: wrap one inner call and send it through the gate."""
        problem = intent_module.calldata_problem(data)
        if problem is not None:  # composing it would fail on the same bytes
            self._refuse(chain, target, value, [problem], audit=audit)
        safe, calldata = self._compose_safe_call(
            chain, target, value, data, operation=operation
        )
        return self._send_guarded(
            chain,
            safe,
            value=0,  # the outer transaction carries none; the safe pays
            data=calldata,
            request_id=None if request_id is None else safe_request_key(request_id),
            gas=gas,
            audit=audit,
            # the gate simulates the call the safe makes, as the safe: that is
            # whose assets move, and what the intent describes
            gate=lambda: _GateCall(sender=safe, to=target, value=value, data=data),
            intent=intent,
            replay_only=replay_only,
            via_safe=True,
        )

    def _eoa_gate_factory(
        self, chain: str, to: str, value: int, data: str, *, intent: t.Any
    ) -> GateFactory | None:
        """Return the gate an EOA send runs, or None for the ungated kind.

        The intent gate holds the safe's calls, whose assets an intent
        describes; an EOA send reaches it only under a value-capped token,
        whose cap is Connect's own and binds every surface it reaches
        (`intent.Capped`, README "Scoped tokens"). Uncapped, nothing is
        simulated for it, as the reference simulates nothing for one.
        """
        if not isinstance(intent, intent_module.Capped):
            return None
        return partial(self._eoa_gate, chain, to, value, data)

    def _eoa_gate(self, chain: str, to: str, value: int, data: str) -> _GateCall:
        """Return the call to gate for an EOA send: the safe's, for its execTransaction.

        Reached only for a value-capped token (`_eoa_gate_factory`): the gate
        holds the safe's calls alone, as the reference does, so an uncapped
        EOA send is simulated for nothing. An EOA transaction to the
        configured safe carrying execTransaction moves the safe's assets, so
        the gate simulates the call inside it, as the safe; to anything else,
        the EOA's own call is what runs.

        :raises _GateRefused: what the gate cannot hold to an intent — another
            safe's approveHash (it pre-approves a transaction by hash, which
            anyone may then execute; the floor refuses the agent's own), and an
            execTransaction that also carries EOA value or pays a gas refund.
        """
        calldata = safe_module.calldata_hex(data)
        if calldata.startswith(safe_module.APPROVE_HASH_SELECTOR):
            raise _GateRefused(
                "approve-hash",
                "approveHash pre-approves a safe transaction by its hash, which "
                "the intent gate cannot see; act as the safe with "
                "safe_transaction instead",
            )
        safe = self._config.chain(chain).safe_address
        own = _GateCall(sender=self.address, to=to, value=value, data=data)
        if (
            safe is None
            or to.lower() != safe.lower()
            or not safe_module.is_exec_transaction(data)
        ):
            return own
        # the floor refuses an undecodable, delegatecall or self-call
        # execTransaction before the gate is reached, on a send and a dry run
        # alike, so this decode cannot be the one that refuses it
        exec_call = checked_exec(chain, to, data)
        if value:
            raise _GateRefused(
                "bad-exec-transaction",
                "an execTransaction to a safe may not also carry value from the "
                "EOA; send the value as part of the safe's own call",
            )
        if exec_call.pays_refund:
            raise _GateRefused(
                "bad-exec-transaction",
                "an execTransaction may not pay a gas refund: gasPrice, gasToken "
                "and refundReceiver must be zero (safe_transaction sets them so)",
            )
        return _GateCall(
            sender=safe, to=exec_call.to, value=exec_call.value, data=exec_call.data
        )

    def _simulate(self, chain: str, call: _GateCall) -> intent_module.AssetDiff:
        """Simulate one call at head over the chain's RPC.

        :raises intent_module.SimulationUnavailable: the RPC cannot simulate,
            or mech-client's tracker table cannot be read.
        """
        self._config.chain(chain)  # ValueError: an unknown chain is the caller's
        try:
            w3 = self.w3(chain)
        except Exception as e:  # pylint: disable=broad-exception-caught
            # the client is built on first use, and that needs the RPC too: a
            # garbled eth_chainId answer is a ValueError, and still the RPC's
            raise intent_module.SimulationUnavailable(str(e)) from e

        def rpc(method: str, params: list) -> t.Any:
            try:
                response = w3.provider.make_request(t.cast(t.Any, method), params)
            except Exception as e:  # pylint: disable=broad-exception-caught
                raise intent_module.SimulationUnavailable(str(e)) from e
            if "error" in response or "result" not in response:
                error = response.get("error", "no result in the answer")
                raise intent_module.SimulationUnavailable(str(error), error)
            return response["result"]

        def get_code(address: str) -> bytes:
            try:
                return bytes(w3.eth.get_code(Web3.to_checksum_address(address)))
            except Exception as e:  # pylint: disable=broad-exception-caught
                raise intent_module.SimulationUnavailable(str(e)) from e

        try:
            prepaid = prepaid_balance_trackers(chain)
        except Exception as e:  # pylint: disable=broad-exception-caught
            # a fall of a prepaid balance is spend: without the trackers the
            # diff would not see it, so the call is not simulated at all
            raise intent_module.SimulationUnavailable(str(e)) from e
        return intent_module.simulate(
            rpc,
            sender=call.sender,
            to=call.to,
            value=call.value,
            # the bytes the guard read, in the one spelling every node takes:
            # a `0X` prefix is the same calldata, so it simulates the same way
            data="0x" + safe_module.calldata_hex(call.data),
            get_code=get_code,
            prepaid=prepaid,
            source=self._switches.diff_source,
            extra_approvals=self._switches.extra_approval_detection,
        )

    def token_by_symbol(self, chain: str, symbol: str) -> str | None:
        """Return the known token on `chain` called `symbol`, or None (B18).

        The one resolver of an intent's token symbols, which the token caps
        read too (`server/auth.py`), so a cap and the gate resolve one intent
        the same way. A chain or a read that does not answer leaves the
        symbol unknown, which the caller is told; it never admits a key.
        """
        try:
            return token_by_symbol(self.w3(chain), self._config, chain, symbol)
        except Exception:  # pylint: disable=broad-exception-caught
            # the RPC library's text may name the RPC URL and its key
            logger.warning("token symbols are unreadable on %s", chain)
            logger.debug("symbol lookup on %s failed", chain, exc_info=True)
            return None

    def _evaluate(
        self, chain: str, call: _GateCall, raw_intent: t.Any
    ) -> tuple[intent_module.AssetDiff | None, intent_module.Intent | None, list]:
        """Simulate a call and check it: (diff, intent it was held to, problems)."""
        problem = intent_module.calldata_problem(call.data)
        if problem is not None:
            return None, None, [problem]
        parsed, problems = intent_module.parse_intent(
            raw_intent, tokens=partial(self.token_by_symbol, chain)
        )
        if problems:
            return None, None, problems
        ignored = intent_module.ignored_keys(raw_intent)
        if ignored:  # a misspelled key declares nothing, so the operator is told
            logger.warning(
                "ignored intent keys %s on a call to %s on %s",
                bounded(ignored, ", ", repr),
                call.to,
                chain,
            )
        held_to = parsed
        if not self._intent_gate:
            held_to = None  # the gate is off (S8): a revert check alone
        elif parsed is None:
            held_to = intent_module.no_intent_hold(
                call.value,
                call.to,
                hold_uncapped=self._switches.holds_no_intent_calls,
                capped=isinstance(raw_intent, intent_module.Capped),
            )
        try:
            diff = self._simulate(chain, call)
        except intent_module.SimulationUnavailable as e:
            # every agent send on this chain is refused until it can simulate:
            # log.txt must say why, including when the cause is our own code
            logger.error(
                "intent gate cannot simulate on %s (%s -> %s): %s",
                chain,
                call.sender,
                call.to,
                logged_cause(e),
            )
            return (
                None,
                held_to,
                [
                    intent_module.Problem(
                        rule="simulation-unavailable",
                        detail=f"Connect cannot simulate this call on '{chain}', so it "
                        "is not signed unchecked (the cause is in Connect's log)",
                    )
                ],
            )
        return diff, held_to, intent_module.check_intent(diff, held_to)

    def _gate_problems(
        self, chain: str, call: _GateCall, raw_intent: t.Any
    ) -> list[intent_module.Problem]:
        """Every intent-gate rule this call breaks, simulating it at head."""
        return self._evaluate(chain, call, raw_intent)[2]

    @sending()  # the preview's fork calls and reads get the send's budget
    def simulate(
        self,
        chain: str,
        target: str,
        *,
        value: int = 0,
        data: str = "0x",
        intent: t.Any = None,
    ) -> dict:
        """Simulate the safe's call at head; report its asset diff and intent verdict.

        The safe's, as the send would be: an EOA send is not gated at all.
        """
        safe = self._sender(chain, via_safe=True)  # no safe / unknown chain refused
        call = _GateCall(sender=safe, to=target, value=value, data=data)
        return intent_module.simulation_answer(*self._evaluate(chain, call, intent))

    def _sender(self, chain: str, via_safe: bool) -> str:
        """Whose call it is: the chain's safe, or the agent EOA."""
        if not via_safe:
            self._config.chain(chain)  # raises on an unknown chain
            return self.address
        safe = self._config.chain(chain).safe_address
        if safe is None:
            raise SignerError(
                f"no service safe is configured for chain '{chain}', so the "
                "agent cannot act there"
            )
        return safe

    def refusal_reason(  # pylint: disable=too-many-arguments
        self,
        chain: str,
        target: str,
        *,
        value: int = 0,
        data: str = "0x",
        via_safe: bool = True,
        intent: t.Any = None,
    ) -> str | None:
        """Say why the call would be refused, or None if it passes."""
        return self.check(
            chain, target, value=value, data=data, via_safe=via_safe, intent=intent
        )[0]

    @sending()
    def check(  # pylint: disable=too-many-arguments,too-many-locals
        self,
        chain: str,
        target: str,
        *,
        value: int = 0,
        data: str = "0x",
        via_safe: bool = True,
        intent: t.Any = None,
        run_intent_gate: bool = True,
    ) -> tuple[str | None, list[intent_module.Problem]]:
        """Ask the guardrail, then the intent gate, consuming and signing nothing.

        Returns the refusal (None if the call passes) and the gate's problems.
        `run_intent_gate=False` asks the guardrail alone: nothing is simulated.
        """
        probed_target, probed_value = target, value
        problems: list[intent_module.Problem] = []
        reason: str | None
        if chain.lower() not in self._config.chains:  # worded from the input
            reason = unknown_chain(chain, self._config.chains)
        else:
            try:
                self._sender(chain, via_safe)  # no safe / unknown chain refused
                safe = t.cast(str, self._config.chain(chain).safe_address)
                # built after the guard has answered, as the send builds it
                gate: GateFactory | None = (
                    partial(_GateCall, sender=safe, to=target, value=value, data=data)
                    if via_safe
                    else self._eoa_gate_factory(
                        chain, target, value, data, intent=intent
                    )
                )
                problem = intent_module.calldata_problem(data)
                if problem is not None:  # as the send refuses it, before the RPC
                    problems = [problem]
                    raise SignerError(intent_module.refusal_message(problems))
                if via_safe:
                    target, data = self._compose_safe_call(chain, target, value, data)
                    value = 0
                elif value < 0:
                    raise SignerError(VALUE_REFUSED)
                reason = self._refused_by_guard(
                    chain, target, value, data, via_safe=via_safe
                )
                if reason is None and run_intent_gate and gate is not None:
                    try:
                        problems = self._gate_problems(chain, gate(), intent)
                    except _GateRefused as e:
                        problems = [e.problem]
                    if problems:
                        reason = intent_module.refusal_message(problems)
            except SignerError as e:
                reason = e.text
        self._activity.record(
            "checked",
            chain=chain,
            to=target,
            value=str(value),
            allowed=reason is None,
            reason=reason,
            probed_target=probed_target,
            probed_value=str(probed_value),
            via_safe=via_safe,
        )
        return reason, problems

    def _refused_by_guard(
        self, chain: str, to: str, value: int, data: str, *, via_safe: bool
    ) -> str | None:
        """Ask the guardrail, or the floor, about a composed transaction, consuming nothing."""
        try:
            self._guard_or_floor(
                chain, to, value, data, consume=False, via_safe=via_safe
            )
        except GuardError as e:
            return e.text
        return None

    def _guard_or_floor(  # pylint: disable=too-many-arguments
        self,
        chain: str,
        to: str,
        value: int,
        data: str,
        *,
        consume: bool = True,
        server_built: bool = False,
        via_safe: bool,
    ) -> None:
        """Ask the guardrail, or, with none attached, the floor no mode lifts."""
        if self._guard is not None:
            self._guard.check_transaction(
                chain,
                to,
                value,
                data,
                consume=consume,
                server_built=server_built,
                extra_rules=self._switches.guardrail_extra_rules,
                via_safe=via_safe,
            )
            return
        logger.error(
            "the signing choke point has no guardrail attached; only the floor's "
            "rules apply"
        )
        floor(
            chain,
            to,
            data,
            safe=self._config.safe_address(chain),
            server_built=server_built,
            extra_rules=self._switches.guardrail_extra_rules,
        )

    def _send(  # pylint: disable=too-many-arguments
        self,
        chain: str,
        to: str,
        *,
        value: int,
        data: str,
        gas: int | None,
        request_id: str | None,
        audit: bool,
    ) -> str:
        """Fill, sign and broadcast under the chain's nonce lock."""
        state = self._chains.get(chain)
        with state.lock:
            signed = None
            tx: dict = {}
            try:
                tx = self._fill_transaction(
                    state, to=to, value=value, data=data, gas=gas
                )
                if self._hooks.before_send is not None:
                    self._hooks.before_send()
                if self._impersonate is not None:
                    tx_hash = self._broadcast_impersonated(state, tx)
                else:
                    signed = self._key().sign_transaction(tx)
                    tx_hash = state.w3.eth.send_raw_transaction(
                        signed.raw_transaction
                    ).to_0x_hex()
                if self._hooks.on_send is not None:
                    self._hooks.on_send(tx_hash)
            except Exception as e:
                # covers gas-estimation reverts (the common failure), RPC and
                # signing errors — all must surface as a structured SignerError.
                # A failure may also mean the local nonce counter is wrong
                # (e.g. "nonce too low" after a pool drop): forget it so the
                # next send resyncs from the node's pending count.
                state.next_nonce = None
                said = send_failure(
                    e,
                    knows_hash=(
                        None
                        if signed is None
                        else functools.partial(node_knows, state.w3, signed.hash)
                    ),
                )
                if signed is None or said != SEND_UNKNOWN:
                    self._send_failed(chain, to, value, e, audit=audit)
                    raise SignerError(said) from e
                # what the operator needs to find a broadcast that may have landed
                tx_hash = signed.hash.to_0x_hex()
                self._send_failed(
                    chain,
                    to,
                    value,
                    e,
                    audit=audit,
                    tx_hash=tx_hash,
                    nonce=tx["nonce"],
                    request_id=request_id,
                )
                raise SendUnknown(tx_hash, held=request_id is not None) from e
            state.next_nonce = tx["nonce"] + 1
        if audit:
            self._activity.record(
                TRANSACTION_KIND,
                chain=chain,
                to=to,
                value=str(value),
                data_size=len(safe_module.calldata_hex(data)) // 2,
                tx_hash=tx_hash,
                request_id=request_id,
            )
        return tx_hash

    def _broadcast_impersonated(self, state: _ChainState, tx: dict) -> str:
        """Have the chain send `tx` from the impersonated address, unsigned."""
        state.w3.manager.request_blocking(
            t.cast(t.Any, "anvil_impersonateAccount"), [self.address]
        )
        return state.w3.eth.send_transaction(t.cast(TxParams, tx)).to_0x_hex()

    def _send_failed(  # pylint: disable=too-many-arguments
        self,
        chain: str,
        to: str,
        value: int,
        error: Exception,
        *,
        audit: bool,
        **landed: object,
    ) -> None:
        """Log and audit a failed send; `landed` names a broadcast that may have landed."""
        if audit:
            self._activity.record(
                "send_failed",
                chain=chain,
                to=to,
                value=str(value),
                error=cause_of(error),
                **landed,
            )
        logger.warning(
            "send on %s to %s failed%s: %s",
            chain,
            to,
            f"; it may have landed: {landed}" if landed else "",
            logged_cause(error),
        )

    def _fill_transaction(
        self, state: _ChainState, *, to: str, value: int, data: str, gas: int | None
    ) -> dict:
        w3 = state.w3
        pending = w3.eth.get_transaction_count(self.address, "pending")
        nonce = pending if state.next_nonce is None else max(state.next_nonce, pending)
        tx: dict = {
            "chainId": state.chain_id,
            "from": self.address,
            "to": Web3.to_checksum_address(to),
            "value": value,
            "data": data or "0x",
            "nonce": nonce,
        }
        if gas is None:
            gas = int(w3.eth.estimate_gas(t.cast(TxParams, tx)) * GAS_ESTIMATE_BUFFER)
        tx["gas"] = gas

        latest = w3.eth.get_block("latest")
        base_fee = latest.get("baseFeePerGas")
        if base_fee is not None:
            try:
                tip = w3.eth.max_priority_fee
            except Exception:  # pylint: disable=broad-exception-caught
                tip = w3.to_wei(1, "gwei")
            tx["maxPriorityFeePerGas"] = tip
            tx["maxFeePerGas"] = base_fee * 2 + tip
        else:
            tx["gasPrice"] = w3.eth.gas_price
        return tx

    def _check_transaction(  # pylint: disable=too-many-arguments
        self,
        *,
        chain: str,
        to: str,
        value: int,
        data: str,
        audit: bool,
        server_built: bool,
        via_safe: bool,
    ) -> None:
        """Consult the guardrail; a denial is audited and surfaced as SignerError."""
        try:
            self._guard_or_floor(
                chain, to, value, data, server_built=server_built, via_safe=via_safe
            )
        except GuardError as e:
            if audit:
                self._activity.record(
                    "blocked",
                    action="send",
                    chain=chain,
                    to=to,
                    value=str(value),
                    reason=str(e),
                )
            raise SignerError(str(e)) from e

    def sign_digest(self, digest: bytes) -> str:
        """Sign a raw 32-byte digest (no EIP-191 prefix); returns 0x-hex 65-byte signature.

        The caller passes the exact 32 bytes to be signed and this signs them
        unprefixed. For off-chain mech requests that is the safe's ERC-1271
        SafeMessage hash (agent mode), which the marketplace verifies via
        Safe.isValidSignature — the wrapping is the mech flow's job, not this
        method's; here the digest is opaque and the guard gates it.
        """
        if self._guard is not None:
            try:
                self._guard.check_sign_digest(
                    digest, extra_rules=self._switches.guardrail_extra_rules
                )
            except GuardError as e:
                self._activity.record("blocked", action="sign_digest", reason=str(e))
                raise SignerError(str(e)) from e
        if len(digest) != 32:
            raise SignerError(f"digest must be exactly 32 bytes, got {len(digest)}")
        signature = (
            self._key().unsafe_sign_hash(t.cast(Hash32, digest)).signature.to_0x_hex()
        )
        self._activity.record("sign_message", digest="0x" + digest.hex())
        return signature
