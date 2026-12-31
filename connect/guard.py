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

"""The transaction guardrail — one gate for every signing path.

The mech request flow, the MCP tools and the HTTP signing endpoints all funnel
into the same checks. Those on what a transaction does hold for the
transactions this signer sends: a raw digest is an opaque hash, which no rule
here can read.

Two of those checks hold in *every* mode. The safe may not delegatecall, and
the safe may not call itself. Both are how a Safe changes what it is —
enableModule, addOwnerWithThreshold, setGuard, or arbitrary code run against
its own storage — and what they install goes on moving funds after this signer
stops signing: on-chain, directly, forever. They would outlive restricted
mode, which relies on nothing the safe installed while unrestricted still
acting.

In every mode too, the agent's own safe may not be sent an `approveHash`, nor
have a transaction of its own sent inside a Multicall3 batch, at any depth. A
batch that cannot be read is refused as well. Other safes keep both calls.

One more holds in every mode in Pearl: a marketplace takes only the requests
the server's mech flow composes (`check_transaction(server_built=True)`). The
marketplaces are Connect's own table (`chains.MECH_MARKETPLACES`), so the
rule holds whether or not mech-client's configuration can be read. It, the
payment-token approve rule and the restricted-mode raw-digest refusal below
are the signer's `guardrail_extra_rules` (connect/switches.py, `extra_rules=`).

All of this is scoped to the safe itself. State granted on *other*
contracts while unrestricted — an ERC-20 allowance above all — persists until
explicitly revoked, and an unlimited approve lets its spender drain the safe
with no further signing. The floor cannot see allowances; restricted mode
does not revoke them.

Everything else is the mode. In restricted mode a call is admitted when the
address it is aimed at is whitelisted, or, for an ERC-20 `transfer` or
`approve`, when its counterparty is — the recipient or the spender
(`safe.erc20_counterparty`). The address the match was tried against is the one
the refusal names. The safe's call is held to that list through its
execTransaction, and an EOA send to the same list as itself: it is one list and
one rule, whoever sends, as the reference holds it. While the signer's
`guardrail_extra_rules` is on, raw digest signing is disabled: a digest is an
opaque hash this gate cannot inspect, and the EOA owns the safe at threshold 1,
so an attacker-chosen digest could be the hash of a safe transaction — one
signature over it and the whitelist is bypassed.
The exceptions are allowances the server registers for itself, and the agent
session can register neither. For signing, the mech flow wraps the request
id mech-client derived locally and checked against getRequestId (handed to
its pre-sign hook) into the safe's ERC-1271 SafeMessage hash, and registers
exactly that digest (allow_digest_once) before mech-client asks for the
signature.
For transactions, the same flow may pre-authorize the one deposit its 402
top-up would send — the safe paying the mech balance tracker
(allow_safe_deposit_once), shape-checked (a bare native transfer, or
deposit(uint256) with no inner value) and bounded by an amount cap. The
agent top-up arms the same native shape for the agent EOA
(allow_agent_topup_once; README, "Agent top-up"), and the staking checkpoint
arms one EOA call of checkpoint(), no value, to the staking contract Pearl
configured (allow_checkpoint_once; README, "Staking"). Every allowance is
single-use and short-lived. A live allowance is a bounded grant, not a
promise about the caller: any matching request may consume it — for the
deposit that means the agent could send the tracker payment itself, moving at
most the cap into a balance the mech flow spends — which is accepted and
audited, not prevented. A dry run (consume=False) makes that window and its
cap observable rather than only guessable, which widens the odds of hitting
it, not the grant itself.

The modes are an operator concept, not an agent one: every agent-facing
refusal names the rule it violated and that it cannot be changed from the
agent UI, but never that a mode system exists — the agent is deliberately not told there is
anything to switch.
"""

import logging
import threading
import time
from dataclasses import dataclass

from connect.chains import MECH_MARKETPLACES
from connect.config import AppConfig
from connect.safe import (
    APPROVE_HASH_SELECTOR,
    BatchUndecodable,
    CHECKPOINT_SELECTOR,
    OPERATION_CALL,
    SafeExec,
    calldata_hex,
    decode_approve,
    decode_batch,
    decode_deposit,
    decode_exec,
    erc20_counterparty,
    is_exec_transaction,
)
from connect.settings import MODE_RESTRICTED, SettingsStore, token_approve_targets
from connect.signer_errors import cause_of
from connect.texts import (
    GUARD_BATCH_UNDECODABLE,
    GUARD_NO_APPROVE_HASH,
    GUARD_NO_DELEGATECALL,
    GUARD_NO_SELF_CALL,
    GUARD_NO_WRAPPED_SAFE_CALL,
    GUARD_RAW_DIGEST,
    GUARD_UNDECODABLE,
    GuardText,
    guard_marketplace,
    guard_not_allowed,
    guard_payment_token_approve,
)

logger = logging.getLogger("agent")


class GuardError(Exception):
    """A transaction or signing request denied by the guardrail (`texts.GuardText`)."""

    def __init__(self, text: GuardText) -> None:
        """Hold the refusal."""
        super().__init__(text)
        self.text = text  # the refusal as Connect worded it


# How long a registered allowance stays consumable. Arming must happen before
# the request leaves: mech-client swallows the 402 -> deposit -> retry cycle
# internally, so the guard cannot arm on the 402 itself. Between arm and
# deposit sit an IPFS metadata pin, the mech's HTTP round trip and the
# deposit's own compose-and-sign — 90s covers that worst case; past it, only
# an entry from a flow that failed in between stays live, and dies here.
ALLOWANCE_TTL = 90.0


@dataclass(frozen=True)
class _DepositAllowance:
    """One pre-authorized safe payment, capped and typed.

    `tracker` is a mech balance tracker, or the agent EOA for its top-up.

    `is_token` picks the shape: a `deposit(uint256 amount)` call with no
    inner value (amount capped), or a bare native transfer (inner value
    capped).
    """

    chain: str
    tracker: str  # lowercase
    is_token: bool
    amount_cap: int
    expires: float


# the handle allow_safe_deposit_once returns, for revoke_safe_deposit
DepositGrant = _DepositAllowance


def checked_exec(chain: str, to: str, data: str) -> SafeExec:
    """Decode an execTransaction and enforce the floor's rules on it, or refuse it."""
    try:
        exec_call = decode_exec(data, chain=chain, to=to)
    except ValueError as e:
        raise GuardError(GUARD_UNDECODABLE) from e
    if exec_call.operation != OPERATION_CALL:
        raise GuardError(GUARD_NO_DELEGATECALL)
    if exec_call.to.lower() == to.lower():
        raise GuardError(GUARD_NO_SELF_CALL)
    return exec_call


def _is_approve_hash(data: str) -> bool:
    """Whether calldata calls a safe's approveHash."""
    return calldata_hex(data).startswith(APPROVE_HASH_SELECTOR)


def _check_batch(chain: str, to: str, data: str, *, safe: str) -> None:
    """Refuse a Multicall3 batch that carries a transaction of `safe`, at any depth."""
    pending = [(to, data)]
    while pending:
        target, calldata = pending.pop()
        try:
            calls = decode_batch(target, calldata)
        except BatchUndecodable as e:
            logger.warning(
                "%s on %s (%d bytes): %s",
                e,
                chain,
                len(calldata_hex(calldata)) // 2,
                cause_of(e.__cause__ or e),
            )
            raise GuardError(GUARD_BATCH_UNDECODABLE) from e
        for call in calls or ():
            if call.to.lower() == safe.lower() and (
                is_exec_transaction(call.data) or _is_approve_hash(call.data)
            ):
                raise GuardError(GUARD_NO_WRAPPED_SAFE_CALL)
            pending.append((call.to, call.data))


def floor(  # pylint: disable=too-many-arguments
    chain: str,
    to: str,
    data: str,
    *,
    safe: str | None,
    server_built: bool,
    extra_rules: bool,
) -> SafeExec | None:
    """Enforce the floor.

    `safe` is the agent's own safe on this chain, None when it has none.
    `extra_rules`: the signer's `guardrail_extra_rules`.
    """
    chain = chain.lower()
    exec_call = checked_exec(chain, to, data) if is_exec_transaction(data) else None
    if extra_rules and not server_built:
        called = {to.lower()} | ({exec_call.to.lower()} if exec_call else set())
        marketplaces = sorted(called & MECH_MARKETPLACES.get(chain, frozenset()))
        if marketplaces:
            raise GuardError(guard_marketplace(marketplaces[0], chain))
    if safe:
        if to.lower() == safe.lower() and _is_approve_hash(data):
            raise GuardError(GUARD_NO_APPROVE_HASH)
        _check_batch(chain, to, data, safe=safe)
        if exec_call is not None:
            _check_batch(chain, exec_call.to, exec_call.data, safe=safe)
    return exec_call


class Guard:
    """Mode/whitelist enforcement backed by the tamper-evident settings store."""

    def __init__(
        self, store: SettingsStore, config: AppConfig, *, agent_signer: str
    ) -> None:
        """Initialize; `agent_signer` is the address of the key that signs."""
        self._store = store
        self._config = config
        self._agent_signer = agent_signer.lower()
        self._allowance_lock = threading.Lock()
        # digest -> monotonic expiry; entries are consumed by check_sign_digest
        self._allowed_digests: dict[bytes, float] = {}
        # pre-authorized deposits; entries are consumed by check_transaction
        self._deposit_allowances: list[_DepositAllowance] = []
        # (chain, staking contract), both lowercase -> monotonic expiry
        self._checkpoint_allowances: dict[tuple[str, str], float] = {}

    def mode(self) -> str:
        """Return the currently enforced mode."""
        return self._store.protected().mode

    def allow_digest_once(self, digest: bytes) -> None:
        """Permit one restricted-mode signature over a server-derived digest.

        Server-side callers only (the mech flow): no MCP tool or HTTP route
        reaches this, so the agent session cannot launder an arbitrary hash
        into an allowance. The caller vouches that it computed the digest
        itself from validated inputs — see the module docstring for why that
        is the entire security argument.
        """
        with self._allowance_lock:
            self._purge_expired()
            self._allowed_digests[bytes(digest)] = time.monotonic() + ALLOWANCE_TTL

    def allow_safe_deposit_once(
        self, *, chain: str, tracker: str, amount_cap: int, is_token: bool
    ) -> "DepositGrant":
        """Permit one restricted-mode safe payment to a mech balance tracker.

        Server-side callers only (the mech flow, arming a request's possible
        402 top-up). The tracker address comes from the pinned mech-client's
        own constants and the cap from the same bound mech-client enforces on
        the deposit it would send, so the allowance never widens what the
        flow could already do — it only lets the guard recognize it.
        """
        with self._allowance_lock:
            self._purge_expired()
            # one entry per grant: concurrent requests to one tracker each
            # keep their own, so withdrawing one leaves the others
            grant = _DepositAllowance(
                chain=chain.lower(),
                tracker=tracker.lower(),
                is_token=is_token,
                amount_cap=amount_cap,
                expires=time.monotonic() + ALLOWANCE_TTL,
            )
            self._deposit_allowances.append(grant)
            return grant

    def allow_agent_topup_once(self, *, chain: str, amount_cap: int) -> None:
        """Permit one restricted-mode native transfer from the safe to the agent EOA.

        The recipient is always the signer's own address, so the allowance
        only moves funds between the two accounts this key already controls.
        It replaces any earlier one on the chain, which a failed top-up left.
        """
        with self._allowance_lock:
            self._deposit_allowances = [
                a
                for a in self._deposit_allowances
                if (a.chain, a.tracker) != (chain.lower(), self._agent_signer)
            ]
        self.allow_safe_deposit_once(
            chain=chain,
            tracker=self._agent_signer,
            amount_cap=amount_cap,
            is_token=False,
        )

    def allow_checkpoint_once(self, *, chain: str, staking_contract: str) -> None:
        """Permit one restricted-mode checkpoint() by the agent EOA, replacing any earlier one."""
        with self._allowance_lock:
            self._purge_expired()
            self._checkpoint_allowances[(chain.lower(), staking_contract.lower())] = (
                time.monotonic() + ALLOWANCE_TTL
            )

    def revoke_checkpoint(self, *, chain: str, staking_contract: str) -> None:
        """Withdraw an unused checkpoint allowance; a no-op once used or expired."""
        with self._allowance_lock:
            self._checkpoint_allowances.pop(
                (chain.lower(), staking_contract.lower()), None
            )

    def revoke_digest(self, digest: bytes) -> None:
        """Withdraw a digest allowance before use; a no-op once used or expired.

        For a server-side flow that armed one and then ended without sending:
        left in place, it would outlive the request for its TTL.
        """
        with self._allowance_lock:
            self._allowed_digests.pop(bytes(digest), None)

    def revoke_safe_deposit(self, grant: "DepositGrant") -> None:
        """Withdraw one unused safe payment allowance: the one `grant` names.

        `grant` is what allow_safe_deposit_once returned, so a flow withdraws
        only its own: another request's allowance of the same shape stands. A
        no-op once it was used, expired or replaced.
        """
        with self._allowance_lock:
            self._deposit_allowances = [
                a for a in self._deposit_allowances if a is not grant
            ]

    def _purge_expired(self) -> None:
        """Drop expired allowances — loudly; the caller holds the allowance lock.

        An allowance that dies unconsumed means a flow failed between arm
        and use, and the next matching request is refused with the generic
        policy message — these log lines are what tell the two apart.
        """
        now = time.monotonic()
        for digest, expiry in list(self._allowed_digests.items()):
            if expiry <= now:
                logger.warning("digest allowance 0x%s expired unconsumed", digest.hex())
                del self._allowed_digests[digest]
        for allowance in self._deposit_allowances:
            if allowance.expires <= now:
                logger.warning(
                    "safe payment allowance to %s on %s expired unconsumed",
                    allowance.tracker,
                    allowance.chain,
                )
        self._deposit_allowances = [
            a for a in self._deposit_allowances if a.expires > now
        ]
        for (chain, contract), expiry in list(self._checkpoint_allowances.items()):
            if expiry <= now:
                logger.warning(
                    "checkpoint allowance to %s on %s expired unconsumed",
                    contract,
                    chain,
                )
                del self._checkpoint_allowances[(chain, contract)]

    def check_sign_digest(self, digest: bytes, *, extra_rules: bool) -> None:
        """Raise unless this digest may be signed; consumes its allowance.

        Unrestricted mode signs anything, and so does restricted mode without
        `extra_rules` (connect/switches.py). With them, restricted mode signs
        only a digest previously registered via allow_digest_once, exactly
        once — the pop makes a replayed request for the same signature a
        refusal, not a second signature.
        """
        if not extra_rules or self._store.protected().mode != MODE_RESTRICTED:
            return
        with self._allowance_lock:
            self._purge_expired()
            if self._allowed_digests.pop(bytes(digest), None) is not None:
                return
        raise GuardError(GUARD_RAW_DIGEST)

    def check_transaction(  # pylint: disable=too-many-arguments
        self,
        chain: str,
        to: str,
        value: int,
        data: str,
        *,
        consume: bool = True,
        server_built: bool = False,
        extra_rules: bool,
        via_safe: bool,
    ) -> None:
        """Raise unless the EOA transaction is allowed.

        The floor is checked first and holds in every mode; the rest is the
        mode. Decoding happens once, here, so both answer the same bytes.
        `consume=False` answers without spending a single-use allowance, so
        asking whether a call would pass cannot break the call that follows.
        `server_built` marks a transaction the server composed itself (the
        signer's SERVER_BUILT), the only kind that may call the marketplace
        while `extra_rules` is on.
        `via_safe` marks the signer's own `send_via_safe` wrap. It and
        `server_built` are the two the server composed itself, and the
        whitelist is then about the safe's inner call; for any other EOA send
        it is about this transaction itself, whose execTransaction, if any,
        the agent composed and whose inner call therefore proves nothing.
        `extra_rules`: the signer's `guardrail_extra_rules` (connect/switches.py).
        """
        chain = chain.lower()
        calldata = calldata_hex(data)
        exec_call = floor(
            chain,
            to,
            calldata,
            safe=self._config.safe_address(chain),
            server_built=server_built,
            extra_rules=extra_rules,
        )
        if self._store.protected().mode == MODE_RESTRICTED:
            self._check_restricted(
                chain,
                to=to,
                calldata=calldata,
                exec_call=exec_call if via_safe or server_built else None,
                consume=consume,
                server_built=server_built,
                extra_rules=extra_rules,
                value=value,
            )

    def _check_restricted(  # pylint: disable=too-many-arguments
        self,
        chain: str,
        *,
        to: str,
        value: int,
        calldata: str,
        exec_call: "SafeExec | None",
        consume: bool,
        server_built: bool,
        extra_rules: bool,
    ) -> None:
        """Restricted mode: one whitelist, for the safe's call and the EOA's alike.

        `exec_call` is the safe's own call when the signer wrapped it, and
        None for an EOA send, which is held to the list as itself. The
        exceptions are the server's own allowances, each its exact call.
        """
        if (
            server_built
            and exec_call is None
            and self._consume_checkpoint_allowance(
                chain, to=to, value=value, calldata=calldata, consume=consume
            )
        ):
            return
        target = exec_call.to if exec_call is not None else to
        data = exec_call.data if exec_call is not None else calldata
        tracker = (
            token_approve_targets(chain).get(target.lower()) if extra_rules else None
        )
        if tracker is not None:
            # a mech payment token: the safe may only approve it for the tracker,
            # never transfer or anything else (an address-level whitelist entry
            # would allow those; a token-paid mech needs just this approve)
            spender = decode_approve(data)
            if spender is None or spender.lower() != tracker:
                raise GuardError(guard_payment_token_approve(tracker, target))
            return
        # the party the call is aimed at: an ERC-20 transfer's recipient or an
        # approve's spender, else the target itself. Either side being listed
        # admits the call, and the refusal names the one it was tried against.
        matched = erc20_counterparty(data) or target
        listed = self._store.protected().whitelist.get(chain, ())
        if matched.lower() in listed or target.lower() in listed:
            return
        if exec_call is not None and self._consume_deposit_allowance(
            chain, exec_call, consume=consume
        ):
            return
        raise GuardError(guard_not_allowed(matched, chain))

    def _consume_checkpoint_allowance(  # pylint: disable=too-many-arguments
        self, chain: str, *, to: str, value: int, calldata: str, consume: bool
    ) -> bool:
        """Consume the chain's checkpoint allowance if this EOA call is exactly it."""
        if value != 0 or calldata != CHECKPOINT_SELECTOR:
            return False
        key = (chain, to.lower())
        with self._allowance_lock:
            self._purge_expired()
            if key not in self._checkpoint_allowances:
                return False
            if consume:
                del self._checkpoint_allowances[key]
            return True

    def _consume_deposit_allowance(
        self, chain: str, exec_call: "SafeExec", *, consume: bool
    ) -> bool:
        """Consume a deposit allowance this safe call matches, if any.

        A non-matching call consumes nothing: an over-cap or wrong-shape
        transaction is refused while the allowance stays live for the
        compliant deposit the flow will actually send.
        """
        with self._allowance_lock:
            self._purge_expired()
            for index, allowance in enumerate(self._deposit_allowances):
                if allowance.chain != chain:
                    continue
                if allowance.tracker != exec_call.to.lower():
                    continue
                if allowance.is_token:
                    amount = decode_deposit(exec_call.data)
                    matches = (
                        amount is not None
                        and amount <= allowance.amount_cap
                        and exec_call.value == 0
                    )
                else:
                    matches = (
                        exec_call.data == "0x"
                        and exec_call.value <= allowance.amount_cap
                    )
                if matches:
                    if consume:
                        del self._deposit_allowances[index]
                    return True
        return False
