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

"""Where the asset diff comes from: one `eth_simulateV1`, or a traced fork.

The two sources are the `diff_source` switch's positions (S17). The shape they
answer is identical (`AssetDiff`, B10); only what each can see differs, which
the README's "Intent gate" states. Split out of `connect/intent.py` for
pylint's line limit; `from connect.intent import simulate` still resolves.
"""

import typing as t

from connect.chain_read import SYMBOL_SELECTOR, decode_symbol, selector_of
from connect.chains import NATIVE_ERC20_FACES as _FACES
from connect.safe import ZERO_ADDRESS
from connect.switches import DiffSource

TokenKey = str  # an ERC-20 address, lower-case, or "native"
NATIVE = "native"
MAX_UINT256 = 2**256 - 1
# traceTransfers reports native value as Transfer logs from this address
NATIVE_LOG_ADDRESS = "0x" + "ee" * 20
# a native transfer simulated beside every call, whose log proves the RPC
# honoured traceTransfers: without it no call's native moves can be seen
TRACE_CANARY_FROM = "0x" + "00" * 18 + "c0de"
TRACE_CANARY_TO = "0x" + "00" * 18 + "c0df"
TRACE_CANARY_VALUE = 1
# mapRequesterBalances(address), a mech balance tracker's prepaid balance of a
# requester (the pinned mech-client's tracker ABIs); read before and after the
# call in the same simulated block, from this address
REQUESTER_BALANCE_SELECTOR = "0x6aeeffa8"
# balanceOf(address), the one read `trace` takes a token's delta from
BALANCE_OF_SELECTOR = selector_of("balanceOf(address)")
PREPAID_READER = "0x" + "00" * 18 + "c0e0"

TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
APPROVAL = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
APPROVAL_FOR_ALL = "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31"
# Permit2 (the same address on every chain) grants allowances of its own:
# Approval(owner, token, spender, amount, expiration) from approve(), and
# Permit(owner, token, spender, amount, expiration, nonce) from a signed permit
PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3"
PERMIT2_APPROVAL = "0xda9fa7c1b00402c17d0161b249b1ab8bbec047c5a52207b9c112deffd817036b"
PERMIT2_PERMIT = "0xc6a377bfc4eb120024a8ac08eef205be16b817020812c73223e81d1bdb9708ec"
MAX_UINT160 = 2**160 - 1
TRANSFER_SINGLE = "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62"
TRANSFER_BATCH = "0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb"
DEPOSIT = "0xe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c"
WITHDRAWAL = "0x7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b65"
# an EIP-7702 delegated EOA's code: this prefix and the 20-byte delegate
EIP7702_DELEGATION_PREFIX = bytes.fromhex("ef0100")
EIP7702_DELEGATION_LENGTH = 23

# native ERC-20 faces (Celo's CELO): their Transfer logs are native moves
NATIVE_ERC20_FACES = frozenset(_FACES.values())


class AssetDiff(t.TypedDict):
    """What a simulated transaction does to the sender's assets: the reference's keys."""

    ok: bool
    revert: str | None
    native: str
    tokens: dict[str, dict[str, str]]
    recipients: list[dict[str, t.Any]]
    approvals: list[dict[str, t.Any]]
    positions: list[dict[str, str]]
    called: list[str]
    gas_used: int


class SimulationUnavailable(Exception):
    """The chain's RPC could not simulate the transaction.

    `error` is the JSON-RPC error object behind it where the caller's `rpc`
    passes it on, so a reverted call's reason reads the same whichever
    source answered it (`_inner_revert`).
    """

    def __init__(self, message: str, error: t.Any = None) -> None:
        """Initialize."""
        super().__init__(message, error)
        self.error = error

    def __str__(self) -> str:
        """Answer the message alone: the error object is for `_inner_revert`."""
        return str(self.args[0])


Rpc = t.Callable[[str, list], t.Any]


def _word(data: str, index: int) -> int:
    """Return the `index`-th 32-byte word of hex `data` as an int."""
    raw = data.removeprefix("0x")
    chunk = raw[index * 64 : (index + 1) * 64]
    return int(chunk, 16) if chunk else 0


def _topic_address(topic: str) -> str:
    return "0x" + topic.removeprefix("0x")[-40:].lower()


def _revert_reason(error: t.Any, return_data: str) -> str:
    """Decode an `Error(string)` revert, else the RPC's message, else the raw data.

    `error` is the call's error object; some RPCs answer a bare string instead,
    which is read as the message.
    """
    if not isinstance(error, t.Mapping):
        error = {"message": error} if isinstance(error, str) else {}
    data = str(error.get("data") or return_data or "0x")
    raw = data.removeprefix("0x")
    if raw.startswith("08c379a0") and len(raw) >= 8 + 128:
        try:
            length = int(raw[8 + 64 : 8 + 128], 16)
            text = bytes.fromhex(raw[8 + 128 : 8 + 128 + length * 2])
            return text.decode("utf-8", errors="replace")
        except ValueError:
            pass
    message = error.get("message")
    return str(message) if message else ("reverted" if raw == "" else "0x" + raw)


class _Simulated(t.NamedTuple):
    """What one simulation engine answers, before the prepaid falls are applied.

    `tokens` and `positions` are keyed as `_diff` keys them; `recipients` and
    `approvals` are its lists. The two engines differ only in where `native`,
    `tokens` and `called` come from — `logs` folds them out of the simulated
    logs, `trace` reads balances and the call's own frames (S17).
    """

    ok: bool
    revert: str | None
    native: int
    tokens: dict[str, int]
    recipients: list[dict]
    approvals: list[dict]
    positions: list[dict]
    called: list[str]
    gas_used: int
    falls: dict[str, int]


def simulate(  # pylint: disable=too-many-arguments
    rpc: Rpc,
    *,
    sender: str,
    to: str,
    value: int,
    data: str,
    get_code: t.Callable[[str], bytes],
    prepaid: t.Mapping[str, TokenKey] | None = None,
    source: DiffSource = "logs",
    watched: t.Sequence[str] = (),
    extra_approvals: bool = True,
) -> AssetDiff:
    """Simulate one call at head and return what it does to `sender`'s assets.

    `rpc(method, params)` returns the JSON-RPC result or raises
    SimulationUnavailable; `get_code(address)` tells an EOA from a contract.
    `prepaid` maps each mech balance tracker to the asset its balance is in:
    the sender's balance there is read before and after the call, in the
    same simulated block, and a fall is spent of that asset.
    `source` is the signer's `diff_source` (S17): `logs` reads one
    `eth_simulateV1`, `trace` runs the call on a fork and reverts it.
    `watched` names tokens whose balance `trace` reads whether or not they
    logged anything. `extra_approvals` is the signer's
    `extra_approval_detection` (S6): the approvals Connect reads and the
    reference does not.
    """
    assets = dict(prepaid or {})
    run = _traced if source == "trace" else _from_logs
    simulated = run(
        rpc,
        sender=sender,
        to=to,
        value=value,
        data=data,
        get_code=get_code,
        trackers=sorted(assets),
        watched=watched,
    )
    native, tokens = _spent_prepaid(simulated, assets)
    return AssetDiff(
        ok=simulated.ok,
        revert=simulated.revert,
        native=str(native),
        tokens={
            token: {"symbol": _symbol(rpc, token), "delta": str(delta)}
            for token, delta in sorted(tokens.items())
            if delta
        },
        recipients=simulated.recipients,
        approvals=_declarable(
            rpc, sender.lower(), simulated.approvals, extra_approvals
        ),
        positions=simulated.positions,
        called=simulated.called,
        gas_used=simulated.gas_used,
    )


def _spent_prepaid(
    simulated: "_Simulated", assets: t.Mapping[str, TokenKey]
) -> tuple[int, dict[str, int]]:
    """Return the native and token deltas with each prepaid balance's fall in them.

    A fall of the sender's prepaid mech balance is spend of that tracker's
    asset: it has no key of its own in the reference's diff (B10).
    """
    native, tokens = simulated.native, dict(simulated.tokens)
    for tracker, fall in simulated.falls.items():
        if assets[tracker] == NATIVE:
            native -= fall
        else:
            tokens[assets[tracker]] = tokens.get(assets[tracker], 0) - fall
    return native, tokens


def _from_logs(  # pylint: disable=too-many-arguments,too-many-locals
    rpc: Rpc,
    *,
    sender: str,
    to: str,
    value: int,
    data: str,
    get_code: t.Callable[[str], bytes],
    trackers: t.Sequence[str],
    watched: t.Sequence[str],
) -> _Simulated:
    """Simulate with one `eth_simulateV1` and fold the logs it answers (S17 `logs`).

    A token that moves without logging it is invisible here, and a contract
    that emitted nothing is absent from `called`; that is the coverage the
    `trace` position buys with a fork.
    """
    del watched  # nothing is read beyond what the call logs
    holder = sender.lower()
    reads = [
        {"from": PREPAID_READER, "to": tracker, "data": _balance_read(sender)}
        for tracker in trackers
    ]
    payload = {
        "blockStateCalls": [
            {
                "stateOverrides": {
                    TRACE_CANARY_FROM: {"balance": hex(TRACE_CANARY_VALUE)}
                },
                "calls": [
                    *reads,
                    {
                        "from": sender,
                        "to": to,
                        "value": hex(value),
                        "data": data or "0x",
                    },
                    {
                        "from": TRACE_CANARY_FROM,
                        "to": TRACE_CANARY_TO,
                        "value": hex(TRACE_CANARY_VALUE),
                    },
                    *reads,
                ],
            }
        ],
        "traceTransfers": True,
        "validation": False,
    }
    result = rpc("eth_simulateV1", [payload, "latest"])
    try:
        answered = list(result[0]["calls"])
        before = answered[: len(reads)]
        call, canary = answered[len(reads) : len(reads) + 2]
        after = answered[len(reads) + 2 :]
        ok = str(call.get("status", "0x0")) in ("0x1", "1")
        logs = list(call.get("logs") or [])
        canary_logs = list(canary.get("logs") or [])
    except (IndexError, KeyError, TypeError, AttributeError, ValueError) as e:
        raise SimulationUnavailable(f"unexpected eth_simulateV1 answer: {e}") from e
    try:
        falls = _prepaid_falls(list(trackers), before, after)
        fold = _diff(holder, logs, get_code)
        gas_used = int(str(call.get("gasUsed", "0x0")), 16)
        traced = (
            TRACE_CANARY_FROM,
            TRACE_CANARY_TO,
            TRACE_CANARY_VALUE,
        ) in _native_moves(canary_logs)
    except (TypeError, ValueError, AttributeError) as e:
        raise SimulationUnavailable(f"unreadable eth_simulateV1 answer: {e}") from e
    if not traced:
        # an RPC that ignores traceTransfers logs no native move at all, so a
        # call moving native internally, at any value, would look like none
        raise SimulationUnavailable(
            "the RPC did not trace a native transfer (traceTransfers), so the "
            "call's native moves cannot be checked"
        )
    if ok and value > 0:
        sent = sum(a for src, _, a in _native_moves(logs) if src == holder)
        if sent < value:
            # traced, yet short of the value sent: an answer not to trust
            raise SimulationUnavailable(
                "the RPC did not trace the call's native transfer "
                "(traceTransfers), so its native moves cannot be checked"
            )
    called = [to.lower()]
    for log in logs:
        address = str(log.get("address", "")).lower()
        if address and address != NATIVE_LOG_ADDRESS and address not in called:
            called.append(address)
    return _Simulated(
        ok=ok,
        revert=(
            None
            if ok
            else _revert_reason(call.get("error"), call.get("returnData", ""))
        ),
        native=fold["native"],
        tokens=fold["tokens"],
        recipients=fold["recipients"],
        approvals=fold["approvals"],
        positions=fold["positions"],
        called=called,
        gas_used=gas_used,
        falls=falls,
    )


# the gas a traced call is mined with: enough for anything the gate simulates,
# and a reverting call still mines so the receipt says it reverted
TRACE_GAS = 3_000_000

# the storage slot a Safe proxy keeps its singleton in
PROXY_SINGLETON_SLOT = "0x" + "0" * 64


def _fund_gas(rpc: Rpc, sender: str, value: int) -> None:
    """Give the impersonated sender the gas the traced call costs, inside the snapshot.

    The real send is the owner's `execTransaction`, so the owner pays its gas
    and the Safe holds no native for it; the traced call is the Safe's own, so
    without this the node refuses it for want of gas money. Native moves are
    read from the trace's frames, not from balances, so the grant moves no
    figure the gate reads, and the snapshot's revert takes it back.

    Only gas is given: a call moving more native than the sender holds still
    fails here, as it would on chain, rather than tracing as if it were paid.
    """
    balance = int(str(rpc("eth_getBalance", [sender, "latest"])), 16)
    gas = 2 * TRACE_GAS * int(str(rpc("eth_gasPrice", [])), 16)
    if balance < value + gas:
        rpc("anvil_setBalance", [sender, hex(balance + gas)])


def _warm(
    rpc: Rpc, sender: str, get_code: t.Callable[[str], bytes]
) -> list[dict[str, t.Any]]:
    """Return the access list that puts a Safe in the state its real send runs in.

    In `execTransaction` the Safe's singleton slot and the singleton are warm
    by the time the call runs. Called directly they are cold (EIP-2929), and a
    native payment back to the Safe with a 2,300-gas stipend, as WETH's
    `withdraw` makes, cannot pay for the proxy to load its singleton and
    delegate to it, so an unwrap that lands for real reverts in simulation.
    A sender with no code, or a slot that holds no address, needs nothing.
    """
    if not get_code(sender):
        return []
    word = str(rpc("eth_getStorageAt", [sender, PROXY_SINGLETON_SLOT, "latest"]))
    body = word[2:].rjust(64, "0").lower() if word.startswith("0x") else ""
    if len(body) != 64 or body[:24] != "0" * 24 or int(body, 16) == 0:
        return []
    return [
        {"address": sender, "storageKeys": [PROXY_SINGLETON_SLOT]},
        {"address": "0x" + body[24:], "storageKeys": []},
    ]


def _traced(  # pylint: disable=too-many-arguments,too-many-locals
    rpc: Rpc,
    *,
    sender: str,
    to: str,
    value: int,
    data: str,
    get_code: t.Callable[[str], bytes],
    trackers: t.Sequence[str],
    watched: t.Sequence[str],
) -> _Simulated:
    """Run the call on a fork, read what it moved, and revert it (S17 `trace`).

    The reference's source: a snapshot, the sender's own call mined, the
    frames of `debug_traceTransaction` for `called` and for every native move
    (so no `traceTransfers` is needed and the gas the sender paid counts for
    nothing), the balance of every token the call touched read either side of
    it, and a revert to the snapshot. It sees a token that moves without
    logging it, a token whose log understates the move, and a contract that
    emitted nothing — none of which the logs can show. It needs an RPC with
    `evm_snapshot`, `evm_revert`, account impersonation and the call tracer,
    which is why it is the test interface's position and not Pearl's.

    `watched` names tokens whose balance is read whether or not they logged.
    """
    holder = sender.lower()
    snapshot = rpc("evm_snapshot", [])
    try:
        rpc("anvil_impersonateAccount", [sender])
        _fund_gas(rpc, sender, value)
        sent: dict[str, t.Any] = {
            "from": sender,
            "to": to,
            "value": hex(value),
            "data": data or "0x",
            "gas": hex(TRACE_GAS),
        }
        if warm := _warm(rpc, sender, get_code):
            sent["accessList"] = warm
        tx_hash = rpc("eth_sendTransaction", [sent])
        receipt = rpc("eth_getTransactionReceipt", [tx_hash])
        try:
            ok = str(receipt.get("status", "0x0")) in ("0x1", "1")
            logs = list(receipt.get("logs") or [])
            gas_used = int(str(receipt.get("gasUsed", "0x0")), 16)
        except (AttributeError, TypeError, ValueError) as e:
            raise SimulationUnavailable(f"unexpected receipt: {e}") from e
        fold = _diff(holder, logs, get_code)
        called, native = _frames(rpc, tx_hash, holder, fold, get_code)
        read = sorted(
            {str(token).lower() for token in watched}
            | set(fold["tokens"])
            | {
                address
                for address in called
                if address not in (NATIVE_LOG_ADDRESS, holder)
            }
        )
        after = _balances(rpc, holder, read, trackers)
    finally:
        rpc("evm_revert", [snapshot])
    before = _balances(rpc, holder, read, trackers)
    return _Simulated(
        ok=ok,
        revert=None if ok else _inner_revert(rpc, sender, to, value, data),
        native=native,
        tokens=_deltas(before, after, read),
        recipients=fold["recipients"],
        approvals=fold["approvals"],
        positions=fold["positions"],
        called=called,
        gas_used=gas_used,
        falls={
            tracker: fall
            for tracker in trackers
            if (fall := before.prepaid[tracker] - after.prepaid[tracker]) > 0
        },
    )


def _deltas(before: "_Read", after: "_Read", tokens: t.Sequence[str]) -> dict[str, int]:
    """Return each token's balance delta; one that did not answer both sides is none."""
    moved = {}
    for token in tokens:
        was, now = before.tokens[token], after.tokens[token]
        if was is not None and now is not None:
            moved[token] = now - was
    return moved


class _Read(t.NamedTuple):
    """The balances one side of a traced call: by token, and by tracker."""

    tokens: dict[str, int | None]
    prepaid: dict[str, int]


def _balances(
    rpc: Rpc, holder: str, tokens: t.Sequence[str], trackers: t.Sequence[str]
) -> _Read:
    """Read `holder`'s balance of each token, and its prepaid balance at each tracker.

    A token whose `balanceOf` does not answer a number is None: a log emitter
    that is not an ERC-20 is not a balance that moved (the reference reads it
    the same way).
    """
    return _Read(
        tokens={token: _erc20_balance(rpc, token, holder) for token in tokens},
        prepaid={
            tracker: _read_word(rpc, tracker, _balance_read(holder)) or 0
            for tracker in trackers
        },
    )


def _erc20_balance(rpc: Rpc, token: str, holder: str) -> int | None:
    """Return `holder`'s ERC-20 balance of `token`, or None where it does not answer."""
    return _read_word(
        rpc,
        token,
        BALANCE_OF_SELECTOR + holder.lower().removeprefix("0x").rjust(64, "0"),
    )


def _read_word(rpc: Rpc, to: str, data: str) -> int | None:
    """Read one 32-byte word with eth_call, or None where the answer is not one."""
    try:
        answered = str(rpc("eth_call", [{"to": to, "data": data}, "latest"]))
    except SimulationUnavailable:
        return None
    raw = answered.removeprefix("0x")
    try:
        return int(raw[:64], 16) if len(raw) >= 64 else None
    except ValueError:
        return None


def _frames(  # pylint: disable=too-many-arguments
    rpc: Rpc,
    tx_hash: str,
    holder: str,
    fold: dict,
    get_code: t.Callable[[str], bytes],
) -> tuple[list[str], int]:
    """Return every address the call reached and `holder`'s native delta, from its frames.

    The call tracer is what makes a contract that emitted nothing visible, and
    what counts a native move the logs would need `traceTransfers` for. A
    recipient of native value joins the fold's own (token) recipients.
    """
    traced = rpc("debug_traceTransaction", [tx_hash, {"tracer": "callTracer"}])
    called: list[str] = []
    native = 0
    receivers = {entry["address"] for entry in fold["recipients"]}

    def walk(frame: t.Any) -> None:
        nonlocal native
        if not isinstance(frame, t.Mapping):
            raise SimulationUnavailable("unexpected callTracer answer")
        target = str(frame.get("to") or "").lower()
        if target and target not in called:
            called.append(target)
        # a DELEGATECALL reports its parent's value but moves none: a Safe
        # proxy paid native forwards it to its singleton this way
        delegated = str(frame.get("type") or "").upper() == "DELEGATECALL"
        moved = 0 if delegated else int(str(frame.get("value") or "0x0"), 16)
        source = str(frame.get("from") or "").lower()
        if moved and source == holder:
            native -= moved
            if target and target not in receivers and target != ZERO_ADDRESS:
                receivers.add(target)
                fold["recipients"].append(
                    {"address": target, "contract": _is_contract(get_code(target))}
                )
        if moved and target == holder:
            native += moved
        for inner in frame.get("calls") or []:
            walk(inner)

    try:
        walk(traced)
    except (TypeError, ValueError, AttributeError) as e:
        raise SimulationUnavailable(f"unreadable callTracer answer: {e}") from e
    return called, native


def _inner_revert(rpc: Rpc, sender: str, to: str, value: int, data: str) -> str:
    """Replay a reverted traced call with eth_call, for the reason it gives."""
    try:
        rpc(
            "eth_call",
            [
                {"from": sender, "to": to, "value": hex(value), "data": data or "0x"},
                "latest",
            ],
        )
    except SimulationUnavailable as e:
        return _revert_reason(e.error if e.error is not None else str(e), "0x")
    return "reverted"


def _balance_read(holder: str) -> str:
    """Return the calldata of mapRequesterBalances(holder)."""
    return REQUESTER_BALANCE_SELECTOR + holder.lower().removeprefix("0x").rjust(64, "0")


def _prepaid_falls(
    trackers: list[str], before: list[dict], after: list[dict]
) -> dict[str, int]:
    """Return how far the prepaid balance fell at each tracker, where it fell.

    A read that did not answer one whole word fails the simulation: a fall
    it hides would be a spend the gate cannot see.
    """
    if len(before) != len(trackers) or len(after) != len(trackers):
        raise SimulationUnavailable("the prepaid mech balance reads went unanswered")
    falls: dict[str, int] = {}
    for tracker, was, now in zip(trackers, before, after):
        balances = []
        for read in (was, now):
            raw = str(read.get("returnData") or "").removeprefix("0x")
            if str(read.get("status")) not in ("0x1", "1") or len(raw) != 64:
                raise SimulationUnavailable(
                    f"could not read the prepaid mech balance at {tracker}"
                )
            balances.append(int(raw, 16))
        if balances[1] < balances[0]:
            falls[tracker] = balances[0] - balances[1]
    return falls


ALLOWANCE_SELECTOR = "0xdd62ed3e"  # allowance(address,address)


def _declarable(
    rpc: Rpc, holder: str, approvals: list[dict[str, t.Any]], extra: bool
) -> list[dict[str, t.Any]]:
    """Return the approvals an intent must declare.

    `extra` is the signer's `extra_approval_detection` (S6), Connect's own
    three: a grant Permit2 logs rather than the token, an ERC-721 `Approval`
    of one id, and the filter that drops an approval which only lowers a live
    allowance. Off, the reference reads none of them — neither kind of grant
    is in the diff, and an allowance a call only lowers is an approval like
    any other.
    """
    if not extra:
        return [
            entry
            for entry in approvals
            if entry.get("via") != "permit2" and "id" not in entry
        ]
    return [
        entry for entry in approvals if not _lowers_an_allowance(rpc, holder, entry)
    ]


def _lowers_an_allowance(rpc: Rpc, holder: str, entry: dict[str, t.Any]) -> bool:
    """Whether an ERC-20 Approval only lowers what the spender already had.

    OpenZeppelin 4.x tokens emit Approval from transferFrom as they spend an
    allowance down: no new grant, so it is not one the intent must declare.
    The allowance is read at head, before the call; a read that fails keeps
    the approval, so a doubt is checked rather than waved through.
    """
    if "id" in entry or "via" in entry or entry["amount"] in ("0", "all"):
        # a revoke is skipped anyway; NFTs have no allowance; a Permit2 grant
        # is not an ERC-20 allowance, so the token's allowance() says nothing
        return False
    data = (
        ALLOWANCE_SELECTOR
        + holder.removeprefix("0x").rjust(64, "0")
        + str(entry["spender"]).removeprefix("0x").rjust(64, "0")
    )
    try:
        before = int(
            str(rpc("eth_call", [{"to": entry["token"], "data": data}, "latest"])), 16
        )
    except (SimulationUnavailable, ValueError):
        return False
    return int(entry["amount"]) <= before


def _symbol(rpc: Rpc, token: str) -> str:
    """Read an ERC-20's symbol() for the report; "" when it has none to give.

    Display only: nothing is checked against it, and a token answers what it
    likes, so a failed or odd read never fails the simulation.
    """
    try:
        raw = bytes.fromhex(
            str(
                rpc("eth_call", [{"to": token, "data": SYMBOL_SELECTOR}, "latest"])
            ).removeprefix("0x")
        )
    except (SimulationUnavailable, ValueError):
        return ""
    return decode_symbol(raw)


def _native_moves(logs: list[dict]) -> list[tuple[str, str, int]]:
    """Return native (from, to, amount) moves.

    Two sources, which never report the same move: the synthetic 0xeeee logs
    `traceTransfers` emits for native value, and the Transfer logs of a native
    ERC-20 face (a CELO.transfer emits only the face's). Checked against Celo's
    RPC: a plain send logs only the synthetic one, a face transfer only its own.
    """
    return [
        (src, dst, _word(data, 0))
        for address, src, dst, data in _erc20_transfers(logs)
        if _is_native_log(address)
    ]


def _is_native_log(address: str) -> bool:
    """Whether a `Transfer` log from `address` moves native value, not a token."""
    return address == NATIVE_LOG_ADDRESS or address in NATIVE_ERC20_FACES


def _erc20_transfers(logs: list[dict]) -> t.Iterator[tuple[str, str, str, str]]:
    """Yield (token, from, to, data) of every 3-topic `Transfer` log, lowercased."""
    for log in logs:
        topics = [str(x).lower() for x in log.get("topics") or []]
        if len(topics) == 3 and topics[0] == TRANSFER:
            yield (
                str(log.get("address", "")).lower(),
                _topic_address(topics[1]),
                _topic_address(topics[2]),
                str(log.get("data", "0x")),
            )


def _diff(  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
    holder: str, logs: list[dict], get_code: t.Callable[[str], bytes]
) -> dict:
    """Fold the simulated logs into `holder`'s balance changes and grants."""
    native = 0
    tokens: dict[str, int] = {}
    positions: dict[tuple[str, int], int] = {}
    approvals: list[dict[str, t.Any]] = []
    receivers: list[str] = []
    minted, burned = _wrapped_by_transfer(holder, logs)

    def _sent_to(receiver: str) -> None:
        if receiver not in (holder, ZERO_ADDRESS) and receiver not in receivers:
            receivers.append(receiver)

    for src, dst, amount in _native_moves(logs):
        if src == holder:
            native -= amount
            _sent_to(dst)
        if dst == holder:
            native += amount

    for address, src, dst, data in _erc20_transfers(logs):
        if _is_native_log(address):
            continue  # native moves, counted above
        amount = _word(data, 0)
        if src == holder:
            tokens[address] = tokens.get(address, 0) - amount
            _sent_to(dst)
        if dst == holder:
            tokens[address] = tokens.get(address, 0) + amount

    for log in logs:  # every other log; a 3-topic Transfer matches no branch
        address = str(log.get("address", "")).lower()
        topics = [str(x).lower() for x in log.get("topics") or []]
        if address == NATIVE_LOG_ADDRESS or not topics:
            continue
        data = str(log.get("data", "0x"))
        kind = topics[0]
        if kind == TRANSFER and len(topics) == 4:  # ERC-721
            src, dst = _topic_address(topics[1]), _topic_address(topics[2])
            key = (address, int(topics[3], 16))
            if src == holder:
                positions[key] = positions.get(key, 0) - 1
                _sent_to(dst)
            if dst == holder:
                positions[key] = positions.get(key, 0) + 1
        elif kind in (TRANSFER_SINGLE, TRANSFER_BATCH) and len(topics) == 4:
            src, dst = _topic_address(topics[2]), _topic_address(topics[3])
            for token_id, amount in _erc1155_items(kind, data):
                key = (address, token_id)
                if src == holder:
                    positions[key] = positions.get(key, 0) - amount
                    _sent_to(dst)
                if dst == holder:
                    positions[key] = positions.get(key, 0) + amount
        elif kind == DEPOSIT and len(topics) == 2:  # WETH minted to dst
            if _topic_address(topics[1]) == holder and address not in minted:
                tokens[address] = tokens.get(address, 0) + _word(data, 0)
        elif kind == WITHDRAWAL and len(topics) == 2:  # WETH burned from src
            if _topic_address(topics[1]) == holder and address not in burned:
                tokens[address] = tokens.get(address, 0) - _word(data, 0)
        elif (
            address == PERMIT2
            and kind in (PERMIT2_APPROVAL, PERMIT2_PERMIT)
            and len(topics) == 4
        ):
            # Permit2 lets the spender move the token itself: a grant of the
            # token, keyed as an ERC-20 approval of it would be
            if _topic_address(topics[1]) == holder:
                amount = _word(data, 0)
                approvals.append(
                    {
                        "token": _topic_address(topics[2]),
                        "spender": _topic_address(topics[3]),
                        "amount": str(amount),
                        "infinite": amount == MAX_UINT160,
                        "via": "permit2",
                    }
                )
        elif kind == APPROVAL and len(topics) == 4:  # ERC-721: all indexed
            if _topic_address(topics[1]) == holder:
                spender = _topic_address(topics[2])
                approvals.append(
                    {
                        "token": address,
                        "spender": spender,
                        # approving the zero address clears it: a revoke
                        "amount": "0" if spender == ZERO_ADDRESS else "1",
                        "infinite": False,
                        "id": _position_id(int(topics[3], 16)),
                    }
                )
        elif kind == APPROVAL and len(topics) == 3:
            if _topic_address(topics[1]) == holder:
                amount = _word(data, 0)
                approvals.append(
                    {
                        "token": address,
                        "spender": _topic_address(topics[2]),
                        "amount": str(amount),
                        "infinite": amount == MAX_UINT256,
                    }
                )
        elif kind == APPROVAL_FOR_ALL and len(topics) == 3:
            if _topic_address(topics[1]) == holder:
                granted = bool(_word(data, 0))  # `approved`: false takes it back
                approvals.append(
                    {
                        "token": address,
                        "spender": _topic_address(topics[2]),
                        "amount": "all" if granted else "0",
                        "infinite": granted,
                    }
                )

    recipients = [
        {"address": receiver, "contract": _is_contract(get_code(receiver))}
        for receiver in receivers
    ]
    return {
        "native": native,
        "tokens": tokens,
        "approvals": approvals,
        "recipients": recipients,
        "positions": [
            {"token": token, "id": _position_id(token_id), "delta": str(delta)}
            for (token, token_id), delta in sorted(positions.items())
            if delta
        ],
    }


def _is_contract(code: bytes) -> bool:
    """Whether code is a contract's, not an EOA's — an EIP-7702 delegation is not.

    A delegated EOA carries only a pointer to its delegate's code, and its
    key still moves what it holds: a transfer there leaves for an EOA.
    """
    delegated = len(code) == EIP7702_DELEGATION_LENGTH and code.startswith(
        EIP7702_DELEGATION_PREFIX
    )
    return bool(code) and not delegated


def _wrapped_by_transfer(holder: str, logs: list[dict]) -> tuple[set, set]:
    """Return the tokens that logged a Transfer mint to, and a burn from, `holder`.

    Solmate- and OpenZeppelin-style WETH log both Transfer and Deposit (or
    Withdrawal) for one wrap; the Transfer is counted, so that Deposit is not.
    """
    minted: set[str] = set()
    burned: set[str] = set()
    for address, src, dst, _ in _erc20_transfers(logs):
        if src == ZERO_ADDRESS and dst == holder:
            minted.add(address)
        if src == holder and dst == ZERO_ADDRESS:
            burned.add(address)
    return minted, burned


def _position_id(token_id: int) -> str:
    """Return an NFT or ERC-1155 id as the reference writes it: lower-case hex."""
    return hex(token_id)


def _erc1155_items(kind: str, data: str) -> list[tuple[int, int]]:
    """Return (id, amount) pairs of a TransferSingle or TransferBatch."""
    if kind == TRANSFER_SINGLE:
        return [(_word(data, 0), _word(data, 1))]
    words = len(data.removeprefix("0x")) // 64
    ids_at, amounts_at = _word(data, 0) // 32, _word(data, 1) // 32
    count = _word(data, ids_at)
    # the contract controls these words: an array longer than the data is a
    # malformed log, and must not make the gate loop over it
    if (
        count != _word(data, amounts_at)
        or ids_at + 1 + count > words
        or amounts_at + 1 + count > words
    ):
        raise SimulationUnavailable("malformed TransferBatch log in the simulation")
    return [
        (_word(data, ids_at + 1 + i), _word(data, amounts_at + 1 + i))
        for i in range(count)
    ]
