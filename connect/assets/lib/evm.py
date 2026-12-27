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

"""Chain access and primitives: the signer's web3, calls, decimals, ERC-20."""

import contextlib
import json
import math
import secrets
import sys
import time
import typing as t
import uuid
from decimal import Decimal
from pathlib import Path

from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from eth_utils import keccak, to_checksum_address
from web3 import Web3
from web3.exceptions import Web3Exception, Web3RPCError

_PEARL_SCRIPTS = (
    Path(__file__).resolve().parents[1] / "skills" / "pearl-connect" / "scripts"
)
sys.path.insert(0, str(_PEARL_SCRIPTS))
try:
    from signer_client import (  # noqa: E402  pylint: disable=wrong-import-position
        FeedField,
        MAY_HAVE_BROADCAST,
        REFUSED_BEFORE_SIGNING,
        REVERTED_BEFORE_SIGNING,
        REVERTED_ON_CHAIN,
        SendOutcome,
        SignerRequestError,
        TradeTitle,
        connect,
        find_workspace,
        send_outcome,
        session_folder,
    )
except ModuleNotFoundError as exc:  # pragma: no cover - install-shape guard
    if exc.name != "signer_client":
        raise
    raise ImportError(
        "the shared skill modules need the sibling pearl-connect skill; expected "
        f"signer_client.py under {_PEARL_SCRIPTS}"
    ) from exc


NATIVE = "0x0000000000000000000000000000000000000000"
NATIVE_DECIMALS = 18
# every receipt wait of one command together: an agent harness may stop a
# command at 120 s, so a slow receipt ends the command with its hash printed
# and a "receipt pending" line instead (`send_calls`)
RECEIPT_TIMEOUT_S = 100
RECEIPT_POLL_S = 2.0
# the shortest wait, even once the budget is spent: three receipt reads
RECEIPT_MIN_WAIT_S = 6.0
# when this command started, as near as a module can tell, moved later by
# the time spent outside the budget (`outside_budget`: a send waiting on the
# user's approval). Set once at import, so it assumes one command per
# process, as each skill script is; a long-lived process importing this
# would share one budget across commands
_STARTED = time.monotonic()
MAX_SLIPPAGE = 5.0
DEFAULT_MAX_IMPACT_BPS = 500.0
MAX_IMPACT_CEILING_BPS = 2000.0
LOG_BACKOFF_CAP_S = 5.0
MULTICALL3 = to_checksum_address("0xcA11bde05977b3631167028862bE2a173976CA11")
# two JSON lines per send, in the workspace: a `sending` line with the request
# id before it is sent, a `sent` line with the hash once the signer answers
# (`send_calls`)
SENT_LOG = "pearl-connect.sends.jsonl"


class Call(t.TypedDict):
    """One call the safe makes; `intent` is what it may do ("Intents" in SKILL.md)."""

    to: str
    data: str
    what: str
    value: t.NotRequired[int]
    intent: t.NotRequired[dict]


def intent_token(token: str) -> str:
    """Return the key an intent uses for a token: "native", or its address."""
    return "native" if is_native(token) else token.lower()


class SwapError(RuntimeError):
    """A trade could not be quoted, built or verified."""


def selector(signature: str) -> bytes:
    """First four bytes of the keccak hash of a function signature."""
    return keccak(text=signature)[:4]


SEL_BALANCE_OF = selector("balanceOf(address)")
SEL_DECIMALS = selector("decimals()")
SEL_ERC20_APPROVE = selector("approve(address,uint256)")
SEL_WETH_DEPOSIT = selector("deposit()")
SEL_WETH_WITHDRAW = selector("withdraw(uint256)")
SEL_NAME = selector("name()")
SEL_SYMBOL = selector("symbol()")
SEL_AGGREGATE3 = selector("aggregate3((address,bool,bytes)[])")
# the calls this module builds, which a dry run names with their arguments
_DECODABLE: dict[bytes, tuple[str, list[tuple[str, str]]]] = {
    SEL_ERC20_APPROVE: ("approve", [("spender", "address"), ("amount", "uint256")]),
    SEL_WETH_DEPOSIT: ("deposit", []),
    SEL_WETH_WITHDRAW: ("withdraw", [("amount", "uint256")]),
}


def read_web3(chain: str, public_rpc: str) -> tuple[Web3, t.Optional[str]]:
    """Return a web3 for reads and the safe: the signer's, else ``public_rpc`` and None."""
    try:
        w3, signer = connect(chain)
        return w3, signer.chain_info(chain).get("safe")
    except (OSError, RuntimeError, KeyError, ValueError) as exc:
        print(
            f"NOTE: no pearl-connect signer here ({type(exc).__name__}: {exc}); "
            f"reading from {public_rpc}",
            file=sys.stderr,
        )
        w3 = Web3(Web3.HTTPProvider(public_rpc, request_kwargs={"timeout": 30}))
        return w3, None


def encode_call(sel: bytes, types: list[str], args: list[t.Any]) -> bytes:
    """Selector followed by ABI-encoded arguments."""
    return sel + abi_encode(types, args)


def abi_tuple(record: type[tuple[t.Any, ...]]) -> str:
    """Return a record's ABI tuple type, read from its field annotations."""
    hints = t.get_type_hints(record, include_extras=True)
    return "(" + ",".join(hints[name].__metadata__[0] for name in hints) + ")"


def parse_bytes32(text: t.Optional[str], flag: str) -> bytes:
    """Return the 32 bytes a flag gave as 0x-hex, or fresh random ones without it.

    Raises:
        SwapError: when the text is not 0x followed by 32 bytes of hex.
    """
    if text is None:
        return secrets.token_bytes(32)
    digits = text.removeprefix("0x")
    if not text.startswith("0x") or len(digits) != 64:
        raise SwapError(f"{flag} must be 0x and 64 hex digits, got {text!r}")
    try:
        return bytes.fromhex(digits)
    except ValueError as exc:
        raise SwapError(f"{flag} is not hex: {text!r}") from exc


def check_slippage(slippage: float) -> None:
    """Refuse a slippage percentage outside 0..MAX_SLIPPAGE.

    Raises:
        SwapError: when the slippage is out of range.
    """
    if not 0 <= slippage <= MAX_SLIPPAGE:
        raise SwapError(
            f"slippage of {slippage}% is outside 0..{MAX_SLIPPAGE}%; a floor "
            f"that loose is not slippage protection"
        )


def check_impact_limit(max_impact_bps: float) -> None:
    """Refuse a price-impact limit that would turn the protection off.

    Raises:
        SwapError: when the limit is outside 0..MAX_IMPACT_CEILING_BPS.
    """
    if not 0 < max_impact_bps <= MAX_IMPACT_CEILING_BPS:
        raise SwapError(
            f"a {max_impact_bps} bps price-impact limit is outside "
            f"0..{MAX_IMPACT_CEILING_BPS}"
        )


def apply_slippage(amount: int, slippage: float) -> int:
    """Return the floor a slippage percentage leaves of an amount, rounded down."""
    return int(amount * (1 - Decimal(str(slippage)) / 100))


def _decoded_call(data: str) -> t.Optional[str]:
    """Name a call this module builds and its arguments, from its calldata; else None."""
    try:
        raw = bytes.fromhex(data.removeprefix("0x"))
        known = _DECODABLE.get(raw[:4])
        if known is None:
            return None
        name, fields = known
        values = abi_decode([kind for _, kind in fields], raw[4:])
    except Exception:  # pylint: disable=broad-except
        return None
    shown = ", ".join(f"{field}={value}" for (field, _), value in zip(fields, values))
    return f"{name}({shown})"


def print_dry_run(calls: list[Call]) -> None:
    """Print each call a dry run would have sent: in full, then what it decodes to.

    The calldata is printed whole, so it can be checked or replayed as is;
    a call this module builds is also named with its arguments, and every
    call's intent (what the signer will hold it to) is printed beside it.
    """
    for call in calls:
        print(f"dry-run {call['what']}:")
        print(f"  to={call['to']}")
        print(f"  value={call.get('value') or 0}")
        print(f"  data={call['data']}")
        decoded = _decoded_call(call["data"])
        if decoded is not None:
            print(f"  call={decoded}")
        if "intent" in call:
            print(f"  intent={json.dumps(call['intent'], sort_keys=True)}")


def is_native(token: str) -> bool:
    """Whether this address stands for the chain's native coin."""
    return int(token, 16) == 0


def check_fields(kind: str, checks: dict[str, tuple[t.Any, t.Any]]) -> None:
    """Raise unless every decoded field is the one that was planned.

    Raises:
        SwapError: on the first field that disagrees.
    """
    for field, (got, want) in checks.items():
        if got != want:
            raise SwapError(f"{kind} {field} is {got!r}, expected {want!r}")


def call_int(w3: Web3, to: str, data: bytes) -> int:
    """One eth_call whose single return word is read as an unsigned integer.

    Raises:
        SwapError: when the call returns nothing; "the node said nothing" and
            "the contract said zero" are different answers.
    """
    raw = bytes(w3.eth.call({"to": to_checksum_address(to), "data": data}))
    if len(raw) < 32:
        raise SwapError(
            f"{to} returned {len(raw)} bytes, expected at least 32; it may not "
            f"be a contract here"
        )
    return int.from_bytes(raw[:32], "big")


def call_types(w3: Web3, to: str, data: bytes, types: list[str]) -> tuple:
    """One eth_call whose return data is ABI-decoded as ``types``.

    Raises:
        SwapError: when the call returns less than the types need or the return
            does not decode.
    """
    raw = bytes(w3.eth.call({"to": to_checksum_address(to), "data": data}))
    if len(raw) < 32 * len(types):
        raise SwapError(
            f"{to} returned {len(raw)} bytes, expected at least "
            f"{32 * len(types)}; it may not be a contract here"
        )
    try:
        return tuple(abi_decode(types, raw))
    except Exception as exc:  # pylint: disable=broad-except
        raise SwapError(f"{to} returned data that is not {types}: {exc}") from exc


def call_address(w3: Web3, to: str, data: bytes) -> t.Optional[str]:
    """One eth_call returning an address, or None when it answers the zero one."""
    value = call_int(w3, to, data)
    return to_checksum_address(f"0x{value:040x}") if value else None


def call_string(w3: Web3, to: str, data: bytes) -> str:
    """One eth_call whose return is an ABI string.

    Raises:
        SwapError: when the answer does not decode as a string.
    """
    value: str = call_types(w3, to, data, ["string"])[0]
    return value


def _decode_text(raw: bytes) -> t.Optional[str]:
    """Decode an ABI string or a legacy NUL-padded bytes32 one, else None."""
    try:
        text: str = abi_decode(["string"], raw)[0]
        return text
    except Exception:  # pylint: disable=broad-except
        if len(raw) != 32:
            return None
    try:
        return raw.rstrip(b"\0").decode()
    except UnicodeDecodeError:
        return None


def decode_string_result(ok: bool, raw: bytes, what: str) -> str:
    """Decode an aggregate3 string result; empty when it reverted or is unreadable."""
    text = _decode_text(raw) if ok else ""
    if text is None:
        print(f"NOTE: {what} did not decode; recorded as empty", file=sys.stderr)
        return ""
    return text


def multicall(
    w3: Web3, calls: list[tuple[str, bytes]]
) -> tuple[tuple[bool, bytes], ...]:
    """Make (target, calldata) calls through Multicall3, each allowed to fail.

    Raises:
        SwapError: when Multicall3 answers a different number of results.
    """
    batch = [(target, True, data) for target, data in calls]
    data = encode_call(SEL_AGGREGATE3, ["(address,bool,bytes)[]"], [batch])
    results: tuple[tuple[bool, bytes], ...] = call_types(
        w3, MULTICALL3, data, ["(bool,bytes)[]"]
    )[0]
    if len(results) != len(calls):
        raise SwapError(
            f"Multicall3 answered {len(results)} results for {len(calls)} calls"
        )
    return results


def describe_revert(data: t.Any, errors: t.Mapping[bytes, str]) -> str:
    """Name a revert from its data by selector, or return the data verbatim."""
    if not isinstance(data, str) or not data.startswith("0x"):
        return str(data)
    try:
        raw = bytes.fromhex(data[2:])
        signature = errors[raw[:4]]
        name, _, types = signature[:-1].partition("(")
        args = abi_decode(types.split(","), raw[4:]) if types else ()
    except Exception:  # pylint: disable=broad-except
        return data
    shown = ", ".join("0x" + a.hex() if isinstance(a, bytes) else str(a) for a in args)
    return f"{name}({shown})"


def simulate_calls(
    w3: Web3, calls: list[Call], sender: str, errors: t.Mapping[bytes, str]
) -> list[bytes]:
    """Dry-run calls in sequence as ``sender`` and return each one's raw return data.

    Raises:
        SwapError: when a call would revert, naming the error, or the calls
            cannot be simulated.
    """
    batch = [
        {
            "from": to_checksum_address(sender),
            "to": to_checksum_address(call["to"]),
            "data": call["data"],
            "value": hex(call.get("value", 0)),
        }
        for call in calls
    ]
    whats = ", ".join(call["what"] for call in calls)
    try:
        blocks = w3.manager.request_blocking(
            "eth_simulateV1", [{"blockStateCalls": [{"calls": batch}]}, "latest"]
        )
        results = [
            (int(r["status"], 16), r.get("error"), bytes.fromhex(r["returnData"][2:]))
            for r in blocks[0]["calls"]
        ]
    except Web3Exception as exc:
        raise SwapError(f"{whats} could not be simulated: {exc}") from exc
    except (LookupError, TypeError, ValueError) as exc:
        raise SwapError(f"the simulation of {whats} answered {exc!r}") from exc
    if len(results) != len(calls):
        raise SwapError(
            f"the simulation answered {len(results)} results for {len(calls)} calls"
        )
    for call, (status, error, _) in zip(calls, results):
        if status != 1:
            error = error or {}
            reason = describe_revert(error.get("data") or error.get("message"), errors)
            raise SwapError(f"{call['what']} would revert: {reason}")
    return [raw for _, _, raw in results]


def get_logs(
    w3: Web3, query: t.Any, hint: str, retries: int, pause: float
) -> list[t.Any]:
    """One eth_getLogs, pausing first and backing off (doubling, capped) if throttled.

    Raises:
        Web3RPCError: as the node raised it, so a caller can shrink the span.
        SwapError: when the RPC keeps throttling (ending with ``hint``) or
            fails outright.
    """
    for attempt in range(retries + 1):
        time.sleep(min(pause * 2**attempt, LOG_BACKOFF_CAP_S))
        try:
            return list(w3.eth.get_logs(query))
        except Web3RPCError:
            raise
        except Exception as exc:  # pylint: disable=broad-except
            if getattr(getattr(exc, "response", None), "status_code", None) != 429:
                raise SwapError(f"the RPC failed a log query ({exc})") from exc
    raise SwapError(f"the RPC keeps throttling log queries; {hint}")


def scan_logs(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    fetch: t.Callable[[int, int], list[t.Any]],
    first: int,
    last: int,
    forward: bool,
    budget: list[int],
    on_chunk: t.Callable[[list[t.Any], int, int], None],
    chunk: int,
    min_chunk: int,
) -> None:
    """Fetch [first, last] in chunks, halving refused ones, each fetch spending budget.

    Raises:
        SwapError: when even a ``min_chunk`` span is refused.
    """
    while first <= last and budget[0] > 0:
        if forward:
            lo, hi = first, min(last, first + chunk - 1)
        else:
            lo, hi = max(first, last - chunk + 1), last
        budget[0] -= 1
        try:
            logs = fetch(lo, hi)
        except Web3RPCError as exc:
            if chunk <= min_chunk:
                raise SwapError(
                    f"the RPC refuses even {chunk}-block log queries ({exc})"
                ) from exc
            chunk //= 2
            continue
        on_chunk(logs, lo, hi)
        if forward:
            first = hi + 1
        else:
            last = lo - 1


def token_decimals(w3: Web3, token: str) -> int:
    """Decimals read from the token, never assumed.

    Raises:
        SwapError: when the token reports implausible decimals.
    """
    if is_native(token):
        return NATIVE_DECIMALS
    # a token's decimals never change, so one read per client and token: a
    # quote reads both sides' several times. Kept on the client itself, so
    # the cache lives exactly as long as the chain connection it was read on
    known: dict[str, int] = getattr(w3, DECIMALS_ATTR, None) or {}
    if token.lower() in known:
        return known[token.lower()]
    decimals = call_int(w3, token, SEL_DECIMALS)
    if not 0 < decimals <= 36:
        raise SwapError(f"{token} reports implausible decimals: {decimals}")
    known[token.lower()] = decimals
    with contextlib.suppress(AttributeError):  # a client that takes no attribute
        setattr(w3, DECIMALS_ATTR, known)
    return decimals


# the attribute a client keeps the decimals it has read under
DECIMALS_ATTR = "_connect_token_decimals"


def token_identity(w3: Web3, token: str) -> tuple[str, str, int]:
    """Name, symbol and decimals read from the token itself."""
    return (
        call_string(w3, token, SEL_NAME),
        call_string(w3, token, SEL_SYMBOL),
        token_decimals(w3, token),
    )


def asset_info(w3: Web3, token: str) -> tuple[str, int]:
    """Symbol and decimals of an asset, native ETH included."""
    if is_native(token):
        return "ETH", token_decimals(w3, NATIVE)
    return call_string(w3, token, SEL_SYMBOL), token_decimals(w3, token)


def raw_balance_of(w3: Web3, token: str, holder: str) -> int:
    """Read a holder's token (or native coin) balance in base units."""
    if is_native(token):
        return int(w3.eth.get_balance(to_checksum_address(holder)))
    data = SEL_BALANCE_OF + abi_encode(["address"], [to_checksum_address(holder)])
    return call_int(w3, token, data)


def balance_of(w3: Web3, token: str, holder: str, decimals: int) -> float:
    """Read a holder's token (or native coin) balance in whole units."""
    return raw_balance_of(w3, token, holder) / 10**decimals


def erc20_approval_call(token: str, spender: str, amount: int, label: str) -> Call:
    """Exact-amount ERC-20 approval, as a call the safe can make."""
    data = SEL_ERC20_APPROVE + abi_encode(
        ["address", "uint256"], [to_checksum_address(spender), amount]
    )
    return {
        "to": token,
        "data": "0x" + data.hex(),
        "what": label,
        "intent": {
            "approvals": [
                {"token": token.lower(), "spender": spender.lower(), "amount": amount}
            ]
        },
    }


def to_base_units(w3: Web3, token: str, whole: float) -> int:
    """Whole units to base units, with decimals read from the token.

    Decimal, not float: at eighteen decimals ``int(12345.6789 * 10**18)`` lands
    over a million wei above the number the caller typed.

    Raises:
        SwapError: when the amount is not a finite number.
    """
    if not math.isfinite(whole):
        raise SwapError(f"{whole} is not a finite amount")
    return int(Decimal(str(whole)) * 10 ** token_decimals(w3, token))


def weth_deposit_call(weth: str, amount: int) -> Call:
    """Wrap this much native coin into WETH."""
    return {
        "to": weth,
        "data": "0x" + SEL_WETH_DEPOSIT.hex(),
        "what": "wrap ETH",
        "value": amount,
        "intent": {
            "spend": {"native": amount},
            "receive_min": {weth.lower(): amount},
        },
    }


def weth_withdraw_call(weth: str, amount: int) -> Call:
    """Unwrap this much WETH back into native coin."""
    data = SEL_WETH_WITHDRAW + abi_encode(["uint256"], [amount])
    return {
        "to": weth,
        "data": "0x" + data.hex(),
        "what": "unwrap WETH",
        "intent": {"spend": {weth.lower(): amount}, "receive_min": {"native": amount}},
    }


class Sent(t.NamedTuple):
    """A call that confirmed, with its hash and receipt."""

    what: str
    tx_hash: str
    receipt: t.Any


def summary(sent: list[Sent]) -> list[str]:
    """Name each confirmed call and its hash."""
    return [f"{s.what}: {s.tx_hash}" for s in sent]


class SendError(SwapError):
    """A send_calls failure: what landed, and how the failing call ended."""

    def __init__(self, message: str, landed: list[Sent], outcome: SendOutcome) -> None:
        """Keep what landed and how the failing call ended; ValueError for an unknown outcome."""
        if outcome not in t.get_args(SendOutcome):
            raise ValueError(f"unknown send outcome {outcome!r}")
        super().__init__(message, landed, outcome)
        self.landed = landed
        self.outcome = outcome

    @property
    def inert(self) -> bool:
        """Whether the failing call surely did nothing: anything but a possible broadcast."""
        return self.outcome != MAY_HAVE_BROADCAST

    def __str__(self) -> str:
        """Return the message alone."""
        return str(self.args[0])


def sent_log_path() -> t.Optional[Path]:
    """Return the session's SENT_LOG, or None (after a NOTE) when the cwd is gone.

    The folder is `session_folder`'s: the folder of $OCB_MCP_CONFIG when
    that is set, else the workspace root, the nearest marked folder, found
    without reading the MCP config or its token; when it is not the
    workspace root, a NOTE names the log's path. Outside a workspace (no
    marker in the cwd or above it) that is the cwd, so the log is written
    there; None only when the cwd itself cannot be resolved.
    """
    try:
        folder = session_folder()
        if folder != find_workspace():
            _warn(f"NOTE: sends are recorded in {folder / SENT_LOG}")
        return folder / SENT_LOG
    except OSError as exc:  # the cwd itself is gone
        _warn(
            f"NOTE: the current directory cannot be resolved "
            f"({type(exc).__name__}), so sends are not recorded in {SENT_LOG} "
            f"(outside a workspace it would be the current directory's); "
            f"their hashes are still printed"
        )
        return None


def _warn(text: str) -> None:
    """Print a line on stderr that can never stop a send.

    Every stderr line of `send_calls` goes through here: with `2>&1 | head`
    stderr is the same closed pipe as stdout, and a BrokenPipeError raised
    between two sends would leave a broadcast call unconfirmed and the
    next one unsent.
    """
    with contextlib.suppress(OSError):
        print(text, file=sys.stderr)


def _say(text: str) -> None:
    """Print a line now; a reader of stdout that has gone does not stop the send.

    The hash is already in SENT_LOG by then, so a closed pipe (the harness
    killed the command, or the output went to `head`) loses nothing.
    """
    try:
        print(text, flush=True)
    except BrokenPipeError:
        # non-fatal by design: the hash is already in SENT_LOG, and stopping
        # here would leave a broadcast send unconfirmed and unreported
        _warn(f"NOTE: stdout is closed; not shown: {text}")


def say(text: str) -> None:
    """Print a line a closed stdout cannot turn into a stop between two sends.

    For a script's own lines between sends (`_say`): a sweep that landed
    must still be followed by the claim it was for.
    """
    _say(text)


def _record_send(log: t.Optional[Path], **record: t.Any) -> None:
    """Append one line to the send log; a record that fails only warns.

    The line goes out in a single write, so a concurrent run's lines do not
    interleave with it. A field JSON cannot hold, or a log that cannot be
    written, must not stop the send the record is about.
    """
    if log is None:
        return
    try:
        line = json.dumps({"at": round(time.time(), 3), **record}) + "\n"
        with log.open("a", encoding="utf-8") as out:
            out.write(line)
    except (OSError, TypeError, ValueError) as exc:
        _warn(f"warning: could not record a send in {log} ({exc})")


def receipt_wait() -> float:
    """Return how long the next receipt may be waited for in this command.

    What is left of RECEIPT_TIMEOUT_S since the command started, and at
    least RECEIPT_MIN_WAIT_S (three reads) once that is spent.
    """
    left = RECEIPT_TIMEOUT_S - (time.monotonic() - _STARTED)
    return max(RECEIPT_MIN_WAIT_S, left)


@contextlib.contextmanager
def outside_budget() -> t.Iterator[None]:
    """Leave the time spent in the block out of the receipt budget, even on a raise.

    A send can wait on the user's approval for minutes; that is not time
    spent waiting for receipts, and counting it would stop a trade halfway.
    """
    global _STARTED  # pylint: disable=global-statement
    began = time.monotonic()
    try:
        yield
    finally:
        _STARTED += time.monotonic() - began


def send_calls(w3: Web3, signer: t.Any, calls: list[Call]) -> list[Sent]:
    """Send each call and confirm it before sending the next.

    A reverted approval makes the swap behind it impossible, and a reverted
    swap looks exactly like a successful one in a tx hash alone.

    Each call's request id is chosen and recorded in the workspace's SENT_LOG
    before it is sent, and its hash is printed and recorded the moment the
    signer answers, before the receipt wait: a run killed after that still
    leaves both. Sending the same call again under that request id replays
    the first send's answer rather than sending it twice. The receipt waits
    share one RECEIPT_TIMEOUT_S budget per command (`receipt_wait`), which
    leaves out the time a send spends waiting on the user's approval
    (`outside_budget`): a receipt not in by then prints a "sent, receipt
    pending" line and stops.

    Raises:
        SendError: when a call reverts or does not confirm, naming what landed.
    """
    landed: list[Sent] = []
    log = sent_log_path() if calls else None
    for call in calls:
        request_id = str(uuid.uuid4())
        _record_send(
            log,
            event="sending",
            what=call["what"],
            request_id=request_id,
            to=call["to"],
            value=str(call.get("value") or 0),
            data=call["data"],
        )
        try:
            # the user's approval is not receipt time; this also leaves out
            # the signer client's own transport retries inside the send
            with outside_budget():
                tx_hash = signer.send_transaction(dict(call), request_id=request_id)
        except Exception as exc:  # pylint: disable=broad-except
            outcome = send_outcome(exc)
            raise SendError(
                f"{call['what']} could not be sent ({exc}); confirmed so far: "
                f"{summary(landed)}. {outcome}",
                landed,
                outcome=outcome,
            ) from exc
        # recorded first: whatever happens to stdout, the hash is kept
        _record_send(
            log,
            event="sent",
            what=call["what"],
            request_id=request_id,
            tx_hash=tx_hash,
        )
        _say(f"sent {call['what']}: {tx_hash} (request_id {request_id})")
        try:
            receipt = w3.eth.wait_for_transaction_receipt(
                tx_hash, timeout=receipt_wait(), poll_latency=RECEIPT_POLL_S
            )
        except Exception as exc:  # pylint: disable=broad-except
            _say(
                f"sent, receipt pending: {call['what']} {tx_hash}; check it with "
                f"the transaction_status tool before sending anything again"
            )
            raise SendError(
                f"{call['what']} ({tx_hash}) was sent but has not confirmed within "
                f"this command's {RECEIPT_TIMEOUT_S}s ({exc}); its fate is unknown "
                f"and it may still land, so check that hash with transaction_status "
                f"before resending anything. Confirmed so far: {summary(landed)}",
                landed,
                outcome=MAY_HAVE_BROADCAST,
            ) from exc
        if receipt["status"] != 1:
            raise SendError(
                f"{call['what']} ({tx_hash}) reverted; confirmed so far: {summary(landed)}",
                landed,
                outcome=REVERTED_ON_CHAIN,
            )
        _say(f"{call['what']}: {tx_hash}")
        landed.append(Sent(call["what"], tx_hash, receipt))
    return landed


__all__ = [
    "Call",
    "FeedField",
    "intent_token",
    "DEFAULT_MAX_IMPACT_BPS",
    "LOG_BACKOFF_CAP_S",
    "MAX_IMPACT_CEILING_BPS",
    "MULTICALL3",
    "NATIVE",
    "RECEIPT_MIN_WAIT_S",
    "RECEIPT_POLL_S",
    "RECEIPT_TIMEOUT_S",
    "Sent",
    "TradeTitle",
    "SEL_AGGREGATE3",
    "SEL_NAME",
    "SEL_SYMBOL",
    "SendError",
    "SendOutcome",
    "SwapError",
    "abi_tuple",
    "apply_slippage",
    "asset_info",
    "check_fields",
    "check_impact_limit",
    "balance_of",
    "call_address",
    "call_int",
    "call_string",
    "call_types",
    "connect",
    "decode_string_result",
    "describe_revert",
    "encode_call",
    "erc20_approval_call",
    "get_logs",
    "is_native",
    "multicall",
    "outside_budget",
    "parse_bytes32",
    "raw_balance_of",
    "read_web3",
    "receipt_wait",
    "say",
    "scan_logs",
    "selector",
    "send_calls",
    "send_outcome",
    "simulate_calls",
    "summary",
    "to_base_units",
    "token_decimals",
    "token_identity",
    "weth_deposit_call",
    "weth_withdraw_call",
    "MAY_HAVE_BROADCAST",
    "REFUSED_BEFORE_SIGNING",
    "REVERTED_BEFORE_SIGNING",
    "REVERTED_ON_CHAIN",
    "SignerRequestError",
    "find_workspace",
    "session_folder",
]
