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

"""The intent gate: simulate a send at head and check it against its intent.

The rules, what the asset diff is read from and what it cannot see are in
the README, "Intent gate"; `texts.GateRule` is the full list of rule names.
"""

import re
import typing as t

from connect.input_errors import is_exact_float
from connect.safe import calldata_hex

# the diff's own vocabulary and the two sources behind it (S17), re-exported
# so `connect.intent` stays the one name every caller of the gate reads
from connect.simulate import (  # noqa: F401  pylint: disable=unused-import
    APPROVAL,
    AssetDiff,
    MAX_UINT256,
    NATIVE,
    NATIVE_ERC20_FACES,
    NATIVE_LOG_ADDRESS,
    PERMIT2,
    Rpc,
    SimulationUnavailable,
    TRANSFER,
    TRANSFER_SINGLE,
    TokenKey,
    simulate,
)
from connect.texts import (
    GATE_PROBLEM,
    GateRule,
    INTENT_UNKNOWN_TOKEN,
    NOT_SENT_SUFFIX,
    cut,
    gate_overspend,
    gate_receive_min,
    gate_token_cap_positions,
    gate_undeclared_approval,
)

# resolves an intent's token key that is neither `native` nor an address: the
# address of the known token with that symbol on the call's chain, or None (B18)
TokenLookup = t.Callable[[str], str | None]

_DECIMAL_AMOUNT = re.compile(r"[0-9]+", re.ASCII)
_HEX_AMOUNT = re.compile(r"0x[0-9a-fA-F]+", re.ASCII)

RULES: tuple[str, ...] = t.get_args(GateRule)


class IntentApproval(t.TypedDict):
    """One approval the intent allows: at most `amount` of `token` to `spender`."""

    token: TokenKey
    spender: str
    amount: int


class Intent(t.TypedDict, total=False):
    """What a value-moving transaction may do."""

    spend: dict[TokenKey, int]
    receive_min: dict[TokenKey, int]
    recipients: list[str]
    approvals: list[IntentApproval]
    # set only through Capped, never by a caller: no position may leave
    positions_locked: bool
    # set only by `implied_intent`, never by a caller
    implied: bool


class Capped(t.NamedTuple):
    """The intent of a call made with a value-capped token.

    A cap is a limit per token, and an ERC-721/1155 position is not one, so
    no cap can bound it: under a capped token no position may leave the
    sender. Only the server wraps an intent so; no request body can.
    """

    raw: t.Any


# what an agent surface may hand the gate: an intent as sent, or one Capped.
# Never the signer's SERVER_BUILT, the one gate bypass, so mypy keeps that
# sentinel off every agent path.
AgentIntent = dict | Capped | None


class Problem(t.TypedDict):
    """One rule a simulated transaction broke."""

    rule: GateRule
    detail: str


# strict: bytes.fromhex would skip whitespace, and the raw string goes on
_HEX_CALLDATA = re.compile(r"(0[xX])?[0-9a-fA-F]*")


def calldata_problem(data: str) -> Problem | None:
    """Return the bad-calldata problem for calldata that is not hex, else None.

    Checked before anything reaches the RPC, so a caller's typo is refused as
    one rather than as the RPC failing to simulate it.
    """
    raw = data or ""
    if _HEX_CALLDATA.fullmatch(raw) and len(calldata_hex(raw)) % 2 == 0:
        return None
    return Problem(
        rule="bad-calldata",
        detail="cannot decode the calldata: it must be hex of whole bytes, "
        "0x-prefixed or bare, with nothing else in it (no spaces)",
    )


def implied_intent(value: int, target: str, *, positions_locked: bool) -> Intent:
    """Return a no-intent call's implied intent: its own value, to its own target."""
    return Intent(
        spend={NATIVE: value} if value else {},
        receive_min={},
        recipients=[target.lower()],
        approvals=[],
        positions_locked=positions_locked,
        implied=True,
    )


def parse_intent(
    raw: t.Any, *, tokens: TokenLookup | None = None
) -> tuple[Intent | None, list[Problem]]:
    """Validate a caller's intent; return it normalised, or a bad-intent problem.

    `tokens` resolves a token key that is neither `native` nor an address: a
    symbol the wallet knows on this call's chain (B18). Without it a symbol
    is unknown, as it is on a chain whose tokens answer no such symbol.
    """
    if not isinstance(raw, Capped):
        return _parse(raw, tokens)
    parsed, problems = _parse(raw.raw, tokens)
    if parsed is not None:
        parsed["positions_locked"] = True
    return parsed, problems


def _parse(
    raw: t.Any, tokens: TokenLookup | None
) -> tuple[Intent | None, list[Problem]]:
    if raw is None:
        return None, []
    if not isinstance(raw, dict):
        return None, [_bad("the intent must be an object")]
    try:
        intent = Intent(
            spend=_amounts(raw.get("spend") or {}, "spend", tokens),
            receive_min=_amounts(raw.get("receive_min") or {}, "receive_min", tokens),
            recipients=[_address(a) for a in raw.get("recipients") or []],
            approvals=[_approval(a, tokens) for a in raw.get("approvals") or []],
        )
    except KeyError as e:
        return None, [_bad(f"an intent approval is missing {e}")]
    except (TypeError, ValueError, AttributeError) as e:
        return None, [_bad(str(e))]
    return intent, []


_INTENT_KEYS = {"spend", "receive_min", "recipients", "approvals"}
_APPROVAL_KEYS = {"token", "spender", "amount"}


def ignored_keys(raw: t.Any) -> list[str]:
    """Name each key of a raw intent the gate does not read, never its value."""
    raw = raw.raw if isinstance(raw, Capped) else raw
    if not isinstance(raw, dict):
        return []
    names = _unread(raw, _INTENT_KEYS)
    approvals = raw.get("approvals")
    for index, approval in enumerate(approvals if isinstance(approvals, list) else []):
        if isinstance(approval, dict):
            names += [
                f"approvals[{index}].{k}" for k in _unread(approval, _APPROVAL_KEYS)
            ]
    return names


def _unread(raw: dict, known: set[str]) -> list[str]:
    return sorted(cut(k) for k in set(raw) - known)


def _bad(detail: str) -> Problem:
    return Problem(rule="bad-intent", detail=detail)


def _token(key: t.Any, tokens: TokenLookup | None = None) -> TokenKey:
    text = str(key).lower()
    if text == NATIVE:
        return NATIVE
    if text.startswith("0x"):
        return _address(text)
    address = tokens(str(key)) if tokens is not None else None
    if address is None:
        raise ValueError(INTENT_UNKNOWN_TOKEN(cut(str(key))))
    return address.lower()


def _address(value: t.Any) -> str:
    text = str(value).lower()
    if not (text.startswith("0x") and len(text) == 42):
        raise ValueError(f"'{value}' is not a 0x-prefixed 20-byte address")
    int(text, 16)
    return text


def parse_amount(value: t.Any) -> int:
    """Parse an amount in base units as the reference does: 0 to 2^256 - 1."""
    if value is None or value == "":
        return 0
    if isinstance(value, bool) or (
        isinstance(value, float) and not is_exact_float(value)
    ):
        raise TypeError("an amount must be a whole number of base units")
    if isinstance(value, (int, float)):
        parsed = int(value)
    elif isinstance(value, str) and _DECIMAL_AMOUNT.fullmatch(value):
        parsed = int(value)
    elif isinstance(value, str) and _HEX_AMOUNT.fullmatch(value):
        parsed = int(value, 16)
    else:
        raise ValueError("an amount must be a decimal or 0x-hex string of digits")
    if parsed < 0:
        raise ValueError("an amount must be >= 0")
    if parsed > MAX_UINT256:
        raise ValueError("an amount must be at most 2^256 - 1")
    return parsed


def balance_key(key: t.Any, tokens: TokenLookup | None = None) -> TokenKey:
    """Return the key a balance change of `key` is booked under in a diff.

    A native ERC-20 face (Celo's CELO) moves the native balance, and its
    moves are booked under "native", so a spend or receive_min naming the face
    must too. Raises ValueError for anything but "native", an address, or a
    symbol `tokens` knows (B18).
    """
    token = _token(key, tokens)
    return NATIVE if token in NATIVE_ERC20_FACES else token


def _amounts(
    raw: t.Any, where: str, tokens: TokenLookup | None = None
) -> dict[TokenKey, int]:
    if not isinstance(raw, dict):
        raise TypeError(f"intent '{where}' must be an object of token -> amount")
    amounts: dict[TokenKey, int] = {}
    for token, value in raw.items():
        key = balance_key(token, tokens)
        if key in amounts:
            raise ValueError(f"intent '{where}' names {key} twice")
        amounts[key] = parse_amount(value)
    return amounts


def _approval(raw: t.Any, tokens: TokenLookup | None = None) -> IntentApproval:
    if not isinstance(raw, dict):
        raise TypeError("each intent approval must be {token, spender, amount}")
    return IntentApproval(
        token=_token(raw["token"], tokens),
        spender=_address(raw["spender"]),
        amount=parse_amount(raw["amount"]),
    )


def check_intent(diff: AssetDiff, intent: Intent | None) -> list[Problem]:
    """Return every rule the simulated transaction breaks under `intent`."""
    problems: list[Problem] = []
    if not diff["ok"]:
        problems.append(Problem(rule="reverts", detail=str(diff["revert"])))
    if intent is None:  # nothing declared: only a revert is refused
        return problems
    spend = intent.get("spend", {})
    deltas = {NATIVE: int(diff["native"])}
    deltas.update({token: int(e["delta"]) for token, e in diff["tokens"].items()})
    for token, delta in deltas.items():
        if delta < 0 and -delta > spend.get(token, 0):
            problems.append(
                Problem(
                    rule="overspend",
                    detail=gate_overspend(
                        _named(diff, token), -delta, spend.get(token, 0)
                    ),
                )
            )
    for token, least in intent.get("receive_min", {}).items():
        if deltas.get(token, 0) < least:
            problems.append(
                Problem(
                    rule="receive-min",
                    detail=gate_receive_min(
                        _named(diff, token), deltas.get(token, 0), least
                    ),
                )
            )
    allowed = set(intent.get("recipients", []))
    for entry in diff["recipients"]:
        if not entry["contract"] and entry["address"] not in allowed:
            problems.append(
                Problem(
                    rule="undeclared-recipient",
                    detail=entry["address"],
                )
            )
    granted = intent.get("approvals", [])
    for entry in diff["approvals"]:
        if entry["amount"] == "0":
            continue  # an approval of 0 (a revoke) is never refused
        amount = MAX_UINT256 if entry["amount"] == "all" else int(entry["amount"])
        if not any(
            g["token"] == entry["token"]
            and g["spender"] == entry["spender"]
            and g["amount"] >= amount
            for g in granted
        ):
            problems.append(
                Problem(
                    rule="undeclared-approval",
                    detail=gate_undeclared_approval(
                        _named(diff, entry["token"]),
                        entry["spender"],
                        entry["amount"],
                    ),
                )
            )
    # a capped token's rule replaces overspend, so each position is reported once
    for position in _leaving(diff):
        where = f"{position['token']} #{position['id']}"
        if intent.get("positions_locked"):
            problems.append(
                Problem(
                    rule="token-cap-positions",
                    detail=gate_token_cap_positions(where),
                )
            )
        elif intent.get("implied"):
            problems.append(
                Problem(
                    rule="overspend",
                    detail=gate_overspend(where, -int(position["delta"]), 0),
                )
            )
    return problems


def _leaving(diff: AssetDiff) -> list[dict]:
    """Return the positions the call moves out of the sender."""
    return [p for p in diff["positions"] if int(p["delta"]) < 0]


def no_intent_hold(
    value: int, target: str, *, hold_uncapped: bool, capped: bool
) -> Intent | None:
    """Return what a call with no intent is held to, or None for a revert check alone."""
    if not (hold_uncapped or capped):
        return None
    return implied_intent(value, target, positions_locked=capped)


def simulation_answer(
    diff: AssetDiff | None, held_to: Intent | None, problems: list[Problem]
) -> dict:
    """Return what `simulate_transaction` answers: the diff, and its verdict."""
    texts = [problem_text(p) for p in problems]
    if diff is None:
        return {"fits_intent": False, "problems": texts}
    if held_to is None:
        return {**diff, "fits_intent": None, "problems": []}
    return {**diff, "fits_intent": not problems, "problems": texts}


def problem_text(problem: Problem) -> str:
    """Return one problem as the reference words it."""
    return GATE_PROBLEM(problem["rule"], problem["detail"])


def refusal_message(problems: list[Problem]) -> str:
    """Return the one-line refusal a session reads: every rule, then not-sent."""
    return "; ".join(problem_text(p) for p in problems) + NOT_SENT_SUFFIX


def _named(diff: AssetDiff, token: str) -> str:
    """Return how a problem names a token: its symbol, else its key."""
    entry = diff["tokens"].get(token)
    return (entry or {}).get("symbol") or token
