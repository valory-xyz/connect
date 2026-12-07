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

"""Tests for the intent gate."""

import json
import typing as t
from importlib import resources

import pytest
from web3 import Web3

from connect import intent as gate
from connect import simulate as intent
from connect import texts

from tests.conftest import (
    abi_word,
    approval_log,
    canary_result,
    log_topic,
    position_out_log,
    transfer_log,
)

SAFE = "0x" + "22" * 20
EOA = "0x" + "aa" * 20
CONTRACT = "0x" + "cc" * 20
TOKEN = "0x" + "70" * 20
SPENDER = "0x" + "5e" * 20
CELO_FACE = "0x471ece3750da237f93b8e339c536989b8978a438"


TRACED_HASH = "0x" + "7a" * 32


def traced_rpc(**answers: t.Any) -> intent.Rpc:
    """Return an rpc answering the `trace` source's calls, `answers` overriding one.

    An override is the answer itself, or a callable raising what that method
    raises. `None` leaves the method unanswered, as an RPC that does not
    serve it does.
    """
    canned: dict[str, t.Any] = {
        "evm_snapshot": "0x1",
        "anvil_impersonateAccount": None,
        "eth_getBalance": "0x0",
        "eth_gasPrice": "0x1",
        "anvil_setBalance": None,
        "eth_getStorageAt": "0x" + "0" * 64,
        "eth_sendTransaction": TRACED_HASH,
        "eth_getTransactionReceipt": {
            "status": "0x1",
            "gasUsed": "0x10",
            "logs": [],
            "transactionHash": TRACED_HASH,
        },
        "debug_traceTransaction": {"from": SAFE, "to": TOKEN, "value": "0x0"},
        "eth_call": "0x" + abi_word(0),
        "evm_revert": True,
    }
    canned.update(answers)

    def rpc(method: str, params: list) -> t.Any:
        del params
        answer = canned[method]
        if callable(answer):
            return answer()
        return answer

    return rpc


def rpc_with(
    logs: list[dict],
    status: str = "0x1",
    error: dict | None = None,
    traced: bool = True,
) -> intent.Rpc:
    """Return an rpc callable answering eth_simulateV1 with these logs."""

    def rpc(method: str, params: list) -> t.Any:
        if method == "eth_call":  # symbol(): an ABI string for TOKEN, else none
            if params[0]["to"] == TOKEN:
                return "0x" + abi_word(32) + abi_word(4) + b"USDC".hex().ljust(64, "0")
            return "0x"
        assert method == "eth_simulateV1"
        call: dict = {"status": status, "gasUsed": "0x10", "logs": logs}
        if error is not None:
            call["error"] = error
        block = params[0]["blockStateCalls"][0]
        return [{"calls": [call, canary_result(block, traced)]}]

    return rpc


def simulate(logs: list[dict], **kwargs: t.Any) -> intent.AssetDiff:
    """Simulate a call from SAFE whose result carries `logs`."""
    contracts = kwargs.pop("contracts", {CONTRACT})
    return intent.simulate(
        rpc_with(logs, **kwargs),
        sender=SAFE,
        to=CONTRACT,
        value=0,
        data="0x",
        get_code=lambda a: b"\x01" if a in contracts else b"",
    )


def test_native_and_token_spend_are_netted_per_asset() -> None:
    """The diff is what left and arrived at the sender, per asset."""
    diff = simulate(
        [
            transfer_log(SAFE, CONTRACT, 100),
            transfer_log(CONTRACT, SAFE, 30),
            transfer_log(SAFE, CONTRACT, 40, address=TOKEN),
            transfer_log(CONTRACT, SAFE, 15, address=TOKEN),
        ]
    )
    assert diff["ok"] is True
    assert diff["native"] == "-70"
    assert diff["tokens"] == {TOKEN: {"symbol": "USDC", "delta": "-25"}}
    assert diff["recipients"] == [{"address": CONTRACT, "contract": True}]
    assert diff["called"] == [CONTRACT, TOKEN]
    assert diff["gas_used"] == 16


def test_celo_native_moves_from_both_sources_are_summed() -> None:
    """A plain CELO send logs only the synthetic Transfer, a CELO.transfer only its own.

    Shapes as Celo's RPC answers eth_simulateV1 (checked against
    celo-rpc.publicnode.com): the two never report one move, so both count,
    and the face's logs are never also counted as an ERC-20.
    """
    diff = simulate(
        [
            transfer_log(SAFE, EOA, 7),
            transfer_log(SAFE, EOA, 3, address=CELO_FACE),
        ]
    )
    assert diff["native"] == "-10"
    assert diff["tokens"] == {}


def test_an_approval_by_the_celo_face_is_an_approval() -> None:
    """Only the face's Transfer is native: CELO.approve is still checked."""
    diff = simulate([approval_log(CELO_FACE, SAFE, SPENDER, intent.MAX_UINT256)])
    assert diff["approvals"] == [
        {
            "token": CELO_FACE,
            "spender": SPENDER,
            "amount": str(intent.MAX_UINT256),
            "infinite": True,
        }
    ]
    assert gate.check_intent(diff, None) == []
    assert rules(gate.check_intent(diff, gate.parse_intent({})[0])) == [
        "undeclared-approval"
    ]


def test_a_spend_naming_the_celo_face_is_a_native_spend() -> None:
    """Face moves are booked under native, so an intent naming the face is too."""
    parsed, problems = gate.parse_intent(
        {"spend": {CELO_FACE.upper().replace("0X", "0x"): 3}}
    )
    assert problems == []
    assert parsed is not None
    assert parsed["spend"] == {"native": 3}
    diff = simulate([transfer_log(SAFE, CONTRACT, 3, address=CELO_FACE)])
    assert rules(gate.check_intent(diff, parsed)) == []
    _, twice = gate.parse_intent({"spend": {"native": 1, CELO_FACE: 2}})
    assert rules(twice) == ["bad-intent"]
    assert "twice" in twice[0]["detail"]


def test_polygons_own_log_transfer_is_not_counted() -> None:
    """Polygon's 0x...1010 emits LogTransfer, a different event, beside the synthetic one."""
    log_transfer = {
        "address": "0x0000000000000000000000000000000000001010",
        "topics": [
            "0xe6497e3e18d9b3f9d0b14a1ea4b4b8e8cc8b25ae2c7e4e1b5f4d8b1e5b6b7c8d",
            "0x" + "00" * 32,
            log_topic(SAFE),
            log_topic(EOA),
        ],
        "data": "0x" + abi_word(5) + abi_word(0) + abi_word(0),
    }
    diff = simulate([transfer_log(SAFE, EOA, 5), log_transfer])
    assert diff["native"] == "-5"
    assert diff["tokens"] == {}


def test_burns_and_self_transfers_are_not_recipients() -> None:
    """A burn to the zero address and a transfer to oneself name no recipient."""
    diff = simulate(
        [
            transfer_log(SAFE, "0x" + "00" * 20, 4, address=TOKEN),
            transfer_log(SAFE, SAFE, 1, address=TOKEN),
        ]
    )
    assert diff["recipients"] == []
    assert gate.check_intent(diff, {"spend": {TOKEN: 4}}) == []


def test_an_nft_approval_is_checked() -> None:
    """ERC-721 Approval has every field indexed; it is a grant like any other."""

    def nft_approval(spender: str) -> dict:
        return {
            "address": CONTRACT,
            "topics": [
                intent.APPROVAL,
                log_topic(SAFE),
                log_topic(spender),
                "0x" + abi_word(9),
            ],
            "data": "0x",
        }

    diff = simulate([nft_approval(SPENDER)])
    assert diff["approvals"] == [
        {
            "token": CONTRACT,
            "spender": SPENDER,
            "amount": "1",
            "infinite": False,
            "id": "0x9",
        }
    ]
    assert gate.check_intent(diff, None) == []
    assert rules(gate.check_intent(diff, {})) == ["undeclared-approval"]
    cleared = simulate([nft_approval("0x" + "00" * 20)])
    assert gate.check_intent(cleared, None) == []  # approving nobody clears it


def test_a_malformed_batch_is_simulation_unavailable() -> None:
    """A TransferBatch whose arrays outrun its data cannot make the gate loop."""
    huge = {
        "address": TOKEN,
        "topics": [
            intent.TRANSFER_BATCH,
            log_topic(SAFE),
            log_topic(SAFE),
            log_topic(EOA),
        ],
        "data": "0x" + abi_word(64) + abi_word(96) + hex(2**200)[2:].rjust(64, "0"),
    }
    with pytest.raises(intent.SimulationUnavailable, match="TransferBatch"):
        simulate([huge])
    # equal counts, so only the bounds checks stand between the gate and a loop
    one_word = dict(huge, data="0x" + abi_word(64) + abi_word(64) + abi_word(2**200))
    # the ids fit; only the amounts array runs past the data
    short = (
        "0x" + abi_word(64) + abi_word(160) + abi_word(2) + abi_word(1) + abi_word(2)
    )
    amounts_overrun = dict(huge, data=short + abi_word(2) + abi_word(5))
    # the amounts fit; only the ids array runs past the data
    ids_at_end = (
        "0x" + abi_word(160) + abi_word(64) + abi_word(2) + abi_word(5) + abi_word(6)
    )
    ids_overrun = dict(huge, data=ids_at_end + abi_word(2) + abi_word(1))
    for malformed in (one_word, amounts_overrun, ids_overrun):
        with pytest.raises(intent.SimulationUnavailable, match="TransferBatch"):
            simulate([malformed])
    with pytest.raises(intent.SimulationUnavailable, match="unreadable"):
        intent.simulate(
            lambda m, p: [
                {
                    "calls": [
                        {"status": "0x1", "gasUsed": "zz", "logs": []},
                        canary_result(p[0]["blockStateCalls"][0]),
                    ]
                }
            ],
            sender=SAFE,
            to=CONTRACT,
            value=0,
            data="0x",
            get_code=lambda a: b"",
        )


def test_weth_and_nft_moves_and_approvals() -> None:
    """Deposit/Withdrawal, ERC-721, ERC-1155 single/batch, and both approval kinds."""
    batch_data = (
        "0x"
        + abi_word(64)
        + abi_word(160)
        + abi_word(2)
        + abi_word(1)
        + abi_word(2)
        + abi_word(2)
        + abi_word(5)
        + abi_word(6)
    )
    logs = [
        {
            "address": TOKEN,
            "topics": [intent.DEPOSIT, log_topic(SAFE)],
            "data": "0x" + abi_word(9),
        },
        {
            "address": TOKEN,
            "topics": [intent.WITHDRAWAL, log_topic(SAFE)],
            "data": "0x" + abi_word(4),
        },
        {
            "address": CONTRACT,
            "topics": [
                intent.TRANSFER,
                log_topic(SAFE),
                log_topic(EOA),
                "0x" + abi_word(42),
            ],
            "data": "0x",
        },
        {
            "address": CONTRACT,
            "topics": [
                intent.TRANSFER,
                log_topic(EOA),
                log_topic(SAFE),
                "0x" + abi_word(43),
            ],
            "data": "0x",
        },
        position_out_log(SAFE, TOKEN, EOA, amount=3, token_id=1),
        {
            "address": TOKEN,
            "topics": [
                intent.TRANSFER_BATCH,
                log_topic(SAFE),
                log_topic(EOA),
                log_topic(SAFE),
            ],
            "data": batch_data,
        },
        approval_log(TOKEN, SAFE, SPENDER, 0),
        {
            "address": CONTRACT,
            "topics": [intent.APPROVAL_FOR_ALL, log_topic(SAFE), log_topic(SPENDER)],
            "data": "0x" + abi_word(0),
        },
        approval_log(TOKEN, EOA, SPENDER, 5),  # someone else's approval
        {"address": TOKEN, "topics": [], "data": "0x"},  # anonymous log
    ]
    diff = simulate(logs)
    assert diff["tokens"] == {TOKEN: {"symbol": "USDC", "delta": "5"}}
    assert diff["positions"] == [
        {"token": TOKEN, "id": "0x1", "delta": "2"},
        {"token": TOKEN, "id": "0x2", "delta": "6"},
        {"token": CONTRACT, "id": "0x2a", "delta": "-1"},
        {"token": CONTRACT, "id": "0x2b", "delta": "1"},
    ]
    assert diff["approvals"] == [
        {"token": TOKEN, "spender": SPENDER, "amount": "0", "infinite": False},
        # ApprovalForAll with `approved` false takes the operator back: a revoke
        {"token": CONTRACT, "spender": SPENDER, "amount": "0", "infinite": False},
    ]
    assert diff["recipients"] == [{"address": EOA, "contract": False}]


ZERO = "0x" + "00" * 20


def _wrap_log(kind: str, holder: str, amount: int) -> dict:
    """Return a WETH Deposit or Withdrawal log."""
    return {
        "address": TOKEN,
        "topics": [kind, log_topic(holder)],
        "data": "0x" + abi_word(amount),
    }


@pytest.mark.parametrize(
    ("logs", "delta"),
    [
        (
            [
                transfer_log(ZERO, SAFE, 9, address=TOKEN),
                _wrap_log(intent.DEPOSIT, SAFE, 9),
            ],
            "9",
        ),
        (
            [
                _wrap_log(intent.DEPOSIT, SAFE, 9),
                transfer_log(ZERO, SAFE, 9, address=TOKEN),
            ],
            "9",
        ),
        (
            [
                transfer_log(SAFE, ZERO, 4, address=TOKEN),
                _wrap_log(intent.WITHDRAWAL, SAFE, 4),
            ],
            "-4",
        ),
        # a mint to, or a burn from, another address says nothing of the safe's
        (
            [
                transfer_log(ZERO, EOA, 9, address=TOKEN),
                _wrap_log(intent.DEPOSIT, SAFE, 9),
            ],
            "9",
        ),
        (
            [
                transfer_log(EOA, ZERO, 4, address=TOKEN),
                _wrap_log(intent.WITHDRAWAL, SAFE, 4),
            ],
            "-4",
        ),
    ],
)
def test_a_wrap_logging_transfer_and_deposit_counts_once(
    logs: list[dict], delta: str
) -> None:
    """Solmate/OpenZeppelin WETH log a mint or burn Transfer beside Deposit/Withdrawal."""
    assert simulate(logs)["tokens"] == {TOKEN: {"symbol": "USDC", "delta": delta}}


@pytest.mark.parametrize(
    ("code", "contract"),
    [
        (intent.EIP7702_DELEGATION_PREFIX + b"\x11" * 20, False),
        (intent.EIP7702_DELEGATION_PREFIX + b"\x11" * 21, True),
        (b"\xef\x01\x01" + b"\x11" * 20, True),
    ],
)
def test_an_eip7702_delegated_eoa_is_not_a_contract(
    code: bytes, contract: bool
) -> None:
    """A delegated EOA's key still moves what it holds: its recipient is declared."""
    diff = intent.simulate(
        rpc_with([transfer_log(SAFE, EOA, 5, address=TOKEN)]),
        sender=SAFE,
        to=TOKEN,
        value=0,
        data="0x",
        get_code=lambda a: code,
    )
    assert diff["recipients"] == [{"address": EOA, "contract": contract}]
    rules = [p["rule"] for p in gate.check_intent(diff, {"recipients": []})]
    assert ("undeclared-recipient" in rules) is not contract


def test_revert_reason_is_decoded() -> None:
    """An Error(string) revert is read out; otherwise the RPC message or the raw data."""
    text = b"too little received"
    data = "0x08c379a0" + abi_word(32) + abi_word(len(text)) + text.hex().ljust(64, "0")
    assert simulate([], status="0x0", error={"data": data})["revert"] == (
        "too little received"
    )
    assert simulate([], status="0x0", error={"message": "out of gas"})["revert"] == (
        "out of gas"
    )
    assert simulate([], status="0x0")["revert"] == "reverted"
    assert simulate([], status="0x0", error="execution reverted")["revert"] == (
        "execution reverted"
    )
    assert simulate([], status="0x0", error={"data": "0xdeadbeef"})["revert"] == (
        "0xdeadbeef"
    )
    bad = "0x08c379a0" + abi_word(32) + "zz" * 32 + "00" * 32
    assert (
        simulate([], status="0x0", error={"data": bad, "message": "m"})["revert"] == "m"
    )


def test_unexpected_answer_is_simulation_unavailable() -> None:
    """An answer without the call result cannot be trusted as a simulation."""
    with pytest.raises(intent.SimulationUnavailable):
        intent.simulate(
            lambda m, p: [],
            sender=SAFE,
            to=CONTRACT,
            value=0,
            data="0x",
            get_code=lambda a: b"",
        )


def _diff(**overrides: t.Any) -> intent.AssetDiff:
    base = intent.AssetDiff(
        ok=True,
        revert=None,
        native="0",
        tokens={},
        recipients=[],
        approvals=[],
        positions=[],
        called=[CONTRACT],
        gas_used=0,
    )
    base.update(overrides)  # type: ignore[typeddict-item]
    return base


def rules(problems: list[gate.Problem]) -> list[str]:
    """Return the rule names, in order."""
    return [p["rule"] for p in problems]


IMPLIED = gate.implied_intent(0, EOA, positions_locked=False)


@pytest.mark.parametrize(
    ("diff", "rule"),
    [
        (_diff(native="-1"), "overspend"),
        (_diff(tokens={TOKEN: {"symbol": "T", "delta": "-1"}}), "overspend"),
        (_diff(positions=[{"token": TOKEN, "id": "0x1", "delta": "-1"}]), "overspend"),
        (
            _diff(approvals=[{"token": TOKEN, "spender": SPENDER, "amount": "1"}]),
            "undeclared-approval",
        ),
        (
            _diff(recipients=[{"address": SPENDER, "contract": False}]),
            "undeclared-recipient",
        ),
    ],
)
def test_the_strict_policy_holds_a_no_intent_call_to_what_it_says(
    diff: intent.AssetDiff, rule: str
) -> None:
    """No spend beyond the call's value, no approval, no recipient but the target."""
    assert rules(gate.check_intent(diff, IMPLIED)) == [rule]
    assert gate.check_intent(diff, None) == []


def test_the_implied_intent_allows_the_call_s_own_value_and_target() -> None:
    """The value the call carries, to its own target, is what it declared."""
    implied = gate.implied_intent(5, EOA.upper(), positions_locked=True)
    diff = _diff(native="-5", recipients=[{"address": EOA, "contract": False}])
    assert gate.check_intent(diff, implied) == []
    assert implied["positions_locked"] is True
    moved = _diff(positions=[{"token": TOKEN, "id": "0x7", "delta": "-1"}])
    assert rules(gate.check_intent(moved, implied)) == ["token-cap-positions"]
    (problem,) = gate.check_intent(moved, IMPLIED)
    assert problem == {
        "rule": "overspend",
        "detail": f"{TOKEN} #0x7: spends 1, intent allows 0",
    }


def test_a_token_the_spend_does_not_name_may_not_be_spent_at_all() -> None:
    """An unlisted ERC-20 has a budget of 0, never an unlimited one."""
    native_only: gate.Intent = {"spend": {"native": 10}}
    out = _diff(tokens={TOKEN: {"delta": "-1"}})
    assert rules(gate.check_intent(out, native_only)) == ["overspend"]
    assert rules(gate.check_intent(out, {"spend": {TOKEN: 0}})) == ["overspend"]
    assert gate.check_intent(out, {"spend": {TOKEN: 1}}) == []


@pytest.mark.parametrize(
    ("answer", "symbol"),
    [
        ("0x" + b"MKR".hex().ljust(64, "0"), "MKR"),  # bytes32, as early tokens
        ("0x" + abi_word(32) + abi_word(80) + ("41" * 80).ljust(192, "0"), "A" * 32),
        ("0x", ""),
        ("0x1234", ""),
        ("not hex", ""),
        (intent.SimulationUnavailable("down"), ""),
    ],
)
def test_a_token_symbol_is_read_for_the_report_only(answer: t.Any, symbol: str) -> None:
    """symbol() is display only: any odd or failed answer reads as ""."""

    def rpc(method: str, params: list) -> t.Any:
        assert (method, params) == (
            "eth_call",
            [{"to": TOKEN, "data": "0x95d89b41"}, "latest"],  # symbol()
        )
        if isinstance(answer, Exception):
            raise answer
        return answer

    assert intent._symbol(rpc, TOKEN) == symbol  # pylint: disable=protected-access


@pytest.mark.parametrize(
    ("raw", "amount"),
    [
        (10**18 + 1, 10**18 + 1),
        (str(10**18 + 1), 10**18 + 1),
        ("0x1f", 31),
        (1.0, 1),
        (float(2**53), 2**53),
        (2**256 - 1, 2**256 - 1),
        ("0x" + "f" * 64, 2**256 - 1),
        (None, 0),
        ("", 0),
    ],
)
def test_an_amount_is_read_as_the_reference_reads_it(raw: t.Any, amount: int) -> None:
    """An int to 2^256 - 1, a decimal or 0x-hex string, a whole float to 2^53, None or ""."""
    assert gate.parse_amount(raw) == amount


_NOT_DIGITS = "an amount must be a decimal or 0x-hex string of digits"
_NOT_WHOLE = "an amount must be a whole number of base units"
_PAST_UINT256 = r"an amount must be at most 2\^256 - 1"


@pytest.mark.parametrize(
    ("raw", "error", "message"),
    [
        ("1_000", ValueError, _NOT_DIGITS),
        ("+5", ValueError, _NOT_DIGITS),
        (" 5", ValueError, _NOT_DIGITS),
        ("\u0665", ValueError, _NOT_DIGITS),  # ARABIC-INDIC DIGIT FIVE
        ("-5", ValueError, _NOT_DIGITS),
        ("0x", ValueError, _NOT_DIGITS),
        ("0X1f", ValueError, _NOT_DIGITS),
        ("0x1" + "0" * 64, ValueError, _PAST_UINT256),
        (-5, ValueError, "an amount must be >= 0"),
        (-1.0, ValueError, "an amount must be >= 0"),
        (2**256, ValueError, _PAST_UINT256),
        (str(2**256), ValueError, _PAST_UINT256),
        (float(2**53 + 2), TypeError, _NOT_WHOLE),
        (0.5, TypeError, _NOT_WHOLE),
        (float("inf"), TypeError, _NOT_WHOLE),
        (float("nan"), TypeError, _NOT_WHOLE),
        (True, TypeError, _NOT_WHOLE),
    ],
)
def test_an_amount_the_reference_refuses_is_refused(
    raw: t.Any, error: type[Exception], message: str
) -> None:
    """Not ASCII digits, negative, past 2^256 - 1, or a float that is not exact."""
    with pytest.raises(error, match=message):
        gate.parse_amount(raw)


@pytest.mark.parametrize("raw", [0.9, float(2**53 + 2), True])
def test_an_amount_is_never_truncated(raw: t.Any) -> None:
    """A float minimum of 0.9 must not become 0: inexact floats and bools are refused."""
    _, problems = gate.parse_intent({"receive_min": {TOKEN: raw}})
    assert rules(problems) == ["bad-intent"]
    assert "whole number" in problems[0]["detail"]


def _with_allowance(logs: list[dict], allowance: int | None) -> intent.Rpc:
    """Answer the simulation with `logs`, and allowance() with `allowance`."""
    simulated = rpc_with(logs)

    def rpc(method: str, params: list) -> t.Any:
        if method == "eth_call" and params[0]["data"].startswith(
            intent.ALLOWANCE_SELECTOR
        ):
            assert params[0]["data"][10:74] == SAFE[2:].rjust(64, "0")
            assert params[0]["data"][74:] == SPENDER[2:].rjust(64, "0")
            if allowance is None:
                raise intent.SimulationUnavailable("down")
            return "0x" + abi_word(allowance)
        return simulated(method, params)

    return rpc


@pytest.mark.parametrize(
    ("allowance", "kept"), [(1000, False), (600, False), (599, True), (None, True)]
)
def test_an_approval_that_only_spends_an_allowance_down_is_no_grant(
    allowance: int | None, kept: bool
) -> None:
    """An OpenZeppelin 4.x transferFrom emits Approval(holder, spender, left)."""
    logs = [
        transfer_log(SAFE, CONTRACT, 400, address=TOKEN),
        approval_log(TOKEN, SAFE, SPENDER, 600),
    ]
    diff = intent.simulate(
        _with_allowance(logs, allowance),
        sender=SAFE,
        to=CONTRACT,
        value=0,
        data="0x",
        get_code=lambda a: b"\x01",
    )
    assert bool(diff["approvals"]) is kept
    spend_only: gate.Intent = {"spend": {TOKEN: 400}}
    expected = ["undeclared-approval"] if kept else []
    assert rules(gate.check_intent(diff, spend_only)) == expected


@pytest.mark.parametrize("value", [0, 5])
def test_any_call_on_an_rpc_that_ignores_trace_transfers_fails_closed(
    value: int,
) -> None:
    """A zero-value call can move native internally: the canary must be traced."""
    logs = [transfer_log(SAFE, EOA, value)] if value else []
    with pytest.raises(intent.SimulationUnavailable, match="traceTransfers"):
        intent.simulate(
            rpc_with(logs, traced=False),
            sender=SAFE,
            to=EOA,
            value=value,
            data="0x",
            get_code=lambda a: b"",
        )


def test_the_trace_canary_rides_beside_the_call_and_is_not_in_its_diff() -> None:
    """One request: the canary is funded by an override and never reaches the diff."""
    seen: list[dict] = []
    inner = rpc_with([])

    def rpc(method: str, params: list) -> t.Any:
        if method == "eth_simulateV1":
            seen.append(params[0])
        return inner(method, params)

    diff = intent.simulate(
        rpc, sender=SAFE, to=EOA, value=0, data="0x", get_code=lambda a: b""
    )
    (block,) = seen[0]["blockStateCalls"]
    canary = block["calls"][1]
    assert canary["from"] == intent.TRACE_CANARY_FROM
    # an unfunded canary moves nothing on a real node, and every send would
    # then fail closed as simulation-unavailable
    funded = block["stateOverrides"][intent.TRACE_CANARY_FROM]["balance"]
    assert int(funded, 16) >= int(canary["value"], 16) > 0
    assert diff["native"] == "0"
    assert diff["called"] == [EOA]
    assert diff["recipients"] == []


def test_an_answer_without_the_canary_is_simulation_unavailable() -> None:
    """An RPC that drops the second call cannot vouch for traceTransfers."""
    with pytest.raises(intent.SimulationUnavailable, match="unexpected"):
        intent.simulate(
            lambda m, p: [{"calls": [{"status": "0x1", "logs": []}]}],
            sender=SAFE,
            to=EOA,
            value=0,
            data="0x",
            get_code=lambda a: b"",
        )


def test_a_value_send_the_rpc_did_not_trace_fails_closed() -> None:
    """With no native Transfer log, a value send would look like it moves nothing."""
    for logs in ([], [transfer_log(SAFE, EOA, 3)]):
        with pytest.raises(intent.SimulationUnavailable, match="traceTransfers"):
            intent.simulate(
                rpc_with(logs),
                sender=SAFE,
                to=EOA,
                value=5,
                data="0x",
                get_code=lambda a: b"",
            )
    traced = intent.simulate(
        rpc_with([transfer_log(SAFE, EOA, 5)]),
        sender=SAFE,
        to=EOA,
        value=5,
        data="0x",
        get_code=lambda a: b"",
    )
    assert traced["native"] == "-5"
    reverted = intent.simulate(  # a revert moves nothing, traced or not
        rpc_with([], status="0x0"),
        sender=SAFE,
        to=EOA,
        value=5,
        data="0x",
        get_code=lambda a: b"",
    )
    assert reverted["ok"] is False


@pytest.mark.parametrize("event", [intent.PERMIT2_APPROVAL, intent.PERMIT2_PERMIT])
def test_a_permit2_grant_is_an_approval_the_intent_must_declare(event: str) -> None:
    """Permit2 lets its spender move the token: approve() and permit() both grant."""
    log = {
        "address": intent.PERMIT2,
        "topics": [event, log_topic(SAFE), log_topic(TOKEN), log_topic(SPENDER)],
        "data": "0x" + abi_word(intent.MAX_UINT160) + abi_word(99),
    }
    diff = simulate([log])
    assert diff["approvals"] == [
        {
            "token": TOKEN,
            "spender": SPENDER,
            "amount": str(intent.MAX_UINT160),
            "infinite": True,
            "via": "permit2",
        }
    ]
    assert gate.check_intent(diff, None) == []
    assert rules(gate.check_intent(diff, {})) == ["undeclared-approval"]
    declared = {
        "approvals": [
            {"token": TOKEN, "spender": SPENDER, "amount": intent.MAX_UINT160}
        ]
    }
    assert gate.check_intent(diff, gate.parse_intent(declared)[0]) == []
    elsewhere = simulate([{**log, "address": TOKEN}])  # not Permit2: not its grant
    assert elsewhere["approvals"] == []
    for_another = simulate(
        [{**log, "topics": [event, log_topic(EOA), *log["topics"][2:]]}]
    )
    assert for_another["approvals"] == []


@pytest.mark.parametrize(
    "answer",
    [
        [{"calls": [None]}],
        [{"calls": ["0x01"]}],
        [{"calls": [{"status": "0x1", "logs": 5}]}],
    ],
)
def test_a_malformed_simulation_answer_is_simulation_unavailable(
    answer: t.Any,
) -> None:
    """Any shape the RPC answers that is not a call result is a named refusal."""
    with pytest.raises(intent.SimulationUnavailable, match="unexpected"):
        intent.simulate(
            lambda method, params: answer,
            sender=SAFE,
            to=CONTRACT,
            value=0,
            data="0x",
            get_code=lambda a: b"",
        )


def test_receive_min_holds_when_nothing_arrives() -> None:
    """A token that never arrives is absent from the diff: still short of its minimum."""
    problems = gate.check_intent(
        _diff(native="-5"), {"spend": {"native": 5}, "receive_min": {TOKEN: 1}}
    )
    assert rules(problems) == ["receive-min"]


def test_reverts_is_refused_even_with_an_intent() -> None:
    """A call that reverts is never signed."""
    assert rules(gate.check_intent(_diff(ok=False, revert="no"), {})) == ["reverts"]


def test_spend_receive_recipient_and_approval_rules() -> None:
    """Each mismatch names its own rule; a covered call passes."""
    diff = _diff(
        native="-5",
        tokens={TOKEN: {"delta": "2"}},
        recipients=[
            {"address": EOA, "contract": False},
            {"address": CONTRACT, "contract": True},
        ],
        approvals=[
            {"token": TOKEN, "spender": SPENDER, "amount": "10"},
            {"token": TOKEN, "spender": SPENDER, "amount": "0"},
            {"token": CONTRACT, "spender": SPENDER, "amount": "all"},
        ],
    )
    assert rules(
        gate.check_intent(diff, {"spend": {"native": 4}, "receive_min": {TOKEN: 3}})
    ) == [
        "overspend",
        "receive-min",
        "undeclared-recipient",
        "undeclared-approval",
        "undeclared-approval",
    ]
    covered: gate.Intent = {
        "spend": {"native": 5},
        "receive_min": {TOKEN: 2},
        "recipients": [EOA],
        "approvals": [
            {"token": TOKEN, "spender": SPENDER, "amount": 10},
            {"token": CONTRACT, "spender": SPENDER, "amount": intent.MAX_UINT256},
        ],
    }
    assert gate.check_intent(diff, covered) == []


def test_parse_intent_normalises_and_refuses_bad_shapes() -> None:
    """Addresses lower-case, amounts ints; anything malformed is bad-intent."""
    parsed, problems = gate.parse_intent(
        {
            "spend": {"NATIVE": "0x10", TOKEN.upper().replace("0X", "0x"): 5},
            "recipients": [EOA.upper().replace("0X", "0x")],
            "approvals": [{"token": TOKEN, "spender": SPENDER, "amount": 1}],
        },
    )
    assert problems == []
    assert parsed == {
        "spend": {"native": 16, TOKEN: 5},
        "receive_min": {},
        "recipients": [EOA],
        "approvals": [{"token": TOKEN, "spender": SPENDER, "amount": 1}],
    }
    assert gate.parse_intent(None) == (None, [])
    for bad in (
        "spend 5",
        {"spend": {"native": -1}},
        {"spend": {"native": True}},
        {"spend": [1]},
        {"recipients": ["0x12"]},
        {"approvals": ["x"]},
        {"approvals": [{"token": TOKEN}]},
    ):
        _, problems = gate.parse_intent(bad)
        assert rules(problems) == ["bad-intent"], bad


def test_an_unread_intent_key_is_ignored() -> None:
    """The intent is read on the keys it carries, as the reference reads it."""
    approval = {"token": TOKEN, "spender": SPENDER, "amount": 1, "max": 2}
    raw = {"spend": {"native": 3}, "limit": 1, "approvals": [approval]}
    parsed, problems = gate.parse_intent(raw)
    assert problems == []
    assert parsed == {
        "spend": {"native": 3},
        "receive_min": {},
        "recipients": [],
        "approvals": [{"token": TOKEN, "spender": SPENDER, "amount": 1}],
    }
    assert gate.parse_intent({"limit": 1})[1] == []


def test_an_ignored_intent_key_is_named_never_its_value() -> None:
    """The names the gate logs: top-level and per approval, each cut to ECHO_LIMIT."""
    long_key = "k" * 100
    approval = {"token": TOKEN, "spender": SPENDER, "amount": 1, "max": "SECRET-2"}
    raw = {"recieve_min": {"native": "SECRET-1"}, long_key: 1, "approvals": [approval]}
    names = gate.ignored_keys(gate.Capped(raw))
    assert names == ["k" * 60, "recieve_min", "approvals[0].max"]
    assert "SECRET" not in str(names)
    assert gate.ignored_keys("not an intent") == []


def test_refusal_message_names_every_rule() -> None:
    """The refusal a session reads lists each rule and why."""
    message = gate.refusal_message(
        [
            gate.Problem(rule="overspend", detail="a"),
            gate.Problem(rule="reverts", detail="b"),
        ]
    )
    assert message == (
        "intent gate: rule 'overspend' (a); intent gate: rule 'reverts' (b). "
        "Nothing was sent."
    )


def test_an_approval_is_covered_only_by_the_same_token_spender_and_enough() -> None:
    """One unit short, a different spender, a different token: each is refused."""
    diff = _diff(approvals=[{"token": TOKEN, "spender": SPENDER, "amount": "10"}])
    all_diff = _diff(approvals=[{"token": TOKEN, "spender": SPENDER, "amount": "all"}])
    for granted in (
        {"token": TOKEN, "spender": SPENDER, "amount": 9},
        {"token": TOKEN, "spender": EOA, "amount": 10},
        {"token": CONTRACT, "spender": SPENDER, "amount": 10},
    ):
        assert rules(
            gate.check_intent(diff, t.cast(gate.Intent, {"approvals": [granted]}))
        ) == ["undeclared-approval"]
    below_max = {"token": TOKEN, "spender": SPENDER, "amount": intent.MAX_UINT256 - 1}
    assert rules(
        gate.check_intent(all_diff, t.cast(gate.Intent, {"approvals": [below_max]}))
    ) == ["undeclared-approval"]


TRACKER = "0x" + "7e" * 20
OLAS_TRACKER = "0x" + "7f" * 20


def _prepaid_rpc(
    balances: dict[str, tuple[int, int]], read_status: str = "0x1"
) -> intent.Rpc:
    """Answer eth_simulateV1 with each tracker's prepaid balance before and after."""

    def answer(read: dict, when: int) -> dict:
        balance = balances[read["to"]][when]
        return {
            "status": read_status,
            "returnData": "0x" + abi_word(balance),
            "logs": [],
        }

    def rpc(method: str, params: list) -> t.Any:
        if method == "eth_call":
            return "0x"
        calls = params[0]["blockStateCalls"][0]["calls"]
        reads = (len(calls) - 2) // 2
        call, canary = calls[reads : reads + 2]
        block = {**params[0]["blockStateCalls"][0], "calls": [call, canary]}
        return [
            {
                "calls": [
                    *[answer(read, 0) for read in calls[:reads]],
                    {"status": "0x1", "gasUsed": "0x10", "logs": []},
                    canary_result(block),
                    *[answer(read, 1) for read in calls[reads + 2 :]],
                ]
            }
        ]

    return rpc


def _simulate_prepaid(rpc: intent.Rpc) -> intent.AssetDiff:
    return intent.simulate(
        rpc,
        sender=SAFE,
        to=CONTRACT,
        value=0,
        data="0x",
        get_code=lambda a: b"\x01",
        prepaid={TRACKER: intent.NATIVE, OLAS_TRACKER: TOKEN},
    )


def test_a_fall_of_the_prepaid_mech_balance_is_spent_of_its_asset() -> None:
    """A fall of the prepaid balance is spent of the tracker's asset; a rise is no spend."""
    diff = _simulate_prepaid(_prepaid_rpc({TRACKER: (100, 40), OLAS_TRACKER: (5, 9)}))
    assert diff["native"] == "-60"
    assert TOKEN not in diff["tokens"]
    assert gate.check_intent(diff, None) == []
    assert rules(gate.check_intent(diff, {"spend": {"native": 59}})) == ["overspend"]
    assert gate.check_intent(diff, {"spend": {"native": 60}}) == []
    token = _simulate_prepaid(_prepaid_rpc({TRACKER: (1, 1), OLAS_TRACKER: (9, 2)}))
    assert token["tokens"][TOKEN]["delta"] == "-7"
    assert rules(gate.check_intent(token, {"spend": {TOKEN: 6}})) == ["overspend"]


def test_the_prepaid_balance_is_read_around_the_call_in_one_block() -> None:
    """Each tracker is read before and after the call, beside it, for the sender."""
    seen: list[dict] = []
    rpc = _prepaid_rpc({TRACKER: (1, 1), OLAS_TRACKER: (1, 1)})

    def recording(method: str, params: list) -> t.Any:
        if method == "eth_simulateV1":
            seen.extend(params[0]["blockStateCalls"][0]["calls"])
        return rpc(method, params)

    _simulate_prepaid(recording)
    read = intent.REQUESTER_BALANCE_SELECTOR + SAFE[2:].rjust(64, "0")
    assert [(c["to"], c.get("data")) for c in seen[:2]] == [
        (TRACKER, read),
        (OLAS_TRACKER, read),
    ]
    assert seen[2]["to"] == CONTRACT
    assert [(c["to"], c.get("data")) for c in seen[4:]] == [
        (TRACKER, read),
        (OLAS_TRACKER, read),
    ]


@pytest.mark.parametrize("unanswered", ["status", "short"])
def test_an_unreadable_prepaid_balance_fails_the_simulation(unanswered: str) -> None:
    """A fall the gate cannot read is a spend it cannot see: it fails closed."""
    rpc = _prepaid_rpc(
        {TRACKER: (1, 1), OLAS_TRACKER: (1, 1)},
        read_status="0x0" if unanswered == "status" else "0x1",
    )

    def short(method: str, params: list) -> t.Any:
        answered = rpc(method, params)
        answered[0]["calls"] = answered[0]["calls"][:-1]
        return answered

    with pytest.raises(intent.SimulationUnavailable, match="prepaid mech balance"):
        _simulate_prepaid(rpc if unanswered == "status" else short)


def test_the_prepaid_read_is_mech_client_s_tracker_view() -> None:
    """The selector read is mapRequesterBalances(address) on every deposit tracker."""
    selector = Web3.keccak(text="mapRequesterBalances(address)").hex()
    assert intent.REQUESTER_BALANCE_SELECTOR == "0x" + selector.removeprefix("0x")[:8]
    for name in ("BalanceTrackerFixedPriceNative", "BalanceTrackerFixedPriceToken"):
        abi = json.loads(
            (resources.files("mech_client") / "abis" / f"{name}.json").read_text()
        )
        entries = abi["abi"] if isinstance(abi, dict) else abi
        (view,) = [e for e in entries if e.get("name") == "mapRequesterBalances"]
        assert [i["type"] for i in view["inputs"]] == ["address"]
        assert [o["type"] for o in view["outputs"]] == ["uint256"]


SPENT = gate.Intent(spend={TOKEN: 4}, receive_min={}, recipients=[], approvals=[])
NOTHING_DECLARED = gate.Intent(spend={}, receive_min={}, recipients=[], approvals=[])


@pytest.mark.parametrize(
    ("diff", "parsed", "expected"),
    [
        (
            _diff(tokens={TOKEN: {"symbol": "USDC", "delta": "-5"}}),
            SPENT,
            "intent gate: rule 'overspend' (USDC: spends 5, intent allows 4)",
        ),
        (
            _diff(tokens={TOKEN: {"symbol": "", "delta": "-5"}}),
            SPENT,
            f"intent gate: rule 'overspend' ({TOKEN}: spends 5, intent allows 4)",
        ),
        (
            _diff(tokens={TOKEN: {"symbol": "USDC", "delta": "-3"}}),
            gate.Intent(
                spend={TOKEN: 3}, receive_min={TOKEN: 2}, recipients=[], approvals=[]
            ),
            "intent gate: rule 'receive-min' (USDC: receives -3, intent needs 2)",
        ),
        (
            _diff(recipients=[{"address": EOA, "contract": False}]),
            NOTHING_DECLARED,
            f"intent gate: rule 'undeclared-recipient' ({EOA})",
        ),
        (
            _diff(
                tokens={TOKEN: {"symbol": "USDC", "delta": "0"}},
                approvals=[{"token": TOKEN, "spender": CONTRACT, "amount": "7"}],
            ),
            NOTHING_DECLARED,
            f"intent gate: rule 'undeclared-approval' (USDC to {CONTRACT}, 7)",
        ),
        (
            _diff(ok=False, revert="execution reverted"),
            NOTHING_DECLARED,
            "intent gate: rule 'reverts' (execution reverted)",
        ),
    ],
)
def test_each_problem_reads_as_the_reference_words_it(
    diff: intent.AssetDiff, parsed: gate.Intent, expected: str
) -> None:
    """The detail names a token by its symbol, else its address, unclamped."""
    (problem,) = gate.check_intent(diff, parsed)
    assert gate.problem_text(problem) == expected


def test_an_erc1155_id_is_written_as_hex_and_ordered_by_number() -> None:
    """The reference writes position 31 as "0x1f"; 0x2 still sorts before 0x10."""
    diff = simulate(
        [position_out_log(EOA, TOKEN, SAFE, token_id=n) for n in (31, 16, 2)]
    )
    assert [p["id"] for p in diff["positions"]] == ["0x2", "0x10", "0x1f"]


# the reference's `simulate` keys
REFERENCE_DIFF_KEYS = {
    "ok",
    "revert",
    "native",
    "tokens",
    "recipients",
    "approvals",
    "positions",
    "called",
    "gas_used",
}


def test_the_diff_has_the_reference_s_keys_exactly() -> None:
    """The diff's key set equals the reference's, a prepaid fall included."""
    diff = _simulate_prepaid(_prepaid_rpc({TRACKER: (100, 40), OLAS_TRACKER: (5, 9)}))
    assert set(diff) == REFERENCE_DIFF_KEYS
    held = gate.simulation_answer(diff, {"spend": {"native": 60}}, [])
    assert set(held) == REFERENCE_DIFF_KEYS | {"fits_intent", "problems"}
    assert set(gate.simulation_answer(diff, None, [])) == set(held)


def _traced(rpc: intent.Rpc, **given: t.Any) -> intent.AssetDiff:
    """Simulate one call through the `trace` source."""
    fields: dict[str, t.Any] = {
        "sender": SAFE,
        "to": TOKEN,
        "value": 0,
        "data": "0x12345678",
        "get_code": lambda _address: b"",
        "source": "trace",
    }
    return intent.simulate(rpc, **{**fields, **given})


def _unavailable() -> t.NoReturn:
    """Raise as the caller's `rpc` raises for a method the RPC refused."""
    raise intent.SimulationUnavailable("method not whitelisted")


@pytest.mark.parametrize(
    ("answers", "refused"),
    [
        ({"eth_getTransactionReceipt": "not a receipt"}, "unexpected receipt"),
        ({"debug_traceTransaction": ["not a frame"]}, "unexpected callTracer"),
        (
            {"debug_traceTransaction": {"from": SAFE, "to": TOKEN, "value": "oops"}},
            "unreadable callTracer",
        ),
    ],
    ids=["receipt", "frames", "frame value"],
)
def test_an_answer_the_trace_source_cannot_read_is_unavailable(
    answers: dict, refused: str
) -> None:
    """A fork that answers something else is not a diff: nothing is signed on it."""
    with pytest.raises(intent.SimulationUnavailable, match=refused):
        _traced(traced_rpc(**answers))


@pytest.mark.parametrize(
    "answer",
    [_unavailable, "0x", "0x" + "z" * 64],
    ids=["refused", "short", "not a number"],
)
def test_a_balance_the_trace_source_cannot_read_moved_nothing(answer: t.Any) -> None:
    """A log emitter that is no ERC-20 is not a balance that moved.

    The reference reads it the same way: the call still has its diff, with no
    delta for the address that did not answer a balance.
    """
    frames = {"from": SAFE, "to": TOKEN, "value": "0x0"}
    diff = _traced(
        traced_rpc(eth_call=answer, debug_traceTransaction=frames), watched=[TOKEN]
    )
    assert diff["tokens"] == {}
    assert diff["called"] == [TOKEN.lower()]
    assert diff["ok"] is True


@pytest.mark.parametrize("kind", ["DELEGATECALL", "delegatecall"])
def test_a_safe_paid_native_is_received_once_though_it_delegates_the_value(
    kind: str,
) -> None:
    """An unwrap pays the Safe proxy, which forwards the call to its singleton.

    The tracer reports that DELEGATECALL with its parent's value, but it moves
    none: the Safe receives the payment once and the singleton is no recipient.
    """
    singleton, paid = "0x" + "5a" * 20, hex(10**18)
    frames = {
        "type": "CALL",
        "from": SAFE,
        "to": TOKEN,
        "value": "0x0",
        "calls": [
            {
                "type": "CALL",
                "from": TOKEN,
                "to": SAFE,
                "value": paid,
                "calls": [{"type": kind, "from": SAFE, "to": singleton, "value": paid}],
            }
        ],
    }
    diff = _traced(traced_rpc(debug_traceTransaction=frames))
    assert diff["native"] == str(10**18)
    assert diff["recipients"] == []
    assert singleton in diff["called"]


def test_a_native_payment_the_safe_makes_is_still_counted() -> None:
    """Only a delegated frame is skipped: a CALL carrying value still moves it."""
    frames = {
        "type": "CALL",
        "from": SAFE,
        "to": TOKEN,
        "value": hex(5),
        "calls": [{"type": "DELEGATECALL", "from": TOKEN, "to": SAFE, "value": hex(5)}],
    }
    assert _traced(traced_rpc(debug_traceTransaction=frames))["native"] == "-5"


USDC_SYMBOL = "USDC"


def _symbols(table: dict[str, str]) -> gate.TokenLookup:
    """Return a lookup over `table`, which is what the wallet knows on a chain."""
    return lambda symbol: table.get(symbol)


@pytest.mark.parametrize(
    "key",
    ["native", "NATIVE", TOKEN.upper().replace("0X", "0x"), TOKEN],
    ids=["native", "native upper", "mixed-case address", "address"],
)
def test_a_native_or_address_token_key_needs_no_symbol_table(key: str) -> None:
    """B18: a key the gate can read itself never reaches the lookup."""

    def never(symbol: str) -> str:
        raise AssertionError(f"the lookup was asked for {symbol}")

    parsed, problems = gate.parse_intent({"spend": {key: 1}}, tokens=never)

    assert problems == []
    assert parsed is not None
    assert list(parsed["spend"]) == ["native" if "native" in key.lower() else TOKEN]


def test_a_symbol_the_lookup_calls_native_is_booked_as_the_native_coin() -> None:
    """`ETH` on a chain whose coin it is: the lookup answers "native", the key itself."""
    parsed, problems = gate.parse_intent(
        {"spend": {"ETH": 7}, "receive_min": {"WETH": 7}},
        tokens=_symbols({"ETH": "native", "WETH": CONTRACT}),
    )

    assert problems == []
    assert parsed is not None
    assert parsed["spend"] == {"native": 7}
    assert parsed["receive_min"] == {CONTRACT.lower(): 7}


def test_a_symbol_the_wallet_knows_resolves_everywhere_an_intent_names_a_token() -> (
    None
):
    """B18: `spend`, `receive_min` and an approval's `token` resolve the same way."""
    tokens = _symbols({"USDC": TOKEN.upper().replace("0X", "0x"), "WETH": CONTRACT})

    parsed, problems = gate.parse_intent(
        {
            "spend": {"USDC": 5},
            "receive_min": {"WETH": 7},
            "approvals": [{"token": USDC_SYMBOL, "spender": SPENDER, "amount": 1}],
        },
        tokens=tokens,
    )

    assert problems == []
    assert parsed == {
        "spend": {TOKEN: 5},
        "receive_min": {CONTRACT: 7},
        "recipients": [],
        "approvals": [{"token": TOKEN, "spender": SPENDER, "amount": 1}],
    }


@pytest.mark.parametrize(
    "tokens",
    [None, _symbols({"USDC": TOKEN})],
    ids=["no table", "a table without it"],
)
def test_a_symbol_no_token_answers_to_is_bad_intent(
    tokens: gate.TokenLookup | None,
) -> None:
    """B18: the refusal names the key the caller sent and asks for an address."""
    _, problems = gate.parse_intent({"spend": {"FOO": 1}}, tokens=tokens)

    assert rules(problems) == ["bad-intent"]
    assert problems[0]["detail"] == texts.INTENT_UNKNOWN_TOKEN("FOO")


def test_a_symbol_naming_the_native_face_is_booked_as_native() -> None:
    """A resolved address is booked exactly as a written one: the face is native."""
    parsed, problems = gate.parse_intent(
        {"spend": {"CELO": 1}}, tokens=_symbols({"CELO": CELO_FACE})
    )

    assert problems == []
    assert parsed is not None
    assert list(parsed["spend"]) == ["native"]


def _approvals(logs: list[dict], *, extra: bool, allowance: int = 0) -> list[dict]:
    """Return the approvals a diff of `logs` carries at S6's two positions."""
    diff = intent.simulate(
        _with_allowance(logs, allowance),
        sender=SAFE,
        to=CONTRACT,
        value=0,
        data="0x",
        get_code=lambda a: b"\x01",
        extra_approvals=extra,
    )
    return diff["approvals"]


PERMIT2_GRANT = {
    "address": intent.PERMIT2,
    "topics": [
        intent.PERMIT2_APPROVAL,
        log_topic(SAFE),
        log_topic(TOKEN),
        log_topic(SPENDER),
    ],
    "data": "0x" + abi_word(intent.MAX_UINT160) + abi_word(99),
}
POSITION_GRANT = {
    "address": TOKEN,
    "topics": [
        intent.APPROVAL,
        log_topic(SAFE),
        log_topic(SPENDER),
        "0x" + abi_word(31),
    ],
    "data": "0x",
}


@pytest.mark.parametrize("extra", [True, False], ids=["pearl", "bench"])
def test_a_permit2_grant_is_read_only_in_pearl(extra: bool) -> None:
    """S6: Permit2 logs the grant, not the token, so the reference never sees it."""
    approvals = _approvals([PERMIT2_GRANT], extra=extra)

    assert [entry.get("via") for entry in approvals] == (["permit2"] if extra else [])


@pytest.mark.parametrize("extra", [True, False], ids=["pearl", "bench"])
def test_an_erc721_approval_of_one_id_is_read_only_in_pearl(extra: bool) -> None:
    """S6: a four-topic `Approval` is an id's; the reference reads three topics."""
    approvals = _approvals([POSITION_GRANT], extra=extra)

    assert [entry.get("id") for entry in approvals] == (["0x1f"] if extra else [])


@pytest.mark.parametrize("extra", [True, False], ids=["pearl", "bench"])
def test_an_allowance_a_call_only_lowers_is_an_approval_only_in_the_bench(
    extra: bool,
) -> None:
    """S6: Pearl drops it as no new grant; the reference declares every Approval."""
    logs = [
        transfer_log(SAFE, CONTRACT, 400, address=TOKEN),
        approval_log(TOKEN, SAFE, SPENDER, 600),
    ]

    approvals = _approvals(logs, extra=extra, allowance=1000)

    assert len(approvals) == (0 if extra else 1)


@pytest.mark.parametrize("extra", [True, False], ids=["pearl", "bench"])
def test_an_erc20_approve_and_set_approval_for_all_are_read_in_both(
    extra: bool,
) -> None:
    """Neither is S6's: the reference reads a three-topic Approval and the flag."""
    for_all = {
        "address": TOKEN,
        "topics": [intent.APPROVAL_FOR_ALL, log_topic(SAFE), log_topic(SPENDER)],
        "data": "0x" + abi_word(1),
    }
    logs = [approval_log(TOKEN, SAFE, SPENDER, 500), for_all]

    approvals = _approvals(logs, extra=extra)

    assert [entry["amount"] for entry in approvals] == ["500", "all"]
