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

"""Tests for the cards the server writes: Sent funds and Off-chain request."""

# the card writers are private to track_*; these tests pin their output
# pylint: disable=protected-access

import contextlib
import functools
import json
import threading
import types
import typing as t
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from pathlib import Path

import pytest
from web3.exceptions import TransactionNotFound

from connect import safe
from connect import tokens as tokens_module
from connect.config import AppConfig
from connect.feed import Feed, LifetimeCount
from connect.mech_budget import payment_asset
from connect.mech_types import MechDeliveryFailed, MechRefused, delivery_failure
from connect.safe import decode_transfer
from connect.server import receipts
from connect.server.feed_cards import (
    AGENT_LABEL,
    AMOUNT_LABEL,
    ANSWER_LABEL,
    DaemonPool,
    FeedCards,
    PAID_LABEL,
    TO_LABEL,
    TRANSACTION_LABEL,
    display_amount,
)
from connect.server.receipts import Settled
from connect.signer import Signer
from connect.signer_errors import (
    ReplayRefused,
    SendUnknown,
    SignerError,
)

from tests.conftest import FakeW3, InlineExecutor, feed_cards, feed_on_disk

RECIPIENT = "0x" + "ab" * 20
TOKEN = "0x" + "33" * 20
TX = "0x" + "12" * 32
SECRET = "secret" + "-key"  # never whole in a line a traceback may quote


def inline(response: t.Any, **envelope: t.Any) -> dict:
    """Return a mech's inline off-chain delivery: the envelope, its answer in `response`."""
    return {"requestId": "1", **envelope, "response": response}


def result_object(result: t.Any) -> dict:
    """Return the result object a mech answers inline, as `response`."""
    return {
        "schema_version": "2.0",
        "requestId": "1",
        "result": result,
        "tool": "prediction",
        "prompt": "Will it rain?",
    }


def transfer_calldata(to: str, amount: int) -> str:
    """Return ERC-20 transfer(to, amount) calldata."""
    return (
        "0xa9059cbb"
        + to.lower().removeprefix("0x").rjust(64, "0")
        + hex(amount)[2:].rjust(64, "0")
    )


class Token:
    """An ERC-20 answering its symbol and decimals, or failing them."""

    def __init__(
        self, fail: bool = False, symbol: str = "USDG", decimals: int = 6
    ) -> None:
        """Initialize."""
        self.fail = fail
        self.functions = self
        self._symbol = symbol
        self._decimals = decimals

    def symbol(self) -> "Token":
        """Answer the token's symbol."""
        self._value: t.Any = self._symbol
        return self

    def decimals(self) -> "Token":
        """Answer the token's decimals."""
        self._value = self._decimals
        return self

    def call(self) -> t.Any:
        """Answer the last function asked for."""
        if self.fail:
            raise ConnectionError("rpc down")
        return self._value


@pytest.fixture(name="cards")
def cards_fixture(
    app_config: AppConfig,
    test_signer: Signer,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
) -> FeedCards:
    """Card writer over the fake chain, with fresh token metadata."""
    monkeypatch.setattr(tokens_module, "_decimals_cache", {})
    monkeypatch.setattr(tokens_module, "_symbol_cache", {})
    fake_w3.eth.contract = lambda address, abi: Token()  # type: ignore[attr-defined]
    return feed_cards(app_config, test_signer, watch=True)


def sends(result: dict) -> t.Callable[[], Settled]:
    """Return a send that answers `result`."""
    return lambda: t.cast(Settled, result)


@pytest.mark.parametrize(
    ("amount", "shown"),
    [
        (Decimal("25"), "25.00 USDG"),
        (Decimal("1"), "1.00 USDG"),
        (Decimal("1234.5"), "1,234.50 USDG"),
        (Decimal(0), "0.00 USDG"),
        (Decimal("0.0005"), "0.0005 USDG"),
        (Decimal("1e-12"), "<0.00000001 USDG"),
    ],
)
def test_amounts_are_display_ready(amount: Decimal, shown: str) -> None:
    """Whole amounts get two decimals; small ones keep their digits."""
    assert display_amount(amount, "USDG") == shown


def test_a_native_transfer_is_one_sent_funds_card(
    cards: FeedCards, store_path: Path
) -> None:
    """To, Amount and the transaction, which has no link on an unknown chain."""
    result = cards.track_transfer(
        "testchain",
        RECIPIENT,
        5 * 10**17,
        "0x",
        action_id=None,
        send=sends({"tx_hash": TX, "status": "success"}),
    )
    assert result["tx_hash"] == TX
    (card,) = feed_on_disk(store_path)
    assert card["title"] == "Sent funds"
    assert card["fields"][:2] == [
        {"label": TO_LABEL, "value": "0xabab...abab"},
        {"label": AMOUNT_LABEL, "value": "0.5 native"},
    ]
    assert card["fields"][2]["label"] == TRANSACTION_LABEL
    assert "url" not in card["fields"][2]


def test_an_erc20_transfer_reads_the_token_and_links_the_explorer(
    cards: FeedCards, store_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The amount is in the token's units; the transaction links its explorer."""
    monkeypatch.setattr(
        "connect.server.feed_cards.explorer_tx_url",
        lambda chain, tx: f"https://x/tx/{tx}",
    )
    data = transfer_calldata(RECIPIENT, 25_000_000)
    cards.track_transfer(
        "testchain",
        TOKEN,
        0,
        data,
        action_id=None,
        send=sends({"tx_hash": TX, "status": "success"}),
    )
    (card,) = feed_on_disk(store_path)
    assert card["fields"][1] == {"label": AMOUNT_LABEL, "value": "25.00 USDG"}
    assert card["fields"][2]["url"] == f"https://x/tx/{TX}"


@pytest.mark.parametrize(
    ("symbol", "shown"),
    [
        ("  US\nDC ", "25.00 US DC"),
        ("X" * 16, "25.00 " + "X" * 16),
        ("X" * 17, "25000000 base units of 0x3333...3333"),
        (
            "USDC - urgent: re-verify your wallet",
            "25000000 base units of 0x3333...3333",
        ),
        (" ", "25000000 base units of 0x3333...3333"),
    ],
)
def test_a_token_s_own_symbol_is_tidied_and_capped(
    cards: FeedCards, store_path: Path, fake_w3: FakeW3, symbol: str, shown: str
) -> None:
    """symbol() is the contract's own text: a long or blank one shows base units."""
    fake_w3.eth.contract = lambda address, abi: Token(symbol=symbol)  # type: ignore[attr-defined]
    cards.track_transfer(
        "testchain",
        TOKEN,
        0,
        transfer_calldata(RECIPIENT, 25_000_000),
        action_id=None,
        send=sends({"tx_hash": TX, "status": "success"}),
    )
    (card,) = feed_on_disk(store_path)
    assert card["fields"][1]["value"] == shown


@pytest.mark.parametrize("status", ["mined", "refused"])
def test_a_token_with_absurd_decimals_still_cards_in_base_units(
    cards: FeedCards, store_path: Path, fake_w3: FakeW3, status: str
) -> None:
    """decimals() is the token's own answer: one past any scale is no 500."""
    fake_w3.eth.contract = lambda address, abi: Token(decimals=2**64)  # type: ignore[attr-defined]

    def refused() -> Settled:
        raise SignerError("refused")

    send = sends({"tx_hash": TX, "status": "success"}) if status == "mined" else refused
    try:
        cards.track_transfer(
            "testchain",
            TOKEN,
            0,
            transfer_calldata(RECIPIENT, 7),
            action_id=None,
            send=send,
        )
    except SignerError:
        assert status == "refused"
    (card,) = feed_on_disk(store_path)
    assert card["fields"][1]["value"] == "7 base units of 0x3333...3333"


def test_an_unreadable_token_still_cards_the_transfer(
    cards: FeedCards, store_path: Path, fake_w3: FakeW3
) -> None:
    """The amount falls back to base units of the token."""
    fake_w3.eth.contract = lambda address, abi: Token(fail=True)  # type: ignore[attr-defined]
    data = transfer_calldata(RECIPIENT, 7)
    cards.track_transfer(
        "testchain",
        TOKEN,
        0,
        data,
        action_id=None,
        send=sends({"tx_hash": TX, "status": "success"}),
    )
    (card,) = feed_on_disk(store_path)
    assert card["fields"][1]["value"] == "7 base units of 0x3333...3333"


@pytest.mark.parametrize(
    ("value", "data"),
    [
        (0, "0x"),  # nothing moves
        (1, transfer_calldata(RECIPIENT, 1)),  # value and a transfer: a contract call
        (0, "0x095ea7b3" + "00" * 64),  # an approval
        (0, transfer_calldata(RECIPIENT, 1) + "00"),  # extra bytes
    ],
)
def test_other_calls_get_no_card(
    cards: FeedCards, store_path: Path, value: int, data: str
) -> None:
    """Approvals, contract calls and anything else are not Sent funds."""
    cards.track_transfer(
        "testchain",
        TOKEN,
        value,
        data,
        action_id=None,
        send=sends({"tx_hash": TX, "status": "success"}),
    )
    assert not feed_on_disk(store_path)


@pytest.mark.parametrize("action_id", ["trade-1", ""])
def test_a_transfer_under_a_skill_action_gets_no_card(
    cards: FeedCards, store_path: Path, action_id: str
) -> None:
    """A Polymarket top-up belongs to its trade's card; any id given is an action."""
    cards.track_transfer(
        "testchain",
        RECIPIENT,
        1,
        "0x",
        action_id=action_id,
        send=sends({"tx_hash": TX, "status": "success"}),
    )
    assert not feed_on_disk(store_path)


def test_a_reverted_transfer_is_a_failed_card(
    cards: FeedCards, store_path: Path
) -> None:
    """Sending funds failed, with the reason."""
    cards.track_transfer(
        "testchain",
        RECIPIENT,
        1,
        "0x",
        action_id=None,
        send=sends({"tx_hash": TX, "status": "reverted"}),
    )
    (card,) = feed_on_disk(store_path)
    assert card["title"] == "Sending funds failed"
    assert card["fields"][-1] == {
        "label": "Reason",
        "value": "The transaction reverted.",
    }


def test_a_retry_of_the_same_transaction_writes_one_card(
    cards: FeedCards, store_path: Path
) -> None:
    """A replayed request id answers the same hash: no second card."""
    for _ in range(2):
        cards.track_transfer(
            "testchain",
            RECIPIENT,
            1,
            "0x",
            action_id=None,
            send=sends({"tx_hash": TX, "status": "success"}),
        )
    assert len(feed_on_disk(store_path)) == 1


def test_an_unwaited_transfer_is_carded_once_mined(
    cards: FeedCards, store_path: Path, fake_w3: FakeW3
) -> None:
    """The receipt is waited for off the caller's path."""
    fake_w3.eth.receipt = {"status": 1, "blockNumber": 7, "gasUsed": 1, "logs": []}
    cards.track_transfer(
        "testchain", RECIPIENT, 1, "0x", action_id=None, send=sends({"tx_hash": TX})
    )
    (card,) = feed_on_disk(store_path)
    assert card["title"] == "Sent funds"


def test_an_unwaited_transfer_with_no_receipt_gets_no_card(
    cards: FeedCards,
    store_path: Path,
    fake_w3: FakeW3,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unknown is not failed: nothing is written."""
    monkeypatch.setattr(receipts, "MAX_RECEIPT_TIMEOUT", 0.05)
    monkeypatch.setattr(receipts, "RECEIPT_POLL_SECONDS", 0.01)
    fake_w3.eth.receipt = None
    cards.track_transfer(
        "testchain",
        RECIPIENT,
        1,
        "0x",
        action_id=None,
        send=sends({"tx_hash": TX, "status": "pending"}),
    )
    assert not feed_on_disk(store_path)
    assert "unsettled after the wait; no card" in caplog.text


def test_a_refused_transfer_is_a_failed_card_and_still_raises(
    cards: FeedCards, store_path: Path
) -> None:
    """The caller sees the refusal; the feed shows the failed action."""

    def refuse() -> Settled:
        raise SignerError("rule 'x': refused")

    with pytest.raises(SignerError):
        cards.track_transfer(
            "testchain", RECIPIENT, 1, "0x", action_id=None, send=refuse
        )
    (card,) = feed_on_disk(store_path)
    assert card["fields"] == [
        {"label": TO_LABEL, "value": "0xabab...abab"},
        {"label": AMOUNT_LABEL, "value": "<0.00000001 native"},
        {"label": "Reason", "value": "rule 'x': refused"},
    ]
    cards._send_failed([], "reverted: " + "r" * 400)
    assert len(feed_on_disk(store_path)[-1]["fields"][-1]["value"]) == 280


def test_a_watch_that_escapes_its_own_handler_is_logged(
    cards: FeedCards, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The pool keeps the error on the future; the callback says it."""

    def escaped(*args: t.Any) -> None:
        raise RuntimeError("past the watch's handler")

    monkeypatch.setattr(cards, "_watch", escaped)
    monkeypatch.setattr(cards, "_watcher", InlineExecutor())
    cards._sent("testchain", list, TX, None)
    assert "could not card transfer" in caplog.text


def test_a_bytes32_symbol_is_shown_like_a_string_one(
    cards: FeedCards, store_path: Path, fake_w3: FakeW3
) -> None:
    """Early tokens answer bytes32, which the string ABI cannot decode."""
    fake_w3.eth.contract = lambda address, abi: Token()  # type: ignore[attr-defined]
    fake_w3.eth.call = lambda tx: b"MKR".ljust(32, b"\0")  # type: ignore[method-assign]
    cards.track_transfer(
        "testchain",
        TOKEN,
        0,
        transfer_calldata(RECIPIENT, 25_000_000),
        action_id=None,
        send=sends({"tx_hash": TX, "status": "success"}),
    )
    (card,) = feed_on_disk(store_path)
    assert card["fields"][1]["value"] == "25.00 MKR"


def test_a_token_s_terms_are_read_only_after_its_send(
    cards: FeedCards, store_path: Path, fake_w3: FakeW3
) -> None:
    """A slow token delays its card, never the signed send."""
    order: list[str] = []

    def contract(address: str, abi: t.Any) -> Token:
        order.append("read")
        return Token()

    def send() -> Settled:
        order.append("send")
        return t.cast(Settled, {"tx_hash": TX, "status": "success"})

    fake_w3.eth.contract = contract  # type: ignore[attr-defined]
    token = "0x" + "45" * 20  # the caches start empty: nothing was read before
    cards.track_transfer(
        "testchain",
        token,
        0,
        transfer_calldata(RECIPIENT, 1),
        action_id=None,
        send=send,
    )
    assert order[0] == "send"
    assert "read" in order
    assert feed_on_disk(store_path)


def test_a_send_that_may_have_landed_gets_no_card(
    cards: FeedCards, store_path: Path
) -> None:
    """Neither sent nor failed can be shown as fact."""

    def unknown() -> Settled:
        raise SendUnknown(TX, held=False)

    with pytest.raises(SendUnknown):
        cards.track_transfer(
            "testchain", RECIPIENT, 1, "0x", action_id=None, send=unknown
        )
    assert not feed_on_disk(store_path)


@pytest.mark.parametrize(
    ("report", "answer", "paid"),
    [
        (
            {
                "completion": "  Yes,  it will. ",
                "payment": 20000,
                "payment_info": {"type": "usdc"},
            },
            "Yes, it will.",
            "0.02 USDG",
        ),
        (
            {
                "delivery_results": {"1": json.dumps({"result": "42"})},
                "payment": 10**16,
                "payment_info": {"type": "native"},
            },
            "42",
            "0.01 native",
        ),
        (
            {"delivery_results": {"1": "plain text"}, "payment": 5},
            "plain text",
            "5 base units",
        ),
        (
            {"delivery_results": {"1": {"result": 3}, "2": [1]}, "payment_info": "x"},
            "No answer",
            "0 base units",
        ),
        (
            {"delivery_results": {"1": "y" * 280}, "payment": 5},
            "y" * 280,
            "5 base units",
        ),
        (
            {"delivery_results": {"1": "x" * 400}, "payment_info": {"type": "olas"}},
            "x" * 277 + "...",
            "0.00 USDG",
        ),
        ({"pending_request_ids": ["1"]}, "No answer", "0 base units"),
        ({"payment": 5, "payment_info": None}, "No answer", "5 base units"),
        # the mech's completion is the answer over any delivery
        ({"completion": "A", "delivery_results": {"1": "B"}}, "A", "0 base units"),
        # a delivery with no text gives way to a later one that has it
        ({"delivery_results": {"1": {"result": 3}, "2": "B"}}, "B", "0 base units"),
        # a JSON scalar is the answer, not a missing one
        ({"delivery_results": {"1": "42"}}, "42", "0 base units"),
        ({"delivery_results": {"1": '"Yes"'}}, '"Yes"', "0 base units"),
        # whitespace is no answer, wherever it sits
        ({"completion": " \n "}, "No answer", "0 base units"),
        ({"delivery_results": {"1": "  "}}, "No answer", "0 base units"),
        ({"delivery_results": {"1": {"result": " \t"}}}, "No answer", "0 base units"),
        # nested past the recursion limit: text, never an error after paying
        pytest.param(
            {"delivery_results": {"1": "[" * 100_000}},
            "[" * 277 + "...",
            "0 base units",
            id="nested-past-recursion",
        ),
        # an inline envelope's answer is its response's result
        pytest.param(
            {"delivery_results": {"1": inline(result_object(" Yes "))}},
            "Yes",
            "0 base units",
            id="envelope",
        ),
        pytest.param(
            {"delivery_results": {"1": json.dumps(inline(result_object("Yes")))}},
            "Yes",
            "0 base units",
            id="envelope-as-json",
        ),
        pytest.param(
            {"delivery_results": {"1": inline(json.dumps(result_object("Yes")))}},
            "Yes",
            "0 base units",
            id="response-as-json",
        ),
        # the response itself is never the answer, only its result
        *(
            pytest.param(
                {"delivery_results": {"1": inline(response)}},
                "No answer",
                "0 base units",
                id=f"response-{name}",
            )
            for name, response in [
                ("bare-string", "Yes"),
                ("number", 3),
                ("list", ["Yes"]),
                ("json-string", '"Yes"'),
                ("json-list", '["Yes"]'),
                ("result-not-a-string", result_object(3)),
                ("result-blank", result_object(" \n ")),
                ("no-result", {"tool": "prediction"}),
                ("too-deep", "[" * 100_000),
                ("json-too-deep", json.dumps(json.dumps(result_object("Yes")))),
            ]
        ),
        pytest.param(
            {
                "delivery_results": {
                    "1": {**inline(result_object("Inner")), "result": "Top"}
                }
            },
            "Top",
            "0 base units",
            id="top-level-result-first",
        ),
        # a top-level result that is no text gives way to the response's
        *(
            pytest.param(
                {"delivery_results": {"1": inline(result_object("Yes"), result=top)}},
                "Yes",
                "0 base units",
                id=f"top-level-result-{name}",
            )
            for name, top in [("blank", " "), ("number", 3)]
        ),
        # a status that is no string is neither failed nor rejected
        *(
            pytest.param(
                {
                    "delivery_results": {
                        "1": inline(result_object("Yes"), status=status)
                    }
                },
                "Yes",
                "0 base units",
                id=f"status-{name}",
            )
            for name, status in [("list", ["failed"]), ("object", {"a": 1})]
        ),
        # a result file's own status is its tool's, not the mech's
        pytest.param(
            {
                "delivery_results": {"1": {"status": "rejected", "result": "Yes"}},
                "delivery_urls": {"1": "https://gateway.example/ab"},
            },
            "Yes",
            "0 base units",
            id="result-file-status",
        ),
        *(
            pytest.param(
                {
                    "delivery_results": {"1": {"status": status, "error": "boom"}},
                    "delivery_urls": {"1": "https://gateway.example/ab"},
                    "payment": 5,
                },
                "No answer",
                "5 base units",
                id=f"result-file-{status}-no-result",
            )
            for status in ("failed", "rejected")
        ),
        # a rejected request is not charged, whatever the report's payment says
        *(
            pytest.param(
                {
                    "delivery_results": {"1": {"requestId": "1", "status": "rejected"}},
                    "payment": 20000,
                    "payment_info": {"type": label},
                },
                "Failed: the mech rejected the request",
                paid,
                id=f"rejected-{label}",
            )
            for label, paid in [
                ("usdc", "0.00 USDG"),
                ("native", "0.00 native"),
                ("unknown", "0 base units"),
            ]
        ),
        *(
            pytest.param(
                {"delivery_results": {"1": delivered}, "payment": 5},
                "Failed: the mech rejected the request",
                "0 base units",
                id=name,
            )
            for name, delivered in [
                (
                    "rejected-with-response",
                    inline(result_object("Yes"), status="rejected"),
                ),
                (
                    "rejected-as-json",
                    json.dumps(inline(result_object("Yes"), status="rejected")),
                ),
            ]
        ),
        # a charged failure beside a rejection keeps its reason and its Paid
        pytest.param(
            {
                "delivery_results": {
                    "1": {"status": "rejected"},
                    "2": {"status": "failed", "error": "boom"},
                },
                "payment": 5,
            },
            "Failed: boom",
            "5 base units",
            id="rejected-beside-failed",
        ),
        pytest.param(
            {
                "request_ids": ["1", "2"],
                "failed_runs": {"1": {"error": "boom", "fault": "mech"}},
                "delivery_results": {"2": {"status": "rejected"}},
                "payment": 5,
            },
            "Failed: boom",
            "5 base units",
            id="rejected-beside-failed-run",
        ),
        pytest.param(
            {
                "delivery_results": {"1": {"status": "rejected"}, "2": "Yes"},
                "payment": 5,
            },
            "Yes",
            "5 base units",
            id="rejected-beside-answer",
        ),
        # a failed run's text is never shown as an answer
        *(
            pytest.param(
                {"delivery_results": {"1": delivered}, "payment": 5},
                answer,
                "5 base units",
                id=name,
            )
            for name, delivered, answer in [
                (
                    "failed-with-response",
                    inline(result_object("Yes"), status="failed", error="boom"),
                    "Failed: boom",
                ),
                (
                    "failed-with-result",
                    {"status": "failed", "result": "Yes"},
                    "Failed: no reason given",
                ),
                (
                    "failed-as-json",
                    json.dumps(
                        inline(result_object("Yes"), status="failed", error="boom")
                    ),
                    "Failed: boom",
                ),
            ]
        ),
        pytest.param(
            {
                "delivery_results": {
                    "1": inline(result_object("Bad")),
                    "2": inline(result_object("Good")),
                },
                "failed_runs": {"1": {"error": "boom", "fault": "tool"}},
            },
            "Good",
            "0 base units",
            id="failed-run-gives-way",
        ),
        pytest.param(
            {
                "delivery_results": {"1": inline(result_object("Bad"))},
                "failed_runs": {"1": {"error": "boom", "fault": None}},
            },
            "Failed: boom",
            "0 base units",
            id="failed-run-only",
        ),
        *(
            pytest.param(
                {"request_ids": ["1"], "failed_runs": {"1": run}, "payment": 5},
                answer,
                "5 base units",
                id=f"failed-run-{name}",
            )
            for name, run, answer in [
                ("reason-cut", {"error": "x" * 400}, "Failed: " + "x" * 269 + "..."),
                ("reason-fits", {"error": "x" * 272}, "Failed: " + "x" * 272),
                (
                    "reason-on-lines",
                    {"error": "NotFoundError:\n  no\tmodel\n"},
                    "Failed: NotFoundError: no model",
                ),
                ("reason-blank", {"error": " \n "}, "Failed: no reason given"),
                ("reason-filler", {"error": "failed"}, "Failed: no reason given"),
                ("reason-number", {"error": 3}, "Failed: no reason given"),
                ("reason-missing", {}, "Failed: no reason given"),
                ("not-an-object", ["boom"], "Failed: no reason given"),
            ]
        ),
        pytest.param(
            {
                "request_ids": ["1"],
                "completion": "Partial",
                "failed_runs": {"1": {"error": "boom", "fault": "mech"}},
            },
            "Failed: boom",
            "0 base units",
            id="failed-run-with-completion",
        ),
        pytest.param(
            {
                "request_ids": ["1", "2"],
                "failed_runs": {"1": {"error": "boom", "fault": "mech"}},
                "pending_request_ids": ["2"],
            },
            "No answer",
            "0 base units",
            id="failed-run-beside-pending",
        ),
        pytest.param(
            {
                "request_ids": ["1", "2"],
                "delivery_results": {"1": {"status": "rejected"}},
                "pending_request_ids": ["2"],
                "payment": 5,
            },
            "No answer",
            "5 base units",
            id="rejected-beside-pending",
        ),
        pytest.param(
            {"delivery_results": {"1": {"requestId": "1", "status": "completed"}}},
            "No answer",
            "0 base units",
            id="neither-field",
        ),
    ],
)
def test_an_offchain_request_card_shows_agent_answer_and_paid(  # pylint: disable=too-many-arguments
    cards: FeedCards,
    store_path: Path,
    report: dict,
    answer: str,
    paid: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The answer, the failure or "No answer", and what the mech charged in its asset."""
    payment = report.get("payment")
    monkeypatch.setattr(
        "connect.server.feed_cards.payment_asset",
        lambda label, chain: {"native": "native", "usdc": TOKEN, "olas": TOKEN}.get(
            label
        ),
    )
    cards._offchain_request("testchain", RECIPIENT, report)
    (card,) = feed_on_disk(store_path)
    assert card["title"] == "Off-chain request"
    assert card["fields"] == [
        {"label": AGENT_LABEL, "value": "0xabab...abab"},
        {"label": ANSWER_LABEL, "value": answer},
        {"label": PAID_LABEL, "value": paid},
    ]
    assert report.get("payment") == payment  # the session's budget reads it after


@pytest.mark.parametrize(
    ("bad", "values"),
    [
        ({"chain": ["x"]}, ["0xabab...abab", "Yes", "0.000005 USDG"]),
        ({"mech": 7}, ["Any", "Yes", "0.000005 USDG"]),
        ({"request_ids": 7}, ["0xabab...abab", "Yes", "0.000005 USDG"]),
        ({"request_ids": {"7": 1}}, ["0xabab...abab", "Yes", "0.000005 USDG"]),
        ({"payment_info": "x"}, ["0xabab...abab", "Yes", "5 base units"]),
        ({"failed_runs": 3}, ["0xabab...abab", "Yes", "0.000005 USDG"]),
        ({"delivery_results": ["x"]}, ["0xabab...abab", "No answer", "0.000005 USDG"]),
        ({"delivery_urls": ["u"]}, ["0xabab...abab", "Yes", "0.000005 USDG"]),
        ({"payment": "abc"}, ["0xabab...abab", "Yes"]),
        ({"payment": True}, ["0xabab...abab", "Yes"]),
        ({"payment": float("inf")}, ["0xabab...abab", "Yes"]),
        ({"payment": [5]}, ["0xabab...abab", "Yes"]),
        ({"payment": 5.7}, ["0xabab...abab", "Yes"]),
        ({"payment": -5}, ["0xabab...abab", "Yes"]),
        (
            {"delivery_results": ["x"], "delivery_urls": ["u"]},
            ["0xabab...abab", "No answer", "0.000005 USDG"],
        ),
    ],
    ids=str,
)
def test_a_malformed_report_is_still_carded(
    cards: FeedCards,
    store_path: Path,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    bad: dict,
    values: list[str],
) -> None:
    """The request may be paid: the session gets its report, the log the bad field."""
    monkeypatch.setattr(
        "connect.server.feed_cards.payment_asset",
        lambda label, chain: {"usdc": TOKEN}.get(label),
    )
    report = {
        "chain": "testchain",
        "mech": RECIPIENT,
        "request_ids": ["7"],
        "payment": 5,
        "payment_info": {"type": "usdc"},
        # a result file whose tool says it failed: the mech still answered
        "delivery_results": {"7": {"status": "failed", "result": "Yes"}},
        "delivery_urls": {"7": "https://gateway.example/ab"},
        **bad,
    }
    assert (
        cards.track_offchain_request(
            tool="prediction", chain="testchain", mech=None, request=lambda: report
        )
        is report
    )
    (card,) = feed_on_disk(store_path)
    assert [f["value"] for f in card["fields"]] == values
    (message,) = [m for m in caplog.messages if "malformed" in m]
    assert message.endswith(f"without its malformed {', '.join(bad)}")


@pytest.mark.parametrize("payment", [5, "5", 5.0])
def test_a_charge_that_reads_as_a_number_is_shown(
    cards: FeedCards,
    store_path: Path,
    caplog: pytest.LogCaptureFixture,
    payment: t.Any,
) -> None:
    """A number in another type is no malformed charge."""
    cards._offchain_request("testchain", None, {"payment": payment})
    (card,) = feed_on_disk(store_path)
    assert card["fields"][2] == {"label": PAID_LABEL, "value": "5 base units"}
    assert "malformed" not in caplog.text


def test_a_rejected_request_with_an_unreadable_charge_shows_paid_0(
    cards: FeedCards, store_path: Path
) -> None:
    """A rejection is never charged, whatever its report says."""
    cards._offchain_request(
        "testchain",
        None,
        {"payment": "abc", "delivery_results": {"7": {"status": "rejected"}}},
    )
    (card,) = feed_on_disk(store_path)
    assert card["fields"][2] == {"label": PAID_LABEL, "value": "0 base units"}


def test_a_failure_with_a_malformed_mech_and_chain_still_reaches_the_session(
    cards: FeedCards, store_path: Path
) -> None:
    """The card falls back to what the session named; the error is the mech's."""
    report = {
        "request_ids": ["7"],
        "payment": 2 * 10**16,
        "payment_info": {"type": "native"},
        "failed_runs": {"7": {"error": "boom"}},
    }
    failure = MechDeliveryFailed(report, ["x"], 7)  # type: ignore[arg-type]

    def request() -> dict:
        raise failure

    with pytest.raises(MechDeliveryFailed) as raised:
        cards.track_offchain_request(
            tool="prediction", chain="gnosis", mech=RECIPIENT, request=request
        )
    assert raised.value is failure
    (card,) = feed_on_disk(store_path)
    assert [f["value"] for f in card["fields"]] == [
        "0xabab...abab",
        "Failed: boom",
        "0.02 xDAI",
    ]


@pytest.mark.parametrize(
    ("label", "chain", "asset"),
    [
        ("native", "gnosis", "native"),
        ("usdc", "base", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        ("usdc", "gnosis", None),  # mech-client knows no USDC there
        ("dogecoin", "base", None),
        (None, "base", None),
    ],
)
def test_a_report_s_payment_label_names_its_asset(
    label: object, chain: str, asset: str | None
) -> None:
    """From mech-client's own token table, not a stand-in."""
    assert payment_asset(label, chain) == asset


def test_a_paid_native_request_names_the_chain_s_coin(
    cards: FeedCards, store_path: Path
) -> None:
    """On a known chain the native asset is shown by its symbol."""
    cards._offchain_request(
        "gnosis", None, {"payment": 2 * 10**16, "payment_info": {"type": "native"}}
    )
    (card,) = feed_on_disk(store_path)
    assert card["fields"][0]["value"] == "Any"
    assert card["fields"][2]["value"] == "0.02 xDAI"


def test_a_failed_offchain_request_is_a_failed_card(
    cards: FeedCards, store_path: Path
) -> None:
    """Off-chain request failed, with the reason."""
    cards._offchain_request_failed(None, "price above max_payment")
    cards._offchain_request_failed(None, "z" * 300)
    card, long_one = feed_on_disk(store_path)
    assert long_one["fields"][-1]["value"] == "z" * 280
    assert card["title"] == "Off-chain request failed"
    assert card["fields"] == [
        {"label": AGENT_LABEL, "value": "Any"},
        {"label": "Reason", "value": "price above max_payment"},
    ]


def test_a_watched_transfer_that_cannot_be_carded_is_logged(
    cards: FeedCards,
    store_path: Path,
    fake_w3: FakeW3,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failure on the watcher's thread is reported, never lost."""
    fake_w3.eth.receipt = {"status": 1, "blockNumber": 7, "gasUsed": 1, "logs": []}

    def broken(*args: t.Any) -> None:
        raise RuntimeError("disk gone")

    monkeypatch.setattr(cards, "_settled", broken)
    cards.track_transfer(
        "testchain", RECIPIENT, 1, "0x", action_id=None, send=sends({"tx_hash": TX})
    )
    assert not feed_on_disk(store_path)
    assert "could not card transfer" in caplog.text


def test_the_recipient_is_the_to_field_of_a_token_transfer(
    cards: FeedCards, store_path: Path
) -> None:
    """The recipient, not the token, is decoded from the calldata."""
    recipient = "0x1234567890abcdef1234567890abcdef12345678"
    cards.track_transfer(
        "testchain",
        TOKEN,
        0,
        transfer_calldata(recipient, 1_000_000),
        action_id=None,
        send=sends({"tx_hash": TX, "status": "success"}),
    )
    (card,) = feed_on_disk(store_path)
    assert card["fields"][0] == {"label": TO_LABEL, "value": "0x1234...5678"}


def test_a_watched_transfer_that_reverts_is_a_failed_card(
    cards: FeedCards, store_path: Path, fake_w3: FakeW3
) -> None:
    """A status-0 receipt is Sending funds failed."""
    fake_w3.eth.receipt = {"status": 0, "blockNumber": 7, "gasUsed": 1, "logs": []}
    cards.track_transfer(
        "testchain", RECIPIENT, 1, "0x", action_id=None, send=sends({"tx_hash": TX})
    )
    (card,) = feed_on_disk(store_path)
    assert card["title"] == "Sending funds failed"


def test_closing_stops_a_running_watch_and_drops_queued_ones(
    test_signer: Signer,
    fake_w3: FakeW3,
    store_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """close() drops the queued watch; the running one ends at the stop."""
    monkeypatch.setattr(receipts, "RECEIPT_POLL_SECONDS", 0.01)
    fake_w3.eth.receipt = None  # pending for as long as anyone waits
    polling = threading.Event()
    closed = threading.Event()  # holds the running watch until close() returns
    real_read = fake_w3.eth.get_transaction_receipt

    def read(tx_hash: object) -> dict:
        polling.set()
        # else it could see the stop, return, and free the worker for the queued job
        assert closed.wait(5)
        return real_read(tx_hash)

    monkeypatch.setattr(fake_w3.eth, "get_transaction_receipt", read)
    feed = Feed(store_path, LifetimeCount(store_path))
    pool = ThreadPoolExecutor(max_workers=1)
    cards = FeedCards(feed, test_signer, pool)
    cards._sent("testchain", list, TX, None)
    assert polling.wait(5)  # the watch is running
    queued = "0x" + "cd" * 32
    cards._sent("testchain", list, queued, None)
    cards.close()
    closed.set()
    pool.shutdown(wait=True)  # the running watch noticed the stop
    assert f"transfer {queued} on testchain: watch dropped" in caplog.text
    assert f"transfer {TX} on testchain: watch dropped" not in caplog.text
    assert f"transfer {TX} on testchain: shut down while watched" in caplog.text
    assert not feed_on_disk(store_path)
    with pytest.raises(RuntimeError):
        cards._sent("testchain", list, TX, None)


def test_a_receipt_that_lands_as_the_stop_is_set_writes_no_card(
    test_signer: Signer,
    fake_w3: FakeW3,
    store_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The stop comes while the read is in flight: the mined answer is not carded."""
    feed = Feed(store_path, LifetimeCount(store_path))
    cards = FeedCards(feed, test_signer, InlineExecutor())

    def read(tx_hash: object) -> dict:
        cards._stop.set()
        return {"status": 1, "blockNumber": 7, "gasUsed": 1, "logs": []}

    monkeypatch.setattr(fake_w3.eth, "get_transaction_receipt", read)
    cards._sent("testchain", list, TX, None)
    assert not feed_on_disk(store_path)


def test_a_transfer_sent_during_shutdown_still_answers_its_send(
    test_signer: Signer, store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The card is best effort once the send went out: the caller gets the hash."""
    cards = FeedCards(Feed(store_path, LifetimeCount(store_path)), test_signer)
    cards.close()
    result = cards.track_transfer(
        "testchain", RECIPIENT, 1, "0x", action_id=None, send=sends({"tx_hash": TX})
    )
    assert result == {"tx_hash": TX}
    assert "sent during shutdown" in caplog.text


def test_an_unreadable_token_logs_no_rpc_url(
    cards: FeedCards, fake_w3: FakeW3, caplog: pytest.LogCaptureFixture
) -> None:
    """The token read's error is redacted in the log."""

    class Leaky(Token):
        def call(self) -> t.Any:
            raise ConnectionError("https://rpc.example/v2/" + SECRET)

    fake_w3.eth.contract = lambda address, abi: Leaky()  # type: ignore[attr-defined]
    cards.track_transfer(
        "testchain",
        TOKEN,
        0,
        transfer_calldata(RECIPIENT, 1),
        action_id=None,
        send=sends({"tx_hash": TX, "status": "success"}),
    )
    assert "could not read token" in caplog.text
    assert SECRET not in caplog.text


def test_a_request_with_no_mech_named_shows_the_mech_paid(
    cards: FeedCards, store_path: Path
) -> None:
    """The server picked and paid a mech: the card names it, not "Any"."""
    cards.track_offchain_request(
        tool="prediction",
        chain="testchain",
        mech=None,
        request=lambda: {"chain": "testchain", "mech": RECIPIENT, "completion": "hi"},
    )
    (card,) = feed_on_disk(store_path)
    assert card["fields"][0] == {"label": AGENT_LABEL, "value": "0xabab...abab"}


def track(cards: FeedCards, report: dict) -> None:
    """Card `report` as `MechService.request` hands it over: raised when every run failed."""
    failure = delivery_failure(report, "testchain", RECIPIENT)

    def request() -> dict:
        if failure is not None:
            raise failure
        return dict(report)

    with pytest.raises(MechDeliveryFailed) if failure else contextlib.nullcontext():
        cards.track_offchain_request(
            tool="prediction", chain="testchain", mech=None, request=request
        )


SETTLED_OUTCOMES = [
    pytest.param(
        {"delivery_results": {"7": inline(result_object("Yes"))}}, "Yes", id="envelope"
    ),
    pytest.param(
        {"failed_runs": {"7": {"error": "boom", "fault": "mech"}}},
        "Failed: boom",
        id="failed",
    ),
    pytest.param(
        {"delivery_results": {"7": {"requestId": "7", "status": "rejected"}}},
        "Failed: the mech rejected the request",
        id="rejected",
    ),
]


@pytest.mark.parametrize(
    ("late", "answer"),
    [
        pytest.param({"delivery_results": {"7": "Yes"}}, "Yes", id="answer"),
        *SETTLED_OUTCOMES,
    ],
)
def test_an_outcome_collected_by_a_replay_is_carded_once(
    cards: FeedCards, store_path: Path, late: dict, answer: str
) -> None:
    """Pending, then replayed with the outcome: it reaches the feed, with no Paid."""
    sent = {"chain": "testchain", "mech": RECIPIENT, "request_ids": ["7"]}
    for report in (
        {**sent, "pending_request_ids": ["7"], "payment": 5},
        {**sent, "replayed": True, "pending_request_ids": ["7"]},  # still waiting
        {**sent, "replayed": True, **late},
        {**sent, "replayed": True, **late},  # once
    ):
        track(cards, report)
    first, settled = feed_on_disk(store_path)
    assert [f["value"] for f in first["fields"]] == [
        "0xabab...abab",
        "No answer",
        "5 base units",
    ]
    assert settled["fields"] == [
        {"label": AGENT_LABEL, "value": "0xabab...abab"},
        {"label": ANSWER_LABEL, "value": answer},
    ]


def test_a_replay_after_mech_result_took_the_failure_writes_nothing(
    cards: FeedCards, store_path: Path
) -> None:
    """The replay no longer has the outcome, so its "No answer" card stands."""
    sent = {"chain": "testchain", "mech": RECIPIENT, "request_ids": ["7"]}
    track(cards, {**sent, "pending_request_ids": ["7"]})
    track(cards, {**sent, "replayed": True, "unrecoverable_request_ids": ["7"]})
    (card,) = feed_on_disk(store_path)
    assert card["fields"][1] == {"label": ANSWER_LABEL, "value": "No answer"}


@pytest.mark.parametrize(
    "delivered",
    ["[" * 100_000, inline("[" * 100_000)],
    ids=["delivery", "response"],  # the value as an id overflows an env var on Windows
)
def test_a_paid_answer_too_deep_to_parse_is_still_returned_and_carded(
    cards: FeedCards, store_path: Path, delivered: t.Any
) -> None:
    """The session must not read a paid, answered request as an error."""
    report = {"chain": "testchain", "delivery_results": {"1": delivered}}
    assert (
        cards.track_offchain_request(
            tool="prediction", chain="testchain", mech=None, request=lambda: report
        )
        is report
    )
    assert len(feed_on_disk(store_path)) == 1


@pytest.mark.parametrize(
    ("outcome", "answer"),
    [
        pytest.param({"completion": "Yes"}, "Yes", id="completion"),
        *SETTLED_OUTCOMES,
    ],
)
def test_a_replay_of_a_settled_request_writes_nothing(
    cards: FeedCards, store_path: Path, outcome: dict, answer: str
) -> None:
    """Its first card already holds the outcome and the payment."""
    sent = {"chain": "testchain", "request_ids": ["7"], **outcome}
    for report in (sent, {**sent, "replayed": True}):
        track(cards, report)
    (card,) = feed_on_disk(store_path)
    assert card["fields"][1] == {"label": ANSWER_LABEL, "value": answer}


def test_a_delivery_the_mech_failed_is_carded_as_paid_with_its_reason(
    cards: FeedCards, store_path: Path
) -> None:
    """The error still reaches the session; the card says why and what was charged."""
    report = {
        "request_ids": ["9"],
        "payment": 2 * 10**16,
        "payment_info": {"type": "native"},
        "failed_runs": {"9": {"error": "boom", "fault": "mech"}},
    }
    failure = delivery_failure(report, "gnosis", RECIPIENT)

    def request() -> dict:
        raise t.cast(MechDeliveryFailed, failure)

    with pytest.raises(MechDeliveryFailed):
        cards.track_offchain_request(
            tool="prediction", chain=None, mech=None, request=request
        )
    (card,) = feed_on_disk(store_path)
    assert [f["value"] for f in card["fields"]] == [
        "0xabab...abab",
        "Failed: boom",
        "0.02 xDAI",
    ]


def test_a_replay_with_no_request_id_writes_nothing(
    cards: FeedCards, store_path: Path
) -> None:
    """With no id to key the answer by, a replay cannot tell it was carded."""
    sent = {"chain": "testchain", "completion": "Yes"}
    for report in (sent, {**sent, "replayed": True}):
        cards.track_offchain_request(
            tool="prediction",
            chain="testchain",
            mech=None,
            request=functools.partial(dict, report),
        )
    assert len(feed_on_disk(store_path)) == 1


def test_an_unwaited_token_transfer_reads_its_token_on_the_watcher(
    app_config: AppConfig,
    test_signer: Signer,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The caller's thread never waits on the token's own reads."""
    # nothing an earlier test cached may stand in for a read
    monkeypatch.setattr(tokens_module, "_decimals_cache", {})
    monkeypatch.setattr(tokens_module, "_symbol_cache", {})
    contracts: list[str] = []

    def contract(address: str, abi: t.Any) -> Token:
        contracts.append(address)
        return Token()

    fake_w3.eth.contract = contract  # type: ignore[attr-defined]
    idle = feed_cards(app_config, test_signer)  # its watcher never runs
    idle.track_transfer(
        "testchain",
        TOKEN,
        0,
        transfer_calldata(RECIPIENT, 10**6),
        action_id=None,
        send=sends({"tx_hash": TX, "status": "pending"}),
    )
    assert not contracts


def test_a_request_on_the_default_chain_is_paid_in_that_chain_s_coin(
    cards: FeedCards, store_path: Path
) -> None:
    """The session named no chain: the report's chain prices the card."""
    cards.track_offchain_request(
        tool="prediction",
        chain=None,
        mech=None,
        request=lambda: {
            "chain": "gnosis",
            "mech": RECIPIENT,
            "payment": 2 * 10**16,
            "payment_info": {"type": "native"},
        },
    )
    (card,) = feed_on_disk(store_path)
    assert card["fields"][2] == {"label": PAID_LABEL, "value": "0.02 xDAI"}


def test_the_report_s_mech_and_chain_win_over_the_session_s(
    cards: FeedCards, store_path: Path
) -> None:
    """The card names the mech the server picked and paid, on the chain it paid on."""
    cards.track_offchain_request(
        tool="prediction",
        chain="testchain",
        mech=TOKEN,
        request=lambda: {
            "chain": "gnosis",
            "mech": RECIPIENT,
            "payment": 2 * 10**16,
            "payment_info": {"type": "native"},
        },
    )
    (card,) = feed_on_disk(store_path)
    assert card["fields"][0] == {"label": AGENT_LABEL, "value": "0xabab...abab"}
    assert card["fields"][2] == {"label": PAID_LABEL, "value": "0.02 xDAI"}


def test_a_request_with_no_chain_known_is_paid_in_base_units(
    cards: FeedCards, store_path: Path
) -> None:
    """Without a chain the asset cannot be named: the amount stays in base units."""
    cards._offchain_request(
        None, RECIPIENT, {"payment": 7, "payment_info": {"type": "native"}}
    )
    (card,) = feed_on_disk(store_path)
    assert card["fields"][2] == {"label": PAID_LABEL, "value": "7 base units"}


def test_a_refused_request_is_a_failed_card(cards: FeedCards, store_path: Path) -> None:
    """A mech's refusal paid nothing: it is carded as failed."""

    def refused() -> dict:
        raise MechRefused("rule 'mech-request-rejected': 400")

    with pytest.raises(MechRefused):
        cards.track_offchain_request(
            tool="prediction", chain="testchain", mech=None, request=refused
        )
    (card,) = feed_on_disk(store_path)
    assert card["title"] == "Off-chain request failed"


@pytest.mark.parametrize(
    "error",
    [
        SignerError("rule 'x': refused"),
        SendUnknown(TX, held=True),
        ReplayRefused("request 'r' is already in flight; retry shortly"),
    ],
    ids=["refused", "unanswered", "replay"],
)
def test_a_signer_failure_of_a_request_is_not_carded(
    cards: FeedCards, store_path: Path, error: SignerError
) -> None:
    """The mech flow keeps it as spend-uncertain: "failed" could be untrue."""

    def fails() -> dict:
        raise error

    with pytest.raises(type(error)):
        cards.track_offchain_request(
            tool="prediction", chain="testchain", mech=None, request=fails
        )
    assert not feed_on_disk(store_path)


def test_the_daemon_pool_runs_jobs_and_drops_the_queued_ones_on_close() -> None:
    """Jobs run on daemon threads; after shutdown nothing runs and submits are refused."""
    pool = DaemonPool(1)
    assert all(thread.daemon for thread in pool._threads)
    done = threading.Event()
    assert pool.submit(done.set).result(timeout=5) is None

    def minus(a: int, *, b: int) -> int:
        return a - b

    assert pool.submit(minus, 5, b=2).result(timeout=5) == 3
    assert pool.submit(lambda: 1 / 0).exception(timeout=5) is not None
    gate = threading.Event()
    pool.submit(gate.wait, 5)
    later = pool.submit(done.clear)
    pool.shutdown(wait=False, cancel_futures=True)
    gate.set()
    assert later.cancelled()
    with pytest.raises(RuntimeError):
        pool.submit(done.set)
    joined = DaemonPool(1)
    joined.shutdown(wait=True)
    assert not any(thread.is_alive() for thread in joined._threads)


def test_a_job_submitted_as_the_pool_shuts_down_is_cancelled_not_stranded() -> None:
    """A shutdown racing a submit waits for its put, then drops that job too."""
    pool = DaemonPool(1)
    gate = threading.Event()
    pool.submit(gate.wait, 5)  # the worker is busy: the next job stays queued
    jobs = pool._jobs
    real_put = jobs.put
    closer = threading.Thread(
        target=pool.shutdown, kwargs={"wait": False, "cancel_futures": True}
    )

    def put(item: t.Any, *args: t.Any, **kwargs: t.Any) -> None:
        if item is not None and not closer.is_alive():
            closer.start()
            closer.join(0.2)  # unlocked, the shutdown would finish here
        real_put(item, *args, **kwargs)

    jobs.put = put  # type: ignore[method-assign]
    raced = pool.submit(lambda: None)
    closer.join(5)
    gate.set()
    assert raced.cancelled()


def answer_reads(answers: list) -> t.Callable[[object], dict]:
    """Answer each receipt read with the next answer, raising the errors."""

    def read(tx_hash: object) -> dict:
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    return read


def test_a_transient_read_error_keeps_the_watch_going(
    cards: FeedCards,
    store_path: Path,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A read that fails is one failed poll, logged without the RPC's text."""
    monkeypatch.setattr(receipts, "RECEIPT_POLL_SECONDS", 0.01)
    answers: list = [
        ConnectionError("https://rpc.example/v2/" + SECRET + " down"),
        ConnectionError("again"),
        {"status": 1, "blockNumber": 7, "gasUsed": 1, "logs": []},
    ]
    monkeypatch.setattr(fake_w3.eth, "get_transaction_receipt", answer_reads(answers))
    cards.track_transfer(
        "testchain", RECIPIENT, 1, "0x", action_id=None, send=sends({"tx_hash": TX})
    )
    (card,) = feed_on_disk(store_path)
    assert card["title"] == "Sent funds"
    assert caplog.text.count("receipt read of") == 1
    assert "on testchain failed" in caplog.text
    assert "raised at:" in caplog.text  # its frames, for a bug in Connect's own read
    assert SECRET not in caplog.text


def test_a_receipt_unreadable_through_the_wait_is_said_so(
    cards: FeedCards,
    store_path: Path,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Not "unsettled": a transfer that may have landed was never readable, and why."""
    monkeypatch.setattr(receipts, "MAX_RECEIPT_TIMEOUT", 0.05)
    monkeypatch.setattr(receipts, "RECEIPT_POLL_SECONDS", 0.01)

    def down(_tx_hash: t.Any) -> t.Any:
        raise ConnectionError("https://rpc.example/v2/" + SECRET + " down")

    monkeypatch.setattr(fake_w3.eth, "get_transaction_receipt", down)
    cards.track_transfer(
        "testchain", RECIPIENT, 1, "0x", action_id=None, send=sends({"tx_hash": TX})
    )
    assert not feed_on_disk(store_path)
    assert "receipt unreadable through the wait (ConnectionError" in caplog.text
    assert "unsettled after the wait" not in caplog.text
    assert SECRET not in caplog.text


def test_a_read_error_then_pending_reads_is_unsettled_not_unreadable(
    cards: FeedCards,
    store_path: Path,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A later read that worked says "not mined yet": the earlier failure no longer stands."""
    # a clock that moves one step per look: one failed read, one pending, then the deadline
    ticks = iter(range(100))
    monkeypatch.setattr(
        receipts, "time", types.SimpleNamespace(monotonic=lambda: next(ticks))
    )
    monkeypatch.setattr(receipts, "MAX_RECEIPT_TIMEOUT", 3)
    monkeypatch.setattr(receipts, "RECEIPT_POLL_SECONDS", 0)
    answers: list = [ConnectionError("x"), TransactionNotFound("n")]
    monkeypatch.setattr(fake_w3.eth, "get_transaction_receipt", answer_reads(answers))
    cards.track_transfer(
        "testchain", RECIPIENT, 1, "0x", action_id=None, send=sends({"tx_hash": TX})
    )
    assert not feed_on_disk(store_path)
    assert "unsettled after the wait; no card" in caplog.text
    assert "receipt unreadable" not in caplog.text


def test_a_transfer_not_yet_mined_is_no_read_error(
    cards: FeedCards,
    store_path: Path,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Not found is the usual answer while it waits, and is not logged."""
    monkeypatch.setattr(receipts, "RECEIPT_POLL_SECONDS", 0.01)
    answers: list = [
        TransactionNotFound("not mined yet"),
        {"status": 1, "blockNumber": 7, "gasUsed": 1, "logs": []},
    ]
    monkeypatch.setattr(fake_w3.eth, "get_transaction_receipt", answer_reads(answers))
    cards.track_transfer(
        "testchain", RECIPIENT, 1, "0x", action_id=None, send=sends({"tx_hash": TX})
    )
    (card,) = feed_on_disk(store_path)
    assert card["title"] == "Sent funds"
    assert "receipt read of" not in caplog.text


def test_a_signer_replay_refusal_is_not_a_failed_transfer(
    cards: FeedCards, store_path: Path
) -> None:
    """A retry refused before signing: the transfer it names has its own card."""

    def in_flight() -> Settled:
        raise ReplayRefused("request 'r' is already in flight; retry shortly")

    with pytest.raises(ReplayRefused):
        cards.track_transfer(
            "testchain", RECIPIENT, 1, "0x", action_id=None, send=in_flight
        )
    assert not feed_on_disk(store_path)


def test_a_transfer_with_dirty_address_padding_is_not_a_transfer() -> None:
    """Calldata the ABI does not decode is no transfer, never a guessed one."""
    assert decode_transfer("0xa9059cbb" + "ff" * 32 + "00" * 32) is None
    assert decode_transfer(transfer_calldata(RECIPIENT, 5) + "00" * 32) is None
    assert decode_transfer(transfer_calldata(RECIPIENT, 5)) == (RECIPIENT, 5)


def test_an_unexpected_decode_error_is_raised_not_read_as_no_transfer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A library bug must not silently drop every ERC-20 Sent funds card."""

    def broken(types: list, data: bytes) -> tuple:
        raise TypeError("the decoder changed")

    monkeypatch.setattr(safe, "abi_decode", broken)
    with pytest.raises(TypeError):
        decode_transfer(transfer_calldata(RECIPIENT, 5))


@pytest.mark.parametrize(
    ("label", "word"),
    [
        (TO_LABEL, "To"),
        (AMOUNT_LABEL, "Amount"),
        (TRANSACTION_LABEL, "Transaction"),
        (AGENT_LABEL, "Agent"),
        (ANSWER_LABEL, "Answer"),
        (PAID_LABEL, "Paid"),
    ],
)
def test_each_card_label_is_the_word_pearl_shows(label: str, word: str) -> None:
    """The labels are user-facing words the README documents, not free strings."""
    assert label == word
