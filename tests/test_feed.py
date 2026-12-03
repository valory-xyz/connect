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

"""Tests for Pearl's feed and the lifetime Transactions count."""

import errno
import json
import os
import threading
import typing as t
from pathlib import Path

import pytest

from connect import feed as feed_module
from connect.feed import (
    AGENT_ROLE,
    Counted,
    EVENT_KIND,
    FAILED_TITLES,
    FEED_FILE,
    FIELD_VALUE_CHARS,
    Feed,
    FeedEventField,
    FeedTitle,
    FeedWriteError,
    KEY_FIELD,
    LIFETIME_COUNT_FILE,
    LifetimeCount,
    MESSAGE_KIND,
    Message,
    REASON_LABEL,
    TITLE_BOUGHT,
    TITLE_SENT,
    TITLE_SETTING,
    TITLE_SOLD,
    TradeTitle,
    UNKNOWN_FAILURE,
    USER_ROLE,
    mech_key,
    tx_key,
)

from tests.conftest import feed_on_disk

NO_CARDS = lambda: Counted(0, 0)  # noqa: E731  # an empty feed's floor
AMOUNT: list[FeedEventField] = [{"label": "Amount", "value": "25.00 USDG"}]


def seeded(store_path: Path, nonce: int = 5) -> LifetimeCount:
    """Return a count seeded from `nonce`."""
    count = LifetimeCount(store_path)
    count.seed(lambda: nonce, floor=NO_CARDS)
    return count


def test_a_card_is_one_feed_line_in_the_contract_shape(store_path: Path) -> None:
    """id, ts, kind, title and display-ready fields, as Pearl renders them."""
    feed = Feed(store_path, seeded(store_path))
    feed.event(TITLE_BOUGHT, AMOUNT)
    (line,) = feed_on_disk(store_path)
    assert line["id"] == 1
    assert isinstance(line["ts"], int)
    assert line["kind"] == "event"
    assert line["title"] == TITLE_BOUGHT
    assert line["fields"] == AMOUNT


def test_every_trade_title_has_a_failed_form() -> None:
    """A skill may report any trade as failed, so none may lack its failed title."""
    assert set(t.get_args(TradeTitle)) <= set(FAILED_TITLES)


def test_ids_keep_increasing_across_restarts(store_path: Path) -> None:
    """A new process continues after the highest id on disk, skipping junk lines."""
    count = seeded(store_path)
    Feed(store_path, count).event(TITLE_SETTING, [])
    with (store_path / FEED_FILE).open("a", encoding="utf-8") as f:
        f.write('not json\n{"id": true}\n["list"]\n{"id": 7, "kind": "event"}\n')
    Feed(store_path, count).event(TITLE_SETTING, [])
    assert feed_lines_ids(store_path) == [1, 7, 8]


def test_a_bool_id_is_not_an_id(store_path: Path) -> None:
    """A feed holding only `{"id": true}` starts at 1, not after True."""
    (store_path / FEED_FILE).write_text('{"id": true}\n', encoding="utf-8")
    entry = Feed(store_path, seeded(store_path)).event(TITLE_SETTING, [])
    assert entry is not None
    assert entry["id"] == 1


def test_one_transaction_has_one_key_however_its_hash_is_cased() -> None:
    """The receipt and the watcher may case a hash differently: still one card."""
    assert tx_key("0xABCdef") == tx_key("0xabcDEF") == "tx:0xabcdef"
    assert mech_key("7", answered=True) == "mech:7"
    assert mech_key("7", answered=False) == "mech:7:unanswered"


def feed_lines_ids(store_path: Path) -> list[int]:
    """Return the ids of the parseable entry lines."""
    ids = []
    for line in (store_path / FEED_FILE).read_text(encoding="utf-8").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and type(entry.get("id")) is int:
            ids.append(entry["id"])
    return ids


def test_an_unreadable_feed_starts_ids_from_the_clock(
    store_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ids still stay above anything already written when the file cannot be read."""
    (store_path / FEED_FILE).mkdir()  # opening a directory raises an OSError
    monkeypatch.setattr(feed_module.time, "time", lambda: 1_000_000)
    feed = Feed(store_path, seeded(store_path))
    assert feed._next_id == 1_000_001  # pylint: disable=protected-access


def test_a_keyed_card_waits_for_the_keys_a_failed_scan_missed(
    store_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A repeat is still dropped after a start-up read failed: never a second card."""
    count = seeded(store_path, nonce=3)
    Feed(store_path, count).event(TITLE_BOUGHT, AMOUNT, key="a1")
    entries = Feed._entries  # pylint: disable=protected-access

    def unreadable(_feed: Feed) -> t.Iterator[dict]:
        raise OSError(errno.EIO, "I/O error")

    monkeypatch.setattr(Feed, "_entries", unreadable)
    feed = Feed(store_path, count)
    with pytest.raises(FeedWriteError):
        feed.event(TITLE_BOUGHT, AMOUNT, key="a1")
    assert feed.event(TITLE_BOUGHT, AMOUNT) is not None  # an unkeyed card is written
    monkeypatch.setattr(Feed, "_entries", entries)
    assert feed.event(TITLE_BOUGHT, AMOUNT, key="a1") is None
    assert feed.event(TITLE_BOUGHT, AMOUNT, key="a2") is not None
    assert len(feed_on_disk(store_path)) == 3
    assert count.value == 6


def test_a_repeated_key_writes_one_card_and_counts_once(store_path: Path) -> None:
    """A skill reporting the same action twice gets one card."""
    count = seeded(store_path, nonce=3)
    feed = Feed(store_path, count)
    assert feed.event(TITLE_BOUGHT, AMOUNT, key="a1") is not None
    assert feed.event(TITLE_BOUGHT, AMOUNT, key="a1") is None
    assert len(feed_on_disk(store_path)) == 1
    assert count.value == 4


@pytest.mark.parametrize(
    ("fields", "failure"),
    [
        ([{"label": "Market", "value": "a"}, {"label": "Market", "value": "b"}], None),
        ([{"label": "Reason", "value": "market closed"}], "slippage"),
    ],
    ids=["two-markets", "a-second-reason"],
)
def test_a_card_with_a_repeated_label_is_refused(
    store_path: Path, fields: list[FeedEventField], failure: str | None
) -> None:
    """A reader keys fields by label: a second one would be lost from the chat's view."""
    feed = Feed(store_path, seeded(store_path))
    with pytest.raises(ValueError, match="two fields are labelled"):
        feed.event(TITLE_BOUGHT, fields, failure=failure)
    assert not (store_path / FEED_FILE).exists()


def test_only_recent_keys_are_remembered(
    store_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The oldest key is forgotten past the bound, so memory stays flat."""
    monkeypatch.setattr(feed_module, "MAX_SEEN_KEYS", 2)
    feed = Feed(store_path, seeded(store_path))
    for key in ("a", "b", "c"):
        feed.event(TITLE_SETTING, [], key=key)
    assert feed.event(TITLE_SETTING, [], key="b") is None  # still inside a bound of 2
    assert feed.event(TITLE_SETTING, [], key="a") is not None
    assert feed.event(TITLE_SETTING, [], key="c") is None


@pytest.mark.parametrize(
    ("title", "counted"),
    [
        ("Opened a position", True),
        ("Closed a position", True),
        ("Redeemed a position", True),
        ("Bought a Stock Token", True),
        ("Sold a Stock Token", True),
        ("Sent funds", True),
        ("Off-chain request", False),
    ],
)
def test_only_successful_trades_and_transfers_count(
    store_path: Path, title: FeedTitle, counted: bool
) -> None:
    """Off-chain requests, settings changes and failures leave the count alone."""
    count = seeded(store_path, nonce=10)
    feed = Feed(store_path, count)
    feed.event(title, [])
    feed.event(title, [], failure="reverted")
    feed.event(TITLE_SETTING, [])
    assert count.value == (11 if counted else 10)


def test_a_failed_card_takes_the_failed_title_and_the_reason(
    store_path: Path,
) -> None:
    """The action's fields stay, followed by the reason."""
    feed = Feed(store_path, seeded(store_path))
    feed.event(TITLE_SENT, AMOUNT, failure="the transaction reverted")
    (first,) = feed_on_disk(store_path)
    assert first["title"] == "Sending funds failed"
    assert first["fields"] == [
        *AMOUNT,
        {"label": "Reason", "value": "the transaction reverted"},
    ]


def test_a_card_with_no_failed_form_is_refused_as_failed(store_path: Path) -> None:
    """A setting change only succeeds: never a made-up "Changed a setting failed"."""
    feed = Feed(store_path, seeded(store_path))
    with pytest.raises(ValueError, match="has no failed form"):
        feed.event(TITLE_SETTING, [], failure="Unknown")
    assert not (store_path / FEED_FILE).exists()


@pytest.mark.parametrize("chars", [FIELD_VALUE_CHARS, FIELD_VALUE_CHARS + 1])
def test_a_failed_card_s_reason_is_held_to_a_field_value_s_limit(
    store_path: Path, chars: int
) -> None:
    """The Reason is one of the card's fields, so FIELD_VALUE_CHARS bounds it."""
    feed = Feed(store_path, seeded(store_path))
    if chars <= FIELD_VALUE_CHARS:
        assert feed.event(TITLE_BOUGHT, AMOUNT, failure="r" * chars) is not None
        return
    with pytest.raises(ValueError, match="field value"):
        feed.event(TITLE_BOUGHT, AMOUNT, failure="r" * chars)
    assert not (store_path / FEED_FILE).exists()


@pytest.mark.parametrize("failure", ["", "  "])
def test_a_failed_card_without_a_reason_is_refused(
    store_path: Path, failure: str
) -> None:
    """A failed card always says why: a blank reason is a caller's bug."""
    feed = Feed(store_path, seeded(store_path))
    with pytest.raises(ValueError, match="needs a reason"):
        feed.event(TITLE_SENT, AMOUNT, failure=failure)
    assert not (store_path / FEED_FILE).exists()


@pytest.mark.parametrize(
    "field",
    [
        {"label": "Market", "value": "m", "url": "javascript:alert(1)"},
        {"label": "Market", "value": "m", "url": "http://polymarket.com/x"},
        {
            "label": "Market",
            "value": "m",
            "url": "https://x.example/" + "a" * (500 - 18 + 1),
        },
        {"label": " ", "value": "m"},
        {"label": "Market", "value": ""},
        {"label": "Market", "value": "  "},
        {"label": "L" * 61, "value": "m"},
        {"label": "Market", "value": "v" * 301},
    ],
    ids=[
        "script",
        "http",
        "long-url",
        "blank-label",
        "blank-value",
        "whitespace-value",
        "long-label",
        "long-value",
    ],
)
def test_a_card_field_pearl_would_not_show_is_refused_on_any_path(
    store_path: Path, caplog: pytest.LogCaptureFixture, field: FeedEventField
) -> None:
    """The route's rules hold for a server card too: no unsafe link reaches Pearl."""
    feed = Feed(store_path, seeded(store_path))
    with pytest.raises(ValueError, match="a field"):
        feed.event(TITLE_SENT, [field])
    with caplog.at_level("ERROR", logger="agent"):
        assert feed.note(TITLE_SENT, [field]) is None  # never raises
    (refused,) = [r for r in caplog.records if "was refused" in r.getMessage()]
    assert refused.exc_info  # where the bad card was built
    assert not (store_path / FEED_FILE).exists()


def test_a_field_at_each_limit_is_written(store_path: Path) -> None:
    """The limits are inclusive, as the route's are."""
    feed = Feed(store_path, seeded(store_path))
    field: FeedEventField = {
        "label": "L" * 60,
        "value": "v" * 300,
        "url": "https://x.example/" + "a" * (500 - 18),
    }
    assert feed.event(TITLE_SENT, [field]) is not None


def test_a_note_with_a_blank_reason_still_writes_its_failed_card(
    store_path: Path,
) -> None:
    """The action already stands: a missing reason must not raise over its error."""
    feed = Feed(store_path, seeded(store_path))
    card = feed.note(TITLE_SENT, AMOUNT, failure=" ")
    assert card is not None
    assert card["fields"][-1] == {"label": REASON_LABEL, "value": UNKNOWN_FAILURE}


def test_a_close_that_fails_is_a_write_failure_note_swallows(
    store_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A filesystem may report a failed write only at close: never a bare OSError."""
    feed = Feed(store_path, seeded(store_path))
    real_close = os.close
    closes: list[int] = []

    def failing_close(fd: int) -> None:
        closes.append(fd)
        real_close(fd)
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(feed_module.os, "close", failing_close)
    with pytest.raises(FeedWriteError):
        feed.event(TITLE_BOUGHT, AMOUNT)
    with caplog.at_level("ERROR", logger="agent"):
        assert feed.note(TITLE_BOUGHT, AMOUNT) is None
    assert f"could not write to {FEED_FILE}" in caplog.text
    assert len(closes) == 2  # each descriptor closed once, the failure included


def test_a_write_error_outranks_a_later_close_error(
    store_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The write's cause is what an operator needs: the close's comes second."""
    feed = Feed(store_path, seeded(store_path))
    real_close = os.close

    def no_space(fd: int, data: bytes) -> int:
        raise OSError(errno.ENOSPC, "No space left on device")

    def failing_close(fd: int) -> None:
        real_close(fd)
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(feed_module.os, "write", no_space)
    monkeypatch.setattr(feed_module.os, "close", failing_close)
    with pytest.raises(FeedWriteError) as failed:
        feed.event(TITLE_BOUGHT, AMOUNT)
    assert t.cast(OSError, failed.value.__cause__).errno == errno.ENOSPC


def test_a_card_the_disk_refused_is_named_in_the_log(
    store_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """note() swallows the write failure, but says which card it dropped."""
    feed = Feed(store_path, seeded(store_path))
    monkeypatch.setattr(feed_module.os, "write", ShortWrites(then_full=True))
    assert feed.note(TITLE_SENT, AMOUNT, key="tx:1") is None
    assert any(
        TITLE_SENT in r.getMessage() and "tx:1" in r.getMessage()
        for r in caplog.records
    )


def test_an_exchange_writes_both_lines_with_the_client_id(store_path: Path) -> None:
    """The user's line and the reply share the client id; extra reply fields ride along."""
    feed = Feed(store_path, seeded(store_path))
    message, reply = feed.exchange("hi", "c1", "hello", launch={"launched": True})
    assert feed_on_disk(store_path) == [message, reply]
    assert (message["role"], message["client_id"]) == ("user", "c1")
    assert (reply["role"], reply["client_id"]) == ("agent", "c1")
    assert reply["launch"] == {"launched": True}
    assert reply["id"] == message["id"] + 1


def test_an_unwritable_card_is_not_remembered_or_counted(
    store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Raise on event; the key stays free and nothing is counted, so a retry writes it."""
    count = seeded(store_path, nonce=1)
    feed = Feed(store_path, count)
    (store_path / FEED_FILE).mkdir()
    with pytest.raises(FeedWriteError):
        feed.event(TITLE_BOUGHT, AMOUNT, key="a1")
    assert count.value == 1
    assert feed.note(TITLE_BOUGHT, AMOUNT, key="a1") is None
    assert "could not write" in caplog.text
    (store_path / FEED_FILE).rmdir()
    assert feed.event(TITLE_BOUGHT, AMOUNT, key="a1") is not None
    assert count.value == 2


def test_an_unreadable_feed_is_logged_when_read(
    store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """recent() reports a feed it cannot read instead of hiding it."""
    feed = Feed(store_path, seeded(store_path))
    (store_path / FEED_FILE).mkdir()
    assert feed.recent(3, EVENT_KIND) is None  # not an empty feed
    assert "could not read feed.jsonl" in caplog.text


def test_recent_returns_the_newest_entries_oldest_first(store_path: Path) -> None:
    """Junk lines are skipped and a missing feed is empty."""
    feed = Feed(store_path, seeded(store_path))
    assert feed.recent(2, EVENT_KIND) == []
    for name in ("a", "b", "c"):  # any text: the reader, not the titles, is tested
        feed.event(t.cast(FeedTitle, name), [])
    with (store_path / FEED_FILE).open("a", encoding="utf-8") as f:
        f.write("junk\n[1]\n")
    for turn in range(3):  # chat lines after the cards never crowd them out
        feed.exchange("hi", f"c{turn}", "hello")
    assert [e["title"] for e in feed.recent(2, EVENT_KIND) or []] == ["b", "c"]
    assert [e["text"] for e in feed.recent(1, MESSAGE_KIND) or []] == ["hello"]


@pytest.mark.parametrize(
    "line",
    [{}, {"role": USER_ROLE, "text": 5}, {"role": "system", "text": "x"}],
    ids=["no-fields", "text-not-a-string", "unknown-role"],
)
def test_recent_messages_leaves_out_a_line_feed_would_not_write(
    store_path: Path, line: dict
) -> None:
    """What exchange wrote reads back typed; a chat line Feed would not write is left out."""
    feed = Feed(store_path, seeded(store_path))
    feed.exchange("hi", "c1", "hello")
    with (store_path / FEED_FILE).open("a", encoding="utf-8") as stray:
        stray.write(
            json.dumps({"id": 99, "ts": 0, "kind": MESSAGE_KIND, **line}) + "\n"
        )
    assert feed.recent_messages(10) == [
        Message(USER_ROLE, "hi"),
        Message(AGENT_ROLE, "hello"),
    ]


@pytest.mark.parametrize("block", [1, 7, 64 * 1024])
def test_recent_reads_the_tail_in_blocks_of_any_size(
    store_path: Path, monkeypatch: pytest.MonkeyPatch, block: int
) -> None:
    """Lines split across blocks, multi-byte text and a torn last line read as a whole read would."""
    monkeypatch.setattr(feed_module, "TAIL_BLOCK_BYTES", block)
    feed = Feed(store_path, seeded(store_path))
    for name in ("été", "b", "c", "d"):  # any text: the reader is tested
        feed.event(t.cast(FeedTitle, name), [])
    with (store_path / FEED_FILE).open("a", encoding="utf-8") as f:
        f.write('{"id": 99, "kind": "event", "ti')  # a crash tore the last line
    assert [e["title"] for e in feed.recent(10, EVENT_KIND) or []] == [
        "été",
        "b",
        "c",
        "d",
    ]
    assert [e["title"] for e in feed.recent(2, EVENT_KIND) or []] == ["c", "d"]


def test_the_count_seeds_once_from_the_nonce_and_persists(store_path: Path) -> None:
    """A restart keeps the saved count rather than re-reading the nonce."""
    count = LifetimeCount(store_path)
    assert count.value is None
    count.add_one(1)  # before the seed: already in the nonce it will read
    count.seed(lambda: 42, floor=NO_CARDS)
    count.add_one(2)
    saved = json.loads((store_path / LIFETIME_COUNT_FILE).read_text())
    assert (saved["count"], saved["seeded_from_nonce"]) == (43, 42)
    again = LifetimeCount(store_path)
    again.seed(lambda: 0, floor=NO_CARDS)
    assert again.value == 43


def test_cards_written_at_once_are_each_counted(
    store_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A card counted late cannot fall behind a newer card's `through`."""
    count = seeded(store_path)
    feed = Feed(store_path, count)
    add_one = count.add_one
    first_in, second_in, release = (threading.Event() for _ in range(3))

    def held(card_id: int) -> None:
        if not first_in.is_set():
            first_in.set()
            release.wait(5)
        else:
            second_in.set()
        add_one(card_id)

    monkeypatch.setattr(count, "add_one", held)
    first = threading.Thread(target=feed.event, args=(TITLE_BOUGHT, AMOUNT))
    first.start()
    assert first_in.wait(5)
    second = threading.Thread(target=feed.event, args=(TITLE_SENT, AMOUNT))
    second.start()
    assert not second_in.wait(0.5)
    release.set()
    first.join(5)
    second.join(5)
    assert count.value == 7


def test_a_count_seeded_on_an_empty_feed_still_catches_up(
    store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """`through` 0, what a seed on an empty feed saves, is kept: a later card is added back."""
    Feed(store_path, LifetimeCount(store_path)).event(TITLE_BOUGHT, AMOUNT)
    (store_path / LIFETIME_COUNT_FILE).write_text('{"count": 3, "through": 0}')
    count = LifetimeCount(store_path)
    Feed(store_path, count)
    assert count.value == 4
    assert "holds no usable" not in caplog.text


def test_a_counted_card_whose_count_was_not_saved_is_added_at_restart(
    store_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A card past the saved count's `through` reaches the figure, once, on the next start."""
    count = seeded(store_path)
    feed = Feed(store_path, count)
    feed.event(TITLE_BOUGHT, AMOUNT)
    real = feed_module.write_private

    def refuse(path: Path, text: str) -> None:
        if path.name.startswith(LIFETIME_COUNT_FILE):
            raise OSError(errno.ENOSPC, "no space left")
        real(path, text)

    monkeypatch.setattr(feed_module, "write_private", refuse)
    feed.event(TITLE_SENT, AMOUNT)  # in the feed; its count never saved
    feed.event(TITLE_SENT, AMOUNT, failure="reverted")
    feed.event(TITLE_SETTING, [])
    monkeypatch.setattr(feed_module, "write_private", real)
    restarted = LifetimeCount(store_path)
    assert restarted.value == 6
    Feed(store_path, restarted)
    assert restarted.value == 7
    again = LifetimeCount(store_path)
    Feed(store_path, again)
    assert again.value == 7


@pytest.mark.parametrize("through", ['"x"', "null", "-1"])
def test_a_count_with_no_usable_through_adds_no_card_back(
    store_path: Path, caplog: pytest.LogCaptureFixture, through: str
) -> None:
    """A saved count that names no usable feed id is kept as it is, and said so."""
    feed = Feed(store_path, seeded(store_path))
    feed.event(TITLE_BOUGHT, AMOUNT)
    (store_path / LIFETIME_COUNT_FILE).write_text(
        f'{{"count": 3, "through": {through}}}'
    )
    count = LifetimeCount(store_path)
    Feed(store_path, count)
    assert count.value == 3
    assert f"{LIFETIME_COUNT_FILE} holds no usable through" in caplog.text


def test_a_feed_that_lost_its_tail_still_counts_its_next_card(store_path: Path) -> None:
    """New ids start above the count's `through`, so no new card is taken as counted."""
    count = seeded(store_path)
    feed = Feed(store_path, count)
    for _ in range(3):
        feed.event(TITLE_BOUGHT, AMOUNT)
    (store_path / FEED_FILE).unlink()
    restarted = LifetimeCount(store_path)
    Feed(store_path, restarted).event(TITLE_SENT, AMOUNT)
    assert restarted.value == 9


def test_a_failed_nonce_read_leaves_the_count_unseeded(
    store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """No figure until a later refresh reads the nonce."""
    count = LifetimeCount(store_path)

    def fails() -> int:
        raise ConnectionError("rpc down")

    count.seed(fails, floor=NO_CARDS, chains="gnosis")
    assert count.value is None
    assert "Agent Safe's nonce on gnosis" in caplog.text
    count.seed(lambda: 2, floor=NO_CARDS)
    assert count.value == 2


def test_a_seed_that_lost_the_race_keeps_the_first(store_path: Path) -> None:
    """Two refreshes seeding at once keep the first count."""
    count = LifetimeCount(store_path)

    def read() -> int:
        count.seed(lambda: 9, floor=NO_CARDS)
        return 1

    count.seed(read, floor=NO_CARDS)
    assert count.value == 9


def test_a_saved_count_of_zero_reloads(
    store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A fresh agent's count is 0, not damaged: it reloads with no warning."""
    LifetimeCount(store_path).seed(lambda: 0, floor=NO_CARDS)
    assert LifetimeCount(store_path).value == 0
    assert "damaged" not in caplog.text
    assert "holds no count" not in caplog.text


@pytest.mark.parametrize(
    "content", ["not json", "[]", '{"count": -1}', '{"count": true}', '{"x": 1}']
)
def test_a_damaged_count_file_never_lowers_the_count(
    store_path: Path, content: str, caplog: pytest.LogCaptureFixture
) -> None:
    """The backup holds the count; without one, the feed's cards are its floor."""
    first = LifetimeCount(store_path)
    first.seed(lambda: 50, floor=NO_CARDS)
    (store_path / LIFETIME_COUNT_FILE).write_text(content)
    assert LifetimeCount(store_path).value == 50  # from the backup
    assert "damaged" in caplog.text
    (store_path / f"{LIFETIME_COUNT_FILE}.bak").write_text(content)
    count = LifetimeCount(store_path)
    assert count.value is None
    count.seed(lambda: 10, floor=lambda: Counted(45, 45))
    assert count.value == 45


def test_a_fresh_store_logs_no_damaged_count(
    store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """No transactions.json yet is a store not seeded, not a damaged one."""
    with caplog.at_level("ERROR", logger="agent"):
        assert LifetimeCount(store_path).value is None
    assert "damaged" not in caplog.text


def test_a_lost_count_file_reads_its_backup(
    store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Only the backup left: the count it holds, never a lower re-seed."""
    LifetimeCount(store_path).seed(lambda: 50, floor=NO_CARDS)
    (store_path / LIFETIME_COUNT_FILE).unlink()
    assert LifetimeCount(store_path).value == 50
    assert "missing" in caplog.text


def test_the_feed_counts_its_successful_trade_and_transfer_cards(
    store_path: Path,
) -> None:
    """Failed cards, other cards and junk lines are not counted."""
    feed = Feed(store_path, LifetimeCount(store_path))
    feed.event(TITLE_BOUGHT, AMOUNT)
    with (store_path / FEED_FILE).open("a", encoding="utf-8") as f:
        f.write("not json\n")
    feed.event(TITLE_SENT, AMOUNT)
    feed.event(TITLE_SENT, AMOUNT, failure="reverted")
    feed.event(TITLE_SETTING, [])
    assert feed.counted() == (2, 4)


def test_a_failed_nonce_read_logs_no_rpc_url(
    store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A keyed RPC URL in the error never reaches the log."""
    count = LifetimeCount(store_path)

    secret = "secret" + "-key"  # never whole in a line the log's frames may quote

    def leaky() -> int:
        raise ConnectionError(f"failed: https://rpc.example/v2/{secret}")

    with caplog.at_level("ERROR", logger="agent"):
        count.seed(leaky, floor=NO_CARDS)
    # an error: the figure stays blank while it fails
    assert [r.levelname for r in caplog.records] == ["ERROR"]
    assert "could not read the Agent Safe's nonce" in caplog.text
    assert secret not in caplog.text


def test_an_unsavable_count_stays_in_memory(
    store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A disk that refuses the write loses no count for this process."""
    count = LifetimeCount(store_path)
    (store_path / f"{LIFETIME_COUNT_FILE}.tmp").mkdir()
    count.seed(lambda: 1, floor=NO_CARDS)
    assert count.value == 1
    assert "could not save" in caplog.text


def test_a_repeat_after_a_restart_is_still_dropped(store_path: Path) -> None:
    """The action key rides on the card's line and is read back at start."""
    count = seeded(store_path, nonce=0)
    Feed(store_path, count).event(TITLE_BOUGHT, AMOUNT, key="action:t1")
    again = Feed(store_path, count)
    assert again.event(TITLE_BOUGHT, AMOUNT, key="action:t1") is None
    assert count.value == 1
    (line,) = feed_on_disk(store_path)
    assert line[KEY_FIELD] == "action:t1"


def test_no_field_can_replace_the_server_s_keys(store_path: Path) -> None:
    """The id, ts and kind are the server's, whatever the fields hold."""
    feed = Feed(store_path, seeded(store_path))
    entry = feed._entry(  # pylint: disable=protected-access
        "message", {"id": 99, "ts": 1, "kind": "event", "text": "hi"}
    )
    assert (entry["id"], entry["kind"], entry["text"]) == (1, "message", "hi")
    assert entry["ts"] > 1


@pytest.mark.parametrize(
    ("title", "failed"),
    [
        ("Opened a position", "Opening a position failed"),
        ("Closed a position", "Closing a position failed"),
        ("Redeemed a position", "Redeeming a position failed"),
        ("Bought a Stock Token", "Buying a Stock Token failed"),
        ("Sold a Stock Token", "Selling a Stock Token failed"),
        ("Sent funds", "Sending funds failed"),
        ("Off-chain request", "Off-chain request failed"),
    ],
)
def test_each_action_has_its_failed_title(
    store_path: Path, title: FeedTitle, failed: str
) -> None:
    """The user-facing copy of each failed card."""
    feed = Feed(store_path, seeded(store_path))
    card = feed.event(title, [], failure="x")
    assert card is not None
    assert card["title"] == failed


class ShortWrites:
    """A short write(2): half, then a full disk or the rest."""

    def __init__(self, then_full: bool) -> None:
        """Initialize; with `then_full` the next call fails, else it writes the rest."""
        self.then_full = then_full
        self.calls = 0
        self.real = os.write

    def __call__(self, fd: int, data: bytes) -> int:
        """Write as the kernel would."""
        self.calls += 1
        if self.calls == 1:
            return self.real(fd, bytes(data[: len(data) // 2]))
        if self.then_full:
            raise OSError(errno.ENOSPC, "No space left on device")
        return self.real(fd, bytes(data))


def test_a_torn_append_is_cut_off_and_the_next_card_reads_back(
    store_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A real file, a disk that fills half-way: no fragment for the next line to join."""
    feed = Feed(store_path, seeded(store_path))
    feed.event(TITLE_SETTING, [])
    monkeypatch.setattr(feed_module.os, "write", ShortWrites(then_full=True))
    with pytest.raises(FeedWriteError):
        feed.event(TITLE_BOUGHT, AMOUNT, key="a1")
    monkeypatch.undo()
    assert (store_path / FEED_FILE).read_bytes().endswith(b"}\n")
    feed.event(TITLE_BOUGHT, AMOUNT, key="a1")
    titles = [line["title"] for line in feed_on_disk(store_path)]
    assert titles == [TITLE_SETTING, TITLE_BOUGHT]


def test_the_feed_is_opened_in_binary_mode(
    store_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Where the OS has a text mode (Windows), the feed asks for bytes as written."""
    o_binary = 0x8000  # Windows' value; the flag is absent elsewhere
    monkeypatch.setattr(feed_module.os, "O_BINARY", o_binary, raising=False)
    flags: list[int] = []
    real_open = os.open

    def spy(path: Path, flag: int, mode: int = 0o777, **kwargs: t.Any) -> int:
        if Path(path).name == FEED_FILE:
            flags.append(flag)
        return real_open(path, flag & ~o_binary, mode, **kwargs)

    monkeypatch.setattr(feed_module.os, "open", spy)
    Feed(store_path, seeded(store_path)).event(TITLE_BOUGHT, AMOUNT)
    assert flags
    assert all(flag & o_binary for flag in flags)


def test_a_line_a_crash_tore_does_not_swallow_the_next_card(store_path: Path) -> None:
    """A fragment with no newline, as a crash mid-append leaves, stays a line of its own."""
    feed = Feed(store_path, seeded(store_path))
    feed.event(TITLE_SETTING, [])
    with (store_path / FEED_FILE).open("ab") as f:
        f.write(b'{"id": 99, "title": "Bou')
    restarted = Feed(store_path, seeded(store_path))
    restarted.event(TITLE_BOUGHT, AMOUNT, key="a1")
    *_, fragment, last = (store_path / FEED_FILE).read_bytes().splitlines()
    assert fragment == b'{"id": 99, "title": "Bou'
    assert json.loads(last)["title"] == TITLE_BOUGHT
    # read back after the next restart: its key still drops a repeat
    again = Feed(store_path, seeded(store_path))
    assert again.event(TITLE_BOUGHT, AMOUNT, key="a1") is None


def test_a_short_write_is_finished(
    store_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A write the kernel took in two parts is one whole line."""
    feed = Feed(store_path, seeded(store_path))
    monkeypatch.setattr(feed_module.os, "write", ShortWrites(then_full=False))
    feed.event(TITLE_BOUGHT, AMOUNT)
    assert [line["title"] for line in feed_on_disk(store_path)] == [TITLE_BOUGHT]


def test_a_card_written_as_the_count_seeds_is_counted_once(store_path: Path) -> None:
    """The floor already holds a card the seed read: its own +1 is skipped."""
    count = LifetimeCount(store_path)
    feed = Feed(store_path, count)
    card = feed.event(TITLE_BOUGHT, AMOUNT)  # unseeded: its +1 was a no-op
    assert card is not None
    count.seed(lambda: 0, floor=feed.counted)
    count.add_one(card["id"])  # the late +1 of a card the floor counted
    assert count.value == 1
    feed.event(TITLE_SOLD, AMOUNT)
    assert count.value == 2


def test_a_feed_that_cannot_be_read_leaves_the_count_unseeded(
    store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A transient read error is retried, never a floor of 0 for good."""
    count = LifetimeCount(store_path)
    feed = Feed(store_path, count)
    (store_path / FEED_FILE).mkdir()
    count.seed(lambda: 3, floor=feed.counted)
    assert count.value is None
    (record,) = [r for r in caplog.records if "retried next refresh" in r.getMessage()]
    assert record.levelname == "ERROR"
    assert (
        " <- " in record.getMessage()
    )  # the OSError behind it, not only that it failed
    (store_path / FEED_FILE).rmdir()
    count.seed(lambda: 3, floor=feed.counted)
    assert count.value == 3


def test_the_floor_is_read_under_the_count_s_lock(store_path: Path) -> None:
    """No card can land between the floor's read and the seed: it would be lost."""
    count = LifetimeCount(store_path)
    held: list[bool] = []

    def floor() -> Counted:
        held.append(count._lock.locked())  # pylint: disable=protected-access
        return Counted(9, 9)

    count.seed(lambda: 7, floor=floor)
    assert held == [True]
    assert count.value == 9
