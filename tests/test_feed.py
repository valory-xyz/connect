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

import json
import re
from pathlib import Path

import pytest

from connect import feed as feed_module
from connect.feed import (
    FEED_FILE,
    Feed,
    FeedEventField,
    FeedWriteError,
    LIFETIME_COUNT_FILE,
    LifetimeCount,
    TITLE_BOUGHT,
    TITLE_OFFCHAIN,
    TITLE_SENT,
    TITLE_SETTING,
    TRADE_TITLES,
)

AMOUNT: list[FeedEventField] = [{"label": "Amount", "value": "25.00 USDG"}]


def feed_lines(store_path: Path) -> list[dict]:
    """Read feed.jsonl as the middleware reads it."""
    path = store_path / FEED_FILE
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def seeded(store_path: Path, nonce: int = 5) -> LifetimeCount:
    """Return a count seeded from `nonce`."""
    count = LifetimeCount(store_path)
    count.seed(lambda: nonce)
    return count


def test_a_card_is_one_feed_line_in_the_contract_shape(store_path: Path) -> None:
    """id, ts, kind, title and display-ready fields, as Pearl renders them."""
    feed = Feed(store_path, seeded(store_path))
    feed.event(TITLE_BOUGHT, AMOUNT)
    (line,) = feed_lines(store_path)
    assert line["id"] == 1
    assert isinstance(line["ts"], int)
    assert line["kind"] == "event"
    assert line["title"] == TITLE_BOUGHT
    assert line["fields"] == AMOUNT


def test_ids_keep_increasing_across_restarts(store_path: Path) -> None:
    """A new process continues after the highest id on disk, skipping junk lines."""
    count = seeded(store_path)
    Feed(store_path, count).event(TITLE_SETTING, [])
    with (store_path / FEED_FILE).open("a", encoding="utf-8") as f:
        f.write('not json\n{"id": true}\n["list"]\n{"id": 7, "kind": "event"}\n')
    Feed(store_path, count).event(TITLE_SETTING, [])
    assert feed_lines_ids(store_path) == [1, 7, 8]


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


def test_a_repeated_key_writes_one_card_and_counts_once(store_path: Path) -> None:
    """A skill reporting the same action twice gets one card."""
    count = seeded(store_path, nonce=3)
    feed = Feed(store_path, count)
    assert feed.event(TITLE_BOUGHT, AMOUNT, key="a1") is not None
    assert feed.event(TITLE_BOUGHT, AMOUNT, key="a1") is None
    assert len(feed_lines(store_path)) == 1
    assert count.value == 4


def test_only_recent_keys_are_remembered(
    store_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The oldest key is forgotten past the bound, so memory stays flat."""
    monkeypatch.setattr(feed_module, "MAX_SEEN_KEYS", 2)
    feed = Feed(store_path, seeded(store_path))
    for key in ("a", "b", "c"):
        feed.event(TITLE_SETTING, [], key=key)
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
    store_path: Path, title: str, counted: bool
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
    feed.event("Did a thing", [], failure="Unknown")
    first, second = feed_lines(store_path)
    assert first["title"] == "Sending funds failed"
    assert first["fields"] == [
        *AMOUNT,
        {"label": "Reason", "value": "the transaction reverted"},
    ]
    assert second["title"] == "Did a thing failed"
    assert second["fields"] == [{"label": "Reason", "value": "Unknown"}]


def test_an_exchange_writes_both_lines_with_the_client_id(store_path: Path) -> None:
    """The user's line and the reply share the client id; extra reply fields ride along."""
    feed = Feed(store_path, seeded(store_path))
    message, reply = feed.exchange("hi", "c1", "hello", launch={"launched": True})
    assert feed_lines(store_path) == [message, reply]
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
    assert feed.note(TITLE_BOUGHT, AMOUNT, key="a1") is None  # logged, not raised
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
    assert not feed.recent(3)
    assert "could not read feed.jsonl" in caplog.text


def test_recent_returns_the_newest_entries_oldest_first(store_path: Path) -> None:
    """Junk lines are skipped and a missing feed is empty."""
    feed = Feed(store_path, seeded(store_path))
    assert not feed.recent(2)
    for name in ("a", "b", "c"):
        feed.event(name, [])
    with (store_path / FEED_FILE).open("a", encoding="utf-8") as f:
        f.write("junk\n[1]\n")
    assert [e["title"] for e in feed.recent(2)] == ["b", "c"]


def test_the_count_seeds_once_from_the_nonce_and_persists(store_path: Path) -> None:
    """A restart keeps the saved count rather than re-reading the nonce."""
    count = LifetimeCount(store_path)
    assert count.value is None
    count.add_one()  # before the seed: already in the nonce it will read
    count.seed(lambda: 42)
    count.add_one()
    saved = json.loads((store_path / LIFETIME_COUNT_FILE).read_text())
    assert (saved["count"], saved["seeded_from_nonce"]) == (43, 42)
    again = LifetimeCount(store_path)
    again.seed(lambda: 0)
    assert again.value == 43


def test_a_failed_nonce_read_leaves_the_count_unseeded(
    store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """No figure until a later refresh reads the nonce."""
    count = LifetimeCount(store_path)

    def fails() -> int:
        raise ConnectionError("rpc down")

    count.seed(fails, "gnosis")
    assert count.value is None
    assert "Agent Safe's nonce on gnosis" in caplog.text
    count.seed(lambda: 2)
    assert count.value == 2


def test_a_seed_that_lost_the_race_keeps_the_first(store_path: Path) -> None:
    """Two refreshes seeding at once keep the first count."""
    count = LifetimeCount(store_path)

    def read() -> int:
        count.seed(lambda: 9)  # another refresh seeds while this one reads
        return 1

    count.seed(read)
    assert count.value == 9


@pytest.mark.parametrize(
    "content", ["not json", "[]", '{"count": -1}', '{"count": true}', '{"x": 1}']
)
def test_a_damaged_count_file_never_lowers_the_count(
    store_path: Path, content: str, caplog: pytest.LogCaptureFixture
) -> None:
    """The backup holds the count; without one, the feed's cards are its floor."""
    first = LifetimeCount(store_path)
    first.seed(lambda: 50)
    (store_path / LIFETIME_COUNT_FILE).write_text(content)
    assert LifetimeCount(store_path).value == 50  # from the backup
    assert "damaged" in caplog.text
    (store_path / f"{LIFETIME_COUNT_FILE}.bak").write_text(content)
    count = LifetimeCount(store_path)
    assert count.value is None
    count.seed(lambda: 10, floor=lambda: 45)
    assert count.value == 45  # never below the cards the feed holds


def test_the_feed_counts_its_successful_trade_and_transfer_cards(
    store_path: Path,
) -> None:
    """Failed cards and other cards are not counted."""
    feed = Feed(store_path, LifetimeCount(store_path))
    feed.event(TITLE_BOUGHT, AMOUNT)
    feed.event(TITLE_SENT, AMOUNT)
    feed.event(TITLE_SENT, AMOUNT, failure="reverted")
    feed.event(TITLE_SETTING, [])
    assert feed.counted_cards() == 2


def test_a_failed_nonce_read_logs_no_rpc_url(
    store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A keyed RPC URL in the error never reaches the log."""
    count = LifetimeCount(store_path)

    def leaky() -> int:
        raise ConnectionError("failed: https://rpc.example/v2/secret-key")

    count.seed(leaky)
    assert "secret-key" not in caplog.text


def test_an_unsavable_count_stays_in_memory(
    store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A disk that refuses the write loses no count for this process."""
    count = LifetimeCount(store_path)
    (store_path / f"{LIFETIME_COUNT_FILE}.tmp").mkdir()
    count.seed(lambda: 1)
    assert count.value == 1
    assert "could not save" in caplog.text


def test_a_repeat_after_a_restart_is_still_dropped(store_path: Path) -> None:
    """The action key rides on the card's line and is read back at start."""
    count = seeded(store_path, nonce=0)
    Feed(store_path, count).event(TITLE_BOUGHT, AMOUNT, key="action:t1")
    again = Feed(store_path, count)
    assert again.event(TITLE_BOUGHT, AMOUNT, key="action:t1") is None
    assert count.value == 1
    (line,) = feed_lines(store_path)
    assert line["action_key"] == "action:t1"


def test_a_reply_field_cannot_replace_the_server_s_keys(store_path: Path) -> None:
    """The id, ts and kind are the server's, whatever the launch holds."""
    feed = Feed(store_path, seeded(store_path))
    _, reply = feed.exchange("hi", "c1", "ok", launch={"id": 99})
    assert reply["id"] == 2
    assert reply["launch"] == {"id": 99}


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
    store_path: Path, title: str, failed: str
) -> None:
    """The user-facing copy of each failed card."""
    feed = Feed(store_path, seeded(store_path))
    card = feed.event(title, [], failure="x")
    assert card is not None
    assert card["title"] == failed


def test_the_skills_titles_are_the_server_s_trade_titles() -> None:
    """A skill's reworded title would have every report refused."""
    skills = Path(feed_module.__file__).parent / "assets" / "skills"
    texts = (skills / "connect-polymarket/scripts/pm_common.py").read_text() + (
        skills / "connect-stocktokens/scripts/swap.py"
    ).read_text()
    titles = set(re.findall(r'^TITLE_[A-Z]+ = "([^"]+)"$', texts, re.MULTILINE))
    assert titles == TRADE_TITLES
