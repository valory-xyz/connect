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

"""Pearl's feed (`feed.jsonl`) and the lifetime Transactions count.

The feed is what Pearl shows the user: one card per completed action and the
chat's messages, in the line format the middleware serves as-is (README,
"Pearl feed"). The server is its only writer. The activity log stays the audit
trail; this is the user's record, so it holds only what the user acted on.
"""

import json
import logging
import threading
import time
import typing as t
from collections import OrderedDict, deque
from pathlib import Path

from connect.private_files import write_private
from connect.signer_errors import cause_of

logger = logging.getLogger("agent")

FEED_FILE = "feed.jsonl"
LIFETIME_COUNT_FILE = "transactions.json"

TITLE_OPENED = "Opened a position"
TITLE_CLOSED = "Closed a position"
TITLE_REDEEMED = "Redeemed a position"
TITLE_BOUGHT = "Bought a Stock Token"
TITLE_SOLD = "Sold a Stock Token"
TITLE_SENT = "Sent funds"
TITLE_OFFCHAIN = "Off-chain request"
TITLE_SETTING = "Changed a setting"

# what a bundled skill may report through POST /feed-event: its trades
TRADE_TITLES = frozenset(
    {TITLE_OPENED, TITLE_CLOSED, TITLE_REDEEMED, TITLE_BOUGHT, TITLE_SOLD}
)
# the cards the Transactions figure counts, once each and only when they succeed
COUNTED_TITLES = TRADE_TITLES | {TITLE_SENT}
FAILED_TITLES = {
    TITLE_OPENED: "Opening a position failed",
    TITLE_CLOSED: "Closing a position failed",
    TITLE_REDEEMED: "Redeeming a position failed",
    TITLE_BOUGHT: "Buying a Stock Token failed",
    TITLE_SOLD: "Selling a Stock Token failed",
    TITLE_SENT: "Sending funds failed",
    TITLE_OFFCHAIN: "Off-chain request failed",
}
REASON_LABEL = "Reason"
# how many action keys a restart-free run remembers, to drop a repeated report
MAX_SEEN_KEYS = 4096


class FeedWriteError(Exception):
    """A card could not be written to feed.jsonl."""


class FeedEventField(t.TypedDict, total=False):
    """One label: value line of a card; `value` is display-ready."""

    label: t.Required[str]
    value: t.Required[str]
    url: str


class LifetimeCount:
    """Successful trade and transfer cards since the instance was first started.

    Seeded once from the Agent Safe's nonce, so the figure includes what the
    safe did before Connect kept a count; from then on +1 per counted card. It
    never goes down, and a card before the seed is already in the nonce.
    """

    def __init__(self, store_path: Path) -> None:
        """Load the saved count, if any."""
        self._path = store_path / LIFETIME_COUNT_FILE
        self._lock = threading.Lock()
        self._state = self._load()

    def _load(self) -> dict | None:
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError, RecursionError) as e:
            logger.warning("%s is unreadable, re-seeding it: %s", self._path.name, e)
            return None
        count = raw.get("count") if isinstance(raw, dict) else None
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            logger.warning("%s holds no count, re-seeding it", self._path.name)
            return None
        return raw

    @property
    def value(self) -> int | None:
        """Return the count, or None until it has been seeded."""
        with self._lock:
            return None if self._state is None else int(self._state["count"])

    def seed(self, read_nonce: t.Callable[[], int], chains: str = "its chains") -> None:
        """Seed the count from `read_nonce()` unless it holds one; retried by the caller.

        A failed read leaves the count unseeded, so no figure is written until
        a later refresh reads the nonce.
        """
        with self._lock:
            if self._state is not None:
                return
        try:
            nonce = int(read_nonce())
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.warning(
                "could not read the Agent Safe's nonce on %s to seed the count: %s",
                chains,
                cause_of(e),
            )
            return
        with self._lock:
            if self._state is not None:
                return
            self._state = {
                "count": nonce,
                "seeded_from_nonce": nonce,
                "seeded_at": int(time.time()),
            }
            self._save()

    def add_one(self) -> None:
        """Count one more successful card; nothing until the count is seeded."""
        with self._lock:
            if self._state is None:
                return
            self._state["count"] += 1
            self._save()

    def _save(self) -> None:
        try:
            write_private(self._path, json.dumps(self._state))
        except OSError:
            # the count stands in memory and is saved by the next card
            logger.exception("could not save %s", self._path.name)


class Feed:
    """The append-only feed.jsonl writer; ids increase strictly across restarts."""

    def __init__(self, store_path: Path, count: LifetimeCount) -> None:
        """Continue after the highest id already written."""
        self._path = store_path / FEED_FILE
        self._count = count
        self._lock = threading.Lock()
        self._next_id = self._last_id() + 1
        self._seen: OrderedDict[str, None] = OrderedDict()

    @property
    def count(self) -> LifetimeCount:
        """Return the Transactions count this feed's cards add to."""
        return self._count

    def _last_id(self) -> int:
        last = 0
        try:
            with self._path.open("r", encoding="utf-8") as f:
                for line in f:
                    entry_id = _entry_id(line)
                    if entry_id is not None and entry_id > last:
                        last = entry_id
        except FileNotFoundError:
            pass
        except OSError:
            # ids from the clock's seconds stay above any id this file holds
            logger.exception("could not read %s; ids start from the clock", FEED_FILE)
            last = int(time.time())
        return last

    def _append(self, *entries: dict) -> bool:
        """Append `entries`; return False, logged, when the disk refused them."""
        try:
            with self._path.open("a", encoding="utf-8") as f:
                f.write("".join(json.dumps(e) + "\n" for e in entries))
        except OSError:
            logger.exception("could not write to %s", FEED_FILE)
            return False
        return True

    def _entry(self, kind: str, **fields: t.Any) -> dict:
        entry = {"id": self._next_id, "ts": int(time.time()), "kind": kind, **fields}
        self._next_id += 1
        return entry

    def event(  # pylint: disable=too-many-arguments
        self,
        title: str,
        fields: list[FeedEventField],
        *,
        key: str | None = None,
        failed: bool = False,
        reason: str | None = None,
    ) -> dict | None:
        """Write one card; return it, or None for a `key` already written.

        A failed card takes the action's "failed" title and a Reason field. A
        successful card whose title counts adds one to the Transactions count.

        :raises FeedWriteError: when the card could not be written; its key
            is not remembered and nothing is counted, so a retry can write it.
        """
        with self._lock:
            if key is not None and key in self._seen:
                return None
            shown = list(fields)
            if failed:
                shown.append({"label": REASON_LABEL, "value": reason or "Unknown"})
            entry = self._entry(
                "event",
                title=FAILED_TITLES.get(title, f"{title} failed") if failed else title,
                fields=shown,
            )
            if not self._append(entry):
                raise FeedWriteError(f"could not write to {FEED_FILE}")
            if key is not None:
                self._seen[key] = None
                if len(self._seen) > MAX_SEEN_KEYS:
                    self._seen.popitem(last=False)
        if not failed and title in COUNTED_TITLES:
            self._count.add_one()
        return entry

    def note(
        self,
        title: str,
        fields: list[FeedEventField],
        **kwargs: t.Any,
    ) -> dict | None:
        """Write one card as `event` does, for an action that already stands.

        A write failure is logged and the card dropped: what happened is not
        undone because Pearl cannot be shown it.
        """
        try:
            return self.event(title, fields, **kwargs)
        except FeedWriteError:
            return None

    def exchange(
        self, text: str, client_id: str, reply: str, **reply_fields: t.Any
    ) -> tuple[dict, dict]:
        """Write a user message and the agent's reply to it, together."""
        with self._lock:
            message = self._entry(
                "message", role="user", text=text, client_id=client_id
            )
            answer = self._entry(
                "message", role="agent", text=reply, client_id=client_id, **reply_fields
            )
            self._append(message, answer)
        return message, answer

    def recent(self, limit: int) -> list[dict]:
        """Return the newest `limit` entries, oldest first; none if unreadable."""
        lines: deque[dict] = deque(maxlen=limit)
        try:
            with self._path.open("r", encoding="utf-8") as f:
                for line in f:
                    try:
                        entry = json.loads(line)
                    except (ValueError, RecursionError):
                        continue
                    if isinstance(entry, dict):
                        lines.append(entry)
        except FileNotFoundError:
            return []
        except OSError:
            logger.exception("could not read %s", FEED_FILE)
            return []
        return list(lines)


def _entry_id(line: str) -> int | None:
    """Return a feed line's id, or None for a line that is not an entry."""
    try:
        entry = json.loads(line)
    except (ValueError, RecursionError):
        return None
    entry_id = entry.get("id") if isinstance(entry, dict) else None
    if isinstance(entry_id, bool) or not isinstance(entry_id, int):
        return None
    return entry_id
