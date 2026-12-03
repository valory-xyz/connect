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

"""Pearl's feed (`feed.jsonl`, README "Pearl feed") and the lifetime Transactions count."""

import json
import logging
import os
import threading
import time
import typing as t
from collections import OrderedDict
from pathlib import Path

from connect.private_files import write_private
from connect.signer_errors import cause_of, logged_cause

logger = logging.getLogger("agent")

FEED_FILE = "feed.jsonl"
LIFETIME_COUNT_FILE = "transactions.json"
THROUGH_FIELD = "through"

# what a bundled skill may report through POST /feed-event: its trades
TradeTitle = t.Literal[
    "Opened a position",
    "Closed a position",
    "Redeemed a position",
    "Bought a Stock Token",
    "Sold a Stock Token",
]
# every card the feed writes; a failed one takes its FAILED_TITLES form
FeedTitle = t.Literal[
    TradeTitle, "Sent funds", "Off-chain request", "Changed a setting"
]
TITLE_OPENED: FeedTitle = "Opened a position"
TITLE_CLOSED: FeedTitle = "Closed a position"
TITLE_REDEEMED: FeedTitle = "Redeemed a position"
TITLE_BOUGHT: FeedTitle = "Bought a Stock Token"
TITLE_SOLD: FeedTitle = "Sold a Stock Token"
TITLE_SENT: FeedTitle = "Sent funds"
TITLE_OFFCHAIN: FeedTitle = "Off-chain request"
TITLE_SETTING: FeedTitle = "Changed a setting"

TRADE_TITLES: frozenset[TradeTitle] = frozenset(t.get_args(TradeTitle))
# the cards the Transactions figure counts, once each and only when they succeed
COUNTED_TITLES: frozenset[FeedTitle] = frozenset({*TRADE_TITLES, TITLE_SENT})
FAILED_TITLES: dict[FeedTitle, str] = {
    TITLE_OPENED: "Opening a position failed",
    TITLE_CLOSED: "Closing a position failed",
    TITLE_REDEEMED: "Redeeming a position failed",
    TITLE_BOUGHT: "Buying a Stock Token failed",
    TITLE_SOLD: "Selling a Stock Token failed",
    TITLE_SENT: "Sending funds failed",
    TITLE_OFFCHAIN: "Off-chain request failed",
}
REASON_LABEL = "Reason"
UNKNOWN_FAILURE = "Unknown error"
# what one field of a card may carry, whoever writes it
FIELD_LABEL_CHARS = 60
FIELD_VALUE_CHARS = 300
FIELD_URL_CHARS = 500
FeedKind = t.Literal["event", "message"]
EVENT_KIND: FeedKind = "event"
MESSAGE_KIND: FeedKind = "message"
Role = t.Literal["user", "agent"]
USER_ROLE: Role = "user"
AGENT_ROLE: Role = "agent"
# a card key (action id, tx_key, mech_key) on its line: a restart still drops a repeat
KEY_FIELD = "card_key"
# how much of the feed's end `recent` reads at a time, back from the newest line
TAIL_BLOCK_BYTES = 64 * 1024
# how many of the newest card keys are kept, and read back at start
MAX_SEEN_KEYS = 4096


class Card(t.NamedTuple):
    """A card line as a reader shows it: when, its title, its fields by label."""

    ts: int
    title: str
    fields: dict[str, str]


class Message(t.NamedTuple):
    """A chat line as a reader shows it: who said it, and what."""

    role: Role
    text: str


class FeedReadError(Exception):
    """The feed could not be read."""


class Counted(t.NamedTuple):
    """The feed's successful trade and transfer cards, and the highest entry id read."""

    cards: int
    through: int


class FeedWriteError(Exception):
    """A card could not be written to feed.jsonl."""


class FeedEventField(t.TypedDict, total=False):
    """One label: value line of a card; `value` is display-ready."""

    label: t.Required[str]
    value: t.Required[str]
    url: str


def is_web_link(url: str) -> bool:
    """Return whether `url` may be a card's link: https:// only, never a script."""
    return url.startswith("https://") and len(url) <= FIELD_URL_CHARS


def field_problem(field: FeedEventField) -> str | None:
    """Name what makes `field` unfit for a card, or None."""
    label, value = field["label"], field["value"]
    if not label.strip() or len(label) > FIELD_LABEL_CHARS:
        return f"a field label must be 1 to {FIELD_LABEL_CHARS} characters"
    if not value.strip() or len(value) > FIELD_VALUE_CHARS:
        return f"a field value must be 1 to {FIELD_VALUE_CHARS} characters"
    url = field.get("url")
    if url is not None and not is_web_link(url):
        return f"a field url must be an https:// link of at most {FIELD_URL_CHARS}"
    return None


def labels_problem(labels: list[str]) -> str | None:
    """Name a label two of a card's fields share, or None: a reader keys fields by label."""
    repeated = next((label for label in labels if labels.count(label) > 1), None)
    return None if repeated is None else f"two fields are labelled {repeated!r}"


def _is_counted(entry: dict) -> bool:
    """Whether a feed entry is a successful trade or transfer card."""
    return entry.get("kind") == EVENT_KIND and entry.get("title") in COUNTED_TITLES


class LifetimeCount:
    """max(Safe nonce, the feed's counted cards) when seeded, +1 per successful counted card."""

    def __init__(self, store_path: Path) -> None:
        """Load the saved count, or its backup when the file is damaged or missing."""
        self._path = store_path / LIFETIME_COUNT_FILE
        self._backup = store_path / f"{LIFETIME_COUNT_FILE}.bak"
        self._lock = threading.Lock()
        self._state = self._load(self._path)
        if self._state is None and (self._path.exists() or self._backup.exists()):
            # a backup beside no file is a count lost since its save: never lower
            self._state = self._load(self._backup)
            logger.error(
                "%s is damaged or missing; %s",
                self._path.name,
                (
                    "its backup holds the count"
                    if self._state
                    else "the count is re-seeded no lower than the feed's"
                ),
            )

    @staticmethod
    def _load(path: Path) -> dict | None:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError, RecursionError) as e:
            logger.warning("%s is unreadable: %s", path.name, e)
            return None
        count = raw.get("count") if isinstance(raw, dict) else None
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            logger.warning("%s holds no count", path.name)
            return None
        through = raw.get(THROUGH_FIELD)
        if isinstance(through, bool) or not isinstance(through, int):
            if THROUGH_FIELD in raw:
                logger.warning("%s holds no usable %s", path.name, THROUGH_FIELD)
            raw.pop(THROUGH_FIELD, None)
        return raw

    @property
    def value(self) -> int | None:
        """Return the count, or None until it has been seeded."""
        with self._lock:
            return None if self._state is None else int(self._state["count"])

    @property
    def through(self) -> int | None:
        """Return the highest feed id the saved count holds, None if unknown."""
        with self._lock:
            return None if self._state is None else self._state.get(THROUGH_FIELD)

    def catch_up(self, card_ids: list[int]) -> None:
        """Add the counted cards past `through`: written, but their count never saved."""
        with self._lock:
            if self._state is None or THROUGH_FIELD not in self._state:
                return
            missed = [i for i in card_ids if i > self._state[THROUGH_FIELD]]
            if not missed:
                return
            self._state["count"] += len(missed)
            self._state[THROUGH_FIELD] = max(missed)
            logger.warning(
                "%d counted card(s) the count missed were added", len(missed)
            )
            self._save()

    def seed(
        self,
        read_nonce: t.Callable[[], int],
        *,
        floor: t.Callable[[], Counted],
        chains: str = "its chains",
    ) -> None:
        """Seed the count once from the nonce, never below the feed's counted cards."""
        with self._lock:
            if self._state is not None:
                return
        try:
            nonce = int(read_nonce())
        except Exception as e:  # pylint: disable=broad-exception-caught
            # the Transactions figure stays blank until this read succeeds
            logger.error(
                "could not read the Agent Safe's nonce on %s to seed the count: %s",
                chains,
                logged_cause(e),
            )
            return
        with self._lock:
            if self._state is not None:
                return
            # read under the lock: a card counted meanwhile is already in the feed
            try:
                lowest = floor()
            except FeedReadError as e:
                # a repeating EACCES or EIO leaves the figure blank: say why
                logger.error("count not seeded, retried next refresh: %s", cause_of(e))
                return
            self._state = {
                "count": max(nonce, lowest.cards),
                "seeded_from_nonce": nonce,
                "seeded_at": int(time.time()),
                # a card the floor already counted must not be added again
                THROUGH_FIELD: lowest.through,
            }
            self._save()

    def add_one(self, card_id: int) -> None:
        """Count one more successful card; nothing before the seed or a card counted."""
        with self._lock:
            if self._state is None or card_id <= self._state.get(THROUGH_FIELD, 0):
                return
            self._state["count"] += 1
            self._state[THROUGH_FIELD] = card_id
            self._save()

    def _save(self) -> None:
        saved = json.dumps(self._state)
        try:
            write_private(self._path, saved)
            # read back if the file is ever damaged, so the count never goes down
            write_private(self._backup, saved)
        except OSError:
            # saved by the next card; a restart first adds it back from the feed
            logger.exception("could not save %s", self._path.name)


class Feed:
    """The append-only feed.jsonl writer; ids increase strictly across restarts."""

    def __init__(self, store_path: Path, count: LifetimeCount) -> None:
        """Continue after the highest id already written."""
        self._path = store_path / FEED_FILE
        self._count = count
        self._lock = threading.Lock()
        self._seen: OrderedDict[str, None] = OrderedDict()
        # False until the file's keys are read: a keyed card is refused till then
        self._keys_read = False
        self._next_id = self._scan() + 1

    def counted(self) -> Counted:
        """Count the successful trade and transfer cards; FeedReadError if unreadable."""
        cards = through = 0
        try:
            for entry in self._entries():
                through = max(through, entry["id"])
                if _is_counted(entry):
                    cards += 1
        except OSError as e:  # a floor of 0 would be wrong
            raise FeedReadError(f"could not read {FEED_FILE}") from e
        return Counted(cards, through)

    def _entries(self) -> t.Iterator[dict]:
        """Yield each well-formed entry; nothing for a fresh store; OSError if unreadable."""
        try:
            f = self._path.open("r", encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return
        with f:
            for line in f:
                entry = _parse_line(line)
                if entry is not None:
                    yield entry

    @property
    def count(self) -> LifetimeCount:
        """Return the Transactions count this feed's cards add to."""
        return self._count

    def _scan(self) -> int:
        """Return the highest id written, else the clock's seconds, above any."""
        try:
            return self._read_keys()
        except OSError:
            logger.exception(
                "could not read %s; ids start from the clock, and a keyed card "
                "is refused until the file can be read",
                FEED_FILE,
            )
            return int(time.time())

    def _read_keys(self) -> int:
        """Remember the file's newest card keys; return its highest id; OSError if unreadable."""
        last = 0
        self._seen.clear()
        through = self._count.through
        missed: list[int] = []
        for entry in self._entries():
            last = max(last, entry["id"])
            if isinstance(entry.get(KEY_FIELD), str):
                self._remember(entry[KEY_FIELD])
            if through is not None and entry["id"] > through and _is_counted(entry):
                missed.append(entry["id"])
        self._keys_read = True
        self._count.catch_up(missed)
        # a feed that lost its tail must not reuse an id the count already holds
        return max(last, through or 0)

    def _append(self, *entries: dict) -> None:
        """Append `entries` as whole lines; FeedWriteError, logged, if the disk refused."""
        data = "".join(json.dumps(e) + "\n" for e in entries).encode("utf-8")
        try:
            # read-write to see the last byte; O_BINARY keeps Windows' "\n"
            flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0)
            fd = os.open(self._path, flags, 0o644)
        except OSError as e:
            logger.exception("could not write to %s", FEED_FILE)
            raise FeedWriteError(f"could not write to {FEED_FILE}") from e
        failed: OSError | None = None
        try:
            start = os.fstat(fd).st_size
            if start and _last_byte(fd, start) != b"\n":
                # a line a crash tore: end it, so it does not swallow this one
                data = b"\n" + data
            try:
                written = 0
                while written < len(data):  # a short write is finished, not torn
                    written += os.write(fd, data[written:])
            except OSError:
                # a torn line would swallow the next append's: cut it off
                os.ftruncate(fd, start)
                raise
        except OSError as e:
            failed = e
        try:
            os.close(fd)  # a network filesystem may report the write's failure here
        except OSError as e:
            failed = failed or e
        if failed is not None:
            logger.error("could not write to %s", FEED_FILE, exc_info=failed)
            raise FeedWriteError(f"could not write to {FEED_FILE}") from failed

    def _retry_keys(self) -> None:
        """Read the keys a failed start-up scan missed; FeedWriteError while unreadable."""
        try:
            self._next_id = max(self._next_id, self._read_keys() + 1)
        except OSError as e:
            logger.exception("could not read %s to drop a repeated card", FEED_FILE)
            raise FeedWriteError(f"could not read {FEED_FILE}") from e

    def _remember(self, key: str) -> None:
        self._seen[key] = None
        self._seen.move_to_end(key)
        if len(self._seen) > MAX_SEEN_KEYS:
            self._seen.popitem(last=False)

    def _entry(self, kind: FeedKind, fields: dict[str, t.Any]) -> dict:
        # the server's own keys last, so no field can replace them
        entry = {**fields, "id": self._next_id, "ts": int(time.time()), "kind": kind}
        self._next_id += 1
        return entry

    def event(
        self,
        title: FeedTitle,
        fields: list[FeedEventField],
        *,
        key: str | None = None,
        failure: str | None = None,
    ) -> dict | None:
        """Write one card (failed, with `failure`); None for a repeat; raise if unwritten."""
        if failure is not None and not failure.strip():
            raise ValueError("a failed card needs a reason")
        if failure is not None and title not in FAILED_TITLES:
            raise ValueError(f"a {title!r} card has no failed form")
        reason: list[FeedEventField] = (
            [] if failure is None else [{"label": REASON_LABEL, "value": failure}]
        )
        card_fields = [*fields, *reason]
        problems = [
            *map(field_problem, card_fields),
            labels_problem([f["label"] for f in card_fields]),
        ]
        problem = next((p for p in problems if p), None)
        if problem:
            raise ValueError(problem)
        with self._lock:
            if key is not None and not self._keys_read:
                self._retry_keys()
            if key is not None and key in self._seen:
                return None
            card: dict[str, t.Any] = {
                "title": title if failure is None else FAILED_TITLES[title],
                "fields": card_fields,
            }
            if key is not None:
                card[KEY_FIELD] = key
            entry = self._entry(EVENT_KIND, card)
            self._append(entry)
            if key is not None:
                self._remember(key)
            if _is_counted(entry):  # in id order, so `through` skips none
                self._count.add_one(entry["id"])
        return entry

    def note(
        self,
        title: FeedTitle,
        fields: list[FeedEventField],
        *,
        key: str | None = None,
        failure: str | None = None,
    ) -> dict | None:
        """Write one card as `event` does (a blank `failure` is UNKNOWN_FAILURE); never raise."""
        if failure is not None and not failure.strip():
            failure = UNKNOWN_FAILURE
        try:
            return self.event(title, fields, key=key, failure=failure)
        except FeedWriteError:
            logger.warning(
                "the %r card (key %s) was not written to %s", title, key, FEED_FILE
            )
        except ValueError:  # a server card built wrong: Connect's own bug
            logger.exception("the %r card (key %s) was refused", title, key)
        return None

    def exchange(
        self,
        text: str,
        client_id: str,
        reply: str,
        *,
        launch: t.Mapping[str, t.Any] | None = None,
    ) -> tuple[dict, dict]:
        """Write a user message and the agent's reply together; FeedWriteError if unwritten."""
        answer_fields: dict[str, t.Any] = {
            "role": AGENT_ROLE,
            "text": reply,
            "client_id": client_id,
        }
        if launch is not None:
            answer_fields["launch"] = launch
        with self._lock:
            message = self._entry(
                MESSAGE_KIND, {"role": USER_ROLE, "text": text, "client_id": client_id}
            )
            answer = self._entry(MESSAGE_KIND, answer_fields)
            self._append(message, answer)
        return message, answer

    def recent(self, limit: int, kind: FeedKind) -> list[dict] | None:
        """Return the newest `limit` entries of `kind`, oldest first; None if unreadable."""
        found: list[dict] = []
        newest = self._entries_newest_first()
        try:
            for entry in newest:
                if len(found) >= limit:
                    break
                if entry.get("kind") == kind:
                    found.append(entry)
        except OSError:
            logger.exception("could not read %s", FEED_FILE)
            return None
        finally:
            newest.close()
        return found[::-1]

    def _entries_newest_first(self) -> t.Generator[dict, None, None]:
        """Yield each well-formed entry from the end back, reading only the tail it needs."""
        try:
            f = self._path.open("rb")
        except FileNotFoundError:
            return
        with f:
            position = f.seek(0, os.SEEK_END)
            partial = b""  # the start of a line whose beginning is in an earlier block
            while position > 0:
                step = min(TAIL_BLOCK_BYTES, position)
                position -= step
                f.seek(position)
                lines = (f.read(step) + partial).split(b"\n")
                partial = lines[0]
                for raw in reversed(lines[1:]):
                    entry = _parse_line(raw.decode("utf-8", errors="replace"))
                    if entry is not None:
                        yield entry
            entry = _parse_line(partial.decode("utf-8", errors="replace"))
            if entry is not None:
                yield entry

    def recent_cards(self, limit: int) -> list[Card] | None:
        """Return the newest `limit` cards, oldest first, a malformed one left out."""
        entries = self.recent(limit, EVENT_KIND)
        if entries is None:
            return None
        return [card for card in map(_card, entries) if card is not None]

    def recent_messages(self, limit: int) -> list[Message] | None:
        """Return the newest `limit` chat lines, oldest first, a malformed one left out."""
        entries = self.recent(limit, MESSAGE_KIND)
        if entries is None:
            return None
        return [
            Message(entry["role"], entry["text"])
            for entry in entries
            if entry.get("role") in (USER_ROLE, AGENT_ROLE)
            and isinstance(entry.get("text"), str)
        ]


def _card(entry: dict) -> Card | None:
    """Return an event line's parts; None for one Feed would not have written."""
    ts, title, fields = entry.get("ts"), entry.get("title"), entry.get("fields")
    if isinstance(ts, bool) or not isinstance(ts, int):
        return None
    if not isinstance(title, str) or not isinstance(fields, list):
        return None
    return Card(
        ts,
        title,
        {
            f["label"]: f["value"]
            for f in fields
            if isinstance(f, dict)
            and isinstance(f.get("label"), str)
            and isinstance(f.get("value"), str)
        },
    )


def _last_byte(fd: int, size: int) -> bytes:
    """Return the last byte of the file `fd` holds, `size` bytes long."""
    os.lseek(fd, size - 1, os.SEEK_SET)
    return os.read(fd, 1)


def _parse_line(line: str) -> dict | None:
    """Return a feed line as an entry with an int id, or None."""
    try:
        entry = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(entry, dict):
        return None
    entry_id = entry.get("id")
    if isinstance(entry_id, bool) or not isinstance(entry_id, int):
        return None
    return entry


def action_key(action_id: str) -> str:
    """Return the feed key of a skill's reported action."""
    return f"action:{action_id}"


def tx_key(tx_hash: str) -> str:
    """Return the feed key of a transaction's card."""
    return f"tx:{tx_hash.lower()}"


def mech_key(request_id: str, *, answered: bool) -> str:
    """Return a mech request card's key; an unanswered one leaves room for its answer's."""
    return f"mech:{request_id}" + ("" if answered else ":unanswered")
