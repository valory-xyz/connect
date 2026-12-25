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

"""Where each mech call's time goes, and the ids that join its log lines (README, "Timing logs")."""

import json
import logging
import re
import threading
import time
import typing as t
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from urllib.parse import urlsplit

from mech_client import (
    PHASE_POLL_ANSWERED,
    PHASE_POLL_EMPTY,
    PHASE_POSTED,
    PHASE_REQUEST_ID,
    PHASE_RESULT_FETCHED,
)

logger = logging.getLogger("agent")

SessionId = t.NewType("SessionId", str)

SESSION_ID: ContextVar[SessionId | None] = ContextVar(
    "connect_session_id", default=None
)
CALL_ID: ContextVar[str | None] = ContextVar("connect_call_id", default=None)
_TIMER: ContextVar["CallTimer | None"] = ContextVar("connect_call_timer", default=None)

SESSION_ID_PREFIX = "connect-"
_SESSION_ID = re.compile(
    r"connect-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# scheme, then userinfo (dropped), host[:port], then path/query/fragment (dropped)
_URL = re.compile(
    r"\b((?:https?|wss?)://)(?:[^\s/?#@'\"<>]*@)?([^\s/?#'\"<>]+)[^\s'\"<>)\]}]*"
)
# urllib3's connection errors name the request path on its own, key included
_BARE_PATH = re.compile(r"(with url: )[^\s'\")\]]+")

MECH_CALL_LINE = "mech_call"
MECH_TIMES = ("inference_started_at", "inference_finished_at")
# the wrappers a delivery may nest its message in (mech-client's `chat_report`
# reads the same two), and how deep `mech_times` follows them
WRAPPER_KEYS = ("response", "result")
MAX_WRAPPER_DEPTH = 8
# in the order a call reaches them; `phases_ms` keeps this order
Phase = t.Literal[
    "price_lookup",
    "mech_report",
    "balance_read",
    "nonce_wait",
    "request_id",
    "send",
    "to_last_empty_poll",
    "to_answer_poll",
    "result_fetch",
]
PHASES: tuple[Phase, ...] = t.get_args(Phase)
# the stretch from a POST's return to the call's next phase: the poll events
# time it, so the clock does not add it to any phase
_AFTER_POST: t.Literal["after_post"] = "after_post"
_ANSWER_WAIT: Phase = "to_answer_poll"
_OpenBlock = Phase | t.Literal["after_post"]
# what a host is logged as when its URL cannot be parsed: never the raw value
UNPARSEABLE_HOST = "<unparseable>"

Outcome = t.Literal[
    "answered", "failed", "timed_out", "not_sent", "refused", "replayed"
]


class MechCall(t.TypedDict):
    """The one `mech_call` record of a call (README, "Timing logs")."""

    session_id: SessionId | None
    call_id: str | None
    attempt: int
    chain: str | None
    mech: str | None
    tool: str | None
    offchain: bool
    request_ids: list[str]
    outcome: Outcome
    failed_phase: Phase | None
    phases_ms: dict[Phase, int]
    mech_times: dict[str, int] | None
    total_ms: int


def new_session_id() -> SessionId:
    """Return a fresh session id, `connect-<uuid4>`."""
    return SessionId(f"{SESSION_ID_PREFIX}{uuid.uuid4()}")


def valid_session_id(value: object) -> SessionId | None:
    """Return `value` if it is a session id Connect mints, else None."""
    if isinstance(value, str) and _SESSION_ID.fullmatch(value):
        return SessionId(value)
    return None


def trim_urls(text: str) -> str:
    """Cut every URL in `text` to scheme and host, and urllib3's bare path to `/...`."""
    return _BARE_PATH.sub(r"\1/...", _URL.sub(r"\1\2", text))


def host_of(url: str) -> str:
    """Return the host (and port) of `url`, never its path, query or userinfo; never raise."""
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname or ""
    except ValueError:
        return UNPARSEABLE_HOST
    try:
        port = parts.port
    except ValueError:
        return host
    return f"{host}:{port}" if port else host


@contextmanager
def ids(*, session_id: SessionId | None, call_id: str | None = None) -> Iterator[None]:
    """Stamp `session_id` and `call_id` on every line logged inside the block."""
    session = SESSION_ID.set(session_id)
    call = CALL_ID.set(call_id)
    try:
        yield
    finally:
        CALL_ID.reset(call)
        SESSION_ID.reset(session)


def _id_suffix() -> str:
    """Return ` [session=… call=…]` for the ids set, or "" when none is."""
    parts = [
        f"{name}={_CONTROL.sub('', value)}"
        for name, value in (("session", SESSION_ID.get()), ("call", CALL_ID.get()))
        if value
    ]
    return f" [{' '.join(parts)}]" if parts else ""


class IdFilter(logging.Filter):  # pylint: disable=too-few-public-methods
    """Append the session and call ids to a line logged inside a call or a launch."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Stamp the record once, whichever handler sees it first."""
        if getattr(record, "connect_ids", False):
            return True
        record.connect_ids = True
        suffix = _id_suffix()
        if suffix:
            try:
                message = record.getMessage()
            except Exception:  # pylint: disable=broad-exception-caught
                _fold_malformed(record)
                message = record.msg
            record.msg = message + suffix
            record.args = None
        return True


class HostOnlyFilter(logging.Filter):  # pylint: disable=too-few-public-methods
    """Cut every URL a line carries to scheme and host, traceback included."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Trim the message, the traceback and the stack; safe to run twice."""
        try:
            record.msg = trim_urls(record.getMessage())
        except Exception:  # pylint: disable=broad-exception-caught
            # handleError would print the error being handled, URLs and all
            _fold_malformed(record)
        record.args = None
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = trim_urls(record.exc_text)
        if record.stack_info:
            record.stack_info = trim_urls(record.stack_info)
        return True


def _trimmed(value: object) -> str:
    """Return `value`, or its repr when it is not text, with its URLs cut."""
    return trim_urls(value if isinstance(value, str) else repr(value))


def _fold_malformed(record: logging.LogRecord) -> None:
    """Join a malformed call's msg and args, URLs cut, into one line; never raise."""
    try:
        args = record.args
        values = args.values() if isinstance(args, Mapping) else args or ()
        parts = " ".join(_trimmed(part) for part in (record.msg, *values))
        record.msg = (
            f"<malformed log call at {record.pathname}:{record.lineno}> {parts}"
        )
    except Exception:  # pylint: disable=broad-exception-caught
        record.msg = (
            f"<a log call at {record.pathname}:{record.lineno} ({record.name}) "
            "that could not be read>"
        )


def install_filters(handler: logging.Handler) -> logging.Handler:
    """Put the id filter, then the URL filter, on `handler`; return it."""
    handler.addFilter(IdFilter())
    handler.addFilter(HostOnlyFilter())
    return handler


def has_filters(handler: logging.Handler) -> bool:
    """Return whether `install_filters` has run on `handler`."""
    return any(isinstance(f, IdFilter) for f in handler.filters)


def mech_times(deliveries: Mapping[str, t.Any]) -> dict[str, int] | None:
    """Return the mech's own inference times a delivery carries, numbers only.

    Read on the delivery and inside its `response`/`result` wrappers, as
    mech-client's `chat_report` reads its tally: a wrapper nearer the
    message wins, and a wrapped JSON string is decoded.
    """
    found: dict[str, int] = {}
    for data in deliveries.values():
        for level in _wrapped_levels(data):
            for key in MECH_TIMES:
                value = level.get(key)
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    found[key] = int(value)
    return found or None


def _wrapped_levels(data: t.Any) -> Iterator[Mapping[str, t.Any]]:
    """Yield a delivery's object, then each `response`/`result` one inside it."""
    for _ in range(MAX_WRAPPER_DEPTH):
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except (ValueError, RecursionError):
                return
        if not isinstance(data, Mapping):
            return
        yield data
        key = next((key for key in WRAPPER_KEYS if key in data), None)
        if key is None:
            return
        data = data[key]


def _recorded(name: _OpenBlock) -> Phase:
    """Return the phase a record names for an open block: the answer wait after a POST."""
    return _ANSWER_WAIT if name == _AFTER_POST else name


def ms(seconds: float) -> int:
    """Return whole milliseconds, never negative."""
    return max(0, round(seconds * 1000))


class CallTimer:  # pylint: disable=too-many-instance-attributes
    """One call's phase clock: nested `phase` blocks, and mech-client's events."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        *,
        session_id: SessionId | None,
        call_id: str | None,
        attempt: int,
        chain: str | None,
        tool: str | None,
        offchain: bool,
        clock: t.Callable[[], float] | None = None,
    ) -> None:
        """Start the clock for a call; `clock` is mech-client's, `time.monotonic`."""
        self.session_id = session_id
        self.call_id = call_id
        self.attempt = attempt
        self.chain = chain
        self.tool = tool
        self.offchain = offchain
        self.mech: str | None = None
        self.request_ids: list[str] = []
        self._refused = False
        self._planned = False
        self.failed_phase: Phase | None = None
        self._clock = clock or time.monotonic
        self._started = self._clock()
        self._lock = threading.Lock()
        self._spent: dict[Phase, float] = {}
        self._open: list[_OpenBlock] = []
        self._mark = self._started
        self._last_phase: Phase | None = None
        self._posted_at: float | None = None
        self._last_empty: float | None = None
        self._answered_at: float | None = None
        self._fetched_at: float | None = None
        self._closed = False

    @property
    def planned(self) -> bool:
        """Whether the call reached a plan that could pay."""
        return self._planned

    @property
    def refused(self) -> bool:
        """Whether something refused the call."""
        return self._refused

    def mark_planned(self) -> None:
        """Record that the call reached a plan; never undone."""
        self._planned = True

    def mark_refused(self) -> None:
        """Record that the call was refused; never undone."""
        self._refused = True

    def _charge(self, now: float) -> None:
        """Add the time since the last mark to the open phase; move the mark."""
        if self._open and (top := self._open[-1]) != _AFTER_POST:
            self._spent[top] = self._spent.get(top, 0.0) + (now - self._mark)
        self._mark = now

    @contextmanager
    def phase(self, name: Phase) -> Iterator[None]:
        """Count the block as `name`, pausing whichever phase it sits inside."""
        with self._lock:
            self._charge(self._clock())
            self._open.append(name)
            self._last_phase = name
        try:
            yield
        except BaseException:
            with self._lock:
                if self.failed_phase is None:
                    self.failed_phase = _recorded(self._open[-1])
            raise
        finally:
            with self._lock:
                self._charge(self._clock())
                self._open.pop()

    def _rename_open(self, name: _OpenBlock) -> None:
        """Relabel the innermost open phase, from here on."""
        if self._open:
            self._open[-1] = name
            self._last_phase = _recorded(name)

    def on_phase(self, event: str, at: float) -> None:
        """Take one of mech-client's phase events; ignored once the call has ended."""
        with self._lock:
            if self._closed:
                return
            if event == PHASE_REQUEST_ID:
                self._rename_open("request_id")
                self._charge(at)
                self._rename_open("send")
            elif event == PHASE_POSTED:
                # a second POST (a 402's retry) keeps the deposit in `send`
                self._rename_open("send")
                self._charge(at)
                self._rename_open(_AFTER_POST)
                self._posted_at = at
            # a later watch polls again; only polls up to the first answer count
            elif event == PHASE_POLL_EMPTY and self._answered_at is None:
                self._last_empty = at
            elif event == PHASE_POLL_ANSWERED and self._answered_at is None:
                self._answered_at = at
            elif event == PHASE_RESULT_FETCHED:
                self._fetched_at = at

    def watch_started(self) -> None:
        """Start the answer wait here when no POST of this call started it."""
        with self._lock:
            if self._posted_at is None:
                self._posted_at = self._clock()

    def phases_ms(self) -> dict[Phase, int]:
        """Return each phase the call reached, in milliseconds, in `PHASES` order."""
        spent: dict[Phase, float] = dict(self._spent)
        posted = self._posted_at
        if posted is not None and self._last_empty is not None:
            spent["to_last_empty_poll"] = self._last_empty - posted
        if posted is not None and self._answered_at is not None:
            spent["to_answer_poll"] = self._answered_at - posted
        if self._answered_at is not None and self._fetched_at is not None:
            spent["result_fetch"] = self._fetched_at - self._answered_at
        return {name: ms(spent[name]) for name in PHASES if name in spent}

    def finish(
        self, outcome: Outcome, *, times: dict[str, int] | None = None
    ) -> MechCall:
        """Close the clock and log the call's `mech_call` line; return the record."""
        with self._lock:
            self._closed = True
            total = self._clock() - self._started
        failed = outcome in ("failed", "not_sent", "refused")
        record = MechCall(
            session_id=self.session_id,
            call_id=self.call_id,
            attempt=self.attempt,
            chain=self.chain,
            mech=self.mech,
            tool=self.tool,
            offchain=self.offchain,
            request_ids=list(self.request_ids),
            outcome=outcome,
            failed_phase=(self.failed_phase or self._last_phase) if failed else None,
            phases_ms=self.phases_ms(),
            mech_times=times,
            total_ms=ms(total),
        )
        logger.info("%s %s", MECH_CALL_LINE, json.dumps(record, default=str))
        return record


@contextmanager
def timing(timer: CallTimer) -> Iterator[CallTimer]:
    """Make `timer` the call the phases and events below report to."""
    token = _TIMER.set(timer)
    try:
        yield timer
    finally:
        _TIMER.reset(token)


def current() -> CallTimer | None:
    """Return the call being timed here, or None outside one."""
    return _TIMER.get()


@contextmanager
def phase(name: Phase) -> Iterator[None]:
    """Count the block as `name` of the call being timed; nothing outside one."""
    timer = _TIMER.get()
    if timer is None:
        yield
        return
    with timer.phase(name):
        yield


def on_phase() -> t.Callable[[str, float], None] | None:
    """Return the callback mech-client reports to, or None outside a call."""
    timer = _TIMER.get()
    return None if timer is None else timer.on_phase


def note(  # pylint: disable=too-many-arguments
    *,
    chain: str | None = None,
    mech: str | None = None,
    request_ids: list[str] | None = None,
    planned: bool = False,
    refused: bool = False,
) -> None:
    """Record what the call being timed has reached; nothing outside one."""
    timer = _TIMER.get()
    if timer is None:
        return
    if chain is not None:
        timer.chain = chain
    if mech is not None:
        timer.mech = mech
    if request_ids is not None:
        timer.request_ids = list(request_ids)
    if planned:
        timer.mark_planned()
    if refused:
        timer.mark_refused()


def watch_started() -> None:
    """Start the call's answer wait here, if no POST of the call started it."""
    timer = _TIMER.get()
    if timer is not None:
        timer.watch_started()
