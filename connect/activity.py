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

"""Activity log + agent_performance.json.

The activity log is the audit trail of every signer action (rotating, bounded
on disk). agent_performance.json is the Pearl SDK contract file the desktop
app reads from STORE_PATH, carrying the activity_goal block (README, "Run
window").
"""

import json
import logging
import threading
import time
import typing as t
from collections import deque
from pathlib import Path

from connect.config import DEFAULT_MINUTES_PER_RUN
from connect.run_goal import RunGoal, check_target

logger = logging.getLogger("agent")

ACTIVITY_LOG_FILE = "activity_log.jsonl"
PERFORMANCE_FILE = "agent_performance.json"
MAX_LOG_BYTES = 5 * 1024 * 1024  # rotate to .1 beyond this
ACTIVITY_GOAL_KEY = "activity_goal"
MINUTES_CHANGED_KIND = "minutes_per_run_changed"
MINUTES_RESTORED_KIND = "minutes_per_run_restored"
HARNESS_CHANGED_KIND = "harness_changed"
SETTINGS_CHANGED_KIND = "settings_changed"
# who changed minutes per run, as the audit names it
CHANGED_BY_PEARL = "pearl"
TRANSACTION_KIND = "transaction"
SESSION_LAUNCHED_KIND = "session_launched"
SESSION_LAUNCH_FAILED_KIND = "session_launch_failed"
MECH_REQUEST_KIND = "mech_request"
MECH_REQUEST_BLOCKED_KIND = "mech_request_blocked"
# the log lines the Pearl chat may mention, as it names them
CHAT_VISIBLE_KINDS = {
    SESSION_LAUNCHED_KIND: "session started",
    TRANSACTION_KIND: "on-chain transaction",
    MECH_REQUEST_KIND: "request to a specialized agent",
}
RECENT_ACTIONS_LIMIT = 20
CHAT_TIME_FORMAT = "%Y-%m-%d %H:%M UTC"
RECENT_SCAN_LINES = 2000
# the agent top-up's audit kinds (README, "Agent top-up")
AGENT_TOPUP_KIND = "agent_topup"
AGENT_TOPUP_FAILED_KIND = "agent_topup_failed"
# the staking checkpoint's audit kinds (README, "Staking")
STAKING_CHECKPOINT_KIND = "staking_checkpoint"
STAKING_CHECKPOINT_FAILED_KIND = "staking_checkpoint_failed"
# Connect's own housekeeping: audited, but not the agent's last activity on
# Pearl's performance card (README, "Agent top-up", "Staking")
HOUSEKEEPING_KINDS = frozenset(
    {
        AGENT_TOPUP_KIND,
        AGENT_TOPUP_FAILED_KIND,
        STAKING_CHECKPOINT_KIND,
        STAKING_CHECKPOINT_FAILED_KIND,
    }
)


class Metric(t.TypedDict):
    """One header figure, as Pearl types it (`AgentPerformanceMetric`)."""

    name: str
    value: str
    description: str
    # Pearl orders the header by it, so every row must carry it
    is_primary: bool


class ActivityLog:  # pylint: disable=too-many-instance-attributes
    """ActivityLog."""

    def __init__(
        self,
        store_path: Path,
        run_goal: RunGoal | None = None,
        *,
        sink: t.Callable[[dict], None] | None = None,
    ) -> None:
        """Initialize; `sink` sees every record (`connect.testing`, T3)."""
        self._sink = sink
        self._path = store_path / ACTIVITY_LOG_FILE
        self._rotated = self._path.with_suffix(".jsonl.1")
        self._performance_path = store_path / PERFORMANCE_FILE
        self._run_goal = run_goal or RunGoal(DEFAULT_MINUTES_PER_RUN)
        self._metrics: t.Callable[[], list[Metric]] = list
        self._first_read_back = True
        # Pearl's target not yet on disk: the file's older value must not win
        self._unsaved_target = False
        self._lock = threading.Lock()
        self._count = 0
        self._last_activity: str | None = None

    def record(self, kind: str, **fields: object) -> None:
        """Record an entry; a failing disk never fails the caller's action.

        Recording happens after the fact (the transaction is broadcast, the
        session is open, the settings are saved). Raising here would report
        those as failures and invite the operator to retry work already done —
        so an unwritable log is loud in log.txt and in memory, but not fatal.
        """
        entry = {"timestamp": int(time.time()), "kind": kind, **fields}
        with self._lock:
            self._count += 1
            if kind not in HOUSEKEEPING_KINDS:
                self._last_activity = kind
            try:
                self._append(entry)
                self._write_performance()
            except OSError:
                logger.exception("could not persist activity entry %r", kind)
        if self._sink is not None:
            # outside the lock, so a sink that records anything of its own
            # cannot deadlock on it, and before the caller's action answers:
            # a reader of the sink sees the record for the call it answers
            self._sink(entry)

    @property
    def count(self) -> int:
        """Count."""
        return self._count

    def recent_actions(
        self, exclude_tool: str, limit: int = RECENT_ACTIONS_LIMIT
    ) -> list[dict] | None:
        """Return the newest sessions, sends and mech requests, the rotated log's too."""
        lines: deque[str] = deque(maxlen=RECENT_SCAN_LINES)
        try:
            # under the lock: an open handle would block a rotation on Windows
            with self._lock:
                current = _tail(self._path)
                if len(current) < RECENT_SCAN_LINES:
                    lines.extend(_tail(self._rotated))
                lines.extend(current)
        except OSError:
            logger.exception("could not read %s", ACTIVITY_LOG_FILE)
            return None
        actions: deque[dict] = deque(maxlen=limit)
        for line in lines:
            action = _chat_visible(line, exclude_tool)
            if action is not None:
                actions.append(action)
        return list(actions)

    def _append(self, entry: dict) -> None:
        if self._path.exists() and self._path.stat().st_size > MAX_LOG_BYTES:
            self._path.replace(self._rotated)
        with self._path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    def set_metrics(self, metrics: t.Callable[[], list[Metric]]) -> None:
        """Have every write carry `metrics()`: the header figures Pearl shows as-is."""
        with self._lock:
            self._metrics = metrics

    def write_performance(self) -> None:
        """Write the SDK contract file; a failing disk is loud, never fatal.

        Same contract as record(): this class reports what happened, it does
        not decide whether the caller's work stands. A boot that cannot write
        agent_performance.json is degraded, not dead — so callers do not wrap
        this, and there is one error contract to remember rather than two.
        """
        with self._lock:
            try:
                self._write_performance()
            except OSError:
                logger.exception("could not write %s", PERFORMANCE_FILE)

    @property
    def minutes_per_run(self) -> int:
        """Return the minutes per run in effect: Pearl's unsaved change, else the file's."""
        with self._lock:
            self._adopt_stored_target()
            return self._run_goal.target

    def set_minutes_per_run(self, minutes: int) -> int:
        """Set minutes per run from Pearl, after the session's edit; return the old value."""
        check_target(minutes)
        with self._lock:
            self._adopt_stored_target()
            previous = self._run_goal.target
            self._run_goal.set_target(minutes)
            self._unsaved_target = True
            try:
                self._write_performance()
            except OSError:
                logger.exception("could not persist minutes per run %d", minutes)
            if minutes != previous:
                self._audit_target_change(
                    MINUTES_CHANGED_KIND, previous, minutes, by=CHANGED_BY_PEARL
                )
            return previous

    def _audit_target_change(self, kind: str, old: int, new: int, **extra: str) -> None:
        """Audit one minutes-per-run change; a failed audit leaves the change standing."""
        try:
            self._append(
                {"timestamp": int(time.time()), "kind": kind, "old": old, "new": new}
                | extra
            )
        except OSError:
            logger.exception("could not audit minutes per run %d -> %d", old, new)

    def _stored_target(self) -> int | None:
        """Return the activity_goal.target on disk, or None if it is unusable.

        A missing file is a fresh store, not a fault. Anything else that does
        not hold a whole number >= 0 is logged and ignored, and the write that
        follows puts the current target back for the session to read.
        """
        try:
            stored: t.Any = json.loads(
                self._performance_path.read_text(encoding="utf-8")
            )
        except FileNotFoundError:
            return None
        except Exception as e:  # pylint: disable=broad-exception-caught
            # the session writes this file; any parse error, RecursionError included
            logger.warning("could not read %s back: %s", PERFORMANCE_FILE, e)
            return None
        goal = stored.get(ACTIVITY_GOAL_KEY) if isinstance(stored, dict) else None
        target = goal.get("target") if isinstance(goal, dict) else None
        try:
            return check_target(target)
        except ValueError as e:
            logger.warning(
                "ignoring %s.target in %s: %s", ACTIVITY_GOAL_KEY, PERFORMANCE_FILE, e
            )
            return None

    def _adopt_stored_target(self) -> None:
        if self._unsaved_target:
            return
        stored = self._stored_target()
        current = self._run_goal.target
        restoring, self._first_read_back = self._first_read_back, False
        if stored is None or stored == current:
            return
        self._run_goal.set_target(stored)
        # a boot read may hold an edit made while Connect was stopped, so it is
        # audited too, under its own kind: it may equally be an old value
        kind = MINUTES_RESTORED_KIND if restoring else MINUTES_CHANGED_KIND
        self._audit_target_change(kind, current, stored)

    def _write_performance(self) -> None:
        self._adopt_stored_target()
        payload = {
            "timestamp": int(time.time()),
            "metrics": self._metrics(),
            "agent_behavior": None,
            "last_activity": self._last_activity,
            "last_chat_message": None,
            ACTIVITY_GOAL_KEY: self._run_goal.snapshot(),
        }
        tmp = self._performance_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self._performance_path)
        self._unsaved_target = False


def chat_time(stamp: object) -> str | None:
    """Return a unix stamp as the chat reads times, or None for one that is not a time."""
    if isinstance(stamp, bool) or not isinstance(stamp, int):
        return None
    try:
        return time.strftime(CHAT_TIME_FORMAT, time.gmtime(stamp))
    except (OverflowError, OSError, ValueError):
        return None


def _tail(path: Path) -> deque[str]:
    """Return a log's newest RECENT_SCAN_LINES lines; none for a missing log."""
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            return deque(f, maxlen=RECENT_SCAN_LINES)
    except FileNotFoundError:
        return deque()


def _chat_visible(line: str, exclude_tool: str) -> dict | None:
    """Return one log line as the chat may see it, or None for any other or bad line."""
    try:
        entry = json.loads(line)
        kind = entry.get("kind")
        if kind not in CHAT_VISIBLE_KINDS or entry.get("tool") == exclude_tool:
            return None
        at = chat_time(entry.get("timestamp"))
        what = CHAT_VISIBLE_KINDS[kind]
    except (ValueError, TypeError, RecursionError, AttributeError):
        return None
    if at is None:
        return None
    action = {"at": at, "what": what}
    for key in ("chain", "harness", "tool"):
        if isinstance(entry.get(key), str):
            action[key] = entry[key]
    return action
