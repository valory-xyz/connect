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

"""What Pearl does to this agent: open a session, change how long it runs.

Shared by the HTTP routes and the Pearl chat, so both act, audit and card one
way. `state` is the app's state.
"""

import logging
import typing as t
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

from connect import staking, workspace
from connect.feed import Feed, TITLE_SETTING
from connect.launch_errors import LAUNCH_ERRORS, WorkspaceNotReady
from connect.settings import HARNESS_LABELS, validate_harness

logger = logging.getLogger("agent")

# how long a session launch waits on the staking reads for its reminder
REMINDER_READ_SECONDS = 5.0
# one worker for every launch: a read the launch gave up on keeps it, so a hung
# RPC leaves one thread behind, not one per launch, for shutdown to join
_REMINDER_READER = ThreadPoolExecutor(
    max_workers=1, thread_name_prefix="staking-reminder"
)


def _staking_reminder(state: t.Any) -> str | None:
    """Read the reminder within REMINDER_READ_SECONDS; past that, there is none."""
    reading = _REMINDER_READER.submit(
        staking.staking_reminder, state.config, state.signer
    )
    try:
        return reading.result(timeout=REMINDER_READ_SECONDS)
    except FutureTimeout:
        # queued behind a hung read, it would run before the binary could exit
        reading.cancel()
        logger.warning(
            "staking reminder skipped: the staking state took over %ss to read",
            REMINDER_READ_SECONDS,
        )
        return None


def _write_session_notice(state: t.Any) -> None:
    """Leave the session its staking reminder, or clear an earlier one."""
    try:
        state.workspace.write_session_notice(_staking_reminder(state))
    except OSError:
        logger.exception("could not write the session notice")


def launch_session(
    state: t.Any, override: str | None = None, prompt: str | None = None
) -> dict:
    """Open a session as POST /session does; return its answer.

    :raises WorkspaceNotReady: before the workspace is populated;
    :raises ValueError: on an unknown harness or one this instance cannot use.
    """
    if not state.workspace.ensure():
        raise WorkspaceNotReady(state.workspace.reason)
    requested = (
        validate_harness(override)
        if override is not None
        else state.settings_store.load().harness
    )
    state.settings_store.require_available(requested)
    _write_session_notice(state)
    try:
        # a harness the operator may choose but nobody can open is a bug, not a
        # server fault to 500 over: answer the caller the same way as any other
        # unusable harness (test_every_choosable_harness_can_be_opened pins
        # every launcher table against HARNESSES)
        harness = state.workspace.open_session(
            requested, fallback=override is None, prompt=prompt
        )
    except workspace.LaunchError as e:
        logger.warning("session launch failed: %s", e)
        # the reason, not just the harness: log.txt rotates, and "not
        # installed" and "no handler for the deep link" need different answers
        state.activity.record(
            "session_launch_failed",
            harness=requested,
            requested=requested,
            reason=e.reason,
            error=str(e),
        )
        # the same harness under both names: nothing opened, and a caller
        # should not have to branch on `launched` to know which fields exist
        reason = e.reason
        return {
            "launched": False,
            "harness": requested,
            "requested": requested,
            "reason": reason,
            # fixed words: the failure's own text, paths included, stays in the log
            "error": LAUNCH_ERRORS[reason],
        }
    # both: a trail naming only the harness that opened cannot show the
    # preference the operator has silently stopped getting
    state.activity.record(
        "session_launched", harness=harness, requested=requested, prompted=bool(prompt)
    )
    return {"launched": True, "harness": harness, "requested": requested}


SETTING_CODING_TOOL = "Coding tool"
SETTING_MINUTES_PER_RUN = "Minutes per run"


def minutes_label(minutes: int) -> str:
    """Return minutes as the user reads them, e.g. "15 minutes"."""
    return f"{minutes} minute" if minutes == 1 else f"{minutes} minutes"


def _setting_card(feed: Feed, setting: str, value: str) -> None:
    feed.note(
        TITLE_SETTING,
        [
            {"label": "Setting", "value": setting},
            {"label": "New value", "value": value},
        ],
    )


def change_minutes_per_run(state: t.Any, minutes: int) -> int:
    """Set minutes per run from Pearl and card a change; return the value replaced."""
    previous = state.activity.set_minutes_per_run(minutes)
    if minutes != previous:
        _setting_card(state.feed, SETTING_MINUTES_PER_RUN, minutes_label(minutes))
        logger.info("minutes per run updated: %d", minutes)
    return previous


def coding_tool_changed(feed: Feed, harness: str) -> None:
    """Card the coding tool the user chose in Pearl."""
    _setting_card(feed, SETTING_CODING_TOOL, HARNESS_LABELS[harness])
