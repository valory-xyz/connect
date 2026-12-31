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

"""What Pearl does to the agent, shared by its routes and the chat; `state` is the app's."""

import enum
import logging
import typing as t
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

# pydantic reads these as the route's response model; on Python < 3.12 it needs this TypedDict
from typing_extensions import TypedDict

from connect import call_log, launch_check, staking, workspace
from connect.activity import (
    ActivityLog,
    SESSION_LAUNCHED_KIND,
    SESSION_LAUNCH_FAILED_KIND,
)
from connect.config import AppConfig
from connect.feed import Feed, TITLE_SETTING
from connect.launch_errors import HarnessUnusable, LaunchReason, WorkspaceNotReady
from connect.launched_sessions import LaunchedSessions
from connect.mech import MechService
from connect.settings import HARNESS_LABELS, SettingsStore, validate_harness
from connect.signer import Signer
from connect.signer_errors import logged_cause

logger = logging.getLogger("agent")

# how long a session launch waits on the staking reads for its reminder
REMINDER_READ_SECONDS = 5.0
# one worker for every launch, so a hung RPC strands one thread, not one per launch
_REMINDER_READER = ThreadPoolExecutor(
    max_workers=1, thread_name_prefix="staking-reminder"
)


class ChatMechRef(t.Protocol):
    """The chat mech a launch's latency check reads."""

    @property
    def chain(self) -> str:
        """The chain it is paid on."""

    @property
    def mech(self) -> str:
        """Its address."""


class ChatRef(t.Protocol):  # pylint: disable=too-few-public-methods
    """The chat state a launch reads: its mech, if it has one."""

    @property
    def mech(self) -> ChatMechRef | None:
        """The chat mech, or None."""


class PearlState(t.Protocol):  # pylint: disable=too-few-public-methods
    """What Pearl's actions use of the app's state."""

    config: AppConfig
    signer: Signer
    workspace: workspace.Workspace
    settings_store: SettingsStore
    activity: ActivityLog
    feed: Feed
    mech: MechService
    chat: ChatRef
    sessions: LaunchedSessions


class _Unknown(enum.Enum):
    """A staking reminder that could not be read."""

    UNKNOWN = "unknown"


def _staking_reminder(state: PearlState) -> str | None | t.Literal[_Unknown.UNKNOWN]:
    """Read the reminder (None: no reminder); a timeout or failed read is UNKNOWN, never None."""
    reading = _REMINDER_READER.submit(
        staking.read_staking_reminder, state.config, state.signer
    )
    try:
        return reading.result(timeout=REMINDER_READ_SECONDS)
    except FutureTimeout:
        # queued behind a hung read, it would run before the binary could exit
        reading.cancel()
        logger.warning(
            "staking reminder left as it was: the staking state took over %ss to read",
            REMINDER_READ_SECONDS,
        )
    except Exception as e:  # pylint: disable=broad-exception-caught
        logger.warning(
            "staking reminder left as it was: could not read the staking state on %s: %s",
            state.config.staking.chain if state.config.staking else None,
            logged_cause(e),
        )
    return _Unknown.UNKNOWN


def _write_session_notice(state: PearlState) -> None:
    """Leave the session its staking reminder, or clear one; "could not tell" leaves it."""
    reminder = _staking_reminder(state)
    if reminder is _Unknown.UNKNOWN:
        return
    try:
        state.workspace.write_session_notice(reminder)
    except OSError:
        logger.exception("could not write the session notice")


class Launched(TypedDict):
    """A session that opened: in `harness`, aiming for `requested`."""

    launched: t.Literal[True]
    harness: str
    requested: str
    session_id: call_log.SessionId


class NotLaunched(TypedDict):
    """No session opened: why, in fixed words."""

    launched: t.Literal[False]
    harness: str
    requested: str
    reason: LaunchReason
    error: str
    session_id: call_log.SessionId


Launch = Launched | NotLaunched


def not_launched(
    state: PearlState,
    harness: str,
    *,
    reason: LaunchReason,
    cause: str,
    message: str,
    session_id: call_log.SessionId,
) -> NotLaunched:
    """Audit a session that did not open in `harness`; return the launch to answer."""
    # the reason, not just the harness: each needs a different answer
    state.activity.record(
        SESSION_LAUNCH_FAILED_KIND,
        harness=harness,
        requested=harness,
        reason=reason,
        error=cause,
        session_id=session_id,
    )
    # reason and error only here: `launched` tells a caller which shape it has
    return NotLaunched(
        launched=False,
        harness=harness,
        requested=harness,
        reason=reason,
        error=message,
        session_id=session_id,
    )


def launch_session(
    state: PearlState,
    override: str | None = None,
    prompt: str | None = None,
    *,
    session_id: call_log.SessionId | None = None,
) -> Launch:
    """Open a session in `override`, else the saved harness, typing `prompt` in.

    Each attempt runs under `session_id` or a new one (README, "Timing logs").

    :raises WorkspaceNotReady: before the workspace is populated;
    :raises ValueError: on an unknown harness, or a prompt too long.
    """
    session_id = session_id or call_log.new_session_id()
    with call_log.ids(session_id=session_id):
        return _launch(state, override, prompt, session_id)


def _launch(
    state: PearlState,
    override: str | None,
    prompt: str | None,
    session_id: call_log.SessionId,
) -> Launch:
    """Open the session `launch_session` runs under `session_id`."""
    if not state.workspace.ensure():
        raise WorkspaceNotReady(state.workspace.reason)
    prompt = workspace.typed_prompt(prompt)
    requested = (
        validate_harness(override)
        if override is not None
        else state.settings_store.load().harness
    )
    try:
        state.settings_store.require_available(requested)
        _write_session_notice(state)
        harness = state.workspace.open_session(
            requested, fallback=override is None, prompt=prompt, session_id=session_id
        )
    except (workspace.LaunchError, HarnessUnusable) as e:
        logger.warning("session launch failed: %s", e)
        return not_launched(
            state,
            requested,
            reason=e.reason,
            cause=str(e),
            message=e.message,
            session_id=session_id,
        )
    # its mech calls log under this id when they name none (`LaunchedSessions`)
    state.sessions.launched(session_id)
    # both: the trail shows the preference a fallback stopped honouring
    state.activity.record(
        SESSION_LAUNCHED_KIND,
        harness=harness,
        requested=requested,
        prompted=prompt is not None and workspace.takes_prompt(harness),
        session_id=session_id,
    )
    chat_mech = state.chat.mech
    launch_check.start(
        state.config,
        launch_check.ConnectReads(state.signer, state.mech),
        session_id=session_id,
        chain=state.config.instance_chain if chat_mech is None else chat_mech.chain,
        mech=None if chat_mech is None else chat_mech.mech,
    )
    return Launched(
        launched=True, harness=harness, requested=requested, session_id=session_id
    )


SETTING_CODING_TOOL = "Coding tool"
SETTING_MINUTES_PER_RUN = "Minutes per run"
SETTING_LABEL = "Setting"
NEW_VALUE_LABEL = "New value"


def minutes_label(minutes: int) -> str:
    """Return minutes as the user reads them, e.g. "15 minutes"."""
    return f"{minutes} minute" if minutes == 1 else f"{minutes} minutes"


def _setting_card(feed: Feed, setting: str, value: str) -> None:
    feed.note(
        TITLE_SETTING,
        [
            {"label": SETTING_LABEL, "value": setting},
            {"label": NEW_VALUE_LABEL, "value": value},
        ],
    )


def change_minutes_per_run(state: PearlState, minutes: int) -> None:
    """Set minutes per run from Pearl and card a change."""
    previous = state.activity.set_minutes_per_run(minutes)
    if minutes != previous:
        _setting_card(state.feed, SETTING_MINUTES_PER_RUN, minutes_label(minutes))
        logger.info("minutes per run updated: %d", minutes)


def coding_tool_changed(feed: Feed, harness: str) -> None:
    """Card the coding tool the user chose in Pearl."""
    _setting_card(feed, SETTING_CODING_TOOL, HARNESS_LABELS[harness])
