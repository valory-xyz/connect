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

"""Why an agent session would not open, as POST /session or the chat's hand-off reports it."""

import typing as t

# every launch `reason` Pearl may be told
LaunchReason = t.Literal[
    "not_installed",
    "none_opened",
    "install_failed",
    "install_pending",
    "launch_failed",
    "not_opened",
]


class LaunchError(Exception):
    """An agent session could not be opened in the requested harness."""

    # POST /session's `reason`, and the fixed words answered as its `error`
    reason: LaunchReason = "not_installed"
    message = (
        "Could not open the coding tool. Is it installed? If you use another "
        "one, change the coding tool in the agent UI."
    )


class NoneOpened(LaunchError):
    """Every harness was tried as a fallback, and none would open."""

    reason: LaunchReason = "none_opened"
    message = "None of the coding tools would open. Is Claude Code or Codex installed?"


class InstallError(LaunchError):
    """OCB could not be installed, so no OCB session could be opened."""

    reason: LaunchReason = "install_failed"
    message = "OCB could not be installed (the cause is in Connect's log)."


class InstallPending(InstallError):
    """OCB is still being installed: a launch retried in a minute may open."""

    reason: LaunchReason = "install_pending"
    message = "OCB is still being installed; retry in a minute."


class OcbLaunchError(LaunchError):
    """OCB is installed, but no terminal would open running it."""

    reason: LaunchReason = "launch_failed"
    message = "Could not open a terminal running OCB (the cause is in Connect's log)."


# a launch refused before any session could open: harness unusable, or a hand-off's
# workspace not ready
NOT_OPENED_REASON: LaunchReason = "not_opened"
NOT_OPENED_MESSAGE = "Could not open a coding tool on this agent right now."


class HarnessUnusable(ValueError):
    """A harness this instance cannot open: unavailable here, or OCB with no chat mech."""

    reason: LaunchReason = NOT_OPENED_REASON

    def __init__(self, cause: str, message: str) -> None:
        """Initialize with the cause for the log, and the words the user is answered."""
        super().__init__(cause, message)
        self.cause = cause
        self.message = message

    def __str__(self) -> str:
        """Return the cause, as the log says it."""
        return self.cause


class WorkspaceNotReady(Exception):
    """The workspace a session would open into is not populated yet."""
