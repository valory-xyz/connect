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

"""The id of the session last launched, by the token family it runs under.

A launched session reaches Connect with the workspace token, so its mech
calls (the `mech_request` tool, `POST /v1/chat/completions`) are logged
under the id Connect gave that launch (README, "Timing logs") when the
caller names none. The id is kept by token family (`GrantStore.family`):
a token the agent mints is a family of its own, and is not read as the
session's.
"""

import threading
import typing as t

from connect.call_log import SessionId

Family = t.Callable[[t.Optional[str]], t.Optional[str]]


class LaunchedSessions:
    """The launch's session id for calls of the family the session runs under."""

    def __init__(self, family: Family, launched_under: str) -> None:
        """Read families with `family`; launches run under `launched_under`'s.

        `launched_under` is the family key of the workspace token, the one a
        launched session is given.
        """
        self._family = family
        self._under = launched_under
        self._ids: dict[str, SessionId] = {}
        self._lock = threading.Lock()

    def launched(self, session_id: SessionId) -> None:
        """Record the session just launched, in place of the one before."""
        with self._lock:
            self._ids[self._under] = session_id

    def of(self, token: str | None) -> SessionId | None:
        """Return the session id `token`'s family runs under, if any."""
        key = self._family(token)
        if key is None:
            return None
        with self._lock:
            return self._ids.get(key)
