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

"""What failed requests cost: a brake on wrong tokens, and a limit on the log."""

import threading
import time
from collections import deque

from connect.activity import ActivityLog
from connect.texts import cut

MAX_AUTH_FAILURES = 10
AUTH_FAILURE_WINDOW_SECONDS = 60.0
RATE_LIMIT_MESSAGE = "too many failed authentication attempts; retry later"
# failed requests written to the activity log per window, before one line for the rest
MAX_LOGGED_FAILURES = 10
MORE_FAILURES = "more failed requests, not logged for the rest of the minute"


class AuthFailureLimiter:
    """Global brake shared by every authenticated surface.

    After MAX_AUTH_FAILURES wrong bearer tokens within the window, further
    wrong ones are refused with 429 until the window drains (`check_token`).
    Local single-user server: a global (rather than per-client) brake is the
    honest model — source addresses on loopback carry no identity.
    Cross-origin rejections and requests with no token are audited but never
    counted: they require no secret.
    """

    def __init__(
        self,
        max_failures: int = MAX_AUTH_FAILURES,
        window_seconds: float = AUTH_FAILURE_WINDOW_SECONDS,
        *,
        hardening: bool = True,
    ) -> None:
        """Initialize; `hardening` is the signer's `auth_hardening` switch.

        Off, failures are still audited, each one, and counted but nothing is
        ever blocked: the reference answers each failed authentication 401.
        """
        self._max_failures = max_failures
        self._window = window_seconds
        self._hardening = hardening
        self._lock = threading.Lock()
        self._failures: deque[float] = deque()
        self._logging_since = float("-inf")
        self._logged = 0

    def _prune(self) -> None:
        cutoff = time.monotonic() - self._window
        while self._failures and self._failures[0] < cutoff:
            self._failures.popleft()

    def blocked(self) -> bool:
        """Whether the brake is currently engaged; never, without `hardening`."""
        if not self._hardening:
            return False
        with self._lock:
            self._prune()
            return len(self._failures) >= self._max_failures

    def record_failure(self) -> None:
        """Count one failed authentication attempt."""
        with self._lock:
            self._prune()
            self._failures.append(time.monotonic())

    def audit(self, activity: ActivityLog, path: str, reason: str) -> None:
        """Log a failed request: the window's first ones, then one line for the rest."""
        with self._lock:
            now = time.monotonic()
            if now - self._logging_since >= self._window:
                self._logging_since, self._logged = now, 0
            self._logged += 1
            logged = self._logged if self._hardening else 0
        if logged <= MAX_LOGGED_FAILURES:
            activity.record("auth_failed", path=cut(path), reason=reason)
        elif logged == MAX_LOGGED_FAILURES + 1:
            activity.record("auth_failed", reason=MORE_FAILURES)
