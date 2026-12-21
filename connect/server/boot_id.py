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

"""The chat completions routes' boot id: which process answered.

The completions ledger and the merging of identical requests are in memory,
so a client resending under a key compares it: a new id means that memory
was lost, and a not-charged answer no longer proves the first was unpaid.
"""

import typing as t

BOOT_ID_HEADER = "x-connect-boot-id"
BOOT_ID_PATHS = ("/v1/chat/completions", "/v1/models")


class BootId:  # pylint: disable=too-few-public-methods
    """ASGI middleware: `x-connect-boot-id` on every answer of `BOOT_ID_PATHS`.

    Success and error, streamed or not, and refusals of the middleware
    inside it. `boot_id` is drawn once per app, at build.
    """

    def __init__(self, app: t.Any, boot_id: str) -> None:
        """Wrap `app`."""
        self.app = app
        self.header = (BOOT_ID_HEADER.encode(), boot_id.encode())

    async def __call__(self, scope: dict, receive: t.Any, send: t.Any) -> None:
        """Add the header to the response start of a completions route."""
        if scope["type"] != "http" or scope["path"] not in BOOT_ID_PATHS:
            await self.app(scope, receive, send)
            return

        async def stamped(message: dict) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                message = {**message, "headers": [*headers, self.header]}
            await send(message)

        await self.app(scope, receive, stamped)
