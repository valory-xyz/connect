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

"""Headers the server adds to its answers, refusals included."""

import typing as t

from starlette.requests import Request
from starlette.responses import PlainTextResponse

# no page may show an answer in a frame; both, as older browsers read only the first
FRAME_HEADERS = (
    (b"x-frame-options", b"DENY"),
    (b"content-security-policy", b"frame-ancestors 'none'"),
)


def stamped(send: t.Any, added: tuple[tuple[bytes, bytes], ...]) -> t.Any:
    """Return `send`, adding headers to the start of the response."""

    async def stamp(message: dict) -> None:
        if message["type"] == "http.response.start":
            headers = list(message.get("headers") or [])
            message = {**message, "headers": [*headers, *added]}
        await send(message)

    return stamp


def unhandled_error(_request: Request, _error: Exception) -> PlainTextResponse:
    """Answer Starlette's own 500 for an unhandled error, with `FRAME_HEADERS`."""
    headers = {name.decode(): value.decode() for name, value in FRAME_HEADERS}
    return PlainTextResponse("Internal Server Error", status_code=500, headers=headers)


class FrameHeaders:  # pylint: disable=too-few-public-methods
    """ASGI middleware: `FRAME_HEADERS` on every answer but `unhandled_error`'s."""

    def __init__(self, app: t.Any) -> None:
        """Wrap `app`."""
        self.app = app

    async def __call__(self, scope: dict, receive: t.Any, send: t.Any) -> None:
        """Add the headers to the response start."""
        await self.app(scope, receive, stamped(send, FRAME_HEADERS))
