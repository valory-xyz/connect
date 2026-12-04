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


"""Tests for connect/server/mcp_dispatch.py."""

import pytest

from connect.server.mcp_dispatch import will_dispatch

CALL = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}}
HEADERS = [
    (b"accept", b"application/json, text/event-stream"),
    (b"content-type", b"application/json"),
]


def _scope(method: str, headers: list[tuple[bytes, bytes]]) -> dict:
    return {"type": "http", "method": method, "path": "/", "headers": headers}


@pytest.mark.parametrize(
    ("method", "headers", "json_response", "runs"),
    [
        ("POST", HEADERS, False, True),
        ("GET", HEADERS, False, False),
        ("POST", [(b"accept", b"application/json"), HEADERS[1]], False, False),
        ("POST", [(b"accept", b"application/json"), HEADERS[1]], True, True),
    ],
    ids=["post", "get", "json-only accept", "json-only accept, json responses"],
)
async def test_the_transport_runs_only_what_it_would_dispatch(
    method: str, headers: list, json_response: bool, runs: bool
) -> None:
    """A GET never runs a call; JSON-only Accept suffices only in JSON mode."""
    scope = _scope(method, headers)
    assert (
        await will_dispatch(scope, CALL, security=None, json_response=json_response)
        is runs
    )
