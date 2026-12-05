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
from mcp.server.transport_security import TransportSecuritySettings

from connect.server.mcp_dispatch import will_dispatch

CALL = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}}
HEADERS = [
    (b"accept", b"application/json, text/event-stream"),
    (b"content-type", b"application/json"),
]
ROUTE = "/"
# the mount's own prefix: the scope carries the whole path and the prefix apart
MOUNT = "/mcp"


def _scope(
    method: str,
    headers: list[tuple[bytes, bytes]],
    path: str = f"{MOUNT}{ROUTE}",
) -> dict:
    return {
        "type": "http",
        "method": method,
        "path": path,
        "root_path": MOUNT,
        "headers": headers,
    }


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
        await will_dispatch(
            scope, CALL, security=None, json_response=json_response, route=ROUTE
        )
        is runs
    )


@pytest.mark.parametrize(
    ("path", "runs"),
    [
        (f"{MOUNT}{ROUTE}", True),
        (f"{MOUNT}/other", False),
        (f"{MOUNT}/other/deep", False),
        (MOUNT, False),
    ],
    ids=["the route", "a sub-path", "a deeper sub-path", "the mount itself"],
)
async def test_only_the_transport_s_own_route_runs_a_call(
    path: str, runs: bool
) -> None:
    """Only the route the mounted app serves runs a call; another answers 404."""
    assert (
        await will_dispatch(
            _scope("POST", HEADERS, path),
            CALL,
            security=None,
            json_response=False,
            route=ROUTE,
        )
        is runs
    )


@pytest.mark.parametrize(
    ("host", "runs"),
    [(b"127.0.0.1:8716", True), (b"evil.example", False)],
    ids=["the allowed host", "a foreign host"],
)
async def test_a_host_the_transport_s_security_refuses_runs_no_call(
    host: bytes, runs: bool
) -> None:
    """With DNS-rebinding protection on, a foreign Host is answered 421, unrun."""
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True, allowed_hosts=["127.0.0.1:8716"]
    )
    assert (
        await will_dispatch(
            _scope("POST", [*HEADERS, (b"host", host)]),
            CALL,
            security=security,
            json_response=False,
            route=ROUTE,
        )
        is runs
    )


@pytest.mark.parametrize(
    "headers",
    [
        HEADERS,
        [(b"accept", b"application/json;q=0.9, text/event-stream;q=0.8"), HEADERS[1]],
        [HEADERS[0], (b"content-type", b"application/json; charset=utf-8")],
        [*HEADERS, (b"mcp-protocol-version", b"2025-06-18")],
    ],
    ids=["bare", "q-valued accept", "content type with a charset", "a version header"],
)
async def test_the_header_forms_the_transport_accepts_all_run(headers: list) -> None:
    """Every header form the transport takes is read as one it runs, so it is charged."""
    assert (
        await will_dispatch(
            _scope("POST", headers),
            CALL,
            security=None,
            json_response=False,
            route=ROUTE,
        )
        is True
    )
