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


"""Whether the MCP SDK's streamable HTTP transport would run a message."""

import typing as t

from mcp.server.streamable_http import (
    CONTENT_TYPE_JSON,
    CONTENT_TYPE_SSE,
    MCP_PROTOCOL_VERSION_HEADER,
)
from mcp.server.transport_security import (
    TransportSecurityMiddleware,
    TransportSecuritySettings,
)
from mcp.shared.version import SUPPORTED_PROTOCOL_VERSIONS
from mcp.types import DEFAULT_NEGOTIATED_VERSION, JSONRPCRequest
from pydantic import ValidationError
from starlette.requests import Request
from starlette.routing import get_route_path


def _accepts(request: Request, json_response: bool) -> bool:
    """Make the transport's Accept check: JSON always, SSE too outside JSON mode."""
    accepted = [part.strip() for part in request.headers.get("accept", "").split(",")]
    takes_json = any(part.startswith(CONTENT_TYPE_JSON) for part in accepted)
    takes_sse = any(part.startswith(CONTENT_TYPE_SSE) for part in accepted)
    return takes_json and (json_response or takes_sse)


def _sends_json(request: Request) -> bool:
    """Make the transport's Content-Type check, on the type without its parameters."""
    content_type = request.headers.get("content-type", "").split(";")[0]
    return CONTENT_TYPE_JSON in [part.strip() for part in content_type.split(",")]


def _is_request(message: t.Any) -> bool:
    """Whether this is a JSON-RPC request; a notification is answered 202, unrun."""
    try:
        JSONRPCRequest.model_validate(message)
    except ValidationError:
        return False
    return True


async def will_dispatch(
    scope: t.Any,
    message: t.Any,
    *,
    security: TransportSecuritySettings | None,
    json_response: bool,
    route: str,
) -> bool:
    """Make the checks mcp's transport makes before it runs a request, in its order."""
    request = Request(scope)
    # the transport is one route of the mounted app: another path answers 404
    # without reaching it. `get_route_path` is what Starlette's own router matches.
    if get_route_path(scope) != route or request.method != "POST":
        return False
    if await TransportSecurityMiddleware(security).validate_request(
        request, is_post=True
    ):
        return False
    if not (_accepts(request, json_response) and _sends_json(request)):
        return False
    if not _is_request(message):
        return False
    version = request.headers.get(
        MCP_PROTOCOL_VERSION_HEADER, DEFAULT_NEGOTIATED_VERSION
    )
    return version in SUPPORTED_PROTOCOL_VERSIONS
