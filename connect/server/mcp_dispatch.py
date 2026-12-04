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

from mcp.server.streamable_http import MCP_PROTOCOL_VERSION_HEADER
from mcp.server.transport_security import (
    TransportSecurityMiddleware,
    TransportSecuritySettings,
)
from mcp.shared.version import SUPPORTED_PROTOCOL_VERSIONS
from mcp.types import DEFAULT_NEGOTIATED_VERSION, JSONRPCRequest
from pydantic import ValidationError
from starlette.requests import Request

JSON = "application/json"
SSE = "text/event-stream"


async def will_dispatch(
    scope: t.Any,
    message: t.Any,
    *,
    security: TransportSecuritySettings | None,
    json_response: bool,
) -> bool:
    """Make the checks mcp's transport makes before it runs a request, in its order."""
    request = Request(scope)
    if request.method != "POST":
        return False
    if await TransportSecurityMiddleware(security).validate_request(
        request, is_post=True
    ):
        return False
    accepted = [part.strip() for part in request.headers.get("accept", "").split(",")]
    takes_json = any(part.startswith(JSON) for part in accepted)
    takes_sse = any(part.startswith(SSE) for part in accepted)
    if not (takes_json if json_response else takes_json and takes_sse):
        return False
    content_type = request.headers.get("content-type", "").split(";")[0]
    if JSON not in [part.strip() for part in content_type.split(",")]:
        return False
    try:
        JSONRPCRequest.model_validate(message)  # a notification is answered 202, unrun
    except ValidationError:
        return False
    version = request.headers.get(
        MCP_PROTOCOL_VERSION_HEADER, DEFAULT_NEGOTIATED_VERSION
    )
    return version in SUPPORTED_PROTOCOL_VERSIONS
