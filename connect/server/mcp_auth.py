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

"""The MCP mount's auth: each JSON-RPC `tools/call` checked before the MCP app."""

import json
import logging
import typing as t

from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import INVALID_REQUEST as JSONRPC_INVALID_REQUEST
from mcp.types import PARSE_ERROR as JSONRPC_PARSE_ERROR

from connect.activity import ActivityLog
from connect.payloads import PayloadRefused
from connect.server.auth import (
    AUTHORIZED,
    AUTH_TOKEN,
    AuthFailureLimiter,
    GrantRefused,
    GrantStore,
    PAYLOAD_BOUND,
    RATE_LIMIT_MESSAGE,
    REPLAYS,
    origin_is_local,
)
from connect.texts import BATCH_REFUSED, BODY_TOO_DEEP, UNAUTHORIZED_BODY, cut

logger = logging.getLogger("agent")

_TOO_DEEP = object()  # a body nested past the JSON parser's recursion limit


# the JSON-RPC error code of a grant refusal, which the shipped client reads
GRANT_REFUSED_CODE = -32001

# the audit rules of a body the mount refused before authorizing anything
INPUT_REFUSED_RULE = "invalid-request"  # a call's own input check refused it
BATCH_REFUSED_RULE = "batch"  # a batch body: one message per request
BODY_TOO_DEEP_RULE = "body-too-deep"  # JSON nested past the parser's depth


class ToolBoundary(t.Protocol):
    """What the MCP mount reads of the MCP app: its tools and their input check."""

    def tool_names(self) -> frozenset[str]:
        """Return the names of the registered tools."""

    def check_call(self, name: str, arguments: dict[str, t.Any]) -> dict[str, t.Any]:
        """Raise `ToolError` on bad arguments; return them as the tool reads them."""

    def bind_payload(
        self, token: str | None, name: str, arguments: dict[str, t.Any]
    ) -> bool:
        """Bind a checked send's payload id; raise `PayloadRefused`, audited.

        True for a held retry of a spent id, which is sent replay-only.
        """

    async def will_dispatch(self, scope: t.Any, message: t.Any) -> bool:
        """Whether the transport would run `message`, so a call it drops is not charged."""


class AuthMiddleware:  # pylint: disable=too-many-instance-attributes
    """Pure-ASGI equivalent of RequireAuth for mounted sub-apps (the MCP mount)."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        app: t.Callable,
        grants: GrantStore,
        activity: ActivityLog,
        limiter: AuthFailureLimiter,
        *,
        boundary: ToolBoundary,
        hardening: bool = True,
    ) -> None:
        """Initialize over the MCP app's `boundary`: its tools and input check.

        `hardening` is the signer's `auth_hardening` switch (connect/switches.py).
        """
        self._app = app
        self._grants = grants
        self._activity = activity
        self._limiter = limiter
        self._hardening = hardening
        self._tools = boundary.tool_names()
        self._check = boundary.check_call
        self._bind = boundary.bind_payload
        self._will_dispatch = boundary.will_dispatch

    async def __call__(self, scope: t.Any, receive: t.Any, send: t.Any) -> None:
        """Enforce Origin locality + bearer token, then delegate."""
        if scope["type"] == "lifespan":
            await self._app(scope, receive, send)
            return
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close"})
            return  # nothing serves non-http scopes
        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        path = scope.get("path", "")
        if self._hardening and not origin_is_local(headers.get("origin")):
            # audited, never brake-counted — see RequireAuth for the rationale
            self._activity.record("auth_failed", path=path, reason="cross-origin")
            await _send_json(
                send, 403, {"error": "cross-origin requests are not allowed"}
            )
            return
        if self._limiter.blocked():
            await _send_json(send, 429, {"error": RATE_LIMIT_MESSAGE})
            return
        token = self._grants.lookup(headers.get("authorization"))
        if token is None:
            self._fail(path, "bad token")
            await _send_json(send, 401, dict(UNAUTHORIZED_BODY))
            return
        body = await _read_body(receive)
        call = _parsed(body)
        replays: set[tuple[str, str]] = set()
        refusal = self._refused_body(call)
        authorized = False
        if refusal is None:
            if await self._will_dispatch(scope, call):
                refusal = self._refusal(token, call, replays)
                authorized = True
            else:
                _unrun(call)
        if refusal is not None:
            await _send_json(send, 200, refusal)
            return
        # read back by the tools through the MCP request context; a call
        # forwarded unauthorized is refused there rather than run
        scope.setdefault("state", {}).update(
            {
                AUTH_TOKEN: token,
                REPLAYS: replays,
                AUTHORIZED: authorized,
                # every authorized tool call passed `bind_payload` in `_refusal`
                PAYLOAD_BOUND: authorized,
            }
        )
        await self._app(scope, _replay(body, receive), send)

    def _refusal(
        self, token: str, call: t.Any, replays: set[tuple[str, str]]
    ) -> dict | None:
        """Answer a tool call refused here; add a spared retry to `replays`."""
        if not isinstance(call, dict) or call.get("method") != "tools/call":
            return None
        params = _object(call.get("params"))
        arguments = _object(params.get("arguments"))
        name = str(params.get("name"))
        if name not in self._tools:
            return None
        try:
            # authorized as the tool reads them, so an unread extra counts for nothing
            arguments = self._check(name, arguments)
            # the payload id before any cap: a refused one draws nothing; a
            # held retry of a spent id is sent replay-only, never fresh
            if self._bind(token, name, arguments):
                replays.add((name, str(arguments["request_id"])))
            spared = self._grants.authorize(token, name, arguments)
            if spared is not None:
                replays.add((name, spared))
        except PayloadRefused as e:  # the gate audited it
            return _rpc_tool_error(call.get("id"), str(e))
        except ToolError as e:
            self._refuse(INPUT_REFUSED_RULE, str(e), tool=name)
            return _rpc_tool_error(call.get("id"), str(e))
        except GrantRefused as e:
            self._refuse(e.rule, str(e), tool=name)
            return _rpc_error(call.get("id"), GRANT_REFUSED_CODE, e.message)
        return None

    def _refused_body(self, call: t.Any) -> dict | None:
        """Refuse a body the MCP server cannot serve, before anything is checked."""
        if call is _TOO_DEEP:
            self._refuse(BODY_TOO_DEEP_RULE, BODY_TOO_DEEP)
            return _rpc_error(None, JSONRPC_PARSE_ERROR, BODY_TOO_DEEP)
        if isinstance(call, list):
            self._refuse(BATCH_REFUSED_RULE, BATCH_REFUSED)
            return _rpc_error(None, JSONRPC_INVALID_REQUEST, BATCH_REFUSED)
        return None

    def _refuse(self, rule: str, reason: str, **extra: t.Any) -> None:
        """Audit a refusal the mount answered."""
        self._activity.record("refusal", rule=rule, reason=reason, **extra)

    def _fail(self, path: str, reason: str) -> None:
        self._activity.record("auth_failed", path=path, reason=reason)
        self._limiter.record_failure()


def _unrun(call: t.Any) -> None:
    """Warn that a tool call was forwarded as one the transport would drop."""
    if isinstance(call, dict) and call.get("method") == "tools/call":
        logger.warning(
            "forwarded %s unauthorized: the transport was read as not running it",
            cut(_object(call.get("params")).get("name")),
        )


def _parsed(body: bytes) -> t.Any:
    """Return a body as JSON: None if not JSON, `_TOO_DEEP` if nested too deep."""
    try:
        return json.loads(body or b"null")
    except ValueError:
        return None
    except RecursionError:
        return _TOO_DEEP


def _object(value: t.Any) -> dict:
    """Return a JSON-RPC member that should be an object, or {} when it is not."""
    return value if isinstance(value, dict) else {}


def _rpc_tool_error(call_id: t.Any, text: str) -> dict:
    """Return a tool's error answer, as the MCP app answers a tool that raised."""
    return {
        "jsonrpc": "2.0",
        "id": call_id,
        "result": {"content": [{"type": "text", "text": text}], "isError": True},
    }


def _rpc_error(call_id: t.Any, code: int, message: str) -> dict:
    """Return a JSON-RPC error answer."""
    return {
        "jsonrpc": "2.0",
        "id": call_id,
        "error": {"code": code, "message": message},
    }


async def _send_json(send: t.Any, status: int, payload: t.Any) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json")],
        }
    )
    await send({"type": "http.response.body", "body": json.dumps(payload).encode()})


async def _read_body(receive: t.Any) -> bytes:
    """Read the whole request body, so its tool calls can be authorized."""
    chunks = []
    while True:
        message = await receive()
        if message["type"] != "http.request":
            break
        chunks.append(message.get("body", b""))
        if not message.get("more_body"):
            break
    return b"".join(chunks)


def _replay(body: bytes, receive: t.Any) -> t.Callable[[], t.Awaitable[dict]]:
    """Return a receive that yields the read body, then the real stream."""
    sent = False

    async def replay() -> dict:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay
