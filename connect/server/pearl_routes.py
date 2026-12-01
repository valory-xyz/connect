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

"""Pearl SDK endpoints: /healthcheck, /funds-status and /session.

The pollers' endpoints are unauthenticated: the middleware has no token. They
must never expose the session token.
"""

import logging
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from connect import wallet
from connect.launch_errors import WorkspaceNotReady
from connect.pearl_actions import launch_session
from connect.server.auth import require_local_origin
from connect.workspace import MAX_PROMPT_CHARS

logger = logging.getLogger("agent")

router = APIRouter()

FUNDS_STATUS_CACHE_SECONDS = 30


@router.get("/healthcheck")
def healthcheck(request: Request) -> dict:
    """Healthcheck.

    The middleware's HealthChecker reads only is_healthy. Asking the workspace
    is also what re-attempts a failed population: Pearl calls POST /session
    only once we report healthy, so a server that can never become healthy
    would never be asked to heal — the retry has to sit on the poller's path.
    """
    return {"is_healthy": request.app.state.workspace.ensure()}


@router.get("/funds-status")
def funds_status(request: Request) -> dict:
    """Funds status."""
    cache = request.app.state.funds_cache  # per-app, created by create_app
    now = time.monotonic()
    with cache["lock"]:
        if now - cache["at"] < FUNDS_STATUS_CACHE_SECONDS:
            return cache["value"]
    try:
        value = wallet.funds_status(
            request.app.state.config,
            request.app.state.signer,
            request.app.state.topped_up,
        )
    except Exception:  # pylint: disable=broad-exception-caught
        logger.exception("funds-status computation failed")
        return {}
    with cache["lock"]:
        cache["at"] = now
        cache["value"] = value
    return value


class SessionRequest(BaseModel):
    """Optional overrides for a single session launch."""

    model_config = ConfigDict(extra="forbid")

    # open in this harness instead of the saved preference, just this once
    harness: str | None = None
    prompt: str | None = Field(default=None, max_length=MAX_PROMPT_CHARS)


@router.post("/session", dependencies=[Depends(require_local_origin)])
def start_session(request: Request, body: SessionRequest | None = None) -> dict:
    """Open an agent session in the configured harness, on demand.

    Pearl calls this once /healthcheck reports healthy; nothing is launched at
    boot, so a launch failure reaches the operator's UI instead of dying in
    this process's log.

    A deep link that will not open is the operator's environment, not a server
    fault, so it answers 200 with {launched: false, harness, requested, error}
    for the UI to show, with a `reason`: `install_failed` and `launch_failed`
    for OCB, `not_installed` for the rest. A bad request does not: 503 before
    the workspace is ready, 400 on an unknown harness or one this instance
    cannot use, 403 cross-origin.

    An explicit `harness` overrides the saved preference for this launch only:
    the session opens where the caller asked — and only there — without
    rewriting what the operator chose; PATCH /settings is how that preference
    changes. Naming none falls back instead (see Workspace.open_session), so
    the answer carries both harnesses: `requested` is the one asked for and
    `harness` the one that opened — equal unless a launch fell back, and equal
    again when nothing opened at all.
    """
    try:
        return launch_session(
            request.app.state,
            body.harness if body else None,
            body.prompt if body else None,
        )
    except WorkspaceNotReady as e:
        raise HTTPException(
            status_code=503,
            detail=f"the agent server is not ready: {request.app.state.workspace.reason}",
        ) from e
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
