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

"""FastAPI application factory."""

import asyncio
import contextlib
import logging
import mimetypes
import secrets
import threading
import typing as t
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from connect import staking, wallet
from connect.activity import (
    AGENT_TOPUP_FAILED_KIND,
    AGENT_TOPUP_KIND,
    ActivityLog,
    PERFORMANCE_FILE,
)
from connect.chat import ChatAgent
from connect.config import AppConfig
from connect.feed import Feed
from connect.guard import Guard
from connect.mech import MechService
from connect.server import (
    chat_routes,
    completions,
    pearl_routes,
    settings_routes,
    signer_routes,
    strict,
)
from connect.server.auth import (
    ALLOWED_HOSTS,
    GrantStore,
    RequireAuth,
    local_origin_gate,
)
from connect.server.auth_failures import AuthFailureLimiter
from connect.server.boot_id import BootId
from connect.server.feed_cards import FeedCards
from connect.server.mcp_auth import AuthMiddleware
from connect.server.mcp_tools import (
    NO_OVERRIDES,
    Overrides,
    build_mcp,
    payload_gate,
)
from connect.server.receipts import wait_mined
from connect.server.response_headers import FrameHeaders, unhandled_error
from connect.settings import MODE_RESTRICTED, SettingsStore
from connect.signer import SERVER_BUILT, Signer
from connect.signer_errors import logged_cause
from connect.switches import Switches
from connect.wallet_value import FIGURES_REFRESH_SECONDS, WalletValuer
from connect.workspace import UI_INDEX, Workspace, load_ui_bundle

logger = logging.getLogger("agent")

# how often agent_performance.json is rewritten with nothing else happening:
# it bounds both how stale the activity goal Pearl sees can be and how long a
# session's edit of activity_goal.target waits to take effect
PERFORMANCE_REFRESH_SECONDS = 15.0

# how often the agent EOA's native balance is checked against its funding
# requirement
AGENT_TOPUP_INTERVAL_SECONDS = 3600.0

# bounds how late a due checkpoint is sent
STAKING_CHECKPOINT_INTERVAL_SECONDS = 600.0


def refresh_figures(
    config: AppConfig, signer: Signer, feed: Feed, valuer: WalletValuer
) -> None:
    """Seed the Transactions count until it holds one, then value the Agent Wallet."""
    feed.count.seed(
        lambda: wallet.agent_safe_nonce(config, signer),
        floor=feed.counted,
        chains=", ".join(config.safe_chains) or "no chain",
    )
    valuer.refresh()


async def refresh_performance(activity: ActivityLog) -> None:
    """Rewrite agent_performance.json periodically, until cancelled."""
    while True:
        await asyncio.sleep(PERFORMANCE_REFRESH_SECONDS)
        try:
            await asyncio.to_thread(activity.write_performance)
        except Exception:  # pylint: disable=broad-exception-caught
            logger.exception("could not refresh %s", PERFORMANCE_FILE)


def _send_agent_topup(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    chain: str, amount: int, signer: Signer, guard: Guard, activity: ActivityLog
) -> bool:
    """Send one top-up and wait for it to be mined; audit it either way."""
    tx_hash: str | None = None
    try:
        # armed only while restricted: one armed in unrestricted mode would
        # outlive a switch back to restricted for its TTL
        if guard.mode() == MODE_RESTRICTED:
            guard.allow_agent_topup_once(chain=chain, amount_cap=amount)
        # audited below under its own kind, so Pearl's last_activity shows
        # only what the agent did
        tx_hash = signer.send_via_safe(
            chain,
            signer.address,
            value=amount,
            data="0x",
            audit=False,
            # the server's own top-up, capped by plan_agent_topup and, while
            # restricted, by its single-use allowance: no session intent applies
            intent=SERVER_BUILT,
        )
        wait_mined(signer.w3(chain), tx_hash)
    except Exception as e:  # pylint: disable=broad-exception-caught
        logger.exception("agent top-up of %d wei on %s failed", amount, chain)
        activity.record(
            AGENT_TOPUP_FAILED_KIND,
            chain=chain,
            value=str(amount),
            tx_hash=tx_hash,
            error=str(e),
        )
        return False
    activity.record(AGENT_TOPUP_KIND, chain=chain, value=str(amount), tx_hash=tx_hash)
    return True


def top_up_agent_signer(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    config: AppConfig,
    signer: Signer,
    guard: Guard,
    activity: ActivityLog,
    topped_up: set[str],
) -> None:
    """Move native token from the safe to the agent EOA where the rule says so.

    `topped_up` keeps the chains whose last top-up succeeded, for /funds-status.
    """
    for chain, topup in wallet.agent_topup(config, signer).items():
        if topup.need == 0:
            continue
        if topup.move == 0:
            logger.info("agent top-up on %s: the safe holds no native token", chain)
            continue
        if _send_agent_topup(chain, topup.move, signer, guard, activity):
            topped_up.add(chain)
        else:
            topped_up.discard(chain)


async def _every(
    interval: t.Callable[[], float],
    failure: str,
    job: t.Callable[..., object],
    *args: t.Any,
) -> None:
    """Run `job(*args)` off the loop now, then every `interval()` s, until cancelled.

    A failed run is logged as `failure` and never ends the loop.
    """
    while True:
        try:
            await asyncio.to_thread(job, *args)
        except Exception:  # pylint: disable=broad-exception-caught
            logger.exception(failure)
        await asyncio.sleep(interval())


async def top_up_agent(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    config: AppConfig,
    signer: Signer,
    guard: Guard,
    activity: ActivityLog,
    topped_up: set[str],
) -> None:
    """Top up the agent EOA at start, then every interval, until cancelled."""
    await _every(
        lambda: AGENT_TOPUP_INTERVAL_SECONDS,
        "agent top-up check failed",
        top_up_agent_signer,
        config,
        signer,
        guard,
        activity,
        topped_up,
    )


def staking_tick(
    config: AppConfig,
    signer: Signer,
    guard: Guard,
    activity: ActivityLog,
    workspace: Workspace,
) -> None:
    """Send the checkpoint if due, then refresh the session notice from the chain.

    The refresh is what keeps a session opened outside Pearl current.
    """
    staking.checkpoint_if_due(config, signer, guard, activity)
    if not workspace.ensure():
        return
    try:
        notice = staking.read_staking_reminder(config, signer)
    except Exception as e:  # pylint: disable=broad-exception-caught
        # "could not tell" is no answer: the launch's notice stands
        logger.warning(
            "session notice left as it was: could not read the staking state: %s",
            logged_cause(e),
        )
        return
    try:
        workspace.write_session_notice(notice)
    except OSError:
        logger.exception("could not refresh the session notice")


async def checkpoint_staking(
    config: AppConfig,
    signer: Signer,
    guard: Guard,
    activity: ActivityLog,
    workspace: Workspace,
) -> None:
    """Run the staking tick every interval, until cancelled; unstaked, never."""
    if config.staking is None:
        return
    await _every(
        lambda: STAKING_CHECKPOINT_INTERVAL_SECONDS,
        "staking checkpoint check failed",
        staking_tick,
        config,
        signer,
        guard,
        activity,
        workspace,
    )


def _include_routers(app: FastAPI, auth: RequireAuth, switches: Switches) -> None:
    """Route the HTTP surface; the signing routes behind `auth`, at `switches`."""
    app.include_router(pearl_routes.router)
    app.include_router(chat_routes.chat_router)
    origin_gate = [Depends(local_origin_gate(switches.auth_hardening))]
    app.include_router(settings_routes.router, dependencies=origin_gate)
    if switches.mech_queue_reports:
        app.include_router(settings_routes.queue_router, dependencies=origin_gate)
    signing_auth = [Depends(auth)]
    app.include_router(signer_routes.router, dependencies=signing_auth)
    # POST /safe-transaction with `payload_id` and POST /preflight-transaction,
    # or the safe route as the reference has it
    app.include_router(
        (
            signer_routes.payload_router
            if switches.payload_ids
            else signer_routes.safe_router
        ),
        dependencies=signing_auth,
    )
    if switches.rest_signing_routes:
        app.include_router(signer_routes.eoa_router, dependencies=signing_auth)
    if switches.scoped_tokens:
        app.include_router(signer_routes.tokens_router, dependencies=signing_auth)
    app.include_router(chat_routes.feed_router, dependencies=signing_auth)
    # the same bearer check, its refusals worded as OpenAI errors
    app.include_router(
        completions.router, dependencies=[Depends(completions.openai_auth(auth))]
    )
    app.add_exception_handler(completions.CompletionError, completions.error_response)
    # outermost (added last), so a Host refusal carries them too
    app.state.boot_id = secrets.token_hex(8)
    app.add_middleware(BootId, boot_id=app.state.boot_id)
    if switches.auth_hardening:
        app.add_middleware(FrameHeaders)
        # answered outside every middleware
        app.add_exception_handler(Exception, unhandled_error)


def _serve_completions(
    app: FastAPI,
    config: AppConfig,
    chat: ChatAgent,
    chat_models: completions.ChatModels | None,
) -> None:
    """Give the completions endpoint its own bounded pool, closed with the app."""
    app.state.completions = completions.CompletionRunner()
    app.state.chat_models = (
        completions.pearl_models(config, chat.mech)
        if chat_models is None
        else chat_models
    )


def _fresh_funds_state(app: FastAPI) -> None:
    """Start /funds-status with nothing cached and no chain topped up."""
    # stale from the start: the monotonic clock can begin near 0 after a boot
    app.state.funds_cache = {
        "at": float("-inf"),
        "value": {},
        "lock": threading.Lock(),
    }
    # chains whose last agent top-up succeeded, for /funds-status
    app.state.topped_up = set()


def create_app(  # pylint: disable=too-many-arguments,too-many-locals
    signer: Signer,
    config: AppConfig,
    activity: ActivityLog,
    *,
    token: str,
    guard: Guard,
    settings_store: SettingsStore,
    mech: MechService,
    workspace: Workspace,
    feed: Feed,
    valuer: WalletValuer,
    chat: ChatAgent,
    overrides: Overrides = NO_OVERRIDES,
    chat_models: completions.ChatModels | None = None,
) -> FastAPI:
    """Create app, at the signer's switch positions (`connect.switches`).

    `overrides` is the test interface's tool surface (`Overrides`); Pearl
    passes none, so the shipped server publishes and answers its own.
    `chat_models` is what `POST /v1/chat/completions` serves; Pearl passes
    none, so it serves each safe chain's chat mech (`completions.pearl_models`).
    """
    switches = signer.switches
    # the run's token is the workspace's scoped token (read + mech + tx);
    # narrower ones are minted from it through POST /tokens
    grants = GrantStore(
        token,
        held=signer.holds_request,
        tokens=signer.token_by_symbol,
        scoped=switches.scoped_tokens,
    )
    cards = FeedCards(feed, signer)
    # one gate for both surfaces: an id issued on one binds a send on the other
    payloads = payload_gate(signer, grants, activity)
    mcp = build_mcp(
        signer,
        config,
        activity,
        guard=guard,
        mech=mech,
        settings_store=settings_store,
        grants=grants,
        cards=cards,
        overrides=overrides,
        payloads=payloads,
    )

    @asynccontextmanager
    async def lifespan(running: FastAPI) -> t.AsyncIterator[None]:
        tasks = [
            asyncio.create_task(refresh_performance(activity)),
            # on its own cadence: a slow RPC must not hold back the run window
            asyncio.create_task(
                _every(
                    lambda: FIGURES_REFRESH_SECONDS,
                    "could not refresh the header figures",
                    refresh_figures,
                    config,
                    signer,
                    feed,
                    valuer,
                )
            ),
            asyncio.create_task(
                checkpoint_staking(config, signer, guard, activity, workspace)
            ),
        ]
        if switches.agent_topup_at_boot:
            tasks.append(
                asyncio.create_task(
                    top_up_agent(
                        config, signer, guard, activity, running.state.topped_up
                    )
                )
            )
        try:
            async with mcp.session_manager.run():
                yield
        finally:
            for task in tasks:
                task.cancel()
            for task in tasks:
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            mech.queue.close()  # release STORE_PATH's queue store
            cards.close()
            running.state.completions.close()

    app = FastAPI(title="connect", lifespan=lifespan)
    # DNS-rebinding defense: a rebound hostname reaches the socket with the
    # attacker's Host header — refuse anything that isn't a loopback name
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
    limiter = AuthFailureLimiter(hardening=switches.auth_hardening)
    app.state.grants = grants
    app.state.payloads = payloads
    # the one MCP server this app serves: `/mcp` mounts it and an in-process
    # caller runs it, so a listing is counted once however it was asked for;
    # its launched sessions are the ids a launched session's mech calls log under
    app.state.mcp, app.state.sessions = mcp, mcp.sessions
    app.state.signer = signer
    app.state.config = config
    app.state.activity = activity
    app.state.guard = guard
    app.state.settings_store = settings_store
    app.state.mech = mech
    app.state.workspace = workspace
    app.state.feed = feed
    app.state.cards = cards
    app.state.valuer = valuer
    app.state.chat = chat
    _serve_completions(app, config, chat, chat_models)
    # read by the signing routes after an action, so a dropped answer reads
    # the same on the HTTP surface as on the MCP one
    app.state.after_action = overrides.after_call
    _fresh_funds_state(app)

    @app.exception_handler(RequestValidationError)
    async def refused_body(request: Request, exc: RequestValidationError) -> Response:
        """Audit a typed body refusal, then answer as FastAPI would."""
        strict.audit_refused_body(activity, request.url.path, exc.errors())
        return await request_validation_exception_handler(request, exc)

    _include_routers(
        app,
        RequireAuth(grants, activity, limiter, hardening=switches.auth_hardening),
        switches,
    )
    app.mount(
        "/mcp",
        AuthMiddleware(
            mcp.streamable_http_app(),
            grants,
            activity,
            limiter,
            boundary=mcp,
            hardening=switches.auth_hardening,
        ),
    )

    # the agent UI last, so it can own / without shadowing an endpoint: routes
    # match in registration order, and this catch-all would swallow anything
    # registered below it. A bundle with no UI at all still serves the API
    # (see load_ui_bundle).
    ui = load_ui_bundle()
    if ui is not None:
        logger.info("serving the agent UI: %d file(s), read at boot", len(ui))
        # decided at boot, with the bytes: the module-level mimetypes.guess_type
        # answers from HKEY_CLASSES_ROOT on Windows, so the type served for .js
        # would be whatever the operator's machine says — and a box mapping it
        # to text/plain has the browser refuse to execute the script. An
        # instance is built from mimetypes' own table and reads no registry.
        types = mimetypes.MimeTypes()

        @app.get("/{asset_path:path}", include_in_schema=False)
        def agent_ui(asset_path: str) -> Response:
            """Serve the UI snapshot taken at boot.

            Every file in the build is published as-is: the drop-in directory
            is the contract, so a build that ships a sourcemap ships it here
            too (see docs/agent-ui.md).
            """
            name = asset_path or UI_INDEX
            body = ui.get(name)
            if body is None:
                raise HTTPException(status_code=404, detail="not found")
            media_type, _ = types.guess_type(name)
            return Response(body, media_type=media_type or "application/octet-stream")

    return app
