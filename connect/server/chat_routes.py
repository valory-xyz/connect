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

"""Pearl's chat (`POST /api/v1/chat`) and the skills' trade reports (`POST /feed-event`)."""

import asyncio
import logging
import typing as t

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator, model_validator

from connect.chat import (
    APPLIED_UNSAVED,
    BUSY,
    ChatFailed,
    ChatFailure,
    Runner,
    TIMED_OUT,
    TOKENED,
    UNRECORDED,
    respond,
)
from connect.feed import FeedWriteError, TRADE_TITLES, action_key
from connect.server.auth import authorize_route, require_local_origin
from connect.server.strict import StrictBody
from connect.signer_errors import logged_cause

logger = logging.getLogger("agent")

chat_router = APIRouter()
feed_router = APIRouter()

# the middleware gives up at 60 s: answer before it does
CHAT_TIMEOUT_SECONDS = 55.0
MAX_MESSAGE_CHARS = 4000

T = t.TypeVar("T")


class ChatMessage(StrictBody):
    """One user message, as the middleware forwards it."""

    text: str = Field(min_length=1, max_length=MAX_MESSAGE_CHARS)
    client_id: str = Field(min_length=1, max_length=200)


def _error(failure: ChatFailure) -> JSONResponse:
    return JSONResponse(status_code=failure.status, content={"error": failure.words})


def _runner(agent: t.Any, client_id: str) -> Runner:
    """Return the bounded runner for one message; the chat stays busy until its work ends."""

    async def run(work: t.Callable[[], T]) -> T:
        task = asyncio.ensure_future(asyncio.to_thread(work))
        late = False

        def finished(done: asyncio.Future) -> None:
            if late and not done.cancelled():  # logged before the chat frees up
                error = done.exception()
                if isinstance(error, ChatFailed):
                    logger.warning("late chat for %s failed: %s", client_id, error)
                elif error is not None:
                    logger.error(
                        "late chat for %s failed: %s", client_id, logged_cause(error)
                    )
                else:
                    logger.info(
                        "late chat for %s finished: %s", client_id, done.result()
                    )
            agent.end()

        task.add_done_callback(finished)
        try:
            return await asyncio.wait_for(asyncio.shield(task), CHAT_TIMEOUT_SECONDS)
        except asyncio.TimeoutError:
            late = True
            logger.warning("chat for %s passed %ss", client_id, CHAT_TIMEOUT_SECONDS)
            raise ChatFailed(TIMED_OUT) from None

    return run


@chat_router.post("/api/v1/chat", dependencies=[Depends(require_local_origin)])
async def chat(body: ChatMessage, request: Request) -> t.Any:
    """Answer one Pearl chat message; both lines reach the feed once it is answered."""
    if request.headers.get("authorization"):
        return _error(TOKENED)
    state = request.app.state
    agent = state.chat
    if not agent.begin():
        return _error(BUSY)
    try:
        turn = await respond(state, body.text, _runner(agent, body.client_id))
    except ChatFailed as e:
        return _error(e.failure)
    try:
        message, answer_line = state.feed.exchange(
            body.text, body.client_id, turn.reply, launch=turn.launch
        )
    except FeedWriteError:
        if not turn.acted:
            return _error(UNRECORDED)
        # the action stands: say so, and give Pearl the launch it alerts on
        logger.error(
            "chat for %s did %r; its lines were not saved", body.client_id, turn.reply
        )
        return JSONResponse(
            status_code=APPLIED_UNSAVED.status,
            content={"error": APPLIED_UNSAVED.words, "launch": turn.launch},
        )
    # held only once the user is shown it: a late or unsaved answer proposes nothing
    agent.hold(turn.proposal)
    return {"message": message, "reply": answer_line}


class FeedField(StrictBody):
    """One label: value line of a reported card."""

    label: str = Field(min_length=1, max_length=60)
    value: str = Field(min_length=1, max_length=300)
    url: str | None = Field(default=None, max_length=500)

    @field_validator("url")
    @classmethod
    def _web_link(cls, value: str | None) -> str | None:
        if value is not None and not value.startswith("https://"):
            raise ValueError("url must be an https:// link")
        return value


class FeedEventReport(StrictBody):
    """A bundled skill's report of one completed or failed trade."""

    action_id: str = Field(min_length=1, max_length=200)
    title: str
    fields: list[FeedField] = Field(max_length=12)
    failed: bool = False
    reason: str | None = Field(default=None, max_length=500)

    @field_validator("title")
    @classmethod
    def _a_trade(cls, value: str) -> str:
        if value not in TRADE_TITLES:
            raise ValueError(f"title must be one of {sorted(TRADE_TITLES)}")
        return value

    @model_validator(mode="after")
    def _reason_exactly_when_failed(self) -> "FeedEventReport":
        if self.failed != bool(self.reason):
            raise ValueError("reason is set exactly when failed is true")
        return self


@feed_router.post("/feed-event")
def feed_event(body: FeedEventReport, request: Request) -> dict:
    """Write one trade card; a repeated `action_id` writes nothing."""
    state = request.app.state
    authorize_route(request, state.activity, "feed_event", {})
    try:
        entry = state.feed.event(
            body.title,
            [field.model_dump(exclude_none=True) for field in body.fields],
            key=action_key(body.action_id),
            failure=body.reason if body.failed else None,
        )
    except FeedWriteError as e:
        # not remembered: the skill may report it again
        raise HTTPException(status_code=503, detail=str(e)) from e
    return {"written": entry is not None}
