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
    ChatFailed,
    ChatFailure,
    DECLINED,
    TIMED_OUT,
    ask,
    carry_out,
    is_confirm,
    is_decline,
)
from connect.feed import FeedWriteError, TRADE_TITLES
from connect.server.auth import authorize_route, require_local_origin
from connect.server.strict import StrictBody

logger = logging.getLogger("agent")

chat_router = APIRouter()
feed_router = APIRouter()

# the middleware gives up at 60 s: answer before it does
CHAT_TIMEOUT_SECONDS = 55.0
CHAT_BUSY = "A reply to your last message is still pending."
MAX_MESSAGE_CHARS = 4000


class ChatMessage(StrictBody):
    """One user message, as the middleware forwards it."""

    text: str = Field(min_length=1, max_length=MAX_MESSAGE_CHARS)
    client_id: str = Field(min_length=1, max_length=200)


def _error(failure: ChatFailure) -> JSONResponse:
    return JSONResponse(status_code=failure.status, content={"error": failure.words})


async def _answer(
    agent: t.Any, client_id: str, what: str, work: t.Callable[[], t.Any]
) -> t.Any:
    """Run `work` off the loop; the chat stays busy until it really finishes.

    Past the bound the caller gets TIMED_OUT, while the work runs on: a paid
    request keeps its watch and a confirmed action completes, logged then.
    """
    task = asyncio.ensure_future(asyncio.to_thread(work))

    def finished(done: asyncio.Future) -> None:
        agent.end()
        if late and not done.cancelled():
            error = done.exception()
            if error is not None:
                logger.warning("late chat %s for %s failed: %s", what, client_id, error)
            else:
                logger.info(
                    "late chat %s for %s finished: %s", what, client_id, done.result()
                )

    late = False
    task.add_done_callback(finished)
    try:
        return await asyncio.wait_for(asyncio.shield(task), CHAT_TIMEOUT_SECONDS)
    except asyncio.TimeoutError:
        late = True
        logger.warning(
            "chat %s for %s passed %ss", what, client_id, CHAT_TIMEOUT_SECONDS
        )
        raise ChatFailed(TIMED_OUT) from None


@chat_router.post("/api/v1/chat", dependencies=[Depends(require_local_origin)])
async def chat(body: ChatMessage, request: Request) -> t.Any:
    """Answer one Pearl chat message; both lines reach the feed once it is answered."""
    state = request.app.state
    agent = state.chat
    if not agent.begin():
        return JSONResponse(status_code=409, content={"error": CHAT_BUSY})
    launch: dict | None = None
    pending = agent.pending
    try:
        if pending is not None and is_decline(body.text):
            agent.hold(None)
            agent.end()
            reply = DECLINED
        elif pending is not None and is_confirm(body.text):
            agent.hold(None)
            reply, launch = await _answer(
                agent, body.client_id, "confirm", lambda: carry_out(state, pending)
            )
        else:
            answer = await _answer(
                agent, body.client_id, "answer", lambda: ask(state, body.text)
            )
            # held only once the user is shown it: a late answer proposes nothing
            agent.hold(answer.proposal)
            reply = answer.text
    except ChatFailed as e:
        return _error(e.failure)
    message, answer_line = state.feed.exchange(
        body.text, body.client_id, reply, launch=launch
    )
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
    def _failure_has_a_reason(self) -> "FeedEventReport":
        if self.failed and not self.reason:
            raise ValueError("a failed action needs its reason")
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
            key=f"action:{body.action_id}",
            failure=body.reason if body.failed else None,
        )
    except FeedWriteError as e:
        # not remembered: the skill may report it again
        raise HTTPException(status_code=503, detail=str(e)) from e
    return {"written": entry is not None}
