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
    Acted,
    ChatAgent,
    ChatFailed,
    ChatFailure,
    ChatState,
    Declined,
    FAILED,
    LIMITED,
    Reply,
    Runner,
    STILL_ACTING,
    TIMED_OUT,
    Turn,
    UNAVAILABLE,
    UNPAID,
    respond,
)
from connect.feed import (
    FIELD_VALUE_CHARS,
    FeedEventField,
    FeedWriteError,
    TRADE_TITLES,
    action_key,
    field_problem,
)
from connect.server.auth import authorize_route, require_local_origin
from connect.server.strict import ActionId, StrictBody
from connect.signer_errors import logged_cause

logger = logging.getLogger("agent")

chat_router = APIRouter()
feed_router = APIRouter()

# answer before the middleware's forward gives up
MIDDLEWARE_CHAT_TIMEOUT_SECONDS = 60.0
CHAT_TIMEOUT_SECONDS = 55.0
MAX_MESSAGE_CHARS = 4000
# what a reported card may carry; the bundled client cuts to the same limits
REASON_CHARS = FIELD_VALUE_CHARS  # the Reason is one of the card's fields
MAX_REPORT_FIELDS = 12
MAX_CLIENT_ID_CHARS = 200

T = t.TypeVar("T")

# refusals only this route makes
BUSY = ChatFailure("A reply to your last message is still pending.")
TOKENED = ChatFailure("The chat is Pearl's: it takes no bearer token.")
UNRECORDED = ChatFailure("The answer could not be saved. Try again.")
APPLIED_UNSAVED = ChatFailure("Done, but this answer could not be saved to the feed.")
DECLINED_UNSAVED = ChatFailure(
    "Cancelled, but this answer could not be saved to the feed."
)
STATUSES: dict[ChatFailure, int] = {
    UNAVAILABLE: 502,
    FAILED: 502,
    LIMITED: 502,
    TIMED_OUT: 504,
    UNPAID: 402,
    BUSY: 409,
    TOKENED: 403,
    UNRECORDED: 503,
    APPLIED_UNSAVED: 503,
    DECLINED_UNSAVED: 503,
    STILL_ACTING: 503,
}


class ChatMessage(StrictBody):
    """One user message, as the middleware forwards it."""

    text: str = Field(min_length=1, max_length=MAX_MESSAGE_CHARS)
    client_id: str = Field(min_length=1, max_length=MAX_CLIENT_ID_CHARS)


def _error(failure: ChatFailure) -> JSONResponse:
    return JSONResponse(status_code=STATUSES[failure], content={"error": failure.words})


class _Bounded:
    """Runs one turn's work within the bound; past it, the work frees the chat itself."""

    def __init__(self, agent: ChatAgent, client_id: str) -> None:
        """Initialize; `late` tells the route who frees the chat."""
        self._agent = agent
        self._client_id = client_id
        self._freed = False
        self.late = False

    def release(self, done: asyncio.Future | None = None) -> None:
        """Free the chat once, whichever side gets here first; log a late turn's `done`."""
        if self._freed:
            return
        self._freed = True
        try:
            if done is not None:
                self._log_late(done)
        finally:
            self._agent.end()

    def _finished(self, done: asyncio.Future) -> None:
        if self.late:  # in time, the route frees the chat once the answer is shown
            self.release(done)

    def _log_late(self, done: asyncio.Future) -> None:
        if done.cancelled():
            return
        error = done.exception()
        if isinstance(error, ChatFailed):
            logger.warning("late chat for %s failed: %s", self._client_id, error)
        elif error is not None:
            logger.error(
                "late chat for %s failed: %s", self._client_id, logged_cause(error)
            )
        else:
            turn = done.result()
            # an action the user was told is still running: say how it ended
            logger.log(
                logging.WARNING if isinstance(turn, Acted) else logging.INFO,
                "late chat for %s finished: %s",
                self._client_id,
                _outcome(turn),
            )

    async def __call__(self, work: t.Callable[[], T]) -> T:
        """Return `work()`'s result, or raise ChatFailed(TIMED_OUT) past the bound."""
        task = asyncio.ensure_future(asyncio.to_thread(work))
        task.add_done_callback(self._finished)
        try:
            return await asyncio.wait_for(asyncio.shield(task), CHAT_TIMEOUT_SECONDS)
        except asyncio.TimeoutError:
            self.late = True
            logger.warning(
                "chat for %s passed %ss", self._client_id, CHAT_TIMEOUT_SECONDS
            )
            if task.done():  # its callback may run before `late` was set: free it here too
                self.release(task)
            raise ChatFailed(TIMED_OUT) from None


@chat_router.post("/api/v1/chat", dependencies=[Depends(require_local_origin)])
async def chat(body: ChatMessage, request: Request) -> t.Any:
    """Answer one Pearl chat message; both lines reach the feed once it is answered."""
    if request.headers.get("authorization"):
        return _error(TOKENED)
    state = request.app.state
    agent = state.chat
    if not agent.begin():
        return _error(BUSY)
    run = _Bounded(agent, body.client_id)
    try:
        return await _answer(state, body, run)
    finally:
        if not run.late:
            run.release()


async def _answer(state: ChatState, body: ChatMessage, run: Runner) -> t.Any:
    agent = state.chat
    try:
        turn = await respond(state, body.text, run)
    except ChatFailed as e:
        if e.failure == STILL_ACTING:  # `launch` tells Pearl it may have acted
            return JSONResponse(
                status_code=STATUSES[STILL_ACTING],
                content={"error": STILL_ACTING.words, "launch": None},
            )
        return _error(e.failure)
    except Exception as e:  # pylint: disable=broad-except
        logger.error("chat for %s failed: %s", body.client_id, logged_cause(e))
        return _error(FAILED)
    launch = turn.launch if isinstance(turn, Acted) else None
    try:
        message, answer_line = await asyncio.to_thread(
            state.feed.exchange, body.text, body.client_id, turn.reply, launch=launch
        )
    except FeedWriteError:
        if isinstance(turn, Declined):  # the proposal is gone: "try again" would pay
            logger.error(
                "chat for %s declined; its lines were not saved", body.client_id
            )
            return _error(DECLINED_UNSAVED)
        if not isinstance(turn, Acted):
            logger.error(
                "chat for %s answered; its lines were not saved", body.client_id
            )
            return _error(UNRECORDED)
        # the action stands: say so, and give Pearl the launch it alerts on
        logger.error(
            "chat for %s %s; its lines were not saved", body.client_id, _outcome(turn)
        )
        return JSONResponse(
            status_code=STATUSES[APPLIED_UNSAVED],
            content={"error": APPLIED_UNSAVED.words, "launch": launch},
        )
    # held only once the user is shown it: a late or unsaved answer proposes nothing
    agent.hold(turn.proposal if isinstance(turn, Reply) else None)
    return {"message": message, "reply": answer_line}


def _outcome(turn: Turn) -> str:
    """Say how a turn ended for the log: never the reply or the user's words."""
    if isinstance(turn, Reply):
        return "answered"
    if not isinstance(turn, Acted):
        return "declined"
    launch = turn.launch
    if launch is None:
        return "acted"
    return f"acted: launched={launch['launched']}, harness={launch['harness']}"


class FeedField(StrictBody):
    """One label: value line of a reported card, held to `feed.field_problem`."""

    label: str
    value: str
    url: str | None = None

    @model_validator(mode="after")
    def _fit_for_a_card(self) -> "FeedField":
        problem = field_problem(
            t.cast(FeedEventField, self.model_dump(exclude_none=True))
        )
        if problem is not None:
            raise ValueError(problem)
        return self


class FeedEventReport(StrictBody):
    """A bundled skill's report of one completed or failed trade."""

    action_id: ActionId
    title: str
    fields: list[FeedField] = Field(max_length=MAX_REPORT_FIELDS)
    failed: bool = False
    reason: str | None = Field(default=None, max_length=REASON_CHARS)

    @field_validator("title")
    @classmethod
    def _a_trade(cls, value: str) -> str:
        if value not in TRADE_TITLES:
            raise ValueError(f"title must be one of {sorted(TRADE_TITLES)}")
        return value

    @field_validator("reason")
    @classmethod
    def _blank_is_no_reason(cls, value: str | None) -> str | None:
        return value if value is None or value.strip() else None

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
