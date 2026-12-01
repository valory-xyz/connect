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

"""Pearl's chat (`POST /api/v1/chat`) and the skills' trade reports (`POST /feed-event`).

The chat is the middleware's route: it forwards `{text, client_id}` and passes
the answer through, reading 400/404/405 as "this agent has no chat", so this
route never answers those (README, "Pearl chat").
"""

import asyncio
import logging
import time
import typing as t

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator, model_validator

from connect.activity import TIME_FORMAT
from connect.chat import (
    MAX_FEED_CARDS,
    MAX_HISTORY_MESSAGES,
    MINUTES_PER_RUN,
    Proposal,
    Reply,
    build_prompt,
    is_confirm,
    is_decline,
    parse_completion,
    proposal_question,
)
from connect.feed import FeedWriteError, TRADE_TITLES
from connect.mech_types import CHAT_TOOL, MechError, MechTopUpFailed
from connect.server.auth import authorize_route, require_local_origin
from connect.server.pearl_routes import WorkspaceNotReady, launch_session
from connect.server.settings_routes import change_minutes_per_run, minutes_label
from connect.server.strict import StrictBody
from connect.settings import HARNESS_CODEX_CLI, HARNESS_LABELS, HARNESS_OCB_CLI
from connect.signer import SignerError

logger = logging.getLogger("agent")

chat_router = APIRouter()
feed_router = APIRouter()

# the middleware gives up at 60 s: answer before it does
CHAT_TIMEOUT_SECONDS = 55.0
# how long the chat mech's delivery is waited for, inside that bound
CHAT_DELIVERY_SECONDS = 45.0
NO_FUNDS = "Not enough funds to send this message."
CHAT_BUSY = "A reply to your last message is still pending."
CHAT_FAILED = "The agent could not answer this message. Try again."
CHAT_TIMED_OUT = "The agent did not answer in time. Try again."
CHAT_UNAVAILABLE = "Chat is not available on this chain yet."
DECLINED = "OK, nothing changed."
# terminal harnesses open without a typed request
BLANK_HARNESSES = frozenset({HARNESS_CODEX_CLI, HARNESS_OCB_CLI})
MAX_MESSAGE_CHARS = 4000


class ChatUnpaid(Exception):
    """The Agent Wallet could not pay for the message."""


class ChatFailed(Exception):
    """The message could not be answered; the text is the user's."""


class ChatMessage(StrictBody):
    """One user message, as the middleware forwards it."""

    text: str = Field(min_length=1, max_length=MAX_MESSAGE_CHARS)
    client_id: str = Field(min_length=1, max_length=200)


def _error(status: int, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": message})


def chat_context(state: t.Any) -> dict:
    """Return what the chat knows about this instance, and nothing else."""
    harness = state.settings_store.load().harness
    cards = [e for e in state.feed.recent(MAX_FEED_CARDS) if e.get("kind") == "event"]
    return {
        "chain": state.chat.chain,
        "coding_tool": HARNESS_LABELS[harness],
        "mcp_server": "running",
        "minutes_per_run": state.activity.minutes_per_run,
        "transactions": state.feed.count.value,
        "agent_wallet_usd": state.valuer.figure(),
        "wallet": [
            {"chain": h.chain, "token": h.symbol, "amount": f"{h.amount.normalize():f}"}
            for h in state.valuer.holdings()
            if h.amount
        ],
        "now": time.strftime(TIME_FORMAT, time.gmtime()),
        "feed": [
            {
                "at": time.strftime(TIME_FORMAT, time.gmtime(card["ts"])),
                "card": card.get("title"),
                "fields": {
                    f.get("label"): f.get("value") for f in card.get("fields", [])
                },
            }
            for card in cards
        ],
        "other_activity": state.activity.recent_actions(),
    }


def ask(state: t.Any, text: str) -> Reply:
    """Ask the instance chain's chat mech; return what to say and what is proposed.

    :raises ChatUnpaid: the Agent Wallet could not pay the mech;
    :raises ChatFailed: anything else that left the message unanswered.
    """
    agent = state.chat
    if agent.mech is None or agent.max_payment is None:
        raise ChatFailed(CHAT_UNAVAILABLE)
    history = [
        e
        for e in state.feed.recent(2 * MAX_HISTORY_MESSAGES)
        if e.get("kind") == "message"
    ]
    prompt = build_prompt(chat_context(state), history, text)
    try:
        payload = state.mech.request(
            prompt,
            CHAT_TOOL,
            chain=agent.chain,
            priority_mech=agent.mech,
            max_payment=agent.max_payment,
            timeout=CHAT_DELIVERY_SECONDS,
            # Connect's own request: no session token, so no session budget
            top_up_budget=None,
        )
    except MechTopUpFailed as e:
        logger.warning("chat message not paid: %s", e)
        raise ChatUnpaid from e
    except (MechError, SignerError) as e:
        logger.warning("chat message not answered: %s", e)
        raise ChatFailed(CHAT_FAILED) from e
    completion = payload.get("completion")
    if not isinstance(completion, str) or not completion.strip():
        raise ChatFailed(
            CHAT_TIMED_OUT if payload.get("pending_request_ids") else CHAT_FAILED
        )
    answer = parse_completion(completion)
    if answer.proposal is None:
        return answer
    question = proposal_question(
        answer.proposal,
        state.activity.minutes_per_run,
        HARNESS_LABELS[state.settings_store.load().harness],
    )
    return Reply(question, answer.proposal)


def carry_out(state: t.Any, proposal: Proposal) -> tuple[str, dict | None]:
    """Do what the user confirmed; return the reply and, for a hand-off, its launch."""
    if proposal.kind == MINUTES_PER_RUN:
        minutes = t.cast(int, proposal.minutes)
        change_minutes_per_run(state, minutes)
        return f"Done. Minutes per run is now {minutes_label(minutes)}.", None
    request = t.cast(str, proposal.prompt)
    try:
        launch = launch_session(state, prompt=request)
    except (WorkspaceNotReady, ValueError) as e:
        launch = {"launched": False, "error": str(e)}
    if not launch["launched"]:
        return "I couldn't open a coding tool, so nothing was started.", launch
    tool = HARNESS_LABELS[launch["harness"]]
    if launch["harness"] in BLANK_HARNESSES:
        return (
            f"Opened {tool}. It can't take a typed request, so send it this: "
            f'"{request}"',
            launch,
        )
    return (
        f"Opened {tool} with your request typed in. Send it there to go ahead.",
        launch,
    )


@chat_router.post("/api/v1/chat", dependencies=[Depends(require_local_origin)])
async def chat(body: ChatMessage, request: Request) -> t.Any:
    """Answer one Pearl chat message: 200, or 402 / 409 / 5xx.

    A confirm or decline of a held proposal is answered here, without the
    mech; anything else is a paid chat-mech request. Both lines reach the
    feed only once the answer is known.
    """
    state = request.app.state
    agent = state.chat
    if not agent.begin():
        return _error(409, CHAT_BUSY)
    launch: dict | None = None
    try:
        pending = agent.pending
        if pending is not None and is_decline(body.text):
            agent.hold(None)
            reply = DECLINED
        elif pending is not None and is_confirm(body.text):
            agent.hold(None)
            reply, launch = await asyncio.wait_for(
                asyncio.to_thread(carry_out, state, pending), CHAT_TIMEOUT_SECONDS
            )
        else:
            answer = await asyncio.wait_for(
                asyncio.to_thread(ask, state, body.text), CHAT_TIMEOUT_SECONDS
            )
            # held only once the user is shown it: a late answer proposes nothing
            agent.hold(answer.proposal)
            reply = answer.text
    except asyncio.TimeoutError:
        return _error(504, CHAT_TIMED_OUT)
    except ChatUnpaid:
        return _error(402, NO_FUNDS)
    except ChatFailed as e:
        return _error(502, str(e))
    finally:
        agent.end()
    extra = {} if launch is None else {"launch": launch}
    message, answer_line = state.feed.exchange(
        body.text, body.client_id, reply, **extra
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
            failed=body.failed,
            reason=body.reason,
        )
    except FeedWriteError as e:
        # not remembered: the skill may report it again
        raise HTTPException(status_code=503, detail=str(e)) from e
    return {"written": entry is not None}
