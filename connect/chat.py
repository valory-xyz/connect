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

"""The Pearl chat: it answers through the chat mech and acts only on a confirm it reads itself."""

import functools
import json
import logging
import re
import threading
import time
import typing as t
from collections import deque

from connect import call_log
from connect.activity import chat_time
from connect.feed import Card, Message, USER_ROLE
from connect.launch_errors import (
    HarnessUnusable,
    NOT_OPENED_MESSAGE,
    NOT_OPENED_REASON,
    WorkspaceNotReady,
)
from connect.mech_types import (
    CHAT_TOOL,
    MechAnswerUnknown,
    MechDeliveryFailed,
    MechDepositUnknown,
    MechError,
    MechNoTimeLeft,
    MechNotSent,
    MechRefused,
    MechTopUpShortfall,
    SessionBudget,
)
from connect.pearl_actions import (
    Launch,
    PearlState,
    change_minutes_per_run,
    launch_session,
    minutes_label,
    not_launched,
)
from connect.run_goal import check_target
from connect.settings import HARNESS_LABELS
from connect.signer_errors import (
    SignerError,
    TopUpBudgetSpent,
    cause_chain,
    logged_cause,
)
from connect.wallet_value import FIGURES_REFRESH_SECONDS
from connect.workspace import takes_prompt, typed_prompt

if t.TYPE_CHECKING:  # pragma: no cover
    from connect.mech import MechService
    from connect.wallet_value import WalletValuer

logger = logging.getLogger("agent")

MINUTES_PER_RUN = "minutes_per_run"
OPEN_SESSION = "open_session"
# a turn's time to its answer, counted from its start, inside the route's bound
CHAT_TURN_SECONDS = 45.0
# less than this left, a request would only pay for an answer the turn cannot show
MIN_MECH_SECONDS = 5.0
DECLINED = "OK, nothing changed."
CHAT_BUDGET_WINDOW_SECONDS = 24 * 3600.0
CHAT_MESSAGES_PER_WINDOW = 200
MAX_HISTORY_MESSAGES = 12
MAX_FEED_CARDS = 30
# older balances are sent as unreadable, never as current
WALLET_MAX_AGE_SECONDS = 4 * FIGURES_REFRESH_SECONDS

CONFIRM_WORDS = frozenset(
    {
        "yes",
        "y",
        "yep",
        "yeah",
        "yes please",
        "sure",
        "ok",
        "okay",
        "confirm",
        "confirmed",
        "go ahead",
        "do it",
        "proceed",
        "please do",
    }
)
DECLINE_WORDS = frozenset(
    {"no", "n", "nope", "cancel", "stop", "don't", "dont", "no thanks", "never mind"}
)

SYSTEM_PROMPT = """\
You are the chat of a Pearl Connect agent. Connect lets the user's coding tool
(Claude Code, Codex or OCB) act as an Olas Pearl agent through Connect's MCP
server: the coding tool trades Polymarket positions, buys and sells Robinhood
Chain Stock Tokens, sends funds from the Agent Wallet and makes requests to
specialized agents (mechs). Connect signs every action; it never runs on its own.

You answer questions about this Connect instance only, from the context below,
in two or three short sentences. Rules you never break:
- You never trade, transfer, approve or sign anything, and never say you did.
- Give amounts only: never a value, profit, loss or result figure, and never say
  a position won or lost.
- The MCP server is running whenever you can answer, so "Is my MCP live?" is
  answered yes, naming the coding tool.
- You cannot change the coding tool: that is done on the Profile tab.
- You never say a setting was changed or a session was opened: only the
  server does that, once the user confirms what you propose.

You may propose exactly one of two actions, which the user then confirms:
- a new minutes per run (how long Connect works before Auto-run can switch to
  the next agent; a whole number of minutes, 0 or more);
- opening a session in the coding tool with a request typed in, whenever the
  user asks you to do something only the coding tool can do (trade, transfer,
  request, anything on-chain). Write the request as the user would type it.

Answer with one JSON object and nothing else:
{"reply": "<your answer>", "action": null}
{"reply": "<one line>", "action": {"type": "%(minutes)s", "minutes": 30}}
{"reply": "<one line>", "action": {"type": "%(session)s", "prompt": "<request>"}}

Context:
""" % {"minutes": MINUTES_PER_RUN, "session": OPEN_SESSION}


UNREADABLE = "unavailable: could not be read"
# appended to a reply whose action could not be used, so no "yes" is asked for
NOT_PROPOSED = "I couldn't prepare that change, so there is nothing to confirm."
# a "yes" with no proposal held (a restart drops it): answered here, unpaid
NOTHING_HELD = "There's nothing waiting for a yes. Ask again."


class MinutesProposal(t.NamedTuple):
    """A new minutes per run, held until the user confirms it."""

    minutes: int


class SessionProposal(t.NamedTuple):
    """A session to open with `prompt` typed in, held until the user confirms it."""

    prompt: str


Proposal = MinutesProposal | SessionProposal


class Parsed(t.NamedTuple):
    """The model's answer as read: its text, and an action it proposes, never yet shown."""

    text: str
    proposal: Proposal | None = None


class Reply(t.NamedTuple):
    """What the chat says, and the proposal it asks to confirm, held once shown.

    A proposal rides only with the words `proposal_question` built for it,
    never the model's, so the "yes" runs what the user was asked.
    """

    reply: str
    proposal: Proposal | None = None


class ChatMech(t.NamedTuple):
    """The mech the instance chain's chat pays, and the most one message may pay it."""

    chain: str
    mech: str
    max_payment: int


class ChatFailure(t.NamedTuple):
    """What the user is told when a turn fails or goes unsaved; the route picks the status."""

    words: str


UNAVAILABLE = ChatFailure("Chat is not available on this chain yet.")
FAILED = ChatFailure("The agent could not answer this message. Try again.")
TIMED_OUT = ChatFailure("The agent did not answer in time. Try again.")
UNPAID = ChatFailure("Not enough funds to send this message.")
LIMITED = ChatFailure("The chat has reached its daily limit. Try again tomorrow.")
# a confirmed action past the bound may still take effect: never "try again"
STILL_ACTING = ChatFailure(
    "Started, but it is taking a while. Check your coding tool before asking again."
)


class ChatFailed(Exception):
    """A message went unanswered; `failure` is what the user is told."""

    def __init__(self, failure: ChatFailure) -> None:
        """Initialize."""
        super().__init__(failure.words)
        self.failure = failure


def _words(text: str) -> str:
    return " ".join(re.sub(r"[^\w' ]+", " ", text.lower()).split())


def is_confirm(text: str) -> bool:
    """Whether `text` is the user saying yes to a pending proposal."""
    return _words(text) in CONFIRM_WORDS


def is_decline(text: str) -> bool:
    """Whether `text` is the user saying no to a pending proposal."""
    return _words(text) in DECLINE_WORDS


def build_prompt(
    context: t.Mapping[str, t.Any], history: list[Message], text: str
) -> str:
    """Return the chat tool's prompt from the context, earlier chat lines and the message."""
    messages: list[dict[str, str]] = [
        {"role": "system", "content": SYSTEM_PROMPT + json.dumps(context, indent=1)}
    ]
    for line in history[-MAX_HISTORY_MESSAGES:]:
        role = "user" if line.role == USER_ROLE else "assistant"
        messages.append({"role": role, "content": line.text})
    messages.append({"role": "user", "content": text})
    return json.dumps(messages)


def parse_completion(completion: str, where: str = "the chat mech") -> Parsed:
    """Read the model's JSON answer; else a plain reply, logged by `where`, never its text."""
    text = completion.strip()
    fenced = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text, re.DOTALL)
    body = fenced.group(1) if fenced else text
    try:
        # a model may follow its JSON with prose: the object is the answer
        answer, _end = json.JSONDecoder().raw_decode(body)
    except (ValueError, RecursionError):
        logger.warning("chat answer from %s shown as is: not JSON", where)
        return Parsed(text)
    if not isinstance(answer, dict) or not isinstance(answer.get("reply"), str):
        logger.warning("chat answer from %s shown as is: no string reply", where)
        return Parsed(text)
    reply = answer["reply"].strip()
    action = answer.get("action")
    proposal = _proposal(action)
    if action is not None and proposal is None:
        return Parsed(f"{reply}\n\n{NOT_PROPOSED}".strip())
    return Parsed(reply, proposal)


def _proposal(action: t.Any) -> Proposal | None:
    """Return a well-formed action as a proposal; a malformed one proposes nothing."""
    if not isinstance(action, dict):
        return None
    # the model's values are logged by type only, never their text
    kind = action.get("type")
    if kind == MINUTES_PER_RUN:
        try:
            return MinutesProposal(check_target(action.get("minutes")))
        except ValueError:
            minutes = type(action.get("minutes")).__name__
            logger.warning("model proposed unusable minutes per run (a %s)", minutes)
            return None
    if kind == OPEN_SESSION:
        prompt = action.get("prompt")
        try:
            typed = typed_prompt(prompt) if isinstance(prompt, str) else None
        except ValueError:
            typed = None
        if typed:
            return SessionProposal(typed)
        logger.warning("model proposed a session with an unusable prompt")
        return None
    logger.warning("model proposed an unknown action (a %s)", type(kind).__name__)
    return None


def proposal_question(proposal: Proposal, minutes_now: int, tool: str) -> Reply:
    """Return the reply that asks the user to confirm `proposal`, holding it."""
    if isinstance(proposal, MinutesProposal):
        question = (
            f"Change minutes per run from {minutes_label(minutes_now)} to "
            f"{minutes_label(proposal.minutes)}? "
            'Reply "yes" to confirm.'
        )
    else:
        question = (
            f"That needs your coding tool. Open {tool} with this request typed in: "
            f'"{proposal.prompt}"? Reply "yes" to confirm.'
        )
    return Reply(question, proposal)


class ChatBudget:
    """The messages and top-ups the chat may pay for in a rolling window."""

    def __init__(
        self,
        max_payment: int,
        messages: int = CHAT_MESSAGES_PER_WINDOW,
        window: float = CHAT_BUDGET_WINDOW_SECONDS,
        clock: t.Callable[[], float] = time.monotonic,
    ) -> None:
        """Allow `messages` per `window`, and top-ups up to as many capped prices."""
        self._messages = messages
        self._top_ups = messages * max_payment
        self._window = window
        self._clock = clock
        self._lock = threading.Lock()
        self._sent: deque[float] = deque()
        self._drawn: deque[tuple[float, int]] = deque()

    def _prune(self, now: float) -> None:
        while self._sent and now - self._sent[0] >= self._window:
            self._sent.popleft()
        while self._drawn and now - self._drawn[0][0] >= self._window:
            self._drawn.popleft()

    def admit(self) -> bool:
        """Count one more message; False once the window's messages are spent."""
        with self._lock:
            now = self._clock()
            self._prune(now)
            if len(self._sent) >= self._messages:
                return False
            self._sent.append(now)
            return True

    def top_up(self, amount: int) -> str | None:
        """Draw a top-up on the window's budget, or say why it is refused."""
        with self._lock:
            now = self._clock()
            self._prune(now)
            if sum(drawn for _, drawn in self._drawn) + amount > self._top_ups:
                return "the chat's top-up budget for today is spent"
            self._drawn.append((now, amount))
            return None

    def top_up_headroom(self) -> int:
        """Return what the window's top-up budget can still draw."""
        with self._lock:
            self._prune(self._clock())
            return max(0, self._top_ups - sum(drawn for _, drawn in self._drawn))

    def top_up_budget(self) -> SessionBudget:
        """Return the window's top-up budget as a mech request draws on it."""
        return SessionBudget(self.top_up, self.top_up_headroom, draws_prices=False)


class ChatAgent:
    """One instance's chat state: whether a reply is pending, and a held proposal."""

    def __init__(self, mech: ChatMech | None) -> None:
        """Initialize with the chat mech the instance chain pays, if it has one."""
        self.mech = mech
        self.budget = None if mech is None else ChatBudget(mech.max_payment)
        self._busy = threading.Lock()
        self._lock = threading.Lock()
        self._pending: Proposal | None = None

    def begin(self) -> bool:
        """Claim the chat for one message; False while another is pending."""
        return self._busy.acquire(blocking=False)

    def end(self) -> None:
        """Release the chat for the next message."""
        self._busy.release()

    @property
    def pending(self) -> Proposal | None:
        """Return the held proposal, if any."""
        with self._lock:
            return self._pending

    def hold(self, proposal: Proposal | None) -> None:
        """Hold `proposal` for the user's confirm, replacing any earlier one."""
        with self._lock:
            self._pending = proposal


class ChatState(PearlState, t.Protocol):  # pylint: disable=too-few-public-methods
    """What the chat uses of the app's state: Pearl's actions' and its own."""

    chat: ChatAgent
    mech: "MechService"
    valuer: "WalletValuer"


def _card_view(card: Card) -> dict | None:
    """Return a feed card as the chat sees it; None for a time it cannot show."""
    at = chat_time(card.ts)
    if at is None:
        return None
    return {"at": at, "card": card.title, "fields": card.fields}


def chat_context(state: ChatState) -> dict:
    """Return what the chat knows about this instance: amounts, never values."""
    harness = state.settings_store.load().harness
    cards = state.feed.recent_cards(MAX_FEED_CARDS)
    actions = state.activity.recent_actions(exclude_tool=CHAT_TOOL)
    holdings = state.valuer.holdings(max_age=WALLET_MAX_AGE_SECONDS)
    mech = state.chat.mech
    return {
        "chain": mech.chain if mech is not None else None,
        "coding_tool": HARNESS_LABELS[harness],
        "mcp_server": "running",
        "minutes_per_run": state.activity.minutes_per_run,
        "transactions": state.feed.count.value,
        "wallet": (
            UNREADABLE
            if holdings is None
            else [
                {
                    "chain": h.chain,
                    "token": h.symbol,
                    "amount": f"{h.amount.normalize():f}",
                }
                for h in holdings
                if h.amount
            ]
        ),
        "now": chat_time(int(time.time())),
        # unreadable is not empty: the model must not say nothing happened
        "feed": (
            UNREADABLE
            if cards is None
            else [view for view in map(_card_view, cards) if view is not None]
        ),
        "other_activity": UNREADABLE if actions is None else actions,
    }


def ask(state: ChatState, text: str) -> Reply:
    """Ask the chat mech; return what to say and what is proposed, or raise ChatFailed."""
    started = time.monotonic()
    mech, budget = state.chat.mech, state.chat.budget
    if mech is None or budget is None:
        raise ChatFailed(UNAVAILABLE)
    if not budget.admit():
        logger.warning("chat message refused: the daily message budget is spent")
        raise ChatFailed(LIMITED)
    history = state.feed.recent_messages(MAX_HISTORY_MESSAGES)
    context = chat_context(state)
    # unreadable is not empty: the model must not answer as if to a first message
    if history is None:
        context["earlier_messages"] = UNREADABLE
    prompt = build_prompt(context, history or [], text)
    left = CHAT_TURN_SECONDS - (time.monotonic() - started)
    # nothing paid yet: send no request that cannot finish in time
    if left < MIN_MECH_SECONDS:
        logger.warning("chat message not sent: %.1fs left of the turn", left)
        raise ChatFailed(TIMED_OUT)
    try:
        payload = state.mech.request(
            prompt,
            CHAT_TOOL,
            chain=mech.chain,
            priority_mech=mech.mech,
            max_payment=mech.max_payment,
            timeout=left,
            min_wait=MIN_MECH_SECONDS,
            top_up_budget=budget.top_up_budget(),
        )
    except MechTopUpShortfall as e:
        logger.warning(
            "chat message not paid on %s to %s: %s",
            mech.chain,
            mech.mech,
            logged_cause(e),
        )
        raise ChatFailed(UNPAID) from e
    except MechNoTimeLeft as e:  # the message unpaid: the turn was used up before it
        logger.warning("chat message not sent: %s", e)
        raise ChatFailed(TIMED_OUT) from e
    except (MechAnswerUnknown, MechDepositUnknown) as e:
        # possibly paid, and an answer may still come: never "not answered"
        logger.warning(
            "chat answer lost on %s from %s: pending %s, deposit %s",
            mech.chain,
            mech.mech,
            getattr(e, "pending_request_ids", None),
            getattr(e, "tx_hash", None),
        )
        raise ChatFailed(TIMED_OUT) from e
    except (MechError, SignerError) as e:
        if any(isinstance(link, TopUpBudgetSpent) for link in cause_chain(e)):
            logger.warning("chat message not paid: the daily top-up budget is spent")
            raise ChatFailed(LIMITED) from e
        # unpaid, or paid for a run the mech failed: nothing more will come
        settled = isinstance(e, (MechNotSent, MechRefused, MechDeliveryFailed))
        logger.warning(
            "chat message not answered on %s from %s (%s): %s",
            mech.chain,
            mech.mech,
            "settled" if settled else "possibly paid",
            logged_cause(e),
        )
        raise ChatFailed(FAILED if settled else TIMED_OUT) from e
    completion = payload.get("completion")
    if not isinstance(completion, str) or not completion.strip():
        pending = payload.get("pending_request_ids")
        logger.warning(
            "chat answer unusable on %s from %s: pending %s, delivered %s, %s",
            mech.chain,
            mech.mech,
            pending,
            sorted(payload.get("delivery_results") or {}),
            payload.get("chat_error"),
        )
        raise ChatFailed(TIMED_OUT if pending else FAILED)
    answer = parse_completion(completion, f"{mech.mech} on {mech.chain}")
    if answer.proposal is not None:
        return proposal_question(
            answer.proposal,
            state.activity.minutes_per_run,
            HARNESS_LABELS[state.settings_store.load().harness],
        )
    if not answer.text:
        logger.warning("chat answer from %s on %s is empty", mech.mech, mech.chain)
        raise ChatFailed(FAILED)
    return Reply(answer.text)


class Acted(t.NamedTuple):
    """A confirmed action carried out, and a hand-off's launch, which may have opened nothing."""

    reply: str
    launch: Launch | None


class Declined(t.NamedTuple):
    """A declined proposal: nothing ran."""

    reply: str


Turn = Reply | Acted | Declined


def carry_out(state: ChatState, proposal: Proposal) -> Acted:
    """Do what the user confirmed: the reply and, for a hand-off, its launch."""
    if isinstance(proposal, MinutesProposal):
        change_minutes_per_run(state, proposal.minutes)
        return Acted(
            f"Done. Minutes per run is now {minutes_label(proposal.minutes)}.", None
        )
    launch: Launch
    session_id = call_log.new_session_id()
    try:
        launch = launch_session(state, prompt=proposal.prompt, session_id=session_id)
    except (WorkspaceNotReady, HarnessUnusable) as e:
        with call_log.ids(session_id=session_id):
            logger.warning("hand-off not opened: %s", e)
            launch = not_launched(
                state,
                state.settings_store.load().harness,
                reason=NOT_OPENED_REASON,
                cause=str(e),
                message=NOT_OPENED_MESSAGE,
                session_id=session_id,
            )
    if not launch["launched"]:
        return Acted("I couldn't open a coding tool, so nothing was started.", launch)
    tool = HARNESS_LABELS[launch["harness"]]
    if not takes_prompt(launch["harness"]):
        return Acted(
            f"Opened {tool}. It can't take a typed request, so send it this: "
            f'"{proposal.prompt}"',
            launch,
        )
    return Acted(
        f"Opened {tool} with your request typed in. Send it there to go ahead.",
        launch,
    )


T = t.TypeVar("T")


class Runner(t.Protocol):  # pylint: disable=too-few-public-methods
    """Runs one turn's work off the loop, within the route's bound."""

    def __call__(self, work: t.Callable[[], T]) -> t.Awaitable[T]:
        """Return `work()`'s result."""


async def respond(state: ChatState, text: str, run: Runner) -> Turn:
    """Answer one message, its work run by `run`; the caller holds `proposal` once shown.

    :raises ChatFailed: the message went unanswered.
    """
    agent = state.chat
    pending = agent.pending
    agent.hold(None)  # every turn retires the held proposal, even an unanswered one
    if pending is None and is_confirm(text):
        return Reply(NOTHING_HELD)  # the model could only claim it was done
    if pending is not None and is_decline(text):
        return Declined(DECLINED)
    if pending is not None and is_confirm(text):
        try:
            return await run(functools.partial(carry_out, state, pending))
        except ChatFailed as e:
            if e.failure == TIMED_OUT:
                raise ChatFailed(STILL_ACTING) from e
            raise
    return await run(lambda: ask(state, text))
