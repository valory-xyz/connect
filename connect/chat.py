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

"""The Pearl chat: questions about this Connect instance, answered by its chat mech.

The chat never acts on its own. What it may do is propose one of two things
(a new minutes per run, or a session opened with a request typed in) and hold
that proposal until the user confirms it; the confirm is recognised here,
without asking the model, so no model output can carry anything out (README,
"Pearl chat").
"""

import json
import re
import threading
import typing as t

from connect.run_goal import check_target

MINUTES_PER_RUN = "minutes_per_run"
OPEN_SESSION = "open_session"
# what a hand-off may type into a session: the deep link's query string bounds it
MAX_HANDOFF_PROMPT_CHARS = 2000
MAX_HISTORY_MESSAGES = 12
MAX_FEED_CARDS = 30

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

You may propose exactly one of two actions, which the user then confirms:
- a new minutes per run (how long Connect works before Auto-run can switch to
  the next agent; a whole number of minutes, 0 or more);
- opening a session in the coding tool with a request typed in, whenever the
  user asks you to do something only the coding tool can do (trade, transfer,
  request, anything on-chain). Write the request as the user would type it.

Answer with one JSON object and nothing else:
{"reply": "<your answer>", "action": null}
{"reply": "<one line>", "action": {"type": "minutes_per_run", "minutes": 30}}
{"reply": "<one line>", "action": {"type": "open_session", "prompt": "<request>"}}

Context:
"""


class Proposal(t.NamedTuple):
    """One action the chat proposed, held until the user confirms it."""

    kind: str
    minutes: int | None = None
    prompt: str | None = None


class Reply(t.NamedTuple):
    """The model's answer: what to say, and an action it proposes, if any."""

    text: str
    proposal: Proposal | None = None


def _words(text: str) -> str:
    return " ".join(re.sub(r"[^\w' ]+", " ", text.lower()).split())


def is_confirm(text: str) -> bool:
    """Whether `text` is the user saying yes to a pending proposal."""
    return _words(text) in CONFIRM_WORDS


def is_decline(text: str) -> bool:
    """Whether `text` is the user saying no to a pending proposal."""
    return _words(text) in DECLINE_WORDS


def build_prompt(context: t.Mapping[str, t.Any], history: list[dict], text: str) -> str:
    """Return the chat tool's prompt: the instructions, the history, the message.

    `history` is the feed's earlier chat lines, oldest first.
    """
    messages: list[dict[str, str]] = [
        {"role": "system", "content": SYSTEM_PROMPT + json.dumps(context, indent=1)}
    ]
    for line in history[-MAX_HISTORY_MESSAGES:]:
        role = "user" if line.get("role") == "user" else "assistant"
        messages.append({"role": role, "content": str(line.get("text", ""))})
    messages.append({"role": "user", "content": text})
    return json.dumps(messages)


def parse_completion(completion: str) -> Reply:
    """Read the model's JSON answer; anything else is a plain reply with no action.

    An action that is malformed is dropped, never repaired: the reply still
    reaches the user, and nothing is proposed.
    """
    body = completion.strip()
    fenced = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", body, re.DOTALL)
    if fenced:
        body = fenced.group(1)
    try:
        answer = json.loads(body)
    except (ValueError, RecursionError):
        return Reply(completion.strip())
    if not isinstance(answer, dict) or not isinstance(answer.get("reply"), str):
        return Reply(completion.strip())
    return Reply(answer["reply"].strip(), _proposal(answer.get("action")))


def _proposal(action: t.Any) -> Proposal | None:
    if not isinstance(action, dict):
        return None
    if action.get("type") == MINUTES_PER_RUN:
        try:
            return Proposal(
                MINUTES_PER_RUN, minutes=check_target(action.get("minutes"))
            )
        except ValueError:
            return None
    prompt = action.get("prompt")
    if action.get("type") == OPEN_SESSION and isinstance(prompt, str):
        prompt = prompt.strip()[:MAX_HANDOFF_PROMPT_CHARS]
        return Proposal(OPEN_SESSION, prompt=prompt) if prompt else None
    return None


def proposal_question(proposal: Proposal, minutes_now: int, tool: str) -> str:
    """Return the question that asks the user to confirm `proposal`."""
    if proposal.kind == MINUTES_PER_RUN:
        return (
            f"Change minutes per run from {minutes_now} to {proposal.minutes}? "
            'Reply "yes" to confirm.'
        )
    return (
        f"That needs your coding tool. Open {tool} with this request typed in: "
        f'"{proposal.prompt}"? Reply "yes" to confirm.'
    )


class ChatAgent:
    """One instance's chat state: whether a reply is pending, and a held proposal."""

    def __init__(self, chain: str | None, mech: str | None, max_payment: int | None):
        """Initialize with the chat mech the instance chain pays, if it has one."""
        self.chain = chain
        self.mech = mech
        self.max_payment = max_payment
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
