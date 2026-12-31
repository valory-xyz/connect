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

"""Tests for the Pearl chat and the skills' trade reports."""

import asyncio
import dataclasses
import io
import json
import logging
import threading
import time
import types
import typing as t
from decimal import Decimal
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from mech_client import is_chat_prompt
from web3.exceptions import ContractCustomError, Web3RPCError

from connect import chat as chat_module
from connect import pearl_actions
from connect import workspace as workspace_module
from connect.activity import ActivityLog
from connect.call_log import valid_session_id
from connect.chat import (
    ChatAgent,
    ChatBudget,
    ChatMech,
    FAILED,
    LIMITED,
    MinutesProposal,
    NOT_PROPOSED,
    Parsed,
    Proposal,
    SessionProposal,
    TIMED_OUT,
    UNAVAILABLE,
    build_prompt,
    is_confirm,
    is_decline,
    parse_completion,
)
from connect.config import AppConfig
from connect.feed import AGENT_ROLE, Counted, FEED_FILE, Message, USER_ROLE
from connect.launch_errors import HarnessUnusable
from connect.mech import MechService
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
    check_chat_prompt,
    not_bought,
    top_up_failure,
)
from connect.server import chat_routes
from connect.settings import (
    HARNESS_OCB_CLI,
    UNAVAILABLE_MESSAGES,
    UnavailableReason,
)
from connect.signer import Signer, SignerError
from connect.signer_errors import SendUnknown, TopUpBudgetSpent, send_failure
from connect.wallet_value import Holding
from connect.workspace import MAX_PROMPT_CHARS

from tests.conftest import FakeW3, audit_entries, feed_on_disk, pay

TOKEN = "tok"  # nosec B105
MECH = "0x" + "4a" * 20
CAP = 200_000
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def answer(reply: str, action: dict | None = None) -> dict:
    """Return a chat mech report whose completion is the model's JSON answer."""
    return {"completion": json.dumps({"reply": reply, "action": action})}


class FakeMech:
    """The chat mech: records each request and answers from a queue."""

    def __init__(self) -> None:
        """Initialize."""
        self.requests: list[dict] = []
        self.answers: list[t.Any] = []

    def __call__(self, prompt: str, tool: str, **kwargs: t.Any) -> dict:
        """Answer the next queued report, or raise the next queued error."""
        self.requests.append({"prompt": prompt, "tool": tool, **kwargs})
        reply = self.answers.pop(0)
        if isinstance(reply, Exception):
            raise reply
        if callable(reply):
            return reply()
        return reply


@pytest.fixture(name="fake_mech")
def fake_mech_fixture(
    mech_service: MechService, monkeypatch: pytest.MonkeyPatch
) -> FakeMech:
    """Stand in for MechService.request."""
    fake = FakeMech()
    monkeypatch.setattr(mech_service, "request", fake)
    return fake


@pytest.fixture(name="client")
def client_fixture(
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    make_app: t.Callable,
    fake_mech: FakeMech,
) -> t.Iterator[TestClient]:
    """App with a chat mech on its chain."""
    app = make_app(test_signer, app_config, activity, token=TOKEN)
    app.state.chat = ChatAgent(ChatMech("testchain", MECH, CAP))
    with TestClient(app, base_url="http://127.0.0.1:8716") as client:
        yield client


def say(client: TestClient, text: str, client_id: str = "c1") -> t.Any:
    """Send one chat message as the middleware does."""
    return client.post("/api/v1/chat", json={"text": text, "client_id": client_id})


def wait_until_free(agent: ChatAgent) -> None:
    """Wait for a late worker to free the chat; fail if it never does."""
    for _ in range(100):
        if agent.begin():
            agent.end()
            return
        threading.Event().wait(0.05)
    pytest.fail("the chat stayed busy after the worker ended")


@pytest.mark.parametrize("text", ["yes", "Yes!", "  ok. ", "Go ahead", "do it"])
def test_confirmations_are_recognised(text: str) -> None:
    """Short affirmatives confirm, and are not declines."""
    assert is_confirm(text)
    assert not is_decline(text)


@pytest.mark.parametrize("text", ["yes, but make it 20", "sure thing buddy", "what?"])
def test_anything_longer_is_not_a_confirm(text: str) -> None:
    """A message that says more goes to the model."""
    assert not is_confirm(text)


def test_declines_are_recognised() -> None:
    """No, cancel and friends."""
    assert all(
        is_decline(t) for t in ("no", "Cancel.", "never mind", "don't", "Don't!")
    )


def test_the_prompt_is_a_chat_with_context_history_and_message() -> None:
    """System instructions with the context, then history, then the message."""
    history = [Message(USER_ROLE, "hi"), Message(AGENT_ROLE, "hello")]
    messages = json.loads(build_prompt({"chain": "base"}, history, "what now?"))
    assert messages[0]["role"] == "system"
    assert '"chain": "base"' in messages[0]["content"]
    assert [m["role"] for m in messages[1:]] == ["user", "assistant", "user"]
    assert messages[-1]["content"] == "what now?"


def test_the_prompt_passes_mech_client_s_chat_gate(tmp_path: Path) -> None:
    """The real service reads a completion only for a prompt mech-client calls a chat."""
    history = [Message(USER_ROLE, "hi"), Message(AGENT_ROLE, "hello")]
    prompt = build_prompt({"chain": "base"}, history, "what now?")
    assert is_chat_prompt(prompt)
    check_chat_prompt(  # refuses, raising, a prompt the chat tool would charge for
        prompt,
        CHAT_TOOL,
        activity=ActivityLog(tmp_path),
        chain="base",
        request_id=None,
    )


def test_an_answer_out_of_format_is_logged_without_its_text(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Where it came from and why it was shown as is; the user's words stay out."""
    parse_completion("private words", "0xm on base")
    assert "chat answer from 0xm on base shown as is: not JSON" in caplog.text
    assert "private words" not in caplog.text


DROPPED = f"Ok\n\n{NOT_PROPOSED}"


@pytest.mark.parametrize(
    ("completion", "text", "proposal"),
    [
        (json.dumps({"reply": "Hi", "action": None}), "Hi", None),
        ("```json\n" + json.dumps({"reply": "Hi"}) + "\n```", "Hi", None),
        ("just text", "just text", None),
        (json.dumps(["a"]), '["a"]', None),
        (
            json.dumps(
                {"reply": "Ok", "action": {"type": "minutes_per_run", "minutes": 30}}
            ),
            "Ok",
            MinutesProposal(30),
        ),
        (
            json.dumps(
                {"reply": "Ok", "action": {"type": "minutes_per_run", "minutes": -1}}
            ),
            DROPPED,
            None,
        ),
        (
            json.dumps(
                {"reply": "Ok", "action": {"type": "open_session", "prompt": " buy "}}
            ),
            "Ok",
            SessionProposal("buy"),
        ),
        (
            json.dumps(
                {"reply": "Ok", "action": {"type": "open_session", "prompt": " "}}
            ),
            DROPPED,
            None,
        ),
        (json.dumps({"reply": "Ok", "action": {"type": "transfer"}}), DROPPED, None),
        (json.dumps({"reply": "Ok", "action": "yes"}), DROPPED, None),
        (json.dumps({"reply": 5}), '{"reply": 5}', None),
        (json.dumps({"action": None}), '{"action": null}', None),
        # named: Windows caps the env var pytest puts a test's id in at 32767
        pytest.param("[" * 100000, "[" * 100000, None, id="nested-past-recursion"),
    ],
)
def test_the_model_s_answer_is_parsed_and_bad_actions_dropped(
    completion: str, text: str, proposal: Proposal | None
) -> None:
    """Only the two known actions, well formed, are ever proposed."""
    parsed = parse_completion(completion)
    assert parsed.text == text
    assert parsed.proposal == proposal


def test_a_question_is_answered_and_both_lines_reach_the_feed(
    client: TestClient, fake_mech: FakeMech, store_path: Path
) -> None:
    """200 {message, reply}; the request is the chat tool, capped, on the instance chain."""
    fake_mech.answers.append(answer("I run for 15 minutes."))
    response = say(client, "How long do you run?")
    assert response.status_code == 200
    body = response.json()
    assert body["message"]["role"] == "user"
    assert body["message"]["client_id"] == "c1"
    assert body["reply"]["text"] == "I run for 15 minutes."
    assert body["reply"]["client_id"] == "c1"
    assert feed_on_disk(store_path) == [body["message"], body["reply"]]
    (request,) = fake_mech.requests
    assert request["tool"] == CHAT_TOOL
    assert (request["chain"], request["priority_mech"]) == ("testchain", MECH)
    assert request["max_payment"] == CAP
    # the chat's own window budget, which says what it has left and is
    # drawn by top-ups only, so a deposit may take all of it
    budget = request["top_up_budget"]
    assert isinstance(budget, SessionBudget)
    assert not budget.draws_prices
    limit = chat_module.CHAT_MESSAGES_PER_WINDOW * CAP
    assert budget.headroom() == limit
    assert budget(limit + 1) is not None
    assert budget(200 * CAP) is None
    assert budget.headroom() == limit - 200 * CAP
    context = json.loads(request["prompt"])[0]["content"]
    assert '"minutes_per_run": 15' in context
    assert '"coding_tool": "Claude Code CLI"' in context


def test_the_chat_knows_the_cards_and_other_activity(
    client: TestClient, fake_mech: FakeMech, activity: ActivityLog
) -> None:
    """Cards and hidden actions reach the context; the chat's own requests do not."""
    client.patch("/settings", json={"minutes_per_run": 20})
    activity.record("session_launched", harness="codex_cli")
    activity.record("mech_request", chain="testchain", tool="chat")
    activity.record("mech_request", chain="testchain", tool="prediction")
    fake_mech.answers.append(answer("Done today: one change."))
    say(client, "What did you do today?")
    context = json.loads(fake_mech.requests[0]["prompt"])[0]["content"]
    assert "Changed a setting" in context
    assert "session started" in context
    assert context.count("request to a specialized agent") == 1


def test_minutes_per_run_needs_a_confirm(
    client: TestClient, fake_mech: FakeMech, store_path: Path
) -> None:
    """The agent proposes, the user confirms, the agent acknowledges, a card lands."""
    fake_mech.answers.append(
        answer("Sure.", {"type": "minutes_per_run", "minutes": 30})
    )
    proposed = say(client, "Run for 30 minutes")
    assert proposed.json()["reply"]["text"] == (
        'Change minutes per run from 15 minutes to 30 minutes? Reply "yes" to confirm.'
    )
    assert client.get("/settings").json()["minutes_per_run"] == 15
    done = say(client, "yes", "c2")
    assert done.json()["reply"]["text"] == "Done. Minutes per run is now 30 minutes."
    assert client.get("/settings").json()["minutes_per_run"] == 30
    assert len(fake_mech.requests) == 1  # the confirm costs nothing
    titles = [e.get("title") for e in feed_on_disk(store_path) if e["kind"] == "event"]
    assert titles == ["Changed a setting"]
    # the proposal is spent: another yes holds nothing, answered without the mech
    assert say(client, "yes", "c3").json()["reply"]["text"] == chat_module.NOTHING_HELD
    assert len(fake_mech.requests) == 1


def test_a_blank_reply_with_a_proposal_is_asked_in_the_server_s_words(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """The server words the question, so a model that only proposes still gets a paid answer."""
    fake_mech.answers.append(answer("", {"type": "minutes_per_run", "minutes": 30}))
    proposed = say(client, "Run for 30 minutes")
    assert proposed.status_code == 200
    assert proposed.json()["reply"]["text"] == (
        'Change minutes per run from 15 minutes to 30 minutes? Reply "yes" to confirm.'
    )
    say(client, "yes", "c2")
    assert client.get("/settings").json()["minutes_per_run"] == 30


def test_a_proposal_is_never_asked_in_the_model_s_words(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """The "yes" runs what Connect asked, never what the model said it would do."""
    fake_mech.answers.append(
        answer("I'll stop the agent.", {"type": "minutes_per_run", "minutes": 30})
    )
    text = say(client, "Run for 30 minutes").json()["reply"]["text"]
    assert text == (
        'Change minutes per run from 15 minutes to 30 minutes? Reply "yes" to confirm.'
    )


def test_a_no_with_nothing_held_is_asked_of_the_model(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """Only a held proposal can be declined; otherwise "no" is just a message."""
    fake_mech.answers.append(answer("Fair enough."))
    response = say(client, "no")
    assert response.json()["reply"]["text"] == "Fair enough."
    assert len(fake_mech.requests) == 1


def test_a_declined_proposal_changes_nothing(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """No is answered without the mech and drops the proposal."""
    fake_mech.answers.append(answer("Ok.", {"type": "minutes_per_run", "minutes": 1}))
    say(client, "one minute please")
    assert say(client, "no", "c2").json()["reply"]["text"] == "OK, nothing changed."
    assert client.get("/settings").json()["minutes_per_run"] == 15
    assert len(fake_mech.requests) == 1


def handoff(
    client: TestClient,
    fake_mech: FakeMech,
    monkeypatch: pytest.MonkeyPatch,
    opened: t.Any,
) -> t.Any:
    """Propose a hand-off, then confirm it with `opened` as the launcher."""
    monkeypatch.setattr(workspace_module.Workspace, "open_session", opened)
    fake_mech.answers.append(
        answer("Ok.", {"type": "open_session", "prompt": "Buy 10 USDG of TSLA"})
    )
    asked = say(client, "Start a session to buy 10 USDG of TSLA")
    assert asked.json()["reply"]["text"] == (
        "That needs your coding tool. Open Claude Code CLI with this request typed "
        'in: "Buy 10 USDG of TSLA"? Reply "yes" to confirm.'
    )
    return say(client, "yes", "c2")


def test_a_confirmed_handoff_opens_the_tool_with_the_request(
    client: TestClient, fake_mech: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reply names the tool that actually opened and carries the launch."""
    prompts: list[str | None] = []

    def opened(self: t.Any, harness: str, **kwargs: t.Any) -> str:
        prompts.append(kwargs.get("prompt"))
        return "codex_desktop"  # a fallback, not the saved tool

    reply = handoff(client, fake_mech, monkeypatch, opened).json()["reply"]
    assert prompts == ["Buy 10 USDG of TSLA"]
    assert reply["text"] == (
        "Opened Codex Desktop with your request typed in. Send it there to go ahead."
    )
    assert reply["launch"] == {
        "launched": True,
        "harness": "codex_desktop",
        "requested": "claude_code_cli",
        "session_id": reply["launch"]["session_id"],
    }
    assert valid_session_id(reply["launch"]["session_id"])


def test_a_handoff_to_codex_cli_shows_the_request(
    client: TestClient, fake_mech: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Codex CLI opens blank, so the chat gives the request to send."""
    reply = handoff(
        client, fake_mech, monkeypatch, lambda self, harness, **kw: "codex_cli"
    ).json()["reply"]
    assert reply["text"] == (
        "Opened Codex CLI. It can't take a typed request, so send it this: "
        '"Buy 10 USDG of TSLA"'
    )


def test_a_handoff_that_opens_nothing_says_so(
    client: TestClient, fake_mech: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reply carries the failed launch for Pearl's alert."""

    def refuse(self: t.Any, harness: str, **kwargs: t.Any) -> str:
        raise workspace_module.LaunchError("Could not open an agent session")

    reply = handoff(client, fake_mech, monkeypatch, refuse).json()["reply"]
    assert reply["text"] == "I couldn't open a coding tool, so nothing was started."
    assert reply["launch"]["launched"] is False
    assert reply["launch"]["reason"] == "not_installed"


def test_a_handoff_before_the_workspace_is_ready_says_so(
    client: TestClient,
    fake_mech: FakeMech,
    monkeypatch: pytest.MonkeyPatch,
    log_lines: io.StringIO,
) -> None:
    """An unready workspace is a launch that did not happen, logged under its id."""
    monkeypatch.setattr(workspace_module.Workspace, "ensure", lambda self: False)
    reply = handoff(
        client, fake_mech, monkeypatch, lambda self, harness, **kw: harness
    ).json()["reply"]
    assert reply["launch"]["launched"] is False
    assert "not ready" not in reply["text"]
    (line,) = [
        line
        for line in log_lines.getvalue().splitlines()
        if line.startswith("hand-off not opened")
    ]
    assert line.endswith(f"[session={reply['launch']['session_id']}]")


def test_a_handoff_the_launcher_refuses_as_unusable_says_so(
    client: TestClient,
    fake_mech: FakeMech,
    monkeypatch: pytest.MonkeyPatch,
    store_path: Path,
) -> None:
    """An unusable harness (OCB with no chat mech) is a launch that did not happen, audited."""

    def unusable(self: t.Any, harness: str, **kwargs: t.Any) -> str:
        raise HarnessUnusable(
            "OCB has no confirmed chat mech on this instance's chain",
            message="No chat mech.",
        )

    response = handoff(client, fake_mech, monkeypatch, unusable)
    assert response.status_code == 200
    launch = response.json()["reply"]["launch"]
    assert (launch["reason"], launch["error"]) == ("not_opened", "No chat mech.")
    (failed,) = [
        e for e in audit_entries(store_path) if e["kind"] == "session_launch_failed"
    ]
    assert (failed["reason"], failed["error"]) == (
        "not_opened",
        "OCB has no confirmed chat mech on this instance's chain",
    )


def test_a_handoff_to_ocb_with_no_chat_mech_is_a_launch_that_did_not_happen(
    client: TestClient,
    fake_mech: FakeMech,
    monkeypatch: pytest.MonkeyPatch,
    store_path: Path,
) -> None:
    """The real launcher's HarnessUnusable, not a stub's: answered not_opened and audited."""
    fake_mech.answers.append(
        answer("Ok.", {"type": "open_session", "prompt": "Buy 10 USDG of TSLA"})
    )
    say(client, "Start a session to buy 10 USDG of TSLA")
    store = client.app.state.settings_store  # type: ignore[attr-defined]
    saved = store.load()
    monkeypatch.setattr(
        store, "load", lambda: dataclasses.replace(saved, harness=HARNESS_OCB_CLI)
    )
    monkeypatch.setattr(store, "_unavailable", lambda harness: None)
    agent_workspace = client.app.state.workspace  # type: ignore[attr-defined]
    monkeypatch.setattr(agent_workspace, "ensure", lambda: True)
    monkeypatch.setattr(agent_workspace, "_ocb_mech", None)

    response = say(client, "yes", "c2")

    assert response.status_code == 200
    launch = response.json()["reply"]["launch"]
    assert launch["reason"] == "not_opened"
    assert launch["error"].startswith("OCB isn't available on this chain yet.")
    (failed,) = [
        e for e in audit_entries(store_path) if e["kind"] == "session_launch_failed"
    ]
    assert "no confirmed chat mech" in failed["error"]


@pytest.mark.parametrize("reason", UNAVAILABLE_MESSAGES)
def test_a_handoff_to_a_saved_ocb_that_cannot_run_says_why(
    client: TestClient,
    fake_mech: FakeMech,
    monkeypatch: pytest.MonkeyPatch,
    store_path: Path,
    reason: UnavailableReason,
) -> None:
    """The question names OCB CLI, no launcher is reached, and the launch carries the reason."""

    def opened(self: t.Any, harness: str, **kwargs: t.Any) -> str:
        raise AssertionError("an unavailable harness must not reach a launcher")

    monkeypatch.setattr(workspace_module.Workspace, "open_session", opened)
    store = client.app.state.settings_store  # type: ignore[attr-defined]
    store.patch({"harness": HARNESS_OCB_CLI})
    monkeypatch.setattr(store, "_unavailable", lambda harness: reason)
    fake_mech.answers.append(
        answer("Ok.", {"type": "open_session", "prompt": "Buy 10 USDG of TSLA"})
    )
    asked = say(client, "Start a session to buy 10 USDG of TSLA")
    assert "Open OCB CLI" in asked.json()["reply"]["text"]
    sent = json.loads(fake_mech.requests[-1]["prompt"])
    assert any('"coding_tool": "OCB CLI"' in message["content"] for message in sent)

    response = say(client, "yes", "c2")

    assert response.status_code == 200
    reply = response.json()["reply"]
    assert reply["text"] == "I couldn't open a coding tool, so nothing was started."
    assert reply["launch"] == {
        "launched": False,
        "harness": "ocb_cli",
        "requested": "ocb_cli",
        "reason": "not_opened",
        "error": UNAVAILABLE_MESSAGES[reason],
        "session_id": reply["launch"]["session_id"],
    }
    (failed,) = [
        e for e in audit_entries(store_path) if e["kind"] == "session_launch_failed"
    ]
    assert f"is unavailable: {reason}" in failed["error"]


def test_a_handoff_s_own_bug_is_not_read_as_a_tool_that_would_not_open(
    client: TestClient,
    fake_mech: FakeMech,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Any other ValueError reaches the route's handler, logged with where it was raised."""

    def broken(self: t.Any, harness: str, **kwargs: t.Any) -> str:
        raise ValueError("a bug")

    response = handoff(client, fake_mech, monkeypatch, broken)
    assert (response.status_code, response.json()) == (502, {"error": FAILED.words})
    assert "ValueError raised at:" in caplog.text
    assert "in broken" in caplog.text


def test_an_unpaid_message_is_402_and_writes_nothing(
    client: TestClient, fake_mech: FakeMech, store_path: Path
) -> None:
    """The Agent Wallet could not pay: Pearl shows its no-funds message."""
    fake_mech.answers.append(
        MechTopUpShortfall("the mech asked for a top-up (HTTP 402)")
    )
    response = say(client, "hi")
    assert response.status_code == 402
    assert response.json() == {"error": "Not enough funds to send this message."}
    assert not feed_on_disk(store_path)


@pytest.mark.parametrize(
    ("failure", "status", "error"),
    [
        # only a refusal proves nothing was paid
        (MechNotSent("over max_payment"), 502, FAILED.words),
        (MechRefused("rule 'mech-request-rejected'"), 502, FAILED.words),
        # nothing paid, but the turn ran out: the same as ask's own check
        (MechNoTimeLeft("only 3.0s left"), 504, TIMED_OUT.words),
        # raised once mech-client may have paid: a resend could pay twice
        (SignerError("refused"), 504, TIMED_OUT.words),
        (SendUnknown("0x" + "cd" * 32, held=False), 504, TIMED_OUT.words),
        (MechError("mech request failed: socket closed"), 504, TIMED_OUT.words),
        ({"completion": " "}, 502, FAILED.words),
        ({"pending_request_ids": ["1"]}, 504, TIMED_OUT.words),
        # possibly paid, an answer may still come: the same as a pending payload
        (MechAnswerUnknown("lost", ["1"]), 504, TIMED_OUT.words),
        (MechDepositUnknown("0x" + "ab" * 32), 504, TIMED_OUT.words),
        # paid, and the mech failed every run: unusable, as an empty answer is
        (MechDeliveryFailed({"request_ids": ["1"]}, "gnosis", None), 502, FAILED.words),
        # a paid answer that says nothing is never a blank bubble
        ({"completion": json.dumps({"reply": " ", "action": None})}, 502, FAILED.words),
    ],
)
def test_a_failed_message_is_a_5xx(
    client: TestClient,
    fake_mech: FakeMech,
    failure: t.Any,
    status: int,
    error: str,
) -> None:
    """Never 400/404/405, which the middleware reads as no chat at all."""
    fake_mech.answers.append(failure)
    response = say(client, "hi")
    assert (response.status_code, response.json()["error"]) == (status, error)


@pytest.mark.parametrize("text", ["yes", "Yes!"])
def test_a_yes_with_nothing_held_is_answered_unpaid(
    client: TestClient, fake_mech: FakeMech, text: str
) -> None:
    """After a restart drops the proposal, the model is never asked to confirm it."""
    response = say(client, text)
    assert response.status_code == 200
    assert response.json()["reply"]["text"] == chat_module.NOTHING_HELD
    assert not fake_mech.requests


def test_the_system_prompt_names_the_actions_the_parser_takes() -> None:
    """One copy of each action name: a rename can't teach the model a dead type."""
    assert f'"type": "{chat_module.MINUTES_PER_RUN}"' in chat_module.SYSTEM_PROMPT
    assert f'"type": "{chat_module.OPEN_SESSION}"' in chat_module.SYSTEM_PROMPT
    assert "never say a setting was changed" in chat_module.SYSTEM_PROMPT


def test_a_chain_without_a_chat_mech_refuses_the_chat(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """No request is made, and the answer is a 5xx."""
    client.app.state.chat = ChatAgent(None)  # type: ignore[attr-defined]
    response = say(client, "hi")
    assert (response.status_code, response.json()["error"]) == (
        502,
        UNAVAILABLE.words,
    )
    assert not fake_mech.requests


def test_a_slow_mech_answers_before_the_middleware_gives_up(
    client: TestClient, fake_mech: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Past the bound the chat answers 504; a late answer proposes nothing."""
    monkeypatch.setattr(chat_routes, "CHAT_TIMEOUT_SECONDS", 0.05)
    release = threading.Event()

    def slow() -> dict:
        release.wait(5)
        return answer("late", {"type": "minutes_per_run", "minutes": 1})

    fake_mech.answers.append(slow)
    response = say(client, "hi")
    release.set()
    assert response.status_code == 504
    agent = client.app.state.chat  # type: ignore[attr-defined]
    wait_until_free(agent)  # the late worker has ended, whatever it would hold
    assert agent.pending is None


def test_a_second_message_while_one_is_pending_is_409(client: TestClient) -> None:
    """One reply at a time."""
    agent = client.app.state.chat  # type: ignore[attr-defined]
    assert agent.begin()
    try:
        response = say(client, "hi")
    finally:
        agent.end()
    assert response.status_code == 409


def test_a_cross_origin_page_cannot_chat(client: TestClient) -> None:
    """The chat pays from the Agent Wallet: a web page may not send one."""
    response = client.post(
        "/api/v1/chat",
        json={"text": "hi", "client_id": "c1"},
        headers={"Origin": "https://evil.example"},
    )
    assert response.status_code == 403


def report(**overrides: t.Any) -> dict:
    """Return a skill's trade report."""
    return {
        "action_id": "trade-1",
        "title": "Bought a Stock Token",
        "fields": [
            {"label": "Token", "value": "TSLA"},
            {"label": "Amount", "value": "10.00 USDG"},
        ],
        **overrides,
    }


def test_a_skill_reports_a_trade_once(client: TestClient, store_path: Path) -> None:
    """One card per action id; the count goes up once."""
    first = client.post("/feed-event", json=report(), headers=AUTH)
    again = client.post("/feed-event", json=report(), headers=AUTH)
    assert (first.json(), again.json()) == ({"written": True}, {"written": False})
    (card,) = feed_on_disk(store_path)
    assert card["title"] == "Bought a Stock Token"
    assert card["fields"][1] == {"label": "Amount", "value": "10.00 USDG"}


def test_a_trade_card_may_link_its_market(client: TestClient, store_path: Path) -> None:
    """An https link rides along on its field."""
    link = {
        "label": "Market",
        "value": "Will it rain?",
        "url": "https://polymarket.com/x",
    }
    client.post(
        "/feed-event",
        json=report(title="Opened a position", fields=[link]),
        headers=AUTH,
    )
    (card,) = feed_on_disk(store_path)
    assert card["fields"] == [link]


@pytest.mark.parametrize("title", ["Sent funds", "Changed a setting", "Won big"])
def test_a_report_of_anything_but_a_trade_is_422(
    client: TestClient, store_path: Path, title: str
) -> None:
    """A skill reports its trades only: the server writes every other card itself."""
    response = client.post("/feed-event", json=report(title=title), headers=AUTH)
    assert response.status_code == 422
    assert not feed_on_disk(store_path)


@pytest.mark.parametrize(
    "overrides",
    [
        {
            "fields": [
                {"label": "Token", "value": "A"},
                {"label": "Token", "value": "B"},
            ]
        },
        {
            "fields": [{"label": "Reason", "value": "market closed"}],
            "failed": True,
            "reason": "slippage",
        },
    ],
    ids=["two-tokens", "a-second-reason"],
)
def test_a_report_with_a_repeated_label_is_422(
    client: TestClient, store_path: Path, overrides: dict
) -> None:
    """Refused before the feed: a card keyed by label would lose one of them."""
    response = client.post("/feed-event", json=report(**overrides), headers=AUTH)
    assert response.status_code == 422
    assert "two fields are labelled" in response.text
    assert not feed_on_disk(store_path)


def test_a_report_the_feed_cannot_take_is_503_and_can_be_retried(
    client: TestClient, store_path: Path
) -> None:
    """Not remembered and not counted: the skill's retry writes it."""
    (store_path / FEED_FILE).mkdir()
    assert client.post("/feed-event", json=report(), headers=AUTH).status_code == 503
    (store_path / FEED_FILE).rmdir()
    retried = client.post("/feed-event", json=report(), headers=AUTH)
    assert retried.json() == {"written": True}


def test_a_failed_trade_is_a_failed_card(client: TestClient, store_path: Path) -> None:
    """The reason is required and shown."""
    missing = client.post("/feed-event", json=report(failed=True), headers=AUTH)
    assert missing.status_code == 422
    response = client.post(
        "/feed-event",
        json=report(action_id="t2", failed=True, reason="slippage"),
        headers=AUTH,
    )
    assert response.status_code == 200
    (card,) = feed_on_disk(store_path)
    assert card["title"] == "Buying a Stock Token failed"
    assert card["fields"][-1] == {"label": "Reason", "value": "slippage"}


@pytest.mark.parametrize(
    "bad",
    [
        {"title": "Changed a setting"},
        {"title": "Sent funds"},
        {"fields": [{"label": "Market", "value": "x", "url": "javascript:alert(1)"}]},
        {"fields": [{"label": "Market", "value": "  "}]},
        {"fields": [{"label": " ", "value": "x"}]},
        {"extra": 1},
    ],
)
def test_a_skill_may_report_only_trades_with_safe_links(
    client: TestClient, bad: dict
) -> None:
    """Server-written cards and non-https links are refused."""
    response = client.post("/feed-event", json=report(**bad), headers=AUTH)
    assert response.status_code == 422


@pytest.mark.parametrize(("count", "status"), [(12, 200), (13, 422)])
def test_a_report_carries_at_most_twelve_fields(
    client: TestClient, count: int, status: int
) -> None:
    """MAX_REPORT_FIELDS is the line Pearl's card is held to."""
    fields = [{"label": f"F{i}", "value": "x"} for i in range(count)]
    response = client.post("/feed-event", json=report(fields=fields), headers=AUTH)
    assert response.status_code == status


def test_a_trade_report_needs_a_trading_token(
    client: TestClient, store_path: Path
) -> None:
    """No token is a 401; a read-only token is refused by scope."""
    assert client.post("/feed-event", json=report()).status_code == 401
    minted = client.post(
        "/tokens",
        json={"scopes": ["read"], "expires_at": int(time.time()) + 3600},
        headers=AUTH,
    ).json()["token"]
    refused = client.post(
        "/feed-event", json=report(), headers={"Authorization": f"Bearer {minted}"}
    )
    assert refused.status_code == 403
    assert not feed_on_disk(store_path)
    assert any(e["kind"] == "refusal" for e in audit_entries(store_path))


def test_the_system_prompt_forbids_figures_and_actions() -> None:
    """The compliance rules travel with every message."""
    assert "never a value, profit, loss or result figure" in chat_module.SYSTEM_PROMPT
    assert "never trade" in chat_module.SYSTEM_PROMPT


@pytest.mark.parametrize(
    ("cause", "shortfall"),
    [
        (SignerError("send failed: execution reverted: insufficient balance"), True),
        # a node's own capitalisation
        (SignerError("send failed: Insufficient Funds for gas * price"), True),
        # OpenZeppelin's ERC-20 revert, what a USDC-paid chat mech's top-up hits
        (
            SignerError(
                "send failed: execution reverted: ERC20: transfer amount exceeds balance"
            ),
            True,
        ),
        (SignerError("send failed"), False),
        (SignerError("rule 'over-cap': past the cap"), False),
    ],
)
def test_only_a_shortfall_is_a_top_up_the_wallet_cannot_pay(
    cause: Exception, shortfall: bool
) -> None:
    """402 is for a balance too small, never a cap refusal or an RPC failure."""
    refused = not_bought(cause, "x", posted=True, note="")
    assert isinstance(refused, MechTopUpShortfall) is shortfall


def test_openzeppelin_5_s_raw_shortfall_revert_is_a_shortfall() -> None:
    """web3 raises ERC20InsufficientBalance by its selector, as the signer words it."""
    data = "0xE450D38C" + "00" * 96
    revert = ContractCustomError(data, data=data)
    error = SignerError(send_failure(revert, knows_hash=None))
    error.__cause__ = revert
    assert str(error).startswith("send failed: execution reverted: 0xE450D38C")
    assert isinstance(not_bought(error, "x", posted=True, note=""), MechTopUpShortfall)


def test_a_shortfall_named_only_by_the_cause_is_found() -> None:
    """The node's words sit under Connect's fixed SEND_FAILED."""
    error = SignerError("send failed")
    error.__cause__ = ValueError(
        {"message": "insufficient funds for gas * price + value"}
    )
    assert isinstance(not_bought(error, "x", posted=True, note=""), MechTopUpShortfall)


def test_an_answer_without_an_action_drops_the_held_proposal(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """A later "yes" answers the newest question, never a stale proposal."""
    fake_mech.answers += [
        answer("Ok.", {"type": "minutes_per_run", "minutes": 1}),
        answer("It is sunny."),
    ]
    say(client, "one minute")
    say(client, "weather?", "c2")
    reply = say(client, "yes", "c3").json()["reply"]["text"]
    assert reply == chat_module.NOTHING_HELD
    assert len(fake_mech.requests) == 2
    assert client.get("/settings").json()["minutes_per_run"] == 15


def test_a_newer_proposal_replaces_the_older_one(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """The confirm applies what was asked last."""
    fake_mech.answers += [
        answer("Ok.", {"type": "minutes_per_run", "minutes": 1}),
        answer("Ok.", {"type": "minutes_per_run", "minutes": 40}),
    ]
    say(client, "one minute")
    say(client, "no, forty", "c2")
    say(client, "yes", "c3")
    assert client.get("/settings").json()["minutes_per_run"] == 40


def test_a_newer_question_whose_answer_fails_retires_the_older_proposal(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """The user overrode the older proposal, so a later yes cannot apply it."""
    fake_mech.answers += [
        answer("Ok.", {"type": "minutes_per_run", "minutes": 1}),
        MechNotSent("no route"),
    ]
    say(client, "one minute")
    assert say(client, "no wait, make it 40", "c2").status_code == 502
    assert say(client, "yes", "c3").json()["reply"]["text"] == chat_module.NOTHING_HELD
    assert client.get("/settings").json()["minutes_per_run"] == 15


def test_an_unexpected_error_in_time_is_logged_and_answered_in_fixed_words(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Not ChatFailed: a 502 in FAILED's words, its cause in the log, the chat freed."""

    def broken(state: t.Any, text: str) -> t.NoReturn:
        raise RuntimeError("raw library words")

    monkeypatch.setattr(chat_module, "ask", broken)
    response = say(client, "hi")
    assert (response.status_code, response.json()) == (502, {"error": FAILED.words})
    (record,) = [r for r in caplog.records if "chat for c1 failed" in r.getMessage()]
    assert record.levelname == "ERROR"
    assert "RuntimeError" in record.getMessage()
    agent = client.app.state.chat  # type: ignore[attr-defined]
    assert agent.begin()
    agent.end()


class CountingAgent:
    """A chat agent that counts its releases."""

    def __init__(self) -> None:
        """Initialize."""
        self.ends = 0

    def end(self) -> None:
        """Count one release."""
        self.ends += 1


def test_work_done_in_the_tick_the_bound_passes_frees_the_chat_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The route frees it, and the done-callback queued behind it frees nothing."""
    agent = CountingAgent()
    task: list[asyncio.Future] = []

    def pending_future(coroutine: t.Any) -> asyncio.Future:
        coroutine.close()
        task.append(asyncio.get_running_loop().create_future())
        return task[0]

    async def done_as_it_times_out(awaitable: t.Any, timeout: float) -> t.NoReturn:
        task[0].set_result("ok")  # its done-callbacks are queued, not yet run
        raise asyncio.TimeoutError

    monkeypatch.setattr(chat_routes.asyncio, "ensure_future", pending_future)
    monkeypatch.setattr(chat_routes.asyncio, "wait_for", done_as_it_times_out)

    async def turn() -> None:
        bounded = chat_routes._Bounded(  # pylint: disable=protected-access
            t.cast(ChatAgent, agent), "c1"
        )
        with pytest.raises(chat_module.ChatFailed):
            await bounded(lambda: "ok")
        for _ in range(3):
            await asyncio.sleep(0)  # let the queued done-callback run

    asyncio.run(turn())
    assert agent.ends == 1


def test_a_late_failure_is_logged_and_frees_the_chat_only_then(
    client: TestClient,
    fake_mech: FakeMech,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Busy until the worker ends; what it ended with is logged."""
    monkeypatch.setattr(chat_routes, "CHAT_TIMEOUT_SECONDS", 0.05)
    release = threading.Event()

    def slow_failure() -> dict:
        release.wait(5)
        raise MechNotSent("late refusal")

    fake_mech.answers.append(slow_failure)
    assert say(client, "hi").status_code == 504
    assert say(client, "again", "c2").status_code == 409  # still paying
    release.set()
    agent = client.app.state.chat  # type: ignore[attr-defined]
    wait_until_free(agent)
    (late,) = [r for r in caplog.records if "late chat for c1 failed" in r.getMessage()]
    assert late.levelname == "WARNING"  # a ChatFailed: its words are already fixed


def test_a_request_with_a_bearer_token_is_refused(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """A session's token marks a session, and the chat is Pearl's."""
    response = client.post(
        "/api/v1/chat",
        json={"text": "hi", "client_id": "c1"},
        headers=AUTH,
    )
    assert response.status_code == 403
    assert not fake_mech.requests


def test_the_chat_spends_at_most_its_daily_budget(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """Past the window's messages the chat refuses before paying anything."""
    agent = client.app.state.chat  # type: ignore[attr-defined]
    agent.budget = ChatBudget(CAP, messages=1)
    fake_mech.answers.append(answer("first"))
    assert say(client, "hi").status_code == 200
    refused = say(client, "again", "c2")
    assert (refused.status_code, refused.json()["error"]) == (502, LIMITED.words)
    assert len(fake_mech.requests) == 1


def test_the_chat_stays_busy_until_the_exchange_is_written(
    client: TestClient, fake_mech: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second message meanwhile would read a proposal this answer replaces."""
    state = client.app.state  # type: ignore[attr-defined]
    agent, write = state.chat, state.feed.exchange
    claimed: list[bool] = []

    def exchange(*args: t.Any, **kwargs: t.Any) -> t.Any:
        claimed.append(agent.begin())
        if claimed[-1]:
            agent.end()
        return write(*args, **kwargs)

    monkeypatch.setattr(state.feed, "exchange", exchange)
    fake_mech.answers.append(answer("hi"))
    assert say(client, "hi").status_code == 200
    assert claimed == [False]
    assert agent.begin()
    agent.end()


def test_a_spent_top_up_budget_answers_the_daily_limit(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """A retry would use another of the day's messages and fail the same way."""
    refused = MechRefused("the mech asked for a top-up (HTTP 402), which failed")
    refused.__cause__ = TopUpBudgetSpent("the chat's top-up budget for today is spent")
    fake_mech.answers.append(refused)
    response = say(client, "hi")
    assert (response.status_code, response.json()["error"]) == (502, LIMITED.words)


def test_the_default_budget_admits_200_messages_a_window() -> None:
    """The chat's spend bound, written as a literal: no token gates this route."""
    budget = ChatBudget(10, clock=lambda: 0.0)
    assert all(budget.admit() for _ in range(200))
    assert not budget.admit()


def test_the_default_budget_window_is_a_day() -> None:
    """A spend still counts a second before 24 h, and frees at 24 h."""
    now = [0.0]
    budget = ChatBudget(10, messages=1, clock=lambda: now[0])
    assert budget.admit()
    now[0] = 24 * 60 * 60 - 1
    assert not budget.admit()
    now[0] = 24 * 60 * 60
    assert budget.admit()


def test_the_budget_rolls_and_bounds_top_ups() -> None:
    """Messages and top-ups free up only once the window has passed."""
    now = [0.0]
    budget = ChatBudget(10, messages=2, window=100, clock=lambda: now[0])
    assert budget.admit()
    assert budget.admit()
    assert not budget.admit()
    assert budget.top_up(15) is None
    assert budget.top_up(6) is not None
    assert budget.top_up_headroom() == 5
    assert budget.top_up(5) is None  # exactly to the cap is admitted
    assert budget.top_up_headroom() == 0
    assert budget.top_up(1) is not None
    now[0] = 100.0
    assert budget.top_up_headroom() == 20
    assert budget.admit()
    assert budget.top_up(20) is None


def test_an_answer_the_feed_cannot_save_is_503_and_proposes_nothing(
    client: TestClient,
    fake_mech: FakeMech,
    store_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The user never saw it, so its proposal is not held; the paid answer is traceable."""
    fake_mech.answers.append(
        answer("Shall I set one minute?", {"type": "minutes_per_run", "minutes": 1})
    )
    (store_path / FEED_FILE).mkdir()
    assert say(client, "one minute", "c9").status_code == 503
    assert client.app.state.chat.pending is None  # type: ignore[attr-defined]
    assert "chat for c9 answered; its lines were not saved" in caplog.text
    assert "Shall I set" not in caplog.text


def test_a_decline_clears_the_proposal_and_frees_the_chat(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """After "no", a "yes" holds nothing: answered unpaid, and changes nothing."""
    fake_mech.answers += [
        answer("Ok.", {"type": "minutes_per_run", "minutes": 1}),
    ]
    say(client, "one minute")
    say(client, "no", "c2")
    after = say(client, "yes", "c3")
    assert after.status_code == 200
    assert after.json()["reply"]["text"] == chat_module.NOTHING_HELD
    assert len(fake_mech.requests) == 1
    assert client.get("/settings").json()["minutes_per_run"] == 15


def test_the_context_skips_cards_it_cannot_read_and_holds_no_usd(
    client: TestClient, fake_mech: FakeMech, store_path: Path
) -> None:
    """A malformed line in the session's folder is not a 500; history is messages only."""
    lines = [
        {"id": 1, "kind": "event", "title": "no ts", "fields": []},
        {"id": 2, "kind": "event", "ts": 10**20, "title": "far", "fields": []},
        {"id": 3, "kind": "event", "ts": 1, "title": "odd", "fields": ["x"]},
        {"id": 4, "kind": "event", "ts": True, "title": "bool", "fields": []},
        {"id": 5, "kind": "event", "ts": 1, "title": "bad", "fields": "x"},
        {"id": 7, "kind": "event", "ts": 1, "title": 7, "fields": []},
        {
            "id": 8,
            "kind": "event",
            "ts": 1,
            "title": "mixed",
            "fields": [{"label": "A", "value": "1"}, {"label": "B", "value": 2}],
        },
        {
            "id": 6,
            "kind": "message",
            "role": "user",
            "text": "earlier",
            "client_id": "c0",
        },
    ]
    (store_path / FEED_FILE).write_text(
        "".join(json.dumps(line) + "\n" for line in lines)
    )
    fake_mech.answers.append(answer("ok"))
    assert say(client, "hi").status_code == 200
    messages = json.loads(fake_mech.requests[0]["prompt"])
    context = json.loads(messages[0]["content"].split("Context:\n", 1)[1])
    assert [card["card"] for card in context["feed"]] == ["odd", "mixed"]
    assert context["feed"][0]["fields"] == {}
    assert context["feed"][1]["fields"] == {"A": "1"}
    assert "earlier_messages" not in context  # read, so said only when it is not
    assert "agent_wallet_usd" not in context
    assert [m["content"] for m in messages[1:]] == ["earlier", "hi"]


def test_a_record_it_cannot_read_is_unavailable_not_empty(
    client: TestClient, fake_mech: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreadable feed or log is said to be so: the model must not read "nothing"."""
    state = client.app.state  # type: ignore[attr-defined]
    monkeypatch.setattr(state.feed, "recent", lambda limit, kind: None)
    monkeypatch.setattr(state.activity, "recent_actions", lambda exclude_tool: None)
    fake_mech.answers.append(answer("ok"))
    assert say(client, "what did you do?").status_code == 200
    messages = json.loads(fake_mech.requests[0]["prompt"])
    context = json.loads(messages[0]["content"].split("Context:\n", 1)[1])
    assert context["feed"] == chat_module.UNREADABLE
    assert context["other_activity"] == chat_module.UNREADABLE
    assert context["earlier_messages"] == chat_module.UNREADABLE
    assert [m["content"] for m in messages[1:]] == ["what did you do?"]


def test_only_the_newest_cards_reach_the_context(
    client: TestClient, fake_mech: FakeMech, store_path: Path
) -> None:
    """Each prompt is paid: at most MAX_FEED_CARDS cards, the newest kept."""
    cap = chat_module.MAX_FEED_CARDS
    lines = [
        {"id": n, "ts": 1, "kind": "event", "title": f"card {n}", "fields": []}
        for n in range(1, cap + 2)
    ]
    (store_path / FEED_FILE).write_text(
        "".join(json.dumps(line) + "\n" for line in lines)
    )
    fake_mech.answers.append(answer("ok"))
    assert say(client, "hi").status_code == 200
    messages = json.loads(fake_mech.requests[0]["prompt"])
    context = json.loads(messages[0]["content"].split("Context:\n", 1)[1])
    titles = [card["card"] for card in context["feed"]]
    assert len(titles) == cap
    assert "card 1" not in titles
    assert f"card {cap + 1}" in titles


def test_a_reported_card_reaches_the_context_whole(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """Its fields by label, beside the chain and the Transactions figure."""
    state = client.app.state  # type: ignore[attr-defined]
    state.feed.count.seed(lambda: 4, floor=lambda: Counted(0, 0))
    assert client.post("/feed-event", json=report(), headers=AUTH).status_code == 200
    fake_mech.answers.append(answer("ok"))
    say(client, "hi")
    messages = json.loads(fake_mech.requests[0]["prompt"])
    context = json.loads(messages[0]["content"].split("Context:\n", 1)[1])
    (card,) = context["feed"]
    assert card["card"] == "Bought a Stock Token"
    assert card["fields"] == {"Token": "TSLA", "Amount": "10.00 USDG"}  # nosec B105
    assert (context["chain"], context["transactions"]) == ("testchain", 5)


@pytest.mark.parametrize(
    ("text", "client_id", "status"),
    [
        ("x" * chat_routes.MAX_MESSAGE_CHARS, "c" * 200, 200),
        ("x" * (chat_routes.MAX_MESSAGE_CHARS + 1), "c1", 422),
        ("hi", "c" * 201, 422),
        ("", "c1", 422),  # an empty message would be a paid request
        ("hi", "", 422),  # an empty id ties the feed lines to no message
    ],
)
def test_a_message_or_client_id_past_its_limit_is_refused_unpaid(
    client: TestClient, fake_mech: FakeMech, text: str, client_id: str, status: int
) -> None:
    """Each message is a paid request: one character past a limit never reaches the mech."""
    fake_mech.answers.append(answer("ok"))
    assert say(client, text, client_id).status_code == status
    assert len(fake_mech.requests) == (status == 200)


def test_an_unusable_answer_is_logged_with_its_request(
    client: TestClient, fake_mech: FakeMech, caplog: pytest.LogCaptureFixture
) -> None:
    """What the user paid for stays traceable."""
    fake_mech.answers.append({"pending_request_ids": ["r1"], "chat_error": "bad"})
    say(client, "hi")
    assert "pending ['r1']" in caplog.text
    assert "bad" in caplog.text


def test_a_late_unexpected_error_is_logged_with_its_cause(
    client: TestClient,
    fake_mech: FakeMech,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Not ChatFailed: an error-level line that says where it was raised."""
    monkeypatch.setattr(chat_routes, "CHAT_TIMEOUT_SECONDS", 0.05)
    release = threading.Event()

    def broken() -> dict:
        release.wait(5)
        raise RuntimeError("bug")

    fake_mech.answers.append(broken)
    monkeypatch.setattr(chat_module, "ask", lambda state, text: fake_mech(text, "chat"))
    assert say(client, "hi").status_code == 504
    release.set()
    agent = client.app.state.chat  # type: ignore[attr-defined]
    wait_until_free(agent)
    assert any(
        r.levelname == "ERROR" and "RuntimeError" in r.getMessage()
        for r in caplog.records
    )


@pytest.mark.parametrize(("chars", "status"), [(300, 200), (301, 422)])
def test_a_reason_is_held_to_a_field_value_s_limit(
    client: TestClient, chars: int, status: int
) -> None:
    """A Reason longer than any other field would pass Pearl a card it can't show."""
    body = report(failed=True, reason="r" * chars)
    assert client.post("/feed-event", json=body, headers=AUTH).status_code == status


@pytest.mark.parametrize(
    "body",
    [
        {"reason": "reverted"},
        {"failed": False, "reason": "x"},
        {"failed": True, "reason": "  "},
        {"failed": True},
    ],
)
def test_a_reason_and_failed_come_together(client: TestClient, body: dict) -> None:
    """A reason belongs to a failed card alone, and a failed card needs one: else 422."""
    response = client.post("/feed-event", json=report(**body), headers=AUTH)
    assert response.status_code == 422


def test_a_confirm_past_the_bound_is_not_held_again(
    client: TestClient, fake_mech: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A slow confirm says it may still act, holds nothing, and the next "yes" holds nothing."""
    fake_mech.answers.append(answer("Ok.", {"type": "minutes_per_run", "minutes": 3}))
    say(client, "three minutes")
    monkeypatch.setattr(chat_routes, "CHAT_TIMEOUT_SECONDS", 0.05)
    release = threading.Event()
    real = chat_module.change_minutes_per_run

    def slow(state: t.Any, minutes: int) -> None:
        release.wait(5)
        real(state, minutes)

    monkeypatch.setattr(chat_module, "change_minutes_per_run", slow)
    response = say(client, "yes", "c2")
    assert response.status_code == 503
    assert response.json() == {"error": chat_module.STILL_ACTING.words, "launch": None}
    agent = client.app.state.chat  # type: ignore[attr-defined]
    assert agent.pending is None
    release.set()
    wait_until_free(agent)
    monkeypatch.setattr(chat_routes, "CHAT_TIMEOUT_SECONDS", 55.0)
    assert say(client, "yes", "c3").json()["reply"]["text"] == chat_module.NOTHING_HELD


def test_a_confirmed_action_the_feed_cannot_save_still_says_it_was_done(
    client: TestClient,
    fake_mech: FakeMech,
    monkeypatch: pytest.MonkeyPatch,
    store_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The hand-off happened: its launch reaches Pearl and the miss is logged."""
    monkeypatch.setattr(
        workspace_module.Workspace, "open_session", lambda self, harness, **kw: harness
    )
    fake_mech.answers.append(
        answer("Ok.", {"type": "open_session", "prompt": "Buy 10 USDG of TSLA"})
    )
    say(client, "buy")
    (store_path / FEED_FILE).rename(store_path / "feed.saved")
    (store_path / FEED_FILE).mkdir()
    response = say(client, "yes", "c2")
    assert response.status_code == 503
    assert response.json()["error"] == chat_routes.APPLIED_UNSAVED.words
    assert response.json()["launch"]["launched"] is True
    assert "chat for c2 acted: launched=True, harness=" in caplog.text
    assert "TSLA" not in caplog.text  # neither the reply nor the user's request


def test_a_handoff_that_opened_nothing_and_was_not_saved_says_nothing_opened(
    client: TestClient,
    fake_mech: FakeMech,
    monkeypatch: pytest.MonkeyPatch,
    store_path: Path,
) -> None:
    """A confirmed hand-off that failed is never answered as done when unsaved."""

    def unusable(self: object, harness: str, **kw: object) -> str:
        raise HarnessUnusable("no harness", message="No tool.")

    monkeypatch.setattr(workspace_module.Workspace, "open_session", unusable)
    fake_mech.answers.append(
        answer("Ok.", {"type": "open_session", "prompt": "Buy 10 USDG of TSLA"})
    )
    say(client, "buy")
    (store_path / FEED_FILE).rename(store_path / "feed.saved")
    (store_path / FEED_FILE).mkdir()
    response = say(client, "yes", "c2")
    assert response.status_code == 503
    assert response.json()["error"] == chat_routes.NOT_OPENED_UNSAVED.words
    assert response.json()["launch"]["launched"] is False


def test_a_decline_the_feed_cannot_save_says_it_was_cancelled(
    client: TestClient, fake_mech: FakeMech, store_path: Path
) -> None:
    """The proposal is already dropped, so the answer never asks for a paid retry."""
    fake_mech.answers.append(answer("Ok.", {"type": "minutes_per_run", "minutes": 1}))
    say(client, "one minute")
    (store_path / FEED_FILE).rename(store_path / "feed.saved")
    (store_path / FEED_FILE).mkdir()
    response = say(client, "no", "c2")
    assert (response.status_code, response.json()) == (
        503,
        {"error": chat_routes.DECLINED_UNSAVED.words},
    )
    assert len(fake_mech.requests) == 1


def test_every_chat_failure_has_a_status() -> None:
    """A failure missing from STATUSES would turn its fixed words into a bare 500."""
    failures = {
        value
        for module in (chat_module, chat_routes)
        for value in vars(module).values()
        if isinstance(value, chat_module.ChatFailure)
    }
    assert failures == set(chat_routes.STATUSES)


def test_a_card_with_a_non_string_label_is_read_without_it(
    client: TestClient, fake_mech: FakeMech, store_path: Path
) -> None:
    """A label the session made a list is dropped, not a 500."""
    line = {
        "id": 1,
        "kind": "event",
        "ts": 1,
        "title": "x",
        "fields": [{"label": [1], "value": "v"}],
    }
    (store_path / FEED_FILE).write_text(json.dumps(line) + "\n")
    fake_mech.answers.append(answer("ok"))
    assert say(client, "hi").status_code == 200
    messages = json.loads(fake_mech.requests[0]["prompt"])
    context = json.loads(messages[0]["content"].split("Context:\n", 1)[1])
    assert context["feed"][0]["fields"] == {}


def test_a_hand_off_that_cannot_start_answers_a_whole_launch(
    client: TestClient, fake_mech: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every launch field is there for Pearl's alert, in fixed words."""
    monkeypatch.setattr(workspace_module.Workspace, "ensure", lambda self: False)
    fake_mech.answers.append(answer("Ok.", {"type": "open_session", "prompt": "go"}))
    say(client, "go")
    launch = say(client, "yes", "c2").json()["reply"]["launch"]
    assert launch == {
        "launched": False,
        "harness": "claude_code_cli",
        "requested": "claude_code_cli",
        "reason": "not_opened",
        "error": "Could not open a coding tool on this agent right now.",
        "session_id": launch["session_id"],
    }
    # minted before the launch raised, so the failed hand-off still carries one
    assert valid_session_id(launch["session_id"])


def test_one_minute_reads_as_one() -> None:
    """The label the setting card and the reply share."""
    assert pearl_actions.minutes_label(1) == "1 minute"
    assert pearl_actions.minutes_label(0) == "0 minutes"


def test_a_shortfall_in_a_node_s_structured_error_is_found() -> None:
    """A node's JSON-RPC error dict, under Connect's fixed words, names the shortfall."""
    error = SignerError("send failed")
    error.__cause__ = Web3RPCError(
        "{'code': -32000}",
        rpc_response={"error": {"code": -32000, "message": "x"}},
    )
    error.__cause__.args = (
        {"code": -32000, "message": "insufficient funds for gas * price + value"},
    )
    assert isinstance(not_bought(error, "x", posted=True, note=""), MechTopUpShortfall)


def test_a_top_up_the_rpc_refused_for_funds_stays_a_shortfall(
    test_signer: Signer, fake_w3: FakeW3
) -> None:
    """A definite rejection is not a deposit that may have landed."""
    fake_w3.eth.fail_broadcast = True  # the fake's definite rejection
    payee = "0x" + "aa" * 20
    with pytest.raises(SignerError) as refused:
        test_signer.send("testchain", payee, value=1, intent=pay(payee, 1))
    wrapped = Exception("Safe transaction failed")  # mech-client's executor's wrap
    wrapped.__cause__ = refused.value
    error = top_up_failure(wrapped)
    assert error is refused.value
    assert isinstance(not_bought(error, "x", posted=True, note=""), MechTopUpShortfall)


@pytest.mark.parametrize(
    "title",
    [
        "Opened a position",
        "Closed a position",
        "Redeemed a position",
        "Bought a Stock Token",
        "Sold a Stock Token",
    ],
)
def test_each_trade_title_is_taken(client: TestClient, title: str) -> None:
    """Every card a skill writes is one the route accepts."""
    response = client.post(
        "/feed-event", json=report(action_id=title, title=title), headers=AUTH
    )
    assert response.json() == {"written": True}


def slow_context(monkeypatch: pytest.MonkeyPatch, seconds: float) -> None:
    """Make building the chat's context take exactly `seconds` on the chat's clock."""
    now = [0.0]
    stepped = types.SimpleNamespace(monotonic=lambda: now[0], time=time.time)
    monkeypatch.setattr(chat_module, "time", stepped)
    context = chat_module.chat_context

    def slow(state: t.Any) -> dict:
        now[0] += seconds
        return context(state)

    monkeypatch.setattr(chat_module, "chat_context", slow)


def test_the_chat_waits_for_its_mech_inside_the_route_s_bound(
    client: TestClient, fake_mech: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mech gets only what the turn has left, so a slow turn ends before the route gives up."""
    slow_context(monkeypatch, 15.0)
    fake_mech.answers.append(answer("ok"))
    say(client, "hi")
    assert fake_mech.requests[0]["timeout"] == chat_module.CHAT_TURN_SECONDS - 15.0
    assert chat_module.CHAT_TURN_SECONDS < chat_routes.CHAT_TIMEOUT_SECONDS
    assert (
        chat_routes.CHAT_TIMEOUT_SECONDS
        < chat_routes.MIDDLEWARE_CHAT_TIMEOUT_SECONDS
        == 60
    )


@pytest.mark.parametrize(
    ("prompt", "proposed"),
    [
        ("  fix the tests  ", "fix the tests"),
        ("x" * MAX_PROMPT_CHARS, "x" * MAX_PROMPT_CHARS),
        # the limit is measured on what is typed, the padding stripped first
        ("  " + "x" * MAX_PROMPT_CHARS + "\n", "x" * MAX_PROMPT_CHARS),
        ("x" * (MAX_PROMPT_CHARS + 1), None),  # never cut where the user can't see
        ("   ", None),
    ],
    ids=["stripped", "at-the-limit", "padded-at-the-limit", "over-the-limit", "blank"],
)
def test_a_hand_off_request_is_the_one_a_session_would_type(
    prompt: str, proposed: str | None
) -> None:
    """The proposal goes through workspace.typed_prompt, as POST /session does."""
    reply = parse_completion(
        json.dumps(
            {"reply": "Ok", "action": {"type": "open_session", "prompt": prompt}}
        )
    )
    assert reply.proposal == (proposed and SessionProposal(proposed))


def test_an_unusable_action_is_logged_without_the_model_s_text(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The user's "yes" would otherwise go nowhere with no trace; the model's values stay out."""
    secret = "s3cr3t" * 500
    for action in (
        {"type": "minutes_per_run", "minutes": secret},
        {"type": "open_session", "prompt": secret},
        {"type": secret},
    ):
        parse_completion(json.dumps({"reply": "Ok", "action": action}))
    assert "unusable minutes per run (a str)" in caplog.text
    assert "a session with an unusable prompt" in caplog.text
    assert "unknown action (a str)" in caplog.text
    assert "s3cr3t" not in caplog.text


@pytest.mark.parametrize(
    "action",
    [{"type": "minutes_per_run", "minutes": -1}, {"type": "transfer"}, "set it"],
    ids=["bad-minutes", "unknown-type", "not-an-object"],
)
def test_a_reply_whose_action_was_dropped_asks_for_nothing(action: t.Any) -> None:
    """With no held proposal, "yes" to "Shall I set it to 40?" would be a new paid question."""
    reply = parse_completion(
        json.dumps({"reply": "Shall I set minutes per run to 40?", "action": action})
    )
    assert reply.proposal is None
    assert reply.text.endswith(NOT_PROPOSED)


def test_a_reply_without_an_action_is_shown_as_written() -> None:
    """No action, or a null one, is a plain answer: nothing is appended."""
    for answer in ({"reply": "Hi."}, {"reply": "Hi.", "action": None}):
        assert parse_completion(json.dumps(answer)) == Parsed("Hi.")


def test_prose_after_the_json_answer_is_ignored() -> None:
    """Models often add a closing line; the object is still the answer, action included."""
    completion = (
        json.dumps(
            {"reply": "Ok", "action": {"type": "minutes_per_run", "minutes": 40}}
        )
        + "\n\nLet me know if you need anything else!"
    )
    assert parse_completion(completion) == Parsed("Ok", MinutesProposal(40))


def test_the_wallet_context_holds_amounts_only(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """Held tokens with their amounts; nothing at zero, and never a USD value."""
    valuer = client.app.state.valuer  # type: ignore[attr-defined]
    valuer._holdings = [  # pylint: disable=protected-access
        Holding("base", "USDC", Decimal("12.50")),
        Holding("base", "ETH", Decimal(0)),
        Holding("base", "DAI", Decimal("100.00")),  # never "1E+2"
    ]
    valuer._holdings_at = time.monotonic()  # pylint: disable=protected-access
    fake_mech.answers.append(answer("ok"))
    say(client, "what's in my wallet?")
    messages = json.loads(fake_mech.requests[0]["prompt"])
    context = json.loads(messages[0]["content"].split("Context:\n", 1)[1])
    held = {"chain": "base", "token": "USDC", "amount": "12.5"}  # nosec B105
    whole = {"chain": "base", "token": "DAI", "amount": "100"}  # nosec B105
    assert context["wallet"] == [held, whole]


def test_a_wallet_never_read_reaches_the_context_as_unreadable(
    client: TestClient, fake_mech: FakeMech
) -> None:
    """Unread is not empty: the model must not tell the user they hold nothing."""
    assert client.app.state.valuer.holdings() is None  # type: ignore[attr-defined]
    fake_mech.answers.append(answer("ok"))
    say(client, "what's in my wallet?")
    messages = json.loads(fake_mech.requests[0]["prompt"])
    context = json.loads(messages[0]["content"].split("Context:\n", 1)[1])
    assert context["wallet"] == chat_module.UNREADABLE


@pytest.mark.parametrize(
    ("age", "readable"),
    [
        (chat_module.WALLET_MAX_AGE_SECONDS - 1, True),
        (chat_module.WALLET_MAX_AGE_SECONDS + 1, False),
    ],
)
def test_balances_older_than_the_max_age_reach_the_context_as_unreadable(
    client: TestClient, fake_mech: FakeMech, age: float, readable: bool
) -> None:
    """A wallet whose refreshes keep failing is not stated as current."""
    valuer = client.app.state.valuer  # type: ignore[attr-defined]
    valuer._holdings = [  # pylint: disable=protected-access
        Holding("base", "USDC", Decimal("12.50"))
    ]
    valuer._holdings_at = time.monotonic() - age  # pylint: disable=protected-access
    fake_mech.answers.append(answer("ok"))
    say(client, "what's in my wallet?")
    messages = json.loads(fake_mech.requests[0]["prompt"])
    context = json.loads(messages[0]["content"].split("Context:\n", 1)[1])
    assert (context["wallet"] != chat_module.UNREADABLE) is readable


def test_the_context_says_when_now_is_in_the_feed_s_time_format(
    client: TestClient, fake_mech: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Answering what was done today needs today, written as the cards' times are."""
    monkeypatch.setattr(chat_module.time, "time", lambda: 86_400.5)
    fake_mech.answers.append(answer("ok"))
    say(client, "what did you do today?")
    messages = json.loads(fake_mech.requests[0]["prompt"])
    context = json.loads(messages[0]["content"].split("Context:\n", 1)[1])
    assert context["now"] == chat_module.chat_time(86_400) == "1970-01-02 00:00 UTC"


def test_only_the_newest_messages_are_history() -> None:
    """At most MAX_HISTORY_MESSAGES, the newest kept."""
    history = [
        Message(USER_ROLE, str(n)) for n in range(chat_module.MAX_HISTORY_MESSAGES + 3)
    ]
    messages = json.loads(build_prompt({}, history, "now"))
    kept = [m["content"] for m in messages[1:-1]]
    assert len(kept) == chat_module.MAX_HISTORY_MESSAGES
    assert kept[-1] == str(chat_module.MAX_HISTORY_MESSAGES + 2)


def test_a_confirm_that_fails_in_time_keeps_its_own_failure(
    client: TestClient, fake_mech: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a confirm past the bound may still act: any other failure is said as it is."""
    fake_mech.answers.append(answer("Ok.", {"type": "minutes_per_run", "minutes": 3}))
    say(client, "three minutes")

    def refused(state: t.Any, proposal: t.Any) -> t.Any:
        raise chat_module.ChatFailed(chat_module.UNAVAILABLE)

    monkeypatch.setattr(chat_module, "carry_out", refused)
    response = say(client, "yes", "c2")
    assert response.status_code == 502
    assert response.json() == {"error": chat_module.UNAVAILABLE.words}


def test_a_late_confirm_is_logged_as_done(
    client: TestClient,
    fake_mech: FakeMech,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The log is the only record that a confirm past the bound applied."""
    caplog.set_level(logging.INFO, logger="agent")
    fake_mech.answers.append(answer("Ok.", {"type": "minutes_per_run", "minutes": 4}))
    say(client, "four")
    monkeypatch.setattr(chat_routes, "CHAT_TIMEOUT_SECONDS", 0.05)
    release = threading.Event()
    real = chat_module.change_minutes_per_run

    def slow(state: t.Any, minutes: int) -> None:
        release.wait(5)
        real(state, minutes)

    monkeypatch.setattr(chat_module, "change_minutes_per_run", slow)
    assert say(client, "yes", "c2").status_code == 503
    release.set()
    agent = client.app.state.chat  # type: ignore[attr-defined]
    wait_until_free(agent)
    assert "late chat for c2 finished: acted" in caplog.text
    assert "minutes per run updated: 4" in caplog.text  # where the change is made
    assert any(
        r.levelno == logging.WARNING and "finished: acted" in r.getMessage()
        for r in caplog.records
    )


def test_work_that_ends_as_the_bound_passes_frees_the_chat_at_once(
    client: TestClient, fake_mech: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its done-callback ran before the timeout was seen: the route frees the chat."""

    async def finished_then_timed_out(awaitable: t.Any, timeout: float) -> t.Any:
        await awaitable
        raise asyncio.TimeoutError

    monkeypatch.setattr(chat_routes.asyncio, "wait_for", finished_then_timed_out)
    fake_mech.answers.append(answer("ok"))
    assert say(client, "hi").status_code == 504
    agent = client.app.state.chat  # type: ignore[attr-defined]
    assert agent.begin()
    agent.end()


def test_a_cancelled_late_turn_logs_nothing(caplog: pytest.LogCaptureFixture) -> None:
    """A worker cancelled at shutdown has no outcome to report."""
    future: asyncio.Future = asyncio.new_event_loop().create_future()
    future.cancel()
    bounded = chat_routes._Bounded(  # pylint: disable=protected-access
        t.cast(ChatAgent, None), "c1"
    )
    bounded._log_late(future)  # pylint: disable=protected-access
    assert "late chat" not in caplog.text


def test_a_late_turn_whose_log_fails_still_frees_the_chat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Else every later message is answered busy until a restart."""
    ended: list[bool] = []
    agent = t.cast(t.Any, type("Agent", (), {"end": lambda self: ended.append(True)})())
    run = chat_routes._Bounded(agent, "c1")  # pylint: disable=protected-access

    def broken(self: t.Any, done: t.Any) -> None:
        raise RuntimeError("log failed")

    monkeypatch.setattr(
        chat_routes._Bounded, "_log_late", broken
    )  # pylint: disable=protected-access
    with pytest.raises(RuntimeError):
        run.release(t.cast(t.Any, object()))
    assert ended == [True]


@pytest.mark.parametrize(
    "spent",
    [
        chat_module.CHAT_TURN_SECONDS,
        chat_module.CHAT_TURN_SECONDS - chat_module.MIN_MECH_SECONDS + 1.0,
    ],
    ids=["none-left", "below-floor"],
)
def test_a_turn_with_no_time_left_sends_nothing(
    client: TestClient,
    fake_mech: FakeMech,
    monkeypatch: pytest.MonkeyPatch,
    spent: float,
) -> None:
    """Too little of the turn left, nothing is paid for an answer it could not show."""
    slow_context(monkeypatch, spent)
    response = say(client, "hi")
    assert response.status_code == 504
    assert fake_mech.requests == []


@pytest.mark.parametrize("above", [1.0, 0.0], ids=["above-floor", "at-floor"])
def test_a_turn_at_or_above_the_floor_is_sent_with_what_is_left(
    client: TestClient,
    fake_mech: FakeMech,
    monkeypatch: pytest.MonkeyPatch,
    above: float,
) -> None:
    """The floor rides along as min_wait, so the mech's own reads cannot spend past it."""
    slow_context(
        monkeypatch,
        chat_module.CHAT_TURN_SECONDS - chat_module.MIN_MECH_SECONDS - above,
    )
    fake_mech.answers.append(answer("hello"))
    response = say(client, "hi")
    assert response.status_code == 200
    [request] = fake_mech.requests
    assert request["timeout"] == chat_module.MIN_MECH_SECONDS + above
    assert request["min_wait"] == chat_module.MIN_MECH_SECONDS
