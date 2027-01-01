# -*- coding: utf-8 -*-
# ------------------------------------------------------------------------------
#
#   Copyright 2026-2027 Valory AG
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

"""Tests for POST /v1/chat/completions and GET /v1/models."""

import asyncio
import json
import threading
import time
import typing as t
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient
from mech_client import NonceRefused, PaymentType, RULE_NONCE_GAP

from connect import mech_budget
from connect.activity import ActivityLog
from connect.chat import ChatMech
from connect.config import AppConfig, ChainConfig
from connect.idempotency import COMPLETION_ID_PREFIX, MechLedgers, ReplayMap
from connect.mech_types import (
    CHAT_PROMPT_MAX_BYTES,
    MechAnswerUnknown,
    MechDeliveryFailed,
    MechDepositUnknown,
    MechError,
    MechNoTimeLeft,
    MechNotSent,
    MechNotSentFinal,
    MechRefused,
    MechSpendUncertain,
    MechTopUpShortfall,
    delivery_failure,
    nothing_to_replay,
    over_cap,
    refusal,
)
from connect.server import completions
from connect.server.auth import GrantRefused, TokenGrant
from connect.server.completions import (
    ChatModel,
    ChatModels,
    CompletionError,
    CompletionRunner,
    MAX_COMPLETION_TIMEOUT,
    SETTLED_GRACE_SECONDS,
)
from connect.settings import CHAT_MECHS
from connect.signer import Signer
from connect.signer_errors import SignerError, TopUpBudgetSpent
from connect.tokens import WELL_KNOWN_TOKENS, usd_stablecoin_decimals

from tests.conftest import SESSION_ID, TOKEN_EXPIRES_AT, audit_entries

TOKEN = "completions-token"  # nosec B105
MECH = "0x" + "ab" * 20
CAP = 5_000
MESSAGES = [{"role": "user", "content": "hello"}]
NOT_CHARGED = "connect_not_charged"
POSSIBLY = "connect_possibly_charged"
# a request posted and answered 503 throughout: mech-client's nonce gap
GAP = refusal(NonceRefused(RULE_NONCE_GAP, "503 through every resend"), "")


class FakeMech:
    """Stands in for `MechService.request`: records each call, answers a script."""

    def __init__(self) -> None:
        """Answer a delivered completion by default."""
        self.calls: list[dict] = []
        self.answer: t.Any = {
            "request_ids": ["0xreq"],
            "payment": 42,
            "mech": MECH,
            "completion": "hi there",
            "usage": {"prompt_tokens": 3, "completion_tokens": 2},
        }

    def request(self, prompt: str, tool: str, **kwargs: t.Any) -> dict:
        """Record the call; raise or return the scripted answer."""
        self.calls.append({"prompt": prompt, "tool": tool, **kwargs})
        if isinstance(self.answer, Exception):
            raise self.answer
        return dict(self.answer)


@pytest.fixture(name="fake")
def fake_fixture() -> FakeMech:
    """Return the scripted mech."""
    return FakeMech()


@pytest.fixture(name="served")
def served_fixture(
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    make_app: t.Callable,
    fake: FakeMech,
) -> t.Any:
    """Return the app, its chat model on the test chain, its mech the fake."""
    app = make_app(test_signer, app_config, activity, token=TOKEN)
    app.state.chat_models = ChatModels(
        {"chat@testchain": ChatModel("testchain", MECH, CAP)}, "chat@testchain"
    )
    app.state.mech.request = fake.request
    return app


@pytest.fixture(name="client")
def client_fixture(served: t.Any) -> TestClient:
    """Return a client of the app."""
    return TestClient(served, base_url="http://127.0.0.1:8716")


def headers(token: str = TOKEN, **extra: str) -> dict:
    """Return the bearer header, with `extra`."""
    return {"Authorization": f"Bearer {token}", **extra}


def post(client: TestClient, body: t.Any = None, **extra: str) -> t.Any:
    """Post a completion request; the default body asks the default model."""
    payload = {"model": "chat", "messages": MESSAGES} if body is None else body
    return client.post("/v1/chat/completions", json=payload, headers=headers(**extra))


def error(response: t.Any) -> dict:
    """Return the OpenAI error object of an answer."""
    return response.json()["error"]


def test_a_completion_is_the_chat_mech_s_answer_in_openai_shape(
    client: TestClient, fake: FakeMech
) -> None:
    """One choice, usage from the mech's counts, and Connect's own block."""
    response = post(client)
    assert response.status_code == 200
    answer = response.json()
    assert answer["object"] == "chat.completion"
    assert answer["model"] == "chat@testchain"
    assert answer["id"].startswith("chatcmpl-")
    assert answer["choices"] == [
        {
            "index": 0,
            "message": {"role": "assistant", "content": "hi there"},
            "finish_reason": "stop",
        }
    ]
    assert answer["usage"] == {
        "prompt_tokens": 3,
        "completion_tokens": 2,
        "total_tokens": 5,
        "cost": None,  # testchain's asset has no USD figure
    }
    assert answer["connect"] == {
        "chain": "testchain",
        "mech": MECH,
        "request_ids": ["0xreq"],
        "payment": 42,
    }
    (call,) = fake.calls
    assert call["prompt"] == json.dumps(MESSAGES)
    assert call["tool"] == "chat"
    assert call["chain"] == "testchain"
    assert call["priority_mech"] == MECH
    assert call["max_payment"] == CAP
    assert call["timeout"] == MAX_COMPLETION_TIMEOUT
    # in the completions' own ledger (`idempotency.MechLedgers`)
    assert call["request_id"] == f"completion:{answer['id'].removeprefix('chatcmpl-')}"
    assert call["top_up_budget"] is not None
    assert call["replay_only"] is False
    assert call["session_id"] is None  # nothing launched


def test_a_completion_logs_under_the_launched_session(
    client: TestClient, served: t.Any, fake: FakeMech
) -> None:
    """The workspace token's calls carry the launch's id; a minted token's do not."""
    served.state.sessions.launched(SESSION_ID)
    assert post(client).status_code == 200
    minted = mint(
        served, scopes=("mech",), max_mech_payment=CAP, max_mech_payment_per_session=CAP
    )
    assert post(client, Authorization=f"Bearer {minted}").status_code == 200
    assert [call["session_id"] for call in fake.calls] == [SESSION_ID, None]


def test_token_counts_are_left_out_unless_the_mech_reported_both(
    client: TestClient, fake: FakeMech
) -> None:
    """No estimate: a missing count leaves the counts out, and `usage` is still there."""
    fake.answer = {**fake.answer, "usage": {"prompt_tokens": 3}}
    assert post(client).json()["usage"] == {"cost": None}


def test_a_delivery_the_flow_did_not_read_is_read_with_mech_client(
    client: TestClient, fake: FakeMech
) -> None:
    """A delivery without Connect's `completion` (a scripted mech's) still answers."""
    fake.answer = {
        "request_ids": ["0xreq"],
        "payment": 1,
        "delivery_results": {
            "0xempty": {"result": {"other": 1}},
            "0xreq": {"result": {"content": "from the delivery"}},
        },
    }
    answer = post(client).json()
    assert answer["choices"][0]["message"]["content"] == "from the delivery"
    assert answer["connect"]["mech"] == MECH  # the model's, when the answer names none


@pytest.mark.parametrize(
    "name", ["chat", "", "chat@testchain", "TESTCHAIN", f"chat@{MECH.upper()}"]
)
def test_a_model_name_selects_the_served_model(
    client: TestClient, fake: FakeMech, name: str
) -> None:
    """The default, the model id, a bare chain name and the mech's address."""
    assert post(client, {"model": name, "messages": MESSAGES}).status_code == 200
    assert fake.calls[0]["chain"] == "testchain"


def test_an_unknown_model_is_a_404_before_payment(
    client: TestClient, fake: FakeMech, store_path: Path
) -> None:
    """An unknown model is OpenAI's model_not_found, naming what is served; audited."""
    response = post(client, {"model": "gpt-5", "messages": MESSAGES})
    assert response.status_code == 404
    assert error(response)["code"] == "model_not_found"
    assert "chat@testchain" in error(response)["message"]
    assert fake.calls == []
    assert audit_entries(store_path)[-1]["rule"] == "model_not_found"


def test_no_default_model_refuses_chat(served: t.Any, client: TestClient) -> None:
    """With no default, `chat` names no model."""
    served.state.chat_models = ChatModels({}, None)
    response = post(client)
    assert response.status_code == 404
    assert "none on this instance" in error(response)["message"]


@pytest.mark.parametrize(
    ("extra", "code", "param"),
    [
        ({"n": 2}, "n-unsupported", "n"),
        ({"tools": [{"type": "function"}]}, "tools-unsupported", "tools"),
        ({"functions": [{"name": "f"}]}, "tools-unsupported", "functions"),
    ],
)
def test_an_unsupported_feature_is_refused_before_payment(  # pylint: disable=too-many-arguments
    client: TestClient,
    fake: FakeMech,
    store_path: Path,
    extra: dict,
    code: str,
    param: str | None,
) -> None:
    """Streaming, several choices and tool calling are 400s; audited."""
    response = post(client, {"model": "chat", "messages": MESSAGES, **extra})
    assert response.status_code == 400
    assert error(response)["type"] == "invalid_request_error"
    assert (error(response)["code"], error(response)["param"]) == (code, param)
    assert "x-should-retry" not in response.headers  # no SDK retries a 400
    assert fake.calls == []
    assert audit_entries(store_path)[-1]["rule"] == code


def test_ignored_parameters_are_accepted(client: TestClient, fake: FakeMech) -> None:
    """Sampling parameters, stream false, n 1 and an empty tools list pass."""
    body = {
        "model": "chat",
        "messages": MESSAGES,
        "temperature": 0.2,
        "max_tokens": 10,
        "stream": False,
        "n": 1,
        "tools": [],
    }
    assert post(client, body).status_code == 200
    assert fake.calls[0]["prompt"] == json.dumps(MESSAGES)


def test_a_prompt_over_the_chat_mech_s_limit_is_refused_before_payment(
    client: TestClient, fake: FakeMech, store_path: Path
) -> None:
    """context_length_exceeded, measured on the JSON Connect would send."""
    filler = "x" * CHAT_PROMPT_MAX_BYTES
    response = post(
        client, {"model": "chat", "messages": [{"role": "user", "content": filler}]}
    )
    assert response.status_code == 400
    assert error(response)["code"] == "context_length_exceeded"
    assert "nothing paid" in error(response)["message"]
    assert fake.calls == []
    assert audit_entries(store_path)[-1]["rule"] == "context_length_exceeded"


def test_a_prompt_at_the_limit_is_sent(client: TestClient, fake: FakeMech) -> None:
    """The limit is inclusive."""
    overhead = len(json.dumps([{"role": "user", "content": ""}]).encode())
    content = "x" * (CHAT_PROMPT_MAX_BYTES - overhead)
    body = {"model": "chat", "messages": [{"role": "user", "content": content}]}
    assert post(client, body).status_code == 200
    assert len(fake.calls[0]["prompt"].encode()) == CHAT_PROMPT_MAX_BYTES


@pytest.mark.parametrize(("char", "width"), [("中", 3), ("😀", 4)])
def test_the_limit_counts_utf_8_bytes_not_escapes(
    client: TestClient, fake: FakeMech, char: str, width: int
) -> None:
    """CJK and emoji text is sent as itself and measured in UTF-8 bytes."""
    overhead = len(json.dumps([{"role": "user", "content": ""}]).encode())
    fits = (CHAT_PROMPT_MAX_BYTES - overhead) // width
    body = {"model": "chat", "messages": [{"role": "user", "content": char * fits}]}
    assert post(client, body).status_code == 200  # escaped, 2-3x over the limit
    sent = fake.calls[0]["prompt"]
    assert char in sent
    assert len(sent.encode()) == overhead + fits * width
    over = [{"role": "user", "content": char * (fits + 1)}]
    response = post(client, {"model": "chat", "messages": over})
    assert error(response)["code"] == "context_length_exceeded"
    assert len(fake.calls) == 1


def test_a_lone_surrogate_is_an_invalid_body(
    client: TestClient, fake: FakeMech, store_path: Path
) -> None:
    """Text that cannot be sent as UTF-8 is refused as the client's, not a 500."""
    response = client.post(
        "/v1/chat/completions",
        content=b'{"model": "chat", "messages": [{"role": "user", "content": "a\\ud800"}]}',
        headers={**headers(), "content-type": "application/json"},
    )
    assert response.status_code == 400
    assert error(response)["code"] == "invalid-body"
    assert fake.calls == []
    assert audit_entries(store_path)[-1]["rule"] == "invalid-body"


IMAGE = [{"type": "image_url", "image_url": {}}]


@pytest.mark.parametrize(
    ("messages", "fragment"),
    [
        ([{"role": "user", "content": IMAGE}], "messages[0]: content"),
        # no role on one message: the content of every message is still checked
        (
            [{"role": "user", "content": "hi"}, {"content": IMAGE}],
            "messages[1]: role",
        ),
        ([{"content": "hi"}], "messages[0]: role"),
        ([{"role": 7, "content": "hi"}], "messages[0]: role"),
        ([{"role": "tool", "content": "42", "tool_call_id": "c"}], "role"),
        (
            [
                {"role": "user", "content": "hi"},
                {"role": "assistant", "content": None, "tool_calls": [{"id": "c"}]},
            ],
            "messages[1]: tool calls",
        ),
        (  # the legacy function call is a tool call too
            [
                {"role": "user", "content": "hi"},
                {"role": "assistant", "content": None, "function_call": {"name": "f"}},
            ],
            "messages[1]: tool calls",
        ),
        ([{"role": "user", "content": [{"type": "text", "text": 3}]}], "content"),
        ([{"role": "user", "content": {"text": "hi"}}], "content"),
    ],
)
def test_a_message_the_chat_tool_cannot_serve_is_refused_before_payment(
    client: TestClient,
    fake: FakeMech,
    store_path: Path,
    messages: list,
    fragment: str,
) -> None:
    """Roles, tool calls and non-text content: a 400, audited, nothing paid."""
    response = post(client, {"model": "chat", "messages": messages})
    assert response.status_code == 400
    assert (error(response)["code"], error(response)["param"]) == (
        "invalid-message",
        "messages",
    )
    assert fragment in error(response)["message"]
    assert fake.calls == []
    assert audit_entries(store_path)[-1]["rule"] == "invalid-message"


def test_text_parts_and_empty_tool_calls_are_served(
    client: TestClient, fake: FakeMech
) -> None:
    """Text parts, a developer message and an empty `tool_calls` pass."""
    messages = [
        {"role": "developer", "content": "be brief"},
        {"role": "user", "content": [{"type": "text", "text": "hi"}]},
        {"role": "assistant", "content": "yes", "tool_calls": []},
        {"role": "user", "content": "go on"},
    ]
    assert post(client, {"model": "chat", "messages": messages}).status_code == 200
    assert len(fake.calls) == 1


@pytest.mark.parametrize(
    ("body", "fragment"),
    [
        ([1, 2], "JSON object"),
        ({"model": "chat"}, "messages"),
        ({"model": "chat", "messages": []}, "messages"),
    ],
)
def test_a_malformed_body_is_a_400(
    client: TestClient, fake: FakeMech, body: t.Any, fragment: str
) -> None:
    """The first field it gets wrong is named."""
    response = post(client, body)
    assert response.status_code == 400
    assert error(response)["code"] == "invalid-body"
    assert fragment in error(response)["message"]
    assert fake.calls == []


def test_a_body_that_is_not_json_is_a_400(client: TestClient) -> None:
    """Not JSON at all."""
    response = client.post("/v1/chat/completions", content=b"{nope", headers=headers())
    assert response.status_code == 400
    assert error(response)["code"] == "invalid-body"


@pytest.mark.parametrize("timeout", [0, 5000])
def test_the_wait_is_fixed_below_the_sdks_read_timeout(
    client: TestClient, fake: FakeMech, timeout: int
) -> None:
    """540 s, whatever the body says: Connect answers before a stock SDK gives up."""
    body = {"model": "chat", "messages": MESSAGES, "timeout": timeout}
    assert post(client, body).status_code == 200
    assert fake.calls[0]["timeout"] == MAX_COMPLETION_TIMEOUT == 540 < 600


def test_the_idempotency_key_is_the_request_id_scoped_to_the_token(
    client: TestClient, fake: FakeMech
) -> None:
    """A client's key reaches the mech ledger, which pays at most once per id."""
    answer = post(client, **{"Idempotency-Key": " key-1 "}).json()
    request_id = fake.calls[0]["request_id"]
    assert request_id == completions.ledger_id(TOKEN, "key-1")
    assert request_id.startswith("completion:")
    assert request_id.endswith(":key-1")
    assert completions.ledger_id("other", "key-1") != request_id
    assert answer["id"] == "chatcmpl-key-1"


@pytest.mark.parametrize("key", ["  ", "k" * 201])
def test_an_unusable_idempotency_key_is_a_400(
    client: TestClient, fake: FakeMech, key: str
) -> None:
    """Blank or too long."""
    response = post(client, **{"Idempotency-Key": key})
    assert response.status_code == 400
    assert error(response)["code"] == "invalid-idempotency-key"
    assert fake.calls == []


def test_the_request_needs_a_token(client: TestClient, fake: FakeMech) -> None:
    """A missing token is OpenAI's authentication_error."""
    response = client.post(
        "/v1/chat/completions", json={"model": "chat", "messages": MESSAGES}
    )
    assert response.status_code == 401
    assert error(response)["type"] == "authentication_error"
    assert fake.calls == []


def test_a_cross_origin_request_is_refused(client: TestClient) -> None:
    """Local origin only, like every bearer route."""
    response = post(client, Origin="https://evil.example")
    assert response.status_code == 403
    assert error(response)["type"] == "permission_error"


def test_the_auth_lockout_is_a_rate_limit_error(client: TestClient) -> None:
    """Past the failure brake, a wrong token is a 429."""
    for _ in range(10):
        post(client, None, Authorization="Bearer wrong")
    response = post(client, None, Authorization="Bearer wrong")
    assert response.status_code == 429
    assert error(response)["type"] == "rate_limit_error"


def mint(served: t.Any, **grant: t.Any) -> str:
    """Mint a child of the workspace token."""
    return served.state.grants.mint(
        TOKEN, TokenGrant(expires_at=TOKEN_EXPIRES_AT, **grant)
    )


def test_a_token_without_the_mech_scope_is_refused(
    served: t.Any, client: TestClient, fake: FakeMech, store_path: Path
) -> None:
    """The mech_request scope, as the tool needs it; audited as a refusal."""
    token = mint(served, scopes=("read",))
    response = client.post(
        "/v1/chat/completions",
        json={"model": "chat", "messages": MESSAGES},
        headers=headers(token),
    )
    assert response.status_code == 403
    assert (error(response)["type"], error(response)["code"]) == (
        "permission_error",
        "token-scope",
    )
    assert fake.calls == []
    assert _last_refusal(store_path) == ("refusal", "token-scope")


def _last_refusal(store_path: Path) -> tuple[str, str]:
    """Return the kind and rule of the last audit entry."""
    entry = audit_entries(store_path)[-1]
    return entry["kind"], entry["rule"]


def test_the_token_s_per_request_cap_lowers_the_signed_cap(
    served: t.Any, client: TestClient, fake: FakeMech, store_path: Path
) -> None:
    """A lower per-request cap is what the request signs, and is drawn; refusals audited."""
    token = mint(
        served, scopes=("mech",), max_mech_payment=7, max_mech_payment_per_session=10
    )
    body = {"model": "chat", "messages": MESSAGES}
    first = client.post("/v1/chat/completions", json=body, headers=headers(token))
    assert first.status_code == 200
    assert fake.calls[0]["max_payment"] == 7
    body = {"model": "chat", "messages": [{"role": "user", "content": "again"}]}
    second = client.post("/v1/chat/completions", json=body, headers=headers(token))
    assert second.status_code == 403
    assert error(second)["code"] == "token-mech-session-cap"
    assert len(fake.calls) == 1
    assert _last_refusal(store_path) == ("refusal", "token-mech-session-cap")


def test_every_answer_names_this_process_s_boot_id(
    served: t.Any, client: TestClient
) -> None:
    """Success, error, stream and the model list: one id, the app's, throughout."""
    boot = served.state.boot_id
    stream = {"model": "chat", "messages": MESSAGES, "stream": True}
    answers = [
        post(client),
        post(client, stream),
        post(client, {"model": "gpt-5", "messages": MESSAGES}),  # 404
        client.post("/v1/chat/completions", json={}, headers=headers("bad")),  # 401
        client.get("/v1/models", headers=headers()),
        client.get("/v1/models"),  # no token
    ]
    assert [a.status_code for a in answers] == [200, 200, 404, 401, 200, 401]
    assert {a.headers["x-connect-boot-id"] for a in answers} == {boot}
    assert len(boot) == 16
    assert "x-connect-boot-id" not in client.get("/healthcheck").headers


def test_each_app_draws_its_own_boot_id(
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    make_app: t.Callable,
    served: t.Any,
) -> None:
    """A restart is a new process with a new id: the client sees its memory lost."""
    other = make_app(test_signer, app_config, activity, token=TOKEN)
    try:
        answer = TestClient(other, base_url="http://127.0.0.1:8716").get(
            "/v1/models", headers=headers()
        )
        assert answer.headers["x-connect-boot-id"] == other.state.boot_id
        assert other.state.boot_id != served.state.boot_id
    finally:
        other.state.completions.close()


def test_the_app_closes_the_completions_pool_when_it_stops(
    served: t.Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Shutdown stops the endpoint's pool: nothing new is queued after it."""
    runner = served.state.completions
    closed: list[bool] = []
    close = runner.close

    def closing() -> None:
        closed.append(True)
        close()

    monkeypatch.setattr(runner, "close", closing)
    with TestClient(served, base_url="http://127.0.0.1:8716") as client:
        assert post(client).status_code == 200
        assert closed == []
    assert closed == [True]


def test_a_model_with_no_cap_signs_the_token_s(
    served: t.Any, client: TestClient, fake: FakeMech
) -> None:
    """The test interface's models name no cap: the token's, if any, is it."""
    served.state.chat_models = ChatModels(
        {"chat@testchain": ChatModel("testchain", None, None)}, "chat@testchain"
    )
    token = mint(
        served, scopes=("mech",), max_mech_payment=9, max_mech_payment_per_session=90
    )
    client.post(
        "/v1/chat/completions",
        json={"model": "chat", "messages": MESSAGES},
        headers=headers(token),
    )
    post(client)
    assert [c["max_payment"] for c in fake.calls] == [9, None]


def test_a_token_pruned_since_lookup_is_an_auth_error(
    served: t.Any, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A grant gone by the time its cap is read reads as expired."""

    def gone(token: str) -> TokenGrant:
        raise GrantRefused("token-expired", "this token has expired", 401)

    monkeypatch.setattr(served.state.grants, "grant", gone)
    response = post(client)
    assert response.status_code == 401
    assert error(response)["code"] == "token-expired"


@pytest.mark.parametrize(
    ("raised", "status", "kind", "code", "retry"),
    [
        (MechNotSent("not sent"), 502, NOT_CHARGED, "mech-not-sent", "true"),
        (MechNoTimeLeft("3s left"), 502, NOT_CHARGED, "mech-not-sent", "true"),
        # posted (a nonce gap), or refused for good: not resent as it is
        # with a code of their own, so the code alone says "do not resend"
        (GAP, 502, NOT_CHARGED, "mech-not-sent-final", "false"),
        (over_cap(9, 5), 502, NOT_CHARGED, "mech-not-sent-final", "false"),
        (nothing_to_replay("k"), 502, NOT_CHARGED, "mech-not-sent-final", "false"),
        (MechRefused("refused"), 502, NOT_CHARGED, "mech-refused", "false"),
        (MechTopUpShortfall("short"), 402, NOT_CHARGED, "insufficient-funds", "false"),
        (MechError("lost"), 424, POSSIBLY, "mech-outcome-unknown", "false"),
        (SignerError("send"), 424, POSSIBLY, "mech-outcome-unknown", "false"),
        (RuntimeError("bug"), 424, POSSIBLY, "connect-failed", "false"),
    ],
)
def test_a_failure_says_whether_anything_was_paid(  # pylint: disable=too-many-arguments
    client: TestClient,
    fake: FakeMech,
    raised: Exception,
    status: int,
    kind: str,
    code: str,
    retry: str,
) -> None:
    """Only a refusal is not charged; the rest answer a status clients do not retry.

    `x-should-retry` says which a stock SDK may resend: only a mech not reached.
    """
    fake.answer = raised
    response = post(client)
    assert response.status_code == status
    assert (error(response)["type"], error(response)["code"]) == (kind, code)
    assert response.headers["x-should-retry"] == retry
    if kind == "connect_possibly_charged":
        assert "do not resend it" in error(response)["message"]
    if code == "connect-failed":
        assert "bug" not in error(response)["message"]
    # every error names the request, to reconcile with the on-chain record;
    # one that may have paid, the chain and mech too, to price the charge by
    used = {} if kind == NOT_CHARGED else {"chain": "testchain", "mech": MECH}
    assert error(response)["connect"] == {
        "request_id": fake.calls[0]["request_id"],
        "idempotency_key": None,
        **used,
    }


def test_a_possibly_paid_failure_names_its_ids_in_the_body_and_the_log(
    client: TestClient, fake: FakeMech, caplog: pytest.LogCaptureFixture
) -> None:
    """The ledger id, the key and the pending ids tie the error to a payment."""
    fake.answer = MechAnswerUnknown("answer lost", ["0xab"])
    response = post(client, **{"Idempotency-Key": "k9"})
    assert error(response)["code"] == "mech-outcome-unknown"
    assert error(response)["pending_request_ids"] == ["0xab"]
    ledger = completions.ledger_id(TOKEN, "k9")
    assert error(response)["connect"] == {
        "request_id": ledger,
        "idempotency_key": "k9",
        "chain": "testchain",
        "mech": MECH,
    }
    fake.answer = MechSpendUncertain("cannot tell whether it was paid", ["0xcd"])
    replayed = post(client, **{"Idempotency-Key": "k10"})
    assert error(replayed)["pending_request_ids"] == ["0xcd"]
    assert error(replayed)["connect"]["chain"] == "testchain"
    assert error(replayed)["connect"]["mech"] == MECH
    fake.answer = RuntimeError("bug")
    with caplog.at_level("ERROR", logger="agent"):
        failed = post(client, **{"Idempotency-Key": "k11"})
    ledger = completions.ledger_id(TOKEN, "k11")
    assert error(failed)["connect"]["request_id"] == ledger
    assert f"request_id {ledger}, Idempotency-Key k11" in caplog.text


@pytest.mark.parametrize(
    "raised", [MechAnswerUnknown("answer lost", ["0xab"]), RuntimeError("bug")]
)
def test_a_failure_that_may_have_paid_keeps_its_whole_draw(
    served: t.Any, client: TestClient, fake: FakeMech, raised: Exception
) -> None:
    """A capped token cannot spend past its cap by failing after payment."""
    token = _mech_token(served, 7)
    fake.answer = raised
    assert _ask(client, "hello", headers(token)).status_code == 424  # 7 of 7 drawn
    fake.answer = FakeMech().answer
    refused = _ask(client, "other", headers(token))
    assert error(refused)["code"] == "token-mech-session-cap"
    assert len(fake.calls) == 1


def test_an_answer_never_delivered_names_its_ids(
    client: TestClient, fake: FakeMech
) -> None:
    """A paid request with no completion names its ids, and the chain and mech paid."""
    other = "0x" + "cd" * 20
    fake.answer = {
        "request_ids": ["0x1"],
        "payment": 3,
        "pending_request_ids": ["0x1"],
        "mech": other,  # the answer's own mech is the one paid
    }
    response = post(client, **{"Idempotency-Key": "k12"})
    assert error(response)["code"] == "mech-answer-pending"
    assert error(response)["type"] == "connect_charged"
    assert error(response)["connect"] == {
        "request_id": completions.ledger_id(TOKEN, "k12"),
        "idempotency_key": "k12",
        "chain": "testchain",
        "mech": other,
    }
    assert error(response)["payment"] == 3


def test_a_charged_error_names_the_chain_and_never_guesses_the_mech(
    served: t.Any, client: TestClient, fake: FakeMech
) -> None:
    """With no pinned mech and none in the answer, `mech` is left out, not guessed."""
    served.state.chat_models = ChatModels(
        {"chat@testchain": ChatModel("testchain", None, None)}, "chat@testchain"
    )
    fake.answer = {"request_ids": ["0x1"], "payment": 3}  # no completion
    response = post(client)
    assert error(response)["code"] == "mech-answer-unusable"
    assert error(response)["type"] == "connect_charged"
    assert error(response)["connect"]["chain"] == "testchain"
    assert "mech" not in error(response)["connect"]
    fake.answer = MechAnswerUnknown("answer lost", ["0xab"])
    possibly = post(
        client, {"model": "chat", "messages": [{"role": "user", "content": "b"}]}
    )
    assert error(possibly)["connect"]["chain"] == "testchain"
    assert "mech" not in error(possibly)["connect"]


def test_a_spent_top_up_budget_is_not_charged(
    client: TestClient, fake: FakeMech
) -> None:
    """A top-up the token's budget refused sent nothing; worded as grant refusals are."""
    rule = "rule 'token-mech-session-cap': "
    # prefixed once, whether or not it was; and refused before the POST, when
    # the budget could not pay one call's top-up, it reads the same
    for spent, failure in (
        ("spent", MechError("top-up refused")),
        (f"{rule}spent", MechError("top-up refused")),
        ("spent", MechNotSentFinal("nothing was sent")),
    ):
        failure.__cause__ = TopUpBudgetSpent(spent)
        fake.answer = failure
        response = post(client)
        assert response.status_code == 403
        assert error(response)["type"] == "connect_not_charged"
        assert error(response)["message"] == f"{rule}spent"
        assert response.headers["x-should-retry"] == "false"


def test_a_lost_answer_names_its_pending_ids(
    client: TestClient, fake: FakeMech
) -> None:
    """mech_result can collect what the mech may still deliver."""
    fake.answer = MechAnswerUnknown("answer lost", ["0xpending"])
    response = post(client)
    assert response.status_code == 424
    assert error(response)["pending_request_ids"] == ["0xpending"]


def test_a_paid_request_not_delivered_in_time_says_it_was_charged(
    client: TestClient, fake: FakeMech
) -> None:
    """Paid, still pending at the timeout: charged, and how to collect it."""
    fake.answer = {
        "request_ids": ["0xreq"],
        "payment": 42,
        "pending_request_ids": ["0xreq"],
    }
    response = post(client)
    assert response.status_code == 424
    assert response.headers["x-should-retry"] == "false"
    body = error(response)
    assert (body["type"], body["code"]) == ("connect_charged", "mech-answer-pending")
    assert "paid (42 base units)" in body["message"]
    assert "within 540s" in body["message"]
    assert (body["payment"], body["pending_request_ids"]) == (42, ["0xreq"])


def test_a_run_the_mech_failed_is_the_charged_424_the_mcp_tool_shares(
    served: t.Any, client: TestClient, fake: FakeMech
) -> None:
    """`mech_types.delivery_failure`, raised by the mech flow, reads as unusable."""
    report = {
        "request_ids": ["0xreq"],
        "payment": 1,
        "failed_runs": {
            "0xreq": {"error": "TruncatedCompletionError", "fault": "mech"}
        },
    }
    failure = delivery_failure(report, "testchain", MECH)
    assert failure is not None
    fake.answer = failure
    token = _mech_token(served, 7)
    response = _ask(client, "hello", headers(token))
    assert response.status_code == 424
    body = error(response)
    assert (body["type"], body["code"]) == ("connect_charged", "mech-answer-unusable")
    assert (body["payment"], body["request_ids"]) == (1, ["0xreq"])
    assert body["failed_runs"] == report["failed_runs"]
    assert (body["connect"]["chain"], body["connect"]["mech"]) == ("testchain", MECH)
    # the charge of 1 was kept: a full draw of 7 no longer fits the budget of 7
    answered = {**failure.payload, "completion": "hi", "failed_runs": None}
    fake.answer = answered
    assert _ask(client, "again", headers(token)).status_code == 403
    # and no more than the charge: with a budget of 8, 1 + 7 still fits
    fake.answer = failure
    settled = _mech_token(served, 8)
    assert _ask(client, "hello", headers(settled)).status_code == 424
    fake.answer = answered
    assert _ask(client, "again", headers(settled)).status_code == 200


def test_the_shared_reading_takes_only_a_report_whose_every_run_failed() -> None:
    """Pending, partly answered or unfailed reports are not a failed delivery."""
    failed = {"0xab": {"error": "boom", "fault": None}}
    assert (
        delivery_failure({"request_ids": [], "failed_runs": failed}, None, None) is None
    )
    pending = {
        "request_ids": ["ab"],
        "failed_runs": failed,
        "pending_request_ids": ["ab"],
    }
    assert delivery_failure(pending, None, None) is None
    both = {"request_ids": ["ab", "cd"], "failed_runs": failed}
    assert delivery_failure(both, None, None) is None
    assert delivery_failure({"request_ids": ["ab"]}, None, None) is None
    one = delivery_failure({"request_ids": ["0xAB"], "failed_runs": failed}, "c", "m")
    assert one is not None
    assert not one.replayed
    assert "fault: not reported" in str(one)
    replayed = delivery_failure({**one.payload, "replayed": True}, "c", "m")
    assert "nothing was paid again" in str(replayed)
    assert "unless sent under the same request_id (a free replay)" in str(one)
    assert "payment not reported" in str(one)
    # a malformed stored report, `failed_runs` not a dict, is not one
    listed = {"request_ids": ["ab"], "failed_runs": ["ab"]}
    assert delivery_failure(listed, None, None) is None
    # a run's body read as a chat message (text before a truncation) is dropped
    partial = {"request_ids": ["ab"], "failed_runs": failed, "completion": "Once"}
    assert delivery_failure(partial, None, None) is not None
    # a direct one with no runs it can name still says what it can
    assert "paid for it: ." in str(MechDeliveryFailed({"failed_runs": [1]}, None, None))


def test_a_paid_delivery_without_a_completion_says_it_was_charged(
    client: TestClient, fake: FakeMech
) -> None:
    """Delivered, but nothing to show."""
    fake.answer = {"request_ids": ["0xreq"], "payment": 42, "completion": "  "}
    response = post(client)
    assert response.status_code == 424
    assert error(response)["code"] == "mech-answer-unusable"
    assert error(response)["request_ids"] == ["0xreq"]


def test_models_lists_what_is_served(client: TestClient) -> None:
    """GET /v1/models, for any valid token."""
    response = client.get("/v1/models", headers=headers())
    assert response.status_code == 200
    assert response.json() == {
        "object": "list",
        "data": [
            {
                "id": "chat@testchain",
                "object": "model",
                "created": 0,
                "owned_by": "olas-mech",
            }
        ],
    }
    assert client.get("/v1/models").status_code == 401


def _config(tmp_path: Path, *chains: str) -> AppConfig:
    """Return a config with a safe on each of `chains`."""
    return AppConfig(
        chains={
            name: ChainConfig(
                rpc_url="http://127.0.0.1:9", safe_address="0x" + "22" * 20
            )
            for name in chains
        },
        store_path=tmp_path,
    )


def test_pearl_serves_the_instance_chain_s_chat_mech_by_default(
    tmp_path: Path,
) -> None:
    """The Pearl chat's mech (an override included) is the default model."""
    override = ChatMech("gnosis", MECH, 11)
    models = completions.pearl_models(_config(tmp_path, "gnosis"), override)
    assert models == ChatModels(
        {"chat@gnosis": ChatModel("gnosis", MECH, 11)}, "chat@gnosis"
    )


def test_pearl_serves_each_safe_chain_s_confirmed_chat_mech(tmp_path: Path) -> None:
    """A chain with no chat mech serves none; several with no default pick none."""
    models = completions.pearl_models(
        _config(tmp_path, "gnosis", "testchain", "base"), None
    )
    assert list(models.models) == ["chat@gnosis", "chat@base"]
    assert models.models["chat@base"] == ChatModel(
        "base", CHAT_MECHS["base"].mech, CHAT_MECHS["base"].max_payment
    )
    assert models.default is None


def test_pearl_s_one_model_is_the_default(tmp_path: Path) -> None:
    """With no chat mech for the Pearl chat, a sole model is still the default."""
    models = completions.pearl_models(_config(tmp_path, "base"), None)
    assert models.default == "chat@base"


def test_a_payment_token_reads_back_as_its_payment_label() -> None:
    """The label `usd_cost` reads a charge's asset from, for a scripted answer too."""
    usdc = mech_budget.payment_report(PaymentType.USDC_TOKEN, "base")["payment_token"]
    assert mech_budget.payment_label("native", "base") == "native"
    label = mech_budget.payment_label(usdc.upper().replace("0X", "0x"), "base")
    assert mech_budget.payment_asset(label, "base") == usdc
    assert mech_budget.payment_label("0x" + "99" * 20, "base") is None


def test_any_mech_models_serve_each_chain() -> None:
    """The test interface's: no cap, the first chain the default, a mech if named."""
    models = completions.any_mech_models([("one", MECH), ("two", None)])
    assert models.default == "chat@one"
    assert models.models["chat@two"] == ChatModel("two", None, None)
    assert models.resolve(f"chat@{MECH}") == ChatModel("one", MECH, None)
    assert completions.any_mech_models([]).default is None


def test_a_lost_deposit_is_possibly_charged_whatever_refused_after(
    client: TestClient, fake: FakeMech
) -> None:
    """A deposit that may have landed outranks a top-up budget refusal in its cause."""
    failure = MechDepositUnknown("0xdeposit")
    failure.__cause__ = TopUpBudgetSpent("spent")
    fake.answer = failure
    response = post(client)
    assert response.status_code == 424
    assert error(response)["type"] == "connect_possibly_charged"


class GatedMech:
    """The real `MechService` flow and ledger, with its paying steps stood in for.

    `_prepare` and `_dispatch` are replaced: every dispatch is one payment, and
    it waits for `release` so a test can send another request meanwhile.
    """

    def __init__(self, service: t.Any, monkeypatch: pytest.MonkeyPatch) -> None:
        """Patch `service`'s paying steps."""
        self.paid: list[str] = []
        self.payment = 42
        self.entered = threading.Event()
        self.release = threading.Event()
        self.release.set()
        plan = SimpleNamespace(
            chain="testchain",
            tool="chat",
            priced=SimpleNamespace(mech=MECH),
            prefunded=SimpleNamespace(amount=0),
        )
        monkeypatch.setattr(service, "_prepare", lambda tool, **kwargs: plan)
        monkeypatch.setattr(service, "_dispatch", self._dispatch)

    def _dispatch(self, plan: t.Any, prompt: str, **kwargs: t.Any) -> dict:
        """Pay once, wait to be released, then deliver."""
        self.paid.append(kwargs["request_id"])
        self.entered.set()
        assert self.release.wait(10)
        return {
            "request_ids": [f"0x{len(self.paid)}"],
            "payment": self.payment,
            "completion": f"answer {len(self.paid)}",
        }


class Clock:
    """A clock a test moves: what the runner's grace period reads."""

    def __init__(self) -> None:
        """Start at 1000."""
        self.now = 1000.0

    def __call__(self) -> float:
        """Return the time."""
        return self.now


@pytest.fixture(name="clock")
def clock_fixture() -> Clock:
    """Return the runner's clock."""
    return Clock()


@pytest.fixture(name="gated")
def gated_fixture(  # pylint: disable=too-many-arguments
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    make_app: t.Callable,
    monkeypatch: pytest.MonkeyPatch,
    clock: Clock,
) -> t.Iterator[tuple[t.Any, GatedMech]]:
    """Return the app over the real mech ledger, its payments gated."""
    app = make_app(test_signer, app_config, activity, token=TOKEN)
    # two models, so an ask is told apart by the model it names
    app.state.chat_models = ChatModels(
        {
            "chat@testchain": ChatModel("testchain", MECH, CAP),
            "chat@otherchain": ChatModel("otherchain", MECH, CAP),
        },
        "chat@testchain",
    )
    app.state.completions.close()
    app.state.completions = CompletionRunner(clock=clock)
    yield app, GatedMech(app.state.mech, monkeypatch)
    app.state.completions.close()


def _keyed(token: str, key: str) -> dict:
    """Return the bearer header with an Idempotency-Key."""
    return headers(token, **{"Idempotency-Key": key})


def _ask(client: TestClient, content: str, sent: dict) -> t.Any:
    """Post one user message under the headers `sent`."""
    body = {"model": "chat", "messages": [{"role": "user", "content": content}]}
    return client.post("/v1/chat/completions", json=body, headers=sent)


def _in_thread(work: t.Callable[[], t.Any]) -> tuple[threading.Thread, list]:
    """Run `work` on a thread; its answer lands in the returned list."""
    answers: list = []
    thread = threading.Thread(target=lambda: answers.append(work()))
    thread.start()
    return thread, answers


def _joined(served: t.Any, monkeypatch: pytest.MonkeyPatch) -> threading.Event:
    """Return an event set once a request joins one already running."""
    joined = threading.Event()
    runner = served.state.completions
    claim = runner.claim

    def spy(key: str) -> t.Any:
        claimed = claim(key)
        if claimed is not None and not claimed[1]:
            joined.set()
        return claimed

    monkeypatch.setattr(runner, "claim", spy)
    return joined


def test_a_stock_client_s_retry_after_its_timeout_pays_once(
    gated: tuple[t.Any, GatedMech], monkeypatch: pytest.MonkeyPatch, clock: Clock
) -> None:
    """No key: a resend of a request still running waits for its answer.

    The first client has given up (its answer goes nowhere); the SDK resends
    the same body under a fresh request id; the mech is paid once. So is a
    resend within the 60 s grace after the answer; an identical question
    after it is a new one.
    """
    served, mech = gated
    client = TestClient(served, base_url="http://127.0.0.1:8716")
    joined = _joined(served, monkeypatch)
    mech.release.clear()
    first, _ = _in_thread(lambda: post(client))
    assert mech.entered.wait(10)
    retry, answers = _in_thread(lambda: post(client))
    assert joined.wait(10)
    mech.release.set()
    first.join(10)
    retry.join(10)
    assert answers[0].status_code == 200
    assert answers[0].json()["choices"][0]["message"]["content"] == "answer 1"
    assert len(mech.paid) == 1
    clock.now += 59
    assert post(client).json()["choices"][0]["message"]["content"] == "answer 1"
    assert len(mech.paid) == 1
    clock.now += 2
    assert post(client).json()["choices"][0]["message"]["content"] == "answer 2"


def test_the_same_messages_to_another_model_are_another_request(
    gated: tuple[t.Any, GatedMech], clock: Clock
) -> None:
    """Within the grace, a model of another chain pays its own mech, not a replay."""
    served, mech = gated
    client = TestClient(served, base_url="http://127.0.0.1:8716")
    first = post(client, {"model": "chat@testchain", "messages": MESSAGES})
    clock.now += 1
    other = post(client, {"model": "chat@otherchain", "messages": MESSAGES})
    assert len(mech.paid) == 2
    assert first.json()["connect"]["chain"] == "testchain"
    assert other.json()["connect"]["chain"] == "otherchain"
    assert other.json()["choices"][0]["message"]["content"] == "answer 2"


def test_a_key_in_flight_for_another_body_is_a_409_and_after_it_a_400(
    gated: tuple[t.Any, GatedMech],
) -> None:
    """The real ledger's in-flight and reused-key refusals: both sent nothing."""
    served, mech = gated
    client = TestClient(served, base_url="http://127.0.0.1:8716")
    other = {"model": "chat", "messages": [{"role": "user", "content": "other"}]}
    mech.release.clear()
    first, _ = _in_thread(lambda: post(client, **{"Idempotency-Key": "k1"}))
    assert mech.entered.wait(10)
    busy = post(client, other, **{"Idempotency-Key": "k1"})
    mech.release.set()
    first.join(10)
    assert busy.status_code == 409
    assert (error(busy)["type"], error(busy)["code"]) == (
        "connect_not_charged",
        "request-in-flight",
    )
    reused = post(client, other, **{"Idempotency-Key": "k1"})
    assert reused.status_code == 400
    assert (error(reused)["type"], error(reused)["code"]) == (
        "connect_not_charged",
        "idempotency-key-reused",
    )
    assert reused.headers["x-should-retry"] == "false"  # the key never clears
    assert mech.paid == [completions.ledger_id(TOKEN, "k1")]


def test_a_paid_key_replays_without_drawing_the_session_budget_again(
    gated: tuple[t.Any, GatedMech], clock: Clock
) -> None:
    """A same-key retry of a bought answer is answered, though the budget is spent.

    Past the grace period, so the mech ledger itself replays it.
    """
    served, mech = gated
    client = TestClient(served, base_url="http://127.0.0.1:8716")
    token = mint(
        served, scopes=("mech",), max_mech_payment=7, max_mech_payment_per_session=7
    )
    body = {"model": "chat", "messages": MESSAGES}
    keyed = headers(token, **{"Idempotency-Key": "once"})
    first = client.post("/v1/chat/completions", json=body, headers=keyed)
    clock.now += 61
    again = client.post("/v1/chat/completions", json=body, headers=keyed)
    assert first.status_code == again.status_code == 200
    assert again.json()["choices"] == first.json()["choices"]
    assert mech.paid == [completions.ledger_id(token, "once")]
    fresh = client.post("/v1/chat/completions", json=body, headers=headers(token))
    assert error(fresh)["code"] == "token-mech-session-cap"


def test_every_slot_taken_is_a_503_before_payment(
    gated: tuple[t.Any, GatedMech], store_path: Path
) -> None:
    """Bounded: past the slots, a request is refused and told not to retry at once."""
    served, mech = gated
    served.state.completions.close()
    served.state.completions = CompletionRunner(workers=1)
    client = TestClient(served, base_url="http://127.0.0.1:8716")
    mech.release.clear()
    first, answers = _in_thread(lambda: post(client))
    assert mech.entered.wait(10)
    other = {"model": "chat", "messages": [{"role": "user", "content": "other"}]}
    busy = post(client, other)
    mech.release.set()
    first.join(10)
    assert busy.status_code == 503
    assert busy.headers["x-should-retry"] == "true"  # a slot frees: safe to resend
    assert (error(busy)["type"], error(busy)["code"]) == (
        "connect_not_charged",
        "completions-busy",
    )
    assert audit_entries(store_path)[-1]["rule"] == "completions-busy"
    assert answers[0].status_code == 200
    assert len(mech.paid) == 1
    assert post(client, other).status_code == 200  # the slot came back


def _mech_token(served: t.Any, per_session: int, cap: int = 7) -> str:
    """Mint a mech token with a per-request cap and a session budget."""
    return mint(
        served,
        scopes=("mech",),
        max_mech_payment=cap,
        max_mech_payment_per_session=per_session,
    )


def test_another_token_s_key_never_replays_an_answer_this_one_paid_for(
    gated: tuple[t.Any, GatedMech],
) -> None:
    """The same key and body under another token pays, or is refused on budget."""
    served, mech = gated
    client = TestClient(served, base_url="http://127.0.0.1:8716")
    first, second, spent = (_mech_token(served, 7) for _ in range(3))
    assert _ask(client, "hello", _keyed(first, "k")).status_code == 200
    assert _ask(client, "hello", _keyed(second, "k")).status_code == 200
    assert mech.paid == [
        completions.ledger_id(first, "k"),
        completions.ledger_id(second, "k"),
    ]
    assert _ask(client, "other", headers(spent)).status_code == 200  # 7 of 7 drawn
    refused = _ask(client, "hello", _keyed(spent, "k"))
    assert error(refused)["code"] == "token-mech-session-cap"
    assert len(mech.paid) == 3


def test_a_key_apart_from_an_mcp_request_id_under_pearl_s_switches(
    gated: tuple[t.Any, GatedMech],
) -> None:
    """Pearl's position (one ledger, strict ids): `turn-1` in both places pays both."""
    served, mech = gated
    assert served.state.mcp.replays is None  # replay_id_strict: no shared map
    client = TestClient(served, base_url="http://127.0.0.1:8716")
    served.state.mech.request(  # what the mech_request tool sends
        "q", "chat", chain="testchain", request_id="turn-1", top_up_budget=None
    )
    response = _ask(client, "hello", _keyed(TOKEN, "turn-1"))
    assert response.status_code == 200
    assert mech.paid == ["turn-1", completions.ledger_id(TOKEN, "turn-1")]


def test_a_request_that_sent_nothing_draws_nothing(
    gated: tuple[t.Any, GatedMech],
) -> None:
    """A 409 under a key in flight gives its draw back, and says not to retry."""
    served, mech = gated
    mech.payment = 7
    client = TestClient(served, base_url="http://127.0.0.1:8716")
    token = _mech_token(served, 14)
    mech.release.clear()
    first, _ = _in_thread(lambda: _ask(client, "hello", _keyed(token, "k1")))
    assert mech.entered.wait(10)
    busy = _ask(client, "other", _keyed(token, "k1"))
    mech.release.set()
    first.join(10)
    assert busy.status_code == 409
    assert busy.headers["x-should-retry"] == "true"  # in flight settles: resend
    # 7 drawn and paid, the 409's 7 given back: 7 left
    assert _ask(client, "third", headers(token)).status_code == 200
    assert error(_ask(client, "fourth", headers(token)))["code"] == (
        "token-mech-session-cap"
    )


def test_a_mech_refusal_gives_its_draw_back(
    served: t.Any, client: TestClient, fake: FakeMech
) -> None:
    """A not-sent 502: the budget is as it was, and a resend is safe."""
    token = _mech_token(served, 10, cap=10)
    fake.answer = MechNotSent("not sent")
    refused = _ask(client, "hello", headers(token))
    assert refused.status_code == 502
    assert refused.headers["x-should-retry"] == "true"
    fake.answer = {"request_ids": ["0x1"], "payment": 10, "completion": "ok"}
    assert _ask(client, "hello", headers(token)).status_code == 200  # all 10 left
    assert error(_ask(client, "again", headers(token)))["code"] == (
        "token-mech-session-cap"
    )


def test_a_paid_answer_draws_only_what_the_mech_charged(
    served: t.Any, client: TestClient, fake: FakeMech
) -> None:
    """A 10x cap with a 1x charge leaves 9x back in the session budget."""
    token = _mech_token(served, 11, cap=10)
    fake.answer = {"request_ids": ["0x1"], "payment": 1, "completion": "ok"}
    assert _ask(client, "one", headers(token)).status_code == 200  # 1 drawn
    assert _ask(client, "two", headers(token)).status_code == 200  # 2 drawn
    refused = _ask(client, "three", headers(token))  # 2 + 10 > 11
    assert error(refused)["code"] == "token-mech-session-cap"
    assert "2 is drawn" in error(refused)["message"]
    assert [call["max_payment"] for call in fake.calls] == [10, 10]


def test_an_unexpected_error_starting_a_request_frees_its_slot(
    served: t.Any, fake: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A bug before the work starts: a 500, and the next request has its slot."""
    served.state.completions.close()
    served.state.completions = CompletionRunner(workers=1)
    client = TestClient(
        served, base_url="http://127.0.0.1:8716", raise_server_exceptions=False
    )

    def broken(request_id: str) -> bool:
        raise RuntimeError("a bug")

    monkeypatch.setattr(served.state.mech, "has_answer", broken)
    assert post(client, **{"Idempotency-Key": "k"}).status_code == 500
    assert fake.calls == []
    assert post(client).status_code == 200  # the one slot came back


def test_a_bug_after_payment_is_possibly_charged(
    client: TestClient, fake: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failure settling the draw of a paid answer: never read as not charged."""

    def broken(*args: t.Any) -> None:
        raise RuntimeError("a bug")

    monkeypatch.setattr(completions, "settle_mech_draw", broken)
    response = post(client)
    assert response.status_code == 424
    assert (error(response)["type"], error(response)["code"]) == (
        "connect_possibly_charged",
        "connect-failed",
    )
    assert len(fake.calls) == 1


def test_an_abandoned_request_answers_its_waiters_with_the_error() -> None:
    """Every waiter on a claimed key gets what stopped it; the key is not kept."""
    runner = CompletionRunner(workers=1)
    future, first = t.cast(tuple, runner.claim("k"))
    waiting, joined = t.cast(tuple, runner.claim("k"))
    assert (first, joined, waiting is future) == (True, False, True)
    runner.abandon("k", future, KeyboardInterrupt())
    assert isinstance(waiting.exception(), KeyboardInterrupt)
    assert t.cast(tuple, runner.claim("k"))[1] is True  # the slot, and asked afresh
    runner.close()


def test_a_replay_with_nothing_settled_sends_nothing(
    gated: tuple[t.Any, GatedMech], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Decided as a replay, drawn nothing: the ledger refuses to send it."""
    served, mech = gated
    client = TestClient(served, base_url="http://127.0.0.1:8716")
    monkeypatch.setattr(served.state.mech, "has_answer", lambda request_id: True)
    response = post(client, **{"Idempotency-Key": "k"})
    assert response.status_code == 502
    assert (error(response)["type"], error(response)["code"]) == (
        "connect_not_charged",
        "mech-not-sent-final",
    )
    assert response.headers["x-should-retry"] == "false"  # refused for good
    assert mech.paid == []


def test_only_a_nonce_gap_of_the_unposted_rules_is_final() -> None:
    """mech-client's nonce gap was posted; another unposted rule left nothing out."""
    assert isinstance(GAP, MechNotSentFinal)
    held = refusal(NonceRefused("mech-queue-locked", "locked"), "")
    assert type(held) is MechNotSent  # pylint: disable=unidiomatic-typecheck
    assert isinstance(
        refusal(NonceRefused("mech-nonce-taken", "taken"), ""), MechRefused
    )


def test_a_failure_starting_an_authorized_request_gives_its_draw_back(
    served: t.Any, fake: FakeMech, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pool refuses the work (at shutdown, say): nothing sent, nothing drawn."""
    client = TestClient(
        served, base_url="http://127.0.0.1:8716", raise_server_exceptions=False
    )
    token = _mech_token(served, 7)
    runner = served.state.completions
    start = runner.start

    def shut(*args: t.Any) -> None:
        raise RuntimeError("cannot schedule new futures after shutdown")

    monkeypatch.setattr(runner, "start", shut)
    assert _ask(client, "hello", headers(token)).status_code == 500
    assert fake.calls == []
    monkeypatch.setattr(runner, "start", start)
    assert _ask(client, "hello", headers(token)).status_code == 200  # all 7 left


def _finished(runner: CompletionRunner, key: str, work: t.Callable[[], dict]) -> t.Any:
    """Claim and run `key` to its end; return its settled future."""
    future, first = t.cast(tuple, runner.claim(key))
    assert first
    runner.start(key, future, work)
    future.exception(10)
    return future


def _charged_error() -> dict:
    """Raise an error after payment."""
    raise CompletionError(424, completions.POSSIBLY_CHARGED, "x", "lost")


def _unsent_error() -> dict:
    """Raise an error before payment."""
    raise CompletionError(502, completions.NOT_CHARGED, "x", "not sent")


def test_a_keyed_resend_the_replay_map_answers_gives_its_draw_back(
    served: t.Any, fake: FakeMech, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """At `replay_id_strict` off the map's stored answer is marked `replayed`."""
    monkeypatch.setattr(served.state.mcp, "replays", ReplayMap())
    runner = CompletionRunner(clock=clock)
    monkeypatch.setattr(served.state, "completions", runner)
    try:
        client = TestClient(served, base_url="http://127.0.0.1:8716")
        token = _mech_token(served, 14)  # two charges of 7
        fake.answer = {**fake.answer, "payment": 7}
        assert _ask(client, "hello", _keyed(token, "k")).status_code == 200
        clock.now += SETTLED_GRACE_SECONDS + 1  # past the merge: the map answers
        assert _ask(client, "hello", _keyed(token, "k")).status_code == 200
        # the resend's draw went back, so 7 of 14 is spent and this one fits
        assert _ask(client, "other", headers(token)).status_code == 200
        assert len(fake.calls) == 2
    finally:
        runner.close()


def test_a_waiter_on_the_replay_map_reads_a_marked_answer() -> None:
    """A repeat that waited for the first attempt is marked too; others are not."""
    replays = ReplayMap()
    release = threading.Event()

    def first() -> dict:
        assert release.wait(10)
        return {"payment": 1}

    thread, answers = _in_thread(lambda: replays.run("r", first))
    while not replays._running:  # pylint: disable=protected-access
        time.sleep(0.01)
    waiter, waited = _in_thread(lambda: replays.run("r", dict, mark_replayed=True))
    release.set()
    thread.join(10)
    waiter.join(10)
    assert answers == [{"payment": 1}]
    assert waited == [{"payment": 1, "replayed": True}]
    assert replays.run("r", dict) == {"payment": 1}  # unmarked unless asked
    replays.run("s", lambda: "sent")
    assert replays.run("s", dict, mark_replayed=True) == "sent"


def test_completions_keep_a_ledger_apart_from_the_tools() -> None:
    """A long session's model calls never evict an MCP tool's mech request id."""
    ledgers = MechLedgers(max_results=2, max_completions=2)
    ledgers.reserve("tool-1")
    ledgers.complete("tool-1", {"payment": 1}, "stamp")
    for index in range(5):
        key = f"{completions.REPLAY_PREFIX}{index}"
        assert ledgers.reserve(key) is None
        ledgers.complete(key, {}, "stamp")
    assert ledgers.settled("tool-1")
    assert not ledgers.settled(f"{completions.REPLAY_PREFIX}0")  # its own LRU
    assert ledgers.settled(f"{completions.REPLAY_PREFIX}4")
    ledgers.reserve("tool-2")
    ledgers.release("tool-2")
    assert not ledgers.settled("tool-2")
    assert completions.REPLAY_PREFIX == COMPLETION_ID_PREFIX


def test_a_worker_that_stops_still_settles_its_waiters(clock: Clock) -> None:
    """A BaseException (an exit, say) frees the slot and the key, kept as possibly paid."""
    runner = CompletionRunner(workers=1, clock=clock)

    def exits() -> dict:
        raise SystemExit(3)

    try:
        stopped = _finished(runner, "a", exits)
        assert isinstance(stopped.exception(), RuntimeError)
        assert isinstance(stopped.exception().__cause__, SystemExit)
        again = t.cast(tuple, runner.claim("a"))
        assert again == (stopped, False)  # kept: an identical request gets it
        # the one worker and slot are free for the next request
        assert _finished(runner, "b", lambda: {"x": 1}).result() == {"x": 1}
    finally:
        runner.close()


def test_settled_answers_are_kept_for_the_grace_period_and_bounded(
    clock: Clock,
) -> None:
    """Answers and charged errors stay; an unsent error does not; at most `keep`."""
    runner = CompletionRunner(workers=1, keep=2, clock=clock)
    answer = _finished(runner, "a", lambda: {"x": 1})
    charged = _finished(runner, "b", _charged_error)
    assert runner.claim("a") == (answer, False)
    assert runner.claim("b") == (charged, False)
    _finished(runner, "c", _unsent_error)
    _asked_afresh(runner, "c")  # not kept
    _finished(runner, "d", lambda: {"x": 2})  # the third kept: the oldest goes
    _asked_afresh(runner, "a")
    clock.now += 61
    _asked_afresh(runner, "b")  # past the grace period
    runner.close()


def _asked_afresh(runner: CompletionRunner, key: str) -> None:
    """Assert `key` holds no answer: its claim must start it; then let it go."""
    claimed = runner.claim(key)
    assert claimed is not None
    assert claimed[1] is True
    runner.abandon(key, claimed[0], RuntimeError("let go"))


@pytest.mark.parametrize(
    "messages",
    [
        [{"role": "system", "content": "be brief"}],
        [{"role": "user", "content": " "}],
        [{"role": "user", "content": None}],
        [{"role": "user", "content": [{"type": "text", "text": ""}]}],
        [{"role": "assistant", "content": "hi"}, {"role": "user", "content": []}],
    ],
)
def test_a_request_with_no_user_text_is_refused_before_payment(
    client: TestClient, fake: FakeMech, store_path: Path, messages: list
) -> None:
    """The chat mech would charge for a question with nothing to answer."""
    response = post(client, {"model": "chat", "messages": messages})
    assert response.status_code == 400
    assert error(response)["code"] == "invalid-message"
    assert "at least one user message" in error(response)["message"]
    assert fake.calls == []
    assert audit_entries(store_path)[-1]["rule"] == "invalid-message"


async def test_a_client_that_hangs_up_leaves_the_answer_to_its_waiter(
    gated: tuple[t.Any, GatedMech], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cancelled mid-flight: the resend under the same key is answered, paid once."""
    served, mech = gated
    joined = _joined(served, monkeypatch)
    keyed = _keyed(TOKEN, "k")
    body = {"model": "chat", "messages": MESSAGES}
    mech.release.clear()
    transport = httpx.ASGITransport(app=served)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://127.0.0.1:8716"
    ) as ac:
        first = asyncio.create_task(
            ac.post("/v1/chat/completions", json=body, headers=keyed)
        )
        assert await asyncio.to_thread(mech.entered.wait, 10)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        second = asyncio.create_task(
            ac.post("/v1/chat/completions", json=body, headers=keyed)
        )
        assert await asyncio.to_thread(joined.wait, 10)
        mech.release.set()
        answer = await second
    assert answer.status_code == 200
    assert answer.json()["choices"][0]["message"]["content"] == "answer 1"
    assert mech.paid == [completions.ledger_id(TOKEN, "k")]
    assert served.state.mech.has_answer(completions.ledger_id(TOKEN, "k"))


def events(response: t.Any) -> list[t.Any]:
    """Return a server-sent event stream's data lines, JSON read but `[DONE]`."""
    assert response.text.endswith("\n\n")
    lines = [line for line in response.text.split("\n\n") if line]
    assert all(line.startswith("data: ") for line in lines)
    data = [line.removeprefix("data: ") for line in lines]
    return [item if item == "[DONE]" else json.loads(item) for item in data]


def test_a_streamed_completion_is_one_content_chunk_then_stop(
    client: TestClient, fake: FakeMech
) -> None:
    """The same request and payment, answered as OpenAI's event stream."""
    response = post(client, {"model": "chat", "messages": MESSAGES, "stream": True})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    first, last, done = events(response)
    assert done == "[DONE]"
    assert first["object"] == last["object"] == "chat.completion.chunk"
    assert first["id"] == last["id"]
    assert first["id"].startswith("chatcmpl-")
    assert first["model"] == "chat@testchain"
    assert first["choices"] == [
        {
            "index": 0,
            "delta": {"role": "assistant", "content": "hi there"},
            "finish_reason": None,
        }
    ]
    assert last["choices"] == [{"index": 0, "delta": {}, "finish_reason": "stop"}]
    assert last["connect"]["payment"] == 42
    assert "usage" not in first
    assert "usage" not in last
    assert len(fake.calls) == 1


def test_a_streamed_completion_ends_with_usage_when_asked(
    client: TestClient, fake: FakeMech
) -> None:
    """`stream_options.include_usage`: a usage chunk with no choices before `[DONE]`."""
    body = {
        "model": "chat",
        "messages": MESSAGES,
        "stream": True,
        "stream_options": {"include_usage": True},
    }
    first, last, usage, done = events(post(client, body))
    assert first["usage"] is None
    assert last["usage"] is None
    assert usage["choices"] == []
    assert usage["usage"] == {
        "prompt_tokens": 3,
        "completion_tokens": 2,
        "total_tokens": 5,
        "cost": None,
    }
    assert done == "[DONE]"


def test_a_stream_refused_before_payment_is_a_plain_json_error(
    client: TestClient, fake: FakeMech
) -> None:
    """No stream starts before the answer is in hand: errors keep status and headers."""
    unknown = post(client, {"model": "gpt-5", "messages": MESSAGES, "stream": True})
    assert unknown.status_code == 404
    assert error(unknown)["code"] == "model_not_found"
    fake.answer = MechNotSent("not sent")
    refused = post(client, {"model": "chat", "messages": MESSAGES, "stream": True})
    assert refused.status_code == 502
    assert refused.headers["content-type"].startswith("application/json")
    assert refused.headers["x-should-retry"] == "true"
    assert error(refused)["type"] == "connect_not_charged"


def _base_model(served: t.Any) -> None:
    """Serve one model on base, whose USDC Connect knows."""
    served.state.chat_models = ChatModels(
        {"chat@base": ChatModel("base", MECH, CAP)}, "chat@base"
    )


@pytest.mark.parametrize("label", ["usdc", "usdc_nvm"])
def test_a_charge_in_a_usd_stablecoin_is_usage_cost_in_dollars(
    served: t.Any, client: TestClient, fake: FakeMech, label: str
) -> None:
    """The charge is OpenRouter's `usage.cost`: base units over the decimals."""
    _base_model(served)
    fake.answer = {**fake.answer, "payment": 1500, "payment_info": {"type": label}}
    answer = post(client).json()
    assert answer["usage"]["cost"] == pytest.approx(0.0015)
    assert answer["usage"]["total_tokens"] == 5
    assert answer["connect"]["payment"] == 1500  # base units, as before
    body = {
        "model": "chat",
        "messages": [{"role": "user", "content": "streamed"}],
        "stream": True,
        "stream_options": {"include_usage": True},
    }
    usage = events(post(client, body))[2]["usage"]
    assert usage["cost"] == pytest.approx(0.0015)


@pytest.mark.parametrize("label", ["native", "native_nvm"])
def test_a_charge_in_gnosis_xdai_is_usage_cost_in_dollars(
    served: t.Any, client: TestClient, fake: FakeMech, label: str
) -> None:
    """Gnosis's native xDAI is USD-pegged bridged DAI: 18 decimals, read as dollars."""
    served.state.chat_models = ChatModels(
        {"chat@gnosis": ChatModel("gnosis", MECH, CAP)}, "chat@gnosis"
    )
    fake.answer = {**fake.answer, "payment": 10**16, "payment_info": {"type": label}}
    answer = post(client).json()
    assert answer["usage"]["cost"] == pytest.approx(0.01)
    assert answer["connect"]["payment"] == 10**16


def test_only_known_usd_assets_have_decimals_to_read_as_dollars() -> None:
    """A stablecoin's decimals, xDAI's on Gnosis; any other token or chain none."""
    usdc = WELL_KNOWN_TOKENS["base"]["USDC"].address
    assert usd_stablecoin_decimals("base", usdc.lower()) == 6
    assert usd_stablecoin_decimals("gnosis", "native") == 18
    assert usd_stablecoin_decimals("base", "native") is None
    olas = WELL_KNOWN_TOKENS["base"]["OLAS"].address
    assert usd_stablecoin_decimals("base", olas) is None
    assert usd_stablecoin_decimals("base", "0x" + "12" * 20) is None
    assert usd_stablecoin_decimals("testchain", usdc) is None


def test_a_cost_alone_is_still_usage(
    served: t.Any, client: TestClient, fake: FakeMech
) -> None:
    """No token counts: `usage` carries the cost alone."""
    _base_model(served)
    fake.answer = {
        "request_ids": ["0x1"],
        "payment": 2_000_000,
        "payment_info": {"type": "usdc"},
        "completion": "ok",
    }
    assert post(client).json()["usage"] == {"cost": 2.0}


@pytest.mark.parametrize(
    ("chain", "info", "payment"),
    [
        ("base", {"type": "olas"}, 10**17),  # OLAS: no USD figure
        ("gnosis", {"type": "olas"}, 10**17),
        ("base", {"type": "native"}, 10**16),  # ETH, base's native coin
        ("base", {"type": "unknown"}, 5),
        ("base", "usdc", 5),  # not mech-client's shape
        ("base", {"type": "usdc"}, True),
    ],
)
def test_a_charge_in_any_other_asset_has_a_null_cost(  # pylint: disable=too-many-arguments
    served: t.Any,
    client: TestClient,
    fake: FakeMech,
    chain: str,
    info: t.Any,
    payment: t.Any,
) -> None:
    """Only a known USD asset reads as dollars: null, not left out, so "unknown" is not "free".

    `connect.payment` still says what was paid, streamed or not.
    """
    served.state.chat_models = ChatModels(
        {f"chat@{chain}": ChatModel(chain, MECH, CAP)}, f"chat@{chain}"
    )
    fake.answer = {
        "request_ids": ["0x1"],
        "payment": payment,
        "payment_info": info,
        "completion": "ok",  # no token counts either
    }
    answer = post(client).json()
    assert answer["usage"] == {"cost": None}
    assert answer["connect"]["payment"] == payment
    body = {
        "model": "chat",
        "messages": MESSAGES,
        "stream": True,
        "stream_options": {"include_usage": True},
    }
    *_, usage, done = events(post(client, body))
    assert usage["usage"] == {"cost": None}
    assert done == "[DONE]"
