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

"""Tests for POST /v1/chat/completions and GET /v1/models."""

import json
import typing as t
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from connect.activity import ActivityLog
from connect.chat import ChatMech
from connect.config import AppConfig, ChainConfig
from connect.idempotency import InFlightError
from connect.mech_types import (
    CHAT_PROMPT_MAX_BYTES,
    MAX_DELIVERY_TIMEOUT,
    MechAnswerUnknown,
    MechError,
    MechNotSent,
    MechRefused,
    MechTopUpShortfall,
)
from connect.server import completions
from connect.server.auth import GrantRefused, TokenGrant
from connect.server.completions import ChatModel, ChatModels
from connect.settings import CHAT_MECHS
from connect.signer import Signer
from connect.signer_errors import SignerError, TopUpBudgetSpent

from tests.conftest import TOKEN_EXPIRES_AT, audit_entries

TOKEN = "completions-token"  # nosec B105
MECH = "0x" + "ab" * 20
CAP = 5_000
MESSAGES = [{"role": "user", "content": "hello"}]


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
    assert call["timeout"] == 300
    assert answer["id"] == f"chatcmpl-{call['request_id']}"
    assert call["top_up_budget"] is not None


def test_usage_is_left_out_unless_the_mech_reported_both_counts(
    client: TestClient, fake: FakeMech
) -> None:
    """No estimate: a missing count leaves `usage` out."""
    fake.answer = {**fake.answer, "usage": {"prompt_tokens": 3}}
    assert "usage" not in post(client).json()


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
        ({"stream": True}, "stream-unsupported", None),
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


def test_content_the_chat_tool_cannot_serve_is_refused(
    client: TestClient, fake: FakeMech
) -> None:
    """An image part would be charged and refused by the mech: a 400 here."""
    messages = [{"role": "user", "content": [{"type": "image_url", "image_url": {}}]}]
    response = post(client, {"model": "chat", "messages": messages})
    assert response.status_code == 400
    assert (error(response)["code"], error(response)["param"]) == (
        "chat-content",
        "messages",
    )
    assert fake.calls == []


@pytest.mark.parametrize(
    ("body", "fragment"),
    [
        ([1, 2], "JSON object"),
        ({"model": "chat"}, "messages"),
        ({"model": "chat", "messages": []}, "messages"),
        ({"model": "chat", "messages": MESSAGES, "timeout": 0}, "timeout"),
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


def test_a_long_timeout_is_clamped_to_the_delivery_bound(
    client: TestClient, fake: FakeMech
) -> None:
    """The caller may wait minutes, up to the mech flow's own bound."""
    post(client, {"model": "chat", "messages": MESSAGES, "timeout": 5000})
    assert fake.calls[0]["timeout"] == MAX_DELIVERY_TIMEOUT


def test_the_idempotency_key_is_the_request_id(
    client: TestClient, fake: FakeMech
) -> None:
    """A client's key reaches the mech ledger, which pays at most once per id."""
    answer = post(client, **{"Idempotency-Key": " key-1 "}).json()
    assert fake.calls[0]["request_id"] == "key-1"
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
    """Past the failure brake, every request is a 429."""
    for _ in range(10):
        post(client, None, Authorization="Bearer wrong")
    response = post(client)
    assert response.status_code == 429
    assert error(response)["type"] == "rate_limit_error"


def mint(served: t.Any, **grant: t.Any) -> str:
    """Mint a child of the workspace token."""
    return served.state.grants.mint(
        TOKEN, TokenGrant(expires_at=TOKEN_EXPIRES_AT, **grant)
    )


def test_a_token_without_the_mech_scope_is_refused(
    served: t.Any, client: TestClient, fake: FakeMech
) -> None:
    """The mech_request scope, as the tool needs it."""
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


def test_the_token_s_per_request_cap_lowers_the_signed_cap(
    served: t.Any, client: TestClient, fake: FakeMech
) -> None:
    """A lower per-request cap is what the request signs, and is drawn."""
    token = mint(
        served, scopes=("mech",), max_mech_payment=7, max_mech_payment_per_session=10
    )
    body = {"model": "chat", "messages": MESSAGES}
    first = client.post("/v1/chat/completions", json=body, headers=headers(token))
    assert first.status_code == 200
    assert fake.calls[0]["max_payment"] == 7
    second = client.post("/v1/chat/completions", json=body, headers=headers(token))
    assert second.status_code == 403
    assert error(second)["code"] == "token-mech-session-cap"
    assert len(fake.calls) == 1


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
    ("raised", "status", "kind", "code"),
    [
        (MechNotSent("not sent"), 502, "connect_not_charged", "mech-not-sent"),
        (MechRefused("refused"), 502, "connect_not_charged", "mech-refused"),
        (MechTopUpShortfall("short"), 402, "connect_not_charged", "insufficient-funds"),
        (InFlightError("key"), 409, "invalid_request_error", "request-in-flight"),
        (MechError("lost"), 424, "connect_possibly_charged", "mech-outcome-unknown"),
        (SignerError("send"), 424, "connect_possibly_charged", "mech-outcome-unknown"),
        (RuntimeError("bug"), 424, "connect_possibly_charged", "connect-failed"),
    ],
)
def test_a_failure_says_whether_anything_was_paid(  # pylint: disable=too-many-arguments
    client: TestClient,
    fake: FakeMech,
    raised: Exception,
    status: int,
    kind: str,
    code: str,
) -> None:
    """Only a refusal is not charged; the rest answer a status clients do not retry."""
    fake.answer = raised
    response = post(client)
    assert response.status_code == status
    assert (error(response)["type"], error(response)["code"]) == (kind, code)
    if kind == "connect_possibly_charged":
        assert "do not resend it" in error(response)["message"]
    if code == "connect-failed":
        assert "bug" not in error(response)["message"]


def test_a_spent_top_up_budget_is_not_charged(
    client: TestClient, fake: FakeMech
) -> None:
    """A top-up the token's budget refused sent nothing."""
    failure = MechError("top-up refused")
    failure.__cause__ = TopUpBudgetSpent("spent")
    fake.answer = failure
    response = post(client)
    assert response.status_code == 403
    assert error(response)["type"] == "connect_not_charged"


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
    response = post(client, {"model": "chat", "messages": MESSAGES, "timeout": 60})
    assert response.status_code == 424
    body = error(response)
    assert (body["type"], body["code"]) == ("connect_charged", "mech-answer-pending")
    assert "paid (42 base units)" in body["message"]
    assert "within 60s" in body["message"]
    assert (body["payment"], body["pending_request_ids"]) == (42, ["0xreq"])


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


def test_any_mech_models_serve_each_chain() -> None:
    """The test interface's: no mech named, no cap, the first chain the default."""
    models = completions.any_mech_models(["one", "two"])
    assert models.default == "chat@one"
    assert models.models["chat@two"] == ChatModel("two", None, None)
    assert completions.any_mech_models([]).default is None
