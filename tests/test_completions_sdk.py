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

"""POST /v1/chat/completions read by stock clients: the OpenAI SDK, and LiteLLM."""

import importlib
import os
import typing as t

import pytest
from fastapi.testclient import TestClient

from connect.activity import ActivityLog
from connect.config import AppConfig
from connect.mech_types import MechAnswerUnknown, MechNotSent, MechRefused
from connect.server.completions import ChatModel, ChatModels
from connect.signer import Signer

from tests.test_completions import CAP, FakeMech, MECH, TOKEN

# Without the SDK this file skips, unless CONNECT_REQUIRE_SDK is set: tox's
# SDK run sets it, so a broken overlay fails there. See testenv:unit-tests.
if os.environ.get("CONNECT_REQUIRE_SDK"):
    importlib.import_module("openai")
else:
    pytest.importorskip("openai")

import openai  # noqa: E402  # pylint: disable=wrong-import-position

MESSAGES = [{"role": "user", "content": "hello"}]


@pytest.fixture(name="sdk")
def sdk_fixture(
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    make_app: t.Callable,
) -> tuple[t.Any, FakeMech]:
    """Return a stock OpenAI client of the app, its mech a fake paid in USDC on base."""
    app = make_app(test_signer, app_config, activity, token=TOKEN)
    app.state.chat_models = ChatModels(
        {"chat@base": ChatModel("base", MECH, CAP)}, "chat@base"
    )
    fake = FakeMech()
    fake.answer = {**fake.answer, "payment": 1500, "payment_info": {"type": "usdc"}}
    app.state.mech.request = fake.request
    client = openai.OpenAI(
        base_url="http://127.0.0.1:8716/v1",
        api_key=TOKEN,
        max_retries=0,
        http_client=TestClient(app, base_url="http://127.0.0.1:8716"),
    )
    return client, fake


def test_the_sdk_reads_a_completion_and_its_cost(sdk: tuple[t.Any, FakeMech]) -> None:
    """Non-streamed: the content, the token counts and OpenRouter's `usage.cost`."""
    client, fake = sdk
    completion = client.chat.completions.create(model="chat", messages=MESSAGES)
    assert completion.choices[0].message.content == "hi there"
    assert completion.usage.total_tokens == 5
    assert completion.usage.cost == pytest.approx(0.0015)
    assert len(fake.calls) == 1


def test_the_sdk_reads_a_stream(sdk: tuple[t.Any, FakeMech]) -> None:
    """`stream=True`: the content, then `stop`, and no usage unless asked for."""
    client, _ = sdk
    chunks = list(
        client.chat.completions.create(model="chat", messages=MESSAGES, stream=True)
    )
    assert "".join(c.choices[0].delta.content or "" for c in chunks) == "hi there"
    assert chunks[0].choices[0].delta.role == "assistant"
    assert chunks[-1].choices[0].finish_reason == "stop"
    assert all(c.usage is None for c in chunks)


def test_the_sdk_reads_a_stream_with_usage(sdk: tuple[t.Any, FakeMech]) -> None:
    """`include_usage`: a last chunk with no choices carries the usage and its cost."""
    client, fake = sdk
    chunks = list(
        client.chat.completions.create(
            model="chat",
            messages=MESSAGES,
            stream=True,
            stream_options={"include_usage": True},
        )
    )
    *answer, last = chunks
    assert last.choices == []
    assert last.usage.prompt_tokens == 3
    assert last.usage.completion_tokens == 2
    assert last.usage.cost == pytest.approx(0.0015)
    assert answer[-1].choices[0].finish_reason == "stop"
    assert len(fake.calls) == 1


def test_the_sdk_reads_a_refusal_before_the_stream_as_its_error(
    sdk: tuple[t.Any, FakeMech],
) -> None:
    """An unknown model refused before payment is the SDK's NotFoundError."""
    client, fake = sdk
    with pytest.raises(openai.NotFoundError) as refused:
        client.chat.completions.create(model="gpt-5", messages=MESSAGES, stream=True)
    assert refused.value.code == "model_not_found"
    assert fake.calls == []


@pytest.mark.parametrize(
    ("raised", "tries", "status"),
    [
        (MechNotSent("not reached"), 3, 502),  # resendable: the SDK's 2 retries
        (MechRefused("refused"), 1, 502),
        (MechAnswerUnknown("answer lost", ["0xab"]), 1, 424),
    ],
)
def test_the_sdk_s_own_retries_obey_x_should_retry(
    sdk: tuple[t.Any, FakeMech],
    monkeypatch: pytest.MonkeyPatch,
    raised: Exception,
    tries: int,
    status: int,
) -> None:
    """The default `max_retries=2`: only a refusal before anything was posted is resent."""
    monkeypatch.setattr(  # no backoff sleeps in a test
        openai._base_client.BaseClient,  # pylint: disable=protected-access
        "_calculate_retry_timeout",
        lambda *args, **kwargs: 0.0,
    )
    client, fake = sdk
    fake.answer = raised
    with pytest.raises(openai.APIStatusError) as failed:
        client.with_options(max_retries=2).chat.completions.create(
            model="chat", messages=MESSAGES
        )
    assert failed.value.status_code == status
    assert len(fake.calls) == tries


def test_litellm_builds_the_stream_back_into_one_answer(
    sdk: tuple[t.Any, FakeMech],
) -> None:
    """The stream rebuilt by LiteLLM's `stream_chunk_builder`, where installed."""
    litellm = pytest.importorskip("litellm")
    client, _ = sdk
    chunks = list(
        client.chat.completions.create(
            model="chat",
            messages=MESSAGES,
            stream=True,
            stream_options={"include_usage": True},
        )
    )
    built = litellm.stream_chunk_builder(
        [litellm.ModelResponse(stream=True, **c.model_dump()) for c in chunks]
    )
    assert built.choices[0].message.content == "hi there"
    assert built.usage.total_tokens == 5
