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

"""Which requests both login checks let in, count and log, and the headers of every answer."""

import threading
import time
import typing as t
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from connect.activity import ActivityLog
from connect.config import AppConfig
from connect.server import auth_failures
from connect.server.auth_failures import (
    AuthFailureLimiter,
    MAX_AUTH_FAILURES,
    MAX_LOGGED_FAILURES,
    MORE_FAILURES,
    RATE_LIMIT_MESSAGE,
)
from connect.settings import SettingsStore
from connect.signer import Signer
from connect.switches import PRODUCTION, Switches, TEST_INTERFACE
from connect.texts import ECHO_LIMIT, UNAUTHORIZED_BODY

from tests.conftest import Clock, MCP_HEADERS, audit_entries, pay

VALID = {"Authorization": "Bearer tok"}
WRONG = {"Authorization": "Bearer nope"}
PAYEE = "0x" + "aa" * 20
FOREIGN = {"Origin": "https://site.example"}
LIST_TOOLS = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
Ask = t.Callable[[TestClient, dict[str, str]], t.Any]


def wallet(client: TestClient, headers: dict[str, str]) -> t.Any:
    """Ask a signing route."""
    return client.get("/wallet", headers=headers)


def models(client: TestClient, headers: dict[str, str]) -> t.Any:
    """Ask a completions route, whose refusals are worded as OpenAI errors."""
    return client.get("/v1/models", headers=headers)


def mcp(client: TestClient, headers: dict[str, str]) -> t.Any:
    """Ask the MCP mount."""
    return client.post("/mcp/", json=LIST_TOOLS, headers={**MCP_HEADERS, **headers})


class SlowDeque(deque):
    """A deque whose length takes a moment to read, so threads that don't take turns collide."""

    def __len__(self) -> int:
        """Return the length as it was before the pause."""
        length = super().__len__()
        time.sleep(0.002)
        return length


every_check = pytest.mark.parametrize("ask", [wallet, models, mcp])


@pytest.fixture(name="serve")
def serve_fixture(
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    make_app: t.Callable,
) -> t.Callable[[Switches], TestClient]:
    """Return a factory of clients over an app built at one switch set."""

    def _serve(switches: Switches) -> TestClient:
        app = make_app(test_signer, app_config, activity, switches=switches)
        return TestClient(app, base_url="http://127.0.0.1:8716")

    return _serve


@pytest.fixture(name="client")
def client_fixture(
    serve: t.Callable[[Switches], TestClient],
) -> t.Iterator[TestClient]:
    """Client over the app Pearl runs."""
    with serve(PRODUCTION) as client:
        yield client


@pytest.fixture(name="limiter_clock")
def limiter_clock_fixture(clock: Clock, monkeypatch: pytest.MonkeyPatch) -> Clock:
    """Hand-moved clock the limiter reads."""
    monkeypatch.setattr(auth_failures.time, "monotonic", clock)
    return clock


def failures(store_path: Path) -> list[dict]:
    """Return the failed requests in the activity log."""
    return [e for e in audit_entries(store_path) if e["kind"] == "auth_failed"]


@every_check
def test_a_valid_token_gets_in_after_wrong_ones(client: TestClient, ask: Ask) -> None:
    """However many came before it."""
    for _ in range(MAX_AUTH_FAILURES * 2):
        ask(client, WRONG)
    assert ask(client, VALID).status_code == 200


@every_check
def test_requests_without_a_token_are_not_counted(client: TestClient, ask: Ask) -> None:
    """Each answers 401, and a wrong token afterwards still gets its own 401."""
    assert {ask(client, {}).status_code for _ in range(50)} == {401}
    assert ask(client, WRONG).status_code == 401


@every_check
@pytest.mark.parametrize(
    "header",
    ["Bearer nope", "", "Bearer", "Basic dG9rOg==", "tok"],
)
def test_a_header_that_is_no_valid_token_counts(
    client: TestClient, ask: Ask, header: str
) -> None:
    """Ten answer 401, the next 429."""
    answers = [
        ask(client, {"Authorization": header}).status_code
        for _ in range(MAX_AUTH_FAILURES + 1)
    ]
    assert answers == [401] * MAX_AUTH_FAILURES + [429]


@every_check
def test_a_header_that_is_not_utf8_is_a_wrong_token(
    client: TestClient, store_path: Path, ask: Ask
) -> None:
    """Put into the scope by hand: the test client sends its headers as UTF-8."""

    async def app(scope: dict, receive: t.Any, send: t.Any) -> None:
        header = (b"authorization", b"Bearer \xff\xfe")
        scope = {**scope, "headers": [*scope["headers"], header]}
        await client.app(scope, receive, send)

    raw = TestClient(app, base_url="http://127.0.0.1:8716")
    answers = [ask(raw, {}).status_code for _ in range(MAX_AUTH_FAILURES + 1)]
    assert answers == [401] * MAX_AUTH_FAILURES + [429]
    assert failures(store_path)[0]["reason"] == "bad token"


@pytest.mark.parametrize("origin", ["http://[", "http://[x]"])
def test_a_malformed_origin_is_refused_as_a_foreign_one(
    client: TestClient, store_path: Path, origin: str
) -> None:
    """By both login checks, which log it, and by the routes that need no token."""
    headers = {"Origin": origin, **VALID}
    for ask in (wallet, mcp):
        assert ask(client, headers).status_code == 403
    assert [e["reason"] for e in failures(store_path)] == ["cross-origin"] * 2
    assert client.get("/settings", headers=headers).status_code == 403


def test_wrong_tokens_sent_at_once_are_counted_one_by_one() -> None:
    """No more than the limit answer 401, whatever thread each is on."""
    limiter, threads = AuthFailureLimiter(), MAX_AUTH_FAILURES * 3
    limiter._failures = SlowDeque()  # pylint: disable=protected-access
    start = threading.Barrier(threads)

    def count(_: int) -> bool:
        start.wait(5)
        return limiter.count_failure()

    with ThreadPoolExecutor(threads) as pool:
        assert sum(pool.map(count, range(threads))) == MAX_AUTH_FAILURES


def test_both_checks_count_together(client: TestClient) -> None:
    """Wrong tokens on one use up the other's, each answering in its own shape."""
    for ask in (wallet, mcp) * (MAX_AUTH_FAILURES // 2):
        assert ask(client, WRONG).status_code == 401
    assert wallet(client, WRONG).json() == {"detail": RATE_LIMIT_MESSAGE}
    refused = mcp(client, WRONG)
    assert (refused.status_code, refused.json()) == (429, {"error": RATE_LIMIT_MESSAGE})
    assert mcp(client, {}).json() == dict(UNAUTHORIZED_BODY)


def test_the_lockout_runs_out(client: TestClient, limiter_clock: Clock) -> None:
    """A minute after the wrong tokens; a 429 meanwhile does not extend it."""
    for _ in range(MAX_AUTH_FAILURES):
        wallet(client, WRONG)
    limiter_clock.now += 59
    for _ in range(MAX_AUTH_FAILURES):
        assert wallet(client, WRONG).status_code == 429
    limiter_clock.now += 2
    assert wallet(client, WRONG).status_code == 401


@pytest.mark.parametrize(
    ("headers", "reason"),
    [({}, "bad token"), (WRONG, "bad token"), (FOREIGN, "cross-origin")],
)
def test_failed_requests_are_logged_up_to_a_limit(
    client: TestClient,
    store_path: Path,
    limiter_clock: Clock,
    headers: dict[str, str],
    reason: str,
) -> None:
    """Ten lines and one closing line a minute, over both checks."""
    for ask in (wallet, mcp) * 25:
        ask(client, headers)
    logged = failures(store_path)
    assert [e["reason"] for e in logged] == [reason] * MAX_LOGGED_FAILURES + [
        MORE_FAILURES
    ]
    assert "path" not in logged[-1]
    limiter_clock.now += 60
    wallet(client, headers)
    assert [e["reason"] for e in failures(store_path)[len(logged) :]] == [reason]


def test_every_kind_of_failure_shares_one_log_limit(
    client: TestClient, store_path: Path
) -> None:
    """Whatever the reason, and over both checks."""
    for headers in ({}, WRONG, FOREIGN) * 5:
        wallet(client, headers)
        mcp(client, headers)
    reasons = [e["reason"] for e in failures(store_path)]
    assert len(reasons) == MAX_LOGGED_FAILURES + 1
    assert reasons.count(MORE_FAILURES) == 1


def test_steady_failures_do_not_silence_the_log(
    client: TestClient, store_path: Path, limiter_clock: Clock
) -> None:
    """The minute runs from its first failure, not its last."""
    for _ in range(MAX_LOGGED_FAILURES + 1):
        wallet(client, {})
    limiter_clock.now += 30
    wallet(client, {})
    assert failures(store_path)[-1]["reason"] == MORE_FAILURES
    limiter_clock.now += 30
    wallet(client, {})
    assert failures(store_path)[-1]["reason"] == "bad token"


def test_a_transaction_is_logged_among_failed_requests(
    client: TestClient, store_path: Path
) -> None:
    """The limit holds for failed requests alone."""
    for _ in range(50):
        wallet(client, {})
    sent = client.post(
        "/safe-transaction",
        json={
            "chain": "testchain",
            "target": PAYEE,
            "value": 16,
            "intent": pay(PAYEE, 16),
        },
        headers=VALID,
    )
    assert sent.status_code == 200, sent.text
    assert audit_entries(store_path)[-1]["tx_hash"] == sent.json()["tx_hash"]


def test_a_logged_path_is_cut(client: TestClient, store_path: Path) -> None:
    """A long one is kept to what a refusal would quote."""
    client.get("/mcp/" + "a" * 5000)
    assert len(failures(store_path)[0]["path"]) == ECHO_LIMIT


def test_the_test_interface_logs_and_answers_every_failure(
    serve: t.Callable[[Switches], TestClient], store_path: Path
) -> None:
    """No lockout and no log limit there."""
    with serve(TEST_INTERFACE) as client:
        assert {wallet(client, WRONG).status_code for _ in range(50)} == {401}
    assert len(failures(store_path)) == 50


# --- headers of every answer ----------------------------------------------


def _answers(client: TestClient) -> dict[str, t.Any]:
    asset = next(
        r.split('"')[0] for r in client.get("/").text.split('src="') if ".js" in r[:200]
    )
    return {
        "/": client.get("/"),
        "asset": client.get("/" + asset.lstrip("./")),
        "/settings": client.get("/settings"),
        "401": client.get("/wallet"),
        "403": client.get("/wallet", headers=FOREIGN),
        "404": client.get("/nothing-here"),
        "/mcp": mcp(client, VALID),
        "host": client.get("/", headers={"Host": "site.example"}),
    }


def test_every_answer_forbids_frames(client: TestClient) -> None:
    """Pages, assets, API answers and refusals."""
    answers = _answers(client)
    statuses = [a.status_code for a in answers.values()]
    assert statuses == [200, 200, 200, 401, 403, 404, 200, 400]
    for name, answer in answers.items():
        assert answer.headers.get_list("x-frame-options") == ["DENY"], name
        policies = answer.headers.get_list("content-security-policy")
        assert policies == ["frame-ancestors 'none'"], name


def crash(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> t.Any:
    """Return the answer to a request whose route raises."""

    def _raise(_store: SettingsStore) -> t.NoReturn:
        raise RuntimeError("boom")

    monkeypatch.setattr(SettingsStore, "load", _raise)
    return TestClient(
        client.app, base_url="http://127.0.0.1:8716", raise_server_exceptions=False
    ).get("/settings")


def test_an_unhandled_error_forbids_frames_too(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Starlette answers it outside the app's middleware."""
    answer = crash(client, monkeypatch)
    assert (answer.status_code, answer.text) == (500, "Internal Server Error")
    assert answer.headers["x-frame-options"] == "DENY"
    assert answer.headers["content-security-policy"] == "frame-ancestors 'none'"


def test_the_test_interface_adds_no_header(
    serve: t.Callable[[Switches], TestClient], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its answers are the reference's."""
    with serve(TEST_INTERFACE) as client:
        answers = [client.get("/wallet", headers=VALID), crash(client, monkeypatch)]
    assert [a.status_code for a in answers] == [200, 500]
    for answer in answers:
        assert not {"x-frame-options", "content-security-policy"} & set(answer.headers)
