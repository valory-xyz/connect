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

"""Payload ids across surfaces and grants: REST, required ids, families, caps."""

import dataclasses
import functools
import typing as t
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from connect import texts
from connect.activity import ActivityLog
from connect.config import AppConfig
from connect.guard import GuardError
from connect.payloads import PayloadGate, PayloadRefused, PayloadStore, SafeCall
from connect.send_cache import IdempotencyCache
from connect.server import mcp_tools
from connect.server.auth import GrantRefused, TokenGrant
from connect.signer import Signer
from connect.signer_errors import SignerError
from connect.switches import PRODUCTION, Switches, TEST_INTERFACE

from tests.conftest import (
    FakeW3,
    TOKEN_EXPIRES_AT,
    advance_token_clock,
    audit_entries,
    grant_store,
    mcp_call,
    rpc_message,
    tool_answer,
    tool_error,
)

WORKSPACE = "payload-grants-token"  # nosec B105
RECIPIENT = "0x" + "aa" * 20
SEND = {"chain": "testchain", "target": RECIPIENT, "value": "5", "data": "0xabcd"}
REST_SEND = {"chain": "testchain", "target": RECIPIENT, "value": 5, "data": "0xabcd"}
CALL = SafeCall.of("testchain", RECIPIENT, 5, "0xabcd")
LIVE = {"expires_at": TOKEN_EXPIRES_AT}


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _app(
    make_app: t.Callable,
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    switches: Switches,
) -> TestClient:
    """Return a client over the real app at `switches`."""
    app = make_app(
        test_signer, app_config, activity, token=WORKSPACE, switches=switches
    )
    return TestClient(app, base_url="http://127.0.0.1:8716")


@pytest.fixture(name="client")
def client_fixture(
    make_app: t.Callable,
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
) -> t.Iterator[TestClient]:
    """HTTP client over the real app as Pearl runs it."""
    with _app(make_app, test_signer, app_config, activity, PRODUCTION) as client:
        yield client


def _mint(client: TestClient, parent: str = WORKSPACE, **grant: t.Any) -> str:
    """Mint a token from `parent`; every scope but mech unless told otherwise."""
    body = {"scopes": ["read", "tx"], **LIVE, **grant}
    answer = client.post("/tokens", json=body, headers=_bearer(parent))
    assert answer.status_code == 200, answer.text
    return answer.json()["token"]


def _call(
    client: TestClient, tool: str, arguments: dict, token: str = WORKSPACE
) -> t.Any:
    """Call one tool through the real `/mcp` mount."""
    return mcp_call(client, token, "tools/call", {"name": tool, "arguments": arguments})


def _error(
    client: TestClient, tool: str, arguments: dict, token: str = WORKSPACE
) -> str:
    """Return the error text a tool call reads through the transport."""
    return tool_error(rpc_message(_call(client, tool, arguments, token)))


def _grant_error(
    client: TestClient, tool: str, arguments: dict, token: str = WORKSPACE
) -> str:
    """Return the JSON-RPC error message the mount answers a grant refusal."""
    return rpc_message(_call(client, tool, arguments, token))["error"]["message"]


def _refusals(store_path: Path) -> list[dict]:
    """Return the audited refusals."""
    return [e for e in audit_entries(store_path) if e["kind"] == "refusal"]


# REST


def test_the_rest_preflight_answers_the_mcp_tool_s_answer(
    client: TestClient, fake_w3: FakeW3
) -> None:
    """POST /preflight-transaction issues the id the MCP tool would."""
    answer = client.post(
        "/preflight-transaction", json=REST_SEND, headers=_bearer(WORKSPACE)
    )
    assert answer.status_code == 200, answer.text
    assert answer.json() == {"permitted": True, "payload_id": CALL.payload_id}
    hex_value = client.post(
        "/preflight-transaction",
        json={**REST_SEND, "value": "0x5"},
        headers=_bearer(WORKSPACE),
    )
    assert hex_value.json()["payload_id"] == CALL.payload_id
    refused = client.post(
        "/preflight-transaction",
        json={"chain": "testchain", "target": "0x" + "22" * 20},
        headers=_bearer(WORKSPACE),
    )
    assert refused.json() == {"permitted": False, "rule": texts.GUARD_NO_SELF_CALL}
    assert not fake_w3.eth.sent


@pytest.mark.parametrize(
    "call",
    [
        {"chain": "gnosiss", "target": RECIPIENT},  # an unknown chain
        {"chain": "testchain", "target": "0x" + "22" * 20},  # the guardrail
    ],
)
def test_both_preflights_word_a_refusal_alike(client: TestClient, call: dict) -> None:
    """The REST and MCP preflights answer one refusal, in Connect's own words."""
    rest = client.post("/preflight-transaction", json=call, headers=_bearer(WORKSPACE))
    mcp = tool_answer(_call(client, "preflight_transaction", call))
    assert rest.json() == mcp
    assert mcp["permitted"] is False
    if call["chain"] == "gnosiss":
        assert mcp["rule"] == texts.unknown_chain("gnosiss", ["testchain"])


def test_a_signer_error_s_text_is_its_first_argument() -> None:
    """The text a refusal reads is the wording Connect raised, or empty."""
    assert SignerError("refused", 1).text == "refused"
    assert SignerError().text == ""


def test_the_rest_preflight_answers_a_token_s_cap_refusal(
    client: TestClient, store_path: Path
) -> None:
    """A capped token's preflight reads its cap refusal, audited as checked."""
    capped = _mint(client, max_value_per_tx={"native": 1})
    answer = client.post(
        "/preflight-transaction", json=REST_SEND, headers=_bearer(capped)
    ).json()
    assert answer["permitted"] is False
    assert "token-cap-per-tx" in answer["rule"]
    checked = [e for e in audit_entries(store_path) if e["kind"] == "checked"][-1]
    assert checked["allowed"] is False
    assert checked["reason"] == answer["rule"]


def test_the_rest_preflight_needs_the_read_scope(
    client: TestClient, store_path: Path
) -> None:
    """A token without `read` is refused the route; a read-only one is answered."""
    mech_only = _mint(client, scopes=["mech"], max_mech_payment_per_session=1)
    refused = client.post(
        "/preflight-transaction", json=REST_SEND, headers=_bearer(mech_only)
    )
    assert refused.status_code == 403
    assert "token-scope" in refused.json()["detail"]
    assert _refusals(store_path)[-1]["path"] == "/preflight-transaction"
    reader = _mint(client, scopes=["read"])
    answer = client.post(
        "/preflight-transaction", json=REST_SEND, headers=_bearer(reader)
    )
    assert answer.status_code == 200  # read reaches it; the send's tx scope it lacks
    assert answer.json()["permitted"] is False
    assert "token-scope" in answer.json()["rule"]


def test_a_rest_send_binds_to_its_id_on_either_surface(
    client: TestClient, fake_w3: FakeW3, store_path: Path
) -> None:
    """An id issued over MCP binds a REST send, once; a changed call is a 400."""
    tool_answer(_call(client, "preflight_transaction", SEND))
    changed = client.post(
        "/safe-transaction",
        json={**REST_SEND, "value": 6, "payload_id": CALL.payload_id},
        headers=_bearer(WORKSPACE),
    )
    assert changed.status_code == 400
    assert changed.json()["detail"] == texts.payload_refusal(
        "payload-mismatch", texts.payload_mismatch(["value"])
    )
    assert _refusals(store_path)[-1]["rules"] == ["payload-mismatch"]
    sent = client.post(
        "/safe-transaction",
        json={**REST_SEND, "payload_id": CALL.payload_id},
        headers=_bearer(WORKSPACE),
    )
    assert sent.status_code == 200, sent.text
    assert len(fake_w3.eth.sent) == 1
    again = client.post(
        "/safe-transaction",
        json={**REST_SEND, "payload_id": CALL.payload_id},
        headers=_bearer(WORKSPACE),
    )
    assert again.status_code == 400
    assert "payload-spent" in again.json()["detail"]
    assert len(fake_w3.eth.sent) == 1


def test_an_id_issued_over_rest_binds_an_mcp_send(
    client: TestClient, fake_w3: FakeW3
) -> None:
    """One gate behind both surfaces."""
    client.post("/preflight-transaction", json=REST_SEND, headers=_bearer(WORKSPACE))
    tool_answer(
        _call(client, "safe_transaction", {**SEND, "payload_id": CALL.payload_id})
    )
    assert len(fake_w3.eth.sent) == 1


def test_the_test_interface_s_rest_surface_is_main_s(  # pylint: disable=too-many-arguments
    make_app: t.Callable,
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    fake_w3: FakeW3,
) -> None:
    """Off: no preflight route, and `payload_id` is an unknown parameter."""
    with _app(make_app, test_signer, app_config, activity, TEST_INTERFACE) as client:
        missing = client.post(
            "/preflight-transaction", json=REST_SEND, headers=_bearer(WORKSPACE)
        )
        assert missing.status_code in (404, 405)
        refused = client.post(
            "/safe-transaction",
            json={**REST_SEND, "payload_id": CALL.payload_id},
            headers=_bearer(WORKSPACE),
        )
        assert refused.status_code == 422
        assert "unknown parameter 'payload_id'" in refused.text
        taken = refused.text.split("this call takes ")[1].split('"')[0]
        assert "payload_id" not in taken
        assert "target" in taken
    assert not fake_w3.eth.sent


# required mode


REQUIRED = texts.payload_refusal("payload-required", texts.PAYLOAD_REQUIRED)
DIGEST = {"digest": "0x" + "11" * 32}
EOA = {"chain": "testchain", "to": RECIPIENT, "value": "5"}
REST_EOA = {"chain": "testchain", "to": RECIPIENT, "value": 5}
SURFACES = ["mcp", "rest"]
ACTIONS = ["safe", "eoa", "digest"]
# what each refused action reads, on either surface: the safe send is unbound,
# the EOA send and the digest are refused by the grant
EXPECTED = {
    "safe": texts.PAYLOAD_REQUIRED,
    "eoa": texts.PAYLOAD_REQUIRED,
    "digest": texts.PAYLOAD_SIGN_REFUSED,
}


def _refused(client: TestClient, surface: str, action: str, token: str) -> str:
    """Try `action` by `token` on `surface`, unbound; return the refusal it reads."""
    if surface == "mcp":
        if action == "safe":
            return _error(client, "safe_transaction", SEND, token)
        tool, arguments = (
            ("send_transaction", EOA) if action == "eoa" else ("sign_message", DIGEST)
        )
        return _grant_error(client, tool, arguments, token)
    path, body, status = {
        "safe": ("/safe-transaction", REST_SEND, 400),
        "eoa": ("/sign-and-send", REST_EOA, 403),
        "digest": ("/sign-message", DIGEST, 403),
    }[action]
    answer = client.post(path, json=body, headers=_bearer(token))
    assert answer.status_code == status, answer.text
    return answer.json()["detail"]


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("surface", SURFACES)
def test_a_required_token_is_refused_every_unbound_action(
    client: TestClient, fake_w3: FakeW3, store_path: Path, surface: str, action: str
) -> None:
    """Each surface refuses a required token's unbound send and digest, audited."""
    strict = _mint(client, require_payload_id=True)
    refusal = _refused(client, surface, action, strict)
    assert "rule 'payload-required'" in refusal
    assert EXPECTED[action] in refusal
    if action == "safe":
        assert refusal == REQUIRED
    assert _refusals(store_path)[-1]["rule"] == "payload-required"
    assert not fake_w3.eth.sent


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("surface", SURFACES)
def test_a_child_cannot_lift_its_parent_s_requirement(
    client: TestClient, fake_w3: FakeW3, surface: str, action: str
) -> None:
    """Inherited as an OR: a descendant minted with False is refused alike."""
    strict = _mint(client, require_payload_id=True)
    child = _mint(client, strict, require_payload_id=False)
    assert EXPECTED[action] in _refused(client, surface, action, child)
    assert not fake_w3.eth.sent


def test_a_required_token_sends_by_payload_id(
    client: TestClient, fake_w3: FakeW3
) -> None:
    """With a permitted preflight's id, a required token sends; a loose one need not."""
    strict = _mint(client, require_payload_id=True)
    tool_answer(_call(client, "preflight_transaction", SEND, strict))
    tool_answer(
        _call(
            client, "safe_transaction", {**SEND, "payload_id": CALL.payload_id}, strict
        )
    )
    loose = _mint(client)
    tool_answer(_call(client, "safe_transaction", SEND, loose))
    assert "signature" in tool_answer(_call(client, "sign_message", DIGEST, loose))
    assert len(fake_w3.eth.sent) == 2


def test_requires_payload_id_reads_the_whole_lineage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No token and scoped tokens off read as not required; a pruned one as required."""
    store = grant_store(WORKSPACE)
    strict = store.mint(
        WORKSPACE, TokenGrant(scopes=("tx",), require_payload_id=True, **LIVE)
    )
    assert store.requires_payload_id(strict) is True
    assert store.requires_payload_id(WORKSPACE) is False
    assert store.requires_payload_id(None) is False
    off = grant_store(WORKSPACE, scoped=False)
    flagged = off.mint(
        WORKSPACE, TokenGrant(scopes=("tx",), require_payload_id=True, **LIVE)
    )
    assert off.requires_payload_id(flagged) is False
    short = store.mint(
        WORKSPACE,
        TokenGrant(scopes=("tx",), require_payload_id=True, expires_at=2_000_000_000),
    )
    advance_token_clock(monkeypatch, 10**10)
    store.mint(WORKSPACE, TokenGrant(scopes=("tx",), expires_at=10**12))  # prunes
    assert store.requires_payload_id(short) is True  # fails closed


def test_a_broken_lineage_reads_as_required(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed: a lineage that cannot be read requires an id."""
    store = grant_store(WORKSPACE)
    loose = store.mint(WORKSPACE, TokenGrant(scopes=("tx",), **LIVE))
    assert store.requires_payload_id(loose) is False

    def broken(key: str) -> t.NoReturn:
        """Refuse every lineage, as a pruned ancestor does."""
        raise GrantRefused("token-expired", f"no lineage for {key}")

    monkeypatch.setattr(store, "_lineage", broken)
    assert store.requires_payload_id(loose) is True


def test_a_required_token_is_held_with_payload_ids_off(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    make_app: t.Callable,
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    fake_w3: FakeW3,
    store_path: Path,
) -> None:
    """Switch off, scoped tokens on: every surface refuses every unbound action."""
    switches = dataclasses.replace(PRODUCTION, payload_ids=False, scoped_tokens=True)
    with _app(make_app, test_signer, app_config, activity, switches) as client:
        strict = _mint(client, require_payload_id=True)
        for surface in SURFACES:
            for action in ACTIONS:
                refusal = _refused(client, surface, action, strict)
                assert EXPECTED[action] in refusal, (surface, action)
    rules = [entry["rule"] for entry in _refusals(store_path)]
    assert rules == ["payload-required"] * 6
    assert not fake_w3.eth.sent


def test_a_required_grant_is_held_even_with_the_switch_off() -> None:
    """Fail closed: with no store, a required token still sends nothing unbound."""
    records: list[dict] = []
    gate = PayloadGate(
        None,
        requires=lambda token: True,
        record=lambda kind, **f: records.append(f),
        held=lambda request_id: True,
    )
    with pytest.raises(PayloadRefused) as refused:
        gate.bind("tok", CALL, None, None)
    assert refused.value.rule == "payload-required"
    assert gate.issue("tok", CALL) is None
    loose = PayloadGate(
        None,
        requires=lambda token: False,
        record=records.append,
        held=lambda request_id: True,
    )
    loose.bind("tok", CALL, "anything", None)  # never read at the off position
    assert records[0]["rule"] == "payload-required"


# families


def test_the_family_is_the_token_minted_from_the_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The root, its children, and every descendant under the child it came from."""
    store = grant_store(WORKSPACE)
    child = store.mint(WORKSPACE, TokenGrant(scopes=("tx",), **LIVE))
    grandchild = store.mint(child, TokenGrant(scopes=("tx",), **LIVE))
    great = store.mint(grandchild, TokenGrant(scopes=("tx",), **LIVE))
    other = store.mint(WORKSPACE, TokenGrant(scopes=("tx",), **LIVE))
    assert store.family(None) is None
    assert store.family(WORKSPACE) != store.family(child)
    assert store.family(child) == store.family(grandchild) == store.family(great)
    assert store.family(other) not in (store.family(child), store.family(WORKSPACE))
    assert store.family("never-issued") not in (None, store.family(WORKSPACE))
    # a pruned token is no longer anyone's descendant: a family of its own
    short = store.mint(WORKSPACE, TokenGrant(scopes=("tx",), expires_at=2_000_000_000))
    below = store.mint(short, TokenGrant(scopes=("tx",), expires_at=2_000_000_000))
    assert store.family(below) == store.family(short)
    advance_token_clock(monkeypatch, 10**10)
    store.mint(WORKSPACE, TokenGrant(scopes=("tx",), expires_at=10**12))  # prunes
    assert store.family(below) != store.family(short)


def test_1023_descendants_of_one_root_never_evict_another_root_s_ids() -> None:
    """The probe: one family floods the store; the victim's family keeps its ids."""
    victim_ids = [SafeCall.of("testchain", RECIPIENT, v, "0x") for v in range(4)]
    attackers = [f"descendant-{i}" for i in range(1023)]
    family = {**{a: "root-a" for a in attackers}, "victim": "root-b"}
    store = PayloadStore(
        per_token=4, limit=1024, family=lambda token: family[str(token)]
    )
    issued = [store.issue("victim", call) for call in victim_ids]
    for attacker in attackers:  # each holds as many ids as the victim
        for value in range(4):
            store.issue(attacker, SafeCall.of("testchain", RECIPIENT, value, "0x"))
    for pid, call in zip(issued, victim_ids):
        store.redeem("victim", pid, call, None)


def test_a_minted_family_never_evicts_another_through_the_grant_store() -> None:
    """The same, over real tokens: as many descendants as the live-token limit allows."""
    grants = grant_store(WORKSPACE)
    grant = TokenGrant(scopes=("tx",), **LIVE)
    root_a = grants.mint(WORKSPACE, grant)
    victim = grants.mint(WORKSPACE, grant)
    children = [grants.mint(root_a, grant) for _ in range(63)]
    descendants = list(children)
    for child in children:  # the workspace, root A and the victim make 1024
        for _ in range(16):
            if len(descendants) < 1021:
                descendants.append(grants.mint(child, grant))
    assert len(descendants) == 1021
    store = PayloadStore(per_token=2, limit=100, family=grants.family)
    victim_calls = [SafeCall.of("testchain", RECIPIENT, v, "0x") for v in (1, 2)]
    victim_ids = [store.issue(victim, call) for call in victim_calls]
    for token in [root_a, *descendants]:
        for value in (1, 2):
            store.issue(token, SafeCall.of("testchain", RECIPIENT, value, "0x"))
    for pid, call in zip(victim_ids, victim_calls):
        store.redeem(victim, pid, call, None)


# the cap is drawn only after the payload binds


def test_a_refused_payload_draws_nothing_on_the_session_budget(
    client: TestClient, fake_w3: FakeW3
) -> None:
    """A wrong, unknown or missing (when required) id leaves the budget whole."""
    capped = _mint(client, max_value_per_session={"native": 5})
    tool_answer(_call(client, "preflight_transaction", SEND, capped))
    for refused in (
        {**SEND, "payload_id": "0" * 64},  # unknown
        {**SEND, "data": "0xabce", "payload_id": CALL.payload_id},  # mismatch
    ):
        assert "payload: rule" in _error(client, "safe_transaction", refused, capped)
    strict = _mint(client, require_payload_id=True, max_value_per_session={"native": 5})
    assert "payload-required" in _error(client, "safe_transaction", SEND, strict)
    assert not fake_w3.eth.sent
    # the whole budget is still there: each spends all 5 of its 5
    tool_answer(
        _call(
            client, "safe_transaction", {**SEND, "payload_id": CALL.payload_id}, capped
        )
    )
    tool_answer(_call(client, "preflight_transaction", SEND, strict))
    tool_answer(
        _call(
            client, "safe_transaction", {**SEND, "payload_id": CALL.payload_id}, strict
        )
    )
    assert len(fake_w3.eth.sent) == 2


def test_a_refused_rest_payload_draws_nothing_on_the_session_budget(
    client: TestClient, fake_w3: FakeW3
) -> None:
    """Over REST too: a refused id or a refused EOA send leaves the budget whole."""
    capped = _mint(client, max_value_per_session={"native": 5})
    client.post("/preflight-transaction", json=REST_SEND, headers=_bearer(capped))
    for refused in (
        {**REST_SEND, "payload_id": "0" * 64},  # unknown
        {**REST_SEND, "data": "0xabce", "payload_id": CALL.payload_id},  # mismatch
    ):
        answer = client.post("/safe-transaction", json=refused, headers=_bearer(capped))
        assert answer.status_code == 400
        assert "payload: rule" in answer.json()["detail"]
    sent = client.post(
        "/safe-transaction",
        json={**REST_SEND, "payload_id": CALL.payload_id},
        headers=_bearer(capped),
    )
    assert sent.status_code == 200, sent.text  # all 5 of its 5
    strict = _mint(client, require_payload_id=True, max_value_per_session={"native": 5})
    eoa = client.post("/sign-and-send", json=REST_EOA, headers=_bearer(strict))
    assert eoa.status_code == 403
    client.post("/preflight-transaction", json=REST_SEND, headers=_bearer(strict))
    bound = client.post(
        "/safe-transaction",
        json={**REST_SEND, "payload_id": CALL.payload_id},
        headers=_bearer(strict),
    )
    assert bound.status_code == 200, bound.text  # the refused EOA send drew none
    assert len(fake_w3.eth.sent) == 2


def _send_mcp(client: TestClient, request_id: str) -> t.Any:
    """Send the preflighted call over MCP under `request_id`."""
    arguments = {**SEND, "payload_id": CALL.payload_id, "request_id": request_id}
    return _call(client, "safe_transaction", arguments)


def _send_rest(client: TestClient, request_id: str) -> t.Any:
    """Send the preflighted call over REST under `request_id`."""
    body = {**REST_SEND, "payload_id": CALL.payload_id, "request_id": request_id}
    return client.post("/safe-transaction", json=body, headers=_bearer(WORKSPACE))


def _sent(surface: str, answer: t.Any) -> str:
    """Return the hash a send answered."""
    if surface == "mcp":
        return tool_answer(answer)["tx_hash"]
    assert answer.status_code == 200, answer.text
    return answer.json()["tx_hash"]


def _spent(surface: str, answer: t.Any) -> str:
    """Return the refusal a send answered."""
    if surface == "mcp":
        return tool_error(rpc_message(answer))
    assert answer.status_code == 400, answer.text
    return answer.json()["detail"]


@pytest.mark.parametrize("surface", SURFACES)
def test_a_retry_under_its_request_id_sends_once(
    client: TestClient,
    fake_w3: FakeW3,
    test_signer: Signer,
    monkeypatch: pytest.MonkeyPatch,
    surface: str,
) -> None:
    """A repeat the signer holds answers the first send; another id is spent."""
    send = _send_mcp if surface == "mcp" else _send_rest
    tool_answer(_call(client, "preflight_transaction", SEND))
    first = _sent(surface, send(client, "r1"))
    assert _sent(surface, send(client, "r1")) == first
    assert len(fake_w3.eth.sent) == 1
    assert "payload-spent" in _spent(surface, send(client, "r2"))
    monkeypatch.setattr(test_signer, "holds_request", lambda *a, **k: False)
    assert "payload-spent" in _spent(surface, send(client, "r1"))
    assert len(fake_w3.eth.sent) == 1


@pytest.mark.parametrize("surface", SURFACES)
def test_a_held_retry_past_the_ttl_replays(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    make_app: t.Callable,
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
    surface: str,
) -> None:
    """301 s on, a repeat the signer holds answers the first hash, sending nothing."""
    now = [0.0]
    clocked = functools.partial(PayloadStore, clock=lambda: now[0])
    monkeypatch.setattr(mcp_tools, "PayloadStore", clocked)
    send = _send_mcp if surface == "mcp" else _send_rest
    with _app(make_app, test_signer, app_config, activity, PRODUCTION) as client:
        tool_answer(_call(client, "preflight_transaction", SEND))
        first = _sent(surface, send(client, "r1"))
        now[0] = 301.0
        assert _sent(surface, send(client, "r1")) == first
        assert len(fake_w3.eth.sent) == 1
        expired = _spent(surface, send(client, "r2"))  # not held: expired
        assert "payload-expired" in expired
    assert len(fake_w3.eth.sent) == 1


class _InFlight:
    """A signer request cache whose every request is still sending."""

    def holds(self, key: str) -> bool:
        """Every request is held: it is running."""
        return bool(key)

    def cached(self, key: str, stamp: str) -> str | None:
        """None has completed."""
        return None if key and stamp else key

    def run(self, key: str, stamp: str, action: t.Callable[[], str]) -> str:
        """Never reached: a held retry is replay-only."""
        raise AssertionError(f"{key} would run again ({stamp}, {action})")


def _answered(surface: str, answer: t.Any) -> str:
    """Return a refused send's text, on either surface."""
    if surface == "mcp":
        return tool_error(rpc_message(answer))
    assert answer.status_code == 400, answer.text
    return answer.json()["detail"]


@pytest.mark.parametrize("surface", SURFACES)
def test_a_held_retry_is_only_ever_a_replay(
    client: TestClient,
    fake_w3: FakeW3,
    test_signer: Signer,
    monkeypatch: pytest.MonkeyPatch,
    surface: str,
) -> None:
    """Held at the gate, forgotten by the signer since: refused, not sent fresh."""
    send = _send_mcp if surface == "mcp" else _send_rest
    tool_answer(_call(client, "preflight_transaction", SEND))
    _sent(surface, send(client, "r1"))
    # between the gate and the signer the request was forgotten: the gate
    # still reads it as held, the signer's cache no longer holds it
    monkeypatch.setattr(test_signer, "holds_request", lambda *a, **k: True)
    monkeypatch.setattr(test_signer, "_requests", IdempotencyCache())
    refused = _answered(surface, send(client, "r1"))
    assert "nothing was sent for this retry" in refused
    assert len(fake_w3.eth.sent) == 1


@pytest.mark.parametrize("surface", SURFACES)
def test_a_retry_while_the_first_send_is_in_flight_is_refused(
    client: TestClient,
    fake_w3: FakeW3,
    test_signer: Signer,
    monkeypatch: pytest.MonkeyPatch,
    surface: str,
) -> None:
    """A concurrent retry is refused as in flight, sending and drawing nothing."""
    capped = _mint(client, max_value_per_session={"native": 10})
    tool_answer(_call(client, "preflight_transaction", SEND, capped))
    first = {**SEND, "payload_id": CALL.payload_id, "request_id": "r1"}
    tool_answer(_call(client, "safe_transaction", first, capped))
    with monkeypatch.context() as patched:  # the first send, still sending
        patched.setattr(test_signer, "_requests", _InFlight())
        if surface == "mcp":
            answer = _call(client, "safe_transaction", first, capped)
        else:
            body = {**REST_SEND, "payload_id": CALL.payload_id, "request_id": "r1"}
            answer = client.post(
                "/safe-transaction", json=body, headers=_bearer(capped)
            )
        assert "already in flight" in _answered(surface, answer)
    assert len(fake_w3.eth.sent) == 1
    # the retry drew nothing: 5 of the 10 are still there for a fresh send
    other = {**SEND, "value": "5", "data": "0xabce"}
    tool_answer(_call(client, "preflight_transaction", other, capped))
    pid = SafeCall.of("testchain", RECIPIENT, 5, "0xabce").payload_id
    tool_answer(_call(client, "safe_transaction", {**other, "payload_id": pid}, capped))
    assert len(fake_w3.eth.sent) == 2


def test_a_request_id_another_token_holds_executes_nothing_twice(
    client: TestClient,
    fake_w3: FakeW3,
    test_signer: Signer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A's spent id under R, while B's send holds R: A gets B's hash, nothing new."""
    token_a, token_b = _mint(client), _mint(client)
    tool_answer(_call(client, "preflight_transaction", SEND, token_a))
    under_r = {**SEND, "payload_id": CALL.payload_id, "request_id": "R"}

    def refuse(*args: t.Any, **kwargs: t.Any) -> t.NoReturn:
        """Refuse A's first send before it is broadcast, releasing R."""
        raise GuardError(texts.GUARD_NO_SELF_CALL)

    with monkeypatch.context() as patched:
        patched.setattr(test_signer, "_guard_or_floor", refuse)
        _error(client, "safe_transaction", under_r, token_a)  # A's id is spent
    b_hash = tool_answer(
        _call(client, "safe_transaction", {**SEND, "request_id": "R"}, token_b)
    )["tx_hash"]
    assert len(fake_w3.eth.sent) == 1
    retry = _call(client, "safe_transaction", under_r, token_a)
    # the identical call under R: B's hash is answered, nothing signed anew
    assert tool_answer(retry)["tx_hash"] == b_hash
    assert len(fake_w3.eth.sent) == 1
    # and a call that differs under R is refused, never sent
    other = {**SEND, "data": "0xabce"}
    tool_answer(_call(client, "preflight_transaction", other, token_a))
    pid = SafeCall.of("testchain", RECIPIENT, 5, "0xabce").payload_id
    changed = {**other, "payload_id": pid, "request_id": "R"}
    assert "different call" in _error(client, "safe_transaction", changed, token_a)
    assert len(fake_w3.eth.sent) == 1


def test_an_id_stays_spent_when_the_guardrail_refuses_its_send(
    client: TestClient,
    fake_w3: FakeW3,
    test_signer: Signer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A refusal after the id bound does not hand the id back."""
    tool_answer(_call(client, "preflight_transaction", SEND))

    def refuse(*args: t.Any, **kwargs: t.Any) -> t.NoReturn:
        """Refuse as the guardrail does, when the send asks it."""
        raise GuardError(texts.GUARD_NO_SELF_CALL)

    with monkeypatch.context() as patched:
        patched.setattr(test_signer, "_guard_or_floor", refuse)
        refused = _error(
            client, "safe_transaction", {**SEND, "payload_id": CALL.payload_id}
        )
        assert texts.GUARD_NO_SELF_CALL in refused
    again = _error(client, "safe_transaction", {**SEND, "payload_id": CALL.payload_id})
    assert "payload-spent" in again
    assert not fake_w3.eth.sent


async def test_the_operation_is_part_of_the_binding(mcp: FastMCP) -> None:
    """An id issued for a call does not bind the same call as a delegatecall."""
    await mcp.call_tool("preflight_transaction", SEND)
    with pytest.raises(ToolError) as refused:
        await mcp.call_tool(
            "safe_transaction",
            {**SEND, "operation": 1, "payload_id": CALL.payload_id},  # DELEGATECALL
        )
    assert str(refused.value) == texts.payload_refusal(
        "payload-mismatch", texts.payload_mismatch(["operation"])
    )


def test_the_app_s_store_keeps_families_apart(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
    make_app: t.Callable,
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The production gate keys eviction by token family: a flood spares the victim."""
    small = functools.partial(PayloadStore, per_token=2, limit=4)
    monkeypatch.setattr(mcp_tools, "PayloadStore", small)
    with _app(make_app, test_signer, app_config, activity, PRODUCTION) as client:
        victim = _mint(client)
        root = _mint(client)
        flood = [_mint(client, root) for _ in range(3)]
        mine = [{**SEND, "value": str(v)} for v in (1, 2)]
        for call in mine:  # as many ids as each flooding token
            assert tool_answer(_call(client, "preflight_transaction", call, victim))[
                "permitted"
            ]
        for token in flood:
            for value in (3, 4):
                call = {**SEND, "value": str(value)}
                tool_answer(_call(client, "preflight_transaction", call, token))
        for call in mine:
            pid = SafeCall.of("testchain", RECIPIENT, int(call["value"]), "0xabcd")
            arguments = {**call, "payload_id": pid.payload_id}
            tool_answer(_call(client, "safe_transaction", arguments, victim))
    assert len(fake_w3.eth.sent) == 2


async def test_an_in_process_call_is_bound_in_the_tool(mcp: FastMCP) -> None:
    """A call made in process carries no request, so the tool binds its id."""
    with pytest.raises(ToolError) as refused:
        await mcp.call_tool("safe_transaction", {**SEND, "payload_id": "0" * 64})
    assert str(refused.value) == texts.payload_refusal(
        "payload-unknown", texts.PAYLOAD_UNKNOWN
    )
