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
import typing as t
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from connect import texts
from connect.activity import ActivityLog
from connect.config import AppConfig
from connect.payloads import PayloadGate, PayloadRefused, PayloadStore, SafeCall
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


def test_the_rest_preflight_answers_a_token_s_cap_refusal(client: TestClient) -> None:
    """A capped token's preflight reads its cap refusal, drawing nothing."""
    capped = _mint(client, max_value_per_tx={"native": 1})
    answer = client.post(
        "/preflight-transaction", json=REST_SEND, headers=_bearer(capped)
    ).json()
    assert answer["permitted"] is False
    assert "token-cap-per-tx" in answer["rule"]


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


def test_a_required_token_sends_only_by_payload_id(
    client: TestClient, fake_w3: FakeW3, store_path: Path
) -> None:
    """Without an id, every send surface refuses it, audited; with one, it sends."""
    strict = _mint(client, require_payload_id=True)
    required = texts.payload_refusal("payload-required", texts.PAYLOAD_REQUIRED)
    assert _error(client, "safe_transaction", SEND, strict) == required
    assert _refusals(store_path)[-1]["rule"] == "payload-required"
    eoa = {"chain": "testchain", "to": RECIPIENT, "value": "5"}
    assert _error(client, "send_transaction", eoa, strict) == required
    assert _refusals(store_path)[-1]["via_safe"] is False
    rest = client.post("/safe-transaction", json=REST_SEND, headers=_bearer(strict))
    assert rest.status_code == 400
    assert rest.json()["detail"] == required
    rest_eoa = client.post(
        "/sign-and-send",
        json={"chain": "testchain", "to": RECIPIENT, "value": 5},
        headers=_bearer(strict),
    )
    assert rest_eoa.status_code == 400
    assert not fake_w3.eth.sent
    tool_answer(_call(client, "preflight_transaction", SEND, strict))
    tool_answer(
        _call(
            client, "safe_transaction", {**SEND, "payload_id": CALL.payload_id}, strict
        )
    )
    assert len(fake_w3.eth.sent) == 1


def test_a_child_cannot_lift_its_parent_s_requirement(client: TestClient) -> None:
    """Inherited as an OR: a descendant minted with False still requires an id."""
    strict = _mint(client, require_payload_id=True)
    child = _mint(client, strict, require_payload_id=False)
    assert "payload-required" in _error(client, "safe_transaction", SEND, child)
    loose = _mint(client)
    tool_answer(_call(client, "preflight_transaction", SEND, loose))
    tool_answer(_call(client, "safe_transaction", SEND, loose))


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


def test_a_required_token_signs_no_digest(
    client: TestClient, fake_w3: FakeW3, store_path: Path
) -> None:
    """MCP and HTTP refuse a required token's digest, audited; a loose one signs."""
    strict = _mint(client, require_payload_id=True)
    digest = {"digest": "0x" + "11" * 32}
    refused = _grant_error(client, "sign_message", digest, strict)
    assert texts.PAYLOAD_SIGN_REFUSED in refused
    assert _refusals(store_path)[-1]["rule"] == "payload-required"
    rest = client.post("/sign-message", json=digest, headers=_bearer(strict))
    assert rest.status_code == 403
    assert texts.PAYLOAD_SIGN_REFUSED in rest.json()["detail"]
    assert _refusals(store_path)[-1]["rule"] == "payload-required"
    loose = _mint(client)
    assert "signature" in tool_answer(_call(client, "sign_message", digest, loose))
    signed = client.post("/sign-message", json=digest, headers=_bearer(loose))
    assert signed.status_code == 200
    assert not fake_w3.eth.sent


def test_a_required_token_is_held_with_payload_ids_off(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
    make_app: t.Callable,
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    fake_w3: FakeW3,
    store_path: Path,
) -> None:
    """Switch off, scoped tokens on: every send surface and the digest refuse it."""
    switches = dataclasses.replace(PRODUCTION, payload_ids=False, scoped_tokens=True)
    with _app(make_app, test_signer, app_config, activity, switches) as client:
        strict = _mint(client, require_payload_id=True)
        required = texts.payload_refusal("payload-required", texts.PAYLOAD_REQUIRED)
        assert _error(client, "safe_transaction", SEND, strict) == required
        eoa = {"chain": "testchain", "to": RECIPIENT, "value": "5"}
        assert _error(client, "send_transaction", eoa, strict) == required
        rest = client.post("/safe-transaction", json=REST_SEND, headers=_bearer(strict))
        assert (rest.status_code, rest.json()["detail"]) == (400, required)
        rest_eoa = client.post(
            "/sign-and-send",
            json={"chain": "testchain", "to": RECIPIENT, "value": 5},
            headers=_bearer(strict),
        )
        assert (rest_eoa.status_code, rest_eoa.json()["detail"]) == (400, required)
        digest = {"digest": "0x" + "11" * 32}
        signed = _grant_error(client, "sign_message", digest, strict)
        assert texts.PAYLOAD_SIGN_REFUSED in signed
        rest_sign = client.post("/sign-message", json=digest, headers=_bearer(strict))
        assert rest_sign.status_code == 403
        assert texts.PAYLOAD_SIGN_REFUSED in rest_sign.json()["detail"]
    rules = [entry["rule"] for entry in _refusals(store_path)]
    assert rules == ["payload-required"] * 6
    assert not fake_w3.eth.sent


def test_a_required_grant_is_held_even_with_the_switch_off() -> None:
    """Fail closed: with no store, a required token still sends nothing unbound."""
    records: list[dict] = []
    gate = PayloadGate(
        None, requires=lambda token: True, record=lambda kind, **f: records.append(f)
    )
    with pytest.raises(PayloadRefused) as refused:
        gate.bind("tok", CALL, None, None)
    assert refused.value.rule == "payload-required"
    assert gate.issue("tok", CALL) is None
    loose = PayloadGate(None, requires=lambda token: False, record=records.append)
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


async def test_an_in_process_call_is_bound_in_the_tool(mcp: FastMCP) -> None:
    """A call made in process carries no request, so the tool binds its id."""
    with pytest.raises(ToolError) as refused:
        await mcp.call_tool("safe_transaction", {**SEND, "payload_id": "0" * 64})
    assert str(refused.value) == texts.payload_refusal(
        "payload-unknown", texts.PAYLOAD_UNKNOWN
    )
