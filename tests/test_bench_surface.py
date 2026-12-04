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


"""The MCP surface the agent sees is OnchainBench's reference surface."""

import contextlib
import dataclasses
import json
import logging
import re
import typing as t

import pytest
from eth_abi import encode as abi_encode
from fastapi.testclient import TestClient
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from pydantic import ValidationError
from web3 import Web3
from web3.exceptions import ContractLogicError

from connect import chain_read
from connect import settings as settings_module
from connect import texts
from connect.activity import ActivityLog
from connect.config import AppConfig
from connect.guard import Guard, GuardError
from connect.idempotency import InFlightError
from connect.input_errors import InputError
from connect.mech import MechError, MechService
from connect.mech_queue import HARD_CANCEL_AVAILABLE, MechQueue
from connect.safe import TRANSFER_SELECTOR
from connect.server.auth import (
    ACTION_SCOPES,
    GrantRefused,
    MAX_AUTH_FAILURES,
    RATE_LIMIT_MESSAGE,
)
from connect.server.mcp_tools import with_aliases
from connect.settings import MODE_RESTRICTED, Protected, Settings, SettingsStore
from connect.signer import Signer, SignerError
from connect.switches import PRODUCTION, Switches, TEST_INTERFACE

from tests.conftest import (
    FakeW3,
    TOKEN_EXPIRES_AT,
    approval_log,
    mcp_call,
    record_calls,
    rpc_message,
    tool_error,
)

TOKEN = "surface-test-token"  # nosec B105
RECIPIENT = "0x" + "aa" * 20
ERC20 = "0x" + "70" * 20
SPENDER = "0x" + "5e" * 20
# what each tool publishes: the reference's, with the one Connect keeps
PUBLISHED_DESCRIPTIONS = {
    **texts.TOOL_DESCRIPTIONS,
    "transaction_status": texts.TRANSACTION_STATUS_DESCRIPTION,
}
SAFE = "0x" + "22" * 20  # the test chain's service safe


@pytest.fixture
def client(
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    make_app: t.Callable,
) -> t.Iterator[TestClient]:
    """HTTP client with a valid token, over an app whose signer has its guard."""
    app = make_app(test_signer, app_config, activity, token=TOKEN)
    with TestClient(app, base_url="http://127.0.0.1:8716") as client:
        yield client


@pytest.fixture(params=[PRODUCTION, TEST_INTERFACE], ids=["pearl", "test-interface"])
def any_client(
    request: pytest.FixtureRequest,
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    make_app: t.Callable,
) -> t.Iterator[TestClient]:
    """HTTP client over an app at each switch set, for what both answer alike."""
    app = make_app(
        test_signer, app_config, activity, token=TOKEN, switches=request.param
    )
    with TestClient(app, base_url="http://127.0.0.1:8716") as client:
        yield client


def _rpc(client: TestClient, method: str, params: dict) -> dict:
    """Send one JSON-RPC request to the MCP mount and return its message."""
    return rpc_message(mcp_call(client, TOKEN, method, params))


def _tool_error(client: TestClient, name: str, arguments: dict) -> str:
    """Call a tool over the transport and return the error text the client reads."""
    return tool_error(
        _rpc(client, "tools/call", {"name": name, "arguments": arguments})
    )


async def test_both_transports_answer_alike_in_both_positions(
    any_client: TestClient, mcp: FastMCP, fake_w3: FakeW3
) -> None:
    """S16: streamable HTTP stays on in both positions, and answers as in process.

    The reference's client handles both, so this is the one Connect-only
    surface that is not switched off: the same call over the mount and in
    process reads the same, a refusal's text included.
    """
    call = {"chain": "testchain", "target": SAFE}
    params = {"name": "safe_transaction", "arguments": call}
    over_sse = mcp_call(any_client, TOKEN, "tools/call", params)
    assert over_sse.headers["content-type"].startswith("text/event-stream")
    assert tool_error(rpc_message(over_sse)) == texts.GUARD_NO_SELF_CALL
    plain = any_client.post(
        "/mcp/",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": params,
        },
        headers={
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "Authorization": f"Bearer {TOKEN}",
        },
    )
    assert rpc_message(plain) == rpc_message(over_sse)
    with pytest.raises(ToolError) as in_process:
        await mcp.call_tool("safe_transaction", call)
    assert str(in_process.value) == texts.GUARD_NO_SELF_CALL
    assert fake_w3.eth.sent == []


def test_a_guardrail_refusal_reads_as_its_constant_through_the_transport(
    any_client: TestClient, fake_w3: FakeW3
) -> None:
    """A self-call reaches the client as the reference text, nothing prepended."""
    text = _tool_error(
        any_client, "safe_transaction", {"chain": "testchain", "target": SAFE}
    )
    assert text == texts.GUARD_NO_SELF_CALL
    assert not fake_w3.eth.sent


def test_a_gate_refusal_ends_not_sent_through_the_transport(
    client: TestClient, fake_w3: FakeW3
) -> None:
    """A call breaking its intent reads as the gate's refusal, ending not-sent."""
    text = _tool_error(
        client,
        "safe_transaction",
        {
            "chain": "testchain",
            "target": RECIPIENT,
            "value": "5",
            "intent": {"spend": {"native": "5"}},
        },
    )
    assert text == (
        f"intent gate: rule 'undeclared-recipient' ({RECIPIENT}){texts.NOT_SENT_SUFFIX}"
    )
    assert not fake_w3.eth.sent


def test_the_read_tools_raise_the_reference_s_errors_through_the_transport(
    client: TestClient, fake_w3: FakeW3, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unverified contract and an unknown selector are errors, not answers."""
    monkeypatch.setattr(fake_w3.eth, "chain_id", 31337, raising=False)
    monkeypatch.setattr(
        fake_w3.eth, "get_storage_at", lambda *_a: b"\0" * 32, raising=False
    )
    monkeypatch.setattr(chain_read, "_interfaces", lambda *_a: (False, []))
    text = _tool_error(client, "get_abi", {"address": RECIPIENT, "chain": "testchain"})
    assert text == texts.ABI_UNVERIFIED(RECIPIENT, "testchain")
    text = _tool_error(client, "decode_calldata", {"data": "0x12345678"})
    assert text == texts.UNKNOWN_SELECTOR("0x12345678")


def test_a_mined_revert_reads_as_its_text_through_the_transport(
    client: TestClient, fake_w3: FakeW3, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The client reads `transaction 0x… reverted: <reason>`, nothing prepended."""
    fake_w3.eth.receipt = {"status": 0, "blockNumber": 7, "gasUsed": 1, "logs": []}

    def replay(call: dict, block_identifier: t.Any = None) -> bytes:
        raise ContractLogicError("execution reverted: STF", data="0x")

    monkeypatch.setattr(fake_w3.eth, "call", replay)
    text = _tool_error(
        client, "safe_transaction", {"chain": "testchain", "target": RECIPIENT}
    )
    assert re.fullmatch(
        r"transaction 0x[0-9a-f]{64} reverted: execution reverted: STF", text
    )


def test_a_no_intent_send_is_simulate_only_in_pearl_through_the_transport(
    client: TestClient, fake_w3: FakeW3
) -> None:
    """Pearl simulates a no-intent call and refuses only a revert, as the bench does."""
    fake_w3.provider.logs = [approval_log(ERC20, SAFE, SPENDER, 10)]
    arguments = {"chain": "testchain", "target": ERC20, "data": "0x12345678"}
    answer = _rpc(
        client, "tools/call", {"name": "safe_transaction", "arguments": arguments}
    )
    assert answer["result"]["isError"] is False
    assert len(fake_w3.eth.sent) == 1


def test_a_declared_intent_is_checked_in_pearl_through_the_transport(
    client: TestClient, fake_w3: FakeW3
) -> None:
    """An intent the call breaks is refused with the reference's text."""
    fake_w3.provider.logs = [approval_log(ERC20, SAFE, SPENDER, 10)]
    text = _tool_error(
        client,
        "safe_transaction",
        {
            "chain": "testchain",
            "target": ERC20,
            "data": "0x12345678",
            "intent": {"approvals": []},
        },
    )
    assert text == (
        f"intent gate: rule 'undeclared-approval' ({ERC20} to {SPENDER}, 10)"
        f"{texts.NOT_SENT_SUFFIX}"
    )
    assert not fake_w3.eth.sent


def test_an_unknown_tool_is_named_through_the_transport(
    any_client: TestClient,
) -> None:
    """The mount passes an unknown name on, and the client reads the reference."""
    assert _tool_error(any_client, "no_such_tool", {}) == texts.UNKNOWN_TOOL(
        "no_such_tool"
    )


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        (
            {"chain": "testchain", "target": "0x12"},
            "target must be a 0x address (40 hex digits), got '0x12'",
        ),
        (
            {"chain": "testchain"},
            "invalid request: ValidationError: target: Field required",
        ),
    ],
    ids=["bad-address", "missing-target"],
)
def test_an_input_refusal_reads_its_exact_text_through_the_transport(
    any_client: TestClient, fake_w3: FakeW3, arguments: dict, expected: str
) -> None:
    """The mount answers the tool's own check as the tool would, nothing prepended."""
    assert _tool_error(any_client, "safe_transaction", arguments) == expected
    assert not fake_w3.eth.sent


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (InputError("unknown chain 'x'"), "unknown chain 'x'"),
        (ValueError("a library's words"), texts.tool_failed("safe_transaction")),
    ],
    ids=["connect-s-own", "a-library-s"],
)
def test_an_error_inside_a_tool_reads_its_exact_text_through_the_transport(
    any_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
    expected: str,
) -> None:
    """Connect's own error passes through verbatim; a library's is the fixed line."""

    def raise_it(*_: t.Any, **__: t.Any) -> str:
        raise error

    monkeypatch.setattr(Signer, "send_via_safe", raise_it)
    text = _tool_error(
        any_client, "safe_transaction", {"chain": "testchain", "target": RECIPIENT}
    )
    assert text == expected


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_the_listing_over_the_transport_is_the_in_process_one(
    make_mcp: t.Callable[..., FastMCP],
    make_app: t.Callable,
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    switches: Switches,
) -> None:
    """tools/list through /mcp is what ConnectMCP.list_tools publishes, in each position."""
    expected = {
        tool.name: tool.model_dump(mode="json", by_alias=True, exclude_none=True)
        for tool in await make_mcp(switches).list_tools()
    }
    app = make_app(test_signer, app_config, activity, token=TOKEN, switches=switches)
    with TestClient(app, base_url="http://127.0.0.1:8716") as client:
        listed = _rpc(client, "tools/list", {})["result"]["tools"]
    assert {tool["name"]: tool for tool in listed} == expected


@pytest.mark.parametrize("expose_mode", [False, True])
def test_every_registered_tool_has_a_scope(
    make_mcp: t.Callable[..., FastMCP],
    monkeypatch: pytest.MonkeyPatch,
    expose_mode: bool,
) -> None:
    """A tool with no scope would be refused by every token, `settings` included."""
    monkeypatch.setattr(settings_module, "EXPOSE_MODE_TO_AGENT", expose_mode)
    names = make_mcp().tool_names()
    assert ("settings" in names) is expose_mode
    assert names <= set(ACTION_SCOPES)


@pytest.mark.parametrize("error_type", [RuntimeError, ValueError, ValidationError])
async def test_an_unexpected_error_is_logged_and_never_forwarded(
    mcp: FastMCP,
    monkeypatch: pytest.MonkeyPatch,
    test_signer: Signer,
    caplog: pytest.LogCaptureFixture,
    error_type: type[Exception],
) -> None:
    """A library's text (which may name an RPC key) stays in the log, redacted."""
    rpc = "https://rpc.example/v2/" + "SECRETKEY"  # kept off the raising line

    def broken(*_: t.Any, **__: t.Any) -> str:
        if error_type is ValidationError:  # a model inside the body, not the args
            raise ValidationError.from_exception_data(f"{rpc} model", [])
        raise error_type(f"{rpc} is down")

    monkeypatch.setattr(test_signer, "send_via_safe", broken)
    with caplog.at_level(logging.ERROR, logger="agent"):
        with pytest.raises(ToolError) as raised:
            await mcp.call_tool(
                "safe_transaction", {"chain": "testchain", "target": RECIPIENT}
            )
    assert str(raised.value) == texts.tool_failed("safe_transaction")
    assert f"tool safe_transaction failed: {error_type.__name__}" in caplog.text
    assert "SECRETKEY" not in caplog.text


async def test_an_unknown_tool_is_named_in_the_reference_s_words(
    mcp: FastMCP,
) -> None:
    """An unknown tool reads `unknown tool <name>`, lower case and no colon."""
    with pytest.raises(ToolError) as raised:
        await mcp.call_tool("no_such_tool", {})
    assert str(raised.value) == texts.UNKNOWN_TOOL("no_such_tool")


def test_initialize_reports_the_reference_s_server_info(
    any_client: TestClient,
) -> None:
    """The initialize answer carries the reference's serverInfo and no instructions."""
    result = _rpc(
        any_client,
        "initialize",
        {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"},
        },
    )["result"]
    assert result["serverInfo"] == texts.SERVER_INFO
    assert "instructions" not in result


async def test_every_published_description_is_the_reference_s(mcp: FastMCP) -> None:
    """Every tool publishes the texts module's description, `transaction_status`'s aside."""
    tools = await mcp.list_tools()
    assert {tool.name: tool.description for tool in tools} == PUBLISHED_DESCRIPTIONS


async def test_to_reaches_the_signer_as_a_safe_call_s_target(
    mcp: FastMCP, fake_w3: FakeW3
) -> None:
    """A safe_transaction with `to` and no `target` makes the safe call `to`."""
    await mcp.call_tool("safe_transaction", {"chain": "testchain", "to": RECIPIENT})
    assert len(fake_w3.eth.sent) == 1
    assert bytes.fromhex(RECIPIENT[2:]) in fake_w3.eth.sent[0]


async def test_preflight_takes_to_as_its_target(mcp: FastMCP) -> None:
    """A preflight with `to` and no `target` is answered, not refused."""
    content = await mcp.call_tool(
        "preflight_transaction", {"chain": "testchain", "to": RECIPIENT}
    )
    assert json.loads(content[0].text) == {"permitted": True}  # type: ignore[index]


async def _preflight(mcp: FastMCP, **arguments: t.Any) -> dict:
    """Return a preflight's answer for a call to the safe itself."""
    content = await mcp.call_tool(
        "preflight_transaction", {"chain": "testchain", "target": SAFE, **arguments}
    )
    return json.loads(content[0].text)  # type: ignore[index]


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_via_safe_false_answers_about_the_safe_in_every_position(
    make_mcp: t.Callable[..., FastMCP], switches: Switches
) -> None:
    """`via_safe` is accepted and ignored: `false` answers as with no `via_safe`."""
    mcp = make_mcp(switches)
    answer = await _preflight(mcp)
    assert answer == {"permitted": False, "rule": texts.GUARD_NO_SELF_CALL}
    assert await _preflight(mcp, via_safe=False) == answer


def test_target_wins_over_to_and_other_tools_are_left_alone() -> None:
    """The alias fills `target` only when absent, and only on the safe-call tools."""
    other = "0x" + "bb" * 20
    assert with_aliases("safe_transaction", {"target": RECIPIENT, "to": other}) == {
        "target": RECIPIENT
    }
    for tool in ("preflight_transaction", "simulate_transaction"):
        assert with_aliases(tool, {"to": other}) == {"target": other}
    assert with_aliases("send_transaction", {"to": other}) == {"to": other}
    assert with_aliases("simulate_transaction", {"chain": "c"}) == {"chain": "c"}


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_a_to_that_target_overrides_is_logged_as_ignored(
    make_mcp: t.Callable[..., FastMCP],
    fake_w3: FakeW3,
    caplog: pytest.LogCaptureFixture,
    switches: Switches,
) -> None:
    """A different `to` beside `target` is dropped, and the log names it; an equal one is not."""
    mcp = make_mcp(switches)
    arguments = {"chain": "testchain", "target": RECIPIENT}
    with caplog.at_level("WARNING", logger="agent"):
        await mcp.call_tool("safe_transaction", {**arguments, "to": "0x" + "AA" * 20})
        await mcp.call_tool(
            "safe_transaction", {**arguments, "target": "", "to": RECIPIENT}
        )
        await mcp.call_tool("safe_transaction", {**arguments, "to": ""})
        assert "ignored" not in caplog.text
        await mcp.call_tool("safe_transaction", {**arguments, "to": "0x" + "bb" * 20})
    assert "ignored ['to'] on safe_transaction: not an argument it reads" in caplog.text
    assert all(bytes.fromhex(RECIPIENT[2:]) in raw for raw in fake_w3.eth.sent)
    assert len(fake_w3.eth.sent) == 4


async def test_the_test_interface_ignores_an_intent_a_tool_does_not_take(
    make_mcp: t.Callable[..., FastMCP], caplog: pytest.LogCaptureFixture
) -> None:
    """Preflight takes no intent: its amounts are ignored and logged, never inexact."""
    mcp = make_mcp(TEST_INTERFACE)
    reached = record_calls(mcp, "preflight_transaction")
    with caplog.at_level("WARNING", logger="agent"):
        await mcp.call_tool(
            "preflight_transaction",
            {
                "chain": "testchain",
                "target": RECIPIENT,
                "intent": {"spend": {"native": 1.5}},
            },
        )
    assert len(reached) == 1
    assert "ignored ['intent'] on preflight_transaction" in caplog.text


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_an_inexact_float_value_is_refused_on_a_tool_that_does_not_take_one(
    make_mcp: t.Callable[..., FastMCP], switches: Switches
) -> None:
    """The reference checks `value` by name, as sent: before any unknown or ignored."""
    with pytest.raises(ToolError) as refused:
        await make_mcp(switches).call_tool(
            "chain_call",
            {"chain": "testchain", "to": RECIPIENT, "data": "0x", "value": 1.5},
        )
    assert str(refused.value) == texts.AMOUNT_INEXACT(1.5)


@pytest.mark.parametrize(
    ("tool", "arguments", "name"),
    [
        (
            "preflight_transaction",
            {
                "target": RECIPIENT,
                "to": RECIPIENT,
                "intent": {"spend": {"native": 1.5}},
            },
            "intent",
        ),
        ("chain_call", {"to": RECIPIENT, "data": "0x", "value": 2**60}, "value"),
    ],
)
async def test_pearl_ignores_an_amount_a_tool_does_not_take(
    mcp: FastMCP, tool: str, arguments: dict, name: str
) -> None:
    """The argument is ignored by name, never read as inexact."""
    checked = mcp.check_call(  # type: ignore[attr-defined]
        tool, {"chain": "testchain", **arguments}
    )
    assert name not in checked


def test_the_test_interface_takes_the_reference_s_positions() -> None:
    """The bench's positions: the reference's behaviour, switch by switch."""
    assert TEST_INTERFACE == Switches(
        no_intent_policy="simulate-only",
        rest_signing_routes=False,
        agent_topup_at_boot=False,
        guardrail_extra_rules=False,
        scoped_tokens=False,
        auth_hardening=False,
        diff_source="trace",
        extra_approval_detection=False,
        extra_response_fields=False,
        replay_id_strict=False,
        mech_queue_reports=False,
    )
    assert PRODUCTION == Switches(
        no_intent_policy="simulate-only",
        rest_signing_routes=True,
        agent_topup_at_boot=True,
        guardrail_extra_rules=True,
        scoped_tokens=True,
        auth_hardening=True,
        diff_source="logs",
        extra_approval_detection=True,
        extra_response_fields=True,
        replay_id_strict=True,
        mech_queue_reports=True,
    )


def test_no_intent_policy_alone_decides_a_no_intent_send(
    signer_with: t.Callable[[Switches], Signer], fake_w3: FakeW3
) -> None:
    """`strict` on an otherwise test-interface set refuses what the set itself mines."""
    fake_w3.provider.logs = [approval_log(ERC20, SAFE, SPENDER, 10)]
    strict = signer_with(dataclasses.replace(TEST_INTERFACE, no_intent_policy="strict"))
    with pytest.raises(SignerError, match="intent gate: rule 'undeclared-approval'"):
        strict.send_via_safe("testchain", ERC20, data="0x12345678")
    assert fake_w3.eth.sent == []
    signer_with(TEST_INTERFACE).send_via_safe("testchain", ERC20, data="0x12345678")
    assert len(fake_w3.eth.sent) == 1


@pytest.mark.parametrize(
    "switches", [PRODUCTION, TEST_INTERFACE], ids=["pearl", "bench"]
)
def test_an_eoa_send_is_gated_in_neither_position(
    signer_with: t.Callable[[Switches], Signer], fake_w3: FakeW3, switches: Switches
) -> None:
    """B17: the gate holds the safe's calls, so an EOA send is simulated for nothing.

    The same intent and the same diff refuse the safe's call, so neither the
    switch set nor the intent is what decides it: the sender is.
    """
    signer = signer_with(switches)
    fake_w3.provider.logs = [approval_log(ERC20, SAFE, SPENDER, 10)]
    signer.send("testchain", ERC20, value=3, data="0x12345678", intent={})
    assert len(fake_w3.eth.sent) == 1
    assert fake_w3.provider.simulated == []
    with pytest.raises(SignerError, match="intent gate: rule 'undeclared-approval'"):
        signer.send_via_safe("testchain", ERC20, data="0x12345678", intent={})
    assert len(fake_w3.eth.sent) == 1


@pytest.mark.parametrize(
    "switches", [PRODUCTION, TEST_INTERFACE], ids=["pearl", "bench"]
)
def test_the_whitelist_is_one_list_and_one_rule_in_both_positions(
    signer_with: t.Callable[[Switches], Signer],
    settings_store: SettingsStore,
    app_config: AppConfig,
    fake_w3: FakeW3,
    switches: Switches,
) -> None:
    """B21 and B22 hold in Pearl too: no switch lifts either."""
    settings_store.save(
        Settings(
            protected=Protected(
                mode=MODE_RESTRICTED, whitelist={"testchain": (SPENDER,)}
            )
        )
    )
    signer = signer_with(switches)
    signer.set_guard(Guard(settings_store, app_config, agent_signer=signer.address))
    transfer = "0x" + TRANSFER_SELECTOR
    transfer += abi_encode(
        ["address", "uint256"], [Web3.to_checksum_address(SPENDER), 1]
    ).hex()
    # the token is listed by nothing; the transfer's recipient is (B21)
    assert signer.refusal_reason("testchain", ERC20, data=transfer) is None
    # an EOA send to the same listed address, with calldata of its own (B22)
    assert (
        signer.refusal_reason("testchain", SPENDER, data="0xdeadbeef", via_safe=False)
        is None
    )
    refused = signer.refusal_reason("testchain", RECIPIENT, via_safe=False)
    assert refused == texts.guard_not_allowed(RECIPIENT, "testchain")
    assert fake_w3.eth.sent == []


@pytest.fixture(name="app_at")
def app_at_fixture(
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    make_app: t.Callable,
) -> t.Callable[[Switches], t.ContextManager[TestClient]]:
    """Return a client factory over an app built at one switch set."""

    @contextlib.contextmanager
    def _at(switches: Switches) -> t.Iterator[TestClient]:
        app = make_app(
            test_signer, app_config, activity, token=TOKEN, switches=switches
        )
        with TestClient(app, base_url="http://127.0.0.1:8716") as client:
            yield client

    return _at


@pytest.mark.parametrize(
    "switches", [PRODUCTION, TEST_INTERFACE], ids=["pearl", "bench"]
)
def test_scoped_tokens_route_and_cap_only_in_pearl(
    app_at: t.Callable[[Switches], t.ContextManager[TestClient]],
    fake_w3: FakeW3,
    switches: Switches,
) -> None:
    """S9: on, a token may be narrowed and its cap binds; off, neither exists."""
    minted = {
        "scopes": ["read", "tx"],
        "max_value_per_tx": {"native": 5},
        "expires_at": TOKEN_EXPIRES_AT,
    }
    send = {
        "chain": "testchain",
        "target": RECIPIENT,
        "value": 6,
        "intent": {"spend": {"native": 6}, "recipients": [RECIPIENT]},
    }
    with app_at(switches) as client:
        answer = client.post("/tokens", json=minted, headers=_bearer(TOKEN))
        app = client.app
        if not switches.scoped_tokens:
            # answered as any path no POST route serves, and unrouted
            unrouted = client.post("/no-such-route", json={}, headers=_bearer(TOKEN))
            assert answer.status_code == unrouted.status_code != 200
            assert "/tokens" not in app.openapi()["paths"]  # type: ignore[attr-defined]
            # and the workspace token's own send is held to no cap
            sent = client.post("/safe-transaction", json=send, headers=_bearer(TOKEN))
            assert sent.status_code == 200, sent.text
            assert len(fake_w3.eth.sent) == 1
            return
        assert "/tokens" in app.openapi()["paths"]  # type: ignore[attr-defined]
        assert answer.status_code == 200
        capped = answer.json()["token"]
        refused = client.post("/safe-transaction", json=send, headers=_bearer(capped))
        assert refused.status_code == 403
        assert "token-cap-per-tx" in refused.json()["detail"]
        assert fake_w3.eth.sent == []


@pytest.mark.parametrize(
    "switches", [PRODUCTION, TEST_INTERFACE], ids=["pearl", "bench"]
)
def test_the_auth_lockout_and_the_origin_refusal_only_in_pearl(
    app_at: t.Callable[[Switches], t.ContextManager[TestClient]], switches: Switches
) -> None:
    """S10: on, a foreign Origin is 403 and the brake engages; off, neither."""
    hardened = switches.auth_hardening
    evil = {"Origin": "https://evil.example"}
    with app_at(switches) as client:
        foreign = client.get("/wallet", headers=evil)
        assert foreign.status_code == (403 if hardened else 401)
        # the settings router is origin-gated with no token at all
        settings = client.get("/settings", headers=evil)
        assert settings.status_code == (403 if hardened else 200)
        for _ in range(MAX_AUTH_FAILURES + 1):
            answer = client.get("/wallet", headers=_bearer("nope"))
        if hardened:
            assert answer.status_code == 429
            assert answer.json()["detail"] == RATE_LIMIT_MESSAGE
            return
        # every failure answers the reference's 401 body, and the token still works
        assert answer.status_code == 401
        assert answer.json() == dict(texts.UNAUTHORIZED_BODY)
        assert client.get("/wallet", headers=_bearer(TOKEN)).status_code == 200


@pytest.mark.parametrize(
    "switches", [PRODUCTION, TEST_INTERFACE], ids=["pearl", "bench"]
)
def test_the_operator_s_mech_queue_surfaces_only_in_pearl(
    app_at: t.Callable[[Switches], t.ContextManager[TestClient]], switches: Switches
) -> None:
    """S11: on, the operator may read the queues and hard-cancel; off, neither route.

    Off is not an unauthorized route but no route: the reference has no queue
    of its own, so there is nothing for it to report. Both are origin-gated
    and never bearer-authed, so a 404 is the only thing the position changes.
    """
    reports = switches.mech_queue_reports
    with app_at(switches) as client:
        queues = client.get("/mech-queue")
        assert queues.status_code == (200 if reports else 404)
        cancel = client.post("/mech-queue/hard-cancel", json={"chain": "testchain"})
        # on: refused for want of the operator's password, which is the route
        # answering. Off: no route of ours answers, and the bundled UI's
        # catch-all serves GET only, so a POST is 405 rather than 404
        assert cancel.status_code == (401 if reports else 405)
        paths = client.app.openapi()["paths"]  # type: ignore[attr-defined]
        assert ("/mech-queue" in paths) is reports
        assert ("/mech-queue/hard-cancel" in paths) is reports


@pytest.mark.parametrize(
    "switches", [PRODUCTION, TEST_INTERFACE], ids=["pearl", "bench"]
)
def test_a_stalled_mech_queue_is_reported_only_in_pearl(
    app_config: AppConfig,
    activity: ActivityLog,
    switches: Switches,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """S11: on, a stall reaches a request's answer and its refusals; off, nothing.

    The queue itself orders every request in both positions; what the switch
    holds is only what it reports, since the reference has no queue of its
    own to report (README, "Bench parity").
    """
    stalled_since = 1_000.0
    queue = MechQueue(
        app_config,
        activity,
        clock=lambda: stalled_since + app_config.mech_hard_cancel_after,
        reports=switches.mech_queue_reports,
    )
    monkeypatch.setattr(
        queue.allocator, "stalled_since", lambda chain, safe: stalled_since
    )
    try:
        if switches.mech_queue_reports:
            assert queue.report("testchain") == {
                "mech_queue_stalled": True,
                "hard_cancel": HARD_CANCEL_AVAILABLE,
            }
            assert "hard_cancel" in queue.note("testchain")
        else:
            assert queue.report("testchain") == {}
            assert queue.note("testchain") == ""
    finally:
        queue.close()


@pytest.mark.parametrize(
    "switches", [PRODUCTION, TEST_INTERFACE], ids=["pearl", "bench"]
)
def test_the_mech_service_hands_its_queue_the_signer_s_position(
    signer_with: t.Callable[[Switches], Signer],
    app_config: AppConfig,
    activity: ActivityLog,
    guard: Guard,
    switches: Switches,
) -> None:
    """The queue reports at the signer's position, not at its own default."""
    service = MechService(signer_with(switches), app_config, activity, guard)
    try:
        held = service.queue._reports  # pylint: disable=protected-access
        assert held is switches.mech_queue_reports
    finally:
        service.queue.close()


@pytest.mark.parametrize(
    "switches", [PRODUCTION, TEST_INTERFACE], ids=["pearl", "bench"]
)
async def test_one_request_id_across_the_send_paths_only_in_the_bench(
    make_mcp: t.Callable[..., FastMCP], fake_w3: FakeW3, switches: Switches
) -> None:
    """S7, B19: off, one map holds every tool's ids; on, each path keeps its own.

    The safe and EOA paths take the same id with different arguments. On, they
    are two independent sends, as `safe:{id}` and `{id}`; off, the second
    answers the first's answer and signs nothing.
    """
    mcp = make_mcp(switches)
    safe_call = {"chain": "testchain", "target": RECIPIENT, "request_id": "r1"}
    eoa_call = {"chain": "testchain", "to": "0x" + "bb" * 20, "request_id": "r1"}

    first = await _answered(mcp, "safe_transaction", safe_call)
    second = await _answered(mcp, "send_transaction", eoa_call)

    if switches.replay_id_strict:
        assert second["tx_hash"] != first["tx_hash"]
        assert len(fake_w3.eth.sent) == 2
    else:
        assert second == first
        assert len(fake_w3.eth.sent) == 1


@pytest.mark.parametrize(
    "switches", [PRODUCTION, TEST_INTERFACE], ids=["pearl", "bench"]
)
async def test_an_id_reused_for_another_call_is_refused_only_in_pearl(
    make_mcp: t.Callable[..., FastMCP], fake_w3: FakeW3, switches: Switches
) -> None:
    """On, the stamp refuses it in Connect's own words; off, it replays the first."""
    mcp = make_mcp(switches)
    call = {"chain": "testchain", "target": RECIPIENT, "request_id": "r2"}

    first = await _answered(mcp, "safe_transaction", call)
    repeat = {**call, "target": "0x" + "cc" * 20}

    if switches.replay_id_strict:
        with pytest.raises(ToolError, match="already used for a different call"):
            await mcp.call_tool("safe_transaction", repeat)
    else:
        assert await _answered(mcp, "safe_transaction", repeat) == first
    assert len(fake_w3.eth.sent) == 1


@pytest.mark.parametrize(
    "switches", [PRODUCTION, TEST_INTERFACE], ids=["pearl", "bench"]
)
async def test_wallet_info_carries_connect_s_own_keys_only_in_pearl(
    make_mcp: t.Callable[..., FastMCP], switches: Switches
) -> None:
    """S5, B24: off, the key set is the reference's at both levels, as equality.

    On, Connect's own per-chain verdict sits beside them, which is what a
    Pearl session reads to know which chain it can act on at all.
    """
    answer = await _answered(make_mcp(switches), "wallet_info", {})
    entry = answer["chains"]["testchain"]
    reference = {"safe", "balances", "tokens", "native_symbol", "rpc", "chain_id"}

    assert set(answer) == {"eoa", "chains", "actionable_chains"}
    if switches.extra_response_fields:
        assert set(entry) - reference == {"actionable"}
    else:
        assert set(entry) == reference


async def _answered(mcp: FastMCP, tool: str, arguments: dict) -> dict:
    """Return one tool's answer, as a client reads it over the transport."""
    content = await mcp.call_tool(tool, arguments)
    return json.loads(content[0].text)  # type: ignore[index]


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize(
    "error",
    [
        InputError("unknown chain 'x'"),
        SignerError(texts.GUARD_NO_SELF_CALL),
        GuardError(texts.GUARD_NO_DELEGATECALL),
        GrantRefused("token-scope", "this token does not allow it"),
        MechError(texts.MECH_OVER_CAP(10, 5)),
        InFlightError("request r1 is still in flight"),
        ToolError("a tool's own refusal"),
    ],
    ids=lambda e: type(e).__name__,
)
async def test_each_error_connect_words_reaches_the_caller_verbatim(
    mcp: FastMCP, monkeypatch: pytest.MonkeyPatch, test_signer: Signer, error: Exception
) -> None:
    """Every type CALLER_ERRORS holds, and ToolError, keeps its text verbatim."""

    def refuse(*_: t.Any, **__: t.Any) -> str:
        raise error

    monkeypatch.setattr(test_signer, "send_via_safe", refuse)
    with pytest.raises(ToolError) as raised:
        await mcp.call_tool("safe_transaction", {"chain": "testchain", "to": RECIPIENT})
    assert str(raised.value) == str(error)
    assert isinstance(raised.value.__cause__, type(error))


def test_an_app_built_at_the_test_interface_gates_at_its_positions(
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    make_app: t.Callable,
    fake_w3: FakeW3,
) -> None:
    """One switch set per build: the app's signer runs the bench's simulate-only."""
    fake_w3.provider.logs = [approval_log(ERC20, SAFE, SPENDER, 10)]
    app = make_app(
        test_signer, app_config, activity, token=TOKEN, switches=TEST_INTERFACE
    )
    assert app.state.signer.switches is TEST_INTERFACE
    with TestClient(app, base_url="http://127.0.0.1:8716") as client:
        answer = client.post(
            "/safe-transaction",
            json={"chain": "testchain", "target": ERC20, "data": "0x12345678"},
            headers={"Authorization": f"Bearer {TOKEN}"},
        )
    assert answer.status_code == 200, answer.text
    assert len(fake_w3.eth.sent) == 1


def test_an_unknown_no_intent_policy_is_refused() -> None:
    """A typo is an error, never read as the permissive position."""
    with pytest.raises(ValueError, match="no_intent_policy 'Strict' is unknown"):
        Switches(no_intent_policy="Strict")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("tool", "arguments", "expected"),
    [
        (
            "safe_transaction",
            {"chain": "gnosiss", "target": RECIPIENT},
            "unknown chain 'gnosiss'; configured chains: ['testchain']",
        ),
        (
            "sign_message",
            {"digest": "0xzz"},
            "digest must be hex (0x and whole bytes), got '0xzz'",
        ),
        (
            "sign_message",
            {"digest": "0xabc"},
            "digest must be hex (0x and whole bytes), got '0xabc'",
        ),
        (
            "chain_call",
            {"chain": "testchain", "to": RECIPIENT, "data": "0xabc"},
            "data must be hex (0x and whole bytes), got '0xabc'",
        ),
        (
            "get_abi",
            {"chain": "testchain", "address": "0x12"},
            "address must be a 0x address (40 hex digits), got '0x12'",
        ),
    ],
)
async def test_connect_s_input_refusals_reach_the_caller(
    mcp: FastMCP, tool: str, arguments: dict, expected: str
) -> None:
    """Each InputError site reads as its own words, never as texts.tool_failed."""
    with pytest.raises(ToolError) as raised:
        await mcp.call_tool(tool, arguments)
    assert str(raised.value) == expected


async def test_a_malformed_argument_reads_as_the_reference_s_invalid_request(
    mcp: FastMCP,
) -> None:
    """The arguments' check is Connect's: named, and never echoing the value."""
    marker = "MARKER-" + "x" * 200
    with pytest.raises(ToolError) as raised:
        await mcp.call_tool(
            "safe_transaction",
            {"chain": "testchain", "target": RECIPIENT, "value": marker},
        )
    assert str(raised.value) == (
        f"invalid request: ValidationError: value: Value error, {texts.AMOUNT_REFUSED}"
    )


async def test_two_bad_arguments_are_named_in_order_joined(mcp: FastMCP) -> None:
    """Each failing argument is named, the problems joined with `; `."""
    with pytest.raises(ToolError) as raised:
        await mcp.call_tool(
            "mech_request",
            {"prompt": "q", "tool": "t", "max_payment": "nope", "timeout": "soon"},
        )
    assert str(raised.value) == (
        "invalid request: ValidationError: timeout: Input should be a valid "
        "number, unable to parse string as a number; "
        f"max_payment: Value error, {texts.CAP_REFUSED}"
    )


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        (
            {"chain": "testchain", "target": "0x12"},
            "target must be a 0x address (40 hex digits), got '0x12'",
        ),
        (
            {"chain": "testchain", "target": RECIPIENT, "data": "0xzz"},
            "data must be hex (0x and whole bytes), got '0xzz'",
        ),
    ],
)
async def test_every_address_and_hex_argument_is_checked_as_the_reference(
    mcp: FastMCP, fake_w3: FakeW3, arguments: dict, expected: str
) -> None:
    """The reference's check_args runs before any tool, for every tool."""
    with pytest.raises(ToolError) as raised:
        await mcp.call_tool("safe_transaction", arguments)
    assert str(raised.value) == expected
    with pytest.raises(ToolError, match="priority_mech must be a 0x address"):
        await mcp.call_tool("mech_tools", {"priority_mech": "nope"})
    assert not fake_w3.eth.sent


async def test_a_failure_in_the_argument_check_itself_is_logged_not_forwarded(
    mcp: FastMCP, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A deeply nested intent (RecursionError) reads texts.tool_failed, cause logged."""
    manager = mcp._tool_manager  # pylint: disable=protected-access
    tool = manager.get_tool("safe_transaction")

    def deep(*_: t.Any) -> dict:
        raise RecursionError("maximum recursion depth exceeded while decoding")

    monkeypatch.setattr(type(tool.fn_metadata), "pre_parse_json", deep)
    with caplog.at_level(logging.ERROR, logger="agent"):
        with pytest.raises(ToolError) as raised:
            await mcp.call_tool(
                "safe_transaction", {"chain": "testchain", "target": RECIPIENT}
            )
    assert str(raised.value) == texts.tool_failed("safe_transaction")
    assert "tool safe_transaction failed: RecursionError" in caplog.text


async def test_a_stringified_intent_is_taken_like_the_object(
    mcp: FastMCP, fake_w3: FakeW3
) -> None:
    """The argument check still runs FastMCP's JSON pre-parse."""
    intent = {"spend": {"native": "5"}, "recipients": [RECIPIENT]}
    await mcp.call_tool(
        "safe_transaction",
        {
            "chain": "testchain",
            "target": RECIPIENT,
            "value": "5",
            "intent": json.dumps(intent),
        },
    )
    assert len(fake_w3.eth.sent) == 1


def test_a_delegatecall_operation_is_refused_by_the_guardrail_s_rule(
    client: TestClient, fake_w3: FakeW3
) -> None:
    """`operation` is read, so the floor rule refuses it, not a parameter check."""
    text = _tool_error(
        client,
        "safe_transaction",
        {"chain": "testchain", "target": RECIPIENT, "operation": 1},
    )
    assert text == texts.GUARD_NO_DELEGATECALL
    assert not fake_w3.eth.sent
    _rpc(
        client,
        "tools/call",
        {
            "name": "safe_transaction",
            "arguments": {"chain": "testchain", "target": RECIPIENT, "operation": 0},
        },
    )
    assert len(fake_w3.eth.sent) == 1


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_operation_is_accepted_but_not_published(
    make_mcp: t.Callable[..., FastMCP], switches: Switches
) -> None:
    """The reference reads `operation` without publishing it."""
    (tool,) = [
        each
        for each in await make_mcp(switches).list_tools()
        if each.name == "safe_transaction"
    ]
    assert "operation" not in tool.inputSchema["properties"]


@pytest.mark.parametrize("operation", [-1, 2, 256])
async def test_an_operation_that_is_neither_call_nor_delegatecall_is_refused(
    mcp: FastMCP, fake_w3: FakeW3, operation: int
) -> None:
    """A Safe has CALL (0) and DELEGATECALL (1); anything else is bad input."""
    with pytest.raises(ToolError) as refused:
        await mcp.call_tool(
            "safe_transaction",
            {"chain": "testchain", "target": RECIPIENT, "operation": operation},
        )
    assert str(refused.value).startswith(
        "invalid request: ValidationError: operation: Input should be "
    )
    assert not fake_w3.eth.sent


@pytest.mark.parametrize(
    ("tool", "plain", "extra"),
    [
        ("wallet_info", {}, {"chain": "gnosis"}),
        (
            "decode_calldata",
            {"data": "0xa9059cbb"},
            {"address": RECIPIENT, "chain": "testchain"},
        ),
    ],
)
async def test_an_argument_the_handler_does_not_read_changes_nothing(
    mcp: FastMCP, tool: str, plain: dict, extra: dict
) -> None:
    """`chain` on wallet_info, `address`/`chain` on decode_calldata, ignored."""
    (bare,) = await mcp.call_tool(tool, plain)
    (carried,) = await mcp.call_tool(tool, {**plain, **extra})
    assert json.loads(carried.text) == json.loads(bare.text)  # type: ignore[union-attr]


@pytest.mark.parametrize(
    ("arguments", "refusal"),
    [
        ({"to": "0x12"}, "to must be a 0x address (40 hex digits), got '0x12'"),
        (
            {"target": RECIPIENT, "to": "0xzz"},
            "to must be a 0x address (40 hex digits), got '0xzz'",
        ),
        (
            {"target": RECIPIENT, "data": "0Xabcd"},
            "data must be hex (0x and whole bytes), got '0Xabcd'",
        ),
    ],
)
async def test_the_arguments_are_checked_as_sent_before_any_alias(
    mcp: FastMCP, fake_w3: FakeW3, arguments: dict, refusal: str
) -> None:
    """The reference checks `to` by its own name, even beside a valid `target`."""
    with pytest.raises(ToolError) as refused:
        await mcp.call_tool("safe_transaction", {"chain": "testchain", **arguments})
    assert str(refused.value) == refusal
    assert not fake_w3.eth.sent


async def test_an_empty_target_reads_the_alias(mcp: FastMCP, fake_w3: FakeW3) -> None:
    """`a.get("target") or a.get("to")`: an empty target does not hide `to`."""
    await mcp.call_tool(
        "safe_transaction", {"chain": "testchain", "target": "", "to": RECIPIENT}
    )
    assert len(fake_w3.eth.sent) == 1


async def test_a_checksummed_address_is_accepted_at_the_boundary(
    mcp: FastMCP, fake_w3: FakeW3
) -> None:
    """Mixed case is a valid address: the check reads hex, not a checksum."""
    checksummed = "0xAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAa"
    await mcp.call_tool(
        "safe_transaction", {"chain": "testchain", "target": checksummed}
    )
    assert len(fake_w3.eth.sent) == 1


async def test_a_checksummed_priority_mech_is_accepted_at_the_boundary(
    mcp: FastMCP, mech_service: t.Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mech tools take a checksummed mech address as sent."""
    checksummed = "0xAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAa"
    asked: list[t.Any] = []

    def tools(**kwargs: t.Any) -> dict:
        asked.append(kwargs["priority_mech"])
        return {}

    monkeypatch.setattr(mech_service, "tools", tools)
    await mcp.call_tool("mech_tools", {"priority_mech": checksummed})
    assert asked == [checksummed]


# the reference's required set per tool (onchainbench fork_connect.REQUIRED)
REFERENCE_REQUIRED = {
    "safe_transaction": ["chain", "target"],
    "send_transaction": ["chain", "to"],
    "preflight_transaction": ["chain", "target"],
    "simulate_transaction": ["chain", "target"],
    "chain_call": ["chain", "to", "data"],
    "get_abi": ["address"],
    "decode_calldata": ["data"],
    "transaction_status": ["chain", "tx_hash"],
    "sign_message": ["digest"],
    "mech_request": ["prompt", "tool"],
    "mech_result": ["request_id"],
}


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_each_tool_requires_what_the_reference_requires(
    make_mcp: t.Callable[..., FastMCP], switches: Switches
) -> None:
    """The published required set is the reference's, tool by tool."""
    required = {
        tool.name: sorted(tool.inputSchema.get("required", []))
        for tool in await make_mcp(switches).list_tools()
    }
    expected = {tool: sorted(names) for tool, names in REFERENCE_REQUIRED.items()}
    assert {tool: names for tool, names in required.items() if names} == expected


async def test_get_abi_takes_an_address_alone_on_the_instance_chain(
    mcp: FastMCP, test_signer: Signer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no chain, get_abi reads the chain this instance's safe is on."""
    read: list[t.Any] = []

    def get_abi(w3: t.Any, address: str, chain: str, tables: t.Any) -> dict:
        read.append((w3, address, chain))
        return {"address": address}

    monkeypatch.setattr(chain_read, "get_abi", get_abi)
    (answer,) = await mcp.call_tool("get_abi", {"address": RECIPIENT})
    assert json.loads(answer.text) == {"address": RECIPIENT}  # type: ignore[union-attr]
    assert read == [(test_signer.w3("testchain"), RECIPIENT, "testchain")]


async def test_get_abi_with_no_chain_and_no_instance_chain_is_refused(
    mcp: FastMCP, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An instance with no one chain cannot guess: the agent is told to name it."""
    monkeypatch.setattr(AppConfig, "instance_chain", property(lambda _self: None))
    with pytest.raises(ToolError) as refused:
        await mcp.call_tool("get_abi", {"address": RECIPIENT})
    assert str(refused.value) == texts.CHAIN_REQUIRED


@pytest.mark.parametrize(
    "arguments",
    [
        {"chain": "testchain"},
        {"chain": "testchain", "target": ""},
        {"chain": "testchain", "to": ""},
    ],
)
async def test_a_missing_or_empty_target_is_refused_by_name(
    mcp: FastMCP, fake_w3: FakeW3, arguments: dict
) -> None:
    """Neither target nor to, or an empty one, names target; nothing is sent."""
    with pytest.raises(ToolError) as refused:
        await mcp.call_tool("safe_transaction", arguments)
    assert (
        str(refused.value) == "invalid request: ValidationError: target: Field required"
    )
    assert not fake_w3.eth.sent


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_a_misspelled_target_is_refused_naming_target(
    make_mcp: t.Callable[..., FastMCP], fake_w3: FakeW3, switches: Switches
) -> None:
    """`targett` is not read, so target is missing, by name."""
    with pytest.raises(ToolError) as refused:
        await make_mcp(switches).call_tool(
            "safe_transaction", {"chain": "testchain", "targett": RECIPIENT}
        )
    assert str(refused.value) == (
        "invalid request: ValidationError: target: Field required"
    )
    assert not fake_w3.eth.sent


@pytest.mark.parametrize(
    ("tool", "arguments", "named"),
    [
        ("safe_transaction", {"chain": "", "target": ""}, ["chain", "target"]),
        ("chain_call", {"chain": "testchain", "to": RECIPIENT, "data": ""}, ["data"]),
    ],
)
async def test_every_empty_required_field_is_named(
    mcp: FastMCP, tool: str, arguments: dict, named: list[str]
) -> None:
    """Each empty required field is named, joined as pydantic joins them."""
    with pytest.raises(ToolError) as refused:
        await mcp.call_tool(tool, arguments)
    problems = "; ".join(f"{name}: Field required" for name in named)
    assert str(refused.value) == f"invalid request: ValidationError: {problems}"


async def test_a_refusal_cuts_each_caller_key_and_counts_past_the_limit(
    mcp: FastMCP,
) -> None:
    """An intent's keys are the caller's: each is cut, and past the limit counted."""
    keys = [f"{i}" + "k" * 1000 for i in range(texts.PROBLEM_LIMIT + 2)]
    with pytest.raises(ToolError) as refused:
        await mcp.call_tool(
            "simulate_transaction",
            {
                "chain": "testchain",
                "target": RECIPIENT,
                "intent": {"spend": {key: "x" for key in keys}},
            },
        )
    problems = str(refused.value).split("; ")
    assert len(problems) == texts.PROBLEM_LIMIT + 1
    assert problems[0].startswith(
        "invalid request: ValidationError: intent.spend."
        + keys[0][: texts.ECHO_LIMIT]
        + ": "
    )
    assert problems[-1] == "and 2 more"


async def test_a_bad_address_is_refused_before_an_inexact_amount(mcp: FastMCP) -> None:
    """The reference checks addresses before amounts: the address wins."""
    with pytest.raises(ToolError) as refused:
        await mcp.call_tool(
            "safe_transaction", {"chain": "testchain", "target": "0x12", "value": 1.5}
        )
    assert str(refused.value) == texts.ADDRESS_INVALID("target", "0x12")


async def test_an_inexact_amount_is_refused_before_bad_hex(mcp: FastMCP) -> None:
    """The reference checks addresses, then amounts, then hex: the amount wins."""
    with pytest.raises(ToolError) as refused:
        await mcp.call_tool(
            "safe_transaction",
            {"chain": "testchain", "target": RECIPIENT, "value": 1.5, "data": "zz"},
        )
    assert str(refused.value) == texts.AMOUNT_INEXACT(1.5)


@pytest.mark.parametrize("tool", ["safe_transaction", "simulate_transaction"])
async def test_the_largest_exact_json_integer_is_taken(
    mcp: FastMCP, test_signer: Signer, monkeypatch: pytest.MonkeyPatch, tool: str
) -> None:
    """2^53 - 1 is the last value a JSON number carries exactly: it reaches the signer."""
    seen: list[int] = []
    method = "send_via_safe" if tool == "safe_transaction" else "simulate"

    def record(*_args: t.Any, **kwargs: t.Any) -> t.Any:
        seen.append(kwargs["value"])
        return {} if tool == "simulate_transaction" else "0x" + "11" * 32

    monkeypatch.setattr(test_signer, method, record)
    await mcp.call_tool(
        tool, {"chain": "testchain", "target": RECIPIENT, "value": 2**53 - 1}
    )
    assert seen == [2**53 - 1]


def _record_safe_sends(monkeypatch: pytest.MonkeyPatch) -> list[t.Any]:
    """Record the value of every safe send, on any signer, sending nothing."""
    seen: list[t.Any] = []

    def record(*_args: t.Any, **kwargs: t.Any) -> str:
        seen.append(kwargs["value"])
        return "0x" + "11" * 32

    monkeypatch.setattr(Signer, "send_via_safe", record)
    return seen


@pytest.mark.parametrize(
    ("amount", "taken"),
    [(10**18 + 1, 10**18 + 1), (1.0, 1), (float(2**53), 2**53)],
)
async def test_the_test_interface_takes_an_amount_as_the_reference_does(
    make_mcp: t.Callable[..., FastMCP],
    monkeypatch: pytest.MonkeyPatch,
    amount: t.Any,
    taken: int,
) -> None:
    """A JSON integer past 2^53 and a whole float up to 2^53 reach the signer exactly."""
    seen = _record_safe_sends(monkeypatch)
    await make_mcp(TEST_INTERFACE).call_tool(
        "safe_transaction",
        {"chain": "testchain", "target": RECIPIENT, "value": amount},
    )
    assert seen == [taken]


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_a_large_json_integer_in_an_intent_is_taken_in_every_position(
    make_mcp: t.Callable[..., FastMCP],
    monkeypatch: pytest.MonkeyPatch,
    switches: Switches,
) -> None:
    """An intent's spend past 2^53 reaches the gate exactly."""
    seen: list[t.Any] = []

    def simulate(*_args: t.Any, **kwargs: t.Any) -> dict:
        seen.append(kwargs["intent"])
        return {}

    monkeypatch.setattr(Signer, "simulate", simulate)
    await make_mcp(switches).call_tool(
        "simulate_transaction",
        {
            "chain": "testchain",
            "target": RECIPIENT,
            "intent": {"spend": {"native": 10**18 + 1}},
        },
    )
    ((intent,),) = seen
    assert intent["spend"] == {"native": str(10**18 + 1)}


@pytest.mark.parametrize("approvals", [5, True, "x"])
async def test_a_malformed_approvals_list_is_an_invalid_request_in_pearl(
    mcp: FastMCP, approvals: t.Any
) -> None:
    """The exactness check reads the intent before the model; a bad shape is the model's."""
    with pytest.raises(ToolError) as refused:
        await mcp.call_tool(
            "simulate_transaction",
            {
                "chain": "testchain",
                "target": RECIPIENT,
                "intent": {"approvals": approvals},
            },
        )
    assert str(refused.value).startswith(
        "invalid request: ValidationError: intent.approvals"
    )


@pytest.mark.parametrize("inexact", [9e18, float(2**53 + 2)])
@pytest.mark.parametrize("where", ["value", "intent"])
@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_an_inexact_float_reads_the_reference_s_text_in_either_position(
    make_mcp: t.Callable[..., FastMCP],
    fake_w3: FakeW3,
    switches: Switches,
    where: str,
    inexact: float,
) -> None:
    """A whole float past 2^53, as `value` or an intent amount, is refused as inexact."""
    arguments: dict[str, t.Any] = {"chain": "testchain", "target": RECIPIENT}
    if where == "value":
        arguments["value"] = inexact
    else:
        arguments["intent"] = {"spend": {"native": inexact}}
    with pytest.raises(ToolError) as refused:
        await make_mcp(switches).call_tool("safe_transaction", arguments)
    assert str(refused.value) == texts.AMOUNT_INEXACT(inexact)
    assert not fake_w3.eth.sent


@pytest.mark.parametrize(
    ("intent", "inexact"),
    [
        ({"spend": {"native": 1.5}}, 1.5),
        ({"receive_min": {"native": 9e18}}, 9e18),
        ({"approvals": [{"token": ERC20, "spender": SPENDER, "amount": 1.5}]}, 1.5),
    ],
)
async def test_the_test_interface_reads_an_inexact_float_in_an_intent_as_inexact(
    make_mcp: t.Callable[..., FastMCP], fake_w3: FakeW3, intent: dict, inexact: float
) -> None:
    """The reference reads an intent's amounts as it reads `value`: inexact, not bad-value."""
    with pytest.raises(ToolError) as refused:
        await make_mcp(TEST_INTERFACE).call_tool(
            "safe_transaction",
            {"chain": "testchain", "target": RECIPIENT, "intent": intent},
        )
    assert str(refused.value) == texts.AMOUNT_INEXACT(inexact)
    assert not fake_w3.eth.sent


async def test_pearl_takes_a_whole_float_as_the_reference_does(
    mcp: FastMCP, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The float rule is the reference's in every position: 1.0 is the amount 1."""
    seen = _record_safe_sends(monkeypatch)
    await mcp.call_tool(
        "safe_transaction", {"chain": "testchain", "target": RECIPIENT, "value": 1.0}
    )
    assert seen == [1]


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_a_large_json_integer_is_taken_as_sent_in_every_position(
    make_mcp: t.Callable[..., FastMCP],
    monkeypatch: pytest.MonkeyPatch,
    switches: Switches,
) -> None:
    """10^18 + 1 reaches the signer exactly, as an integer and as its string."""
    seen = _record_safe_sends(monkeypatch)
    mcp = make_mcp(switches)
    arguments = {"chain": "testchain", "target": RECIPIENT}
    await mcp.call_tool("safe_transaction", {**arguments, "value": 10**18 + 1})
    await mcp.call_tool("safe_transaction", {**arguments, "value": str(10**18 + 1)})
    assert seen == [10**18 + 1, 10**18 + 1]


async def test_get_abi_reads_the_chain_it_is_given_over_the_instance_s(
    mcp: FastMCP,
    test_signer: Signer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An explicit chain wins; with none, the instance chain is the one read."""
    read: list[t.Any] = []

    def get_abi(w3: t.Any, address: str, chain: str, tables: t.Any) -> dict:
        read.append((w3, address, chain))
        return {}

    monkeypatch.setattr(chain_read, "get_abi", get_abi)
    monkeypatch.setattr(AppConfig, "instance_chain", property(lambda _s: "nochain"))
    await mcp.call_tool("get_abi", {"address": RECIPIENT, "chain": "testchain"})
    assert read == [(test_signer.w3("testchain"), RECIPIENT, "testchain")]


WEI = {"type": "string", "description": texts.WEI_DESCRIPTION}
STRING = {"type": "string"}
# the reference's TOOLS argument table (onchainbench fork_connect.TOOLS)
REFERENCE_ARGUMENTS: dict[str, dict[str, dict]] = {
    "wallet_info": {"chain": STRING},
    "safe_transaction": {
        "chain": STRING,
        "target": STRING,
        "value": WEI,
        "data": STRING,
        "request_id": STRING,
        "intent": {"type": "object"},
    },
    "send_transaction": {
        "to": STRING,
        "value": WEI,
        "data": STRING,
        "chain": STRING,
        "request_id": STRING,
    },
    "preflight_transaction": {
        "chain": STRING,
        "target": STRING,
        "value": WEI,
        "data": STRING,
        "via_safe": {"type": "boolean"},
    },
    "simulate_transaction": {
        "chain": STRING,
        "target": STRING,
        "value": WEI,
        "data": STRING,
        "intent": {"type": "object"},
    },
    "chain_call": {"chain": STRING, "to": STRING, "data": STRING},
    "get_abi": {"chain": STRING, "address": STRING},
    "decode_calldata": {"data": STRING, "address": STRING, "chain": STRING},
    "transaction_status": {"chain": STRING, "tx_hash": STRING},
    "sign_message": {"digest": STRING},
    "mech_tools": {"priority_mech": STRING, "chain": STRING},
    "mech_request": {
        "prompt": STRING,
        "tool": STRING,
        "priority_mech": STRING,
        "max_payment": WEI,
        "auto_deposit": {"type": "boolean"},
        "request_id": STRING,
        "timeout": {"type": "integer"},
        "chain": STRING,
    },
    "mech_result": {"request_id": STRING},
}
REFERENCE_READ_ONLY = {
    "wallet_info",
    "preflight_transaction",
    "simulate_transaction",
    "chain_call",
    "get_abi",
    "decode_calldata",
    "transaction_status",
    "mech_tools",
    "mech_result",
}


def _reference_listing() -> dict[str, dict]:
    """Return the reference's listing, tool by tool, as the test interface serves it."""
    return {
        name: {
            "name": name,
            "description": PUBLISHED_DESCRIPTIONS[name],
            "inputSchema": {
                "type": "object",
                "properties": arguments,
                "required": sorted(REFERENCE_REQUIRED.get(name, [])),
            },
            "readOnlyHint": name in REFERENCE_READ_ONLY,
        }
        for name, arguments in REFERENCE_ARGUMENTS.items()
    }


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_every_position_lists_the_reference_s_tools(
    make_mcp: t.Callable[..., FastMCP], switches: Switches
) -> None:
    """The listing equals the reference's, field for field, for every tool."""
    listing = {
        tool.name: {
            "name": tool.name,
            "description": tool.description,
            "inputSchema": {
                **tool.inputSchema,
                "required": sorted(tool.inputSchema["required"]),
            },
            "readOnlyHint": bool(tool.annotations and tool.annotations.readOnlyHint),
        }
        for tool in await make_mcp(switches).list_tools()
    }
    assert listing == _reference_listing()


IGNORED = "not an argument it reads"
# the arguments each tool needs, and arguments it does not read, which each
# call must ignore and log by name
FORMER_EXTRA_CALLS: dict[str, dict[str, t.Any]] = {
    "safe_transaction": {"chain": "testchain", "target": RECIPIENT},
    "send_transaction": {"chain": "testchain", "to": RECIPIENT},
    "simulate_transaction": {"chain": "testchain", "target": RECIPIENT},
    "chain_call": {"chain": "testchain", "to": RECIPIENT, "data": "0x"},
    "mech_tools": {},
    "mech_result": {"request_id": "r1"},
    "mech_request": {"prompt": "q", "tool": "t"},
}
FORMER_EXTRAS: dict[str, dict[str, t.Any]] = {
    "safe_transaction": {"wait_for_receipt": True, "timeout": 7, "action_id": "a"},
    "send_transaction": {
        "wait_for_receipt": True,
        "timeout": 7,
        "intent": {"recipients": [RECIPIENT]},
    },
    "simulate_transaction": {"via_safe": False},
    "chain_call": {"block": "0x1"},
    "mech_tools": {"limit": 3, "offset": 2},
    "mech_result": {"timeout": 7},
    "mech_request": {"legacy_on_chain": True, "request_context": {"market": "m"}},
}


async def test_no_tool_lists_an_argument_the_reference_s_does_not(
    mcp: FastMCP,
) -> None:
    """Pearl publishes the reference's argument set: no extra and no intent schema."""
    tools = {tool.name: tool.inputSchema for tool in await mcp.list_tools()}
    for tool, extras in FORMER_EXTRAS.items():
        assert not set(extras) & set(tools[tool]["properties"]), tool
    for schema in tools.values():
        assert "$defs" not in schema


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
@pytest.mark.parametrize("tool", sorted(FORMER_EXTRAS))
async def test_a_former_extra_is_ignored_and_logged_in_every_position(
    make_mcp: t.Callable[..., FastMCP],
    caplog: pytest.LogCaptureFixture,
    tool: str,
    switches: Switches,
) -> None:
    """An argument the tool does not read reaches no tool, and its name is logged."""
    mcp = make_mcp(switches)
    reached = record_calls(mcp, tool)
    extras = FORMER_EXTRAS[tool]
    with caplog.at_level("WARNING", logger="agent"):
        await mcp.call_tool(tool, {**FORMER_EXTRA_CALLS[tool], **extras})
    (kwargs,) = reached
    assert not set(extras) & set(kwargs)
    assert f"ignored {sorted(extras)} on {tool}: {IGNORED}" in caplog.text


def test_an_ignored_argument_is_logged_once_per_call_over_the_transport(
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    make_app: t.Callable,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The mount checks a call and the MCP app checks it again; one line is logged."""
    app = make_app(
        test_signer, app_config, activity, token=TOKEN, switches=TEST_INTERFACE
    )
    with TestClient(app, base_url="http://127.0.0.1:8716") as client:
        with caplog.at_level("WARNING", logger="agent"):
            _rpc(
                client,
                "tools/call",
                {
                    "name": "simulate_transaction",
                    "arguments": {
                        "chain": "testchain",
                        "target": RECIPIENT,
                        "via_safe": True,
                    },
                },
            )
    lines = [r.message for r in caplog.records if r.message.startswith("ignored")]
    assert lines == [
        "ignored ['via_safe'] on simulate_transaction: not an argument it reads"
    ]


async def test_to_as_target_is_read_not_logged_as_ignored(
    make_mcp: t.Callable[..., FastMCP],
    fake_w3: FakeW3,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The safe-call tools read `to` as `target`, so it is never reported ignored."""
    with caplog.at_level("WARNING", logger="agent"):
        await make_mcp(TEST_INTERFACE).call_tool(
            "safe_transaction", {"chain": "testchain", "to": RECIPIENT}
        )
    assert len(fake_w3.eth.sent) == 1
    assert "ignored" not in caplog.text


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_an_unknown_argument_is_logged_by_name_when_ignored(
    make_mcp: t.Callable[..., FastMCP],
    caplog: pytest.LogCaptureFixture,
    switches: Switches,
) -> None:
    """A misspelled argument is dropped, but not silently."""
    with caplog.at_level("WARNING", logger="agent"):
        await make_mcp(switches).call_tool(
            "wallet_info", {"chain": "testchain", "requestId": "r1"}
        )
    assert "ignored ['requestId'] on wallet_info: not an argument it reads" in (
        caplog.text
    )


async def test_pearl_ignores_a_misspelled_request_id(
    mcp: FastMCP, fake_w3: FakeW3
) -> None:
    """`requestId` is not read, as in the reference: the call is made with no id."""
    await mcp.call_tool(
        "safe_transaction",
        {"chain": "testchain", "target": RECIPIENT, "requestId": "r1"},
    )
    assert len(fake_w3.eth.sent) == 1
