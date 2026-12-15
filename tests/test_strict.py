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

"""Unknown parameters: refused by name in an HTTP body, ignored and logged on an MCP tool."""

import json
import re
import typing as t

import pytest
from fastapi.testclient import TestClient
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from pydantic import ValidationError

from connect import texts
from connect.activity import ActivityLog
from connect.config import AppConfig
from connect.input_errors import ADDRESS_ARGUMENTS, HEX_ARGUMENTS
from connect.intent import parse_intent
from connect.mech import MechService
from connect.server import tool_schema
from connect.server.chat_routes import FeedEventReport
from connect.server.signer_routes import SafeTransactionRequest
from connect.server.strict import (
    MAX_ACTION_ID_CHARS,
    StrictBody,
    audit_unknown_parameters,
    unknown_parameters_message,
)
from connect.signer import Signer
from connect.switches import PRODUCTION, Switches, TEST_INTERFACE

from tests.conftest import FakeW3, audit_entries, record_calls

TOKEN = "strict-test-token"  # nosec B105
RECIPIENT = "0x" + "aa" * 20


# the tools that take a base-unit `value`
VALUE_TOOLS = (
    "safe_transaction",
    "send_transaction",
    "preflight_transaction",
    "simulate_transaction",
)


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_an_unknown_parameter_is_ignored_in_every_position(
    make_mcp: t.Callable[..., FastMCP], fake_w3: FakeW3, switches: Switches
) -> None:
    """`targett` beside `target` is dropped and the call made, as the reference does."""
    await make_mcp(switches).call_tool(
        "safe_transaction",
        {"chain": "testchain", "target": RECIPIENT, "targett": RECIPIENT},
    )
    assert len(fake_w3.eth.sent) == 1


@pytest.fixture
def client(
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    make_app: t.Callable,
) -> t.Iterator[TestClient]:
    """HTTP client with a valid token."""
    app = make_app(test_signer, app_config, activity, token=TOKEN)
    with TestClient(app, base_url="http://127.0.0.1:8716") as client:
        yield client


def test_message_names_the_unknown_and_the_expected() -> None:
    """The refusal says what was wrong and what the call takes."""
    message = unknown_parameters_message({"chain", "to"}, {"chain", "target", "value"})
    assert message == (
        "unknown parameter 'to' (did you mean 'target'?); this call takes "
        "chain, target, value"
    )


def test_message_falls_back_to_the_closest_name_or_none() -> None:
    """A typo gets its nearest parameter; a stray name gets no guess."""
    assert "did you mean 'value'" in t.cast(
        str, unknown_parameters_message({"valeu"}, {"value"})
    )
    assert unknown_parameters_message({"zzz"}, {"value"}) == (
        "unknown parameter 'zzz'; this call takes value"
    )
    assert unknown_parameters_message({"value"}, {"value"}) is None


def test_a_parameter_named_like_a_template_field_is_named_as_sent() -> None:
    """The caller's names are never read as a template: `{message}` stays itself."""

    class Body(StrictBody):
        """A body taking one value."""

        value: int = 0

    with pytest.raises(ValidationError) as refused:
        Body.model_validate({"{message}": 1})
    (error,) = refused.value.errors()
    assert error["msg"] == "unknown parameter '{message}'; this call takes value"


def test_message_cuts_each_name_and_counts_past_the_limit() -> None:
    """A caller's names are cut to ECHO_LIMIT, and past PROBLEM_LIMIT only counted."""
    names = [f"{i}" + "x" * 100 for i in range(texts.PROBLEM_LIMIT + 3)]
    message = t.cast(str, unknown_parameters_message(names, {"value"}))
    shown = ", ".join(
        f"'{name[: texts.ECHO_LIMIT]}'" for name in names[: texts.PROBLEM_LIMIT]
    )
    assert message == f"unknown parameter {shown}, and 3 more; this call takes value"


def _placeholder(name: str, schema: dict) -> t.Any:
    """Return a valid value for the argument, so only the unknown name fails."""
    if name in ADDRESS_ARGUMENTS:
        return RECIPIENT
    if name in HEX_ARGUMENTS:
        return "0x"
    kinds = {schema.get("type")} | {o.get("type") for o in schema.get("anyOf", [])}
    for kind, value in (
        ("integer", 1),
        ("number", 1),
        ("boolean", False),
        ("object", {}),
        ("array", []),
    ):
        if kind in kinds:
            return value
    return "testchain"


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_every_mcp_tool_drops_an_unknown_parameter(
    make_mcp: t.Callable[..., FastMCP],
    caplog: pytest.LogCaptureFixture,
    switches: Switches,
) -> None:
    """No tool body receives a name it does not take, and each call logs it."""
    mcp = make_mcp(switches)
    tools = await mcp.list_tools()
    assert len(tools) > 10
    for tool in tools:
        properties = tool.inputSchema.get("properties", {})
        required = {
            name: _placeholder(name, properties[name])
            for name in tool.inputSchema.get("required", [])
        }
        reached = record_calls(mcp, tool.name)
        with caplog.at_level("WARNING", logger="agent"):
            await mcp.call_tool(tool.name, {**required, "zzz": 1})
        (kwargs,) = reached
        assert "zzz" not in kwargs, tool.name
        assert f"ignored ['zzz'] on {tool.name}" in caplog.text, tool.name


def test_the_input_check_hands_on_only_the_arguments_a_tool_takes(
    mcp: FastMCP,
) -> None:
    """The mount authorizes on what check_call returns: an unread `value` is gone."""
    arguments = {"chain": "testchain", "to": RECIPIENT, "data": "0x", "value": 5}
    assert mcp.check_call("chain_call", arguments) == {  # type: ignore[attr-defined]
        "chain": "testchain",
        "to": RECIPIENT,
        "data": "0x",
    }


async def test_ignored_names_are_logged_cut_and_bounded(
    mcp: FastMCP, caplog: pytest.LogCaptureFixture
) -> None:
    """A caller's names are cut to ECHO_LIMIT, and past PROBLEM_LIMIT only counted."""
    long = "k" * 1000
    extras = {long: 1, **{f"x{i}": 1 for i in range(texts.PROBLEM_LIMIT + 2)}}
    with caplog.at_level("WARNING", logger="agent"):
        await mcp.call_tool("wallet_info", extras)
    (line,) = [r.message for r in caplog.records if r.message.startswith("ignored")]
    assert long not in line
    assert repr("k" * texts.ECHO_LIMIT) in line
    assert "and 3 more" in line


async def test_a_misspelled_max_payment_leaves_the_default_cap(
    mcp: FastMCP, mech_service: MechService, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`max_paymnet` is not read, so the request carries no cap of its own."""
    asked: list[t.Any] = []

    def request(*_args: t.Any, **kwargs: t.Any) -> dict:
        asked.append(kwargs["max_payment"])
        return {"request_ids": []}

    monkeypatch.setattr(mech_service, "request", request)
    await mcp.call_tool("mech_request", {"prompt": "q", "tool": "t", "max_paymnet": 10})
    assert asked == [None]


async def test_send_transaction_with_target_and_no_to_is_refused_by_name(
    mcp: FastMCP, fake_w3: FakeW3
) -> None:
    """The EOA path requires `to`, so a call naming only `target` lacks it."""
    with pytest.raises(ToolError, match=r"^invalid request: ValidationError: to: "):
        await mcp.call_tool(
            "send_transaction", {"chain": "testchain", "target": RECIPIENT}
        )
    assert not fake_w3.eth.sent


@pytest.mark.parametrize("action_id", ["", "a" * (MAX_ACTION_ID_CHARS + 1)])
def test_an_action_id_past_its_limit_is_refused_in_an_http_body(
    action_id: str,
) -> None:
    """One limit, so no HTTP body takes an id /feed-event would then refuse."""
    bodies: list[tuple[type[t.Any], dict[str, t.Any]]] = [
        (SafeTransactionRequest, {"chain": "c", "target": RECIPIENT}),
        (FeedEventReport, {"title": "Sent funds", "fields": []}),
    ]
    for model, body in bodies:
        with pytest.raises(ValidationError):
            model.model_validate({**body, "action_id": action_id})


@pytest.mark.parametrize("action_id", ["a", "a" * MAX_ACTION_ID_CHARS])
def test_an_action_id_at_either_limit_is_taken_in_an_http_body(
    action_id: str,
) -> None:
    """The shortest and the longest id both pass, wherever an id is given."""
    report = {"title": "Bought a Stock Token", "fields": [], "action_id": action_id}
    assert FeedEventReport.model_validate(report).action_id == action_id
    send = {"chain": "c", "target": RECIPIENT, "action_id": action_id}
    assert SafeTransactionRequest.model_validate(send).action_id == action_id


async def test_known_arguments_still_work(mcp: FastMCP, fake_w3: FakeW3) -> None:
    """A call that names its parameters right is made."""
    await mcp.call_tool("safe_transaction", {"chain": "testchain", "target": RECIPIENT})
    assert len(fake_w3.eth.sent) == 1


async def test_read_only_tools_carry_read_only_hint(mcp: FastMCP) -> None:
    """Exactly the tools that never sign, broadcast or pay are flagged read-only."""
    tools = {tool.name: tool for tool in await mcp.list_tools()}
    read_only = {
        name
        for name, tool in tools.items()
        if tool.annotations is not None and tool.annotations.readOnlyHint
    }
    assert read_only == {
        "wallet_info",
        "preflight_transaction",
        "transaction_status",
        "mech_result",
        "mech_tools",
        "simulate_transaction",
        "chain_call",
        "get_abi",
        "decode_calldata",
    }


def test_http_safe_transaction_refuses_to(
    client: TestClient, fake_w3: FakeW3, store_path: t.Any
) -> None:
    """The HTTP route takes `target`, like the tool, and names it when given `to`."""
    response = client.post(
        "/safe-transaction",
        json={"chain": "testchain", "to": RECIPIENT},
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 422
    assert "did you mean 'target'" in response.text
    assert not fake_w3.eth.sent
    (entry,) = [e for e in audit_entries(store_path) if e["kind"] == "refusal"]
    assert entry["rule"] == "unknown-parameter"
    assert entry["path"] == "/safe-transaction"
    # the typed error's own message, not a ValueError's "Value error, ..." text
    assert entry["reason"].startswith("unknown parameter 'to' (did you mean 'target'?)")


def test_the_audit_matches_the_error_type_not_its_text(
    activity: ActivityLog, store_path: t.Any
) -> None:
    """Another validation error that mentions unknown parameters is not audited."""
    audit_unknown_parameters(
        activity,
        "/safe-transaction",
        [{"type": "value_error", "msg": "Value error, unknown parameter 'to'"}],
    )
    assert not [e for e in audit_entries(store_path) if e["kind"] == "refusal"]


def test_http_sign_message_refuses_unknown_fields(client: TestClient) -> None:
    """Every signing body is strict, not just the two send routes."""
    response = client.post(
        "/sign-message",
        json={"digest": "0x" + "00" * 32, "prefix": True},
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 422
    assert "unknown parameter 'prefix'" in response.text


def test_a_non_mapping_body_is_left_to_pydantic() -> None:
    """Only a mapping can carry unknown keys; anything else fails as a type error."""
    from pydantic import ValidationError  # pylint: disable=import-outside-toplevel

    from connect.server.signer_routes import (  # pylint: disable=import-outside-toplevel
        SignMessageRequest,
    )

    with pytest.raises(ValidationError, match="model_type"):
        SignMessageRequest.model_validate("not a body")


async def test_the_tool_schema_declares_base_unit_amounts_as_strings(
    mcp: FastMCP,
) -> None:
    """Every value and max_payment is a string in the published schema."""
    declared: dict[str, list[str]] = {}
    for tool in await mcp.list_tools():
        for name, schema in tool.inputSchema.get("properties", {}).items():
            if name in ("value", "max_payment"):
                kinds = {schema.get("type")} | {
                    o.get("type") for o in schema.get("anyOf", [])
                }
                assert "string" in kinds, (tool.name, name, schema)
                assert not kinds & {"integer", "number"}, (tool.name, name, schema)
                declared.setdefault(tool.name, []).append(name)
    assert declared == {tool: ["value"] for tool in VALUE_TOOLS} | {
        "mech_request": ["max_payment"]
    }


@pytest.mark.parametrize(
    ("amount", "inexact"),
    [
        (1.5, True),
        (9e18, True),
        ("1e18", False),
        ("1_000", False),
        ("+5", False),
        (-1, False),
        (True, False),
    ],
)
async def test_a_tool_refuses_an_amount_a_json_number_may_have_rounded(
    mcp: FastMCP, fake_w3: FakeW3, amount: t.Any, inexact: bool
) -> None:
    """A number a double may have rounded reads the inexact text; else `bad-value`."""
    expected = (
        f"^{re.escape(texts.AMOUNT_INEXACT(amount))}$"
        if inexact
        else "rule 'bad-value'"
    )
    for tool, arguments in (
        ("safe_transaction", {"chain": "testchain", "target": RECIPIENT}),
        ("simulate_transaction", {"chain": "testchain", "target": RECIPIENT}),
    ):
        with pytest.raises(ToolError, match=expected):
            await mcp.call_tool(tool, {**arguments, "value": amount})
    with pytest.raises(ToolError, match=expected):
        await mcp.call_tool(
            "mech_request", {"prompt": "q", "tool": "t", "max_payment": amount}
        )
    assert not fake_w3.eth.sent


@pytest.mark.parametrize("cap", [2**53, 2**53 + 1, 10**18])
async def test_a_mech_cap_takes_any_whole_json_integer(
    mcp: FastMCP, mech_service: MechService, monkeypatch: pytest.MonkeyPatch, cap: int
) -> None:
    """A cap a double could not hold still reaches the mech flow as itself.

    The cap bounds the mech's price, which is checked exactly; it is never
    spent, so a client sending its budget in base units as a JSON integer is
    not refused.
    """
    seen: list[t.Any] = []

    def request(*_args: t.Any, **kwargs: t.Any) -> dict:
        seen.append(kwargs["max_payment"])
        return {}

    monkeypatch.setattr(mech_service, "request", request)
    await mcp.call_tool(
        "mech_request", {"prompt": "q", "tool": "t", "max_payment": cap}
    )
    assert seen == [cap]


async def test_a_decimal_string_amount_reaches_the_signer_exactly(
    mcp: FastMCP,
    test_signer: Signer,
    mech_service: MechService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """10^18 + 1, past what a JSON number holds, arrives as that exact integer."""
    exact = 10**18 + 1
    seen: list[t.Any] = []

    def send_via_safe(*_args: t.Any, **kwargs: t.Any) -> str:
        seen.append(kwargs["value"])
        return "0x" + "11" * 32

    def request(*_args: t.Any, **kwargs: t.Any) -> dict:
        seen.append(kwargs["max_payment"])
        return {}

    monkeypatch.setattr(test_signer, "send_via_safe", send_via_safe)
    monkeypatch.setattr(mech_service, "request", request)
    await mcp.call_tool(
        "safe_transaction",
        {"chain": "testchain", "target": RECIPIENT, "value": str(exact)},
    )
    await mcp.call_tool(
        "safe_transaction",
        {"chain": "testchain", "target": RECIPIENT, "value": hex(exact)},
    )
    await mcp.call_tool(
        "mech_request", {"prompt": "q", "tool": "t", "max_payment": str(exact)}
    )
    await mcp.call_tool(
        "mech_request", {"prompt": "q", "tool": "t", "max_payment": exact}
    )
    await mcp.call_tool(
        "safe_transaction", {"chain": "testchain", "target": RECIPIENT, "value": 5}
    )
    assert seen == [exact, exact, exact, exact, 5]


def test_the_listing_never_publishes_session_id() -> None:
    """OCB sends it; the reference's listing stays the reference's."""
    schema = {
        "properties": {"prompt": {"type": "string"}, "session_id": {"type": "string"}},
        "required": ["prompt"],
    }
    assert tool_schema.published("mech_request", schema)["properties"] == {
        "prompt": {"type": "string"}
    }
    assert "session_id" in tool_schema.published("other", schema)["properties"]


async def test_the_tool_schema_declares_intent_a_bare_object(mcp: FastMCP) -> None:
    """The two safe-call tools that read an intent publish it as the reference does."""
    with_intent = sorted(
        tool.name
        for tool in await mcp.list_tools()
        if "intent" in tool.inputSchema.get("properties", {})
    )
    assert with_intent == ["safe_transaction", "simulate_transaction"]
    for tool in await mcp.list_tools():
        if tool.name in with_intent:
            assert tool.inputSchema["properties"]["intent"] == {"type": "object"}


def _intent_with(where: str, amount: t.Any) -> dict:
    """Return an intent declaring `amount` at `where`."""
    if where == "approvals":
        return {
            "approvals": [{"token": RECIPIENT, "spender": RECIPIENT, "amount": amount}]
        }
    return {where: {"native": amount}}


@pytest.mark.parametrize("where", ["spend", "receive_min", "approvals"])
@pytest.mark.parametrize(
    ("amount", "expected"),
    [
        (1.5, f"^{re.escape(texts.AMOUNT_INEXACT(1.5))}$"),
        (-1, "rule 'bad-value'"),
        (9e18, f"^{re.escape(texts.AMOUNT_INEXACT(9e18))}$"),
    ],
)
async def test_a_tool_refuses_an_intent_amount_a_json_number_may_have_rounded(
    mcp: FastMCP, fake_w3: FakeW3, where: str, amount: t.Any, expected: str
) -> None:
    """An intent's amount follows the value rule: 1.5 and 9e18 are inexact."""
    for tool in ("safe_transaction", "simulate_transaction"):
        with pytest.raises(ToolError, match=expected):
            await mcp.call_tool(
                tool,
                {
                    "chain": "testchain",
                    "target": RECIPIENT,
                    "intent": _intent_with(where, amount),
                },
            )
    assert not fake_w3.eth.sent


@pytest.mark.parametrize("where", ["spend", "receive_min", "approvals"])
async def test_a_decimal_string_intent_amount_reaches_the_gate_exactly(
    mcp: FastMCP,
    test_signer: Signer,
    monkeypatch: pytest.MonkeyPatch,
    where: str,
) -> None:
    """10^18 + 1 in an intent, past what a JSON number holds, arrives exact."""
    exact = 10**18 + 1
    seen: list[t.Any] = []

    def send_via_safe(*_args: t.Any, **kwargs: t.Any) -> str:
        seen.append(kwargs["intent"])
        return "0x" + "11" * 32

    monkeypatch.setattr(test_signer, "send_via_safe", send_via_safe)
    for spelling in (str(exact), hex(exact)):
        await mcp.call_tool(
            "safe_transaction",
            {
                "chain": "testchain",
                "target": RECIPIENT,
                "intent": _intent_with(where, spelling),
            },
        )
    for intent in seen:
        parsed, problems = parse_intent(intent)
        assert not problems
        assert parsed is not None
        if where == "approvals":
            assert parsed["approvals"][0]["amount"] == exact
        else:
            assert parsed[where] == {"native": exact}  # type: ignore[literal-required]
    assert len(seen) == 2


@pytest.mark.parametrize("where", ["spend", "receive_min", "approvals"])
@pytest.mark.parametrize("amount", [5, 2**53 - 1])
async def test_a_json_integer_intent_amount_reaches_the_gate_exactly(
    mcp: FastMCP,
    test_signer: Signer,
    monkeypatch: pytest.MonkeyPatch,
    where: str,
    amount: int,
) -> None:
    """An intent amount sent as a JSON integer up to 2^53 - 1 arrives as itself."""
    seen: list[t.Any] = []

    def send_via_safe(*_args: t.Any, **kwargs: t.Any) -> str:
        seen.append(kwargs["intent"])
        return "0x" + "11" * 32

    monkeypatch.setattr(test_signer, "send_via_safe", send_via_safe)
    await mcp.call_tool(
        "safe_transaction",
        {
            "chain": "testchain",
            "target": RECIPIENT,
            "intent": _intent_with(where, amount),
        },
    )
    (intent,) = seen
    parsed, problems = parse_intent(intent)
    assert not problems
    assert parsed is not None
    if where == "approvals":
        assert parsed["approvals"][0]["amount"] == amount
    else:
        assert parsed[where] == {"native": amount}  # type: ignore[literal-required]


@pytest.mark.parametrize(
    ("intent", "unknown"),
    [
        ({"receive_minimum": {"native": "1000"}}, "receive_minimum"),
        (
            {
                "approvals": [
                    {
                        "token": RECIPIENT,
                        "spender": RECIPIENT,
                        "amount": "1",
                        "amout": "1",
                    }
                ]
            },
            "amout",
        ),
    ],
)
@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
async def test_an_unread_intent_key_is_ignored_in_every_position(
    make_mcp: t.Callable[..., FastMCP],
    fake_w3: FakeW3,
    intent: dict,
    unknown: str,
    switches: Switches,
) -> None:
    """The intent is checked on the keys it carries; `unknown` declares nothing."""
    mcp = make_mcp(switches)
    intent = {"recipients": [RECIPIENT], **intent}
    await mcp.call_tool(
        "safe_transaction",
        {"chain": "testchain", "target": RECIPIENT, "intent": intent},
    )
    assert len(fake_w3.eth.sent) == 1
    (content,) = await mcp.call_tool(
        "simulate_transaction",
        {"chain": "testchain", "target": RECIPIENT, "intent": intent},
    )
    answer = json.loads(content.text)  # type: ignore[union-attr]
    assert answer["fits_intent"] is True
    assert answer["problems"] == []
    assert unknown not in json.dumps(answer)


async def test_an_ignored_intent_key_is_logged_once_with_the_call(
    mcp: FastMCP,
    fake_w3: FakeW3,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """One line per call, from the gate's read, naming the chain and the target."""
    intent = {"recipients": [RECIPIENT], "recieve_min": {"native": "SECRET"}}
    with caplog.at_level("WARNING", logger="agent"):
        await mcp.call_tool(
            "safe_transaction",
            {"chain": "testchain", "target": RECIPIENT, "intent": intent},
        )
    (line,) = [r.message for r in caplog.records if "ignored intent keys" in r.message]
    assert line == (
        f"ignored intent keys 'recieve_min' on a call to {RECIPIENT} on testchain"
    )
    assert "SECRET" not in caplog.text
    assert len(fake_w3.eth.sent) == 1


async def test_the_ignored_intent_keys_log_names_at_most_the_problem_limit(
    mcp: FastMCP, caplog: pytest.LogCaptureFixture
) -> None:
    """A thousand unread keys write one bounded line, each name cut."""
    keys = [f"{i:04d}" + "k" * 100 for i in range(1000)]
    intent = {"recipients": [RECIPIENT], **{key: 1 for key in keys}}
    with caplog.at_level("WARNING", logger="agent"):
        await mcp.call_tool(
            "safe_transaction",
            {"chain": "testchain", "target": RECIPIENT, "intent": intent},
        )
    (line,) = [r.message for r in caplog.records if "ignored intent keys" in r.message]
    named = ", ".join(
        repr(key[: texts.ECHO_LIMIT]) for key in keys[: texts.PROBLEM_LIMIT]
    )
    assert line == (
        f"ignored intent keys {named}, and {1000 - texts.PROBLEM_LIMIT} more"
        f" on a call to {RECIPIENT} on testchain"
    )
