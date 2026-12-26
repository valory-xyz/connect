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

"""MCP tools for the Claude Code session — thin adapters over the signer/wallet.

Tool handlers execute on the server's event loop (the MCP SDK calls sync
tools inline), so every blocking body is pushed to a worker thread via
asyncio.to_thread: slow RPC calls and receipt waits must not stall the loop
that also serves the Pearl endpoints.
"""

import asyncio
import functools
import logging
import typing as t
from dataclasses import dataclass

from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import CallToolResult, TextContent
from mcp.types import Tool as MCPTool
from mcp.types import ToolAnnotations
from pydantic import BeforeValidator, ConfigDict, Field, ValidationError, with_config
from pydantic.json_schema import SkipJsonSchema
from pydantic_core import ErrorDetails
from typing_extensions import TypedDict

from connect import answers as reference
from connect import call_log, chain_read
from connect import settings as settings_config
from connect import wallet
from connect.activity import ActivityLog
from connect.config import AppConfig
from connect.guard import Guard, GuardError
from connect.idempotency import InFlightError, ReplayMap
from connect.input_errors import (
    InputError,
    check_arguments,
    check_intent_amounts,
    checked_hex,
)
from connect.intent import AgentIntent, parse_amount
from connect.launched_sessions import LaunchedSessions
from connect.mech import MechError, MechService
from connect.mech_allowances import TopUpBudget
from connect.mech_types import (
    MechDeliveryFailed,
    NOT_CHARGED_ERRORS,
    failed_delivery_data,
)
from connect.payloads import PayloadGate, PayloadStore, SafeCall
from connect.safe import OPERATION_CALL, Operation
from connect.server import mcp_dispatch, tool_schema
from connect.server.auth import (
    GrantRefused,
    GrantStore,
    PAYLOAD_BOUND,
    is_replay,
    mech_top_up_budget,
    request_token,
    settle_mech_draw,
    unauthorized_call,
)
from connect.server.feed_cards import Carding, FeedCards, run_send
from connect.server.preflight import preflight
from connect.server.receipts import (
    SEND_WAIT_SECONDS,
    Settled,
    send_answer,
    settled,
    settlement,
)
from connect.server.strict import (
    argument_names,
)
from connect.settings import SettingsStore
from connect.signer import Signer, SignerError
from connect.signer_errors import logged_cause
from connect.texts import (
    AMOUNT_REFUSED,
    CAP_REFUSED,
    CHAIN_REQUIRED,
    INVALID_REQUEST,
    SERVER_INFO,
    TOOL_DESCRIPTIONS,
    TRANSACTION_STATUS_DESCRIPTION,
    UNAUTHORIZED_CALL,
    UNKNOWN_TOOL,
    VALUE_REFUSED,
    WEI_DESCRIPTION,
    bounded,
    cut,
    tool_failed,
)
from connect.wallet import BalanceUnreadable

# tools that read and never sign, broadcast or pay: harnesses may run them
# without asking the operator
READ_ONLY = ToolAnnotations(readOnlyHint=True)


def _read_as_amount(refusal: str) -> t.Callable[[t.Any], str]:
    """Return a validator reading an amount as `intent.parse_amount` does, else `refusal`."""

    def read(value: t.Any) -> str:
        try:
            return str(parse_amount(value))
        except (TypeError, ValueError) as e:  # Connect's words, not int()'s
            raise ValueError(refusal) from e

    return read


# a base-unit amount on the tool surface: declared a string, so a client
# that cannot hold the number exactly can still pass it exactly
Amount = t.Annotated[
    str,
    BeforeValidator(_read_as_amount(AMOUNT_REFUSED)),
    Field(description=WEI_DESCRIPTION),
]

# a base-unit cap on the tool surface, refused as a cap, not as an amount
Cap = t.Annotated[
    str,
    BeforeValidator(_read_as_amount(CAP_REFUSED)),
    Field(description=WEI_DESCRIPTION),
]


# Extra keys are kept for the gate's log (`intent.ignored_keys`); the amounts alone
@with_config(ConfigDict(extra="allow"))
class ToolApproval(TypedDict, total=False):
    """One approval an intent allows the call to grant."""

    token: str
    spender: str
    amount: Amount


@with_config(ConfigDict(extra="allow"))
class ToolIntent(TypedDict, total=False):
    """What a call may do; tokens are addresses or "native", amounts `Amount`s."""

    spend: dict[str, Amount] | None
    receive_min: dict[str, Amount] | None
    recipients: list[str] | None
    approvals: list[ToolApproval] | None


# the tools whose `target` may be passed as `to`, as the reference accepts it
TOOLS_TAKING_TO_FOR_TARGET = frozenset(
    {"safe_transaction", "preflight_transaction", "simulate_transaction"}
)

# `safe_transaction`'s argument the `payload_ids` switch's off position does not read
UNREAD_PAYLOAD_ID = frozenset({"payload_id"})

# errors whose text Connect wrote for the caller; any other is a library's or
# a bug's, which may carry an RPC URL and key, so it is logged, not forwarded
CALLER_ERRORS: tuple[type[Exception], ...] = (
    InputError,
    SignerError,
    GuardError,
    GrantRefused,
    MechError,
    InFlightError,
    BalanceUnreadable,
)


logger = logging.getLogger("agent")


def with_aliases(tool: str, arguments: dict[str, t.Any]) -> dict[str, t.Any]:
    """Return the arguments with `to` read as `target` where empty: target wins."""
    if tool not in TOOLS_TAKING_TO_FOR_TARGET or "to" not in arguments:
        return arguments
    aliased = {k: v for k, v in arguments.items() if k != "to"}
    if not aliased.get("target"):
        aliased["target"] = arguments["to"]
    return aliased


def shadowed_to(tool: str, arguments: t.Mapping[str, t.Any]) -> bool:
    """Whether `to` names another address than a non-empty `target`, which wins."""
    to, target = arguments.get("to"), arguments.get("target")
    return (
        tool in TOOLS_TAKING_TO_FOR_TARGET
        and bool(to)
        and bool(target)
        and str(to).lower() != str(target).lower()
    )


def argument_problems(error: ValidationError) -> str:
    """Say what was wrong with each argument, never echoing the value sent."""
    return bounded(error.errors(), "; ", _problem)


def _problem(issue: ErrorDetails) -> str:
    # a dict argument's key is the caller's, so each part of the path is cut
    where = ".".join(cut(part) for part in issue["loc"])
    return f"{where}: {issue['msg']}" if where else issue["msg"]


class ExtraTool(t.Protocol):
    """A tool published beside the registered ones, with the caller's handler."""

    @property
    def spec(self) -> dict:
        """The published tool: name, description and inputSchema."""

    @property
    def handler(self) -> t.Callable[[dict], t.Any]:
        """What the call runs, with the call's arguments; its return is the answer."""


@dataclass(frozen=True)
class Overrides:
    """What a caller may add to or change about the tool surface, and who reads it.

    Constructor-only, like every switch (D14): only `connect.testing` gives
    one (T4, T8, T9, T14, T15, T20). Every entry is read per listing or per
    call, so a caller may change any of them mid-session. The default is what
    Pearl serves: the registered tools under their own descriptions, the
    shipped read tables, no extra tool and nothing called back.
    """

    # the tools published beside the registered ones, with their own handlers
    extras: t.Callable[[], t.Sequence[ExtraTool]] = tuple
    # tool name -> the description published in place of the registered one
    descriptions: t.Callable[[], t.Mapping[str, str]] = dict
    # the ABIs, selectors and notes the read tools answer from first
    tables: t.Callable[[], chain_read.Tables] = lambda: chain_read.NO_TABLES
    # called once per answered listing, with the tools as published
    on_list: t.Callable[[list[dict]], None] | None = None
    # called with a registered tool's name and arguments once they are
    # checked and before it runs; raising from it refuses the call
    before_call: t.Callable[[str, dict], None] | None = None
    # called after a tool has answered, with its name and arguments; raising
    # from it drops the answer for an action that has already happened
    after_call: t.Callable[[str, dict], None] | None = None


NO_OVERRIDES = Overrides()


class ConnectMCP(FastMCP):
    """FastMCP with the reference's call boundary, nothing prepended to an error."""

    def __init__(
        self,
        *,
        overrides: Overrides = NO_OVERRIDES,
        unread: t.Mapping[str, frozenset[str]] | None = None,
        payloads: PayloadGate | None = None,
        **settings: t.Any,
    ) -> None:
        """Build the server with the reference's serverInfo version.

        `unread` names, per tool, the arguments a switch position does not
        read: each is dropped and logged as ignored, of any type, as an
        argument the tool never took would be. `payloads` is the gate the
        mount binds a send's payload id through (`bind_payload`).
        """
        super().__init__(**settings)
        # FastMCP takes no version; unset, the MCP SDK reports its own
        self._mcp_server.version = SERVER_INFO["version"]
        self._overrides = overrides
        self._unread = unread or {}
        self._payloads = payloads
        self._listed = 0
        # the one map of request ids at `replay_id_strict` off (`build_mcp`),
        # which `POST /v1/chat/completions` shares for its Idempotency-Key
        self.replays: ReplayMap | None = None
        # the launched session's id by token family (`build_mcp`), which
        # `mech_request` and the completions endpoint log their calls under
        self.sessions: LaunchedSessions | None = None
        # `extra_response_fields`: a failed delivery's charge as structured data
        self.structured_errors = False

    def bind_payload(
        self, token: str | None, name: str, arguments: dict[str, t.Any]
    ) -> bool:
        """Bind a checked send's payload id, before any cap is drawn on.

        The mount calls it between `check_call` and authorizing, so a refused
        id draws nothing; raises `PayloadRefused`, audited by the gate.
        Returns True for a held retry, which the mount sends replay-only.
        """
        return self._payloads is not None and bind_send(
            self._payloads, token, name, arguments
        )

    async def list_tools(self) -> list[MCPTool]:
        """List the tools, each argument presented as the reference presents it."""
        described = self._overrides.descriptions()
        tools = [
            tool.model_copy(
                update={
                    "inputSchema": tool_schema.published(tool.name, tool.inputSchema),
                    "description": described.get(tool.name, tool.description),
                }
            )
            for tool in await super().list_tools()
        ] + [MCPTool(**extra.spec) for extra in self._overrides.extras()]
        self._listed += 1
        if self._overrides.on_list is not None:
            self._overrides.on_list([_published(tool) for tool in tools])
        return tools

    @property
    def listings(self) -> int:
        """How many listings this server has answered; zero means none was loaded."""
        return self._listed

    async def tool_specs(self) -> list[dict]:
        """Return the published listing as `tools/list` renders it, counted as one."""
        return [_published(tool) for tool in await self.list_tools()]

    def tool_names(self) -> frozenset[str]:
        """Return the names of the registered tools."""
        return frozenset(tool.name for tool in self._tool_manager.list_tools())

    def _extra(self, name: str) -> ExtraTool | None:
        """Return the published extra tool of this name, or None."""
        return next(
            (e for e in self._overrides.extras() if e.spec.get("name") == name), None
        )

    async def will_dispatch(self, scope: t.Any, message: t.Any) -> bool:
        """Whether this server's transport would run `message`."""
        return await mcp_dispatch.will_dispatch(
            scope,
            message,
            security=self.settings.transport_security,
            json_response=self.settings.json_response,
            route=self.settings.streamable_http_path,
        )

    def check_call(self, name: str, arguments: dict[str, t.Any]) -> dict[str, t.Any]:
        """Refuse a registered tool's malformed arguments; return them aliased."""
        return self._checked(name, arguments)[0]

    def _checked(
        self, name: str, arguments: dict[str, t.Any]
    ) -> tuple[dict[str, t.Any], list[str]]:
        """Return `check_call`'s arguments, and the names sent that it will not read."""
        tool = self._tool_manager.get_tool(name)
        if tool is None:
            raise ToolError(UNKNOWN_TOOL(name))
        taken = argument_names(tool.fn_metadata.arg_model)
        if name in TOOLS_TAKING_TO_FOR_TARGET:
            taken |= {"to"}
        taken -= self._unread.get(name, frozenset())
        ignored = sorted(cut(k) for k in arguments.keys() - taken)
        if shadowed_to(name, arguments):
            ignored.append("to")
        try:  # the arguments' check is Connect's; one inside a tool body is not
            check_arguments(arguments)
            # only what the tool reads goes on: the mount authorizes on these
            arguments = {
                k: v for k, v in with_aliases(name, arguments).items() if k in taken
            }
            metadata = tool.fn_metadata
            parsed = metadata.pre_parse_json(arguments)
            check_intent_amounts(parsed)
            metadata.arg_model.model_validate(parsed)
            # the model refuses a missing required field; an empty one is none too
            empty = [
                f"{field}: Field required"
                for field in tool_schema.required(tool.parameters)
                if arguments.get(field) == ""
            ]
            if empty:
                raise InputError(INVALID_REQUEST("ValidationError", "; ".join(empty)))
        except InputError as e:
            raise ToolError(str(e)) from e
        except ValidationError as e:
            raise ToolError(
                INVALID_REQUEST(type(e).__name__, argument_problems(e))
            ) from e
        except Exception as e:  # e.g. a JSON intent nested past the stack
            raise _unworded(name, e) from e
        return arguments, ignored

    async def call_tool(self, name: str, arguments: dict[str, t.Any]) -> t.Any:
        """Call a tool, raising its own error text with no transport prefix."""
        if unauthorized_call(_ctx_request(self.get_context())):
            logger.warning("refused %s: it reached the tools unauthorized", cut(name))
            raise ToolError(UNAUTHORIZED_CALL)
        try:
            return await self._call(name, arguments, convert=True)
        except ToolError as e:
            failed = e.__cause__
            if not (self.structured_errors and isinstance(failed, MechDeliveryFailed)):
                raise
            # the same text, plus the charge as data a client can count
            return CallToolResult(
                content=[TextContent(type="text", text=str(e))],
                structuredContent=failed_delivery_data(failed),
                isError=True,
            )

    async def answer(self, name: str, arguments: dict[str, t.Any]) -> t.Any:
        """Return the tool's own value, as an in-process caller reads it (T18).

        The same call `call_tool` makes, checked and dispatched the same way,
        answered before the transport's content conversion: one tool call,
        however it was asked for.
        """
        return await self._call(name, arguments, convert=False)

    async def _call(
        self, name: str, arguments: dict[str, t.Any], *, convert: bool
    ) -> t.Any:
        """One tool call, with the caller's hook run once it has answered."""
        answer = await self._answer(name, arguments, convert)
        after = self._overrides.after_call
        if after is not None:
            # the action has happened; a caller may drop its answer from here
            after(name, dict(arguments))
        return answer

    async def _answer(
        self, name: str, arguments: dict[str, t.Any], convert: bool
    ) -> t.Any:
        """Answer from an extra tool's handler, or from the registered tool."""
        extra = self._extra(name)
        if extra is not None:
            # the caller's own tool: its handler takes the arguments as sent
            # and answers for it, as a server that published it would. It is
            # a sync body like every tool's, so it runs off the event loop,
            # which also lets it call a tool of its own.
            return await asyncio.to_thread(extra.handler, dict(arguments))
        arguments, ignored = self._checked(name, arguments)
        if ignored:  # logged here, once: the mount checks a call too
            logger.warning(
                "ignored [%s] on %s: not an argument it reads",
                bounded(ignored, ", ", repr),
                name,
            )
        before = self._overrides.before_call
        if before is not None:
            # after the call's own input check, as the reference refuses a
            # malformed call before it reaches a fault
            before(name, dict(arguments))
        try:
            return await self._run(name, arguments, convert)
        except ToolError as e:
            cause = e.__cause__ or e
            if isinstance(cause, (ToolError, *CALLER_ERRORS)):
                raise ToolError(str(cause)) from cause
            raise _unworded(name, cause) from cause

    async def _run(
        self, name: str, arguments: dict[str, t.Any], convert: bool
    ) -> t.Any:
        """Run the registered tool, as the transport runs it or as itself."""
        if convert:
            return await super().call_tool(name, arguments)
        return await self._tool_manager.call_tool(
            name, arguments, context=self.get_context(), convert_result=False
        )


def _replayed(
    replays: ReplayMap | None,
    request_id: str | None,
    action: t.Callable[[], t.Any],
    *,
    mark_replayed: bool = False,
) -> t.Any:
    """Run `action`, at most once per `request_id` where one map holds them.

    `replays` is None at `replay_id_strict` (connect/switches.py), Pearl's
    position: each surface keeps its own request ids, and the signer and the
    mech ledger refuse a reused one that asks something else. Off, one map
    holds every tool's, and a repeat answers the first call's answer (B19),
    marked `replayed` with `mark_replayed` (a mech request's, so its draw
    goes back).
    """
    if replays is None:
        return action()
    return replays.run(request_id, action, mark_replayed=mark_replayed)


def _published(tool: MCPTool) -> dict:
    """One tool as a listing carries it: what a client reads of it."""
    return {
        "name": tool.name,
        "description": tool.description,
        "inputSchema": tool.inputSchema,
        "annotations": (
            None
            if tool.annotations is None
            else tool.annotations.model_dump(exclude_none=True)
        ),
    }


def _unworded(name: str, cause: BaseException) -> ToolError:
    """Log an error Connect did not word; return the fixed answer."""
    logger.error("tool %s failed: %s", name, logged_cause(cause))
    return ToolError(tool_failed(name))


def build_mcp(  # pylint: disable=unused-argument, too-many-arguments, too-many-locals
    signer: Signer,
    config: AppConfig,
    activity: ActivityLog,
    *,
    guard: Guard,
    mech: MechService,
    settings_store: SettingsStore,
    grants: GrantStore,
    cards: FeedCards,
    overrides: Overrides = NO_OVERRIDES,
    payloads: PayloadGate | None = None,
) -> ConnectMCP:
    """Build mcp; `overrides` is the test interface's tool surface (`Overrides`).

    `payloads` is the gate the HTTP routes share (`create_app` passes it, so
    an id issued on one surface binds a send on the other); built here when
    none is given.
    """
    gate = payloads or payload_gate(signer, grants, activity)
    # Read once per build: tool registration happens here while wallet_info's
    # mode key is added per call, and one snapshot keeps the MCP surface
    # internally consistent (a registered `settings` tool always comes with
    # the wallet_info mode key). GET /wallet reads the flag per request —
    # the constant only changes with a rebuild, so the surfaces cannot
    # actually diverge in a running process.
    expose_mode = settings_config.EXPOSE_MODE_TO_AGENT
    # one map for every tool's request ids, or none: `replay_id_strict`
    replays = None if signer.switches.replay_id_strict else ReplayMap()
    # Connect's own fields on an answer, or the reference's keys alone (S5)
    extras = signer.switches.extra_response_fields
    # no instructions at initialize: the reference sends none
    mcp = ConnectMCP(
        name=SERVER_INFO["name"],
        stateless_http=True,
        streamable_http_path="/",
        overrides=overrides,
        # off, as in the reference: an unknown argument, never typed
        unread=(
            {}
            if signer.switches.payload_ids
            else {"safe_transaction": UNREAD_PAYLOAD_ID}
        ),
        payloads=gate,
    )
    mcp.replays = replays
    sessions = LaunchedSessions(grants.family, grants.workspace_family)
    mcp.sessions = sessions
    mcp.structured_errors = extras

    @mcp.tool(description=TOOL_DESCRIPTIONS["wallet_info"], annotations=READ_ONLY)
    async def wallet_info(chain: str | None = None) -> dict:
        """Report the EOA, the safes and their balances; `chain` is ignored."""
        del chain

        def _run() -> dict:
            overview = wallet.tool_overview(config, signer, extras=extras)
            if expose_mode:
                overview["mode"] = guard.mode()
            return overview

        return await asyncio.to_thread(_run)

    @mcp.tool(description=TOOL_DESCRIPTIONS["safe_transaction"])
    async def safe_transaction(  # pylint: disable=too-many-arguments
        chain: str,
        target: str,
        value: Amount = "0",
        data: str = "0x",
        *,
        intent: ToolIntent | None = None,
        ctx: Context | None = None,
        request_id: str | None = None,
        operation: SkipJsonSchema[Operation] = OPERATION_CALL,
        payload_id: str | None = None,  # unpublished (UNPUBLISHED_PARAMETERS)
    ) -> dict:
        """Have the service safe make one call."""
        retried = False  # a held retry of a spent id, bound here: replay only
        if not payload_bound(_ctx_request(ctx)):  # in process: no mount bound it
            retried = bind_send(
                gate,
                _ctx_token(ctx),
                "safe_transaction",
                {
                    "chain": chain,
                    "target": target,
                    "value": value,
                    "data": data,
                    "operation": operation,
                    "payload_id": payload_id,
                    "request_id": request_id,
                },
            )
        return await _dispatch(
            functools.partial(signer.send_via_safe, operation=operation),
            signer,
            chain=chain,
            address=target,
            value=value,
            data=data,
            intent=_for_token(grants, ctx, intent),
            request_id=request_id,
            replay_only=retried
            or is_replay(_ctx_request(ctx), "safe_transaction", request_id),
            via_safe=True,
            replays=replays,
            carding=Carding(cards, None),
        )

    @mcp.tool(description=TOOL_DESCRIPTIONS["send_transaction"])
    async def send_transaction(  # pylint: disable=too-many-arguments
        chain: str,
        to: str,
        value: Amount = "0",
        data: str = "0x",
        *,
        ctx: Context | None = None,
        request_id: str | None = None,
    ) -> dict:
        """Send one transaction from the agent EOA."""
        return await _dispatch(
            signer.send,
            signer,
            chain=chain,
            address=to,
            value=value,
            data=data,
            intent=_for_token(grants, ctx, None),
            request_id=request_id,
            replay_only=is_replay(_ctx_request(ctx), "send_transaction", request_id),
            via_safe=False,
            replays=replays,
        )

    @mcp.tool(
        description=TOOL_DESCRIPTIONS["preflight_transaction"], annotations=READ_ONLY
    )
    async def preflight_transaction(
        chain: str,
        target: str,
        value: Amount = "0",
        data: str = "0x",
        *,
        via_safe: bool = True,
        ctx: Context | None = None,
    ) -> dict:
        """Answer whether the token and the guardrail permit the safe's call."""
        del via_safe
        return await asyncio.to_thread(
            preflight,
            signer,
            grants,
            activity,
            gate,
            _ctx_token(ctx),
            chain=chain,
            target=target,
            value=parse_amount(value),
            data=data,
        )

    @mcp.tool(
        description=TOOL_DESCRIPTIONS["simulate_transaction"], annotations=READ_ONLY
    )
    async def simulate_transaction(  # pylint: disable=too-many-arguments
        chain: str,
        target: str,
        value: Amount = "0",
        data: str = "0x",
        *,
        intent: ToolIntent | None = None,
        ctx: Context | None = None,
    ) -> dict:
        """Simulate a safe call and report its asset diff."""
        return await asyncio.to_thread(
            signer.simulate,
            chain,
            target,
            value=parse_amount(value),
            data=data,
            intent=_for_token(grants, ctx, intent),
        )

    @mcp.tool(description=TOOL_DESCRIPTIONS["chain_call"], annotations=READ_ONLY)
    async def chain_call(chain: str, to: str, data: str) -> dict:
        """Read a contract with eth_call at the latest block."""
        return await asyncio.to_thread(
            chain_read.chain_call, signer.w3(chain), to, data
        )

    @mcp.tool(description=TOOL_DESCRIPTIONS["get_abi"], annotations=READ_ONLY)
    async def get_abi(address: str, chain: str | None = None) -> dict:
        """Report the ABI Connect ships for a contract, on `chain` or the instance's."""
        on = chain or config.instance_chain
        if on is None:
            raise InputError(CHAIN_REQUIRED)
        return await asyncio.to_thread(
            chain_read.get_abi, signer.w3(on), address, on, overrides.tables()
        )

    @mcp.tool(description=TOOL_DESCRIPTIONS["decode_calldata"], annotations=READ_ONLY)
    async def decode_calldata(
        data: str, address: str | None = None, chain: str | None = None
    ) -> dict:
        """Decode calldata by the signatures Connect ships; ignore `address`, `chain`."""
        del address, chain
        return chain_read.decode_calldata(data, overrides.tables())

    @mcp.tool(description=TRANSACTION_STATUS_DESCRIPTION, annotations=READ_ONLY)
    async def transaction_status(chain: str, tx_hash: str) -> dict:
        """Report how a transaction settled."""
        return dict(await asyncio.to_thread(settlement, signer.w3(chain), tx_hash))

    @mcp.tool(description=TOOL_DESCRIPTIONS["sign_message"])
    async def sign_message(digest: str) -> dict:
        """Sign a raw 32-byte digest with the agent EOA."""
        raw = bytes.fromhex(checked_hex("digest", digest)[2:])
        return {"signature": await asyncio.to_thread(signer.sign_digest, raw)}

    @mcp.tool(description=TOOL_DESCRIPTIONS["mech_request"])
    async def mech_request(  # pylint: disable=too-many-arguments
        prompt: str,
        tool: str,
        chain: str | None = None,
        *,
        priority_mech: str | None = None,
        auto_deposit: bool = True,
        timeout: float = 300,
        max_payment: Cap | None = None,
        request_id: str | None = None,
        session_id: t.Any = None,  # dropped unless a minted id (UNPUBLISHED_PARAMETERS)
        ctx: Context | None = None,
    ) -> dict:
        """Send a mech request and wait for its delivery."""
        # mech-client manages its own event loops (asyncio.run + sync gql):
        # it must run in a worker thread, never on the server loop
        cap = None if max_payment is None else parse_amount(max_payment)
        send = functools.partial(
            cards.track_offchain_request,
            tool=tool,
            chain=chain,
            mech=priority_mech,
            request=functools.partial(
                mech.request,
                prompt,
                tool,
                chain=chain,
                priority_mech=priority_mech,
                auto_deposit=auto_deposit,
                timeout=timeout,
                max_payment=cap,
                request_id=request_id,
                top_up_budget=_top_up_budget(grants, ctx),
                # the caller's minted id, else the launch's its token runs under
                session_id=(
                    call_log.valid_session_id(session_id)
                    or sessions.of(_ctx_token(ctx))
                ),
            ),
        )
        try:
            answer = await asyncio.to_thread(
                functools.partial(
                    _replayed, replays, request_id, send, mark_replayed=True
                )
            )
        except NOT_CHARGED_ERRORS:
            # nothing was paid for: the whole draw goes back, as the
            # chat completions endpoint gives it back
            grants.refund_mech(_ctx_token(ctx), cap)
            raise
        except MechDeliveryFailed as e:
            settle_mech_draw(grants, _ctx_token(ctx), cap, e.payload)
            raise
        # the mount drew `cap`; what the mech charged under it goes back
        settle_mech_draw(grants, _ctx_token(ctx), cap, answer)
        return answer if extras else reference.mech_request(answer)

    @mcp.tool(description=TOOL_DESCRIPTIONS["mech_result"], annotations=READ_ONLY)
    async def mech_result(request_id: str) -> dict:
        """Resume the watch on a request whose wait timed out."""
        return await asyncio.to_thread(mech.result, request_id)

    @mcp.tool(description=TOOL_DESCRIPTIONS["mech_tools"], annotations=READ_ONLY)
    async def mech_tools(
        chain: str | None = None, priority_mech: str | None = None
    ) -> dict:
        """List mechs, or one mech's tools and terms."""
        # same as mech_request: the sync gql subgraph client refuses to run
        # on an already-running loop
        answer = await asyncio.to_thread(
            mech.tools, chain=chain, priority_mech=priority_mech
        )
        return answer if extras else reference.mech_answer(answer)

    if expose_mode:

        @mcp.tool(annotations=READ_ONLY)
        async def settings() -> dict:
            """Read the enforced settings in their canonical shape.

            "protected" is the guardrail state. Read-only: no surface
            changes it.
            """
            return await asyncio.to_thread(lambda: settings_store.load().to_dict())

    return mcp


def payload_gate(
    signer: Signer, grants: GrantStore, activity: ActivityLog
) -> PayloadGate:
    """Return the payload gate at the signer's `payload_ids` position."""
    store = PayloadStore(family=grants.family) if signer.switches.payload_ids else None
    return PayloadGate(
        store,
        requires=grants.requires_payload_id,
        record=activity.record,
        held=lambda request_id: signer.holds_request(request_id, via_safe=True),
    )


def bind_send(
    gate: PayloadGate, token: str | None, tool: str, arguments: t.Mapping[str, t.Any]
) -> bool:
    """Bind a safe send's checked arguments to its payload id (`PayloadGate`).

    Every other tool binds nothing (a token that requires ids is refused the
    EOA send and the digest by its grant). Raises `PayloadRefused`, audited;
    returns True for a held retry of a spent id, to be sent replay-only.
    """
    if tool != "safe_transaction":
        return False
    raw = arguments.get("value")
    try:  # refused as `_dispatch` would refuse it, before anything binds
        value = parse_amount(0 if raw is None else raw)
    except (TypeError, ValueError) as e:
        raise InputError(VALUE_REFUSED) from e
    call = SafeCall.of(
        arguments["chain"],
        arguments["target"],
        value,
        arguments.get("data"),
        operation=arguments.get("operation", OPERATION_CALL),
    )
    return gate.bind(
        token, call, arguments.get("payload_id"), arguments.get("request_id")
    )


def payload_bound(request: t.Any) -> bool:
    """Whether the MCP mount already bound this call's payload id."""
    return bool(getattr(getattr(request, "state", None), PAYLOAD_BOUND, False))


def _ctx_request(ctx: Context | None) -> t.Any:
    """Return the HTTP request behind this tool call, None when called in-process."""
    try:
        return ctx.request_context.request if ctx is not None else None
    except ValueError:  # no request: called in-process, not through the mount
        return None


def _ctx_token(ctx: Context | None) -> str | None:
    """Return the bearer token the MCP mount stamped on this tool's request."""
    return request_token(_ctx_request(ctx))


def _for_token(
    grants: GrantStore, ctx: Context | None, intent: ToolIntent | None
) -> AgentIntent:
    """Return the intent the gate holds this call to, for the calling token.

    The MCP mount stamps the token on the request; `GrantStore.intent_for`
    decides, and treats a call that reached a tool without one as capped.
    """
    return grants.intent_for(_ctx_token(ctx), None if intent is None else dict(intent))


def _top_up_budget(grants: GrantStore, ctx: Context | None) -> TopUpBudget | None:
    """Return the session budget a mech request's top-up draws on, for its token.

    None for a call with no token: it never reached the mount, which
    authorizes every real call.
    """
    return mech_top_up_budget(grants, _ctx_token(ctx))


async def _dispatch(  # pylint: disable=too-many-arguments,too-many-locals
    method: t.Callable[..., str],
    signer: Signer,
    *,
    chain: str,
    address: str,
    value: str | int,
    data: str,
    intent: AgentIntent,
    request_id: str | None,
    replay_only: bool,
    via_safe: bool,
    replays: ReplayMap | None,
    carding: Carding | None = None,
) -> dict:
    """Validate, run one signer method off the event loop, and answer its receipt."""
    try:
        amount = parse_amount(value)
    except (TypeError, ValueError) as e:
        raise InputError(VALUE_REFUSED) from e

    def _run() -> Settled:
        tx_hash = method(
            chain,
            address,
            value=amount,
            data=data,
            request_id=request_id,
            intent=intent,
            replay_only=replay_only,
        )
        return settled(signer, chain, tx_hash, True, SEND_WAIT_SECONDS)

    def _work() -> dict:
        sent = run_send(
            carding, _run, chain=chain, target=address, value=amount, data=data
        )
        call = signer.call_as_sent(chain, address, amount, data, via_safe=via_safe)
        return dict(send_answer(signer.w3(chain), sent, request_id, call))

    return await asyncio.to_thread(_replayed, replays, request_id, _work)
