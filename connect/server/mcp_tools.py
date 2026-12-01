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
import typing as t

from hexbytes import HexBytes
from mcp.server.fastmcp import Context, FastMCP
from mcp.types import ToolAnnotations
from pydantic import BeforeValidator, ConfigDict, Field, with_config
from typing_extensions import TypedDict
from web3.exceptions import TransactionNotFound

from connect import chain_read
from connect import settings as settings_config
from connect import wallet
from connect.activity import ActivityLog
from connect.config import AppConfig
from connect.guard import Guard
from connect.intent import AgentIntent, parse_amount, parse_tool_amount
from connect.mech import DEFAULT_RESULT_TIMEOUT, MechError, MechService
from connect.mech_allowances import TopUpBudget
from connect.mech_types import CHAT_TOOL, MechReplayRefused
from connect.server.auth import (
    GrantRefused,
    GrantStore,
    is_replay,
    request_token,
)
from connect.server.feed_cards import FeedCards
from connect.server.receipts import mined_result, settled
from connect.server.strict import make_tools_strict
from connect.settings import SettingsStore
from connect.signer import Signer, SignerError

# tools that read and never sign, broadcast or pay: harnesses may run them
# without asking the operator
READ_ONLY = ToolAnnotations(readOnlyHint=True)


def _amount_text(value: t.Any) -> str:
    """Read a base-unit amount as `intent.parse_tool_amount` reads it, as a string.

    :raises ValueError: naming the rule, `bad-value`, for anything else.
    """
    try:
        return str(parse_tool_amount(value))
    except (TypeError, ValueError) as e:
        raise ValueError(
            f"rule 'bad-value': {e}; pass a decimal or 0x-hex string of base "
            f"units (got {value!r})"
        ) from e


# a base-unit amount on the tool surface: declared a string, so a client
# that cannot hold the number exactly can still pass it exactly
Amount = t.Annotated[
    str,
    BeforeValidator(_amount_text),
    Field(description="base units, as a decimal or 0x-hex string"),
]


def _cap_text(value: t.Any) -> str:
    """Read a base-unit cap as `intent.parse_amount` reads it, as a string.

    A cap bounds a price that is checked exactly and is never itself spent,
    so a JSON integer of any size is taken.

    :raises ValueError: naming the rule, `bad-value`, for anything else.
    """
    try:
        return str(parse_amount(value))
    except (TypeError, ValueError) as e:
        raise ValueError(
            f"rule 'bad-value': {e}; pass a whole number of base units, as an "
            f"integer or a decimal or 0x-hex string (got {value!r})"
        ) from e


# a base-unit cap on the tool surface: a string or any whole JSON integer
Cap = t.Annotated[
    str,
    BeforeValidator(_cap_text),
    Field(description="base units, as an integer or a decimal or 0x-hex string"),
]


# Extra keys are kept for `intent.parse_intent`, the one judge of an intent's
# shape, which refuses them by name; these types only declare the amounts.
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
) -> FastMCP:
    """Build mcp."""
    # Read once per build: tool registration happens here while wallet_info's
    # mode key is added per call, and one snapshot keeps the MCP surface
    # internally consistent (a registered `settings` tool always comes with
    # the wallet_info mode key). GET /wallet reads the flag per request —
    # the constant only changes with a rebuild, so the surfaces cannot
    # actually diverge in a running process.
    expose_mode = settings_config.EXPOSE_MODE_TO_AGENT
    mcp = FastMCP(
        name="connect",
        instructions=(
            "Signing service for this Pearl agent: it holds the key, you name "
            "the actions. Act on-chain with safe_transaction; a guardrail may "
            "refuse, and every refusal names the rule it violated."
        ),
        stateless_http=True,
        streamable_http_path="/",
    )

    @mcp.tool(annotations=READ_ONLY)
    async def wallet_info() -> dict:
        """Agent EOA and per-chain safes and native token balances.

        Act only on `actionable_chains`; the rest say `not_actionable_because`.
        """

        def _run() -> dict:
            overview = wallet.wallet_overview(config, signer)
            if expose_mode:
                overview["mode"] = guard.mode()
            return overview

        return await asyncio.to_thread(_run)

    @mcp.tool()
    async def safe_transaction(  # pylint: disable=too-many-arguments
        chain: str,
        target: str,
        value: Amount = "0",
        data: str = "0x",
        *,
        intent: ToolIntent | None = None,
        ctx: Context | None = None,
        request_id: str | None = None,
        action_id: str | None = None,
        wait_for_receipt: bool = False,
        timeout: int = 60,
    ) -> dict:
        """Make the service safe call `target` — the normal way to act on-chain.

        `target`/`value`/`data` are the call the safe makes; any value carried
        leaves the safe, not the EOA. `value` is base units as a decimal or
        0x-hex string. Returns {tx_hash}, plus a top-level
        `status` (mined / reverted / pending) and the receipt when
        wait_for_receipt. Reusing a request_id replays the original tx_hash
        instead of spending twice.
        `intent` is required whenever the call moves value (spends or sends
        anything of the safe's, or grants an approval): {spend: {token: max},
        receive_min: {token: min}, recipients: [eoa, ...], approvals: [{token,
        spender, amount}]}, tokens as addresses (any case) or "native", amounts
        in base units as decimal or 0x-hex strings, like `value`. The call is
        simulated before it is signed and refused, naming the rule, if it would
        do more than the intent allows.
        A plain transfer shows in Pearl's feed as Sent funds; pass the
        `action_id` of the trade it belongs to (reported with
        feed-event) to keep it off the feed.
        """
        return await _dispatch(
            signer.send_via_safe,
            signer,
            chain=chain,
            address=target,
            value=value,
            data=data,
            intent=_for_token(grants, ctx, intent),
            request_id=request_id,
            replay_only=is_replay(_ctx_request(ctx), "safe_transaction", request_id),
            wait_for_receipt=wait_for_receipt,
            timeout=timeout,
            cards=cards,
            action_id=action_id,
        )

    @mcp.tool()
    async def send_transaction(  # pylint: disable=too-many-arguments
        chain: str,
        to: str,
        value: Amount = "0",
        data: str = "0x",
        *,
        intent: ToolIntent | None = None,
        ctx: Context | None = None,
        request_id: str | None = None,
        action_id: str | None = None,
        wait_for_receipt: bool = False,
        timeout: int = 60,
    ) -> dict:
        """Sign and broadcast a transaction from the agent EOA — the rarer path.

        `to` is the EOA's own recipient, not a call the safe makes, and the
        EOA's funds are for gas: to spend or act on-chain use safe_transaction.
        Returns, request_id, action_id and `intent` semantics are
        safe_transaction's; an EOA send never shows in Pearl's feed.
        """
        del action_id  # the EOA's sends make no card
        return await _dispatch(
            signer.send,
            signer,
            chain=chain,
            address=to,
            value=value,
            data=data,
            intent=_for_token(grants, ctx, intent),
            request_id=request_id,
            replay_only=is_replay(_ctx_request(ctx), "send_transaction", request_id),
            wait_for_receipt=wait_for_receipt,
            timeout=timeout,
        )

    @mcp.tool(annotations=READ_ONLY)
    async def preflight_transaction(
        chain: str,
        target: str,
        value: Amount = "0",
        data: str = "0x",
        *,
        via_safe: bool = True,
        intent: ToolIntent | None = None,
        ctx: Context | None = None,
    ) -> dict:
        """Ask whether a call would be permitted, before you build on it.

        Takes what safe_transaction takes (or send_transaction's, with
        via_safe=false) and answers {allowed}, plus the same `reason` the real
        call would have refused with. Nothing is signed, broadcast or paid for.
        `allowed` means your token, the guardrail and the intent gate permit
        these bytes at head — with the `intent` you give, as the real call
        would be checked; any `problems` name the gate's rules.
        """
        refused = _token_refusal(
            grants,
            ctx,
            "safe_transaction" if via_safe else "send_transaction",
            {"chain": chain, "value": value, "intent": intent},
        )
        if refused is not None:  # audited as the gate's own dry runs are
            activity.record(
                "checked",
                chain=chain,
                allowed=False,
                reason=refused,
                probed_target=target,
                probed_value=str(value),
                via_safe=via_safe,
            )
            return {"allowed": False, "reason": refused}
        reason, problems = await asyncio.to_thread(
            signer.check,
            chain,
            target,
            value=parse_amount(value),
            data=data,
            via_safe=via_safe,
            intent=_for_token(grants, ctx, intent),
        )
        if reason is None:
            return {"allowed": True}
        result: dict = {"allowed": False, "reason": reason}
        if problems:
            result["problems"] = problems
        return result

    @mcp.tool(annotations=READ_ONLY)
    async def simulate_transaction(  # pylint: disable=too-many-arguments
        chain: str,
        target: str,
        value: Amount = "0",
        data: str = "0x",
        *,
        via_safe: bool = True,
        intent: ToolIntent | None = None,
        ctx: Context | None = None,
    ) -> dict:
        """Simulate a call at head and say what it does to the safe's assets.

        Returns the asset diff — `native` and `tokens` deltas (each token with
        its `symbol`, display only; both count `prepaid`, any fall of the
        safe's prepaid mech balance), `recipients`
        (each with `contract`), `approvals`, ERC-721/1155 `positions`,
        `called` (the target plus every contract that emitted a log; one
        called without emitting is not listed), `revert`, `gas_used` — with
        `fits_intent` (null without an intent) and the `problems` the send
        would be refused for. Nothing is signed. via_safe=false simulates
        send_transaction's call from the EOA.
        """
        return await asyncio.to_thread(
            signer.simulate,
            chain,
            target,
            value=parse_amount(value),
            data=data,
            via_safe=via_safe,
            intent=_for_token(grants, ctx, intent),
        )

    @mcp.tool(annotations=READ_ONLY)
    async def chain_call(chain: str, to: str, data: str, block: str = "latest") -> dict:
        """Read a contract with eth_call: {result} or {reverted, reason}."""
        return await asyncio.to_thread(
            chain_read.chain_call, signer.w3(chain), to, data, block
        )

    @mcp.tool(annotations=READ_ONLY)
    async def get_abi(chain: str, address: str) -> dict:
        """Report what Connect can say about a contract's ABI, following EIP-1967.

        Only ABIs Connect ships: well-known contracts by address on the chains
        they are deployed to (`verified`, for the queried address alone; a
        proxy's implementation has its own `implementation_verified`) and the
        standard interfaces a contract answers to; no explorer lookup.
        """
        return await asyncio.to_thread(chain_read.get_abi, signer.w3(chain), address)

    @mcp.tool(annotations=READ_ONLY)
    async def decode_calldata(chain: str, data: str) -> dict:
        """Decode calldata against the signatures Connect ships.

        Returns {selector, signature, args}. A call it cannot decode carries
        `error` instead of `args` (an unknown selector, calldata that is not
        hex or is too large, arguments that do not fit or decode too large),
        with `signature` when one matched the selector. `chain` is accepted
        for symmetry with the other read tools; decoding needs no RPC.
        """
        return chain_read.decode_calldata(data)

    @mcp.tool(annotations=READ_ONLY)
    async def transaction_status(chain: str, tx_hash: str) -> dict:
        """Settlement of a transaction: mined / reverted / pending.

        A malformed hash or a failing RPC raises rather than reporting
        "pending": a hash that can never resolve must not be polled forever.
        """
        try:
            valid = len(bytes.fromhex(tx_hash.removeprefix("0x"))) == 32
        except ValueError:
            valid = False
        if not valid:
            raise ValueError("tx_hash must be a 0x-prefixed 32-byte hex string")

        def _run() -> dict:
            w3 = signer.w3(chain)
            try:
                receipt = w3.eth.get_transaction_receipt(HexBytes(tx_hash))
            except TransactionNotFound:
                return {"tx_hash": tx_hash, "status": "pending"}
            return mined_result(tx_hash, receipt)

        return await asyncio.to_thread(_run)

    @mcp.tool()
    async def sign_message(digest: str) -> dict:
        """Sign a raw 32-byte digest (0x-hex), unprefixed.

        The off-chain mech flow does not use this tool: it signs its own
        SafeMessage-wrapped request-id digest internally, through a
        server-only allowance that no MCP tool reaches.
        """
        try:
            raw = bytes.fromhex(digest.removeprefix("0x"))
        except ValueError as e:
            raise ValueError(f"digest must be a 0x-hex string: {e}") from e
        return {"signature": await asyncio.to_thread(signer.sign_digest, raw)}

    @mcp.tool()
    async def mech_request(  # pylint: disable=too-many-arguments
        prompt: str,
        tool: str,
        chain: str | None = None,
        *,
        legacy_on_chain: bool = False,
        priority_mech: str | None = None,
        auto_deposit: bool = True,
        timeout: float = 300,
        max_payment: Cap | None = None,
        request_id: str | None = None,
        request_context: dict | None = None,
        ctx: Context | None = None,
    ) -> dict:
        """Send a request to an Olas mech (AI service) and wait for its delivery.

        The safe pays, so `chain` defaults to a configured chain that has one.
        Off-chain by default: few mechs can serve that, so check
        `offchain_capable` with mech_tools first; legacy_on_chain=true goes
        through the marketplace instead.
        Off-chain the report also carries mech-client's `operator`,
        `delivery`, `payment` and `benchmarks`, decided before paying.
        Refused before paying if the mech's price exceeds max_payment
        (base units of the mech's payment asset, default 0.1 of that asset;
        mech_tools reports the asset as payment_token). An automatic top-up
        of the safe's prepaid balance (`auto_deposit`, on a mech's HTTP 402)
        deposits at most max_payment too, and draws on the same session
        budget as the price.
        On timeout the ids come back as `pending_request_ids` for mech_result.
        `request_id` is an id you invent before sending (not one of the
        `request_ids` that come back): repeating it never sends again — it
        resumes that request and returns its report marked `replayed`. Choose
        one whenever you would not want to pay twice to find out what
        happened; a request that failed after payment refuses replay and says
        so, since only you can decide to risk a second payment.
        `request_context` is an optional dict handed to the tool alongside the
        prompt. The trader sends `market_id`, `type`, `description`,
        `market_prob`, `market_close_at`, `market_liquidity_usd`, `amm_fee`
        and `market_spread`, dropping any it has no value for; each is
        optional and ignored by a tool that does not read it. It reaches the
        mech, and legacy_on_chain=true also publishes it to IPFS for good —
        put nothing private in it.
        """
        # mech-client manages its own event loops (asyncio.run + sync gql):
        # it must run in a worker thread, never on the server loop
        try:
            report = await asyncio.to_thread(
                mech.request,
                prompt,
                tool,
                chain=chain,
                legacy_on_chain=legacy_on_chain,
                priority_mech=priority_mech,
                auto_deposit=auto_deposit,
                timeout=timeout,
                max_payment=None if max_payment is None else parse_amount(max_payment),
                request_id=request_id,
                request_context=request_context,
                top_up_budget=_top_up_budget(grants, ctx),
            )
        except MechReplayRefused:
            raise  # nothing was sent: the request it names has, or will get, its card
        except (MechError, SignerError) as e:
            if tool != CHAT_TOOL:
                await asyncio.to_thread(
                    cards.offchain_request_failed, priority_mech, str(e)
                )
            raise
        # OCB's model turns are chat-mech calls, not a request the user made;
        # a replay already has its card
        if tool != CHAT_TOOL and not report.get("replayed"):
            await asyncio.to_thread(
                cards.offchain_request,
                report.get("chain") or chain,
                priority_mech,
                report,
            )
        return report

    @mcp.tool(annotations=READ_ONLY)
    async def mech_result(
        request_id: str, timeout: float = DEFAULT_RESULT_TIMEOUT
    ) -> dict:
        """Check whether a mech has since answered a request whose wait timed out.

        Poll the ids from `pending_request_ids`. Already paid for, so this
        resumes the watch and never resends. Returns {delivered, result}; a
        restart of this server clears what can be polled.
        """
        return await asyncio.to_thread(mech.result, request_id, timeout=timeout)

    @mcp.tool(annotations=READ_ONLY)
    async def mech_tools(
        chain: str | None = None,
        priority_mech: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict:
        """Discover Olas mechs and the tools they serve, for use with mech_request.

        Without priority_mech: a page of live mechs, most deliveries first
        (`total` says how many exist). With it: that mech's payment type,
        service id, tool names for mech_request's `tool`, and
        `offchain_capable` — false means only legacy_on_chain=true reaches it,
        and `offchain_note` says why. The report also carries mech-client's
        `operator`, `delivery`, `payment` and `benchmarks`.
        """
        # same as mech_request: the sync gql subgraph client refuses to run
        # on an already-running loop
        return await asyncio.to_thread(
            mech.tools,
            chain=chain,
            priority_mech=priority_mech,
            limit=limit,
            offset=offset,
        )

    if expose_mode:

        @mcp.tool(annotations=READ_ONLY)
        async def settings() -> dict:
            """Read the enforced settings in their canonical shape.

            "protected" is the guardrail state. Read-only: changes go through
            the operator's agent UI, never this surface.
            """
            return await asyncio.to_thread(lambda: settings_store.load().to_dict())

    # a parameter a tool does not take is refused by name, never dropped
    make_tools_strict(mcp, activity)
    return mcp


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
    token = _ctx_token(ctx)
    if token is None:
        return None

    def draw(amount: int) -> str | None:
        try:
            grants.draw_mech_top_up(token, amount)
        except GrantRefused as e:
            return e.message
        return None

    return draw


def _token_refusal(
    grants: GrantStore, ctx: Context | None, action: str, arguments: dict
) -> str | None:
    """Return the refusal the token's grant gives `action`, drawing on nothing.

    A dry run of the check the mount makes before the real call, so a
    preflight answers with the cap the send would be refused under. A call
    with no token never reached the mount, which authorizes every real call.
    """
    token = _ctx_token(ctx)
    if token is None:
        return None
    try:
        grants.authorize(token, action, arguments, draw=False)
    except GrantRefused as e:
        return e.message
    return None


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
    wait_for_receipt: bool,
    timeout: int,
    cards: FeedCards | None = None,
    action_id: str | None = None,
) -> dict:
    """Validate, run one signer method off the event loop, and settle it.

    The two send tools differ only in which signer method acts and what its
    address means (EOA recipient vs. the safe's call target); everything else —
    the value guard, the worker-thread offload, the settle — is shared here.
    With `cards` (the safe's sends), a plain transfer is carded in the feed.
    """
    try:
        amount = parse_amount(value)
    except (TypeError, ValueError) as e:
        raise ValueError(f"value must be a non-negative amount in wei: {e}") from e

    def _run() -> dict:
        tx_hash = method(
            chain,
            address,
            value=amount,
            data=data,
            request_id=request_id,
            intent=intent,
            replay_only=replay_only,
        )
        return settled(signer, chain, tx_hash, wait_for_receipt, timeout)

    if cards is None:
        return await asyncio.to_thread(_run)
    return await asyncio.to_thread(
        functools.partial(
            cards.track_transfer,
            chain,
            address,
            amount,
            data,
            action_id=action_id,
            send=_run,
        )
    )
