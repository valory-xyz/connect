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

"""Balance queries shared by /funds-status, /wallet and the MCP wallet_info tool.

Also the agent top-up rule (README, "Agent top-up").
"""

import logging
import typing as t
from collections.abc import Collection
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from decimal import Decimal

from eth_abi import encode as abi_encode
from web3 import Web3

from connect.chain_read import MULTICALL3, selector_bytes
from connect.chains import chain_info
from connect.config import AppConfig, ChainConfig, FundRequirement, NATIVE_ASSET
from connect.signer import Signer

# the token metadata this module shares with the signer (`connect/tokens.py`),
# re-exported so `wallet.token_symbol` and the rest still resolve
from connect.tokens import (  # noqa: F401  pylint: disable=unused-import
    ERC20_ABI,
    KnownToken,
    SKILL_TOKENS,
    SymbolUnreadable,
    TokenEntry,
    erc20,
    erc20_assets,
    known_token_table,
    known_tokens,
    token_by_symbol,
    token_decimals,
    token_symbol,
)

logger = logging.getLogger("agent")
# what a failed balance read reports; the RPC library's text goes to the log
BALANCE_READ_FAILED = "balance read failed (the cause is in Connect's log)"

SAFE_NONCE_ABI = [
    {
        "name": "nonce",
        "type": "function",
        "stateMutability": "view",
        "inputs": [],
        "outputs": [{"name": "", "type": "uint256"}],
    }
]
BALANCE_OF_SELECTOR = selector_bytes("balanceOf(address)")
UI_MULTIPLIER_SELECTOR = selector_bytes("uiMultiplier()")
# a native coin's decimals on every chain Connect runs on
NATIVE_DECIMALS = 18
# a Stock Token's uiMultiplier() scale; a test pins it to the stocktokens skill's
UI_MULTIPLIER_SCALE = 10**18
MULTICALL3_ABI = [
    {
        "name": "aggregate3",
        "type": "function",
        "stateMutability": "payable",
        "inputs": [
            {
                "name": "calls",
                "type": "tuple[]",
                "components": [
                    {"name": "target", "type": "address"},
                    {"name": "allowFailure", "type": "bool"},
                    {"name": "callData", "type": "bytes"},
                ],
            }
        ],
        "outputs": [
            {
                "name": "returnData",
                "type": "tuple[]",
                "components": [
                    {"name": "success", "type": "bool"},
                    {"name": "returnData", "type": "bytes"},
                ],
            }
        ],
    }
]


def scaled(amount: int, decimals: int) -> Decimal:
    """Return base units as whole tokens."""
    return Decimal(amount).scaleb(-decimals)


def asset_balance(w3: Web3, asset: str, address: str, chain: str) -> tuple[int, int]:
    """Return (balance, decimals) for a native or ERC-20 asset."""
    address = Web3.to_checksum_address(address)
    if asset.lower() == NATIVE_ASSET:
        return w3.eth.get_balance(address), NATIVE_DECIMALS
    decimals = token_decimals(w3, asset, chain)
    return erc20(w3, asset).functions.balanceOf(address).call(), decimals


def _uint_calls(w3: Web3, tokens: t.Sequence[str], data: bytes) -> dict[str, int]:
    """Make one uint256 call on each token in one Multicall3 read; failed reads left out."""
    calls = [(Web3.to_checksum_address(token), True, data) for token in tokens]
    multicall = w3.eth.contract(
        address=Web3.to_checksum_address(MULTICALL3), abi=MULTICALL3_ABI
    )
    answers = multicall.functions.aggregate3(calls).call()
    return {
        token: int.from_bytes(bytes(answer)[:32], "big")
        for token, (ok, answer) in zip(tokens, answers)
        if ok and len(answer) >= 32
    }


def token_balances(w3: Web3, tokens: t.Sequence[str], holder: str) -> dict[str, int]:
    """Return `holder`'s balance of each token, failed reads left out."""
    holder_word = abi_encode(["address"], [Web3.to_checksum_address(holder)])
    return _uint_calls(w3, tokens, BALANCE_OF_SELECTOR + holder_word)


def ui_multipliers(w3: Web3, tokens: t.Sequence[str]) -> dict[str, int]:
    """Return each token's `uiMultiplier()` (UI_MULTIPLIER_SCALE); failures left out."""
    return _uint_calls(w3, tokens, UI_MULTIPLIER_SELECTOR)


def agent_safe_nonce(config: AppConfig, signer: Signer) -> int:
    """Return how many transactions the Agent Safe executed, over every chain carrying it."""
    return sum(
        safe_nonce(signer.w3(chain), chain_config.safe_address)
        for chain, chain_config in config.chains.items()
        if chain_config.safe_address
    )


def safe_nonce(w3: Web3, safe: str) -> int:
    """Return the safe's nonce: how many transactions it has executed."""
    contract = w3.eth.contract(
        address=Web3.to_checksum_address(safe), abi=SAFE_NONCE_ABI
    )
    return int(contract.functions.nonce().call())


class BalanceUnreadable(Exception):
    """A balance `wallet_info` must report could not be read (`BALANCE_READ_FAILED`)."""


def _held(
    w3: Web3, config: AppConfig, chain: str, safe: str | None
) -> tuple[dict[str, TokenEntry], dict[str, str]]:
    """Return the safe's known tokens and its balance of each, in base units.

    A token the balance read did not answer for is left out of both, so a
    known token always carries a balance and the two key sets agree. With no
    safe on the chain there is no holder, so neither has an entry, and a chain
    with no known token is not read for one. A chain with no Multicall3
    reports no known token rather than failing the call: only the native
    balances, which every chain answers, are an error when they cannot be
    read.
    """
    if not safe:
        return {}, {}
    tokens = known_tokens(w3, config, chain)
    if not tokens:  # no Multicall3 read for a chain with no known token
        return {}, {}
    try:
        held = token_balances(w3, [e["address"] for e in tokens.values()], safe)
    except Exception:  # pylint: disable=broad-exception-caught
        # the RPC library's text may name the RPC URL and its key
        logger.warning("token balance read on %s failed", chain)
        logger.debug("token balance read on %s failed", chain, exc_info=True)
        return {}, {}
    return (
        {s: e for s, e in tokens.items() if e["address"] in held},
        {s: str(held[e["address"]]) for s, e in tokens.items() if e["address"] in held},
    )


def _chain_answer(  # pylint: disable=too-many-arguments
    config: AppConfig,
    signer: Signer,
    chain: str,
    chain_config: ChainConfig,
    *,
    extras: bool,
) -> dict:
    """Return one chain's entry of the `wallet_info` answer (B24).

    `extras` is `extra_response_fields` (S5): with it, Connect's own verdict
    for this chain and what it offers sit beside the reference's keys.
    """
    safe = chain_config.safe_address
    try:
        w3 = signer.w3(chain)
        tokens, held = _held(w3, config, chain, safe)
        balances: dict[str, str | None] = {
            "native": (
                str(w3.eth.get_balance(Web3.to_checksum_address(safe)))
                if safe
                else None
            ),
            "eoa_native": str(
                w3.eth.get_balance(Web3.to_checksum_address(signer.address))
            ),
        }
    except Exception as e:  # pylint: disable=broad-exception-caught
        # the RPC library's text may name the RPC URL and its key
        logger.warning("balance read on %s failed", chain, exc_info=True)
        raise BalanceUnreadable(BALANCE_READ_FAILED) from e
    balances.update(held)
    # the caller's own table first, as `wallet_overview` reads it (T1)
    info = chain_config.info or chain_info(chain)
    entry = {
        "safe": safe,
        "balances": balances,
        "tokens": tokens,
        "native_symbol": info["native_symbol"] if info else None,
        "rpc": chain_config.published_rpc_url or chain_config.rpc_url,
        "chain_id": info["chain_id"] if info else None,
    }
    if not extras:
        return entry
    reason = _not_actionable_because(safe, balances["eoa_native"])
    entry["actionable"] = reason is None
    if reason is not None:
        entry["not_actionable_because"] = reason
    if info is not None:
        # whether a mech marketplace (or the facilitator) is there, so "none
        # here" is known before a request
        entry["marketplace"] = info["marketplace"]
        entry["facilitator"] = info["facilitator"]
    return entry


def tool_overview(config: AppConfig, signer: Signer, *, extras: bool = True) -> dict:
    """Return what the `wallet_info` tool answers: the reference's keys (B24).

    `wallet_overview` is Pearl's, for `GET /wallet` and `/funds-status`, whose
    shape is Connect's own throughout; this answer carries the reference's
    keys, and Connect's own per-chain ones beside them only while `extras`
    (`extra_response_fields`, S5) is on, so the bench compares it as a whole.
    A balance it cannot read is an error rather than a reported one, as the
    reference reads it, so no caller mistakes an unreadable chain for an empty
    one.
    """
    # one round trip's latency, not one per chain; the answers keep the
    # configured order, and the first unreadable chain in that order raises
    with ThreadPoolExecutor(
        max_workers=max(len(config.chains), 1), thread_name_prefix="wallet-read"
    ) as pool:
        futures = {
            chain: pool.submit(
                _chain_answer, config, signer, chain, chain_config, extras=extras
            )
            for chain, chain_config in config.chains.items()
        }
        chains = {chain: future.result() for chain, future in futures.items()}
    return {
        "eoa": signer.address,
        "chains": chains,
        "actionable_chains": [
            chain
            for chain, chain_config in config.chains.items()
            if _not_actionable_because(
                chain_config.safe_address, chains[chain]["balances"]["eoa_native"]
            )
            is None
        ],
    }


@dataclass(frozen=True)
class AgentTopUp:
    """One chain's top-up: what the agent EOA is short, and what the safe sends."""

    need: int  # wei up to the agent's topup; 0 unless it is under its threshold
    move: int  # as much of `need` as the safe holds


def deficit(requirement: FundRequirement, balance: int) -> int:
    """Return what funds-manager asks for: up to `topup` once under `threshold`."""
    if balance >= requirement["threshold"]:
        return 0
    return max(0, requirement["topup"] - balance)


def plan_agent_topup(
    agent: FundRequirement, agent_balance: int, safe_balance: int
) -> AgentTopUp:
    """Apply the top-up rule to one chain's native balances."""
    need = deficit(agent, agent_balance)
    return AgentTopUp(need=need, move=min(need, safe_balance))


def agent_topup(config: AppConfig, signer: Signer) -> dict[str, AgentTopUp]:
    """Plan the top-up on every chain it applies to (README, "Agent top-up").

    A chain whose balances cannot be read is logged and left out.
    """
    plans: dict[str, AgentTopUp] = {}
    for chain, requirements in config.fund_requirements.items():
        chain_config = config.chains.get(chain)
        agent = requirements.get("agent", {}).get(NATIVE_ASSET)
        if chain_config is None or not chain_config.safe_address or agent is None:
            continue
        try:
            w3 = signer.w3(chain)
            agent_balance = w3.eth.get_balance(Web3.to_checksum_address(signer.address))
            safe_balance = w3.eth.get_balance(
                Web3.to_checksum_address(chain_config.safe_address)
            )
        except Exception:  # pylint: disable=broad-exception-caught
            logger.warning(
                "agent top-up: could not read native balances on %s",
                chain,
                exc_info=True,
            )
            continue
        plans[chain] = plan_agent_topup(agent, agent_balance, safe_balance)
    return plans


class _NativeEntry(t.NamedTuple):
    """One role's native line in a chain's report."""

    address: str
    asset: str
    balance: int
    requirement: FundRequirement


def funds_status(config: AppConfig, signer: Signer, topped_up: Collection[str]) -> dict:
    """SDK-shape funding report: {chain: {address: {asset: {balance, deficit, decimals}}}}.

    Every deficit is `deficit()`, except the native ones on a chain in
    `topped_up` (its last agent top-up succeeded): README, "Agent top-up".
    """
    report: dict = {}
    for chain, requirements in config.fund_requirements.items():
        if chain not in config.chains:
            continue
        w3 = signer.w3(chain)
        native: dict[str, _NativeEntry] = {}
        for role, assets in requirements.items():
            if role == "agent":
                address: str | None = signer.address
            else:  # "safe" — the only other role _parse_fund_requirements admits
                address = config.chains[chain].safe_address
            if not address:  # no safe configured on this chain
                continue
            for asset, requirement in assets.items():
                balance, decimals = asset_balance(w3, asset, address, chain)
                report.setdefault(chain, {}).setdefault(address, {})[asset] = {
                    "balance": str(balance),
                    "deficit": str(deficit(requirement, balance)),
                    "decimals": decimals,
                }
                if asset.lower() == NATIVE_ASSET:
                    native[role] = _NativeEntry(address, asset, balance, requirement)
        if chain in topped_up and "agent" in native and "safe" in native:
            _report_after_topup(report[chain], native["agent"], native["safe"])
    return report


def _report_after_topup(
    chain_report: dict, agent: _NativeEntry, safe: _NativeEntry
) -> None:
    """Report the native deficits as they stand after the top-up; in place."""
    plan = plan_agent_topup(agent.requirement, agent.balance, safe.balance)
    if plan.need == 0:
        return
    chain_report[agent.address][agent.asset]["deficit"] = "0"
    # negative when the safe is short, so the shortfall joins its deficit
    remaining = safe.balance - plan.need
    chain_report[safe.address][safe.asset]["deficit"] = str(
        deficit(safe.requirement, remaining)
    )


def _not_actionable_because(safe: str | None, eoa_native: str | None) -> str | None:
    """Why this chain is not one to act on, or None if it is.

    `eoa_native` is the agent EOA's native balance in base units, None where
    it could not be read.
    """
    # first: config, so it holds even when the RPC below never answered
    if not safe:
        return "not deployed here: no service safe"
    if eoa_native is None:
        return f"balances unreadable: {BALANCE_READ_FAILED}"
    if int(eoa_native) == 0:
        return "not funded here: agent EOA has no gas"
    return None


def wallet_overview(
    config: AppConfig, signer: Signer, *, only: str | None = None
) -> dict:
    """Agent addresses and, per chain, whether it can actually be acted on.

    The launcher sets an RPC per supported chain but safes come from the
    operator's list, so a one-chain agent sees many chains. `actionable_chains`
    states the verdict rather than leaving it to be inferred.

    The chains are read at once (one worker per chain, as `tool_overview`
    reads them) and answered in the configured order. `only` names the one
    chain to answer (the skills' `connect()` needs a single chain's RPC and
    safe), so no other chain is read; a chain not configured answers none.
    """
    wanted = {
        chain: chain_config
        for chain, chain_config in config.chains.items()
        if only is None or chain == only.lower()
    }
    with ThreadPoolExecutor(
        max_workers=max(len(wanted), 1), thread_name_prefix="wallet-overview"
    ) as pool:
        futures = {
            chain: pool.submit(_overview_entry, signer, chain, chain_config)
            for chain, chain_config in wanted.items()
        }
        chains = {chain: future.result() for chain, future in futures.items()}
    actionable = [chain for chain, entry in chains.items() if entry["actionable"]]
    return {
        "agent_eoa": signer.address,
        "actionable_chains": actionable,
        "chains": chains,
    }


def _overview_entry(signer: Signer, chain: str, chain_config: ChainConfig) -> dict:
    """Return one chain's `wallet_overview` entry; a failed read is reported in it."""
    safe = chain_config.safe_address
    try:
        w3 = signer.w3(chain)
        balances = {
            "agent_eoa": str(
                w3.eth.get_balance(Web3.to_checksum_address(signer.address))
            )
        }
        if safe:
            balances["safe"] = str(w3.eth.get_balance(Web3.to_checksum_address(safe)))
    except Exception:  # pylint: disable=broad-exception-caught
        # the RPC library's text may name the RPC URL and its key
        logger.warning("balance read on %s failed", chain, exc_info=True)
        balances = {"error": BALANCE_READ_FAILED}
    reason = _not_actionable_because(
        safe, None if "error" in balances else balances.get("agent_eoa")
    )
    entry: dict = {
        # the url the agent is given, which is the one Connect dials
        # unless the caller published another (`connect.testing`, T13)
        "rpc": chain_config.published_rpc_url or chain_config.rpc_url,
        "safe": safe,
        "balances": balances,
        "actionable": reason is None,
        # what OCB names this chain's tokens by in its approval prompt
        "known_tokens": known_token_table(chain),
    }
    if reason is not None:
        entry["not_actionable_because"] = reason
    # the caller's own table first, so a chain the shipped one does not
    # hold is still reported in full (`connect.testing`, T1)
    info = chain_config.info or chain_info(chain)
    if info is not None:
        # chain id, native symbol, and whether a mech marketplace (or the
        # facilitator) is there, so "none here" is known before a request
        entry.update(info)
    return entry
