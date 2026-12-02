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
from dataclasses import dataclass
from decimal import Decimal

from eth_abi import encode as abi_encode
from web3 import Web3
from web3.exceptions import BadFunctionCallOutput

from connect.chain_read import (
    MAX_SYMBOL_CHARS,
    MULTICALL3,
    SYMBOL_SELECTOR,
    decode_symbol,
    selector_bytes,
)
from connect.chains import chain_info
from connect.config import AppConfig, FundRequirement, NATIVE_ASSET
from connect.signer import Signer

logger = logging.getLogger("agent")
# what a failed balance read reports; the RPC library's text goes to the log
BALANCE_READ_FAILED = "balance read failed (the cause is in Connect's log)"

ERC20_ABI = [
    {
        "name": "balanceOf",
        "type": "function",
        "stateMutability": "view",
        "inputs": [{"name": "account", "type": "address"}],
        "outputs": [{"name": "", "type": "uint256"}],
    },
    {
        "name": "decimals",
        "type": "function",
        "stateMutability": "view",
        "inputs": [],
        "outputs": [{"name": "", "type": "uint8"}],
    },
    {
        "name": "symbol",
        "type": "function",
        "stateMutability": "view",
        "inputs": [],
        "outputs": [{"name": "", "type": "string"}],
    },
]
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

_decimals_cache: dict[tuple[str, str], int] = {}
_symbol_cache: dict[tuple[str, str], str] = {}


def _token(w3: Web3, asset: str) -> t.Any:
    return w3.eth.contract(address=Web3.to_checksum_address(asset), abi=ERC20_ABI)


def scaled(amount: int, decimals: int) -> Decimal:
    """Return base units as whole tokens."""
    return Decimal(amount).scaleb(-decimals)


def token_decimals(w3: Web3, asset: str, chain: str) -> int:
    """Return an ERC-20's decimals, read once per chain and token."""
    key = (chain, asset.lower())
    if key not in _decimals_cache:
        _decimals_cache[key] = int(_token(w3, asset).functions.decimals().call())
    return _decimals_cache[key]


class SymbolUnreadable(ValueError):
    """A token answered no usable symbol(); names the token and chain."""


def token_symbol(w3: Web3, asset: str, chain: str) -> str:
    """Return an ERC-20's symbol, capped, read once per chain and token.

    :raises SymbolUnreadable: when it answers none
    """
    key = (chain, asset.lower())
    if key not in _symbol_cache:
        try:
            symbol = str(_token(w3, asset).functions.symbol().call())
        except BadFunctionCallOutput:  # not an ABI string: bytes32, as MKR answers
            raw = w3.eth.call(
                {"to": Web3.to_checksum_address(asset), "data": SYMBOL_SELECTOR}
            )
            symbol = decode_symbol(bytes(raw))
        if not symbol.strip():  # not cached: a bad read must not stick for the run
            raise SymbolUnreadable(f"the symbol() of {asset} on {chain}")
        _symbol_cache[key] = symbol[:MAX_SYMBOL_CHARS]
    return _symbol_cache[key]


def asset_balance(w3: Web3, asset: str, address: str, chain: str) -> tuple[int, int]:
    """Return (balance, decimals) for a native or ERC-20 asset."""
    address = Web3.to_checksum_address(address)
    if asset.lower() == NATIVE_ASSET:
        return w3.eth.get_balance(address), NATIVE_DECIMALS
    decimals = token_decimals(w3, asset, chain)
    return _token(w3, asset).functions.balanceOf(address).call(), decimals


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
    """Return each Stock Token's `uiMultiplier()`, 1e18-scaled; failed reads left out."""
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


def _not_actionable_because(safe: str | None, balances: dict) -> str | None:
    """Why this chain is not one to act on, or None if it is."""
    # first: config, so it holds even when the RPC below never answered
    if not safe:
        return "not deployed here: no service safe"
    if "error" in balances:
        return f"balances unreadable: {balances['error']}"
    if int(balances.get("agent_eoa", "0")) == 0:
        return "not funded here: agent EOA has no gas"
    return None


def wallet_overview(config: AppConfig, signer: Signer) -> dict:
    """Agent addresses and, per chain, whether it can actually be acted on.

    The launcher sets an RPC per supported chain but safes come from the
    operator's list, so a one-chain agent sees many chains. `actionable_chains`
    states the verdict rather than leaving it to be inferred.
    """
    chains: dict = {}
    for chain, chain_config in config.chains.items():
        safe = chain_config.safe_address
        try:
            w3 = signer.w3(chain)
            balances = {
                "agent_eoa": str(
                    w3.eth.get_balance(Web3.to_checksum_address(signer.address))
                )
            }
            if safe:
                balances["safe"] = str(
                    w3.eth.get_balance(Web3.to_checksum_address(safe))
                )
        except Exception:  # pylint: disable=broad-exception-caught
            # the RPC library's text may name the RPC URL and its key
            logger.warning("balance read on %s failed", chain, exc_info=True)
            balances = {"error": BALANCE_READ_FAILED}
        reason = _not_actionable_because(safe, balances)
        entry: dict = {
            "rpc": chain_config.rpc_url,
            "safe": safe,
            "balances": balances,
            "actionable": reason is None,
        }
        if reason is not None:
            entry["not_actionable_because"] = reason
        info = chain_info(chain)
        if info is not None:
            # chain id, native symbol, and whether a mech marketplace (or the
            # facilitator) is there, so "none here" is known before a request
            entry.update(info)
        chains[chain] = entry
    actionable = [chain for chain, entry in chains.items() if entry["actionable"]]
    return {
        "agent_eoa": signer.address,
        "actionable_chains": actionable,
        "chains": chains,
    }
