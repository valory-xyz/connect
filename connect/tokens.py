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

"""What tokens this agent knows on a chain, and what each is called.

The one home for the ERC-20 metadata reads, so the wallet answers, the feed
cards, the Agent Wallet figure and an intent's token keys (B18) read one
table one way. Below `signer.py`, which reads it too, so `wallet.py` may
import the signer.
"""

import logging
import typing as t

from web3 import Web3

from connect.chain_read import SYMBOL_SELECTOR, decode_symbol
from connect.chains import NATIVE_ERC20_FACES
from connect.config import AppConfig, NATIVE_ASSET

logger = logging.getLogger("agent")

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
]

# ERC-20s the bundled skills keep in the Agent Safe, which the service's fund
# requirements need not list; copied from the skills, which the server cannot import
SKILL_TOKENS: dict[str, tuple[str, ...]] = {
    "polygon": (
        "0xC011a7E12a19f7B1f670d46F03B03f3342E82DFB",  # pUSD
        "0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174",  # USDC.e
    ),
    "robinhood": (
        "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168",  # USDG
        "0x0Bd7D308f8E1639FAb988df18A8011f41EAcAD73",  # WETH
    ),
}

_decimals_cache: dict[tuple[str, str], int] = {}
_symbol_cache: dict[tuple[str, str], str] = {}


def erc20(w3: Web3, asset: str) -> t.Any:
    """Return the ERC-20 at `asset`, for its `balanceOf` and `decimals`."""
    return w3.eth.contract(address=Web3.to_checksum_address(asset), abi=ERC20_ABI)


def erc20_assets(config: AppConfig, chain: str) -> list[str]:
    """Return the service's and the skills' ERC-20s on `chain`, less the native face."""
    face = NATIVE_ERC20_FACES.get(chain)
    assets = {
        asset.lower()
        for role in config.fund_requirements.get(chain, {}).values()
        for asset in role
    }
    assets.update(asset.lower() for asset in SKILL_TOKENS.get(chain, ()))
    assets.update(_named(config, chain))
    return sorted(a for a in assets if a not in (NATIVE_ASSET.lower(), face))


def _named(config: AppConfig, chain: str) -> dict[str, str]:
    """Return the tokens the caller named on `chain`, address to symbol."""
    spec = config.chains.get(chain)
    return {a.lower(): s for s, a in (spec.tokens if spec else {}).items()}


def token_decimals(w3: Web3, asset: str, chain: str) -> int:
    """Return an ERC-20's decimals, read once per chain and token."""
    key = (chain, asset.lower())
    if key not in _decimals_cache:
        _decimals_cache[key] = int(erc20(w3, asset).functions.decimals().call())
    return _decimals_cache[key]


class SymbolUnreadable(ValueError):
    """A token answered no usable symbol(); names the token and chain."""


def token_symbol(w3: Web3, asset: str, chain: str) -> str:
    """Return an ERC-20's symbol, capped, read once per chain and token; or SymbolUnreadable."""
    key = (chain, asset.lower())
    if key not in _symbol_cache:
        raw = w3.eth.call(
            {"to": Web3.to_checksum_address(asset), "data": SYMBOL_SELECTOR}
        )
        symbol = decode_symbol(bytes(raw))
        if not symbol.strip():  # not cached: a bad read must not stick for the run
            raise SymbolUnreadable(f"the symbol() of {asset} on {chain}")
        _symbol_cache[key] = symbol
    return _symbol_cache[key]


class TokenEntry(t.TypedDict):
    """One known token, as `wallet_info` names it."""

    address: str
    decimals: int


def known_tokens(w3: Web3, config: AppConfig, chain: str) -> dict[str, TokenEntry]:
    """Return the chain's known ERC-20s by symbol; one it cannot name is left out.

    A symbol two known tokens answer to names neither, so nothing resolves it
    and nothing is listed under it: keeping one would make an intent's token
    key depend on which was read first. A symbol the chain's `tokens` table
    gives is the exception: it names that token, and a token whose own
    `symbol()` answers the same is not known by it.
    """
    by_symbol: dict[str, list[TokenEntry]] = {}
    named = _named(config, chain)
    for asset in erc20_assets(config, chain):
        try:
            # a token the caller named is known by that name, not by its symbol()
            symbol = named.get(asset) or token_symbol(w3, asset, chain)
            decimals = token_decimals(w3, asset, chain)
        except Exception:  # pylint: disable=broad-exception-caught
            # the RPC library's text may name the RPC URL and its key
            logger.warning("%s on %s has no readable symbol or decimals", asset, chain)
            logger.debug("token read on %s failed", chain, exc_info=True)
            continue
        entry = TokenEntry(address=asset.lower(), decimals=decimals)
        by_symbol.setdefault(symbol, []).append(entry)
    for symbol in set(named.values()) & set(by_symbol):
        # a name the caller gave is the caller's token, whatever else answers to it
        by_symbol[symbol] = [e for e in by_symbol[symbol] if e["address"] in named]
    for symbol, shared in by_symbol.items():
        if len(shared) > 1:
            _ambiguous(symbol, len(shared), chain)
    return {s: e[0] for s, e in by_symbol.items() if len(e) == 1}


def _ambiguous(symbol: str, count: int, chain: str) -> None:
    """Log a symbol that more than one known token on `chain` answers to."""
    logger.warning(
        "%s names %d known tokens on %s, so it names none", symbol, count, chain
    )


def token_by_symbol(w3: Web3, config: AppConfig, chain: str, symbol: str) -> str | None:
    """Return the known token on `chain` called `symbol`, in any case, or None (B18).

    The symbols come from the tokens' own `symbol()`, read once each per
    chain, so a chain whose tokens have all been read costs nothing here. A
    symbol two known tokens answer to resolves to neither: the caller is told
    it is unknown and names an address instead.
    """
    wanted = symbol.strip().casefold()
    matched = [
        entry["address"]
        for name, entry in known_tokens(w3, config, chain).items()
        if name.strip().casefold() == wanted
    ]
    if len(matched) != 1:
        if matched:  # two symbols differing only in case: neither is meant
            _ambiguous(symbol, len(matched), chain)
        return None
    return matched[0]
