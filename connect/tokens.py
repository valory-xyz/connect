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
from connect.chains import NATIVE_ERC20_FACES, chain_info
from connect.config import AppConfig, NATIVE_ASSET

logger = logging.getLogger("agent")

# the key an intent names the native coin by (`connect.simulate.NATIVE`)
NATIVE_KEY = "native"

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


class WellKnownToken(t.NamedTuple):
    """One token of `WELL_KNOWN_TOKENS`, under the symbol an agent names it by."""

    address: str
    name: str
    decimals: int


# Well-known ERC-20s by the symbol an agent names them by, per chain: the
# wrapped native coin, the main stablecoins and OLAS, plus a chain's own common
# tokens (GNO and sDAI on Gnosis). Read to resolve an
# intent's symbol (`token_by_symbol`), where a symbol here comes before any
# token's own symbol(), and to tell OCB what a token is called
# (`known_token_table`); they are not listed by `wallet_info` nor valued. The
# symbol is the table's, because a token's own symbol() is not unique: on Polygon
# both USDC contracts answer "USDC" (so a skill's USDC.e would otherwise take
# the symbol), and USDT answers "USDT0". The full name is ours too, and tells
# two tokens of one chain apart: on Optimism both USDC contracts answer "USD
# Coin". OLAS is the address olas.network publishes for each chain
# (olas.network/olas-token).
WELL_KNOWN_TOKENS: dict[str, dict[str, WellKnownToken]] = {
    "arbitrum": {
        "WETH": WellKnownToken(
            "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1", "Wrapped Ether", 18
        ),
        "USDC": WellKnownToken(
            "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", "USD Coin", 6
        ),
        "OLAS": WellKnownToken(
            "0x064F8B858C2A603e1b106a2039f5446D32dc81c1", "Autonolas", 18
        ),
    },
    "base": {
        "WETH": WellKnownToken(
            "0x4200000000000000000000000000000000000006", "Wrapped Ether", 18
        ),
        "USDC": WellKnownToken(
            "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "USD Coin", 6
        ),
        "OLAS": WellKnownToken(
            "0x54330d28ca3357F294334BDC454a032e7f353416", "Autonolas", 18
        ),
    },
    "celo": {
        # Celo's native coin is its own ERC-20, so its wrapped asset is WETH
        "WETH": WellKnownToken(
            "0xD221812de1BD094f35587EE8E174B07B6167D9Af", "Wrapped Ether", 18
        ),
        "USDC": WellKnownToken(
            "0xcebA9300f2b948710d2653dD7B07f33A8B32118C", "USD Coin", 6
        ),
        "OLAS": WellKnownToken(
            "0xaCFfAe8e57Ec6E394Eb1b41939A8CF7892DbDc51", "Autonolas", 18
        ),
    },
    "ethereum": {
        "WETH": WellKnownToken(
            "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", "Wrapped Ether", 18
        ),
        "USDC": WellKnownToken(
            "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USD Coin", 6
        ),
        "USDG": WellKnownToken(
            "0xe343167631d89B6Ffc58B88d6b7fB0228795491D", "Global Dollar", 6
        ),
        "OLAS": WellKnownToken(
            "0x0001A500A6B18995B03f44bb040A5fFc28E45CB0", "Autonolas", 18
        ),
    },
    "gnosis": {
        "WXDAI": WellKnownToken(
            "0xe91D153E0b41518A2Ce8Dd3D7944Fa863463a97d", "Wrapped xDAI", 18
        ),
        "USDC": WellKnownToken(
            "0xDDAfbb505ad214D7b80b1f830fcCc89B60fb7A83", "USD//C on xDai", 6
        ),
        "USDC.e": WellKnownToken(
            "0x2a22f9c3b484c3629090FeED35F17Ff8F88f76F0", "Gnosis xDAI Bridged USDC", 6
        ),
        "sDAI": WellKnownToken(
            "0xaf204776c7245bF4147c2612BF6e5972Ee483701", "Savings xDAI", 18
        ),
        "GNO": WellKnownToken(
            "0x9C58BAcC331c9aa871AFD802DB6379a98e80CEdb", "Gnosis", 18
        ),
        "WETH": WellKnownToken(
            "0x6A023CCd1ff6F2045C3309768eAd9E68F978f6e1", "Wrapped Ether", 18
        ),
        "OLAS": WellKnownToken(
            "0xcE11e14225575945b8E6Dc0D4F2dD4C570f79d9f", "Autonolas", 18
        ),
    },
    "mode": {
        "WETH": WellKnownToken(
            "0x4200000000000000000000000000000000000006", "Wrapped Ether", 18
        ),
        "USDC": WellKnownToken(
            "0xd988097fb8612cc24eeC14542bC03424c656005f", "Mode Bridged USDC", 6
        ),
        "OLAS": WellKnownToken(
            "0xcfD1D50ce23C46D3Cf6407487B2F8934e96DC8f9", "Autonolas", 18
        ),
    },
    "optimism": {
        "WETH": WellKnownToken(
            "0x4200000000000000000000000000000000000006", "Wrapped Ether", 18
        ),
        "USDC": WellKnownToken(
            "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", "USD Coin", 6
        ),
        "USDC.e": WellKnownToken(
            "0x7F5c764cBc14f9669B88837ca1490cCa17c31607", "Optimism Bridged USDC", 6
        ),
        "OLAS": WellKnownToken(
            "0xFC2E6e6BCbd49ccf3A5f029c79984372DcBFE527", "Autonolas", 18
        ),
    },
    "polygon": {
        "WPOL": WellKnownToken(
            "0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270", "Wrapped POL", 18
        ),
        "USDC": WellKnownToken(
            "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", "USD Coin", 6
        ),
        "USDC.e": WellKnownToken(
            "0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174", "Polygon Bridged USDC", 6
        ),
        "USDT": WellKnownToken(
            "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", "USDT0", 6
        ),
        "WETH": WellKnownToken(
            "0x7ceB23fD6bC0adD59E62ac25578270cFf1b9f619", "Wrapped Ether", 18
        ),
        "OLAS": WellKnownToken(
            "0xFEF5d947472e72Efbb2E388c730B7428406F2F95", "Autonolas", 18
        ),
    },
    "robinhood": {
        "WETH": WellKnownToken(
            "0x0Bd7D308f8E1639FAb988df18A8011f41EAcAD73", "Wrapped Ether", 18
        ),
        "USDG": WellKnownToken(
            "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168", "Global Dollar", 6
        ),
        "OLAS": WellKnownToken(
            "0x092963938deBD8013a2e545b3549f8A5ec0D2286", "Autonolas", 18
        ),
    },
}

# the well-known tokens above that are USD stablecoins, with their decimals:
# an amount of one reads as dollars without a chain read
USD_STABLECOIN_DECIMALS: dict[str, int] = {"USDC": 6, "USDC.e": 6, "USDG": 6, "USDT": 6}
# the chains whose native coin is USD-pegged, with its decimals: Gnosis's
# xDAI is bridged DAI
USD_NATIVE_DECIMALS: dict[str, int] = {"gnosis": 18}


def usd_stablecoin_decimals(chain: str, asset: str) -> int | None:
    """Return the decimals of `asset` on `chain` if it is a USD stablecoin Connect knows.

    `asset` is a token address, or NATIVE_KEY for the chain's native coin.
    """
    if asset == NATIVE_KEY:
        return USD_NATIVE_DECIMALS.get(chain)
    for symbol, token in WELL_KNOWN_TOKENS.get(chain, {}).items():
        if token.address.lower() == asset.lower():
            return USD_STABLECOIN_DECIMALS.get(symbol)
    return None


class KnownToken(t.TypedDict):
    """One well-known token, as `GET /wallet` describes it."""

    symbol: str
    name: str
    decimals: int
    usd_stable: bool  # an amount of it may be shown in dollars, at $1


def known_token_table(chain: str) -> dict[str, KnownToken]:
    """Return the chain's well-known tokens by lowercase address; {} where it has none.

    Fixed data, read from no chain. The chain name is read in any case, as
    `chain_info` reads it.
    """
    return {
        token.address.lower(): KnownToken(
            symbol=symbol,
            name=token.name,
            decimals=token.decimals,
            usd_stable=symbol in USD_STABLECOIN_DECIMALS,
        )
        for symbol, token in WELL_KNOWN_TOKENS.get(chain.lower(), {}).items()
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
    return sorted(a for a in assets if a not in (NATIVE_ASSET.lower(), face))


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
    key depend on which was read first.
    """
    by_symbol: dict[str, list[TokenEntry]] = {}
    for asset in erc20_assets(config, chain):
        try:
            symbol = token_symbol(w3, asset, chain)
            decimals = token_decimals(w3, asset, chain)
        except Exception:  # pylint: disable=broad-exception-caught
            # the RPC library's text may name the RPC URL and its key
            logger.warning("%s on %s has no readable symbol or decimals", asset, chain)
            logger.debug("token read on %s failed", chain, exc_info=True)
            continue
        entry = TokenEntry(address=asset.lower(), decimals=decimals)
        by_symbol.setdefault(symbol, []).append(entry)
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
    """Return the token on `chain` called `symbol`, in any case, or None (B18).

    A name in `WELL_KNOWN_TOKENS` resolves to the table's address, so an agent
    can name a chain's common tokens without the service listing them, and a
    name means the same token whatever else answers to it.

    Otherwise the symbols come from the known tokens' own `symbol()`, read
    once each per chain, so a chain whose tokens have all been read costs
    nothing here. A symbol two known tokens answer to resolves to neither: the
    caller is told it is unknown and names an address instead.

    A symbol no known token answers to that is the chain's native coin
    (`ETH`, `POL`, `xDAI`, ...) is the native coin, as `wallet_info`'s
    `native_symbol` names it: `NATIVE_KEY` is returned.
    """
    wanted = symbol.strip().casefold()
    if (listed := _well_known(chain, wanted)) is not None:
        return listed
    matched = [
        entry["address"]
        for name, entry in known_tokens(w3, config, chain).items()
        if name.strip().casefold() == wanted
    ]
    if len(matched) != 1:
        if matched:  # two symbols differing only in case: neither is meant
            _ambiguous(symbol, len(matched), chain)
            return None
        if _answered(w3, config, chain, wanted):  # shared, so known_tokens left it out
            return None
        info = chain_info(chain)
        native = info["native_symbol"] if info else None
        return NATIVE_KEY if native and native.casefold() == wanted else None
    return matched[0]


def _answered(w3: Web3, config: AppConfig, chain: str, wanted: str) -> bool:
    """Return whether any known token's own symbol() is `wanted` (casefolded)."""
    for asset in erc20_assets(config, chain):
        try:
            symbol = token_symbol(w3, asset, chain)
        except Exception:  # pylint: disable=broad-exception-caught
            # unreadable: it answers to nothing, as known_tokens reads it
            logger.debug("no symbol for %s on %s", asset, chain, exc_info=True)
            symbol = ""
        if symbol.strip().casefold() == wanted:
            return True
    return False


def _well_known(chain: str, wanted: str) -> str | None:
    """Return the well-known token called `wanted` (casefolded) on `chain`, or None.

    The chain name is read in any case, as `chain_info` reads it.
    """
    for symbol, token in WELL_KNOWN_TOKENS.get(chain.lower(), {}).items():
        if symbol.casefold() == wanted:
            return token.address.lower()
    return None
