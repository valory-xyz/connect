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

"""The Agent Wallet figure: the USD value of the Agent Safe and the Agent Signer."""

import logging
import threading
import time
import typing as t
from collections import Counter
from decimal import Decimal

import httpx
from web3 import Web3

from connect import wallet
from connect.activity import Metric
from connect.chains import NATIVE_ERC20_FACES, chain_info
from connect.config import AppConfig, NATIVE_ASSET
from connect.feed import LifetimeCount
from connect.signer import Signer
from connect.signer_errors import cause_of, logged_cause

logger = logging.getLogger("agent")

STABLE_SYMBOLS = frozenset({"USDC", "USDC.E", "USDCE", "PUSD", "USDG", "XDAI", "WXDAI"})
COINGECKO_IDS = {
    "POL": "polygon-ecosystem-token",
    "ETH": "ethereum",
    "WETH": "ethereum",
    "CELO": "celo",
}
COINGECKO_URL = "https://api.coingecko.com/api/v3/simple/price"
ROBINHOOD_CHAIN = "robinhood"
ROBINHOOD_ASSETS_URL = "https://api.robinhood.com/rhj/assets"
ROBINHOOD_PRICES_URL = "https://api.robinhood.com/rhj/prices/{symbol}"
# ERC-20s the bundled skills keep in the Agent Safe, which the service's fund
# requirements need not list; copied from the skills, which the server cannot import
SKILL_TOKENS: dict[str, tuple[str, ...]] = {
    "polygon": (
        "0xC011a7E12a19f7B1f670d46F03B03f3342E82DFB",  # pUSD
        "0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174",  # USDC.e
    ),
    ROBINHOOD_CHAIN: (
        "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168",  # USDG
        "0x0Bd7D308f8E1639FAb988df18A8011f41EAcAD73",  # WETH
    ),
}
PRICE_TTL_SECONDS = 300.0
REGISTRY_TTL_SECONDS = 3600.0
HTTP_TIMEOUT_SECONDS = 10.0
# how often the header figures read the chain and the price APIs
FIGURES_REFRESH_SECONDS = 15.0


TRANSACTIONS_METRIC = "Transactions"
AGENT_WALLET_METRIC = "Agent Wallet"
TRANSACTIONS_DESCRIPTION = (
    "Every trade and transfer your agent made since it was first started."
)
AGENT_WALLET_DESCRIPTION = "The USD value of the tokens in your Agent Wallet."


class PriceUnavailable(Exception):
    """A token the wallet holds could not be priced."""


class Unreadable(Exception):
    """A read the value needs, other than a price, gave nothing usable; names the read."""


class Holding(t.NamedTuple):
    """One token the Agent Wallet holds on one chain, safe and signer together."""

    chain: str
    symbol: str
    # in token units, a Stock Token's too, as its trade cards and the skill's
    # `--shares` count it; the shares it represents are amount x multiplier
    amount: Decimal
    # a Stock Token's uiMultiplier as a factor (1 before any split); None otherwise
    multiplier: Decimal | None = None


class StockToken(t.NamedTuple):
    """One Robinhood Chain Stock Token from the registry."""

    address: str
    symbol: str


def get_json(url: str, params: dict | None = None) -> t.Any:
    """GET `url` and return its JSON body; raise on any HTTP failure."""
    response = httpx.get(url, params=params, timeout=HTTP_TIMEOUT_SECONDS)
    response.raise_for_status()
    return response.json()


T = t.TypeVar("T")


class _Cached(t.NamedTuple):
    at: float
    value: t.Any


class WalletValuer:  # pylint: disable=too-many-instance-attributes
    """Values the Agent Wallet on each refresh; keeps the last value on a failure."""

    def __init__(
        self,
        config: AppConfig,
        signer: Signer,
        *,
        fetch: t.Callable[..., t.Any] = get_json,
        clock: t.Callable[[], float] = time.monotonic,
    ) -> None:
        """Initialize; nothing is read until the first refresh."""
        self._config = config
        self._signer = signer
        self._fetch = fetch
        self._clock = clock
        self._lock = threading.Lock()
        self._usd: Decimal | None = None
        self._holdings: list[Holding] | None = None
        self._holdings_at = 0.0  # the clock's time of the last good balance read
        self._cache: dict[str, _Cached] = {}
        self._reading = "no chain"  # what a refresh is reading, for its log

    @property
    def usd(self) -> Decimal | None:
        """Return the last value, or None if the wallet was never valued."""
        with self._lock:
            return self._usd

    def figure(self) -> str | None:
        """Return the value as the header shows it, e.g. "$96.15"."""
        usd = self.usd
        return None if usd is None else f"${usd:,.2f}"

    def holdings(self, max_age: float | None = None) -> list[Holding] | None:
        """Return the balances last read, priced or not; None until a read succeeds.

        With `max_age`, None too once that read is older than `max_age` seconds.
        """
        with self._lock:
            if self._holdings is None:
                return None
            if max_age is not None and self._clock() - self._holdings_at > max_age:
                return None
            return list(self._holdings)

    def refresh(self) -> None:
        """Read balances and prices; on any failure keep the last value."""
        self._reading = "no chain"
        try:
            holdings = self._read_holdings()
            with self._lock:  # the chat shows amounts, so a price failure keeps them
                self._holdings = holdings
                self._holdings_at = self._clock()
            self._reading = "prices"
            total = sum(
                (h.amount * self._priced(h) for h in holdings if h.amount),
                Decimal(0),
            )
        except PriceUnavailable as e:
            # the cause tells a source that is down from a symbol it does not list
            self._log_failure(
                "Agent Wallet value kept as it was: no price for %s (%s)",
                e,
                cause_of(e),
            )
            return
        except Unreadable as e:
            self._log_failure("Agent Wallet value kept as it was: could not read %s", e)
            return
        except Exception as e:  # pylint: disable=broad-exception-caught
            # where it failed, and its cause redacted: an RPC URL may carry a key
            self._log_failure(
                "Agent Wallet value kept as it was (reading %s): %s",
                self._reading,
                logged_cause(e),
            )
            return
        with self._lock:
            self._usd = total

    def _log_failure(self, message: str, *args: object) -> None:
        """Warn, or log an error while no value was ever had: the figure is missing."""
        level = logging.ERROR if self.usd is None else logging.WARNING
        logger.log(level, message, *args)

    def _read_holdings(self) -> list[Holding]:
        holdings: list[Holding] = []
        for chain, chain_config in self._config.chains.items():
            safe = chain_config.safe_address
            if not safe:
                continue
            holdings.extend(self._chain_holdings(chain, (self._signer.address, safe)))
        return holdings

    def _chain_holdings(self, chain: str, holders: tuple[str, str]) -> list[Holding]:
        # the caller's own table first, as `wallet_info` reads it, so a chain
        # the shipped one does not hold is still valued (`connect.testing`, T1)
        info = self._config.chains[chain].info or chain_info(chain)
        if info is None:
            raise Unreadable(f"{chain}: not a supported chain")
        self._reading = f"the RPC of {chain}"
        w3 = self._signer.w3(chain)
        self._reading = f"the native coin on {chain}"
        native = sum(
            wallet.asset_balance(w3, NATIVE_ASSET, holder, chain)[0]
            for holder in holders
        )
        holdings = [
            Holding(
                chain,
                info["native_symbol"],
                wallet.scaled(native, wallet.NATIVE_DECIMALS),
            )
        ]
        for asset in self._erc20_assets(chain):
            self._reading = f"{asset} on {chain}"
            reads = [
                wallet.asset_balance(w3, asset, holder, chain) for holder in holders
            ]
            total = sum(balance for balance, _ in reads)
            decimals = reads[0][1]
            try:
                symbol = wallet.token_symbol(w3, asset, chain)
            except wallet.SymbolUnreadable as e:
                raise Unreadable(str(e)) from e
            holdings.append(Holding(chain, symbol, wallet.scaled(total, decimals)))
        if chain == ROBINHOOD_CHAIN:
            self._reading = f"the Stock Tokens on {chain}"
            holdings.extend(self._stock_holdings(w3, chain, info["chain_id"], holders))
        return holdings

    def _erc20_assets(self, chain: str) -> list[str]:
        """Return the service's and the skills' ERC-20s on `chain`, less the native face."""
        face = NATIVE_ERC20_FACES.get(chain)
        assets = {
            asset.lower()
            for role in self._config.fund_requirements.get(chain, {}).values()
            for asset in role
        }
        assets.update(asset.lower() for asset in SKILL_TOKENS.get(chain, ()))
        return sorted(a for a in assets if a not in (NATIVE_ASSET.lower(), face))

    def _stock_holdings(  # pylint: disable=too-many-locals
        self, w3: Web3, chain: str, chain_id: int, holders: tuple[str, str]
    ) -> list[Holding]:
        tokens = self._stock_tokens(chain_id)  # never empty: Unreadable instead
        addresses = [token.address for token in tokens]
        totals: Counter[str] = Counter()
        reads: Counter[str] = Counter()
        for holder in holders:
            balances = wallet.token_balances(w3, addresses, holder)
            totals.update(balances)
            reads.update(balances.keys())
        # a token read for only some holders would be valued at a part of its balance
        partial = [
            token.symbol
            for token in tokens
            if 0 < reads.get(token.address, 0) < len(holders)
        ]
        if partial:
            raise Unreadable(f"the Stock Token balances of {partial} for every holder")
        unread = [token.symbol for token in tokens if token.address not in reads]
        if unread:
            logger.warning("Stock Token balances unread, not valued: %s", unread)
        held = [token for token in tokens if totals.get(token.address)]
        multipliers = wallet.ui_multipliers(w3, [token.address for token in held])
        holdings = []
        for token in held:
            multiplier = multipliers.get(token.address)
            if not multiplier:
                raise Unreadable(f"the uiMultiplier() of {token.symbol}")
            decimals = wallet.token_decimals(w3, token.address, chain)
            holdings.append(
                Holding(
                    chain,
                    token.symbol,
                    wallet.scaled(totals[token.address], decimals),
                    Decimal(multiplier) / wallet.UI_MULTIPLIER_SCALE,
                )
            )
        return holdings

    def _cached(self, key: str, ttl: float, load: t.Callable[[], T]) -> T:
        now = self._clock()
        hit = self._cache.get(key)
        if hit is not None and now - hit.at < ttl:
            return t.cast(T, hit.value)
        value = load()
        self._cache[key] = _Cached(now, value)
        return value

    def _stock_tokens(self, chain_id: int) -> list[StockToken]:
        return self._cached(
            f"registry:{chain_id}",
            REGISTRY_TTL_SECONDS,
            lambda: _registry_tokens(self._fetch(ROBINHOOD_ASSETS_URL), chain_id),
        )

    def _priced(self, holding: Holding) -> Decimal:
        """Return `holding`'s price; a failure names its token and chain."""
        try:
            return self._price(holding)
        except (PriceUnavailable, httpx.HTTPError, ValueError) as e:
            # an HTTP or body failure would otherwise reach the log naming no token
            raise PriceUnavailable(f"{holding.symbol} on {holding.chain}") from e

    def _price(self, holding: Holding) -> Decimal:
        symbol = holding.symbol.upper()
        if holding.multiplier is not None:
            return holding.multiplier * self._cached(
                f"stock:{symbol}",
                PRICE_TTL_SECONDS,
                lambda: _reference_mid(
                    symbol, self._fetch(ROBINHOOD_PRICES_URL.format(symbol=symbol))
                ),
            )
        if symbol in STABLE_SYMBOLS:
            return Decimal(1)
        if symbol in COINGECKO_IDS:
            prices = self._cached("coingecko", PRICE_TTL_SECONDS, self._coingecko)
            price = prices.get(COINGECKO_IDS[symbol])
            if price is not None:
                return price
        raise PriceUnavailable(symbol)

    def _coingecko(self) -> dict[str, Decimal]:
        """Return each id's usable USD price; an entry of any other shape is left out."""
        prices = self._fetch(
            COINGECKO_URL,
            {
                "ids": ",".join(sorted(set(COINGECKO_IDS.values()))),
                "vs_currencies": "usd",
            },
        )
        if not isinstance(prices, dict):
            raise PriceUnavailable("coingecko")
        usable: dict[str, Decimal] = {}
        skipped: list[str] = []
        for coin, entry in prices.items():
            try:
                usable[coin] = _positive(
                    entry.get("usd") if isinstance(entry, dict) else None, coin
                )
            except PriceUnavailable:
                skipped.append(str(coin))
        if skipped:
            # a malformed entry, told apart from a coin CoinGecko does not list
            logger.warning("skipped unusable CoinGecko prices: %s", sorted(skipped))
        return usable


def _positive(raw: t.Any, what: str) -> Decimal:
    """Parse a positive finite price, or raise PriceUnavailable."""
    try:
        value = Decimal(str(raw))
    except ArithmeticError as e:
        raise PriceUnavailable(what) from e
    if not value.is_finite() or value <= 0:
        raise PriceUnavailable(what)
    return value


def _registry_tokens(document: t.Any, chain_id: int) -> list[StockToken]:
    """Return each usable Stock Token the registry lists on `chain_id`, once per address."""
    assets = document.get("assets") if isinstance(document, dict) else None
    if not isinstance(assets, list):
        raise Unreadable("the Stock Token registry")
    tokens: dict[str, StockToken] = {}
    skipped = 0
    for asset in assets:
        if not isinstance(asset, dict) or not isinstance(asset.get("tokenSymbol"), str):
            skipped += 1
            continue
        for deployment in asset.get("deployments") or []:
            listed = deployment.get("chainId") if isinstance(deployment, dict) else None
            if isinstance(listed, bool) or not isinstance(listed, int):
                skipped += 1
            elif listed == chain_id:
                address = deployment.get("contractAddress")
                if isinstance(address, str) and Web3.is_address(address):
                    tokens.setdefault(
                        address.lower(), StockToken(address, asset["tokenSymbol"])
                    )
                else:
                    skipped += 1
    if skipped:
        logger.warning("skipped %d unusable Stock Token registry listings", skipped)
    if not tokens:
        # Stock Tokens may be held: a figure without them would be too low
        raise Unreadable(f"the Stock Token registry (no listing on chain {chain_id})")
    return list(tokens.values())


def _reference_mid(symbol: str, document: t.Any) -> Decimal:
    """Return the middle of Robinhood's bid and ask for `symbol`."""
    quotes = document.get("quotes") if isinstance(document, dict) else None
    quote = quotes[0] if isinstance(quotes, list) and quotes else None
    if not isinstance(quote, dict) or quote.get("tokenSymbol") != symbol:
        raise PriceUnavailable(symbol)
    bid = _positive(quote.get("bid"), symbol)
    ask = _positive(quote.get("ask"), symbol)
    return (bid + ask) / 2


def header_metrics(count: LifetimeCount, valuer: WalletValuer) -> list[Metric]:
    """Return the header's two figures, each only once it is known."""
    transactions = count.value
    rows = (
        (
            TRANSACTIONS_METRIC,
            None if transactions is None else str(transactions),
            TRANSACTIONS_DESCRIPTION,
            True,
        ),
        (AGENT_WALLET_METRIC, valuer.figure(), AGENT_WALLET_DESCRIPTION, False),
    )
    return [
        Metric(name=name, value=value, description=description, is_primary=primary)
        for name, value, description, primary in rows
        if value is not None
    ]
