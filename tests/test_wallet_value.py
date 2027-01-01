# -*- coding: utf-8 -*-
# ------------------------------------------------------------------------------
#
#   Copyright 2026-2027 Valory AG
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

"""Tests for the Agent Wallet figure and the token reads it shares."""

import json
import re
import threading
import typing as t
from decimal import Decimal
from pathlib import Path

import eth_abi
import httpx
import pytest
from eth_account.signers.local import LocalAccount
from eth_utils import to_checksum_address
from eth_utils.abi import get_abi_output_types
from web3 import Web3

from connect import chains
from connect import tokens as tokens_module
from connect import wallet, wallet_value
from connect.activity import ActivityLog
from connect.chain_read import MAX_SYMBOL_CHARS
from connect.chains import NATIVE_ERC20_FACES
from connect.config import AppConfig, ChainConfig, FundRequirement
from connect.feed import Counted, LifetimeCount
from connect.signer import Signer, _ChainState
from connect.wallet_value import (
    COINGECKO_URL,
    Holding,
    ROBINHOOD_ASSETS_URL,
    WalletValuer,
    header_metrics,
)

from tests.conftest import FakeW3

SAFE = "0x" + "22" * 20
USDC = "0x" + "33" * 20
TSLA = "0x" + "44" * 20
NVDA = "0x" + "55" * 20
ETHER = 10**18
# the selectors as literals, so a wrong signature in wallet.py fails here
BALANCE_OF = bytes.fromhex("70a08231")
UI_MULTIPLIER = bytes.fromhex("a60bf13d")
SECRET = "secret" + "-key"  # never written whole in a line a traceback may quote


class Call:
    """A contract function call returning a fixed value, or raising it."""

    def __init__(self, value: t.Any) -> None:
        """Initialize."""
        self._value = value

    def call(self) -> t.Any:
        """Return or raise the value."""
        if isinstance(self._value, Exception):
            raise self._value
        return self._value


class Token:
    """An ERC-20 with one balance for every holder, or each holder's own in `held`."""

    def __init__(
        self,
        symbol: str,
        decimals: int,
        balance: int,
        held: dict[str, int] | None = None,
    ) -> None:
        """Initialize; `held` is keyed by lowercase holder address."""
        self.symbol_ = symbol
        self.decimals_ = decimals
        self.balance = balance
        self.held = held
        self.functions = self

    def symbol(self) -> Call:
        """Token symbol."""
        return Call(self.symbol_)

    def decimals(self) -> Call:
        """Token decimals."""
        return Call(self.decimals_)

    def balanceOf(self, holder: str) -> Call:  # noqa: N802
        """Token balance."""
        return Call(self.balance if self.held is None else self.held[holder.lower()])

    def nonce(self) -> Call:
        """Answer a safe's nonce, when this stands in for a safe."""
        return Call(self.balance)


class Multicall:
    """Multicall3 answering balanceOf and uiMultiplier for the tokens it knows."""

    def __init__(
        self,
        balances: dict[str, int],
        holders: dict[str, int] | None = None,
        multipliers: dict[str, int] | None = None,
    ):
        """Initialize; `holders` scales each holder's balance, `multipliers` each 1e18 uiMultiplier."""
        self.balances = balances
        self.holders = holders
        self.multipliers = multipliers or {}
        self.functions = self
        self.calls: list = []

    def aggregate3(self, calls: list) -> Call:
        """Answer each call: success and 32 bytes, or a failure."""
        self.calls.append(calls)
        answers = []
        for target, allow_failure, data in calls:
            assert allow_failure is True
            if data[:4] == UI_MULTIPLIER:
                multiplier = self.multipliers.get(target.lower(), 10**18)
                answers.append((True, multiplier.to_bytes(32, "big")))
                continue
            assert data[:4] == BALANCE_OF
            balance = self.balances.get(target.lower())
            holder = "0x" + bytes(data[4:]).hex()[-40:]
            if balance is not None and self.holders is not None:
                balance *= self.holders[holder]
            if balance is None:
                answers.append((False, b""))
            else:
                answers.append((True, balance.to_bytes(32, "big")))
        return Call(answers)


PUSD, USDC_E = wallet.SKILL_TOKENS["polygon"]
USDG, WETH = wallet.SKILL_TOKENS["robinhood"]
# the skills' tokens, empty unless a test gives the chain its own
SKILL_TOKEN_FAKES = {
    PUSD: ("pUSD", 6),
    USDC_E: ("USDC.e", 6),
    USDG: ("USDG", 6),
    WETH: ("WETH", 18),
}


class ChainW3(FakeW3):
    """A fake chain whose contracts are looked up by address."""

    def __init__(
        self,
        contracts: dict[str, t.Any],
        balance: int = ETHER,
        held: dict[str, int] | None = None,
    ) -> None:
        """Initialize; `held` gives each address its own native balance, keyed lowercase."""
        super().__init__()
        contracts = {
            **{
                address.lower(): Token(symbol, decimals, 0)
                for address, (symbol, decimals) in SKILL_TOKEN_FAKES.items()
            },
            **contracts,
        }
        self.eth.balance = balance
        if held is not None:
            self.eth.get_balance = (  # type: ignore[method-assign]
                lambda address: held[address.lower()]
            )
        self.eth.contract = (  # type: ignore[attr-defined]
            lambda address, abi: contracts[address.lower()]
        )


@pytest.fixture(autouse=True)
def _fresh_token_caches(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each test reads its own token metadata."""
    monkeypatch.setattr(tokens_module, "_decimals_cache", {})
    monkeypatch.setattr(tokens_module, "_symbol_cache", {})


def make_signer(
    account: LocalAccount, store_path: Path, chains: dict[str, FakeW3]
) -> tuple[Signer, AppConfig]:
    """Return a signer over fake chains, each carrying the safe."""
    config = AppConfig(
        chains={
            chain: ChainConfig(rpc_url="http://127.0.0.1:9", safe_address=SAFE)
            for chain in chains
        },
        store_path=store_path,
    )
    signer = Signer(account=account, config=config, activity=ActivityLog(store_path))
    for chain, w3 in chains.items():
        signer._chains._states[chain] = _ChainState(  # pylint: disable=protected-access
            w3=t.cast(Web3, w3), lock=threading.Lock(), chain_id=1
        )
    return signer, config


class Fetch:
    """Answers the price APIs from a table, counting the calls."""

    def __init__(self, answers: dict[str, t.Any]) -> None:
        """Initialize."""
        self.answers = answers
        self.calls: list[str] = []

    def __call__(self, url: str, params: dict | None = None) -> t.Any:
        """Answer one GET."""
        self.calls.append(url)
        answer = self.answers[url]
        if isinstance(answer, Exception):
            raise answer
        return answer


PRICES = {COINGECKO_URL: {"ethereum": {"usd": 2000}, "celo": {"usd": "0.5"}}}


def registry(*listings: tuple[str, str]) -> dict:
    """Return a Robinhood registry listing each (symbol, address) on Robinhood Chain."""
    return {
        "assets": [
            {
                "tokenSymbol": symbol,
                "deployments": [{"chainId": 4663, "contractAddress": address}],
            }
            for symbol, address in listings
        ]
    }


def quote(symbol: str, bid: t.Any, ask: t.Any) -> dict:
    """Return Robinhood's price document for one ticker."""
    return {"quotes": [{"tokenSymbol": symbol, "bid": bid, "ask": ask}]}


def test_natives_and_service_tokens_of_safe_and_signer_are_summed(
    account: LocalAccount, store_path: Path
) -> None:
    """Each wallet's own balances count once; stablecoins are $1, ETH from CoinGecko."""
    eoa = account.address.lower()
    w3 = ChainW3(
        {USDC: Token("USDC", 6, 0, held={SAFE: 7_000_000, eoa: 3_000_000})},
        held={SAFE: ETHER // 100, eoa: 3 * ETHER // 100},
    )
    signer, config = make_signer(account, store_path, {"base": w3})
    config.fund_requirements = {
        "base": {
            "safe": {
                "0x" + "00" * 20: {"threshold": 0, "topup": 0},
                USDC: {"threshold": 0, "topup": 0},
            }
        }
    }
    valuer = WalletValuer(config, signer, fetch=Fetch(PRICES))
    assert valuer.figure() is None
    valuer.refresh()
    # 0.01 + 0.03 ETH at $2000, plus 7 + 3 USDC
    assert valuer.usd == Decimal("90")
    assert valuer.figure() == "$90.00"
    assert {(h.symbol, h.amount) for h in valuer.holdings() or []} == {
        ("ETH", Decimal("0.04")),
        ("USDC", Decimal("10")),
    }


@pytest.mark.parametrize(
    "symbol", ["USDC", "USDC.e", "USDCe", "pUSD", "USDG", "xDAI", "WXDAI"]
)
def test_each_scoped_stablecoin_is_one_dollar(
    account: LocalAccount, store_path: Path, symbol: str
) -> None:
    """The scope prices USDC, pUSD, USDG and xDAI at $1, by their on-chain symbols."""
    w3 = ChainW3({USDC: Token(symbol, 6, 1_000_000)}, balance=0)
    signer, config = make_signer(account, store_path, {"base": w3})
    config.fund_requirements = {"base": {"safe": {USDC: {"threshold": 0, "topup": 0}}}}
    valuer = WalletValuer(config, signer, fetch=Fetch({}))
    valuer.refresh()
    assert valuer.usd == Decimal(2)  # one token per holder, two holders


@pytest.mark.parametrize("blank", ["", "   "], ids=["empty", "spaces"])
def test_a_token_with_no_symbol_is_named_and_read_again(
    account: LocalAccount,
    store_path: Path,
    caplog: pytest.LogCaptureFixture,
    blank: str,
) -> None:
    """An empty symbol() is never cached: the log names the token, the next read retries."""
    token = Token(blank, 6, 1_000_000)
    signer, config = make_signer(account, store_path, {"base": ChainW3({USDC: token})})
    config.fund_requirements = {"base": {"safe": {USDC: {"threshold": 0, "topup": 0}}}}
    valuer = WalletValuer(config, signer, fetch=Fetch(PRICES))
    valuer.refresh()
    assert valuer.usd is None
    assert f"could not read the symbol() of {USDC} on base" in caplog.text
    token.symbol_ = "USDC"
    valuer.refresh()
    assert valuer.usd == Decimal("4002")  # 1 ETH per holder at $2000, 1 USDC each


def test_an_unpriced_token_is_named_with_its_chain(
    account: LocalAccount, store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The operator can tell which token on which chain holds the figure back."""
    w3 = ChainW3({USDC: Token("ODD", 6, 1_000_000)})
    signer, config = make_signer(account, store_path, {"base": w3})
    config.fund_requirements = {"base": {"safe": {USDC: {"threshold": 0, "topup": 0}}}}
    WalletValuer(config, signer, fetch=Fetch(PRICES)).refresh()
    assert "no price for ODD on base" in caplog.text


def test_the_tokens_the_skills_keep_in_the_safe_are_valued(
    account: LocalAccount, store_path: Path
) -> None:
    """The Polygon pUSD and USDC.e, and the Robinhood USDG and WETH, whatever is funded."""
    safe_only = {SAFE: 0, account.address.lower(): 0}
    polygon = ChainW3(
        {
            PUSD.lower(): Token("pUSD", 6, 0, held={**safe_only, SAFE: 25_000_000}),
            USDC_E.lower(): Token("USDC.e", 6, 0, held={**safe_only, SAFE: 5_000_000}),
        },
        balance=0,
    )
    robinhood = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({TSLA: 0}),
            USDG.lower(): Token("USDG", 6, 0, held={**safe_only, SAFE: 3_000_000}),
            WETH.lower(): Token("WETH", 18, 0, held={**safe_only, SAFE: ETHER // 100}),
        },
        balance=0,
    )
    signer, config = make_signer(
        account, store_path, {"polygon": polygon, "robinhood": robinhood}
    )
    fetch = Fetch({**PRICES, ROBINHOOD_ASSETS_URL: registry(("TSLA", TSLA))})
    valuer = WalletValuer(config, signer, fetch=fetch)
    valuer.refresh()
    # 25 pUSD + 5 USDC.e + 3 USDG, and 0.01 WETH at ETH's $2000
    assert valuer.usd == Decimal("53")
    held = {(h.symbol, h.amount) for h in valuer.holdings() or [] if h.amount}
    assert held == {
        ("pUSD", Decimal("25")),
        ("USDC.e", Decimal("5")),
        ("USDG", Decimal("3")),
        ("WETH", Decimal("0.01")),
    }


def test_a_skill_token_the_service_also_funds_is_valued_once(
    account: LocalAccount, store_path: Path
) -> None:
    """Listed checksummed in fund_requirements too, USDC.e is still one holding."""
    usdc_e = Token("USDC.e", 6, 0, held={SAFE: 5_000_000, account.address.lower(): 0})
    polygon = ChainW3({USDC_E.lower(): usdc_e}, balance=0)
    signer, config = make_signer(account, store_path, {"polygon": polygon})
    config.fund_requirements = {
        "polygon": {"safe": {to_checksum_address(USDC_E): {"threshold": 0, "topup": 0}}}
    }
    valuer = WalletValuer(config, signer, fetch=Fetch(PRICES))
    valuer.refresh()
    assert valuer.usd == Decimal("5")
    assert [h.symbol for h in valuer.holdings() or []].count("USDC.e") == 1


def test_the_skill_tokens_match_the_skills() -> None:
    """The server cannot import the skills, so its copies of their tokens are pinned."""
    scripts = Path(wallet_value.__file__).parent / "assets/skills"
    polymarket = (scripts / "connect-polymarket/scripts/pm_common.py").read_text()
    stocks = (scripts / "connect-stocktokens/scripts/stocktokens.py").read_text()
    assert f'PUSD = to_checksum_address("{PUSD}")' in polymarket
    assert f'USDC_E = to_checksum_address("{USDC_E}")' in polymarket
    assert f'USDG = to_checksum_address("{USDG}")' in stocks
    assert f'WETH = to_checksum_address("{WETH}")' in stocks
    assert 'QUOTE_ASSETS = {"USDG": USDG, "WETH": WETH}' in stocks


def test_celo_is_not_counted_twice_through_its_erc20_face(
    account: LocalAccount, store_path: Path
) -> None:
    """The face is the native balance however it is cased; a token under two roles is one."""
    face = to_checksum_address(NATIVE_ERC20_FACES["celo"])
    usdc = to_checksum_address(USDC)
    w3 = ChainW3({USDC: Token("USDC", 6, 1_000_000)})
    signer, config = make_signer(account, store_path, {"celo": w3})
    config.fund_requirements = {
        "celo": {
            "agent": {usdc: {"threshold": 0, "topup": 0}},
            "safe": {
                face: {"threshold": 0, "topup": 0},
                USDC: {"threshold": 0, "topup": 0},
            },
        }
    }
    valuer = WalletValuer(config, signer, fetch=Fetch(PRICES))
    valuer.refresh()
    assert valuer.usd == Decimal("3")  # 2 CELO at $0.50, plus 1 USDC per holder


def test_stock_tokens_are_valued_at_robinhood_mid_times_multiplier(
    account: LocalAccount, store_path: Path
) -> None:
    """Held listings only, priced at the mid times the on-chain multiplier."""
    multicall = Multicall({TSLA: 2 * ETHER, NVDA: 0}, multipliers={TSLA: 15 * 10**17})
    w3 = ChainW3(
        {
            wallet.MULTICALL3.lower(): multicall,
            TSLA.lower(): Token("TSLA", 18, 0),
        },
        balance=0,
    )
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    fetch = Fetch(
        {
            ROBINHOOD_ASSETS_URL: registry(("TSLA", TSLA), ("NVDA", NVDA)),
            "https://api.robinhood.com/rhj/prices/TSLA": quote("TSLA", "99", "101"),
        }
    )
    valuer = WalletValuer(config, signer, fetch=fetch)
    valuer.refresh()
    # 2 tokens per holder, two holders, at 100 x 1.5
    assert valuer.usd == Decimal("600")
    assert [h.symbol for h in valuer.holdings() or []] == [
        "ETH",
        "WETH",
        "USDG",
        "TSLA",
    ]
    valuer.refresh()  # registry and price come from the cache
    assert fetch.calls.count(ROBINHOOD_ASSETS_URL) == 1


def test_the_registry_is_kept_longer_than_a_price(
    account: LocalAccount, store_path: Path
) -> None:
    """A price is read again past its TTL; the registry only past its own."""
    w3 = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({TSLA: ETHER}),
            TSLA.lower(): Token("TSLA", 18, 0),
        },
        balance=0,
    )
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    price_url = "https://api.robinhood.com/rhj/prices/TSLA"
    fetch = Fetch(
        {
            ROBINHOOD_ASSETS_URL: registry(("TSLA", TSLA)),
            price_url: quote("TSLA", "99", "101"),
        }
    )
    now = [0.0]
    valuer = WalletValuer(config, signer, fetch=fetch, clock=lambda: now[0])
    valuer.refresh()
    now[0] = wallet_value.PRICE_TTL_SECONDS
    valuer.refresh()
    assert (fetch.calls.count(price_url), fetch.calls.count(ROBINHOOD_ASSETS_URL)) == (
        2,
        1,
    )
    now[0] = wallet_value.REGISTRY_TTL_SECONDS
    valuer.refresh()
    assert fetch.calls.count(ROBINHOOD_ASSETS_URL) == 2


@pytest.mark.parametrize(
    ("assets", "skipped"),
    [
        ([], False),
        ([{"tokenSymbol": "X", "deployments": [{"chainId": 1}]}], False),
        (["junk", {"deployments": None}], True),
        ([{"tokenSymbol": "X", "deployments": [{"chainId": "4663"}]}], True),
        ([{"tokenSymbol": "X", "deployments": [{"chainId": True}]}], True),
    ],
    ids=["empty", "other-chain", "junk", "string-id", "bool-id"],
)
def test_a_registry_with_no_usable_listing_keeps_the_figure(
    account: LocalAccount,
    store_path: Path,
    caplog: pytest.LogCaptureFixture,
    assets: list,
    skipped: bool,
) -> None:
    """No listing on the chain is unreadable, not "no Stock Tokens": some may be held."""
    signer, config = make_signer(
        account, store_path, {"robinhood": ChainW3({}, balance=0)}
    )
    fetch = Fetch({ROBINHOOD_ASSETS_URL: {"assets": assets}})
    valuer = WalletValuer(config, signer, fetch=fetch)
    valuer.refresh()
    assert valuer.usd is None
    assert "Stock Token registry (no listing on chain 4663)" in caplog.text
    assert ("unusable Stock Token registry listings" in caplog.text) is skipped


def test_a_malformed_listing_costs_only_its_own_token(
    account: LocalAccount, store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """One bad address in Robinhood's registry never blanks the whole figure."""
    multicall = Multicall({TSLA: ETHER})
    w3 = ChainW3(
        {wallet.MULTICALL3.lower(): multicall, TSLA.lower(): Token("TSLA", 18, 0)},
        balance=0,
    )
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    fetch = Fetch(
        {
            ROBINHOOD_ASSETS_URL: registry(
                ("TSLA", TSLA), ("NVDA", "0xnot-an-address")
            ),
            "https://api.robinhood.com/rhj/prices/TSLA": quote("TSLA", "10", "10"),
        }
    )
    valuer = WalletValuer(config, signer, fetch=fetch)
    valuer.refresh()
    assert valuer.usd == Decimal("20")
    assert "skipped 1 unusable Stock Token registry listings" in caplog.text


@pytest.mark.parametrize(
    "price",
    [
        quote("TSLA", "0", "1"),
        quote("TSLA", True, "1"),
        quote("TSLA", "nan", "1"),
        quote("TSLA", "Infinity", "1"),
        quote("TSLA", "abc", "1"),
        quote("AAPL", "1", "1"),
        {"quotes": []},
        "not a document",
    ],
)
def test_an_unpriceable_stock_token_keeps_the_last_figure(
    account: LocalAccount, store_path: Path, price: t.Any
) -> None:
    """A held token with no usable reference price leaves the figure as it was."""
    w3 = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({TSLA: ETHER}),
            TSLA.lower(): Token("TSLA", 18, 0),
        },
        balance=0,
    )
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    fetch = Fetch(
        {
            ROBINHOOD_ASSETS_URL: registry(("TSLA", TSLA)),
            "https://api.robinhood.com/rhj/prices/TSLA": price,
        }
    )
    valuer = WalletValuer(config, signer, fetch=fetch)
    valuer.refresh()
    assert valuer.usd is None


def test_a_not_a_number_price_is_said_to_be_no_price(
    account: LocalAccount, store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A not-a-number price is refused as a price, not as a failed comparison."""
    w3 = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({TSLA: ETHER}),
            TSLA.lower(): Token("TSLA", 18, 0),
        },
        balance=0,
    )
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    fetch = Fetch(
        {
            ROBINHOOD_ASSETS_URL: registry(("TSLA", TSLA)),
            "https://api.robinhood.com/rhj/prices/TSLA": quote("TSLA", "nan", "1"),
        }
    )
    WalletValuer(config, signer, fetch=fetch).refresh()
    assert "no price for TSLA" in caplog.text


def test_a_stock_token_s_own_decimals_scale_its_balance(
    account: LocalAccount, store_path: Path
) -> None:
    """A 6-decimal token is not read as 18."""
    w3 = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({TSLA: 2 * 10**6}),
            TSLA.lower(): Token("TSLA", 6, 0),
        },
        balance=0,
    )
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    fetch = Fetch(
        {
            ROBINHOOD_ASSETS_URL: registry(("TSLA", TSLA)),
            "https://api.robinhood.com/rhj/prices/TSLA": quote("TSLA", "99", "101"),
        }
    )
    valuer = WalletValuer(config, signer, fetch=fetch)
    valuer.refresh()
    assert valuer.usd == Decimal("400")  # 2 per holder, two holders, at 100


@pytest.mark.parametrize(
    "prices",
    [
        {COINGECKO_URL: httpx.ConnectError("down")},
        {COINGECKO_URL: ["not", "a", "dict"]},
        {COINGECKO_URL: {"ethereum": {}}},
    ],
)
def test_a_failed_price_keeps_the_last_figure(
    account: LocalAccount,
    store_path: Path,
    prices: dict,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The figure written before stays, and the failure is logged."""
    signer, config = make_signer(account, store_path, {"base": ChainW3({})})
    fetch = Fetch(PRICES)
    clock = iter([0.0, 1000.0])
    valuer = WalletValuer(config, signer, fetch=fetch, clock=lambda: next(clock))
    valuer.refresh()
    assert valuer.figure() == "$4,000.00"
    fetch.answers = prices
    signer.w3("base").eth.balance = 5 * ETHER  # type: ignore[attr-defined]
    valuer.refresh()  # the cache has expired: CoinGecko is asked again
    assert valuer.figure() == "$4,000.00"
    # the chat shows amounts, never values: the balances read still reach it
    assert [(h.symbol, h.amount) for h in valuer.holdings() or []] == [
        ("ETH", Decimal(10))  # 5 per holder, two holders
    ]
    (record,) = [r for r in caplog.records if "kept as it was" in r.getMessage()]
    assert record.levelname == "WARNING"  # the last figure still shows


def test_an_unknown_token_or_chain_is_never_priced(
    account: LocalAccount, store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Nothing is guessed: a token with no price source leaves no figure."""
    signer, config = make_signer(account, store_path, {"testchain": ChainW3({})})
    valuer = WalletValuer(config, signer, fetch=Fetch(PRICES))
    valuer.refresh()
    assert valuer.usd is None
    assert "could not read testchain: not a supported chain" in caplog.text
    with pytest.raises(wallet_value.PriceUnavailable):
        valuer._price(
            Holding("base", "DOGE", Decimal(1))
        )  # pylint: disable=protected-access


def test_a_safe_on_two_chains_is_valued_on_both(
    account: LocalAccount, store_path: Path
) -> None:
    """Every chain carrying the safe adds its holdings: none replaces another."""
    signer, config = make_signer(
        account,
        store_path,
        {"base": ChainW3({}, balance=ETHER), "gnosis": ChainW3({}, balance=2 * ETHER)},
    )
    valuer = WalletValuer(config, signer, fetch=Fetch(PRICES))
    valuer.refresh()
    # 1 ETH per holder at $2000, and 2 xDAI per holder at $1
    assert valuer.usd == Decimal("4004")
    assert sorted((h.chain, h.symbol, h.amount) for h in valuer.holdings() or []) == [
        ("base", "ETH", Decimal("2")),
        ("gnosis", "xDAI", Decimal("4")),
    ]


def test_each_stock_token_is_priced_by_its_own_ticker(
    account: LocalAccount, store_path: Path
) -> None:
    """Two Stock Tokens at two quotes: each cached under its own symbol."""
    w3 = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({TSLA: ETHER, NVDA: 3 * ETHER}),
            TSLA.lower(): Token("TSLA", 18, 0),
            NVDA.lower(): Token("NVDA", 18, 0),
        },
        balance=0,
    )
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    tsla_url = "https://api.robinhood.com/rhj/prices/TSLA"
    nvda_url = "https://api.robinhood.com/rhj/prices/NVDA"
    fetch = Fetch(
        {
            ROBINHOOD_ASSETS_URL: registry(("TSLA", TSLA), ("NVDA", NVDA)),
            tsla_url: quote("TSLA", "10", "10"),
            nvda_url: quote("NVDA", "100", "100"),
        }
    )
    valuer = WalletValuer(config, signer, fetch=fetch)
    valuer.refresh()
    valuer.refresh()
    # two holders: 2 TSLA at $10 and 6 NVDA at $100
    assert valuer.usd == Decimal("620")
    assert (fetch.calls.count(tsla_url), fetch.calls.count(nvda_url)) == (1, 1)


def test_the_registry_is_cached_per_chain(
    account: LocalAccount, store_path: Path
) -> None:
    """A second chain's listings are its own, not the first chain's cached ones."""
    signer, config = make_signer(account, store_path, {"robinhood": ChainW3({})})
    listed = registry(("TSLA", TSLA))
    listed["assets"].append(
        {
            "tokenSymbol": "NVDA",
            "deployments": [{"chainId": 1, "contractAddress": NVDA}],
        }
    )
    fetch = Fetch({ROBINHOOD_ASSETS_URL: listed})
    valuer = WalletValuer(config, signer, fetch=fetch)
    # pylint: disable=protected-access
    assert [token.symbol for token in valuer._stock_tokens(4663)] == ["TSLA"]
    assert [token.symbol for token in valuer._stock_tokens(1)] == ["NVDA"]


def test_chains_without_a_safe_are_not_valued(
    account: LocalAccount, store_path: Path
) -> None:
    """Only the chains carrying the Agent Safe hold the Agent Wallet."""
    signer, config = make_signer(account, store_path, {"base": ChainW3({})})
    config.chains["gnosis"] = ChainConfig(
        rpc_url="http://127.0.0.1:9", safe_address=None
    )
    valuer = WalletValuer(config, signer, fetch=Fetch(PRICES))
    valuer.refresh()
    assert valuer.usd == Decimal("4000")


def test_the_safe_nonce_is_read_from_the_safe() -> None:
    """The count is the safe contract's nonce, not the EOA's transaction count."""
    w3 = ChainW3({SAFE: Token("", 0, 17)})
    assert wallet.safe_nonce(t.cast(Web3, w3), SAFE) == 17


def test_get_json_raises_on_an_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """A non-2xx answer is a failure, never a body to parse."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.params.get("ok"):
            return httpx.Response(200, json={"usd": 1})
        return httpx.Response(429, json={})

    transport = httpx.MockTransport(handler)
    timeouts: list[object] = []

    def get(url: str, **kw: t.Any) -> httpx.Response:
        timeouts.append(kw["timeout"])
        client = httpx.Client(transport=transport)
        return client.get(url, params=kw.get("params"), timeout=kw["timeout"])

    monkeypatch.setattr(wallet_value.httpx, "get", get)
    assert wallet_value.get_json("https://x.test", {"ok": "1"}) == {"usd": 1}
    with pytest.raises(httpx.HTTPStatusError):
        wallet_value.get_json("https://x.test")
    # the only bound on the figures task's wait for a price source
    assert timeouts == [wallet_value.HTTP_TIMEOUT_SECONDS] * 2


def test_the_header_shows_each_figure_once_it_is_known(
    account: LocalAccount, store_path: Path
) -> None:
    """No figure before its first value; then both, display-ready."""
    signer, config = make_signer(account, store_path, {"base": ChainW3({})})
    count = LifetimeCount(store_path)
    valuer = WalletValuer(config, signer, fetch=Fetch(PRICES))
    assert not header_metrics(count, valuer)
    count.seed(lambda: 42, floor=lambda: Counted(0, 0))
    valuer.refresh()
    transactions, agent_wallet = header_metrics(count, valuer)
    assert (transactions["name"], transactions["value"]) == ("Transactions", "42")
    assert (agent_wallet["name"], agent_wallet["value"]) == (
        "Agent Wallet",
        "$4,000.00",
    )
    assert transactions["description"]
    assert agent_wallet["description"]
    # Pearl requires it and sorts the header by it
    assert transactions["is_primary"] is True
    assert agent_wallet["is_primary"] is False


def test_each_holder_s_stock_tokens_are_read_for_that_holder(
    account: LocalAccount, store_path: Path
) -> None:
    """The safe and the signer are read once each, by their own address."""
    holders = {SAFE.lower(): 3, account.address.lower(): 1}
    multicall = Multicall({TSLA: ETHER}, holders)
    w3 = ChainW3(
        {wallet.MULTICALL3.lower(): multicall, TSLA.lower(): Token("TSLA", 18, 0)},
        balance=0,
    )
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    fetch = Fetch(
        {
            ROBINHOOD_ASSETS_URL: registry(("TSLA", TSLA)),
            "https://api.robinhood.com/rhj/prices/TSLA": quote("TSLA", "10", "10"),
        }
    )
    valuer = WalletValuer(config, signer, fetch=fetch)
    valuer.refresh()
    assert valuer.usd == Decimal("40")
    assert len(multicall.calls) == 3  # each holder's balances, then the multipliers


def test_a_reshaped_registry_keeps_the_last_figure_and_a_duplicate_counts_once(
    account: LocalAccount, store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A registry that is not one is a failure; one address listed twice is one token."""
    lettered = "0x" + "ab" * 20  # its checksummed form differs in case
    multicall = Multicall({lettered: ETHER})
    w3 = ChainW3(
        {wallet.MULTICALL3.lower(): multicall, lettered: Token("TSLA", 18, 0)},
        balance=0,
    )
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    checksummed = to_checksum_address(lettered)
    assert checksummed != lettered
    listed = registry(("TSLA", lettered), ("TSLA", checksummed))
    listed["assets"].insert(0, "junk")
    listed["assets"].append(
        {
            "tokenSymbol": "NVDA",
            "deployments": [{"chainId": 1, "contractAddress": NVDA}],
        }
    )
    fetch = Fetch(
        {
            ROBINHOOD_ASSETS_URL: listed,
            "https://api.robinhood.com/rhj/prices/TSLA": quote("TSLA", "10", "10"),
        }
    )
    valuer = WalletValuer(config, signer, fetch=fetch)
    valuer.refresh()
    assert valuer.usd == Decimal("20")
    fetch.answers[ROBINHOOD_ASSETS_URL] = {"error": "maintenance"}
    valuer2 = WalletValuer(config, signer, fetch=fetch)
    valuer2.refresh()
    assert valuer2.usd is None
    assert "could not read the Stock Token registry" in caplog.text


def test_a_token_s_symbol_is_read_once_across_refreshes(
    account: LocalAccount, store_path: Path
) -> None:
    """A symbol read once is cached: no RPC read per refresh for every ERC-20."""
    reads: list[str] = []

    class Counted(Token):
        def symbol(self) -> Call:
            reads.append(self.symbol_)
            return super().symbol()

    signer, config = make_signer(
        account, store_path, {"base": ChainW3({USDC.lower(): Counted("USDC", 6, 0)})}
    )
    config.fund_requirements = {"base": {"safe": {USDC: {"threshold": 0, "topup": 0}}}}
    valuer = WalletValuer(config, signer, fetch=Fetch(PRICES))
    valuer.refresh()
    valuer.refresh()
    assert reads == ["USDC"]


def test_a_price_read_that_fails_unexpectedly_is_logged_as_reading_prices(
    account: LocalAccount, store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Every chain read fine: the log names the price step, not a chain."""
    signer, config = make_signer(account, store_path, {"base": ChainW3({})})
    fetch = Fetch({COINGECKO_URL: TypeError("unexpected")})
    WalletValuer(config, signer, fetch=fetch).refresh()
    assert "kept as it was (reading prices)" in caplog.text


def test_a_failed_read_logs_its_cause_without_the_url(
    account: LocalAccount,
    store_path: Path,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An RPC error's URL and key never reach the log."""
    signer, config = make_signer(account, store_path, {"base": ChainW3({})})

    def leaky(address: str) -> int:
        raise ConnectionError("failed: https://rpc.example/v2/" + SECRET)

    monkeypatch.setattr(signer.w3("base").eth, "get_balance", leaky)
    WalletValuer(config, signer, fetch=Fetch(PRICES)).refresh()
    (record,) = [r for r in caplog.records if "kept as it was" in r.getMessage()]
    assert record.levelname == "ERROR"  # no value was ever had: the figure is missing
    assert "kept as it was (reading the native coin on base)" in caplog.text
    assert "secret-key" not in caplog.text


def test_an_unreachable_rpc_names_its_chain_on_every_refresh(
    account: LocalAccount,
    store_path: Path,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A chain id read that fails names its chain, not what the last refresh read."""
    signer, config = make_signer(account, store_path, {"base": ChainW3({})})
    valuer = WalletValuer(config, signer, fetch=Fetch(PRICES))
    valuer.refresh()  # read through to prices

    def unreachable(chain: str) -> t.Any:
        raise ConnectionError("down")

    monkeypatch.setattr(signer, "w3", unreachable)
    valuer.refresh()
    assert "kept as it was (reading the RPC of base)" in caplog.text


def test_a_failed_token_read_names_the_token(
    account: LocalAccount,
    store_path: Path,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One service ERC-20 that fails is named, not only its chain."""
    signer, config = make_signer(account, store_path, {"base": ChainW3({})})
    config.fund_requirements = {"base": {"safe": {USDC: {"threshold": 0, "topup": 0}}}}

    def broken(*_args: t.Any) -> int:
        raise ConnectionError("down")

    monkeypatch.setattr(wallet, "token_decimals", broken)
    WalletValuer(config, signer, fetch=Fetch(PRICES)).refresh()
    assert f"kept as it was (reading {USDC} on base)" in caplog.text


def test_a_missing_price_says_why(
    account: LocalAccount, store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A source answering junk reads differently from a symbol it does not list."""
    signer, config = make_signer(account, store_path, {"base": ChainW3({})})
    WalletValuer(config, signer, fetch=Fetch({COINGECKO_URL: []})).refresh()
    assert "no price for ETH on base (PriceUnavailable: ETH on base <- " in caplog.text
    assert "PriceUnavailable: coingecko" in caplog.text


@pytest.mark.parametrize(
    "answer",
    [
        {"ethereum": 3100},
        {"ethereum": None},
        {"ethereum": {"usd": "x"}},
        json.JSONDecodeError("Expecting value", "<html>", 0),
    ],
    ids=["number", "null", "not-a-price", "not-json"],
)
def test_a_price_answer_of_another_shape_names_its_token(
    account: LocalAccount,
    store_path: Path,
    caplog: pytest.LogCaptureFixture,
    answer: t.Any,
) -> None:
    """A reshaped or non-JSON price body is a missing price for ETH on base, never a crash."""
    signer, config = make_signer(account, store_path, {"base": ChainW3({})})
    WalletValuer(config, signer, fetch=Fetch({COINGECKO_URL: answer})).refresh()
    assert "no price for ETH on base" in caplog.text
    assert "AttributeError" not in caplog.text
    if isinstance(answer, dict):  # a malformed entry is named, not only missing
        assert "skipped unusable CoinGecko prices: ['ethereum']" in caplog.text


def test_a_failed_price_read_is_not_blamed_on_a_chain(
    account: LocalAccount, store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Every chain read fine: the log names the token and sends the operator to the price API."""
    signer, config = make_signer(account, store_path, {"base": ChainW3({})})
    fetch = Fetch({COINGECKO_URL: httpx.ConnectError("down")})
    WalletValuer(config, signer, fetch=fetch).refresh()
    assert (
        "no price for ETH on base (PriceUnavailable: ETH on base <- ConnectError"
        in caplog.text
    )


def test_a_delisted_stock_token_is_named_in_the_log(
    account: LocalAccount, store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A Robinhood 404 for one ticker names that ticker, not just "prices"."""
    url = "https://api.robinhood.com/rhj/prices/TSLA"
    w3 = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({TSLA: ETHER}),
            TSLA.lower(): Token("TSLA", 18, 0),
        },
        balance=0,
    )
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    missing = httpx.HTTPStatusError(
        "404", request=httpx.Request("GET", url), response=httpx.Response(404)
    )
    fetch = Fetch({ROBINHOOD_ASSETS_URL: registry(("TSLA", TSLA)), url: missing})
    WalletValuer(config, signer, fetch=fetch).refresh()
    assert "no price for TSLA on robinhood" in caplog.text


def test_the_safe_nonce_sums_every_chain_carrying_the_safe(
    account: LocalAccount, store_path: Path
) -> None:
    """Chains without a safe are not read."""
    signer, config = make_signer(
        account,
        store_path,
        {
            "base": ChainW3({SAFE: Token("", 0, 3)}),
            "gnosis": ChainW3({SAFE: Token("", 0, 4)}),
        },
    )
    config.chains["celo"] = ChainConfig(rpc_url="http://127.0.0.1:9", safe_address=None)
    assert wallet.agent_safe_nonce(config, signer) == 7


@pytest.mark.parametrize("multiplier", [0, None])
def test_a_held_stock_token_without_a_multiplier_keeps_the_last_figure(
    account: LocalAccount,
    store_path: Path,
    multiplier: int | None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A zero or unread uiMultiplier is never priced at 1."""

    class NoMultiplier(Multicall):
        def aggregate3(self, calls: list) -> Call:
            if calls and calls[0][2][:4] == UI_MULTIPLIER:
                if multiplier is None:
                    return Call([(False, b"") for _ in calls])
                return Call([(True, (0).to_bytes(32, "big")) for _ in calls])
            return super().aggregate3(calls)

    w3 = ChainW3(
        {
            wallet.MULTICALL3.lower(): NoMultiplier({TSLA: ETHER}),
            TSLA.lower(): Token("TSLA", 18, 0),
        },
        balance=0,
    )
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    fetch = Fetch({ROBINHOOD_ASSETS_URL: registry(("TSLA", TSLA))})
    valuer = WalletValuer(config, signer, fetch=fetch)
    valuer.refresh()
    assert valuer.usd is None
    # the read failed, not the price: the log says which
    assert "could not read the uiMultiplier() of TSLA" in caplog.text
    assert "no price for" not in caplog.text


def test_an_unread_stock_token_balance_is_logged(
    account: LocalAccount, store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A balance the batch could not read is left out, and said so."""
    w3 = ChainW3({wallet.MULTICALL3.lower(): Multicall({})}, balance=0)
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    fetch = Fetch({ROBINHOOD_ASSETS_URL: registry(("TSLA", TSLA))})
    valuer = WalletValuer(config, signer, fetch=fetch)
    valuer.refresh()
    assert valuer.usd == Decimal("0")
    assert "Stock Token balances unread, not valued: ['TSLA']" in caplog.text


@pytest.mark.parametrize(
    ("chain", "expected"),
    [
        ("gnosis", Decimal("2")),
        ("polygon", Decimal("1")),
    ],  # 2 xDAI at $1; 2 POL at $0.5
)
def test_native_coins_are_priced_by_their_chain(
    account: LocalAccount, store_path: Path, chain: str, expected: Decimal
) -> None:
    """Price xDAI as a stablecoin, and POL from CoinGecko asked for every id at once."""
    fetch = Fetch({COINGECKO_URL: {"polygon-ecosystem-token": {"usd": "0.5"}}})
    seen: list = []
    original = fetch.__call__

    def recorded(url: str, params: dict | None = None) -> t.Any:
        seen.append(params)
        return original(url, params)

    signer, config = make_signer(account, store_path, {chain: ChainW3({})})
    valuer = WalletValuer(config, signer, fetch=recorded)
    valuer.refresh()
    assert valuer.usd == expected
    if chain == "polygon":
        assert seen == [
            {"ids": "celo,ethereum,polygon-ecosystem-token", "vs_currencies": "usd"}
        ]


def test_a_stock_price_is_fetched_again_only_after_its_ttl(
    account: LocalAccount, store_path: Path
) -> None:
    """The TTL boundary itself is stale: a price exactly PRICE_TTL_SECONDS old is read again."""
    w3 = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({TSLA: ETHER}),
            TSLA.lower(): Token("TSLA", 18, 0),
        },
        balance=0,
    )
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    price_url = "https://api.robinhood.com/rhj/prices/TSLA"
    fetch = Fetch(
        {
            ROBINHOOD_ASSETS_URL: registry(("TSLA", TSLA)),
            price_url: quote("TSLA", "1", "1"),
        }
    )
    now = [0.0]
    valuer = WalletValuer(config, signer, fetch=fetch, clock=lambda: now[0])
    valuer.refresh()
    now[0] = wallet_value.PRICE_TTL_SECONDS - 1
    valuer.refresh()
    assert fetch.calls.count(price_url) == 1
    now[0] = wallet_value.PRICE_TTL_SECONDS
    valuer.refresh()
    assert fetch.calls.count(price_url) == 2


def test_a_token_read_for_one_holder_only_keeps_the_last_figure(
    account: LocalAccount,
    store_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Half a balance is no balance to value."""
    w3 = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({TSLA: ETHER}),
            TSLA.lower(): Token("TSLA", 18, 0),
        },
        balance=0,
    )
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    real = wallet.token_balances

    def one_holder(w3: t.Any, tokens: t.Any, holder: str) -> dict[str, int]:
        return {} if holder.lower() == SAFE else real(w3, tokens, holder)

    monkeypatch.setattr(wallet, "token_balances", one_holder)
    # priced, so only the partial read keeps the figure back
    fetch = Fetch(
        {
            ROBINHOOD_ASSETS_URL: registry(("TSLA", TSLA)),
            "https://api.robinhood.com/rhj/prices/TSLA": quote("TSLA", "1", "1"),
        }
    )
    valuer = WalletValuer(config, signer, fetch=fetch)
    valuer.refresh()
    assert valuer.usd is None
    assert "could not read the Stock Token balances of ['TSLA']" in caplog.text


def test_only_robinhood_chain_listings_are_valued(
    account: LocalAccount, store_path: Path
) -> None:
    """A listing on another chain is not a Stock Token held here."""
    w3 = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({NVDA: ETHER, TSLA: 0}),
            NVDA.lower(): Token("NVDA", 18, 0),
        },
        balance=0,
    )
    signer, config = make_signer(account, store_path, {"robinhood": w3})
    listed = {
        "assets": [
            {
                "tokenSymbol": "NVDA",
                "deployments": [{"chainId": 1, "contractAddress": NVDA}],
            },
            # one listing here, held at zero, so the registry is not unreadable
            {
                "tokenSymbol": "TSLA",
                "deployments": [{"chainId": 4663, "contractAddress": TSLA}],
            },
        ]
    }
    valuer = WalletValuer(config, signer, fetch=Fetch({ROBINHOOD_ASSETS_URL: listed}))
    valuer.refresh()
    assert valuer.usd == Decimal("0")


def test_an_empty_successful_answer_is_no_balance() -> None:
    """A call that succeeds with no 32 bytes is left out, never read as 0."""

    class Empty(Multicall):
        def aggregate3(self, calls: list) -> Call:
            return Call([(True, b"")])

    w3 = ChainW3({wallet.MULTICALL3.lower(): Empty({})})
    assert wallet.token_balances(t.cast(Web3, w3), [TSLA], SAFE) == {}


def test_the_robinhood_facts_match_the_stock_token_skill() -> None:
    """The server cannot import the skill, so its copies are pinned to it."""
    skill = (
        Path(wallet_value.__file__).parent
        / "assets/skills/connect-stocktokens/scripts/stocktokens.py"
    ).read_text()
    assert f'ASSETS_URL = "{wallet_value.ROBINHOOD_ASSETS_URL}"' in skill
    assert f'PRICES_URL = "{wallet_value.ROBINHOOD_PRICES_URL}"' in skill
    assert "MULTIPLIER_SCALE = Decimal(10**18)" in skill
    assert 'SEL_UI_MULTIPLIER = selector("uiMultiplier()")' in skill
    assert wallet.UI_MULTIPLIER_SELECTOR == UI_MULTIPLIER
    assert wallet.BALANCE_OF_SELECTOR == BALANCE_OF
    assert wallet.UI_MULTIPLIER_SCALE == 10**18
    robinhood = chains.chain_info("robinhood")
    assert robinhood is not None
    assert f"CHAIN_ID = {robinhood['chain_id']}" in skill


def test_a_fresh_safe_seeds_zero_and_shows_it(store_path: Path) -> None:
    """A new instance's figure is "0", not hidden."""
    count = LifetimeCount(store_path)
    count.seed(lambda: 0, floor=lambda: Counted(0, 0))
    assert count.value == 0
    valuer = t.cast(t.Any, type("V", (), {"figure": lambda self: None})())
    (metric,) = header_metrics(count, valuer)
    assert (metric["name"], metric["value"]) == ("Transactions", "0")


def test_the_multicall3_and_nonce_abis_encode_what_the_chain_expects() -> None:
    """The fakes take method names, so only web3 itself can check the ABIs' shapes."""
    multicall = Web3().eth.contract(abi=wallet.MULTICALL3_ABI)
    call = (to_checksum_address("0x" + "11" * 20), True, b"\x01")
    encoded = multicall.encode_abi("aggregate3", args=[[call]])
    assert (
        encoded
        == "0x82ad56cb" + eth_abi.encode(["(address,bool,bytes)[]"], [[call]]).hex()
    )
    assert get_abi_output_types(wallet.MULTICALL3_ABI[0]) == ["(bool,bytes)[]"]
    nonce = Web3().eth.contract(abi=wallet.SAFE_NONCE_ABI)
    assert nonce.encode_abi("nonce") == "0xaffed0e0"
    assert get_abi_output_types(wallet.SAFE_NONCE_ABI[0]) == ["uint256"]


def test_a_reverted_read_is_left_out_whatever_its_revert_data() -> None:
    """A revert's Error(string) is over 32 bytes: only `ok` keeps it from reading as a balance."""
    revert = bytes.fromhex("08c379a0") + eth_abi.encode(["string"], ["paused"])
    answers = [(False, revert), (True, (7).to_bytes(32, "big"))]

    class Reverting:
        """A Multicall3 that reverts the first read with an Error(string)."""

        def __init__(self) -> None:
            """Initialize."""
            self.functions = self

        def aggregate3(self, calls: list) -> "Reverting":
            """Take the calls."""
            assert len(calls) == len(answers)
            return self

        def call(self) -> list:
            """Answer the reads."""
            return answers

    w3 = t.cast(t.Any, type("W3", (), {})())
    w3.eth = type("Eth", (), {"contract": lambda self, address, abi: Reverting()})()
    assert wallet.token_balances(w3, [TSLA, USDC], SAFE) == {USDC: 7}


def test_a_string_symbol_is_capped_where_it_is_read() -> None:
    """symbol() is the token's own text: no caller sees more than MAX_SYMBOL_CHARS."""
    long_symbol = "S" * (MAX_SYMBOL_CHARS + 5)
    w3 = ChainW3({USDC: Token(long_symbol, 6, 0)})
    assert (
        wallet.token_symbol(t.cast(t.Any, w3), USDC, "base")
        == long_symbol[:MAX_SYMBOL_CHARS]
    )


def test_wallet_info_answers_a_balance_and_a_token_entry_per_symbol(
    account: LocalAccount, store_path: Path
) -> None:
    """B24: `balances` carries one entry per known token, `tokens` its address and decimals.

    The two key sets agree by construction: a token whose balance the chain
    did not answer is in neither.
    """
    held = {SAFE: 25_000_000, account.address.lower(): 0}
    polygon = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall(
                {PUSD.lower(): 25_000_000, USDC_E.lower(): 5_000_000}
            ),
            PUSD.lower(): Token("pUSD", 6, 0, held=held),
            USDC_E.lower(): Token("USDC.e", 6, 0, held=held),
        },
        balance=7,
    )
    signer, config = make_signer(account, store_path, {"polygon": polygon})

    entry = wallet.tool_overview(config, signer)["chains"]["polygon"]

    assert entry["tokens"] == {
        "pUSD": {"address": PUSD.lower(), "decimals": 6},
        "USDC.e": {"address": USDC_E.lower(), "decimals": 6},
    }
    assert entry["balances"] == {
        "native": "7",
        "eoa_native": "7",
        "pUSD": "25000000",
        "USDC.e": "5000000",
    }
    assert set(entry["balances"]) - {"native", "eoa_native"} == set(entry["tokens"])
    assert entry["native_symbol"] == "POL"
    assert entry["chain_id"] == 137


def test_a_token_the_chain_does_not_answer_for_is_in_neither_map(
    account: LocalAccount, store_path: Path
) -> None:
    """One token's failed read costs that token, never the whole answer."""
    held = {SAFE: 1, account.address.lower(): 0}
    polygon = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({PUSD.lower(): 25_000_000}),
            PUSD.lower(): Token("pUSD", 6, 0, held=held),
            USDC_E.lower(): Token("USDC.e", 6, 0, held=held),
        },
        balance=7,
    )
    signer, config = make_signer(account, store_path, {"polygon": polygon})

    entry = wallet.tool_overview(config, signer)["chains"]["polygon"]

    assert set(entry["tokens"]) == {"pUSD"}
    assert set(entry["balances"]) == {"native", "eoa_native", "pUSD"}


def test_an_unreadable_native_balance_is_an_error_not_a_reported_one(
    account: LocalAccount, store_path: Path
) -> None:
    """B24: an unreadable balance makes the call fail, so no caller reads it as empty.

    `GET /wallet` still reports `balances.error` for the same chain; only the
    tool's answer, which the bench compares, carries the reference's keys.
    """
    polygon = ChainW3({}, balance=0)

    def unreachable(address: str) -> int:
        raise ConnectionError(f"rpc down for {address}")

    polygon.eth.get_balance = unreachable  # type: ignore[method-assign]
    signer, config = make_signer(account, store_path, {"polygon": polygon})

    with pytest.raises(
        wallet.BalanceUnreadable, match=re.escape(wallet.BALANCE_READ_FAILED)
    ):
        wallet.tool_overview(config, signer)

    overview = wallet.wallet_overview(config, signer)
    assert overview["chains"]["polygon"]["balances"] == {
        "error": wallet.BALANCE_READ_FAILED
    }
    assert overview["actionable_chains"] == []


def test_wallet_info_reads_the_chains_at_once_and_answers_in_their_order(
    account: LocalAccount, store_path: Path
) -> None:
    """Each chain's read waits on the other's: it only finishes if both run at once.

    The first configured chain is also the slower one, so an answer ordered
    by completion would put it last.
    """
    # both chains read the safe and the EOA balance: the barrier trips twice
    both = threading.Barrier(2, timeout=5)
    late = threading.Event()

    def chain(balance: int, *, slow: bool) -> ChainW3:
        """Return a chain whose native read meets the other chain's before answering."""
        w3 = ChainW3({}, balance=balance)

        def get_balance(address: str) -> int:
            both.wait()
            if slow:
                late.wait(0.2)
            return balance

        w3.eth.get_balance = get_balance  # type: ignore[method-assign]
        return w3

    signer, config = make_signer(
        account,
        store_path,
        {"polygon": chain(7, slow=True), "gnosis": chain(9, slow=False)},
    )

    answer = wallet.tool_overview(config, signer)

    assert list(answer["chains"]) == ["polygon", "gnosis"]
    assert answer["chains"]["polygon"]["balances"]["native"] == "7"
    assert answer["chains"]["gnosis"]["balances"]["native"] == "9"


def test_one_unreadable_chain_still_fails_the_whole_answer(
    account: LocalAccount, store_path: Path
) -> None:
    """Reading in parallel changes nothing here: a later chain's failure still raises."""
    gnosis = ChainW3({}, balance=0)

    def unreachable(address: str) -> int:
        raise ConnectionError(f"rpc down for {address}")

    gnosis.eth.get_balance = unreachable  # type: ignore[method-assign]
    signer, config = make_signer(
        account, store_path, {"polygon": ChainW3({}, balance=7), "gnosis": gnosis}
    )

    with pytest.raises(
        wallet.BalanceUnreadable, match=re.escape(wallet.BALANCE_READ_FAILED)
    ):
        wallet.tool_overview(config, signer)


def test_a_token_with_no_readable_symbol_is_not_a_known_token(
    account: LocalAccount, store_path: Path
) -> None:
    """A token that cannot name itself is left out; the chain still answers."""
    held = {SAFE: 1, account.address.lower(): 0}
    polygon = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({PUSD.lower(): 1, USDC_E.lower(): 1}),
            PUSD.lower(): Token("", 6, 0, held=held),
            USDC_E.lower(): Token("USDC.e", 6, 0, held=held),
        },
        balance=7,
    )
    signer, config = make_signer(account, store_path, {"polygon": polygon})

    entry = wallet.tool_overview(config, signer)["chains"]["polygon"]

    assert set(entry["tokens"]) == {"USDC.e"}
    assert set(entry["balances"]) == {"native", "eoa_native", "USDC.e"}


def test_a_chain_with_no_safe_has_no_holder_and_so_no_token(
    account: LocalAccount, store_path: Path
) -> None:
    """`safe` and `native` are null there, and no token is read for nobody."""
    polygon = ChainW3({PUSD.lower(): Token("pUSD", 6, 11)}, balance=7)
    signer, config = make_signer(account, store_path, {"polygon": polygon})
    config.chains["polygon"] = ChainConfig(rpc_url="http://127.0.0.1:9")

    answer = wallet.tool_overview(config, signer)
    entry = answer["chains"]["polygon"]

    assert entry["safe"] is None
    assert entry["balances"] == {"native": None, "eoa_native": "7"}
    assert entry["tokens"] == {}
    assert answer["actionable_chains"] == []


def test_a_symbol_two_known_tokens_answer_to_names_neither(
    account: LocalAccount, store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Keeping one would make an intent's token key depend on the read order (B18).

    The symbol is one the well-known table does not name; a name it does is
    the table's token (the test below).
    """
    held = {SAFE: 1, account.address.lower(): 0}
    polygon = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({PUSD.lower(): 1, USDC_E.lower(): 1}),
            PUSD.lower(): Token("STABLE", 6, 0, held=held),
            USDC_E.lower(): Token("STABLE", 6, 0, held=held),
        },
        balance=7,
    )
    signer, config = make_signer(account, store_path, {"polygon": polygon})

    with caplog.at_level("WARNING", logger="agent"):
        entry = wallet.tool_overview(config, signer)["chains"]["polygon"]
        resolved = signer.token_by_symbol("polygon", "STABLE")

    assert entry["tokens"] == {}
    assert resolved is None
    assert "STABLE names 2 known tokens on polygon" in caplog.text


def test_a_name_in_the_well_known_table_is_the_tables_token_whatever_answers_to_it(
    account: LocalAccount, store_path: Path
) -> None:
    """On Polygon a skill's USDC.e answers "USDC" too; "USDC" is still USDC."""
    held = {SAFE: 1, account.address.lower(): 0}
    polygon = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({USDC_E.lower(): 1}),
            USDC_E.lower(): Token("USDC", 6, 0, held=held),
        },
        balance=7,
    )
    signer, _ = make_signer(account, store_path, {"polygon": polygon})

    usdc = tokens_module.WELL_KNOWN_TOKENS["polygon"]["USDC"].address.lower()
    assert signer.token_by_symbol("polygon", "USDC") == usdc
    assert signer.token_by_symbol("polygon", "usdc.e") == USDC_E.lower()


GNOSIS_KNOWN = {
    symbol: token.address.lower()
    for symbol, token in tokens_module.WELL_KNOWN_TOKENS["gnosis"].items()
}
NO_RULE = FundRequirement(threshold=0, topup=0)


def _gnosis(
    account: LocalAccount, store_path: Path, funded: dict[str, t.Any]
) -> tuple[Signer, AppConfig]:
    """Return a Gnosis signer whose service funds `funded` (address -> fake, or None)."""
    gnosis = ChainW3({a: tok for a, tok in funded.items() if tok is not None})
    signer, config = make_signer(account, store_path, {"gnosis": gnosis})
    config.fund_requirements = {"gnosis": {"safe": {a: NO_RULE for a in funded}}}
    return signer, config


def test_a_symbol_no_known_token_answers_is_looked_up_in_the_well_known_table(
    account: LocalAccount, store_path: Path
) -> None:
    """An agent can name a chain's common tokens without the service listing them."""
    signer, _ = _gnosis(account, store_path, {})
    assert signer.token_by_symbol("gnosis", "weth") == GNOSIS_KNOWN["WETH"]
    assert signer.token_by_symbol("gnosis", " USDC.E ") == GNOSIS_KNOWN["USDC.e"]
    assert signer.token_by_symbol("Gnosis", "WETH") == GNOSIS_KNOWN["WETH"]
    assert signer.token_by_symbol("gnosis", "DOGE") is None  # in no table
    assert signer.token_by_symbol("mainnet", "WETH") is None  # a chain it has none for


def test_a_name_in_the_well_known_table_comes_before_a_known_token_answering_to_it(
    account: LocalAccount, store_path: Path
) -> None:
    """A name means one token: the table's, whatever a service token calls itself."""
    own = "0x" + "4e" * 20
    signer, _ = _gnosis(account, store_path, {own: Token("OLAS", 18, 0)})
    assert signer.token_by_symbol("gnosis", "OLAS") == GNOSIS_KNOWN["OLAS"]


def test_a_symbol_two_known_tokens_share_is_the_tables_when_the_table_names_it(
    account: LocalAccount, store_path: Path
) -> None:
    """The ambiguity a shared symbol() leaves is no ambiguity for a name the table has."""
    one, two = "0x" + "4e" * 20, "0x" + "4f" * 20
    funded = {one: Token("USDC", 6, 0), two: Token("USDC", 6, 0)}
    signer, _ = _gnosis(account, store_path, funded)
    assert signer.token_by_symbol("gnosis", "USDC") == GNOSIS_KNOWN["USDC"]


@pytest.mark.parametrize("symbol", ["xDAI", "XDAI", " xdai "])
def test_the_chains_native_symbol_is_the_native_coin(
    account: LocalAccount, store_path: Path, symbol: str
) -> None:
    """`wallet_info` names the native coin by `native_symbol`; an intent may too."""
    signer, _ = _gnosis(account, store_path, {})
    assert signer.token_by_symbol("gnosis", symbol) == "native"
    assert signer.token_by_symbol("gnosis", "ETH") is None  # another chain's coin
    assert signer.token_by_symbol("mainnet", "ETH") is None  # a chain Connect lacks


def test_a_known_token_answering_to_the_native_symbol_keeps_it(
    account: LocalAccount, store_path: Path
) -> None:
    """What resolved before still does: the service's token, not the native coin."""
    own = "0x" + "4e" * 20
    signer, _ = _gnosis(account, store_path, {own: Token("xDAI", 18, 0)})
    assert signer.token_by_symbol("gnosis", "xDAI") == own


def test_a_native_symbol_two_known_tokens_share_stays_refused(
    account: LocalAccount, store_path: Path
) -> None:
    """A shared symbol resolves to neither, as before; the native coin is no tiebreak."""
    one, two = "0x" + "4e" * 20, "0x" + "4f" * 20
    funded = {one: Token("xDAI", 18, 0), two: Token("xDAI", 18, 0)}
    signer, _ = _gnosis(account, store_path, funded)
    assert signer.token_by_symbol("gnosis", "xDAI") is None


def test_a_known_token_that_cannot_be_read_answers_to_nothing(
    account: LocalAccount, store_path: Path
) -> None:
    """A service token with no readable symbol() does not hide the native coin."""
    signer, _ = _gnosis(account, store_path, {"0x" + "4e" * 20: None})
    assert signer.token_by_symbol("gnosis", "xDAI") == "native"


def test_the_well_known_table_is_neither_listed_nor_valued(
    account: LocalAccount, store_path: Path
) -> None:
    """`wallet_info` and the wallet value read the known tokens only, as before."""
    _, config = _gnosis(account, store_path, {})
    assert tokens_module.erc20_assets(config, "gnosis") == []


def test_every_chain_names_each_well_known_token_once() -> None:
    """One address per name and one name per address, on every chain, OLAS among them."""
    for chain, table in tokens_module.WELL_KNOWN_TOKENS.items():
        assert "OLAS" in table, chain
        addresses = [token.address.lower() for token in table.values()]
        assert len(set(addresses)) == len(addresses), chain
        assert len({s.casefold() for s in table}) == len(table), chain
        for symbol, token in table.items():  # a mistyped digit breaks the checksum
            assert to_checksum_address(token.address) == token.address, (chain, symbol)


def test_known_token_entries_are_complete() -> None:
    """Every entry has its address, symbol, name and decimals, and no two share a name."""
    assert set(tokens_module.WELL_KNOWN_TOKENS) == set(chains.SUPPORTED_CHAINS)
    for chain, rows in tokens_module.WELL_KNOWN_TOKENS.items():
        table = tokens_module.known_token_table(chain)
        assert [entry["symbol"] for entry in table.values()] == list(rows), chain
        for address, entry in table.items():
            assert re.fullmatch(r"0x[0-9a-f]{40}", address), (chain, address)
            assert set(entry) == {"symbol", "name", "decimals", "usd_stable"}
            assert entry["name"].strip(), (chain, address)
            dollars = entry["symbol"] in {"USDC", "USDC.e", "USDG", "USDT"}
            assert entry["decimals"] == (6 if dollars else 18), (chain, address)
        names = [entry["name"] for entry in table.values()]
        assert len(set(names)) == len(names), chain


# what each symbol is called, and where a chain's own token has another name
KNOWN_NAMES = {
    "WETH": "Wrapped Ether",
    "USDC": "USD Coin",
    "USDG": "Global Dollar",
    "USDT": "USDT0",
    "OLAS": "Autonolas",
    "WXDAI": "Wrapped xDAI",
    "sDAI": "Savings xDAI",
    "GNO": "Gnosis",
    "WPOL": "Wrapped POL",
}
CHAIN_NAMES = {
    ("gnosis", "USDC"): "USD//C on xDai",
    ("gnosis", "USDC.e"): "Gnosis xDAI Bridged USDC",
    ("mode", "USDC"): "Mode Bridged USDC",
    ("optimism", "USDC.e"): "Optimism Bridged USDC",
    ("polygon", "USDC.e"): "Polygon Bridged USDC",
}


def test_each_known_token_has_its_own_name() -> None:
    """A name on the wrong token would show one token as another."""
    for chain, rows in tokens_module.WELL_KNOWN_TOKENS.items():
        for symbol, token in rows.items():
            expected = CHAIN_NAMES.get((chain, symbol)) or KNOWN_NAMES[symbol]
            assert token.name == expected, (chain, symbol)


# every address, written out: one on the wrong symbol is still a valid address
KNOWN_ADDRESSES = {
    "arbitrum": {
        "WETH": "0x82af49447d8a07e3bd95bd0d56f35241523fbab1",
        "USDC": "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
        "OLAS": "0x064f8b858c2a603e1b106a2039f5446d32dc81c1",
    },
    "base": {
        "WETH": "0x4200000000000000000000000000000000000006",
        "USDC": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        "OLAS": "0x54330d28ca3357f294334bdc454a032e7f353416",
    },
    "celo": {
        "WETH": "0xd221812de1bd094f35587ee8e174b07b6167d9af",
        "USDC": "0xceba9300f2b948710d2653dd7b07f33a8b32118c",
        "OLAS": "0xacffae8e57ec6e394eb1b41939a8cf7892dbdc51",
    },
    "ethereum": {
        "WETH": "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
        "USDC": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
        "USDG": "0xe343167631d89b6ffc58b88d6b7fb0228795491d",
        "OLAS": "0x0001a500a6b18995b03f44bb040a5ffc28e45cb0",
    },
    "gnosis": {
        "WXDAI": "0xe91d153e0b41518a2ce8dd3d7944fa863463a97d",
        "USDC": "0xddafbb505ad214d7b80b1f830fccc89b60fb7a83",
        "USDC.e": "0x2a22f9c3b484c3629090feed35f17ff8f88f76f0",
        "sDAI": "0xaf204776c7245bf4147c2612bf6e5972ee483701",
        "GNO": "0x9c58bacc331c9aa871afd802db6379a98e80cedb",
        "WETH": "0x6a023ccd1ff6f2045c3309768ead9e68f978f6e1",
        "OLAS": "0xce11e14225575945b8e6dc0d4f2dd4c570f79d9f",
    },
    "mode": {
        "WETH": "0x4200000000000000000000000000000000000006",
        "USDC": "0xd988097fb8612cc24eec14542bc03424c656005f",
        "OLAS": "0xcfd1d50ce23c46d3cf6407487b2f8934e96dc8f9",
    },
    "optimism": {
        "WETH": "0x4200000000000000000000000000000000000006",
        "USDC": "0x0b2c639c533813f4aa9d7837caf62653d097ff85",
        "USDC.e": "0x7f5c764cbc14f9669b88837ca1490cca17c31607",
        "OLAS": "0xfc2e6e6bcbd49ccf3a5f029c79984372dcbfe527",
    },
    "polygon": {
        "WPOL": "0x0d500b1d8e8ef31e21c99d1db9a6444d3adf1270",
        "USDC": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
        "USDC.e": "0x2791bca1f2de4661ed88a30c99a7a9449aa84174",
        "USDT": "0xc2132d05d31c914a87c6611c10748aeb04b58e8f",
        "WETH": "0x7ceb23fd6bc0add59e62ac25578270cff1b9f619",
        "OLAS": "0xfef5d947472e72efbb2e388c730b7428406f2f95",
    },
    "robinhood": {
        "WETH": "0x0bd7d308f8e1639fab988df18a8011f41eacad73",
        "USDG": "0x5fc5360d0400a0fd4f2af552add042d716f1d168",
        "OLAS": "0x092963938debd8013a2e545b3549f8a5ec0d2286",
    },
}


def test_each_known_token_has_its_own_address() -> None:
    """An address under the wrong symbol would send an intent to another token."""
    table = {
        chain: {symbol: token.address.lower() for symbol, token in rows.items()}
        for chain, rows in tokens_module.WELL_KNOWN_TOKENS.items()
    }
    assert table == KNOWN_ADDRESSES


def test_a_known_token_table_is_found_by_its_chain_in_any_case() -> None:
    """As an intent's symbol is; a chain it does not hold has an empty one."""
    gnosis = tokens_module.known_token_table("gnosis")
    assert tokens_module.known_token_table("Gnosis") == gnosis != {}
    assert tokens_module.known_token_table("mainnet") == {}


def test_usd_stable_matches_stablecoin_table() -> None:
    """Only the USD stablecoins are marked, with the decimals a dollar amount is read by."""
    marked = set()
    for chain in tokens_module.WELL_KNOWN_TOKENS:
        for address, entry in tokens_module.known_token_table(chain).items():
            decimals = tokens_module.usd_stablecoin_decimals(chain, address)
            assert entry["usd_stable"] is (decimals is not None), (chain, address)
            if entry["usd_stable"]:
                assert entry["decimals"] == decimals, (chain, address)
                marked.add(entry["symbol"])
    assert marked == {"USDC", "USDC.e", "USDG", "USDT"}


@pytest.mark.parametrize(
    ("chain", "symbol", "address"),
    [
        ("gnosis", "USDC", "0xddafbb505ad214d7b80b1f830fccc89b60fb7a83"),
        ("gnosis", "usdc.e", "0x2a22f9c3b484c3629090feed35f17ff8f88f76f0"),
        ("optimism", "USDC", "0x0b2c639c533813f4aa9d7837caf62653d097ff85"),
        ("optimism", "USDC.e", "0x7f5c764cbc14f9669b88837ca1490cca17c31607"),
        ("polygon", "USDC", "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359"),
        ("polygon", "USDC.e", "0x2791bca1f2de4661ed88a30c99a7a9449aa84174"),
        ("polygon", "usdt", "0xc2132d05d31c914a87c6611c10748aeb04b58e8f"),
        ("Base", "olas", "0x54330d28ca3357f294334bdc454a032e7f353416"),
    ],
)
def test_symbol_lookup_unchanged(
    account: LocalAccount, store_path: Path, chain: str, symbol: str, address: str
) -> None:
    """A symbol in an intent resolves to the table's address, with no chain read."""
    signer, _ = make_signer(account, store_path, {chain.lower(): ChainW3({})})
    assert signer.token_by_symbol(chain, symbol) == address


def test_wallet_lists_known_tokens(account: LocalAccount, store_path: Path) -> None:
    """Every token of the table is there, by lowercase address, in the agreed shape."""
    signer, config = make_signer(account, store_path, {"gnosis": ChainW3({})})

    known = wallet.wallet_overview(config, signer)["chains"]["gnosis"]["known_tokens"]

    assert set(known) == set(GNOSIS_KNOWN.values())
    assert known["0x2a22f9c3b484c3629090feed35f17ff8f88f76f0"] == {
        "symbol": "USDC.e",
        "name": "Gnosis xDAI Bridged USDC",
        "decimals": 6,
        "usd_stable": True,
    }
    assert known[GNOSIS_KNOWN["OLAS"]] == {
        "symbol": "OLAS",
        "name": "Autonolas",
        "decimals": 18,
        "usd_stable": False,
    }


def test_wallet_chain_without_table(account: LocalAccount, store_path: Path) -> None:
    """A configured chain the table does not hold answers an empty one."""
    signer, config = make_signer(account, store_path, {"testchain": ChainW3({})})
    entry = wallet.wallet_overview(config, signer)["chains"]["testchain"]
    assert entry["known_tokens"] == {}


def test_known_tokens_survive_failed_read(
    account: LocalAccount, store_path: Path
) -> None:
    """The table is read from no chain, so an unreachable one still has it."""
    gnosis = ChainW3({})

    def unreachable(address: str) -> int:
        raise ConnectionError(f"rpc down for {address}")

    gnosis.eth.get_balance = unreachable  # type: ignore[method-assign]
    signer, config = make_signer(account, store_path, {"gnosis": gnosis})

    entry = wallet.wallet_overview(config, signer)["chains"]["gnosis"]

    assert entry["balances"] == {"error": wallet.BALANCE_READ_FAILED}
    assert entry["known_tokens"] == tokens_module.known_token_table("gnosis") != {}


@pytest.mark.parametrize("extras", [True, False])
def test_wallet_info_has_no_known_tokens(
    account: LocalAccount, store_path: Path, extras: bool
) -> None:
    """The tool's answer, which the bench compares, does not carry the table."""
    signer, config = make_signer(account, store_path, {"gnosis": ChainW3({})})
    answer = wallet.tool_overview(config, signer, extras=extras)
    assert "known_tokens" not in json.dumps(answer)


def test_symbols_differing_only_in_case_resolve_to_neither(
    account: LocalAccount, store_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Both are listed under their own spelling; a lookup cannot tell them apart."""
    held = {SAFE: 1, account.address.lower(): 0}
    polygon = ChainW3(
        {
            wallet.MULTICALL3.lower(): Multicall({PUSD.lower(): 1, USDC_E.lower(): 1}),
            PUSD.lower(): Token("stable", 6, 0, held=held),
            USDC_E.lower(): Token("STABLE", 6, 0, held=held),
        },
        balance=7,
    )
    signer, config = make_signer(account, store_path, {"polygon": polygon})

    with caplog.at_level("WARNING", logger="agent"):
        entry = wallet.tool_overview(config, signer)["chains"]["polygon"]
        resolved = signer.token_by_symbol("polygon", "StAbLe")

    assert set(entry["tokens"]) == {"stable", "STABLE"}
    assert resolved is None
    assert "StAbLe names 2 known tokens on polygon" in caplog.text


def test_a_chain_with_no_known_token_is_not_read_for_one(
    account: LocalAccount, store_path: Path
) -> None:
    """No Multicall3 call at all: `wallet_info` on such a chain costs two reads."""
    multicall = Multicall({})
    gnosis = ChainW3({wallet.MULTICALL3.lower(): multicall}, balance=7)
    signer, config = make_signer(account, store_path, {"gnosis": gnosis})

    entry = wallet.tool_overview(config, signer)["chains"]["gnosis"]

    assert entry["tokens"] == {}
    assert entry["balances"] == {"native": "7", "eoa_native": "7"}
    assert multicall.calls == []
