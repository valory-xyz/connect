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

"""Quote and swap Robinhood Chain stock tokens through the Universal Router.

Usage:
    python swap.py quote --symbol NVDA --usdg 1000
    python swap.py buy   --symbol NVDA --usdg 1000 [--slippage 0.5] [--dry-run]
    python swap.py sell  --symbol NVDA --shares 4.7 [--slippage 0.5] [--dry-run]
    ... [--separate-approvals] to approve on-chain without asking for a permit
    (a buy or sell whose permit the signer refuses falls back to this itself)
"""

import argparse
import contextlib
import json
import sys
import typing as t

from web3 import Web3
from web3.exceptions import Web3Exception

import _bootstrap  # noqa: F401  pylint: disable=unused-import  # isort: split

import cli  # noqa: E402  pylint: disable=wrong-import-position
import evm  # noqa: E402  pylint: disable=wrong-import-position
import permit  # noqa: E402  pylint: disable=wrong-import-position
import pools  # noqa: E402  pylint: disable=wrong-import-position
import router  # noqa: E402  pylint: disable=wrong-import-position
import stocktokens  # noqa: E402  pylint: disable=wrong-import-position
import uniswap  # noqa: E402  pylint: disable=wrong-import-position

CHAIN = stocktokens.CHAIN
USDG = stocktokens.USDG
# Pearl's feed titles, from the server's feed.TRADE_TITLES
TITLE_BOUGHT: t.Final = "Bought a Stock Token"
TITLE_SOLD: t.Final = "Sold a Stock Token"
# the labels of their card fields
TOKEN_LABEL: t.Final = "Token"
AMOUNT_LABEL: t.Final = "Amount"
FAILURE_REASONS = {
    evm.REVERTED_ON_CHAIN: "A transaction of the trade reverted.",
    evm.REVERTED_BEFORE_SIGNING: "The trade would revert, so it was not sent.",
    evm.REFUSED_BEFORE_SIGNING: "The trade was refused before it was signed.",
}


def _failure_reason(exc: evm.SendError) -> str:
    """Return the short reason a failed trade's card shows, from how its send failed."""
    return FAILURE_REASONS.get(exc.outcome, "The trade was not sent.")


def _usdg_balance(w3: Web3, safe: str) -> t.Optional[int]:
    """Read the safe's USDG in base units, or None when it cannot be read."""
    try:
        return evm.raw_balance_of(w3, USDG, safe)
    except (OSError, ValueError, Web3Exception, evm.SwapError) as exc:
        # only the card's amount depends on it, never the trade; read after the
        # send on a sell, so a closed stderr must not stop the card either
        with contextlib.suppress(OSError):
            print(f"warning: could not read {safe}'s USDG ({exc})", file=sys.stderr)
        return None


def _usdg_shown(amount: int, decimals: int, exact: bool) -> str:
    """Format a USDG amount for the card; `~` marks the quote, not what arrived."""
    return f"{'' if exact else '~'}{amount / 10**decimals:,.2f} USDG"


def _sell_amount(
    before: t.Optional[int], after: t.Optional[int], quoted: int, decimals: int
) -> str:
    """Show the USDG a sell received, from the safe's balance; else the quote."""
    if before is not None and after is not None and after > before:
        return _usdg_shown(after - before, decimals, exact=True)
    return _usdg_shown(quoted, decimals, exact=False)


MAX_GAP_CEILING_BPS = 1000.0


class Plan(t.TypedDict):
    """A priced, encoded trade and the calls that would execute it."""

    symbol: str
    pool: uniswap.Pool
    amount_in: int
    quoted_out: int
    reference_out: int
    minimum_out: int
    implied_price: t.Optional[float]
    robinhood_bid: float
    robinhood_ask: float
    price_gap_bps: float
    price_warning: str
    slippage: float
    max_gap_bps: float
    token: str
    multiplier: str
    pending_multiplier: str
    permit: str
    deadline: int
    calls: list[evm.Call]


def reference_units(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    symbol: str,
    multiplier: str,
    amount: int,
    decimals_in: int,
    decimals_out: int,
    buying: bool,
) -> tuple[int, float, float]:
    """Compute what Robinhood's own price says this trade should return.

    Raises:
        SwapError: when the ticker is halted at Robinhood.
    """
    bid, ask, halted = stocktokens.reference_price(symbol, multiplier)
    if halted:
        raise evm.SwapError(f"{symbol} is halted at Robinhood; refusing to trade")
    whole_in = amount / 10**decimals_in
    reference_out = (whole_in / ask) if buying else (whole_in * bid)
    return int(reference_out * 10**decimals_out), bid, ask


def plan_swap(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
    w3: Web3,
    symbol: str,
    token_in: str,
    token_out: str,
    amount: int,
    slippage: float,
    account: str,
    refresh: bool = False,
    max_gap_bps: float = stocktokens.MAX_PRICE_GAP_BPS,
    signer: t.Any = None,
    separate_approvals: bool = False,
    dry_run: bool = False,
) -> Plan:
    """Pick a pool, price the trade against Robinhood, and build the calls.

    Raises:
        SwapError: for an unknown or untradable ticker; the helpers raise it
            for a halted ticker, a dislocated pool, a refused signature or bad
            calldata.
    """
    evm.check_slippage(slippage)
    if not 0 < max_gap_bps <= MAX_GAP_CEILING_BPS:
        raise evm.SwapError(
            f"a {max_gap_bps} bps dislocation limit is outside "
            f"0..{MAX_GAP_CEILING_BPS}; widening it that far turns the guard off"
        )
    asset = stocktokens.lookup(symbol)
    candidates = pools.cached_discover(w3, asset["address"], "USDG", refresh)
    pool, quoted_out = uniswap.best_route(
        w3, stocktokens.CHAIN_ID, token_in, token_out, amount, candidates
    )
    decimals_in = evm.token_decimals(w3, token_in)
    decimals_out = evm.token_decimals(w3, token_out)
    buying = token_out == asset["address"]
    multiplier = stocktokens.token_multiplier(w3, asset["address"])
    reference, bid, ask = reference_units(
        symbol, multiplier, amount, decimals_in, decimals_out, buying
    )
    gap = stocktokens.check_price_gap(quoted_out, reference, max_gap_bps)
    floor = evm.apply_slippage(quoted_out, slippage)

    def route(separate: bool) -> router.RouterSwap:
        return router.router_swap(
            w3,
            signer,
            account,
            stocktokens.CHAIN_ID,
            pool,
            token_in,
            token_out,
            amount,
            floor,
            separate,
            dry_run=dry_run,
        )

    try:
        routed = route(separate_approvals)
    except permit.PermitRefused as exc:
        # refused while planning, before anything was sent: the same trade
        # with its allowance as an on-chain approval needs no signature
        print(
            f"NOTE: the signer will not sign the permit ({exc.__cause__ or exc}); "
            "approving in a separate transaction instead (one more call)",
            file=sys.stderr,
        )
        routed = route(True)
    shares_out = quoted_out / 10**decimals_out
    whole_in = amount / 10**decimals_in
    plan: Plan = {
        "symbol": symbol,
        "pool": pool,
        "amount_in": amount,
        "quoted_out": quoted_out,
        "reference_out": reference,
        "minimum_out": floor,
        "implied_price": (whole_in / shares_out) if buying and shares_out else None,
        "robinhood_bid": bid,
        "robinhood_ask": ask,
        "price_gap_bps": round(gap, 1),
        "slippage": slippage,
        "max_gap_bps": max_gap_bps,
        "token": asset["address"],
        "multiplier": multiplier,
        "pending_multiplier": asset["pending_multiplier"],
        "price_warning": (
            f"pool is {gap:.0f} bps worse than Robinhood's price; say so before "
            f"trading size"
            if gap > stocktokens.WARN_PRICE_GAP_BPS
            else ""
        ),
        "permit": routed.permit,
        "deadline": routed.deadline,
        "calls": routed.calls,
    }
    return plan


def _cmd_quote(args: argparse.Namespace) -> int:
    """Price a buy without building or sending anything."""
    w3, _ = evm.connect(CHAIN)
    asset = stocktokens.lookup(args.symbol)
    amount = evm.to_base_units(w3, USDG, args.usdg)
    candidates = pools.cached_discover(w3, asset["address"], "USDG", args.refresh)
    pool, out = uniswap.best_route(
        w3, stocktokens.CHAIN_ID, USDG, asset["address"], amount, candidates
    )
    decimals = evm.token_decimals(w3, asset["address"])
    multiplier = stocktokens.token_multiplier(w3, asset["address"])
    reference, bid, ask = reference_units(
        args.symbol,
        multiplier,
        amount,
        evm.token_decimals(w3, USDG),
        decimals,
        buying=True,
    )
    shares = out / 10**decimals
    print(
        json.dumps(
            {
                "symbol": args.symbol,
                "usdg_in": args.usdg,
                "shares_out": shares,
                "implied_price": args.usdg / shares if shares else None,
                "robinhood_bid": bid,
                "robinhood_ask": ask,
                "multiplier": multiplier,
                "price_gap_bps": round(stocktokens.price_gap_bps(out, reference), 1),
                "pool": pool,
                "candidates": len(candidates),
            },
            indent=2,
        )
    )
    return 0


def _run_plan(
    args: argparse.Namespace, token_in: str, token_out: str, amount: int
) -> int:
    """Build a swap and, unless it is a dry run, send and confirm its calls."""
    w3, signer = evm.connect(CHAIN)
    safe = signer.chain_info(CHAIN)["safe"]
    plan = plan_swap(
        w3,
        args.symbol,
        token_in,
        token_out,
        amount,
        args.slippage,
        safe,
        args.refresh,
        args.max_gap_bps,
        signer,
        args.separate_approvals,
        args.dry_run,
    )
    cli.print_plan(plan)
    if args.dry_run:
        evm.print_dry_run(plan["calls"])
        return 0
    buying = token_in == USDG
    title: evm.TradeTitle = TITLE_BOUGHT if buying else TITLE_SOLD

    def fields(amount: str) -> list[evm.FeedField]:
        return [
            {"label": TOKEN_LABEL, "value": args.symbol},
            {"label": AMOUNT_LABEL, "value": amount},
        ]

    before = None if buying else _usdg_balance(w3, safe)
    # read before the send: nothing that only builds the card may fail after it
    decimals = evm.token_decimals(w3, USDG)
    # the card's Amount is in USDG: spent on a buy, the quote on a sell until it lands
    attempted = (
        f"{args.usdg:,.2f} USDG"
        if buying
        else _usdg_shown(plan["quoted_out"], decimals, exact=False)
    )
    # the approvals and the swap are one trade: one card, and no Sent funds
    with signer.action("stocktokens") as action:
        try:
            evm.send_calls(w3, signer, plan["calls"])
        except evm.SendError as exc:
            if exc.inert:
                action.report(title, fields(attempted), _failure_reason(exc))
            raise
        received = (
            attempted
            if buying
            else _sell_amount(
                before, _usdg_balance(w3, safe), plan["quoted_out"], decimals
            )
        )
        action.report(title, fields(received))
    return 0


def _cmd_buy(args: argparse.Namespace) -> int:
    """Spend USDG on a stock token."""
    w3, _ = evm.connect(CHAIN)
    amount = evm.to_base_units(w3, USDG, args.usdg)
    token = stocktokens.lookup(args.symbol)["address"]
    return _run_plan(args, USDG, token, amount)


def _cmd_sell(args: argparse.Namespace) -> int:
    """Sell a stock token back into USDG."""
    w3, _ = evm.connect(CHAIN)
    token = stocktokens.lookup(args.symbol)["address"]
    amount = evm.to_base_units(w3, token, args.shares)
    return _run_plan(args, token, USDG, amount)


def main() -> int:
    """Entry point."""
    parser = argparse.ArgumentParser(description="stock-token swaps")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--symbol", required=True)
    common.add_argument("--refresh", action="store_true")
    trade = argparse.ArgumentParser(add_help=False)
    trade.add_argument("--slippage", type=float, default=0.5)
    trade.add_argument("--dry-run", action="store_true")
    trade.add_argument(
        "--max-gap-bps", type=float, default=stocktokens.MAX_PRICE_GAP_BPS
    )
    trade.add_argument("--separate-approvals", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)
    quote = sub.add_parser("quote", parents=[common])
    quote.add_argument("--usdg", type=float, required=True)
    quote.set_defaults(func=_cmd_quote)
    buy = sub.add_parser("buy", parents=[common, trade])
    buy.add_argument("--usdg", type=float, required=True)
    buy.set_defaults(func=_cmd_buy)
    sell = sub.add_parser("sell", parents=[common, trade])
    sell.add_argument("--shares", type=float, required=True)
    sell.set_defaults(func=_cmd_sell)
    args = parser.parse_args()
    try:
        result: int = args.func(args)
    except evm.SwapError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return result


if __name__ == "__main__":
    sys.exit(main())
