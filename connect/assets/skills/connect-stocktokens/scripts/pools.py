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

"""Pool discovery for Robinhood Chain stock tokens.

Usage:
    python pools.py list --symbol NVDA [--refresh]
    python pools.py census [--limit 25] [--quote USDG|WETH]

Depth does not compare across versions: v2/v3 report the quote asset in the
pool, v4 reports in-range liquidity because its funds sit in the singleton.
"""

import argparse
import json
import sys
import time
import typing as t
from pathlib import Path

from eth_abi import encode as abi_encode
from web3 import Web3

import _bootstrap  # noqa: F401  pylint: disable=unused-import  # isort: split

import evm  # noqa: E402  pylint: disable=wrong-import-position
import state  # noqa: E402  pylint: disable=wrong-import-position
import stocktokens  # noqa: E402  pylint: disable=wrong-import-position
import uniswap  # noqa: E402  pylint: disable=wrong-import-position

CACHE_NAME = "stocktokens.pools.json"
CACHE_MAX_AGE_S = 3600.0
# tickers a census reads per batch: each is about ten lookups and a few
# depth reads, so one batch stays a modest eth_call
CENSUS_BATCH = 20


def cache_file() -> Path:
    """Where the pool cache lives: the session folder, whatever the cwd.

    The folder is `evm.session_folder`'s (the folder of $OCB_MCP_CONFIG
    when that is set, else the workspace root, the nearest marked folder,
    the cwd outside one), found without reading the MCP config or its token.
    """
    try:
        return evm.session_folder() / CACHE_NAME
    except OSError:  # the cwd itself is gone
        return Path(CACHE_NAME)


def _depths(
    w3: Web3,
    quote: str,
    pools: t.Sequence[t.Union[uniswap.PoolV2, uniswap.PoolV3]],
    decimals: int,
) -> list[float]:
    """Each pool's quote-asset balance in whole units, read in one Multicall3 batch.

    Raises:
        SwapError: when a read reverts or answers less than a word.
    """
    if not pools:
        return []
    answers = evm.multicall(
        w3,
        [
            (quote, evm.SEL_BALANCE_OF + abi_encode(["address"], [pool["address"]]))
            for pool in pools
        ],
    )
    depths = []
    for pool, (ok, raw) in zip(pools, answers):
        if not ok or len(raw) < 32:
            raise evm.SwapError(
                f"{quote} did not answer balanceOf({pool['address']}); "
                f"it may not be a token here"
            )
        depths.append(int.from_bytes(raw[:32], "big") / 10**decimals)
    return depths


def discover(w3: Web3, token: str, quote_name: str = "USDG") -> list[uniswap.Pool]:
    """Candidate pools for a ticker, with a live depth reading for the priced ones."""
    quote = stocktokens.QUOTE_ASSETS[quote_name]
    candidates = uniswap.discover(w3, stocktokens.CHAIN_ID, token, quote)
    _read_depths(w3, quote, [candidates])
    return _ranked(candidates, quote_name, quote)


def discover_many(
    w3: Web3, tokens: t.Sequence[str], quote_name: str = "USDG"
) -> list[list[uniswap.Pool]]:
    """`discover` for several tickers: one batch of lookups, one of depths."""
    quote = stocktokens.QUOTE_ASSETS[quote_name]
    found = uniswap.discover_many(w3, stocktokens.CHAIN_ID, tokens, quote)
    _read_depths(w3, quote, found)
    return [_ranked(candidates, quote_name, quote) for candidates in found]


def _read_depths(w3: Web3, quote: str, found: t.Sequence[list[uniswap.Pool]]) -> None:
    """Set every priced pool's live `quote_depth`, all of them in one batch."""
    priced: list[t.Any] = [
        c for candidates in found for c in candidates if c["version"] != "v4"
    ]
    if not priced:
        return
    decimals = evm.token_decimals(w3, quote)
    for candidate, depth in zip(priced, _depths(w3, quote, priced, decimals)):
        candidate["quote_depth"] = depth


def _ranked(
    candidates: list[uniswap.Pool], quote_name: str, quote: str
) -> list[uniswap.Pool]:
    """Priced pools by depth, then v4 by liquidity, each tagged with its quote."""
    priced = [c for c in candidates if c["version"] != "v4"]
    singleton = [c for c in candidates if c["version"] == "v4"]
    priced.sort(key=lambda c: float(c.get("quote_depth", 0.0)), reverse=True)
    singleton.sort(key=lambda c: int(c["liquidity"]), reverse=True)
    found: list[uniswap.Pool] = [*priced, *singleton]
    for pool in found:
        pool["quote"] = quote_name
        pool["quote_address"] = quote
    return found


def _validated(raw: t.Any, token: str, quote_name: str) -> list[uniswap.Pool]:
    """Pools read back from disk, checked before they can reach the router.

    The cache is a plain file in the agent's workspace, so an entry is untrusted
    input, and ``verify_execute`` cannot be what validates it: that compares
    the calldata against this same entry. Every field discovery would have
    chosen is therefore re-derived or re-checked here, and every address is
    re-derived from this ticker's own pair, so an entry cannot price a pool
    the trade will not route through.

    Raises:
        SwapError: when an entry is not a pool discovery wrote.
    """
    if not isinstance(raw, list):
        raise evm.SwapError(f"cached pools are {type(raw).__name__}, expected a list")
    quote = stocktokens.QUOTE_ASSETS[quote_name]
    for pool in raw:
        version = pool.get("version") if isinstance(pool, dict) else None
        if version not in uniswap.SWAP_COMMANDS:
            raise evm.SwapError(f"cached pool has version {version!r}")
        if pool.get("quote_address") != quote or pool.get("quote") != quote_name:
            raise evm.SwapError(f"cached {version} pool is not quoted in {quote_name}")
        if version == "v2":
            if pool.get("fee") != uniswap.V2_FEE:
                raise evm.SwapError(
                    f"cached v2 pool has fee {pool.get('fee')!r}; discovery only "
                    f"ever writes {uniswap.V2_FEE}"
                )
            _check_address(
                pool, uniswap.pair_address(stocktokens.CHAIN_ID, token, quote)
            )
        if version == "v3":
            if pool.get("fee") not in uniswap.V3_FEES:
                raise evm.SwapError(
                    f"cached v3 pool has fee {pool.get('fee')!r}; discovery only "
                    f"ever writes {uniswap.V3_FEES}"
                )
            _check_address(
                pool,
                uniswap.pool_address(stocktokens.CHAIN_ID, token, quote, pool["fee"]),
            )
        if version == "v4":
            tier = (pool.get("fee"), pool.get("tick_spacing"))
            if tier not in uniswap.V4_TIERS:
                raise evm.SwapError(
                    f"cached v4 pool has tier {tier!r}; discovery only ever "
                    f"writes {uniswap.V4_TIERS}"
                )
            if pool.get("hooks") != uniswap.NO_HOOKS:
                raise evm.SwapError(
                    f"cached v4 pool carries hooks {pool.get('hooks')!r}; discovery "
                    f"only ever writes hook-less pools"
                )
            derived = uniswap.v4_pool_id(
                token, quote, tier[0], tier[1], uniswap.NO_HOOKS
            )
            if pool.get("pool_id") != "0x" + derived.hex():
                raise evm.SwapError(
                    f"cached v4 pool_id {pool.get('pool_id')!r} is not the id its "
                    f"own PoolKey derives"
                )
    pools: list[uniswap.Pool] = raw
    return pools


def _check_address(pool: dict[str, t.Any], derived: str) -> None:
    """Refuse a cached v2/v3 address that is not the one its pair derives.

    Raises:
        SwapError: when the address is missing, malformed or someone else's.
    """
    raw = pool.get("address")
    try:
        cached = Web3.to_checksum_address(raw) if isinstance(raw, str) else None
    except ValueError:
        cached = None
    if cached != derived:
        raise evm.SwapError(
            f"cached {pool['version']} pool address {raw!r} is not {derived}, "
            f"the pool this pair and fee derive"
        )


def _load_cache(path: Path) -> dict[str, t.Any]:
    """Read cached discovery, or an empty book when there is none or it is corrupt."""
    if not path.exists():
        return {}
    try:
        cached = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"pool cache unusable ({exc}); rediscovering", file=sys.stderr)
        return {}
    return cached if isinstance(cached, dict) else {}


def cached_discover(
    w3: Web3, token: str, quote_name: str = "USDG", refresh: bool = False
) -> list[uniswap.Pool]:
    """Discovery behind an hour-long cache; the public RPC rate-limits hard."""
    path = cache_file()
    cache = _load_cache(path)
    cached = None if refresh else _fresh(cache, token, quote_name)
    if cached is not None:
        return cached
    pools = discover(w3, token, quote_name)
    cache[f"{token}:{quote_name}"] = {
        "fetched_at": time.time(),
        "block": w3.eth.block_number,
        "pools": pools,
    }
    state.write_json_atomic(path, cache)
    return pools


def _fresh(
    cache: dict[str, t.Any], token: str, quote_name: str
) -> list[uniswap.Pool] | None:
    """Return a ticker's cached pools while they are under an hour old, else None."""
    entry = cache.get(f"{token}:{quote_name}")
    if isinstance(entry, dict):
        age = time.time() - float(entry.get("fetched_at", 0.0))
        if 0 <= age < CACHE_MAX_AGE_S:
            return _validated(entry.get("pools"), token, quote_name)
    return None


def cached_discover_many(
    w3: Web3, tokens: t.Sequence[str], quote_name: str = "USDG", refresh: bool = False
) -> t.Iterator[tuple[str, list[uniswap.Pool]]]:
    """`cached_discover` for many tickers, yielding each ticker's pools in order.

    The tickers whose cache is stale are read `CENSUS_BATCH` at a time, each
    batch one Multicall3 of lookups and one of depths. The cache file is
    written after each batch is read and before its tickers are yielded, even
    when the read fails partway, so a census that stops early, or whose
    caller stops pulling, keeps what it read.
    """
    path = cache_file()
    cache = _load_cache(path)
    block = None
    for start in range(0, len(tokens), CENSUS_BATCH):
        batch = tokens[start : start + CENSUS_BATCH]
        known = {
            token: None if refresh else _fresh(cache, token, quote_name)
            for token in batch
        }
        stale = [token for token, pools in known.items() if pools is None]
        if stale:
            block = w3.eth.block_number if block is None else block
            try:
                for token, pools in zip(stale, discover_many(w3, stale, quote_name)):
                    known[token] = pools
                    cache[f"{token}:{quote_name}"] = {
                        "fetched_at": time.time(),
                        "block": block,
                        "pools": pools,
                    }
            finally:
                state.write_json_atomic(path, cache)
        for token in batch:
            yield token, known[token] or []


def _cmd_list(args: argparse.Namespace) -> int:
    """Print every candidate pool for one ticker."""
    asset = stocktokens.lookup(args.symbol)
    w3, _ = evm.connect(stocktokens.CHAIN)
    print(
        json.dumps(
            {
                "symbol": args.symbol,
                "token": asset["address"],
                "multiplier": stocktokens.token_multiplier(w3, asset["address"]),
                "pending_multiplier": asset["pending_multiplier"],
                "quote": args.quote,
                "pools": cached_discover(
                    w3, asset["address"], args.quote, args.refresh
                ),
            },
            indent=2,
        )
    )
    return 0


def _cmd_census(args: argparse.Namespace) -> int:
    """Walk the registry and report where liquidity actually sits."""
    registry = stocktokens.asset_registry()
    w3, _ = evm.connect(stocktokens.CHAIN)
    rows = []
    walked = list(registry.items())[: args.limit]
    read = cached_discover_many(
        w3, [asset["address"] for _, asset in walked], args.quote, args.refresh
    )
    for done, ((symbol, _), (_, found)) in enumerate(zip(walked, read), start=1):
        depth = sum(float(p.get("quote_depth", 0.0)) for p in found)
        rows.append((depth, symbol, found))
        # each ticker as it is read, so a long walk shows progress; the
        # ranking below is what stdout carries
        print(
            f"census {done}/{len(walked)}: {symbol} {depth:,.0f} {args.quote}",
            file=sys.stderr,
            flush=True,
        )
    rows.sort(reverse=True, key=lambda row: row[0])
    for depth, symbol, found in rows:
        versions = ",".join(sorted({str(p["version"]) for p in found})) or "none"
        print(
            f"{symbol:<8} {depth:>14,.0f} {args.quote:<5} "
            f"{len(found):>2} pools  {versions}"
        )
    return 0


def main() -> int:
    """Entry point."""
    parser = argparse.ArgumentParser(description="stock-token pool discovery")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--quote", choices=sorted(stocktokens.QUOTE_ASSETS), default="USDG"
    )
    common.add_argument("--refresh", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)
    listing = sub.add_parser("list", parents=[common])
    listing.add_argument("--symbol", required=True)
    listing.set_defaults(func=_cmd_list)
    census = sub.add_parser("census", parents=[common])
    census.add_argument("--limit", type=int, default=25)
    census.set_defaults(func=_cmd_census)
    args = parser.parse_args()
    try:
        result: int = args.func(args)
    except evm.SwapError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return result


if __name__ == "__main__":
    sys.exit(main())
