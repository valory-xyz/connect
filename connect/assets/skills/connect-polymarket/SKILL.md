---
name: connect-polymarket
description: Trade on Polymarket as this Olas Pearl agent (not in OCB, where only lookups, wrapping and redeeming work) — discover markets, manage the deposit wallet, place and sell bets, sweep funds back to the service safe, and redeem winnings. All signing goes through the pearl-connect signing service; no key material ever enters this session.
---

# Trading on Polymarket (connect-polymarket)

Polymarket's CLOB v2 accepts orders funded by a **DepositWallet (DW)** — a
per-owner smart wallet deployed by Polymarket's factory — signed with
signature type 3 (`POLY_1271`). For this agent, the DW is owned by the agent
EOA and every signature (CLOB auth, orders, DW batches, relayer challenges,
safe transactions) is produced by the connect signer. You compose; it signs.

**In OCB, this skill can't trade.** You are in OCB when `$OCB_MCP_CONFIG` is
set. If the user wants a trade there, tell them before any research: orders
need signatures that OCB doesn't allow, and Claude Code and Codex can make
them. In OCB, `deposit_wallet.py ensure`, every `trade.py` command, and
`funds.py top-up`, `sweep` and `return-position` stop with a message and send
nothing. Never move money or positions into the deposit wallet another way:
they can't be brought back from OCB. `markets.py`, `positions.py`,
`redeem.py`, `funds.py balances` and `wrap`, and `deposit_wallet.py status`
(without the relayer's registration) work.

## Step zero — before researching anything

Call `wallet_info` and confirm `polygon` is in `actionable_chains`. Do this
before looking at a single market: the answer costs one call, and if it is no,
every bit of research after it is wasted.

Nothing here is a setting anyone turns on — the Polygon RPC always ships. Read
`not_actionable_because` for the reason rather than guessing it: no Polygon
safe and no POL for gas are the operator's to fix, so report them and stop,
but an unreadable-balances reason is a failing RPC — retry that one before
telling anybody the chain is unavailable.

## The funds flow — follow it exactly

This mirrors the Olas Polystrat agent, and it exists for one
reason: **the service safe is the only wallet recoverable if the agent EOA
is lost.** The DW is owned by the bare EOA, so money must never sit there
longer than a trade needs.

```
USDC.e in safe --wrap--> pUSD in safe --top-up--> DW --buy--> position in DW
                                                                   |
     pUSD in safe <--redeem-- position in safe <------sweep--------+
```

1. `funds.py wrap` — the safe wraps its USDC.e into pUSD (the v2 collateral).
2. `funds.py top-up --amount X` — the safe sends the DW exactly what the
   next buy needs.
3. `trade.py buy/sell/limit` — trade on the CLOB, funded by the DW.
4. `funds.py sweep` — **always, after trading**: returns the DW's pUSD *and*
   bought positions to the safe. Cancel any resting limit orders first —
   sweep refuses while orders are open (their collateral/shares must stay in
   the DW to settle), unless you pass `--force`. Selling happens before
   sweeping (the shares must be in the DW when a sell matches).
5. `redeem.py all` — after market resolution, the safe redeems its winning
   positions for pUSD. A resolved v2 market's losing side stays listed as
   redeemable: it pays nothing, and `all` lists it under `skipped`. To claim
   one v2 position, pass the `position_id` from `redeem.py list` to
   `redeem --position-id`.

Re-running after a failure is **not** uniformly a no-op — check what a step
actually did before repeating it:

- **Safe to re-run:** `deposit_wallet.py ensure` (it looks for an
  existing DW and approvals on chain first) and `funds.py sweep` (moves
  whatever is there). These converge. If `ensure` stops because a deploy
  failed or did not confirm in time, run it again, even after
  `receipt pending`. If the signer refused the deploy (a guardrail or
  token rule), tell the user, and run it again only once it is allowed. If
  `ensure` cannot save `polymarket/state.json`, it stops and names the file:
  that has to be fixed first.
- **NOT idempotent — a re-run repeats the action:** `funds.py wrap` /
  `top-up` / `return-position` and `redeem.py` each send a fresh transaction
  every run, and `trade.py buy` / `sell` / `limit` place a *new* order each
  run. Every fund-moving command fails loudly (non-zero exit) if its
  transaction does not confirm on-chain, so a failure is visible — inspect
  the reported tx before re-running, or you may double-spend / double-order.
  An order the CLOB refuses (`not_enough_balance`, `fok_not_filled`,
  `fak_not_filled` and the other refusal codes) also exits non-zero, a buy,
  a sell or a limit order alike, after printing the CLOB's reply: nothing was
  placed, so fix what the refusal names before placing it again.
  A `placement uncertain` failure from `trade.py` means the order may be live:
  do not re-run it until the on-chain check it names, run after a minute or so
  (a fill reaches the chain after the match), shows what happened, and for a
  limit order tell the user rather than placing it again.

## Scripts (`scripts/`)

Run them from anywhere in the workspace (they locate `.mcp.json` upwards).

| Script | What it does |
|---|---|
| `deposit_wallet.py status\|ensure` | `ensure` finds the agent's DW, or, once it knows the record can be saved, deploys it via the relayer proxy if there is none, and grants its trading approvals (idempotent: run it before trading, it adds any approval the DW lacks); `status` reports the DW on record |
| `funds.py balances\|wrap\|top-up\|sweep\|return-position` | Treasury flows between safe and DW; `return-position` stages an already-swept position back in the DW for selling |
| `markets.py list\|market\|group\|book\|price` | Market discovery and prices (public reads); `list --query` searches, `list --ends-within 48h\|7d\|2w` filters by resolution date, `group` lists a neg-risk market's siblings |
| `trade.py quote\|buy\|sell\|limit\|order\|cancel` | CLOB orders (POLY_1271, DW-funded); `quote` prices a buy without placing it; market orders take `--order-type fok\|fak`, limit orders `gtc\|gtd --expires-in` |
| `positions.py positions\|trades` | Portfolio reads (indexed, with an on-chain confirmation) |
| `redeem.py list\|approve\|redeem\|all` | Redeem resolved positions from the safe |
| `pm_common.py` | Print every contract and API host this skill uses, named (reference only, no network) |
| `netcheck.py` | Prove Polymarket is reachable before blaming the venue |
| `bootstrap_env.sh` | Create/reuse the venv and export the TLS trust store |

### Python environment — one command, then reuse it

`bootstrap_env.sh` builds a virtualenv with the packages the scripts need
(Polymarket SDK, web3, requests) and prints the environment to adopt. Run it
once per shell — it is idempotent and reuses what it built:

```bash
eval "$(bash scripts/bootstrap_env.sh)"   # sets $PY, SSL_CERT_FILE, REQUESTS_CA_BUNDLE
"$PY" scripts/markets.py list             # run every script with "$PY"
```

The skill needs Python 3.11+. When there is no usable venv and the bootstrap
refuses an older Python, retrying with the same `python3` won't help: tell the
user, and only with their explicit OK install one (`uv python install 3.11`
needs no admin rights), then build the venv with it, which later runs reuse:
`eval "$(CONNECT_PYTHON="$(uv python find 3.11)" bash scripts/bootstrap_env.sh)"`.

Don't skip the `eval`: `SSL_CERT_FILE` points at certifi's CA bundle, without
which a pyenv or source-built Python fails every HTTPS call with
`CERTIFICATE_VERIFY_FAILED` — an error that reads like a venue outage but is
a local gap.

The venv is `.venv` in the folder of `$OCB_MCP_CONFIG` when it is set,
else at this workspace's root (`polymarket/state.json` stays in the
workspace root that the skill finds from where it runs, whether or not
`$OCB_MCP_CONFIG` is set): persistent, so it survives
restarts, and outside `.claude/skills/` and `.agents/skills/`, which the
server overwrites on every boot. Override with `CONNECT_POLYMARKET_VENV`;
never install into the system Python.

A typical first session, with `$PY` exported as above:

```bash
"$PY" scripts/netcheck.py                  # optional: prove the network works
"$PY" scripts/deposit_wallet.py ensure     # before trading: DW + approvals
"$PY" scripts/funds.py wrap                # USDC.e → pUSD in the safe
"$PY" scripts/markets.py list --query "bitcoin"
"$PY" scripts/trade.py quote --token-id <id> --usd 10   # fee, shares, top-up
"$PY" scripts/funds.py top-up --amount 10
"$PY" scripts/trade.py buy --token-id <id> --usd 10
"$PY" scripts/funds.py sweep               # position → safe
# ...after resolution:
"$PY" scripts/redeem.py all
```

### Prices: which number is real

Two sources disagree, and only one of them is tradeable.

- **`outcome_prices_indicative`** is Gamma's cached snapshot. Never quote it
  as the current price.
- **`live_prices`** is the CLOB's own top of book — `best_bid`, `best_ask`,
  `mid` — fetched on every `list`/`market`/`group` call unless you pass
  `--no-live`. If it could not be fetched you get `live_prices_error`
  instead, which means "unknown", not "the cache is fine".
- A taker **pays `best_ask`** and **receives `best_bid`**. The CLOB's raw
  `/price?side=buy` returns the best *bid*, which is why `markets.py price`
  takes no `--side` and labels both sides instead.
- `markets.py group` sums the siblings' first-outcome prices. A neg-risk
  group should sum to ~1.0; a sum well off that means the set is incomplete
  or the prices aren't live.

Before any buy, `trade.py quote --token-id <id> --usd <n>` returns the fill
price, the taker fee, the estimated shares and `shortfall_usd` — the exact
amount to pass to `funds.py top-up`.

### Only v1 and binary v2 markets are tradeable

Gamma names a market's protocol version in `version`. Neg-risk and
combinatorial `v2` markets settle on contracts this skill does not sign for.
`markets.py list` leaves them out, and `trade.py quote/buy/sell/limit` refuses
a token that no open v1 or binary v2 market lists. Relay that refusal to the
user rather than retrying.

### Portfolio reads lag the chain

`positions.py` reads Polymarket's indexer, which trails the chain by seconds
to minutes. An empty list right after a confirmed fill means "not indexed
yet", never "no position".

- It re-checks any token you may hold on-chain, in both the
  safe and the DW, and reports each hit under `onchain_check.held`. Treat
  those as authoritative where they disagree with `positions`.
- **`location: deposit_wallet` means the position is unswept** — it still
  needs `funds.py sweep`.
- `--token-ids <id>` confirms a specific token.
- `onchain_check` is missing only under `--no-onchain`: nothing was verified.

## Prerequisites — check before starting, report blocks honestly

- **Signing allowed by the guardrail.** Order signing, CLOB auth, DW batches
  and relayer challenges are all raw-digest signatures, and the safe legs
  (wrap, top-up, redeem) are safe calls — any of them may be refused by the
  operator's guardrail settings, with the violated rule named. OCB allows no
  raw-digest signature (see the top of this file). You cannot
  lift a restriction, and never ask the user for a password: Connect takes
  none.
- **Polygon actionable.** The step-zero check above.
- **Funding.** The operator funds the safe (USDC.e or pUSD) through Pearl.
- **Relayer proxy reachable.** DW operations go through Valory's predict-api
  proxy (Polymarket's DW relayer needs a Builder key that can't ship in a
  desktop app). Override with `POLYMARKET_RELAYER_PROXY_URL` if instructed.
- **Network reachable.** Some networks block Polymarket, which looks nothing
  like the venue's 403 — connections hang or fail TLS. Test it by making a
  request, not by inspecting DNS:

  ```bash
  "$PY" scripts/netcheck.py
  ```

  It resolves each host, completes a real HTTPS request, and says which layer
  failed. **Identical IP addresses across the three hosts are normal** —
  Cloudflare fronts all of them from one anycast address — so matching
  addresses are never evidence of interception. A genuine block is the
  operator's to fix; nothing here can route around it.
- **Geoblocking.** Polymarket rejects order placement from the US, UK and
  ~30 other jurisdictions by IP (close-only). A `403`/geoblock error on
  order posting is the venue's policy, not a bug — report it to the operator
  and do not attempt to circumvent it.

## Ground rules

- The safe holds the funds; the DW is a per-trade buffer. **Never leave
  balances or positions in the DW after trading — sweep.**
- `polymarket/state.json` caches the DW address and CLOB API creds
  (revocable API credentials, never key material). Don't commit it; don't
  hand-edit it.
- Amount semantics: buys use pUSD (`--usd`), sells move shares
  (`--shares`) — same as the Polystrat agent.
- Taker fees are per-market: `fee = shares × rate × (p·(1-p))^exponent`,
  where the rate is 0.07 for crypto, 0.05 for sports/culture, 0.04 for
  politics/finance, 0 for geopolitics (makers pay nothing). The CLOB's
  marketable-order minimum is $1 **after** the fee reserve, so when the DW
  balance equals the bet, a $1 bet shrinks below the minimum and is rejected
  (`trade.py quote` computes the exact figures). Resting limit orders reserve
  the same per-market fee on top of `price × size`. In short: **never buy
  with the DW's full balance** — leave the fee room above the bet.
- pUSD has **no unwrap**: the onramp is wrap-only. The exit back to USDC is
  a DEX swap (Uniswap v3 pUSD/USDC pools) or selling positions and
  withdrawing pUSD as-is.
- A command waits at most 100 s for its receipts in all (time a send waits
  on your approval is not counted; the relayed deploy and approvals in
  `deposit_wallet.py` and `funds.py sweep` keep their own 300 s waits).
  A receipt not in by then prints
  `sent, receipt pending: transaction <hash>` and the command stops
  (`redeem.py all` first prints what it redeemed so far). Check that hash
  with `transaction_status`; do not rerun until it has landed or failed
  (`deposit_wallet.py ensure` is the exception for its deploy: run it again).
- Report every order response, tx hash and failure honestly. A guardrail
  refusal names the violated rule — relay it to the user rather than
  retrying around it.
- For everything else on-chain (balances via MCP, mech requests, other
  chains), use the pearl-connect skill; this one is Polymarket only.
