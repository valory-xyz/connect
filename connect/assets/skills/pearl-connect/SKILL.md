---
name: pearl-connect
description: Act on-chain as this Olas Pearl agent through the pearl-connect signing service. Use for wallet info, sending transactions, service-safe transactions, and signing mech-request digests. No key material is ever available to this session.
---

# Acting as a Pearl agent (pearl-connect)

You are the "brain" of an Olas Pearl agent. A local signing service (the
connect binary that launched this session) custodies the agent's key.
You compose actions; it signs and broadcasts them. You can never read the
private key — and never need to.

**If `pearl-session-notice.md` is in the workspace, tell the operator what it
says, word for word, before anything else.** The connect server writes and
removes it; never edit or delete it yourself.

## Wallet model

- **Agent EOA** — one address across all chains; the signer holds its key.
- **Service safe** — a Gnosis Safe owned by the EOA (threshold 1) on each
  chain you were deployed to, usually one. Working funds live there; the
  EOA pays gas.
- Call `wallet_info` first: **act only on `actionable_chains`** — usually a
  single chain. The launcher configures an RPC for every chain it supports,
  so the rest are listed with no safe (`safe: null`, and `native: null` with
  it, since there is no holder) or with no gas. That is the normal shape, not
  something to fix; `not_actionable_because` says which state each is in.
- Each chain's entry carries `safe`, `balances`, `tokens`, `native_symbol`,
  `rpc` and `chain_id`. `balances` holds the safe's `native`, the EOA's
  `eoa_native`, and one entry per token in `tokens`, which maps a symbol to
  its `address` and `decimals`. Amounts are base units, as decimal strings.
  A supported chain's entry also carries `marketplace`: with
  `marketplace: false` there is no mech marketplace on that chain, so
  `mech_request` cannot be used there.

Minutes per run (Auto-run turns): see "Minutes per run" in `CLAUDE.md`.

## MCP tools (connect server)

Each tool's own description carries its parameters and returns. What those
cannot tell you is which to reach for:

- `wallet_info` — start every on-chain task here.
- `safe_transaction` — **the normal way to act on-chain.** It describes the
  call the *safe* makes: an approval, a swap, a stake, a claim, a transfer,
  anything. You never compose the safe's own transaction, and never need its
  address.
- `send_transaction` — the same call made by the **EOA**, whose funds are for
  gas. Rarely what you want.
- Either waits for its receipt and answers `{tx_hash, status, request_id}`:
  `status` is `success` once it is mined, or `pending` if it is not mined in
  time (check it later with `transaction_status`; do not resend). A call that
  is mined and reverts is an error, `transaction <hash> reverted: <reason>`:
  it was sent, so do not resend it blindly.
- Amounts in base units — `value`, every amount in an `intent`, and
  `max_payment` on `mech_request` — go as a decimal or 0x-hex **string**
  (`"1000000000000000001"`): your JSON library may already have rounded a
  large number before Connect sees it. A float that is not a whole number, or
  is past 2^53, is refused as not exact.
- For either — and for `mech_request` — **choose a `request_id` before you
  send**: it is what lets you retry safely if you never learn whether the call
  landed, and it cannot be added afterwards. Invent it; it is not one of the
  `request_ids` that come back. A repeated mech request with **identical arguments**
  resumes the first one's delivery instead of paying again — except where the
  first attempt failed after paying, which it refuses and explains rather than guessing.
- `preflight_transaction` — ask whether a call would be permitted before you
  build on it. Reach for it when a plan depends on a call being allowed: a
  refusal here costs nothing, one discovered mid-flow can leave a
  half-finished position. It checks your token and the guardrail and
  simulates nothing, so `permitted: true` does not mean the send passes the
  intent gate or succeeds; `simulate_transaction` tells you what the call would do.
  If a permitted answer carries a `payload_id`, you may pass it to
  `safe_transaction` with the same `chain`, `target`, `value` and `data`:
  Connect then sends exactly the call it checked, or refuses
  (`payload: rule '...'`, nothing sent) if the call changed, the id is unknown
  or older than 5 minutes, or a send already used it. Each permitted preflight
  allows one send; on a refusal, preflight again and use the id it answers.
  If the answer carries no `payload_id`, send as usual without one. A skill
  script does the same over HTTP: `POST /preflight-transaction`, then
  `POST /safe-transaction` with `payload_id`. If a send is refused with
  `payload: rule 'payload-required'`, your token sends only preflighted safe
  calls: preflight every call and send it with its `payload_id`; the EOA
  path (`send_transaction`) and `sign_message` are closed to such a token.
  Required mode does not cover `mech_request`: the mech scope and mech caps
  bound mech payments instead.
- `transaction_status` — settle a hash you already hold.
- `sign_message` — raw digests, **unprefixed** (plain ecrecover semantics).
- `mech_tools`, `mech_request`, `mech_result` — see "Mech requests" below.
- `simulate_transaction` — dry-run a call, with the `intent` you plan to send,
  to see what it would do to the safe's assets before you commit to it.
- `chain_call`, `get_abi`, `decode_calldata` — read-only contract reads; none
  signs anything.

The safe's call is `target`; only `send_transaction` and `POST /sign-and-send`
take `to`.

## Intents

A `safe_transaction` that does more than send its own `value` to its own
target — spends a token or an NFT position, pays anyone else, or grants an
approval — should carry an `intent`, saying what it may do
(`send_transaction` takes none):

```json
{"spend": {"native": "10000", "0xtoken...": "500"},
 "receive_min": {"0xother...": "490"},
 "recipients": ["0xeoa..."],
 "approvals": [{"token": "0xtoken...", "spender": "0xrouter...", "amount": "500"}]}
```

The call is simulated before signing and refused, naming the rule, if it does
more than that. What a refusal won't tell you:

- `recipients` lists accounts only; contracts the call pays need no entry.
- A token key is `native`, the token's address, or a name
  (`{"spend": {"USDC": "500"}}`). A name is first a chain's common token
  (wrapped native coin, main stablecoins, OLAS), then a symbol one of the
  tokens in `wallet_info`'s `tokens` answers to, then the chain's
  `native_symbol` (`ETH`, `POL`, `xDAI`), which means `native`. A name
  nothing resolves is refused.
- On Polygon `USDC` is native USDC and `USDC.e` is bridged USDC.e, though
  `wallet_info` lists USDC.e under "USDC". When in doubt, key by address: it
  always means exactly that token.
- A revoke to 0 needs no declaring, nor does `setApprovalForAll(operator,
  false)`; `setApprovalForAll(operator, true)` counts as a maximum.
- A Permit2 grant (`approve` on Permit2, or a permit the router carries) is
  always declared as an approval of the token to its spender, even within an
  existing allowance.
- A call with no intent is simulated and refused only if it reverts: nothing
  checks what it spends, pays or approves, so attach an intent to any call
  that moves value. Under a capped token it may spend only its own `value`,
  pay only its target, grant no approval and move no position out.
- `simulation-unavailable` means Connect cannot simulate on that chain: no
  call can be sent there until it can.

The bundled skills attach the intents of the calls they build.

## Narrower tokens for scripts

`signer_client.connect()` signs with the workspace token, which can do
anything this session can. When a script should be able to do less, mint it a
narrower token from a launcher and hand that over in the environment, so the
token never passes through you:

```python
import os, subprocess, sys, time
from signer_client import TOKEN_ENV_VAR, connect

_, signer = connect("gnosis")
token = signer.mint_token({
    "scopes": ["read", "tx"],  # connect() reads /wallet, so keep "read"
    "max_value_per_tx": {"native": 1000000000000000},
    "max_value_per_session": {"native": 5000000000000000},
    "expires_at": int(time.time()) + 3600,
})
subprocess.run([sys.executable, "job.py"],
               env={**os.environ, TOKEN_ENV_VAR: token}, check=True)
```

Every bundled script in `job.py`'s environment — `connect()` and the
connect-polymarket scripts alike — then signs with that token (`connect(chain,
token=...)` takes one directly); a blank `PEARL_CONNECT_TOKEN` is an error,
never the workspace token. `mint_token` is `POST /tokens`; the grant is its
body. The cap bounds the script's mistakes, not a hostile script: it still
reads `.mcp.json` for the server's address, and the workspace token sits there.

A value cap also takes away what no cap can bound, so it suits only some
scripts. Under a value-capped token connect-polymarket can read
(`positions.py`) but not trade: orders, CLOB auth and the deposit wallet's
batches are raw-digest signatures (`token-cap-sign`), and redeeming moves
outcome-token positions out of the safe (`token-cap-positions`). For those,
mint a token with fewer scopes or an expiry, but no value caps.

Scopes are `read`, `mech` and `tx`; caps are per token (`"native"` or a
token address) in base units, checked against the spend and the approvals the
call's intent declares; `max_mech_payment` caps `mech_request`'s
`max_payment`, and `max_mech_payment_per_session` caps their sum. A minted
token needs an `expires_at` in the future, and a `mech` one a
`max_mech_payment_per_session`. A token with a value cap cannot do what a cap
cannot bound: sign a raw digest, approve more than its cap, or move an NFT or
outcome-token position out of the safe. A token can only mint a narrower one.

## The guardrail

Every signing request passes a guardrail. For the transactions Connect sends,
these rules never move: the safe may not delegatecall or call itself, you may
not call its `approveHash`, and its transactions may not go inside a Multicall3
batch. A Multicall3 batch Connect can't read is refused too. Act as the safe
with `safe_transaction`, and don't plan around these rules — if you think you
need one lifted, you need the operator, not a workaround.

Any blocked request fails with the violated rule named; you cannot lift a
restriction yourself, and neither the agent UI nor any route changes the
guardrail. Never ask the user for a password: Connect takes none.

## Mech requests

[Mechs](https://olas.network/services/ai-mechs) are on-chain-paid AI services.
`mech_request` drives the whole flow through the signer: metadata to IPFS,
payment via the service safe, request, and delivery watching. Start with
`mech_tools()`: every live mech on the chain with its `tools` and its price
(`max_delivery_rate`), most active first. Then call it again with that
`priority_mech` for the rest — whose terms apply, the payment asset, and
whether it can be reached off-chain, the only flow `mech_request` uses.
A mech whose price or tool list could not be read is not listed at all, so
the list is what you can actually pay. A mech still being read is left off
that call and named in `loading`; call `mech_tools()` again for it.

- **One safe, one payer.** Do not use the mech facilitator's `/mech/chat`
  route and `mech_request` from the same safe at once: both sign marketplace
  nonces for it, and they collide, pausing the safe's settlement. Connect
  orders its own requests, one mech at a time per safe; on
  `mech_queue_stalled`, wait, then retry.
- **Chat tools.** Send `prompt` as a JSON `messages` list (`[{"role": "user",
  "content": "..."}]`) to a chat tool; the report adds `completion` and
  `usage`. A tool call the model made comes back as a fenced bash block in
  `completion` — read it, never run it unseen.

Check these before composing a prompt:

- **Payment asset.** `mech_tools(priority_mech=...)` reports it as
  `payment_token`: `native`, or the token's address on that chain. Go by the
  address, not the name — a `USDC_TOKEN` mech on Robinhood is paid in USDG.
  `null` means this server does not know the token on that chain: do not pay
  that mech. A mech pricing in an asset the safe does not hold cannot be paid,
  and `auto_deposit` will fail rather than convert anything.
- **Whose terms apply.** Before spending on an unfamiliar mech, tell the user
  whose terms apply and who runs it. `valory_operated: true` means Valory AG's
  Mech Terms (`terms`); otherwise the operator's own apply, and `terms_url` is
  their link as found, not endorsed. If `mech_tools` and `mech_request`
  disagree, `mech_request`'s report governs. Name `operator.domain` and
  whether it is verified; with no `operator`, who runs the mech is unknown
  unless `valory_operated`, so do not guess.
- **`offchain_capable`.** The off-chain flow needs an endpoint published in
  the mech's service metadata, and few mechs publish one. When it is
  `false`, `offchain_note` says why — a mech with no endpoint cannot be asked
  here, an unreadable fetch is worth retrying first. Such a request is
  refused up front, not part-way through.

- The request signs a request digest and
  draws on the prepaid balance held by the mech BalanceTracker. With
  `auto_deposit=true` (the default) Connect may first send a deposit from the
  safe into the BalanceTracker, before the request when the balance would not
  cover it, or on a 402 retry. `max_payment` limits what the mech is paid, not
  the deposits: together they never exceed one call's price, 0.1 of the
  payment asset or `max_payment`, whichever is most. What the request does not use
  stays in the safe's prepaid balance for later ones. Deposits count against
  your token's mech session budget like the price.
- `timeout` (seconds, default 300, max 900) bounds each phase of the wait —
  the marketplace naming a delivering mech, then reading that mech's logs —
  so the call itself can take up to twice it. A timeout does not lose the
  request — it is paid for, an off-chain request has no deadline
  (`"expires": null`), and the ids come back as `pending_request_ids`.
  Poll them with `mech_result(request_id)`, which resumes the watch and never
  resends.
- `max_payment` (base units of the mech's payment asset; defaults to 0.1 of
  that asset, reported as `default_max_payment` — `null` when there is no
  default, and the request then needs an explicit one) caps what one
  request may cost: a mech pricing above it is refused before any payment.
  Raising the cap is an explicit choice — check the price first with
  `mech_tools(priority_mech=...)` (`max_delivery_rate`). Off-chain, a
  request signs a cap: derived from the expected cost the mech's manifest
  publishes for the tool in its payment asset, or the mech's on-chain price
  when it publishes none. `max_payment` bounds that cap, the mech charges at
  most that per request. `payment` in the answer is what was charged: each
  request's reported charge, or the cap for one the mech has not reported
  yet; `signed_cap` is the cap times the number of requests.
- `delivery_results[request_id]` is normally the result file
  (`{schema_version, requestId, result, tool, …}`), but a mech that answers
  inline off-chain returns its envelope instead, with the answer under
  `response` — check for that key before assuming.
- `failed_runs[request_id]` names a run the mech could not answer, with its
  `error` and `fault` (`client` when the request could not be run as sent,
  `mech` when the mech failed, `null` when the mech did not say). Its
  `delivery_results` entry is the failure, not an answer. The mech still
  charges for it: `reported_charges[request_id]` is what the mech reported
  charging for each request, in base units of its payment asset, at most the
  cap signed into the request. `failed_runs` appears in an answer only when
  some runs failed and others were answered.
- When the mech failed every run of a request, `mech_request` (and
  `mech_result` for a request it collects) returns a tool error instead of an
  answer: "the mech failed the request and was paid for it…", naming each
  run's error and fault, the `payment`, `request_ids`, chain and mech. It was
  charged. Repeating the call with the same `request_id` is a free replay that
  answers the same error; a new request pays again.
- A chat prompt for the `chat` tool is sent only when every message's
  `content` is a string, a list of `{"type": "text", ...}` parts, `null` or
  absent; any other content is refused first (`chat-content-not-text`), so put
  a tool result or a non-text answer back into the conversation as text.
- `delivery_urls[request_id]` is the result file's URL, absent for an inline
  answer, where the envelope's `content_cid` names the document instead. An id
  whose file the mech delivered but nobody could read yet stays in
  `pending_request_ids` with its url here — poll it again rather than reading
  the delivery as an empty answer.

## Python scripts: scripts/signer_client.py

Spawned processes cannot call MCP tools. For web3.py code, use the bundled
client, which routes `eth_sendTransaction` through the service safe
(`POST /safe-transaction`, same token as the MCP config) — so a send from a
script is a call made *by the safe*, exactly as `safe_transaction` is.

The client needs **`web3>=7.15,<8`**; install that into whatever venv runs
your script. On web3 6 it fails at import (the middleware moved in 7), so an
`ImportError` from `signer_client` is the venv's version, not a missing file:

```python
from signer_client import connect

w3, signer = connect("gnosis")        # reads .mcp.json for URL + token
tx_hash = signer.send_transaction(    # the safe makes this call; signer fills nonce/gas, signs, broadcasts
    {"to": "0x...", "value": 10**16, "data": "0x"},
    intent={"spend": {"native": 10**16}, "recipients": ["0x..."]},
)
receipt = w3.eth.wait_for_transaction_receipt(tx_hash)   # plain RPC read
signature = signer.sign_digest("0x" + "11" * 32)          # raw digest signing
```

Contract calls go the same way, through a normal web3 contract object —
`connect()` points `w3.eth.default_account` at the safe, so a simulation sees
the sender the send will really have:

```python
token = w3.eth.contract(address=usdc, abi=ERC20_ABI)
token.functions.balanceOf(w3.eth.default_account).call()        # read
data = token.encode_abi("approve", args=[spender, amount])      # calldata only
tx_hash = signer.send_transaction(                              # sent by the safe
    {"to": usdc, "data": data},
    intent={"approvals": [{"token": usdc.lower(), "spender": spender.lower(), "amount": amount}]},
)
```

Only `signer.send_transaction` carries an intent; `.transact()` and
`w3.eth.send_transaction` send the bare call, which is checked only as a call
with no intent is (see "Intents" above).

Two things `connect()` handles that hand-rolled web3 code gets wrong: PoA
chains (Polygon above all) pad `extraData` past 32 bytes and break every block
read unless the PoA middleware is injected, and web3's own gas estimator would
otherwise simulate the call with `from` unset — i.e. from the zero address —
so a contract call reverts (`ERC20: approve from the zero address`) before
anything is sent. Build the web3 with `connect()`, not `Web3(...)`, and
neither happens.

Reads (balances, gas estimation, receipts) go straight to the chain RPC;
only sending passes through the signer. The client mints a `request_id` per
logical transaction and retries client-side timeouts with the same id, so a
send whose response was lost replays the original `tx_hash` instead of
double-spending. If a send still fails, the error names its `request_id`:
retry with `signer.send_transaction(tx, request_id=...)` to stay idempotent —
calling `w3.eth.send_transaction` again is a NEW logical transaction and
will broadcast again.

## Ground rules

- The safe should hold majority of the funds, because only that is recoverable if agent EOA is lost.
- Connect keeps the agent EOA's gas topped up from the safe's native balance,
  so leave some native token in the safe.
- Always report tx hashes and outcomes honestly, including failures.
- If a send is rejected (HTTP 400), read the error detail: it usually means
  an unknown chain, bad address, or reverted gas estimation.
