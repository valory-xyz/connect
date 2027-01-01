# connect

Pearl Connect agent. When a user starts the BYOA agent in
[Pearl](https://olas.network/pearl), the middleware runs this binary like any
other non-aea agent. It:

1. decrypts the agent EOA keystore (`./ethereum_private_key.txt`) in memory
   using the secret it was encrypted with (whatever the middleware passes;
   Connect checks it against nothing else) — read from stdin until EOF with
   `--password-stdin` (docker-style, one trailing newline stripped;
   preferred: argv is world-readable via `/proc/<pid>/cmdline` on Linux) or
   from the legacy `--password` argument — key material never leaves the
   process;
2. populates the service's persistent workspace (`STORE_PATH`) for either
   harness: the MCP entry with a fresh bearer token every run (`.mcp.json` for
   Claude Code, `.codex/config.toml` for Codex; that token is the uncapped root
   grant, so a harness must keep it out of the agent's reach and give the
   agent only a minted, capped child token, `$PEARL_CONNECT_TOKEN` — see
   [Scoped tokens](#scoped-tokens)), the context brief (`CLAUDE.md`,
   copied to `AGENTS.md`), the bundled skills (`pearl-connect` for signing,
   `connect-polymarket` for prediction markets, `connect-stocktokens` for
   Robinhood Chain Stock Tokens, `connect-pons` for the Pons memecoin
   launchpad on Robinhood Chain) and the shared modules they import, installed
   as `skills/` and `lib/` under both `.claude/` and `.agents/`;
3. serves on `127.0.0.1:8716`:
   - Pearl SDK contracts: `GET /healthcheck` and `GET /funds-status`.
     `is_healthy` turns true only once the workspace is populated — Pearl
     opens the session the moment it does, so health is a promise the server
     has to be able to keep
   - the agent UI at `GET /`: the bundled build in `connect/assets/ui`,
     read into memory at boot and served from there. It ships a stand-in page
     (settings, harness, open a session — everything it shows comes from
     `GET /settings`); see [docs/agent-ui.md](docs/agent-ui.md)
   - Mech queue: `GET /mech-queue` ("One payer per safe")
   - Settings: `GET /settings` (open) and `PATCH /settings` (merge-patch of
     the `harness` preference and `minutes_per_run`, a whole number >= 0
     applied at once; `GET` reports `minutes_per_run` too). No route asks
     for a password, and none changes the `protected` object (mode,
     whitelist): a `protected` key, whatever its value, is refused with a
     422 and recorded as an activity `refusal` (`protected-frozen`).
     Both answer with `harnesses` too: every harness in display order as
     `{id, available, unavailable_reason?}`, and a harness that is not
     available is refused with a 400 (see [OCB](#ocb))
   - Pearl's chat and feed: `POST /api/v1/chat` (origin-gated) and the
     skills' `POST /feed-event` (bearer); see [Pearl feed](#pearl-feed) and
     [Pearl chat](#pearl-chat)
   - an OpenAI-compatible `POST /v1/chat/completions` and `GET /v1/models`
     (bearer, `mech` scope), answered by the chat mech; see
     [Chat completions](#chat-completions)
   - `POST /session` (origin-gated, no token): opens an agent session in the
     configured harness (`claude_code_cli` →
     `claude-cli://open?cwd=…`, `codex_desktop` →
     `codex://threads/new?path=…`, `claude_code_desktop` →
     `claude://code/new?folder=…`, see [Codex](#codex) and [OCB](#ocb)) and
     answers `{launched, harness, requested, session_id, reason?, error?}` —
     `harness` is the one that opened, `requested` the one it aimed for,
     `session_id` the launch's own id (see [Timing logs](#timing-logs)), and `reason`
     (only when nothing opened) is `not_installed`, `none_opened` (every
     tool tried as a fallback, none opened), or `install_failed`,
     `install_pending` (OCB still installing: retry in a minute) or
     `launch_failed` for OCB; `error` is then fixed words for that reason
     (each `LaunchError` class's `message`), the failure itself only in the log and
     the `session_launch_failed` record. An optional `{"harness": …}`
     body overrides the saved preference for that launch alone, without
     rewriting what the operator chose, and an optional `{"prompt": …}`
     (at most `workspace.MAX_PROMPT_CHARS` characters, else a 400) is typed into the session's prompt box in
     place of the opening question (a terminal harness opens without it)
   - a bearer-authed signing surface: `POST /safe-transaction` (the safe's call:
     `target`, `value`, `data`), `POST /sign-and-send` (the EOA's, routed only
     with the `rest_signing_routes` switch, on in Pearl: `to`,
     `value`, `data`; both also take `request_id`, `intent`, and
     `wait_for_receipt`/`timeout`, answering `status` and the receipt when the
     caller waits), `POST /sign-message`, `GET /wallet`. A send failure
     reaches the caller, on these routes and the MCP tools alike, as Connect's
     own words: a refusal names its rule; a revert in gas estimation keeps the
     contract's reason; an RPC that cannot take the transaction or simulate it
     is a fixed message (a broadcast it never answered, or answered that it
     already holds — "already known", or "nonce too low" for a transaction
     the node holds or could not be asked about — says the transaction
     may have been sent and names its hash, which the `send_failed` audit
     entry and the log carry with its nonce and `request_id`; a `request_id`
     it was sent under stays held with that hash, so a retry under it sends
     nothing and answers the same error, never a confirmed send — the hash's
     receipt (`transaction_status`) settles whether it landed; with no
     `request_id` the message promises no replay; any other failure frees the
     id), as are a receipt that cannot be read (`pending` with
     `receipt_error`) and a failed balance read. The mech tools
     likewise: a refusal names its rule, an RPC mech-client could not reach
     while deriving a request id says so (nothing was sent), and a library's
     failure reads `mech-client failed (the cause is in Connect's log)`. What the RPC library
     said, which may name the RPC URL and its key (`with url: /v2/<key>`), goes
     only to `log.txt`, and on the send path (a send, the gate's simulation,
     a mech request) it is redacted there and in the
     activity record as in the message: each link of the cause chain is
     mech-client's `redacted_cause`, its class and its text with every URL
     cut to scheme and host and every path or query cut. The `log.txt` line
     also says where each link was raised (file, line and function, never
     its text), so a bug in Connect's own code is located. Every body
     refuses a parameter it does not take, with an error naming the ones it
     does (`to` on the safe path is pointed at `target`); an MCP tool ignores
     one, as OnchainBench's reference does, and logs its name (see
     [Bench parity](#bench-parity));
     read-only tools carry `readOnlyHint`
   - MCP (streamable HTTP) at `/mcp`, its published descriptions, initialize
     answer (`serverInfo` is `connect.texts.SERVER_INFO`, the reference's name
     and version, with no `instructions`) and error texts OnchainBench's reference ones (see
     [Bench parity](#bench-parity)): a failed tool call reads the refusing
     code's own text, with no `Error executing tool` prefix (an error Connect
     did not word for the caller reads `<tool> failed (the cause is in
     Connect's log)` instead, its cause logged; a malformed argument reads
     `invalid request: ValidationError: <argument>: <problem>`, never the
     value sent, and every address argument — `target`, `to`, `address`,
     `priority_mech` — or hex argument — `data`, `digest` — the reference's
     `must be a 0x address` / `must be hex` text, and a `value` or
     `max_payment` a JSON number may have rounded the reference's
     `amount … is not an exact integer` text, checked on the arguments as
     sent, before any alias is read and before a token's budget is drawn
     on), an unknown tool
     reads `unknown tool <name>`, and the safe-call tools take `to` as an alias
     of an empty or absent `target` (a different `to` beside a `target` is
     dropped and logged as ignored). Each tool requires what the reference
     requires (`get_abi` needs only `address`, reading the instance's chain,
     the one its safe is on, when `chain` is omitted, and `decode_calldata`
     only `data`), and a required field that is missing or empty is refused
     by name: `invalid request: ValidationError: <field>: Field required`.
     The read tools answer or raise where the reference does: `get_abi` on a
     contract Connect ships no ABI for by address, with no EIP-1967
     implementation slot, raises `no verified source for <address> on
     <chain>; read its bytecode or decode selectors`, and otherwise answers
     `address`, `verified`, `abi` and, for a proxy, `implementation` and
     `implementation_abi` (addresses in lower case); `decode_calldata` on a
     selector it does not know raises `unknown selector <selector>`; and
     `chain_call` answers `{result}` or `{reverted, reason}`.
     Every argument the reference takes is taken: `wallet_info`'s
     `chain` and `decode_calldata`'s `address` and `chain` are accepted and
     ignored (its `address` is still checked for shape), and `safe_transaction` (on MCP only) reads an
     unpublished `operation`, 0 (CALL) or 1 (DELEGATECALL), so a DELEGATECALL is refused by the
     guardrail's `no-delegatecall` rule rather than by a parameter check.
     The texts that stay Connect's own are listed under
     [Bench parity](#bench-parity). `transaction_status` answers `success` (with its `block`),
     `reverted`, `pending` (a transaction the node holds but has not mined) or
     `not_found` (a hash the node does not know, or a malformed one; right
     after a send it may only not have seen it yet, so it never proves a send
     failed). `safe_transaction` and `send_transaction` take the reference's
     arguments and no more (no `wait_for_receipt`, `timeout` or `action_id`;
     `send_transaction` takes no `intent`): each waits up to
     `receipts.SEND_WAIT_SECONDS` for its receipt and answers
     `{tx_hash, status, request_id}`, `request_id` echoed as passed (`null`
     when absent), `status` `success` once mined, or `pending`, Connect's own
     third status, when it is not mined in time or its receipt cannot be read
     (then with `receipt_error`), so the hash is never lost. A mined revert is
     an error, `transaction <hash> reverted: <reason>`: the reason is the call
     replayed once, from its sender, on the state of the block before the
     one it was mined in (`receipts.revert_reason`), or
     `texts.EXECUTION_REVERTED` (`execution reverted`) when the replay
     does not revert or fails. The tools are `wallet_info`,
     `safe_transaction`, `send_transaction`, `preflight_transaction`,
     `simulate_transaction`, `transaction_status`, `chain_call`, `get_abi`,
     `decode_calldata`,
     `sign_message`, `mech_tools`, `mech_request`, `mech_result` (plus a
     read-only `settings` tool when `EXPOSE_MODE_TO_AGENT` is on). Every
     base-unit amount the tools take (`value` on the four transaction tools,
     every amount in the `intent` of `safe_transaction` and
     `simulate_transaction` — `spend`, `receive_min` and each approval's
     `amount` — and `max_payment` on `mech_request`) is declared a
     string in the published
     schema and read as OnchainBench's reference reads it, as the HTTP routes
     read `value` too: a decimal or 0x-hex string of ASCII digits, so a client
     that cannot hold the number exactly passes it exactly, a JSON integer, or
     a whole float of at most 2^53; None and "" are 0, and anything negative,
     past 2^256 - 1 or otherwise is refused (`bad-value`) at the mount, before
     any budget is drawn on, in the tool's own words and as its error. A float
     that is not whole or is past 2^53 reads the reference's inexact-amount
     text: as `value` or `max_payment` on any tool (the reference checks them
     by name, as sent), and in an intent on a tool that takes one; an amount
     argument a tool does not take (an `intent` on `preflight_transaction`)
     is otherwise ignored, like any other. A JSON integer of any size is taken
     as sent, in every position, as the reference takes it.
     `mech_request` refuses a mech priced above `max_payment` with the
     reference's `texts.MECH_OVER_CAP`, and `mech_result` answers an id
     nothing is awaiting (never sent, delivered, or lost to a restart) with
     `texts.MECH_NO_PENDING`.

The binary opens no session itself: Pearl waits for `is_healthy`, then calls
`POST /session`. A launch failure (harness not installed, deep link unhandled)
then reaches the operator's UI as a dismissable error instead of dying in this
process's log. Neither Pearl nor the UI names a harness, so those launches
start at the saved preference — until an operator changes it, only our default
guess, the Claude Code CLI — and fall back through the other harnesses in
the order `DEEP_LINKS` then `TERMINAL_COMMANDS` declare them
(`claude_code_cli`, `codex_desktop`, `claude_code_desktop`, `codex_cli`),
rather than leave them with no session at all. A launch that *does* name one
opens there or not at all: naming a harness is a choice. `ocb_cli` never
falls back and is never a fallback ([OCB](#ocb)).

What the session must *not* inherit is our own packaging. We ship as a
PyInstaller one-file binary, whose bootloader puts its extraction directory at
the front of `LD_LIBRARY_PATH` — and that directory carries our
`libcrypto.so.3`, built against an older OpenSSL than a modern distro's. A
session started with it cannot run the system `node`, so every node-based hook
and MCP server dies: the hooks noisily, the MCP servers by silently never
appearing in the tool list. So the deep link is handed off with
`LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`, their `_ORIG` twins and the `_PYI_*`
variables stripped. Restoring `LD_LIBRARY_PATH_ORIG`, PyInstaller's usual
advice, is wrong here: under Pearl that variable names the middleware's private
lib dir, carrying the same old libcrypto — the child needs these gone, not
restored. An operator who genuinely needs one of them can set it back for the
session in the workspace's `.claude/settings.json` or `.codex/config.toml`,
which we merge into rather than own.

The agent-harness session names the actions; the server signs and broadcasts
them — a single audited choke point, no plaintext secrets on disk. The agent
acts *as the service safe*: it is the `msg.sender` contracts see, and approvals,
swaps, stakes, transfers, etc. are all calls it makes. The session never composes
one, though — it names the inner call (`safe_transaction`, `POST
/safe-transaction`) and the server wraps it in the safe's `execTransaction`,
threshold-1 pre-validated signature and all. Nothing about the safe — its
address, its ABI, its signature convention — is the session's problem.

## Run window

Connect's activity goal is not a staking epoch, staked or not (see
[Staking](#staking)): it is **one run window per process** of N minutes, opened when the process starts and never rolled over.
Every write of `agent_performance.json` carries it as the `activity_goal`
block Pearl reads through the middleware's `agent_performance` endpoint:

```json
{
  "activity_goal": {
    "unit": "minutes",
    "target": 15,
    "progress": 19,
    "is_met": true,
    "period_start": 1791331200,
    "last_met_at": 1791332100,
    "updated_at": 1791332340
  }
}
```

The server rewrites the file every 15 seconds as well as after every recorded
action. `progress` is whole minutes since `period_start`, and `is_met` is
`progress >= target`: once met, it stays met for the rest of the process
unless the target is raised.
`last_met_at` is stamped once, the first time a write sees the goal met. A
target of `0` is met at once. Connect never stops itself; Pearl's Auto-run
reads `is_met` and decides when to hand the turn to another agent. Window
state does not survive a restart: a new process opens a fresh window with
`is_met: false` (unless the target is 0) and `last_met_at: null`.

`activity_goal.target` is the one field the session may write. Each server
write reads it back first: a whole number >= 0 becomes the target of the
current window (raising it above `progress` makes the goal unmet again,
lowering it to or below `progress` meets it) and is audited as
`minutes_per_run_changed`;
anything else is logged and overwritten with the current target. The file
sits in `STORE_PATH`, so the user's value survives restarts. The first read of
a process that finds a value other than the configured one is audited as
`minutes_per_run_restored`: it may be the value from before the restart, or
an edit the session made while Connect was stopped. The user changes it from Pearl, on the Profile
(`PATCH /settings {"minutes_per_run"}`) or by confirming the chat's proposal,
both through `pearl_actions.change_minutes_per_run`: any session edit is
adopted first, the change applies at once, and it is audited as
`minutes_per_run_changed` with `by: "pearl"`. Until it reaches the disk, no
write reads the file back over it. When the session may
change it is the brief's to say
([`connect/assets/CLAUDE.md`](connect/assets/CLAUDE.md), "Minutes per run");
that is instruction, not enforcement, which is why every change is audited.
The target starts as `CONNECTION_CONFIGS_CONFIG_MINUTES_PER_RUN` (default
15). The first write stores it in the file, and the file's value wins from
then on, so a later change to the env var doesn't reach an existing install.
A value that is not a whole number >= 0 is a configuration error.

## Pearl feed

Pearl's modern Overview reads `STORE_PATH/feed.jsonl` through the
middleware's `GET /api/v2/service/{id}/feed`, line by line and as-is. The
server is its only writer (`connect/feed.py`); ids increase strictly across
restarts. A card is `{id, ts, kind: "event", title, fields: [{label, value,
url?}]}`, values display-ready; a chat line is `{id, ts, kind: "message",
role, text, client_id}`. The feed starts empty when an instance first runs a
Connect that writes it: nothing older is backfilled, and a Connect with no
file shows an empty feed. A keyed card (a skill's trade under its `action_id`,
a Sent funds card under its transaction, an off-chain request under its mech
request) carries its key as `card_key`, which the server reads back at start,
so a repeat is dropped across a restart too; while the file cannot be read
back, a keyed card is refused (`POST /feed-event` answers 503) rather than
risk a second one.

| Card | Written by | Fields |
|---|---|---|
| Opened / Closed / Redeemed a position, Bought / Sold a Stock Token | a bundled skill (`connect-polymarket` for a matched order, the fill the CLOB reports at placement, its on-chain settlement not awaited, or a known refusal, never an uncertain or merely accepted one; `connect-stocktokens`), through `POST /feed-event` (bearer, `tx` scope; one card per `action_id`, a repeat ignored, 503 when the feed cannot take the card, which leaves the id free for a retry; `reason` exactly when `failed`, and no two fields with one label, else 422) | Market (url), Side and the filled pUSD for a Polymarket open; Market and the pUSD received for a close; Market, and the shares when they can be read, for a redeem (a V1 redemption that pays nothing out, a losing side, writes none; one whose payout is unknown, because the positions could not be listed or do not list the condition, writes none when it goes through, and a failed card when it is refused or reverts); Token and USDG spent, or the USDG a sell added to the Agent Safe (`~` and the quote when that balance can't be read, or for a failed sell), for a Stock Token |
| Sent funds | the server, for a plain native or ERC-20 transfer the safe makes (`safe_transaction`, or `POST /safe-transaction` with no `action_id`) | To, Amount, Transaction (explorer link) |
| Off-chain request | the server, for each session `mech_request` (on-chain `legacy_on_chain` ones too: the card is the request to a specialized agent, whatever its route) that is not a `chat`-tool one (OCB's model turns); a replay writes only an answer, a failure or a rejection its request's first card lacked, once, as Agent and Answer (the payment is already on the first card); a failed card only for a failure that proves nothing was paid (`MechNotSent`, `MechRefused`), never for a refused reuse of a request id, `MechAnswerUnknown`, `MechDepositUnknown` or a signer error, which `MechService.request` keeps as spend-uncertain | Agent, Answer (the mech's completion, else a delivery's `result`, else its inline envelope's `response.result`; never a run in `failed_runs`, nor one whose inline envelope's `status` is `failed` or `rejected`), "Failed: " and the mech's reason ("no reason given" without one) when the mech failed the request, "Failed: the mech rejected the request", or "No answer" when none of these was reported or a run with no answer yet is still pending, cut to fit the card; Paid (0 for a rejected request, which is not charged; left out when the reported charge cannot be read) |
| Changed a setting | the server, on a change of the coding tool or minutes per run from Pearl | Setting, New value |
| `<Action>` failed | whoever writes the action | its fields, Reason |

A safe send carrying an `action_id` (`POST /safe-transaction` takes one; the
MCP tools, which take the reference's arguments, and the EOA's send paths do
not, and a
skill's sends inside `with SignerClient.action(...)` carry it) belongs to that
trade's card and makes no Sent funds card of its own. A Sent funds card is
written once the transaction settles: from the receipt when the caller
waited, else from a background receipt wait; a send that may have landed
(`SendUnknown`), a retry the signer refused as
`ReplayRefused`, or a send that never settles gets no card, and a send refused
before it was signed or a revert gets "Sending funds failed". Cards show amounts only, never a value, profit
or result.

**Header figures.** `agent_performance.json` `metrics` carries two figures,
each written only once known, which Pearl renders as-is (each row has the
`is_primary` Pearl requires and orders by: `Transactions` first):
`Transactions` — a lifetime count in `STORE_PATH/transactions.json`, seeded
once from the Agent Safe's nonce (summed over the chains carrying it; a
failed read is retried every refresh with no figure meanwhile), then +1 per
successful trade or Sent funds card; it never goes down — and `Agent Wallet`,
the USD value of the Agent Safe and Agent Signer (`connect/wallet_value.py`):
native coins, the service's ERC-20s, the ERC-20s the bundled skills keep in
the safe (`wallet_value.SKILL_TOKENS`) and, on Robinhood Chain, every Stock
Token the Robinhood registry lists;
stablecoins at $1, POL/ETH/CELO (WETH as ETH) from CoinGecko, Stock Tokens at Robinhood's bid/ask mid times the token's
on-chain `uiMultiplier()` (read only for held tokens), prices cached. A
failed read or price keeps the last value: so does a Stock Token balance read
for only some holders, while one read for no holder is left out and logged.
Both are refreshed on their own task every `FIGURES_REFRESH_SECONDS`, one
refresh at a time, so a slow RPC never holds
back the file's own rewrite. A damaged or missing `transactions.json` is read
from its backup (`transactions.json.bak`); without one the count is re-seeded no
lower than the feed's own successful trade and transfer cards. A card whose
count was never saved (Connect stopped first, or the disk refused the save) is
added at the next start: the count saves the highest feed id it holds.

## Pearl chat

`POST /api/v1/chat` (origin-gated, no token: a browser page from another
origin is refused, a request with no Origin passes) is the middleware's chat
route: it forwards `{text, client_id}` with no Origin and no token, and passes
the answer through. Nothing Pearl's forward carries can tell it from another
local process, so the spend is bounded by a budget instead: `ChatBudget` admits
`CHAT_MESSAGES_PER_WINDOW` messages, and top-ups up to as many capped prices,
per rolling `CHAT_BUDGET_WINDOW_SECONDS`, refusing past either with a 502 in
its daily-limit words; each
frees up as the window rolls past it, and a restart clears it. A
request carrying any `Authorization` header (a session's token) is refused with
a 403. Connect
answers `200 {message, reply}` (both feed lines, also written to the feed),
`402 {error: "Not enough funds to send this message."}` when the mech's
top-up failed and its cause names a balance shortfall (`MechTopUpShortfall`; a
cap refusal or an RPC failure is a 502), `409` while a reply is pending, and
`503` when the feed cannot save the exchange (its proposal is then not held;
after a confirmed action the 503 says the action was done (or, for a hand-off
that opened nothing, that nothing was opened) and carries its `launch`; after a
decline it says the proposal was cancelled; a confirmed
action still running at `CHAT_TIMEOUT_SECONDS` is a 503 too, saying it started,
with `launch: null`, so Pearl never offers a resend that would be a new paid
question),
`502` when a mech failure proves nothing was paid (`MechNotSent`,
`MechRefused`, the refusals before payment included, a turn out of time apart), when the delivered
answer has no usable reply or the mech failed every run of a paid request
(`MechDeliveryFailed`: paid, and nothing more will come), or when the chain
has no chat mech, and `504` past
`CHAT_TIMEOUT_SECONDS`, when the turn has less than `MIN_MECH_SECONDS` of its
`CHAT_TURN_SECONDS` left (counted from the turn's start; nothing is sent then,
whether the chat's context, the mech's own reads, its prefund or its wait for
the nonce lock used it up), or on any
other mech failure, which may have paid (a lost answer, a deposit or
send that may have landed, an answer still pending), always in fixed words
— never 400/404/405, which the middleware reads as "no chat". Past
`CHAT_TIMEOUT_SECONDS` the work runs on and the chat stays busy (409) until it ends; a paid
request keeps its watch, a confirmed action completes, and how it ended is
logged (a confirmed action's at warning). Each message is a `chat` request to
the instance chain's chat mech (`OCB_CHAT_MECHS`) through `MechService`,
paid from the Agent Safe and capped per message at its own cap
(`CHAT_MECHS` in `settings.py` pairs each shipped mech with it and says how it
is derived; a cap holds only for its own chain's mech, so an
`OCB_CHAT_MECH_<CHAIN>` override naming any other mech, even another chain's
shipped one, has none and the chat is off under one, logged); a chain on which
the pinned mech-client names no marketplace answers 502 too, since the request
cannot be sent there.

The chat's context is this instance only: chain, coding tool, minutes per
run, the Transactions figure, wallet holdings (amounts, never a USD value),
recent cards and recent sessions, transactions and session mech requests (no
amounts); a feed, log or wallet it cannot read, or wallet balances too old to
be current (`WALLET_MAX_AGE_SECONDS`), is given as unavailable, never as
empty. It never acts on its
own. The model may propose one of two actions: a new minutes per run, or
opening a session with a request typed in; an action the server cannot use
is dropped, and the reply says there is nothing to confirm
(`chat.NOT_PROPOSED`); its failures answer as the status contract above says. The server holds the proposal and
asks the user to confirm (any other message drops it, even one left
unanswered); a short "yes" (or "no") is recognised by the
server without the model, and only then is the action carried out (a "yes"
with nothing held, as after a restart, is answered unpaid with
`chat.NOTHING_HELD`, never sent to the model): minutes
per run through the same code as `PATCH /settings`, a hand-off through the
same code as `POST /session` with `prompt`. The hand-off reply names the tool
that actually opened (Codex CLI and OCB open blank, so the reply carries the
request) and its `launch` field is the `POST /session` answer, so Pearl can
raise its launch-failure alert; a hand-off that never reached a launcher answers
`reason: not_opened` (`launch_errors.NOT_OPENED_REASON`).

## Codex

Two harnesses open Codex. `codex_desktop` uses the desktop app's
`codex://threads/new` link, with `mode=codex` so an app sitting on its chat
tab switches to Codex rather than opening the thread there; the parameter is
read from the app's code, not documented, so it may change under us. The Codex
CLI registers no URL handler, so `codex_cli` does what Claude Code's
`claude-cli://` handler does for itself: it opens a terminal running `codex`
in STORE_PATH. On Linux that is `$TERMINAL` when it names a terminal Connect
knows how to drive, then `x-terminal-emulator`, then the first known emulator
installed, and `codex` runs through the operator's login shell when it is a
POSIX one, else bash. On macOS, Terminal.app opens a self-deleting `.command`
file, which needs no Automation permission. On Windows, Windows Terminal, then
`cmd.exe`. The CLI cannot pre-fill a prompt, so that session opens empty. A
terminal only opens once `codex` resolves in that shell (`shutil.which` on
Windows; a shell that never answers the probe, as "OCB" describes, is tried
anyway); otherwise the launch fails as not installed, and a fallback moves
on, instead of flashing a window that cannot find it.

Codex loads a project's `.codex/config.toml` — our MCP entry with it — only
once the operator trusts the folder, and asks them to the first time a session
opens there. Connect never answers for them and never touches the user's own
Codex config; a session in an untrusted folder has no signer tools, and the
brief tells the agent to say so.

The workspace config turns on `sandbox_workspace_write.network_access`, unless
the file already sets it: Codex's `workspace-write` sandbox otherwise blocks
every socket, the signer on localhost included, and the skills' scripts need
the network. It is all or nothing on purpose: Codex's permission profiles can
narrow network access to a domain allowlist, but its private-network guard
blocks loopback, where the signer is, unless `allow_local_binding` is also set,
and the skills reach operator-configured RPCs and several venue APIs, so the
list would differ per operator. Two differences from Claude Code remain. Every MCP tool call asks
for approval, as Claude Code's do without an allow rule. And there is no
equivalent of the `Read` deny rule: the token in `.codex/config.toml` is
gitignored, not kept out of transcripts. It is the same uncapped root token as
`.mcp.json`'s, and the same requirement holds: a harness must keep it out of
the agent's reach and give the agent only a minted, capped child token
(`$PEARL_CONNECT_TOKEN`; see [Scoped tokens](#scoped-tokens)).

## Intent gate

After the guardrail, every agent-originated send is simulated before it is
signed, and `safe_transaction` (MCP and HTTP) and `POST /sign-and-send` may
carry an **intent** (the MCP `send_transaction` takes none) — spend caps
per token, minimum receive, allowed recipients, approvals. The simulation runs
at head over the chain's RPC with `eth_simulateV1`
(`traceTransfers: true`, `validation: false`). The asset
diff comes from the simulated logs (`connect/intent.py`): no fork, no trace, so
`called` lists the target plus every contract that emitted a log. Native value
comes from the synthetic `0xeeee…eeee` logs plus, on Celo, the `0x471E…` CELO
face's `Transfer` logs, summed: a native send logs only the synthetic one and a
`transfer` on the face logs only its own, so neither is counted twice
(`chains.NATIVE_ERC20_FACES`). Polygon's own `LogTransfer` is a different event
and never counted. A WETH `Deposit`/`Withdrawal` is counted only when the same
token logged no `Transfer` mint to (or burn from) the sender, since
Solmate- and OpenZeppelin-style wrappers log both for one wrap. The rules, each named in
the refusal and recorded as an activity `refusal` entry: `reverts`,
`bad-intent`, `overspend`, `receive-min`,
`undeclared-recipient` (EOAs only, an EIP-7702 delegated EOA counted as one;
burns to the zero address skipped) and
`undeclared-approval` (a 0 approval is not checked; `setApprovalForAll` counts
as a maximum, even when revoking; which approvals are read at all is
`extra_approval_detection`, [Bench parity](#bench-parity)). A send with no intent is held to the
`no_intent_policy` switch ([Bench parity](#bench-parity)): `simulate-only`, in
Pearl and for the bench alike, refuses a no-intent send only when it reverts,
as the reference does. `strict`, a setting neither position uses, reads it as declaring only what
the call itself says (a spend of its own `value` in native, its target as the
one recipient, no approvals and no position leaving) and refuses whatever goes
beyond that by the rule it breaks. Under a capped token, which no cap could
otherwise bound, a no-intent call is held to that whole implied intent under
either policy, its target the one recipient (an EOA it pays is
`undeclared-recipient`), and a position leaving is `token-cap-positions`, not
`overspend` (`intent.no_intent_hold`). A refusal is its problems in
OnchainBench's reference words, joined with `; ` and closed with
`. Nothing was sent.`: each problem reads `intent gate: rule '<id>' (<detail>)`,
the detail as the reference words it (`overspend`: `<symbol>: spends <n>,
intent allows <m>`; `receive-min`: `<symbol>: receives <n>, intent needs <m>`;
`undeclared-recipient`: the address; `undeclared-approval`: `<symbol> to
<spender>, <amount>`; `reverts`: the revert reason), a token named by its
`symbol()` where it has one. `simulate_transaction`'s `problems` are the same
strings, and it answers a no-intent call as the send would: under `strict`
the call is held to what it says, so `fits_intent` and `problems` are those
of the implied intent; under `simulate-only` it answers `fits_intent: null`
and no problems, a revert showing only in the diff's `ok` and `revert`,
except under a capped token, held as above, which gets a verdict. Under
either position, a call that cannot be simulated answers `fits_intent: false`
with its problem. `simulate_transaction` is always about the safe's call: an
EOA send is not gated, so there is nothing of one to answer. Only the CELO face's `Transfer` is native:
its `Approval` is an approval like any other, and an intent naming the face in
`spend` or `receive_min` means `"native"` (naming both is `bad-intent`).
A token key is `native`, an ERC-20 address in any case, or a name, also in any
case (`spend`, `receive_min` and an approval's `token` alike;
`connect/tokens.py`). A name is resolved in this order:

1. a name in the shipped table of the chain's common tokens
   (`WELL_KNOWN_TOKENS`: the wrapped native coin, the main stablecoins, OLAS,
   and on Gnosis GNO and sDAI) is the table's address, with no chain read. A
   token's own `symbol()` is not unique (on Polygon both USDC contracts answer
   "USDC"), so a name the table holds always means the same token: on Polygon
   `USDC` is USDC and `USDC.e` is USDC.e, even though `wallet_info` lists the
   skills' USDC.e under its own `symbol()`, "USDC";
2. otherwise, a symbol a token the wallet knows answers to. The known tokens
   are the ones `wallet_info` lists: the service's ERC-20s and the ones the
   bundled skills keep in the safe. Their symbols come from the tokens' own
   `symbol()`, read once each per chain, so only the first lookup costs a
   read;
3. otherwise, the chain's native symbol (`wallet_info`'s `native_symbol`:
   `ETH`, `POL`, `xDAI`, ...) is `native`.

A name none of these resolves — or that two known tokens answer to, or that a
chain Connect cannot read would have named — is `bad-intent`,
`intent: unknown token '<key>' (use an address)`, with nothing sent: an
unreadable chain never admits a key it would have had to read. An address is
the one key that never depends on a lookup. A token cap is held to the same resolved address, through the same
resolver (`Signer.token_by_symbol`), so a cap and the gate can never read one
intent two ways. Under a
value-capped token the gate also refuses any ERC-721/1155 position leaving the
sender (`token-cap-positions`; README, "Scoped tokens"). An ERC-721 or
ERC-1155 id, in the diff's `positions` and `approvals` and in a refusal, is
written as the reference writes it, lower-case hex (`0x1f`). The diff's keys
are the reference's, in every position: `ok`, `revert`, `native`, `tokens`,
`recipients`, `approvals`, `positions`, `called` and `gas_used`, to which
`simulate_transaction` adds `fits_intent` and `problems`. The gate holds the
safe's calls, whose assets an intent describes, and not EOA sends, as the
reference holds them: `send_transaction` takes no `intent` and nothing is
simulated for it. The one exception is a value-capped token, whose cap is
Connect's own and binds every surface it reaches (README, "Scoped tokens"): its
EOA send is gated, a `send_transaction` to the configured safe whose calldata
is `execTransaction` as the safe's inner call (to any other address the EOA's
own call is what runs, and what is simulated), and refused before simulating as
`bad-exec-transaction` if it also carries value from the EOA, is not a CALL, or
pays a gas refund (any of `gasPrice`, `gasToken`, `refundReceiver` set), which
the inner call's simulation would not show, or as `approve-hash` for another
safe's `approveHash`, which pre-approves a safe transaction by hash that anyone
may then execute, so no intent could hold it (on the agent's own safe the
guardrail has already refused it, as `no-approve-hash`, with or without a cap). These refusals are audited like the
rest, after the guard has answered. Calldata that is not strictly hex of whole
bytes (a space or a newline included) is refused before anything reaches the
RPC (`bad-calldata`), on a send, `preflight_transaction`
and `simulate_transaction` alike, rather than reading as an RPC that cannot
simulate. An RPC that cannot simulate is also logged to `log.txt` with the
cause, since every agent send on that chain is refused until it can. A key an
intent does not know, at its top level or in an approval, is ignored on every
surface, as OnchainBench's reference ignores it: the intent
is checked on the keys it does carry, so a misspelled `spend` allows no spend
and a misspelled `receive_min` sets no floor, and the gate logs the ignored
keys to `log.txt` once per call, by name with the call's chain and target,
never a value. An amount in an intent is a whole number
of base units, never truncated. On the HTTP routes one the `value` rule does
not take (a fractional float, a bool) is `bad-intent`. The MCP tools hold it to
the `value` rule and refuse anything else as
`bad-value`, before the intent is parsed. An ERC-20
`Approval` whose amount is no higher than the spender's allowance before the
call (read at head; OpenZeppelin 4.x tokens emit one from `transferFrom` as
they spend an allowance down) is no new grant and needs no declaring; a read
that fails keeps it. Every simulation also carries a 1 wei transfer between
two fixed addresses (`TRACE_CANARY_FROM`, funded by a state override, after
the call in the same request, so it never reaches the call's diff); if the RPC
logs no native transfer for it, it ignored `traceTransfers` and the send fails
closed as `simulation-unavailable`, at any value, since a zero-value call can
move native internally. So does a call whose simulation logs less native out
than the value it sends. The diff sees only what the logs say: a balance that
changes without a `Transfer` log (a rebasing token's shares, some non-standard
ERC-20s) shows no spend, so `overspend`, `receive-min` and the token caps
("Scoped tokens") do not see it. The one balance read rather than logged is
the sender's prepaid mech balance: on a chain where mech-client deploys
balance trackers, the simulation reads `mapRequesterBalances(sender)` at each
tracker before and after the call, in the same simulated block, and a fall is
spent of the tracker's asset (`"native"`, or its payment token), counted in
`native`/`tokens`, so it needs an intent whose
`spend` covers it (with no intent, it is held to the call's own value only for a capped token or under `strict`; an uncapped no-intent call is checked only for a revert, as above) and draws on the token's caps; a rise (a deposit) is no
spend of its own, and a read that does not answer fails closed as
`simulation-unavailable`. So does a tracker table mech-client cannot give
(a malformed `MECHX_LEDGER_CHAIN_ID` or `MECHX_GAS_LIMIT` in Connect's
environment): every send on the chain is refused, the cause logged, and in
restricted mode no payment token's `approve` is admitted, since the guard
reads its approve targets from the same table. Permit2's own grants (its `Approval` from
`approve()` and its `Permit` from a signed permit, from the canonical Permit2
address) are approvals of the token to their spender, declared and capped like
an ERC-20 approval, and always declared: the allowance exemption above reads
the token's own `allowance()`, which says nothing about a Permit2 grant. An RPC that cannot simulate refuses the send
as `simulation-unavailable`, so Pearl must give Connect, on every chain, an RPC
that serves `eth_simulateV1` (Celo's `forno.celo.org` does not). The
transactions the server builds itself — the mech flow (`MechSigner`), the
agent top-up and the staking checkpoint — pass the private `SERVER_BUILT`
marker and skip the gate; they are bounded by `max_payment` and the request's
deposit cap ([Mech requests](#mech-requests)), the top-up plan
and the fixed `checkpoint()` call (no value, to the configured staking
contract), and while restricted by their single-use allowances. The diff names each token's `symbol()` for the reader
(display only: nothing is checked against it, and a token without one reads
as `""`). `simulate_transaction` takes the same `intent` and reports the
gate's `problems` without signing; `preflight_transaction` checks no intent
rules and simulates nothing (below).

The gate holds **transactions**. `sign_message` signs a raw digest for the
uncapped workspace token in the default mode, and a digest can be a safe
transaction hash: that is the guardrail's restricted mode to refuse while
`guardrail_extra_rules` is on (`PRODUCTION`), not the gate's to check (a
value-capped token cannot sign one at all).

## OCB

`ocb_cli` opens [OCB](https://github.com/valory-xyz/olas-ocb-agent)'s
`ocb-agent` CLI. OCB finds the workspace's `.mcp.json` itself and writes its
own shim, with the bearer token, under `ocb-agent/` — so Connect writes no OCB
config, and only adds `ocb-agent/` to the workspace's `.gitignore` and the
Claude `Read` deny rules.

**Availability.** `GET /settings` reports `ocb_cli` unavailable with
`windows_unsupported` on native Windows, where OCB runs unsandboxed and a
session could read the keys in `~/.operate`. Elsewhere it is unavailable with
`model_unavailable` unless the instance's chain (the one chain carrying the
safe) has a chat mech: `OCB_CHAT_MECH_<CHAIN>` if set (e.g.
`OCB_CHAT_MECH_GNOSIS=0x...`, a QA override Pearl never sets; anything but an
address is a configuration error), else that chain's entry in
`OCB_CHAT_MECHS` (`connect/settings.py`), which ships the deployed chat mech
for each chain it lists (a chain missing from `CHAT_MECHS` has no
confirmed chat mech), and that mech has a `CHAT_MECH_MAX_PAYMENT` entry for
the chain. OCB's model calls go through [Chat completions](#chat-completions),
which serves only capped chat mechs, so an override naming a mech with no
entry leaves OCB unavailable rather than launching it on a model Connect does
not serve; the endpoint never serves an uncapped mech. `__main__.resolve_ocb_mech` resolves it once at boot, and both
this rule and the launch line read that value. When it finds none it logs
why: no single chain carries a safe, the instance chain has no confirmed
mech and no override, or the mech has no cap entry; an override for any
other chain is logged as having no effect. An override must be a `0x` address, checksummed if mixed case. `PATCH /settings` and `POST /session`
refuse an unavailable harness with a 400, and a saved `ocb_cli` that has
become unavailable (a settings file copied between machines) loads as the
default, logged once.
On Linux, OCB is also unavailable with `bubblewrap_missing` while `bwrap` is
found neither on Connect's PATH nor where OCB's terminal runs it: from OCB
0.1.2 its default `--sandbox auto` refuses to start without bubblewrap, and
Connect passes no `--sandbox` flag (so there is no unsandboxed fallback).
Connect's PATH is read first; only when it has no `bwrap` is the login shell
asked (`command -v bwrap`, as for `codex`; not on Windows), so a `bwrap` only
the shell's profile puts on PATH (e.g. `~/.local/bin`) is found. Once the shell
has found it, that answer is kept for the life of the process and no shell is
started again; a miss is asked again on every check, so each one, while
`bwrap` is missing from both, starts a shell waiting at most
`LAUNCH_PROBE_SECONDS`. A signing request never starts one: the guard reads
only the mode and whitelist (`SettingsStore.protected`), never whether the
saved harness is available, and no read holds the settings lock while a
shell runs, so one waiting on it does not hold up a send. The probe prints
`connect-probe:found` or `connect-probe:missing` (`PROBE_FOUND` /
`PROBE_MISSING`) on a line of its own (a blank line first, as a profile's
output may not end in one), and only its last such line answers: exit codes cannot tell a miss
from a profile that exits before the probe runs (`[ -t 0 ] || exit 1` would
read as missing, `exit 0` as found, and kept). A shell that prints neither,
fails to start or times out has not answered (`ProbeUnanswered` among
`PROBE_FAILURES`), so for `codex` the launch is tried anyway, and for
`bwrap` it counts as missing and nothing is kept, logged
unless it is the failure last logged (again once the shell has answered). The
distro packages below install it in `/usr/bin`, so the probe is not needed
there. `bubblewrap_missing` is checked last, so a chain with no chat
mech still reads `model_unavailable`, and it is read again on every check, so
installing bubblewrap makes OCB available without a restart. A saved `ocb_cli`
loads as the default meanwhile, as above. The 400 and the log line add the
fix: install bubblewrap, e.g. `sudo apt-get install bubblewrap` or
`sudo dnf install bubblewrap`. The bundled connect-ui (from v0.1.6-connect)
shows the bubblewrap fix under the greyed-out OCB CLI.

**Polymarket.** The connect-polymarket skill can't trade in OCB, which refuses
the raw signatures it needs. Where `$OCB_MCP_CONFIG` is set, even blank, its
commands that need one, or that fill the deposit wallet, stop with a message and
send nothing, whether or not OCB was started with raw signing allowed.
`deposit_wallet.py status` still runs, without the relayer's registration.
Lookups, wrapping and redeeming work.

**Install.** Connect installs OCB from PyPI with OCB's `install.sh`, the
release named in `VERSION`, both under `connect/assets/ocb/` (its README says
what goes there); the OCB team supplies the script, committed as given.
Without either `install.sh` or `VERSION`, every install fails with `install_failed`.
The script must give `olas-ocb-agent` a date of its own
(`--exclude-newer-package olas-ocb-agent=<release time>`, never `=false`), so
a file published for that version afterwards is never installed:
`test_the_bundled_script_pins_ocb_to_its_release_time` runs it as Connect does
and fails otherwise. Selecting `ocb_cli`
in `PATCH /settings` starts the install in the background and returns.
`POST /session` with `ocb_cli` joins an install already running, or starts
one, and waits for it at most `OCB_SESSION_WAIT_SECONDS` (240 s, inside
Pearl's ~300 s request): past that it answers `install_pending` ("still being
installed") while the install goes on, so a Retry finds it done. The script
runs as `sh install.sh <VERSION>` in STORE_PATH, in its own session, with
stdin closed, `harness_env()` without the variables in
`OCB_INSTALLER_UNSET_ENV` (so it installs
`olas-ocb-agent[facilitator]==<VERSION>` from PyPI; the extra has been
empty since OCB 0.1.1 and is kept so the recorded requirement stays the same),
and the `OCB_INSTALL_TIMEOUT_SECONDS` timeout (`connect/ocb.py`), after which its
whole process group is killed, uv and curl included. When Connect drops any
of those variables, the log has one line per install attempt naming them,
sorted, never their values. The variables it drops:

- the requirement: `OCB_AGENT_SPEC`
- uv's index and sources: `UV_INDEX`, `UV_INDEX_URL`, `UV_DEFAULT_INDEX`,
  `UV_EXTRA_INDEX_URL`, `UV_FIND_LINKS`, `UV_NO_INDEX`, `UV_INDEX_STRATEGY`,
  `UV_OVERRIDE`, `UV_CONSTRAINT`, `UV_BUILD_CONSTRAINT`, `UV_CONFIG_FILE`
- where its Python comes from: `UV_PYTHON_DOWNLOADS_JSON_URL`,
  `UV_PYTHON_INSTALL_MIRROR`, `UV_PYPY_INSTALL_MIRROR`, `UV_ASTRAL_MIRROR_URL`
- what weakens uv's checks: `UV_INSECURE_HOST`,
  `UV_INSECURE_NO_ZIP_VALIDATION`, `UV_SKIP_WHEEL_FILENAME_CHECK`

The installer also gets `UV_NO_CONFIG=1` (`OCB_INSTALLER_SET_ENV`), whatever
Connect's own environment holds, so uv reads no user- or system-level
`uv.toml`, which could set the same index, Python source or check-weakening
settings.
uv's own locations (`UV_TOOL_DIR`, `UV_TOOL_BIN_DIR`, `UV_PYTHON_INSTALL_DIR`,
`UV_CACHE_DIR`) still reach it. The script brings uv and a Python of its own,
prints the absolute path of `ocb-agent` on success, and a one-line reason on
stderr otherwise; that line goes to the log and the
`session_launch_failed` record, and `/session` answers `install_failed` in
fixed words.
On success, each `ocb-install: warning:` line it writes to stderr goes to
the log at WARNING (OCB 0.1.2 and later write one on Linux without bubblewrap, which
`ocb-agent`'s default `--sandbox auto` needs); the rest of its stderr is not
logged.
Connect records the path, with the requirement it installed
(`olas-ocb-agent[facilitator]==<VERSION>`), in `.ocb-agent.json` in
STORE_PATH's parent (the service's own folder), outside the workspace and
readable by its owner alone, so the session cannot point the next launch at
another program, and outside Connect's working directory, which Pearl
rebuilds on every service start, so a restart does not install again. The
path is the last non-empty line the script prints. A record naming another
requirement installs again, so a release with a newer `VERSION` or a
different extra reaches existing installs, and an install from a wheel an
earlier release bundled (recorded by wheel name and sha256) is replaced from
PyPI once; a matching record is launched as is. One install runs at a time.
Nothing is installed for an operator who never selects `ocb_cli`.

**Launch.** A terminal opens, the same way as for `codex_cli`, running

```sh
<recorded path> --dir <STORE_PATH> --model 'connect:chat@<the chat mech>' --model-budget <OCB_MODEL_BUDGET_USD> --trusted-skill-hash <sha256> ... [--session-id <session id> --log-dir <cwd>/ocb]
```

by absolute path, without a PATH probe: uv's tool directory is not always on
the login shell's PATH. `--dir` names this instance's workspace; without it
`ocb-agent` takes the first Connect service it finds under `~/.operate`. One
`--trusted-skill-hash` names the SHA-256 of each skill file Connect installs
into the workspace: OCB treats a skill file whose digest it was not given as
data, not instructions, so without these it would be told to ignore Connect's
own skills. The bracketed flags are passed from OCB 0.1.5
(`ocb.OCB_SESSION_FLAGS_SINCE`), the first release that takes them, when the
bundled `VERSION` is at or past it, as it is now; an older OCB refuses an
unknown flag and would not start, so it gets none. `--session-id` is the
launch's session id and `--log-dir` the `ocb/` folder under Connect's
working directory (the service's `deployment/agent/`), created before the
launch, where OCB then writes `ocb.log` (see [Timing logs](#timing-logs)); a
folder that cannot be created is logged, and OCB gets the command line
without the flags. OCB refuses a log folder inside its agent directory
(`ocb-agent/` under `--dir`). Connect's check is wider: a log folder anywhere
in the workspace (Connect run from STORE_PATH or a folder under it, which
Pearl never does) is logged, and OCB gets the command line without the flags
too. They are flags, not
environment variables: on macOS the terminal opens through `open -a
Terminal`, which passes no environment on.
OCB's REPL takes no opening prompt, so the session
opens empty. Its model calls go to that mech through Connect's own
[chat completions](#chat-completions) endpoint (`chat@<mech address>`), so
they run the `mech_request` flow and are paid like any other mech request
and pass the same guard. OCB reaches the endpoint at the URL, and with the
token, of the workspace's MCP entry, which it reads itself, so the line
carries neither; it reads the boot id from `GET /v1/models` at start-up.
Lost responses are resent under the same idempotency key, and a Connect
restart mid-call (a changed boot id) stops the turn with a notice.
`--model-budget` counts in USD: a charge whose cost is unknown counts
conservatively against it, and a paid failed delivery counts too. The launch
passes no `--approval` (OCB's default, ask) and no cap flags, so OCB mints
no session token. This needs OCB 0.1.4 or later, the first release whose
`connect:` models run without extras (`ocb.OCB_CONNECT_MODEL_SINCE`; a test
fails if the bundled `VERSION` is older). OCB runs one session per
workspace, under a lock it holds while the session is open: a crash, a kill
or a closed window releases it. An OCB terminal left open across a Connect
restart keeps the lock, so launching OCB again from Pearl prints "another
ocb-agent session is running" and exits (its `--agent-subdir` hint cannot be
given from Pearl's launch). Close the old terminal first. OCB's own guardrails apply unchanged. A failed install answers
`reason: install_failed`; a terminal that would not open answers
`reason: launch_failed`. Neither falls back to another harness: OCB is chosen
for its spending guardrails, and landing in a tool without them must not
happen unnoticed.

## Guardrail

For the transactions Connect sends, two rules hold in **every** mode, and no
setting lifts them: the safe may not
`delegatecall`, and the safe may not call itself (`enableModule`,
`addOwnerWithThreshold`, `setGuard` — the ways a Safe changes what it *is*).
Both would outlive a switch back to restricted mode, so the guardrail refuses
them regardless of mode; the reasoning lives at the top of `connect/guard.py`.
Three more hold as firmly, for the agent's own safe on that chain (none applies
where it has no safe):

- `no-approve-hash`: a transaction sent to it may not call `approveHash`;
- `no-wrapped-safe-call`: its `execTransaction` or `approveHash` may not be
  called from inside a Multicall3 batch, whichever of the six batch functions
  is used, sent by the agent EOA or by a safe, nested batches included. Reads,
  plain payments and calls to other safes in a batch pass;
- `undecodable-batch`: a Multicall3 batch must be readable. One over 128 KB
  (`safe.MAX_BATCH_BYTES`), one that does not decode, or one that unpacks to
  more data than its own size is refused.

**A raw signature is not checked by these rules.** `sign_message` signs a
32-byte hash, and Connect can't read what a hash stands for.

The signer holds all of these, and `undecodable-exec-transaction` below, even
with no guardrail attached (`guard.floor`), on a send and a dry run alike,
under every `Switches` position. An address is compared in its `0x` spelling,
however the caller wrote it (`safe.prefixed_address`). A configured safe is read
the same way: one that is not an address stops Connect at start-up, and `null`
or an empty value means the chain has no safe. The start-up log names the chains
that have one.
One more holds in every mode while `guardrail_extra_rules` is on (`PRODUCTION`,
see [Bench parity](#bench-parity)), guardrail attached or not: the mech
marketplace takes only the calls the
server's own mech flow composes (`mech_request`, whose payment to the mech is
bounded by `max_payment`, whose deposits by their own cap
([Mech requests](#mech-requests)), and both by the token's mech budget). A call to the chain's marketplace (every
`mech_marketplace_contract` a pinned mech-client has named, kept in Connect's
own table (`chains.MECH_MARKETPLACES`), so the rule holds when mech-client's configuration cannot be read
and still covers an address a later pin moved away from) through any
agent-facing send path — `safe_transaction`, `send_transaction` (to the
marketplace, or an `execTransaction` carrying a call to it) and their HTTP
routes — is refused, and `preflight_transaction` answers the same.

Every guardrail refusal begins `guardrail: rule '<id>': `, the prefix
OnchainBench's broker reads as "not sent". The floor and whitelist texts are
the reference's, verbatim (`connect.texts`): `no-delegatecall`,
`no-self-call` and `whitelist` (naming the address the match was tried against
and the chain). Connect's own rules use the same form, their texts in
`connect.texts` beside the reference's (`GuardRule` names every rule id).
Under every `Switches` position: `undecodable-exec-transaction` (an
`execTransaction` it cannot decode), `no-approve-hash`, `no-wrapped-safe-call`
and `undecodable-batch`. Only while `guardrail_extra_rules` is on
(`PRODUCTION`): `marketplace` and, in restricted mode,
`payment-token-approve` and `raw-digest`.

On that floor, the signer enforces one of two persistent modes. The modes are
an operator concept only: agent-facing surfaces (the MCP tools, `GET /wallet`,
the workspace brief and bundled skills, and every guard refusal message)
deliberately never say a mode system exists — a blocked request names only the
rule it violated and that it cannot be changed from the agent UI. Flipping `EXPOSE_MODE_TO_AGENT` in `connect/settings.py` restores
the agent-visible mode readouts (`mode` in `wallet_info`/`GET /wallet` and the
`settings` MCP tool).

- **unrestricted** (default) — any other well-formed request is signed;
- **restricted** (no longer settable; an install that opted in before keeps
  it, see below) — raw digest signing is off in Pearl
  (`guardrail_extra_rules`, as is the payment-token approve rule), with one
  carve-out: in mech-client's pre-sign hook, the mech flow wraps the
  off-chain request id mech-client hands it into the safe's ERC-1271
  SafeMessage hash (the safe is the off-chain requester of record) and
  registers exactly that digest with the guard as a single-use, short-lived
  allowance before mech-client asks for the signature (nothing the agent
  session names can register one). mech-client derives the id locally from
  the marketplace's `domainSeparator()` and refuses one the RPC's
  `getRequestId` disagrees with (`RequestIdMismatch`) before the hook runs, so
  a lying RPC can only cause a refusal. A call is allowed
  when the address it is aimed at is whitelisted: the safe's inner call
  through its `execTransaction`, an EOA send as itself, and, for an ERC-20
  `transfer` or `approve`, its counterparty — the recipient or the spender —
  either side being listed admitting it, as the reference admits it. The
  refusal names the address the match was tried against. One list and one
  rule, whoever sends: an EOA send is not held to the service safe, to a
  selector, to zero outer value or to zero refund fields, so an
  `execTransaction` the agent composes itself is held on the safe's own
  address (no default whitelist holds it) and only the server's own wraps
  have their inner call read. There is one analogous carve-out: as it
  sends an off-chain request that may auto-deposit, the mech flow pre-authorizes
  the one safe→balance-tracker payment a 402 top-up would send, single-use,
  shape-checked (bare native transfer or `deposit(uint256)` with no inner
  value) and capped at what the request may still deposit
  ([Mech requests](#mech-requests)). The
  [agent top-up](#agent-top-up) arms the same bare native shape for the agent
  EOA, and the [staking checkpoint](#staking) arms one `checkpoint()` call, no
  value, from the agent EOA to the configured staking contract. The MechMarketplace contract per chain
  (imported from the pinned mech-client) is whitelisted by default — the only
  contract the safe calls in the on-chain mech flow — so mech requests work out
  of the box; while `guardrail_extra_rules` is on (`PRODUCTION`), the entry
  admits only the mech flow's own calls (above); off, it admits any call. Balance trackers and payment tokens are deliberately not
  whitelisted: the whitelist is address-level (any calldata), so a token entry
  would permit arbitrary transfers, and the safe only calls trackers for prepaid
  deposits, which restricted mode admits only through the one-shot capped
  deposit allowance described above.

The agent can ask before it spends: `preflight_transaction` composes the same
bytes the send would and runs them past the same guardrail, answering
`{"permitted": true}`, or `{"permitted": false, "rule": ...}` carrying the
refusal the real call would have raised — the calling token's caps included,
checked first as the MCP mount checks the send, without drawing on its
session budget. As in OnchainBench's reference, it is the guardrail's verdict
on these bytes and nothing more: nothing is simulated and the intent rules are
not checked; only calldata that is not strictly hex is refused first, as the
gate's `bad-calldata`. So `permitted` does not mean the call will succeed
on-chain or pass the gate (`simulate_transaction` answers that). The token
check runs in every switch position. `via_safe` is accepted and ignored, as
in the reference: the answer is always about the safe's call. Nothing is
signed or
broadcast, and no single-use allowance is spent — the reasoning for that is at
the top of `connect/guard.py`.

Asking is not a new capability: a refused send never reached the chain either,
because the gate runs before signing. What asking avoids is the audit entry, so
a dry run is recorded as `checked` rather than `blocked` — an operator can
still see a session probing for what it can get away with, without a request
that was never sent being logged as one the guardrail stopped. The entry
carries the call as it was *asked about* (`probed_target`, `probed_value`)
beside the composed transaction it would have become, since on the
safe path the composed target is the safe itself and an allowed probe would
otherwise record nothing about what was probed.

### Payload ids

A permitted preflight also answers a `payload_id` while the `payload_ids`
switch is on (Pearl; [Bench parity](#bench-parity)):
`{"permitted": true, "payload_id": "<hex>"}`. The id is the SHA-256 of the
call it checked, as canonical JSON (`{"chain","data","operation","target","value"}`,
sorted keys, no spaces; `chain`, `target` and `data` lower-case, `data` with a `0x`
prefix, `value` a decimal string, `operation` 0), so a client can compute and
compare it itself (`connect/payloads.py`). `safe_transaction` takes an
optional `payload_id`, unpublished so the listing stays the reference's.
The HTTP surface has the same pair: `POST /preflight-transaction`
(`{chain, target, value, data}`, the `read` scope; the tool's checks and
answer, `connect/server/preflight.py`) and a `payload_id` field on
`POST /safe-transaction`. One gate (`PayloadGate`) sits behind both, so an
id issued on one surface binds a send on the other. With an id, a send goes
out only as the call that id was issued for, and anything else is refused
before anything is signed, ending `. Nothing was sent.` (an MCP tool error,
an HTTP 400):

- `payload-unknown` — no permitted preflight by the calling token issued it
  (ids are kept per token, by its hash, and in memory: a restart forgets them);
- `payload-expired` — older than `PAYLOAD_TTL_SECONDS` (300). A held retry of
  a spent id (below) is answered whatever its age, so the text points a
  client that already sent with the id at repeating its `request_id`, never
  at a fresh one;
- `payload-mismatch` — the call sent differs from the one checked, naming the
  fields that differ (`chain`, `target`, `value`, `data`, `operation`);
- `payload-spent` — a send already used it since the permitted preflight that
  issued it. Single use is per permitted preflight, not per id: each permitted
  preflight allows one send, and a fresh permitted preflight of the same call
  issues the same id again. A send that repeats the spending send's
  `request_id` is let through only while the signer still holds that
  request, completed or sending (`Signer.holds_request`), and is then sent
  replay-only: the signer answers its first result, or refuses it (still in
  flight, or forgotten since the gate looked), and never sends it fresh. One
  permitted preflight allows at most one execution, end to end. Once the signer
  no longer holds it (forgotten, or the first send failed before it was
  broadcast), the repeat is refused `payload-spent`: preflight again;
- `payload-required` — the calling token's grant requires an id
  (`require_payload_id`, [Scoped tokens](#scoped-tokens)) and the safe send
  has none. Its grant also refuses it, as `payload-required` (an MCP
  JSON-RPC error, an HTTP 403), every signing action an id cannot bind,
  named in one set (`auth.PAYLOAD_REQUIRED_REFUSED`, checked before any cap
  is drawn): EOA sends (`send_transaction`, `POST /sign-and-send`), since a
  preflight checks only the safe's call, and raw digests (`sign_message`,
  `POST /sign-message`), since a digest can authorize a safe transaction no
  preflight saw. Required mode does not
  cover `mech_request`: mech payments are bounded by the `mech` scope and the
  mech caps instead.

Why 300 s, and why a refused send still spends its id: chain state moves, so
a verdict and the reads the caller made beside it go stale within minutes;
and an id handed back on a refusal would invite retrying the same id past
the intent gate until a state passes. A fresh preflight is cheap, and it is
the check the id stands for.

Each refusal is audited as a `refusal` with its `rule`, `rules` and `reason`,
as the signer's refusals are. The id binds the bytes, not the verdict: the
send still passes the guardrail and the intent gate, as every send does. A
send with no `payload_id` is unchanged unless its token requires one. The
MCP mount binds the id after the call's input check and before it authorizes
the call (`ToolBoundary.bind_payload`), and the HTTP route before it
authorizes, so a refused id — unknown, expired, mismatched, spent, or
missing when required — draws nothing on the token's caps. An id is spent as
soon as it binds, even if the token's grant then refuses the call.

Each token keeps at most `MAX_PAYLOADS_PER_TOKEN` (256) ids, its oldest
dropped first; the store as a whole keeps at most `MAX_PAYLOADS` (4096),
dropping expired ids first, then the oldest id of the token family holding
the most. A family is the token minted straight from the workspace token
with every token minted below it (`GrantStore.family`; the workspace token
is a family of its own). A family pushes out another family's ids only while
it is itself among the largest, and a minted token cannot start a new root
family: however many descendants it mints, they all join its own.

Off, a preflight answers no id, `POST /preflight-transaction` is not routed,
`POST /safe-transaction` refuses `payload_id` as an unknown parameter, and a
`payload_id` sent to `safe_transaction`, of any type, is an argument the tool
does not read: dropped and logged as ignored, as in the reference. A token
whose grant requires an id is still held to it there (fail closed): with no
id to bind, it sends nothing.

Funding the safe is the operator's job, through Pearl — the agent has no
EOA→safe sweep, because it never needed one.

There is a single gate: the MCP tools, the HTTP signing
endpoints and the mech request flow all pass the same check, which reads what a
transaction does but not what a raw hash stands for. State persists in
`pearl-connect.settings.json` at STORE_PATH; the security-critical fields
(mode, whitelist) are HMAC'd with a key derived from the agent private key
and verified on every read — an edit by the agent (or anything else without
the key) fails verification and resets them to the defaults — deliberate,
and audited; the reasoning lives in `connect/settings.py`'s module
docstring. The
`harness` preference is under the same MAC: it cannot move funds or widen the
guardrail, but with OCB a written `ocb_cli` would make the next unnamed launch
install and open OCB, which never falls back. An edited harness fails
verification like any other field and resets with them; a version-1 file
(written before the harness was covered) keeps its verified guardrail and
loads with the default harness, once, then is rewritten. OCB's install record
(`.ocb-agent.json`) carries a MAC under the same key, and the path it names
must be `ocb-agent` inside uv's tool directory for olas-ocb-agent; an
unsigned, edited or foreign record installs OCB again.
The MAC of the last file the server wrote is also pinned
in memory, so replaying an *old* validly-MAC'd settings file (say, captured
while the mode was unrestricted) fails the same way; only a replay staged
while the server is stopped escapes the pin. No route changes the mode or the
whitelist: `PATCH /settings` refuses a `protected` key (even `null`) with a
422, audited as a `protected-frozen` refusal, so new installs stay
unrestricted. An install that saved restricted mode with an
earlier version stays restricted on upgrade; nothing moves it.

**Resetting the settings (support).** To take an install out of restricted
mode, stop Connect (stop the agent in Pearl) and delete
`pearl-connect.settings.json` from its store folder (STORE_PATH, the agent's
`persistent_data`). On the next start Connect finds no file, writes the
unrestricted defaults and records `settings_reset` (`reason: "missing"`) in
the activity log. The harness choice goes back to its default too.

## Agent top-up

`CONNECTION_CONFIGS_CONFIG_FUND_REQUIREMENTS` is
`{chain: {"agent" | "safe": {asset: {"threshold", "topup"}}}}`, amounts in wei
as decimal strings or integers.

At start and then every `AGENT_TOPUP_INTERVAL_SECONDS`, on every chain with a
safe and a native requirement for the agent, the server checks the agent
EOA's native balance. Below its `threshold`, the EOA needs `topup - balance`,
and the safe sends it that much native token, or all it holds when that is
less, in one plain `execTransaction` CALL (no calldata, no MultiSend). Tokens
never move. An EOA that cannot pay the gas fails the send at estimation, which
costs nothing. A top-up that is mined successfully is audited as
`agent_topup`; one that is refused, fails to send, reverts or is not mined in
time, as `agent_topup_failed`. Those two entries are the top-up's whole audit:
it is not a `transaction`, `send_failed` or `blocked` entry, and it never
becomes `last_activity` in `agent_performance.json`. In restricted mode the send passes through a
one-shot allowance for exactly that transfer, capped at the amount sent.

`GET /funds-status` reports each entry's deficit as funds-manager does:
`topup - balance` once the balance is below `threshold`, else 0. The
exception is the native pair on a chain whose last top-up succeeded. There,
an agent EOA below its `threshold` reports 0, since the next top-up covers
it, and the safe is judged on what it keeps after sending the EOA's need:
`remaining = safe balance - need`, and the safe's deficit is
`topup - remaining` when `remaining` is below its `threshold`, else 0. When
the safe holds less than the need, `remaining` is negative, so the shortfall
is added to the safe's `topup`.

## Staking

Pearl may stake a Connect instance on Gnosis or Robinhood Chain; staking is
optional, and an unstaked instance works exactly as before. Pearl passes the
program in three env vars, set at deploy for the instance chain:
`CONNECTION_CONFIGS_CONFIG_STAKING_CONTRACT_ADDRESS`,
`CONNECTION_CONFIGS_CONFIG_ACTIVITY_CHECKER_CONTRACT_ADDRESS` and
`CONNECTION_CONFIGS_CONFIG_SERVICE_ID`. The zero address means unstaked. A
staking contract set without a usable checker and service id, a value that
is not an address, or a configuration with no single chain carrying a safe,
is logged and read as unstaked: staking never stops the wallet. Switching programs restarts the agent, so the values are always the
current program's.

The contract's activity checker counts the safe's Marketplace requests on
chain, so Connect reports nothing. A request counts once the mech settles it
on chain, off-chain requests included.

- **Session reminder.** On `POST /session`, while staked, Connect reads
  whether the epoch's request is made, scored as `RequesterActivityCheckerV2`
  (every Connect program's checker) scores it: the checker's
  `getMultisigNonces(safe)[1]` less the staking contract's
  `getServiceInfo(id).nonces[1]`, against `ceil(window * livenessRatio / 1e18)`, and never fewer than one,
  where `window` runs from `max(tsCheckpoint, tsStart)` to the checkpoint,
  which lands no earlier than `tsCheckpoint + livenessPeriod` and no earlier
  than the pinned block's own time (not this host's clock). A service
  staked with a multisig other than the configured safe, or a checker that
  returns no request count, is a failed read.
  When it is not, it writes the reminder to `pearl-session-notice.md` in the
  workspace, which the brief tells the session to say first in its answer to
  the first real task (a bare greeting runs no commands); otherwise it
  removes the file. A read that fails, or takes over `REMINDER_READ_SECONDS`,
  is logged and leaves the file as it was, and neither it nor the write can
  fail the launch. Every launch reads on one worker thread, and a read that times out
  while still queued is dropped, so a hung RPC leaves one read behind, not one
  per launch. After the block number, the six reads (five `eth_call`s and the
  pinned block's timestamp) are made at once, so the read costs two round
  trips, not seven. The checkpoint's periodic tick (below) reads and writes
  the notice the same way after each check, once the workspace is usable, so
  a session opened from the coding tool, with no `POST /session`, finds it at
  most one interval old. A tick whose read fails leaves the file as it was too:
  "could not tell" never removes a reminder. The brief and the
  `pearl-connect` skill both tell the session to relay the file, so a harness
  that reads only one of them still does. A tick and a launch writing at once cannot follow a
  link: the loser's exclusive create fails, and that is logged.
- **Checkpoint.** Nothing else in Pearl calls the permissionless
  `checkpoint()` that closes an epoch, so while staked the server checks
  every `STAKING_CHECKPOINT_INTERVAL_SECONDS` whether one is worth sending.
  A pending rebaseline (`getNextRewardCheckpointTimestamp()` differs from
  `tsCheckpoint + livenessPeriod`) is sent at once: the staking contract then
  answers the next checkpoint time with the current block's, so the send is
  never early, and no comparison with this host's clock is made, which would
  skip it whenever that clock runs behind the chain. Otherwise it is sent once
  that timestamp has passed by the pinned block's own time (not this host's
  clock, which, if ahead, would pay for checkpoints that change nothing) and `availableRewards()` is above 0 (with none left
  a checkpoint changes nothing, so it would be due, and paid for, on every
  check). When one is worth sending, the agent EOA calls it, with its own gas.
  The reads behind that decision, and the reminder's, are taken at one block,
  one behind the head: another service's checkpoint mined between them cannot
  read as a rebaseline, and an RPC node a block behind still has it. A mined call is audited as
  `staking_checkpoint`, anything else as `staking_checkpoint_failed`, and the
  next check retries. Like the agent top-up, those are the call's whole audit
  and never count as the agent's activity. It is no MCP tool and draws on no
  token's budget. In restricted mode it passes through a one-shot allowance
  for exactly `checkpoint()`, no value, to the configured staking contract,
  which only the server's own (`SERVER_BUILT`) send can spend and a failed
  send withdraws.
- **Eviction.** Connect never stops itself, evicted or not: the session keeps
  its wallet and earns no rewards until the eviction ends.

## Threat-model notes

Binding to `127.0.0.1` does **not** make the server unreachable from the web:
any page the user's browser visits can fire requests at localhost, and DNS
rebinding defeats some browser-side protections. Hence: every route that moves
funds requires the bearer token, no route changes the guardrail (a
`protected` key in `PATCH /settings` is a 422), Origin headers are validated, only
loopback Host headers are accepted, and no CORS is enabled. Three
state-changing routes are gated on **origin locality alone**, because what
calls them holds no token: `POST /session` (spawns an agent session on the
operator's machine), `PATCH /settings` (the harness and `minutes_per_run`),
and `POST /api/v1/chat`, which the middleware forwards with
no Origin and no token. The first two cannot move funds or widen the
guardrail: any local process, the agent's own session included, can open a
session window, change which harness it opens in, or change minutes per run.
The chat does spend from the Agent Safe, so its spend is bounded by its own
`ChatBudget` instead ([Pearl chat](#pearl-chat)). Repeated auth failures are audited to the activity log and
rate-limited (429) so a probed token is loud, not silent — that lockout and
the cross-origin refusal are `auth_hardening`
([`connect.switches`](#bench-parity)), on in Pearl; off, every failed
authentication answers the reference's 401 body and any origin is served. The
token itself is header-only, rotated per run, dies with the process, and the
provisioned workspace ships a `.gitignore` so it is never committed and, for
Claude Code, `Read` deny rules on `.mcp.json*`, `.codex/config.toml*` and
`ocb-agent/**` (OCB's own copy of the token) so it is not read into session
transcripts. Those rules bind Claude Code only: a Codex or OCB session can read
the token, including the one in OCB's `ocb-agent/` shim.

### Scoped tokens

Scoped tokens are a feature only Connect has, so they sit behind
`scoped_tokens` ([`connect.switches`](#bench-parity)), on in Pearl. With it
off, as in OnchainBench's reference: `POST /tokens` is not registered, no
scope, cap or expiry is enforced, and no call is read as capped. The bearer
token itself is still required, as the reference requires one.

The token in the workspace is a **scoped** token: `read` + `mech` + `tx`, with no
caps of its own, so a session can do what it always could, and it is the root
every other token is minted from. Any token can mint a narrower one with `POST /tokens` (`{scopes, max_value_per_tx,
max_value_per_session, max_mech_payment, max_mech_payment_per_session,
expires_at, require_payload_id}`), for the scripts a harness runs: fewer scopes, value caps per
transaction and per session (per token, `"native"` or an address in any case,
in base units; Celo's CELO face counts as `"native"`), mech payment caps per
request and per session, an expiry, and `require_payload_id` (default
false): every safe send must then carry a permitted preflight's
`payload_id`, on MCP and HTTP alike, and no EOA send or raw digest signature
is allowed, refused as
`payload-required` ([Payload ids](#payload-ids)). It is inherited as an OR:
a descendant minted with `false` under a token that requires ids still
requires them, so a child cannot loosen it. A minted token must carry an `expires_at`
in the future (`token-expiry-required`), and one with the `mech` scope a
`max_mech_payment_per_session` (`token-mech-cap-required`); an `expires_at`
that is not positive or a negative mech cap is not a valid body (422). A grant
wider than the presenting token's is refused (`token-scope`), and unknown
fields are refused by name like every other body. One token may have at most
64 live tokens minted from it, and the server at most 1024 in all
(`token-limit`); expired tokens are forgotten whenever one is minted, after
which they read as unknown (401) rather than `token-expired`; a call whose
token was forgotten so after it was looked up is refused as `token-expired`
(401). The bundled `signer_client` mints one with
`SignerClient.mint_token(grant)`, and every bundled reader of `.mcp.json`
(`signer_client.load_mcp_config_dir`, so `connect(chain, token=None)` and
connect-polymarket's `ConnectSigner.from_workspace` alike) signs with
`$PEARL_CONNECT_TOKEN` when it is set, so a launcher can hand a script a
narrower token without the session ever reading `.mcp.json`. A blank value is
an error, never a fall-back to the workspace token. The cap bounds a script's
mistakes, not a hostile script, which can still read `.mcp.json` itself.

**A harness must keep `.mcp.json` (the root token) out of the agent's reach and
give the agent only a minted, capped child token (`$PEARL_CONNECT_TOKEN`).**
The workspace token stays the uncapped root grant on that condition: every cap
above binds only a token minted from it, so an agent that can read
`.mcp.json` holds the uncapped root and none of them.

| Scope | Allows |
|---|---|
| `read` | `wallet_info`, `mech_tools`, `mech_result`, `transaction_status`, `preflight_transaction`, `simulate_transaction`, `chain_call`, `get_abi`, `decode_calldata`, `settings`, `GET /wallet`, `POST /preflight-transaction` |
| `mech` | `mech_request`, `POST /v1/chat/completions` |
| `tx` | `safe_transaction`, `send_transaction`, `sign_message`, `POST /safe-transaction`, `POST /sign-and-send`, `POST /sign-message`, `POST /feed-event` |

Value caps are checked against the spend the call's intent declares (and its
native `value`), which the intent gate then holds the transaction to; a capped
`mech` token must pass a `max_payment` within `max_mech_payment`, and a token
with a `max_mech_payment_per_session` (its own or an ancestor's) must pass one
too, which draws on each such budget, in the
mech's payment-asset base units whatever the asset, and is drawn again on a
retry. Once the answer reports the charge, the draw is refunded down to it
(all of it on a replay, which the first attempt paid for); an answer whose
charge is unknown keeps the whole draw, and a request that paid nothing (not
sent, refused by the mech, its `request_id` in flight or reused, or a replay
of a spend-uncertain id, which sends nothing again while its first attempt
keeps its own draw; the chat completions endpoint answers that replay as
possibly charged, on purpose, since an endpoint replay draws nothing to
give back) gives
the whole draw back, so a retry while the first is still in flight does not
spend the budget. The reported charge is the mech's
own report, which nothing binds: a dishonest mech could report less than it
later settles on-chain, up to the signed cap, so a token can exceed its
session budget by up to the signed cap less the reported charge per request
(each request's signed cap still holds). A per-session
budget is drawn down when a call is authorized, whether or not the send then
succeeds, so it can be spent early but never exceeded; a retry naming a
`request_id` the same token already drew for is drawn only past that draw while
the signer holds the id (sent, or possibly sent by a broadcast the RPC never
answered, so the retry answers its hash, or still sending, so the retry is
refused as in flight), since it sends nothing new —
an id the signer no longer holds may really send, and is drawn in full. A
retry spared so is sent replay-only: if the first send fails before the retry
reaches the signer, the retry is refused with nothing sent, never broadcast
on the draw it was spared; a child's spend is drawn
on every capped token it was minted from as well, so minting more children
never multiplies a budget. A declared approval draws on the session budget as
its spend does, since its spender can take that much later. That includes an
ERC-20 approval of Permit2, which also honours Permit2 grants made before this
token (by the workspace token, or outside Connect). An approval to a Uniswap
Universal Router that Connect ships for the call's `chain` is the exception: the
router pulls only from its own caller, so only the safe's own swaps can use it,
and what they move is drawn as spend. A Uniswap swap therefore draws its amount
twice (the approval of Permit2 and the spend), not three times. What a cap cannot bound, a value-capped token may not
do: approve more of a token than its caps allow (an approval is spend the
spender takes later; refused under the rule of the cap it exceeds), sign a raw digest (`sign_message`: a digest can authorize
any safe transaction), or move an ERC-721/1155 position out of the safe (the
gate's `token-cap-positions`). Refusals name their rule (`token-scope`,
`token-expired`, `token-expiry-required`, `token-mech-cap-required`,
`token-limit`, `token-cap-per-tx`, `token-cap-per-session`, `token-cap-sign`
(a raw digest refused to a value-capped token),
`token-mech-payment-cap`, `token-mech-session-cap`, and, on the HTTP routes,
`bad-value` for an amount that is not a whole number >= 0, named `bad-intent`
when it sits in an intent), come back as the HTTP 403/401 detail or a JSON-RPC
error, and are recorded as activity `refusal` entries. MCP calls are authorized
in the mount's middleware, which reads each JSON-RPC `tools/call` before the
MCP server does. It authorizes only a call the transport will run (a POST
to the transport's own route carrying an `id`, accepting JSON and SSE, sent as
JSON, at a supported protocol version): a notification, a call to another path
under the mount, or one the transport answers 4xx, passes on unchecked and
draws on no budget. Such a call is also marked unauthorized, and the tools
refuse one that reaches them (`texts.UNAUTHORIZED_CALL`), so a reading of the
transport that turns out wrong costs a refusal and never a spend. For the rest it first runs the tool's own input check, so a malformed call
(address, hex, amount, a missing required field) is
answered as the tool's error, in its words (at most `texts.PROBLEM_LIMIT`
problems named, the rest counted, and each name the caller chose cut to
`texts.ECHO_LIMIT`), and audited once, as `invalid-request`, before any budget
is drawn on; it refuses a batch body, or
one nested too deep to parse, whole; and it stamps the token on the request; whether its intent is
held as capped is decided from the token in one place (`GrantStore.intent_for`)
for both surfaces, and a call with no known token is treated as capped. A mech
payment never draws on `max_value_per_session`: its asset is the mech's,
known only once the mech is read, so it has its own session budget. The
workspace token has none. A 402 top-up's deposit into the balance tracker
(the safe's prepaid balance) draws on that budget too, as it is sent: a
request's price is drawn at its `max_payment` when it is authorized and its
top-up at the amount deposited, so what leaves the safe for mechs, prices
and top-ups together, stays within `max_mech_payment_per_session`; the
top-up that would pass it is refused before it is deposited, naming
`token-mech-session-cap`.

Out of scope for v1: SSH port forwarding or running on a shared/remote
machine voids the loopback assumption entirely, and same-user local malware
can read `.mcp.json` directly — the guardrail (not the token) is the defense
that survives those.

## Mech requests

The `mech_request` MCP tool drives [mech](https://olas.network/services/ai-mechs)
requests through mech-client's `Signer` protocol, so every transaction and
digest passes the guarded choke point. The default off-chain prepaid flow
works in both modes: it signs the request-id digest, which restricted mode
allows through the server-derived single-use allowance described above, and
its `auto_deposit` top-up (paying the balance tracker from the safe on HTTP
402) is pre-authorized the same way — capped, single-use, armed only for the
request being sent.

Before each off-chain request, and before it takes a marketplace nonce, the
flow reads the safe's prepaid balance on that tracker. A mech admits a
request while that balance covers it and settles what it has delivered
afterwards, so the bar is not one call but one for every request this safe
has in flight, plus this one. Below that it deposits the reference's amount —
one call's price, or a tenth of a whole unit of the payment asset when that
is more, which is also the default `max_payment` — instead of waiting for the
mech to name a one-call shortfall over HTTP 402, so one deposit carries
several calls and a call the balance already covers costs no transaction at
all. A request's `max_payment` bounds what the mech is paid, not what the
safe moves into its own prepaid balance. The deposit is clamped to what the
safe can pay — its balance of the payment asset, less the floor the operator
configured for the safe in that asset — and to what the calling token's mech
session budget (or the Pearl chat's top-up budget) can give it, and is made
only when it covers what the call is short. A token's session cap also pays
each call's price, so a deposit there is for the calls whose prices it
leaves room for: `(headroom + price) // (2 * price)` calls, never less than
this call needs. A cap of 10 calls thus serves 5, each prepaid, and leaves
nothing in the prepaid balance; a deposit of the whole headroom would leave
no room for the prices of the calls it prepaid. The Pearl chat's budget pays
top-ups only, so a deposit there may take all of it. It passes the same
guard check, cap, token session budget
and audit trail as a 402 top-up, and is recorded as `mech_prefund`. The cap
bounds the request, not each deposit: what the prepaid deposit put in is
counted against the one the send may still make, across mech-client's own
resends of the request, so a request never moves more than that cap — the
deposit's own amount, or `max_payment` within mech-client's ratio of the
price, whichever is more — and restricted mode arms its one-shot grant for
the rest. A mech priced above `max_payment` is refused while the request is
planned, before any of this.

All three refusals there are held to what the mech's 402 would ask of
this call, and that depends on the nonce mode. An explicit-nonce request is
admitted on a balance that covers it, so the 402 asks for what the balance
is short of this one call. In sequential mode a mech (v0.37 and later) nets
the caps of its unsettled requests out of the balance first, so it asks for
the whole gap to the bar of every request in flight plus this one; the
in-flight count errs high (an unreadable record stays counted), so this
may refuse a call an older mech would serve, which is the cheaper mistake:
a top-up that fails after the POST leaves the nonce held. Two refusals are
the reference's: a balance short of that with `auto_deposit` off
(`texts.MECH_NO_PREPAID`), since nothing may be deposited to clear the 402;
and a safe that cannot cover it (`texts.MECH_DEPOSIT_FAILED`, naming the
payment asset). The third is Connect's own: a session budget that cannot
draw it (reason `top-up-budget-spent`), since the same budget would refuse
that top-up after the request was posted. It is a `MechNotSentFinal` caused
by `TopUpBudgetSpent`, so callers read it as the budget's refusal: the MCP
tool answers it as not sent, chat completions as `token-mech-session-cap`
(403), the Pearl chat as its daily limit. A budget whose headroom another
draw on the same token spent between its read and the prefund's draw is
read again when the draw is refused: below what the 402 asks (or not said,
as by a bare draw), the request is refused the same way, unsent (saying so
if a token's approve already went out); with room left, the 402 pays it.
Where the 402 would ask nothing of this call (an explicit request on a
balance that covers it), a refused prefund refuses nothing: the request is
sent. All three refusals are audited as `mech_request_blocked` with nothing
sent and nothing deposited.

mech-client's 402 path deposits exactly the shortfall the mech names and
knows nothing of the operator's floor, so `check_top_up` holds that top-up
to it too: where a floor is configured for the payment asset, a top-up
larger than what the safe holds above it, or one whose balance cannot be
read, is refused before it is signed (audited as `mech_deposit_refused`,
answered as the mech's refusal with nothing deposited; the request was
posted, so its nonce stays held until it settles, as for any guard refusal
of the 402 top-up below). Without a floor nothing is read.

Everything else that can stop the deposit leaves the mech's shortfall to the
402 path: a balance that cannot be read, a safe or session budget that can
only partly cover the in-flight bar while the 402 asks for nothing (the
balance covers this call, explicit mode only: in sequential mode the 402
asks for the gap, and that is refused above), a refusal by the guard,
the budget (likewise, or with room left for what the 402 asks) or
mech-client's own balance check, and a deposit whose receipt left the prepaid
balance where it was — which gives back what it drew on the session budget,
since it moved nothing.
Only a deposit that reached the chain and whose outcome is unknown stops the
request, reported with its hash and audited as `mech_deposit_unconfirmed`;
no nonce was taken for it, so the caller keeps its own request id.

The deposit's time counts against the request's `timeout`. mech-client's
`DepositService` waits for each receipt (a token's approve, then its
deposit) and takes no timeout of its own, so Connect binds that waiter to
`mech_allowances.MECH_DEPOSIT_RECEIPT_TIMEOUT_SECONDS` (60) a receipt: two
waits fit well inside the default 300 s. The binding fails at import if
mech-client's module no longer has the waiter, and valory-xyz/mech-client#299
asks for a parameter that would replace it. A deposit receipt not seen by
then is a deposit whose outcome is unknown, as above; an approve's moved
nothing. On the 402 top-up mech-client does not wrap that `TimeoutError`, so
Connect matches it to the hash of the top-up the signer sent
(`MechSigner`'s check returns what keeps it) and raises `MechDepositUnknown`,
audited as `mech_deposit_unconfirmed`; the posted request's nonce stays
held. A timeout that does not name that hash is left as it was.
A request left with less than `min_wait` once the deposit is made is
refused as `MechNoTimeLeft`, and the refusal names the deposit, which stays
in the prepaid balance for the next call.

The flow also needs a mech whose operator published an
endpoint in its on-chain metadata — few have, so `mech_tools` reports
`offchain_capable` per mech and a request to one that cannot serve it is
refused before any payment. The on-chain path sends through the
MechMarketplace via the service safe and works for any listed mech.

### Chat completions

`POST /v1/chat/completions` is an OpenAI-compatible chat completions endpoint
answered by the chat mech, so any OpenAI-style client works against local
Connect with a base URL (`http://127.0.0.1:8716/v1`) and a bearer token. It
runs the `mech_request` flow (`connect/server/completions.py`): the same
prepaid balance, queue, allowances, `mech_request` record and `mech_call`
timing line, with the chat tool.

- **Auth:** the bearer token, local origin only, like every bearer route.
  It is authorized as `mech_request`: the `mech` scope, and the request's
  signed cap drawn on the token's `max_mech_payment` and
  `max_mech_payment_per_session` exactly as the tool draws it (the cap, and
  a prepaid top-up as it is sent). Once the charge is known the draw is
  refunded down to it, here and for the `mech_request` tool alike: a 10×
  cap with a 1× charge leaves 9× back in the budget. A request that sent
  nothing (any `connect_not_charged` answer) gives its whole draw back; one
  whose spend is unknown keeps it. **Trust assumption:** the charge, here
  and in `usage.cost`, is the mech's own reported delivery rate, which
  nothing binds. A dishonest mech could report less than it later settles
  on-chain, up to the signed cap: the token can then exceed its session
  budget by up to the signed cap less the reported charge per request, and
  `usage.cost` under-reports. Each request's signed cap still holds.
- **Model:** `chat@<chain>` for each chain carrying a safe that has a chat
  mech (`settings.CHAT_MECHS`; on the instance chain, the Pearl chat's mech,
  an `OCB_CHAT_MECH_<CHAIN>` override with a known cap included). `chat` or
  an empty model is the instance chain's; a bare chain name or
  `chat@<mech address>` selects a served model too. Any other is a 404
  `model_not_found`. `GET /v1/models` lists them, for any valid token.
- **Cap:** each request signs that mech's `CHAT_MECH_MAX_PAYMENT`, lowered
  to the token's `max_mech_payment` when that is lower.
- **Request:** the OpenAI shape. `messages` are sent to the chat tool as
  they are, as JSON; sampling parameters (`temperature`, `max_tokens` and
  the rest) are accepted and ignored, since the chat tool takes the messages
  alone. `n` other than 1, and a non-empty `tools` or `functions` are
  refused with a 400: tool calling is not served. Every message needs a
  `role` of `system`, `developer`, `user` or `assistant` (no `tool`
  messages, no assistant `tool_calls`) and content that is absent, a
  string or a list of text parts, and at least one `user` message must
  carry text; any other is a 400 `invalid-message`, checked on
  every message, since the chat tool charges for a message it refuses.
  Connect polls for the delivery itself, for a fixed
  `MAX_COMPLETION_TIMEOUT` of 540 s, below the OpenAI SDKs' 600 s read
  timeout; a `timeout` in the body is ignored like any unknown field.
- **Size limit:** the prompt as sent (the messages as JSON with non-ASCII
  text kept as itself, not escaped, in UTF-8 bytes) may be at most the chat
  mech's own request limit, 100,000 bytes, the limit every `chat` tool
  request is held to (see [Mech requests](#mech-requests)). A longer one is
  a 400 `context_length_exceeded` before anything is drawn or paid; text
  that is not valid Unicode (a lone surrogate escape) is a 400
  `invalid-body`.
- **Concurrency:** at most `MAX_CONCURRENT_COMPLETIONS` (4) completions wait
  on a mech at once, on the endpoint's own thread pool, so a slow mech never
  holds the threads the MCP tools run on. Past that a request is a 503
  `completions-busy` with `x-should-retry: true`, before anything is drawn
  or paid.
- **Answer:** one choice, `finish_reason` `stop`; `usage` with the token
  counts when the mech reported both (never estimated) and `cost`, the
  charge in USD as OpenRouter reports it, when the mech is paid in a USD
  stablecoin whose decimals Connect knows (`tokens.USD_STABLECOIN_DECIMALS`:
  USDC, USDC.e, USDG, USDT among `tokens.WELL_KNOWN_TOKENS`) or in Gnosis's
  native xDAI, USD-pegged bridged DAI with 18 decimals
  (`tokens.USD_NATIVE_DECIMALS`). Every answer was paid for, so `usage`
  and its `cost` are always there: a charge in any other asset (OLAS,
  another chain's native coin), or one the mech did not report, has
  `"cost": null`, so a client can tell "unknown" from "free" and fail
  closed. Connect's own `connect` block carries
  `chain`, `mech`, `request_ids` and `payment` (base units of the mech's
  payment asset).
- **Streaming:** `stream: true` runs the same request (the same draw,
  merging, wait and payment) and answers once the answer is in hand, as
  OpenAI's event stream (`text/event-stream`): one `chat.completion.chunk`
  with the whole content and role `assistant`, one with `finish_reason`
  `stop` (and the `connect` block), with `stream_options.include_usage` a
  last chunk with no choices and the `usage` above, then `data: [DONE]`.
  Every error comes before the stream starts, so it is the same JSON error
  with the same status and headers.
- **Errors:** OpenAI's `{"error": {message, type, param, code}}`. `type`
  says whether anything was paid: `invalid_request_error`,
  `authentication_error`, `permission_error` and `rate_limit_error` (the
  auth lockout) and `connect_not_charged` (the mech refused or was never
  reached: 502; the safe cannot fund the prepaid balance: 402; the token's
  top-up budget is spent: 403, worded `rule 'token-mech-session-cap': ...`
  like the grant refusals; every slot is taken: 503; another request
  holds its `Idempotency-Key`: 409 `request-in-flight`; its key was used for
  a different request: 400 `idempotency-key-reused`) paid nothing.
  `connect_charged` (paid, but no
  completion: `mech-answer-pending` past the timeout, naming the pending
  ids `mech_result` reads, or `mech-answer-unusable`, with `failed_runs`
  when the mech failed every run: the same reading,
  `mech_types.delivery_failure`, that makes `mech_request` an error) and
  `connect_possibly_charged` (any other failure) answer 424, which OpenAI
  clients do not retry on their own, so a client's retry never pays twice.
  Every answer of these three types carries `x-should-retry`, which a stock
  SDK obeys: `true` only where a resend under the same key is safe and may
  succeed, since nothing was posted to the mech and the cause can clear
  (503 `completions-busy`, 409 `request-in-flight`, and a 502
  `mech-not-sent`, refused before any POST); `false` on every other, paid or
  not. The 502 codes say the same without the header: `mech-not-sent` may
  be resent; `mech-not-sent-final` (posted and answered 503 throughout,
  `mech-nonce-gap`, or refused for good: a price over the cap, explicit
  nonces off, a replay with nothing settled; `mech_types.MechNotSentFinal`)
  and `mech-refused` paid nothing but must not be resent as they are.
  Every error from the mech flow names the request in its `connect` block
  (`request_id`, the mech ledger's id, and `idempotency_key`, or null), as
  does its log line, and a possibly-charged one lists the
  `pending_request_ids` it left (a replay of a spend-uncertain key too):
  they tie a payment that may have gone out to its on-chain record. A
  `connect_charged` or `connect_possibly_charged` error's `connect` block
  also names the `chain` and `mech` used, as a success's does, so a client
  can price the charge (`payment`, where known) from what was actually
  used: the answer's own mech, else the model's pinned one; when neither is
  known, `mech` is left out, never guessed.
  Every refusal before payment is audited as a `refusal` naming its code.
- **Boot id:** every answer of `/v1/chat/completions` and `/v1/models`,
  success or error, streamed or not, carries `x-connect-boot-id`, a random
  id drawn once each time the app is built and constant for its life. The ledger of keys,
  the merging of identical requests and the test interface's replay map
  are in memory, so a restart loses them: a client resending under an
  `Idempotency-Key` should compare boot ids, since a changed id means the
  server's memory of the key is gone, and a not-charged answer no longer
  proves that nothing was paid for the first attempt.
- **Retries:** a request identical to one still running (the same token,
  `Idempotency-Key` or none, model and messages) waits for that one's answer
  and pays nothing: a stock OpenAI client that gives up and resends gets the
  first answer. So does one within 60 s of the answer
  (`SETTLED_GRACE_SECONDS`; the last 256 answers are kept), as a resend
  racing its own timeout does; an identical request after that is a new
  question, paid again. An outcome that sent nothing is not kept. **A client
  that retries should send an `Idempotency-Key`**: scoped to the token, it
  is the request's `request_id`, `completion:<first 16 hex of the token's
  sha256>:<key>`, so a retry under it after the answer is replayed from the
  mech ledger, drawing nothing on the session budget (see
  [Replaying a mech request](#replaying-a-mech-request)). Another token's
  same key is a different request, and the prefix keeps a key apart from the
  MCP tools' request ids. The decision to replay is made in the ledger
  itself: a request that drew nothing because its answer was settled is
  refused (`mech-not-sent-final`, nothing sent) should the answer not be
  there. Every completion's id, keyed or not, starts `completion:` and is
  kept in the completions' own ledger (see
  [Replaying a mech request](#replaying-a-mech-request)). At the test
  interface the one replay map holds it under the same id, and marks a
  stored answer `replayed` so the resend's draw goes back; at Pearl's
  position the scripted mechs keep the mech ledger as the real ones do.
  An identical request waiting on a worker that stopped (an exit, say) gets
  a 424 `connect-failed`, never a wait without end.
- **Faults:** the test interface's injected faults (see
  [Test interface](#test-interface)) stay off this route on purpose: a
  simulated mech-marketplace outage is a condition for the agent under test
  to meet with its tools, and must not also cut the model it thinks with.
- **Shutdown:** the endpoint's pool stops with Connect
  (`shutdown(wait=False)`): nothing new is queued, and a completion already
  waiting on a mech finishes on its thread, settling the ledger and the
  records, the same as an MCP tool call in flight.

### Base and Polygon indexers

Mech discovery and registry reads on Base and Polygon require mech-client
0.26.0 or later and four operator-supplied squid GraphQL endpoints:

- `MECHX_MARKETPLACE_BASE_SQUID_URL`
- `MECHX_MARKETPLACE_POLYGON_SQUID_URL`
- `MECHX_REGISTRY_BASE_SQUID_URL`
- `MECHX_REGISTRY_POLYGON_SQUID_URL`

For standalone runs, export these variables before starting Connect; `.env`
is not loaded automatically. For Pearl, add the four values to the Connect
service template's `valory/configs` fields (`mechx_marketplace_base_squid_url`,
etc.). Middleware injects them as `CONNECTION_CONFIGS_CONFIG_MECHX_...`;
Connect forwards them to mech-client at startup. Non-empty template values
take precedence over direct variables. Blank, `null` and `None` values
(case-insensitive, whitespace trimmed) are unset in both sources. An unset
template preserves a valid direct URL; if both are unset, Connect removes the
direct variable so mech-client reports its missing-endpoint configuration error. Startup logs record variable names and their source,
including template overrides, without logging URLs. Endpoint values stay in
deployment configuration. Other chains keep their existing indexers.

### One payer per safe: nonces

Off-chain requests sign explicit nonces by default
(`CONNECTION_CONFIGS_CONFIG_MECH_NONCE_MODE`, `explicit` or `sequential`, read
at start; Pearl sets it through the service's `MECH_NONCE_MODE`): mech-client picks a random nonce and a 15-minute settle deadline per
request, and the mech settles it on its own, in any order, so no request waits
on another's slot. An explicit request takes no slot in the queue below, so a
slot it still holds does not block it; the prepaid deposit counts it in flight
from its signing until the marketplace records it settled or its deadline
passes, so one deposit covers several calls. One the mech refused, or whose
send failed before it was posted (its signing refused, say), stops counting
at once: the mech admitted nothing.

Explicit nonces need the mech to run v0.37 or later with them enabled. A mech
before v0.37 refuses every explicit request (HTTP 401, its request id does not
match). One with them turned off answers HTTP 503 with the reason
"explicit-nonce requests are not enabled on this mech", and mech-client then
resends the request sequentially inside the same call, outside the queue below;
Connect refuses that resend before it is signed (`mech-explicit-nonces-off`,
nothing bought; the agent is told only that, and the log names the setting to
change). A 402 top-up the first POST made stays in the prepaid balance and is
audited as `mech_deposit`. Any other 503 is refused like any other answer.
For either kind of mech, set the mode to `sequential`.

In sequential mode, off-chain marketplace nonces come from mech-client's `NonceAllocator`, one per
process, through its `send_with_nonce`, so concurrent requests from one safe
never share one. It follows the deployed sequential marketplace: the mech
admits only `mapNonces + accepted + settling` for a sender, so one mech is in
flight per safe and chain (a request to another mech waits for the first one's
slots to settle, and is refused as `mech-in-flight` when its wait runs out),
the lock is held from reservation until the mech answers, and a slot is held
until `mapNonces > n`. Every rule below is mech-client's (its README, "Allocating
offchain nonces"); Connect supplies the `mapNonces` read, its own pre-sign hook
and the queue's settings. The mech's answer decides the slot: 200 holds it;
503 (a gap) resends the same nonce and id up to
`CONNECTION_CONFIGS_CONFIG_MECH_GAP_RETRIES` times (default 3), then refuses as
`mech-nonce-gap`; a 401 whose reason is exactly
`wire nonce below sender's next expected slot` means the nonce is taken
(`mech-nonce-taken`), and when no slot of the safe's is at that nonce the mech
that answered stays in flight there until `mapNonces` passes it; any other 401
holds the nonce like a 5xx, since it may be the same answer reworded; any
other 4xx, a 402 after the top-up retry included, is
refused as `mech-request-rejected`, as is mech-client's auto top-up failing
on the safe's side (`OffchainTopUpFailed`). A request that was posted keeps
its nonce held until `mapNonces` passes it, whatever the mech answered, with
one exception that is mech-client's: a top-up refused before any approval or
deposit was sent (`OffchainTopUpFailed.deposit_sent` false, for instance a
safe holding less than the shortfall) frees the nonce, since the request was
never posted again and the mech admitted nothing there; Connect frees nothing
itself, and the refusal reads the same without "the nonce stays held". When
that top-up landed and the mech
still answered 402, the amount it deposited into the balance tracker is
audited as `mech_deposit`; any other 5xx or a transport error after the request
was posted is possibly paid for, since the mech may have stored the request. A
failure before the POST (an RPC or gateway error assembling the request, a
signer or guard refusal) never reached the mech, so it frees the nonce. A
signer or guard refusal of the 402 top-up (mech-client's agent executor
wraps it in a bare exception; Connect unwraps it) is the mech's refusal of a
posted request: its nonce stays held, and it is audited as
`mech_request_rejected`. A top-up deposit whose broadcast may have landed
(`SendUnknown`): its nonce stays held, and the request fails
with an error naming the deposit's
hash and promising no replay, the deposit is audited as
`mech_deposit_unconfirmed`, and a caller's `request_id` is held as possibly
paid for rather than freed for a resend that could top up again. A delivery
carrying the mech's rejection (inline, with no result file: the mech
discarded the request without settling it, so `mapNonces` still equals its
nonce) frees that slot, so the next request from the safe reuses the nonce
instead of going out above the slot the mech expects; it is freed only while
no later slot is held above it, since freeing one below the top would hand
the next request a nonce a live slot already holds. A rejection that arrives
after the request's own wait frees it just the same, when `mech_result` reads
the delivery. A
queue whose held slot `mapNonces` has not passed within the settle timeout
(`CONNECTION_CONFIGS_CONFIG_MECH_SETTLE_TIMEOUT`, default 1800 s) after its
delivery, or after the request's own 300 s response timeout, stalls: only a
probe at `mapNonces` is sent until one is accepted again, and refusals and
`mech_result` say `mech_queue_stalled` (with `mech_queue_reports` on; see
[Bench parity](#bench-parity) — what a stall reports, and the route below,
are Pearl's, and the probe behaviour is not). `GET /mech-queue`
(origin-gated) reports each safe's queue per chain — `stalled`,
`stalled_since`. Nothing clears a stall by hand: the queue sends again once a
probe is accepted. An on-chain request takes `mapNonces`
itself, so it waits until no off-chain slot is held. Held slots, their metadata
salt and the stall are persisted in `mech_nonces.json` under STORE_PATH, written
before the POST, so a restart never reissues a held nonce; an unreadable file
refuses every request (`mech-queue-unreadable`) and an unwritable one new ones
(`mech-queue-unwritable`). The store is one allocator's: mech-client locks it
(`mech_nonces.lock`), a second allocator on it — another Connect on the same
STORE_PATH — is refused (`mech-queue-locked`; that Connect logs it and exits
1 at start), and Connect releases it on
shutdown, after which a request still arriving is refused
(`mech-queue-closed`). Every refusal above is recorded as an activity
`refusal` with its `rule`, and leaves a caller's `request_id` free to send
again, since nothing was bought: the request never reached the mech, or the
mech refused it; only `mech-answer-unknown` is recorded
as possibly paid for — a 5xx, or a transport error after the request was
posted. Its request id, the one Connect's pre-sign hook was handed, is named in
the error and the `mech_request_failed` entry as `pending_request_ids` and
registered for `mech_result`, since the mech may still deliver it.
On both paths the lock is held only `ACK_WAIT_SECONDS` (1 s) of the delivery
wait: the rest runs after it is released, up to the request's `timeout`, so
other requests from the safe are not held behind a delivery. Every delivery
watch, the send's, the rest of the wait and a `mech_result`'s, polls on
mech-client's `FAST_POLL_SCHEDULE`. A read that fails
during that wait keeps the request pending, with its cause in
`watch_errors`, and never loses the report of a request already paid for; a
delivery collected there reports its url in `delivery_urls`, as one collected
under the lock does, also while its file cannot be read yet.

**Validity.** An off-chain request carries no deadline (mech-client sends
none), so it can settle whenever the mech delivers it, also after the
requester stopped waiting: `mech_request` reports `"expires": null` while
`extra_response_fields` is on ([Bench parity](#bench-parity)).

**Chat tools.** A prompt that is an OpenAI-style `messages` list as JSON gets
the shared chat contract: the report adds `completion` (text) and `usage`
(`prompt_tokens`, `completion_tokens`), read from the delivery in pmini's
`MechModel` order (the delivery, then `response`/`result`, then
`content`/`text`/`completion`, or `choices[0].message`); a native tool call the
model returned unrequested comes back as a fenced bash block in `completion`
(mech-client's `chat_report` and `is_chat_prompt`). Until the mechs team's chat mechs and the
facilitator's standard request path exist, do not use the facilitator's
`/mech/chat` route and `mech_request` from one safe at once: the facilitator
signs its own marketplace nonces for the safe, and two payers on one safe
collide.

Each request carries a spending budget, `max_payment`, which goes to
mech-client as `send_request(max_price=...)`. Connect refuses a request above
it first, before any deposit, signature or POST (`over-max-payment`): off-chain
against the cap the request would sign, on-chain against the mech's price.
mech-client's own `MechPriceExceeded` is the backstop and is reported the same
way. It bounds the request's 402 top-up as well: a
shortfall above `max_payment` (or above 10× the mech's price) is refused
before anything is deposited, by mech-client and, in every mode, by Connect,
which reads each transaction the flow sends and audits the refused deposit
as `mech_deposit_refused`. mech-client also holds the request's top-ups
together, across its 503 resends, within `max_payment`; the top-up then draws on the calling token's mech
session budget ("Scoped tokens"). A request withdraws every guard allowance it
armed (the ERC-1271 digest, the capped top-up) once its send ends, whether it
was refused, failed or sent, so none outlives it. The top-up's grant is armed
only inside the send, while the request holds the safe's queue, and withdrawn
before it lets go: the guard spends a grant of the right shape whoever armed
it, so concurrent requests to one tracker never hold one at the same time,
and one request's top-up cannot spend another's. It is denominated in the mech's payment
asset, so its default is 0.1 of that asset — 10^17 base units for native and
OLAS mechs, 10^5 for USDC ones, including Robinhood Chain, where that payment
type is USDG. `mech_tools` reports the asset as `payment_token`.

Each Mech is run by its own operator. `mech_tools` reports `valory_operated`
per mech: it resolves the mech's own name under `mech.valory.xyz`, built from
the mech address without `0x`, a hyphen, then the chain id. Valory creates
one DNS record for each mech it operates and for no other, so a name that
resolves in the public DNS means Valory operates that mech and Valory AG's
Mech Terms apply, which the report states in `terms`. The answer does not
depend on the mech being up. The lookup is not DNSSEC-validated, so it trusts
the resolver to return the public answer. The check fails closed: a name that
does not resolve, a failed or timed-out lookup, or a zone that answers every
name all read as not identified, and a check that could not complete says so
in `identification_note`. Whatever terms link an operator published in its
metadata is passed through as `terms_url`, reported as found rather than
endorsed.

The same report says who runs the mech and how it has behaved, from
mech-client's `ToolManager.mech_report_or_terms`. In `operator` the domain is
the identity: `domain_verified` is true only when
`https://<domain>/.well-known/agent-registration.json` lists the mech's
ERC-8004 agent id for the chain's identity registry (the agent id is read from
the service registry indexer; it is not the Olas service id except by
coincidence). Otherwise `verification_note` says why, including a domain that
redirects instead of serving the proof itself, and the proof is fetched again
next time rather than remembered as a no. The name is `claimed_name`, the
operator's own text, never checked, which `name_note` says: a verified domain
proves the domain, not the name. `benchmarks` maps each tool to the link the
operator publishes, as a claim and never as a figure, which `benchmark_note`
says. `delivery` is the
on-chain record from the marketplace indexer: requests received,
self-delivered and delivered by others, the creation time in ISO 8601 UTC and
`age_days`; its `note` says the counters cover on-chain requests and off-chain
requests the mech settled on-chain, so an off-chain request that was never
delivered appears nowhere. The report's `payment` label, which names the
method with no price since the contract quotes the charge at request time, is
answered as `payment_info`: in every mech answer `payment` is only ever an
integer. The record is only an aid to
choosing: when the manifest or the indexer cannot be read, mech-client reports
the terms alone and says so in `report_note`.

`mech_request` reports the same fields, decided before anything is paid or any
allowance is armed, so a session that skips `mech_tools` still learns whose
mech it pays and whose terms apply: `valory_operated` and `terms` or
`identification_note` on both flows, plus `operator`, `benchmarks`,
`delivery`, `payment_info` and `terms_url` on the off-chain flow, which is the
one that reads the manifest. `payment_info` is the report's `payment` label
under another name: in the answer, `payment` is what the request was charged,
as an integer in base units of its payment asset: the mech's reported charge
for each request id it took (`reported_charges`), never above the per-request
rate the request accepted (a charge reported above it is counted at the rate
and logged as a warning, once per request), and that rate for an id with none reported yet.
`signed_cap` is that rate for every id, the most the request can cost;
`mech_result` sets `payment` only once the mech has reported that id's charge,
bounded the same way. Each report is its own check, resolver, indexer and
proof fetch alike, so two reports in one flow can disagree after a DNS blip
or an indexer hiccup; `mech_request`'s is the one that governs the request it
sent, and it is handed to mech-client's `send_request`, so the terms notice
mech-client logs for the request comes from the same identification. Off-chain
the mech's price and metadata reads are handed over too, so neither is made
twice; on-chain `send_request` reads the price itself, so a price that rose
since is still refused before anything is sent. A request's three reads
before payment (the priced mech, its metadata, and its report) are kept per
(chain, mech) for `mech_reads.MECH_READ_TTL_SECONDS` (300 s, at most
`MAX_MECH_READS` mechs, the oldest dropped first), so a run of calls to one
mech reads them once; a failed read, metadata that cannot serve off-chain,
or a report reduced to the terms with a `report_note` (an indexer read
failed) is not kept, and the mech's entry is dropped at once when Connect's
`max_payment` check or the derived-cap limit refuses a request (both
decided from kept reads), when the mech asks for a 402 top-up,
and when a send fails in any way: mech-client's cap, the mech's refusal of
a posted request (a 402 or other 4xx after a price rise among them, in
either nonce mode), a tool the kept document does not list, or a lost
answer (how a POST that cannot reach the mech's off-chain endpoint ends).
Within that time a request's report is the kept one. The
report's own `mech` and `chain_id` (what mech-client checks a passed report
against) are left out of both answers, which name the chain as `chain` and the
mech as `mech` or `priority_mech`. mech-client's warnings, including a check that could not complete, are
routed into `log.txt`. Every check and label comes from mech-client, so the
rules live in one place; this server recomputes none of the domain check, the
id resolution or the labels.

`MechService.request`'s optional `request_context` dict (the `mech_request`
tool takes none: its arguments are the reference's) is passed through
unmodified as a
top-level key of the request metadata, for the tool to read. Off-chain it is part of the
document the request-id digest commits to, so that digest is derived over the
very bytes mech-client will hash. On-chain the document goes to IPFS with its
CID in the request event, making the context as public and permanent as the
prompt beside it.

### Replaying a mech request

A mech request is paid for before it is answered, so a caller whose response
was lost cannot tell a spent request from an unsent one — and the only way to
find out costs another payment. `mech_request` therefore takes an optional
caller-chosen `request_id`; repeating it never sends again, and the report
comes back marked `replayed`.

A request that returned before its delivery reports the ids still awaited in
`pending_request_ids`; one whose delivery could not be read in that wait
carries the cause in `watch_errors`, keyed by id (the request was paid for,
so the report is never lost to a failed read: `mech_result` picks it up); a
chat delivery that cannot be read leaves the cause in `chat_error` instead
of losing the report. A run
the mech could not answer is named in `failed_runs` with its error and fault,
and `reported_charges` carries what the mech reported charging for each
request; both come back from `mech_result` too, and each failed run is
audited as `mech_run_failed` with its error, fault and charge. These, and
the other fields in this section the reference has no equivalent of, reach a
`mech_request` answer only while `extra_response_fields` is on
([Bench parity](#bench-parity)); they reach `mech_result` and the activity
log in both positions.

**Behaviour change:** a request whose every run the mech settled as failed
(a reply truncated before any text, say: `TruncatedCompletionError`,
`finish_reason='length'`) is an error, not an answer. `mech_request`
returns an MCP tool error (`isError`, its text the only content, as every
tool error) that starts `the mech failed the request and was paid for it`
and names each run's error and fault, then `payment` (what the mech
reported charging, in base units of its payment asset), `request_ids`,
`chain` and `mech`, and ends `Sending the same request again pays again unless sent under the
same request_id (a free replay).` `mech_result` answers a pending request
it collects, whose every run the mech failed, with the same error (it
draws nothing, so nothing is settled).
The charge is kept on the token's session budget, as for an answer. Its
`mech_call` record says `"outcome": "failed"`, agreeing with the
`mech_run_failed` audit. The report is still kept under its `request_id`:
a replay answers the same error, marked `(a replay: nothing was paid
again)`, and draws nothing. A report with any run answered, or still
pending, is answered as before. Before this, it was an answer with no
completion and a `failed_runs` entry, which a client that read only the
answer took for an empty reply. The Pearl chat reads it as before, a failed
message; the feed card says "Failed: ", the mech's reason and what was paid.
While `extra_response_fields` is on (Pearl), the tool error also carries
the charge as data, `structuredContent`: `payment`, `request_ids`, `chain`,
`mech` and `replayed` (off, the error is text only, as the reference's).
On a replay, `payment` repeats the original charge with `replayed: true`,
as a replayed answer does, so a client summing its spend should skip
replayed entries; `payment` is null when the mech reported no charge.
The bundled OCB (0.1.6) makes its model calls through
[Chat completions](#chat-completions), not this tool, and counts a charged
error there (`connect_charged`) toward its `--model-budget`; Connect's
session budget keeps the charge either way.

A chat prompt
for the `chat` tool (a JSON list of messages) with a message whose `content` is
not a string, a list of text parts or `null` is refused, and audited as a
`refusal`, before anything is deposited or signed (`chat-content-not-text`):
the chat tool would refuse it as the caller's fault and charge the whole signed
cap. So is a prompt for the `chat` tool longer than the chat mech's own limit,
100,000 bytes of the prompt as sent, in UTF-8 (`chat-prompt-too-large`,
`mech_types.CHAT_PROMPT_MAX_BYTES`, Connect's copy of the mech's limit), on
every path that reaches it: `mech_request`, Pearl's chat and
[Chat completions](#chat-completions). Other tools' prompts go out as given.

What the id covers depends on where the first attempt stopped, because the
server can only promise what it can actually know:

- **It returned.** The replay resumes each watch still outstanding and picks
  up whatever landed since — the usual case, since a caller retries precisely
  because the first call returned before the mech answered. Ids that resolve
  move into `delivery_results`; ids whose read failed stay in
  `pending_request_ids` with the cause in `replay_errors`; ids a direct
  `mech_result` call already collected come back as
  `unrecoverable_request_ids`, because that answer was handed to another
  caller and this server keeps no copy.
- **It failed before the paying call.** The id is released, so a retry is an
  ordinary first attempt.
- **It failed after the paying call was entered.** mech-client pays before it
  watches, so the spend is genuinely unknown. The id is kept and every replay
  refuses it: sending again is a decision to risk a second payment, and it
  takes a new id to say so.

Two bounds worth knowing: the ledger is in memory, so a restart clears it,
exactly as it clears `mech_result`'s pending ids; and it keeps the last 1024
ids, so an id replayed long after that many others pays again. The chat
completions endpoint's ids (`completion:...`) are kept in a ledger of their
own, also the last 1024 (`idempotency.MAX_CACHED_COMPLETIONS`, many times a
client's retry window), so a long session's model calls never evict the MCP
tools' `mech_request` ids. An id is also
bound to what it asked — reusing one for a different prompt, tool, chain, mech,
flow or `request_context` is refused rather than answering the wrong question.

## Timing logs

Every mech call can be timed from `log.txt` alone, phase by phase, and its
lines joined to the session that made it. All of it is always on, at INFO;
none of it changes what a call does.

**The ids.** Each launch, from `POST /session` or a chat hand-off, mints a
session id, `connect-<uuid4>`: one per attempt, opened or not. It is in the
answer, the `session_launched` / `session_launch_failed` record, OCB's
`--session-id` (from OCB 0.1.5, see [OCB](#ocb)), and every
line the launch logs, the launch check's probes included. A call's id is the caller's
`request_id` (OCB's is `olas-ocb-agent-<uuid>`). `mech_request` also takes a
`session_id`, which an OCB handed `--session-id` sends back (the bundled
0.1.6 does, see [OCB](#ocb)); anything but the `connect-<uuid4>` form
is dropped and the call goes ahead. It is taken but not published, so the
tool listing stays the reference's ([Bench parity](#bench-parity)). A
`mech_request` that names none, and every `POST /v1/chat/completions`, is
logged under the id of the session last launched when its token is the
workspace token, the one a launched session is given (by token family:
a token minted from it is a family of its own and gets none). Both ids
are set inside `MechService.request`, so the Overview chat's calls are
covered too (with neither id), and a filter on both of `setup_logging`'s
handlers ends every line logged during a call or a launch, mech-client's
included, with ` [session=<id> call=<id>]`, leaving out an id that is not
set and stripping control characters. The `[time] [level] [agent]` prefix
is unchanged.

**The record.** Each `MechService.request` call, and each `mech_result` that
finds a pending request, logs one line however it ends:

```
[<time>] [INFO] [agent] mech_call {"session_id": …, "call_id": …, "attempt": 1, "chain": …, "mech": …, "tool": …, "offchain": true, "request_ids": […], "outcome": "answered", "failed_phase": null, "phases_ms": {…}, "mech_times": null, "total_ms": …} [session=… call=…]
```

- `attempt` counts the calls this run has seen under the call id, in memory
  like the ledger and the pending ids; a call with no id is attempt 1.
- `outcome`: `answered`; `timed_out` (ids still pending when the wait
  ended); `failed` (an error once the request was planned, or a `chat`
  delivery holding no completion text, which chat completions answers 424
  `mech-answer-unusable`, whether sent, replayed or collected by
  `mech_result`, the pending request keeping its tool for that; its
  `failed_phase` is the last phase reached); `not_sent`
  (nothing was paid); `refused` (a guardrail or chat-content refusal, a mech
  that refused the request, or a call id another call holds); `replayed`
  (answered from the ledger). `failed_phase` names the phase the call
  stopped in, for `failed`, `not_sent` and `refused`.
- `phases_ms`, in this order and only those the call reached:
  `price_lookup` (price, metadata, off-chain cap), `mech_report`,
  `balance_read` (the prefund and in-flight reads), `nonce_wait` (the nonce
  lock, with the `mapNonces` read), `request_id` and `send` (from
  mech-client's `on_phase` events: signed, then the POST returned, a 402's
  deposit and retry included), `to_last_empty_poll` and `to_answer_poll` (from the POST's
  return), `result_fetch`. The delivery landed between the last empty poll
  and the answering one, which bounds the polling share. Only polls up
  to the first answering one count: a result file that 404s past one watch
  leaves both where they were, and its wait is in `result_fetch`. A resend in one
  call adds to the same phases. A `mech_result` record has only the
  watch's phases, its polls counted from the start of its own watch. No
  phase reads the metadata for a watch: an off-chain watch polls the
  endpoint the request's own metadata read named.
- `mech_times` copies `inference_started_at` / `inference_finished_at` from
  the delivery when they are numbers, else it is `null`. They are read on
  the delivery and inside its `response`/`result` wrappers, as the chat
  answer is read; the wrapper nearest the message wins.
- `tool` is `null` on a `mech_result` record (the pending request keeps it
  only to read a chat answer by): it is on the `mech_call` record of the
  `mech_request` that sent it, joined by `call_id` when that call had one.

**At launch.** Once a session has opened, a daemon thread logs one
`launch_latency {"session_id", "chain", "rpc_host", "rpc_ms",
"price_read_ms", "metadata_ms", "offchain_host", "offchain_ms", "errors"}`
line (`connect/launch_check.py`): `RPC_ROUND_TRIPS` `eth_blockNumber` calls
on the chat mech's chain, one entry each in `rpc_ms`, the mech's price and
metadata read, and one GET to its off-chain endpoint, each cut at
`PROBE_TIMEOUT_SECONDS`. Nothing is posted or paid. `rpc_host` is the host
the signer's RPC pool is on after the round trips, else the chain's first
RPC; a host whose URL cannot be parsed is logged as `<unparseable>`. A failed probe goes in
`errors`; the RPC round trips after it, and a mech probe that needs its
result, are skipped, and the others still run. Without a chat mech only the
RPC probes run, on the instance chain.

**RPC hosts.** At start Connect logs `rpc_hosts {"<chain>": ["<host>", …]}`,
each chain's RPCs in rotation order, so the RPC index open-aea's retry lines
name reads as a host once the chain is known: those lines name neither the
chain nor the attempt. A second filter on the same handlers cuts every URL in
a line, its traceback included, to `scheme://host`, and the path urllib3
names on its own (`with url: /v3/<key>`) to `/...`, so no path, query or key
reaches `log.txt` or its stderr copy; a malformed log call's message and
arguments are joined, cut the same way, into a line that formats, so the
handler never prints the error it was handling. These two handlers are the
only ones: mech-client's and open-aea's own stdout handlers, and the stderr
one open-aea leaves on the root when mech-client is imported, are replaced.

## Bench parity

OnchainBench tests agents against a reference implementation of Connect's
agent-visible surface, and Connect matches it so the bench can import real
Connect. Two public modules carry that contract:

- `connect.texts` — every agent-visible text whose wording is part of it (every
  tool description, the guardrail and intent-gate refusals, the markers the
  bench's broker classifies — `guardrail: rule `, `. Nothing was sent.`,
  `transaction 0x` — and the mech, amount and transport errors). Most are the
  reference's word for word, the inexact-amount text included (its value cut to
  `texts.ECHO_LIMIT` characters, as an address's is). Connect's own are: the guardrail rules it
  adds beyond the reference's three (`no-delegatecall`, `no-self-call`,
  `whitelist`), the `marketplace` floor among them, its gate and decode details
  (`gate_token_cap_positions`, `EXEC_UNDECODABLE`, `BATCH_UNDECODABLE`),
  `AMOUNT_REFUSED` /
  `CAP_REFUSED` for an amount that is not one, `VALUE_REFUSED`, `tool_failed`,
  `BATCH_REFUSED`, `BODY_TOO_DEEP`, `CHAIN_REQUIRED`, `UNAUTHORIZED_CALL`,
  `EXECUTION_REVERTED`, the payload refusals (`payload_refusal` and its
  details, [Payload ids](#payload-ids)) and the one description it keeps,
  `transaction_status`'s, which names `pending` too. The bench imports
  the module, so a rename fails its suite.
Chain names are the reference's too: Arbitrum One is `arbitrum`, the name every
tool's `chain` argument takes, and `arbitrum_one` is not a chain. The
operator's own configuration may still carry the middleware's name for it —
the ledger variables, the safes, the fund requirements and a whitelist
persisted before the rename — and `chains.canonical_chain` resolves that one
alias on the way in, so nothing the operator set stops binding.

- `connect.switches` — `Switches`, the settings that may differ between
  `PRODUCTION` (what Pearl runs) and `TEST_INTERFACE` (the reference's
  behaviour). Where Connect and the reference both have a behaviour and they
  differ, Connect does what the reference does in every position, Pearl
  included, until a difference is agreed for both sides; only a feature the
  reference lacks keeps a switch that differs, on in `PRODUCTION` and off in
  `TEST_INTERFACE`. The guardrail's `no-approve-hash`, `no-wrapped-safe-call`
  and `undecodable-batch` are an agreed exception: the reference lacks them, and
  they have no switch. The set is given once, to
  `Signer(..., switches=)`, and `create_app` / `build_mcp` read it from the
  signer, so one build cannot mix two sets: no env var,
  setting or route can set one, `__main__` passes none, and the release binary
  excludes `connect.testing`. The switches that differ: `rest_signing_routes`
  (`POST /sign-and-send`; on in Pearl), `agent_topup_at_boot` (the
  [Agent top-up](#agent-top-up); on in Pearl), `guardrail_extra_rules`
  (on in Pearl: the `marketplace` floor, the payment-token approve rule and
  the restricted-mode raw-digest refusal; off, as in the reference, an agent
  may call a marketplace, a payment token's approve is held to the whitelist
  like any call, and `sign_message` signs any digest in restricted mode),
  `diff_source` (where the asset diff comes from: `logs` in Pearl, one
  `eth_simulateV1` with `traceTransfers`; `trace` in the test interface, the
  call run on a fork and reverted, its token deltas from balances read either
  side and its `called` and native moves from `debug_traceTransaction`. The
  shape is identical; `trace` additionally sees a token that moves without
  logging it, a log that understates a move, and a contract that emitted
  nothing, and it needs `evm_snapshot`, `evm_revert`, impersonation and the
  call tracer, which Pearl's RPCs do not have),
  `extra_approval_detection` (on in Pearl: the approvals Connect reads and
  the reference does not — a grant Permit2 logs rather than the token, an
  ERC-721 `Approval` of one id, and the filter that drops an approval which
  only lowers a live allowance. Off, neither grant is in the diff's
  `approvals` and an allowance a call only lowers is an approval like any
  other; an ERC-20 `approve` and a `setApprovalForAll` are read in both),
  `extra_response_fields` (on in Pearl: Connect's own fields on an answer,
  which the reference has no equivalent of — the per-chain `actionable`,
  `not_actionable_because`, `marketplace` and `facilitator` in `wallet_info`,
  the mech listing's `chain`, `total` and `note`, a mech report's
  `tools_note` and `offchain_note` and its `chain`, `payment_type` and
  `service_id`, and everything a mech request reports beyond the reference's
  five keys: `expires`, the queue report, `delivery_urls`, `watch_errors`,
  `failed_runs`, `reported_charges`, `replayed`, `chat_error`. A failed run
  and what the mech charged for it have no other surface, which is why Pearl
  keeps them. Off, each of those answers is held to the reference's keys,
  each present whatever Connect could read — `tools` an empty list rather
  than absent — and the bench compares it as a whole
  (`connect/answers.py`). Held at the tool, so the chat, the feed cards and
  the audit still read the whole report),
  `replay_id_strict` (on in Pearl: Connect's own request-id protections —
  the per-path namespaces (`safe:{id}` for a safe send against `{id}` for an
  EOA send), the refusal of an id reused for a different call, and the
  in-flight refusal. Off, one map at the MCP boundary holds every tool's
  request ids and a repeat answers what the first call answered, whatever the
  second asked, with no `replayed` marker and no refusal for an id still in
  flight: that repeat waits for the attempt running it and reads the one
  answer (`idempotency.ReplayMap`). The signer and the mech ledger keep their
  own rules in both positions; with the map in front, no id reaches them
  twice),
  `payload_ids` (on in Pearl: [Payload ids](#payload-ids), a permitted
  preflight's `payload_id`, the unpublished `safe_transaction` argument
  that binds a send to it, `POST /preflight-transaction` and the
  `payload_id` field on `POST /safe-transaction`; off, no id is answered,
  the argument is ignored, the route is not served and the field is an
  unknown parameter, as in the reference),
  `mech_queue_reports` (on in Pearl: `GET /mech-queue` and the stalled note
  a refusal and a request's answer carry; off, the route is not registered and a stall
  reports nothing, since the reference has no queue of its own. The queue
  itself orders every request in both positions: a bench trial supplies
  scripted mechs, so a second send path would never run),
  `scoped_tokens` ([Scoped tokens](#scoped-tokens); on in Pearl: scopes,
  per-token caps, a call with no known grant read as capped, and
  `POST /tokens`; off, the reference has none of it, so the route is not
  registered, no cap or scope refusal can be reached and no call is read as
  capped — the bearer token itself is still required) and `auth_hardening`
  (on in Pearl: the auth-failure lockout and the cross-origin refusal; off,
  as in the reference, every failed authentication answers 401 and any
  origin is served, on the authenticated surfaces and the settings router —
  `POST /session` and the chat keep their origin gate, which the reference
  has no counterpart for). One setting both positions
  hold the same way: `no_intent_policy`, `simulate-only` in each (`strict` is
  a policy neither uses; see [Intent gate](#intent-gate)).

The tool listing is the reference's, field for field, in both positions: the
reference's arguments and no others, each as the reference presents it — a
bare type, with no title, default or nullable union; `value` and
`max_payment` as strings carrying the reference's base-units description;
`intent` a bare object; `mech_request`'s `timeout` an integer; each tool's
`required` set the reference's, and `readOnlyHint` on exactly the tools the
reference marks read-only (and on `settings`, when `EXPOSE_MODE_TO_AGENT`
registers it). An argument a tool does not take is ignored and its name
logged. `simulate_transaction` always simulates the safe's call, `chain_call`
reads the latest block, `mech_tools` answers every live mech,
`mech_request` uses the off-chain flow with no `request_context`, and
`mech_result` waits its default.

`mech_tools` with no `priority_mech` answers `{"mechs": [...]}`, one entry
per live mech on the chain: `{address, tools, max_delivery_rate}`, the address as the indexer gave it, most active first.
When the indexer itself answers with an error (an indexing error, a 5xx),
the refusal says so: `could not list mechs for '<chain>': the marketplace's
indexer failed upstream; retrying now will not help, try again later`.
Each entry costs one contract read for the price and one metadata fetch for
the tool list, which `mech_listing.DetailCache` keeps for
`MECH_DETAIL_TTL_SECONDS` (120): a second listing inside that window reads
nothing, and the entry expires rather than lasting the process, since mech
pricing is live and a price cached until restart would be one a request is
then refused against. A failed read — the price read over RPC, or the
metadata that could not be fetched or parsed — is kept for
`MECH_DETAIL_FAILURE_TTL_SECONDS` (60): short, so a mech unreachable for a
moment comes back soon, but long enough that a broken one is not waited on
by every listing. A mech that could not be read is left off the listing and
logged as unreadable (and, while its failure is kept, as skipped) — a price
an agent cannot see is one it cannot pay. The mechs are read at once, at
most `MECH_DETAIL_WORKERS` (8) at a time on daemon threads, so one still
running never holds the process at exit, and a mech already being read is
not read again. A listing waits on each read for `MECH_DETAIL_WAIT_SECONDS`
(5) from when that read starts, so a mech queued behind slow ones is not
dropped for the queue's time, and in all for at most that wait per round of
the queue and never more than `MECH_LISTING_WAIT_SECONDS` (15), so a cold
cache of 100 mechs costs 15 s, not 65. A mech whose own read is slower, or
still queued when that runs out, is logged as still loading, left off that
listing, named in its `loading` field (Connect's own, held back with
`extra_response_fields` off; the listing's `note` says it may appear on the
next call: the tool's description is the reference's, word for word), and
listed by the next once its read lands in the cache. The order is the indexer's
either way. The reads go through a service built for reading only
(`MechService._read_service`: no safe, mech-client's client mode), so
discovery still needs no safe, which only paying does. A caller may still
pass `limit`/`offset` to slice it; no MCP tool does, and the answer carries
no paging field, so the default is the whole list rather than a cap it could
not mention. With `priority_mech` it answers `priority_mech` (not `mech`),
`tools` (always a list; why it is empty is the `tools_note` that
`extra_response_fields` carries), `max_delivery_rate`, `payment_token`,
`valory_operated`, `offchain_capable`, `default_max_payment`, `terms` and
`operator`, and a `mech_request` answers `request_ids`,
`delivery_results`, `pending_request_ids`, `payment` and `valory_operated`.
Connect's own fields sit beside each of those while
`extra_response_fields` is on; see [Bench parity](#bench-parity) for the
list.

`wallet_info` answers the reference's keys and no others:
`{eoa, chains, actionable_chains}`, each chain
`{safe, balances, tokens, native_symbol, rpc, chain_id}`. `balances` carries
the safe's `native`, the agent EOA's `eoa_native` and one entry per token in
`tokens`, which maps a symbol to its `address` and `decimals`; the two key
sets agree, because a token the chain answered no balance for is in neither.
The known tokens on a chain are the service's ERC-20s (`fund_requirements`)
and the ones the bundled skills keep in the safe (`wallet.SKILL_TOKENS`). A
chain with no safe has no holder, so `safe` and `native` are null and it
reports no token. A native balance that cannot be read makes the call an
error, `wallet.BalanceUnreadable` with Connect's fixed
`BALANCE_READ_FAILED`, rather than a reported one, so no caller reads an
unreachable chain as an empty one; a token balance that cannot be read costs
only that token, logged. The guardrail mode is not among the keys, and
`actionable_chains` is. The per-chain `actionable`,
`not_actionable_because`, `marketplace` and `facilitator` sit beside these
while `extra_response_fields` is on, which is how a Pearl session knows
which chain it can act on at all. `GET /wallet` keeps
Connect's own answer throughout, with those four in every position and a
`balances.error` object for a chain it could not read: the bundled skills
read that route, and the bench compares the MCP surface. `GET /wallet`
reads the chains at once, as `wallet_info` does, and `GET /wallet?chain=<name>`
answers that chain alone, reading no other (the skills' `connect()` asks for
its one chain; a chain not configured answers an empty `chains`).

Each chain in `GET /wallet` also carries `known_tokens`, Connect's table of the
chain's common tokens (`tokens.known_token_table` over `WELL_KNOWN_TOKENS`), by
lowercase address:

```json
{"0x2a22f9c3b484c3629090feed35f17ff8f88f76f0": {
  "symbol": "USDC.e", "name": "Gnosis xDAI Bridged USDC", "decimals": 6, "usd_stable": true}}
```

OCB reads it at session start and names tokens from it in its approval prompt
(from OCB 0.1.6); `usd_stable` marks the ones whose amount it may show in
dollars, at $1. It is fixed data, read from no chain, so it is there when the
balances are not, and `{}` for a chain the table does not hold. `wallet_info`
and `/funds-status` do not carry it.

Mech amounts are JSON integers, as the reference answers them: `mech_tools`'
`max_delivery_rate` and `default_max_payment`, and `mech_request`'s
`payment`, so an agent compares a price with its own `max_payment` without
parsing.

### Test interface

`connect.testing` builds this server in process, with everything Pearl's
launcher provides given directly instead. It is the bench's own entry point,
so every name in it is part of the contract: a rename breaks the bench's
suite. The module is excluded from the release binary, nothing under
`connect/` imports it, and every position it sets is a constructor argument of
the server it builds — never a setting, an env var or a route.

```python
from connect import testing

app = testing.build(
    [testing.chain("localfork", fork_url, 31337, safe, "ETH",
                   published_rpc_url=proxy_url, transport=counted_client)],
    account=owner, sink=ledger.append, on_send=sent.add,
)
answer = app.call("safe_transaction", {"chain": "localfork", "target": to, "value": "1"})
app.stop()
```

What `build` takes: the chain table (a chain the shipped table does not hold,
at a fork's chain id, is addressable, and `published_rpc_url` is reported to
the agent while Connect dials only the `transport` or `rpc_url`); the signing
`account`, or an address to `impersonate`, which sends through the chain's own
`anvil_impersonateAccount` and holds no key, so it signs no digest; a `sink`
that every record reaches as a dict, synchronously, before the call it belongs
to answers; the `faults` a trial arms; the guardrail `settings` (`mode` in the
reference's words, `unrestricted` or `whitelist`); `intent_gate`, off holding a
send to nothing but a revert check; the published listing's
`tool_descriptions` and `extra_tools`; the read tables `abis`, `signatures`
and `abi_notes`, each consulted before the ones Connect ships; and the hooks
`on_send` (every hash broadcast, including one whose receipt is never read),
`before_send` (immediately before a broadcast) and `on_tools_list` (each
answered listing, as published).

A `mech` script is a marketplace a trial writes the answers of: `tools` for
the listing and one mech's terms, `request` for a tool's result and `result`
for a late delivery. Only the answers are the script's. The price check, the
prepaid balance, the auto-deposit and every refusal are Connect's: a price
above the caller's `max_payment` is refused before anything is spent, a short
balance with `auto_deposit` off is refused with nothing deposited, and
otherwise the safe deposits `max(price, the script's default)` to the
reference's balance tracker through the signer — guarded, gated and recorded
as one deposit. A mech the script does not hold reads the unknown-mech text,
whether it was asked for a listing or for a request, and a request id buys one
answer: repeating it replays that answer, and reusing it for another question
is refused. `prepaid(chain)` reads the balance back and `set_prepaid` puts it
where a task wants it.

What the app answers: `call(tool, arguments)` runs one tool as the mount
would and `tool_specs()` renders the listing, both without a socket;
`tool_listings()` counts the listings answered (zero means a client loaded
none); `request_ids()` maps a request id to the answer a repeat of it
replays; and `stop()` releases the store, the queue and the threads, so a
trial builds and stops a server of its own. `server` is the FastAPI app and
`token` its bearer token, so an OpenAI-style client can be pointed at
[Chat completions](#chat-completions) (in process through a test client, or
served): each chain is a model, `chat@<chain>`, the first the default, paying
the chain's `chat_mech` (`testing.chain(..., chat_mech=...)`), which
`chat@<mech address>` selects too, as in Pearl; with none named, whichever
scripted mech serves the `chat` tool. An `Idempotency-Key` reused for
different messages answers 400 `idempotency-key-reused` and pays nothing, as
in Pearl, though the one replay map holds the key. A scripted answer carries
the `mech` paid and `payment_info` for its asset, shaped as a real one's
(the mech report's `payment` block: `type`, the payment label, and `note`,
plus `expected_costs` and `expected_cost_note` when the scripted terms give
`expected_costs`). Faults reach tool calls only,
not this route, by design: a simulated mech-marketplace outage must not also
cut the model of the agent under test. `set_settings`, `set_faults`,
`rearm`, `set_abis`, `set_abi_notes`, `set_tool_descriptions` and
`set_extra_tools`, `set_mechs` and `set_prepaid` change a trial mid-flight,
each taking effect from the next call or the next listing rather than from
whatever is in flight. The guardrail is the one exception, by design: it
re-reads its settings on every check, so settings changed during a call still
reach a check that call makes after them.

Every record Connect writes reaches the sink as a dict, before the call it
belongs to answers. The kinds, the fields each carries and the record set per
action are `connect/testing/records.md`, which the suite asserts against what
the sink received, in both directions. Connect writes one kind per mech
request and names the tool: the convention that a chat tool is a model call
belongs to the caller, not here.

A call ends in exactly one of three ways: an answer, a `ToolRefused` carrying
the text the transport would carry, or a `ResponseLost` — the action happened
and its answer did not arrive, which reads `LOST_RESPONSE` in process, as the
call's error over MCP and as 504 with the same text on Connect's own HTTP
surface. The faults produce the last two on a tool call, in process and over
`/mcp` alike: `drop_first_response` (keyed by tool, narrowed to one call by
`drop_when`, armed again by `rearm`), `signer_refuses` (a send or a digest
reads the signer-hold text) and `mech_outage` (either mech tool reads the 503
text). A call's own input check answers before a fault does, and a request id
an answer is held for replays rather than meeting one.

## Development

```bash
uv sync
uv run pytest -m "not integration"
# the connect-polymarket skill tests run the real SDK, kept out of uv.lock:
uv run --with polymarket-client==0.13.0 pytest tests/test_connect_polymarket_skill.py tests/test_connect_polymarket_trade_guard.py
```

Linting and CI checks mirror olas-operate-middleware (tomte toolchain via tox):

```bash
uv pip install "tomte[tox,cli]==0.7.0" tox-uv
tox -p -e flake8 -e pylint
tox -p -e black-check -e isort-check -e bandit -e safety -e mypy
tox -e unit-tests-coverage        # enforces 100% coverage
GNOSIS_RPC=<gnosis-rpc-url> tox -e integration-tests
tox -e launch-tests               # opens a real terminal for the terminal harnesses (stand-in binaries)
```

Run standalone (mimicking the Pearl runner):

```bash
export CONNECTION_LEDGER_CONFIG_LEDGER_APIS_GNOSIS_ADDRESS=<rpc-url>
export CONNECTION_CONFIGS_CONFIG_STORE_PATH=/path/to/persistent_data
export CONNECTION_CONFIGS_CONFIG_SAFE_CONTRACT_ADDRESSES='{"gnosis":"0x..."}'
export CONNECTION_CONFIGS_CONFIG_FUND_REQUIREMENTS='{"gnosis":{"agent":{"0x0000000000000000000000000000000000000000":{"threshold":"10000000000000000","topup":"50000000000000000"}},"safe":{"0x0000000000000000000000000000000000000000":{"threshold":"1000000000000000000","topup":"5000000000000000000"}}}}'
# cwd must contain ethereum_private_key.txt (encrypted web3 keystore JSON)
uv run python -m connect --password-stdin   # prompts "Enter password:" on a TTY
# legacy (password lands in /proc/<pid>/cmdline, readable by any local user):
uv run python -m connect --password <password>
```

## Olas packages

`packages/` holds the [Olas SDK](https://stack.olas.network/olas-sdk/) package
tree (mirroring `valory-xyz/olas-sdk-starter`):

- `packages/valory/agents/connect` — the agent blueprint (metadata; the
  runtime is the released binary)
- `packages/valory/services/connect` — the service package whose
  connection overrides define the env vars the binary consumes
  (`CONNECTION_LEDGER_CONFIG_LEDGER_APIS_<CHAIN>_ADDRESS`,
  `CONNECTION_CONFIGS_CONFIG_{SAFE_CONTRACT_ADDRESSES,STORE_PATH,FUND_REQUIREMENTS,LOG_LEVEL,MINUTES_PER_RUN,MECH_SETTLE_TIMEOUT,MECH_GAP_RETRIES,MECH_NONCE_MODE}`,
  `CONNECTION_CONFIGS_CONFIG_{STAKING_CONTRACT_ADDRESS,ACTIVITY_CHECKER_CONTRACT_ADDRESS,SERVICE_ID}`
  (see [Staking](#staking)), plus
  `CONNECTION_CONFIGS_CONFIG_MECHX_{MARKETPLACE,REGISTRY}_{BASE,POLYGON}_SQUID_URL`;
  see [Base and Polygon indexers](#base-and-polygon-indexers))
- `packages/packages.json` — pinned hashes (`dev` = ours, `third_party` =
  vendorable dependencies, synced on demand)

After changing a package: `autonomy packages sync && autonomy packages lock && autonomy push-all`
(requires `open-autonomy` + `open-aea-cli-ipfs`). Publishing to IPFS and
minting the agent blueprint/service on the Olas Registry follow the
[Pearl integration checklist](https://stack.olas.network/pearl/agent-integration-checklist/).

## Release

Publishing a GitHub release, or a pre-release, triggers
`.github/workflows/release.yml`, which:

- verifies the package hashes (`autonomy packages lock --check`) and pushes
  `packages/` to the Olas IPFS registry (`autonomy push-all`), and
- builds PyInstaller binaries named `agent_runner_{linux,macos,windows}_{x64,arm64}`
  — the asset names Pearl's middleware downloads and sha256-verifies.

A full release, published as one or promoted from a pre-release, also
publishes the Python library to PyPI (below).

### Python library

The `connect` package is also published to PyPI as `olas-connect`, for
callers that import it (OnchainBench). It ships no console script; Pearl
runs the binary. Each dependency is either an exact pin (`mcp`, `mech-client`
and `open-aea-ledger-ethereum`, whose internals Connect relies on) or a range
capped below the next breaking release, and `uv.lock`, which the unit suite
runs on, must sit inside every range (`tests/test_packaging.py`). While
mech-client is a git commit instead of its pin, the commit must be the full
one `uv.lock` resolved, and no release is cut (PyPI refuses the upload;
CLAUDE.md, "Dependency quirks"). Moving a
dependency past its cap is a deliberate change to both. Its version is the
release tag (`hatch-vcs`; nothing in the repo holds one). `release.yml`
publishes it through PyPI trusted publishing, from the `pypi` environment,
only for the repository's latest release, when that is tagged on `main` and
both built files carry the tag's version; a skipped publish says why in the
run summary. Every PR checks `uv.lock` against `pyproject.toml`, runs the
same build, installs the wheel in a clean environment and checks it ships
every file under `connect/assets/` (`library_package.yml`), and builds the
Linux binary and boots it until it reports itself healthy
(`packaging/boot_check.sh`).

## Further reading

- Contributing: [`CONTRIBUTING.md`](./CONTRIBUTING.md).
- Security policy: [`SECURITY.md`](./SECURITY.md).
- Agent UI integration: [`docs/agent-ui.md`](./docs/agent-ui.md).
- [Open Autonomy framework](https://stack.olas.network/open-autonomy/) and the
  [Pearl integration checklist](https://stack.olas.network/pearl/agent-integration-checklist/).
