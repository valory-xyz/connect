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

"""Shared plumbing for the connect-polymarket scripts.

Everything here routes signing through the local connect signer (the same
service the pearl-connect skill uses): raw digests via ``POST /sign-message``
and service-safe calls via ``POST /safe-transaction``. No key material is
ever available to this process.

Polygon mainnet addresses and API hosts mirror the production
``polymarket_trader`` service (valory/trader).
"""

import contextlib
import json
import os
import sys
import time
import typing as t
from decimal import Decimal, ROUND_DOWN
from pathlib import Path

import requests
from eth_abi import encode as abi_encode
from eth_utils import keccak, to_checksum_address
from web3 import Web3
from web3.exceptions import ContractLogicError, TimeExhausted
from web3.middleware.proof_of_authority import ExtraDataToPOAMiddleware

# The connect signer HTTP client lives in the sibling pearl-connect skill;
# both skills install side by side under .claude/skills and .agents/skills
# and are refreshed every boot, so reuse it rather than re-implement auth,
# retries and signing.
_PEARL_SCRIPTS = (
    Path(__file__).resolve().parent.parent.parent / "pearl-connect" / "scripts"
)
if str(_PEARL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_PEARL_SCRIPTS))
try:
    import signer_client
except ModuleNotFoundError as exc:  # pragma: no cover - install-shape guard
    raise ImportError(
        "connect-polymarket needs the sibling pearl-connect skill; expected "
        f"signer_client.py under {_PEARL_SCRIPTS}"
    ) from exc

# --- chain -------------------------------------------------------------------
CHAIN = "polygon"
CHAIN_ID = 137

# --- Polymarket contracts (Polygon mainnet, CLOB v2) ---------------------------
PUSD = to_checksum_address("0xC011a7E12a19f7B1f670d46F03B03f3342E82DFB")
USDC_E = to_checksum_address("0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174")
# Declared even though no flow here can spend it: a safe funded through Pearl
# routinely holds it, so every balance read must show it — omitting it reads
# as "no USDC" and looks like a funding blocker.
USDC = to_checksum_address("0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359")
COLLATERAL_ONRAMP = to_checksum_address("0x93070a847efEf7F70739046A929D47a521F5B8ee")
CTF = to_checksum_address("0x4D97DCd97eC945f40cF65F87097ACe5EA0476045")
CTF_EXCHANGE = to_checksum_address("0xE111180000d2663C0091e4f400237545B87B996B")
NEG_RISK_CTF_EXCHANGE = to_checksum_address(
    "0xe2222d279d744050d28e00520010520000310F59"
)
NEG_RISK_ADAPTER = to_checksum_address("0xd91E80cF2E7be2e162c6513ceD06f1dD0dA35296")
EXCHANGE_V3 = to_checksum_address("0xe3333700cA9d93003F00f0F71f8515005F6c00Aa")
POSITION_MANAGER = to_checksum_address("0x006F54F7f9A22e0000CC2AB60031000000ae9fEF")
CTF_COLLATERAL_ADAPTER = to_checksum_address(
    "0xAdA100Db00Ca00073811820692005400218FcE1f"
)
NEG_RISK_CTF_COLLATERAL_ADAPTER = to_checksum_address(
    "0xadA2005600Dec949baf300f4C6120000bDB6eAab"
)
DW_FACTORY = to_checksum_address("0x00000000000Fb5C9ADea0298D729A0CB3823Cc07")
ROUTER = to_checksum_address("0x12121212006e4CD160D18e3f00711DA5c3372600")

MAX_UINT256 = 2**256 - 1
PARENT_COLLECTION_ID = b"\x00" * 32
PUSD_DECIMALS = 6

# --- the labelled table of the above ------------------------------------------


class Contract(t.NamedTuple):
    """One contract: what it is called, where it is, and what it does."""

    name: str
    address: str
    role: str


# The one place each address above is described, so a role is never restated
# (and never drifts) elsewhere. It exists because the roles are close enough
# to swap by accident — the CTF holds the outcome shares, the onramp mints the
# collateral — and a wrong label reads exactly like a right one.
#
# Every address and role below, except the NegRiskAdapter role and the
# ExchangeV3, PositionManager, and Router rows, was checked against Polymarket's
# published deployments on 2026-08-06 (docs.polymarket.com/resources/contracts).
# The ExchangeV3, PositionManager, and Router addresses match the pinned SDK's
# environment config (polymarket-client 0.13.0).
# Rows are written with keywords: all three fields are strings, so a positional
# row would let a name and a role swap as silently as the mistake this table
# exists to prevent.
CONTRACTS: tuple[Contract, ...] = (
    Contract(
        name="pUSD",
        address=PUSD,
        role="Polymarket v2 collateral token (6 decimals) — what buys spend",
    ),
    Contract(
        name="USDC.e",
        address=USDC_E,
        role="Bridged USDC — the only asset the onramp wraps",
    ),
    Contract(
        name="USDC",
        address=USDC,
        role="Circle's native USDC — NOT wrappable; swap to USDC.e first",
    ),
    Contract(
        name="CollateralOnramp",
        address=COLLATERAL_ONRAMP,
        role="wrap(USDC.e) -> pUSD, called by the safe; wrap-only, no unwrap",
    ),
    Contract(
        name="CTF",
        address=CTF,
        role="Gnosis ConditionalTokens — the ERC-1155 holding every outcome share",
    ),
    Contract(
        name="CTFExchange",
        address=CTF_EXCHANGE,
        role="CLOB settlement for ordinary markets",
    ),
    Contract(
        name="NegRiskCTFExchange",
        address=NEG_RISK_CTF_EXCHANGE,
        role="CLOB settlement for neg-risk (multi-outcome) markets",
    ),
    Contract(
        name="NegRiskAdapter",
        address=NEG_RISK_ADAPTER,
        role=(
            "Wraps neg-risk positions; the CLOB checks the DW's pUSD and "
            "outcome-token approvals to it on neg-risk orders"
        ),
    ),
    Contract(
        name="ExchangeV3",
        address=EXCHANGE_V3,
        role="CLOB settlement for Protocol V2 markets",
    ),
    Contract(
        name="PositionManager",
        address=POSITION_MANAGER,
        role="The ERC-1155 holding every Protocol V2 position",
    ),
    Contract(
        name="CtfCollateralAdapter",
        address=CTF_COLLATERAL_ADAPTER,
        role="redeemPositions for ordinary markets",
    ),
    Contract(
        name="NegRiskCtfCollateralAdapter",
        address=NEG_RISK_CTF_COLLATERAL_ADAPTER,
        role="redeemPositions for neg-risk markets",
    ),
    Contract(
        name="DepositWalletFactory",
        address=DW_FACTORY,
        role="Deploys and dispatches to the per-owner DW; every relayer "
        "mutation targets it, never a DW directly",
    ),
    Contract(name="Router", address=ROUTER, role="Protocol V2 redeem, by the safe"),
)

_CONTRACTS_BY_ADDRESS = {c.address.lower(): c.name for c in CONTRACTS}


def contract_label(address: str) -> str:
    """Name a known Polymarket contract; an unknown one comes back unchanged."""
    return _CONTRACTS_BY_ADDRESS.get(str(address).lower(), str(address))


def labelled(addresses: t.Iterable[str]) -> dict:
    """Map each address to its contract name, for address-keyed reports."""
    return {address: contract_label(address) for address in addresses}


# --- API hosts -----------------------------------------------------------------
CLOB_HOST = "https://clob.polymarket.com"
GAMMA_API = "https://gamma-api.polymarket.com"
MARKET_URL = "https://polymarket.com/market/{slug}"
DATA_API = "https://data-api.polymarket.com"
# A paginated data-API read needing more pages than this is refused.
DATA_API_MAX_PAGES = 200
# Data-API v2 rejects a `limit` (page size) above this.
DATA_API_PAGE_MAX = 1000
# Data-API v2 rows are snake_case; the scripts read the v1 camelCase names.
POSITION_FIELDS_V2_TO_V1 = {
    "proxy_wallet": "proxyWallet",
    "token_id": "asset",  # nosec B105
    "condition_id": "conditionId",
    "current_size": "size",
    "avg_price": "avgPrice",
    "entry_cost_usdc": "initialValue",
    "current_value": "currentValue",
    "unrealized_pnl": "cashPnl",
    "current_price": "curPrice",
    "redeemable": "redeemable",
    "mergeable": "mergeable",
    "title": "title",
    "slug": "slug",
    "event_slug": "eventSlug",
    "outcome": "outcome",
    "outcome_index": "outcomeIndex",
    "end_date": "endDate",
    "negative_risk": "negativeRisk",
}
TRADE_FIELDS_V2_TO_V1 = {
    "proxy_wallet": "proxyWallet",
    "side": "side",
    "token_id": "asset",  # nosec B105
    "condition_id": "conditionId",
    "size": "size",
    "price": "price",
    "timestamp": "timestamp",
    "title": "title",
    "slug": "slug",
    "event_slug": "eventSlug",
    "outcome": "outcome",
    "outcome_index": "outcomeIndex",
    "transaction_hash": "transactionHash",
}
# Gamma market `version` traded by CLOB token id; v2 ones trade by position id.
SUPPORTED_MARKET_VERSION = "v1"
# Gamma serves only v1 rows unless asked; repeating `version` asks for both.
GAMMA_VERSIONS = ["v1", "v2"]
# Bits 40-103 of a Protocol V2 position id are reserved and always zero.
_V2_RESERVED_BITS = ((1 << 64) - 1) << 40
DEFAULT_RELAYER_PROXY_URL = "https://mpp.valory.xyz"

HTTP_TIMEOUT = 30

OCB_MESSAGE = (
    "Polymarket trading doesn't work in OCB, because it needs signatures that OCB "
    "doesn't allow. Nothing was sent. You can still look up markets and redeem "
    "winnings here. To trade, or to bring back money already in the deposit wallet, "
    "start a session with Claude Code or Codex."
)


def in_ocb() -> bool:
    """Whether this session runs in OCB, which alone sets the variable (blank counts)."""
    return signer_client.SESSION_CONFIG_ENV_VAR in os.environ


def refuse_in_ocb() -> None:
    """Exit with OCB_MESSAGE when this session runs in OCB."""
    if in_ocb():
        raise SystemExit(OCB_MESSAGE)


# re-exported so the scripts never reach into signer_client
ConnectError = signer_client.SignerRequestError
FeedField = signer_client.FeedField
BLANK_VALUE = signer_client.BLANK_VALUE
send_outcome = signer_client.send_outcome
REFUSED_BEFORE_SIGNING = signer_client.REFUSED_BEFORE_SIGNING
REVERTED_BEFORE_SIGNING = signer_client.REVERTED_BEFORE_SIGNING
# how a refusal under a guardrail, intent or token rule names that rule
SIGNER_RULE_MARKER = "rule '"

# every receipt wait of one command together, the shared library's
# `evm.RECEIPT_TIMEOUT_S` budget (pinned equal by a test): an agent harness may
# stop a command at 120 s, so a slow receipt ends the command with a "receipt
# pending" line instead of being killed mid-wait
RECEIPT_TIMEOUT_S = 100
RECEIPT_POLL_S = 2.0
# the shortest wait, even once the budget is spent: three receipt reads
RECEIPT_MIN_WAIT_S = 6.0
# a relayed transaction's own wait, outside the command budget
RELAYED_RECEIPT_TIMEOUT_S = 300
PENDING_ADVICE = (
    "check it with the transaction_status tool before sending anything again"
)
# when this command started (a script is one command per process), moved
# later by the time spent outside the budget (`outside_budget`)
_STARTED = time.monotonic()


def refused_by_rule(exc: Exception) -> bool:
    """Whether the signer refused before signing, naming the rule it refused under."""
    return (
        send_outcome(exc) == REFUSED_BEFORE_SIGNING and SIGNER_RULE_MARKER in exc.detail
    )


def receipt_wait() -> float:
    """Return how long the next receipt may be waited for in this command.

    What is left of RECEIPT_TIMEOUT_S since the command started, and at
    least RECEIPT_MIN_WAIT_S (three reads) once that is spent.
    """
    left = RECEIPT_TIMEOUT_S - (time.monotonic() - _STARTED)
    return max(RECEIPT_MIN_WAIT_S, left)


@contextlib.contextmanager
def outside_budget() -> t.Iterator[None]:
    """Leave the time spent in the block out of the receipt budget, even on a raise.

    A send waiting on the user's approval is not time spent waiting for a
    receipt, and an agent harness does not count it toward its command
    limit either.
    """
    global _STARTED  # pylint: disable=global-statement
    began = time.monotonic()
    try:
        yield
    finally:
        _STARTED += time.monotonic() - began


class ReceiptPending(SystemExit):
    """A sent transaction whose receipt did not come within the command's budget."""


# --- connect signer client ------------------------------------------------------


def _find_mcp_config(start: Path | None = None) -> tuple[str, str, Path]:
    """Find the workspace's MCP config; return (base_url, token, workspace_root).

    Delegates the walk + parse to the sibling client's ``load_mcp_config_dir``
    so there is exactly one implementation; the third element is the workspace
    root where this skill keeps its state.
    """
    return signer_client.load_mcp_config_dir(start)


class ConnectSigner(signer_client.SignerClient):
    """The pearl-connect signer client, extended for Polymarket on Polygon.

    Inherits the audited HTTP surface (bearer auth, ``/sign-message``,
    idempotent ``/safe-transaction`` with retries) from the sibling skill and
    adds only what Polymarket needs: a PoA-aware Polygon web3 for reads, the
    agent/safe addresses, an EIP-191 helper and receipt polling. Every
    signature still goes through the signer and its guardrail.
    """

    def __init__(self, base_url: str, token: str, workspace: Path) -> None:
        """Initialize the shared client on Polygon, plus workspace/w3 state."""
        super().__init__(base_url, token, CHAIN)
        self.workspace = workspace
        self._info: dict | None = None
        self._w3: Web3 | None = None

    @classmethod
    def from_workspace(cls, start: Path | None = None) -> "ConnectSigner":
        """Build a client from the workspace's .mcp.json."""
        base_url, token, root = _find_mcp_config(start)
        return cls(base_url, token, root)

    # -- wallet / chain --------------------------------------------------------

    def wallet_info(self) -> dict:  # type: ignore[override]
        """Agent addresses, per-chain safes/RPCs and native balances (cached)."""
        return self._wallet()

    def _wallet(self, chain: str | None = None) -> dict:
        """Read every chain once and answer `chain_info` from that read too.

        A flow reads the agent EOA and the Polygon entry, so one cached read
        of every chain costs one request where a per-chain one would add more.
        """
        del chain  # the cached answer holds every chain
        if self._info is None:
            self._info = super()._wallet()
        return self._info

    @property
    def agent_eoa(self) -> str:
        """The agent EOA address (the CLOB signer / DW owner)."""
        return to_checksum_address(self.wallet_info()["agent_eoa"])

    @property
    def safe_address(self) -> str:
        """The service safe on Polygon — the treasury every flow returns to."""
        safe = self.chain_info(CHAIN).get("safe")
        if not safe:
            raise ConnectError(
                f"the agent has no service safe on '{CHAIN}' — Polymarket "
                "flows need the safe as the recoverable treasury; ask the "
                "operator to deploy the service on Polygon"
            )
        return to_checksum_address(safe)

    @property
    def w3(self) -> Web3:
        """web3 on the configured Polygon RPC (reads only; sends go via signer)."""
        if self._w3 is None:
            rpc = self.chain_info(CHAIN).get("rpc")
            if not rpc:
                raise ConnectError(
                    f"the signer reports '{CHAIN}' with no RPC URL; ask the "
                    "operator to configure the Polygon chain"
                )
            self._w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 60}))
            self._w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
        return self._w3

    # -- signing ---------------------------------------------------------------

    # sign_digest (str or bytes) is inherited from the base SignerClient.

    def personal_sign(self, message: str) -> str:
        """EIP-191 personal_sign of a text message (digest built locally)."""
        raw = message.encode()
        digest = keccak(
            b"\x19Ethereum Signed Message:\n" + str(len(raw)).encode() + raw
        )
        return self.sign_digest(digest)

    def safe_transaction(  # pylint: disable=too-many-arguments
        self,
        to: str,
        data: str,
        value: int = 0,
        request_id: str | None = None,
        intent: dict | None = None,
    ) -> str:
        """Have the service safe make this call on Polygon; returns tx_hash.

        Thin wrapper over the inherited idempotent send: the sibling client
        fills nonce/gas, signs, broadcasts, and replays the same request_id
        on a lost response so a retry never double-spends. `intent` is what
        the call may do ("Intents" in the pearl-connect skill).
        """
        return self.send_transaction(
            {"to": to_checksum_address(to), "value": value, "data": data},
            request_id=request_id,
            intent=intent,
        )

    def send_transaction(
        self, tx: dict, request_id: str | None = None, intent: dict | None = None
    ) -> str:
        """Send as inherited, its time (the user's approval) outside the receipt budget."""
        # this also leaves out the client's own transport retries inside the send
        with outside_budget():
            return super().send_transaction(tx, request_id=request_id, intent=intent)

    def wait_receipt(
        self,
        tx_hash: str,
        timeout: float | None = None,
        pending_advice: str = PENDING_ADVICE,
    ) -> dict:
        """Wait for the tx receipt via web3; returns {'status': 1|0, 'tx_hash'}.

        Delegates polling to web3 (which handles a not-yet-mined tx
        internally). The wait is what is left of the command's
        RECEIPT_TIMEOUT_S (`receipt_wait`) unless `timeout` is given.

        Raises:
            ReceiptPending: when no receipt came in time, after printing a
                "sent, receipt pending" line that ends with `pending_advice`.
        """
        wait = receipt_wait() if timeout is None else timeout
        try:
            receipt = self.w3.eth.wait_for_transaction_receipt(
                tx_hash, timeout=wait, poll_latency=RECEIPT_POLL_S
            )
        except TimeExhausted as exc:
            say(f"sent, receipt pending: transaction {tx_hash}; {pending_advice}")
            raise ReceiptPending(
                f"transaction {tx_hash} was sent but has not confirmed within "
                f"{wait:.0f}s; its fate is unknown and it "
                "may still land, so check that hash with transaction_status "
                "before resending anything"
            ) from exc
        return {"tx_hash": tx_hash, "status": int(receipt["status"])}


# --- workspace state --------------------------------------------------------------

STATE_SUBDIR = "polymarket"
STATE_FILE = "state.json"


def state_path(cs: ConnectSigner) -> Path:
    """Return the skill's state file inside the agent workspace."""
    return cs.workspace / STATE_SUBDIR / STATE_FILE


def load_state(cs: ConnectSigner) -> dict:
    """Load the persisted skill state: empty if missing, an error if corrupt."""
    path = state_path(cs)
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise SystemExit(
            f"state file {path} is unreadable/corrupt ({e}); refusing to "
            "continue, as treating it as empty could orphan a funded "
            "DepositWallet. Inspect or remove it deliberately before retrying."
        ) from e


def save_state(cs: ConnectSigner, state: dict) -> None:
    """Persist the skill state atomically (0600: caches revocable API creds).

    Write to a temp file in the same dir, fsync, then ``os.replace`` — a
    crash mid-write leaves the previous state intact rather than a truncated
    file the loader would reject.
    """
    path = state_path(cs)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(state, indent=2).encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    path.chmod(0o600)


# -- typed state accessors -------------------------------------------------------


def dw_open_tokens(cs: ConnectSigner) -> list:
    """CTF token ids the DW may currently hold (recorded at buy time).

    Backstops the sweep against data-API indexing lag: a token just bought
    is here immediately, before the off-chain indexer reflects it.
    """
    raw = load_state(cs).get("dw_open_tokens") or []
    return [int(t) for t in raw]


def dw_pending_buy_tokens(cs: ConnectSigner) -> list:
    """Token ids whose buy submission outcome is still ambiguous."""
    return sorted(_dw_pending_buy_counts(load_state(cs)))


def _dw_pending_buy_counts(state: dict) -> dict:
    """Return positive pending-intent counts."""
    return {
        int(token_id): int(count)
        for token_id, count in (state.get("dw_pending_buy_counts") or {}).items()
        if int(count) > 0
    }


def _store_dw_pending_buy_counts(state: dict, counts: dict) -> None:
    """Store normalized pending-intent counts."""
    state["dw_pending_buy_counts"] = {
        str(token_id): counts[token_id]
        for token_id in sorted(counts)
        if counts[token_id] > 0
    }


def record_dw_token(cs: ConnectSigner, token_id: int) -> None:
    """Note that the DW may now hold `token_id` (idempotent)."""
    state = load_state(cs)
    tokens = {int(t) for t in state.get("dw_open_tokens") or []}
    if int(token_id) not in tokens:
        tokens.add(int(token_id))
        state["dw_open_tokens"] = sorted(tokens)
        save_state(cs, state)


def record_dw_buy_intent(cs: ConnectSigner, token_id: int) -> None:
    """Persist a holdings hint and one pending marker for this submission."""
    state = load_state(cs)
    token_id = int(token_id)
    tokens = {int(t) for t in state.get("dw_open_tokens") or []}
    pending = _dw_pending_buy_counts(state)
    tokens.add(token_id)
    pending[token_id] = pending.get(token_id, 0) + 1
    state["dw_open_tokens"] = sorted(tokens)
    _store_dw_pending_buy_counts(state, pending)
    save_state(cs, state)


def resolve_dw_buy_intent(cs: ConnectSigner, token_id: int) -> None:
    """Resolve one buy submission by dropping a single pending marker.

    Accepted and rejected submissions do exactly the same bookkeeping. The
    `dw_open_tokens` hint is deliberately left alone in both cases: a pending
    count reaching zero does not prove this submission owns the hint, since
    earlier buys and `funds.py cmd_return_position` write the same key, and
    dropping a shared hint could hide a real position from the sweep.
    """
    state = load_state(cs)
    token_id = int(token_id)
    pending = _dw_pending_buy_counts(state)
    if token_id in pending:
        pending[token_id] -= 1
    _store_dw_pending_buy_counts(state, pending)
    save_state(cs, state)


# Aliases so the call sites still read intentionally (accepted vs rejected),
# even though the resolution is identical.
confirm_dw_buy_intent = resolve_dw_buy_intent
reject_dw_buy_intent = resolve_dw_buy_intent


def record_dw_token_best_effort(cs: ConnectSigner, token_id: int) -> bool:
    """Record a DW token without ever masking an already-completed action.

    Called AFTER an order fills or a transfer confirms on-chain, so a
    state-write failure here must not raise and make the completed action
    look failed (which could prompt a double-spend on retry). Warn instead;
    the operator can still sweep safely with an explicit ``--token-ids``.
    """
    try:
        record_dw_token(cs, token_id)
        return True
    except Exception as e:  # noqa: BLE001 - best-effort after a done action
        print(
            f"WARNING: could not record DW token {token_id} to state ({e}); "
            "the action itself succeeded. If you sweep, pass --token-ids "
            f"{token_id} so it is not left behind.",
            file=sys.stderr,
        )
        return False


def forget_dw_tokens(cs: ConnectSigner, token_ids: list) -> None:
    """Drop swept holdings hints while preserving unresolved buy submissions."""
    state = load_state(cs)
    forgotten = {int(t) for t in token_ids}
    remaining = {int(t) for t in state.get("dw_open_tokens") or []} - forgotten
    state["dw_open_tokens"] = sorted(remaining)
    save_state(cs, state)


# --- receipt enforcement --------------------------------------------------------


def check_mined(receipt: dict, action: str) -> dict:
    """Raise unless the tx receipt confirms success (status == 1).

    Fund-moving commands must fail loudly on a reverted (status 0) or
    unconfirmed (status None) transaction rather than
    printing an optimistic label next to a failure.
    """
    if receipt.get("status") != 1:
        raise SystemExit(
            f"{action} did not confirm on-chain "
            f"(status={receipt.get('status')}, tx={receipt.get('tx_hash')}); "
            "verify on-chain before retrying — re-running is not a no-op"
        )
    return receipt


# --- calldata encoding -------------------------------------------------------------


def _call(signature: str, types: list, args: list) -> str:
    return "0x" + (keccak(text=signature)[:4] + abi_encode(types, args)).hex()


def encode_erc20_approve(spender: str, amount: int) -> str:
    """approve(address,uint256)."""
    return _call(
        "approve(address,uint256)",
        ["address", "uint256"],
        [to_checksum_address(spender), amount],
    )


def encode_erc20_transfer(to: str, amount: int) -> str:
    """transfer(address,uint256)."""
    return _call(
        "transfer(address,uint256)",
        ["address", "uint256"],
        [to_checksum_address(to), amount],
    )


def encode_set_approval_for_all(operator: str, approved: bool) -> str:
    """setApprovalForAll(address,bool)."""
    return _call(
        "setApprovalForAll(address,bool)",
        ["address", "bool"],
        [to_checksum_address(operator), approved],
    )


def encode_erc1155_safe_transfer(frm: str, to: str, token_id: int, amount: int) -> str:
    """safeTransferFrom(address,address,uint256,uint256,bytes)."""
    return _call(
        "safeTransferFrom(address,address,uint256,uint256,bytes)",
        ["address", "address", "uint256", "uint256", "bytes"],
        [to_checksum_address(frm), to_checksum_address(to), token_id, amount, b""],
    )


def encode_onramp_wrap(asset: str, to: str, amount: int) -> str:
    """CollateralOnramp.wrap(address,address,uint256) — USDC.e only; mints pUSD to `to`."""
    return _call(
        "wrap(address,address,uint256)",
        ["address", "address", "uint256"],
        [to_checksum_address(asset), to_checksum_address(to), amount],
    )


def encode_redeem_positions(condition_id: str, index_sets: list) -> str:
    """Collateral-adapter redeemPositions(address,bytes32,bytes32,uint256[]).

    Both CtfCollateralAdapter and NegRiskCtfCollateralAdapter expose this
    4-arg signature; only the destination contract differs. The deployed
    adapters ignore the uint256[] argument (they read position balances and
    partition themselves) — passing [1 << outcomeIndex] documents intent.
    """
    condition = bytes.fromhex(condition_id.removeprefix("0x"))
    return _call(
        "redeemPositions(address,bytes32,bytes32,uint256[])",
        ["address", "bytes32", "bytes32", "uint256[]"],
        [PUSD, PARENT_COLLECTION_ID, condition, index_sets],
    )


# --- chain reads --------------------------------------------------------------------


def _eth_call(w3: Web3, to: str, data: str) -> bytes:
    return bytes(w3.eth.call({"to": to_checksum_address(to), "data": data}))


def erc20_balance_of(w3: Web3, token: str, owner: str) -> int:
    """ERC-20 balanceOf(owner), in base units."""
    data = _call("balanceOf(address)", ["address"], [to_checksum_address(owner)])
    return int.from_bytes(_eth_call(w3, token, data), "big")


def erc20_allowance(w3: Web3, token: str, owner: str, spender: str) -> int:
    """ERC-20 allowance(owner, spender)."""
    data = _call(
        "allowance(address,address)",
        ["address", "address"],
        [to_checksum_address(owner), to_checksum_address(spender)],
    )
    return int.from_bytes(_eth_call(w3, token, data), "big")


def erc1155_balance_of(w3: Web3, token: str, owner: str, token_id: int) -> int:
    """ERC-1155 balanceOf(owner, id)."""
    data = _call(
        "balanceOf(address,uint256)",
        ["address", "uint256"],
        [to_checksum_address(owner), token_id],
    )
    return int.from_bytes(_eth_call(w3, token, data), "big")


def is_approved_for_all(w3: Web3, token: str, owner: str, operator: str) -> bool:
    """ERC-1155 isApprovedForAll(owner, operator)."""
    data = _call(
        "isApprovedForAll(address,address)",
        ["address", "address"],
        [to_checksum_address(owner), to_checksum_address(operator)],
    )
    return int.from_bytes(_eth_call(w3, token, data), "big") == 1


def dw_nonce(w3: Web3, dw: str) -> int:
    """Read the DepositWallet nonce() — replay protection for owner-signed batches."""
    data = "0x" + keccak(text="nonce()")[:4].hex()
    return int.from_bytes(_eth_call(w3, dw, data), "big")


def contract_owner(w3: Web3, address: str) -> str | None:
    """owner() of a contract, or None if it genuinely has no owner().

    Returns None ONLY when the address is not an Ownable contract (the call
    reverts, or there is no code / empty return). A transport/RPC failure is
    re-raised, NOT swallowed as None — callers use None to mean "not owned by
    us / not deployed" and would otherwise redeploy over a funded wallet on a
    transient RPC blip.
    """
    try:
        raw = _eth_call(w3, address, "0x" + keccak(text="owner()")[:4].hex())
    except ContractLogicError:
        return None  # reverted → not an Ownable contract
    if len(raw) < 32:
        return None  # no code / empty return → not Ownable
    return to_checksum_address("0x" + raw.hex()[-40:])


def _ask_factory_for_address(w3: Web3, signature: str, types: list, args: list) -> str:
    """Return the non-zero address a DW factory view answers, or raise."""
    raw = _eth_call(w3, DW_FACTORY, _call(signature, types, args))
    if len(raw) != 32 or any(raw[:12]) or not any(raw[12:]):
        raise SystemExit(
            f"the DepositWallet factory {DW_FACTORY} answered {signature} with "
            f"0x{raw.hex()}, which is not an address; cannot tell whether this "
            "agent already has a DepositWallet"
        )
    return to_checksum_address(raw[12:])


def predicted_dw(w3: Web3, owner: str) -> str:
    """Return the address the factory gives `owner`'s DepositWallet, deployed or not."""
    implementation = _ask_factory_for_address(w3, "implementation()", [], [])
    owner_id = abi_encode(["address"], [owner])
    return _ask_factory_for_address(
        w3,
        "predictWalletAddress(address,bytes32)",
        ["address", "bytes32"],
        [implementation, owner_id],
    )


# --- canonical approval set ------------------------------------------------------------

# Polymarket's relayer refuses a pUSD approval to ExchangeV3 unless it is MaxUint256.
# The collateral adapters are left out: redemption runs from the service safe, not
# the DW (see redeem.py, which grants those to the safe itself).
APPROVAL_SPENDERS_PUSD = (
    CTF_EXCHANGE,
    NEG_RISK_CTF_EXCHANGE,
    NEG_RISK_ADAPTER,
    EXCHANGE_V3,
)
APPROVAL_OPERATORS_CTF = (CTF_EXCHANGE, NEG_RISK_CTF_EXCHANGE, NEG_RISK_ADAPTER)
APPROVAL_OPERATORS_POSITION_MANAGER = (EXCHANGE_V3,)


def approval_contracts() -> dict:
    """Name the canonical set's contracts, keyed like ``approvals_status``.

    So a caller printing the status can print what each address is beside it,
    without either side listing the venues a second time.
    """
    return {
        "pusd_allowances": labelled(APPROVAL_SPENDERS_PUSD),
        "ctf_operators": labelled(APPROVAL_OPERATORS_CTF),
        "position_manager_operators": labelled(APPROVAL_OPERATORS_POSITION_MANAGER),
    }


def approvals_status(w3: Web3, owner: str) -> dict:
    """Read the on-chain approval state for `owner` against the canonical set."""
    return {
        "pusd_allowances": {
            spender: erc20_allowance(w3, PUSD, owner, spender) > 0
            for spender in APPROVAL_SPENDERS_PUSD
        },
        "ctf_operators": {
            operator: is_approved_for_all(w3, CTF, owner, operator)
            for operator in APPROVAL_OPERATORS_CTF
        },
        "position_manager_operators": {
            operator: is_approved_for_all(w3, POSITION_MANAGER, owner, operator)
            for operator in APPROVAL_OPERATORS_POSITION_MANAGER
        },
    }


def missing_approval_calls(w3: Web3, owner: str) -> list:
    """Return the {"target","data"} calls that grant whatever the set lacks."""
    status = approvals_status(w3, owner)
    calls: list = []
    for spender, ok in status["pusd_allowances"].items():
        if not ok:
            calls.append(
                {"target": PUSD, "data": encode_erc20_approve(spender, MAX_UINT256)}
            )
    for operator, ok in status["ctf_operators"].items():
        if not ok:
            calls.append(
                {"target": CTF, "data": encode_set_approval_for_all(operator, True)}
            )
    for operator, ok in status["position_manager_operators"].items():
        if not ok:
            data = encode_set_approval_for_all(operator, True)
            calls.append({"target": POSITION_MANAGER, "data": data})
    return calls


# --- misc -------------------------------------------------------------------------------


def usd_to_units(amount: float) -> int:
    """Whole-token pUSD/USDC amount → 6-decimal base units."""
    return int(round(amount * 10**PUSD_DECIMALS))


def units_to_usd(units: int) -> float:
    """6-decimal base units → whole-token amount."""
    return units / 10**PUSD_DECIMALS


def http_get_json(url: str, params: dict | None = None) -> t.Any:
    """GET a public JSON endpoint (Gamma / data-api / CLOB reads)."""
    response = requests.get(url, params=params, timeout=HTTP_TIMEOUT)
    response.raise_for_status()
    return response.json()


def http_post_json(url: str, payload: t.Any) -> t.Any:
    """POST to a public JSON endpoint (the CLOB's batched price reads)."""
    response = requests.post(url, json=payload, timeout=HTTP_TIMEOUT)
    response.raise_for_status()
    return response.json()


def price_or_none(value: t.Any) -> float | None:
    """Parse a price string, or None when it is missing/empty/unparseable."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def clob_live_prices(token_ids: t.Iterable) -> dict:
    """Live top of book per token id: {token_id: {best_bid, best_ask, mid}}.

    One batched POST covers every token, so pricing a whole listing costs a
    single call.

    Mind the CLOB's side convention, the opposite of what the names suggest:
    ``side=BUY`` returns the best **bid** and ``side=SELL`` the best **ask**
    (verified against the raw book), so a taker *pays* the ask and *receives*
    the bid. The keys here are named for what the numbers are, never for the
    side that produced them.
    """
    tokens = [str(token) for token in dict.fromkeys(token_ids) if token]
    if not tokens:
        return {}
    payload = [
        {"token_id": token, "side": side}
        for token in tokens
        for side in ("BUY", "SELL")
    ]
    raw = http_post_json(f"{CLOB_HOST}/prices", payload)
    if not isinstance(raw, dict):
        raise ValueError(
            f"CLOB /prices returned {type(raw).__name__}, expected an object"
        )
    live = {}
    for token, sides in raw.items():
        sides = sides if isinstance(sides, dict) else {}
        best_bid = price_or_none(sides.get("BUY"))
        best_ask = price_or_none(sides.get("SELL"))
        mid = None
        if best_bid is not None and best_ask is not None:
            mid = round((best_bid + best_ask) / 2, 6)
        live[str(token)] = {"best_bid": best_bid, "best_ask": best_ask, "mid": mid}
    return live


# --- order pricing ----------------------------------------------------------------

# The CLOB rejects a marketable order worth less than this once the taker-fee
# reserve is out of the spend — which is why a bet equal to the whole DW
# balance bounces.
MIN_MARKETABLE_USD = 1.0
_CENT = Decimal("0.01")

BUY_SIDE = "BUY"
SELL_SIDE = "SELL"


def _blocked_reason(usd: float, spendable: float, shortfall: float) -> str | None:
    """Why the CLOB would refuse this buy — the two causes need opposite fixes.

    A bet under the minimum has to be raised; one the fee shrinks under it has
    to be funded. Saying "top up" for the first would send the caller to add
    pUSD it already has.
    """
    if spendable >= MIN_MARKETABLE_USD:
        return None
    if usd < MIN_MARKETABLE_USD:
        return (
            f"the bet itself is under the CLOB's ${MIN_MARKETABLE_USD:.0f} "
            "marketable minimum — raise it; more pUSD will not help"
        )
    return (
        f"only ${spendable:.2f} of this ${usd:.2f} buy can be funded once the "
        f"taker fee is held back, under the CLOB's ${MIN_MARKETABLE_USD:.0f} "
        f"marketable minimum — add {max(0.0, shortfall):.4f} pUSD"
    )


def quote_buy(  # pylint: disable=too-many-arguments
    token_id: str,
    usd: float,
    balance: float,
    order_type: t.Any,
    price: float,
    spend: t.Callable[[Decimal], Decimal],
) -> dict:
    """Price a buy against the live book: fill price, fee, shares, top-up.

    Every number comes from the CLOB SDK's own sizing, the one `trade.py buy`
    sizes its order with, so a quote and the buy that follows it cannot
    disagree: `price` is the fill price `usd` reaches on the book, and
    `spend(balance)` what the SDK spends of `usd` from that balance once the
    market's taker fee is held back. The fee is measured, not derived.

    Both are passed in on purpose — this lives here, away from trade.py's
    SDK imports, so the arithmetic can be tested without installing the SDK.
    """
    exact = Decimal(str(usd))
    affordable = float(spend(Decimal(str(balance))))
    # Short of all of `usd`, the SDK's spend scales with the balance: `usd`
    # scaled by what a balance of exactly `usd` spends is the balance that
    # spends all of it, to within a cent, and the SDK confirms the cent.
    need = (exact * exact / spend(exact)).quantize(_CENT, ROUND_DOWN)
    while spend(need) < exact:
        need += _CENT
    required = float(need)
    fee = required - usd
    # What the order is actually worth: the spend, or what the balance leaves
    # of it after the fee. Comparing only the fee-shrunk figure to the minimum
    # passes a bet that was under it to begin with — a $0.50 quote against a
    # fat balance is affordable in full and still bounced by the venue.
    spendable = min(affordable, usd)
    return {
        "token_id": token_id,
        "side": "buy",
        "order_type": str(order_type),
        "requested_usd": round(usd, 6),
        "fill_price": price,
        "estimated_shares": round(usd / price, 6) if price else None,
        "estimated_fee_usd": round(fee, 6),
        "required_dw_balance_usd": round(required, 6),
        "dw_balance_usd": round(balance, 6),
        "shortfall_usd": round(max(0.0, required - balance), 6),
        "spendable_now_usd": round(affordable, 6),
        "blocked": spendable < MIN_MARKETABLE_USD,
        "blocked_reason": _blocked_reason(usd, spendable, required - balance),
        "note": (
            "fill_price is the average price this size would pay at the "
            "current book, not the top of book; the book moves, so a quote is "
            "an estimate until the order matches"
        ),
    }


def to_v1_fields(row: dict, field_map: dict) -> dict:
    """Rename a data-API v2 row to the v1 field names the scripts read.

    Fields with no v1 counterpart are dropped.
    """
    return {v1: row[v2] for v2, v1 in field_map.items() if v2 in row}


def data_api_page(page: t.Any, label: str) -> tuple[list, str | None]:
    """Split one data-API v2 page into its rows and the next page's cursor.

    A documented miss is ``data: null`` or an empty list, never an error;
    any other shape is refused rather than read as "no rows".
    """
    malformed = SystemExit(
        f"{label} API returned malformed data: expected a v2 page, got "
        f"{type(page).__name__}; refusing to claim all rows were discovered"
    )
    if not isinstance(page, dict):
        raise malformed
    rows = page.get("data")
    rows = [] if rows is None else rows
    pagination = page.get("pagination")
    if (
        not isinstance(pagination, dict)
        or not isinstance(rows, list)
        or not all(isinstance(row, dict) for row in rows)
    ):
        raise malformed
    return rows, pagination.get("next_cursor")


def fetch_data_api_rows(
    path: str, query: dict, *, label: str, max_rows: int | None = None
) -> list:
    """Follow a data-API v2 read across its pages, or fail loudly.

    Reads every page, or stops once `max_rows` rows are in hand. A malformed
    page, a repeated cursor and more than DATA_API_MAX_PAGES pages are
    refused rather than mistaken for "that is all there is"; `label` names
    the caller in those errors so the operator knows which read was
    incomplete.
    """
    rows: list = []
    seen: set = set()
    cursor = None
    for _ in range(DATA_API_MAX_PAGES):
        page_params = {**query, "cursor": cursor} if cursor else query
        page = http_get_json(f"{DATA_API}{path}", params=page_params)
        page_rows, cursor = data_api_page(page, label)
        rows.extend(page_rows)
        if max_rows is not None and len(rows) >= max_rows:
            return rows[:max_rows]
        if not cursor:
            return rows
        if cursor in seen:
            raise SystemExit(
                f"{label} API repeated a pagination cursor; refusing to claim "
                "all rows were discovered"
            )
        seen.add(cursor)
    raise SystemExit(
        f"{label} pagination limit reached; refusing to claim all rows were "
        "discovered"
    )


def fetch_all_positions(
    params: dict,
    *,
    label: str,
    page_limit: int,
    redeemable: bool = False,
) -> list:
    """Fetch every ``/v2/positions`` row for `params`, or fail loudly.

    Every held position is read, dust included. `redeemable` narrows to
    settled positions and also reaches into archived markets, so those are
    still redeemed; other reads leave archived markets out, as v1 did, since
    they have no order book to sell into. v2 ignores a ``redeemable``
    parameter, so the row flag is checked too.
    """
    query = {
        **params,
        "limit": page_limit,
        "filter_type": "TOKENS",
        "filter_amount": 0,
    }
    if redeemable:
        query["status"] = "REDEEMABLE"
        query["include_archived"] = "true"
    rows = fetch_data_api_rows("/v2/positions", query, label=label)
    positions = [to_v1_fields(row, POSITION_FIELDS_V2_TO_V1) for row in rows]
    if not redeemable:
        return positions
    return [p for p in positions if p.get("redeemable")]


def v2_module(token_id: t.Any) -> int:
    """Return a V2 position id's module (1 binary, 2 neg-risk, 3 combo), or 0 for V1."""
    text = str(token_id)
    value = int(text) if text.isascii() and text.isdigit() else 0
    module = value >> 248
    return module if module in (1, 2, 3) and not value & _V2_RESERVED_BITS else 0


def position_contract(token_id: t.Any) -> str:
    """Return the ERC-1155 holding an outcome: PositionManager for V2, else the CTF."""
    return POSITION_MANAGER if v2_module(token_id) else CTF


def gamma_params(**params: t.Any) -> dict:
    """Return Gamma query `params`, asking for v1 and v2 rows alike."""
    return {**params, "version": GAMMA_VERSIONS}


def gamma_token_params(token_id: t.Any) -> dict:
    """Return Gamma's query for the market that trades `token_id`."""
    if v2_module(token_id):
        return gamma_params(position_ids=str(token_id))
    return {"clob_token_ids": str(token_id)}


def require_supported_market(token_id: str) -> None:
    """Refuse an outcome token unless an open market this skill trades lists it.

    Only v1 and binary v2 markets (Gamma ``version``) settle on the contracts
    this skill signs for, and Gamma omits closed markets by default, so a
    token no open market lists is refused as well.
    """
    module = v2_module(token_id)
    markets = http_get_json(f"{GAMMA_API}/markets", params=gamma_token_params(token_id))
    listed = markets if isinstance(markets, list) else []
    versions = {market.get("version") for market in listed if isinstance(market, dict)}
    if module > 1 or versions != {"v2" if module else "v1"}:
        raise SystemExit(
            f"no open {'binary v2' if module else 'v1'} market lists token "
            f"{token_id}; this skill trades only v1 and binary v2 markets "
            "(Gamma `version`), and a closed market cannot be traded"
        )


def print_json(payload: t.Any) -> None:
    """Print a JSON result for the calling agent to read."""
    print(json.dumps(payload, indent=2, default=str))


def say(text: str) -> None:
    """Print a line on stdout at once; a closed stdout loses nothing else."""
    try:
        print(text, flush=True)
    except OSError:  # BrokenPipeError (EPIPE) and a closed stream alike
        pass


def warn(text: str) -> None:
    """Print a line on stderr that cannot stop a run between two sends.

    With `2>&1 | head` stderr is the closed pipe stdout is, and an error
    raised there in a loop of sends would leave the rest unsent.
    """
    try:
        print(text, file=sys.stderr, flush=True)
    except OSError:  # BrokenPipeError (EPIPE) and a closed stream alike
        pass


def constants_report() -> dict:
    """Return the published reference: every address and host, named."""
    return {
        "chain": {"name": CHAIN, "chain_id": CHAIN_ID},
        "contracts": [c._asdict() for c in CONTRACTS],
        "api_hosts": {
            "clob": CLOB_HOST,
            "gamma": GAMMA_API,
            "data": DATA_API,
            "relayer_proxy": DEFAULT_RELAYER_PROXY_URL,
        },
        "dw_trading_approvals": approval_contracts(),
    }


# Pearl's feed titles, from the server's feed.TRADE_TITLES
TITLE_OPENED: t.Final = "Opened a position"
TITLE_CLOSED: t.Final = "Closed a position"
TITLE_REDEEMED: t.Final = "Redeemed a position"
# the labels of their card fields
MARKET_LABEL: t.Final = "Market"
SIDE_LABEL: t.Final = "Side"
AMOUNT_LABEL: t.Final = "Amount"


def json_field(market: dict, key: str) -> t.Any:
    """Read a Gamma field that may be a JSON-encoded string (list) or native."""
    value = market.get(key)
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def trading_ids(market: dict) -> t.Any:
    """Return the ids a market trades by: V2 position ids, else CLOB token ids."""
    v2 = market.get("version") == "v2"
    return json_field(market, "positionIds" if v2 else "clobTokenIds")


def _gamma_market(params: dict, what: str) -> dict:
    """Return the market Gamma answers `params` with, or {} with a stderr warning."""
    try:
        markets = http_get_json(f"{GAMMA_API}/markets", params=params)
    except (requests.RequestException, ValueError) as e:
        print(f"warning: no market for {what} on Gamma ({e})", file=sys.stderr)
        return {}
    market = markets[0] if isinstance(markets, list) and markets else {}
    if not market:
        print(f"warning: Gamma knows no market {what}", file=sys.stderr)
    return market if isinstance(market, dict) else {}


def _market_field(market: dict) -> FeedField:
    """Return a card's Market, linked when Gamma knows it."""
    field: FeedField = {
        "label": MARKET_LABEL,
        "value": str(market.get("question") or "Polymarket market"),
    }
    if isinstance(market.get("slug"), str) and market["slug"]:
        field["url"] = MARKET_URL.format(slug=market["slug"])
    return field


def market_field_for_token(token_id: str) -> FeedField:
    """Return a traded token's Market field alone, for a card that shows no Side."""
    return _market_field(_gamma_market(gamma_token_params(token_id), token_id))


def market_and_side_for_token(token_id: str) -> list[FeedField]:
    """Return a traded token's card fields: its Market and the Side it is."""
    market = _gamma_market(gamma_token_params(token_id), token_id)
    ids = trading_ids(market)
    tokens = [str(x) for x in ids] if isinstance(ids, list) else []
    outcomes = json_field(market, "outcomes")
    outcomes = outcomes if isinstance(outcomes, list) else []
    if str(token_id) in tokens and len(outcomes) == len(tokens):
        side = str(outcomes[tokens.index(str(token_id))])
    else:
        print(f"warning: no outcome named for token {token_id}", file=sys.stderr)
        side = BLANK_VALUE
    return [_market_field(market), {"label": SIDE_LABEL, "value": side}]


def market_field_for_condition(condition_id: str) -> FeedField:
    """Return a redeemed condition's Market field, asking Gamma for closed markets."""
    params = gamma_params(condition_ids=str(condition_id), closed="true")
    return _market_field(_gamma_market(params, condition_id))


if __name__ == "__main__":
    # Reference only — no network, no signer, no workspace. Run it before
    # quoting an address anywhere.
    print_json(constants_report())
