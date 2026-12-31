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

"""Shared pytest fixtures."""

import asyncio
import io
import json
import logging
import sys
import threading
import time
import typing as t
import urllib.request
from concurrent.futures import Executor, Future
from pathlib import Path
from types import SimpleNamespace

import pytest
from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from eth_account import Account
from eth_account.signers.local import LocalAccount
from eth_utils import to_checksum_address
from fastapi.testclient import TestClient
from hexbytes import HexBytes
from mcp.server.fastmcp import FastMCP
from web3 import Web3
from web3.exceptions import TimeExhausted, TransactionNotFound, Web3RPCError

from connect import __main__ as main_module
from connect import call_log
from connect import guard as guard_module
from connect import launch_check
from connect import mech as mech_module
from connect import workspace as workspace_module
from connect.activity import ACTIVITY_LOG_FILE, ActivityLog
from connect.chain_read import SYMBOL_SELECTOR
from connect.chat import ChatAgent
from connect.config import AppConfig, ChainConfig, MECH_NONCE_MODE_SEQUENTIAL
from connect.feed import FEED_FILE, Feed, LifetimeCount
from connect.guard import Guard
from connect.intent import APPROVAL, NATIVE_LOG_ADDRESS, TRANSFER, TRANSFER_SINGLE
from connect.mech import MechService
from connect.safe import APPROVE_HASH_SELECTOR, EXEC_TRANSACTION_SELECTOR
from connect.server import app as app_module
from connect.server import auth as auth_module
from connect.server.app import create_app
from connect.server.auth import GrantStore
from connect.server.feed_cards import FeedCards
from connect.server.mcp_tools import build_mcp
from connect.settings import (
    MODE_RESTRICTED,
    MODE_UNRESTRICTED,
    Protected,
    SETTINGS_FILE,
    Settings,
    SettingsStore,
    derive_mac_key,
)
from connect.signer import Signer, _ChainState
from connect.simulate import BALANCE_OF_SELECTOR
from connect.switches import PRODUCTION, Switches
from connect.wallet_value import WalletValuer
from connect.workspace import Workspace

TEST_PASSWORD = "test-password"  # nosec B105

ASSETS = Path(__file__).resolve().parent.parent / "connect" / "assets"
PONS_SCRIPTS = ASSETS / "skills" / "connect-pons" / "scripts"
sys.path.insert(0, str(ASSETS / "lib"))
sys.path.insert(0, str(PONS_SCRIPTS))

import curve  # noqa: E402  pylint: disable=wrong-import-position
import discovery  # noqa: E402  pylint: disable=wrong-import-position
import evm  # noqa: E402  pylint: disable=wrong-import-position
import ipfs  # noqa: E402  pylint: disable=wrong-import-position
import launch  # noqa: E402  pylint: disable=wrong-import-position
import pons  # noqa: E402  pylint: disable=wrong-import-position
import router  # noqa: E402  pylint: disable=wrong-import-position
import tokens  # noqa: E402  pylint: disable=wrong-import-position
import trade  # noqa: E402  pylint: disable=wrong-import-position
import uniswap  # noqa: E402  pylint: disable=wrong-import-position
import web  # noqa: E402  pylint: disable=wrong-import-position

TOKEN = to_checksum_address("0x19D861Fc391E70a7FA49f4FBf56588dFC5572BB0")
OTHER = to_checksum_address("0x51250B135174Ca09450EC01c4afF73CF69DBb590")
SESSION_ID = call_log.SessionId("connect-9c51238f-cff2-491c-86cc-0c337be89142")
CALL_ID = "olas-ocb-agent-1234"
CURVE = to_checksum_address("0x470701688607CC0583417b07a2C8E5c675c31305")
DEPLOYER = to_checksum_address("0x490c9a6E2784243C435d21F79448283085C26fc1")
V3_FACTORY = uniswap.DEPLOYMENTS[4663]["v3_factory"]
STATE_VIEW = uniswap.DEPLOYMENTS[4663]["v4_state_view"]


def _word(value: int) -> bytes:
    """One ABI word."""
    return value.to_bytes(32, "big")


def _text(value: str) -> bytes:
    """Encode a string return."""
    return abi_encode(["string"], [value])


def _v2_record(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    token: str = TOKEN,
    pair: str = pons.USDG,
    phase: int = 0,
    exists: bool = True,
    fee: int = 0,
    spacing: int = 200,
    creator: str = DEPLOYER,
) -> bytes:
    """Encode a V2 factory LaunchedToken return."""
    record = pons.V2Record(
        token=token,
        curve=CURVE,
        deployer=DEPLOYER,
        creatorFeeRecipient=creator,
        pairToken=pair,
        graduationThreshold=8090,
        poolFee=fee,
        tickSpacing=spacing,
        creatorTaxBps=100,
        buybackEnabled=True,
        phase=phase,
        sweptQuote=0,
        sweptTokens=0,
        sweptAt=0,
        exists=exists,
    )
    return abi_encode([pons.V2_RECORD], [record])


def _v1_record(
    token: str = TOKEN, paired: str = pons.WETH, exists: bool = True
) -> bytes:
    """Encode a V1 factory LaunchedToken return."""
    record = pons.V1Record(
        token=token,
        deployer=DEPLOYER,
        pairedToken=paired,
        positionManager=DEPLOYER,
        positionId=1,
        dexId=0,
        launchConfigId=0,
        restrictionsEndBlock=0,
        supply=10**27,
        isToken0=False,
        poolFee=10000,
        exists=exists,
        initialBuyAmount=0,
    )
    return abi_encode([pons.V1_RECORD], [record])


class _Eth:
    """A scripted eth namespace: calls answered by (to, calldata prefix)."""

    def __init__(self, chain: "Chain") -> None:
        """Bind to the chain script."""
        self._chain = chain
        self.block_number = chain.head

    def call(self, tx: dict) -> bytes:
        """Answer an eth_call from the script."""
        return self._chain.answer(tx["to"], bytes(tx["data"]))

    def get_logs(self, query: dict) -> list:
        """Answer a log query from the script."""
        return self._chain.logs(query)


class Chain:
    """Scripted chain state for one test."""

    def __init__(self) -> None:
        """Start empty: every unknown call is a test bug."""
        self.head = 30_000_000
        self.calls: dict[tuple[str, bytes], bytes] = {}
        self.names: dict[str, tuple[t.Union[str, bytes], t.Union[str, bytes]]] = {}
        self.multicall_targets: list[str] = []
        self.feed_logs: dict[bytes, list[tuple[int, str]]] = {}
        self.log_queries: list[dict] = []
        self.log_errors: list[Exception] = []
        self.multicall_short = False
        self.eth = _Eth(self)

    def on(self, to: str, data: bytes, result: bytes) -> None:
        """Script one call; data is matched as a prefix."""
        self.calls[(to_checksum_address(to), data)] = result

    def answer(self, to: str, data: bytes) -> bytes:
        """Find the scripted answer for a call."""
        to = to_checksum_address(to)
        if to == evm.MULTICALL3:
            return self._multicall(data)
        for (where, prefix), result in self.calls.items():
            if where == to and data.startswith(prefix):
                return result
        raise AssertionError(f"unscripted eth_call to {to}: {data.hex()}")

    def _multicall(self, data: bytes) -> bytes:
        """Answer an aggregate3 of name()/symbol() reads."""
        assert data.startswith(evm.SEL_AGGREGATE3)
        (calls,) = abi_decode(["(address,bool,bytes)[]"], data[4:])
        results = []
        for target, _, calldata in calls:
            self.multicall_targets.append(to_checksum_address(target))
            known = self.names.get(to_checksum_address(target))
            if known is None:
                results.append((False, b""))
            elif known == ("bad", "bad"):
                results.append((True, b"\x01"))
            else:
                text = known[0] if calldata == evm.SEL_NAME else known[1]
                results.append((True, text if isinstance(text, bytes) else _text(text)))
        if self.multicall_short:
            results = results[:-1]
        return abi_encode(["(bool,bytes)[]"], [results])

    def logs(self, query: dict) -> list:
        """Answer a log query, or raise a scripted error first."""
        self.log_queries.append(query)
        if self.log_errors:
            raise self.log_errors.pop(0)
        topic = bytes.fromhex(query["topics"][0][2:])
        return [
            {
                "blockNumber": block,
                "topics": [topic, bytes(12) + bytes.fromhex(tok[2:])],
            }
            for block, tok in self.feed_logs.get(topic, [])
            if query["fromBlock"] <= block <= query["toBlock"]
        ]


def _identity(chain: Chain, token: str) -> None:
    """Script a token's name, symbol and decimals."""
    chain.on(token, evm.SEL_NAME, _text("Pons"))
    chain.on(token, evm.SEL_SYMBOL, _text("PONS"))
    chain.on(token, evm.SEL_DECIMALS, _word(18))


def _not_v2(chain: Chain, token: str) -> None:
    """Script the V2 factory to know nothing of a token."""
    chain.on(
        pons.V2_FACTORY,
        pons.SEL_GET_LAUNCHED + abi_encode(["address"], [token]),
        _v2_record(exists=False),
    )


def _v2(chain: Chain, token: str = TOKEN, **record: t.Any) -> None:
    """Script a V2 launch on a USDG curve (unless overridden)."""
    chain.on(
        pons.V2_FACTORY,
        pons.SEL_GET_LAUNCHED + abi_encode(["address"], [token]),
        _v2_record(token=token, **record),
    )
    _identity(chain, token)
    chain.on(pons.USDG, evm.SEL_SYMBOL, _text("USDG"))
    chain.on(pons.USDG, evm.SEL_DECIMALS, _word(6))
    chain.on(CURVE, pons.SEL_FEE_BPS, _word(100))
    chain.on(
        pons.V2_FACTORY,
        pons.SEL_FEE_POLICY + abi_encode(["address"], [token]),
        abi_encode([pons.FEE_POLICY], [(DEPLOYER, 3000, 5000, 250, 300)]),
    )


def _v1(chain: Chain, token: str = TOKEN, factory: int = 0, **record: t.Any) -> None:
    """Script a V1 launch whose v3 pool the Uniswap factory agrees with."""
    _not_v2(chain, token)
    lookup = pons.SEL_GET_LAUNCHED + abi_encode(["address"], [token])
    for position, where in enumerate(pons.V1_FACTORIES):
        found = position == factory
        chain.on(where, lookup, _v1_record(token=token, exists=found, **record))
    _identity(chain, token)
    chain.on(pons.WETH, evm.SEL_DECIMALS, _word(18))
    pool = uniswap.pool_address(4663, token, pons.WETH, 10000)
    chain.on(V3_FACTORY, uniswap.SEL_GET_POOL, _word(int(pool, 16)))


@pytest.fixture(name="chain")
def chain_fixture(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Chain:
    """Provide a scripted chain, a clean cwd and no pauses between requests."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(discovery, "REQUEST_PAUSE_S", 0)
    monkeypatch.setattr(discovery.time, "sleep", lambda _s: None)
    return Chain()


@pytest.fixture
def account() -> LocalAccount:
    """Throwaway agent EOA."""
    return Account.create()


@pytest.fixture
def keystore_dir(tmp_path: Path, account: LocalAccount) -> Path:
    """Directory holding an encrypted keystore for the throwaway EOA."""
    keystore = Account.encrypt(account.key, TEST_PASSWORD)
    (tmp_path / "ethereum_private_key.txt").write_text(json.dumps(keystore))
    return tmp_path


@pytest.fixture
def store_path(tmp_path: Path) -> Path:
    """Temporary persistent_data dir."""
    store = tmp_path / "persistent_data"
    store.mkdir()
    return store


def audit_entries(store_path: Path) -> list[dict]:
    """Read the audit trail as the operator reads it: the log file on disk.

    The one source of truth for what was recorded — the server keeps no
    in-memory copy to assert against, so a test that passes here passes
    against the artifact itself.
    """
    path = store_path / ACTIVITY_LOG_FILE
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def feed_on_disk(store_path: Path) -> list[dict]:
    """Read feed.jsonl as the middleware serves it; nothing for a fresh store."""
    path = store_path / FEED_FILE
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def audit_kinds(store_path: Path) -> list[str]:
    """Return the recorded kinds, in order."""
    return [entry["kind"] for entry in audit_entries(store_path)]


BATCH_SHAPES: dict[str, tuple[list[str], t.Callable[[str, bytes], tuple]]] = {
    "252dba42": (["(address,bytes)[]"], lambda to, data: (to, data)),
    "c3077fa9": (["(address,bytes)[]"], lambda to, data: (to, data)),
    "bce38bd7": (["bool", "(address,bytes)[]"], lambda to, data: (to, data)),
    "399542e9": (["bool", "(address,bytes)[]"], lambda to, data: (to, data)),
    "82ad56cb": (["(address,bool,bytes)[]"], lambda to, data: (to, True, data)),
    "174dea71": (
        ["(address,bool,uint256,bytes)[]"],
        lambda to, data: (to, True, 0, data),
    ),
}
AGGREGATE3 = "82ad56cb"
OTHER_SAFE = "0x" + "dd" * 20
APPROVE_HASH_CALL = bytes.fromhex(APPROVE_HASH_SELECTOR + "ab" * 32)


def batch_calldata(*calls: tuple[str, bytes], selector: str = AGGREGATE3) -> bytes:
    """Encode a Multicall3 batch of (target, calldata) calls."""
    types, entry = BATCH_SHAPES[selector]
    entries = [entry(to, data) for to, data in calls]
    args: list = [entries] if len(types) == 1 else [False, entries]
    return bytes.fromhex(selector) + abi_encode(types, args)


def shared_blob_batch(entries: int, blob: int) -> bytes:
    """Encode an aggregate3 whose entries all point at one `blob`-byte call."""
    one = batch_calldata(("0x" + "bb" * 20, b"\x00" * blob))[4:]
    # outer offset, length, then the one entry's offset and its body
    body = one[96:]
    offsets = (32 * entries).to_bytes(32, "big") * entries
    return (
        bytes.fromhex(AGGREGATE3)
        + one[:32]
        + entries.to_bytes(32, "big")
        + offsets
        + body
    )


@pytest.fixture
def app_config(store_path: Path) -> AppConfig:
    """Config with one fake chain, in sequential mode (README, "One payer per safe")."""
    return AppConfig(
        chains={
            "testchain": ChainConfig(
                rpc_url="http://127.0.0.1:9",  # never actually contacted in unit tests
                safe_address="0x" + "22" * 20,
            )
        },
        store_path=store_path,
        mech_nonce_mode=MECH_NONCE_MODE_SEQUENTIAL,
    )


class _Answered(t.NamedTuple):
    """One contract read, already answered."""

    value: t.Any

    def call(self) -> t.Any:
        """Return the answer."""
        return self.value


class Erc20Fake:
    """An ERC-20 the token reads can ask for its `symbol()` and `decimals()`."""

    def __init__(self, symbol: str, decimals: int = 6) -> None:
        """Initialize."""
        self._symbol = symbol
        self._decimals = decimals
        self.functions = self

    def symbol(self) -> _Answered:
        """Answer the token's symbol."""
        return _Answered(self._symbol)

    def decimals(self) -> _Answered:
        """Answer the token's decimals."""
        return _Answered(self._decimals)


def erc20_contracts(tokens: dict[str, Erc20Fake]) -> t.Callable[..., Erc20Fake]:
    """Return a `w3.eth.contract` factory over `tokens`, keyed by address in any case."""
    known = {address.lower(): token for address, token in tokens.items()}
    return lambda address, abi: known[address.lower()]


class FakeEth:
    """Minimal Web3.eth stand-in for signer tests."""

    def __init__(self) -> None:
        """Initialize."""
        self.sent: list[bytes] = []
        self.pending_nonce = 5
        self.receipt: dict | None = None
        self.balance = 12345
        self.fail_broadcast = False
        self.base_fee: int | None = 10**9
        self.priority_fee_raises = False
        self.contracts: set[str] = set()
        self.held: set[bytes] = set()  # hashes get_transaction finds
        self.receipt_waits: list[float] = []  # the timeout of each receipt wait
        self._lock = threading.Lock()

    def call(self, tx: dict) -> bytes:
        """Answer a raw symbol() with what the test's contract fake says, ABI-encoded."""
        assert tx["data"] == SYMBOL_SELECTOR
        contract = self.contract(tx["to"], None)  # type: ignore[attr-defined]  # pylint: disable=no-member
        return abi_encode(["string"], [contract.functions.symbol().call()])

    def get_balance(self, address: str) -> int:
        """Return the fixed balance."""
        return self.balance

    def get_code(self, address: str) -> bytes:
        """Return code for the addresses configured as contracts, else none."""
        return b"\x01" if address.lower() in self.contracts else b""

    def get_transaction(self, tx_hash: object) -> dict:
        """Answer a transaction the node holds (`held`), else TransactionNotFound."""
        if bytes(t.cast(bytes, tx_hash)) not in self.held:
            raise TransactionNotFound(f"{tx_hash!r} not found")
        return {"hash": tx_hash}

    def get_transaction_receipt(self, tx_hash: object) -> dict:
        """Return the configured receipt or raise TransactionNotFound (as web3 does)."""
        if self.receipt is None:
            raise TransactionNotFound(f"{tx_hash!r} not mined")
        return self.receipt

    def wait_for_transaction_receipt(
        self, tx_hash: object, timeout: float = 120, poll_latency: float = 0.1
    ) -> dict:
        """Record the timeout; return the configured receipt or raise TimeExhausted."""
        self.receipt_waits.append(timeout)
        if self.receipt is None:
            raise TimeExhausted(f"tx not mined within {timeout}s")
        return self.receipt

    def get_transaction_count(
        self, address: str, block_identifier: str | None = None
    ) -> int:
        """Return the fixed pending nonce."""
        return self.pending_nonce

    def estimate_gas(self, tx: dict) -> int:
        """Return a fixed gas estimate."""
        return 21_000

    def get_block(self, _: str) -> dict:
        """Return a block, with a base fee unless configured legacy."""
        if self.base_fee is None:
            return {}
        return {"baseFeePerGas": self.base_fee}

    @property
    def max_priority_fee(self) -> int:
        """Return a fixed priority fee, or raise if configured to."""
        if self.priority_fee_raises:
            raise RuntimeError("no eth_maxPriorityFeePerGas")
        return 10**9

    @property
    def gas_price(self) -> int:
        """Return a fixed legacy gas price."""
        return 2 * 10**9

    def send_raw_transaction(self, raw: bytes) -> HexBytes:
        """Record the raw tx and return its keccak hash."""
        if self.fail_broadcast:
            # what web3 7 raises for a node's rejection: not a ValueError
            raise Web3RPCError("insufficient funds for gas * price + value")
        with self._lock:
            self.sent.append(bytes(raw))
        return HexBytes(Web3.keccak(bytes(raw)))


class FakeMiddlewareOnion:
    """Records middleware injections (the signer adds the PoA middleware)."""

    def __init__(self) -> None:
        """Initialize."""
        self.injected: list = []

    def inject(self, middleware: object, layer: int = 0) -> None:
        """Record an injection."""
        self.injected.append((middleware, layer))


# an address that stands in for the test chain's mech marketplace, which the
# guard's floor rule refuses an agent-composed call to
MARKETPLACE = "0x" + "5b" * 20


@pytest.fixture
def market(monkeypatch: pytest.MonkeyPatch) -> str:
    """Make `MARKETPLACE` the test chain's mech marketplace; return it."""
    monkeypatch.setattr(
        guard_module, "MECH_MARKETPLACES", {"testchain": frozenset({MARKETPLACE})}
    )
    return MARKETPLACE


# what the stateless streamable-HTTP transport takes on a tool call
MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


def mcp_call(client: TestClient, token: str, method: str, params: dict) -> t.Any:
    """Send one JSON-RPC request through the real `/mcp` mount; return the response."""
    return client.post(
        "/mcp/",
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        headers={**MCP_HEADERS, "Authorization": f"Bearer {token}"},
    )


def rpc_message(response: t.Any) -> dict:
    """Return the JSON-RPC message of an `/mcp` response, a JSON body or an SSE line."""
    assert response.status_code == 200, response.text
    if response.headers["content-type"].startswith("application/json"):
        return response.json()
    data = [line for line in response.text.splitlines() if line.startswith("data:")]
    return json.loads(data[-1].removeprefix("data:"))


def tool_error(message: dict) -> str:
    """Return the text of a JSON-RPC message's `isError` tool result."""
    result = message["result"]
    assert result["isError"] is True, result
    return result["content"][0]["text"]


def tool_answer(response: t.Any) -> dict:
    """Return a tool's JSON answer from an `/mcp` response."""
    result = rpc_message(response)["result"]
    assert not result["isError"], result
    return json.loads(result["content"][0]["text"])


def abi_word(n: int) -> str:
    """Return a number as one 32-byte ABI word, without 0x."""
    return hex(n)[2:].rjust(64, "0")


def log_topic(address: str) -> str:
    """Return an address as a log topic."""
    return "0x" + address.lower().removeprefix("0x").rjust(64, "0")


# execTransaction calldata whose `bytes` length word overflows eth_abi's index
EXEC_TRANSACTION_OVERFLOW = (
    "0x"
    + EXEC_TRANSACTION_SELECTOR
    + "".join(abi_word(0x140 if i in (2, 9) else 0) for i in range(10))
    + abi_word(2**255)
)


def approval_log(token: str, owner: str, spender: str, amount: int) -> dict:
    """Return an ERC-20 Approval log: `owner` lets `spender` move `amount`."""
    return {
        "address": token,
        "topics": [APPROVAL, log_topic(owner), log_topic(spender)],
        "data": "0x" + abi_word(amount),
    }


def transfer_log(
    src: str, dst: str, amount: int, address: str = NATIVE_LOG_ADDRESS
) -> dict:
    """Return a Transfer log: the synthetic native one, or a token's at `address`."""
    return {
        "address": address,
        "topics": [TRANSFER, log_topic(src), log_topic(dst)],
        "data": "0x" + abi_word(amount),
    }


def position_out_log(
    holder: str, contract: str, to: str, amount: int = 1, token_id: int = 7
) -> dict:
    """Return an ERC-1155 TransferSingle moving `amount` of `token_id` from `holder` to `to`."""
    return {
        "address": contract,
        "topics": [
            TRANSFER_SINGLE,
            log_topic(holder),
            log_topic(holder),
            log_topic(to),
        ],
        "data": "0x" + abi_word(token_id) + abi_word(amount),
    }


class FakeProvider:  # pylint: disable=too-many-instance-attributes
    """eth_simulateV1 stand-in: the call succeeds, and native value is logged.

    `logs` adds logs to every simulation; `status` and `error` make it revert;
    `unavailable` makes the RPC refuse the method, as forno.celo.org does.
    `prepaid` answers the gate's prepaid balance reads: tracker -> (balance
    before the call, balance after it).

    It answers the `trace` diff source too (S17), from the same fields, so a
    test that arms a diff gets the same verdict at either switch position: a
    snapshot, the call mined with those logs, call-tracer frames for the
    native moves, `balanceOf` reads that fall back to the state the snapshot
    holds once it is reverted, and the revert itself. `holdings` is what the
    sender holds of a token before the call (its delta after it is the one
    the logs describe), and `silent` names a token that moves without logging
    it and a contract that is called without logging anything — the coverage
    `trace` buys and `logs` cannot have.
    """

    def __init__(self) -> None:
        """Initialize."""
        self.simulated: list[dict] = []
        self.logs: list[dict] = []
        self.status = "0x1"
        self.error: dict | str | None = None
        self.unavailable = False
        self.traced = True  # False: an RPC that ignores traceTransfers
        self.symbols: dict[str, str] = {}  # token -> symbol() answer, 0x-hex
        self.prepaid: dict[str, tuple[int, int]] = {}
        self.holdings: dict[str, int] = {}  # token -> what the sender held
        self.silent: dict[str, int] = {}  # token -> a move it never logged
        self.silent_calls: list[str] = []  # addresses reached, logging nothing
        self.tracer = True  # False: a node with no debug_traceTransaction
        self.snapshots: list[str] = []  # every snapshot taken, in order
        self.reverted: list[str] = []  # and every one reverted to
        self.impersonated: list[str] = []
        self.sent: list[dict] = []  # the traced calls mined on the fork
        self.native: dict[str, int] = {}  # address -> its native balance
        self.gas_price = 10**9
        self.funded: list[tuple[str, int]] = []  # every anvil_setBalance
        self.storage: dict[tuple[str, str], str] = {}  # (address, slot) -> word

    def make_request(self, method: str, params: list) -> dict:
        """Answer eth_simulateV1, the `trace` source's own calls, and symbol()."""
        if method in _FORK_METHODS:
            return _FORK_METHODS[method](self, params)
        if method == "eth_call":
            if self.error is not None and params[0].get("from"):
                # the `trace` source replaying a reverted call for its reason,
                # which a fork answers with the error itself
                return {"error": self.error}
            return {"result": self._read(params[0])}
        assert method == "eth_simulateV1"
        # what the gate's diff depends on: without traceTransfers a real node
        # emits no native Transfer logs, and a plain value send would look
        # like it moves nothing
        assert params[0]["traceTransfers"] is True
        assert params[0]["validation"] is False
        assert params[1] == "latest"
        if self.unavailable:
            return {"error": {"code": -32601, "message": "method not whitelisted"}}
        calls = params[0]["blockStateCalls"][0]["calls"]
        reads = (len(calls) - 2) // 2  # a prepaid read before and after the call
        call, canary = calls[reads : reads + 2]
        if not call["data"].startswith("0x"):  # as a node does: `0X` is not hex
            return {"error": {"code": -32602, "message": "invalid hex prefix"}}
        self.simulated.append(call)
        logs = list(self.logs)
        value = int(call["value"], 16)
        if value and self.traced:
            logs.insert(0, transfer_log(call["from"], call["to"], value))
        result: dict[str, t.Any] = {
            "status": self.status,
            "returnData": "0x",
            "gasUsed": "0x5208",
        }
        result["logs"] = logs
        if self.error is not None:
            result["error"] = self.error
        block = {**params[0]["blockStateCalls"][0], "calls": [call, canary]}
        before = [self._prepaid(read, 0) for read in calls[:reads]]
        after = [self._prepaid(read, 1) for read in calls[reads + 2 :]]
        answered = [*before, result, canary_result(block, self.traced), *after]
        return {"result": [{"calls": answered}]}

    def _prepaid(self, read: dict, when: int) -> dict:
        """Answer one prepaid balance read, before (0) or after (1) the call."""
        balance = self.prepaid[read["to"]][when]
        data = "0x" + abi_word(balance)
        return {"status": "0x1", "returnData": data, "gasUsed": "0x5208", "logs": []}

    def _read(self, call: dict) -> str:
        """Answer one eth_call: a token's symbol, or the sender's balance of it."""
        data = str(call.get("data", ""))
        if data.startswith(BALANCE_OF_SELECTOR):
            token = str(call["to"]).lower()
            held = self.holdings.get(token, TRACED_HOLDING)
            return "0x" + abi_word(
                held if self._at_snapshot() else held + self._moved(token)
            )
        return self.symbols.get(call["to"], "0x")

    def _at_snapshot(self) -> bool:
        """Whether the fork is back at the state the last snapshot holds."""
        return bool(self.reverted) and self.reverted[-1:] == self.snapshots[-1:]

    def _moved(self, token: str) -> int:
        """Return what the call moved of `token`: its logged sum, plus a silent move."""
        moved = self.silent.get(token, 0)
        for log in self.logs:
            if str(log.get("address", "")).lower() != token:
                continue
            topics = [str(x).lower() for x in log.get("topics") or []]
            if len(topics) != 3 or topics[0] != TRANSFER:
                continue
            amount = int(str(log.get("data", "0x0")), 16)
            moved -= amount if _topic_is(topics[1], self._sender()) else 0
            moved += amount if _topic_is(topics[2], self._sender()) else 0
        return moved

    def _sender(self) -> str:
        """Return the sender of the call being traced."""
        return str(self.sent[-1]["from"]).lower() if self.sent else ""

    def _snapshot(self, _params: list) -> dict:
        self.snapshots.append(hex(len(self.snapshots) + 1))
        return {"result": self.snapshots[-1]}

    def _revert(self, params: list) -> dict:
        self.reverted.append(str(params[0]))
        return {"result": True}

    def _impersonate(self, params: list) -> dict:
        self.impersonated.append(str(params[0]))
        return {"result": None}

    def _balance(self, params: list) -> dict:
        return {"result": hex(self.native.get(str(params[0]).lower(), 0))}

    def _gas_price(self, _params: list) -> dict:
        return {"result": hex(self.gas_price)}

    def _set_balance(self, params: list) -> dict:
        address, amount = str(params[0]).lower(), int(str(params[1]), 16)
        self.funded.append((address, amount))
        self.native[address] = amount
        return {"result": None}

    def _storage(self, params: list) -> dict:
        key = (str(params[0]).lower(), str(params[1]))
        return {"result": self.storage.get(key, "0x" + "0" * 64)}

    def _send(self, params: list) -> dict:
        """Mine the traced call, recording it as a simulation of the same shape."""
        call = dict(params[0])
        if not str(call["data"]).startswith("0x"):
            return {"error": {"code": -32602, "message": "invalid hex prefix"}}
        self.sent.append(call)
        self.simulated.append(call)
        return {"result": TRACED_TX_HASH}

    def _receipt(self, _params: list) -> dict:
        """Return the traced call's receipt, with the logs the simulation has."""
        call = self.sent[-1]
        logs = list(self.logs)
        value = int(str(call.get("value", "0x0")), 16)
        if value:  # a fork needs no traceTransfers: the frames carry it
            logs.insert(0, transfer_log(call["from"], call["to"], value))
        return {
            "result": {
                "status": self.status,
                "gasUsed": "0x5208",
                "transactionHash": TRACED_TX_HASH,
                "logs": [log for log in logs if not _is_native_log(log)],
            }
        }

    def _frames(self, _params: list) -> dict:
        """Return the call tracer's frames: the call, its native moves, silent calls."""
        if not self.tracer:
            return {"error": {"code": -32601, "message": "method not whitelisted"}}
        call = self.sent[-1]
        inner = [
            {"from": src, "to": dst, "value": hex(amount)}
            for src, dst, amount in _native_moves_of(self.logs)
        ]
        inner += [
            {"from": call["from"], "to": address} for address in self.silent_calls
        ]
        return {
            "result": {
                "from": call["from"],
                "to": call["to"],
                "value": call.get("value", "0x0"),
                "calls": inner,
            }
        }


# the hash the fake fork mines every traced call under, and what the sender
# holds of a token it says nothing about: enough that a balance read either
# side of the call is a whole number whatever the call moved
TRACED_TX_HASH = "0x" + "7a" * 32
TRACED_HOLDING = 10**30
_FORK_METHODS: dict[str, t.Callable[[FakeProvider, list], dict]] = {
    "evm_snapshot": FakeProvider._snapshot,
    "evm_revert": FakeProvider._revert,
    "anvil_impersonateAccount": FakeProvider._impersonate,
    "eth_getBalance": FakeProvider._balance,
    "eth_gasPrice": FakeProvider._gas_price,
    "anvil_setBalance": FakeProvider._set_balance,
    "eth_getStorageAt": FakeProvider._storage,
    "eth_sendTransaction": FakeProvider._send,
    "eth_getTransactionReceipt": FakeProvider._receipt,
    "debug_traceTransaction": FakeProvider._frames,
}


def _topic_is(topic: str, address: str) -> bool:
    """Whether a 32-byte topic names `address`."""
    return topic.removeprefix("0x")[-40:] == address.lower().removeprefix("0x")


def _is_native_log(log: dict) -> bool:
    """Whether a log is the synthetic native-move one `eth_simulateV1` adds."""
    return str(log.get("address", "")).lower() == NATIVE_LOG_ADDRESS


def _native_moves_of(logs: list[dict]) -> list[tuple[str, str, int]]:
    """Read the synthetic native moves a test armed, as the fork's frames would."""
    moves = []
    for log in logs:
        topics = [str(x).lower() for x in log.get("topics") or []]
        if not _is_native_log(log) or len(topics) != 3 or topics[0] != TRANSFER:
            continue
        moves.append(
            (
                "0x" + topics[1].removeprefix("0x")[-40:],
                "0x" + topics[2].removeprefix("0x")[-40:],
                int(str(log.get("data", "0x0")), 16),
            )
        )
    return moves


def canary_result(block: dict, traced: bool = True) -> dict:
    """Answer the gate's traceTransfers canary as a node would, or would not.

    `block` is the simulated block, whose second call is the canary. A real
    node moves the canary's value only if the block's state override funds
    its sender: unfunded, the transfer fails and logs nothing.
    """
    canary = block["calls"][1]
    value = int(canary["value"], 16)
    overrides = {
        address.lower(): state for address, state in block["stateOverrides"].items()
    }
    balance = int(overrides.get(canary["from"].lower(), {}).get("balance", "0x0"), 16)
    if not traced or balance < value:
        return {"status": "0x0", "returnData": "0x", "gasUsed": "0x5208", "logs": []}
    logs = [transfer_log(canary["from"], canary["to"], value)]
    return {"status": "0x1", "returnData": "0x", "gasUsed": "0x5208", "logs": logs}


class FakeW3:
    """Minimal Web3 stand-in for signer tests."""

    def __init__(self) -> None:
        """Initialize."""
        self.eth = FakeEth()
        self.middleware_onion = FakeMiddlewareOnion()
        self.provider = FakeProvider()

    def to_wei(self, value: float, unit: str) -> int:
        """Convert gwei to wei."""
        assert unit == "gwei"
        return int(value * 10**9)


@pytest.fixture
def fake_w3() -> FakeW3:
    """Fake Web3 client."""
    return FakeW3()


@pytest.fixture
def activity(store_path: Path) -> ActivityLog:
    """Activity log writing into the temp store."""
    return ActivityLog(store_path)


@pytest.fixture
def test_signer(
    account: LocalAccount, app_config: AppConfig, activity: ActivityLog, fake_w3: FakeW3
) -> Signer:
    """Signer wired to the fake Web3 client."""
    return on_fake_chain(
        Signer(account=account, config=app_config, activity=activity), fake_w3
    )


def on_fake_chain(signer: Signer, fake_w3: FakeW3) -> Signer:
    """Wire a signer's test chain to the fake Web3 client, and return it."""
    signer._chains._states["testchain"] = (  # pylint: disable=protected-access
        _ChainState(w3=t.cast(Web3, fake_w3), lock=threading.Lock(), chain_id=31337)
    )
    return signer


@pytest.fixture
def settings_store(
    account: LocalAccount, store_path: Path, activity: ActivityLog
) -> SettingsStore:
    """Build a settings store pre-set to unrestricted so legacy tests keep signing.

    Pre-saving (rather than relying on the unrestricted defaults) keeps the
    file's whitelist empty and deterministic; restricted mode and its rules
    are exercised explicitly by the guard/settings tests.
    """
    store = SettingsStore(store_path / SETTINGS_FILE, derive_mac_key(account), activity)
    store.save(Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={})))
    return store


@pytest.fixture
def guard(
    settings_store: SettingsStore, app_config: AppConfig, account: LocalAccount
) -> Guard:
    """Guard over the unrestricted test settings store."""
    return Guard(settings_store, app_config, agent_signer=account.address)


@pytest.fixture
def restricted_guard(
    settings_store: SettingsStore, app_config: AppConfig, test_signer: Signer
) -> Guard:
    """Return a restricted guard with an empty whitelist, wired to the signer."""
    settings_store.save(
        Settings(protected=Protected(mode=MODE_RESTRICTED, whitelist={}))
    )
    guard = Guard(settings_store, app_config, agent_signer=test_signer.address)
    test_signer.set_guard(guard)
    return guard


def end_at_sleep(
    monkeypatch: pytest.MonkeyPatch, events: list[str], count: int = 2
) -> None:
    """Make the server's periodic jobs record each sleep in `events`, ending at the `count`th."""

    async def sleep(seconds: float) -> None:
        """Record the sleep; end the job at the `count`th."""
        events.append(f"sleep {seconds}")
        if sum(e.startswith("sleep ") for e in events) == count:
            raise asyncio.CancelledError

    monkeypatch.setattr(app_module.asyncio, "sleep", sleep)


@pytest.fixture
def mech_service(
    test_signer: Signer, app_config: AppConfig, activity: ActivityLog, guard: Guard
) -> t.Iterator[MechService]:
    """Mech service over the fake-backed signer (never contacts a chain).

    Closed after the test: it holds STORE_PATH's queue store.
    """
    service = MechService(test_signer, app_config, activity, guard)
    yield service
    service.queue.close()


@pytest.fixture
def signer_with(
    test_signer: Signer,
    account: LocalAccount,
    app_config: AppConfig,
    activity: ActivityLog,
    fake_w3: FakeW3,
) -> t.Callable[[Switches], Signer]:
    """Return a factory for the test signer at a switch set, the set's one source."""

    def _with(switches: Switches) -> Signer:
        if switches == test_signer.switches:
            return test_signer
        return on_fake_chain(
            Signer(account, app_config, activity, switches=switches), fake_w3
        )

    return _with


@pytest.fixture
def make_mcp(  # pylint: disable=too-many-arguments
    signer_with: t.Callable[[Switches], Signer],
    app_config: AppConfig,
    activity: ActivityLog,
    guard: Guard,
    mech_service: MechService,
    settings_store: SettingsStore,
) -> t.Callable[..., FastMCP]:
    """Return a factory for the MCP server over the test wiring, per switch set."""

    def _make(switches: Switches = PRODUCTION) -> FastMCP:
        signer = signer_with(switches)
        return build_mcp(
            signer,
            app_config,
            activity,
            guard=guard,
            mech=mech_service,
            settings_store=settings_store,
            grants=grant_store("workspace-token"),
            cards=feed_cards(app_config, signer),
        )

    return _make


@pytest.fixture
def mcp(make_mcp: t.Callable[..., FastMCP]) -> FastMCP:
    """Return the MCP server as Pearl builds it."""
    return make_mcp()


def record_calls(mcp: FastMCP, tool: str) -> list[dict]:
    """Replace a tool's body with one recording the arguments it is called with."""
    reached: list[dict] = []

    async def record(**kwargs: t.Any) -> dict:
        reached.append(kwargs)
        return {}

    registered = mcp._tool_manager.get_tool(tool)  # pylint: disable=protected-access
    registered.fn = record
    return reached


@pytest.fixture
def make_app(
    guard: Guard,
    settings_store: SettingsStore,
    mech_service: MechService,
    signer_with: t.Callable[[Switches], Signer],
) -> t.Callable:
    """Return an app factory over the test wiring, the signer built at `switches`."""

    def _make(  # pylint: disable=too-many-arguments
        signer: Signer,
        config: AppConfig,
        activity: ActivityLog,
        token: str = "tok",  # nosec B107
        switches: Switches | None = None,
    ) -> t.Any:
        if switches is not None and switches != signer.switches:
            signer = signer_with(switches)
        # the app's signing endpoints must honor the same guard the app serves
        signer.set_guard(guard)
        return create_app(
            signer=signer,
            config=config,
            activity=activity,
            token=token,
            guard=guard,
            settings_store=settings_store,
            mech=mech_service,
            # unpopulated, as at boot: the first /healthcheck or /session
            # populates it — so a test that needs it broken breaks populate(),
            # rather than reaching into the app's state to fake a flag
            workspace=Workspace(config.store_path, token, record_key=b"k" * 32),
            feed=Feed(config.store_path, LifetimeCount(config.store_path)),
            valuer=WalletValuer(config, signer, fetch=no_prices),
            chat=ChatAgent(None),
        )

    return _make


class InlineExecutor(Executor):
    """Runs what is submitted at once, so a test reads its effect straight after."""

    def submit(  # type: ignore[override]  # pylint: disable=arguments-differ
        self, fn: t.Callable[..., t.Any], /, *args: t.Any, **kwargs: t.Any
    ) -> Future:
        """Run `fn` now and return its settled future."""
        future: Future = Future()
        try:
            future.set_result(fn(*args, **kwargs))
        except Exception as e:  # pylint: disable=broad-exception-caught
            future.set_exception(e)
        return future


class IdleExecutor(Executor):
    """Takes what is submitted and never runs it: no test waits on a receipt it never set."""

    def submit(  # type: ignore[override]  # pylint: disable=arguments-differ
        self, fn: t.Callable[..., t.Any], /, *args: t.Any, **kwargs: t.Any
    ) -> Future:
        """Drop `fn`."""
        return Future()


def feed_cards(config: AppConfig, signer: Signer, watch: bool = False) -> FeedCards:
    """Return the server's card writer over a fresh feed; `watch` runs receipt waits inline."""
    store = config.store_path
    watcher = InlineExecutor() if watch else IdleExecutor()
    return FeedCards(Feed(store, LifetimeCount(store)), signer, watcher)


def no_prices(url: str, params: dict | None = None) -> t.Any:
    """Price APIs are never reached from tests."""
    raise ConnectionError(f"no network in tests: {url}")


class _Response(io.BytesIO):
    """A urlopen response."""

    def __init__(self, body: bytes, status: int = 200) -> None:
        """Hold a body and status."""
        super().__init__(body)
        self.status = status


def _item(token: str = TOKEN, **fields: t.Any) -> dict:
    """One search item as the API returns it."""
    item = {
        "factory": pons.V2_FACTORY,
        "token": token,
        "deployer": DEPLOYER,
        "pairToken": pons.USDG,
        "name": "Pons",
        "symbol": "PONS",
        "blockNumber": 1,
        "graduated": False,
        "logo": "ipfs://x",
        "description": None,
        "launchedAt": "2026-09-12T17:42:50.000Z",
        "priceUsd": 1e-6,
        "marketCapUsd": 5000,
        "liquidityUsd": None,
        "graduationProgressPct": 0,
        "version": "v2",
        "venue": "curve",
        "quoteAsset": {"address": pons.USDG, "symbol": "USDG"},
    }
    item.update(fields)
    return item


@pytest.fixture(name="api")
def api_fixture(monkeypatch: pytest.MonkeyPatch) -> dict:
    """Serve scripted HTTP answers and record the URLs asked for."""
    state: dict[str, t.Any] = {
        "urls": [],
        "search": {"page": 1, "pageSize": 24, "total": 1, "items": [_item()]},
        "docs": b"<p>Read this</p><p>No audit has closed. Treat v2 as unaudited</p>",
        "error": None,
        "status": 200,
    }

    def _open(request: urllib.request.Request, timeout: float) -> _Response:
        """Answer from the script."""
        assert timeout == pons.HTTP_TIMEOUT_S
        assert request.get_header("User-agent") == pons.USER_AGENT
        state["urls"].append(request.full_url)
        if state["error"] is not None:
            raise state["error"]
        if request.full_url == pons.DOCS_V2_URL:
            return _Response(state["docs"], state["status"])
        body = state["search"]
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        return _Response(raw, state["status"])

    monkeypatch.setattr(urllib.request, "urlopen", _open)
    return state


__all__ = [
    "CURVE",
    "Chain",
    "DEPLOYER",
    "FakeW3",
    "OTHER",
    "STATE_VIEW",
    "TEST_PASSWORD",
    "TOKEN",
    "V3_FACTORY",
    "_item",
    "_v1",
    "_v2",
    "_v2_record",
    "_word",
    "audit_entries",
    "audit_kinds",
    "curve",
    "discovery",
    "evm",
    "ipfs",
    "launch",
    "pons",
    "router",
    "tokens",
    "trade",
    "uniswap",
    "web",
]


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """End a run that stopped on a failed collection with exit 1, not 2."""
    if exitstatus == pytest.ExitCode.INTERRUPTED and session.testsfailed:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


@pytest.fixture(autouse=True)
def _no_handed_token() -> t.Iterator[None]:
    """Keep a developer's $PEARL_CONNECT_TOKEN out of every test.

    The bundled clients read it wherever they load .mcp.json, and tox passes
    the whole environment through. Its own MonkeyPatch, not the shared
    fixture: requesting that from an autouse fixture here would make every
    test's monkeypatch undo last, after the modules' own autouse teardowns.
    """
    with pytest.MonkeyPatch.context() as patch:
        patch.delenv("PEARL_CONNECT_TOKEN", raising=False)
        patch.delenv("OCB_MCP_CONFIG", raising=False)  # a session config too
        yield


@pytest.fixture(autouse=True)
def _no_send_log() -> t.Iterator[None]:
    """Record no send unless a test asks, in every test file.

    Outside a workspace the log falls back to the cwd, so the skills' tests
    would leave stub hashes in the repo root, or append them to a real
    workspace's log when run from inside one. Its own MonkeyPatch, as above.
    """
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(evm, "sent_log_path", lambda: None)
        yield


@pytest.fixture(autouse=True)
def _fresh_bwrap_probe() -> t.Iterator[None]:
    """Start every test with no login-shell bwrap hit or logged failure."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(workspace_module, "_BWRAP_PROBE", workspace_module.BwrapProbe())
        yield


@pytest.fixture(autouse=True)
def _restore_logging() -> t.Iterator[None]:
    """Put back the root and library loggers that `setup_logging` changes."""
    root = logging.getLogger()
    libraries = [logging.getLogger(name) for name in main_module.LIBRARY_LOGGERS]
    saved = [(lib, list(lib.handlers), lib.propagate) for lib in libraries]
    old_level, old_handlers = root.level, list(root.handlers)
    try:
        yield
    finally:
        for lib, handlers, propagate in saved:
            lib.handlers, lib.propagate = handlers, propagate
        for handler in root.handlers:
            if handler not in old_handlers:
                handler.close()
        root.handlers = old_handlers
        root.setLevel(old_level)


class FakeBoundary:
    """A stand-in MCP app boundary for the mount: named tools, an input check."""

    def __init__(
        self,
        tools: t.Iterable[str],
        check: t.Callable[[str, dict], None] | None = None,
    ) -> None:
        """Hold the tool names and the check (none passes every call)."""
        self._tools = frozenset(tools)
        self._check = check

    def tool_names(self) -> frozenset[str]:
        """Return the tool names."""
        return self._tools

    def check_call(self, name: str, arguments: dict[str, t.Any]) -> dict[str, t.Any]:
        """Run the check, which refuses by raising `ToolError`."""
        if self._check is not None:
            self._check(name, arguments)
        return arguments

    def bind_payload(
        self, token: str | None, name: str, arguments: dict[str, t.Any]
    ) -> bool:
        """Bind nothing: no payload ids behind this boundary."""
        return False

    async def will_dispatch(self, scope: t.Any, message: t.Any) -> bool:
        """Run every message, as a transport given a well-formed request does."""
        return True


@pytest.fixture(autouse=True)
def _no_mech_rpc_client(request: pytest.FixtureRequest) -> t.Iterator[None]:
    """Build no real EthereumClient outside integration: its constructor dials the RPC."""
    if request.node.get_closest_marker("integration"):
        yield
        return
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(mech_module, "EthereumClient", lambda uri: object())
        yield


def grant_store(token: str, *, scoped: bool = True) -> GrantStore:
    """Return a GrantStore over a signer that holds no request id."""
    return GrantStore(token, held=lambda request_id, via_safe: False, scoped=scoped)


# a minted token's expiry, far enough out never to pass during a test
TOKEN_EXPIRES_AT = 4_000_000_000


def advance_token_clock(monkeypatch: pytest.MonkeyPatch, seconds: float) -> None:
    """Move the clock the grant store reads expiries by, and nothing else."""
    real = time.time
    monkeypatch.setattr(
        auth_module,
        "time",
        SimpleNamespace(time=lambda: real() + seconds, monotonic=time.monotonic),
    )


def pay(to: str, value: int) -> dict:
    """Return the intent for sending `value` native to `to`, and nothing else."""
    return {"spend": {"native": value}, "recipients": [to]}


@pytest.fixture(name="log_lines")
def log_lines_fixture() -> t.Iterator[io.StringIO]:
    """Capture Connect's and mech-client's lines as log.txt gets them: messages only."""
    stream = io.StringIO()
    handler = call_log.install_filters(logging.StreamHandler(stream))
    handler.setFormatter(logging.Formatter("%(message)s"))
    loggers = [logging.getLogger("agent"), logging.getLogger("mech_client")]
    levels = [one.level for one in loggers]
    for one in loggers:
        one.addHandler(handler)
        one.setLevel(logging.INFO)
    yield stream
    for one, level in zip(loggers, levels):
        one.removeHandler(handler)
        one.setLevel(level)


def mech_call_records(stream: io.StringIO) -> list[dict]:
    """Return every `mech_call` record written to `stream`, oldest first."""
    prefix = call_log.MECH_CALL_LINE + " "
    # the record is one JSON object; the id suffix, which may hold any text, follows it
    return [
        json.JSONDecoder().raw_decode(line[len(prefix) :])[0]
        for line in stream.getvalue().splitlines()
        if line.startswith(prefix)
    ]


class Clock:
    """A monotonic clock the test moves by hand."""

    def __init__(self) -> None:
        """Start at zero."""
        self.now = 0.0

    def __call__(self) -> float:
        """Return the current time."""
        return self.now

    def taking(self, seconds: float, step: t.Callable[..., t.Any]) -> t.Callable:
        """Return `step`, advancing the clock by `seconds` each time it runs."""

        def timed(*args: t.Any, **kwargs: t.Any) -> t.Any:
            self.now += seconds
            return step(*args, **kwargs)

        return timed


@pytest.fixture(name="clock")
def clock_fixture() -> Clock:
    """Provide a hand-moved clock."""
    return Clock()


@pytest.fixture(name="deployment")
def deployment_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Run from a deployment folder of our own: OCB's log folder goes under the cwd."""
    deployment = tmp_path / "connect-cwd"
    deployment.mkdir()
    monkeypatch.chdir(deployment)
    return deployment


@pytest.fixture(name="no_background_launch_check", autouse=True)
def _no_background_launch_check() -> t.Iterator[None]:
    """Start no launch latency thread outside its own tests: it outlives the test."""
    real = launch_check.start
    launch_check.start = lambda *args, **kwargs: None  # type: ignore[assignment]
    try:
        yield
    finally:
        launch_check.start = real
