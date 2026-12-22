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


"""The per-chain Web3 clients every signing path reads the chain through.

Split out of ``signer.py`` for pylint's line limit; ``from connect.signer
import _ChainPool`` still resolves. One client per chain, built on first use,
each with the nonce lock its sends take.
"""

import contextlib
import threading
import typing as t
from collections.abc import Iterator, Mapping
from dataclasses import dataclass

from aea_ledger_ethereum.rpc_rotation import RotatingHTTPProvider, parse_rpc_urls
from requests import HTTPError
from web3 import Web3
from web3.middleware.proof_of_authority import ExtraDataToPOAMiddleware
from web3.providers import JSONBaseProvider
from web3.providers.rpc.utils import ExceptionRetryConfiguration
from web3.types import RPCEndpoint, RPCResponse

from connect.chains import Transport
from connect.config import AppConfig

# A read that has not answered in this long is stalled: failing it lets the
# rotation retry it (or the caller report the chain unreadable) instead of
# holding the call for the longer budget below.
READ_TIMEOUT_SECONDS = 10
# A send keeps the longer budget: giving up early on a broadcast that reached
# the node only turns a landed transaction into an unknown one, and a send's
# own reads (nonce, gas, fees, the intent gate's simulation) are part of it.
SEND_TIMEOUT_SECONDS = 30
# The calls that get SEND_TIMEOUT_SECONDS wherever they are made: broadcasts,
# receipt reads (receipt waits poll eth_getTransactionReceipt) and the intent
# gate's simulations, which `simulate` also runs before a send. Every call
# made inside `sending()` gets it too.
SLOW_METHODS = frozenset(
    {
        "eth_sendRawTransaction",
        "eth_sendTransaction",
        "eth_getTransactionReceipt",
        "eth_simulateV1",
        "debug_traceTransaction",
    }
)

# web3's own retry on each pooled provider, inside each rotation attempt: one
# retry (2 tries), only for an HTTP error status (429, 5xx, a CDN's 52x), only
# for web3's allowlist (its read methods and eth_sendRawTransaction). It is
# the only retry a broadcast gets on such an answer (the rotation re-raises a
# write's non-connection error) and the only one a 52x read gets (the
# rotation does not classify 52x). Re-broadcasting the same signed bytes is
# idempotent: the node answers the hash or "already known", never a second
# spend. A timeout is not retried here (only by the rotation), so this does
# not multiply the rotation's budget for a stalled node.
#
# Worst case for a read, all figures in this one place. The rotation makes
# min(6, 2 * URLs) retries, waiting 1, 2, 4, 5, 5, 5 s between attempts:
# - stalled on every URL (every try times out): 3 attempts of 10 s with one
#   URL, about 33 s; 5 with two, about 62 s; 7 with three or more, about 92 s.
# - every try an HTTP error just inside the timeout: twice that per attempt
#   (2 tries of 10 s, 0.125 s apart), about 63, 113 and 163 s.
POOLED_RETRY = ExceptionRetryConfiguration(
    errors=(HTTPError,), retries=2, backoff_factor=0.125
)

# What the calling thread is doing: `method` (the call in flight) and
# `sending` (inside `sending()`).
_CALL = threading.local()


@contextlib.contextmanager
def sending() -> Iterator[None]:
    """Give every call this thread makes the send budget, until the block ends."""
    before = getattr(_CALL, "sending", False)
    _CALL.sending = True
    try:
        yield
    finally:
        _CALL.sending = before


def call_timeout(method: str | None) -> float:
    """Return the timeout this thread's call of `method` gets."""
    if method in SLOW_METHODS or getattr(_CALL, "sending", False):
        return SEND_TIMEOUT_SECONDS
    return READ_TIMEOUT_SECONDS


class _MethodTimeout(Mapping[str, float]):
    """The pooled providers' `request_kwargs`: a timeout set per call.

    `HTTPProvider` reads its request kwargs on every request; this mapping
    answers `timeout` from the call the thread is making, which
    `_TimedRotatingProvider.make_request` names around each call.
    """

    def __getitem__(self, key: str) -> float:
        """Return the timeout of the call this thread is making."""
        if key != "timeout":
            raise KeyError(key)
        return call_timeout(getattr(_CALL, "method", None))

    def __iter__(self) -> Iterator[str]:
        """Iterate the one key."""
        return iter(("timeout",))

    def __len__(self) -> int:
        """Return the number of keys."""
        return 1


class _TimedRotatingProvider(RotatingHTTPProvider):
    """The rotating provider, with a read timeout shorter than a send's."""

    def __init__(self, rpc_urls: list[str]) -> None:
        """Initialize, without a chain id (no chainlist endpoints added)."""
        super().__init__(rpc_urls, request_kwargs=t.cast(dict, _MethodTimeout()))
        # web3's default (5 tries on any error, timeouts included) would
        # multiply the rotation's retries: see POOLED_RETRY
        for pooled in self._providers:
            pooled.exception_retry_configuration = POOLED_RETRY

    def make_request(self, method: RPCEndpoint, params: t.Any) -> RPCResponse:
        """Make the call with the timeout its method gets."""
        before = getattr(_CALL, "method", None)
        _CALL.method = str(method)
        try:
            return super().make_request(method, params)
        finally:
            _CALL.method = before


class _GivenTransport(JSONBaseProvider):
    """A web3 provider over the caller's own transport (`ChainConfig.transport`).

    Connect opens no connection for a chain configured with one: every read,
    simulation and broadcast on it is a call to the given callable, which is
    what lets a caller count the requests Connect made (the test interface's
    T12).
    """

    def __init__(self, transport: Transport) -> None:
        """Initialize."""
        super().__init__()
        self._transport = transport

    def make_request(self, method: t.Any, params: t.Any) -> t.Any:
        """Pass one JSON-RPC call to the transport and return its response.

        A transport that answers the result alone (`{"result": ...}`, which is
        what a caller counting requests tends to write) is read as the answer
        to this call: the envelope is filled in around it, and a transport
        that sends its own keeps them.
        """
        return {
            "jsonrpc": "2.0",
            "id": next(self.request_counter),
            **self._transport(str(method), list(params)),
        }

    def make_batch_request(
        self, requests: list[tuple[RPCEndpoint, t.Any]]
    ) -> list[RPCResponse]:
        """Pass each call of a batch to the transport, in order."""
        return [self.make_request(method, params) for method, params in requests]

    def is_connected(self, show_traceback: bool = False) -> bool:
        """Report connected: the transport is the connection, with nothing to dial."""
        return True


@dataclass
class _ChainState:
    w3: Web3
    lock: threading.Lock
    chain_id: int
    next_nonce: int | None = None  # local counter; None until first send


class _ChainPool:
    """Lazily-built per-chain Web3 clients with their nonce locks."""

    def __init__(self, config: AppConfig) -> None:
        """Initialize."""
        self._config = config
        self._lock = threading.Lock()
        self._states: dict[str, _ChainState] = {}

    def get(self, chain: str) -> _ChainState:
        """Return (building on first use) the state for a configured chain."""
        chain = chain.lower()
        with self._lock:
            state = self._states.get(chain)
        if state is not None:
            return state
        # build outside the pool lock: the chain_id fetch is a network
        # round-trip and must not stall first use of unrelated chains
        chain_config = self._config.chain(chain)  # raises on unknown chain
        w3 = Web3(
            _GivenTransport(chain_config.transport)
            if chain_config.transport is not None
            else _TimedRotatingProvider(parse_rpc_urls(chain_config.rpc_url))
        )
        # PoA chains (Polygon above all) pad extraData past 32 bytes, which web3
        # refuses, failing every send at fee estimation; a no-op elsewhere.
        w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
        info = chain_config.info
        state = _ChainState(
            w3=w3,
            lock=threading.Lock(),
            # a configured chain id is the caller's own (a fork's); without
            # one it is the chain's to answer
            chain_id=w3.eth.chain_id if info is None else info["chain_id"],
        )
        with self._lock:
            # a racing builder may have won; one state per chain must survive
            # or two nonce counters would fight over the same account
            return self._states.setdefault(chain, state)
