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

import threading
import typing as t
from dataclasses import dataclass

from aea_ledger_ethereum.rpc_rotation import RotatingHTTPProvider, parse_rpc_urls
from web3 import Web3
from web3.middleware.proof_of_authority import ExtraDataToPOAMiddleware
from web3.providers import JSONBaseProvider
from web3.types import RPCEndpoint, RPCResponse

from connect.chains import Transport
from connect.config import AppConfig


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
            else RotatingHTTPProvider(
                parse_rpc_urls(chain_config.rpc_url),
                request_kwargs={"timeout": 30},
            )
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
