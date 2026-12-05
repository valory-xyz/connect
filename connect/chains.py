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

"""The one list of chains Connect supports, and what each offers a session.

Connect learns which chains it runs on from the ledger config Pearl passes
(`connect.config`); this table says what each of those chains is: its chain id,
its native symbol, and whether a mech marketplace or the mech facilitator is
there. `wallet_info` reports it per chain, so a session knows up front that a
chain has no marketplace instead of finding out from a failed request.
"""

import json
import typing as t
from importlib import resources

from connect.safe import ZERO_ADDRESS

# Connect's chain names are OnchainBench's (B25), which mech-client shares;
# the table stays as the one place a name that ever differs is translated.
MECH_CLIENT_CHAIN_NAMES: dict[str, str] = {}

# what the operator's configuration may still call a chain: the middleware's
# own Chain values, which name Arbitrum One `arbitrum_one`. Read only where
# the operator names a chain — the ledger env vars, the safes, the fund
# requirements and a persisted whitelist — never from an agent's `chain`.
CHAIN_ALIASES = {"arbitrum_one": "arbitrum"}


def mech_client_chain(chain: str) -> str:
    """Return the name mech-client gives Connect's `chain`, in any case."""
    chain = chain.lower()
    return MECH_CLIENT_CHAIN_NAMES.get(chain, chain)


def canonical_chain(chain: str) -> str:
    """Return the chain Connect calls `chain`, in any case: an alias resolved."""
    chain = chain.lower()
    return CHAIN_ALIASES.get(chain, chain)


class ChainInfo(t.TypedDict):
    """What one supported chain offers a session."""

    chain_id: int
    native_symbol: str
    marketplace: bool
    facilitator: bool


# How Connect reaches one chain when the caller dials it: a JSON-RPC method
# and its parameters in, the whole response object out (`{"result": ...}` or
# `{"error": ...}`), which is a web3 provider's own `make_request` shape. A
# chain configured with one is never dialled by Connect itself; only
# `connect.testing` sets one (the test interface's T12).
Transport = t.Callable[[str, list], dict]


# chain -> (chain id, native symbol). Ethereum carries no agent but is a
# configured ledger in the service, so it is listed for completeness.
_CHAINS: dict[str, tuple[int, str]] = {
    "arbitrum": (42161, "ETH"),
    "base": (8453, "ETH"),
    "celo": (42220, "CELO"),
    "ethereum": (1, "ETH"),
    "gnosis": (100, "xDAI"),
    "mode": (34443, "ETH"),
    "optimism": (10, "ETH"),
    "polygon": (137, "POL"),
    "robinhood": (4663, "ETH"),
}

# chain -> block explorer, for the transaction link on a feed card
EXPLORERS: dict[str, str] = {
    "arbitrum": "https://arbiscan.io",
    "base": "https://basescan.org",
    "celo": "https://celoscan.io",
    "ethereum": "https://etherscan.io",
    "gnosis": "https://gnosis.blockscout.com",
    "mode": "https://explorer.mode.network",
    "optimism": "https://optimistic.etherscan.io",
    "polygon": "https://polygonscan.com",
    "robinhood": "https://robinhoodchain.blockscout.com",
}

# Chains whose native coin also has an ERC-20 face (Celo's CELO): a transfer
# through the face logs its own Transfer, while a plain native send logs only
# the synthetic one eth_simulateV1 emits, so the gate counts both as native.
NATIVE_ERC20_FACES: dict[str, str] = {
    "celo": "0x471ece3750da237f93b8e339c536989b8978a438",
}

# Every MechMarketplace contract a pinned mech-client has named, by Connect's
# chain name: the guard refuses an agent-facing call to any of them. Connect's
# own table rather than a read of mech-client's file, so a mech-client install
# that cannot be read leaves the rule whole, and an address a pin bump moves
# away from stays refused while a persisted whitelist still holds it. It is
# append-only: a test fails on a pinned mech-client naming one it does not hold.
MECH_MARKETPLACES: dict[str, frozenset[str]] = {
    "arbitrum": frozenset({"0xf76953444c35f1fce2f6ca1b167173357d3f5c17"}),
    "base": frozenset({"0xf24ee42eda0fc9b33b7d41b06ee8ccd2ef7c5020"}),
    "celo": frozenset({"0x17d96ba4532fe91809326092fe4d5606a7b7a0d8"}),
    "ethereum": frozenset({"0x3d6494ce09a9f40c0b5a92bdbd7c7a9b0e3912b1"}),
    "gnosis": frozenset({"0x735faab1c4ec41128c367afb5c3bac73509f70bb"}),
    "optimism": frozenset({"0x46c0d07f55d4f9b5eed2fc9680b5953e5fd7b461"}),
    "polygon": frozenset({"0x343f2b005cf6d70ba610cd9f1f1927049414b582"}),
    "robinhood": frozenset({"0xa45e64d13a30a51b91ae0eb182e88a40e9b18ed8"}),
}

# No facilitator route is configured in Connect, and no repo it reads lists
# the facilitator's chains, so every chain starts without one; the facilitator
# team says where it runs.
FACILITATOR_CHAINS: frozenset[str] = frozenset()


def _marketplaces() -> dict[str, str]:
    """Return mech-client's marketplace contract per mech-client chain name."""
    raw = (resources.files("mech_client") / "configs" / "mechs.json").read_text()
    return {
        name: str(entry.get("mech_marketplace_contract") or ZERO_ADDRESS)
        for name, entry in json.loads(raw).items()
    }


def _has_marketplace(chain: str, marketplaces: t.Mapping[str, str]) -> bool:
    """Whether mech-client knows a non-zero marketplace contract on `chain`."""
    return (
        marketplaces.get(mech_client_chain(chain), ZERO_ADDRESS).lower() != ZERO_ADDRESS
    )


def supported_chains() -> dict[str, ChainInfo]:
    """Return the supported-chain table, reading mech-client's marketplaces."""
    marketplaces = _marketplaces()
    return {
        chain: ChainInfo(
            chain_id=chain_id,
            native_symbol=symbol,
            marketplace=_has_marketplace(chain, marketplaces),
            facilitator=chain in FACILITATOR_CHAINS,
        )
        for chain, (chain_id, symbol) in _CHAINS.items()
    }


SUPPORTED_CHAINS: dict[str, ChainInfo] = supported_chains()


def explorer_tx_url(chain: str, tx_hash: str) -> str | None:
    """Return the explorer page of `tx_hash` on `chain`, or None for an unknown chain."""
    base = EXPLORERS.get(chain.lower())
    return None if base is None else f"{base}/tx/{tx_hash}"


def chain_info(chain: str) -> ChainInfo | None:
    """Return what `chain` offers, or None for a chain Connect does not list."""
    return SUPPORTED_CHAINS.get(chain.lower())
