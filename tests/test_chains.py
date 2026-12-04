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

"""Tests for the supported-chain table."""

import threading
import typing as t

from eth_account.signers.local import LocalAccount
from mech_client.infrastructure.config.loader import get_mech_config
from mech_client.infrastructure.config.payment_config import PaymentType
from web3 import Web3

from connect import chains, wallet
from connect.activity import ActivityLog
from connect.config import AppConfig, ChainConfig
from connect.mech_allowances import deposit_tracker
from connect.mech_budget import payment_report
from connect.settings import prepaid_balance_trackers
from connect.signer import Signer, _ChainState

from tests.conftest import FakeW3


def test_arbitrum_and_celo_are_marketplace_chains() -> None:
    """Arbitrum and Celo report their ids, natives and the pinned mech-client's marketplace."""
    assert chains.chain_info("arbitrum") == {
        "chain_id": 42161,
        "native_symbol": "ETH",
        "marketplace": True,
        "facilitator": False,
    }
    assert chains.chain_info("CELO") == {
        "chain_id": 42220,
        "native_symbol": "CELO",
        "marketplace": True,
        "facilitator": False,
    }


def test_marketplace_follows_mech_client_config() -> None:
    """A chain is a marketplace chain exactly when mech-client has a contract there."""
    assert t.cast(dict, chains.chain_info("gnosis"))["marketplace"] is True
    marketplaces = {"arbitrum": "0x" + "11" * 20, "celo": chains.ZERO_ADDRESS}
    assert chains._has_marketplace("arbitrum", marketplaces) is True
    assert chains._has_marketplace("celo", marketplaces) is False
    assert chains._has_marketplace("unknown", marketplaces) is False


def test_unknown_chain_has_no_info() -> None:
    """A chain outside the table reports nothing rather than guessing."""
    assert chains.chain_info("testchain") is None


def test_wallet_overview_reports_chain_info(
    account: LocalAccount,
    activity: ActivityLog,
    fake_w3: FakeW3,
    store_path: t.Any,
) -> None:
    """wallet_info carries each supported chain's id, native and marketplace flag."""
    config = AppConfig(
        chains={"celo": ChainConfig(rpc_url="http://127.0.0.1:9")},
        store_path=store_path,
    )
    signer = Signer(account=account, config=config, activity=activity)
    signer._chains._states["celo"] = _ChainState(  # pylint: disable=protected-access
        w3=t.cast(Web3, fake_w3), lock=threading.Lock(), chain_id=42220
    )

    entry = wallet.wallet_overview(config, signer)["chains"]["celo"]

    assert entry["chain_id"] == 42220
    assert entry["native_symbol"] == "CELO"
    assert entry["marketplace"] is True
    assert entry["facilitator"] is False


def test_every_supported_chain_links_its_explorer() -> None:
    """A transaction link exists for every chain Connect lists, in any case."""
    assert set(chains.EXPLORERS) == set(chains.SUPPORTED_CHAINS)
    assert chains.explorer_tx_url("Celo", "0xabc") == "https://celoscan.io/tx/0xabc"
    assert chains.explorer_tx_url("unknown", "0xabc") is None


def test_every_marketplace_chain_loads_mech_client_s_config() -> None:
    """An untranslated name raises KeyError here, as it did on Arbitrum."""
    for chain, info in chains.SUPPORTED_CHAINS.items():
        if info["marketplace"]:
            assert get_mech_config(chains.mech_client_chain(chain), agent_mode=True)
    assert chains.mech_client_chain("Arbitrum") == "arbitrum"
    assert chains.mech_client_chain("gnosis") == "gnosis"
    # the middleware's own name for Arbitrum One, which the operator's
    # configuration may still carry, resolves to Connect's (B25)
    assert chains.canonical_chain("ARBITRUM_ONE") == "arbitrum"
    assert chains.canonical_chain("Gnosis") == "gnosis"
    assert set(chains.SUPPORTED_CHAINS) == {
        "ethereum",
        "gnosis",
        "polygon",
        "arbitrum",
        "optimism",
        "base",
        "celo",
        "mode",
        "robinhood",
    }


def test_arbitrum_is_found_in_mech_client_s_payment_tables() -> None:
    """Untranslated, each read below finds nothing on Arbitrum, and says so silently."""
    trackers = prepaid_balance_trackers("arbitrum")
    assert trackers
    tracker, is_token = deposit_tracker("arbitrum", PaymentType.NATIVE.value)
    assert tracker in trackers
    assert not is_token
    usdc = payment_report(PaymentType.USDC_TOKEN, "arbitrum")["payment_token"]
    assert usdc is not None
    assert usdc.lower() in trackers.values()
