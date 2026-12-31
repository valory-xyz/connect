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

"""Tests for the tamper-evident settings store, the guardrail, and mech wiring."""

import asyncio
import contextlib
import functools
import json
import logging
import os
import re
import socket
import threading
import time
import types
import typing as t
from dataclasses import fields
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from eth_account import Account
from eth_account.signers.local import LocalAccount
from fastapi.testclient import TestClient
from gql.transport.exceptions import (  # type: ignore[import-not-found]
    TransportQueryError,
    TransportServerError,
)
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mech_client import (
    FAST_POLL_SCHEDULE,
    FAULT_CLIENT,
    FAULT_MECH,
    MechInfo,
    MechPriceExceeded,
    MetadataRead,
    OffchainRequestRejected,
    OffchainTopUpFailed,
    PreSignHook,
    RequestIdMismatch,
    RequestIdRpcError,
    RunFailure,
)
from mech_client import balance_tracker as mech_balance_tracker
from mech_client import nonces as mech_nonces_module
from mech_client import payment_token as mech_payment_token
from mech_client.domain import identification
from mech_client.domain import operator as operator_module
from mech_client.domain.delivery.models import DeliveryResult
from mech_client.domain.identification import VALORY_TERMS_NOTICE
from mech_client.domain.request_id import explicit_request_digest, request_digest
from mech_client.domain.tools import manager as manager_module
from mech_client.domain.tools.manager import ToolManager
from mech_client.infrastructure.blockchain import receipt_waiter
from mech_client.infrastructure.config import PaymentType
from mech_client.infrastructure.ipfs import metadata as ipfs_metadata
from mech_client.infrastructure.subgraph.queries import MechRecord
from mech_client.services import deposit_service as mech_deposit_service
from mech_client.services import marketplace_service as marketplace_module
from mech_client.services.deposit_service import DepositService
from mech_client.services.marketplace_service import (
    EXPLICIT_NONCE_DEADLINE_SECONDS,
    MAX_DERIVED_CAP_FACTOR,
    MarketplaceService,
)
from web3 import Web3
from web3.datastructures import AttributeDict
from web3.exceptions import TransactionNotFound

from connect import answers as reference
from connect import chains as chains_module
from connect import guard as guard_module
from connect import mech as mech_module
from connect import mech_allowances as allowances_module
from connect import mech_budget
from connect import mech_listing as listing_module
from connect import mech_queue as mech_queue_module
from connect import mech_types as mech_types_module
from connect import settings as settings_module
from connect import texts
from connect import workspace as workspace_module
from connect.activity import ActivityLog, MECH_REQUEST_BLOCKED_KIND
from connect.call_log import valid_session_id
from connect.chains import MECH_MARKETPLACES, SUPPORTED_CHAINS
from connect.config import (
    AppConfig,
    ChainConfig,
    MECH_NONCE_MODES,
    MECH_NONCE_MODE_EXPLICIT,
    MECH_NONCE_MODE_SEQUENTIAL,
    MechNonceMode,
    NATIVE_ASSET,
)
from connect.guard import ALLOWANCE_TTL, Guard, GuardError
from connect.idempotency import RequestLedger
from connect.mech import (
    DEFAULT_MECH_CHAIN,
    MAX_DELIVERY_TIMEOUT,
    MechError,
    MechNotSent,
    MechRefused,
    MechService,
    MechSigner,
    PendingDelivery,
)
from connect.mech_allowances import _MAX_AUTO_DEPOSIT_RATIO, deposit_tracker
from connect.mech_types import (
    CHAT_PROMPT_MAX_BYTES,
    DEFAULT_DELIVERY_TIMEOUT,
    ExplicitSend,
    MechAnswerUnknown,
    MechDeliveryFailed,
    MechDepositUnknown,
    MechNoTimeLeft,
    MechNotSentFinal,
    MechSpendUncertain,
    MechTopUpShortfall,
    Prefunded,
    PricedMech,
    RequestPlan,
    SessionBudget,
    UNSAID,
    budget_headroom,
    time_left,
)
from connect.safe import (
    APPROVE_HASH_SELECTOR,
    APPROVE_SELECTOR,
    DEPOSIT_SELECTOR,
    EXEC_TRANSACTION_SELECTOR,
    EXEC_TRANSACTION_TYPES,
    MULTICALL3,
    TRANSFER_SELECTOR,
    ZERO_ADDRESS,
    decode_approve,
    decode_deposit,
    safe_message_hash,
)
from connect.server import auth as auth_module
from connect.server import settings_routes
from connect.server.settings_routes import PROTECTED_FROZEN, SettingsPatch
from connect.server.strict import PROTECTED_FROZEN_RULE
from connect.settings import (
    DEFAULT_HARNESS,
    HARNESS_CLAUDE_CODE_CLI,
    HARNESS_CLAUDE_CODE_DESKTOP,
    LEGACY_MAC_FIELDS,
    MAC_FIELDS,
    MODE_RESTRICTED,
    MODE_UNRESTRICTED,
    Protected,
    SETTINGS_VERSION,
    Settings,
    SettingsStore,
    default_whitelist,
    defaults,
    derive_mac_key,
    prepaid_balance_trackers,
    token_approve_targets,
)
from connect.signer import Signer, SignerError, _ChainState
from connect.signer_errors import (
    SendUnknown,
    TopUpBudgetSpent,
    cause_chain,
)
from connect.switches import PRODUCTION, Switches, TEST_INTERFACE

from tests.conftest import (
    AGGREGATE3,
    BATCH_SHAPES,
    EXEC_TRANSACTION_OVERFLOW,
    FakeW3,
)
from tests.conftest import MARKETPLACE as FLOOR_MARKETPLACE
from tests.conftest import (
    TOKEN_EXPIRES_AT,
    audit_entries,
    audit_kinds,
    batch_calldata,
    feed_cards,
    feed_on_disk,
    grant_store,
    pay,
    shared_blob_batch,
)

SAFE = "0x" + "22" * 20
WHITELISTED = "0x" + "aa" * 20
OTHER = "0x" + "bb" * 20
AGENT = "0x" + "Ab" * 20  # the agent EOA; mixed case, as a checksum address is
UNLISTED_TOKEN = "0x" + "d0" * 20  # an ERC-20 the whitelist does not name
# A mech's on-chain record as the marketplace indexer counts it. A fixed
# creation time keeps everything but the age independent of the clock.
SAMPLE_CREATED_AT = datetime(2026, 1, 1, tzinfo=timezone.utc)
SAMPLE_RECORD = MechRecord(
    service_id=42,
    received_requests=120,
    self_delivered=100,
    delivered_by_others=5,
    created_at=SAMPLE_CREATED_AT,
    payment_type=PaymentType.NATIVE.value,
    metadata_hash=None,
)
PAYMENT_TOKEN = "0x" + "cc" * 20
TRACKER = "0x" + "ee" * 20

GNOSIS_MARKETPLACE = "0x735faab1c4ec41128c367afb5c3bac73509f70bb"


def approve_data(spender: str, amount: int = 10**6) -> bytes:
    """Encode ERC-20 approve(spender, amount) calldata."""
    return bytes.fromhex(APPROVE_SELECTOR) + abi_encode(
        ["address", "uint256"], [spender, amount]
    )


def exec_transaction_calldata(  # pylint: disable=too-many-arguments
    to: str,
    value: int = 0,
    data: bytes = b"",
    operation: int = 0,
    gas_price: int = 0,
    gas_token: str = "0x" + "00" * 20,
    refund_receiver: str = "0x" + "00" * 20,
) -> str:
    """Encode Safe execTransaction calldata."""
    encoded = abi_encode(
        [
            "address",
            "uint256",
            "bytes",
            "uint8",
            "uint256",
            "uint256",
            "uint256",
            "address",
            "address",
            "bytes",
        ],
        [to, value, data, operation, 0, 0, gas_price, gas_token, refund_receiver, b""],
    )
    return "0x" + EXEC_TRANSACTION_SELECTOR + encoded.hex()


APPROVE_HASH_CALL = bytes.fromhex(APPROVE_HASH_SELECTOR + "ab" * 32)
OTHER_SAFE = "0x" + "dd" * 20


def wrapped_safe_call() -> bytes:
    """Return a plain transaction of the agent's safe, as bytes."""
    return bytes.fromhex(exec_transaction_calldata(OTHER)[2:])


# one call per guardrail rule check_transaction answers, and its whole refusal
GUARD_RULE_CASES = [
    (
        "no-delegatecall",
        "testchain",
        SAFE,
        0,
        exec_transaction_calldata(OTHER, operation=1),
    ),
    ("no-self-call", "testchain", SAFE, 0, exec_transaction_calldata(SAFE)),
    ("whitelist", "testchain", SAFE, 0, exec_transaction_calldata(WHITELISTED)),
    (
        "payment-token-approve",
        "testchain",
        SAFE,
        0,
        exec_transaction_calldata(PAYMENT_TOKEN),
    ),
    ("marketplace", "testchain", FLOOR_MARKETPLACE, 0, "0x"),
    (
        "undecodable-exec-transaction",
        "testchain",
        SAFE,
        0,
        "0x" + EXEC_TRANSACTION_SELECTOR,
    ),
    (
        "undecodable-exec-transaction",
        "testchain",
        SAFE,
        0,
        EXEC_TRANSACTION_OVERFLOW,
    ),
    ("no-approve-hash", "testchain", SAFE, 0, "0x" + APPROVE_HASH_CALL.hex()),
    (
        "no-wrapped-safe-call",
        "testchain",
        MULTICALL3,
        0,
        "0x" + batch_calldata((SAFE, wrapped_safe_call())).hex(),
    ),
    ("undecodable-batch", "testchain", MULTICALL3, 0, "0x" + AGGREGATE3),
]
GUARD_REFUSALS = {
    "no-delegatecall": texts.GUARD_NO_DELEGATECALL,
    "no-self-call": texts.GUARD_NO_SELF_CALL,
    "whitelist": texts.guard_not_allowed(WHITELISTED, "testchain"),
    "payment-token-approve": texts.guard_payment_token_approve(TRACKER, PAYMENT_TOKEN),
    "marketplace": texts.guard_marketplace(FLOOR_MARKETPLACE, "testchain"),
    "undecodable-exec-transaction": texts.GUARD_UNDECODABLE,
    "no-approve-hash": texts.GUARD_NO_APPROVE_HASH,
    "no-wrapped-safe-call": texts.GUARD_NO_WRAPPED_SAFE_CALL,
    "undecodable-batch": texts.GUARD_BATCH_UNDECODABLE,
}


def test_every_guardrail_rule_is_exercised() -> None:
    """A rule added to `GuardRule` cannot go untested: raw-digest has its own test."""
    exercised = {case[0] for case in GUARD_RULE_CASES} | {"raw-digest"}
    assert exercised == set(texts.GUARD_RULES)
    assert set(GUARD_REFUSALS) == {case[0] for case in GUARD_RULE_CASES}


@pytest.fixture(name="store")
def store_fixture(
    account: LocalAccount, store_path: Path, activity: ActivityLog
) -> SettingsStore:
    """Return a settings store with a fresh (never-written) file."""
    return SettingsStore(
        store_path / "pearl-connect.settings.json", derive_mac_key(account), activity
    )


class TestSettingsStore:
    """SettingsStore verification behavior."""

    def test_missing_file_writes_unrestricted_defaults(
        self, store: SettingsStore, store_path: Path
    ) -> None:
        """A fresh store starts from the unrestricted defaults and persists them."""
        loaded = store.load()
        assert loaded.protected.mode == MODE_UNRESTRICTED
        assert GNOSIS_MARKETPLACE in loaded.protected.whitelist["gnosis"]
        assert store._path.exists()  # pylint: disable=protected-access
        # arriving at the widest state leaves a trace, even on first boot
        assert "settings_reset" in audit_kinds(store_path)

    def test_roundtrip(self, store: SettingsStore) -> None:
        """Saved settings load back identically, immediately (no cache)."""
        store.save(
            Settings(
                protected=Protected(
                    mode=MODE_UNRESTRICTED, whitelist={"gnosis": (OTHER,)}
                ),
                # not the default, so a dropped harness cannot pass as kept
                harness="codex_desktop",
            )
        )
        loaded = store.load()
        assert loaded.protected.mode == MODE_UNRESTRICTED
        assert loaded.protected.whitelist == {"gnosis": (OTHER,)}
        assert loaded.harness == "codex_desktop"
        # a fresh store defaults to the CLI harness
        assert defaults().harness == "claude_code_cli"

    def test_the_default_harness_is_the_claude_code_cli(self) -> None:
        """What an operator who has chosen nothing gets (OPE-1939).

        Pinned by name rather than only through the fresh-store assertions
        elsewhere, so a change of default is a deliberate edit here and not a
        test-fixture update someone makes to get a suite green.
        """
        assert DEFAULT_HARNESS == HARNESS_CLAUDE_CODE_CLI
        assert defaults().harness == HARNESS_CLAUDE_CODE_CLI

    def test_a_stored_harness_is_never_migrated(self, store: SettingsStore) -> None:
        """The default only ever fills in a missing value.

        A settings file that carries a harness keeps it, including the one
        that used to be the default. Note that this is not the same as
        respecting a choice: _load persists defaults() on its first read, so
        an install that predates this default carries the old one because we
        wrote it, not because the operator picked it. Migrating anyway would
        move the operators who did pick it, and the file cannot tell the two
        apart — so nothing migrates installs, by decision.
        """
        store.save(
            Settings(
                protected=Protected(mode=MODE_UNRESTRICTED, whitelist={}),
                harness=HARNESS_CLAUDE_CODE_DESKTOP,
            )
        )
        assert store.load().harness == HARNESS_CLAUDE_CODE_DESKTOP

        # and a file with no harness key at all is the case the default is for
        path = store._path  # pylint: disable=protected-access
        payload = json.loads(path.read_text())
        del payload["harness"]
        path.write_text(json.dumps(payload))
        assert store.load().harness == HARNESS_CLAUDE_CODE_CLI

    def test_every_persisted_field_has_decided_its_mac_coverage(
        self, store: SettingsStore
    ) -> None:
        """A new top-level field must choose: inside the MAC, or outside it.

        The MAC covers an allowlist (MAC_FIELDS), so a field added to the
        canonical shape ships *unprotected* by default, silently. This test is
        the reminder: if it fails because you added a field, decide whether it
        belongs under "protected" (integrity-checked, set by no route), under the
        MAC as a preference like the harness, or outside it, then pin that
        choice here.
        """
        store.load()  # writes the defaults
        payload = json.loads(
            store._path.read_text()
        )  # pylint: disable=protected-access
        assert set(payload) == set(MAC_FIELDS) | {"mac"}

    def test_concurrent_patches_lose_no_update(
        self, store: SettingsStore, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One lock spans read-merge-write: parallel patches both persist.

        Without it, two patches reading the same snapshot would each write
        back only their own change — the second save silently undoing the
        first (e.g. a harness save erasing a just-applied mode restriction).
        """
        store.save(Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={})))
        original = Settings.merged

        def merged_slowly(self: Settings, patch: t.Mapping) -> Settings:
            time.sleep(0.05)  # widen the read-to-write window
            return original(self, patch)

        monkeypatch.setattr(Settings, "merged", merged_slowly)
        threads = [
            threading.Thread(
                target=store.patch, args=({"protected": {"mode": MODE_RESTRICTED}},)
            ),
            threading.Thread(target=store.patch, args=({"harness": "codex_desktop"},)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        final = store.load()
        assert final.protected.mode == MODE_RESTRICTED
        # not the default: a lost harness patch must not look like a kept one
        assert final.harness == "codex_desktop"

    def test_unreadable_file_serves_defaults(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount,
        activity: ActivityLog,
        tmp_path: Path,
        store_path: Path,
    ) -> None:
        """An unreadable settings file serves defaults, it does not crash the agent.

        A missing file is not the only way a read fails: the store path may
        not even be a directory. Every guarded action loads settings, so
        raising here would kill the process instead of the read.
        """
        blocker = tmp_path / "not-a-directory"
        blocker.write_text("a file where the store should be")
        store = SettingsStore(
            blocker / "pearl-connect.settings.json", derive_mac_key(account), activity
        )
        assert store.load().protected.mode == MODE_UNRESTRICTED
        # the flavor is platform-dependent — POSIX raises NotADirectoryError
        # (unreadable), Windows FileNotFoundError (missing) — but either way
        # the arrival at the defaults leaves a trace
        assert {"settings_unreadable", "settings_reset"} & set(audit_kinds(store_path))

    def test_degraded_state_is_audited_once_per_episode(
        self, store: SettingsStore, store_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A condition that does not heal records one transition, not per read.

        Every guarded decision loads the settings, so a stuck unreadable file
        would otherwise append an identical record per signing request until
        rotation drops the real history. Recovery re-arms the next episode.
        """
        store.save(Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={})))

        def refuse(self: Path, **kwargs: object) -> str:
            raise PermissionError("held by another process")

        monkeypatch.setattr(Path, "read_text", refuse)
        for _ in range(5):  # five guarded decisions during one outage
            store.load()
        monkeypatch.undo()
        kinds = audit_kinds(store_path)
        assert kinds.count("settings_unreadable") == 1

        store.load()  # heals: the file is readable and verifies again
        monkeypatch.setattr(Path, "read_text", refuse)
        store.load()  # a second outage is a new episode
        monkeypatch.undo()
        assert audit_kinds(store_path).count("settings_unreadable") == 2

    def test_an_unreadable_file_is_never_overwritten(
        self, store: SettingsStore, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A read that fails must not destroy the settings it could not read.

        A missing file is safe to re-create; a momentarily unreadable one is
        not — a virus scanner or a backup tool holding it raises here, and
        resetting would permanently clobber the operator's mode, whitelist and
        harness over a condition that clears by itself. Serve the in-memory
        defaults, leave the file alone.
        """
        store.save(
            Settings(
                protected=Protected(mode=MODE_UNRESTRICTED, whitelist={}),
                harness="codex_desktop",
            )
        )
        before = store._path.read_bytes()  # pylint: disable=protected-access

        def refuse(self: Path, **kwargs: object) -> str:
            raise PermissionError("held by another process")

        monkeypatch.setattr(Path, "read_text", refuse)
        assert store.load().protected.mode == MODE_UNRESTRICTED  # in-memory defaults
        monkeypatch.undo()

        # the file survived untouched, and so did everything in it — including
        # the MAC pin, so the surviving file is not then rejected as a replay
        assert store._path.read_bytes() == before  # pylint: disable=protected-access
        restored = store.load()
        assert restored.protected.mode == MODE_UNRESTRICTED
        # not the default, so a reset would not answer this the same way
        assert restored.harness == "codex_desktop"

    def test_invalid_patch_persists_nothing(self, store: SettingsStore) -> None:
        """A patch that fails validation leaves the stored settings untouched."""
        store.save(Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={})))
        with pytest.raises(ValueError, match="mode must be"):
            store.patch({"protected": {"mode": "yolo"}})
        assert store.load().protected.mode == MODE_UNRESTRICTED

    def test_malformed_whitelist_addresses_are_rejected(
        self, store: SettingsStore
    ) -> None:
        """The store still validates addresses, though the API cannot send any.

        Whitelist writes are frozen at the HTTP surface, but defaults() and any
        future editing path come through here — the check must not rot away
        with the endpoint that used to exercise it.
        """
        with pytest.raises(ValueError, match="not-an-address"):
            store.patch({"protected": {"whitelist": {"testchain": ["not-an-address"]}}})

    def test_patch_with_explicit_nones_keeps_current_values(
        self, store: SettingsStore
    ) -> None:
        """None means "keep" at both levels of a store patch."""
        store.save(
            Settings(
                protected=Protected(
                    mode=MODE_UNRESTRICTED, whitelist={"gnosis": (OTHER,)}
                ),
                harness="codex_desktop",
            )
        )
        previous, updated = store.patch(
            {"protected": {"mode": None, "whitelist": None}, "harness": None}
        )
        assert updated.protected.mode == MODE_UNRESTRICTED
        assert updated.protected.whitelist == {"gnosis": (OTHER,)}
        # not the default: a None taken as "reset" would land there instead
        assert updated.harness == "codex_desktop"
        # nothing moved, and the caller can see that: it is what lets the
        # route audit only real changes
        assert previous == updated

    def test_patch_reports_what_moved(self, store: SettingsStore) -> None:
        """The patch result carries both sides, so a no-op is recognizable."""
        store.save(Settings(protected=Protected(mode=MODE_RESTRICTED, whitelist={})))
        previous, updated = store.patch({"protected": {"mode": MODE_UNRESTRICTED}})
        assert previous.protected.mode == MODE_RESTRICTED
        assert updated.protected.mode == MODE_UNRESTRICTED

    def test_an_unreadable_file_is_not_a_persist_failure(
        self,
        store_path: Path,
        store: SettingsStore,
        activity: ActivityLog,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A read that fails serves defaults; it is never a failed write.

        Every guarded decision loads the settings, so an unreadable file must
        degrade in memory rather than raise — and it must not masquerade as a
        persist failure to the operator, who would go looking at a write that
        was never attempted.
        """
        store.save(Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={})))

        def refuse(self: Path, **kwargs: object) -> str:
            raise PermissionError("locked")

        monkeypatch.setattr(Path, "read_text", refuse)
        assert store.load().protected.mode == MODE_UNRESTRICTED  # in-memory defaults
        monkeypatch.undo()
        assert "settings_persist_failed" not in audit_kinds(store_path)
        assert "settings_unreadable" in audit_kinds(store_path)

    def test_failed_write_leaves_no_temp_file(
        self, store: SettingsStore, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failed atomic replace cleans up its temp file and propagates."""
        store.save(Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={})))

        def refuse(self: Path, target: Path) -> None:
            raise OSError("disk full")

        monkeypatch.setattr(Path, "replace", refuse)
        with pytest.raises(OSError, match="disk full"):
            store.save(
                Settings(protected=Protected(mode=MODE_RESTRICTED, whitelist={}))
            )
        tmp = store._path.with_suffix(".json.tmp")  # pylint: disable=protected-access
        assert not tmp.exists()
        # the previously persisted settings are intact
        assert store.load().protected.mode == MODE_UNRESTRICTED

    @pytest.mark.parametrize(
        "corrupt",
        [
            "not json at all",
            "[]",
            json.dumps({"version": 1, "mode": "unrestricted", "whitelist": {}}),
        ],
    )
    def test_tampered_content_restores_defaults(
        self,
        store_path: Path,
        store: SettingsStore,
        activity: ActivityLog,
        corrupt: str,
    ) -> None:
        """Unverifiable content is replaced with the defaults and audited."""
        store.save(Settings(protected=Protected(mode=MODE_RESTRICTED, whitelist={})))
        store._path.write_text(corrupt)  # pylint: disable=protected-access
        loaded = store.load()
        assert loaded.protected.mode == MODE_UNRESTRICTED  # reset to defaults
        assert "settings_tampered" in audit_kinds(store_path)
        # the rewritten file verifies again
        assert store.load().protected.mode == MODE_UNRESTRICTED

    def test_edited_field_fails_mac(self, store: SettingsStore) -> None:
        """Editing a protected field without the key fails verification.

        The edited value is never trusted: the whole protected object is
        replaced with the defaults, so the tampered whitelist entry does not
        survive into the enforced state.
        """
        store.save(Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={})))
        path = store._path  # pylint: disable=protected-access
        payload = json.loads(path.read_text())
        payload["protected"]["whitelist"] = {"testchain": [OTHER]}  # hand edit
        path.write_text(json.dumps(payload))
        loaded = store.load()
        assert OTHER not in loaded.protected.whitelist.get("testchain", ())
        assert loaded.protected.mode == MODE_UNRESTRICTED  # the default posture

    def test_a_forged_mode_value_is_never_trusted(self, store: SettingsStore) -> None:
        """The enforced mode after tamper is the default, not the forged value.

        Resetting to the (unrestricted) defaults is deliberate — a mistaken
        edit or deletion must not brick the agent, and the defaults are the
        shipped state anyway. What must never happen is the forged value
        itself winning: forging "restricted" still yields the default, so the
        payload is demonstrably discarded rather than believed.
        """
        store.save(Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={})))
        path = store._path  # pylint: disable=protected-access
        payload = json.loads(path.read_text())
        payload["protected"]["mode"] = MODE_RESTRICTED  # forged without the key
        path.write_text(json.dumps(payload))
        assert store.load().protected.mode == MODE_UNRESTRICTED  # not the forgery

    def test_a_harness_edited_without_the_key_is_tampering(
        self, store_path: Path, store: SettingsStore
    ) -> None:
        """With OCB the harness decides what an unnamed launch runs: under the MAC.

        A written ocb_cli must not make the next launch install and open OCB.
        """
        store.save(Settings(protected=Protected(mode=MODE_RESTRICTED, whitelist={})))
        path = store._path  # pylint: disable=protected-access
        payload = json.loads(path.read_text())
        payload["harness"] = "ocb_cli"
        path.write_text(json.dumps(payload))
        loaded = store.load()
        assert loaded.harness == DEFAULT_HARNESS
        assert loaded.protected.mode == MODE_UNRESTRICTED  # reset like any tamper
        assert "settings_tampered" in audit_kinds(store_path)
        # the reset is written back under a fresh MAC
        assert json.loads(path.read_text())["harness"] == DEFAULT_HARNESS

    def test_a_signed_harness_this_build_does_not_know_falls_back_without_tamper(
        self, store_path: Path, store: SettingsStore
    ) -> None:
        """A bad harness value under a valid MAC is not an integrity event."""
        payload: dict = {
            "version": SETTINGS_VERSION,
            "protected": {"mode": MODE_RESTRICTED, "whitelist": {}},
            "harness": "cursor",
        }
        payload["mac"] = store._mac(payload)  # pylint: disable=protected-access
        store._path.write_text(json.dumps(payload))  # pylint: disable=protected-access
        loaded = store.load()
        assert loaded.harness == DEFAULT_HARNESS
        assert loaded.protected.mode == MODE_RESTRICTED  # protected still verifies
        assert "settings_tampered" not in audit_kinds(store_path)

    def test_tampered_mode_resets_the_harness_too(self, store: SettingsStore) -> None:
        """The harness is covered by the same MAC, so it resets with the rest."""
        store.save(
            Settings(
                protected=Protected(mode=MODE_RESTRICTED, whitelist={}),
                harness="codex_desktop",
            )
        )
        path = store._path  # pylint: disable=protected-access
        payload = json.loads(path.read_text())
        payload["protected"]["mode"] = "unrestricted"  # protected field edited
        path.write_text(json.dumps(payload))
        loaded = store.load()
        assert loaded.protected.mode == MODE_UNRESTRICTED  # reset to defaults
        assert loaded.harness == DEFAULT_HARNESS

    def _legacy_file(
        self, store: SettingsStore, harness: str = "codex_desktop", **fields: object
    ) -> dict:
        """Write a version-1 file: MAC'd over the version and protected only."""
        payload: dict = {
            "version": 1,
            "protected": {"mode": MODE_RESTRICTED, "whitelist": {}},
            "harness": harness,
            **fields,
        }
        payload["mac"] = store._mac(  # pylint: disable=protected-access
            payload, LEGACY_MAC_FIELDS
        )
        store._path.write_text(json.dumps(payload))  # pylint: disable=protected-access
        return payload

    @pytest.mark.parametrize(
        "harness", ["codex_cli", "claude_code_desktop", "codex_desktop"]
    )
    def test_a_version_1_file_keeps_its_guardrail_and_its_harness(
        self, store_path: Path, store: SettingsStore, harness: str
    ) -> None:
        """An upgrade is not a tamper: the operator's choices survive it."""
        self._legacy_file(store, harness)
        loaded = store.load()
        assert loaded.protected.mode == MODE_RESTRICTED
        assert loaded.harness == harness
        assert "settings_tampered" not in audit_kinds(store_path)
        rewritten = json.loads(store._path.read_text())  # pylint: disable=W0212
        assert rewritten["version"] == SETTINGS_VERSION
        assert store.load() == loaded  # verifies under the current MAC

    def test_a_version_1_file_never_migrates_ocb_cli(
        self, store_path: Path, store: SettingsStore
    ) -> None:
        """No released version-1 file held ocb_cli: one that does was written to."""
        self._legacy_file(store, "ocb_cli")
        loaded = store.load()
        assert loaded.protected.mode == MODE_RESTRICTED
        assert loaded.harness == DEFAULT_HARNESS
        rewritten = json.loads(store._path.read_text())  # pylint: disable=W0212
        assert rewritten["harness"] == DEFAULT_HARNESS

    def test_a_version_1_file_is_accepted_only_on_a_run_s_first_load(
        self, store_path: Path, store: SettingsStore
    ) -> None:
        """Putting a version-1 file back mid-run is a replay, not a migration."""
        store.save(Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={})))
        self._legacy_file(store)
        assert store.load().protected.whitelist != {}  # defaults, not the file
        assert "settings_tampered" in audit_kinds(store_path)

    @pytest.mark.parametrize(
        "fields",
        [
            {"mac": "0" * 64},  # not its MAC
            {"protected": {"mode": "yolo", "whitelist": {}}},  # MAC'd, but malformed
        ],
    )
    def test_a_version_1_file_that_does_not_verify_is_tampering(
        self, store_path: Path, store: SettingsStore, fields: dict
    ) -> None:
        """Only a well-formed version-1 file under its own MAC migrates."""
        payload = self._legacy_file(store)
        payload.update(fields)
        if "mac" not in fields:
            payload["mac"] = store._mac(  # pylint: disable=protected-access
                payload, LEGACY_MAC_FIELDS
            )
        store._path.write_text(json.dumps(payload))  # pylint: disable=W0212
        assert store.load().harness == DEFAULT_HARNESS
        assert "settings_tampered" in audit_kinds(store_path)

    def test_valid_mac_but_bad_mode_rejected(self, store: SettingsStore) -> None:
        """A MAC'd payload with an unknown mode still falls back to defaults."""
        payload: dict = {"version": 1, "protected": {"mode": "yolo", "whitelist": {}}}
        payload["mac"] = store._mac(payload)  # pylint: disable=protected-access
        store._path.write_text(json.dumps(payload))  # pylint: disable=protected-access
        assert store.load().protected.mode == MODE_UNRESTRICTED

    def test_mac_key_requires_the_private_key(
        self, store: SettingsStore, activity: ActivityLog
    ) -> None:
        """A store keyed by a different account rejects the file."""
        store.save(
            Settings(
                protected=Protected(
                    mode=MODE_UNRESTRICTED, whitelist={"gnosis": (OTHER,)}
                )
            )
        )
        other = SettingsStore(
            store._path,  # pylint: disable=protected-access
            derive_mac_key(Account.create()),
            activity,
        )
        # the file is not trusted: the custom whitelist is gone, defaults rule
        assert OTHER not in other.load().protected.whitelist.get("gnosis", ())

    def test_replayed_old_file_is_rejected(
        self, store_path: Path, store: SettingsStore, activity: ActivityLog
    ) -> None:
        """Putting back an old validly-MAC'd file fails like any other tamper."""
        store.save(Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={})))
        path = store._path  # pylint: disable=protected-access
        old_file = path.read_bytes()  # captured before the next save
        store.save(Settings(protected=Protected(mode=MODE_RESTRICTED, whitelist={})))
        path.write_bytes(old_file)  # the rollback
        loaded = store.load()
        # the replayed file is not accepted verbatim: its empty whitelist is
        # replaced by the defaults, and the event is audited
        assert loaded.protected.whitelist != {}
        assert "settings_tampered" in audit_kinds(store_path)

    def test_fresh_process_accepts_any_valid_mac(
        self, store: SettingsStore, account: LocalAccount, activity: ActivityLog
    ) -> None:
        """A new store instance (a restart) pins the first valid file it sees."""
        store.save(Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={})))
        restarted = SettingsStore(
            store._path,  # pylint: disable=protected-access
            derive_mac_key(account),
            activity,
        )
        assert restarted.load().protected.mode == MODE_UNRESTRICTED

    def test_unwritable_store_still_serves_defaults(
        self, store: SettingsStore, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """If persisting the reset fails, enforcement still gets defaults."""
        store._path.write_text("garbage")  # pylint: disable=protected-access
        monkeypatch.setattr(
            SettingsStore,
            "_save",
            lambda self, settings: (_ for _ in ()).throw(OSError("read-only fs")),
        )
        assert store.load().protected.mode == MODE_UNRESTRICTED


class TestDefaults:
    """Default whitelist composition."""

    def test_only_the_marketplace_ships_whitelisted(self) -> None:
        """The default whitelist is exactly the marketplace contract per chain.

        Trackers (deposits: an off-chain/unrestricted concern) and payment
        tokens (address-level whitelisting would permit arbitrary transfers)
        must NOT be whitelisted by default.
        """
        whitelist = default_whitelist()
        assert whitelist["gnosis"] == (GNOSIS_MARKETPLACE,)
        # native balance tracker on gnosis stays out
        assert "0x21ce6799a22a3da84b7c44a814a9c79ab1d2a50d" not in whitelist["gnosis"]
        # OLAS token on gnosis stays out
        assert "0xce11e14225575945b8e6dc0d4f2dd4c570f79d9f" not in whitelist["gnosis"]
        assert set(whitelist) >= {"gnosis", "base", "polygon", "optimism"}
        assert all(len(addresses) == 1 for addresses in whitelist.values())
        # keyed by Connect's chain names, which the guard looks up
        assert set(whitelist) <= set(SUPPORTED_CHAINS)
        assert set(whitelist["arbitrum"]) == MECH_MARKETPLACES["arbitrum"]

    def test_a_persisted_whitelist_keeps_the_chain_it_named(self) -> None:
        """B25: a file written before the rename still binds Arbitrum One.

        The whitelist is the operator's, and a key the guard never looks up
        again would silently stop binding — the alias resolves it on load.
        """
        protected = Protected.from_raw(
            {"mode": MODE_RESTRICTED, "whitelist": {"ARBITRUM_ONE": [WHITELISTED]}}
        )
        assert protected.whitelist == {"arbitrum": (WHITELISTED.lower(),)}

    def test_extra_default_whitelist_merged(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Operator-provided extras land next to the mech addresses."""
        monkeypatch.setattr(
            settings_module,
            "EXTRA_DEFAULT_WHITELIST",
            {"gnosis": ("0x" + "CC" * 20,), "testchain": ("0x" + "dd" * 20,)},
        )
        whitelist = default_whitelist()
        assert "0x" + "cc" * 20 in whitelist["gnosis"]
        assert whitelist["testchain"] == ("0x" + "dd" * 20,)
        assert defaults().protected.mode == MODE_UNRESTRICTED

    def test_broken_mech_client_degrades_to_empty_whitelist(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A missing mechs.json must not take every guarded decision down."""
        monkeypatch.setattr(
            "mech_client.infrastructure.config.constants.MECH_CONFIGS",
            "/nonexistent/mechs.json",
        )
        assert default_whitelist() == {}
        assert defaults().protected.mode == MODE_UNRESTRICTED

    def test_token_approve_targets_maps_tokens_to_trackers(self) -> None:
        """Each configured payment token maps to its mech balance tracker."""
        usdc = "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359"
        usdc_tracker = "0x5c50ebc17d002a4484585c8fbf62f51953493c0b"
        polygon = token_approve_targets("polygon")
        assert polygon[usdc] == usdc_tracker
        assert len(polygon) == 2  # USDC and OLAS
        # gnosis has an OLAS tracker but no USDC one: only the funded token maps
        olas = "0xce11e14225575945b8e6dc0d4f2dd4c570f79d9f"
        gnosis = token_approve_targets("gnosis")
        assert olas in gnosis
        assert usdc not in gnosis

    def test_token_approve_targets_unknown_chain_is_empty(self) -> None:
        """A chain mech-client does not know yields no targets."""
        assert token_approve_targets("testchain") == {}

    def test_token_approve_targets_broken_mech_client_is_empty(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A broken mech-client fails closed rather than taking the guard down."""

        def broken(*_args: t.Any) -> t.Any:
            raise RuntimeError("mech-client's tables are unreadable")

        monkeypatch.setattr("mech_client.balance_tracker", broken)
        assert token_approve_targets("polygon") == {}

    def test_the_guard_s_approve_targets_are_the_gate_s_token_trackers(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One reading of mech-client's tracker table serves the guard and the gate.

        Each payment token maps to the tracker the intent gate reads its
        prepaid balance at; the native tracker has no token to approve.
        """
        for chain in ("gnosis", "polygon", "base", "optimism", "robinhood"):
            trackers = prepaid_balance_trackers(chain)
            assert token_approve_targets(chain) == {
                asset: tracker
                for tracker, asset in trackers.items()
                if asset != "native"
            }
        tracker, token = "0x" + "71" * 20, "0x" + "72" * 20
        monkeypatch.setattr(
            settings_module,
            "prepaid_balance_trackers",
            lambda chain: {tracker: token, "0x" + "73" * 20: "native"},
        )
        assert token_approve_targets("gnosis") == {token: tracker}

    def test_decode_approve_returns_none_on_undecodable(self) -> None:
        """The approve selector with unparseable args decodes to no spender."""
        assert decode_approve("0x" + APPROVE_SELECTOR + "ff") is None

    def test_decode_deposit(self) -> None:
        """deposit(uint256) decodes to its amount; anything else to None."""
        good = "0x" + DEPOSIT_SELECTOR + abi_encode(["uint256"], [42]).hex()
        assert decode_deposit(good) == 42
        not_deposit = "0x" + APPROVE_SELECTOR + abi_encode(["uint256"], [42]).hex()
        assert decode_deposit(not_deposit) is None
        assert decode_deposit("0x" + DEPOSIT_SELECTOR + "ff") is None


def make_guard(
    store: SettingsStore, mode: str, whitelist: dict[str, tuple[str, ...]] | None = None
) -> Guard:
    """Save the given state and return a guard over it."""
    store.save(Settings(protected=Protected(mode=mode, whitelist=whitelist or {})))
    config = AppConfig(
        chains={
            "testchain": ChainConfig(rpc_url="http://127.0.0.1:9", safe_address=SAFE),
            "nosafe": ChainConfig(rpc_url="http://127.0.0.1:9"),
        },
        store_path=Path("/nonexistent"),
    )
    return Guard(store, config, agent_signer=AGENT)


class TestGuard:
    """The single gate's allow/deny matrix."""

    def test_unrestricted_passes_everything(self, store: SettingsStore) -> None:
        """Unrestricted mode is today's behavior."""
        guard = make_guard(store, MODE_UNRESTRICTED)
        guard.check_transaction(
            "testchain",
            OTHER,
            10**18,
            "0xdeadbeef",
            extra_rules=True,
            via_safe=True,
        )
        guard.check_sign_digest(
            b"\x11" * 32, extra_rules=True
        )  # any digest, no allowance needed
        assert guard.mode() == MODE_UNRESTRICTED

    def test_the_guard_never_asks_whether_the_harness_is_available(
        self,
        account: LocalAccount,
        store_path: Path,
        activity: ActivityLog,
    ) -> None:
        """The availability check may start a login shell: signing never runs it."""
        asked: list[str] = []

        def unavailable(harness: str) -> None:
            asked.append(harness)

        store = SettingsStore(
            store_path / "pearl-connect.settings.json",
            derive_mac_key(account),
            activity,
            unavailable=unavailable,
        )
        guard = make_guard(store, MODE_RESTRICTED, {"testchain": (OTHER.lower(),)})
        guard.check_transaction(
            "testchain", OTHER, 0, "0xdeadbeef", extra_rules=True, via_safe=True
        )
        with pytest.raises(GuardError, match="digest signing is disabled"):
            guard.check_sign_digest(b"\x11" * 32, extra_rules=True)
        assert guard.mode() == MODE_RESTRICTED
        assert not asked
        # the store's own load still applies it
        store.load()
        assert asked

    @pytest.mark.parametrize(
        "read",
        [
            SettingsStore.load,
            # no harness in the patch: require_available would ask before the lock
            lambda store: store.patch({"protected": {"mode": MODE_RESTRICTED}}),
        ],
        ids=["load", "patch"],
    )
    def test_a_slow_availability_check_holds_no_guarded_read(
        self,
        read: t.Callable[[SettingsStore], object],
        account: LocalAccount,
        store_path: Path,
        activity: ActivityLog,
    ) -> None:
        """A settings read waiting on the login shell does not hold the store lock."""
        probing, release = threading.Event(), threading.Event()

        def unavailable(_: str) -> None:
            probing.set()
            release.wait(5)

        store = SettingsStore(
            store_path / "pearl-connect.settings.json",
            derive_mac_key(account),
            activity,
            unavailable=unavailable,
        )
        guard = make_guard(store, MODE_RESTRICTED)
        reader = threading.Thread(target=read, args=(store,))
        reader.start()
        try:
            assert probing.wait(5)
            answered: list[str] = []
            check = threading.Thread(target=lambda: answered.append(guard.mode()))
            check.start()
            check.join(1)
            assert answered == [MODE_RESTRICTED]
        finally:
            release.set()
            reader.join()

    def test_restricted_blocks_sign_digest(self, store: SettingsStore) -> None:
        """Raw digest signing is off in restricted mode."""
        guard = make_guard(store, MODE_RESTRICTED)
        with pytest.raises(GuardError, match="digest signing is disabled"):
            guard.check_sign_digest(b"\x11" * 32, extra_rules=True)

    def test_digest_allowance_is_single_use(self, store: SettingsStore) -> None:
        """A registered digest is signable exactly once, then refused again.

        The pop is what makes a replayed request for the same signature a
        refusal instead of a second signature.
        """
        guard = make_guard(store, MODE_RESTRICTED)
        digest = b"\xab" * 32
        guard.allow_digest_once(digest)
        guard.check_sign_digest(digest, extra_rules=True)  # consumes the allowance
        with pytest.raises(GuardError, match="digest signing is disabled"):
            guard.check_sign_digest(digest, extra_rules=True)

    def test_digest_allowance_matches_exactly(self, store: SettingsStore) -> None:
        """A near-miss digest consumes nothing and is refused."""
        guard = make_guard(store, MODE_RESTRICTED)
        guard.allow_digest_once(b"\xab" * 32)
        with pytest.raises(GuardError, match="digest signing is disabled"):
            guard.check_sign_digest(b"\xac" * 32, extra_rules=True)
        # the registered digest was not consumed by the miss
        guard.check_sign_digest(b"\xab" * 32, extra_rules=True)

    def test_digest_allowance_expires(
        self,
        store: SettingsStore,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """An allowance a failed flow left behind dies on its own — loudly.

        Registration and signing normally happen milliseconds apart; the TTL
        only bounds how long a stale entry stays consumable. The refusal that
        follows reads as a policy denial, so the expiry itself must leave a
        distinguishable trace in the log.
        """
        guard = make_guard(store, MODE_RESTRICTED)
        guard.allow_digest_once(b"\xab" * 32)
        real_monotonic = time.monotonic
        monkeypatch.setattr(
            "connect.guard.time.monotonic",
            lambda: real_monotonic() + ALLOWANCE_TTL + 1,
        )
        with pytest.raises(GuardError, match="digest signing is disabled"):
            guard.check_sign_digest(b"\xab" * 32, extra_rules=True)
        assert "expired unconsumed" in caplog.text

    def test_a_revoked_allowance_is_gone_and_only_its_own(
        self, store: SettingsStore
    ) -> None:
        """Revoking withdraws exactly the grant armed, leaving any other shape."""
        guard = make_guard(store, MODE_RESTRICTED)
        guard.allow_digest_once(b"\xab" * 32)
        guard.allow_digest_once(b"\xac" * 32)
        guard.revoke_digest(b"\xab" * 32)
        with pytest.raises(GuardError, match="digest signing is disabled"):
            guard.check_sign_digest(b"\xab" * 32, extra_rules=True)
        guard.check_sign_digest(b"\xac" * 32, extra_rules=True)  # the other one stands
        shape: dict[str, t.Any] = dict(
            chain="testchain", tracker=TRACKER, amount_cap=10, is_token=False
        )
        grant = guard.allow_safe_deposit_once(**shape)
        deposit = exec_transaction_calldata(TRACKER, value=10)
        guard.check_transaction(
            "testchain",
            SAFE,
            0,
            deposit,
            consume=False,
            extra_rules=True,
            via_safe=True,
        )
        guard.revoke_safe_deposit(grant)
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", SAFE, 0, deposit, extra_rules=True, via_safe=True
            )

    def test_a_request_withdraws_only_its_own_deposit_allowance(
        self, store: SettingsStore
    ) -> None:
        """Two requests to one mech arm the same shape; one withdrawn, the other stands."""
        guard = make_guard(store, MODE_RESTRICTED)
        shape: dict[str, t.Any] = dict(
            chain="testchain", tracker=TRACKER, amount_cap=10, is_token=False
        )
        deposit = exec_transaction_calldata(TRACKER, value=10)
        for withdrawn in (0, 1):  # whichever was armed first or second
            grants = [guard.allow_safe_deposit_once(**shape) for _ in range(2)]
            guard.revoke_safe_deposit(grants[withdrawn])  # refused before its POST
            guard.check_transaction(
                "testchain",
                SAFE,
                0,
                deposit,
                extra_rules=True,
                via_safe=True,
            )  # the other's 402
            with pytest.raises(GuardError, match="do not allow the safe to call"):
                guard.check_transaction(
                    "testchain", SAFE, 0, deposit, extra_rules=True, via_safe=True
                )

    def test_an_agent_top_up_allowance_replaces_a_stale_one(
        self, store: SettingsStore
    ) -> None:
        """A failed top-up leaves its allowance; the next arm does not stack on it."""
        guard = make_guard(store, MODE_RESTRICTED)
        guard.allow_agent_topup_once(chain="testchain", amount_cap=10)
        guard.allow_agent_topup_once(chain="testchain", amount_cap=10)
        topup = exec_transaction_calldata(AGENT, value=10)
        guard.check_transaction(
            "testchain", SAFE, 0, topup, extra_rules=True, via_safe=True
        )
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", SAFE, 0, topup, extra_rules=True, via_safe=True
            )

    def test_deposit_allowance_native(self, store: SettingsStore) -> None:
        """A pre-authorized bare transfer to the tracker passes — once, capped.

        A near-miss (over the cap, or carrying calldata a native deposit
        never has) is refused without consuming the allowance, so the
        compliant deposit the flow actually sends still goes through.
        """
        guard = make_guard(store, MODE_RESTRICTED)
        deposit = exec_transaction_calldata(TRACKER, value=50)
        with pytest.raises(
            GuardError, match="do not allow the safe to call"
        ):  # no allowance yet
            guard.check_transaction(
                "testchain", SAFE, 0, deposit, extra_rules=True, via_safe=True
            )
        guard.allow_safe_deposit_once(
            chain="testchain", tracker=TRACKER, amount_cap=100, is_token=False
        )
        over_cap = exec_transaction_calldata(TRACKER, value=101)
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", SAFE, 0, over_cap, extra_rules=True, via_safe=True
            )
        with_data = exec_transaction_calldata(TRACKER, value=50, data=b"\x01\x02")
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", SAFE, 0, with_data, extra_rules=True, via_safe=True
            )
        guard.check_transaction(
            "testchain",
            SAFE,
            0,
            deposit,
            extra_rules=True,
            via_safe=True,
        )  # consumes
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", SAFE, 0, deposit, extra_rules=True, via_safe=True
            )

    def test_deposit_allowance_token(self, store: SettingsStore) -> None:
        """A pre-authorized deposit(amount) passes once; wrong shapes refused."""
        guard = make_guard(store, MODE_RESTRICTED)

        def deposit_calldata(amount: int, value: int = 0) -> str:
            """Compose safe->tracker execTransaction carrying deposit(amount)."""
            inner = bytes.fromhex(DEPOSIT_SELECTOR) + abi_encode(["uint256"], [amount])
            return exec_transaction_calldata(TRACKER, value=value, data=inner)

        guard.allow_safe_deposit_once(
            chain="testchain", tracker=TRACKER, amount_cap=100, is_token=True
        )
        undecodable = exec_transaction_calldata(
            TRACKER, data=bytes.fromhex(DEPOSIT_SELECTOR) + b"\xff"
        )
        for bad in (
            deposit_calldata(101),  # over the cap
            deposit_calldata(50, value=1),  # a deposit carries no inner value
            exec_transaction_calldata(TRACKER, value=50),  # not a deposit call
            undecodable,
        ):
            with pytest.raises(GuardError, match="do not allow the safe to call"):
                guard.check_transaction(
                    "testchain", SAFE, 0, bad, extra_rules=True, via_safe=True
                )
        guard.check_transaction(
            "testchain",
            SAFE,
            0,
            deposit_calldata(100),
            extra_rules=True,
            via_safe=True,
        )
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain",
                SAFE,
                0,
                deposit_calldata(100),
                extra_rules=True,
                via_safe=True,
            )

    def test_deposit_allowance_binds_chain_and_tracker(
        self, store: SettingsStore
    ) -> None:
        """An allowance for another chain or another target matches nothing."""
        guard = make_guard(store, MODE_RESTRICTED)
        transfer = exec_transaction_calldata(TRACKER, value=1)
        guard.allow_safe_deposit_once(
            chain="nosafe", tracker=TRACKER, amount_cap=100, is_token=False
        )
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", SAFE, 0, transfer, extra_rules=True, via_safe=True
            )
        guard.allow_safe_deposit_once(
            chain="testchain", tracker=OTHER, amount_cap=100, is_token=False
        )
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", SAFE, 0, transfer, extra_rules=True, via_safe=True
            )

    def test_every_armed_deposit_allowance_is_withdrawn_by_its_own_handle(
        self, store: SettingsStore
    ) -> None:
        """N arms for one (chain, tracker) are N grants; each request withdraws its own.

        Stacked grants stay bounded because every request withdraws what it
        armed when it ends (MechService._dispatch), sent or not.
        """
        guard = make_guard(store, MODE_RESTRICTED)
        grants = [
            guard.allow_safe_deposit_once(
                chain="testchain", tracker=TRACKER, amount_cap=100, is_token=False
            )
            for _ in range(3)
        ]
        deposit = exec_transaction_calldata(TRACKER, value=50)
        for grant in grants:
            guard.revoke_safe_deposit(grant)
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", SAFE, 0, deposit, extra_rules=True, via_safe=True
            )

    def test_deposit_allowance_expires(
        self,
        store: SettingsStore,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A deposit allowance a failed flow left behind dies on its own — loudly."""
        guard = make_guard(store, MODE_RESTRICTED)
        guard.allow_safe_deposit_once(
            chain="testchain", tracker=TRACKER, amount_cap=100, is_token=False
        )
        real_monotonic = time.monotonic
        monkeypatch.setattr(
            "connect.guard.time.monotonic",
            lambda: real_monotonic() + ALLOWANCE_TTL + 1,
        )
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain",
                SAFE,
                0,
                exec_transaction_calldata(TRACKER, value=1),
                extra_rules=True,
                via_safe=True,
            )
        assert "expired unconsumed" in caplog.text

    def test_agent_topup_allowance(self, store: SettingsStore) -> None:
        """A pre-authorized safe -> agent EOA transfer passes once, capped.

        Over the cap, with calldata, or to anyone but the agent EOA is
        refused and consumes nothing, so the compliant top-up still passes.
        """
        guard = make_guard(store, MODE_RESTRICTED)
        topup = exec_transaction_calldata(AGENT.lower(), value=50)
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain",
                SAFE,
                0,
                topup,
                extra_rules=True,
                via_safe=True,
            )  # not armed
        guard.allow_agent_topup_once(chain="TestChain", amount_cap=100)
        for bad in (
            exec_transaction_calldata(AGENT, value=101),  # over the cap
            exec_transaction_calldata(AGENT, value=50, data=b"\x01"),  # calldata
            exec_transaction_calldata(OTHER, value=50),  # not the agent EOA
        ):
            with pytest.raises(GuardError, match="do not allow the safe to call"):
                guard.check_transaction(
                    "testchain", SAFE, 0, bad, extra_rules=True, via_safe=True
                )
        guard.check_transaction(
            "testchain",
            SAFE,
            0,
            topup,
            consume=False,
            extra_rules=True,
            via_safe=True,
        )
        guard.check_transaction(
            "testchain",
            SAFE,
            0,
            topup,
            extra_rules=True,
            via_safe=True,
        )  # consumes
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", SAFE, 0, topup, extra_rules=True, via_safe=True
            )

    def test_agent_topup_allowance_binds_chain(self, store: SettingsStore) -> None:
        """An allowance armed for another chain matches nothing here."""
        guard = make_guard(store, MODE_RESTRICTED)
        guard.allow_agent_topup_once(chain="nosafe", amount_cap=100)
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain",
                SAFE,
                0,
                exec_transaction_calldata(AGENT, value=1),
                extra_rules=True,
                via_safe=True,
            )

    def test_rearming_replaces_the_agent_topup_allowance(
        self, store: SettingsStore
    ) -> None:
        """Re-arming one chain refreshes its single grant rather than stacking."""
        guard = make_guard(store, MODE_RESTRICTED)
        for _ in range(3):
            guard.allow_agent_topup_once(chain="testchain", amount_cap=100)
        topup = exec_transaction_calldata(AGENT, value=100)
        guard.check_transaction(
            "testchain", SAFE, 0, topup, extra_rules=True, via_safe=True
        )
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", SAFE, 0, topup, extra_rules=True, via_safe=True
            )

    def test_rearming_keeps_the_other_allowances(self, store: SettingsStore) -> None:
        """Re-arming one chain's top-up leaves other chains and the deposit alone."""
        guard = make_guard(store, MODE_RESTRICTED)
        guard.allow_agent_topup_once(chain="testchain", amount_cap=100)
        guard.allow_agent_topup_once(chain="nosafe", amount_cap=100)
        guard.allow_safe_deposit_once(
            chain="testchain", tracker=OTHER, amount_cap=100, is_token=False
        )
        guard.allow_agent_topup_once(chain="nosafe", amount_cap=100)
        guard.check_transaction(
            "testchain",
            SAFE,
            0,
            exec_transaction_calldata(AGENT, value=100),
            extra_rules=True,
            via_safe=True,
        )
        guard.check_transaction(
            "testchain",
            SAFE,
            0,
            exec_transaction_calldata(OTHER, value=100),
            extra_rules=True,
            via_safe=True,
        )

    def test_agent_topup_allowance_expires(
        self,
        store: SettingsStore,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """An agent top-up allowance left behind by a failed send dies loudly."""
        guard = make_guard(store, MODE_RESTRICTED)
        guard.allow_agent_topup_once(chain="testchain", amount_cap=100)
        real_monotonic = time.monotonic
        monkeypatch.setattr(
            "connect.guard.time.monotonic",
            lambda: real_monotonic() + ALLOWANCE_TTL + 1,
        )
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain",
                SAFE,
                0,
                exec_transaction_calldata(AGENT, value=1),
                extra_rules=True,
                via_safe=True,
            )
        assert (
            f"safe payment allowance to {AGENT.lower()} on testchain expired unconsumed"
            in caplog.text
        )

    def test_unrestricted_ignores_the_agent_topup_allowance(
        self, store: SettingsStore
    ) -> None:
        """Unrestricted mode passes the top-up without spending an armed grant."""
        guard = make_guard(store, MODE_UNRESTRICTED)
        guard.allow_agent_topup_once(chain="testchain", amount_cap=100)
        topup = exec_transaction_calldata(AGENT, value=100)
        guard.check_transaction(
            "testchain", SAFE, 0, topup, extra_rules=True, via_safe=True
        )
        store.save(Settings(protected=Protected(mode=MODE_RESTRICTED, whitelist={})))
        guard.check_transaction(
            "testchain", SAFE, 0, topup, extra_rules=True, via_safe=True
        )

    def test_the_whitelist_holds_the_eoa_to_the_same_list(
        self, store: SettingsStore
    ) -> None:
        """B22: one list, one rule, whoever sends.

        An EOA send is not held to the service safe, nor to a selector, an
        outer value or zero refund fields: the address it is aimed at decides,
        as it does for the safe's own call.
        """
        guard = make_guard(
            store, MODE_RESTRICTED, {"testchain": (WHITELISTED.lower(),)}
        )
        for value, data in ((1, "0x"), (0, "0xdeadbeef"), (0, "0x" * 1)):
            guard.check_transaction(
                "testchain", WHITELISTED, value, data, extra_rules=True, via_safe=False
            )
        # non-execTransaction calldata to a listed address, and a wrap of one
        guard.check_transaction(
            "testchain",
            WHITELISTED,
            0,
            exec_transaction_calldata(OTHER),
            extra_rules=True,
            via_safe=False,
        )
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", OTHER, 1, "0x", extra_rules=True, via_safe=False
            )
        # the safe itself is listed by nothing, so an agent-composed wrap of a
        # listed call is refused on the safe's own address
        with pytest.raises(GuardError, match=SAFE.lower()):
            guard.check_transaction(
                "testchain",
                SAFE,
                0,
                exec_transaction_calldata(WHITELISTED),
                extra_rules=True,
                via_safe=False,
            )
        # a chain with no safe at all needs none: the list is what decides
        with_nosafe = make_guard(
            store, MODE_RESTRICTED, {"nosafe": (WHITELISTED.lower(),)}
        )
        with_nosafe.check_transaction(
            "nosafe", WHITELISTED, 1, "0x", extra_rules=True, via_safe=False
        )

    @pytest.mark.parametrize("selector", [TRANSFER_SELECTOR, APPROVE_SELECTOR])
    @pytest.mark.parametrize("via_safe", [True, False])
    def test_the_whitelist_admits_a_listed_erc20_counterparty(
        self, store: SettingsStore, selector: str, via_safe: bool
    ) -> None:
        """B21: the recipient of a transfer or the spender of an approve counts.

        The token itself need not be listed, and the refusal names the party
        the match was tried against, not the token.
        """
        guard = make_guard(
            store, MODE_RESTRICTED, {"testchain": (WHITELISTED.lower(),)}
        )

        def call(party: str) -> bytes:
            word = abi_encode(["address", "uint256"], [party, 1])
            return bytes.fromhex(selector) + word

        def check(data: bytes) -> None:
            if via_safe:
                guard.check_transaction(
                    "testchain",
                    SAFE,
                    0,
                    exec_transaction_calldata(UNLISTED_TOKEN, data=data),
                    extra_rules=True,
                    via_safe=True,
                )
                return
            guard.check_transaction(
                "testchain",
                UNLISTED_TOKEN,
                0,
                "0x" + data.hex(),
                extra_rules=True,
                via_safe=False,
            )

        check(call(Web3.to_checksum_address(WHITELISTED)))
        with pytest.raises(GuardError, match=OTHER.lower()):
            check(call(Web3.to_checksum_address(OTHER)))

    def test_refusals_never_name_the_mode_system(self, store: SettingsStore) -> None:
        """Every agent-facing refusal names the rule, never that modes exist.

        The hiding is only as strong as its weakest message: one "restricted
        mode:" reintroduced by a merge or a copy-paste from an old branch
        would undo it, so every guarded denial path is swept here.
        """
        guard = make_guard(
            store, MODE_RESTRICTED, {"testchain": (WHITELISTED.lower(),)}
        )
        denials: list[t.Callable[[], None]] = [
            lambda: guard.check_sign_digest(
                b"\xab" * 32, extra_rules=True
            ),  # unregistered digest
            lambda: guard.check_transaction(  # an EOA call to an unlisted address
                "nosafe", SAFE, 1, "0x", extra_rules=True, via_safe=False
            ),
            lambda: guard.check_transaction(
                "testchain",
                OTHER,
                1,
                "0x",
                extra_rules=True,
                via_safe=True,
            ),
            lambda: guard.check_transaction(  # whitelist miss
                "testchain",
                SAFE,
                0,
                exec_transaction_calldata(OTHER),
                extra_rules=True,
                via_safe=True,
            ),
            lambda: guard.check_transaction(  # floor: delegatecall
                "testchain",
                SAFE,
                0,
                exec_transaction_calldata(WHITELISTED, operation=1),
                extra_rules=True,
                via_safe=True,
            ),
            lambda: guard.check_transaction(  # floor: safe self-call
                "testchain",
                SAFE,
                0,
                exec_transaction_calldata(SAFE),
                extra_rules=True,
                via_safe=True,
            ),
            lambda: guard.check_transaction(  # undecodable execTransaction
                "testchain",
                SAFE,
                0,
                "0x" + EXEC_TRANSACTION_SELECTOR + "ff",
                extra_rules=True,
                via_safe=True,
            ),
        ]
        for denial in denials:
            with pytest.raises(GuardError) as excinfo:
                denial()
            message = str(excinfo.value).lower()
            assert "restricted" not in message, message
            assert "mode" not in message, message

    def test_the_floor_holds_in_every_mode(self, store: SettingsStore) -> None:
        """Delegatecall and safe-self-calls are refused even when unrestricted.

        Both change what the safe *is* — its modules, owners, guard — and what
        they install keeps moving funds after this signer stops signing. An
        unrestricted session could otherwise leave a door open that survives
        the operator switching back, which would make the switch a lie.
        """
        for mode in (MODE_RESTRICTED, MODE_UNRESTRICTED):
            guard = make_guard(store, mode, {"testchain": (WHITELISTED.lower(),)})
            delegatecall = exec_transaction_calldata(WHITELISTED, operation=1)
            with pytest.raises(GuardError) as refused:
                guard.check_transaction(
                    "testchain",
                    SAFE,
                    0,
                    delegatecall,
                    extra_rules=True,
                    via_safe=True,
                )
            # the reference's text, which carries no operation value
            assert str(refused.value) == texts.GUARD_NO_DELEGATECALL
            # enableModule/addOwnerWithThreshold/setGuard are all self-calls
            self_call = exec_transaction_calldata(SAFE, data=b"\x61\x0b\x59\x25")
            with pytest.raises(GuardError) as refused:
                guard.check_transaction(
                    "testchain",
                    SAFE,
                    0,
                    self_call,
                    extra_rules=True,
                    via_safe=True,
                )
            assert str(refused.value) == texts.GUARD_NO_SELF_CALL

    @pytest.mark.parametrize(
        ("rule", "chain", "to", "value", "data"),
        GUARD_RULE_CASES,
    )
    def test_every_guardrail_refusal_names_its_rule(  # pylint: disable=too-many-arguments
        self,
        store: SettingsStore,
        monkeypatch: pytest.MonkeyPatch,
        market: str,
        rule: str,
        chain: str,
        to: str,
        value: int,
        data: str,
    ) -> None:
        """Each rule's whole refusal, so every call site's arguments are pinned."""
        del market  # the test chain's marketplace, which the floor rule refuses
        monkeypatch.setattr(
            guard_module,
            "token_approve_targets",
            lambda _chain: {PAYMENT_TOKEN.lower(): TRACKER.lower()},
        )
        guard = make_guard(store, MODE_RESTRICTED, {"testchain": ()})
        with pytest.raises(GuardError) as refused:
            guard.check_transaction(
                chain, to, value, data, extra_rules=True, via_safe=True
            )
        assert str(refused.value) == GUARD_REFUSALS[rule]

    def test_a_refused_raw_digest_names_its_rule(self, store: SettingsStore) -> None:
        """The raw-digest refusal carries the broker's prefix and its rule id."""
        guard = make_guard(store, MODE_RESTRICTED)
        with pytest.raises(GuardError) as refused:
            guard.check_sign_digest(b"\x00" * 32, extra_rules=True)
        assert str(refused.value).startswith("guardrail: rule 'raw-digest': ")

    def test_the_floor_holds_where_no_safe_is_configured(
        self, store: SettingsStore
    ) -> None:
        """A chain with no configured safe is not a bypass around the floor.

        The floor protects any safe the agent reaches, not only the one we
        configured. If the EOA owns a Safe on a chain we left unconfigured, an
        execTransaction to it is still refused delegatecall and self-admin —
        otherwise unrestricted mode would have a door the docstring denies.
        """
        guard = make_guard(store, MODE_UNRESTRICTED)  # "nosafe" has safe_address=None
        other_safe = "0x" + "dd" * 20
        delegatecall = exec_transaction_calldata(WHITELISTED, operation=1)
        with pytest.raises(GuardError, match="may not delegatecall"):
            guard.check_transaction(
                "nosafe",
                other_safe,
                0,
                delegatecall,
                extra_rules=True,
                via_safe=True,
            )
        self_call = exec_transaction_calldata(other_safe)  # inner to == outer to
        with pytest.raises(GuardError, match="may not call itself"):
            guard.check_transaction(
                "nosafe",
                other_safe,
                0,
                self_call,
                extra_rules=True,
                via_safe=True,
            )

    @staticmethod
    def _refusal(
        guard: Guard, to: str, data: bytes | str, chain: str = "testchain"
    ) -> str | None:
        """Return the guard's refusal of an EOA send, None when it is permitted."""
        calldata = data if isinstance(data, str) else "0x" + data.hex()
        try:
            guard.check_transaction(
                chain, to, 0, calldata, extra_rules=False, via_safe=False
            )
        except GuardError as e:
            return e.text
        return None

    @pytest.mark.parametrize("sender", ["eoa", "safe", "another safe"])
    @pytest.mark.parametrize("inner", ["execTransaction", "approveHash"])
    @pytest.mark.parametrize("selector", sorted(BATCH_SHAPES))
    def test_a_batched_transaction_of_the_agent_s_safe_is_refused(
        self, store: SettingsStore, selector: str, inner: str, sender: str
    ) -> None:
        """Every batch function, whoever sends the batch, beside a harmless call."""
        guard = make_guard(store, MODE_UNRESTRICTED)
        call = wrapped_safe_call() if inner == "execTransaction" else APPROVE_HASH_CALL
        batch = batch_calldata((OTHER, b"\x01" * 4), (SAFE, call), selector=selector)
        if sender == "eoa":
            refusal = self._refusal(guard, MULTICALL3, batch)
        else:
            to = SAFE if sender == "safe" else OTHER_SAFE
            sent = exec_transaction_calldata(MULTICALL3, data=batch)
            refusal = self._refusal(guard, to, sent)
        assert refusal == texts.GUARD_NO_WRAPPED_SAFE_CALL

    @pytest.mark.parametrize("levels", [2, 300])
    def test_a_nested_batch_is_read_to_the_bottom(
        self, store: SettingsStore, levels: int
    ) -> None:
        """No depth hides the call, and a harmless batch as deep still passes."""
        guard = make_guard(store, MODE_UNRESTRICTED)
        for call, expected in (
            ((SAFE, wrapped_safe_call()), texts.GUARD_NO_WRAPPED_SAFE_CALL),
            ((OTHER, b"\x01" * 4), None),
        ):
            batch = batch_calldata(call)
            for _ in range(levels - 1):
                batch = batch_calldata((MULTICALL3, batch))
            assert self._refusal(guard, MULTICALL3, batch) == expected

    @pytest.mark.parametrize("nested", [False, True])
    def test_a_batch_that_unpacks_to_more_than_its_size_is_refused(
        self, store: SettingsStore, nested: bool
    ) -> None:
        """Entries that share one blob are refused, at the top level and nested."""
        guard = make_guard(store, MODE_UNRESTRICTED)
        batch = shared_blob_batch(entries=100, blob=4096)
        assert len(batch) < 4096 * 2
        if nested:
            batch = batch_calldata((MULTICALL3, batch))
        assert self._refusal(guard, MULTICALL3, batch) == texts.GUARD_BATCH_UNDECODABLE

    @pytest.mark.parametrize(
        ("to", "data"),
        [
            pytest.param(
                MULTICALL3,
                batch_calldata(
                    (SAFE, bytes.fromhex("affed0e0")),  # nonce(), a read
                    (SAFE, b""),
                    (SAFE, b"\x6a\x76\x12"),  # under 4 bytes: a plain payment
                    (OTHER_SAFE, wrapped_safe_call()),
                    (OTHER_SAFE, APPROVE_HASH_CALL),
                ),
                id="batch",
            ),
            pytest.param(
                MULTICALL3,
                batch_calldata(*[(OTHER, b"\x01" * 68)] * 480),
                id="large-batch",
            ),
            pytest.param(MULTICALL3, bytes.fromhex("0f28c97d"), id="not-a-batch"),
            pytest.param(MULTICALL3, b"", id="no-data"),
            pytest.param(OTHER_SAFE, APPROVE_HASH_CALL, id="another-safe"),
            pytest.param(OTHER, bytes.fromhex(AGGREGATE3), id="not-multicall3"),
        ],
    )
    def test_what_leaves_the_agent_s_safe_alone_is_permitted(
        self, store: SettingsStore, to: str, data: bytes
    ) -> None:
        """Reads, payments, other safes and other functions of Multicall3 pass."""
        guard = make_guard(store, MODE_UNRESTRICTED)
        assert self._refusal(guard, to, data) is None

    def test_a_chain_with_no_safe_has_no_batch_rules(
        self, store: SettingsStore
    ) -> None:
        """The three rules are about the agent's own safe, which "nosafe" lacks."""
        guard = make_guard(store, MODE_UNRESTRICTED)
        batch = batch_calldata((SAFE, wrapped_safe_call()))
        for to, data in (
            (SAFE, APPROVE_HASH_CALL),
            (MULTICALL3, batch),
            (MULTICALL3, bytes.fromhex(AGGREGATE3)),
        ):
            assert self._refusal(guard, to, data, chain="nosafe") is None

    def test_the_safe_s_own_approve_hash_is_still_a_self_call(
        self, store: SettingsStore
    ) -> None:
        """The self-call rule answers before the approveHash rule."""
        guard = make_guard(store, MODE_UNRESTRICTED)
        sent = exec_transaction_calldata(SAFE, data=APPROVE_HASH_CALL)
        assert self._refusal(guard, SAFE, sent) == texts.GUARD_NO_SELF_CALL

    def test_the_case_of_an_address_selector_or_prefix_changes_no_answer(
        self, store: SettingsStore
    ) -> None:
        """Upper-case hex and `0X` are the same bytes, so they get the same refusal."""
        store.save(Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={})))
        lettered = "0x" + "Fe" * 20
        config = AppConfig(
            chains={"testchain": ChainConfig(rpc_url="", safe_address=lettered)},
            store_path=Path("/nonexistent"),
        )
        guard = Guard(store, config, agent_signer=AGENT)
        batch = batch_calldata((lettered, wrapped_safe_call()))
        for to, data, expected in (
            (lettered, APPROVE_HASH_CALL, texts.GUARD_NO_APPROVE_HASH),
            (MULTICALL3, batch, texts.GUARD_NO_WRAPPED_SAFE_CALL),
        ):
            shouted = "0x" + to[2:].upper()
            calldata = "0X" + data.hex().upper()
            assert self._refusal(guard, shouted, calldata, "TestChain") == expected

    def test_unrestricted_still_signs_everything_else(
        self, store: SettingsStore
    ) -> None:
        """The floor narrows unrestricted mode; it does not replace it."""
        guard = make_guard(store, MODE_UNRESTRICTED)
        # an arbitrary EOA call to an address no whitelist ever saw
        guard.check_transaction(
            "testchain",
            WHITELISTED,
            10**18,
            "0xdeadbeef",
            extra_rules=True,
            via_safe=True,
        )
        # and the safe calling a non-whitelisted address
        guard.check_transaction(
            "testchain",
            SAFE,
            0,
            exec_transaction_calldata(OTHER, value=10**18),
            extra_rules=True,
            via_safe=True,
        )

    def test_the_floor_passes_a_plain_exec_transaction_to_any_target(
        self, store: SettingsStore
    ) -> None:
        """Widening the floor to every execTransaction must not over-block.

        An execTransaction to some third-party address — a CALL whose inner
        target is not that address — is a legitimate unrestricted-mode action.
        The floor only refuses delegatecall and self-calls; this must still pass,
        or a later tightening could silently break every safe-to-safe call.
        """
        guard = make_guard(store, MODE_UNRESTRICTED)
        third_party = "0x" + "99" * 20
        legit = exec_transaction_calldata(WHITELISTED, value=10**18)  # inner != outer
        guard.check_transaction(
            "testchain", third_party, 0, legit, extra_rules=True, via_safe=True
        )

    def test_restricted_allows_whitelisted_call(self, store: SettingsStore) -> None:
        """Allow an execTransaction CALL to a whitelisted address."""
        guard = make_guard(
            store, MODE_RESTRICTED, {"testchain": (WHITELISTED.lower(),)}
        )
        calldata = exec_transaction_calldata(WHITELISTED, value=10**18, data=b"\x01")
        guard.check_transaction(
            "testchain", SAFE, 0, calldata, extra_rules=True, via_safe=True
        )

    @pytest.mark.parametrize(
        ("calldata", "message"),
        [
            (exec_transaction_calldata(OTHER), "do not allow the safe to call"),
            (
                # refused by the floor now, not by the mode
                exec_transaction_calldata(WHITELISTED, operation=1),
                "may not delegatecall",
            ),
            ("0x" + EXEC_TRANSACTION_SELECTOR + "ff", "could not decode"),
        ],
    )
    def test_restricted_denials(
        self, store: SettingsStore, calldata: str, message: str
    ) -> None:
        """Delegatecall, unknown targets/selectors and garbage are denied."""
        guard = make_guard(
            store, MODE_RESTRICTED, {"testchain": (WHITELISTED.lower(),)}
        )
        with pytest.raises(GuardError, match=message):
            guard.check_transaction(
                "testchain", SAFE, 0, calldata, extra_rules=True, via_safe=True
            )

    def test_restricted_accepts_uppercase_calldata(self, store: SettingsStore) -> None:
        """Hex case must not matter to the gate."""
        guard = make_guard(
            store, MODE_RESTRICTED, {"testchain": (WHITELISTED.lower(),)}
        )
        calldata = exec_transaction_calldata(WHITELISTED)
        guard.check_transaction(
            "testchain",
            SAFE,
            0,
            "0x" + calldata.removeprefix("0x").upper(),
            extra_rules=True,
            via_safe=True,
        )

    def test_restricted_allows_token_approve_to_tracker(
        self, store: SettingsStore, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A payment token may be approved, but only for its mech tracker."""
        monkeypatch.setattr(
            "connect.guard.token_approve_targets",
            lambda chain: {PAYMENT_TOKEN.lower(): TRACKER.lower()},
        )
        guard = make_guard(
            store, MODE_RESTRICTED, {"testchain": (WHITELISTED.lower(),)}
        )
        calldata = exec_transaction_calldata(PAYMENT_TOKEN, data=approve_data(TRACKER))
        guard.check_transaction(
            "testchain", SAFE, 0, calldata, extra_rules=True, via_safe=True
        )

    @pytest.mark.parametrize(
        "data",
        [
            approve_data(OTHER),  # approve, but to a spender that is not the tracker
            bytes.fromhex("a9059cbb") + b"\x00" * 64,  # transfer, not approve
        ],
    )
    def test_restricted_denies_non_tracker_token_calls(
        self, store: SettingsStore, monkeypatch: pytest.MonkeyPatch, data: bytes
    ) -> None:
        """On a payment token, only approve(spender=tracker) is allowed."""
        monkeypatch.setattr(
            "connect.guard.token_approve_targets",
            lambda chain: {PAYMENT_TOKEN.lower(): TRACKER.lower()},
        )
        guard = make_guard(
            store, MODE_RESTRICTED, {"testchain": (WHITELISTED.lower(),)}
        )
        calldata = exec_transaction_calldata(PAYMENT_TOKEN, data=data)
        with pytest.raises(GuardError, match="payment token"):
            guard.check_transaction(
                "testchain", SAFE, 0, calldata, extra_rules=True, via_safe=True
            )

    def test_restricted_token_rule_does_not_leak_to_other_targets(
        self, store: SettingsStore, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An address absent from the token map still goes through the whitelist."""
        monkeypatch.setattr(
            "connect.guard.token_approve_targets",
            lambda chain: {PAYMENT_TOKEN.lower(): TRACKER.lower()},
        )
        guard = make_guard(
            store, MODE_RESTRICTED, {"testchain": (WHITELISTED.lower(),)}
        )
        # OTHER is not the payment token, so its approve is judged by the
        # whitelist (which does not contain OTHER), not the token rule
        calldata = exec_transaction_calldata(OTHER, data=approve_data(TRACKER))
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", SAFE, 0, calldata, extra_rules=True, via_safe=True
            )

    def test_asking_never_spends_a_single_use_allowance(
        self, store: SettingsStore
    ) -> None:
        """A question asked at the wrong instant must not break the real send.

        The allowance is armed for one payment moments before it goes; spending
        it here would make the check cause the failure it exists to predict.
        """
        guard = make_guard(store, MODE_RESTRICTED)
        deposit = exec_transaction_calldata(TRACKER, value=50)
        guard.allow_safe_deposit_once(
            chain="testchain", tracker=TRACKER, amount_cap=100, is_token=False
        )
        guard.check_transaction(
            "testchain",
            SAFE,
            0,
            deposit,
            consume=False,
            extra_rules=True,
            via_safe=True,
        )
        guard.check_transaction(
            "testchain",
            SAFE,
            0,
            deposit,
            consume=False,
            extra_rules=True,
            via_safe=True,
        )
        # still there for the send that armed it, and still single-use
        guard.check_transaction(
            "testchain", SAFE, 0, deposit, extra_rules=True, via_safe=True
        )
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", SAFE, 0, deposit, extra_rules=True, via_safe=True
            )


class TestSignerGuardIntegration:
    """The guard wired into the signing choke point."""

    @pytest.fixture(name="restricted_signer")
    def restricted_signer_fixture(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        fake_w3: FakeW3,
        settings_store: SettingsStore,
    ) -> Signer:
        """Return a signer whose guard enforces restricted mode."""
        settings_store.save(
            Settings(protected=Protected(mode=MODE_RESTRICTED, whitelist={}))
        )
        signer = Signer(
            account=account,
            config=app_config,
            activity=activity,
            guard=Guard(settings_store, app_config, agent_signer=account.address),
        )
        signer._chains._states["testchain"] = (  # pylint: disable=protected-access
            _ChainState(w3=t.cast(Web3, fake_w3), lock=threading.Lock(), chain_id=31337)
        )
        return signer

    def test_dry_run_gives_the_reason_the_send_would_have_given(
        self, restricted_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """The point is that asking and doing answer the same question.

        A dry run that reasoned about the inner call on its own would be a
        different check: the guardrail's rules are about the composed
        execTransaction, so the two must be built the same way.
        """
        reason = restricted_signer.refusal_reason(
            "testchain", OTHER, value=5, intent=pay(OTHER, 5)
        )
        assert reason is not None
        with pytest.raises(SignerError) as raised:
            restricted_signer.send_via_safe(
                "testchain", OTHER, value=5, intent=pay(OTHER, 5)
            )
        assert str(raised.value) == reason
        assert not fake_w3.eth.sent

    def test_dry_run_agrees_with_the_send_on_a_floor_rule(
        self, test_signer: Signer, guard: Guard
    ) -> None:
        """The floor holds in every mode, so the dry run must consult it too.

        A dry run that only asked about the operator's settings would answer
        "allowed" here — the default mode is unrestricted — for a call the
        send refuses outright.
        """
        test_signer.set_guard(guard)
        reason = test_signer.refusal_reason("testchain", SAFE)
        assert reason is not None
        assert "may not call itself" in reason
        with pytest.raises(SignerError) as raised:
            test_signer.send_via_safe("testchain", SAFE)
        assert str(raised.value) == reason

    def test_dry_run_asks_about_the_value_and_data_it_was_given(
        self, restricted_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """The verdict has to depend on the whole call, not just its target.

        A dry run that dropped `value` or `data` on the way into the wrapper
        would answer about a bare transfer to the same address — allowed here,
        where the call actually asked about is not.
        """
        guard = restricted_signer._guard  # pylint: disable=protected-access
        assert guard is not None
        guard.allow_safe_deposit_once(
            chain="testchain", tracker=TRACKER, amount_cap=100, is_token=False
        )
        over_cap = restricted_signer.refusal_reason(
            "testchain", TRACKER, value=101, intent=pay(TRACKER, 101)
        )
        assert over_cap is not None
        assert "do not allow the safe to call" in over_cap
        wrong_shape = restricted_signer.refusal_reason(
            "testchain", TRACKER, value=50, intent=pay(TRACKER, 50), data="0x0102"
        )
        assert wrong_shape is not None
        assert (
            restricted_signer.refusal_reason(
                "testchain", TRACKER, value=50, intent=pay(TRACKER, 50)
            )
            is None
        )
        # every one of those asked the guardrail, and none of them spent the
        # allowance the mech flow armed for the send it is about to make
        restricted_signer.send_via_safe(
            "testchain", TRACKER, value=50, intent=pay(TRACKER, 50)
        )
        assert len(fake_w3.eth.sent) == 1

    def test_dry_run_records_a_check_and_never_a_block(
        self, store_path: Path, restricted_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """Asking and being stopped are different events in the audit trail.

        Probing is how a compromised session finds what it can get away with,
        so it must leave a trace — but not one that reads as a request the
        guardrail actually stopped.
        """
        restricted_signer.refusal_reason(
            "testchain", OTHER, value=5, intent=pay(OTHER, 5)
        )
        restricted_signer.refusal_reason("testchain", OTHER)
        kinds = audit_kinds(store_path)
        assert kinds == ["checked", "checked"]
        assert not fake_w3.eth.sent
        entry = audit_entries(store_path)[0]
        assert entry["allowed"] is False
        assert "guardrail settings" in entry["reason"]

    def test_a_check_records_what_was_probed_not_only_the_wrapper(
        self, store_path: Path, test_signer: Signer
    ) -> None:
        """An allowed probe must not be forensically blank."""
        assert (
            test_signer.refusal_reason(
                "testchain", OTHER, value=50, intent=pay(OTHER, 50)
            )
            is None
        )
        entry = audit_entries(store_path)[0]
        assert entry["to"] == SAFE
        assert entry["value"] == "0"
        assert entry["probed_target"] == OTHER
        assert entry["probed_value"] == "50"
        assert entry["via_safe"] is True

    def test_a_dry_run_refuses_malformed_calldata_on_the_eoa_path(
        self, store_path: Path, restricted_signer: Signer
    ) -> None:
        """The EOA path has no composition to catch this, so the check does."""
        reason = restricted_signer.refusal_reason(
            "testchain", OTHER, data="0xZZ", via_safe=False
        )
        assert reason is not None
        assert "calldata" in reason
        assert audit_entries(store_path)[0]["allowed"] is False

    def test_dry_run_answers_for_the_eoa_path_too(
        self, restricted_signer: Signer
    ) -> None:
        """via_safe=False asks about send_transaction's call, not the safe's."""
        reason = restricted_signer.refusal_reason(
            "testchain", OTHER, value=1, intent=pay(OTHER, 1), via_safe=False
        )
        assert reason is not None
        with pytest.raises(SignerError) as raised:
            restricted_signer.send("testchain", OTHER, value=1, intent=pay(OTHER, 1))
        assert str(raised.value) == reason

    def test_dry_run_refuses_a_negative_value_the_send_would_reject(
        self, test_signer: Signer, guard: Guard
    ) -> None:
        """The guardrail never sees this one, and "allowed" would be a lie."""
        test_signer.set_guard(guard)
        reason = test_signer.refusal_reason(
            "testchain", OTHER, value=-1, via_safe=False
        )
        assert reason is not None
        assert "non-negative" in reason

    def test_dry_run_names_a_chain_with_no_safe(
        self, app_config: AppConfig, test_signer: Signer
    ) -> None:
        """The safe path is unusable there, and saying so beats a guard answer."""
        app_config.chains["nosafe"] = ChainConfig(rpc_url="http://127.0.0.1:9")
        reason = test_signer.refusal_reason("nosafe", OTHER)
        assert reason is not None
        with pytest.raises(SignerError) as raised:
            test_signer.send_via_safe("nosafe", OTHER)
        assert str(raised.value) == reason

    def test_dry_run_reports_a_call_it_cannot_compose(
        self, test_signer: Signer
    ) -> None:
        """A malformed target fails composition, exactly as the send would."""
        reason = test_signer.refusal_reason("testchain", "not-an-address")
        assert reason is not None
        with pytest.raises(SignerError) as raised:
            test_signer.send_via_safe("testchain", "not-an-address")
        assert str(raised.value) == reason

    def test_dry_run_reports_an_unknown_chain_rather_than_raising(
        self, test_signer: Signer
    ) -> None:
        """Every "no" this answers has one shape; a typo'd chain is the likeliest."""
        reason = test_signer.refusal_reason("nosuchchain", OTHER)
        assert reason is not None
        assert "unknown chain" in reason

    def test_dry_run_passes_what_the_send_then_sends(
        self,
        store_path: Path,
        test_signer: Signer,
        guard: Guard,
        fake_w3: FakeW3,
    ) -> None:
        """A consulted guardrail that says yes reports nothing, then it goes."""
        test_signer.set_guard(guard)
        assert (
            test_signer.refusal_reason(
                "testchain", OTHER, value=1, intent=pay(OTHER, 1)
            )
            is None
        )
        assert not fake_w3.eth.sent
        assert audit_kinds(store_path) == ["checked"]
        test_signer.send_via_safe("testchain", OTHER, value=1, intent=pay(OTHER, 1))
        assert len(fake_w3.eth.sent) == 1

    def test_dry_run_without_a_guard_allows_and_says_so(
        self,
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        caplog: pytest.LogCaptureFixture,
        fake_w3: FakeW3,
    ) -> None:
        """A choke point with no gate attached is worth a line in the log."""
        signer = Signer(account=account, config=app_config, activity=activity)
        signer._chains._states["testchain"] = (  # pylint: disable=protected-access
            _ChainState(w3=t.cast(Web3, fake_w3), lock=threading.Lock(), chain_id=1)
        )
        with caplog.at_level(logging.ERROR, logger="agent"):
            assert (
                signer.refusal_reason("testchain", OTHER, value=1, intent=pay(OTHER, 1))
                is None
            )
        assert "no guardrail attached" in caplog.text

    def test_blocked_send_is_audited(
        self,
        store_path: Path,
        restricted_signer: Signer,
        activity: ActivityLog,
        fake_w3: FakeW3,
    ) -> None:
        """A denied send raises SignerError, records 'blocked', broadcasts nothing."""
        with pytest.raises(SignerError, match="do not allow the safe to call"):
            restricted_signer.send("testchain", OTHER, value=1, intent=pay(OTHER, 1))
        assert "blocked" in audit_kinds(store_path)
        assert not fake_w3.eth.sent

    def test_the_server_composes_what_the_agent_no_longer_has_to(  # pylint: disable=too-many-arguments
        self,
        restricted_signer: Signer,
        fake_w3: FakeW3,
        settings_store: SettingsStore,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """send_via_safe wraps the inner call, and the wrapper passes the gate.

        The agent names only the call it wants the safe to make. What reaches
        the chain is an execTransaction to the safe carrying it — composed
        here, and judged by the same guard as if the agent had hand-rolled it.
        """
        settings_store.save(
            Settings(
                protected=Protected(
                    mode=MODE_RESTRICTED,
                    whitelist={"testchain": (WHITELISTED.lower(),)},
                )
            )
        )
        sent: dict = {}
        original = restricted_signer._send_guarded  # pylint: disable=protected-access
        monkeypatch.setattr(
            restricted_signer,
            "_send_guarded",
            lambda chain, to, **kw: (
                sent.update({"chain": chain, "to": to, **kw}),
                original(chain, to, **kw),
            )[1],
        )
        tx_hash = restricted_signer.send_via_safe(
            "testchain",
            WHITELISTED,
            value=10**18,
            intent=pay(WHITELISTED, 10**18),
            data="0xabcd",
        )

        assert tx_hash.startswith("0x")
        assert fake_w3.eth.sent  # it really was broadcast
        assert sent["to"].lower() == SAFE.lower()  # the outer call goes to the safe
        assert sent["value"] == 0  # ...carrying nothing: the safe pays
        # and the inner call is the one the agent actually asked for
        calldata = sent["data"].removeprefix("0x")
        assert calldata.startswith(EXEC_TRANSACTION_SELECTOR)
        inner = abi_decode(EXEC_TRANSACTION_TYPES, bytes.fromhex(calldata[8:]))
        assert inner[0].lower() == WHITELISTED.lower()  # to
        assert inner[1] == 10**18  # value, out of the safe
        assert inner[2] == b"\xab\xcd"  # data
        assert inner[3] == 0  # a CALL, never a delegatecall

    def test_the_composer_is_not_a_way_around_the_gate(
        self, restricted_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """A composed call to a non-whitelisted address is refused like any other.

        The composer is a caller of the gate, not a second gate. If it could
        reach targets the whitelist never saw, it would be the bypass this
        design exists to not have.
        """
        with pytest.raises(SignerError, match="do not allow the safe to call"):
            restricted_signer.send_via_safe(
                "testchain", OTHER, value=1, intent=pay(OTHER, 1)
            )
        assert not fake_w3.eth.sent

    def test_the_composer_cannot_open_the_safe_to_itself(
        self, restricted_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """The floor holds even though the server wrote the calldata.

        `to` is still the agent's to choose, so it can name the safe — and
        enableModule would outlive the guardrail. The floor is in the gate for
        exactly this reason, not in the composer.
        """
        with pytest.raises(SignerError, match="may not call itself"):
            restricted_signer.send_via_safe("testchain", SAFE, data="0x610b5925")
        assert not fake_w3.eth.sent

    def test_send_via_safe_needs_a_safe(
        self,
        account: LocalAccount,
        activity: ActivityLog,
        store_path: Path,
        settings_store: SettingsStore,
    ) -> None:
        """A chain with no service safe has nothing to spend from."""
        config = AppConfig(
            chains={"safeless": ChainConfig(rpc_url="http://127.0.0.1:9")},
            store_path=store_path,
        )
        signer = Signer(
            account=account,
            config=config,
            activity=activity,
            guard=Guard(settings_store, config, agent_signer=account.address),
        )
        with pytest.raises(SignerError, match="no service safe is configured"):
            signer.send_via_safe("safeless", WHITELISTED, value=1)

    def test_a_malformed_inner_call_is_a_clean_error_not_a_crash(
        self, restricted_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """Bad compose input fails as a SignerError (a 400), not an eth_abi 500.

        The calldata is composed before the send, outside send()'s error
        handling, so the compose has to map its own input errors — a malformed
        target or an oversized value — the way the EOA path already does.
        """
        with pytest.raises(SignerError, match="cannot compose"):
            restricted_signer.send_via_safe("testchain", "0x1234", value=1)
        with pytest.raises(SignerError, match="cannot compose"):
            restricted_signer.send_via_safe(
                "testchain", WHITELISTED, value=2**256, intent=pay(WHITELISTED, 2**256)
            )
        assert not fake_w3.eth.sent

    def test_the_safe_path_has_its_own_idempotency_namespace(
        self,
        restricted_signer: Signer,
        settings_store: SettingsStore,
        fake_w3: FakeW3,
    ) -> None:
        """One request_id on the EOA path and the safe path is two actions.

        The two endpoints share a body model, so a client generating one id per
        logical action could reuse it across them; the shared cache must not
        then hand back the first path's tx_hash for the other's call.
        """
        settings_store.save(
            Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={}))
        )
        eoa = restricted_signer.send(
            "testchain",
            WHITELISTED,
            value=1,
            intent=pay(WHITELISTED, 1),
            request_id="dup",
        )
        via_safe = restricted_signer.send_via_safe(
            "testchain",
            WHITELISTED,
            value=1,
            intent=pay(WHITELISTED, 1),
            request_id="dup",
        )
        assert eoa != via_safe
        assert len(fake_w3.eth.sent) == 2  # no cross-path collision
        # ...but a real retry on the safe path with the same id is still deduped
        again = restricted_signer.send_via_safe(
            "testchain",
            WHITELISTED,
            value=1,
            intent=pay(WHITELISTED, 1),
            request_id="dup",
        )
        assert again == via_safe
        assert len(fake_w3.eth.sent) == 2

    def test_blocked_sign_digest_is_audited(
        self, store_path: Path, restricted_signer: Signer, activity: ActivityLog
    ) -> None:
        """A denied digest signing raises SignerError and records 'blocked'."""
        with pytest.raises(SignerError, match="digest signing is disabled"):
            restricted_signer.sign_digest(b"\x11" * 32)
        assert any(
            e["kind"] == "blocked" and e.get("action") == "sign_digest"
            for e in audit_entries(store_path)
        )

    def test_completed_request_id_replays_across_tightening(
        self,
        restricted_signer: Signer,
        settings_store: SettingsStore,
        fake_w3: FakeW3,
    ) -> None:
        """A completed send answers its request_id even after the mode flips.

        The transaction already happened; replaying its hash signs nothing
        new. A *fresh* request_id still hits the tightened gate.
        """
        settings_store.save(
            Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={}))
        )
        tx_hash = restricted_signer.send(
            "testchain", OTHER, value=1, intent=pay(OTHER, 1), request_id="r1"
        )
        settings_store.save(
            Settings(protected=Protected(mode=MODE_RESTRICTED, whitelist={}))
        )
        assert (
            restricted_signer.send(
                "testchain", OTHER, value=1, intent=pay(OTHER, 1), request_id="r1"
            )
            == tx_hash
        )
        assert len(fake_w3.eth.sent) == 1  # no second broadcast
        with pytest.raises(SignerError, match="do not allow the safe to call"):
            restricted_signer.send(
                "testchain", OTHER, value=1, intent=pay(OTHER, 1), request_id="r2"
            )


def _view_bytes(value: bytes | str) -> bytes:
    """Read a contract view argument: bytes, or the 0x hex mech-client passes."""
    return bytes.fromhex(value[2:]) if isinstance(value, str) else bytes(value)


class FakeMarketplaceContract:
    """Marketplace contract stand-in: domain reads and an honest getRequestId.

    `request_id_override` simulates a lying RPC: the id mech-client asks to
    sign then differs from the one the server derived, which must be refused.
    """

    def __init__(self) -> None:
        """Initialize with fixed domain state."""
        self.address = Web3.to_checksum_address("0x" + "77" * 20)
        self.domain_separator = b"\x58" * 32
        self.nonce = 5
        self.request_id_override: bytes | None = None
        self.recorded: set[bytes] = set()  # request ids the marketplace settled
        self.chain_id = 31337
        # the latest block, which an explicit request's deadline is counted from
        self.w3 = SimpleNamespace(
            eth=SimpleNamespace(get_block=lambda block: {"timestamp": 1_800_000_000})
        )
        self.records_unreadable = False
        self.functions = SimpleNamespace(
            mapRequestIdInfos=lambda request_id: SimpleNamespace(
                call=lambda: self._request_info(request_id)
            ),
            domainSeparator=lambda: SimpleNamespace(call=lambda: self.domain_separator),
            mapNonces=lambda address: SimpleNamespace(call=lambda: self.nonce),
            getRequestId=lambda *args: SimpleNamespace(
                call=lambda: self._request_id(*args)
            ),
            getRequestIdWithNonce=lambda *args: SimpleNamespace(
                call=lambda: self._explicit_request_id(*args)
            ),
        )

    def _request_info(self, request_id: bytes) -> tuple:
        """mapRequestIdInfos: a settled request names its priority mech."""
        if self.records_unreadable:
            raise ConnectionError("rpc down")
        priority = OTHER if bytes(request_id) in self.recorded else "0x" + "00" * 20
        return (priority, OTHER, SAFE, 300, 10**16, b"\x11" * 32)

    def _explicit_request_id(  # pylint: disable=too-many-arguments
        self,
        mech: str,
        requester: str,
        data: bytes,
        rate: int,
        payment_type: bytes | str,
        nonce: int,
        deadline: int,
    ) -> bytes:
        """getRequestIdWithNonce: the explicit-nonce path's EIP-712 id."""
        return explicit_request_digest(
            chain_id=self.chain_id,
            marketplace=self.address,
            mech=mech,
            requester=requester,
            data=_view_bytes(data),
            delivery_rate=rate,
            payment_type=_view_bytes(payment_type),
            nonce=nonce,
            deadline=deadline,
        )

    def _request_id(
        self,
        mech: str,
        requester: str,
        data: bytes,
        rate: int,
        payment_type: bytes,
        nonce: int,
    ) -> bytes:
        """Answer as the deployed contract would — or lie, if told to."""
        if self.request_id_override is not None:
            return self.request_id_override
        return request_digest(
            domain_separator=self.domain_separator,
            marketplace=self.address,
            mech=mech,
            requester=requester,
            data=_view_bytes(data),
            delivery_rate=rate,
            payment_type=_view_bytes(payment_type),
            nonce=nonce,
        )


# the real NATIVE payment-type id (keccak256-derived), as PaymentType.value
NATIVE_PAYMENT_TYPE = "ba699a34be8fe0e7725e93dcbce1701b0211a8ca61330aaeb8a05bf2ec7abed1"


def metadata_read(document: t.Any, service_id: int | None = None) -> MetadataRead:
    """Answer ToolManager.read_tools_metadata: the document, or an unreadable one."""
    if isinstance(document, dict):
        return MetadataRead.ok(document, service_id)
    return MetadataRead.failed("TimeoutError", service_id)


def request_plan(priced: PricedMech, **overrides: t.Any) -> RequestPlan:
    """Build the settled request plan a send's deposits are armed from."""
    fields: dict = {
        "chain": "testchain",
        "service": None,
        "priced": priced,
        "extra_attributes": None,
        "offchain": True,
        "auto_deposit": True,
        "tool": "tool",
        "max_payment": 6,
        "terms": {},
        "armed": [],
        "top_up_budget": None,
        "prefunded": Prefunded(),
    }
    return RequestPlan(**{**fields, **overrides})


class _CappedBudget:
    """A token's mech session budget, as `GrantStore` holds one: a cap drawn down."""

    def __init__(self, left: int) -> None:
        """Start with `left` to draw."""
        self.left = left
        self.drawn: list[int] = []

    def draw(self, amount: int) -> str | None:
        """Draw `amount`, or refuse it past what is left."""
        if amount > self.left:
            return f"rule 'token-mech-session-cap': {self.left} left"
        self.left -= amount
        self.drawn.append(amount)
        return None

    def session(self, *, draws_prices: bool = True) -> SessionBudget:
        """Return it as a request's top-up budget, saying what it has left."""
        return SessionBudget(self.draw, lambda: self.left, draws_prices=draws_prices)


# a mech's on-chain price, and the tool a manifest prices
ON_CHAIN_RATE = 10**16
PRICED_TOOL = "tool"
# off-chain mech-client signs twice the advertised cost (half MAX_DERIVED_CAP_FACTOR
# of it is the limit it signs without an explicit max_cost)
SIGNED_CAP = 2 * ON_CHAIN_RATE
# B27: one prepaid deposit puts in a tenth of a whole unit of the payment
# asset, or one call's price when that is more. Exact integers, as the scope
# asks; `test_a_prepaid_deposit_is_a_tenth_of_the_payment_asset` ties them to
# the table the server reads
NATIVE_PREPAID = 10**17
USDC_PREPAID = 10**5
# a mech priced above the native default max_payment, and that default
DEARER_PRICE = 10**18
DEFAULT_CAP = 10**17


def priced_manifest(expected_cost: dict | None) -> dict:
    """Build a reachable mech's manifest that prices PRICED_TOOL at `expected_cost`."""
    manifest: dict = {"tools": [PRICED_TOOL], "url": "https://mech.example/offchain"}
    if expected_cost is not None:
        manifest["toolMetadata"] = {PRICED_TOOL: {"expectedCost": expected_cost}}
    return manifest


# a failed run's error as the mech reports it, and the cap it is charged
FAILED_RUN_ERROR = "InvalidRequestError: Model not-a-real-model is not supported."
RATE_CAP = 20000


async def _silent_watch(*_: object) -> dict:
    """Answer a delivery watch with nothing delivered yet."""
    return {}


async def _failed_later(*_: object) -> dict:
    """Answer a delivery watch with a run the mech failed and charged for."""
    return {
        "ab": DeliveryResult(
            "ab",
            {"status": "failed", "error": FAILED_RUN_ERROR},
            None,
            actual_delivery_rate=RATE_CAP,
            failure=RunFailure(error=FAILED_RUN_ERROR, fault=FAULT_MECH),
        )
    }


class UnreachableWatcher:
    """The off-chain delivery watcher the fakes stand behind: it reaches no mech."""

    def __init__(self, *_: t.Any, **__: t.Any) -> None:
        """Take the watcher's arguments; nothing is polled."""

    async def watch(self, *_: t.Any, **__: t.Any) -> dict:
        """Fail as an endpoint that cannot be reached does."""
        raise ConnectionError("no mech endpoint is reachable in this test")


def native_mech_info(rate: int) -> tuple:
    """Canned (payment_type, service_id, rate) for a native-payment mech."""
    return (PaymentType(NATIVE_PAYMENT_TYPE), 42, rate)


class FakeMarketplaceService:
    """Captures send_request kwargs and serves canned mech info."""

    # mech-client's own cap derivation: it reads only its arguments
    _resolve_signed_rate = MarketplaceService._resolve_signed_rate

    def __init__(self) -> None:
        """Initialize."""
        self.calls: list[dict] = []
        self.priced_out: list[dict] = []  # refused by max_price, before any work
        # the healthy case: the mech answered before the wait ran out, so
        # nothing is left pending (tests for the timeout path drop the
        # delivery_results entry to leave that id unanswered)
        self.result: dict = {
            "tx_hash": "0x" + "11" * 32,
            "request_ids": ["ab"],
            "deliveries": {
                "ab": DeliveryResult(request_id="ab", data={"answer": "42"}, url=None)
            },
        }
        self.raises: Exception | None = None
        # raised once the request is signed: the POST may have reached the mech
        self.raises_after_signing: Exception | None = None
        # raised after the pre-sign hook armed the id, before it is signed
        self.raises_before_signing: Exception | None = None
        # the shortfall the mech answers the POST with (HTTP 402): deposited
        # into TRACKER through the signer, as the auto-deposit sends it
        self.top_up: int | None = None
        self.top_up_receipt_lost = False  # the 402 top-up's receipt never comes
        self.info = native_mech_info(10**16)
        # A mech that publishes both a tool list and an off-chain endpoint —
        # the rare healthy case; tests that need a blocker override `metadata`.
        self.metadata: dict | None = {
            "tools": ["prediction-online"],
            "url": "https://mech.example/offchain",
        }
        # What mech-client's ToolManager.terms_report answers, and every call
        # it gets, so tests can tell which mech and document were passed.
        self.terms: dict = {"valory_operated": False}
        self.terms_calls: list[tuple] = []
        # What ToolManager.mech_report_or_terms adds over the terms, and every
        # call it gets. A `report_fallback` stands in for its fallback to the
        # terms alone, with that note, when the record cannot be read.
        self.report: dict = {
            "delivery": {"received_requests": 120},
            "payment": {"type": "native"},
        }
        self.report_fallback: str | None = None
        self.report_calls: list[tuple] = []
        self.tool_manager = SimpleNamespace(
            read_tools_metadata=lambda service_id: metadata_read(
                self.metadata, service_id
            ),
            terms_report=self._terms_report,
            mech_report_or_terms=self._mech_report_or_terms,
        )
        self.contract = FakeMarketplaceContract()
        self.signer: t.Any = None  # the MechSigner mech-client would sign with
        self.safe_address: str | None = None  # agent-mode requester of record
        self.rpc_url: str | None = None  # the rpc_url it was built with
        # what the deposit path is built from, as BaseTransactionService holds it
        self.chain_config: str | None = None
        self.agent_mode = True
        self.ethereum_client: t.Any = None
        # the prepaid balance the flow reads and deposits into
        self.prepaid = FakeDepositService()
        # mirrors BaseTransactionService.mech_config, whose chain id the flow
        # threads into sign_safe_message
        self.mech_config = SimpleNamespace(
            ledger_config=SimpleNamespace(chain_id=31337)
        )

    def _reported(self, mech_address: str) -> dict:
        """Return the canned terms, under the mech and chain id they are for."""
        chain_id = self.mech_config.ledger_config.chain_id
        return {"mech": mech_address, "chain_id": chain_id, **self.terms}

    def _terms_report(self, mech_address: str, metadata: t.Any) -> dict:
        """Record the call and return the canned terms report."""
        self.terms_calls.append((mech_address, metadata))
        return self._reported(mech_address)

    def _mech_report_or_terms(self, mech_address: str, metadata: t.Any) -> dict:
        """Record the call; return the canned report, or the terms and a note."""
        self.report_calls.append((mech_address, metadata))
        if self.report_fallback is not None:
            return {**self._reported(mech_address), "report_note": self.report_fallback}
        return {**self._reported(mech_address), **self.report}

    def mech_info(self, mech: str) -> MechInfo:
        """Return the canned (payment_type, service_id, max_delivery_rate)."""
        payment_type, service_id, rate = self.info
        return MechInfo(mech, service_id, payment_type, rate)

    def marketplace_contract(self) -> FakeMarketplaceContract:
        """Return the contract stand-in."""
        return self.contract

    async def send_request(self, **kwargs: object) -> dict:
        """Record the call; for off-chain, walk mech-client's signing sequence.

        The sequence mirrors _send_offchain_request in the pinned mech-client:
        metadata CID from fetch_ipfs_hash with the caller's extra_attributes
        (whose pinned salt is what makes it deterministic), then the
        contract's request id bound to the safe (the agent-mode requester of
        record since 0.21.3), then an ERC-1271 SafeMessage signature over it
        via sign_safe_message. That order is what the digest-allowance tests
        exercise end to end.
        """
        self.calls.append(kwargs)
        hook = kwargs.get("on_request_id")
        if isinstance(hook, PreSignHook):
            hook.mark_received()  # on entry, as mech-client marks it
        # the mech's own answer to a POST comes after signing, as it does live
        answered = isinstance(
            self.raises, (OffchainRequestRejected, OffchainTopUpFailed)
        )
        if self.raises is not None and not (answered and kwargs.get("use_offchain")):
            raise self.raises
        max_price = kwargs.get("max_price")
        if isinstance(max_price, int) and self.info[2] > max_price:
            # mech-client's cap: refused before any deposit, signature or POST
            self.calls.pop()
            self.priced_out.append(kwargs)
            raise MechPriceExceeded(
                "over the cap", price=self.info[2], max_price=max_price
            )
        if kwargs.get("use_offchain") and self.signer is not None:
            prompts = t.cast(tuple, kwargs["prompts"])
            tools = t.cast(tuple, kwargs["tools"])
            extra = t.cast(dict, kwargs.get("extra_attributes") or {})
            data_hash, _, _ = ipfs_metadata.fetch_ipfs_hash(prompts[0], tools[0], extra)
            # mech-client#272: the caller's nonce, else mapNonces as before
            nonces = t.cast(list, kwargs.get("nonces") or [self.contract.nonce])
            request_id = self.contract.functions.getRequestId(
                kwargs["priority_mech"],
                self.safe_address,
                bytes.fromhex(data_hash.removeprefix("0x")),
                self.info[2],
                bytes.fromhex(self.info[0].value),
                nonces[0],
            ).call()
            local = request_digest(
                domain_separator=self.contract.domain_separator,
                marketplace=self.contract.address,
                mech=t.cast(str, kwargs["priority_mech"]),
                requester=t.cast(str, self.safe_address),
                data=bytes.fromhex(data_hash.removeprefix("0x")),
                delivery_rate=self.info[2],
                payment_type=bytes.fromhex(self.info[0].value),
                nonce=nonces[0],
            )
            if bytes(request_id) != local:  # mech-client's own check, pre-hook
                raise RequestIdMismatch(
                    "mismatch",
                    expected=local.hex(),
                    reported=bytes(request_id).hex(),
                    nonce=nonces[0],
                )
            if callable(hook):
                hook(local, nonces[0])  # just before signing, as #274 does
            if self.raises_before_signing is not None:
                raise self.raises_before_signing
            self.signer.sign_safe_message(
                self.safe_address,
                self.mech_config.ledger_config.chain_id,
                local,
            )
            if isinstance(hook, PreSignHook):
                hook.mark_posting()  # signed: the POST is next
            if answered:
                raise t.cast(Exception, self.raises)
            if self.top_up is not None and kwargs.get("auto_deposit"):
                deposit = exec_transaction_calldata(TRACKER, value=self.top_up)
                try:
                    tx_hash = self.signer.send_transaction(
                        {"to": self.safe_address, "data": deposit}
                    )
                except SignerError as e:
                    raise _executor_wrapped(e) from e
                if self.top_up_receipt_lost:  # wait_for_receipt's own words
                    raise TimeoutError(
                        f"Timeout (60.0s) exceeded while waiting for transaction "
                        f"receipt via HTTP RPC. Transaction hash: {tx_hash}."
                    )
            if self.raises_after_signing is not None:
                raise self.raises_after_signing
        return self.result


def _executor_wrapped(failure: Exception) -> Exception:
    """Wrap a signer failure as mech-client's agent-mode executor does."""
    try:
        raise failure
    except Exception as e:  # pylint: disable=broad-exception-caught
        wrapped = Exception(f"Failed to execute Safe transfer transaction: {e}")
        wrapped.__cause__ = e
        return wrapped


class FakeCall(t.NamedTuple):
    """One contract read's answer."""

    value: int

    def call(self) -> int:
        """Return the answer."""
        return self.value


def erc20_holding(balance: int, decimals: int = 18) -> t.Any:
    """Build an ERC-20 contract stand-in answering balanceOf and decimals."""
    return SimpleNamespace(
        functions=SimpleNamespace(
            balanceOf=lambda _address: FakeCall(balance),
            decimals=lambda: FakeCall(decimals),
        )
    )


class FakeDepositService:
    """mech-client's deposit path, faked at its chain reads and writes only.

    A deposit still goes through the service's own signer, as the agent-mode
    executor sends it: the safe's call to the balance tracker. Connect's
    guard, the top-up bound and the audit trail therefore see exactly what a
    402 top-up gives them.
    """

    def __init__(self, balance: int = 10**18) -> None:
        """Initialize with a prepaid balance that covers any request."""
        self.balance = balance
        self.reads: list[tuple[str, PaymentType]] = []
        self.deposits: list[tuple[int, str]] = []
        self.signer: t.Any = None
        self.safe_address: str | None = None
        self.ledger_api: t.Any = None  # what the safe's own balance is read over
        self.target = TRACKER  # where the deposit pays; the guard judges it
        self.credits = True  # whether the deposit lands in the prepaid balance
        self.after_send_error: Exception | None = None  # raised once it is sent
        self.approve_error: Exception | None = None  # raised once the approve is sent
        # forced before anything is signed, as mech-client's own pre-checks do
        self.deposit_error: Exception | None = None

    def built(self, **kwargs: t.Any) -> "FakeDepositService":
        """Stand in for the DepositService constructor, capturing its signer."""
        self.signer = kwargs["signer"]
        self.safe_address = kwargs["safe_address"]
        return self

    def check_balance(self, requester_address: str, payment_type: PaymentType) -> int:
        """Read the safe's prepaid balance for a payment type."""
        self.reads.append((requester_address, payment_type))
        return self.balance

    def deposit_native(self, amount: int) -> str:
        """Send the safe's native transfer to the balance tracker."""
        return self._deposit(
            amount, "native", exec_transaction_calldata(self.target, value=amount)
        )

    def deposit_token(self, amount: int, token_type: str = "olas") -> str:  # nosec B107
        """Approve the tracker, then send the safe's deposit(uint256) to it.

        The approve goes first, as mech-client's own deposit path sends it,
        so a deposit refused after it stands for a payment that never was.
        """
        self.signer.send_transaction(
            {
                "to": self.safe_address,
                "data": exec_transaction_calldata(
                    PAYMENT_TOKEN, data=approve_data(TRACKER, amount)
                ),
            }
        )
        if self.approve_error is not None:
            raise self.approve_error
        if self.approve_error is not None:
            raise self.approve_error
        data = bytes.fromhex(DEPOSIT_SELECTOR) + abi_encode(["uint256"], [amount])
        return self._deposit(
            amount, token_type, exec_transaction_calldata(TRACKER, data=data)
        )

    def _deposit(self, amount: int, asset: str, data: str) -> str:
        """Sign and send the deposit, wrapping a refusal as the executor does."""
        if self.deposit_error is not None:
            raise self.deposit_error
        try:
            self.signer.send_transaction({"to": self.safe_address, "data": data})
        except SignerError as e:
            raise _executor_wrapped(e) from e
        self.deposits.append((amount, asset))
        if self.credits:
            self.balance += amount
        if self.after_send_error is not None:
            raise self.after_send_error
        return "0x" + "dd" * 32


REAL_MANIFEST: dict = {
    "tools": ["prediction-online"],
    "termsUrl": "https://www.valory.xyz/terms/mechs",
    "operator": {"name": "Valory AG", "domain": "www.valory.xyz"},
    "toolMetadata": {
        "prediction-online": {
            "benchmark": {
                "metric": "brier",
                "window": "30d",
                "url": "https://www.valory.xyz/benchmarks/po",
            }
        }
    },
}


def _wire_real_report(
    patched_mech: FakeMarketplaceService,
    monkeypatch: pytest.MonkeyPatch,
    *,
    outcome: str = "not_valory",
    metadata: dict | None = REAL_MANIFEST,
    record_error: Exception | None = None,
) -> dict:
    """Give the fake service mech-client's real report, with only the network faked.

    :return: the indexer record reads, agent-id lookups and proof URLs made
    """
    manager = ToolManager.__new__(ToolManager)
    manager.chain_config = "gnosis"
    manager.mech_config = SimpleNamespace(ledger_config=SimpleNamespace(chain_id=100))
    patched_mech.tool_manager = SimpleNamespace(
        read_tools_metadata=lambda service_id: metadata_read(metadata),
        terms_report=manager.terms_report,
        mech_report_or_terms=manager.mech_report_or_terms,
    )
    calls: dict = {"records": [], "agent_ids": [], "proofs": []}

    def record(chain_config: str, mech_address: str) -> t.Any:
        calls["records"].append((chain_config, mech_address))
        if record_error is not None:
            raise record_error
        return SAMPLE_RECORD

    def agent_id(chain_config: str, service_id: int) -> int:
        calls["agent_ids"].append((chain_config, service_id))
        return 516

    def get_proof(url: str, **kwargs: t.Any) -> MagicMock:
        calls["proofs"].append(url)
        proof = {
            "registrations": [
                {
                    "agentId": 516,
                    "agentRegistry": f"eip155:100:{operator_module.IDENTITY_REGISTRY}",
                }
            ]
        }
        response = MagicMock(status_code=200)
        response.__enter__.return_value = response
        response.iter_content.return_value = [json.dumps(proof).encode()]
        return response

    monkeypatch.setattr(manager_module, "query_mech_record", record)
    monkeypatch.setattr(manager_module, "query_erc8004_agent_id", agent_id)
    monkeypatch.setattr(operator_module.requests, "get", get_proof)
    own_name = f"{OTHER.lower().removeprefix('0x')}-100.mech.valory.xyz"
    real_getaddrinfo = socket.getaddrinfo

    def getaddrinfo(name: str, *args: t.Any) -> list:
        # Only the identification zone is faked; anything else (the test
        # chain's local RPC) resolves as it normally would.
        if not name.endswith(".mech.valory.xyz"):
            return real_getaddrinfo(name, *args)
        if outcome == "unknown":
            raise socket.gaierror(socket.EAI_AGAIN, "temporary failure")
        if outcome == "valory" and name == own_name:
            return [("ok",)]
        raise socket.gaierror(socket.EAI_NONAME, "not known")

    monkeypatch.setattr(identification.socket, "getaddrinfo", getaddrinfo)
    return calls


def _admit_every_transaction(
    _chain: str, _to: str, _data: str
) -> t.Callable[[str], None] | None:
    """Admit every transaction and keep no sent hash: MechSigner's own tests."""
    return None


def shifted_mech_clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Shift the mech's clock by the returned offset, which the test advances.

    Each read also moves it on 1 µs: on an unmoved clock (Windows ticks in
    milliseconds) a deadline minus now can round a hair over its bound.
    """
    offset = [0.0]
    reads = [0]
    real_monotonic = time.monotonic

    def clock() -> float:
        reads[0] += 1
        return real_monotonic() + offset[0] + reads[0] * 1e-6

    monkeypatch.setattr(mech_module.time, "monotonic", clock)
    return offset


def test_the_blocked_kind_is_the_word_the_audit_log_keeps() -> None:
    """The kind is persisted in the audit log: a rename would break its readers."""
    assert MECH_REQUEST_BLOCKED_KIND == "mech_request_blocked"


class TestMech:
    """MechSigner adapter and MechService orchestration."""

    def test_mech_signer_tells_a_check_s_callback_the_sent_hash(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """What the check returns is told the hash once the transaction is sent."""
        told: list[str] = []
        mech_signer = MechSigner(
            test_signer, "testchain", lambda chain, to, data: told.append
        )
        tx_hash = mech_signer.send_transaction({"to": OTHER, "data": "0x"})
        assert told == [tx_hash]

    def test_mech_signer_maps_transaction_fields(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """Bytes data, missing value/gas and address pass through correctly."""
        mech_signer = MechSigner(test_signer, "testchain", _admit_every_transaction)
        assert mech_signer.address == test_signer.address
        tx_hash = mech_signer.send_transaction(
            {"to": OTHER, "data": b"\x01\x02", "value": None}
        )
        assert tx_hash.startswith("0x")
        assert fake_w3.eth.sent
        # a paying transaction, built by the server: it skips the intent gate
        mech_signer.send_transaction({"to": OTHER, "data": "0x", "value": 10**15})
        assert len(fake_w3.eth.sent) == 2
        assert fake_w3.provider.simulated == []

    def test_no_mech_signer_or_request_is_built_without_its_top_up_bound(
        self, test_signer: Signer, mech_service: MechService
    ) -> None:
        """A top-up's check and its budget are always named, never defaulted.

        A caller with no token passes None for the budget on purpose.
        """
        with pytest.raises(TypeError, match="check"):
            MechSigner(test_signer, "testchain")  # type: ignore[call-arg]
        with pytest.raises(TypeError, match="top_up_budget"):
            mech_service.request("q", "tool", chain="testchain")  # type: ignore[call-arg]
        priced = PricedMech(OTHER, 42, 10**16, NATIVE_PAYMENT_TYPE)
        with pytest.raises(TypeError, match="top_up_budget"):
            RequestPlan(  # type: ignore[call-arg]
                chain="testchain",
                service=None,
                priced=priced,
                extra_attributes=None,
                offchain=True,
                auto_deposit=True,
                tool="tool",
                max_payment=6,
                terms={},
                armed=[],
                prefunded=Prefunded(),
            )

    async def test_b16_s_mech_texts_reach_a_tool_s_caller_as_they_stand(
        self, mcp: FastMCP, patched_mech: FakeMarketplaceService
    ) -> None:
        """Each text through the tool an agent calls, not through a stub that raises it."""
        patched_mech.info = native_mech_info(ON_CHAIN_RATE)
        patched_mech.metadata = priced_manifest(
            {"asset": "native", "amount": str(ON_CHAIN_RATE)}
        )
        cap = SIGNED_CAP - 1
        with pytest.raises(ToolError) as over:
            await mcp.call_tool(
                "mech_request",
                {
                    "prompt": "q",
                    "tool": PRICED_TOOL,
                    "chain": "testchain",
                    "priority_mech": OTHER,
                    "max_payment": cap,
                },
            )
        assert str(over.value) == texts.MECH_OVER_CAP(SIGNED_CAP, cap)
        assert not patched_mech.calls
        with pytest.raises(ToolError) as pending:
            await mcp.call_tool("mech_result", {"request_id": "nothing-awaits-this"})
        assert str(pending.value) == texts.MECH_NO_PENDING

    def test_mech_signer_signs_digests(self, test_signer: Signer) -> None:
        """sign_message returns the raw 65-byte signature."""
        signature = MechSigner(
            test_signer, "testchain", _admit_every_transaction
        ).sign_message(b"\x22" * 32)
        assert len(signature) == 65

    def test_mech_signer_signs_safe_messages(self, test_signer: Signer) -> None:
        """sign_safe_message signs the ERC-1271 wrap, recoverable to the EOA.

        The wrap the signature covers must be safe_message_hash's — the same
        bytes the mech flow registers with the guard — and the raw-hash
        recovery mirrors what the safe's fallback handler checks on-chain.
        """
        digest = b"\x22" * 32
        signature = MechSigner(
            test_signer, "testchain", _admit_every_transaction
        ).sign_safe_message(SAFE, 31337, digest)
        assert len(signature) == 65
        wrapped = safe_message_hash(SAFE, 31337, digest)
        # pylint: disable-next=protected-access,no-value-for-parameter
        recovered = Account._recover_hash(wrapped, signature=signature)
        assert recovered.lower() == test_signer.address.lower()

    def test_safe_message_hash_requires_32_bytes(self) -> None:
        """The keccak(digest) shortcut only holds at exactly 32 bytes."""
        with pytest.raises(ValueError, match="exactly 32 bytes"):
            safe_message_hash(SAFE, 31337, b"\x22" * 31)

    def test_safe_message_hash_golden_vector(self) -> None:
        """Pin the SafeMessage wrap against an independent EIP-712 computation.

        Byte-for-byte vector for (safe=0xab..ab, chain_id=100, digest=0x11..11)
        produced by eth_account's typed-data encoder over the Safe v1.3.0+
        domain (EIP712Domain(uint256 chainId,address verifyingContract) +
        SafeMessage(bytes message)) — a different implementation from the
        manual keccak in safe_message_hash. A silent slip in the typehash
        strings, field order, or the keccak(digest) shortcut breaks every
        restricted-mode off-chain signature; without this, only the
        RPC-gated fork test would catch it. Companion to
        mech-client's own request_digest tests.
        """
        safe = "0x" + "ab" * 20
        assert (
            safe_message_hash(safe, 100, bytes.fromhex("11" * 32)).hex()
            == "0ba56b6a14af933d206925a33ab1291b5381bb0f0f3b6aebe824492d0b61a586"
        )

    @pytest.fixture(name="patched_mech")
    def patched_mech_fixture(
        self, monkeypatch: pytest.MonkeyPatch, fake_w3: FakeW3
    ) -> FakeMarketplaceService:
        """Route MechService._service construction to the fake.

        Patched on `connect.mech`, the name that module actually calls —
        patching mech-client's own module would miss the import-time binding.
        """
        fake = FakeMarketplaceService()
        fake.prepaid.ledger_api = SimpleNamespace(api=fake_w3)

        def _construct(**kwargs: object) -> FakeMarketplaceService:
            """Capture the MechSigner and safe the service would sign with."""
            fake.signer = kwargs.get("signer")
            fake.safe_address = t.cast(str, kwargs.get("safe_address"))
            fake.rpc_url = t.cast(str, kwargs.get("rpc_url"))
            fake.chain_config = t.cast(str, kwargs.get("chain_config"))
            fake.ethereum_client = kwargs.get("ethereum_client")
            return fake

        monkeypatch.setattr(mech_module, "MarketplaceService", _construct)
        monkeypatch.setattr(allowances_module, "DepositService", fake.prepaid.built)
        monkeypatch.setattr(
            mech_types_module, "OffchainDeliveryWatcher", UnreachableWatcher
        )
        return fake

    def test_the_service_names_its_chain_as_mech_client_does(
        self,
        mech_service: MechService,
        app_config: AppConfig,
        patched_mech: FakeMarketplaceService,
    ) -> None:
        """Connect's chain name is the one mech-client reads (B25: both arbitrum)."""
        app_config.chains["arbitrum"] = ChainConfig(
            rpc_url="http://127.0.0.1:9", safe_address=SAFE
        )
        mech_service._service("arbitrum")  # pylint: disable=protected-access
        assert patched_mech.chain_config == "arbitrum"

    def test_the_listing_and_the_prepaid_balance_read_name_arbitrum_as_mech_client_does(
        self, mech_service: MechService, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The mech listing and the prepaid deposit's balance read find Arbitrum."""
        listed: list[str] = []

        def query(chain: str) -> list:
            listed.append(chain)
            return []

        monkeypatch.setattr(listing_module, "query_mm_mechs_info", query)
        mech_service._list_mechs(  # pylint: disable=protected-access
            "arbitrum", limit=1, offset=0
        )
        assert listed == ["arbitrum"]
        read: list[str] = []

        def balance(_api: object, asset: str, _safe: str, _chain: str) -> tuple:
            read.append(asset.lower())
            return 0, None

        monkeypatch.setattr(allowances_module, "asset_balance", balance)
        deposits = t.cast(t.Any, SimpleNamespace(ledger_api=SimpleNamespace(api=None)))
        allowances = mech_service._allowances  # pylint: disable=protected-access
        allowances._spendable(  # pylint: disable=protected-access
            deposits, "arbitrum", PaymentType.USDC_TOKEN, SAFE
        )
        usdc = settings_module.prepaid_balance_trackers("arbitrum").values()
        assert read
        assert read[0] in usdc

    def test_request_reports_whose_terms_apply(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """mech_request carries the mech report, decided before anything is sent."""
        patched_mech.terms = {"valory_operated": True, "terms": VALORY_TERMS_NOTICE}
        order: list[str] = []
        report = patched_mech.tool_manager.mech_report_or_terms

        def recording_report(mech: str, doc: t.Any) -> dict:
            order.append("report")
            return report(mech, doc)

        patched_mech.tool_manager.mech_report_or_terms = recording_report
        send = patched_mech.send_request

        async def sending(**kwargs: object) -> dict:
            order.append("send")
            return await send(**kwargs)

        patched_mech.send_request = sending  # type: ignore[method-assign]
        out = mech_service.request(
            "q",
            "prediction-online",
            chain="testchain",
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert order == ["report", "send"]
        # the default off-chain flow reuses the document its pre-flight read
        assert patched_mech.report_calls == [(OTHER, patched_mech.metadata)]
        assert not patched_mech.terms_calls
        assert out["valory_operated"] is True
        assert out["terms"] == VALORY_TERMS_NOTICE
        assert out["delivery"] == {"received_requests": 120}
        # the report's asset label and the amount paid are two fields
        assert out["payment_info"] == {"type": "native"}
        assert out["payment"] == 10**16
        assert isinstance(out["payment"], int)

    def test_request_goes_out_when_the_report_falls_back_to_the_terms(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A report reduced to the terms costs the record, not the request.

        mech-client decides the fallback; connect passes its note on and sends.
        """
        patched_mech.terms = {"valory_operated": True, "terms": VALORY_TERMS_NOTICE}
        patched_mech.report_fallback = "record unreadable; only the terms"
        out = mech_service.request(
            "q",
            "prediction-online",
            chain="testchain",
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert out["terms"] == VALORY_TERMS_NOTICE
        assert "delivery" not in out
        assert out["report_note"] == "record unreadable; only the terms"
        assert len(patched_mech.calls) == 1

    def test_on_chain_request_checks_the_terms_without_a_document(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """On-chain nothing reads the document, so the check gets none."""
        patched_mech.terms = {"valory_operated": True, "terms": VALORY_TERMS_NOTICE}
        out = mech_service.request(
            "q",
            "prediction-online",
            chain="testchain",
            priority_mech=OTHER,
            legacy_on_chain=True,
            top_up_budget=None,
        )
        assert patched_mech.terms_calls == [(OTHER, None)]
        assert not patched_mech.report_calls
        assert out["terms"] == VALORY_TERMS_NOTICE
        assert "delivery" not in out

    def test_a_failing_terms_check_arms_no_allowance(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The check runs before any allowance is armed, so its failure spends nothing."""
        armed: list[str] = []
        allowances = mech_service._allowances  # pylint: disable=protected-access

        def arm_deposit(*_args: t.Any, **_kwargs: t.Any) -> bool:
            armed.append("deposit")
            return True

        monkeypatch.setattr(allowances, "_arm_deposit", arm_deposit)

        def broken(mech: str, doc: t.Any) -> dict:
            raise RuntimeError("executor shut down")

        patched_mech.tool_manager.mech_report_or_terms = broken
        with pytest.raises(RuntimeError, match="executor shut down"):
            mech_service.request(
                "q",
                "prediction-online",
                chain="testchain",
                priority_mech=OTHER,
                top_up_budget=None,
            )
        assert not armed
        assert not patched_mech.calls

    def test_request_reports_a_check_that_could_not_complete(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A failed check is reported as such, with no terms statement."""
        patched_mech.terms = {
            "valory_operated": False,
            "identification_note": "Could not check whether Valory operates this mech.",
        }
        out = mech_service.request(
            "q",
            "prediction-online",
            chain="testchain",
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert out["valory_operated"] is False
        assert "terms" not in out
        assert out["identification_note"].startswith("Could not check")

    def test_request_maps_arguments(
        self,
        store_path: Path,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        activity: ActivityLog,
    ) -> None:
        """legacy_on_chain inverts use_offchain; prompts/tools become tuples."""
        result = mech_service.request(
            "what is the answer",
            "prediction",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            auto_deposit=False,
            timeout=42,
            top_up_budget=None,
        )
        # the resolved chain travels with the result, so a caller that omitted
        # it can still tell which chain was paid
        assert result["chain"] == "testchain"
        assert result["mech"] == OTHER  # the mech paid, for the feed's card
        assert result["tx_hash"] == patched_mech.result["tx_hash"]
        assert result["delivery_results"] == {"ab": {"answer": "42"}}
        call = patched_mech.calls[0]
        assert call["prompts"] == ("what is the answer",)
        assert call["tools"] == ("prediction",)
        assert call["use_offchain"] is False
        assert call["priority_mech"] == OTHER
        assert call["auto_deposit"] is False
        # a short wait under the queue's lock; the delivery is watched after
        assert call["timeout"] == mech_module.ACK_WAIT_SECONDS
        assert "mech_request" in audit_kinds(store_path)
        # the service is cached per chain
        mech_service.request(
            "again",
            "prediction",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert len(patched_mech.calls) == 2

    @pytest.mark.parametrize(
        ("expected_cost", "cap"),
        [
            # a priced mech: twice the tool's expected cost
            ({"asset": "native", "amount": str(ON_CHAIN_RATE)}, 2 * ON_CHAIN_RATE),
            ({"asset": "native", "amount": "3"}, 6),
            # unpriced, or unusable: the mech's on-chain price
            (None, ON_CHAIN_RATE),
            ({"asset": "usdc", "amount": str(ON_CHAIN_RATE)}, ON_CHAIN_RATE),
            ({"asset": "native", "amount": "not-a-number"}, ON_CHAIN_RATE),
            ({"asset": "native", "amount": "-5"}, ON_CHAIN_RATE),
            ({"amount": str(ON_CHAIN_RATE)}, ON_CHAIN_RATE),
        ],
    )
    def test_an_offchain_request_signs_mech_client_s_default_cap(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        expected_cost: dict | None,
        cap: int,
    ) -> None:
        """The cap and the reported payment follow the manifest's expected cost."""
        patched_mech.info = native_mech_info(ON_CHAIN_RATE)
        patched_mech.metadata = priced_manifest(expected_cost)
        result = mech_service.request(
            "q", PRICED_TOOL, chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        (call,) = patched_mech.calls
        assert call["max_cost"] == cap
        assert result["payment"] == cap

    @staticmethod
    def _real_send_service(
        monkeypatch: pytest.MonkeyPatch,
        manifest: dict,
        post: t.Callable[[str, dict], t.Any],
    ) -> MarketplaceService:
        """Build mech-client's real MarketplaceService, its chain, mech, POST, watch faked."""

        class _Watcher:
            def __init__(self, *args: object, **kwargs: object) -> None:
                pass

            async def watch(self, request_ids: list) -> dict:
                return {}

        monkeypatch.setattr(marketplace_module, "OffchainDeliveryWatcher", _Watcher)
        service = MarketplaceService.__new__(MarketplaceService)
        contract = FakeMarketplaceContract()
        info = MechInfo(OTHER, 42, PaymentType.NATIVE, ON_CHAIN_RATE)
        for name, value in {
            "mech_config": SimpleNamespace(
                priority_mech_address=OTHER,
                ledger_config=SimpleNamespace(chain_id=contract.chain_id),
            ),
            "tool_manager": SimpleNamespace(
                read_tools_metadata=lambda service_id: metadata_read(manifest),
                offchain_url_from_metadata=lambda service_id, read: manifest["url"],
            ),
            "marketplace_contract": lambda: contract,
            "mech_info": lambda mech: info,
            "requester": lambda: SAFE,
            "_validate_tools": lambda *args: None,
            "_log_terms_notice": lambda *args: None,
            "_sign_request_digest": lambda sender, request_id: "0x" + "ab" * 65,
            "_do_offchain_post": post,
        }.items():
            monkeypatch.setattr(service, name, value, raising=False)
        return service

    @pytest.mark.parametrize("nonce_mode", MECH_NONCE_MODES)
    @pytest.mark.parametrize(
        "expected_cost", [{"asset": "native", "amount": str(ON_CHAIN_RATE)}, None]
    )
    def test_mech_client_signs_the_cap_connect_reports_as_payment(
        self,
        monkeypatch: pytest.MonkeyPatch,
        expected_cost: dict | None,
        nonce_mode: str,
    ) -> None:
        """The pinned mech-client's real `send_request` signs the rate Connect sizes by.

        The marketplace reads, the mech's info and manifest, tool validation,
        the terms notice, the signature, the POST and the delivery watch are
        faked; mech-client's own cap rule is not. It signs with no `max_cost`,
        so the posted rate is mech-client's alone: twice the published cost,
        else the on-chain price.
        """
        manifest = priced_manifest(expected_cost)
        posted: list[dict] = []

        def post(url: str, payload: dict) -> t.Any:
            posted.append(payload)
            accepted = marketplace_module.requests.Response()
            accepted.status_code = 200
            accepted._content = b"{}"  # pylint: disable=protected-access
            return accepted

        service = self._real_send_service(monkeypatch, manifest, post)
        contract = service.marketplace_contract()
        on_chain = PricedMech(OTHER, 42, ON_CHAIN_RATE, PaymentType.NATIVE.value)
        priced = mech_budget.offchain_priced(service, on_chain, PRICED_TOOL, manifest)
        # the two ways Connect sends: an allocator nonce, or explicit
        sent_as: dict[str, t.Any] = (
            {"nonce_mode": MECH_NONCE_MODE_EXPLICIT}
            if nonce_mode == MECH_NONCE_MODE_EXPLICIT
            else {"nonces": [contract.nonce]}
        )
        result = asyncio.run(
            service.send_request(
                prompts=("q",),
                tools=(PRICED_TOOL,),
                priority_mech=OTHER,
                use_offchain=True,
                max_cost=None,
                max_price=10**18,
                **sent_as,
            )
        )
        (payload,) = posted
        independent = ON_CHAIN_RATE * (2 if expected_cost else 1)
        assert payload["delivery_rate"] == independent
        assert priced.rate == independent  # what Connect sizes the budget by
        if nonce_mode == MECH_NONCE_MODE_EXPLICIT:
            assert payload["nonce_mode"] == MECH_NONCE_MODE_EXPLICIT
            assert payload["nonce"] != contract.nonce  # not the counter
        else:
            assert "nonce_mode" not in payload
        reported = mech_budget.charged({}, priced.rate, result)["payment"]
        assert reported == payload["delivery_rate"] * len(result["request_ids"])

    def test_an_onchain_request_pays_the_on_chain_price(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """On-chain the marketplace charges the posted price, whatever the manifest says."""
        patched_mech.info = native_mech_info(ON_CHAIN_RATE)
        patched_mech.metadata = priced_manifest(
            {"asset": "native", "amount": str(ON_CHAIN_RATE)}
        )
        mech_service.request(
            "q",
            PRICED_TOOL,
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert patched_mech.calls[0]["max_cost"] == ON_CHAIN_RATE

    @pytest.mark.parametrize("legacy_on_chain", [False, True])
    def test_a_request_hands_send_request_what_it_read(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        legacy_on_chain: bool,
    ) -> None:
        """send_request gets the reads: off-chain all three, on-chain the terms."""
        patched_mech.info = native_mech_info(ON_CHAIN_RATE)
        patched_mech.metadata = priced_manifest(
            {"asset": "native", "amount": str(ON_CHAIN_RATE)}
        )
        mech_service.request(
            "q",
            PRICED_TOOL,
            chain="testchain",
            legacy_on_chain=legacy_on_chain,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        (call,) = patched_mech.calls
        assert call["max_cost"] == ON_CHAIN_RATE * (1 if legacy_on_chain else 2)
        assert call["poll_schedule"] == FAST_POLL_SCHEDULE
        if legacy_on_chain:  # nothing reads the document on-chain
            assert call["mech_info"] is None
            assert call["tools_metadata"] is None
            assert patched_mech.terms_calls == [(OTHER, None)]
        else:
            # the on-chain price, not the signed cap, which max_cost carries
            assert call["mech_info"] == MechInfo(
                OTHER, 42, PaymentType.NATIVE, ON_CHAIN_RATE
            )
            assert call["tools_metadata"] == metadata_read(patched_mech.metadata)
            assert call["tools_metadata"].service_id == 42
            assert patched_mech.report_calls == [(OTHER, patched_mech.metadata)]
        chain_id = patched_mech.mech_config.ledger_config.chain_id
        # pylint: disable=protected-access
        outcome = marketplace_module._check_prior_reads(
            OTHER,
            call["mech_info"],
            call["tools_metadata"],
            call["terms_report"],
            capped=True,
            chain_id=chain_id,
        )
        assert outcome is identification.Identification.NOT_VALORY
        marketplace_module._check_read_matches(
            call["tools_metadata"], 42, call["terms_report"], patched_mech.metadata
        )

    def test_the_mech_report_s_own_ids_stay_out_of_the_answer(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """The report's own mech and chain id stay out of Connect's answers."""
        result = mech_service.request(
            "q",
            "prediction-online",
            chain="testchain",
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert "chain_id" not in result
        assert (result["chain"], result["mech"]) == ("testchain", OTHER)
        report = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert "chain_id" not in report
        assert "mech" not in report
        assert report["priority_mech"] == OTHER

    def test_a_derived_cap_far_above_the_on_chain_price_is_not_sent(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
    ) -> None:
        """Over mech-client's limit it is refused, audited, and nothing is spent."""
        patched_mech.info = native_mech_info(ON_CHAIN_RATE)
        over = MAX_DERIVED_CAP_FACTOR * ON_CHAIN_RATE // 2 + 1
        patched_mech.metadata = priced_manifest(
            {"asset": "native", "amount": str(over)}
        )
        with pytest.raises(MechNotSent, match="on-chain price"):
            mech_service.request(
                "q",
                PRICED_TOOL,
                chain="testchain",
                priority_mech=OTHER,
                top_up_budget=None,
            )
        assert not patched_mech.calls
        (blocked,) = [
            e
            for e in audit_entries(store_path)
            if e["kind"] == MECH_REQUEST_BLOCKED_KIND
        ]
        assert blocked["reason"] == "over-derived-cap"
        assert str(2 * over) in blocked["detail"]  # the cap it would have signed
        assert not patched_mech.prepaid.deposits
        kinds = audit_kinds(store_path)
        assert "mech_prefund" not in kinds
        assert "mech_offchain_digest" not in kinds

    def test_a_derived_cap_refusal_reads_the_metadata_again(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A cost the mech lowers within the TTL is read, not refused from the kept one."""
        patched_mech.info = native_mech_info(ON_CHAIN_RATE)
        over = MAX_DERIVED_CAP_FACTOR * ON_CHAIN_RATE // 2 + 1
        patched_mech.metadata = priced_manifest(
            {"asset": "native", "amount": str(over)}
        )
        ask = functools.partial(
            mech_service.request,
            "q",
            PRICED_TOOL,
            chain="testchain",
            priority_mech=OTHER,
            top_up_budget=None,
        )
        with pytest.raises(MechNotSent, match="on-chain price"):
            ask()
        patched_mech.metadata = priced_manifest(
            {"asset": "native", "amount": str(ON_CHAIN_RATE)}
        )
        ask()
        assert len(patched_mech.calls) == 1

    def test_a_tool_published_within_the_ttl_is_not_refused_from_kept_metadata(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """mech-client's tool check fails once; the next request reads the new document."""
        send = patched_mech.send_request

        async def checks_the_tool(**kwargs: t.Any) -> dict:
            # mech-client refuses a tool the document it is handed does not list
            listed = kwargs["tools_metadata"].document["tools"]
            if not set(kwargs["tools"]) <= set(listed):
                raise ValueError(f"tools {kwargs['tools']} not in {listed}")
            return await send(**kwargs)

        monkeypatch.setattr(patched_mech, "send_request", checks_the_tool)
        ask = functools.partial(
            mech_service.request,
            "q",
            "new-tool",
            chain="testchain",
            priority_mech=OTHER,
            top_up_budget=None,
        )
        with pytest.raises(MechNotSent):
            ask()
        published = dict(t.cast(dict, patched_mech.metadata))
        published["tools"] = [*published["tools"], "new-tool"]
        patched_mech.metadata = published
        ask()
        assert patched_mech.calls[-1]["tools"] == ("new-tool",)

    def test_a_cap_over_the_budget_is_refused_though_the_on_chain_price_fits(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
    ) -> None:
        """Off-chain the budget binds the signed cap, not the on-chain price."""
        patched_mech.info = native_mech_info(ON_CHAIN_RATE)
        patched_mech.metadata = priced_manifest(
            {"asset": "native", "amount": str(ON_CHAIN_RATE)}
        )
        budget = 2 * ON_CHAIN_RATE - 1  # above the on-chain price, below the cap
        with pytest.raises(
            MechNotSent,
            match=f"^{re.escape(texts.MECH_OVER_CAP(SIGNED_CAP, budget))}$",
        ):
            mech_service.request(
                "q",
                PRICED_TOOL,
                chain="testchain",
                priority_mech=OTHER,
                max_payment=budget,
                top_up_budget=None,
            )
        assert not patched_mech.calls
        assert not patched_mech.report_calls  # refused before the report's lookups
        assert not patched_mech.prepaid.deposits
        (blocked,) = [
            e
            for e in audit_entries(store_path)
            if e["kind"] == MECH_REQUEST_BLOCKED_KIND
        ]
        assert blocked["reason"] == "over-max-payment"
        assert "mech_offchain_digest" not in audit_kinds(store_path)
        # the same budget pays the on-chain price, worded as a charge there
        mech_service.request(
            "q",
            PRICED_TOOL,
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            max_payment=budget,
            top_up_budget=None,
        )
        assert len(patched_mech.calls) == 1

    def test_a_cap_at_mech_client_s_limit_is_sent(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """Exactly at the limit, the derived cap goes out."""
        patched_mech.info = native_mech_info(ON_CHAIN_RATE)
        at = MAX_DERIVED_CAP_FACTOR * ON_CHAIN_RATE // 2
        patched_mech.metadata = priced_manifest({"asset": "native", "amount": str(at)})
        mech_service.request(
            "q",
            PRICED_TOOL,
            chain="testchain",
            priority_mech=OTHER,
            max_payment=10**18,
            top_up_budget=None,
        )
        assert patched_mech.calls[0]["max_cost"] == 2 * at

    @pytest.mark.parametrize(
        ("delivery", "outcomes"),
        [
            (
                DeliveryResult("ab", {"answer": "42"}, None),
                {},
            ),
            (
                DeliveryResult("ab", {"answer": "42"}, None, actual_delivery_rate=7),
                {"reported_charges": {"ab": "7"}},
            ),
            (
                DeliveryResult(
                    "ab",
                    {"status": "failed", "error": FAILED_RUN_ERROR},
                    None,
                    actual_delivery_rate=RATE_CAP,
                    failure=RunFailure(error=FAILED_RUN_ERROR, fault=FAULT_CLIENT),
                ),
                {
                    "failed_runs": {
                        "ab": {"error": FAILED_RUN_ERROR, "fault": FAULT_CLIENT}
                    },
                    "reported_charges": {"ab": str(RATE_CAP)},
                },
            ),
            (
                DeliveryResult(
                    "ab",
                    {"status": "failed", "error": FAILED_RUN_ERROR},
                    None,
                    failure=RunFailure(error=FAILED_RUN_ERROR, fault=FAULT_MECH),
                ),
                {
                    "failed_runs": {
                        "ab": {"error": FAILED_RUN_ERROR, "fault": FAULT_MECH}
                    }
                },
            ),
        ],
    )
    def test_a_request_reports_failed_runs_and_charges(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        delivery: DeliveryResult,
        outcomes: dict,
    ) -> None:
        """A failed run is named with its fault, apart from the answer; charges as reported.

        A request whose only run failed is an error, `MechDeliveryFailed`,
        carrying the same report.
        """
        patched_mech.result["deliveries"] = {"ab": delivery}
        try:
            result = mech_service.request(
                "q", "t", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        except MechDeliveryFailed as e:
            assert outcomes.get("failed_runs")
            result = e.payload
        for key in ("failed_runs", "reported_charges"):
            assert result.get(key) == outcomes.get(key)

    def test_a_failed_run_beside_an_answered_one_is_named_alone(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """Only the failed id is in `failed_runs`; both keep their delivery and charge."""
        failure_body = {"status": "failed", "error": FAILED_RUN_ERROR}
        patched_mech.result["request_ids"] = ["ab", "cd"]
        patched_mech.result["deliveries"] = {
            "ab": DeliveryResult("ab", {"answer": "42"}, None, actual_delivery_rate=7),
            "cd": DeliveryResult(
                "cd",
                failure_body,
                None,
                actual_delivery_rate=RATE_CAP,
                failure=RunFailure(error=FAILED_RUN_ERROR, fault=None),
            ),
        }
        result = mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert result["failed_runs"] == {
            "cd": {"error": FAILED_RUN_ERROR, "fault": None}
        }
        assert result["reported_charges"] == {"ab": "7", "cd": str(RATE_CAP)}
        assert result["delivery_results"] == {
            "ab": {"answer": "42"},
            "cd": failure_body,
        }
        assert result["payment"] == 7 + RATE_CAP

    @pytest.mark.parametrize("charges", [{}, {"ab": 7}, {"ab": 7, "cd": 0}, {"cd": 3}])
    def test_payment_is_what_the_mech_charged_else_the_rate(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        charges: dict,
    ) -> None:
        """Each id counts its reported charge, an unreported one the full rate."""
        rate = patched_mech.info[2]
        patched_mech.result["request_ids"] = ["ab", "cd"]
        patched_mech.result["deliveries"] = {
            key: DeliveryResult(
                key, {"answer": "42"}, None, actual_delivery_rate=charge
            )
            for key, charge in charges.items()
        }
        result = mech_service.request(
            "q", "t", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        unreported = sum(1 for key in ("ab", "cd") if key not in charges)
        assert result["payment"] == sum(charges.values()) + unreported * rate
        assert result["signed_cap"] == 2 * rate

    @pytest.mark.parametrize(
        "content",
        [
            {"text": "hi"},
            [{"type": "image_url", "image_url": {"url": "x"}}],
            [{"type": "text", "text": "a"}, "b"],
            7,
        ],
    )
    def test_a_chat_message_that_is_not_text_is_refused_unsent(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
        store_path: Path,
        content: object,
    ) -> None:
        """The chat tool would refuse it and charge for it: nothing moves or is signed.

        The prepaid balance is empty, so a check placed after the prepaid
        deposit would have deposited first.
        """
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 10**18
        prompt = json.dumps(
            [
                {"role": "user", "content": "q"},
                {"role": "assistant", "content": content},
            ]
        )
        with pytest.raises(
            MechNotSent, match="rule 'chat-content-not-text': message 1"
        ):
            mech_service.request(
                prompt,
                "chat",
                chain="testchain",
                priority_mech=OTHER,
                request_id="r1",
                top_up_budget=None,
            )
        assert not patched_mech.calls
        assert patched_mech.prepaid.deposits == []
        assert not fake_w3.eth.sent
        (refusal,) = [e for e in audit_entries(store_path) if e["kind"] == "refusal"]
        assert (refusal["rule"], refusal["request_id"]) == (
            "chat-content-not-text",
            "r1",
        )
        mech_service.request(  # the id was never taken
            "q",
            "chat",
            chain="testchain",
            priority_mech=OTHER,
            request_id="r1",
            top_up_budget=None,
        )

    def test_a_chat_prompt_over_the_chat_mech_s_limit_is_refused_unsent(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
    ) -> None:
        """The call Pearl's chat and mech_request make: the bytes as sent, inclusive.

        Plain text counts as the chat tool's prompt too; another tool's goes out.
        """
        limit = CHAT_PROMPT_MAX_BYTES
        for prompt in ("é" * (limit // 2 + 1), json.dumps(["x" * limit])):
            with pytest.raises(MechNotSent, match="rule 'chat-prompt-too-large'"):
                mech_service.request(
                    prompt, "chat", chain="testchain", top_up_budget=None
                )
        assert not patched_mech.calls
        rules = [e["rule"] for e in audit_entries(store_path) if e["kind"] == "refusal"]
        assert rules == ["chat-prompt-too-large"] * 2
        for prompt, tool in (("x" * limit, "chat"), ("x" * (limit + 1), "tool")):
            mech_service.request(
                prompt, tool, chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        assert len(patched_mech.calls) == 2

    def test_a_replay_only_request_with_nothing_settled_sends_nothing(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A caller that drew nothing to replay is never the one that pays."""
        with pytest.raises(MechNotSent, match="holds no settled answer"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                request_id="r1",
                top_up_budget=None,
                replay_only=True,
            )
        assert not patched_mech.calls
        assert not mech_service.has_answer("r1")
        first = mech_service.request(  # the id was never taken
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            request_id="r1",
            top_up_budget=None,
        )
        assert mech_service.has_answer("r1")
        again = mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            request_id="r1",
            top_up_budget=None,
            replay_only=True,
        )
        assert again["replayed"] is True
        assert again["request_ids"] == first["request_ids"]
        assert len(patched_mech.calls) == 1

    @pytest.mark.parametrize(
        "prompt",
        [
            "plain text",
            json.dumps({"role": "user", "content": {"x": 1}}),  # not a list: text
            json.dumps([{"role": "user", "content": "q"}]),
            json.dumps([{"role": "assistant", "tool_calls": [], "content": None}]),
            json.dumps([{"role": "user", "content": [{"type": "text", "text": "q"}]}]),
        ],
    )
    def test_a_prompt_the_chat_tool_serves_is_sent(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        prompt: str,
    ) -> None:
        """Text, and chats whose every content is absent or text, go out."""
        mech_service.request(
            prompt, "chat", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        assert patched_mech.calls[-1]["prompts"] == (prompt,)

    def test_only_the_chat_tool_s_messages_are_checked(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """Another tool may take other parts: its prompt goes out as given."""
        prompt = json.dumps(
            [{"role": "user", "content": [{"type": "image_url", "image_url": {}}]}]
        )
        mech_service.request(
            prompt, "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        assert patched_mech.calls[-1]["prompts"] == (prompt,)

    def test_a_failed_run_is_audited_with_its_charge(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
    ) -> None:
        """Each failed run gets its own record; an answered one gets none."""
        patched_mech.result["request_ids"] = ["ab", "cd"]
        patched_mech.result["deliveries"] = {
            "ab": DeliveryResult("ab", {"answer": "42"}, None, actual_delivery_rate=7),
            "cd": DeliveryResult(
                "cd",
                {"status": "failed", "error": FAILED_RUN_ERROR},
                None,
                actual_delivery_rate=RATE_CAP,
                failure=RunFailure(error=FAILED_RUN_ERROR, fault=FAULT_CLIENT),
            ),
        }
        mech_service.request(
            "q", "t", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        failed = [
            e for e in audit_entries(store_path) if e["kind"] == "mech_run_failed"
        ]
        assert [
            (e["request_id"], e["error"], e["fault"], e["charged"]) for e in failed
        ] == [("cd", FAILED_RUN_ERROR, FAULT_CLIENT, str(RATE_CAP))]

    def test_a_charge_above_the_signed_rate_is_reported_at_the_rate(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """`payment` never exceeds what was signed; the clamp is logged once."""
        mech_budget._over_rate.cache_clear()  # pylint: disable=protected-access
        rate = patched_mech.info[2]
        over = DeliveryResult(
            "ab", {"answer": "42"}, None, actual_delivery_rate=rate * 5
        )
        patched_mech.result["deliveries"] = {"ab": over}
        with caplog.at_level("WARNING", logger="agent"):
            result = mech_service.request(
                "q", "t", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        assert result["payment"] == rate
        assert result["reported_charges"] == {"ab": str(rate * 5)}  # as reported
        assert (
            f"reported a charge of {rate * 5} for request ab, above the {rate}"
            in caplog.text
        )
        patched_mech.result["deliveries"] = {}  # pending: mech_result reads it

        async def _over(*_: object) -> dict:
            return {"ab": over}

        with caplog.at_level("WARNING", logger="agent"):
            mech_service.request(
                "q", "t", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
            monkeypatch.setattr(MechService, "_watch", staticmethod(_over))
            assert mech_service.result("ab")["payment"] == rate
        assert caplog.text.count("reported a charge of") == 1

    def test_a_run_that_fails_after_the_ack_is_reported_as_failed(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        store_path: Path,
    ) -> None:
        """The usual off-chain order: accepted first, the failure read by the resumed watch."""
        patched_mech.result["deliveries"] = {}  # acknowledged, not yet run
        monkeypatch.setattr(MechService, "_watch", staticmethod(_failed_later))
        with pytest.raises(MechDeliveryFailed) as failed:
            mech_service.request(
                "q", "t", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        result = failed.value.payload
        assert "pending_request_ids" not in result
        assert result["failed_runs"] == {
            "ab": {"error": FAILED_RUN_ERROR, "fault": FAULT_MECH}
        }
        assert result["reported_charges"] == {"ab": str(RATE_CAP)}
        assert result["delivery_results"] == {
            "ab": {"status": "failed", "error": FAILED_RUN_ERROR}
        }
        # read by the resumed watch through result(), which audits it once
        assert audit_kinds(store_path).count("mech_run_failed") == 1

    @pytest.mark.parametrize("stored_before_signed_cap", [False, True])
    def test_a_replay_settles_payment_on_the_charges_it_collects(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        stored_before_signed_cap: bool,
    ) -> None:
        """Collected charges replace the rate for their ids only, at the per-id rate.

        A report stored before `signed_cap` existed carries the signed total
        as `payment`, which gives the same per-id rate.
        """
        rate = patched_mech.info[2]
        patched_mech.result = {
            "tx_hash": "0x" + "11" * 32,
            "request_ids": ["ab", "cd"],
            "deliveries": {},
            "receipt": AttributeDict({"blockNumber": 4321}),
        }

        async def _ab_only(
            _service: object, _pending: object, key: str, *_: object
        ) -> dict:
            if key != "ab":
                return {}
            return {"ab": DeliveryResult("ab", {"a": 1}, None, actual_delivery_rate=7)}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_silent_watch))
        first = self._job(mech_service, "job-two")
        assert first["payment"] == 2 * rate
        if stored_before_signed_cap:
            # pylint: disable-next=protected-access
            entry = mech_service._requests._tools._results["job-two"]
            entry.payload.pop("signed_cap")
        monkeypatch.setattr(MechService, "_watch", staticmethod(_ab_only))
        again = self._job(mech_service, "job-two")
        assert again["reported_charges"] == {"ab": "7"}
        assert again["payment"] == 7 + rate  # cd still unreported: its rate

    def test_a_replay_reports_a_run_that_failed_since(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A replay that picks up a failed run names it, and so does every replay after."""
        patched_mech.result = {
            "tx_hash": "0x" + "11" * 32,
            "request_ids": ["ab"],
            "deliveries": {},
            "receipt": AttributeDict({"blockNumber": 4321}),
        }

        async def _silent(*_: object) -> dict:
            return {}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_silent))
        first = self._job(mech_service, "job-failed")
        assert first["pending_request_ids"] == ["ab"]
        assert "failed_runs" not in first
        monkeypatch.setattr(MechService, "_watch", staticmethod(_failed_later))
        for _ in range(2):  # the pick-up, then the stored report
            with pytest.raises(MechDeliveryFailed) as failed:
                self._job(mech_service, "job-failed")
            again = failed.value.payload
            assert failed.value.replayed
            assert again["replayed"] is True
            assert again["failed_runs"] == {
                "ab": {"error": FAILED_RUN_ERROR, "fault": FAULT_MECH}
            }
            assert again["reported_charges"] == {"ab": str(RATE_CAP)}
            assert again["payment"] == RATE_CAP  # the collected charge
            assert "pending_request_ids" not in again
        assert len(patched_mech.calls) == 1  # paid once

    def test_a_polled_failed_run_is_reported_with_its_fault(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        store_path: Path,
    ) -> None:
        """mech_result raises a collected failed run as mech_request does.

        The same `MechDeliveryFailed`, through the same `delivery_failure`.
        """
        patched_mech.result["deliveries"] = {}  # still pending after the send
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        monkeypatch.setattr(MechService, "_watch", staticmethod(_failed_later))
        with pytest.raises(MechDeliveryFailed) as raised:
            mech_service.result("ab")
        assert (raised.value.chain, raised.value.mech) == ("testchain", OTHER)
        assert raised.value.request_ids == ["ab"]
        assert "payment 20000 " in str(raised.value)
        delivery = raised.value.payload
        assert delivery["failed_runs"] == {
            "ab": {"error": FAILED_RUN_ERROR, "fault": FAULT_MECH}
        }
        assert delivery["reported_charges"] == {"ab": str(RATE_CAP)}
        assert delivery["payment"] == RATE_CAP
        (failed,) = [
            e for e in audit_entries(store_path) if e["kind"] == "mech_run_failed"
        ]
        assert (failed["request_id"], failed["fault"]) == ("ab", FAULT_MECH)

    def test_delivered_request_leaves_nothing_pending(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """An answered request must not be offered for polling."""
        result = mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert "pending_request_ids" not in result
        with pytest.raises(MechError, match=f"^{texts.MECH_NO_PENDING}$"):
            mech_service.result("ab")

    def test_undelivered_request_is_reported_and_pollable(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A timed-out wait hands back the id, and the poll resumes the watch.

        The request was paid for; the answer must stay reachable rather than
        being stranded by the wait giving up first.
        """
        patched_mech.result = {
            "tx_hash": "0x" + "11" * 32,
            "request_ids": ["ab"],
            "deliveries": {},
            # AttributeDict, not a dict literal: that is what web3 really
            # hands back, and it is NOT a dict subclass — stubbing a plain
            # dict hid a bug that left from_block None on every live request
            "receipt": AttributeDict({"blockNumber": 4321}),
        }
        result = mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert result["pending_request_ids"] == ["ab"]

        watched: dict = {}

        async def _watch(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            watched.update(pending=pending, key=key, timeout=timeout)
            return {"ab": DeliveryResult("ab", {"answer": "42"}, None)}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_watch))
        delivery = mech_service.result("0xAB")
        assert delivery["delivered"] is True
        assert delivery["result"] == {"answer": "42"}
        assert delivery["mech"] == OTHER
        # the request's own block, not the chain head: an older request is
        # invisible to a scan that starts near the tip
        assert watched["pending"].from_block == 4321
        assert watched["pending"].offchain is False
        # delivered once, so it stops being pending
        with pytest.raises(MechError, match=f"^{texts.MECH_NO_PENDING}$"):
            mech_service.result("ab")

    def _job(
        self, mech_service: MechService, request_id: str, prompt: str = "q"
    ) -> dict:
        """Send the standard on-chain request under a caller-chosen id."""
        return mech_service.request(
            prompt,
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            request_id=request_id,
            top_up_budget=None,
        )

    def test_replaying_a_request_id_does_not_pay_twice(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A caller who lost the response must not have to buy a second answer.

        Payment happens before the answer, so a lost response leaves the caller
        unable to tell a spent request from an unsent one — and without an id,
        the only way to find out is to pay again.
        """
        first = self._job(mech_service, "job-1")
        again = self._job(mech_service, "job-1")
        assert len(patched_mech.calls) == 1
        assert again["replayed"] is True
        assert again["delivery_results"] == first["delivery_results"]

    def test_replaying_resumes_a_delivery_that_landed_later(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Picking up the answer the first call gave up on is the point."""
        patched_mech.result = {
            "tx_hash": "0x" + "11" * 32,
            "request_ids": ["ab"],
            "deliveries": {},
            "receipt": AttributeDict({"blockNumber": 4321}),
        }
        first = self._job(mech_service, "job-2")
        assert first["pending_request_ids"] == ["ab"]

        watched: dict = {}

        async def _watch(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            watched["timeout"] = timeout
            return {"ab": DeliveryResult("ab", {"answer": "42"}, None)}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_watch))
        again = self._job(mech_service, "job-2")
        assert len(patched_mech.calls) == 1
        assert again["replayed"] is True
        assert again["delivery_results"] == {"ab": {"answer": "42"}}
        assert "pending_request_ids" not in again
        # the caller's own timeout, not mech_result's short polling default
        assert watched["timeout"] == DEFAULT_DELIVERY_TIMEOUT
        # the stored report moved with the delivery: a further replay must not
        # re-poll an id mech_result has already retired
        assert self._job(mech_service, "job-2")["delivery_results"] == {
            "ab": {"answer": "42"}
        }

    def test_a_resumed_delivery_keeps_the_url_it_came_from(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A replayed id is exactly the case that needs the answer locatable."""
        patched_mech.result = {
            "tx_hash": "0x" + "11" * 32,
            "request_ids": ["ab"],
            "deliveries": {},
            "receipt": AttributeDict({"blockNumber": 4321}),
        }
        assert self._job(mech_service, "job-url")["pending_request_ids"] == ["ab"]

        async def _watch(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            return {"ab": DeliveryResult("ab", {"answer": "42"}, "ipfs://somewhere")}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_watch))
        again = self._job(mech_service, "job-url")
        assert again["delivery_results"] == {"ab": {"answer": "42"}}
        assert again["delivery_urls"] == {"ab": "ipfs://somewhere"}

    def test_a_replay_drops_the_previous_round_s_failures(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """An id cannot be both delivered and reported as a failed read."""
        patched_mech.result = {
            "tx_hash": "0x" + "11" * 32,
            "request_ids": ["ab"],
            "deliveries": {},
            "receipt": AttributeDict({"blockNumber": 4321}),
        }
        self._job(mech_service, "job-stale")

        async def _broken(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            raise RuntimeError("gateway timed out")

        monkeypatch.setattr(MechService, "_watch", staticmethod(_broken))
        second = self._job(mech_service, "job-stale")
        assert "ab" in second["replay_errors"]

        async def _answers(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            return {"ab": DeliveryResult("ab", {"answer": "42"}, None)}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_answers))
        third = self._job(mech_service, "job-stale")
        assert third["delivery_results"] == {"ab": {"answer": "42"}}
        assert "replay_errors" not in third

    def test_a_delivery_that_could_not_be_read_is_not_an_answer(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """mech-client says delivered-but-unreadable; that is not a null answer."""
        patched_mech.result = {
            "tx_hash": "0x" + "11" * 32,
            "request_ids": ["ab"],
            "deliveries": {"ab": DeliveryResult("ab", None, "ipfs://later")},
            "receipt": AttributeDict({"blockNumber": 4321}),
        }
        first = self._job(mech_service, "job-unreadable")
        assert first["delivery_results"] == {}
        assert first["pending_request_ids"] == ["ab"]
        assert first["delivery_urls"] == {"ab": "ipfs://later"}

        async def _watch(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            return {"ab": DeliveryResult("ab", {"answer": "42"}, "ipfs://later")}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_watch))
        assert self._job(mech_service, "job-unreadable")["delivery_results"] == {
            "ab": {"answer": "42"}
        }

    def test_polling_an_unreadable_delivery_keeps_it_pollable(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Popping it here would strand a request its payment already bought."""
        patched_mech.result = {
            "tx_hash": "0x" + "11" * 32,
            "request_ids": ["ab"],
            "deliveries": {},
            "receipt": AttributeDict({"blockNumber": 4321}),
        }
        self._job(mech_service, "job-poll")

        async def _unreadable(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            return {"ab": DeliveryResult("ab", None, "ipfs://later")}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_unreadable))
        report = mech_service.result("ab")
        assert report["delivered"] is False
        assert report["url"] == "ipfs://later"
        assert "could not be read" in report["note"]

        async def _readable(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            return {"ab": DeliveryResult("ab", {"answer": "42"}, "ipfs://later")}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_readable))
        assert mech_service.result("ab")["result"] == {"answer": "42"}

    def test_the_stamp_covers_the_chain_and_the_mech(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """Every field the refusal names has to be one the stamp really binds."""
        self._job(mech_service, "job-chain")
        with pytest.raises(
            MechError, match="prompt, tool, chain, mech, flow or context"
        ):
            mech_service.request(
                "q",
                "t",
                chain="other",
                legacy_on_chain=True,
                priority_mech=OTHER,
                request_id="job-chain",
                top_up_budget=None,
            )
        with pytest.raises(
            MechError, match="prompt, tool, chain, mech, flow or context"
        ):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=True,
                priority_mech=WHITELISTED,
                request_id="job-chain",
                top_up_budget=None,
            )
        assert len(patched_mech.calls) == 1

    def test_the_stamp_covers_the_request_context(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A context change is a new question, and must not replay the old one."""
        first = mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            request_id="job-ctx",
            request_context={"market_prob": 0.4},
            top_up_budget=None,
        )
        assert first.get("replayed") is not True
        with pytest.raises(
            MechError, match="prompt, tool, chain, mech, flow or context"
        ):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=True,
                priority_mech=OTHER,
                request_id="job-ctx",
                request_context={"market_prob": 0.9},
                top_up_budget=None,
            )
        again = mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            request_id="job-ctx",
            request_context={"market_prob": 0.4},
            top_up_budget=None,
        )
        assert again["replayed"] is True
        assert len(patched_mech.calls) == 1

    def test_the_stamp_ignores_how_the_caller_ordered_the_context(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """The same context spelled in another key order is the same ask."""
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            request_id="job-ctx-order",
            request_context={"market_prob": 0.4, "market_id": "m1"},
            top_up_budget=None,
        )
        again = mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            request_id="job-ctx-order",
            request_context={"market_id": "m1", "market_prob": 0.4},
            top_up_budget=None,
        )
        assert again["replayed"] is True
        assert len(patched_mech.calls) == 1

    def test_the_onchain_flow_carries_the_context_and_nothing_else(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
    ) -> None:
        """On-chain has no digest to pin, so the nonce stays mech-client's."""
        context = {"market_id": "m1", "description": "resolves at close"}
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            request_context=context,
            top_up_budget=None,
        )
        assert patched_mech.calls[0]["extra_attributes"] == {"request_context": context}
        entry = next(
            e for e in audit_entries(store_path) if e["kind"] == "mech_request"
        )
        assert entry["context_keys"] == ["description", "market_id"]

    def test_the_onchain_flow_sends_no_extras_without_a_context(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A context-less on-chain request must not publish a null key."""
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert patched_mech.calls[0]["extra_attributes"] is None

    def test_the_stamp_ignores_how_the_caller_spelled_the_same_request(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """The retry the tool's own defaults produce must not read as a new ask.

        `chain` defaults to None, so omitting it first and naming it on the
        retry is the likeliest sequence there is — and the refusal tells the
        caller to use a new id, which pays again.
        """
        first = mech_service.request(
            "q",
            "t",
            legacy_on_chain=True,
            priority_mech=OTHER,
            request_id="job-spell",
            top_up_budget=None,
        )
        again = mech_service.request(
            "q",
            "t",
            chain="TestChain",
            legacy_on_chain=True,
            priority_mech=OTHER.upper(),
            request_id="job-spell",
            top_up_budget=None,
        )
        assert again.get("replayed") is True
        assert again["request_ids"] == first["request_ids"]
        assert len(patched_mech.calls) == 1

    def test_a_refused_replay_leaves_the_id_usable(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A refusal must release the claim, or the id is stuck in flight."""
        self._job(mech_service, "job-release", prompt="will it rain")
        with pytest.raises(
            MechError, match="prompt, tool, chain, mech, flow or context"
        ):
            self._job(mech_service, "job-release", prompt="will it snow")
        again = self._job(mech_service, "job-release", prompt="will it rain")
        assert again.get("replayed") is True
        assert len(patched_mech.calls) == 1

    def test_replay_keeps_waiting_while_the_mech_stays_silent(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A replay that finds no answer says so, and stays resumable."""
        patched_mech.result = {
            "tx_hash": "0x" + "11" * 32,
            "request_ids": ["ab"],
            "deliveries": {},
        }
        self._job(mech_service, "job-3")

        async def _watch(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            return {}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_watch))
        again = self._job(mech_service, "job-3")
        assert again["pending_request_ids"] == ["ab"]
        assert again["delivery_results"] == {}
        assert "unrecoverable_request_ids" not in again

    def test_replay_reports_an_answer_another_poll_already_took(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A retired id is not pending, and saying so would loop the caller.

        mech_result keeps no copy of what it delivered, so the answer is gone
        from here. Reporting it as still coming would send the caller back to
        mech_result, which refuses the id outright.
        """
        patched_mech.result = {
            "tx_hash": "0x" + "11" * 32,
            "request_ids": ["ab"],
            "deliveries": {},
        }
        self._job(mech_service, "job-4")

        async def _watch(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            return {"ab": DeliveryResult("ab", {"answer": "42"}, None)}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_watch))
        assert mech_service.result("ab")["delivered"] is True
        again = self._job(mech_service, "job-4")
        assert again["unrecoverable_request_ids"] == ["ab"]
        assert "pending_request_ids" not in again
        assert again["delivery_results"] == {}

    def test_replay_surfaces_a_failed_read_without_claiming_delivery(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A broken watch and a retired id mean opposite things.

        The id is still genuinely pending, so it stays listed — but the read
        that failed has to travel with it, or the caller reads silence as the
        mech being slow.
        """
        patched_mech.result = {
            "tx_hash": "0x" + "11" * 32,
            "request_ids": ["ab"],
            "deliveries": {},
        }
        self._job(mech_service, "job-5")

        async def _watch(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            raise RuntimeError("gateway timed out")

        monkeypatch.setattr(MechService, "_watch", staticmethod(_watch))
        again = self._job(mech_service, "job-5")
        assert again["pending_request_ids"] == ["ab"]
        assert UNSAID in again["replay_errors"]["ab"]  # the gateway's text: log only
        assert "unrecoverable_request_ids" not in again

    def test_a_failure_before_the_paying_call_frees_its_id(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A refusal reached before any payment must not burn the id."""
        with pytest.raises(
            MechNotSent, match=f"^{re.escape(texts.MECH_OVER_CAP(ON_CHAIN_RATE, 0))}$"
        ):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=True,
                priority_mech=OTHER,
                request_id="job-6",
                max_payment=0,
                top_up_budget=None,
            )
        assert not patched_mech.priced_out  # refused before mech-client was asked
        assert not patched_mech.calls
        assert self._job(mech_service, "job-6")["delivery_results"] == {
            "ab": {"answer": "42"}
        }

    def test_a_failure_after_the_paying_call_refuses_to_replay(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
    ) -> None:
        """Once the paying call is entered, "retry freely" is a lie.

        mech-client pays before it watches, so a failure here may sit on
        either side of the spend. Freeing the id would invite the retry the
        agent is told to make, and buy a second answer.
        """
        patched_mech.raises = RuntimeError("gateway fell over")
        with pytest.raises(MechError, match="cause is in Connect's log"):
            self._job(mech_service, "job-7")
        patched_mech.raises = None
        with pytest.raises(MechError, match="cannot tell whether it was paid"):
            self._job(mech_service, "job-7")
        assert len(patched_mech.calls) == 1
        # the operator reconstructs a run of failed retries from the log; an
        # unaudited refusal leaves nothing between two mech_request entries
        refusals = [
            e for e in audit_entries(store_path) if e["kind"] == "mech_request_refused"
        ]
        assert [(e["request_id"], e["reason"]) for e in refusals] == [
            ("job-7", "spend-uncertain")
        ]
        assert UNSAID in refusals[0]["detail"]

    def test_an_exit_never_leaves_the_id_held(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A BaseException frees the id before payment, keeps it uncertain after."""
        monkeypatch.setattr(patched_mech, "raises", SystemExit(1))  # past paying
        with pytest.raises(SystemExit):
            self._job(mech_service, "job-x")
        patched_mech.raises = None
        with pytest.raises(MechSpendUncertain):  # not MechRequestInFlight
            self._job(mech_service, "job-x")
        stopped = SystemExit(1)

        def exits(*_args: t.Any, **_kwargs: t.Any) -> t.NoReturn:
            raise stopped

        with monkeypatch.context() as patch:  # before anything is paid
            patch.setattr(mech_service, "_prepare", exits)
            with pytest.raises(SystemExit):
                self._job(mech_service, "job-y")
        assert self._job(mech_service, "job-y")["delivery_results"]
        assert len(patched_mech.calls) == 2

    def test_a_spend_uncertain_replay_names_the_ids_left_pending(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
    ) -> None:
        """The refusal to replay keeps the ids that tie it to the on-chain record."""
        patched_mech.raises = MechAnswerUnknown("answer lost", ["0xab"])
        with pytest.raises(MechAnswerUnknown):
            self._job(mech_service, "job-8")
        patched_mech.raises = None
        with pytest.raises(MechSpendUncertain) as refused:
            self._job(mech_service, "job-8")
        assert refused.value.pending_request_ids == ["0xab"]
        assert "cannot tell whether it was paid" in str(refused.value)
        assert len(patched_mech.calls) == 1

    def test_reusing_an_id_for_a_different_question_is_refused(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
    ) -> None:
        """Answering the wrong question silently is worse than refusing.

        The caller acts on the answer — the bundled venue skills trade on it —
        so a stale reply routed to a new market costs real money.
        """
        self._job(mech_service, "job-8", prompt="will it rain")
        with pytest.raises(MechError, match="different prompt, tool, chain"):
            self._job(mech_service, "job-8", prompt="will it snow")
        assert len(patched_mech.calls) == 1
        assert [
            (e["request_id"], e["reason"])
            for e in audit_entries(store_path)
            if e["kind"] == "mech_request_refused"
        ] == [("job-8", "stamp-mismatch")]

    def test_reusing_an_id_for_the_other_flow_is_refused(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """The same question down the other flow is still a second purchase.

        The two flows pay differently — off-chain spends prepaid balance, the
        legacy one sends a transaction — so a replay that switched flow would
        buy the answer again while looking like a resumed watch.
        """
        self._job(mech_service, "job-9")
        with pytest.raises(
            MechError, match="prompt, tool, chain, mech, flow or context"
        ):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=False,
                priority_mech=OTHER,
                request_id="job-9",
                top_up_budget=None,
            )
        assert len(patched_mech.calls) == 1

    def test_concurrent_callers_of_one_id_reach_the_payment_once(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        store_path: Path,
    ) -> None:
        """The claim is taken under a lock because two threads really do race.

        Single-threaded re-entrancy would pass with no lock at all: reserve is
        a read-modify-write, so both threads can miss the in-flight check and
        both pay.
        """
        entered = threading.Event()
        proceed = threading.Event()
        real_dispatch = mech_service._dispatch  # pylint: disable=protected-access

        def gated(*args: t.Any, **kwargs: t.Any) -> dict:
            entered.set()
            proceed.wait(timeout=10)
            return t.cast(dict, real_dispatch(*args, **kwargs))

        monkeypatch.setattr(mech_service, "_dispatch", gated)
        done: list[dict] = []
        refused: list[str] = []

        def run() -> None:
            try:
                done.append(self._job(mech_service, "race"))
            except MechError as e:
                refused.append(str(e))

        winner = threading.Thread(target=run)
        winner.start()
        assert entered.wait(timeout=10)
        loser = threading.Thread(target=run)
        loser.start()
        loser.join(timeout=10)
        proceed.set()
        winner.join(timeout=10)

        assert len(patched_mech.calls) == 1
        assert len(done) == 1
        assert "already in flight" in refused[0]
        assert [
            (e["request_id"], e["reason"])
            for e in audit_entries(store_path)
            if e["kind"] == "mech_request_refused"
        ] == [("race", "in-flight")]

    def test_the_ledger_forgets_its_oldest_ids(self) -> None:
        """A very late replay pays again, which is the trade the bound makes."""
        ledger = RequestLedger(max_results=2)
        for key in ("a", "b", "c"):
            assert ledger.reserve(key) is None
            ledger.complete(key, {"id": key}, "stamp")
        assert ledger.reserve("a") is None  # evicted, so this claims it afresh
        ledger.release("a")
        entry = ledger.reserve("b")
        assert entry is not None
        assert entry.payload == {"id": "b"}

    def test_replaying_an_id_defers_its_eviction(self) -> None:
        """Eviction here costs a second payment, so recency must track use.

        A plain re-assignment would keep the id's original position, evicting
        the very entry a caller is still replaying.
        """
        ledger = RequestLedger(max_results=2)
        for key in ("a", "b"):
            ledger.reserve(key)
            ledger.complete(key, {"id": key}, "stamp")
        ledger.reserve("a")
        ledger.complete("a", {"id": "a-replayed"}, "stamp")
        ledger.reserve("c")
        ledger.complete("c", {"id": "c"}, "stamp")
        assert ledger.reserve("b") is None  # oldest once "a" was refreshed
        ledger.release("b")
        entry = ledger.reserve("a")
        assert entry is not None
        assert entry.payload == {"id": "a-replayed"}

    def test_a_delivery_is_unwrapped_to_its_content_and_url(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """mech-client answers with content now, not a directory URL.

        The delivered result file is what the caller acts on; the URL it came
        from travels alongside rather than in its place, so an unreadable
        gateway leaves the answer locatable instead of unrecoverable.
        """
        patched_mech.result = {
            "tx_hash": "0x" + "11" * 32,
            "request_ids": ["ab"],
            "deliveries": {
                "ab": DeliveryResult(
                    request_id="ab",
                    data={"result": '{"p_yes": 0.38}'},
                    url="https://gateway.example/ipfs/f0170122ab/42",
                )
            },
        }
        report = mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert report["delivery_results"] == {"ab": {"result": '{"p_yes": 0.38}'}}
        assert report["delivery_urls"] == {
            "ab": "https://gateway.example/ipfs/f0170122ab/42"
        }
        assert "deliveries" not in report
        assert "pending_request_ids" not in report

    def test_poll_reports_a_delivery_that_has_not_arrived(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Still-waiting is a report, not an error — and stays pollable."""
        patched_mech.result = {
            "tx_hash": None,
            "request_ids": ["ab"],
            "deliveries": {},
        }
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )

        async def _watch(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            return {}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_watch))
        delivery = mech_service.result("ab")
        assert delivery["delivered"] is False
        assert "may still answer" in delivery["note"]
        # a miss must not consume the id
        assert mech_service.result("ab")["delivered"] is False

    def test_poll_clamps_its_timeout_and_reports_watcher_failure(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A watcher blow-up becomes a MechError; the timeout stays bounded."""
        patched_mech.result = {"request_ids": ["ab"], "deliveries": {}}
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        seen: dict = {}

        async def _watch(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            seen["timeout"] = timeout
            raise RuntimeError("subgraph down")

        monkeypatch.setattr(MechService, "_watch", staticmethod(_watch))
        with pytest.raises(MechError, match="could not read delivery"):
            mech_service.result("ab", timeout=10_000)
        assert seen["timeout"] == MAX_DELIVERY_TIMEOUT

    @pytest.mark.parametrize("offchain", [True, False])
    def test_watch_picks_the_flow_the_request_was_sent_through(
        self, monkeypatch: pytest.MonkeyPatch, offchain: bool
    ) -> None:
        """Off-chain polls the recorded endpoint; on-chain scans from its block."""
        seen: dict = {}

        def read_again(service_id: int) -> str:
            raise AssertionError("the metadata was read again")

        class _Watcher:
            def __init__(
                self, *args: object, on_phase: object = None, poll_schedule: object
            ) -> None:
                seen["args"] = args
                seen["on_phase"] = on_phase
                seen["poll_schedule"] = poll_schedule

            async def watch(self, request_ids: list, **kwargs: object) -> dict:
                seen["request_ids"] = request_ids
                seen.update(kwargs)
                return {"ab": "delivered"}

        # patched on connect.mech_types, where watch_delivery looks them up
        monkeypatch.setattr(mech_types_module, "OffchainDeliveryWatcher", _Watcher)
        monkeypatch.setattr(mech_types_module, "OnchainDeliveryWatcher", _Watcher)
        service = SimpleNamespace(
            tool_manager=SimpleNamespace(get_offchain_url=read_again),
            ledger_api=object(),
            marketplace_contract=lambda: "contract",
        )
        pending = PendingDelivery(
            "testchain",
            OTHER,
            42,
            offchain,
            99,
            None,
            None,
            offchain_url="https://mech.example/offchain" if offchain else None,
        )
        out = asyncio.run(MechService._watch(service, pending, "ab", 5.0))
        assert out == {"ab": "delivered"}
        assert seen["request_ids"] == ["ab"]
        assert seen["on_phase"] is None  # no call being timed here
        assert seen["poll_schedule"] == FAST_POLL_SCHEDULE
        if offchain:
            assert seen["args"] == ("https://mech.example/offchain", 5.0)
            assert "from_block" not in seen
        else:
            assert seen["args"] == ("contract", service.ledger_api, 5.0)
            assert seen["from_block"] == 99

    def test_delivered_request_survives_an_unwritable_audit_log(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A paid-for delivery must not be lost to a failing audit write.

        The audit runs after the mech answered: raising would discard a
        result the operator already paid for, and invite paying again.
        """
        monkeypatch.setattr(
            ActivityLog,
            "_append",
            lambda self, entry: (_ for _ in ()).throw(OSError("read-only fs")),
        )
        result = mech_service.request(
            "what is the answer",
            "prediction",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert result["chain"] == "testchain"
        assert result["tx_hash"] == patched_mech.result["tx_hash"]
        assert result["delivery_results"] == {"ab": {"answer": "42"}}

    @staticmethod
    def _restricted_mech_service(
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        settings_store: SettingsStore,
        fake_w3: FakeW3 | None = None,
    ) -> tuple[MechService, Guard]:
        """Build a mech service whose signer and flow share a restricted guard.

        The shared mech_service fixture wires no guard into its signer, so it
        cannot show a signature being *allowed through* restricted mode —
        which is exactly what the off-chain tests below are about. The guard
        comes back with the service so a test can probe what the flow's
        allowances admit.
        """
        settings_store.save(
            Settings(protected=Protected(mode=MODE_RESTRICTED, whitelist={}))
        )
        guard = Guard(settings_store, app_config, agent_signer=account.address)
        signer = Signer(
            account=account, config=app_config, activity=activity, guard=guard
        )
        if fake_w3 is not None:  # a test that sends, not only one that probes
            signer._chains._states["testchain"] = (  # pylint: disable=protected-access
                _ChainState(
                    w3=t.cast(Web3, fake_w3), lock=threading.Lock(), chain_id=31337
                )
            )
        return MechService(signer, app_config, activity, guard), guard

    def test_offchain_request_signs_in_restricted_mode(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        settings_store: SettingsStore,
        store_path: Path,
        patched_mech: FakeMarketplaceService,
    ) -> None:
        """Restricted mode signs exactly the digest the server derived itself.

        End to end: the capture wrapper sees the CID mech-client will sign
        for, the locally recomputed request id is registered as a one-shot
        allowance, and the signature over it passes the guard — with the
        prepaid top-up disarmed here only because no balance tracker
        resolves for a chain mech-client does not know (the armed case is
        test_restricted_auto_deposit_is_armed_via_allowance).
        """
        service, _ = self._restricted_mech_service(
            account, app_config, activity, settings_store
        )
        result = service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        assert result["chain"] == "testchain"
        assert result["tx_hash"] == patched_mech.result["tx_hash"]
        assert result["delivery_results"] == {"ab": {"answer": "42"}}
        call = patched_mech.calls[0]
        assert call["use_offchain"] is True
        assert call["auto_deposit"] is False
        # the pinned salt travels to mech-client, making its CID (and the
        # request id it signs) the one the registered allowance was derived for
        assert isinstance(call["extra_attributes"], dict)
        assert call["extra_attributes"].keys() == {"nonce"}
        kinds = audit_kinds(store_path)
        assert "mech_offchain_digest" in kinds  # the granted allowance
        assert "sign_message" in kinds  # the signature it covered
        assert "blocked" not in kinds
        # the allowance record exists for incident reconstruction, so its
        # fields must be well-formed, not just the kind present: the recorded
        # digest is the SafeMessage wrap of the recorded request id (the exact
        # bytes the signature was produced over), keyed to this mech and the
        # safe's marketplace nonce
        entry = next(
            e for e in audit_entries(store_path) if e["kind"] == "mech_offchain_digest"
        )
        assert entry["chain"] == "testchain"
        assert entry["mech"] == OTHER
        assert entry["nonce"] == patched_mech.contract.nonce
        request_id = bytes.fromhex(entry["request_id"].removeprefix("0x"))
        assert len(request_id) == 32
        assert (
            entry["digest"] == "0x" + safe_message_hash(SAFE, 31337, request_id).hex()
        )

    def test_offchain_context_travels_inside_the_signed_metadata(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        settings_store: SettingsStore,
        store_path: Path,
        patched_mech: FakeMarketplaceService,
    ) -> None:
        """The context is part of the CID, so both sides must hash one dict."""
        service, _ = self._restricted_mech_service(
            account, app_config, activity, settings_store
        )
        context = {"market_prob": 0.4, "market_close_at": "2026-12-31T00:00:00Z"}
        service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            request_context=context,
            top_up_budget=None,
        )
        extras = patched_mech.calls[0]["extra_attributes"]
        assert extras.keys() == {"nonce", "request_context"}
        assert extras["request_context"] == context
        kinds = audit_kinds(store_path)
        assert "sign_message" in kinds
        assert "blocked" not in kinds

    def test_an_unencodable_context_is_a_mech_error(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
    ) -> None:
        """A context that cannot be encoded is a MechError, not a TypeError."""
        with pytest.raises(MechError, match="could not be encoded"):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=True,
                priority_mech=OTHER,
                request_id="job-bad-ctx",
                request_context={"seen": {1, 2}},
                top_up_budget=None,
            )
        with pytest.raises(MechError, match="could not be encoded"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                request_context={"seen": {1, 2}},
                top_up_budget=None,
            )
        # on-chain without a request id reaches no stamp, so only the plan's
        # own check stands between a bad context and the payment boundary
        with pytest.raises(MechError, match="could not be encoded"):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=True,
                priority_mech=OTHER,
                request_context={"seen": {1, 2}},
                top_up_budget=None,
            )
        # mixed-type keys encode as metadata but not as a sorted fingerprint,
        # and the trail sorts them after the send: refuse before paying
        with pytest.raises(MechError, match="could not be encoded"):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=True,
                priority_mech=OTHER,
                request_context={1: "a", "b": 2},
                top_up_budget=None,
            )
        assert not patched_mech.calls
        assert "mech_request_failed" not in audit_kinds(store_path)

    @pytest.mark.parametrize("restricted", [True, False])
    def test_offchain_digest_mismatch_is_refused(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        settings_store: SettingsStore,
        store_path: Path,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        restricted: bool,
    ) -> None:
        """A lying RPC's request id is refused, and nothing is signed.

        mech-client derives the id locally and raises RequestIdMismatch before
        the pre-sign hook when getRequestId disagrees; Connect reports that as
        not sent, in every mode, with no digest armed.
        """
        patched_mech.contract.request_id_override = b"\xee" * 32
        service, _ = self._restricted_mech_service(
            account, app_config, activity, settings_store
        )
        if not restricted:  # the default mode: the guard signs any digest
            settings_store.save(
                Settings(protected=Protected(mode=MODE_UNRESTRICTED, whitelist={}))
            )
        signed: list[bytes] = []

        def sign_digest(digest: bytes) -> str:
            signed.append(digest)
            return "0x"

        monkeypatch.setattr(
            service._signer,  # pylint: disable=protected-access
            "sign_digest",
            sign_digest,
        )
        with pytest.raises(MechNotSent, match="not sent: mismatch"):
            service.request(
                "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        assert "mech_offchain_digest" not in audit_kinds(store_path)
        assert signed == []

    def test_an_unreachable_rpc_in_id_derivation_keeps_its_words(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """mech-client's RequestIdRpcError names only the error class: it is said.

        It is raised before anything is signed, so the request is not sent and
        its request_id is free for the retry an RPC blip calls for.
        """
        words = (
            "Failed to derive the request id for nonce 5 (ConnectionError); "
            "see the log or the chained cause."
        )
        patched_mech.raises = RequestIdRpcError(words)
        with pytest.raises(MechNotSent) as refused:
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                request_id="r1",
                top_up_budget=None,
            )
        assert str(refused.value) == f"mech request not sent: {words}"
        patched_mech.raises = None
        assert (
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                request_id="r1",
                top_up_budget=None,
            ).get("replayed")
            is None
        )

    def test_restricted_auto_deposit_is_armed_via_allowance(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        settings_store: SettingsStore,
        store_path: Path,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """auto_deposit survives restricted mode: the top-up is pre-authorized.

        testchain is unknown to mech-client, so the tracker is injected; the
        allowance the flow arms is then consumed by exactly the safe->tracker
        payment mech-client's deposit path would send — once.
        """
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, False),
        )
        service, guard = self._restricted_mech_service(
            account, app_config, activity, settings_store
        )
        deposit = exec_transaction_calldata(TRACKER, value=10**16)
        send_request = patched_mech.send_request

        async def topped_up(**kwargs: t.Any) -> dict:
            # the 402 top-up mech-client sends inside the request
            guard.check_transaction(
                "testchain",
                SAFE,
                0,
                deposit,
                extra_rules=True,
                via_safe=True,
            )  # the one top-up
            with pytest.raises(GuardError, match="do not allow the safe to call"):
                guard.check_transaction(
                    "testchain", SAFE, 0, deposit, extra_rules=True, via_safe=True
                )
            return await send_request(**kwargs)

        monkeypatch.setattr(patched_mech, "send_request", topped_up)
        service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        assert patched_mech.calls[0]["auto_deposit"] is True
        armed = [
            entry
            for entry in audit_entries(store_path)
            if entry["kind"] == "mech_deposit_allowance"
        ]
        assert armed[0]["tracker"] == TRACKER
        assert armed[0]["amount_cap"] == str(_MAX_AUTO_DEPOSIT_RATIO * 10**16)

    def test_a_top_up_spends_only_its_own_request_s_grant(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        settings_store: SettingsStore,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """B is planned before A, A sends first: both 402 top-ups still pass.

        The guard consumes a deposit grant by its shape, not by who armed it.
        Armed when a request was planned, before the queue's lock, A's top-up
        spent B's grant, A's exit withdrew its own unused one, and B's top-up
        was then refused.
        """
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, False),
        )
        service, guard = self._restricted_mech_service(
            account, app_config, activity, settings_store
        )
        deposit = exec_transaction_calldata(TRACKER, value=10**16)
        send_request = patched_mech.send_request

        async def topped_up(**kwargs: t.Any) -> dict:
            guard.check_transaction(
                "testchain",
                SAFE,
                0,
                deposit,
                extra_rules=True,
                via_safe=True,
            )  # its 402 top-up
            return await send_request(**kwargs)

        monkeypatch.setattr(patched_mech, "send_request", topped_up)
        plan_b = service._prepare(  # pylint: disable=protected-access
            "tool",
            chain="testchain",
            legacy_on_chain=False,
            priority_mech=OTHER,
            auto_deposit=True,
            max_payment=None,
            request_context=None,
            top_up_budget=None,
        )
        service.request(
            "a", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        service._dispatch(  # pylint: disable=protected-access
            plan_b, "b", timeout=1, request_id=None, min_wait=0.0
        )
        assert [call["prompts"] for call in patched_mech.calls] == [("a",), ("b",)]
        assert not guard._deposit_allowances  # pylint: disable=protected-access

    @pytest.mark.parametrize(
        "case", ["price", "id-mismatch", "map-nonces", "rejected", "lost", "sent"]
    )
    def test_a_request_leaves_no_allowance_once_it_ends(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        settings_store: SettingsStore,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        case: str,
    ) -> None:
        """Every exit of the send withdraws the top-up armed for it.

        mech-client's price cap (MechPriceExceeded), its id check
        (RequestIdMismatch), a failed mapNonces read (MechNotSent), the mech's
        refusal (NonceRefused), a lost answer (MechAnswerUnknown) and a request
        sent with no 402: none may leave an allowance behind.
        """
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, False),
        )
        service, guard = self._restricted_mech_service(
            account, app_config, activity, settings_store
        )
        if case == "price":
            patched_mech.info = native_mech_info(10**18)  # above the default budget
        if case == "id-mismatch":
            patched_mech.contract.request_id_override = b"\xee" * 32
        if case == "map-nonces":

            def down(*_args: t.Any) -> int:
                raise ConnectionError("no RPC")

            monkeypatch.setattr(mech_module, "read_map_nonces", down)
        if case == "rejected":
            patched_mech.raises = OffchainRequestRejected(
                "HTTP 402",
                request_id="0x01",
                nonce=5,
                status=402,
                reason="Payment Required",
                unsent=[],
            )
        if case == "lost":
            patched_mech.raises_after_signing = ConnectionError("POST timed out")
        if case == "sent":
            service.request(
                "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        else:
            expected = {"lost": MechAnswerUnknown, "rejected": MechRefused}.get(
                case, MechNotSent
            )
            with pytest.raises(expected):
                service.request(
                    "q",
                    "tool",
                    chain="testchain",
                    priority_mech=OTHER,
                    top_up_budget=None,
                )
        deposit = exec_transaction_calldata(TRACKER, value=10**16)
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", SAFE, 0, deposit, extra_rules=True, via_safe=True
            )

    @pytest.mark.parametrize("wrapped", [False, True])
    def test_a_refused_top_up_after_the_402_keeps_the_posted_nonce_held(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        settings_store: SettingsStore,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        wrapped: bool,
    ) -> None:
        """The mech answered 402 and the signer refused the top-up: nothing was bought.

        The request was posted, so its nonce stays held and the next request
        takes the next one; Connect reports the mech's refusal, keeps no id
        pending, and withdraws what it armed. mech-client's agent-mode
        executor wraps the refusal in a bare Exception, which Connect unwraps.
        """
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, False),
        )
        service, guard = self._restricted_mech_service(
            account, app_config, activity, settings_store
        )
        refusal = SignerError("the operator's guardrail settings do not allow it")
        patched_mech.raises_after_signing = (
            _executor_wrapped(refusal) if wrapped else refusal
        )
        with pytest.raises(MechRefused, match="guardrail") as refused:
            service.request(
                "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        # a refused deposit is not a shortfall: the chat must not ask for funds
        assert not isinstance(refused.value, MechTopUpShortfall)
        assert "nonce stays held" in str(refused.value)
        assert "mech_request_rejected" in audit_kinds(app_config.store_path)
        assert not service._pending  # pylint: disable=protected-access
        deposit = exec_transaction_calldata(TRACKER, value=10**16)
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", SAFE, 0, deposit, extra_rules=True, via_safe=True
            )
        nonces = service._nonces  # pylint: disable=protected-access
        with nonces.reserve(
            "testchain", SAFE, OTHER, lambda: patched_mech.contract.nonce, timeout=1
        ) as slot:
            assert slot.nonce == patched_mech.contract.nonce + 1  # n stays held

    @pytest.mark.parametrize("request_id", [None, "dep-1"])
    def test_a_top_up_deposit_that_may_have_landed_is_spend_uncertain(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        request_id: str | None,
    ) -> None:
        """The 402 top-up's broadcast went unanswered: audited, never "not sent".

        The request was posted, so its nonce stays held; the deposit may have
        landed, so the error names its hash and makes no replay promise, and
        a caller's request_id is held as spend-uncertain rather than freed for
        a resend that could top up again.
        """
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, False),
        )
        deposit = "0x" + "d0" * 32
        patched_mech.raises_after_signing = _executor_wrapped(
            SendUnknown(deposit, held=False)
        )
        with pytest.raises(MechDepositUnknown) as lost:
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                request_id=request_id,
                top_up_budget=None,
            )
        assert deposit in str(lost.value)
        assert "request_id" not in str(lost.value)
        (audited,) = [
            e
            for e in audit_entries(store_path)
            if e["kind"] == "mech_deposit_unconfirmed"
        ]
        assert audited["tx_hash"] == deposit
        assert not mech_service._pending  # pylint: disable=protected-access
        nonces = mech_service._nonces  # pylint: disable=protected-access
        with nonces.reserve(
            "testchain", SAFE, OTHER, lambda: patched_mech.contract.nonce, timeout=1
        ) as slot:
            assert slot.nonce == patched_mech.contract.nonce + 1  # the POST holds n
            slot.answered("not_accepted", mech=OTHER, salt="", posted=False)
        if request_id is None:
            return
        sent = len(patched_mech.calls)
        patched_mech.raises_after_signing = None
        with pytest.raises(MechError, match="cannot tell whether it was paid for"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                request_id=request_id,
                top_up_budget=None,
            )
        assert len(patched_mech.calls) == sent

    def test_auto_deposit_cap_matches_mech_client(self) -> None:
        """The armed cap multiplies by the exact bound mech-client enforces.

        mech-client refuses a 402 shortfall above 10x the signed rate and
        deposits at most the shortfall; the allowance cap mirrors that bound,
        so a bump of the pinned mech-client that moves it must be seen here.
        """
        assert _MAX_AUTO_DEPOSIT_RATIO == 10

    def test_deposit_tracker_reads_mech_client_constants(self) -> None:
        """(tracker, is_token) resolves per payment type and fails closed."""
        native, is_token = deposit_tracker("gnosis", PaymentType.NATIVE.value)
        assert native is not None
        assert native.startswith("0x")
        assert is_token is False
        olas, is_token = deposit_tracker("gnosis", PaymentType.OLAS_TOKEN.value)
        assert olas is not None
        assert is_token is True
        # gnosis configures no USDC tracker: fail closed, not a zero address
        assert deposit_tracker("gnosis", PaymentType.USDC_TOKEN.value) == (None, False)
        # NVM subscription types are deliberately unsupported, like mech-client
        assert deposit_tracker("gnosis", PaymentType.NATIVE_NVM.value) == (None, False)
        # a chain mech-client does not know fails closed
        assert deposit_tracker("testchain", PaymentType.NATIVE.value) == (None, False)

    @staticmethod
    def _native_tracker(monkeypatch: pytest.MonkeyPatch) -> None:
        """Give the test chain a native balance tracker mech-client has none for."""
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, False),
        )

    def test_a_balance_below_one_call_is_prepaid_with_a_tenth_of_a_unit(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A safe that cannot prepay one call deposits the reference's amount.

        The mech admits a request only while the prepaid balance covers it, so
        a tenth of a whole unit goes in, not the one-call shortfall a 402
        would name: the balance stays ahead of the requests behind this one,
        and the request itself goes out afterwards. The request's own
        `max_payment` bounds what the mech is paid, not what the safe moves
        into its own prepaid balance.
        """
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 10**18  # what the safe itself holds
        cap = 4 * 10**16
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=cap,
            top_up_budget=None,
        )
        # read once to decide, once to see the deposit land
        assert patched_mech.prepaid.reads == [(SAFE, PaymentType.NATIVE)] * 2
        assert patched_mech.prepaid.deposits == [(NATIVE_PREPAID, "native")]
        assert len(fake_w3.eth.sent) == 1
        assert len(patched_mech.calls) == 1
        assert patched_mech.calls[0]["auto_deposit"] is True
        (prefund,) = [
            e for e in audit_entries(store_path) if e["kind"] == "mech_prefund"
        ]
        assert prefund["amount"] == str(NATIVE_PREPAID)
        assert prefund["balance"] == "0"
        assert prefund["tracker"] == TRACKER

    @pytest.mark.parametrize(
        ("expected_cost", "deposited"),
        [
            # priced at twice 1e16: 1.5e16 does not cover one call, so a
            # tenth of a whole unit goes in
            ({"asset": "native", "amount": str(ON_CHAIN_RATE)}, NATIVE_PREPAID),
            # unpriced: one call at the on-chain price is covered, no deposit
            (None, None),
        ],
    )
    def test_the_prefund_is_sized_from_the_signed_cap(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
        expected_cost: dict | None,
        deposited: int | None,
    ) -> None:
        """A priced mech holds the cap per call, so the balance is checked against it.

        The bar is the signed cap; what goes in is the reference's amount,
        which the cap does not size (B27).
        """
        self._native_tracker(monkeypatch)
        patched_mech.info = native_mech_info(ON_CHAIN_RATE)
        patched_mech.metadata = priced_manifest(expected_cost)
        patched_mech.prepaid.balance = ON_CHAIN_RATE * 3 // 2
        fake_w3.eth.balance = 10**18
        mech_service.request(
            "q",
            PRICED_TOOL,
            chain="testchain",
            priority_mech=OTHER,
            max_payment=10**18,
            top_up_budget=None,
        )
        expected = [] if deposited is None else [(deposited, "native")]
        assert patched_mech.prepaid.deposits == expected

    def test_a_balance_that_covers_a_call_is_left_alone(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A balance that already pays for the request deposits nothing.

        The mech's own rate is the bar, so a balance exactly at it needs no
        transaction at all — which is what makes one deposit carry several
        calls instead of each call paying for its own.
        """
        self._native_tracker(monkeypatch)
        fake_w3.eth.balance = 10**18
        patched_mech.prepaid.balance = 10**16  # exactly the mech's rate
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=None,
        )
        assert patched_mech.prepaid.reads == [(SAFE, PaymentType.NATIVE)]
        assert patched_mech.prepaid.deposits == []
        assert not fake_w3.eth.sent
        assert "mech_prefund" not in audit_kinds(store_path)

    @pytest.mark.parametrize(
        ("payment_type", "asset", "deposited"),
        [
            # OLAS has 18 decimals, so a tenth of a unit is the larger
            (PaymentType.OLAS_TOKEN, "olas", NATIVE_PREPAID),
            # this mech is priced far above a tenth of a USDC, so its own
            # price is what goes in
            (PaymentType.USDC_TOKEN, "usdc", 10**16),
        ],
    )
    def test_a_token_paid_mech_is_prepaid_through_the_token_deposit(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
        payment_type: PaymentType,
        asset: str,
        deposited: int,
    ) -> None:
        """A token-paid mech is prepaid the same way, through deposit(uint256).

        mech-client's deposit path covers both assets, so nothing about the
        asset is decided here: the deposit is the token's own call, and the
        top-up bound reads its amount out of that call rather than a value.
        What goes in is a tenth of a whole unit of the asset, or one call's
        price when that is more (B27), so the asset's decimals decide it.
        """
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, True),
        )
        monkeypatch.setattr(
            allowances_module, "payment_token", lambda kind, chain: PAYMENT_TOKEN
        )
        fake_w3.eth.contract = (  # type: ignore[attr-defined]
            lambda address, abi: erc20_holding(10**18)
        )
        patched_mech.info = (payment_type, 42, 10**16)
        patched_mech.prepaid.balance = 0
        cap = 3 * 10**16
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=cap,
            top_up_budget=None,
        )
        assert patched_mech.prepaid.reads == [(SAFE, payment_type)] * 2
        assert patched_mech.prepaid.deposits == [(deposited, asset)]
        assert len(fake_w3.eth.sent) == 2  # the approve, then the deposit

    def test_a_prepaid_deposit_is_clamped_to_what_the_safe_can_pay(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A safe that cannot pay the whole cap prepays what it can.

        mech-client refuses a deposit above the safe's own balance before
        anything is signed, so asking for the cap regardless would cost the
        request its deposit; and the operator's floor for the safe stays in
        place, since prepaid mech calls must not drain what every other
        action spends.
        """
        self._native_tracker(monkeypatch)
        app_config.fund_requirements = {
            "testchain": {"safe": {NATIVE_ASSET: {"threshold": 5 * 10**15, "topup": 0}}}
        }
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 2 * 10**16  # the safe holds less than the cap
        reads: list[str] = []
        read = allowances_module.asset_balance

        def counted(*args: t.Any) -> tuple[int, int]:
            reads.append(args[1])
            return read(*args)

        monkeypatch.setattr(allowances_module, "asset_balance", counted)
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=None,
        )
        # the balance less the operator's floor, not the 4 * 10**16 cap
        assert patched_mech.prepaid.deposits == [(15 * 10**15, "native")]
        assert len(patched_mech.calls) == 1
        # the prefund's own deposit is not held to the floor a second time
        assert reads == [NATIVE_ASSET]

    def test_a_prepaid_deposit_is_a_tenth_of_the_payment_asset(self) -> None:
        """B27's amount, asserted as exact integers against what the tool reports.

        A tenth of a whole unit of the payment asset is also the default
        `max_payment` the mech tools publish, so the two cannot drift.
        """
        native = PricedMech(OTHER, 42, 1, NATIVE_PAYMENT_TYPE)
        usdc = PricedMech(OTHER, 42, 1, PaymentType.USDC_TOKEN.value)
        assert allowances_module.prepaid_deposit(native) == NATIVE_PREPAID == 10**17
        assert allowances_module.prepaid_deposit(usdc) == USDC_PREPAID == 10**5
        assert mech_budget.DEFAULT_MAX_PAYMENT[PaymentType.NATIVE] == NATIVE_PREPAID
        assert mech_budget.DEFAULT_MAX_PAYMENT[PaymentType.USDC_TOKEN] == USDC_PREPAID
        # one call's price when that is more
        dear = PricedMech(OTHER, 42, 7 * NATIVE_PREPAID, NATIVE_PAYMENT_TYPE)
        assert allowances_module.prepaid_deposit(dear) == 7 * NATIVE_PREPAID

    @pytest.mark.parametrize(
        ("payment_type", "asset"),
        [
            (NATIVE_PAYMENT_TYPE, "native"),
            (PaymentType.USDC_TOKEN.value, "USDC"),
            (PaymentType.OLAS_TOKEN.value, "OLAS"),
        ],
    )
    def test_the_top_up_refusal_names_the_payment_asset(
        self, payment_type: str, asset: str
    ) -> None:
        """B16's top-up text names the asset, read from mech-client's predicates."""
        assert allowances_module.deposit_asset(payment_type) == asset

    def test_auto_deposit_off_with_a_short_balance_is_refused(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """B27: nothing may be deposited, so a balance short of one call is refused.

        The refusal is B16's no-prepaid text, before anything is sent or
        deposited, and a balance that does cover the call is left alone.
        """
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = ON_CHAIN_RATE - 1
        fake_w3.eth.balance = 10**18  # the safe could pay, were it allowed to
        with pytest.raises(MechNotSent, match=f"^{re.escape(texts.MECH_NO_PREPAID)}$"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                auto_deposit=False,
                top_up_budget=None,
            )
        assert patched_mech.prepaid.deposits == []
        assert not fake_w3.eth.sent
        assert not patched_mech.calls
        (blocked,) = [
            e
            for e in audit_entries(store_path)
            if e["kind"] == MECH_REQUEST_BLOCKED_KIND
        ]
        assert blocked["reason"] == "no-prepaid-balance"
        # a balance that covers the call is sent with no deposit at all
        patched_mech.prepaid.balance = ON_CHAIN_RATE
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            auto_deposit=False,
            top_up_budget=None,
        )
        assert patched_mech.prepaid.deposits == []
        assert len(patched_mech.calls) == 1

    def test_a_safe_that_cannot_cover_the_deposit_is_refused(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """B27: a safe that cannot cover the deposit is refused, not sent.

        The prepaid balance does not cover this call, so the mech would answer
        402, and the safe cannot pay the deposit that would clear it. Nothing
        is deposited and nothing is sent; the refusal is B16's top-up text,
        naming the payment asset.
        """
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 10**15  # the mech's rate is 10**16
        with pytest.raises(
            MechNotSent, match=f"^{re.escape(texts.MECH_DEPOSIT_FAILED('native'))}$"
        ):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=4 * 10**16,
                top_up_budget=None,
            )
        assert patched_mech.prepaid.deposits == []
        assert not fake_w3.eth.sent
        assert not patched_mech.calls

    def test_a_prepaid_deposit_mech_client_refuses_leaves_the_402_path(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """mech-client's own refusal, before anything is signed, is not a failure.

        Its deposit path checks the safe's balance itself and raises a plain
        refusal, which can still happen when the balance moves between the
        read and the deposit. Nothing was sent, so the request carries on and
        the mech names the shortfall if it must.
        """
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 10**18
        patched_mech.prepaid.deposit_error = ValueError(
            "Insufficient native token balance for deposit. Amount: 40000000000000000"
        )
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=None,
        )
        assert patched_mech.prepaid.deposits == []
        assert not fake_w3.eth.sent
        assert len(patched_mech.calls) == 1

    def test_a_prepaid_deposit_the_guard_refuses_leaves_the_402_path(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        settings_store: SettingsStore,
        store_path: Path,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A deposit the guard denies is refused, audited, and not the request's end.

        The deposit here pays the safe itself, which the guardrail's floor
        refuses in every mode, so nothing is signed: the refusal is audited
        as a blocked send and the request still goes out for the mech to
        name a shortfall for.
        """
        self._native_tracker(monkeypatch)
        service, _ = self._restricted_mech_service(
            account, app_config, activity, settings_store, fake_w3
        )
        patched_mech.prepaid.balance = 0
        patched_mech.prepaid.target = SAFE
        fake_w3.eth.balance = 10**18
        service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=None,
        )
        assert patched_mech.prepaid.deposits == []
        assert not fake_w3.eth.sent
        assert len(patched_mech.calls) == 1
        assert "blocked" in audit_kinds(store_path)
        assert "mech_prefund" not in audit_kinds(store_path)

    def test_restricted_mode_rearms_the_grant_a_prepaid_deposit_spent(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        settings_store: SettingsStore,
        store_path: Path,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Restricted mode still admits the mech's shortfall after a prepaid deposit.

        The guard spends a deposit allowance whole, so the prepaid deposit
        consumes the one the request armed. What is left of the cap is armed
        again, and only that: both deposits pass, and together they stay
        inside the request's deposit cap.
        """
        self._native_tracker(monkeypatch)
        service, _ = self._restricted_mech_service(
            account, app_config, activity, settings_store, fake_w3
        )
        prefund, shortfall = 10**16, 5 * 10**15
        patched_mech.prepaid.balance = 0
        patched_mech.top_up = shortfall  # the mech asks for one anyway
        fake_w3.eth.balance = prefund  # the safe can prepay this much
        service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=None,
        )
        assert patched_mech.prepaid.deposits == [(prefund, "native")]
        assert len(fake_w3.eth.sent) == 2  # the prepaid deposit and the shortfall
        caps = [
            e["amount_cap"]
            for e in audit_entries(store_path)
            if e["kind"] == "mech_deposit_allowance"
        ]
        # the cap (the prepaid deposit, above max_payment here), then its rest
        assert caps == [str(NATIVE_PREPAID), str(NATIVE_PREPAID - prefund)]
        assert "blocked" not in audit_kinds(store_path)

    def test_a_prepaid_deposit_draws_on_the_session_budget(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """What a prepaid deposit moves is drawn on the calling token's budget.

        It leaves the safe for a mech exactly as a 402 top-up does, so a
        token's mech session budget must see it before it is signed.
        """
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 10**18
        drawn: list[int] = []

        def budget(amount: int) -> str | None:
            """Record the draw and allow it."""
            drawn.append(amount)
            return None

        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=budget,
        )
        assert drawn == [NATIVE_PREPAID]

    def test_a_prefund_and_a_402_top_up_share_one_cap(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """What the prepaid deposit put in is what a 402 top-up may no longer.

        The cap bounds the request, not each deposit: a request that prepaid
        the whole cap and is still asked for a shortfall is refused, so no
        request moves more than that cap however the mech asks for it.
        """
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 10**18
        patched_mech.top_up = NATIVE_PREPAID  # the mech asks for one anyway
        with pytest.raises(MechRefused, match="above the 0 this request may still"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=4 * 10**16,
                top_up_budget=None,
            )
        assert patched_mech.prepaid.deposits == [(NATIVE_PREPAID, "native")]
        assert len(fake_w3.eth.sent) == 1  # the prepaid deposit, and nothing more
        (refused,) = [
            e for e in audit_entries(store_path) if e["kind"] == "mech_deposit_refused"
        ]
        assert refused["amount"] == str(NATIVE_PREPAID)

    def test_a_402_top_up_whose_receipt_times_out_is_a_deposit_of_unknown_outcome(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A timed-out receipt wait names the sent deposit, not a lost answer."""
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = ON_CHAIN_RATE  # nothing to prepay
        fake_w3.eth.balance = 10**18
        patched_mech.top_up = ON_CHAIN_RATE
        patched_mech.top_up_receipt_lost = True
        with pytest.raises(MechDepositUnknown) as lost:
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=4 * 10**16,
                top_up_budget=None,
            )
        (sent,) = fake_w3.eth.sent
        (audited,) = [
            e
            for e in audit_entries(store_path)
            if e["kind"] == "mech_deposit_unconfirmed"
        ]
        assert audited["tx_hash"] == lost.value.tx_hash
        assert lost.value.tx_hash.removeprefix("0x") == (
            Web3.keccak(sent).hex().removeprefix("0x")
        )
        queue = mech_service.queue
        assert queue.in_flight("testchain", SAFE, patched_mech.contract.nonce) == 1

    def test_a_request_timeout_after_a_top_up_is_not_the_deposit_s(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A TimeoutError that does not name the top-up's hash is left as it was."""
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = ON_CHAIN_RATE
        fake_w3.eth.balance = 10**18
        patched_mech.top_up = ON_CHAIN_RATE
        patched_mech.raises_after_signing = TimeoutError("the mech did not answer")
        with pytest.raises(MechAnswerUnknown):  # posted: the answer is lost
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=4 * 10**16,
                top_up_budget=None,
            )

    def test_a_402_top_up_the_budget_refuses_says_so(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A spent budget is its own refusal, so the chat can name its daily limit."""
        self._native_tracker(monkeypatch)
        # a balance that covers this call, so nothing is prepaid and the
        # budget is first drawn on the mech's 402
        patched_mech.prepaid.balance = ON_CHAIN_RATE
        fake_w3.eth.balance = 10**18
        patched_mech.top_up = 10**16
        with pytest.raises(MechRefused) as refused:
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=4 * 10**16,
                top_up_budget=lambda amount: "spent",
            )
        assert any(
            isinstance(link, TopUpBudgetSpent) for link in cause_chain(refused.value)
        )
        assert not fake_w3.eth.sent

    def test_a_top_up_past_the_cap_is_not_the_budget_s_refusal(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Only the budget's own refusal is TopUpBudgetSpent, never one past the cap."""
        self._native_tracker(monkeypatch)
        # a balance that covers this call, so nothing is prepaid and the
        # whole deposit cap is still there for the mech's shortfall to pass
        patched_mech.prepaid.balance = ON_CHAIN_RATE
        fake_w3.eth.balance = 10**18
        patched_mech.top_up = 2 * NATIVE_PREPAID  # above the request's deposit cap
        with pytest.raises(MechRefused, match="above the") as refused:
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=4 * 10**16,
                top_up_budget=lambda amount: "spent",
            )
        assert not any(
            isinstance(link, TopUpBudgetSpent) for link in cause_chain(refused.value)
        )
        assert not fake_w3.eth.sent

    @pytest.mark.parametrize("readable", [True, False])
    def test_a_402_top_up_never_digs_below_the_safe_s_floor(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
        readable: bool,
    ) -> None:
        """mech-client tops up the exact shortfall; Connect holds it to the floor.

        The 402 path knows nothing of the funds-manager floor the prefund
        leaves in the safe, so `check_top_up` refuses, before it is signed, a
        shortfall that would take the safe below it, and one whose balance
        cannot be read to show the floor holds. Nothing is sent, the refusal
        is audited, and the mech's refusal names the floor.
        """
        self._native_tracker(monkeypatch)
        # a balance that covers this call, so nothing is prepaid
        patched_mech.prepaid.balance = ON_CHAIN_RATE
        fake_w3.eth.balance = 10**18
        app_config.fund_requirements = {
            "testchain": {
                "safe": {
                    NATIVE_ASSET: {"threshold": 10**18 - ON_CHAIN_RATE // 2, "topup": 0}
                }
            }
        }
        if not readable:

            def unreadable(*_: object) -> t.NoReturn:
                raise ConnectionError("rpc down")

            monkeypatch.setattr(allowances_module, "asset_balance", unreadable)
        patched_mech.top_up = ON_CHAIN_RATE  # the mech asks anyway
        words = "below the floor" if readable else "could not be read"
        with pytest.raises(MechRefused, match=words):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=4 * 10**16,
                top_up_budget=None,
            )
        assert not fake_w3.eth.sent
        assert patched_mech.prepaid.deposits == []
        (refused,) = [
            e for e in audit_entries(store_path) if e["kind"] == "mech_deposit_refused"
        ]
        assert refused["amount"] == str(ON_CHAIN_RATE)
        assert words in refused["reason"]
        # both say it in the reference's words first
        assert refused["reason"].startswith(texts.MECH_DEPOSIT_FAILED("native") + ": ")

    def test_a_402_top_up_above_the_safe_s_floor_is_sent(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A shortfall the safe can pay above its floor is topped up as before."""
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = ON_CHAIN_RATE
        fake_w3.eth.balance = 10**18
        app_config.fund_requirements = {
            "testchain": {"safe": {NATIVE_ASSET: {"threshold": 10**17, "topup": 0}}}
        }
        patched_mech.top_up = ON_CHAIN_RATE
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=None,
        )
        assert len(fake_w3.eth.sent) == 1  # the 402's top-up
        assert len(patched_mech.calls) == 1

    def test_a_mech_s_reads_are_kept_until_a_402_drops_them(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A run of requests to one mech reads its metadata and report once.

        A 402 top-up says the balance or price the plan read may have moved,
        so the mech's reads are dropped and the next request reads again.
        """
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 10**18  # nothing to prepay
        fake_w3.eth.balance = 10**18
        metadata_reads: list[int] = []
        read = patched_mech.tool_manager.read_tools_metadata

        def counted(service_id: int) -> MetadataRead:
            metadata_reads.append(service_id)
            return read(service_id)

        monkeypatch.setattr(patched_mech.tool_manager, "read_tools_metadata", counted)
        ask = functools.partial(
            mech_service.request,
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=None,
        )
        ask()
        ask()
        assert (len(metadata_reads), len(patched_mech.report_calls)) == (1, 1)
        patched_mech.top_up = ON_CHAIN_RATE  # the mech asks for a top-up
        ask()
        assert len(fake_w3.eth.sent) == 1
        patched_mech.top_up = None
        ask()
        assert (len(metadata_reads), len(patched_mech.report_calls)) == (2, 2)

    def test_a_price_refusal_drops_the_mech_s_reads(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A price above the request's max_payment is read again next time."""
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 10**18
        patched_mech.info = native_mech_info(DEARER_PRICE)
        ask = functools.partial(
            mech_service.request,
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            top_up_budget=None,
        )
        with pytest.raises(MechError):
            ask(max_payment=DEFAULT_CAP)
        patched_mech.info = native_mech_info(ON_CHAIN_RATE)  # the price fell
        ask(max_payment=DEFAULT_CAP)
        assert len(patched_mech.calls) == 1

    def test_a_post_that_cannot_reach_the_mech_drops_its_reads(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A POST lost in transport ends as an unknown answer, and reads again.

        The off-chain endpoint the kept metadata named may have moved, so the
        next request must not POST to it again for the rest of the TTL.
        """
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 10**18
        fake_w3.eth.balance = 10**18
        metadata_reads: list[int] = []
        read = patched_mech.tool_manager.read_tools_metadata

        def counted(service_id: int) -> MetadataRead:
            metadata_reads.append(service_id)
            return read(service_id)

        monkeypatch.setattr(patched_mech.tool_manager, "read_tools_metadata", counted)
        ask = functools.partial(
            mech_service.request,
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=None,
        )
        ask()
        patched_mech.raises_after_signing = ConnectionError("connection refused")
        with pytest.raises(MechAnswerUnknown):
            ask()
        assert len(metadata_reads) == 1
        patched_mech.raises_after_signing = None
        ask()
        assert len(metadata_reads) == 2

    def _counted_price_reads(
        self, patched_mech: FakeMarketplaceService, monkeypatch: pytest.MonkeyPatch
    ) -> list[str]:
        """Count the mech's on-chain price reads."""
        reads: list[str] = []
        info = patched_mech.mech_info

        def counted(mech: str) -> t.Any:
            reads.append(mech)
            return info(mech)

        monkeypatch.setattr(patched_mech, "mech_info", counted)
        return reads

    @pytest.mark.parametrize("nonce_mode", MECH_NONCE_MODES)
    def test_a_402_after_a_price_rise_reads_the_price_again(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        monkeypatch: pytest.MonkeyPatch,
        nonce_mode: MechNonceMode,
    ) -> None:
        """The mech's refusal of a stale cap drops the kept price, in both modes."""
        app_config.mech_nonce_mode = nonce_mode
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 10**18
        reads = self._counted_price_reads(patched_mech, monkeypatch)
        ask = functools.partial(
            mech_service.request,
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=DEFAULT_CAP,
            top_up_budget=None,
        )
        ask()
        patched_mech.info = native_mech_info(2 * ON_CHAIN_RATE)  # the price doubled
        patched_mech.raises = OffchainRequestRejected(
            "HTTP 402",
            request_id="0x01",
            nonce=5,
            status=402,
            reason="Payment Required",
            unsent=[],
        )
        with pytest.raises(MechRefused):
            ask()
        assert len(reads) == 1
        patched_mech.raises = None
        ask()
        assert len(reads) == 2

    @pytest.mark.parametrize("failure", ["price", "rejected"])
    def test_mech_client_s_cap_and_a_refusal_drop_the_kept_price(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        failure: str,
    ) -> None:
        """A MechPriceExceeded or a MechRefused reads the price again next time."""
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 10**18
        reads = self._counted_price_reads(patched_mech, monkeypatch)
        ask = functools.partial(
            mech_service.request,
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=DEFAULT_CAP,
            top_up_budget=None,
        )
        ask()
        # mech-client's own cap check, or a refusal already typed as MechRefused
        error: Exception = (
            MechPriceExceeded("over", price=2, max_price=1)
            if failure == "price"
            else MechRefused("rule 'mech-request-rejected': no")
        )
        send = patched_mech.send_request
        failed: list[bool] = []

        async def once(**kwargs: object) -> dict:
            if not failed:
                failed.append(True)
                raise error
            return await send(**kwargs)

        monkeypatch.setattr(patched_mech, "send_request", once)
        with pytest.raises(MechError):
            ask()
        ask()
        assert len(reads) == 2  # read again after the failure

    @pytest.mark.parametrize(
        ("calls", "between", "sent"), [(10, 5, True), (12, 6, True), (10, 9, False)]
    )
    def test_a_draw_landing_before_the_prefund_refuses_only_what_the_402_cannot_pay(  # pylint: disable=too-many-arguments,too-many-locals
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
        calls: int,
        between: int,
        sent: bool,
    ) -> None:
        """A prefund draw refused by a later draw leaves room to the 402, or refuses."""
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        patched_mech.top_up = ON_CHAIN_RATE  # the 402's one call
        fake_w3.eth.balance = 10**18
        grants = grant_store("root")
        token = grants.mint(
            "root",
            auth_module.TokenGrant(
                scopes=("mech",),
                max_mech_payment_per_session=calls * ON_CHAIN_RATE,
                expires_at=TOKEN_EXPIRES_AT,
            ),
        )
        price = {"max_payment": ON_CHAIN_RATE}
        grants.authorize(token, "mech_request", price)  # this request's price
        budget = auth_module.mech_top_up_budget(grants, token)
        assert budget is not None
        raced = [False]

        def draw(amount: int) -> str | None:
            if not raced[0]:  # other requests' prices, authorized meanwhile
                raced[0] = True
                for _ in range(between):
                    grants.authorize(token, "mech_request", price)
            return budget(amount)

        request = functools.partial(
            mech_service.request,
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=ON_CHAIN_RATE,
            top_up_budget=SessionBudget(draw, budget.headroom),
        )
        if sent:
            request()
            assert len(patched_mech.calls) == 1
            assert patched_mech.prepaid.deposits == []  # the 402 paid it
            assert MECH_REQUEST_BLOCKED_KIND not in audit_kinds(store_path)
            return
        with pytest.raises(MechNotSentFinal, match="nothing was sent$") as refused:
            request()
        assert any(
            isinstance(link, TopUpBudgetSpent) for link in cause_chain(refused.value)
        )
        assert not patched_mech.calls
        assert not fake_w3.eth.sent
        assert "mech_deposit_refused" in audit_kinds(store_path)
        (blocked,) = [
            e
            for e in audit_entries(store_path)
            if e["kind"] == MECH_REQUEST_BLOCKED_KIND
        ]
        assert blocked["reason"] == "top-up-budget-spent"
        assert "has 0 left" in blocked["detail"]

    def test_a_bare_draw_refusing_the_prefund_refuses_the_call_unsent(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A draw that says nothing of its room and refuses is taken at its word."""
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 10**18
        refusal = "rule 'token-mech-session-cap': nothing left this session"
        with pytest.raises(
            MechNotSentFinal, match="mech budget refused the .*; nothing was sent$"
        ):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=4 * 10**16,
                top_up_budget=lambda amount: refusal,
            )
        assert patched_mech.prepaid.deposits == []
        assert not fake_w3.eth.sent
        assert not patched_mech.calls
        assert MECH_REQUEST_BLOCKED_KIND in audit_kinds(store_path)

    def test_a_refused_prefund_the_402_would_not_need_refuses_nothing(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        test_signer: Signer,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A bare draw refusing a prefund this call does not need refuses nothing."""
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        self._native_tracker(monkeypatch)
        allowances = mech_service._allowances  # pylint: disable=protected-access
        # covers this call (an explicit request owes the 402 nothing), not the
        # one in flight, so a prefund is still tried
        patched_mech.prepaid.balance = ON_CHAIN_RATE
        fake_w3.eth.balance = 10**18
        patched_mech.signer = MechSigner(
            test_signer, "testchain", allowances.check_top_up
        )
        patched_mech.safe_address = SAFE
        drawn: list[int] = []

        def refuse(amount: int) -> str:
            drawn.append(amount)
            return "rule 'token-mech-session-cap': nothing left this session"

        plan = request_plan(
            PricedMech(OTHER, 42, ON_CHAIN_RATE, NATIVE_PAYMENT_TYPE),
            max_payment=4 * 10**16,
            service=patched_mech,
            top_up_budget=refuse,
        )
        allowances.prefund(plan, SAFE, lambda: 1)  # not refused: the send goes on
        assert drawn  # the prefund's draw was asked for, and refused
        assert patched_mech.prepaid.deposits == []

    def test_a_refusal_with_room_left_does_not_say_below(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """The refusal says "below" only of a headroom that is below what is needed."""
        allowances = mech_service._allowances  # pylint: disable=protected-access
        plan = t.cast(RequestPlan, SimpleNamespace(chain="testchain", tool="tool"))
        for headroom, says in [
            (10, "has 10 left, below the 20"),
            (30, "refused the 20"),
        ]:
            with pytest.raises(MechNotSentFinal, match=says):
                allowances._refuse_over_budget(  # pylint: disable=protected-access
                    plan, headroom, 20
                )

    @pytest.mark.parametrize(
        ("mode", "owed"),
        [
            (MECH_NONCE_MODE_EXPLICIT, ON_CHAIN_RATE // 2),
            (MECH_NONCE_MODE_SEQUENTIAL, 3 * ON_CHAIN_RATE // 2),
        ],
    )
    @pytest.mark.parametrize("short_by", [0, 1])
    def test_a_budget_is_held_to_what_the_mech_will_ask_of_this_call(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        test_signer: Signer,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
        mode: str,
        owed: int,
        short_by: int,
    ) -> None:
        """A budget is refused below what the mech's 402 asks, and served at it."""
        app_config.mech_nonce_mode = t.cast(t.Any, mode)
        self._native_tracker(monkeypatch)
        allowances = mech_service._allowances  # pylint: disable=protected-access
        patched_mech.prepaid.balance = ON_CHAIN_RATE // 2
        fake_w3.eth.balance = 10**18
        patched_mech.signer = MechSigner(
            test_signer, "testchain", allowances.check_top_up
        )
        patched_mech.safe_address = SAFE
        budget = _CappedBudget(owed - short_by)
        plan = request_plan(
            PricedMech(OTHER, 42, ON_CHAIN_RATE, NATIVE_PAYMENT_TYPE),
            max_payment=4 * 10**16,
            service=patched_mech,
            top_up_budget=budget.session(),
        )
        if short_by:
            with pytest.raises(MechNotSentFinal, match=f"below the {owed} "):
                allowances.prefund(plan, SAFE, lambda: 1)
            assert patched_mech.prepaid.deposits == []
        else:
            allowances.prefund(plan, SAFE, lambda: 1)
            assert patched_mech.prepaid.deposits == [(owed, "native")]

    def test_a_bare_draw_says_nothing_of_its_headroom(self) -> None:
        """Only a `SessionBudget` says what it has left; a bare draw says nothing."""
        assert budget_headroom(None) is None
        assert budget_headroom(lambda amount: None) is None
        assert budget_headroom(SessionBudget(lambda amount: None, lambda: 7)) == 7

    @pytest.mark.parametrize(("draws_prices", "calls"), [(True, 2), (False, 3)])
    def test_a_prepaid_deposit_is_sized_to_the_session_budget(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
        draws_prices: bool,
        calls: int,
    ) -> None:
        """A session budget below the prepaid amount gets a deposit it can pay."""
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 10**18
        budget = _CappedBudget(3 * ON_CHAIN_RATE)  # below NATIVE_PREPAID
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=budget.session(draws_prices=draws_prices),
        )
        assert patched_mech.prepaid.deposits == [(calls * ON_CHAIN_RATE, "native")]
        assert budget.drawn == [calls * ON_CHAIN_RATE]
        assert len(patched_mech.calls) == 1
        kinds = audit_kinds(store_path)
        assert "mech_prefund" in kinds
        assert "mech_deposit_refused" not in kinds

    @pytest.mark.parametrize(("calls", "served"), [(5, 2), (10, 5), (30, 15)])
    def test_a_token_cap_serves_half_its_calls_and_leaves_nothing_prepaid(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
        calls: int,
        served: int,
    ) -> None:
        """A token's cap pays each call's price and deposits, so it deposits half."""
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 10**18
        grants = grant_store("root")
        token = grants.mint(
            "root",
            auth_module.TokenGrant(
                scopes=("mech",),
                max_mech_payment_per_session=calls * ON_CHAIN_RATE,
                expires_at=TOKEN_EXPIRES_AT,
            ),
        )
        done = 0
        while True:
            try:  # the price, drawn as the auth layer does
                grants.authorize(token, "mech_request", {"max_payment": ON_CHAIN_RATE})
            except auth_module.GrantRefused:
                break
            try:
                mech_service.request(
                    "q",
                    "tool",
                    chain="testchain",
                    priority_mech=OTHER,
                    max_payment=4 * 10**16,
                    top_up_budget=auth_module.mech_top_up_budget(grants, token),
                )
            except MechNotSentFinal:
                break
            done += 1
            patched_mech.prepaid.balance -= ON_CHAIN_RATE  # the mech settles it
            patched_mech.contract.nonce += 1
        assert done == served
        deposited = sum(amount for amount, _ in patched_mech.prepaid.deposits)
        assert deposited == served * ON_CHAIN_RATE
        assert patched_mech.prepaid.balance == 0

    def test_a_budget_short_of_one_call_s_top_up_is_refused_unsent(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A budget that cannot pay one call's top-up refuses before the POST."""
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 10**18
        budget = _CappedBudget(ON_CHAIN_RATE - 1)
        with pytest.raises(MechNotSentFinal, match="nothing was sent") as refused:
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=4 * 10**16,
                top_up_budget=budget.session(),
            )
        assert any(
            isinstance(link, TopUpBudgetSpent) for link in cause_chain(refused.value)
        )
        assert budget.drawn == []
        assert patched_mech.prepaid.deposits == []
        assert not fake_w3.eth.sent
        assert not patched_mech.calls
        (blocked,) = [
            e
            for e in audit_entries(store_path)
            if e["kind"] == MECH_REQUEST_BLOCKED_KIND
        ]
        assert blocked["reason"] == "top-up-budget-spent"
        assert "mech_deposit_allowance" not in audit_kinds(store_path)
        # a balance that covers this call needs no top-up: sent, nothing prepaid
        patched_mech.prepaid.balance = ON_CHAIN_RATE
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=budget.session(),
        )
        assert patched_mech.prepaid.deposits == []
        assert len(patched_mech.calls) == 1

    def test_a_prepaid_deposit_the_rpc_never_answered_is_reported(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A prepaid deposit that may have landed stops the request, named.

        Nothing downstream can tell whether it moved funds, so it is reported
        with its hash and audited instead of being read as a deposit that
        never happened, which would send the request on to pay again.
        """
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 10**18
        deposit = "0x" + "d1" * 32

        def unanswered(amount: int) -> str:
            """Fail the deposit's broadcast the way an unanswered RPC does."""
            raise _executor_wrapped(SendUnknown(deposit, held=False))

        monkeypatch.setattr(patched_mech.prepaid, "deposit_native", unanswered)
        with pytest.raises(MechDepositUnknown) as lost:
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=4 * 10**16,
                top_up_budget=None,
            )
        assert deposit in str(lost.value)
        assert not patched_mech.calls  # the request never reached the mech
        (audited,) = [
            e
            for e in audit_entries(store_path)
            if e["kind"] == "mech_deposit_unconfirmed"
        ]
        assert audited["tx_hash"] == deposit

    def test_a_prepaid_balance_that_cannot_be_read_prepays_nothing(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A chain read that fails costs the request nothing.

        Without the balance there is no deciding what to prepay, and the
        mech still names its shortfall over HTTP 402, so the request goes
        out rather than failing on a read.
        """
        self._native_tracker(monkeypatch)

        def unreadable(address: str, payment_type: PaymentType) -> int:
            """Fail the balance read the way an unreachable RPC does."""
            raise TimeoutError("the RPC did not answer")

        monkeypatch.setattr(patched_mech.prepaid, "check_balance", unreadable)
        fake_w3.eth.balance = 10**18
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=None,
        )
        assert patched_mech.prepaid.deposits == []
        assert not fake_w3.eth.sent
        assert len(patched_mech.calls) == 1

    def test_a_payment_type_with_no_prepaid_deposit_is_left_to_the_mech(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A payment type Connect does not deposit for reads no balance at all.

        mech-client deposits for the native asset, OLAS and USDC; anything
        else, an NVM subscription or a type a later release adds, has no
        deposit here and its shortfall stays the mech's business.
        """
        self._native_tracker(monkeypatch)
        patched_mech.info = (PaymentType.TOKEN_NVM_USDC, 42, 10**16)
        patched_mech.prepaid.balance = 0
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=None,
        )
        assert patched_mech.prepaid.reads == []
        assert patched_mech.prepaid.deposits == []
        assert not fake_w3.eth.sent

    def test_a_prepaid_deposit_that_moved_nothing_leaves_the_whole_cap(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A deposit whose receipt left the balance alone counts for nothing.

        mech-client answers a transaction hash without reading its receipt's
        status, so the balance is what says the deposit happened. A reverted
        one is not recorded and takes none of the cap: the mech's shortfall
        can still be paid in full.
        """
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        patched_mech.prepaid.credits = False  # the deposit reverts
        fake_w3.eth.balance = 10**18
        cap = 4 * 10**16
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=cap,
            top_up_budget=None,
        )
        assert patched_mech.prepaid.deposits == [(NATIVE_PREPAID, "native")]
        assert "mech_prefund" not in audit_kinds(store_path)
        caps = [
            e["amount_cap"]
            for e in audit_entries(store_path)
            if e["kind"] == "mech_deposit_allowance"
        ]
        # the send may still deposit all of the cap
        assert caps == [str(NATIVE_PREPAID)] * 2

    def test_a_prepaid_deposit_whose_receipt_is_lost_is_spend_uncertain(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A deposit that reached the chain and then failed stops the request.

        The receipt wait can time out on a transaction that is mined all the
        same, so what became of the deposit is unknown: it is audited and
        named, and the request never takes a marketplace nonce, so the
        caller's own id is still its own.
        """
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        patched_mech.prepaid.after_send_error = TimeoutError("receipt not in 300s")
        fake_w3.eth.balance = 10**18
        with pytest.raises(MechDepositUnknown) as lost:
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=4 * 10**16,
                top_up_budget=None,
            )
        assert not patched_mech.calls
        (audited,) = [
            e
            for e in audit_entries(store_path)
            if e["kind"] == "mech_deposit_unconfirmed"
        ]
        assert len(audited["tx_hash"]) == 66
        assert audited["tx_hash"] in str(lost.value)

    def test_a_mech_priced_above_the_budget_is_refused_before_any_deposit(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        settings_store: SettingsStore,
        store_path: Path,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A mech that cannot be paid at all is refused while the request is planned.

        Its price is above the budget, so no deposit could ever let the mech
        serve it: the refusal comes before any balance is read, any grant is
        armed and anything is drawn, and names the budget to raise.
        """
        self._native_tracker(monkeypatch)
        service, guard = self._restricted_mech_service(
            account, app_config, activity, settings_store, fake_w3
        )
        patched_mech.prepaid.balance = 0
        drawn: list[int] = []
        with pytest.raises(
            MechNotSent,
            match="^refused before payment: mech price 10000000000000000 exceeds max_payment 5000000000000000$",
        ):
            service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=5 * 10**15,  # the mech charges 10**16
                top_up_budget=drawn.append,
            )
        assert patched_mech.prepaid.reads == []
        assert patched_mech.prepaid.deposits == []
        assert drawn == []
        assert not guard._deposit_allowances  # pylint: disable=protected-access
        kinds = audit_kinds(store_path)
        assert MECH_REQUEST_BLOCKED_KIND in kinds
        assert "mech_prefund" not in kinds
        assert "mech_deposit_allowance" not in kinds

    def test_requests_in_flight_raise_the_bar_the_balance_must_clear(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A balance owed to delivered requests is not a balance that covers this one.

        A mech admits a request on the balance it reads and settles what it
        has delivered afterwards, so slots the allocator still holds at or
        above the settled nonce will each take their price out of a balance
        that still shows it. Two held slots and two calls' worth of balance
        is a shortfall, not a surplus.
        """
        self._native_tracker(monkeypatch)
        nonces = mech_service._nonces  # pylint: disable=protected-access
        for _ in range(2):
            with nonces.reserve(
                "testchain",
                SAFE,
                OTHER,
                lambda: patched_mech.contract.nonce,
                timeout=1,
            ) as slot:
                slot.answered("accepted", mech=OTHER, salt="s", posted=True)
        patched_mech.prepaid.balance = 2 * 10**16  # two calls at the 10**16 rate
        fake_w3.eth.balance = 10**18
        cap = 4 * 10**16
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=cap,
            top_up_budget=None,
        )
        assert patched_mech.prepaid.deposits == [(NATIVE_PREPAID, "native")]

    def test_a_prepaid_deposit_is_counted_across_mech_client_s_resends(
        self,
        mech_service: MechService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A resend of the request does not hand its cap back.

        mech-client resends a request on a 503 under a new hook that carries
        what the request has deposited, and bounds those deposits by one
        max_price. The prepaid deposit is handed to that hook, so both bounds
        count it: the resend may deposit only the rest of the cap.
        """
        self._native_tracker(monkeypatch)
        allowances = mech_service._allowances  # pylint: disable=protected-access
        priced = PricedMech(OTHER, 42, 10**16, NATIVE_PAYMENT_TYPE)
        cap, prepaid = 4 * 10**16, 3 * 10**16
        bound = NATIVE_PREPAID  # the deposit cap here: above this max_payment
        plan = request_plan(
            priced, max_payment=cap, prefunded=Prefunded(amount=prepaid)
        )
        hook = PreSignHook()
        with allowances.auto_deposit_armed(plan, hook):
            pass
        assert hook.deposited == prepaid  # mech-client's own bound counts it too
        resend = PreSignHook(deposited=hook.deposited)  # as a resend's hook starts
        with allowances.auto_deposit_armed(plan, resend):
            over = exec_transaction_calldata(TRACKER, value=bound - prepaid + 1)
            with pytest.raises(SignerError, match=f"above the {bound - prepaid} "):
                allowances.check_top_up("testchain", SAFE, over)
            allowances.check_top_up(
                "testchain",
                SAFE,
                exec_transaction_calldata(TRACKER, value=bound - prepaid),
            )
        assert resend.deposited == prepaid  # handed over once, not once per send

    def test_one_chain_s_deposits_are_armed_one_request_at_a_time(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        test_signer: Signer,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A request prepaying cannot disarm the bound of one already sending.

        The bound and the guard's grant are per chain, and the prepaid
        deposit is made outside the safe's queue lock, so without a lock of
        their own one request would overwrite and then withdraw the other's
        and a top-up would be signed against no bound at all.
        """
        self._native_tracker(monkeypatch)
        allowances = mech_service._allowances  # pylint: disable=protected-access
        priced = PricedMech(OTHER, 42, 10**16, NATIVE_PAYMENT_TYPE)
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 10**18
        patched_mech.signer = MechSigner(
            test_signer, "testchain", allowances.check_top_up
        )
        patched_mech.safe_address = SAFE
        prepaying = request_plan(priced, max_payment=4 * 10**16, service=patched_mech)
        other = threading.Thread(
            target=allowances.prefund, args=(prepaying, SAFE, lambda: 0)
        )
        sending = request_plan(priced, max_payment=2 * 10**16)
        with allowances.auto_deposit_armed(sending, PreSignHook()):
            other.start()
            other.join(0.3)  # long enough to prepay, were it not for the lock
            assert prepaying.prefunded.amount == 0
            over = exec_transaction_calldata(TRACKER, value=NATIVE_PREPAID + 1)
            with pytest.raises(SignerError, match=f"above the {NATIVE_PREPAID} "):
                allowances.check_top_up("testchain", SAFE, over)
        other.join(5)
        # once the lock was free; what goes in is the reference's amount
        assert prepaying.prefunded.amount == NATIVE_PREPAID

    def test_a_token_approve_whose_receipt_is_lost_did_not_prepay(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """An approve that reached the chain is not a payment that may have landed.

        mech-client approves the tracker before it pays it, so a receipt wait
        that times out on the approve leaves the prepaid balance exactly as
        it was: the request carries on to the 402 path instead of stopping
        with a deposit it cannot account for.
        """
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, True),
        )
        monkeypatch.setattr(
            allowances_module, "payment_token", lambda kind, chain: PAYMENT_TOKEN
        )
        fake_w3.eth.contract = (  # type: ignore[attr-defined]
            lambda address, abi: erc20_holding(2 * 10**16, decimals=6)
        )
        patched_mech.info = (PaymentType.USDC_TOKEN, 42, 10**16)
        patched_mech.prepaid.balance = 0
        patched_mech.prepaid.approve_error = TimeoutError("receipt not in 300s")
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=None,
        )
        assert patched_mech.prepaid.deposits == []
        assert len(fake_w3.eth.sent) == 1  # the approve, and no payment after it
        assert len(patched_mech.calls) == 1
        kinds = audit_kinds(store_path)
        assert "mech_deposit_unconfirmed" not in kinds
        assert "mech_prefund" not in kinds

    @pytest.mark.parametrize("says_headroom", [False, True])
    def test_a_token_deposit_refused_after_its_approve_did_not_prepay(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
        says_headroom: bool,
    ) -> None:
        """An approve that was sent is not a payment that may have landed.

        mech-client's token deposit approves the tracker first, so a deposit
        the budget then refuses leaves an approve on the chain and nothing
        paid. A budget left short of what the 402 asks (or a bare draw that
        says nothing of its room) refuses it unsent, and says the approve
        went out rather than that nothing did.
        """
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, True),
        )
        monkeypatch.setattr(
            allowances_module, "payment_token", lambda kind, chain: PAYMENT_TOKEN
        )
        fake_w3.eth.contract = (  # type: ignore[attr-defined]
            lambda address, abi: erc20_holding(10**18)
        )
        patched_mech.info = (PaymentType.OLAS_TOKEN, 42, 10**16)
        patched_mech.prepaid.balance = 0
        refusal = "rule 'token-mech-session-cap': nothing left this session"
        left = [NATIVE_PREPAID]  # read once as room, then spent by another draw

        def draw(amount: int) -> str:
            left[0] = 0
            return refusal

        request = functools.partial(
            mech_service.request,
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=(
                SessionBudget(draw, lambda: left[0]) if says_headroom else draw
            ),
        )
        with pytest.raises(
            MechNotSentFinal,
            match=r"the request was not sent \(only the token's approve was\)",
        ):
            request()
        assert not patched_mech.calls
        assert patched_mech.prepaid.deposits == []
        assert len(fake_w3.eth.sent) == 1  # the approve, and no deposit
        kinds = audit_kinds(store_path)
        assert "mech_deposit_unconfirmed" not in kinds
        assert "mech_prefund" not in kinds

    def test_a_cap_below_the_mech_s_price_prepays_nothing(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A request that can never pay the mech deposits nothing toward it.

        `_prepare` refuses such a request before it is sent; this is the
        deposit's own guard, so no caller of it can waste a deposit on a mech
        the request could not pay for anyway.
        """
        self._native_tracker(monkeypatch)
        allowances = mech_service._allowances  # pylint: disable=protected-access
        priced = PricedMech(OTHER, 42, 10**16, NATIVE_PAYMENT_TYPE)
        patched_mech.prepaid.balance = 6 * 10**15
        plan = request_plan(priced, max_payment=5 * 10**15)
        allowances.prefund(plan, SAFE, lambda: 0)
        assert plan.prefunded.amount == 0
        assert patched_mech.prepaid.reads == []

    def test_two_prepaying_requests_on_one_chain_make_one_deposit(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        test_signer: Signer,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Two requests prepaying at once do not both deposit the cap.

        The balance one of them decides on is spent by the deposit it makes,
        so the chain's deposit lock covers the read as well: the second reads
        the balance the first left and finds it covered.
        """
        self._native_tracker(monkeypatch)
        allowances = mech_service._allowances  # pylint: disable=protected-access
        priced = PricedMech(OTHER, 42, 10**16, NATIVE_PAYMENT_TYPE)
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 10**18
        patched_mech.signer = MechSigner(
            test_signer, "testchain", allowances.check_top_up
        )
        patched_mech.safe_address = SAFE
        cap = 4 * 10**16
        plans = [
            request_plan(priced, max_payment=cap, service=patched_mech)
            for _ in range(2)
        ]
        threads = [
            threading.Thread(target=allowances.prefund, args=(plan, SAFE, lambda: 0))
            for plan in plans
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
            assert not thread.is_alive()
        assert patched_mech.prepaid.deposits == [(NATIVE_PREPAID, "native")]
        assert sorted(plan.prefunded.amount for plan in plans) == [0, NATIVE_PREPAID]

    def test_a_prepaid_deposit_that_moved_nothing_returns_its_draw(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        test_signer: Signer,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A deposit that moved nothing leaves the session budget whole.

        The budget is drawn before the deposit is signed, which is what
        bounds it; a deposit that reverted spent none of it, so the draw is
        given back instead of standing against the rest of the session.
        """
        self._native_tracker(monkeypatch)
        allowances = mech_service._allowances  # pylint: disable=protected-access
        priced = PricedMech(OTHER, 42, 10**16, NATIVE_PAYMENT_TYPE)
        session = 2 * NATIVE_PREPAID  # room for the deposit and for the check below
        grants = grant_store("root")
        token = grants.mint(
            "root",
            auth_module.TokenGrant(
                scopes=("mech",),
                max_mech_payment_per_session=session,
                expires_at=TOKEN_EXPIRES_AT,
            ),
        )

        def budget(amount: int) -> str | None:
            """Draw on the token's mech session budget, as the mount does."""
            try:
                grants.draw_mech_top_up(token, amount)
            except auth_module.GrantRefused as e:
                return e.message
            return None

        patched_mech.prepaid.balance = 0
        patched_mech.prepaid.credits = False  # the deposit reverts
        fake_w3.eth.balance = 10**18
        patched_mech.signer = MechSigner(
            test_signer, "testchain", allowances.check_top_up
        )
        patched_mech.safe_address = SAFE
        plan = request_plan(
            priced,
            max_payment=4 * 10**16,
            service=patched_mech,
            top_up_budget=budget,
        )
        allowances.prefund(plan, SAFE, lambda: 0)
        assert patched_mech.prepaid.deposits == [(NATIVE_PREPAID, "native")]
        assert plan.prefunded.amount == 0
        grants.draw_mech_top_up(token, session)  # the whole session is still there

    def test_a_token_safe_floor_is_left_in_the_safe(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The operator's floor for the safe is per asset, and so is the clamp.

        A token-paid mech is prepaid out of the safe's balance of that token,
        less what the operator's `safe` requirement for that token asks the
        safe to keep.
        """
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, True),
        )
        monkeypatch.setattr(
            allowances_module, "payment_token", lambda kind, chain: PAYMENT_TOKEN
        )
        # 0.06 USDC held, 0.01 of it the operator's floor, against a mech
        # priced at 0.01: a tenth of a USDC is what the deposit wants
        fake_w3.eth.contract = (  # type: ignore[attr-defined]
            lambda address, abi: erc20_holding(6 * 10**4, decimals=6)
        )
        app_config.fund_requirements = {
            "testchain": {"safe": {PAYMENT_TOKEN: {"threshold": 10**4, "topup": 0}}}
        }
        patched_mech.info = (PaymentType.USDC_TOKEN, 42, 10**4)
        patched_mech.prepaid.balance = 0
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**4,
            top_up_budget=None,
        )
        # the token balance less the token's floor, not the whole USDC_PREPAID
        assert USDC_PREPAID == 10**5 > 5 * 10**4
        assert patched_mech.prepaid.deposits == [(5 * 10**4, "usdc")]

    def test_a_request_without_a_slot_yet_still_counts_as_in_flight(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        test_signer: Signer,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A request between its deposit and its nonce is still a request in flight.

        The allocator shows a request only once it has reserved its slot, and
        the deposit lock is released before that, so the next request to
        prepay would read a bar one call too low and leave a delivery unpaid.
        """
        self._native_tracker(monkeypatch)
        allowances = mech_service._allowances  # pylint: disable=protected-access
        priced = PricedMech(OTHER, 42, 10**16, NATIVE_PAYMENT_TYPE)
        nonces = mech_service._nonces  # pylint: disable=protected-access
        with nonces.reserve(
            "testchain", SAFE, OTHER, lambda: patched_mech.contract.nonce, timeout=1
        ) as slot:  # one request the mech has already accepted
            slot.answered("accepted", mech=OTHER, salt="s", posted=True)
        patched_mech.prepaid.balance = 2 * 10**16  # two calls at the 10**16 rate
        fake_w3.eth.balance = 10**18
        patched_mech.signer = MechSigner(
            test_signer, "testchain", allowances.check_top_up
        )
        patched_mech.safe_address = SAFE

        def in_flight() -> int:
            """Count the slots of record, as the send does."""
            return mech_service.queue.in_flight(
                "testchain", SAFE, patched_mech.contract.nonce
            )

        cap = 4 * 10**16
        first = request_plan(priced, max_payment=cap, service=patched_mech)
        second = request_plan(priced, max_payment=cap, service=patched_mech)
        allowances.prefund(first, SAFE, in_flight)
        assert patched_mech.prepaid.deposits == []  # two calls owed, two covered
        # the first holds no slot of record yet: three are owed now
        allowances.prefund(second, SAFE, in_flight)
        assert patched_mech.prepaid.deposits == [(NATIVE_PREPAID, "native")]
        count = allowances._unreserved_count  # pylint: disable=protected-access
        assert count("testchain") == 2
        allowances.prefund(second, SAFE, in_flight)  # counted once, not per call
        assert count("testchain") == 2
        assert patched_mech.prepaid.deposits == [(NATIVE_PREPAID, "native")]
        # and only until the request is done with, whatever became of it
        allowances.revoke(second.armed)
        assert count("testchain") == 1
        allowances.revoke(first.armed)
        assert count("testchain") == 0

    @pytest.mark.parametrize(
        ("auto_deposit", "safe_holds", "refusal"),
        [
            (True, ON_CHAIN_RATE // 2, "auto_deposit failed"),  # this call, not two
            (False, 10**18, "prepaid"),
        ],
    )
    def test_sequential_mode_holds_every_check_to_the_in_flight_gap(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
        auto_deposit: bool,
        safe_holds: int,
        refusal: str,
    ) -> None:
        """In sequential mode the safe and auto_deposit checks use the gap too."""
        self._native_tracker(monkeypatch)
        nonces = mech_service._nonces  # pylint: disable=protected-access
        with nonces.reserve(
            "testchain", SAFE, OTHER, lambda: patched_mech.contract.nonce, timeout=1
        ) as slot:
            slot.answered("accepted", mech=OTHER, salt="s", posted=True)
        patched_mech.prepaid.balance = (
            ON_CHAIN_RATE // 2 if auto_deposit else ON_CHAIN_RATE
        )
        fake_w3.eth.balance = safe_holds
        with pytest.raises(MechNotSent, match=refusal):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=4 * 10**16,
                auto_deposit=auto_deposit,
                top_up_budget=None,
            )
        assert not patched_mech.calls
        assert patched_mech.prepaid.deposits == []

    def test_a_safe_with_nothing_to_spend_sends_no_empty_deposit(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        app_config: AppConfig,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A deposit of nothing is not sent.

        The balance covers this call but not the requests in flight, and the
        safe has nothing left to put in: there is no deposit to make, and a
        transaction moving zero would cost gas for it. An explicit request is
        admitted on that balance (in sequential mode it would be refused).
        """
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        self._native_tracker(monkeypatch)
        nonces = mech_service._nonces  # pylint: disable=protected-access
        with nonces.reserve(
            "testchain", SAFE, OTHER, lambda: patched_mech.contract.nonce, timeout=1
        ) as slot:
            slot.answered("accepted", mech=OTHER, salt="s", posted=True)
        patched_mech.prepaid.balance = 10**16  # this call is covered, the other is not
        fake_w3.eth.balance = 0  # and the safe has nothing to add
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=4 * 10**16,
            top_up_budget=None,
        )
        assert patched_mech.prepaid.deposits == []
        assert not fake_w3.eth.sent

    def test_unrestricted_offchain_keeps_auto_deposit(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        guard: Guard,
        store_path: Path,
        patched_mech: FakeMarketplaceService,
    ) -> None:
        """Unrestricted mode passes auto_deposit through, and still audits.

        The audit record is written in every mode, but the allowance itself
        is armed only while restricted — see auto_deposit_armed for why.
        """
        mech_service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        assert patched_mech.calls[0]["auto_deposit"] is True
        assert "mech_offchain_digest" in audit_kinds(store_path)
        # nothing armed: no grant survives a flip back to restricted
        assert not guard._allowed_digests  # pylint: disable=protected-access
        assert not guard._deposit_allowances  # pylint: disable=protected-access

    def test_unrestricted_auto_deposit_audits_but_arms_nothing(
        self,
        mech_service: MechService,
        guard: Guard,
        store_path: Path,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """With a tracker resolved, unrestricted still audits and arms nothing."""
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, False),
        )
        mech_service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        assert "mech_deposit_allowance" in audit_kinds(store_path)
        assert not guard._deposit_allowances  # pylint: disable=protected-access

    def test_a_marketplace_contract_failure_is_not_sent(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """No marketplace contract, no mapNonces: refused before anything is sent."""

        def _boom() -> None:
            raise RuntimeError("rpc down")

        monkeypatch.setattr(patched_mech, "marketplace_contract", _boom)
        with pytest.raises(MechNotSent, match="could not read the marketplace"):
            mech_service.request(
                "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        assert not patched_mech.calls

    def test_request_refuses_an_unreachable_offchain_mech(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """An off-chain request to a mech with no endpoint fails before paying.

        mech-client would discover this mid-flow and report it as a metadata
        problem, which reads as a slow gateway; the operator needs to know the
        mech is simply on-chain-only, before any deposit happens.
        """
        patched_mech.metadata = {"tools": ["prediction-online"]}
        with pytest.raises(MechError, match="cannot serve off-chain requests"):
            mech_service.request(
                "q", "t", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        assert not patched_mech.calls
        # the same mech is fine on-chain, which is what the error recommends
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert len(patched_mech.calls) == 1

    def test_request_allows_a_mech_that_published_an_endpoint(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """The pre-flight passes a healthy mech straight through to the flow."""
        mech_service.request(
            "q", "t", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        assert patched_mech.calls[0]["use_offchain"] is True

    def test_unreadable_metadata_blocks_the_offchain_flow(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A mech that never published metadata cannot be reached off-chain."""
        patched_mech.metadata = None
        with pytest.raises(MechError, match="metadata unreadable"):
            mech_service.request(
                "q", "t", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        assert not patched_mech.calls

    def test_chain_defaults_to_one_holding_a_safe(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """Omitting `chain` picks a chain the safe can actually pay from.

        A fixed default strands an agent deployed elsewhere: it would list
        mechs it can never pay and only learn that from a failed request.
        """
        # pylint: disable=protected-access
        # function-scoped fixtures: this dict is rebuilt per test, so mutating
        # it here cannot leak. Widening their scope would break that.
        chains = mech_service._config.chains
        assert "gnosis" not in chains  # the preferred default is not configured
        mech_service.request(
            "q", "t", legacy_on_chain=True, priority_mech=OTHER, top_up_budget=None
        )
        assert patched_mech.calls  # resolved to testchain, the only funded chain

        chains["testchain"].safe_address = None
        with pytest.raises(MechError, match="no configured chain has a service safe"):
            mech_service.request(
                "q", "t", legacy_on_chain=True, priority_mech=OTHER, top_up_budget=None
            )

    def test_listing_still_works_with_no_safe_anywhere(
        self, mech_service: MechService, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Discovery is a subgraph query, so it must not demand a safe.

        Only paying needs one. Refusing to list left an agent on a deployment
        with no safe configured unable to see mechs it could previously browse.
        """
        asked: list[str] = []

        def record(chain: str) -> list:
            asked.append(chain)
            return []

        monkeypatch.setattr(listing_module, "query_mm_mechs_info", record)
        # pylint: disable=protected-access
        chains = mech_service._config.chains
        chains["testchain"].safe_address = None
        assert DEFAULT_MECH_CHAIN not in chains  # the default is not configured
        assert mech_service.tools()["mechs"] == []
        # fell back to a chain this deployment actually configured: the default
        # would raise "unknown chain" and answer nothing
        assert asked == ["testchain"]

        # with the default configured — still unfunded — discovery prefers it
        # over the alphabetically first chain
        chains[DEFAULT_MECH_CHAIN] = ChainConfig(rpc_url="http://127.0.0.1:9")
        assert mech_service.tools()["mechs"] == []
        assert asked == ["testchain", DEFAULT_MECH_CHAIN]
        assert not mech_service._services  # and built no paying service

    def test_default_chain_prefers_gnosis_over_alphabetical_order(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A funded `gnosis` wins over an alphabetically earlier funded chain.

        The preference must apply to *funded* chains only. Checking membership
        in the configured chains instead would resolve to a `gnosis` with no
        safe and fail later with an unrelated "no service safe" message.
        """
        # pylint: disable=protected-access
        chains = mech_service._config.chains
        chains["arbitrum"] = ChainConfig(
            rpc_url="http://127.0.0.1:9", safe_address=SAFE
        )
        chains["gnosis"] = ChainConfig(rpc_url="http://127.0.0.1:9", safe_address=SAFE)
        assert mech_service._resolve_chain(None) == "gnosis"

        # gnosis configured but unfunded -> fall through to the funded chains
        chains["gnosis"].safe_address = None
        assert mech_service._resolve_chain(None) == "arbitrum"

    def test_request_wraps_mech_client_errors(
        self,
        store_path: Path,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        activity: ActivityLog,
    ) -> None:
        """mech-client exceptions surface as structured MechError + audit entry."""
        patched_mech.raises = RuntimeError("subgraph down")
        with pytest.raises(MechError, match="cause is in Connect's log"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                legacy_on_chain=True,
                priority_mech=OTHER,
                top_up_budget=None,
            )
        assert "mech_request_failed" in audit_kinds(store_path)

    def test_policy_refusals_are_audited_before_they_raise(
        self,
        store_path: Path,
        mech_service: MechService,
        settings_store: SettingsStore,
        patched_mech: FakeMarketplaceService,
        activity: ActivityLog,
    ) -> None:
        """Each pre-flight refusal leaves a trail naming which rule fired.

        The activity log is what an operator reconstructs an incident from. A
        request blocked by policy must not look there like one that was never
        attempted, and the rules must be distinguishable from each other.
        """
        # 1. price cap
        patched_mech.info = native_mech_info(DEARER_PRICE)
        with pytest.raises(
            MechError,
            match=f"^{re.escape(texts.MECH_OVER_CAP(DEARER_PRICE, DEFAULT_CAP))}$",
        ):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=True,
                priority_mech=OTHER,
                top_up_budget=None,
            )
        # 2. mech unreachable off-chain: refused before payment, so not sent
        patched_mech.info = native_mech_info(10**16)
        patched_mech.metadata = {"tools": ["prediction-online"]}
        with pytest.raises(MechNotSent, match="cannot serve off-chain requests"):
            mech_service.request(
                "q", "t", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )

        blocked = [
            entry
            for entry in audit_entries(store_path)
            if entry["kind"] == MECH_REQUEST_BLOCKED_KIND
        ]
        assert [entry["reason"] for entry in blocked] == [
            "over-max-payment",
            "offchain-unreachable",
        ]
        assert all(entry["chain"] == "testchain" for entry in blocked)
        assert not patched_mech.calls  # nothing was ever sent

    def test_price_cap_binds_the_offchain_flow_too(  # pylint: disable=too-many-arguments
        self,
        store_path: Path,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """max_payment goes to mech-client as max_price on the default flow too.

        A price above it is refused when the request is planned, so this
        drives mech-client's own cap: the mech's price moves after planning,
        the one case that reaches it. Either way nothing is deposited,
        signed or posted, the nonce is free again and no digest was armed.
        """
        send_request = patched_mech.send_request

        async def dearer(**kwargs: t.Any) -> dict:
            patched_mech.info = native_mech_info(DEARER_PRICE)
            return await send_request(**kwargs)

        monkeypatch.setattr(patched_mech, "send_request", dearer)
        with pytest.raises(
            MechNotSent,
            match=f"^{re.escape(texts.MECH_OVER_CAP(DEARER_PRICE, DEFAULT_CAP))}$",
        ):
            mech_service.request(
                "q", "t", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        (priced_out,) = patched_mech.priced_out
        assert priced_out["use_offchain"] is True
        assert priced_out["max_price"] == 10**17
        assert not patched_mech.calls
        assert "mech_offchain_digest" not in audit_kinds(store_path)
        nonces = mech_service._nonces  # pylint: disable=protected-access
        with nonces.reserve(
            "testchain", SAFE, OTHER, lambda: patched_mech.contract.nonce, timeout=1
        ) as slot:
            assert slot.nonce == patched_mech.contract.nonce  # freed

    def test_request_passes_signer_errors_through(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
    ) -> None:
        """Guard denials inside the flow keep their message."""
        patched_mech.raises = SignerError("restricted mode: nope")
        with pytest.raises(SignerError, match="restricted mode"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                legacy_on_chain=True,
                priority_mech=OTHER,
                top_up_budget=None,
            )

    def test_tools_lists_mechs(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Every entry is the address, its tools and its price (B26).

        This is what `MechService` answers: the reference's entries, with
        Connect's own `chain`, `total`, `loading` and `note` beside them,
        which `extra_response_fields` holds back (`tests/test_bench_surface.py`).
        """
        monkeypatch.setattr(
            listing_module,
            "query_mm_mechs_info",
            lambda chain: [
                {
                    "address": OTHER,
                    "service": {"id": "42"},
                    "totalDeliveriesTransactions": "7",
                    "mech_type": "Fixed price",
                }
            ],
        )

        answer = mech_service.tools(chain="testchain")

        assert answer == {
            "chain": "testchain",
            "mechs": [
                {
                    "address": OTHER,
                    "tools": ["prediction-online"],
                    "max_delivery_rate": 10**16,
                }
            ],
            "total": 1,
            "loading": [],
            "note": listing_module.LISTING_NOTE,
        }
        # the reference's integer amounts: a JSON number, never a string
        rate = answer["mechs"][0]["max_delivery_rate"]
        assert type(rate) is int  # pylint: disable=unidiomatic-typecheck

    def test_tools_listing_paginates(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A caller's limit/offset still slice; out-of-range values are clamped.

        No MCP tool passes either any more and the answer carries no paging
        field (B26), so the default is the whole list: a cap the answer could
        not mention would silently truncate it.
        """
        entries = [
            {
                "address": f"0x{i:040x}",
                "service": {"id": str(i)},
                "totalDeliveriesTransactions": str(100 - i),
                "mech_type": "Fixed price",
            }
            for i in range(5)
        ]
        monkeypatch.setattr(
            listing_module, "query_mm_mechs_info", lambda chain: entries
        )

        page = mech_service.tools(chain="testchain", limit=2, offset=2)
        assert [m["address"] for m in page["mechs"]] == [f"0x{i:040x}" for i in (2, 3)]

        # no limit asked for: the whole list, in the order the indexer gave it
        whole = mech_service.tools(chain="testchain")
        assert [m["address"] for m in whole["mechs"]] == [
            f"0x{i:040x}" for i in range(5)
        ]

        # past the end -> no mechs
        assert mech_service.tools(chain="testchain", offset=99)["mechs"] == []
        # nonsense values are clamped instead of erroring
        clamped = mech_service.tools(chain="testchain", limit=-3, offset=-1)
        assert len(clamped["mechs"]) == 1

    def test_a_second_listing_in_the_window_reads_no_mech_again(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The per-mech price and tool reads are the listing's cost, paid once.

        One contract read and one metadata fetch per mech per
        `MECH_DETAIL_TTL_SECONDS`; the entry expires, so a live price cannot
        go stale for the life of the process (`tests/test_mech_listing.py`).
        """
        monkeypatch.setattr(
            listing_module,
            "query_mm_mechs_info",
            lambda chain: [{"address": OTHER}],
        )
        priced: list[str] = []
        read_tools: list[int] = []
        priced_mech, read_metadata = patched_mech.mech_info, (
            patched_mech.tool_manager.read_tools_metadata
        )

        def price(mech: str) -> MechInfo:
            priced.append(mech)
            return priced_mech(mech)

        def metadata(service_id: int) -> t.Any:
            read_tools.append(service_id)
            return read_metadata(service_id)

        monkeypatch.setattr(patched_mech, "mech_info", price)
        monkeypatch.setattr(patched_mech.tool_manager, "read_tools_metadata", metadata)

        first = mech_service.tools(chain="testchain")
        second = mech_service.tools(chain="testchain")

        assert first == second
        assert priced == [OTHER]
        assert read_tools == [42]

    def test_a_mech_s_price_and_tools_are_listed_with_no_safe_configured(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Discovery reads a price and a tool list, neither of which needs a safe.

        Only paying does. Reading them through the signing service would
        leave a deployment with no safe unable to see mechs it can browse.
        """
        monkeypatch.setattr(
            listing_module, "query_mm_mechs_info", lambda chain: [{"address": OTHER}]
        )
        # pylint: disable=protected-access
        mech_service._config.chains["testchain"].safe_address = None

        answer = mech_service.tools(chain="testchain")

        assert answer["mechs"] == [
            {
                "address": OTHER,
                "tools": ["prediction-online"],
                "max_delivery_rate": 10**16,
            }
        ]
        assert not mech_service._services  # no signing service was built
        assert patched_mech.safe_address is None  # nor asked for by the reader

    def test_tools_listing_failure_wraps(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A subgraph failure surfaces as a structured MechError."""
        monkeypatch.setattr(
            listing_module,
            "query_mm_mechs_info",
            lambda chain: (_ for _ in ()).throw(RuntimeError("subgraph down")),
        )
        with pytest.raises(MechError, match="cause is in Connect's log"):
            mech_service.tools(chain="testchain")
        assert "could not list mechs for 'testchain'" in caplog.text

    @pytest.mark.parametrize(
        "upstream",
        [
            TransportQueryError("{'message': 'indexing_error'}"),
            TransportServerError("502 Bad Gateway", 502),
        ],
    )
    def test_an_indexer_failure_is_named_as_upstream(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        upstream: Exception,
    ) -> None:
        """The indexer's own error says a retry now will not help; the cause is logged."""

        def query(chain: str) -> list:
            raise upstream

        monkeypatch.setattr(listing_module, "query_mm_mechs_info", query)
        with pytest.raises(MechError) as caught:
            mech_service.tools(chain="testchain")
        assert str(caught.value) == (
            f"could not list mechs for 'testchain': {listing_module.INDEXER_FAILED}"
        )
        assert "retrying now will not help" in str(caught.value)
        assert type(upstream).__name__ in caplog.text

    def test_tools_for_one_mech(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """With priority_mech, payment info and tool names are returned."""
        info = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert info["priority_mech"] == OTHER
        assert info["payment_type"] == "NATIVE"
        assert info["payment_token"] == "native"
        assert info["default_max_payment"] == 10**17
        # the reference's integer amounts: a JSON number, never a string
        assert (
            type(info["default_max_payment"]) is int
        )  # pylint: disable=unidiomatic-typecheck
        assert (
            type(info["max_delivery_rate"]) is int
        )  # pylint: disable=unidiomatic-typecheck
        assert info["service_id"] == 42
        assert info["tools"] == ["prediction-online"]
        # this mech published an endpoint, so nothing bars the default flow
        assert info["offchain_capable"] is True
        assert "offchain_note" not in info

    def test_tools_report_whose_terms_apply(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """mech-client's report is asked about this mech and document, and merged."""
        patched_mech.terms = {
            "valory_operated": True,
            "terms": VALORY_TERMS_NOTICE,
            "terms_url": "https://www.valory.xyz/terms/mechs",
        }
        info = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert patched_mech.report_calls == [(OTHER, patched_mech.metadata)]
        assert not patched_mech.terms_calls
        assert info["valory_operated"] is True
        assert info["terms"] == VALORY_TERMS_NOTICE
        assert info["terms_url"] == "https://www.valory.xyz/terms/mechs"
        assert info["delivery"] == {"received_requests": 120}
        assert info["payment_info"] == {"type": "native"}
        assert "payment" not in info  # `payment` is only ever an integer
        # the report's other keys survive the merge
        assert info["tools"] == ["prediction-online"]
        assert "report_note" not in info

    def test_tools_pass_on_a_report_that_fell_back_to_the_terms(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A report mech-client reduced to the terms is reported with its note."""
        patched_mech.terms = {"valory_operated": True, "terms": VALORY_TERMS_NOTICE}
        patched_mech.report_fallback = "record unreadable; only the terms"
        info = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert info["valory_operated"] is True
        assert info["terms"] == VALORY_TERMS_NOTICE
        assert "delivery" not in info
        assert "payment" not in info
        assert info["report_note"] == "record unreadable; only the terms"

    def test_tools_pass_no_document_when_metadata_is_unreadable(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """An unreadable document reaches the report as None, not a guess."""
        patched_mech.metadata = None
        patched_mech.terms = {
            "valory_operated": False,
            "identification_note": "Could not check whether Valory operates this mech.",
        }
        info = mech_service.tools(chain="testchain", priority_mech=OTHER)
        # no document, so mech-client has no manifest to report an operator from
        assert patched_mech.report_calls == [(OTHER, None)]
        assert info["valory_operated"] is False
        assert "terms" not in info
        assert info["identification_note"].startswith("Could not check")
        # one note says why: mech-client's, not a second one from connect
        assert "terms_note" not in info

    @pytest.mark.parametrize(
        ("outcome", "expected"),
        [
            (
                "valory",
                {
                    "valory_operated": True,
                    "terms": (
                        "By submitting a request to this Mech, you agree to be "
                        "bound by Valory AG's Mech Terms (v1.0), available at "
                        "https://www.valory.xyz/terms/mechs."
                    ),
                    "terms_url": "https://www.valory.xyz/terms/mechs",
                },
            ),
            (
                "not_valory",
                {
                    "valory_operated": False,
                    "terms_url": "https://www.valory.xyz/terms/mechs",
                },
            ),
            (
                "unknown",
                {
                    "valory_operated": False,
                    "identification_note": (
                        "Could not check whether Valory operates this mech."
                    ),
                    "terms_url": "https://www.valory.xyz/terms/mechs",
                },
            ),
        ],
        ids=["valory", "not_valory", "unknown"],
    )
    def test_tools_use_mech_client_s_real_report(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        outcome: str,
        expected: dict,
    ) -> None:
        """The pinned mech-client's mech_report_or_terms fits this call, for every outcome.

        Guards the pin: a mech-client whose report changes shape, keys or
        wording fails here rather than in a session. Only the network is
        faked: the resolver, the indexer's record and agent id, and the
        domain's proof.
        """
        calls = _wire_real_report(patched_mech, monkeypatch, outcome=outcome)
        info = mech_service.tools(chain="testchain", priority_mech=OTHER)
        terms_keys = ("valory_operated", "terms", "identification_note", "terms_url")
        assert {key: info[key] for key in terms_keys if key in info} == expected
        # the agent id is looked up for the record's service, not guessed
        assert calls["records"] == [("gnosis", OTHER)]
        assert calls["agent_ids"] == [("gnosis", 42)]
        assert calls["proofs"] == [
            "https://www.valory.xyz/.well-known/agent-registration.json"
        ]
        # the domain is the identity; the name is the operator's unchecked claim
        assert info["operator"] == {
            "domain": "www.valory.xyz",
            "url": "https://www.valory.xyz",
            "domain_verified": True,
            "claimed_name": "Valory AG",
            "name_note": manager_module.NAME_NOTE,
        }
        assert info["benchmarks"] == {
            "prediction-online": "https://www.valory.xyz/benchmarks/po"
        }
        assert info["benchmark_note"] == operator_module.BENCHMARK_NOTE
        assert info["delivery"] == {
            "received_requests": 120,
            "self_delivered": 100,
            "delivered_by_others": 5,
            "since": "2026-01-01T00:00:00+00:00",
            "age_days": (datetime.now(timezone.utc) - SAMPLE_CREATED_AT).days,
            "note": manager_module.DELIVERY_NOTE,
        }
        assert "payment" not in info
        assert info["payment_info"] == {
            "type": "native",
            "note": manager_module.PAYMENT_NOTE,
        }
        assert "report_note" not in info

    def test_an_unreadable_record_falls_back_to_the_real_terms(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """An indexer outage costs the record, not the terms, in mech-client's words."""
        calls = _wire_real_report(
            patched_mech, monkeypatch, record_error=RuntimeError("subgraph down")
        )
        info = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert calls["records"] == [("gnosis", OTHER)]
        assert not calls["agent_ids"]
        assert info["terms_url"] == "https://www.valory.xyz/terms/mechs"
        assert info["report_note"] == manager_module.RECORD_UNAVAILABLE_NOTE.format(
            reason="RuntimeError"
        )
        assert "operator" not in info
        assert "delivery" not in info

    def test_an_unreadable_manifest_reports_the_real_terms_and_its_note(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """No document: mech-client reports the terms and says why, once."""
        calls = _wire_real_report(patched_mech, monkeypatch, metadata=None)
        info = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert not calls["records"]
        assert info["report_note"] == manager_module.MANIFEST_UNREADABLE_NOTE
        assert "terms_note" not in info
        assert "operator" not in info

    def test_tools_degrade_without_metadata(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """An unreadable metadata document yields notes, not an error.

        The mech stays usable on-chain, so the report must not read as a
        total failure — but it must also stop claiming, as it once did, that
        the off-chain flow will go through with a known tool name.
        """
        patched_mech.tool_manager = SimpleNamespace(
            read_tools_metadata=lambda service_id: MetadataRead.failed(
                "TimeoutError: slow"
            ),
            terms_report=patched_mech.tool_manager.terms_report,
            mech_report_or_terms=patched_mech.tool_manager.mech_report_or_terms,
        )
        info = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert info["tools"] == []
        assert "unreadable" in info["tools_note"]
        assert info["offchain_capable"] is False
        # the cause travels with the verdict, and the verdict does not claim
        # a transient timeout is permanent
        assert "TimeoutError: slow" in info["offchain_note"]
        assert "may be transient" in info["offchain_note"]

    def test_the_two_blockers_advise_differently(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A mech with no endpoint goes on-chain; an unreadable fetch retries.

        Sending the unreadable case on-chain spends real gas to avoid a retry
        that may well have worked, so the two must not share one imperative.
        """
        patched_mech.metadata = {"tools": ["prediction-online"]}  # readable, no url
        published = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert "on-chain requests only" in published["offchain_note"]
        assert "retry" not in published["offchain_note"]

        patched_mech.metadata = None  # unreadable
        unreadable = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert "may be transient" in unreadable["offchain_note"]

    def test_unreadable_metadata_verdict_never_claims_permanence(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """An unreadable document must not be reported as a permanent miss.

        Its cause (only an exception type, as mech-client names it) cannot
        tell a mech that never published metadata from a gateway that timed
        out; asserting the former sends an operator on-chain over a blip.
        """
        patched_mech.metadata = None
        note = mech_service.tools(chain="testchain", priority_mech=OTHER)[
            "offchain_note"
        ]
        assert "TimeoutError" in note  # the cause travels with the verdict
        # hedged, not asserted: "may be" is what keeps this honest
        assert "may be transient or never published" in note

    def test_tools_separates_no_metadata_from_no_tools_published(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """Readable metadata listing no tools is not "metadata unavailable"."""
        patched_mech.metadata = {"url": "https://mech.example/offchain"}
        info = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert info["tools"] == []
        assert "lists no tools" in info["tools_note"]
        assert info["offchain_capable"] is True  # the endpoint is still there

    @pytest.mark.parametrize("published", [5, "abc", {"a": 1}, None])
    def test_tools_refuses_to_iterate_a_malformed_tools_field(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        published: object,
    ) -> None:
        """A non-list `tools` degrades to a note instead of being iterated.

        The document comes from the mech operator, so its shape is untrusted.
        A bare string is the dangerous one: iterating it yields one "tool" per
        character — plausible names that no mech serves, which an agent would
        then pass straight to mech_request.
        """
        patched_mech.metadata = {"tools": published, "url": "https://m.example"}
        info = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert info["tools"] == []
        assert "lists no tools" in info["tools_note"]

    def test_tools_drops_entries_that_are_not_names(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A list of the right type can still hold entries of the wrong one.

        Stringifying them invents the same plausible-but-unservable names the
        non-list case was fixed for, so the untrusted-document rule has to
        apply to the contents too, not just the container.
        """
        patched_mech.metadata = {
            "tools": ["real-tool", {"name": "x"}, 5, "", "  ", None],
            "url": "https://m.example",
        }
        info = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert info["tools"] == ["real-tool"]

    def test_tools_survives_metadata_that_is_not_a_document(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A non-dict payload degrades like an unreadable one, not a crash."""
        patched_mech.metadata = ["not", "a", "document"]  # type: ignore[assignment]
        info = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert info["tools"] == []
        assert info["offchain_capable"] is False

    @pytest.mark.parametrize("url", ["   ", "", 1, ["https://m.example"], None])
    def test_a_url_that_is_not_a_usable_string_blocks_the_offchain_flow(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        url: object,
    ) -> None:
        """Only a non-empty string endpoint counts as reachable.

        A truthy non-string once passed this check and the pre-flight, then
        failed inside mech-client's `.strip()` mid-flow — the exact confusing
        failure the pre-flight exists to replace.
        """
        patched_mech.metadata = {"tools": ["prediction-online"], "url": url}
        info = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert info["offchain_capable"] is False
        with pytest.raises(MechError, match="cannot serve off-chain requests"):
            mech_service.request(
                "q", "t", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        assert not patched_mech.calls

    def test_tools_report_a_mech_that_published_no_endpoint(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """Readable metadata without a `url` is still off-chain-unusable.

        This is the common case — most listed mechs publish tools and no
        endpoint — and the one an earlier version reported as fully healthy.
        """
        patched_mech.metadata = {"tools": ["prediction-online"]}
        info = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert info["tools"] == ["prediction-online"]  # healthy in every other way
        assert "tools_note" not in info
        assert info["offchain_capable"] is False
        assert "no 'url'" in info["offchain_note"]

    def test_service_requires_safe_and_known_chain(
        self, mech_service: MechService
    ) -> None:
        """Chains without a safe (or unknown) are rejected before any network IO."""
        # pylint: disable=protected-access
        mech_service._config.chains["testchain"].safe_address = None
        with pytest.raises(MechError, match="no service safe"):
            mech_service._service("testchain")
        with pytest.raises(ValueError, match="unknown chain"):
            mech_service._service("atlantis")

    def test_tools_listing_needs_no_safe(
        self, mech_service: MechService, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Discovery is a pure subgraph query — no safe, no service build."""
        monkeypatch.setattr(listing_module, "query_mm_mechs_info", lambda chain: [])
        # pylint: disable=protected-access
        mech_service._config.chains["testchain"].safe_address = None
        assert mech_service.tools(chain="testchain")["mechs"] == []
        assert not mech_service._services  # nothing was constructed
        with pytest.raises(ValueError, match="unknown chain"):
            mech_service.tools(chain="atlantis")

    def test_request_rejects_overpriced_mech(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """A mech pricing above max_payment is refused before any work."""
        patched_mech.info = native_mech_info(DEARER_PRICE)
        with pytest.raises(
            MechError,
            match=f"^{re.escape(texts.MECH_OVER_CAP(DEARER_PRICE, DEFAULT_CAP))}$",
        ):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=True,
                priority_mech=OTHER,
                top_up_budget=None,
            )
        assert not patched_mech.calls
        # an explicitly raised cap accepts the same price
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            max_payment=10**19,
            top_up_budget=None,
        )
        assert len(patched_mech.calls) == 1

    @pytest.mark.parametrize(
        ("kind", "budget"),
        [
            (PaymentType.NATIVE, 10**17),
            (PaymentType.NATIVE_NVM, 10**17),
            (PaymentType.OLAS_TOKEN, 10**17),
            (PaymentType.USDC_TOKEN, 10**5),
            (PaymentType.TOKEN_NVM_USDC, 10**5),
        ],
    )
    def test_every_payment_type_has_its_budget(
        self,
        kind: PaymentType,
        budget: int,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
    ) -> None:
        """0.1 of the asset, pinned per type: a dropped key must fail here."""
        assert set(mech_budget.DEFAULT_MAX_PAYMENT) == set(PaymentType)
        patched_mech.info = (kind, 42, budget + 1)
        with pytest.raises(
            MechError,
            match=f"^refused before payment: mech price {budget + 1} exceeds max_payment {budget}$",
        ):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=True,
                priority_mech=OTHER,
                top_up_budget=None,
            )
        patched_mech.info = (kind, 42, budget)
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert len(patched_mech.calls) == 1

    @pytest.mark.parametrize(
        ("kind", "chain", "token"),
        [
            (PaymentType.NATIVE, "gnosis", "native"),
            (PaymentType.NATIVE_NVM, "atlantis", "native"),
            (
                PaymentType.USDC_TOKEN,
                "robinhood",
                "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168",
            ),
            (
                PaymentType.TOKEN_NVM_USDC,
                "base",
                "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            ),
            (
                PaymentType.OLAS_TOKEN,
                "gnosis",
                "0xcE11e14225575945b8E6Dc0D4F2dD4C570f79d9f",
            ),
            (PaymentType.USDC_TOKEN, "gnosis", None),
            (PaymentType.OLAS_TOKEN, "robinhood", None),
            (PaymentType.USDC_TOKEN, "atlantis", None),
        ],
    )
    def test_payment_token_never_answers_an_unknown_with_an_empty_string(
        self, kind: PaymentType, chain: str, token: t.Optional[str]
    ) -> None:
        """A known chain without the token and an unknown chain both say None."""
        assert mech_budget.payment_report(kind, chain)["payment_token"] == token

    def test_the_report_keeps_its_keys_when_there_is_no_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A missing default is reported as None, never as a missing key."""
        monkeypatch.delitem(mech_budget.DEFAULT_MAX_PAYMENT, PaymentType.OLAS_TOKEN)
        gnosis_olas = "0xcE11e14225575945b8E6Dc0D4F2dD4C570f79d9f"
        report = mech_budget.payment_report(PaymentType.OLAS_TOKEN, "gnosis")
        assert report == dict(payment_token=gnosis_olas, default_max_payment=None)

    def test_the_default_budget_follows_the_payment_asset(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """0.1 of a 6-decimal token is 10**5, not the native 10**17."""
        usdc = PaymentType.USDC_TOKEN
        patched_mech.info = (usdc, 42, 10**5 + 1)
        with pytest.raises(
            MechError,
            match="^refused before payment: mech price 100001 exceeds max_payment 100000$",
        ):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=True,
                priority_mech=OTHER,
                top_up_budget=None,
            )
        patched_mech.info = (usdc, 42, 10**5)
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert len(patched_mech.calls) == 1

    def test_an_asset_with_no_default_budget_needs_an_explicit_one(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A payment type added upstream must not inherit someone else's units."""
        monkeypatch.delitem(mech_budget.DEFAULT_MAX_PAYMENT, PaymentType.NATIVE)
        with pytest.raises(MechNotSent, match="no default budget"):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=True,
                priority_mech=OTHER,
                top_up_budget=None,
            )
        assert not patched_mech.calls
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            max_payment=10**17,
            top_up_budget=None,
        )
        assert len(patched_mech.calls) == 1

    def test_tools_names_the_token_a_mech_is_paid_in(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """On Robinhood the USDC payment type is paid in USDG."""
        # pylint: disable=protected-access
        mech_service._config.chains["robinhood"] = ChainConfig(
            rpc_url="http://127.0.0.1:9", safe_address=SAFE
        )
        patched_mech.info = (
            PaymentType.USDC_TOKEN,
            1,
            10000,
        )
        info = mech_service.tools(chain="robinhood", priority_mech=OTHER)
        assert info["payment_type"] == "USDC_TOKEN"
        assert info["payment_token"] == "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168"
        assert info["default_max_payment"] == 100000
        unknown_chain = mech_service.tools(chain="testchain", priority_mech=OTHER)
        assert unknown_chain["payment_token"] is None

    def test_a_slow_listing_holds_up_no_other_mech_work(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A subgraph query can run for minutes; requests and polls must not wait.

        Both paths below go through _service and the pre-send pin, where the
        RPC lock is taken, so a listing that held it would stall them.
        """
        patched_mech.result = {
            "tx_hash": "0x" + "11" * 32,
            "request_ids": ["ab"],
            "deliveries": {},
            "receipt": AttributeDict({"blockNumber": 4321}),
        }

        async def _watch(*_a: object) -> dict:
            """Nothing delivered yet."""
            return {}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_watch))
        inside = threading.Event()
        release = threading.Event()

        def _stalled(chain: str) -> list:
            """Hang like a slow subgraph until the test lets go."""
            inside.set()
            release.wait(120)
            return []

        monkeypatch.setattr(listing_module, "query_mm_mechs_info", _stalled)
        listing = threading.Thread(
            target=mech_service.tools, kwargs={"chain": "testchain"}
        )
        listing.start()
        try:
            assert inside.wait(5)
            outcome: dict[str, t.Any] = {}

            def _work() -> None:
                """Pay for a request, then poll it, while the listing hangs."""
                try:
                    outcome["sent"] = mech_service.request(
                        "q",
                        "t",
                        chain="testchain",
                        legacy_on_chain=True,
                        priority_mech=OTHER,
                        top_up_budget=None,
                    )
                    outcome["polled"] = mech_service.result("ab")
                except Exception as exc:  # pylint: disable=broad-exception-caught
                    outcome["error"] = exc

            worker = threading.Thread(target=_work)
            worker.start()
            worker.join(60)
            assert not worker.is_alive(), "mech work waited on the listing"
            assert listing.is_alive()
            assert "error" not in outcome, outcome.get("error")
            assert outcome["sent"]["pending_request_ids"] == ["ab"]
            assert outcome["polled"]["delivered"] is False
        finally:
            release.set()
            listing.join(10)

    def test_each_chain_s_service_talks_to_its_own_rpc(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """rpc_url per service; the process-global MECHX_CHAIN_RPC is never set."""
        monkeypatch.delenv("MECHX_CHAIN_RPC", raising=False)
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        # pylint: disable=protected-access
        assert patched_mech.rpc_url == mech_service._config.chain("testchain").rpc_url
        assert "MECHX_CHAIN_RPC" not in os.environ

    def test_request_wraps_pricing_failures(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A failing price lookup surfaces as MechError, not a raw exception."""
        monkeypatch.setattr(
            patched_mech,
            "mech_info",
            lambda mech: (_ for _ in ()).throw(RuntimeError("rpc down")),
        )
        with pytest.raises(MechError, match="could not price"):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=True,
                priority_mech=OTHER,
                top_up_budget=None,
            )
        assert not patched_mech.calls

    def test_request_resolves_mech_when_unspecified(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Without priority_mech the top listed mech is priced and used."""
        monkeypatch.setattr(
            listing_module,
            "query_mm_mechs_info",
            lambda chain: [
                {
                    "address": OTHER,
                    "service": {"id": "42"},
                    "totalDeliveriesTransactions": "7",
                    "mech_type": "Fixed price",
                }
            ],
        )
        mech_service.request(
            "q", "t", chain="testchain", legacy_on_chain=True, top_up_budget=None
        )
        assert patched_mech.calls[0]["priority_mech"] == OTHER
        # an empty listing is a structured error, not an opaque one
        monkeypatch.setattr(listing_module, "query_mm_mechs_info", lambda chain: [])
        with pytest.raises(MechError, match="no live mechs"):
            mech_service.request(
                "q", "t", chain="testchain", legacy_on_chain=True, top_up_budget=None
            )

    def test_tools_listing_wraps_malformed_entries(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """An indexer entry missing fields surfaces as MechError, not KeyError."""
        monkeypatch.setattr(
            listing_module, "query_mm_mechs_info", lambda chain: [{"mech": OTHER}]
        )
        with pytest.raises(MechError, match="could not list mechs"):
            mech_service.tools(chain="testchain")

    def test_request_timeout_is_clamped(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A huge or non-positive timeout cannot pin the worker thread."""
        waits: list[float] = []

        def result(key: str, timeout: float) -> dict:
            waits.append(timeout)
            return {"delivered": False}

        monkeypatch.setattr(mech_service, "result", result)
        patched_mech.result = {**patched_mech.result, "deliveries": {}}
        for asked, bound in ((10**9, MAX_DELIVERY_TIMEOUT), (-5, 1.0)):
            waits.clear()
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=True,
                timeout=asked,
                priority_mech=OTHER,
                top_up_budget=None,
            )
            # the send waits only ACK_WAIT_SECONDS of the clamped timeout
            assert patched_mech.calls[-1]["timeout"] == min(
                bound, mech_module.ACK_WAIT_SECONDS
            )
            assert all(wait <= bound for wait in waits)
            if bound > 1:  # with 1 s, a coarse clock may or may not leave a wait
                assert waits

    def test_request_timeout_counts_the_reads_before_payment(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Slow reads before payment leave the delivery only what is left of the wait."""
        waits: list[float] = []
        offset = shifted_mech_clock(monkeypatch)
        prepare = mech_service._prepare  # pylint: disable=protected-access

        def slow_prepare(*args: t.Any, **kwargs: t.Any) -> t.Any:
            offset[0] += 30.0
            return prepare(*args, **kwargs)

        def result(key: str, timeout: float) -> dict:
            waits.append(timeout)
            return {"delivered": False}

        monkeypatch.setattr(mech_service, "_prepare", slow_prepare)
        monkeypatch.setattr(mech_service, "result", result)
        patched_mech.result = {**patched_mech.result, "deliveries": {}}
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            timeout=100,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert waits
        assert all(wait <= 70.0 for wait in waits)

    def test_request_timeout_starts_before_the_prompt_check(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The timeout counts from the call, the checks before the reads included."""
        waits: list[float] = []
        offset = shifted_mech_clock(monkeypatch)
        check = mech_module.check_chat_prompt

        def slow_check(*args: t.Any, **kwargs: t.Any) -> None:
            offset[0] += 30.0
            check(*args, **kwargs)

        def result(key: str, timeout: float) -> dict:
            waits.append(timeout)
            return {"delivered": False}

        monkeypatch.setattr(mech_module, "check_chat_prompt", slow_check)
        monkeypatch.setattr(mech_service, "result", result)
        patched_mech.result = {**patched_mech.result, "deliveries": {}}
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            timeout=100,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert waits
        assert all(wait <= 70.0 for wait in waits)

    def test_a_request_with_time_left_above_min_wait_is_sent(
        self,
        store_path: Path,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Above the caller's floor, the request goes out and waits what is left."""
        waits: list[float] = []
        offset = shifted_mech_clock(monkeypatch)
        prepare = mech_service._prepare  # pylint: disable=protected-access

        def slow_prepare(*args: t.Any, **kwargs: t.Any) -> t.Any:
            offset[0] += 90.0
            return prepare(*args, **kwargs)

        def result(key: str, timeout: float) -> dict:
            waits.append(timeout)
            return {"delivered": False}

        monkeypatch.setattr(mech_service, "_prepare", slow_prepare)
        monkeypatch.setattr(mech_service, "result", result)
        patched_mech.result = {**patched_mech.result, "deliveries": {}}
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            timeout=100,
            min_wait=5.0,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert patched_mech.calls
        assert all(wait <= 10.0 for wait in waits)
        assert not [
            entry
            for entry in audit_entries(store_path)
            if entry.get("reason") == "no-time-left"
        ]

    @pytest.mark.parametrize(
        ("spent", "min_wait"), [(100.5, 0.0), (96.0, 5.0)], ids=["spent", "caller"]
    )
    def test_nothing_is_paid_without_time_left_to_wait(  # pylint: disable=too-many-arguments
        self,
        store_path: Path,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        spent: float,
        min_wait: float,
    ) -> None:
        """Reads that use up the timeout leave nothing to pay for an answer never waited on."""
        offset = shifted_mech_clock(monkeypatch)
        prepare = mech_service._prepare  # pylint: disable=protected-access

        def slow_prepare(*args: t.Any, **kwargs: t.Any) -> t.Any:
            offset[0] += spent
            return prepare(*args, **kwargs)

        monkeypatch.setattr(mech_service, "_prepare", slow_prepare)
        with pytest.raises(MechNoTimeLeft, match="nothing was sent"):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=True,
                timeout=100,
                min_wait=min_wait,
                priority_mech=OTHER,
                top_up_budget=None,
            )
        assert not patched_mech.calls
        assert [
            entry["reason"]
            for entry in audit_entries(store_path)
            if entry["kind"] == MECH_REQUEST_BLOCKED_KIND
        ] == ["no-time-left"]

    @pytest.mark.parametrize("path", ["nonce-lock", "prefund", "explicit"])
    def test_a_wait_past_the_reads_still_pays_nothing_without_time_left(  # pylint: disable=too-many-arguments
        self,
        store_path: Path,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        monkeypatch: pytest.MonkeyPatch,
        path: str,
    ) -> None:
        """A request that waits out its margin on the nonce lock or prefund is not paid."""
        on_chain = path == "nonce-lock"
        if path == "explicit":
            app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        offset = shifted_mech_clock(monkeypatch)
        nonces = mech_service._nonces  # pylint: disable=protected-access
        allowances = mech_service._allowances  # pylint: disable=protected-access
        exclusive, prefund = nonces.exclusive, allowances.prefund

        @contextlib.contextmanager
        def held_lock(*args: t.Any, **kwargs: t.Any) -> t.Iterator[None]:
            with exclusive(*args, **kwargs):
                offset[0] += 96.0  # another request held the lock this long
                yield

        def slow_prefund(*args: t.Any, **kwargs: t.Any) -> None:
            offset[0] += 96.0
            prefund(*args, **kwargs)

        if on_chain:
            monkeypatch.setattr(nonces, "exclusive", held_lock)
        else:
            monkeypatch.setattr(allowances, "prefund", slow_prefund)
        with pytest.raises(MechNoTimeLeft, match="nothing was sent"):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                legacy_on_chain=on_chain,
                timeout=100,
                min_wait=5.0,
                priority_mech=OTHER,
                top_up_budget=None,
            )
        assert not patched_mech.calls
        assert not self._signed_ids(store_path)  # no explicit id was armed
        assert [
            entry["reason"]
            for entry in audit_entries(store_path)
            if entry["kind"] == MECH_REQUEST_BLOCKED_KIND
        ] == ["no-time-left"]

    def test_no_prefund_is_made_once_the_wait_is_used_up(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Time spent before the prefund refuses the request before any deposit."""
        offset = shifted_mech_clock(monkeypatch)
        allowances = mech_service._allowances  # pylint: disable=protected-access
        prefunds: list[object] = []
        monkeypatch.setattr(allowances, "prefund", lambda *a, **k: prefunds.append(a))
        contract = patched_mech.contract

        def slow_contract() -> FakeMarketplaceContract:
            offset[0] += 96.0  # the marketplace read took this long
            return contract

        monkeypatch.setattr(patched_mech, "marketplace_contract", slow_contract)
        with pytest.raises(MechNoTimeLeft):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                timeout=100,
                min_wait=5.0,
                priority_mech=OTHER,
                top_up_budget=None,
            )
        assert not prefunds
        assert not patched_mech.calls

    def test_a_refusal_after_a_prefund_names_the_deposit(
        self,
        store_path: Path,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A deposit the prefund made is not hidden behind "nothing was sent"."""
        offset = shifted_mech_clock(monkeypatch)
        allowances = mech_service._allowances  # pylint: disable=protected-access

        def depositing(plan: RequestPlan, *args: t.Any) -> None:
            plan.prefunded.amount = 7
            offset[0] += 96.0

        monkeypatch.setattr(allowances, "prefund", depositing)
        with pytest.raises(MechNoTimeLeft, match="prepaid 7 stays in the mech balance"):
            mech_service.request(
                "q",
                "t",
                chain="testchain",
                timeout=100,
                min_wait=5.0,
                priority_mech=OTHER,
                top_up_budget=None,
            )
        assert not patched_mech.calls
        (blocked,) = [
            entry
            for entry in audit_entries(store_path)
            if entry["kind"] == MECH_REQUEST_BLOCKED_KIND
        ]
        assert "prepaid 7" in blocked["detail"]

    def test_a_deposit_receipt_wait_gives_up_at_its_cap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """mech-client's deposit waits at most the cap for each receipt."""
        now = [0.0]

        def sleep(seconds: float) -> None:
            now[0] += seconds

        monkeypatch.setattr(
            receipt_waiter, "time", SimpleNamespace(time=lambda: now[0], sleep=sleep)
        )

        def never_mined(tx_hash: object) -> dict:
            raise TransactionNotFound("not mined")

        # mech-client's own DepositService, faked only at the chain: the
        # balance check, the transfer it sends and the node that never mines it
        monkeypatch.setattr(
            mech_deposit_service.PaymentStrategyFactory,
            "create",
            lambda **kwargs: SimpleNamespace(
                check_balance=lambda sender, amount: True,
                get_balance_tracker_address=lambda: TRACKER,
            ),
        )
        service = DepositService.__new__(DepositService)
        service.ledger_api = SimpleNamespace(
            _api=SimpleNamespace(
                eth=SimpleNamespace(get_transaction_receipt=never_mined),
                provider=SimpleNamespace(endpoint_uri="http://127.0.0.1:9"),
            )
        )
        service.mech_config = SimpleNamespace(
            ledger_config=SimpleNamespace(chain_id=100),
            gas_limit=100_000,
            transaction_url="{transaction_digest}",
        )
        service.executor = SimpleNamespace(
            get_sender_address=lambda: SAFE,
            execute_transfer=lambda **kwargs: "0x" + "ab" * 32,
        )
        with pytest.raises(TimeoutError, match=r"Timeout \(60\.0s\)") as gave_up:
            service.deposit_native(10**16)
        assert "0x" + "ab" * 32 in str(gave_up.value)
        assert isinstance(gave_up.value.__cause__, TransactionNotFound)
        assert now[0] == allowances_module.MECH_DEPOSIT_RECEIPT_TIMEOUT_SECONDS
        assert 2 * now[0] < DEFAULT_DELIVERY_TIMEOUT

    def test_a_receipt_waiter_that_is_gone_fails_at_import(self) -> None:
        """A mech-client without the waiter Connect binds fails at import."""
        module = types.ModuleType("deposit_service")
        with pytest.raises(ImportError, match="wait_for_receipt is gone"):
            allowances_module.bind_receipt_timeout(module)
        module.wait_for_receipt = lambda *a, **k: None  # type: ignore[attr-defined]
        allowances_module.bind_receipt_timeout(module)
        bound = module.wait_for_receipt  # type: ignore[attr-defined]
        assert bound.keywords == {"timeout": 60.0}

    def test_a_slow_deposit_leaves_the_request_refused_with_the_deposit_kept(  # pylint: disable=too-many-arguments
        self,
        store_path: Path,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The deposit's time counts against the request's; what it put in stays."""
        offset = shifted_mech_clock(monkeypatch)
        self._native_tracker(monkeypatch)
        patched_mech.prepaid.balance = 0
        fake_w3.eth.balance = 10**18
        deposit = patched_mech.prepaid.deposit_native

        def slow(amount: int) -> str:
            offset[0] += 96.0  # its receipt took this long
            return deposit(amount)

        monkeypatch.setattr(patched_mech.prepaid, "deposit_native", slow)
        with pytest.raises(
            MechNoTimeLeft, match=f"prepaid {NATIVE_PREPAID} stays in the mech balance"
        ):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                timeout=100,
                min_wait=5.0,
                priority_mech=OTHER,
                max_payment=4 * 10**16,
                top_up_budget=None,
            )
        assert patched_mech.prepaid.deposits == [(NATIVE_PREPAID, "native")]
        assert not patched_mech.calls
        assert "mech_prefund" in audit_kinds(store_path)

    @pytest.mark.parametrize(("left", "sent"), [(5.0, True), (4.999, False)])
    def test_time_left_refuses_only_below_the_floor(
        self,
        activity: ActivityLog,
        store_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        left: float,
        sent: bool,
    ) -> None:
        """Exactly min_wait left is enough; any less pays nothing and is audited."""
        monkeypatch.setattr(
            mech_types_module, "time", types.SimpleNamespace(monotonic=lambda: 0.0)
        )
        plan = t.cast(
            RequestPlan,
            types.SimpleNamespace(chain="c", tool="t", prefunded=Prefunded()),
        )
        if sent:
            assert time_left(left, 5.0, activity, plan) == left
        else:
            with pytest.raises(MechNoTimeLeft):
                time_left(left, 5.0, activity, plan)
        blocked = audit_kinds(store_path).count(MECH_REQUEST_BLOCKED_KIND)
        assert blocked == (0 if sent else 1)

    def test_a_resend_is_not_refused_for_time_its_first_attempt_had(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Only the first attempt is held to min_wait: a resend may follow a deposit."""
        offset = shifted_mech_clock(monkeypatch)

        def resent(*args: t.Any, send: t.Callable, **kwargs: t.Any) -> dict:
            send(0, PreSignHook(kwargs["on_request_id"]))
            offset[0] += 96.0  # the gap before mech-client's resend
            return t.cast(dict, send(0, PreSignHook(kwargs["on_request_id"])))

        monkeypatch.setattr(mech_module, "send_with_nonce", resent)
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            timeout=100,
            min_wait=5.0,
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert len(patched_mech.calls) == 2

    def test_an_on_chain_report_claims_no_off_chain_validity(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """Only an off-chain request is reported as carrying no deadline."""
        report = mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            legacy_on_chain=True,
            top_up_budget=None,
        )
        assert "expires" not in report

    def test_an_explicit_request_takes_no_queue_slot(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        store_path: Path,
    ) -> None:
        """mech-client picks the nonce, the signed id is armed, nothing is held."""
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        for prompt in ("q", "q2"):
            mech_service.request(
                prompt,
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                top_up_budget=None,
            )
            call = patched_mech.calls[-1]
            assert call["nonce_mode"] == MECH_NONCE_MODE_EXPLICIT
            assert "nonces" not in call
            assert isinstance(call["on_request_id"], PreSignHook)
        assert audit_kinds(store_path).count("mech_offchain_digest") == 2
        assert mech_service.queue.in_flight("testchain", SAFE, 0) == 0

    def test_a_held_slot_does_not_block_an_explicit_request(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
    ) -> None:
        """A posted request the mech refused holds its sequential slot; no stall."""
        nonces = mech_service._nonces  # pylint: disable=protected-access
        with nonces.reserve("testchain", SAFE, OTHER, lambda: 5, timeout=1) as slot:
            slot.answered("not_accepted", mech=OTHER, salt="s", posted=True)
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            timeout=30,
            top_up_budget=None,
        )
        assert patched_mech.calls[-1]["nonce_mode"] == MECH_NONCE_MODE_EXPLICIT
        assert mech_service.queue.in_flight("testchain", SAFE, 0) == 1  # still held

    @staticmethod
    def _signed_ids(store_path: Path) -> list[str]:
        """Return the request ids Connect armed, in order, as bare hex."""
        return [
            entry["request_id"].removeprefix("0x")
            for entry in audit_entries(store_path)
            if entry["kind"] == "mech_offchain_digest"
        ]

    def _explicit_ask(self, mech_service: MechService, **kwargs: t.Any) -> dict:
        """Send one request (explicit when the config says so)."""
        return mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            top_up_budget=None,
            **kwargs,
        )

    def test_explicit_requests_are_in_flight_until_the_marketplace_records_them(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        store_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """Each still owes the balance its charge, so the prepaid bar counts it."""
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        for _ in range(2):
            self._explicit_ask(mech_service)
        first, second = self._signed_ids(store_path)
        contract = patched_mech.contract
        queue = mech_service.queue
        assert queue.in_flight("testchain", SAFE, 0, contract) == 2
        assert queue.in_flight("testchain", SAFE, 0) == 0  # slots only
        contract.records_unreadable = True  # unknown: still counted, and logged
        with caplog.at_level("WARNING", logger="agent"):
            assert queue.in_flight("testchain", SAFE, 0, contract) == 2
        assert f"could not read whether request {first} settled" in caplog.text
        contract.records_unreadable = False
        contract.recorded.add(bytes.fromhex(first))
        assert queue.in_flight("testchain", SAFE, 0, contract) == 1
        contract.recorded.add(bytes.fromhex(second))
        assert queue.in_flight("testchain", SAFE, 0, contract) == 0

    def test_an_explicit_request_past_its_deadline_is_not_in_flight(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Past the signed deadline it can no longer settle, so owes nothing."""
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        now = time.time()
        monkeypatch.setattr(mech_service.queue, "_clock", lambda: now)
        self._explicit_ask(mech_service)
        contract = patched_mech.contract
        later = now + EXPLICIT_NONCE_DEADLINE_SECONDS
        monkeypatch.setattr(mech_service.queue, "_clock", lambda: later - 1)
        assert mech_service.queue.in_flight("testchain", SAFE, 0, contract) == 1
        monkeypatch.setattr(mech_service.queue, "_clock", lambda: later)
        self._explicit_ask(mech_service)  # signing the next one prunes the first
        held = mech_service.queue._explicit_held(
            "testchain"
        )  # pylint: disable=protected-access
        assert len(held) == 1
        contract.recorded.update(bytes.fromhex(key) for key in held)
        assert mech_service.queue.in_flight("testchain", SAFE, 0, contract) == 0

    def test_a_lost_explicit_answer_stays_in_flight_and_a_refusal_does_not(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
    ) -> None:
        """Counted from its signing: a lost answer may settle, a refused one never."""
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        queue, contract = mech_service.queue, patched_mech.contract
        patched_mech.raises = OffchainRequestRejected(
            "HTTP 400", request_id="0x01", nonce=5, status=400, reason="", unsent=[]
        )
        with pytest.raises(MechRefused):
            self._explicit_ask(mech_service)
        assert queue.in_flight("testchain", SAFE, 0, contract) == 0
        patched_mech.raises = None
        patched_mech.raises_after_signing = ConnectionError("POST timed out")
        with pytest.raises(MechAnswerUnknown):
            self._explicit_ask(mech_service)
        assert queue.in_flight("testchain", SAFE, 0, contract) == 1

    def test_a_sequential_request_is_counted_by_its_slot_alone(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """Only an explicit request is remembered apart from the allocator."""
        self._explicit_ask(mech_service)
        queue = mech_service.queue
        assert queue.in_flight("testchain", SAFE, 0, patched_mech.contract) == (
            queue.in_flight("testchain", SAFE, 0)
        )

    @pytest.mark.parametrize(
        ("error", "expected", "freed"),
        [
            (
                OffchainRequestRejected(
                    "HTTP 400",
                    request_id="0x01",
                    nonce=5,
                    status=400,
                    reason="",
                    unsent=[],
                ),
                MechRefused,
                True,
            ),
            (ConnectionError("rpc down"), MechNotSent, True),
            (None, MechAnswerUnknown, False),
        ],
    )
    def test_an_explicit_request_s_id_is_freed_only_when_nothing_was_bought(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        error: Exception | None,
        expected: type[Exception],
        freed: bool,
    ) -> None:
        """Refused or never sent frees the id; a lost answer holds it as spent."""
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        patched_mech.raises = error
        if error is None:
            patched_mech.raises_after_signing = ConnectionError("POST timed out")
        with pytest.raises(expected):
            self._explicit_ask(mech_service, request_id="r1")
        patched_mech.raises = patched_mech.raises_after_signing = None
        if freed:
            assert self._explicit_ask(mech_service, request_id="r1")["request_ids"]
        else:
            with pytest.raises(MechError, match="cannot tell whether it was paid"):
                self._explicit_ask(mech_service, request_id="r1")

    @pytest.mark.parametrize("nonce_mode", MECH_NONCE_MODES)
    def test_an_id_armed_but_never_signed_is_withdrawn(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        settings_store: SettingsStore,
        patched_mech: FakeMarketplaceService,
        nonce_mode: MechNonceMode,
    ) -> None:
        """A send that fails between arming and signing leaves no grant behind."""
        app_config.mech_nonce_mode = nonce_mode
        service, guard = self._restricted_mech_service(
            account, app_config, activity, settings_store
        )
        patched_mech.raises_before_signing = ConnectionError("rpc down")
        with pytest.raises(MechError):
            service.request(
                "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        assert "mech_offchain_digest" in audit_kinds(app_config.store_path)  # armed
        assert not guard._allowed_digests  # pylint: disable=protected-access

    @pytest.mark.parametrize("top_up", [None, 10**16])
    def test_an_explicit_request_withdraws_what_it_armed(  # pylint: disable=too-many-arguments
        self,
        account: LocalAccount,
        app_config: AppConfig,
        activity: ActivityLog,
        settings_store: SettingsStore,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
        top_up: int | None,
    ) -> None:
        """A 402 top-up passes the guard during the send; nothing armed outlives it."""
        self._native_tracker(monkeypatch)
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        service, guard = self._restricted_mech_service(
            account, app_config, activity, settings_store, fake_w3
        )
        patched_mech.top_up = top_up
        service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        assert len(fake_w3.eth.sent) == (1 if top_up else 0)
        assert not guard._allowed_digests  # pylint: disable=protected-access
        assert not guard._deposit_allowances  # pylint: disable=protected-access

    def test_mech_client_s_sequential_resend_is_refused_unsent(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A mech with explicit nonces off: the resend's id is never signed.

        mech-client's real `send_request` answers the 503 by resending
        sequentially in the same call; the second pre-sign call refuses it,
        and the first id stops counting in flight.
        """
        posted: list[dict] = []

        def post(url: str, payload: dict) -> t.Any:
            posted.append(payload)
            refused = marketplace_module.requests.Response()
            refused.status_code = 503
            refused._content = json.dumps(  # pylint: disable=protected-access
                {"reason": "explicit-nonce requests are not enabled on this mech"}
            ).encode()
            return refused

        service = self._real_send_service(monkeypatch, priced_manifest(None), post)
        armed: list[bytes] = []
        queue = SimpleNamespace(signed=[], dropped=[])
        queue.explicit_signed = lambda chain, key: queue.signed.append(key)
        queue.explicit_dropped = lambda chain, key: queue.dropped.append(key)
        explicit = ExplicitSend(
            lambda request_id, nonce: armed.append(request_id), [], queue, "testchain"
        )

        def send(**extra: t.Any) -> dict:
            return asyncio.run(
                service.send_request(
                    prompts=("q",),
                    tools=(PRICED_TOOL,),
                    priority_mech=OTHER,
                    use_offchain=True,
                    max_price=10**18,
                    **extra,
                )
            )

        with caplog.at_level("WARNING", logger="agent"):
            with pytest.raises(MechNotSent, match="mech-explicit-nonces-off") as e:
                explicit(send)
        assert len(posted) == 1  # the resend was never signed
        (signed,) = armed
        assert queue.dropped == queue.signed == [signed.hex()]
        # the agent is told what happened; the operator's fix is in the log
        assert str(e.value).endswith("so nothing was bought")
        assert "MECH_NONCE_MODE=sequential" in caplog.text
        assert e.value.deposited == 0

    def test_a_402_top_up_before_the_resend_refusal_is_carried(self) -> None:
        """Only the first POST's 402 top-up rides on the refusal, not the prefund."""
        queue = SimpleNamespace(signed=[], dropped=[])
        queue.explicit_signed = lambda chain, key: queue.signed.append(key)
        queue.explicit_dropped = lambda chain, key: queue.dropped.append(key)
        explicit = ExplicitSend(lambda request_id, nonce: None, [], queue, "testchain")
        explicit.hook.record_deposit(7)  # the prepaid deposit, handed to the hook

        def send(**extra: t.Any) -> dict:
            hook = extra["on_request_id"]
            hook.mark_received()
            hook(b"\x01" * 32, 5)
            hook.mark_posting()
            hook.record_deposit(3)  # the mech's 402, topped up
            hook(b"\x02" * 32, 5)  # mech-client's sequential resend
            return {}

        with pytest.raises(MechNotSentFinal) as refused:
            explicit(send)
        assert refused.value.deposited == 3
        assert queue.dropped == queue.signed

    def test_a_refusal_carrying_a_deposit_audits_it(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
    ) -> None:
        """A not-sent request that topped up the prepaid balance records the deposit."""
        refused = MechNotSentFinal("rule 'mech-explicit-nonces-off': refused")
        refused.deposited = 3
        patched_mech.raises_after_signing = refused
        with pytest.raises(MechNotSentFinal):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                top_up_budget=None,
                request_id="r1",
            )
        (deposit,) = [
            e for e in audit_entries(store_path) if e["kind"] == "mech_deposit"
        ]
        assert (deposit["amount"], deposit["request_id"]) == ("3", "r1")
        assert "mech_request_not_sent" in audit_kinds(store_path)

    def test_an_explicit_id_whose_signing_failed_is_not_in_flight(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
    ) -> None:
        """Counted from its signing; a send that failed before the POST frees it."""
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        patched_mech.raises_before_signing = SignerError("the guard refused it")
        with pytest.raises(MechNotSent):
            self._explicit_ask(mech_service)
        queue, contract = mech_service.queue, patched_mech.contract
        assert queue.in_flight("testchain", SAFE, 0, contract) == 0

    def test_a_second_explicit_request_prepays_for_the_first(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The balance one call left is owed to the first, so the second deposits."""
        self._native_tracker(monkeypatch)
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        patched_mech.prepaid.balance = 10**16  # one call at the 10**16 rate
        fake_w3.eth.balance = 10**18
        cap = 4 * 10**16
        for key in ("ab", "cd"):
            patched_mech.result["request_ids"] = [key]
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=cap,
                top_up_budget=None,
            )
        assert patched_mech.prepaid.deposits == [(NATIVE_PREPAID, "native")]

    @pytest.mark.parametrize(
        ("status", "reason", "error", "rule"),
        [
            (400, "Bad Request", MechRefused, "mech-request-rejected"),
            (402, "Payment Required", MechRefused, "mech-request-rejected"),
            (503, "Service Unavailable", MechNotSent, "mech-nonce-gap"),
            (500, "Internal Server Error", MechAnswerUnknown, "mech-answer-unknown"),
        ],
    )
    def test_an_explicit_request_s_answer_keeps_its_nonce_rule(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        status: int,
        reason: str,
        error: type[Exception],
        rule: str,
    ) -> None:
        """The mech's HTTP answer reads as the rule the sequential path names."""
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        patched_mech.raises = OffchainRequestRejected(
            f"HTTP {status}",
            request_id="0x01",
            nonce=5,
            status=status,
            reason=reason,
            unsent=[],
        )
        with pytest.raises(error, match=f"rule '{rule}'"):
            mech_service.request(
                "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )

    def test_an_explicit_request_s_failed_top_up_is_a_refusal(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
    ) -> None:
        """A top-up the mech asked for and that failed bought nothing."""
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        patched_mech.raises = OffchainTopUpFailed(
            "top-up failed", request_id="0x01", nonce=5, unsent=[]
        )
        with pytest.raises(MechRefused, match="rule 'mech-request-rejected'"):
            mech_service.request(
                "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )

    def test_an_explicit_request_lost_after_posting_stays_pending(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
        store_path: Path,
    ) -> None:
        """A transport failure after the POST holds the signed id for mech_result."""
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        patched_mech.raises_after_signing = ConnectionError("reset")
        with pytest.raises(MechAnswerUnknown) as e:
            mech_service.request(
                "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        (signed,) = [
            entry["request_id"]
            for entry in audit_entries(store_path)
            if entry["kind"] == "mech_offchain_digest"
        ]
        assert e.value.pending_request_ids == [signed.removeprefix("0x")]

    def test_an_explicit_request_failing_before_signing_is_not_sent(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
    ) -> None:
        """Nothing was signed or posted, so nothing was bought."""
        app_config.mech_nonce_mode = MECH_NONCE_MODE_EXPLICIT
        patched_mech.raises = ConnectionError("rpc down")
        with pytest.raises(MechNotSent):
            mech_service.request(
                "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )

    def test_offchain_request_signs_the_nonce_connect_allocated(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """mech-client is handed the allocated nonce and the verifying hook (T3)."""
        report = mech_service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        call = patched_mech.calls[-1]
        assert call["nonces"] == [patched_mech.contract.nonce]
        assert callable(call["on_request_id"])
        assert report["expires"] is None  # an off-chain request has no deadline
        second = mech_service.request(
            "q2", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        # the first is accepted but unsettled, so the next nonce is taken
        assert patched_mech.calls[-1]["nonces"] == [patched_mech.contract.nonce + 1]
        assert second["expires"] is None

    def test_the_delivery_wait_runs_off_the_nonce_lock(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Under the lock the send waits only ACK_WAIT_SECONDS; the rest resumes after."""
        patched_mech.result["deliveries"] = {}  # nothing yet when the POST returns
        answers = [{}, {"ab": DeliveryResult(request_id="ab", data={"a": 1}, url=None)}]

        async def watch(*_args: t.Any) -> dict:
            return answers.pop(0)

        monkeypatch.setattr(mech_module.MechService, "_watch", staticmethod(watch))
        still = mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            timeout=30,
            top_up_budget=None,
        )
        assert patched_mech.calls[-1]["timeout"] == mech_module.ACK_WAIT_SECONDS
        assert still["pending_request_ids"] == ["ab"]  # the resumed watch saw none
        patched_mech.contract.nonce += 1
        done = mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            timeout=30,
            top_up_budget=None,
        )
        assert done["delivery_results"] == {"ab": {"a": 1}}
        assert "pending_request_ids" not in done
        patched_mech.contract.nonce += 1
        offset = shifted_mech_clock(monkeypatch)
        send = patched_mech.send_request

        async def slow_send(**kwargs: object) -> dict:
            offset[0] += 31.0  # the send spends the whole budget
            return await send(**kwargs)

        monkeypatch.setattr(patched_mech, "send_request", slow_send)
        short = mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            timeout=30,
            top_up_budget=None,
        )
        assert short["pending_request_ids"] == ["ab"]  # no time left to resume

    def test_a_chat_tool_reports_the_completion_and_usage(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """Messages JSON in; completion text plus usage out (the shared contract)."""
        patched_mech.result["deliveries"] = {
            "ab": DeliveryResult(
                request_id="ab",
                data={
                    "result": json.dumps(
                        {
                            "content": "Hello",
                            "usage": {"prompt_tokens": 3, "completion_tokens": 1},
                        }
                    )
                },
                url=None,
            )
        }
        report = mech_service.request(
            json.dumps([{"role": "user", "content": "hi"}]),
            "chat",
            chain="testchain",
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert report["completion"] == "Hello"
        assert report["usage"] == {"prompt_tokens": 3, "completion_tokens": 1}

    def test_a_rejected_request_names_its_rule(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
    ) -> None:
        """The mech's answer becomes a refusal naming the nonce rule.

        It bought nothing, so the caller's request_id is free to send again.
        """
        patched_mech.raises = OffchainRequestRejected(
            "HTTP 402",
            request_id="0x01",
            nonce=5,
            status=402,
            reason="Payment Required",
            unsent=[],
        )
        with pytest.raises(MechRefused, match="rule 'mech-request-rejected'"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                request_id="r1",
                top_up_budget=None,
            )
        (refusal,) = [e for e in audit_entries(store_path) if e["kind"] == "refusal"]
        assert refusal["rule"] == "mech-request-rejected"
        assert "mech_deposit" not in audit_kinds(store_path)  # nothing was deposited
        patched_mech.raises = None
        report = mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            request_id="r1",
            top_up_budget=None,
        )
        assert report.get("replayed") is None

    def test_a_deposit_before_a_second_402_is_audited(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
    ) -> None:
        """The top-up landed but the mech refused anyway: the deposit is on record."""
        patched_mech.raises = OffchainRequestRejected(
            "HTTP 402",
            request_id="0x01",
            nonce=5,
            status=402,
            reason="Payment Required",
            unsent=[],
            deposited=7,
        )
        with pytest.raises(MechRefused, match="rule 'mech-request-rejected'"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                request_id="r1",
                top_up_budget=None,
            )
        (deposit,) = [
            e for e in audit_entries(store_path) if e["kind"] == "mech_deposit"
        ]
        assert deposit["amount"] == "7"
        assert deposit["chain"] == "testchain"
        assert deposit["request_id"] == "r1"

    def test_a_top_up_above_the_deposit_cap_is_refused_before_any_deposit(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """One request deposits at most its deposit cap, whatever the mech asks.

        The mech asks for more than the cap: nothing is deposited, the audit
        shows no deposit, and the mech's refusal names the bound. The cap here
        is the prepaid deposit's own amount, which is above this max_payment.
        """
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, False),
        )
        patched_mech.prepaid.balance = ON_CHAIN_RATE  # this call is covered
        # the second request is admitted on that balance alone, as an explicit
        # one is: in sequential mode the first one's held slot would count
        mech_service._config.mech_nonce_mode = (  # pylint: disable=protected-access
            MECH_NONCE_MODE_EXPLICIT
        )
        patched_mech.top_up = 2 * NATIVE_PREPAID
        with pytest.raises(MechRefused, match=f"above the {NATIVE_PREPAID}"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=5 * 10**16,
                top_up_budget=None,
            )
        assert not fake_w3.eth.sent
        kinds = audit_kinds(store_path)
        assert "transaction" not in kinds
        assert "mech_deposit" not in kinds
        (allowance,) = [
            e
            for e in audit_entries(store_path)
            if e["kind"] == "mech_deposit_allowance"
        ]
        assert allowance["amount_cap"] == str(NATIVE_PREPAID)
        (refused,) = [
            e for e in audit_entries(store_path) if e["kind"] == "mech_deposit_refused"
        ]
        assert refused["amount"] == str(2 * NATIVE_PREPAID)
        patched_mech.top_up = 5 * 10**16  # at the bound: deposited
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            max_payment=5 * 10**16,
            top_up_budget=None,
        )
        assert len(fake_w3.eth.sent) == 1

    def test_a_top_up_stays_within_mech_client_s_ratio_of_the_price_under_a_larger_max_payment(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A max_payment 100x the price arms a cap of only the ratio times the price.

        The mech asks for more than that ratio (yet within max_payment):
        nothing is deposited, and the refusal names the ratio's bound.
        """
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, False),
        )
        ratio_cap = _MAX_AUTO_DEPOSIT_RATIO * 10**16  # the mech's price is 10**16
        patched_mech.top_up = ratio_cap + 1
        with pytest.raises(MechRefused, match=f"above the {ratio_cap} "):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=10**18,
                top_up_budget=None,
            )
        assert not fake_w3.eth.sent
        (allowance,) = [
            e
            for e in audit_entries(store_path)
            if e["kind"] == "mech_deposit_allowance"
        ]
        assert allowance["amount_cap"] == str(ratio_cap)
        assert "mech_deposit" not in audit_kinds(store_path)

    def test_only_the_safe_s_call_to_the_tracker_is_held_as_a_top_up(
        self,
        mech_service: MechService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Every other transaction the flow sends passes the top-up's bound untouched.

        A token's top-up is its deposit(uint256) amount; an approve of the
        token, a call that is not the safe's, and bytes that do not decode
        are not top-ups (the guard judges those).
        """
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, True),
        )
        prepaid = FakeDepositService()
        monkeypatch.setattr(allowances_module, "DepositService", prepaid.built)
        allowances = mech_service._allowances  # pylint: disable=protected-access
        priced = PricedMech(OTHER, 42, 10**16, NATIVE_PAYMENT_TYPE)
        deposit = bytes.fromhex(DEPOSIT_SELECTOR) + abi_encode(["uint256"], [7])
        over = bytes.fromhex(DEPOSIT_SELECTOR) + abi_encode(
            ["uint256"], [NATIVE_PREPAID + 1]
        )
        with allowances.auto_deposit_armed(request_plan(priced), PreSignHook()):
            for to, data in (
                (OTHER, exec_transaction_calldata(TRACKER, data=deposit)),
                (SAFE, "0x"),
                (SAFE, "0x" + EXEC_TRANSACTION_SELECTOR + "00"),
                (
                    SAFE,
                    exec_transaction_calldata(
                        PAYMENT_TOKEN, data=approve_data(TRACKER)
                    ),
                ),
            ):
                allowances.check_top_up("testchain", to, data)
            with pytest.raises(
                SignerError,
                match=f"the top-up of {NATIVE_PREPAID + 1} is above the ",
            ):
                allowances.check_top_up(
                    "testchain", SAFE, exec_transaction_calldata(TRACKER, data=over)
                )
        # disarmed once the send ends: nothing is held as a top-up
        allowances.check_top_up(
            "testchain", SAFE, exec_transaction_calldata(TRACKER, data=deposit)
        )

    def test_prices_and_top_ups_stay_within_the_mech_session_cap(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A session's mech payments, request prices and top-ups together, stay capped.

        Each request draws its max_payment as it is authorized, and its 402
        top-up as it is sent: the top-up that would pass the session cap is
        refused, naming it, before anything is deposited.
        """
        monkeypatch.setattr(
            allowances_module,
            "deposit_tracker",
            lambda chain, payment_type: (TRACKER, False),
        )
        grants = grant_store("root")
        token = grants.mint(
            "root",
            auth_module.TokenGrant(
                scopes=("mech",),
                max_mech_payment_per_session=9 * 10**16,
                expires_at=TOKEN_EXPIRES_AT,
            ),
        )

        def budget(amount: int) -> str | None:
            try:
                grants.draw_mech_top_up(token, amount)
            except auth_module.GrantRefused as e:
                return e.message
            return None

        patched_mech.top_up = 2 * 10**16
        price = 3 * 10**16

        def request() -> dict:
            # as the mount does
            grants.authorize(token, "mech_request", {"max_payment": price})
            return mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                max_payment=price,
                top_up_budget=budget,
            )

        request()  # 3 drawn for the price, 2 for the top-up: 5 of 9
        with pytest.raises(MechRefused, match="rule 'token-mech-session-cap'") as e:
            request()  # 8 for the price, and the top-up would make it 10
        assert "request prices and top-ups together" in str(e.value)
        assert len(fake_w3.eth.sent) == 1  # the first top-up only

    def test_a_failed_top_up_after_the_post_keeps_the_nonce_held(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
    ) -> None:
        """mech-client's top-up failed after the POST: refused, its nonce held."""
        patched_mech.raises = OffchainTopUpFailed(
            "deposit reverted", request_id="0x01", nonce=5, unsent=[]
        )
        with pytest.raises(MechRefused, match="auto top-up for nonce 5 failed"):
            mech_service.request(
                "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        (refusal,) = [e for e in audit_entries(store_path) if e["kind"] == "refusal"]
        assert refusal["rule"] == "mech-request-rejected"
        nonces = mech_service._nonces  # pylint: disable=protected-access
        with nonces.reserve("testchain", SAFE, OTHER, lambda: 5, timeout=1) as slot:
            assert slot.nonce == 6  # held until it settles

    def test_a_top_up_refused_before_any_deposit_frees_the_nonce(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
    ) -> None:
        """mech-client frees the nonce of a top-up refused before it sent anything.

        Connect frees nothing itself: the refusal is reported as before, and
        the next request takes the same nonce, once.
        """
        patched_mech.raises = OffchainTopUpFailed(
            "the wallet holds less than the deposit",
            request_id="0x01",
            nonce=5,
            unsent=[],
            deposit_sent=False,
        )
        with pytest.raises(MechRefused, match="auto top-up for nonce 5 failed") as e:
            mech_service.request(
                "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        assert "stays held" not in str(e.value)
        (refusal,) = [e for e in audit_entries(store_path) if e["kind"] == "refusal"]
        assert refusal["rule"] == "mech-request-rejected"
        assert not [e for e in audit_entries(store_path) if e["kind"] == "mech_deposit"]
        nonces = mech_service._nonces  # pylint: disable=protected-access
        with nonces.reserve("testchain", SAFE, OTHER, lambda: 5, timeout=1) as slot:
            assert slot.nonce == 5  # free again
            slot.answered("accepted", mech=OTHER, salt="s", posted=True)
        with nonces.reserve("testchain", SAFE, OTHER, lambda: 5, timeout=1) as slot:
            assert slot.nonce == 6  # freed once, not twice

    @pytest.mark.parametrize(
        ("status", "reason"),
        [(502, "Bad Gateway"), (401, "nonce already used")],  # a reworded 401 too
    )
    def test_a_lost_answer_is_possibly_paid_not_a_refusal(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        status: int,
        reason: str,
    ) -> None:
        """A 5xx or an unrecognised 401: the mech may hold it, so the id is not freed."""
        patched_mech.raises = OffchainRequestRejected(
            f"HTTP {status}",
            request_id="0x01",
            nonce=5,
            status=status,
            reason=reason,
            unsent=[],
        )
        with pytest.raises(MechError, match="rule 'mech-answer-unknown'") as raised:
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                request_id="r9",
                top_up_budget=None,
            )
        assert not isinstance(raised.value, MechNotSent)
        kinds = audit_kinds(store_path)
        assert "mech_request_failed" in kinds
        assert "refusal" not in kinds
        # the id the pre-sign hook would have checked, so mech_result can
        # collect a delivery the safe may have paid for
        (held,) = t.cast(MechAnswerUnknown, raised.value).pending_request_ids
        assert held in str(raised.value)
        (failed,) = [
            e for e in audit_entries(store_path) if e["kind"] == "mech_request_failed"
        ]
        assert failed["pending_request_ids"] == [held]
        patched_mech.raises = None
        with pytest.raises(MechError, match=f"{held}.*cannot tell whether it was paid"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                request_id="r9",
                top_up_budget=None,
            )

        async def _watch(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            assert pending.offchain
            assert pending.mech == OTHER
            return {key: DeliveryResult(key, {"answer": "42"}, None)}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_watch))
        assert mech_service.result(held, timeout=1)["result"] == {"answer": "42"}

    def test_a_lost_answer_after_a_top_up_records_its_deposit(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
    ) -> None:
        """A 5xx after the top-up landed: the deposit is on record, the id pending."""
        patched_mech.raises = OffchainRequestRejected(
            "HTTP 502",
            request_id="0x01",
            nonce=5,
            status=502,
            reason="Bad Gateway",
            unsent=[],
            deposited=7,
        )
        with pytest.raises(MechAnswerUnknown) as raised:
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                request_id="r3",
                top_up_budget=None,
            )
        assert raised.value.deposited == 7
        (deposit,) = [
            e for e in audit_entries(store_path) if e["kind"] == "mech_deposit"
        ]
        assert (deposit["amount"], deposit["request_id"]) == ("7", "r3")

    def test_a_transport_error_after_signing_keeps_the_id_pending(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Signed, then the connection dropped: the mech may hold it, so its id waits."""
        patched_mech.raises_after_signing = ConnectionError("connection reset")
        with pytest.raises(
            MechAnswerUnknown, match="cause is in Connect's log"
        ) as raised:
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                request_id="r7",
                top_up_budget=None,
            )
        (held,) = raised.value.pending_request_ids
        (failed,) = [
            e for e in audit_entries(store_path) if e["kind"] == "mech_request_failed"
        ]
        assert failed["pending_request_ids"] == [held]
        assert "refusal" not in audit_kinds(store_path)
        signed = [
            e for e in audit_entries(store_path) if e["kind"] == "mech_offchain_digest"
        ]
        assert signed[-1]["request_id"].removeprefix("0x") == held  # the armed id

        async def _watch(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            return {key: DeliveryResult(key, {"answer": "42"}, None)}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_watch))
        assert mech_service.result(held, timeout=1)["result"] == {"answer": "42"}

    @pytest.fixture(name="operator")
    def operator_fixture(
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        make_app: t.Callable,
    ) -> t.Iterator[TestClient]:
        """Return the operator's client: a local origin, no bearer token."""
        with TestClient(
            make_app(test_signer, app_config, activity, token="tok"),  # nosec B106
            base_url="http://127.0.0.1:8716",
        ) as client:
            yield client

    @staticmethod
    def _stall(mech_service: MechService, for_seconds: float) -> None:
        """Hold one accepted slot, then stall the queue `for_seconds` ago."""
        mech_service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        nonces = mech_service._nonces  # pylint: disable=protected-access
        with nonces.reserve("testchain", SAFE, OTHER, lambda: 5, timeout=1) as slot:
            # another signer took it
            slot.answered("taken", mech=OTHER, salt="", posted=True)
        queue = nonces._queue(  # pylint: disable=protected-access
            nonces.key("testchain", SAFE)
        )
        queue.stalled_at = time.time() - for_seconds

    def test_the_operator_reads_each_safe_s_queue(
        self,
        operator: TestClient,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
    ) -> None:
        """GET /mech-queue says whether each safe's queue is stalled, and since when."""
        app_config.chains["nosafe"] = ChainConfig(rpc_url="http://127.0.0.1:9")
        assert operator.get("/mech-queue").json() == {
            "testchain": {"stalled": False, "stalled_since": None}
        }
        self._stall(mech_service, 60)
        assert patched_mech.calls  # the stalled request went to the fake
        assert operator.get("/mech-queue").json()["testchain"] == {
            "stalled": True,
            "stalled_since": pytest.approx(time.time() - 60, abs=30),
        }

    def test_hard_cancel_route_removed(self, operator: TestClient) -> None:
        """No route answers POST /mech-queue/hard-cancel: nothing to pay from here."""
        path = "/mech-queue/hard-cancel"
        answer = operator.post(path, json={"chain": "testchain"})
        assert answer.status_code == 405
        assert path not in operator.app.openapi()["paths"]  # type: ignore[attr-defined]
        assert not [
            route
            for route in operator.app.routes  # type: ignore[attr-defined]
            if getattr(route, "path", None) == path
        ]

    def test_no_hard_cancel_message(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """However long a queue has stalled, nothing tells the agent to hard cancel."""

        async def no_delivery(*_args: t.Any) -> dict:
            return {}

        monkeypatch.setattr(
            mech_module.MechService, "_watch", staticmethod(no_delivery)
        )
        patched_mech.result["deliveries"] = {}  # the answer is still pending
        self._stall(mech_service, 30 * 24 * 3600)
        assert mech_service.queue.report("testchain") == {"mech_queue_stalled": True}
        said = [
            mech_service.queue.note("testchain"),
            json.dumps(mech_service.result("ab", timeout=1)),
        ]
        # and nothing the session is handed to read says it either
        assets = workspace_module.assets_dir()
        said += [
            path.read_text(encoding="utf-8")
            for path in [assets / "CLAUDE.md", *assets.glob("skills/*/SKILL.md")]
        ]
        for text in said:
            assert not re.search(r"hard[ _-]?cancel", text, re.IGNORECASE), text

    def test_a_request_after_shutdown_is_refused_and_arms_nothing(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        guard: Guard,
    ) -> None:
        """mech-queue-closed is a refusal before the POST: nothing sent or armed."""
        mech_service.queue.close()
        with pytest.raises(MechNotSent, match="rule 'mech-queue-closed'"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                request_id="r1",
                top_up_budget=None,
            )
        assert patched_mech.calls == []
        assert not guard._allowed_digests  # pylint: disable=protected-access
        assert not guard._deposit_allowances  # pylint: disable=protected-access

    def test_a_stalled_queue_is_reported(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """mech_request and mech_result both say mech_queue_stalled."""

        async def no_delivery(*_args: t.Any) -> dict:
            return {}

        monkeypatch.setattr(
            mech_module.MechService, "_watch", staticmethod(no_delivery)
        )
        nonces = mech_service._nonces  # pylint: disable=protected-access
        patched_mech.result["deliveries"] = {}  # the answer is still pending
        mech_service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        with nonces.reserve("testchain", SAFE, OTHER, lambda: 5, timeout=1) as slot:
            # another signer took it
            slot.answered("taken", mech=OTHER, salt="", posted=True)
        assert nonces.stalled("testchain", SAFE)
        assert mech_service.result("ab", timeout=1)["mech_queue_stalled"] is True
        # the probe at mapNonces is refused outright, so the stall stands
        patched_mech.raises = OffchainRequestRejected(
            "HTTP 402",
            request_id="0x01",
            nonce=5,
            status=402,
            reason="Payment Required",
            unsent=[],
        )
        with pytest.raises(MechError, match="mech_queue_stalled"):
            mech_service.request(
                "q2", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )

    def test_an_on_chain_request_waits_for_held_offchain_slots(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """An on-chain request would take mapNonces, which a held slot claims."""
        mech_service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        monkeypatch.setattr(mech_nonces_module, "POLL_SECONDS", 0.01, raising=True)
        nonces = mech_service._nonces  # pylint: disable=protected-access
        exclusive = nonces.exclusive

        def brief(*args: t.Any, timeout: float, **kwargs: t.Any) -> t.Any:
            # a short lock wait, so the request's own budget is not what runs out
            return exclusive(*args, timeout=0.05, **kwargs)

        monkeypatch.setattr(nonces, "exclusive", brief)
        with pytest.raises(MechError, match="rule 'mech-in-flight'"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                legacy_on_chain=True,
                timeout=30,
                top_up_budget=None,
            )
        patched_mech.contract.nonce += 1  # the off-chain one settled
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            legacy_on_chain=True,
            top_up_budget=None,
        )
        assert "nonces" not in patched_mech.calls[-1]

    def test_a_delivery_starts_its_slots_settle_clock(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        app_config: AppConfig,
    ) -> None:
        """The allocator learns which held nonce was delivered, and when."""
        patched_mech.result["nonces"] = [patched_mech.contract.nonce]
        mech_service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        nonces = mech_service._nonces  # pylint: disable=protected-access
        queue = nonces._queue(  # pylint: disable=protected-access
            nonces.key("testchain", SAFE)
        )
        assert queue.slots[patched_mech.contract.nonce].delivered_at is not None
        assert nonces.gap_retries == app_config.mech_gap_retries
        # pylint: disable-next=protected-access
        assert nonces._settle_timeout == app_config.mech_settle_timeout

    @pytest.mark.parametrize(
        ("request_ids", "deliveries", "delivered"),
        [
            (["ab"], {}, False),  # still pending: its clock waits for the timeout
            (["ab"], {"ab": {"a": 1}}, True),
        ],
    )
    def test_only_a_delivered_request_starts_its_settle_clock(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        request_ids: list,
        deliveries: dict,
        delivered: bool,
    ) -> None:
        """The allocator hears of a delivery only for the nonce that got one."""

        async def nothing(*_args: t.Any) -> dict:
            return {}

        monkeypatch.setattr(mech_module.MechService, "_watch", staticmethod(nothing))
        nonce = patched_mech.contract.nonce
        patched_mech.result = {
            **patched_mech.result,
            "request_ids": request_ids,
            "nonces": [nonce],
            "deliveries": {
                key: DeliveryResult(request_id=key, data=data, url=None)
                for key, data in deliveries.items()
            },
        }
        mech_service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        nonces = mech_service._nonces  # pylint: disable=protected-access
        queue = nonces._queue(  # pylint: disable=protected-access
            nonces.key("testchain", SAFE)
        )
        assert (queue.slots[nonce].delivered_at is not None) is delivered

    @pytest.mark.parametrize(
        ("data", "url", "freed"),
        [
            ({"status": "rejected"}, None, True),
            ({"status": "rejected"}, "https://gateway.example/ab", False),
            ({"answer": "42"}, None, False),
            ({"status": "ok"}, None, False),
        ],
    )
    def test_only_an_inline_rejection_frees_its_slot(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        data: dict,
        url: str | None,
        freed: bool,
    ) -> None:
        """Only an inline rejection frees its nonce; any other delivery settles it."""
        nonce = patched_mech.contract.nonce
        delivery = DeliveryResult(request_id="ab", data=data, url=url)

        async def watched(*_args: t.Any) -> dict:
            return {"ab": delivery}

        # the delivery arrives after the queue's lock is released, which is
        # the case mech-client's own send cannot see
        monkeypatch.setattr(mech_module.MechService, "_watch", staticmethod(watched))
        patched_mech.result = {
            **patched_mech.result,
            "request_ids": ["ab"],
            "nonces": [nonce],
            "deliveries": {},  # nothing in the ack window: the slot is held
        }
        mech_service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        queue = self._queue(mech_service)
        if freed:
            assert nonce not in queue.slots
        else:
            assert queue.slots[nonce].delivered_at is not None

    def test_a_rejected_delivery_hands_its_nonce_to_the_next_request(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The mech discarded the request, so mapNonces still equals its nonce."""

        async def rejected(*_args: t.Any) -> dict:
            return {
                "ab": DeliveryResult(
                    request_id="ab", data={"status": "rejected"}, url=None
                )
            }

        monkeypatch.setattr(mech_module.MechService, "_watch", staticmethod(rejected))
        nonce = patched_mech.contract.nonce
        patched_mech.result = {
            **patched_mech.result,
            "request_ids": ["ab"],
            "nonces": [nonce],
            "deliveries": {},
        }
        mech_service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        assert patched_mech.calls[-1]["nonces"] == [nonce]
        mech_service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        assert patched_mech.calls[-1]["nonces"] == [nonce]

    def test_a_rejected_slot_held_below_another_still_settles(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Freeing is refused while a later slot is held, so the clock must start."""

        async def nothing(*_args: t.Any) -> dict:
            return {}

        monkeypatch.setattr(mech_module.MechService, "_watch", staticmethod(nothing))
        nonce = patched_mech.contract.nonce
        patched_mech.result = {
            **patched_mech.result,
            "request_ids": ["ab"],
            "nonces": [nonce],
            "deliveries": {},
        }
        for _ in range(2):  # nonce and nonce + 1 are both held, neither delivered
            mech_service.request(
                "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        queue = self._queue(mech_service)
        assert queue.slots[nonce].delivered_at is None
        mech_service.queue.settle(
            "testchain",
            [(nonce, {"status": "rejected"}, None)],
            salt=queue.slots[nonce].salt,
        )
        assert nonce in queue.slots
        assert queue.slots[nonce].delivered_at is not None

    @pytest.mark.parametrize(
        ("data", "freed"),
        [({"status": "rejected"}, True), ({"answer": "42"}, False)],
    )
    def test_a_delivery_read_through_mech_result_settles_its_slot(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        data: dict,
        freed: bool,
    ) -> None:
        """A delivery that arrives after the caller's wait still settles its slot."""

        async def nothing(*_args: t.Any) -> dict:
            return {}

        async def late(*_args: t.Any) -> dict:
            return {"ab": DeliveryResult(request_id="ab", data=data, url=None)}

        monkeypatch.setattr(mech_module.MechService, "_watch", staticmethod(nothing))
        nonce = patched_mech.contract.nonce
        patched_mech.result = {
            **patched_mech.result,
            "request_ids": ["ab"],
            "nonces": [nonce],
            "deliveries": {},
        }
        out = mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            timeout=30,  # _watch answers nothing: the wait ends with no delivery
            top_up_budget=None,
        )
        assert out["pending_request_ids"] == ["ab"]
        assert self._queue(mech_service).slots[nonce].delivered_at is None
        monkeypatch.setattr(mech_module.MechService, "_watch", staticmethod(late))
        assert mech_service.result("ab")["result"] == data
        queue = self._queue(mech_service)
        if freed:
            assert nonce not in queue.slots
        else:
            assert queue.slots[nonce].delivered_at is not None

    def test_a_rejection_inside_the_send_is_not_stamped(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """mech-client answered that slot under the lock, and its nonce is free."""
        stamped: list[int] = []
        allocator = mech_service.queue.allocator
        delivered = allocator.delivered

        def record(chain: str, sender: str, nonces: t.Iterable[int]) -> None:
            """Keep the nonces the stamp was asked for, then stamp them."""
            asked = list(nonces)
            stamped.extend(asked)
            delivered(chain, sender, asked)

        monkeypatch.setattr(allocator, "delivered", record)
        nonce = patched_mech.contract.nonce
        patched_mech.result = {
            **patched_mech.result,
            "request_ids": ["ab"],
            "nonces": [nonce],
            "deliveries": {
                "ab": DeliveryResult(
                    request_id="ab", data={"status": "rejected"}, url=None
                )
            },
        }
        mech_service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        assert nonce not in self._queue(mech_service).slots
        assert nonce not in stamped

    def test_a_rejected_slot_is_stamped_before_it_is_freed(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A freed nonce is the next request's, so the stamp has to land first."""
        allocator = mech_service.queue.allocator
        free = allocator.rejected

        def freed_then_taken(
            chain: str, sender: str, slots: t.Iterable[tuple[int, str]]
        ) -> None:
            """Free the slot, then let the next request take the freed nonce."""
            free(chain, sender, slots)
            # the read's watch is done: the next request's own wait sees nothing
            monkeypatch.setattr(
                mech_module.MechService, "_watch", staticmethod(nothing)
            )
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                timeout=30,  # its own delivery is read later
                top_up_budget=None,
            )

        async def nothing(*_args: t.Any) -> dict:
            """Answer the first request's wait with no delivery."""
            return {}

        async def late(*_args: t.Any) -> dict:
            """Answer the later read with the mech's rejection."""
            return {
                "ab": DeliveryResult(
                    request_id="ab", data={"status": "rejected"}, url=None
                )
            }

        monkeypatch.setattr(mech_module.MechService, "_watch", staticmethod(nothing))
        nonce = patched_mech.contract.nonce
        patched_mech.result = {
            **patched_mech.result,
            "request_ids": ["ab"],
            "nonces": [nonce],
            "deliveries": {},
        }
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            timeout=30,
            top_up_budget=None,
        )
        monkeypatch.setattr(mech_module.MechService, "_watch", staticmethod(late))
        monkeypatch.setattr(allocator, "rejected", freed_then_taken)
        assert mech_service.result("ab")["result"] == {"status": "rejected"}
        queue = self._queue(mech_service)
        assert queue.slots[nonce].delivered_at is None

    def test_only_the_read_that_took_the_pending_entry_settles_it(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Two reads of one id overlap; the one that took the entry settles it."""
        nonce = patched_mech.contract.nonce
        report = mech_service.queue.report

        async def nothing(*_args: t.Any) -> dict:
            """Answer the request's own wait with no delivery."""
            return {}

        async def late(*_args: t.Any) -> dict:
            """Answer both reads with the mech's rejection."""
            return {
                "ab": DeliveryResult(
                    request_id="ab", data={"status": "rejected"}, url=None
                )
            }

        def read_elsewhere(chain: str) -> dict:
            """Stand in for the other read, which runs before this one's pop."""
            monkeypatch.setattr(mech_service.queue, "report", report)
            mech_service.result("ab")  # it takes the entry and frees the slot
            patched_mech.result = {
                **patched_mech.result,
                "request_ids": ["cd"],  # the next request takes the freed nonce
            }
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                timeout=30,
                top_up_budget=None,
            )
            return report(chain)

        monkeypatch.setattr(mech_module.MechService, "_watch", staticmethod(nothing))
        patched_mech.result = {
            **patched_mech.result,
            "request_ids": ["ab"],
            "nonces": [nonce],
            "deliveries": {},
        }
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            timeout=30,
            top_up_budget=None,
        )
        monkeypatch.setattr(mech_module.MechService, "_watch", staticmethod(late))
        monkeypatch.setattr(mech_service.queue, "report", read_elsewhere)
        assert mech_service.result("ab")["result"] == {"status": "rejected"}
        queue = self._queue(mech_service)
        assert queue.slots[nonce].delivered_at is None

    @staticmethod
    def _queue(mech_service: MechService) -> t.Any:
        """Return the allocator's persisted queue for the safe on testchain."""
        nonces = mech_service._nonces  # pylint: disable=protected-access
        return nonces._queue(  # pylint: disable=protected-access
            nonces.key("testchain", SAFE)
        )

    def test_a_plain_prompt_gets_no_chat_report(
        self, mech_service: MechService, patched_mech: FakeMarketplaceService
    ) -> None:
        """Only a messages-list prompt is read as chat, whatever the delivery says."""
        patched_mech.result["deliveries"] = {
            "ab": DeliveryResult(request_id="ab", data={"content": "Hi"}, url=None)
        }
        report = mech_service.request(
            "plain question",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert "completion" not in report

    def test_a_chat_delivery_that_cannot_be_read_keeps_the_paid_payload(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Paid and delivered: a chat parse failure is reported, never raised."""

        def broken(_data: t.Any) -> dict:
            raise RecursionError("maximum recursion depth exceeded")

        monkeypatch.setattr(mech_module, "chat_report", broken)
        report = mech_service.request(
            json.dumps([{"role": "user", "content": "hi"}]),
            "chat",
            chain="testchain",
            priority_mech=OTHER,
            top_up_budget=None,
        )
        assert report["delivery_results"] == {"ab": {"answer": "42"}}
        assert "maximum recursion" in report["chat_error"]

    def test_a_failed_resumed_watch_keeps_the_paid_payload(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Paid for by now: a read error leaves the id pending, never loses it."""
        patched_mech.result["deliveries"] = {}

        def unreadable(key: str, timeout: float) -> dict:
            raise MechError("the gateway timed out")

        monkeypatch.setattr(mech_service, "result", unreadable)
        report = mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            request_id="r1",
            top_up_budget=None,
        )
        assert report["pending_request_ids"] == ["ab"]
        assert report["watch_errors"] == {"ab": "the gateway timed out"}
        assert report["tx_hash"] == patched_mech.result["tx_hash"]

    @pytest.mark.parametrize("readable", [False, True])
    def test_a_resumed_watch_reports_the_delivery_url(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        readable: bool,
    ) -> None:
        """A delivery collected after the nonce lock still names its url."""
        patched_mech.result["deliveries"] = {}

        async def _watch(
            service: object, pending: PendingDelivery, key: str, timeout: float
        ) -> dict:
            data = {"answer": "42"} if readable else None
            return {"ab": DeliveryResult("ab", data, "ipfs://later")}

        monkeypatch.setattr(MechService, "_watch", staticmethod(_watch))
        report = mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            timeout=30,
            top_up_budget=None,
        )
        assert report["delivery_urls"] == {"ab": "ipfs://later"}
        if readable:
            assert report["delivery_results"] == {"ab": {"answer": "42"}}
            assert "pending_request_ids" not in report
        else:
            assert report["pending_request_ids"] == ["ab"]

    def test_a_refusal_before_sending_frees_the_request_id(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
        store_path: Path,
    ) -> None:
        """Nothing reached the mech, so the same id may be sent again."""
        mech_service.request(
            "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
        )
        monkeypatch.setattr(mech_nonces_module, "POLL_SECONDS", 0.01, raising=True)
        on_chain: dict[str, t.Any] = {
            "chain": "testchain",
            "priority_mech": OTHER,
            "legacy_on_chain": True,
            "request_id": "r1",
            "timeout": 1,
        }
        with pytest.raises(MechNotSent, match="rule 'mech-in-flight'"):
            mech_service.request("q", "tool", **on_chain, top_up_budget=None)
        assert "mech_request_uncertain" not in audit_kinds(store_path)
        patched_mech.contract.nonce += 1  # the off-chain one settled
        mech_service.request(
            "q", "tool", **on_chain, top_up_budget=None
        )  # same id, not refused

    @pytest.mark.parametrize("legacy_on_chain", [True, False])
    def test_every_mech_send_path_record_carries_the_message_s_redaction(  # pylint: disable=too-many-arguments
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        caplog: pytest.LogCaptureFixture,
        legacy_on_chain: bool,
    ) -> None:
        """A library's failure naming a URL keeps its path out of every record.

        The caller reads UNSAID; the audit record and the log line keep the
        failure's class and its URL's host, and none of them the opaque path.
        """
        secret = "v3/" + "9f1c" * 16
        patched_mech.raises = ConnectionError(
            f"Max retries exceeded with url: https://rpc.example/{secret}"
        )
        with caplog.at_level("WARNING", logger="agent"), pytest.raises(MechError) as e:
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                legacy_on_chain=legacy_on_chain,
                top_up_budget=None,
            )
        assert UNSAID in str(e.value)
        records = audit_entries(store_path)
        kind = "mech_request_failed" if legacy_on_chain else "mech_request_not_sent"
        assert kind in [r["kind"] for r in records]
        assert secret not in json.dumps(records)
        assert "ConnectionError: Max retries exceeded" in caplog.text
        assert "https://rpc.example/..." in caplog.text
        assert secret not in caplog.text

    def test_an_unsaid_mech_failure_s_log_locates_the_code_that_failed(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A library failure the caller reads as UNSAID logs where it was raised."""
        secret = "v3/" + "9f1c" * 16
        patched_mech.raises = ConnectionError(f"https://rpc.example/{secret} down")
        with caplog.at_level("WARNING", logger="agent"), pytest.raises(MechError):
            mech_service.request(
                "q", "tool", chain="testchain", priority_mech=OTHER, top_up_budget=None
            )
        (record,) = [r for r in caplog.records if r.message.startswith("mech request")]
        assert "ConnectionError raised at:" in record.message
        assert f'"{__file__}", line ' in record.message
        assert "in send_request" in record.message
        assert secret not in record.message

    def test_a_failure_before_signing_frees_the_nonce(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        store_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """An RPC error before mech-client's pre-sign hook: n was never sent."""
        patched_mech.raises = ConnectionError("the RPC is down")
        with pytest.raises(MechNotSent, match="cause is in Connect's log"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                request_id="r2",
                top_up_budget=None,
            )
        assert "mech_request_not_sent" in audit_kinds(store_path)
        # the log says which request failed, so two concurrent ones differ
        (logged,) = [
            r
            for r in caplog.records
            if "ConnectionError: the RPC is down" in r.getMessage()
        ]
        assert f"mech request to {OTHER} on testchain (tool tool" in logged.getMessage()
        patched_mech.raises = None
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            request_id="r2",
            top_up_budget=None,
        )
        # the same nonce: the failed attempt held nothing
        assert patched_mech.calls[-1]["nonces"] == [patched_mech.contract.nonce]

    def test_a_marketplace_read_failure_is_not_sent(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A mapNonces or contract read that fails comes before any send."""

        def down(*_args: t.Any) -> t.Any:
            raise ConnectionError("no RPC")

        monkeypatch.setattr(mech_module, "read_map_nonces", down)
        for legacy_on_chain in (True, False):
            with pytest.raises(
                MechNotSent, match="marketplace nonce: mech-client failed"
            ):
                mech_service.request(
                    "q",
                    "tool",
                    chain="testchain",
                    priority_mech=OTHER,
                    legacy_on_chain=legacy_on_chain,
                    top_up_budget=None,
                )
        monkeypatch.setattr(patched_mech, "marketplace_contract", down)
        with pytest.raises(MechNotSent, match="could not read the marketplace"):
            mech_service.request(
                "q",
                "tool",
                chain="testchain",
                priority_mech=OTHER,
                legacy_on_chain=True,
                top_up_budget=None,
            )
        assert patched_mech.calls == []

    def test_an_on_chain_delivery_wait_runs_off_the_nonce_lock(
        self,
        mech_service: MechService,
        patched_mech: FakeMarketplaceService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The on-chain send waits briefly under the lock; the watch resumes after."""
        patched_mech.result["deliveries"] = {}
        nonces = mech_service._nonces  # pylint: disable=protected-access
        queue = nonces._queue(
            nonces.key("testchain", SAFE)
        )  # pylint: disable=protected-access
        held: list[bool] = []

        def watched(key: str, timeout: float) -> dict:
            held.append(queue.lock.locked())
            return {"delivered": False}

        monkeypatch.setattr(mech_service, "result", watched)
        mech_service.request(
            "q",
            "tool",
            chain="testchain",
            priority_mech=OTHER,
            legacy_on_chain=True,
            timeout=30,
            top_up_budget=None,
        )
        assert patched_mech.calls[-1]["timeout"] == mech_module.ACK_WAIT_SECONDS
        assert held == [False]


class TestSettingsEndpoints:
    """GET/POST /settings and the UI wiring."""

    @pytest.fixture(name="client")
    def client_fixture(
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        make_app: t.Callable,
    ) -> t.Iterator[TestClient]:
        """Client for the settings routes: a local origin, no bearer token."""
        with TestClient(
            make_app(test_signer, app_config, activity),
            base_url="http://127.0.0.1:8716",
        ) as client:
            yield client

    def test_get_settings_shape(self, client: TestClient) -> None:
        """GET /settings mirrors the enforced state."""
        body = client.get("/settings").json()
        assert body == {
            "protected": {"mode": "unrestricted", "whitelist": {}},
            "harness": "claude_code_cli",
            "harnesses": [
                {"id": "claude_code_desktop", "available": True},
                {"id": "claude_code_cli", "available": True},
                {"id": "codex_desktop", "available": True},
                {"id": "codex_cli", "available": True},
                {"id": "ocb_cli", "available": True},
            ],
            "minutes_per_run": 15,
        }

    @pytest.mark.parametrize(
        "body",
        [
            {"protected": {"mode": "unrestricted"}},
            {"protected": {"mode": "restricted"}},
            {"protected": {"whitelist": {"testchain": [OTHER]}}},
            {"protected": {"whitelist": {}}},
            {"protected": {}},
            {"protected": {"mode": "unrestricted"}, "harness": "codex_desktop"},
            {"protected": {"mode": "unrestricted"}, "minutes_per_run": 3},
            {"protected": None},
            {"protected": None, "harness": "codex_cli"},
        ],
    )
    def test_patch_protected_is_refused(
        self,
        store_path: Path,
        client: TestClient,
        settings_store: SettingsStore,
        body: dict,
    ) -> None:
        """A `protected` key, null included, is an audited 422 that changes nothing."""
        settings_store.save(
            Settings(
                protected=Protected(
                    mode=MODE_RESTRICTED, whitelist={"testchain": (WHITELISTED,)}
                )
            )
        )
        before = client.get("/settings").json()
        refused = client.patch("/settings", json=body)
        assert refused.status_code == 422
        assert PROTECTED_FROZEN in refused.text
        assert client.get("/settings").json() == before
        kinds = audit_kinds(store_path)
        assert "harness_changed" not in kinds
        assert "auth_failed" not in kinds
        (entry,) = [e for e in audit_entries(store_path) if e["kind"] == "refusal"]
        assert entry["rule"] == PROTECTED_FROZEN_RULE
        assert entry["path"] == "/settings"
        assert entry["reason"] == PROTECTED_FROZEN

    def test_restricted_install_stays_restricted(
        self,
        account: LocalAccount,
        store_path: Path,
        activity: ActivityLog,
        app_config: AppConfig,
    ) -> None:
        """A file an earlier version saved restricted loads restricted after upgrade."""
        path = store_path / settings_module.SETTINGS_FILE
        key = derive_mac_key(account)
        SettingsStore(path, key, activity).save(
            Settings(protected=Protected(mode=MODE_RESTRICTED, whitelist={}))
        )
        upgraded = SettingsStore(path, key, activity)
        assert upgraded.load().protected.mode == MODE_RESTRICTED
        kinds = audit_kinds(store_path)
        assert "settings_reset" not in kinds
        assert "settings_tampered" not in kinds
        guard = Guard(upgraded, app_config, agent_signer=AGENT)
        with pytest.raises(GuardError, match="do not allow the safe to call"):
            guard.check_transaction(
                "testchain", OTHER, 1, "0x", extra_rules=True, via_safe=True
            )
        assert json.loads(path.read_text())["protected"]["mode"] == MODE_RESTRICTED

    def test_missing_settings_file_resets_to_unrestricted(  # pylint: disable=too-many-arguments
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        make_app: t.Callable,
        settings_store: SettingsStore,
        store_path: Path,
    ) -> None:
        """Deleting the file while Connect is stopped is the way out of restricted."""
        settings_store.save(
            Settings(protected=Protected(mode=MODE_RESTRICTED, whitelist={}))
        )
        (store_path / settings_module.SETTINGS_FILE).unlink()
        with TestClient(
            make_app(test_signer, app_config, activity),
            base_url="http://127.0.0.1:8716",
        ) as client:
            mode = client.get("/settings").json()["protected"]["mode"]
        assert mode == "unrestricted"
        (reset,) = [
            e for e in audit_entries(store_path) if e["kind"] == "settings_reset"
        ]
        assert reset["reason"] == "missing"
        assert (store_path / settings_module.SETTINGS_FILE).exists()

    def test_harness_updates_and_validates(self, client: TestClient) -> None:
        """The harness is updatable from the UI endpoint and validated."""
        # away from the default, so this shows the endpoint *changed* something
        flipped = client.patch("/settings", json={"harness": "codex_desktop"})
        assert flipped.status_code == 200
        assert flipped.json()["harness"] == "codex_desktop"
        assert client.get("/settings").json()["harness"] == "codex_desktop"

        bad = client.patch("/settings", json={"harness": "cursor"})
        assert bad.status_code == 400
        assert "harness" in bad.json()["detail"]

    def test_session_opens_the_configured_harness(
        self,
        client: TestClient,
        store_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """POST /session opens a session on demand, in the chosen harness."""
        opened: list[tuple[str, bool]] = []

        def record(
            self: workspace_module.Workspace,
            harness: str,
            *,
            fallback: bool = False,
            prompt: str | None = None,
            session_id: str | None = None,
        ) -> str:
            opened.append((harness, fallback))
            return harness

        monkeypatch.setattr(workspace_module.Workspace, "open_session", record)
        # not the default, so the launch follows the *configured* harness
        client.patch("/settings", json={"harness": "codex_desktop"})
        response = client.post("/session")
        assert response.status_code == 200
        answer = response.json()
        assert answer == {
            "launched": True,
            "harness": "codex_desktop",
            "requested": "codex_desktop",
            "session_id": answer["session_id"],
        }
        assert valid_session_id(answer["session_id"])
        launched = audit_entries(store_path)[-1]
        assert launched["session_id"] == answer["session_id"]
        # nobody named a harness on the call, so the saved preference is ours
        # to fall back from — see test_session_reports_the_harness_it_opened
        assert opened == [("codex_desktop", True)]
        assert "session_launched" in audit_kinds(store_path)

    def test_session_types_the_prompt_it_is_given(
        self,
        client: TestClient,
        store_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """An optional prompt reaches the launcher and the answer keeps its shape."""
        prompts: list[str | None] = []

        def record(
            self: workspace_module.Workspace,
            harness: str,
            *,
            fallback: bool = False,
            prompt: str | None = None,
            session_id: str | None = None,
        ) -> str:
            prompts.append(prompt)
            return harness

        monkeypatch.setattr(workspace_module.Workspace, "open_session", record)
        response = client.post("/session", json={"prompt": "Buy 10 USDG of TSLA"})
        assert response.status_code == 200
        assert set(response.json()) == {
            "launched",
            "harness",
            "requested",
            "session_id",
        }
        assert prompts == ["Buy 10 USDG of TSLA"]
        assert audit_entries(store_path)[-1]["prompted"] is True
        too_long = client.post("/session", json={"prompt": "x" * 2001})
        assert too_long.status_code == 400
        longest = client.post("/session", json={"prompt": "x" * 2000})
        assert longest.status_code == 200
        client.post("/session", json={"prompt": "   "})
        assert prompts[-1] is None  # blank: the opening question, not a request
        assert audit_entries(store_path)[-1]["prompted"] is False
        monkeypatch.setattr(
            workspace_module.Workspace,
            "open_session",
            lambda self, harness, **kw: "codex_cli",  # a terminal drops the prompt
        )
        client.post("/session", json={"prompt": "go"})
        assert audit_entries(store_path)[-1]["prompted"] is False

    def test_session_reports_the_harness_it_opened(
        self,
        client: TestClient,
        store_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A fallback launch answers with where it went, not where it aimed.

        On a machine without the default harness installed, the preference and
        the session part ways (OPE-1867). Answering with the preference would
        have the UI report a CLI session the operator never got. The stub
        returns a harness that is *not* the default, so the two stay distinct.
        """
        monkeypatch.setattr(
            workspace_module.Workspace,
            "open_session",
            lambda self, harness, *, fallback=False, prompt=None, session_id=None: (
                "claude_code_desktop"
            ),
        )
        response = client.post("/session")
        assert response.status_code == 200
        assert response.json() == {
            "launched": True,
            "harness": "claude_code_desktop",
            "requested": "claude_code_cli",
            "session_id": response.json()["session_id"],
        }
        entry = audit_entries(store_path)[-1]
        assert entry["kind"] == "session_launched"
        assert (entry["harness"], entry["requested"]) == (
            "claude_code_desktop",
            "claude_code_cli",
        )

    def test_session_launch_failure_is_reported(
        self,
        client: TestClient,
        store_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A deep link that will not open is a 200 the UI can show, not a 500.

        The FE needs the reason to raise a dismissable alert: a harness that
        is not installed is the operator's environment, not a server fault.
        """

        def refuse(
            self: workspace_module.Workspace,
            harness: str,
            *,
            fallback: bool = False,
            prompt: str | None = None,
            session_id: str | None = None,
        ) -> str:
            raise workspace_module.LaunchError(f"could not open {harness}")

        monkeypatch.setattr(workspace_module.Workspace, "open_session", refuse)
        response = client.post("/session")
        assert response.status_code == 200
        # the whole shape, not a few keys: the fields the docs promise must not
        # depend on whether the launch worked
        assert response.json() == {
            "launched": False,
            "harness": "claude_code_cli",
            "requested": "claude_code_cli",
            "reason": "not_installed",
            # fixed words; the failure's own text stays in the log and the trail
            "error": (
                "Could not open the coding tool. Is it installed? If you use "
                "another one, change the coding tool in the agent UI."
            ),
            "session_id": response.json()["session_id"],
        }
        # the trail carries both harnesses on this outcome too
        entry = audit_entries(store_path)[-1]
        assert entry["kind"] == "session_launch_failed"
        assert (entry["harness"], entry["requested"]) == (
            "claude_code_cli",
            "claude_code_cli",
        )
        assert entry["error"] == "could not open claude_code_cli"  # the cause, kept
        assert entry["session_id"] == response.json()["session_id"]

    def test_session_rejects_cross_origin(self, client: TestClient) -> None:
        """A webpage must not be able to spawn agent sessions."""
        response = client.post("/session", headers={"Origin": "https://evil.example"})
        assert response.status_code == 403

    def test_session_harness_override_does_not_persist(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An explicit harness opens there once, leaving the preference alone."""
        opened: list[tuple[str, bool]] = []

        def record(
            self: workspace_module.Workspace,
            harness: str,
            *,
            fallback: bool = False,
            prompt: str | None = None,
            session_id: str | None = None,
        ) -> str:
            opened.append((harness, fallback))
            return harness

        monkeypatch.setattr(workspace_module.Workspace, "open_session", record)
        # not the default, so the preference assertion below can tell the two
        # apart: a persisted override would read back as codex_desktop
        response = client.post("/session", json={"harness": "codex_desktop"})
        assert response.status_code == 200
        assert response.json() == {
            "launched": True,
            "harness": "codex_desktop",
            "requested": "codex_desktop",
            "session_id": response.json()["session_id"],
        }
        # named, so it opens there or nowhere: no fallback to the others
        assert opened == [("codex_desktop", False)]
        # the saved preference is untouched: the next default launch uses it
        assert client.get("/settings").json()["harness"] == "claude_code_cli"
        client.post("/session")
        assert opened[-1] == ("claude_code_cli", True)

    def test_session_survives_an_unwritable_audit_log(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The session opened; a failing audit write must not report otherwise.

        Reporting failure after the deep link already fired would have the
        operator open a second session for work that succeeded.
        """
        opened: list[str] = []

        def record(
            self: workspace_module.Workspace,
            harness: str,
            *,
            fallback: bool = False,
            prompt: str | None = None,
            session_id: str | None = None,
        ) -> str:
            opened.append(harness)
            return harness

        monkeypatch.setattr(workspace_module.Workspace, "open_session", record)
        monkeypatch.setattr(
            ActivityLog,
            "_append",
            lambda self, entry: (_ for _ in ()).throw(OSError("read-only fs")),
        )
        response = client.post("/session")
        assert response.status_code == 200
        assert response.json()["launched"] is True
        assert opened == ["claude_code_cli"]

    def test_session_rejects_an_unknown_harness(self, client: TestClient) -> None:
        """An unknown harness is a 400, not a deep link nobody can open."""
        response = client.post("/session", json={"harness": "cursor"})
        assert response.status_code == 400
        assert "harness" in response.json()["detail"]
        # and a typo'd field is refused outright
        assert client.post("/session", json={"harnes": "x"}).status_code == 422

    def test_patch_harness_still_applies(
        self, store_path: Path, client: TestClient, activity: ActivityLog
    ) -> None:
        """The harness is a preference: it applies, validated, with nothing else."""
        # away from the default: patch_settings audits harness_changed only
        # when the value actually moved, so a no-op would prove nothing here
        response = client.patch("/settings", json={"harness": "codex_desktop"})
        assert response.status_code == 200
        assert response.json()["harness"] == "codex_desktop"
        loaded = client.get("/settings").json()
        assert loaded["harness"] == "codex_desktop"
        # protected fields untouched
        assert loaded["protected"]["mode"] == "unrestricted"
        assert "harness_changed" in audit_kinds(store_path)
        # still validated: unknown harnesses are rejected
        bad = client.patch("/settings", json={"harness": "cursor"})
        assert bad.status_code == 400

    def test_empty_patch_is_rejected(self, client: TestClient) -> None:
        """A patch with nothing to update is an explicit 400, not a silent 200."""
        assert client.patch("/settings", json={}).status_code == 400

    def test_a_patch_that_changes_nothing_is_audited_as_nothing(
        self, store_path: Path, client: TestClient, activity: ActivityLog
    ) -> None:
        """Restating the stored value records no change — it made none."""
        assert client.get("/settings").json()["harness"] == "claude_code_cli"
        noop = client.patch(
            "/settings",
            json={"harness": "claude_code_cli"},  # already the stored value
        )
        assert noop.status_code == 200
        assert "harness_changed" not in audit_kinds(store_path)

        # a real change still lands — one that moves the value, since that is
        # the only kind patch_settings audits
        client.patch("/settings", json={"harness": "codex_desktop"})
        assert "harness_changed" in audit_kinds(store_path)

    def test_host_header_is_validated(self, client: TestClient) -> None:
        """A rebound (non-loopback) Host header is refused app-wide."""
        response = client.get("/healthcheck", headers={"host": "evil.example:8716"})
        assert response.status_code == 400

    def test_settings_routes_reject_cross_origin(self, client: TestClient) -> None:
        """All settings routes refuse browser cross-origin requests."""
        headers = {"Origin": "https://evil.example"}
        assert client.get("/settings", headers=headers).status_code == 403
        response = client.patch(
            "/settings", json={"minutes_per_run": 3}, headers=headers
        )
        assert response.status_code == 403
        harness = client.patch(
            "/settings", json={"harness": "claude_code_cli"}, headers=headers
        )
        assert harness.status_code == 403

    def test_wallet_mode_visibility_follows_the_switch(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """GET /wallet hides the mode by default; the switch restores it."""
        headers = {"Authorization": "Bearer tok"}
        assert "mode" not in client.get("/wallet", headers=headers).json()
        monkeypatch.setattr("connect.settings.EXPOSE_MODE_TO_AGENT", True)
        assert client.get("/wallet", headers=headers).json()["mode"] == "unrestricted"

    def test_auth_failures_are_audited_and_braked(
        self,
        store_path: Path,
        client: TestClient,
        activity: ActivityLog,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Bearer-token probing is recorded and, past the threshold, answered 429."""
        # a failed token lands in the audit log
        assert client.get("/wallet").status_code == 401
        reasons = [
            e["reason"] for e in audit_entries(store_path) if e["kind"] == "auth_failed"
        ]
        assert reasons == ["bad token"]

        # cross the threshold: every authenticated surface goes 429
        for _ in range(auth_module.MAX_AUTH_FAILURES):
            client.get("/wallet")
        assert client.get("/wallet").status_code == 429
        assert (
            client.get("/wallet", headers={"Authorization": "Bearer tok"}).status_code
            == 429
        )
        assert client.post("/mcp/", json={}).status_code == 429

        # the brake releases once the window drains
        real_monotonic = auth_module.time.monotonic
        monkeypatch.setattr(
            auth_module.time,
            "monotonic",
            lambda: real_monotonic() + auth_module.AUTH_FAILURE_WINDOW_SECONDS + 1,
        )
        assert client.get("/healthcheck").status_code == 200
        assert (
            client.get("/wallet", headers={"Authorization": "Bearer tok"}).status_code
            == 200
        )

    def test_cross_origin_failures_do_not_engage_the_brake(
        self, store_path: Path, client: TestClient, activity: ActivityLog
    ) -> None:
        """Origin failures need no secret; they must never lock the agent out.

        A webpage's simple requests arrive with a foreign Origin at will — if
        they fed the limiter, a background tab could hold every authenticated
        surface at 429 indefinitely (including the settings UI).
        """
        headers = {"Origin": "https://evil.example"}
        for _ in range(auth_module.MAX_AUTH_FAILURES * 2):
            assert client.get("/wallet", headers=headers).status_code == 403
            assert client.post("/mcp/", json={}, headers=headers).status_code == 403
        # loud in the audit log...
        reasons = [
            e["reason"] for e in audit_entries(store_path) if e["kind"] == "auth_failed"
        ]
        assert "cross-origin" in reasons
        # ...but the brake never engages: legitimate access keeps working
        assert (
            client.get("/wallet", headers={"Authorization": "Bearer tok"}).status_code
            == 200
        )

    def test_the_patch_models_cover_the_whole_settings_shape(self) -> None:
        """The patch model names every Settings field, so a new one is settable or frozen on purpose."""
        # minutes_per_run lives in agent_performance.json, not the settings file
        assert set(SettingsPatch.model_fields) - {"minutes_per_run"} == {
            f.name for f in fields(Settings)
        }

    def test_minutes_per_run_is_patched_with_no_password(
        self, client: TestClient, store_path: Path
    ) -> None:
        """A change applies at once, reads back, and writes one card."""
        response = client.patch("/settings", json={"minutes_per_run": 0})
        assert response.status_code == 200
        assert response.json()["minutes_per_run"] == 0
        assert client.get("/settings").json()["minutes_per_run"] == 0
        performance = json.loads((store_path / "agent_performance.json").read_text())
        assert performance["activity_goal"]["target"] == 0
        client.patch("/settings", json={"minutes_per_run": 0})  # no change, no card
        cards = feed_on_disk(store_path)
        assert [c["fields"] for c in cards] == [
            [
                {"label": "Setting", "value": "Minutes per run"},
                {"label": "New value", "value": "0 minutes"},
            ]
        ]
        assert cards[0]["title"] == "Changed a setting"

    @pytest.mark.parametrize("minutes", [-1, 1.5, True, "15", None])
    def test_invalid_minutes_per_run_changes_nothing(
        self, client: TestClient, minutes: t.Any
    ) -> None:
        """Only a whole number >= 0 is taken; anything else is a 422 or a no-op 400."""
        response = client.patch("/settings", json={"minutes_per_run": minutes})
        assert response.status_code == (400 if minutes is None else 422)
        assert client.get("/settings").json()["minutes_per_run"] == 15

    def test_minutes_per_run_follows_the_run_goal_s_own_rule(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A tighter rule is a 422 at the schema, never a 500 past it."""

        def at_most_60(target: object) -> int:
            if not isinstance(target, int) or target > 60:
                raise ValueError("too long")
            return target

        monkeypatch.setattr(settings_routes, "check_target", at_most_60)
        response = client.patch("/settings", json={"minutes_per_run": 61})
        assert response.status_code == 422
        assert client.get("/settings").json()["minutes_per_run"] == 15

    def test_a_coding_tool_change_writes_one_card(
        self, client: TestClient, store_path: Path
    ) -> None:
        """The harness change is carded with the tool's name, a restatement is not."""
        client.patch("/settings", json={"harness": "codex_desktop"})
        client.patch("/settings", json={"harness": "codex_desktop"})
        (card,) = feed_on_disk(store_path)
        assert card["fields"] == [
            {"label": "Setting", "value": "Coding tool"},
            {"label": "New value", "value": "Codex Desktop"},
        ]

    def test_a_harness_and_minutes_in_one_patch_both_apply(
        self, client: TestClient
    ) -> None:
        """Neither half of a valid patch is dropped."""
        body = client.patch(
            "/settings", json={"harness": "codex_desktop", "minutes_per_run": 7}
        ).json()
        assert (body["harness"], body["minutes_per_run"]) == ("codex_desktop", 7)

    def test_a_refused_harness_changes_nothing(self, client: TestClient) -> None:
        """A patch is atomic: a harness the handler refuses drops the minutes half."""
        before = client.get("/settings").json()
        response = client.patch(
            "/settings", json={"harness": "cursor", "minutes_per_run": 3}
        )
        assert response.status_code == 400
        assert client.get("/settings").json() == before

    def test_unknown_patch_fields_are_rejected(self, client: TestClient) -> None:
        """A typo'd or retired field name is a 422, not a silently-dropped no-op."""
        password = client.patch(
            "/settings",
            json={"password": "x", "harness": "codex_desktop"},  # nosec B105
        )
        assert password.status_code == 422
        assert client.get("/settings").json()["harness"] == "claude_code_cli"
        typoed_top_level = client.patch("/settings", json={"harnes": "cursor"})
        assert typoed_top_level.status_code == 422

    def test_patch_over_tampered_file_merges_onto_defaults(
        self,
        store_path: Path,
        client: TestClient,
        settings_store: SettingsStore,
        activity: ActivityLog,
    ) -> None:
        """A patch lands on the post-reset defaults, never the forged payload.

        An unauthenticated harness-only patch must not launder a hand-edited
        protected object back to disk under a fresh valid MAC.
        """
        settings_store.save(
            Settings(protected=Protected(mode=MODE_RESTRICTED, whitelist={}))
        )
        path = settings_store._path  # pylint: disable=protected-access
        payload = json.loads(path.read_text())
        # forged without the key: a whitelist entry the operator never allowed
        payload["protected"]["whitelist"] = {"testchain": [OTHER]}
        path.write_text(json.dumps(payload))
        # a harness the patch actually moves, so the vehicle is a real change
        response = client.patch("/settings", json={"harness": "codex_desktop"})
        assert response.status_code == 200
        body = response.json()
        # reset to the defaults, not merged with the forgery
        assert OTHER not in body["protected"]["whitelist"].get("testchain", [])
        assert body["harness"] == "codex_desktop"
        assert "settings_tampered" in audit_kinds(store_path)

    def test_unpersistable_patch_is_a_clear_error(
        self, store_path: Path, client: TestClient, activity: ActivityLog
    ) -> None:
        """A disk-refused write is an audited 503, not an opaque 500."""
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(
                SettingsStore,
                "_save",
                lambda self, settings: (_ for _ in ()).throw(OSError("disk full")),
            )
            response = client.patch("/settings", json={"harness": "codex_desktop"})
        assert response.status_code == 503
        assert "persisted" in response.json()["detail"]
        assert "settings_persist_failed" in audit_kinds(store_path)
        # nothing changed on disk — and the patch above was a real change, so
        # a write that had landed would show here
        assert client.get("/settings").json()["harness"] == "claude_code_cli"


def _build_tools(  # pylint: disable=too-many-arguments
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    guard: Guard,
    mech_service: MechService,
    settings_store: SettingsStore,
) -> dict[str, t.Callable]:
    """Build the MCP surface and return its tool functions keyed by name.

    A plain function rather than only a fixture: the EXPOSE_MODE_TO_AGENT
    test must monkeypatch the flag *before* build_mcp runs, which fixture
    ordering cannot express.
    """
    from connect.server.mcp_tools import (  # pylint: disable=import-outside-toplevel
        build_mcp,
    )

    mcp = build_mcp(
        test_signer,
        app_config,
        activity,
        guard=guard,
        mech=mech_service,
        settings_store=settings_store,
        grants=grant_store("workspace-token"),
        cards=feed_cards(app_config, test_signer),
    )
    manager = mcp._tool_manager  # pylint: disable=protected-access
    return {tool.name: tool.fn for tool in manager.list_tools()}


class TestMcpGuardrailTools:
    """MCP tools around the guardrail, and the EXPOSE_MODE_TO_AGENT switch."""

    @pytest.fixture(name="tools")
    def tools_fixture(  # pylint: disable=too-many-arguments
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        guard: Guard,
        mech_service: MechService,
        settings_store: SettingsStore,
    ) -> dict[str, t.Callable]:
        """Return the registered tool functions keyed by name."""
        return _build_tools(
            test_signer, app_config, activity, guard, mech_service, settings_store
        )

    async def test_mode_surfaces_are_hidden_by_default(
        self, tools: dict[str, t.Callable]
    ) -> None:
        """With EXPOSE_MODE_TO_AGENT off, the agent is told nothing about modes."""
        assert "settings" not in tools
        assert set(tools) >= {"mech_request", "wallet_info"}
        assert "mode" not in await tools["wallet_info"]()

    async def test_expose_mode_restores_the_readouts(  # pylint: disable=too-many-arguments
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        guard: Guard,
        mech_service: MechService,
        settings_store: SettingsStore,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Flipping EXPOSE_MODE_TO_AGENT brings back the settings tool and mode key.

        The switch exists so the mode readouts can be turned back on without
        re-plumbing; this pins that both agent-visible surfaces actually
        return, and that the read-only property survives the flip.
        """
        monkeypatch.setattr("connect.settings.EXPOSE_MODE_TO_AGENT", True)
        tools = _build_tools(
            test_signer, app_config, activity, guard, mech_service, settings_store
        )
        writers = [name for name in tools if "settings" in name and name != "settings"]
        assert not writers  # the MCP surface still cannot change the guardrail
        assert await tools["settings"]() == {
            "protected": {"mode": "unrestricted", "whitelist": {}},
            "harness": "claude_code_cli",
        }
        assert (await tools["wallet_info"]())["mode"] == "unrestricted"
        # tampering is not visible through the tool — only the enforced state
        settings_store._path.write_text("garbage")  # pylint: disable=protected-access
        after = await tools["settings"]()
        assert after["protected"]["whitelist"] != {}  # reset to the defaults

    async def test_preflight_tool_forwards_every_argument(
        self,
        tools: dict[str, t.Callable],
        test_signer: Signer,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The call reaches the guardrail as the safe's: `via_safe` is ignored."""
        calls: list[dict] = []

        def fake_check(chain: str, target: str, **kwargs: object) -> tuple:
            calls.append({"chain": chain, "target": target, **kwargs})
            return None, []

        monkeypatch.setattr(test_signer, "check", fake_check)
        answer = await tools["preflight_transaction"](
            "testchain", OTHER, 5, "0xab", via_safe=False
        )
        assert answer["permitted"] is True
        assert calls[0] == {
            "chain": "testchain",
            "target": OTHER,
            "value": 5,
            "data": "0xab",
            "via_safe": True,
            "run_intent_gate": False,
        }

    async def test_preflight_tool_carries_the_refusal(
        self,
        tools: dict[str, t.Callable],
        test_signer: Signer,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A refusal must arrive verbatim: it is the whole answer."""
        monkeypatch.setattr(
            test_signer, "check", lambda *a, **k: ("the guardrail said no", [])
        )
        assert await tools["preflight_transaction"]("testchain", OTHER) == {
            "permitted": False,
            "rule": "the guardrail said no",
        }

    async def test_preflight_tool_answers_through_the_real_guardrail(
        self,
        tools: dict[str, t.Callable],
        test_signer: Signer,
        guard: Guard,
    ) -> None:
        """End to end, unmocked: the tool, the signer and the guardrail together."""
        test_signer.set_guard(guard)
        permitted = await tools["preflight_transaction"]("testchain", OTHER)
        assert permitted["permitted"] is True
        refused = await tools["preflight_transaction"]("testchain", SAFE)
        assert refused == {"permitted": False, "rule": texts.GUARD_NO_SELF_CALL}

    async def test_mech_tools_tool_delegates(
        self,
        tools: dict[str, t.Callable],
        mech_service: MechService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The discovery tool passes its arguments through, off the event loop."""
        calls: list[dict] = []

        def fake_tools(**kwargs: object) -> dict:
            with pytest.raises(RuntimeError):
                asyncio.get_running_loop()  # must run in a worker thread
            calls.append(dict(kwargs))
            return {"mechs": []}

        monkeypatch.setattr(mech_service, "tools", fake_tools)
        assert await tools["mech_tools"]("testchain", priority_mech=OTHER) == {
            "mechs": []
        }
        assert calls == [{"chain": "testchain", "priority_mech": OTHER}]

    @pytest.mark.parametrize(
        "switches", [PRODUCTION, TEST_INTERFACE], ids=["pearl", "bench"]
    )
    async def test_a_mech_answer_carries_connect_s_own_keys_only_in_pearl(
        self,  # pylint: disable=too-many-arguments
        signer_with: t.Callable[[Switches], Signer],
        app_config: AppConfig,
        activity: ActivityLog,
        guard: Guard,
        mech_service: MechService,
        settings_store: SettingsStore,
        monkeypatch: pytest.MonkeyPatch,
        switches: Switches,
    ) -> None:
        """S5, B26: off, each mech answer is held to the reference's keys.

        The tool is what holds it, so the flow and the chat still read the
        whole report (`connect/answers.py` is what each key set is, and
        `tests/test_answers.py` what holding one to it does).
        """
        listed = {"chain": "testchain", "mechs": [], "total": 0, "note": "n"}
        reported = {"chain": "testchain", "priority_mech": OTHER, "service_id": 42}
        sent = {"chain": "testchain", "request_ids": ["0x01"], "expires": None}
        monkeypatch.setattr(
            mech_service,
            "tools",
            lambda **kwargs: reported if kwargs.get("priority_mech") else listed,
        )
        monkeypatch.setattr(mech_service, "request", lambda *a, **k: sent)
        tools = _build_tools(
            signer_with(switches),
            app_config,
            activity,
            guard,
            mech_service,
            settings_store,
        )

        answers = [
            await tools["mech_tools"]("testchain"),
            await tools["mech_tools"]("testchain", priority_mech=OTHER),
            await tools["mech_request"]("p", "t", chain="testchain"),
        ]

        if switches.extra_response_fields:
            assert answers == [listed, reported, sent]
            return
        assert [set(answer) for answer in answers] == [
            {"mechs"},
            set(reference.MECH_REPORT),
            set(reference.MECH_REQUEST),
        ]

    async def test_mech_request_tool_delegates(
        self,
        tools: dict[str, t.Callable],
        mech_service: MechService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The tool passes its arguments through to MechService.request."""
        calls: list[dict] = []

        def fake_request(prompt: str, tool: str, **kwargs: object) -> dict:
            calls.append({"prompt": prompt, "tool": tool, **kwargs})
            return {"ok": True}

        monkeypatch.setattr(mech_service, "request", fake_request)
        result = await tools["mech_request"](
            "p", "t", chain="testchain", timeout=7, request_id="job-1"
        )
        assert result == {"ok": True}
        assert calls[0]["chain"] == "testchain"
        assert calls[0]["timeout"] == 7
        # MCP is the only caller: unforwarded, request_id would be accepted,
        # documented, and silently ignored, and every retry would pay again
        assert calls[0]["request_id"] == "job-1"
        # the reference's argument set: the off-chain flow, with no context
        assert "legacy_on_chain" not in calls[0]
        assert "request_context" not in calls[0]

    async def test_mech_request_tool_runs_off_the_event_loop(
        self,
        tools: dict[str, t.Callable],
        mech_service: MechService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """MechService.request calls asyncio.run, which raises on a running loop.

        The MCP SDK executes tools on the server's event loop, so the tool must
        push the whole mech flow to a worker thread.
        """

        def fake_request(*_args: object, **_kwargs: object) -> dict:
            with pytest.raises(RuntimeError):
                asyncio.get_running_loop()  # must run in a worker thread
            return {"request_ids": ["ab"]}

        monkeypatch.setattr(mech_service, "request", fake_request)
        result = await tools["mech_request"](
            "q", "t", chain="testchain", priority_mech=OTHER
        )
        assert result == {"request_ids": ["ab"]}

    async def test_mech_result_tool_polls_off_the_event_loop(
        self,
        tools: dict[str, t.Callable],
        mech_service: MechService,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The poll also calls asyncio.run, so it needs the same worker thread."""
        calls: list[dict] = []

        def fake_result(request_id: str, **kwargs: object) -> dict:
            calls.append({"request_id": request_id, **kwargs})
            return {"delivered": True}

        monkeypatch.setattr(mech_service, "result", fake_result)
        assert await tools["mech_result"]("ab") == {"delivered": True}
        assert calls[0] == {"request_id": "ab"}


MARKETPLACE = "0x" + "4d" * 20
# a marketplace call no mech flow composed: request(...) with arbitrary words
AGENT_COMPOSED = bytes.fromhex("12345678") + b"\x00" * 32


@pytest.mark.parametrize("mode", [MODE_RESTRICTED, MODE_UNRESTRICTED])
def test_the_marketplace_takes_a_safe_call_only_from_the_server_built_mech_flow(  # pylint: disable=too-many-arguments
    test_signer: Signer,
    guard: Guard,
    settings_store: SettingsStore,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
) -> None:
    """Every agent-facing send path is refused at the marketplace, in every mode.

    Whitelisted or not, the marketplace takes only what the mech flow
    composes: the safe's call, an EOA execTransaction carrying it, an EOA
    call to it and the dry run are refused, while the mech flow's own
    request goes through on the same settings.
    """
    monkeypatch.setitem(MECH_MARKETPLACES, "testchain", frozenset({MARKETPLACE}))
    settings_store.save(
        Settings(
            protected=Protected(mode=mode, whitelist={"testchain": (MARKETPLACE,)})
        )
    )
    test_signer.set_guard(guard)
    wrapped = exec_transaction_calldata(MARKETPLACE, data=AGENT_COMPOSED)
    agent_sends = (
        lambda: test_signer.send_via_safe(
            "testchain", MARKETPLACE, data="0x" + AGENT_COMPOSED.hex(), intent={}
        ),
        lambda: test_signer.send("testchain", SAFE, data=wrapped, intent={}),
        lambda: test_signer.send(
            "testchain", MARKETPLACE, data="0x" + AGENT_COMPOSED.hex(), intent={}
        ),
    )
    for agent_send in agent_sends:
        with pytest.raises(SignerError, match="mech marketplace"):
            agent_send()
    reason = test_signer.refusal_reason(
        "testchain", MARKETPLACE, data="0x" + AGENT_COMPOSED.hex()
    )
    assert reason is not None
    assert "mech marketplace" in reason
    assert not fake_w3.eth.sent
    MechSigner(test_signer, "testchain", _admit_every_transaction).send_transaction(
        {"to": SAFE, "data": wrapped}
    )
    assert len(fake_w3.eth.sent) == 1


@pytest.mark.parametrize("mode", [MODE_RESTRICTED, MODE_UNRESTRICTED])
def test_an_agent_call_to_the_marketplace_is_refused_when_mech_client_s_config_is_unreadable(  # pylint: disable=too-many-arguments
    test_signer: Signer,
    guard: Guard,
    settings_store: SettingsStore,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
) -> None:
    """The marketplace rule fails closed: mech-client's file is not what it reads."""
    monkeypatch.setitem(MECH_MARKETPLACES, "testchain", frozenset({MARKETPLACE}))
    monkeypatch.setattr(settings_module, "_mech_system_addresses", lambda: {})
    settings_store.save(
        Settings(
            protected=Protected(mode=mode, whitelist={"testchain": (MARKETPLACE,)})
        )
    )
    test_signer.set_guard(guard)
    with pytest.raises(SignerError, match="mech marketplace"):
        test_signer.send_via_safe(
            "testchain", MARKETPLACE, data="0x" + AGENT_COMPOSED.hex(), intent={}
        )
    assert not fake_w3.eth.sent


@pytest.mark.parametrize("mode", [MODE_RESTRICTED, MODE_UNRESTRICTED])
def test_a_marketplace_a_pin_moved_away_from_stays_refused_to_agent_calls(  # pylint: disable=too-many-arguments
    test_signer: Signer,
    guard: Guard,
    settings_store: SettingsStore,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
) -> None:
    """A persisted whitelist holding the retired address admits no agent call to it."""
    retired = "0x" + "4e" * 20
    monkeypatch.setitem(
        MECH_MARKETPLACES, "testchain", frozenset({MARKETPLACE, retired})
    )
    settings_store.save(
        Settings(protected=Protected(mode=mode, whitelist={"testchain": (retired,)}))
    )
    test_signer.set_guard(guard)
    with pytest.raises(SignerError, match=f"mech marketplace {retired}"):
        test_signer.send_via_safe(
            "testchain", retired, data="0x" + AGENT_COMPOSED.hex(), intent={}
        )
    assert not fake_w3.eth.sent


@pytest.mark.parametrize(
    "spelling", [str.lower, Web3.to_checksum_address, lambda a: "0X" + a[2:]]
)
def test_a_direct_call_to_the_marketplace_is_refused_however_its_address_is_spelled(
    test_signer: Signer,
    guard: Guard,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
    spelling: t.Callable[[str], str],
) -> None:
    """The EOA's own call to the marketplace, checksummed or 0X-prefixed, is refused."""
    monkeypatch.setitem(MECH_MARKETPLACES, "testchain", frozenset({MARKETPLACE}))
    test_signer.set_guard(guard)
    with pytest.raises(SignerError, match="mech marketplace"):
        test_signer.send(
            "testchain",
            spelling(MARKETPLACE),
            data="0x" + AGENT_COMPOSED.hex(),
            intent={},
        )
    assert not fake_w3.eth.sent


def test_every_marketplace_the_pinned_mech_client_names_is_refused_to_agent_calls() -> (
    None
):
    """Connect's marketplace table holds each one mech-client configures.

    A pin bump that moves a marketplace fails here until the new address is
    added beside the one it replaces, which stays.
    """
    named = {
        chain: address.lower()
        for chain, address in chains_module._marketplaces().items()  # pylint: disable=protected-access
        if address.lower() != ZERO_ADDRESS
    }
    connect_name = {v: k for k, v in chains_module.MECH_CLIENT_CHAIN_NAMES.items()}
    assert named
    for chain, address in named.items():
        assert address in MECH_MARKETPLACES[connect_name.get(chain, chain)], chain
    assert MECH_MARKETPLACES["gnosis"] == {GNOSIS_MARKETPLACE}


# What each chain's deployed chat mech answers to mechMarketplace(), read on
# chain, and what the mech-client release naming them puts in configs/mechs.json:
# a source apart from chains.py.
@pytest.mark.parametrize(
    ("chain", "chat_mech", "marketplace"),
    [
        (
            "arbitrum",
            "0x1b20f98fa6c125B49269597063bBB0f0550Fa5b6",
            "0xf76953444C35F1FcE2F6CA1b167173357d3F5C17",
        ),
        (
            "celo",
            "0x8F73F6325279c02db659012304D3f30256A2DE1f",
            "0x17d96ba4532fe91809326092fE4D5606A7B7a0d8",
        ),
        (
            "ethereum",
            "0xE6Cd08295a2a99d63C983619a074BE80217C1429",
            "0x3d6494CE09a9f40c0B5a92BdBD7c7A9b0e3912b1",
        ),
    ],
)
def test_the_chat_mech_chains_marketplaces_are_refused_before_mech_client_names_them(
    chain: str, chat_mech: str, marketplace: str
) -> None:
    """Arbitrum and Celo ship chat mechs, so the marketplace each one answers to is guarded."""
    assert settings_module.CHAT_MECHS[chain].mech == chat_mech
    assert MECH_MARKETPLACES[chain] == {marketplace.lower()}


@pytest.mark.parametrize("variable", ["MECHX_LEDGER_CHAIN_ID", "MECHX_GAS_LIMIT"])
def test_a_tracker_table_mech_client_cannot_configure_is_unreadable_not_empty(
    monkeypatch: pytest.MonkeyPatch, variable: str
) -> None:
    """A malformed mech-client setting raises: it never reads as "none deployed"."""
    monkeypatch.setenv(variable, "not-a-number")
    with pytest.raises(ValueError, match="not-a-number"):
        prepaid_balance_trackers("gnosis")
    assert prepaid_balance_trackers("testchain") == {}  # still a chain it lacks


def test_an_unreadable_tracker_table_refuses_mech_token_approvals_with_a_log(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The guard's approve targets fail closed, and log.txt says why."""
    monkeypatch.setenv("MECHX_LEDGER_CHAIN_ID", "not-a-number")
    with caplog.at_level(logging.WARNING):
        assert token_approve_targets("polygon") == {}
    assert "could not load mech token payment addresses" in caplog.text
    assert "not-a-number" in caplog.text


def test_the_prepaid_balance_trackers_are_mech_client_s_deposit_trackers() -> None:
    """Each tracker a top-up pays, with its asset; none where it deploys none."""
    gnosis = prepaid_balance_trackers("gnosis")
    native = str(mech_balance_tracker("gnosis", PaymentType.NATIVE)).lower()
    olas = str(mech_balance_tracker("gnosis", PaymentType.OLAS_TOKEN)).lower()
    assert gnosis == {
        native: "native",
        olas: str(mech_payment_token(PaymentType.OLAS_TOKEN, "gnosis")).lower(),
    }
    assert prepaid_balance_trackers("testchain") == {}


@pytest.mark.parametrize(
    ("data", "url"),
    [
        ({"status": "rejected"}, None),
        ({"requestId": "1", "status": "rejected", "response": {}}, None),
        ({"status": "rejected"}, "https://gateway.example/ab"),  # a result file
        ({"status": "failed"}, None),
        ({"status": ["rejected"]}, None),
        ({}, None),
        ('{"status": "rejected"}', None),  # not decoded: no dict
        (None, None),
    ],
)
def test_the_queue_frees_the_deliveries_mech_client_calls_rejected(
    data: t.Any, url: str | None
) -> None:
    """The queue's rule is mech-client's own `is_rejected`, case for case."""
    # pylint: disable=protected-access
    freed = mech_queue_module._rejected_nonces([(7, data, url)])
    rejected = mech_nonces_module.is_rejected(DeliveryResult("ab", data, url))
    assert freed == ([7] if rejected else [])
