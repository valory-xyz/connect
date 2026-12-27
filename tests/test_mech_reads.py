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

"""Tests for the per-(chain, mech) reads a request plans with (connect/mech_reads.py)."""

import typing as t
from types import SimpleNamespace

import pytest
from mech_client import MetadataRead
from mech_client.infrastructure.config import PaymentType

from connect.mech_reads import MAX_MECH_READS, MECH_READ_TTL_SECONDS, MechReads
from connect.mech_types import MechError, PricedMech

MECH = "0x" + "ab" * 20
DOCUMENT = {"tools": ["chat"], "url": "https://mech.example/offchain"}


class FakeService:
    """A MarketplaceService that counts the reads a plan makes."""

    def __init__(self) -> None:
        """Answer one price, one serving document and one report."""
        self.reads: list[str] = []
        self.rate = 10
        self.document: dict | None = DOCUMENT
        self.tool_manager = SimpleNamespace(
            read_tools_metadata=self._metadata, mech_report_or_terms=self._report
        )

    def mech_info(self, mech: str) -> SimpleNamespace:
        """Answer the on-chain price."""
        self.reads.append("priced")
        if self.rate < 0:
            raise ConnectionError("rpc down")
        return SimpleNamespace(
            service_id=42, max_delivery_rate=self.rate, payment_type=PaymentType.NATIVE
        )

    def _metadata(self, service_id: int) -> MetadataRead:
        self.reads.append("metadata")
        if self.document is None:
            return MetadataRead.failed("gateway timeout", service_id)
        return MetadataRead.ok(self.document, service_id)

    def _report(self, mech: str, document: t.Any) -> dict:
        self.reads.append("report")
        return {"mech": mech, "operator": {"domain": "mech.example"}}


class Clock:
    """A clock the test moves."""

    def __init__(self) -> None:
        """Start at zero."""
        self.now = 0.0

    def __call__(self) -> float:
        """Return the time."""
        return self.now


def plan(reads: MechReads, service: FakeService, chain: str = "gnosis") -> None:
    """Make the three reads `_prepare` makes for one off-chain request."""
    priced = reads.priced(t.cast(t.Any, service), chain, MECH)
    read = reads.metadata(t.cast(t.Any, service), chain, priced)
    reads.report(t.cast(t.Any, service), chain, MECH, read.document)


def test_a_run_of_requests_reads_each_mech_once_until_the_ttl() -> None:
    """Price, metadata and report are read once per (chain, mech) and TTL."""
    clock, service = Clock(), FakeService()
    reads = MechReads(clock=clock)
    plan(reads, service)
    plan(reads, service)
    assert service.reads == ["priced", "metadata", "report"]
    priced = reads.priced(t.cast(t.Any, service), "GNOSIS", MECH.upper())
    assert priced == PricedMech(MECH, 42, 10, PaymentType.NATIVE.value)
    assert service.reads == ["priced", "metadata", "report"]  # one key, any case
    # another chain is another mech
    plan(reads, service, chain="base")
    assert len(service.reads) == 6
    clock.now = MECH_READ_TTL_SECONDS - 1
    plan(reads, service)
    assert len(service.reads) == 6
    clock.now = MECH_READ_TTL_SECONDS
    plan(reads, service)
    assert service.reads[6:] == ["priced", "metadata", "report"]


def test_a_dropped_mech_is_read_again() -> None:
    """A price refusal or a 402 drops every read of that mech."""
    service = FakeService()
    reads = MechReads()
    plan(reads, service)
    reads.drop("Gnosis", MECH.upper())
    reads.drop("gnosis", "0x" + "cd" * 20)  # an unknown mech is no error
    plan(reads, service)
    assert service.reads == ["priced", "metadata", "report"] * 2


def test_a_new_document_is_never_paired_with_the_old_report() -> None:
    """The report is kept with its document's hash; another document reads again."""
    service = FakeService()
    reads = MechReads()
    reads.report(t.cast(t.Any, service), "gnosis", MECH, DOCUMENT)
    reads.report(t.cast(t.Any, service), "gnosis", MECH, dict(DOCUMENT))
    assert service.reads == ["report"]
    moved = {**DOCUMENT, "url": "https://moved.example/offchain"}
    reads.report(t.cast(t.Any, service), "gnosis", MECH, moved)
    assert service.reads == ["report", "report"]


def test_a_degraded_report_is_not_kept() -> None:
    """The terms alone with a `report_note` (a failed indexer read) are read again."""
    service = FakeService()
    reads = MechReads()
    degraded = {"terms": "t", "report_note": "the indexer could not be read"}

    def terms_alone(mech: str, document: t.Any) -> dict:
        service.reads.append("report")
        return degraded

    service.tool_manager.mech_report_or_terms = terms_alone
    assert reads.report(t.cast(t.Any, service), "gnosis", MECH, DOCUMENT) == degraded
    reads.report(t.cast(t.Any, service), "gnosis", MECH, DOCUMENT)
    assert service.reads == ["report", "report"]


def test_failed_reads_are_not_kept() -> None:
    """A price read that raises, or metadata that cannot serve, is read again."""
    service = FakeService()
    reads = MechReads()
    service.rate = -1
    with pytest.raises(MechError, match="could not price mech"):
        reads.priced(t.cast(t.Any, service), "gnosis", MECH)
    service.rate = 10
    priced = reads.priced(t.cast(t.Any, service), "gnosis", MECH)
    service.document = None
    for _ in range(2):
        read = reads.metadata(t.cast(t.Any, service), "gnosis", priced)
        assert read.document is None
    service.document = {"tools": ["chat"]}  # readable, but names no endpoint
    reads.metadata(t.cast(t.Any, service), "gnosis", priced)
    assert service.reads == ["priced", "priced", "metadata", "metadata", "metadata"]


def test_the_reads_are_bounded() -> None:
    """Past the bound, the mech kept longest is dropped first, used or not."""
    service = FakeService()
    reads = MechReads(size=2)
    for mech in ("0x01", "0x02", "0x01", "0x03"):
        reads.priced(t.cast(t.Any, service), "gnosis", mech)
    assert len(service.reads) == 3
    reads.priced(t.cast(t.Any, service), "gnosis", "0x02")  # still kept
    assert len(service.reads) == 3
    reads.priced(t.cast(t.Any, service), "gnosis", "0x01")  # dropped
    assert len(service.reads) == 4
    assert MAX_MECH_READS == 64
