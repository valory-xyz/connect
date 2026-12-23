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

"""The mech listing's short-lived cache of each mech's tools and price."""

import threading
import time
import typing as t

import pytest

from connect.mech_listing import (
    DetailCache,
    MECH_DETAIL_FAILURE_TTL_SECONDS,
    MECH_DETAIL_TTL_SECONDS,
    MechDetail,
    listing,
)

CHAIN = "gnosis"
MECH = "0x" + "b1" * 20
OTHER = "0x" + "b2" * 20
DETAIL = MechDetail(tools=["prediction-online"], max_delivery_rate=10**16)


class Clock:
    """A clock a test moves by hand."""

    def __init__(self) -> None:
        """Initialize."""
        self.at = 1000.0

    def __call__(self) -> float:
        """Return the time now."""
        return self.at


class Reader:
    """Counts the mechs it was asked to read, and may refuse one."""

    def __init__(self, refuse: str | None = None) -> None:
        """Initialize; `refuse` is the one address whose read raises."""
        self.asked: list[str] = []
        self._refuse = refuse

    def __call__(self, address: str) -> MechDetail:
        """Read one mech's detail."""
        self.asked.append(address)
        if address == self._refuse:
            raise RuntimeError("mech unreachable")
        return DETAIL


def test_a_mech_read_once_is_not_read_again_inside_the_window() -> None:
    """The second listing in the window costs no contract read and no fetch."""
    clock = Clock()
    reader = Reader()
    cache = DetailCache(now=clock)

    assert cache.read(CHAIN, MECH, reader) == DETAIL
    clock.at += MECH_DETAIL_TTL_SECONDS - 1
    assert cache.read(CHAIN, MECH, reader) == DETAIL

    assert reader.asked == [MECH]


def test_an_expired_entry_is_read_again() -> None:
    """Mech pricing is live, so an entry is not kept for the life of the process."""
    clock = Clock()
    reader = Reader()
    cache = DetailCache(now=clock)

    cache.read(CHAIN, MECH, reader)
    clock.at += MECH_DETAIL_TTL_SECONDS + 1
    cache.read(CHAIN, MECH, reader)

    assert reader.asked == [MECH, MECH]


def test_a_read_that_failed_is_kept_only_for_the_shorter_window() -> None:
    """A failed read is not paid again by every listing, nor kept for the whole window.

    A broken metadata host costs one read per failure window; a mech
    unreachable for a moment comes back once that shorter window ends.
    """
    clock = Clock()
    reader = Reader(refuse=MECH)
    cache = DetailCache(now=clock)

    assert cache.read(CHAIN, MECH, reader) is None
    clock.at += MECH_DETAIL_FAILURE_TTL_SECONDS - 1
    assert cache.read(CHAIN, MECH, reader) is None
    assert reader.asked == [MECH]
    clock.at += 2
    assert cache.read(CHAIN, MECH, reader) is None
    assert reader.asked == [MECH, MECH]
    assert MECH_DETAIL_FAILURE_TTL_SECONDS < MECH_DETAIL_TTL_SECONDS


class Gate:
    """A reader whose reads wait until the test opens the gate."""

    def __init__(self) -> None:
        """Initialize, closed."""
        self.opened = threading.Event()
        self.lock = threading.Lock()
        self.running = 0
        self.most = 0  # the most reads seen running at once
        self.asked: list[str] = []

    def __call__(self, address: str) -> MechDetail:
        """Read one mech once the gate opens, counting reads at once."""
        with self.lock:
            self.asked.append(address)
            self.running += 1
            self.most = max(self.most, self.running)
        self.opened.wait(timeout=10)
        with self.lock:
            self.running -= 1
        return DETAIL


def test_mechs_are_read_at_once_within_the_worker_bound() -> None:
    """A listing reads its mechs concurrently, never more than the bound at a time."""
    gate = Gate()
    cache = DetailCache(now=Clock(), workers=2)
    mechs = ["0x" + f"{index:02x}" * 20 for index in range(4)]
    futures = [cache.start(CHAIN, mech, gate) for mech in mechs]
    deadline = time.monotonic() + 5
    while gate.running < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert gate.running == 2  # two at once, the rest waiting for a slot
    gate.opened.set()
    assert [future.result(timeout=5) for future in futures] == [DETAIL] * 4
    assert gate.most == 2
    assert sorted(gate.asked) == sorted(mechs)


def test_a_mech_still_being_read_is_left_off_and_listed_next_time(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """One slow mech costs one short wait, and its read lands for the next listing.

    A second listing while it is still being read joins that read rather
    than starting another.
    """
    gate = Gate()
    cache = DetailCache(now=Clock())
    with caplog.at_level("WARNING", logger="agent"):
        first = listing(CHAIN, [MECH], gate, cache, wait_seconds=0.05)
        again = listing(CHAIN, [MECH], gate, cache, wait_seconds=0.05)
    assert first["mechs"] == again["mechs"] == []
    assert first["total"] == 1
    assert f"{MECH} on {CHAIN}: price and tools not read within" in caplog.text
    gate.opened.set()
    answer = listing(CHAIN, [MECH], gate, cache, wait_seconds=5)
    assert [m["address"] for m in answer["mechs"]] == [MECH]
    assert gate.asked == [MECH]  # read once, however many listings asked


def test_the_cache_is_per_chain_and_address() -> None:
    """One mech's entry never answers for another, or for the same one elsewhere."""
    reader = Reader()
    cache = DetailCache(now=Clock())

    cache.read(CHAIN, MECH, reader)
    cache.read(CHAIN, OTHER, reader)
    cache.read("polygon", MECH, reader)
    cache.read(CHAIN, MECH.upper().replace("0X", "0x"), reader)  # the same mech

    assert reader.asked == [MECH, OTHER, MECH]


def test_a_mech_that_cannot_be_read_is_left_off_the_listing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A price an agent cannot see is one it cannot pay; the rest still list."""
    reader = Reader(refuse=MECH)

    with caplog.at_level("WARNING", logger="agent"):
        answer = listing(CHAIN, [MECH, OTHER], reader, DetailCache(now=Clock()))

    assert answer["mechs"] == [
        {
            "address": OTHER,
            "tools": DETAIL.tools,
            "max_delivery_rate": DETAIL.max_delivery_rate,
        }
    ]
    # `total` counts the live mechs, so the one left off is not simply missing
    assert answer["total"] == 2
    assert f"{MECH} on {CHAIN} has no readable price or tools" in caplog.text


def test_the_listing_keeps_the_indexer_s_order() -> None:
    """Most active first is what the indexer gave; the answer does not re-sort."""
    answer = listing(CHAIN, [OTHER, MECH], Reader(), DetailCache(now=Clock()))

    assert [m["address"] for m in answer["mechs"]] == [OTHER, MECH]


def test_the_default_clock_moves_forward() -> None:
    """The cache's own clock is monotonic time, not a test's."""
    reader = Reader()
    cache: t.Any = DetailCache(ttl=0.0)

    cache.read(CHAIN, MECH, reader)
    cache.read(CHAIN, MECH, reader)

    assert reader.asked == [MECH, MECH]  # a zero TTL expires at once


def test_the_listing_carries_connect_s_own_fields_beside_the_mechs() -> None:
    """`chain`, `total` and the follow-up note are what S5 holds back."""
    answer = listing(CHAIN, [MECH], Reader(), DetailCache(now=Clock()))

    assert answer["chain"] == CHAIN
    assert answer["total"] == 1
    assert "priority_mech" in answer["note"]


def test_a_listing_of_no_mech_asks_the_reader_for_nothing() -> None:
    """A chain with no live mech opens no connection to read one."""
    reader = Reader()

    answer = listing(CHAIN, [], reader, DetailCache(now=Clock()))

    assert answer["mechs"] == []
    assert answer["total"] == 0
    assert reader.asked == []
