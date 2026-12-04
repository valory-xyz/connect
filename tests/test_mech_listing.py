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

import typing as t

import pytest

from connect.mech_listing import (
    DetailCache,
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


def test_a_read_that_failed_is_not_cached() -> None:
    """A mech unreachable for a moment must not stay unlisted for the window."""
    clock = Clock()
    reader = Reader(refuse=MECH)
    cache = DetailCache(now=clock)

    assert cache.read(CHAIN, MECH, reader) is None
    assert cache.read(CHAIN, MECH, reader) is None

    assert reader.asked == [MECH, MECH]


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
