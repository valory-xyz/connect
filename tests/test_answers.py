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

"""Holding an agent-visible answer to the reference's keys (S5, B26)."""

import typing as t

import pytest

from connect import answers

MECH = "0x" + "b1" * 20
# a chain's native coin, as mech-client names the payment asset
NATIVE = "native"


def test_a_listing_keeps_the_reference_s_entry_keys_only() -> None:
    """Connect's own `chain`, `total` and `note`, and a per-entry extra, go."""
    held = answers.mech_listing(
        {
            "chain": "gnosis",
            "mechs": [
                {
                    "address": MECH,
                    "tools": ["prediction-online"],
                    "max_delivery_rate": 10**16,
                    "service_id": 42,
                }
            ],
            "total": 1,
            "note": "call mech_tools with priority_mech=...",
        }
    )

    assert held == {
        "mechs": [
            {
                "address": MECH,
                "tools": ["prediction-online"],
                "max_delivery_rate": 10**16,
            }
        ]
    }


def test_a_listing_with_no_mech_still_answers_the_key() -> None:
    """`mechs` is the one key, empty rather than absent."""
    assert answers.mech_listing({"chain": "gnosis", "note": "x"}) == {"mechs": []}


def test_a_report_keeps_the_reference_s_nine_keys() -> None:
    """Connect's `chain`, `payment_type`, `service_id` and its notes go."""
    held = answers.mech_report(
        {
            "chain": "gnosis",
            "priority_mech": MECH,
            "payment_type": "NATIVE",
            answers.PAYMENT_ASSET_KEY: NATIVE,
            "service_id": 42,
            "max_delivery_rate": 10**16,
            "tools": ["prediction-online"],
            "offchain_capable": False,
            "offchain_note": "no endpoint published",
            "tools_note": "metadata lists no tools",
            "default_max_payment": 10**17,
            "valory_operated": False,
            "terms": None,
            "operator": {"domain": "mech.example"},
            "benchmarks": {},
        }
    )

    assert set(held) == set(answers.MECH_REPORT)
    assert held["priority_mech"] == MECH
    # a false verdict is a verdict, not a missing value
    assert held["offchain_capable"] is False
    assert held["valory_operated"] is False
    assert held["terms"] is None
    assert held["operator"] == {"domain": "mech.example"}


def test_a_report_that_could_read_nothing_still_answers_every_key() -> None:
    """Key-set equality holds whatever Connect could read; `tools` is a list."""
    held = answers.mech_report({"priority_mech": MECH})

    assert set(held) == set(answers.MECH_REPORT)
    assert held["tools"] == []
    assert held["max_delivery_rate"] is None


def test_a_request_keeps_the_reference_s_five_keys() -> None:
    """`expires`, the queue report, the delivery urls and the charges go."""
    held = answers.mech_request(
        {
            "chain": "gnosis",
            "mech": MECH,
            "request_ids": ["0x01"],
            "delivery_results": {"0x01": {"result": {"p_yes": 0.5}}},
            "payment": 10**16,
            "valory_operated": True,
            "expires": None,
            "mech_queue_stalled": True,
            "delivery_urls": {"0x01": "https://ipfs.example/0x01"},
            "failed_runs": {"0x01": "the tool crashed"},
            "reported_charges": {"0x01": "10"},
            "replayed": True,
        }
    )

    assert held == {
        "request_ids": ["0x01"],
        "delivery_results": {"0x01": {"result": {"p_yes": 0.5}}},
        "pending_request_ids": [],
        "payment": 10**16,
        "valory_operated": True,
    }


@pytest.mark.parametrize(
    ("answer", "listed"),
    [({"mechs": []}, True), ({"priority_mech": MECH}, False)],
    ids=["listing", "report"],
)
def test_a_mech_tools_answer_is_held_by_the_shape_it_is(
    answer: dict, listed: bool
) -> None:
    """One tool, two answers: `mechs` is what tells them apart."""
    held: t.Any = answers.mech_answer(answer)

    assert ("mechs" in held) is listed
    assert set(held) == ({"mechs"} if listed else set(answers.MECH_REPORT))
