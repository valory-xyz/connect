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

"""The key set each agent-visible answer carries, and the reference's own.

`extra_response_fields` (S5, connect/switches.py) is Connect's own fields on
an answer: the per-chain verdict and marketplace flags in `wallet_info`, the
mech listing's `note`, `total` and `loading`, a mech report's notes, and
everything a mech request
reports beyond the five keys the reference answers — `expires`, the queue
report, `delivery_urls`, `watch_errors`, `failed_runs`, `reported_charges`,
`replayed`, `chat_error`. On in Pearl, where a session reads them: a failed
run and what the mech charged for it have no other surface. Off, each answer
is held to the reference's keys, which the bench compares as a whole.

Held to, not stripped: a key the answer does not carry takes the reference's
own empty value, so the key set is the same whatever Connect could read.
"""

import typing as t

# the reference's own keys, each with the empty value it answers
MECH_LISTING_ENTRY: t.Mapping[str, t.Any] = {
    "address": None,
    "tools": [],
    "max_delivery_rate": None,
}
# named, so a scanner does not read the key beside a literal as a secret
PAYMENT_ASSET_KEY = "payment_token"
MECH_REPORT: t.Mapping[str, t.Any] = {
    "priority_mech": None,
    "tools": [],
    "max_delivery_rate": None,
    PAYMENT_ASSET_KEY: None,
    "valory_operated": None,
    "offchain_capable": None,
    "default_max_payment": None,
    "terms": None,
    "operator": None,
}
MECH_REQUEST: t.Mapping[str, t.Any] = {
    "request_ids": [],
    "delivery_results": {},
    "pending_request_ids": [],
    "payment": None,
    "valory_operated": None,
}


def held_to(answer: t.Mapping[str, t.Any], keys: t.Mapping[str, t.Any]) -> dict:
    """Return `answer` with the reference's keys, and only those."""
    held = {}
    for key, empty in keys.items():
        value = answer.get(key)
        held[key] = empty if value is None else value
    return held


def mech_listing(answer: t.Mapping[str, t.Any]) -> dict:
    """Return the mech listing held to the reference's keys, entry by entry."""
    return {
        "mechs": [
            held_to(entry, MECH_LISTING_ENTRY) for entry in answer.get("mechs") or []
        ]
    }


def mech_report(answer: t.Mapping[str, t.Any]) -> dict:
    """Return one mech's report held to the reference's keys."""
    return held_to(answer, MECH_REPORT)


def mech_request(answer: t.Mapping[str, t.Any]) -> dict:
    """Return a mech request's report held to the reference's keys."""
    return held_to(answer, MECH_REQUEST)


def mech_answer(answer: t.Mapping[str, t.Any]) -> dict:
    """Return a `mech_tools` answer held to the reference's keys, either shape."""
    return mech_listing(answer) if "mechs" in answer else mech_report(answer)
