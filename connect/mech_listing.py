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

"""The mech listing `mech_tools` answers, and the short-lived cache behind it.

Every live mech on the chain with its tool list and its on-chain price, which
costs one contract read and one metadata fetch per mech. Those are kept for
`MECH_DETAIL_TTL_SECONDS` rather than for the life of the process: mech
pricing is live, so a price cached until restart can go stale and a request
would then be refused against a figure the listing never showed.

Split out of `mech.py`, which is at pylint's line limit.
"""

import logging
import time
import typing as t
from dataclasses import dataclass

from mech_client import offchain_blocker
from mech_client.infrastructure.subgraph.queries import query_mm_mechs_info

from connect.chains import mech_client_chain
from connect.mech_budget import payment_labelled, payment_report
from connect.mech_types import MechError, published_tools, said

logger = logging.getLogger("agent")

# the most mechs a caller may ask one page for
MAX_MECH_PAGE_SIZE = 100

# how long a mech's tools and price are reused before being read again
MECH_DETAIL_TTL_SECONDS = 120.0


@dataclass(frozen=True)
class MechDetail:
    """One mech's tool list and its on-chain price, in base units."""

    tools: list[str]
    max_delivery_rate: int


# reads one mech's detail, raising what mech-client raises for a mech it
# cannot price or whose metadata it cannot fetch
DetailReader = t.Callable[[str], MechDetail]


class DetailCache:
    """Each mech's tools and price, kept for `ttl` seconds.

    A read that fails is not cached: a mech unreachable for a moment must not
    stay unlisted for the whole window. `now` is the clock, which tests give.
    """

    def __init__(
        self,
        ttl: float = MECH_DETAIL_TTL_SECONDS,
        now: t.Callable[[], float] = time.monotonic,
    ) -> None:
        """Initialize."""
        self._ttl = ttl
        self._now = now
        self._held: dict[tuple[str, str], tuple[float, MechDetail]] = {}

    def read(self, chain: str, address: str, reader: DetailReader) -> MechDetail | None:
        """Return the mech's detail, read through `reader` when it has expired.

        None where it could not be read, which leaves the mech off the
        listing: a price an agent cannot see is one it cannot pay, and a
        `mech_request` to that mech would be refused for the same reason.
        """
        key = (chain, address.lower())
        held = self._held.get(key)
        if held is not None and held[0] > self._now():
            return held[1]
        try:
            detail = reader(address)
        except Exception:  # pylint: disable=broad-exception-caught
            # the cause may name the RPC URL and its key
            logger.warning("%s on %s has no readable price or tools", address, chain)
            logger.debug("mech detail read on %s failed", chain, exc_info=True)
            return None
        self._held[key] = (self._now() + self._ttl, detail)
        return detail


# what the listing says a per-mech report adds, which only Connect answers
LISTING_NOTE = (
    "call mech_tools with priority_mech=<address> for a mech's payment asset, "
    "whose terms apply and whether it can be reached off-chain"
)


def listing(
    chain: str, addresses: t.Sequence[str], reader: DetailReader, cache: DetailCache
) -> dict:
    """Return the mech listing: every mech whose tools and price could be read.

    `addresses` is the marketplace's live mechs in the order the indexer gave
    them, most active first, which the answer keeps. `chain`, `total` (how
    many live mechs the answer covers, including any left off for want of a
    readable price) and `note` are Connect's own, which
    `extra_response_fields` off holds back (`connect/answers.py`); `reader`
    is asked only for a mech there is, so a listing of none opens no
    connection.
    """
    mechs = []
    for address in addresses:
        detail = cache.read(chain, address, reader)
        if detail is None:
            continue
        mechs.append(
            {
                "address": address,
                "tools": detail.tools,
                "max_delivery_rate": detail.max_delivery_rate,
            }
        )
    return {
        "chain": chain,
        "mechs": mechs,
        "total": len(addresses),
        "note": LISTING_NOTE,
    }


def live_mechs(chain: str, *, limit: int | None, offset: int) -> list[str]:
    """Return the marketplace's live mechs on `chain`, most active first.

    The indexer query is not paginated upstream (it returns the filtered list
    in one response), so a caller that asks for a page is sliced here; the
    listing asks for none and carries no paging field.
    """
    offset = max(0, offset)
    try:
        mechs = query_mm_mechs_info(mech_client_chain(chain)) or []
        # inside the try: a malformed indexer entry must surface as the
        # structured MechError this function promises, not a raw KeyError
        page = (
            mechs[offset:]
            if limit is None
            else mechs[offset : offset + max(1, min(limit, MAX_MECH_PAGE_SIZE))]
        )
        return [str(m["address"]) for m in page]
    except Exception as e:
        what = f"could not list mechs for '{chain}'"
        raise MechError(f"{what}: {said(e, what)}") from e


def detail_of(service: t.Any, address: str) -> MechDetail:
    """Return one mech's tool list and on-chain price, both read live."""
    info = service.mech_info(address)
    read = service.tool_manager.read_tools_metadata(info.service_id)
    return MechDetail(
        tools=published_tools(read.document),
        max_delivery_rate=int(info.max_delivery_rate),
    )


def report_of(service: t.Any, chain: str, priority_mech: str) -> dict:
    """Return one mech's own report: its price, tools, reachability and terms.

    Both the tool list and the off-chain endpoint come from the same service
    metadata document, so one report answers whether the mech can be reached
    off-chain (`offchain_capable`) and with which tools. An unreadable
    document degrades to notes rather than an error: the mech remains usable
    on-chain, which is what the notes say. `chain`, `payment_type`,
    `service_id` and the two notes are Connect's own, which
    `extra_response_fields` off holds back (`connect/answers.py`).
    """
    mech_info = service.mech_info(priority_mech)
    payment_type, service_id = mech_info.payment_type, mech_info.service_id
    info: dict = {
        "chain": chain,
        "priority_mech": priority_mech,
        "payment_type": payment_type.name,
        **payment_report(payment_type, chain),
        "service_id": service_id,
        "max_delivery_rate": int(mech_info.max_delivery_rate),
    }
    read = service.tool_manager.read_tools_metadata(service_id)
    # always a list, as the reference answers it (B26); why it is empty is
    # `tools_note`, which `extra_response_fields` carries
    info["tools"] = published_tools(read.document)
    if not info["tools"]:
        # the two causes stay distinct: one may clear on retry, one will not
        info["tools_note"] = (
            "tool metadata unreadable; a known tool still works"
            if read.document is None
            else "metadata lists no tools; a known tool still works"
        )
    blocker = offchain_blocker(read)
    info["offchain_capable"] = blocker is None
    if blocker is not None:
        info["offchain_note"] = blocker
    report = service.tool_manager.mech_report_or_terms(priority_mech, read.document)
    return info | payment_labelled(report)
