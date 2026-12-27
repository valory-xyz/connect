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

Every live mech on the chain with its tool list and its on-chain price, one
contract read and one metadata fetch per mech, read in parallel and cached
briefly; the README's mech listing section says why each bound is what it is.

Split out of `mech.py`, which is at pylint's line limit.
"""

import contextvars
import logging
import threading
import time
import typing as t
from concurrent.futures import FIRST_COMPLETED, Future, wait
from dataclasses import dataclass

from gql.transport.exceptions import (  # type: ignore[import-not-found]
    TransportQueryError,
    TransportServerError,
)
from mech_client import offchain_blocker
from mech_client.infrastructure.subgraph.queries import query_mm_mechs_info

from connect.chains import mech_client_chain
from connect.mech_budget import payment_labelled, payment_report
from connect.mech_types import MechError, published_tools, said
from connect.signer_errors import logged_cause

logger = logging.getLogger("agent")

# the marketplace's indexer answered the listing query with an error of its
# own (a GraphQL error such as an indexing error, or a 5xx)
INDEXER_FAILED = (
    "the marketplace's indexer failed upstream; retrying now will not help, "
    "try again later"
)

# the most mechs a caller may ask one page for
MAX_MECH_PAGE_SIZE = 100

# how long a mech's tools and price are reused before being read again
MECH_DETAIL_TTL_SECONDS = 120.0
# how long a mech whose price or metadata could not be read stays unlisted
MECH_DETAIL_FAILURE_TTL_SECONDS = 60.0
# the most mechs read at once
MECH_DETAIL_WORKERS = 8
# how long a listing waits on one mech's read, counted from when it starts
MECH_DETAIL_WAIT_SECONDS = 5.0
# the most a listing waits in all, however long the queue
MECH_LISTING_WAIT_SECONDS = 15.0
# how often a listing looks again at the reads it waits on
_WAIT_STEP_SECONDS = 0.05


@dataclass(frozen=True)
class MechDetail:
    """One mech's tool list and its on-chain price, in base units."""

    tools: list[str]
    max_delivery_rate: int


# reads one mech's detail, raising what mech-client raises for a mech it
# cannot price or whose metadata it cannot fetch
DetailReader = t.Callable[[str], MechDetail]


class DetailCache:
    """Each mech's tools and price (None: unreadable), read on daemon threads.

    A read is kept for `ttl` seconds, a failed one for `failure_ttl`; at most
    `workers` run at once, and a mech already being read is not read twice.
    `now` is the cache's clock, which tests give.
    """

    def __init__(
        self,
        ttl: float = MECH_DETAIL_TTL_SECONDS,
        now: t.Callable[[], float] = time.monotonic,
        *,
        failure_ttl: float = MECH_DETAIL_FAILURE_TTL_SECONDS,
        workers: int = MECH_DETAIL_WORKERS,
    ) -> None:
        """Initialize."""
        self._ttls = (ttl, failure_ttl)  # a read's, a failed read's
        self._now = now
        self.workers = workers
        self._slots = threading.BoundedSemaphore(workers)
        self._lock = threading.Lock()  # guards the tables below
        self._held: dict[tuple[str, str], tuple[float, MechDetail | None]] = {}
        self._pending: dict[tuple[str, str], Future[MechDetail | None]] = {}
        # when each pending read took its slot, on the real clock
        self._started: dict[tuple[str, str], float] = {}

    def start(
        self, chain: str, address: str, reader: DetailReader
    ) -> "Future[MechDetail | None]":
        """Return the mech's detail as a future: held, being read, or read now."""
        key = (chain, address.lower())
        with self._lock:
            held = self._held.get(key)
            if held is not None and held[0] > self._now():
                if held[1] is None:
                    logger.info(
                        "%s on %s: its last read failed; left off until it is "
                        "read again",
                        address,
                        chain,
                    )
                done: Future[MechDetail | None] = Future()
                done.set_result(held[1])
                return done
            pending = self._pending.get(key)
            if pending is not None:
                return pending
            future: Future[MechDetail | None] = Future()
            self._pending[key] = future
        # in the caller's context, so its log lines keep the call's ids; a
        # listing that joins this read later logs under the first one's ids
        threading.Thread(
            target=contextvars.copy_context().run,
            args=(self._read, key, address, reader, future),
            name="mech-detail",
            daemon=True,
        ).start()
        return future

    def _read(
        self,
        key: tuple[str, str],
        address: str,
        reader: DetailReader,
        future: "Future[MechDetail | None]",
    ) -> None:
        """Read one mech's detail, keep it (or its failure), then answer `future`."""
        chain = key[0]
        detail: MechDetail | None = None
        ttl = self._ttls[1]
        try:
            with self._slots:
                with self._lock:
                    self._started[key] = time.monotonic()
                try:
                    detail, ttl = reader(address), self._ttls[0]
                except Exception:  # pylint: disable=broad-exception-caught
                    # the cause may name the RPC URL and its key
                    logger.warning(
                        "%s on %s has no readable price or tools", address, chain
                    )
                    logger.debug("mech detail read on %s failed", chain, exc_info=True)
        finally:  # whatever ends the read, no listing waits on it again
            with self._lock:
                self._held[key] = (self._now() + ttl, detail)
                self._pending.pop(key, None)
                self._started.pop(key, None)
            future.set_result(detail)

    def started(self, chain: str, address: str) -> float | None:
        """Return when the mech's pending read took its slot; None if not yet."""
        with self._lock:
            return self._started.get((chain, address.lower()))


# what the listing says a per-mech report adds, which only Connect answers
LISTING_NOTE = (
    "call mech_tools with priority_mech=<address> for a mech's payment asset, "
    "whose terms apply and whether it can be reached off-chain; a mech in "
    "`loading` was still being read and may be listed on the next call"
)


def listing(
    chain: str,
    addresses: t.Sequence[str],
    reader: DetailReader,
    cache: DetailCache,
    wait_seconds: float = MECH_DETAIL_WAIT_SECONDS,
    *,
    total_seconds: float = MECH_LISTING_WAIT_SECONDS,
) -> dict:
    """Return the mech listing: every mech whose tools and price could be read.

    `addresses` is the marketplace's live mechs in the order the indexer gave
    them, most active first, which the answer keeps. `chain`, `total` (how
    many live mechs the answer covers, including any left off), `loading`
    (the mechs still being read) and `note` are Connect's own, which
    `extra_response_fields` off holds back (`connect/answers.py`); `reader`
    is asked only for a mech there is, so a listing of none opens no
    connection. Each read is waited on for `wait_seconds` from when it
    starts, the listing for at most `total_seconds`; one still loading is
    left off, and its read goes on for the next.
    """
    futures = [cache.start(chain, address, reader) for address in addresses]
    loading = _wait_for(
        chain, addresses, futures, cache, wait_seconds, total_seconds=total_seconds
    )
    mechs = []
    for address, future in zip(addresses, futures):
        if address in loading:
            logger.warning(
                "%s on %s: still loading its price and tools; left off this listing",
                address,
                chain,
            )
            continue
        detail = future.result()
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
        "loading": sorted(loading, key=addresses.index),
        "note": LISTING_NOTE,
    }


def _wait_for(
    chain: str,
    addresses: t.Sequence[str],
    futures: "list[Future[MechDetail | None]]",
    cache: DetailCache,
    wait_seconds: float,
    *,
    total_seconds: float,
) -> set[str]:
    """Wait on each read for `wait_seconds` from its start; return those still loading.

    A read queued behind the worker bound waits its turn, within as many
    waits as the queue has rounds and at most `total_seconds` in all.
    """
    rounds = -(-len(addresses) // cache.workers)
    deadline = time.monotonic() + min(wait_seconds * rounds, total_seconds)
    pending = dict(zip(futures, addresses))
    while True:
        pending = {f: address for f, address in pending.items() if not f.done()}
        now = time.monotonic()
        if not pending or now >= deadline:
            break
        started = [cache.started(chain, address) for address in pending.values()]
        if all(s is not None and now - s >= wait_seconds for s in started):
            break  # every read left has had its wait
        wait(pending, timeout=_WAIT_STEP_SECONDS, return_when=FIRST_COMPLETED)
    return set(pending.values())


def no_live_mechs(chain: str) -> str:
    """Return the refusal for a chain whose marketplace lists no mech."""
    return f"no live mechs found for '{chain}'"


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
    except (TransportQueryError, TransportServerError) as e:
        # the indexer answered, with an error of its own (an indexing error,
        # a 5xx): not the caller's to fix, nor a retry's
        what = f"could not list mechs for '{chain}'"
        logger.warning("%s: %s", what, logged_cause(e))
        raise MechError(f"{what}: {INDEXER_FAILED}") from e
    except Exception as e:
        what = f"could not list mechs for '{chain}'"
        raise MechError(f"{what}: {said(e, what)}") from e


def detail_of(service: t.Any, address: str) -> MechDetail:
    """Return one mech's tool list and on-chain price, both read live.

    :raises MechError: its metadata could not be read.
    """
    info = service.mech_info(address)
    read = service.tool_manager.read_tools_metadata(info.service_id)
    if read.document is None:
        raise MechError(f"tool metadata unreadable: {read.error}")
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
