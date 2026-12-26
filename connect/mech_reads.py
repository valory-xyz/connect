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

"""The reads a request plans with, kept per (chain, mech) for a few minutes.

Every request used to read, before paying anything, the mech's price and
service id (`mech_info`), its metadata (the `tokenURI` read, the document's
GET and its hash check) and its terms report (DNS lookups, subgraph queries
and a domain-proof fetch). An agent's calls go to the same mech again and
again within minutes, so each of those reads is kept for `MECH_READ_TTL_SECONDS`
per (chain, mech), at most `MAX_MECH_READS` mechs, the oldest dropped first.

An entry is dropped whole, before its time (`drop`), when a request planned
from it fails in any way once it is sent (`dropping`), when the plan is
refused over its price or derived cap, and when the mech asks for a top-up
over HTTP 402. Any of these may mean what the plan read no longer holds: a
price that rose, a tool newly published, an endpoint that moved. So the
next request reads again. A read that fails, a metadata read that cannot
serve off-chain requests, and a degraded report (one with a `report_note`:
the terms alone, after a failed indexer read) are never kept. The terms
report is kept with its document's hash. Split out of `mech.py`, which is
at pylint's line limit.
"""

import contextlib

import hashlib
import json
import threading
import time
import typing as t
from collections import OrderedDict

from mech_client import offchain_blocker
from mech_client.services.marketplace_service import MarketplaceService

from connect.mech_budget import price_mech
from connect.mech_types import PricedMech

# how long a mech's price, metadata and terms report are reused: a few
# minutes, so a run of calls reads them once, while a price change or a new
# document reaches the next run (and a refusal drops them at once)
MECH_READ_TTL_SECONDS = 300.0
# how many mechs are kept, per server; an agent pays a handful
MAX_MECH_READS = 64

Kind = t.Literal["priced", "metadata", "report"]
_Key = tuple[str, str]  # (chain, mech in lower case)


class MechReads:
    """The per-(chain, mech) reads a request plans with, kept for a while."""

    def __init__(
        self,
        ttl: float = MECH_READ_TTL_SECONDS,
        size: int = MAX_MECH_READS,
        clock: t.Callable[[], float] = time.monotonic,
    ) -> None:
        """Keep nothing yet."""
        self._ttl, self._size, self._clock = ttl, size, clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[_Key, dict[Kind, tuple[float, t.Any]]] = (
            OrderedDict()
        )

    @staticmethod
    def _key(chain: str, mech: str) -> _Key:
        return chain.lower(), mech.lower()

    def _kept(self, key: _Key, kind: Kind) -> t.Any | None:
        """Return a value still fresh, else None (an expired one is forgotten)."""
        with self._lock:
            entry = self._entries.get(key, {})
            at, value = entry.get(kind, (None, None))
            if at is None:
                return None
            if self._clock() - at >= self._ttl:
                del entry[kind]
                return None
            return value

    def _keep(self, key: _Key, kind: Kind, value: t.Any) -> None:
        """Keep `value`, dropping the oldest mech past the bound."""
        with self._lock:
            self._entries.setdefault(key, {})[kind] = (self._clock(), value)
            self._entries.move_to_end(key)
            while len(self._entries) > self._size:
                self._entries.popitem(last=False)

    def _read(
        self,
        key: _Key,
        kind: Kind,
        read: t.Callable[[], t.Any],
        keep: t.Callable[[t.Any], bool] = lambda _: True,
    ) -> t.Any:
        """Answer a fresh kept value, else read it and keep it if `keep` says so."""
        value = self._kept(key, kind)
        if value is None:
            value = read()  # a raise keeps nothing
            if keep(value):
                self._keep(key, kind, value)
        return value

    def priced(self, service: MarketplaceService, chain: str, mech: str) -> PricedMech:
        """Return the mech's service id, payment type and on-chain price."""
        return self._read(
            self._key(chain, mech), "priced", lambda: price_mech(service, chain, mech)
        )

    def metadata(
        self, service: MarketplaceService, chain: str, priced: PricedMech
    ) -> t.Any:
        """Return the mech's metadata read (`MetadataRead`); kept only if it serves."""
        return self._read(
            self._key(chain, priced.mech),
            "metadata",
            lambda: service.tool_manager.read_tools_metadata(priced.service_id),
            keep=lambda read: offchain_blocker(read) is None,
        )

    def report(
        self, service: MarketplaceService, chain: str, mech: str, document: t.Any
    ) -> dict:
        """Return the mech's report on its document, as mech-client words it.

        Kept with the document's hash, so a new document (a metadata re-read
        once its own TTL ran out) is never paired with the old report.
        """
        key = self._key(chain, mech)
        digest = hashlib.sha256(
            json.dumps(document, sort_keys=True, default=str).encode()
        ).hexdigest()
        kept = self._kept(key, "report")
        if kept is not None and kept[0] == digest:
            return t.cast(dict, kept[1])
        report = service.tool_manager.mech_report_or_terms(mech, document)
        if "report_note" not in report:  # the terms alone: read again next time
            self._keep(key, "report", (digest, report))
        return t.cast(dict, report)

    def drop(self, chain: str, mech: str) -> None:
        """Forget everything kept for this mech: what the plan read may be stale."""
        with self._lock:
            self._entries.pop(self._key(chain, mech), None)

    @contextlib.contextmanager
    def dropping(self, chain: str, mech: str) -> t.Iterator[None]:
        """Drop the mech's reads when the block raises, whatever it raised."""
        try:
            yield
        except BaseException:
            self.drop(chain, mech)
            raise
