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

"""How fast the RPC and the chat mech answer when a session opens, and the RPC hosts.

`start` runs one `launch_latency` check on a daemon thread once a session has
opened, so the session opens no later. Every probe is a free read, each cut
at `PROBE_TIMEOUT_SECONDS`, and nothing is posted or paid (README, "Timing
logs"). `log_rpc_hosts` names each chain's RPC hosts once at start, so an
open-aea retry line's RPC index can be read as a host.
"""

import contextvars
import json
import logging
import threading
import time
import typing as t
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import urlopen

from aea_ledger_ethereum.rpc_rotation import parse_rpc_urls

from connect import call_log
from connect.config import AppConfig
from connect.mech import MechService
from connect.signer import Signer
from connect.signer_errors import cause_of

logger = logging.getLogger("agent")

PROBE_TIMEOUT_SECONDS = 10.0
RPC_ROUND_TRIPS = 3
LAUNCH_LATENCY_LINE = "launch_latency"
RPC_HOSTS_LINE = "rpc_hosts"

T = t.TypeVar("T")
Probe = t.Callable[[str, t.Callable[[], t.Any]], tuple[t.Any, int | None]]


class LatencyReads(t.Protocol):
    """The free reads the check times, all through Connect's own clients."""

    def block_number(self, chain: str) -> int:
        """Read the chain's latest block number."""

    def service_id(self, chain: str, mech: str) -> int:
        """Read the mech's price from the marketplace; return its service id."""

    def offchain_url(self, chain: str, service_id: int) -> str:
        """Read the mech's metadata; return its off-chain endpoint."""


class ConnectReads:
    """`LatencyReads` through the signer's RPC pool and the mech service's reader."""

    def __init__(self, signer: Signer, mech: MechService) -> None:
        """Read through `signer` and `mech`."""
        self._signer = signer
        self._mech = mech

    def block_number(self, chain: str) -> int:
        """Read the chain's latest block number."""
        return int(self._signer.w3(chain).eth.block_number)

    def service_id(self, chain: str, mech: str) -> int:
        """Read the mech's price from the marketplace; return its service id."""
        return self._mech.priced_service_id(chain, mech)

    def offchain_url(self, chain: str, service_id: int) -> str:
        """Read the mech's metadata; return its off-chain endpoint."""
        return self._mech.offchain_url(chain, service_id)


class ProbeTimeout(Exception):
    """A probe that did not answer within PROBE_TIMEOUT_SECONDS."""


def _timed(probe: t.Callable[[], T], clock: t.Callable[[], float]) -> tuple[T, int]:
    """Run `probe` on its own thread, cut at the timeout; return it and its ms.

    A probe left hanging keeps its daemon thread, never the check.
    """
    outcome: list = []

    def run() -> None:
        try:
            outcome.append((True, probe()))
        except Exception as e:  # pylint: disable=broad-exception-caught
            outcome.append((False, e))

    began = clock()
    # the session's ids reach the lines the probe's reads log
    worker = threading.Thread(
        target=contextvars.copy_context().run,
        args=(run,),
        name="launch-check-probe",
        daemon=True,
    )
    worker.start()
    worker.join(PROBE_TIMEOUT_SECONDS)
    if not outcome:
        raise ProbeTimeout(f"no answer within {PROBE_TIMEOUT_SECONDS:g}s")
    ok, value = outcome[0]
    if not ok:
        raise value
    return value, call_log.ms(clock() - began)


def _rpc_host(config: AppConfig, chain: str) -> str | None:
    """Return the host of the chain's first RPC in rotation order."""
    urls = parse_rpc_urls(config.chain(chain).rpc_url)
    return call_log.host_of(urls[0]) if urls else None


def measure(  # pylint: disable=too-many-arguments
    config: AppConfig,
    reads: LatencyReads,
    *,
    session_id: str,
    chain: str,
    mech: str | None,
    clock: t.Callable[[], float] = time.monotonic,
) -> dict:
    """Run the probes, log the `launch_latency` line and return its fields.

    A failed RPC round trip ends the RPC probes, and a mech probe whose input
    a failed probe should have read is skipped; the others still run.
    """
    record: dict[str, t.Any] = {
        "session_id": session_id,
        "chain": chain,
        "rpc_host": None,
        "rpc_ms": [],
    }
    errors: dict[str, str] = {}

    def probe(name: str, run: t.Callable[[], T]) -> tuple[T | None, int | None]:
        try:
            return _timed(run, clock)
        except Exception as e:  # pylint: disable=broad-exception-caught
            errors[name] = cause_of(e)
            return None, None

    try:
        record["rpc_host"] = _rpc_host(config, chain)
    except Exception as e:  # pylint: disable=broad-exception-caught
        errors["rpc_host"] = cause_of(e)
    for _ in range(RPC_ROUND_TRIPS):
        _, ms = probe("rpc", lambda: reads.block_number(chain))
        if ms is None:
            break  # one failure says it; the rest would wait out the same RPC
        record["rpc_ms"].append(ms)
    if mech is not None:
        record.update(_mech_probes(reads, probe, chain, mech))
    record["errors"] = errors
    logger.info("%s %s", LAUNCH_LATENCY_LINE, json.dumps(record))
    return record


def _mech_probes(reads: LatencyReads, probe: Probe, chain: str, mech: str) -> dict:
    """Time the mech's price, its metadata and a GET to its host, in that order."""
    service_id, price_ms = probe("price_read", lambda: reads.service_id(chain, mech))
    url, metadata_ms = (
        (None, None)
        if service_id is None
        else probe("metadata", lambda: reads.offchain_url(chain, service_id))
    )
    offchain_ms = (
        None if url is None else probe("offchain", lambda: _round_trip(url))[1]
    )
    return {
        "price_read_ms": price_ms,
        "metadata_ms": metadata_ms,
        "offchain_host": None if url is None else call_log.host_of(url),
        "offchain_ms": offchain_ms,
    }


def _round_trip(url: str) -> int:
    """GET the mech's off-chain endpoint; any answer is one, and nothing is posted."""
    if urlsplit(url).scheme not in ("http", "https"):
        raise ValueError("the mech's endpoint is not an http(s) URL")
    try:
        with urlopen(url, timeout=PROBE_TIMEOUT_SECONDS) as answer:  # nosec B310
            return int(answer.status)
    except HTTPError as e:
        return e.code


def start(
    config: AppConfig,
    reads: LatencyReads,
    *,
    session_id: str,
    chain: str | None,
    mech: str | None,
) -> threading.Thread | None:
    """Run the check on a daemon thread, under the session's id; None with no chain."""
    if chain is None:
        return None

    def run() -> None:
        with call_log.ids(session_id=session_id):
            try:
                measure(config, reads, session_id=session_id, chain=chain, mech=mech)
            except Exception:  # pylint: disable=broad-exception-caught
                logger.exception("the launch latency check failed")

    worker = threading.Thread(target=run, name="launch-check", daemon=True)
    worker.start()
    return worker


def rpc_hosts(config: AppConfig) -> dict[str, list[str]]:
    """Return each configured chain's RPC hosts, in rotation order."""
    return {
        name: [call_log.host_of(url) for url in parse_rpc_urls(chain.rpc_url)]
        for name, chain in sorted(config.chains.items())
    }


def log_rpc_hosts(config: AppConfig) -> None:
    """Log every chain's RPC hosts once, as `rpc_hosts {…}`."""
    logger.info("%s %s", RPC_HOSTS_LINE, json.dumps(rpc_hosts(config)))
