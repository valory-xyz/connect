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

"""The safe's off-chain marketplace queue on each chain, as Connect reports it.

The queue itself is mech-client's NonceAllocator; this holds it and reports a
stall (README, "One payer per safe").
"""

import logging
import time
import typing as t

from mech_client import NonceAllocator
from mech_client.nonces import DELIVERY_REJECTED
from mech_client.services.marketplace_service import EXPLICIT_NONCE_DEADLINE_SECONDS

from connect.activity import ActivityLog
from connect.config import AppConfig, MECH_NONCE_MODE_EXPLICIT
from connect.mech_types import request_key
from connect.signer_errors import cause_of

logger = logging.getLogger("agent")

STALL_NOTE = (
    "; mech_queue_stalled: the mech is not settling this safe's requests in "
    "order, so only a request at the settled nonce is sent until one is "
    "accepted again"
)
# (nonce, inline data, result url or None)
DeliveredSlot = tuple[int, t.Any, str | None]


class MechQueue:
    """mech-client's allocator for the safes, and what a stall reports."""

    def __init__(
        self,
        config: AppConfig,
        activity: ActivityLog,
        clock: t.Callable[[], float] = time.time,
        reports: bool = True,
    ) -> None:
        """Load the allocator's persisted queues from STORE_PATH.

        `reports` is the signer's `mech_queue_reports` (connect/switches.py).
        Off, `report` and `note` say nothing: the reference has no queue of
        its own, so a stall is not something it can report. The queue still
        orders every request, in both positions.

        :raises NonceRefused: mech-queue-locked, if another allocator holds it.
        """
        self._config = config
        self._activity = activity
        self._clock = clock
        self._reports = reports
        self.allocator = NonceAllocator(
            config.store_path,
            settle_timeout=config.mech_settle_timeout,
            gap_retries=config.mech_gap_retries,
            clock=clock,
        )
        # (chain, safe) -> explicit request id -> when its settle deadline passes
        self._explicit: dict[tuple[str, str], dict[str, float]] = {}

    def close(self) -> None:
        """Release STORE_PATH's queue store, so another allocator may take it."""
        self.allocator.close()

    def report(self, chain: str) -> dict:
        """Report whether the safe's queue on `chain` is stalled."""
        if not self._reports:
            return {}
        safe = self._config.chain(chain).safe_address
        since = None if safe is None else self.allocator.stalled_since(chain, safe)
        if since is None:
            return {}
        return {"mech_queue_stalled": True}

    def note(self, chain: str) -> str:
        """Say, in a refusal, that the safe's queue on `chain` is stalled."""
        return STALL_NOTE if self.report(chain) else ""

    def status(self) -> dict:
        """Report every safe's queue, per chain, for the operator's UI."""
        status = {}
        for chain in sorted(self._config.chains):
            safe = self._config.chains[chain].safe_address
            if safe is None:
                continue
            since = self.allocator.stalled_since(chain, safe)
            status[chain] = {"stalled": since is not None, "stalled_since": since}
        return status

    def sent(self, chain: str, result: t.Mapping) -> None:
        """Stamp the slots of a sequential off-chain send's deliveries.

        An explicit request holds no slot: it is counted from its signing
        (`explicit_signed`) instead.
        """
        if self._config.mech_nonce_mode == MECH_NONCE_MODE_EXPLICIT:
            return
        ids = list(result.get("request_ids") or [])
        got = result.get("deliveries") or {}
        self.stamp(
            chain,
            [
                (nonce, got[key].data, got[key].url)
                for key, nonce in zip(ids, result.get("nonces") or [])
                if key in got and got[key].data is not None
            ],
        )

    def explicit_signed(self, chain: str, request_id: str) -> None:
        """Count an explicit request in flight from its signing (`_explicit_in_flight`)."""
        now = self._clock()
        held = self._explicit_held(chain)
        for key, expires in list(held.items()):
            if expires <= now:
                del held[key]
        held[request_key(request_id)] = now + EXPLICIT_NONCE_DEADLINE_SECONDS

    def explicit_dropped(self, chain: str, request_id: str) -> None:
        """Stop counting an explicit request the mech refused unadmitted."""
        self._explicit_held(chain).pop(request_key(request_id), None)

    def _explicit_held(self, chain: str) -> dict[str, float]:
        """Return the safe's explicit requests in flight: request id -> deadline."""
        safe = t.cast(str, self._config.chain(chain).safe_address)
        return self._explicit.setdefault((chain, safe.lower()), {})

    def stamp(self, chain: str, slots: t.Sequence[DeliveredSlot]) -> None:
        """Start the settle clock of the deliveries mech-client has not answered.

        `delivered` names a slot by its nonce alone, and a rejection that
        arrived inside the send was answered under the queue's lock, which
        this call is outside of: that nonce may be the next request's by now.
        """
        safe = t.cast(str, self._config.chain(chain).safe_address)
        rejected = _rejected_nonces(slots)
        self.allocator.delivered(
            chain, safe, [nonce for nonce, _, _ in slots if nonce not in rejected]
        )

    def settle(
        self, chain: str, slots: t.Sequence[DeliveredSlot], *, salt: str
    ) -> None:
        """Stamp delivered slots, then free the rejected ones the allocator allows.

        A kept slot keeps its stamp and a freed one takes it along, so the
        stamp goes first: a nonce freed here is the next request's, and
        `delivered` would name its slot.
        """
        safe = t.cast(str, self._config.chain(chain).safe_address)
        self.allocator.delivered(chain, safe, [nonce for nonce, _, _ in slots])
        self.allocator.rejected(
            chain, safe, [(nonce, salt) for nonce in _rejected_nonces(slots)]
        )

    def in_flight(
        self, chain: str, safe: str, settled: int, contract: t.Any = None
    ) -> int:
        """Count the safe's requests in flight: allocator slots, explicit ones.

        Slots are those the allocator holds at or above `settled`; with the
        marketplace `contract`, the explicit requests not yet settled count too
        (`_explicit_in_flight`).

        Those are the requests this safe has in flight: delivered but not yet
        settled on chain, and accepted and not yet delivered. Each will take
        its price out of the prepaid balance, which still shows it, so a
        balance that covers one call may owe several. Slots below `settled`
        are paid for, as the allocator's own sync will find.

        mech-client exposes no reader of a held slot, so this reads the
        allocator's persisted queue (the one place), and so counts what a
        restart left behind too.
        """
        queue = self.allocator._queue(  # pylint: disable=protected-access
            self.allocator.key(chain, safe)
        )
        slots = sum(1 for nonce in dict(queue.slots) if nonce >= settled)
        if contract is None:
            return slots
        return slots + self._explicit_in_flight(chain, safe, contract)

    def _explicit_in_flight(self, chain: str, safe: str, contract: t.Any) -> int:
        """Count the explicit requests this process sent that may still settle.

        One leaves the count once the marketplace records it (its
        `mapRequestIdInfos` names a priority mech: it settled, and the balance
        no longer shows it) or its settle deadline has passed (it never
        will). A record that cannot be read keeps it counted: prepaying one
        call too many costs less than a 402 round trip.
        """
        held = self._explicit.get((chain, safe.lower()), {})
        now = self._clock()
        for key, expires in list(held.items()):
            if expires <= now or _settled(contract, key):
                del held[key]
        return len(held)


def _settled(contract: t.Any, request_id: str) -> bool:
    """Whether the marketplace recorded the request (its priority mech is set).

    A record that cannot be read counts as unsettled, and is logged.
    """
    try:
        info = contract.functions.mapRequestIdInfos(bytes.fromhex(request_id)).call()
    except Exception as e:  # pylint: disable=broad-exception-caught
        logger.warning(
            "could not read whether request %s settled: %s", request_id, cause_of(e)
        )
        return False
    return int(str(info[0]), 16) != 0


def _rejected_nonces(slots: t.Sequence[DeliveredSlot]) -> list[int]:
    """Return the nonces whose delivery carried the mech's own rejection."""
    # copies mech_client.nonces._is_rejected (private)
    return [
        nonce
        for nonce, data, url in slots
        if url is None
        and isinstance(data, dict)
        and data.get("status") == DELIVERY_REJECTED
    ]
