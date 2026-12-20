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

"""Payload ids: a safe send bound, by id, to the call a permitted preflight checked.

A permitted `preflight_transaction` answers a `payload_id`, the SHA-256 of
the call it checked (chain, target, value, calldata, operation) in one
canonical spelling. `safe_transaction` with that `payload_id` sends only
that call: Connect refuses an id it never issued to the calling token, one
past `PAYLOAD_TTL_SECONDS`, one whose call differs from the one sent, and
one a send has already spent since the permitted preflight that issued it
(each permitted preflight issues the id for one send; a fresh preflight of
the same call issues it again), so a client can preflight a call, show or log the id,
and know the call that leaves the safe is byte for byte the one checked.

The id is the call's hash rather than a random handle so a client can
compute and compare it itself; the store is what makes it a grant: only a
permitted preflight by the same token puts one there. Ids live in memory,
for one process: a restart forgets them, and the client preflights again.
"""

import hashlib
import json
import threading
import time
import typing as t
from collections import OrderedDict
from dataclasses import dataclass, fields

from connect.input_errors import InputError
from connect.safe import OPERATION_CALL, calldata_hex
from connect.texts import (
    PAYLOAD_EXPIRED,
    PAYLOAD_SPENT,
    PAYLOAD_UNKNOWN,
    PayloadRule,
    payload_mismatch,
    payload_refusal,
)

# how long a permitted preflight's id may be sent by: long enough to build on
# it, short enough that the guardrail's verdict is still the one it gave
PAYLOAD_TTL_SECONDS = 300
# ids kept per token, its oldest dropped first: below MAX_PAYLOADS, one
# token's preflights cannot push out another token's ids (past it, many
# tokens together can make any token the largest holder)
MAX_PAYLOADS_PER_TOKEN = 256
# ids kept at once across every token, so memory stays bounded however many
# tokens preflight: past it, expired ids go first, then the oldest id of the
# token holding the most
MAX_PAYLOADS = 4096


class PayloadRefused(InputError):
    """A send's `payload_id` does not bind it; `rule` names why. Nothing was sent."""

    def __init__(self, rule: PayloadRule, detail: str) -> None:
        """Initialize."""
        super().__init__(rule, detail)
        self.rule = rule
        self.detail = detail

    def __str__(self) -> str:
        """Return the refusal as every surface words it, its rule first."""
        return payload_refusal(self.rule, self.detail)


@dataclass(frozen=True)
class SafeCall:
    """One call the safe makes, in the canonical spelling its id hashes."""

    chain: str
    target: str
    value: int
    data: str
    operation: int = OPERATION_CALL

    @classmethod
    def of(  # pylint: disable=too-many-arguments
        cls,
        chain: str,
        target: str,
        value: int,
        data: str | None,
        *,
        operation: int = OPERATION_CALL,
    ) -> "SafeCall":
        """Return the call as its id reads it: one spelling for the same bytes.

        A `0X` prefix and upper-case hex are the bytes a lower-case `0x`
        spells, and an address's case is only its checksum, so neither
        changes the id.
        """
        return cls(
            chain=chain,
            target=target.lower(),
            value=value,
            data="0x" + calldata_hex(data),
            operation=operation,
        )

    @property
    def payload_id(self) -> str:
        """Return the SHA-256 of the call's canonical JSON, as lower-case hex."""
        canonical = json.dumps(
            {
                "chain": self.chain,
                "target": self.target,
                "value": str(self.value),
                "data": self.data,
                "operation": self.operation,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode()).hexdigest()

    def differs(self, other: "SafeCall") -> list[str]:
        """Return the names of the fields in which `other` differs, in field order."""
        return [
            f.name
            for f in fields(self)
            if getattr(self, f.name) != getattr(other, f.name)
        ]


@dataclass
class _Issued:
    """One issued id: its call, when it lapses, and whether a send spent it."""

    call: SafeCall
    expires: float
    spent: bool = False
    # the request id the spending send carried, which may repeat it (a retry
    # the signer answers from its own cache, so nothing is sent twice)
    request_id: str | None = None


class PayloadStore:
    """The ids permitted preflights issued, per token; short-lived.

    Each permitted preflight issues its id for one send: a fresh preflight
    of the same call issues it again.
    """

    def __init__(
        self,
        *,
        clock: t.Callable[[], float] = time.monotonic,
        ttl: float = PAYLOAD_TTL_SECONDS,
        per_token: int = MAX_PAYLOADS_PER_TOKEN,
        limit: int = MAX_PAYLOADS,
    ) -> None:
        """Initialize an empty store."""
        self._clock = clock
        self._ttl = ttl
        self._per_token = per_token
        self._limit = limit
        self._lock = threading.Lock()
        # token scope -> its ids, oldest first
        self._issued: dict[str | None, OrderedDict[str, _Issued]] = {}

    def issue(self, token: str | None, call: SafeCall) -> str:
        """Record a permitted preflight of `call` by `token`; return its id.

        A fresh preflight of the same call issues it afresh: a new expiry and
        unspent, since the guardrail has just permitted it again.
        """
        pid = call.payload_id
        with self._lock:
            ids = self._issued.setdefault(_scope(token), OrderedDict())
            ids.pop(pid, None)
            ids[pid] = _Issued(call, self._clock() + self._ttl)
            while len(ids) > self._per_token:
                ids.popitem(last=False)
            self._bound()
        return pid

    def _bound(self) -> None:
        """Hold the store to its limit: expired ids first, then the fullest token's oldest."""
        if self._count() <= self._limit:
            return
        now = self._clock()
        for ids in self._issued.values():
            for pid in [p for p, issued in ids.items() if now >= issued.expires]:
                del ids[pid]
        while self._count() > self._limit:
            max(self._issued.values(), key=len).popitem(last=False)
        for scope in [s for s, ids in self._issued.items() if not ids]:
            del self._issued[scope]

    def _count(self) -> int:
        """Return how many ids the store holds across every token."""
        return sum(len(ids) for ids in self._issued.values())

    def redeem(
        self,
        token: str | None,
        payload_id: str,
        call: SafeCall,
        request_id: str | None,
    ) -> None:
        """Spend `payload_id` on `call`, or refuse it (`PayloadRefused`).

        Refused: an id this token was never issued (or one dropped for room),
        one past its expiry, one whose call is not `call`, and one a send
        has already spent, unless this send repeats that send's `request_id`.
        That repeat sends nothing twice only while the signer's request-id
        cache still holds the first send (`send_cache.MAX_CACHED_RESULTS`).
        """
        pid = payload_id.strip().lower()
        with self._lock:
            ids = self._issued.get(_scope(token), OrderedDict())
            issued = ids.get(pid)
            if issued is None:
                raise PayloadRefused("payload-unknown", PAYLOAD_UNKNOWN)
            if self._clock() >= issued.expires:
                del ids[pid]
                if not ids:
                    del self._issued[_scope(token)]
                raise PayloadRefused("payload-expired", PAYLOAD_EXPIRED)
            differ = issued.call.differs(call)
            if differ:
                raise PayloadRefused("payload-mismatch", payload_mismatch(differ))
            if issued.spent and (request_id is None or request_id != issued.request_id):
                raise PayloadRefused("payload-spent", PAYLOAD_SPENT)
            issued.spent, issued.request_id = True, request_id


def _scope(token: str | None) -> str | None:
    """Return the key a token's ids are kept under: its hash, never the token."""
    return None if token is None else hashlib.sha256(token.encode()).hexdigest()
