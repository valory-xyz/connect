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

`PayloadGate` is the one place both surfaces (the MCP mount and tools, the
HTTP routes) issue and bind ids, and the one place a token whose grant
requires a payload id (`TokenGrant.require_payload_id`) is refused a send
without one, each refusal audited.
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
    PAYLOAD_REQUIRED,
    PAYLOAD_SPENT,
    PAYLOAD_UNKNOWN,
    PayloadRule,
    payload_mismatch,
    payload_refusal,
)

# how long a permitted preflight's id may be sent by: long enough to build on
# it, short enough that the guardrail's verdict (and the chain state the
# caller read beside it) is still the one it gave
PAYLOAD_TTL_SECONDS = 300
# ids kept per token, its oldest dropped first
MAX_PAYLOADS_PER_TOKEN = 256
# ids kept at once across every token, so memory stays bounded however many
# tokens preflight: past it, expired ids go first, then the oldest id of the
# token family holding the most: a family pushes out another family's ids
# only while it is itself among the largest, and minted tokens join their
# own family, never start a new root one
MAX_PAYLOADS = 4096

# a token's family key: the key of the token minted straight from the root
# the token descends from (`GrantStore.family`); None for a call with no token
Family = t.Callable[[str | None], str | None]
# the audit trail's writer (`ActivityLog.record`)
Record = t.Callable[..., None]
# whether the signer still holds a safe send's request id, completed or
# sending (`Signer.holds_request(request_id, via_safe=True)`)
Held = t.Callable[[str], bool]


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
        spells, an address's case is only its checksum, and the signer reads
        a chain name in any case, so none of them changes the id.
        """
        return cls(
            chain=chain.lower(),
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
    family: str | None
    spent: bool = False
    # the request id the spending send carried, which may repeat it (a retry
    # the signer answers from its own cache, so nothing is sent twice)
    request_id: str | None = None


# one issued id's place in the store: the issuing token's scope and the id
_Key = tuple[str | None, str]


class PayloadStore:  # pylint: disable=too-many-instance-attributes
    """The ids permitted preflights issued, per token; short-lived.

    Each permitted preflight issues its id for one send: a fresh preflight
    of the same call issues it again. Bounded per token and in all; past the
    whole store's limit, expired ids go first, then the oldest id of the
    family holding the most (`family`). A family pushes out another family's
    ids only while it is itself among the largest; the tokens it mints join
    it and cannot start a new root family.
    """

    def __init__(  # pylint: disable=too-many-arguments
        self,
        *,
        clock: t.Callable[[], float] = time.monotonic,
        ttl: float = PAYLOAD_TTL_SECONDS,
        per_token: int = MAX_PAYLOADS_PER_TOKEN,
        limit: int = MAX_PAYLOADS,
        family: Family | None = None,
    ) -> None:
        """Initialize an empty store; with no `family`, each token is its own."""
        self._clock = clock
        self._ttl = ttl
        self._per_token = per_token
        self._limit = limit
        self._family = family or _scope
        self._lock = threading.Lock()
        # token scope -> its ids, oldest first
        self._issued: dict[str | None, OrderedDict[str, _Issued]] = {}
        # every id, oldest first: with one TTL and a clock that only moves
        # forward, that is also soonest-expiring first
        self._order: OrderedDict[_Key, None] = OrderedDict()
        # family -> its ids, oldest first
        self._families: dict[str | None, OrderedDict[_Key, None]] = {}

    def issue(self, token: str | None, call: SafeCall) -> str:
        """Record a permitted preflight of `call` by `token`; return its id.

        A fresh preflight of the same call issues it afresh: a new expiry and
        unspent, since the guardrail has just permitted it again.
        """
        pid = call.payload_id
        scope, family = _scope(token), self._family(token)
        with self._lock:
            if pid in self._issued.get(scope, {}):
                self._drop((scope, pid))
            ids = self._issued.setdefault(scope, OrderedDict())
            ids[pid] = _Issued(call, self._clock() + self._ttl, family)
            self._order[(scope, pid)] = None
            self._families.setdefault(family, OrderedDict())[(scope, pid)] = None
            while len(ids) > self._per_token:
                self._drop((scope, next(iter(ids))))
            self._bound()
        return pid

    def _bound(self) -> None:
        """Hold the store to its limit: expired ids first, then the fullest family's oldest."""
        now = self._clock()
        while len(self._order) > self._limit:
            oldest = next(iter(self._order))
            if now < self._issued[oldest[0]][oldest[1]].expires:
                break
            self._drop(oldest)
        while len(self._order) > self._limit:
            fullest = max(self._families.values(), key=len)
            self._drop(next(iter(fullest)))

    def _drop(self, key: _Key) -> None:
        """Forget one id everywhere it is kept; the caller holds the lock."""
        scope, pid = key
        ids = self._issued[scope]
        family = ids.pop(pid).family
        if not ids:
            del self._issued[scope]
        del self._order[key]
        members = self._families[family]
        del members[key]
        if not members:
            del self._families[family]

    def redeem(
        self,
        token: str | None,
        payload_id: str,
        call: SafeCall,
        request_id: str | None,
        *,
        held: Held = lambda request_id: False,
    ) -> bool:
        """Spend `payload_id` on `call`, or refuse it (`PayloadRefused`).

        Refused: an id this token was never issued (or one dropped for room),
        one past its expiry, one whose call is not `call`, and one a send
        has already spent, unless this send repeats that send's `request_id`
        while the signer still holds that request (`held`), whatever the id's
        age. Returns True for such a repeat, which the caller sends
        replay-only (the signer answers it from the first send or refuses it,
        never sends it fresh), so one permitted preflight allows at most one
        execution by construction.
        """
        scope, pid = _scope(token), payload_id.strip().lower()
        with self._lock:
            ids = self._issued.get(scope)
            issued = None if ids is None else ids.get(pid)
            if issued is None:
                raise PayloadRefused("payload-unknown", PAYLOAD_UNKNOWN)
            differ = issued.call.differs(call)
            if differ:
                raise PayloadRefused("payload-mismatch", payload_mismatch(differ))
            if (
                issued.spent
                and request_id is not None
                and request_id == issued.request_id
                and held(request_id)
            ):
                # replay-only, whatever its age: the signer answers the
                # first send, so a refusal here would only invite a fresh one
                return True
            if self._clock() >= issued.expires:
                self._drop((scope, pid))
                raise PayloadRefused("payload-expired", PAYLOAD_EXPIRED)
            if issued.spent:
                raise PayloadRefused("payload-spent", PAYLOAD_SPENT)
            issued.spent, issued.request_id = True, request_id
        return False


class PayloadGate:
    """Where both surfaces issue and bind payload ids, and audit each refusal.

    `store` is None at the `payload_ids` switch's off position: no id is
    issued and none is read. `requires` is `GrantStore.requires_payload_id`;
    it holds in both positions, so a token whose grant requires an id sends
    no safe call an id does not bind (fail closed; its grant refuses it the
    EOA send and the digest). `held` lets a spent id through only for a
    repeat the signer still holds (`PayloadStore.redeem`).
    """

    def __init__(
        self,
        store: PayloadStore | None,
        *,
        requires: t.Callable[[str | None], bool],
        record: Record,
        held: Held,
    ) -> None:
        """Initialize over a store, or none when the switch is off."""
        self._store = store
        self._requires = requires
        self._record = record
        self._held = held

    def issue(self, token: str | None, call: SafeCall) -> str | None:
        """Issue a permitted preflight's id; None at the off position."""
        return None if self._store is None else self._store.issue(token, call)

    def bind(
        self,
        token: str | None,
        call: SafeCall,
        payload_id: str | None,
        request_id: str | None,
    ) -> bool:
        """Bind a safe send to its payload id, or refuse it (`PayloadRefused`).

        No id is a send as ever, unless the token's grant requires one; an
        id at the off position is never read (the surfaces drop it first).
        Returns True for a held retry of a spent id, which the surface must
        send replay-only (`PayloadStore.redeem`).
        """
        try:
            if payload_id is None:
                if self._requires(token):
                    raise PayloadRefused("payload-required", PAYLOAD_REQUIRED)
                return False
            if self._store is None:
                return False
            return self._store.redeem(
                token, payload_id, call, request_id, held=self._held
            )
        except PayloadRefused as e:
            self._refused(e, chain=call.chain, to=call.target, value=str(call.value))
            raise

    def _refused(self, refused: PayloadRefused, **call: t.Any) -> None:
        """Audit a refusal as the signer audits its own."""
        self._record(
            "refusal",
            rule=refused.rule,
            rules=[refused.rule],
            reason=str(refused),
            via_safe=True,
            **call,
        )


def _scope(token: str | None) -> str | None:
    """Return the key a token's ids are kept under: its hash, never the token."""
    return None if token is None else hashlib.sha256(token.encode()).hexdigest()
