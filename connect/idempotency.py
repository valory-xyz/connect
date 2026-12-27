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

"""At-most-once execution keyed by caller-chosen request ids."""

import threading
import typing as t

MAX_CACHED_REQUESTS = 1024
# every completion's mech request id; kept in its own ledger (README)
COMPLETION_ID_PREFIX = "completion:"
MAX_CACHED_COMPLETIONS = 1024
# how long a repeat waits for the attempt already running its id. Longer than
# any action one can stand for (a send waits 60 s for its receipt, a mech
# request at most its clamped timeout), so the wait ends because the first
# attempt answered, not because it ran out
REPLAY_WAIT_SECONDS = 600.0

_MISSING = object()
_REUSED = object()  # an id stamped for another ask


class InFlightError(Exception):
    """A request id whose first attempt has not settled yet."""


class LedgerEntry(t.NamedTuple):
    """What one settled attempt produced, and a stamp of what it was asked."""

    payload: dict
    stamp: str
    spend_uncertain: bool = False


class RequestLedger:
    """Settled attempts and what each one was asked."""

    def __init__(self, max_results: int = MAX_CACHED_REQUESTS) -> None:
        """Initialize."""
        self._lock = threading.Lock()
        self._max_results = max_results
        self._results: dict[str, LedgerEntry] = {}
        self._in_flight: set[str] = set()

    def reserve(self, key: str) -> LedgerEntry | None:
        """Claim a key, returning the entry a replay should resume, if any.

        The claim is taken whether or not an entry exists. A replay reads the
        stored entry and writes back a merged one, so two concurrent replays
        of one key would otherwise race — and the loser's write can drop a
        delivery the winner had just recorded.

        :raises InFlightError: when another attempt on this key is running.
        """
        with self._lock:
            if key in self._in_flight:
                raise InFlightError(key)
            self._in_flight.add(key)
            return self._results.get(key)

    def settled(self, key: str) -> bool:
        """Whether `key` holds a settled attempt, which a replay answers from."""
        with self._lock:
            return key in self._results

    def complete(
        self, key: str, payload: dict, stamp: str, *, spend_uncertain: bool = False
    ) -> None:
        """Store what the key produced and release its claim."""
        with self._lock:
            # re-insert so recency tracks use: eviction costs a second payment
            self._results.pop(key, None)
            self._results[key] = LedgerEntry(payload, stamp, spend_uncertain)
            self._in_flight.discard(key)
            while len(self._results) > self._max_results:
                del self._results[next(iter(self._results))]

    def release(self, key: str) -> None:
        """Release a claim whose attempt never got far enough to spend."""
        with self._lock:
            self._in_flight.discard(key)


class MechLedgers:
    """The mech flow's ledgers: the completions endpoint's, and every other caller's.

    The same interface as one `RequestLedger`, each id kept, and evicted,
    in the ledger its prefix names.
    """

    def __init__(
        self,
        max_results: int = MAX_CACHED_REQUESTS,
        max_completions: int = MAX_CACHED_COMPLETIONS,
    ) -> None:
        """Initialize both ledgers."""
        self._tools = RequestLedger(max_results)
        self._completions = RequestLedger(max_completions)

    def _of(self, key: str) -> RequestLedger:
        """Return the ledger `key` is kept in."""
        completion = key.startswith(COMPLETION_ID_PREFIX)
        return self._completions if completion else self._tools

    def reserve(self, key: str) -> LedgerEntry | None:
        """Claim `key` in its ledger (`RequestLedger.reserve`)."""
        return self._of(key).reserve(key)

    def settled(self, key: str) -> bool:
        """Whether `key` holds a settled attempt in its ledger."""
        return self._of(key).settled(key)

    def complete(
        self, key: str, payload: dict, stamp: str, *, spend_uncertain: bool = False
    ) -> None:
        """Store what `key` produced in its ledger, and release its claim."""
        self._of(key).complete(key, payload, stamp, spend_uncertain=spend_uncertain)

    def release(self, key: str) -> None:
        """Release `key`'s claim in its ledger."""
        self._of(key).release(key)


def _marked(answer: t.Any) -> t.Any:
    """Return a stored mech answer marked as replayed; anything else as it is."""
    return {**answer, "replayed": True} if isinstance(answer, dict) else answer


class ReplayMap:
    """One answer per caller-chosen request id, across every tool that takes one.

    `replay_id_strict` off (connect/switches.py, S7): the reference holds one
    map for safe sends, EOA sends and mech requests, and a repeat of an id
    answers what the first call answered, whatever the second asked (B19).
    It sits at the MCP call boundary, so Connect's own protections — the
    per-path namespaces, the refusal of an id reused for a different call and
    the in-flight refusal — stay in force at the signer and the mech ledger in
    both positions; with the map in front, no id reaches them twice.

    A repeat while the first attempt is still running waits for it rather than
    refusing, so at-most-once holds here too: the id is claimed before the
    action runs, and every waiter reads the one answer. An attempt that raised
    releases its claim, so the next repeat runs rather than inheriting a
    failure, and the stores further in refuse a second spend if both are
    somehow in flight.
    """

    def __init__(
        self,
        max_results: int = MAX_CACHED_REQUESTS,
        wait: float = REPLAY_WAIT_SECONDS,
    ) -> None:
        """Initialize."""
        self._lock = threading.Lock()
        self._max_results = max_results
        self._wait = wait
        self._answers: dict[str, t.Any] = {}
        self._running: dict[str, threading.Event] = {}
        # the ask each `run_stamped` id was claimed for, kept with its answer
        self._stamps: dict[str, str] = {}

    def run(
        self,
        request_id: str | None,
        action: t.Callable[[], t.Any],
        *,
        mark_replayed: bool = False,
    ) -> t.Any:
        """Run `action` at most once for `request_id`, or answer what it answered.

        A call with no request id stands for nothing and is simply run. With
        `mark_replayed` (a mech request's), an answer read back is marked
        `replayed`, as the mech ledger marks its own: this call paid nothing,
        so its draw goes back (`auth.settle_mech_draw`).
        """
        if not request_id:
            return action()
        return self._run(request_id, action, mark_replayed, None)

    def _run(
        self,
        request_id: str,
        action: t.Callable[[], t.Any],
        mark_replayed: bool,
        stamped: tuple[str, t.Callable[[], Exception]] | None,
    ) -> t.Any:
        """`run` for an id, its stamp (and the error for another) taken with the claim."""
        held, running = self._claim(request_id, None if stamped is None else stamped[0])
        if held is _REUSED and stamped is not None:
            raise stamped[1]()
        if held is not _MISSING:
            return _marked(held) if mark_replayed else held
        if running is not None:
            running.wait(self._wait)
            answered = self._held(request_id)
            if answered is not _MISSING:
                return _marked(answered) if mark_replayed else answered
            # that attempt failed, or outlasted the wait: run it here, where
            # the signer's and the mech ledger's own rules still apply
            return action()
        return self._execute(request_id, action)

    def run_stamped(  # pylint: disable=too-many-arguments
        self,
        request_id: str,
        stamp: str,
        action: t.Callable[[], t.Any],
        *,
        reused: t.Callable[[], Exception],
        mark_replayed: bool = False,
    ) -> t.Any:
        """`run`, but a repeat of `request_id` for another `stamp` raises `reused()`.

        For an id the caller keys a request by (the completions endpoint's
        Idempotency-Key), where a key reused for a different ask is refused,
        as the mech ledger refuses it at `replay_id_strict` on. The stamp is
        checked and taken in the claim's own lock section, so a concurrent
        repeat for another ask is refused while the first still runs, and no
        attempt is claimed without its stamp; it lives and is evicted with
        the id's answer, and an attempt that raised drops it with its claim,
        leaving the key free for any ask.
        """
        return self._run(request_id, action, mark_replayed, (stamp, reused))

    def answers(self) -> dict[str, t.Any]:
        """Return each request id's answer, which a repeat of it replays."""
        with self._lock:
            return dict(self._answers)

    def _claim(
        self, request_id: str, stamp: str | None = None
    ) -> tuple[t.Any, threading.Event | None]:
        """Return the answer held, or the event of the attempt already running.

        Claims the id, answering `(_MISSING, None)`, when neither holds. With
        a `stamp`, the id's stamp is taken first, and `(_REUSED, None)`
        answers an id stamped for another ask.
        """
        with self._lock:
            if (
                stamp is not None
                and self._stamps.setdefault(request_id, stamp) != stamp
            ):
                return _REUSED, None
            if request_id in self._answers:
                return self._answers[request_id], None
            running = self._running.get(request_id)
            if running is not None:
                return _MISSING, running
            self._running[request_id] = threading.Event()
            return _MISSING, None

    def _held(self, request_id: str) -> t.Any:
        """Return the answer held for `request_id`, or `_MISSING`."""
        with self._lock:
            return self._answers.get(request_id, _MISSING)

    def _execute(self, request_id: str, action: t.Callable[[], t.Any]) -> t.Any:
        """Run the claimed action, storing its answer or releasing the claim."""
        try:
            answer = action()
        except BaseException:
            self._release(request_id)
            raise
        self._store(request_id, answer)
        return answer

    def _release(self, request_id: str) -> None:
        with self._lock:
            event = self._running.pop(request_id, None)
            self._stamps.pop(request_id, None)  # nothing answered under it
        if event is not None:
            event.set()

    def _store(self, request_id: str, answer: t.Any) -> None:
        with self._lock:
            self._answers[request_id] = answer
            event = self._running.pop(request_id, None)
            # bounded: repeats cluster within seconds of the first attempt
            while len(self._answers) > self._max_results:
                evicted = next(iter(self._answers))
                del self._answers[evicted]
                self._stamps.pop(evicted, None)  # a stamp goes with its answer
        if event is not None:
            event.set()
