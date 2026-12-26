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

"""`MechService.request` and `result`, each timed into one `mech_call` record."""

import abc
import logging
import threading
import typing as t
from collections import OrderedDict

from connect import call_log
from connect.idempotency import MAX_CACHED_REQUESTS
from connect.mech_allowances import TopUpBudget
from connect.mech_types import (
    CHAT_TOOL,
    DEFAULT_DELIVERY_TIMEOUT,
    DEFAULT_RESULT_TIMEOUT,
    MIN_DELIVERY_WAIT,
    MechDeliveryFailed,
    MechNotSent,
    MechRefused,
    MechUnknownRequest,
    PendingDelivery,
    clamp_timeout,
    delivery_failure,
    request_key,
)
from connect.server.completion_reading import delivered
from connect.signer_errors import cause_chain
from connect.texts import GUARDRAIL_PREFIX, MECH_NO_PENDING

logger = logging.getLogger("agent")

P = t.ParamSpec("P")


def _guardrail_refused(error: BaseException) -> bool:
    """Whether the guardrail refused something `error` was raised for."""
    return any(str(link).startswith(GUARDRAIL_PREFIX) for link in cause_chain(error))


def _failed(timer: call_log.CallTimer, error: BaseException) -> None:
    """Log the record of a call that raised `error`."""
    if isinstance(error, MechDeliveryFailed):  # paid, a replay's first attempt too
        outcome: call_log.Outcome = "failed"
        timer.request_ids = error.request_ids
        timer.chain, timer.mech = error.chain, error.mech
    elif timer.refused or isinstance(error, MechRefused) or _guardrail_refused(error):
        outcome = "refused"
    elif not timer.planned or isinstance(error, MechNotSent):
        outcome = "not_sent"
    else:
        outcome = "failed"
    pending = getattr(error, "pending_request_ids", None)
    timer.request_ids = list(pending or timer.request_ids)
    timer.finish(outcome)


def _unusable(tool: str | None, payload: dict) -> bool:
    """Whether a delivered `chat` answer holds no completion text.

    The completions endpoint answers that delivery 424 `mech-answer-unusable`
    (a replay of it too) and the Pearl chat as a failed message, so its
    record says `failed` too, read with the same `delivered`. Other tools'
    results carry no text the server reads.
    """
    return tool == CHAT_TOOL and delivered(payload) is None


def _answered(timer: call_log.CallTimer, payload: dict) -> None:
    """Log the record of a call that answered `payload`."""
    replayed = bool(payload.get("replayed"))
    if payload.get("pending_request_ids"):
        outcome: call_log.Outcome = "replayed" if replayed else "timed_out"
    elif _unusable(timer.tool, payload):
        outcome = "failed"  # its failed_phase: the last phase reached
    elif replayed:
        outcome = "replayed"
    else:
        outcome = "answered"
    timer.request_ids = list(payload.get("request_ids") or timer.request_ids)
    # the payload's chain is the one the call was sent on, whatever the caller spelt
    timer.chain = payload.get("chain") or timer.chain
    # a replay answers from the ledger, before any plan named its mech
    timer.mech = timer.mech or payload.get("mech")
    times = call_log.mech_times(payload.get("delivery_results") or {})
    timer.finish(outcome, times=times)


def _unless_failed(report: dict, key: str) -> dict:
    """Return a `mech_result` report, or raise it as `mech_request` would.

    A collected run the mech failed is the same charged error as a failed
    delivery read in the send (`delivery_failure`).
    """
    failure = delivery_failure(
        {**report, "request_ids": [key]}, report.get("chain"), report.get("mech")
    )
    if failure is not None:
        raise failure
    return report


def _collected(
    timer: call_log.CallTimer, key: str, report: dict, tool: str | None
) -> None:
    """Log the record of a standalone `mech_result` that answered `report`.

    `tool` is the one the request was sent with, kept on its pending entry.
    """
    if not report["delivered"]:
        timer.finish("timed_out")
        return
    deliveries = {key: report["result"]}
    unusable = _unusable(tool, {"delivery_results": deliveries})
    outcome: call_log.Outcome = "failed" if unusable else "answered"
    timer.finish(outcome, times=call_log.mech_times(deliveries))


def _write(record: t.Callable[P, object], *args: P.args, **kwargs: P.kwargs) -> None:
    """Write a call's record; a fault in it is logged, never raised into the call."""
    try:
        record(*args, **kwargs)
    except Exception:  # pylint: disable=broad-exception-caught
        logger.exception("could not write the mech_call record")


class TimedMechCalls(abc.ABC):
    """The public mech calls, timed; `MechService` supplies `_request` and `_result`."""

    def __init__(self) -> None:
        """Count no call ids yet."""
        self._attempts_lock = threading.Lock()
        # bounded as the request ledger is
        self._attempts: OrderedDict[str, int] = OrderedDict()

    def request(  # pylint: disable=too-many-arguments,too-many-locals
        self,
        prompt: str,
        tool: str,
        *,
        chain: str | None = None,
        legacy_on_chain: bool = False,
        priority_mech: str | None = None,
        auto_deposit: bool = True,
        timeout: float = DEFAULT_DELIVERY_TIMEOUT,
        min_wait: float = MIN_DELIVERY_WAIT,
        max_payment: int | None = None,
        request_id: str | None = None,
        request_context: dict | None = None,
        top_up_budget: TopUpBudget | None,
        session_id: str | None = None,
        replay_only: bool = False,
    ) -> dict:
        """Send one mech request and wait for its delivery.

        ``legacy_on_chain=False`` (default) uses the off-chain prepaid flow;
        ``True`` sends the request on-chain through the marketplace. The
        mech's per-request price must not exceed ``max_payment``, in the
        mech's payment asset base units; left out, it is 0.1 of that asset.
        A 402 top-up deposits at most ``max_payment`` too, and draws on the
        required ``top_up_budget`` (the calling token's mech session budget;
        None only for a caller with no token) as it is sent. ``timeout``
        counts from this call: the reads before payment spend it too, and
        nothing is paid with less than ``min_wait`` of it left.

        Pass a ``request_id`` to make an attempt replayable — see README,
        "Mech requests", for what that covers and what it does not.
        ``session_id``, the id Connect gave the caller's session at launch,
        joins the call's lines to it; any other value is dropped. Every call
        logs one `mech_call` record, however it ends. ``replay_only`` answers
        only from a settled ``request_id``, refusing (`MechNotSent`) to send.
        """
        timer = call_log.CallTimer(
            session_id=call_log.valid_session_id(session_id),
            call_id=request_id,
            attempt=self._next_attempt(request_id),
            chain=chain,
            tool=tool,
            offchain=not legacy_on_chain,
        )
        with call_log.ids(session_id=timer.session_id, call_id=request_id):
            with call_log.timing(timer):
                try:
                    payload = self._request(
                        prompt,
                        tool,
                        chain=chain,
                        legacy_on_chain=legacy_on_chain,
                        priority_mech=priority_mech,
                        auto_deposit=auto_deposit,
                        timeout=timeout,
                        min_wait=min_wait,
                        max_payment=max_payment,
                        request_id=request_id,
                        request_context=request_context,
                        top_up_budget=top_up_budget,
                        replay_only=replay_only,
                    )
                except BaseException as e:
                    _write(_failed, timer, e)
                    raise
                failure = delivery_failure(
                    payload,
                    payload.get("chain") or timer.chain,
                    timer.mech or payload.get("mech"),
                )
                if failure is not None:
                    _write(_failed, timer, failure)
                    raise failure
                _write(_answered, timer, payload)
                return payload

    def result(
        self, request_id: str, *, timeout: float = DEFAULT_RESULT_TIMEOUT
    ) -> dict:
        """Resume watching for one request's delivery, without paying again.

        Only ids this service is still waiting on can be polled: the watchers
        need the flow, the chain and the request's own block to look in the
        right place, and none of that survives a restart.
        """
        timeout = clamp_timeout(timeout)
        key = request_key(request_id)
        pending = self._pending_for(key)
        if pending is None:
            raise MechUnknownRequest(MECH_NO_PENDING)
        if call_log.current() is not None:  # a request resuming its own watch
            return self._result(pending, key, timeout)
        timer = call_log.CallTimer(
            session_id=pending.session_id,
            call_id=pending.call_id,
            attempt=self._next_attempt(pending.call_id),
            chain=pending.chain,
            tool=None,
            offchain=pending.offchain,
        )
        timer.mech, timer.request_ids = pending.mech, [key]
        timer.mark_planned()
        with call_log.ids(session_id=pending.session_id, call_id=pending.call_id):
            with call_log.timing(timer):
                try:
                    report = _unless_failed(self._result(pending, key, timeout), key)
                except BaseException:
                    _write(timer.finish, "failed")
                    raise
                _write(_collected, timer, key, report, pending.tool)
                return report

    def _next_attempt(self, call_id: str | None) -> int:
        """Count one more call under `call_id`; return its 1-based attempt."""
        if call_id is None:
            return 1
        with self._attempts_lock:
            attempt = self._attempts.pop(call_id, 0) + 1
            self._attempts[call_id] = attempt
            while len(self._attempts) > MAX_CACHED_REQUESTS:
                self._attempts.popitem(last=False)
            return attempt

    @abc.abstractmethod
    def _request(  # pylint: disable=too-many-arguments
        self,
        prompt: str,
        tool: str,
        *,
        chain: str | None,
        legacy_on_chain: bool,
        priority_mech: str | None,
        auto_deposit: bool,
        timeout: float,
        min_wait: float,
        max_payment: int | None,
        request_id: str | None,
        request_context: dict | None,
        top_up_budget: TopUpBudget | None,
        replay_only: bool = False,
    ) -> dict:
        """Send the request (`MechService._request`)."""

    @abc.abstractmethod
    def _pending_for(self, key: str) -> PendingDelivery | None:
        """Return the pending request under `key` (`MechService._pending_for`)."""

    @abc.abstractmethod
    def _result(self, pending: PendingDelivery, key: str, timeout: float) -> dict:
        """Watch for `pending`'s delivery (`MechService._result`)."""
