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

"""Errors and shapes shared by connect/mech.py and mech_allowances.py."""

import dataclasses
import json
import logging
import re
import time
import typing as t

from mech_client import (
    DeliveryResult,
    FAST_POLL_SCHEDULE,
    MechInfo,
    MetadataRead,
    NonceRefused,
    OffchainRequestRejected,
    OffchainTopUpFailed,
    PreSignHook,
    RULE_ANSWER_UNKNOWN,
    RULE_NONCE_GAP,
    RULE_NONCE_TAKEN,
    RULE_REQUEST_REJECTED,
    RequestIdMismatch,
    RequestIdRpcError,
    is_chat_prompt,
    outcome_of,
)
from mech_client.domain.delivery import (
    OffchainDeliveryWatcher,
    OnchainDeliveryWatcher,
)
from mech_client.domain.tools.manager import usable_offchain_url
from mech_client.nonces import REJECTION_RULES
from mech_client.services.marketplace_service import (
    MarketplaceService,
    NONCE_MODE_EXPLICIT,
)

from connect import call_log
from connect.activity import ActivityLog, MECH_REQUEST_BLOCKED_KIND
from connect.config import MECH_NONCE_MODE_ENV, MECH_NONCE_MODE_SEQUENTIAL
from connect.signer_errors import (
    SendUnknown,
    SignerError,
    cause_matches,
    logged_cause,
)
from connect.texts import MECH_OVER_CAP, tool_failed

logger = logging.getLogger("agent")

DEFAULT_DELIVERY_TIMEOUT = 300.0
# A tool call must not pin its worker forever, and waiting longer than the mech
# itself was given cannot help: mech-client writes responseTimeout=300 into the
# request, so past that the mech is out of time by the request's own terms.
# 900s matches mech-client's own delivery-watcher default and leaves room past
# responseTimeout for settlement and log indexing.
MAX_DELIVERY_TIMEOUT = 900.0
# mech_result resumes a wait rather than starting one, so it polls briefly by
# default: the caller decides when to give up, and a long block here buys
# nothing a second call would not.
DEFAULT_RESULT_TIMEOUT = 30.0
# by default, nothing is paid once the whole timeout is used up before sending
MIN_DELIVERY_WAIT = 0.0


def clamp_timeout(timeout: float) -> float:
    """Clamp a caller-supplied wait to [1, MAX_DELIVERY_TIMEOUT] seconds."""
    return min(max(float(timeout), 1.0), MAX_DELIVERY_TIMEOUT)


# what one request armed, each entry withdrawing one grant (MechAllowances.revoke)
Armed = list[t.Callable[[], None]]
# draws a top-up's amount on the calling token's mech session budget: the
# refusal, naming its rule, or None once drawn
TopUpBudget = t.Callable[[int], str | None]


class SessionBudget:
    """A top-up budget that also says how much it has left to draw."""

    def __init__(
        self,
        draw: TopUpBudget,
        headroom: t.Callable[[], int | None],
        *,
        draws_prices: bool = True,
    ) -> None:
        """Wrap a budget's draw, its headroom reader, and whether call prices draw on it too."""
        self._draw = draw
        self._headroom = headroom
        self.draws_prices = draws_prices

    def __call__(self, amount: int) -> str | None:
        """Draw `amount`: the refusal, or None once drawn."""
        return self._draw(amount)

    def headroom(self) -> int | None:
        """Return what the budget can still draw; None where it has no bound."""
        return self._headroom()


def budget_headroom(budget: TopUpBudget | None) -> int | None:
    """Return what `budget` can still draw; None where it does not say."""
    return budget.headroom() if isinstance(budget, SessionBudget) else None


# counts the safe's requests in flight, which the prepaid balance still owes
# (MechQueue.in_flight); read only when a prepaid deposit is being decided
InFlight = t.Callable[[], int]


class MechError(Exception):
    """A mech request failure with an agent-facing message."""

    # a 402 top-up made before the failure, into the safe's own prepaid
    # balance: no payment to the mech, but audited (`record_deposit`)
    deposited = 0


class MechNotSent(MechError):
    """A request that bought nothing: it never reached the mech.

    Nothing was paid for, so `request()` frees the caller's request_id, and
    a resend under it may succeed. A refusal a resend would not change (a
    `mech-nonce-gap` among them) is a `MechNotSentFinal`.
    """


class MechNotSentFinal(MechNotSent):
    """Nothing bought, and sending it again would not change that.

    The request was posted and the mech answered 503 throughout
    (`mech-nonce-gap`), or it was refused for good: a price over the cap,
    explicit nonces off, a prompt the chat tool refuses, a replay with
    nothing settled. `request()` frees the request_id, since nothing was
    bought, but a caller must change something before asking again.
    """


class MechNoTimeLeft(MechNotSent):
    """A request not sent because too little of its timeout was left to wait for an answer."""


class MechRequestInFlight(MechError):
    """A request id another attempt still holds: this call sent nothing."""


class MechRequestIdReused(MechError):
    """A request id already used for a different ask: this call sent nothing."""


class MechRefused(MechError):
    """The mech refused a request that was posted to it.

    A 4xx answer, or a 402 whose top-up failed before any deposit was sent.
    Nothing was paid for, so a caller's request_id is free to use again; the
    signed request left Connect, so mech-client holds its nonce until it
    settles.
    """


class MechTopUpShortfall(MechRefused):
    """The mech asked for a top-up (HTTP 402) and the safe's balance was short of it."""


class MechDepositUnknown(MechError):
    """The 402 top-up's deposit was broadcast and may have landed (`SendUnknown`).

    The mech answered the posted request 402, so mech-client holds its nonce
    until it settles; the spend is not settled, so `request()` keeps a
    caller's request_id as spend-uncertain rather than freeing it.
    """

    def __init__(self, tx_hash: str) -> None:
        """Initialize."""
        super().__init__(
            "the mech asked for a top-up (HTTP 402), and the safe's deposit "
            f"{tx_hash} was broadcast and may have landed (the cause is in "
            "Connect's log). The mech refused the "
            "request itself, and its nonce stays held until it settles. Read "
            "the deposit's receipt (transaction_status) before sending again: "
            "a resend may top up again."
        )
        self.tx_hash = tx_hash


def top_up_failure(error: Exception) -> Exception:
    """Return the signer's failure under `error`, else `error` itself.

    mech-client's agent-mode executor wraps every Safe send failure, the 402
    top-up's included, in a bare Exception, which no `not_sent` can name: a
    deposit that may have landed becomes MechDepositUnknown.
    """
    cause: BaseException | None = error
    while cause is not None:
        if isinstance(cause, SendUnknown):
            return MechDepositUnknown(cause.tx_hash)
        if isinstance(cause, SignerError):
            return cause
        cause = cause.__cause__
    return error


class MechAnswerUnknown(MechError):
    """The mech's answer to a signed request was lost: it may be paid for.

    `pending_request_ids` are registered for mech_result to collect, since
    the mech may still store and deliver the request; `deposited` is what an
    auto top-up paid into the balance tracker on the way, else 0.
    """

    def __init__(
        self, message: str, pending_request_ids: list[str], deposited: int = 0
    ) -> None:
        """Initialize."""
        super().__init__(message, pending_request_ids, deposited)
        self.message = message
        self.pending_request_ids = pending_request_ids
        self.deposited = deposited

    def __str__(self) -> str:
        """Return the error a caller reads."""
        return self.message


class MechSpendUncertain(MechError):
    """A replay of a request whose spend is unknown: nothing is sent again.

    `pending_request_ids` are the ids its first attempt left pending, which
    tie the request to the on-chain record (empty if none was armed).
    """

    def __init__(self, message: str, pending_request_ids: list[str]) -> None:
        """Initialize."""
        super().__init__(message, pending_request_ids)
        self.message = message
        self.pending_request_ids = pending_request_ids

    def __str__(self) -> str:
        """Return the error a caller reads."""
        return self.message


def spend_uncertain(request_id: str, payload: dict) -> MechSpendUncertain:
    """Return the refusal to replay a request stored as spend-uncertain."""
    return MechSpendUncertain(
        f"request '{request_id}' reached the paying call and then "
        f"failed ({payload.get('error')}), so this server cannot tell "
        "whether it was paid for. Sending it again risks a second "
        "payment — use a new id only if you accept that.",
        list(payload.get("uncertain_request_ids") or []),
    )


class MechDeliveryFailed(MechError):
    """A paid request whose every run the mech settled as failed (README)."""

    def __init__(self, payload: dict, chain: str | None, mech: str | None) -> None:
        """Initialize."""
        super().__init__(payload, chain, mech)
        self.payload = payload
        self.chain = chain
        self.mech = mech
        self.request_ids = list(payload.get("request_ids") or [])
        self.payment = payload.get("payment")

    def __str__(self) -> str:
        """Return the error a caller reads: the charge, the ids, chain and mech."""
        failed = self.payload.get("failed_runs")
        runs = "; ".join(
            f"{key}: {run.get('error')} (fault: {run.get('fault') or 'not reported'})"
            for key, run in (failed.items() if isinstance(failed, dict) else ())
            if isinstance(run, dict)
        )
        replayed = " (a replay: nothing was paid again)" if self.replayed else ""
        payment = "not reported" if self.payment is None else self.payment
        return (
            f"the mech failed the request and was paid for it{replayed}: {runs}. "
            f"payment {payment} (base units of the mech's payment asset), "
            f"request_ids {self.request_ids}, chain {self.chain}, mech "
            f"{self.mech}. Sending the same request again pays again unless "
            "sent under the same request_id (a free replay)."
        )

    @property
    def replayed(self) -> bool:
        """Whether this answers a replay, which paid nothing this time."""
        return bool(self.payload.get("replayed"))


def failed_delivery_data(error: MechDeliveryFailed) -> dict:
    """Return what a client counts of a failed delivery: the charge and where it went."""
    return {
        "payment": error.payment,
        "request_ids": error.request_ids,
        "chain": error.chain,
        "mech": error.mech,
        "replayed": error.replayed,
    }


def delivery_failure(
    payload: t.Mapping[str, t.Any], chain: str | None, mech: str | None
) -> MechDeliveryFailed | None:
    """Return the error for a report whose every run failed, else None."""
    runs = payload.get("failed_runs")
    if not isinstance(runs, dict):  # a malformed stored report is not one
        return None
    ids = [request_key(key) for key in payload.get("request_ids") or []]
    failed = {request_key(key) for key in runs}
    if not ids or payload.get("pending_request_ids") or not failed.issuperset(ids):
        return None
    # a completion read from a failed run's body (text before a truncation)
    # is dropped on purpose: the mech settled the run as failed
    return MechDeliveryFailed(dict(payload), chain, mech)


# the failures this call paid nothing for, so its whole draw goes back: a
# spend-uncertain replay sends nothing again (its first attempt kept its draw)
NOT_CHARGED_ERRORS: tuple[type[MechError], ...] = (
    MechNotSent,
    MechRefused,
    MechRequestInFlight,
    MechRequestIdReused,
    MechSpendUncertain,
)


class MechUnknownRequest(MechError):
    """No delivery is being awaited for this request id.

    Distinct from a failed read: this id will never become pending again,
    where a failed read says nothing about whether the mech answered.
    """


# Marks a stored report whose request reached the paying call and then failed,
# so the outcome — and the spend — is genuinely unknown to this server.
SPEND_UNCERTAIN = "uncertain"
# a chat message whose content the chat tool would refuse, and charge for
RULE_CHAT_CONTENT = "chat-content-not-text"
# a prompt longer than the chat tool serves, which it would refuse and charge for
RULE_CHAT_SIZE = "chat-prompt-too-large"


class PricedMech(t.NamedTuple):
    """The mech a request will pay, with the per-request rate its bounds bind."""

    mech: str
    service_id: int
    # per request, in the mech's payment asset base units (wei for native
    # mechs, token base units for OLAS/USDC ones): the mech's on-chain price,
    # or off-chain the cap the request signs (`mech_budget.offchain_priced`)
    rate: int
    payment_type: str


@dataclasses.dataclass
class Prefunded:
    """What one request prepaid into the mech balance, counted against its cap.

    Per request, not per chain: two requests on one chain prepay and send
    from different threads, and each must spend only its own `max_payment`.
    """

    amount: int = 0
    _on_hook: bool = False
    # whether its chain still counts this request as one the allocator has
    # not been given a slot for yet (`MechAllowances._hold_slot`)
    counted: bool = False

    def on_hook(self, hook: t.Any) -> None:
        """Hand the prepaid amount to the send's hook, once.

        mech-client's hook carries what a request has deposited across its
        503 resends and bounds them by `max_price`, so the prepaid deposit
        belongs on it too: both bounds then count the same spend.
        """
        if self.amount and not self._on_hook:
            hook.record_deposit(self.amount)
            self._on_hook = True


class RequestPlan(t.NamedTuple):
    """Everything a request needs, settled before any payment can happen.

    Its existence is the payment boundary: a failure with no plan spent
    nothing, a failure with one may have spent funds.
    """

    chain: str
    service: MarketplaceService
    priced: PricedMech
    extra_attributes: dict | None
    offchain: bool  # the flow; False is the on-chain one
    auto_deposit: bool
    tool: str
    max_payment: int
    terms: dict  # mech-client's mech report, merged into the request's report
    armed: Armed  # the guard grants this request armed, revoked if nothing is sent
    top_up_budget: TopUpBudget | None  # the session budget a top-up draws on
    prefunded: Prefunded  # what its prepaid deposit put in, off its cap
    # off-chain only, the reads `_prepare` made, handed to `send_request` so
    # it skips them: the mech's contract fields at its on-chain price
    # (`priced.rate` is the signed cap) and its metadata read. On-chain
    # `send_request` reads the price itself, so a price that moved since is
    # refused before anything is sent rather than reverting on chain.
    mech_info: MechInfo | None = None
    tools_metadata: MetadataRead | None = None

    @property
    def legacy_on_chain(self) -> bool:
        """Whether the request goes on-chain: read off `offchain`, never apart."""
        return not self.offchain

    @property
    def offchain_url(self) -> str | None:
        """Return the off-chain endpoint the metadata read names, for the delivery watch."""
        if self.tools_metadata is None:
            return None
        return usable_offchain_url(self.tools_metadata.document)


class PendingDelivery(t.NamedTuple):
    """Where to resume looking for a request whose delivery had not arrived.

    `from_block` is the request's own transaction block: the on-chain watcher
    otherwise scans from the head minus a hundred blocks, which finds nothing
    for a request that has been waiting a while — exactly the case this exists
    to serve.
    """

    chain: str
    mech: str
    service_id: int
    offchain: bool
    from_block: int | None
    nonce: int | None
    salt: str | None
    # the rate the request was signed at (off-chain: its cap), bounding `payment`
    rate: int | None = None
    # the ids its call ran under, for the record a later mech_result logs
    session_id: call_log.SessionId | None = None
    call_id: str | None = None
    # off-chain, the endpoint the request's own metadata read named, which
    # the watch polls (an off-chain plan always has one); None on-chain
    offchain_url: str | None = None


def published_tools(document: t.Any) -> list[str]:
    """Return the tool names a mech's metadata document publishes.

    The document is published by the mech operator, so neither its shape nor
    its contents are ours to assume. A `tools` that is not a list must not be
    iterated (a bare string yields one "tool" per character), and an entry that
    is not a name must not be stringified into one: both invent
    plausible-looking tools that no mech serves.
    """
    raw = (document if isinstance(document, dict) else {}).get("tools")
    if not isinstance(raw, list):
        return []
    return [name for name in raw if isinstance(name, str) and name.strip()]


def request_key(request_id: object) -> str:
    """Normalize a caller's request id: mech-client's are bare lowercase hex."""
    return str(request_id).lower().removeprefix("0x")


def delivery_outcomes(deliveries: t.Mapping[str, DeliveryResult]) -> dict:
    """Return the `failed_runs` and `reported_charges` maps, each only when non-empty."""
    failed = {
        key: {"error": d.failure.error, "fault": d.failure.fault}
        for key, d in deliveries.items()
        if d.failure is not None
    }
    charges = {
        key: str(d.actual_delivery_rate)
        for key, d in deliveries.items()
        if d.actual_delivery_rate is not None
    }
    return {
        **({"failed_runs": failed} if failed else {}),
        **({"reported_charges": charges} if charges else {}),
    }


def record_blocked(  # pylint: disable=too-many-arguments
    activity: ActivityLog, chain: str, tool: str, reason: str, detail: str
) -> None:
    """Audit a request refused by policy, before raising it to the caller."""
    activity.record(
        MECH_REQUEST_BLOCKED_KIND, chain=chain, tool=tool, reason=reason, detail=detail
    )


def time_left(
    deadline: float, min_wait: float, activity: ActivityLog, plan: RequestPlan
) -> float:
    """Return the seconds to `deadline`; below `min_wait`, audit it and pay nothing.

    A prepaid deposit already made is named: it stays in the mech balance.
    """
    left = deadline - time.monotonic()
    if left < min_wait:
        deposited = plan.prefunded.amount
        kept = (
            f"; its prepaid {deposited} stays in the mech balance" if deposited else ""
        )
        detail = f"{left:.1f}s left{kept}"
        record_blocked(activity, plan.chain, plan.tool, "no-time-left", detail)
        raise MechNoTimeLeft(f"only {max(left, 0.0):.1f}s left; nothing was sent{kept}")
    return left


def record_failed_runs(activity: ActivityLog, chain: str, report: t.Mapping) -> None:
    """Audit each run a report names in `failed_runs`, with what it was charged."""
    charges = report.get("reported_charges") or {}
    for key, run in (report.get("failed_runs") or {}).items():
        activity.record(
            "mech_run_failed",
            chain=chain,
            request_id=key,
            error=run["error"],
            fault=run["fault"],
            charged=charges.get(key),
        )


# the chat tool, which charges the signed cap for a message it cannot serve
CHAT_TOOL = "chat"
# the chat mech's own request limit: it refuses a longer prompt (the messages
# as JSON, in UTF-8 bytes) and still charges for it. The mech publishes no
# reading of it, so this is Connect's copy
CHAT_PROMPT_MAX_BYTES = 100_000


def check_chat_prompt(  # pylint: disable=too-many-arguments
    prompt: str,
    tool: str,
    *,
    activity: ActivityLog,
    chain: str | None,
    request_id: str | None,
) -> None:
    """Refuse, and audit, a prompt for the chat tool that the tool would refuse and charge.

    The chat tool serves a prompt of at most CHAT_PROMPT_MAX_BYTES, and a
    message whose `content` is absent, a string or a list of text parts.
    """
    problem = chat_prompt_problem(prompt, tool)
    if problem is None:
        return
    rule, reason = problem
    activity.record(
        "refusal",
        rule=rule,
        chain=chain,
        tool=tool,
        request_id=request_id,
        reason=reason,
    )
    raise MechNotSentFinal(f"rule '{rule}': {reason}; nothing was sent")


def chat_prompt_problem(prompt: str, tool: str) -> tuple[str, str] | None:
    """Return the rule and reason the chat tool would refuse `prompt` under, if any."""
    if tool != CHAT_TOOL:
        return None
    size = len(prompt.encode())
    if size > CHAT_PROMPT_MAX_BYTES:
        return RULE_CHAT_SIZE, (
            f"the prompt is {size} bytes, over the chat mech's "
            f"{CHAT_PROMPT_MAX_BYTES}-byte limit"
        )
    if not is_chat_prompt(prompt):
        return None
    for index, message in enumerate(json.loads(prompt)):
        content = message.get("content")
        if content is None or isinstance(content, str):
            continue
        if isinstance(content, list) and all(
            isinstance(part, dict) and part.get("type") == "text" for part in content
        ):
            continue
        return RULE_CHAT_CONTENT, (
            f"message {index} ({message.get('role')!r}) has content that is not "
            "a string or a list of text parts"
        )
    return None


def over_cap(price: int, cap: int) -> MechNotSentFinal:
    """Return the refusal of a mech priced above the request's cap."""
    return MechNotSentFinal(MECH_OVER_CAP(price, cap))


def nothing_to_replay(request_id: str) -> MechNotSentFinal:
    """Return the refusal of a replay-only request whose id holds no answer."""
    return MechNotSentFinal(
        f"mech request '{request_id}' holds no settled answer to replay; nothing "
        "was sent"
    )


def merge_outcomes(payload: dict, report: t.Mapping) -> None:
    """Add a `result()` report's `failed_runs` and `reported_charges` to `payload`."""
    for field in ("failed_runs", "reported_charges"):
        if report.get(field):
            payload[field] = {**(payload.get(field) or {}), **report[field]}


# what a caller is told of a failure whose words are a library's, which may
# name an RPC URL and its key; the cause goes to the log
UNSAID = tool_failed("mech-client")


def request_label(chain: str, mech: str, tool: str, request_id: str | None) -> str:
    """Name a mech request in the log: its chain, mech, tool and id."""
    return f"mech request to {mech} on {chain} (tool {tool}, id {request_id})"


def said(error: Exception, context: str) -> str:
    """Return what a caller is told of a failure on the mech path.

    Connect's own errors and refusals (MechError and the signer's, rule-named),
    mech-client's NonceRefused, its id check and its unreachable-RPC id
    derivation (which names only the error class) keep their words; anything
    else is a library's, so it is UNSAID and logged under `context` (what
    failed, on which chain and mech), which tells concurrent failures apart,
    redacted as `cause_of` redacts it, with where it was raised (`logged_cause`).
    """
    if isinstance(
        error,
        (MechError, SignerError, NonceRefused, RequestIdMismatch, RequestIdRpcError),
    ):
        return str(error)
    logger.warning("%s: %s", context, logged_cause(error))
    return UNSAID


def refusal(error: NonceRefused, note: str) -> MechError:
    """Return mech-client's refusal as the caller's error, naming its rule.

    `mech-request-rejected` and `mech-nonce-taken` answer a request that was
    posted, so they are MechRefused, its nonce held, but for a 402 top-up
    refused before any deposit, whose nonce mech-client frees (its text then
    says nothing of a held nonce); every other rule left the nonce free
    (MechNotSent). `note` is the queue's stall note.
    """
    posted = error.rule in (RULE_REQUEST_REJECTED, RULE_NONCE_TAKEN)
    # a nonce gap was posted too, and answered 503 throughout: not sent, and
    # not to be resent as it is
    kind: type[MechError] = MechRefused if posted else MechNotSent
    if error.rule == RULE_NONCE_GAP:
        kind = MechNotSentFinal
    return kind(f"rule '{error.rule}': {error}{note}")


def not_bought(error: Exception, what: str, *, posted: bool, note: str) -> MechError:
    """Return a send failure that bought nothing as the caller's error.

    Before the POST nothing left Connect (MechNotSent). After it, the failure
    is the 402 top-up's, refused before any deposit was sent: the mech
    refused the request, and its nonce stays held (MechRefused, or
    MechTopUpShortfall when the cause names a balance shortfall).
    """
    if not posted:
        return MechNotSent(f"mech request not sent: {said(error, what)}")
    refused = MechTopUpShortfall if _names_a_shortfall(error) else MechRefused
    return refused(
        "the mech asked for a top-up (HTTP 402), which failed: "
        f"{said(error, what)}; the nonce stays held until it settles{note}"
    )


# a balance too small for a send; 0xe450d38c is OpenZeppelin 5's raw shortfall
_SHORTFALL = re.compile(
    r"insufficient (funds|balance)|exceeds balance|0xe450d38c", re.IGNORECASE
)


def _names_a_shortfall(error: BaseException) -> bool:
    """Whether the failed top-up's cause chain says the balance was too small."""
    return cause_matches(error, _SHORTFALL)


def lost_answer(  # pylint: disable=too-many-arguments
    plan: RequestPlan,
    sent: list[tuple[int, PreSignHook]],
    armed: dict[int, bytes],
    error: Exception,
    note: str,
) -> MechAnswerUnknown:
    """Describe a signed request whose answer was lost, its armed id pending."""
    held = armed[sent[-1][0]].hex()
    what = request_label(plan.chain, plan.priced.mech, plan.tool, held)
    return answer_lost(error, held, what, note)


# A mech with explicit nonces off answers 503 and mech-client resends the
# request sequentially in the same call, outside the allocator: refused here.
RULE_EXPLICIT_RESEND = "mech-explicit-nonces-off"


class ExplicitSend:  # pylint: disable=too-few-public-methods
    """One explicit-nonce send: arms and counts the id it signs, and only one.

    `queue` is the MechQueue that counts the id in flight from its signing.
    """

    def __init__(
        self,
        arm: t.Callable[[bytes, int], None],
        sent: list[tuple[int, PreSignHook]],
        queue: t.Any,
        chain: str,
    ) -> None:
        """Wrap `arm` and the shared `sent` list in this send's pre-sign hook."""
        self._arm, self._sent, self._queue, self._chain = arm, sent, queue, chain
        self._signed: list[str] = []
        self.hook = PreSignHook(self._on_request_id)
        # what the hook carried before this send's first POST: a prepaid
        # deposit, audited as `mech_prefund` already
        self._carried = 0

    def _on_request_id(self, request_id: bytes, nonce: int) -> None:
        if self._signed:  # a second id is mech-client's sequential resend
            self._drop()
            logger.warning(
                "the mech on %s does not take explicit nonces; set %s=%s for "
                'it (README, "One payer per safe: nonces")',
                self._chain,
                MECH_NONCE_MODE_ENV,
                MECH_NONCE_MODE_SEQUENTIAL,
            )
            refused = MechNotSentFinal(
                f"rule '{RULE_EXPLICIT_RESEND}': the mech does not take explicit "
                "nonces, so nothing was bought"
            )
            # a 402 top-up the first POST made is in the prepaid balance
            refused.deposited = self.hook.deposited - self._carried
            raise refused
        self._carried = self.hook.deposited
        self._arm(request_id, nonce)
        self._sent.append((nonce, self.hook))
        self._signed.append(bytes(request_id).hex())
        self._queue.explicit_signed(self._chain, self._signed[-1])

    def _drop(self) -> None:
        for key in self._signed:
            self._queue.explicit_dropped(self._chain, key)

    def __call__(self, send: t.Callable[..., dict]) -> dict:
        """Send, the mech's HTTP answer as the allocator's rule."""
        try:
            return send(nonce_mode=NONCE_MODE_EXPLICIT, on_request_id=self.hook)
        except (OffchainRequestRejected, OffchainTopUpFailed) as e:
            rule = REJECTION_RULES[outcome_of(e)]
            if rule != RULE_ANSWER_UNKNOWN:  # the mech admitted nothing
                self._drop()
            raise NonceRefused(rule, str(e)) from e
        except Exception:
            if not self.hook.posting:  # nothing reached the mech
                self._drop()
            raise


def answer_lost(error: Exception, held: str, what: str, note: str) -> MechAnswerUnknown:
    """Describe a signed request whose answer was lost, its id `held` pending."""
    return MechAnswerUnknown(
        f"rule '{RULE_ANSWER_UNKNOWN}': {said(error, what)}{note}; "
        f"pending_request_ids: {[held]} (mech_result collects it if the mech "
        "delivers it)",
        [held],
        getattr(error.__cause__, "deposited", 0),
    )


async def watch_delivery(
    service: MarketplaceService, pending: PendingDelivery, key: str, timeout: float
) -> dict:
    """Run the watcher for the flow this request was sent through, timed.

    Off-chain it polls the endpoint the request's own metadata read named,
    which every off-chain request records (`RequestPlan.offchain_url`), so
    the metadata is never read again.
    """
    on_phase = call_log.on_phase()
    if pending.offchain:
        call_log.watch_started()
        watcher = OffchainDeliveryWatcher(
            t.cast(str, pending.offchain_url),
            timeout,
            on_phase=on_phase,
            poll_schedule=FAST_POLL_SCHEDULE,
        )
        return await watcher.watch([key])
    contract = service.marketplace_contract()
    call_log.watch_started()
    onchain = OnchainDeliveryWatcher(
        contract,
        service.ledger_api,
        timeout,
        on_phase=on_phase,
        poll_schedule=FAST_POLL_SCHEDULE,
    )
    return await onchain.watch([key], from_block=pending.from_block)
