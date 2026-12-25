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

"""The server's own feed cards, shared by both send surfaces (README, "Pearl feed")."""

import json
import logging
import queue
import threading
import typing as t
from concurrent.futures import Executor, Future
from decimal import Decimal

from mech_client import is_rejected_envelope
from mech_client.domain.delivery.offchain_watcher import FAILED_STATUS

from connect import wallet
from connect.chains import chain_info, explorer_tx_url
from connect.feed import (
    FIELD_VALUE_CHARS,
    Feed,
    FeedEventField,
    TITLE_OFFCHAIN,
    TITLE_SENT,
    mech_key,
    tx_key,
)
from connect.intent import NATIVE
from connect.mech_budget import payment_asset
from connect.mech_types import (
    CHAT_TOOL,
    MechDeliveryFailed,
    MechNotSent,
    MechRefused,
    delivery_failure,
)
from connect.safe import calldata_hex, decode_transfer
from connect.server.receipts import ReceiptStatus, Settled, Unread, poll_settled
from connect.signer import Signer
from connect.signer_errors import (
    ReplayRefused,
    SendUnknown,
    SignerError,
    logged_cause,
)
from connect.wallet import NATIVE_DECIMALS

logger = logging.getLogger("agent")

REVERTED = "The transaction reverted."
NO_ANSWER = "No answer"
FAILED_PREFIX = "Failed: "
NO_REASON = "no reason given"
REJECTED_REASON = "the mech rejected the request"
ANY_AGENT = "Any"  # an off-chain request whose mech no one named
NATIVE_FALLBACK_SYMBOL = "native"  # a chain whose native symbol is not known
TO_LABEL = "To"
AMOUNT_LABEL = "Amount"
TRANSACTION_LABEL = "Transaction"
ANSWER_LABEL = "Answer"
PAID_LABEL = "Paid"
AGENT_LABEL = "Agent"
# an answer or a reason is cut to this: always within the field limit
MAX_CARD_TEXT_CHARS = FIELD_VALUE_CHARS - 20
REPORT_SHAPE: dict[str, type | tuple[type, ...]] = {
    "chain": str,
    "mech": str,
    "request_ids": (list, tuple),
    "payment_info": dict,
    "failed_runs": dict,
    "delivery_results": dict,
    "delivery_urls": dict,
}
# a delivery whose url cannot be read may be a result file: never taken as inline
UNREAD_URL = "unread"
# a token's own symbol() is any string its contract returns
MAX_CARD_SYMBOL_CHARS = 16


def display_amount(amount: Decimal, symbol: str) -> str:
    """Return an amount as a card shows it, e.g. "25.00 USDG" or "0.0005 ETH"."""
    if amount >= 1 or amount == 0:
        return f"{amount:,.2f} {symbol}"
    small = amount.quantize(Decimal("1e-8")).normalize()
    return f"{small:f} {symbol}" if small else f"<0.00000001 {symbol}"


def short_hex(value: str) -> str:
    """Return an address or a transaction hash as a card shows it: "0x1234...abcd"."""
    return f"{value[:6]}...{value[-4:]}"


# receipt waits at once: few, and never on the loop
WATCHERS = 2


P = t.ParamSpec("P")
R = t.TypeVar("R")


class DaemonPool(Executor):
    """A few daemon threads: a receipt wait still running never holds the process at exit."""

    def __init__(self, workers: int) -> None:
        """Start the workers."""
        self._jobs: queue.Queue = queue.Queue()
        self._closed = False
        # one lock over submit and shutdown: no job lands behind the stop sentinels
        self._lock = threading.Lock()
        self._threads = [
            threading.Thread(
                target=self._work, name=f"feed-receipts-{index}", daemon=True
            )
            for index in range(workers)
        ]
        for thread in self._threads:
            thread.start()

    def _work(self) -> None:
        while True:
            job = self._jobs.get()
            if job is None:
                return
            future, fn, args, kwargs = job
            if future.set_running_or_notify_cancel():
                try:
                    future.set_result(fn(*args, **kwargs))
                except Exception as e:  # pylint: disable=broad-exception-caught
                    future.set_exception(e)

    def submit(
        self, fn: t.Callable[P, R], /, *args: P.args, **kwargs: P.kwargs
    ) -> Future[R]:
        """Queue `fn(*args, **kwargs)`; refused once shut down."""
        future: Future[R] = Future()
        with self._lock:
            if self._closed:
                raise RuntimeError("the receipt watcher is closed")
            self._jobs.put((future, fn, args, kwargs))
        return future

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        """Stop as `Executor.shutdown` does."""
        with self._lock:
            self._closed = True
            while cancel_futures:
                try:
                    job = self._jobs.get_nowait()
                except queue.Empty:
                    break
                if job is not None:
                    job[0].cancel()
            for _ in self._threads:
                self._jobs.put(None)
        if wait:
            for thread in self._threads:
                thread.join()


class PlainTransfer(t.NamedTuple):
    """A plain transfer's recipient, token (None: the native coin) and amount."""

    recipient: str
    token: str | None
    amount: int


def plain_transfer(target: str, value: int, data: str) -> PlainTransfer | None:
    """Return the plain transfer a safe call makes, from its bytes alone, or None."""
    if not calldata_hex(data) and value > 0:
        return PlainTransfer(target, None, value)
    transfer = None if value else decode_transfer(data)
    if transfer is None:
        return None
    recipient, amount = transfer
    return PlainTransfer(recipient, target, amount)


class FeedCards:
    """Writes the server's own cards to the feed."""

    def __init__(self, feed: Feed, signer: Signer, watcher: Executor | None = None):
        """Initialize; `watcher` runs the receipt waits of sends nobody waited on."""
        self._feed = feed
        self._signer = signer
        self._watcher = watcher or DaemonPool(WATCHERS)
        self._stop = threading.Event()

    def close(self) -> None:
        """Stop every receipt wait, queued or running: no card beats a late stop."""
        self._stop.set()
        self._watcher.shutdown(wait=False, cancel_futures=True)

    def _fields(self, chain: str, transfer: PlainTransfer) -> list[FeedEventField]:
        """Return a plain transfer's To and Amount, reading a token's own terms."""
        amount = (
            _native_amount(chain, transfer.amount)
            if transfer.token is None
            else self._token_amount(chain, transfer.token, transfer.amount)
        )
        return [
            {"label": TO_LABEL, "value": short_hex(transfer.recipient)},
            {"label": AMOUNT_LABEL, "value": amount},
        ]

    def _token_amount(self, chain: str, token: str, amount: int) -> str:
        unread = f"{amount} base units of {short_hex(token)}"
        try:
            w3 = self._signer.w3(chain)
            decimals = wallet.token_decimals(w3, token, chain)
            shown = " ".join(wallet.token_symbol(w3, token, chain).split())
            if not shown or len(shown) > MAX_CARD_SYMBOL_CHARS:
                return unread
            # inside the try: a token's own decimals() may be absurd
            return display_amount(wallet.scaled(amount, decimals), shown)
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.warning(
                "could not read token %s on %s: %s", token, chain, logged_cause(e)
            )
            return unread

    def track_transfer(  # pylint: disable=too-many-arguments
        self,
        chain: str,
        target: str,
        value: int,
        data: str,
        *,
        action_id: str | None,
        send: t.Callable[[], Settled],
    ) -> Settled:
        """Run `send`; card a plain transfer not under an action, its token read after."""
        transfer = (
            None if action_id is not None else plain_transfer(target, value, data)
        )
        if transfer is None:
            return send()
        try:
            result = send()
        except (SendUnknown, ReplayRefused):
            raise  # may have landed, or already carded: no card rather than a wrong one
        except SignerError as e:
            self._send_failed(self._fields(chain, transfer), str(e))
            raise
        try:
            self._sent(
                chain,
                lambda: self._fields(chain, transfer),
                result["tx_hash"],
                result["status"] if "status" in result else None,
            )
        except RuntimeError:  # closed while the send went out: the send still stands
            logger.warning(
                "transfer %s sent during shutdown; no card", result["tx_hash"]
            )
        return result

    def _sent(
        self,
        chain: str,
        fields: t.Callable[[], list[FeedEventField]],
        tx_hash: str,
        status: ReceiptStatus | None,
    ) -> None:
        """Card a broadcast transfer once it settles; `fields` runs where it is written."""
        if status in ("success", "reverted"):
            self._settled(chain, fields(), tx_hash, status == "success")
            return

        def dropped(watch: Future) -> None:
            if watch.cancelled():
                logger.warning(
                    "transfer %s on %s: watch dropped at shutdown; no card",
                    tx_hash,
                    chain,
                )
                return
            error = watch.exception()
            if error is not None:  # a pool thread: nothing else reports it
                logger.error(
                    "could not card transfer %s on %s: %s",
                    tx_hash,
                    chain,
                    logged_cause(error),
                )

        self._watcher.submit(self._watch, chain, fields, tx_hash).add_done_callback(
            dropped
        )

    def _watch(
        self, chain: str, fields: t.Callable[[], list[FeedEventField]], tx_hash: str
    ) -> None:
        result = poll_settled(self._signer, chain, tx_hash, self._stop)
        if self._stop.is_set():  # closed: no card rather than a late one
            logger.warning(
                "transfer %s on %s: shut down while watched; no card", tx_hash, chain
            )
        elif result is None:
            logger.warning(
                "transfer %s on %s unsettled after the wait; no card", tx_hash, chain
            )
        elif isinstance(result, Unread):
            logger.warning(
                "transfer %s on %s: receipt unreadable through the wait (%s); no card",
                tx_hash,
                chain,
                result,
            )
        else:
            self._settled(chain, fields(), tx_hash, result["status"] == "success")

    def _settled(
        self, chain: str, fields: list[FeedEventField], tx_hash: str, succeeded: bool
    ) -> None:
        link: FeedEventField = {
            "label": TRANSACTION_LABEL,
            "value": short_hex(tx_hash),
        }
        url = explorer_tx_url(chain, tx_hash)
        if url is not None:
            link["url"] = url
        self._feed.note(
            TITLE_SENT,
            [*fields, link],
            key=tx_key(tx_hash),
            failure=None if succeeded else REVERTED,
        )

    def _send_failed(self, fields: list[FeedEventField], reason: str) -> None:
        """Card a transfer refused or failed before it reached the chain."""
        # a revert's reason is the contract's own string, of any length
        self._feed.note(TITLE_SENT, fields, failure=reason[:MAX_CARD_TEXT_CHARS])

    def track_offchain_request(
        self,
        *,
        tool: str,
        chain: str | None,
        mech: str | None,
        request: t.Callable[[], dict],
    ) -> dict:
        """Run a session's mech request; card it, or a failure that surely paid nothing."""
        carded = tool != CHAT_TOOL  # OCB's model turns are not requests the user made
        try:
            report = request()
        except (MechNotSent, MechRefused) as e:
            # any other failure, a signer's included, may have paid: no card
            if carded:
                self._offchain_request_failed(mech, str(e))
            raise
        except MechDeliveryFailed as e:
            if carded:
                self._offchain_request(
                    chain, mech, {**e.payload, "chain": e.chain, "mech": e.mech}
                )
            raise
        if carded:
            self._offchain_request(chain, mech, report)
        return report

    def _offchain_request(
        self, chain: str | None, mech: str | None, report: t.Mapping[str, t.Any]
    ) -> None:
        """Card a session's mech request; a replay carding its late outcome once."""
        report, malformed = _well_formed(report)
        chain = report.get("chain") or chain
        # the mech the server picked and paid, when the session named none
        mech = report.get("mech") or mech
        ids = report.get("request_ids") or []
        outcome = _outcome(report)
        key = mech_key(ids[0], settled=outcome.settled) if ids else None
        fields: list[FeedEventField] = [
            _agent(mech),
            {"label": ANSWER_LABEL, "value": outcome.text},
        ]
        if report.get("replayed"):
            if outcome.settled and key is not None:
                self._feed.note(TITLE_OFFCHAIN, fields, key=key)
            return
        # a charge that cannot be read is unknown, not the 0 of a rejected request
        if outcome.rejected or "payment" not in malformed:
            paid = 0 if outcome.rejected else report.get("payment") or 0
            fields.append(
                {"label": PAID_LABEL, "value": self._paid(chain, report, paid)}
            )
        self._feed.note(TITLE_OFFCHAIN, fields, key=key)

    def _paid(
        self, chain: str | None, report: t.Mapping[str, t.Any], amount: int
    ) -> str:
        """Return `amount` in the request's payment asset."""
        info = report.get("payment_info") or {}
        asset = payment_asset(info.get("type"), chain) if chain else None
        if asset is None or chain is None:
            return f"{amount} base units"
        if asset == NATIVE:
            return _native_amount(chain, amount)
        return self._token_amount(chain, asset, amount)

    def _offchain_request_failed(self, mech: str | None, reason: str) -> None:
        """Card a session's mech request that failed."""
        fields: list[FeedEventField] = [_agent(mech)]
        self._feed.note(TITLE_OFFCHAIN, fields, failure=reason[:MAX_CARD_TEXT_CHARS])


def _agent(mech: str | None) -> FeedEventField:
    """Name the mech, or ANY_AGENT when neither the session nor the report named one."""
    return {"label": AGENT_LABEL, "value": short_hex(mech) if mech else ANY_AGENT}


def _well_formed(
    report: t.Mapping[str, t.Any],
) -> tuple[dict[str, t.Any], list[str]]:
    """Return `report` without its malformed fields, and their names.

    A paid request is carded whatever its report holds.
    """
    malformed = [
        field
        for field, shape in REPORT_SHAPE.items()
        if report.get(field) is not None and not isinstance(report[field], shape)
    ]
    payment = _whole(report.get("payment"))
    if payment is None and report.get("payment") is not None:
        malformed.append("payment")
    if malformed:
        logger.warning(
            "mech report for %s carded without its malformed %s",
            report.get("request_ids"),
            ", ".join(malformed),
        )
    kept = {key: value for key, value in report.items() if key not in malformed}
    kept["payment"] = payment
    if "delivery_urls" in malformed:
        kept["delivery_urls"] = dict.fromkeys(
            kept.get("delivery_results") or {}, UNREAD_URL
        )
    return kept, malformed


def _whole(value: t.Any) -> int | None:
    """Return `value` as an integer, None when it is not a number."""
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


class CardOutcome(t.NamedTuple):
    """What a mech request came to, as its card shows it."""

    text: str  # the Answer field, never blank, within MAX_CARD_TEXT_CHARS
    settled: bool  # False only for "No answer"
    rejected: bool = False  # not charged: Paid shows 0


def _outcome(report: t.Mapping[str, t.Any]) -> CardOutcome:
    """Return what the card says of a report: the answer, the failure or "No answer"."""
    failed = report.get("failed_runs") or {}
    # first: a failed run's report may carry partial text, which is no answer
    if delivery_failure(report, None, None) is not None:
        return _failed_run(failed)
    answer = _answer(report, failed)
    if answer is not None:
        return CardOutcome(_cut(answer), settled=True)
    if report.get("pending_request_ids"):
        return CardOutcome(NO_ANSWER, settled=False)
    if failed:
        return _failed_run(failed)
    return _envelope_outcome(report)


def _failed_run(failed: dict) -> CardOutcome:
    """Return the outcome of the first of a report's failed runs."""
    return _failed(_json_object(next(iter(failed.values()))) or {})


def _failed(run: dict) -> CardOutcome:
    """Return a failed run's outcome, with the mech's own reason when it gave one."""
    reason = _text(run.get("error"))
    if reason is None or reason == FAILED_STATUS:  # mech-client's filler for none
        reason = NO_REASON
    return CardOutcome(_cut(FAILED_PREFIX + reason), settled=True)


def _envelope_outcome(report: t.Mapping[str, t.Any]) -> CardOutcome:
    """Return the failure or rejection an inline envelope reports, else "No answer"."""
    rejected = False
    for _, delivered, url in _deliveries(report):
        envelope = _json_object(delivered) or {}
        if _is_failed_envelope(envelope, url):
            return _failed(envelope)
        rejected = rejected or is_rejected_envelope(envelope, url)
    if rejected:
        return CardOutcome(FAILED_PREFIX + REJECTED_REASON, settled=True, rejected=True)
    return CardOutcome(NO_ANSWER, settled=False)


def _answer(report: t.Mapping[str, t.Any], failed: t.Container[str]) -> str | None:
    """Return the delivered answer, never a `failed` run's, or None."""
    completion = _text(report.get("completion"))
    if completion:
        return completion
    for request_id, delivered, url in _deliveries(report):
        if request_id in failed:
            continue
        text = _result_text(delivered, url=url)
        if text:
            return text
    return None


def _deliveries(
    report: t.Mapping[str, t.Any],
) -> t.Iterator[tuple[str, t.Any, str | None]]:
    """Yield each delivery's request id, content and result file url (None: inline)."""
    urls = report.get("delivery_urls") or {}
    for request_id, delivered in (report.get("delivery_results") or {}).items():
        yield request_id, delivered, urls.get(request_id)


def _result_text(delivered: t.Any, *, url: str | None) -> str | None:
    """Return a delivery's answer text, from `result` or the inline envelope's `response.result`.

    `url` is the result file the delivery was read from, None for an inline one.
    """
    envelope = _json_object(delivered)
    if envelope is None:
        # anything but a JSON object, or no JSON at all, is the answer's text
        envelope = {"result": delivered}
    if is_rejected_envelope(envelope, url) or _is_failed_envelope(envelope, url):
        return None
    response = _json_object(envelope.get("response")) or {}
    return _text(envelope.get("result")) or _text(response.get("result"))


def _is_failed_envelope(envelope: dict, url: str | None) -> bool:
    """Whether the mech failed the run; a result file's own status is its tool's."""
    return url is None and envelope.get("status") == FAILED_STATUS


def _json_object(value: t.Any) -> dict | None:
    """Return `value` as an object, a JSON string decoded once, else None."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return None
    return value if isinstance(value, dict) else None


def _text(value: t.Any) -> str | None:
    return (value.strip() or None) if isinstance(value, str) else None


def _cut(text: str) -> str:
    text = " ".join(text.split())
    return (
        text
        if len(text) <= MAX_CARD_TEXT_CHARS
        else text[: MAX_CARD_TEXT_CHARS - 3] + "..."
    )


def _native_amount(chain: str, wei: int) -> str:
    info = chain_info(chain)
    symbol = info["native_symbol"] if info is not None else NATIVE_FALLBACK_SYMBOL
    return display_amount(wallet.scaled(wei, NATIVE_DECIMALS), symbol)


class Carding(t.NamedTuple):
    """A safe send to card: the feed's cards, and the action it belongs to, if any."""

    cards: FeedCards
    action_id: str | None


def run_send(
    carding: Carding | None,
    send: t.Callable[[], Settled],
    *,
    chain: str,
    target: str,
    value: int,
    data: str,
) -> Settled:
    """Run `send`, carded through `track_transfer` unless there is nothing to card."""
    if carding is None:
        return send()
    return carding.cards.track_transfer(
        chain, target, value, data, action_id=carding.action_id, send=send
    )
