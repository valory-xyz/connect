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

from connect import wallet
from connect.chains import chain_info, explorer_tx_url
from connect.feed import Feed, FeedEventField, TITLE_OFFCHAIN, TITLE_SENT, tx_key
from connect.mech_budget import payment_asset
from connect.mech_types import CHAT_TOOL, MechNotSent, MechRefused
from connect.safe import calldata_hex, decode_transfer
from connect.server.receipts import ReceiptStatus, Settled, poll_settled
from connect.signer import Signer
from connect.signer_errors import (
    ReplayRefused,
    SendUnknown,
    SignerError,
    cause_of,
    logged_cause,
)
from connect.wallet import NATIVE_DECIMALS

logger = logging.getLogger("agent")

REVERTED = "The transaction reverted."
NO_ANSWER = "No answer"
MAX_CARD_TEXT_CHARS = 280
# a token's own symbol() is any string its contract returns
MAX_CARD_SYMBOL_CHARS = 16


def display_amount(amount: Decimal, symbol: str) -> str:
    """Return an amount as a card shows it, e.g. "25.00 USDG" or "0.0005 ETH"."""
    if amount >= 1 or amount == 0:
        return f"{amount:,.2f} {symbol}"
    small = amount.quantize(Decimal("1e-8")).normalize()
    return f"{small:f} {symbol}" if small else f"<0.00000001 {symbol}"


def short_address(address: str) -> str:
    """Return an address as a card shows it, e.g. "0x1234...abcd"."""
    return f"{address[:6]}...{address[-4:]}"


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
        return _transfer(transfer.recipient, amount)

    def _token_amount(self, chain: str, token: str, amount: int) -> str:
        try:
            w3 = self._signer.w3(chain)
            decimals = wallet.token_decimals(w3, token, chain)
            symbol = wallet.token_symbol(w3, token, chain)
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.warning(
                "could not read token %s on %s: %s", token, chain, cause_of(e)
            )
            return f"{amount} base units of {short_address(token)}"
        shown = " ".join(symbol.split())
        if not shown or len(shown) > MAX_CARD_SYMBOL_CHARS:
            return f"{amount} base units of {short_address(token)}"
        return display_amount(wallet.scaled(amount, decimals), shown)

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
        """Run `send`, the safe's settled call; card a plain transfer not under an action.

        The token's decimals and symbol are read only after the send: a slow
        token delays its card, never the signed send.
        """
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
            self.send_failed(self._fields(chain, transfer), str(e))
            raise
        try:
            self.sent(
                chain,
                lambda: self._fields(chain, transfer),
                result["tx_hash"],
                result.get("status"),
            )
        except RuntimeError:  # closed while the send went out: the send still stands
            logger.warning(
                "transfer %s sent during shutdown; no card", result["tx_hash"]
            )
        return result

    def sent(
        self,
        chain: str,
        fields: t.Callable[[], list[FeedEventField]],
        tx_hash: str,
        status: ReceiptStatus | None,
    ) -> None:
        """Card a broadcast transfer once it settles: mined, reverted, or watched.

        `fields` runs where the card is written: on the watcher for a send
        nobody waited on, so its token reads never hold the caller.
        """
        if status in ("mined", "reverted"):
            self._settled(chain, fields(), tx_hash, status == "mined")
            return

        def dropped(watch: Future) -> None:
            if watch.cancelled():
                logger.warning(
                    "transfer %s on %s: watch dropped at shutdown; no card",
                    tx_hash,
                    chain,
                )
            elif watch.exception() is not None:  # escaped the watch's own handler
                logger.error(
                    "could not card transfer %s on %s: %s",
                    tx_hash,
                    chain,
                    logged_cause(t.cast(BaseException, watch.exception())),
                )

        self._watcher.submit(self._watch, chain, fields, tx_hash).add_done_callback(
            dropped
        )

    def _watch(
        self, chain: str, fields: t.Callable[[], list[FeedEventField]], tx_hash: str
    ) -> None:
        try:
            result = poll_settled(self._signer, chain, tx_hash, self._stop)
            if self._stop.is_set():  # closed: no card rather than a late one
                logger.warning(
                    "transfer %s on %s: shut down while watched; no card",
                    tx_hash,
                    chain,
                )
            elif result is None:
                logger.warning(
                    "transfer %s on %s unsettled after the wait; no card",
                    tx_hash,
                    chain,
                )
            else:
                self._settled(chain, fields(), tx_hash, result["status"] == "mined")
        except Exception as e:  # pylint: disable=broad-exception-caught
            # a pool thread: nothing else would ever report this
            logger.error(
                "could not card transfer %s on %s: %s", tx_hash, chain, logged_cause(e)
            )

    def _settled(
        self, chain: str, fields: list[FeedEventField], tx_hash: str, mined: bool
    ) -> None:
        link: FeedEventField = {"label": "Transaction", "value": short_address(tx_hash)}
        url = explorer_tx_url(chain, tx_hash)
        if url is not None:
            link["url"] = url
        self._feed.note(
            TITLE_SENT,
            [*fields, link],
            key=tx_key(tx_hash),
            failure=None if mined else REVERTED,
        )

    def send_failed(self, fields: list[FeedEventField], reason: str) -> None:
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
        except (MechNotSent, MechRefused, SignerError) as e:
            # a signer's replay refusal is a retry of a request already carded
            if carded and not isinstance(e, ReplayRefused):
                self.offchain_request_failed(mech, str(e))
            raise
        if carded:
            # the mech the server picked and paid, when the session named none
            self.offchain_request(
                report.get("chain") or chain, report.get("mech") or mech, report
            )
        return report

    def offchain_request(
        self, chain: str | None, mech: str | None, report: t.Mapping[str, t.Any]
    ) -> None:
        """Card a session's mech request from the report it was answered with.

        Keyed by its request id: a replay that collects an answer its first
        card lacked writes that answer once, without the payment again.
        """
        ids = report.get("request_ids") or []
        key = f"mech:{ids[0]}" if ids else None
        answer = _answer(report)
        fields: list[FeedEventField] = [
            _agent(mech),
            {"label": "Answer", "value": answer},
        ]
        if report.get("replayed"):
            if answer != NO_ANSWER and key is not None:
                self._feed.note(TITLE_OFFCHAIN, fields, key=key)
            return
        fields.append({"label": "Paid", "value": self._paid(chain, report)})
        if key is not None and answer == NO_ANSWER:
            key += ":unanswered"  # the answer's own card is still to come
        self._feed.note(TITLE_OFFCHAIN, fields, key=key)

    def _paid(self, chain: str | None, report: t.Mapping[str, t.Any]) -> str:
        """Return what the request was charged, in its payment asset."""
        amount = int(report.get("payment") or 0)
        info = report.get("payment_info")
        asset = (
            payment_asset(info.get("type"), chain)
            if isinstance(info, dict) and chain
            else None
        )
        if asset is None or chain is None:
            return f"{amount} base units"
        if asset == "native":
            return _native_amount(chain, amount)
        return self._token_amount(chain, asset, amount)

    def offchain_request_failed(self, mech: str | None, reason: str) -> None:
        """Card a session's mech request that failed."""
        fields: list[FeedEventField] = [_agent(mech)]
        self._feed.note(TITLE_OFFCHAIN, fields, failure=reason[:MAX_CARD_TEXT_CHARS])


def _agent(mech: str | None) -> FeedEventField:
    """Name the mech; "Any" only when a failure left none resolved."""
    return {"label": "Agent", "value": short_address(mech) if mech else "Any"}


def _transfer(to: str, amount: str) -> list[FeedEventField]:
    return [
        {"label": "To", "value": short_address(to)},
        {"label": "Amount", "value": amount},
    ]


def _answer(report: t.Mapping[str, t.Any]) -> str:
    """Return the delivered answer, cut to fit a card, or "No answer"."""
    completion = report.get("completion")
    if isinstance(completion, str) and completion.strip():
        return _cut(completion)
    for delivered in (report.get("delivery_results") or {}).values():
        text = _result_text(delivered)
        if text:
            return _cut(text)
    return NO_ANSWER


def _result_text(delivered: t.Any) -> str | None:
    if isinstance(delivered, str):
        try:
            decoded = json.loads(delivered)
        except (ValueError, RecursionError):
            decoded = delivered
        # a JSON scalar, or no JSON at all, is the answer's text
        delivered = decoded if isinstance(decoded, dict) else {"result": delivered}
    result = delivered.get("result") if isinstance(delivered, dict) else None
    return result.strip() or None if isinstance(result, str) else None


def _cut(text: str) -> str:
    text = " ".join(text.split())
    return (
        text
        if len(text) <= MAX_CARD_TEXT_CHARS
        else text[: MAX_CARD_TEXT_CHARS - 3] + "..."
    )


def _native_amount(chain: str | None, wei: int) -> str:
    return display_amount(wallet.scaled(wei, NATIVE_DECIMALS), _native_symbol(chain))


def _native_symbol(chain: str | None) -> str:
    info = chain_info(chain) if chain else None
    return info["native_symbol"] if info is not None else "native"
