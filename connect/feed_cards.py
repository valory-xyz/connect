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

"""The cards the server writes for a session's actions (README, "Pearl feed").

Sent funds, for a plain native or ERC-20 transfer the Agent Safe makes outside
a skill's trade, and Off-chain request, for a session's mech request. Shared
by the MCP tools and the HTTP send routes, so both surfaces write one card
the same way.
"""

import json
import logging
import typing as t
from concurrent.futures import Executor, ThreadPoolExecutor
from decimal import Decimal

from hexbytes import HexBytes
from web3 import Web3

from connect import wallet
from connect.chains import chain_info, explorer_tx_url
from connect.feed import Feed, FeedEventField, TITLE_OFFCHAIN, TITLE_SENT
from connect.safe import calldata_hex
from connect.signer import Signer
from connect.signer_errors import SendUnknown, SignerError, cause_of

logger = logging.getLogger("agent")

TRANSFER_SELECTOR = "a9059cbb"
# selector + recipient + amount
TRANSFER_CALLDATA_CHARS = 8 + 64 + 64
REVERTED = "The transaction reverted."
NO_ANSWER = "No answer"
MAX_ANSWER_CHARS = 280
RECEIPT_WAIT_SECONDS = 300
# mech-client's payment labels, as the asset a request was paid in
PAYMENT_ASSETS: dict[str, tuple[str | None, int]] = {
    "native": (None, 18),
    "native_nvm": (None, 18),
    "olas": ("OLAS", 18),
    "usdc": ("USDC", 6),
    "usdc_nvm": ("USDC", 6),
}
# receipt waits for sends the caller did not wait on: few at once, never the loop
_WATCHER = ThreadPoolExecutor(max_workers=2, thread_name_prefix="feed-receipts")


def display_amount(amount: Decimal, symbol: str) -> str:
    """Return an amount as a card shows it, e.g. "25.00 USDG" or "0.0005 ETH"."""
    if amount >= 1 or amount == 0:
        return f"{amount:,.2f} {symbol}"
    small = amount.quantize(Decimal("1e-8")).normalize()
    return f"{small:f} {symbol}" if small else f"<0.00000001 {symbol}"


def short_address(address: str) -> str:
    """Return an address as a card shows it, e.g. "0x1234...abcd"."""
    return f"{address[:6]}...{address[-4:]}"


class FeedCards:
    """Writes the server's own cards to the feed."""

    def __init__(self, feed: Feed, signer: Signer, watcher: Executor = _WATCHER):
        """Initialize; `watcher` runs the receipt waits of sends nobody waited on."""
        self._feed = feed
        self._signer = signer
        self._watcher = watcher

    def transfer_fields(
        self, chain: str, target: str, value: int, data: str
    ) -> list[FeedEventField] | None:
        """Return a plain transfer's To and Amount, or None for any other call."""
        calldata = calldata_hex(data)
        if not calldata and value > 0:
            info = chain_info(chain)
            symbol = info["native_symbol"] if info is not None else "native"
            return _transfer(target, display_amount(Decimal(value).scaleb(-18), symbol))
        if (
            value
            or len(calldata) != TRANSFER_CALLDATA_CHARS
            or not calldata.startswith(TRANSFER_SELECTOR)
        ):
            return None
        recipient = Web3.to_checksum_address("0x" + calldata[8 + 24 : 8 + 64])
        amount = int(calldata[8 + 64 :], 16)
        return _transfer(recipient, self._token_amount(chain, target, amount))

    def _token_amount(self, chain: str, token: str, amount: int) -> str:
        try:
            w3 = self._signer.w3(chain)
            decimals = wallet.token_decimals(w3, token, chain)
            symbol = wallet.token_symbol(w3, token, chain)
        except Exception:  # pylint: disable=broad-exception-caught
            logger.warning("could not read token %s on %s", token, chain, exc_info=True)
            return f"{amount} base units of {short_address(token)}"
        return display_amount(Decimal(amount).scaleb(-decimals), symbol)

    def track_transfer(  # pylint: disable=too-many-arguments
        self,
        chain: str,
        target: str,
        value: int,
        data: str,
        *,
        action_id: str | None,
        send: t.Callable[[], dict],
    ) -> dict:
        """Run `send` (the safe's call, settled); card it if it is a plain transfer.

        A transfer under a skill's `action_id` is part of that action's own
        card, so it gets none here. A send the signer refused or failed is a
        failed card; one that may have landed (`SendUnknown`) gets no card,
        since neither outcome can be shown as fact.
        """
        fields = None if action_id else self.transfer_fields(chain, target, value, data)
        if fields is None:
            return send()
        try:
            result = send()
        except SendUnknown:
            raise
        except SignerError as e:
            self.send_failed(fields, str(e))
            raise
        self.sent(chain, fields, result["tx_hash"], result.get("status"))
        return result

    def sent(
        self,
        chain: str,
        fields: list[FeedEventField],
        tx_hash: str,
        status: str | None,
    ) -> None:
        """Card a broadcast transfer once it settles: mined, reverted, or watched."""
        if status in ("mined", "reverted"):
            self._settled(chain, fields, tx_hash, status == "mined")
            return
        self._watcher.submit(self._watch, chain, fields, tx_hash)

    def _watch(self, chain: str, fields: list[FeedEventField], tx_hash: str) -> None:
        try:
            receipt = self._signer.w3(chain).eth.wait_for_transaction_receipt(
                HexBytes(tx_hash), timeout=RECEIPT_WAIT_SECONDS
            )
        except Exception as e:  # pylint: disable=broad-exception-caught
            # unknown is not failed: no card rather than a wrong one
            logger.warning(
                "no receipt for transfer %s; no card written: %s", tx_hash, cause_of(e)
            )
            return
        try:
            self._settled(chain, fields, tx_hash, receipt["status"] == 1)
        except Exception:  # pylint: disable=broad-exception-caught
            # a pool thread: nothing else would ever report this
            logger.exception("could not card transfer %s", tx_hash)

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
            key=f"tx:{tx_hash.lower()}",
            failed=not mined,
            reason=None if mined else REVERTED,
        )

    def send_failed(self, fields: list[FeedEventField], reason: str) -> None:
        """Card a transfer refused or failed before it reached the chain."""
        self._feed.note(TITLE_SENT, fields, failed=True, reason=reason)

    def offchain_request(
        self, chain: str | None, mech: str | None, report: t.Mapping[str, t.Any]
    ) -> None:
        """Card a session's mech request from the report it was answered with."""
        self._feed.note(TITLE_OFFCHAIN, _request_fields(chain, mech, report))

    def offchain_request_failed(self, mech: str | None, reason: str) -> None:
        """Card a session's mech request that failed."""
        fields: list[FeedEventField] = [
            {"label": "Agent", "value": short_address(mech) if mech else "Any"}
        ]
        self._feed.note(
            TITLE_OFFCHAIN, fields, failed=True, reason=reason[:MAX_ANSWER_CHARS]
        )


def _transfer(to: str, amount: str) -> list[FeedEventField]:
    return [
        {"label": "To", "value": short_address(to)},
        {"label": "Amount", "value": amount},
    ]


def _request_fields(
    chain: str | None, mech: str | None, report: t.Mapping[str, t.Any]
) -> list[FeedEventField]:
    return [
        {"label": "Agent", "value": short_address(mech) if mech else "Any"},
        {"label": "Answer", "value": _answer(report)},
        {"label": "Paid", "value": _paid(chain, report)},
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
            return delivered.strip() or None
        delivered = decoded
    if isinstance(delivered, dict):
        result = delivered.get("result")
        return result.strip() or None if isinstance(result, str) else None
    return None


def _cut(text: str) -> str:
    text = " ".join(text.split())
    return (
        text if len(text) <= MAX_ANSWER_CHARS else text[: MAX_ANSWER_CHARS - 3] + "..."
    )


def _paid(chain: str | None, report: t.Mapping[str, t.Any]) -> str:
    """Return what the request was charged, in its payment asset."""
    amount = int(report.get("payment") or 0)
    info = report.get("payment_info")
    label = info.get("type") if isinstance(info, dict) else None
    asset = PAYMENT_ASSETS.get(label) if isinstance(label, str) else None
    if asset is None:
        return f"{amount} base units"
    symbol, decimals = asset
    if symbol is None:
        native = chain_info(chain) if chain else None
        symbol = native["native_symbol"] if native is not None else "native"
    return display_amount(Decimal(amount).scaleb(-decimals), symbol)
