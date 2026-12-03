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

"""How a sent transaction settled: the receipt wait both send surfaces share.

The MCP send tools and the HTTP send routes are sibling adapters over the
signer; neither imports the other, so what they both answer lives here.
"""

import logging
import threading
import time
import typing as t

from hexbytes import HexBytes
from typing_extensions import NotRequired, TypedDict
from web3 import Web3
from web3.exceptions import TimeExhausted, TransactionNotFound

from connect.signer import Signer
from connect.signer_errors import cause_of, logged_cause

RECEIPT_POLL_SECONDS = 2
MAX_RECEIPT_TIMEOUT = 300
RECEIPT_ERROR = (
    "the transaction was sent, but its receipt could not be read (the cause is "
    "in Connect's log); check it with transaction_status before resending"
)

logger = logging.getLogger("agent")

ReceiptStatus = t.Literal["mined", "reverted", "pending"]


@t.final  # so mypy narrows a Settled on its keys
class Unwaited(TypedDict):
    """A sent transaction whose receipt the caller did not wait for."""

    tx_hash: str


@t.final
class Pending(TypedDict):
    """Not mined yet; `receipt_error` when its receipt could not be read."""

    tx_hash: str
    status: t.Literal["pending"]
    receipt_error: NotRequired[str]


@t.final
class Receipted(TypedDict):
    """Mined, or reverted, with its receipt."""

    tx_hash: str
    status: t.Literal["mined", "reverted"]
    receipt: dict


# a sent transaction's hash and how it settled
Settled = Unwaited | Pending | Receipted


class Unread(str):
    """The wait's last receipt read failed: its failure, as cause_of words it."""


def read_settlement(signer: Signer, chain: str, tx_hash: str) -> Pending | Receipted:
    """Read a transaction's receipt once: pending until it is mined; a read error raises."""
    try:
        receipt = signer.w3(chain).eth.get_transaction_receipt(HexBytes(tx_hash))
    except TransactionNotFound:
        return {"tx_hash": tx_hash, "status": "pending"}
    info = _receipt_to_dict(receipt)
    return {"tx_hash": tx_hash, "status": _status_of(info), "receipt": info}


def settled(
    signer: Signer,
    chain: str,
    tx_hash: str,
    wait_for_receipt: bool,
    timeout: int,
) -> Settled:
    """Return the hash, and how it settled if the caller waited.

    When the caller waits, a top-level `status` says which of pending / mined /
    reverted it is, so a reverted execTransaction is not read as success from a
    receipt whose 0/1 is buried a level down. And once the transaction is
    broadcast the hash is never dropped: a post-send RPC error is reported as
    still-pending, not as a failure that would invite a double-spending resend.
    """
    if not wait_for_receipt:
        return {"tx_hash": tx_hash}
    try:
        receipt = signer.w3(chain).eth.wait_for_transaction_receipt(
            HexBytes(tx_hash),
            timeout=min(timeout, MAX_RECEIPT_TIMEOUT),
            poll_latency=RECEIPT_POLL_SECONDS,
        )
        # inside the try on purpose: reading the receipt must not drop the hash
        # either, so a malformed one is reported pending, not raised
        return mined_result(tx_hash, receipt)
    except TimeExhausted:
        return {"tx_hash": tx_hash, "status": "pending"}
    except Exception:  # pylint: disable=broad-exception-caught
        # the send already happened; a receipt-read hiccup must not lose the
        # hash. Its text is the RPC library's (an RPC URL may carry a key), so
        # it goes to the log, and the caller gets Connect's own words.
        logger.warning("could not read the receipt of %s", tx_hash, exc_info=True)
        return {"tx_hash": tx_hash, "status": "pending", "receipt_error": RECEIPT_ERROR}


def poll_settled(
    signer: Signer, chain: str, tx_hash: str, stop: threading.Event
) -> Receipted | Unread | None:
    """Return the settled receipt; at the deadline or `stop`, Unread if its last read failed."""
    deadline = time.monotonic() + MAX_RECEIPT_TIMEOUT
    failure: Exception | None = None
    while not stop.is_set() and time.monotonic() < deadline:
        try:
            result = read_settlement(signer, chain, tx_hash)
        except Exception as e:  # pylint: disable=broad-exception-caught
            if failure is None:
                # frames too: a bug in Connect's own read must be locatable
                logger.warning(
                    "receipt read of %s on %s failed: %s",
                    tx_hash,
                    chain,
                    logged_cause(e),
                )
            failure = e
        else:
            if result["status"] != "pending":
                return result
            failure = None
        stop.wait(RECEIPT_POLL_SECONDS)
    return None if failure is None else Unread(cause_of(failure))


def wait_mined(w3: Web3, tx_hash: str) -> None:
    """Wait for the server's own transaction to be mined; raise unless it succeeded."""
    receipt = w3.eth.wait_for_transaction_receipt(
        HexBytes(tx_hash),
        timeout=MAX_RECEIPT_TIMEOUT,
        poll_latency=RECEIPT_POLL_SECONDS,
    )
    if receipt["status"] != 1:
        raise RuntimeError("the transaction reverted")


def mined_result(tx_hash: str, receipt: t.Mapping[str, t.Any]) -> Receipted:
    """Return a settled receipt with `mined`/`reverted` lifted to a top-level status."""
    info = _receipt_to_dict(receipt)
    return {"tx_hash": tx_hash, "status": _status_of(info), "receipt": info}


def _status_of(info: dict) -> t.Literal["mined", "reverted"]:
    return "mined" if info["status"] == 1 else "reverted"


def _receipt_to_dict(receipt: t.Mapping[str, t.Any]) -> dict:
    return {
        "status": receipt["status"],
        "block_number": receipt["blockNumber"],
        "gas_used": receipt["gasUsed"],
        "logs": len(receipt["logs"]),
    }
