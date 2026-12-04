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
from web3.exceptions import ContractLogicError, TimeExhausted, TransactionNotFound
from web3.types import TxParams

from connect.input_errors import is_tx_hash
from connect.signer import Signer, SignerError
from connect.signer_errors import cause_of, logged_cause
from connect.texts import MINED_REVERT, REVERT_REASON_UNKNOWN

RECEIPT_POLL_SECONDS = 2
MAX_RECEIPT_TIMEOUT = 300
# how long an MCP send waits for its receipt before answering `pending`
SEND_WAIT_SECONDS = 60
RECEIPT_ERROR = (
    "the transaction was sent, but its receipt could not be read (the cause is "
    "in Connect's log); check it with transaction_status: not_found does not "
    "prove it was not sent, so resend only under the same request_id"
)

# how a transaction settled, as the send tools and transaction_status say it
SettlementStatus = t.Literal["success", "reverted", "pending", "not_found"]

logger = logging.getLogger("agent")

ReceiptStatus = t.Literal["success", "reverted", "pending"]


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
    """Mined, as `success` or `reverted`, with its block and receipt."""

    tx_hash: str
    status: t.Literal["success", "reverted"]
    block: int
    receipt: dict


@t.final
class NotFound(TypedDict):
    """A hash the chain does not know, or a malformed one."""

    tx_hash: str
    status: t.Literal["not_found"]


# a sent transaction's hash and how it settled
Settled = Unwaited | Pending | Receipted


@t.final
class SendAnswer(TypedDict):
    """What an MCP send answers (B8): mined, or still pending past the wait."""

    tx_hash: str
    status: t.Literal["success", "pending"]
    request_id: str | None
    receipt_error: NotRequired[str]


class Unread(str):
    """The wait's last receipt read failed: its failure, as cause_of words it."""


def read_settlement(signer: Signer, chain: str, tx_hash: str) -> Pending | Receipted:
    """Read a transaction's receipt once: pending until it is mined; a read error raises."""
    try:
        receipt = signer.w3(chain).eth.get_transaction_receipt(HexBytes(tx_hash))
    except TransactionNotFound:
        return {"tx_hash": tx_hash, "status": "pending"}
    return mined_result(tx_hash, receipt)


def settled(
    signer: Signer,
    chain: str,
    tx_hash: str,
    wait_for_receipt: bool,
    timeout: int,
) -> Settled:
    """Return the hash, and how it settled if the caller waited.

    When the caller waits, a top-level `status` says which of pending / success /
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
        return pending(tx_hash)
    except Exception:  # pylint: disable=broad-exception-caught
        # the send already happened; a receipt-read hiccup must not lose the
        # hash. Its text is the RPC library's (an RPC URL may carry a key), so
        # it goes to the log, and the caller gets Connect's own words.
        logger.warning("could not read the receipt of %s", tx_hash, exc_info=True)
        return {**pending(tx_hash), "receipt_error": RECEIPT_ERROR}


def send_answer(
    w3: Web3, sent: Settled, request_id: str | None, call: TxParams
) -> SendAnswer:
    """Answer a waited send as the reference does; raise on a mined revert.

    `call` is the call the sender made, replayed at the block before the
    revert's to read its reason. A send still pending past the wait answers
    `pending`, Connect's own third status, so its hash is never lost.

    :raises SignerError: `texts.MINED_REVERT`, for a mined revert.
    """
    if "receipt" in sent:
        if sent["status"] == "reverted":
            reason = revert_reason(w3, call, sent["block"])
            raise SignerError(MINED_REVERT(sent["tx_hash"], reason))
        return {
            "tx_hash": sent["tx_hash"],
            "status": "success",
            "request_id": request_id,
        }
    answer: SendAnswer = {
        "tx_hash": sent["tx_hash"],
        "status": "pending",
        "request_id": request_id,
    }
    if "receipt_error" in sent:
        answer["receipt_error"] = sent["receipt_error"]
    return answer


def revert_reason(w3: Web3, call: TxParams, block: int) -> str:
    """Replay `call` on the state it met in `block`; its revert reason, else a fixed one.

    One replay per revert, on the parent block's state: the transactions mined
    before it in its own block are not replayed, so the reason is not always
    exact, and a replay that does not revert, or fails, gives the fixed text.
    """
    try:
        w3.eth.call(call, block_identifier=max(block - 1, 0))
    except ContractLogicError as e:
        return e.message or REVERT_REASON_UNKNOWN
    except Exception as e:  # pylint: disable=broad-exception-caught
        logger.warning("could not replay a reverted call: %s", logged_cause(e))
    return REVERT_REASON_UNKNOWN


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
    """Return a settled receipt with `success`/`reverted` and its block lifted up."""
    info = _receipt_to_dict(receipt)
    return {
        "tx_hash": tx_hash,
        "status": _status_of(info),
        "block": info["block_number"],
        "receipt": info,
    }


def _status_of(info: dict) -> t.Literal["success", "reverted"]:
    return "success" if info["status"] == 1 else "reverted"


def settlement(w3: Web3, tx_hash: str) -> Pending | Receipted | NotFound:
    """Return how a hash settled: mined, held unmined (`pending`) or unknown.

    A malformed hash can never resolve, so it is simply `not_found`.
    """
    if not is_tx_hash(tx_hash):
        return not_found(tx_hash)
    try:
        receipt = w3.eth.get_transaction_receipt(HexBytes(tx_hash))
    except TransactionNotFound:
        try:
            w3.eth.get_transaction(HexBytes(tx_hash))
        except TransactionNotFound:
            return not_found(tx_hash)
        return pending(tx_hash)
    return mined_result(tx_hash, receipt)


def pending(tx_hash: str) -> Pending:
    """Return the answer for a transaction sent but not yet mined."""
    return {"tx_hash": tx_hash, "status": "pending"}


def not_found(tx_hash: str) -> NotFound:
    """Return the answer for a hash the chain does not know, or a malformed one."""
    return {"tx_hash": tx_hash, "status": "not_found"}


def _receipt_to_dict(receipt: t.Mapping[str, t.Any]) -> dict:
    return {
        "status": receipt["status"],
        "block_number": receipt["blockNumber"],
        "gas_used": receipt["gasUsed"],
        "logs": len(receipt["logs"]),
    }
