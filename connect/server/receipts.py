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
import typing as t

from hexbytes import HexBytes
from web3 import Web3
from web3.exceptions import TimeExhausted, TransactionNotFound

from connect.input_errors import is_tx_hash
from connect.signer import Signer

RECEIPT_POLL_SECONDS = 2
MAX_RECEIPT_TIMEOUT = 300
RECEIPT_ERROR = (
    "the transaction was sent, but its receipt could not be read (the cause is "
    "in Connect's log); check it with transaction_status: not_found does not "
    "prove it was not sent, so resend only under the same request_id"
)

# how a transaction settled, as the send tools and transaction_status say it
SettlementStatus = t.Literal["success", "reverted", "pending", "not_found"]

logger = logging.getLogger("agent")


def settled(
    signer: Signer,
    chain: str,
    tx_hash: str,
    wait_for_receipt: bool,
    timeout: int,
) -> dict:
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


def wait_mined(w3: Web3, tx_hash: str) -> None:
    """Wait for the server's own transaction to be mined; raise unless it succeeded."""
    receipt = w3.eth.wait_for_transaction_receipt(
        HexBytes(tx_hash),
        timeout=MAX_RECEIPT_TIMEOUT,
        poll_latency=RECEIPT_POLL_SECONDS,
    )
    if receipt["status"] != 1:
        raise RuntimeError("the transaction reverted")


def mined_result(tx_hash: str, receipt: t.Mapping[str, t.Any]) -> dict:
    """Return a settled receipt with `success`/`reverted` and its block lifted up.

    Every tool that hands back a mined receipt goes through here, so a caller
    reads one field to tell success from a revert — the 0/1 is never left buried
    in the receipt for one tool while another surfaces it.
    """
    info = _receipt_to_dict(receipt)
    return {
        **_status(tx_hash, "success" if info["status"] == 1 else "reverted"),
        "block": info["block_number"],
        "receipt": info,
    }


def settlement(w3: Web3, tx_hash: str) -> dict:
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


def pending(tx_hash: str) -> dict:
    """Return the answer for a transaction sent but not yet mined."""
    return _status(tx_hash, "pending")


def not_found(tx_hash: str) -> dict:
    """Return the answer for a hash the chain does not know, or a malformed one."""
    return _status(tx_hash, "not_found")


def _status(tx_hash: str, status: SettlementStatus) -> dict:
    return {"tx_hash": tx_hash, "status": status}


def _receipt_to_dict(receipt: t.Mapping[str, t.Any]) -> dict:
    return {
        "status": receipt["status"],
        "block_number": receipt["blockNumber"],
        "gas_used": receipt["gasUsed"],
        "logs": len(receipt["logs"]),
    }
