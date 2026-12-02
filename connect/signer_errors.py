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

"""The failures a send reports, in Connect's own words.

Split out of connect/signer.py for pylint's line limit; `from connect.signer
import SignerError` still resolves.
"""

import logging
import re
import traceback
import typing as t

from mech_client.utils.redaction import redacted_cause
from hexbytes import HexBytes
from web3 import Web3
from web3.exceptions import ContractLogicError, TransactionNotFound, Web3RPCError

logger = logging.getLogger("agent")

# how many links of a failure's cause chain `cause_of` describes
MAX_CAUSES = 5


class SignerError(Exception):
    """Signing or broadcast failure."""


class ReplayRefused(SignerError):
    """A request id refused before anything was signed: in flight, reused or lost."""


class TopUpBudgetSpent(SignerError):
    """A mech top-up refused because its caller's budget cannot carry it."""


class SendUnknown(SignerError):
    """A broadcast that may have landed, as `tx_hash` (see SEND_UNKNOWN).

    The hash is the signed bytes', known before the broadcast, so the request
    id it was sent under keeps it (`held`): a retry raises this again rather
    than signing a second transaction at the next nonce.
    """

    def __init__(self, tx_hash: str, held: bool) -> None:
        """Initialize."""
        super().__init__(tx_hash, held)
        self.tx_hash = tx_hash
        self.held = held

    def __str__(self) -> str:
        """Return the error a caller reads."""
        return _send_unknown_words(self.tx_hash, held=self.held)


# What a caller is told of a failure that is not one of Connect's refusals:
# Connect's own words, never the library's, which may name the RPC URL and its
# key (urllib3 writes "with url: /v2/<key>"); the cause goes to the log.
SEND_FAILED = (
    "send failed: the RPC could not take the transaction (the cause is in "
    "Connect's log)"
)
# the broadcast failed with no answer, or one saying the transaction is
# already pooled or mined (a re-broadcast's): it may have landed
SEND_UNKNOWN = "send failed while broadcasting: the transaction may have been sent"


def _send_unknown_words(tx_hash: str, *, held: bool) -> str:
    """Return SEND_UNKNOWN for `tx_hash`; only a `held` request id promises a replay."""
    said = f"{SEND_UNKNOWN} as {tx_hash} (the cause is in Connect's log); "
    if held:
        return said + (
            "its request_id stays held with that hash, so a retry under it "
            "sends nothing and answers this again; read the hash's receipt "
            "(transaction_status) before sending under a new id"
        )
    return said + (
        "read the hash's receipt (transaction_status) or the account's nonce "
        "before sending again"
    )


# an RPC's answer to a transaction it already holds or has mined
_ALREADY_KNOWN = re.compile(r"already known", re.IGNORECASE)
# also a stale nonce counter's answer, for a transaction that never went out
_NONCE_TOO_LOW = re.compile(r"nonce too low", re.IGNORECASE)


def cause_chain(error: BaseException) -> list[BaseException]:
    """Return `error` and what caused it, link by link, at most MAX_CAUSES."""
    links: list[BaseException] = []
    link: BaseException | None = error
    while (
        link is not None
        and all(link is not seen for seen in links)
        and len(links) < MAX_CAUSES
    ):
        links.append(link)
        link = link.__cause__ or link.__context__
    return links


def cause_of(error: BaseException) -> str:
    """Describe a failure and what caused it, as the log and audit trail keep it.

    Each link is mech-client's `redacted_cause`: its class and its text with
    every URL cut to scheme and host, so no URL path or query, where an RPC
    key rides, is kept.
    """
    return " <- ".join(redacted_cause(link) for link in cause_chain(error))


def logged_cause(error: BaseException) -> str:
    """Return `cause_of(error)`, then where each of its links was raised, for log.txt.

    The frames name file, line and function, never an exception's text, so a
    bug in Connect's own code is located without keeping a library's words.
    """
    frames = [
        f"{type(link).__name__} raised at:\n"
        + "".join(traceback.format_tb(link.__traceback__))
        for link in cause_chain(error)
    ]
    return "\n".join([cause_of(error), *frames]).rstrip("\n")


def cause_matches(error: BaseException, pattern: re.Pattern[str]) -> bool:
    """Whether any link of `error`'s cause chain matches `pattern`."""
    # str() of a node's error carries its JSON-RPC dict, message included
    return any(pattern.search(str(link)) for link in cause_chain(error))


def node_knows(w3: Web3, tx_hash: HexBytes) -> bool:
    """Whether the node holds `tx_hash`; a failed lookup cannot say it does not."""
    try:
        w3.eth.get_transaction(tx_hash)
    except TransactionNotFound:
        return False
    except Exception as e:  # pylint: disable=broad-exception-caught
        logger.warning(
            "could not look up %s after 'nonce too low'; treating it as possibly "
            "sent: %s",
            tx_hash.to_0x_hex(),
            cause_of(e),
        )
        return True
    return True


def send_failure(error: Exception, *, knows_hash: t.Callable[[], bool] | None) -> str:
    """Return what a caller is told of a failed send.

    A revert in gas estimation is the contract's own answer, so its reason
    stays (the shipped client reads it as reverted before signing). A
    broadcast that failed without the RPC's answer (a timeout, a dropped
    connection), or with one saying it already holds the transaction, is
    SEND_UNKNOWN, as is "nonce too low" unless `knows_hash` says the node does
    not hold this transaction; anything else is SEND_FAILED. `knows_hash` is
    None for a send that failed before broadcasting.
    """
    if isinstance(error, ContractLogicError):
        reason = str(error.message or "execution reverted")
        if "execution reverted" not in reason:
            reason = f"execution reverted: {reason}"
        return f"send failed: {reason}"
    if knows_hash is not None and (
        not isinstance(error, (Web3RPCError, ValueError))
        or cause_matches(error, _ALREADY_KNOWN)
        or (cause_matches(error, _NONCE_TOO_LOW) and knows_hash())
    ):
        return SEND_UNKNOWN
    return SEND_FAILED
