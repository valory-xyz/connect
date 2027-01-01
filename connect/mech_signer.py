# -*- coding: utf-8 -*-
# ------------------------------------------------------------------------------
#
#   Copyright 2026-2027 Valory AG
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

"""mech-client's ``Signer`` protocol over Connect's guarded signer.

Split out of ``mech.py``, which was at pylint's 1000-line limit; ``from
connect.mech import MechSigner`` still resolves.
"""

import typing as t

from connect.safe import safe_message_hash
from connect.signer import SERVER_BUILT, Signer

# checks one transaction (chain, to, data) before it is signed, raising to
# refuse it; what it returns, if anything, is told the hash once it is sent
SendCheck = t.Callable[[str, str, str], t.Callable[[str], None] | None]


class MechSigner:
    """mech-client ``Signer`` protocol adapter over our guarded Signer.

    Every transaction goes through Signer.send() and every digest through
    Signer.sign_digest(), both guardrail-checked. Transactions go as
    SERVER_BUILT and skip the intent gate: the mech flow builds them itself,
    bounded by max_payment, `mech_allowances.deposit_cap` and its single-use
    allowances. `check` sees each transaction first
    (`MechAllowances.check_top_up`); it is required, so no construction signs
    a top-up unchecked.
    """

    def __init__(self, signer: Signer, chain: str, check: SendCheck) -> None:
        """Initialize."""
        self._signer = signer
        self._chain = chain
        self._check: SendCheck = check

    @property
    def address(self) -> str:
        """The agent EOA address."""
        return self._signer.address

    def send_transaction(self, unsigned_tx: dict) -> str:
        """Fill, sign and broadcast the transaction via the choke point."""
        data = unsigned_tx.get("data") or "0x"
        if isinstance(data, (bytes, bytearray)):
            data = "0x" + bytes(data).hex()
        value = int(unsigned_tx.get("value") or 0)
        # a top-up's check returns what keeps its hash (for a receipt that
        # times out); every other check returns None
        on_sent: t.Callable[[str], None] | None = self._check(
            self._chain, unsigned_tx["to"], data
        )
        tx_hash = self._signer.send(
            chain=self._chain,
            to=unsigned_tx["to"],
            value=value,
            data=data,
            gas=unsigned_tx.get("gas"),
            # the mech flow builds these itself, bounded by max_payment and its
            # deposit cap and, while restricted, by its single-use allowances
            intent=SERVER_BUILT,
        )
        if on_sent is not None:
            on_sent(tx_hash)
        return tx_hash

    def sign_message(self, message: bytes) -> bytes:
        """Sign a raw digest via the choke point (guardrail-checked)."""
        signature = self._signer.sign_digest(bytes(message))
        return bytes.fromhex(signature.removeprefix("0x"))

    def sign_safe_message(
        self, safe_address: str, chain_id: int, message: bytes
    ) -> bytes:
        """Sign the Safe-wrapped hash of a digest (ERC-1271 owner signature).

        Agent-mode off-chain requests are verified with
        ``Safe.isValidSignature``, so mech-client hands the request id here
        to be wrapped and signed (``Signer.sign_safe_message`` contract).
        The wrap is computed by the same safe_message_hash the mech flow
        registered its allowance with, and the signature still goes through
        Signer.sign_digest — same choke point, same guardrail.
        """
        wrapped = safe_message_hash(safe_address, chain_id, bytes(message))
        signature = self._signer.sign_digest(wrapped)
        return bytes.fromhex(signature.removeprefix("0x"))
