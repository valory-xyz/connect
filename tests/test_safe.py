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

"""The reading of a Multicall3 batch, as the guardrail relies on it."""

import pytest

from connect.safe import (
    BatchCall,
    BatchUndecodable,
    MAX_BATCH_BYTES,
    MULTICALL3,
    decode_batch,
    prefixed_address,
)

from tests.conftest import (
    AGGREGATE3,
    BATCH_SHAPES,
    batch_calldata,
    shared_blob_batch,
)

TARGET = "0x" + "bb" * 20
CALLS = ((TARGET, b"\x01" * 5), (MULTICALL3, b""))


@pytest.mark.parametrize("selector", sorted(BATCH_SHAPES))
def test_each_batch_function_is_read(selector: str) -> None:
    """Every entry comes back in order, whatever the function's entry shape."""
    data = batch_calldata(*CALLS, selector=selector).hex()
    assert decode_batch(MULTICALL3, "0x" + data) == [
        BatchCall(TARGET, "0x" + "01" * 5),
        BatchCall(MULTICALL3, "0x"),
    ]


def test_a_batch_is_read_up_to_the_size_limit() -> None:
    """At the limit it is read; one byte over, it is refused before decoding."""
    data = batch_calldata(*CALLS)
    at_limit = data + b"\x00" * (MAX_BATCH_BYTES - len(data))
    calls = decode_batch(MULTICALL3, "0x" + at_limit.hex())
    assert calls is not None
    assert len(calls) == len(CALLS)
    with pytest.raises(BatchUndecodable) as refused:
        decode_batch(MULTICALL3, "0x" + at_limit.hex() + "00")
    assert str(refused.value.__cause__) == f"larger than {MAX_BATCH_BYTES} bytes"


def test_a_batch_may_unpack_to_its_own_size_and_no_more() -> None:
    """Two entries share one call: 548 bytes packed and unpacked, then two more."""
    assert decode_batch(MULTICALL3, "0x" + shared_blob_batch(2, 274).hex())
    with pytest.raises(BatchUndecodable):
        decode_batch(MULTICALL3, "0x" + shared_blob_batch(2, 275).hex())


@pytest.mark.parametrize(
    ("given", "read"),
    [
        ("Ab" * 20, "0x" + "Ab" * 20),
        ("0X" + "Ab" * 20, "0x" + "Ab" * 20),
        ("0x" + "Ab" * 20, "0x" + "Ab" * 20),
        ("not an address", "not an address"),
        ("", ""),
    ],
)
def test_an_address_is_read_in_its_0x_spelling(given: str, read: str) -> None:
    """The case is kept, and what is no address is left for the send to refuse."""
    assert prefixed_address(given) == read


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(batch_calldata(*CALLS)[:-32], id="cut-short"),
        pytest.param(
            batch_calldata(*CALLS).replace(
                bytes(12) + bytes.fromhex(TARGET[2:]),
                b"\x01" * 12 + bytes.fromhex(TARGET[2:]),
            ),
            id="invalid-address",
        ),
        pytest.param(
            bytes.fromhex(AGGREGATE3) + b"\xff" * 64, id="offset-past-any-index"
        ),
        pytest.param(shared_blob_batch(entries=3, blob=4096), id="shared-blob"),
    ],
)
def test_a_batch_that_cannot_be_read_is_refused(data: bytes) -> None:
    """Never read as "not a batch", which would let it through unchecked."""
    with pytest.raises(BatchUndecodable):
        decode_batch(MULTICALL3, "0x" + data.hex())
