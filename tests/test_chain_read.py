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

"""Tests for the read-only chain tools."""

import typing as t

import pytest
from web3 import Web3
from web3.exceptions import ContractLogicError

from connect import chain_read, texts
from connect.input_errors import InputError

from tests.conftest import EXEC_TRANSACTION_OVERFLOW

TOKEN = "0x" + "70" * 20
PROXY = "0x" + "71" * 20
IMPL = "0x" + "72" * 20
NFT = "0x" + "73" * 20
MULTI = "0x" + "74" * 20
MULTICALL3 = "0xcA11bde05977b3631167028862bE2a173976CA11"
EIP1967_SLOT = 0x360894A13BA1A3210667C828492DB98DCA3E2076CC3735A920A3CA505D382BBC


class _Eth:
    """eth_call / storage stand-in keyed by (address, selector)."""

    def __init__(self) -> None:
        self.answers: dict[tuple[str, str], bytes] = {}
        self.slots: dict[str, int] = {}
        self.raise_for: set[str] = set()
        self.down: set[str] = set()
        self.blocks: list[t.Any] = []
        self.chain_id = 137  # Polygon, where the Polymarket contracts live

    def call(self, tx: dict, block_identifier: t.Any = "latest") -> bytes:
        self.blocks.append(block_identifier)
        to = tx["to"].lower()
        if to in self.raise_for:
            raise ContractLogicError("execution reverted")
        if to in self.down:
            raise ConnectionError("rpc down")
        data = tx["data"]
        for (address, prefix), answer in self.answers.items():
            if address == to and data.startswith(prefix):
                return answer
        if data.startswith(chain_read.selector_of("supportsInterface(bytes4)")):
            return b"\0" * 32  # ABI-encoded false, as a real ERC-165 answers
        return b""

    def get_storage_at(self, address: str, slot: int) -> bytes:
        # keyed on the literal EIP-1967 slot, not the module's constant
        if slot != EIP1967_SLOT:
            return b"\0" * 32
        return self.slots.get(address.lower(), 0).to_bytes(32, "big")


class _W3:
    def __init__(self) -> None:
        self.eth = _Eth()


def _w3() -> t.Any:
    w3 = _W3()
    supports = chain_read.selector_of("supportsInterface(bytes4)")
    one = (1).to_bytes(32, "big")
    w3.eth.answers[(TOKEN, chain_read.selector_of("decimals()"))] = (18).to_bytes(
        32, "big"
    )
    w3.eth.answers[(NFT, supports + "80ac58cd")] = one
    w3.eth.answers[(MULTI, supports + "d9b67a26")] = one
    w3.eth.slots[PROXY] = int(IMPL, 16)
    w3.eth.answers[(IMPL, chain_read.selector_of("decimals()"))] = one
    return w3


def _names(abi: list[dict]) -> set[str]:
    return {entry["name"] for entry in abi}


def test_chain_call_reports_result_or_revert() -> None:
    """A read answers its bytes; a revert says so instead of raising."""
    w3 = _w3()
    assert chain_read.chain_call(t.cast(Web3, w3), TOKEN, "0x313ce567") == {
        "result": "0x" + "00" * 31 + "12"
    }
    assert w3.eth.blocks == ["latest"]  # the reference reads the latest block
    w3.eth.raise_for.add(TOKEN)
    reverted = chain_read.chain_call(t.cast(Web3, w3), TOKEN, "0x313ce567")
    assert reverted == {"reverted": True, "reason": "execution reverted"}
    w3.eth.down.add(NFT)
    with pytest.raises(ConnectionError):  # unreachable is not a revert
        chain_read.chain_call(t.cast(Web3, w3), NFT, "0x313ce567")


@pytest.mark.parametrize(
    ("to", "data", "match"),
    [
        (
            "0x1234",
            "0x",
            r"^to must be a 0x address \(40 hex digits\), got '0x1234'$",
        ),
        (
            "7070707070707070707070707070707070707070",
            "0x",
            "^to must be a 0x address",
        ),
        (
            TOKEN,
            "0xzz",
            r"^data must be hex \(0x and whole bytes\), got '0xzz'$",
        ),
        (TOKEN, "0x31 3c", "^data must be hex"),
    ],
)
def test_chain_call_refuses_a_malformed_argument_rather_than_reverting(
    to: str, data: str, match: str
) -> None:
    """A typo is the caller's mistake: it raises, it never reads as a revert."""
    w3 = _w3()
    with pytest.raises(InputError, match=match):
        chain_read.chain_call(t.cast(Web3, w3), to, data)


def test_chain_call_takes_data_with_or_without_0x() -> None:
    """As the reference's hex check does, a bare hex string is the same bytes."""
    w3 = _w3()
    assert chain_read.chain_call(
        t.cast(Web3, w3), TOKEN, "313ce567"
    ) == chain_read.chain_call(t.cast(Web3, w3), TOKEN, "0x313ce567")


def test_get_abi_refuses_a_malformed_address_by_name() -> None:
    """get_abi's address is checked as chain_call's is, in the reference's words."""
    with pytest.raises(InputError) as refused:
        chain_read.get_abi(t.cast(Web3, _w3()), "0x12", "polygon")
    assert (
        str(refused.value) == "address must be a 0x address (40 hex digits), got '0x12'"
    )


def test_an_erc721_is_not_read_as_an_erc1155() -> None:
    """An encoded false from supportsInterface is a no, not an answer."""
    w3 = _w3()
    w3.eth.slots[PROXY] = int(NFT, 16)
    abi = chain_read.get_abi(t.cast(Web3, w3), PROXY, "polygon")["implementation_abi"]
    assert "ownerOf" in _names(abi)
    assert "safeBatchTransferFrom" not in _names(abi)


def test_an_implementation_address_with_leading_zeros_is_followed() -> None:
    """The EIP-1967 slot is a number: a leading zero byte must be padded back."""
    w3 = _w3()
    low = "0x00" + "72" * 19
    w3.eth.slots[PROXY] = int(low, 16)
    proxy = chain_read.get_abi(t.cast(Web3, w3), PROXY, "polygon")
    assert proxy["implementation"] == low


def test_get_abi_reads_a_proxy_s_implementation_by_its_interfaces() -> None:
    """ERC-20 by decimals(), 721/1155 by ERC-165, Multicall3 by address."""
    w3 = _w3()
    for target, name in (
        (TOKEN, "transfer"),
        (NFT, "ownerOf"),
        (MULTI, "safeBatchTransferFrom"),
    ):
        w3.eth.slots[PROXY] = int(target, 16)
        proxy = chain_read.get_abi(t.cast(Web3, w3), PROXY, "polygon")
        assert name in _names(proxy["implementation_abi"]), target
    known = chain_read.get_abi(t.cast(Web3, w3), MULTICALL3, "polygon")
    assert known["verified"] is True
    assert _names(known["abi"]) == {"aggregate3"}
    assert known["abi"][0]["inputs"] == [
        {"name": "arg0", "type": "(address,bool,bytes)[]"}
    ]


def test_get_abi_answers_the_reference_s_keys_in_lower_case() -> None:
    """A proxy answers address, verified, abi, implementation, implementation_abi."""
    proxy_address, impl = "0x" + "ab" * 20, "0x" + "cd" * 20
    w3 = _w3()
    w3.eth.slots[proxy_address] = int(impl, 16)
    w3.eth.answers[(impl, chain_read.selector_of("decimals()"))] = (1).to_bytes(
        32, "big"
    )
    checksummed = Web3.to_checksum_address(proxy_address)
    assert checksummed != proxy_address  # mixed case, so the lower-casing is seen
    proxy = chain_read.get_abi(t.cast(Web3, w3), checksummed, "polygon")
    assert set(proxy) == {
        "address",
        "verified",
        "abi",
        "implementation",
        "implementation_abi",
    }
    assert proxy["address"] == proxy_address
    assert proxy["implementation"] == impl
    assert "approve" in _names(proxy["implementation_abi"])


@pytest.mark.parametrize("address", [TOKEN, "0x" + "99" * 20])
def test_get_abi_on_an_unverified_contract_with_no_slot_raises(address: str) -> None:
    """The reference's error, even for a contract that answers decimals(), before any probe."""
    w3 = _w3()
    with pytest.raises(InputError) as raised:
        chain_read.get_abi(t.cast(Web3, w3), address, "polygon")
    assert str(raised.value) == texts.ABI_UNVERIFIED(address.lower(), "polygon")
    assert w3.eth.blocks == []  # no eth_call was made


def test_decode_calldata_refuses_an_oversized_input() -> None:
    """Calldata past the cap is refused by name, before anything is decoded."""
    raw = "ac9650d8" + "00" * chain_read.MAX_CALLDATA_BYTES
    assert chain_read.decode_calldata("0x" + raw) == {
        "selector": "0xac9650d8",
        "error": f"calldata longer than {chain_read.MAX_CALLDATA_BYTES} bytes",
    }


def test_decode_calldata_bounds_what_one_blob_expands_to() -> None:
    """Offsets that all point at one blob decode to N copies: that is refused."""
    count = 64
    blob = 4 * 1024
    words = [32, count] + [32 * count] * count + [blob]
    args = b"".join(w.to_bytes(32, "big") for w in words) + b"\x01" * blob
    assert len(args) < chain_read.MAX_CALLDATA_BYTES < count * blob
    assert chain_read.decode_calldata("0xac9650d8" + args.hex()) == {
        "selector": "0xac9650d8",
        "signature": "multicall(bytes[])",
        "error": "decoded arguments too large",
    }


def test_decode_calldata() -> None:
    """Known selectors decode; short, unknown or undecodable data says why."""
    decoded = chain_read.decode_calldata(
        "0xa9059cbb" + "00" * 12 + "aa" * 20 + (5).to_bytes(32, "big").hex()
    )
    assert decoded == {
        "selector": "0xa9059cbb",
        "signature": "transfer(address,uint256)",
        "args": ["0x" + "aa" * 20, "5"],
    }
    # the signer reads 0X and upper-case hex as the same bytes: so does this
    shouted = (
        "0XA9059CBB" + ("00" * 12 + "aa" * 20).upper() + (5).to_bytes(32, "big").hex()
    )
    assert chain_read.decode_calldata(shouted) == decoded
    assert chain_read.decode_calldata("0x12")["error"].startswith("calldata shorter")
    with pytest.raises(InputError) as unknown:
        chain_read.decode_calldata("0x12345678")
    assert str(unknown.value) == texts.UNKNOWN_SELECTOR("0x12345678")
    truncated = chain_read.decode_calldata("0xa9059cbb" + "00" * 4)
    assert truncated["error"] == "the arguments do not decode as this signature"
    nested = chain_read.decode_calldata(
        "0xac9650d8"
        + (32).to_bytes(32, "big").hex()
        + (1).to_bytes(32, "big").hex()
        + (32).to_bytes(32, "big").hex()
        + (2).to_bytes(32, "big").hex()
        + "abcd".ljust(64, "0")
    )
    assert nested["args"] == [["0xabcd"]]
    assert chain_read._jsonable(True) is True  # pylint: disable=protected-access


def _addresses_in(relative: str, names: list[str]) -> dict[str, str]:
    """Read named address constants out of a bundled skill's source, lower-case."""
    import re  # pylint: disable=import-outside-toplevel
    from pathlib import Path  # pylint: disable=import-outside-toplevel

    source = (Path(chain_read.__file__).parent / "assets" / relative).read_text()
    found = {}
    for name in names:
        match = re.search(
            rf'{name}\s*=\s*(?:to_checksum_address\()?\s*"(0x[0-9a-fA-F]{{40}})"',
            source,
        )
        assert match, name
        found[name] = match.group(1).lower()
    return found


@pytest.mark.parametrize(
    ("relative", "names", "chain"),
    [
        (
            "skills/connect-polymarket/scripts/pm_common.py",
            [
                "PUSD",
                "USDC_E",
                "USDC",
                "COLLATERAL_ONRAMP",
                "CTF",
                "CTF_COLLATERAL_ADAPTER",
                "NEG_RISK_CTF_COLLATERAL_ADAPTER",
            ],
            137,  # Polygon
        ),
        (
            "skills/connect-pons/scripts/pons.py",
            ["WETH", "USDG", "MEME_HOOK", "FEE_ESCROW"],
            4663,  # Robinhood Chain
        ),
    ],
)
def test_the_skills_contracts_are_shipped(
    relative: str, names: list[str], chain: int
) -> None:
    """get_abi knows every contract the bundled skills call, on their chain."""
    for name, address in _addresses_in(relative, names).items():
        assert address in chain_read.KNOWN_CONTRACTS, name
        assert chain_read.KNOWN_CONTRACTS[address].chains == frozenset({chain}), name


def test_every_universal_router_is_shipped() -> None:
    """Each chain's router in the lib's Uniswap deployments, on that chain only."""
    import uniswap  # pylint: disable=import-outside-toplevel,import-error

    assert uniswap.DEPLOYMENTS
    for chain_id, deployment in uniswap.DEPLOYMENTS.items():
        router = deployment["universal_router"].lower()
        name, signatures, chains = chain_read.KNOWN_CONTRACTS[router]
        assert name == "Uniswap Universal Router"
        assert "execute(bytes,bytes[],uint256)" in signatures
        assert chains == frozenset({chain_id}), chain_id


def test_a_skill_contract_is_verified_with_its_calls() -> None:
    """The CTF comes back verified, with the calls the Polymarket skill makes."""
    ctf = chain_read.get_abi(
        t.cast(Web3, _w3()), "0x4D97DCd97eC945f40cF65F87097ACe5EA0476045", "polygon"
    )
    assert ctf["verified"] is True
    assert {"redeemPositions", "setApprovalForAll"} <= _names(ctf["abi"])


def test_a_proxy_pointing_at_a_known_contract_is_not_verified_itself() -> None:
    """The EIP-1967 slot is the contract's own storage: it can claim anything."""
    w3 = _w3()
    w3.eth.slots[PROXY] = int(MULTICALL3, 16)
    proxy = chain_read.get_abi(t.cast(Web3, w3), PROXY, "polygon")
    assert proxy["verified"] is False
    assert "implementation_verified" not in proxy
    assert "aggregate3" in _names(proxy["implementation_abi"])


def test_a_known_address_is_known_only_on_its_own_chain() -> None:
    """Polygon's CTF address on Gnosis may hold anything: it is not verified there."""
    w3 = _w3()
    ctf = "0x4D97DCd97eC945f40cF65F87097ACe5EA0476045"
    assert chain_read.get_abi(t.cast(Web3, w3), ctf, "polygon")["verified"] is True
    w3.eth.chain_id = 100
    with pytest.raises(InputError):  # unknown on Gnosis, and no proxy slot
        chain_read.get_abi(t.cast(Web3, w3), ctf, "gnosis")
    multicall = chain_read.get_abi(t.cast(Web3, w3), MULTICALL3, "polygon")
    assert multicall["verified"] is True  # the same address on every chain


def test_calldata_that_is_not_hex_is_a_named_error() -> None:
    """Odd or non-hex digits after a known selector answer {selector, error}."""
    assert chain_read.decode_calldata("0xa9059cbb0") == {
        "selector": "0xa9059cbb",
        "error": "calldata is not hex",
    }


def test_a_bad_signature_in_the_tables_is_not_blamed_on_the_calldata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only bytes that do not fit read as a mismatch; a broken table entry raises."""
    monkeypatch.setitem(chain_read.SELECTORS, "0xdeadbeef", ["broken(uintx)"])
    with pytest.raises(Exception, match="uintx"):  # noqa: PT011
        chain_read.decode_calldata("0xdeadbeef" + "00" * 32)


def test_a_length_past_the_index_range_does_not_decode() -> None:
    """eth_abi's OverflowError on a huge `bytes` length is bad input, not a fault."""
    decoded = chain_read.decode_calldata(EXEC_TRANSACTION_OVERFLOW)
    assert decoded["error"] == "the arguments do not decode as this signature"
