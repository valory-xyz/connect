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

"""The intent gate at the signing choke point, and the read tools."""

import json
import logging
import re
import typing as t
from pathlib import Path

import pytest
from eth_abi import encode as abi_encode
from eth_account import Account
from eth_account.signers.local import LocalAccount
from fastapi.testclient import TestClient
from mcp.server.fastmcp import FastMCP
from web3 import Web3
from web3.exceptions import Web3RPCError

from connect import chain_read
from connect import guard as guard_module
from connect import intent as intent_module
from connect import signer as signer_module
from connect import simulate as simulate_module
from connect import tokens as tokens_module
from connect.activity import ActivityLog
from connect.config import AppConfig
from connect.guard import Guard
from connect.input_errors import InputError
from connect.safe import (
    APPROVE_HASH_SELECTOR,
    APPROVE_SELECTOR,
    MULTICALL3,
    exec_transaction,
)
from connect.signer import SERVER_BUILT, Signer, SignerError
from connect.signer_errors import (
    ReplayRefused,
    SEND_FAILED,
    SEND_UNKNOWN,
    SendUnknown,
    cause_of,
    logged_cause,
)
from connect.switches import PRODUCTION, Switches, TEST_INTERFACE
from connect.texts import (
    BATCH_UNDECODABLE,
    EXEC_UNDECODABLE,
    GUARD_BATCH_UNDECODABLE,
    GUARD_NO_APPROVE_HASH,
    GUARD_NO_DELEGATECALL,
    GUARD_NO_SELF_CALL,
    GUARD_NO_WRAPPED_SAFE_CALL,
    GUARD_RAW_DIGEST,
    GUARD_UNDECODABLE,
    INTENT_UNKNOWN_TOKEN,
    guard_marketplace,
    guard_not_allowed,
)

from tests.conftest import (
    AGGREGATE3,
    Erc20Fake,
    FakeW3,
    abi_word,
    approval_log,
    audit_entries,
    batch_calldata,
    erc20_contracts,
    log_topic,
    on_fake_chain,
    pay,
    position_out_log,
    shared_blob_batch,
    transfer_log,
)

SAFE = "0x" + "22" * 20
OTHER_SAFE = "0x" + "dd" * 20
EOA = "0x" + "aa" * 20
TOKEN = "0x" + "70" * 20
SPENDER = "0x" + "5e" * 20
TOKEN_CALL = "0x" + "12" * 4
APPROVE_HASH_DATA = "0x" + APPROVE_HASH_SELECTOR + "ab" * 32
TOKEN_TOKEN = "unit-test-token"  # nosec B105
WRAPPED_SAFE_CALL = (
    "0x"
    + batch_calldata(
        (SAFE, bytes.fromhex(exec_transaction(EOA, 0, "0x", EOA)[2:]))
    ).hex()
)


def _rules(problems: list[str]) -> list[str]:
    """Return the rule ids of a simulation's problem strings, in order."""
    rules = []
    for problem in problems:
        match = re.fullmatch(r"intent gate: rule '([^']+)' \(.*\)", problem, re.S)
        assert match is not None, problem
        rules.append(match[1])
    return rules


# the strict no-intent policy, off in both positions and kept as a setting
STRICT = Switches(no_intent_policy="strict")


def _approval_log(amount: int, owner: str = SAFE) -> dict:
    return approval_log(TOKEN, owner, SPENDER, amount)


@pytest.fixture
def test_signer(
    account: LocalAccount, app_config: AppConfig, activity: ActivityLog, fake_w3: FakeW3
) -> Signer:
    """The signer at the `strict` no-intent policy, which these tests hold calls to."""
    signer = Signer(
        account=account, config=app_config, activity=activity, switches=STRICT
    )
    return on_fake_chain(signer, fake_w3)


@pytest.fixture
def tools(
    test_signer: Signer, guard: Guard, make_mcp: t.Callable[..., FastMCP]
) -> dict[str, t.Callable]:
    """Return the registered MCP tool functions keyed by name."""
    test_signer.set_guard(guard)
    mcp = make_mcp(STRICT)
    manager = mcp._tool_manager  # pylint: disable=protected-access
    return {tool.name: tool.fn for tool in manager.list_tools()}


@pytest.mark.parametrize(
    "switches", [PRODUCTION, TEST_INTERFACE], ids=["pearl", "bench"]
)
def test_an_undeclared_permit2_grant_is_refused_only_in_pearl(
    signer_with: t.Callable[[Switches], Signer],
    fake_w3: FakeW3,
    switches: Switches,
) -> None:
    """S6: the signer hands the gate its own position, so the send follows it.

    Permit2 logs the grant rather than the token, so the reference's diff
    carries no approval to declare and the send goes through.
    """
    signer = signer_with(switches)
    fake_w3.eth.contracts.add(SPENDER)
    fake_w3.provider.logs = [
        {
            "address": simulate_module.PERMIT2,
            "topics": [
                simulate_module.PERMIT2_APPROVAL,
                log_topic(SAFE),
                log_topic(TOKEN),
                log_topic(SPENDER),
            ],
            "data": "0x" + abi_word(simulate_module.MAX_UINT160) + abi_word(99),
        }
    ]
    declared: intent_module.Intent = {"spend": {}}

    if switches.extra_approval_detection:
        with pytest.raises(SignerError, match="rule 'undeclared-approval'"):
            signer.send_via_safe("testchain", TOKEN, data=TOKEN_CALL, intent=declared)
        assert not fake_w3.eth.sent
        return
    signer.send_via_safe("testchain", TOKEN, data=TOKEN_CALL, intent=declared)
    assert len(fake_w3.eth.sent) == 1


@pytest.fixture(name="usdc_on_chain")
def _usdc_on_chain_fixture(
    app_config: AppConfig, fake_w3: FakeW3, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Make TOKEN a known token of the service called USDC, read fresh (B18)."""
    monkeypatch.setattr(tokens_module, "_symbol_cache", {})
    monkeypatch.setattr(tokens_module, "_decimals_cache", {})
    app_config.fund_requirements = {
        "testchain": {"safe": {TOKEN: {"threshold": 0, "topup": 0}}}
    }
    fake_w3.eth.contract = erc20_contracts(  # type: ignore[attr-defined]
        {TOKEN: Erc20Fake("USDC")}
    )


@pytest.mark.usefixtures("usdc_on_chain")
class TestIntentTokenSymbols:
    """B18: an intent's token keys may be a symbol the wallet knows."""

    def test_a_spend_named_by_symbol_covers_that_token_s_move(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """The symbol is resolved to the token, so its own move is declared."""
        fake_w3.eth.contracts.add(SPENDER)  # paid to a contract: no recipient rule
        fake_w3.provider.logs = [transfer_log(SAFE, SPENDER, 4, address=TOKEN)]

        test_signer.send_via_safe(
            "testchain", TOKEN, data=TOKEN_CALL, intent={"spend": {"USDC": 4}}
        )

        assert len(fake_w3.eth.sent) == 1

    def test_a_spend_named_by_symbol_is_held_to_its_own_limit(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """The limit binds the token the symbol names, which the refusal states.

        `intent allows 3` is the proof: an unresolved key would have declared
        nothing for this token and the refusal would read `allows 0`.
        """
        fake_w3.eth.contracts.add(SPENDER)
        fake_w3.provider.logs = [transfer_log(SAFE, SPENDER, 4, address=TOKEN)]

        with pytest.raises(SignerError) as refused:
            test_signer.send_via_safe(
                "testchain", TOKEN, data=TOKEN_CALL, intent={"spend": {"usdc": 3}}
            )

        assert f"rule 'overspend' ({TOKEN}: spends 4, intent allows 3)" in str(
            refused.value
        )
        assert not fake_w3.eth.sent

    def test_an_intent_naming_a_symbol_no_token_answers_to_is_refused(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """An unknown symbol is the caller's mistake, named, with nothing sent."""
        with pytest.raises(SignerError) as refused:
            test_signer.send_via_safe(
                "testchain", TOKEN, data=TOKEN_CALL, intent={"spend": {"FOO": 1}}
            )

        assert INTENT_UNKNOWN_TOKEN("FOO") in str(refused.value)
        assert "rule 'bad-intent'" in str(refused.value)
        assert not fake_w3.eth.sent

    def test_a_symbol_is_unknown_where_a_token_cannot_be_read(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """A token that cannot answer its symbol names nothing, so the key is unknown."""

        def unreachable(tx: dict) -> bytes:
            raise ConnectionError(f"rpc down for {tx['to']}")

        fake_w3.eth.call = unreachable  # type: ignore[method-assign]

        with pytest.raises(SignerError) as refused:
            test_signer.send_via_safe(
                "testchain", TOKEN, data=TOKEN_CALL, intent={"spend": {"USDC": 4}}
            )

        assert INTENT_UNKNOWN_TOKEN("USDC") in str(refused.value)
        assert not fake_w3.eth.sent

    def test_a_symbol_on_a_chain_with_no_client_is_unknown_not_an_error(
        self, test_signer: Signer, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The resolver is reached with the chain a caller named, which may be any string.

        A token cap asks it before the signer has validated the chain, so it
        must answer rather than raise — and answer that the symbol is
        unknown, never that it resolved.
        """
        with caplog.at_level(logging.WARNING, logger="agent"):
            assert test_signer.token_by_symbol("nosuchchain", "USDC") is None
        assert "token symbols are unreadable on nosuchchain" in caplog.text


class TestSignerGate:
    """The gate sits after the guard on every agent-originated send."""

    def test_a_send_with_no_intent_may_spend_its_own_value(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """Strict policy: a no-intent send that does only what it says goes through."""
        test_signer.send_via_safe("testchain", EOA, value=5)
        assert len(fake_w3.eth.sent) == 1

    def test_a_no_intent_approval_is_refused_and_audited(
        self, test_signer: Signer, fake_w3: FakeW3, store_path: t.Any
    ) -> None:
        """Strict policy: no intent declares no approvals, so granting one is refused."""
        fake_w3.provider.logs = [_approval_log(10)]
        with pytest.raises(SignerError, match="rule 'undeclared-approval'"):
            test_signer.send_via_safe("testchain", TOKEN, data=TOKEN_CALL)
        assert not fake_w3.eth.sent
        (entry,) = [e for e in audit_entries(store_path) if e["kind"] == "refusal"]
        assert entry["rule"] == "undeclared-approval"
        assert entry["to"] == TOKEN

    def test_a_no_intent_send_is_held_to_its_own_value_and_target(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """Strict policy: a spend beyond the value or another recipient is refused."""
        fake_w3.provider.logs = [transfer_log(SAFE, SPENDER, 3)]
        with pytest.raises(SignerError) as refused:
            test_signer.send_via_safe("testchain", EOA, value=5)
        assert "rule 'overspend' (native: spends 8, intent allows 5)" in str(
            refused.value
        )
        assert f"rule 'undeclared-recipient' ({SPENDER})" in str(refused.value)
        assert not fake_w3.eth.sent

    @pytest.mark.parametrize(
        ("switches", "strict"),
        [(STRICT, True), (PRODUCTION, False), (TEST_INTERFACE, False)],
        ids=["strict", "production", "test-interface"],
    )
    def test_a_no_intent_token_spend_is_refused_only_under_strict(
        self,
        signer_with: t.Callable[[Switches], Signer],
        fake_w3: FakeW3,
        switches: Switches,
        strict: bool,
    ) -> None:
        """Strict names the implied limit; simulate-only, both positions, sends it."""
        signer = signer_with(switches)
        fake_w3.eth.contracts.add(SPENDER)  # paid to a contract: no recipient rule
        fake_w3.provider.logs = [transfer_log(SAFE, SPENDER, 4, address=TOKEN)]
        if strict:
            with pytest.raises(SignerError) as refused:
                signer.send_via_safe("testchain", TOKEN, data=TOKEN_CALL)
            assert str(refused.value) == (
                f"intent gate: rule 'overspend' ({TOKEN}: spends 4, intent allows 0)"
                ". Nothing was sent."
            )
            assert not fake_w3.eth.sent
        else:
            signer.send_via_safe("testchain", TOKEN, data=TOKEN_CALL)
            assert len(fake_w3.eth.sent) == 1

    @pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
    def test_a_capped_token_moves_no_position_in_either_position(
        self,
        signer_with: t.Callable[[Switches], Signer],
        fake_w3: FakeW3,
        switches: Switches,
    ) -> None:
        """A capped token's no-intent call keeps positions, under either policy."""
        signer = signer_with(switches)
        fake_w3.eth.contracts.add(EOA)  # the position's taker: no recipient rule
        fake_w3.provider.logs = [position_out_log(SAFE, TOKEN, EOA)]
        with pytest.raises(SignerError) as refused:
            signer.send_via_safe(
                "testchain", TOKEN, data=TOKEN_CALL, intent=intent_module.Capped(None)
            )
        assert str(refused.value) == (
            f"intent gate: rule 'token-cap-positions' (moves {TOKEN} #0x7 out, and a "
            "value-capped token may not move positions). Nothing was sent."
        )
        assert not fake_w3.eth.sent

    @pytest.mark.parametrize(
        ("log", "rule"),
        [
            (transfer_log(SAFE, SPENDER, 4, address=TOKEN), "overspend"),
            (approval_log(TOKEN, SAFE, SPENDER, 10), "undeclared-approval"),
        ],
    )
    def test_a_capped_token_s_no_intent_call_is_held_under_simulate_only(
        self,
        signer_with: t.Callable[[Switches], Signer],
        fake_w3: FakeW3,
        log: dict,
        rule: str,
    ) -> None:
        """No cap could bound it otherwise: its own value and target, nothing else."""
        signer = signer_with(TEST_INTERFACE)
        fake_w3.eth.contracts.add(SPENDER)
        fake_w3.provider.logs = [log]
        with pytest.raises(SignerError, match=f"rule '{rule}'"):
            signer.send_via_safe(
                "testchain", TOKEN, data=TOKEN_CALL, intent=intent_module.Capped(None)
            )
        assert not fake_w3.eth.sent

    def test_a_capped_token_s_no_intent_call_keeps_the_recipient_limit(
        self, signer_with: t.Callable[[Switches], Signer], fake_w3: FakeW3
    ) -> None:
        """Simulate-only: its own value paid on to an EOA that is not its target."""
        signer = signer_with(TEST_INTERFACE)
        fake_w3.eth.contracts.add(TOKEN)
        # the target hands the 5 back and the safe pays them on: no overspend
        fake_w3.provider.logs = [
            transfer_log(TOKEN, SAFE, 5),
            transfer_log(SAFE, SPENDER, 5),
        ]
        signer.send_via_safe("testchain", TOKEN, value=5, data=TOKEN_CALL)
        assert len(fake_w3.eth.sent) == 1  # uncapped: refused only on a revert
        with pytest.raises(SignerError) as refused:
            signer.send_via_safe(
                "testchain",
                TOKEN,
                value=5,
                data=TOKEN_CALL,
                intent=intent_module.Capped(None),
            )
        assert str(refused.value) == (
            f"intent gate: rule 'undeclared-recipient' ({SPENDER}). Nothing was sent."
        )
        assert len(fake_w3.eth.sent) == 1

    def test_the_simulate_only_policy_refuses_only_a_revert(
        self, signer_with: t.Callable[[Switches], Signer], fake_w3: FakeW3
    ) -> None:
        """The bench's policy: an undeclared approval mines, a revert is refused."""
        signer = signer_with(TEST_INTERFACE)
        fake_w3.provider.logs = [_approval_log(10)]
        signer.send_via_safe("testchain", TOKEN, data=TOKEN_CALL)
        assert len(fake_w3.eth.sent) == 1
        fake_w3.provider.status = "0x0"
        fake_w3.provider.error = {"message": "execution reverted"}
        with pytest.raises(SignerError, match=r"rule 'reverts' \(execution reverted\)"):
            signer.send_via_safe("testchain", TOKEN, data=TOKEN_CALL)
        assert len(fake_w3.eth.sent) == 1

    def test_the_safe_path_simulates_the_safes_own_call(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """The simulation is of the call the safe makes, as the safe."""
        test_signer.send_via_safe("testchain", EOA, value=5, intent=pay(EOA, 5))
        (call,) = fake_w3.provider.simulated
        assert call["from"] == SAFE
        assert call["to"] == EOA
        assert call["value"] == "0x5"
        assert len(fake_w3.eth.sent) == 1

    def test_one_call_gets_the_same_verdict_whatever_its_hex_prefix_case(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """The simulation carries the bytes the guard read, whatever the prefix."""
        spellings = (TOKEN_CALL, "0X" + TOKEN_CALL[2:])
        verdicts = [
            test_signer.simulate("testchain", TOKEN, data=data) for data in spellings
        ]
        assert verdicts[0] == verdicts[1]
        assert verdicts[0]["problems"] == []
        for data in spellings:
            test_signer.send_via_safe("testchain", TOKEN, data=data)
        assert len(fake_w3.eth.sent) == 2
        assert {call["data"] for call in fake_w3.provider.simulated} == {TOKEN_CALL}

    def test_overspend_and_undeclared_recipient_are_refused(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """An intent that allows less than the call does is a refusal, by rule."""
        with pytest.raises(SignerError, match="'overspend'.*'undeclared-recipient'"):
            test_signer.send_via_safe(
                "testchain", EOA, value=5, intent={"spend": {"native": 4}}
            )
        assert not fake_w3.eth.sent

    def test_undeclared_approval_is_refused(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """An approval the intent does not cover is refused."""
        fake_w3.provider.logs = [_approval_log(10)]
        with pytest.raises(SignerError, match="'undeclared-approval'"):
            test_signer.send_via_safe("testchain", TOKEN, data=TOKEN_CALL, intent={})
        test_signer.send_via_safe(
            "testchain",
            TOKEN,
            data=TOKEN_CALL,
            intent={"approvals": [{"token": TOKEN, "spender": SPENDER, "amount": 10}]},
        )
        assert len(fake_w3.eth.sent) == 1

    def test_a_call_that_moves_nothing_needs_no_intent(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """A claim or a stake read-back is not value-moving."""
        test_signer.send_via_safe("testchain", TOKEN, data=TOKEN_CALL)
        assert len(fake_w3.eth.sent) == 1

    def test_a_revert_is_refused(self, test_signer: Signer, fake_w3: FakeW3) -> None:
        """A call that would revert is not signed."""
        fake_w3.provider.status = "0x0"
        fake_w3.provider.error = {"message": "execution reverted"}
        with pytest.raises(SignerError, match="'reverts'"):
            test_signer.send_via_safe("testchain", TOKEN, data=TOKEN_CALL)

    def test_a_revert_reported_as_a_bare_string_is_refused_and_audited(
        self, test_signer: Signer, fake_w3: FakeW3, store_path: t.Any
    ) -> None:
        """Some RPCs answer the call's error as a string, not an object."""
        fake_w3.provider.status = "0x0"
        fake_w3.provider.error = "execution reverted"
        with pytest.raises(
            SignerError,
            match=r"^intent gate: rule 'reverts' \(execution reverted\)\. Nothing was sent\.$",
        ):
            test_signer.send_via_safe("testchain", TOKEN, data=TOKEN_CALL)
        assert not fake_w3.eth.sent
        (entry,) = [e for e in audit_entries(store_path) if e["kind"] == "refusal"]
        assert entry["rule"] == "reverts"

    @pytest.mark.parametrize("via_safe", [True, False])
    @pytest.mark.parametrize(
        "data", ["0xzz", "0xa9059cbb 00", "0xa9059cbb\n00", "0xabc", " 0x00"]
    )
    def test_calldata_that_is_not_hex_is_refused_before_the_rpc(
        self,
        test_signer: Signer,
        fake_w3: FakeW3,
        store_path: t.Any,
        via_safe: bool,
        data: str,
    ) -> None:
        """A caller's typo is refused as one, not as an RPC that cannot simulate."""
        send = test_signer.send_via_safe if via_safe else test_signer.send
        with pytest.raises(SignerError, match=r"rule 'bad-calldata' \(cannot decode"):
            send("testchain", TOKEN, data=data)
        assert fake_w3.provider.simulated == []
        assert not fake_w3.eth.sent
        (entry,) = [e for e in audit_entries(store_path) if e["kind"] == "refusal"]
        assert entry["rule"] == "bad-calldata"
        reason, problems = test_signer.check(
            "testchain", TOKEN, data=data, via_safe=via_safe
        )
        assert "'bad-calldata'" in str(reason)
        assert problems[0]["rule"] == "bad-calldata"
        simulated = test_signer.simulate("testchain", TOKEN, data=data)
        assert _rules(simulated["problems"])[0] == "bad-calldata"
        assert fake_w3.provider.simulated == []

    def test_an_unavailable_simulation_is_logged(
        self,
        test_signer: Signer,
        fake_w3: FakeW3,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """Every send on the chain is refused, so log.txt must say why."""
        fake_w3.provider.unavailable = True
        with caplog.at_level("WARNING", logger="agent"), pytest.raises(SignerError):
            test_signer.send_via_safe("testchain", EOA, value=1, intent=pay(EOA, 1))
        (record,) = [r for r in caplog.records if "cannot simulate" in r.message]
        assert "SimulationUnavailable: " in record.message  # and why
        assert record.levelname == "ERROR"
        assert EOA in record.message  # which call it could not simulate

    @pytest.mark.parametrize("via_safe", [True, False])
    def test_a_replay_only_send_without_an_id_is_refused(
        self, test_signer: Signer, fake_w3: FakeW3, via_safe: bool
    ) -> None:
        """There is nothing it could replay, and it must never send fresh."""
        send = test_signer.send_via_safe if via_safe else test_signer.send
        with pytest.raises(SignerError, match="needs the request id"):
            send("testchain", TOKEN, data=TOKEN_CALL, replay_only=True)
        assert not fake_w3.eth.sent

    def test_a_replay_with_no_completed_send_is_refused_as_a_replay(
        self, test_signer: Signer, fake_w3: FakeW3, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Both refusals of a spared retry are ReplayRefused: nothing was sent for it."""
        with pytest.raises(ReplayRefused, match="since failed"):
            test_signer.send("testchain", EOA, request_id="gone", replay_only=True)
        monkeypatch.setattr(
            test_signer._requests, "holds", lambda key: True
        )  # pylint: disable=protected-access
        with pytest.raises(ReplayRefused, match="already in flight"):
            test_signer.send("testchain", EOA, request_id="busy", replay_only=True)
        assert not fake_w3.eth.sent

    def test_holds_request_keeps_the_two_paths_apart(
        self, test_signer: Signer, fake_w3: FakeW3, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A safe send's id is not the EOA's, and an in-flight one is held too.

        A wrong namespace would let a fresh EOA send ride on a completed
        safe send's id, uncharged.
        """
        assert not test_signer.holds_request("r1", True)
        test_signer.send_via_safe("testchain", TOKEN, data=TOKEN_CALL, request_id="r1")
        assert test_signer.holds_request("r1", True)
        assert not test_signer.holds_request("r1", False)
        test_signer.send("testchain", TOKEN, data=TOKEN_CALL, request_id="r2")
        assert test_signer.holds_request("r2", False)
        assert not test_signer.holds_request("r2", True)
        seen: list = []
        send_raw = fake_w3.eth.send_raw_transaction

        def mid_broadcast(raw: bytes) -> t.Any:
            seen.append(test_signer.holds_request("r3", False))
            return send_raw(raw)

        monkeypatch.setattr(fake_w3.eth, "send_raw_transaction", mid_broadcast)
        test_signer.send("testchain", TOKEN, data=TOKEN_CALL, request_id="r3")
        assert seen == [True]  # in flight counts as held

    def test_no_simulation_means_no_signature(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """An RPC that refuses eth_simulateV1 refuses the send, naming the cause."""
        fake_w3.provider.unavailable = True
        with pytest.raises(SignerError, match="'simulation-unavailable'"):
            test_signer.send_via_safe("testchain", EOA, value=1, intent=pay(EOA, 1))
        assert not fake_w3.eth.sent

    def test_a_raising_provider_is_simulation_unavailable(
        self,
        test_signer: Signer,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A transport error is the same refusal as an RPC that says no."""

        def boom(method: str, params: list) -> dict:
            raise ConnectionError("rpc down")

        monkeypatch.setattr(fake_w3.provider, "make_request", boom)
        with pytest.raises(SignerError, match="'simulation-unavailable'") as refused:
            test_signer.send_via_safe("testchain", EOA, value=1, intent=pay(EOA, 1))
        assert "rpc down" not in str(refused.value)  # the RPC's text: log only

    def test_an_unreachable_rpc_is_simulation_unavailable(
        self, test_signer: Signer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Building the chain's client needs the RPC too; failing that is the same."""

        def no_client(chain: str) -> t.Any:
            raise ConnectionError("no route")

        monkeypatch.setattr(test_signer, "w3", no_client)
        reason = test_signer.refusal_reason(
            "testchain", EOA, value=1, intent=pay(EOA, 1)
        )
        assert reason is not None
        assert "'simulation-unavailable'" in reason

    def test_a_bad_intent_is_refused_without_simulating(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """A malformed intent is the caller's mistake, named as bad-intent."""
        with pytest.raises(SignerError, match="'bad-intent'"):
            test_signer.send_via_safe("testchain", EOA, value=1, intent="spend it")
        assert fake_w3.provider.simulated == []

    def test_server_built_transactions_skip_the_gate(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """The mech flow and the top-up build their own calls; no intent applies."""
        test_signer.send_via_safe("testchain", EOA, value=5, intent=SERVER_BUILT)
        test_signer.send("testchain", EOA, value=5, intent=SERVER_BUILT)
        assert fake_w3.provider.simulated == []
        assert len(fake_w3.eth.sent) == 2
        assert repr(SERVER_BUILT) == "SERVER_BUILT"

    def test_unaudited_refusal_records_nothing(
        self, test_signer: Signer, fake_w3: FakeW3, store_path: t.Any
    ) -> None:
        """audit=False callers audit outcomes themselves, refusals included."""
        fake_w3.provider.logs = [_approval_log(10)]
        with pytest.raises(SignerError):
            test_signer.send_via_safe("testchain", TOKEN, data=TOKEN_CALL, audit=False)
        assert not [e for e in audit_entries(store_path) if e["kind"] == "refusal"]

    def test_check_reports_the_gate_problems(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """A dry run answers what the send would: the same rules, nothing spent."""
        fake_w3.provider.logs = [_approval_log(10)]
        reason, problems = test_signer.check("testchain", TOKEN, data=TOKEN_CALL)
        assert reason is not None
        assert "undeclared-approval" in reason
        assert [p["rule"] for p in problems] == ["undeclared-approval"]
        fake_w3.provider.logs = []
        assert test_signer.check(
            "testchain", EOA, value=5, intent=pay(EOA, 5), via_safe=False
        ) == (None, [])
        # the EOA's call reaches no gate, so an intent it would break is moot
        fake_w3.provider.logs = [_approval_log(10)]
        assert test_signer.check(
            "testchain", TOKEN, data=TOKEN_CALL, via_safe=False
        ) == (None, [])

    def test_an_eoa_send_is_not_gated(
        self, test_signer: Signer, fake_w3: FakeW3, store_path: t.Any
    ) -> None:
        """The gate holds the safe's calls; an EOA send never reaches it.

        Nothing is simulated for one, so an execTransaction it carries to the
        safe, another safe's approveHash and a value-moving call alike are signed as sent,
        gas refund and all. The guardrail answers first either way, and in the
        whitelist mode it holds the EOA to the same list as the safe.
        """
        from connect import (
            safe as safe_module,  # pylint: disable=import-outside-toplevel
        )

        wrapped = safe_module.exec_transaction(
            target=EOA, value=7, data="0xabcdef", owner=test_signer.address
        )
        fake_w3.provider.logs = [_approval_log(10)]  # an undeclared approval
        test_signer.send("testchain", SAFE, data=wrapped)
        test_signer.send("testchain", OTHER_SAFE, data=APPROVE_HASH_DATA)
        test_signer.send("testchain", SAFE, value=1, data=wrapped)
        test_signer.send("testchain", EOA, value=7)
        assert len(fake_w3.eth.sent) == 4
        assert fake_w3.provider.simulated == []
        assert not [e for e in audit_entries(store_path) if e["kind"] == "refusal"]
        with pytest.raises(
            InputError, match="^could not decode execTransaction calldata$"
        ):
            safe_module.SafeExec.decode("0x6a761202" + "zz")
        with pytest.raises(ValueError, match="not execTransaction"):
            safe_module.SafeExec.decode("0x12345678")

    def test_undecodable_exec_transaction_is_logged_with_where_it_went(
        self,
        test_signer: Signer,
        fake_w3: FakeW3,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The caller gets the fixed line; the log names chain, target and cause."""
        undecodable = "0x6a761202" + "00" * 4
        with caplog.at_level("WARNING", logger="agent"), pytest.raises(SignerError):
            test_signer.send("testchain", SAFE, data=undecodable)
        (record,) = [
            r for r in caplog.records if r.message.startswith(EXEC_UNDECODABLE)
        ]
        prefix = f"{EXEC_UNDECODABLE} to {SAFE} on testchain (8 bytes): "
        assert record.levelname == "WARNING"
        assert record.message.startswith(prefix)
        assert len(record.message) > len(prefix)  # eth_abi's cause, logged only
        assert not fake_w3.eth.sent

    def test_with_no_guardrail_attached_the_floor_still_refuses_a_delegatecall(
        self, test_signer: Signer, fake_w3: FakeW3, store_path: t.Any
    ) -> None:
        """No build lifts the floor: a guardless signer refuses as the guard would."""
        with pytest.raises(SignerError) as refused:
            test_signer.send_via_safe("testchain", EOA, operation=1)
        assert str(refused.value) == GUARD_NO_DELEGATECALL
        assert not fake_w3.eth.sent
        (entry,) = [e for e in audit_entries(store_path) if e["kind"] == "blocked"]
        assert entry["reason"] == GUARD_NO_DELEGATECALL

    @pytest.mark.parametrize(
        ("case", "switches"),
        [
            (case, switches)
            for case in (
                "delegatecall",
                "self-call",
                "undecodable",
                "marketplace",
                "approve-hash",
                "wrapped",
                "unreadable-batch",
            )
            for switches in (STRICT, TEST_INTERFACE)
            # the marketplace rule is one of the extra rules, off in the test interface
            if not (case == "marketplace" and switches == TEST_INTERFACE)
        ],
    )
    def test_with_no_guardrail_attached_the_dry_run_holds_the_floor(  # pylint: disable=too-many-arguments
        self,
        signer_with: t.Callable[[Switches], Signer],
        fake_w3: FakeW3,
        market: str,
        case: str,
        switches: Switches,
    ) -> None:
        """Preflight answers a floor refusal as the send gives it, in every position."""
        test_signer = signer_with(switches)
        from connect import (
            safe as safe_module,  # pylint: disable=import-outside-toplevel
        )

        owner = test_signer.address
        target, data, expected = {
            "delegatecall": (
                SAFE,
                safe_module.exec_transaction(EOA, 0, "0x", owner, operation=1),
                GUARD_NO_DELEGATECALL,
            ),
            "self-call": (
                SAFE,
                safe_module.exec_transaction(SAFE, 0, "0x", owner),
                GUARD_NO_SELF_CALL,
            ),
            "undecodable": (SAFE, "0x6a761202" + "00" * 4, GUARD_UNDECODABLE),
            "marketplace": (market, "0x", guard_marketplace(market, "testchain")),
            "approve-hash": (SAFE, APPROVE_HASH_DATA, GUARD_NO_APPROVE_HASH),
            "wrapped": (MULTICALL3, WRAPPED_SAFE_CALL, GUARD_NO_WRAPPED_SAFE_CALL),
            "unreadable-batch": (
                MULTICALL3,
                "0x" + AGGREGATE3,
                GUARD_BATCH_UNDECODABLE,
            ),
        }[case]
        reason, _ = test_signer.check(
            "testchain", target, data=data, via_safe=False, run_intent_gate=False
        )
        assert reason == expected
        with pytest.raises(SignerError) as refused:
            test_signer.send("testchain", target, data=data)
        assert str(refused.value) == expected
        assert not fake_w3.eth.sent

    @pytest.mark.parametrize(
        "switches", [PRODUCTION, TEST_INTERFACE], ids=["pearl", "bench"]
    )
    @pytest.mark.parametrize("restricted", [False, True])
    @pytest.mark.parametrize(
        ("to", "data", "expected"),
        [
            (SAFE, APPROVE_HASH_DATA, GUARD_NO_APPROVE_HASH),
            (MULTICALL3, WRAPPED_SAFE_CALL, GUARD_NO_WRAPPED_SAFE_CALL),
            (MULTICALL3, "0x" + AGGREGATE3, GUARD_BATCH_UNDECODABLE),
        ],
        ids=["approve-hash", "wrapped", "unreadable"],
    )
    def test_the_guardrail_refuses_them_in_every_mode_and_position(  # pylint: disable=too-many-arguments
        self,
        signer_with: t.Callable[[Switches], Signer],
        request: pytest.FixtureRequest,
        fake_w3: FakeW3,
        store_path: t.Any,
        to: str,
        data: str,
        expected: str,
        restricted: bool,
        switches: Switches,
    ) -> None:
        """Nothing is signed or sent, and the refusal is in the activity log."""
        signer = signer_with(switches)
        guard = request.getfixturevalue("restricted_guard" if restricted else "guard")
        signer.set_guard(guard)
        with pytest.raises(SignerError) as refused:
            signer.send("testchain", to, data=data)
        assert str(refused.value) == expected
        assert not fake_w3.eth.sent
        (entry,) = [e for e in audit_entries(store_path) if e["kind"] == "blocked"]
        assert entry["reason"] == expected

    def test_preflight_answers_a_batch_the_safe_would_send_as_the_send_does(
        self, test_signer: Signer, guard: Guard, fake_w3: FakeW3
    ) -> None:
        """Asked about as the safe's call, the batch gets the send's own refusal."""
        test_signer.set_guard(guard)
        reason, _ = test_signer.check(
            "testchain", MULTICALL3, data=WRAPPED_SAFE_CALL, run_intent_gate=False
        )
        assert reason == GUARD_NO_WRAPPED_SAFE_CALL
        with pytest.raises(SignerError) as refused:
            test_signer.send_via_safe("testchain", MULTICALL3, data=WRAPPED_SAFE_CALL)
        assert str(refused.value) == reason
        assert not fake_w3.eth.sent

    def test_an_unreadable_batch_is_logged_with_its_cause(
        self, test_signer: Signer, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The caller gets the fixed line; the log says what was wrong with it."""
        data = "0x" + shared_blob_batch(entries=3, blob=4096).hex()
        with caplog.at_level("WARNING", logger="agent"), pytest.raises(SignerError):
            test_signer.send("testchain", MULTICALL3, data=data)
        (record,) = [
            r for r in caplog.records if r.message.startswith(BATCH_UNDECODABLE)
        ]
        size = len(data) // 2 - 1
        assert f"on testchain ({size} bytes): " in record.message
        assert "larger unpacked than packed" in record.message

    def test_with_no_guardrail_the_floor_reads_a_chain_name_in_any_case(
        self,
        test_signer: Signer,
        fake_w3: FakeW3,
        market: str,
    ) -> None:
        """A mixed-case chain still finds its marketplaces, so the floor holds."""
        reason, _ = test_signer.check(
            "TestChain", market, data="0x", via_safe=False, run_intent_gate=False
        )
        assert reason == guard_marketplace(market, "testchain")
        for to, data, expected in (
            (SAFE, APPROVE_HASH_DATA, GUARD_NO_APPROVE_HASH),
            (MULTICALL3, WRAPPED_SAFE_CALL, GUARD_NO_WRAPPED_SAFE_CALL),
        ):
            reason, _ = test_signer.check(
                "TestChain", to, data=data, via_safe=False, run_intent_gate=False
            )
            assert reason == expected
        assert not fake_w3.eth.sent

    @pytest.mark.parametrize("prefix", ["", "0X"])
    @pytest.mark.parametrize("attached", [True, False])
    def test_the_rules_read_an_address_in_any_spelling(  # pylint: disable=too-many-arguments
        self,
        test_signer: Signer,
        guard: Guard,
        fake_w3: FakeW3,
        market: str,
        store_path: Path,
        attached: bool,
        prefix: str,
    ) -> None:
        """An address without its `0x` is the same account, so it gets the same answer.

        The `checked` entry keeps the caller's spelling.
        """
        if attached:
            test_signer.set_guard(guard)
        self_call = exec_transaction(SAFE, 0, "0x", EOA)
        for to, data, expected in (
            (SAFE, APPROVE_HASH_DATA, GUARD_NO_APPROVE_HASH),
            (MULTICALL3, WRAPPED_SAFE_CALL, GUARD_NO_WRAPPED_SAFE_CALL),
            (SAFE, self_call, GUARD_NO_SELF_CALL),
            (market, "0x", guard_marketplace(market, "testchain")),
        ):
            spelled = prefix + to[2:]
            reason, _ = test_signer.check(
                "testchain", spelled, data=data, via_safe=False, run_intent_gate=False
            )
            assert reason == expected
            checked = audit_entries(store_path)[-1]
            assert (checked["kind"], checked["probed_target"]) == ("checked", spelled)
            with pytest.raises(SignerError) as refused:
                test_signer.send("testchain", spelled, data=data)
            assert str(refused.value) == expected
        assert not fake_w3.eth.sent

    def test_a_cap_reads_the_safe_s_address_in_any_spelling(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """The gate holds the safe's own call, however its address was written."""
        calldata = exec_transaction(EOA, 7, "0x", test_signer.address)
        fake_w3.provider.logs = [_approval_log(10)]
        with pytest.raises(SignerError, match="'undeclared-approval'"):
            test_signer.send(
                "testchain", SAFE[2:], data=calldata, intent=intent_module.Capped(None)
            )
        assert fake_w3.provider.simulated[-1]["from"] == SAFE
        assert not fake_w3.eth.sent

    @pytest.mark.parametrize("prefix", ["", "0X", "0x"])
    def test_a_safe_call_gets_one_verdict_in_any_address_spelling(
        self, test_signer: Signer, fake_w3: FakeW3, prefix: str
    ) -> None:
        """The dry run, the simulation and the send agree on the call's own target."""
        capped = intent_module.Capped(None)
        spelled = prefix + EOA[2:]
        assert test_signer.check("testchain", spelled, value=10, intent=capped) == (
            None,
            [],
        )
        simulated = test_signer.simulate("testchain", spelled, value=10, intent=capped)
        assert simulated["problems"] == []
        test_signer.send_via_safe("testchain", spelled, value=10, intent=capped)
        assert len(fake_w3.eth.sent) == 1

    def test_a_dry_run_spends_no_single_use_allowance(
        self,
        test_signer: Signer,
        restricted_guard: Guard,
        fake_w3: FakeW3,
    ) -> None:
        """Preflight asks about the server's armed deposit; the deposit still goes."""
        tracker = "0x" + "7c" * 20
        restricted_guard.allow_safe_deposit_once(
            chain="testchain", tracker=tracker, amount_cap=10, is_token=False
        )
        reason, _ = test_signer.check(
            "testchain", tracker, value=10, run_intent_gate=False
        )
        assert reason is None
        test_signer.send_via_safe(
            "testchain", tracker, value=10, intent=pay(tracker, 10)
        )
        assert len(fake_w3.eth.sent) == 1

    def test_with_no_guardrail_attached_the_mech_flow_still_reaches_its_marketplace(
        self,
        test_signer: Signer,
        fake_w3: FakeW3,
        market: str,
    ) -> None:
        """The floor refuses the agent a marketplace, never the server's own request."""
        test_signer.send("testchain", market, data="0x", intent=SERVER_BUILT)
        assert len(fake_w3.eth.sent) == 1

    def test_a_fault_in_the_decoder_is_not_read_as_bad_input(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Only the hex and eth_abi's decoding errors are the caller's input."""
        from connect import (
            safe as safe_module,  # pylint: disable=import-outside-toplevel
        )

        def broken(*_args: t.Any) -> t.NoReturn:
            raise TypeError("a fault in Connect's own types")

        monkeypatch.setattr(safe_module, "abi_decode", broken)
        with pytest.raises(TypeError):
            safe_module.SafeExec.decode("0x6a761202" + "00" * 4)

    def test_an_uppercase_hex_prefix_is_read_as_the_same_bytes(
        self, test_signer: Signer, fake_w3: FakeW3, store_path: t.Any
    ) -> None:
        """`0X...` signs the same bytes as `0x...`, so it meets the same checks.

        A selector check that stripped only `0x` would read other bytes than
        the ones signed, and the call the gate simulated would not be the call
        the safe makes.
        """
        fake_w3.provider.logs = [_approval_log(10)]
        with pytest.raises(SignerError, match="'undeclared-approval'"):
            test_signer.send_via_safe("testchain", TOKEN, data="0X" + TOKEN_CALL[2:])
        assert fake_w3.provider.simulated[-1]["from"] == SAFE
        assert fake_w3.provider.simulated[-1]["data"] == TOKEN_CALL
        assert fake_w3.eth.sent == []
        rules = [e["rule"] for e in audit_entries(store_path) if e["kind"] == "refusal"]
        assert rules == ["undeclared-approval"]

    def test_the_floor_reads_an_uppercase_hex_prefix(
        self, test_signer: Signer, guard: Guard, fake_w3: FakeW3
    ) -> None:
        """The guard's floor decodes `0X` execTransaction calldata too."""
        from eth_abi import encode  # pylint: disable=import-outside-toplevel

        from connect import (
            safe as safe_module,  # pylint: disable=import-outside-toplevel
        )

        test_signer.set_guard(guard)
        args: list = [EOA, 0, b"", 1, 0, 0, 0, safe_module.ZERO_ADDRESS]
        args += [safe_module.ZERO_ADDRESS, b""]
        calldata = "0X" + safe_module.EXEC_TRANSACTION_SELECTOR
        calldata += encode(safe_module.EXEC_TRANSACTION_TYPES, args).hex()
        with pytest.raises(SignerError, match="delegatecall"):
            test_signer.send("testchain", TOKEN, data=calldata, intent={})
        assert fake_w3.eth.sent == []

    @pytest.mark.parametrize(
        ("field", "rule"),
        [
            ("approve_hash", "approve-hash"),
            ("value", "bad-exec-transaction"),
            ("refund", "bad-exec-transaction"),
        ],
    )
    def test_a_capped_token_s_eoa_send_is_still_gated(
        self,
        test_signer: Signer,
        fake_w3: FakeW3,
        store_path: t.Any,
        field: str,
        rule: str,
    ) -> None:
        """A cap is Connect's own and binds the EOA path too (README, "Scoped tokens").

        The gate reads the safe's call inside an execTransaction the EOA
        carries, and refuses before simulating what it could not hold to a
        cap: another safe's approveHash, and EOA value or a gas refund beside it.
        The floor refuses the agent's own approveHash, a DELEGATECALL or
        undecodable calldata before the gate is reached.
        """
        from connect import (
            safe as safe_module,  # pylint: disable=import-outside-toplevel
        )

        args: list = [EOA, 0, b"", 0, 0, 0, 0, safe_module.ZERO_ADDRESS]
        args += [safe_module.ZERO_ADDRESS, b""]
        if field == "refund":
            args[6] = 10**18
        calldata = "0x" + safe_module.EXEC_TRANSACTION_SELECTOR
        calldata += abi_encode(safe_module.EXEC_TRANSACTION_TYPES, args).hex()
        to = SAFE
        if field == "approve_hash":
            to, calldata = OTHER_SAFE, APPROVE_HASH_DATA
        capped = intent_module.Capped(None)
        value = 1 if field == "value" else 0
        with pytest.raises(SignerError, match=f"rule '{rule}'"):
            test_signer.send("testchain", to, value=value, data=calldata, intent=capped)
        assert fake_w3.provider.simulated == []
        assert fake_w3.eth.sent == []
        (entry,) = [e for e in audit_entries(store_path) if e["kind"] == "refusal"]
        assert entry["rule"] == rule
        reason, problems = test_signer.check(
            "testchain", to, value=value, data=calldata, via_safe=False, intent=capped
        )
        assert f"rule '{rule}'" in str(reason)
        assert problems[0]["rule"] == rule

    def test_a_cap_leaves_the_agent_s_own_approve_hash_to_the_guardrail(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """The floor answers before the gate, so the rule named is the guardrail's."""
        capped = intent_module.Capped(None)
        with pytest.raises(SignerError) as refused:
            test_signer.send("testchain", SAFE, data=APPROVE_HASH_DATA, intent=capped)
        assert str(refused.value) == GUARD_NO_APPROVE_HASH
        assert not fake_w3.eth.sent

    def test_a_capped_token_s_eoa_exec_transaction_is_gated_as_the_safe(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """Simulated as the EOA it would look like it moves nothing.

        The gate simulates the call inside it, as the safe, so the safe's
        grant counts against the cap. To any other address the EOA's own call
        is what runs, and what is simulated.
        """
        from connect import (
            safe as safe_module,  # pylint: disable=import-outside-toplevel
        )

        calldata = safe_module.exec_transaction(
            target=EOA, value=7, data="0xabcdef", owner=test_signer.address
        )
        capped = intent_module.Capped(None)
        fake_w3.provider.logs = [_approval_log(10)]  # granted by the safe
        with pytest.raises(SignerError, match="'undeclared-approval'"):
            test_signer.send("testchain", SAFE, data=calldata, intent=capped)
        assert fake_w3.provider.simulated[-1]["from"] == SAFE
        assert fake_w3.provider.simulated[-1]["to"] == EOA
        assert fake_w3.provider.simulated[-1]["data"] == "0xabcdef"
        fake_w3.provider.logs = []
        test_signer.send("testchain", TOKEN, data=calldata, intent=capped)
        assert fake_w3.provider.simulated[-1]["from"] == test_signer.address
        assert fake_w3.provider.simulated[-1]["to"] == TOKEN
        assert len(fake_w3.eth.sent) == 1

    def test_the_dry_runs_answer_as_the_send_does(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """check() refuses the safe's call and admits the EOA's, as the sends do."""
        from connect import (
            safe as safe_module,  # pylint: disable=import-outside-toplevel
        )

        moving = safe_module.exec_transaction(
            target=EOA, value=7, data="0x", owner=test_signer.address
        )
        fake_w3.provider.logs = [_approval_log(10)]
        assert test_signer.check("testchain", SAFE, data=moving, via_safe=False) == (
            None,
            [],
        )
        assert fake_w3.provider.simulated == []
        reason, _ = test_signer.check("testchain", TOKEN, data=TOKEN_CALL)
        assert "'undeclared-approval'" in str(reason)
        assert fake_w3.provider.simulated[-1]["from"] == SAFE

    def test_a_replay_answers_before_the_gate(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """A completed send replays its hash even when the RPC cannot simulate now."""
        first = test_signer.send_via_safe(
            "testchain", EOA, value=1, intent=pay(EOA, 1), request_id="r1"
        )
        simulated = len(fake_w3.provider.simulated)
        fake_w3.provider.unavailable = True
        again = test_signer.send_via_safe(
            "testchain", EOA, value=1, intent=pay(EOA, 1), request_id="r1"
        )
        assert again == first
        assert len(fake_w3.provider.simulated) == simulated

    def test_the_guard_answers_before_anything_is_simulated(
        self, test_signer: Signer, fake_w3: FakeW3, guard: Guard
    ) -> None:
        """A floor refusal (the safe calling itself) never reaches the RPC."""
        test_signer.set_guard(guard)
        with pytest.raises(SignerError, match="may not call itself"):
            test_signer.send_via_safe("testchain", SAFE, value=1, intent=pay(SAFE, 1))
        assert fake_w3.provider.simulated == []

    def test_unreadable_rpc_answers_are_simulation_unavailable(
        self,
        test_signer: Signer,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A recipient lookup that fails, or an answer with no result, refuses by rule."""

        def no_code(address: str) -> bytes:
            raise ConnectionError("getCode timed out")

        monkeypatch.setattr(fake_w3.eth, "get_code", no_code)
        with pytest.raises(SignerError, match="'simulation-unavailable'"):
            test_signer.send_via_safe("testchain", EOA, value=1, intent=pay(EOA, 1))
        monkeypatch.setattr(fake_w3.provider, "make_request", lambda m, p: {})
        with pytest.raises(SignerError, match="'simulation-unavailable'"):
            test_signer.send_via_safe("testchain", EOA, value=1, intent=pay(EOA, 1))

    def test_a_garbled_answer_building_the_client_is_the_rpcs_fault(
        self, test_signer: Signer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """eth_chainId answering non-JSON is a ValueError, but not the caller's."""

        def garbled(chain: str) -> t.Any:
            raise json.JSONDecodeError("Expecting value", "<html>", 0)

        monkeypatch.setattr(test_signer, "w3", garbled)
        reason, problems = test_signer.check(
            "testchain", EOA, value=1, intent=pay(EOA, 1)
        )
        assert "'simulation-unavailable'" in str(reason)
        assert problems[0]["rule"] == "simulation-unavailable"
        with pytest.raises(ValueError, match="mystery"):  # an unknown chain is
            test_signer.simulate("mystery", EOA)


@pytest.mark.parametrize(
    ("stage", "error", "said", "raised"),
    [
        ("broadcast", ConnectionError("read timed out"), SEND_UNKNOWN, SendUnknown),
        ("broadcast", TimeoutError("read timed out"), SEND_UNKNOWN, SendUnknown),
        # the RPC answered that it already holds it: a re-broadcast may land it
        ("broadcast", ValueError("already known"), SEND_UNKNOWN, SendUnknown),
        # the node does not hold this hash: a stale nonce counter, nothing sent
        ("broadcast", ValueError("nonce too low"), SEND_FAILED, SignerError),
        # what web3 7 itself raises for it
        ("broadcast", Web3RPCError("nonce too low"), SEND_FAILED, SignerError),
        # web3 7's node rejections, which are not ValueErrors: nothing was taken
        (
            "broadcast",
            Web3RPCError("replacement transaction underpriced"),
            SEND_FAILED,
            SignerError,
        ),
        (
            "broadcast",
            Web3RPCError("insufficient funds for gas * price + value"),
            SEND_FAILED,
            SignerError,
        ),
        ("estimate", ConnectionError("rpc down"), SEND_FAILED, SignerError),
    ],
)
def test_a_failed_send_says_whether_it_may_have_been_broadcast(  # pylint: disable=too-many-arguments
    test_signer: Signer,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
    stage: str,
    error: Exception,
    said: str,
    raised: type[SignerError],
) -> None:
    """A send that may have landed is SendUnknown; a definite refusal, signed or not, is not."""

    def broken(*_args: t.Any) -> t.Any:
        raise error

    name = {"broadcast": "send_raw_transaction", "estimate": "estimate_gas"}[stage]
    monkeypatch.setattr(fake_w3.eth, name, broken)
    with pytest.raises(SignerError) as failed:
        test_signer.send("testchain", EOA, value=1, intent=pay(EOA, 1))
    assert str(failed.value).startswith(said)
    assert type(failed.value) is raised  # pylint: disable=unidiomatic-typecheck


# an RPC key in a URL's path, as a provider puts it there
RPC_KEY = "k3y" + "0f9a" * 16


def test_a_failed_send_s_record_and_log_carry_the_message_s_redaction(
    test_signer: Signer,
    fake_w3: FakeW3,
    store_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The caller's message, the send_failed record and the log keep no RPC key."""

    def broken(*_args: t.Any) -> t.Any:
        raise ValueError(f"rejected by https://rpc.example/v2/{RPC_KEY}?x=1")

    monkeypatch.setattr(fake_w3.eth, "send_raw_transaction", broken)
    with caplog.at_level("WARNING", logger="agent"), pytest.raises(SignerError) as e:
        test_signer.send("testchain", EOA, value=1, intent=pay(EOA, 1))
    assert str(e.value) == SEND_FAILED
    (failed,) = [r for r in audit_entries(store_path) if r["kind"] == "send_failed"]
    assert failed["error"] == "ValueError: rejected by https://rpc.example/..."
    assert RPC_KEY not in json.dumps(audit_entries(store_path))
    assert "https://rpc.example/..." in caplog.text
    assert RPC_KEY not in caplog.text


def _raise_chained(link: str) -> None:
    """Raise a RuntimeError whose `link` (__cause__ or __context__) names an RPC key."""
    try:
        raise ConnectionError(f"https://rpc.example/v2/{RPC_KEY}?x=1 refused")
    except ConnectionError as inner:
        if link == "__cause__":
            raise RuntimeError("the read failed") from inner
        raise RuntimeError("the read failed")  # pylint: disable=raise-missing-from


@pytest.mark.parametrize("link", ["__cause__", "__context__"])
def test_a_cause_s_url_is_redacted_wherever_it_sits_in_the_chain(link: str) -> None:
    """A URL only in an inner link is cut to scheme and host, in the record and the log."""
    with pytest.raises(RuntimeError) as raised:
        _raise_chained(link)
    assert getattr(raised.value, link) is not None
    said = cause_of(raised.value)
    assert said == (
        "RuntimeError: the read failed <- "
        "ConnectionError: https://rpc.example/... refused"
    )
    assert RPC_KEY not in logged_cause(raised.value)


def test_a_logged_cause_says_where_each_link_was_raised() -> None:
    """Each link's frames name its file, line and function, so our own bug is found."""
    with pytest.raises(RuntimeError) as raised:
        _raise_chained("__cause__")
    logged = logged_cause(raised.value)
    assert logged.startswith(cause_of(raised.value) + "\n")
    assert "RuntimeError raised at:" in logged
    assert "ConnectionError raised at:" in logged
    assert f'"{__file__}", line ' in logged
    assert "in _raise_chained" in logged
    assert RPC_KEY not in logged


def test_a_failed_send_s_log_locates_the_code_that_failed(
    test_signer: Signer,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A failed send logs the frames it was raised from, never the RPC's key."""

    def refused_broadcast(*_args: t.Any) -> t.Any:
        raise ValueError(f"rejected by https://rpc.example/v2/{RPC_KEY}?x=1")

    monkeypatch.setattr(fake_w3.eth, "send_raw_transaction", refused_broadcast)
    with caplog.at_level("WARNING", logger="agent"), pytest.raises(SignerError):
        test_signer.send("testchain", EOA, value=1, intent=pay(EOA, 1))
    (record,) = [r for r in caplog.records if r.message.startswith("send on ")]
    assert "ValueError raised at:" in record.message
    assert "in refused_broadcast" in record.message
    assert RPC_KEY not in record.message


def test_an_unavailable_simulation_s_log_locates_the_code_that_failed(
    test_signer: Signer,
    monkeypatch: pytest.MonkeyPatch,
    store_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A bug under the gate's simulation logs its frames, never a library's text."""

    def buggy_simulate(*_args: t.Any, **_kwargs: t.Any) -> t.Any:
        try:
            raise TypeError(f"bad log from https://rpc.example/v2/{RPC_KEY}")
        except TypeError as e:
            raise intent_module.SimulationUnavailable(str(e)) from e

    monkeypatch.setattr(intent_module, "simulate", buggy_simulate)
    with caplog.at_level("WARNING", logger="agent"), pytest.raises(SignerError):
        test_signer.send_via_safe("testchain", EOA, value=1, intent=pay(EOA, 1))
    (record,) = [r for r in caplog.records if "cannot simulate" in r.message]
    assert "in buggy_simulate" in record.message
    assert "TypeError raised at:" in record.message
    assert RPC_KEY not in record.message
    assert RPC_KEY not in json.dumps(audit_entries(store_path))


@pytest.mark.parametrize("value", [0, 1])
def test_an_unreadable_prepaid_tracker_table_refuses_every_send_unsimulated(
    test_signer: Signer,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    value: int,
) -> None:
    """A prepaid fall the gate could not see is spend: no table, no signature."""

    def unreadable(_chain: str) -> dict[str, str]:
        raise ValueError("invalid literal for int() with base 10: 'not-a-number'")

    monkeypatch.setattr(signer_module, "prepaid_balance_trackers", unreadable)
    with caplog.at_level("WARNING", logger="agent"):
        with pytest.raises(SignerError, match="'simulation-unavailable'"):
            test_signer.send_via_safe(
                "testchain", EOA, value=value, intent=pay(EOA, value)
            )
        verdict = test_signer.simulate("testchain", EOA, value=value)
    assert not fake_w3.eth.sent
    assert not fake_w3.provider.simulated
    assert _rules(verdict["problems"]) == ["simulation-unavailable"]
    record, _ = [r for r in caplog.records if "cannot simulate" in r.message]
    assert "ValueError raised at:" in record.message
    assert "in unreadable" in record.message


def test_a_possibly_sent_broadcast_with_no_request_id_promises_no_replay(
    test_signer: Signer, fake_w3: FakeW3, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no request_id nothing is held: the caller gets the hash to look up."""

    def timed_out(_raw: bytes) -> t.Any:
        raise TimeoutError("read timed out")

    monkeypatch.setattr(fake_w3.eth, "send_raw_transaction", timed_out)
    with pytest.raises(SendUnknown) as failed:
        test_signer.send("testchain", EOA, value=1, intent=pay(EOA, 1))
    said = str(failed.value)
    assert failed.value.tx_hash in said
    assert "request_id" not in said
    assert "or the account's nonce before sending again" in said


def test_a_possibly_sent_broadcast_names_its_hash_nonce_and_id_for_the_operator(
    test_signer: Signer,
    fake_w3: FakeW3,
    store_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The warning and the send_failed record both say where to look on chain."""
    fake_w3.eth.pending_nonce = nonce = 7

    def timed_out(_raw: bytes) -> t.Any:
        raise TimeoutError("read timed out")

    monkeypatch.setattr(fake_w3.eth, "send_raw_transaction", timed_out)
    with caplog.at_level(logging.WARNING, logger="agent"):
        with pytest.raises(SendUnknown) as failed:
            test_signer.send(
                "testchain", EOA, value=1, intent=pay(EOA, 1), request_id="op-1"
            )
    tx_hash = failed.value.tx_hash
    (record,) = [e for e in audit_entries(store_path) if e["kind"] == "send_failed"]
    assert (record["tx_hash"], record["nonce"], record["request_id"]) == (
        tx_hash,
        nonce,
        "op-1",
    )
    (warning,) = [r for r in caplog.records if "may have landed" in r.getMessage()]
    for named in (tx_hash, f"'nonce': {nonce}", "'request_id': 'op-1'"):
        assert named in warning.getMessage()


def test_a_refused_broadcast_is_not_reported_as_possibly_landed(
    test_signer: Signer,
    fake_w3: FakeW3,
    store_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The RPC refused the signed send outright: no hash to look for, nothing held."""
    fake_w3.eth.fail_broadcast = True  # "insufficient funds for gas * price + value"
    with caplog.at_level(logging.WARNING, logger="agent"):
        with pytest.raises(SignerError, match="the RPC could not take"):
            test_signer.send(
                "testchain", EOA, value=1, intent=pay(EOA, 1), request_id="op-1"
            )
    (record,) = [e for e in audit_entries(store_path) if e["kind"] == "send_failed"]
    assert "tx_hash" not in record
    assert "nonce" not in record
    assert "may have landed" not in caplog.text
    assert not test_signer.holds_request("op-1", via_safe=False)


@pytest.mark.parametrize(
    "rejection", [ValueError, Web3RPCError], ids=["value-error", "web3-rpc-error"]
)
@pytest.mark.parametrize(
    ("held", "lookup_fails"),
    [(True, False), (False, True)],
    ids=["node-holds-it", "lookup-failed"],
)
def test_nonce_too_low_may_have_landed_unless_the_node_lacks_the_hash(
    test_signer: Signer,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
    held: bool,
    lookup_fails: bool,
    rejection: type[Exception],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A pooled re-broadcast and a stale counter answer alike; the node tells them apart."""

    def too_low(raw: bytes) -> t.Any:
        if held:
            fake_w3.eth.held.add(bytes(Web3.keccak(raw)))
        raise rejection("nonce too low")

    def unreachable(_tx_hash: object) -> t.Any:
        raise ConnectionError("rpc down")

    monkeypatch.setattr(fake_w3.eth, "send_raw_transaction", too_low)
    if lookup_fails:
        monkeypatch.setattr(fake_w3.eth, "get_transaction", unreachable)
    with caplog.at_level(logging.WARNING, logger="agent"):
        with pytest.raises(SendUnknown):
            test_signer.send(
                "testchain", EOA, value=1, intent=pay(EOA, 1), request_id="n"
            )
    assert test_signer.holds_request("n", via_safe=False)
    # the operator can tell "the node holds it" from "the node was never asked"
    looked_up = "could not look up" in caplog.text
    assert looked_up is lookup_fails
    if lookup_fails:
        assert "treating it as possibly sent: ConnectionError" in caplog.text


@pytest.mark.parametrize("via_safe", [False, True])
@pytest.mark.parametrize(
    "answer",
    [TimeoutError("read timed out"), Web3RPCError("already known")],
    ids=["timed-out", "already-known"],
)
def test_a_retry_of_a_possibly_sent_broadcast_replays_its_hash(
    test_signer: Signer,
    fake_w3: FakeW3,
    monkeypatch: pytest.MonkeyPatch,
    via_safe: bool,
    answer: Exception,
) -> None:
    """The node took the transaction but answered no hash: a retry sends nothing."""
    taken: list[bytes] = []

    def timed_out(raw: bytes) -> t.Any:
        taken.append(bytes(raw))  # the node has it
        raise answer

    monkeypatch.setattr(fake_w3.eth, "send_raw_transaction", timed_out)
    send = test_signer.send_via_safe if via_safe else test_signer.send
    target = TOKEN if via_safe else EOA
    with pytest.raises(SendUnknown) as failed:
        send("testchain", target, value=1, intent=pay(target, 1), request_id="x")
    assert "its request_id stays held with that hash" in str(failed.value)
    assert test_signer.holds_request("x", via_safe)
    with pytest.raises(SendUnknown) as replayed:  # never as a confirmed send
        send("testchain", target, value=1, intent=pay(target, 1), request_id="x")
    (raw,) = taken  # one broadcast, never a second at the next nonce
    assert failed.value.tx_hash == Web3.keccak(raw).to_0x_hex()
    assert replayed.value.tx_hash == Web3.keccak(raw).to_0x_hex()
    assert str(replayed.value) == str(failed.value)
    # a different call under the held id is refused as one, never handed the
    # possibly-sent hash of a transaction it did not ask for
    with pytest.raises(
        ReplayRefused, match="already used for a different call"
    ) as other:
        send("testchain", target, value=2, intent=pay(target, 2), request_id="x")
    assert not isinstance(other.value, SendUnknown)
    assert len(taken) == 1
    assert not fake_w3.eth.sent


def test_a_send_that_failed_before_broadcasting_frees_its_request_id(
    test_signer: Signer, fake_w3: FakeW3
) -> None:
    """A node rejection sent nothing: the same request id may send again."""
    fake_w3.eth.fail_broadcast = True
    with pytest.raises(SignerError, match="the RPC could not take"):
        test_signer.send("testchain", EOA, value=1, intent=pay(EOA, 1), request_id="y")
    assert not test_signer.holds_request("y", via_safe=False)
    fake_w3.eth.fail_broadcast = False
    test_signer.send("testchain", EOA, value=1, intent=pay(EOA, 1), request_id="y")
    assert len(fake_w3.eth.sent) == 1


class TestDiffSource:
    """S17: the two sources answer one shape, and `trace` sees more of the call."""

    def test_the_diff_s_key_set_is_the_same_in_both_positions(
        self, signer_with: t.Callable[[Switches], Signer], fake_w3: FakeW3
    ) -> None:
        """B10's key set, asserted under each position: only the source differs."""
        fake_w3.provider.logs = [_approval_log(10), transfer_log(SAFE, SPENDER, 3)]
        answers = [
            signer_with(switches).simulate("testchain", TOKEN, value=3, data=TOKEN_CALL)
            for switches in (PRODUCTION, TEST_INTERFACE)
        ]
        logged, traced = answers
        assert logged.keys() == traced.keys()
        # the same call and the same verdict; only `called` differs, and only
        # by what `logs` cannot see — an address that emitted no log
        assert {k: v for k, v in logged.items() if k != "called"} == {
            k: v for k, v in traced.items() if k != "called"
        }
        assert set(logged["called"]) < set(traced["called"])
        assert SPENDER in traced["called"]
        assert logged.keys() == {
            "ok",
            "revert",
            "native",
            "tokens",
            "recipients",
            "approvals",
            "positions",
            "called",
            "gas_used",
            "fits_intent",
            "problems",
        }
        # the call's own value and the transfer it logged, and the approval
        assert logged["native"] == "-6"
        assert [a["spender"] for a in logged["approvals"]] == [SPENDER]

    def test_trace_sees_a_token_that_logged_nothing_and_a_silent_contract(
        self, signer_with: t.Callable[[Switches], Signer], fake_w3: FakeW3
    ) -> None:
        """What the fork buys: a move with no log, and a call that emitted none.

        The same simulation under `logs` reports neither: a token that moves
        without a `Transfer` is invisible to it, and a contract that logged
        nothing is not among the addresses it can name.
        """
        silent = "0x" + "d1" * 20
        fake_w3.provider.silent = {TOKEN: -7}
        fake_w3.provider.silent_calls = [silent]
        traced = signer_with(TEST_INTERFACE).simulate(
            "testchain", TOKEN, data=TOKEN_CALL
        )
        assert traced["tokens"][TOKEN]["delta"] == "-7"
        assert silent in traced["called"]
        logged = signer_with(PRODUCTION).simulate("testchain", TOKEN, data=TOKEN_CALL)
        assert logged["tokens"] == {}
        assert silent not in logged["called"]

    def test_the_traced_call_is_reverted_whatever_it_did(
        self, signer_with: t.Callable[[Switches], Signer], fake_w3: FakeW3
    ) -> None:
        """A simulation leaves the fork as it found it, and signs nothing."""
        signer_with(TEST_INTERFACE).simulate(
            "testchain", TOKEN, value=1, data=TOKEN_CALL
        )
        provider = fake_w3.provider
        assert provider.snapshots
        assert provider.reverted == provider.snapshots
        assert provider.impersonated == [SAFE]
        assert fake_w3.eth.sent == []  # nothing was broadcast for it

    def test_the_traced_sender_is_given_its_gas_inside_the_snapshot(
        self, signer_with: t.Callable[[Switches], Signer], fake_w3: FakeW3
    ) -> None:
        """The real send's gas is the owner's, so the Safe holds none of its own.

        Traced as the Safe's own call, the node would refuse it for want of gas
        money, and the gate would answer `simulation-unavailable`.
        """
        provider = fake_w3.provider
        provider.native[SAFE.lower()] = 5
        signer_with(TEST_INTERFACE).simulate(
            "testchain", TOKEN, value=3, data=TOKEN_CALL
        )
        gas = 2 * simulate_module.TRACE_GAS * provider.gas_price
        assert provider.funded == [(SAFE.lower(), 5 + gas)]
        assert provider.reverted == provider.snapshots  # which takes it back

    def test_the_native_a_call_moves_is_not_given_with_the_gas(
        self, signer_with: t.Callable[[Switches], Signer], fake_w3: FakeW3
    ) -> None:
        """A call moving more native than the Safe holds stays short, as on chain."""
        provider = fake_w3.provider
        provider.native[SAFE.lower()] = 1
        signer_with(TEST_INTERFACE).simulate(
            "testchain", TOKEN, value=3, data=TOKEN_CALL
        )
        gas = 2 * simulate_module.TRACE_GAS * provider.gas_price
        assert provider.funded == [(SAFE.lower(), 1 + gas)]  # still 2 short of 3

    def test_a_sender_that_holds_its_gas_is_not_funded(
        self, signer_with: t.Callable[[Switches], Signer], fake_w3: FakeW3
    ) -> None:
        """Its balance is left as it is."""
        provider = fake_w3.provider
        provider.native[SAFE.lower()] = 10**30
        signer_with(TEST_INTERFACE).simulate("testchain", TOKEN, data=TOKEN_CALL)
        assert provider.funded == []

    def test_a_safe_is_traced_with_its_singleton_warm(
        self, signer_with: t.Callable[[Switches], Signer], fake_w3: FakeW3
    ) -> None:
        """As in `execTransaction`, so a 2,300-gas payment back to it does not revert.

        An unwrap pays the Safe with a stipend that cannot cover the proxy
        loading its singleton and delegating to it cold (EIP-2929).
        """
        singleton = "0x" + "5e" * 20
        slot = simulate_module.PROXY_SINGLETON_SLOT
        fake_w3.eth.contracts.add(SAFE.lower())
        fake_w3.provider.storage[(SAFE.lower(), slot)] = "0x" + singleton[2:].rjust(
            64, "0"
        )
        signer_with(TEST_INTERFACE).simulate("testchain", TOKEN, data=TOKEN_CALL)
        assert fake_w3.provider.sent[-1]["accessList"] == [
            {"address": SAFE, "storageKeys": [slot]},
            {"address": singleton, "storageKeys": []},
        ]

    @pytest.mark.parametrize(
        ("code", "word"),
        [
            (False, "0x" + "5e" * 20),  # no code: not a proxy, whatever its storage
            (True, "0x" + "0" * 64),  # an empty slot
            (True, "0x" + "ff" * 32),  # a slot holding something that is no address
            (True, "not hex"),  # an answer that is not a word at all
        ],
    )
    def test_a_sender_that_is_no_safe_proxy_is_traced_as_it_is(
        self,
        signer_with: t.Callable[[Switches], Signer],
        fake_w3: FakeW3,
        code: bool,
        word: str,
    ) -> None:
        """With no access list, as before."""
        if code:
            fake_w3.eth.contracts.add(SAFE.lower())
        slot = simulate_module.PROXY_SINGLETON_SLOT
        fake_w3.provider.storage[(SAFE.lower(), slot)] = word
        signer_with(TEST_INTERFACE).simulate("testchain", TOKEN, data=TOKEN_CALL)
        assert "accessList" not in fake_w3.provider.sent[-1]

    def test_an_rpc_without_the_tracer_is_simulation_unavailable(
        self, signer_with: t.Callable[[Switches], Signer], fake_w3: FakeW3
    ) -> None:
        """A node that cannot trace cannot answer either source."""
        fake_w3.provider.unavailable = True  # the `logs` source's own refusal
        logged = signer_with(PRODUCTION).simulate("testchain", TOKEN, data=TOKEN_CALL)
        assert _rules(logged["problems"]) == ["simulation-unavailable"]
        fake_w3.provider.unavailable = False
        fake_w3.provider.tracer = False  # the `trace` source's own
        traced = signer_with(TEST_INTERFACE).simulate(
            "testchain", TOKEN, data=TOKEN_CALL
        )
        assert _rules(traced["problems"]) == ["simulation-unavailable"]

    def test_an_unknown_diff_source_is_refused(self) -> None:
        """A position no source has must not read as another."""
        with pytest.raises(ValueError, match="diff_source 'guess' is unknown"):
            Switches(diff_source="guess")  # type: ignore[arg-type]


class TestSimulate:
    """Signer.simulate backs the simulate_transaction tool."""

    def test_reports_the_diff_and_the_verdict(self, test_signer: Signer) -> None:
        """The asset diff plus fits_intent and problems."""
        result = test_signer.simulate("testchain", EOA, value=5)
        assert result["native"] == "-5"
        assert result["fits_intent"] is True  # strict: held to what it says
        assert result["problems"] == []
        fits = test_signer.simulate("testchain", EOA, value=5, intent=pay(EOA, 5))
        assert fits["fits_intent"] is True
        assert fits["problems"] == []

    def test_strict_simulation_answers_as_the_send_would(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """A no-intent approval is reported, as the send refuses it."""
        fake_w3.provider.logs = [_approval_log(10)]
        result = test_signer.simulate("testchain", TOKEN, data=TOKEN_CALL)
        assert result["fits_intent"] is False
        assert _rules(result["problems"]) == ["undeclared-approval"]
        fake_w3.provider.status = "0x0"
        fake_w3.provider.error = {"message": "execution reverted"}
        reverted = test_signer.simulate("testchain", EOA, value=5)
        assert _rules(reverted["problems"])[0] == "reverts"

    def test_simulate_only_answers_a_no_intent_call_with_no_verdict(
        self, signer_with: t.Callable[[Switches], Signer], fake_w3: FakeW3
    ) -> None:
        """The bench's position: no verdict, and a revert shows in the diff alone."""
        signer = signer_with(TEST_INTERFACE)
        fake_w3.provider.logs = [_approval_log(10)]
        granted = signer.simulate("testchain", TOKEN, data=TOKEN_CALL)
        assert (granted["fits_intent"], granted["problems"]) == (None, [])
        fake_w3.provider.status = "0x0"
        fake_w3.provider.error = {"message": "execution reverted"}
        result = signer.simulate("testchain", EOA, value=5)
        assert result["ok"] is False
        assert result["fits_intent"] is None
        assert result["problems"] == []

    def test_a_capped_simulation_answers_as_the_send_would_under_simulate_only(
        self, signer_with: t.Callable[[Switches], Signer], fake_w3: FakeW3
    ) -> None:
        """A capped token is held even here, so its dry run gives a verdict."""
        signer = signer_with(TEST_INTERFACE)
        fake_w3.eth.contracts.add(EOA)
        fake_w3.provider.logs = [position_out_log(SAFE, TOKEN, EOA)]
        fake_w3.provider.status = "0x0"
        fake_w3.provider.error = {"message": "execution reverted"}
        result = signer.simulate(
            "testchain", TOKEN, data=TOKEN_CALL, intent=intent_module.Capped(None)
        )
        assert result["fits_intent"] is False
        assert _rules(result["problems"]) == ["reverts", "token-cap-positions"]

    def test_a_problem_is_the_reference_s_string(self, test_signer: Signer) -> None:
        """Each problem reads `intent gate: rule '<id>' (<detail>)`."""
        result = test_signer.simulate("testchain", EOA, value=5, intent=pay(EOA, 4))
        assert result["problems"] == [
            "intent gate: rule 'overspend' (native: spends 5, intent allows 4)"
        ]

    def test_bad_intent_and_unavailable_rpc(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """Neither yields a diff; both say why."""
        bad = test_signer.simulate("testchain", EOA, intent=[1])
        assert bad["fits_intent"] is False
        assert _rules(bad["problems"])[0] == "bad-intent"
        fake_w3.provider.unavailable = True
        down = test_signer.simulate("testchain", EOA)
        assert _rules(down["problems"])[0] == "simulation-unavailable"

    def test_needs_a_safe_on_the_safe_path(
        self, test_signer: Signer, app_config: AppConfig
    ) -> None:
        """No safe on the chain: the same refusal the send gives."""
        app_config.chains["testchain"].safe_address = None
        with pytest.raises(SignerError, match="no service safe"):
            test_signer.simulate("testchain", EOA)


class TestTools:
    """The MCP surface of the gate and the read tools."""

    async def test_safe_transaction_takes_an_intent(
        self, tools: dict[str, t.Callable], fake_w3: FakeW3
    ) -> None:
        """The tool forwards the intent to the gate."""
        result = await tools["safe_transaction"](
            "testchain", EOA, 5, intent=pay(EOA, 5)
        )
        assert result["tx_hash"].startswith("0x")
        with pytest.raises(SignerError, match="undeclared-recipient"):
            await tools["safe_transaction"](
                "testchain", EOA, 5, intent={"spend": {"native": "5"}}
            )

    async def test_preflight_runs_no_gate(
        self, tools: dict[str, t.Callable], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A value-moving call with no intent is permitted, and nothing simulated."""
        monkeypatch.setattr(
            intent_module, "simulate", lambda *a, **k: pytest.fail("simulated")
        )
        answer = await tools["preflight_transaction"]("testchain", EOA, 5)
        assert answer["permitted"] is True

    async def test_preflight_permits_a_call_that_would_revert(
        self, tools: dict[str, t.Callable], fake_w3: FakeW3
    ) -> None:
        """The guardrail permits these bytes; whether they revert is not asked."""
        fake_w3.provider.status = "0x0"
        fake_w3.provider.error = {"message": "execution reverted"}
        answer = await tools["preflight_transaction"](
            "testchain", TOKEN, data=TOKEN_CALL
        )
        assert answer["permitted"] is True
        assert fake_w3.provider.simulated == []

    async def test_simulate_transaction_tool(
        self, tools: dict[str, t.Callable]
    ) -> None:
        """The tool is Signer.simulate over the worker thread."""
        result = await tools["simulate_transaction"]("testchain", EOA, 5)
        assert result["native"] == "-5"

    async def test_read_tools(
        self,
        tools: dict[str, t.Callable],
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """chain_call, get_abi and decode_calldata reach the read helpers."""
        monkeypatch.setattr(
            chain_read, "chain_call", lambda w3, to, data: {"result": data}
        )
        monkeypatch.setattr(
            chain_read, "get_abi", lambda w3, address, chain, tables: {"a": address}
        )
        assert await tools["chain_call"]("testchain", EOA, "0x12") == {"result": "0x12"}
        assert await tools["get_abi"](EOA, chain="testchain") == {"a": EOA}
        decoded = await tools["decode_calldata"]("0x095ea7b3", chain="testchain")
        assert decoded["signature"] == "approve(address,uint256)"


def test_http_routes_take_an_intent(
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    make_app: t.Callable,
    fake_w3: FakeW3,
) -> None:
    """Skill scripts pass intents through the HTTP routes; one the call breaks is a 400."""
    app = make_app(test_signer, app_config, activity, token=TOKEN_TOKEN)
    headers = {"Authorization": f"Bearer {TOKEN_TOKEN}"}
    with TestClient(app, base_url="http://127.0.0.1:8716") as client:
        refused = client.post(
            "/safe-transaction",
            json={
                "chain": "testchain",
                "target": EOA,
                "value": 5,
                "intent": {"spend": {"native": 5}},
            },
            headers=headers,
        )
        sent = client.post(
            "/safe-transaction",
            json={
                "chain": "testchain",
                "target": EOA,
                "value": 5,
                "intent": pay(EOA, 5),
            },
            headers=headers,
        )
    assert refused.status_code == 400
    assert "undeclared-recipient" in refused.json()["detail"]
    assert sent.status_code == 200


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
@pytest.mark.parametrize("guarded", [False, True])
def test_the_marketplace_floor_holds_only_with_the_extra_rules(  # pylint: disable=too-many-arguments
    signer_with: t.Callable[[Switches], Signer],
    guard: Guard,
    fake_w3: FakeW3,
    market: str,
    switches: Switches,
    guarded: bool,
) -> None:
    """Pearl refuses an agent's marketplace call, guard or none; the test interface sends it."""
    signer = signer_with(switches)
    if guarded:
        signer.set_guard(guard)
    reason, _ = signer.check("testchain", market, via_safe=False, run_intent_gate=False)
    expected = guard_marketplace(market, "testchain")
    if switches.guardrail_extra_rules:
        assert reason == expected
        with pytest.raises(SignerError, match=re.escape(expected)):
            signer.send("testchain", market, data="0x")
        assert not fake_w3.eth.sent
    else:
        assert reason is None
        signer.send("testchain", market, data="0x")
        assert len(fake_w3.eth.sent) == 1


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
def test_restricted_mode_signs_a_raw_digest_only_without_the_extra_rules(
    signer_with: t.Callable[[Switches], Signer],
    restricted_guard: Guard,
    switches: Switches,
) -> None:
    """The test interface signs any digest in restricted mode; Pearl refuses it."""
    signer = signer_with(switches)
    signer.set_guard(restricted_guard)
    digest = b"\x11" * 32
    if switches.guardrail_extra_rules:
        with pytest.raises(SignerError, match=re.escape(GUARD_RAW_DIGEST)):
            signer.sign_digest(digest)
    else:
        signature = signer.sign_digest(digest)
        recovered = Account._recover_hash(  # pylint: disable=protected-access
            digest, signature=bytes.fromhex(signature.removeprefix("0x"))
        )
        assert recovered == signer.address


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
def test_the_payment_token_approve_rule_holds_only_with_the_extra_rules(
    signer_with: t.Callable[[Switches], Signer],
    restricted_guard: Guard,
    monkeypatch: pytest.MonkeyPatch,
    switches: Switches,
) -> None:
    """Pearl admits a payment token's approve to its tracker; off, the whitelist decides."""
    tracker = "0x" + "ee" * 20
    monkeypatch.setattr(
        guard_module, "token_approve_targets", lambda chain: {TOKEN: tracker}
    )
    signer = signer_with(switches)
    signer.set_guard(restricted_guard)
    approve = (
        "0x" + APPROVE_SELECTOR + abi_encode(["address", "uint256"], [tracker, 5]).hex()
    )
    reason, _ = signer.check("testchain", TOKEN, data=approve, run_intent_gate=False)
    if switches.guardrail_extra_rules:
        assert reason is None
    else:
        # the whitelist is tried against the approve's spender first (B21), so
        # the refusal names the tracker rather than the token
        assert reason == guard_not_allowed(tracker, "testchain")
