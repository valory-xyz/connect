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

"""Payload ids: a safe send bound to the call a permitted preflight checked."""

import hashlib
import json
import typing as t
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from connect import texts
from connect.activity import ActivityLog
from connect.config import AppConfig
from connect.payloads import PayloadRefused, PayloadStore, SafeCall
from connect.signer import Signer
from connect.switches import PRODUCTION, Switches, TEST_INTERFACE

from tests.conftest import (
    FakeW3,
    TOKEN_EXPIRES_AT,
    audit_entries,
    mcp_call,
    rpc_message,
    tool_answer,
    tool_error,
)

WORKSPACE = "payload-test-token"  # nosec B105
RECIPIENT = "0x" + "aa" * 20
OTHER = "0x" + "bb" * 20
SAFE = "0x" + "22" * 20  # the test chain's service safe
CALL = SafeCall.of("testchain", RECIPIENT, 5, "0xabcd")


class Clock:
    """A clock a test moves by hand."""

    def __init__(self) -> None:
        """Start at zero."""
        self.now = 0.0

    def __call__(self) -> float:
        """Return the current time."""
        return self.now


def _refusal(store: PayloadStore, *args: t.Any, **kwargs: t.Any) -> PayloadRefused:
    """Return the refusal `redeem` raises for `args`."""
    with pytest.raises(PayloadRefused) as refused:
        store.redeem(*args, **kwargs)
    return refused.value


def test_the_id_is_the_sha256_of_the_call_s_canonical_json() -> None:
    """A client can compute the id itself from the call it preflighted."""
    canonical = (
        '{"chain":"testchain","data":"0xabcd","operation":0,'
        f'"target":"{RECIPIENT}","value":"5"}}'
    )
    assert CALL.payload_id == hashlib.sha256(canonical.encode()).hexdigest()


def test_spellings_of_the_same_bytes_share_one_id() -> None:
    """A `0X` prefix, upper-case hex and a checksummed address change no byte."""
    same = SafeCall.of("testchain", RECIPIENT.upper().replace("0X", "0x"), 5, "0XABCD")
    assert same == CALL
    assert same.payload_id == CALL.payload_id
    assert SafeCall.of("testchain", RECIPIENT, 0, None).data == "0x"


@pytest.mark.parametrize(
    ("other", "differ"),
    [
        (SafeCall.of("gnosis", RECIPIENT, 5, "0xabcd"), ["chain"]),
        (SafeCall.of("testchain", OTHER, 5, "0xabcd"), ["target"]),
        (SafeCall.of("testchain", RECIPIENT, 6, "0xabcd"), ["value"]),
        (SafeCall.of("testchain", RECIPIENT, 5, "0xabce"), ["data"]),
        (SafeCall.of("testchain", RECIPIENT, 5, "0xabcd", operation=1), ["operation"]),
        (SafeCall.of("testchain", OTHER, 6, "0xabcd"), ["target", "value"]),
    ],
)
def test_each_field_is_part_of_the_id(other: SafeCall, differ: list[str]) -> None:
    """Any field changed is another call, with another id, and is named."""
    assert other.payload_id != CALL.payload_id
    assert CALL.differs(other) == differ


def test_an_issued_id_sends_its_call_once() -> None:
    """Issued, redeemed once; a second send without the first's request id is refused."""
    store = PayloadStore()
    pid = store.issue("tok", CALL)
    assert pid == CALL.payload_id
    store.redeem("tok", pid, CALL, None)
    refused = _refusal(store, "tok", pid, CALL, None)
    assert refused.rule == "payload-spent"
    assert str(refused) == texts.payload_refusal("payload-spent", texts.PAYLOAD_SPENT)


def test_a_retry_passes_only_while_the_signer_holds_its_request() -> None:
    """A repeated request id the signer holds sends nothing new; once gone, spent."""
    store = PayloadStore()
    pid = store.issue("tok", CALL)
    held = {"r1"}
    store.redeem("tok", pid, CALL, "r1", held=held.__contains__)
    store.redeem("tok", pid, CALL, "r1", held=held.__contains__)
    assert _refusal(store, "tok", pid, CALL, "r2").rule == "payload-spent"
    assert _refusal(store, "tok", pid, CALL, None).rule == "payload-spent"
    held.clear()  # the signer no longer holds it: a repeat could send again
    refused = _refusal(store, "tok", pid, CALL, "r1", held=held.__contains__)
    assert refused.rule == "payload-spent"
    assert _refusal(store, "tok", pid, CALL, "r1").rule == "payload-spent"


def test_a_chain_name_s_case_is_one_call() -> None:
    """`Gnosis` and `gnosis` are one call and one id, as the signer reads them."""
    upper = SafeCall.of("TestChain", RECIPIENT, 5, "0xabcd")
    assert upper == CALL
    assert upper.payload_id == CALL.payload_id
    store = PayloadStore()
    store.redeem("tok", store.issue("tok", upper), CALL, None)


def test_an_unknown_id_is_refused() -> None:
    """Only an id a permitted preflight issued binds a send."""
    refused = _refusal(PayloadStore(), "tok", CALL.payload_id, CALL, None)
    assert refused.rule == "payload-unknown"
    assert str(refused).endswith(texts.NOT_SENT_SUFFIX)


def test_ids_are_kept_per_token() -> None:
    """Another token's preflight issues nothing this token may send by."""
    store = PayloadStore()
    pid = store.issue("one", CALL)
    assert _refusal(store, "two", pid, CALL, None).rule == "payload-unknown"
    assert _refusal(store, None, pid, CALL, None).rule == "payload-unknown"
    store.redeem("one", pid, CALL, None)


def test_a_call_other_than_the_one_checked_is_refused_by_name() -> None:
    """The id binds its call: a changed field is named, and the id stays unspent."""
    store = PayloadStore()
    pid = store.issue("tok", CALL)
    changed = SafeCall.of("testchain", RECIPIENT, 6, "0xabcd")
    refused = _refusal(store, "tok", pid, changed, None)
    assert refused.rule == "payload-mismatch"
    assert str(refused) == texts.payload_refusal(
        "payload-mismatch", texts.payload_mismatch(["value"])
    )
    store.redeem("tok", pid, CALL, None)


def test_an_expired_id_leaves_no_empty_token_map() -> None:
    """Deleting a token's last id, on expiry, deletes its map too."""
    clock = Clock()
    store = PayloadStore(clock=clock, ttl=10)
    pid = store.issue("tok", CALL)
    clock.now = 10
    _refusal(store, "tok", pid, CALL, None)
    assert not store._issued  # pylint: disable=protected-access


def test_an_id_expires() -> None:
    """Past its expiry an id is refused and forgotten."""
    clock = Clock()
    store = PayloadStore(clock=clock, ttl=10)
    pid = store.issue("tok", CALL)
    clock.now = 10
    assert _refusal(store, "tok", pid, CALL, None).rule == "payload-expired"
    assert _refusal(store, "tok", pid, CALL, None).rule == "payload-unknown"


def test_a_held_retry_outlives_the_id_s_expiry() -> None:
    """Replay-only whatever its age; an unheld or fresh send past it is expired."""
    clock = Clock()
    store = PayloadStore(clock=clock, ttl=300)
    pid = store.issue("tok", CALL)
    assert store.redeem("tok", pid, CALL, "r1") is False
    clock.now = 301
    assert store.redeem("tok", pid, CALL, "r1", held={"r1"}.__contains__) is True
    refused = _refusal(store, "tok", pid, CALL, "r1")  # no longer held
    assert refused.rule == "payload-expired"
    assert str(refused) == texts.payload_refusal(
        "payload-expired", texts.PAYLOAD_EXPIRED
    )
    unspent = store.issue("tok", SafeCall.of("testchain", RECIPIENT, 6, "0x"))
    clock.now = 700
    late = SafeCall.of("testchain", RECIPIENT, 6, "0x")
    held = {"r2"}.__contains__
    assert _refusal(store, "tok", unspent, late, "r2", held=held).rule == (
        "payload-expired"
    )


def test_a_fresh_preflight_issues_the_id_afresh() -> None:
    """Preflighting a spent call again permits one more send, with a new expiry."""
    clock = Clock()
    store = PayloadStore(clock=clock, ttl=10)
    pid = store.issue("tok", CALL)
    store.redeem("tok", pid, CALL, None)
    clock.now = 9
    assert store.issue("tok", CALL) == pid
    clock.now = 15
    store.redeem("tok", pid, CALL, None)


def _call_of(value: int) -> SafeCall:
    """Return a distinct call per value."""
    return SafeCall.of("testchain", RECIPIENT, value, "0x")


def test_a_token_keeps_at_most_its_limit() -> None:
    """A token's oldest id is dropped for room, and then reads as unknown."""
    store = PayloadStore(per_token=2)
    first = store.issue("tok", CALL)
    store.issue("tok", _call_of(6))
    store.issue("tok", _call_of(7))
    assert _refusal(store, "tok", first, CALL, None).rule == "payload-unknown"


def test_one_token_s_preflights_never_evict_another_s() -> None:
    """A child token flooding preflights drops only its own ids.

    The flood is far past the whole store's limit, which a single
    oldest-first queue would have answered by dropping the parent's id.
    """
    store = PayloadStore(per_token=4, limit=4)
    parent = store.issue("parent", CALL)
    for value in range(50):
        store.issue("child", _call_of(value))
    store.redeem("parent", parent, CALL, None)


def test_the_whole_store_drops_expired_ids_first() -> None:
    """Past the global limit an expired id goes before any live one."""
    clock = Clock()
    store = PayloadStore(clock=clock, ttl=10, per_token=10, limit=2)
    store.issue("old", _call_of(1))
    clock.now = 5
    live = store.issue("live", CALL)
    clock.now = 12  # `old`'s id has expired, `live`'s has not
    store.issue("new", _call_of(2))
    store.redeem("live", live, CALL, None)
    assert _refusal(store, "old", _call_of(1).payload_id, _call_of(1), None).rule == (
        "payload-unknown"
    )


def test_the_whole_store_then_drops_from_the_token_holding_most() -> None:
    """With nothing expired, the token holding the most ids gives up its oldest."""
    store = PayloadStore(per_token=10, limit=3)
    small = store.issue("small", CALL)
    big = [store.issue("big", _call_of(v)) for v in (1, 2)]
    store.issue("big", _call_of(3))
    store.redeem("small", small, CALL, None)
    assert _refusal(store, "big", big[0], _call_of(1), None).rule == "payload-unknown"
    store.redeem("big", big[1], _call_of(2), None)


def test_an_id_is_read_in_any_case() -> None:
    """The id is hex: case and surrounding blanks are not part of it."""
    store = PayloadStore()
    pid = store.issue("tok", CALL)
    store.redeem("tok", f" {pid.upper()} ", CALL, None)


# through the transport, at the switch positions


def _app(
    make_app: t.Callable,
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    switches: Switches,
) -> TestClient:
    """Return a client over the real app at `switches`."""
    app = make_app(
        test_signer, app_config, activity, token=WORKSPACE, switches=switches
    )
    return TestClient(app, base_url="http://127.0.0.1:8716")


@pytest.fixture(name="client")
def client_fixture(
    make_app: t.Callable,
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
) -> t.Iterator[TestClient]:
    """HTTP client over the real app as Pearl runs it."""
    with _app(make_app, test_signer, app_config, activity, PRODUCTION) as client:
        yield client


def _call(
    client: TestClient, tool: str, arguments: dict, token: str = WORKSPACE
) -> t.Any:
    """Call one tool through the real `/mcp` mount."""
    return mcp_call(client, token, "tools/call", {"name": tool, "arguments": arguments})


def _error(
    client: TestClient, tool: str, arguments: dict, token: str = WORKSPACE
) -> str:
    """Return the error text a tool call reads through the transport."""
    return tool_error(rpc_message(_call(client, tool, arguments, token)))


SEND = {"chain": "testchain", "target": RECIPIENT, "value": "5", "data": "0xabcd"}


def test_a_permitted_preflight_answers_the_id_and_the_send_uses_it(
    client: TestClient, fake_w3: FakeW3
) -> None:
    """Preflight, then send by its id: the call goes once, a second send is refused."""
    answer = tool_answer(_call(client, "preflight_transaction", SEND))
    assert answer == {"permitted": True, "payload_id": CALL.payload_id}
    sent = tool_answer(
        _call(client, "safe_transaction", {**SEND, "payload_id": CALL.payload_id})
    )
    assert sent["tx_hash"].startswith("0x")
    assert len(fake_w3.eth.sent) == 1
    again = _error(client, "safe_transaction", {**SEND, "payload_id": CALL.payload_id})
    assert again == texts.payload_refusal("payload-spent", texts.PAYLOAD_SPENT)
    assert len(fake_w3.eth.sent) == 1


def test_a_send_that_differs_from_its_preflight_is_not_sent(
    client: TestClient, fake_w3: FakeW3, store_path: Path
) -> None:
    """The refusal names the field that changed, and is audited with its rule."""
    tool_answer(_call(client, "preflight_transaction", SEND))
    text = _error(
        client,
        "safe_transaction",
        {**SEND, "value": "6", "payload_id": CALL.payload_id},
    )
    assert text == texts.payload_refusal(
        "payload-mismatch", texts.payload_mismatch(["value"])
    )
    assert not fake_w3.eth.sent
    refusals = [e for e in audit_entries(store_path) if e["kind"] == "refusal"]
    assert refusals[-1]["rule"] == "payload-mismatch"
    assert refusals[-1]["value"] == "6"
    # the signer's refusal shape: every rule, and the text the caller read
    assert refusals[-1]["rules"] == ["payload-mismatch"]
    assert refusals[-1]["reason"] == text


def test_a_refused_preflight_issues_no_id(client: TestClient) -> None:
    """Only a permitted call gets an id: a refusal answers what it always did."""
    answer = tool_answer(
        _call(client, "preflight_transaction", {"chain": "testchain", "target": SAFE})
    )
    assert answer == {"permitted": False, "rule": texts.GUARD_NO_SELF_CALL}


def test_an_id_issued_to_another_token_is_unknown(
    client: TestClient, fake_w3: FakeW3
) -> None:
    """A minted child token cannot send by its parent's preflight."""
    child = client.post(
        "/tokens",
        json={"scopes": ["read", "tx"], "expires_at": TOKEN_EXPIRES_AT},
        headers={"Authorization": f"Bearer {WORKSPACE}"},
    ).json()["token"]
    tool_answer(_call(client, "preflight_transaction", SEND))
    text = _error(
        client, "safe_transaction", {**SEND, "payload_id": CALL.payload_id}, child
    )
    assert text == texts.payload_refusal("payload-unknown", texts.PAYLOAD_UNKNOWN)
    assert not fake_w3.eth.sent


def test_a_send_with_no_id_is_unchanged(client: TestClient, fake_w3: FakeW3) -> None:
    """The id is opt-in: a send without one is held to what it always was."""
    tool_answer(_call(client, "safe_transaction", SEND))
    assert len(fake_w3.eth.sent) == 1


@pytest.mark.parametrize("payload_id", ["nope", 5, {"not": "an id"}, None])
def test_the_test_interface_has_no_payload_ids(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    make_app: t.Callable,
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    fake_w3: FakeW3,
    caplog: pytest.LogCaptureFixture,
    payload_id: t.Any,
) -> None:
    """Off, as in the reference: no id answered, and one sent, of any type, is unread.

    It is dropped and logged as an argument the tool does not read, as an
    unknown argument always is, never refused by its type.
    """
    with _app(make_app, test_signer, app_config, activity, TEST_INTERFACE) as client:
        answer = tool_answer(_call(client, "preflight_transaction", SEND))
        assert answer == {"permitted": True}
        caplog.clear()
        tool_answer(
            _call(client, "safe_transaction", {**SEND, "payload_id": payload_id})
        )
    assert len(fake_w3.eth.sent) == 1
    assert "ignored ['payload_id'] on safe_transaction" in caplog.text


def test_pearl_refuses_a_payload_id_that_is_not_a_string(
    client: TestClient, fake_w3: FakeW3
) -> None:
    """On, the argument is read, so a non-string id is malformed input."""
    text = _error(client, "safe_transaction", {**SEND, "payload_id": 5})
    assert text.startswith("invalid request")
    assert "payload_id" in text
    assert not fake_w3.eth.sent


@pytest.mark.parametrize("switches", [PRODUCTION, TEST_INTERFACE])
def test_payload_id_is_never_published(  # pylint: disable=too-many-arguments
    make_app: t.Callable,
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    switches: Switches,
) -> None:
    """The listing stays the reference's in both positions; the skill documents it."""
    with _app(make_app, test_signer, app_config, activity, switches) as client:
        listing = rpc_message(mcp_call(client, WORKSPACE, "tools/list", {}))
    tools = {tool["name"]: tool for tool in listing["result"]["tools"]}
    assert "payload_id" not in json.dumps(tools["safe_transaction"]["inputSchema"])
