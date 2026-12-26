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

"""The `mech_call` record each MechService.request and mech_result call logs."""

import io
import json
import logging
import threading
import time
import typing as t
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp.server.fastmcp import FastMCP
from mech_client import DeliveryResult, FAULT_MECH, OffchainRequestRejected, RunFailure
from web3.datastructures import AttributeDict

from connect import call_log
from connect import mech as mech_module
from connect import mech_allowances as allowances_module
from connect import mech_timing
from connect import mech_types as mech_types_module
from connect.mech import MechService
from connect.mech_types import MechDeliveryFailed, MechError, MechNotSent, MechRefused
from connect.signer import SignerError

from tests.conftest import (
    CALL_ID,
    Clock,
    FakeW3,
    SESSION_ID,
    audit_entries,
    mech_call_records,
)
from tests.test_settings_guard import (
    FakeMarketplaceService,
    OTHER,
    UnreachableWatcher,
)


class TimedMarketplace(FakeMarketplaceService):
    """The fake marketplace, reporting mech-client's phase events as it goes."""

    def __init__(self) -> None:
        """Initialize, with nothing holding a send."""
        super().__init__()
        self.hold: threading.Event | None = None
        self.ledger_api: t.Any = None  # what the on-chain watch reads
        self.held = threading.Event()

    async def send_request(self, **kwargs: object) -> dict:
        """Report request_id and posted, then the polls of an answer seen at once."""
        on_phase = t.cast(t.Callable[[str, float], None] | None, kwargs["on_phase"])
        if self.hold is not None:
            self.held.set()
            self.hold.wait(10)
        logging.getLogger("mech_client.services").info("posting the request")
        if (
            on_phase is not None
            and kwargs.get("use_offchain")
            and self.raises_before_signing is None
        ):
            on_phase("request_id", time.monotonic())
        answer = await super().send_request(**kwargs)
        if on_phase is not None:
            on_phase("posted", time.monotonic())
            if answer.get("deliveries"):
                on_phase("poll_answered", time.monotonic())
                on_phase("result_fetched", time.monotonic())
        return answer


@pytest.fixture(name="patched_mech")
def patched_mech_fixture(
    monkeypatch: pytest.MonkeyPatch, fake_w3: FakeW3
) -> TimedMarketplace:
    """Build every MechService marketplace as the timed fake."""
    fake = TimedMarketplace()
    fake.prepaid.ledger_api = SimpleNamespace(api=fake_w3)

    def _construct(**kwargs: object) -> TimedMarketplace:
        fake.signer = kwargs.get("signer")
        fake.safe_address = t.cast(str, kwargs.get("safe_address"))
        return fake

    monkeypatch.setattr(mech_module, "MarketplaceService", _construct)
    monkeypatch.setattr(allowances_module, "DepositService", fake.prepaid.built)
    monkeypatch.setattr(
        mech_types_module, "OffchainDeliveryWatcher", UnreachableWatcher
    )
    return fake


def ask(mech_service: MechService, **kwargs: t.Any) -> dict:
    """Send the standard off-chain request to OTHER on the test chain."""
    return mech_service.request(
        "q",
        "prediction-online",
        chain="testchain",
        priority_mech=OTHER,
        top_up_budget=None,
        **kwargs,
    )


def test_mech_call_record_answered(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """One record with every phase of an off-chain call, both ids and attempt 1."""
    ask(mech_service, request_id=CALL_ID, session_id=SESSION_ID)
    (record,) = mech_call_records(log_lines)
    assert {k: v for k, v in record.items() if k not in ("phases_ms", "total_ms")} == {
        "session_id": SESSION_ID,
        "call_id": CALL_ID,
        "attempt": 1,
        "chain": "testchain",
        "mech": OTHER,
        "tool": "prediction-online",
        "offchain": True,
        "request_ids": ["ab"],
        "outcome": "answered",
        "failed_phase": None,
        "mech_times": None,
    }
    assert list(record["phases_ms"]) == [
        "price_lookup",
        "mech_report",
        "balance_read",
        "nonce_wait",
        "request_id",
        "send",
        "to_answer_poll",
        "result_fetch",
    ]
    assert all(isinstance(ms, int) and ms >= 0 for ms in record["phases_ms"].values())
    assert record["total_ms"] >= 0


def test_mech_client_lines_carry_ids(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """mech-client's own lines inside a call carry the call's ids; later lines none."""
    ask(mech_service, request_id=CALL_ID, session_id=SESSION_ID)
    logging.getLogger("agent").info("after the call")
    out = log_lines.getvalue().splitlines()
    assert f"posting the request [session={SESSION_ID} call={CALL_ID}]" in out
    assert out[-1] == "after the call"


def test_mech_times_reach_the_record(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """The mech's own inference times, when its delivery carries them."""
    patched_mech.result["deliveries"] = {
        "ab": DeliveryResult(
            request_id="ab",
            data={
                "answer": "42",
                "inference_started_at": 5,
                "inference_finished_at": 9,
            },
            url=None,
        )
    }
    ask(mech_service)
    assert mech_call_records(log_lines)[0]["mech_times"] == {
        "inference_started_at": 5,
        "inference_finished_at": 9,
    }


@pytest.mark.parametrize(
    ("session_id", "expected"),
    [(None, None), ("connect-not-a-uuid", None), (SESSION_ID.upper(), None)],
)
def test_mech_request_drops_bad_session_id(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    session_id: str | None,
    expected: str | None,
) -> None:
    """A missing or malformed session id is dropped; the call goes ahead."""
    out = ask(mech_service, request_id=CALL_ID, session_id=session_id)
    assert out["delivery_results"] == {"ab": {"answer": "42"}}
    (record,) = mech_call_records(log_lines)
    assert (record["session_id"], record["call_id"]) == (expected, CALL_ID)
    assert f"[call={CALL_ID}]" in log_lines.getvalue()


def test_chat_mech_call_record(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """The Overview chat sends no ids: its record has neither, and its lines no suffix."""
    ask(mech_service)
    (record,) = mech_call_records(log_lines)
    assert (record["session_id"], record["call_id"], record["attempt"]) == (
        None,
        None,
        1,
    )
    assert "[session=" not in log_lines.getvalue()
    assert "[call=" not in log_lines.getvalue()


def test_mech_call_record_not_sent(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """A price over the caller's cap is not sent: named, with the phases it reached."""
    with pytest.raises(MechNotSent):
        ask(mech_service, max_payment=1)
    (record,) = mech_call_records(log_lines)
    assert record["outcome"] == "not_sent"
    assert record["failed_phase"] == "price_lookup"
    assert list(record["phases_ms"]) == ["price_lookup"]
    assert record["request_ids"] == []


def test_mech_call_record_refused(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """A guardrail refusal before payment is `refused`, in the phase it hit."""
    patched_mech.raises_before_signing = SignerError(
        "guardrail: rule 'raw-digest': no digest signing here"
    )
    with pytest.raises(MechError):
        ask(mech_service)
    (record,) = mech_call_records(log_lines)
    assert record["outcome"] == "refused"
    assert record["failed_phase"] == "request_id"
    assert "send" not in record["phases_ms"]


def test_a_chat_content_refusal_is_refused(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """The chat tool's content rule refuses before any phase."""
    with pytest.raises(MechNotSent):
        mech_service.request(
            json.dumps([{"role": "user", "content": {"image": "x"}}]),
            "chat",
            chain="testchain",
            priority_mech=OTHER,
            top_up_budget=None,
        )
    (record,) = mech_call_records(log_lines)
    assert (record["outcome"], record["failed_phase"], record["phases_ms"]) == (
        "refused",
        None,
        {},
    )


def test_mech_call_record_failed_after_send(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """A failure once the POST may have reached the mech is `failed`."""
    patched_mech.raises_after_signing = RuntimeError("connection reset")
    with pytest.raises(MechError):
        ask(mech_service)
    (record,) = mech_call_records(log_lines)
    assert record["outcome"] == "failed"
    assert record["failed_phase"] == "send"  # signed; the POST never answered
    assert record["request_ids"]  # the id kept pending, to collect later


def test_mech_call_record_timed_out(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """Ids still pending when the wait ended: `timed_out`, no result_fetch."""
    patched_mech.result = {"request_ids": ["ab"], "deliveries": {}}
    out = ask(mech_service, request_id=CALL_ID, session_id=SESSION_ID)
    assert out["pending_request_ids"] == ["ab"]
    (record,) = mech_call_records(log_lines)
    assert record["outcome"] == "timed_out"
    assert record["request_ids"] == ["ab"]
    assert "result_fetch" not in record["phases_ms"]


class _Watcher:
    """A watcher whose second poll answers, reporting as mech-client does."""

    delivered: dict = {"answer": "late"}
    endpoint: t.Any = None

    def __init__(self, *args: t.Any, on_phase: t.Any = None, **_: t.Any) -> None:
        """Keep the callback and the first argument (the off-chain endpoint)."""
        _Watcher.endpoint = args[0]
        self.on_phase = on_phase

    async def watch(self, request_ids: list, **_kwargs: t.Any) -> dict:
        """Poll once empty, then answer."""
        for event in ("poll_empty", "poll_answered", "result_fetched"):
            self.on_phase(event, time.monotonic())
        return {"ab": DeliveryResult("ab", dict(self.delivered), None)}


WATCH_PHASES = ["to_last_empty_poll", "to_answer_poll", "result_fetch"]


def _no_second_metadata_read(service_id: int) -> str:
    """Fail a watch that reads the metadata again: the request's read named the url."""
    raise AssertionError(f"the metadata of service {service_id} was read again")


def test_mech_result_record_keeps_ids(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A later mech_result logs its own record under the request's ids, next attempt."""
    patched_mech.result = {"request_ids": ["ab"], "deliveries": {}}
    ask(mech_service, request_id=CALL_ID, session_id=SESSION_ID)
    patched_mech.tool_manager.get_offchain_url = _no_second_metadata_read
    monkeypatch.setattr(mech_types_module, "OffchainDeliveryWatcher", _Watcher)
    monkeypatch.setattr(_Watcher, "endpoint", None)
    report = mech_service.result("ab")
    assert report["delivered"] is True
    # the watch polls the URL the request recorded, not a fresh metadata read
    assert patched_mech.metadata is not None
    assert _Watcher.endpoint == patched_mech.metadata["url"]
    first, collected = mech_call_records(log_lines)
    assert first["outcome"] == "timed_out"
    assert {
        k: collected[k]
        for k in ("session_id", "call_id", "attempt", "outcome", "request_ids", "mech")
    } == {
        "session_id": SESSION_ID,
        "call_id": CALL_ID,
        "attempt": 2,
        "outcome": "answered",
        "request_ids": ["ab"],
        "mech": OTHER,
    }
    assert list(collected["phases_ms"]) == [
        "to_last_empty_poll",
        "to_answer_poll",
        "result_fetch",
    ]
    assert (
        log_lines.getvalue()
        .splitlines()[-1]
        .endswith(f" [session={SESSION_ID} call={CALL_ID}]")
    )


def test_a_mech_result_with_no_delivery_yet_is_timed_out(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A watch that ends with nothing is the mech_result's `timed_out`."""
    patched_mech.result = {"request_ids": ["ab"], "deliveries": {}}
    ask(mech_service)

    async def nothing(*args: object) -> dict:
        return {}

    monkeypatch.setattr(MechService, "_watch", staticmethod(nothing))
    assert mech_service.result("ab")["delivered"] is False
    assert mech_call_records(log_lines)[-1]["outcome"] == "timed_out"


def test_a_mech_result_whose_watch_fails_is_failed(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A watch that raises still leaves its record."""
    patched_mech.result = {"request_ids": ["ab"], "deliveries": {}}
    ask(mech_service)

    async def broken(*args: object) -> dict:
        raise RuntimeError("gateway down")

    monkeypatch.setattr(MechService, "_watch", staticmethod(broken))
    with pytest.raises(MechError):
        mech_service.result("ab")
    assert mech_call_records(log_lines)[-1]["outcome"] == "failed"


def test_mech_call_record_replayed_attempt(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """The same call id again is answered from the ledger: `replayed`, attempt 2."""
    for _ in range(2):
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            request_id=CALL_ID,
            top_up_budget=None,
        )
    first, again = mech_call_records(log_lines)
    assert (first["outcome"], first["attempt"], first["offchain"]) == (
        "answered",
        1,
        False,
    )
    assert "request_id" not in first["phases_ms"]  # on-chain: nothing signed
    assert (again["outcome"], again["attempt"]) == ("replayed", 2)
    # the ledger's answer names what no plan of this call did
    assert (again["chain"], again["mech"]) == ("testchain", OTHER)
    assert len(patched_mech.calls) == 1


def test_mech_call_record_in_flight(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """The same call id while the first is still running: `refused`, attempt 2."""
    patched_mech.hold = threading.Event()
    first = threading.Thread(
        target=ask, args=(mech_service,), kwargs={"request_id": CALL_ID}
    )
    first.start()
    assert patched_mech.held.wait(10)
    with pytest.raises(MechError, match="already in flight"):
        ask(mech_service, request_id=CALL_ID)
    patched_mech.hold.set()
    first.join(10)
    refused, answered = mech_call_records(log_lines)
    assert (refused["outcome"], refused["attempt"]) == ("refused", 2)
    assert (answered["outcome"], answered["attempt"]) == ("answered", 1)


async def test_mech_request_passes_the_session_id_on(
    make_mcp: t.Callable[..., FastMCP],
    mech_service: MechService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The MCP tool hands its `session_id` to MechService, which checks it."""
    seen: dict = {}

    def request(*args: t.Any, **kwargs: t.Any) -> dict:
        seen.update(kwargs)
        return {"chain": "testchain"}

    monkeypatch.setattr(mech_service, "request", request)
    manager = make_mcp()._tool_manager  # pylint: disable=protected-access
    tools = {tool.name: tool.fn for tool in manager.list_tools()}
    await tools["mech_request"]("q", "t", "testchain", session_id=SESSION_ID)
    assert seen["session_id"] == SESSION_ID


def test_a_pending_delivery_keeps_the_call_s_ids(
    mech_service: MechService, patched_mech: TimedMarketplace
) -> None:
    """What a later mech_result logs under comes from the request it collects."""
    patched_mech.result = {
        "request_ids": ["ab"],
        "deliveries": {},
        "receipt": AttributeDict({"blockNumber": 1}),
    }
    ask(mech_service, request_id=CALL_ID, session_id=SESSION_ID)
    pending = mech_service._pending["ab"]  # pylint: disable=protected-access
    assert (pending.session_id, pending.call_id) == (SESSION_ID, CALL_ID)


def test_the_launch_check_reads_through_the_read_only_service(
    mech_service: MechService, patched_mech: TimedMarketplace
) -> None:
    """The price and the endpoint come from the reader, which needs no safe."""
    patched_mech.tool_manager.get_offchain_url = lambda service_id: (
        f"https://mech.example/{service_id}"
    )
    service_id = mech_service.priced_service_id("testchain", OTHER)
    assert service_id == patched_mech.info[1]
    assert mech_service.offchain_url("testchain", service_id) == (
        f"https://mech.example/{service_id}"
    )
    assert patched_mech.safe_address is None  # built as the read-only service


def test_a_mech_s_refusal_is_refused(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """A mech that refused the posted request: nothing paid, `refused`."""
    patched_mech.raises = OffchainRequestRejected(
        "HTTP 402",
        request_id="0x01",
        nonce=5,
        status=402,
        reason="Payment Required",
        unsent=[],
    )
    with pytest.raises(MechRefused):
        ask(mech_service)
    (record,) = mech_call_records(log_lines)
    assert record["outcome"] == "refused"


def test_a_not_sent_after_planning_is_not_sent(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A planned request whose nonce read failed paid nothing: `not_sent`."""

    def down(*_args: t.Any) -> int:
        raise ConnectionError("no RPC")

    monkeypatch.setattr(mech_module, "read_map_nonces", down)
    with pytest.raises(MechNotSent):
        ask(mech_service)
    (record,) = mech_call_records(log_lines)
    assert (record["outcome"], record["failed_phase"]) == ("not_sent", "nonce_wait")


def test_any_failure_before_planning_is_not_sent(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """Whatever raised before the plan, nothing was paid."""

    def broken(mech: str, document: t.Any) -> dict:
        raise RuntimeError("executor shut down")

    patched_mech.tool_manager.mech_report_or_terms = broken
    with pytest.raises(RuntimeError):
        ask(mech_service)
    (record,) = mech_call_records(log_lines)
    assert (record["outcome"], record["failed_phase"]) == ("not_sent", "mech_report")


def test_the_record_names_the_chain_the_call_resolved(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """A call naming no chain is recorded on the one it was sent on."""
    mech_service.request(
        "q", "prediction-online", priority_mech=OTHER, top_up_budget=None
    )
    assert mech_call_records(log_lines)[0]["chain"] == "testchain"


def test_the_attempt_count_is_bounded_like_the_ledger(
    mech_service: MechService, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The oldest call id is forgotten first; a repeat moves its id to the newest."""
    monkeypatch.setattr(mech_timing, "MAX_CACHED_REQUESTS", 2)
    attempt = mech_service._next_attempt  # pylint: disable=protected-access
    assert [attempt("a"), attempt("b"), attempt("a"), attempt("c")] == [1, 1, 2, 1]
    assert attempt("b") == 1  # evicted
    assert attempt("a") == 1  # evicted by "b"


def test_a_delivery_the_resumed_watch_collects_is_in_the_request_s_record(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The usual live path: the send's short wait ends, the resumed watch answers."""
    patched_mech.result = {"request_ids": ["ab"], "deliveries": {}}
    patched_mech.tool_manager.get_offchain_url = _no_second_metadata_read
    monkeypatch.setattr(mech_types_module, "OffchainDeliveryWatcher", _Watcher)
    out = ask(mech_service, request_id=CALL_ID)
    assert out["delivery_results"] == {"ab": {"answer": "late"}}
    (record,) = mech_call_records(log_lines)
    assert record["outcome"] == "answered"
    assert list(record["phases_ms"]) == [
        "price_lookup",
        "mech_report",
        "balance_read",
        "nonce_wait",
        "request_id",
        "send",
        *WATCH_PHASES,
    ]


def test_a_replay_still_waiting_is_replayed_not_timed_out(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A replay whose delivery has not come yet still answers from the ledger."""
    patched_mech.result = {"request_ids": ["ab"], "deliveries": {}}
    ask(mech_service, request_id=CALL_ID)

    async def nothing(*args: object) -> dict:
        return {}

    monkeypatch.setattr(MechService, "_watch", staticmethod(nothing))
    again = ask(mech_service, request_id=CALL_ID)
    assert again["pending_request_ids"] == ["ab"]
    assert mech_call_records(log_lines)[-1]["outcome"] == "replayed"


def test_a_mech_result_record_carries_the_mech_s_times(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Inference times a late delivery carries reach the mech_result record."""
    patched_mech.result = {"request_ids": ["ab"], "deliveries": {}}
    ask(mech_service)
    patched_mech.tool_manager.get_offchain_url = _no_second_metadata_read
    monkeypatch.setattr(
        _Watcher,
        "delivered",
        {"answer": "late", "inference_started_at": 5, "inference_finished_at": 9},
    )
    monkeypatch.setattr(mech_types_module, "OffchainDeliveryWatcher", _Watcher)
    mech_service.result("ab")
    assert mech_call_records(log_lines)[-1]["mech_times"] == {
        "inference_started_at": 5,
        "inference_finished_at": 9,
    }


def test_an_on_chain_call_records_its_send_and_its_watch(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On-chain: the nonce lock, the transaction, then the marketplace polls."""
    patched_mech.result = {"request_ids": ["ab"], "deliveries": {}}
    patched_mech.ledger_api = object()
    monkeypatch.setattr(mech_types_module, "OnchainDeliveryWatcher", _Watcher)
    out = ask(mech_service, legacy_on_chain=True)
    assert out["delivery_results"] == {"ab": {"answer": "late"}}
    (record,) = mech_call_records(log_lines)
    assert (record["outcome"], record["offchain"]) == ("answered", False)
    assert list(record["phases_ms"]) == [
        "price_lookup",
        "mech_report",
        "balance_read",
        "nonce_wait",
        "send",
        *WATCH_PHASES,
    ]


def test_a_call_id_with_control_characters_stays_on_one_line(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """Stripped from the suffix, escaped in the record: no forged line."""
    ask(mech_service, request_id="job\n[INFO] forged\r")
    lines = log_lines.getvalue().splitlines()
    record_lines = [line for line in lines if "mech_call" in line]
    assert len(record_lines) == 1
    assert record_lines[0].endswith(" [call=job[INFO] forged]")
    assert mech_call_records(log_lines)[0]["call_id"] == "job\n[INFO] forged\r"
    assert not any(line.startswith("[INFO]") and "forged" in line for line in lines)


@pytest.mark.parametrize("delivered", [False, True])
def test_a_mech_result_record_that_cannot_be_written_never_changes_it(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    delivered: bool,
) -> None:
    """A later collection answers, or raises its own error, whatever the record does."""
    patched_mech.result = {"request_ids": ["ab"], "deliveries": {}}
    ask(mech_service)

    async def watch(*args: object) -> dict:
        if not delivered:
            raise RuntimeError("gateway down")
        return {"ab": DeliveryResult("ab", {"answer": "late"}, None)}

    def broken(*args: t.Any, **kwargs: t.Any) -> t.NoReturn:
        raise RuntimeError("record bug")

    monkeypatch.setattr(MechService, "_watch", staticmethod(watch))
    monkeypatch.setattr(call_log.CallTimer, "finish", broken)
    if delivered:
        assert mech_service.result("ab")["result"] == {"answer": "late"}
    else:
        with pytest.raises(MechError, match="could not read delivery"):
            mech_service.result("ab")
    assert "could not write the mech_call record" in caplog.text


@pytest.mark.parametrize("fails", [False, True])
def test_a_record_that_cannot_be_written_never_changes_the_call(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    fails: bool,
) -> None:
    """The caller gets its answer, or its own error, whatever the record does."""

    def broken(*args: t.Any, **kwargs: t.Any) -> t.NoReturn:
        raise RuntimeError("record bug")

    monkeypatch.setattr(call_log.CallTimer, "finish", broken)
    if fails:
        with pytest.raises(MechNotSent):
            ask(mech_service, max_payment=1)
    else:
        assert ask(mech_service)["delivery_results"] == {"ab": {"answer": "42"}}
    assert "could not write the mech_call record" in caplog.text


def test_a_call_that_stops_before_its_plan_names_its_chain(
    mech_service: MechService, patched_mech: TimedMarketplace, log_lines: io.StringIO
) -> None:
    """The chain is resolved first, so an early stop still names it."""
    with pytest.raises(MechNotSent):
        mech_service.request(
            "q",
            "prediction-online",
            priority_mech=OTHER,
            top_up_budget=None,
            max_payment=1,
        )
    assert mech_call_records(log_lines)[0]["chain"] == "testchain"


@pytest.mark.parametrize("session_id", [12345, {"id": "x"}, ["connect-"]])
def test_a_session_id_that_is_not_text_is_dropped_not_refused(
    make_mcp: t.Callable[..., FastMCP],
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    session_id: t.Any,
) -> None:
    """The tool takes any value for it; the call goes ahead with no session id."""
    arguments = make_mcp().check_call(
        "mech_request",
        {"prompt": "q", "tool": "t", "chain": "testchain", "session_id": session_id},
    )
    assert arguments["session_id"] == session_id
    out = ask(mech_service, request_id=CALL_ID, session_id=session_id)
    assert out["delivery_results"] == {"ab": {"answer": "42"}}
    assert mech_call_records(log_lines)[0]["session_id"] is None


@pytest.mark.parametrize("chain", [None, "TestChain"])
def test_a_replay_names_the_chain_the_first_call_was_sent_on(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    chain: str | None,
) -> None:
    """With no chain, or another spelling of it, both attempts name the same chain."""
    for _ in range(2):
        mech_service.request(
            "q",
            "t",
            chain=chain,
            legacy_on_chain=True,
            priority_mech=OTHER,
            request_id=CALL_ID,
            top_up_budget=None,
        )
    first, again = mech_call_records(log_lines)
    assert again["outcome"] == "replayed"
    assert first["chain"] == again["chain"] == "testchain"


def test_each_phase_times_the_work_it_wraps(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The three price reads add up to price_lookup; the report and prefund to theirs."""
    clock = Clock()
    monkeypatch.setattr(call_log, "time", SimpleNamespace(monotonic=clock))
    tools = patched_mech.tool_manager
    monkeypatch.setattr(
        mech_service,
        "_priced_mech",
        clock.taking(0.010, mech_service._priced_mech),  # pylint: disable=W0212
    )
    monkeypatch.setattr(
        tools, "read_tools_metadata", clock.taking(0.020, tools.read_tools_metadata)
    )
    monkeypatch.setattr(
        mech_module,
        "offchain_priced",
        clock.taking(0.030, mech_module.offchain_priced),
    )
    monkeypatch.setattr(
        tools, "mech_report_or_terms", clock.taking(0.015, tools.mech_report_or_terms)
    )
    allowances = mech_service._allowances  # pylint: disable=W0212
    monkeypatch.setattr(allowances, "prefund", clock.taking(0.025, allowances.prefund))
    ask(mech_service)
    (record,) = mech_call_records(log_lines)
    phases = record["phases_ms"]
    assert (phases["price_lookup"], phases["mech_report"], phases["balance_read"]) == (
        60,
        15,
        25,
    )


class _NoDelivery(_Watcher):
    """A watcher that sees nothing before the request's wait runs out."""

    async def watch(self, request_ids: list, **_kwargs: t.Any) -> dict:
        """Answer nothing."""
        return {}


def test_a_standalone_on_chain_mech_result_times_its_watch(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With no POST of its own, the watch's start is where its polls count from."""
    patched_mech.result = {"request_ids": ["ab"], "deliveries": {}}
    patched_mech.ledger_api = object()
    monkeypatch.setattr(mech_types_module, "OnchainDeliveryWatcher", _NoDelivery)
    ask(mech_service, legacy_on_chain=True, request_id=CALL_ID, timeout=0.01)
    monkeypatch.setattr(mech_types_module, "OnchainDeliveryWatcher", _Watcher)
    assert mech_service.result("ab")["delivered"] is True
    first, collected = mech_call_records(log_lines)
    assert first["outcome"] == "timed_out"
    assert (collected["outcome"], collected["offchain"]) == ("answered", False)
    assert list(collected["phases_ms"]) == WATCH_PHASES


TRUNCATED = (
    "TruncatedCompletionError: Response truncated before any reply "
    "(finish_reason='length', max_tokens=4096)"
)


def test_a_delivery_the_mech_failed_and_charged_is_a_failed_call(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    store_path: Path,
) -> None:
    """The record agrees with the audit: failed, not answered; a replay too."""
    patched_mech.result["deliveries"] = {
        "ab": DeliveryResult(
            "ab",
            {"status": "failed", "error": TRUNCATED},
            None,
            actual_delivery_rate=1,
            failure=RunFailure(error=TRUNCATED, fault=FAULT_MECH),
        )
    }
    for _ in range(2):  # the paid call, then a replay of its stored report
        with pytest.raises(MechDeliveryFailed) as failed:
            ask(mech_service, request_id=CALL_ID)
        assert (failed.value.chain, failed.value.mech) == ("testchain", OTHER)
        assert failed.value.request_ids == ["ab"]
        assert failed.value.payment == 1
    assert failed.value.replayed
    assert len(patched_mech.calls) == 1
    (audited,) = [
        e for e in audit_entries(store_path) if e["kind"] == "mech_run_failed"
    ]
    assert (audited["fault"], audited["charged"]) == ("mech", "1")
    paid, replayed = mech_call_records(log_lines)
    for record in (paid, replayed):
        assert record["outcome"] == "failed"
        assert (record["chain"], record["mech"]) == ("testchain", OTHER)
        assert record["request_ids"] == ["ab"]


def test_a_failed_run_mech_result_collects_is_the_same_error(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pending at the send, failed when collected: the charged error, a failed record."""
    patched_mech.result["deliveries"] = {}
    ask(mech_service, request_id=CALL_ID, timeout=0.01)

    async def failed(*_: object) -> dict:
        return {
            "ab": DeliveryResult(
                "ab",
                {"status": "failed", "error": TRUNCATED},
                None,
                actual_delivery_rate=1,
                failure=RunFailure(error=TRUNCATED, fault=FAULT_MECH),
            )
        }

    monkeypatch.setattr(MechService, "_watch", staticmethod(failed))
    with pytest.raises(MechDeliveryFailed) as raised:
        mech_service.result("ab")
    assert (raised.value.payment, raised.value.request_ids) == (1, ["ab"])
    assert (raised.value.chain, raised.value.mech) == ("testchain", OTHER)
    collected = mech_call_records(log_lines)[-1]
    assert collected["outcome"] == "failed"


@pytest.mark.parametrize(
    ("tool", "payload", "outcome"),
    [
        # a chat delivery with no completion text: what completions answers 424
        ("chat", {"delivery_results": {"ab": {"result": ""}}}, "failed"),
        ("chat", {"completion": "  ", "delivery_results": {}}, "failed"),
        ("chat", {"completion": "hello"}, "answered"),
        # a replay of it is the same 424 at completions
        ("chat", {"replayed": True, "delivery_results": {}}, "failed"),
        ("chat", {"replayed": True, "completion": "hello"}, "replayed"),
        ("chat", {"replayed": True, "pending_request_ids": ["ab"]}, "replayed"),
        ("chat", {"pending_request_ids": ["ab"]}, "timed_out"),
        # other tools' results carry no text the server reads
        ("prediction-online", {"delivery_results": {"ab": {"result": ""}}}, "answered"),
    ],
)
def test_a_chat_answer_with_no_text_is_a_failed_call(
    log_lines: io.StringIO, tool: str, payload: dict, outcome: str
) -> None:
    """The record says `failed` where the completions endpoint says unusable."""
    timer = call_log.CallTimer(
        session_id=None,
        call_id=None,
        attempt=1,
        chain="testchain",
        tool=tool,
        offchain=True,
    )
    mech_timing._answered(timer, payload)  # pylint: disable=protected-access
    (record,) = mech_call_records(log_lines)
    assert record["outcome"] == outcome


@pytest.mark.parametrize(
    ("tool", "result", "outcome"),
    [("chat", {"result": ""}, "failed"), ("prediction-online", {}, "answered")],
)
def test_a_chat_answer_collected_later_with_no_text_is_failed(  # pylint: disable=too-many-arguments
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    log_lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    result: dict,
    outcome: str,
) -> None:
    """A timed-out call's tool is kept, so mech_result reads a chat answer as sent."""
    patched_mech.result["deliveries"] = {}
    mech_service.request(
        "q",
        tool,
        chain="testchain",
        priority_mech=OTHER,
        top_up_budget=None,
        request_id=CALL_ID,
        timeout=0.01,
    )

    async def answered(*_: object) -> dict:
        return {"ab": DeliveryResult("ab", result, None)}

    monkeypatch.setattr(MechService, "_watch", staticmethod(answered))
    mech_service.result("ab")
    assert mech_call_records(log_lines)[-1]["outcome"] == outcome
