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
import re
import threading
import time
import typing as t
from types import SimpleNamespace

import pytest
from mcp.server.fastmcp import FastMCP
from mech_client import DeliveryResult, OffchainRequestRejected
from web3.datastructures import AttributeDict

from connect import call_log
from connect import mech as mech_module
from connect import mech_allowances as allowances_module
from connect import mech_timing
from connect import mech_types as mech_types_module
from connect.mech import MechService
from connect.mech_types import MechError, MechNotSent, MechRefused
from connect.server import tool_schema
from connect.signer import SignerError

from tests.conftest import FakeW3
from tests.test_settings_guard import FakeMarketplaceService, OTHER

SESSION = "connect-9c51238f-cff2-491c-86cc-0c337be89142"
_IDS = re.compile(r" \[(?:session|call)=[^\]]*\]$")
CALL = "olas-ocb-agent-1234"


class TimedMarketplace(FakeMarketplaceService):
    """The fake marketplace, reporting mech-client's phase events as it goes."""

    def __init__(self) -> None:
        """Initialize, with nothing holding a send."""
        super().__init__()
        self.hold: threading.Event | None = None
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
    return fake


@pytest.fixture(name="lines")
def lines_fixture() -> t.Iterator[io.StringIO]:
    """Capture every line as log.txt gets it, mech-client's included."""
    stream = io.StringIO()
    handler = call_log.install_filters(logging.StreamHandler(stream))
    handler.setFormatter(logging.Formatter("%(name)s %(message)s"))
    loggers = [logging.getLogger("agent"), logging.getLogger("mech_client")]
    levels = [one.level for one in loggers]
    for one in loggers:
        one.addHandler(handler)
        one.setLevel(logging.INFO)
    yield stream
    for one, level in zip(loggers, levels):
        one.removeHandler(handler)
        one.setLevel(level)


def records(stream: io.StringIO) -> list[dict]:
    """Return every `mech_call` record logged, oldest first."""
    found = []
    for line in stream.getvalue().splitlines():
        _, _, message = line.partition(" ")
        if message.startswith(call_log.MECH_CALL_LINE + " "):
            found.append(json.loads(_IDS.sub("", message.split(" ", 1)[1])))
    return found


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
    mech_service: MechService, patched_mech: TimedMarketplace, lines: io.StringIO
) -> None:
    """One record with every phase of an off-chain call, both ids and attempt 1."""
    ask(mech_service, request_id=CALL, session_id=SESSION)
    (record,) = records(lines)
    assert {k: v for k, v in record.items() if k not in ("phases_ms", "total_ms")} == {
        "session_id": SESSION,
        "call_id": CALL,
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
    mech_service: MechService, patched_mech: TimedMarketplace, lines: io.StringIO
) -> None:
    """mech-client's own lines inside a call carry the call's ids; later lines none."""
    ask(mech_service, request_id=CALL, session_id=SESSION)
    logging.getLogger("agent").info("after the call")
    out = lines.getvalue().splitlines()
    assert (
        f"mech_client.services posting the request [session={SESSION} call={CALL}]"
        in out
    )
    assert out[-1] == "agent after the call"


def test_mech_times_reach_the_record(
    mech_service: MechService, patched_mech: TimedMarketplace, lines: io.StringIO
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
    assert records(lines)[0]["mech_times"] == {
        "inference_started_at": 5,
        "inference_finished_at": 9,
    }


@pytest.mark.parametrize(
    ("session_id", "expected"),
    [(None, None), ("connect-not-a-uuid", None), (SESSION.upper(), None)],
)
def test_mech_request_drops_bad_session_id(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    lines: io.StringIO,
    session_id: str | None,
    expected: str | None,
) -> None:
    """A missing or malformed session id is dropped; the call goes ahead."""
    out = ask(mech_service, request_id=CALL, session_id=session_id)
    assert out["delivery_results"] == {"ab": {"answer": "42"}}
    (record,) = records(lines)
    assert (record["session_id"], record["call_id"]) == (expected, CALL)
    assert "[call=olas-ocb-agent-1234]" in lines.getvalue()


def test_chat_mech_call_record(
    mech_service: MechService, patched_mech: TimedMarketplace, lines: io.StringIO
) -> None:
    """The Overview chat sends no ids: its record has neither, and its lines no suffix."""
    ask(mech_service)
    (record,) = records(lines)
    assert (record["session_id"], record["call_id"], record["attempt"]) == (
        None,
        None,
        1,
    )
    assert "[session=" not in lines.getvalue()
    assert "[call=" not in lines.getvalue()


def test_mech_call_record_not_sent(
    mech_service: MechService, patched_mech: TimedMarketplace, lines: io.StringIO
) -> None:
    """A price over the caller's cap is not sent: named, with the phases it reached."""
    with pytest.raises(MechNotSent):
        ask(mech_service, max_payment=1)
    (record,) = records(lines)
    assert record["outcome"] == "not_sent"
    assert record["failed_phase"] == "price_lookup"
    assert list(record["phases_ms"]) == ["price_lookup"]
    assert record["request_ids"] == []


def test_mech_call_record_refused(
    mech_service: MechService, patched_mech: TimedMarketplace, lines: io.StringIO
) -> None:
    """A guardrail refusal before payment is `refused`, in the phase it hit."""
    patched_mech.raises_before_signing = SignerError(
        "guardrail: rule 'raw-digest': no digest signing here"
    )
    with pytest.raises(MechError):
        ask(mech_service)
    (record,) = records(lines)
    assert record["outcome"] == "refused"
    assert record["failed_phase"] == "request_id"
    assert "send" not in record["phases_ms"]


def test_a_chat_content_refusal_is_refused(
    mech_service: MechService, patched_mech: TimedMarketplace, lines: io.StringIO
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
    (record,) = records(lines)
    assert (record["outcome"], record["failed_phase"], record["phases_ms"]) == (
        "refused",
        None,
        {},
    )


def test_mech_call_record_failed_after_send(
    mech_service: MechService, patched_mech: TimedMarketplace, lines: io.StringIO
) -> None:
    """A failure once the POST may have reached the mech is `failed`."""
    patched_mech.raises_after_signing = RuntimeError("connection reset")
    with pytest.raises(MechError):
        ask(mech_service)
    (record,) = records(lines)
    assert record["outcome"] == "failed"
    assert record["failed_phase"] == "send"  # signed; the POST never answered
    assert record["request_ids"]  # the id kept pending, to collect later


def test_mech_call_record_timed_out(
    mech_service: MechService, patched_mech: TimedMarketplace, lines: io.StringIO
) -> None:
    """Ids still pending when the wait ended: `timed_out`, no result_fetch."""
    patched_mech.result = {"request_ids": ["ab"], "deliveries": {}}
    out = ask(mech_service, request_id=CALL, session_id=SESSION)
    assert out["pending_request_ids"] == ["ab"]
    (record,) = records(lines)
    assert record["outcome"] == "timed_out"
    assert record["request_ids"] == ["ab"]
    assert "result_fetch" not in record["phases_ms"]


class _Watcher:
    """An off-chain watcher whose first poll answers, reporting as mech-client does."""

    def __init__(self, url: str, timeout: float, on_phase: t.Any = None) -> None:
        """Keep the callback."""
        self.on_phase = on_phase

    async def watch(self, request_ids: list) -> dict:
        """Poll once empty, then answer."""
        for event in ("poll_empty", "poll_answered", "result_fetched"):
            self.on_phase(event, time.monotonic())
        return {"ab": DeliveryResult("ab", {"answer": "late"}, None)}


def test_mech_result_record_keeps_ids(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A later mech_result logs its own record under the request's ids, next attempt."""
    patched_mech.result = {"request_ids": ["ab"], "deliveries": {}}
    ask(mech_service, request_id=CALL, session_id=SESSION)
    patched_mech.tool_manager.get_offchain_url = lambda service_id: "https://m.example"
    monkeypatch.setattr(mech_types_module, "OffchainDeliveryWatcher", _Watcher)
    report = mech_service.result("ab")
    assert report["delivered"] is True
    first, collected = records(lines)
    assert first["outcome"] == "timed_out"
    assert {
        k: collected[k]
        for k in ("session_id", "call_id", "attempt", "outcome", "request_ids", "mech")
    } == {
        "session_id": SESSION,
        "call_id": CALL,
        "attempt": 2,
        "outcome": "answered",
        "request_ids": ["ab"],
        "mech": OTHER,
    }
    assert list(collected["phases_ms"]) == [
        "delivery_setup",
        "to_last_empty_poll",
        "to_answer_poll",
        "result_fetch",
    ]
    assert (
        lines.getvalue().splitlines()[-1].endswith(f" [session={SESSION} call={CALL}]")
    )


def test_a_mech_result_with_no_delivery_yet_is_timed_out(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A watch that ends with nothing is the mech_result's `timed_out`."""
    patched_mech.result = {"request_ids": ["ab"], "deliveries": {}}
    ask(mech_service)

    async def nothing(*args: object) -> dict:
        return {}

    monkeypatch.setattr(MechService, "_watch", staticmethod(nothing))
    assert mech_service.result("ab")["delivered"] is False
    assert records(lines)[-1]["outcome"] == "timed_out"


def test_a_mech_result_whose_watch_fails_is_failed(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    lines: io.StringIO,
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
    assert records(lines)[-1]["outcome"] == "failed"


def test_mech_call_record_replayed_attempt(
    mech_service: MechService, patched_mech: TimedMarketplace, lines: io.StringIO
) -> None:
    """The same call id again is answered from the ledger: `replayed`, attempt 2."""
    for _ in range(2):
        mech_service.request(
            "q",
            "t",
            chain="testchain",
            legacy_on_chain=True,
            priority_mech=OTHER,
            request_id=CALL,
            top_up_budget=None,
        )
    first, again = records(lines)
    assert (first["outcome"], first["attempt"], first["offchain"]) == (
        "answered",
        1,
        False,
    )
    assert "request_id" not in first["phases_ms"]  # on-chain: nothing signed
    assert (again["outcome"], again["attempt"]) == ("replayed", 2)
    assert len(patched_mech.calls) == 1


def test_mech_call_record_in_flight(
    mech_service: MechService, patched_mech: TimedMarketplace, lines: io.StringIO
) -> None:
    """The same call id while the first is still running: `refused`, attempt 2."""
    patched_mech.hold = threading.Event()
    first = threading.Thread(
        target=ask, args=(mech_service,), kwargs={"request_id": CALL}
    )
    first.start()
    assert patched_mech.held.wait(10)
    with pytest.raises(MechError, match="already in flight"):
        ask(mech_service, request_id=CALL)
    patched_mech.hold.set()
    first.join(10)
    refused, answered = records(lines)
    assert (refused["outcome"], refused["attempt"]) == ("refused", 2)
    assert (answered["outcome"], answered["attempt"]) == ("answered", 1)


def test_the_listing_never_publishes_session_id() -> None:
    """OCB sends it; the reference's listing stays the reference's."""
    schema = {
        "properties": {"prompt": {"type": "string"}, "session_id": {"type": "string"}},
        "required": ["prompt"],
    }
    assert tool_schema.published("mech_request", schema)["properties"] == {
        "prompt": {"type": "string"}
    }
    assert "session_id" in tool_schema.published("other", schema)["properties"]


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
    await tools["mech_request"]("q", "t", "testchain", session_id=SESSION)
    assert seen["session_id"] == SESSION


def test_a_pending_delivery_keeps_the_call_s_ids(
    mech_service: MechService, patched_mech: TimedMarketplace
) -> None:
    """What a later mech_result logs under comes from the request it collects."""
    patched_mech.result = {
        "request_ids": ["ab"],
        "deliveries": {},
        "receipt": AttributeDict({"blockNumber": 1}),
    }
    ask(mech_service, request_id=CALL, session_id=SESSION)
    pending = mech_service._pending["ab"]  # pylint: disable=protected-access
    assert (pending.session_id, pending.call_id) == (SESSION, CALL)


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
    mech_service: MechService, patched_mech: TimedMarketplace, lines: io.StringIO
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
    (record,) = records(lines)
    assert record["outcome"] == "refused"


def test_a_not_sent_after_planning_is_not_sent(
    mech_service: MechService,
    patched_mech: TimedMarketplace,
    lines: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A planned request whose nonce read failed paid nothing: `not_sent`."""

    def down(*_args: t.Any) -> int:
        raise ConnectionError("no RPC")

    monkeypatch.setattr(mech_module, "read_map_nonces", down)
    with pytest.raises(MechNotSent):
        ask(mech_service)
    (record,) = records(lines)
    assert (record["outcome"], record["failed_phase"]) == ("not_sent", "nonce_wait")


def test_any_failure_before_planning_is_not_sent(
    mech_service: MechService, patched_mech: TimedMarketplace, lines: io.StringIO
) -> None:
    """Whatever raised before the plan, nothing was paid."""

    def broken(mech: str, document: t.Any) -> dict:
        raise RuntimeError("executor shut down")

    patched_mech.tool_manager.mech_report_or_terms = broken
    with pytest.raises(RuntimeError):
        ask(mech_service)
    (record,) = records(lines)
    assert (record["outcome"], record["failed_phase"]) == ("not_sent", "mech_report")


def test_the_record_names_the_chain_the_call_resolved(
    mech_service: MechService, patched_mech: TimedMarketplace, lines: io.StringIO
) -> None:
    """A call naming no chain is recorded on the one it was sent on."""
    mech_service.request(
        "q", "prediction-online", priority_mech=OTHER, top_up_budget=None
    )
    assert records(lines)[0]["chain"] == "testchain"


def test_the_attempt_count_is_bounded_like_the_ledger(
    mech_service: MechService, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The oldest call id is forgotten first; a repeat moves its id to the newest."""
    monkeypatch.setattr(mech_timing, "MAX_CACHED_REQUESTS", 2)
    attempt = mech_service._next_attempt  # pylint: disable=protected-access
    assert [attempt("a"), attempt("b"), attempt("a"), attempt("c")] == [1, 1, 2, 1]
    assert attempt("b") == 1  # evicted
    assert attempt("a") == 1  # evicted by "b"
