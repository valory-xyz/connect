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

"""Tests for the per-call timing record and the log filters (connect/call_log.py)."""

import io
import json
import logging
import typing as t

import pytest

from connect import call_log
from connect.call_log import CallTimer

from tests.conftest import CALL_ID, Clock, SESSION_ID, mech_call_records


def timer_on(clock: Clock, **kwargs: t.Any) -> CallTimer:
    """Build a timer for an off-chain call on gnosis, on `clock`."""
    fields: dict[str, t.Any] = {
        "session_id": SESSION_ID,
        "call_id": CALL_ID,
        "attempt": 1,
        "chain": "gnosis",
        "tool": "chat",
        "offchain": True,
        "clock": clock,
        **kwargs,
    }
    return CallTimer(**fields)


# --- ids -------------------------------------------------------------------


def test_a_new_session_id_is_connect_and_a_uuid4() -> None:
    """Minted ids are what `valid_session_id` takes back, and never repeat."""
    first, second = call_log.new_session_id(), call_log.new_session_id()
    assert call_log.valid_session_id(first) == first
    assert first != second


@pytest.mark.parametrize(
    "value",
    [
        None,
        42,
        "",
        "connect-",
        SESSION_ID.upper(),
        "olas-9c51238f-cff2-491c-86cc-0c337be89142",
        SESSION_ID + "\n[session=forged]",
        "connect-9c51238f-cff2-191c-86cc-0c337be89142",  # not a version 4 uuid
    ],
)
def test_anything_but_a_minted_session_id_is_dropped(value: object) -> None:
    """Only the `connect-<uuid4>` form is kept."""
    assert call_log.valid_session_id(value) is None


def test_id_filter_no_ids(log_lines: io.StringIO) -> None:
    """A line outside any call or launch carries no suffix."""
    logging.getLogger("agent").info("serving on %s", "127.0.0.1")
    assert log_lines.getvalue() == "serving on 127.0.0.1\n"


def test_id_filter_appends_the_ids_set(log_lines: io.StringIO) -> None:
    """Both ids when both are set, one when one is, after the message."""
    agent = logging.getLogger("agent")
    with call_log.ids(session_id=SESSION_ID, call_id=CALL_ID):
        agent.info("sent %d", 1)
    with call_log.ids(session_id=None, call_id=CALL_ID):
        agent.info("chat")
    with call_log.ids(session_id=SESSION_ID):
        agent.info("launch")
    agent.info("after")
    assert log_lines.getvalue().splitlines() == [
        f"sent 1 [session={SESSION_ID} call={CALL_ID}]",
        f"chat [call={CALL_ID}]",
        f"launch [session={SESSION_ID}]",
        "after",
    ]


def test_id_filter_strips_control_chars(log_lines: io.StringIO) -> None:
    """A caller's id cannot start a forged line of its own."""
    with call_log.ids(session_id=None, call_id="a\nb\r\x00c\x7f"):
        logging.getLogger("agent").info("x")
    assert log_lines.getvalue() == "x [call=abc]\n"


def test_two_handlers_stamp_a_line_once() -> None:
    """log.txt and its stderr copy each get the ids once, not twice."""
    streams = [io.StringIO(), io.StringIO()]
    agent = logging.getLogger("agent-two-handlers")
    agent.propagate = False
    agent.setLevel(logging.INFO)
    handlers = [call_log.install_filters(logging.StreamHandler(s)) for s in streams]
    for handler in handlers:
        handler.setFormatter(logging.Formatter("%(message)s"))
        agent.addHandler(handler)
    try:
        with call_log.ids(session_id=SESSION_ID, call_id=CALL_ID):
            agent.info("once")
    finally:
        for handler in handlers:
            agent.removeHandler(handler)
        agent.propagate = True
        agent.setLevel(logging.NOTSET)
    expected = f"once [session={SESSION_ID} call={CALL_ID}]\n"
    assert [s.getvalue() for s in streams] == [expected, expected]


MALFORMED = f"<malformed log call at {__file__}:1>"


def test_a_malformed_call_inside_a_call_keeps_its_ids() -> None:
    """The id filter never raises into the caller; the folded line still carries the ids."""
    record = logging.LogRecord(
        "agent", logging.INFO, __file__, 1, "%d", ("not a number",), None
    )
    with call_log.ids(session_id=SESSION_ID):
        assert call_log.IdFilter().filter(record) is True
    assert record.getMessage() == f"{MALFORMED} %d not a number [session={SESSION_ID}]"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("rpc https://rpc.example/v3/SECRETKEY down", "rpc https://rpc.example down"),
        (
            "post https://user:pass@mech.example:8443/send?key=1#x",
            "post https://mech.example:8443",
        ),
        ("('wss://ws.example/abc', 3)", "('wss://ws.example', 3)"),
        ("url 'http://h/p' and http://g/q.", "url 'http://h' and http://g"),
        ("no url here", "no url here"),
    ],
)
def test_url_filter_trims_to_host(line: str, expected: str) -> None:
    """Path, query, fragment and userinfo go; scheme, host and port stay."""
    assert call_log.trim_urls(line) == expected


def test_url_filter_trims_messages_and_tracebacks(log_lines: io.StringIO) -> None:
    """A key in an exception's text is cut in the traceback too."""
    agent = logging.getLogger("agent")
    try:
        raise ValueError("bad response from https://rpc.example/v2/KEY")
    except ValueError:
        agent.exception("call to %s failed", "https://rpc.example/v2/KEY")
    out = log_lines.getvalue()
    assert "KEY" not in out
    assert "call to https://rpc.example failed" in out
    assert "ValueError: bad response from https://rpc.example" in out


def test_url_filter_trims_a_stack() -> None:
    """`stack_info` is cut as the message is."""
    record = logging.LogRecord("agent", logging.INFO, __file__, 1, "m", None, None)
    record.stack_info = "at https://rpc.example/v2/KEY"
    call_log.HostOnlyFilter().filter(record)
    assert record.stack_info == "at https://rpc.example"


def test_host_of() -> None:
    """The host and port of a URL, nothing else; a bad port is left out, not raised."""
    assert call_log.host_of("https://rpc.example:abc/KEY") == "rpc.example"
    assert call_log.host_of("https://rpc.example:99999/KEY") == "rpc.example"
    assert call_log.host_of(" https://u:p@rpc.example:8545/v3/K?x=1 ") == (
        "rpc.example:8545"
    )
    assert call_log.host_of("https://rpc.example/v3/K") == "rpc.example"


@pytest.mark.parametrize("url", ["http://[::1", "https://[bad]:8545/KEY"])
def test_host_of_an_unparseable_url_is_a_placeholder(url: str) -> None:
    """A URL urlsplit refuses is never raised, and never logged raw."""
    assert call_log.host_of(url) == call_log.UNPARSEABLE_HOST


# --- the timer ---------------------------------------------------------------


def test_mech_call_record_answered(clock: Clock, log_lines: io.StringIO) -> None:
    """Every phase, in order, from Connect's blocks and mech-client's events."""
    timer = timer_on(clock)
    with call_log.ids(session_id=SESSION_ID, call_id=CALL_ID), call_log.timing(timer):
        with call_log.phase("price_lookup"):
            clock.now = 0.1
        with call_log.phase("mech_report"):
            clock.now = 0.3
        with call_log.phase("balance_read"):
            clock.now = 0.35
            with call_log.phase("nonce_wait"):  # the mapNonces read in the prefund
                clock.now = 0.5
            clock.now = 0.55
        with call_log.phase("nonce_wait"):
            clock.now = 0.6
            with call_log.phase("request_id"):
                on_phase = t.cast(t.Callable[[str, float], None], call_log.on_phase())
                on_phase("request_id", 0.7)
                on_phase("posted", 1.7)
                on_phase("poll_empty", 2.7)
                clock.now = 2.8  # the short wait under the lock: not counted
            clock.now = 2.85
        clock.now = 3.0  # between the lock and the watch: in no phase
        timer.watch_started()  # a POST already started the wait
        on_phase("poll_empty", 5.7)
        on_phase("poll_answered", 8.7)
        on_phase("result_fetched", 9.0)
        clock.now = 9.5
        timer.request_ids = ["ab"]
        timer.mech = "0xmech"
        record = timer.finish("answered", times={"inference_started_at": 1})
    assert record == mech_call_records(log_lines)[0]
    assert record == {
        "session_id": SESSION_ID,
        "call_id": CALL_ID,
        "attempt": 1,
        "chain": "gnosis",
        "mech": "0xmech",
        "tool": "chat",
        "offchain": True,
        "request_ids": ["ab"],
        "outcome": "answered",
        "failed_phase": None,
        "phases_ms": {
            "price_lookup": 100,
            "mech_report": 200,
            "balance_read": 100,
            "nonce_wait": 250,
            "request_id": 100,
            "send": 1000,
            "to_last_empty_poll": 4000,
            "to_answer_poll": 7000,
            "result_fetch": 300,
        },
        "mech_times": {"inference_started_at": 1},
        "total_ms": 9500,
    }
    assert list(record["phases_ms"]) == list(call_log.PHASES)
    assert (
        log_lines.getvalue()
        .splitlines()[0]
        .endswith(f" [session={SESSION_ID} call={CALL_ID}]")
    )


def test_a_402_resend_keeps_the_deposit_in_send(clock: Clock) -> None:
    """The time between a 402's POST and its retry's is the send's."""
    timer = timer_on(clock)
    with call_log.timing(timer), call_log.phase("request_id"):
        timer.on_phase("request_id", 0.2)
        timer.on_phase("posted", 0.5)
        timer.on_phase("posted", 4.5)  # after the deposit
        clock.now = 5.0
    assert timer.phases_ms() == {"request_id": 200, "send": 4300}


def test_a_re_signed_resend_adds_to_the_same_phases(clock: Clock) -> None:
    """A second request id and POST add to `request_id` and `send`."""
    timer = timer_on(clock)
    with call_log.timing(timer), call_log.phase("request_id"):
        timer.on_phase("request_id", 0.1)
        timer.on_phase("posted", 0.3)
        timer.on_phase("request_id", 0.6)
        timer.on_phase("posted", 1.0)
        clock.now = 1.2
    assert timer.phases_ms() == {"request_id": 400, "send": 600}


def test_an_on_chain_send_is_timed_from_its_block(clock: Clock) -> None:
    """With no request id event, the block is `send` until the transaction went."""
    timer = timer_on(clock, offchain=False)
    with call_log.timing(timer), call_log.phase("send"):
        timer.on_phase("posted", 2.0)
        clock.now = 3.0
    assert timer.phases_ms() == {"send": 2000}


@pytest.mark.parametrize(
    ("raise_in", "expected"),
    [("price_lookup", "price_lookup"), ("after_post", "to_answer_poll")],
)
def test_the_failed_phase_is_the_innermost_open_one(
    clock: Clock, raise_in: str, expected: str
) -> None:
    """A raise names the phase it happened in; past the POST it is the answer wait."""
    timer = timer_on(clock)

    def run() -> None:
        with call_log.timing(timer), call_log.phase("nonce_wait"):
            opened: call_log.Phase = (
                "request_id" if raise_in == "after_post" else "price_lookup"
            )
            with call_log.phase(opened):
                if raise_in == "after_post":
                    timer.on_phase("request_id", 0.0)
                    timer.on_phase("posted", 0.0)
                raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        run()
    record = timer.finish("failed")
    assert record["failed_phase"] == expected


def test_a_failure_outside_any_phase_names_the_last_one_reached(clock: Clock) -> None:
    """A raise between phases names where the call had got to."""
    timer = timer_on(clock)
    with call_log.timing(timer), call_log.phase("price_lookup"):
        pass
    assert timer.finish("not_sent")["failed_phase"] == "price_lookup"


def test_an_ended_call_names_no_failed_phase(clock: Clock) -> None:
    """Only failed, not_sent and refused carry `failed_phase`."""
    timer = timer_on(clock)
    with call_log.timing(timer), call_log.phase("price_lookup"):
        pass
    assert timer.finish("timed_out")["failed_phase"] is None


def test_late_phase_event_ignored(clock: Clock) -> None:
    """An event after the record is written changes nothing."""
    timer = timer_on(clock)
    timer.watch_started()
    timer.finish("timed_out")
    timer.on_phase("poll_answered", 9.0)
    timer.on_phase("bogus", 1.0)
    assert timer.phases_ms() == {}


def test_a_watch_with_no_post_of_its_own_starts_the_wait(clock: Clock) -> None:
    """A later mech_result measures its polls from its own watch."""
    timer = timer_on(clock)
    clock.now = 2.0
    timer.watch_started()
    timer.on_phase("poll_empty", 5.0)
    timer.on_phase("poll_answered", 8.0)
    timer.on_phase("result_fetched", 8.5)
    assert timer.phases_ms() == {
        "to_last_empty_poll": 3000,
        "to_answer_poll": 6000,
        "result_fetch": 500,
    }


def test_a_later_watch_keeps_the_first_answer_poll(clock: Clock) -> None:
    """A result file that outlives one watch leaves `to_answer_poll` where it was."""
    timer = timer_on(clock)
    clock.now = 2.0
    timer.watch_started()
    timer.on_phase("poll_answered", 8.0)  # the file 404s past this watch
    timer.on_phase("poll_answered", 20.0)  # the next watch reports it again
    timer.on_phase("result_fetched", 21.0)
    assert timer.phases_ms() == {"to_answer_poll": 6000, "result_fetch": 13000}


def test_a_later_watch_s_empty_poll_leaves_the_wait_as_it_was(clock: Clock) -> None:
    """A lagging read polled empty after the answer moves no poll timing."""
    timer = timer_on(clock)
    clock.now = 2.0
    timer.watch_started()
    timer.on_phase("poll_empty", 5.0)
    timer.on_phase("poll_answered", 8.0)
    timer.on_phase("poll_empty", 15.0)  # the next watch reads a lagging node
    timer.on_phase("poll_answered", 16.0)
    timer.on_phase("result_fetched", 17.0)
    assert timer.phases_ms() == {
        "to_last_empty_poll": 3000,
        "to_answer_poll": 6000,
        "result_fetch": 9000,
    }


def test_outside_a_call_phases_and_events_are_no_ops() -> None:
    """Code shared with untimed callers runs the same with no call being timed."""
    assert call_log.current() is None
    assert call_log.on_phase() is None
    with call_log.phase("price_lookup"):
        pass


def test_mech_times_numeric_only() -> None:
    """Only numbers under the two names are kept, as whole milliseconds."""
    assert call_log.mech_times(
        {
            "a": {
                "inference_started_at": 1765000000123.9,
                "inference_finished_at": "1765000000999",
                "prompt": "never copied",
            },
            "b": {"inference_finished_at": 1765000001000, "x": True},
            "c": "not a mapping",
            "d": {"inference_started_at": True},
        }
    ) == {"inference_started_at": 1765000000123, "inference_finished_at": 1765000001000}


def test_mech_times_inside_the_wrappers() -> None:
    """Read inside `response`/`result` as `chat_report` reads them.

    The wrapper nearest the message wins; a wrapped JSON string is decoded;
    a string that is not JSON, or a wrapper past the depth, ends the walk.
    """
    inner = {"inference_started_at": 2, "inference_finished_at": 3}
    assert call_log.mech_times(
        {"a": {"inference_started_at": 1, "result": {"response": json.dumps(inner)}}}
    ) == {"inference_started_at": 2, "inference_finished_at": 3}
    assert call_log.mech_times({"a": json.dumps({"result": inner})}) == inner
    assert call_log.mech_times({"a": {"response": "not json {"}}) is None
    deep: dict = inner
    for _ in range(call_log.MAX_WRAPPER_DEPTH):
        deep = {"result": deep}
    assert call_log.mech_times({"a": deep}) is None


def test_mech_times_absent() -> None:
    """A delivery without them gives None, not an empty object."""
    assert call_log.mech_times({"a": {"answer": "42"}}) is None
    assert call_log.mech_times({}) is None


def test_failed_phase_is_the_block_that_raised_not_the_last_opened(
    clock: Clock,
) -> None:
    """A prefund that raises after its nested nonce read names `balance_read`."""
    timer = timer_on(clock, offchain=False)

    def prefund() -> None:
        with call_log.phase("balance_read"):
            with call_log.phase("nonce_wait"):
                clock.now += 0.01
            raise RuntimeError("short")

    with call_log.timing(timer), pytest.raises(RuntimeError):
        prefund()
    assert timer.finish("failed")["failed_phase"] == "balance_read"


def test_failed_phase_after_a_post_is_the_answer_wait(clock: Clock) -> None:
    """A raise outside any block after the POST names the wait, never a sentinel."""
    timer = timer_on(clock, offchain=False)
    with call_log.timing(timer), call_log.phase("send"):
        timer.on_phase("posted", 1.0)
    assert timer.finish("failed")["failed_phase"] == "to_answer_poll"


def test_url_filter_cuts_a_path_urllib3_names_alone() -> None:
    """open-aea logs a requests error per failed try; its path carries the key."""
    error = (  # requests.exceptions.ConnectionError's text, as open-aea logs it
        "HTTPSConnectionPool(host='mainnet.infura.io', port=443): Max retries "
        "exceeded with url: /v3/0123456789abcdef0123456789abcdef "
        "(Caused by NewConnectionError('refused'))"
    )
    trimmed = call_log.trim_urls(error)
    assert "0123456789abcdef" not in trimmed
    assert "with url: /... (Caused by" in trimmed


def test_a_malformed_log_call_still_has_its_urls_cut() -> None:
    """A bad call's message and arguments become one line that formats, both cut."""
    record = logging.LogRecord(
        "agent",
        logging.INFO,
        __file__,
        1,
        "rpc https://rpc.example/v3/KEY %d",
        ("https://rpc.example/v2/KEY",),
        None,
    )
    assert call_log.HostOnlyFilter().filter(record) is True
    assert record.getMessage() == (
        f"{MALFORMED} rpc https://rpc.example %d https://rpc.example"
    )
    assert record.args is None


def test_a_malformed_call_inside_an_except_prints_no_key(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The handler never reaches handleError, which prints the error being handled."""
    stream = io.StringIO()
    agent = logging.getLogger("agent-malformed")
    handler = call_log.install_filters(logging.StreamHandler(stream))
    agent.addHandler(handler)
    try:
        try:
            raise ConnectionError("https://mainnet.infura.io/v3/KEY refused")
        except ConnectionError:
            agent.exception("rpc %s failed %s", "x")
    finally:
        agent.removeHandler(handler)
    out = stream.getvalue() + capsys.readouterr().err
    assert "rpc %s failed %s x" in out
    assert "ConnectionError: https://mainnet.infura.io refused" in out
    assert "KEY" not in out
    assert "/v3" not in out


class _Unprintable:  # pylint: disable=too-few-public-methods
    """An object whose text cannot be read."""

    def __str__(self) -> str:
        """Fail, as a broken __str__ does."""
        raise RuntimeError("boom")

    __repr__ = __str__


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (
            (ConnectionError("with url: /v3/KEY"),),
            f"{MALFORMED} %(a)s %d ConnectionError('with url: /...')",
        ),
        (
            {"b": "https://rpc.example/v3/KEY"},
            f"{MALFORMED} %(a)s %d https://rpc.example",
        ),
    ],
)
def test_a_malformed_call_s_objects_and_mappings_are_cut_too(
    args: t.Any, expected: str
) -> None:
    """A bad call's arguments, of any type, are joined in with no key."""
    record = logging.LogRecord(
        "agent", logging.INFO, __file__, 1, "%(a)s %d", None, None
    )
    record.args = args
    assert call_log.HostOnlyFilter().filter(record) is True
    assert record.getMessage() == expected


def test_a_log_call_whose_text_cannot_be_read_never_raises() -> None:
    """A message whose __str__ fails is replaced by where the call was, not raised."""
    record = logging.LogRecord(
        "agent", logging.INFO, "/src/connect/mech.py", 42, _Unprintable(), None, None
    )
    assert call_log.HostOnlyFilter().filter(record) is True
    assert record.msg == (
        "<a log call at /src/connect/mech.py:42 (agent) that could not be read>"
    )


def test_a_later_note_never_clears_what_an_earlier_one_set(clock: Clock) -> None:
    """Planned and refused only ever turn on; an unset field leaves its value."""
    timer = timer_on(clock)
    with call_log.timing(timer):
        call_log.note(planned=True, refused=True, chain="gnosis", mech="0xmech")
        call_log.note(request_ids=["ab"])
        call_log.note(chain=None, mech=None)
    assert (timer.planned, timer.refused) == (True, True)
    assert (timer.chain, timer.mech, timer.request_ids) == ("gnosis", "0xmech", ["ab"])


def test_note_outside_a_call_does_nothing() -> None:
    """Code shared with untimed callers notes into nothing."""
    call_log.note(planned=True, request_ids=["ab"])
