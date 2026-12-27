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

"""Tests for the launch latency check and the RPC hosts line (connect/launch_check.py)."""

import io
import json
import logging
import threading
import typing as t
from pathlib import Path
from types import SimpleNamespace

import pytest

from connect import call_log, launch_check, pearl_actions
from connect.chat import ChatMech
from connect.config import AppConfig, ChainConfig
from connect.launch_errors import LaunchError
from connect.launched_sessions import LaunchedSessions

from tests.conftest import Clock, SESSION_ID

MECH = "0x" + "ab" * 20


# how long each scripted read takes, in seconds: each field gets its own
TAKES = {"block_number": 0.005, "service_id": 0.02, "offchain_url": 0.03}
GET_TAKES = 0.04


class Reads:
    """Scripted free reads, each answering or raising as told, each taking its time."""

    def __init__(
        self,
        clock: Clock | None = None,
        *,
        url: str = "https://mech.example:8443/v1/KEY",
        host: str | None = None,
        **failing: BaseException,
    ) -> None:
        """Fail the reads named in `failing`; the endpoint is `url`, the RPC `host`."""
        self.clock = clock or Clock()
        self.failing = failing
        self.url = url
        self.host = host
        self.calls: list[str] = []

    def _read(self, name: str, answer: t.Any) -> t.Any:
        self.calls.append(name)
        self.clock.now += TAKES[name]
        if name in self.failing:
            raise self.failing[name]
        return answer

    def block_number(self, chain: str) -> int:
        """Answer a block number."""
        return self._read("block_number", 7)

    def service_id(self, chain: str, mech: str) -> int:
        """Answer a service id."""
        return self._read("service_id", 42)

    def offchain_url(self, chain: str, service_id: int) -> str:
        """Answer the endpoint, by default one whose path carries a key."""
        return self._read("offchain_url", self.url)

    def rpc_host(self, chain: str) -> str | None:
        """Answer the host the pool is on now, None when it cannot tell."""
        self.calls.append("rpc_host")
        return self.host


class Rotating(Reads):
    """A pool that moves to the second RPC on its first round trip."""

    def block_number(self, chain: str) -> int:
        """Answer, rotating the pool."""
        self.host = "rpc-b.example:8545"
        return super().block_number(chain)


@pytest.fixture(name="no_background_launch_check", autouse=True)
def _keep_the_launch_check() -> None:
    """Keep `launch_check.start` real here: these tests are its own."""


@pytest.fixture(name="config")
def config_fixture(tmp_path: Path) -> AppConfig:
    """Two chains, one with two RPCs in rotation order and a keyed path."""
    return AppConfig(
        chains={
            "gnosis": ChainConfig(
                rpc_url="https://rpc-a.example/v2/KEY,https://rpc-b.example:8545/x",
                safe_address="0x" + "22" * 20,
            ),
            "base": ChainConfig(rpc_url="https://base.example/KEY"),
        },
        store_path=tmp_path,
    )


class _Answer:
    """An HTTP answer, as `urlopen` hands it back."""

    status = 200

    def __enter__(self) -> "_Answer":
        """Open it."""
        return self

    def __exit__(self, *exc: object) -> None:
        """Close it."""


@pytest.fixture(name="offchain")
def offchain_fixture(
    monkeypatch: pytest.MonkeyPatch, clock: Clock
) -> list[tuple[str, float]]:
    """Answer the GET to the mech's endpoint, recording it."""
    seen: list[tuple[str, float]] = []

    def urlopen(url: str, timeout: float) -> _Answer:
        seen.append((url, timeout))
        clock.now += GET_TAKES
        return _Answer()

    monkeypatch.setattr(launch_check, "urlopen", urlopen)
    return seen


def measure(config: AppConfig, reads: Reads, mech: str | None = MECH) -> dict:
    """Run the check on gnosis, on the reads' own clock."""
    return launch_check.measure(
        config,
        reads,
        session_id=SESSION_ID,
        chain="gnosis",
        mech=mech,
        clock=reads.clock,
    )


def test_the_check_times_every_probe(
    config: AppConfig,
    clock: Clock,
    offchain: list[tuple[str, float]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Three RPC round trips, the price, the metadata and a GET: hosts only, no key."""
    caplog.set_level(logging.INFO, "agent")
    record = measure(config, Reads(clock))
    assert record == {
        "session_id": SESSION_ID,
        "chain": "gnosis",
        "rpc_host": "rpc-a.example",
        "rpc_ms": [5, 5, 5],
        "price_read_ms": 20,
        "metadata_ms": 30,
        "offchain_host": "mech.example:8443",
        "offchain_ms": 40,
        "errors": {},
    }
    assert offchain == [("https://mech.example:8443/v1/KEY", 10.0)]  # nothing posted
    (line,) = [r.getMessage() for r in caplog.records if "launch_latency" in r.message]
    assert json.loads(line.split(" ", 1)[1]) == record


def test_launch_check_rpc_error(
    config: AppConfig, clock: Clock, offchain: list
) -> None:
    """A dead RPC is one error; the mech probes still run."""
    reads = Reads(clock, block_number=ConnectionError("refused"))
    record = measure(config, reads)
    assert record["rpc_ms"] == []
    assert reads.calls.count("block_number") == 1  # not three waits on a dead RPC
    assert set(record["errors"]) == {"rpc"}
    assert record["price_read_ms"] == 20
    assert record["offchain_ms"] == 40


def test_a_failed_price_read_skips_what_needs_its_service_id(
    config: AppConfig, offchain: list
) -> None:
    """No service id, no metadata read and no endpoint to reach."""
    record = measure(config, Reads(service_id=ValueError("bad mech")))
    assert set(record["errors"]) == {"price_read"}
    assert (record["metadata_ms"], record["offchain_host"], record["offchain_ms"]) == (
        None,
        None,
        None,
    )


def test_an_unreadable_endpoint_is_an_error(config: AppConfig, offchain: list) -> None:
    """Metadata with no usable endpoint: no GET is made."""
    record = measure(config, Reads(offchain_url=ValueError("no url in metadata")))
    assert set(record["errors"]) == {"metadata"}
    assert record["offchain_ms"] is None
    assert not offchain


def test_an_unreachable_mech_host_is_an_error(
    config: AppConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A GET that fails is the off-chain probe's error, the rest stand."""

    def urlopen(url: str, timeout: float) -> t.NoReturn:
        raise OSError("https://mech.example/v1/KEY unreachable")

    monkeypatch.setattr(launch_check, "urlopen", urlopen)
    record = measure(config, Reads())
    assert set(record["errors"]) == {"offchain"}
    assert "KEY" not in json.dumps(record)
    assert record["offchain_host"] == "mech.example:8443"


def test_launch_check_timeout(
    config: AppConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A probe that hangs is cut at the timeout and named in `errors`."""
    monkeypatch.setattr(launch_check, "PROBE_TIMEOUT_SECONDS", 0.05)
    hung = threading.Event()

    class Hanging(Reads):
        def block_number(self, chain: str) -> int:
            hung.wait(5)
            return 0

    record = measure(config, Hanging(), mech=None)
    hung.set()
    assert record["rpc_ms"] == []
    assert record["errors"] == {"rpc": "ProbeTimeout: no answer within 0.05s"}


def test_launch_check_without_chat_mech(config: AppConfig) -> None:
    """No chat mech: the RPC probes alone."""
    reads = Reads()
    record = measure(config, reads, mech=None)
    assert set(record) == {"session_id", "chain", "rpc_host", "rpc_ms", "errors"}
    assert reads.calls == ["block_number"] * 3 + ["rpc_host"]


def test_an_unknown_chain_still_logs_a_line(
    config: AppConfig, caplog: pytest.LogCaptureFixture
) -> None:
    """A chain the config does not know is an error, not a crash."""
    caplog.set_level(logging.INFO, "agent")
    launch_check.measure(
        config, Reads(), session_id=SESSION_ID, chain="nowhere", mech=None
    )
    (line,) = [m for m in caplog.messages if m.startswith("launch_latency ")]
    logged = json.loads(line.split(" ", 1)[1])
    assert logged["rpc_host"] is None
    assert "rpc_host" in logged["errors"]


def test_the_rpc_host_is_the_one_the_probes_went_to(
    config: AppConfig, offchain: list
) -> None:
    """After a rotation the line names the host the pool is on, not the first RPC."""
    record = measure(config, Rotating())
    assert record["rpc_host"] == "rpc-b.example:8545"


def test_a_pool_no_probe_reached_is_not_asked(
    config: AppConfig, offchain: list
) -> None:
    """Asking would build it, untimed; the line names the first RPC instead."""
    reads = Reads(block_number=ConnectionError("refused"), host="rpc-b.example:8545")
    record = measure(config, reads)
    assert "rpc_host" not in reads.calls
    assert record["rpc_host"] == "rpc-a.example"


def test_an_unparseable_mech_endpoint_keeps_the_rest(
    config: AppConfig, clock: Clock, offchain: list
) -> None:
    """An endpoint urlsplit cannot read is logged as a placeholder, never raw."""
    record = measure(config, Reads(clock, url="https://[bad]:8545/KEY"))
    assert record["rpc_ms"] == [5, 5, 5]
    assert (record["price_read_ms"], record["metadata_ms"]) == (20, 30)
    assert record["offchain_host"] == call_log.UNPARSEABLE_HOST
    assert "KEY" not in json.dumps(record)


def test_start_runs_in_the_background_under_the_session_id(
    config: AppConfig, log_lines: io.StringIO
) -> None:
    """The line, and every line a probe's reads log, carry the session's id."""

    class Logging(Reads):
        def block_number(self, chain: str) -> int:
            logging.getLogger("agent").info("rpc try 1 failed")  # as open-aea's are
            return super().block_number(chain)

    worker = launch_check.start(
        config, Logging(), session_id=SESSION_ID, chain="gnosis", mech=None
    )
    assert worker is not None
    assert worker.daemon
    worker.join(5)
    lines = log_lines.getvalue().splitlines()
    assert lines.count(f"rpc try 1 failed [session={SESSION_ID}]") == 3
    assert lines[-1].startswith("launch_latency {")
    assert lines[-1].endswith(f"[session={SESSION_ID}]")


def test_start_without_a_chain_runs_nothing(config: AppConfig) -> None:
    """With no chain to probe there is no check."""
    assert (
        launch_check.start(
            config, Reads(), session_id=SESSION_ID, chain=None, mech=None
        )
        is None
    )


def test_a_check_that_breaks_never_reaches_the_launch(
    config: AppConfig,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Whatever goes wrong inside is logged on the check's own thread."""

    def broken(*args: t.Any, **kwargs: t.Any) -> dict:
        raise RuntimeError("bug")

    monkeypatch.setattr(launch_check, "measure", broken)
    worker = launch_check.start(
        config, Reads(), session_id=SESSION_ID, chain="gnosis", mech=None
    )
    assert worker is not None
    worker.join(5)
    assert "the launch latency check failed" in caplog.text


def test_rpc_hosts_line_order(
    config: AppConfig, caplog: pytest.LogCaptureFixture
) -> None:
    """Each chain's hosts in rotation order, never a path or key."""
    caplog.set_level(logging.INFO, "agent")
    assert launch_check.rpc_hosts(config) == {
        "base": ["base.example"],
        "gnosis": ["rpc-a.example", "rpc-b.example:8545"],
    }
    launch_check.log_rpc_hosts(config)
    assert caplog.messages[-1] == (
        'rpc_hosts {"base": ["base.example"], '
        '"gnosis": ["rpc-a.example", "rpc-b.example:8545"]}'
    )


@pytest.mark.parametrize(
    ("provider", "host"),
    [
        (
            SimpleNamespace(endpoint_uri="https://rpc-b.example:8545/KEY"),
            "rpc-b.example:8545",
        ),
        (SimpleNamespace(), None),  # a given transport names no endpoint
    ],
)
def test_connect_reads_go_through_the_signer_and_the_mech_service(
    provider: SimpleNamespace, host: str | None
) -> None:
    """The adapter reads the block and the RPC host through the signer, the mech through its reader."""
    signer = SimpleNamespace(
        w3=lambda chain: SimpleNamespace(
            eth=SimpleNamespace(block_number=99), provider=provider
        )
    )
    mech = SimpleNamespace(
        priced_service_id=lambda chain, address: 42,
        offchain_url=lambda chain, service_id: f"https://{chain}/{service_id}",
    )
    reads = launch_check.ConnectReads(signer, mech)  # type: ignore[arg-type]
    assert reads.block_number("gnosis") == 99
    assert reads.service_id("gnosis", MECH) == 42
    assert reads.offchain_url("gnosis", 42) == "https://gnosis/42"
    assert reads.rpc_host("gnosis") == host


# --- the launch --------------------------------------------------------------


class _Workspace:
    """A workspace that opens (or refuses) whatever it is asked to."""

    def __init__(self, error: LaunchError | None = None) -> None:
        """Open every session, or raise `error`."""
        self.error = error
        self.opened: list[dict] = []

    def ensure(self) -> bool:
        """Report the workspace usable."""
        return True

    def open_session(self, harness: str, **kwargs: t.Any) -> str:
        """Record the launch; open it or raise."""
        self.opened.append(kwargs)
        if self.error is not None:
            raise self.error
        return harness


def _state(
    config: AppConfig, workspace: _Workspace, chat_mech: ChatMech | None
) -> SimpleNamespace:
    """Return the parts of the app state a launch reads."""
    records: list[tuple[str, dict]] = []
    return SimpleNamespace(
        config=config,
        signer=object(),
        mech=object(),
        workspace=workspace,
        settings_store=SimpleNamespace(
            load=lambda: SimpleNamespace(harness="claude_code_cli"),
            require_available=lambda harness: None,
        ),
        activity=SimpleNamespace(
            record=lambda kind, **fields: records.append((kind, fields))
        ),
        feed=None,
        chat=SimpleNamespace(mech=chat_mech),
        sessions=LaunchedSessions(lambda token: token, "workspace"),
        records=records,
    )


@pytest.fixture(name="checks")
def checks_fixture(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    """Record every launch check started, starting none."""
    started: list[dict] = []
    monkeypatch.setattr(
        launch_check, "start", lambda config, reads, **kwargs: started.append(kwargs)
    )
    monkeypatch.setattr(pearl_actions, "_write_session_notice", lambda state: None)
    return started


@pytest.mark.parametrize(
    ("chat_mech", "chain", "mech"),
    [
        (ChatMech("base", MECH, 1), "base", MECH),
        (None, "gnosis", None),  # the instance chain, RPC probes only
    ],
)
def test_launch_session_mints_id(
    config: AppConfig,
    checks: list[dict],
    chat_mech: ChatMech | None,
    chain: str,
    mech: str | None,
) -> None:
    """One new id: in the answer, the trail, OCB's launch and the check."""
    workspace = _Workspace()
    state = _state(config, workspace, chat_mech)
    launch = pearl_actions.launch_session(state)  # type: ignore[arg-type]
    session_id = launch["session_id"]
    assert call_log.valid_session_id(session_id)
    assert workspace.opened[0]["session_id"] == session_id
    assert state.records[-1][1]["session_id"] == session_id
    assert checks == [{"session_id": session_id, "chain": chain, "mech": mech}]
    assert state.sessions.of("workspace") == session_id
    again = pearl_actions.launch_session(state)  # type: ignore[arg-type]
    assert again["session_id"] != session_id  # one per launch attempt
    # the latest launch's id, for its token family only
    assert state.sessions.of("workspace") == again["session_id"]
    assert state.sessions.of("minted") is None
    assert state.sessions.of(None) is None


def test_handoff_launch_mints_id(config: AppConfig, checks: list[dict]) -> None:
    """A hand-off passes the id it minted, so a launch that raises still has one."""
    state = _state(config, _Workspace(), None)
    launch = pearl_actions.launch_session(  # type: ignore[arg-type]
        state, prompt="go", session_id=SESSION_ID
    )
    assert launch["session_id"] == SESSION_ID
    assert checks[0]["session_id"] == SESSION_ID


def test_failed_launch_has_session_id(config: AppConfig, checks: list[dict]) -> None:
    """A launch that fails answers and audits its id, and starts no check."""
    state = _state(config, _Workspace(LaunchError("no tool")), None)
    launch = pearl_actions.launch_session(state)  # type: ignore[arg-type]
    assert launch["launched"] is False
    assert call_log.valid_session_id(launch["session_id"])
    assert state.sessions.of("workspace") is None  # no session to log under
    kind, fields = state.records[-1]
    assert (kind, fields["session_id"]) == (
        "session_launch_failed",
        launch["session_id"],
    )
    assert not checks


def test_the_launch_s_lines_carry_its_session_id(
    config: AppConfig, checks: list[dict], log_lines: io.StringIO
) -> None:
    """A failed launch's warning is stamped with the id the answer carries."""
    state = _state(config, _Workspace(LaunchError("no tool")), None)
    launch = pearl_actions.launch_session(state)  # type: ignore[arg-type]
    assert f"session launch failed: no tool [session={launch['session_id']}]" in (
        log_lines.getvalue()
    )


@pytest.mark.parametrize(("status", "expected"), [(None, 200), (404, 404)])
def test_any_answer_from_the_mech_host_is_a_round_trip(
    monkeypatch: pytest.MonkeyPatch, status: int | None, expected: int
) -> None:
    """Any HTTP answer, a 404 too, is a round trip; only http(s) is ever opened."""

    def urlopen(url: str, timeout: float) -> _Answer:
        if status is not None:
            raise launch_check.HTTPError(url, status, "Not Found", {}, None)  # type: ignore[arg-type]
        return _Answer()

    monkeypatch.setattr(launch_check, "urlopen", urlopen)
    round_trip = launch_check._round_trip
    assert round_trip("https://mech.example/") == expected
    with pytest.raises(ValueError, match="not an http"):
        round_trip("file:///etc/passwd")
