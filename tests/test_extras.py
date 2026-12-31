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

"""Tests for entrypoint, MCP tools, wallet helpers, workspace launch and auth ASGI."""

import io
import json
import logging
import os
import re
import subprocess  # nosec B404 - runs our own interpreter under test
import sys
import threading
import time as time_module
import types
import typing as t
from pathlib import Path

import pytest
import requests
import uvicorn
from aea_ledger_ethereum import rpc_rotation
from aea_ledger_ethereum.rpc_rotation import RotatingHTTPProvider
from eth_account.signers.local import LocalAccount
from fastapi.testclient import TestClient
from mcp.server.fastmcp import FastMCP
from mech_client import NonceAllocator
from mech_client.utils import logger as mech_client_logger
from web3 import Web3
from web3.exceptions import ContractLogicError

from connect import __main__ as main_module
from connect import activity as activity_module
from connect import call_log, chain_pool, ocb
from connect import settings as settings_module
from connect import texts, wallet
from connect import workspace
from connect import workspace as workspace_module
from connect.activity import ActivityLog, MAX_LOG_BYTES, MINUTES_CHANGED_KIND, Metric
from connect.config import (
    AppConfig,
    ChainConfig,
    FUND_REQUIREMENTS_ENV,
    MINUTES_PER_RUN_ENV,
    OCB_CHAT_MECH_ENV_PREFIX,
    RPC_ENV_PREFIX,
    RPC_ENV_SUFFIX,
    SAFES_ENV,
    STORE_PATH_ENV,
    load_config,
)
from connect.feed import TITLE_SENT
from connect.input_errors import InputError
from connect.keystore import KeystoreError, load_account
from connect.mech import MechError, MechService
from connect.mech_types import (
    MechAnswerUnknown,
    MechDepositUnknown,
    MechNotSent,
)
from connect.run_goal import RunGoal
from connect.send_cache import IdempotencyCache
from connect.server.auth import ACTION_SCOPES, AuthFailureLimiter
from connect.server.mcp_auth import AuthMiddleware
from connect.server.receipts import SEND_WAIT_SECONDS
from connect.signer import Signer, SignerError
from connect.signer_errors import ReplayRefused
from connect.switches import PRODUCTION, Switches

from tests.conftest import (
    FakeBoundary,
    FakeW3,
    SESSION_ID,
    TEST_PASSWORD,
    audit_entries,
    audit_kinds,
    feed_on_disk,
    grant_store,
    pay,
)


class StubServer:
    """uvicorn.Server stand-in that never serves."""

    def __init__(self, config: uvicorn.Config) -> None:
        """Initialize."""
        self.config = config
        self.started = False
        self.should_exit = True

    def run(self) -> None:
        """Do nothing."""


@pytest.fixture(name="served")
def served_fixture(monkeypatch: pytest.MonkeyPatch) -> list[StubServer]:
    """Capture the servers main() builds, so tests can read the app it served."""
    servers: list[StubServer] = []

    def record(config: uvicorn.Config) -> StubServer:
        servers.append(StubServer(config))
        return servers[-1]

    monkeypatch.setattr(main_module.uvicorn, "Server", record)
    return servers


@pytest.fixture(name="boot_env")
def boot_env_fixture(
    monkeypatch: pytest.MonkeyPatch, keystore_dir: Path, store_path: Path
) -> Path:
    """Set up the standard clean-boot environment: cwd at the keystore, STORE_PATH set.

    Returns the store path so tests can assert on what a boot wrote there.
    """
    monkeypatch.chdir(keystore_dir)
    monkeypatch.setenv(STORE_PATH_ENV, str(store_path))
    monkeypatch.delenv(SAFES_ENV, raising=False)
    monkeypatch.delenv(FUND_REQUIREMENTS_ENV, raising=False)
    for key in [k for k in os.environ if k.startswith(OCB_CHAT_MECH_ENV_PREFIX)]:
        monkeypatch.delenv(key)  # a QA override left in the shell
    return store_path


@pytest.fixture(name="tty_stdin")
def tty_stdin_fixture(monkeypatch: pytest.MonkeyPatch) -> io.StringIO:
    """Fake an interactive stdin: sys.stdin becomes a StringIO claiming to be a TTY."""
    stdin = io.StringIO()
    monkeypatch.setattr(stdin, "isatty", lambda: True)
    monkeypatch.setattr("sys.stdin", stdin)
    return stdin


class TestMain:
    """Entrypoint tests."""

    @pytest.fixture(name="in_tmp_path")
    def _in_tmp_path(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """Run from tmp_path, where setup_logging opens log.txt."""
        monkeypatch.chdir(tmp_path)

    @pytest.mark.usefixtures("in_tmp_path")
    def test_setup_logging_reapplies_level(self) -> None:
        """A later setup_logging call re-applies the level once handlers exist.

        The stall watchdog may configure logging (at the default "info")
        before main() knows the operator's level; the handlers are installed
        only once, so the level must be set unconditionally or the
        operator's choice is silently ignored for the whole run.
        """
        main_module.setup_logging()
        main_module.setup_logging("debug")
        assert logging.getLogger().level == logging.DEBUG

    @pytest.mark.usefixtures("in_tmp_path")
    def test_setup_logging_filters_both_handlers(self) -> None:
        """log.txt and its stderr copy each stamp the ids, then cut URLs."""
        root = logging.getLogger()
        before = list(root.handlers)
        main_module.setup_logging()
        given = [h for h in root.handlers if h not in before]
        assert [type(h) for h in given] == [
            logging.FileHandler,
            logging.StreamHandler,
        ]
        for handler in given:
            assert [type(f) for f in handler.filters] == [
                call_log.IdFilter,
                call_log.HostOnlyFilter,
            ]

    @pytest.mark.usefixtures("in_tmp_path")
    def test_setup_logging_replaces_a_handler_installed_before_it(
        self, tmp_path: Path
    ) -> None:
        """A plain root handler left before setup_logging is replaced, not kept as a copy."""
        root = logging.getLogger()
        stray = logging.StreamHandler()
        root.addHandler(stray)
        kept = [h for h in root.handlers if type(h) is not logging.StreamHandler]
        main_module.setup_logging()
        main_module.setup_logging("debug")
        with call_log.ids(session_id=SESSION_ID, call_id="c-1"):
            logging.getLogger("agent").info("terms at https://example.org/terms/mechs")
        assert stray not in root.handlers
        assert all(h in root.handlers for h in kept)
        assert len(root.handlers) == len(kept) + 2
        lines = (tmp_path / "log.txt").read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        assert re.fullmatch(
            r"\[.+\] \[INFO\] \[agent\] terms at https://example\.org "
            rf"\[session={SESSION_ID} call=c-1\]",
            lines[0],
        )

    @pytest.mark.usefixtures("in_tmp_path")
    def test_setup_logging_from_two_threads_installs_one_pair(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The watchdog's call, racing main()'s past the check, adds no second pair."""
        lock, real_install, real_check = (
            main_module._LOGGING_SETUP,  # pylint: disable=protected-access
            main_module.install_filters,
            main_module.has_filters,
        )
        racer = threading.Thread(target=main_module.setup_logging)
        arrived, unguarded = threading.Event(), threading.Event()

        class SpyLock:  # pylint: disable=too-few-public-methods
            """The lock, telling when the racer waits on it."""

            def __enter__(self) -> None:
                if threading.current_thread() is racer:
                    arrived.set()
                lock.acquire()  # pylint: disable=consider-using-with

            def __exit__(self, *exc: object) -> None:
                lock.release()

        def check(handler: logging.Handler) -> bool:
            if threading.current_thread() is racer:
                unguarded.set()
                arrived.set()
            return real_check(handler)

        def install_while_racing(handler: logging.Handler) -> logging.Handler:
            if not arrived.is_set():  # the first handler only
                racer.start()
                assert arrived.wait(timeout=10)
                if unguarded.is_set():  # no lock: the racer is past the check too
                    racer.join()
            return real_install(handler)

        monkeypatch.setattr(main_module, "_LOGGING_SETUP", SpyLock())
        monkeypatch.setattr(main_module, "has_filters", check)
        monkeypatch.setattr(main_module, "install_filters", install_while_racing)
        main_module.setup_logging()
        racer.join()
        assert sum(call_log.has_filters(h) for h in logging.getLogger().handlers) == 2
        logging.getLogger("agent").info("once")
        lines = (tmp_path / "log.txt").read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        assert lines[0].endswith("once")

    def test_setup_logging_after_importing_mech_client_writes_log_txt(
        self, tmp_path: Path
    ) -> None:
        """In a fresh interpreter, mech-client imported first: one filtered copy of each line."""
        script = (
            "import logging, mech_client\n"
            "from connect import call_log\n"
            "from connect.__main__ import setup_logging\n"
            "assert logging.getLogger().handlers, 'mech-client left no root handler'\n"
            "setup_logging()\n"
            f"with call_log.ids(session_id={str(SESSION_ID)!r}):\n"
            "    logging.getLogger('agent').info('see https://example.org/a/b')\n"
            "logging.getLogger('aea.ledger_apis.ethereum.rpc_rotation').warning(\n"
            "    'RPC #0 error at https://rpc.example.org/v3/SECRET')\n"
        )
        done = subprocess.run(  # nosec B603 - fixed argv, our own interpreter
            [sys.executable, "-c", script],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert done.returncode == 0, done.stderr
        expected = f"see https://example.org [session={SESSION_ID}]"
        logged = (tmp_path / "log.txt").read_text(encoding="utf-8")
        assert logged.splitlines()[0].endswith(expected)
        copies = [line for line in done.stderr.splitlines() if "example.org " in line]
        assert len(copies) == 1
        assert copies[0].endswith(expected)
        assert "SECRET" not in done.stdout + done.stderr + logged
        assert logged.splitlines()[1].endswith(
            "RPC #0 error at https://rpc.example.org"
        )

    @pytest.mark.usefixtures("in_tmp_path")
    def test_mech_client_warnings_reach_connect_s_log(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """mech-client's own stdout-only logger is routed through the root handlers.

        A failed Valory Mech Check is logged by mech-client as a warning; with
        propagation off it would never reach log.txt. Re-running mech-client's
        setup afterwards must not undo the routing.
        """
        mech_logger = logging.getLogger("mech_client")
        main_module.setup_logging()
        mech_client_logger.setup_logger()  # mech-client's own setup, again
        with caplog.at_level(logging.WARNING):
            logging.getLogger("mech_client.mech_client.domain.identification").warning(
                "Could not look up x.mech.valory.xyz"
            )
        assert "Could not look up x.mech.valory.xyz" in caplog.text
        assert mech_logger.propagate is True
        assert not any(
            isinstance(h, logging.StreamHandler) for h in mech_logger.handlers
        )

    def test_parse_args_both_forms(self) -> None:
        """Both --password forms parse."""
        assert main_module.parse_args(["--password", "x"]).password == "x"  # nosec B105
        assert main_module.parse_args(["--password=y"]).password == "y"  # nosec B105

    def test_parse_args_password_stdin(self) -> None:
        """--password-stdin parses; combining or omitting the sources fails."""
        assert main_module.parse_args(["--password-stdin"]).password_stdin
        with pytest.raises(SystemExit):
            main_module.parse_args(["--password", "x", "--password-stdin"])
        with pytest.raises(SystemExit):
            main_module.parse_args([])

    def test_password_stdin_strips_line_ending(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        r"""Exactly one LF or CRLF terminator is stripped — password bytes kept.

        The middleware writes password + "\n" and closes the pipe (a Windows
        writer's text-mode pipe turns that "\n" into "\r\n"). Spaces and even
        a genuine trailing "\r" in the password itself must survive the trip
        — rstrip-style stripping would silently truncate them.
        """
        monkeypatch.setattr("sys.stdin", io.StringIO(" spaced pw \r\n"))
        resolved = main_module.resolve_password(["--password-stdin"])
        assert resolved == " spaced pw "  # nosec B105
        # password "pw\r" through a Windows text-mode pipe: pw\r + \r\n
        monkeypatch.setattr("sys.stdin", io.StringIO("pw\r\r\n"))
        assert (
            main_module.resolve_password(["--password-stdin"]) == "pw\r"
        )  # nosec B105
        # a bare trailing CR with no LF is password material, not a terminator
        # (a writer that appends nothing at all: printf '%s' "$pw" | connect)
        monkeypatch.setattr("sys.stdin", io.StringIO("pw\r"))
        assert (
            main_module.resolve_password(["--password-stdin"]) == "pw\r"
        )  # nosec B105

    def test_password_stdin_preserves_embedded_newline(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        r"""The read is EOF-terminated, not line-terminated (docker semantics).

        The account layer accepts passwords containing newlines, so the pipe
        protocol must carry them; a readline()-style read would silently
        truncate at the first "\n" and surface as a wrong-password keystore
        error. Only the single trailing terminator the writer appends is
        stripped.
        """
        monkeypatch.setattr("sys.stdin", io.StringIO("line1\nline2\n"))
        assert (
            main_module.resolve_password(["--password-stdin"]) == "line1\nline2"
        )  # nosec B105
        # password genuinely ending in "\n": writer sends pw\n + \n; exactly
        # one terminator is stripped, restoring the original
        monkeypatch.setattr("sys.stdin", io.StringIO("pw\n\n"))
        assert (
            main_module.resolve_password(["--password-stdin"]) == "pw\n"
        )  # nosec B105

    def test_password_stdin_stall_logs_a_diagnostic(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A piped read stalled past the deadline logs a warning, then proceeds.

        Log-only by design: recovery from a hung boot belongs to the
        middleware's healthcheck restart; this line is what turns that
        silent restart loop into something diagnosable from log.txt.
        """
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(main_module, "PASSWORD_STDIN_WARN_SECONDS", 0.01)

        def stalled_read() -> str:
            time_module.sleep(0.2)  # outlive the watchdog deadline
            return "pw\n"

        stdin = io.StringIO()
        monkeypatch.setattr(stdin, "read", stalled_read)
        monkeypatch.setattr("sys.stdin", stdin)
        with caplog.at_level(logging.WARNING):
            assert (
                main_module.resolve_password(["--password-stdin"]) == "pw"
            )  # nosec B105
        assert "still no password on stdin" in caplog.text

    @pytest.mark.usefixtures("tty_stdin")
    def test_password_stdin_tty_prompts(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """An interactive run gets a hidden-input prompt, not a silent hang.

        Piped stdin (the middleware launch) must stay promptless — getpass
        writes to the terminal, and a human at a TTY would otherwise stare at
        a blank line.
        """
        monkeypatch.chdir(tmp_path)  # failure paths write log.txt to cwd
        prompts: list[str] = []

        def fake_getpass(prompt: str) -> str:
            prompts.append(prompt)
            return "typed pw"

        monkeypatch.setattr(main_module.getpass, "getpass", fake_getpass)
        assert (
            main_module.resolve_password(["--password-stdin"]) == "typed pw"
        )  # nosec B105
        assert prompts == ["Enter password: "]

        monkeypatch.setattr(main_module.getpass, "getpass", lambda prompt: "")
        assert main_module.resolve_password(["--password-stdin"]) is None

    def test_main_password_stdin_happy_path(  # pylint: disable=too-many-arguments
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        account: LocalAccount,
        served: list[StubServer],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The stdin password path boots exactly like the argv path.

        This is the launch shape the middleware moves to for OPE-1832: argv is
        world-readable via /proc/<pid>/cmdline, stdin is not.
        """
        monkeypatch.setattr("sys.stdin", io.StringIO(TEST_PASSWORD + "\n"))
        caplog.set_level(logging.INFO, "agent")
        assert main_module.main(["--password-stdin"]) == 0
        # the RPC hosts are named once at start, for open-aea's retry lines
        assert any(m.startswith("rpc_hosts {") for m in caplog.messages)
        app = served[0].config.app
        assert app.state.signer.address == account.address
        with TestClient(app, base_url="http://127.0.0.1:8716") as client:
            assert client.get("/healthcheck").json() == {"is_healthy": True}
        assert app.state.chat.mech is None  # no instance chain, no chat mech

    @pytest.mark.parametrize(
        ("chain", "mech", "uncapped"),
        [
            (None, settings_module.CHAT_MECHS["gnosis"].mech, False),
            ("gnosis", None, False),
            # an override is another mech: the shipped cap is not its cap
            ("gnosis", "0x" + "ab" * 20, True),
            # another chain's shipped mech: its cap is in that chain's asset
            ("polygon", settings_module.CHAT_MECHS["gnosis"].mech, True),
        ],
    )
    def test_the_chat_needs_a_chain_a_mech_and_its_cap(  # pylint: disable=too-many-arguments
        self,
        caplog: pytest.LogCaptureFixture,
        chain: str | None,
        mech: str | None,
        uncapped: bool,
    ) -> None:
        """Any part missing is no chat, never a request at another mech's cap."""
        assert main_module.chat_mech(chain, mech) is None
        said = [
            r
            for r in caplog.records
            if "has no CHAT_MECH_MAX_PAYMENT" in r.getMessage()
        ]
        assert bool(said) is uncapped  # a missing cap is said; the rest is ocb's
        assert all(r.levelname == "ERROR" for r in said)
        shipped = settings_module.CHAT_MECHS["gnosis"]
        assert main_module.chat_mech("gnosis", shipped.mech.lower()) == (
            "gnosis",
            shipped.mech.lower(),
            shipped.max_payment,
        )

    def test_main_wires_the_chat_and_the_header_figures(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
    ) -> None:
        """The chat pays the instance chain's mech at its cap; the figures are written."""
        monkeypatch.setenv(
            "CONNECTION_LEDGER_CONFIG_LEDGER_APIS_GNOSIS_ADDRESS", "http://127.0.0.1:9"
        )
        monkeypatch.setenv(SAFES_ENV, json.dumps({"gnosis": "0x" + "22" * 20}))
        (boot_env / "transactions.json").write_text('{"count": 3}')
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        state = served[0].config.app.state
        assert state.chat.mech == (
            "gnosis",
            settings_module.CHAT_MECHS["gnosis"].mech,
            settings_module.CHAT_MECHS["gnosis"].max_payment,
        )
        performance = json.loads((boot_env / "agent_performance.json").read_text())
        assert {"name": "Transactions", "value": "3"}.items() <= performance["metrics"][
            0
        ].items()
        # the header reads the feed that cards are written to and the valuer
        # the app refreshes, not copies of them
        state.feed.event(TITLE_SENT, [{"label": "To", "value": "0x22...2222"}])
        monkeypatch.setattr(state.valuer, "figure", lambda: "$1.00")
        state.activity.write_performance()
        performance = json.loads((boot_env / "agent_performance.json").read_text())
        assert [(m["name"], m["value"]) for m in performance["metrics"]] == [
            ("Transactions", "4"),
            ("Agent Wallet", "$1.00"),
        ]

    def test_main_builds_the_production_switch_positions(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
    ) -> None:
        """Pearl's entrypoint passes no switches, so it serves PRODUCTION."""
        monkeypatch.setattr("sys.stdin", io.StringIO(TEST_PASSWORD + "\n"))
        assert main_module.main(["--password-stdin"]) == 0
        app = served[0].config.app
        assert app.state.signer.switches == PRODUCTION
        assert PRODUCTION == Switches()

    def test_the_binary_excludes_the_test_interface(self) -> None:
        """The PyInstaller build leaves connect.testing out of Pearl's binary."""
        spec = Path(__file__).parent.parent / "packaging" / "pyinstaller.spec"
        assert 'excludes=["connect.testing"]' in spec.read_text(encoding="utf-8")

    def test_the_server_imports_nothing_from_the_test_interface(self) -> None:
        """Excluding it is enough: no module the binary ships reaches for it.

        The exclude only drops a module PyInstaller would otherwise follow an
        import to, so an import of `connect.testing` from the server would
        break the binary rather than slim it.
        """
        served = Path(__file__).parent.parent / "connect"
        importers = []
        for path in served.rglob("*.py"):
            if "testing" in path.parts:
                continue
            lines = path.read_text(encoding="utf-8").splitlines()
            if any(
                line.startswith(("import ", "from ")) and "connect.testing" in line
                for line in lines
            ):
                importers.append(path.relative_to(served.parent).as_posix())
        assert importers == []

    @pytest.mark.usefixtures("tty_stdin")
    def test_main_password_tty_happy_path(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
    ) -> None:
        """A TTY-prompted password drives the same full boot as a piped one."""
        monkeypatch.setattr(
            main_module.getpass, "getpass", lambda prompt: TEST_PASSWORD
        )
        assert main_module.main(["--password-stdin"]) == 0
        assert served[0].config.app.state.workspace.reason is None

    def test_main_password_stdin_empty(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """An empty/closed stdin is a clear boot failure, not a keystore error."""
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("sys.stdin", io.StringIO(""))
        assert main_module.main(["--password-stdin"]) == 1

    def test_main_empty_argv_password(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """--password "" fails the same clear way as an empty stdin line."""
        monkeypatch.chdir(tmp_path)
        assert main_module.main(["--password", ""]) == 1

    @pytest.mark.usefixtures("tty_stdin")
    def test_main_password_read_failure(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A password read that dies is a logged exit 1, not a raw traceback.

        getpass raises EOFError on EOF-at-prompt (terminal hangup, closed
        pty); this happens before the configured logger exists, so an
        uncaught crash here would never reach log.txt. Only the exception
        class name may be logged — a UnicodeDecodeError's repr embeds the
        password bytes it was decoding.
        """
        monkeypatch.chdir(tmp_path)

        def raise_eof(prompt: str) -> str:
            raise EOFError

        monkeypatch.setattr(main_module.getpass, "getpass", raise_eof)
        with caplog.at_level(logging.ERROR):
            assert main_module.main(["--password-stdin"]) == 1
        assert "failed to read the keystore password: EOFError" in caplog.text

    @pytest.mark.usefixtures("tty_stdin")
    def test_main_password_prompt_interrupt(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """Ctrl-C at the prompt is a logged exit 1, not an uncaught interrupt.

        Pins KeyboardInterrupt's place in the except tuple: dropping it
        would pass line coverage and every other test, silently reverting
        an interactive cancel to a raw traceback.
        """
        monkeypatch.chdir(tmp_path)

        def raise_interrupt(prompt: str) -> str:
            raise KeyboardInterrupt

        monkeypatch.setattr(main_module.getpass, "getpass", raise_interrupt)
        with caplog.at_level(logging.ERROR):
            assert main_module.main(["--password-stdin"]) == 1
        assert "failed to read the keystore password: KeyboardInterrupt" in caplog.text

    def test_main_password_no_stdin_handle(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A process spawned with no stdin at all is a logged exit 1.

        On a frozen no-console launch sys.stdin is None, so even isatty()
        raises AttributeError — which must land in the except tuple like
        every other pre-logging death on this path.
        """
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("sys.stdin", None)
        with caplog.at_level(logging.ERROR):
            assert main_module.main(["--password-stdin"]) == 1
        assert "failed to read the keystore password: AttributeError" in caplog.text

    def test_main_password_pipe_read_failure(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A piped read that dies is a logged exit 1 — and leaks no password bytes.

        The pipe is the production launch path: this pins the try block
        around the read() branch, not just the getpass one, and pins
        class-name-only logging (a UnicodeDecodeError's repr embeds the
        very bytes it was decoding).
        """
        monkeypatch.chdir(tmp_path)

        def raise_decode_error(size: int = -1) -> str:
            # the decode error a bad-locale pipe read raises, bytes and all
            raise UnicodeDecodeError(
                "utf-8", b"sup3r\xffsecret\n", 5, 6, "invalid start byte"
            )

        stdin = io.StringIO()
        monkeypatch.setattr(stdin, "read", raise_decode_error)
        monkeypatch.setattr("sys.stdin", stdin)
        with caplog.at_level(logging.ERROR):
            assert main_module.main(["--password-stdin"]) == 1
        assert "failed to read the keystore password: UnicodeDecodeError" in caplog.text
        assert "secret" not in caplog.text

    def test_main_config_error(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Missing STORE_PATH env returns exit code 1."""
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv(STORE_PATH_ENV, raising=False)
        assert main_module.main(["--password", "x"]) == 1

    def test_main_keystore_error(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, store_path: Path
    ) -> None:
        """Missing keystore returns exit code 1."""
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv(STORE_PATH_ENV, str(store_path))
        assert main_module.main(["--password", "x"]) == 1

    def test_main_exits_with_a_reason_when_another_connect_holds_the_store(
        self,
        boot_env: Path,
        served: list[StubServer],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A second Connect on one STORE_PATH: logged for Pearl's log.txt, exit 1."""
        holder = NonceAllocator(boot_env, settle_timeout=1, gap_retries=0)
        try:
            assert main_module.main(["--password", TEST_PASSWORD]) == 1
        finally:
            holder.close()
        assert not served
        assert "mech queue store is locked" in caplog.text

    def test_main_happy_path(
        self,
        boot_env: Path,
        served: list[StubServer],
    ) -> None:
        """A clean boot provisions the workspace and reports itself healthy.

        The mirror of the unhealthy cases below: Pearl only opens a session
        once is_healthy turns true, so a regression that left a good boot
        unhealthy would quietly mean no session ever opens.
        """
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        assert (boot_env / ".mcp.json").exists()
        app = served[0].config.app
        assert app.state.workspace.reason is None
        with TestClient(app, base_url="http://127.0.0.1:8716") as client:
            assert client.get("/healthcheck").json() == {"is_healthy": True}

    @pytest.mark.parametrize("skipped", [None, ""])
    def test_main_logs_which_chains_have_a_safe(
        self,
        boot_env: Path,
        served: list[StubServer],
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        skipped: str | None,
    ) -> None:
        """A chain whose configured safe is skipped is missing from the line."""
        for chain in ("GNOSIS", "BASE"):
            monkeypatch.setenv(
                f"{RPC_ENV_PREFIX}{chain}{RPC_ENV_SUFFIX}", "http://127.0.0.1:9"
            )
        safes = {"gnosis": "0x" + "22" * 20, "base": skipped}
        monkeypatch.setenv(SAFES_ENV, json.dumps(safes))
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        assert "chains with a safe: ['gnosis']" in caplog.messages
        assert served

    def test_main_configures_indexers_after_logging_and_before_mech_service(
        self,
        boot_env: Path,
        served: list[StubServer],
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """Forward endpoint settings and log their sources before mech startup."""
        name = "MECHX_MARKETPLACE_BASE_SQUID_URL"
        monkeypatch.setenv(name, "https://old.example/graphql")
        monkeypatch.setenv(
            "CONNECTION_CONFIGS_CONFIG_" + name, "https://squid.example/graphql"
        )
        original = main_module.MechService

        def make_mech(*args: t.Any, **kwargs: t.Any) -> MechService:
            """Check the endpoint before constructing the first service."""
            assert os.environ[name] == "https://squid.example/graphql"
            return original(*args, **kwargs)

        monkeypatch.setattr(main_module, "MechService", make_mech)
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        assert (
            "agent",
            logging.INFO,
            f"mech indexer {name} source=template (overrides direct)",
        ) in caplog.record_tuples
        assert served

    @pytest.mark.skipif(sys.platform == "win32", reason="OCB is off on Windows")
    @pytest.mark.parametrize("source", ["shipped", "override"])
    def test_main_offers_and_launches_ocb_on_the_instance_chain(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
        source: str,
    ) -> None:
        """The chain carrying the safe decides OCB's availability and its model.

        The QA override reaches both exactly as a shipped mech does, given a
        cap entry, and the chat completions endpoint serves the mech launched.
        """
        mech = "0x" + "ab" * 20
        if source == "shipped":
            monkeypatch.setitem(settings_module.OCB_CHAT_MECHS, "gnosis", mech)
        else:
            monkeypatch.setenv("OCB_CHAT_MECH_GNOSIS", mech)
        monkeypatch.setitem(main_module.CHAT_MECH_MAX_PAYMENT, ("gnosis", mech), 7)
        monkeypatch.setenv(
            "CONNECTION_LEDGER_CONFIG_LEDGER_APIS_GNOSIS_ADDRESS", "http://127.0.0.1:9"
        )
        monkeypatch.setenv(SAFES_ENV, json.dumps({"gnosis": "0x" + "22" * 20}))
        # on Linux, bwrap must be found too: its own test covers a missing one
        monkeypatch.setattr(main_module.workspace, "bubblewrap_found", lambda: True)
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        state = served[0].config.app.state
        assert state.settings_store.harnesses()[-1] == {
            "id": "ocb_cli",
            "available": True,
        }
        opened: list[str] = []

        def terminal(path: Path, command: str) -> bool:
            opened.append(command)
            return True

        monkeypatch.setattr(workspace, "_open_terminal", terminal)
        monkeypatch.setattr(
            state.workspace.ocb, "ensure", lambda wait: Path("/opt/ocb-agent")
        )
        assert (
            state.workspace.open_session("ocb_cli", session_id=SESSION_ID) == "ocb_cli"
        )
        assert opened == [
            ocb.ocb_command(
                Path("/opt/ocb-agent"),
                mech,
                boot_env,
                workspace_module.skill_hashes(),
                session=ocb.OcbSession(SESSION_ID, Path.cwd() / ocb.OCB_LOG_SUBDIR),
            ),
        ]  # the bundled OCB takes --session-id/--log-dir
        # what GET /v1/models lists, and the model the launch line names
        assert list(state.chat_models.models) == ["chat@gnosis"]
        served_model = state.chat_models.resolve(f"chat@{mech}")
        assert served_model is not None
        assert (served_model.mech, served_model.max_payment) == (mech, 7)

    def test_main_offers_no_ocb_on_an_override_without_a_cap(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """An uncapped override is not served by chat completions, so no OCB."""
        mech = "0x" + "ab" * 20
        monkeypatch.setattr(main_module.sys, "platform", "linux")
        monkeypatch.setattr(main_module.workspace, "bubblewrap_found", lambda: True)
        monkeypatch.setenv("OCB_CHAT_MECH_GNOSIS", mech)
        monkeypatch.setenv(
            "CONNECTION_LEDGER_CONFIG_LEDGER_APIS_GNOSIS_ADDRESS", "http://127.0.0.1:9"
        )
        monkeypatch.setenv(SAFES_ENV, json.dumps({"gnosis": "0x" + "22" * 20}))
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        state = served[0].config.app.state
        assert state.settings_store.harnesses()[-1] == {
            "id": "ocb_cli",
            "available": False,
            "unavailable_reason": "model_unavailable",
        }
        assert state.chat_models.resolve(f"chat@{mech}") is None
        assert (
            f"OCB is unavailable: chat mech {mech} on gnosis has no "
            "CHAT_MECH_MAX_PAYMENT entry"
        ) in caplog.text

    def test_main_without_a_chat_mech_offers_no_ocb(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """An override for another chain does not make OCB available here."""
        monkeypatch.setattr(main_module.sys, "platform", "linux")
        monkeypatch.setitem(settings_module.OCB_CHAT_MECHS, "gnosis", None)
        monkeypatch.setenv("OCB_CHAT_MECH_POLYGON", "0x" + "ab" * 20)
        monkeypatch.setenv(
            "CONNECTION_LEDGER_CONFIG_LEDGER_APIS_GNOSIS_ADDRESS", "http://127.0.0.1:9"
        )
        monkeypatch.setenv(SAFES_ENV, json.dumps({"gnosis": "0x" + "22" * 20}))
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        harnesses = served[0].config.app.state.settings_store.harnesses()
        assert harnesses[-1]["unavailable_reason"] == "model_unavailable"
        # QA sees why the override did nothing
        assert "OCB_CHAT_MECH_POLYGON has no effect" in caplog.text

    def test_main_without_an_instance_chain_says_so(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """No safe means no instance chain, and the log names that cause."""
        monkeypatch.setenv("OCB_CHAT_MECH_GNOSIS", "0x" + "ab" * 20)
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        harnesses = served[0].config.app.state.settings_store.harnesses()
        assert harnesses[-1]["available"] is False
        assert "no single instance chain" in caplog.text
        assert (
            "OCB_CHAT_MECH_GNOSIS has no effect: no single instance chain"
            in caplog.text
        )

    def test_main_says_when_the_instance_chain_has_no_chat_mech(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A chain, no override, and nothing shipped for that chain."""
        monkeypatch.setitem(settings_module.OCB_CHAT_MECHS, "gnosis", None)
        monkeypatch.setenv(
            "CONNECTION_LEDGER_CONFIG_LEDGER_APIS_GNOSIS_ADDRESS", "http://127.0.0.1:9"
        )
        monkeypatch.setenv(SAFES_ENV, json.dumps({"gnosis": "0x" + "22" * 20}))
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        assert "gnosis has no confirmed one" in caplog.text
        assert "OCB_CHAT_MECH_GNOSIS is not set" in caplog.text

    @pytest.mark.skipif(sys.platform == "win32", reason="an extensionless bwrap")
    def test_main_keeps_ocb_off_linux_until_bubblewrap_is_installed(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
        tmp_path: Path,
    ) -> None:
        """Connect's PATH is read on every check: no restart needed."""
        monkeypatch.setattr(main_module.sys, "platform", "linux")
        # the host's own login shell may find a bwrap: its own test covers it
        monkeypatch.setattr(
            main_module.workspace, "_login_shell_finds", lambda command: False
        )
        monkeypatch.setenv("OCB_CHAT_MECH_GNOSIS", "0x" + "ab" * 20)
        cap = ("gnosis", "0x" + "ab" * 20)
        monkeypatch.setitem(main_module.CHAT_MECH_MAX_PAYMENT, cap, 7)
        monkeypatch.setenv(
            "CONNECTION_LEDGER_CONFIG_LEDGER_APIS_GNOSIS_ADDRESS", "http://127.0.0.1:9"
        )
        monkeypatch.setenv(SAFES_ENV, json.dumps({"gnosis": "0x" + "22" * 20}))
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        monkeypatch.setenv("PATH", str(bin_dir))
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        store = served[0].config.app.state.settings_store
        assert store.harnesses()[-1] == {
            "id": "ocb_cli",
            "available": False,
            "unavailable_reason": "bubblewrap_missing",
        }
        (bin_dir / "bwrap").write_text("#!/bin/sh\n", encoding="utf-8")
        (bin_dir / "bwrap").chmod(0o755)
        assert store.harnesses()[-1] == {"id": "ocb_cli", "available": True}

    def test_main_keeps_ocb_off_native_windows(
        self, monkeypatch: pytest.MonkeyPatch, boot_env: Path, served: list[StubServer]
    ) -> None:
        """The real platform reaches the rule: Windows wins over a confirmed mech."""
        monkeypatch.setattr(main_module.sys, "platform", "win32")
        monkeypatch.setenv("OCB_CHAT_MECH_GNOSIS", "0x" + "ab" * 20)
        monkeypatch.setenv(
            "CONNECTION_LEDGER_CONFIG_LEDGER_APIS_GNOSIS_ADDRESS", "http://127.0.0.1:9"
        )
        monkeypatch.setenv(SAFES_ENV, json.dumps({"gnosis": "0x" + "22" * 20}))
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        harnesses = served[0].config.app.state.settings_store.harnesses()
        assert harnesses[-1]["unavailable_reason"] == "windows_unsupported"

    def test_populate_failure_serves_unhealthy(
        self,
        monkeypatch: pytest.MonkeyPatch,
        keystore_dir: Path,
        store_path: Path,
        served: list[StubServer],
    ) -> None:
        """A workspace failure keeps the server up, but never claims health.

        Pearl opens the session as soon as we report healthy — with no
        .mcp.json and no skills, that session could not reach the signer, so
        the honest answer is unhealthy rather than an invitation we cannot
        honor.
        """
        monkeypatch.chdir(keystore_dir)
        monkeypatch.setenv(STORE_PATH_ENV, str(store_path))
        monkeypatch.setattr(
            workspace.Workspace,
            "_provision",
            lambda self: (_ for _ in ()).throw(RuntimeError("disk full")),
        )
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        app = served[0].config.app
        assert app.state.workspace.reason is not None
        with TestClient(app, base_url="http://127.0.0.1:8716") as client:
            assert client.get("/healthcheck").json() == {"is_healthy": False}
            # and the session Pearl would start is refused, not half-opened
            assert client.post("/session").status_code == 503

    def test_degraded_boot_still_writes_the_sdk_contract_file(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
    ) -> None:
        """Pearl reads agent_performance.json whatever our health says.

        A workspace that failed to populate (here: a bundle with no CLAUDE.md)
        still leaves a readable store — withholding the SDK contract file on
        top of reporting unhealthy would just break the desktop app twice.
        """
        assets = boot_env / "fake-assets"
        (assets / "skills").mkdir(parents=True)  # no CLAUDE.md: populate raises
        (assets / "lib").mkdir()
        monkeypatch.setattr(workspace, "assets_dir", lambda: assets)
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        assert served[0].config.app.state.workspace.reason is not None
        assert (boot_env / "agent_performance.json").exists()

    def test_unusable_store_serves_unhealthy(
        self,
        monkeypatch: pytest.MonkeyPatch,
        keystore_dir: Path,
        tmp_path: Path,
        served: list[StubServer],
    ) -> None:
        """A store we cannot write to must not crash-loop the binary.

        Everything that provisions the store fails here — populate and the
        performance file alike — and the middleware would just restart a
        process that dies. Serve, and report unhealthy.

        The store is placed under a regular file rather than a chmod'd
        directory: permission bits do not stop a write on Windows, and this
        failure must be reproduced on every platform we ship to.
        """
        blocker = tmp_path / "not-a-directory"
        blocker.write_text("a file where the store's parent should be")
        monkeypatch.chdir(keystore_dir)
        monkeypatch.setenv(STORE_PATH_ENV, str(blocker / "store"))
        monkeypatch.delenv(SAFES_ENV, raising=False)
        monkeypatch.delenv(FUND_REQUIREMENTS_ENV, raising=False)
        assert main_module.main(["--password", TEST_PASSWORD]) == 0  # not a crash
        assert served[0].config.app.state.workspace.reason is not None

    def test_boot_opens_no_session(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
    ) -> None:
        """Booting never opens a session: Pearl drives POST /session itself.

        Launching here would strand a failure in this process's log, where
        neither the FE nor the operator can see it.
        """
        opened: list[Path] = []
        monkeypatch.setattr(
            workspace.Workspace,
            "open_session",
            lambda self, harness=None, **kwargs: opened.append(self.path),
        )
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        assert not opened
        assert served  # it did serve — it just did not launch anything


class TestActivityExtras:
    """Activity log rotation and public performance writer."""

    def test_rotation(self, store_path: Path, activity: ActivityLog) -> None:
        """Oversized log rotates to .jsonl.1."""
        log_file = store_path / "activity_log.jsonl"
        log_file.write_text("x" * (MAX_LOG_BYTES + 1))
        activity.record("transaction", chain="testchain")
        assert (store_path / "activity_log.jsonl.1").exists()

    def test_unwritable_log_never_fails_the_caller(
        self,
        store_path: Path,
        activity: ActivityLog,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A failing disk must not undo work the caller already completed.

        record() runs after the fact — the transaction is broadcast, the
        session is open. Raising here would report those as failures and
        invite a retry of work that already happened.
        """
        monkeypatch.setattr(
            ActivityLog,
            "_append",
            lambda self, entry: (_ for _ in ()).throw(OSError("read-only fs")),
        )
        with caplog.at_level(logging.ERROR):
            activity.record("session_launched", harness="claude_code_cli")
        assert "could not persist activity entry" in caplog.text
        # the caller's work stands: still counted, so the UI stays coherent
        assert activity.count == 1

    def test_write_performance_public(
        self, store_path: Path, activity: ActivityLog
    ) -> None:
        """write_performance produces the SDK contract fields."""
        activity.write_performance()
        payload = json.loads((store_path / "agent_performance.json").read_text())
        assert set(payload) == {
            "timestamp",
            "metrics",
            "agent_behavior",
            "last_activity",
            "last_chat_message",
            "activity_goal",
        }

    def test_metrics_are_the_provider_s_figures(self, store_path: Path) -> None:
        """The header figures are written as the provider returns them."""
        figures = [
            Metric(name="Transactions", value="3", description="d", is_primary=True)
        ]
        activity = ActivityLog(store_path)
        activity.set_metrics(lambda: figures)
        activity.record("transaction", chain="testchain", tx_hash="0x" + "11" * 32)
        payload = json.loads((store_path / "agent_performance.json").read_text())
        assert payload["metrics"] == figures
        ActivityLog(store_path).write_performance()
        assert not _performance(store_path)["metrics"]  # no provider, no figures


def _performance(store_path: Path) -> dict:
    """Read agent_performance.json as Pearl reads it."""
    return json.loads((store_path / "agent_performance.json").read_text())


def _minutes_changes(store_path: Path) -> list[dict]:
    """Return the audit's minutes-per-run changes, oldest first."""
    return [
        entry
        for entry in audit_entries(store_path)
        if entry["kind"] == MINUTES_CHANGED_KIND
    ]


def _session_sets_target(store_path: Path, target: t.Any) -> None:
    """Edit activity_goal.target in place, as the session is told to."""
    payload = _performance(store_path)
    payload["activity_goal"]["target"] = target
    (store_path / "agent_performance.json").write_text(json.dumps(payload))


class TestActivityGoal:
    """The activity_goal block and the session's minutes-per-run write-back."""

    def test_block_is_written_with_the_default_target(
        self,
        store_path: Path,
        activity: ActivityLog,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A fresh store gets a not-yet-met 15-minute window, with no warning."""
        with caplog.at_level(logging.WARNING, logger="agent"):
            activity.write_performance()
        assert not caplog.records
        goal = _performance(store_path)["activity_goal"]
        assert set(goal) == {
            "unit",
            "target",
            "progress",
            "is_met",
            "period_start",
            "last_met_at",
            "updated_at",
        }
        assert (goal["unit"], goal["target"], goal["progress"]) == ("minutes", 15, 0)
        assert (goal["is_met"], goal["last_met_at"]) == (False, None)

    def test_block_is_written_after_record(
        self, store_path: Path, activity: ActivityLog
    ) -> None:
        """Every recorded action rewrites the block alongside the other keys."""
        activity.record("transaction", chain="testchain")
        payload = _performance(store_path)
        assert payload["activity_goal"]["target"] == 15
        assert payload["last_activity"] == "transaction"

    def test_session_target_is_adopted_and_audited_once(
        self, store_path: Path, activity: ActivityLog
    ) -> None:
        """A valid new target takes effect on the next write; repeating it is silent."""
        activity.write_performance()
        _session_sets_target(store_path, 30)
        activity.write_performance()
        activity.write_performance()
        assert _performance(store_path)["activity_goal"]["target"] == 30
        changes = _minutes_changes(store_path)
        assert [(c["old"], c["new"]) for c in changes] == [(15, 30)]

    @pytest.mark.parametrize("bad", [-1, 1.5, True, "30", None])
    def test_invalid_session_target_is_put_back(
        self,
        store_path: Path,
        activity: ActivityLog,
        bad: t.Any,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A value that is not a whole number >= 0 changes nothing and is rewritten."""
        activity.write_performance()
        _session_sets_target(store_path, bad)
        with caplog.at_level(logging.WARNING, logger="agent"):
            activity.write_performance()
        assert _performance(store_path)["activity_goal"]["target"] == 15
        assert "ignoring activity_goal.target" in caplog.text
        assert not _minutes_changes(store_path)

    @pytest.mark.parametrize(
        ("content", "warning"),
        [
            ("{not json", "could not read agent_performance.json back"),
            ("[" * 100_000, "could not read agent_performance.json back"),
            ("[]", "ignoring activity_goal.target in agent_performance.json: None"),
            (
                '{"activity_goal": 5}',
                "ignoring activity_goal.target in agent_performance.json: None",
            ),
            ("{}", "ignoring activity_goal.target in agent_performance.json: None"),
        ],
        ids=[
            "corrupt",
            "too-deeply-nested",
            "not-an-object",
            "block-not-an-object",
            "missing-block",
        ],
    )
    def test_unusable_file_keeps_the_current_target(
        self,
        store_path: Path,
        activity: ActivityLog,
        content: str,
        warning: str,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A file the server cannot read a target from is logged and overwritten."""
        activity.write_performance()
        (store_path / "agent_performance.json").write_text(content)
        with caplog.at_level(logging.WARNING, logger="agent"):
            activity.write_performance()
        assert _performance(store_path)["activity_goal"]["target"] == 15
        warnings = [r.getMessage() for r in caplog.records]
        assert len(warnings) == 1
        assert warnings[0].startswith(warning)
        assert not _minutes_changes(store_path)

    def test_target_at_or_below_progress_completes_the_run(
        self, store_path: Path
    ) -> None:
        """Lowering the goal to the minutes already run meets it on the next write."""
        now = [1_791_331_200.0]
        activity = ActivityLog(store_path, RunGoal(15, clock=lambda: now[0]))
        activity.write_performance()
        now[0] += 5 * 60
        _session_sets_target(store_path, 5)
        activity.write_performance()
        goal = _performance(store_path)["activity_goal"]
        assert (goal["is_met"], goal["last_met_at"]) == (True, now[0])

    def test_target_in_the_file_survives_a_restart(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
    ) -> None:
        """Boot adopts the user's value over the template default, audited as a restore."""
        monkeypatch.setenv(MINUTES_PER_RUN_ENV, "15")
        (boot_env / "agent_performance.json").write_text(
            json.dumps({"activity_goal": {"target": 45}})
        )
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        assert served
        goal = _performance(boot_env)["activity_goal"]
        assert (goal["target"], goal["progress"], goal["last_met_at"]) == (45, 0, None)
        restores = [
            entry
            for entry in audit_entries(boot_env)
            if entry["kind"] == "minutes_per_run_restored"
        ]
        assert [(r["old"], r["new"]) for r in restores] == [(15, 45)]
        assert not _minutes_changes(boot_env)

    def test_stored_default_is_not_audited_as_a_restore(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
    ) -> None:
        """A boot that finds the template default already stored audits nothing."""
        monkeypatch.setenv(MINUTES_PER_RUN_ENV, "15")
        (boot_env / "agent_performance.json").write_text(
            json.dumps({"activity_goal": {"target": 15}})
        )
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        assert served
        assert "minutes_per_run_restored" not in audit_kinds(boot_env)

    def test_boot_uses_the_configured_default(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
    ) -> None:
        """With nothing stored, the service template's default is the target."""
        monkeypatch.setenv(MINUTES_PER_RUN_ENV, "20")
        assert main_module.main(["--password", TEST_PASSWORD]) == 0
        assert served
        assert _performance(boot_env)["activity_goal"]["target"] == 20

    def test_invalid_configured_default_stops_the_boot(
        self,
        monkeypatch: pytest.MonkeyPatch,
        boot_env: Path,
        served: list[StubServer],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A bad MINUTES_PER_RUN is a logged configuration error, not a fallback."""
        monkeypatch.setenv(MINUTES_PER_RUN_ENV, "-5")
        with caplog.at_level(logging.ERROR, logger="agent"):
            assert main_module.main(["--password", TEST_PASSWORD]) == 1
        assert not served
        assert f"configuration error: {MINUTES_PER_RUN_ENV}" in caplog.text

    def test_unreadable_file_never_fails_the_write(
        self,
        store_path: Path,
        activity: ActivityLog,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A read-back error is logged, the target kept, and the file still written."""
        activity.write_performance()
        real_read_text = Path.read_text

        def read_text(path: Path, *args: t.Any, **kwargs: t.Any) -> str:
            if path.name == "agent_performance.json":
                raise PermissionError("locked")
            return real_read_text(path, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", read_text)
        with caplog.at_level(logging.WARNING, logger="agent"):
            activity.write_performance()
        monkeypatch.undo()
        assert "could not read agent_performance.json back" in caplog.text
        assert _performance(store_path)["activity_goal"]["target"] == 15

    def test_failed_audit_still_writes_the_new_target(
        self,
        store_path: Path,
        activity: ActivityLog,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """An unwritable audit log is reported as such and the change still applies."""
        activity.write_performance()
        _session_sets_target(store_path, 30)
        monkeypatch.setattr(
            activity,
            "_append",
            lambda entry: (_ for _ in ()).throw(OSError("log full")),
        )
        with caplog.at_level(logging.ERROR):
            activity.write_performance()
        assert "could not audit minutes per run 15 -> 30" in caplog.text
        assert "could not write agent_performance.json" not in caplog.text
        assert _performance(store_path)["activity_goal"]["target"] == 30

    def test_failing_disk_is_logged_not_raised(
        self,
        activity: ActivityLog,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """An OSError on write stays inside write_performance."""
        monkeypatch.setattr(
            Path,
            "replace",
            lambda self, target: (_ for _ in ()).throw(OSError("read-only fs")),
        )
        with caplog.at_level(logging.ERROR):
            activity.write_performance()
        assert "could not write agent_performance.json" in caplog.text


class TestConfigExtras:
    """Config parsing edge cases."""

    def test_safes_json_non_dict_raises(self, tmp_path: Path) -> None:
        """A JSON array of safes is a misconfiguration and fails loudly."""
        env = {STORE_PATH_ENV: str(tmp_path), SAFES_ENV: '["0xabc"]'}
        with pytest.raises(ValueError, match="JSON object"):
            load_config(env)

    def test_fund_requirements_non_dict_raises(self, tmp_path: Path) -> None:
        """A JSON array for fund requirements raises."""
        env = {STORE_PATH_ENV: str(tmp_path), FUND_REQUIREMENTS_ENV: "[1]"}
        with pytest.raises(ValueError, match="JSON object"):
            load_config(env)

    def test_fund_requirements_invalid_json_names_the_var(self, tmp_path: Path) -> None:
        """Malformed JSON names the offending env var, like the safes parser."""
        env = {STORE_PATH_ENV: str(tmp_path), FUND_REQUIREMENTS_ENV: "{nope"}
        with pytest.raises(ValueError, match=FUND_REQUIREMENTS_ENV):
            load_config(env)


def test_keystore_invalid_json(tmp_path: Path) -> None:
    """A non-JSON keystore raises KeystoreError."""
    (tmp_path / "ethereum_private_key.txt").write_text("not json")
    with pytest.raises(KeystoreError, match="not valid JSON"):
        load_account(TEST_PASSWORD, tmp_path)


def test_keystore_valid_json_but_not_keystore(tmp_path: Path) -> None:
    """Valid JSON that is not a keystore raises KeystoreError, not KeyError."""
    (tmp_path / "ethereum_private_key.txt").write_text('{"hello": "world"}')
    with pytest.raises(KeystoreError, match="failed to decrypt"):
        load_account(TEST_PASSWORD, tmp_path)


class TestAuthMiddlewareASGI:
    """Direct ASGI-level tests of the MCP mount auth."""

    @pytest.fixture
    def middleware(self, activity: ActivityLog) -> AuthMiddleware:
        """Return the mount's auth over a store holding the workspace token "tok"."""
        return AuthMiddleware(
            lambda *a: None,
            grant_store("tok"),
            activity,
            AuthFailureLimiter(),
            boundary=FakeBoundary(ACTION_SCOPES),
        )

    @staticmethod
    async def _run(
        middleware: AuthMiddleware, scope: dict
    ) -> tuple[list[dict], list[str]]:
        """Invoke the middleware, returning (sent messages, inner-app calls)."""
        sent: list[dict] = []
        passed: list[str] = []

        async def inner(scope: t.Any, receive: t.Any, send: t.Any) -> None:
            passed.append(scope["type"])

        middleware._app = inner  # pylint: disable=protected-access

        async def send(message: dict) -> None:
            sent.append(message)

        async def receive() -> dict:
            return {"type": "http.request", "body": b"", "more_body": False}

        await middleware(scope, receive, send)
        return sent, passed

    async def test_non_http_passthrough(self, middleware: AuthMiddleware) -> None:
        """Lifespan scopes bypass auth."""
        _, passed = await self._run(middleware, {"type": "lifespan"})
        assert passed == ["lifespan"]

    async def test_bad_origin_rejected(self, middleware: AuthMiddleware) -> None:
        """Cross-origin requests get 403."""
        scope = {
            "type": "http",
            "headers": [(b"origin", b"https://evil.example")],
        }
        sent, passed = await self._run(middleware, scope)
        assert sent[0]["status"] == 403
        assert not passed

    async def test_bad_token_rejected(self, middleware: AuthMiddleware) -> None:
        """Missing token gets 401."""
        sent, passed = await self._run(middleware, {"type": "http", "headers": []})
        assert sent[0]["status"] == 401
        assert not passed

    async def test_websocket_scope_refused_cleanly(
        self, middleware: AuthMiddleware
    ) -> None:
        """Websocket scopes never reach the inner app; the handshake is closed."""
        sent, passed = await self._run(middleware, {"type": "websocket", "headers": []})
        assert not passed
        assert sent == [{"type": "websocket.close"}]

    async def test_valid_request_passes(self, middleware: AuthMiddleware) -> None:
        """Correct token reaches the inner app."""
        scope = {"type": "http", "headers": [(b"authorization", b"Bearer tok")]}
        _, passed = await self._run(middleware, scope)
        assert passed == ["http"]


class TestMcpTools:
    """MCP tool behavior via the registered tool functions."""

    @pytest.fixture
    def tools(self, make_mcp: t.Callable[..., FastMCP]) -> dict[str, t.Callable]:
        """Return the registered tool functions keyed by name."""
        mcp = make_mcp()
        manager = mcp._tool_manager  # pylint: disable=protected-access
        return {tool.name: tool.fn for tool in manager.list_tools()}

    async def test_wallet_info_answers_the_reference_s_keys_and_connect_s(
        self, tools: dict[str, t.Callable], test_signer: Signer
    ) -> None:
        """B24's keys at both levels, with Connect's own per-chain ones beside them.

        This is Pearl's answer; `extra_response_fields` off holds it to the
        reference's keys alone (`tests/test_bench_surface.py`).
        """
        info = await tools["wallet_info"]()
        assert set(info) == {"eoa", "chains", "actionable_chains"}
        assert info["eoa"] == test_signer.address
        assert info["actionable_chains"] == ["testchain"]
        entry = info["chains"]["testchain"]
        assert set(entry) == {
            "safe",
            "balances",
            "tokens",
            "native_symbol",
            "rpc",
            "chain_id",
            "actionable",
        }
        assert entry["balances"]["eoa_native"] == "12345"
        assert entry["actionable"] is True
        assert "not_actionable_because" not in entry
        # `marketplace` and `facilitator` come from the chain table, which
        # holds no entry for this fake chain, so neither is reported
        assert entry["chain_id"] is None

    async def test_send_transaction_request_id_idempotency(
        self, tools: dict[str, t.Callable], fake_w3: FakeW3
    ) -> None:
        """Retrying the tool with the same request_id broadcasts exactly once."""
        first = await tools["send_transaction"](
            "testchain", "0x" + "aa" * 20, request_id="r1"
        )
        retry = await tools["send_transaction"](
            "testchain", "0x" + "aa" * 20, request_id="r1"
        )
        assert first["tx_hash"] == retry["tx_hash"]
        assert len(fake_w3.eth.sent) == 1

    async def test_send_transaction_answers_the_reference_s_three_keys(
        self, tools: dict[str, t.Callable], fake_w3: FakeW3
    ) -> None:
        """A send waits for its receipt and answers tx_hash, status, request_id."""
        fake_w3.eth.receipt = {
            "status": 1,
            "blockNumber": 7,
            "gasUsed": 21000,
            "logs": [],
        }
        result = await tools["send_transaction"]("testchain", "0x" + "aa" * 20)
        assert set(result) == {"tx_hash", "status", "request_id"}
        assert result["tx_hash"].startswith("0x")
        assert result["status"] == "success"
        assert result["request_id"] is None  # echoed as passed, absent included
        assert fake_w3.eth.receipt_waits == [SEND_WAIT_SECONDS]

    async def test_safe_transaction_spends_from_the_safe(
        self, tools: dict[str, t.Callable], fake_w3: FakeW3
    ) -> None:
        """The tool names the inner call; the server wraps it and broadcasts."""
        result = await tools["safe_transaction"](
            "testchain",
            "0x" + "aa" * 20,
            value=10**18,
            intent=pay("0x" + "aa" * 20, 10**18),
        )
        assert result["tx_hash"].startswith("0x")
        assert len(fake_w3.eth.sent) == 1

    async def test_safe_transaction_settles_like_any_other_send(
        self, tools: dict[str, t.Callable], fake_w3: FakeW3
    ) -> None:
        """`success` with no receipt when it mines; `pending` past the wait."""
        fake_w3.eth.receipt = {
            "status": 1,
            "blockNumber": 7,
            "gasUsed": 21000,
            "logs": [],
        }
        mined = await tools["safe_transaction"](
            "testchain", "0x" + "aa" * 20, request_id="r1"
        )
        assert mined == {
            "tx_hash": mined["tx_hash"],
            "status": "success",
            "request_id": "r1",
        }
        fake_w3.eth.receipt = None
        pending = await tools["safe_transaction"]("testchain", "0x" + "bb" * 20)
        assert pending == {
            "tx_hash": pending["tx_hash"],
            "status": "pending",
            "request_id": None,
        }

    @pytest.mark.parametrize("tool", ["safe_transaction", "send_transaction"])
    async def test_a_mined_revert_raises_with_the_replayed_reason(
        self,
        tools: dict[str, t.Callable],
        fake_w3: FakeW3,
        test_signer: Signer,
        app_config: AppConfig,
        monkeypatch: pytest.MonkeyPatch,
        tool: str,
    ) -> None:
        """A mined revert raises with the call replayed once at the parent block."""
        fake_w3.eth.receipt = {
            "status": 0,
            "blockNumber": 7,
            "gasUsed": 21000,
            "logs": [],
        }
        replays: list[tuple[dict, t.Any]] = []

        def replay(call: dict, block_identifier: t.Any = None) -> bytes:
            replays.append((call, block_identifier))
            raise ContractLogicError("execution reverted: STF", data="0x")

        monkeypatch.setattr(fake_w3.eth, "call", replay)
        target = "0x" + "aa" * 20  # lower case and bare hex: both taken as sent
        with pytest.raises(SignerError) as raised:
            await tools[tool]("testchain", target, value=3, data="ABCD")
        assert re.fullmatch(
            r"transaction 0x[0-9a-f]{64} reverted: execution reverted: STF",
            str(raised.value),
        )
        assert str(raised.value).startswith(texts.MINED_PREFIX)
        safe = app_config.chain("testchain").safe_address
        sender = safe if tool == "safe_transaction" else test_signer.address
        # web3 refuses an address that is not checksummed before asking the RPC
        replayed = {
            "from": Web3.to_checksum_address(t.cast(str, sender)),
            "to": Web3.to_checksum_address(target),
            "value": 3,
            "data": "0xabcd",
        }
        assert replays == [(replayed, 6)]

    @pytest.mark.parametrize("replayed", ["succeeds", "fails", "says-nothing"])
    async def test_a_revert_whose_replay_gives_no_reason_reads_the_fixed_text(
        self,
        tools: dict[str, t.Callable],
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        replayed: str,
    ) -> None:
        """A replay that does not revert, or fails, never leaves the reason empty."""
        fake_w3.eth.receipt = {
            "status": 0,
            "blockNumber": 7,
            "gasUsed": 21000,
            "logs": [],
        }

        def replay(call: dict, block_identifier: t.Any = None) -> bytes:
            if replayed == "fails":
                raise ConnectionError("https://rpc.example/v2/" + "SECRET" + "KEY")
            if replayed == "says-nothing":
                raise ContractLogicError("", data="0x")
            return b""

        monkeypatch.setattr(fake_w3.eth, "call", replay)
        with caplog.at_level("WARNING", logger="agent"):
            with pytest.raises(SignerError) as raised:
                await tools["safe_transaction"]("testchain", "0x" + "aa" * 20)
        assert str(raised.value).endswith(f" reverted: {texts.EXECUTION_REVERTED}")
        logged = "could not replay 0x" in caplog.text
        unknown = "did not revert; its reason is unknown" in caplog.text
        assert unknown is (replayed == "succeeds")
        assert logged is (replayed == "fails")
        assert "SECRETKEY" not in caplog.text

    async def test_a_post_broadcast_receipt_error_keeps_the_hash(
        self,
        tools: dict[str, t.Callable],
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A receipt-read hiccup after broadcast is 'pending', never a lost hash.

        The tx is already on-chain; reporting failure would invite a resend that
        double-spends. It comes back pending, with the hash and the error.
        """

        def boom(*_a: object, **_kw: object) -> dict:
            raise ConnectionError("rpc dropped")

        monkeypatch.setattr(fake_w3.eth, "wait_for_transaction_receipt", boom)
        result = await tools["safe_transaction"](
            "testchain", "0x" + "aa" * 20, request_id="r1"
        )
        assert fake_w3.eth.sent  # the premise: it really was broadcast first
        assert result["status"] == "pending"
        assert result["tx_hash"].startswith("0x")
        assert result["request_id"] == "r1"
        assert result["receipt_error"] == (  # not the RPC's text, and the replay advice
            "the transaction was sent, but its receipt could not be read (the cause "
            "is in Connect's log); check it with transaction_status: not_found does "
            "not prove it was not sent, so resend only under the same request_id"
        )

    async def test_a_plain_transfer_lands_in_the_feed(
        self,
        tools: dict[str, t.Callable],
        fake_w3: FakeW3,
        store_path: Path,
    ) -> None:
        """Sent funds for a session's safe transfer; none for an EOA send."""
        fake_w3.eth.receipt = {"status": 1, "blockNumber": 7, "gasUsed": 1, "logs": []}
        recipient = "0x" + "aa" * 20
        await tools["safe_transaction"](
            "testchain", recipient, value=10**18, intent=pay(recipient, 10**18)
        )
        eoa = await tools["send_transaction"]("testchain", recipient, value=10**18)
        assert eoa["status"] == "success"  # sent, and still no card
        (card,) = feed_on_disk(store_path)
        assert card["title"] == "Sent funds"
        assert card["fields"][1] == {"label": "Amount", "value": "1.00 native"}

    async def test_a_session_mech_request_lands_in_the_feed(
        self,
        tools: dict[str, t.Callable],
        mech_service: MechService,
        store_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Card a request, or a failure that surely paid nothing; nothing unknown."""
        reports: list[dict | Exception] = [
            {"chain": "testchain", "completion": "hi"},  # OCB's model turn
            MechNotSent("refused"),  # OCB's, failed
            {"chain": "testchain", "completion": "42", "payment": 0},
            {"chain": "testchain", "replayed": True},
            MechNotSent("over max_payment"),
            MechError("already in flight"),
            MechAnswerUnknown("lost", ["1"]),
            MechDepositUnknown("0x" + "ab" * 32),
            MechError("mech request failed: after paying"),  # spend-uncertain
            SignerError("refused"),  # past planning: kept as spend-uncertain
            ReplayRefused("request 'r' is already in flight; retry shortly"),
        ]

        def request(*args: t.Any, **kwargs: t.Any) -> dict:
            answer = reports.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer

        monkeypatch.setattr(mech_service, "request", request)
        await tools["mech_request"]("[]", "chat", "testchain")
        with pytest.raises(MechNotSent):
            await tools["mech_request"]("[]", "chat", "testchain")
        assert not feed_on_disk(store_path)
        mech = "0x" + "ab" * 20
        await tools["mech_request"]("q", "prediction", "testchain", priority_mech=mech)
        await tools["mech_request"]("q", "prediction", "testchain", request_id="r")
        for _ in range(7):
            with pytest.raises((MechError, SignerError)):
                await tools["mech_request"]("q", "prediction", "testchain")
        cards = feed_on_disk(store_path)
        titles = [card["title"] for card in cards]
        assert cards[0]["fields"] == [
            {"label": "Agent", "value": "0xabab...abab"},
            {"label": "Answer", "value": "42"},
            {"label": "Paid", "value": "0 base units"},
        ]
        assert titles == ["Off-chain request", "Off-chain request failed"]  # not sent
        # the one failure that proves nothing was paid, not any after it
        assert cards[1]["fields"] == [
            {"label": "Agent", "value": "Any"},
            {"label": "Reason", "value": "over max_payment"},
        ]

    async def test_safe_transaction_rejects_a_negative_value(
        self, tools: dict[str, t.Callable]
    ) -> None:
        """A negative value is the caller's mistake, caught before the chain."""
        with pytest.raises(ValueError, match="non-negative"):
            await tools["safe_transaction"]("testchain", "0x" + "aa" * 20, value=-1)

    async def test_safe_transaction_malformed_target_is_a_clean_error(
        self, tools: dict[str, t.Callable], fake_w3: FakeW3
    ) -> None:
        """A bad compose input fails as an error, not a broadcast — at the tool too."""
        with pytest.raises(SignerError, match="cannot compose"):
            await tools["safe_transaction"]("testchain", "0x1234")
        assert not fake_w3.eth.sent

    async def test_send_transaction_waits_for_its_receipt(
        self, tools: dict[str, t.Callable], fake_w3: FakeW3
    ) -> None:
        """No argument is needed for the status: success when mined, else pending."""
        fake_w3.eth.receipt = {
            "status": 1,
            "blockNumber": 7,
            "gasUsed": 21000,
            "logs": [],
        }
        mined = await tools["send_transaction"]("testchain", "0x" + "aa" * 20)
        assert mined["status"] == "success"
        fake_w3.eth.receipt = None
        pending = await tools["send_transaction"]("testchain", "0x" + "bb" * 20)
        assert pending["status"] == "pending"
        assert fake_w3.eth.receipt_waits == [SEND_WAIT_SECONDS, SEND_WAIT_SECONDS]

    async def test_transaction_status(
        self, tools: dict[str, t.Callable], fake_w3: FakeW3
    ) -> None:
        """transaction_status reports not_found, pending, success, then reverted."""
        tx_hash = "0x" + "11" * 32
        unknown = await tools["transaction_status"]("testchain", tx_hash)
        assert unknown == {"tx_hash": tx_hash, "status": "not_found"}
        fake_w3.eth.held.add(bytes.fromhex("11" * 32))
        unmined = await tools["transaction_status"]("testchain", tx_hash)
        assert unmined == {"tx_hash": tx_hash, "status": "pending"}
        fake_w3.eth.receipt = {
            "status": 1,
            "blockNumber": 7,
            "gasUsed": 21000,
            "logs": [],
        }
        mined = await tools["transaction_status"]("testchain", tx_hash)
        assert mined["status"] == "success"
        assert mined["block"] == 7
        fake_w3.eth.receipt = {**fake_w3.eth.receipt, "status": 0}
        reverted = await tools["transaction_status"]("testchain", tx_hash)
        assert reverted["status"] == "reverted"

    async def test_transaction_status_rejects_malformed_hash(
        self, tools: dict[str, t.Callable], fake_w3: FakeW3
    ) -> None:
        """A malformed hash is not_found, as the reference answers, with no RPC."""

        def no_rpc(_hash: object) -> dict:
            raise AssertionError("a malformed hash must not reach the RPC")

        fake_w3.eth.get_transaction_receipt = no_rpc  # type: ignore[method-assign,assignment]
        fake_w3.eth.get_transaction = no_rpc  # type: ignore[method-assign,assignment]
        for malformed in (
            "0xzz",
            "0x1234",
            "0x" + "11" * 31,
            "0x" + "11" * 33,
            "0x" + "11" * 16 + " " + "11" * 16,
            "0x" + "11" * 32 + "\n",
        ):
            assert await tools["transaction_status"]("testchain", malformed) == {
                "tx_hash": malformed,
                "status": "not_found",
            }

    async def test_transaction_status_surfaces_rpc_errors(
        self, tools: dict[str, t.Callable], fake_w3: FakeW3
    ) -> None:
        """A dead RPC is an error, not a fake "pending"."""

        def broken(tx_hash: object) -> dict:
            raise RuntimeError("rpc down")

        fake_w3.eth.get_transaction_receipt = broken  # type: ignore[method-assign]
        with pytest.raises(RuntimeError, match="rpc down"):
            await tools["transaction_status"]("testchain", "0x" + "11" * 32)

    async def test_sign_message(
        self, tools: dict[str, t.Callable], account: LocalAccount
    ) -> None:
        """sign_message signs a raw digest."""
        result = await tools["sign_message"]("0x" + "ab" * 32)
        assert len(bytes.fromhex(result["signature"][2:])) == 65

    async def test_sign_message_rejects_bad_hex(
        self, tools: dict[str, t.Callable]
    ) -> None:
        """A malformed digest is refused in the reference's words."""
        with pytest.raises(InputError) as refused:
            await tools["sign_message"]("0xzz")
        assert (
            str(refused.value) == "digest must be hex (0x and whole bytes), got '0xzz'"
        )

    async def test_send_transaction_rejects_negative_value(
        self, tools: dict[str, t.Callable], fake_w3: FakeW3
    ) -> None:
        """Negative amounts fail fast, before reaching the signer."""
        with pytest.raises(InputError, match="non-negative"):
            await tools["send_transaction"]("testchain", "0x" + "aa" * 20, value=-1)
        assert not fake_w3.eth.sent


class TestSignerExtras:
    """Signer edge cases."""

    def test_chain_state_builds_real_web3(
        self, monkeypatch: pytest.MonkeyPatch, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """Unknown-but-configured chains get a Web3 client, cached."""
        pool = test_signer._chains  # pylint: disable=protected-access
        pool._config.chains["otherchain"] = (  # pylint: disable=protected-access
            ChainConfig(rpc_url="http://127.0.0.1:9")
        )
        fake_w3.eth.chain_id = 4242  # type: ignore[attr-defined]

        class FakeWeb3Factory:
            """Web3 replacement returning the fake client."""

            def __new__(cls, provider: object) -> t.Any:
                """Return the fake w3."""
                return fake_w3

        monkeypatch.setattr(chain_pool, "Web3", FakeWeb3Factory)
        assert test_signer.w3("otherchain") is fake_w3
        assert test_signer.w3("otherchain") is fake_w3  # cached

    def test_rpc_pool_is_built_without_a_chain_id(
        self,
        monkeypatch: pytest.MonkeyPatch,
        app_config: AppConfig,
        test_signer: Signer,
        fake_w3: FakeW3,
    ) -> None:
        """Chainlist enrichment would route our traffic through endpoints we never chose.

        Given a chain_id, RotatingHTTPProvider appends public endpoints from
        chainlist.org as fallbacks. Rotation is sticky, so the first transport
        error moves us onto one for good, and it then sees every balance and
        price the agent decides on plus every signed transaction before it is
        public. Building the provider without a chain_id is what keeps them out.

        Asserting the pool size alone would not catch a regression: enrichment
        swallows its own failures, so it silently no-ops wherever there is no
        egress to chainlist.org and the assertion passes for the wrong reason.
        Stubbing it is what makes this hermetic.
        """
        app_config.chains["enriched"] = ChainConfig(rpc_url="https://rpc.example.test")
        fake_w3.eth.chain_id = 4242  # type: ignore[attr-defined]
        seen_chain_ids: list[int | None] = []
        captured: list[object] = []

        def fake_enrich(
            urls: list[str], chain_id: int | None = None, **_: object
        ) -> list[str]:
            """Record the chain_id, and enrich only when one was passed."""
            seen_chain_ids.append(chain_id)
            if chain_id is None:
                return urls
            return [*urls, "https://chainlist.example"]

        def fake_web3(provider: object) -> t.Any:
            """Capture the provider and return the fake client."""
            captured.append(provider)
            return fake_w3

        monkeypatch.setattr(rpc_rotation, "enrich_rpc_urls", fake_enrich)
        monkeypatch.setattr(chain_pool, "Web3", fake_web3)
        test_signer.w3("enriched")

        assert seen_chain_ids == [None]
        provider = captured[0]
        assert isinstance(provider, RotatingHTTPProvider)
        assert provider.rpc_count == 1
        assert provider.current_rpc_url == "https://rpc.example.test"

    def test_a_given_transport_answers_a_batch_call_by_call(self) -> None:
        """A chain given a transport is reached through it for a batch too."""
        asked: list[str] = []

        def transport(method: str, params: list) -> dict:
            """Record the method and answer it."""
            asked.append(method)
            return {"result": params[0]}

        provider = chain_pool._GivenTransport(  # pylint: disable=protected-access
            transport
        )
        answers = provider.make_batch_request(
            [
                (t.cast(t.Any, "eth_getBalance"), ["0x1"]),
                (t.cast(t.Any, "eth_call"), ["0x2"]),
            ]
        )
        assert asked == ["eth_getBalance", "eth_call"]
        assert [answer["result"] for answer in answers] == ["0x1", "0x2"]

    def test_a_read_times_out_sooner_than_a_send(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Each HTTP request carries the timeout of the call it makes.

        A read gets READ_TIMEOUT_SECONDS; a broadcast, a receipt read, a
        simulation and any call made inside `sending()` keep the longer
        SEND_TIMEOUT_SECONDS, so a stalled read fails fast while a send that
        reached the node is not given up on early.
        """
        provider = (
            chain_pool._TimedRotatingProvider(  # pylint: disable=protected-access
                ["https://rpc.example.test"]
            )
        )
        assert provider.rpc_count == 1  # no chainlist endpoints added
        timeouts: list[float] = []

        def post(endpoint_uri: str, data: bytes, **kwargs: t.Any) -> bytes:
            """Record the timeout the request was given and answer it."""
            timeouts.append(kwargs["timeout"])
            return b'{"jsonrpc": "2.0", "id": 0, "result": "0x1"}'

        pooled = provider._providers[0]  # pylint: disable=protected-access
        monkeypatch.setattr(
            pooled._request_session_manager,  # pylint: disable=protected-access
            "make_post_request",
            post,
        )

        for method in (
            "eth_call",
            "eth_getBalance",
            "eth_sendRawTransaction",
            "eth_sendTransaction",
            "eth_getTransactionReceipt",
            "eth_simulateV1",
            "debug_traceTransaction",
        ):
            provider.make_request(t.cast(t.Any, method), [])
        with chain_pool.sending():
            provider.make_request(t.cast(t.Any, "eth_call"), [])
        provider.make_request(t.cast(t.Any, "eth_call"), [])

        read, send = chain_pool.READ_TIMEOUT_SECONDS, chain_pool.SEND_TIMEOUT_SECONDS
        assert read < send
        assert timeouts == [read, read, send, send, send, send, send, send, read]

    @pytest.mark.parametrize("urls", [1, 2, 3, 5])
    def test_a_stalled_read_fails_within_the_rotations_own_retries(
        self, monkeypatch: pytest.MonkeyPatch, urls: int
    ) -> None:
        """Only the rotation retries a timed-out read; web3 adds none per attempt.

        A read stalled on every URL is tried 3 times with one URL, 5 with two
        and 7 with three or more, each attempt bounded by READ_TIMEOUT_SECONDS.
        """
        monkeypatch.setattr(rpc_rotation.time, "sleep", lambda seconds: None)
        provider = (
            chain_pool._TimedRotatingProvider(  # pylint: disable=protected-access
                [f"https://rpc{i}.example.test" for i in range(urls)]
            )
        )
        attempts: list[float] = []

        def stall(endpoint_uri: str, data: bytes, **kwargs: t.Any) -> bytes:
            """Time out as a stalled node does."""
            attempts.append(kwargs["timeout"])
            raise requests.exceptions.ReadTimeout("Read timed out.")

        for pooled in provider._providers:  # pylint: disable=protected-access
            assert pooled.exception_retry_configuration is chain_pool.POOLED_RETRY
            monkeypatch.setattr(
                pooled._request_session_manager,  # pylint: disable=protected-access
                "make_post_request",
                stall,
            )
        with pytest.raises(requests.exceptions.ReadTimeout):
            provider.make_request(t.cast(t.Any, "eth_call"), [])
        assert attempts == [chain_pool.READ_TIMEOUT_SECONDS] * (min(6, 2 * urls) + 1)

    @pytest.mark.parametrize(
        ("method", "status"),
        [
            ("eth_sendRawTransaction", 429),  # a broadcast's only retry
            ("eth_sendRawTransaction", 503),
            ("eth_getBalance", 522),  # a CDN's 52x the rotation does not classify
        ],
    )
    def test_one_http_error_is_retried_once_on_the_same_url(
        self, monkeypatch: pytest.MonkeyPatch, method: str, status: int
    ) -> None:
        """A 429/5xx/52x then 200 succeeds: web3 retries it once, inside the attempt.

        For a broadcast that resends the same signed bytes, which the node
        answers with the same hash; a second error stops it, so one call is
        at most two posts on this URL.
        """
        monkeypatch.setattr(rpc_rotation.time, "sleep", lambda seconds: None)
        monkeypatch.setattr(time_module, "sleep", lambda seconds: None)
        provider = (
            chain_pool._TimedRotatingProvider(  # pylint: disable=protected-access
                ["https://rpc.example.test"]
            )
        )
        posts: list[bytes] = []
        answers = [status, 200, status, status]

        def post(endpoint_uri: str, data: bytes, **kwargs: t.Any) -> bytes:
            """Answer the next status: an error, or the result."""
            posts.append(data)
            code = answers.pop(0)
            if code != 200:
                response = requests.Response()
                response.status_code = code
                raise requests.HTTPError(f"{code} Server Error", response=response)
            return b'{"jsonrpc": "2.0", "id": 0, "result": "0xab"}'

        pooled = provider._providers[0]  # pylint: disable=protected-access
        monkeypatch.setattr(
            pooled._request_session_manager,  # pylint: disable=protected-access
            "make_post_request",
            post,
        )
        assert (
            provider.make_request(t.cast(t.Any, method), ["0x01"])["result"] == "0xab"
        )
        assert len(posts) == 2
        assert posts[0] == posts[1]  # the same bytes, re-sent
        # two errors in a row: the retry is spent, and the rotation does not
        # post again (a write's non-connection error, or a 52x it leaves
        # unclassified, is raised as it is)
        posts.clear()
        with pytest.raises(requests.HTTPError):
            provider.make_request(t.cast(t.Any, method), ["0x01"])
        assert len(posts) == 2

    def test_the_pool_builds_its_http_clients_with_the_timed_provider(self) -> None:
        """A chain with no transport of its own gets the timed rotating provider."""

        class _Config:
            """The one lookup the pool makes: an HTTP chain with a known id."""

            def chain(self, name: str) -> t.Any:
                """Return the chain's config."""
                del name
                return types.SimpleNamespace(
                    transport=None,
                    rpc_url="https://rpc.example.test",
                    info={"chain_id": 100},
                )

        state = chain_pool._ChainPool(  # pylint: disable=protected-access
            t.cast(t.Any, _Config())
        ).get("gnosis")
        assert state.chain_id == 100  # no network call was made
        assert isinstance(
            state.w3.provider,
            chain_pool._TimedRotatingProvider,  # pylint: disable=protected-access
        )

    def test_the_timeout_mapping_has_one_key(self) -> None:
        """The request kwargs are a mapping holding `timeout` alone."""
        kwargs = chain_pool._MethodTimeout()  # pylint: disable=protected-access
        assert dict(kwargs) == {"timeout": chain_pool.READ_TIMEOUT_SECONDS}
        with pytest.raises(KeyError):
            kwargs.__getitem__("headers")

    def test_sends_checks_and_previews_keep_the_send_budget_for_their_reads(
        self,
        monkeypatch: pytest.MonkeyPatch,
        test_signer: Signer,
        fake_w3: FakeW3,
    ) -> None:
        """The nonce, gas and fee reads of a send are part of it, and get its timeout."""
        seen: list[float] = []
        pending = fake_w3.eth.get_transaction_count

        def count(address: str, block_identifier: str | None = None) -> int:
            """Record the timeout a read here would get."""
            seen.append(chain_pool.call_timeout("eth_getTransactionCount"))
            return pending(address, block_identifier)

        monkeypatch.setattr(fake_w3.eth, "get_transaction_count", count)
        test_signer.send("testchain", to="0x" + "aa" * 20)

        def compose(*args: t.Any, **kwargs: t.Any) -> t.NoReturn:
            """Record the timeout the safe's nonce read would get, then stop."""
            seen.append(chain_pool.call_timeout("eth_call"))
            raise SignerError("stop here")

        monkeypatch.setattr(test_signer, "_compose_safe_call", compose)
        with pytest.raises(SignerError, match="stop here"):
            test_signer.send_via_safe("testchain", "0x" + "aa" * 20)

        # the preview and the check run the same calls (fork snapshot and
        # revert, impersonation, balance reads), so they get the same budget
        assert test_signer.check("testchain", "0x" + "aa" * 20)[0] == "stop here"
        assert test_signer.refusal_reason("testchain", "0x" + "aa" * 20) == "stop here"

        def evaluate(*args: t.Any, **kwargs: t.Any) -> t.NoReturn:
            """Record the timeout the simulation's calls would get, then stop."""
            seen.append(chain_pool.call_timeout("evm_snapshot"))
            raise SignerError("stop here")

        monkeypatch.setattr(test_signer, "_evaluate", evaluate)
        with pytest.raises(SignerError, match="stop here"):
            test_signer.simulate("testchain", "0x" + "aa" * 20)

        send = chain_pool.SEND_TIMEOUT_SECONDS
        assert seen == [send] * 5
        # outside a send, the same read is a read again
        assert chain_pool.call_timeout("eth_call") == chain_pool.READ_TIMEOUT_SECONDS

    def test_broadcast_failure(
        self,
        store_path: Path,
        test_signer: Signer,
        fake_w3: FakeW3,
        activity: ActivityLog,
    ) -> None:
        """A node rejection surfaces as SignerError and is logged."""
        fake_w3.eth.fail_broadcast = True
        with pytest.raises(SignerError, match="send failed"):
            test_signer.send("testchain", to="0x" + "aa" * 20)
        assert audit_kinds(store_path)[-1] == "send_failed"

    def test_estimation_failure_is_signer_error(
        self,
        store_path: Path,
        test_signer: Signer,
        fake_w3: FakeW3,
        activity: ActivityLog,
    ) -> None:
        """A gas-estimation revert surfaces as SignerError, not a raw exception."""

        def reverting_estimate(tx: dict) -> int:
            raise ContractLogicError("execution reverted: not enough funds")

        fake_w3.eth.estimate_gas = reverting_estimate  # type: ignore[method-assign]
        with pytest.raises(SignerError, match="execution reverted"):
            test_signer.send("testchain", to="0x" + "aa" * 20)
        assert audit_kinds(store_path)[-1] == "send_failed"

    def test_concurrent_duplicate_request_id_rejected(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """A retry racing an in-flight send with the same id cannot double-spend."""
        started = threading.Event()
        release = threading.Event()
        original_estimate = fake_w3.eth.estimate_gas

        def blocking_estimate(tx: dict) -> int:
            started.set()
            release.wait(timeout=10)
            return original_estimate(tx)

        fake_w3.eth.estimate_gas = blocking_estimate  # type: ignore[method-assign]
        results: list[object] = []

        def first_send() -> None:
            results.append(
                test_signer.send("testchain", to="0x" + "aa" * 20, request_id="dup")
            )

        thread = threading.Thread(target=first_send)
        thread.start()
        assert started.wait(timeout=10)  # original is now mid-broadcast
        with pytest.raises(ReplayRefused, match="already in flight"):
            test_signer.send("testchain", to="0x" + "aa" * 20, request_id="dup")
        release.set()
        thread.join(timeout=10)
        assert len(fake_w3.eth.sent) == 1
        # after completion the cached hash is returned, still without rebroadcast
        assert (
            test_signer.send("testchain", to="0x" + "aa" * 20, request_id="dup")
            == results[0]
        )
        assert len(fake_w3.eth.sent) == 1

    def test_a_request_id_reused_for_another_call_is_refused(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """Returning the first hash would report a send that never happened."""
        first = test_signer.send("testchain", to="0x" + "aa" * 20, request_id="reuse")
        with pytest.raises(SignerError, match="used for a different call"):
            test_signer.send("testchain", to="0x" + "bb" * 20, request_id="reuse")
        assert len(fake_w3.eth.sent) == 1
        assert (
            test_signer.send("testchain", to="0x" + "aa" * 20, request_id="reuse")
            == first
        )

    def test_idempotency_cache_returns_cached_inside_run(self) -> None:
        """run() itself replays a completed key (guards the racing-caller path)."""
        cache = IdempotencyCache()
        assert cache.run("k", "s", lambda: "0xaaa") == "0xaaa"
        assert cache.run("k", "s", lambda: "0xbbb") == "0xaaa"  # action not re-run

    def test_idempotency_cache_evicts_oldest(self) -> None:
        """The result cache is bounded; the oldest replays are dropped first."""
        cache = IdempotencyCache(max_results=2)
        cache.run("a", "s", lambda: "0xa")
        cache.run("b", "s", lambda: "0xb")
        cache.run("c", "s", lambda: "0xc")
        assert cache.cached("a", "s") is None  # evicted; a very late retry re-runs
        assert cache.cached("b", "s") == "0xb"
        assert cache.cached("c", "s") == "0xc"

    def test_failed_send_releases_request_id(
        self, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """A failed send frees its request_id so a retry can re-attempt."""
        fake_w3.eth.fail_broadcast = True
        with pytest.raises(SignerError):
            test_signer.send("testchain", to="0x" + "aa" * 20, request_id="retry-me")
        fake_w3.eth.fail_broadcast = False
        tx_hash = test_signer.send(
            "testchain", to="0x" + "aa" * 20, request_id="retry-me"
        )
        assert tx_hash.startswith("0x")
        assert len(fake_w3.eth.sent) == 1  # only the successful retry broadcast

    def test_priority_fee_fallback(self, test_signer: Signer, fake_w3: FakeW3) -> None:
        """A missing eth_maxPriorityFeePerGas falls back to 1 gwei."""
        fake_w3.eth.priority_fee_raises = True
        assert test_signer.send("testchain", to="0x" + "aa" * 20).startswith("0x")

    def test_legacy_gas_price(self, test_signer: Signer, fake_w3: FakeW3) -> None:
        """Chains without base fee use legacy gasPrice."""
        fake_w3.eth.base_fee = None
        assert test_signer.send("testchain", to="0x" + "aa" * 20).startswith("0x")


class FakeToken:
    """ERC-20 contract stand-in."""

    class _Call:
        """Callable returning a fixed value."""

        def __init__(self, value: int) -> None:
            """Initialize."""
            self._value = value

        def call(self) -> int:
            """Return the value."""
            return self._value

    class _Functions:
        """Functions namespace."""

        def decimals(self) -> "FakeToken._Call":
            """Token decimals."""
            return FakeToken._Call(6)

        def balanceOf(self, _address: str) -> "FakeToken._Call":  # noqa: N802
            """Token balance."""
            return FakeToken._Call(777)

    functions = _Functions()


class TestWalletExtras:
    """wallet helpers."""

    def test_asset_balance_native_and_erc20(self, fake_w3: FakeW3) -> None:
        """Native uses get_balance; ERC-20 uses the token contract."""
        fake_w3.eth.contract = (  # type: ignore[attr-defined]
            lambda address, abi: FakeToken()
        )
        native = wallet.asset_balance(
            t.cast(Web3, fake_w3), "0x" + "00" * 20, "0x" + "aa" * 20, "c1"
        )
        assert native == (12345, 18)
        erc20 = wallet.asset_balance(
            t.cast(Web3, fake_w3), "0x" + "99" * 20, "0x" + "aa" * 20, "c1"
        )
        assert erc20 == (777, 6)
        # decimals cached on second call
        assert wallet.asset_balance(
            t.cast(Web3, fake_w3), "0x" + "99" * 20, "0x" + "aa" * 20, "c1"
        ) == (777, 6)

    def test_funds_status_resolves_safe_role(
        self, app_config: AppConfig, test_signer: Signer
    ) -> None:
        """The "safe" role resolves to the chain's configured safe address."""
        app_config.fund_requirements = {
            "testchain": {
                "safe": {"0x" + "00" * 20: {"threshold": 99999, "topup": 99999}}
            }
        }
        report = wallet.funds_status(app_config, test_signer, set())
        safe = app_config.chains["testchain"].safe_address
        assert list(report["testchain"]) == [safe]

    def test_funds_status_skips_unknown_chain_and_missing_safe(
        self, app_config: AppConfig, test_signer: Signer
    ) -> None:
        """Unknown chains and unresolvable roles are skipped."""
        app_config.chains["testchain"].safe_address = None
        app_config.fund_requirements = {
            "notachain": {"agent": {"0x" + "00" * 20: {"threshold": 1, "topup": 1}}},
            "testchain": {
                # unresolvable: no safe configured
                "safe": {"0x" + "00" * 20: {"threshold": 1, "topup": 1}},
                "agent": {"0x" + "00" * 20: {"threshold": 99999, "topup": 99999}},
            },
        }
        report = wallet.funds_status(app_config, test_signer, set())
        assert list(report) == ["testchain"]
        entry = report["testchain"][test_signer.address]["0x" + "00" * 20]
        assert entry == {
            "balance": "12345",
            "deficit": str(99999 - 12345),
            "decimals": 18,
        }

    def test_wallet_overview_error_branch(
        self,
        app_config: AppConfig,
        test_signer: Signer,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A chain whose RPC failed is reported unusable, not merely balance-less.

        Nothing established that the chain is usable, and an optimistic guess
        is what sends an agent off to plan work it cannot carry out.
        """
        monkeypatch.setattr(
            test_signer, "w3", lambda chain: (_ for _ in ()).throw(RuntimeError("down"))
        )
        overview = wallet.wallet_overview(app_config, test_signer)
        entry = overview["chains"]["testchain"]
        assert entry["balances"] == {"error": wallet.BALANCE_READ_FAILED}
        assert entry["actionable"] is False
        assert "balances unreadable" in entry["not_actionable_because"]
        assert overview["actionable_chains"] == []

    def test_overview_separates_undeployed_from_unfunded_chains(
        self, app_config: AppConfig, test_signer: Signer, fake_w3: FakeW3
    ) -> None:
        """The two unusable cases are named apart; they need different remedies.

        A chain with no safe was never deployed to. A chain with a safe but no
        gas in the EOA is deployed and merely needs funding — telling an
        operator the wrong one sends them to fix the wrong thing. The missing
        safe is reported as such even though this chain's RPC is unreachable,
        because that fact comes from configuration, not from the network.
        """
        app_config.chains["nosafe"] = ChainConfig(rpc_url="http://127.0.0.1:9")
        overview = wallet.wallet_overview(app_config, test_signer)
        assert overview["chains"]["nosafe"]["safe"] is None
        assert (
            "no service safe" in overview["chains"]["nosafe"]["not_actionable_because"]
        )
        assert overview["actionable_chains"] == ["testchain"]  # the deployed one

        # deployed, but the EOA cannot pay gas there
        fake_w3.eth.balance = 0
        overview = wallet.wallet_overview(app_config, test_signer)
        assert "no gas" in overview["chains"]["testchain"]["not_actionable_because"]
        assert overview["actionable_chains"] == []


class TestPearlRoutesExtras:
    """funds-status caching and failure handling."""

    def test_racing_pollers_rebuild_the_workspace_once(
        self, store_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The loser of the readiness race must not repopulate on top of it.

        /healthcheck is polled, so two calls can arrive together while the
        workspace is unusable. The second blocks on the lock, and by the time
        it gets in the first has already succeeded — it has to see that, not
        redo the work.
        """
        agent_workspace = workspace.Workspace(
            store_path, "tok", record_key=b"k" * 32
        )  # nosec B106
        populated: list[int] = []
        monkeypatch.setattr(
            workspace.Workspace, "_provision", lambda self: populated.append(1)
        )

        class LostTheRace:
            """A lock whose holder finished the job while we were waiting."""

            def __enter__(self) -> None:
                # pylint: disable=protected-access
                agent_workspace._reason = None  # the other poller got there first

            def __exit__(self, *_: object) -> None:
                """Nothing to release: this lock exists only to lose the race."""

        monkeypatch.setattr(agent_workspace, "_lock", LostTheRace())
        assert agent_workspace.ensure() is True
        assert populated == []  # the work was already done

    def test_funds_status_cache_hit(
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        make_app: t.Callable,
    ) -> None:
        """A warm cache short-circuits computation."""
        app = make_app(test_signer, app_config, activity)
        app.state.funds_cache["at"] = time_module.monotonic()
        app.state.funds_cache["value"] = {"cached": True}
        with TestClient(app, base_url="http://127.0.0.1:8716") as client:
            assert client.get("/funds-status").json() == {"cached": True}

    def test_shutdown_stops_the_feed_s_receipt_watchers(
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        make_app: t.Callable,
    ) -> None:
        """The lifespan closes the cards, so no watch outlives the server."""
        app = make_app(test_signer, app_config, activity)
        with TestClient(app, base_url="http://127.0.0.1:8716"):
            assert (
                not app.state.cards._stop.is_set()
            )  # pylint: disable=protected-access
        assert app.state.cards._stop.is_set()  # pylint: disable=protected-access

    def test_funds_status_cold_cache_computes_right_after_boot(  # pylint: disable=too-many-arguments
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        monkeypatch: pytest.MonkeyPatch,
        make_app: t.Callable,
    ) -> None:
        """The first request computes even when the monotonic clock is near 0."""
        monkeypatch.setattr(wallet, "funds_status", lambda *_: {"computed": True})
        app = make_app(test_signer, app_config, activity)
        monkeypatch.setattr(time_module, "monotonic", lambda: 0.0)
        with TestClient(app, base_url="http://127.0.0.1:8716") as client:
            assert client.get("/funds-status").json() == {"computed": True}

    def test_funds_status_failure_returns_empty(  # pylint: disable=too-many-arguments
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        monkeypatch: pytest.MonkeyPatch,
        make_app: t.Callable,
    ) -> None:
        """RPC failure yields {} instead of an error."""
        monkeypatch.setattr(
            wallet, "funds_status", lambda *_: (_ for _ in ()).throw(RuntimeError())
        )
        app = make_app(test_signer, app_config, activity)
        with TestClient(app, base_url="http://127.0.0.1:8716") as client:
            assert client.get("/funds-status").json() == {}


class TestSignerRoutesExtras:
    """Signer route validation edge cases."""

    def test_int_value_passthrough(  # pylint: disable=too-many-arguments
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        fake_w3: FakeW3,
        make_app: t.Callable,
    ) -> None:
        """Integer values pass the coercing validator untouched."""
        app = make_app(test_signer, app_config, activity)
        with TestClient(app, base_url="http://127.0.0.1:8716") as client:
            response = client.post(
                "/sign-and-send",
                json={
                    "chain": "testchain",
                    "to": "0x" + "aa" * 20,
                    "value": 5,
                    "intent": pay("0x" + "aa" * 20, 5),
                },
                headers={"Authorization": "Bearer tok"},
            )
        assert response.status_code == 200

    def test_negative_value_is_422(  # pylint: disable=too-many-arguments
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        fake_w3: FakeW3,
        make_app: t.Callable,
    ) -> None:
        """Negative amounts are rejected by validation, before the signer."""
        app = make_app(test_signer, app_config, activity)
        with TestClient(app, base_url="http://127.0.0.1:8716") as client:
            response = client.post(
                "/sign-and-send",
                json={"chain": "testchain", "to": "0x" + "aa" * 20, "value": -1},
                headers={"Authorization": "Bearer tok"},
            )
        assert response.status_code == 422
        assert not fake_w3.eth.sent

    def test_sign_message_bad_digest_is_400(
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        make_app: t.Callable,
    ) -> None:
        """A short digest is rejected with 400."""
        app = make_app(test_signer, app_config, activity)
        with TestClient(app, base_url="http://127.0.0.1:8716") as client:
            response = client.post(
                "/sign-message",
                json={"digest": "0xabcd"},
                headers={"Authorization": "Bearer tok"},
            )
        assert response.status_code == 400


class TestWorkspaceExtras:
    """Workspace population and launch edge cases."""

    def test_assets_dir_meipass(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The PyInstaller _MEIPASS dir containing assets/ is used."""
        (tmp_path / "assets").mkdir()
        monkeypatch.setattr(workspace.sys, "_MEIPASS", str(tmp_path), raising=False)
        assert workspace.assets_dir() == tmp_path / "assets"

    def test_assets_dir_missing_raises(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """No assets anywhere raises FileNotFoundError."""
        monkeypatch.setattr(workspace.sys, "_MEIPASS", str(tmp_path), raising=False)
        with pytest.raises(FileNotFoundError):
            workspace.assets_dir()

    def test_missing_claude_md_fails_the_workspace(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, store_path: Path
    ) -> None:
        """A bundle with no CLAUDE.md fails populate, so boot reports unhealthy.

        Warning and carrying on would open the session into a workspace with
        no idea what it is — while the server claimed to be healthy.
        """
        assets = tmp_path / "assets"
        (assets / "skills").mkdir(parents=True)
        (assets / "lib").mkdir()
        monkeypatch.setattr(workspace, "assets_dir", lambda: assets)
        agent_workspace = workspace.Workspace(
            store_path, "tok", record_key=b"k" * 32
        )  # nosec B106
        assert agent_workspace.ensure() is False
        assert "CLAUDE.md" in str(agent_workspace.reason)

    def test_invalid_mcp_json_rewritten(self, store_path: Path) -> None:
        """Corrupt .mcp.json is replaced rather than crashing."""
        (store_path / ".mcp.json").write_text("{corrupt")
        assert (
            workspace.Workspace(store_path, "tok", record_key=b"k" * 32).ensure()
            is True
        )  # nosec B106
        config = json.loads((store_path / ".mcp.json").read_text())
        assert "pearl-connect" in config["mcpServers"]

    def test_stray_file_in_skill_assets_skipped(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, store_path: Path
    ) -> None:
        """Non-directory entries under assets/skills are ignored."""
        skills = tmp_path / "assets" / "skills"
        (skills / "my-skill").mkdir(parents=True)
        (tmp_path / "assets" / "lib").mkdir()
        (skills / "my-skill" / "SKILL.md").write_text("hi")
        (skills / "stray.txt").write_text("not a skill")
        (tmp_path / "assets" / "CLAUDE.md").write_text("brief")  # populate requires it
        monkeypatch.setattr(workspace.sys, "_MEIPASS", str(tmp_path), raising=False)
        assert (
            workspace.Workspace(store_path, "tok", record_key=b"k" * 32).ensure()
            is True
        )  # nosec B106
        installed = store_path / ".claude" / "skills"
        assert (installed / "my-skill" / "SKILL.md").exists()
        assert not (installed / "stray.txt").exists()

    def test_open_url_linux(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """xdg-open success, still-launching, failure and exception paths.

        A refusal is the only place the OS says why a link did not open, and
        the caller answers every one of them with the same "is it installed?"
        guess — so both failing paths are pinned to a level the default config
        shows, carrying what the handler said. An opener still running when the
        wait ends is a handler still starting its app, which is a launch.
        """

        class Process:
            """Popen stub: an opener that exits, refuses, or outlasts the wait."""

            outcome: tuple[int | None, bytes] = (0, b"")

            def __init__(self, args: list[str], **kwargs: t.Any) -> None:
                """Write what the opener would say to the stderr it was handed."""
                kwargs["stderr"].write(self.outcome[1])

            def wait(self, timeout: float) -> int:
                """Exit with the outcome's code, or run past the timeout."""
                if self.outcome[0] is None:
                    raise workspace.subprocess.TimeoutExpired("xdg-open", timeout)
                return self.outcome[0]

        monkeypatch.setattr(workspace.sys, "platform", "linux")
        monkeypatch.setattr(workspace.subprocess, "Popen", Process)
        assert workspace._open_url(
            "claude://x", Path("/ws")
        )  # pylint: disable=protected-access

        Process.outcome = (None, b"")
        assert workspace._open_url(
            "claude://x", Path("/ws")
        )  # pylint: disable=protected-access

        Process.outcome = (4, b"no handler for x")
        with caplog.at_level("WARNING"):
            assert not workspace._open_url(  # pylint: disable=protected-access
                "claude://x?folder=/tmp", Path("/ws")  # nosec B108
            )
        assert "exit 4" in caplog.text
        assert "no handler for x" in caplog.text
        # hygiene over the half we compose, not a boundary: the stderr we pass
        # through may echo the query back, and nothing in a link is secret
        assert "folder=/tmp" not in caplog.text

        # a refusal with nothing to say still names the link and the exit code
        caplog.clear()
        Process.outcome = (1, b"")
        with caplog.at_level("WARNING"):
            assert not workspace._open_url(  # pylint: disable=protected-access
                "claude://x", Path("/ws")
            )
        assert "exit 1" in caplog.text

        caplog.clear()
        monkeypatch.setattr(
            workspace.subprocess,
            "Popen",
            lambda *a, **k: (_ for _ in ()).throw(OSError("no handler")),
        )
        with caplog.at_level("WARNING"):
            assert not workspace._open_url(  # pylint: disable=protected-access
                "claude://x", Path("/ws")
            )
        assert "no handler" in caplog.text


class TestMinutesPerRunFromPearl:
    """Pearl sets minutes per run through ActivityLog.set_minutes_per_run."""

    def test_a_change_applies_at_once_and_is_audited(
        self, store_path: Path, activity: ActivityLog
    ) -> None:
        """The target is written for the session and Auto-run alike."""
        activity.write_performance()
        assert activity.set_minutes_per_run(0) == 15
        assert _performance(store_path)["activity_goal"]["target"] == 0
        assert _performance(store_path)["activity_goal"]["is_met"] is True
        assert activity.minutes_per_run == 0
        (change,) = _minutes_changes(store_path)
        assert (change["old"], change["new"], change["by"]) == (15, 0, "pearl")

    def test_restating_the_value_is_not_audited(
        self, store_path: Path, activity: ActivityLog
    ) -> None:
        """A no-op is written but leaves no change in the trail."""
        assert activity.set_minutes_per_run(15) == 15
        assert not _minutes_changes(store_path)
        assert _performance(store_path)["activity_goal"]["target"] == 15

    def test_the_session_s_edit_is_adopted_first(
        self, store_path: Path, activity: ActivityLog
    ) -> None:
        """Pearl's change replaces what the session last wrote, not an older value."""
        activity.write_performance()
        _session_sets_target(store_path, 40)
        assert activity.set_minutes_per_run(20) == 40
        assert _performance(store_path)["activity_goal"]["target"] == 20
        changes = [(e["old"], e["new"]) for e in _minutes_changes(store_path)]
        assert changes == [(15, 40), (40, 20)]

    @pytest.mark.parametrize("minutes", [-1, True, 1.5, "15"])
    def test_an_invalid_value_changes_nothing(
        self, store_path: Path, activity: ActivityLog, minutes: t.Any
    ) -> None:
        """Only whole numbers >= 0 are taken."""
        with pytest.raises(ValueError, match="whole number"):
            activity.set_minutes_per_run(minutes)
        assert activity.minutes_per_run == 15

    def test_a_change_the_disk_refused_is_not_undone_by_the_next_write(
        self,
        store_path: Path,
        activity: ActivityLog,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The file still holds the old value; the next write persists Pearl's."""
        activity.write_performance()
        blocker = store_path / "agent_performance.json.tmp"
        blocker.mkdir()  # the atomic write's temp file cannot be created
        assert activity.set_minutes_per_run(5) == 15
        assert "could not persist minutes per run 5" in caplog.text
        assert activity.minutes_per_run == 5  # the stale file is not adopted
        assert activity.set_minutes_per_run(6) == 5  # a second change, still unsaved
        blocker.rmdir()
        activity.write_performance()
        assert _performance(store_path)["activity_goal"]["target"] == 6
        assert activity.minutes_per_run == 6

    def test_a_saved_change_lets_the_session_s_next_edit_in(
        self, store_path: Path, activity: ActivityLog
    ) -> None:
        """Once Pearl's value is on disk, the file is read back again."""
        activity.write_performance()
        activity.set_minutes_per_run(20)
        _session_sets_target(store_path, 40)
        assert activity.minutes_per_run == 40
        changes = [(e["old"], e["new"]) for e in _minutes_changes(store_path)]
        assert changes[-1] == (20, 40)

    def test_a_change_whose_audit_fails_still_stands(
        self,
        store_path: Path,
        activity: ActivityLog,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The audit is the trail, not the change."""
        monkeypatch.setattr(
            ActivityLog,
            "_append",
            lambda self, entry: (_ for _ in ()).throw(OSError("read-only fs")),
        )
        assert activity.set_minutes_per_run(5) == 15
        assert "could not audit minutes per run 15 -> 5" in caplog.text
        assert _performance(store_path)["activity_goal"]["target"] == 5


class TestRecentActions:
    """What the chat may mention beyond the feed."""

    def test_a_missing_log_has_no_actions(self, activity: ActivityLog) -> None:
        """Nothing recorded yet, nothing to tell."""
        assert activity.recent_actions("chat") == []

    def test_an_unreadable_log_is_logged_and_unavailable(
        self,
        store_path: Path,
        activity: ActivityLog,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A log the chat cannot read is reported, not hidden."""
        (store_path / "activity_log.jsonl").mkdir()
        assert activity.recent_actions("chat") is None  # not "nothing done"
        assert "could not read activity_log.jsonl" in caplog.text

    def test_only_sessions_transactions_and_session_requests_are_kept(
        self, store_path: Path, activity: ActivityLog
    ) -> None:
        """No amounts, no chat requests, no junk lines; newest last, bounded."""
        activity.record("transaction", chain="testchain", value="5")
        activity.record("sign_message", digest="0x")
        activity.record("mech_request", chain="testchain", tool="chat")
        activity.record("mech_request", chain="testchain", tool="prediction")
        with (store_path / "activity_log.jsonl").open("ab") as f:
            f.write(b'junk\n[1]\n{"kind": ["x"]}\n\xff\xfe\n')
            f.write(b'{"kind": "transaction", "timestamp": null}\n')
            f.write(b'{"kind": "transaction", "timestamp": true}\n')
            f.write(b'{"kind": "transaction", "timestamp": 99999999999999999999}\n')
            f.write(b"[" * 100_000 + b"\n")  # nested past the parser's recursion limit
        activity.record("session_launched", harness="codex_cli", requested="x")
        everything = activity.recent_actions("chat")
        assert everything is not None
        assert [a["what"] for a in everything] == [
            "on-chain transaction",
            "request to a specialized agent",
            "session started",
        ]
        assert everything[1]["tool"] == "prediction"
        assert everything[0]["chain"] == "testchain"
        assert "value" not in everything[0]
        newest = activity.recent_actions("chat", limit=1)
        assert newest == everything[-1:]
        assert newest[0]["harness"] == "codex_cli"

    def test_an_action_is_stamped_in_utc_minutes_and_names_only_strings(
        self, store_path: Path, activity: ActivityLog
    ) -> None:
        """The chat reads a fixed time format, and no field the session made odd."""
        line = {"kind": "transaction", "timestamp": 90061, "chain": 5, "tool": "x"}
        (store_path / "activity_log.jsonl").write_text(json.dumps(line) + "\n")
        assert activity.recent_actions("chat") == [
            {"at": "1970-01-02 01:01 UTC", "what": "on-chain transaction", "tool": "x"}
        ]

    def test_the_log_is_read_under_the_lock_rotation_takes(
        self, activity: ActivityLog, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No handle stays open across a rotation, which Windows would refuse."""
        activity.record("transaction", chain="testchain")
        real = activity._path  # pylint: disable=protected-access
        held: list[bool] = []

        class Probe:  # pylint: disable=too-few-public-methods
            """The log's path, noting whether the lock is held when it opens."""

            def open(self, *args: t.Any, **kwargs: t.Any) -> t.IO[str]:
                """Open the real log."""
                held.append(activity._lock.locked())  # pylint: disable=protected-access
                return real.open(*args, **kwargs)

        monkeypatch.setattr(activity, "_path", Probe())
        assert activity.recent_actions("chat")
        assert held == [True]

    def test_a_rotation_does_not_hide_the_actions_before_it(
        self, store_path: Path, activity: ActivityLog, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Just rotated, the short new log is read after the rotated one's tail."""
        activity.record("transaction", chain="testchain")
        monkeypatch.setattr(activity_module, "MAX_LOG_BYTES", 0)
        activity.record("session_launched", harness="codex_cli", requested="x")
        assert (store_path / "activity_log.jsonl.1").exists()
        assert [a["what"] for a in activity.recent_actions("chat") or []] == [
            "on-chain transaction",
            "session started",
        ]
        monkeypatch.setattr(activity_module, "RECENT_SCAN_LINES", 1)
        real_tail = activity_module._tail  # pylint: disable=protected-access
        read: list[str] = []

        def tail(path: Path) -> t.Any:
            read.append(path.name)
            return real_tail(path)

        monkeypatch.setattr(activity_module, "_tail", tail)
        assert [a["what"] for a in activity.recent_actions("chat") or []] == [
            "session started"
        ]
        # a full current log needs no older one: the rotated file is never opened
        assert read == ["activity_log.jsonl"]

    def test_only_the_newest_lines_are_scanned(
        self, activity: ActivityLog, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A visible line older than RECENT_SCAN_LINES is never reached."""
        activity.record("transaction", chain="testchain")
        activity.record("session_launched", harness="codex_cli", requested="x")
        activity.record("sign_message", digest="0x")
        monkeypatch.setattr(activity_module, "RECENT_SCAN_LINES", 2)
        assert [a["what"] for a in activity.recent_actions("chat") or []] == [
            "session started"
        ]
