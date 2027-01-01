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

"""Test endpoints module."""

import dataclasses
import json
import logging
import mimetypes
import re
import threading
import time
import typing as t
from pathlib import Path
from types import SimpleNamespace

import pytest
from eth_account.signers.local import LocalAccount
from eth_utils import to_checksum_address
from fastapi.testclient import TestClient
from mech_client import NonceAllocator, NonceRefused, RULE_QUEUE_LOCKED
from web3 import Web3
from web3.exceptions import ContractLogicError

from connect import wallet as wallet_module
from connect import workspace
from connect.activity import ActivityLog
from connect.config import AppConfig
from connect.feed import Counted, Feed, LifetimeCount
from connect.safe import APPROVE_HASH_SELECTOR, MULTICALL3, exec_transaction
from connect.server import app as app_module
from connect.server import receipts
from connect.settings import HARNESSES, UnavailableReason
from connect.signer import Signer
from connect.signer_errors import ReplayRefused
from connect.switches import Switches
from connect.texts import GUARD_NO_APPROVE_HASH, GUARD_NO_WRAPPED_SAFE_CALL
from connect.tokens import known_token_table
from connect.wallet_value import WalletValuer

from tests.conftest import (
    FakeW3,
    MCP_HEADERS,
    audit_entries,
    audit_kinds,
    batch_calldata,
    feed_on_disk,
    pay,
)

TOKEN = "unit-test-token"  # nosec B105


@pytest.fixture
def client(
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
    make_app: t.Callable,
) -> t.Iterator[TestClient]:
    """Client."""
    app = make_app(test_signer, app_config, activity, token=TOKEN)
    with TestClient(app, base_url="http://127.0.0.1:8716") as client:
        yield client


def _complete_bundle(assets: Path) -> None:
    """Give a fake bundle what the workspace provisions from.

    A bundle is not only a UI: without CLAUDE.md, the skills and the shared
    library the workspace
    cannot be provisioned, and the server would report itself unhealthy — which
    is exactly what these tests must NOT be measuring.
    """
    (assets / "CLAUDE.md").write_text("brief")
    (assets / "skills").mkdir(exist_ok=True)
    (assets / "lib").mkdir(exist_ok=True)


def auth(extra: dict | None = None) -> dict:
    """Auth."""
    return {"Authorization": f"Bearer {TOKEN}", **(extra or {})}


class TestOpenEndpoints:
    """TestOpenEndpoints."""

    def test_healthcheck(self, client: TestClient) -> None:
        """Test healthcheck."""
        response = client.get("/healthcheck")
        assert response.status_code == 200
        # is_healthy is the only field the middleware's HealthChecker reads;
        # no decorative FSM fields (rounds, transition counters)
        assert response.json() == {"is_healthy": True}

    def test_bundled_ui_is_served_and_shadows_nothing(
        self,
        make_app: t.Callable,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A UI build in assets/ui is served at /, with the API untouched.

        The whole integration contract: replace what is in that directory,
        change nothing else.
        """
        assets = tmp_path / "assets"
        ui = assets / "ui"
        (ui / "assets").mkdir(parents=True)
        (ui / "index.html").write_text("<!doctype html><title>the real ui</title>")
        (ui / "assets" / "app.js").write_text("console.log('hi')")
        (ui / "assets" / "blob.q7x").write_bytes(b"\x00\x01")  # nothing types this
        _complete_bundle(assets)  # the workspace provisions from it too
        monkeypatch.setattr(workspace, "assets_dir", lambda: assets)

        app = make_app(test_signer, app_config, activity)
        # the UI is the last route by construction, not by hope: a router
        # appended below this catch-all would be silently swallowed
        assert app.router.routes[-1].path == "/{asset_path:path}"

        with TestClient(app, base_url="http://127.0.0.1:8716") as client:
            page = client.get("/")
            assert page.status_code == 200
            assert "<title>the real ui</title>" in page.text  # not the stand-in
            assert "Pearl Connect" not in page.text
            asset = client.get("/assets/app.js")
            assert asset.status_code == 200
            # a JavaScript type — the spelling moved from application/ to text/
            # in 3.12, and both are executable; what matters is that it is one
            # of them (see test_content_types_never_come_from_the_machine)
            assert "javascript" in asset.headers["content-type"]
            assert client.get("/").headers["content-type"].startswith("text/html")
            # a build can ship anything; what nothing types, we do not guess at
            binary = client.get("/assets/blob.q7x")
            assert binary.headers["content-type"] == "application/octet-stream"
            # no SPA history fallback: an unknown path is a 404, not index.html
            assert client.get("/dashboard").status_code == 404
            # the API keeps precedence: the UI only sees what no route took
            assert client.get("/healthcheck").json() == {"is_healthy": True}
            assert client.get("/settings").status_code == 200

    def test_content_types_never_come_from_the_machine(
        self,
        make_app: t.Callable,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A hostile mimetypes registry cannot reach what we serve.

        On Windows, mimetypes.guess_type() answers from HKEY_CLASSES_ROOT, so
        the type served for .js would be whatever that machine says. A box that
        maps it to text/plain has the browser refuse to execute the script —
        the UI breaks for that operator alone, on a machine we cannot
        reproduce. This is what the private MimeTypes() buys.
        """
        assets = tmp_path / "assets"
        ui = assets / "ui"
        ui.mkdir(parents=True)
        (ui / "index.html").write_text("<!doctype html>")
        (ui / "app.js").write_text("console.log('hi')")
        _complete_bundle(assets)
        monkeypatch.setattr(workspace, "assets_dir", lambda: assets)
        # the registry, at its worst
        monkeypatch.setattr(
            mimetypes, "guess_type", lambda *_a, **_kw: ("text/plain", None)
        )

        with TestClient(
            make_app(test_signer, app_config, activity),
            base_url="http://127.0.0.1:8716",
        ) as client:
            assert "javascript" in client.get("/app.js").headers["content-type"]
            assert client.get("/").headers["content-type"].startswith("text/html")

    def test_the_ui_is_read_once_at_boot(
        self,
        make_app: t.Callable,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A rewrite of index.html after boot does not reach the operator.

        Why it matters is `workspace.load_ui_bundle`'s docstring.
        """
        assets = tmp_path / "assets"
        ui = assets / "ui"
        ui.mkdir(parents=True)
        index = ui / "index.html"
        index.write_text("<!doctype html><title>the shipped page</title>")
        _complete_bundle(assets)
        monkeypatch.setattr(workspace, "assets_dir", lambda: assets)

        with TestClient(
            make_app(test_signer, app_config, activity),
            base_url="http://127.0.0.1:8716",
        ) as client:
            index.write_text("<!doctype html><title>password harvester</title>")
            page = client.get("/")
            assert "the shipped page" in page.text
            assert "harvester" not in page.text

    def test_a_ui_is_served_at_root(self, client: TestClient) -> None:
        """Whatever build is bundled, / answers with it — and only that.

        Held to what must be true of ANY build, because the real UI replaces
        this directory: pinning the stand-in's markup here is what would make
        the documented integration ("replace the directory, change nothing
        else") turn the suite red. The stand-in's own contract is pinned
        against the file on disk instead.
        """
        page = client.get("/")
        assert page.status_code == 200
        assert page.headers["content-type"].startswith("text/html")
        # the API keeps precedence: the UI only sees what no route took
        assert client.get("/healthcheck").json() == {"is_healthy": True}
        assert client.get("/settings").status_code == 200

    def test_the_bundled_ui_calls_the_api_by_the_names_it_answers(
        self, client: TestClient
    ) -> None:
        """The real UI's contract with the server, pinned against its bundle.

        Nothing in the Python suite executes the UI's JavaScript. So at least
        hold the shipped bundle to the endpoint paths and settings values it
        embeds: renaming either side would otherwise break the control surface
        with every test still green.

        Since v0.1.2-connect the UI no longer offers a mode control
        (VLOP-114), so the mode values are deliberately not pinned — the
        harness select is the one settings control the page still submits.
        """
        ui_dir = workspace.assets_dir() / workspace.UI_SUBDIR
        bundle = "".join(
            path.read_text(encoding="utf-8", errors="ignore")
            for path in sorted((ui_dir / "assets").glob("*.js"))
        )
        # the endpoints the build drives, same-origin on this server's port
        for needle in ("/settings", "/session", "127.0.0.1:8716"):
            assert needle in bundle
        # the harness values it submits must be values the API accepts — a
        # typo here is invisible to every other test in the suite
        for harness in HARNESSES:
            assert f'"{harness}"' in bundle, (
                f"the bundled UI offers no {harness!r}: bundle a connect-ui "
                "release that does (docs/agent-ui.md)"
            )
        # a text entry (reason:"..."), not the dev mock's bare reason key
        for reason in t.get_args(UnavailableReason):
            assert re.search(rf"(?<![\w$])\"?{reason}\"?:[\"'`]", bundle), (
                f"the bundled UI has no text for {reason!r}: bundle a connect-ui "
                "release that does (docs/agent-ui.md)"
            )
        assert "minutes_per_run" in bundle  # it reads and sets minutes per run
        # the canonical shape it renders, exactly as GET /settings returns it
        served = client.get("/settings").json()
        assert set(served) == {"protected", "harness", "harnesses", "minutes_per_run"}
        assert set(served["protected"]) == {"mode", "whitelist"}

    def test_ui_has_no_password_field(self) -> None:
        """The shipped page renders no password input: Connect takes none."""
        ui_dir = workspace.assets_dir() / workspace.UI_SUBDIR
        page = (ui_dir / "index.html").read_text(encoding="utf-8")
        assert not re.search(r"type=[\"']?password", page, re.IGNORECASE)
        bundle = "".join(
            path.read_text(encoding="utf-8", errors="ignore")
            for path in sorted((ui_dir / "assets").glob("*.js"))
        )
        assert 'type:"password"' not in bundle
        assert not re.search(r"\.Password\b(?!\s*=)", bundle), (
            "the bundled UI renders a password field: bundle a connect-ui "
            "release without one (docs/agent-ui.md)"
        )

    def test_no_route_takes_a_password(self, client: TestClient) -> None:
        """No request body the API accepts has a password field."""
        schemas = client.app.openapi()["components"]["schemas"]  # type: ignore[attr-defined]
        assert not [
            name
            for name, schema in schemas.items()
            if any("password" in field for field in schema.get("properties", {}))
        ]

    def test_api_survives_a_bundle_without_a_ui(
        self,
        make_app: t.Callable,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A bundle with no UI at all still serves the agent, just no page."""
        assets = tmp_path / "assets"
        assets.mkdir()
        _complete_bundle(assets)
        monkeypatch.setattr(workspace, "assets_dir", lambda: assets)
        with TestClient(
            make_app(test_signer, app_config, activity),
            base_url="http://127.0.0.1:8716",
        ) as client:
            assert client.get("/").status_code == 404
            assert client.get("/healthcheck").json() == {"is_healthy": True}

    def test_healthcheck_reports_unready(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Health is the FE's cue to open a session, so it must not lie.

        POST /session lands the moment this turns true; a server whose
        workspace it could not build says so, and refuses the session it could
        not have honored — naming the reason, not an opaque "unhealthy".
        """
        monkeypatch.setattr(
            workspace.Workspace,
            "_provision",
            lambda self: (_ for _ in ()).throw(OSError("store volume not mounted")),
        )
        assert client.get("/healthcheck").json() == {"is_healthy": False}
        session = client.post("/session")
        assert session.status_code == 503
        assert "store volume not mounted" in session.json()["detail"]

    def test_a_transient_workspace_failure_heals_itself(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A boot failure that clears on its own must not need a restart.

        Pearl only calls POST /session once we report healthy, so a server that
        can never become healthy is never asked to heal — the retry has to sit
        on the poller's path, or one unlucky boot bricks the agent until
        somebody restarts it.
        """
        state = client.app.state  # type: ignore[attr-defined]
        attempts: list[int] = []

        def flaky(self: workspace.Workspace) -> None:
            attempts.append(1)
            if len(attempts) == 1:  # the store volume was still mounting
                raise OSError("store volume not mounted")

        monkeypatch.setattr(workspace.Workspace, "_provision", flaky)
        assert client.get("/healthcheck").json() == {"is_healthy": False}
        assert client.get("/healthcheck").json() == {"is_healthy": True}
        assert state.workspace.reason is None
        # and healthy stays healthy: no repopulating on every poll thereafter
        assert client.get("/healthcheck").json() == {"is_healthy": True}
        assert len(attempts) == 2

    def test_funds_status_empty_without_requirements(self, client: TestClient) -> None:
        """Test funds status empty without requirements."""
        response = client.get("/funds-status")
        assert response.status_code == 200
        assert response.json() == {}

    def test_funds_status_shape(
        self, client: TestClient, app_config: AppConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Test funds status shape."""
        app_config.fund_requirements = {
            "testchain": {"agent": {"0x" + "00" * 20: {"threshold": 100, "topup": 500}}}
        }
        monkeypatch.setattr(wallet_module, "asset_balance", lambda *a, **k: (40, 18))
        response = client.get("/funds-status")
        assert response.status_code == 200
        body = response.json()
        (chain_entry,) = body.values()
        (asset_entry,) = list(chain_entry.values())[0].values()
        assert asset_entry == {"balance": "40", "deficit": "460", "decimals": 18}

    def test_index_html_has_no_token(self, client: TestClient) -> None:
        """Test index html has no token."""
        response = client.get("/")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/html")
        assert TOKEN not in response.text


def _wait_for(condition: t.Callable[[], bool], timeout: float = 5.0) -> bool:
    """Poll until condition() holds or the timeout passes."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.01)
    return condition()


class TestPerformanceRefresh:
    """The lifespan job that keeps agent_performance.json current."""

    def test_job_writes_the_block_while_serving_and_stops_after(
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        make_app: t.Callable,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """While the app runs the file is rewritten; on shutdown the job ends."""
        monkeypatch.setattr(app_module, "PERFORMANCE_REFRESH_SECONDS", 0.01)
        performance = app_config.store_path / "agent_performance.json"
        writes: list[int] = []
        write_performance = activity.write_performance

        def counted_write() -> None:
            writes.append(1)
            write_performance()

        monkeypatch.setattr(activity, "write_performance", counted_write)
        app = make_app(test_signer, app_config, activity, token=TOKEN)
        with TestClient(app, base_url="http://127.0.0.1:8716"):
            assert _wait_for(performance.exists)
            goal = json.loads(performance.read_text())["activity_goal"]
            assert (goal["unit"], goal["target"]) == ("minutes", 15)
        writes_at_shutdown = len(writes)
        time.sleep(0.1)
        assert len(writes) == writes_at_shutdown

    def test_job_adopts_a_session_edit(
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        make_app: t.Callable,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """An edit of activity_goal.target takes effect with nothing else happening."""
        monkeypatch.setattr(app_module, "PERFORMANCE_REFRESH_SECONDS", 0.01)
        performance = app_config.store_path / "agent_performance.json"
        app = make_app(test_signer, app_config, activity, token=TOKEN)
        with TestClient(app, base_url="http://127.0.0.1:8716"):
            assert _wait_for(performance.exists)
            # hold the lock so the edit cannot land between a tick's read and write
            with activity._lock:  # pylint: disable=protected-access
                payload = json.loads(performance.read_text())
                payload["activity_goal"]["target"] = 30
                performance.write_text(json.dumps(payload))
            assert _wait_for(
                lambda: "minutes_per_run_changed" in audit_kinds(app_config.store_path)
            )
        changes = [
            (entry["old"], entry["new"])
            for entry in audit_entries(app_config.store_path)
            if entry["kind"] == "minutes_per_run_changed"
        ]
        assert changes == [(15, 30)]
        assert json.loads(performance.read_text())["activity_goal"]["target"] == 30

    @pytest.mark.parametrize("error", [OSError, RecursionError])
    def test_failing_write_does_not_end_the_job(
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        make_app: t.Callable,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        error: type[Exception],
    ) -> None:
        """A write that fails, however it fails, is logged and retried next tick."""
        monkeypatch.setattr(app_module, "PERFORMANCE_REFRESH_SECONDS", 0.01)
        attempts: list[int] = []

        def failing_write() -> None:
            attempts.append(1)
            raise error("boom")

        monkeypatch.setattr(activity, "_write_performance", failing_write)
        app = make_app(test_signer, app_config, activity, token=TOKEN)
        with caplog.at_level(logging.ERROR, logger="agent"):
            with TestClient(app, base_url="http://127.0.0.1:8716"):
                assert _wait_for(lambda: len(attempts) >= 2)
        assert "agent_performance.json" in caplog.text


class TestHeaderFigures:
    """The refresh that seeds the Transactions count and values the wallet."""

    def test_a_blocked_figures_refresh_never_holds_the_performance_write(
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        make_app: t.Callable,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The run window keeps its rewrite while the wallet's RPCs hang."""
        monkeypatch.setattr(app_module, "PERFORMANCE_REFRESH_SECONDS", 0.01)
        release = threading.Event()
        monkeypatch.setattr(app_module, "refresh_figures", lambda *a: release.wait(5))
        writes: list[int] = []
        write = activity.write_performance

        def counted() -> None:
            writes.append(1)
            write()

        monkeypatch.setattr(activity, "write_performance", counted)
        app = make_app(test_signer, app_config, activity, token=TOKEN)
        with TestClient(app, base_url="http://127.0.0.1:8716"):
            assert _wait_for(lambda: len(writes) >= 3)
            release.set()

    def test_a_failed_refresh_still_writes_the_file(
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        make_app: t.Callable,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The figures are best effort; agent_performance.json is not."""
        monkeypatch.setattr(app_module, "PERFORMANCE_REFRESH_SECONDS", 0.01)

        def broken(*args: t.Any) -> None:
            raise RuntimeError("boom")

        monkeypatch.setattr(app_module, "refresh_figures", broken)
        performance = app_config.store_path / "agent_performance.json"
        app = make_app(test_signer, app_config, activity, token=TOKEN)
        with caplog.at_level(logging.ERROR, logger="agent"):
            with TestClient(app, base_url="http://127.0.0.1:8716"):
                assert _wait_for(performance.exists)
                assert _wait_for(lambda: "header figures" in caplog.text)

    def test_the_lifespan_runs_the_real_figures_refresh(  # pylint: disable=too-many-arguments
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        make_app: t.Callable,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The task seeds the app's own count and values the app's own valuer."""
        monkeypatch.setattr(app_module, "FIGURES_REFRESH_SECONDS", 0.01)
        monkeypatch.setattr(wallet_module, "safe_nonce", lambda w3, safe: 7)
        app = make_app(test_signer, app_config, activity, token=TOKEN)
        refreshed: list[int] = []
        monkeypatch.setattr(app.state.valuer, "refresh", lambda: refreshed.append(1))
        with caplog.at_level(logging.ERROR, logger="agent"):
            with TestClient(app, base_url="http://127.0.0.1:8716"):
                assert _wait_for(lambda: app.state.feed.count.value == 7)
                assert _wait_for(lambda: bool(refreshed))
        assert "header figures" not in caplog.text

    def test_the_count_is_seeded_from_every_safe_s_nonce(
        self,
        test_signer: Signer,
        app_config: AppConfig,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Seeded once from the safes' nonces; the wallet is valued every time."""
        reads: list[str] = []
        refreshed: list[int] = []

        def nonce(w3: t.Any, safe: str) -> int:
            reads.append(safe)
            return 7

        monkeypatch.setattr(wallet_module, "safe_nonce", nonce)
        feed = Feed(app_config.store_path, LifetimeCount(app_config.store_path))
        valuer = t.cast(
            WalletValuer, SimpleNamespace(refresh=lambda: refreshed.append(1))
        )
        for _ in range(9):  # more counted cards than the nonce: the floor wins
            feed.event("Opened a position", [])
        app_module.refresh_figures(app_config, test_signer, feed, valuer)
        app_module.refresh_figures(app_config, test_signer, feed, valuer)
        assert feed.count.value == 9
        assert len(reads) == 1  # seeded once, never read again
        assert refreshed == [1, 1]


class TestAuth:
    """TestAuth."""

    def test_wallet_requires_token(self, client: TestClient) -> None:
        """Test wallet requires token."""
        assert client.get("/wallet").status_code == 401
        assert (
            client.get("/wallet", headers={"Authorization": "Bearer nope"}).status_code
            == 401
        )

    def test_non_ascii_token_is_401_not_500(self, client: TestClient) -> None:
        """A malformed (non-ASCII) bearer header is a clean 401, not a crash.

        hmac.compare_digest raises TypeError on non-ASCII strs; the header is
        sent as latin-1 bytes because that is what the wire allows and how
        Starlette decodes it.
        """
        response = client.get(
            "/wallet", headers={b"Authorization": "Bearer é".encode("latin-1")}
        )
        assert response.status_code == 401

    def test_wallet_with_token(
        self, client: TestClient, test_signer: Signer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Test wallet with token."""
        monkeypatch.setattr(
            wallet_module,
            "wallet_overview",
            lambda config, signer, only: {"agent_eoa": signer.address, "only": only},
        )
        response = client.get("/wallet", headers=auth())
        assert response.status_code == 200
        assert response.json() == {"agent_eoa": test_signer.address, "only": None}
        # the skills' connect() asks for its one chain
        answer = client.get("/wallet?chain=testchain", headers=auth())
        assert answer.json()["only"] == "testchain"

    def test_one_chain_s_wallet_reads_no_other(
        self,
        client: TestClient,
        app_config: AppConfig,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """`?chain=` answers that chain alone; an unconfigured one answers none."""
        app_config.chains["other"] = dataclasses.replace(app_config.chains["testchain"])
        asked: list[str] = []
        signer_w3 = Signer.w3

        def w3(self: Signer, chain: str) -> t.Any:
            asked.append(chain)
            return signer_w3(self, chain)

        monkeypatch.setattr(Signer, "w3", w3)
        both = client.get("/wallet", headers=auth()).json()
        assert list(both["chains"]) == ["testchain", "other"]
        assert sorted(asked) == ["other", "testchain"]
        asked.clear()
        one = client.get("/wallet?chain=TestChain", headers=auth()).json()
        assert list(one["chains"]) == ["testchain"]
        assert asked == ["testchain"]
        assert one["chains"]["testchain"] == both["chains"]["testchain"]
        none = client.get("/wallet?chain=nowhere", headers=auth()).json()
        assert none["chains"] == {}
        assert none["actionable_chains"] == []

    def test_wallet_single_chain_known_tokens(
        self,
        client: TestClient,
        app_config: AppConfig,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """`?chain=gnosis` answers that chain alone, with its own table."""
        for chain in ("gnosis", "base"):
            app_config.chains[chain] = app_config.chains["testchain"]
        monkeypatch.setattr(Signer, "w3", lambda self, chain: fake_w3)
        answer = client.get("/wallet?chain=gnosis", headers=auth()).json()
        assert list(answer["chains"]) == ["gnosis"]
        known = answer["chains"]["gnosis"]["known_tokens"]
        assert known == known_token_table("gnosis")
        assert known != known_token_table("base")

    def test_cross_origin_rejected_even_with_token(self, client: TestClient) -> None:
        """Test cross origin rejected even with token."""
        response = client.get(
            "/wallet", headers=auth({"Origin": "https://evil.example"})
        )
        assert response.status_code == 403

    def test_local_origin_accepted(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Test local origin accepted."""
        monkeypatch.setattr(wallet_module, "wallet_overview", lambda c, s, only: {})
        response = client.get(
            "/wallet", headers=auth({"Origin": "http://localhost:8716"})
        )
        assert response.status_code == 200

    def test_mcp_mount_requires_token(self, client: TestClient) -> None:
        """Test mcp mount requires token."""
        assert client.post("/mcp/", json={}).status_code == 401

    def test_sign_message_roundtrip(
        self, client: TestClient, account: LocalAccount
    ) -> None:
        """Test sign message roundtrip."""
        digest = "0x" + "ab" * 32
        response = client.post("/sign-message", json={"digest": digest}, headers=auth())
        assert response.status_code == 200
        assert len(bytes.fromhex(response.json()["signature"][2:])) == 65

    def test_sign_and_send(self, client: TestClient, fake_w3: FakeW3) -> None:
        """Test sign and send."""
        response = client.post(
            "/sign-and-send",
            json={
                "chain": "testchain",
                "to": "0x" + "aa" * 20,
                "value": "0x10",
                "intent": pay("0x" + "aa" * 20, 16),
            },
            headers=auth(),
        )
        assert response.status_code == 200
        assert response.json()["tx_hash"].startswith("0x")
        assert len(fake_w3.eth.sent) == 1

    def test_sign_and_send_is_not_routed_with_the_switch_off(
        self,
        test_signer: Signer,
        app_config: AppConfig,
        activity: ActivityLog,
        make_app: t.Callable,
        fake_w3: FakeW3,
    ) -> None:
        """With the rest_signing_routes switch off the EOA route is unrouted and sends nothing."""
        off = Switches(rest_signing_routes=False)
        app = make_app(test_signer, app_config, activity, token=TOKEN, switches=off)
        with TestClient(app, base_url="http://127.0.0.1:8716") as off_client:
            response = off_client.post(
                "/sign-and-send",
                json={"chain": "testchain", "to": "0x" + "aa" * 20},
                headers=auth(),
            )
            unrouted = off_client.post("/no-such-route", json={}, headers=auth())
        # answered as any path no POST route serves
        assert response.status_code == unrouted.status_code != 200
        assert not fake_w3.eth.sent
        paths = app.openapi()["paths"]
        assert "/sign-and-send" not in paths
        # /sign-and-send is the only signing route the reference lacks
        assert "/safe-transaction" in paths

    def test_a_safe_transfer_is_one_sent_funds_card_unless_under_an_action(
        self, client: TestClient, fake_w3: FakeW3, app_config: AppConfig
    ) -> None:
        """Exactly one card and +1 on the count; a skill's own move makes none."""
        fake_w3.eth.receipt = {"status": 1, "blockNumber": 7, "gasUsed": 1, "logs": []}
        count = client.app.state.feed.count  # type: ignore[attr-defined]
        count.seed(lambda: 4, floor=lambda: Counted(0, 0))
        body = {
            "chain": "testchain",
            "target": "0x" + "aa" * 20,
            "value": "0x10",
            "intent": pay("0x" + "aa" * 20, 16),
            "wait_for_receipt": True,
        }
        for extra in ({}, {"action_id": "trade-1", "request_id": "other"}):
            response = client.post(
                "/safe-transaction", json={**body, **extra}, headers=auth()
            )
            assert response.status_code == 200
        eoa_send = {**body, "to": body["target"], "request_id": "eoa"}
        del eoa_send["target"]
        response = client.post("/sign-and-send", json=eoa_send, headers=auth())
        assert response.status_code == 200  # an EOA send is never carded
        (card,) = feed_on_disk(app_config.store_path)
        assert card["title"] == "Sent funds"
        assert count.value == 5

    def test_safe_transaction(self, client: TestClient, fake_w3: FakeW3) -> None:
        """The route names the inner call; the server composes the safe's tx."""
        response = client.post(
            "/safe-transaction",
            json={
                "chain": "testchain",
                "target": "0x" + "aa" * 20,
                "value": "0x10",
                "intent": pay("0x" + "aa" * 20, 16),
            },
            headers=auth(),
        )
        assert response.status_code == 200
        assert response.json()["tx_hash"].startswith("0x")
        assert len(fake_w3.eth.sent) == 1

    @pytest.mark.parametrize("surface", ["http", "mcp"])
    @pytest.mark.parametrize(
        ("tool", "path", "to_key"),
        [
            ("safe_transaction", "/safe-transaction", "target"),
            ("send_transaction", "/sign-and-send", "to"),
            ("preflight_transaction", "/preflight-transaction", "target"),
        ],
    )
    def test_a_wrapped_safe_call_is_refused_on_every_surface(  # pylint: disable=too-many-arguments
        self,
        client: TestClient,
        fake_w3: FakeW3,
        surface: str,
        tool: str,
        path: str,
        to_key: str,
    ) -> None:
        """MCP and HTTP, a send and the question before it, name the same rule."""
        wrapped = exec_transaction("0x" + "aa" * 20, 0, "0x", "0x" + "aa" * 20)
        batch = batch_calldata(("0x" + "22" * 20, bytes.fromhex(wrapped[2:])))
        arguments = {
            "chain": "testchain",
            to_key: to_checksum_address(MULTICALL3),
            "value": 0,
            "data": "0x" + batch.hex(),
        }
        if surface == "http":
            answer = client.post(path, json=arguments, headers=auth())
        else:
            call = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            }
            answer = client.post("/mcp/", json=call, headers={**MCP_HEADERS, **auth()})
        assert GUARD_NO_WRAPPED_SAFE_CALL in answer.text
        assert not fake_w3.eth.sent

    def test_a_route_reads_an_address_without_its_prefix(
        self, client: TestClient, fake_w3: FakeW3
    ) -> None:
        """The HTTP body's bare address meets the same rules."""
        answer = client.post(
            "/sign-and-send",
            json={
                "chain": "testchain",
                "to": "22" * 20,
                "data": "0x" + APPROVE_HASH_SELECTOR,
            },
            headers=auth(),
        )
        assert answer.status_code == 400
        assert GUARD_NO_APPROVE_HASH in answer.text
        assert not fake_w3.eth.sent

    @pytest.mark.parametrize(
        ("path", "to_key"), [("/safe-transaction", "target"), ("/sign-and-send", "to")]
    )
    def test_a_route_waits_for_the_receipt_as_the_tool_does(
        self, client: TestClient, fake_w3: FakeW3, path: str, to_key: str
    ) -> None:
        """wait_for_receipt and timeout: the same fields, the same status."""
        fake_w3.eth.receipt = {
            "status": 1,
            "blockNumber": 7,
            "gasUsed": 21000,
            "logs": [],
        }
        body = {
            "chain": "testchain",
            to_key: "0x" + "aa" * 20,
            "value": 16,
            "intent": pay("0x" + "aa" * 20, 16),
            "wait_for_receipt": True,
            "timeout": 5,
        }
        mined = client.post(path, json=body, headers=auth())
        assert mined.status_code == 200
        assert mined.json()["status"] == "success"
        assert mined.json()["receipt"]["status"] == 1
        assert fake_w3.eth.receipt_waits == [5]  # the body's timeout, forwarded
        huge = {
            **body,
            "timeout": 10**9,
            "value": 19,
            "intent": pay("0x" + "aa" * 20, 19),
        }
        client.post(path, json=huge, headers=auth())
        assert fake_w3.eth.receipt_waits[-1] == receipts.MAX_RECEIPT_TIMEOUT
        fake_w3.eth.receipt = None
        pending = client.post(
            path,
            json={**body, "value": 17, "intent": pay("0x" + "aa" * 20, 17)},
            headers=auth(),
        )
        assert pending.json()["status"] == "pending"
        quick = client.post(
            path,
            json={
                **body,
                "wait_for_receipt": False,
                "value": 18,
                "intent": pay("0x" + "aa" * 20, 18),
            },
            headers=auth(),
        )
        assert set(quick.json()) == {"tx_hash"}

    @pytest.mark.parametrize(
        ("tool", "path", "to_key", "fails"),
        [
            ("safe_transaction", "/safe-transaction", "target", "broadcast"),
            ("safe_transaction", "/safe-transaction", "target", "receipt"),
            # only the safe's call is simulated: an EOA send reaches no gate
            ("safe_transaction", "/safe-transaction", "target", "simulation"),
            ("send_transaction", "/sign-and-send", "to", "broadcast"),
            ("send_transaction", "/sign-and-send", "to", "receipt"),
        ],
    )
    @pytest.mark.parametrize("surface", ["http", "mcp"])
    @pytest.mark.parametrize(
        "leak",
        [
            # urllib3's own form: no scheme, the key in the path
            (
                "HTTPSConnectionPool(host='rpc.example', port=443): Max retries "
                + "exceeded with url: /v2/SECRETKEY (Caused by NewConnectionError)"
            ),
            "https://rpc.example/v3/SECRETKEY timed out",
        ],
    )
    def test_a_library_error_never_reaches_the_answer(  # pylint: disable=too-many-arguments
        self,
        client: TestClient,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
        tool: str,
        path: str,
        to_key: str,
        surface: str,
        fails: str,
        leak: str,
    ) -> None:
        """An RPC's error text may name its URL, key and all: only the log sees it."""

        def broken(*_args: t.Any, **_kwargs: t.Any) -> t.Any:
            raise ConnectionError(leak)

        if fails == "simulation":
            monkeypatch.setattr(fake_w3.provider, "make_request", broken)
        else:
            name = {
                "broadcast": "send_raw_transaction",
                "receipt": "wait_for_transaction_receipt",
            }[fails]
            monkeypatch.setattr(fake_w3.eth, name, broken)
        arguments = {
            "chain": "testchain",
            to_key: "0x" + "aa" * 20,
            "value": 16,
            "intent": pay("0x" + "aa" * 20, 16),
            "wait_for_receipt": True,
        }
        if surface == "http":
            answer = client.post(path, json=arguments, headers=auth())
        else:
            call = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            }
            answer = client.post(
                "/mcp/",
                json=call,
                headers={**MCP_HEADERS, **auth()},
            )
        assert "SECRETKEY" not in answer.text
        assert "rpc.example" not in answer.text
        expected = {
            "broadcast": "the transaction may have been sent",
            "receipt": "receipt could not be read",
            "simulation": "cannot simulate this call",
        }[fails]
        assert expected in answer.text

    @pytest.mark.parametrize(
        ("tool", "path", "to_key"),
        [
            ("safe_transaction", "/safe-transaction", "target"),
            ("send_transaction", "/sign-and-send", "to"),
        ],
    )
    @pytest.mark.parametrize("surface", ["http", "mcp"])
    @pytest.mark.parametrize("wait_for_receipt", [False, True])
    def test_a_retry_after_a_possibly_sent_broadcast_is_never_a_confirmed_send(  # pylint: disable=too-many-arguments
        self,
        client: TestClient,
        fake_w3: FakeW3,
        monkeypatch: pytest.MonkeyPatch,
        tool: str,
        path: str,
        to_key: str,
        surface: str,
        wait_for_receipt: bool,
    ) -> None:
        """The retry the error invites answers the same error: hash held, nothing sent."""
        taken: list[bytes] = []

        def timed_out(raw: bytes) -> t.Any:
            taken.append(bytes(raw))
            raise TimeoutError("read timed out")

        monkeypatch.setattr(fake_w3.eth, "send_raw_transaction", timed_out)
        arguments = {
            "chain": "testchain",
            to_key: "0x" + "aa" * 20,
            "value": 16,
            "intent": pay("0x" + "aa" * 20, 16),
            "request_id": "retry-me",
            "wait_for_receipt": wait_for_receipt,
        }

        def send() -> t.Any:
            if surface == "http":
                return client.post(path, json=arguments, headers=auth())
            call = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            }
            return client.post(
                "/mcp/",
                json=call,
                headers={**MCP_HEADERS, **auth()},
            )

        first, retry = send(), send()
        (raw,) = taken  # the retry broadcast nothing
        tx_hash = Web3.keccak(raw).to_0x_hex()
        for answer in (first, retry):
            assert tx_hash in answer.text
            assert "its request_id stays held with that hash" in answer.text
            if surface == "http":
                assert answer.status_code == 400
            else:
                assert '"isError":true' in answer.text
        assert fake_w3.eth.receipt_waits == []

    def test_a_revert_keeps_the_contract_s_reason(
        self, client: TestClient, fake_w3: FakeW3, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A revert is the contract's answer, not the RPC's: its reason stays."""

        def reverting(_tx: t.Any) -> t.Any:
            raise ContractLogicError("execution reverted: GS013", data="0x")

        monkeypatch.setattr(fake_w3.eth, "estimate_gas", reverting)
        answer = client.post(
            "/sign-and-send",
            json={"chain": "testchain", "to": "0x" + "aa" * 20, "data": "0x12"},
            headers=auth(),
        )
        assert answer.json()["detail"] == "send failed: execution reverted: GS013"
        bare = ContractLogicError("GS013", data="0x")  # no "execution reverted"
        monkeypatch.setattr(
            fake_w3.eth, "estimate_gas", lambda _tx: (_ for _ in ()).throw(bare)
        )
        again = client.post(
            "/sign-and-send",
            json={"chain": "testchain", "to": "0x" + "aa" * 20, "data": "0x12"},
            headers=auth(),
        )
        assert again.json()["detail"] == "send failed: execution reverted: GS013"

    def test_a_failed_balance_read_names_no_rpc(
        self, client: TestClient, fake_w3: FakeW3, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """wallet_info's per-chain error is Connect's words, not the RPC library's."""

        def broken(*_args: t.Any, **_kwargs: t.Any) -> t.Any:
            raise ConnectionError("with url: /v2/SECRETKEY")

        monkeypatch.setattr(fake_w3.eth, "get_balance", broken)
        answer = client.get("/wallet", headers=auth())
        assert "SECRETKEY" not in answer.text
        assert answer.json()["chains"]["testchain"]["balances"] == {
            "error": wallet_module.BALANCE_READ_FAILED
        }

    def test_safe_transaction_without_a_safe_is_400(
        self, client: TestClient, fake_w3: FakeW3
    ) -> None:
        """A chain we cannot spend from is the caller's problem, not a 500."""
        response = client.post(
            "/safe-transaction",
            json={"chain": "mystery", "target": "0x" + "aa" * 20},
            headers=auth(),
        )
        assert response.status_code == 400
        assert not fake_w3.eth.sent

    def test_safe_transaction_malformed_input_is_refused_not_500(
        self, client: TestClient, fake_w3: FakeW3
    ) -> None:
        """A bad target is a compose-time 400; a value past 2^256 - 1, the amount rule's 403."""
        bad_target = client.post(
            "/safe-transaction",
            json={"chain": "testchain", "target": "0x1234"},
            headers=auth(),
        )
        assert bad_target.status_code == 400
        huge_value = client.post(
            "/safe-transaction",
            json={"chain": "testchain", "target": "0x" + "aa" * 20, "value": 2**256},
            headers=auth(),
        )
        assert huge_value.status_code == 403
        assert "rule 'bad-value'" in huge_value.json()["detail"]
        assert not fake_w3.eth.sent

    def test_sign_and_send_unknown_chain_is_400(self, client: TestClient) -> None:
        """Test sign and send unknown chain is 400."""
        response = client.post(
            "/sign-and-send",
            json={"chain": "mystery", "to": "0x" + "aa" * 20},
            headers=auth(),
        )
        assert response.status_code == 400


def test_the_app_holds_the_one_queue_store_and_releases_it_on_shutdown(
    make_app: t.Callable,
    test_signer: Signer,
    app_config: AppConfig,
    activity: ActivityLog,
) -> None:
    """One allocator per STORE_PATH: a second is refused while the app runs.

    mech-client's allocator takes an advisory lock on the store, so the
    lifespan must close it on shutdown or a restart in this process (or the
    next one, on some platforms) is refused as mech-queue-locked.
    """
    app = make_app(test_signer, app_config, activity)
    with TestClient(app, base_url="http://127.0.0.1:8716"):
        with pytest.raises(NonceRefused) as refused:
            NonceAllocator(app_config.store_path, settle_timeout=1, gap_retries=0)
        assert refused.value.rule == RULE_QUEUE_LOCKED
    NonceAllocator(app_config.store_path, settle_timeout=1, gap_retries=0).close()


class TestNoCardWhereNothingIsKnown:
    """Sends the feed must not show."""

    def test_a_refused_retry_of_a_transfer_writes_no_failed_card(
        self,
        client: TestClient,
        test_signer: Signer,
        app_config: AppConfig,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A retry refused before signing is not a transfer that failed."""

        def in_flight(*args: t.Any, **kwargs: t.Any) -> str:
            raise ReplayRefused("request 'r' is already in flight; retry shortly")

        monkeypatch.setattr(test_signer, "send_via_safe", in_flight)
        body = {
            "chain": "testchain",
            "target": "0x" + "aa" * 20,
            "value": "0x10",
            "intent": pay("0x" + "aa" * 20, 16),
            "request_id": "r",
        }
        assert (
            client.post("/safe-transaction", json=body, headers=auth()).status_code
            == 400
        )
        assert not (app_config.store_path / "feed.jsonl").exists()

    def test_an_eoa_send_writes_no_card(
        self, client: TestClient, fake_w3: FakeW3, app_config: AppConfig
    ) -> None:
        """The EOA's sends are gas, not the Agent Wallet's transfers."""
        fake_w3.eth.receipt = {"status": 1, "blockNumber": 7, "gasUsed": 1, "logs": []}
        body = {
            "chain": "testchain",
            "to": "0x" + "aa" * 20,
            "value": "0x10",
            "intent": pay("0x" + "aa" * 20, 16),
            "wait_for_receipt": True,
        }
        assert (
            client.post("/sign-and-send", json=body, headers=auth()).status_code == 200
        )
        assert not (app_config.store_path / "feed.jsonl").exists()
