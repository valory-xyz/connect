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

"""Unit tests for the pearl-connect skill's bundled web3 client.

``signer_client`` is what every spawned script sends through, so what is
pinned here is the shape of the web3 that ``connect`` hands back — the sender
its reads assume, and the round trips a send is allowed to make — plus the
.mcp.json parsing that locates the signer at all. No network: chain RPC is
answered from a table, and the signer's own HTTP surface is stubbed.
"""

# The skill modules are imported at runtime via a sys.path insert (they ship
# as bundled assets, not an installed package), which mypy cannot follow.
# mypy: ignore-errors

import ast
import http.client
import io
import json
import os
import sys
import time
import typing as t
import urllib.error
import urllib.parse
from email.message import Message
from pathlib import Path

import pytest
from eth_utils import to_checksum_address
from fastapi.testclient import TestClient
from web3 import Web3
from web3.exceptions import ContractLogicError, ExtraDataLengthError
from web3.middleware.proof_of_authority import ExtraDataToPOAMiddleware

from connect import guard as guard_module
from connect import workspace
from connect.config import AGENT_HTTP_PORT, BIND_HOST, ChainConfig
from connect.server.auth import MAX_AUTH_FAILURES
from connect.settings import MODE_RESTRICTED, Protected, Settings

from tests.conftest import TOKEN_EXPIRES_AT, advance_token_clock, approval_log, evm

# The skill ships as bundled assets, not an installed package; put its scripts
# dir on the path so we can import the client under test.
_SCRIPTS = (
    Path(__file__).resolve().parent.parent
    / "connect"
    / "assets"
    / "skills"
    / "pearl-connect"
    / "scripts"
)
sys.path.insert(0, str(_SCRIPTS))

import signer_client  # noqa: E402

from connect.feed import (  # noqa: E402
    FIELD_LABEL_CHARS,
    FIELD_URL_CHARS,
    FIELD_VALUE_CHARS,
    TRADE_TITLES,
    UNKNOWN_FAILURE,
)
from connect.server.chat_routes import FeedEventFieldBody, FeedEventReport  # noqa: E402

ADDR_A = to_checksum_address("0x" + "11" * 20)
ADDR_B = to_checksum_address("0x" + "22" * 20)
SAFE_ADDR = to_checksum_address("0x" + "5a" * 20)

ERC20_APPROVE_ABI = [
    {
        "name": "approve",
        "type": "function",
        "stateMutability": "nonpayable",
        "inputs": [
            {"name": "spender", "type": "address"},
            {"name": "amount", "type": "uint256"},
        ],
        "outputs": [{"type": "bool"}],
    }
]


# --- connect(): the web3 the documented send path needs -------------------------


def _connected(monkeypatch, chain_entry: dict):
    """Build the client's web3 without touching .mcp.json or the network."""
    monkeypatch.setattr(
        signer_client,
        "load_mcp_config",
        lambda token=None: ("http://127.0.0.1:8716", token or "t0ken"),
    )
    monkeypatch.setattr(
        signer_client.SignerClient, "chain_info", lambda self, c=None: chain_entry
    )
    return signer_client.connect("polygon")


def _record_chain_rpc(monkeypatch, answers: dict) -> list:
    """Answer chain RPC from `answers`, returning the list of methods asked.

    Anything the client asks that is not in `answers` fails the test rather
    than reaching the network — an unexpected round trip is the thing these
    tests are here to notice.
    """
    seen: list = []

    def make_request(self, method, params):  # noqa: ARG001
        seen.append(method)
        assert method in answers, f"unexpected chain RPC: {method}"
        return {"jsonrpc": "2.0", "id": 1, "result": answers[method]}

    monkeypatch.setattr(signer_client.HTTPProvider, "make_request", make_request)
    return seen


def test_connect_disarms_the_middleware_that_broke_contract_calls(
    monkeypatch,
) -> None:
    """Two failures cost real transactions: local gas estimation, and PoA blocks.

    web3 estimates gas for a send with `from` unset — the node then simulates
    from the zero address and an approve reverts before anything is sent — and
    its block formatter refuses Polygon's oversized extraData, which the fee
    middleware reads on the way to every send.
    """
    w3, _ = _connected(monkeypatch, {"rpc": "http://127.0.0.1:9", "safe": SAFE_ADDR})
    installed = [name for _, name in w3.middleware_onion.middleware]
    assert "gas_estimate" not in installed
    assert "gas_price_strategy" not in installed
    assert ExtraDataToPOAMiddleware in [
        entry[0] for entry in w3.middleware_onion.middleware
    ]
    # the safe makes the call, so it is the `from` a simulation should assume
    assert w3.eth.default_account == SAFE_ADDR


def test_a_contract_send_reaches_the_signer_without_estimating_locally(
    monkeypatch,
) -> None:
    """The behaviour the middleware removal is for, watched at the RPC layer.

    An approve is what reverted in the field. Here the only chain traffic a
    send may cause is web3's own chain-id read: an ``eth_estimateGas`` (the
    call that reverted from the zero address) or an ``eth_getBlockByNumber``
    (the fee lookup) appearing again fails this, whatever the middleware
    happens to be called by then.
    """
    seen = _record_chain_rpc(monkeypatch, {"eth_chainId": hex(137)})
    sent: list = []
    monkeypatch.setattr(
        signer_client.SignerClient,
        "_post",
        lambda self, path, payload: sent.append((path, payload))
        or {"tx_hash": "0x" + "ab" * 32},
    )
    w3, _ = _connected(monkeypatch, {"rpc": "http://127.0.0.1:9", "safe": SAFE_ADDR})
    token = w3.eth.contract(address=ADDR_A, abi=ERC20_APPROVE_ABI)
    token.functions.approve(ADDR_B, 10**6).transact()

    assert "eth_estimateGas" not in seen
    assert "eth_getBlockByNumber" not in seen
    ((path, payload),) = sent
    assert path == "/safe-transaction"  # made by the safe, not the EOA
    assert payload["target"] == ADDR_A
    assert payload["data"].startswith("0x095ea7b3")  # approve(address,uint256)


def test_connect_reads_a_block_whose_extradata_is_oversized(monkeypatch) -> None:
    """Polygon's extraData must not blow up a block read (it once did).

    web3's default formatter rejects extraData past 32 bytes, so without the
    PoA middleware this read raises and takes every receipt wait with it.
    """
    block = {"number": "0x1", "extraData": "0x" + "ab" * 97}
    _record_chain_rpc(monkeypatch, {"eth_getBlockByNumber": block})
    w3, _ = _connected(monkeypatch, {"rpc": "http://127.0.0.1:9", "safe": SAFE_ADDR})
    assert w3.eth.get_block("latest")["number"] == 1

    plain = Web3(provider=signer_client.HTTPProvider("http://127.0.0.1:9"))
    with pytest.raises(ExtraDataLengthError):  # the same read, unprotected
        plain.eth.get_block("latest")


def test_connect_reports_a_middleware_it_could_not_remove(monkeypatch, capsys) -> None:
    """A web3 that renamed one leaves the client doing work it meant to skip.

    Nothing breaks — the send still goes — so the stderr note is the only
    sign, and a silent version of this would be a slow regression nobody
    notices.
    """
    monkeypatch.setattr(signer_client, "UNUSED_SEND_MIDDLEWARE", ("no_such_layer",))
    w3, _ = _connected(monkeypatch, {"rpc": "http://127.0.0.1:9", "safe": SAFE_ADDR})
    assert "no_such_layer" in capsys.readouterr().err
    # the un-stripped middlewares are still installed, and still harmless
    # because the estimate they make now carries a real sender
    installed = [name for _, name in w3.middleware_onion.middleware]
    assert "gas_estimate" in installed
    assert w3.eth.default_account == SAFE_ADDR


def test_connect_says_so_when_there_is_no_safe_to_read_as(monkeypatch, capsys) -> None:
    """No safe: reads fall back to no sender, which can answer wrongly in silence."""
    w3, _ = _connected(monkeypatch, {"rpc": "http://127.0.0.1:9", "safe": None})
    assert not w3.eth.default_account  # nothing to point `from` at, and no crash
    assert "no service safe" in capsys.readouterr().err


# --- narrower tokens: minted by one script, handed to another -------------------


@pytest.mark.parametrize(
    ("argument", "env", "expected"),
    [
        (None, None, "t0ken"),
        (None, "child", "child"),
        ("given", "child", "given"),
        ("given", "", "given"),  # an explicit token wins over a blank variable
    ],
)
def test_connect_takes_a_narrower_token(
    monkeypatch, tmp_path, argument, env, expected
) -> None:
    """connect() uses token=, else the env var, else the token in .mcp.json."""
    _write_mcp_config(tmp_path, "http://127.0.0.1:8716/mcp/")
    monkeypatch.chdir(tmp_path)
    if env is None:
        monkeypatch.delenv(signer_client.TOKEN_ENV_VAR, raising=False)
    else:
        monkeypatch.setenv(signer_client.TOKEN_ENV_VAR, env)
    seen: list = []

    def chain_info(self, c=None):
        seen.append(self._token)  # pylint: disable=protected-access
        return {"rpc": "http://127.0.0.1:9", "safe": SAFE_ADDR}

    monkeypatch.setattr(signer_client.SignerClient, "chain_info", chain_info)
    signer_client.connect("polygon", token=argument)
    assert seen == [expected]


@pytest.mark.parametrize(("argument", "env"), [(None, ""), (None, "  "), ("", None)])
def test_a_blank_handover_is_an_error_not_the_root_token(
    monkeypatch, tmp_path, argument, env
) -> None:
    """A mint that printed nothing must not leave the script on the root token."""
    _write_mcp_config(tmp_path, "http://127.0.0.1:8716/mcp/")
    monkeypatch.chdir(tmp_path)
    if env is None:
        monkeypatch.delenv(signer_client.TOKEN_ENV_VAR, raising=False)
    else:
        monkeypatch.setenv(signer_client.TOKEN_ENV_VAR, env)
    with pytest.raises(signer_client.SignerRequestError, match="set but empty"):
        signer_client.connect("polygon", token=argument)
    if env is not None:
        with pytest.raises(signer_client.SignerRequestError, match="PEARL_CONNECT"):
            signer_client.load_mcp_config_dir(tmp_path)


def test_a_bundled_script_signs_with_the_handed_token(monkeypatch, tmp_path) -> None:
    """connect-polymarket's from_workspace reads .mcp.json too: it honours the handover."""
    monkeypatch.syspath_prepend(
        str(_SCRIPTS.parent.parent / "connect-polymarket" / "scripts")
    )
    import pm_common  # noqa: E402  pylint: disable=import-outside-toplevel

    _write_mcp_config(tmp_path, "http://127.0.0.1:8716/mcp/")
    monkeypatch.setenv(signer_client.TOKEN_ENV_VAR, "child")
    sent: list = []

    class _Answer(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def urlopen(request, timeout):  # noqa: ARG001
        sent.append(request.get_header("Authorization"))
        return _Answer(json.dumps({"tx_hash": "0x01"}).encode())

    monkeypatch.setattr(signer_client.urllib.request, "urlopen", urlopen)
    signer = pm_common.ConnectSigner.from_workspace(tmp_path)
    signer.send_transaction({"to": ADDR_A, "data": "0x"})
    assert sent == ["Bearer child"]


def test_chain_info_asks_for_its_one_chain(monkeypatch) -> None:
    """`connect()` needs one chain's RPC and safe, so only that chain is read.

    A chain the server does not answer is named against every configured
    chain, read then.
    """
    entry = {"rpc": "http://rpc.example", "safe": ADDR_A}
    asked: list[str] = []

    class _Answer(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def urlopen(request, timeout):  # noqa: ARG001
        asked.append(request.full_url)
        chain = urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query)
        wanted = chain.get("chain", ["testchain"])[0]
        chains = {"testchain": entry} if wanted == "testchain" else {}
        return _Answer(json.dumps({"chains": chains}).encode())

    monkeypatch.setattr(signer_client.urllib.request, "urlopen", urlopen)
    client = signer_client.SignerClient("http://127.0.0.1:8716", "tok", "testchain")
    assert client.chain_info() == entry
    assert asked == ["http://127.0.0.1:8716/wallet?chain=testchain"]
    with pytest.raises(signer_client.SignerRequestError, match="configured: testchain"):
        client.chain_info("nowhere")
    assert asked[1:] == [
        "http://127.0.0.1:8716/wallet?chain=nowhere",
        "http://127.0.0.1:8716/wallet",
    ]


def test_mint_token_mints_a_narrower_token_the_server_honours(
    make_app, test_signer, app_config, activity, monkeypatch
) -> None:
    """The documented path: mint through the client, then read with the child."""
    app = make_app(test_signer, app_config, activity, token="tok")  # nosec B106

    with TestClient(app, base_url="http://127.0.0.1:8716") as client:

        def post(self, path, payload):
            response = client.post(
                path,
                json=payload,
                headers={"Authorization": f"Bearer {self._token}"},
            )
            assert response.status_code == 200, response.text
            return response.json()

        monkeypatch.setattr(signer_client.SignerClient, "_post", post)
        root = signer_client.SignerClient("http://127.0.0.1:8716", "tok", "testchain")
        child = root.mint_token({"scopes": ["read"], "expires_at": TOKEN_EXPIRES_AT})
        assert child != "tok"  # nosec B105
        bearer = {"Authorization": f"Bearer {child}"}
        assert client.get("/wallet", headers=bearer).status_code == 200
        refused = client.post(
            "/safe-transaction",
            json={"chain": "testchain", "target": ADDR_A},
            headers=bearer,
        )
        assert refused.status_code == 403


# --- .mcp.json base URL: the trailing slash that 404'd a whole live run ----------


def _write_mcp_config(directory: Path, url: str) -> None:
    (directory / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    signer_client.MCP_SERVER_NAME: {
                        "url": url,
                        "headers": {"Authorization": "Bearer t0ken"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8716/mcp",
        "http://127.0.0.1:8716/mcp/",
        "http://127.0.0.1:8716/mcp///",
    ],
)
def test_mcp_base_url_drops_the_suffix_however_it_is_slashed(tmp_path, url) -> None:
    """A trailing slash must not defeat the /mcp strip — it 404s every request."""
    _write_mcp_config(tmp_path, url)
    base_url, token, root = signer_client.load_mcp_config_dir(tmp_path)
    assert base_url == "http://127.0.0.1:8716"
    assert token == "t0ken"  # nosec B105
    assert root == tmp_path.resolve()


def test_base_url_handles_the_url_the_server_actually_writes(tmp_path) -> None:
    """Producer and consumer in one test — the gap that broke every live run.

    ``workspace.mcp_url`` ends in a slash on purpose (a POST to /mcp without
    it hits the agent-UI route and 405s), so the reader must cope with it
    rather than the writer dropping it.
    """
    _write_mcp_config(tmp_path, workspace.mcp_url())
    base_url, _, _ = signer_client.load_mcp_config_dir(tmp_path)
    assert base_url == f"http://{BIND_HOST}:{AGENT_HTTP_PORT}"
    assert not base_url.rstrip("/").endswith("/mcp")


def test_the_session_config_variable_comes_before_the_walk(
    tmp_path, monkeypatch
) -> None:
    """$OCB_MCP_CONFIG names this session's config, found from any cwd.

    It gives the URL and token, and its directory is the workspace (the
    agent's writable directory under OCB, whose sandbox may mount the
    skills' root read-only), whatever the cwd. An explicit `start` is a
    search from there, whatever the variable says. One naming a missing
    file is an error: falling back to
    the workspace's config would sign with its root token in place of the
    session's narrower one.
    """
    session, workspace_dir = tmp_path / "session", tmp_path / "ws"
    session.mkdir()
    workspace_dir.mkdir()
    _write_mcp_config(session, "http://127.0.0.1:1/mcp/")
    named = session / "broker.json"
    (session / ".mcp.json").rename(named)
    _write_mcp_config(workspace_dir, "http://127.0.0.1:2/mcp/")
    monkeypatch.chdir(workspace_dir)

    monkeypatch.setenv(signer_client.SESSION_CONFIG_ENV_VAR, str(named))
    base_url, _, root = signer_client.load_mcp_config_dir()
    # the session's config, but state stays in the marked workspace
    assert (base_url, root) == ("http://127.0.0.1:1", workspace_dir.resolve())
    assert signer_client.find_workspace() == workspace_dir.resolve()
    assert signer_client.session_folder() == session.resolve()
    base_url, _, root = signer_client.load_mcp_config_dir(workspace_dir)
    assert (base_url, root) == ("http://127.0.0.1:2", workspace_dir.resolve())
    assert signer_client.session_folder(workspace_dir) == workspace_dir.resolve()

    monkeypatch.setenv(signer_client.SESSION_CONFIG_ENV_VAR, str(tmp_path / "gone"))
    with pytest.raises(FileNotFoundError, match="OCB_MCP_CONFIG") as raised:
        signer_client.load_mcp_config_dir()
    assert "127.0.0.1:2" not in str(raised.value)

    # set but empty (a harness expanding a missing path to "") is no "unset"
    for blank in ("", "  "):
        monkeypatch.setenv(signer_client.SESSION_CONFIG_ENV_VAR, blank)
        with pytest.raises(ValueError, match="set but empty"):
            signer_client.load_mcp_config_dir()
        # the send log and pool cache, which read no config, keep the walk
        assert signer_client.session_folder() == workspace_dir.resolve()


def _sandboxed(
    monkeypatch: pytest.MonkeyPatch, paths: set[Path], listable: bool = True
) -> None:
    """Deny `paths` as a sandbox's `(deny file-read* (literal ...))` does.

    Reading and stat both fail with EPERM, metadata being a read too, while
    the directory still lists the file. Unless `listable`, the directory
    cannot be listed either (EACCES), as one this process may not search.
    """
    real_read_text, real_stat, real_listdir = Path.read_text, Path.stat, os.listdir
    errno = 1 if listable else 13

    def read_text(self: Path, *args: t.Any, **kwargs: t.Any) -> str:
        """Refuse to read a denied file."""
        if self in paths:
            raise PermissionError(errno, "Operation not permitted", str(self))
        return real_read_text(self, *args, **kwargs)

    def stat(self: Path, *args: t.Any, **kwargs: t.Any) -> t.Any:
        """Refuse to stat a denied file."""
        if self in paths:
            raise PermissionError(errno, "Operation not permitted", str(self))
        return real_stat(self, *args, **kwargs)

    def listdir(path: t.Any = ".") -> list[str]:
        """List a denied file's directory only if it is listable."""
        if not listable and Path(path) in {p.parent for p in paths}:
            raise PermissionError(13, "Permission denied", str(path))
        return real_listdir(path)

    monkeypatch.setattr(Path, "read_text", read_text)
    monkeypatch.setattr(Path, "stat", stat)
    monkeypatch.setattr(os, "listdir", listdir)


def test_a_config_this_process_may_not_read_is_an_error(tmp_path, monkeypatch) -> None:
    """A sandbox-denied config stops the search: its stat fails too, but it is listed.

    Going on would find a parent's config: another workspace's Connect and
    root token, with the send log and pool cache written there too.
    """
    monkeypatch.delenv(signer_client.SESSION_CONFIG_ENV_VAR, raising=False)
    _write_mcp_config(tmp_path, "http://127.0.0.1:3/mcp/")
    closed = tmp_path / "closed"
    closed.mkdir()
    _write_mcp_config(closed, "http://127.0.0.1:4/mcp/")
    _sandboxed(monkeypatch, {(closed / ".mcp.json").resolve()})
    with pytest.raises(PermissionError, match="may not read it") as raised:
        signer_client.load_mcp_config_dir(closed)
    assert "127.0.0.1:3" not in str(raised.value)
    # setting it would mark any tool's session as OCB (connect-polymarket)
    assert signer_client.SESSION_CONFIG_ENV_VAR not in str(raised.value)
    assert isinstance(raised.value.__cause__, PermissionError)
    assert signer_client.find_workspace(closed) == closed.resolve()


def test_a_workspace_without_its_own_config_never_takes_a_parents(
    tmp_path, monkeypatch
) -> None:
    """The config is the workspace's own: none is read from above its root."""
    monkeypatch.delenv(signer_client.SESSION_CONFIG_ENV_VAR, raising=False)
    _write_mcp_config(tmp_path, "http://127.0.0.1:3/mcp/")
    workspace_dir = tmp_path / "ws"
    (workspace_dir / ".claude" / "skills" / "pearl-connect").mkdir(parents=True)
    with pytest.raises(FileNotFoundError, match="not found in the workspace"):
        signer_client.load_mcp_config_dir(workspace_dir)


def test_a_directory_this_process_may_not_list_is_passed_over(
    tmp_path, monkeypatch
) -> None:
    """What a directory it can neither list nor search holds is not there."""
    monkeypatch.delenv(signer_client.SESSION_CONFIG_ENV_VAR, raising=False)
    _write_mcp_config(tmp_path, "http://127.0.0.1:3/mcp/")
    closed = tmp_path / "closed"
    closed.mkdir()
    _write_mcp_config(closed, "http://127.0.0.1:4/mcp/")
    _sandboxed(monkeypatch, {(closed / ".mcp.json").resolve()}, listable=False)
    base_url, _, root = signer_client.load_mcp_config_dir(closed)
    assert (base_url, root) == ("http://127.0.0.1:3", tmp_path.resolve())


@pytest.mark.parametrize("listable", [True, False])
def test_a_session_config_this_process_may_not_read_is_an_error(
    tmp_path, monkeypatch, listable
) -> None:
    """A session config it may not read is refused, never swapped for the workspace's.

    The skills' bootstrap refuses it too.
    """
    named = tmp_path / "session" / "broker.json"
    named.parent.mkdir()
    named.write_text("{}", encoding="utf-8")
    _write_mcp_config(tmp_path, "http://127.0.0.1:2/mcp/")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(signer_client.SESSION_CONFIG_ENV_VAR, str(named))
    _sandboxed(monkeypatch, {named.resolve()}, listable=listable)
    with pytest.raises(PermissionError, match="OCB_MCP_CONFIG"):
        signer_client.load_mcp_config_dir()


@pytest.mark.parametrize(
    ("markers", "expected"),
    [
        # the nearest directory holding either marker wins
        (
            {"home": ".mcp.json", "home/proj": ".claude/skills/pearl-connect"},
            "home/proj",
        ),
        (
            {"home": ".claude/skills/pearl-connect", "home/proj": ".mcp.json"},
            "home/proj",
        ),
        ({"home/proj": ".agents/skills/pearl-connect"}, "home/proj"),
        ({"home": ".mcp.json"}, "home"),
    ],
)
def test_the_workspace_is_the_nearest_directory_with_a_marker(
    tmp_path, markers, expected
) -> None:
    """A home-level workspace above a nearer project never wins."""
    for directory, marker in markers.items():
        (tmp_path / directory / marker).parent.mkdir(parents=True, exist_ok=True)
        if marker == ".mcp.json":
            _write_mcp_config(tmp_path / directory, "http://127.0.0.1:2/mcp/")
        else:
            (tmp_path / directory / marker).mkdir()
    start = tmp_path / "home" / "proj" / "sub"
    start.mkdir(parents=True)
    assert signer_client.find_workspace(start) == (tmp_path / expected).resolve()


def _as_client_error(response) -> Exception:
    """Return the error signer_client raises for this HTTP answer."""
    error = urllib.error.HTTPError(
        "http://signer",
        response.status_code,
        "",
        Message(),
        io.BytesIO(response.content),
    )
    try:
        signer_client._raise_with_detail(error)  # pylint: disable=protected-access
    except signer_client.SignerRequestError as exc:
        return exc
    raise AssertionError("no error raised")  # pragma: no cover


def test_send_outcome_knows_every_refusal_the_signer_raises_before_signing(
    make_app, test_signer, app_config, activity, fake_w3, settings_store, monkeypatch
) -> None:
    """A reworded pre-signing refusal must fail here, not read as possibly sent."""
    safe = "0x" + "22" * 20
    token, tracker = "0x" + "bb" * 20, "0x" + "cc" * 20
    app_config.chains["nosafe"] = ChainConfig(rpc_url="http://127.0.0.1:9")
    monkeypatch.setattr(
        guard_module, "token_approve_targets", lambda chain: {token: tracker}
    )
    app = make_app(test_signer, app_config, activity, token="tok")  # nosec B106
    good = {"Authorization": "Bearer tok"}
    bad = {"Authorization": "Bearer nope"}
    outcomes: list[tuple[str, str]] = []

    def send(chain="testchain", to="0x" + "aa" * 20, headers=None, **extra) -> None:
        response = client.post(
            "/safe-transaction",
            json={"chain": chain, "target": to, **extra},
            headers=good if headers is None else headers,
        )
        error = _as_client_error(response)
        outcomes.append((str(error), evm.send_outcome(error)))

    def reverting(_tx):
        raise ContractLogicError("execution reverted: GS013", data="0x")

    with TestClient(app, base_url="http://127.0.0.1:8716") as client:
        send(chain="mystery")
        send(chain="nosafe")
        # grants an approval its intent does not declare: the intent gate refuses
        fake_w3.provider.logs = [
            approval_log("0x" + "70" * 20, safe, "0x" + "5e" * 20, 1)
        ]
        send(to="0x" + "70" * 20, data="0x12345678", intent={"approvals": []})
        fake_w3.provider.logs = []
        capped = client.post(
            "/tokens",
            json={
                "scopes": ["tx"],
                "max_value_per_tx": {"native": 1},
                "expires_at": TOKEN_EXPIRES_AT,
            },
            headers=good,
        ).json()["token"]
        send(value=2, headers={"Authorization": f"Bearer {capped}"})
        expired = client.post(
            "/tokens",
            json={"scopes": ["tx"], "expires_at": int(time.time()) + 60},
            headers=good,
        ).json()["token"]
        with monkeypatch.context() as later:
            advance_token_clock(later, 120)
            send(headers={"Authorization": f"Bearer {expired}"})
        send(to="0x1234")
        send(data="0xzz")  # not hex: refused before the RPC, as bad-calldata
        send(to=safe)
        with monkeypatch.context() as patched:
            patched.setattr(fake_w3.eth, "estimate_gas", reverting)
            send()
        settings_store.save(
            Settings(protected=Protected(mode=MODE_RESTRICTED, whitelist={}))
        )
        send()
        send(to=token)
        send(headers={**good, "Origin": "http://evil.example"})
        for _ in range(MAX_AUTH_FAILURES):
            send(headers=bad)
        send()
    messages = [message for message, _ in outcomes]
    for status, prefixes in signer_client.SIGNER_REFUSALS.items():
        for prefix in prefixes:
            head = f"signer returned HTTP {status}: {prefix}"
            assert any(m.startswith(head) for m in messages), head
    assert [o for _, o in outcomes if o != evm.REFUSED_BEFORE_SIGNING] == [
        evm.REVERTED_BEFORE_SIGNING
    ]
    assert not fake_w3.eth.sent


def test_send_outcome_treats_a_failed_broadcast_as_possibly_sent(
    make_app, test_signer, app_config, activity, fake_w3
) -> None:
    """A signer error after signing is not a known refusal."""
    fake_w3.eth.fail_broadcast = True
    app = make_app(test_signer, app_config, activity, token="tok")  # nosec B106
    with TestClient(app, base_url="http://127.0.0.1:8716") as client:
        response = client.post(
            "/safe-transaction",
            json={"chain": "testchain", "target": "0x" + "aa" * 20},
            headers={"Authorization": "Bearer tok"},
        )
    assert evm.send_outcome(_as_client_error(response)) == evm.MAY_HAVE_BROADCAST


def test_send_transaction_forwards_the_intent(monkeypatch) -> None:
    """A call's intent, or one passed directly, reaches /safe-transaction."""
    sent: list = []
    monkeypatch.setattr(
        signer_client.SignerClient,
        "_post",
        lambda self, path, payload: sent.append(payload)
        or {"tx_hash": "0x" + "ab" * 32},
    )
    client = signer_client.SignerClient(
        "http://127.0.0.1:9", "tok", chain="polygon"  # nosec B106
    )
    client.send_transaction({"to": ADDR_A, "intent": {"spend": {"native": 1}}})
    client.send_transaction({"to": ADDR_A}, intent={"recipients": [ADDR_B]})
    client.send_transaction({"to": ADDR_A})
    client.send_transaction({"to": ADDR_A}, intent={})  # "moves nothing", kept
    client.send_transaction(  # the argument wins over the tx's own key
        {"to": ADDR_A, "intent": {"spend": {"native": 1}}}, intent={}
    )
    assert sent[0]["intent"] == {"spend": {"native": "1"}}
    assert sent[1]["intent"] == {"recipients": [ADDR_B]}
    assert "intent" not in sent[2]
    assert sent[3]["intent"] == {}
    assert sent[4]["intent"] == {}


def test_a_retry_refused_after_a_lost_attempt_may_have_broadcast(monkeypatch) -> None:
    """The first attempt may have gone out before its answer was lost: the refusal proves nothing."""
    answers: list[Exception] = [
        OSError("timed out"),
        signer_client.SignerRequestError.answered(
            401, "rule 'token-expired': the token has expired"
        ),
    ]

    def post(self, path, payload):
        raise answers.pop(0)

    monkeypatch.setattr(signer_client.SignerClient, "_post", post)
    client = signer_client.SignerClient(
        "http://127.0.0.1:9", "tok", chain="polygon"  # nosec B106
    )
    with pytest.raises(signer_client.SignerRequestError) as raised:
        client.send_transaction({"to": ADDR_A}, request_id="r1")
    assert signer_client.send_outcome(raised.value) == signer_client.MAY_HAVE_BROADCAST
    assert "request_id='r1'" in str(raised.value)
    assert "timed out" in str(
        raised.value
    )  # the transport failure, not only the refusal


def test_a_first_refusal_is_still_read_as_refused(monkeypatch) -> None:
    """With no attempt lost before it, a refusal is the signer's answer to the only send."""
    refusal = signer_client.SignerRequestError.answered(
        401, "rule 'token-expired': the token has expired"
    )
    monkeypatch.setattr(
        signer_client.SignerClient,
        "_post",
        lambda self, path, payload: (_ for _ in ()).throw(refusal),
    )
    client = signer_client.SignerClient(
        "http://127.0.0.1:9", "tok", chain="polygon"  # nosec B106
    )
    with pytest.raises(signer_client.SignerRequestError) as raised:
        client.send_transaction({"to": ADDR_A})
    assert raised.value is refusal
    assert signer_client.send_outcome(refusal) == signer_client.REFUSED_BEFORE_SIGNING


def test_send_transaction_passes_its_value_as_an_exact_decimal_string(
    make_app, test_signer, app_config, activity, monkeypatch
) -> None:
    """Base units go as a decimal string, and the server reads that exact integer."""
    exact = 10**18 + 1
    seen: list = []
    app = make_app(test_signer, app_config, activity, token="tok")  # nosec B106
    monkeypatch.setattr(
        test_signer,
        "send_via_safe",
        lambda *_args, **kwargs: seen.append(kwargs["value"]) or "0x" + "ab" * 32,
    )
    with TestClient(app, base_url="http://127.0.0.1:8716") as client:
        posted: list = []

        def post(self, path, payload):
            posted.append(payload)
            response = client.post(
                path, json=payload, headers={"Authorization": f"Bearer {self._token}"}
            )
            assert response.status_code == 200, response.text
            return response.json()

        monkeypatch.setattr(signer_client.SignerClient, "_post", post)
        signer = signer_client.SignerClient("http://127.0.0.1:8716", "tok", "testchain")
        signer.send_transaction({"to": ADDR_A, "value": exact})
        signer.send_transaction({"to": ADDR_A, "value": hex(exact)})
    assert [p["value"] for p in posted] == [str(exact), str(exact)]
    assert seen == [exact, exact]


def test_send_transaction_passes_its_intent_amounts_as_exact_decimal_strings(
    monkeypatch,
) -> None:
    """spend, receive_min and approval amounts go as strings, like value.

    Anything that is not an int is the server's to judge, so it goes as given.
    """
    exact = 10**18 + 1
    sent: list = []
    monkeypatch.setattr(
        signer_client.SignerClient,
        "_post",
        lambda self, path, payload: sent.append(payload)
        or {"tx_hash": "0x" + "ab" * 32},
    )
    client = signer_client.SignerClient(
        "http://127.0.0.1:9", "tok", chain="polygon"  # nosec B106
    )
    intent = {
        "spend": {"native": exact},
        "receive_min": {ADDR_B: exact, ADDR_A: "0x10"},
        "recipients": [ADDR_B],
        "approvals": [{"token": ADDR_A, "spender": ADDR_B, "amount": exact}, "odd"],
    }
    client.send_transaction({"to": ADDR_A}, intent=intent)
    assert sent[0]["intent"] == {
        "spend": {"native": str(exact)},
        "receive_min": {ADDR_B: str(exact), ADDR_A: "0x10"},
        "recipients": [ADDR_B],
        "approvals": [
            {"token": ADDR_A, "spender": ADDR_B, "amount": str(exact)},
            "odd",
        ],
    }
    assert intent["spend"] == {"native": exact}  # the caller's own dict is untouched


def test_a_trade_report_is_posted_and_never_raises(monkeypatch, capsys) -> None:
    """report_action posts the card; a delivery failure is only a warning."""
    client = signer_client.SignerClient("http://127.0.0.1:8716", "tok", "robinhood")
    posted: list = []

    def post(path: str, payload: dict) -> dict:
        posted.append((path, payload))
        return {"written": True}

    monkeypatch.setattr(client, "_post", post)
    assert client.report_action("t1", "Sold a Stock Token", [], "slippage")
    assert posted == [
        (
            "/feed-event",
            {
                "action_id": "t1",
                "title": "Sold a Stock Token",
                "fields": [],
                "failed": True,
                "reason": "slippage",
            },
        )
    ]

    for blank in ("", "  "):  # the server refuses a blank reason
        assert client.report_action("t3", "Sold a Stock Token", [], blank)
        assert (posted[-1][1]["failed"], posted[-1][1]["reason"]) == (
            True,
            signer_client.UNKNOWN_REASON,
        )

    def down(path: str, payload: dict) -> dict:
        raise ConnectionError("refused")

    monkeypatch.setattr(client, "_post", down)
    assert client.report_action("t2", "Sold a Stock Token", []) is False
    assert "could not report" in capsys.readouterr().err


def _recording_client(monkeypatch, answer: dict) -> tuple:
    """Return a Polygon client whose posts are recorded, each answered with `answer`."""
    client = signer_client.SignerClient("http://127.0.0.1:8716", "tok", "polygon")
    posted: list = []
    monkeypatch.setattr(
        client, "_post", lambda path, payload: posted.append(payload) or answer
    )
    return client, posted


def test_sends_carry_the_action_they_belong_to(monkeypatch) -> None:
    """A send made under a trade names it, so the server writes no Sent funds card."""
    client, posted = _recording_client(monkeypatch, {"tx_hash": "0x1"})
    client.send_transaction({"to": "0x" + "11" * 20})
    with client.action("funds") as outer:
        with client.action("trade") as inner:
            client.send_transaction({"to": "0x" + "11" * 20})
        client.send_transaction({"to": "0x" + "11" * 20})  # the outer scope's again
    client.send_transaction({"to": "0x" + "11" * 20})
    assert inner.id.startswith("trade-")
    assert [p.get("action_id") for p in posted] == [None, inner.id, outer.id, None]


def test_an_action_s_card_is_reported_under_its_own_id(monkeypatch) -> None:
    """The handle reports under the id its sends carried, never a free string."""
    client, posted = _recording_client(monkeypatch, {"written": 1})
    with client.action("trade") as action:
        assert action.report("Opened a position", [], "slippage")
    assert (posted[0]["action_id"], posted[0]["reason"]) == (action.id, "slippage")


def test_a_report_sends_no_more_fields_than_the_feed_takes(monkeypatch) -> None:
    """Past FIELDS_LIMIT the whole card would be refused: the extra fields go."""
    client, posted = _recording_client(monkeypatch, {"written": 1})
    fields = [{"label": f"F{i}", "value": "x"} for i in range(15)]
    assert client.report_action("t1", "Opened a position", fields)
    assert [f["label"] for f in posted[0]["fields"]] == [f"F{i}" for i in range(12)]


def test_a_refused_report_is_a_warning_and_a_long_reason_is_cut(
    monkeypatch, capsys
) -> None:
    """A 4xx from /feed-event never fails a trade that already landed."""
    client = signer_client.SignerClient("http://127.0.0.1:8716", "tok", "robinhood")
    posted: list = []

    def refused(path: str, payload: dict) -> dict:
        posted.append(payload)
        answer = urllib.error.HTTPError(
            "http://127.0.0.1:8716/feed-event",
            422,
            "Unprocessable",
            Message(),
            io.BytesIO(b'{"detail": "bad"}'),
        )
        signer_client._raise_with_detail(answer)  # pylint: disable=protected-access

    monkeypatch.setattr(client, "_post", refused)
    assert client.report_action("t9", "Sold a Stock Token", [], "x" * 600) is False
    assert "t9" in capsys.readouterr().err
    assert len(posted) == 1  # only a 503 is sent again
    assert len(posted[0]["reason"]) == signer_client.REASON_LIMIT == 300
    FeedEventReport.model_validate(posted[0])  # what the server takes


@pytest.mark.parametrize(
    "error",
    [
        json.JSONDecodeError("Expecting value", "<html>", 0),
        http.client.IncompleteRead(b"partial"),  # an HTTPException, not an OSError
    ],
)
def test_an_unreadable_or_dropped_report_answer_is_a_warning(
    monkeypatch, capsys, error
) -> None:
    """A trade that landed is never failed by its card's delivery."""
    client = signer_client.SignerClient("http://127.0.0.1:8716", "tok", "robinhood")

    def broken(path: str, payload: dict) -> dict:
        raise error

    monkeypatch.setattr(client, "_post", broken)
    assert client.report_action("t1", "Sold a Stock Token", []) is False
    assert "t1" in capsys.readouterr().err


def unavailable() -> Exception:
    """Return the error a 503 from /feed-event raises in the client, as it is raised."""
    answer = urllib.error.HTTPError(
        "http://127.0.0.1:8716/feed-event",
        503,
        "Service Unavailable",
        Message(),
        io.BytesIO(b'{"detail": "could not write feed.jsonl"}'),
    )
    with pytest.raises(signer_client.SignerRequestError) as raised:
        signer_client._raise_with_detail(answer)  # pylint: disable=protected-access
    return raised.value


def test_a_report_the_feed_could_not_take_yet_is_sent_again(monkeypatch) -> None:
    """A 503 leaves the id retryable, after a growing wait; the server drops a repeat."""
    client = signer_client.SignerClient("http://127.0.0.1:8716", "tok", "robinhood")
    waits: list = []
    monkeypatch.setattr(signer_client.time, "sleep", waits.append)
    answers: list = [
        unavailable(),
        {"written": True},
    ]

    def post(path: str, payload: dict) -> dict:
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(client, "_post", post)
    assert client.report_action("t1", "Sold a Stock Token", []) is True
    assert waits == [0.5]  # one wait before its one retry
    waits.clear()
    always = unavailable()
    calls = []

    def down(path: str, payload: dict) -> dict:
        calls.append(path)
        raise always

    monkeypatch.setattr(client, "_post", down)
    assert client.report_action("t2", "Sold a Stock Token", []) is False
    assert len(calls) == signer_client.REPORT_ATTEMPTS
    # a growing wait before each retry, none after the last attempt
    assert waits == list(signer_client.REPORT_RETRY_SECONDS)


def test_long_fields_are_cut_to_what_the_feed_takes(monkeypatch) -> None:
    """A 400-character market name still makes a card the server accepts."""
    client, posted = _recording_client(monkeypatch, {"written": True})
    field = {"label": "M" * 70, "value": "q" * 400, "url": "https://polymarket.com/x"}
    linked = "https://polymarket.com/" + "s" * (signer_client.URL_LIMIT - 23)
    too_long = {"label": "Market", "value": "x", "url": linked + "s"}
    at_limit = {**too_long, "label": "Event", "url": linked}
    client.report_action("t1", "Opened a position", [field, at_limit, too_long])
    FeedEventReport.model_validate(posted[0])
    first, kept, dropped = posted[0]["fields"]
    assert first["value"] == "q" * signer_client.VALUE_LIMIT
    assert kept["url"] == linked  # at the limit: whole
    assert "url" not in dropped  # one past it: a cut link is broken


def test_the_client_s_limits_are_the_server_s() -> None:
    """A copy that drifts would have every long report refused."""
    shape = FeedEventReport.model_json_schema()
    assert FIELD_LABEL_CHARS == signer_client.LABEL_LIMIT
    assert FIELD_VALUE_CHARS == signer_client.VALUE_LIMIT
    assert FIELD_URL_CHARS == signer_client.URL_LIMIT
    reason = shape["properties"]["reason"]["anyOf"][0]["maxLength"]
    # the Reason is a field of the card, so it is held to a value's limit
    assert reason == signer_client.REASON_LIMIT == FIELD_VALUE_CHARS
    assert shape["properties"]["fields"]["maxItems"] == signer_client.FIELDS_LIMIT
    assert signer_client.UNKNOWN_REASON == UNKNOWN_FAILURE


def _titles(script: Path) -> set[str]:
    """Return the `TITLE_*` strings a skill script assigns, read without importing it."""
    tree = ast.parse(script.read_text(encoding="utf-8"))
    titles = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        else:
            continue
        named = any(
            isinstance(target, ast.Name) and target.id.startswith("TITLE_")
            for target in targets
        )
        if named and isinstance(node.value, ast.Constant):
            titles.add(node.value.value)
    return titles


def test_the_skills_trade_titles_are_the_server_s() -> None:
    """A renamed title would have /feed-event refuse every trade card (422)."""
    skills = _SCRIPTS.parent.parent
    assert (
        _titles(skills / "connect-polymarket" / "scripts" / "pm_common.py")
        | _titles(skills / "connect-stocktokens" / "scripts" / "swap.py")
    ) == TRADE_TITLES
    assert set(t.get_args(signer_client.TradeTitle)) == TRADE_TITLES


@pytest.mark.parametrize(
    ("field", "sent"),
    [
        ({"label": "Side", "value": " "}, {"label": "Side", "value": "Unknown"}),
        ({"label": "", "value": "x"}, {"label": "Unknown", "value": "x"}),
        (
            {"label": "Market", "value": "m", "url": "http://polymarket.com/x"},
            {"label": "Market", "value": "m"},
        ),
        (
            {"label": "Market", "value": "m", "url": "https://polymarket.com/x"},
            {"label": "Market", "value": "m", "url": "https://polymarket.com/x"},
        ),
    ],
)
def test_a_field_the_feed_would_refuse_is_fitted_not_lost(
    field: dict, sent: dict
) -> None:
    """One blank value or plain-http link must not cost the whole card a 422."""
    assert FeedEventFieldBody.model_validate(sent)  # the server takes what is sent
    assert signer_client._clipped(field) == sent  # pylint: disable=protected-access


def test_each_send_outcome_names_its_own_words() -> None:
    """A reordered SendOutcome must not move a meaning to another name."""
    assert {
        "MAY_HAVE_BROADCAST": signer_client.MAY_HAVE_BROADCAST,
        "REVERTED_ON_CHAIN": signer_client.REVERTED_ON_CHAIN,
        "REFUSED_BEFORE_SIGNING": signer_client.REFUSED_BEFORE_SIGNING,
        "REVERTED_BEFORE_SIGNING": signer_client.REVERTED_BEFORE_SIGNING,
    } == {
        "MAY_HAVE_BROADCAST": "It may still have broadcast - check before resending.",
        "REVERTED_ON_CHAIN": "It was mined and reverted.",
        "REFUSED_BEFORE_SIGNING": (
            "The signer refused it before signing; nothing was broadcast."
        ),
        "REVERTED_BEFORE_SIGNING": (
            "It reverted in simulation before signing; nothing was broadcast."
        ),
    }
    assert set(t.get_args(signer_client.SendOutcome)) == {
        signer_client.MAY_HAVE_BROADCAST,
        signer_client.REVERTED_ON_CHAIN,
        signer_client.REFUSED_BEFORE_SIGNING,
        signer_client.REVERTED_BEFORE_SIGNING,
    }
