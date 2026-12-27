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

"""web3.py client for the connect signer.

Routes eth_sendTransaction through the local signing service (which fills
nonce/gas, signs with the agent EOA and broadcasts); every other RPC method
goes straight to the chain RPC. No key material in this process.

Usage:
    from signer_client import connect
    w3, signer = connect("gnosis")
    tx_hash = signer.send_transaction(
        {"to": "0x...", "value": 10**16, "data": "0x"},
        intent={"spend": {"native": 10**16}, "recipients": ["0x..."]},
    )

Only signer.send_transaction carries an intent; w3.eth.send_transaction and
.transact() send the bare call, held to what a call with no intent may do
("Intents" in SKILL.md).

To run another script under a narrower token, mint one and hand it over in
the environment; every .mcp.json reader here picks it up (see _signing_token):

    token = signer.mint_token({"scopes": ["read", "tx"], ...})
    subprocess.run([sys.executable, "job.py"],
                   env={**os.environ, TOKEN_ENV_VAR: token}, check=True)
"""

import contextlib
import http.client
import json
import os
import re
import sys
import time
import typing as t
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from web3 import HTTPProvider, Web3
from web3.middleware.proof_of_authority import ExtraDataToPOAMiddleware

MCP_SERVER_NAME = "pearl-connect"
# what POST /feed-event takes: each field's length, and fields per card
LABEL_LIMIT = 60
VALUE_LIMIT = 300
REASON_LIMIT = 300
URL_LIMIT = 500
FIELDS_LIMIT = 12
# the trades a skill may report: the server's feed.TradeTitle, pinned by a test
TradeTitle = t.Literal[
    "Opened a position",
    "Closed a position",
    "Redeemed a position",
    "Bought a Stock Token",
    "Sold a Stock Token",
]
# what stands in for a blank the feed refuses: a reason (feed.UNKNOWN_FAILURE's words)
UNKNOWN_REASON = "Unknown error"
# and a label or value
BLANK_VALUE = "Unknown"
# a 503 from /feed-event leaves the action retryable (the server drops a repeat):
# the wait before each retry, so a disk refusal or the feed's key scan can clear
REPORT_RETRY_SECONDS = (0.5, 1.0)
REPORT_ATTEMPTS = len(REPORT_RETRY_SECONDS) + 1
# hands a script a narrower token than .mcp.json's; see _signing_token
TOKEN_ENV_VAR = "PEARL_CONNECT_TOKEN"  # nosec B105 - a variable name
# names this session's own MCP config file, which a harness may keep apart
# from the workspace's; read before the walk up from the cwd, for the URL and
# token only (the workspace is still found by its markers)
SESSION_CONFIG_ENV_VAR = "OCB_MCP_CONFIG"
MCP_CONFIG_NAME = ".mcp.json"
# where the server installs this skill on every boot: either marks the
# workspace root, as a .mcp.json does, without reading the token it holds
WORKSPACE_MARKERS = (".claude/skills/pearl-connect", ".agents/skills/pearl-connect")
SEND_ATTEMPTS = 3

# web3 middlewares that only earn their place when the sending process also
# prices and signs the transaction. Here the connect server does both, so
# their output is discarded — and one of them actively breaks the documented
# send path: the gas estimator runs eth_estimateGas on a transaction whose
# `from` web3 never filled, so the node simulates the call from the zero
# address and a plain approve reverts with "ERC20: approve from the zero
# address" before anything is sent. The fee middleware is merely wasteful: an
# extra eth_getBlockByNumber per send, for fields the server replaces.
UNUSED_SEND_MIDDLEWARE = ("gas_estimate", "gas_price_strategy")


class SignerRequestError(RuntimeError):
    """An HTTP error from the signer, carrying its `detail` message.

    The server explains rejections (guardrail rules, unknown chains, bad
    addresses) in the response body — losing that detail would leave only
    an opaque "HTTP Error 400".
    """

    status: int | None = None  # the HTTP status, when the signer answered one
    detail: str | None = None  # what it said, with that status

    @classmethod
    def answered(cls, status: int, detail: str) -> "SignerRequestError":
        """Return the error for the signer's own HTTP answer."""
        error = cls(f"signer returned HTTP {status}: {detail}")
        error.status, error.detail = status, detail
        return error


SendOutcome = t.Literal[
    "It may still have broadcast - check before resending.",
    "It was mined and reverted.",
    "The signer refused it before signing; nothing was broadcast.",
    "It reverted in simulation before signing; nothing was broadcast.",
]
MAY_HAVE_BROADCAST: t.Final[SendOutcome] = (
    "It may still have broadcast - check before resending."
)
REVERTED_ON_CHAIN: t.Final[SendOutcome] = "It was mined and reverted."
REFUSED_BEFORE_SIGNING: t.Final[SendOutcome] = (
    "The signer refused it before signing; nothing was broadcast."
)
REVERTED_BEFORE_SIGNING: t.Final[SendOutcome] = (
    "It reverted in simulation before signing; nothing was broadcast."
)


# the refusals raised before signing, by status; pinned to the server by a test
SIGNER_REFUSALS: dict[int, tuple[str, ...]] = {
    400: (
        "unknown chain '",
        "no service safe is configured for chain '",
        "cannot compose the safe call: ",
        # every guardrail and intent-gate refusal, whichever rule it names
        "guardrail: rule ",
        "intent gate: rule ",
    ),
    # a scoped token's refusal names its rule: an expired token is a 401
    401: ("unauthorized", "rule 'token-expired': "),
    403: ("cross-origin requests are not allowed", "rule '"),
    429: ("too many failed authentication attempts",),
}
SIGNER_SIMULATION_REVERT = re.compile(r"send failed: .*execution reverted", re.DOTALL)


def send_outcome(exc: Exception) -> SendOutcome:
    """Say whether a failed send can have broadcast, from the signer's answer."""
    if not isinstance(exc, SignerRequestError):
        return MAY_HAVE_BROADCAST  # not the signer's answer: no telling
    status, detail = exc.status, exc.detail
    if status is None or detail is None:
        return MAY_HAVE_BROADCAST  # the signer gave no answer: no telling
    if detail.startswith(SIGNER_REFUSALS.get(status, ())):
        return REFUSED_BEFORE_SIGNING
    if status == 400 and SIGNER_SIMULATION_REVERT.match(detail):
        return REVERTED_BEFORE_SIGNING
    return MAY_HAVE_BROADCAST


def _raise_with_detail(e: urllib.error.HTTPError) -> t.NoReturn:
    try:
        body = json.loads(e.read())
        detail = body.get("detail") or body.get("error")
    except Exception:  # pylint: disable=broad-exception-caught
        detail = None
    raise SignerRequestError.answered(e.code, str(detail or e.reason))


def _to_int(value: object) -> int:
    """Parse ints that web3 formatters may have hex-encoded ("0x..") or str-ified."""
    if isinstance(value, str):
        return int(value, 16) if value.startswith("0x") else int(value)
    return int(value)  # type: ignore[call-overload]


def _exact_amounts(intent: dict) -> dict:
    """Return `intent` with each base-unit amount an int names as a decimal string.

    The same rule as `value`: exact past what a JSON number holds. Anything
    else is passed as given, for the server to judge.
    """

    def exact(amount: object) -> object:
        is_int = isinstance(amount, int) and not isinstance(amount, bool)
        return str(amount) if is_int else amount

    sent = dict(intent)
    for where in ("spend", "receive_min"):
        if isinstance(sent.get(where), dict):
            sent[where] = {k: exact(v) for k, v in sent[where].items()}
    if isinstance(sent.get("approvals"), list):
        sent["approvals"] = [
            (
                {**a, "amount": exact(a["amount"])}
                if isinstance(a, dict) and "amount" in a
                else a
            )
            for a in sent["approvals"]
        ]
    return sent


class FeedField(t.TypedDict, total=False):
    """One label: value line of a reported card."""

    label: t.Required[str]
    value: t.Required[str]
    url: str


def _clipped(field: FeedField) -> FeedField:
    """Fit a field to the feed: blank reads BLANK_VALUE, a bad or long link is dropped."""
    clipped: FeedField = {
        "label": (field["label"].strip() or BLANK_VALUE)[:LABEL_LIMIT],
        "value": (field["value"].strip() or BLANK_VALUE)[:VALUE_LIMIT],
    }
    url = field.get("url")
    if url and url.startswith("https://") and len(url) <= URL_LIMIT:
        clipped["url"] = url
    return clipped


class Action(t.NamedTuple):
    """One action's id, and its card reported under that id alone."""

    id: str
    client: "SignerClient"

    def report(
        self, title: TradeTitle, fields: list[FeedField], failure: str | None = None
    ) -> bool:
        """Report this action's card; see SignerClient.report_action."""
        return self.client.report_action(self.id, title, fields, failure)


class SignerClient:
    """SignerClient."""

    _action_id: str | None = None

    @property
    def action_id(self) -> str | None:
        """The id the sends carry, inside an `action()` scope."""
        return self._action_id

    def __init__(self, base_url: str, token: str, chain: str) -> None:
        """Initialize."""
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.chain = chain

    def _post(self, path: str, payload: dict) -> dict:
        request = urllib.request.Request(
            url=f"{self.base_url}{path}",
            data=json.dumps(payload).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._token}",
            },
            method="POST",
        )
        # nosec B310: base_url comes from the local .mcp.json (http://127.0.0.1)
        try:
            with urllib.request.urlopen(request, timeout=120) as response:  # nosec B310
                return json.loads(response.read())
        except urllib.error.HTTPError as e:
            _raise_with_detail(e)

    def send_transaction(
        self, tx: dict, request_id: str | None = None, intent: dict | None = None
    ) -> str:
        """Have the service safe make this call; retries stay idempotent.

        `tx` is the call the *safe* makes — to, value, data. The safe is the
        `msg.sender` the contract sees, and any value carried leaves the safe.
        The server composes the safe's transaction: nothing here knows what an
        execTransaction is, and nothing here needs the safe's address.

        The signer may have broadcast before a client-side timeout hit, so
        replaying the same request_id returns the original tx_hash instead of
        spending twice. If every attempt fails, the raised error names the
        request_id so a manual retry can stay idempotent too.
        """
        request_id = request_id or str(uuid.uuid4())
        payload = {
            "chain": self.chain,
            "target": tx["to"],
            # base units as a decimal string: exact past what a JSON number holds
            "value": str(_to_int(tx.get("value", 0))),
            "data": tx.get("data", "0x"),
            "request_id": request_id,
        }
        if self.action_id is not None:
            payload["action_id"] = self.action_id
        # what the call may do; see "Intents" in SKILL.md for a call with none
        intent = intent if intent is not None else tx.get("intent")
        if intent is not None:
            payload["intent"] = _exact_amounts(intent)
        # tx["gas"], if the caller set it, was estimated against this inner call;
        # the server wraps it in an execTransaction whose gas is larger (safe
        # dispatch, signature check, nonce write). Forwarding the inner estimate
        # would under-fund the outer tx and revert, so the server re-estimates.
        last_error: Exception | None = None
        for _ in range(SEND_ATTEMPTS):
            try:
                return self._post("/safe-transaction", payload)["tx_hash"]
            # OSError covers timeouts, URLError and connection resets;
            # HTTPException covers RemoteDisconnected on the response path
            # (urllib does not wrap those). HTTP-status errors become
            # SignerRequestError in _post and are NOT retried.
            except (OSError, http.client.HTTPException) as e:
                last_error = e
            except SignerRequestError as e:
                if last_error is None:
                    raise
                # an earlier attempt may have broadcast before its answer was
                # lost: a refused retry proves nothing about it, so it has no
                # status for send_outcome to read as "nothing was broadcast"
                raise SignerRequestError(
                    f"retry refused ({e}) after an attempt failed in transport "
                    f"({last_error}); the first may have broadcast - check before "
                    "resending, "
                    f"with request_id='{request_id}'"
                ) from e
        raise SignerRequestError(
            f"send not confirmed after {SEND_ATTEMPTS} attempts ({last_error}); "
            f"retry with request_id='{request_id}' to avoid double-spending"
        ) from last_error

    @contextlib.contextmanager
    def action(self, prefix: str) -> t.Iterator[Action]:
        """Scope one action: its sends carry its id, so no Sent funds card; nesting restores."""
        outer, self._action_id = self._action_id, f"{prefix}-{uuid.uuid4()}"
        try:
            yield Action(self._action_id, self)
        finally:
            self._action_id = outer

    def report_action(
        self,
        action_id: str,
        title: TradeTitle,
        fields: list[FeedField],
        failure: str | None = None,
    ) -> bool:
        """Report one action's card, failed with `failure` when set; a failed delivery only warns."""
        payload: dict = {
            "action_id": action_id,
            "title": title,
            "fields": [_clipped(field) for field in fields[:FIELDS_LIMIT]],
        }
        if failure is not None:
            # the server takes no blank reason
            reason = failure.strip() or UNKNOWN_REASON
            payload.update(failed=True, reason=reason[:REASON_LIMIT])
        problem: Exception | None = None
        for attempt in range(1, REPORT_ATTEMPTS + 1):
            try:
                return bool(self._post("/feed-event", payload).get("written"))
            except SignerRequestError as e:
                problem = e
                if e.status == 503 and attempt < REPORT_ATTEMPTS:
                    time.sleep(REPORT_RETRY_SECONDS[attempt - 1])
                    continue
            except (OSError, ValueError, http.client.HTTPException) as e:
                problem = e
            break
        print(
            f"warning: could not report {title!r} ({action_id}) to Pearl: {problem}",
            file=sys.stderr,
        )
        return False

    def mint_token(self, grant: dict) -> str:
        """Mint a token no wider than this client's, and return it.

        `grant` is POST /tokens' body: scopes, value caps, max_mech_payment,
        max_mech_payment_per_session (required with `mech`), expires_at
        (required). connect() reads /wallet, so a script's token needs `read`.
        """
        return self._post("/tokens", grant)["token"]

    def sign_digest(self, digest: str | bytes) -> str:
        """Sign a raw 32-byte digest (0x-hex or bytes), unprefixed."""
        if isinstance(digest, bytes):
            digest = "0x" + digest.hex()
        return self._post("/sign-message", {"digest": digest})["signature"]

    def wallet_info(self) -> dict:
        """Wallet info."""
        return self._wallet()

    def _wallet(self, chain: str | None = None) -> dict:
        """GET /wallet; with `chain`, only that chain is read and answered.

        A server that predates the query answers every chain, which
        `chain_info` reads the same way.
        """
        query = "" if chain is None else "?" + urllib.parse.urlencode({"chain": chain})
        request = urllib.request.Request(
            url=f"{self.base_url}/wallet{query}",
            headers={"Authorization": f"Bearer {self._token}"},
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:  # nosec B310
                return json.loads(response.read())
        except urllib.error.HTTPError as e:
            _raise_with_detail(e)

    def chain_info(self, chain: str | None = None) -> dict:
        """One chain's entry from /wallet: rpc, safe, balances, actionable.

        The single reader of the response's shape, so a server-side change
        breaks one place. Both failures name what the server actually said —
        an unrecognised payload is not reported as missing operator config.
        """
        chain = chain or self.chain
        # that chain alone: the server reads no other chain's balances
        chains = self._wallet(chain).get("chains")
        if chains == {}:  # not configured: name the chains that are
            chains = self.wallet_info().get("chains")
        if not isinstance(chains, dict):
            raise SignerRequestError(
                "the signer's /wallet response carries no 'chains' map; this "
                "client and the connect server are out of step — no conclusion "
                "about the agent's configuration can be drawn from it"
            )
        entry = chains.get(chain)
        if not isinstance(entry, dict):
            configured = ", ".join(sorted(chains)) or "none"
            raise SignerRequestError(
                f"chain '{chain}' is not configured on this agent "
                f"(configured: {configured}); ask the operator to add it"
            )
        return entry


class SignerProvider(HTTPProvider):
    """HTTPProvider that diverts eth_sendTransaction through the service safe.

    Reads (balances, gas, receipts) go straight to the chain. A send does not:
    it becomes a call made *by the safe*, so the safe is the `msg.sender` the
    contract sees, and any value carried leaves the safe rather than the EOA.
    """

    def __init__(self, rpc_url: str, signer: SignerClient) -> None:
        """Initialize."""
        super().__init__(rpc_url, request_kwargs={"timeout": 60})
        self._signer = signer

    def make_request(self, method: t.Any, params: t.Any) -> t.Any:
        """Make request."""
        if method == "eth_sendTransaction":
            tx_hash = self._signer.send_transaction(dict(params[0]))
            return {"jsonrpc": "2.0", "id": 1, "result": tx_hash}
        return super().make_request(method, params)


def _signing_token(token: str | None, workspace_token: str) -> str:
    """Pick the signing token: `token`, else $PEARL_CONNECT_TOKEN, else the root.

    Only an absent value falls back. A blank one is a handover that failed (a
    launcher whose mint printed nothing), and falling back would sign with the
    widest token there is, so it is an error naming where it came from.
    """
    source = "token"
    if token is None:
        token, source = os.environ.get(TOKEN_ENV_VAR), f"${TOKEN_ENV_VAR}"
    if token is None:
        return workspace_token
    if not token.strip():
        raise SignerRequestError(
            f"{source} is set but empty; refusing to fall back to the workspace "
            "token — mint the narrower token again, or unset it"
        )
    return token.strip()


def _present(path: Path) -> bool:
    """Whether `path` is there, as far as this process can see.

    A sandbox that denies a file denies its metadata too (stat fails with
    EPERM) while its directory still lists it: that file is there. So is
    any name its directory lists. Only a directory this process may not list
    hides what is in it. The skills' bootstrap says the same.
    """
    try:
        path.stat()
    except OSError:
        try:
            return path.name in os.listdir(path.parent)
        except OSError:
            return False
    return True


def find_workspace(start: Path | None = None) -> Path:
    """Return the agent workspace root, where skills keep their state.

    The nearest directory holding the installed pearl-connect skill or a
    .mcp.json, from `start` (default the cwd) upwards, then from this file's
    own location (it is installed inside the workspace); else `start`. The
    nearest wins, so a project's own root is never passed over for one
    further up. $OCB_MCP_CONFIG does not move it: state such as Polymarket's
    DepositWallet record stays here (`session_folder` is for what may move).
    """
    here = (start or Path.cwd()).resolve()
    for origin in (here, Path(__file__).resolve().parent):
        for candidate in (origin, *origin.parents):
            if any(
                _present(candidate / marker)
                for marker in (*WORKSPACE_MARKERS, MCP_CONFIG_NAME)
            ):
                return candidate
    return here


def session_folder(start: Path | None = None) -> Path:
    """Return where this session's own files go: the venv, the pool cache, the send log.

    Without a `start`, the directory of the file $OCB_MCP_CONFIG names, when
    it is set and not blank: a harness that sets it writes this session's
    config into the agent's own writable directory, while the workspace
    root (the skills' folder or above) may be mounted read-only by its
    sandbox. Otherwise the workspace root (`find_workspace`). The skills'
    bootstrap places the venv by the same rule.
    """
    session = os.environ.get(SESSION_CONFIG_ENV_VAR) if start is None else None
    if session is not None and session.strip():
        # the folder the name is in, not a link target's (as the bootstrap's
        # dirname reads it), so the venv and the session's files share one
        return Path(session).absolute().parent.resolve()
    return find_workspace(start)


def _read_config(path: Path, source: str) -> str:
    """Return the text of the config `source` names, or raise saying why not.

    No caller looks anywhere else on failure: further up, another
    workspace's config (its own Connect and root token) could be found.
    """
    try:
        return path.read_text(encoding="utf-8")
    except PermissionError as exc:
        raise PermissionError(
            f"{source} ({path}) is there but this process may not read it, so "
            "Connect's address and token are unknown — let this process read "
            f"it, or name a config it may read in ${SESSION_CONFIG_ENV_VAR}"
        ) from exc
    except OSError as exc:
        raise FileNotFoundError(
            f"{source} ({path}) is not there ({type(exc).__name__}), so "
            "Connect's address and token are unknown; nothing else is used "
            "in its place"
        ) from exc


def load_mcp_config_dir(
    start: Path | None = None, token: str | None = None
) -> tuple[str, str, Path]:
    """Find the MCP config; return (base_url, token, workspace_root).

    Without a `start`, the file $OCB_MCP_CONFIG names, when set, is the
    config (this session's own, wherever the cwd is); it must be there and
    readable, since falling back would sign with the workspace's root token
    in place of the session's narrower one. Otherwise the config is the
    workspace's own .mcp.json, the workspace being `find_workspace(start)`:
    never one above the workspace root, so a config this process may not
    read (or see, in a sandbox) raises rather than letting a parent's win.

    The token is the one to sign with, resolved here and only here by
    `_signing_token` from `token` and the config's, so every bundled script
    honours a narrower token it was handed. The workspace root is returned
    too — sibling skills keep their own state files there.
    """
    workspace = find_workspace(start)
    session = os.environ.get(SESSION_CONFIG_ENV_VAR) if start is None else None
    if session is not None:
        if not session.strip():  # as `_signing_token` refuses a blank token
            raise ValueError(
                f"${SESSION_CONFIG_ENV_VAR} is set but empty; refusing to fall "
                "back to the workspace's config and its root token — name the "
                "session's config, or unset it"
            )
        text = _read_config(Path(session).resolve(), f"${SESSION_CONFIG_ENV_VAR}")
    else:
        path = workspace / MCP_CONFIG_NAME
        if not _present(path):
            raise FileNotFoundError(
                f".mcp.json not found in the workspace ({workspace}), the "
                "nearest directory holding the installed skills or a .mcp.json"
            )
        text = _read_config(path, "the workspace's .mcp.json")
    entry = json.loads(text)["mcpServers"][MCP_SERVER_NAME]
    base_url = entry["url"].rstrip("/").removesuffix("/mcp")
    workspace_token = entry["headers"]["Authorization"].removeprefix("Bearer ")
    return base_url, _signing_token(token, workspace_token), workspace


def load_mcp_config(
    start: Path | None = None, token: str | None = None
) -> tuple[str, str]:
    """Find the MCP config (see load_mcp_config_dir); return (server_base_url, token)."""
    base_url, token, _ = load_mcp_config_dir(start, token)
    return base_url, token


def _strip_unused_send_middleware(w3: Web3) -> None:
    """Drop the middlewares that make `w3.eth.send_transaction` estimate locally.

    See UNUSED_SEND_MIDDLEWARE for why. A web3 that has renamed or dropped
    them says so on stderr rather than silently: sends keep working, because
    the default account `connect` sets below gives the estimator a real
    `from` — but only on a chain that has a safe, and only at the cost of the
    round trips this client means to avoid. Both are worth seeing.
    """
    for name in UNUSED_SEND_MIDDLEWARE:
        try:
            w3.middleware_onion.remove(name)
        except ValueError:  # web3.exceptions.Web3ValueError is a ValueError
            print(
                f"NOTE: web3 {w3.api} has no '{name}' middleware to remove; "
                "sends still work but do needless client-side work",
                file=sys.stderr,
            )


def connect(chain: str, token: str | None = None) -> tuple[Web3, SignerClient]:
    """Web3 instance whose sends go through the signer, plus the raw client.

    `token` is the one to sign with, if given; see `_signing_token`.
    """
    base_url, token = load_mcp_config(token=token)
    signer = SignerClient(base_url, token, chain)
    entry = signer.chain_info(chain)
    w3 = Web3(provider=SignerProvider(entry["rpc"], signer))
    # PoA chains (Polygon above all) pad extraData past 32 bytes, which web3's
    # default block formatter refuses — and every block read fails with it,
    # including the one web3 makes on the way to a send. Injected here, once,
    # rather than rediscovered by every script; a no-op on non-PoA chains.
    w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
    _strip_unused_send_middleware(w3)
    # The safe is what makes every call sent through this client, so it is
    # also the `from` reads should default to: an eth_call, an explicit
    # estimate_gas or a contract .call() then simulates the real sender.
    safe = entry.get("safe")
    if safe:
        w3.eth.default_account = Web3.to_checksum_address(safe)
    else:
        print(
            f"NOTE: no service safe on '{chain}', so reads default to no sender; "
            "pass an explicit 'from' to anything sender-dependent",
            file=sys.stderr,
        )
    return w3, signer
