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

"""Bearer-token auth, scoped grants, Origin validation and auth-failure braking.

The workspace token is minted per run and reaches the agent harness only via
the .mcp.json and .codex/config.toml files in STORE_PATH. It is a *scoped*
token: `read` + `mech` + `tx` with no caps of its own, so a
session can do what it always could, and it is the root every narrower token
is minted from: a harness mints them for the scripts it runs (fewer scopes,
value caps per transaction and per session, mech payment caps, an expiry).
Origin validation
defends the localhost server against DNS-rebinding: browsers always attach an
Origin to cross-origin requests, so anything non-local is rejected before
auth. Repeated auth failures across
every authenticated surface are audited to the activity log and, past a
threshold, rate-limited — a stolen token being probed should be loud and
slow, not silent.
"""

import hashlib
import json
import secrets
import threading
import time
import typing as t
from collections import OrderedDict, deque
from functools import partial
from urllib.parse import urlparse

from fastapi import HTTPException, Request
from pydantic import ConfigDict, Field, field_validator

from connect import intent as intent_module
from connect.activity import ActivityLog
from connect.chain_read import UNIVERSAL_ROUTER_NAME, known_contract
from connect.chains import chain_info
from connect.mech_types import SessionBudget
from connect.send_cache import MAX_CACHED_RESULTS
from connect.server.strict import StrictBody
from connect.texts import PAYLOAD_REQUIRED, PAYLOAD_SIGN_REFUSED, UNAUTHORIZED_BODY

Scope = t.Literal["read", "mech", "tx"]
SCOPES: tuple[Scope, ...] = ("read", "mech", "tx")
# every rule a grant refusal names; clients branch on it (`GrantRefused.message`)
GrantRule = t.Literal[
    "token-scope",
    "token-expired",
    "token-expiry-required",
    "token-mech-cap-required",
    "token-limit",
    "token-cap-per-tx",
    "token-cap-per-session",
    "token-cap-sign",
    "payload-required",
    "token-mech-payment-cap",
    "token-mech-session-cap",
    "bad-intent",
    "bad-value",
]
# live tokens one token may have minted, and in all: minting is open to any
# token, so neither may grow without bound
MAX_CHILDREN_PER_TOKEN = 64
MAX_LIVE_TOKENS = 1024

# what each action needs: MCP tools by name, HTTP routes by the same names
ACTION_SCOPES: dict[str, Scope] = {
    "wallet_info": "read",
    "mech_tools": "read",
    "mech_result": "read",
    "transaction_status": "read",
    "preflight_transaction": "read",
    "simulate_transaction": "read",
    "chain_call": "read",
    "get_abi": "read",
    "decode_calldata": "read",
    "settings": "read",
    "mech_request": "mech",
    "safe_transaction": "tx",
    "send_transaction": "tx",
    "sign_message": "tx",
    "feed_event": "tx",
}
# `tx` actions that spend no value, so no value cap draws on them
UNVALUED_TX_ACTIONS = frozenset({"sign_message", "feed_event"})
# the signing actions a token that requires payload ids may not use: no
# preflight id can bind an EOA send or a raw digest (a digest can authorize
# a safe transaction no preflight saw); refused here, in one place
PAYLOAD_REQUIRED_REFUSED = frozenset({"send_transaction", "sign_message"})

# resolves an intent's token symbol on one chain: `Signer.token_by_symbol` (B18)
TokenResolver = t.Callable[[str, str], str | None]


def _intent_argument(arguments: t.Mapping[str, t.Any]) -> t.Any:
    """Return a call's `intent` as its tool reads it: a JSON string decoded first.

    FastMCP decodes it the same way before validating; a string that is not
    JSON is left as it is, for `parse_intent` to refuse.
    """
    raw = arguments.get("intent")
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except ValueError:
            pass
    return raw


class TokenGrant(StrictBody):
    """What a bearer token may do; a token can only mint a narrower one.

    Unknown fields are refused by name, like every other HTTP body. Frozen,
    and stored and handed out as copies, so nothing widens a live grant
    without passing its validation again.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    scopes: tuple[Scope, ...]
    max_value_per_tx: dict[str, int] | None = None
    max_value_per_session: dict[str, int] | None = None
    max_mech_payment: int | None = Field(default=None, ge=0)
    max_mech_payment_per_session: int | None = Field(default=None, ge=0)
    expires_at: int | None = Field(default=None, gt=0)  # unix seconds
    # every safe send must carry a permitted preflight's payload_id, and no
    # EOA send is allowed (connect/payloads.py); inherited as an OR, so a
    # descendant's own False never lifts an ancestor's True
    require_payload_id: bool = False

    @field_validator("max_value_per_tx", "max_value_per_session")
    @classmethod
    def _cap_keys(cls, caps: dict[str, int] | None) -> dict[str, int] | None:
        """Key caps as the intent gate keys balances: "native", or an address."""
        if caps is None:
            return None
        keyed: dict[str, int] = {}
        for token, amount in caps.items():
            key = intent_module.balance_key(token)  # ValueError: not a token
            if amount < 0:
                raise ValueError(f"cap for {token} must be >= 0")
            if key in keyed:
                raise ValueError(f"caps name {key} twice")
            keyed[key] = amount
        return keyed

    def value_capped(self) -> bool:
        """Whether any value cap binds this grant."""
        return (
            self.max_value_per_tx is not None or self.max_value_per_session is not None
        )


WORKSPACE_GRANT = TokenGrant(scopes=SCOPES)
# as many request ids' draws as the signer keeps results; one forgotten is drawn again
MAX_DRAWN_REQUEST_IDS = MAX_CACHED_RESULTS

# the request-state key the MCP mount sets: the bearer token that authorized it
AUTH_TOKEN = "auth_token"  # nosec B105 - a state key, not a credential
# and the (tool, request id) of each call it relieved as a retry: replay only
REPLAYS = "replays"
# and whether it authorized the call: a forwarded call without it is refused
AUTHORIZED = "authorized"
# and whether it bound the call's payload id (`PayloadGate`), before drawing
# on any cap, so the tool does not bind it a second time
PAYLOAD_BOUND = "payload_bound"


class GrantRefused(Exception):
    """A token may not do this; `rule` names why."""

    def __init__(self, rule: GrantRule, detail: str, status: int = 403) -> None:
        """Initialize."""
        super().__init__(rule, detail, status)
        self.rule = rule
        self.detail = detail
        self.status = status

    def __str__(self) -> str:
        """Return the refusal a caller reads."""
        return self.detail

    @property
    def message(self) -> str:
        """Return the refusal as every surface words it, its rule first.

        One wording, since the shipped client reads a refusal by that prefix.
        """
        return f"rule '{self.rule}': {self.detail}"


def _within(child: dict[str, int] | None, parent: dict[str, int] | None) -> bool:
    """Whether a child's caps are no wider than its parent's (None is no cap)."""
    if parent is None:
        return True
    if child is None:
        return False
    return all(
        token in parent and amount <= parent[token] for token, amount in child.items()
    )


def narrower(child: TokenGrant, parent: TokenGrant) -> bool:
    """Whether `child` allows nothing `parent` does not."""
    if not set(child.scopes) <= set(parent.scopes):
        return False
    if not _within(child.max_value_per_tx, parent.max_value_per_tx):
        return False
    if not _within(child.max_value_per_session, parent.max_value_per_session):
        return False
    for field in ("max_mech_payment", "max_mech_payment_per_session", "expires_at"):
        limit = getattr(parent, field)
        mine = getattr(child, field)
        if limit is not None and (mine is None or mine > limit):
            return False
    return True


def _expired() -> GrantRefused:
    """Return the refusal of an expired token: a 401, as the README says."""
    return GrantRefused("token-expired", "this token has expired", 401)


def _key(token: str) -> str:
    """Return the key a token is stored under: its SHA-256, one dict lookup away."""
    return hashlib.sha256(token.encode()).hexdigest()


def _declared(
    arguments: t.Mapping[str, t.Any],
    tokens: TokenResolver | None = None,
) -> tuple[dict[str, int], list[intent_module.IntentApproval]]:
    """Return what a call may spend, and the approvals its intent allows.

    The spend is the intent's `spend` and the call's native value.

    The intent is read exactly as the tool will read it: a JSON string is
    decoded first (FastMCP does the same before validating), the same
    resolver turns a token symbol into an address (B18), and the intent
    gate's own parser decides what it declares, so the cap and the gate can
    never read two different intents.

    :raises GrantRefused: a malformed intent or a value that is not a whole
        number >= 0, before any budget is drawn on.
    """
    chain = arguments.get("chain")
    lookup = (
        partial(tokens, chain)
        if tokens is not None and isinstance(chain, str)
        else None
    )
    parsed, problems = intent_module.parse_intent(
        _intent_argument(arguments), tokens=lookup
    )
    if problems:
        raise GrantRefused("bad-intent", problems[0]["detail"])
    declared = dict((parsed or {}).get("spend", {}))
    raw_value = arguments.get("value")
    try:  # the tool's own amount rule
        value = intent_module.parse_amount(0 if raw_value is None else raw_value)
    except (TypeError, ValueError) as e:
        raise GrantRefused("bad-value", f"value: {e} (got {raw_value!r})") from e
    declared[intent_module.NATIVE] = max(declared.get(intent_module.NATIVE, 0), value)
    return declared, list((parsed or {}).get("approvals", []))


def _is_universal_router(spender: str, chain: t.Any) -> bool:
    """Whether `spender` is a Uniswap Universal Router Connect ships on `chain`."""
    info = chain_info(chain) if isinstance(chain, str) else None
    if info is None:
        return False
    known = known_contract(spender, info["chain_id"])
    return known is not None and known.name == UNIVERSAL_ROUTER_NAME


class GrantStore:  # pylint: disable=too-many-instance-attributes
    """The bearer tokens this process honours, and what each may do.

    Every table is keyed by the token's SHA-256 (`_key`), never the token.
    """

    def __init__(
        self,
        workspace_token: str,
        *,
        held: t.Callable[[str, bool], bool],
        tokens: TokenResolver | None = None,
        scoped: bool = True,
    ) -> None:
        """Hold the workspace token; `held`: whether the signer holds a request id.

        `tokens` is the signer's own `token_by_symbol`, so a cap reads an
        intent's token symbols exactly as the gate does (B18). Without it a
        symbol is unknown, which refuses the call rather than capping it
        under a key the gate would read differently.

        `scoped` is the signer's `scoped_tokens` (connect/switches.py). Off,
        no scope, cap or expiry is enforced and no call is read as capped: the
        reference has no scoped tokens, so there is nothing for it to answer.
        The token itself is still required, as the reference requires one.
        """
        self._held = held
        self._tokens = tokens
        self._scoped = scoped
        # what each (token, action, request_id) has drawn, so a retry of a
        # request this token already paid for is not drawn again; forgotten
        # past the bound, which only draws again
        self._drawn: OrderedDict[tuple[str, str, str], dict[str, int]] = OrderedDict()
        self._lock = threading.Lock()
        self._root = _key(workspace_token)
        self._grants: dict[str, TokenGrant] = {self._root: WORKSPACE_GRANT}
        self._spent: dict[str, dict[str, int]] = {}
        self._mech_spent: dict[str, int] = {}
        # a minted token's parent: a session cap binds every descendant
        self._parents: dict[str, str] = {}

    def lookup(self, header: str | None) -> str | None:
        """Return the presented token if it is one we issued, else None."""
        if not header or not header.startswith("Bearer "):
            return None
        presented = header.removeprefix("Bearer ")
        with self._lock:
            return presented if _key(presented) in self._grants else None

    def grant(self, token: str) -> TokenGrant:
        """Return a copy of a known token's grant.

        :raises GrantRefused: `token-expired`: `lookup` accepted it, but a
            mint has pruned it since, which only an expired token is.
        """
        with self._lock:
            grant = self._grants.get(_key(token))
        if grant is None:
            raise _expired()
        return grant.model_copy(deep=True)

    def mint(self, parent: str, grant: TokenGrant) -> str:
        """Mint a token for `grant`, which must be no wider than `parent`'s.

        :raises GrantRefused: a wider grant (`token-scope`), one with no future
            expiry or a `mech` one with no session cap, or past the limits.
        """
        now = time.time()
        live = self._live(parent)
        if grant.expires_at is None or grant.expires_at <= now:
            raise GrantRefused(
                "token-expiry-required",
                "a minted token needs an expires_at in the future (unix seconds)",
                400,
            )
        if "mech" in grant.scopes and grant.max_mech_payment_per_session is None:
            raise GrantRefused(
                "token-mech-cap-required",
                "a minted token with the 'mech' scope needs a "
                "max_mech_payment_per_session",
                400,
            )
        if not narrower(grant, live):
            raise GrantRefused(
                "token-scope",
                "a token can only mint a narrower one: the requested grant "
                "allows something this token does not",
            )
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._prune(now)
            siblings = sum(1 for p in self._parents.values() if p == _key(parent))
            if (
                siblings >= MAX_CHILDREN_PER_TOKEN
                or len(self._grants) >= MAX_LIVE_TOKENS
            ):
                raise GrantRefused(
                    "token-limit",
                    f"too many live tokens (at most {MAX_CHILDREN_PER_TOKEN} "
                    f"minted by one token, {MAX_LIVE_TOKENS} in all); let some "
                    "expire first",
                )
            self._grants[_key(token)] = grant.model_copy(deep=True)
            self._parents[_key(token)] = _key(parent)
        return token

    def _prune(self, now: float) -> None:
        """Forget every expired token; the caller holds the lock.

        A child never outlives its parent (`narrower`), so no live token
        loses an ancestor here.
        """
        expired = {
            key
            for key, grant in self._grants.items()
            if grant.expires_at is not None and grant.expires_at <= now
        }
        for key in expired:
            del self._grants[key]
            self._parents.pop(key, None)
            self._spent.pop(key, None)
            self._mech_spent.pop(key, None)
        for drawn in [k for k in self._drawn if k[0] in expired]:
            del self._drawn[drawn]

    def _live(self, token: str) -> TokenGrant:
        grant = self.grant(token)
        if grant.expires_at is not None and time.time() >= grant.expires_at:
            raise _expired()
        return grant

    def requires_payload_id(self, token: str | None) -> bool:
        """Whether `token` or any ancestor's grant requires a payload id.

        False for a call with no token (in process) and with `scoped_tokens`
        off, where no grant binds anything. A lineage that cannot be read
        (an ancestor pruned since) reads as True: it fails closed, and the
        call is refused as expired anyway.
        """
        if not self._scoped or token is None:
            return False
        with self._lock:
            try:
                lineage = self._lineage(_key(token))
            except GrantRefused:
                return True
        return any(grant.require_payload_id for _, grant in lineage)

    def family(self, token: str | None) -> str | None:
        """Return the key of `token`'s family: the token minted from the root.

        The workspace token is a family of its own, and so is each token it
        minted, with every token minted below it. A token no longer held (a
        pruned ancestor) ends the walk where it stands.
        """
        if token is None:
            return None
        key = _key(token)
        with self._lock:
            while self._parents.get(key, self._root) != self._root:
                key = self._parents[key]
        return key

    def _lineage(self, key: str) -> list[tuple[str, TokenGrant]]:
        """Return `key` and every ancestor it was minted from, with their grants.

        The caller holds the lock. A token checked live a moment ago may have
        expired and been pruned by a mint since; its call is then refused as
        expired, as it would be had it arrived a moment later.
        """
        chain = [key]
        while chain[-1] in self._parents:
            chain.append(self._parents[chain[-1]])
        lineage = []
        for holder in chain:
            grant = self._grants.get(holder)
            if grant is None:
                raise _expired()
            lineage.append((holder, grant))
        return lineage

    def authorize(
        self,
        token: str,
        action: str,
        arguments: t.Mapping[str, t.Any],
        *,
        draw: bool = True,
    ) -> str | None:
        """Refuse what `token` may not do; return the request id a retry's draw spared."""
        if not self._scoped:  # no scopes, no caps, nothing to draw on
            return None
        grant = self._live(token)
        scope = ACTION_SCOPES.get(action)
        if scope is None or scope not in grant.scopes:
            raise GrantRefused(
                "token-scope",
                f"this token does not allow {action} (it needs the "
                f"'{scope or 'unknown'}' scope)",
            )
        if action == "mech_request":
            self._check_mech_payment(_key(token), grant, arguments, draw=draw)
        if action == "sign_message" and grant.value_capped():
            raise GrantRefused(
                "token-cap-sign",
                "a value-capped token may not sign raw digests: a digest can "
                "authorize a safe transaction that no cap or intent sees",
            )
        if action in PAYLOAD_REQUIRED_REFUSED and self.requires_payload_id(token):
            raise GrantRefused(
                "payload-required",
                PAYLOAD_SIGN_REFUSED if action == "sign_message" else PAYLOAD_REQUIRED,
            )
        if scope == "tx" and action not in UNVALUED_TX_ACTIONS:
            return self._check_value(
                _key(token), grant, action=action, arguments=arguments, draw=draw
            )
        return None

    def intent_for(
        self, token: str | None, intent: dict | None
    ) -> intent_module.AgentIntent:
        """Return the intent the gate holds a call to, for the calling token.

        A value-capped token's intent is `intent.Capped`, so the gate refuses
        any position the call moves out. The one rule for both surfaces, and
        it fails closed: a call with no known token is treated as capped.
        With `scoped_tokens` off no token carries a cap, so none is read as one.
        """
        if not self._scoped:
            return intent
        with self._lock:
            grant = self._grants.get(_key(token)) if token else None
        if grant is None or grant.value_capped():
            return intent_module.Capped(intent)
        return intent

    def _check_mech_payment(
        self,
        key: str,
        grant: TokenGrant,
        arguments: t.Mapping[str, t.Any],
        *,
        draw: bool,
    ) -> None:
        """Hold a mech payment to the per-request cap and every session cap.

        The request's price is drawn here, up to `max_payment`; a prepaid
        top-up it sends is drawn as it is sent (`draw_mech_top_up`).
        """
        raw = arguments.get("max_payment")
        try:  # the tool's own amount rule
            asked = None if raw is None else intent_module.parse_amount(raw)
        except (TypeError, ValueError) as e:
            raise GrantRefused("bad-value", f"max_payment: {e} (got {raw!r})") from e
        cap = grant.max_mech_payment
        if cap is not None and (asked is None or asked > cap):
            raise GrantRefused(
                "token-mech-payment-cap",
                f"this token pays a mech at most {cap} base units; pass a "
                f"max_payment no higher than that (got {asked})",
            )
        with self._lock:
            if asked is not None:
                self._draw_mech(key, asked, "asks up to", draw=draw)
            elif self._mech_caps(key):
                raise GrantRefused(
                    "token-mech-session-cap",
                    "this token's mech payments draw on a session budget; pass "
                    "a max_payment in base units",
                )

    def draw_mech_top_up(self, token: str, amount: int) -> None:
        """Draw a mech request's prepaid top-up on every session cap, as it is sent.

        A top-up's amount is known only once the mech asks for it (HTTP 402),
        so it is drawn then, beside the request's price drawn at authorize:
        what leaves the safe for mechs, prices and top-ups together, stays
        within each session cap.

        :raises GrantRefused: `token-mech-session-cap`, before it is sent.
        """
        if not self._scoped:  # no session cap to draw on
            return
        with self._lock:
            self._draw_mech(_key(token), amount, "top-up deposits", draw=True)

    def mech_headroom(self, token: str) -> int | None:
        """Return what `token` may still draw on its mech session caps.

        The least any cap binding it has left; None where none binds it. A
        token since expired or pruned is None too: its draw refuses it in its
        own words.
        """
        if not self._scoped:
            return None
        with self._lock:
            try:
                capped = self._mech_caps(_key(token))
            except GrantRefused:
                return None
            if not capped:
                return None
            return max(
                0,
                min(
                    per_session - self._mech_spent.get(holder, 0)
                    for holder, per_session in capped
                ),
            )

    def refund_mech(self, token: str | None, amount: int | None) -> None:
        """Give `amount` of a mech draw back to every session cap it was drawn on.

        For a request whose charge came in under its draw, or that sent
        nothing. A token since expired or pruned has no budget left to refund;
        a call with no token or no amount drew nothing.
        """
        if not self._scoped or token is None or amount is None or amount <= 0:
            return
        with self._lock:
            try:
                capped = self._mech_caps(_key(token))
            except GrantRefused:
                return
            for holder, _ in capped:
                self._mech_spent[holder] = max(
                    0, self._mech_spent.get(holder, 0) - amount
                )

    def _mech_caps(self, key: str) -> list[tuple[str, int]]:
        """Return each mech session cap binding `key`; the caller holds the lock."""
        return [
            (holder, t.cast(int, held.max_mech_payment_per_session))
            for holder, held in self._lineage(key)
            if held.max_mech_payment_per_session is not None
        ]

    def _draw_mech(self, key: str, amount: int, what: str, *, draw: bool) -> None:
        """Hold `amount` to every mech session cap; draw it unless a dry run.

        The caller holds the lock. `what` words the amount in the refusal.
        """
        capped = self._mech_caps(key)
        for holder, per_session in capped:
            spent = self._mech_spent.get(holder, 0)
            if spent + amount > per_session:
                raise GrantRefused(
                    "token-mech-session-cap",
                    f"this token pays mechs at most {per_session} base units "
                    "in all, request prices and top-ups together (with every "
                    f"token minted from it); {spent} is drawn and this {what} "
                    f"{amount}",
                )
        if draw:
            for holder, _ in capped:
                self._mech_spent[holder] = self._mech_spent.get(holder, 0) + amount

    def _check_value(  # pylint: disable=too-many-arguments,too-many-locals
        self,
        key: str,
        grant: TokenGrant,
        *,
        action: str,
        arguments: t.Mapping[str, t.Any],
        draw: bool,
    ) -> str | None:
        """Hold a send to the caps; return the request id whose draw was relieved."""
        # refuses a malformed intent first
        declared, approvals = _declared(arguments, self._tokens)
        self._check_approvals(grant, approvals)
        per_tx = grant.max_value_per_tx
        if per_tx is not None:
            for asset, amount in declared.items():
                if amount > per_tx.get(asset, 0):
                    raise GrantRefused(
                        "token-cap-per-tx",
                        f"this token spends at most {per_tx.get(asset, 0)} of "
                        f"{asset} per transaction (the call declares {amount})",
                    )
        # an approval is spend its spender may take later, outside any send this
        # token makes: it draws on the session budget like the spend itself.
        # Permit2 included, since it also honours grants made before this token.
        # Except an approval of a Universal Router: it pulls only from its own
        # caller, so only the safe's own swaps use it, and those draw as spend.
        drawn = dict(declared)
        for approval in approvals:
            if _is_universal_router(approval["spender"], arguments.get("chain")):
                continue
            asset = intent_module.balance_key(approval["token"])
            drawn[asset] = drawn.get(asset, 0) + approval["amount"]
        # a retry of a request id this token drew for, which the signer still
        # holds, sends nothing new: only what it declares past that draw is owed
        request_id = arguments.get("request_id")
        id_key = None
        paid: dict[str, int] = {}
        if isinstance(request_id, str):
            id_key = (key, action, request_id)
            if self._held(request_id, action == "safe_transaction"):
                with self._lock:
                    paid = self._drawn.get(id_key, {})
        owed = {asset: max(0, n - paid.get(asset, 0)) for asset, n in drawn.items()}
        spared = t.cast(str, request_id) if paid else None
        with self._lock:
            # this token and every ancestor it was minted from: minting more
            # children must not multiply a parent's session budget
            capped = [
                (holder, held.max_value_per_session)
                for holder, held in self._lineage(key)
                if held.max_value_per_session is not None
            ]
            for holder, per_session in capped:
                spent = self._spent.get(holder, {})
                for asset, amount in owed.items():
                    cap = t.cast(dict, per_session).get(asset, 0)
                    if spent.get(asset, 0) + amount > cap:
                        raise GrantRefused(
                            "token-cap-per-session",
                            f"this token spends at most {cap} of {asset} in all "
                            f"(with every token minted from it); "
                            f"{spent.get(asset, 0)} is spent and this declares "
                            f"{amount} (spend and approvals)",
                        )
            if not draw:
                return spared
            for holder, _ in capped:
                spent = self._spent.setdefault(holder, {})
                for asset, amount in owed.items():
                    spent[asset] = spent.get(asset, 0) + amount
            if id_key is not None and capped:
                self._remember(id_key, paid, drawn)
        return spared

    def _remember(
        self, key: tuple[str, str, str], paid: dict[str, int], drawn: dict[str, int]
    ) -> None:
        """Record what a request id has drawn, keeping the most per asset."""
        merged = {**paid}
        for asset, amount in drawn.items():
            merged[asset] = max(amount, merged.get(asset, 0))
        self._drawn[key] = merged
        self._drawn.move_to_end(key)
        while len(self._drawn) > MAX_DRAWN_REQUEST_IDS:
            self._drawn.popitem(last=False)

    @staticmethod
    def _check_approvals(
        grant: TokenGrant, approvals: list[intent_module.IntentApproval]
    ) -> None:
        """Hold a capped token's declared approvals to its caps.

        An approval lets the spender move up to its amount later, outside any
        transaction this token sends, so it is held to the per-transaction and
        the per-session cap alike; a token with no cap may not be approved.
        """
        bounds: tuple[tuple[GrantRule, dict[str, int] | None], ...] = (
            ("token-cap-per-tx", grant.max_value_per_tx),
            ("token-cap-per-session", grant.max_value_per_session),
        )
        for rule, caps in bounds:
            if caps is None:
                continue
            for approval in approvals:
                token = intent_module.balance_key(approval["token"])
                if approval["amount"] > caps.get(token, 0):
                    raise GrantRefused(
                        rule,
                        f"this token may approve at most {caps.get(token, 0)} of "
                        f"{token} (the intent approves {approval['amount']})",
                    )


def is_replay(request: t.Any, action: str, request_id: str | None) -> bool:
    """Whether the MCP mount relieved this call's draw as a retry of `request_id`."""
    replays = getattr(getattr(request, "state", None), REPLAYS, None) or set()
    return request_id is not None and (action, request_id) in replays


def unauthorized_call(request: t.Any) -> bool:
    """Whether the MCP mount forwarded this call without authorizing it.

    The mount authorizes every call `server.mcp_dispatch` reads the transport
    as running, and stamps AUTHORIZED on it. A call that reaches a tool
    without the stamp was forwarded as one the transport would drop, so that
    reading was wrong: it is refused rather than signed or spent under a
    grant nothing checked. A call made in process carries no request and is
    held to nothing here.
    """
    state = getattr(request, "state", None)
    return state is not None and not getattr(state, AUTHORIZED, False)


def request_token(request: t.Any) -> str | None:
    """Return the bearer token the auth layer stamped on a request, if any.

    Both surfaces stamp it under AUTH_TOKEN: `RequireAuth` on an HTTP route's
    request, the MCP mount's middleware on the scope the tool's request reads.
    """
    return getattr(getattr(request, "state", None), AUTH_TOKEN, None)


def mech_top_up_budget(grants: GrantStore, token: str | None) -> SessionBudget | None:
    """Return the session budget a mech request's top-up draws on, for `token`.

    None for a call with no token: it never passed the auth layer, which
    authorizes every real call. It says what it has left, so a prepaid
    deposit is sized to it rather than refused whole.
    """
    if token is None:
        return None

    def draw(amount: int) -> str | None:
        try:
            grants.draw_mech_top_up(token, amount)
        except GrantRefused as e:
            return e.message
        return None

    return SessionBudget(draw, partial(grants.mech_headroom, token))


def settle_mech_draw(
    grants: GrantStore, token: str | None, drawn: int | None, answer: t.Any
) -> None:
    """Refund a mech request's price draw down to the charge its answer reports.

    A replayed answer was paid by its first attempt, so the whole draw goes
    back. An answer that reports no charge keeps the whole draw: the spend
    is unknown, and the budget errs on the side of the safe.

    Trust assumption: the charge is the mech's own report (its delivery
    rate), which nothing binds. A dishonest mech could report less than it
    later settles on-chain, up to the signed cap, so a token may exceed its
    session cap by up to (signed cap - reported charge) per request; each
    request's signed cap still holds. Refunding to the report is a decision,
    not an oversight.
    """
    if drawn is None or not isinstance(answer, dict):
        return
    if answer.get("replayed"):
        grants.refund_mech(token, drawn)
        return
    payment = answer.get("payment")
    if isinstance(payment, int) and not isinstance(payment, bool):
        grants.refund_mech(token, drawn - payment)


LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "[::1]", "::1"}
# TrustedHostMiddleware wants patterns, not a set; port is ignored by it.
# No IPv6 entry: the server binds IPv4 loopback only, and Starlette splits
# the Host header on ":" so a bracketed IPv6 literal could never match.
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]

MAX_AUTH_FAILURES = 10
AUTH_FAILURE_WINDOW_SECONDS = 60.0
RATE_LIMIT_MESSAGE = "too many failed authentication attempts; retry later"


class AuthFailureLimiter:
    """Global brake shared by every authenticated surface.

    After MAX_AUTH_FAILURES failed attempts (a bad or missing bearer token)
    within the window, all authenticated requests are refused with 429 until
    the window drains. Local single-user server: a global (rather than
    per-client) brake is the honest model — source addresses on loopback
    carry no identity. Cross-origin rejections are audited but never counted:
    they require no secret, so counting them would let any webpage's simple
    requests hold the whole agent at 429.
    """

    def __init__(
        self,
        max_failures: int = MAX_AUTH_FAILURES,
        window_seconds: float = AUTH_FAILURE_WINDOW_SECONDS,
        *,
        hardening: bool = True,
    ) -> None:
        """Initialize; `hardening` is the signer's `auth_hardening` switch.

        Off, failures are still audited and counted but nothing is ever
        blocked: the reference answers each failed authentication 401.
        """
        self._max_failures = max_failures
        self._window = window_seconds
        self._hardening = hardening
        self._lock = threading.Lock()
        self._failures: deque[float] = deque()

    def _prune(self) -> None:
        cutoff = time.monotonic() - self._window
        while self._failures and self._failures[0] < cutoff:
            self._failures.popleft()

    def blocked(self) -> bool:
        """Whether the brake is currently engaged; never, without `hardening`."""
        if not self._hardening:
            return False
        with self._lock:
            self._prune()
            return len(self._failures) >= self._max_failures

    def record_failure(self) -> None:
        """Count one failed authentication attempt."""
        with self._lock:
            self._prune()
            self._failures.append(time.monotonic())


def origin_is_local(origin: str | None) -> bool:
    """Origin is local."""
    if not origin:
        return True  # non-browser clients (Claude Code, scripts) send no Origin
    hostname = urlparse(origin).hostname
    return hostname in LOCAL_HOSTNAMES


class RequireAuth:
    """FastAPI dependency enforcing Origin locality + a bearer token we issued.

    The route itself then authorizes its action against the token's grant
    (`authorize_route`), because a cap is checked against the request body.
    """

    def __init__(
        self,
        grants: GrantStore,
        activity: ActivityLog,
        limiter: AuthFailureLimiter,
        *,
        hardening: bool = True,
    ) -> None:
        """Initialize; `hardening` is the signer's `auth_hardening` switch."""
        self._grants = grants
        self._activity = activity
        self._limiter = limiter
        self._hardening = hardening

    def __call__(self, request: Request) -> None:
        """Call."""
        if self._hardening and not origin_is_local(request.headers.get("origin")):
            # audited, never brake-counted: a webpage's simple request needs
            # no secret to arrive with a foreign Origin, while a bad token
            # cannot be sent cross-origin at all (the Authorization header
            # forces a CORS preflight, which fails with no CORS enabled)
            self._activity.record(
                "auth_failed", path=request.url.path, reason="cross-origin"
            )
            raise HTTPException(
                status_code=403, detail="cross-origin requests are not allowed"
            )
        if self._limiter.blocked():
            raise HTTPException(status_code=429, detail=RATE_LIMIT_MESSAGE)
        token = self._grants.lookup(request.headers.get("authorization"))
        if token is None:
            self._fail(request.url.path, "bad token")
            raise HTTPException(status_code=401, detail=UNAUTHORIZED_BODY["detail"])
        setattr(request.state, AUTH_TOKEN, token)

    def _fail(self, path: str, reason: str) -> None:
        self._activity.record("auth_failed", path=path, reason=reason)
        self._limiter.record_failure()


def require_local_origin(request: Request) -> None:
    """Router dependency: reject cross-origin requests (no token involved)."""
    if not origin_is_local(request.headers.get("origin")):
        raise HTTPException(
            status_code=403, detail="cross-origin requests are not allowed"
        )


def _serve_any_origin(request: Request) -> None:
    """Router dependency with `auth_hardening` off: the reference serves any."""
    del request


def local_origin_gate(hardening: bool) -> t.Callable[[Request], None]:
    """Return the cross-origin dependency for the signer's `auth_hardening`."""
    return require_local_origin if hardening else _serve_any_origin


def authorize_route(
    request: Request, activity: ActivityLog, action: str, arguments: dict
) -> bool:
    """Authorize an HTTP route's action against the request's token.

    Returns whether it was relieved as a retry (`GrantStore.authorize`).

    :raises HTTPException: 403 (401 for an expired token) naming the rule.
    """
    grants: GrantStore = request.app.state.grants
    try:
        spared = grants.authorize(getattr(request.state, AUTH_TOKEN), action, arguments)
    except GrantRefused as e:
        raise refused_route(request, activity, e) from e
    return spared is not None


def refused_route(
    request: Request, activity: ActivityLog, refused: GrantRefused
) -> HTTPException:
    """Audit an HTTP route's grant refusal and return the error that answers it."""
    activity.record(
        "refusal", rule=refused.rule, path=request.url.path, reason=str(refused)
    )
    return HTTPException(status_code=refused.status, detail=refused.message)
