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

"""Bearer-authed signing surface for skill scripts.

Routes: /safe-transaction (act as the service safe), /preflight-transaction
(ask first; with the payload_ids switch), /sign-and-send (act as the EOA),
/sign-message, /wallet.
"""

import logging
import typing as t

from fastapi import APIRouter, HTTPException, Request
from pydantic import Field, field_validator

from connect import settings as settings_config
from connect import wallet
from connect.payloads import PayloadGate, PayloadRefused, SafeCall
from connect.server.auth import (
    GrantRefused,
    TokenGrant,
    authorize_route,
    refused_route,
    request_token,
)
from connect.server.feed_cards import Carding, run_send
from connect.server.preflight import preflight
from connect.server.receipts import Settled, settled
from connect.server.strict import ActionId, StrictBody
from connect.signer import SignerError

logger = logging.getLogger("agent")


router = APIRouter()
# POST /safe-transaction as the reference has it: the payload_ids switch off
safe_router = APIRouter()
# POST /safe-transaction taking `payload_id`, and POST /preflight-transaction:
# the payload_ids switch on
payload_router = APIRouter()
# the EOA's own signing route, served only with the rest_signing_routes switch
eoa_router = APIRouter()
# POST /tokens, served only with the scoped_tokens switch
tokens_router = APIRouter()


class _SendBody(StrictBody):
    """Fields both signing routes share; unknown ones are refused by name."""

    chain: str
    value: int = Field(default=0, ge=0)
    data: str = "0x"
    request_id: str | None = None
    gas: int | None = Field(default=None, ge=0)
    # what the call may do; required when it moves value
    intent: dict | None = None
    # as the MCP send tools take them: wait up to `timeout` s for the receipt
    wait_for_receipt: bool = False
    timeout: int = Field(default=60, ge=0)

    @field_validator("value", "gas", mode="before")
    @classmethod
    def _coerce_int(cls, v: object) -> object:
        # web3 clients serialize numbers as hex or decimal strings
        if isinstance(v, str):
            return int(v, 16) if v.startswith("0x") else int(v)
        return v


class SignAndSendRequest(_SendBody):
    """A transaction the agent EOA sends: `to` is its recipient."""

    to: str


class SafeTransactionRequest(_SendBody):
    """A call the service safe makes: `target` is what the safe calls.

    The same name as the safe_transaction MCP tool's, so the two surfaces
    cannot be confused for one another.
    """

    target: str
    # the skill action the send belongs to (FeedCards.track_transfer)
    action_id: ActionId | None = None


class SafePayloadRequest(SafeTransactionRequest):
    """A safe call bound, when `payload_id` is given, to a permitted preflight's call.

    Served only with the `payload_ids` switch: off, the body is
    `SafeTransactionRequest`, which refuses `payload_id` as unknown.
    """

    payload_id: str | None = None


class PreflightRequest(StrictBody):
    """A safe call to ask about, as the preflight_transaction MCP tool takes it."""

    chain: str
    target: str
    value: int = Field(default=0, ge=0)
    data: str = "0x"

    @field_validator("value", mode="before")
    @classmethod
    def _coerce_int(cls, v: object) -> object:
        # as `_SendBody` reads it
        if isinstance(v, str):
            return int(v, 16) if v.startswith("0x") else int(v)
        return v


class SignMessageRequest(StrictBody):
    """SignMessageRequest."""

    digest: str = Field(description="0x-hex 32-byte digest, signed unprefixed")


def _after_action(request: Request, action: str, body: StrictBody) -> None:
    """Let a caller drop this action's answer, as it may on the MCP surface.

    The hook is the test interface's (`connect.testing`, T4, T19) and Pearl
    installs none, so the shipped routes always answer.
    """
    after = request.app.state.after_action
    if after is not None:
        after(action, body.model_dump())


def _dispatch(  # pylint: disable=too-many-arguments
    request: Request,
    method: t.Callable[..., str],
    body: _SendBody,
    address: str,
    *,
    action: str,
    replay_only: bool,
    carding: Carding | None = None,
) -> dict:
    """Run one signer method and map its input errors to a 400.

    The address is passed positionally: `send` reads it as the EOA's outer
    recipient, `send_via_safe` as the safe's call target — the one field whose
    meaning the two endpoints deliberately keep distinct. A value-capped
    token's intent is `intent.Capped`: no position may leave under it.
    `replay_only` is set for a retry whose draw was spared (`_authorize`).
    """
    state = request.app.state
    intent = state.grants.intent_for(request_token(request), body.intent)

    def send() -> Settled:
        tx_hash = method(
            body.chain,
            address,
            value=body.value,
            data=body.data,
            request_id=body.request_id,
            gas=body.gas,
            intent=intent,
            replay_only=replay_only,
        )
        return settled(
            state.signer, body.chain, tx_hash, body.wait_for_receipt, body.timeout
        )

    try:
        answer = dict(
            run_send(
                carding,
                send,
                chain=body.chain,
                target=address,
                value=body.value,
                data=body.data,
            )
        )
    except (SignerError, ValueError) as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    _after_action(request, action, body)
    return answer


def _authorize(request: Request, action: str, body: _SendBody | None = None) -> bool:
    """Hold this request's token to its grant; return whether it is a spared retry."""
    arguments = {} if body is None else body.model_dump()
    return authorize_route(request, request.app.state.activity, action, arguments)


def _bound(request: Request, bind: t.Callable[[PayloadGate, str | None], bool]) -> bool:
    """Bind a send's payload id before any cap is drawn; a refusal is a 400.

    The gate audits the refusal (`PayloadGate`). Returns True for a held
    retry of a spent id, which is sent replay-only.
    """
    try:
        return bind(request.app.state.payloads, request_token(request))
    except PayloadRefused as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@eoa_router.post("/sign-and-send")
def sign_and_send(body: SignAndSendRequest, request: Request) -> dict:
    """Sign and send one transaction from the agent EOA."""
    replay_only = _authorize(request, "send_transaction", body)
    return _dispatch(
        request,
        request.app.state.signer.send,
        body,
        body.to,
        action="send_transaction",
        replay_only=replay_only,
    )


@safe_router.post("/safe-transaction")
def safe_transaction(body: SafeTransactionRequest, request: Request) -> dict:
    """Have the service safe make one call; the server composes the safe's tx.

    `target`, `value` and `data` are the call the *safe* makes, and the value
    leaves the safe.
    """
    return _safe_send(body, request, None)


@payload_router.post("/safe-transaction")
def safe_transaction_by_payload(body: SafePayloadRequest, request: Request) -> dict:
    """Have the service safe make one call, bound to `payload_id` when given."""
    return _safe_send(body, request, body.payload_id)


@payload_router.post("/preflight-transaction")
def preflight_transaction(body: PreflightRequest, request: Request) -> dict:
    """Answer whether the token and the guardrail permit the safe's call.

    The preflight_transaction MCP tool's answer: `{permitted}`, the refusal's
    `rule`, and a permitted call's `payload_id`.
    """
    _authorize(request, "preflight_transaction")
    state = request.app.state
    return preflight(
        state.signer,
        state.grants,
        state.activity,
        state.payloads,
        request_token(request),
        chain=body.chain,
        target=body.target,
        value=body.value,
        data=body.data,
    )


def _safe_send(
    body: SafeTransactionRequest, request: Request, payload_id: str | None
) -> dict:
    """Bind, authorize and send one safe call; both safe routes' one path."""
    call = SafeCall.of(body.chain, body.target, body.value, body.data)
    retried = _bound(
        request,
        lambda gate, token: gate.bind(token, call, payload_id, body.request_id),
    )
    # `or` after both: the grant still authorizes (and audits) a held retry
    replay_only = _authorize(request, "safe_transaction", body) or retried
    return _dispatch(
        request,
        request.app.state.signer.send_via_safe,
        body,
        body.target,
        action="safe_transaction",
        replay_only=replay_only,
        carding=Carding(request.app.state.cards, body.action_id),
    )


@router.post("/sign-message")
def sign_message(body: SignMessageRequest, request: Request) -> dict:
    """Sign message."""
    _authorize(request, "sign_message")
    try:
        digest = bytes.fromhex(body.digest.removeprefix("0x"))
        signature = request.app.state.signer.sign_digest(digest)
    except (SignerError, ValueError) as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    _after_action(request, "sign_message", body)
    return {"signature": signature}


@router.get("/wallet")
def wallet_info(request: Request, chain: str | None = None) -> dict:
    """Wallet info; `?chain=<name>` answers that chain alone, reading no other."""
    _authorize(request, "wallet_info")
    overview = wallet.wallet_overview(
        request.app.state.config, request.app.state.signer, only=chain
    )
    if settings_config.EXPOSE_MODE_TO_AGENT:
        overview["mode"] = request.app.state.guard.mode()
    return overview


@tokens_router.post("/tokens")
def mint_token(grant: TokenGrant, request: Request) -> dict:
    """Mint a token no wider than the one presented, for a harness's scripts.

    A wider grant is refused (rule "token-scope"): a token can narrow its own
    powers, never extend them.
    """
    try:
        token = request.app.state.grants.mint(request_token(request), grant)
    except GrantRefused as e:
        raise refused_route(request, request.app.state.activity, e) from e
    request.app.state.activity.record("token_minted", scopes=list(grant.scopes))
    return {"token": token, "grant": grant.model_dump()}
