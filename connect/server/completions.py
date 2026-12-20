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

"""An OpenAI-compatible chat completions endpoint, answered by the chat mech.

`POST /v1/chat/completions` takes the OpenAI request (non-streaming, one
choice, no tools) and pays the chat mech for the answer through the same
flow as the `mech_request` tool: the token's mech caps, the prepaid balance,
the queue, the records. `GET /v1/models` lists the models it can serve.
README, "Chat completions", holds the contract.
"""

import asyncio
import functools
import hashlib
import json
import logging
import threading
import time
import typing as t
import uuid
from concurrent.futures import Future, ThreadPoolExecutor

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from mech_client import chat_report
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from connect.config import AppConfig
from connect.mech_types import (
    CHAT_PROMPT_MAX_BYTES,
    CHAT_TOOL,
    DEFAULT_DELIVERY_TIMEOUT,
    MechAnswerUnknown,
    MechDepositUnknown,
    MechError,
    MechNotSent,
    MechRefused,
    MechRequestIdReused,
    MechRequestInFlight,
    MechTopUpShortfall,
)
from connect.server.auth import (
    GrantRefused,
    mech_top_up_budget,
    refused_route,
    request_token,
)
from connect.settings import CHAT_MECHS
from connect.signer_errors import (
    SignerError,
    TopUpBudgetSpent,
    cause_chain,
    logged_cause,
)

if t.TYPE_CHECKING:  # pragma: no cover
    from connect.chat import ChatMech

logger = logging.getLogger("agent")

router = APIRouter()

# the model id prefix: `chat@<chain>`
MODEL_PREFIX = "chat@"
# the model name that means the default model
DEFAULT_MODEL = "chat"
# what `owned_by` says in the listing
OWNED_BY = "olas-mech"
# the request's own id, as a client may send it to make a retry pay nothing more
IDEMPOTENCY_HEADER = "idempotency-key"
MAX_IDEMPOTENCY_KEY_CHARS = 200

# error types: what was refused, and whether the mech may have been paid
INVALID_REQUEST = "invalid_request_error"
NOT_CHARGED = "connect_not_charged"
CHARGED = "connect_charged"
POSSIBLY_CHARGED = "connect_possibly_charged"
AUTH_ERROR = "authentication_error"
PERMISSION_ERROR = "permission_error"
# the auth layer's statuses as OpenAI types them; any other is a permission error
AUTH_KINDS = {401: AUTH_ERROR, 429: "rate_limit_error"}

# a failure after payment answers a status OpenAI clients do not retry on
# their own (they retry 408, 409, 429 and 5xx), so a retry never pays twice
PAID_STATUS = 424
# a refusal before payment for a reason a retry cannot clear: the safe's funds
UNFUNDED_STATUS = 402
# a refusal before payment a retry may clear: the mech not reached
NOT_SENT_STATUS = 502
# every completion slot taken: refused before payment, and not retried at once
BUSY_STATUS = 503
NO_RETRY_HEADERS = {"x-should-retry": "false"}

# the longest wait a request may ask for: below the OpenAI SDKs' 600 s read
# timeout, so a stock client is still listening when Connect answers
MAX_COMPLETION_TIMEOUT = 540.0
# completions waiting on a mech at once, each on a thread of this endpoint's
# own pool, so a slow mech never holds the threads the MCP tools run on
MAX_CONCURRENT_COMPLETIONS = 4
# the message roles the chat tool serves: tool results and tool calls are not
CHAT_ROLES = ("system", "developer", "user", "assistant")
# what a refused tool call is named by, on an assistant message
TOOL_CALL_KEYS = ("tool_calls", "function_call")
# the namespace of an Idempotency-Key in the test interface's one replay map
REPLAY_PREFIX = "completion:"

DO_NOT_RESEND = "do not resend it"
UNWORDED_FAILURE = "the request failed inside Connect (the cause is in Connect's log)"


class ChatModel(t.NamedTuple):
    """One model this endpoint serves: a chain's chat mech and the cap it pays."""

    chain: str
    # None: the first mech the marketplace lists for the chat tool (the test interface)
    mech: str | None
    # base units of the mech's payment asset; None: the mech flow's default
    max_payment: int | None

    @property
    def id(self) -> str:  # pylint: disable=invalid-name
        """Return the model id clients send: `chat@<chain>`."""
        return f"{MODEL_PREFIX}{self.chain}"


class ChatModels(t.NamedTuple):
    """The models served, by id, and the one an empty or `chat` model means."""

    models: t.Mapping[str, ChatModel]
    default: str | None

    def resolve(self, name: str) -> ChatModel | None:
        """Return the model `name` selects, or None for one this server lacks.

        `chat` (or empty) is the default; `chat@<chain>`, a bare chain name or
        `chat@<mech address>` select a served model.
        """
        wanted = name.strip().lower()
        if wanted in ("", DEFAULT_MODEL):
            return None if self.default is None else self.models[self.default]
        key = wanted.removeprefix(MODEL_PREFIX)
        for model in self.models.values():
            if key == model.chain or (model.mech and key == model.mech.lower()):
                return model
        return None


def pearl_models(config: AppConfig, default: "ChatMech | None") -> ChatModels:
    """Return the models a Pearl instance serves: each safe chain's chat mech.

    `default`, the instance chain's chat mech as the Pearl chat pays it (an
    override included), is the default model; another safe chain serves its
    confirmed chat mech at that mech's cap.
    """
    models: dict[str, ChatModel] = {}
    for chain in config.safe_chains:
        if default is not None and default.chain == chain:
            model = ChatModel(chain, default.mech, default.max_payment)
        elif chain in CHAT_MECHS:
            known = CHAT_MECHS[chain]
            model = ChatModel(chain, known.mech, known.max_payment)
        else:
            continue
        models[model.id] = model
    chosen = None if default is None else ChatModel(default.chain, None, None).id
    if chosen not in models:
        chosen = next(iter(models)) if len(models) == 1 else None
    return ChatModels(models, chosen)


def any_mech_models(chains: t.Iterable[str]) -> ChatModels:
    """Return one model per chain, paying whichever mech serves the chat tool."""
    models = {m.id: m for m in (ChatModel(chain, None, None) for chain in chains)}
    return ChatModels(models, next(iter(models), None))


class CompletionError(Exception):
    """An OpenAI-style error answer: its status, type, code and message."""

    def __init__(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        status: int,
        kind: str,
        code: str,
        message: str,
        param: str | None = None,
        extra: t.Mapping[str, t.Any] | None = None,
    ) -> None:
        """Initialize."""
        super().__init__(status, kind, code, message, param, extra)
        self.status = status
        self.kind = kind
        self.code = code
        self.message = message
        self.param = param
        self.extra = dict(extra or {})

    def body(self) -> dict:
        """Return the error body OpenAI clients read."""
        return {
            "error": {
                "message": self.message,
                "type": self.kind,
                "param": self.param,
                "code": self.code,
                **self.extra,
            }
        }


async def error_response(request: Request, exc: Exception) -> JSONResponse:
    """Answer a `CompletionError` as its OpenAI-style body."""
    del request
    error = t.cast(CompletionError, exc)
    busy = error.status == BUSY_STATUS
    return JSONResponse(
        error.body(),
        status_code=error.status,
        headers=NO_RETRY_HEADERS if busy else None,
    )


class CompletionRunner:
    """The completions waiting on a mech: bounded, and one per identical request.

    Each runs on a thread of this runner's own pool, at most `workers` at
    once. A request identical to one still running (same token, key, model
    and messages) waits for that one's answer instead of paying again: a
    stock OpenAI client that gives up and resends gets the first answer. Only
    while it runs: a later identical request is a new question.
    """

    def __init__(self, workers: int = MAX_CONCURRENT_COMPLETIONS) -> None:
        """Initialize with `workers` slots and a pool of as many threads."""
        self._pool = ThreadPoolExecutor(workers, thread_name_prefix="completion")
        self._slots = threading.BoundedSemaphore(workers)
        self._lock = threading.Lock()
        self._running: dict[str, Future] = {}

    def claim(self, key: str) -> tuple[Future, bool] | None:
        """Return `key`'s answer to come and whether the caller must start it.

        None when every slot is taken; the caller then sends nothing.
        """
        with self._lock:
            running = self._running.get(key)
            if running is not None:
                return running, False
            # released by `_settle`, once the claimed key settles
            if not self._slots.acquire(  # pylint: disable=consider-using-with
                blocking=False
            ):
                return None
            future: Future = Future()
            # running from the start: a waiter that is cancelled cannot cancel it
            future.set_running_or_notify_cancel()
            self._running[key] = future
            return future, True

    def start(self, key: str, future: Future, work: t.Callable[[], dict]) -> None:
        """Run `work` for a claimed `key`, settling `future` with its outcome."""
        self._pool.submit(self._run, key, future, work)

    def abandon(self, key: str, future: Future, error: Exception) -> None:
        """Settle a claimed `key` that will not run, with `error` for every waiter."""
        self._settle(key)
        future.set_exception(error)

    def _run(self, key: str, future: Future, work: t.Callable[[], dict]) -> None:
        try:
            answer = work()
        except Exception as e:  # pylint: disable=broad-exception-caught
            self.abandon(key, future, e)
            return
        self._settle(key)  # first, so a request after the answer asks afresh
        future.set_result(answer)

    def _settle(self, key: str) -> None:
        with self._lock:
            del self._running[key]
        self._slots.release()

    def close(self) -> None:
        """Stop the pool's threads once their work is done; queue nothing more."""
        self._pool.shutdown(wait=False)


def merge_key(token: str | None, key: str | None, model: str, prompt: str) -> str:
    """Return what makes two requests one: token, Idempotency-Key, model, messages."""
    parts = json.dumps([token, key, model, prompt])
    return hashlib.sha256(parts.encode()).hexdigest()


def openai_auth(auth: t.Callable[[Request], None]) -> t.Callable[[Request], None]:
    """Wrap the bearer check so its refusals read as OpenAI errors too."""

    def check(request: Request) -> None:
        try:
            auth(request)
        except HTTPException as e:
            kind = AUTH_KINDS.get(e.status_code, PERMISSION_ERROR)
            raise CompletionError(
                e.status_code, kind, f"http-{e.status_code}", str(e.detail)
            ) from e

    return check


class CompletionRequest(BaseModel):
    """The OpenAI chat completions request; unknown fields are ignored.

    Sampling parameters (`temperature`, `max_tokens` and the rest) are
    accepted and not forwarded: the chat tool takes the messages alone.
    """

    model_config = ConfigDict(extra="allow")

    model: str = ""
    messages: list[dict[str, t.Any]] = Field(min_length=1)
    stream: bool | None = None
    n: int | None = None
    tools: list | None = None
    tool_choice: t.Any = None
    functions: list | None = None
    function_call: t.Any = None
    # Connect's own: how long to wait for the mech's delivery, in seconds
    timeout: float = Field(default=DEFAULT_DELIVERY_TIMEOUT, ge=1)


def _invalid(code: str, message: str, param: str | None = None) -> CompletionError:
    """Return a 400 refusal of the caller's input; nothing was paid."""
    return CompletionError(400, INVALID_REQUEST, code, message, param=param)


def _refuse(request: Request, error: CompletionError) -> CompletionError:
    """Audit a refusal made before anything was paid, and return it."""
    request.app.state.activity.record(
        "refusal", rule=error.code, path=request.url.path, reason=error.message
    )
    return error


def _parsed(raw: t.Any) -> CompletionRequest:
    """Validate the body, naming the first field it gets wrong."""
    if not isinstance(raw, dict):
        raise _invalid("invalid-body", "the body must be a JSON object")
    try:
        return CompletionRequest.model_validate(raw)
    except ValidationError as e:
        first = e.errors()[0]
        param = ".".join(str(p) for p in first["loc"]) or None
        raise _invalid("invalid-body", f"{param}: {first['msg']}", param) from e


def _unsupported(body: CompletionRequest) -> CompletionError | None:
    """Return the refusal of a feature this endpoint does not serve, if asked."""
    if body.stream:
        return _invalid(
            "stream-unsupported", "streaming is not supported: send stream false"
        )
    if body.n is not None and body.n != 1:
        return _invalid("n-unsupported", "only one choice is served: send n 1", "n")
    for name in ("tools", "functions"):
        if getattr(body, name):
            return _invalid(
                "tools-unsupported",
                "tool calling is not supported: the chat mech answers text only",
                name,
            )
    return None


def _idempotency_key(request: Request) -> str | None:
    """Return the caller's Idempotency-Key, if it sent one."""
    key = request.headers.get(IDEMPOTENCY_HEADER)
    if key is None:
        return None
    key = key.strip()
    if not key or len(key) > MAX_IDEMPOTENCY_KEY_CHARS:
        raise _invalid(
            "invalid-idempotency-key",
            f"Idempotency-Key must be 1 to {MAX_IDEMPOTENCY_KEY_CHARS} characters",
        )
    return key


def _grant_refused(refused: GrantRefused) -> CompletionError:
    """Return a token grant's refusal as an OpenAI error; nothing was paid."""
    kind = AUTH_KINDS.get(refused.status, PERMISSION_ERROR)
    return CompletionError(refused.status, kind, refused.rule, refused.message)


def _max_payment(request: Request, model: ChatModel) -> int | None:
    """Return the cap to sign: the model's, lowered to the token's per-request cap."""
    try:
        token_cap = request.app.state.grants.grant(
            request_token(request)
        ).max_mech_payment
    except GrantRefused as e:
        raise _grant_refused(e) from e
    if token_cap is None:
        return model.max_payment
    return token_cap if model.max_payment is None else min(model.max_payment, token_cap)


def _charge(payload: t.Mapping[str, t.Any]) -> dict:
    """Return what the answer says was paid, for an error or the `connect` block."""
    return {
        "request_ids": list(payload.get("request_ids") or []),
        "payment": payload.get("payment"),
    }


def _completion(payload: t.Mapping[str, t.Any]) -> tuple[str, dict] | None:
    """Return the completion and token usage a delivery carries, if any.

    Connect's own reading (`completion`, `usage`) first; a delivery the flow
    did not read, as the test interface's scripted mechs answer, is read with
    mech-client's `chat_report`.
    """
    text = payload.get("completion")
    if isinstance(text, str) and text.strip():
        return text, dict(payload.get("usage") or {})
    for data in (payload.get("delivery_results") or {}).values():
        report = chat_report(data)
        if report is not None and report["completion"].strip():
            return report["completion"], dict(report["usage"])
    return None


def _usage(counts: t.Mapping[str, int]) -> dict | None:
    """Return OpenAI's `usage`, only when the mech reported both counts."""
    prompt, completion = counts.get("prompt_tokens"), counts.get("completion_tokens")
    if prompt is None or completion is None:
        return None
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": prompt + completion,
    }


def _unanswered(payload: t.Mapping[str, t.Any], timeout: float) -> CompletionError:
    """Return the error for a paid request that brought no completion."""
    charge = _charge(payload)
    pending = list(payload.get("pending_request_ids") or [])
    paid = f"the mech was paid ({charge['payment']} base units)"
    if pending:
        return CompletionError(
            PAID_STATUS,
            CHARGED,
            "mech-answer-pending",
            f"{paid} and did not deliver within {timeout:g}s; {DO_NOT_RESEND}: "
            f"the answer may still arrive (the mech_result tool reads {pending[0]})",
            extra={**charge, "pending_request_ids": pending},
        )
    return CompletionError(
        PAID_STATUS,
        CHARGED,
        "mech-answer-unusable",
        f"{paid} but its delivery holds no completion; {DO_NOT_RESEND}",
        extra=charge,
    )


# the mech ledger's refusals of an Idempotency-Key: each sent nothing
KEY_REFUSALS: dict[type[MechError], tuple[int, str, str]] = {
    MechRequestInFlight: (
        409,
        "request-in-flight",
        "another request under this Idempotency-Key is still running; this one "
        "sent nothing",
    ),
    MechRequestIdReused: (
        400,
        "idempotency-key-reused",
        "this Idempotency-Key was already used for a different request; this "
        "one sent nothing: use a new key",
    ),
}


def _failed(error: Exception) -> CompletionError:
    """Map a failure of the mech flow to its answer: whether anything was paid.

    Only a refusal proves nothing was paid (as the Pearl chat reads it);
    anything else may have spent, so it answers a status no client retries.
    """
    for refused, (status, code, words) in KEY_REFUSALS.items():
        if isinstance(error, refused):
            return CompletionError(status, NOT_CHARGED, code, words)
    if isinstance(error, MechTopUpShortfall):
        return CompletionError(
            UNFUNDED_STATUS, NOT_CHARGED, "insufficient-funds", str(error)
        )
    # a lost answer or deposit may have paid, whatever refused afterwards
    unknown = isinstance(error, (MechAnswerUnknown, MechDepositUnknown))
    if not unknown and any(
        isinstance(link, TopUpBudgetSpent) for link in cause_chain(error)
    ):
        return CompletionError(403, NOT_CHARGED, "token-mech-session-cap", str(error))
    if isinstance(error, (MechNotSent, MechRefused)):
        code = "mech-refused" if isinstance(error, MechRefused) else "mech-not-sent"
        return CompletionError(NOT_SENT_STATUS, NOT_CHARGED, code, str(error))
    if isinstance(error, (MechError, SignerError)):
        extra = {}
        if isinstance(error, MechAnswerUnknown):
            extra["pending_request_ids"] = list(error.pending_request_ids)
        return CompletionError(
            PAID_STATUS,
            POSSIBLY_CHARGED,
            "mech-outcome-unknown",
            f"{error}; it may have been paid for: {DO_NOT_RESEND}",
            extra=extra,
        )
    logger.error("chat completion failed: %s", logged_cause(error))
    return CompletionError(
        PAID_STATUS,
        POSSIBLY_CHARGED,
        "connect-failed",
        f"{UNWORDED_FAILURE}; it may have been paid for: {DO_NOT_RESEND}",
    )


def _message_problem(message: t.Mapping[str, t.Any]) -> str | None:
    """Return what the chat tool could not serve in one message, if anything.

    Every message is checked, whatever the others hold: the chat tool
    charges for a message it refuses.
    """
    role = message.get("role")
    if not isinstance(role, str) or role not in CHAT_ROLES:
        return f"role must be one of {', '.join(CHAT_ROLES)}"
    if any(message.get(name) for name in TOOL_CALL_KEYS):
        return "tool calls are not supported: the chat mech answers text only"
    content = message.get("content")
    if content is None or isinstance(content, str):
        return None
    if isinstance(content, list) and all(
        isinstance(part, dict)
        and part.get("type") == "text"
        and isinstance(part.get("text"), str)
        for part in content
    ):
        return None
    return "content must be a string or a list of text parts"


def _checked(request: Request, body: CompletionRequest) -> tuple[ChatModel, str]:
    """Return the model and the prompt, or refuse (audited) before anything is paid."""
    unsupported = _unsupported(body)
    if unsupported is not None:
        raise _refuse(request, unsupported)
    models: ChatModels = request.app.state.chat_models
    model = models.resolve(body.model)
    if model is None:
        served = ", ".join(models.models) or "none on this instance"
        raise _refuse(
            request,
            CompletionError(
                404,
                INVALID_REQUEST,
                "model_not_found",
                f"model {body.model[:80]!r} is not served here (served: {served})",
                param="model",
            ),
        )
    for index, message in enumerate(body.messages):
        problem = _message_problem(message)
        if problem is not None:
            raise _refuse(
                request,
                _invalid(
                    "invalid-message", f"messages[{index}]: {problem}", "messages"
                ),
            )
    prompt = json.dumps(body.messages)
    size = len(prompt.encode())
    if size > CHAT_PROMPT_MAX_BYTES:
        raise _refuse(
            request,
            CompletionError(
                400,
                INVALID_REQUEST,
                "context_length_exceeded",
                f"the messages are {size} bytes as JSON, over the chat mech's "
                f"{CHAT_PROMPT_MAX_BYTES}-byte limit: not sent, nothing paid",
                param="messages",
            ),
        )
    return model, prompt


def _answer(  # pylint: disable=too-many-arguments
    model: ChatModel,
    request_id: str,
    payload: t.Mapping[str, t.Any],
    text: str,
    counts: t.Mapping[str, int],
) -> dict:
    """Return the OpenAI chat completion for one delivered answer."""
    answer: dict[str, t.Any] = {
        "id": f"chatcmpl-{request_id}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model.id,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": text},
                "finish_reason": "stop",
            }
        ],
        # Connect's own: which mech answered and what it was paid
        "connect": {
            "chain": model.chain,
            "mech": payload.get("mech") or model.mech,
            **_charge(payload),
        },
    }
    usage = _usage(counts)
    if usage is not None:
        answer["usage"] = usage
    return answer


async def _read_body(request: Request) -> CompletionRequest:
    """Read and validate the request's JSON body."""
    try:
        raw = await request.json()
    except ValueError as e:
        raise _invalid("invalid-body", "the body is not JSON") from e
    return _parsed(raw)


@router.post("/v1/chat/completions")
async def chat_completions(request: Request) -> dict:
    """Answer one OpenAI chat completion through the chat mech."""
    body = await _read_body(request)
    key = _idempotency_key(request)
    model, prompt = _checked(request, body)
    ask = _Ask(
        token=request_token(request),
        key=key,
        model=model,
        prompt=prompt,
        max_payment=_max_payment(request, model),
        timeout=min(body.timeout, MAX_COMPLETION_TIMEOUT),
        request_id=key or uuid.uuid4().hex,
    )
    runner: CompletionRunner = request.app.state.completions
    merged = merge_key(ask.token, key, model.id, prompt)
    claimed = runner.claim(merged)
    if claimed is None:
        raise _refuse(request, _busy())
    future, first = claimed
    if first:  # an identical request still running is answered by that one
        _begin(request, ask, merged, future)
    try:
        # shielded: a client that hangs up leaves the answer to the next waiter
        payload = await asyncio.shield(asyncio.wrap_future(future))
    except CompletionError:
        raise
    except Exception as e:  # pylint: disable=broad-exception-caught
        raise _failed(e) from e
    read = _completion(payload)
    if read is None:
        raise _unanswered(payload, ask.timeout)
    return _answer(model, ask.request_id, payload, *read)


class _Ask(t.NamedTuple):
    """One completion request, as checked: what is paid for and by whom."""

    token: str | None
    key: str | None
    model: ChatModel
    prompt: str
    max_payment: int | None
    timeout: float
    request_id: str


def _busy() -> CompletionError:
    """Return the refusal of a request past every completion slot."""
    return CompletionError(
        BUSY_STATUS,
        NOT_CHARGED,
        "completions-busy",
        f"{MAX_CONCURRENT_COMPLETIONS} completions are already waiting on a "
        "mech; nothing was sent: retry once one has answered",
    )


def _begin(request: Request, ask: _Ask, merged: str, future: Future) -> None:
    """Authorize a claimed request and start it, or settle it with the refusal."""
    state = request.app.state
    runner: CompletionRunner = state.completions
    # the mech_request tool's grant: scope, per-request cap, session budget;
    # a key that already bought its answer replays it, so it is held to the
    # scope alone and draws nothing
    replay = ask.key is not None and state.mech.has_answer(ask.key)
    try:
        state.grants.authorize(
            ask.token,
            "mech_request",
            {"max_payment": 0 if replay else ask.max_payment},
            draw=not replay,
        )
    except GrantRefused as e:
        refused_route(request, state.activity, e)  # audited as the routes audit
        runner.abandon(merged, future, _grant_refused(e))
        return
    send: t.Callable[[], dict] = functools.partial(
        state.mech.request,
        ask.prompt,
        CHAT_TOOL,
        chain=ask.model.chain,
        priority_mech=ask.model.mech,
        timeout=ask.timeout,
        max_payment=ask.max_payment,
        request_id=ask.request_id,
        top_up_budget=mech_top_up_budget(state.grants, ask.token),
    )
    replays = state.mcp.replays
    if replays is not None and ask.key is not None:
        send = functools.partial(replays.run, REPLAY_PREFIX + ask.key, send)
    runner.start(merged, future, send)


@router.get("/v1/models")
def list_models(request: Request) -> dict:
    """List the models this endpoint serves; any valid token may read it."""
    models: ChatModels = request.app.state.chat_models
    return {
        "object": "list",
        "data": [
            {"id": model_id, "object": "model", "created": 0, "owned_by": OWNED_BY}
            for model_id in models.models
        ],
    }
