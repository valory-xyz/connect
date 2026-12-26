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
from collections import OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from connect.config import AppConfig
from connect.idempotency import COMPLETION_ID_PREFIX
from connect.mech_stamp import request_stamp
from connect.mech_types import (
    CHAT_TOOL,
    MechAnswerUnknown,
    MechDeliveryFailed,
    MechDepositUnknown,
    MechError,
    MechNotSent,
    MechNotSentFinal,
    MechRefused,
    MechRequestIdReused,
    MechRequestInFlight,
    MechSpendUncertain,
    MechTopUpShortfall,
    RULE_CHAT_SIZE,
    chat_prompt_problem,
)
from connect.server.auth import (
    GrantRefused,
    GrantStore,
    mech_top_up_budget,
    refused_route,
    request_token,
    settle_mech_draw,
)
from connect.server.completion_reading import delivered, openai_usage, usd_cost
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
RETRY_HEADER = "x-should-retry"

# how long a completion waits for the mech's delivery: below the OpenAI SDKs'
# 600 s read timeout, so a stock client is still listening when Connect answers
MAX_COMPLETION_TIMEOUT = 540.0
# how long, and how many, settled answers stay to answer an identical request
SETTLED_GRACE_SECONDS = 60.0
MAX_SETTLED_ANSWERS = 256
# completions waiting on a mech at once, each on a thread of this endpoint's
# own pool, so a slow mech never holds the threads the MCP tools run on
MAX_CONCURRENT_COMPLETIONS = 4
# the message roles the chat tool serves: tool results and tool calls are not
CHAT_ROLES = ("system", "developer", "user", "assistant")
# what a refused tool call is named by, on an assistant message
TOOL_CALL_KEYS = ("tool_calls", "function_call")
# the namespace of every completion's mech request id: in the mech flow's own
# ledger for completions (`idempotency.MechLedgers`), apart from the MCP
# tools' ids, and in the test interface's one replay map
REPLAY_PREFIX = COMPLETION_ID_PREFIX
# the answers about a mech payment, each with `x-should-retry` (README)
PAYMENT_KINDS = (NOT_CHARGED, CHARGED, POSSIBLY_CHARGED)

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


def any_mech_models(chains: t.Iterable[tuple[str, str | None]]) -> ChatModels:
    """Return one model per (chain, chat mech); no mech: whichever serves chat."""
    models = {m.id: m for m in (ChatModel(c, mech, None) for c, mech in chains)}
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
        retry: bool = False,
    ) -> None:
        """Initialize; `retry`: a resend under the same key is safe and may succeed."""
        super().__init__(status, kind, code, message, param, extra, retry)
        self.status = status
        self.kind = kind
        self.code = code
        self.message = message
        self.param = param
        self.extra = dict(extra or {})
        self.retry = retry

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
    headers = None
    if error.kind in PAYMENT_KINDS:
        headers = {RETRY_HEADER: "true" if error.retry else "false"}
    return JSONResponse(error.body(), status_code=error.status, headers=headers)


class CompletionRunner:
    """The completions waiting on a mech: bounded, and one per identical request.

    Each runs on a thread of this runner's own pool, at most `workers` at
    once. A request identical to one still running (same token, key, model
    and messages) waits for that one's answer instead of paying again: a
    stock OpenAI client that gives up and resends gets the first answer. So
    does one that arrives within `grace` seconds of the answer (the last
    `keep` of them), as a resend racing its own timeout does; a later
    identical request is a new question. An outcome that sent nothing is
    not kept: asking again may succeed.
    """

    def __init__(
        self,
        workers: int = MAX_CONCURRENT_COMPLETIONS,
        *,
        grace: float = SETTLED_GRACE_SECONDS,
        keep: int = MAX_SETTLED_ANSWERS,
        clock: t.Callable[[], float] = time.monotonic,
    ) -> None:
        """Initialize with `workers` slots and a pool of as many threads."""
        self._pool = ThreadPoolExecutor(workers, thread_name_prefix="completion")
        self._slots = threading.BoundedSemaphore(workers)
        self._lock = threading.Lock()
        self._running: dict[str, Future] = {}
        self._grace, self._keep, self._clock = grace, keep, clock
        # settled answers by key, oldest first, with when each settled
        self._settled: OrderedDict[str, tuple[float, Future]] = OrderedDict()

    def claim(self, key: str) -> tuple[Future, bool] | None:
        """Return `key`'s answer to come and whether the caller must start it.

        None when every slot is taken; the caller then sends nothing.
        """
        with self._lock:
            horizon = self._clock() - self._grace
            while self._settled and next(iter(self._settled.values()))[0] < horizon:
                self._settled.popitem(last=False)
            running = self._running.get(key)
            if running is None and key in self._settled:
                running = self._settled[key][1]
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

    def abandon(self, key: str, future: Future, error: BaseException) -> None:
        """Settle a claimed `key` that will not run, with `error` for every waiter."""
        self._settle(key, future, kept=False)
        future.set_exception(error)

    def _run(self, key: str, future: Future, work: t.Callable[[], dict]) -> None:
        try:
            answer = work()
        except Exception as e:  # pylint: disable=broad-exception-caught
            self._settle(key, future, kept=not _sent_nothing(e))
            future.set_exception(e)
            return
        except BaseException as e:
            # the worker itself stopped (an exit, say): may have paid, so kept,
            # and its waiters get an exception they can answer, not this one
            self._settle(key, future, kept=True)
            stopped = RuntimeError(f"the completion's worker stopped: {e!r}")
            stopped.__cause__ = e
            future.set_exception(stopped)
            raise
        self._settle(key, future, kept=True)
        future.set_result(answer)

    def _settle(self, key: str, future: Future, *, kept: bool) -> None:
        """Free `key`'s slot; keep its answer for the grace period if `kept`."""
        with self._lock:
            del self._running[key]
            if kept:
                self._settled[key] = (self._clock(), future)
                self._settled.move_to_end(key)
                while len(self._settled) > self._keep:
                    self._settled.popitem(last=False)
        self._slots.release()

    def close(self) -> None:
        """Stop the pool's threads once their work is done; queue nothing more."""
        self._pool.shutdown(wait=False)


def _sent_nothing(error: Exception) -> bool:
    """Whether `error` answers a request that sent nothing (`connect_not_charged`)."""
    if not isinstance(error, CompletionError):
        return False
    return error.kind == NOT_CHARGED


def merge_key(token: str | None, key: str | None, model: str, prompt: str) -> str:
    """Return what makes two requests one: token, Idempotency-Key, model, messages."""
    parts = json.dumps([token, key, model, prompt])
    return hashlib.sha256(parts.encode()).hexdigest()


def ledger_id(token: str | None, key: str) -> str:
    """Return the mech request id an Idempotency-Key buys under, for `token`.

    Scoped to the token, so another token's key never replays an answer this
    one paid for, and namespaced apart from the MCP tools' request ids.
    """
    holder = hashlib.sha256((token or "").encode()).hexdigest()[:16]
    return f"{REPLAY_PREFIX}{holder}:{key}"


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
    stream_options: dict[str, t.Any] | None = None
    n: int | None = None
    tools: list | None = None
    tool_choice: t.Any = None
    functions: list | None = None
    function_call: t.Any = None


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


def _unanswered(
    payload: t.Mapping[str, t.Any], timeout: float, connect: t.Mapping[str, t.Any]
) -> CompletionError:
    """Return the error for a paid request that brought no completion."""
    charge = {**_charge(payload), "connect": dict(connect)}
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
    failed = payload.get("failed_runs")  # `mech_types.delivery_failure`'s case
    return CompletionError(
        PAID_STATUS,
        CHARGED,
        "mech-answer-unusable",
        f"{paid} but its delivery holds no completion; {DO_NOT_RESEND}",
        extra={**charge, **({"failed_runs": dict(failed)} if failed else {})},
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


def _failed(
    error: Exception, ids: t.Mapping[str, str | None], used: t.Mapping[str, str]
) -> CompletionError:
    """Map a failure of the mech flow to its answer, naming the request's ids."""
    if isinstance(error, MechDeliveryFailed):
        return _unanswered(error.payload, MAX_COMPLETION_TIMEOUT, {**ids, **used})
    failure = _classified(error, ids)
    paid = failure.kind != NOT_CHARGED
    failure.extra["connect"] = {**ids, **(used if paid else {})}
    return failure


def _classified(error: Exception, ids: t.Mapping[str, str | None]) -> CompletionError:
    """Map a failure of the mech flow to its answer: whether anything was paid.

    Only a refusal proves nothing was paid (as the Pearl chat reads it);
    anything else may have spent, so it answers a status no client retries.
    """
    for refused, (status, code, words) in KEY_REFUSALS.items():
        if isinstance(error, refused):
            # in flight clears once it settles; a reused key never does
            retry = refused is MechRequestInFlight
            return CompletionError(status, NOT_CHARGED, code, words, retry=retry)
    if isinstance(error, MechTopUpShortfall):
        return CompletionError(
            UNFUNDED_STATUS, NOT_CHARGED, "insufficient-funds", str(error)
        )
    # a lost answer or deposit may have paid, whatever refused afterwards
    unknown = isinstance(error, (MechAnswerUnknown, MechDepositUnknown))
    spent = [link for link in cause_chain(error) if isinstance(link, TopUpBudgetSpent)]
    if spent and not unknown:
        # worded as the grant refusals are, its rule first
        rule = "rule 'token-mech-session-cap': "
        words = str(spent[0]).removeprefix(rule)
        return CompletionError(
            403, NOT_CHARGED, "token-mech-session-cap", f"{rule}{words}"
        )
    if isinstance(error, (MechNotSent, MechRefused)):
        # its own code for each: a client reading only the code still tells a
        # resendable refusal from one posted or final
        code = "mech-not-sent"
        if isinstance(error, MechRefused):
            code = "mech-refused"
        elif isinstance(error, MechNotSentFinal):
            code = "mech-not-sent-final"
        retry = code == "mech-not-sent"
        return CompletionError(
            NOT_SENT_STATUS, NOT_CHARGED, code, str(error), retry=retry
        )
    if isinstance(error, (MechError, SignerError)):
        extra = {}
        if isinstance(error, (MechAnswerUnknown, MechSpendUncertain)):
            extra["pending_request_ids"] = list(error.pending_request_ids)
        return CompletionError(
            PAID_STATUS,
            POSSIBLY_CHARGED,
            "mech-outcome-unknown",
            f"{error}; it may have been paid for: {DO_NOT_RESEND}",
            extra=extra,
        )
    logger.error(
        "chat completion failed (request_id %s, Idempotency-Key %s): %s",
        ids.get("request_id"),
        ids.get("idempotency_key"),
        logged_cause(error),
    )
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
    if not any(map(_asks, body.messages)):
        raise _refuse(
            request,
            _invalid(
                "invalid-message",
                "messages: at least one user message with text is required",
                "messages",
            ),
        )
    # as UTF-8, so the byte limit counts what is sent and the model reads
    # the characters rather than their escapes
    prompt = json.dumps(body.messages, ensure_ascii=False)
    try:
        prompt.encode()
    except UnicodeEncodeError as e:  # a lone surrogate, sent as an escape
        raise _refuse(
            request,
            _invalid(
                "invalid-body",
                "messages: the text is not valid Unicode (a lone surrogate)",
                "messages",
            ),
        ) from e
    # the mech flow's own check (`check_chat_prompt`), made here before the
    # budget is drawn, and answered as OpenAI words an over-long context
    refused = chat_prompt_problem(prompt, CHAT_TOOL)
    if refused is not None and refused[0] == RULE_CHAT_SIZE:
        raise _refuse(
            request,
            CompletionError(
                400,
                INVALID_REQUEST,
                "context_length_exceeded",
                f"{refused[1]}: not sent, nothing paid",
                param="messages",
            ),
        )
    return model, prompt


def _asks(message: t.Mapping[str, t.Any]) -> bool:
    """Whether `message` is a user message with text: something to answer."""
    if message.get("role") != "user":
        return False
    content = message.get("content")
    if isinstance(content, list):
        content = "".join(part["text"] for part in content)
    return isinstance(content, str) and bool(content.strip())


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
    answer["usage"] = openai_usage(counts, usd_cost(payload, model.chain))
    return answer


def _streamed(answer: t.Mapping[str, t.Any], include_usage: bool) -> Response:
    """Return a completion already in hand as OpenAI's server-sent event stream.

    One chunk with the whole content, one with `finish_reason` (and the
    `connect` block), the usage chunk when asked for, then `[DONE]`.
    """
    head = {
        "id": answer["id"],
        "object": "chat.completion.chunk",
        "created": answer["created"],
        "model": answer["model"],
    }
    # with include_usage, every chunk but the last carries a null usage
    tail = {"usage": None} if include_usage else {}
    content = answer["choices"][0]["message"]["content"]
    chunks: list[dict[str, t.Any]] = [
        {
            **head,
            "choices": [
                {
                    "index": 0,
                    "delta": {"role": "assistant", "content": content},
                    "finish_reason": None,
                }
            ],
            **tail,
        },
        {
            **head,
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            "connect": answer["connect"],
            **tail,
        },
    ]
    if include_usage:
        chunks.append({**head, "choices": [], "usage": answer.get("usage")})
    events = [f"data: {json.dumps(chunk)}\n\n" for chunk in chunks]
    events.append("data: [DONE]\n\n")
    return Response(
        "".join(events),
        media_type="text/event-stream",
        headers={"cache-control": "no-cache"},
    )


async def _read_body(request: Request) -> CompletionRequest:
    """Read and validate the request's JSON body."""
    try:
        raw = await request.json()
    except ValueError as e:
        raise _invalid("invalid-body", "the body is not JSON") from e
    return _parsed(raw)


@router.post("/v1/chat/completions", response_model=None)
async def chat_completions(request: Request) -> dict | Response:
    """Answer one OpenAI chat completion through the chat mech.

    With `stream`, the same request, answered as an event stream once the
    answer is in hand: every error before it is the same JSON answer.
    """
    body = await _read_body(request)
    key = _idempotency_key(request)
    model, prompt = _checked(request, body)
    ask = _ask_for(request, key, model, prompt)
    runner: CompletionRunner = request.app.state.completions
    merged = merge_key(ask.token, key, model.id, prompt)
    claimed = runner.claim(merged)
    if claimed is None:
        raise _refuse(request, _busy())
    future, first = claimed
    if first:  # an identical request running, or just answered, answers this one
        try:
            _begin(request, ask, merged, future)
        except BaseException as e:
            runner.abandon(merged, future, e)  # its slot, and its waiters
            raise
    try:
        # shielded: a client that hangs up leaves the answer to the next waiter
        payload = await asyncio.shield(asyncio.wrap_future(future))
    except CompletionError:
        raise
    except Exception as e:  # pylint: disable=broad-exception-caught
        raise _failed(e, ask.ids(), ask.used()) from e
    read = delivered(payload)
    if read is None:
        raise _unanswered(
            payload, MAX_COMPLETION_TIMEOUT, {**ask.ids(), **ask.used(payload)}
        )
    answer = _answer(model, ask.name, payload, *read)
    if not body.stream:
        return answer
    return _streamed(answer, bool((body.stream_options or {}).get("include_usage")))


class _Ask(t.NamedTuple):
    """One completion request, as checked: what is paid for and by whom."""

    token: str | None
    key: str | None
    model: ChatModel
    prompt: str
    max_payment: int | None
    # the answer's id: the Idempotency-Key, or a fresh one
    name: str
    # the mech request id: the key scoped to the token (`ledger_id`), or `name`
    request_id: str

    def ids(self) -> dict[str, str | None]:
        """Return the ids that tie this request to the mech's records."""
        return {"request_id": self.request_id, "idempotency_key": self.key}

    def used(self, payload: t.Mapping[str, t.Any] | None = None) -> dict:
        """Return the chain and mech a payment went to, the mech only if known.

        The answer's own `mech` first, then the model's pinned one (the mech
        flow pays only that one); a model that pins none leaves it unknown.
        """
        mech = (payload or {}).get("mech") or self.model.mech
        return {"chain": self.model.chain, **({"mech": mech} if mech else {})}


def _ask_for(request: Request, key: str | None, model: ChatModel, prompt: str) -> _Ask:
    """Return the checked request: who pays, the cap, and the ids it goes under."""
    token = request_token(request)
    name = key or uuid.uuid4().hex
    return _Ask(
        token=token,
        key=key,
        model=model,
        prompt=prompt,
        max_payment=_max_payment(request, model),
        name=name,
        request_id=f"{REPLAY_PREFIX}{name}" if key is None else ledger_id(token, key),
    )


def _busy() -> CompletionError:
    """Return the refusal of a request past every completion slot."""
    return CompletionError(
        BUSY_STATUS,
        NOT_CHARGED,
        "completions-busy",
        f"{MAX_CONCURRENT_COMPLETIONS} completions are already waiting on a "
        "mech; nothing was sent: retry once one has answered",
        retry=True,
    )


def _begin(request: Request, ask: _Ask, merged: str, future: Future) -> None:
    """Authorize a claimed request and start it, or settle it with the refusal."""
    state = request.app.state
    runner: CompletionRunner = state.completions
    # the mech_request tool's grant: scope, per-request cap, session budget;
    # a key this token already bought its answer under replays it, so it is
    # held to the scope alone and draws nothing; and should the answer not
    # be there by the time it asks, the ledger refuses to send (replay_only)
    replay = ask.key is not None and state.mech.has_answer(ask.request_id)
    drawn = 0 if replay else ask.max_payment
    try:
        state.grants.authorize(
            ask.token, "mech_request", {"max_payment": drawn}, draw=not replay
        )
    except GrantRefused as e:
        refused_route(request, state.activity, e)  # audited as the routes audit
        runner.abandon(merged, future, _grant_refused(e))
        return
    try:
        _start(state, ask, merged, future, drawn, replay)
    except BaseException:
        # nothing was sent (the pool refused it, at shutdown say): the
        # draw goes back, and the caller abandons the claim
        state.grants.refund_mech(ask.token, drawn)
        raise


def _start(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    state: t.Any,
    ask: _Ask,
    merged: str,
    future: Future,
    drawn: int | None,
    replay: bool,
) -> None:
    """Queue an authorized request on the runner's pool."""
    send: t.Callable[[], dict] = functools.partial(
        state.mech.request,
        ask.prompt,
        CHAT_TOOL,
        chain=ask.model.chain,
        priority_mech=ask.model.mech,
        timeout=MAX_COMPLETION_TIMEOUT,
        max_payment=ask.max_payment,
        request_id=ask.request_id,
        top_up_budget=mech_top_up_budget(state.grants, ask.token),
        replay_only=replay,
        # the pool's thread has no log context: the launch's id, by token
        session_id=state.mcp.sessions.of(ask.token),
    )
    replays = state.mcp.replays
    if replays is not None and ask.key is not None:
        # a key reused for another ask is refused, as the ledger refuses it
        stamp = request_stamp(
            ask.prompt,
            CHAT_TOOL,
            chain=ask.model.chain,
            priority_mech=ask.model.mech,
            legacy_on_chain=False,
            request_context=None,
        )
        reused = functools.partial(MechRequestIdReused, f"'{ask.key}' was reused")
        send = functools.partial(
            replays.run_stamped,
            ask.request_id,
            stamp,
            send,
            reused=reused,
            mark_replayed=True,
        )
    state.completions.start(
        merged,
        future,
        functools.partial(_settled, state.grants, ask, drawn, send),
    )


def _settled(
    grants: GrantStore,
    ask: _Ask,
    drawn: int | None,
    send: t.Callable[[], dict],
) -> dict:
    """Run `send`, and give back what it drew and did not spend (README)."""
    try:
        payload = send()
    except MechDeliveryFailed as e:
        settle_mech_draw(grants, ask.token, drawn, e.payload)
        raise _failed(e, ask.ids(), ask.used(e.payload)) from e
    except Exception as e:  # pylint: disable=broad-exception-caught
        error = _failed(e, ask.ids(), ask.used())
        if error.kind == NOT_CHARGED:
            grants.refund_mech(ask.token, drawn)
        raise error from e
    settle_mech_draw(grants, ask.token, drawn, payload)
    return payload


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
