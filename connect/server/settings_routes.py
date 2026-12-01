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

"""Operator-facing Settings endpoints.

Reads are open (the whitelist is not a secret). Writes go through one PATCH
speaking the canonical shape: changes to the `protected` object (mode,
whitelist) are authenticated with the keystore password — NOT the bearer
token: the agent session holds the token and must not be able to lift its own
restrictions, while only the human operator knows the password. The password
is verified by re-decrypting the keystore the server booted from. The
`harness` preference needs no password: it is under the settings file's MAC
(an edit to the file is caught), but this route, gated on a local origin like
every other here, may change it. The mech queue's hard cancel pays for one
on-chain request, so it takes the password the same way, and its status is
read by the operator's UI.
"""

import logging
import time
import typing as t

from fastapi import APIRouter, HTTPException, Request
from mech_client import MechPriceExceeded, NonceRefused, RULE_QUEUE_CLOSED
from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator

from connect.feed import TITLE_SETTING
from connect.keystore import KeystoreError, load_account
from connect.mech_queue import HardCancelFailed, HardCancelRefused
from connect.server.strict import StrictBody
from connect.settings import HARNESS_LABELS, SettingsPersistError
from connect.signer import SignerError

logger = logging.getLogger("agent")

router = APIRouter()

WRONG_PASSWORD_DELAY_SECONDS = 1.0
HARD_CANCEL_FAILED = (
    "the hard cancel's on-chain request failed (the cause is in Connect's log); "
    "check the safe before trying again"
)
WHITELIST_FROZEN = "whitelist editing via the API is not supported yet"


class ProtectedPatch(BaseModel):
    """Partial update of the integrity-checked settings."""

    model_config = ConfigDict(extra="forbid")

    mode: str | None = None
    whitelist: dict[str, list[str]] | None = None

    @field_validator("whitelist")
    @classmethod
    def _whitelist_is_frozen(cls, value: object) -> object:
        """Refuse whitelist writes: the semantics are not specced yet.

        A patch replaces the whitelist wholesale, so a single-chain edit would
        silently drop the other chains — including their default marketplace
        entries — and the only validation available here is the address format:
        no chain check, no proof the address is even a contract. Until that is
        designed, an attempt is a loud 422 rather than a quiet misfire. The
        field stays declared (rather than left to extra="forbid") so a caller
        gets that answer instead of "extra inputs are not permitted"; the store
        still accepts whitelists internally, from defaults().
        """
        if value is not None:
            raise ValueError(WHITELIST_FROZEN)
        return value  # an explicit null is the merge-patch "keep", not an edit


class SettingsPatch(BaseModel):
    """JSON merge-patch over the canonical settings shape."""

    model_config = ConfigDict(extra="forbid")

    password: str | None = None  # required iff `protected` is present
    protected: ProtectedPatch | None = None
    harness: str | None = None
    # whole minutes >= 0; a bool, a float or a string is refused (422)
    minutes_per_run: StrictInt | None = Field(default=None, ge=0)


SETTING_CODING_TOOL = "Coding tool"
SETTING_MINUTES_PER_RUN = "Minutes per run"


def minutes_label(minutes: int) -> str:
    """Return minutes as the user reads them, e.g. "15 minutes"."""
    return f"{minutes} minute" if minutes == 1 else f"{minutes} minutes"


def _setting_card(state: t.Any, setting: str, value: str) -> None:
    state.feed.event(
        TITLE_SETTING,
        [
            {"label": "Setting", "value": setting},
            {"label": "New value", "value": value},
        ],
    )


def change_minutes_per_run(state: t.Any, minutes: int) -> int:
    """Set minutes per run from Pearl; return the value it replaced.

    The one change both PATCH /settings and the Pearl chat make: it applies
    at once and, when it is a change, writes a "Changed a setting" card.
    """
    previous = state.activity.set_minutes_per_run(minutes)
    if minutes != previous:
        _setting_card(state, SETTING_MINUTES_PER_RUN, minutes_label(minutes))
        logger.info("minutes per run updated: %d", minutes)
    return previous


def _settings_view(state: t.Any) -> dict:
    """Return the enforced settings, which harnesses this instance can use, and minutes per run."""
    store = state.settings_store
    return {
        **store.load().to_dict(),
        "harnesses": store.harnesses(),
        "minutes_per_run": state.activity.minutes_per_run,
    }


@router.get("/settings")
def get_settings(request: Request) -> dict:
    """Return the enforced settings (post-verification)."""
    return _settings_view(request.app.state)


def _reject_password(request: Request) -> HTTPException:
    """Audit + brake a failed password attempt, returning the 401 to raise."""
    state = request.app.state
    state.activity.record("auth_failed", path=request.url.path, reason="bad password")
    state.auth_limiter.record_failure()
    time.sleep(WRONG_PASSWORD_DELAY_SECONDS)  # throttle guessing
    return HTTPException(status_code=401, detail="invalid password")


def require_password(request: Request, password: str | None, purpose: str) -> None:
    """Prove the operator knows the keystore password, or raise.

    The one check every operator-only write makes: the rate limit first, a
    missing password audited without a guess counted, then the keystore the
    server booted from re-decrypted. A bearer token proves nothing here: the
    agent session holds one.
    """
    state = request.app.state
    if state.auth_limiter.blocked():
        raise HTTPException(
            status_code=429,
            detail="too many failed authentication attempts; retry later",
        )
    if not password:
        # no guess was made — an omitted password, or the empty string a
        # blank form field submits: audit the attempt, but don't burn a
        # decrypt, a delay or a brake count on it. Counting these would let
        # anyone 429-lock every authenticated surface for free.
        state.activity.record(
            "auth_failed", path=request.url.path, reason="missing password"
        )
        raise HTTPException(
            status_code=401,
            detail=f"the keystore password is required for {purpose}",
        )
    try:
        account = load_account(password)
    except KeystoreError as e:
        raise _reject_password(request) from e
    if account.address != state.signer.address:
        # a different keystore at the path than the one we booted from
        raise _reject_password(request)


@router.patch("/settings")
def patch_settings(body: SettingsPatch, request: Request) -> dict:
    """Merge-patch the settings; the password gates the `protected` object.

    Omitted fields keep their current value. Changing `protected`
    (mode/whitelist) proves knowledge of the keystore password first; the
    `harness` preference needs no password — the file's MAC guards it
    against edits on disk, and this route stays open to a local origin: the
    worst a change can do is open the workspace in another harness (ocb_cli
    included, which installs OCB on first use). `minutes_per_run` needs none
    either: it is the run window the user sets in Pearl (README, "Run
    window"). Origin locality applies to everything via the router dependency.
    """
    state = request.app.state
    if body.protected is None and body.harness is None and body.minutes_per_run is None:
        raise HTTPException(status_code=400, detail="nothing to update")

    if body.protected is not None:
        require_password(request, body.password, "protected settings")
    if body.protected is not None or body.harness is not None:
        _patch_store(state, body)
    # after the stored settings, so a refused harness changes no minutes either
    if body.minutes_per_run is not None:
        change_minutes_per_run(state, body.minutes_per_run)
    return _settings_view(state)


def _patch_store(state: t.Any, body: SettingsPatch) -> None:
    """Patch the settings file's fields; audit and card what moved."""
    try:
        # the store's patch holds one lock across read-merge-write, so two
        # concurrent PATCHes (the UI's two forms) cannot lose an update. The
        # None-means-keep rule lives there alone: dumping the body as-is keeps
        # HTTP callers and direct store callers on one merge semantics.
        previous, settings = state.settings_store.patch(
            body.model_dump(exclude={"password", "minutes_per_run"})
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except SettingsPersistError as e:
        raise HTTPException(
            status_code=503, detail="settings could not be persisted"
        ) from e
    # audit what moved, not what was submitted: a patch restating the stored
    # values is a no-op, and an audit trail claiming guardrail changes that
    # never happened is worse than no entry at all
    if settings.protected != previous.protected:
        state.activity.record("settings_changed", mode=settings.protected.mode)
        logger.info("settings updated: mode=%s", settings.protected.mode)
    if settings.harness != previous.harness:
        state.activity.record("harness_changed", harness=settings.harness)
        _setting_card(state, SETTING_CODING_TOOL, HARNESS_LABELS[settings.harness])
        logger.info("harness updated: %s", settings.harness)
    if body.harness is not None:
        # installed on selection, so the next session need not wait for it
        state.workspace.prepare(body.harness)


class HardCancelRequest(StrictBody):
    """The operator's confirmation of one hard cancel on a chain."""

    chain: str
    password: str | None = None


@router.get("/mech-queue")
def mech_queue(request: Request) -> dict:
    """Report each safe's mech queue per chain: stalled, since when, cancellable."""
    return request.app.state.mech.queue.status()


@router.post("/mech-queue/hard-cancel")
def hard_cancel(body: HardCancelRequest, request: Request) -> dict:
    """Run the operator's hard cancel (README, "One payer per safe").

    Operator-only: the password, never a bearer token, authorizes it, since
    it pays a mech from the safe.
    """
    require_password(request, body.password, "a hard cancel")
    state = request.app.state

    def refuse(status: int, rule: str, detail: str) -> HTTPException:
        state.activity.record(
            "refusal", rule=rule, path=request.url.path, reason=detail
        )
        return HTTPException(status_code=status, detail=f"rule '{rule}': {detail}")

    try:
        state.config.chain(body.chain)
    except ValueError as e:  # Connect's own words: an unknown chain
        raise refuse(400, "unknown-chain", str(e)) from e
    try:
        return state.mech.hard_cancel(body.chain)
    except NonceRefused as e:  # closed: Connect is shutting down, not a conflict
        raise refuse(503 if e.rule == RULE_QUEUE_CLOSED else 409, e.rule, str(e)) from e
    except HardCancelRefused as e:
        raise refuse(400, e.rule, str(e)) from e
    except MechPriceExceeded as e:  # mech-client's own cap, before anything paid
        raise refuse(400, "over-max-payment", str(e)) from e
    except SignerError as e:  # the guard refused the request: its words
        raise refuse(400, "guardrail", str(e)) from e
    except HardCancelFailed as e:  # audited with its nonce and mech
        raise HTTPException(status_code=502, detail=HARD_CANCEL_FAILED) from e
    except Exception as e:  # a library's or an RPC's: its text stays in the log
        logger.exception("the hard cancel on %s failed", body.chain)
        state.activity.record(
            "mech_hard_cancel_failed", chain=body.chain, error=type(e).__name__
        )
        raise HTTPException(status_code=502, detail=HARD_CANCEL_FAILED) from e
