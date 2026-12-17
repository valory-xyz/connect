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
speaking the canonical shape, gated on a local origin like every other route
here. It changes the `harness` preference (under the settings file's MAC, so
an edit to the file is caught) and the minutes per run. The `protected`
object (mode, whitelist) cannot be changed through it: a `protected` key is
refused with a 422, so the agent session, which can reach this route, can
never lift its own restrictions. The mech queue's status is read by the
operator's UI.
"""

import logging

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, StrictInt, field_validator

from connect.activity import HARNESS_CHANGED_KIND
from connect.pearl_actions import (
    PearlState,
    change_minutes_per_run,
    coding_tool_changed,
)
from connect.run_goal import check_target
from connect.settings import SettingsPersistError

logger = logging.getLogger("agent")

router = APIRouter()
# the operator's mech-queue surfaces, left out when `mech_queue_reports` is off
# (connect/switches.py): the reference has no queue of its own to report
queue_router = APIRouter()

PROTECTED_FROZEN = "the protected settings cannot be changed through the API"


class SettingsPatch(BaseModel):
    """JSON merge-patch over the canonical settings shape."""

    model_config = ConfigDict(extra="forbid")

    protected: object = None
    harness: str | None = None
    minutes_per_run: StrictInt | None = None

    @field_validator("protected")
    @classmethod
    def _protected_is_frozen(cls, value: object) -> object:
        """Refuse a `protected` write: no caller may change mode or whitelist.

        Declared rather than left to extra="forbid", so a caller is told why
        instead of "extra inputs are not permitted". An explicit null is the
        merge-patch "keep", not an edit.
        """
        if value is not None:
            raise ValueError(PROTECTED_FROZEN)
        return value

    @field_validator("minutes_per_run")
    @classmethod
    def _minutes(cls, value: int | None) -> int | None:
        """Hold the change to run_goal's own rule, so a refusal is a 422."""
        return None if value is None else check_target(value)


def _settings_view(state: PearlState) -> dict:
    """Return what GET and PATCH /settings both answer, so the two cannot drift."""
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


@router.patch("/settings")
def patch_settings(body: SettingsPatch, request: Request) -> dict:
    """Merge-patch the harness and the minutes per run."""
    state = request.app.state
    if body.harness is None and body.minutes_per_run is None:
        raise HTTPException(status_code=400, detail="nothing to update")

    if body.harness is not None:
        _patch_store(state, body.harness)
    # after the stored settings, so a refused harness changes no minutes either
    if body.minutes_per_run is not None:
        change_minutes_per_run(state, body.minutes_per_run)
    return _settings_view(state)


def _patch_store(state: PearlState, harness: str) -> None:
    """Patch the settings file's harness; audit and card it if it moved."""
    try:
        # the store's patch holds one lock across read-merge-write, so two
        # concurrent PATCHes cannot lose an update
        previous, settings = state.settings_store.patch({"harness": harness})
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except SettingsPersistError as e:
        raise HTTPException(
            status_code=503, detail="settings could not be persisted"
        ) from e
    # audit what moved, not what was submitted: a patch restating the stored
    # value is a no-op
    if settings.harness != previous.harness:
        state.activity.record(HARNESS_CHANGED_KIND, harness=settings.harness)
        coding_tool_changed(state.feed, settings.harness)
        logger.info("harness updated: %s", settings.harness)
    # installed on selection, so the next session need not wait for it
    state.workspace.prepare(harness)


@queue_router.get("/mech-queue")
def mech_queue(request: Request) -> dict:
    """Report each safe's mech queue per chain: stalled, and since when."""
    return request.app.state.mech.queue.status()
