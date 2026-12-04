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

"""Refuse unknown parameters in an HTTP request body, by name.

A field a route does not take would otherwise be dropped without a word: a
skill that sent `to` to `/safe-transaction` would have its recipient ignored
and the call made with the default. The body is refused instead, naming the
fields the route takes. The MCP tools ignore an argument they do not read,
as OnchainBench's reference does (README, "Bench parity").
"""

import difflib
import typing as t

from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic.fields import FieldInfo
from pydantic_core import PydanticCustomError

from connect.activity import ActivityLog
from connect.texts import bounded, cut

MAX_ACTION_ID_CHARS = 200
# one limit on every surface, so /feed-event never refuses an id a send took
ActionId = t.Annotated[str, Field(min_length=1, max_length=MAX_ACTION_ID_CHARS)]

# Names a session plausibly reaches for, and the parameter it meant: the safe
# path's call target is `target`, not the EOA path's `to`, and vice versa.
HINTS: dict[str, dict[str, str]] = {
    "target": {"to": "target", "address": "target"},
    "to": {"target": "to", "address": "to"},
}


def unknown_parameters_message(
    given: t.Iterable[str],
    expected: t.Collection[str],
    published: t.Collection[str] | None = None,
) -> str | None:
    """Name the unknown parameters and those `published` (else `expected`), or None."""
    unknown = sorted(set(given) - set(expected))
    if not unknown:
        return None
    named = set(expected if published is None else published)

    def show(name: str) -> str:
        name = cut(name)
        hint = next(
            (
                aliases[name]
                for wanted, aliases in HINTS.items()
                if wanted in named and name in aliases
            ),
            None,
        )
        if hint is None:
            close = difflib.get_close_matches(name, list(named), n=1)
            hint = close[0] if close else None
        return f"'{name}' (did you mean '{hint}'?)" if hint else f"'{name}'"

    return (
        f"unknown parameter {bounded(unknown, ', ', show)}; this call takes "
        f"{', '.join(sorted(named))}"
    )


UNKNOWN_PARAMETER_RULE = "unknown-parameter"


def argument_names(model: type[BaseModel]) -> dict[str, FieldInfo]:
    """Map each argument `model` takes, by the name a caller sends, to its field."""
    return {field.alias or name: field for name, field in model.model_fields.items()}


class StrictBody(BaseModel):
    """Base for HTTP request bodies: unknown fields are refused, by name."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _refuse_unknown(cls, data: t.Any) -> t.Any:
        if isinstance(data, dict):
            message = unknown_parameters_message(data, argument_names(cls))
            if message is not None:
                # typed, so the HTTP audit finds its own refusals by type, not text
                raise PydanticCustomError(
                    UNKNOWN_PARAMETER_RULE, "{message}", {"message": message}
                )
        return data


def unknown_parameter_errors(
    errors: t.Iterable[t.Mapping[str, t.Any]],
) -> list[t.Mapping[str, t.Any]]:
    """Return the validation errors that are unknown-parameter refusals."""
    return [e for e in errors if e.get("type") == UNKNOWN_PARAMETER_RULE]


def audit_unknown_parameters(
    activity: ActivityLog, path: str, errors: t.Iterable[t.Mapping[str, t.Any]]
) -> None:
    """Record an HTTP body's unknown-parameter refusal in the activity log."""
    for error in unknown_parameter_errors(errors):
        activity.record(
            "refusal",
            rule=UNKNOWN_PARAMETER_RULE,
            path=path,
            reason=str(error.get("msg", "")),
        )
