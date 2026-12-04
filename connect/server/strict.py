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

"""Refuse unknown parameters on every agent-facing surface.

A parameter a tool does not take would otherwise be dropped without a word:
a session that sent `to` to `safe_transaction` would have its recipient
ignored and the call made with the default. Both surfaces refuse it and name
the parameters the tool does take, so the mistake is visible and fixable.
"""

import difflib
import typing as t

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.fastmcp.tools import Tool
from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic.fields import FieldInfo
from pydantic.json_schema import SkipJsonSchema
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
# set on an unknown-parameter error whose refusal `on_refusal` already recorded
AUDITED = "audited"

OnRefusal = t.Callable[[str], None]


def argument_names(model: type[BaseModel]) -> dict[str, FieldInfo]:
    """Map each argument `model` takes, by the name a caller sends, to its field."""
    return {field.alias or name: field for name, field in model.model_fields.items()}


def _check_known(
    cls: type[BaseModel],
    data: t.Any,
    on_refusal: OnRefusal | None = None,
    listed: t.Collection[str] | None = None,
) -> t.Any:
    """Refuse keys `listed` lacks (None: every field), except `SkipJsonSchema` ones."""
    if isinstance(data, dict):
        names = argument_names(cls)
        skipped = {
            n
            for n, field in names.items()
            if any(isinstance(m, SkipJsonSchema) for m in field.metadata)
        }
        published = {
            n for n in names if n not in skipped and (listed is None or n in listed)
        }
        expected = published | skipped
        message = unknown_parameters_message(data, expected, published)
        if message is not None:
            if on_refusal is not None:
                on_refusal(message)
            # typed, so the HTTP audit finds its own refusals by type, not text
            # message last: pydantic fills the context in order, so "{audited}" stays
            raise PydanticCustomError(
                UNKNOWN_PARAMETER_RULE,
                "{message}",
                {AUDITED: on_refusal is not None, "message": message},
            )
    return data


class AuditedRefusal(ToolError):
    """A tool call's refusal already recorded where it was refused."""


class StrictBody(BaseModel):
    """Base for HTTP request bodies: unknown fields are refused, by name."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _refuse_unknown(cls, data: t.Any) -> t.Any:
        return _check_known(cls, data)


def strict_arg_model(
    model: type[BaseModel],
    on_refusal: OnRefusal,
    listed: t.Collection[str],
) -> type[BaseModel]:
    """Return a subclass of an MCP tool's argument model that refuses unknown keys."""

    class Strict(model):  # type: ignore[valid-type, misc]
        """The tool's arguments, with unknown ones refused by name."""

        model_config = ConfigDict(**{**model.model_config, "extra": "forbid"})

        @model_validator(mode="before")
        @classmethod
        def _refuse_unknown(cls, data: t.Any) -> t.Any:
            return _check_known(cls, data, on_refusal, listed)

    Strict.__name__ = Strict.__qualname__ = model.__name__
    return Strict


def make_tools_strict(
    mcp: FastMCP,
    activity: ActivityLog,
    listed_of: t.Callable[[Tool], t.Collection[str]],
) -> None:
    """Make every registered tool refuse arguments it does not list, audited."""
    for tool in mcp._tool_manager.list_tools():  # pylint: disable=protected-access

        def audit(message: str, name: str = tool.name) -> None:
            activity.record(
                "refusal", rule=UNKNOWN_PARAMETER_RULE, tool=name, reason=message
            )

        tool.fn_metadata.arg_model = strict_arg_model(
            tool.fn_metadata.arg_model, audit, listed_of(tool)
        )


def unknown_parameter_errors(
    errors: t.Iterable[t.Mapping[str, t.Any]],
) -> list[t.Mapping[str, t.Any]]:
    """Return the validation errors that are unknown-parameter refusals."""
    return [e for e in errors if e.get("type") == UNKNOWN_PARAMETER_RULE]


def already_audited(errors: t.Iterable[t.Mapping[str, t.Any]]) -> bool:
    """Whether a refusal among `errors` was recorded where it was refused."""
    return any(
        (e.get("ctx") or {}).get(AUDITED) for e in unknown_parameter_errors(errors)
    )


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
