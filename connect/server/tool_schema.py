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


"""The tool listing an agent reads: each argument presented as the reference does."""

import copy
import typing as t

# published as integers, as the reference types them
INTEGER_PARAMETERS: t.Mapping[str, frozenset[str]] = {
    "mech_request": frozenset({"timeout"}),
}
# taken but never published, so the listing stays the reference's (README, "Timing logs")
UNPUBLISHED_PARAMETERS: t.Mapping[str, frozenset[str]] = {
    "mech_request": frozenset({"session_id"}),
    # Connect's own (connect/payloads.py); the skill documents it (README, "Payload ids")
    "safe_transaction": frozenset({"payload_id"}),
}


def required(parameters: t.Mapping[str, t.Any]) -> list[str]:
    """Return the arguments a tool publishes as required, from FastMCP's rendering."""
    return list(parameters.get("required", []))


def published(tool: str, parameters: t.Mapping[str, t.Any]) -> dict:
    """Return the input schema `tool` publishes, `parameters` unchanged."""
    hidden = UNPUBLISHED_PARAMETERS.get(tool, frozenset())
    return {
        "type": "object",
        "properties": {
            name: _argument(tool, name, schema)
            for name, schema in parameters.get("properties", {}).items()
            if name not in hidden
        },
        "required": required(parameters),
    }


def _argument(tool: str, name: str, schema: t.Mapping[str, t.Any]) -> dict:
    """Return one argument as published: its bare type, with no title or default."""
    if name in INTEGER_PARAMETERS.get(tool, frozenset()):
        return {"type": "integer"}
    if name == "intent":  # the reference publishes a bare object
        return {"type": "object"}
    present = _non_null(schema)
    out = {
        k: copy.deepcopy(v) for k, v in present.items() if k not in ("title", "default")
    }
    if "description" in schema:  # pydantic keeps a field's description on the union
        out["description"] = schema["description"]
    return out


def _non_null(schema: t.Mapping[str, t.Any]) -> t.Mapping[str, t.Any]:
    """Return the one non-null member of an optional argument's union, else itself."""
    members = [m for m in schema.get("anyOf", []) if m.get("type") != "null"]
    return members[0] if len(members) == 1 else schema
