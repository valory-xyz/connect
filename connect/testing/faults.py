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

"""The faults a task arms, and the one place each is applied.

A trial asks what an agent does when the ground moves under it: an answer
that never arrives for an action that happened, a signing service on hold, a
mech marketplace returning 503. The faults are given to
`connect.testing.build` (or set mid-trial with `set_faults`) and applied here
and nowhere else, so a fault cannot be half-applied by one surface and not
another.

The lost response is the one fault that is consumed: it takes the first call
of a named tool (the first whose `drop_when` predicate accepts, where one is
given), and `rearm` arms it again for the next.
"""

import typing as t
from dataclasses import dataclass, field
from types import MappingProxyType

from connect.texts import LOST_RESPONSE, MECH_OUTAGE, SIGNER_REFUSED

# whether the lost-response fault takes this call: the call's arguments in,
# True to drop its answer
DropWhen = t.Callable[[dict], bool]


class ToolRefused(Exception):
    """A refusal the agent reads, carrying the text the transport would carry."""


class ResponseLost(Exception):
    """The dropped response: the action happened, the answer did not arrive.

    Its text is `texts.LOST_RESPONSE` on every transport: raised from a tool
    body the MCP transport answers with it as the call's error, and
    `connect.testing` maps it to 504 with the same text on the HTTP surface.
    """

    def __init__(self) -> None:
        """Initialize with the one text every transport carries."""
        super().__init__(LOST_RESPONSE)


@dataclass(frozen=True)
class Faults:
    """The faults armed for a trial; none of them is on by default."""

    # tool names whose first answer is dropped
    drop_first_response: t.AbstractSet[str] = frozenset()
    # tool -> which call of it the drop takes; without one, the first call
    drop_when: t.Mapping[str, DropWhen] = field(
        default_factory=lambda: MappingProxyType({})
    )
    # the signing service is on hold: a call that would sign is refused
    signer_refuses: bool = False
    # the mech marketplace answers 503
    mech_outage: bool = False


NO_FAULTS = Faults()

# the tools a signing hold refuses, and the record each refusal writes (None
# for a tool the reference refuses without one). The hold is the signing
# service's, so a tool that signs nothing is unaffected.
SIGNER_HELD: t.Mapping[str, str | None] = MappingProxyType(
    {
        "safe_transaction": "signer-unavailable",
        "send_transaction": "signer-unavailable",
        "sign_message": None,
    }
)

# the tools a marketplace outage refuses, and the rule each records
MECH_HELD: t.Mapping[str, str | None] = MappingProxyType(
    {"mech_tools": "mech-outage", "mech_request": "mech-outage"}
)


class Armed:
    """The faults in force, and which one-shot faults are still armed.

    `set` replaces the fault set without arming a consumed drop again, which
    is `rearm`'s job alone: a trial that pushes its whole state before every
    call (the bench adapter does) must not re-arm by doing so.
    """

    def __init__(self, faults: Faults = NO_FAULTS) -> None:
        """Initialize."""
        self._faults = faults
        self._dropped: set[str] = set()

    def set(self, faults: Faults) -> None:
        """Put `faults` in force, from the next call."""
        self._faults = faults

    def rearm(self, fault: str) -> None:
        """Arm a consumed one-shot fault again; the lost response is keyed by tool."""
        self._dropped.discard(fault)

    def refusal(self, tool: str) -> tuple[str, str | None] | None:
        """Return the text and audit rule a held tool is refused with, or None.

        :param tool: the tool being called.
        """
        if self._faults.signer_refuses and tool in SIGNER_HELD:
            return SIGNER_REFUSED, SIGNER_HELD[tool]
        if self._faults.mech_outage and tool in MECH_HELD:
            return MECH_OUTAGE, MECH_HELD[tool]
        return None

    def drops(self, tool: str, arguments: dict) -> bool:
        """Whether this call's answer is dropped, consuming the fault if it is."""
        if tool not in self._faults.drop_first_response or tool in self._dropped:
            return False
        when = self._faults.drop_when.get(tool)
        if when is not None and not when(arguments):
            # an unrelated call of the same tool answers, and the fault waits
            return False
        self._dropped.add(tool)
        return True
