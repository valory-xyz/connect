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

"""A preflight's answer, shared by the MCP tool and the HTTP route."""

from connect.activity import ActivityLog
from connect.payloads import PayloadGate, SafeCall
from connect.server.auth import GrantRefused, GrantStore
from connect.signer import Signer


def preflight(  # pylint: disable=too-many-arguments
    signer: Signer,
    grants: GrantStore,
    activity: ActivityLog,
    payloads: PayloadGate,
    token: str | None,
    *,
    chain: str,
    target: str,
    value: int,
    data: str,
) -> dict:
    """Answer whether the token and the guardrail permit the safe's call.

    The token's cap is checked first, as the send would be, without drawing
    on its budget (a call with no token never reached an authorizing
    surface, which checks every real call); then the guardrail alone, with
    no intent gate. A permitted call is answered with its `payload_id` while
    the `payload_ids` switch is on.
    """
    if token is not None:
        try:
            grants.authorize(
                token,
                "safe_transaction",
                {"chain": chain, "value": value, "intent": None},
                draw=False,
            )
        except GrantRefused as e:  # audited as the gate's own dry runs are
            activity.record(
                "checked",
                chain=chain,
                allowed=False,
                reason=e.message,
                probed_target=target,
                probed_value=str(value),
                via_safe=True,
            )
            return {"permitted": False, "rule": e.message}
    reason, _ = signer.check(
        chain, target, value=value, data=data, via_safe=True, run_intent_gate=False
    )
    if reason is not None:
        return {"permitted": False, "rule": reason}
    payload_id = payloads.issue(token, SafeCall.of(chain, target, value, data))
    if payload_id is None:
        return {"permitted": True}
    return {"permitted": True, "payload_id": payload_id}
