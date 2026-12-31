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


"""The switches between Connect's own behaviour and OnchainBench's."""

import typing as t
from dataclasses import dataclass

# what a send with no intent is held to (`intent.no_intent_hold`)
NoIntentPolicy = t.Literal["strict", "simulate-only"]
# where the asset diff comes from (`intent.simulate`): one `eth_simulateV1`
# and the logs it answers, or the call run on a fork and reverted, with its
# balances read either side and its own frames for `called`
DiffSource = t.Literal["logs", "trace"]


@dataclass(frozen=True)
class Switches:  # pylint: disable=too-many-instance-attributes
    """One position per switch; the defaults are the production positions.

    One field per switch is the whole of it, so the count grows with the
    switch list rather than with any behaviour of its own.
    """

    # `strict` holds a no-intent call to its implied intent; neither position uses it
    no_intent_policy: NoIntentPolicy = "simulate-only"
    # POST /sign-and-send, a signing route the reference does not serve
    rest_signing_routes: bool = True
    # the native top-up from the safe to the agent EOA at startup
    agent_topup_at_boot: bool = True
    # the guardrail rules the reference lacks: the marketplace floor, the
    # payment-token approve rule and the restricted-mode raw-digest refusal
    guardrail_extra_rules: bool = True
    # scoped bearer tokens: per-token scopes and caps, a call with no known
    # grant read as capped, and POST /tokens
    scoped_tokens: bool = True
    # the auth-failure lockout (429) and log limit, the framing headers and the
    # cross-origin refusal (403)
    auth_hardening: bool = True
    # where the asset diff comes from; `trace` needs an RPC with snapshot and
    # trace support, which is why it is the test interface's position
    diff_source: DiffSource = "logs"
    # the approvals Connect reads and the reference does not: a grant Permit2
    # logs rather than the token, an ERC-721 `Approval` of one id, and the
    # filter that drops an approval which only lowers a live allowance
    extra_approval_detection: bool = True
    # Connect's own fields on an answer, which the reference has no
    # equivalent of (connect/answers.py). Off, each answer is held to the
    # reference's keys
    extra_response_fields: bool = True
    # Connect's own request-id protections: the per-path namespaces, the
    # refusal of an id reused for a different call, and the in-flight
    # refusal. Off, one map holds every tool's request ids and a repeat
    # answers what the first call answered, whatever the second asked (B19)
    replay_id_strict: bool = True
    # what the operator's mech-queue surface reports: GET /mech-queue, and
    # the stalled note a refusal and a request's answer carry. The queue
    # itself (one payer per safe) is not a position: the bench supplies
    # scripted mechs, so a second send path would never run (README, "Bench
    # parity")
    mech_queue_reports: bool = True
    # payload ids (connect/payloads.py): a permitted preflight answers the
    # `payload_id` of the call it checked, and a safe send carrying one sends
    # only that call. Off, preflight answers none and the argument is ignored
    payload_ids: bool = True

    @property
    def holds_no_intent_calls(self) -> bool:
        """Whether a call with no intent is held to its implied one; fails closed."""
        return self.no_intent_policy != "simulate-only"

    def __post_init__(self) -> None:
        """Refuse a position no switch has, rather than read it as another."""
        if self.no_intent_policy not in t.get_args(NoIntentPolicy):
            raise ValueError(f"no_intent_policy {self.no_intent_policy!r} is unknown")
        if self.diff_source not in t.get_args(DiffSource):
            raise ValueError(f"diff_source {self.diff_source!r} is unknown")


PRODUCTION = Switches()

TEST_INTERFACE = Switches(
    rest_signing_routes=False,
    agent_topup_at_boot=False,
    guardrail_extra_rules=False,
    scoped_tokens=False,
    auth_hardening=False,
    diff_source="trace",
    extra_approval_detection=False,
    extra_response_fields=False,
    replay_id_strict=False,
    mech_queue_reports=False,
    payload_ids=False,
)
