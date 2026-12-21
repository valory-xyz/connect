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

"""How the chat completions endpoint reads a mech's answer: its text, usage and cost."""

import typing as t

from mech_client import chat_report

from connect.mech_budget import payment_asset
from connect.tokens import usd_stablecoin_decimals


def delivered(payload: t.Mapping[str, t.Any]) -> tuple[str, dict] | None:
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


def openai_usage(counts: t.Mapping[str, int], cost: float | None) -> dict:
    """Return OpenAI's `usage`: the token counts when the mech reported both, the cost.

    Every answer was paid for, so `cost` is always there: null when Connect
    cannot price the asset, so a client tells "unknown" from "free" and can
    fail closed. Nothing is estimated.
    """
    usage: dict[str, t.Any] = {}
    prompt, completion = counts.get("prompt_tokens"), counts.get("completion_tokens")
    if prompt is not None and completion is not None:
        usage.update(
            prompt_tokens=prompt,
            completion_tokens=completion,
            total_tokens=prompt + completion,
        )
    usage["cost"] = cost
    return usage


def usd_cost(payload: t.Mapping[str, t.Any], chain: str) -> float | None:
    """Return the charge in USD, as OpenRouter's `usage.cost` reads it, if known.

    Only for a mech paid in a well-known USD stablecoin or in Gnosis's
    native xDAI (`usd_stablecoin_decimals`), whose decimals turn base units
    into dollars; any other asset (OLAS, another chain's native coin) has no
    USD figure.
    """
    payment, info = payload.get("payment"), payload.get("payment_info")
    if not isinstance(payment, int) or isinstance(payment, bool):
        return None
    if not isinstance(info, dict):
        return None
    asset = payment_asset(info.get("type"), chain)
    decimals = None if asset is None else usd_stablecoin_decimals(chain, asset)
    return None if decimals is None else payment / 10**decimals
