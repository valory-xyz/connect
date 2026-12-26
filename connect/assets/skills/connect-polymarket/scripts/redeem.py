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

"""Redeem resolved positions — from the SERVICE SAFE, never the DW.

The funds flow sweeps bought positions DW→safe after every trade, so the
safe is where winnings sit at resolution. Redemption is a safe call to a
Polymarket collateral adapter, which burns the CTF position and pushes pUSD
back to the safe. (The production trader redeems its safe's positions
through Polymarket's legacy relayer; that relayer only serves
Polymarket-factory safes, so here the service safe calls the adapter
directly via connect — same custody, the EOA pays the POL gas.)

One-time prerequisite per safe: `approve` grants the two adapters ERC-1155
operator rights on the safe's CTF positions. The adapters never pull ERC-20
from the safe, so no pUSD allowance is needed.

A binary Protocol V2 position is claimed through the Router instead, which
`approve` grants operator rights on the safe's PositionManager positions.

Usage:
    python redeem.py list                # redeemable positions in the safe
    python redeem.py approve             # one-time adapter and Router operator rights
    python redeem.py redeem --condition-id 0x... --outcome-index 0 [--neg-risk]
    python redeem.py redeem --position-id <id>   # a V2 row's position_id from list
    python redeem.py all                 # redeem everything listed, report the skips
"""

import argparse
import sys

import pm_common as pm
import requests
from polymarket.calls import router_redeem_call
from web3.exceptions import Web3Exception

POSITIONS_PAGE_LIMIT = 500
REDEEM_REVERTED = "The redemption reverted on chain."
FAILURE_REASONS = {
    pm.REFUSED_BEFORE_SIGNING: "The redemption was refused before it was signed.",
    pm.REVERTED_BEFORE_SIGNING: "The redemption would revert, so it was not sent.",
}


def _redeemable(cs: pm.ConnectSigner) -> list:
    """Return every redeemable safe position, across all data-API pages."""
    return pm.fetch_all_positions(
        {"user": cs.safe_address},
        label="redeemable-position",
        page_limit=POSITIONS_PAGE_LIMIT,
        redeemable=True,
    )


def _ensure_adapter_approvals(
    cs: pm.ConnectSigner,
    token: str = pm.CTF,
    adapters: tuple = (pm.CTF_COLLATERAL_ADAPTER, pm.NEG_RISK_CTF_COLLATERAL_ADAPTER),
) -> list:
    """Grant `adapters` operator rights on the safe's `token` positions (idempotent)."""
    results = []
    for adapter in adapters:
        if pm.is_approved_for_all(cs.w3, token, cs.safe_address, adapter):
            results.append({"adapter": adapter, "approved": "already"})
            continue
        tx_hash = cs.safe_transaction(
            token,
            pm.encode_set_approval_for_all(adapter, True),
            # setApprovalForAll counts as a maximum approval
            intent={
                "approvals": [
                    {
                        "token": token.lower(),
                        "spender": adapter.lower(),
                        "amount": 2**256 - 1,
                    }
                ]
            },
        )
        receipt = cs.wait_receipt(tx_hash)
        results.append({"adapter": adapter, **receipt})
        if receipt["status"] != 1:
            raise SystemExit(f"adapter approval failed: {receipt}")
    return results


def _shares(amount: int) -> pm.FeedField:
    """Return a redeem card's Amount field for `amount` share units."""
    return {"label": pm.AMOUNT_LABEL, "value": f"{pm.units_to_usd(amount):,.2f} shares"}


def _redeem_one(
    cs: pm.ConnectSigner,
    condition_id: str,
    outcome_index: int,
    neg_risk: bool,
    position: dict | None = None,
) -> dict:
    """One safe call to the matching adapter's redeemPositions.

    Returns the receipt dict (including `status`); the caller decides whether
    a `status != 1` is fatal (single redeem) or collected (batch redeem).
    A data-API `position` with no value pays nothing out: no card. With no
    `position` the payout is unknown, so only a failure is carded.
    """
    adapter = (
        pm.NEG_RISK_CTF_COLLATERAL_ADAPTER if neg_risk else pm.CTF_COLLATERAL_ADAPTER
    )
    # The deployed adapters ignore the index-set argument (they read both
    # position balances themselves, so one call redeems both outcomes);
    # [1 << outcomeIndex] documents intent.
    data = pm.encode_redeem_positions(condition_id, [1 << outcome_index])
    if position is None:
        return _redeemed(cs, condition_id, adapter, data, [], failures_only=True)
    if not position.get("currentValue"):
        return _redeemed(cs, condition_id, adapter, data, None)
    amount = _held_shares(cs, condition_id, position)
    fields = [_shares(amount)] if amount else []
    return _redeemed(cs, condition_id, adapter, data, fields)


def _held_shares(cs: pm.ConnectSigner, condition_id: str, position: dict) -> int | None:
    """Read the safe's shares of `position` for the card; None when unreadable."""
    if not position.get("asset"):
        return None
    try:
        # the exact on-chain balance: the data API rounds sizes
        return pm.erc1155_balance_of(
            cs.w3, pm.CTF, cs.safe_address, int(position["asset"])
        )
    except (OSError, ValueError, Web3Exception) as exc:
        # inside `all`'s loop: a closed stderr must not stop the redemptions left
        pm.warn(
            f"warning: could not read the shares of {position['asset']} "
            f"({condition_id}): {exc}"
        )
        return None


def _payout_row(
    rows: list, condition_id: str, outcome_index: int | None = None
) -> dict | None:
    """Return the V1 row that stands for `condition_id`'s one redemption.

    Its valued row, else its row at `outcome_index`, else its first row (no
    value: no card); None when the data API lists none.
    """
    mine = [
        p
        for p in rows
        if not pm.v2_module(p.get("asset"))
        and str(p.get("conditionId")).lower() == condition_id.lower()
    ]
    return (
        next((p for p in mine if p.get("currentValue")), None)
        or next(
            (p for p in mine if int(p.get("outcomeIndex") or 0) == outcome_index),
            None,
        )
        or next(iter(mine), None)
    )


def _ensure_router_approval(cs: pm.ConnectSigner) -> list:
    """Grant the Router operator rights on the safe's PositionManager positions."""
    return _ensure_adapter_approvals(cs, pm.POSITION_MANAGER, (pm.ROUTER,))


def _redeem_v2(cs: pm.ConnectSigner, position_id: int) -> dict | None:
    """Redeem the safe's whole binary V2 position via the Router; None if none held."""
    # the exact on-chain balance: the data API rounds sizes and lags a claim
    amount = pm.erc1155_balance_of(
        cs.w3, pm.POSITION_MANAGER, cs.safe_address, position_id
    )
    if not amount:
        return None
    condition_id = f"0x{position_id >> 8:062x}00"
    call = router_redeem_call(
        router=pm.ROUTER,
        condition_id=condition_id,
        outcome_index=position_id & 0xFF,
        amount=amount,
    )
    _ensure_router_approval(cs)
    return _redeemed(cs, condition_id, call.to, call.data, [_shares(amount)])


def _redeemed(
    cs: pm.ConnectSigner,
    condition_id: str,
    to: str,
    data: str,
    amount_fields: list[pm.FeedField] | None,
    *,
    failures_only: bool = False,
) -> dict:
    """Send one redemption and card it unless `amount_fields` is None.

    `failures_only` cards a refused or reverted redemption but not a mined one.
    """
    with cs.action("polymarket-redeem") as action:

        def report(failure: str | None) -> None:
            if amount_fields is None or (failure is None and failures_only):
                return
            market = pm.market_field_for_condition(condition_id)
            action.report(pm.TITLE_REDEEMED, [market, *amount_fields], failure)

        try:
            # positions are burned for collateral; nothing else may leave the safe
            tx_hash = cs.safe_transaction(to, data, intent={})
        except pm.ConnectError as exc:
            reason = FAILURE_REASONS.get(pm.send_outcome(exc))
            if reason is not None:  # a possible broadcast gets no card
                report(reason)
            raise
        result = {
            "condition_id": condition_id,
            "adapter": to,
            **cs.wait_receipt(tx_hash),
        }
        if result.get("status") == 1:
            report(None)
        elif result.get("status") == 0:
            report(REDEEM_REVERTED)
    return result


def cmd_list(cs: pm.ConnectSigner) -> None:
    """Redeemable positions held by the safe."""
    pm.print_json(
        [
            {
                "title": p.get("title"),
                "outcome": p.get("outcome"),
                "condition_id": p.get("conditionId"),
                "outcome_index": p.get("outcomeIndex"),
                "size": p.get("size"),
                "neg_risk": p.get("negativeRisk"),
                **(
                    {"position_id": p.get("asset")}
                    if pm.v2_module(p.get("asset"))
                    else {}
                ),
            }
            for p in _redeemable(cs)
        ]
    )


def cmd_redeem(
    cs: pm.ConnectSigner, condition_id: str, outcome_index: int, neg_risk: bool
) -> None:
    """Redeem one resolved position from the safe."""
    position_id = int(condition_id, 16) + outcome_index
    module = pm.v2_module(position_id)
    if module > 1:
        raise SystemExit("this skill claims no neg-risk or combinatorial V2 position")
    if module == 1:
        # only a condition id ending in 00 plus index 0 or 1 adds up to a position id
        if int(condition_id, 16) & 0xFF or outcome_index not in (0, 1):
            raise SystemExit("claim this V2 position with its --position-id")
        cmd_redeem_position(cs, position_id)
        return
    try:
        rows: list | None = _redeemable(cs)
    except (requests.RequestException, ValueError, SystemExit) as exc:
        print(
            f"warning: could not list {condition_id}'s positions; "
            f"a redemption that goes through gets no feed card: {exc}",
            file=sys.stderr,
        )
        rows = None
    row = _payout_row(rows or [], condition_id, outcome_index)
    if rows is not None and row is None:
        print(
            f"warning: no redeemable position is listed for {condition_id}; "
            "a redemption that goes through gets no feed card",
            file=sys.stderr,
        )
    _ensure_adapter_approvals(cs)
    result = _redeem_one(cs, condition_id, outcome_index, neg_risk, row)
    pm.check_mined(result, f"redemption of {condition_id}")
    pm.print_json(result)


def cmd_redeem_position(cs: pm.ConnectSigner, position_id: int) -> None:
    """Redeem the safe's whole binary V2 position `position_id`."""
    if pm.v2_module(position_id) != 1:
        raise SystemExit(f"{position_id} is not a binary V2 position id")
    result = _redeem_v2(cs, position_id)
    if result is None:
        raise SystemExit(f"the safe holds no position {position_id}")
    pm.check_mined(result, f"redemption of {result['condition_id']}")
    pm.print_json(result)


def cmd_all(cs: pm.ConnectSigner) -> None:
    """Redeem every redeemable position the data API lists for the safe.

    Attempts each position, then fails loudly if ANY did not confirm on-chain
    — a reverted redemption must not hide inside a summary shaped
    identically to full success. A redemption whose receipt is still pending
    when the command's receipt budget runs out stops the loop: the summary of
    what landed so far is printed, then the pending hash's error is raised.
    """
    positions = _redeemable(cs)
    if not positions:
        pm.print_json({"redeemed": [], "note": "nothing redeemable"})
        return
    results: list = []
    skipped: list = []
    try:
        _redeem_each(cs, positions, results, skipped)
    except pm.ReceiptPending:
        pm.print_json({"redeemed": results, "pending": 1, "skipped": skipped})
        raise
    failed = [r for r in results if r.get("status") != 1]
    summary: dict = {"redeemed": results, "failed": len(failed)}
    if skipped:
        summary["skipped"] = skipped
    pm.print_json(summary)
    if failed:
        raise SystemExit(
            f"{len(failed)}/{len(results)} redemption(s) did not confirm on-chain; "
            "the listed positions may still be unredeemed — re-run `redeem.py all`"
        )


def _redeem_each(
    cs: pm.ConnectSigner, positions: list, results: list, skipped: list
) -> None:
    """Redeem each listed position, appending to `results` and `skipped`."""
    for position in positions:
        condition_id = position.get("conditionId")
        outcome_index = int(position.get("outcomeIndex") or 0)
        neg_risk = bool(position.get("negativeRisk"))
        module = pm.v2_module(position.get("asset"))
        reason = None
        if module == 1 and position.get("currentValue"):
            result = _redeem_v2(cs, int(position["asset"]))
            if result:
                results.append(result)
            else:
                reason = "not_held"
        elif module:
            # the data API marks a resolved V2 market's losing side redeemable too
            reason = "no_value" if module == 1 else "unsupported_v2"
        elif condition_id and _payout_row(positions, condition_id) is not position:
            reason = "same_condition"  # one redemption per condition
        elif condition_id:
            _ensure_adapter_approvals(cs)
            results.append(
                _redeem_one(cs, condition_id, outcome_index, neg_risk, position)
            )
        if reason:
            skipped.append(
                {
                    "condition_id": condition_id,
                    "outcome_index": outcome_index,
                    "reason": reason,
                }
            )


def main() -> None:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list")
    sub.add_parser("approve")
    sub.add_parser("all")
    redeem = sub.add_parser("redeem")
    redeem.add_argument("--condition-id")
    redeem.add_argument("--outcome-index", type=int)
    redeem.add_argument("--neg-risk", action="store_true")
    redeem.add_argument("--position-id", type=int)
    args = parser.parse_args()
    if args.command == "redeem" and args.position_id is None:
        missing = [
            flag
            for flag, value in (
                ("--condition-id", args.condition_id),
                ("--outcome-index", args.outcome_index),
            )
            if value is None
        ]
        if missing:
            redeem.error(f"the following arguments are required: {', '.join(missing)}")
    cs = pm.ConnectSigner.from_workspace()
    if args.command == "list":
        cmd_list(cs)
    elif args.command == "approve":
        pm.print_json(_ensure_adapter_approvals(cs) + _ensure_router_approval(cs))
    elif args.command == "redeem" and args.position_id is not None:
        cmd_redeem_position(cs, args.position_id)
    elif args.command == "redeem":
        cmd_redeem(cs, args.condition_id, args.outcome_index, args.neg_risk)
    elif args.command == "all":
        cmd_all(cs)


if __name__ == "__main__":
    main()
