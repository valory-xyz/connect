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

"""DepositWallet (DW) lifecycle: the transient CLOB trading wallet.

The DW is an ERC-1967 proxy owned by the agent EOA, deployed by Polymarket's
factory through the relayer proxy. It funds POLY_1271 orders; it is NOT the
treasury — funds are topped up from the service safe per trade and swept back
after (see funds.py).

Usage:
    python deposit_wallet.py status   # DW address, owner, approvals
    python deposit_wallet.py ensure   # find or deploy the DW + grant approvals
"""

import argparse
import http.client
import sys
import time
import traceback

import pm_common as pm
from relayer_proxy import (
    RelayerProxyClient,
    RelayerProxyError,
    extract_dw_from_receipt,
)
from web3.exceptions import Web3Exception

# Retries for reading a just-deployed DW's owner() while the node indexes it.
OWNER_CONFIRM_ATTEMPTS = 6
OWNER_CONFIRM_BACKOFF = 5

_RUN_AGAIN = "run `deposit_wallet.py ensure` again"

# Deploy failures whose message is enough; any other also prints its traceback.
_EXPECTED_DEPLOY_ERRORS = (
    SystemExit,
    RelayerProxyError,
    pm.ConnectError,
    OSError,  # signer and node transport, requests' errors included
    http.client.HTTPException,
    Web3Exception,
)


def _save_state(cs: pm.ConnectSigner, state: dict, dw: str | None = None) -> None:
    """Save the state, or exit naming the file and the agent's DW if known."""
    try:
        pm.save_state(cs, state)
    except OSError as e:
        wallet = f" This agent's DepositWallet is {dw}." if dw else ""
        raise SystemExit(
            f"cannot save the DepositWallet record to {pm.state_path(cs)} ({e})."
            f"{wallet} Once it can be written, {_RUN_AGAIN}."
        ) from e


def _update_state(cs: pm.ConnectSigner, dw: str, **fields: object) -> None:
    """Persist `fields` about the agent's DW, keeping the rest of the state."""
    _save_state(cs, {**pm.load_state(cs), **fields}, dw)


def _record_dw(cs: pm.ConnectSigner, dw: str) -> None:
    """Persist `dw` as the agent's DW."""
    _update_state(cs, dw, deposit_wallet={"address": dw, "owner": cs.agent_eoa})


def _resolve_dw(cs: pm.ConnectSigner) -> str | None:
    """Return the recorded DW if the agent EOA owns it, None if no record is usable."""
    state = pm.load_state(cs)
    dw = (state.get("deposit_wallet") or {}).get("address")
    if not dw:
        return None
    owner = pm.contract_owner(cs.w3, dw)  # raises on RPC failure
    if owner is None:
        raise SystemExit(
            f"persisted DepositWallet {dw} has no readable owner() on-chain "
            "(no code there, or the node returned empty). Refusing to deploy a "
            "replacement, which would orphan it — investigate before retrying."
        )
    if owner.lower() != cs.agent_eoa.lower():
        print(
            f"WARNING: persisted DepositWallet {dw} is owned by {owner}, not the "
            f"agent EOA {cs.agent_eoa}; discarding the record. Residual funds in "
            "it are NOT recoverable by this agent.",
            file=sys.stderr,
        )
        state.pop("deposit_wallet", None)
        state.pop("approvals_done", None)
        _save_state(cs, state)
        return None
    return dw


def _find_dw(cs: pm.ConnectSigner) -> str | None:
    """Return the agent's DW, None only if it has none of the factory's current type."""
    dw = pm.predicted_dw(cs.w3, cs.agent_eoa)
    if not cs.w3.eth.get_code(dw):
        return None
    owner = pm.contract_owner(cs.w3, dw)
    if owner is None or owner.lower() != cs.agent_eoa.lower():
        raise SystemExit(
            f"the DepositWallet at {dw} has owner {owner}, expected the agent EOA "
            f"{cs.agent_eoa}; not using it and not deploying another"
        )
    return dw


def _deploy(cs: pm.ConnectSigner, proxy: RelayerProxyClient) -> str:
    """Deploy a fresh DW and persist its address, or exit saying what to do next."""
    try:
        dw = _deploy_and_confirm(cs, proxy)
    except (Exception, SystemExit) as e:  # noqa: BLE001 - it may still land
        if not isinstance(e, _EXPECTED_DEPLOY_ERRORS):
            pm.warn("".join(traceback.format_exception(e)))
        kind = "" if isinstance(e, SystemExit) else type(e).__name__
        reason = ": ".join(filter(None, (kind, str(e))))
        advice = _RUN_AGAIN
        # a stale token or a rate limit names no rule, and a rerun can clear it
        if pm.refused_by_rule(e):
            advice = f"tell the user, and {_RUN_AGAIN} only once it is allowed"
        raise SystemExit(
            f"DW deploy not completed: {reason}. Nothing was recorded; {advice}: "
            "it looks for the wallet on chain before deploying."
        ) from e
    _record_dw(cs, dw)
    return dw


def _deploy_and_confirm(cs: pm.ConnectSigner, proxy: RelayerProxyClient) -> str:
    """Deploy a DW via the relayer proxy; return it once its owner is confirmed."""
    tx_id = proxy.deploy_dw()
    print(f"deploy_dw submitted (relayer tx {tx_id}); waiting to mine...")
    ok, tx_state, tx_hash = proxy.wait_terminal(tx_id)
    if not ok or not tx_hash:
        raise SystemExit(f"DW deploy did not mine: state={tx_state} hash={tx_hash}")
    try:
        receipt = cs.wait_receipt(
            tx_hash,
            timeout=pm.RELAYED_RECEIPT_TIMEOUT_S,
            pending_advice=_RUN_AGAIN,
        )
    except pm.ReceiptPending as e:
        raise SystemExit(f"deploy tx {tx_hash} has not confirmed yet") from e
    status = receipt.get("status")
    # not check_mined: its advice against re-running is wrong here
    if status != 1:
        raise SystemExit(f"deploy tx {tx_hash} failed on-chain (status={status})")
    dw = extract_dw_from_receipt(cs, tx_hash)
    if not dw:
        raise SystemExit(
            f"could not read the DW address from deploy receipt {tx_hash} (the "
            "node did not return the receipt, or it has no factory log)"
        )
    # Require a POSITIVE owner match before persisting — a None owner (indexing
    # lag) is retried, then treated as failure, never skipped.
    owner = None
    for _ in range(OWNER_CONFIRM_ATTEMPTS):
        owner = pm.contract_owner(cs.w3, dw)  # raises on RPC failure
        if owner is not None:
            break
        time.sleep(OWNER_CONFIRM_BACKOFF)
    if owner is None or owner.lower() != cs.agent_eoa.lower():
        raise SystemExit(
            f"deployed DW {dw} owner reads as {owner}, expected the agent EOA "
            f"{cs.agent_eoa}; not persisting an unverified DW"
        )
    return dw


def dw_or_exit(cs: pm.ConnectSigner) -> str:
    """Resolve the DW or exit with a clear message (shared by sibling scripts)."""
    dw = _resolve_dw(cs)
    if not dw:
        raise SystemExit("no DepositWallet yet — run `deposit_wallet.py ensure` first")
    return dw


def _approve(cs: pm.ConnectSigner, proxy: RelayerProxyClient, dw: str) -> dict:
    """Grant the DW whatever of the canonical approval set it lacks.

    See pm_common for the set; it is relayed as one owner-signed batch.
    `approvals_done` is persisted only once the relayer tx is confirmed mined
    AND its on-chain receipt shows success — a submitted-but-unmined or
    reverted batch must not look done.
    """
    calls = pm.missing_approval_calls(cs.w3, dw)
    if not calls:
        _update_state(cs, dw, approvals_done=True)
        return {"approvals": "already complete"}
    nonce = pm.dw_nonce(cs.w3, dw)
    tx_id = proxy.exec_wallet_batch(dw, nonce, calls)
    print(f"approval batch of {len(calls)} calls submitted (relayer tx {tx_id})...")
    ok, tx_state, tx_hash = proxy.wait_terminal(tx_id)
    if not ok or not tx_hash:
        raise SystemExit(f"approval batch failed: state={tx_state} hash={tx_hash}")
    receipt = cs.wait_receipt(tx_hash, timeout=pm.RELAYED_RECEIPT_TIMEOUT_S)
    pm.check_mined(receipt, "approval batch")
    _update_state(cs, dw, approvals_done=True)
    return {"approvals": f"granted {len(calls)} missing", "tx_hash": tx_hash}


def cmd_status(cs: pm.ConnectSigner) -> None:
    """Print the DW address, owner and approvals, and outside OCB its relayer registration."""
    dw = _resolve_dw(cs)
    result: dict = {"agent_eoa": cs.agent_eoa, "deposit_wallet": dw}
    if dw:
        result["owner"] = pm.contract_owner(cs.w3, dw)
        if pm.in_ocb():
            result["relayer_registered_unread"] = (
                "asking the relayer needs a signature, which OCB doesn't allow"
            )
        else:
            result["relayer_registered"] = RelayerProxyClient(cs).deployed(dw)
        result["approvals"] = pm.approvals_status(cs.w3, dw)
        result["approval_contracts"] = pm.approval_contracts()
        result["pusd_balance"] = pm.units_to_usd(
            pm.erc20_balance_of(cs.w3, pm.PUSD, dw)
        )
    pm.print_json(result)


def cmd_ensure(cs: pm.ConnectSigner) -> None:
    """Find or deploy the DW and grant any missing approvals (idempotent)."""
    proxy = RelayerProxyClient(cs)
    dw = _resolve_dw(cs)
    deployed_now = False
    if not dw:
        # prove the record can be saved before anything is deployed
        _save_state(cs, pm.load_state(cs))
        dw = _find_dw(cs)
        if dw:
            pm.warn(f"found this agent's DepositWallet {dw} on chain; recording it")
            _record_dw(cs, dw)
        else:
            dw = _deploy(cs, proxy)
            deployed_now = True
    approvals = _approve(cs, proxy, dw)
    pm.print_json(
        {
            "deposit_wallet": dw,
            "deployed_now": deployed_now,
            **approvals,
        }
    )


def main() -> None:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["status", "ensure"])
    args = parser.parse_args()
    if args.command == "ensure":
        pm.refuse_in_ocb()
    cs = pm.ConnectSigner.from_workspace()
    {"status": cmd_status, "ensure": cmd_ensure}[args.command](cs)


if __name__ == "__main__":
    main()
