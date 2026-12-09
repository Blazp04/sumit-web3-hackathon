"""Incident response actions (e.g. pausing a contract), gated by breachzero.policy.

* Sandbox chain (31337 on loopback): executes with the local dev key.
* Any other chain: dry-run unless --execute AND a valid authorization file AND an
  interactive operator confirmation. The signing key is read from BREACHZERO_RESPONDER_KEY
  only at that point and is never logged.
"""

from __future__ import annotations

import os
from pathlib import Path

from rich.console import Console
from web3 import Web3

from breachzero.monitor.detectors import selector
from breachzero.policy import (SANDBOX_CHAIN_IDS, LiveAuthorization, PolicyViolation, is_loopback_url,
                          require_live_authorization)
from breachzero.sandbox.chain import ANVIL_KEYS

console = Console()


class Responder:
    def __init__(self, rpc: str, authorization: Path | None = None, confirm=input):
        self.w3 = Web3(Web3.HTTPProvider(rpc))
        self.rpc = rpc
        self.chain_id = self.w3.eth.chain_id
        self.auth = LiveAuthorization.load(authorization) if authorization else None
        self.confirm = confirm

    @property
    def is_sandbox(self) -> bool:
        return self.chain_id in SANDBOX_CHAIN_IDS and is_loopback_url(self.rpc)

    def execute(self, contract: str, action: str, dry_run: bool = True) -> str | None:
        contract = Web3.to_checksum_address(contract)
        if "(" not in action or action.split("(", 1)[1] != ")":
            raise PolicyViolation("only argument-less response actions such as pause() are supported")
        data = selector(action)
        if dry_run:
            console.print(f"[cyan]DRY RUN[/] would call {action} on {contract} (chain {self.chain_id}). "
                          "Nothing was sent.")
            return None
        if self.is_sandbox:
            key = ANVIL_KEYS[0]
        else:
            require_live_authorization(chain_id=self.chain_id, contract=contract, action=action,
                                       authorization=self.auth, confirm=self.confirm)
            key = os.environ.get("BREACHZERO_RESPONDER_KEY")
            if not key:
                raise PolicyViolation("BREACHZERO_RESPONDER_KEY is not set; no action was taken")
        acct = self.w3.eth.account.from_key(key)
        tx = {"to": contract, "data": data, "from": acct.address, "chainId": self.chain_id,
              "nonce": self.w3.eth.get_transaction_count(acct.address)}
        tx["gas"] = int(self.w3.eth.estimate_gas(tx) * 1.2)
        fee = self.w3.eth.gas_price
        tx["maxFeePerGas"], tx["maxPriorityFeePerGas"] = fee * 2, min(fee, Web3.to_wei(2, "gwei"))
        signed = acct.sign_transaction(tx)
        h = self.w3.eth.send_raw_transaction(signed.raw_transaction)
        rcpt = self.w3.eth.wait_for_transaction_receipt(h, timeout=120)
        console.print(f"[green]sent[/] {action} on {contract}: tx {h.hex()} status {rcpt['status']}")
        return h.hex()
