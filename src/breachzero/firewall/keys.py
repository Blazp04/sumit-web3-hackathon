"""Signing keys of the three firewall services.

On the local sandbox (loopback RPC, chain id 31337) the roles are fixed indices of Anvil's public
development mnemonic, so a demo needs no configuration. Those keys are known to everyone and are
never used anywhere else: on any other chain each service reads its own key from the environment
at the moment it signs, and refuses to work without one.
"""

from __future__ import annotations

import os

from eth_account import Account
from eth_account.signers.local import LocalAccount

from breachzero.policy import SANDBOX_CHAIN_IDS, PolicyViolation, is_loopback_url

DEV_MNEMONIC = "test test test test test test test test test test test junk"
# Keep in sync with FirewallFixture in contracts/test/firewall and docs/firewall.md.
ROLE_INDEX = {"governance": 0, "attester": 1, "verdictSigner": 2, "guardian": 3, "alice": 4, "bob": 5,
              "whale": 6, "attacker": 7, "routerOperator": 8, "spare": 9}
ENV_KEYS = {"attester": "BREACHZERO_FIREWALL_ATTESTER_KEY", "verdictSigner": "BREACHZERO_FIREWALL_VERDICT_KEY",
            "guardian": "BREACHZERO_FIREWALL_GUARDIAN_KEY"}

Account.enable_unaudited_hdwallet_features()  # BIP-44 derivation of the public development mnemonic


def dev_account(role: str | int) -> LocalAccount:
    index = role if isinstance(role, int) else ROLE_INDEX[role]
    return Account.from_mnemonic(DEV_MNEMONIC, account_path=f"m/44'/60'/0'/0/{index}")


def dev_roles() -> dict[str, str]:
    return {role: dev_account(role).address for role in ROLE_INDEX}


def is_sandbox(rpc_url: str, chain_id: int) -> bool:
    return chain_id in SANDBOX_CHAIN_IDS and is_loopback_url(rpc_url)


def service_account(role: str, rpc_url: str, chain_id: int) -> LocalAccount:
    """The key a service signs with: the development key on the sandbox, the environment elsewhere."""
    if role not in ENV_KEYS:
        raise ValueError(f"{role!r} is not a firewall service role")
    if is_sandbox(rpc_url, chain_id):
        return dev_account(role)
    key = os.environ.get(ENV_KEYS[role])
    if not key:
        raise PolicyViolation(f"{ENV_KEYS[role]} is not set; the {role} cannot sign on chain {chain_id}. "
                              "Development keys are only ever used on the local sandbox.")
    return Account.from_key(key)
