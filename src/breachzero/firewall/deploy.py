"""Deploys the firewall demonstration set to a local sandbox chain and describes it in a manifest.

Two protocol families, each as an unprotected and a guarded twin with identical business logic
(`contracts/src/firewall/demo`): an ETH savings vault and a lender that prices collateral at a
manipulable spot price. The drill, the tests and `breachzero firewall deploy` all go through here,
so every one of them sees the same contracts, roles and limits.

Sandbox only: loopback RPC, chain id 31337, the node's own unlocked development accounts. The
contracts carry deliberate defects and must never be deployed anywhere else.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field
from web3 import Web3
from web3.contract import Contract

from breachzero.firewall import abi as A
from breachzero.firewall.keys import ROLE_INDEX
from breachzero.policy import assert_sandbox_rpc
from breachzero.sandbox.workspace import ROOT

ETH = 10 ** 18
DEFAULT_MANIFEST = ROOT / "contracts" / "deployments" / "firewall-31337.json"
CONFIG_DELAY = 86_400

# Keep in sync with FirewallFixture.sol: the Foundry suite and the live demo use the same limits.
DEMO_CONFIG: dict[str, Any] = {
    "enabled": True,
    "banSameBlockRoundTrip": True,
    "txCapBps": 2_000,
    "blockCapBps": 2_500,
    "windowCapBps": 5_000,
    "windowSeconds": 3_600,
    "holdDelay": 3_600,
    "forcedHoldDelay": 21_600,
    "maxPauseDuration": 3_600,
    "pauseCooldown": 3_600,
    "attestThreshold": 5 * ETH,     # T1
    "holdThreshold": 25 * ETH,      # T2
    "capFloor": 10 * ETH,
    "capCeiling": 0,                # none: the percentage caps follow the balance at window opening
}
VAULT_SEED = {"whale": 150 * ETH, "alice": 30 * ETH, "bob": 20 * ETH}   # 200 ETH in each vault
POOL_ETH, POOL_TOKENS = 100 * ETH, 100_000 * ETH
FAIR_PRICE = ETH // 1000            # ETH per token, 18 decimals; equals the pool's spot price at seeding
LENDER_SUPPLY = 100 * ETH
FLASH_LIQUIDITY = 1_000 * ETH
MAX_FEED_AGE, MAX_DEVIATION_BPS = 3_600, 500
GUARDS = {"GuardedVault": "vault", "GuardedLender": "lender"}


class FirewallDeployment(BaseModel):
    chain_id: int
    rpc_url: str
    contracts: dict[str, str]
    roles: dict[str, str]
    config: dict[str, Any] = Field(default_factory=dict)
    config_delay: int = CONFIG_DELAY
    source: str = "ephemeral"

    @property
    def guards(self) -> list[dict]:
        return [{"name": n, "kind": kind, "address": self.contracts[n]} for n, kind in GUARDS.items()
                if n in self.contracts]

    def guard_name(self, address: str) -> str | None:
        return next((g["name"] for g in self.guards if g["address"].lower() == address.lower()), None)

    def name_of(self, address: str | None) -> str | None:
        """A contract or role name for an address, for readable logs and UI."""
        if not address:
            return None
        for table in (self.contracts, self.roles):
            for name, a in table.items():
                if a.lower() == address.lower():
                    return name
        return None

    def to_manifest(self) -> dict:
        return {"chainId": self.chain_id, "rpcUrl": self.rpc_url, "contracts": self.contracts, "roles": self.roles,
                "config": {k: (str(v) if isinstance(v, int) and not isinstance(v, bool) and v >= 2 ** 53 else v)
                           for k, v in self.config.items()},
                "configDelay": self.config_delay}

    def save(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_manifest(), indent=2) + "\n")
        return path

    @classmethod
    def from_manifest(cls, data: dict, source: str = "ephemeral") -> "FirewallDeployment":
        cfg = {k: (int(v) if isinstance(v, str) and v.isdigit() else v) for k, v in data.get("config", {}).items()}
        return cls(chain_id=int(data["chainId"]), rpc_url=data["rpcUrl"], contracts=data["contracts"],
                   roles=data["roles"], config=cfg, config_delay=int(data.get("configDelay", CONFIG_DELAY)),
                   source=source)

    @classmethod
    def load(cls, path: Path | None = None) -> "FirewallDeployment | None":
        """The manifest named by BREACHZERO_FIREWALL_DEPLOYMENT, else the default one; None if absent."""
        p = Path(path or os.environ.get("BREACHZERO_FIREWALL_DEPLOYMENT") or DEFAULT_MANIFEST)
        if not p.exists():
            return None
        return cls.from_manifest(json.loads(p.read_text()), source=str(p))


# ------------------------------------------------------------------ chain helpers
def contract(w3: Web3, name: str, address: str, source: str | None = None) -> Contract:
    return w3.eth.contract(address=Web3.to_checksum_address(address), abi=A.abi(name, source))


def guard(w3: Web3, address: str) -> Contract:
    """Any guarded contract through the firewall interface alone."""
    return w3.eth.contract(address=Web3.to_checksum_address(address), abi=A.guard_abi())


def send(w3: Web3, fn, sender: str, value: int = 0, gas: int | None = None) -> dict:
    """Send a contract call from an unlocked sandbox account and return its receipt; raises on revert."""
    tx: dict[str, Any] = {"from": sender, "value": value}
    if gas:
        tx["gas"] = gas
    receipt = w3.eth.wait_for_transaction_receipt(fn.transact(tx))
    if receipt["status"] != 1:
        raise RuntimeError(f"transaction {receipt['transactionHash'].hex()} reverted")
    return dict(receipt)


def warp(w3: Web3, seconds: int) -> None:
    """Move the sandbox clock forward and mine a block."""
    w3.provider.make_request("evm_increaseTime", [int(seconds)])
    w3.provider.make_request("evm_mine", [])


def mine(w3: Web3, blocks: int = 1) -> None:
    for _ in range(blocks):
        w3.provider.make_request("evm_mine", [])


def sandbox_roles(w3: Web3) -> dict[str, str]:
    """Role name -> address, from the node's unlocked accounts (the public development mnemonic)."""
    accounts = w3.eth.accounts
    if len(accounts) < len(ROLE_INDEX):
        raise RuntimeError("the sandbox node must expose the ten development accounts")
    return {role: accounts[i] for role, i in ROLE_INDEX.items()}


def _struct_fields(arg: str) -> list[str]:
    """Field order of a struct argument of scheduleConfig, read from the ABI so it cannot drift."""
    fn = next(i for i in A.guard_abi() if i.get("type") == "function" and i.get("name") == "scheduleConfig")
    return [c["name"] for c in next(i for i in fn["inputs"] if i["name"] == arg)["components"]]


def config_tuple(config: dict) -> tuple:
    """GuardConfig as the positional tuple web3 encodes (it does not align dicts for constructors)."""
    return tuple(config[name] for name in _struct_fields("config"))


def roles_struct(roles: dict[str, str], attesters: list[str] | None = None, quorum: int = 1) -> dict:
    """GuardRoles by field name. The contract requires attesters in strictly ascending order."""
    members = sorted({Web3.to_checksum_address(a) for a in (attesters or [roles["attester"]])}, key=lambda a: int(a, 16))
    return {"governance": roles["governance"], "verdictSigner": roles["verdictSigner"], "guardian": roles["guardian"],
            "attesters": members, "attesterQuorum": quorum}


def roles_tuple(roles: dict) -> tuple:
    return tuple(roles[name] for name in _struct_fields("roles"))


def config_dict(values) -> dict:
    """A GuardConfig returned by the contract, by field name."""
    return dict(zip(_struct_fields("config"), values))


def roles_dict(values) -> dict:
    return dict(zip(_struct_fields("roles"), values))


# ------------------------------------------------------------------ deployment
def deploy_demo(w3: Web3, rpc_url: str, *, seed: bool = True, config: dict | None = None,
                attesters: list[str] | None = None, quorum: int = 1) -> FirewallDeployment:
    """Deploy both families and, with `seed`, fund them so every scenario of the demo can run."""
    assert_sandbox_rpc(rpc_url, w3.eth.chain_id)
    roles = sandbox_roles(w3)
    gov, whale, treasury = roles["governance"], roles["whale"], roles["spare"]
    cfg = {**DEMO_CONFIG, **(config or {})}
    guard_roles = roles_tuple(roles_struct(roles, attesters, quorum))
    cfg_tuple = config_tuple(cfg)

    def create(name: str, *args) -> Contract:
        factory = w3.eth.contract(abi=A.abi(name), bytecode=A.bytecode(name))
        receipt = w3.eth.wait_for_transaction_receipt(factory.constructor(*args).transact({"from": gov}))
        if receipt["status"] != 1:
            raise RuntimeError(f"deploying {name} failed")
        return w3.eth.contract(address=receipt["contractAddress"], abi=A.abi(name))

    open_vault = create("OpenVault", treasury)
    guarded_vault = create("GuardedVault", treasury, guard_roles, cfg_tuple, CONFIG_DELAY)
    router = create("DemoRouter", guarded_vault.address)
    token = create("DemoToken")
    pool = create("SpotPool", token.address)
    feed = create("MockPriceFeed", 18, FAIR_PRICE)
    flash = create("FlashLender")
    open_lender = create("OpenLender", token.address, pool.address)
    guarded_lender = create("GuardedLender", token.address, pool.address, feed.address, MAX_FEED_AGE,
                            MAX_DEVIATION_BPS, guard_roles, cfg_tuple, CONFIG_DELAY)

    if seed:
        for vault in (open_vault, guarded_vault):
            for role, amount in VAULT_SEED.items():
                send(w3, vault.functions.deposit(), roles[role], value=amount)
        send(w3, token.functions.mint(whale, 10 * POOL_TOKENS), gov)
        send(w3, token.functions.approve(pool.address, 2 ** 256 - 1), whale)
        send(w3, pool.functions.addLiquidity(POOL_TOKENS), whale, value=POOL_ETH)
        w3.eth.wait_for_transaction_receipt(w3.eth.send_transaction({"from": whale, "to": flash.address,
                                                                     "value": FLASH_LIQUIDITY}))
        for lender in (open_lender, guarded_lender):
            send(w3, lender.functions.supply(), whale, value=LENDER_SUPPLY)
        # The first seeding deposit opened each guard's first outflow window on an empty contract,
        # and a window's base is frozen when it opens: until that window ends every cap is the
        # floor. Move past it, so the next guarded call opens a window on the seeded balance. This
        # also puts the seeding in an earlier block (round trip ban) and an earlier window (an
        # account's own inflow of the window is not counted against the caps).
        warp(w3, int(cfg["windowSeconds"]) + 1)
        send(w3, feed.functions.setAnswer(FAIR_PRICE), gov)  # the clock moved: stamp the price as fresh

    return FirewallDeployment(
        chain_id=w3.eth.chain_id, rpc_url=rpc_url, roles=roles, config=cfg,
        contracts={"OpenVault": open_vault.address, "GuardedVault": guarded_vault.address, "DemoRouter": router.address,
                   "DemoToken": token.address, "SpotPool": pool.address, "MockPriceFeed": feed.address,
                   "FlashLender": flash.address, "OpenLender": open_lender.address,
                   "GuardedLender": guarded_lender.address})
