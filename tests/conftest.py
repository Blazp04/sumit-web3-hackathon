"""Shared fixtures. The firewall tests run against real contracts on a throwaway local chain."""

from __future__ import annotations

from dataclasses import dataclass

import pytest
from web3 import Web3


@dataclass
class FirewallEnv:
    chain: object           # breachzero.sandbox.chain.SandboxChain
    w3: Web3
    dep: object             # breachzero.firewall.deploy.FirewallDeployment

    @property
    def url(self) -> str:
        return self.chain.url

    def contract(self, name: str):
        from breachzero.firewall import deploy as D

        return D.contract(self.w3, name, self.dep.contracts[name])


@pytest.fixture
def fw():
    """A fresh Anvil node with the firewall demonstration set deployed and seeded (about half a second).

    Skips when Foundry is not installed or the contracts are not built (`forge build` in contracts/).
    """
    from breachzero.firewall import abi as A
    from breachzero.firewall import deploy as D
    from breachzero.sandbox.chain import SandboxChain
    from breachzero.tools.base import which

    if which("anvil") is None:
        pytest.skip("anvil (Foundry) is not installed")
    if not A.available() or not (A.OUT / "GuardedVault.sol" / "GuardedVault.json").exists():
        pytest.skip("firewall contracts are not built; run `forge build` in contracts/")
    with SandboxChain() as chain:
        w3 = chain.w3()
        yield FirewallEnv(chain=chain, w3=w3, dep=D.deploy_demo(w3, chain.url))
