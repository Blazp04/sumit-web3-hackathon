"""The proxy retrofit on a sandbox chain: an upgradeable contract put behind the firewall afterwards.

`BreachZeroProxyFirewall` protects a contract that is already deployed behind an ERC-1967 proxy
without touching its code: the proxy is pointed at the firewall and the firewall forwards to the
old logic contract, with the guard's checks around every selector that has a policy. This module
sets that situation up on the local sandbox so it can be shown and tested from Python: a vault
behind a proxy, the upgrade that installs the firewall, and the upgrade that takes it out again.

THE VAULT IS A TEST HELPER. `RetrofitVaultLogic` and its invariant module `RetrofitVaultInvariants`
come from `contracts/test/firewall/extensions/utils/RetrofitVault.sol`. The vault carries
deliberate defects (it pays before it books, pays a rebate it never books, has an administrative
function without access control). They are compiled into `contracts/out` with everything else,
and they are only ever deployed here, on a loopback chain with id 31337.

What the retrofit does not give, compared with a contract that inherits the guard (`LIMITS`
below is the same list, for whoever shows a result): there is no hold path, so an exit at or
above the attestation threshold has no way out while no attestation can be had; governance can
replace the logic contract or uninstall the firewall in one transaction with no delay, because
after the retrofit the guard's governance role IS the proxy's upgrade power; and only selectors
that have a policy are checked at all.

The outflow caps of a retrofit. The guard measures all three caps against what the contract held
when the current outflow window opened, and a window opens with the first guarded call after the
previous one ended. A vault that is retrofitted already holds its deposits, so its first window
opens on the funded vault and the caps are percentages of that from the first call on. (A
contract deployed WITH the guard opens its first window empty, and until that window ends its
caps are the floor; `deploy.deploy_demo` moves the clock past it for that reason.) Nothing has
to be warped here, as long as the vault is funded before `install` and not after.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from web3 import Web3
from web3.contract import Contract

from breachzero.firewall import abi as A
from breachzero.firewall import deploy as D
from breachzero.firewall.screener import GuardedContract, Screener
from breachzero.policy import assert_sandbox_rpc

HELPER_SOURCE = "RetrofitVault"                       # the .sol file of the test helpers
LOGIC, MODULE, PROXY, FIREWALL = "RetrofitVaultLogic", "RetrofitVaultInvariants", "ERC1967Proxy", "BreachZeroProxyFirewall"
TEST_HELPERS = {LOGIC: "a UUPS savings vault with deliberate defects (test helper)",
                MODULE: "the invariant module written for that vault (test helper)"}
IMPLEMENTATION_SLOT = 0x360894A13BA1A3210667C828492DB98DCA3E2076CC3735A920A3CA505D382BBC   # ERC-1967
HOLD_OFF = 2 ** 128 - 1            # the only holdThreshold the retrofit accepts: no outflow reaches it
ZERO_ADDRESS = "0x" + "00" * 20    # as the guarded asset: ETH
MODES = {"guarded": 1, "privileged": 2}                # BreachZeroProxyFirewall.PolicyMode
# The vault's policy set: what moves ETH is guarded, the two administrative functions are privileged.
# Everything else (views, the logic's own upgrade function) has no policy and passes through unchecked.
POLICIES: dict[str, tuple[str, str]] = {
    "deposit()": ("guarded", "deposits"),
    "withdraw(uint256)": ("guarded", "withdrawals"),
    "claimLoyaltyRebate()": ("guarded", "withdrawals"),
    "setFeeRecipient(address)": ("privileged", "admin"),
    "setFee(uint256)": ("privileged", "admin"),
}
PRIVILEGED = [sig for sig, (mode, _) in POLICIES.items() if mode == "privileged"]
LOGIC_SLOTS = ("owner", "feeRecipient", "feeBps", "balanceOf (mapping base)", "totalDeposits")   # slots 0 to 4
LIMITS = [
    "No hold path behind the retrofit: a generic forwarder cannot debit and later pay a user of someone else's "
    "logic. An exit at or above the attestation threshold has no path while no attestation can be had, other than "
    "splitting it under the threshold.",
    "Governance can replace the logic contract (firewallSetLogic) or uninstall the firewall (firewallUninstall) in "
    "one transaction with no delay: after the retrofit the guard's governance role is the proxy's upgrade power. "
    "The delays on configuration and policies bind everyone else.",
    "Only selectors with a policy are checked. A function that moves assets and has no policy is not locked, capped "
    "or attested; a view has no policy and can be read while a guarded call is running.",
]


@dataclass
class Retrofit:
    """One vault behind a proxy on the sandbox, before or after the firewall is installed."""

    w3: Web3
    rpc_url: str
    roles: dict[str, str]
    logic: str                       # the logic contract; never changed by the retrofit
    vault: Contract                  # the PROXY, through the logic's ABI
    firewall: str | None = None      # the firewall implementation, once deployed
    module: str | None = None

    @property
    def proxy(self) -> str:
        return self.vault.address

    @property
    def fw(self) -> Contract:
        """The proxy through the firewall's ABI (its own functions and the whole guard surface)."""
        return self.w3.eth.contract(address=self.proxy, abi=A.abi(FIREWALL))

    @property
    def guard(self) -> Contract:
        return D.guard(self.w3, self.proxy)

    def implementation(self) -> str:
        """What the proxy's ERC-1967 implementation slot points at right now."""
        raw = self.w3.eth.get_storage_at(self.proxy, IMPLEMENTATION_SLOT)
        return Web3.to_checksum_address(bytes(raw)[-20:])

    def installed(self) -> bool:
        return self.firewall is not None and self.implementation().lower() == self.firewall.lower()

    def state(self, members: list[str] | None = None) -> dict:
        """Everything the vault stored itself, read raw and through its getters, plus its ETH.

        Compared before and after an upgrade this is the evidence that the retrofit moved nothing:
        the logic's five storage slots, each member's balance, and the proxy's own balance.
        """
        w3, vault = self.w3, self.vault
        slots = ["0x" + bytes(w3.eth.get_storage_at(self.proxy, i)).hex() for i in range(len(LOGIC_SLOTS))]
        return {"slots": slots, "eth_wei": str(w3.eth.get_balance(self.proxy)),
                "owner": vault.functions.owner().call(), "fee_recipient": vault.functions.feeRecipient().call(),
                "fee_bps": int(vault.functions.feeBps().call()), "total_deposits_wei": str(vault.functions.totalDeposits().call()),
                "balances_wei": {m: str(vault.functions.balanceOf(m).call()) for m in (members or [])}}


def _create(w3: Web3, name: str, sender: str, *args: Any, source: str | None = None) -> tuple[Contract, dict]:
    factory = w3.eth.contract(abi=A.abi(name, source), bytecode=A.bytecode(name, source))
    receipt = dict(w3.eth.wait_for_transaction_receipt(factory.constructor(*args).transact({"from": sender})))
    if receipt["status"] != 1:
        raise RuntimeError(f"deploying {name} failed")
    return w3.eth.contract(address=receipt["contractAddress"], abi=A.abi(name, source)), receipt


def deploy_vault(w3: Web3, rpc_url: str, roles: dict[str, str], *, seed: dict[str, int] | None = None) -> tuple[Retrofit, list[dict]]:
    """The test helper vault behind an `ERC1967Proxy`, initialised and funded. Sandbox only.

    Owned by `roles["governance"]` (a UUPS contract: its owner runs upgrades), fees to
    `roles["spare"]`, deposits as in the demo twins unless `seed` says otherwise. Returns the
    setup and the receipts of every transaction, in order.
    """
    assert_sandbox_rpc(rpc_url, w3.eth.chain_id)
    gov = roles["governance"]
    logic, r1 = _create(w3, LOGIC, gov, source=HELPER_SOURCE)
    init = logic.encode_abi("initialize", [gov, roles["spare"]])
    proxy, r2 = _create(w3, PROXY, gov, logic.address, init)
    vault = w3.eth.contract(address=proxy.address, abi=A.abi(LOGIC, HELPER_SOURCE))
    receipts = [r1, r2]
    for role, amount in (D.VAULT_SEED if seed is None else seed).items():
        receipts.append(D.send(w3, vault.functions.deposit(), roles[role], value=amount))
    return Retrofit(w3=w3, rpc_url=rpc_url, roles=dict(roles), logic=logic.address, vault=vault), receipts


def policy_set(module: str | None) -> tuple:
    """The vault's `PolicySet`: one policy per entry of `POLICIES`, strictly ascending by selector."""
    policies = sorted(((bytes(Web3.keccak(text=sig))[:4], MODES[mode], A.scope_bytes(scope))
                       for sig, (mode, scope) in POLICIES.items()), key=lambda p: p[0])
    return (policies, Web3.to_checksum_address(module) if module else ZERO_ADDRESS)


def retrofit_config(config: dict | None = None) -> dict:
    """The demo guard configuration with the hold threshold off, which the retrofit requires.

    "Off" is the largest uint128: guard v2 refuses a threshold of zero. The firewall itself has
    no hold path at all (`_guardHasHolds` is false there), so no other value would make sense.
    """
    return {**D.DEMO_CONFIG, **(config or {}), "holdThreshold": HOLD_OFF}


def install(r: Retrofit, *, with_module: bool = True, config: dict | None = None,
            config_delay: int = D.CONFIG_DELAY) -> list[dict]:
    """The retrofit: deploy the firewall (and the invariant module) and upgrade the proxy to it.

    The upgrade and the firewall's initialisation are ONE transaction of the vault's owner
    (`upgradeToAndCall`), as it has to be: an uninitialised firewall forwards nothing. The guard
    roles are the sandbox roles, with governance the address that held the upgrade power.
    """
    w3, gov = r.w3, r.roles["governance"]
    assert_sandbox_rpc(r.rpc_url, w3.eth.chain_id)
    receipts = []
    firewall, receipt = _create(w3, FIREWALL, gov, gov)          # initializer: who will send the upgrade
    receipts.append(receipt)
    r.firewall = firewall.address
    r.module = None
    if with_module:
        module, receipt = _create(w3, MODULE, gov, source=HELPER_SOURCE)
        receipts.append(receipt)
        r.module = module.address
    init = firewall.encode_abi("firewallInitialize", [
        r.logic, ZERO_ADDRESS, D.roles_tuple(D.roles_struct(r.roles)), D.config_tuple(retrofit_config(config)),
        int(config_delay), policy_set(r.module)])
    receipts.append(D.send(w3, r.vault.functions.upgradeToAndCall(firewall.address, init), gov))
    return receipts


def uninstall(r: Retrofit) -> dict:
    """Point the proxy back at the logic contract. Governance only, and at once: no delay applies."""
    assert_sandbox_rpc(r.rpc_url, r.w3.eth.chain_id)
    return D.send(r.w3, r.fw.functions.firewallUninstall(r.logic), r.roles["governance"])


def guarded_contract(r: Retrofit, name: str = "RetrofitVault (proxy)") -> GuardedContract:
    """The retrofitted proxy as the screener sees a guarded contract: the guard is at the proxy's
    address, so that is the target an attestation names."""
    return GuardedContract.read(r.w3, r.proxy, name, privileged=PRIVILEGED, abi=A.abi(LOGIC, HELPER_SOURCE),
                                view_probes=["owner()(address)", "feeRecipient()(address)", "feeBps()(uint256)"])


def external_reentry(trace: dict | None, target: str) -> bool:
    """Whether a call trace holds a re-entry into `target` made by ANOTHER contract.

    A frame into the contract while it is already on the stack counts, unless it is a STATICCALL
    or the contract made the call itself (`from` is the contract). Behind a proxy `attestedCall`
    runs the guarded call by a delegatecall to `address(this)`, which is the proxy: the proxy
    calls itself through its implementation, and nobody re-entered it. The monitor's
    `reentrancy_trace` applies the same rule, so the stock screener and the guardian serve a
    retrofitted proxy without a false alert; this function is the rule on its own, for reading a
    trace directly.
    """
    wanted = target.lower()
    found = False

    def walk(frame: dict, ancestors: list[str]) -> None:
        nonlocal found
        to = (frame.get("to") or "").lower()
        if (to == wanted and wanted in ancestors and (frame.get("from") or "").lower() != wanted
                and (frame.get("type") or "CALL").upper() != "STATICCALL"):
            found = True
        for child in frame.get("calls") or []:
            walk(child, ancestors + [to])

    if trace:
        walk(trace, [])
    return found


def screener_for(r: Retrofit, **options: Any) -> Screener:
    """A screener that serves the retrofitted proxy, signing with the sandbox attester key."""
    return Screener(r.rpc_url, [guarded_contract(r)], **options)
