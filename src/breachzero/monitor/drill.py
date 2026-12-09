"""Monitoring drill on a local sandbox chain.

Deploys the demo CommunityVault to a fresh Anvil node, starts the read-only monitor, then
sends normal user traffic followed by several suspicious patterns. Everything happens on
127.0.0.1 with chain id 31337. Used by `examples/monitor_demo.py` and by the web app.
"""

from __future__ import annotations

import contextvars
import threading
import time
from pathlib import Path
from typing import Callable

from web3 import Web3

from breachzero import events
from breachzero.monitor.detectors import selector
from breachzero.monitor.watcher import Monitor, MonitorConfig
from breachzero.sandbox.chain import SandboxChain
from breachzero.sandbox.workspace import ROOT, Workspace
from breachzero.tools import foundry


def run_drill(run_dir: Path, *, pace_s: float = 0.35, on_ready: Callable[[Monitor, str], None] | None = None,
              stop: threading.Event | None = None) -> Monitor:
    """Run the full drill and return the Monitor (its `.alerts` holds everything raised)."""
    stop = stop or threading.Event()
    events.emit("drill.step", phase="setup", label="Building the demo vault")
    ws = Workspace.create(run_dir, [ROOT / "examples/contracts/CommunityVault.sol",
                                    ROOT / "examples/monitor/RedepositBot.sol"])
    tr, log = foundry.build(ws.path)
    if not tr.ok:
        raise RuntimeError(f"demo contracts did not build: {tr.summary}\n{log[-800:]}")

    with SandboxChain() as chain:
        w3 = chain.w3()
        deployer, user1, attacker, _, user2, whale = w3.eth.accounts[:6]
        vault = Web3.to_checksum_address(chain.deploy(ws.path, "src/CommunityVault.sol:CommunityVault")["address"])

        cfg = MonitorConfig.load(None, rpc=chain.url, contracts=[vault], poll_interval=0.2,
                                 alerts_file=run_dir / "alerts.jsonl")
        c = cfg.contracts[0]
        c.name = "CommunityVault"
        c.trusted_admins = {deployer.lower()}
        c.privileged_selectors[selector("sweepExcess(address)")] = "sweepExcess(address)"
        c.view_probes = ["owner()(address)", "feeRecipient()(address)", "paused()(bool)", "feeBps()(uint256)"]
        cfg.trace_all_txs = True
        mon = Monitor(cfg)
        events.emit("monitor.started", chain_id=mon.chain_id, rpc="local sandbox (anvil)", sandbox=True,
                    contracts=[{"address": vault, "name": c.name}],
                    actors={"deployer": deployer, "member": user1, "member 2": user2, "whale": whale,
                            "attacker": attacker})
        if on_ready:
            on_ready(mon, vault)
        halt = threading.Event()
        ctx = contextvars.copy_context()  # the monitor thread reports to the same event sink
        t = threading.Thread(target=lambda: ctx.run(mon.run, from_block=w3.eth.block_number + 1,
                                                    stop_event=halt), daemon=True)
        t.start()

        def send(frm, data="0x", value=0, gas=None, to=vault):
            tx = {"from": frm, "to": to, "data": data, "value": value}
            if gas:
                tx["gas"] = gas  # skip estimation so reverting calls are still mined
            h = w3.eth.send_transaction(tx)
            w3.eth.wait_for_transaction_receipt(h)
            time.sleep(pace_s)
            return h

        def data(sig, *args_hex):
            return selector(sig) + "".join(a.removeprefix("0x").rjust(64, "0") for a in args_hex)

        eth = lambda x: Web3.to_wei(x, "ether")

        def deploy_bot():
            art = chain.deploy(ws.path, "src/RedepositBot.sol:RedepositBot", [vault], role="attacker")
            bot = Web3.to_checksum_address(art["address"])
            send(attacker, "0x", eth(2), to=bot)
            send(attacker, data("cycle(uint256)", hex(eth(1))), to=bot, gas=500_000)

        steps: list[tuple[str, str, str, Callable[[], object]]] = [
            ("normal", "member", "A member deposits 5 ETH", lambda: send(user1, data("deposit()"), eth(5))),
            ("normal", "member 2", "Another member deposits 3 ETH", lambda: send(user2, data("deposit()"), eth(3))),
            ("normal", "whale", "A large holder deposits 60 ETH", lambda: send(whale, data("deposit()"), eth(60))),
            ("normal", "member", "A member withdraws 1 ETH",
             lambda: send(user1, data("withdraw(uint256)", hex(eth(1))))),
            ("normal", "deployer", "The trusted admin raises the fee to 0.6%",
             lambda: send(deployer, data("setFee(uint256)", hex(60)))),
            ("suspicious", "attacker", "An untrusted account changes the fee recipient",
             lambda: send(attacker, data("setFeeRecipient(address)", attacker), gas=200_000)),
            ("suspicious", "attacker", "The same account probes withdrawals it is not entitled to",
             lambda: [send(attacker, data("withdraw(uint256)", hex(eth(50))), gas=200_000) for _ in range(3)]),
            ("suspicious", "attacker", "A freshly deployed contract makes a re-entrant call sequence", deploy_bot),
            ("suspicious", "whale", "One withdrawal takes most of the vault's balance",
             lambda: send(whale, data("withdraw(uint256)", hex(eth(60))))),
            ("suspicious", "deployer", "Ownership is transferred to an unknown address",
             lambda: send(deployer, data("transferOwnership(address)", "0x" + "be" * 20))),
        ]
        try:
            for phase, actor, label, action in steps:
                if stop.is_set():
                    break
                events.emit("drill.step", phase=phase, actor=actor, label=label)
                action()
                time.sleep(pace_s)
            time.sleep(1.5)  # let the monitor catch up with the last blocks
        finally:
            halt.set()
            t.join(timeout=5)
    events.emit("monitor.stopped", alerts=len(mon.alerts))
    return mon
