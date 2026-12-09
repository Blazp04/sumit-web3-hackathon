"""BreachZero command line."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

app = typer.Typer(add_completion=False, help="BreachZero: sandboxed AI smart-contract auditing, remediation and on-chain monitoring.")
console = Console()


@app.command()
def tools():
    """Show which security tools are installed."""
    from breachzero.tools.base import which

    t = Table("tool", "role", "status")
    rows = [
        ("forge", "compile, unit/fuzz/invariant tests, security regression tests"),
        ("anvil", "local sandbox chain (chain id 31337)"),
        ("cast", "sandbox chain interaction"),
        ("slither", "static analysis"),
        ("myth", "symbolic execution (Mythril)"),
        ("echidna", "property fuzzing"),
        ("medusa", "parallel property fuzzing"),
    ]
    for name, role in rows:
        path = which(name)
        version = ""
        if path:
            try:
                flag = "version" if name == "myth" else "--version"
                version = subprocess.run([path, flag], capture_output=True, text=True, timeout=30).stdout.strip().splitlines()[0][:60]
            except Exception:
                version = "installed"
        t.add_row(name, role, f"[green]{version or 'ok'}[/]" if path else "[red]missing[/]")
    console.print(t)


@app.command()
def audit(
    contracts: list[Path] = typer.Argument(..., exists=True, help="Solidity source file(s) to audit"),
    tests: list[Path] = typer.Option([], "--tests", "-t", exists=True, help="Intended-behaviour Foundry test file(s)"),
    deploy: list[str] = typer.Option([], "--deploy", help="Contract to deploy, e.g. src/Vault.sol:Vault (default: all zero-arg contracts)"),
    ctor_args: list[str] = typer.Option([], "--ctor-arg", help="Constructor argument for the (single) --deploy contract"),
    acceptance: Optional[Path] = typer.Option(None, "--acceptance", "-a", exists=True, help="Acceptance criteria YAML"),
    max_iterations: Optional[int] = typer.Option(None, "--max-iterations", help="Max remediation rounds"),
    no_ai: bool = typer.Option(False, "--no-ai", help="Run only the automated tools (no agents)"),
    model: str = typer.Option("claude-opus-5-5", help="Claude model for the agents"),
    effort: str = typer.Option("high", help="Agent effort: low|medium|high|xhigh|max"),
    audit_turns: int = typer.Option(45, help="Turn budget for each audit pass"),
    fix_turns: int = typer.Option(30, help="Turn budget for each remediation pass"),
):
    """Audit contracts in an isolated sandbox, remediate, and re-test until acceptance criteria are met."""
    from breachzero.pipeline import AuditConfig, AuditPipeline, DeploySpec

    acc = AuditConfig.load_acceptance(acceptance)
    if max_iterations is not None:
        acc["max_iterations"] = max_iterations
    specs = [DeploySpec(d, list(ctor_args) if len(deploy) == 1 else []) for d in deploy]
    cfg = AuditConfig(contracts=[c.resolve() for c in contracts], functional_tests=[t.resolve() for t in tests],
                      deploy=specs, use_ai=not no_ai, model=model, effort=effort, audit_turns=audit_turns,
                      fix_turns=fix_turns, acceptance=acc)
    report = AuditPipeline(cfg).run()
    raise typer.Exit(code=0 if report.accepted else 2)


@app.command()
def monitor(
    rpc: str = typer.Option(..., help="RPC endpoint (read-only access is enough)"),
    contracts: list[str] = typer.Option(..., "--contract", "-c", help="Contract address to watch"),
    config: Optional[Path] = typer.Option(None, "--config", exists=True, help="Monitor rules YAML"),
    from_block: Optional[int] = typer.Option(None, help="Start block (default: latest)"),
    poll: float = typer.Option(2.0, help="Polling interval in seconds"),
    alerts_file: Path = typer.Option(Path("alerts.jsonl"), help="Where to append alerts (JSONL)"),
    webhook: Optional[str] = typer.Option(None, help="Optional webhook URL for alerts (Slack-compatible JSON)"),
    llm_triage: bool = typer.Option(False, help="Ask Claude to assess each alert"),
    authorization: Optional[Path] = typer.Option(None, exists=True, help="Authorization file for live response actions"),
    max_blocks: Optional[int] = typer.Option(None, help="Stop after this many blocks (testing)"),
):
    """Continuously watch deployed contracts and raise alerts on suspicious activity."""
    from breachzero.monitor.watcher import Monitor, MonitorConfig

    cfg = MonitorConfig.load(config, rpc=rpc, contracts=contracts, poll_interval=poll, alerts_file=alerts_file,
                             webhook=webhook, llm_triage=llm_triage, authorization=authorization)
    Monitor(cfg).run(from_block=from_block, max_blocks=max_blocks)


@app.command()
def respond(
    rpc: str = typer.Option(...), contract: str = typer.Option(...),
    action: str = typer.Option(..., help="Function signature to call, e.g. 'pause()'"),
    authorization: Optional[Path] = typer.Option(None, exists=True),
    dry_run: bool = typer.Option(True, "--dry-run/--execute"),
):
    """Execute an incident-response action (e.g. pause). Live chains require explicit authorization."""
    from breachzero.monitor.responder import Responder

    Responder(rpc, authorization).execute(contract, action, dry_run=dry_run)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="Interface to bind (keep it on loopback unless you add auth)"),
    port: int = typer.Option(8787, help="Port for the API and the web app"),
):
    """Start the web app: API on /api, plus the built React app from web/dist when present."""
    import uvicorn

    from breachzero.server.app import DIST, create_app

    if not (DIST / "index.html").exists():
        console.print("[yellow]web/dist not found:[/] serving the API only. Build the app with "
                      "`npm --prefix web run build`, or run `npm --prefix web run dev` for development.")
    uvicorn.run(create_app(), host=host, port=port, log_level="warning")


market = typer.Typer(add_completion=False, help="Community-audit marketplace: local chain, vault key, status.")
app.add_typer(market, name="market")


@market.command("vault-key")
def vault_key():
    """Print a new key for BREACHZERO_VAULT_KEY (encrypts private findings and reports)."""
    from breachzero.marketplace.crypto import Vault

    console.print(Vault.generate_key())


@market.command("status")
def market_status():
    """Show what the marketplace is configured to use: chain, escrow, prover and model."""
    from breachzero.llm import LLMSettings
    from breachzero.marketplace.chain import ChainService, Deployment
    from breachzero.marketplace.zkprove import ZkProver, env_summary

    t = Table("component", "status")
    dep = Deployment.load()
    if dep is None:
        t.add_row("deployment", "[yellow]no manifest[/] (run scripts/local/deploy.sh or `breachzero market dev-chain`)")
    else:
        chain = ChainService(dep)
        up = chain.connected()
        t.add_row("deployment", f"chain {dep.chain_id} at {dep.rpc_url} ({'[green]connected[/]' if up else '[red]unreachable[/]'})")
        t.add_row("manifest", dep.source)
        for kind in ("mock", "groth16"):
            t.add_row(f"escrow ({kind} verifier)", dep.escrow_for(kind) or "-")
        if up:
            t.add_row("operator", f"{chain.operator()} ({'can sign' if chain.can_sign() else 'no key: read-only'})")
    prover = env_summary(ZkProver())
    t.add_row("bzprove", "[green]built[/]" if prover["available"] else f"[red]missing[/] ({prover['binary']})")
    if prover["available"]:
        t.add_row("program vkey", str(prover.get("program_vkey")))
        t.add_row("Groth16 proving", "[green]possible here[/]" if prover["groth16_feasible"]
                  else "[yellow]not on this machine[/]: " + "; ".join(prover["blockers"])[:160])
    try:
        llm = LLMSettings.from_env().describe()
        t.add_row("LLM provider", f"{llm['vendor']} / {llm['model'] or '(no model)'} at {llm['endpoint'] or 'default endpoint'} "
                                  f"({'[green]configured[/]' if llm['configured'] else '[yellow]not configured[/]'})")
    except Exception as e:
        t.add_row("LLM provider", f"[red]{e}[/]")
    console.print(t)


@market.command("dev-chain")
def dev_chain(
    port: int = typer.Option(8546, help="Port for this private Anvil node (8545 is left to scripts/local)"),
    manifest: Path = typer.Option(Path("runs/market/dev/31337.json"), help="Where to write the deployment manifest"),
):
    """Start a private local chain with the contracts deployed, for running the app on its own.

    It deploys the compiled artifacts from contracts/out to a fresh Anvil node and writes a manifest in
    the same format as contracts/deployments/31337.json. Point the server at it with
    BREACHZERO_DEPLOYMENT=<manifest>. Stop with Ctrl+C.
    """
    import time

    from breachzero.marketplace.devchain import LocalChain
    from breachzero.marketplace.zkprove import ZkProver

    prover = ZkProver()
    if not prover.available:
        console.print(f"[red]bzprove is not built[/] ({prover.binary}); the escrow needs its verification key.")
        raise typer.Exit(1)
    chain = LocalChain(port)
    dep = chain.start(prover.vkey()["programVKey"], manifest.resolve())
    # Every start is a new chain. A database that indexed the previous one would describe requests
    # that no longer exist, so this chain gets its own database next to its manifest, started empty.
    db = manifest.resolve().parent / "breachzero.db"
    for stale in db.parent.glob(db.name + "*"):
        stale.unlink()
    console.print(f"[green]local chain ready[/] at {chain.url} (chain id {dep.chain_id})")
    console.print(f"manifest: {manifest.resolve()}")
    console.print(f"escrow (mock verifier): {dep.escrow_for('mock')}")
    console.print(f"\nstart the app with:\n  BREACHZERO_DEPLOYMENT={manifest.resolve()} BREACHZERO_DB={db} \\\n"
                  "    AI_PROVIDER=scripted BREACHZERO_MARKET_PIPELINE=none breachzero serve --port 8788")
    try:
        while chain.proc and chain.proc.poll() is None:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        chain.stop()


firewall = typer.Typer(add_completion=False, help="Contract firewall: the drill, a local demo chain, the screener, "
                                                  "holds and the scoped pause.")
app.add_typer(firewall, name="firewall")
_MANIFEST_HELP = "Deployment manifest (default: BREACHZERO_FIREWALL_DEPLOYMENT, else contracts/deployments/firewall-31337.json)"


def _firewall_deployment(manifest: Optional[Path]):
    """The deployment a firewall command works on, or a clear exit when there is none."""
    from breachzero.firewall.deploy import FirewallDeployment

    dep = FirewallDeployment.load(manifest)
    if dep is None:
        console.print("[red]no firewall deployment manifest found.[/] Pass --manifest, set "
                      "BREACHZERO_FIREWALL_DEPLOYMENT, or start a local one with `breachzero firewall dev-chain`.")
        raise typer.Exit(1)
    return dep


def _firewall_guard(dep, guard: str) -> str:
    """A guard of the deployment by name (GuardedVault) or address."""
    for g in dep.guards:
        if guard.lower() in (g["name"].lower(), g["address"].lower()):
            return g["address"]
    console.print(f"[red]{guard} is not a guarded contract of this deployment.[/] Known: "
                  + ", ".join(f"{g['name']} {g['address']}" for g in dep.guards))
    raise typer.Exit(1)


def _wei(text: str) -> int:
    """`6eth`, `0.5 ETH` or a plain number of wei."""
    from decimal import Decimal, InvalidOperation

    raw = text.strip().lower().replace(" ", "")
    try:
        return int(Decimal(raw[:-3]) * 10 ** 18) if raw.endswith("eth") else int(raw, 0)
    except (ValueError, InvalidOperation):
        raise typer.BadParameter(f"{text!r} is not an amount: use wei, or a number followed by eth") from None


@firewall.command("drill")
def firewall_drill(
    pace: float = typer.Option(0.0, help="Seconds to pause after each step (0 runs flat out)"),
    out: Optional[Path] = typer.Option(None, help="Folder for the result and logs (default: runs/firewall/drill-<stamp>)"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Also show the balance changes of every transaction"),
):
    """Run the scripted firewall drill on a throwaway local chain and print what the chain did.

    Six acts: exploits against an unprotected contract and its guarded twin, legitimate traffic,
    attestations, holds and verdicts, the monitor's scoped pause, and the on-chain speed limits
    (an outflow cap, the same-block rule) with every service switched off. Exit code 2 when a
    step did not behave as the story says.
    """
    import datetime as dt

    from breachzero import events
    from breachzero.firewall import abi
    from breachzero.firewall.drill import console_sink, run_drill
    from breachzero.sandbox.workspace import ROOT
    from breachzero.tools.base import which

    if which("anvil") is None:
        console.print("[red]anvil (Foundry) is not installed.[/]")
        raise typer.Exit(1)
    if not abi.available():
        console.print("[red]the firewall contracts are not built.[/] Run `forge build` in contracts/.")
        raise typer.Exit(1)
    run_dir = out or ROOT / "runs" / "firewall" / f"drill-{dt.datetime.now():%Y%m%d-%H%M%S}"
    with events.capture(console_sink(console, verbose=verbose)):
        result = run_drill(run_dir, pace_s=pace)
    console.print(f"[dim]result and logs: {run_dir}[/]", highlight=False, soft_wrap=True)
    raise typer.Exit(0 if result.ok else 2)


@firewall.command("dev-chain")
def firewall_dev_chain(
    port: int = typer.Option(8556, help="Port for this private Anvil node (8545 and 8546 are left to the other local chains)"),
    manifest: Path = typer.Option(Path("runs/firewall/dev/firewall-31337.json"), help="Where to write the deployment manifest"),
    attesters: int = typer.Option(1, help="Size of the guards' attester set (development keys). More than 1 is for quorum mode"),
    quorum: int = typer.Option(1, help="How many of the attesters must sign an attestation"),
):
    """Start a private local chain with the firewall demo set deployed and seeded.

    Both twins of the vault and of the lender, the router, the pool, the mock feed and the flash
    lender, funded as in the drill. Writes a manifest and prints the command that starts the app
    attached to it. Stop with Ctrl+C.

    With --attesters N --quorum M the guards want M of N development attester keys, and the
    printed command starts the app with N in-process attester nodes (quorum mode).
    """
    import signal
    import socket
    import time

    from breachzero.firewall import abi
    from breachzero.firewall import deploy as D
    from breachzero.sandbox.chain import SandboxChain

    if not abi.available():
        console.print("[red]the firewall contracts are not built.[/] Run `forge build` in contracts/.")
        raise typer.Exit(1)
    if not 1 <= quorum <= attesters <= 16:
        console.print("[red]--quorum must be at least 1 and at most --attesters, and --attesters at most 16.[/]")
        raise typer.Exit(1)

    def interrupt(*_):
        raise KeyboardInterrupt

    # A plain `kill` must stop the node too, not leave it running without its parent.
    signal.signal(signal.SIGTERM, interrupt)
    # Anvil would fail to bind a taken port and the deployment would then go to whatever node is
    # listening there. Check first, and afterwards make sure the node we talk to is our own.
    with socket.socket() as probe:
        # Without this the probe also fails for a minute after a node on the port was stopped
        # (its closed connections linger); a port somebody is listening on still refuses the bind.
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            console.print(f"[red]port {port} is in use.[/] Pick another one with --port; nothing was started.")
            raise typer.Exit(1) from None
    chain = SandboxChain(port=port)
    try:
        chain.start()
        if chain.proc is None or chain.proc.poll() is not None:
            raise RuntimeError(f"anvil did not stay up on port {port}")
        w3 = chain.w3()
        members = None
        if attesters > 1:
            from breachzero.server.firewall import quorum_dev_accounts

            members = [a.address for a in quorum_dev_accounts(attesters)]
        dep = D.deploy_demo(w3, chain.url, attesters=members, quorum=quorum)
        # The screener treats a contract younger than 50 blocks as new and sends its large exits to
        # the hold path. Age the router so a routed, attested withdrawal can be shown right away.
        D.mine(w3, 55)
        path = manifest.resolve()
        dep.save(path)
        console.print(f"[green]firewall demo chain ready[/] at {chain.url} (chain id {dep.chain_id}, block {w3.eth.block_number})")
        t = Table("contract", "address")
        for name, address in dep.contracts.items():
            t.add_row(name, address)
        console.print(t)
        console.print(f"manifest: {path}", highlight=False, soft_wrap=True)
        nodes = f"BREACHZERO_FIREWALL_QUORUM_NODES={attesters} " if attesters > 1 else ""
        if attesters > 1:
            console.print(f"guards want {quorum} of {attesters} attesters (development keys): {', '.join(members)}",
                          highlight=False, soft_wrap=True)
        console.print(f"\nstart the app attached to it with:\n  {nodes}BREACHZERO_FIREWALL_DEPLOYMENT={path} breachzero serve\n"
                      f"\nor use the command line against it:\n  BREACHZERO_FIREWALL_DEPLOYMENT={path} breachzero firewall status",
                      highlight=False, soft_wrap=True)
        while chain.proc and chain.proc.poll() is None:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        chain.stop()


@firewall.command("status")
def firewall_status(manifest: Optional[Path] = typer.Option(None, help=_MANIFEST_HELP)):
    """Show what the firewall is configured to use: manifest, chain, guards, signers, artifacts."""
    import os

    from web3 import Web3

    from breachzero.firewall import abi, keys
    from breachzero.firewall import deploy as D
    from breachzero.firewall.deploy import DEFAULT_MANIFEST, FirewallDeployment
    from breachzero.firewall.verdicts import SUPPORTED_GUARD_VERSION
    from rich.table import Column

    from breachzero.tools.base import which

    t = Table("component", Column("status", overflow="fold"))
    t.add_row("contract artifacts", "[green]built[/]" if abi.available() else "[red]missing[/] (run `forge build` in contracts/)")
    t.add_row("anvil", "[green]installed[/]" if which("anvil") else "[red]missing[/] (the drill and the screener need it)")
    source = manifest or os.environ.get("BREACHZERO_FIREWALL_DEPLOYMENT") or DEFAULT_MANIFEST
    dep = FirewallDeployment.load(manifest)
    if dep is None:
        t.add_row("deployment", f"[yellow]no manifest[/] at {source} (start one with `breachzero firewall dev-chain`)")
        console.print(t)
        return
    t.add_row("manifest", dep.source)
    w3 = Web3(Web3.HTTPProvider(dep.rpc_url, request_kwargs={"timeout": 5}))
    try:
        chain_id = w3.eth.chain_id
    except Exception:
        chain_id = None
    sandbox = chain_id is not None and keys.is_sandbox(dep.rpc_url, chain_id)
    if chain_id is None:
        t.add_row("chain", f"chain {dep.chain_id} at {dep.rpc_url} ([red]unreachable[/])")
    elif chain_id != dep.chain_id:
        t.add_row("chain", f"[red]the node at {dep.rpc_url} is chain {chain_id}, the manifest says {dep.chain_id}[/]")
    else:
        t.add_row("chain", f"chain {chain_id} at {dep.rpc_url} ([green]connected[/], block {w3.eth.block_number}, "
                           + ("local sandbox: services send their own transactions" if sandbox
                              else "not the sandbox: the verdict service and the guardian only propose") + ")")
    for g in dep.guards:
        line = g["address"]
        if chain_id == dep.chain_id:
            try:
                c = D.guard(w3, g["address"])
                if not w3.eth.get_code(c.address):
                    line += " [red](no code at this address: a new chain?)[/]"
                elif (version := c.functions.guardVersion().call()) != SUPPORTED_GUARD_VERSION:
                    # An older guard's configuration decodes without an error and into the wrong fields.
                    line += (f" [red](guard version {version}; this build works with version "
                             f"{SUPPORTED_GUARD_VERSION}: deploy the demo set again with `breachzero firewall dev-chain`)[/]")
                else:
                    cfg = D.config_dict(c.functions.guardConfig().call())
                    roles = D.roles_dict(c.functions.guardRoles().call())
                    ceiling = f"at most {cfg['capCeiling'] / 10 ** 18:g} ETH" if cfg["capCeiling"] else "no ceiling"
                    line += (f"\nguard version {version}, attestation from {cfg['attestThreshold'] / 10 ** 18:g} ETH, hold from "
                             f"{cfg['holdThreshold'] / 10 ** 18:g} ETH, {'enabled' if cfg['enabled'] else '[red]disabled[/]'}"
                             f"\ncaps {cfg['txCapBps'] / 100:g}% per transaction, {cfg['blockCapBps'] / 100:g}% per block, "
                             f"{cfg['windowCapBps'] / 100:g}% per window of {cfg['windowSeconds']} s, each of the balance "
                             f"the window opened on (at least {cfg['capFloor'] / 10 ** 18:g} ETH, {ceiling})"
                             f"\nattesters {', '.join(roles['attesters'])} (quorum {roles['attesterQuorum']})"
                             f"\nverdict signer {roles['verdictSigner']}\nguardian {roles['guardian']}")
            except Exception as e:
                line += f" [red](could not be read: {type(e).__name__})[/]"
        t.add_row(f"guard {g['name']}", line)
    for role, env in keys.ENV_KEYS.items():
        if sandbox:
            t.add_row(f"{role} key", f"development key {keys.dev_account(role).address} (sandbox only)")
        else:
            t.add_row(f"{role} key", f"[green]{env} is set[/]" if os.environ.get(env) else f"[yellow]{env} is not set[/]")
    console.print(t)


@firewall.command("attest")
def firewall_attest(
    guard: str = typer.Option(..., help="Guarded contract: its name in the manifest (GuardedVault) or its address"),
    sender: str = typer.Option(..., "--from", help="msg.sender of the guarded call: the user for a direct call, "
                                                   "the router (not its user) for a routed one"),
    data: str = typer.Option(..., help="Calldata of the guarded call, 0x hex, exactly as the guard will receive it. "
                                       "For a routed call see --user"),
    value: str = typer.Option("0", help="msg.value of the call: wei, or e.g. 0.5eth"),
    user: Optional[str] = typer.Option(None, help="Routed call only: the user the router acts for. Their address is "
                                                  "appended to --data as one 32-byte word, as DemoRouter does"),
    manifest: Optional[Path] = typer.Option(None, help=_MANIFEST_HELP),
    as_json: bool = typer.Option(False, "--json", help="Print the whole decision as JSON"),
):
    """Ask the screener for an attestation and print its decision. Signing is not a transaction:
    nothing is sent. Exit code 2 when the request is declined.

    An attestation is for the account that makes the guarded call and for its exact calldata. A
    router is one account to the guard, whoever it acts for, so the demo router appends the user's
    address to the call it sends: the 36-byte withdraw(amount) call followed by the 32-byte user
    word (`DemoRouter.withdrawCallData(user, amount)`). For a routed withdrawal pass the router as
    --from and either those 68 bytes as --data, or the bare call as --data together with --user.
    The user then calls `router.withdrawAttested(amount, attestation, signatures)`. An attestation
    over the bare call matches no call the router makes.
    """
    import json

    from breachzero.firewall.attestation import routed_call_data
    from breachzero.firewall.screener import Screener
    from breachzero.policy import PolicyViolation

    dep = _firewall_deployment(manifest)
    address = _firewall_guard(dep, guard)
    try:
        if user is not None:
            data = "0x" + routed_call_data(data, user).hex()
        decision = Screener.from_deployment(dep).screen(address, sender, data, _wei(value))
    except (ValueError, PolicyViolation) as e:
        console.print(f"[red]{e}[/]")
        raise typer.Exit(1) from None
    if as_json:
        typer.echo(json.dumps(decision.to_json(), indent=2))   # plain, so it can be piped into a tool
        raise typer.Exit(0 if decision.approved else 2)
    colour = "green" if decision.approved else "yellow"
    console.print(f"[{colour}]{decision.decision}[/] {decision.function or decision.selector} on {decision.guard_name} "
                  f"for {decision.account} ({decision.latency_ms} ms)", highlight=False)
    for r in decision.reasons:
        console.print(f"  {r.code}: {r.detail}", highlight=False)
    sim = decision.simulation
    console.print(f"  simulation: {'ok' if sim.ok else 'reverted'}"
                  + (f" with {sim.revert['name']}" if sim.revert else "")
                  + f", outflow {int(sim.outflow_wei) / 10 ** 18:g} ETH, gas {sim.gas_used}", highlight=False)
    if decision.approved and user is not None:
        # The router makes the guarded call, so the calldata below would have to come from the
        # router itself. Its user hands it the attestation instead.
        console.print(f"routed call for {user}: by block {decision.attestation['maxBlock']} that user passes the "
                      f"attestation and the signatures to the router's own attested entry point (DemoRouter: "
                      f"withdrawAttested(amount, attestation, signatures)).\nattestation: "
                      f"{json.dumps(decision.attestation)}\nsignatures: {decision.signatures}",
                      highlight=False, soft_wrap=True)
    elif decision.approved:
        console.print(f"send this calldata to {decision.guard} from {decision.account} with value "
                      f"{decision.attestation['value']} wei, by block {decision.attestation['maxBlock']}:\n"
                      f"{decision.attested_calldata}", highlight=False, soft_wrap=True)
    elif decision.route == "hold":
        console.print("  the hold path is open: request a hold instead (requestWithdraw).", highlight=False)
    raise typer.Exit(0 if decision.approved else 2)


@firewall.command("holds")
def firewall_holds(manifest: Optional[Path] = typer.Option(None, help=_MANIFEST_HELP)):
    """List the pending holds of the deployment's guards (read-only)."""
    from breachzero.firewall.verdicts import VerdictService

    dep = _firewall_deployment(manifest)
    pending = VerdictService.from_deployment(dep, enabled=False).pending()
    if not pending:
        console.print("no pending holds")
        return
    t = Table("guard", "hold", "account", "amount", "scope", "forced", "release")
    for h in pending:
        when = "[green]due now[/]" if h["releasable"] else f"in {h['seconds_left']} s"
        t.add_row(h["guard_name"], str(h["hold_id"]), dep.name_of(h["account"]) or h["account"],
                  f"{int(h['amount_wei']) / 10 ** 18:g} ETH", h["scope"], "yes" if h["forced"] else "", when)
    console.print(t)


@firewall.command("finalize")
def firewall_finalize(manifest: Optional[Path] = typer.Option(None, help=_MANIFEST_HELP)):
    """Finalize every hold whose delay has passed. Anyone may do this on-chain; the payout goes to
    the hold's own account. Sends only on the local sandbox; elsewhere it prints the calls."""
    import json

    from web3 import Web3

    from breachzero.firewall import keys
    from breachzero.firewall.verdicts import VerdictService
    from breachzero.policy import assert_sandbox_rpc

    dep = _firewall_deployment(manifest)
    chain_id = Web3(Web3.HTTPProvider(dep.rpc_url, request_kwargs={"timeout": 10})).eth.chain_id
    sandbox = keys.is_sandbox(dep.rpc_url, chain_id)
    if sandbox:
        assert_sandbox_rpc(dep.rpc_url, chain_id)   # the guardrail of every sending path, checked again here
    else:
        console.print(f"[yellow]chain {chain_id} at this RPC is not the local sandbox: nothing will be sent.[/] "
                      "The calls below can be made by anyone.")
    releases = VerdictService.from_deployment(dep, enabled=False, propose_only=not sandbox).finalize_due()
    if not releases:
        console.print("no hold is due for release")
        return
    for r in releases:
        mark = "[green]sent[/]" if r["executed"] else "[yellow]not sent[/]"
        console.print(f"{mark} hold {r['hold_id']} on {r['guard_name']}: {r['outcome']}"
                      + (f" (tx {r['tx']})" if r["tx"] else ""), highlight=False)
        if r["proposed"]:
            console.print_json(json.dumps(r["proposed"]))
    raise typer.Exit(0 if all(r["executed"] for r in releases) or not sandbox else 2)


@firewall.command("pause")
def firewall_pause(
    guard: str = typer.Option(..., help="Guarded contract: its name in the manifest (GuardedVault) or its address"),
    scope: str = typer.Option(..., help="Scope to pause, e.g. withdrawals"),
    duration: int = typer.Option(900, help="Seconds; the guard caps it at its maxPauseDuration"),
    manifest: Optional[Path] = typer.Option(None, help=_MANIFEST_HELP),
):
    """Pause one scope of a guarded contract with the guardian key, for a bounded time.

    On the local sandbox the transaction is sent. On any other chain nothing is sent: the exact
    call is printed for the guard's own guardian to sign (see the signing policy in policy.py).
    """
    import json

    from web3 import Web3

    from breachzero.firewall import abi, keys
    from breachzero.firewall import deploy as D
    from breachzero.firewall.verdicts import CallFailed, proposal, send_signed
    from breachzero.policy import assert_sandbox_rpc

    dep = _firewall_deployment(manifest)
    address = _firewall_guard(dep, guard)
    w3 = Web3(Web3.HTTPProvider(dep.rpc_url, request_kwargs={"timeout": 30}))
    chain_id = w3.eth.chain_id
    contract = D.guard(w3, address)
    try:
        raw = abi.scope_bytes(scope)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from None
    known = [abi.scope_name(s) for s in contract.functions.guardScopes().call()]
    if scope not in known:
        console.print(f"[red]{scope!r} is not a scope of this guard.[/] Known: {', '.join(known)}")
        raise typer.Exit(1)
    call = proposal(contract, "guardianPause", [raw, duration], chain_id=chain_id, signer="guardian")
    if not keys.is_sandbox(dep.rpc_url, chain_id):
        console.print(f"[yellow]chain {chain_id} at this RPC is not the local sandbox: nothing was sent.[/] "
                      f"This call pauses {scope} for {duration} s once the guard's guardian signs it:")
        console.print_json(json.dumps(call))
        return
    assert_sandbox_rpc(dep.rpc_url, chain_id)
    try:
        tx = send_signed(w3, dep.rpc_url, keys.service_account("guardian", dep.rpc_url, chain_id), call["to"], call["data"])
    except CallFailed as e:
        console.print(f"[red]not paused:[/] {e}", highlight=False)
        raise typer.Exit(2) from None
    until = contract.functions.pausedUntil(raw).call()
    console.print(f"[green]paused[/] {scope} until chain time {until} (tx {tx}). It ends by itself; "
                  "the next pause of this scope is possible after the cooldown.", highlight=False)


# ------------------------------------------------------------------ firewall: later-phase pieces
def _firewall_chain(dep):
    """`(w3, chain_id, sandbox)` for a deployment, or a clear exit when its chain does not answer."""
    from web3 import Web3

    from breachzero.firewall import keys

    w3 = Web3(Web3.HTTPProvider(dep.rpc_url, request_kwargs={"timeout": 30}))
    try:
        chain_id = int(w3.eth.chain_id)
    except Exception:
        console.print(f"[red]the chain at {dep.rpc_url} did not answer.[/]")
        raise typer.Exit(1) from None
    return w3, chain_id, keys.is_sandbox(dep.rpc_url, chain_id)


def _firewall_remember(dep, name: str, address: str) -> None:
    """Add a contract this command deployed to the manifest the deployment was read from."""
    dep.contracts[name] = address
    source = Path(dep.source)
    if source.is_file():
        dep.save(source)
        console.print(f"[dim]recorded {name} in {source}[/]", highlight=False, soft_wrap=True)


def _audit_run_dir(run: str) -> Path:
    """An audit run by id (`runs/<id>`) or by its directory."""
    from breachzero.sandbox.workspace import ROOT

    d = Path(run) if Path(run).is_dir() else ROOT / "runs" / run
    if not d.is_dir():
        console.print(f"[red]{run} is neither a directory nor an audit run under runs/.[/]")
        raise typer.Exit(1)
    return d


@firewall.command("extras")
def firewall_extras(
    pace: float = typer.Option(0.0, help="Seconds to pause after each step (0 runs flat out)"),
    out: Optional[Path] = typer.Option(None, help="Folder for the result and files (default: runs/firewall/extras-<stamp>)"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Also show the balance changes of every transaction"),
):
    """Play the later-phase pieces once on a throwaway local chain and print what the chain did.

    CCIP Read, the audit record, verdicts delivered as CRE reports (through a MOCK forwarder), the
    proxy retrofit (of a test helper vault), a quorum of attester nodes, the history replay and
    the Phylax export. The summary lists what was a mock and what the run does not show. Exit
    code 2 when a step did not behave as described.
    """
    import datetime as dt

    from breachzero import events
    from breachzero.firewall import abi
    from breachzero.firewall.extras import console_sink, missing_artifacts, run_extras
    from breachzero.sandbox.workspace import ROOT
    from breachzero.tools.base import which

    if which("anvil") is None:
        console.print("[red]anvil (Foundry) is not installed.[/]")
        raise typer.Exit(1)
    missing = [] if abi.available() else ["IBreachZeroGuard"]
    missing += missing_artifacts()
    if missing:
        console.print(f"[red]the firewall contracts are not built[/] (missing: {', '.join(missing)}). "
                      "Run `forge build` in contracts/.")
        raise typer.Exit(1)
    run_dir = out or ROOT / "runs" / "firewall" / f"extras-{dt.datetime.now():%Y%m%d-%H%M%S}"
    with events.capture(console_sink(console, verbose=verbose)):
        result = run_extras(run_dir, pace_s=pace)
    console.print(f"[dim]result and files: {run_dir}[/]", highlight=False, soft_wrap=True)
    raise typer.Exit(0 if result.ok else 2)


@firewall.command("replay-history")
def firewall_replay_history(
    manifest: Optional[Path] = typer.Option(None, help=_MANIFEST_HELP),
    as_json: bool = typer.Option(False, "--json", help="Print the whole report as JSON"),
    screen: bool = typer.Option(False, "--screen", help="Put calls that need an attestation to the screener and re-send them"),
    to_block: Optional[int] = typer.Option(None, help="Last block of the history to replay (default: the latest)"),
    placement: str = typer.Option("auto", help="auto: the twin at the original address when possible; relocated: always elsewhere"),
    out: Optional[Path] = typer.Option(None, help="Also write the JSON report to this file"),
):
    """Replay everything that happened to the deployment's OpenVault against its guarded twin.

    Read-only for the chain: the replay runs on a private fork. Prints how many historically
    successful transactions the guard would have blocked, and how many would have needed an
    attestation or the hold path.
    """
    import json

    from breachzero.firewall import history as H

    dep = _firewall_deployment(manifest)
    _, chain_id, sandbox = _firewall_chain(dep)
    if not sandbox:
        console.print(f"[red]chain {chain_id} at this RPC is not the local sandbox.[/] This command replays the demo "
                      "vault with the sandbox node's own accounts as the twin's roles. For another contract, build "
                      "its twin and use `breachzero.firewall.history.replay_history`.")
        raise typer.Exit(1)
    vault = dep.contracts.get("OpenVault")
    if not vault:
        console.print("[red]the deployment has no OpenVault to replay.[/]")
        raise typer.Exit(1)
    if placement not in ("auto", "relocated"):
        raise typer.BadParameter("placement is auto or relocated")
    try:
        report = H.replay_demo_vault(dep.rpc_url, vault, to_block=to_block, screen=screen, placement=placement,
                                     labels=dict(dep.contracts))
    except (H.HistoryError, ValueError) as e:
        console.print(f"[red]the replay could not be set up:[/] {e}", highlight=False)
        raise typer.Exit(1) from None
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report.to_json(), indent=2) + "\n")
    typer.echo(json.dumps(report.to_json(), indent=2) if as_json else report.text())   # plain, so it can be piped


@firewall.command("export-phylax")
def firewall_export_phylax(
    run: str = typer.Argument(..., help="Audit run id (runs/<id>) or a run directory"),
    native_balance: str = typer.Option("multicall3", help="multicall3: read the contract's ETH balance through Multicall3; "
                                                          "skip: do not export invariants that need it"),
    as_json: bool = typer.Option(False, "--json", help="Print the manifest as JSON"),
):
    """Write a run's guard spec invariants as Phylax Credible Layer assertions.

    The assertion file and its manifest go to the run's guard/phylax/ folder. This is an export of
    text: it is not compiled against Phylax's library and not run against its network.
    """
    import json

    from breachzero.firewall.export_phylax import ExportError, export_run

    d = _audit_run_dir(run)
    if native_balance not in ("multicall3", "skip"):
        raise typer.BadParameter("native-balance is multicall3 or skip")
    try:
        result = export_run(d, native_balance=native_balance)
    except ExportError as e:
        console.print(f"[red]not exported:[/] {e}", highlight=False)
        raise typer.Exit(1) from None
    m = result.manifest
    if as_json:
        typer.echo(json.dumps(m, indent=2))
        return
    folder = d / "guard" / "phylax"
    console.print(f"[green]written[/] {folder / result.filename}", highlight=False, soft_wrap=True)
    console.print(f"        {folder / (result.filename.removesuffix('.a.sol') + '.manifest.json')}", highlight=False, soft_wrap=True)
    console.print(f"exported: {len(m['exported'])}   not exported: {len(m['not_exported'])}   "
                  f"not validated by the audit: {len(m['not_validated'])}", highlight=False)
    for item in m["exported"]:
        console.print(f"  [green]exported[/]      {item['invariant']} -> {item['assertion']}()", highlight=False)
    for item in m["not_exported"]:
        console.print(f"  [yellow]not exported[/]  {item['invariant']}: {item['reason']}", highlight=False, soft_wrap=True)
    for item in m["not_validated"]:
        console.print(f"  [dim]not validated {item['invariant']} ({item['status']})[/]", highlight=False)
    console.print("[dim]Not compiled against credible-std and not run against Phylax. Review before use.[/]")


audit_record = typer.Typer(add_completion=False, help="ERC-7512 style audit records tied to the live guard configuration.")
firewall.add_typer(audit_record, name="audit-record")


def _audit_registry(dep, registry: Optional[str]) -> Optional[str]:
    from web3 import Web3

    address = registry or dep.contracts.get("AuditRegistry")
    if address and not Web3.is_address(address):
        raise typer.BadParameter(f"{address} is not an address")
    return Web3.to_checksum_address(address) if address else None


@audit_record.command("register")
def audit_record_register(
    run: str = typer.Argument(..., help="Audit run id (runs/<id>) or a run directory with report.json and guard/guard-spec.json"),
    guard: str = typer.Option("GuardedVault", help="Guarded contract the record is for: its name in the manifest or its address"),
    registry: Optional[str] = typer.Option(None, help="AuditRegistry address (default: the manifest's; on the sandbox one is deployed)"),
    audit_uri: str = typer.Option("", help="Where the audit report can be fetched (auditUri of the record)"),
    auditor_name: str = typer.Option("BreachZero", help="Auditor name in the record"),
    manifest: Optional[Path] = typer.Option(None, help=_MANIFEST_HELP),
):
    """Sign an audit record for a finished run and register it.

    The record carries the hash of the run's report, of its guard spec and of the guard's
    configuration as the chain has it. It does not cover the contract's code. On the local
    sandbox it is signed with a development key and sent; on any other chain it is signed with
    BREACHZERO_FIREWALL_AUDITOR_KEY and the registering call is printed, not sent.
    """
    import json

    from breachzero.firewall import audit_record as AR
    from breachzero.policy import PolicyViolation

    dep = _firewall_deployment(manifest)
    address = _firewall_guard(dep, guard)
    d = _audit_run_dir(run)
    w3, chain_id, sandbox = _firewall_chain(dep)
    target = _audit_registry(dep, registry)
    try:
        if target is None:
            if not sandbox:
                console.print("[red]no audit registry is known for this deployment.[/] Pass --registry.")
                raise typer.Exit(1)
            auditor = AR.auditor_account(dep.rpc_url, chain_id)
            target = AR.deploy_registry(w3, dep.rpc_url, dep.roles["governance"], [auditor.address]).address
            console.print(f"deployed an AuditRegistry at {target} (sandbox), trusting the development auditor key "
                          f"{auditor.address}", highlight=False, soft_wrap=True)
            _firewall_remember(dep, "AuditRegistry", target)
        draft = AR.build(d, w3, address, auditor_name=auditor_name, audit_uri=audit_uri)
        out = AR.register(w3, dep.rpc_url, target, draft, sender=dep.roles.get("governance"))
    except (AR.AuditRecordError, PolicyViolation) as e:
        console.print(f"[red]not registered:[/] {e}", highlight=False, soft_wrap=True)
        raise typer.Exit(2) from None
    info = draft.to_json()
    console.print(f"record for {address} (chain {chain_id}), audit run {info['run_id']}, guard spec written for "
                  f"{info['audited_source_contract'] or 'an unnamed contract'}", highlight=False, soft_wrap=True)
    for key in ("audit_hash", "guard_spec_hash", "guard_config_hash", "digest"):
        console.print(f"  {key:<18}{info[key]}", highlight=False)
    console.print(f"  signed by         {out['auditor']}" + ("" if out["trusted"] else "  [yellow](not trusted by this registry)[/]"),
                  highlight=False)
    if out["executed"]:
        console.print(f"[green]registered[/] as record {out['index']} in {target} (tx {out['tx']})", highlight=False, soft_wrap=True)
        console.print(AR.status(w3, target, address)["reading"], highlight=False, soft_wrap=True)
    else:
        console.print(f"[yellow]chain {chain_id} at this RPC is not the local sandbox: nothing was sent.[/] Anyone can "
                      "register the signed record with this call:")
        console.print_json(json.dumps(out["proposed"]))
    console.print("[dim]A record does not cover the contract's code: nothing in it says which code runs at the address.[/]")


@audit_record.command("status")
def audit_record_status(
    guard: str = typer.Option("GuardedVault", help="Guarded contract: its name in the manifest or its address"),
    registry: Optional[str] = typer.Option(None, help="AuditRegistry address (default: the manifest's)"),
    manifest: Optional[Path] = typer.Option(None, help=_MANIFEST_HELP),
    as_json: bool = typer.Option(False, "--json", help="Print the status as JSON"),
):
    """Ask the registry whether the live guard configuration is the audited one (read-only).

    Exit code 0 when it matches, 2 when it does not or there is no trusted record.
    """
    import json

    from breachzero.firewall import audit_record as AR

    dep = _firewall_deployment(manifest)
    address = _firewall_guard(dep, guard)
    w3, _, _ = _firewall_chain(dep)
    target = _audit_registry(dep, registry)
    if target is None:
        console.print("[red]no audit registry is known for this deployment.[/] Pass --registry, or register a record first.")
        raise typer.Exit(1)
    state = AR.status(w3, target, address)
    if as_json:
        typer.echo(json.dumps(state, indent=2))
        raise typer.Exit(0 if state["config_matches"] else 2)
    colour = "green" if state["config_matches"] else "yellow"
    console.print(f"[{colour}]{'matches' if state['config_matches'] else 'does not match'}[/]  {state['reading']}",
                  highlight=False, soft_wrap=True)
    console.print(f"  records {state['records']}, trusted record: {'#' + str(state['index']) if state['trusted'] else 'none'}",
                  highlight=False)
    if state["record"]:
        r = state["record"]
        console.print(f"  auditor {r['auditor']} ({r['auditor_key']}), issued at {r['issued_at']}", highlight=False)
        console.print(f"  audit hash        {r['audit_hash']}\n  guard spec hash   {r['guard_spec_hash']}", highlight=False)
    console.print(f"  audited config    {state['audited_config_hash']}\n  live config       {state['live_config_hash']}",
                  highlight=False)
    if state["pending_config_hash"]:
        console.print(f"  pending config    {state['pending_config_hash']}"
                      + (" (the audited one)" if state["pending_matches"] else " (not the audited one)")
                      + (", expired: it was not applied in time and has to be scheduled again"
                         if state.get("pending_expired") else ""), highlight=False)
    console.print("[dim]Not covered by a record: " + "; ".join(state["does_not_cover"][:2]) + ".[/]", highlight=False, soft_wrap=True)
    raise typer.Exit(0 if state["config_matches"] else 2)


ccip_app = typer.Typer(add_completion=False, help="EIP-3668 (CCIP Read): an attestation through a lookup contract and the gateway.")
firewall.add_typer(ccip_app, name="ccip")


@ccip_app.command("deploy-lookup")
def ccip_deploy_lookup(
    gateway: str = typer.Option(..., help="Base URL of the app that serves the gateway, e.g. http://127.0.0.1:8797"),
    manifest: Optional[Path] = typer.Option(None, help=_MANIFEST_HELP),
):
    """Deploy an AttestationLookup that points at a gateway. Sandbox only.

    The contract gets the gateway's GET and POST URL templates and is recorded in the manifest;
    attach the app again (POST /api/firewall/live/attach) so its gateway serves that sender.
    """
    from breachzero.firewall import abi
    from breachzero.firewall import ccip as C
    from breachzero.policy import assert_sandbox_rpc

    dep = _firewall_deployment(manifest)
    w3, chain_id, sandbox = _firewall_chain(dep)
    urls = C.url_templates(gateway)
    if not sandbox:
        console.print(f"[yellow]chain {chain_id} at this RPC is not the local sandbox: nothing was deployed.[/] Deploy "
                      "AttestationLookup(owner, urls) yourself, with these URL templates:")
        for url in urls:
            console.print(f"  {url}", highlight=False, soft_wrap=True)
        return
    assert_sandbox_rpc(dep.rpc_url, chain_id)
    owner = dep.roles["governance"]
    factory = w3.eth.contract(abi=abi.abi("AttestationLookup"), bytecode=abi.bytecode("AttestationLookup"))
    receipt = w3.eth.wait_for_transaction_receipt(factory.constructor(owner, urls).transact({"from": owner}))
    if receipt["status"] != 1:
        console.print("[red]deploying AttestationLookup failed.[/]")
        raise typer.Exit(2)
    console.print(f"[green]deployed[/] AttestationLookup at {receipt['contractAddress']}, owner {owner}", highlight=False)
    for url in urls:
        console.print(f"  {url}", highlight=False, soft_wrap=True)
    _firewall_remember(dep, "AttestationLookup", receipt["contractAddress"])


@ccip_app.command("read")
def ccip_read(
    guard: str = typer.Option(..., help="Guarded contract: its name in the manifest (GuardedVault) or its address"),
    sender: str = typer.Option(..., "--from", help="msg.sender of the guarded call"),
    data: str = typer.Option(..., help="Calldata of the guarded call, 0x hex"),
    value: str = typer.Option("0", help="msg.value of the call: wei, or e.g. 0.5eth"),
    lookup: Optional[str] = typer.Option(None, help="AttestationLookup address (default: the manifest's)"),
    use_web3: bool = typer.Option(False, "--web3", help="Let web3.py's own EIP-3668 client do the lookup instead of doing it by hand"),
    send: bool = typer.Option(False, "--send", help="Sandbox only: send the returned calldata from the account"),
    manifest: Optional[Path] = typer.Option(None, help=_MANIFEST_HELP),
):
    """Follow a lookup the way a wallet library does: lookup reverts, the gateway answers, the
    callback returns calldata. Nothing is sent without --send. Exit code 2 when the lookup ends
    without calldata (the gateway declined, or the contract refused its answer)."""
    from web3 import Web3

    from breachzero.firewall import ccip as C
    from breachzero.firewall.abi import decode_error, describe_error

    dep = _firewall_deployment(manifest)
    address = _firewall_guard(dep, guard)
    w3, chain_id, sandbox = _firewall_chain(dep)
    target = lookup or dep.contracts.get("AttestationLookup")
    if not target or not Web3.is_address(target):
        console.print("[red]no AttestationLookup is known for this deployment.[/] Pass --lookup, or deploy one with "
                      "`breachzero firewall ccip deploy-lookup`.")
        raise typer.Exit(1)
    if not Web3.is_address(sender):
        raise typer.BadParameter(f"{sender} is not an address")
    amount = _wei(value)
    try:
        if use_web3:
            # web3.py refuses plain http and loopback gateways; both are lifted on the sandbox only.
            calldata = C.resolve_with_web3(dep.rpc_url, target, address, sender, data, amount,
                                           allow_http=sandbox, loopback=sandbox)
            how = f"web3.py {C.web3_client_facts()['web3_version']} (its own EIP-3668 client"
            how += ", loopback gateway check lifted)" if sandbox else ")"
        else:
            found = C.resolve(w3, target, address, sender, data, amount)
            calldata, how = found.calldata, f"by hand: {found.method} {found.url} -> {found.status}"
    except C.LookupFailed as e:
        console.print(f"[yellow]no calldata:[/] {e}", highlight=False, soft_wrap=True)
        for r in (e.body or {}).get("reasons", []):
            console.print(f"  {r['code']}: {r['detail']}", highlight=False, soft_wrap=True)
        if (e.body or {}).get("route") == "hold":
            console.print("  the hold path is open: request a hold instead (requestWithdraw).", highlight=False)
        raise typer.Exit(2) from None
    except Exception as e:      # web3's client: an HTTP 4xx, no reachable gateway, a callback that refused
        console.print(f"[yellow]no calldata:[/] {type(e).__name__}: {e}", highlight=False, soft_wrap=True)
        raise typer.Exit(2) from None
    console.print(f"[green]resolved[/] {how}", highlight=False, soft_wrap=True)
    if not send:
        console.print(f"send this calldata to {address} from {Web3.to_checksum_address(sender)} with value {amount} wei:\n"
                      f"{calldata}", highlight=False, soft_wrap=True)
        return
    if not sandbox:
        console.print(f"[yellow]chain {chain_id} at this RPC is not the local sandbox: nothing was sent.[/] The account "
                      f"sends this calldata to {address} itself:\n{calldata}", highlight=False, soft_wrap=True)
        return
    account = Web3.to_checksum_address(sender)
    if account not in w3.eth.accounts:
        console.print(f"[red]{account} is not one of the sandbox node's own accounts, so it cannot be sent from here.[/]")
        raise typer.Exit(1)
    tx_hash = w3.eth.send_transaction({"from": account, "to": address, "data": calldata, "value": amount, "gas": 3_000_000})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    if receipt["status"] == 1:
        console.print(f"[green]mined[/] in block {receipt['blockNumber']} (tx {Web3.to_hex(tx_hash)})", highlight=False)
        return
    trace = w3.provider.make_request("debug_traceTransaction", [Web3.to_hex(tx_hash), {"tracer": "callTracer"}])
    console.print(f"[red]reverted[/] with {describe_error(decode_error((trace.get('result') or {}).get('output')))}",
                  highlight=False)
    raise typer.Exit(2)


cre_app = typer.Typer(add_completion=False, help="Hold verdicts delivered as Chainlink CRE reports. The forwarder "
                                                 "these commands deploy and use is a MOCK (a test helper).")
firewall.add_typer(cre_app, name="cre")


@cre_app.command("setup")
def cre_setup(
    guard: str = typer.Option("GuardedVault", help="Guarded contract: its name in the manifest or its address"),
    warp: bool = typer.Option(False, "--warp", help="Move the sandbox clock past the configuration delay and apply the change"),
    manifest: Optional[Path] = typer.Option(None, help=_MANIFEST_HELP),
):
    """Make a CREVerdictReceiver the guard's verdict signer, behind a MOCK forwarder. Sandbox only.

    Deploys the mock forwarder and the receiver (once; they are recorded in the manifest) and
    schedules the roles change through the guard's timelock. The change can be applied after the
    configuration delay: run the command again then, or pass --warp to move the sandbox clock.
    After it, the verdict key can no longer approve or cancel a hold; `cre deliver` can.
    """
    from web3 import Web3

    from breachzero.firewall import audit_record as AR
    from breachzero.firewall import cre as CRE
    from breachzero.firewall import deploy as D
    from breachzero.policy import assert_sandbox_rpc

    dep = _firewall_deployment(manifest)
    address = _firewall_guard(dep, guard)
    w3, chain_id, sandbox = _firewall_chain(dep)
    if not sandbox:
        console.print(f"[red]chain {chain_id} at this RPC is not the local sandbox: nothing was sent.[/] These commands "
                      "deploy a MOCK forwarder. On a real chain the receiver is deployed against Chainlink's forwarder "
                      "and the guard's own governance schedules the roles change.")
        raise typer.Exit(1)
    assert_sandbox_rpc(dep.rpc_url, chain_id)
    gov = dep.roles["governance"]
    console.print(f"[yellow]{CRE.MOCK_FORWARDER_KIND}[/]", highlight=False, soft_wrap=True)
    forwarder, receiver = dep.contracts.get(CRE.MOCK_FORWARDER), dep.contracts.get(CRE.RECEIVER)
    if not (forwarder and receiver and w3.eth.get_code(Web3.to_checksum_address(receiver))
            and CRE.receiver_contract(w3, receiver).functions.servesGuard(address).call()):
        forwarder = CRE.deploy_mock_forwarder(w3, dep.rpc_url, gov).address
        receiver = CRE.deploy_receiver(w3, dep.rpc_url, gov, forwarder, CRE.Workflow(owner=gov), [address]).address
        console.print(f"deployed MockKeystoneForwarder (MOCK) at {forwarder}\ndeployed CREVerdictReceiver at {receiver}",
                      highlight=False)
        _firewall_remember(dep, CRE.MOCK_FORWARDER, forwarder)
        _firewall_remember(dep, CRE.RECEIVER, receiver)
    contract = D.guard(w3, address)
    if D.roles_dict(contract.functions.guardRoles().call())["verdictSigner"] == Web3.to_checksum_address(receiver):
        console.print(f"[green]the receiver already is the verdict signer of {guard}.[/]", highlight=False)
        return
    config, roles = CRE.handover_arguments(w3, address, receiver)
    wanted = AR.guard_config_hash(config, roles)
    pending, eta = contract.functions.pendingConfig().call()
    # Guard v2 applies a scheduled change only within 14 days of its eta. One that was left longer
    # stays pending and can never be applied, so it is scheduled again, which restarts its delay.
    expired = bytes(pending) == wanted and AR.scheduled_change(w3, address)["expired"]
    if expired:
        console.print("the roles change scheduled earlier was not applied in time and has expired; scheduling it again",
                      highlight=False)
    if bytes(pending) != wanted or expired:
        D.send(w3, contract.functions.scheduleConfig(config, roles), gov)
        pending, eta = contract.functions.pendingConfig().call()
        console.print(f"scheduled the roles change (verdict signer: the receiver); it can be applied at chain time {eta}",
                      highlight=False)
    now = int(w3.eth.get_block("latest")["timestamp"])
    if now < int(eta):
        if not warp:
            console.print(f"{int(eta) - now} s of the configuration delay are left. Run this again afterwards, or pass "
                          "--warp to move the sandbox clock.", highlight=False)
            return
        D.warp(w3, int(eta) - now)
        console.print(f"moved the sandbox clock forward {int(eta) - now} s", highlight=False)
    D.send(w3, contract.functions.applyConfig(config, roles), gov)
    console.print(f"[green]applied:[/] the verdict signer of {guard} is the receiver {receiver}. The verdict key has no "
                  "say over holds any more.", highlight=False, soft_wrap=True)


@cre_app.command("deliver")
def cre_deliver(
    from_block: int = typer.Option(0, help="First block to look for holds in"),
    manifest: Optional[Path] = typer.Option(None, help=_MANIFEST_HELP),
):
    """Judge the pending holds and deliver each approve or cancel as a report through the MOCK forwarder.

    The verdict service decides exactly as it always does and sends nothing itself. On the local
    sandbox the report goes through the mock forwarder; on any other chain nothing is sent and
    the report is printed.
    """
    import json

    from breachzero.firewall import cre as CRE

    dep = _firewall_deployment(manifest)
    _, chain_id, sandbox = _firewall_chain(dep)
    forwarder, receiver = dep.contracts.get(CRE.MOCK_FORWARDER), dep.contracts.get(CRE.RECEIVER)
    if not (forwarder and receiver):
        console.print("[red]the deployment has no report receiver.[/] Run `breachzero firewall cre setup` first.")
        raise typer.Exit(1)
    console.print(f"[yellow]{CRE.MOCK_FORWARDER_KIND}[/]", highlight=False, soft_wrap=True)
    verdicts = CRE.CreVerdictRunner.from_deployment(dep, forwarder, receiver, start_block=from_block).poll()
    if not verdicts:
        console.print("no pending hold to rule on")
        return
    failed = False
    for v in verdicts:
        d = v["delivery"]
        # "propose_only" is the service saying it sent nothing itself, which is the point here.
        codes = ", ".join(r["code"] for r in v["reasons"] if r["code"] != "propose_only")
        line = f"hold {v['hold_id']} on {v['guard_name']}: verdict {v['verdict']} ({codes})"
        if d is None:
            console.print(f"[dim]left[/]      {line}", highlight=False, soft_wrap=True)
        elif d["proposed"]:
            console.print(f"[yellow]not sent[/]  {line}. {d['proposed']['note']}", highlight=False, soft_wrap=True)
            console.print_json(json.dumps({"report": d["report"], "receiver": d["receiver"]}))
        elif d["delivered"]:
            console.print(f"[green]delivered[/] {line} (tx {d['tx']})"
                          + (f", paid out (tx {d['finalize_tx']})" if d["finalize_tx"] else ""), highlight=False, soft_wrap=True)
        else:
            failed = True
            console.print(f"[red]rejected[/]  {line}: {d['rejected_text']} (tx {d['tx']})", highlight=False, soft_wrap=True)
    raise typer.Exit(2 if failed and sandbox else 0)


if __name__ == "__main__":
    app()
