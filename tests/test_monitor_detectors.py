import pytest
from web3 import Web3

from breachzero.monitor import detectors as D
from breachzero.models import Severity
from breachzero.tools.base import which

V = "0x" + "11" * 20
ATT = "0x" + "22" * 20
BOT = "0x" + "33" * 20
ADMIN = "0x" + "44" * 20
FACTORY = "0x" + "55" * 20
TH = {"outflow_pct": 20.0, "outflow_eth": 100.0, "zscore": 4.0, "failed_tx_burst": 3,
      "burst_window_blocks": 20, "correlation_window_blocks": 50, "fresh_contract_blocks": 50,
      "drain_window_blocks": 25, "drain_pct": 30.0, "drain_min_txs": 3}
ETH = 10**18


def ctx(**kw):
    w = D.WatchedContract(address=V, trusted_admins={ADMIN},
                          privileged_selectors={D.selector("setFeeRecipient(address)"): "setFeeRecipient(address)"})
    base = dict(chain_id=31337, block=10, tx={"hash": "0x" + "ab" * 32, "from": ATT, "to": V, "input": "0x"},
                receipt={"status": 1, "logs": []}, trace=None, watched=w)
    base.update(kw)
    return D.TxContext(**base)


def test_reentrancy_detected_only_for_nested_entry():
    trace = {"from": ATT, "to": BOT, "type": "CALL", "calls": [
        {"from": BOT, "to": V, "type": "CALL", "calls": [
            {"from": V, "to": BOT, "type": "CALL", "value": "0xde0b6b3a7640000", "calls": [
                {"from": BOT, "to": V, "type": "CALL"}]}]}]}
    alerts = D.reentrancy_trace(ctx(trace=trace, native_out=10**18), D.MonitorState(), TH)
    assert alerts and alerts[0].severity == Severity.CRITICAL
    flat = {"from": ATT, "to": V, "type": "CALL", "calls": [{"from": V, "to": ATT, "type": "CALL"}]}
    assert D.reentrancy_trace(ctx(trace=flat), D.MonitorState(), TH) == []


def test_untrusted_privileged_call_and_probe():
    data = D.selector("setFeeRecipient(address)") + "00" * 32
    ok = D.privileged_calls(ctx(tx={"hash": "0x01", "from": ATT, "to": V, "input": data}), D.MonitorState(), TH)
    assert ok[0].severity == Severity.CRITICAL
    failed = D.privileged_calls(ctx(tx={"hash": "0x02", "from": ATT, "to": V, "input": data},
                                    receipt={"status": 0, "logs": []}), D.MonitorState(), TH)
    assert failed[0].severity == Severity.MEDIUM
    trusted = D.privileged_calls(ctx(tx={"hash": "0x03", "from": ADMIN, "to": V, "input": data}), D.MonitorState(), TH)
    assert trusted == []


def test_outflow_thresholds():
    st = D.MonitorState()
    small = D.value_outflow(ctx(native_out=10**17, balance_before=100 * 10**18), st, TH)
    assert small == []
    big = D.value_outflow(ctx(native_out=60 * 10**18, balance_before=100 * 10**18), st, TH)
    assert big and big[0].severity == Severity.CRITICAL


def test_failed_burst_and_correlation():
    st = D.MonitorState()
    fired = []
    for b in (10, 11, 12):
        fired += D.failed_tx_burst(ctx(block=b, receipt={"status": 0, "logs": []}), st, TH)
    assert len(fired) == 1
    alerts = [D._alert(ctx(), "a", Severity.HIGH, "t", "b", {}, []),
              D._alert(ctx(), "b", Severity.HIGH, "t", "b", {}, []),
              D._alert(ctx(), "c", Severity.HIGH, "t", "b", {}, [])]
    out = D.correlate(alerts, ctx(), st, TH)
    assert any(a.detector == "correlated_sequence" for a in out)


def test_privileged_event_new_untrusted_owner():
    log = {"address": V, "topics": [D.sig_topic("OwnershipTransferred(address,address)"),
                                    "0x" + "00" * 12 + ADMIN[2:], "0x" + "00" * 12 + ATT[2:]]}
    alerts = D.privileged_events(ctx(tx={"hash": "0x04", "from": ADMIN, "to": V},
                                     receipt={"status": 1, "logs": [log]}), D.MonitorState(), TH)
    assert alerts[0].severity == Severity.CRITICAL and alerts[0].evidence["new_party"] == ATT


# ------------------------------------------------------------- attack_contract_deployed
PUSH20_V = "73" + V[2:]
RECEIVE_FLASH_LOAN = "receiveFlashLoan(address[],uint256[],uint256[],bytes)"


def push4(sig):
    return "63" + D.selector(sig)[2:]


def deployment(runtime="", init="", deployer=ATT, sender=ATT, address=BOT, kind="transaction"):
    made = D.Creation(deployer=deployer, address=address, init_code=bytes.fromhex(init),
                      runtime_code=bytes.fromhex(runtime), kind=kind)
    return ctx(tx={"hash": "0x" + "cd" * 32, "from": sender, "to": None, "input": "0x"}, creations=[made])


def test_attack_contract_deployed_severity_and_evidence():
    st = D.MonitorState()
    # Hard-coded vault address plus a flash-loan callback in the dispatcher: the stronger signal.
    runtime = push4(RECEIVE_FLASH_LOAN) + "14" + PUSH20_V + "00"
    [a] = D.attack_contract_deployed(deployment(runtime, init="6000" + runtime), st, TH)
    assert (a.detector, a.severity, a.contract) == ("attack_contract_deployed", Severity.HIGH, V)
    assert a.transactions == ["0x" + "cd" * 32]
    assert a.evidence == {
        "tx_from": ATT, "tx_to": None, "deployer": ATT, "created_address": BOT, "creation_tx": "0x" + "cd" * 32,
        "creation_kind": "transaction", "runtime_code_size": len(runtime) // 2, "reference_in": "both",
        "flash_loan_callbacks": [RECEIVE_FLASH_LOAN]}
    assert "not proof of an attack" in a.suspected_behavior

    # The vault only arrives as a constructor argument that is kept in storage: init code only.
    [b] = D.attack_contract_deployed(deployment("600000", init="600000" + "00" * 12 + V[2:]), st, TH)
    assert (b.severity, b.evidence["reference_in"], b.evidence["flash_loan_callbacks"]) == (Severity.MEDIUM, "init_code", [])

    # Selector bytes inside a longer push are data, not a function the contract dispatches on.
    data_only = "7f" + D.selector(RECEIVE_FLASH_LOAN)[2:] + "00" * 28 + PUSH20_V
    [c] = D.attack_contract_deployed(deployment(data_only), st, TH)
    assert (c.severity, c.evidence["reference_in"], c.evidence["flash_loan_callbacks"]) == (Severity.MEDIUM, "runtime_code", [])

    # A flash-loan bot that does not name the watched contract is none of our business.
    assert D.attack_contract_deployed(deployment(push4(RECEIVE_FLASH_LOAN) + "73" + ATT[2:]), st, TH) == []


def test_attack_contract_deployed_ignores_expected_deployers():
    st = D.MonitorState()
    assert D.attack_contract_deployed(deployment(PUSH20_V, deployer=ADMIN, sender=ADMIN), st, TH) == []
    # A trusted admin deploying through a factory, and the watched contract creating its own children.
    assert D.attack_contract_deployed(deployment(PUSH20_V, deployer=FACTORY, sender=ADMIN, kind="CREATE2"), st, TH) == []
    assert D.attack_contract_deployed(deployment(PUSH20_V, deployer=V, kind="CREATE"), st, TH) == []
    assert D.attack_contract_deployed(deployment(PUSH20_V, address=V), st, TH) == []
    # The same factory used by an unknown account is reported, with both parties in the evidence.
    [a] = D.attack_contract_deployed(deployment(PUSH20_V, deployer=FACTORY, sender=ATT, kind="CREATE2"), st, TH)
    assert (a.evidence["deployer"], a.evidence["tx_from"], a.evidence["creation_kind"]) == (FACTORY, ATT, "CREATE2")


def test_creations_in_trace_skips_what_a_revert_undid():
    kept = {"from": FACTORY, "to": BOT, "type": "CREATE2", "input": "0x6000" + PUSH20_V, "output": "0x" + PUSH20_V}
    lost = {"from": FACTORY, "to": ADMIN, "type": "CREATE", "input": "0x00", "output": "0x00"}
    trace = {"from": ATT, "to": FACTORY, "type": "CALL", "calls": [
        kept, {"from": FACTORY, "to": V, "type": "CALL", "error": "execution reverted", "calls": [lost]}]}
    [made] = D.creations_in_trace(trace)
    assert (made.deployer, made.address, made.kind) == (FACTORY, BOT, "CREATE2")
    assert D.creation_reference(made, V) == "both" and D.creation_reference(made, ATT) is None
    # A deployment transaction is the root frame; a failed one created nothing.
    root = {"from": ATT, "to": BOT, "type": "CREATE", "input": "0x00", "output": "0x" + PUSH20_V}
    assert [(m.kind, D.creation_reference(m, V)) for m in D.creations_in_trace(root)] == [("transaction", "runtime_code")]
    assert D.creations_in_trace({**root, "error": "out of gas"}) == [] and D.creations_in_trace(None) == []


# ------------------------------------------------------------------------ outflow_burst
def outflow(block, eth, n, sender=ATT, balance=100, **kw):
    return ctx(block=block, native_out=int(eth * ETH), balance_before=balance * ETH,
               tx={"hash": f"0x{n:064x}", "from": sender, "to": V, "input": "0x"}, **kw)


def test_outflow_burst_fires_once_for_an_accumulated_drain():
    st = D.MonitorState()
    # 12% of the balance per transaction: none of them is remarkable on its own.
    assert all(D.value_outflow(outflow(10 + i, 12, i), D.MonitorState(), TH) == [] for i in range(3))
    assert D.outflow_burst(outflow(10, 12, 1), st, TH) == []
    assert D.outflow_burst(outflow(11, 12, 2, sender=BOT), st, TH) == []
    [a] = D.outflow_burst(outflow(12, 12, 3), st, TH)
    assert (a.detector, a.severity, a.block_number) == ("outflow_burst", Severity.CRITICAL, 12)
    assert a.transactions == [f"0x{n:064x}" for n in (1, 2, 3)]
    ev = a.evidence
    assert (ev["tx_count"], ev["wei_out_total"], ev["balance_window_start_wei"]) == (3, str(36 * ETH), str(100 * ETH))
    assert ev["pct_of_balance"] == pytest.approx(36.0) and (ev["from_block"], ev["to_block"]) == (10, 12)
    assert ev["senders"] == [ATT, BOT] and ev["wei_out_by_sender"] == {ATT: str(24 * ETH), BOT: str(12 * ETH)}
    assert [o["tx"] for o in ev["outflows"]] == a.transactions and ev["largest_tx_wei"] == str(12 * ETH)
    # The burst goes on: still above the threshold, but it has been reported already.
    assert D.outflow_burst(outflow(13, 12, 4), st, TH) == []
    assert D.outflow_burst(outflow(14, 12, 5), st, TH) == []


def test_outflow_burst_stays_quiet_below_thresholds():
    burst = lambda *flows: [a for f in flows for a in D.outflow_burst(f, st, TH)]
    st = D.MonitorState()
    assert burst(outflow(10, 9, 1), outflow(11, 9, 2), outflow(12, 9, 3)) == []     # 27% in three transactions
    st = D.MonitorState()
    assert burst(outflow(10, 40, 1), outflow(11, 40, 2)) == []                      # 80%, but only two
    st = D.MonitorState()
    assert burst(outflow(10, 95, 1)) == []                                          # value_outflow's case
    st = D.MonitorState()
    assert burst(outflow(10, 12, 1), outflow(11, 12, 2), outflow(40, 12, 3)) == []  # not within 25 blocks
    st = D.MonitorState()
    reverted = outflow(12, 12, 3, receipt={"status": 0, "logs": []})
    assert burst(outflow(10, 12, 1), outflow(11, 12, 2), reverted) == []            # a revert moved nothing
    st = D.MonitorState()
    assert burst(outflow(10, 12, 1), outflow(11, 12, 2), outflow(11, 12, 2)) == []  # same transaction seen twice


def test_outflow_burst_rearms_after_the_burst_is_over():
    st = D.MonitorState()
    fired = [a.block_number for b in (10, 11, 12, 13, 50, 51, 52, 53)
             for a in D.outflow_burst(outflow(b, 12, b), st, TH)]
    assert fired == [12, 52]  # the first burst left the window, so the second one is a new event
    # A drain that never stops is reported again once per window, not on every transaction.
    st = D.MonitorState()
    fired = [a.block_number for b in range(10, 61) for a in D.outflow_burst(outflow(b, 2, b), st, TH)]
    assert fired == [24, 49]


def test_new_thresholds_and_switch_are_configurable(tmp_path):
    from breachzero.monitor.watcher import DEFAULT_THRESHOLDS, MonitorConfig
    from breachzero.sandbox.workspace import ROOT

    cfg = MonitorConfig.load(None, rpc="http://127.0.0.1:1", contracts=[V])
    assert cfg.watch_deployments and not cfg.trace_all_txs
    assert [cfg.thresholds[k] for k in ("drain_window_blocks", "drain_pct", "drain_min_txs")] == [25, 30.0, 3]
    rules = tmp_path / "monitor.yaml"
    rules.write_text("watch_deployments: false\nthresholds: {drain_pct: 50}\n")
    custom = MonitorConfig.load(rules, rpc="http://127.0.0.1:1", contracts=[V])
    assert not custom.watch_deployments and (custom.thresholds["drain_pct"], custom.thresholds["drain_min_txs"]) == (50, 3)
    # The example file documents every threshold at its default value.
    assert MonitorConfig.load(ROOT / "config/monitor.example.yaml", rpc="http://127.0.0.1:1",
                              contracts=[]).thresholds == DEFAULT_THRESHOLDS


# ---------------------------------------------------------------- on a real sandbox chain
@pytest.mark.skipif(which("anvil") is None or which("forge") is None, reason="needs anvil and forge")
def test_bot_deployment_and_withdrawal_burst_on_sandbox_chain(tmp_path):
    from breachzero.monitor.watcher import Monitor, MonitorConfig
    from breachzero.sandbox.chain import SandboxChain
    from breachzero.sandbox.workspace import ROOT, Workspace
    from breachzero.tools import foundry

    ws = Workspace.create(tmp_path, [ROOT / "examples/contracts/CommunityVault.sol",
                                     ROOT / "examples/monitor/RedepositBot.sol"])
    tr, log = foundry.build(ws.path)
    assert tr.ok, log[-800:]
    with SandboxChain() as chain:
        w3 = chain.w3()
        admin, member, attacker = w3.eth.accounts[:3]  # the chain's deployer, user and attacker roles
        vault = Web3.to_checksum_address(chain.deploy(ws.path, "src/CommunityVault.sol:CommunityVault")["address"])
        first = w3.eth.block_number + 1

        def call(sig, *args, value=0):
            data = D.selector(sig) + "".join(f"{a:064x}" for a in args)
            w3.eth.wait_for_transaction_receipt(
                w3.eth.send_transaction({"from": member, "to": vault, "data": data, "value": value}))

        # RedepositBot takes the vault as a constructor argument and keeps it as an immutable.
        bot = chain.deploy(ws.path, "src/RedepositBot.sol:RedepositBot", [vault], role="attacker")
        chain.deploy(ws.path, "src/RedepositBot.sol:RedepositBot", [vault])  # same code from the trusted admin
        call("deposit()", value=10 * ETH)
        for _ in range(4):
            call("withdraw(uint256)", 12 * ETH // 10)  # 12 to 19% of the balance each time
        last = w3.eth.block_number

        def watch(**switches):
            cfg = MonitorConfig.load(None, rpc=chain.url, contracts=[vault], alerts_file=tmp_path / "alerts.jsonl",
                                     **switches)
            cfg.contracts[0].trusted_admins = {admin.lower()}
            mon = Monitor(cfg)
            for n in range(first, last + 1):
                mon.process_block(n)
            return mon.alerts

        assert [a.detector for a in watch(watch_deployments=False)] == ["outflow_burst"]
        for traced in (False, True):  # the deployment is found through its receipt, then through its trace
            alerts = watch(trace_all_txs=traced)
            assert sorted(a.detector for a in alerts) == ["attack_contract_deployed", "outflow_burst"]
            deployed, burst = sorted(alerts, key=lambda a: a.detector)
            ev = deployed.evidence
            assert deployed.severity == Severity.MEDIUM and deployed.contract == vault
            assert (ev["deployer"], ev["created_address"], ev["creation_tx"]) == (
                attacker.lower(), bot["address"].lower(), bot["tx"])
            assert ev["reference_in"] == "both" and ev["flash_loan_callbacks"] == []
            assert ev["runtime_code_size"] == len(w3.eth.get_code(Web3.to_checksum_address(bot["address"])))
            assert burst.severity == Severity.CRITICAL and len(burst.transactions) == 3
            assert burst.evidence["wei_out_total"] == str(36 * ETH // 10)
            assert burst.evidence["balance_window_start_wei"] == str(10 * ETH)


def test_reverted_transfers_and_read_only_reentry_are_not_counted():
    """A reverted parent undoes its children's transfers, and a STATICCALL back in is not a re-entry."""
    from breachzero.monitor.watcher import Monitor

    vault, bot = "0x" + "aa" * 20, "0x" + "bb" * 20
    pay = {"type": "CALL", "from": vault, "to": bot, "value": hex(10 ** 18), "calls": []}
    reverted = {"type": "CALL", "from": bot, "to": vault, "value": "0x0", "error": "execution reverted", "calls": [pay]}
    assert Monitor._native_flows(reverted, vault)[:2] == (0, 0)
    assert Monitor._native_flows({**reverted, "error": None}, vault)[:2] == (10 ** 18, 0)

    def trace(kind):
        peek = {"type": kind, "from": bot, "to": vault, "value": "0x0", "calls": []}
        return {"type": "CALL", "from": bot, "to": vault, "value": "0x0",
                "calls": [{**pay, "calls": [peek]}]}

    def alerts(kind):
        ctx = D.TxContext(chain_id=31337, block=5, tx={"hash": "0x01", "from": bot, "to": vault}, receipt={"status": 1, "logs": []},
                          trace=trace(kind), watched=D.WatchedContract(address=vault), native_out=10 ** 18)
        return D.reentrancy_trace(ctx, D.MonitorState(), {})

    assert alerts("STATICCALL") == []
    assert [a.detector for a in alerts("CALL")] == ["reentrancy_pattern"]


def test_a_proxy_calling_itself_is_not_a_reentry():
    """Behind a proxy the implementation sits between the contract and its call to itself."""
    proxy, logic, user, bot = ("0x" + c * 20 for c in ("aa", "cc", "dd", "bb"))

    def alerts(inner):
        # user -> proxy -(delegatecall)-> logic -> inner
        trace = {"type": "CALL", "from": user, "to": proxy, "value": "0x0", "calls": [
            {"type": "DELEGATECALL", "from": proxy, "to": logic, "value": "0x0", "calls": [inner]}]}
        ctx = D.TxContext(chain_id=31337, block=5, tx={"hash": "0x02", "from": user, "to": proxy},
                          receipt={"status": 1, "logs": []}, trace=trace, watched=D.WatchedContract(address=proxy))
        return [a.detector for a in D.reentrancy_trace(ctx, D.MonitorState(), {})]

    # The proxy delegatecalls its own address (what `attestedCall` does): nobody re-entered it.
    assert alerts({"type": "DELEGATECALL", "from": proxy, "to": proxy, "value": "0x0", "calls": []}) == []
    assert alerts({"type": "CALL", "from": proxy, "to": proxy, "value": "0x0", "calls": []}) == []
    # Another contract, paid by the proxy, calls back in: that is a re-entry.
    back = {"type": "CALL", "from": bot, "to": proxy, "value": "0x0", "calls": []}
    assert alerts({"type": "CALL", "from": proxy, "to": bot, "value": "0x1", "calls": [back]}) == ["reentrancy_pattern"]
