/**
 * The scope pact: which setup and which invariants (with their reward tiers) the audit is bound
 * to. The controller prepares it, signs it (EIP-712) and registers its hashes on the escrow.
 */
import { ArrowDown, ArrowUp, Plus, X } from "lucide-react";
import { useEffect, useState } from "react";
import { Button, Card, Pill } from "../../components/ui";
import { api } from "../../lib/api";
import { titleCase } from "../../lib/format";
import { fmtUnits, type ChainConfig, type InvariantChoice, type MarketConfig, type PactView } from "../../lib/market";
import { useWallet } from "../../lib/wallet";
import { Addr, Hash, InlineError, Input, Note, Row, Rows, Section, Select, Tx, useAction } from "../parts";
import { TierTag } from "../status";
import { StepList, useSteps } from "../steps";

const REGISTER_STEPS = [
  { id: "register", label: "Register the scope on-chain (wallet transaction)" },
  { id: "confirm", label: "Confirm the escrow holds the same hashes" },
];

export function PactSection({ id, escrow, pact, chain, config, onChanged }: {
  id: string;
  escrow: string | null;
  pact: { data: PactView | null; error: string | null; reload: () => void };
  chain: ChainConfig;
  config: MarketConfig;
  onChanged: () => void;
}) {
  const wallet = useWallet();
  const act = useAction();
  const steps = useSteps();
  const [editing, setEditing] = useState(false);
  const view = pact.data;
  const p = view?.pact ?? null;
  const base = `/api/market/controller/${id}`;
  const tierNames = config.tier_names ?? [];
  const registered = p?.status === "registered";

  async function prepare(invariants: InvariantChoice[]) {
    // An empty body asks for the fixture's documented default.
    const ok = await act.run(async () => {
      await api.post<PactView>(`${base}/pact`, invariants.length ? { invariants } : {});
      return true;
    });
    if (ok) {
      setEditing(false);
      pact.reload();
      onChanged();
    }
  }

  async function sign() {
    const typed = view?.typed_data;
    if (!typed) return;
    const ok = await act.run(async () => {
      const signature = await wallet.signTypedData(typed);
      await api.post<PactView>(`${base}/pact/sign`, { signature });
      return true;
    });
    if (ok) pact.reload();
  }

  async function register() {
    const args = view?.register_args;
    if (!args) return;
    const ok = await steps.run([
      {
        id: "register",
        label: REGISTER_STEPS[0].label,
        run: () =>
          wallet.send({
            // The request's own escrow: a request lives in exactly one, which need not be the one new requests use.
            address: escrow ?? (view?.typed_data?.domain?.verifyingContract ? String(view.typed_data.domain.verifyingContract) : chain.escrow),
            abi: chain.abi,
            functionName: "registerPact",
            args: [BigInt(args.id), args.setupHash, args.targetCodeHash, args.specs.map((s) => ({ selector: s.selector, tier: s.tier }))],
          }),
      },
      { id: "confirm", label: REGISTER_STEPS[1].label, run: async () => { await api.post<PactView>(`${base}/pact/confirm`); } },
    ]);
    if (ok) {
      pact.reload();
      onChanged();
    }
  }

  const initial: InvariantChoice[] = p ? p.invariants.map((i) => ({ name: i.name ?? i.selector, tier: i.tier })) : (view?.suggested_invariants ?? []);
  const stepsShown = steps.busy || Object.keys(steps.states).length > 0;

  return (
    <Section
      id="scope" title="Audit scope"
      aside={p ? <Pill tone={registered ? "ok" : p.status === "signed" ? "live" : "idle"}>{registered ? "Registered on-chain" : p.status === "signed" ? "Signed, not registered" : "Draft"}</Pill> : undefined}
    >
      {pact.error && !view && <Note tone="warn">The scope could not be loaded: {pact.error}</Note>}

      {view && (!p || editing) && (
        <Card className="px-5 py-4">
          <div className="text-[14px] font-semibold">{p ? "Change the invariants" : "Prepare the scope pact"}</div>
          <p className="mt-1 text-[12.5px] text-muted">
            List the invariants the audit may prove broken, in pact order, and give each a reward tier. Preparing builds the setup and computes its hashes; nothing is approved until you sign and register it.
          </p>
          <InvariantEditor key={p ? "edit" : "new"} initial={initial} tierNames={tierNames} busy={act.busy} onSubmit={prepare} onCancel={p ? () => setEditing(false) : undefined} suggested={!p && !!view.suggested_invariants?.length} />
        </Card>
      )}

      {p && !editing && (
        <>
          <Rows>
            <Row label="Setup contract" mono>{p.setup_contract}</Row>
            <Row label="Target contract" mono>{p.target_contract || "–"}</Row>
            <Row label="Setup hash"><Hash value={p.setup_hash} full /></Row>
            <Row label="Invariants hash"><Hash value={p.invariants_hash} full /></Row>
            <Row label="Target code hash"><Hash value={p.target_code_hash} full /></Row>
            <Row label="Signed by">{p.signer ? <Addr value={p.signer} /> : <span className="text-muted">Not signed</span>}</Row>
            <Row label="Registered in">{p.registered_tx ? <Tx hash={p.registered_tx} chainId={chain.chain_id} /> : <span className="text-muted">Not registered</span>}</Row>
            <Row label="Escrow record">
              {view?.onchain_matches === true ? "The escrow holds these hashes and tiers" : view?.onchain_matches === false ? <span className="text-warn">The escrow does not hold this pact (not registered yet, or it differs)</span> : <span className="text-muted">The request is not on-chain</span>}
            </Row>
            {(p.attacker_budget || p.limits) && (
              <Row label="Scenario limits">
                {p.attacker_budget ? `attacker budget ${fmtUnits(p.attacker_budget, 18)} ETH` : ""}
                {p.limits?.max_transactions != null ? ` · at most ${p.limits.max_transactions} transactions` : ""}
                {p.limits?.tx_gas_limit != null ? ` · ${p.limits.tx_gas_limit.toLocaleString()} gas each` : ""}
              </Row>
            )}
          </Rows>

          <Card className="mt-3 overflow-hidden">
            <div className="label-micro border-b border-line px-5 py-2">Invariants and reward tiers</div>
            {p.invariants.map((inv) => (
              <div key={inv.id} className="flex items-start gap-4 border-b border-line px-5 py-2.5 last:border-0">
                <span className="w-5 shrink-0 pt-0.5 font-mono text-[12px] text-faint">{inv.id}</span>
                <div className="min-w-0 flex-1">
                  <div className="font-mono text-[12.5px]">{inv.name ?? inv.selector} <span className="text-faint">{inv.selector}</span></div>
                  {inv.doc && <div className="mt-0.5 text-[12.5px] text-muted">{inv.doc}</div>}
                </div>
                <span className="shrink-0 pt-0.5"><TierTag name={inv.tier_name} /></span>
              </div>
            ))}
          </Card>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            {view?.typed_data && <Button variant={p.signer ? "secondary" : "primary"} onClick={sign} disabled={act.busy || steps.busy || wallet.status !== "ready"}>{p.signer ? "Sign scope again" : "Sign scope"}</Button>}
            {view?.register_args && !registered && <Button variant={p.signer ? "primary" : "secondary"} onClick={register} disabled={act.busy || steps.busy || wallet.status !== "ready"}>Register on-chain</Button>}
            {!registered && <Button variant="ghost" onClick={() => setEditing(true)} disabled={act.busy || steps.busy}>Change invariants</Button>}
            {!view?.typed_data && <span className="text-[12.5px] text-muted">The scope can be signed and registered once the request is on-chain.</span>}
          </div>
          {stepsShown && <StepList steps={REGISTER_STEPS} states={steps.states} className="mt-3" />}
        </>
      )}
      <InlineError>{act.error ?? steps.error}</InlineError>
    </Section>
  );
}

function InvariantEditor({ initial, tierNames, busy, onSubmit, onCancel, suggested }: {
  initial: InvariantChoice[]; tierNames: string[]; busy: boolean; onSubmit: (rows: InvariantChoice[]) => void; onCancel?: () => void; suggested: boolean;
}) {
  const [rows, setRows] = useState<InvariantChoice[]>(initial);
  const [name, setName] = useState("");
  // Suggestions arrive with the first load of the pact view.
  useEffect(() => {
    setRows((prev) => (prev.length === 0 ? initial : prev));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initial.length]);

  const move = (i: number, by: number) =>
    setRows((prev) => {
      const j = i + by;
      if (j < 0 || j >= prev.length) return prev;
      const next = [...prev];
      [next[i], next[j]] = [next[j], next[i]];
      return next;
    });
  const add = () => {
    const n = name.trim();
    if (!n || rows.some((r) => r.name === n)) return;
    setRows((prev) => [...prev, { name: n, tier: 2 }]);
    setName("");
  };
  const tiers = tierNames.length ? tierNames : ["0", "1", "2", "3", "4"];

  return (
    <div className="mt-3">
      {rows.length === 0 ? (
        <p className="rounded-lg bg-sunken px-3 py-2.5 text-[12.5px] text-muted">No invariants listed. Add the invariant functions of the setup contract (for example inv_solvent), or prepare with none to use a fixture's documented default.</p>
      ) : (
        <ul className="space-y-1.5">
          {rows.map((r, i) => (
            <li key={r.name} className="flex items-center gap-2 rounded-lg bg-sunken px-2.5 py-1.5">
              <span className="w-5 text-center font-mono text-[12px] text-faint">{i}</span>
              <span className="min-w-0 flex-1 truncate font-mono text-[12.5px]">{r.name}</span>
              <Select value={r.tier} onChange={(e) => setRows((prev) => prev.map((x, j) => (j === i ? { ...x, tier: Number(e.target.value) } : x)))} className="!h-8 !w-[150px] text-[12.5px]" aria-label={`Tier of ${r.name}`}>
                {tiers.map((t, n) => <option key={t} value={n}>{n} · {titleCase(t)}</option>)}
              </Select>
              <button type="button" onClick={() => move(i, -1)} disabled={i === 0} aria-label="Move up" className="rounded p-1 text-muted hover:bg-ink/10 hover:text-ink disabled:opacity-30"><ArrowUp size={13} /></button>
              <button type="button" onClick={() => move(i, 1)} disabled={i === rows.length - 1} aria-label="Move down" className="rounded p-1 text-muted hover:bg-ink/10 hover:text-ink disabled:opacity-30"><ArrowDown size={13} /></button>
              <button type="button" onClick={() => setRows((prev) => prev.filter((_, j) => j !== i))} aria-label={`Remove ${r.name}`} className="rounded p-1 text-muted hover:bg-ink/10 hover:text-ink"><X size={13} /></button>
            </li>
          ))}
        </ul>
      )}
      <div className="mt-2.5 flex flex-wrap items-center gap-2">
        <div className="w-[240px]"><Input value={name} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === "Enter" && add()} placeholder="inv_name" className="!h-8 font-mono text-[12.5px]" aria-label="Invariant name" /></div>
        <Button size="sm" onClick={add} icon={<Plus size={13} />} disabled={!name.trim()}>Add invariant</Button>
      </div>
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Button variant="primary" onClick={() => onSubmit(rows)} disabled={busy}>{busy ? "Building the setup" : "Prepare pact"}</Button>
        {onCancel && <Button variant="ghost" onClick={onCancel} disabled={busy}>Cancel</Button>}
        {suggested && <span className="text-[12.5px] text-muted">These are the invariants this fixture documents.</span>}
      </div>
    </div>
  );
}
