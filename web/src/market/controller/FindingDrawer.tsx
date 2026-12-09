/**
 * The private record of one finding: what the agent concluded and how, the ZK result, the
 * scenario plan, the proposed fix with its test results, and the controller's decisions.
 *
 * Wording rules that hold here: a mock artifact is a demonstration, never a verified proof; a fix
 * is described by exactly the stage it reached (proposed, tested locally, approved, reported as
 * deployed, verified across registered deployments, rejected); nothing calls a contract safe.
 */
import { Check, Minus, X } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Button, CodeBlock, DiffBlock, Drawer, Pill, SeverityTag, cx } from "../../components/ui";
import { api, useApi } from "../../lib/api";
import { titleCase } from "../../lib/format";
import {
  DEMO_LABEL,
  GROTH16_LABEL,
  asSeverity,
  isAddress,
  isoDate,
  stageLabel,
  type AgentState,
  type DeploymentCheck,
  type PrivateFindingDetail,
  type Remediation,
  type StageRecord,
  type ZkOutcome,
} from "../../lib/market";
import { Checkbox, Hash, InlineError, Input, Labeled, Note, useAction } from "../parts";
import { FixStatusPill, TierTag, TrackTag, ZkStatusPill } from "../status";
import { Requirements } from "./Private";

export function FindingDrawer({ rid, fid, onClose, tierNames, isOperator, isController, defaultChainId, defaultTarget, onChanged }: {
  rid: string;
  fid: string | null;
  onClose: () => void;
  tierNames: string[];
  isOperator: boolean;
  isController: boolean;
  defaultChainId: number | null;
  defaultTarget: string | null;
  onChanged: () => void;
}) {
  const detail = useApi<PrivateFindingDetail>(fid ? `/api/market/findings/${rid}/${fid}/private` : null, 5000);
  // The hook keeps the last answer while the path changes: only show the record that was asked for.
  const f = detail.data && detail.data.id === fid ? detail.data : null;
  const state = f?.state ?? null;
  const input = f?.input ?? null;
  const sev = asSeverity(input?.severity);
  const tierName = f?.index.tier != null ? tierNames[f.index.tier] : null;

  return (
    <Drawer
      open={!!fid} onClose={onClose} width={760}
      eyebrow={<span className="label-micro">Private finding{input?.id ? ` · ${input.id}` : ""}</span>}
      title={input?.title ?? (fid ? "Loading" : "")}
    >
      {!f ? (
        detail.error ? <Note tone="warn">This finding could not be loaded: {detail.error}</Note> : <div className="space-y-3">{[0, 1, 2, 3].map((i) => <div key={i} className="skeleton h-8" />)}</div>
      ) : (
        <>
          <div className="mb-5 flex flex-wrap items-center gap-x-3 gap-y-2">
            {sev ? <span className="inline-flex items-center gap-1.5 text-[12px] text-muted">Audit severity <SeverityTag severity={sev} /></span> : null}
            <TrackTag track={f.index.track} />
            <span className="inline-flex items-center gap-1.5 text-[12px] text-muted">Reward tier <TierTag name={tierName} fallback="none" /></span>
            <ZkStatusPill status={f.index.zk_status} />
            <FixStatusPill status={f.index.fix_status} />
            {f.index.disclosed ? <Pill tone="ok">Disclosed</Pill> : f.index.disclosure_approved ? <Pill tone="live">Disclosure approved</Pill> : null}
          </div>

          {state?.error && <div className="mb-5"><Note tone="warn">The agent run failed: {state.error}</Note></div>}

          <Block title="Finding as recorded">
            {input?.description && <P>{input.description}</P>}
            {input?.impact && <KV k="Impact">{input.impact}</KV>}
            {input?.recommendation && <KV k="Recommendation">{input.recommendation}</KV>}
            {(input?.affected?.length ?? 0) > 0 && <KV k="Affected"><span className="font-mono text-[12px]">{input!.affected!.join(", ")}</span></KV>}
            {input?.source && <KV k="Source"><span className="font-mono text-[12px]">{input.source}</span></KV>}
          </Block>

          {state?.analysis && (
            <Block title="Analysis">
              {state.analysis.root_cause && <KV k="Root cause">{state.analysis.root_cause}</KV>}
              {(state.analysis.affected_functions?.length ?? 0) > 0 && <KV k="Affected functions"><span className="font-mono text-[12px]">{state.analysis.affected_functions!.join(", ")}</span></KV>}
              {state.analysis.confidence != null && <KV k="Confidence">{Math.round(state.analysis.confidence * 100)}%</KV>}
              {state.analysis.reasoning_summary && <KV k="Reasoning">{state.analysis.reasoning_summary}</KV>}
              {(state.analysis.evidence?.length ?? 0) > 0 && <KV k="Evidence"><ul className="list-disc space-y-0.5 pl-4">{state.analysis.evidence!.map((e) => <li key={e}>{e}</li>)}</ul></KV>}
            </Block>
          )}

          {state?.mapping && (
            <Block title="Invariant mapping">
              <KV k="Eligibility">{titleCase(state.mapping.eligibility ?? "unknown")}</KV>
              <KV k="Invariant">
                {state.invariant ? <><span className="font-mono text-[12px]">{state.invariant.name ?? `#${state.invariant.id}`}</span> <span className="text-muted">(index {state.invariant.id}, tier {state.invariant.tier_name ?? state.invariant.tier})</span></> : <span className="text-muted">No registered invariant demonstrates this finding</span>}
              </KV>
              {state.mapping.justification && <KV k="Justification">{state.mapping.justification}</KV>}
              {state.mapping.suggested_invariant && <KV k="Suggested invariant">{state.mapping.suggested_invariant} <span className="text-muted">(a suggestion for the project; it is not registered)</span></KV>}
            </Block>
          )}

          {(state?.stages?.length ?? 0) > 0 && (
            <Block title="Agent stages">
              <Stages stages={state!.stages!} scripted={!!state?.llm?.scripted} />
            </Block>
          )}

          <Block title="ZK verification">
            <ZkResult state={state} zkStatus={f.index.zk_status} />
          </Block>

          {f.scenario_plan && (
            <Block title="Scenario plan">
              {f.scenario_plan.rationale && <P>{f.scenario_plan.rationale}</P>}
              <ol className="mt-2 space-y-1">
                {(f.scenario_plan.steps ?? []).map((s, i) => (
                  <li key={i} className="flex gap-3 rounded-lg bg-sunken px-3 py-1.5 font-mono text-[12px]">
                    <span className="text-faint">{i + 1}</span>
                    <span className="min-w-0 break-all text-ink-2">
                      {s.contract ?? "target"}.{s.function.replace(/\(.*$/, "")}({(s.args ?? []).map((a) => (typeof a === "string" ? a : JSON.stringify(a))).join(", ")})
                      {s.value_wei && s.value_wei !== "0" ? <span className="text-muted"> with {s.value_wei} wei</span> : null}
                    </span>
                  </li>
                ))}
              </ol>
              <p className="mt-2 text-[12px] text-muted">The plan runs only in the isolated environment built from the registered setup. The encoded transactions and the salt stay in the vault.</p>
            </Block>
          )}

          <Block title="Remediation proposal">
            <RemediationView r={state?.remediation ?? null} fixStatus={f.index.fix_status} review={f.index.fix_review} />
            {f.regression_test?.content && (
              <div className="mt-3">
                <div className="label-micro mb-1.5">Regression test source · {f.regression_test.path}</div>
                <CodeBlock code={f.regression_test.content} maxHeight={260} />
              </div>
            )}
          </Block>

          {(state?.human_review?.length ?? 0) > 0 && (
            <Block title="Notes for human review">
              <ul className="space-y-1.5">
                {state!.human_review!.map((n) => <li key={n} className="rounded-lg border border-warn-line bg-warn-soft px-3 py-2 text-[12.5px] text-warn">{n}</li>)}
              </ul>
            </Block>
          )}

          {state?.llm && (
            <Block title="Model usage">
              <KV k="Ran with">{state.llm.scripted ? "Scripted playbook (no model was called)" : `${state.llm.provider ?? "unknown provider"} · ${state.llm.model || "unnamed model"}`}</KV>
              <KV k="Calls">{state.llm.calls ?? 0}{state.llm.failed ? `, ${state.llm.failed} failed` : ""}</KV>
              <KV k="Tokens">{(state.llm.input_tokens ?? 0).toLocaleString()} in · {(state.llm.output_tokens ?? 0).toLocaleString()} out</KV>
              <KV k="Estimated cost">
                {state.llm.estimated_cost_usd == null ? "Not available for this model" : `$${state.llm.estimated_cost_usd.toFixed(4)}`}
                {state.llm.estimated_cost_usd != null && state.llm.cost_complete === false ? " (incomplete: some calls have no price)" : ""}
              </KV>
              {state.data_policy && (
                <KV k="Data sent to the model">
                  {state.data_policy.provider_external ? "Hosted provider" : "No external provider"}
                  {" · source "}{state.data_policy.source_context ? "allowed" : "withheld"}
                  {" · exploit details "}{state.data_policy.exploit_context ? "allowed" : "withheld"}
                  {" · witness never sent"}
                </KV>
              )}
            </Block>
          )}

          <Block title="Before it can be disclosed">
            <Requirements items={f.requirements} />
          </Block>

          <Block title="Decisions">
            <Decisions f={f} rid={rid} isOperator={isOperator} isController={isController} defaultChainId={defaultChainId} defaultTarget={defaultTarget} onChanged={() => { detail.reload(); onChanged(); }} />
          </Block>
        </>
      )}
    </Drawer>
  );
}

/* ------------------------------------------------------------------ layout pieces */
function Block({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mb-6">
      <h3 className="mb-2 border-b border-line pb-1.5 text-[13.5px] font-semibold">{title}</h3>
      {children}
    </section>
  );
}

function P({ children }: { children: ReactNode }) {
  return <p className="text-[13px] leading-relaxed whitespace-pre-line text-ink-2">{children}</p>;
}

function KV({ k, children }: { k: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline gap-3 py-1">
      <div className="label-micro w-[132px] shrink-0">{k}</div>
      <div className="min-w-0 flex-1 text-[13px] leading-relaxed break-words text-ink-2">{children}</div>
    </div>
  );
}

function Tri({ value, yes, no, unknown = "not run" }: { value: boolean | null | undefined; yes: string; no: string; unknown?: string }) {
  if (value == null) return <span className="inline-flex items-center gap-1.5 text-muted"><Minus size={13} /> {unknown}</span>;
  return value ? (
    <span className="inline-flex items-center gap-1.5 text-ink-2"><Check size={13} strokeWidth={2.75} className="text-ok" /> {yes}</span>
  ) : (
    <span className="inline-flex items-center gap-1.5 text-bad"><X size={13} strokeWidth={2.75} /> {no}</span>
  );
}

/* ------------------------------------------------------------------ stages */
const stageTone: Record<string, "ok" | "bad" | "live" | "idle" | "warn"> = { done: "ok", failed: "bad", running: "live", skipped: "idle", pending: "idle" };

function Stages({ stages, scripted }: { stages: StageRecord[]; scripted: boolean }) {
  return (
    <ol className="space-y-1">
      {stages.map((s, i) => {
        const ranBy = !s.provider ? (s.mode === "deterministic" ? "deterministic, no model" : s.status === "skipped" || s.status === "pending" ? "" : "no model")
          : scripted || s.provider === "scripted" ? "scripted playbook"
          : `${s.provider}${s.model ? ` · ${s.model}` : ""}`;
        return (
          <li key={s.name} className="rounded-lg bg-sunken px-3 py-2">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <span className="w-4 font-mono text-[11.5px] text-faint">{i + 1}</span>
              <span className="text-[13px] font-medium">{stageLabel[s.name] ?? titleCase(s.name)}</span>
              <Pill tone={stageTone[s.status] ?? "idle"} pulse={s.status === "running"}>{titleCase(s.status)}</Pill>
              {s.mode && <span className="font-mono text-[11.5px] text-muted">{s.mode}</span>}
              {ranBy && <span className="ml-auto text-[12px] text-muted">{ranBy}</span>}
            </div>
            {s.detail && <div className="mt-1 pl-7 text-[12.5px] text-ink-2">{s.detail}</div>}
          </li>
        );
      })}
    </ol>
  );
}

/* ------------------------------------------------------------------ ZK result */
function ZkResult({ state, zkStatus }: { state: AgentState | null; zkStatus: string }) {
  const zk: ZkOutcome | null = state?.zk ?? state?.report?.verification ?? null;
  const status = zk?.status ?? zkStatus;
  const demo = !!zk?.demonstration || status === "MOCK_VERIFIED";
  const crypto = zk?.cryptographic === true && !demo;
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <ZkStatusPill status={status} />
        {zk?.mode && <span className="font-mono text-[11.5px] text-muted">mode {zk.mode}</span>}
      </div>
      {demo && <div className="mt-2"><Note tone="warn">{DEMO_LABEL}. It checks the local integration end to end and proves nothing about the finding.</Note></div>}
      {crypto && <p className="mt-2 text-[12.5px] text-ok">{GROTH16_LABEL}.</p>}
      {state?.track === "attested" && !zk?.checks?.length && <p className="mt-2 text-[12.5px] text-muted">This finding is on the attested track: no registered invariant demonstrates it, so there is no ZK statement to verify.</p>}
      {zk?.note && <KV k="Note">{zk.note}</KV>}
      {(zk?.invariant_before || zk?.invariant_after) && <KV k="Invariant">before: {zk?.invariant_before ?? "unknown"} · after: {zk?.invariant_after ?? "unknown"}</KV>}
      {state?.scenario && <KV k="Scenario">{state.scenario.steps ?? 0} steps, prepared from {state.scenario.source ?? "unknown"}, {state.scenario.attempts ?? 0} {state.scenario.attempts === 1 ? "attempt" : "attempts"}</KV>}
      {state?.validation && (
        <KV k="Validation">
          {state.validation.ok ? "The scenario fits the registered pact" : "The scenario does not fit the registered pact"}
          {(state.validation.issues ?? []).map((i) => <span key={i.code + i.message} className={cx("block text-[12px]", i.level === "error" ? "text-bad" : "text-warn")}>{i.code}: {i.message}</span>)}
        </KV>
      )}
      {zk?.error && <KV k="Error"><span className="text-bad">{zk.error.code ? `${zk.error.code}: ` : ""}{zk.error.message}</span></KV>}
      {(zk?.checks?.length ?? 0) > 0 && (
        <ul className="mt-2 space-y-1">
          {zk!.checks!.map((c) => (
            <li key={c.name} className="flex items-start gap-2 text-[12.5px]">
              {c.passed ? <Check size={13} strokeWidth={2.75} className={cx("mt-[3px] shrink-0", crypto ? "text-ok" : "text-ink-2")} /> : <X size={13} strokeWidth={2.75} className="mt-[3px] shrink-0 text-bad" />}
              <span className="w-[170px] shrink-0 text-ink-2">{titleCase(c.name)}</span>
              <span className="min-w-0 flex-1 font-mono text-[11.5px] break-all text-muted">{c.detail}</span>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

/* ------------------------------------------------------------------ remediation */
function RemediationView({ r, fixStatus, review }: { r: Remediation | null; fixStatus: string; review: PrivateFindingDetail["index"]["fix_review"] }) {
  if (!r || (r.status === "none" && !(r.diff?.length))) {
    return (
      <>
        <div className="mb-2"><FixStatusPill status={fixStatus} /></div>
        <p className="text-[13px] text-muted">No patch was proposed for this finding.</p>
        {(r?.problems?.length ?? 0) > 0 && <ul className="mt-1.5 list-disc pl-4 text-[12.5px] text-muted">{r!.problems!.map((p) => <li key={p}>{p}</li>)}</ul>}
      </>
    );
  }
  const t = r.regression_test;
  const re = r.scenario_recheck;
  return (
    <>
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <FixStatusPill status={fixStatus} />
        {r.provider && <span className="text-[12px] text-muted">written by {r.provider === "scripted" ? "the scripted playbook" : `${r.provider}${r.model ? ` · ${r.model}` : ""}`}</span>}
      </div>
      {r.summary && <P>{r.summary}</P>}
      {r.root_cause && <KV k="Root cause">{r.root_cause}</KV>}
      {r.notes && <KV k="Notes">{r.notes}</KV>}
      {(r.diff ?? []).map((d) => (
        <div key={d.file} className="mt-3">
          <div className="mb-1.5 flex items-center justify-between font-mono text-[12px]">
            <span>{d.file}</span>
            <span><span className="text-ok">+{d.added}</span> <span className="text-bad">−{d.removed}</span></span>
          </div>
          <DiffBlock lines={d.lines ?? []} maxHeight={320} />
        </div>
      ))}
      <div className="mt-3">
        <KV k="Build"><Tri value={r.build_ok} yes="the patched sources compile" no="the patched sources do not compile" /></KV>
        <KV k="Existing tests">
          {r.existing_tests ? (r.existing_tests.total === 0 ? <span className="text-muted">The repository has no tests of its own</span> : <>{r.existing_tests.passed} of {r.existing_tests.total} pass{r.existing_tests.failing?.length ? <span className="text-bad"> · failing: {r.existing_tests.failing.join(", ")}</span> : null}</>) : <span className="text-muted">not run</span>}
        </KV>
        {t && (
          <KV k="Regression test">
            <span className="block font-mono text-[12px]">{t.path}{t.test_name ? ` :: ${t.test_name}` : ""}</span>
            {t.description && <span className="block text-muted">{t.description}</span>}
            <span className="mt-1 flex flex-wrap gap-x-5 gap-y-1">
              <Tri value={t.fails_on_original} yes="fails on the original" no="does not fail on the original" />
              <Tri value={t.passes_on_fixed} yes="passes on the fixed version" no="does not pass on the fixed version" />
            </span>
          </KV>
        )}
        {re && (
          <KV k="Scenario re-check">
            <Tri value={re.ran ? !!re.scenario_no_longer_violates : null} yes="the original scenario no longer breaks the invariant" no="the original scenario still breaks the invariant" />
            {re.ran && <span className="block font-mono text-[11.5px] text-muted">{[re.execution_status, re.error_code, re.invariant_after ? `invariant after: ${re.invariant_after}` : ""].filter(Boolean).join(" · ")}</span>}
          </KV>
        )}
        {r.new_target_code_hash && <KV k="Fixed code hash"><Hash value={r.new_target_code_hash} /></KV>}
        {(r.problems?.length ?? 0) > 0 && <KV k="Problems"><ul className="list-disc space-y-0.5 pl-4 text-bad">{r.problems!.map((p) => <li key={p}>{p}</li>)}</ul></KV>}
        {review && (
          <KV k="Controller review">
            {review.approved ? "Approved" : "Rejected"} by <Hash value={review.by} head={6} tail={4} /> on {isoDate(review.at)}
            {review.note && <span className="block text-muted">{review.note}</span>}
          </KV>
        )}
      </div>
      <p className="mt-2 text-[12px] text-muted">A fix tested locally was tested in an isolated working copy. BreachZero never deploys a fix; the controller does and reports it.</p>
    </>
  );
}

/* ------------------------------------------------------------------ decisions */
function Decisions({ f, rid, isOperator, isController, defaultChainId, defaultTarget, onChanged }: {
  f: PrivateFindingDetail; rid: string; isOperator: boolean; isController: boolean; defaultChainId: number | null; defaultTarget: string | null; onChanged: () => void;
}) {
  const base = `/api/market/findings/${rid}/${f.id}`;
  const fix = f.index.fix_status;
  const act = useAction();
  const [note, setNote] = useState("");
  const [chainId, setChainId] = useState(defaultChainId != null ? String(defaultChainId) : "");
  const [address, setAddress] = useState(defaultTarget && isAddress(defaultTarget) && !/^0x0+$/.test(defaultTarget) ? defaultTarget : "");
  const [tx, setTx] = useState("");
  const [waive, setWaive] = useState(false);
  const [attestNote, setAttestNote] = useState("");
  const [checks, setChecks] = useState<{ deployments?: DeploymentCheck[]; all_match?: boolean; expected_code_hash?: string } | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  async function post<T>(path: string, body?: unknown, done?: (r: T) => void) {
    setMessage(null);
    const r = await act.run(() => api.post<T>(`${base}/${path}`, body));
    if (r !== undefined) {
      done?.(r);
      onChanged();
    }
  }

  const reviewable = fix === "proposed" || fix === "locally_tested";
  const deployable = fix === "controller_approved" || fix === "deployed";
  const verifiable = fix === "deployed" || fix === "verified_across_deployments";
  const zkProven = f.index.track === "zk" && (f.index.zk_status === "PROOF_VERIFIED" || f.index.zk_status === "MOCK_VERIFIED");

  return (
    <div className="space-y-4">
      {!isController && <p className="text-[12.5px] text-muted">Reviewing the fix, reporting a deployment and approving disclosure are the verified controller's decisions.</p>}

      {isController && reviewable && (
        <Decision title="Review the proposed fix" hint="Approving records your decision. Nothing is deployed by it.">
          <Labeled label="Note"><Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} placeholder="Optional" /></Labeled>
          <div className="mt-2.5 flex gap-2">
            <Button variant="primary" disabled={act.busy} onClick={() => post("fix-review", { approve: true, note })}>Approve fix</Button>
            <Button disabled={act.busy} onClick={() => post("fix-review", { approve: false, note })}>Reject fix</Button>
          </div>
        </Decision>
      )}

      {isController && deployable && (
        <Decision title="Report as deployed" hint="Tell BreachZero where you deployed the fix. The bytecode there is checked separately.">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-[110px_minmax(0,1fr)]">
            <Labeled label="Chain id"><Input value={chainId} onChange={(e) => setChainId(e.target.value)} inputMode="numeric" /></Labeled>
            <Labeled label="Contract address"><Input value={address} onChange={(e) => setAddress(e.target.value)} placeholder="0x…" className="font-mono" /></Labeled>
            <Labeled label="Deployment transaction" className="sm:col-span-2"><Input value={tx} onChange={(e) => setTx(e.target.value)} placeholder="0x… (optional)" className="font-mono" /></Labeled>
          </div>
          <Button className="mt-2.5" variant="primary" disabled={act.busy || !isAddress(address) || !(Number(chainId) > 0)} onClick={() => post("deployed", { chain_id: Number(chainId), address: address.trim(), tx: tx.trim() }, () => setMessage("Deployment recorded."))}>
            Report as deployed
          </Button>
        </Decision>
      )}

      {(isController || isOperator) && verifiable && (
        <Decision title="Verify deployments" hint="Compares the bytecode at every registered deployment with the locally built fix.">
          <Button disabled={act.busy} onClick={() => post<typeof checks>("verify-deployments", undefined, setChecks)}>Verify deployments</Button>
          {checks && (
            <div className="mt-2.5 space-y-1.5">
              {(checks.deployments ?? []).length === 0 && <p className="text-[12.5px] text-muted">No deployment has been reported for this request.</p>}
              {(checks.deployments ?? []).map((c) => (
                <div key={`${c.chain_id}-${c.address}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg bg-sunken px-3 py-1.5 text-[12.5px]">
                  {c.ok ? <Check size={13} strokeWidth={2.75} className="text-ok" /> : <X size={13} strokeWidth={2.75} className="text-bad" />}
                  <span className="font-mono text-[12px]">chain {c.chain_id}</span>
                  <Hash value={c.address} head={8} tail={6} />
                  <span className={c.ok ? "text-ink-2" : "text-bad"}>{c.detail}</span>
                </div>
              ))}
              <p className="text-[12.5px] text-ink-2">{checks.all_match ? "Every registered deployment matches the fixed build." : "Not every registered deployment matches the fixed build."}</p>
            </div>
          )}
        </Decision>
      )}

      {isController && !f.index.disclosed && (
        <Decision title="Disclosure of this finding" hint="A finding is published only when every requirement above is met. This records your approval.">
          <Checkbox checked={waive} onChange={setWaive}>Publish without a deployed fix (accepted risk)</Checkbox>
          <div className="mt-2.5 flex gap-2">
            <Button variant="primary" disabled={act.busy} onClick={() => post("approve-disclosure", { approve: true, waive_fix: waive }, () => setMessage("Disclosure approved."))}>
              {f.index.disclosure_approved ? "Approve again" : "Approve disclosure"}
            </Button>
            {f.index.disclosure_approved && <Button disabled={act.busy} onClick={() => post("approve-disclosure", { approve: false, waive_fix: false }, () => setMessage("Approval withdrawn."))}>Withdraw approval</Button>}
          </div>
        </Decision>
      )}

      {isOperator && (
        <Decision title="Operator" hint="Run the finding agent again, or vouch for a finding that has no ZK proof.">
          <div className="flex flex-wrap items-end gap-2">
            <Button disabled={act.busy} onClick={() => post<{ job?: string; started?: boolean }>("run", undefined, (r) => setMessage(r.started ? `Agent job ${r.job ?? ""} started.` : `Agent job ${r.job ?? ""} is already running.`))}>Run agent</Button>
            {!zkProven && (
              <>
                <div className="min-w-[220px] flex-1"><Input value={attestNote} onChange={(e) => setAttestNote(e.target.value)} maxLength={1000} placeholder="Attestation note" aria-label="Attestation note" /></div>
                <Button disabled={act.busy} onClick={() => post("attest", { note: attestNote }, () => setMessage("Finding attested. It will be published as attested by an operator, without a ZK proof."))}>Attest finding</Button>
              </>
            )}
          </div>
          {f.index.attested && <p className="mt-2 text-[12.5px] text-muted">Attested by <Hash value={f.index.attested.by} head={6} tail={4} /> on {isoDate(f.index.attested.at)}{f.index.attested.note ? `: ${f.index.attested.note}` : ""}</p>}
        </Decision>
      )}

      {message && <p className="text-[12.5px] text-ink-2">{message}</p>}
      <InlineError>{act.error}</InlineError>
    </div>
  );
}

function Decision({ title, hint, children }: { title: string; hint: string; children: ReactNode }) {
  return (
    <div className="rounded-xl border border-line px-4 py-3.5">
      <div className="text-[13.5px] font-semibold">{title}</div>
      <p className="mt-0.5 mb-2.5 text-[12.5px] text-muted">{hint}</p>
      {children}
    </div>
  );
}
