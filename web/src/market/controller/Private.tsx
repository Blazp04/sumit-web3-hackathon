/**
 * The private half of the controller dashboard: what the hosted model may see, the private
 * report, the findings with their disclosure requirements, and the audit and agent jobs.
 * Everything here is returned only to the verified controller and to operators.
 */
import { Check, ChevronRight, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Card, Empty, Pill, SeverityTag, cx } from "../../components/ui";
import { api, useApi } from "../../lib/api";
import { plural, titleCase } from "../../lib/format";
import {
  asSeverity,
  isoDate,
  requirementLabel,
  stageLabel,
  type Job,
  type JobEvent,
  type LlmConsent,
  type PrivateFindingRow,
  type PrivateFindings,
  type PrivateReport,
  type Requirement,
} from "../../lib/market";
import { Hash, InlineError, Note, Row, Rows, Section, Tx, useAction } from "../parts";
import { FixStatusPill, PhasePill, TierTag, TrackTag, ZkStatusPill } from "../status";

/* ------------------------------------------------------------------ data sharing */
export function ConsentSection({ id, consent, canChange, onChanged }: { id: string; consent: LlmConsent | null; canChange: boolean; onChanged: () => void }) {
  const act = useAction();
  const [local, setLocal] = useState<{ source: boolean; exploit: boolean } | null>(null);
  const value = local ?? { source: !!consent?.source, exploit: !!consent?.exploit };

  // The server's answer is the truth: drop the optimistic copy once it agrees.
  useEffect(() => {
    if (local && consent && consent.source === local.source && consent.exploit === local.exploit) setLocal(null);
  }, [consent, local]);

  async function set(next: { source: boolean; exploit: boolean }) {
    setLocal(next);
    const r = await act.run(() => api.post<LlmConsent>(`/api/market/controller/${id}/llm-consent`, next));
    if (!r) setLocal(null);
    onChanged();
  }

  return (
    <Section id="sharing" title="Data sharing with the AI provider">
      <Card className="px-5 py-4">
        <p className="text-[12.5px] text-muted">
          Off by default. These switches decide what a hosted model may be sent while it works on your findings. Private witness data (salts, encoded transactions, proof inputs) is never sent, whatever is set here.
        </p>
        <div className="mt-3 space-y-2.5">
          <Toggle label="Source code" hint="Contract sources of the audited repository." on={value.source} disabled={!canChange || act.busy} onChange={(v) => set({ ...value, source: v })} />
          <Toggle label="Exploit details" hint="How a finding is triggered: scenario steps and execution results." on={value.exploit} disabled={!canChange || act.busy} onChange={(v) => set({ ...value, exploit: v })} />
        </div>
        {!canChange && <p className="mt-3 text-[12px] text-muted">Only the verified controller can change this.</p>}
        {consent?.by && <p className="mt-3 text-[12px] text-muted">Last set by <Hash value={consent.by} head={6} tail={4} /> {consent.at ? `on ${isoDate(consent.at)}` : ""}</p>}
        <InlineError>{act.error}</InlineError>
      </Card>
    </Section>
  );
}

function Toggle({ label, hint, on, onChange, disabled }: { label: string; hint: string; on: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  return (
    <div className="flex items-center justify-between gap-6">
      <div>
        <div className="text-[13.5px] font-medium">{label}</div>
        <div className="text-[12.5px] text-muted">{hint}</div>
      </div>
      <button
        type="button" role="switch" aria-checked={on} aria-label={label} disabled={disabled} onClick={() => onChange(!on)}
        className={cx("relative h-6 w-11 shrink-0 rounded-full transition-colors disabled:opacity-50", on ? "bg-ink" : "bg-line-strong")}
      >
        <span className={cx("absolute top-0.5 left-0.5 size-5 rounded-full bg-surface transition-transform", on && "translate-x-5")} />
      </button>
    </div>
  );
}

/* ------------------------------------------------------------------ private report */
export function ReportSection({ report, chainId }: { report: { data: PrivateReport | null; error: string | null; status: number | null }; chainId: number }) {
  const r = report.data;
  const s = r?.summary;
  return (
    <Section id="report" title="Private report" aside={r ? (r.revealed ? "Summary revealed" : "Not revealed") : undefined}>
      {!r ? (
        report.status === 404 ? (
          <Card><Empty title="No report has been delivered yet">The report appears here when the audit finishes. Only its commitments go on-chain.</Empty></Card>
        ) : report.error ? (
          <Note tone="warn">The report could not be loaded: {report.error}</Note>
        ) : (
          <Card className="p-5"><div className="skeleton h-16" /></Card>
        )
      ) : (
        <Rows>
          {s && (
            <>
              <Row label="Generated">{isoDate(s.generated_at)}</Row>
              <Row label="Findings">
                {s.findings_total ?? 0} in total
                {s.findings_by_tier && <span className="text-muted"> · {Object.entries(s.findings_by_tier).filter(([, n]) => n > 0).map(([tier, n]) => `${n} ${tier}`).join(", ") || "none with a reward tier"}</span>}
                {s.findings_attested ? <span className="text-muted"> · {s.findings_attested} on the attested track</span> : null}
              </Row>
            </>
          )}
          <Row label="Report commitment"><Hash value={r.commitment} full /></Row>
          <Row label="Findings root"><Hash value={r.findings_root} full /></Row>
          <Row label="Run hash"><Hash value={r.run_hash} full /></Row>
          <Row label="Summary hash"><Hash value={r.summary_hash} full /></Row>
          <Row label="Technical hash"><Hash value={r.technical_hash} full /></Row>
          <Row label="Committed in"><Tx hash={r.committed_tx} chainId={chainId} /></Row>
        </Rows>
      )}
      {s?.limitations && s.limitations.length > 0 && (
        <ul className="mt-3 list-disc space-y-1 pl-5 text-[12.5px] text-muted">
          {s.limitations.map((l) => <li key={l}>{l}</li>)}
        </ul>
      )}
    </Section>
  );
}

/* ------------------------------------------------------------------ findings */
export function Requirements({ items, dense }: { items: Requirement[]; dense?: boolean }) {
  return (
    <ul className={cx("grid gap-x-6 gap-y-1", dense ? "grid-cols-1 sm:grid-cols-2" : "grid-cols-1")}>
      {(items ?? []).map((r) => (
        <li key={r.name} className="flex items-start gap-2 text-[12.5px]" title={r.detail}>
          {r.met ? <Check size={13} strokeWidth={2.75} className="mt-[3px] shrink-0 text-ok" /> : <X size={13} strokeWidth={2.75} className="mt-[3px] shrink-0 text-faint" />}
          <span className="min-w-0">
            <span className={r.met ? "text-ink-2" : "text-muted"}>{requirementLabel[r.name] ?? titleCase(r.name)}</span>
            {!dense && <span className="block text-[12px] text-muted">{r.detail}</span>}
          </span>
        </li>
      ))}
    </ul>
  );
}

export function FindingsSection({ data, onOpen }: { data: PrivateFindings; onOpen: (id: string) => void }) {
  const findings = data.findings ?? [];
  const review = findings.reduce((n, f) => n + (f.needs_review ?? 0), 0);
  return (
    <Section
      id="findings" title="Private findings"
      aside={
        <span className="inline-flex flex-wrap items-center justify-end gap-2">
          {review > 0 && <Pill tone="warn">{plural(review, "note")} to review</Pill>}
          <PhasePill phase={data.phase} />
        </span>
      }
    >
      {findings.length === 0 ? (
        <Card>
          <Empty title={data.audit?.status === "running" ? "The audit is running" : "No findings on record"}>
            {data.audit?.status === "running" ? "Findings appear here as the audit records them." : data.audit?.status === "done" ? "The audit finished and recorded nothing." : "The audit has not run yet."}
          </Empty>
        </Card>
      ) : (
        <div className="space-y-2">
          {findings.map((f) => <FindingRow key={f.id} f={f} onOpen={() => onOpen(f.id)} />)}
        </div>
      )}
    </Section>
  );
}

function FindingRow({ f, onOpen }: { f: PrivateFindingRow; onOpen: () => void }) {
  const sev = asSeverity(f.audit_severity);
  const met = (f.requirements ?? []).filter((r) => r.met).length;
  return (
    <div className="panel rounded-[14px]">
      <button type="button" onClick={onOpen} className="flex w-full items-start gap-4 px-5 pt-3.5 pb-3 text-left">
        <div className="min-w-0 flex-1">
          <div className="text-[14px] leading-snug font-semibold">{f.title ?? "Untitled finding"}</div>
          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-muted">
            <span className="inline-flex items-center gap-1.5">Audit severity {sev ? <SeverityTag severity={sev} /> : <span>{f.audit_severity ?? "unknown"}</span>}</span>
            <TrackTag track={f.track} />
            <span className="inline-flex items-center gap-1.5">Reward tier <TierTag name={f.tier_name} fallback="none" /></span>
            {(f.affected ?? []).slice(0, 2).map((a) => <span key={a} className="font-mono text-[11.5px] text-ink-2">{a}</span>)}
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            <ZkStatusPill status={f.zk_status} />
            <FixStatusPill status={f.fix_status} />
            {f.needs_review > 0 && <Pill tone="warn">{plural(f.needs_review, "note")} to review</Pill>}
            {f.disclosed ? <Pill tone="ok">Disclosed</Pill> : f.disclosure_approved ? <Pill tone="live">Disclosure approved</Pill> : <Pill tone="idle">Disclosure not approved</Pill>}
            {f.agent_status !== "finished" && <Pill tone={f.agent_status === "failed" ? "bad" : "live"} pulse={f.agent_status === "running"}>Agent {f.agent_status}{f.stage ? ` · ${stageLabel[f.stage] ?? f.stage}` : ""}</Pill>}
          </div>
        </div>
        <ChevronRight size={16} className="mt-1 shrink-0 text-faint" />
      </button>
      <div className="border-t border-line px-5 py-2.5">
        <div className="label-micro mb-1.5">Before it can be disclosed · {met} of {f.requirements?.length ?? 0} met</div>
        <Requirements items={f.requirements} dense />
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ jobs */
function jobTone(status: string): "ok" | "bad" | "live" | "idle" | "warn" {
  return status === "running" ? "live" : status === "finished" ? "ok" : status === "failed" ? "bad" : "warn";
}

export function JobsSection({ jobs }: { jobs: Job[] }) {
  const [open, setOpen] = useState<string | null>(null);
  const list = [...(jobs ?? [])].sort((a, b) => (b.started_at ?? "").localeCompare(a.started_at ?? ""));
  const running = list.find((j) => j.status === "running");
  // A running job shows its feed without being asked.
  const shown = open ?? running?.id ?? null;
  return (
    <Section id="jobs" title="Jobs" aside={list.length ? plural(list.length, "job") : undefined}>
      {list.length === 0 ? (
        <Card><Empty title="No audit or agent job has run for this request" /></Card>
      ) : (
        <Card className="overflow-hidden">
          {list.map((j) => (
            <div key={j.id} className="border-b border-line last:border-0">
              <button type="button" onClick={() => setOpen(shown === j.id ? "" : j.id)} className="flex w-full flex-wrap items-center gap-x-4 gap-y-1 px-5 py-2.5 text-left text-[13px] hover:bg-sunken">
                <span className="w-[70px] font-medium">{titleCase(j.kind)}</span>
                <Pill tone={jobTone(j.status)} pulse={j.status === "running"}>{titleCase(j.status)}</Pill>
                <span className="font-mono text-[12px] text-muted">{j.id}</span>
                {j.attempt != null && j.attempt > 1 && <span className="text-[12px] text-muted">attempt {j.attempt}</span>}
                <span className="ml-auto text-[12px] text-muted">{isoDate(j.started_at)}{j.finished_at ? ` to ${isoDate(j.finished_at)}` : ""}</span>
                <span className="text-[12px] text-muted underline-offset-2 hover:underline">{shown === j.id ? "Hide events" : "Show events"}</span>
              </button>
              {j.error && <p className="px-5 pb-2.5 text-[12.5px] text-bad">{j.error}</p>}
              {shown === j.id && <JobFeed job={j} />}
            </div>
          ))}
        </Card>
      )}
    </Section>
  );
}

function eventLine(ev: JobEvent): { head: string; text: string; bad?: boolean } {
  const s = (k: string) => (ev[k] == null ? "" : String(ev[k]));
  switch (ev.type) {
    case "agent.stage":
      return { head: "stage", text: `${stageLabel[s("stage")] ?? s("stage")}: ${s("status")}${ev.detail ? ` · ${s("detail")}` : ""}`, bad: ev.status === "failed" };
    case "agent.tool_call":
      return { head: "tool", text: `${s("name")} called by ${s("caller")}` };
    case "agent.tool_result":
      return { head: "tool", text: `${s("name")}: ${ev.is_error ? s("excerpt") : "ok"}`, bad: !!ev.is_error };
    case "agent.started":
      return { head: "agent", text: `started on ${s("finding")} with ${s("provider")} ${s("model")}` };
    case "agent.finished":
      return { head: "agent", text: `finished ${s("finding")}: ${s("status")}, ZK status ${s("zk_status")}, fix ${s("fix_status")}` };
    case "agent.error":
      return { head: "agent", text: `${s("code")}: ${s("message")}`, bad: true };
    case "agent.say":
      return { head: "agent", text: s("text") };
    case "agent.turn":
      return { head: "agent", text: `turn ${s("turn")} of ${s("max_turns")} in ${stageLabel[s("stage")] ?? s("stage")}` };
    case "audit.findings":
      return { head: "audit", text: `${s("count")} findings on record, ${s("added")} new` };
    case "audit.delivered":
      return { head: "audit", text: `report committed in ${s("tx")}` };
    case "job.failed":
      return { head: "job", text: s("error"), bad: true };
    default: {
      const { seq: _seq, t: _t, type, ...rest } = ev;
      const extra = Object.keys(rest).length ? JSON.stringify(rest) : "";
      return { head: type.split(".")[0], text: `${type.split(".").slice(1).join(".") || type} ${extra}`.trim().slice(0, 240) };
    }
  }
}

function JobFeed({ job }: { job: Job }) {
  const running = job.status === "running";
  const feed = useApi<{ events: JobEvent[]; closed: boolean }>(`/api/market/jobs/${job.id}/events`, running ? 1500 : undefined);
  const box = useRef<HTMLDivElement>(null);
  const events = feed.data?.events ?? [];
  const count = events.length;
  // Keep the newest line in view while the job is running.
  useEffect(() => {
    if (running && box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [count, running]);
  if (feed.error && !feed.data) return <p className="px-5 pb-3 text-[12.5px] text-bad">Events could not be loaded: {feed.error}</p>;
  if (!feed.data) return <div className="px-5 pb-3"><div className="skeleton h-10" /></div>;
  const tail = events.slice(-200);
  return (
    <div ref={box} className="scroll-thin max-h-[260px] overflow-y-auto border-t border-line bg-sunken px-5 py-2.5 font-mono text-[11.5px] leading-[1.7]">
      {count > tail.length && <div className="text-faint">{count - tail.length} earlier events not shown</div>}
      {tail.length === 0 && <div className="text-muted">No events yet.</div>}
      {tail.map((ev) => {
        const l = eventLine(ev);
        return (
          <div key={ev.seq} className="flex gap-3">
            <span className="w-9 shrink-0 text-right text-faint tabular-nums">{ev.seq}</span>
            <span className="w-11 shrink-0 text-muted">{l.head}</span>
            <span className={cx("min-w-0 flex-1 break-words", l.bad ? "text-bad" : "text-ink-2")}>{l.text}</span>
          </div>
        );
      })}
    </div>
  );
}
