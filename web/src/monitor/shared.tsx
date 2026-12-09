/** The session's identity, the live narration, and the sections of an alert's detail. */
import { AnimatePresence, motion } from "motion/react";
import { ArrowUpRight, Terminal } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Button, ErrorNote, Field, Pill, cx } from "../components/ui";
import { api, useApi, type Alert, type ResponsePlan, type Severity } from "../lib/api";
import type { FirewallStatus } from "../firewall/types";
import { guardPath } from "../protection/paths";
import { exactTime, relTime, sevColor, shortAddr } from "../lib/format";
import type { MonView, Step } from "./model";

export const DISPLAY = "font-display font-bold tracking-[-0.03em]";

export function StatusPill({ v }: { v: MonView }) {
  if (v.playback === "live") return <Pill tone="live" pulse>Watching</Pill>;
  if (v.playback === "replay") return <Pill tone="live" pulse>Replaying</Pill>;
  if (v.summary.status === "failed") return <Pill tone="bad">Stopped with an error</Pill>;
  return <Pill>Ended</Pill>;
}

/** Address, chain and start time on one quiet line. */
export function Meta({ v, className }: { v: MonView; className?: string }) {
  const s = v.summary;
  return (
    <div className={cx("flex flex-wrap items-center gap-x-2.5 text-[12.5px]", className)}>
      {v.address && <span className="font-mono text-[12px]" title={v.address}>{shortAddr(v.address, 8, 6)}</span>}
      <span>{s.sandbox ? "sandbox chain" : "chain"} {s.chain_id}</span>
      {s.rpc_host && <span>{s.rpc_host}</span>}
      {s.started_at && <span title={exactTime(s.started_at)}>started {relTime(s.started_at)}</span>}
    </div>
  );
}

const phaseLabel = { suspicious: "Suspicious activity", normal: "Normal traffic", setup: "Setting up" } as const;

/** What the drill is doing right now. Each new step slides up over the last. */
export function StepTicker({ step }: { step: Step | null }) {
  return (
    <AnimatePresence initial={false}>
      {step && (
        <motion.div key="step" initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }} className="overflow-hidden">
          <div className="flex items-center gap-3 pt-3">
            <span className={cx("inline-flex h-[22px] shrink-0 items-center rounded-[6px] px-2 text-[11.5px] font-semibold whitespace-nowrap", step.phase === "suspicious" ? "bg-bad text-on-status" : "bg-ink text-on-ink")}>
              {phaseLabel[step.phase]}
            </span>
            <div className="relative h-[22px] min-w-0 flex-1 overflow-hidden">
              <AnimatePresence mode="popLayout" initial={false}>
                <motion.div
                  key={step.seq} className="absolute inset-0 truncate text-[14px] leading-[22px] font-medium"
                  initial={{ y: 14, opacity: 0 }} animate={{ y: 0, opacity: 1 }} exit={{ y: -14, opacity: 0 }} transition={{ duration: 0.22 }}
                >
                  {step.label}
                  {step.actor && <span className="ml-2 font-mono text-[11.5px] font-normal text-muted">{step.actor}</span>}
                </motion.div>
              </AnimatePresence>
            </div>
          </div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

/** The risk score as a solid square in the severity's colour: the one figure a list row leads with. */
export function RiskBadge({ score, severity, size = 34 }: { score: number; severity: Severity; size?: number }) {
  const loud = severity === "critical" || severity === "high";
  return (
    <span
      className="flex shrink-0 items-center justify-center rounded-[9px] font-mono font-semibold tabular-nums"
      style={{ width: size, height: size, fontSize: size * 0.36, background: loud ? sevColor[severity] : "var(--color-sunken)", color: loud ? "var(--color-on-status)" : sevColor[severity] }}
      title={`Risk ${score} of 100`}
    >
      {score}
    </span>
  );
}

/* ------------------------------------------------------------------ alert detail */
/** What happened, why it matters, and what to do about it. */
export function AlertStory({ alert }: { alert: Alert }) {
  return (
    <>
      <Field label="What happened">{alert.suspected_behavior}</Field>
      <Field label="Why it matters">{alert.risk_assessment}</Field>
      {alert.llm_triage && <Field label="AI triage">{alert.llm_triage}</Field>}
    </>
  );
}

export function AlertSteps({ alert }: { alert: Alert }) {
  return (
    <div className="mb-6">
      <div className="label-micro mb-2">Recommended next steps</div>
      <ol className="space-y-1.5">
        {alert.recommended_actions.map((a, i) => (
          <li key={i} className="flex gap-2.5 text-[13.5px] text-ink-2">
            <span className="font-mono text-[12px] text-faint">{i + 1}</span>
            {a}
          </li>
        ))}
      </ol>
    </div>
  );
}

/** The raw facts the detector worked from. */
export function AlertEvidence({ alert }: { alert: Alert }) {
  const evidence: [string, unknown][] = [["block", alert.block_number], ["contract", alert.contract], ...alert.transactions.map((t) => ["transaction", t] as [string, unknown]), ...Object.entries(alert.evidence)];
  return (
    <div className="mb-5">
      <div className="label-micro mb-2">Evidence</div>
      <dl className="overflow-hidden rounded-xl border border-line bg-sunken">
        {evidence.map(([k, val], i) => (
          <div key={i} className="flex gap-4 border-b border-line px-3.5 py-2 last:border-0">
            <dt className="w-[104px] shrink-0 text-[12px] text-muted">{String(k).replace(/_/g, " ")}</dt>
            <dd className="min-w-0 font-mono text-[11.5px] leading-relaxed break-all text-ink-2">{typeof val === "object" && val !== null ? JSON.stringify(val) : String(val)}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

/**
 * What can be done about the alert. A contract that is a guard of the attached deployment has its
 * own answer: the guardian decides on a pause of one scope. Any other contract gets a plan for
 * pause(), which the web app never sends.
 */
export function AlertRespond({ alert, sandbox, drill = false }: { alert: Alert; sandbox: boolean; drill?: boolean }) {
  // A drill ran on a chain of its own that is gone now: an address there says nothing about the attached deployment.
  const fw = useApi<FirewallStatus>(drill ? null : "/api/firewall/status");
  const dep = fw.data?.attached ? fw.data.deployment : null;
  const guard = dep && dep.chain_id === alert.chain_id ? dep.guards.find((g) => g.address.toLowerCase() === alert.contract.toLowerCase()) : undefined;
  if (guard) return <GuardedRespond name={guard.name} address={guard.address} />;
  return <PlanPause alert={alert} sandbox={sandbox} />;
}

function GuardedRespond({ name, address }: { name: string; address: string }) {
  return (
    <div className="rounded-xl border border-line px-4 py-3.5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="text-[13.5px] font-semibold">Respond: {name} is guarded</div>
          <div className="max-w-[60ch] text-[12.5px] leading-snug text-muted">
            Its guardian decides on alerts like this one itself, and can only pause one scope, such as withdrawals, for a bounded time. Its timeline shows what it did.
          </div>
        </div>
        <Link to={guardPath(address)} className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-[8px] border border-line-strong bg-surface px-3 text-[12.5px] font-semibold hover:border-ink">
          Open {name} <ArrowUpRight size={13} />
        </Link>
      </div>
    </div>
  );
}

/** Plans a pause of the whole contract. The web app never sends it. */
function PlanPause({ alert, sandbox }: { alert: Alert; sandbox: boolean }) {
  const [plan, setPlan] = useState<ResponsePlan | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    setPlan(null);
    setError(null);
  }, [alert.id]);

  async function makePlan() {
    try {
      setPlan(await api.post<ResponsePlan>("/api/monitor/respond/plan", { chain_id: alert.chain_id, contract: alert.contract, action: "pause()", sandbox }));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  return (
    <div className="rounded-xl border border-line px-4 py-3.5">
      <div className="flex items-center justify-between gap-3">
        <div>
          <div className="text-[13.5px] font-semibold">Respond: pause the contract</div>
          <div className="text-[12.5px] text-muted">Plans the call. Nothing is sent from the web app.</div>
          <div className="mt-1 max-w-[60ch] text-[12px] leading-snug text-faint">pause() stops every function until someone unpauses it. A guarded contract pauses one scope, for a bounded time, instead.</div>
        </div>
        <Button size="sm" icon={<Terminal size={13} />} onClick={makePlan} disabled={!!plan}>Plan pause()</Button>
      </div>
      {error && <div className="mt-3"><ErrorNote>{error}</ErrorNote></div>}
      {plan && (
        <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} className="mt-3.5 border-t border-line pt-3.5">
          <p className="text-[13px] text-ink-2">{plan.message}</p>
          <div className="label-micro mt-3 mb-1.5">{plan.live_chain ? "To execute on this live chain you need" : "To execute"}</div>
          <ul className="space-y-1">
            {plan.requirements.map((r) => (
              <li key={r} className="flex gap-2 text-[12.5px] text-ink-2"><span className="mt-[7px] size-1 shrink-0 rounded-full bg-ink-2" />{r}</li>
            ))}
          </ul>
          <pre className="scroll-thin mt-3 overflow-x-auto rounded-lg bg-ink px-3 py-2.5 font-mono text-[11.5px] leading-relaxed text-on-ink/90">{plan.command}</pre>
        </motion.div>
      )}
    </div>
  );
}

/** Everything known about one alert, top to bottom. */
export function AlertBody({ alert, sandbox, drill }: { alert: Alert; sandbox: boolean; drill?: boolean }) {
  return (
    <>
      <AlertStory alert={alert} />
      <AlertEvidence alert={alert} />
      <AlertSteps alert={alert} />
      <AlertRespond alert={alert} sandbox={sandbox} drill={drill} />
    </>
  );
}
