/**
 * Status wording of the marketplace in one place: phases, tiers, verification and fix states.
 * The verification badge is the only way a verification result is drawn, so the demonstration
 * rule (a mock artifact is never shown as a verified proof) cannot be skipped by a view.
 */
import { FlaskConical } from "lucide-react";
import { Pill, SeverityTag, cx } from "../components/ui";
import { titleCase } from "../lib/format";
import { asSeverity, fixStatusView, phaseLabel, phaseTone, verificationView, zkStatusView, type Tone, type VerificationFacts } from "../lib/market";

export function PhasePill({ phase, label }: { phase: string | null | undefined; label?: string | null }) {
  return (
    <Pill tone={phaseTone(phase)} pulse={phase === "AUDIT_IN_PROGRESS"}>
      {label || phaseLabel[phase ?? ""] || phase || "Unknown"}
    </Pill>
  );
}

/** The escrow of this request uses a mock verifier: everything in it is a local demonstration. */
export function DemoTag({ className }: { className?: string }) {
  return (
    <span
      className={cx("inline-flex h-[22px] items-center gap-1 rounded-[6px] border border-warn-line bg-warn-soft px-2 text-[11.5px] font-medium whitespace-nowrap text-warn", className)}
      title="This request lives in the escrow with a mock verifier. Its proof artifacts are demonstrations, not cryptographic proofs."
    >
      <FlaskConical size={12} /> Local demonstration
    </span>
  );
}

/** A reward tier (or an audit severity) by name. */
export function TierTag({ name, fallback = "No tier" }: { name: string | null | undefined; fallback?: string }) {
  const sev = asSeverity(name);
  if (sev) return <SeverityTag severity={sev} />;
  return <span className="text-[12px] text-muted">{name ? titleCase(name) : fallback}</span>;
}

const badgeTone: Record<Tone, string> = {
  ok: "bg-ok-soft text-ok border-ok-line",
  warn: "bg-warn-soft text-warn border-warn-line",
  bad: "bg-bad-soft text-bad border-bad-line",
  live: "bg-ink text-on-ink border-ink",
  idle: "bg-sunken text-muted border-line",
};

/**
 * Verification of a published finding. A demonstration is labelled as one, in the warning colour,
 * next to the status; only `cryptographic: true` reads "Groth16 proof verified".
 */
export function VerificationBadge({ facts, className }: { facts: VerificationFacts; className?: string }) {
  const v = verificationView(facts);
  // Not a Pill: the demonstration label is long and has to be able to wrap.
  return (
    <span className={cx("inline-flex min-h-[22px] items-center gap-1.5 rounded-[6px] border px-2 py-0.5 text-[11.5px] leading-snug font-medium", badgeTone[v.tone], className)}>
      {v.demonstration && <FlaskConical size={12} className="shrink-0" />}
      {v.label}
    </span>
  );
}

/** ZK workflow status on the private dashboard. `MOCK_VERIFIED` reads "Demonstration (mock)". */
export function ZkStatusPill({ status }: { status: string | null | undefined }) {
  const v = zkStatusView[status ?? "NOT_STARTED"] ?? { label: status ?? "Unknown", tone: "idle" as const };
  return (
    <Pill tone={v.tone} pulse={status === "PROVING"}>
      {status === "MOCK_VERIFIED" && <FlaskConical size={12} />}
      {v.label}
    </Pill>
  );
}

export function FixStatusPill({ status }: { status: string | null | undefined }) {
  const v = fixStatusView[status ?? "none"] ?? { label: status ?? "Unknown", tone: "idle" as const };
  return <Pill tone={v.tone}>{v.label}</Pill>;
}

export function TrackTag({ track }: { track: string | null | undefined }) {
  return <span className="text-[12px] text-muted">{track === "zk" ? "ZK track" : track === "attested" ? "Attested track" : "Track not decided"}</span>;
}
