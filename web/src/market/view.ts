/** How the Fund pages read a request: its stage, the money as figures, the five steps, deadlines and tiers. */
import {
  fmtToken,
  fmtUnits,
  leftoverLabel,
  leftoverName,
  type MarketConfig,
  type RequestCard,
  type RequestDetail,
  type TokenInfo,
} from "../lib/market";

type Amount = string | number | bigint | null | undefined;

/** Where a request is, in five words the pages can colour. */
export type Stage = "draft" | "collecting" | "audit" | "public" | "failed";

export function stageOf(r: Pick<RequestCard, "draft" | "phase">): Stage {
  if (r.draft) return "draft";
  if (r.phase === "FAILED") return "failed";
  if (r.phase === "FUNDING") return "collecting";
  if (r.phase === "DISCLOSED" || r.phase === "SETTLED") return "public";
  return "audit";
}

/** Short phase names for lists and pills; the API's `phase_label` is the long form. */
const SHORT_PHASE: Record<string, string> = {
  FUNDING: "Collecting",
  FUNDED: "Funded",
  AUDIT_IN_PROGRESS: "In audit",
  REPORT_COMMITTED: "Report in",
  ACKNOWLEDGED: "Under embargo",
  REMEDIATION: "Fixing",
  DISCLOSURE_READY: "Ready to publish",
  DISCLOSED: "Disclosed",
  SETTLED: "Settled",
  FAILED: "Failed",
};

export const phaseShort = (r: Pick<RequestCard, "draft" | "phase">) => (r.draft ? "Draft" : SHORT_PHASE[r.phase] ?? r.phase);

/** Whole percent of the goal raised, 0 to 100. */
export function pct(bps: number): number {
  return Math.max(0, Math.min(100, Math.floor(bps / 100)));
}

/** "750" and "mUSDC" apart, so a figure can set them in two sizes. */
export function amount(x: Amount, token: TokenInfo | null | undefined, maxFraction = 2) {
  return { n: fmtUnits(x, token?.decimals ?? 18, maxFraction), sym: token?.symbol ?? "" };
}

export const money = (x: Amount, token: TokenInfo | null | undefined) => fmtToken(x, token, 2);

/** Distance on the chain's clock as "7 days" / "3 h" plus which side of now it is on. */
export function span(target: number | null | undefined, now: number | null | undefined): { text: string; past: boolean } | null {
  if (!target || !now) return null;
  const s = Math.abs(target - now);
  const text = s < 5400 ? `${Math.max(1, Math.round(s / 60))} min` : s < 36 * 3600 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} days`;
  return { text, past: target < now };
}

export const relSpan = (x: { text: string; past: boolean }) => (x.past ? `${x.text} ago` : `in ${x.text}`);

/* ------------------------------------------------------------------ the five stages of a request */
const STAGE_EVENTS: { id: string; label: string; events: string[] }[] = [
  { id: "open", label: "Opened", events: ["RequestCreated", "ControllerVerified", "PactRegistered"] },
  { id: "funded", label: "Funded", events: ["Funded"] },
  { id: "audit", label: "Audited", events: ["AuditStarted", "ReportCommitted"] },
  { id: "embargo", label: "Embargo", events: ["Acknowledged"] },
  { id: "public", label: "Disclosed", events: ["DisclosureOpened", "ReportRevealed", "Settled"] },
];

export interface StageStep {
  id: string;
  label: string;
  done: boolean;
  current: boolean;
}

/** The on-chain timeline folded into five stages. A stage is done when all of its events are. */
export function stagesOf(d: RequestDetail): StageStep[] {
  const steps = timelineOf(d);
  let currentSet = false;
  return STAGE_EVENTS.map((s) => {
    const mine = steps.filter((t) => s.events.includes(t.event));
    const done = mine.length > 0 && mine.every((t) => t.done);
    const current = !done && !currentSet && d.phase !== "FAILED";
    if (current) currentSet = true;
    return { id: s.id, label: s.label, done, current };
  });
}

export function timelineOf(d: RequestDetail) {
  return (d.timeline ?? []).filter((t) => t.event !== "deadlines");
}

export function deadlinesOf(d: RequestDetail) {
  const t = d.timeline?.find((x) => x.event === "deadlines");
  return [
    { id: "funding", label: "Funding closes", at: t?.funding_deadline ?? d.terms?.fundingDeadline ?? null },
    { id: "ack", label: "Acknowledgement", at: t?.ack_deadline ?? null },
    { id: "disclosure", label: "Disclosure", at: t?.disclosure_at ?? null },
    { id: "lock", label: "Funds lock", at: t?.lock_deadline ?? d.terms?.lockDeadline ?? null },
  ];
}

/** Reward tiers from the request's terms, named by the configuration. Highest first, zero tiers left out. */
export function tiersOf(d: RequestDetail, config: MarketConfig) {
  return (d.terms?.tierBps ?? [])
    .map((bps, i) => ({ name: config.tier_names?.[i] ?? `Tier ${i}`, bps: Number(bps) }))
    .filter((t) => t.bps > 0)
    .reverse();
}

export function leftoverText(d: RequestDetail): string | null {
  if (!d.terms) return null;
  const n = leftoverName(d.terms.leftover);
  return leftoverLabel[n] ?? n;
}

export function donorCount(d: RequestDetail): number {
  return new Set((d.donations ?? []).map((x) => x.from.toLowerCase())).size;
}
