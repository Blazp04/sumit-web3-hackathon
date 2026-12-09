/**
 * What the Protection pages read about a guarded contract: everything its services decided,
 * folded into one list, and its state in a few words.
 */
import type { Decision, DecisionsState, GuardState, GuardianAction, HoldsState, PausesState, Verdict } from "../firewall/types";

export const same = (a: string | null | undefined, b: string | null | undefined) => !!a && !!b && a.toLowerCase() === b.toLowerCase();

/** stop: a service refused, cancelled or paused. pass: it let a call through. alert: the monitor saw something serious that paused nothing. idle: nothing came of it. */
export type Tone = "stop" | "pass" | "alert" | "idle";

/** One thing a service decided about a guard. `block` is the block it is about, when known. */
export type Activity =
  | { key: string; t: number; block: number | null; tone: Tone; kind: "screen"; d: Decision }
  | { key: string; t: number; block: number | null; tone: Tone; kind: "verdict"; v: Verdict }
  | { key: string; t: number; block: number | null; tone: Tone; kind: "guardian"; a: GuardianAction };

export function activityOf(src: { decisions: DecisionsState | null; holds: HoldsState | null; pauses: PausesState | null }, address: string): Activity[] {
  const mine = (g: string) => same(g, address);
  return [
    ...(src.decisions?.decisions ?? []).filter((d) => mine(d.guard)).map((d): Activity => ({
      key: d.id, t: d.t, block: d.simulation?.block ?? null, kind: "screen", d, tone: d.decision === "approve" ? "pass" : "stop",
    })),
    ...(src.holds?.verdicts ?? []).filter((v) => mine(v.guard)).map((v): Activity => ({
      key: v.id, t: v.t, block: v.request_block ?? null, kind: "verdict", v, tone: v.verdict === "cancel" ? "stop" : v.verdict === "approve" ? "pass" : "idle",
    })),
    ...(src.pauses?.actions ?? []).filter((a) => mine(a.guard)).map((a): Activity => ({
      key: a.id, t: a.t, block: a.trigger?.block ?? null, kind: "guardian", a,
      tone: a.action === "pause" ? "stop" : a.trigger && (a.trigger.severity === "critical" || a.trigger.severity === "high") ? "alert" : "idle",
    })),
  ].sort((x, y) => y.t - x.t);
}

/** A guard's liveness in a word or two. */
export function guardState(g: GuardState | null): { word: string; tone: "warn" | "plain"; detail: string | null } {
  if (!g) return { word: "Reading", tone: "plain", detail: null };
  const paused = g.scopes.filter((s) => s.paused);
  const waiting = g.holds.items.filter((h) => h.status === "pending").length;
  if (paused.length) return { word: `${paused.map((s) => s.name).join(", ")} paused`, tone: "warn", detail: `${Math.max(0, Math.ceil((paused[0].paused_until - g.now) / 60))} min left` };
  return { word: "All scopes open", tone: "plain", detail: waiting ? `${waiting} ${waiting === 1 ? "hold" : "holds"} waiting` : null };
}
