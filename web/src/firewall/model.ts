/**
 * A firewall drill as the page draws it: the event log folded into acts, steps and what happened
 * inside each step. One reducer serves the live run, the finished session and the replay, so the
 * three can never disagree. The event contract is the docstring of `firewall/drill.py`.
 */
import type { Alert, BzEvent } from "../lib/api";
import { errorTitle, eth, wei } from "./format";
import type { Decision, DrillInfo, DrillSummary, DrillTx, GuardianAction, Hold, Release, ServiceSwitches, Twin, Verdict } from "./types";

/** One thing that happened inside a step, in the order the chain and the services produced it. */
export type Item =
  | { kind: "tx"; seq: number; tx: DrillTx }
  | { kind: "decision"; seq: number; decision: Decision }
  | { kind: "hold"; seq: number; hold: Hold }
  | { kind: "verdict"; seq: number; verdict: Verdict }
  | { kind: "release"; seq: number; release: Release }
  | { kind: "guardian"; seq: number; action: GuardianAction }
  | { kind: "alert"; seq: number; alert: Alert }
  | { kind: "clock"; seq: number; advanced: number; chainTime: number; reason: string }
  | { kind: "services"; seq: number; switches: ServiceSwitches; note: string };

export type TxItem = Extract<Item, { kind: "tx" }>;

export interface StepView {
  id: string;
  act: number;
  title: string;
  actor: string;
  expected: string;
  /** null until the step has reported. */
  observed: string | null;
  ok: boolean | null;
  /** The numbers behind `observed`. Their keys differ from step to step. */
  facts: Record<string, any>;
  items: Item[];
  t: number;
  ended: number | null;
}

export interface ActView {
  act: number;
  layer: number;
  title: string;
  summary: string | null;
  started: boolean;
}

export type Exploit = DrillSummary["exploits"][number];

export interface DrillState {
  status: "waiting" | "setup" | "running" | "finished" | "failed";
  /** What the drill says it is doing before the first act. */
  setup: string | null;
  info: DrillInfo | null;
  t0: number | null;
  lastT: number;
  acts: ActView[];
  act: number | null;
  steps: StepView[];
  /** The step between its `drill.step` and its `drill.result`. */
  running: string | null;
  switches: ServiceSwitches | null;
  /** Lower-cased address to the name the drill gave it. */
  names: Record<string, string>;
  /** Exploit pairs the summary names: step id to the step that ran the same attack against the other twin. */
  pairs: Record<string, string>;
  /** Step id to the exploit it belongs to; known once the drill has finished. */
  exploits: Record<string, Exploit>;
  result: { ok: boolean; stopped: boolean; stepsTotal: number; stepsPassed: number; summary: DrillSummary | null } | null;
  error: string | null;
}

export const initialDrill = (): DrillState => ({
  status: "waiting", setup: null, info: null, t0: null, lastT: 0, acts: [], act: null, steps: [], running: null,
  switches: null, names: {}, pairs: {}, exploits: {}, result: null, error: null,
});

/* ------------------------------------------------------------------ reading a step */
export const txsOf = (step: StepView): DrillTx[] => step.items.flatMap((i) => (i.kind === "tx" ? [i.tx] : []));

/** Which twin a step ran against: one of them, both, or neither. */
export function twinOf(step: StepView): Twin | "both" | null {
  const twins = new Set(txsOf(step).map((t) => t.twin).filter(Boolean));
  return twins.size === 2 ? "both" : ((twins.values().next().value as Twin | undefined) ?? null);
}

/** The step reports what it took from its target and what others lost: an exploit attempt. */
export const isAttack = (step: StepView) => typeof step.facts.taken_wei === "string" && typeof step.facts.lost_wei === "string";

/** The transaction a step is about: its last one. Deployments and deposits before it are set-up. */
export const headTx = (step: StepView): DrillTx | null => txsOf(step).at(-1) ?? null;

/** A revert the guard caused: a named error on the guarded twin. */
export const guardRevert = (step: StepView): DrillTx | null =>
  txsOf(step).find((t) => t.status === "reverted" && t.protected !== false && !!t.error) ?? null;

export interface Outcome {
  tone: "loss" | "leak" | "guard" | "service" | "plain";
  text: string;
}

/** The few words a step leaves behind in the list: what was lost, what stopped it, or what a service did. */
export function outcomeOf(step: StepView): Outcome | null {
  if (step.ok === null) return null;
  const twin = twinOf(step);
  if (isAttack(step) && step.facts.status === "mined") {
    if (wei(step.facts.lost_wei) > 0n) return { tone: "loss", text: `lost ${eth(step.facts.lost_wei)}` };
    if (wei(step.facts.taken_wei) > 0n) return { tone: twin === "guarded" ? "loss" : "leak", text: `${eth(step.facts.taken_wei)} out` };
  }
  const revert = guardRevert(step);
  if (revert) return { tone: "guard", text: errorTitle(revert.error) };
  for (const item of step.items) {
    if (item.kind === "guardian" && item.action.action === "pause") return { tone: "service", text: `paused ${item.action.scope ?? "a scope"}` };
    if (item.kind === "guardian" && item.action.action === "watch") return { tone: "service", text: "on watch" };
    if (item.kind === "verdict") return { tone: "service", text: `verdict: ${item.verdict.verdict}` };
    if (item.kind === "decision") return { tone: "service", text: item.decision.decision === "approve" ? "approved" : item.decision.route === "hold" ? "declined: use a hold" : "declined" };
  }
  return null;
}

/**
 * The step that tried the same thing on the other twin. The summary names the exploit pairs once
 * the drill is over. Before that, and for pairs that are not exploits, the order tells: a step
 * that ran only against the guarded twin, right after one that ran only against the open twin.
 */
export function pairOf(s: DrillState, step: StepView): StepView | null {
  const named = s.pairs[step.id];
  if (named) return s.steps.find((st) => st.id === named) ?? null;
  const i = s.steps.findIndex((st) => st.id === step.id);
  const twin = twinOf(step), before = s.steps[i - 1], after = s.steps[i + 1];
  if (twin === "guarded" && before && before.act === step.act && !s.pairs[before.id] && twinOf(before) === "open") return before;
  if (twin === "open" && after && after.act === step.act && !s.pairs[after.id] && twinOf(after) === "guarded") return after;
  return null;
}

/** A name for an address when the drill gave it one. */
export function nameOf(s: DrillState, address: string | null | undefined): string | null {
  return address ? (s.names[address.toLowerCase()] ?? null) : null;
}

export const stepsOfAct = (s: DrillState, act: number) => s.steps.filter((st) => st.act === act);
export const doneSteps = (s: DrillState) => s.steps.filter((st) => st.ok !== null);
export const failedSteps = (s: DrillState) => s.steps.filter((st) => st.ok === false);

/* ------------------------------------------------------------------ reducer */
function patchStep(s: DrillState, id: string | null, patch: (st: StepView) => StepView): DrillState {
  // An event that names no step belongs to the one in progress; after it, to the latest.
  const target = (id && s.steps.some((st) => st.id === id) ? id : null) ?? s.running ?? s.steps.at(-1)?.id;
  if (!target) return s;
  return { ...s, steps: s.steps.map((st) => (st.id === target ? patch(st) : st)) };
}

const add = (s: DrillState, id: string | null, item: Item) => patchStep(s, id, (st) => ({ ...st, items: [...st.items, item] }));

export function reduceDrill(prev: DrillState, ev: BzEvent): DrillState {
  const s: DrillState = { ...prev, lastT: ev.t, t0: prev.t0 ?? ev.t };
  switch (ev.type) {
    case "drill.setup":
      return { ...s, status: s.status === "waiting" ? "setup" : s.status, setup: ev.label ?? null };
    case "firewall.started": {
      const info = ev as unknown as DrillInfo;
      const names: Record<string, string> = { ...s.names };
      for (const c of info.contracts ?? []) names[c.address.toLowerCase()] = c.name;
      for (const [name, address] of Object.entries(info.actors ?? {})) names[address.toLowerCase()] = name;
      for (const a of info.signers?.attester ?? []) names[a.toLowerCase()] = "attester";
      if (info.signers?.verdict_signer) names[info.signers.verdict_signer.toLowerCase()] = "verdict signer";
      if (info.signers?.guardian) names[info.signers.guardian.toLowerCase()] = "guardian";
      return {
        ...s, status: "running", info, names,
        acts: (info.acts ?? []).map((a) => ({ act: a.act, layer: a.layer, title: a.title, summary: null, started: false })),
      };
    }
    case "drill.act": {
      const known = s.acts.some((a) => a.act === ev.act);
      const act: ActView = { act: ev.act, layer: ev.layer, title: ev.title, summary: ev.summary ?? null, started: true };
      return { ...s, status: "running", act: ev.act, acts: known ? s.acts.map((a) => (a.act === ev.act ? act : a)) : [...s.acts, act] };
    }
    case "drill.step": {
      const step: StepView = { id: ev.id, act: ev.act, title: ev.title, actor: ev.actor ?? "", expected: ev.expected ?? "", observed: null, ok: null, facts: {}, items: [], t: ev.t, ended: null };
      return { ...s, status: "running", act: ev.act, running: ev.id, steps: [...s.steps.filter((st) => st.id !== ev.id), step] };
    }
    case "firewall.tx": {
      const tx = ev as unknown as DrillTx;
      const names = { ...s.names };
      for (const b of tx.balances ?? []) names[b.address.toLowerCase()] ??= b.name;
      if (tx.created) names[tx.created.toLowerCase()] ??= tx.target;
      return add({ ...s, names }, tx.step, { kind: "tx", seq: ev.seq, tx });
    }
    case "firewall.decision":
      return add(s, null, { kind: "decision", seq: ev.seq, decision: ev.decision });
    case "firewall.hold":
      return add(s, null, { kind: "hold", seq: ev.seq, hold: ev.hold });
    case "firewall.verdict":
      return add(s, null, { kind: "verdict", seq: ev.seq, verdict: ev.verdict });
    case "firewall.release":
      return add(s, null, { kind: "release", seq: ev.seq, release: ev.release });
    case "firewall.watch":
    case "firewall.pause":
      return add(s, null, { kind: "guardian", seq: ev.seq, action: ev.action });
    case "monitor.alert": {
      // The monitor hands an alert to the guardian before it emits it, so the guardian's answer is
      // already in the step. Put the alert in front of the answer it caused.
      const alert = ev.alert as Alert;
      return patchStep(s, null, (st) => {
        const at = st.items.findIndex((i) => i.kind === "guardian" && i.action.trigger?.alert_id === alert.id);
        const item: Item = { kind: "alert", seq: ev.seq, alert };
        return { ...st, items: at < 0 ? [...st.items, item] : [...st.items.slice(0, at), item, ...st.items.slice(at)] };
      });
    }
    case "firewall.services": {
      const switches: ServiceSwitches = { screener: !!ev.screener, verdicts: !!ev.verdicts, guardian: !!ev.guardian };
      return add({ ...s, switches }, ev.step ?? null, { kind: "services", seq: ev.seq, switches, note: ev.note ?? "" });
    }
    case "firewall.clock":
      return add(s, ev.step ?? null, { kind: "clock", seq: ev.seq, advanced: ev.advanced_s, chainTime: ev.chain_time, reason: ev.reason ?? "" });
    case "drill.result":
      return patchStep({ ...s, running: s.running === ev.id ? null : s.running }, ev.id, (st) => ({
        ...st, observed: ev.observed ?? "", ok: !!ev.ok, facts: ev.facts ?? {}, ended: ev.t,
      }));
    case "firewall.finished": {
      const summary = (ev.summary ?? null) as DrillSummary | null;
      const pairs: Record<string, string> = {}, exploits: Record<string, Exploit> = {};
      for (const x of summary?.exploits ?? []) {
        if (x.open?.step) exploits[x.open.step] = x;
        if (x.guarded?.step) exploits[x.guarded.step] = x;
        if (x.open?.step && x.guarded?.step) {
          pairs[x.open.step] = x.guarded.step;
          pairs[x.guarded.step] = x.open.step;
        }
      }
      return {
        ...s, status: "finished", running: null, pairs, exploits,
        result: { ok: !!ev.ok, stopped: !!ev.stopped, stepsTotal: ev.steps_total ?? s.steps.length, stepsPassed: ev.steps_passed ?? 0, summary },
      };
    }
    case "firewall.failed":
      return { ...s, status: "failed", running: null, error: ev.error ?? "The drill stopped with an error." };
    default:
      return s; // monitor.block and anything newer than this page
  }
}
