/**
 * What a monitoring session looks like to the page: the event log folded into state, then the
 * groupings every design needs (by sender, by detector, by moment in time).
 */
import type { BzEvent, Alert, MonitorSession, Severity } from "../lib/api";
import { SEVERITIES, clock, titleCase } from "../lib/format";

export type Phase = "setup" | "normal" | "suspicious";

export interface Step {
  phase: Phase;
  actor?: string;
  label: string;
  seq: number;
  t: number;
}

export interface Block {
  number: number;
  txs: number;
  touched: number;
  severity: Severity | null;
  alerts: number;
  /** Highest risk score raised in this block, 0 when it was quiet. */
  risk: number;
  step: Step | null;
  t: number;
}

/** An alert with the moment it was raised and the drill step that was running. */
export interface TimedAlert extends Alert {
  t: number;
  stepSeq: number | null;
}

export interface MonState {
  started: boolean;
  chainId?: number;
  t0: number | null;
  /** Lower-cased address to the role it plays in a drill. Empty for a real watch. */
  actors: Record<string, string>;
  blocks: Block[];
  alerts: TimedAlert[];
  steps: Step[];
  step: Step | null;
  stopped: boolean;
  error?: string;
}

export const initialMon = (): MonState => ({ started: false, t0: null, actors: {}, blocks: [], alerts: [], steps: [], step: null, stopped: false });

export function reduceMon(s: MonState, ev: BzEvent): MonState {
  switch (ev.type) {
    case "monitor.started": {
      const actors: Record<string, string> = {};
      for (const [role, addr] of Object.entries((ev.actors ?? {}) as Record<string, string>)) actors[addr.toLowerCase()] = role;
      return { ...s, started: true, chainId: ev.chain_id, t0: ev.t, actors };
    }
    case "drill.step": {
      const step: Step = { phase: ev.phase, actor: ev.actor, label: ev.label, seq: ev.seq, t: ev.t };
      return { ...s, step, steps: [...s.steps, step] };
    }
    case "monitor.block": {
      const mine = s.alerts.filter((a) => a.block_number === ev.number);
      const block: Block = {
        number: ev.number, txs: ev.txs, touched: ev.touched, severity: ev.severity ?? null, alerts: (ev.alerts ?? []).length,
        risk: mine.reduce((m, a) => Math.max(m, a.risk_score), 0), step: s.step, t: ev.t,
      };
      return { ...s, blocks: [...s.blocks, block] };
    }
    case "monitor.alert":
      return { ...s, alerts: [...s.alerts, { ...(ev.alert as Alert), t: ev.t, stepSeq: s.step?.seq ?? null }] };
    case "monitor.stopped":
      return { ...s, stopped: true, step: null };
    case "monitor.failed":
      return { ...s, stopped: true, step: null, error: ev.error };
    default:
      return s;
  }
}

/* ------------------------------------------------------------------ derived */
export interface Group {
  key: string;
  label: string;
  /** Second line: an address for a sender, nothing for a detector. */
  sub?: string;
  alerts: TimedAlert[];
  worst: Severity;
  risk: number;
}

/** One entry in the story: a drill step (or, on a real watch, a block) and what it raised. */
export interface Moment {
  key: string;
  step: Step | null;
  blocks: number[];
  alerts: TimedAlert[];
  worst: Severity | null;
  t: number;
}

export interface MonView {
  id: string;
  summary: MonitorSession;
  contractName: string;
  address: string | null;
  playback: "loading" | "live" | "replay" | "still";
  /** Something is arriving on screen right now: a live session or a replay. */
  moving: boolean;
  hasEvents: boolean;
  t0: number | null;
  blocks: Block[];
  alerts: TimedAlert[];
  step: Step | null;
  counts: Record<Severity, number>;
  worst: Severity | null;
  peak: number;
  touched: number;
  senders: Group[];
  detectors: Group[];
  moments: Moment[];
  senderOf: (a: Alert) => { label: string; address: string | null };
}

const rank = (s: Severity) => SEVERITIES.indexOf(s);

export function worstOf(alerts: { severity: Severity }[]): Severity | null {
  return alerts.reduce<Severity | null>((w, a) => (w === null || rank(a.severity) < rank(w) ? a.severity : w), null);
}

export function detectorLabel(id: string): string {
  return titleCase(id).replace(/\btx\b/, "transaction");
}

/** Time since the session started, as +m:ss. */
export function offset(t: number, t0: number | null): string {
  return t0 === null ? "" : `+${clock(t - t0)}`;
}

function groupBy(alerts: TimedAlert[], keyOf: (a: TimedAlert) => string, describe: (key: string) => { label: string; sub?: string }): Group[] {
  const map = new Map<string, TimedAlert[]>();
  for (const a of alerts) map.set(keyOf(a), [...(map.get(keyOf(a)) ?? []), a]);
  return [...map.entries()]
    .map(([key, list]) => ({ key, ...describe(key), alerts: list, worst: worstOf(list)!, risk: Math.max(...list.map((a) => a.risk_score)) }))
    .sort((a, b) => b.alerts.length - a.alerts.length || b.risk - a.risk);
}

export function buildView(
  id: string, summary: MonitorSession, s: MonState, stored: Alert[] | undefined,
  playback: MonView["playback"], hasEvents: boolean,
): MonView {
  // A session recorded without an event log still has its alerts; the blocks are then only the ones that raised something.
  const alerts: TimedAlert[] = hasEvents ? s.alerts : (stored ?? []).map((a) => ({ ...a, t: new Date(a.created_at).getTime() / 1000, stepSeq: null }));
  let blocks = s.blocks;
  if (!hasEvents) {
    const byBlock = new Map<number, TimedAlert[]>();
    for (const a of alerts) if (a.block_number !== null) byBlock.set(a.block_number, [...(byBlock.get(a.block_number) ?? []), a]);
    blocks = [...byBlock.entries()].sort((a, b) => a[0] - b[0]).map(([number, list]) => ({
      number, txs: 0, touched: 0, severity: worstOf(list), alerts: list.length, risk: Math.max(...list.map((a) => a.risk_score)), step: null, t: list[0].t,
    }));
  }

  const fromOf = (a: Alert) => (typeof a.evidence.tx_from === "string" ? a.evidence.tx_from.toLowerCase() : "");
  const short = (addr: string) => `${addr.slice(0, 6)}…${addr.slice(-4)}`;
  const senderOf = (a: Alert) => {
    const addr = fromOf(a);
    if (!addr) return { label: "Unknown sender", address: null };
    return { label: s.actors[addr] ? titleCase(s.actors[addr]) : short(addr), address: addr };
  };
  const senders = groupBy(alerts, fromOf, (addr) => (!addr ? { label: "Unknown sender" } : s.actors[addr] ? { label: titleCase(s.actors[addr]), sub: short(addr) } : { label: short(addr) }));
  const detectors = groupBy(alerts, (a) => a.detector, (d) => ({ label: detectorLabel(d) }));

  // The story. A drill narrates itself step by step; a real watch has only blocks to go by.
  const told = s.steps.filter((st) => st.phase !== "setup");
  const moments: Moment[] = hasEvents && told.length
    ? told.map((st) => {
        const mine = alerts.filter((a) => a.stepSeq === st.seq);
        return { key: `s${st.seq}`, step: st, blocks: blocks.filter((b) => b.step?.seq === st.seq).map((b) => b.number), alerts: mine, worst: worstOf(mine), t: st.t };
      })
    : blocks.filter((b) => b.alerts > 0).map((b) => {
        const mine = alerts.filter((a) => a.block_number === b.number);
        return { key: `b${b.number}`, step: null, blocks: [b.number], alerts: mine, worst: worstOf(mine), t: mine[0]?.t ?? b.t };
      });

  const counts = Object.fromEntries(SEVERITIES.map((sev) => [sev, alerts.filter((a) => a.severity === sev).length])) as Record<Severity, number>;
  const contract = summary.contracts[0];
  return {
    id, summary, contractName: contract?.name || summary.title, address: contract?.address ?? null,
    playback, moving: playback === "live" || playback === "replay", hasEvents,
    t0: hasEvents ? s.t0 : (alerts[0]?.t ?? null),
    blocks, alerts, step: s.step, counts, worst: worstOf(alerts),
    peak: alerts.reduce((m, a) => Math.max(m, a.risk_score), 0),
    touched: s.blocks.reduce((n, b) => n + b.touched, 0),
    senders, detectors, moments, senderOf,
  };
}
