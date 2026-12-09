/**
 * What every design of the step detail reads from a step: its act and layer, the two twins side
 * by side when the same thing was tried on both, the outcome in a few words, and the services'
 * part as short lines. The designs differ only in how they draw it.
 */
import { Check, Clock, Eye, Gavel, Hourglass, Pause, Power, Radar, ScanSearch, Undo2 } from "lucide-react";
import { cx } from "../../components/ui";
import { ErrorChip } from "../parts";
import type { ReactNode } from "react";
import { detectorLabel } from "../../monitor/model";
import { errorTitle, errorTitleFromText, eth, span, wei } from "../format";
import { guardRevert, headTx, isAttack, nameOf, pairOf, txsOf, twinOf, type DrillState, type Item, type StepView, type TxItem } from "../model";
import type { DrillTx, Layer, Twin } from "../types";

export type NameOf = (a: string | null | undefined) => string | null;

export interface SideView {
  twin: Twin;
  step: StepView | null;
  txs: DrillTx[];
  attack: boolean;
  before: bigint | null;
  after: bigint | null;
  lost: bigint;
  taken: bigint;
  /** The named error the step ended on, when it reverted. */
  error: string | null;
  mined: boolean;
  done: boolean;
}

function sideOf(twin: Twin, step: StepView | null): SideView {
  const txs = step ? txsOf(step) : [];
  const f = step?.facts ?? {};
  const head = step ? headTx(step) : null;
  const rev = step ? guardRevert(step) ?? (head?.status === "reverted" ? head : null) : null;
  const attack = !!step && isAttack(step);
  return {
    twin, step, txs, attack,
    before: f.target_before_wei !== undefined ? wei(String(f.target_before_wei)) : null,
    after: f.target_after_wei !== undefined ? wei(String(f.target_after_wei)) : null,
    lost: attack && f.status === "mined" ? wei(f.lost_wei) : 0n,
    taken: attack && f.status === "mined" ? wei(f.taken_wei) : 0n,
    error: rev ? (rev.error ? errorTitle(rev.error) : errorTitleFromText(rev.error_text, attack ? f.error : null) || null) : null,
    mined: head?.status === "mined",
    done: !!step && step.ok !== null,
  };
}

export interface StepModel {
  step: StepView;
  layer: Layer | undefined;
  /** Both twins, when this step has a counterpart (or is an attack on the open twin whose counterpart is still to come). */
  twins: { open: SideView; guarded: SideView } | null;
  /** This step alone, when it is not paired. */
  single: SideView;
  services: Exclude<Item, TxItem>[];
  /** Every transaction of the step in order, for designs that list them flat. */
  txs: DrillTx[];
  names: NameOf;
  note: string | null;
}

export function modelOf(s: DrillState, step: StepView): StepModel {
  const act = s.acts.find((a) => a.act === step.act);
  const layer = act ? s.info?.layers.find((l) => l.layer === act.layer) : undefined;
  const other = pairOf(s, step);
  const mine = twinOf(step);
  const paired = !!other || (isAttack(step) && mine === "open");
  const pick = (twin: Twin) => (mine === twin ? step : other);
  return {
    step, layer,
    twins: paired ? { open: sideOf("open", pick("open")), guarded: sideOf("guarded", pick("guarded")) } : null,
    single: sideOf(mine === "guarded" ? "guarded" : "open", step),
    services: step.items.filter((i): i is Exclude<Item, TxItem> => i.kind !== "tx"),
    txs: txsOf(step),
    names: (a) => nameOf(s, a),
    note: s.exploits[step.id]?.note ?? null,
  };
}

/** The outcome of one side in a few words, and how loud to draw it. */
export function verdictOf(side: SideView): { tone: "loss" | "leak" | "guard" | "plain"; label: string } {
  if (side.lost > 0n) return { tone: "loss", label: `Lost ${eth(side.lost, side.lost % 10n ** 18n === 0n ? 0 : 3)}` };
  if (side.taken > 0n) return { tone: "leak", label: `${eth(side.taken, 0)} out, unchecked` };
  if (side.error) return { tone: "guard", label: side.error };
  if (!side.done) return { tone: "plain", label: "Running" };
  return { tone: "plain", label: side.mined ? "Mined" : "Reverted" };
}

/** A named revert on the guarded twin, or a service refusing, is the guard acting. */
export const guardActed = (m: StepModel) => (m.twins ? !!m.twins.guarded.error : !!m.single.error && m.single.twin === "guarded");

/* ------------------------------------------------------------------ services as short lines */
export interface ServiceLine { key: string; icon: ReactNode; who: string; title: string; note: string | null; acted: boolean; aside: string | null }

export function serviceLine(item: Exclude<Item, TxItem>, names: NameOf): ServiceLine {
  const who = (a: string) => names(a) ?? `${a.slice(0, 6)}…${a.slice(-4)}`;
  const key = `${item.kind}-${item.seq}`;
  switch (item.kind) {
    case "decision": {
      const d = item.decision;
      const ok = d.decision === "approve";
      return {
        key, icon: <ScanSearch size={14} />, who: "Screener", acted: !ok, aside: `${d.latency_ms} ms`,
        title: `${ok ? "Signed" : d.route === "hold" ? "Declined: use a hold" : "Declined"} · ${d.function ?? d.selector} for ${who(d.account)}`,
        note: d.simulation ? (d.simulation.ok ? "The simulated call goes through." : `The simulated call reverts${d.simulation.revert ? ` with ${errorTitle(d.simulation.revert)}` : ""}.`) : null,
      };
    }
    case "hold": return { key, icon: <Hourglass size={14} />, who: "Hold", acted: false, aside: `hold ${item.hold.hold_id}`, title: `${eth(item.hold.amount_wei)} held for ${who(item.hold.account)}`, note: item.hold.forced ? "Forced: waits longer, and no verdict can cancel it." : item.hold.seconds_left > 0 ? `Pays out in ${span(item.hold.seconds_left)} unless a verdict comes first.` : "Its delay has passed." };
    case "verdict": {
      const v = item.verdict;
      return { key, icon: <Gavel size={14} />, who: "Verdict service", acted: v.verdict === "cancel", aside: `hold ${v.hold_id}`, title: v.verdict === "approve" ? "Approved: released early" : v.verdict === "cancel" ? "Cancelled: credited back" : "Left alone", note: v.reasons[0]?.detail ?? null };
    }
    case "release": return { key, icon: <Undo2 size={14} />, who: "Hold paid", acted: false, aside: `hold ${item.release.hold_id}`, title: `${eth(item.release.amount_wei)} paid to the hold's own account`, note: null };
    case "guardian": {
      const a = item.action;
      return { key, icon: a.action === "pause" ? <Pause size={14} /> : <Eye size={14} />, who: "Guardian", acted: a.action === "pause", aside: null, title: a.action === "pause" ? `Paused ${a.scope} for ${span(a.duration)}` : a.action === "watch" ? "No pause: parties put on watch" : "No pause", note: a.reasons[0]?.detail ?? null };
    }
    case "alert": return { key, icon: <Radar size={14} />, who: "Monitor", acted: false, aside: item.alert.block_number != null ? `block ${item.alert.block_number}` : null, title: item.alert.title, note: `${detectorLabel(item.alert.detector)} · risk ${item.alert.risk_score}` };
    case "clock": return { key, icon: <Clock size={14} />, who: "Sandbox clock", acted: false, aside: null, title: `Moved forward ${span(item.advanced)}`, note: item.reason || null };
    case "services": return { key, icon: <Power size={14} />, who: "Services", acted: false, aside: null, title: item.note || "Services switched", note: (["screener", "verdicts", "guardian"] as const).map((k) => `${k} ${item.switches[k] ? "on" : "off"}`).join(" · ") };
  }
}

/** Two lists side by side, row for row, so the same call on both twins lines up. */
export function zip<T>(a: T[], b: T[]): [T | null, T | null][] {
  return Array.from({ length: Math.max(a.length, b.length) }, (_, i) => [a[i] ?? null, b[i] ?? null]);
}

/** What the chain did with one transaction: a tick, or the error it reverted with. */
export function TxResult({ tx, dark }: { tx: DrillTx; dark?: boolean }) {
  if (tx.status === "mined") return <span className={cx("inline-flex shrink-0 items-center gap-1 text-[12px] font-semibold whitespace-nowrap", dark ? "text-on-ink/80" : "text-ink")}><Check size={12} strokeWidth={3} />Mined</span>;
  const name = tx.error ? errorTitle(tx.error) : tx.error_text;
  return name ? <ErrorChip name={name} size="sm" /> : <span className={cx("shrink-0 text-[12px] font-semibold", dark ? "text-on-ink/60" : "text-muted")}>Reverted</span>;
}
