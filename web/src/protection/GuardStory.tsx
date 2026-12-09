/**
 * A guarded contract on one screen, laid out like a monitoring session. The header says what the
 * contract is and how it stands; the left column tells what happened, newest first, each moment
 * with what the firewall did about it; the selected one is open on the right. A moment is one
 * decision: a call asking the screener before it is sent, an exit held for a verdict, or an
 * alert the monitor raised and what the guardian did with it.
 */
import { AnimatePresence, motion } from "motion/react";
import { Gavel, Pause, Radar, ScanSearch, SlidersHorizontal } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Button, Drawer, ErrorNote, Field, Pill, SeverityTag, Skeleton, cx } from "../components/ui";
import { api, useApi } from "../lib/api";
import { plural, shortAddr, titleCase } from "../lib/format";
import { GuardCard, NotAttached, ServiceSwitches, Unreachable, VERDICT_WORD } from "../firewall/Live";
import { codeText, errorTitle, eth, ethExact, span } from "../firewall/format";
import { DISPLAY, ErrorChip } from "../firewall/parts";
import type { DecisionsState, FirewallStatus, GuardState, HoldsState, LiveState, PausesState } from "../firewall/types";
import { detectorLabel } from "../monitor/model";
import { FIT } from "../monitor/parts";
import { activityOf, same, type Activity, type Tone } from "./data";
import { guardPath } from "./paths";
import { LevelTag } from "./parts";
import { SubjectPicker } from "./Shell";

type NameOf = (a: string | null | undefined) => string | null;

const TONE: Record<Tone, { word: string; badge: string; bar: string; dot: string; text: string }> = {
  stop: { word: "Stopped", badge: "bg-brand text-on-brand", bar: "var(--color-brand)", dot: "bg-brand ring-1 ring-ink/20", text: "text-ink" },
  alert: { word: "Alert", badge: "bg-bad text-on-status", bar: "var(--color-bad)", dot: "bg-bad", text: "text-bad" },
  pass: { word: "Through", badge: "bg-ink text-on-ink", bar: "var(--color-ink)", dot: "bg-ink", text: "text-ink" },
  idle: { word: "No action", badge: "bg-sunken text-muted", bar: "var(--color-line-strong)", dot: "bg-line-strong", text: "text-muted" },
};

const ICON = { screen: <ScanSearch size={14} />, verdict: <Gavel size={14} />, guardian: <Radar size={14} /> };
const WHO = { screen: "Screener · before the call", verdict: "Verdict service · while held", guardian: "Monitor and guardian · after the block" };

const clockOf = (t: number) => new Date(t * 1000).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });

/** What happened, in the words a moment leads with. */
function headline(a: Activity, nameOf: NameOf): string {
  const who = (addr: string) => nameOf(addr) ?? shortAddr(addr, 6, 4);
  if (a.kind === "screen") return `${who(a.d.account)} asks to call ${a.d.function ?? a.d.selector}`;
  if (a.kind === "verdict") return `${who(a.v.account)} wants ${eth(a.v.amount_wei)} out`;
  return a.a.trigger?.title ?? "The monitor raised an alert";
}

/** What the firewall did, in the words its row and the detail lead with. */
function outcome(a: Activity): string {
  if (a.kind === "screen") return a.d.decision === "approve" ? "Attestation signed" : a.d.route === "hold" ? "Declined: it has to wait as a hold" : "Declined";
  if (a.kind === "verdict") return `Hold ${VERDICT_WORD[a.v.verdict] ?? a.v.verdict}${a.v.verdict !== "leave" && !a.v.executed ? " (proposed)" : ""}`;
  const x = a.a;
  if (x.action === "pause") return `${x.executed ? "Paused" : "Would pause"} ${x.scope ?? "a scope"}${x.duration ? ` for ${span(x.duration)}` : ""}`;
  if (x.action === "watch") return `No pause; ${plural(x.watched.length, "address", "addresses")} put on watch`;
  return "No pause";
}

/** Who a moment is about: the account for a call or a hold, the detector for an alert. */
function party(a: Activity, nameOf: NameOf): string | null {
  if (a.kind === "screen") return nameOf(a.d.account) ?? shortAddr(a.d.account, 6, 4);
  if (a.kind === "verdict") return nameOf(a.v.account) ?? shortAddr(a.v.account, 6, 4);
  return a.a.trigger ? detectorLabel(a.a.trigger.detector) : null;
}

/* ------------------------------------------------------------------ page */
export function GuardStory({ address }: { address: string }) {
  const status = useApi<FirewallStatus>("/api/firewall/status", 5000);
  const attached = !!status.data?.attached;
  const live = useApi<LiveState>(attached ? "/api/firewall/live" : null, 3000);
  const decisions = useApi<DecisionsState>(attached ? "/api/firewall/decisions?limit=200" : null, 3000);
  const holds = useApi<HoldsState>(attached ? "/api/firewall/holds?limit=200" : null, 3000);
  const pauses = useApi<PausesState>(attached ? "/api/firewall/pauses?limit=200" : null, 3000);

  const st = status.data;
  if (!st) return status.error ? <ErrorNote>The firewall's status could not be loaded: {status.error}</ErrorNote> : <Skeleton className="h-40 rounded-2xl" />;
  if (!st.attached) return <NotAttached status={st} onRetry={status.reload} />;
  const d = live.data;
  if (!d) return live.error ? <Unreachable error={live.error} onRecheck={async () => { await api.post("/api/firewall/live/attach").catch(() => {}); status.reload(); live.reload(); }} stale={false} /> : <Skeleton className="h-40 rounded-2xl" />;
  const g = d.guards.find((x) => same(x.address, address));
  if (!g) return <ErrorNote>{shortAddr(address, 8, 6)} is not one of the guards of the attached deployment on chain {d.deployment.chain_id}.</ErrorNote>;

  const names: Record<string, string> = {};
  for (const [n, a] of Object.entries(d.deployment.roles)) names[a.toLowerCase()] = n;
  for (const [n, a] of Object.entries(d.deployment.contracts)) names[a.toLowerCase()] = n;
  const nameOf: NameOf = (a) => (a ? names[a.toLowerCase()] ?? null : null);
  const acts = activityOf({ decisions: decisions.data, holds: holds.data, pauses: pauses.data }, g.address);
  const loading = !decisions.data || !holds.data || !pauses.data;

  return (
    <View
      g={g} live={d} acts={acts} nameOf={nameOf} loading={loading}
      refresh={() => { live.reload(); decisions.reload(); holds.reload(); pauses.reload(); }}
    />
  );
}

function View({ g, live, acts, nameOf, loading, refresh }: { g: GuardState; live: LiveState; acts: Activity[]; nameOf: NameOf; loading: boolean; refresh: () => void }) {
  const [picked, setPicked] = useState<string | null>(null);
  const [inspect, setInspect] = useState(false);
  const current = acts.find((a) => a.key === picked) ?? acts[0] ?? null;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      if (e.target instanceof HTMLElement && ["INPUT", "TEXTAREA", "SELECT"].includes(e.target.tagName)) return;
      if (document.querySelector('[role="dialog"]')) return;
      e.preventDefault();
      const i = current ? acts.findIndex((a) => a.key === current.key) : -1;
      const next = acts[Math.max(0, Math.min(acts.length - 1, i + (e.key === "ArrowDown" ? 1 : -1)))];
      if (!next) return;
      setPicked(next.key);
      document.querySelector(`[data-act="${next.key}"]`)?.scrollIntoView({ block: "nearest" });
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  const counts = (["stop", "pass", "alert"] as Tone[]).map((t) => [t, acts.filter((a) => a.tone === t).length] as const);
  const paused = g.scopes.filter((s) => s.paused);
  const pending = g.holds.items.filter((h) => h.status === "pending");

  return (
    <div className={cx("flex flex-col gap-3", FIT)}>
      <section className="shrink-0 rounded-(--radius-card) bg-surface px-7 py-4">
        <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2.5">
              <h2 className={cx(DISPLAY, "truncate text-[22px] leading-7")}>{g.name}</h2>
              <LevelTag level="guarded" />
              <Pill tone="live" pulse>Live</Pill>
              {live.deployment.sandbox ? <Pill>Sandbox</Pill> : <Pill tone="warn">Proposes only</Pill>}
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-x-2.5 text-[12.5px] text-muted">
              <span className="font-mono text-[12px]" title={g.address}>{shortAddr(g.address, 8, 6)}</span>
              <span>chain {live.deployment.chain_id}</span>
              <span className="font-mono tabular-nums">block {live.block}</span>
              <span>holds <span className="font-mono font-semibold text-ink-2" title={ethExact(g.guarded_assets_wei)}>{eth(g.guarded_assets_wei, 1)}</span></span>
            </div>
          </div>
          {acts.length > 0 && <Bars acts={acts} />}
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12.5px]">
            {counts.map(([t, n]) => (
              <span key={t} className="flex items-center gap-1.5" title={`${n} ${TONE[t].word.toLowerCase()}`}>
                <span className={cx("size-2 rounded-[2px]", TONE[t].dot)} />
                <span className="font-mono font-semibold tabular-nums">{n}</span>
                <span className="text-muted">{t === "alert" ? (n === 1 ? "alert" : "alerts") : TONE[t].word.toLowerCase()}</span>
              </span>
            ))}
          </div>
          <div className="ml-auto flex items-center gap-2">
            <Button size="sm" icon={<SlidersHorizontal size={13} />} onClick={() => setInspect(true)} title="The guard's limits and scopes, and the switches of its services">Guard</Button>
            <SubjectPicker current={guardPath(g.address)} />
          </div>
        </div>
        {(paused.length > 0 || pending.length > 0) && (
          <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-line pt-3 text-[12.5px]">
            {paused.map((s) => (
              <span key={s.name} className="inline-flex items-center gap-1.5 rounded-[8px] border border-warn-line bg-warn-soft px-2.5 py-1 font-semibold text-warn">
                <Pause size={11} fill="currentColor" /> {s.name} paused · {span(s.paused_until - g.now)} left
              </span>
            ))}
            {pending.map((h) => (
              <span key={h.hold_id} className="inline-flex items-center gap-1.5 rounded-[8px] border border-line px-2.5 py-1 text-ink-2">
                <Gavel size={12} /> hold {h.hold_id}: {eth(h.amount_wei)} for {nameOf(h.account) ?? shortAddr(h.account)} · {h.releasable ? "can be paid out" : `${span(h.seconds_left)} left`}
              </span>
            ))}
          </div>
        )}
      </section>

      {acts.length === 0 ? (
        <section className="flex flex-1 flex-col items-center justify-center rounded-(--radius-card) bg-surface px-6 py-16 text-center">
          <div className="text-[14px] font-medium">{loading ? "Loading" : "Nothing has happened on this guard yet"}</div>
          <p className="mt-1 max-w-sm text-[13px] text-muted">A large or administrative call asks the screener first, a large exit opens a hold, and every block goes past the monitor. Each shows up here as it happens.</p>
        </section>
      ) : (
        <div className="grid min-h-0 flex-1 gap-3 lg:grid-cols-[minmax(400px,480px)_minmax(0,1fr)]">
          <section className="flex min-h-0 flex-col rounded-(--radius-card) bg-surface">
            <div className="flex shrink-0 items-baseline justify-between px-6 pt-5 pb-2">
              <h2 className="font-display text-[18px] font-bold tracking-[-0.02em]">What happened</h2>
              <span className="text-[12px] text-muted">{plural(acts.length, "decision")} · newest first</span>
            </div>
            <ol className="scroll-thin min-h-0 flex-1 overflow-y-auto px-3 pb-3">
              <AnimatePresence initial={false}>
                {acts.map((a, i) => (
                  <Moment key={a.key} a={a} last={i === acts.length - 1} on={current?.key === a.key} onPick={() => setPicked(a.key)} nameOf={nameOf} />
                ))}
              </AnimatePresence>
            </ol>
            <div className="shrink-0 border-t border-line px-6 py-2.5 text-[11.5px] text-faint">
              <kbd className="font-mono">↑</kbd> <kbd className="font-mono">↓</kbd> to move through what happened.
            </div>
          </section>
          <Detail a={current} g={g} nameOf={nameOf} />
        </div>
      )}

      <Drawer open={inspect} onClose={() => setInspect(false)} title={`${g.name}: the guard and its services`} width={860}>
        <div className="space-y-5">
          <GuardCard g={g} now={live.now} block={live.block} pending={pending} nameOf={(a) => nameOf(a)} showName={false} />
          <div>
            <div className="label-micro mb-2">The services, for every guard of this deployment</div>
            <ServiceSwitches live={live} onChanged={refresh} />
          </div>
        </div>
      </Drawer>
    </div>
  );
}

/** One bar per decision, oldest on the left: as tall and as coloured as what came of it. */
function Bars({ acts }: { acts: Activity[] }) {
  const list = [...acts].reverse().slice(-40);
  const height: Record<Tone, number> = { stop: 30, alert: 30, pass: 18, idle: 8 };
  return (
    <div className="flex h-8 items-end gap-[3px]" aria-label="Decisions, oldest first">
      {list.map((a) => (
        <motion.span
          key={a.key} title={`${TONE[a.tone].word}: ${outcome(a)}`}
          className={cx("w-[9px] shrink-0 rounded-[3px]", a.tone === "stop" && "ring-1 ring-ink/15")} style={{ background: TONE[a.tone].bar }}
          initial={{ height: 0 }} animate={{ height: height[a.tone] }} transition={{ type: "spring", stiffness: 420, damping: 26 }}
        />
      ))}
      <span className="h-[6px] w-[9px] shrink-0 animate-breathe rounded-[3px] bg-ink" />
    </div>
  );
}

function Moment({ a, last, on, onPick, nameOf }: { a: Activity; last: boolean; on: boolean; onPick: () => void; nameOf: NameOf }) {
  const who = party(a, nameOf);
  return (
    <motion.li layout="position" initial={{ opacity: 0, y: -8 }} animate={{ opacity: 1, y: 0 }} className="grid grid-cols-[62px_20px_minmax(0,1fr)]">
      <div className="pt-[13px] text-right font-mono text-[11px] font-semibold whitespace-nowrap text-ink tabular-nums">{clockOf(a.t)}</div>
      <div className="relative flex justify-center">
        {!last && <span className="absolute top-0 bottom-0 w-px bg-line" />}
        <span className={cx("relative mt-[15px] size-[11px] rounded-full ring-4 ring-surface", TONE[a.tone].dot)} />
      </div>
      <div className="min-w-0 pt-2.5 pb-3">
        <div className="px-3">
          <div className="text-[14px] leading-snug font-semibold tracking-[-0.01em]">{headline(a, nameOf)}</div>
          <div className="mt-0.5 flex flex-wrap gap-x-2 font-mono text-[10.5px] text-muted">
            {who && <span>{who}</span>}
            {a.block !== null && <span>block {a.block}</span>}
          </div>
        </div>
        <motion.button
          data-act={a.key} type="button" onClick={onPick} aria-pressed={on}
          initial={{ opacity: 0, x: -10 }} animate={{ opacity: 1, x: 0 }}
          className={cx("mt-1.5 flex w-full items-center gap-3 rounded-[14px] px-3 py-2 text-left transition-colors", on ? "bg-ink text-on-ink" : "hover:bg-sunken")}
        >
          <span className={cx("flex size-[30px] shrink-0 items-center justify-center rounded-[9px]", TONE[a.tone].badge)}>{ICON[a.kind]}</span>
          <span className="min-w-0 flex-1">
            <span className="block truncate text-[13.5px] font-semibold">{outcome(a)}</span>
            <span className={cx("block truncate text-[12px]", on ? "text-on-ink/60" : "text-muted")}>{WHO[a.kind]}</span>
          </span>
        </motion.button>
      </div>
    </motion.li>
  );
}

/* ------------------------------------------------------------------ the open decision */
function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0 border-surface px-4 py-3.5 not-first:border-l-2">
      <dt className="label-micro mb-1.5">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </div>
  );
}

function Big({ children, tone }: { children: ReactNode; tone?: string }) {
  return <span className={cx("block truncate text-[17px] leading-tight font-semibold", tone)}>{children}</span>;
}

function Small({ children }: { children: ReactNode }) {
  return <span className="mt-0.5 block truncate font-mono text-[11.5px] text-muted">{children}</span>;
}

function Evidence({ rows }: { rows: [string, ReactNode][] }) {
  const shown = rows.filter(([, v]) => v !== null && v !== undefined && v !== "");
  return (
    <div className="mb-5">
      <div className="label-micro mb-2">Evidence</div>
      <dl className="overflow-hidden rounded-xl border border-line bg-sunken">
        {shown.map(([k, v], i) => (
          <div key={i} className="flex gap-4 border-b border-line px-3.5 py-2 last:border-0">
            <dt className="w-[120px] shrink-0 text-[12px] text-muted">{k}</dt>
            <dd className="min-w-0 font-mono text-[11.5px] leading-relaxed break-all text-ink-2">{v}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function Reasons({ reasons, skipFirst }: { reasons: { code: string; detail: string }[]; skipFirst?: boolean }) {
  const list = skipFirst ? reasons.slice(1) : reasons;
  if (!list.length) return null;
  return (
    <div className="mb-6">
      <div className="label-micro mb-2">Why</div>
      <ul className="space-y-2">
        {list.map((r, i) => (
          <li key={i} className="text-[13.5px] leading-snug text-ink-2">
            <code className="mr-2 rounded-[5px] bg-sunken px-1.5 py-0.5 font-mono text-[11px] text-ink">{codeText(r.code)}</code>{r.detail}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Detail({ a, g, nameOf }: { a: Activity | null; g: GuardState; nameOf: NameOf }) {
  return (
    <section className="scroll-thin min-h-0 overflow-y-auto rounded-(--radius-card) bg-surface">
      {a && (
        <motion.div key={a.key} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.18 }} className="max-w-[860px] px-8 py-7">
          <div className="flex items-center gap-3">
            <span className={cx("inline-flex items-center gap-1.5 text-[12px] font-semibold", TONE[a.tone].text)}>
              <span className={cx("size-1.5 rounded-[2px]", TONE[a.tone].dot)} />{TONE[a.tone].word}
            </span>
            <span className="shrink-0 text-[12px] text-muted">{WHO[a.kind]}</span>
            {a.block !== null && <span className="truncate text-[12px] text-faint">block {a.block}</span>}
          </div>
          <h2 className={cx(DISPLAY, "mt-2 text-[26px] leading-[1.15] wrap-break-word")}>{outcome(a)}</h2>
          <p className="mt-1 text-[14px] text-ink-2">{headline(a, nameOf)}</p>
          {a.kind === "screen" && <ScreenDetail a={a} g={g} nameOf={nameOf} />}
          {a.kind === "verdict" && <VerdictDetail a={a} g={g} nameOf={nameOf} />}
          {a.kind === "guardian" && <GuardianDetail a={a} g={g} />}
        </motion.div>
      )}
    </section>
  );
}

function ScreenDetail({ a, g, nameOf }: { a: Extract<Activity, { kind: "screen" }>; g: GuardState; nameOf: NameOf }) {
  const d = a.d, sim = d.simulation;
  return (
    <>
      <dl className="mt-5 mb-7 grid grid-cols-3 overflow-hidden rounded-[14px] bg-sunken">
        <Fact label="Decision"><Big>{d.decision === "approve" ? "Signed" : "Declined"}</Big><Small>{d.route === "hold" ? "route: hold" : d.decision === "approve" ? "valid about 2 minutes" : "no attestation"}</Small></Fact>
        <Fact label="Asked by"><Big>{nameOf(d.account) ?? shortAddr(d.account, 6, 4)}</Big><Small>{shortAddr(d.account, 8, 6)}</Small></Fact>
        <Fact label="Answered in"><Big>{d.latency_ms} ms</Big><Small>after a simulation on a fork</Small></Fact>
      </dl>
      <Field label="What happened">
        {d.decision === "approve"
          ? `The screener ran ${d.function ?? "the call"} from this account on a copy of the chain. It went through and the monitor's detectors found nothing blocking, so it signed a permission for this one call.`
          : `The screener ran ${d.function ?? "the call"} from this account on a copy of the chain and would not sign it. Without that signature the guard refuses the call.`}
      </Field>
      <Reasons reasons={d.reasons} />
      {sim && (
        <div className="mb-6">
          <div className="label-micro mb-2">The simulated call</div>
          <div className="rounded-xl border border-line px-4 py-3 text-[13px]">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <span>{sim.ok ? "Went through" : "Reverted"}{sim.revert && <> with <ErrorChip name={errorTitle(sim.revert)} size="sm" /></>}</span>
              {sim.gas_used != null && <span className="font-mono text-[12px] text-muted">{sim.gas_used.toLocaleString("en-US")} gas</span>}
              {sim.outflow_wei && <span className="font-mono text-[12px] text-muted">{eth(sim.outflow_wei)} out</span>}
            </div>
            <div className="mt-2.5 border-t border-line pt-2.5">
              <div className="text-[12px] text-muted">The monitor's detectors on that call</div>
              {sim.alerts.length === 0 ? <p className="mt-1 text-[13px]">Nothing raised.</p> : (
                <ul className="mt-1.5 space-y-1">
                  {sim.alerts.map((x, i) => <li key={i} className="flex items-center gap-2.5 text-[13px]"><SeverityTag severity={x.severity} /><span className="font-medium">{x.title}</span></li>)}
                </ul>
              )}
            </div>
          </div>
        </div>
      )}
      <Evidence rows={[["guard", `${g.name} ${g.address}`], ["account", d.account], ["function", d.function ?? d.selector], ["selector", d.selector], ["simulated block", sim?.block ?? null], ["decision id", d.id]]} />
    </>
  );
}

function VerdictDetail({ a, g, nameOf }: { a: Extract<Activity, { kind: "verdict" }>; g: GuardState; nameOf: NameOf }) {
  const v = a.v;
  return (
    <>
      <dl className="mt-5 mb-7 grid grid-cols-3 overflow-hidden rounded-[14px] bg-sunken">
        <Fact label="Verdict"><Big>{titleCase(VERDICT_WORD[v.verdict] ?? v.verdict)}</Big><Small>{v.executed ? "sent to the guard" : v.verdict === "leave" ? "the delay runs its course" : "proposed, not sent"}</Small></Fact>
        <Fact label="Amount"><Big>{eth(v.amount_wei)}</Big><Small>hold {v.hold_id}{v.forced ? " · forced" : ""}</Small></Fact>
        <Fact label="For"><Big>{nameOf(v.account) ?? shortAddr(v.account, 6, 4)}</Big><Small>{shortAddr(v.account, 8, 6)}</Small></Fact>
      </dl>
      <Field label="What happened">{v.reasons[0]?.detail ?? "The verdict service looked at the request and simulated the release."}</Field>
      <Reasons reasons={v.reasons} skipFirst />
      <Evidence rows={[["guard", `${g.name} ${g.address}`], ["hold", String(v.hold_id)], ["scope", v.scope], ["request tx", v.request_tx ?? null], ["verdict tx", v.tx], ["payout tx", v.finalize_tx], ["hold digest", v.hold_digest ?? null], ["verdict id", v.id]]} />
    </>
  );
}

function GuardianDetail({ a, g }: { a: Extract<Activity, { kind: "guardian" }>; g: GuardState }) {
  const x = a.a, tr = x.trigger;
  return (
    <>
      <dl className="mt-5 mb-7 grid grid-cols-3 overflow-hidden rounded-[14px] bg-sunken">
        <Fact label="The monitor saw">{tr ? <><SeverityTag severity={tr.severity} /><Small>{detectorLabel(tr.detector)}</Small></> : <Big>An alert</Big>}</Fact>
        <Fact label="The guardian">
          <Big tone={x.action === "pause" ? "text-ink" : "text-muted"}>{x.action === "pause" ? `Paused ${x.scope}` : x.action === "watch" ? "Put on watch" : "No pause"}</Big>
          <Small>{x.action === "pause" ? `${span(x.duration)}${x.executed ? "" : ", proposed"}` : x.outcome}</Small>
        </Fact>
        <Fact label="Raised"><Big>Block {tr?.block ?? "–"}</Big><Small>{clockOf(x.t)}</Small></Fact>
      </dl>
      <Field label="What happened">{tr ? `The monitor raised “${tr.title}”. The guardian decided what that called for.` : "The monitor raised an alert."}</Field>
      <Reasons reasons={x.reasons} />
      {x.action === "pause" && (
        <div className="mb-6 rounded-xl border border-line px-4 py-3.5">
          <div className="text-[13.5px] font-semibold">What the firewall did</div>
          <p className="mt-0.5 text-[13px] text-ink-2">
            {x.executed ? `It paused ${x.scope} on ${g.name} for ${span(x.duration)}. The pause ends by itself, and the contract refuses another one until a cooldown has passed.` : `It would pause ${x.scope} on ${g.name} for ${span(x.duration)}. Off the local sandbox the call is only proposed for the protocol's own operators.`}
          </p>
        </div>
      )}
      <Evidence rows={[["guard", `${g.name} ${g.address}`], ["alert", tr ? `${tr.alert_id} · ${tr.detector}` : null], ...(tr?.transactions ?? []).map((t): [string, ReactNode] => ["transaction", t]), ["scope", x.scope], ["pause tx", x.tx], ["watched", x.watched.length ? x.watched.join(", ") : null], ["decision id", x.id]]} />
    </>
  );
}
