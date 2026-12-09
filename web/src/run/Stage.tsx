/**
 * The attack, drawn as a flow.
 *
 * Left: where the attacks come from (the tools and the audit agent). A line carries
 * pulses into the contract while that source is working.
 * Middle: the contract inside the sandbox. The ring is the acceptance criteria, one
 * segment each. The figure is how many findings have been raised against this contract.
 * Right: where those findings stand. A red band carries the open ones, a green band the
 * resolved ones, and each band is as thick as its count. A fix moves findings from the
 * red band to the green one.
 */
import { AnimatePresence, motion } from "motion/react";
import { Check, Wrench } from "lucide-react";
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { cx } from "../components/ui";
import { clock, shortAddr } from "../lib/format";
import { TOOL_KEYS, TOOL_META, type RunState, type ToolKey } from "../lib/run";

/** Height when the stage is not given one by its container. */
const DEFAULT_H = 492;
const rad = (deg: number) => (deg * Math.PI) / 180;
const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));

// Theme colours. CSS variables work in SVG paint attributes and in inline styles alike.
const C = { line: "var(--color-line)", lineStrong: "var(--color-line-strong)", ink: "var(--color-ink)", signal: "var(--color-bad)", ok: "var(--color-ok)", warn: "var(--color-warn)", surface: "var(--color-surface)" };

type SourceKey = ToolKey | "auditor";
const SOURCES: SourceKey[] = [...TOOL_KEYS, "auditor"];

interface Source {
  name: string;
  state: "idle" | "running" | "done" | "failed" | "off";
  sub: string;
  tone: "bad" | "warn" | "ok" | null;
}

function useSize<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [size, setSize] = useState({ w: 0, h: 0 });
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const read = () => setSize((s) => (s.w === el.clientWidth && s.h === el.clientHeight ? s : { w: el.clientWidth, h: el.clientHeight }));
    read();
    const ro = new ResizeObserver(read);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, size.w, size.h] as const;
}

function arc(cx0: number, cy0: number, r: number, a0: number, a1: number) {
  const p = (a: number) => `${cx0 + r * Math.cos(rad(a))} ${cy0 + r * Math.sin(rad(a))}`;
  return `M ${p(a0)} A ${r} ${r} 0 ${a1 - a0 > 180 ? 1 : 0} 1 ${p(a1)}`;
}

function sourceOf(view: RunState, k: SourceKey, now: () => number): Source {
  if (k === "auditor") {
    const a = view.agents.auditor;
    if (view.mode === "tools") return { name: "Audit agent", state: "off", sub: "off in this mode", tone: null };
    if (a.state === "active") return { name: "Audit agent", state: "running", sub: a.action ?? `turn ${a.turn}`, tone: null };
    if (a.state === "done") return { name: "Audit agent", state: "done", sub: `${a.passes} pass${a.passes === 1 ? "" : "es"} done`, tone: null };
    if (a.state === "stopped") return { name: "Audit agent", state: "failed", sub: "stopped early", tone: "bad" };
    return { name: "Audit agent", state: "idle", sub: "waits for the baseline", tone: null };
  }
  const t = view.tools[k];
  const name = TOOL_META[k].name;
  if (t.state === "running") return { name, state: "running", sub: t.since !== undefined ? clock(now() - t.since) + (t.budget ? ` / ${clock(t.budget)}` : "") : "running", tone: null };
  if (t.state === "missing") return { name, state: "off", sub: "not installed", tone: null };
  if (t.state === "failed") return { name, state: "failed", sub: t.short ?? "failed", tone: "bad" };
  if (t.state === "done") return { name, state: "done", sub: t.short ?? "done", tone: t.tone === "bad" ? "bad" : t.tone === "warn" ? "warn" : t.tone === "ok" ? "ok" : null };
  return { name, state: "idle", sub: TOOL_META[k].role, tone: null };
}

export function Stage({ view, now, live }: { view: RunState; now: () => number; live: boolean; elapsed?: number }) {
  const [ref, W, measuredH] = useSize<HTMLDivElement>();
  const H = measuredH || DEFAULT_H;

  // Effects keep playing for a moment after the last event, so the ending is not cut off.
  const [linger, setLinger] = useState(false);
  const [prevLive, setPrevLive] = useState(live);
  if (prevLive !== live) {
    setPrevLive(live);
    if (prevLive && !live) setLinger(true);
  }
  useEffect(() => {
    if (!linger) return;
    const id = window.setTimeout(() => setLinger(false), 2600);
    return () => window.clearTimeout(id);
  }, [linger]);
  const fxOn = live || linger;

  // Geometry, in real pixels so text never scales.
  const pad = 20;
  const labelW = clamp(W * 0.19, 92, 168);
  const cardW = clamp(W * 0.2, 104, 176);
  const headRoom = 40, footRoom = 34; // column heads above the contract, its acceptance label below
  const R = clamp(Math.min(W * 0.135, (H - headRoom - footRoom) / 2 - 52), 60, 112);
  const xDot = pad + labelW + 14;
  const xCard = W - pad - cardW;
  const cx0 = xDot + (xCard - xDot) * 0.47;
  const cy0 = headRoom + (H - headRoom - footRoom) / 2 + 1;
  const RO = R + 20; // where lines and bands meet the contract
  const rowTop = clamp(H * 0.18, 64, 88), rowBottom = H - clamp(H * 0.17, 60, 84);
  const rowY = (i: number) => rowTop + i * ((rowBottom - rowTop) / (SOURCES.length - 1));

  const it = view.iterations.find((i) => i.n === view.iteration);
  const sandboxUp = !!it?.sandbox?.up;
  const running = view.status === "running";
  const finished = view.status === "finished";
  const accepted = finished && view.accepted === true;
  const criteria = view.criteria;
  const segments = criteria?.length ?? 8;
  const passed = criteria?.filter((c) => c.passed).length ?? 0;
  const slice = 360 / segments;
  const scanning = running && !criteria;
  const name = (view.contracts[0] ?? view.target ?? "Contract").replace(/\.sol$/, "");
  const address = it?.deployed ? Object.values(it.deployed)[0] : undefined;

  const openList = view.findings.filter((f) => ["confirmed", "suspected", "unreproduced", "verifying"].includes(f.status));
  const sev = (s: string[]) => openList.filter((f) => s.includes(f.severity)).length;
  const fixed = view.findings.filter((f) => f.status === "resolved").length;
  const dismissed = view.findings.filter((f) => f.status === "false_positive").length;
  const nOpen = openList.length;
  const nClosed = fixed + dismissed;
  const band = (n: number) => (n ? Math.min(8 + n * 7, R * 0.56) : 0);

  // Outcome column layout: the cards shrink on a short stage, and the column stays centred on the contract.
  const gap = 5, head = 24, fixH = 60, sep = 14;
  const cardH = clamp((H - 76 - (2 * head + sep + fixH + 4 * gap)) / 6, 26, 40);
  const openRows = [
    { label: "Critical", n: sev(["critical"]) },
    { label: "High", n: sev(["high"]) },
    { label: "Medium", n: sev(["medium"]) },
    { label: "Low", n: sev(["low", "informational"]) },
  ];
  const closedRows = [
    { label: "Fixed", n: fixed },
    { label: "Dismissed", n: dismissed },
  ];
  const openH = head + openRows.length * (cardH + gap) - gap;
  const closedH = head + closedRows.length * (cardH + gap) - gap;
  const openTop = Math.max(44, cy0 - (openH + sep + fixH + closedH) / 2 - 3);
  const fixTop = openTop + openH + sep;
  const closedTop = fixTop + fixH;
  const xBar = xCard - 12;

  // Bands leave the right side of the contract (the face is drawn over their start) and end at the group's bar.
  const x1 = cx0 + R * 0.86;
  const yOpen0 = cy0 - R * 0.36, yClosed0 = cy0 + R * 0.36;
  const yOpen1 = openTop + head + (openH - head) / 2, yClosed1 = closedTop + head + (closedH - head) / 2;
  const mid = (xBar - x1) * 0.55;
  const spine = (y0: number, y1: number) => `M ${x1} ${y0} C ${x1 + mid} ${y0}, ${xBar - mid} ${y1}, ${xBar} ${y1}`;
  const area = (y0: number, y1: number, w: number) => {
    const h = w / 2;
    return `M ${x1} ${y0 - h} C ${x1 + mid} ${y0 - h}, ${xBar - mid} ${y1 - h}, ${xBar} ${y1 - h} L ${xBar} ${y1 + h} C ${xBar - mid} ${y1 + h}, ${x1 + mid} ${y0 + h}, ${x1} ${y0 + h} Z`;
  };
  const dOpen = spine(yOpen0, yOpen1);
  const dClosed = spine(yClosed0, yClosed1);

  const curve = (i: number) => {
    const th = rad(212 - i * (64 / (SOURCES.length - 1)));
    const ex = cx0 + RO * Math.cos(th), ey = cy0 + RO * Math.sin(th);
    const dx = ex - xDot, y = rowY(i);
    return `M ${xDot} ${y} C ${xDot + dx * 0.6} ${y}, ${ex - dx * 0.5} ${ey}, ${ex} ${ey}`;
  };

  const fixer = view.agents.remediator;
  const fixing = fixer.state === "active";
  const fixSub = view.mode === "tools" ? "off in this mode" : fixing ? (fixer.action ?? `turn ${fixer.turn}`) : fixer.state === "done" ? `${fixer.passes} round${fixer.passes === 1 ? "" : "s"} done` : fixer.state === "stopped" ? "stopped early" : "waits for findings";

  const ringColor = (i: number) => {
    const c = criteria?.[i];
    return !c ? C.line : c.passed ? C.ok : c.required ? C.signal : C.lineStrong;
  };
  const ticks = 72;

  return (
    <div ref={ref} className="relative h-[492px] overflow-hidden bg-surface fit:h-full fit:min-h-[360px]">
      {W > 0 && (
        <>
          <div className="dot-grid pointer-events-none absolute inset-0 opacity-60" style={{ maskImage: `radial-gradient(circle at ${cx0}px ${cy0}px, black 0, black ${R + 40}px, transparent ${R + 190}px)` }} />

          <svg width={W} height={H} className="absolute inset-0" aria-hidden>
            {/* Sources into the contract */}
            {SOURCES.map((k, i) => {
              const s = sourceOf(view, k, now);
              const d = curve(i);
              const on = s.state === "running";
              return (
                <g key={k}>
                  <path d={d} fill="none" stroke={on || s.state === "done" ? C.ink : C.lineStrong} strokeOpacity={on ? 1 : s.state === "done" ? 0.55 : 1} strokeWidth={on ? 1.5 : 1} strokeDasharray={s.state === "off" ? "2 4" : undefined} style={{ transition: "stroke 0.3s, stroke-opacity 0.3s" }} />
                  {on &&
                    [0, 0.3, 0.6].map((b) => (
                      <circle key={b} r={3} fill={C.signal}>
                        <animateMotion dur="0.9s" begin={`${b}s`} repeatCount="indefinite" path={d} />
                      </circle>
                    ))}
                </g>
              );
            })}

            {/* Findings out of the contract: open above, resolved below */}
            <Band spine={dOpen} area={area(yOpen0, yOpen1, band(nOpen))} on={nOpen > 0} color={C.signal} />
            <Band spine={dClosed} area={area(yClosed0, yClosed1, band(nClosed))} on={nClosed > 0} color={C.ok} />
            <rect x={xBar} y={openTop + head} width={3} height={openH - head} rx={1.5} fill={nOpen ? C.signal : C.line} style={{ transition: "fill 0.4s" }} />
            <rect x={xBar} y={closedTop + head} width={3} height={closedH - head} rx={1.5} fill={nClosed ? C.ok : C.line} style={{ transition: "fill 0.4s" }} />

            {/* Open findings pass through the remediation agent to become resolved */}
            <path
              d={`M ${xCard + 17} ${openTop + openH + 4} L ${xCard + 17} ${closedTop - 4}`} fill="none"
              stroke={fixing ? C.ok : C.lineStrong} strokeWidth={fixing ? 2 : 1} strokeDasharray="3 5" className={fixing ? "animate-dash" : undefined}
            />

            {/* Pulses from the contract */}
            {fxOn &&
              view.fx.filter((f) => f.kind !== "tx").map((f) => (
                <motion.circle
                  key={f.seq} cx={cx0} cy={cy0} fill="none" strokeWidth={f.kind === "hit" ? 2.5 : 1.5}
                  stroke={f.kind === "hit" ? C.signal : f.kind === "heal" ? C.ok : f.kind === "score" ? (criteria?.every((c) => c.passed || !c.required) ? C.ok : C.warn) : C.ink}
                  initial={{ r: R, opacity: 0.85 }} animate={{ r: R + 78, opacity: 0 }} transition={{ duration: 1.1, ease: "easeOut" }}
                />
              ))}

            {/* The contract: tick ring, acceptance ring, face */}
            <circle cx={cx0} cy={cy0} r={RO - 2} fill={C.surface} />
            {Array.from({ length: ticks }, (_, i) => {
              const a = rad((i * 360) / ticks - 90);
              const r0 = R + 9, r1 = R + (i % 6 === 0 ? 17 : 14);
              return (
                <line
                  key={i} x1={cx0 + r0 * Math.cos(a)} y1={cy0 + r0 * Math.sin(a)} x2={cx0 + r1 * Math.cos(a)} y2={cy0 + r1 * Math.sin(a)}
                  stroke={accepted ? C.ok : C.lineStrong} strokeWidth={1} className={scanning ? "tick-chase" : undefined}
                  style={scanning ? { animationDelay: `${(i / ticks) * 2.6}s` } : undefined}
                />
              );
            })}
            {Array.from({ length: segments }, (_, i) => (
              <motion.path
                key={`${segments}-${i}`} d={arc(cx0, cy0, R, -90 + i * slice + 3, -90 + (i + 1) * slice - 3)} fill="none" strokeWidth={5}
                initial={false} animate={{ stroke: ringColor(i) }} transition={{ duration: 0.3, delay: criteria && fxOn ? i * 0.07 : 0 }}
              />
            ))}
            <circle cx={cx0} cy={cy0} r={R - 10} fill={C.surface} stroke={C.line} />
          </svg>

          {/* A confirmed finding travels the red band to the Open column; a fix travels the green one */}
          {fxOn &&
            view.fx.filter((f) => f.kind === "hit" || f.kind === "heal").map((f) => (
              <motion.span
                key={f.seq} className="pointer-events-none absolute top-0 left-0 size-3 rounded-full border-2 border-surface"
                style={{ offsetPath: `path("${f.kind === "hit" ? dOpen : dClosed}")`, background: f.kind === "hit" ? C.signal : C.ok, boxShadow: "0 0 0 1px rgb(18 18 18 / 0.15)" }}
                initial={{ offsetDistance: "0%", opacity: 1 }} animate={{ offsetDistance: "100%", opacity: [1, 1, 0] }} transition={{ duration: 0.8, ease: "easeIn" }}
              />
            ))}

          {/* Column heads */}
          <div className="label-micro absolute" style={{ left: pad, top: 22 }}>Sources</div>
          <div className="label-micro absolute flex -translate-x-1/2 items-center gap-1.5 whitespace-nowrap" style={{ left: cx0, top: 22 }}>
            <span className={cx("size-1.5 rounded-full", sandboxUp ? "animate-breathe bg-ink" : "bg-line-strong")} />
            {sandboxUp ? `Sandbox · chain ${it?.sandbox?.chainId}` : finished || view.status === "failed" ? "Sandbox closed" : "Sandbox"}
          </div>
          <div className="label-micro absolute" style={{ left: xCard, top: 22 }}>Findings</div>

          {/* Sources */}
          {SOURCES.map((k, i) => {
            const s = sourceOf(view, k, now);
            const on = s.state === "running";
            return (
              <div key={k}>
                <div className="absolute text-right" style={{ left: pad, top: rowY(i) - 16, width: labelW }} title={`${s.name}: ${s.sub}`}>
                  <div className={cx("truncate text-[13px] leading-4 transition-colors", on ? "font-medium text-ink" : s.state === "idle" || s.state === "off" ? "text-muted" : "text-ink")}>{s.name}</div>
                  <div className={cx("truncate text-[11.5px] leading-4", on ? "font-mono text-ink tabular-nums" : s.tone === "bad" ? "text-bad" : s.tone === "warn" ? "text-warn" : "text-faint")}>{s.sub}</div>
                </div>
                <span
                  className={cx(
                    "absolute size-[9px] rounded-full border transition-colors",
                    on ? "border-bad bg-bad" : s.state === "done" ? "border-ink bg-ink" : s.state === "failed" ? "border-bad bg-bad" : "border-line-strong bg-surface",
                  )}
                  style={{ left: xDot - 4.5, top: rowY(i) - 4.5 }}
                >
                  {on && <span className="absolute -inset-[5px] animate-ping rounded-full border border-bad" />}
                </span>
              </div>
            );
          })}

          {/* The contract face */}
          <div className="absolute flex flex-col items-center justify-center text-center" style={{ left: cx0 - R + 14, top: cy0 - R + 14, width: 2 * R - 28, height: 2 * R - 28 }}>
            <div className="max-w-full truncate text-[12px] font-medium" title={view.target}>{name}</div>
            <div className="figure mt-1 flex items-start justify-center" style={{ fontSize: clamp(R * 0.62, 44, 66), color: nOpen ? C.signal : view.findings.length && !nOpen ? C.ok : C.ink, transition: "color 0.4s" }}>
              <Count value={view.findings.length} />
            </div>
            <div className="label-micro mt-1">{view.findings.length === 1 ? "finding" : "findings"}</div>
            <div className="mt-1.5 flex items-center gap-1.5 font-mono text-[10px] text-faint">
              <AnimatePresence mode="popLayout" initial={false}>
                <motion.span
                  key={view.iteration} className="rounded-[4px] bg-ink px-1 leading-[14px] text-on-ink"
                  initial={{ y: -8, opacity: 0 }} animate={{ y: 0, opacity: 1 }} exit={{ y: 8, opacity: 0 }}
                >
                  v{view.iteration}
                </motion.span>
              </AnimatePresence>
              {address ? shortAddr(address, 4, 4) : (it?.sha?.slice(0, 7) ?? "")}
            </div>
          </div>
          <div className="label-micro absolute -translate-x-1/2 whitespace-nowrap" style={{ left: cx0, top: cy0 + RO + 14 }}>
            Acceptance <span className={cx("ml-1 text-[12px] tabular-nums", criteria ? (passed === segments ? "text-ok" : "text-ink") : "text-faint")}>{criteria ? `${passed}/${segments}` : `–/${segments}`}</span>
          </div>
          {accepted && (
            <motion.span
              className="absolute flex size-6 items-center justify-center rounded-full bg-ok text-on-status ring-[3px] ring-surface"
              style={{ left: cx0 + R * 0.707 - 12, top: cy0 - R * 0.707 - 12 }}
              initial={{ scale: 0 }} animate={{ scale: 1 }} transition={{ type: "spring", stiffness: 380, damping: 16, delay: 0.3 }}
            >
              <Check size={13} strokeWidth={3.5} />
            </motion.span>
          )}

          {/* Outcome */}
          <Group x={xCard} y={openTop} w={cardW} title="Open" total={nOpen} color={C.signal} rows={openRows} h={cardH} gap={gap} />
          <div className="absolute flex items-center gap-2.5" style={{ left: xCard, top: fixTop + 10, width: cardW }} title={`Remediation agent: ${fixSub}`}>
            <span className={cx("relative flex size-[34px] shrink-0 items-center justify-center rounded-full border bg-surface transition-colors", fixing ? "border-ok text-ok" : fixer.state === "done" ? "border-ink text-ink" : "border-line-strong text-faint")}>
              {fixing && <span className="absolute -inset-[4px] animate-ping rounded-full border border-ok" />}
              <Wrench size={15} strokeWidth={1.75} />
            </span>
            <span className="min-w-0">
              <span className={cx("block truncate text-[12px] leading-4", fixing ? "font-medium text-ink" : fixer.state === "done" ? "text-ink" : "text-muted")}>Remediation</span>
              <span className={cx("block truncate text-[11px] leading-4", fixing ? "text-ok" : "text-faint")}>{fixSub}</span>
            </span>
          </div>
          <Group x={xCard} y={closedTop} w={cardW} title="Resolved" total={nClosed} color={C.ok} rows={closedRows} h={cardH} gap={gap} />
        </>
      )}
    </div>
  );
}

/** One outgoing band. Its thickness is the count it carries; with nothing to carry it is a hairline. */
function Band({ spine, area, on, color }: { spine: string; area: string; on: boolean; color: string }) {
  return (
    <g>
      <path d={spine} fill="none" stroke={C.lineStrong} strokeWidth={1} strokeDasharray="2 4" />
      <motion.path fill={color} initial={false} animate={{ d: area, opacity: on ? 1 : 0 }} transition={{ type: "spring", stiffness: 130, damping: 20 }} />
      {on && <path d={spine} fill="none" stroke={C.surface} strokeOpacity={0.6} strokeWidth={1.25} strokeDasharray="2 14" className="animate-dash-slow" />}
    </g>
  );
}

function Group({ x, y, w, title, total, color, rows, h, gap }: { x: number; y: number; w: number; title: string; total: number; color: string; rows: { label: string; n: number }[]; h: number; gap: number }) {
  return (
    <div className="absolute" style={{ left: x, top: y, width: w }}>
      <div className="flex h-6 items-start justify-between">
        <span className="flex items-center gap-1.5 text-[12px] font-medium">
          <span className="size-1.5 rounded-full" style={{ background: total ? color : C.lineStrong }} />
          {title}
        </span>
        <span className="font-mono text-[12px] tabular-nums" style={{ color: total ? color : C.lineStrong }}>{total}</span>
      </div>
      <div className="flex flex-col" style={{ gap }}>
        {rows.map((r) => (
          <div key={r.label} className={cx("flex items-center justify-between rounded-[9px] border px-3 transition-colors duration-300", r.n ? "border-line-strong bg-surface" : "border-line bg-sunken")} style={{ height: h }}>
            <span className="figure text-[22px]" style={{ color: r.n ? color : C.lineStrong, transition: "color 0.3s" }}><Count value={r.n} /></span>
            <span className={cx("truncate pl-2 text-right text-[11.5px] leading-tight", r.n ? "text-ink-2" : "text-faint")}>{r.label}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

/** A number that rolls to its new value. */
function Count({ value }: { value: ReactNode }) {
  return (
    <span className="relative inline-flex overflow-hidden" style={{ height: "1em", lineHeight: 1 }}>
      <AnimatePresence mode="popLayout" initial={false}>
        <motion.span key={String(value)} initial={{ y: "0.9em", opacity: 0 }} animate={{ y: 0, opacity: 1 }} exit={{ y: "-0.9em", opacity: 0 }} transition={{ duration: 0.28, ease: "easeOut" }}>
          {value}
        </motion.span>
      </AnimatePresence>
    </span>
  );
}
