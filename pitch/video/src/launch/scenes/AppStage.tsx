import React from "react";
import { useCurrentFrame } from "remotion";
import { K, DISPLAY, MONO, SANS, tw, lerp, clamp01, easeIO, easeIn, easeOut, abs } from "../lkit";

// The app's run view (web/src/run/Stage.tsx and the run page around it), rebuilt for the film at the app's own
// pixel sizes: the phase bar, the stage (sources → contract → findings) and the activity strip. The parent
// scales it. Everything is driven by frame cues instead of run events.

const C = { paper: "#eceef0", surface: "#ffffff", sunken: "#f4f5f6", line: "#e2e4e8", lineStrong: "#c8ccd3", ink: "#0b0b0c", ink2: "#2e3136", muted: "#696e76", faint: "#a3a8b0", bad: "#e5383b", ok: "#15803d", warn: "#b45309" };
export const PANEL_W = 928, PANEL_H = 785;
const BAR_H = 52, STRIP_H = 88;
const W = PANEL_W, H = PANEL_H - BAR_H - STRIP_H; // the stage, 928 × 645

// Stage geometry, as Stage.tsx computes it for this size
const pad = 20, labelW = 168, cardW = 176, R = 112;
const xDot = pad + labelW + 14, xCard = W - pad - cardW;
const cx0 = xDot + (xCard - xDot) * 0.47, cy0 = 40 + (H - 74) / 2 + 1, RO = R + 20;
const rowTop = 88, rowBottom = H - 84;
const rowY = (i: number) => rowTop + i * ((rowBottom - rowTop) / 5);
const rad = (d: number) => (d * Math.PI) / 180;
const gap = 5, head = 24, fixH = 60, sep = 14, cardH = 40;
const openH = head + 4 * (cardH + gap) - gap, closedH = head + 2 * (cardH + gap) - gap;
const openTop = Math.max(44, cy0 - (openH + sep + fixH + closedH) / 2 - 3), fixTop = openTop + openH + sep, closedTop = fixTop + fixH;
const xBar = xCard - 12;
const x1 = cx0 + R * 0.86, yOpen0 = cy0 - R * 0.36, yClosed0 = cy0 + R * 0.36;
const yOpen1 = openTop + head + (openH - head) / 2, yClosed1 = closedTop + head + (closedH - head) / 2;
const mid = (xBar - x1) * 0.55;
const spine = (y0: number, y1: number) => `M ${x1} ${y0} C ${x1 + mid} ${y0}, ${xBar - mid} ${y1}, ${xBar} ${y1}`;
const area = (y0: number, y1: number, w: number) => { const h = w / 2; return `M ${x1} ${y0 - h} C ${x1 + mid} ${y0 - h}, ${xBar - mid} ${y1 - h}, ${xBar} ${y1 - h} L ${xBar} ${y1 + h} C ${xBar - mid} ${y1 + h}, ${x1 + mid} ${y0 + h}, ${x1} ${y0 + h} Z`; };
const band = (n: number) => (n ? Math.min(8 + n * 7, R * 0.56) : 0);
const cub = (p0: number[], c1: number[], c2: number[], p1: number[], t: number) => { const u = 1 - t; return [0, 1].map((k) => u * u * u * p0[k] + 3 * u * u * t * c1[k] + 3 * u * t * t * c2[k] + t * t * t * p1[k]); };
const srcCurve = (i: number) => {
  const th = rad(212 - i * (64 / 5)), ex = cx0 + RO * Math.cos(th), ey = cy0 + RO * Math.sin(th), dx = ex - xDot, y = rowY(i);
  return { d: `M ${xDot} ${y} C ${xDot + dx * 0.6} ${y}, ${ex - dx * 0.5} ${ey}, ${ex} ${ey}`, pts: [[xDot, y], [xDot + dx * 0.6, y], [ex - dx * 0.5, ey], [ex, ey]] };
};
const bandPts = (y0: number, y1: number) => [[x1, y0], [x1 + mid, y0], [xBar - mid, y1], [xBar, y1]];
const arc = (r: number, a0: number, a1: number) => { const p = (a: number) => `${cx0 + r * Math.cos(rad(a))} ${cy0 + r * Math.sin(rad(a))}`; return `M ${p(a0)} A ${r} ${r} 0 0 1 ${p(a1)}`; };
const clock = (s: number) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;

export type SrcState = { name: string; state: "idle" | "running" | "done" | "off"; sub: string; tone?: "bad" | "warn" | "ok" };
export type StageCues = {
  start: number; spin: number; copy: number; deployed: number; launch: number; fire: number; sim: number; auto: number; glm: number;
  hunt: number; found: number[]; score0: number; fix: number; fixed: number[]; again1: number; again2: number; ready: number;
};
type Phase = "Build" | "Deploy" | "Baseline scan" | "Audit" | "Verify" | "Score" | "Remediate";
const PHASES: Phase[] = ["Build", "Deploy", "Baseline scan", "Audit", "Verify", "Score", "Remediate"];

export const AppStage: React.FC<{ c: StageCues }> = ({ c }) => {
  const f = useCurrentFrame();
  const sec = (a: number) => Math.max(0, (f - a) / 30);
  const nFound = c.found.filter((t) => f >= t).length;
  const nFixed = c.fixed.filter((t) => f >= t).length;
  const nOpen = nFound - nFixed;
  const iter = f >= c.again2 ? 2 : f >= c.again1 ? 1 : 0;
  const fixing = f >= c.fix - 4 && f < c.fixed[3] + 10;
  const fixDone = f >= c.fixed[3] + 10;
  const accepted = f >= c.ready + 18;
  const sandboxUp = f >= c.spin + 6;
  const deployed = f >= c.deployed;

  // sources (Stage.tsx's order: the five tools, then the audit agent)
  const run = (a: number, b: number) => f >= a && f < b;
  const reRun = (a: number) => run(a, a + 34);
  const S: SrcState[] = [
    run(c.fire, c.fire + 40) || reRun(c.again1 + 4) || reRun(c.again2 + 4) ? { name: "Slither", state: "running", sub: `${clock(sec(f >= c.again2 ? c.again2 + 4 : f >= c.again1 ? c.again1 + 4 : c.fire))} / 1:00` } : f >= c.fire + 40 ? { name: "Slither", state: "done", sub: iter ? "7 low-impact" : "1 High · 1 Med", tone: iter ? undefined : "warn" } : { name: "Slither", state: "idle", sub: "Static analysis" },
    run(c.fire + 4, c.fire + 70) ? { name: "Mythril", state: "running", sub: `${clock(sec(c.fire + 4))} / 2:00` } : f >= c.fire + 70 ? (iter ? { name: "Mythril", state: "done", sub: "no high issues", tone: "ok" } : { name: "Mythril", state: "done", sub: "2 issues", tone: "warn" }) : { name: "Mythril", state: "idle", sub: "Symbolic engine" },
    run(c.sim, c.hunt) || run(c.again1 + 10, c.again1 + 50) || run(c.again2 + 10, c.ready) ? { name: "Foundry", state: "running", sub: f >= c.again1 ? "Running tests" : "Flash-loan attacks" } : f >= c.hunt ? { name: "Foundry", state: "done", sub: f >= c.ready ? "9/9 passed" : iter ? "7/9 passed" : "5/9 passed", tone: f >= c.ready ? "ok" : "warn" } : { name: "Foundry", state: "idle", sub: "Build and tests" },
    run(c.fire, c.hunt - 10) || reRun(c.again1 + 2) || reRun(c.again2 + 2) ? { name: "Echidna", state: "running", sub: `${clock(sec(f >= c.again2 ? c.again2 + 2 : f >= c.again1 ? c.again1 + 2 : c.fire))} / 0:30` } : f >= c.again1 ? { name: "Echidna", state: "done", sub: "all properties hold", tone: "ok" } : f >= c.hunt - 10 ? { name: "Echidna", state: "done", sub: "1 property broken", tone: "bad" } : { name: "Echidna", state: "idle", sub: "Property fuzzing" },
    run(c.fire + 2, c.hunt) ? { name: "Medusa", state: "running", sub: `${clock(sec(c.fire + 2))} / 0:30` } : f >= c.hunt ? { name: "Medusa", state: "done", sub: "no new issues" } : { name: "Medusa", state: "idle", sub: "Parallel fuzzing" },
    run(c.auto, c.fix - 6) ? { name: "Audit agent", state: "running", sub: f >= c.hunt ? "Proving exploits" : f >= c.glm + 40 ? "GLM-5.3 · turn 2" : "GLM-5.3 · turn 1" }
      : run(c.again1 + 6, c.ready) ? { name: "Audit agent", state: "running", sub: "Running tests" }
      : f >= c.ready ? { name: "Audit agent", state: "done", sub: "2 passes done" } : f >= c.fix - 6 ? { name: "Audit agent", state: "done", sub: "1 pass done" } : { name: "Audit agent", state: "idle", sub: "waits for the baseline" },
  ];
  const scanning = S.some((s) => s.state === "running") && !accepted;

  // acceptance: v0 scores 4/8, v1 7/8, v2 8/8
  const passedAt = (i: number) => {
    if (f >= c.ready) return f >= c.ready + i * 2 ? "ok" : "none";
    if (f >= c.again2 - 14 && f < c.again2) return i === 5 ? "bad" : "ok";
    if (f >= c.score0 && f < c.again1) return [0, 2, 3, 6].includes(i) ? "ok" : "bad";
    return "none";
  };
  const passed = Array.from({ length: 8 }, (_, i) => passedAt(i)).filter((x) => x === "ok").length;
  const scored = (f >= c.score0 && f < c.again1) || (f >= c.again2 - 14 && f < c.again2) || f >= c.ready;

  // phase bar
  const phaseOf = (p: Phase): "done" | "active" | "idle" => {
    const i = PHASES.indexOf(p);
    if (iter === 0) {
      const marks = [c.spin, c.copy, c.launch, c.auto, c.hunt, c.score0, c.fix];
      const ends = [c.copy, c.deployed + 6, c.auto, c.hunt, c.score0, c.fix - 2, c.fixed[3] + 10];
      return f >= ends[i] ? "done" : f >= marks[i] ? "active" : "idle";
    }
    const a = iter === 1 ? c.again1 : c.again2;
    const step = [0, 4, 8, 14, 30, 99, 99];
    if (iter === 2 && f >= c.ready) return i < 6 ? "done" : "idle";
    return f >= a + step[i] + 4 ? (i < 4 ? "done" : "idle") : f >= a + step[i] ? "active" : "idle";
  };

  // pulses out of the contract: hits (red), heals (green), scores
  const pulses: { t: number; color: string; w: number }[] = [
    ...c.found.map((t) => ({ t, color: C.bad, w: 2.5 })),
    ...c.fixed.map((t) => ({ t, color: C.ok, w: 2.5 })),
    { t: c.score0, color: "#b45309", w: 1.5 }, { t: c.again2 - 14, color: "#b45309", w: 1.5 }, { t: c.ready, color: C.ok, w: 1.5 },
  ];
  const tSec = f / 30;
  const show = tw(f, c.start, 16, easeOut);
  const contractIn = tw(f, c.copy + 4, 18, easeIO);
  const chain = tw(f, c.spin, 10) * (1 - tw(f, c.copy + 2, 14, easeIO));

  // the activity strip under the stage
  const strip = f >= c.ready ? ["Hn", "Harness", "All 8 acceptance criteria pass on v2"] : f >= c.again2 ? ["Hn", "Harness", "v2 deployed to a fresh sandbox · attacking again"] : f >= c.again1 ? ["Hn", "Harness", "v1 deployed to a fresh sandbox · attacking again"]
    : f >= c.fix - 4 ? ["Re", "Remediation agent", "Fixing CommunityVault.sol · the tests are locked"] : f >= c.hunt ? ["Aa", "Audit agent", "4 findings, each proven by an exploit test"] : f >= c.auto ? ["Aa", "Audit agent", "GLM-5.3 is probing withdraw()"]
    : f >= c.sim ? ["Fo", "Foundry", "Simulating flash-loan attacks"] : f >= c.fire ? ["Ec", "Echidna", "Echidna is fuzzing VaultProps"] : f >= c.launch ? ["Hn", "Harness", "Baseline scan · starting the tools"] : f >= c.copy ? ["Hn", "Harness", "Deploying a copy of CommunityVault"] : f >= c.spin ? ["Hn", "Harness", "Starting a local chain · 31337"] : ["Hn", "Harness", "Preparing the sandbox"];
  const stripKey = strip[2];
  const stripAt = [c.ready, c.again2, c.again1, c.fix - 4, c.hunt, c.auto, c.sim, c.fire, c.launch, c.copy, c.spin, c.start].find((t) => f >= t) ?? c.start;
  const stripIn = tw(f, stripAt, 6, easeOut);

  return (
    <div style={{ position: "relative", width: PANEL_W, height: PANEL_H, borderRadius: 14, background: C.surface, border: `1px solid ${C.line}`, overflow: "hidden", fontFamily: SANS, color: C.ink, opacity: show, boxShadow: "0 1px 2px rgb(11 11 12 / 0.04)" }}>
      {/* ── phase bar ── */}
      <div style={{ position: "absolute", left: 0, top: 0, width: W, height: BAR_H, borderBottom: `1px solid ${C.line}`, display: "flex", alignItems: "center", padding: "0 18px", gap: 7, whiteSpace: "nowrap" }}>
        {iter > 0 && <span style={{ fontFamily: MONO, fontSize: 12.5, color: C.muted, border: `1px solid ${C.line}`, borderRadius: 6, padding: "3px 6px" }}>v{iter - 1} {iter === 1 ? "4/8" : "7/8"}</span>}
        <span style={{ fontFamily: MONO, fontSize: 13, color: "#fff", background: C.ink, borderRadius: 6, padding: "3px 7px" }}>v{iter}</span>
        {PHASES.map((p, i) => {
          const st = phaseOf(p);
          return (
            <React.Fragment key={p}>
              {i > 0 && <span style={{ width: 13, height: 1.5, background: st === "idle" ? C.line : C.ink2 }} />}
              {st === "active" ? (
                <span style={{ display: "flex", alignItems: "center", gap: 6, background: C.ink, color: "#fff", borderRadius: 99, padding: "4px 10px 4px 6px", fontSize: 13, fontWeight: 500 }}>
                  <span style={{ width: 14, height: 14, borderRadius: 99, border: "1.5px solid #fff", display: "flex", alignItems: "center", justifyContent: "center" }}><span style={{ width: 6, height: 6, borderRadius: 99, background: "#fff", opacity: 0.5 + 0.5 * Math.abs(Math.sin(tSec * 4)) }} /></span>{p}
                </span>
              ) : (
                <span style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13, fontWeight: 500, color: st === "done" ? C.ink : C.faint }}>
                  {st === "done" ? <span style={{ width: 15, height: 15, borderRadius: 99, background: C.ink, display: "flex", alignItems: "center", justifyContent: "center" }}><svg width={9} height={9} viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth={4} strokeLinecap="round" strokeLinejoin="round"><path d="M4.5 12.5l5 5L19.5 7" /></svg></span>
                    : <span style={{ width: 14, height: 14, borderRadius: 99, border: `1.5px solid ${C.lineStrong}` }} />}
                  {p}
                </span>
              )}
            </React.Fragment>
          );
        })}
        <span style={{ marginLeft: "auto", display: "flex", alignItems: "baseline", gap: 8 }}>
          <span style={{ fontFamily: MONO, fontSize: 10.5, letterSpacing: "0.08em", textTransform: "uppercase", color: C.muted }}>Elapsed</span>
          <span style={{ fontFamily: MONO, fontSize: 15, color: C.ink, fontVariantNumeric: "tabular-nums" }}>{clock(sec(c.start) * 4)}</span>
        </span>
      </div>

      {/* ── the stage ── */}
      <div style={{ position: "absolute", left: 0, top: BAR_H, width: W, height: H }}>
        <div style={{ position: "absolute", inset: 0, opacity: 0.6, backgroundImage: `radial-gradient(rgb(11 11 12 / 0.12) 1px, transparent 1px)`, backgroundSize: "22px 22px", maskImage: `radial-gradient(circle at ${cx0}px ${cy0}px, black 0, black ${R + 40}px, transparent ${R + 190}px)`, WebkitMaskImage: `radial-gradient(circle at ${cx0}px ${cy0}px, black 0, black ${R + 40}px, transparent ${R + 190}px)` }} />
        <svg width={W} height={H} style={{ position: "absolute", inset: 0, overflow: "visible" }}>
          {/* sources into the contract */}
          {S.map((s, i) => {
            const cv = srcCurve(i);
            const on = s.state === "running";
            return (
              <g key={i}>
                <path d={cv.d} fill="none" stroke={on || s.state === "done" ? C.ink : C.lineStrong} strokeOpacity={on ? 1 : s.state === "done" ? 0.55 : 1} strokeWidth={on ? 1.5 : 1} />
                {on && [0, 0.3, 0.6].map((b) => {
                  const t = ((tSec - b) / 0.9) % 1;
                  const q = cub(cv.pts[0], cv.pts[1], cv.pts[2], cv.pts[3], t < 0 ? t + 1 : t);
                  return <circle key={b} cx={q[0]} cy={q[1]} r={3} fill={C.bad} />;
                })}
              </g>
            );
          })}
          {/* bands: open above, resolved below */}
          {[{ y0: yOpen0, y1: yOpen1, n: nOpen, color: C.bad }, { y0: yClosed0, y1: yClosed1, n: nFixed, color: C.ok }].map((b, k) => (
            <g key={k}>
              <path d={spine(b.y0, b.y1)} fill="none" stroke={C.lineStrong} strokeWidth={1} strokeDasharray="2 4" />
              {b.n > 0 && <path d={area(b.y0, b.y1, band(b.n))} fill={b.color} />}
              {b.n > 0 && <path d={spine(b.y0, b.y1)} fill="none" stroke={C.surface} strokeOpacity={0.6} strokeWidth={1.25} strokeDasharray="2 14" strokeDashoffset={-tSec * 30} />}
            </g>
          ))}
          <rect x={xBar} y={openTop + head} width={3} height={openH - head} rx={1.5} fill={nOpen ? C.bad : C.line} />
          <rect x={xBar} y={closedTop + head} width={3} height={closedH - head} rx={1.5} fill={nFixed ? C.ok : C.line} />
          <path d={`M ${xCard + 17} ${openTop + openH + 4} L ${xCard + 17} ${closedTop - 4}`} fill="none" stroke={fixing ? C.ok : C.lineStrong} strokeWidth={fixing ? 2 : 1} strokeDasharray="3 5" strokeDashoffset={fixing ? -tSec * 24 : 0} />
          {/* pulses */}
          {pulses.map((p, k) => {
            const q = (f - p.t) / 33;
            if (q < 0 || q > 1) return null;
            return <circle key={k} cx={cx0} cy={cy0} r={R + 78 * easeOut(q)} fill="none" stroke={p.color} strokeWidth={p.w} opacity={0.85 * (1 - q)} />;
          })}
          {/* the contract */}
          <g opacity={contractIn}>
            <circle cx={cx0} cy={cy0} r={RO - 2} fill={C.surface} />
            {Array.from({ length: 72 }, (_, i) => {
              const a = rad((i * 360) / 72 - 90), r0 = R + 9, r1 = R + (i % 6 === 0 ? 17 : 14);
              let col = accepted ? C.ok : C.lineStrong;
              if (scanning && !accepted) { const ph = (((tSec - (i / 72) * 2.6) % 2.6) + 2.6) % 2.6 / 2.6; if (ph < 0.22) col = mix(C.ink, C.lineStrong, ph / 0.22); }
              return <line key={i} x1={cx0 + r0 * Math.cos(a)} y1={cy0 + r0 * Math.sin(a)} x2={cx0 + r1 * Math.cos(a)} y2={cy0 + r1 * Math.sin(a)} stroke={col} strokeWidth={1} />;
            })}
            {Array.from({ length: 8 }, (_, i) => {
              const st = passedAt(i);
              return <path key={i} d={arc(R, -90 + i * 45 + 3, -90 + (i + 1) * 45 - 3)} fill="none" strokeWidth={5} stroke={st === "ok" ? C.ok : st === "bad" ? C.bad : C.line} />;
            })}
            <circle cx={cx0} cy={cy0} r={R - 10} fill={C.surface} stroke={C.line} />
          </g>
          {/* the virtual chain, before the contract is deployed into it */}
          {chain > 0.01 && (
            <g opacity={chain}>
              {Array.from({ length: 5 }, (_, i) => {
                const x = cx0 + (i - 2) * 62, p = tw(f, c.spin + i * 3, 9, easeOut);
                const pull = tw(f, c.copy + 2, 14, easeIO);
                const xx = lerp(x, cx0, pull);
                return (
                  <g key={i} opacity={p} transform={`translate(${xx} ${cy0}) scale(${p * lerp(1, 0.4, pull)})`}>
                    {i < 4 && <line x1={22} y1={0} x2={40} y2={0} stroke={C.ink} strokeWidth={1.5} opacity={1 - pull} />}
                    <rect x={-22} y={-22} width={44} height={44} rx={9} fill={i === 2 ? C.ink : C.surface} stroke={i === 2 ? C.ink : C.lineStrong} strokeWidth={1.2} />
                    <path d="M0 -11 L10 -5.5 L10 5.5 L0 11 L-10 5.5 L-10 -5.5 Z M-10 -5.5 L0 0 L10 -5.5 M0 0 L0 11" fill="none" stroke={i === 2 ? "#c5f82a" : C.ink} strokeWidth={1.3} strokeLinejoin="round" />
                  </g>
                );
              })}
            </g>
          )}
        </svg>
        {/* findings travel the red band, fixes the green one */}
        {[...c.found.map((t) => ({ t, ok: false })), ...c.fixed.map((t) => ({ t, ok: true }))].map((d, k) => {
          const q = (f - d.t) / 24;
          if (q < 0 || q > 1) return null;
          const pts = d.ok ? bandPts(yClosed0, yClosed1) : bandPts(yOpen0, yOpen1);
          const p = cub(pts[0], pts[1], pts[2], pts[3], easeIn(q));
          return <span key={k} style={{ position: "absolute", left: p[0] - 6, top: p[1] - 6, width: 12, height: 12, borderRadius: 99, border: `2px solid ${C.surface}`, background: d.ok ? C.ok : C.bad, boxShadow: "0 0 0 1px rgb(18 18 18 / 0.15)", opacity: q > 0.8 ? (1 - q) * 5 : 1 }} />;
        })}

        {/* column heads */}
        <Micro style={{ left: pad, top: 22 }}>Sources</Micro>
        <Micro style={{ left: cx0, top: 22, transform: "translateX(-50%)", display: "flex", alignItems: "center", gap: 6 }}>
          <span style={{ width: 6, height: 6, borderRadius: 99, background: sandboxUp ? C.ink : C.lineStrong, opacity: sandboxUp ? 0.55 + 0.45 * Math.abs(Math.sin(tSec * 2.2)) : 1 }} />
          {sandboxUp ? "Sandbox · chain 31337" : "Sandbox"}
        </Micro>
        <Micro style={{ left: xCard, top: 22 }}>Findings</Micro>

        {/* sources */}
        {S.map((s, i) => {
          const on = s.state === "running";
          return (
            <React.Fragment key={i}>
              <div style={{ position: "absolute", left: pad, top: rowY(i) - 16, width: labelW, textAlign: "right" }}>
                <div style={{ fontSize: 13, lineHeight: "16px", fontWeight: on ? 500 : 400, color: on ? C.ink : s.state === "idle" ? C.muted : C.ink, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{s.name}</div>
                <div style={{ fontSize: 11.5, lineHeight: "16px", fontFamily: on ? MONO : SANS, fontVariantNumeric: "tabular-nums", color: on ? C.ink : s.tone === "bad" ? C.bad : s.tone === "warn" ? C.warn : s.tone === "ok" ? C.ok : C.faint, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{s.sub}</div>
              </div>
              <span style={{ position: "absolute", left: xDot - 4.5, top: rowY(i) - 4.5, width: 9, height: 9, borderRadius: 99, border: `1px solid ${on ? C.bad : s.state === "done" ? C.ink : C.lineStrong}`, background: on ? C.bad : s.state === "done" ? C.ink : C.surface, boxSizing: "border-box" }}>
                {on && (() => { const q = (tSec * 1) % 1; return <span style={{ position: "absolute", inset: -5, borderRadius: 99, border: `1px solid ${C.bad}`, transform: `scale(${1 + q})`, opacity: 1 - q }} />; })()}
              </span>
            </React.Fragment>
          );
        })}

        {/* the contract's face */}
        <div style={{ position: "absolute", left: cx0 - R + 14, top: cy0 - R + 14, width: 2 * R - 28, height: 2 * R - 28, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", textAlign: "center", opacity: contractIn }}>
          <div style={{ fontSize: 12, fontWeight: 500 }}>CommunityVault</div>
          <div style={{ marginTop: 4, fontFamily: DISPLAY, fontWeight: 700, letterSpacing: "-0.04em", lineHeight: 1, fontVariantNumeric: "tabular-nums", fontSize: 66, color: nOpen ? C.bad : nFound && !nOpen ? C.ok : C.ink }}>
            <Roll value={nFound} at={c.found[nFound - 1] ?? -99} f={f} />
          </div>
          <Micro style={{ position: "static", marginTop: 4 }}>{nFound === 1 ? "finding" : "findings"}</Micro>
          <div style={{ marginTop: 6, display: "flex", alignItems: "center", gap: 6, fontFamily: MONO, fontSize: 10, color: C.faint }}>
            <span style={{ borderRadius: 4, background: C.ink, color: "#fff", padding: "0 4px", lineHeight: "14px" }}>v{iter}</span>
            {deployed ? "0x5F…0aa3" : ""}
          </div>
        </div>
        <Micro style={{ left: cx0, top: cy0 + RO + 14, transform: "translateX(-50%)", whiteSpace: "nowrap", opacity: contractIn }}>
          Acceptance <span style={{ marginLeft: 4, fontSize: 12, fontVariantNumeric: "tabular-nums", color: scored ? (passed === 8 ? C.ok : C.ink) : C.faint }}>{scored ? `${passed}/8` : "–/8"}</span>
        </Micro>
        {accepted && (
          <span style={{ position: "absolute", left: cx0 + R * 0.707 - 12, top: cy0 - R * 0.707 - 12, width: 24, height: 24, borderRadius: 99, background: C.ok, boxShadow: `0 0 0 3px ${C.surface}`, display: "flex", alignItems: "center", justifyContent: "center", transform: `scale(${tw(f, c.ready + 18, 12, (t) => 1 - Math.pow(1 - t, 3) * Math.cos(t * 5))})` }}>
            <svg width={13} height={13} viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth={3.5} strokeLinecap="round" strokeLinejoin="round"><path d="M4.5 12.5l5 5L19.5 7" /></svg>
          </span>
        )}

        {/* outcome */}
        <Group x={xCard} y={openTop} title="Open" total={nOpen} color={C.bad} f={f} rows={[
          { label: "Critical", n: 0 },
          { label: "High", n: Math.max(0, Math.min(3, nFound) - Math.min(3, nFixed)) },
          { label: "Medium", n: (nFound >= 4 ? 1 : 0) - (nFixed >= 4 ? 1 : 0) },
          { label: "Low", n: 0 },
        ]} />
        <div style={{ position: "absolute", left: xCard, top: fixTop + 10, width: cardW, display: "flex", alignItems: "center", gap: 10 }}>
          <span style={{ position: "relative", width: 34, height: 34, flex: "none", borderRadius: 99, border: `1px solid ${fixing ? C.ok : fixDone ? C.ink : C.lineStrong}`, background: C.surface, display: "flex", alignItems: "center", justifyContent: "center", color: fixing ? C.ok : fixDone ? C.ink : C.faint }}>
            {fixing && (() => { const q = tSec % 1; return <span style={{ position: "absolute", inset: -4, borderRadius: 99, border: `1px solid ${C.ok}`, transform: `scale(${1 + q * 0.6})`, opacity: 1 - q }} />; })()}
            <svg width={15} height={15} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.75} strokeLinecap="round" strokeLinejoin="round"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z" /></svg>
          </span>
          <span>
            <span style={{ display: "block", fontSize: 12, lineHeight: "16px", fontWeight: fixing ? 500 : 400, color: fixing || fixDone ? C.ink : C.muted }}>Remediation</span>
            <span style={{ display: "block", fontSize: 11, lineHeight: "16px", color: fixing ? C.ok : C.faint }}>{fixing ? "turn 1 · fixing the source" : fixDone ? "1 round done" : "waits for findings"}</span>
          </span>
        </div>
        <Group x={xCard} y={closedTop} title="Resolved" total={nFixed} color={C.ok} f={f} rows={[{ label: "Fixed", n: nFixed }, { label: "Dismissed", n: 0 }]} />
      </div>

      {/* ── the activity strip ── */}
      <div style={{ position: "absolute", left: 0, top: BAR_H + H, width: W, height: STRIP_H, borderTop: `1px solid ${C.line}`, display: "flex", alignItems: "center", padding: "0 20px", gap: 14 }}>
        <span style={{ width: 36, height: 36, borderRadius: 8, border: `1px solid ${C.lineStrong}`, display: "flex", alignItems: "center", justifyContent: "center", fontFamily: MONO, fontSize: 13, color: C.ink }}>{strip[0]}</span>
        <span key={stripKey} style={{ opacity: stripIn, transform: `translateY(${(1 - stripIn) * 6}px)` }}>
          <span style={{ display: "block", fontFamily: MONO, fontSize: 10.5, letterSpacing: "0.08em", textTransform: "uppercase", color: C.muted }}>{strip[1]}</span>
          <span style={{ display: "block", fontSize: 16, color: C.ink, marginTop: 2 }}>{strip[2]}</span>
        </span>
        <span style={{ marginLeft: "auto", width: 132, display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 6 }}>
          <span style={{ fontFamily: MONO, fontSize: 14, color: C.ink2, fontVariantNumeric: "tabular-nums" }}>{clock(sec(stripAt))}</span>
          <span style={{ width: "100%", height: 2, background: C.line, borderRadius: 1, overflow: "hidden" }}><span style={{ display: "block", height: "100%", width: `${Math.min(100, sec(stripAt) * 18)}%`, background: C.ink }} /></span>
        </span>
      </div>
    </div>
  );
};

const mix = (a: string, b: string, t: number) => {
  const pa = [1, 3, 5].map((i) => parseInt(a.slice(i, i + 2), 16)), pb = [1, 3, 5].map((i) => parseInt(b.slice(i, i + 2), 16));
  return `rgb(${pa.map((v, i) => Math.round(v + (pb[i] - v) * t)).join(",")})`;
};
const Micro: React.FC<{ children: React.ReactNode; style?: React.CSSProperties }> = ({ children, style }) => (
  <div style={{ position: "absolute", fontFamily: MONO, fontSize: 10.5, letterSpacing: "0.08em", textTransform: "uppercase", color: C.muted, ...style }}>{children}</div>
);
/** A number that rolls to its new value (0.28 s), like the app's Count. */
const Roll: React.FC<{ value: number; at: number; f: number }> = ({ value, at, f }) => {
  const q = clamp01((f - at) / 8.4);
  const e = easeOut(q);
  return (
    <span style={{ position: "relative", display: "inline-flex", overflow: "hidden", height: "1em", lineHeight: 1 }}>
      {q < 1 && value > 0 && <span style={{ position: "absolute", transform: `translateY(${-0.9 * e}em)`, opacity: 1 - e }}>{value - 1}</span>}
      <span style={{ transform: `translateY(${0.9 * (1 - e)}em)`, opacity: q < 1 ? e : 1 }}>{value}</span>
    </span>
  );
};
const Group: React.FC<{ x: number; y: number; title: string; total: number; color: string; rows: { label: string; n: number }[]; f: number }> = ({ x, y, title, total, color, rows }) => (
  <div style={{ position: "absolute", left: x, top: y, width: cardW }}>
    <div style={{ display: "flex", height: 24, alignItems: "flex-start", justifyContent: "space-between" }}>
      <span style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, fontWeight: 500 }}><span style={{ width: 6, height: 6, borderRadius: 99, background: total ? color : C.lineStrong }} />{title}</span>
      <span style={{ fontFamily: MONO, fontSize: 12, fontVariantNumeric: "tabular-nums", color: total ? color : C.lineStrong }}>{total}</span>
    </div>
    <div style={{ display: "flex", flexDirection: "column", gap }}>
      {rows.map((r) => (
        <div key={r.label} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", height: cardH, borderRadius: 9, border: `1px solid ${r.n ? C.lineStrong : C.line}`, background: r.n ? C.surface : C.sunken, padding: "0 12px", boxSizing: "border-box" }}>
          <span style={{ fontFamily: DISPLAY, fontWeight: 700, letterSpacing: "-0.04em", lineHeight: 1, fontSize: 22, color: r.n ? color : C.lineStrong, fontVariantNumeric: "tabular-nums" }}>{r.n}</span>
          <span style={{ fontSize: 11.5, color: r.n ? C.ink2 : C.faint }}>{r.label}</span>
        </div>
      ))}
    </div>
  </div>
);
