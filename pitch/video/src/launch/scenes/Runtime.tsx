import React from "react";
import { AbsoluteFill, useCurrentFrame } from "remotion";
import { K, DISPLAY, MONO, SANS, W, H, Said, Reveal, Tag, PaperGrid, DotGrid, Corners, Icon, Micro, Mark, Flash, Vignette, Odometer, Draw, tw, keys, lerp, clamp01, easeIO, easeIn, easeOut, expo, abs, shake, punch, fade, rand, seeded } from "../lkit";
import { at, end, sec, mark, beatF, F } from "../time";

// ─── 6 · The turn: "Tested. Fixed. Deployed." on the beat, then the screen cracks on the question ──────
const WORDS = ["Tested.", "Fixed.", "Deployed."];
// the crack: a jagged line from the full stop of "Deployed." across the frame (also the split line)
const CRACK: [number, number][] = [[860, 0], [905, 140], [868, 250], [930, 372], [900, 470], [962, 560], [930, 660], [1004, 790], [968, 900], [1030, 1080]];
const BRANCHES: [number, number][][] = [
  [[930, 372], [1080, 330], [1190, 360], [1330, 300]],
  [[962, 560], [820, 600], [700, 580], [560, 640]],
  [[1004, 790], [1150, 840], [1270, 820]],
  [[905, 140], [760, 120], [640, 160]],
];
const poly = (pts: [number, number][]) => "M " + pts.map((p) => p.join(" ")).join(" L ");

export const Turn: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("shipped");
  const turn = mark("turn");
  // the three words land on the first three beats after the scene starts (c_main's grid, a beat every 15 frames)
  const k0 = Math.ceil((s.from + 2 - beatF(0)) / 15);
  const wAt = [beatF(k0), beatF(k0 + 1), beatF(k0 + 2)];
  const tWhat = at("second", "What happens");
  const crack = tw(f, tWhat - 2, 10, easeOut);
  const dim = tw(f, turn, 10);
  const shk = shake(f, [{ f: turn, amp: 8 }, { f: tWhat - 2, amp: 30, dur: 18 }, ...wAt.map((t) => ({ f: t, amp: 4, dur: 6 }))]);
  return (
    <AbsoluteFill style={{ background: K.dark, overflow: "hidden" }}>
      <DotGrid opacity={0.4} />
      <AbsoluteFill style={{ transform: shk }}>
        {/* the three words */}
        <div style={{ ...abs(150, 170), opacity: 1 - tw(f, tWhat - 8, 10) * 0.94 }}>
          {WORDS.map((w, i) => {
            const p = tw(f, wAt[i], 10, expo);
            const strike = tw(f, turn + 4 + i * 4, 8, easeIO);
            return (
              <div key={i} style={{ display: "flex", alignItems: "center", gap: 34, height: 170, opacity: p, transform: `translateY(${(1 - p) * 50}px)` }}>
                <span style={{ position: "relative", fontFamily: DISPLAY, fontWeight: 800, fontSize: 158, letterSpacing: "-0.05em", color: dim > 0.5 ? "#55595f" : "#fff" }}>
                  {w}
                  <span style={{ position: "absolute", left: 0, right: 0, top: "52%", height: 10, background: K.red, transformOrigin: "left center", transform: `scaleX(${strike})` }} />
                </span>
                <span style={{ width: 74, height: 74, borderRadius: 99, background: dim > 0.5 ? "#26282d" : K.lime, display: "flex", alignItems: "center", justifyContent: "center", transform: `scale(${tw(f, wAt[i] + 4, 10, (t) => 1 - Math.pow(1 - t, 3) * Math.cos(t * 5))})` }}>
                  <Icon name="check" size={44} color={dim > 0.5 ? "#55595f" : K.ink} stroke={3.4} />
                </span>
              </div>
            );
          })}
        </div>
        {/* the question */}
        <div style={{ ...abs(150, 760) }}>
          <Said line="second" phrase="But then comes the second problem." size={52} color={K.darkMuted} weight={700} out={tWhat - 6} />
        </div>
        <div style={{ ...abs(0, 380, W), display: "flex", flexDirection: "column", alignItems: "center" }}>
          <Said line="second" phrase="What happens" size={150} color="#fff" />
          <Said line="second" phrase="after you deploy?" size={150} color="#fff" accent={["deploy?"]} accentColor={K.red} markColor="" />
        </div>
        {/* the crack */}
        <svg width={W} height={H} style={{ position: "absolute", inset: 0 }}>
          <path d={poly(CRACK)} stroke="#fff" strokeWidth={34} fill="none" opacity={0.08} pathLength={1} strokeDasharray="1 1" strokeDashoffset={1 - crack} />
          <path d={poly(CRACK)} stroke="#fff" strokeWidth={14} fill="none" opacity={0.18} pathLength={1} strokeDasharray="1 1" strokeDashoffset={1 - crack} />
          <path d={poly(CRACK.map(([x, y]) => [x + 5, y + 2] as [number, number]))} stroke="#000" strokeWidth={3} fill="none" pathLength={1} strokeDasharray="1 1" strokeDashoffset={1 - crack} strokeLinejoin="bevel" />
          <path d={poly(CRACK)} stroke="#fff" strokeWidth={5} fill="none" pathLength={1} strokeDasharray="1 1" strokeDashoffset={1 - crack} strokeLinejoin="bevel" />
          {crack > 0.9 && Array.from({ length: 14 }, (_, k) => { const [x, y] = CRACK[1 + (k % 8)]; const q = clamp01((f - tWhat - 4) / 26); const a = seeded(k) * Math.PI * 2; const d = 30 + 160 * q * (0.4 + seeded(k + 9)); return <polygon key={k} points={`0,0 ${10 + seeded(k + 3) * 14},4 4,${12 + seeded(k + 5) * 10}`} fill="#fff" opacity={0.85 * (1 - q)} transform={`translate(${x + d * Math.cos(a)} ${y + d * Math.sin(a) + 120 * q * q}) rotate(${q * 240 + k * 30})`} />; })}
          {BRANCHES.map((b, i) => <Draw key={i} d={poly(b)} at={tWhat + 2 + i * 2} dur={8} stroke="#ffffffcc" width={2.2} cap="butt" />)}
        </svg>
      </AbsoluteFill>
      <Flash at={tWhat - 2} color="#fff" dur={6} peak={0.35} />
    </AbsoluteFill>
  );
};

/** Splits the outgoing picture along the crack and slides both halves apart (the turn → the web). */
export const CrackSplit: React.FC<{ at: number; children: React.ReactNode }> = ({ at: a, children }) => {
  const f = useCurrentFrame();
  // the crack opens a little, holds for a breath, then both halves fall away
  const sp = keys(f, [a, a + 5, a + 9, a + 28], [0, 0.025, 0.035, 1], easeIn);
  const left = `polygon(0px 0px, ${CRACK.map(([x, y]) => `${x}px ${y}px`).join(", ")}, 0px ${H}px)`;
  const right = `polygon(${W}px 0px, ${CRACK.map(([x, y]) => `${x}px ${y}px`).join(", ")}, ${W}px ${H}px)`;
  return (
    <AbsoluteFill>
      <AbsoluteFill style={{ clipPath: left, transform: `translate(${-sp * 1150}px, ${sp * 60}px) rotate(${-sp * 4}deg)` }}>{children}</AbsoluteFill>
      <AbsoluteFill style={{ clipPath: right, transform: `translate(${sp * 1150}px, ${-sp * 60}px) rotate(${sp * 4}deg)` }}>{children}</AbsoluteFill>
    </AbsoluteFill>
  );
};

// ─── lanes: a stream of packets from left to right through a middle node ───────────────────────────
const LY = 640, X0 = 330, X1 = 960, X2 = 1590, NR = 84;
type Packet = { t: number; bad: boolean; label?: string };
/** Where packet `p` is at frame f (null if not on screen), whether it was stopped and where it died. */
const packetAt = (f: number, p: Packet, speed: number, stopAt: number | null) => {
  const d = (f - p.t) * speed;
  const x = X0 + NR + d;
  if (d < 0) return null;
  if (stopAt !== null && x >= stopAt) return { x: stopAt, dead: f - (p.t + (stopAt - X0 - NR) / speed) };
  if (x > X2 - NR) return { x: X2 - NR, dead: -1, arrived: f - (p.t + (X2 - NR - X0 - NR) / speed) };
  return { x, dead: -1 };
};

const Node: React.FC<{ x: number; icon: React.ReactNode; label: React.ReactNode; dark?: boolean; ring?: string; fill?: string; show?: number; style?: React.CSSProperties; sub?: React.ReactNode }> = ({ x, icon, label, dark, ring, fill, show = 1, style, sub }) => (
  <>
    <div style={{ ...abs(x - NR, LY - NR, NR * 2, NR * 2), borderRadius: 999, background: fill ?? (dark ? "#17181b" : K.surface), border: `2px solid ${ring ?? (dark ? "#2a2c31" : K.lineStrong)}`, display: "flex", alignItems: "center", justifyContent: "center", opacity: show, transform: `scale(${0.6 + 0.4 * show})`, ...style }}>{icon}</div>
    <div style={{ ...abs(x - 220, LY + NR + 22, 440), textAlign: "center", fontFamily: SANS, fontSize: 26, fontWeight: 700, color: dark ? "#d7d9dd" : K.ink, opacity: show }}>{label}{sub}</div>
  </>
);

// ─── 7 · The web: requests → a shield (Cloudflare, FortiGate) → your app; the bad ones stop at the shield ─
export const Web: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("web");
  const tShield = at("web", "shields");
  const tCf = at("web", "Cloudflare"), tFg = at("web", "FortiGate"), tInspect = at("web", "inspect"), tStop = at("web", "stop attacks");
  const shield = tw(f, tShield - 4, 14, (t) => 1 - Math.pow(1 - t, 3) * Math.cos(t * 4.5));
  const packets: Packet[] = [];
  for (let k = 0; k < 40; k++) packets.push({ t: s.from + 4 + k * 9, bad: k % 3 === 1 || k === 22 || k === 23 });
  const speed = 13;
  const lane = tw(f, s.from + 2, 16);
  const names = f >= tFg ? "FortiGate" : "Cloudflare";
  return (
    <AbsoluteFill style={{ background: K.paper, overflow: "hidden" }}>
      <div style={{ ...abs(140, 110) }}>
        <Tag at={s.from + 6}>The web</Tag>
      </div>
      <div style={{ ...abs(140, 160) }}>
        <Said line="web" phrase="When we ship a normal app, nobody talks to it directly." size={60} color={K.ink2} weight={720} out={at("web", "We put") - 22} />
      </div>
      <div style={{ ...abs(140, 160) }}>
        <Said line="web" phrase="We put shields in front of it," size={84} accent={["shields"]} />
      </div>
      {/* the lane */}
      <div style={{ ...abs(X0, LY - 1, (X2 - X0) * lane, 2), background: K.lineStrong }} />
      <svg width={W} height={H} style={{ position: "absolute", inset: 0 }}>
        {packets.map((p, i) => {
          const q = packetAt(f, p, speed, p.bad && f >= tShield ? X1 - NR - 6 : null);
          if (!q) return null;
          if (q.dead > 14 || (q.arrived !== undefined && q.arrived > 6)) return null;
          if (q.dead >= 0) {
            const k = q.dead / 14;
            return <g key={i}>{Array.from({ length: 7 }, (_, j) => { const a = (j / 7) * Math.PI * 2 + i; return <circle key={j} cx={q.x - 14 * k * 3 * Math.cos(a) - 30 * k} cy={LY + 40 * k * Math.sin(a)} r={5 * (1 - k)} fill={K.red} />; })}</g>;
          }
          return (
            <g key={i}>
              <line x1={q.x - 46} y1={LY} x2={q.x} y2={LY} stroke={p.bad ? K.red : K.green} strokeWidth={4} strokeLinecap="round" opacity={0.35} />
              <circle cx={q.x} cy={LY} r={9} fill={p.bad ? K.red : K.green} />
            </g>
          );
        })}
      </svg>
      <Node x={X0} icon={<Icon name="users" size={66} color={K.ink} stroke={1.7} />} label="Requests" show={tw(f, s.from, 14)} />
      <Node x={X2} icon={<Icon name="server" size={62} color={K.ink} stroke={1.7} />} label="Your app" show={tw(f, s.from + 4, 14)} />
      {/* the shield drops in */}
      <div style={{ opacity: shield > 0 ? 1 : 0 }}>
        <Node x={X1} fill={K.ink} ring={K.ink} icon={<Icon name={f >= tFg ? "shield" : "cloud"} size={70} color={K.lime} stroke={1.8} />} label={<span>{names}</span>} show={clamp01(shield)}
          style={{ transform: `translateY(${(1 - clamp01(shield)) * -120}px) scale(${shield})`, boxShadow: f >= tInspect ? `0 0 0 ${10 + 8 * Math.abs(Math.sin((f - tInspect) * 0.25))}px ${K.ink}14` : undefined }} />
      </div>
      {f >= tCf && <div style={{ ...abs(X1 - 220, LY - NR - 74, 440), display: "flex", justifyContent: "center", gap: 10 }}>
        {["Cloudflare", "FortiGate"].map((n, i) => {
          const on = i === 0 ? tw(f, tCf - 2, 8) : tw(f, tFg - 2, 8);
          return <span key={n} style={{ fontFamily: MONO, fontSize: 20, fontWeight: 700, padding: "6px 12px", borderRadius: 6, background: on > 0.5 ? K.ink : "transparent", color: on > 0.5 ? K.lime : K.faint, border: `1.5px solid ${on > 0.5 ? K.ink : K.line}`, opacity: on }}>{n}</span>;
        })}
      </div>}
      <div style={{ ...abs(0, 880, W), display: "flex", justifyContent: "center", gap: 70, opacity: tw(f, tInspect - 4, 12) }}>
        <span style={{ display: "flex", alignItems: "center", gap: 12 }}><span style={{ width: 14, height: 14, borderRadius: 99, background: K.green }} /><Micro size={22} color={K.ink}>Clean traffic passes</Micro></span>
        <span style={{ display: "flex", alignItems: "center", gap: 12, opacity: tw(f, tStop - 4, 10) }}><span style={{ width: 14, height: 14, borderRadius: 99, background: K.red }} /><Micro size={22} color={K.red}>Attacks stop at the shield</Micro></span>
      </div>
    </AbsoluteFill>
  );
};

// ─── 8 · On-chain: nothing in between … at least we were … BreachZero Guard ────────────────────────
export const Chain: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("alone");
  const hush = mark("hush"), G = mark("guard"), drop2 = mark("drop2");
  const tOwn = at("alone", "own");
  const tSpots = at("stop", "spots"), tStops = at("stop", "stops"), tFunds = at("stop", "funds"), tSafe = at("stop", "before it");
  const tAnalyze = at("guard", "analyzes");
  // time stretches during the hush: packets crawl, then freeze
  const slow = (t: number) => {
    if (t < hush) return t;
    if (t < G) return hush + (1 - Math.exp(-(t - hush) / 10)) * 10; // asymptotic freeze
    return hush + 10 + (t - G);
  };
  const ff = slow(f);
  const speed = 12;
  // the stream before the guard: bad ones get through and hit the contract
  const pre: Packet[] = [];
  for (let k = 0; k < 18; k++) pre.push({ t: s.from - 30 + k * 11, bad: k % 2 === 0 });
  // after the guard: a busier stream, all checked; one attack at "spots"
  const post: Packet[] = [];
  for (let k = 0; k < 60; k++) { const t = G + 10 + k * (G + 10 + k * 8 > drop2 ? 5 : 8); if (t < tSpots - 40 || t > tStops + 30) post.push({ t, bad: false }); }
  const attack: Packet = { t: tSpots - 34, bad: true, label: "flashLoan() → withdraw()" };
  const guard = f >= G;
  const charge = keys(f, [hush + 40, G], [0, 1], easeIn);
  const tvlHits = pre.filter((p) => p.bad).map((p) => p.t + Math.round((X2 - NR - X0 - NR) / speed)).filter((t) => slow(t) < ff && t < hush + 12);
  const tvl = Math.max(0, 1240 - tvlHits.length * 155);
  const red = !guard && tvlHits.length > 0;
  const enter = tw(f, s.from, 12);
  const g = tw(f, G, 16, (t) => 1 - Math.pow(1 - t, 3) * Math.cos(t * 4.2));
  const alert = f >= tSpots && f < tStops + 26;
  const stopP = clamp01((f - tStops) / 22);
  const shk = shake(f, [{ f: G, amp: 34, dur: 22 }, { f: tStops, amp: 24, dur: 16 }, ...tvlHits.map((t) => ({ f: t, amp: 6, dur: 8 }))]);
  const zoom = guard ? lerp(1.08, 1, tw(f, G, 26, easeOut)) : lerp(1, 1.08, charge);
  const checks = ["Flash loan", "Reentrancy", "Price impact", "Outflow"];
  return (
    <AbsoluteFill style={{ background: K.dark, overflow: "hidden" }}>
      <DotGrid opacity={0.45} cy={60} />
      <Vignette strength={lerp(0.5, 0.85, charge * (guard ? 0 : 1))} />
      <AbsoluteFill style={{ transform: `${shk} scale(${zoom})`, transformOrigin: `${X1}px ${LY}px` }}>
        {/* headlines */}
        <div style={{ ...abs(140, 150) }}>
          <Said line="alone" phrase="But on the blockchain..." size={64} color={K.darkMuted} weight={720} out={hush - 18} />
          <div style={{ marginTop: 8 }}><Said line="alone" phrase="we're on our own." size={110} color="#fff" accent={["own"]} accentColor={K.red} markColor="" out={hush - 16} /></div>
        </div>
        <div style={{ ...abs(0, 300, W), display: "flex", justifyContent: "center" }}>
          <Said line="were" phrase="At least... we were." size={120} color="#fff" out={G - 16} />
        </div>
        <div style={{ ...abs(140, 130) }}>
          <Said line="guard" phrase="BreachZero brings that shield to the blockchain." size={64} color="#fff" weight={740} accent={["shield"]} accentColor={K.ink} markColor={K.lime} out={at("guard", "Our guard") - 24} />
        </div>
        <div style={{ ...abs(140, 130) }}>
          <Said line="guard" phrase="Our guard contract sits in front of yours," size={64} color="#fff" weight={740} out={at("stop") - 26} />
          <div style={{ marginTop: 6 }}><Said line="guard" phrase="and analyzes transaction behavior in real time." size={64} color={K.darkMuted} weight={740} out={at("stop") - 22} /></div>
        </div>
        <div style={{ ...abs(140, 130) }}>
          <Said line="stop" phrase="The moment it spots an attack," size={64} color={K.darkMuted} weight={740} out={tFunds + 40} />
          <div style={{ marginTop: 6 }}><Said line="stop" phrase="it stops the suspicious transaction," size={82} color="#fff" accent={["stops"]} accentColor="#fff" markColor={K.red} out={tFunds + 42} /></div>
        </div>
        {/* the lane */}
        <div style={{ ...abs(X0, LY - 1, X2 - X0, 2), background: guard ? `linear-gradient(90deg, #3a3d44 0%, #3a3d44 50%, ${K.lime} 50%, ${K.lime} 100%)` : "#3a3d44", opacity: enter }} />
        <svg width={W} height={H} style={{ position: "absolute", inset: 0, overflow: "visible" }}>
          {/* before the guard */}
          {pre.map((p, i) => {
            if (guard && f > G + 2) return null;
            const q = packetAt(ff, p, speed, null);
            if (!q || (q.arrived !== undefined && q.arrived > 8)) return null;
            const hitk = q.arrived !== undefined ? q.arrived / 8 : 0;
            return (
              <g key={i} opacity={1 - hitk}>
                <line x1={q.x - 50} y1={LY} x2={q.x} y2={LY} stroke={p.bad ? K.red : "#8d9199"} strokeWidth={4} strokeLinecap="round" opacity={0.4} />
                <circle cx={q.x} cy={LY} r={9 + hitk * 12} fill={p.bad ? K.red : "#8d9199"} />
              </g>
            );
          })}
          {/* the frozen ones shatter when the guard lands */}
          {guard && f < G + 18 && pre.map((p, i) => {
            const q = packetAt(slow(G - 1), p, speed, null);
            if (!q || q.arrived !== undefined) return null;
            const k = (f - G) / 18;
            return <g key={`x${i}`}>{Array.from({ length: 8 }, (_, j) => { const a = (j / 8) * Math.PI * 2 + i; const d = 10 + 120 * k * (0.6 + seeded(i * 8 + j)); return <rect key={j} x={q.x + d * Math.cos(a)} y={LY + d * Math.sin(a)} width={6} height={6} fill={p.bad ? K.red : "#8d9199"} opacity={1 - k} transform={`rotate(${k * 200} ${q.x + d * Math.cos(a)} ${LY + d * Math.sin(a)})`} />; })}</g>;
          })}
          {/* after the guard: everything is checked */}
          {guard && post.map((p, i) => {
            const q = packetAt(f, p, speed + 2, null);
            if (!q || (q.arrived !== undefined && q.arrived > 4)) return null;
            const past = q.x > X1;
            const near = Math.abs(q.x - X1) < NR + 10;
            return (
              <g key={`g${i}`} opacity={near ? 0.25 : 1}>
                <line x1={q.x - 46} y1={LY} x2={q.x} y2={LY} stroke={past ? K.lime : "#8d9199"} strokeWidth={4} strokeLinecap="round" opacity={0.4} />
                <circle cx={q.x} cy={LY} r={8} fill={past ? K.lime : "#d7d9dd"} />
              </g>
            );
          })}
          {/* the attack */}
          {guard && (() => {
            const stopX = X1 - NR - 10;
            const q = packetAt(f, attack, 9, stopX);
            if (!q) return null;
            if (q.dead >= 0) {
              const k = clamp01(q.dead / 26);
              return <g>{Array.from({ length: 16 }, (_, j) => { const a = Math.PI * (0.55 + 0.9 * seeded(j + 3)) * (j % 2 ? 1 : -1); const d = 20 + 260 * easeOut(k) * (0.4 + seeded(j)); return <rect key={j} x={stopX - Math.abs(d * Math.cos(a))} y={LY + d * Math.sin(a) * 0.7} width={9} height={9} fill={K.red} opacity={1 - k} transform={`rotate(${k * 300 + j * 20} ${stopX - Math.abs(d * Math.cos(a))} ${LY + d * Math.sin(a) * 0.7})`} />; })}</g>;
            }
            return (
              <g>
                <line x1={q.x - 90} y1={LY} x2={q.x} y2={LY} stroke={K.red} strokeWidth={8} strokeLinecap="round" opacity={0.45} />
                <circle cx={q.x} cy={LY} r={17} fill={K.red} />
                <circle cx={q.x} cy={LY} r={17 + 10 * Math.abs(Math.sin(f * 0.3))} fill="none" stroke={K.red} strokeWidth={2} opacity={0.5} />
              </g>
            );
          })()}
        </svg>
        {/* attack label */}
        {guard && f >= attack.t && f < tStops + 20 && (() => {
          const q = packetAt(f, attack, 9, X1 - NR - 10);
          if (!q) return null;
          return <div style={{ ...abs(q.x - 200, LY - 84, 400), display: "flex", justifyContent: "center", opacity: 1 - tw(f, tStops, 10) }}><span style={{ fontFamily: MONO, fontSize: 23, fontWeight: 700, color: "#fff", background: K.red, padding: "7px 14px", borderRadius: 8, whiteSpace: "nowrap" }}>{attack.label}</span></div>;
        })()}
        {/* nodes */}
        <Node dark x={X0} icon={<Icon name="tx" size={64} color="#d7d9dd" stroke={1.7} />} label="Transactions" show={enter} />
        <Node dark x={X2} ring={guard ? K.lime : red ? K.red : undefined} icon={<Icon name="code" size={64} color={guard ? K.lime : red ? K.red : "#d7d9dd"} stroke={1.7} />} label="Your contract" show={enter}
          sub={<div style={{ marginTop: 8 }}><span style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 56, letterSpacing: "-0.04em", color: guard ? (f >= tSafe ? K.lime : "#fff") : red ? K.red : "#fff", transform: `scale(${punch(f, [...tvlHits, tFunds], 0.12, 4)})`, display: "inline-block" }}>{(guard ? 1240 : tvl).toLocaleString("en-US")} ETH</span></div>} />
        {guard && f >= tSafe && <div style={{ ...abs(X2 - 120, LY + NR + 150, 240), display: "flex", justifyContent: "center", opacity: tw(f, tSafe, 10) }}><span style={{ fontFamily: MONO, fontSize: 16, fontWeight: 700, color: K.ink, background: K.lime, padding: "5px 12px", borderRadius: 6, letterSpacing: "0.14em" }}>FUNDS SAFE</span></div>}
        {/* the gap: nothing … then the charge … then the guard */}
        {!guard && (
          <>
            <div style={{ ...abs(X1 - NR, LY - NR, NR * 2, NR * 2), borderRadius: 999, border: `2px dashed ${charge > 0 ? K.lime : "#3a3d44"}`, opacity: enter * (1 - charge * 0.5), display: "flex", alignItems: "center", justifyContent: "center", fontFamily: DISPLAY, fontWeight: 800, fontSize: 70, color: "#3a3d44" }}>{charge > 0.2 ? "" : "?"}</div>
            <div style={{ ...abs(X1 - 220, LY + NR + 22, 440), textAlign: "center", fontFamily: SANS, fontSize: 26, fontWeight: 700, color: "#55595f", opacity: enter * (1 - charge) }}>nothing</div>
            {charge > 0 && (
              <>
                <div style={{ ...abs(X1 - 10, LY - 10, 20, 20), borderRadius: 99, background: K.lime, transform: `scale(${1 + charge * 3})`, boxShadow: `0 0 ${40 + 120 * charge}px ${20 + 40 * charge}px ${K.lime}55` }} />
                {Array.from({ length: 4 }, (_, k) => {
                  const ph = ((f - hush - 40) / 18 + k / 4) % 1;
                  return <div key={k} style={{ ...abs(X1 - 160, LY - 160, 320, 320), borderRadius: 999, border: `2px solid ${K.lime}`, opacity: charge * ph, transform: `scale(${1.6 - ph * 1.5})` }} />;
                })}
                {Array.from({ length: 22 }, (_, k) => {
                  const ph = ((f - hush) / 22 + seeded(k)) % 1;
                  const a = seeded(k + 40) * Math.PI * 2, d = 420 * (1 - ph);
                  return <div key={`s${k}`} style={{ ...abs(X1 + d * Math.cos(a) - 3, LY + d * Math.sin(a) - 3, 6, 6), borderRadius: 99, background: K.lime, opacity: charge * ph }} />;
                })}
              </>
            )}
          </>
        )}
        {guard && (
          <>
            {/* shockwave */}
            {[0, 6].map((d, k) => { const r = clamp01((f - G - d) / 26); return r > 0 && r < 1 ? <div key={k} style={{ ...abs(X1 - 300, LY - 300, 600, 600), borderRadius: 999, border: `${lerp(26, 2, r)}px solid ${K.lime}`, opacity: 0.7 * (1 - r), transform: `scale(${0.3 + r * 2.4})` }} /> : null; })}
            <div style={{ ...abs(X1 - NR - 8, LY - NR - 8, NR * 2 + 16, NR * 2 + 16), borderRadius: 999, background: alert ? K.red : K.lime, display: "flex", alignItems: "center", justifyContent: "center", transform: `scale(${g * punch(f, [tStops], 0.18, 5)})`, boxShadow: `0 0 ${alert ? 90 : 60}px ${alert ? K.red : K.lime}66` }}>
              <Mark size={92} color={K.ink} />
            </div>
            {/* scanning ring */}
            {f >= tAnalyze - 10 && <svg width={W} height={H} style={{ position: "absolute", inset: 0 }}><circle cx={X1} cy={LY} r={NR + 32} fill="none" stroke={alert ? K.red : K.lime} strokeWidth={3} strokeDasharray="60 500" transform={`rotate(${(f - tAnalyze) * 9} ${X1} ${LY})`} opacity={tw(f, tAnalyze - 10, 10)} /><circle cx={X1} cy={LY} r={NR + 32} fill="none" stroke={alert ? K.red : K.lime} strokeWidth={1} opacity={0.25} /></svg>}
            <div style={{ ...abs(X1 - 260, LY + NR + 26, 520), textAlign: "center", fontFamily: SANS, fontSize: 28, fontWeight: 800, color: K.lime, opacity: g }}>BreachZero Guard</div>
            {/* the checks */}
            <div style={{ ...abs(X1 + 185, LY - 326, 450), padding: "18px 24px", background: "#121316", border: `1.5px solid ${alert ? K.red : "#2a2c31"}`, borderRadius: 14, opacity: tw(f, tAnalyze - 6, 12), transform: `translateY(${(1 - tw(f, tAnalyze - 6, 12)) * 20}px)` }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                <Micro size={17} color={K.darkMuted}>Behaviour check</Micro>
                <span style={{ display: "flex", alignItems: "center", gap: 6 }}><span style={{ width: 8, height: 8, borderRadius: 99, background: alert ? K.red : K.lime, opacity: 0.5 + 0.5 * Math.abs(Math.sin(f * 0.25)) }} /><Micro size={17} color={alert ? K.red : K.lime}>{alert ? "Attack" : "Live"}</Micro></span>
              </div>
              {checks.map((c, i) => {
                const bad = alert && (i === 0 || i === 1);
                return (
                  <div key={c} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "8px 0", borderTop: i ? "1px solid #222326" : undefined }}>
                    <span style={{ fontFamily: MONO, fontSize: 22, color: bad ? K.red : "#d7d9dd" }}>{c}</span>
                    <span style={{ fontFamily: MONO, fontSize: 21, fontWeight: 700, color: bad ? K.red : K.lime }}>{bad ? "✕ MATCH" : "✓ OK"}</span>
                  </div>
                );
              })}
            </div>
            {/* REVERT */}
            {f >= tStops && <div style={{ ...abs(X1 - 150, LY - NR - 66, 300), display: "flex", justifyContent: "center", opacity: 1 - tw(f, tFunds + 30, 12) }}>
              <span style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 40, color: "#fff", background: K.red, padding: "6px 20px", borderRadius: 12, letterSpacing: "0.02em", transform: `scale(${lerp(2, 1, tw(f, tStops, 7, easeIn))}) rotate(-2deg)` }}>REVERTED</span>
            </div>}
          </>
        )}
        <div style={{ ...abs(X2 - 140, 1010, 280), textAlign: "center", opacity: 0.6 * enter }}><Micro size={12} color="#5a5e66">Illustration</Micro></div>
      </AbsoluteFill>
      <Flash at={G} color={K.lime} dur={10} peak={0.9} />
      <Flash at={tStops} color={K.red} dur={8} peak={0.3} />
    </AbsoluteFill>
  );
};

// ─── 9 · Before and after: one line through deploy ───────────────────────────────────────────────
export const Keep: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("keep");
  const tBefore = at("keep", "before you deploy"), tMaintain = at("keep", "maintain"), tAfter = at("keep", "after you do");
  const line = keys(f, [tBefore - 10, tBefore + 20, tMaintain, tAfter + 16], [0, 0.48, 0.5, 1], easeIO);
  const Y = 700, XL = 160, XR = 1760, XD = 960;
  const left = [{ i: "bug", t: "Attack" }, { i: "check", t: "Prove" }, { i: "wrench", t: "Fix" }, { i: "loop", t: "Re-attack" }] as const;
  const right = [{ i: "shield", t: "Guard" }, { i: "eye", t: "Watch" }, { i: "x", t: "Revert" }] as const;
  return (
    <AbsoluteFill style={{ background: K.paper, overflow: "hidden" }}>
      <div style={{ ...abs(140, 150) }}>
        <Said line="keep" phrase="We don't just test security before you deploy." size={64} color={K.ink2} weight={720} />
        <div style={{ marginTop: 12 }}><Said line="keep" phrase="We maintain it after you do." size={108} accent={["maintain"]} /></div>
      </div>
      {/* the line */}
      <div style={{ ...abs(XL, Y - 2, XR - XL, 4), background: K.line, borderRadius: 2 }} />
      <div style={{ ...abs(XL, Y - 3, (XR - XL) * line, 6), background: line > 0.5 ? `linear-gradient(90deg, ${K.ink} 0%, ${K.ink} ${(0.5 / line) * 100}%, ${K.lime} ${(0.5 / line) * 100}%)` : K.ink, borderRadius: 3 }} />
      <div style={{ ...abs(XL + (XR - XL) * line - 12, Y - 12, 24, 24), borderRadius: 99, background: line > 0.5 ? K.lime : K.ink, border: `3px solid ${K.ink}`, opacity: line > 0.01 && line < 0.999 ? 1 : 0 }} />
      {/* deploy */}
      <div style={{ ...abs(XD - 2, Y - 90, 4, 180), background: K.ink, opacity: tw(f, s.from + 6, 10) }} />
      <div style={{ ...abs(XD - 120, Y + 110, 240), display: "flex", justifyContent: "center", opacity: tw(f, s.from + 8, 10) }}>
        <span style={{ fontFamily: MONO, fontSize: 18, fontWeight: 700, color: "#fff", background: K.ink, padding: "6px 14px", borderRadius: 8, letterSpacing: "0.16em" }}>DEPLOY</span>
      </div>
      <div style={{ ...abs(XL, Y - 140), opacity: tw(f, tBefore - 4, 10) }}><Micro size={18} color={K.ink}>Before deploy · test</Micro></div>
      <div style={{ ...abs(XD + 40, Y - 140), opacity: tw(f, tAfter - 4, 10) }}><Micro size={18} color={K.ink}>After deploy · protect</Micro></div>
      {left.map((it, k) => {
        const x = XL + 60 + k * 190;
        const p = tw(f, tBefore - 6 + k * 4, 12, expo);
        return <Stop key={k} x={x} y={Y} p={p} icon={it.i} label={it.t} />;
      })}
      {right.map((it, k) => {
        const x = XD + 140 + k * 240;
        const p = tw(f, tAfter - 4 + k * 5, 12, expo);
        return <Stop key={k} x={x} y={Y} p={p} icon={it.i} label={it.t} lime />;
      })}
    </AbsoluteFill>
  );
};
const Stop: React.FC<{ x: number; y: number; p: number; icon: "bug" | "check" | "wrench" | "loop" | "shield" | "eye" | "x"; label: string; lime?: boolean }> = ({ x, y, p, icon, label, lime }) => (
  <div style={{ ...abs(x - 44, y - 44, 88, 88), opacity: p, transform: `scale(${p})` }}>
    <div style={{ width: 88, height: 88, borderRadius: 999, background: lime ? K.ink : K.surface, border: `2px solid ${K.ink}`, display: "flex", alignItems: "center", justifyContent: "center" }}>
      <Icon name={icon} size={40} color={lime ? K.lime : K.ink} stroke={2} />
    </div>
    <div style={{ position: "absolute", top: 104, left: -60, width: 208, textAlign: "center", fontFamily: SANS, fontSize: 22, fontWeight: 700, color: K.ink }}>{label}</div>
  </div>
);
