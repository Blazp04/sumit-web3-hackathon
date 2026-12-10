/**
 * The hero visual of the request flow: a row of blocks on a dotted floor, your contract the lit
 * one, and lines flowing into it.
 *
 *   mode "attack"  the lines are the attackers (tools and the AI auditor) hitting the contract
 *   mode "fund"    the lines are wallets sending donations into the contract's audit pool
 */
import { useReducedMotion } from "motion/react";
import { useEffect, useId, useMemo, useRef } from "react";
import { brand } from "../lib/brandColor";

export type VisualMode = "attack" | "fund";

const W = 1200;
const H = 540;
const LIME = "var(--color-brand)";
const LIME_DEEP = "var(--color-brand-deep)";
const SIDE_L = "var(--color-brand-side-l)", SIDE_R = "var(--color-brand-side-r)";
const INK = "#0b0b0c";

const ATTACKERS = ["Slither", "Mythril", "Echidna", "Medusa", "Foundry", "Claude"];
const DONORS = ["0x3f…a1", "+$5", "0x9c…e4", "+$25", "0x71…0b", "+$5"];

type Pt = { x: number; y: number };
const labelsFor = (mode: VisualMode) => (mode === "attack" ? ATTACKERS : DONORS);

/* ------------------------------------------------------------------ shared pieces */

function Defs({ id }: { id: string }) {
  return (
    <defs>
      <filter id={`${id}-glow`} x="-50%" y="-50%" width="200%" height="200%">
        <feGaussianBlur stdDeviation="6" result="b" />
        <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
      </filter>
      <filter id={`${id}-soft`} x="-100%" y="-100%" width="300%" height="300%">
        <feGaussianBlur stdDeviation="28" />
      </filter>
      <linearGradient id={`${id}-arc`} x1="0" x2="1">
        <stop offset="0" stopColor={LIME_DEEP} stopOpacity="0.15" />
        <stop offset="1" stopColor={LIME_DEEP} stopOpacity="0.95" />
      </linearGradient>
      <radialGradient id={`${id}-air`}>
        <stop offset="0" stopColor="#ffffff" stopOpacity="0.95" />
        <stop offset="1" stopColor="#ffffff" stopOpacity="0" />
      </radialGradient>
    </defs>
  );
}

/** A curved flow from a source into the target, with a pulse travelling along it. */
function Flow({ id, from, to, lift = 0.35, delay = 0, reduce }: { id: string; from: Pt; to: Pt; lift?: number; delay?: number; reduce: boolean | null }) {
  const mx = (from.x + to.x) / 2;
  const my = (from.y + to.y) / 2;
  const d = Math.hypot(to.x - from.x, to.y - from.y);
  const path = `M ${from.x} ${from.y} Q ${mx} ${my - d * lift} ${to.x} ${to.y}`;
  return (
    <g>
      <path d={path} fill="none" stroke={LIME} strokeWidth={5} opacity={0.35} filter={`url(#${id}-glow)`} />
      <path d={path} fill="none" stroke={`url(#${id}-arc)`} strokeWidth={1.6} strokeDasharray="5 7" className={reduce ? undefined : "animate-dash"} />
      {!reduce && (
        <circle r={4.5} fill={LIME} stroke={INK} strokeWidth={1.2} opacity={0}>
          <set attributeName="opacity" to="1" begin={`${delay}s`} />
          <animateMotion dur="2.6s" begin={`${delay}s`} repeatCount="indefinite" path={path} keyPoints="0;1" keyTimes="0;1" calcMode="spline" keySplines="0.4 0 0.6 1" />
        </circle>
      )}
    </g>
  );
}

function Node({ at, label, side = "right" }: { at: Pt; label: string; side?: "left" | "right" }) {
  const w = label.length * 7.4 + 20;
  const x = side === "right" ? at.x + 12 : at.x - 12 - w;
  return (
    <g>
      <circle cx={at.x} cy={at.y} r={9} fill={LIME} opacity={0.35} />
      <circle cx={at.x} cy={at.y} r={4.5} fill={INK} />
      <rect x={x} y={at.y - 12} width={w} height={24} rx={12} fill="#ffffff" fillOpacity={0.85} stroke="#e2e4e8" />
      <text x={x + w / 2} y={at.y + 4} textAnchor="middle" fontSize={11.5} fontFamily="var(--font-mono)" fill={INK}>{label}</text>
    </g>
  );
}

export function ChainVisual({ mode, viewBox = `0 0 ${W} ${H}` }: { mode: VisualMode; viewBox?: string }) {
  const reduce = useReducedMotion();
  if (mode === "attack" && !reduce) return <AttackScene viewBox={viewBox} />;
  return <ChainStill mode={mode} viewBox={viewBox} reduce={reduce} />;
}

/** The chain without the attack story: the funding step (donations flowing in), or reduced motion. */
function ChainStill({ mode, viewBox, reduce }: { mode: VisualMode; viewBox: string; reduce: boolean | null }) {
  const id = "ch" + useId().replace(/:/g, "");
  const horizon = 250, vx = W / 2;

  const floor = useMemo(() => {
    const out: Pt[] = [];
    for (let row = 1; row <= 16; row++) {
      const t = row / 16;
      const y = horizon + Math.pow(t, 1.7) * (H - horizon);
      const spread = 80 + t * 1500;
      for (let col = -14; col <= 14; col++) out.push({ x: vx + (col / 14) * spread, y });
    }
    return out;
  }, []);

  // isometric blocks along the chain; the middle one is the contract
  const blocks = [-2, -1, 0, 1, 2].map((k) => ({ k, x: vx + k * 170, y: 395 - Math.abs(k) * 6, s: k === 0 ? 74 : 52 - Math.abs(k) * 5 }));
  const cube = (x: number, y: number, s: number) => {
    const h = s * 0.58; // half-height of the top diamond
    const v = s * 0.95; // side height
    const t = y - s; // top corner
    return {
      top: `M ${x} ${t} L ${x + s} ${t + h} L ${x} ${t + 2 * h} L ${x - s} ${t + h} Z`,
      left: `M ${x - s} ${t + h} L ${x} ${t + 2 * h} L ${x} ${t + 2 * h + v} L ${x - s} ${t + h + v} Z`,
      right: `M ${x + s} ${t + h} L ${x} ${t + 2 * h} L ${x} ${t + 2 * h + v} L ${x + s} ${t + h + v} Z`,
      topY: t + h,
    };
  };
  const target = { x: vx, y: blocks[2].y - blocks[2].s + blocks[2].s * 0.58 };
  const labels = labelsFor(mode);
  const sources = [{ x: 170, y: 120 }, { x: 330, y: 60 }, { x: 470, y: 150 }, { x: 760, y: 140 }, { x: 900, y: 60 }, { x: 1050, y: 130 }];

  return (
    <svg viewBox={viewBox} preserveAspectRatio="xMidYMax meet" className="size-full" aria-hidden>
      <Defs id={id} />
      <ellipse cx={vx} cy={horizon + 120} rx={620} ry={220} fill={`url(#${id}-air)`} />
      {floor.map((p, i) => <circle key={i} cx={p.x} cy={p.y} r={1.3} fill={INK} opacity={0.05 + ((p.y - horizon) / (H - horizon)) * 0.2} />)}
      {/* links between blocks */}
      <line x1={blocks[0].x} y1={blocks[0].y + 10} x2={blocks[4].x} y2={blocks[4].y + 10} stroke={INK} strokeOpacity={0.18} strokeWidth={2} strokeDasharray="3 6" />
      {blocks.map((b) => {
        const g = cube(b.x, b.y, b.s);
        const me = b.k === 0;
        return (
          <g key={b.k} opacity={me ? 1 : 0.85 - Math.abs(b.k) * 0.15}>
            <path d={g.left} fill={me ? SIDE_L : "#e4e6ea"} stroke={INK} strokeOpacity={me ? 0.9 : 0.25} />
            <path d={g.right} fill={me ? SIDE_R : "#d7dade"} stroke={INK} strokeOpacity={me ? 0.9 : 0.25} />
            <path d={g.top} fill={me ? LIME : "#f6f7f8"} stroke={INK} strokeOpacity={me ? 0.9 : 0.25} />
            {me && <text x={b.x} y={g.topY + 5} textAnchor="middle" fontSize={13} fontWeight={700} fontFamily="var(--font-mono)" fill={INK}>{mode === "attack" ? ".sol" : "$"}</text>}
          </g>
        );
      })}
      {sources.map((s, i) => <Flow key={i} id={id} from={s} to={target} delay={i * 0.4} reduce={reduce} lift={0.18} />)}
      {sources.map((s, i) => <Node key={i} at={s} label={labels[i]} side={s.x < vx ? "left" : "right"} />)}
      <text x={vx} y={blocks[2].y + 112} textAnchor="middle" fontSize={11} fontFamily="var(--font-mono)" fill={INK} letterSpacing="0.12em">
        {mode === "attack" ? "YOUR CONTRACT" : "AUDIT POOL"}
      </text>
    </svg>
  );
}

/* ------------------------------------------------------------------ the attack, animated */

const hex = (h: string) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
function mix(a: string, b: string, t: number) {
  const A = hex(a), B = hex(b);
  return `rgb(${A.map((v, i) => Math.round(v + (B[i] - v) * t)).join(",")})`;
}
const clamp01 = (v: number) => Math.max(0, Math.min(1, v));

/** The CommunityVault sample's four real findings, in short. */
const FINDINGS = ["fee redirect", "tx.origin owner", "reentrancy", "fee DoS"];
/** The bad actors, as the commands they would run. */
const ACTORS = ["flashloan_frank --borrow", "rugpull_rick --drain", "reentrancy_rita", "mev_bot --sandwich", "frontrunner --gas 999", "0xdrainer --approve"];
const RED = "#e5383b";

/**
 * Bad actors fire at the contract. Every hit lands on the block: it jolts, sparks fly, a shock
 * ring spreads, and the damage builds: the block turns from lime to red and cracks open, and each
 * quarter of damage pops a proven finding. Fully red, it reads as vulnerable; then a fix sweeps
 * across, the block turns lime again, and the attacks start over. Attack, prove, fix, re-attack.
 */
function AttackScene({ viewBox }: { viewBox: string }) {
  const id = "at" + useId().replace(/:/g, "");
  const horizon = 250, vx = W / 2;
  const S = 112, BY = 398;
  const t0 = BY - S, h = S * 0.58, v = S * 0.95;
  const faces = {
    top: `M ${vx} ${t0} L ${vx + S} ${t0 + h} L ${vx} ${t0 + 2 * h} L ${vx - S} ${t0 + h} Z`,
    left: `M ${vx - S} ${t0 + h} L ${vx} ${t0 + 2 * h} L ${vx} ${t0 + 2 * h + v} L ${vx - S} ${t0 + h + v} Z`,
    right: `M ${vx + S} ${t0 + h} L ${vx} ${t0 + 2 * h} L ${vx} ${t0 + 2 * h + v} L ${vx + S} ${t0 + h + v} Z`,
  };
  const hit = { x: vx, y: t0 + h };
  const fx = vx, fy = t0 + 2 * h;
  const cracks = [
    { th: 0.15, d: `M ${vx} ${t0 + h} L ${vx + 26} ${t0 + h - 14} L ${vx + 48} ${t0 + h - 6} L ${vx + 66} ${t0 + h - 18}` },
    { th: 0.3, d: `M ${fx} ${fy} L ${fx - 14} ${fy + 22} L ${fx - 6} ${fy + 40} L ${fx - 30} ${fy + 62} L ${fx - 24} ${fy + 80}` },
    { th: 0.45, d: `M ${fx} ${fy} L ${fx + 20} ${fy + 16} L ${fx + 14} ${fy + 34} L ${fx + 42} ${fy + 52} L ${fx + 52} ${fy + 76}` },
    { th: 0.6, d: `M ${vx} ${t0 + h} L ${vx - 30} ${t0 + h + 16} L ${vx - 52} ${t0 + h + 8} L ${vx - 70} ${t0 + h + 22}` },
    { th: 0.75, d: `M ${vx - S + 6} ${t0 + h + 10} L ${vx - S + 30} ${t0 + h + 34} L ${vx - S + 22} ${t0 + h + 52} L ${vx - S + 44} ${t0 + h + 70}` },
    { th: 0.88, d: `M ${vx + S - 6} ${t0 + h + 12} L ${vx + S - 28} ${t0 + h + 30} L ${vx + S - 18} ${t0 + h + 50} L ${vx + S - 40} ${t0 + h + 72}` },
  ];

  const floor = useMemo(() => {
    const out: Pt[] = [];
    for (let row = 1; row <= 16; row++) {
      const t = row / 16;
      const y = horizon + Math.pow(t, 1.7) * (H - horizon);
      const spread = 80 + t * 1500;
      for (let col = -14; col <= 14; col++) out.push({ x: vx + (col / 14) * spread, y });
    }
    return out;
  }, [vx]);

  const others = [-2, -1, 1, 2].map((k) => ({ k, x: vx + k * 210, y: BY - Math.abs(k) * 8 + 6, s: 64 - Math.abs(k) * 6 }));
  const box = (x: number, y: number, s: number) => {
    const hh = s * 0.58, vv = s * 0.95, t = y - s;
    return {
      top: `M ${x} ${t} L ${x + s} ${t + hh} L ${x} ${t + 2 * hh} L ${x - s} ${t + hh} Z`,
      left: `M ${x - s} ${t + hh} L ${x} ${t + 2 * hh} L ${x} ${t + 2 * hh + vv} L ${x - s} ${t + hh + vv} Z`,
      right: `M ${x + s} ${t + hh} L ${x} ${t + 2 * hh} L ${x} ${t + 2 * hh + vv} L ${x + s} ${t + hh + vv} Z`,
    };
  };
  const sources = [{ x: 250, y: 150 }, { x: 370, y: 78 }, { x: 485, y: 182 }, { x: 715, y: 182 }, { x: 830, y: 78 }, { x: 965, y: 150 }];
  const paths = sources.map((s) => {
    const mx = (s.x + hit.x) / 2, my = (s.y + hit.y) / 2, d = Math.hypot(hit.x - s.x, hit.y - s.y);
    return `M ${s.x} ${s.y} Q ${mx} ${my - d * 0.18} ${hit.x} ${hit.y}`;
  });

  const pathRefs = useRef<(SVGPathElement | null)[]>([]);
  const pulseRefs = useRef<(SVGGElement | null)[]>([]);
  const nodeRefs = useRef<(SVGCircleElement | null)[]>([]);
  const counterRefs = useRef<(SVGTextElement | null)[]>([]);
  const cubeRef = useRef<SVGGElement>(null);
  const topRef = useRef<SVGPathElement>(null);
  const leftRef = useRef<SVGPathElement>(null);
  const rightRef = useRef<SVGPathElement>(null);
  const flashRef = useRef<SVGPathElement>(null);
  const crackRefs = useRef<(SVGPathElement | null)[]>([]);
  const sparkRefs = useRef<(SVGCircleElement | null)[]>([]);
  const ringRefs = useRef<(SVGEllipseElement | null)[]>([]);
  const popRefs = useRef<(SVGGElement | null)[]>([]);
  const sweepRef = useRef<SVGRectElement>(null);
  const statusRef = useRef<SVGTextElement>(null);
  const SPARKS = 48, RINGS = 6;

  useEffect(() => {
    const lens = pathRefs.current.map((p) => p?.getTotalLength() ?? 0);
    const periods = sources.map((_, i) => 1.35 + (i % 3) * 0.18);
    const phase = sources.map((_, i) => -i * 0.27);
    const hits = sources.map(() => 0);
    const sparks = Array.from({ length: SPARKS }, () => ({ x: 0, y: 0, vx: 0, vy: 0, life: 0 }));
    const rings = Array.from({ length: RINGS }, () => ({ life: 0 }));
    const pops = FINDINGS.map(() => ({ life: 0 }));
    let si = 0, ri = 0;
    let damage = 0, found = 0, shake = 0, flash = 0;
    let state: "attack" | "breached" | "fix" = "attack", stateT = 0;
    let last = performance.now(), raf = 0;

    const onHit = (src: number) => {
      if (state !== "attack") return;
      damage = Math.min(1, damage + 0.034);
      shake = 1;
      flash = 1;
      for (let k = 0; k < 8; k++) {
        const s = sparks[si++ % SPARKS];
        const a = -Math.PI / 2 + (Math.random() - 0.5) * 2.6;
        const sp = 120 + Math.random() * 260;
        Object.assign(s, { x: hit.x, y: hit.y, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp, life: 1 });
      }
      rings[ri++ % RINGS].life = 1;
      const n = nodeRefs.current[src];
      if (n) n.setAttribute("r", "15");
      hits[src]++;
      const c = counterRefs.current[src];
      if (c) c.textContent = `×${hits[src]}`;
      const nowFound = Math.min(FINDINGS.length, Math.floor(damage * FINDINGS.length + 0.001));
      while (found < nowFound) pops[found++].life = 1;
    };

    const frame = (now: number) => {
      const dt = Math.min(0.05, (now - last) / 1000);
      last = now;
      stateT += dt;

      // shots along each beam; reaching the end is a hit
      sources.forEach((_, i) => {
        const g = pulseRefs.current[i], p = pathRefs.current[i];
        if (!g || !p) return;
        if (state !== "attack") { g.setAttribute("opacity", "0"); return; }
        const before = phase[i];
        phase[i] += dt / periods[i];
        if (phase[i] < 0) { g.setAttribute("opacity", "0"); return; }
        if (Math.floor(phase[i]) > Math.floor(before) && before >= 0) onHit(i);
        const f = phase[i] % 1;
        const e = f * f * (3 - 2 * f) * 0.6 + f * 0.4;
        const pt = p.getPointAtLength(e * lens[i]);
        g.setAttribute("transform", `translate(${pt.x} ${pt.y})`);
        g.setAttribute("opacity", "1");
      });
      nodeRefs.current.forEach((n) => { if (n) n.setAttribute("r", String(Math.max(9, parseFloat(n.getAttribute("r") || "9") - dt * 30))); });

      // the story: attack until breached, hold, fix, start over
      if (state === "attack" && damage >= 1) { state = "breached"; stateT = 0; }
      else if (state === "breached" && stateT > 1.6) { state = "fix"; stateT = 0; }
      else if (state === "fix") {
        const k = clamp01(stateT / 1.8);
        damage = 1 - k;
        if (k >= 1) {
          state = "attack"; stateT = 0; damage = 0; found = 0;
          phase.forEach((_, i) => (phase[i] = -0.4 - i * 0.27));
        }
      }

      const d = damage;
      topRef.current?.setAttribute("fill", mix(brand.base, "#ff5a4f", d));
      leftRef.current?.setAttribute("fill", mix(brand.sideL, RED, d));
      rightRef.current?.setAttribute("fill", mix(brand.sideR, "#b8222b", d));
      shake *= Math.exp(-9 * dt);
      const tremor = state === "breached" ? 1.2 : 0;
      cubeRef.current?.setAttribute("transform", `translate(${(Math.random() - 0.5) * (shake * 10 + tremor)} ${(Math.random() - 0.5) * (shake * 6 + tremor) + shake * 3})`);
      flash *= Math.exp(-12 * dt);
      flashRef.current?.setAttribute("opacity", String(flash * 0.75));
      cracks.forEach((c, i) => crackRefs.current[i]?.setAttribute("stroke-dashoffset", String(1 - clamp01((d - c.th) / 0.12))));

      sparks.forEach((s, i) => {
        const el = sparkRefs.current[i];
        if (!el) return;
        if (s.life <= 0) { el.setAttribute("opacity", "0"); return; }
        s.life -= dt * 1.7; s.vy += 620 * dt; s.x += s.vx * dt; s.y += s.vy * dt;
        el.setAttribute("cx", String(s.x)); el.setAttribute("cy", String(s.y)); el.setAttribute("r", String(1 + s.life * 2.6));
        el.setAttribute("fill", mix("#ffffff", d > 0.5 ? "#ff5a4f" : brand.base, 1 - s.life));
        el.setAttribute("opacity", String(Math.max(0, s.life)));
      });
      rings.forEach((r, i) => {
        const el = ringRefs.current[i];
        if (!el) return;
        if (r.life <= 0) { el.setAttribute("opacity", "0"); return; }
        r.life -= dt * 2.2;
        const q = 1 - r.life;
        el.setAttribute("rx", String(10 + q * 120)); el.setAttribute("ry", String(6 + q * 70));
        el.setAttribute("stroke", mix(brand.base, "#ff3b30", d));
        el.setAttribute("opacity", String(Math.max(0, r.life) * 0.9));
      });
      pops.forEach((p, i) => {
        const el = popRefs.current[i];
        if (!el) return;
        if (p.life <= 0) { el.setAttribute("opacity", "0"); return; }
        p.life -= dt / 2.2;
        const q = 1 - p.life;
        el.setAttribute("transform", `translate(${hit.x + (i - 1.5) * 130 * Math.min(1, q * 3)} ${t0 - 20 - q * 90})`);
        el.setAttribute("opacity", String(Math.min(1, p.life * 3)));
      });

      // the fix: a lime band sweeps across and the block heals behind it
      if (sweepRef.current) {
        if (state === "fix") {
          const k = clamp01(stateT / 1.8);
          sweepRef.current.setAttribute("x", String(vx - S - 40 + k * (2 * S + 80)));
          sweepRef.current.setAttribute("opacity", "0.9");
        } else sweepRef.current.setAttribute("opacity", "0");
      }

      if (statusRef.current) {
        const txt = state === "attack" ? `UNDER ATTACK · ${found} FINDING${found === 1 ? "" : "S"} PROVEN` : state === "breached" ? "VULNERABLE · 4 FINDINGS PROVEN" : "FIXING · RE-ATTACKING";
        if (statusRef.current.textContent !== txt) statusRef.current.textContent = txt;
        statusRef.current.setAttribute("fill", state === "attack" ? INK : state === "breached" ? RED : LIME_DEEP);
      }
      raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);
    return () => cancelAnimationFrame(raf);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <svg viewBox={viewBox} preserveAspectRatio="xMidYMax meet" className="size-full overflow-visible" aria-hidden>
      <Defs id={id} />
      <defs>
        <clipPath id={`${id}-cube`}><path d={faces.top} /><path d={faces.left} /><path d={faces.right} /></clipPath>
      </defs>
      <ellipse cx={vx} cy={horizon + 120} rx={620} ry={220} fill={`url(#${id}-air)`} />
      {floor.map((p, i) => <circle key={i} cx={p.x} cy={p.y} r={1.3} fill={INK} opacity={0.05 + ((p.y - horizon) / (H - horizon)) * 0.2} />)}
      <line x1={others[0].x} y1={others[0].y + 12} x2={others[3].x} y2={others[3].y + 12} stroke={INK} strokeOpacity={0.18} strokeWidth={2} strokeDasharray="3 6" />
      {others.map((b) => {
        const g = box(b.x, b.y, b.s);
        return (
          <g key={b.k} opacity={0.85 - Math.abs(b.k) * 0.15}>
            <path d={g.left} fill="#e4e6ea" stroke={INK} strokeOpacity={0.25} />
            <path d={g.right} fill="#d7dade" stroke={INK} strokeOpacity={0.25} />
            <path d={g.top} fill="#f6f7f8" stroke={INK} strokeOpacity={0.25} />
          </g>
        );
      })}

      {paths.map((d, i) => (
        <g key={i}>
          <path d={d} fill="none" stroke={LIME} strokeWidth={5} opacity={0.3} filter={`url(#${id}-glow)`} />
          <path ref={(el) => { pathRefs.current[i] = el; }} d={d} fill="none" stroke={`url(#${id}-arc)`} strokeWidth={1.6} strokeDasharray="5 7" className="animate-dash" />
        </g>
      ))}

      {Array.from({ length: RINGS }, (_, i) => (
        <ellipse key={i} ref={(el) => { ringRefs.current[i] = el; }} cx={hit.x} cy={hit.y} rx={10} ry={6} fill="none" strokeWidth={2.5} opacity={0} />
      ))}
      <g ref={cubeRef}>
        <path ref={leftRef} d={faces.left} fill={SIDE_L} stroke={INK} strokeWidth={1.4} strokeLinejoin="round" />
        <path ref={rightRef} d={faces.right} fill={SIDE_R} stroke={INK} strokeWidth={1.4} strokeLinejoin="round" />
        <path ref={topRef} d={faces.top} fill={LIME} stroke={INK} strokeWidth={1.4} strokeLinejoin="round" />
        <path ref={flashRef} d={faces.top} fill="#ffffff" opacity={0} />
        <g clipPath={`url(#${id}-cube)`}>
          {cracks.map((c, i) => (
            <path key={i} ref={(el) => { crackRefs.current[i] = el; }} d={c.d} pathLength={1} strokeDasharray="1" strokeDashoffset="1" fill="none" stroke={INK} strokeWidth={2.2} strokeLinecap="round" strokeLinejoin="round" />
          ))}
          <rect ref={sweepRef} y={t0 - 10} width={34} height={2 * h + v + 20} fill={LIME} opacity={0} style={{ filter: "blur(2px)" }} />
        </g>
        <text x={vx} y={t0 + h + 5} textAnchor="middle" fontSize={15} fontWeight={700} fontFamily="var(--font-mono)" fill={INK}>.sol</text>
      </g>

      {Array.from({ length: SPARKS }, (_, i) => <circle key={i} ref={(el) => { sparkRefs.current[i] = el; }} r={2} opacity={0} />)}

      {paths.map((_, i) => (
        <g key={i} ref={(el) => { pulseRefs.current[i] = el; }} opacity={0}>
          <circle r={11} fill={LIME} opacity={0.35} />
          <circle r={5} fill={LIME} stroke={INK} strokeWidth={1.3} />
        </g>
      ))}

      {/* the bad actors, as terminal commands */}
      {sources.map((s, i) => {
        const cmd = ACTORS[i];
        const w = cmd.length * 7.1 + 96, x = s.x < vx ? s.x - 16 - w : s.x + 16;
        return (
          <g key={i}>
            <circle ref={(el) => { nodeRefs.current[i] = el; }} cx={s.x} cy={s.y} r={9} fill={LIME} opacity={0.35} />
            <circle cx={s.x} cy={s.y} r={4.5} fill={INK} />
            <rect x={x} y={s.y - 15} width={w} height={30} rx={6} fill="#ffffff" stroke="#e2e4e8" />
            <text x={x + 12} y={s.y + 4} fontSize={11.5} fontFamily="var(--font-mono)" fill={INK}><tspan fill={RED}>$</tspan> {cmd}</text>
            <rect x={x + 12 + (cmd.length + 2) * 6.9 + 2} y={s.y - 7} width={7} height={14} fill={LIME_DEEP} className="animate-breathe" />
            <text ref={(el) => { counterRefs.current[i] = el; }} x={x + w - 10} y={s.y + 4} textAnchor="end" fontSize={11} fontWeight={700} fontFamily="var(--font-mono)" fill={RED}>×0</text>
          </g>
        );
      })}

      {FINDINGS.map((f, i) => {
        const w = f.length * 7.2 + 34;
        return (
          <g key={f} ref={(el) => { popRefs.current[i] = el; }} opacity={0}>
            <rect x={-w / 2} y={-13} width={w} height={26} rx={13} fill="#ffffff" stroke="#f5bfc0" />
            <circle cx={-w / 2 + 14} cy={0} r={4} fill={RED} />
            <text x={7} y={4} textAnchor="middle" fontSize={11.5} fontFamily="var(--font-mono)" fill={INK}>{f}</text>
          </g>
        );
      })}

      <text ref={statusRef} x={vx} y={BY + v + 40} textAnchor="middle" fontSize={11.5} fontWeight={600} fontFamily="var(--font-mono)" fill={INK} letterSpacing="0.12em">UNDER ATTACK · 0 FINDINGS PROVEN</text>
    </svg>
  );
}
