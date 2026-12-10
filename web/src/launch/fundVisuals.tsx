/**
 * The money on a community campaign's page (/c/:id), in the request flow's look: the contract
 * block from the chain is a glass cube that fills with lime to the share of the target raised,
 * with the latest donors flowing into it.
 *
 * A new donation (`splash` changes) is the moment the donor should feel: a beam comes down from
 * the donate bar and a swarm of coins (more for a bigger donation) rains into the block; each one
 * lands with a flash and a jolt, the last one bursts; the liquid surges up and sloshes; a shock
 * wave runs across the floor and lights the dots; the chain confirms it, block by block outwards;
 * "+$100" rises out of the pool. Everything runs from one animation loop.
 *
 * `compact` (small screens) closes in on the cube and leaves the donor labels to the list below.
 */
import { useReducedMotion } from "motion/react";
import { useEffect, useId, useMemo, useRef } from "react";
import type { Donation } from "../lib/campaigns";
import { shortAddress } from "../lib/publicWallet";
import { STAGE_VIEWBOX } from "./stage";
import { brand } from "../lib/brandColor";

type Props = { raised: number; goal: number; donations: Donation[]; splash: number; compact?: boolean };

const W = 1200, H = 540; // the same scene as the attack on /launch
const LIME = "var(--color-brand)", GREEN = "var(--color-brand-deep)", INK = "#0b0b0c";

const hex = (h: string) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
const mix = (a: string, b: string, t: number) => {
  const A = hex(a), B = hex(b);
  return `rgb(${A.map((v, i) => Math.round(v + (B[i] - v) * t)).join(",")})`;
};
const clamp01 = (v: number) => Math.max(0, Math.min(1, v));

function iso(x: number, t: number, s: number, v: number, k = 0.58) {
  const h = s * k;
  return {
    top: `M ${x} ${t} L ${x + s} ${t + h} L ${x} ${t + 2 * h} L ${x - s} ${t + h} Z`,
    left: `M ${x - s} ${t + h} L ${x} ${t + 2 * h} L ${x} ${t + 2 * h + v} L ${x - s} ${t + h + v} Z`,
    right: `M ${x + s} ${t + h} L ${x} ${t + 2 * h} L ${x} ${t + 2 * h + v} L ${x + s} ${t + h + v} Z`,
    h,
  };
}

function Pill({ x, y, text, side = "right" }: { x: number; y: number; text: string; side?: "left" | "right" }) {
  const w = text.length * 7 + 20;
  const left = side === "right" ? x : x - w;
  return (
    <g>
      <rect x={left} y={y - 12} width={w} height={24} rx={12} fill="#ffffff" stroke="#e2e4e8" />
      <text x={left + w / 2} y={y + 4} textAnchor="middle" fontSize={11.5} fontFamily="var(--font-mono)" fill={INK}>{text}</text>
    </g>
  );
}

const label = (d: Donation) => `${shortAddress(d.from)} · +$${d.amountUsd}`;
/** More coins for a bigger donation: $5 → 4, $25 → 10, $100 → 15, capped at 18. */
const coinsFor = (usd: number) => Math.max(4, Math.min(18, Math.round(4 + Math.log2(Math.max(1, usd / 5)) * 2.5)));

const COINS = 18, SPARKS = 70, BUBBLES = 14, WAVES = 3;
/** The shock wave stays around the block: start radius, how far it travels, how flat it lies. */
const WAVE = { r0: 120, reach: 170, flat: 0.32 };

export function FundPool({ raised, goal, donations, splash, compact }: Props) {
  const id = "cf" + useId().replace(/:/g, "");
  const reduce = useReducedMotion();
  // the attack scene's geometry, so the block and the chain sit on the same pixels on both pages
  const vx = W / 2, S = 112, BY = 398;
  const t0 = BY - S, h = S * 0.58, v = S * 0.95;
  const base = t0 + 2 * h + v; // front-bottom corner
  const floorC = { x: vx, y: t0 + h + v + 30 }; // where the shock wave starts on the floor
  const pct = Math.min(1, goal > 0 ? raised / goal : 0);
  const cube = iso(vx, t0, S, v);
  const hit = { x: vx, y: t0 + h };

  const floor = useMemo(() => {
    const out: { x: number; y: number; o: number }[] = [];
    const horizon = 250;
    for (let row = 1; row <= 16; row++) {
      const t = row / 16;
      const y = horizon + Math.pow(t, 1.7) * (H - horizon);
      const spread = 80 + t * 1500;
      for (let c = -14; c <= 14; c++) out.push({ x: vx + (c / 14) * spread, y, o: 0.05 + ((y - horizon) / (H - horizon)) * 0.2 });
    }
    return out;
  }, [vx]);
  const chain = [-2, -1, 1, 2].map((k) => {
    const s = 64 - Math.abs(k) * 6, y = BY - Math.abs(k) * 8 + 6;
    return { k, b: iso(vx + k * 210, y - s, s, s * 0.95) };
  });

  const recent = donations.slice(0, 6);
  // where the attackers stand on /launch: the donors take their places
  const spots = [{ x: 250, y: 150 }, { x: 370, y: 78 }, { x: 485, y: 182 }, { x: 715, y: 182 }, { x: 830, y: 78 }, { x: 965, y: 150 }];
  const arc = (s: { x: number; y: number }) => {
    const mx = (s.x + hit.x) / 2, my = (s.y + hit.y) / 2, d = Math.hypot(hit.x - s.x, hit.y - s.y);
    return `M ${s.x} ${s.y} Q ${mx} ${my - d * 0.18} ${hit.x} ${hit.y}`;
  };

  // element handles, written to from the loop
  const R = {
    surface: useRef<SVGPathElement>(null), left: useRef<SVGPathElement>(null), right: useRef<SVGPathElement>(null),
    cube: useRef<SVGGElement>(null), flash: useRef<SVGGElement>(null),
    beam: useRef<SVGGElement>(null), coins: useRef<(SVGGElement | null)[]>([]), sparks: useRef<(SVGCircleElement | null)[]>([]),
    bubbles: useRef<(SVGCircleElement | null)[]>([]), waves: useRef<(SVGEllipseElement | null)[]>([]), dots: useRef<(SVGCircleElement | null)[]>([]),
    chainTops: useRef<(SVGPathElement | null)[]>([]), big: useRef<SVGGElement>(null), bigText: useRef<SVGTextElement>(null), subText: useRef<SVGTextElement>(null),
    confirm: useRef<SVGGElement>(null), confirmText: useRef<SVGTextElement>(null),
  };
  // what the loop reads from React
  const live = useRef({ pct, donations, splash });
  live.current = { pct, donations, splash };

  useEffect(() => {
    let level = reduce ? live.current.pct : 0, vel = 0, target = live.current.pct;
    let seenSplash = live.current.splash;
    let celebrating = false, cT = 0, coinsN = 0, impacts = 0, landedAll = false, startLevel = 0;
    let shake = 0, flash = 0, slosh = 0;
    const sparks = Array.from({ length: SPARKS }, () => ({ x: 0, y: 0, vx: 0, vy: 0, life: 0 }));
    const bubbles = Array.from({ length: BUBBLES }, () => ({ x: 0, y: 0, v: 0, life: 0 }));
    const waves = Array.from({ length: WAVES }, () => ({ t: -1, on: false }));
    const heat = floor.map(() => 0);
    const chainHeat = chain.map(() => 0);
    const chainLit = chain.map(() => false);
    let si = 0, last = performance.now(), raf = 0, time = 0;
    const COIN_GAP = 0.07, FALL = 0.55;

    const burst = (n: number, power: number) => {
      for (let k = 0; k < n; k++) {
        const s = sparks[si++ % SPARKS];
        const a = -Math.PI / 2 + (Math.random() - 0.5) * 2.8;
        const sp = (120 + Math.random() * 300) * power;
        Object.assign(s, { x: hit.x + (Math.random() - 0.5) * 30, y: hit.y, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp, life: 1 });
      }
    };

    const draw = () => {
      // the liquid, with a slosh on its surface
      const z = clamp01(level) * v;
      const wob = slosh * 9 * Math.sin(time * 14), wob2 = slosh * 6 * Math.sin(time * 11 + 1.3);
      const y = t0 + v - z;
      R.surface.current?.setAttribute("d", `M ${vx} ${y + wob2} L ${vx + S} ${y + h - wob} L ${vx} ${y + 2 * h - wob2} L ${vx - S} ${y + h + wob} Z`);
      R.left.current?.setAttribute("d", `M ${vx - S} ${y + h + wob} L ${vx} ${y + 2 * h - wob2} L ${vx} ${t0 + 2 * h + v} L ${vx - S} ${t0 + h + v} Z`);
      R.right.current?.setAttribute("d", `M ${vx + S} ${y + h - wob} L ${vx} ${y + 2 * h - wob2} L ${vx} ${t0 + 2 * h + v} L ${vx + S} ${t0 + h + v} Z`);
    };

    const frame = (now: number) => {
      const dt = Math.min(0.05, (now - last) / 1000);
      last = now;
      time += dt;
      const L = live.current;

      // a new donation: start the moment; the level waits for the coins
      if (L.splash !== seenSplash) {
        seenSplash = L.splash;
        if (!reduce && L.donations[0]) {
          celebrating = true; cT = 0; impacts = 0; landedAll = false; startLevel = level;
          chainLit.fill(false);
          const d = L.donations[0];
          coinsN = coinsFor(d.amountUsd);
          if (R.bigText.current) R.bigText.current.textContent = `+$${d.amountUsd.toLocaleString()}`;
          if (R.subText.current) R.subText.current.textContent = `donation #${L.donations.length} · ${Math.round(L.pct * 100)}% funded`;
          if (R.confirmText.current) R.confirmText.current.textContent = `✓ confirmed · tx ${d.tx.slice(0, 8)}…`;
        } else target = L.pct;
      }
      if (!celebrating) target = L.pct;

      if (celebrating) {
        cT += dt;
        // coins fall one after another down the beam; each landing lifts the level a little
        const landedNow = cT < FALL ? 0 : Math.min(coinsN, Math.floor((cT - FALL) / COIN_GAP) + 1);
        while (impacts < landedNow) {
          impacts++;
          shake = Math.min(1.6, shake + 0.5); flash = 0.7;
          burst(4, 0.8);
          target = startLevel + (L.pct - startLevel) * (impacts / coinsN) * 0.85;
          if (impacts === coinsN && !landedAll) {
            landedAll = true;
            target = L.pct; vel += 0.9; slosh = 1; shake = 2.2; flash = 1;
            burst(34, 1.4);
            waves.forEach((w, i) => { w.t = -i * 0.18; w.on = true; });
            bubbles.forEach((b) => Object.assign(b, { x: vx + (Math.random() - 0.5) * S * 1.4, y: base - 6 - Math.random() * 20, v: 40 + Math.random() * 70, life: 1 }));
          }
        }
        R.coins.current.forEach((g, i) => {
          if (!g) return;
          const t = (cT - i * COIN_GAP) / FALL;
          if (i >= coinsN || t < 0 || t > 1) { g.setAttribute("opacity", "0"); return; }
          const e = t * t;
          const jitter = Math.sin(i * 12.9) * 26 * (1 - e);
          g.setAttribute("transform", `translate(${vx + jitter} ${-70 + e * (hit.y + 70)}) rotate(${(1 - e) * 220 * (i % 2 ? 1 : -1)})`);
          g.setAttribute("opacity", "1");
        });
        const end = FALL + (coinsN - 1) * COIN_GAP;
        R.beam.current?.setAttribute("opacity", String(clamp01(cT / 0.15) * (1 - clamp01((cT - end) / 0.4))));
        // the big number rises out of the pool
        const bt = cT - end;
        if (R.big.current) {
          const k = clamp01(bt / 2.2);
          R.big.current.setAttribute("opacity", String(bt < 0 ? 0 : Math.min(1, bt * 5) * (1 - clamp01((k - 0.7) / 0.3))));
          R.big.current.setAttribute("transform", `translate(${vx} ${t0 - 24 - k * 70}) scale(${0.8 + Math.min(1, Math.max(0, bt) * 4) * 0.2})`);
        }
        // the chain confirms it, block by block outwards
        chain.forEach((c, i) => {
          if (!chainLit[i] && bt > 0.12 + (Math.abs(c.k) - 1) * 0.18) { chainLit[i] = true; chainHeat[i] = 1; }
        });
        if (R.confirm.current) {
          const a = bt < 0.3 ? 0 : Math.min(1, (bt - 0.3) * 4) * (1 - clamp01((bt - 2.4) / 0.5));
          R.confirm.current.setAttribute("opacity", String(a));
        }
        if (bt > 3) { celebrating = false; R.big.current?.setAttribute("opacity", "0"); }
      }

      // the level on a spring, overshooting on the surge
      vel += (target - level) * 26 * dt;
      vel *= Math.exp(-5.5 * dt);
      level += vel * dt;
      slosh *= Math.exp(-1.6 * dt);
      draw();

      shake *= Math.exp(-8 * dt);
      R.cube.current?.setAttribute("transform", `translate(${(Math.random() - 0.5) * shake * 8} ${(Math.random() - 0.5) * shake * 5 + shake * 2})`);
      flash *= Math.exp(-9 * dt);
      R.flash.current?.setAttribute("opacity", String(flash * 0.7));

      // shock waves across the floor; the dots light up as the first wave passes
      waves.forEach((w, i) => {
        const el = R.waves.current[i];
        if (!w.on) { el?.setAttribute("opacity", "0"); return; }
        w.t += dt;
        if (w.t > 1.6) { w.on = false; el?.setAttribute("opacity", "0"); return; }
        if (w.t < 0) { el?.setAttribute("opacity", "0"); return; }
        const k = w.t / 1.6;
        el?.setAttribute("rx", String(WAVE.r0 + k * WAVE.reach));
        el?.setAttribute("ry", String((WAVE.r0 + k * WAVE.reach) * WAVE.flat));
        el?.setAttribute("opacity", String((1 - k) * 0.8));
      });
      const front = waves[0].on && waves[0].t >= 0 ? WAVE.r0 + (waves[0].t / 1.6) * WAVE.reach : -1;
      floor.forEach((p, i) => {
        const el = R.dots.current[i];
        if (!el) return;
        // only the dots around the block light up, as the wave passes them
        const d = Math.hypot(p.x - floorC.x, (p.y - floorC.y) / WAVE.flat);
        if (front > 0 && d < WAVE.r0 + WAVE.reach && Math.abs(d - front) < 34) heat[i] = 1 - d / (WAVE.r0 + WAVE.reach) * 0.5;
        if (heat[i] <= 0) return;
        heat[i] *= Math.exp(-2.2 * dt);
        if (heat[i] < 0.01) heat[i] = 0;
        el.setAttribute("fill", mix(INK, brand.deep, heat[i]));
        el.setAttribute("r", String(1.3 + heat[i] * 2));
        el.setAttribute("opacity", String(p.o + heat[i] * 0.8));
      });
      chain.forEach((_, i) => {
        if (chainHeat[i] <= 0) return;
        chainHeat[i] *= Math.exp(-1.3 * dt);
        if (chainHeat[i] < 0.01) chainHeat[i] = 0;
        R.chainTops.current[i]?.setAttribute("fill", mix("#f6f7f8", brand.base, chainHeat[i]));
      });

      // sparks and bubbles
      sparks.forEach((s, i) => {
        const el = R.sparks.current[i];
        if (!el) return;
        if (s.life <= 0) { el.setAttribute("opacity", "0"); return; }
        s.life -= dt * 1.3; s.vy += 560 * dt; s.x += s.vx * dt; s.y += s.vy * dt;
        el.setAttribute("cx", String(s.x)); el.setAttribute("cy", String(s.y)); el.setAttribute("r", String(1 + s.life * 3));
        el.setAttribute("fill", mix("#ffffff", brand.deep, 1 - s.life));
        el.setAttribute("opacity", String(Math.max(0, s.life)));
      });
      const surfaceY = t0 + v - clamp01(level) * v + h;
      bubbles.forEach((b, i) => {
        const el = R.bubbles.current[i];
        if (!el) return;
        if (b.life <= 0 || b.y < surfaceY) { el.setAttribute("opacity", "0"); b.life = 0; return; }
        b.y -= b.v * dt; b.life -= dt * 0.5;
        el.setAttribute("cx", String(b.x + Math.sin(time * 6 + i) * 3)); el.setAttribute("cy", String(b.y));
        el.setAttribute("opacity", String(Math.min(1, b.life * 2) * 0.8));
      });

      raf = requestAnimationFrame(frame);
    };
    draw();
    raf = requestAnimationFrame(frame);
    return () => cancelAnimationFrame(raf);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reduce]);

  return (
    <svg viewBox={compact ? "330 250 540 300" : STAGE_VIEWBOX} preserveAspectRatio="xMidYMax meet" className={compact ? "size-full" : "size-full overflow-visible"} aria-hidden>
      <defs>
        <filter id={`${id}-g`} x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="5" /></filter>
        <clipPath id={`${id}-cube`}><path d={cube.top} /><path d={cube.left} /><path d={cube.right} /></clipPath>
        <linearGradient id={`${id}-beam`} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0" stopColor={LIME} stopOpacity="0" />
          <stop offset="0.6" stopColor={LIME} stopOpacity="0.9" />
          <stop offset="1" stopColor="#ffffff" stopOpacity="1" />
        </linearGradient>
      </defs>

      {floor.map((p, i) => <circle key={i} ref={(el) => { R.dots.current[i] = el; }} cx={p.x} cy={p.y} r={1.3} fill={INK} opacity={p.o} />)}
      {Array.from({ length: WAVES }, (_, i) => (
        <ellipse key={i} ref={(el) => { R.waves.current[i] = el; }} cx={floorC.x} cy={floorC.y} rx={WAVE.r0} ry={WAVE.r0 * WAVE.flat} fill="none" stroke={GREEN} strokeWidth={2.5} opacity={0} />
      ))}
      {chain.map(({ k, b }, i) => (
        <g key={k} opacity={0.8 - Math.abs(k) * 0.15}>
          <path d={b.left} fill="#e4e6ea" stroke={INK} strokeOpacity={0.22} />
          <path d={b.right} fill="#d7dade" stroke={INK} strokeOpacity={0.22} />
          <path ref={(el) => { R.chainTops.current[i] = el; }} d={b.top} fill="#f6f7f8" stroke={INK} strokeOpacity={0.22} />
        </g>
      ))}

      {recent.map((d, i) => (
        <g key={d.tx}>
          <path d={arc(spots[i])} fill="none" stroke={LIME} strokeWidth={5} opacity={0.3} filter={`url(#${id}-g)`} />
          <path d={arc(spots[i])} fill="none" stroke={GREEN} strokeOpacity={0.7} strokeWidth={1.5} strokeDasharray="5 7" className={reduce ? undefined : "animate-dash"} />
          {!reduce && (
            <circle r={4.5} fill={LIME} stroke={INK} strokeWidth={1.2} opacity={0}>
              <set attributeName="opacity" to="1" begin={`${i * 0.4}s`} />
              <animateMotion dur="2.6s" begin={`${i * 0.4}s`} repeatCount="indefinite" path={arc(spots[i])} />
            </circle>
          )}
        </g>
      ))}

      {/* the beam from the donate bar */}
      <g ref={R.beam} opacity={0}>
        <rect x={vx - 26} y={-120} width={52} height={hit.y + 120} fill={`url(#${id}-beam)`} style={{ filter: "blur(10px)" }} />
        <rect x={vx - 3} y={-120} width={6} height={hit.y + 120} fill={`url(#${id}-beam)`} />
      </g>

      <g ref={R.cube}>
        <path d={cube.left} fill="#ffffff" fillOpacity={0.55} stroke={INK} strokeOpacity={0.5} strokeWidth={1.2} />
        <path d={cube.right} fill="#ffffff" fillOpacity={0.4} stroke={INK} strokeOpacity={0.5} strokeWidth={1.2} />
        <path ref={R.left} fill="var(--color-brand-side-l)" />
        <path ref={R.right} fill="var(--color-brand-side-r)" />
        <path ref={R.surface} fill={LIME} stroke={GREEN} strokeWidth={1.2} />
        <g clipPath={`url(#${id}-cube)`}>
          {Array.from({ length: BUBBLES }, (_, i) => <circle key={i} ref={(el) => { R.bubbles.current[i] = el; }} r={2 + (i % 3)} fill="none" stroke="#ffffff" strokeWidth={1.3} opacity={0} />)}
        </g>
        <path d={cube.top} fill="#ffffff" fillOpacity={0.25} stroke={INK} strokeWidth={1.4} />
        <path d={cube.left} fill="none" stroke={INK} strokeWidth={1.4} />
        <path d={cube.right} fill="none" stroke={INK} strokeWidth={1.4} />
        <g ref={R.flash} opacity={0}><path d={cube.top} fill="#ffffff" /><path d={cube.left} fill="#ffffff" /><path d={cube.right} fill="#ffffff" /></g>
        <text x={vx} y={t0 + h + 5} textAnchor="middle" fontSize={14} fontWeight={700} fontFamily="var(--font-mono)" fill={INK}>audit pool</text>
      </g>

      {!compact && recent.map((d, i) => <Pill key={d.tx} x={spots[i].x + (spots[i].x < vx ? -12 : 12)} y={spots[i].y} side={spots[i].x < vx ? "left" : "right"} text={label(d)} />)}
      {!compact && recent.map((_, i) => <circle key={i} cx={spots[i].x} cy={spots[i].y} r={4.5} fill={INK} />)}

      {/* the coins */}
      {Array.from({ length: COINS }, (_, i) => (
        <g key={i} ref={(el) => { R.coins.current[i] = el; }} opacity={0}>
          <circle r={15} fill={LIME} opacity={0.35} style={{ filter: "blur(4px)" }} />
          <circle r={11} fill={LIME} stroke={INK} strokeWidth={1.5} />
          <circle r={7.5} fill="none" stroke={GREEN} strokeWidth={1.2} />
          <text y={4.5} textAnchor="middle" fontSize={12} fontWeight={800} fontFamily="var(--font-mono)" fill={INK}>$</text>
        </g>
      ))}
      {Array.from({ length: SPARKS }, (_, i) => <circle key={i} ref={(el) => { R.sparks.current[i] = el; }} r={2} opacity={0} />)}

      {/* the confirmation and the number */}
      <g ref={R.confirm} opacity={0} transform={`translate(${vx + S + 26} ${t0 + h + 46})`}>
        <rect x={0} y={-14} width={196} height={28} rx={14} fill={INK} />
        <text ref={R.confirmText} x={98} y={4.5} textAnchor="middle" fontSize={11.5} fontWeight={600} fontFamily="var(--font-mono)" fill={LIME} />
      </g>
      <g ref={R.big} opacity={0}>
        <text ref={R.bigText} y={0} textAnchor="middle" fontSize={64} fontWeight={800} fontFamily="var(--font-display)" letterSpacing="-0.04em" fill={INK} stroke="#ffffff" strokeWidth={6} paintOrder="stroke" />
        <text ref={R.subText} y={28} textAnchor="middle" fontSize={12} fontWeight={600} fontFamily="var(--font-mono)" fill={GREEN} letterSpacing="0.06em" />
      </g>
    </svg>
  );
}
