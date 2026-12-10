import React from "react";
import { AbsoluteFill, Easing, useCurrentFrame } from "remotion";
import { K, DISPLAY, MONO, SANS, W, Said, Reveal, Tag, PaperGrid, DotGrid, Corners, Odometer, Icon, Micro, Glitch, Tear, Vignette, Flash, tw, keys, lerp, clamp01, easeIO, easeIn, easeOut, expo, abs, shake, punch, fmt, fade, seeded, rand } from "../lkit";
import { at, end, sec, mark, F } from "../time";
import { HACKS, DAYS } from "../hacks";
import { bustPath } from "../silhouette";

// ─── 1 · The clock, as in the 2-minute deck: one block, twelve seconds, the attack along the track, then the jackpot ──
const STEPS = ["Borrow two million. No collateral.", "Buy the majority of votes.", "Vote yourself a payout.", "Pull the money out of the treasury.", "Repay the loan."];
const MARKS: [string, string?][] = [["Flash loan", "+00:00"], ["Votes"], ["Proposal"], ["Payout"], ["Loan repaid", "+00:12"]];
const SIGNAL = K.red, TRACK_BG = "#dfe2e6";
const ODO = 420, LH = 0.78; // the deck's .odo: 420 px, line-height 0.78
const stripEase = (t: number) => { const e = Easing.bezier(0.3, 0.7, 0.3, 1); return e(clamp01(t)); };

/** One digit of the deck's odometer: a strip 0–9 that slides to the new digit in 0.22 s (9 → 0 spins back through all of them). */
const Strip: React.FC<{ f: number; digitAt: (sec: number) => number; c0: number; color: string }> = ({ f, digitAt, c0, color }) => {
  const s = Math.max(0, Math.min(12, Math.floor((f - c0) / 30)));
  const cur = digitAt(s), prev = digitAt(Math.max(0, s - 1));
  const tc = c0 + s * 30;
  const pos = s === 0 ? cur : lerp(prev, cur, stripEase((f - tc) / 6.6));
  return (
    <span style={{ display: "inline-block", height: `${LH}em`, overflow: "hidden" }}>
      <span style={{ display: "block", transform: `translateY(${-pos * 10}%)` }}>
        {Array.from({ length: 10 }, (_, d) => <b key={d} style={{ display: "block", height: `${LH}em`, lineHeight: `${LH}em`, fontWeight: 700, color }}>{d}</b>)}
      </span>
    </span>
  );
};

/** The deck's confetti: two cannons from the bottom corners plus a burst out of the word; confetti, coins and $. */
const COL = ["#e5383b", "#e5383b", "#c5f82a", "#0b0b0c", "#f2b705", "#ffffff"];
type Piece = { x0: number; y0: number; vx: number; vy: number; T: number; delay: number; kind: "$" | "coin" | "rect"; size: number; w: number; h: number; color: string; spin: number };
const PIECES: Piece[] = (() => {
  const out: Piece[] = [];
  let k = 0;
  const r = () => seeded(++k * 1.37);
  const piece = (x0: number, y0: number, ang: number, spd: number, delay: number) => {
    const t = r();
    const kind = t < 0.18 ? "$" : t < 0.38 ? "coin" : "rect";
    out.push({
      x0, y0, vx: Math.cos(ang) * spd, vy: Math.sin(ang) * spd, T: 2.2 + r() * 0.9, delay, kind,
      size: kind === "$" ? 34 + r() * 30 : 18 + r() * 14, w: 10 + r() * 10, h: 16 + r() * 14,
      color: kind === "$" ? (r() < 0.7 ? "#e5383b" : "#0b0b0c") : COL[Math.floor(r() * COL.length) % COL.length], spin: (r() - 0.5) * 1440,
    });
  };
  for (let i = 0; i < 70; i++) {
    piece(-20, 1080 * 0.9, -Math.PI * (0.22 + r() * 0.16), 1100 + r() * 700, r() * 0.18);
    piece(1940, 1080 * 0.9, -Math.PI * (0.62 + r() * 0.16), 1100 + r() * 700, r() * 0.18);
  }
  // out of "Stolen.": the word sits bottom-left of the clock block (about x 100–1060, y 210–445)
  for (let i = 0; i < 50; i++) piece(580 + (r() - 0.5) * 760, 330, -Math.PI / 2 + (r() - 0.5) * 2.6, 500 + r() * 700, 0.06 + r() * 0.12);
  return out;
})();
const Confetti: React.FC<{ f: number; at: number }> = ({ f, at: a }) => {
  const G = 1500;
  return (
    <AbsoluteFill style={{ pointerEvents: "none", overflow: "hidden" }}>
      {PIECES.map((p, i) => {
        const t = (f - a) / 30 - p.delay;
        if (t < 0 || t > p.T) return null;
        const x = p.x0 + p.vx * t * (1 - t / (p.T * 2.2)), y = p.y0 + p.vy * t + 0.5 * G * t * t;
        const op = t / p.T > 0.75 ? 0 : 1;
        if (op === 0) return null;
        const rot = p.spin * t * (p.kind === "$" ? 0.25 : 1);
        if (p.kind === "$") return <b key={i} style={{ position: "absolute", left: 0, top: 0, fontFamily: DISPLAY, fontWeight: 700, lineHeight: 1, fontSize: p.size, color: p.color, transform: `translate(${x}px, ${y}px) rotate(${rot}deg)` }}>$</b>;
        if (p.kind === "coin") return <i key={i} style={{ position: "absolute", left: 0, top: 0, width: p.size, height: p.size, borderRadius: "50%", background: "#f2b705", boxShadow: "inset 0 0 0 4px #d99a00", transform: `translate(${x}px, ${y}px) rotate(${rot}deg) scaleY(${Math.abs(Math.cos(t * 4 * Math.PI)) * 0.8 + 0.2})` }} />;
        return <i key={i} style={{ position: "absolute", left: 0, top: 0, width: p.w, height: p.h, borderRadius: 2, background: p.color, transform: `translate(${x}px, ${y}px) rotate(${rot}deg) scaleY(${Math.cos(t * 4 * Math.PI)})` }} />;
      })}
    </AbsoluteFill>
  );
};

export const Clock: React.FC = () => {
  const f = useCurrentFrame();
  const c0 = mark("clock0");
  const c12 = c0 + F(12);
  const s = (f - c0) / 30;
  const p = clamp01(s / 12);
  const k = Math.min(4, Math.floor(p * 4 + 0.001)); // markers on the track
  const ks = Math.min(4, Math.floor(p * 5 + 0.001)); // the five steps share the twelve seconds
  const jp = f >= c12;
  const gone = tw(f, c12, 12, easeOut);
  const intro = tw(f, c0, 12);
  // a barely-there beat on the clock as each step lands (Votes, Proposal, Payout)
  const beatAt = [1, 2, 3].map((q) => c0 + F(3 * q) - 4);
  const lastBeat = beatAt.filter((b) => b <= f).slice(-1)[0];
  const beatP = lastBeat === undefined ? 1 : clamp01((f - lastBeat) / 15);
  const lift = beatP < 1 ? Math.sin(Math.min(1, beatP / 0.35) * Math.PI / 2) * (beatP < 0.35 ? 1 : 1 - (beatP - 0.35) / 0.65) : 0;
  // "Stolen.": springs in, then pumps six times
  const sIn = tw(f, c12, 16, Easing.bezier(0.3, 1.4, 0.5, 1));
  const pumpT = (f - c12 - 8) / 7.8;
  const pump = pumpT >= 0 && pumpT < 6 ? 1 + 0.07 * Math.sin((pumpT % 1) * Math.PI) : 1;
  const loot = 4.75 * (1 - Math.pow(1 - clamp01((f - c12) / 33), 3));
  const shk = shake(f, [{ f: c0, amp: 8, dur: 10 }, { f: c12, amp: 20, dur: 16 }]);
  if (f < c0) return <AbsoluteFill style={{ background: K.dark }} />;
  return (
    <AbsoluteFill style={{ background: K.paper, overflow: "hidden" }}>
      <AbsoluteFill style={{ transform: shk }}>
        {/* the big clock */}
        <div style={{ ...abs(100, 120), display: "flex", alignItems: "flex-end", gap: 44, transform: `scale(${lerp(1.04, 1, intro)})`, transformOrigin: "0% 100%" }}>
          <div style={{ display: "flex", fontFamily: DISPLAY, fontWeight: 700, fontSize: ODO, lineHeight: LH, letterSpacing: "-0.04em", fontVariantNumeric: "tabular-nums", color: SIGNAL, opacity: 1 - gone, transform: `translateY(${-24 * gone - 3 * lift}px) scale(${1 + 0.012 * lift})`, transformOrigin: "left bottom" }}>
            <span>+</span>
            <Strip f={f} c0={c0} color={SIGNAL} digitAt={() => 0} />
            <Strip f={f} c0={c0} color={SIGNAL} digitAt={() => 0} />
            <span>:</span>
            <Strip f={f} c0={c0} color={SIGNAL} digitAt={(n) => Math.floor(n / 10)} />
            <Strip f={f} c0={c0} color={SIGNAL} digitAt={(n) => n % 10} />
          </div>
          <div style={{ paddingBottom: 20, opacity: tw(f, c0 + 10, 12) * (1 - gone), transform: `translateY(${-24 * gone}px)`, fontFamily: MONO, fontSize: 18, lineHeight: 1.5, letterSpacing: "0.06em", textTransform: "uppercase", color: K.muted }}>
            Seconds<br />One block
          </div>
          {jp && (
            <div style={{ position: "absolute", left: 0, bottom: 0, fontFamily: DISPLAY, fontWeight: 700, fontSize: 300, lineHeight: LH, letterSpacing: "-0.04em", color: SIGNAL, opacity: tw(f, c12, 9), transform: `translateY(${(1 - sIn) * 30}px) scale(${(0.96 + 0.04 * sIn) * pump})`, transformOrigin: "left bottom", whiteSpace: "nowrap" }}>Stolen.</div>
          )}
        </div>
        {/* the status line: one step at a time */}
        <div style={{ ...abs(100, 504, 1720, 160) }}>
          {STEPS.map((txt, i) => {
            const on = !jp && f >= c0 && i === ks;
            const a = c0 + F(2.4 * i);
            const pIn = on ? tw(f, a, 12, Easing.bezier(0.2, 0.7, 0.2, 1)) : 0;
            const out = !on && f >= a && (i < ks || jp) ? 1 - tw(f, i < ks ? c0 + F(2.4 * (i + 1)) : c12, 5) : 0;
            const op = on ? pIn : out;
            if (op <= 0.01) return null;
            return <div key={i} style={{ position: "absolute", left: 0, top: 0, fontFamily: DISPLAY, fontWeight: 700, fontSize: 72, lineHeight: 1.05, letterSpacing: "-0.035em", color: K.ink, whiteSpace: "nowrap", opacity: op, transform: `translateY(${on ? (1 - pIn) * 16 : 0}px)` }}>{txt}</div>;
          })}
          {jp && (
            <div style={{ position: "absolute", left: 0, top: 0, fontFamily: DISPLAY, fontWeight: 700, fontSize: 72, lineHeight: 1.05, letterSpacing: "-0.035em", color: K.ink, whiteSpace: "nowrap", opacity: tw(f, c12 + 3, 9), transform: `translateY(${(1 - tw(f, c12 + 3, 12)) * 16}px)` }}>
              <b style={{ fontVariantNumeric: "tabular-nums" }}>{loot.toFixed(2)}</b> million $
              <span style={{ display: "block", color: K.faint }}>X100 · Oct 24, 2026</span>
            </div>
          )}
        </div>
        {/* the track */}
        <div style={{ ...abs(118, 922, 1684, 14), borderRadius: 99, background: TRACK_BG }}>
          <div style={{ position: "absolute", left: 0, top: 0, bottom: 0, width: "100%", borderRadius: 99, background: SIGNAL, transform: `scaleX(${f >= c0 ? p : 0})`, transformOrigin: "left" }} />
          {MARKS.map(([label, time], i) => {
            const on = f >= c0 && i <= k;
            const a = c0 + F(3 * i);
            const pm = on ? tw(f, a, 13, Easing.bezier(0.2, 0.7, 0.2, 1)) : 0;
            const first = i === 0, last = i === 4;
            return (
              <span key={i} style={{ position: "absolute", left: `${i * 25}%`, top: "50%", opacity: pm, transform: `translateY(${(1 - pm) * 10}px)` }}>
                <b style={{ position: "absolute", left: 0, top: 0, width: 36, height: 36, margin: "-18px 0 0 -18px", borderRadius: "50%", background: last ? SIGNAL : K.paper, border: `4px solid ${SIGNAL}` }} />
                <span style={{ position: "absolute", top: 36, left: first ? -18 : last ? 18 : 0, transform: first ? "none" : last ? "translateX(-100%)" : "translateX(-50%)", textAlign: first ? "left" : last ? "right" : "center", whiteSpace: "nowrap" }}>
                  {time && <em style={{ display: "block", fontStyle: "normal", fontFamily: MONO, fontSize: 15, color: K.muted }}>{time}</em>}
                  <strong style={{ display: "block", marginTop: 4, fontFamily: SANS, fontSize: 22, fontWeight: 700, color: K.ink }}>{label}</strong>
                </span>
              </span>
            );
          })}
        </div>
      </AbsoluteFill>
      {jp && <Confetti f={f} at={c12} />}
      <Flash at={c0} color="#fff" dur={8} peak={0.6} />
    </AbsoluteFill>
  );
};

// ─── 2 · The money: the dates, 37 exploits landing on their days, the sum in ETH, then in euros ─────
export const Stolen: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("stolen");
  const tDate = s.from + 6; // the dates are the first thing on screen
  const tCount = at("stolen", "ten thousand") - 12;
  const pop = (i: number) => tCount + i * 1.6;
  const eth = HACKS.reduce((n, h, i) => n + h[4] * tw(f, pop(i), 10, easeOut), 0);
  const tEur = at("euros", "twenty") - 8;
  const eur = tw(f, tEur, 12, easeIO);
  const eurVal = 20 * tw(f, tEur + 4, 22, easeOut); // as spoken: over twenty million (the deck's sum is about EUR 27M)
  const dock = tw(f, tCount - 10, 16, easeIO); // the big date docks into a label
  const shk = shake(f, [{ f: at("stolen", "stolen"), amp: 8 }, { f: at("euros", "euros"), amp: 12 }]);
  const enter = tw(f, s.from, 14);
  return (
    <AbsoluteFill style={{ background: K.dark, overflow: "hidden" }}>
      <DotGrid opacity={0.55} cy={42} />
      <Vignette strength={0.5} />
      <AbsoluteFill style={{ transform: `${shk} scale(${lerp(1.04, 1, enter)})` }}>
        {/* the dates: big alone first, then a label */}
        <div style={{
          ...abs(lerp(140, 140, dock), lerp(380, 120, dock)), transformOrigin: "0 0", transform: `scale(${lerp(1, 0.3, dock)})`,
          fontFamily: DISPLAY, fontWeight: 800, fontSize: 132, letterSpacing: "-0.045em", color: "#fff", opacity: tw(f, tDate, 10), whiteSpace: "nowrap",
        }}>
          <Reveal text="Oct 1 – Nov 27, 2026" at={tDate} size={132} color="#fff" stagger={3} weight={800} />
        </div>
        <div style={{ ...abs(140, 170), opacity: dock, display: "flex", alignItems: "center", gap: 16 }}>
          <Micro size={18} color={K.darkMuted}>37 exploits · bugs in smart-contract code</Micro>
        </div>
        {/* the sum */}
        <div style={{ ...abs(140, 250, 1700, 300), overflow: "hidden", opacity: tw(f, tCount + 2, 10) }}>
          <div style={{ position: "absolute", left: 0, top: 0, display: "flex", alignItems: "baseline", gap: 26, transform: `translateY(${-eur * 110}%)` }}>
            <span style={{ fontFamily: DISPLAY, fontWeight: 600, fontSize: 150, color: K.darkMuted }}>≈</span>
            <span style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 270, color: "#fff", letterSpacing: "-0.05em", lineHeight: 1, fontVariantNumeric: "tabular-nums" }}>{fmt(Math.min(eth, 10000))}{eth >= 10000 ? "+" : ""}</span>
            <span style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 110, color: K.red, letterSpacing: "-0.03em" }}>ETH</span>
          </div>
          <div style={{ position: "absolute", left: 0, top: 0, display: "flex", alignItems: "baseline", gap: 26, transform: `translateY(${(1 - eur) * 110}%)` }}>
            <span style={{ fontFamily: DISPLAY, fontWeight: 600, fontSize: 150, color: K.darkMuted }}>≈</span>
            <span style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 270, color: "#fff", letterSpacing: "-0.05em", lineHeight: 1 }}>€{Math.round(eurVal)}M{eurVal >= 19.99 ? "+" : ""}</span>
            <span style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 80, color: K.red, letterSpacing: "-0.03em" }}>stolen</span>
          </div>
        </div>
        <div style={{ ...abs(146, 570), opacity: fade(f, at("stolen", "stolen") - 3, tEur - 10) }}>
          <Reveal text="stolen through bugs in code." at={at("stolen", "stolen") - 3} size={70} color="#fff" stagger={2} accent={["stolen"]} markColor={K.red} />
        </div>
        <div style={{ ...abs(146, 570), opacity: tw(f, tEur + 12, 10) }}>
          <Reveal text="in two months. Every other day, a new exploit." at={tEur + 14} size={58} color={K.darkMuted} stagger={2} weight={700} />
        </div>
        {/* the timeline: one square per exploit, on its day */}
        <Timeline f={f} pop={pop} show={tw(f, tCount - 12, 12)} />
      </AbsoluteFill>
      <Flash at={at("euros", "euros")} color={K.red} dur={8} peak={0.18} />
    </AbsoluteFill>
  );
};

const Timeline: React.FC<{ f: number; pop: (i: number) => number; show: number }> = ({ f, pop, show }) => {
  const X0 = 140, WID = 1640, Y = 960, slot = WID / DAYS;
  const level: Record<number, number> = {};
  return (
    <div style={{ ...abs(0, 0, W, 1080), opacity: show }}>
      <div style={{ ...abs(X0, Y, WID * show, 2), background: "#3a3d44" }} />
      {[0, 31].map((d, i) => (
        <div key={i} style={{ ...abs(X0 + d * slot, Y + 14) }}>
          <div style={{ ...abs(0, -14, 2, 10), background: "#3a3d44" }} />
          <Micro size={14} color={K.darkMuted} style={{ marginTop: 6 }}>{i ? "November" : "October"}</Micro>
        </div>
      ))}
      {HACKS.map(([d], i) => {
        const lv = (level[d] = (level[d] ?? 0) + 1);
        const p = tw(f, pop(i), 9, (x) => 1 - Math.pow(1 - x, 3) * Math.cos(x * 4.2));
        if (f < pop(i)) return null;
        return <div key={i} style={{ ...abs(X0 + d * slot + (slot - 22) / 2, Y - 12 - lv * 28, 22, 22), borderRadius: 5, background: K.red, transform: `scale(${p})`, boxShadow: f - pop(i) < 6 ? `0 0 24px ${K.red}` : undefined }} />;
      })}
    </div>
  );
};

// ─── 3 · The attacker is an agent: the person turns into a bot, then 207 of 405 ─────────────────────
const COLS = 27, ROWS = 15;
export const Agents: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("agents");
  const tAny = at("human", "anymore");
  const t2 = at("agents");
  const tAuto = at("agents", "autonomous");
  const stop = mark("darkStop");
  const swap = tw(f, tAny, 8);
  const move = tw(f, t2 - 18, 14, easeIO); // the first headline leaves before the second begins
  const tear = f >= stop - 2 ? clamp01(1 - (f - stop - 2) / 6) * (f < stop + 8 ? 1 : 0) : 0;
  if (f >= stop + 6) return <AbsoluteFill style={{ background: "#000" }} />;
  const content = (
    <AbsoluteFill style={{ background: K.dark, overflow: "hidden" }}>
      <DotGrid opacity={0.5} />
      <Bust f={f} from={s.from} morphAt={tAny - 2} dim={tw(f, t2 + 6, 14)} />
      <Vignette strength={0.55} />
      <AbsoluteFill style={{ transform: shake(f, [{ f: s.from, amp: 14, dur: 12 }, { f: tAny, amp: 14 }, { f: at("agents", "agents"), amp: 10 }]) }}>
        {/* headline 1 */}
        <div style={{ ...abs(140, 190), opacity: 1 - move, transform: `translateY(${-move * 60}px)` }}>
          <Said line="human" phrase="And here's what's really alarming:" size={46} color={K.darkMuted} weight={700} />
          <div style={{ marginTop: 26 }}>
            <Said line="human" phrase="the attacker doesn't have to be" size={104} color="#fff" />
            <Said line="human" phrase="human anymore." size={104} color="#fff" accent={["human"]} markColor={K.red} />
          </div>
        </div>
        {/* headline 2 */}
        <div style={{ ...abs(140, 170) }}>
          <Said line="agents" phrase="More and more attacks are now carried out by" size={58} color={K.darkMuted} weight={700} />
          <div style={{ marginTop: 14 }}>
            <Said line="agents" phrase="autonomous A.I. agents." size={130} color="#fff" accent={["agents"]} accentColor={K.red} markColor="" />
          </div>
        </div>
        {/* 207 of 405 */}
        <div style={{ ...abs(140, 560), opacity: tw(f, t2 + 8, 12) }}>
          <div style={{ display: "flex", alignItems: "baseline", gap: 12 }}>
            <span style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 210, color: "#fff", letterSpacing: "-0.05em", lineHeight: 1, fontVariantNumeric: "tabular-nums" }}>{Math.round(207 * tw(f, t2 + 10, 36, easeOut))}</span>
            <span style={{ fontFamily: DISPLAY, fontWeight: 700, fontSize: 84, color: "#55595f", letterSpacing: "-0.04em" }}>/405</span>
          </div>
          <div style={{ marginTop: 16, fontFamily: SANS, fontSize: 30, fontWeight: 600, color: "#d7d9dd", lineHeight: 1.3, width: 760 }}>
            real, hacked contracts exploited by AI agents <b style={{ color: K.red }}>on their own.</b>
          </div>
          <Micro size={18} color="#8d9199" style={{ marginTop: 20 }}>Source · Anthropic, SCONE-bench, 2025</Micro>
        </div>
        <DotWall f={f} start={t2 + 12} show={tw(f, t2 + 4, 12)} />
      </AbsoluteFill>
    </AbsoluteFill>
  );
  return tear > 0 ? <Tear on={tear} bands={11} seed={7}>{content}</Tear> : content;
};

const tint = (m: number) => { const a = [255, 255, 255], b = [229, 56, 59], t = clamp01((m - 0.15) / 0.7); return `rgb(${a.map((v, i) => Math.round(v + (b[i] - v) * t)).join(",")})`; };
/** A person, very faint across the left of the frame; on "anymore" it morphs into a red robot. */
const Bust: React.FC<{ f: number; from: number; morphAt: number; dim: number }> = ({ f, from, morphAt, dim }) => {
  const m = tw(f, morphAt, 32, easeIO);
  const g = f >= morphAt && f < morphAt + 22 ? Math.sin(((f - morphAt) / 22) * Math.PI) * 0.7 : 0; // glitch while it turns
  const show = tw(f, from + 4, 24);
  const eyes = tw(f, morphAt + 26, 10);
  const scan = Math.sin((f - morphAt) * 0.08);
  const jitter = g > 0 ? rand(f, 5) * 26 * g : 0;
  const o = lerp(0.07, 0.26, m) * show * lerp(1, 0.3, dim);
  return (
    <div style={{ ...abs(-40, 40, 980, 1078), opacity: 1, transform: `translateX(${jitter}px)` }}>
      <svg viewBox="0 0 1000 1100" width={980} height={1078} style={{ overflow: "visible" }}>
        <defs>
          <linearGradient id="bustFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={tint(m)} stopOpacity={1} />
            <stop offset="100%" stopColor={tint(m)} stopOpacity={0.15} />
          </linearGradient>
          <filter id="bustGlow" x="-20%" y="-20%" width="140%" height="140%"><feGaussianBlur stdDeviation="14" /></filter>
        </defs>
        {m > 0.2 && <path d={bustPath(m)} fill="none" stroke={K.red} strokeWidth={10} opacity={0.5 * o * 3 * clamp01((m - 0.2) / 0.6)} filter="url(#bustGlow)" />}
        <path d={bustPath(m)} fill="url(#bustFill)" opacity={o} />
        <path d={bustPath(m)} fill="none" stroke={tint(m)} strokeWidth={2.5} opacity={Math.min(1, o * 2.2)} />
        {g > 0 && <path d={bustPath(m)} fill="none" stroke="#18e0ff" strokeWidth={3} opacity={0.5 * g} transform={`translate(${-14 * g} 0)`} />}
        {eyes > 0 && (
          <g opacity={eyes * show * lerp(1, 0.35, dim)}>
            {[400, 600].map((x) => <rect key={x} x={x - 44 + scan * 10} y={455} width={88} height={56} rx={16} fill={K.red} filter="url(#bustGlow)" />)}
            {[400, 600].map((x) => <rect key={`e${x}`} x={x - 40 + scan * 10} y={459} width={80} height={48} rx={14} fill="#ff6b6e" />)}
            {Array.from({ length: 5 }, (_, i) => <rect key={`m${i}`} x={418 + i * 36} y={600} width={20} height={34} rx={4} fill={K.red} opacity={0.7} />)}
          </g>
        )}
      </svg>
    </div>
  );
};

const DotWall: React.FC<{ f: number; start: number; show: number }> = ({ f, start, show }) => {
  const X = 1120, Y = 560, G = 24, D = 15;
  // 207 dots light up in a scattered order, spread over 50 frames
  return (
    <div style={{ ...abs(X, Y, COLS * G, ROWS * G), opacity: show }}>
      {Array.from({ length: COLS * ROWS }, (_, k) => {
        const order = (k * 7919) % (COLS * ROWS);
        const on = order < 207;
        const t = start + (order / 207) * 50;
        const p = on ? tw(f, t, 6) : 0;
        const x = (k % COLS) * G, y = Math.floor(k / COLS) * G;
        const ring = on ? clamp01((f - t) / 14) : 0;
        return (
          <React.Fragment key={k}>
            <div style={{ ...abs(x, y, D, D), borderRadius: 99, background: p > 0.5 ? K.red : "#26282d", transform: `scale(${1 + (p > 0 && p < 1 ? 0.5 * (1 - p) : 0)})` }} />
            {on && ring > 0 && ring < 1 && <div style={{ ...abs(x - 6, y - 6, D + 12, D + 12), borderRadius: 99, border: `2px solid ${K.red}`, opacity: 1 - ring, transform: `scale(${1 + ring * 1.2})` }} />}
          </React.Fragment>
        );
      })}
    </div>
  );
};
