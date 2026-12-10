import React from "react";
import { AbsoluteFill, interpolate, useCurrentFrame, Easing } from "remotion";
import { DISPLAY, MONO, K, W, H, clamp01 } from "./kit";

// The app's start-up splash (web/src/components/Splash.tsx + the .bz-once animation in web/src/index.css),
// rebuilt frame-accurately: the same SVG, the same keyframes (scrubbed by a negative animation-delay), the
// same timings and easings.
//   0.0 s  black; the mark builds itself (B rises, laser cuts the Z, glow pulse)
//   1.25 s the wordmark rises letter by letter, 1.75 s the tagline
//   2.5 s  a laser sweeps the screen along the mark's own diagonal cut
//   2.82 s the screen splits along that line and both halves slide apart onto what is underneath

export const LIME = "#c4f829";
const INK = "#0b0b0c";
const B_PATH = "M 46 36 L 132 36 L 152 56 L 152 85 L 137 100 L 152 115 L 152 144 L 132 164 L 46 164 Z";
const SLOPE = 0.8554, CUT_X_AT_MIDDLE = 97.27;
const bez = (a: number, b: number, c: number, d: number) => Easing.bezier(a, b, c, d);
const EASE_OUT = bez(0.22, 1, 0.36, 1);
const T = { cut: 2.5, split: 2.82, splitDur: 0.95, laser: 0.3 };

// the .bz-once keyframes from web/src/index.css, verbatim except for the class prefix
const CSS = `
.bzv .bz-b-reveal { transform-box: fill-box; transform-origin: bottom center; animation: bzvFormB 2.4s cubic-bezier(0.22, 1, 0.36, 1) 1 both paused; }
.bzv .bz-z-top { stroke-dasharray: 80; stroke-dashoffset: 80; animation: bzvCutTop 2.4s cubic-bezier(0.4, 0, 0.2, 1) 1 both paused; }
.bzv .bz-z-diag { stroke-dasharray: 185; stroke-dashoffset: 185; animation: bzvCutDiag 2.4s cubic-bezier(0.25, 0.9, 0.25, 1) 1 both paused; }
.bzv .bz-z-bot { stroke-dasharray: 82; stroke-dashoffset: 82; animation: bzvCutBot 2.4s cubic-bezier(0.4, 0, 0.2, 1) 1 both paused; }
.bzv .bz-group { transform-box: fill-box; transform-origin: center; animation: bzvPulse 2.4s ease-in-out 1 both paused; }
.bzv .bz-l-top { stroke-dasharray: 24 120; stroke-dashoffset: 24; opacity: 0; animation: bzvLTop 2.4s cubic-bezier(0.4, 0, 0.2, 1) 1 both paused; }
.bzv .bz-l-diag { stroke-dasharray: 52 220; stroke-dashoffset: 52; opacity: 0; animation: bzvLDiag 2.4s cubic-bezier(0.25, 0.9, 0.25, 1) 1 both paused; }
.bzv .bz-l-bot { stroke-dasharray: 24 120; stroke-dashoffset: 24; opacity: 0; animation: bzvLBot 2.4s cubic-bezier(0.4, 0, 0.2, 1) 1 both paused; }
.bzv * { animation-delay: var(--bzt) !important; }
@keyframes bzvFormB { 0%, 2% { transform: translateY(134px); } 28%, 100% { transform: translateY(0); } }
@keyframes bzvCutTop { 0%, 30% { stroke-dashoffset: 80; } 39%, 100% { stroke-dashoffset: 0; } }
@keyframes bzvCutDiag { 0%, 39% { stroke-dashoffset: 185; } 53%, 100% { stroke-dashoffset: 0; } }
@keyframes bzvCutBot { 0%, 53% { stroke-dashoffset: 82; } 62%, 100% { stroke-dashoffset: 0; } }
@keyframes bzvPulse {
  0% { opacity: 0; transform: scale(0.95); filter: drop-shadow(0 0 0 rgba(196, 248, 41, 0)); }
  8%, 62% { opacity: 1; transform: scale(1); filter: drop-shadow(0 0 2px rgba(196, 248, 41, 0.15)); }
  73% { opacity: 1; transform: scale(1.03); filter: drop-shadow(0 0 16px rgba(196, 248, 41, 0.55)); }
  86%, 100% { opacity: 1; transform: scale(1); filter: drop-shadow(0 0 6px rgba(196, 248, 41, 0.28)); }
}
@keyframes bzvLTop { 0%, 29.5% { stroke-dashoffset: 24; opacity: 0; } 31% { opacity: 1; } 39% { stroke-dashoffset: -74; opacity: 0.9; } 41%, 100% { stroke-dashoffset: -74; opacity: 0; } }
@keyframes bzvLDiag { 0%, 38.5% { stroke-dashoffset: 52; opacity: 0; } 40.5% { opacity: 1; } 53% { stroke-dashoffset: -175; opacity: 0.95; } 55.5%, 100% { stroke-dashoffset: -175; opacity: 0; } }
@keyframes bzvLBot { 0%, 52.5% { stroke-dashoffset: 24; opacity: 0; } 54% { opacity: 1; } 62% { stroke-dashoffset: -78; opacity: 0.9; } 64.5%, 100% { stroke-dashoffset: -78; opacity: 0; } }
`;

/** The animated mark exactly as the app draws it; `t` = seconds since it started (holds the finished mark after 2.4 s). */
export const AnimatedMark: React.FC<{ size: number; t: number; color?: string; id: string }> = ({ size, t, color = LIME, id }) => {
  const u = (n: string) => `${id}-${n}`;
  const ref = (n: string) => `url(#${u(n)})`;
  return (
    <svg className="bzv" viewBox="0 0 200 200" width={size} height={size} fill="none" style={{ overflow: "visible", ["--bzt" as string]: `${-Math.min(Math.max(t, 0), 2.399)}s` }}>
      <style>{CSS}</style>
      <defs>
        <clipPath id={u("b")}><rect className="bz-b-reveal" x="40" y="32" width="120" height="136" /></clipPath>
        <clipPath id={u("zt")}><path d="M 68 58 L 139.44 58 L 126.12 76 L 68 76 Z" /></clipPath>
        <clipPath id={u("zd")}>
          <path d="M 148.32 36 L 155.72 36 L 138.7 59 L 131.3 59 Z" />
          <path d="M 117.04 58 L 139.44 58 L 77.28 142 L 54.88 142 Z" />
          <path d="M 55.62 141 L 63.02 141 L 44.52 166 L 37.12 166 Z" />
        </clipPath>
        <clipPath id={u("zb")}><path d="M 68.2 124 L 130 124 L 130 142 L 54.88 142 Z" /></clipPath>
        <filter id={u("glow")} x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="2.4" result="blur" />
          <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
        </filter>
        <mask id={u("m")}>
          <rect width="200" height="200" fill="#ffffff" />
          <line className="bz-z-top" x1="68" y1="67" x2="142" y2="67" stroke="#000000" strokeWidth="22" clipPath={ref("zt")} />
          <line className="bz-z-diag" x1="154" y1="34" x2="36" y2="168" stroke="#000000" strokeWidth="34" clipPath={ref("zd")} />
          <line className="bz-z-bot" x1="54" y1="133" x2="132" y2="133" stroke="#000000" strokeWidth="22" clipPath={ref("zb")} />
        </mask>
      </defs>
      <g className="bz-group">
        <g clipPath={ref("b")}><path d={B_PATH} fill={color} mask={ref("m")} /></g>
        <g filter={ref("glow")}>
          <line className="bz-l-top" x1="68" y1="67" x2="136" y2="67" stroke="#ffffff" strokeWidth="2.6" strokeLinecap="round" />
          <line className="bz-l-diag" x1="151" y1="37" x2="40" y2="165" stroke="#ffffff" strokeWidth="3" strokeLinecap="round" />
          <line className="bz-l-bot" x1="58" y1="133" x2="130" y2="133" stroke="#ffffff" strokeWidth="2.6" strokeLinecap="round" />
        </g>
      </g>
    </svg>
  );
};

/** BREACHZERO, letter by letter (the app's <Word>): each letter rises from 110% with the app's ease. */
export const SplashWord: React.FC<{ t: number; size: number; color?: string; accent?: string; delay?: number }> = ({ t, size, color = "#ffffff", accent = LIME, delay = 1.25 }) => (
  <span style={{ display: "flex", overflow: "hidden", padding: "0.12em 0", fontFamily: DISPLAY, fontSize: size, lineHeight: 1, fontWeight: 700, letterSpacing: "0.16em", color }}>
    {"BREACHZERO".split("").map((ch, i) => {
      const p = EASE_OUT(clamp01((t - delay - i * 0.04) / 0.6));
      return <span key={i} style={{ display: "inline-block", transform: `translateY(${(1 - p) * 110}%)`, opacity: p, color: i >= 6 ? accent : undefined }}>{ch}</span>;
    })}
  </span>
);

/** The black stage: dot grid, lime glow, mark, wordmark, tagline (rendered once per half while splitting). */
const Stage: React.FC<{ t: number; size: number; cy: number; id: string; children?: React.ReactNode }> = ({ t, size, cy, id, children }) => {
  // glow: opacity [0, .5, 1, .65], scale [.6, .9, 1.08, 1] over 2.2 s at times [0, .55, .8, 1], ease-out
  const g = clamp01(t / 2.2);
  const go = interpolate(g, [0, 0.55, 0.8, 1], [0, 0.5, 1, 0.65]);
  const gs = interpolate(g, [0, 0.55, 0.8, 1], [0.6, 0.9, 1.08, 1]);
  const tag = EASE_OUT(clamp01((t - 1.75) / 0.5));
  return (
    <AbsoluteFill style={{ overflow: "hidden", background: INK }}>
      <AbsoluteFill style={{
        opacity: 0.5, backgroundImage: "radial-gradient(rgb(255 255 255 / 0.07) 1px, transparent 1px)", backgroundSize: "22px 22px",
        maskImage: `radial-gradient(ellipse 60% 55% at 50% ${(cy / H) * 100}%, #000 0%, transparent 100%)`,
        WebkitMaskImage: `radial-gradient(ellipse 60% 55% at 50% ${(cy / H) * 100}%, #000 0%, transparent 100%)`,
      }} />
      <div style={{ position: "absolute", left: W / 2, top: cy, width: size * 3.2, height: size * 3.2, borderRadius: "50%", transform: `translate(-50%, -50%) scale(${gs})`, opacity: go, background: `radial-gradient(circle, ${LIME}22 0%, transparent 62%)` }} />
      <div style={{ position: "absolute", left: W / 2, top: cy, transform: "translate(-50%, -50%)" }}>
        <AnimatedMark size={size} t={t} id={id} />
      </div>
      <div style={{ position: "absolute", left: 0, right: 0, top: cy + size * 0.42 + 22, display: "flex", flexDirection: "column", alignItems: "center", gap: 20 }}>
        <SplashWord t={t} size={58} />
        <p style={{ margin: 0, fontFamily: MONO, fontSize: 15, letterSpacing: "0.32em", color: "#8d9199", textTransform: "uppercase", opacity: tag, transform: `translateY(${(1 - tag) * 6}px)` }}>Autonomous smart-contract security</p>
      </div>
      {children}
    </AbsoluteFill>
  );
};

/** The full splash over whatever is underneath; `from` = start frame. */
export const Splash: React.FC<{ from?: number }> = ({ from = 0 }) => {
  const f = useCurrentFrame() - from;
  const t = f / 30;
  if (t > T.split + T.splitDur + 0.1) return null;
  const size = 240;
  const cy = H / 2 - 56;
  const s = size / 200;
  const x0 = W / 2 + (CUT_X_AT_MIDDLE - 100) * s;
  const top = x0 + SLOPE * cy;
  const bottom = x0 - SLOPE * (H - cy);
  const leftClip = `polygon(0px 0px, ${top}px 0px, ${bottom}px ${H}px, 0px ${H}px)`;
  const rightClip = `polygon(${top}px 0px, ${W}px 0px, ${W}px ${H}px, ${bottom}px ${H}px)`;
  const sp = bez(0.7, 0, 0.18, 1)(clamp01((t - T.split) / T.splitDur));
  const travelLeft = Math.max(top, bottom) + 120, travelRight = W - Math.min(top, bottom) + 120;
  const lineLen = Math.hypot(top - bottom, H);
  const laserDraw = bez(0.55, 0, 0.75, 0.3)(clamp01((t - T.cut) / T.laser));
  const laserOp = t < T.cut ? 0 : t < T.split ? clamp01((t - T.cut) / 0.05) : 1 - clamp01((t - T.split) / 0.35);
  const lit = clamp01((t - T.cut - 0.22) / 0.2);
  const edge = (
    <svg width={W} height={H} style={{ position: "absolute", inset: 0, opacity: lit }}>
      <line x1={top} y1={0} x2={bottom} y2={H} stroke={LIME} strokeWidth={22} opacity={0.18} style={{ filter: "blur(8px)" }} />
      <line x1={top} y1={0} x2={bottom} y2={H} stroke={LIME} strokeWidth={3} />
    </svg>
  );
  return (
    <AbsoluteFill>
      {t < T.split && <AbsoluteFill><Stage t={t} size={size} cy={cy} id="spl0">{edge}</Stage></AbsoluteFill>}
      {t >= T.split && (
        <>
          <AbsoluteFill style={{ clipPath: leftClip, transform: `translate(${-travelLeft * sp}px, ${H * 0.06 * sp}px)` }}><Stage t={t} size={size} cy={cy} id="spl1">{edge}</Stage></AbsoluteFill>
          <AbsoluteFill style={{ clipPath: rightClip, transform: `translate(${travelRight * sp}px, ${-H * 0.06 * sp}px)` }}><Stage t={t} size={size} cy={cy} id="spl2">{edge}</Stage></AbsoluteFill>
        </>
      )}
      <svg width={W} height={H} style={{ position: "absolute", inset: 0, opacity: laserOp }}>
        <defs><filter id="bzv-laser" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="6" /></filter></defs>
        <line x1={top} y1={0} x2={bottom} y2={H} stroke={LIME} strokeWidth={14} strokeLinecap="round" filter="url(#bzv-laser)" opacity={0.85} strokeDasharray={lineLen} strokeDashoffset={lineLen * (1 - laserDraw)} />
        <line x1={top} y1={0} x2={bottom} y2={H} stroke="#ffffff" strokeWidth={2.4} strokeLinecap="round" strokeDasharray={lineLen} strokeDashoffset={lineLen * (1 - laserDraw)} />
      </svg>
    </AbsoluteFill>
  );
};

/**
 * The same cut as a transition between two scenes: a laser draws the diagonal at `at`, then the outgoing
 * picture (children) splits along it and slides apart, uncovering the scene underneath.
 */
export const LaserSplit: React.FC<{ at: number; children: React.ReactNode; tilt?: number }> = ({ at, children, tilt = 0 }) => {
  const f = useCurrentFrame();
  const t = (f - at) / 30;
  const cut = 0.28;
  if (t > cut + T.splitDur + 0.05) return null;
  const x0 = W / 2 + tilt;
  const top = x0 + SLOPE * (H / 2), bottom = x0 - SLOPE * (H / 2);
  const lineLen = Math.hypot(top - bottom, H);
  const draw = bez(0.55, 0, 0.75, 0.3)(clamp01(t / cut));
  const sp = bez(0.7, 0, 0.18, 1)(clamp01((t - cut) / T.splitDur));
  const travelLeft = Math.max(top, bottom) + 160, travelRight = W - Math.min(top, bottom) + 160;
  const laserOp = t < 0 ? 0 : t < cut ? 1 : 1 - clamp01((t - cut) / 0.3);
  const leftClip = `polygon(0px 0px, ${top}px 0px, ${bottom}px ${H}px, 0px ${H}px)`;
  const rightClip = `polygon(${top}px 0px, ${W}px 0px, ${W}px ${H}px, ${bottom}px ${H}px)`;
  return (
    <AbsoluteFill style={{ pointerEvents: "none" }}>
      {t < cut ? <AbsoluteFill>{children}</AbsoluteFill> : (
        <>
          <AbsoluteFill style={{ clipPath: leftClip, transform: `translate(${-travelLeft * sp}px, ${H * 0.06 * sp}px)` }}>{children}</AbsoluteFill>
          <AbsoluteFill style={{ clipPath: rightClip, transform: `translate(${travelRight * sp}px, ${-H * 0.06 * sp}px)` }}>{children}</AbsoluteFill>
          <svg width={W} height={H} style={{ position: "absolute", inset: 0, opacity: 1 - sp }}>
            <line x1={top - travelLeft * sp} y1={H * 0.06 * sp} x2={bottom - travelLeft * sp} y2={H + H * 0.06 * sp} stroke={LIME} strokeWidth={3} />
            <line x1={top + travelRight * sp} y1={-H * 0.06 * sp} x2={bottom + travelRight * sp} y2={H - H * 0.06 * sp} stroke={LIME} strokeWidth={3} />
          </svg>
        </>
      )}
      <svg width={W} height={H} style={{ position: "absolute", inset: 0, opacity: laserOp }}>
        <defs><filter id="bzv-laser2" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="6" /></filter></defs>
        <line x1={top} y1={0} x2={bottom} y2={H} stroke={LIME} strokeWidth={14} strokeLinecap="round" filter="url(#bzv-laser2)" opacity={0.85} strokeDasharray={lineLen} strokeDashoffset={lineLen * (1 - draw)} />
        <line x1={top} y1={0} x2={bottom} y2={H} stroke="#ffffff" strokeWidth={2.4} strokeLinecap="round" strokeDasharray={lineLen} strokeDashoffset={lineLen * (1 - draw)} />
      </svg>
    </AbsoluteFill>
  );
};
export { K };
