// Motion helpers for the short: slams, punches, glitches and the shared text styles.
import React from "react";
import { AbsoluteFill, Easing, interpolate, spring, useCurrentFrame } from "remotion";
import { C, DISPLAY, MONO, SANS, MARK_PATH } from "./theme";

export const W = 1080;
export const H = 1920;
/** Usable text width (80 px margins). */
export const CW = 920;

const clamp = { extrapolateLeft: "clamp", extrapolateRight: "clamp" } as const;
export const ease = (f: number, a: number, b: number, from = 0, to = 1, e = Easing.out(Easing.cubic)) =>
  interpolate(f, [a, b], [from, to], { ...clamp, easing: e });

/** Deterministic noise in [-1, 1] for a frame and a channel. */
export const rand = (f: number, k = 0) => {
  const x = Math.sin(f * 127.1 + k * 311.7) * 43758.5453;
  return (x - Math.floor(x)) * 2 - 1;
};

/** Font size that keeps `text` on one line within `maxW` (Bricolage caps run about 0.64 em per character). */
export const fit = (text: string, maxW: number, max: number, k = 0.64) => Math.min(max, maxW / (text.length * k));

export const BIG: React.CSSProperties = { fontFamily: DISPLAY, fontWeight: 800, letterSpacing: "-0.035em", lineHeight: 1.0, textTransform: "uppercase", whiteSpace: "nowrap" };
export const BODY: React.CSSProperties = { fontFamily: SANS, fontWeight: 600, lineHeight: 1.2, color: C.ink2, textAlign: "center" };
export const MONO_S: React.CSSProperties = { fontFamily: MONO, fontWeight: 600, letterSpacing: "0.04em" };

/** Slam in: starts huge and blurred, snaps to size with a little overshoot. */
export const slam = (f: number, at: number, { from = 1.9, blur = 18, x = 0, y = 0, rot = 0 } = {}): React.CSSProperties => {
  const t = f - at;
  if (t < 0) return { opacity: 0 };
  const p = spring({ frame: t, fps: 30, config: { damping: 11, stiffness: 340, mass: 0.5 } });
  const b = Math.max(0, blur * (1 - t / 4));
  return {
    opacity: Math.min(1, 0.35 + t / 2),
    transform: `translate(${x * (1 - p)}px, ${y * (1 - p)}px) scale(${from + (1 - from) * p}) rotate(${rot * (1 - p)}deg)`,
    filter: b > 0.3 ? `blur(${b}px)` : undefined,
  };
};

/** Pop from nothing (chips, icons). */
export const pop = (f: number, at: number, { damping = 10, stiffness = 260 } = {}): React.CSSProperties => {
  const t = f - at;
  if (t < 0) return { opacity: 0, transform: "scale(0)" };
  const p = spring({ frame: t, fps: 30, config: { damping, stiffness, mass: 0.5 } });
  return { opacity: Math.min(1, t / 2), transform: `scale(${p})` };
};

/** Fast rise from below. */
export const rise = (f: number, at: number, dist = 70, len = 7): React.CSSProperties => {
  const t = ease(f, at, at + len, 0, 1, Easing.out(Easing.exp));
  return { opacity: f < at ? 0 : Math.min(1, t * 1.6), transform: `translateY(${(1 - t) * dist}px)` };
};

/** Whip in from the side with blur. */
export const whip = (f: number, at: number, dir = 1, len = 6): React.CSSProperties => {
  const t = ease(f, at, at + len, 0, 1, Easing.out(Easing.exp));
  const b = (1 - t) * 24;
  return { opacity: f < at ? 0 : 1, transform: `translateX(${(1 - t) * 520 * dir}px) skewX(${(1 - t) * -12 * dir}deg)`, filter: b > 0.3 ? `blur(${b}px)` : undefined };
};

/** Scale kick that decays after each time in `hits` (frames). */
export const punch = (f: number, hits: number[], amount = 0.12, decay = 3) => {
  let s = 1;
  for (const h of hits) if (f >= h) s = 1 + amount * Math.exp(-(f - h) / decay);
  return s;
};

/** Text with red/cyan channel split; `on` (0..1) sets how far the channels tear apart. */
export const GlitchText: React.FC<{ text: string; on: number; style?: React.CSSProperties; color?: string }> = ({ text, on, style, color = C.ink }) => {
  const f = useCurrentFrame();
  const dx = on * 16 * rand(f, 1);
  const dy = on * 5 * rand(f, 2);
  const layer = (c: string, x: number, y: number): React.CSSProperties => ({ position: "absolute", inset: 0, color: c, transform: `translate(${x}px, ${y}px)`, mixBlendMode: "screen" });
  return (
    <div style={{ position: "relative", display: "inline-block", ...style }}>
      {on > 0.02 && <div style={layer("#ff2340", dx, dy)}>{text}</div>}
      {on > 0.02 && <div style={layer("#18e0ff", -dx, -dy)}>{text}</div>}
      <div style={{ position: "relative", color, opacity: on > 0.02 ? 0.92 : 1 }}>{text}</div>
    </div>
  );
};

/** Renders children in horizontal bands that jump sideways: the frame tears. */
export const Tear: React.FC<{ on: number; children: React.ReactNode; bands?: number }> = ({ on, children, bands = 7 }) => {
  const f = useCurrentFrame();
  if (on <= 0.01) return <AbsoluteFill>{children}</AbsoluteFill>;
  return (
    <AbsoluteFill>
      {Array.from({ length: bands }, (_, i) => {
        const top = (i / bands) * 100, bottom = ((i + 1) / bands) * 100;
        const dx = Math.abs(rand(f, i + 10)) > 0.45 ? rand(f, i + 30) * 70 * on : 0;
        return (
          <AbsoluteFill key={i} style={{ clipPath: `inset(${top}% 0 ${100 - bottom}% 0)`, transform: `translateX(${dx}px)` }}>
            {children}
          </AbsoluteFill>
        );
      })}
    </AbsoluteFill>
  );
};

/** The BreachZero mark alone (lime). */
export const Mark: React.FC<{ size: number; color?: string; glow?: number }> = ({ size, color = C.lime, glow = 0.5 }) => (
  <svg viewBox="34 28 128 144" width={size * (128 / 144)} height={size} style={{ overflow: "visible", filter: `drop-shadow(0 0 ${20 + 40 * glow}px ${color}${glow > 0.6 ? "aa" : "55"})` }}>
    <path d={MARK_PATH} fill={color} />
  </svg>
);

export const Center: React.FC<{ children: React.ReactNode; style?: React.CSSProperties; gap?: number }> = ({ children, style, gap = 0 }) => (
  <AbsoluteFill style={{ alignItems: "center", justifyContent: "center", flexDirection: "column", gap, paddingBottom: 140, ...style }}>{children}</AbsoluteFill>
);

/** Big step header: outlined number + title. */
export const StepHeader: React.FC<{ n: number; title: string; at?: number; color?: string; top?: number }> = ({ n, title, at = 0, color = C.lime, top = 270 }) => {
  const f = useCurrentFrame();
  const size = fit(title, 640, 128, 0.66);
  return (
    <div style={{ position: "absolute", top, left: 0, right: 0, display: "flex", alignItems: "center", justifyContent: "center", gap: 26 }}>
      <div style={{ ...BIG, fontSize: 150, color: "transparent", WebkitTextStroke: `4px ${color}`, ...slam(f, at, { from: 2.4, x: -200 }) }}>{String(n).padStart(2, "0")}</div>
      <div style={{ ...BIG, fontSize: size, color: C.ink, ...slam(f, at + 2, { from: 1.6, x: 220 }) }}>{title}</div>
    </div>
  );
};

export const Caption: React.FC<{ text: string; at: number; top: number; size?: number; color?: string; out?: number }> = ({ text, at, top, size = 50, color = C.ink2, out }) => {
  const f = useCurrentFrame();
  const o = out !== undefined ? ease(f, out, out + 5, 1, 0) : 1;
  return (
    <div style={{ position: "absolute", top, left: 90, right: 90, ...BODY, fontSize: size, color, ...rise(f, at, 50), opacity: (f < at ? 0 : ease(f, at, at + 5)) * o }}>{text}</div>
  );
};

export const Pill: React.FC<{ children: React.ReactNode; color?: string; solid?: boolean; size?: number; style?: React.CSSProperties }> = ({ children, color = C.lime, solid, size = 30, style }) => (
  <div
    style={{
      display: "inline-flex", alignItems: "center", gap: 12, padding: `${size * 0.42}px ${size * 0.8}px`, borderRadius: 999, whiteSpace: "nowrap",
      ...MONO_S, fontSize: size, color: solid ? C.bg : color, background: solid ? color : `${color}1c`, border: `3px solid ${solid ? color : color + "77"}`, ...style,
    }}
  >
    {children}
  </div>
);
