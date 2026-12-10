import React from "react";
import { AbsoluteFill, Easing, interpolate, OffthreadVideo, Sequence, staticFile, useCurrentFrame } from "remotion";
import "../lib"; // loads the app's fonts (Bricolage Grotesque, Inter, JetBrains Mono)
import { wordsOf } from "./time";

// Editorial kit in the BreachZero app's own palette: grey paper, white tiles with hairlines, ink type,
// one loud lime, red only for an attack. Mono labels with a small lime square, words that rise as they are
// spoken, hairlines that draw themselves, app recordings in a hairline window with a camera inside it.
export const K = {
  paper: "#eceef0",
  surface: "#ffffff",
  sunken: "#f4f5f6",
  line: "#e2e4e8",
  lineStrong: "#c8ccd3",
  ink: "#0b0b0c",
  ink2: "#2e3136",
  muted: "#696e76",
  faint: "#a3a8b0",
  lime: "#c4f829",
  limeSoft: "#f0fdc4",
  red: "#e5383b",
  redSoft: "#fdebeb",
  green: "#15803d",
  greenSoft: "#e7f6eb",
  dark: "#0b0b0c",
  darkLine: "#222326",
  darkMuted: "#8d9199",
};
export const DISPLAY = "'Bricolage', 'Inter', sans-serif";
export const SANS = "'Inter', sans-serif";
export const MONO = "'JetBrains', ui-monospace, monospace";
export const W = 1920, H = 1080;

export const expo = Easing.bezier(0.16, 1, 0.3, 1);
export const easeOut = Easing.bezier(0.22, 1, 0.36, 1); // the app's EASE_OUT
export const easeIO = Easing.bezier(0.65, 0, 0.35, 1);
export const easeIn = Easing.bezier(0.55, 0, 0.9, 0.3);
export const clamp01 = (v: number) => Math.max(0, Math.min(1, v));
export const lerp = (a: number, b: number, t: number) => a + (b - a) * t;
/** Eased 0..1 between frame `a` and `a + d`. */
export const tw = (f: number, a: number, d: number, e: (x: number) => number = expo) =>
  d <= 0 ? (f >= a ? 1 : 0) : interpolate(f, [a, a + d], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp", easing: e });
export const keys = (f: number, frames: number[], values: number[], e: (x: number) => number = easeIO) =>
  interpolate(f, frames, values, { extrapolateLeft: "clamp", extrapolateRight: "clamp", easing: e });
export const abs = (x: number, y: number, w?: number, h?: number): React.CSSProperties => ({ position: "absolute", left: x, top: y, width: w, height: h });

/** One word rising out of a mask; `mark` sweeps a lime highlighter in behind it (the accent). */
export const MaskWord: React.FC<{ children: React.ReactNode; at: number; out?: number; color?: string; mark?: string; dur?: number; style?: React.CSSProperties }> = ({ children, at, out, color, mark, dur = 13, style }) => {
  const f = useCurrentFrame();
  const p = tw(f, at, dur);
  const q = out === undefined ? 0 : tw(f, out, 12, easeIn);
  const m = mark ? tw(f, at + 4, 10, easeOut) : 0;
  if (f < at - 1) return <span style={{ display: "inline-block", visibility: "hidden", ...style }}>{children}</span>;
  const y = (1 - p) * 112 - q * 112;
  return (
    <span style={{ display: "inline-block", position: "relative", overflow: "hidden", verticalAlign: "top", padding: "0.04em 0.06em 0.14em", margin: "-0.04em -0.06em -0.14em", ...style }}>
      {mark && <span style={{ position: "absolute", left: "0.02em", right: "0.02em", top: "0.16em", bottom: "0.12em", background: mark, transformOrigin: "left center", transform: `scaleX(${m * (1 - q)})` }} />}
      <span style={{ position: "relative", display: "inline-block", transform: `translateY(${y}%)`, color, filter: p < 0.6 ? `blur(${(0.6 - p) * 6}px)` : undefined }}>{children}</span>
    </span>
  );
};

type TextProps = { size: number; color?: string; accent?: string[]; accentColor?: string; markColor?: string; out?: number; weight?: number; tracking?: number; style?: React.CSSProperties; wrap?: boolean };

/** A phrase from a voice line, each word revealed on the frame it is spoken. Accent words get a lime marker. */
export const Spoken: React.FC<TextProps & { line: string; phrase: string; lead?: number }> = ({ line, phrase, size, color = K.ink, accent = [], accentColor, markColor = K.lime, out, lead = 3, weight = 760, tracking = -0.045, style, wrap }) => {
  const ws = wordsOf(line, phrase);
  return (
    <div style={{ fontFamily: DISPLAY, fontSize: size, fontWeight: weight, letterSpacing: `${tracking}em`, lineHeight: 1.02, color, whiteSpace: wrap ? "normal" : "nowrap", ...style }}>
      {ws.map((w, i) => {
        const bare = w.w.replace(/[.,:;?!…]+$/, "").replace(/\.\.\.$/, "");
        const hit = accent.includes(bare);
        return (
          <React.Fragment key={i}>
            <MaskWord at={w.f - lead} out={out === undefined ? undefined : out + i * 1.2} color={hit ? accentColor : undefined} mark={hit && (!accentColor || markColor !== K.lime) ? markColor : undefined}>{w.w.replace(/\.\.\.$/, "")}</MaskWord>
            {i < ws.length - 1 ? " " : null}
          </React.Fragment>
        );
      })}
    </div>
  );
};

/** Words revealed with a fixed stagger (text that is not spoken). */
export const Reveal: React.FC<TextProps & { text: string; at: number; stagger?: number }> = ({ text, at, size, color = K.ink, stagger = 3, out, weight = 760, tracking = -0.045, accent = [], accentColor, markColor = K.lime, style, wrap }) => (
  <div style={{ fontFamily: DISPLAY, fontSize: size, fontWeight: weight, letterSpacing: `${tracking}em`, lineHeight: 1.02, color, whiteSpace: wrap ? "normal" : "nowrap", ...style }}>
    {text.split(" ").map((w, i, arr) => {
      const hit = accent.includes(w.replace(/[.,:;?!]+$/, ""));
      return (
        <React.Fragment key={i}>
          <MaskWord at={at + i * stagger} out={out === undefined ? undefined : out + i * 1.2} color={hit ? accentColor : undefined} mark={hit && !accentColor ? markColor : undefined}>{w}</MaskWord>
          {i < arr.length - 1 ? " " : null}
        </React.Fragment>
      );
    })}
  </div>
);

/** Mono, uppercase label with a small leading lime square; the text types itself in. */
export const Tag: React.FC<{ children: React.ReactNode; at?: number; out?: number; color?: string; dot?: string; size?: number; style?: React.CSSProperties }> = ({ children, at = 0, out, color = K.muted, dot = K.lime, size = 18, style }) => {
  const f = useCurrentFrame();
  const p = tw(f, at, 10);
  const q = out === undefined ? 0 : tw(f, out, 8);
  const text = String(children);
  const n = Math.round(text.length * clamp01((f - at) / 12));
  return (
    <div style={{ display: "flex", alignItems: "center", gap: size * 0.7, fontFamily: MONO, fontSize: size, fontWeight: 600, letterSpacing: "0.16em", textTransform: "uppercase", color, opacity: p * (1 - q), whiteSpace: "nowrap", ...style }}>
      <span style={{ width: size * 0.5, height: size * 0.5, background: dot, flex: "none", transform: `scale(${p})`, outline: dot === K.lime ? `1px solid ${K.ink}22` : undefined }} />
      <span>{text.slice(0, n)}<span style={{ opacity: 0 }}>{text.slice(n)}</span></span>
    </div>
  );
};

/** An SVG path that draws itself between `at` and `at + dur`. */
export const Draw: React.FC<{ d: string; at: number; dur: number; stroke?: string; width?: number; opacity?: number; out?: number; cap?: "round" | "butt"; fill?: string; dash?: string }> = ({ d, at, dur, stroke = K.ink, width = 1.5, opacity = 1, out, cap = "round", fill = "none", dash }) => {
  const f = useCurrentFrame();
  const p = tw(f, at, dur, easeIO);
  const q = out === undefined ? 0 : tw(f, out, 10);
  if (p <= 0) return null;
  if (dash) return <path d={d} fill={fill} stroke={stroke} strokeWidth={width} strokeDasharray={dash} strokeLinecap={cap} opacity={opacity * (1 - q) * p} />;
  return <path d={d} fill={fill} stroke={stroke} strokeWidth={width} strokeLinecap={cap} pathLength={1} strokeDasharray="1 1" strokeDashoffset={1 - p} opacity={opacity * (1 - q)} />;
};

/** Registration-style corner marks inside the frame. */
export const Corners: React.FC<{ color: string; inset?: number; len?: number; opacity?: number }> = ({ color, inset = 44, len = 22, opacity = 0.55 }) => (
  <svg width={W} height={H} style={{ position: "absolute", inset: 0, pointerEvents: "none", opacity }}>
    {[[inset, inset, 1, 1], [W - inset, inset, -1, 1], [inset, H - inset, 1, -1], [W - inset, H - inset, -1, -1]].map(([x, y, sx, sy], i) => (
      <path key={i} d={`M ${x} ${y + sy * len} L ${x} ${y} L ${x + sx * len} ${y}`} stroke={color} strokeWidth={1.5} fill="none" />
    ))}
  </svg>
);

/** The app's dot grid (from the splash), for the dark beats. */
export const DotGrid: React.FC<{ opacity?: number; cy?: number }> = ({ opacity = 0.5, cy = 50 }) => (
  <AbsoluteFill style={{
    opacity,
    backgroundImage: "radial-gradient(rgb(255 255 255 / 0.07) 1px, transparent 1px)", backgroundSize: "22px 22px",
    maskImage: `radial-gradient(ellipse 60% 55% at 50% ${cy}%, #000 0%, transparent 100%)`,
    WebkitMaskImage: `radial-gradient(ellipse 60% 55% at 50% ${cy}%, #000 0%, transparent 100%)`,
  }} />
);

/** Paper with hairline rules every 120 px, very faint (the editorial grid). */
export const PaperGrid: React.FC<{ opacity?: number }> = ({ opacity = 1 }) => (
  <AbsoluteFill style={{ opacity, backgroundImage: `linear-gradient(90deg, ${K.line}88 1px, transparent 1px)`, backgroundSize: "120px 100%", backgroundPosition: "96px 0" }} />
);

export type Cam = { f: number; x: number; y: number; z: number };
/** Camera value at frame f from keyframes (focus x,y in source px, zoom z), eased between keys. */
const camAt = (f: number, cams: Cam[]) => {
  if (f <= cams[0].f) return cams[0];
  for (let i = 0; i < cams.length - 1; i++) {
    const a = cams[i], b = cams[i + 1];
    if (f <= b.f) {
      const t = easeIO(clamp01((f - a.f) / Math.max(1, b.f - a.f)));
      return { f, x: lerp(a.x, b.x, t), y: lerp(a.y, b.y, t), z: lerp(a.z, b.z, t) };
    }
  }
  return cams[cams.length - 1];
};

/**
 * A recording of the real app in a hairline browser window. `clips` play one after another (global frames):
 * each shows `src` from `srcAt` seconds at `rate`. The camera frames a point of the 2400 × 1350 recording.
 */
export const AppWindow: React.FC<{
  x: number; y: number; w: number; h: number;
  clips: { from: number; to: number; src: string; srcAt: number; rate?: number }[];
  cams: Cam[]; url?: string; dark?: boolean; style?: React.CSSProperties;
}> = ({ x, y, w, h, clips, cams, url = "127.0.0.1:8787", dark, style }) => {
  const f = useCurrentFrame();
  const SW = 2400, SH = 1350;
  const bar = 44;
  const vh = h - bar;
  const c = camAt(f, cams);
  // fit the recording to the viewport at zoom 1, then zoom around the focus point
  const base = Math.max(w / SW, vh / SH);
  const s = base * c.z;
  const tx = clamp(w / 2 - c.x * s, w - SW * s, 0);
  const ty = clamp(vh / 2 - c.y * s, vh - SH * s, 0);
  return (
    <div style={{ ...abs(x, y, w, h), borderRadius: 18, overflow: "hidden", background: K.surface, border: `1.5px solid ${dark ? "#2a2c31" : K.lineStrong}`, boxShadow: dark ? "0 40px 120px -40px #000" : "none", ...style }}>
      <div style={{ height: bar, display: "flex", alignItems: "center", gap: 9, padding: "0 18px", borderBottom: `1.5px solid ${K.line}`, background: K.surface }}>
        {[0, 1, 2].map((i) => <span key={i} style={{ width: 12, height: 12, borderRadius: 99, border: `1.5px solid ${K.lineStrong}` }} />)}
        <span style={{ marginLeft: 18, fontFamily: MONO, fontSize: 15, color: K.muted, padding: "5px 14px", borderRadius: 8, background: K.sunken }}>{url}</span>
      </div>
      <div style={{ position: "relative", width: w, height: vh, overflow: "hidden", background: K.paper }}>
        <div style={{ position: "absolute", left: 0, top: 0, width: SW, height: SH, transformOrigin: "0 0", transform: `translate(${tx}px, ${ty}px) scale(${s})` }}>
          {clips.map((k, i) => (
            <Sequence key={i} from={k.from} durationInFrames={Math.max(1, k.to - k.from)} layout="none">
              <OffthreadVideo src={staticFile(k.src)} startFrom={Math.round(k.srcAt * 30)} playbackRate={k.rate ?? 1} muted style={{ position: "absolute", left: 0, top: 0, width: SW, height: SH }} />
            </Sequence>
          ))}
        </div>
      </div>
    </div>
  );
};
const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));

/** Mounts children in a <Sequence>-like local clock: frame 0 = `from`. Used to restart video clips. */
export const fmt = (n: number) => Math.round(n).toLocaleString("en-US");
