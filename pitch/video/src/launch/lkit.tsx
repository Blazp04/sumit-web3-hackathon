import React from "react";
import { AbsoluteFill, useCurrentFrame } from "remotion";
import { K, DISPLAY, MONO, MaskWord, tw, easeIn, clamp01, W, H } from "../pitch/kit";
import { wordsOf } from "./time";

// Launch-film additions to the pitch film's editorial kit (../pitch/kit): spoken text bound to the launch
// voice, an icon set, the mark, camera shake, frame flashes, glitch and tear, and packets for the lanes.
export * from "../pitch/kit";

type SaidProps = {
  line: string; phrase: string; size: number; color?: string; accent?: string[]; accentColor?: string; markColor?: string;
  out?: number; lead?: number; weight?: number; tracking?: number; style?: React.CSSProperties; wrap?: boolean; strike?: string[]; strikeAt?: number; outStagger?: number;
};
/** A phrase from a launch voice line, each word rising on the frame it is spoken. Accent words get a marker
 * (markColor, "" for none) and/or a text colour (accentColor). */
export const Said: React.FC<SaidProps> = ({ line, phrase, size, color = K.ink, accent = [], accentColor, markColor = K.lime, out, lead = 3, weight = 760, tracking = -0.045, style, wrap, outStagger = 0.3 }) => {
  const ws = wordsOf(line, phrase);
  return (
    <div style={{ fontFamily: DISPLAY, fontSize: size, fontWeight: weight, letterSpacing: `${tracking}em`, lineHeight: 1.04, color, whiteSpace: wrap ? "normal" : "nowrap", ...style }}>
      {ws.map((w, i) => {
        const bare = w.w.replace(/[.,:;?!…]+$/, "");
        const hit = accent.includes(bare);
        return (
          <React.Fragment key={i}>
            <MaskWord at={w.f - lead} out={out === undefined ? undefined : out + i * outStagger} color={hit ? accentColor : undefined} mark={hit && markColor ? markColor : undefined}>{w.w.replace(/\.\.\.$/, "")}</MaskWord>
            {i < ws.length - 1 ? " " : null}
          </React.Fragment>
        );
      })}
    </div>
  );
};

/** Deterministic noise in -1..1 for frame f and channel k. */
export const rand = (f: number, k = 0) => {
  const x = Math.sin(f * 12.9898 + k * 78.233) * 43758.5453;
  return (x - Math.floor(x)) * 2 - 1;
};
/** Seeded 0..1 random for static layouts. */
export const seeded = (k: number) => (rand(k * 3.17, 9) + 1) / 2;

/** Camera shake: a decaying jitter after each hit {f, amp}. Returns a CSS transform. */
export const shake = (f: number, hits: { f: number; amp: number; dur?: number }[]) => {
  let x = 0, y = 0, r = 0;
  for (const h of hits) {
    const d = f - h.f;
    const dur = h.dur ?? 14;
    if (d < 0 || d > dur) continue;
    const k = h.amp * Math.pow(1 - d / dur, 2);
    x += rand(f, 1) * k; y += rand(f, 2) * k * 0.7; r += rand(f, 3) * k * 0.02;
  }
  return `translate(${x}px, ${y}px) rotate(${r}deg)`;
};
/** Scale kick that decays after each hit frame. */
export const punch = (f: number, hits: number[], amount = 0.04, decay = 4) => {
  let s = 1;
  for (const h of hits) if (f >= h) s = 1 + amount * Math.exp(-(f - h) / decay);
  return s;
};

/** A full-frame flash at frame `at` (two frames solid, then fades). */
export const Flash: React.FC<{ at: number; color?: string; dur?: number; peak?: number }> = ({ at, color = "#fff", dur = 9, peak = 0.9 }) => {
  const f = useCurrentFrame();
  const d = f - at;
  if (d < 0 || d > dur) return null;
  const o = d < 2 ? peak : peak * (1 - (d - 2) / (dur - 2));
  return <AbsoluteFill style={{ background: color, opacity: o, pointerEvents: "none" }} />;
};

/** Renders children in horizontal bands that jump sideways: the frame tears. */
export const Tear: React.FC<{ on: number; children: React.ReactNode; bands?: number; seed?: number }> = ({ on, children, bands = 9, seed = 0 }) => {
  const f = useCurrentFrame();
  if (on <= 0.01) return <AbsoluteFill>{children}</AbsoluteFill>;
  return (
    <AbsoluteFill>
      {Array.from({ length: bands }, (_, i) => {
        const top = (i / bands) * 100, bottom = ((i + 1) / bands) * 100;
        const dx = Math.abs(rand(f + seed, i + 10)) > 0.4 ? rand(f + seed, i + 30) * 90 * on : 0;
        return (
          <AbsoluteFill key={i} style={{ clipPath: `inset(${top}% 0 ${100 - bottom}% 0)`, transform: `translateX(${dx}px)` }}>
            {children}
          </AbsoluteFill>
        );
      })}
    </AbsoluteFill>
  );
};

/** Text with a red/cyan channel split; `on` (0..1) sets how far the channels tear apart. */
export const Glitch: React.FC<{ children: React.ReactNode; on: number; style?: React.CSSProperties }> = ({ children, on, style }) => {
  const f = useCurrentFrame();
  const dx = on * 14 * rand(f, 1), dy = on * 4 * rand(f, 2);
  const layer = (c: string, x: number, y: number): React.CSSProperties => ({ position: "absolute", inset: 0, color: c, transform: `translate(${x}px, ${y}px)`, mixBlendMode: "screen", opacity: 0.85 });
  return (
    <div style={{ position: "relative", display: "inline-block", ...style }}>
      {on > 0.02 && <div style={layer("#ff2340", dx, dy)}>{children}</div>}
      {on > 0.02 && <div style={layer("#18e0ff", -dx, -dy)}>{children}</div>}
      <div style={{ position: "relative" }}>{children}</div>
    </div>
  );
};

export const MARK_PATH =
  "M 46 36 L 132 36 L 141.38 45.38 L 132.04 58 L 68 58 L 68 76 L 103.72 76 L 46 154 Z " +
  "M 145.63 49.63 L 152 56 L 152 85 L 137 100 L 152 115 L 152 144 L 132 164 L 46 164 L 62.28 142 L 130 142 L 130 124 L 90.6 124 Z";
/** The static BreachZero mark (the app's logo glyph). `size` is its height. */
export const Mark: React.FC<{ size: number; color?: string; glow?: number; style?: React.CSSProperties }> = ({ size, color = K.lime, glow = 0, style }) => (
  <svg viewBox="34 28 128 144" width={size * (128 / 144)} height={size} style={{ overflow: "visible", filter: glow > 0 ? `drop-shadow(0 0 ${size * 0.12 * glow}px ${color}88)` : undefined, ...style }}>
    <path d={MARK_PATH} fill={color} />
  </svg>
);

type IconName = "users" | "cloud" | "server" | "tx" | "code" | "shield" | "wrench" | "check" | "bot" | "lock" | "file" | "bolt" | "bug" | "x" | "cube" | "alert" | "eye" | "user" | "loop" | "flame";
/** Stroke icons on a 24 px grid (Lucide-like, drawn for this film). */
export const Icon: React.FC<{ name: IconName; size?: number; color?: string; stroke?: number; style?: React.CSSProperties }> = ({ name, size = 32, color = "currentColor", stroke = 2, style }) => {
  const p: Record<IconName, React.ReactNode> = {
    users: <><circle cx="9" cy="8" r="3.5" /><path d="M2.5 20c0-3.6 2.9-6 6.5-6s6.5 2.4 6.5 6" /><path d="M16 4.6a3.5 3.5 0 0 1 0 6.8M18 14.3c2.2.7 3.5 2.8 3.5 5.7" /></>,
    user: <><circle cx="12" cy="8" r="4" /><path d="M4 21c0-4.4 3.6-7 8-7s8 2.6 8 7" /></>,
    cloud: <path d="M7 18.5h10.5a4.5 4.5 0 0 0 .6-8.96A6 6 0 0 0 6.6 9.1 4.75 4.75 0 0 0 7 18.5z" />,
    server: <><rect x="3" y="4" width="18" height="7" rx="2" /><rect x="3" y="13" width="18" height="7" rx="2" /><path d="M7 7.5h.01M7 16.5h.01" /></>,
    tx: <><path d="M4 8h14l-3.5-3.5" /><path d="M20 16H6l3.5 3.5" /></>,
    code: <><path d="M14 3H6.5A2.5 2.5 0 0 0 4 5.5v13A2.5 2.5 0 0 0 6.5 21h11a2.5 2.5 0 0 0 2.5-2.5V9z" /><path d="M14 3v6h6" /><path d="M10 13l-2 2 2 2M14 13l2 2-2 2" /></>,
    shield: <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" />,
    wrench: <path d="M14.7 6.3a4 4 0 0 0-5.4 5.2L3.5 17.3a1.8 1.8 0 0 0 2.6 2.6l5.8-5.8a4 4 0 0 0 5.2-5.4l-2.4 2.4-2.5-.5-.5-2.5z" />,
    check: <path d="M4.5 12.5l5 5L19.5 7" />,
    x: <path d="M6 6l12 12M18 6L6 18" />,
    bot: <><rect x="4" y="8" width="16" height="12" rx="3" /><path d="M12 4v4M9 14h.01M15 14h.01M2 13v3M22 13v3" /></>,
    lock: <><rect x="4" y="11" width="16" height="10" rx="2" /><path d="M8 11V7a4 4 0 0 1 8 0v4" /></>,
    file: <><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" /><path d="M14 3v6h6" /></>,
    bolt: <path d="M13 2L4 14h7l-1 8 9-12h-7z" />,
    bug: <><rect x="7" y="8" width="10" height="12" rx="5" /><path d="M12 8V5M9 5.5l1.5 2M15 5.5l-1.5 2M3 13h4M17 13h4M4 19l3-2M20 19l-3-2M4 7l3 2M20 7l-3 2" /></>,
    cube: <><path d="M12 2.5l8.5 4.75v9.5L12 21.5l-8.5-4.75v-9.5z" /><path d="M3.5 7.25L12 12l8.5-4.75M12 12v9.5" /></>,
    alert: <><path d="M12 3l10 18H2z" /><path d="M12 10v5M12 18h.01" /></>,
    eye: <><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z" /><circle cx="12" cy="12" r="3" /></>,
    loop: <><path d="M20 11a8 8 0 0 0-14.7-4.3L3 9" /><path d="M3 4v5h5" /><path d="M4 13a8 8 0 0 0 14.7 4.3L21 15" /><path d="M21 20v-5h-5" /></>,
    flame: <path d="M12 22c4 0 7-2.7 7-6.6 0-3.9-3-6.2-4-9.4-1.6 1.4-2.2 3-2.2 4.6C11.2 8.5 9.5 5.7 9.7 2 6.5 4.6 5 8.6 5 12.3 5 17.6 8 22 12 22z" />,
  };
  return (
    <svg viewBox="0 0 24 24" width={size} height={size} fill="none" stroke={color} strokeWidth={stroke} strokeLinecap="round" strokeLinejoin="round" style={style}>
      {p[name]}
    </svg>
  );
};

/** A soft vignette for the dark scenes. */
export const Vignette: React.FC<{ strength?: number }> = ({ strength = 0.55 }) => (
  <AbsoluteFill style={{ pointerEvents: "none", background: `radial-gradient(ellipse 75% 70% at 50% 50%, transparent 55%, rgb(0 0 0 / ${strength}) 100%)` }} />
);

/** Mono uppercase micro-label (no animation). */
export const Micro: React.FC<{ children: React.ReactNode; color?: string; size?: number; style?: React.CSSProperties }> = ({ children, color = K.muted, size = 16, style }) => (
  <div style={{ fontFamily: MONO, fontSize: size, fontWeight: 600, letterSpacing: "0.16em", textTransform: "uppercase", color, whiteSpace: "nowrap", ...style }}>{children}</div>
);

/** Rolling odometer digits: `value` is a float, each digit column scrolls like a counter wheel. */
export const Odometer: React.FC<{ value: number; digits: number; size: number; color?: string; weight?: number; pad?: boolean; sep?: string; sepEvery?: number; style?: React.CSSProperties }> = ({ value, digits, size, color = K.ink, weight = 800, pad = true, sep = ",", sepEvery = 3, style }) => {
  const cols: React.ReactNode[] = [];
  const v = Math.max(0, value);
  const intLen = Math.max(1, Math.floor(v).toString().length);
  for (let i = digits - 1; i >= 0; i--) {
    const place = Math.pow(10, i);
    if (!pad && i >= intLen) continue;
    // smooth wheel: the digit turns only while the lower places roll over
    const raw = v / place;
    const base = Math.floor(raw) % 10;
    const frac = i === 0 ? raw - Math.floor(raw) : clamp01(((v % place) - (place - 1)) / 1);
    const pos = base + (i === 0 ? frac : frac);
    cols.push(
      <span key={`d${i}`} style={{ display: "inline-block", height: "1em", overflow: "hidden", lineHeight: 1, verticalAlign: "top" }}>
        <span style={{ display: "flex", flexDirection: "column", transform: `translateY(${-pos}em)` }}>
          {Array.from({ length: 11 }, (_, d) => <span key={d} style={{ height: "1em", textAlign: "center" }}>{d % 10}</span>)}
        </span>
      </span>,
    );
    if (sep && i > 0 && i % sepEvery === 0) cols.push(<span key={`s${i}`}>{sep}</span>);
  }
  return <span style={{ display: "inline-flex", fontFamily: DISPLAY, fontSize: size, fontWeight: weight, letterSpacing: "-0.04em", color, fontVariantNumeric: "tabular-nums", lineHeight: 1, ...style }}>{cols}</span>;
};

/** Quick fade between two frames (in, out) for whole layers. */
export const fade = (f: number, a: number, b?: number, d = 8) => tw(f, a, d) * (b === undefined ? 1 : 1 - tw(f, b, d, easeIn));

export { W, H };
