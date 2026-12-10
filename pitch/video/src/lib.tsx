import React from "react";
import { AbsoluteFill, interpolate, spring, useCurrentFrame, useVideoConfig, Easing, continueRender, delayRender, staticFile } from "remotion";

// ---- theme (matches web/src/index.css: black, white and one loud lime) ----------------------------
export const C = {
  bg: "#0b0b0c",
  panel: "#131417",
  panel2: "#1a1b1f",
  line: "#26282d",
  lineStrong: "#3a3d44",
  ink: "#ffffff",
  ink2: "#d7d9dd",
  muted: "#8d9199",
  faint: "#5a5e66",
  lime: "#c4f829",
  red: "#e5383b",
  redDeep: "#b91c1c",
  green: "#3ddc84",
  amber: "#e08a00",
};
export const DISPLAY = "'Bricolage', 'Inter', sans-serif";
export const SANS = "'Inter', sans-serif";
export const MONO = "'JetBrains', ui-monospace, monospace";

// ---- fonts: the same families as the web app, latin + latin-ext (for ž, ć) ------------------------
const FONT_FILES: [string, string, string][] = [
  ["Bricolage", "bricolage-grotesque-latin-wght-normal.woff2", "U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD"],
  ["Bricolage", "bricolage-grotesque-latin-ext-wght-normal.woff2", "U+0100-02AF,U+0304,U+0308,U+0329,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF"],
  ["Inter", "inter-latin-wght-normal.woff2", "U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD"],
  ["Inter", "inter-latin-ext-wght-normal.woff2", "U+0100-02AF,U+0304,U+0308,U+0329,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF"],
  ["JetBrains", "jetbrains-mono-latin-wght-normal.woff2", "U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD"],
  ["JetBrains", "jetbrains-mono-latin-ext-wght-normal.woff2", "U+0100-02AF,U+0304,U+0308,U+0329,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF"],
];
if (typeof document !== "undefined") {
  const handle = delayRender("fonts");
  Promise.all(
    FONT_FILES.map(([family, file, range]) => {
      const face = new FontFace(family, `url(${staticFile("fonts/" + file)}) format('woff2')`, { weight: "100 900", unicodeRange: range });
      document.fonts.add(face);
      return face.load();
    }),
  ).then(() => continueRender(handle), () => continueRender(handle));
}

// ---- timing helpers -----------------------------------------------------------------------------
export type SceneProps = { cues: Record<string, number>; dur: number };

const clamp = { extrapolateLeft: "clamp", extrapolateRight: "clamp" } as const;
/** 0 → 1 between frame `at` and `at + len` (eased). */
export const ramp = (f: number, at: number, len = 12, ease = Easing.out(Easing.cubic)) =>
  interpolate(f, [at, at + len], [0, 1], { ...clamp, easing: ease });
/** Springy 0 → ~1 starting at `at`. */
export const usePop = () => {
  const f = useCurrentFrame();
  const { fps } = useVideoConfig();
  return (at: number, damping = 15, stiffness = 170) => spring({ frame: f - at, fps, config: { damping, stiffness, mass: 0.7 } });
};
export const lerp = (a: number, b: number, t: number) => a + (b - a) * t;

// ---- layout pieces -------------------------------------------------------------------------------
/** Global backdrop: near-black with a slowly drifting grid and a soft glow. */
export const Backdrop: React.FC<{ glow?: string }> = ({ glow = C.lime }) => {
  const f = useCurrentFrame();
  const drift = (f * 0.25) % 80;
  return (
    <AbsoluteFill style={{ background: C.bg }}>
      <AbsoluteFill
        style={{
          backgroundImage: `linear-gradient(${C.line}55 1px, transparent 1px), linear-gradient(90deg, ${C.line}55 1px, transparent 1px)`,
          backgroundSize: "80px 80px",
          backgroundPosition: `${drift}px ${drift}px`,
          maskImage: "radial-gradient(ellipse at 50% 45%, black 20%, transparent 75%)",
          WebkitMaskImage: "radial-gradient(ellipse at 50% 45%, black 20%, transparent 75%)",
        }}
      />
      <AbsoluteFill style={{ background: `radial-gradient(circle at 50% 120%, ${glow}14, transparent 55%)` }} />
    </AbsoluteFill>
  );
};

export const Kicker: React.FC<{ children: React.ReactNode; color?: string; style?: React.CSSProperties }> = ({ children, color = C.lime, style }) => (
  <div style={{ fontFamily: MONO, fontSize: 24, letterSpacing: 4, textTransform: "uppercase", color, fontWeight: 600, ...style }}>{children}</div>
);

/** Display headline whose words rise in one after another from frame `at`. */
export const Headline: React.FC<{ text: string; at?: number; size?: number; color?: string; accent?: string[]; style?: React.CSSProperties; stagger?: number }> = ({
  text, at = 0, size = 84, color = C.ink, accent = [], style, stagger = 2.5,
}) => {
  const f = useCurrentFrame();
  const words = text.split(" ");
  return (
    <div style={{ fontFamily: DISPLAY, fontWeight: 750, fontSize: size, lineHeight: 1.04, letterSpacing: -size * 0.025, color, ...style }}>
      {words.map((w, i) => {
        const t = ramp(f, at + i * stagger, 14);
        const isAccent = accent.includes(w.replace(/[.,:!?]/g, ""));
        return (
          <span key={i} style={{ display: "inline-block", opacity: t, transform: `translateY(${(1 - t) * 0.5}em)`, color: isAccent ? C.lime : undefined, marginRight: "0.25em" }}>
            {w}
          </span>
        );
      })}
    </div>
  );
};

export const Card: React.FC<{ children: React.ReactNode; style?: React.CSSProperties; tone?: "default" | "red" | "lime" | "green" }> = ({ children, style, tone = "default" }) => {
  const border = { default: C.line, red: C.red, lime: C.lime, green: C.green }[tone];
  const glow = { default: "transparent", red: `${C.red}33`, lime: `${C.lime}26`, green: `${C.green}26` }[tone];
  return (
    <div style={{ background: C.panel, border: `2px solid ${border}`, borderRadius: 22, boxShadow: `0 30px 80px -30px #000, 0 0 60px ${glow}`, ...style }}>{children}</div>
  );
};

export const Chip: React.FC<{ children: React.ReactNode; color?: string; solid?: boolean; style?: React.CSSProperties }> = ({ children, color = C.lime, solid, style }) => (
  <span
    style={{
      display: "inline-flex", alignItems: "center", gap: 10, padding: "10px 20px", borderRadius: 999,
      fontFamily: MONO, fontSize: 22, fontWeight: 600, letterSpacing: 1,
      color: solid ? C.bg : color, background: solid ? color : `${color}1a`, border: `2px solid ${solid ? color : color + "66"}`, ...style,
    }}
  >
    {children}
  </span>
);

export const Source: React.FC<{ children: React.ReactNode; at?: number }> = ({ children, at = 0 }) => {
  const f = useCurrentFrame();
  return (
    <div style={{ position: "absolute", left: 96, bottom: 48, fontFamily: MONO, fontSize: 18, color: C.faint, opacity: ramp(f, at, 15) }}>
      Source: {children}
    </div>
  );
};

export const fmt = (n: number) => Math.round(n).toLocaleString("en-US");

// ---- the BreachZero mark (from web/src/components/Brand.tsx) ---------------------------------
export const MARK_PATH =
  "M 46 36 L 132 36 L 141.38 45.38 L 132.04 58 L 68 58 L 68 76 L 103.72 76 L 46 154 Z " +
  "M 145.63 49.63 L 152 56 L 152 85 L 137 100 L 152 115 L 152 144 L 132 164 L 46 164 L 62.28 142 L 130 142 L 130 124 L 90.6 124 Z";
const B_PATH = "M 46 36 L 132 36 L 152 56 L 152 85 L 137 100 L 152 115 L 152 144 L 132 164 L 46 164 Z";

/** The B rises, a laser cuts the Z (top bar, diagonal, bottom bar), the cut mark settles. `at` = start frame. */
export const LogoMark: React.FC<{ size?: number; at?: number }> = ({ size = 220, at = 0 }) => {
  const f = useCurrentFrame() - at;
  const rise = ramp(f, 0, 18, Easing.out(Easing.exp));
  const cutTop = ramp(f, 16, 7, Easing.inOut(Easing.cubic));
  const cutDiag = ramp(f, 23, 9, Easing.inOut(Easing.cubic));
  const cutBot = ramp(f, 32, 7, Easing.inOut(Easing.cubic));
  const done = ramp(f, 40, 8);
  const flash = Math.max(0, 1 - Math.abs(f - 40) / 10);
  return (
    <svg viewBox="34 28 128 144" width={size * (128 / 144)} height={size} style={{ overflow: "visible", filter: `drop-shadow(0 0 ${30 * flash + 18}px ${C.lime}${flash > 0.05 ? "aa" : "44"})` }}>
      <defs>
        <clipPath id="bz-rise">
          <rect x="40" y={32 + (1 - rise) * 136} width="120" height="136" />
        </clipPath>
      </defs>
      <g clipPath="url(#bz-rise)">
        <path d={B_PATH} fill={C.lime} opacity={1 - done} />
        <path d={MARK_PATH} fill={C.lime} opacity={done} />
      </g>
      {/* laser lines */}
      <g stroke="#ffffff" strokeWidth={3} strokeLinecap="round" opacity={1 - done}>
        <line x1="148" y1="40" x2={148 - 80 * cutTop} y2="40" opacity={cutTop > 0 ? 1 : 0} />
        <line x1="150" y1="40" x2={150 - 108 * cutDiag} y2={40 + 128 * cutDiag} opacity={cutDiag > 0 ? 1 : 0} />
        <line x1="62" y1="152" x2={62 + 70 * cutBot} y2="152" opacity={cutBot > 0 ? 1 : 0} />
      </g>
    </svg>
  );
};

export const Wordmark: React.FC<{ size?: number; at?: number }> = ({ size = 120, at = 0 }) => {
  const f = useCurrentFrame();
  const t = ramp(f, at, 16);
  return (
    <div style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: size, letterSpacing: -size * 0.03, opacity: t, transform: `translateX(${(1 - t) * -30}px)` }}>
      <span style={{ color: C.ink }}>Breach</span>
      <span style={{ color: C.lime }}>Zero</span>
    </div>
  );
};

/** A small inline icon set (stroke icons, 24px grid). */
export const Icon: React.FC<{ name: "lock" | "unlock" | "check" | "x" | "shield" | "bot" | "alert" | "pause" | "file" | "bolt" | "package"; size?: number; color?: string; stroke?: number }> = ({
  name, size = 32, color = "currentColor", stroke = 2.2,
}) => {
  const p: Record<string, React.ReactNode> = {
    lock: <><rect x="4" y="11" width="16" height="10" rx="2" /><path d="M8 11V7a4 4 0 0 1 8 0v4" /></>,
    unlock: <><rect x="4" y="11" width="16" height="10" rx="2" /><path d="M8 11V7a4 4 0 0 1 7.5-2" /></>,
    check: <path d="M4 12.5l5 5L20 6.5" />,
    x: <path d="M6 6l12 12M18 6L6 18" />,
    shield: <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" />,
    bot: <><rect x="4" y="8" width="16" height="12" rx="3" /><path d="M12 4v4M9 14h.01M15 14h.01" /></>,
    alert: <><path d="M12 3l10 18H2z" /><path d="M12 10v5M12 18h.01" /></>,
    pause: <><rect x="6" y="5" width="4" height="14" rx="1" /><rect x="14" y="5" width="4" height="14" rx="1" /></>,
    file: <><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" /><path d="M14 3v6h6" /></>,
    bolt: <path d="M13 2L4 14h7l-1 8 9-12h-7z" />,
    package: <><path d="M21 8l-9-5-9 5v8l9 5 9-5z" /><path d="M3 8l9 5 9-5M12 13v8" /></>,
  };
  return (
    <svg viewBox="0 0 24 24" width={size} height={size} fill="none" stroke={color} strokeWidth={stroke} strokeLinecap="round" strokeLinejoin="round">
      {p[name]}
    </svg>
  );
};

/** Scene frame: content fades and lifts in, and fades out over the last frames (the clip's trailing silence). */
export const SceneShell: React.FC<{ dur: number; children: React.ReactNode }> = ({ dur, children }) => {
  const f = useCurrentFrame();
  const inT = ramp(f, 0, 10);
  const outT = interpolate(f, [dur - 9, dur], [1, 0], clamp);
  return (
    <AbsoluteFill style={{ opacity: Math.min(inT, outT), transform: `scale(${lerp(0.985, 1, inT)})` }}>
      {children}
    </AbsoluteFill>
  );
};
