// Theme for the short, copied from the pitch video's lib.tsx so the short renders on its own:
// the web app's colours and fonts, the BreachZero mark and a small icon set.
import React from "react";
import { continueRender, delayRender, staticFile } from "remotion";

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

// Fonts: the same families as the web app, latin + latin-ext (for č, ć, đ, š, ž).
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

export const MARK_PATH =
  "M 46 36 L 132 36 L 141.38 45.38 L 132.04 58 L 68 58 L 68 76 L 103.72 76 L 46 154 Z " +
  "M 145.63 49.63 L 152 56 L 152 85 L 137 100 L 152 115 L 152 144 L 132 164 L 46 164 L 62.28 142 L 130 142 L 130 124 L 90.6 124 Z";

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
