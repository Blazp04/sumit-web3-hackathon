/**
 * Chart primitives for the dashboard. Each takes real values; none of them is decoration.
 * Colours are CSS variables (or passed in), so every chart follows the active design.
 */
import type { ReactNode } from "react";

const OK = "var(--color-ok)";
const BAD = "var(--color-bad)";
const TRACK = "var(--color-line)";

/** A plain progress ring from 0 to 1. */
export function Ring({ value, size = 44, thickness = 5, color = OK, track = TRACK, children }: {
  value: number; size?: number; thickness?: number; color?: string; track?: string; children?: ReactNode;
}) {
  const r = size / 2 - thickness / 2, len = 2 * Math.PI * r;
  const v = Math.max(0, Math.min(1, value));
  return (
    <span className="relative inline-flex shrink-0 items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="absolute inset-0 -rotate-90" aria-hidden>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={track} strokeWidth={thickness} />
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth={thickness} strokeLinecap="round" strokeDasharray={`${len * v} ${len}`} style={{ transition: "stroke-dasharray 0.6s" }} />
      </svg>
      <span className="relative">{children}</span>
    </span>
  );
}

export interface Part {
  value: number;
  color: string;
  label?: string;
}

/** Parts of a whole as one horizontal bar. */
export function SplitBar({ parts, height = 8, gap = 2, radius = 99, track = TRACK }: { parts: Part[]; height?: number; gap?: number; radius?: number; track?: string }) {
  const shown = parts.filter((p) => p.value > 0);
  if (!shown.length) return <div style={{ height, borderRadius: radius, background: track }} />;
  return (
    <div className="flex w-full" style={{ height, gap }}>
      {shown.map((p, i) => (
        <div key={i} title={p.label ? `${p.value} ${p.label}` : undefined} style={{ flexGrow: p.value, flexBasis: 0, background: p.color, borderRadius: radius, transition: "flex-grow 0.5s" }} />
      ))}
    </div>
  );
}

/** A row of equal cells, one per check. */
export function Cells({ items, height = 8, gap = 3, radius = 99, ok = OK, bad = BAD, track = TRACK, titles }: {
  items: (boolean | null)[]; height?: number; gap?: number; radius?: number; ok?: string; bad?: string; track?: string; titles?: string[];
}) {
  return (
    <div className="flex w-full" style={{ gap }}>
      {items.map((v, i) => (
        <div key={i} title={titles?.[i]} className="min-w-0 flex-1" style={{ height, borderRadius: radius, background: v === null ? track : v ? ok : bad, transition: "background 0.4s" }} />
      ))}
    </div>
  );
}
