import type { ReactNode } from "react";

const rad = (deg: number) => (deg * Math.PI) / 180;

/**
 * The acceptance ring, small: one segment per criterion, green for met, red for not met.
 * The same shape as the ring around the contract in the live run view.
 */
export function ShieldRing({ passed, total, size = 26, stroke, running, children, glow }: {
  passed: number; total: number; size?: number; stroke?: number; running?: boolean; children?: ReactNode; glow?: boolean;
}) {
  const w = stroke ?? Math.max(2.5, size * 0.11);
  const r = size / 2 - w / 2 - (glow ? 4 : 0.5);
  const c = size / 2;
  const n = total > 0 ? total : 8;
  const slice = 360 / n;
  const small = size < 48;
  const gap = small ? Math.min(slice * 0.34, 18) : Math.min(slice * 0.28, 9);
  const arc = (i: number) => {
    const a0 = -90 + i * slice + gap / 2, a1 = -90 + (i + 1) * slice - gap / 2;
    const p = (a: number) => `${c + r * Math.cos(rad(a))} ${c + r * Math.sin(rad(a))}`;
    return `M ${p(a0)} A ${r} ${r} 0 0 1 ${p(a1)}`;
  };
  const color = (i: number) => (total === 0 ? "var(--color-line)" : i < passed ? "var(--color-ok)" : "var(--color-bad)");
  return (
    <span className="relative inline-flex shrink-0 items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="absolute inset-0" aria-hidden>
        {glow && total > 0 && (
          <g style={{ filter: `blur(${size * 0.045}px)` }} opacity={0.5}>
            {Array.from({ length: n }, (_, i) => (
              <path key={i} d={arc(i)} fill="none" stroke={color(i)} strokeWidth={w * 1.5} strokeLinecap="round" />
            ))}
          </g>
        )}
        {Array.from({ length: n }, (_, i) => (
          <path
            key={i} d={arc(i)} fill="none" strokeWidth={w} strokeLinecap={small ? "butt" : "round"}
            stroke={running ? "var(--color-line)" : color(i)} style={{ transition: "stroke 0.4s" }}
          />
        ))}
        {running && (
          <circle
            cx={c} cy={c} r={r} fill="none" stroke="var(--color-ink)" strokeWidth={w} strokeLinecap="round"
            strokeDasharray={`${r * 1.1} ${2 * Math.PI * r}`} className="animate-[spin_1.6s_linear_infinite]" style={{ transformOrigin: `${c}px ${c}px` }}
          />
        )}
      </svg>
      {children && <span className="relative">{children}</span>}
    </span>
  );
}
