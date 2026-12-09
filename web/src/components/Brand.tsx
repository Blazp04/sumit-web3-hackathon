/**
 * The BreachZero mark: a solid B with a Z laser-cut through it.
 *
 * Mark          the static logo. Drawn as the two solid pieces the cut leaves, so it needs no
 *               mask and can be repeated on a page without id clashes.
 * AnimatedMark  the B rises, a laser cuts the Z (top bar, diagonal, bottom bar), the mark pulses.
 *               `once` plays a single pass and holds the finished logo (used by the start-up splash);
 *               otherwise it loops as a loader.
 * Wordmark      BREACH in the current text colour, ZERO in a lighter brand pink, so it reads on the black sidebar.
 */
import { useReducedMotion } from "motion/react";
import { useId } from "react";
import { cx } from "./ui";

export const BRAND_LIME = "var(--color-brand)";

/** The B outline, before the cut. */
export const B_PATH = "M 46 36 L 132 36 L 152 56 L 152 85 L 137 100 L 152 115 L 152 144 L 132 164 L 46 164 Z";
/** What the cut leaves: the piece left of the diagonal (with the top notch) and the piece right of it (with the bottom notch). */
export const MARK_PATH =
  "M 46 36 L 132 36 L 141.38 45.38 L 132.04 58 L 68 58 L 68 76 L 103.72 76 L 46 154 Z " +
  "M 145.63 49.63 L 152 56 L 152 85 L 137 100 L 152 115 L 152 144 L 132 164 L 46 164 L 62.28 142 L 130 142 L 130 124 L 90.6 124 Z";

/** A tight frame around the mark (the full 200×200 frame leaves room for the glow). */
const TIGHT = { box: "34 28 128 144", ratio: 128 / 144 };

export function Mark({ size = 24, color = "var(--color-brand)", className }: { size?: number; color?: string; className?: string }) {
  return (
    <svg viewBox={TIGHT.box} width={size * TIGHT.ratio} height={size} className={cx("shrink-0", className)} aria-hidden>
      <path d={MARK_PATH} fill={color} />
    </svg>
  );
}

export function AnimatedMark({ size = 120, once = false, tight = false, className, label = "BreachZero" }: {
  size?: number; once?: boolean; tight?: boolean; className?: string; label?: string;
}) {
  const reduce = useReducedMotion();
  // The SVG defs need ids that are unique on the page and safe inside url(#...).
  const id = "bz" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const u = (n: string) => `${id}-${n}`;
  const ref = (n: string) => `url(#${u(n)})`;

  // A looping loader would freeze on its blank last frame with motion reduced; show the finished mark instead.
  if (reduce && !once) {
    return (
      <span role="img" aria-label={label} className={cx("inline-flex items-center justify-center", className)} style={{ width: size * (tight ? TIGHT.ratio : 1), height: size }}>
        <Mark size={tight ? size : size * 0.72} color={BRAND_LIME} />
      </span>
    );
  }

  return (
    <svg
      viewBox={tight ? TIGHT.box : "0 0 200 200"} width={size * (tight ? TIGHT.ratio : 1)} height={size} fill="none"
      {...(label ? { role: "img", "aria-label": label } : { "aria-hidden": true })} className={cx("bz-anim shrink-0 overflow-visible", once && "bz-once", className)}
    >
      <defs>
        <clipPath id={u("b")}>
          <rect className="bz-b-reveal" x="40" y="32" width="120" height="136" />
        </clipPath>
        <clipPath id={u("zt")}>
          <path d="M 68 58 L 139.44 58 L 126.12 76 L 68 76 Z" />
        </clipPath>
        <clipPath id={u("zd")}>
          <path d="M 148.32 36 L 155.72 36 L 138.7 59 L 131.3 59 Z" />
          <path d="M 117.04 58 L 139.44 58 L 77.28 142 L 54.88 142 Z" />
          <path d="M 55.62 141 L 63.02 141 L 44.52 166 L 37.12 166 Z" />
        </clipPath>
        <clipPath id={u("zb")}>
          <path d="M 68.2 124 L 130 124 L 130 142 L 54.88 142 Z" />
        </clipPath>
        <filter id={u("glow")} x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="2.4" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
        <mask id={u("m")}>
          <rect width="200" height="200" fill="#ffffff" />
          <line className="bz-z-top" x1="68" y1="67" x2="142" y2="67" stroke="#000000" strokeWidth="22" clipPath={ref("zt")} />
          <line className="bz-z-diag" x1="154" y1="34" x2="36" y2="168" stroke="#000000" strokeWidth="34" clipPath={ref("zd")} />
          <line className="bz-z-bot" x1="54" y1="133" x2="132" y2="133" stroke="#000000" strokeWidth="22" clipPath={ref("zb")} />
        </mask>
      </defs>
      <g className="bz-group">
        <g clipPath={ref("b")}>
          <path d={B_PATH} fill={BRAND_LIME} mask={ref("m")} />
        </g>
        <g filter={ref("glow")}>
          <line className="bz-l-top" x1="68" y1="67" x2="136" y2="67" stroke="#ffffff" strokeWidth="2.6" strokeLinecap="round" />
          <line className="bz-l-diag" x1="151" y1="37" x2="40" y2="165" stroke="#ffffff" strokeWidth="3" strokeLinecap="round" />
          <line className="bz-l-bot" x1="58" y1="133" x2="130" y2="133" stroke="#ffffff" strokeWidth="2.6" strokeLinecap="round" />
        </g>
      </g>
    </svg>
  );
}

export function Wordmark({ className }: { className?: string }) {
  return (
    <span className={cx("font-display font-bold", className)}>
      BREACH<span className="text-brand-bright">ZERO</span>
    </span>
  );
}
