/**
 * The start-up splash.
 *
 *   0.0s  black screen; the mark builds itself (B rises, laser cuts the Z, glow pulse)
 *   1.3s  the wordmark rises in, letter by letter, then the tagline
 *   2.5s  a laser sweeps the whole screen along the mark's own diagonal cut
 *   2.8s  the screen splits along that line and both halves slide apart onto the app
 *
 * The cut line is placed so it runs exactly through the Z's diagonal, so the logo itself is
 * sliced in two by the split. The app mounts (and starts loading data) underneath from the start.
 * Shown once per browser tab session (index.html decides); add ?intro to the URL to replay it.
 * A click or any key skips straight to the split.
 */
import { motion, useReducedMotion } from "motion/react";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { AnimatedMark, BRAND_LIME, Mark } from "./Brand";

type Phase = "intro" | "cut" | "split";

const INK = "#0b0b0c";
/** Horizontal run of the mark's diagonal cut per unit of drop, and where it crosses the mark's middle row (in its 200×200 frame). */
const SLOPE = 0.8554;
const CUT_X_AT_MIDDLE = 97.27;
/** The mark sits a little above the centre so mark + wordmark read as one centred block. */
const LIFT = 44;
const WORD = "BREACHZERO";
const EASE_OUT: [number, number, number, number] = [0.22, 1, 0.36, 1];

const AFTER_INTRO = 2500;
const AFTER_CUT = 320;
const AFTER_SPLIT = 1000;

function useViewport() {
  const read = () => ({ w: window.innerWidth, h: window.innerHeight });
  const [vp, setVp] = useState(read);
  useEffect(() => {
    const on = () => setVp(read());
    window.addEventListener("resize", on);
    return () => window.removeEventListener("resize", on);
  }, []);
  return vp;
}

export function Splash({ onDone }: { onDone: () => void }) {
  const reduce = useReducedMotion();
  const [phase, setPhase] = useState<Phase>("intro");
  const { w, h } = useViewport();

  // Phase clock. Each phase schedules the next; skipping just jumps the phase forward.
  useEffect(() => {
    if (phase === "intro") {
      const t = setTimeout(() => setPhase(reduce ? "split" : "cut"), reduce ? 900 : AFTER_INTRO);
      return () => clearTimeout(t);
    }
    if (phase === "cut") {
      const t = setTimeout(() => setPhase("split"), AFTER_CUT);
      return () => clearTimeout(t);
    }
    // Split: hand the page back to the app (light background, app fades in underneath), then unmount.
    document.documentElement.classList.remove("bz-boot");
    const t = setTimeout(onDone, reduce ? 400 : AFTER_SPLIT);
    return () => clearTimeout(t);
  }, [phase, reduce, onDone]);

  const skip = useCallback(() => setPhase((p) => (p === "intro" ? (reduce ? "split" : "cut") : p)), [reduce]);
  useEffect(() => {
    window.addEventListener("keydown", skip);
    return () => window.removeEventListener("keydown", skip);
  }, [skip]);

  const size = Math.round(Math.min(184, w * 0.42, h * 0.3));
  const cy = h / 2 - LIFT;

  if (reduce) {
    return createPortal(
      <motion.div
        aria-hidden className="fixed inset-0 z-[200] flex flex-col items-center justify-center gap-6"
        style={{ background: INK }} initial={{ opacity: 1 }} animate={{ opacity: phase === "split" ? 0 : 1 }} transition={{ duration: 0.35 }}
        onPointerDown={skip}
      >
        <Mark size={size * 0.72} color={BRAND_LIME} />
        <Word animate={false} />
      </motion.div>,
      document.body,
    );
  }

  // The cut: a straight line through the Z's diagonal, extended across the whole screen.
  const s = size / 200;
  const x0 = w / 2 + (CUT_X_AT_MIDDLE - 100) * s;
  const top = x0 + SLOPE * cy;
  const bottom = x0 - SLOPE * (h - cy);
  const leftClip = `polygon(0px 0px, ${top}px 0px, ${bottom}px ${h}px, 0px ${h}px)`;
  const rightClip = `polygon(${top}px 0px, ${w}px 0px, ${w}px ${h}px, ${bottom}px ${h}px)`;
  const split = phase === "split";
  const travelLeft = Math.max(top, bottom) + 120;
  const travelRight = w - Math.min(top, bottom) + 120;
  const lineLen = Math.hypot(top - bottom, h);

  const stage = (
    <Stage size={size} cy={cy} h={h}>
      <HotEdge w={w} h={h} top={top} bottom={bottom} lit={phase !== "intro"} />
    </Stage>
  );

  return createPortal(
    <div aria-hidden className="fixed inset-0 z-[200] cursor-pointer select-none" onPointerDown={skip} style={{ pointerEvents: split ? "none" : "auto" }}>
      {/* The whole picture underneath the two halves until they part, so their shared edge never shows as a hairline. */}
      {!split && <div className="absolute inset-0">{stage}</div>}
      <motion.div
        className="absolute inset-0" style={{ clipPath: leftClip, willChange: "transform" }}
        animate={split ? { x: -travelLeft, y: h * 0.06 } : { x: 0, y: 0 }}
        transition={{ duration: 0.95, ease: [0.7, 0, 0.18, 1] }}
      >
        {stage}
      </motion.div>
      <motion.div
        className="absolute inset-0" style={{ clipPath: rightClip, willChange: "transform" }}
        animate={split ? { x: travelRight, y: -h * 0.06 } : { x: 0, y: 0 }}
        transition={{ duration: 0.95, ease: [0.7, 0, 0.18, 1] }}
      >
        {stage}
      </motion.div>

      {/* The laser that makes the cut, drawn top-right to bottom-left like the mark's own diagonal. */}
      <motion.svg
        className="pointer-events-none absolute inset-0" width={w} height={h} viewBox={`0 0 ${w} ${h}`}
        initial={{ opacity: 0 }} animate={{ opacity: phase === "cut" ? 1 : 0 }} transition={{ duration: phase === "cut" ? 0.05 : 0.35 }}
      >
        <defs>
          <filter id="bz-splash-laser" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="6" />
          </filter>
        </defs>
        {[
          { stroke: BRAND_LIME, width: 14, filter: "url(#bz-splash-laser)", opacity: 0.85 },
          { stroke: "#ffffff", width: 2.4, filter: undefined, opacity: 1 },
        ].map((l) => (
          <motion.line
            key={l.width} x1={top} y1={0} x2={bottom} y2={h} stroke={l.stroke} strokeWidth={l.width} strokeLinecap="round"
            filter={l.filter} opacity={l.opacity} strokeDasharray={lineLen}
            initial={{ strokeDashoffset: lineLen }} animate={{ strokeDashoffset: phase === "intro" ? lineLen : 0 }}
            transition={{ duration: 0.3, ease: [0.55, 0, 0.75, 0.3] }}
          />
        ))}
      </motion.svg>
    </div>,
    document.body,
  );
}

/** Everything the split slices through: background, mark, wordmark, tagline. Rendered once per half. */
function Stage({ size, cy, h, children }: { size: number; cy: number; h: number; children?: ReactNode }) {
  return (
    <div className="absolute inset-0 overflow-hidden" style={{ background: INK }}>
      <div
        className="absolute inset-0 opacity-[0.5]"
        style={{
          backgroundImage: "radial-gradient(rgb(255 255 255 / 0.07) 1px, transparent 1px)",
          backgroundSize: "22px 22px",
          maskImage: `radial-gradient(ellipse 60% 55% at 50% ${(cy / h) * 100}%, #000 0%, transparent 100%)`,
          WebkitMaskImage: `radial-gradient(ellipse 60% 55% at 50% ${(cy / h) * 100}%, #000 0%, transparent 100%)`,
        }}
      />
      <motion.div
        className="absolute left-1/2 -translate-x-1/2 -translate-y-1/2 rounded-full"
        style={{ top: cy, width: size * 3.2, height: size * 3.2, background: `radial-gradient(circle, color-mix(in srgb, ${BRAND_LIME} 13%, transparent) 0%, transparent 62%)` }}
        initial={{ opacity: 0, scale: 0.6 }} animate={{ opacity: [0, 0.5, 1, 0.65], scale: [0.6, 0.9, 1.08, 1] }}
        transition={{ duration: 2.2, times: [0, 0.55, 0.8, 1], ease: "easeOut" }}
      />
      <div className="absolute left-1/2 -translate-x-1/2 -translate-y-1/2" style={{ top: cy }}>
        <AnimatedMark size={size} once />
      </div>
      <div className="absolute inset-x-0 flex flex-col items-center gap-4" style={{ top: cy + size * 0.42 + 18 }}>
        <Word animate />
        <motion.p
          className="font-mono text-[11px] tracking-[0.32em] text-[#8d9199] uppercase"
          initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 1.75, duration: 0.5, ease: EASE_OUT }}
        >
          Autonomous smart-contract security
        </motion.p>
      </div>
      {children}
    </div>
  );
}

function Word({ animate }: { animate: boolean }) {
  return (
    <span className="flex overflow-hidden py-1 font-display text-[clamp(28px,5vw,44px)] leading-none font-bold tracking-[0.16em] text-white">
      {WORD.split("").map((ch, i) => (
        <motion.span
          key={i} className={i >= 6 ? "text-brand" : undefined}
          initial={animate ? { y: "110%", opacity: 0 } : false} animate={{ y: 0, opacity: 1 }}
          transition={{ delay: 1.25 + i * 0.04, duration: 0.6, ease: EASE_OUT }}
        >
          {ch}
        </motion.span>
      ))}
    </span>
  );
}

/** The freshly cut edge: a lime glow on the line, each half keeps its side of it as they part. */
function HotEdge({ w, h, top, bottom, lit }: { w: number; h: number; top: number; bottom: number; lit: boolean }) {
  return (
    <motion.svg
      className="pointer-events-none absolute inset-0" width={w} height={h} viewBox={`0 0 ${w} ${h}`}
      initial={{ opacity: 0 }} animate={{ opacity: lit ? 1 : 0 }} transition={{ duration: 0.2, delay: lit ? 0.22 : 0 }}
    >
      <line x1={top} y1={0} x2={bottom} y2={h} stroke={BRAND_LIME} strokeWidth={22} opacity={0.18} style={{ filter: "blur(8px)" }} />
      <line x1={top} y1={0} x2={bottom} y2={h} stroke={BRAND_LIME} strokeWidth={3} />
    </motion.svg>
  );
}
