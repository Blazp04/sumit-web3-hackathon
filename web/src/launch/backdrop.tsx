/**
 * The public pages' background: the app's dot grid, fading out downwards. Under the mouse the
 * dots around the pointer quietly turn into hex digits, like the contract's bytes showing
 * through, and now and then a digit changes.
 *
 * The scanner draws on a canvas, only the cells near the pointer, and stops when the pointer
 * leaves. With reduced motion the digits do not flicker.
 */
import { useReducedMotion } from "motion/react";
import { useEffect, useRef, type ReactNode } from "react";

const CELL = 22; // the dot grid's spacing (see the dot-grid utility)
const HEIGHT = 720; // the grid's height; it fades out towards the bottom
const RADIUS = 150;
const HEX = "0123456789abcdef";

export function PageBackdrop({ children, className }: { children: ReactNode; className?: string }) {
  const root = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const pointer = useRef({ x: -9999, y: -9999, on: false });
  const reduce = useReducedMotion();

  useEffect(() => {
    const c = canvas.current;
    const ctx = c?.getContext("2d");
    if (!c || !ctx) return;
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    const size = () => {
      c.width = Math.round(c.clientWidth * dpr);
      c.height = Math.round(c.clientHeight * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    size();
    const ro = new ResizeObserver(size);
    ro.observe(c);

    // each cell keeps its digit for a while, then flips to another
    const digits = new Map<number, { ch: string; until: number }>();
    let alpha = 0, raf = 0, last = performance.now();

    const frame = (now: number) => {
      const dt = Math.min(0.05, (now - last) / 1000);
      last = now;
      const p = pointer.current;
      alpha += ((p.on ? 1 : 0) - alpha) * Math.min(1, dt * 8);
      ctx.clearRect(0, 0, c.clientWidth, c.clientHeight);
      if (alpha > 0.01) {
        const c0 = Math.floor((p.x - RADIUS) / CELL), c1 = Math.ceil((p.x + RADIUS) / CELL);
        const r0 = Math.max(0, Math.floor((p.y - RADIUS) / CELL)), r1 = Math.min(Math.ceil(HEIGHT / CELL), Math.ceil((p.y + RADIUS) / CELL));
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        for (let r = r0; r <= r1; r++) {
          for (let col = c0; col <= c1; col++) {
            const x = col * CELL + CELL / 2, y = r * CELL + CELL / 2;
            const d = Math.hypot(x - p.x, y - p.y);
            if (d > RADIUS) continue;
            const k = 1 - d / RADIUS;
            const fade = Math.max(0, 1 - y / HEIGHT);
            const key = r * 4096 + col;
            let cell = digits.get(key);
            if (!cell || (!reduce && now > cell.until)) {
              cell = { ch: HEX[(Math.random() * 16) | 0], until: now + 900 + Math.random() * 2600 };
              digits.set(key, cell);
            }
            // cover the dot, then the digit
            ctx.fillStyle = `rgba(236,238,240,${(k * alpha).toFixed(3)})`;
            ctx.fillRect(x - 3, y - 3, 6, 6);
            ctx.font = `500 ${(8 + k * 3).toFixed(1)}px "JetBrains Mono Variable", ui-monospace, monospace`;
            ctx.fillStyle = `rgba(${Math.round(150 - k * 40)},${Math.round(180 - k * 20)},${Math.round(60 - k * 50)},${(k * 0.55 * alpha * fade).toFixed(3)})`;
            ctx.fillText(cell.ch, x, y + 0.5);
          }
        }
      } else if (digits.size > 2000) digits.clear();
      raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);
    return () => { cancelAnimationFrame(raf); ro.disconnect(); };
  }, [reduce]);

  return (
    <div
      ref={root}
      className={`relative min-h-screen bg-paper ${className ?? ""}`}
      onPointerMove={(e) => {
        if (e.pointerType !== "mouse" || !root.current) return;
        const b = root.current.getBoundingClientRect();
        pointer.current = { x: e.clientX - b.left, y: e.clientY - b.top, on: true };
      }}
      onPointerLeave={() => { pointer.current.on = false; }}
    >
      <div className="dot-grid pointer-events-none absolute inset-x-0 top-0 h-[720px] [mask-image:linear-gradient(to_bottom,black,transparent)]" />
      <canvas ref={canvas} className="pointer-events-none absolute inset-x-0 top-0 h-[720px] w-full" aria-hidden />
      {children}
    </div>
  );
}
