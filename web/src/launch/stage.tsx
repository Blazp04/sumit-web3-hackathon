/**
 * The stage the chain is drawn on, shared by /launch and the campaign page (/c/:id) so the
 * scene sits on exactly the same pixels on both: the floor, the blocks and the contract stay put
 * when you go from one page to the other, and only what happens on the stage changes.
 *
 * It is anchored to the bottom of the first screen (the parent is the screen-high hero section)
 * and takes the same view of the scene everywhere. Its view-transition name lets the browser
 * blend the two scenes in place when the route changes (see the ::view-transition rules in
 * index.css).
 */
import type { ReactNode } from "react";

/** The part of the 1200 × 540 scene both pages show. */
export const STAGE_VIEWBOX = "130 50 940 515";

export function ChainStage({ children }: { children: ReactNode }) {
  return (
    <div
      className="pointer-events-none absolute inset-x-0 bottom-8 -mx-5 [view-transition-name:chain-stage] lg:-mx-16"
      style={{ height: "clamp(220px, calc(100dvh - 430px), 520px)" }}
    >
      {children}
    </div>
  );
}
