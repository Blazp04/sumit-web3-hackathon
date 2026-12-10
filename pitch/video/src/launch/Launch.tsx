import React from "react";
import { AbsoluteFill, Audio, staticFile, useCurrentFrame } from "remotion";
import { K, W, H, tw, easeIO, Tear } from "./lkit";
import { sec, TOTAL, FPS } from "./time";
import { LaserSplit } from "../pitch/Splash";
import { Clock, Stolen, Agents } from "./scenes/Cold";
import { Drop } from "./scenes/Reveal";
import { Lab } from "./scenes/Lab";
import { Turn, CrackSplit, Web, Chain, Keep } from "./scenes/Runtime";
import { Team, End } from "./scenes/Close";

export { FPS, TOTAL };

// The BreachZero launch film. Scenes draw in global frames, so each one keeps playing through the
// transition after its own window; they are stacked so the outgoing scene is on top of the incoming one.
type Enter = "cut" | "tear" | "push" | "lift" | "laser" | "crack" | "fade" | "whip";
const SCENES: { id: string; from: () => number; C: React.FC; enter: Enter }[] = [
  { id: "clock", from: () => 0, C: Clock, enter: "cut" },
  { id: "stolen", from: () => sec("stolen").from, C: Stolen, enter: "tear" },
  { id: "agents", from: () => sec("agents").from, C: Agents, enter: "push" },
  { id: "drop", from: () => sec("drop").from, C: Drop, enter: "cut" },
  { id: "lab", from: () => sec("sandbox").from, C: Lab, enter: "lift" },
  { id: "turn", from: () => sec("shipped").from, C: Turn, enter: "laser" },
  { id: "web", from: () => sec("web").from, C: Web, enter: "crack" },
  { id: "chain", from: () => sec("alone").from, C: Chain, enter: "fade" },
  { id: "keep", from: () => sec("keep").from, C: Keep, enter: "laser" },
  { id: "team", from: () => sec("team").from, C: Team, enter: "push" },
  { id: "end", from: () => sec("end").from, C: End, enter: "laser" },
];
const HOLD: Record<Enter, number> = { cut: 1, tear: 7, push: 14, lift: 18, laser: 40, crack: 24, fade: 10, whip: 13 };

export const LaunchVideo: React.FC = () => {
  const f = useCurrentFrame();
  const layers: React.ReactNode[] = [];
  SCENES.forEach((s, i) => {
    const start = s.from();
    const next = SCENES[i + 1];
    const stop = next ? next.from() + HOLD[next.enter] : TOTAL;
    if (f < start || f >= stop) return;
    let node: React.ReactNode = <s.C />;
    // leaving: wrapped in the next scene's entrance
    if (next && f >= next.from()) {
      const t0 = next.from();
      const p = tw(f, t0, HOLD[next.enter], easeIO);
      if (next.enter === "laser") node = <LaserSplit at={t0}>{node}</LaserSplit>;
      if (next.enter === "crack") node = <CrackSplit at={t0}>{node}</CrackSplit>;
      if (next.enter === "lift") node = <AbsoluteFill style={{ transform: `translateY(${-p * H}px)` }}>{node}</AbsoluteFill>;
      if (next.enter === "push") node = <AbsoluteFill style={{ transform: `translateY(${-p * H}px)` }}>{node}</AbsoluteFill>;
      if (next.enter === "fade") node = <AbsoluteFill style={{ opacity: 1 - p }}>{node}</AbsoluteFill>;
      if (next.enter === "tear") node = <AbsoluteFill style={{ opacity: f - t0 < 4 ? 1 : 0 }}><Tear on={1} bands={13} seed={3}>{node}</Tear></AbsoluteFill>;
      if (next.enter === "whip") node = <AbsoluteFill style={{ transform: `translateX(${-p * W}px)`, filter: p > 0.05 && p < 0.95 ? "blur(8px)" : undefined }}>{node}</AbsoluteFill>;
    }
    // arriving by a push or a whip
    if (s.enter === "push" && f < start + HOLD.push) {
      const p = tw(f, start, HOLD.push, easeIO);
      node = <AbsoluteFill style={{ transform: `translateY(${(1 - p) * H}px)` }}>{node}</AbsoluteFill>;
    }
    if (s.enter === "whip" && f < start + HOLD.whip) {
      const p = tw(f, start, HOLD.whip, easeIO);
      node = <AbsoluteFill style={{ transform: `translateX(${(1 - p) * W}px)`, filter: p > 0.05 && p < 0.95 ? "blur(8px)" : undefined }}>{node}</AbsoluteFill>;
    }
    layers.unshift(<AbsoluteFill key={s.id}>{node}</AbsoluteFill>);
  });
  return (
    <AbsoluteFill style={{ background: K.dark, overflow: "hidden" }}>
      <Audio src={staticFile("launch/mix.wav")} />
      {layers}
    </AbsoluteFill>
  );
};
