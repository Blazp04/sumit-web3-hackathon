import React from "react";
import { AbsoluteFill, Audio, staticFile, useCurrentFrame } from "remotion";
import { K, W, tw, easeIO } from "./kit";
import { sec, TOTAL, FPS } from "./time";
import { Splash, LaserSplit } from "./Splash";
import { Open, Dark, Drop } from "./scenes/Open";
import { App, War } from "./scenes/Product";
import { Market, Model, Loop, Team, End } from "./scenes/Business";

export { FPS, TOTAL };

// The BreachZero pitch film. Every scene draws in global frames (so it can keep playing through the
// transition after its own window); scenes are listed in order and stacked so the outgoing one is on top.
// Entrances: the app's diagonal laser cut, the lime sheet lifting off, or a whip pan.
type Enter = "laser" | "lift" | "whip" | "cut";
const SCENES: { id: string; from: () => number; C: React.FC; enter: Enter }[] = [
  { id: "open", from: () => 0, C: Open, enter: "cut" },
  { id: "dark", from: () => sec("dark").from, C: Dark, enter: "laser" },
  { id: "drop", from: () => sec("drop").from, C: Drop, enter: "cut" },
  { id: "app", from: () => sec("sandbox").from - 14, C: App, enter: "lift" },
  { id: "war", from: () => sec("war").from, C: War, enter: "laser" },
  { id: "market", from: () => sec("market").from, C: Market, enter: "laser" },
  { id: "model", from: () => sec("model").from, C: Model, enter: "whip" },
  { id: "loop", from: () => sec("loop").from, C: Loop, enter: "whip" },
  { id: "team", from: () => sec("team").from, C: Team, enter: "whip" },
  { id: "end", from: () => sec("end").from, C: End, enter: "laser" },
];
const HOLD: Record<Enter, number> = { laser: 40, lift: 18, whip: 13, cut: 1 };

export const PitchVideo: React.FC = () => {
  const f = useCurrentFrame();
  const layers: React.ReactNode[] = [];
  SCENES.forEach((s, i) => {
    const start = s.from();
    const next = SCENES[i + 1];
    const stop = next ? next.from() + HOLD[next.enter] : TOTAL;
    if (f < start || f >= stop) return;
    let node: React.ReactNode = <s.C />;
    // this scene is leaving: wrap it in the next scene's entrance
    if (next && f >= next.from()) {
      const t0 = next.from();
      if (next.enter === "laser") node = <LaserSplit at={t0}>{node}</LaserSplit>;
      if (next.enter === "lift") node = <AbsoluteFill style={{ transform: `translateY(${-tw(f, t0, HOLD.lift, easeIO) * 1080}px)` }}>{node}</AbsoluteFill>;
      if (next.enter === "whip") {
        const p = tw(f, t0, HOLD.whip, easeIO);
        node = <AbsoluteFill style={{ transform: `translateX(${-p * W}px)`, filter: p > 0.05 && p < 0.95 ? "blur(6px)" : undefined }}>{node}</AbsoluteFill>;
      }
    }
    // this scene is arriving by a whip pan
    if (s.enter === "whip" && f < start + HOLD.whip) {
      const p = tw(f, start, HOLD.whip, easeIO);
      node = <AbsoluteFill style={{ transform: `translateX(${(1 - p) * W}px)`, filter: p > 0.05 && p < 0.95 ? "blur(6px)" : undefined }}>{node}</AbsoluteFill>;
    }
    layers.unshift(<AbsoluteFill key={s.id}>{node}</AbsoluteFill>); // earlier scenes on top
  });
  return (
    <AbsoluteFill style={{ background: K.dark, overflow: "hidden" }}>
      <Audio src={staticFile("mix.wav")} />
      {layers}
      <Splash from={0} />
    </AbsoluteFill>
  );
};
