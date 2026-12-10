import React from "react";
import { Composition } from "remotion";
import { FPS, PitchVideo, TOTAL } from "./Pitch";

export const PitchRoot: React.FC = () => (
  <Composition id="BreachZeroPitch" component={PitchVideo} durationInFrames={TOTAL} fps={FPS} width={1920} height={1080} />
);
