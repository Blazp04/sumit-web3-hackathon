import React from "react";
import { Composition } from "remotion";
import { FPS, LaunchVideo, TOTAL } from "./Launch";

export const LaunchRoot: React.FC = () => (
  <Composition id="BreachZeroLaunch" component={LaunchVideo} durationInFrames={TOTAL} fps={FPS} width={1920} height={1080} />
);
