import React from "react";
import { Composition } from "remotion";
import { ShortVideo, TOTAL_FRAMES } from "./Short";
import { FPS } from "./timing";

export const ShortRoot: React.FC = () => (
  <>
    <Composition id="BreachZeroShort" component={ShortVideo} durationInFrames={TOTAL_FRAMES} fps={FPS} width={1080} height={1920} defaultProps={{ lang: "en" as const }} />
    <Composition id="BreachZeroShortHR" component={ShortVideo} durationInFrames={TOTAL_FRAMES} fps={FPS} width={1080} height={1920} defaultProps={{ lang: "hr" as const }} />
  </>
);
