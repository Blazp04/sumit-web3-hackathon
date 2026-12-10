import React from "react";
import { PitchRoot } from "./pitch/Root";

// Shared entry (src/index.ts). The pitch film lives in src/pitch/ and also has its own entry, src/pitch/index.ts.
export const Root: React.FC = () => <PitchRoot />;
