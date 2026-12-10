// Separate entry point for the vertical short, so it renders independently of the 16:9 pitch video.
import { registerRoot } from "remotion";
import { ShortRoot } from "./Root";

registerRoot(ShortRoot);
