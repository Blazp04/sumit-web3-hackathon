// Beat grid for the short. beats.json is written by music.mjs, so the pulses and flashes
// below always land on the hits that are actually in the soundtrack.
import beats from "./beats.json";

export const FPS = 30;
export const BPM = beats.bpm;
/** Frames per beat (14.0625 at 128 BPM). */
export const FPB = (60 / BPM) * FPS;
export const beatF = (beat: number) => Math.round(beat * FPB);
export const barF = (bar: number, beat = 0) => beatF(bar * 4 + beat);
export const TOTAL_FRAMES = Math.ceil(beats.lengthSeconds * FPS);
export const FINAL_BAR = beats.finalBar;

const uniq = (xs: number[]) => [...new Set(xs.map(beatF))].sort((a, b) => a - b);
export const KICKS = uniq(beats.kicks);
export const IMPACTS = uniq(beats.impacts);
export const STABS = uniq(beats.stabs);

/** Frames since the latest event at or before `f`, or Infinity. */
export const since = (events: number[], f: number) => {
  let best = Infinity;
  for (const e of events) {
    if (e > f) break;
    best = f - e;
  }
  return best;
};

/** Scene-relative frame of a beat, for a scene that starts on `bar`. */
export const beatsFrom = (bar: number) => (beat: number) => barF(bar, beat) - barF(bar);
