/**
 * A drill's events and where the page is in them.
 *
 * `useEventFeed` brings the events in (history first, then the live stream). The state on screen
 * is always the same reducer folded over a prefix of that log: all of it while the drill runs or
 * once it is over, a growing part of it during a replay. The replay keeps its own pace because a
 * drill is told to an audience: it rests on every result long enough to be read, where the
 * shared replay would run all 40 steps in a few seconds.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { BzEvent } from "../lib/api";
import { useEventFeed } from "../lib/useRunFeed";
import { initialDrill, reduceDrill, type DrillState } from "./model";

/** Seconds. Nothing in a replay waits longer than this, */
const MAX_GAP = 1.2;
/** except after these events, which stay up long enough to be read. */
const REST: Record<string, number> = { "drill.result": 1.6, "drill.act": 1.2 };

const noEvents = (): BzEvent[] => [];
const collect = (log: BzEvent[], ev: BzEvent): BzEvent[] => [...log, ev];

export interface DrillFeed {
  state: DrillState;
  /** live: the drill is running. replay: a recording is being played. still: everything is on screen. */
  playback: "loading" | "live" | "replay" | "still";
  hasEvents: boolean;
  canReplay: boolean;
  replay: () => void;
  skip: () => void;
  /** Seconds between the first event and the last one on screen, on the drill's own clock. */
  elapsed: number;
}

export function useDrillFeed(base: string | null): DrillFeed {
  const feed = useEventFeed<BzEvent[]>(base, noEvents, collect);
  const events = feed.state;
  // How many events are on screen during a replay; null when all of them are.
  const [cursor, setCursor] = useState<number | null>(null);
  const timer = useRef<number | undefined>(undefined);
  const log = useRef(events);
  log.current = events;

  const stop = () => {
    if (timer.current) window.clearTimeout(timer.current);
    timer.current = undefined;
  };

  useEffect(() => {
    setCursor(null);
    return stop;
  }, [base]);

  const skip = useCallback(() => {
    stop();
    setCursor(null);
  }, []);

  const replay = useCallback(() => {
    const evs = log.current;
    if (!evs.length) return;
    stop();
    let i = 0;
    const step = () => {
      // Show the next event and any that share its moment, stopping on one the reader should rest on.
      const t = evs[i].t;
      do i++;
      while (i < evs.length && evs[i].t - t < 0.05 && !(evs[i - 1].type in REST));
      if (i >= evs.length) return setCursor(null);
      setCursor(i);
      const gap = Math.max(REST[evs[i - 1].type] ?? 0, Math.min(evs[i].t - evs[i - 1].t, MAX_GAP));
      timer.current = window.setTimeout(step, Math.max(gap * 1000, 30));
    };
    step();
  }, []);

  const shown = cursor === null ? events : events.slice(0, cursor);
  const state = useMemo(() => shown.reduce(reduceDrill, initialDrill()), [events, cursor]);
  const elapsed = shown.length ? shown[shown.length - 1].t - shown[0].t : 0;

  return {
    state,
    playback: cursor !== null ? "replay" : feed.playback,
    hasEvents: events.length > 0,
    canReplay: events.length > 0 && feed.playback === "still" && cursor === null,
    replay, skip, elapsed,
  };
}
