import { useCallback, useEffect, useRef, useState } from "react";
import { api, type BzEvent } from "./api";

const REPLAY_SPEED = 7; // event time runs this much faster than wall time
const REPLAY_MAX_GAP = 1.7; // seconds of wall time: long tool runs are shortened to this

export interface EventFeed<S> {
  state: S;
  /** live: following something still running. replay: re-playing a recording. still: showing the final state. */
  playback: "loading" | "live" | "replay" | "still";
  hasEvents: boolean;
  canReplay: boolean;
  replay: () => void;
  skip: () => void;
  /** Current time on the recording's own clock, in seconds (follows the replay while replaying). */
  now: () => number;
}

/**
 * Follow an event log served at `${base}/events` (history) and `${base}/stream` (live tail),
 * folding events into state with `reduce`. The same reducer drives live view, final state and replay.
 */
export function useEventFeed<S>(base: string | null, initial: () => S, reduce: (s: S, ev: BzEvent) => S): EventFeed<S> {
  const [state, setState] = useState<S>(initial);
  const [playback, setPlayback] = useState<EventFeed<S>["playback"]>("loading");
  const [hasEvents, setHasEvents] = useState(false);
  const events = useRef<BzEvent[]>([]);
  const cur = useRef<S>(state);
  const timer = useRef<number | undefined>(undefined);
  const anchor = useRef({ wall: 0, t: 0, next: 0 });
  const fns = useRef({ initial, reduce });
  fns.current = { initial, reduce };

  const stopTimer = () => {
    if (timer.current) window.clearTimeout(timer.current);
    timer.current = undefined;
  };
  const fold = (evs: BzEvent[]) => evs.reduce(fns.current.reduce, fns.current.initial());

  useEffect(() => {
    let closed = false;
    let source: EventSource | null = null;
    events.current = [];
    cur.current = fns.current.initial();
    setState(cur.current);
    setHasEvents(false);
    stopTimer();
    if (!base) {
      setPlayback("still");
      return;
    }
    setPlayback("loading");

    api
      .get<{ events: BzEvent[]; closed: boolean }>(`${base}/events`)
      .then((res) => {
        if (closed) return;
        events.current = res.events;
        setHasEvents(res.events.length > 0);
        cur.current = fold(res.events);
        setState(cur.current);
        if (res.closed) {
          setPlayback("still");
          return;
        }
        setPlayback("live");
        const last = res.events.length ? res.events[res.events.length - 1].seq : -1;
        source = new EventSource(`${base}/stream?after=${last}`);
        source.onmessage = (m) => {
          const ev = JSON.parse(m.data) as BzEvent;
          const have = events.current;
          if (have.length && ev.seq <= have[have.length - 1].seq) return; // already applied (reconnect)
          have.push(ev);
          setHasEvents(true);
          cur.current = fns.current.reduce(cur.current, ev);
          setState(cur.current);
        };
        source.addEventListener("end", () => {
          source?.close();
          setPlayback("still");
        });
      })
      .catch(() => !closed && setPlayback("still"));

    return () => {
      closed = true;
      source?.close();
      stopTimer();
    };
  }, [base]);

  const skip = useCallback(() => {
    stopTimer();
    cur.current = fold(events.current);
    setState(cur.current);
    setPlayback("still");
  }, []);

  const replay = useCallback(() => {
    const evs = events.current;
    if (!evs.length) return;
    stopTimer();
    let i = 0;
    cur.current = fns.current.initial();
    setPlayback("replay");
    const step = () => {
      // Apply this event and any that share (almost) the same moment, so bursts land together.
      const t = evs[i].t;
      while (i < evs.length && evs[i].t - t < 0.05) cur.current = fns.current.reduce(cur.current, evs[i++]);
      setState(cur.current);
      if (i >= evs.length) {
        setPlayback("still");
        return;
      }
      const gap = Math.min((evs[i].t - t) / REPLAY_SPEED, REPLAY_MAX_GAP);
      anchor.current = { wall: performance.now(), t, next: evs[i].t };
      timer.current = window.setTimeout(step, Math.max(gap * 1000, 30));
    };
    step();
  }, []);

  const playbackRef = useRef(playback);
  playbackRef.current = playback;
  const now = useCallback(() => {
    if (playbackRef.current === "live") return Date.now() / 1000;
    if (playbackRef.current === "replay") {
      // A shortened wait still sweeps across the real duration, so timers read true.
      const a = anchor.current;
      const real = a.next - a.t;
      const shown = Math.min(real / REPLAY_SPEED, REPLAY_MAX_GAP);
      const waited = (performance.now() - a.wall) / 1000;
      return a.t + (shown > 0 ? Math.min(waited / shown, 1) * real : 0);
    }
    const evs = events.current;
    return evs.length ? evs[evs.length - 1].t : 0;
  }, []);

  return { state, playback, hasEvents, canReplay: hasEvents && playback === "still", replay, skip, now };
}

/** Re-render on an interval while `active`, for elapsed-time displays. */
export function useTick(active: boolean, ms = 200): void {
  const [, set] = useState(0);
  useEffect(() => {
    if (!active) return;
    const id = window.setInterval(() => set((n) => n + 1), ms);
    return () => window.clearInterval(id);
  }, [active, ms]);
}
