/**
 * One drill: live while it runs, replayable afterwards from its recorded events. The header says
 * where the drill is and how it went; "Story" walks the steps, "Results" is the drill's own summary.
 */
import { ArrowLeft, FastForward, LocateFixed, RotateCcw, ShieldCheck, Square } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Button, Card, Empty, ErrorNote, Pill, Segmented, Skeleton, cx } from "../components/ui";
import { api, useApi } from "../lib/api";
import { clock, exactTime, plural, relTime } from "../lib/format";
import { useTick } from "../lib/useRunFeed";
import { Finale } from "./Finale";
import { doneSteps, failedSteps, type DrillState, type StepView } from "./model";
import { TILE } from "./parts";
import { ActTrack, Story } from "./Story";
import { StepStrip, TimelineStory, type View } from "./Timeline";
import { useDemoMode } from "../lib/mode";
import type { DrillSession as SessionRow } from "./types";
import { useDrillFeed, type DrillFeed } from "./useDrillFeed";
import { PROTECTION } from "../protection/paths";

type Tab = "story" | "results";

function StatusPill({ s, playback, row }: { s: DrillState; playback: DrillFeed["playback"]; row: SessionRow | undefined }) {
  if (playback === "loading") return null;
  if (playback === "live") return <Pill tone="live" pulse>Running</Pill>;
  if (playback === "replay") return <Pill tone="live" pulse>Replaying</Pill>;
  if (s.status === "failed") return <Pill tone="bad">Could not run</Pill>;
  if (s.result) {
    const failed = s.result.stepsTotal - s.result.stepsPassed;
    if (failed > 0) return <Pill tone="bad">{plural(failed, "step")} not as expected</Pill>;
    if (s.result.stopped) return <Pill tone="warn">Stopped early</Pill>;
    // Every step went as planned: lead with what that means, the attacks were stopped.
    const tried = (s.result.summary?.exploits ?? []).filter((x) => x.guarded?.status);
    const blocked = tried.filter((x) => x.blocked).length;
    return (
      <span className="inline-flex h-[22px] items-center gap-1.5 rounded-[6px] bg-brand px-2 text-[11.5px] font-semibold whitespace-nowrap text-on-brand">
        <ShieldCheck size={12} strokeWidth={2.5} />
        {tried.length ? (blocked === tried.length ? `All ${tried.length} attacks stopped` : `${blocked} of ${tried.length} attacks stopped`) : "Attacks stopped"}
      </span>
    );
  }
  if (row?.status === "failed") return <Pill tone="bad">Interrupted</Pill>;
  return <Pill>Ended</Pill>;
}

export function DrillSession({ id }: { id: string }) {
  const base = `/api/firewall/sessions/${id}`;
  const detail = useApi<{ summary: SessionRow }>(base);
  const feed = useDrillFeed(base);
  const { state: s, playback } = feed;
  const [tab, setTab] = useState<Tab>("story");
  // The step the reader chose. While nothing is chosen the view follows the drill.
  const [picked, setPicked] = useState<string | null>(null);
  const top = useRef<HTMLDivElement>(null);
  const moving = playback === "live" || playback === "replay";
  // In Demo mode the drill is told as a timeline, like a monitoring session, without its acts.
  const { demo: timeline } = useDemoMode();
  // The steps the timeline list has on screen, framed in the strip above it.
  const [view, setView] = useState<View>(null);
  useTick(playback === "live", 500);

  const row = detail.data?.summary;
  const finished = s.status === "finished" && !!s.result?.summary;

  // A drill that has just ended, and a finished one that has just been opened, lead with the results.
  useEffect(() => {
    if (playback !== "still") return;
    detail.reload();
    setTab(finished ? "results" : "story");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [playback]);

  const following = moving && picked === null;
  const chosen = picked ? s.steps.find((st) => st.id === picked) : undefined;
  const selected: StepView | null = chosen ?? (moving ? (s.steps.find((st) => st.id === s.running) ?? s.steps.at(-1)) : (failedSteps(s)[0] ?? s.steps[0])) ?? null;

  const pick = useCallback((stepId: string) => {
    setPicked(stepId);
    setTab("story");
    // Where the page scrolls (any window too small for the fixed frame) the step can be out of sight: bring it back.
    if (!window.matchMedia("(min-width: 80rem) and (min-height: 48rem)").matches) requestAnimationFrame(() => top.current?.scrollIntoView({ block: "start", behavior: "smooth" }));
  }, []);

  // Up and down walk the steps in order, as they do through the alerts of a monitoring session.
  useEffect(() => {
    if (tab !== "story") return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      if (e.target instanceof HTMLElement && ["INPUT", "TEXTAREA", "SELECT"].includes(e.target.tagName)) return;
      if (document.querySelector('[role="dialog"]')) return;
      const i = selected ? s.steps.findIndex((st) => st.id === selected.id) : -1;
      const next = s.steps[Math.max(0, Math.min(s.steps.length - 1, i + (e.key === "ArrowDown" ? 1 : -1) * (timeline ? -1 : 1)))];
      if (!next) return;
      e.preventDefault();
      setPicked(next.id);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  if (detail.error && !detail.data && playback !== "loading" && !feed.hasEvents) {
    return (
      <div>
        <BackLink />
        <ErrorNote>{detail.status === 404 ? "There is no drill with this id on this server." : `This drill could not be loaded: ${detail.error}`}</ErrorNote>
      </div>
    );
  }

  const done = doneSteps(s).length;
  const total = s.result?.stepsTotal ?? (playback === "replay" ? row?.steps_total : null) ?? null;
  const elapsed = playback === "live" && s.t0 ? Date.now() / 1000 - s.t0 : feed.elapsed;
  const interrupted = playback === "still" && !s.result && s.status !== "failed" && row?.status === "failed";

  return (
    <div className="fit:-mb-13 fit:flex fit:h-[calc(100vh-56px)] fit:flex-col">
      <div className="mb-3.5 flex shrink-0 flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <div className="min-w-0 flex-1 basis-[280px]">
          <div className="flex items-center gap-3">
            <Link to={PROTECTION} aria-label="Back to Protection" title="Back to Protection" className="flex size-8 shrink-0 items-center justify-center rounded-full border border-line-strong bg-surface text-ink-2 transition-colors hover:border-ink hover:text-ink">
              <ArrowLeft size={16} />
            </Link>
            <h1 className="truncate text-[26px] leading-8 font-bold tracking-[-0.03em]">{row?.title ?? "Firewall drill"}</h1>
            <StatusPill s={s} playback={playback} row={row} />
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 pl-11 text-[13px] text-muted">
            <span title="The drill starts its own local chain and throws it away afterwards. The transactions are real; the contracts are written for the demo.">Its own sandbox chain, demo contracts</span>
            {row?.started_at && <span className="flex items-center gap-x-2.5"><Dot /><span title={exactTime(row.started_at)}>started {relTime(row.started_at)}</span></span>}
            {s.t0 !== null && playback !== "replay" && <span className="flex items-center gap-x-2.5"><Dot /><span className="font-mono text-[12.5px] tabular-nums">{clock(elapsed)}</span></span>}
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          {finished && playback === "still" && (
            <Segmented<Tab> value={tab} onChange={setTab} options={[{ id: "results", label: "Results" }, { id: "story", label: "Story", count: s.steps.length }]} />
          )}
          {moving && !following && <Button icon={<LocateFixed size={15} />} onClick={() => setPicked(null)}>Follow the drill</Button>}
          {playback === "replay" && <Button icon={<FastForward size={15} />} onClick={feed.skip}>Skip to the end</Button>}
          {feed.canReplay && s.steps.length > 0 && <Button icon={<RotateCcw size={15} />} onClick={() => { setPicked(null); setTab("story"); feed.replay(); }}>Replay</Button>}
          {playback === "live" && (
            <Button icon={<Square size={12} fill="currentColor" />} onClick={() => api.post(`${base}/stop`).catch(() => {})} title="Stop: the drill ends after the step it is in">Stop</Button>
          )}
        </div>
      </div>

      {s.error && <div className="mb-3 shrink-0"><ErrorNote><span className="font-semibold">The drill could not run.</span> <span className="wrap-anywhere">{s.error}</span></ErrorNote></div>}
      {interrupted && <div className="mb-3 shrink-0"><ErrorNote><span className="font-semibold">This drill did not finish.</span> {row?.error ?? "Its process ended before the last step."}</ErrorNote></div>}

      {playback === "loading" ? (
        <Skeleton className="h-[420px] rounded-(--radius-card)" />
      ) : !feed.hasEvents && playback === "still" ? (
        <Card><Empty title="Nothing was recorded for this drill">It ended before its first event. Start a new one from Protection.</Empty></Card>
      ) : !moving && s.steps.length === 0 ? (
        // Ended before its first step: the notes above say why, and there is no story to show.
        !s.error && !interrupted ? <Card><Empty title="This drill ended before its first step">Start a new one from Protection.</Empty></Card> : null
      ) : tab === "results" && finished ? (
        <div className="scroll-thin fit:-mr-3 fit:min-h-0 fit:flex-1 fit:overflow-y-auto fit:pr-3">
          <Finale s={s} elapsed={feed.elapsed} onOpenStep={pick} />
        </div>
      ) : (
        <>
          <div ref={top} className={cx(TILE, "mb-3 flex shrink-0 scroll-mt-4 flex-wrap items-center gap-x-6 gap-y-2 px-5 py-3")}>
            <div className="min-w-0 flex-1 basis-[420px]">
              {timeline ? (s.steps.length ? <StepStrip s={s} moving={moving} selected={selected?.id ?? null} onPick={pick} view={tab === "story" ? view : null} /> : <span className="text-[13px] text-muted">{s.setup ?? "Starting"}</span>) : s.acts.length ? <ActTrack s={s} moving={moving} selectedAct={selected?.act ?? null} onJump={(act) => { const first = s.steps.find((st) => st.act === act); if (first) pick(first.id); }} /> : <span className="text-[13px] text-muted">{s.setup ?? "Starting"}</span>}
            </div>
            <Progress s={s} done={done} total={total} moving={moving} />
          </div>
          {timeline
            ? <TimelineStory s={s} selected={selected} onPick={pick} follow={following} moving={moving} onView={setView} />
            : <Story s={s} selected={selected} onPick={pick} follow={following} moving={moving} />}
        </>
      )}
    </div>
  );
}

/** How far the drill is: steps reported, and how many went as expected. */
function Progress({ s, done, total, moving }: { s: DrillState; done: number; total: number | null; moving: boolean }) {
  const failed = failedSteps(s).length;
  return (
    <div className="flex shrink-0 items-center gap-3 text-[12.5px]">
      <span className="font-mono tabular-nums">
        <span className="font-semibold text-ink">{done}</span>
        <span className="text-muted">{total ? ` of ${total} steps` : done === 1 ? " step" : " steps"}</span>
      </span>
      {failed > 0 ? (
        <span className="inline-flex h-[22px] items-center rounded-[6px] bg-bad px-2 text-[11.5px] font-semibold whitespace-nowrap text-on-status">{failed} not as expected</span>
      ) : done > 0 ? (
        <span className="text-muted">all as expected{moving ? " so far" : ""}</span>
      ) : null}
    </div>
  );
}

const Dot = () => <span className="text-faint">·</span>;

function BackLink() {
  return (
    <Link to={PROTECTION} className="mb-4 inline-flex items-center gap-1.5 text-[13px] text-muted hover:text-ink">
      <ArrowLeft size={14} /> Protection
    </Link>
  );
}
