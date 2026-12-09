import { ArrowLeft, Download, FastForward, RotateCcw } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { AnimatedMark } from "../components/Brand";
import { Button, Card, DiffBlock, Empty, ErrorNote, Pill, Segmented, Skeleton } from "../components/ui";
import { useApi, type RunDetail } from "../lib/api";
import { duration, exactTime, modeLabel } from "../lib/format";
import { eventsFromReport, initialRun, reduceAll, reduceRun, type FindingView, type RunState } from "../lib/run";
import { useEventFeed, useTick } from "../lib/useRunFeed";
import { FindingDrawer } from "../run/FindingDetail";
import { GuardTab } from "../run/Guard";
import { FindingsDock, FindingsRail, Narration, PhaseTrack, RunLog } from "../run/parts";
import { ReportTab } from "../run/Report";
import { Stage } from "../run/Stage";
import { Verdict } from "../run/Verdict";

type Tab = "summary" | "changes" | "guard" | "report";

export default function Run() {
  const { id = "" } = useParams();
  const [tab, setTab] = useState<Tab>("summary");
  const [openId, setOpenId] = useState<string | null>(null);
  const detail = useApi<RunDetail>(`/api/runs/${id}`);
  const summary = detail.data?.summary;
  const feed = useEventFeed<RunState>(`/api/runs/${id}`, initialRun, reduceRun);
  const { playback } = feed;
  // Runs made by the CLI have a report but no event log: draw their final state from the report.
  const fromReport = useMemo(
    () => (playback === "still" && !feed.hasEvents && detail.data?.report ? reduceAll(eventsFromReport(detail.data.report, summary?.mode ?? "tools")) : null),
    [playback, feed.hasEvents, detail.data?.report, summary?.mode],
  );
  const view = fromReport ?? feed.state;

  const [params, setParams] = useSearchParams();
  useEffect(() => {
    if (params.get("replay") && feed.canReplay) {
      setParams({}, { replace: true });
      feed.replay();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [feed.canReplay]);

  const moving = playback === "live" || playback === "replay";
  useTick(moving, 200);

  // When a live run ends, fetch the written report (verdict, diff, limitations).
  const ended = view.status === "finished" || view.status === "failed";
  useEffect(() => {
    if (playback === "still" && ended) detail.reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [playback, ended]);

  if (detail.error && !detail.data) {
    return (
      <div>
        <BackLink />
        <ErrorNote>This audit could not be loaded: {detail.error}</ErrorNote>
      </div>
    );
  }

  const interrupted = summary?.status === "failed" && view.status !== "failed" && playback === "still";
  const status = interrupted ? "failed" : view.status === "waiting" ? (summary?.status ?? "waiting") : view.status;
  const done = playback === "still" && (status === "finished" || status === "failed");
  const elapsed = view.startedAt ? (done ? (view.endedAt ?? view.lastT) : feed.now()) - view.startedAt : 0;
  const open: FindingView | null = view.findings.find((f) => f.id === openId) ?? null;
  const report = detail.data?.report ?? null;
  const diff = detail.data?.diff ?? [];
  // Runs from before the guard phase have no guard, and then there is no tab for it.
  const guard = report?.guard ?? null;

  const started = summary?.started_at ? `Started ${exactTime(summary.started_at)}` : undefined;

  // On a screen that can hold it ("fit"), the whole view is one fixed frame: header, verdict, then a
  // body that takes the remaining height. The stage flexes, and the lists on the right scroll inside.
  return (
    <div className="fit:flex fit:h-full fit:flex-col">
      <div className="mb-3.5 flex shrink-0 flex-wrap items-center justify-between gap-x-6 gap-y-3">
        {/* The basis keeps the title readable: when the tabs and buttons do not fit beside it they wrap below. */}
        <div className="min-w-0 flex-1 basis-[300px]">
          <div className="flex items-center gap-3">
            <Link to="/audits" aria-label="Back to audits" title="Back to audits" className="flex size-8 shrink-0 items-center justify-center rounded-full border border-line-strong bg-surface text-ink-2 transition-colors hover:border-ink hover:text-ink">
              <ArrowLeft size={16} />
            </Link>
            <h1 className="truncate text-[26px] leading-8 font-bold tracking-[-0.03em]">{summary?.target ?? view.target ?? "Audit"}</h1>
            {playback === "replay" && <Pill tone="live" pulse>Replaying</Pill>}
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 pl-11 text-[13px] text-muted">
            {summary ? <span>{modeLabel[summary.mode]}</span> : <Skeleton className="h-4 w-24" />}
            <Dot />
            <span className="font-mono text-[12.5px] tabular-nums" title={started}>{duration(elapsed)}</span>
            {started && <span className="hidden items-center gap-x-2.5 2xl:flex"><Dot />{started}</span>}
            {summary?.mode === "scripted" && (
              <span className="pl-1.5 text-[12.5px] text-faint" title="The agents follow a playbook written in advance for this sample. Builds, deployments, tool runs, tests and evidence checks are executed for real.">
                Agents follow a pre-written playbook. Builds, tool runs and tests are real.
              </span>
            )}
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {done && (
            <Segmented<Tab>
              value={tab} onChange={setTab}
              options={[
                { id: "summary", label: "Summary" },
                { id: "changes", label: "Changes", count: diff.length ? diff.reduce((n, d) => n + d.added + d.removed, 0) : undefined, disabled: !report },
                ...(guard ? [{ id: "guard" as const, label: "Firewall guard", count: guard.measurement ? `${guard.measurement.exploits.blocked ?? 0}/${guard.measurement.exploits.total ?? 0}` : undefined }] : []),
                { id: "report", label: "Report", disabled: !report },
              ]}
            />
          )}
          {playback === "replay" && <Button icon={<FastForward size={15} />} onClick={feed.skip}>Skip to result</Button>}
          {feed.canReplay && <Button icon={<RotateCcw size={15} />} onClick={() => { setTab("summary"); feed.replay(); }}>Replay</Button>}
          {done && report && (
            <a href={`/api/runs/${id}/report.html`} target="_blank" rel="noreferrer">
              <Button icon={<Download size={15} />}>HTML report</Button>
            </a>
          )}
        </div>
      </div>

      {done && <Verdict view={view} status={status} error={view.error ?? summary?.error ?? null} elapsed={elapsed} />}

      {(tab === "summary" || !done) && (
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_360px] fit:min-h-0 fit:flex-1 fit:grid-rows-[minmax(0,1fr)]">
          <Card className="min-w-0 overflow-hidden fit:flex fit:min-h-0 fit:flex-col">
            <div className="shrink-0">
              <PhaseTrack view={view} elapsed={elapsed} running={status === "running" || playback === "replay"} />
            </div>
            <div className="border-t border-line fit:min-h-0 fit:flex-1">
              {playback === "loading" ? (
                <div className="flex h-[492px] items-center justify-center fit:h-full">
                  <span className="flex size-[88px] items-center justify-center rounded-[22px] bg-ink">
                    <AnimatedMark size={76} label="Loading audit" />
                  </span>
                </div>
              ) : <Stage view={view} now={feed.now} live={moving} elapsed={elapsed} />}
            </div>
            <div className="xl:hidden">
              <FindingsDock view={view} onOpen={(f) => setOpenId(f.id)} />
            </div>
            <Narration view={view} now={feed.now} ticking={moving} />
          </Card>
          <div className="flex min-h-0 min-w-0 flex-col gap-4">
            <FindingsRail view={view} onOpen={(f) => setOpenId(f.id)} />
            <RunLog view={view} done={done} className="max-h-[440px] fit:max-h-none fit:min-h-[200px] fit:flex-1" />
          </div>
        </div>
      )}

      {done && tab === "changes" && <div className="scroll-thin fit:-mr-3 fit:min-h-0 fit:flex-1 fit:overflow-y-auto fit:pr-3"><Changes view={view} detail={detail.data!} /></div>}
      {done && tab === "guard" && guard && <div className="scroll-thin fit:-mr-3 fit:min-h-0 fit:flex-1 fit:overflow-y-auto fit:pr-3"><GuardTab guard={guard} /></div>}
      {done && tab === "report" && report && <div className="scroll-thin fit:-mr-3 fit:min-h-0 fit:flex-1 fit:overflow-y-auto fit:pr-3"><ReportTab view={view} detail={detail.data!} /></div>}

      <FindingDrawer runId={id} finding={open} onClose={() => setOpenId(null)} />
    </div>
  );
}

const Dot = () => <span className="text-faint">·</span>;

function BackLink() {
  return (
    <Link to="/audits" className="mb-4 inline-flex items-center gap-1.5 text-[13px] text-muted hover:text-ink">
      <ArrowLeft size={14} /> Audits
    </Link>
  );
}

function Changes({ view, detail }: { view: RunState; detail: RunDetail }) {
  const fixes = view.reports.filter((r) => r.agent === "remediator");
  const summaries = detail.report?.iterations.filter((i) => i.remediation_summary) ?? [];
  if (!detail.diff.length)
    return (
      <Card>
        <Empty title="No source changes">This run ended on the version it started with, so there is nothing to compare.</Empty>
      </Card>
    );
  return (
    <div className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,1fr)_340px]">
      <div className="min-w-0 space-y-5">
        {detail.diff.map((d) => (
          <div key={d.file}>
            <div className="mb-2 flex items-baseline gap-3">
              <span className="font-mono text-[13px] font-medium">{d.file}</span>
              <span className="text-[12.5px] text-muted">{d.from} → {d.to}</span>
              <span className="font-mono text-[12px] text-ok">+{d.added}</span>
              <span className="font-mono text-[12px] text-bad">−{d.removed}</span>
            </div>
            <DiffBlock lines={d.lines} />
          </div>
        ))}
      </div>
      <div>
        <h2 className="mb-3 text-[14px] font-semibold">What the remediation agent changed</h2>
        {fixes.length === 0 && summaries.map((i) => <p key={i.iteration} className="mb-3 text-[13px] text-ink-2">{i.remediation_summary}</p>)}
        {fixes.map((r, i) => (
          <div key={i} className="mb-5">
            <p className="mb-3 text-[13px] leading-relaxed text-ink-2">{r.summary}</p>
            <ul className="space-y-2">
              {r.changes?.map((c) => (
                <li key={c.finding_id + c.change} className="panel rounded-[10px] px-3.5 py-2.5">
                  <div className="font-mono text-[11.5px] text-muted">{c.finding_id}</div>
                  <div className="mt-0.5 text-[13px] font-medium">{c.change}</div>
                  <div className="mt-0.5 text-[12.5px] text-muted">{c.rationale}</div>
                </li>
              ))}
            </ul>
            {r.notes && <p className="mt-3 text-[12.5px] text-muted">{r.notes}</p>}
          </div>
        ))}
        <p className="text-[12px] text-muted">The remediation agent can write only under src/. It cannot edit any test.</p>
      </div>
    </div>
  );
}
