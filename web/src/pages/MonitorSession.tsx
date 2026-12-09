import { FastForward, RotateCcw, Square } from "lucide-react";
import { useEffect } from "react";
import { Navigate, useParams } from "react-router-dom";
import { Button, ErrorNote, Skeleton } from "../components/ui";
import { api, useApi, type Alert, type MonitorSession } from "../lib/api";
import { useEventFeed } from "../lib/useRunFeed";
import type { FirewallStatus } from "../firewall/types";
import { buildView, initialMon, reduceMon, type MonState } from "../monitor/model";
import { Story } from "../monitor/Story";
import { PROTECTION, monitorPath } from "../protection/paths";
import { ProtectionShell, SubjectPicker } from "../protection/Shell";

/** `/protection/monitor/:id`: one monitoring session, a drill or a watch, live or replayed. The picker moves to any other contract or session. */
export default function MonitorSessionPage() {
  const { id } = useParams();
  const sessions = useApi<MonitorSession[]>("/api/monitor/sessions", 4000);
  if (!id) return <Navigate to={PROTECTION} replace />;

  return (
    <ProtectionShell>
      {sessions.error && !sessions.data && <div className="mb-3"><ErrorNote>Sessions could not be loaded: {sessions.error}</ErrorNote></div>}
      {!sessions.data && !sessions.error ? <Skeleton className="h-40 rounded-2xl" /> : (
        <Session key={id} id={id} sessions={sessions.data ?? []} onChanged={sessions.reload} />
      )}
    </ProtectionShell>
  );
}

function Session({ id, sessions, onChanged }: { id: string; sessions: MonitorSession[]; onChanged: () => void }) {
  const meta = sessions.find((s) => s.id === id);
  const detail = useApi<{ summary: MonitorSession; alerts: Alert[] }>(`/api/monitor/sessions/${id}`);
  const feed = useEventFeed<MonState>(`/api/monitor/sessions/${id}`, initialMon, reduceMon);
  const fw = useApi<FirewallStatus>("/api/firewall/status", 15000);

  useEffect(() => {
    if (feed.playback === "still") {
      detail.reload();
      onChanged();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [feed.playback]);

  const summary = detail.data?.summary ?? meta;
  if (!summary) {
    return (
      <div>
        {detail.error ? <ErrorNote>{detail.status === 404 ? "There is no monitoring session with this id on this server." : `This session could not be loaded: ${detail.error}`}</ErrorNote> : <Skeleton className="h-40 rounded-2xl" />}
      </div>
    );
  }

  const v = buildView(id, summary, feed.state, detail.data?.alerts, feed.playback, feed.hasEvents);
  // The same contract can be watched here and guarded by the attached deployment.
  const dep = fw.data?.attached ? fw.data.deployment : null;
  const guarded = summary.kind === "watch" && !!dep && dep.chain_id === summary.chain_id && !!v.address && dep.guards.some((g) => g.address.toLowerCase() === v.address!.toLowerCase());

  const controls = (
    <>
      {feed.playback === "replay" && <Button size="sm" icon={<FastForward size={13} />} onClick={feed.skip}>Skip to the end</Button>}
      {feed.canReplay && <Button size="sm" icon={<RotateCcw size={13} />} onClick={feed.replay}>Replay</Button>}
      {feed.playback === "live" && summary.kind === "watch" && (
        <Button size="sm" icon={<Square size={11} fill="currentColor" />} onClick={() => api.post(`/api/monitor/sessions/${id}/stop`).catch(() => {})}>Stop</Button>
      )}
      <SubjectPicker current={monitorPath(id)} />
    </>
  );

  return (
    <div>
      {summary.error && <div className="mb-3"><ErrorNote>{summary.error}</ErrorNote></div>}
      <Story v={v} controls={controls} level={guarded ? "guarded" : "watched"} />
    </div>
  );
}
