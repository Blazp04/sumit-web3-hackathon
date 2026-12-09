/**
 * The frame every Protection screen sits in: the page header with its actions, and the picker
 * that moves between everything Protection knows about (guarded contracts, watched contracts,
 * drills). One contract or session is on screen at a time, like a monitoring session was.
 */
import { BookOpen, ChevronDown, Eye, Play } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { Button, Drawer, ErrorNote, PageHeader, Skeleton, cx } from "../components/ui";
import { api, useApi, type MonitorSession } from "../lib/api";
import { plural, relTime } from "../lib/format";
import { useDemoMode } from "../lib/mode";
import { DISPLAY } from "../firewall/parts";
import type { DrillSession, FirewallStatus } from "../firewall/types";
import { WatchDrawer } from "../monitor/WatchDrawer";
import { drillPath, guardPath, monitorPath } from "./paths";

/* ------------------------------------------------------------------ what can be on screen */
export interface Subject { to: string; label: string; group: "Guarded" | "Watched" | "Drills"; t: string }

export function useSubjects() {
  const status = useApi<FirewallStatus>("/api/firewall/status", 5000);
  const sessions = useApi<MonitorSession[]>("/api/monitor/sessions", 5000);
  const drills = useApi<DrillSession[]>("/api/firewall/sessions", 8000);
  const dep = status.data?.attached ? status.data.deployment : null;
  const list: Subject[] = [
    ...(dep?.guards ?? []).map((g): Subject => ({ to: guardPath(g.address), label: `${g.name} · guarded`, group: "Guarded", t: "" })),
    ...(sessions.data ?? []).filter((s) => s.kind === "watch").map((s): Subject => ({
      to: monitorPath(s.id), group: "Watched", t: s.started_at ?? "",
      label: `${s.contracts[0]?.name || s.title} · ${s.status === "running" ? "watching" : `watched ${relTime(s.started_at)}`} · ${plural(s.alerts_total, "alert")}`,
    })),
    ...[
      ...(sessions.data ?? []).filter((s) => s.kind === "drill").map((s): Subject => ({
        to: monitorPath(s.id), group: "Drills", t: s.started_at ?? "",
        label: `Monitor drill · ${relTime(s.started_at)} · ${plural(s.alerts_total, "alert")}`,
      })),
      ...(drills.data ?? []).map((s): Subject => ({
        to: drillPath(s.id), group: "Drills", t: s.started_at ?? "",
        label: `Firewall drill · ${relTime(s.started_at)}${s.steps_total ? ` · ${s.steps_passed}/${s.steps_total} steps` : ""}`,
      })),
    ].sort((a, b) => b.t.localeCompare(a.t)),
  ];
  return { list, status, sessions, drills, loading: (!status.data && !status.error) || (!sessions.data && !sessions.error) || (!drills.data && !drills.error) };
}

/** Moves between guarded contracts, watched contracts and drills. */
export function SubjectPicker({ current }: { current: string }) {
  const nav = useNavigate();
  const { list } = useSubjects();
  if (list.length < 2) return null;
  const groups = (["Guarded", "Watched", "Drills"] as const).map((g) => [g, list.filter((s) => s.group === g)] as const).filter(([, l]) => l.length);
  return (
    <select
      value={list.some((s) => s.to === current) ? current : ""} onChange={(e) => e.target.value && nav(e.target.value)} aria-label="Contract or session"
      className="h-7.5 max-w-[220px] rounded-[8px] border border-line-strong bg-surface px-2 text-[12.5px] text-ink"
    >
      {!list.some((s) => s.to === current) && <option value="">Pick a contract or session</option>}
      {groups.map(([g, l]) => (
        <optgroup key={g} label={g}>
          {l.map((s) => <option key={s.to} value={s.to}>{s.label}</option>)}
        </optgroup>
      ))}
    </select>
  );
}

/* ------------------------------------------------------------------ header */
function RunDrill() {
  const nav = useNavigate();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false); };
    window.addEventListener("mousedown", close);
    return () => window.removeEventListener("mousedown", close);
  }, [open]);

  async function start(kind: "firewall" | "monitor") {
    setOpen(false);
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ id: string }>(kind === "monitor" ? "/api/monitor/drill" : "/api/firewall/drill");
      nav(kind === "monitor" ? monitorPath(res.id) : drillPath(res.id));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div ref={box} className="relative">
      <Button variant="primary" icon={<Play size={13} fill="currentColor" />} onClick={() => setOpen((v) => !v)} disabled={busy}>
        {busy ? "Starting" : "Run a drill"} <ChevronDown size={14} className="-mr-1 opacity-70" />
      </Button>
      {open && (
        <div className="absolute top-full right-0 z-30 mt-2 w-[300px] overflow-hidden rounded-[14px] border border-line bg-surface p-1.5 shadow-[0_12px_32px_rgba(0,0,0,0.14)]">
          <DrillOption title="Firewall drill" text="Each attack against the contract as written and with the guard. About a minute." onClick={() => start("firewall")} />
          <DrillOption title="Monitor drill" text="Normal traffic, then attacks, on a contract with no guard. The monitor raises alerts." onClick={() => start("monitor")} />
        </div>
      )}
      {error && <div className="absolute top-full right-0 z-30 mt-2 w-[300px]"><ErrorNote>{error}</ErrorNote></div>}
    </div>
  );
}

function DrillOption({ title, text, onClick }: { title: string; text: string; onClick: () => void }) {
  return (
    <button type="button" onClick={onClick} className="block w-full rounded-[10px] px-3 py-2.5 text-left hover:bg-sunken">
      <span className="block text-[13.5px] font-semibold">{title}</span>
      <span className="mt-0.5 block text-[12px] leading-snug text-muted">{text}</span>
    </button>
  );
}

const POINTS: { title: string; text: string }[] = [
  { title: "Watched", text: "The monitor reads every block of any contract and raises alerts. It sends nothing; the response is a plan for the contract's own operators." },
  { title: "Guarded", text: "The contract inherits the guard. The same detectors also run before a large call (the screener) and while an exit is held (the verdict service), and the guardian can pause one scope for a bounded time." },
  { title: "BreachZero can delay or block, not move or freeze", text: "After its delay anyone can release a hold, and a pause ends by itself. Small calls never touch BreachZero." },
];

function HowItWorks({ open, onClose }: { open: boolean; onClose: () => void }) {
  const status = useApi<FirewallStatus>(open ? "/api/firewall/status" : null);
  return (
    <Drawer open={open} onClose={onClose} title="How Protection works" width={680}>
      <div className="space-y-5">
        {POINTS.map((p, i) => (
          <div key={p.title} className="border-t-2 border-ink pt-3">
            <div className="font-mono text-[11px] text-faint">{String(i + 1).padStart(2, "0")}</div>
            <h3 className={cx(DISPLAY, "mt-1 text-[18px] leading-[1.2] tracking-[-0.02em]")}>{p.title}</h3>
            <p className="mt-1.5 text-[13px] leading-snug text-ink-2">{p.text}</p>
          </div>
        ))}
      </div>
      <h3 className="mt-8 mb-1 text-[14px] font-semibold">The guard's five layers</h3>
      {!status.data ? <Skeleton className="h-[190px]" /> : (
        <table className="w-full text-[13px]">
          <tbody>
            {status.data.layers.map((l) => (
              <tr key={l.layer} className="border-t border-line align-top">
                <td className="w-9 py-2.5"><span className="flex size-[22px] items-center justify-center rounded-[7px] bg-ink font-mono text-[11.5px] font-semibold text-on-ink">{l.layer}</span></td>
                <td className="py-2.5">
                  <div className="font-semibold">{l.name}</div>
                  <div className="mt-0.5 text-[12.5px] text-ink-2">{l.where}</div>
                  <div className="mt-0.5 text-[12px] text-muted">If it fails: {l.fails}</div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Drawer>
  );
}

/** The page header of every Protection screen, and what is under it. */
export function ProtectionShell({ children }: { children: ReactNode }) {
  const nav = useNavigate();
  // A drill deploys the demo contracts on a throwaway chain: it is part of the demo, not of production.
  const { demo } = useDemoMode();
  const [watch, setWatch] = useState(false);
  const [how, setHow] = useState(false);
  return (
    <div>
      <PageHeader
        eyebrow="Workspace" title="Protection"
        actions={
          <>
            <Button icon={<BookOpen size={15} />} onClick={() => setHow(true)} aria-label="How Protection works" title="How Protection works" />
            <Button icon={<Eye size={15} />} variant={demo ? undefined : "primary"} onClick={() => setWatch(true)}>Watch a contract</Button>
            {demo && <RunDrill />}
          </>
        }
      />
      {children}
      <WatchDrawer open={watch} onClose={() => setWatch(false)} onStarted={(sid) => { setWatch(false); nav(monitorPath(sid)); }} />
      <HowItWorks open={how} onClose={() => setHow(false)} />
    </div>
  );
}
