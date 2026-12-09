import { ArrowLeft, ArrowRight, LayoutGrid, Plus, ScanSearch, Settings as SettingsIcon, Shield } from "lucide-react";
import { Link, useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { Mark } from "../components/Brand";
import { cx } from "../components/ui";

/**
 * Not-found screen. Editorial (A) by default; the other designs stay reachable with ?v=b|c.
 */
type Variant = "a" | "b" | "c";

const PLACES = [
  { to: "/", label: "Dashboard", hint: "Overview of audits and monitoring", icon: LayoutGrid },
  { to: "/audits", label: "Audits", hint: "Every audit run and its findings", icon: ScanSearch },
  { to: "/protection", label: "Protection", hint: "Watched and guarded contracts, drills", icon: Shield },
  { to: "/settings", label: "Settings", hint: "Toolchain and AI agents", icon: SettingsIcon },
];

export default function NotFound() {
  const [params] = useSearchParams();
  const v = (["a", "b", "c"].includes(params.get("v") ?? "") ? params.get("v") : "a") as Variant;
  const path = useLocation().pathname;
  return (
    <>
      {v === "a" && <Editorial path={path} />}
      {v === "b" && <ScanReport path={path} />}
      {v === "c" && <Radar404 path={path} />}
    </>
  );
}

function BackButton({ className }: { className?: string }) {
  const nav = useNavigate();
  return (
    <button
      onClick={() => nav(-1)}
      className={cx("inline-flex h-10 items-center gap-2 rounded-[10px] border border-line-strong bg-surface px-4 text-[13.5px] font-medium transition-colors hover:border-ink", className)}
    >
      <ArrowLeft size={15} /> Go back
    </button>
  );
}

function HomeButton() {
  return (
    <Link to="/" className="inline-flex h-10 items-center gap-2 rounded-[10px] bg-brand px-4 text-[13.5px] font-semibold text-on-brand transition-colors hover:bg-brand-strong">
      Back to dashboard <ArrowRight size={15} />
    </Link>
  );
}

/* ------------------------------------------------------------------ A: big type, centered */
function Editorial({ path }: { path: string }) {
  return (
    <div className="flex min-h-[calc(100vh-140px)] flex-col items-center justify-center py-10 text-center">
      <div className="label-micro text-muted">Error · 404</div>
      <h1 className="mt-4 font-display text-[clamp(120px,18vw,220px)] leading-[0.82] font-extrabold tracking-[-0.06em] text-ink">
        4<span className="relative inline-block">
          <span className="text-brand [-webkit-text-stroke:3px_var(--color-ink)]">0</span>
        </span>4
      </h1>
      <p className="mt-8 max-w-xl text-[26px] leading-tight font-bold tracking-[-0.03em]">This page slipped through the audit.</p>
      <p className="mt-2 max-w-xl text-[14.5px] text-muted">
        There is nothing at <code className="rounded-md bg-ink/[0.06] px-1.5 py-0.5 font-mono text-[13px] text-ink">{path}</code>. The link may be old, or the
        audit it pointed to was removed.
      </p>
      <div className="mt-7 flex gap-2.5">
        <HomeButton />
        <BackButton />
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ B: framed like a finding */
function ScanReport({ path }: { path: string }) {
  const lines: [string, string, string?][] = [
    ["$", `breachzero resolve ${path}`],
    ["›", "matching route against 7 known screens", "text-on-ink/60"],
    ["›", "checking audit runs and monitoring sessions", "text-on-ink/60"],
    ["✕", "no match: 404 NOT_FOUND", "text-bad"],
  ];
  return (
    <div className="flex min-h-[calc(100vh-140px)] items-center justify-center py-10">
      <div className="w-full max-w-[620px]">
        <div className="panel overflow-hidden rounded-(--radius-card)">
          <div className="flex items-center justify-between border-b border-line px-6 py-4">
            <div className="flex items-center gap-2.5">
              <span className="inline-flex h-6 items-center gap-1.5 rounded-full border border-bad-line bg-bad-soft px-2.5 text-[11.5px] font-semibold text-bad">
                <span className="size-1.5 rounded-full bg-bad" /> Not found
              </span>
              <span className="font-mono text-[12px] text-muted">HTTP 404</span>
            </div>
            <span className="label-micro text-faint">Finding #000</span>
          </div>

          <div className="px-6 pt-6 pb-2">
            <h1 className="text-[24px] leading-tight font-bold tracking-[-0.03em]">Route does not exist</h1>
            <p className="mt-1.5 text-[13.5px] text-muted">We looked everywhere this address could point. Nothing is deployed here.</p>
          </div>

          <div className="mx-6 my-5 rounded-[14px] bg-ink px-5 py-4 font-mono text-[12.5px] leading-[1.9] text-on-ink">
            {lines.map(([sym, text, tone], i) => (
              <div key={i} className={cx("flex gap-3", tone)}>
                <span className={cx("w-3 shrink-0", sym === "$" ? "text-brand" : undefined)}>{sym}</span>
                <span className="truncate">{text}</span>
              </div>
            ))}
          </div>

          <div className="border-t border-line bg-sunken px-6 py-5">
            <div className="label-micro mb-3 text-muted">Recommended fix</div>
            <div className="flex flex-wrap gap-2.5">
              <HomeButton />
              <Link to="/audits/new" className="inline-flex h-10 items-center gap-2 rounded-[10px] border border-line-strong bg-surface px-4 text-[13.5px] font-medium transition-colors hover:border-ink">
                <Plus size={15} /> Start a new audit
              </Link>
              <BackButton className="border-transparent bg-transparent hover:border-transparent hover:bg-ink/5" />
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ C: the mark on a radar */
function Radar404({ path }: { path: string }) {
  return (
    <div className="flex min-h-[calc(100vh-140px)] flex-col items-center justify-center py-10 text-center">
      <div className="relative flex size-[260px] items-center justify-center">
        {[260, 196, 132].map((s) => (
          <span key={s} className="absolute rounded-full border border-dashed border-line-strong" style={{ width: s, height: s }} />
        ))}
        {/* sweep */}
        <span
          className="absolute inset-0 animate-[spin_4s_linear_infinite] rounded-full"
          style={{ background: "conic-gradient(from 0deg, transparent 0deg, transparent 300deg, color-mix(in oklab, var(--color-brand) 55%, transparent) 360deg)" }}
        />
        <span className="absolute top-[38px] right-[54px] size-2 rounded-full bg-bad shadow-[0_0_0_6px_rgb(229_56_59/0.15)]" />
        <span className="relative flex size-[76px] items-center justify-center rounded-[22px] bg-ink shadow-pop">
          <Mark size={34} />
        </span>
      </div>

      <div className="mt-10 label-micro text-muted">404 · signal lost</div>
      <h1 className="mt-3 text-[32px] leading-tight font-bold tracking-[-0.035em]">Nothing on the radar here</h1>
      <p className="mt-2 max-w-md text-[14px] text-muted">
        We swept <span className="font-mono text-[13px] text-ink">{path}</span> and found no page, audit or monitoring session.
      </p>
      <div className="mt-7 flex gap-2.5">
        <HomeButton />
        <BackButton />
      </div>

      <div className="mt-10 flex items-center gap-1 text-[13px]">
        <span className="mr-2 text-faint">Or jump to</span>
        {PLACES.slice(1).map((p) => (
          <Link key={p.to} to={p.to} className="flex items-center gap-1.5 rounded-full px-3 py-1.5 text-ink-2 transition-colors hover:bg-ink/5 hover:text-ink">
            <p.icon size={14} strokeWidth={1.75} /> {p.label}
          </Link>
        ))}
      </div>
    </div>
  );
}
