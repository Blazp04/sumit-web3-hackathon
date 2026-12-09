import { HandCoins, LayoutGrid, Plus, Rocket, ScanSearch, Settings as SettingsIcon, Shield } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, NavLink, useLocation, useMatch, useNavigate } from "react-router-dom";
import { useApi, type SystemInfo } from "../lib/api";
import { sectionOf, useDemoMode } from "../lib/mode";
import { WalletSlot } from "../lib/wallet";
import { AnimatedMark, Mark, Wordmark } from "./Brand";
import { cx } from "./ui";

const NAV = [
  { to: "/", label: "Dashboard", icon: LayoutGrid, end: true },
  { to: "/audits", label: "Audits", icon: ScanSearch },
  { to: "/protection", label: "Protection", icon: Shield },
  { to: "/fund", label: "Fund", icon: HandCoins },
  { to: "/launch", label: "Request an audit", icon: Rocket },
  { to: "/settings", label: "Settings", icon: SettingsIcon },
];

export function Logo() {
  // Hovering the logo replays the mark being cut.
  const [replay, setReplay] = useState(0);
  return (
    <span className="flex items-center gap-2.5" onMouseEnter={() => setReplay((n) => n + 1)}>
      <span className="flex h-6 w-[22px] items-center justify-center">
        {replay === 0 ? <Mark size={24} /> : <AnimatedMark key={replay} size={24} tight once label="" />}
      </span>
      <Wordmark className="hidden text-[13px] tracking-[0.2em] lg:inline" />
    </span>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const sys = useApi<SystemInfo>("/api/system");
  // A single audit is laid out as one fixed screen (see the "fit" variant), so it owns the full height.
  const run = useMatch("/audits/:id");
  const fixed = !!run && run.params.id !== "new";
  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 flex h-screen w-[60px] shrink-0 flex-col border-r border-side-line bg-side px-2.5 py-5 text-side-ink lg:w-[224px] lg:px-4">
        <Link to="/" className="flex h-8 items-center justify-center lg:justify-start lg:px-1" aria-label="BreachZero">
          <Logo />
        </Link>

        <Link to="/audits/new" aria-label="New audit" className="group mt-6 flex h-9 overflow-hidden rounded-[8px] text-[13.5px] font-semibold text-on-brand">
          <span className="hidden flex-1 items-center bg-brand px-3.5 transition-colors group-hover:bg-brand-strong lg:flex">New audit</span>
          <span className="flex w-full items-center justify-center bg-brand transition-colors group-hover:bg-brand-strong lg:w-9 lg:border-l lg:border-on-brand/20">
            <Plus size={16} strokeWidth={2.25} />
          </span>
        </Link>

        <nav className="mt-6 flex flex-col gap-0.5">
          {NAV.map((n) => (
            <NavLink
              key={n.to} to={n.to} end={n.end} aria-label={n.label} title={n.label}
              className={({ isActive }) =>
                cx(
                  "relative flex h-9 items-center justify-center gap-3 rounded-[8px] px-2.5 text-[13.5px] transition-colors lg:justify-start",
                  isActive ? "bg-side-active font-semibold text-side-ink" : "text-side-muted hover:text-side-ink",
                )
              }
            >
              {({ isActive }) => (
                <>
                  {isActive && <span className="absolute top-2 bottom-2 -left-2.5 w-[3px] rounded-full bg-brand lg:-left-4" />}
                  <n.icon size={16} strokeWidth={1.75} className="shrink-0" />
                  <span className="hidden lg:inline">{n.label}</span>
                </>
              )}
            </NavLink>
          ))}
        </nav>

        {/* The wallet button (RainbowKit's ConnectButton) is drawn into this slot once there is a chain to connect to. */}
        <WalletSlot className="mt-auto mb-3 empty:mb-0" />
        <div className="border-t border-side-line pt-3 lg:pt-4">
          <DemoSwitch />
          <Link to="/settings" className="hidden text-[12px] leading-[1.9] text-side-muted hover:text-side-ink lg:block">
            {sys.data ? (
              <SideStat label="AI agents" value={sys.data.ai.configured ? "on" : "off"} tone={sys.data.ai.configured ? "ok" : "idle"} />
            ) : sys.error ? (
              <span className="text-bad">API not reachable</span>
            ) : (
              <span className="skeleton block h-[23px] opacity-40" />
            )}
          </Link>
        </div>
      </aside>
      <main className={cx("min-w-0 flex-1", fixed && "fit:h-screen fit:overflow-hidden")}>
        <div className={cx("mx-auto px-5 lg:px-8", fixed ? "max-w-[1480px] pt-5 pb-16 fit:h-full fit:pb-5" : "max-w-[1280px] pt-6 pb-20 lg:pt-7")}>{children}</div>
      </main>
    </div>
  );
}

/**
 * The Demo mode switch, drawn like the AI agents line under it with a switch where the dot is.
 * On, every page shows the demo (sample contracts, drills, the demo chain); off, production data
 * only. A page that shows one record moves to its section, since that record is the other mode's.
 */
function DemoSwitch() {
  const { demo, setDemo } = useDemoMode();
  const nav = useNavigate();
  const { pathname } = useLocation();
  function flip() {
    const to = sectionOf(pathname);
    setDemo(!demo);
    if (to) nav(to, { replace: true });
    window.scrollTo({ top: 0 });
  }
  return (
    <button
      type="button" role="switch" aria-checked={demo} aria-label="Demo mode" onClick={flip}
      title={demo ? "Demo mode is on: sample contracts, drills and the demo chain. Turn it off for production data." : "Demo mode is off: production data only. Turn it on to show the demo."}
      className="group flex h-[23px] w-full items-center justify-center text-[12px] text-side-muted transition-colors hover:text-side-ink lg:justify-between"
    >
      <span className={cx("hidden lg:inline", demo && "text-side-ink")}>Demo mode</span>
      <span className="flex items-center gap-2 font-mono text-side-ink tabular-nums">
        <span className={cx("relative h-[14px] w-[24px] shrink-0 rounded-full transition-colors duration-200", demo ? "bg-brand" : "bg-side-line group-hover:bg-[#33353a]")}>
          <span className={cx("absolute top-[2px] left-[2px] size-[10px] rounded-full transition-[translate,background-color] duration-200 ease-out", demo ? "translate-x-[10px] bg-on-brand" : "bg-side-muted")} />
        </span>
        <span className="hidden w-[22px] text-right lg:inline">{demo ? "on" : "off"}</span>
      </span>
    </button>
  );
}

/** A line in the rail's footer: the state is a dot, so the text stays readable on any rail colour. */
function SideStat({ label, value, tone }: { label: string; value: string; tone: "ok" | "warn" | "idle" }) {
  return (
    <span className="flex items-center justify-between">
      {label}
      <span className="flex items-center gap-1.5 font-mono text-side-ink tabular-nums">
        <span className={cx("size-1.5 rounded-full", tone === "ok" ? "bg-ok" : tone === "warn" ? "bg-warn" : "bg-side-muted")} />
        {value}
      </span>
    </span>
  );
}
