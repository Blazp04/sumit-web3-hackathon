/**
 * Demo mode: which of the server's records the pages show.
 *
 * On: the demo. The sample contracts and their scripted playbook, the sandbox drills, the firewall's
 * development chain and the marketplace's fixtures, with the drills and replays that go with them.
 * Off (the default): production. Contracts people uploaded, watches of real chains, a firewall
 * deployment on a real chain and audit requests for real repositories.
 *
 * The switch is remembered in this browser and sent on every API call as the `X-BreachZero-Mode`
 * header (`api.ts`); the server sorts its records by it (`src/breachzero/server/mode.py`) and stamps
 * what is started with the mode it was started in. `?demo=on` or `?demo=off` in any address sets it,
 * which is how a recording opens the app in a known mode.
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

const KEY = "bz-demo-mode";
const PARAM = "demo";

function remember(on: boolean) {
  try {
    localStorage.setItem(KEY, on ? "on" : "off");
  } catch {
    /* private mode: the switch lasts until the tab closes */
  }
}

function initial(): boolean {
  try {
    const url = new URL(window.location.href);
    const asked = url.searchParams.get(PARAM);
    if (asked !== null) {
      const on = ["", "1", "on", "true", "yes"].includes(asked.toLowerCase());
      remember(on);
      url.searchParams.delete(PARAM);
      window.history.replaceState(window.history.state, "", url.pathname + url.search + url.hash);
      return on;
    }
  } catch {
    /* no usable address: fall back to what was remembered */
  }
  try {
    return localStorage.getItem(KEY) === "on";
  } catch {
    return false;
  }
}

// Read once at start-up, before the first API call goes out.
let current = initial();

/** The `X-BreachZero-Mode` header of every API call. */
export const modeHeader = (): "demo" | "live" => (current ? "demo" : "live");

interface DemoMode {
  demo: boolean;
  setDemo: (on: boolean) => void;
}

const Ctx = createContext<DemoMode>({ demo: current, setDemo: () => {} });

export function useDemoMode(): DemoMode {
  return useContext(Ctx);
}

export function DemoModeProvider({ children }: { children: ReactNode }) {
  const [demo, setState] = useState(current);
  const setDemo = useCallback((on: boolean) => {
    current = on;
    remember(on);
    setState(on);
  }, []);

  // Another tab flipped the switch: follow it, so two tabs never show different worlds.
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key !== KEY || e.newValue === null) return;
      current = e.newValue === "on";
      setState(current);
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const value = useMemo(() => ({ demo, setDemo }), [demo, setDemo]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

/**
 * Where to go when the mode changes under a page that shows one record: that record belongs to
 * the other mode, so the section's own page opens instead. Null when the page can stay.
 */
export function sectionOf(path: string): string | null {
  if (/^\/audits\/(?!new\/?$)[^/]+/.test(path)) return "/audits";
  if (/^\/protection\/.+/.test(path)) return "/protection";
  if (/^\/(monitoring|firewall)\/.+/.test(path)) return "/protection";
  if (/^\/fund\/(?!new\/?$)[^/]+/.test(path)) return "/fund";
  if (/^\/registry\/.+/.test(path)) return "/fund";
  return null;
}
