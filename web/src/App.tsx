import { useCallback, useState } from "react";
import { Navigate, Route, Routes, useParams } from "react-router-dom";
import { Shell } from "./components/Shell";
import { Splash } from "./components/Splash";
import { DemoModeProvider, useDemoMode } from "./lib/mode";
import { WalletRoot } from "./lib/wallet";
import Audits from "./pages/Audits";
import Campaign from "./pages/Campaign";
import Controller from "./pages/Controller";
import FirewallDrill from "./pages/FirewallDrill";
import Fund from "./pages/Fund";
import FundRequest from "./pages/FundRequest";
import GuardedContract from "./pages/GuardedContract";
import Launch from "./pages/Launch";
import MonitorSession from "./pages/MonitorSession";
import NewAudit from "./pages/NewAudit";
import Overview from "./pages/Overview";
import NotFound from "./pages/NotFound";
import Protection from "./pages/Protection";
import Registry from "./pages/Registry";
import Run from "./pages/Run";
import Settings from "./pages/Settings";
import { PROTECTION, drillPath, monitorPath } from "./protection/paths";

/** Monitoring and the firewall used to be two sections; their old addresses lead to the same place under Protection. */
function Moved({ to }: { to: (id: string) => string }) {
  const { id = "" } = useParams();
  return <Navigate to={to(id)} replace />;
}

export default function App() {
  // index.html marks the document with bz-boot when the start-up splash should play.
  const [intro, setIntro] = useState(() => document.documentElement.classList.contains("bz-boot"));
  const done = useCallback(() => {
    setIntro(false);
    try {
      sessionStorage.setItem("bz-intro-seen", "1");
    } catch {
      /* private mode: the splash simply plays again next time */
    }
  }, []);
  return (
    <>
      {intro && <Splash onDone={done} />}
      {/* Demo mode decides which records every page is shown (lib/mode.tsx); it sits above everything that calls the API. */}
      <DemoModeProvider>
        {/* Marketplace configuration, wallet and sign-in. It never blocks the pages below: without a chain they simply have no wallet. */}
        <WalletRoot>
          <Routes>
            {/* Public pages: no dashboard rail */}
            <Route path="/launch" element={<Launch />} />
            <Route path="/c/:id" element={<Campaign />} />
            <Route path="*" element={<Shell><Pages /></Shell>} />
          </Routes>
        </WalletRoot>
      </DemoModeProvider>
    </>
  );
}

/** The pages. They start over when Demo mode flips, so each one fetches its records for the new mode. */
function Pages() {
  const { demo } = useDemoMode();
  return (
    <Routes key={demo ? "demo" : "live"}>
      <Route path="/" element={<Overview />} />
      <Route path="/audits" element={<Audits />} />
      <Route path="/audits/new" element={<NewAudit />} />
      <Route path="/audits/:id" element={<Run />} />
      <Route path="/protection" element={<Protection />} />
      <Route path="/protection/guard/:address" element={<GuardedContract />} />
      <Route path="/protection/monitor/:id" element={<MonitorSession />} />
      <Route path="/protection/drill/:id" element={<FirewallDrill />} />
      <Route path="/monitoring" element={<Navigate to={PROTECTION} replace />} />
      <Route path="/monitoring/:id" element={<Moved to={monitorPath} />} />
      <Route path="/firewall" element={<Navigate to={PROTECTION} replace />} />
      <Route path="/firewall/:id" element={<Moved to={drillPath} />} />
      <Route path="/fund" element={<Fund />} />
      {/* requests are opened through /launch */}
      <Route path="/fund/new" element={<Navigate to="/launch" replace />} />
      <Route path="/fund/:id" element={<FundRequest />} />
      <Route path="/fund/:id/controller" element={<Controller />} />
      <Route path="/registry/:target" element={<Registry />} />
      <Route path="/settings" element={<Settings />} />
      <Route path="*" element={<NotFound />} />
    </Routes>
  );
}
