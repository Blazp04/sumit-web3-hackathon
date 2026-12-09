import { useCallback, useEffect, useState } from "react";
import { useLocation, useParams } from "react-router-dom";
import { Card, ErrorNote, PageHeader } from "../components/ui";
import { useApi } from "../lib/api";
import type { ChainConfig, ControllerStatus, MarketConfig, PactView, PrivateFindings, PrivateReport, RequestDetail } from "../lib/market";
import { useAuth, useMarket } from "../lib/wallet";
import { FindingDrawer } from "../market/controller/FindingDrawer";
import { PactSection } from "../market/controller/Pact";
import { ConsentSection, FindingsSection, JobsSection, ReportSection } from "../market/controller/Private";
import { VerificationSection } from "../market/controller/Verification";
import { BackLink, CardSkeleton, ChainGate, ConnectPrompt } from "../market/parts";
import { DemoTag, PhasePill } from "../market/status";

/**
 * The controller dashboard of one request. Private: the report, the findings and the jobs are
 * returned only to the verified project controller and to operators. Anyone signed in can use
 * the verification section, which is how a controller gets verified in the first place.
 */
export default function Controller() {
  const { id = "" } = useParams();
  const market = useMarket();
  const auth = useAuth();
  return (
    <div className="max-w-[1080px]">
      <BackLink to={`/fund/${id}`}>Request</BackLink>
      <ChainGate>
        {!auth.signedIn ? (
          <>
            <PageHeader eyebrow="Controller dashboard" title="Private to the project" sub="The private report and its findings are shown to the verified project controller only." />
            {auth.loading ? <CardSkeleton rows={2} /> : <ConnectPrompt>Connect the project's wallet and sign in to open the controller dashboard.</ConnectPrompt>}
          </>
        ) : (
          market.config && market.chain && <Dashboard key={`${id}:${auth.address}`} id={id} config={market.config} chain={market.chain} />
        )}
      </ChainGate>
    </div>
  );
}

function Dashboard({ id, config, chain }: { id: string; config: MarketConfig; chain: ChainConfig }) {
  const auth = useAuth();
  const location = useLocation();
  const rid = encodeURIComponent(id);
  const detail = useApi<RequestDetail>(`/api/market/requests/${rid}`, 5000);
  const status = useApi<ControllerStatus>(`/api/market/controller/${rid}`, 8000);
  const pact = useApi<PactView>(`/api/market/controller/${rid}/pact`, 8000);
  const findings = useApi<PrivateFindings>(`/api/market/controller/${rid}/findings`, 4000);
  const report = useApi<PrivateReport>(`/api/market/reports/${rid}/private`, 8000);
  const [openFinding, setOpenFinding] = useState<string | null>(null);

  const d = detail.data;
  const roles = d?.viewer?.roles ?? [];
  // Both come from the server: the session's roles, and this viewer's roles on this request.
  const isOperator = auth.roles.includes("operator") || roles.includes("operator");
  const isController = roles.includes("controller");
  // 403 on the private list: signed in, but neither the verified controller nor an operator.
  const forbidden = findings.status === 403 && !findings.data;

  const { refresh } = auth;
  const reloadAll = useCallback(() => {
    refresh();
    detail.reload();
    status.reload();
    pact.reload();
    findings.reload();
    report.reload();
  }, [refresh, detail.reload, status.reload, pact.reload, findings.reload, report.reload]);

  // Links from the request page point at a section (#verification, #scope, #jobs).
  const ready = !!status.data || !!status.error;
  useEffect(() => {
    if (!ready || !location.hash) return;
    document.getElementById(location.hash.slice(1))?.scrollIntoView({ block: "start" });
  }, [ready, location.hash]);

  if (detail.status === 404) return <ErrorNote>There is no request with this id.</ErrorNote>;

  return (
    <div>
      <PageHeader
        eyebrow={`Controller dashboard · ${id}`}
        title={d?.title ?? "Audit request"}
        sub="Private to the verified project controller and to BreachZero operators. Nothing on this page is public until it is disclosed."
        actions={
          d && (
            <>
              {d.demonstration && <DemoTag />}
              <PhasePill phase={findings.data?.phase ?? d.phase} label={findings.data ? undefined : d.phase_label} />
            </>
          )
        }
      />

      <VerificationSection id={rid} status={status} chainId={chain.chain_id} isOperator={isOperator} onChanged={reloadAll} />
      <PactSection id={rid} escrow={d?.escrow ?? null} pact={pact} chain={chain} config={config} onChanged={reloadAll} />

      {forbidden ? (
        <Card className="px-5 py-5">
          <div className="text-[14.5px] font-semibold">This dashboard is for the verified project controller</div>
          <p className="mt-1 max-w-2xl text-[13px] text-muted">
            The private report, the findings and the audit jobs of this request are shown only to the address that was verified as its controller. If that is you,{" "}
            <a href="#verification" className="font-medium text-ink underline underline-offset-2">complete the controller verification</a> with this wallet.
          </p>
        </Card>
      ) : findings.error && !findings.data ? (
        <ErrorNote>The private dashboard could not be loaded: {findings.error}</ErrorNote>
      ) : !findings.data ? (
        <CardSkeleton rows={5} />
      ) : (
        <>
          <ConsentSection id={rid} consent={findings.data.llm_consent} canChange={isController} onChanged={findings.reload} />
          <ReportSection report={report} chainId={chain.chain_id} />
          <FindingsSection data={findings.data} onOpen={setOpenFinding} />
          <JobsSection jobs={findings.data.jobs} />
          <FindingDrawer
            rid={rid} fid={openFinding} onClose={() => setOpenFinding(null)} tierNames={config.tier_names ?? []}
            isOperator={isOperator} isController={isController} defaultChainId={d?.target_chain_id ?? chain.chain_id} defaultTarget={d?.target ?? null}
            onChanged={findings.reload}
          />
        </>
      )}
    </div>
  );
}
