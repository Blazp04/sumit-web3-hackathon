import { Link, useParams } from "react-router-dom";
import { Card, Empty, ErrorNote, PageHeader } from "../components/ui";
import { useApi } from "../lib/api";
import { plural } from "../lib/format";
import type { RegistryView } from "../lib/market";
import { useMarket } from "../lib/wallet";
import { FindingCard } from "../market/FindingCard";
import { Addr, BackLink, CardSkeleton, ChainGate, Hash, Section } from "../market/parts";
import { DemoTag, PhasePill } from "../market/status";

/** The public registry of one target contract: what has been disclosed about it, and nothing else. */
export default function Registry() {
  const { target = "" } = useParams();
  return (
    <div className="max-w-[980px]">
      <BackLink to="/fund">Fund</BackLink>
      <PageHeader
        eyebrow="Public registry"
        title="Disclosed findings"
        sub={<>Target contract <span className="font-mono text-[13px] text-ink-2">{target}</span>. Only findings that have been disclosed are listed.</>}
      />
      <ChainGate>
        <RegistryBody key={target} target={target} />
      </ChainGate>
    </div>
  );
}

function RegistryBody({ target }: { target: string }) {
  const { chain } = useMarket();
  const reg = useApi<RegistryView>(`/api/market/registry/${encodeURIComponent(target)}`, 15000);
  const d = reg.data;
  if (!d) {
    if (reg.error) return <ErrorNote>{reg.status === 400 ? "This is not a contract address." : `The registry could not be loaded: ${reg.error}`}</ErrorNote>;
    return <CardSkeleton />;
  }
  const requests = d.requests ?? [];
  const findings = d.findings ?? [];
  // The registry does not say which token a request pays in, so reward amounts are left to the request page.
  return (
    <>
      <Section title="Target contract">
        <Card className="px-5 py-4">
          <Hash value={d.target} full />
        </Card>
      </Section>

      <Section title="Audit requests" aside={requests.length ? plural(requests.length, "request") : undefined}>
        <Card className="overflow-hidden">
          {requests.length === 0 ? (
            <Empty title="No audit request names this contract" />
          ) : (
            requests.map((r) => (
              <Link key={r.id} to={`/fund/${r.id}`} className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3 text-[13px] transition-colors last:border-0 hover:bg-sunken">
                <div className="min-w-0">
                  <div className="font-medium">{r.title}</div>
                  <div className="font-mono text-[12px] text-muted">{r.repo}{r.commit ? `@${r.commit}` : ""} · request #{r.onchain_id}</div>
                </div>
                <div className="flex items-center gap-2">
                  <span className="hidden text-[12px] text-muted sm:inline">escrow <Addr value={r.escrow} /></span>
                  {r.demonstration && <DemoTag />}
                  <PhasePill phase={r.phase} label={r.phase_label} />
                </div>
              </Link>
            ))
          )}
        </Card>
      </Section>

      <Section title="Published findings" aside={findings.length ? plural(findings.length, "finding") : undefined}>
        {findings.length === 0 ? (
          <Card><Empty title="No disclosed findings for this contract." /></Card>
        ) : (
          <div className="space-y-3">
            {findings.map((f) => <FindingCard key={`${f.request}-${f.id}`} finding={f} chainId={chain?.chain_id} showRequest />)}
          </div>
        )}
      </Section>
    </>
  );
}
