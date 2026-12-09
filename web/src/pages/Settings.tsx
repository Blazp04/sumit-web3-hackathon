import { Check, X } from "lucide-react";
import type { ReactNode } from "react";
import { Card, ErrorNote, PageHeader, Pill, Skeleton } from "../components/ui";
import { useApi, type SystemInfo } from "../lib/api";

export default function Settings() {
  const sys = useApi<SystemInfo>("/api/system");
  const d = sys.data;
  const acc = d?.acceptance ?? {};
  return (
    <div className="max-w-[980px]">
      <PageHeader eyebrow="Workspace" title="Settings" sub="What this workspace runs with. Values come from the server's environment and config files." />
      {sys.error && !d && <ErrorNote>Settings could not be loaded: {sys.error}</ErrorNote>}

      <Section title="AI agents" aside="Used for the audit and remediation passes">
        <Card className="flex items-center justify-between gap-6 px-5 py-4">
          {!d ? <Skeleton className="h-10 w-full" /> : (
            <>
              <div>
                <div className="flex items-center gap-2.5">
                  <span className="text-[14px] font-semibold">Claude</span>
                  <span className="font-mono text-[12px] text-muted">{d.ai.model}</span>
                  {d.ai.configured ? <Pill tone="ok">Connected</Pill> : <Pill tone="warn">Not connected</Pill>}
                </div>
                <p className="mt-1 max-w-xl text-[13px] text-muted">
                  {d.ai.configured
                    ? "Credentials were found in the server's environment. They are never passed to the sandboxed tools."
                    : "Set ANTHROPIC_API_KEY in the environment of `breachzero serve` and restart it. Until then you can run the scripted playbook on the sample vault, or tools-only audits."}
                </p>
              </div>
            </>
          )}
        </Card>
      </Section>

      <Section title="Toolchain" aside={d ? `${d.tools.filter((t) => t.installed).length} of ${d.tools.length} installed` : undefined}>
        <Card className="overflow-hidden">
          {!d ? <div className="space-y-3 p-5">{[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-6" />)}</div> : (
            <table className="w-full text-[13.5px]">
              <tbody>
                {d.tools.map((t) => (
                  <tr key={t.binary} className="border-b border-line last:border-0">
                    <td className="w-[150px] py-2.5 pl-5 font-medium">{t.name}</td>
                    <td className="py-2.5 text-muted">{t.role}</td>
                    <td className="py-2.5 font-mono text-[12px] text-muted">{t.version ?? ""}</td>
                    <td className="w-[110px] py-2.5 pr-5 text-right">{t.installed ? <Pill tone="ok">Ready</Pill> : <Pill tone="bad">Missing</Pill>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </Section>

      <Section title="Acceptance criteria" aside="config/acceptance.yaml">
        <Card className="overflow-hidden">
          {!d ? <div className="p-5"><Skeleton className="h-24" /></div> : (
            <dl>
              <Rule name="Remediation rounds" value={`up to ${acc.max_iterations}`}>How many times the fix-and-retest loop may run before the audit gives up.</Rule>
              <Rule name="Findings that block" value={`${acc.block_on_severity} and above`}>Confirmed, suspected or unreproduced findings at this severity keep a version from being accepted.</Rule>
              <Rule name="Tool results to triage" value={(acc.untriaged_tool_impacts ?? []).join(", ")}>Slither and Mythril results at these impacts must be linked to a finding or dismissed with a reason.</Rule>
              <Rule name="Intended-behaviour tests" value={<Flag on={!!acc.require_functional_tests} />}>Must exist and pass, so a fix cannot remove functionality.</Rule>
              <Rule name="Independent re-audit" value={<Flag on={!!acc.require_reaudit} />}>The final version gets a fresh audit pass that must record nothing new.</Rule>
              <Rule name="Fuzzing" value={`${acc.fuzzing?.budget_seconds}s per harness`}>{[acc.fuzzing?.echidna && "Echidna", acc.fuzzing?.medusa && "Medusa"].filter(Boolean).join(" and ")} on every version. Quick depth shortens this to {d.depths.quick?.fuzzing?.budget_seconds}s.</Rule>
              <Rule name="Symbolic execution" value={acc.mythril?.enabled ? `${acc.mythril?.timeout_seconds}s` : "off"}>Mythril over the compiled bytecode. Quick depth shortens this to {d.depths.quick?.mythril?.timeout_seconds}s.</Rule>
            </dl>
          )}
        </Card>
      </Section>

      <Section title="Guardrails" aside="Enforced in code, not by prompt">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {!d ? [0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-20 rounded-xl" />) : d.guardrails.map((g) => (
            <Card key={g.title} className="px-4 py-3.5">
              <div className="text-[13.5px] font-semibold">{g.title}</div>
              <p className="mt-1 text-[12.5px] leading-relaxed text-muted">{g.detail}</p>
            </Card>
          ))}
        </div>
      </Section>
    </div>
  );
}

function Section({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section className="mb-9">
      <div className="mb-3 flex items-baseline justify-between">
        <h2 className="text-[14px] font-semibold">{title}</h2>
        {aside && <span className="font-mono text-[11.5px] text-muted">{aside}</span>}
      </div>
      {children}
    </section>
  );
}

function Rule({ name, value, children }: { name: string; value: ReactNode; children: ReactNode }) {
  return (
    <div className="flex items-start gap-6 border-b border-line px-5 py-3 last:border-0">
      <dt className="w-[200px] shrink-0 text-[13.5px] font-medium">{name}</dt>
      <dd className="min-w-0 flex-1 text-[13px] text-muted">{children}</dd>
      <dd className="w-[150px] shrink-0 text-right font-mono text-[12.5px] text-ink">{value}</dd>
    </div>
  );
}

function Flag({ on }: { on: boolean }) {
  return on ? (
    <span className="inline-flex items-center gap-1 text-ok"><Check size={13} strokeWidth={3} /> required</span>
  ) : (
    <span className="inline-flex items-center gap-1 text-muted"><X size={13} strokeWidth={3} /> off</span>
  );
}
