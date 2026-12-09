import { ChevronRight, Eye, FlaskConical, Radar, ShieldCheck } from "lucide-react";
import { Link } from "react-router-dom";
import { Card, Empty, Skeleton } from "../components/ui";
import { useDemoMode } from "../lib/mode";
import { ProtectionShell, useSubjects, type Subject } from "../protection/Shell";

const GROUPS: { group: Subject["group"]; icon: typeof Eye; sub: string }[] = [
  { group: "Guarded", icon: ShieldCheck, sub: "Contracts with the guard and its services" },
  { group: "Watched", icon: Radar, sub: "Contracts the monitor reads block by block" },
  { group: "Drills", icon: FlaskConical, sub: "Runs on a throwaway chain with the demo contracts" },
];

/**
 * `/protection`: everything Protection knows about, guarded contracts first, then watched
 * contracts, then drills, newest first. Each row opens its own screen, whose way back leads here.
 * With nothing yet, it says how to start.
 */
export default function Protection() {
  const { list, loading } = useSubjects();
  const { demo } = useDemoMode();
  return (
    <ProtectionShell>
      {loading && !list.length ? <Skeleton className="h-40 rounded-2xl" /> : list.length ? (
        <div className="space-y-6">
          {GROUPS.map(({ group, icon: Icon, sub }) => {
            const rows = list.filter((s) => s.group === group);
            if (!rows.length) return null;
            return (
              <section key={group}>
                <div className="mb-2 flex items-baseline justify-between px-1">
                  <h2 className="text-[14px] font-semibold">{group}</h2>
                  <span className="text-[12px] text-muted">{sub}</span>
                </div>
                <Card className="overflow-hidden">
                  <ul>
                    {rows.map((s) => {
                      const [title, ...meta] = s.label.split(" · ");
                      return (
                        <li key={s.to} className="not-first:border-t not-first:border-line">
                          <Link to={s.to} className="group flex items-center gap-4 px-5 py-3.5 transition-colors hover:bg-sunken">
                            <span className="flex size-9 shrink-0 items-center justify-center rounded-[10px] bg-sunken text-ink-2 transition-colors group-hover:bg-ink group-hover:text-on-ink">
                              <Icon size={16} strokeWidth={1.9} />
                            </span>
                            <span className="min-w-0 flex-1">
                              <span className="block truncate text-[14px] font-semibold">{title}</span>
                              {meta.length > 0 && <span className="block truncate text-[12.5px] text-muted">{meta.join(" · ")}</span>}
                            </span>
                            <ChevronRight size={16} className="shrink-0 text-faint group-hover:text-ink" />
                          </Link>
                        </li>
                      );
                    })}
                  </ul>
                </Card>
              </section>
            );
          })}
        </div>
      ) : (
        <Card>
          {demo ? (
            <Empty title="No drills yet">
              Run a drill to see the monitor and the guard at work on a throwaway chain, or <span className="inline-flex items-center gap-1"><Eye size={13} /> watch</span> a contract on the sandbox chain.
            </Empty>
          ) : (
            <Empty title="Nothing is watched or guarded yet">
              Use <span className="inline-flex items-center gap-1"><Eye size={13} /> Watch a contract</span> for any deployed contract over RPC. Guarded contracts appear here once a firewall deployment on a live chain is attached.
            </Empty>
          )}
        </Card>
      )}
    </ProtectionShell>
  );
}
