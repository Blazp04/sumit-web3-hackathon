import { Plus } from "lucide-react";
import { Link } from "react-router-dom";
import { RunsTable } from "../audits/RunsTable";
import { Button, Card, Empty, ErrorNote, PageHeader, Skeleton } from "../components/ui";
import { useApi, type RunSummary } from "../lib/api";
import { useDemoMode } from "../lib/mode";

function TableSkeleton({ rows = 4 }: { rows?: number }) {
  return (
    <div className="space-y-3 p-5">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-7" />
      ))}
    </div>
  );
}

export default function Audits() {
  const runs = useApi<RunSummary[]>("/api/runs", 4000);
  const { demo } = useDemoMode();
  const has = !!runs.data && runs.data.length > 0;
  return (
    <div>
      <PageHeader
        eyebrow="Workspace"
        title="Audits"
        sub="Each audit attacks a contract in an isolated sandbox, proves what it finds, and re-tests every fix."
        actions={
          <Link to="/audits/new">
            <Button variant="primary" icon={<Plus size={15} strokeWidth={2.5} />}>New audit</Button>
          </Link>
        }
      />
      {runs.error && !runs.data && <ErrorNote>Audits could not be loaded: {runs.error}. Is `breachzero serve` running?</ErrorNote>}
      {has ? <RunsTable runs={runs.data!} /> : !(runs.error && !runs.data) && (
        <Card className="overflow-hidden">
          {!runs.data && !runs.error && <TableSkeleton />}
          {runs.data && runs.data.length === 0 && (
            <Empty title="No audits yet" action={<Link to="/audits/new"><Button variant="primary">Start the first audit</Button></Link>}>
              {demo ? "Pick a sample contract or upload your own Solidity file." : "Upload a Solidity contract and the agents attack it in a sandbox."}
            </Empty>
          )}
        </Card>
      )}
    </div>
  );
}
