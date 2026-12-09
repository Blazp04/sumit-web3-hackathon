/** The form that starts a read-only watch of one contract over RPC. */
import { useState } from "react";
import { Button, Drawer, ErrorNote, cx } from "../components/ui";
import { api } from "../lib/api";

export function WatchDrawer({ open, onClose, onStarted }: { open: boolean; onClose: () => void; onStarted: (id: string) => void }) {
  const [rpc, setRpc] = useState("");
  const [address, setAddress] = useState("");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const valid = /^https?:\/\/.+/.test(rpc) && /^0x[0-9a-fA-F]{40}$/.test(address);

  async function start() {
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ id: string }>("/api/monitor/watch", { rpc, contracts: [{ address, name }] });
      onStarted(res.id);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const input = "h-9 w-full rounded-lg border border-line-strong bg-surface px-3 text-[13.5px] placeholder:text-faint";
  return (
    <Drawer open={open} onClose={onClose} title="Watch a contract" width={460}>
      <p className="mb-5 text-[13px] leading-relaxed text-muted">
        The monitor only reads: blocks, receipts, traces and view calls. It never sends a transaction. Trace-based detectors need a node that serves debug_traceTransaction.
      </p>
      <label className="mb-4 block">
        <span className="label-micro mb-1.5 block">RPC endpoint</span>
        <input className={input} value={rpc} onChange={(e) => setRpc(e.target.value)} placeholder="https://…" spellCheck={false} />
      </label>
      <label className="mb-4 block">
        <span className="label-micro mb-1.5 block">Contract address</span>
        <input className={cx(input, "font-mono text-[12.5px]")} value={address} onChange={(e) => setAddress(e.target.value.trim())} placeholder="0x…" spellCheck={false} />
      </label>
      <label className="mb-6 block">
        <span className="label-micro mb-1.5 block">Name (optional)</span>
        <input className={input} value={name} onChange={(e) => setName(e.target.value)} placeholder="CommunityVault" />
      </label>
      {error && <div className="mb-4"><ErrorNote>{error}</ErrorNote></div>}
      <Button variant="primary" onClick={start} disabled={!valid || busy}>{busy ? "Connecting" : "Start watching"}</Button>
      <p className="mt-4 text-[12px] text-muted">Trusted admins, privileged functions and thresholds use the defaults. For a tuned rule set, run `breachzero monitor --config`.</p>
    </Drawer>
  );
}
