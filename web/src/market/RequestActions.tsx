/**
 * What the viewer can do on a request. The list comes from the server (`actions`), and only what
 * it lists is drawn. Donating and sponsoring are not drawn here: the request page has its own form
 * for them (`donate.tsx`). Wallet transactions go to the escrow with the ABI from the configuration,
 * backend actions are POSTs, links lead to the controller dashboard. Every action is checked
 * again by the server or the contract when it is attempted, and its refusal is shown as is.
 */
import { ArrowRight } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { Button, Card } from "../components/ui";
import { api } from "../lib/api";
import { plural } from "../lib/format";
import { fmtToken, toBig, type ChainConfig, type RequestDetail } from "../lib/market";
import { useAuth, useWallet } from "../lib/wallet";
import { openOnChain, OPEN_STEPS } from "./open";
import { ConnectPrompt, InlineError, Note, Tx, useAction } from "./parts";
import { StepList, useSteps } from "./steps";

const LINK_TARGET: Record<string, string> = {
  verify_controller: "#verification",
  register_pact: "#scope",
  open_controller: "",
};

export function RequestActions({ d, chain, reload }: { d: RequestDetail; chain: ChainConfig; reload: () => void }) {
  const auth = useAuth();
  const actions = (d.actions ?? []).filter((a) => a.id !== "donate" && a.id !== "sponsor");
  const has = (id: string) => actions.some((a) => a.id === id);
  const label = (id: string) => actions.find((a) => a.id === id)?.label ?? id;
  const links = actions.filter((a) => a.id in LINK_TARGET);
  const known = new Set(["donate", "sponsor", "acknowledge", "start_audit", "disclose", "settle", "mark_failed", "claim_refund", ...Object.keys(LINK_TARGET)]);
  const unknown = actions.filter((a) => !known.has(a.id));
  const needsWallet = actions.some((a) => a.by === "wallet");
  const oid = d.onchain_id;

  if (actions.length === 0 || oid == null) return null;

  return (
    <div className="space-y-3">
      {needsWallet && !auth.signedIn && <ConnectPrompt>Connect a wallet and sign in to act on this request.</ConnectPrompt>}

      {links.length > 0 && (
        <Card className="flex flex-wrap items-center gap-2 px-5 py-3.5">
          {links.map((a) => (
            <Link key={a.id} to={`/fund/${d.id}/controller${LINK_TARGET[a.id]}`}>
              <Button icon={<ArrowRight size={14} />}>{a.label}</Button>
            </Link>
          ))}
        </Card>
      )}

      {has("acknowledge") && auth.signedIn && (
        <WalletAction
          title={label("acknowledge")} button="Acknowledge on-chain" reload={reload}
          call={{ address: d.escrow, abi: chain.abi, functionName: "acknowledge", args: [BigInt(oid)] }}
        >
          Confirms that the project received the private report. The embargo runs from this moment.
        </WalletAction>
      )}

      {has("start_audit") && (
        <BackendAction title={label("start_audit")} button="Start the audit" path={`/api/market/requests/${d.id}/start-audit`} reload={reload}
          result={(r: { job?: string; started?: boolean }) => <>{r.started ? "The audit job started" : "An audit job is already running"}{r.job ? <> (<span className="font-mono">{r.job}</span>)</> : null}. Progress is on the <Link className="underline underline-offset-2" to={`/fund/${d.id}/controller#jobs`}>controller dashboard</Link>.</>}
        >
          Moves the request to the audit phase on-chain and starts the audit job.
        </BackendAction>
      )}

      {has("disclose") && (
        <BackendAction title={label("disclose")} button="Publish" path={`/api/market/requests/${d.id}/disclose`} reload={reload}
          result={(r: DiscloseResult) => <DiscloseSummary r={r} id={d.id} chainId={d.chain_id} />}
        >
          Publishes every finding whose disclosure requirements are all met, and reveals the report summary once nothing in it is still under embargo.
        </BackendAction>
      )}

      {has("settle") && (
        <BackendAction title={label("settle")} button="Settle" path={`/api/market/requests/${d.id}/settle`} reload={reload}
          result={(r: { tx?: string }) => <>Settled. <Tx hash={r.tx} chainId={d.chain_id} /></>}
        >
          Closes the request on the escrow: the base fee, the rewards and what is left over are fixed by the contract.
        </BackendAction>
      )}

      {has("mark_failed") && auth.signedIn && (
        <WalletAction
          title={label("mark_failed")} button="Mark as failed" reload={reload}
          call={{ address: d.escrow, abi: chain.abi, functionName: "markFailed", args: [BigInt(oid)] }}
        >
          The deadline passed without the request moving on. Marking it failed lets every contributor claim a full refund.
        </WalletAction>
      )}

      {has("claim_refund") && auth.signedIn && <ClaimRefund d={d} chain={chain} title={label("claim_refund")} reload={reload} />}

      {unknown.map((a) => (
        <Note key={a.id}>{a.label} <span className="font-mono text-[12px] text-muted">({a.id})</span> is available, but this version of the app has no control for it.</Note>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------ generic action cards */
function ActionCard({ title, children, control, footer }: { title: string; children?: ReactNode; control: ReactNode; footer?: ReactNode }) {
  return (
    <Card className="px-5 py-4">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <div className="min-w-0 flex-1 basis-[260px]">
          <div className="text-[14px] font-semibold">{title}</div>
          {children && <p className="mt-0.5 text-[12.5px] text-muted">{children}</p>}
        </div>
        <div className="shrink-0">{control}</div>
      </div>
      {footer}
    </Card>
  );
}

function WalletAction({ title, button, call, children, reload, disabled }: {
  title: string; button: string; call: Parameters<ReturnType<typeof useWallet>["send"]>[0]; children?: ReactNode; reload: () => void; disabled?: boolean;
}) {
  const wallet = useWallet();
  const act = useAction();
  const [tx, setTx] = useState<string | null>(null);
  async function go() {
    const hash = await act.run(() => wallet.send(call));
    if (hash) {
      setTx(hash);
      reload();
    }
  }
  return (
    <ActionCard
      title={title}
      control={<Button variant="primary" onClick={go} disabled={disabled || act.busy || wallet.status !== "ready"}>{act.busy ? "Waiting for the wallet" : button}</Button>}
      footer={
        <>
          <InlineError>{act.error}</InlineError>
          {tx && <p className="mt-2 text-[12.5px] text-muted">Transaction <Tx hash={tx} /></p>}
        </>
      }
    >
      {children}
    </ActionCard>
  );
}

function BackendAction<R>({ title, button, path, children, reload, result }: {
  title: string; button: string; path: string; children?: ReactNode; reload: () => void; result?: (r: R) => ReactNode;
}) {
  const act = useAction();
  const [out, setOut] = useState<R | null>(null);
  async function go() {
    const r = await act.run(() => api.post<R>(path));
    if (r !== undefined) {
      setOut(r);
      reload();
    }
  }
  return (
    <ActionCard
      title={title}
      control={<Button variant="primary" onClick={go} disabled={act.busy}>{act.busy ? "Working" : button}</Button>}
      footer={
        <>
          <InlineError>{act.error}</InlineError>
          {out !== null && result && <div className="mt-2 text-[12.5px] text-ink-2">{result(out)}</div>}
        </>
      }
    >
      {children}
    </ActionCard>
  );
}

interface DiscloseResult {
  published?: { id: string; tx: string | null }[];
  skipped?: { id: string; unmet: string[] }[];
  report?: { revealed?: boolean; tx?: string | null; reason?: string };
}

function DiscloseSummary({ r, id, chainId }: { r: DiscloseResult; id: string; chainId: number }) {
  const published = r.published?.length ?? 0;
  const skipped = r.skipped?.length ?? 0;
  return (
    <div className="space-y-1">
      <div>{published ? `${plural(published, "finding")} published.` : "Nothing was published by this call."}</div>
      {skipped > 0 && (
        <div>
          {plural(skipped, "finding")} not published yet. The unmet requirements are on the{" "}
          <Link className="underline underline-offset-2" to={`/fund/${id}/controller#findings`}>controller dashboard</Link>.
        </div>
      )}
      <div>
        {r.report?.revealed ? <>Report summary revealed. <Tx hash={r.report.tx} chainId={chainId} /></> : `Report summary not revealed${r.report?.reason ? `: ${r.report.reason}` : ""}.`}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ refund */
function ClaimRefund({ d, chain, title, reload }: { d: RequestDetail; chain: ChainConfig; title: string; reload: () => void }) {
  const c = d.viewer?.contribution;
  const who = d.viewer?.address;
  const refund = toBig(c?.refund);
  const state = c?.refund_claimed ? "This wallet already claimed its refund." : refund === 0n ? "There is nothing to refund to this wallet." : null;
  if (d.onchain_id == null || !who) return null;
  return (
    <WalletAction
      title={title} button="Claim refund" reload={reload} disabled={!!state}
      call={{ address: d.escrow, abi: chain.abi, functionName: "claimRefund", args: [BigInt(d.onchain_id), who] }}
    >
      {state ?? <>The escrow holds a refund of <span className="font-medium text-ink">{fmtToken(refund, d.token)}</span> for this wallet.</>}
    </WalletAction>
  );
}

/* ------------------------------------------------------------------ a draft that is not on-chain yet */
export function FinishDraft({ d, chain, reload }: { d: RequestDetail; chain: ChainConfig; reload: () => void }) {
  const wallet = useWallet();
  const auth = useAuth();
  const steps = useSteps();
  const pending = d.pending_create;
  if (!d.draft) return null;
  if (!d.viewer?.is_draft_owner || !pending) {
    return <Note tone="warn">This request is a draft. It has not been opened on-chain, so it cannot be funded yet.</Note>;
  }
  async function finish() {
    if (!pending) return;
    const ok = await steps.run(openOnChain({ wallet, chain, id: d.id, escrow: d.escrow, terms: pending.terms, metadataUri: pending.metadata_uri }));
    if (ok) reload();
  }
  const shown = steps.busy || Object.keys(steps.states).length > 0;
  return (
    <Card className="px-5 py-4">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <div className="min-w-0 flex-1 basis-[260px]">
          <div className="text-[14px] font-semibold">This draft is not on-chain yet</div>
          <p className="mt-0.5 text-[12.5px] text-muted">The terms are saved. One wallet transaction opens the request on the escrow; after that it can be funded.</p>
        </div>
        <Button variant="primary" onClick={finish} disabled={steps.busy || !auth.signedIn || wallet.status !== "ready"}>{steps.busy ? "Waiting for the wallet" : "Finish opening on-chain"}</Button>
      </div>
      {shown && <StepList steps={OPEN_STEPS} states={steps.states} className="mt-3" />}
      <InlineError>{steps.error}</InlineError>
    </Card>
  );
}
