/**
 * Controller verification: request a challenge, prove control of the repository (a file at the
 * audited commit, or an operator's attestation) and of the address (a signature), and see every
 * recorded attempt. Access to the private report is granted by the backend only, after its own
 * policy passes; nothing here decides it.
 */
import { useState } from "react";
import { Button, Card, CodeBlock, Pill } from "../../components/ui";
import { api } from "../../lib/api";
import { isAddress, isoDate, methodLabel, type ControllerStatus, type VerificationRecord } from "../../lib/market";
import { useWallet } from "../../lib/wallet";
import { Addr, CopyButton, InlineError, Input, Labeled, Note, Row, Rows, Section, Tx, useAction } from "../parts";

export function VerificationSection({ id, status, chainId, isOperator, onChanged }: {
  id: string;
  status: { data: ControllerStatus | null; error: string | null; loading: boolean };
  chainId: number;
  isOperator: boolean;
  /** Verification can change the viewer's roles: the page reloads what depends on them. */
  onChanged: () => void;
}) {
  const wallet = useWallet();
  const act = useAction();
  const s = status.data;
  const rec = s?.record ?? null;
  const base = `/api/market/controller/${id}`;

  const challenge = () => act.run(async () => { await api.post<VerificationRecord>(`${base}/challenge`); onChanged(); });
  const submit = (body: Record<string, unknown>) => act.run(async () => { await api.post<VerificationRecord>(`${base}/verify`, body); onChanged(); });

  async function signMessage() {
    if (!rec) return;
    await act.run(async () => {
      const signature = await wallet.signMessage(rec.message);
      await api.post(`${base}/verify`, { method: "signed_message", signature });
      onChanged();
    });
  }

  async function signTyped() {
    if (!rec) return;
    await act.run(async () => {
      const signature = await wallet.signTypedData(rec.typed_data);
      await api.post(`${base}/verify`, { method: "eip712", signature });
      onChanged();
    });
  }

  const file = rec ? JSON.stringify(rec.config_content, null, 2) : "";
  const verified = rec?.status === "verified";

  return (
    <Section
      id="verification" title="Controller verification"
      aside={s ? (s.verified ? <Pill tone="ok">Controller verified</Pill> : <Pill tone="warn">No verified controller</Pill>) : undefined}
    >
      {status.error && !s && <Note tone="warn">The verification status could not be loaded: {status.error}</Note>}
      {s && (
        <Rows>
          <Row label="Verified controller">{s.verified && s.controller ? <Addr value={s.controller} /> : <span className="text-muted">None yet. The private report is delivered only to a verified controller.</span>}</Row>
          <Row label="Your address">
            {rec ? (
              <>
                <Addr value={rec.address} />
                <span className="ml-3">{verified ? <Pill tone="ok">Verified</Pill> : <Pill tone="idle">Evidence incomplete</Pill>}</span>
              </>
            ) : (
              <span className="text-muted">No challenge requested with this wallet.</span>
            )}
          </Row>
          {rec?.policy && <Row label="Policy">Verified with: {rec.policy}.</Row>}
          {rec?.onchain_tx && <Row label="Named on-chain in"><Tx hash={rec.onchain_tx} chainId={chainId} /></Row>}
          {rec?.onchain_error && <Row label="On-chain step"><span className="text-bad">{rec.onchain_error}</span></Row>}
        </Rows>
      )}

      {s && !rec && (
        <Card className="mt-3 flex flex-wrap items-center justify-between gap-x-6 gap-y-3 px-5 py-4">
          <p className="min-w-0 flex-1 basis-[280px] text-[13px] text-muted">
            To be verified as this project's controller you prove two things: control of the repository, and control of the address you are signed in with. Start by requesting a challenge.
          </p>
          <Button variant="primary" onClick={challenge} disabled={act.busy}>{act.busy ? "Requesting" : "Request challenge"}</Button>
        </Card>
      )}

      {rec && (rec.methods?.length ?? 0) > 0 && (
        <Card className="mt-3 overflow-hidden">
          <div className="label-micro border-b border-line px-5 py-2">Recorded evidence</div>
          {rec.methods.map((m) => (
            <div key={m.method} className="flex items-start gap-4 border-b border-line px-5 py-2.5 last:border-0">
              <div className="w-[230px] shrink-0 text-[13px] font-medium">{methodLabel[m.method] ?? m.method}</div>
              <div className="w-[76px] shrink-0">{m.ok ? <Pill tone="ok">Accepted</Pill> : <Pill tone="bad">Failed</Pill>}</div>
              <div className="min-w-0 flex-1 text-[12.5px] text-ink-2">{m.detail}</div>
              <div className="shrink-0 text-[12px] text-muted">{isoDate(m.at)}</div>
            </div>
          ))}
        </Card>
      )}

      {rec && !verified && (
        <div className="mt-3 grid grid-cols-1 gap-3 xl:grid-cols-2">
          <Card className="px-5 py-4">
            <div className="text-[14px] font-semibold">1. Repository file</div>
            <p className="mt-1 text-[12.5px] text-muted">
              Commit this as <span className="font-mono text-ink-2">{rec.config_file}</span> at the root of the repository, at the audited commit, then check it.
            </p>
            <div className="mt-3 flex items-center justify-between">
              <span className="font-mono text-[12px] text-muted">{rec.config_file}</span>
              <span className="inline-flex items-center gap-1 text-[12px] text-muted">Copy <CopyButton text={file} label="Copy the file content" /></span>
            </div>
            <div className="mt-1.5"><CodeBlock code={file} maxHeight={200} /></div>
            <Button className="mt-3" onClick={() => submit({ method: "repo_file" })} disabled={act.busy}>Check repository file</Button>
            <p className="mt-2 text-[12px] text-muted">A repository that cannot carry a file is verified by an operator's attestation instead.</p>
          </Card>
          <Card className="px-5 py-4">
            <div className="text-[14px] font-semibold">2. Signature</div>
            <p className="mt-1 text-[12.5px] text-muted">Sign the challenge with the wallet you are signed in with. Signing sends no transaction.</p>
            <pre className="scroll-thin mt-3 max-h-[200px] overflow-auto rounded-[10px] border border-line bg-sunken px-3 py-2.5 font-mono text-[12px] leading-[1.6] whitespace-pre-wrap text-ink-2">{rec.message}</pre>
            <div className="mt-3 flex flex-wrap gap-2">
              <Button variant="primary" onClick={signMessage} disabled={act.busy || wallet.status !== "ready"}>Sign challenge</Button>
              <Button onClick={signTyped} disabled={act.busy || wallet.status !== "ready"}>Sign typed data (EIP-712)</Button>
            </div>
          </Card>
        </div>
      )}
      <InlineError>{act.error}</InlineError>

      {isOperator && <Attest id={id} onChanged={onChanged} />}
    </Section>
  );
}

/** Operators only: vouch for a controller after a manual check. The controller must have requested a challenge first. */
function Attest({ id, onChanged }: { id: string; onChanged: () => void }) {
  const act = useAction();
  const [address, setAddress] = useState("");
  const [note, setNote] = useState("");
  const [out, setOut] = useState<VerificationRecord | null>(null);
  async function attest() {
    const r = await act.run(() => api.post<VerificationRecord>(`/api/market/controller/${id}/verify`, { method: "operator_attested", address: address.trim(), note: note.trim() }));
    if (r) {
      setOut(r);
      onChanged();
    }
  }
  return (
    <Card className="mt-3 px-5 py-4">
      <div className="flex items-center gap-2">
        <span className="text-[14px] font-semibold">Attest controller</span>
        <Pill tone="idle">Operator</Pill>
      </div>
      <p className="mt-1 text-[12.5px] text-muted">
        Records that you checked this address controls the project. It replaces the repository file, not the controller's signature, and the address must have requested a challenge.
      </p>
      <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] sm:items-end">
        <Labeled label="Controller address"><Input value={address} onChange={(e) => setAddress(e.target.value)} placeholder="0x…" className="font-mono" /></Labeled>
        <Labeled label="Note"><Input value={note} onChange={(e) => setNote(e.target.value)} placeholder="How the identity was checked" maxLength={500} /></Labeled>
        <Button onClick={attest} disabled={act.busy || !isAddress(address)}>{act.busy ? "Attesting" : "Attest"}</Button>
      </div>
      <InlineError>{act.error}</InlineError>
      {out && (
        <p className="mt-2 text-[12.5px] text-ink-2">
          Recorded for <Addr value={out.address} />. Status: {out.status === "verified" ? "verified" : "evidence still incomplete (the controller's signature is missing)"}.
          {out.onchain_tx && <> Named on-chain in <Tx hash={out.onchain_tx} />.</>}
          {out.onchain_error && <span className="text-bad"> {out.onchain_error}</span>}
        </p>
      )}
    </Card>
  );
}
