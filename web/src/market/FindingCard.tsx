/**
 * A disclosed finding as the public may see it (request page and registry), and the result of
 * verifying it independently. Everything here comes from the public API: nothing is shown that
 * the API did not return.
 */
import { Check, ShieldCheck, X } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { Button, Card, cx } from "../components/ui";
import { api } from "../lib/api";
import { titleCase } from "../lib/format";
import { errorText, fmtToken, isoDate, type DisclosedFinding, type TokenInfo, type VerifyResult } from "../lib/market";
import { ChainTime, Hash, InlineError, Tx } from "./parts";
import { FixStatusPill, TierTag, VerificationBadge } from "./status";

function Meta({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline gap-3 py-1">
      <dt className="label-micro w-[150px] shrink-0">{label}</dt>
      <dd className="min-w-0 flex-1 text-[12.5px] break-words text-ink-2">{children}</dd>
    </div>
  );
}

export function FindingCard({ finding: f, requestId, token, chainId, blockTime, showRequest }: {
  finding: DisclosedFinding;
  /** The request the finding belongs to (the registry carries it on the finding itself). */
  requestId?: string;
  token?: TokenInfo | null;
  chainId?: number | null;
  blockTime?: number | null;
  showRequest?: boolean;
}) {
  const rid = f.request ?? requestId;
  const [result, setResult] = useState<VerifyResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const canVerify = f.track === "zk" && !!f.proof && !!rid;

  async function verify() {
    if (!rid) return;
    setBusy(true);
    setError(null);
    try {
      setResult(await api.get<VerifyResult>(`/api/market/findings/${rid}/${f.id}/verify`));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="px-5 py-4">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="text-[14.5px] leading-snug font-semibold">{f.title ?? "Untitled finding"}</div>
          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12.5px] text-muted">
            {f.category && <span>{titleCase(f.category)}</span>}
            {(f.affected ?? []).map((a) => (
              <span key={a} className="font-mono text-[12px] text-ink-2">{a}</span>
            ))}
          </div>
        </div>
        <div className="shrink-0 pt-0.5"><TierTag name={f.tier_name} fallback="No reward tier" /></div>
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-2">
        <VerificationBadge facts={f} />
        <FixStatusPill status={f.fix_status} />
      </div>

      <dl className="mt-3 border-t border-line pt-2">
        {f.invariant && <Meta label="Invariant"><span className="font-mono text-[12px]">{f.invariant}</span></Meta>}
        {f.onchain && (
          <Meta label="On-chain record">
            {titleCase(f.onchain.status)}
            {token && <> · reward {fmtToken(f.onchain.reward, token)}</>}
            {f.onchain.paid ? " · paid" : " · not paid"}
            {f.onchain.status === "pending" && <> · challenge window ends <ChainTime at={f.onchain.challenge_end} now={blockTime} /></>}
          </Meta>
        )}
        {f.proof?.exploit_commitment && <Meta label="Exploit commitment"><Hash value={f.proof.exploit_commitment} /></Meta>}
        {f.proof?.finding_leaf && <Meta label="Finding leaf"><Hash value={f.proof.finding_leaf} /></Meta>}
        {f.proof?.tx && <Meta label="Submission tx"><Tx hash={f.proof.tx} chainId={chainId} /></Meta>}
        {(f.attestations ?? []).map((a) => (
          <Meta key={a.uid} label="Attestation">
            <span className="mr-2">{a.backend === "local" ? "Local" : a.backend.toUpperCase()}</span>
            <Hash value={a.uid} />
            {a.attester && <span className="ml-2 text-muted">by <Hash value={a.attester} head={6} tail={4} /></span>}
            {a.note && <span className="mt-0.5 block text-muted">{a.note}</span>}
          </Meta>
        ))}
        {showRequest && rid && (
          <Meta label="Request">
            <Link to={`/fund/${rid}`} className="font-medium underline decoration-line-strong underline-offset-2 hover:decoration-ink">{rid}</Link>
            {f.commit && <span className="ml-2 font-mono text-[12px] text-muted">commit {f.commit}</span>}
          </Meta>
        )}
        {f.disclosed_at && <Meta label="Disclosed">{isoDate(f.disclosed_at)} <span className="text-muted">(server clock)</span></Meta>}
      </dl>

      {canVerify && (
        <div className="mt-3">
          <Button size="sm" onClick={verify} disabled={busy} icon={<ShieldCheck size={13} />}>{busy ? "Verifying" : result ? "Verify again" : "Verify independently"}</Button>
          <InlineError>{error}</InlineError>
          {result && <VerifyPanel result={result} />}
        </div>
      )}
    </Card>
  );
}

/** The answer of `GET /api/market/findings/{rid}/{fid}/verify`, labelled by the same rule as the finding. */
export function VerifyPanel({ result: r }: { result: VerifyResult }) {
  const crypto = r.verified && r.cryptographic === true && !r.demonstration;
  const mark = (ok: boolean) =>
    ok ? <Check size={13} strokeWidth={2.75} className={cx("mt-[3px] shrink-0", crypto ? "text-ok" : "text-ink-2")} /> : <X size={13} strokeWidth={2.75} className="mt-[3px] shrink-0 text-bad" />;
  return (
    <div className="mt-3 rounded-xl border border-line bg-sunken px-4 py-3">
      <div className="flex flex-wrap items-center gap-2">
        {r.track === "attested" ? (
          <VerificationBadge facts={{ track: "attested" }} />
        ) : r.verified ? (
          <VerificationBadge facts={{ track: "zk", demonstration: !!r.demonstration, cryptographic: r.cryptographic === true, verification_status: r.status }} />
        ) : (
          <span className="inline-flex min-h-[22px] items-center rounded-[6px] border border-bad-line bg-bad-soft px-2 text-[11.5px] font-medium text-bad">Verification failed</span>
        )}
        {r.status && <span className="font-mono text-[11.5px] text-muted">{r.status}{r.mode ? ` · mode ${r.mode}` : ""}</span>}
      </div>
      {r.note && <p className="mt-2 text-[12.5px] text-ink-2">{r.note}</p>}
      {r.verified && r.demonstration && (
        <p className="mt-2 text-[12.5px] text-ink-2">
          The checks below passed for a mock artifact. They show that it is well formed and bound to this request. They do not prove the finding.
        </p>
      )}
      {(r.checks?.length ?? 0) > 0 && (
        <ul className="mt-2.5 space-y-1">
          {r.checks!.map((c) => (
            <li key={c.name} className="flex items-start gap-2 text-[12.5px]">
              {mark(c.passed)}
              <span className="w-[190px] shrink-0 text-ink-2">{titleCase(c.name)}</span>
              <span className="min-w-0 flex-1 font-mono text-[11.5px] break-all text-muted">{c.detail}</span>
            </li>
          ))}
          {r.merkle != null && (
            <li className="flex items-start gap-2 text-[12.5px]">
              {mark(r.merkle)}
              <span className="w-[190px] shrink-0 text-ink-2">Findings tree</span>
              <span className="min-w-0 flex-1 text-[12px] text-muted">{r.merkle ? "the finding leaf is in the committed findings tree" : "the finding leaf is not in the committed findings tree"}</span>
            </li>
          )}
          {r.onchain_verifier && (
            <li className="flex items-start gap-2 text-[12.5px]">
              {mark(r.onchain_verifier.accepted)}
              <span className="w-[190px] shrink-0 text-ink-2">Escrow verifier contract</span>
              <span className="min-w-0 flex-1 text-[12px] text-muted">
                {r.onchain_verifier.detail}
                {r.demonstration && " (this escrow uses a mock verifier)"}
              </span>
            </li>
          )}
        </ul>
      )}
    </div>
  );
}
