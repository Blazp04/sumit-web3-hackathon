/** Small shared pieces of the marketplace views: rows, hashes, form controls, the connect prompt. */
import { ArrowLeft, Check, Copy, ExternalLink, Wallet } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes } from "react";
import { Link } from "react-router-dom";
import { Button, Card, Empty, ErrorNote, Skeleton, cx } from "../components/ui";
import { chainDate, errorText, shortHash, timeLeft, txUrl } from "../lib/market";
import { useAuth, useMarket, useWallet } from "../lib/wallet";

/* ------------------------------------------------------------------ navigation and layout */
export function BackLink({ to, children }: { to: string; children: ReactNode }) {
  return (
    <Link to={to} className="mb-4 inline-flex items-center gap-1.5 text-[13px] text-muted hover:text-ink">
      <ArrowLeft size={14} /> {children}
    </Link>
  );
}

export function Section({ id, title, aside, children, className }: { id?: string; title: ReactNode; aside?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section id={id} className={cx("mb-8 scroll-mt-6", className)}>
      <div className="mb-3 flex items-baseline justify-between gap-4">
        <h2 className="text-[15px] font-bold tracking-[-0.01em]">{title}</h2>
        {aside && <div className="text-right text-[12.5px] text-muted">{aside}</div>}
      </div>
      {children}
    </section>
  );
}

/** One "name: value" line of a details card. */
export function Row({ label, children, mono }: { label: ReactNode; children: ReactNode; mono?: boolean }) {
  return (
    <div className="flex items-start gap-4 border-b border-line px-5 py-2.5 last:border-0">
      <dt className="w-[170px] shrink-0 text-[13px] text-muted">{label}</dt>
      <dd className={cx("min-w-0 flex-1 text-[13px] break-words text-ink", mono && "font-mono text-[12.5px]")}>{children}</dd>
    </div>
  );
}

export function Rows({ children }: { children: ReactNode }) {
  return (
    <Card className="overflow-hidden">
      <dl>{children}</dl>
    </Card>
  );
}

export function Note({ children, tone = "idle" }: { children: ReactNode; tone?: "idle" | "warn" }) {
  return (
    <div className={cx("rounded-xl border px-4 py-3 text-[13px]", tone === "warn" ? "border-warn-line bg-warn-soft text-warn" : "border-line bg-sunken text-ink-2")}>
      {children}
    </div>
  );
}

export function CardSkeleton({ rows = 4 }: { rows?: number }) {
  return (
    <Card className="space-y-3 p-5">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-6" />
      ))}
    </Card>
  );
}

/* ------------------------------------------------------------------ copy, hashes, addresses, time */
export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setDone(true);
      timer.current = window.setTimeout(() => setDone(false), 1400);
    } catch {
      /* clipboard not available: the text stays selectable */
    }
  }
  return (
    <button type="button" onClick={copy} aria-label={label} title={done ? "Copied" : label} className="inline-flex shrink-0 rounded p-0.5 text-faint hover:bg-ink/5 hover:text-ink">
      {done ? <Check size={12} strokeWidth={2.5} /> : <Copy size={12} />}
    </button>
  );
}

/** A hash or address: shortened, monospace, copyable, with the full value in the tooltip. */
export function Hash({ value, head = 10, tail = 6, full }: { value: string | null | undefined; head?: number; tail?: number; full?: boolean }) {
  if (!value) return <span className="text-faint">–</span>;
  return (
    <span className="inline-flex max-w-full items-center gap-1 align-middle font-mono text-[12.5px]" title={value}>
      <span className={cx(full && "break-all")}>{full ? value : shortHash(value, head, tail)}</span>
      <CopyButton text={value} />
    </span>
  );
}

export function Addr({ value }: { value: string | null | undefined }) {
  return <Hash value={value} head={8} tail={6} />;
}

/** A transaction hash, linked to a block explorer where the chain has one. */
export function Tx({ hash, chainId }: { hash: string | null | undefined; chainId?: number | null }) {
  if (!hash) return <span className="text-faint">–</span>;
  const url = txUrl(chainId, hash);
  return (
    <span className="inline-flex items-center gap-1">
      <Hash value={hash} head={8} tail={4} />
      {url && (
        <a href={url} target="_blank" rel="noreferrer" aria-label="Open in the block explorer" className="text-faint hover:text-ink">
          <ExternalLink size={12} />
        </a>
      )}
    </span>
  );
}

/** A time on the chain's clock, with the distance from `now` (the response's `block_time`). */
export function ChainTime({ at, now, withTime = true }: { at: number | null | undefined; now?: number | null; withTime?: boolean }) {
  if (!at) return <span className="text-faint">Not set</span>;
  const rel = timeLeft(at, now);
  return (
    <span className="whitespace-nowrap">
      {chainDate(at, withTime)}
      {rel && <span className="text-muted"> · {rel}</span>}
    </span>
  );
}

/* ------------------------------------------------------------------ form controls */
const control = "h-9 w-full rounded-lg border border-line-strong bg-surface px-2.5 text-[13.5px] text-ink placeholder:text-faint disabled:bg-sunken disabled:text-muted";

export function Input({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...rest} className={cx(control, className)} />;
}

export function Select({ className, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select {...rest} className={cx(control, className)}>
      {children}
    </select>
  );
}

export function Labeled({ label, hint, children, className }: { label: string; hint?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <label className={cx("block", className)}>
      <span className="label-micro mb-1.5 block">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-[12px] text-muted">{hint}</span>}
    </label>
  );
}

export function Checkbox({ checked, onChange, children, disabled }: { checked: boolean; onChange: (v: boolean) => void; children: ReactNode; disabled?: boolean }) {
  return (
    <label className={cx("flex items-start gap-2.5 text-[13px] text-ink-2", disabled && "opacity-50")}>
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} className="mt-[3px] size-3.5 accent-ink" />
      <span>{children}</span>
    </label>
  );
}

/* ------------------------------------------------------------------ actions */
/** Run one async action at a time and keep its failure as a sentence. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);
  const run = useCallback(async <T,>(fn: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true);
    setError(null);
    try {
      return await fn();
    } catch (e) {
      if (alive.current) setError(errorText(e));
      return undefined;
    } finally {
      if (alive.current) setBusy(false);
    }
  }, []);
  return { busy, error, run, setError };
}

export function InlineError({ children }: { children: ReactNode }) {
  if (!children) return null;
  return <p className="mt-2 text-[12.5px] text-bad">{children}</p>;
}

/* ------------------------------------------------------------------ chain and wallet states */
/** Shown by every marketplace page while the configuration loads, or when there is no chain to talk to. */
export function ChainGate({ children }: { children: ReactNode }) {
  const market = useMarket();
  if (market.loading && !market.config) return <CardSkeleton />;
  if (!market.config) {
    return <ErrorNote>The marketplace configuration could not be loaded: {market.error ?? "no answer"}. Is `breachzero serve` running?</ErrorNote>;
  }
  if (!market.chain) {
    return (
      <Card>
        <Empty title="The chain is not available" action={<Button onClick={market.reload} disabled={market.loading}>{market.loading ? "Checking" : "Check again"}</Button>}>
          Start the local node and deploy the contracts (scripts/local/chain.sh start, then scripts/local/deploy.sh). The rest of the app works without it.
        </Empty>
      </Card>
    );
  }
  return <>{children}</>;
}

/** Asks for a connected, signed-in wallet. Renders nothing once there is one. */
export function ConnectPrompt({ children, compact }: { children?: ReactNode; compact?: boolean }) {
  const wallet = useWallet();
  const auth = useAuth();
  if (auth.signedIn) return null;
  const text = children ?? "Connect a wallet and sign in to continue.";
  const body =
    wallet.status === "unavailable" ? (
      <p className="text-[13px] text-muted">{wallet.reason ?? "No wallet is available."}</p>
    ) : (
      <>
        <p className="text-[13px] text-muted">{text}</p>
        {auth.error && <p className="mt-1.5 text-[12.5px] text-bad">Sign-in failed: {auth.error}</p>}
        <Button variant="primary" className="mt-3" icon={<Wallet size={15} />} onClick={wallet.openConnect} disabled={wallet.status !== "ready"}>
          {wallet.status !== "ready" ? "Loading wallet" : wallet.address ? "Sign in with this wallet" : "Connect wallet"}
        </Button>
      </>
    );
  if (compact) return <div>{body}</div>;
  return <Card className="px-5 py-4">{body}</Card>;
}
