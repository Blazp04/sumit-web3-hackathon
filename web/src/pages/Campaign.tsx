/**
 * A community audit campaign (/c/:id): the public page a project shares so its users can fund
 * the audit. Same look as the request flow (/launch): the dot backdrop, the corner logo, a
 * dashboard-style headline, one command bar to donate, a visual of the money, and every
 * donation listed with its wallet and transaction.
 *
 * The money is shown as the contract block filling up (launch/fundVisuals.tsx).
 */
import { AnimatePresence, animate, motion, useReducedMotion } from "motion/react";
import { ArrowRight, ArrowUpRight, Check, LoaderCircle, Wallet, X, Zap } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import { Mark } from "../components/Brand";
import { AddressDot } from "../components/WalletConnect";
import { cx } from "../components/ui";
import { PageBackdrop } from "../launch/backdrop";
import { ChainStage } from "../launch/stage";
import { FundPool } from "../launch/fundVisuals";
import { DEMO_ID, donate, raised, sourceLabel, useCampaign, type Campaign as CampaignT } from "../lib/campaigns";
import { donateOnchain, requestToCampaign, useFlowWallet, useRequest, type FlowWallet } from "../launch/onchain";
import { hasBrowserWallet, shortAddress } from "../lib/publicWallet";
import { brand } from "../lib/brandColor";

const DISPLAY = "font-display font-bold tracking-[-0.04em]";
const AMOUNTS = [5, 25, 100];

export default function Campaign() {
  const { id } = useParams();
  const wallet = useFlowWallet();
  // A campaign opened on the escrow is read from it (and kept fresh); the demo and offline campaigns stay local.
  const remote = useRequest(id, wallet.onchain && id !== DEMO_ID);
  const local = useCampaign(id);
  const c = remote.detail ? requestToCampaign(remote.detail) : local;
  const compact = useNarrow();

  const [amount, setAmount] = useState(5);
  const [custom, setCustom] = useState("");
  const [connectOpen, setConnectOpen] = useState(false);
  const [pending, setPending] = useState<number | null>(null);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [splash, setSplash] = useState(0);
  const [thanks, setThanks] = useState<number | null>(null);

  const value = custom ? Math.max(0, Math.floor(Number(custom) || 0)) : amount;

  async function send(v: number) {
    if (!c || !wallet.address || v < 1) return;
    setSending(true);
    setError(null);
    try {
      if (remote.detail && wallet.chain) {
        await donateOnchain(wallet.api, wallet.chain, remote.detail, v);
        await remote.reload();
      } else {
        await donate(c.id, wallet.address, v);
      }
      setSplash((s) => s + 1);
      setThanks(v);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSending(false);
    }
  }

  function onDonate() {
    if (!wallet.address) {
      setPending(value);
      if (wallet.onchain) wallet.connect();
      else setConnectOpen(true);
      return;
    }
    send(value);
  }

  // once a wallet connects: close the dialog, and finish a donation that was waiting for it
  useEffect(() => {
    if (!wallet.address) return;
    setConnectOpen(false);
    if (pending !== null) {
      const v = pending;
      setPending(null);
      send(v);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wallet.address]);

  useEffect(() => {
    if (thanks === null) return;
    const t = setTimeout(() => setThanks(null), 2600);
    return () => clearTimeout(t);
  }, [thanks]);

  if (!c && remote.loading) return <PageBackdrop className="min-h-dvh">{null}</PageBackdrop>;
  if (!c) {
    return (
      <PageBackdrop className="flex flex-col items-center justify-center px-6 text-center">
        <CornerLogo />
        <h1 className={cx(DISPLAY, "relative text-[40px] leading-none")}>Campaign not found.</h1>
        <p className="relative mt-3 max-w-sm text-[14.5px] text-muted">The link may be mistyped, or the campaign was made in another browser: campaigns are kept in the browser until the back end lands.</p>
        <Link to="/launch" className="relative mt-6 inline-flex h-12 items-center gap-2 rounded-full bg-brand px-6 text-[15px] font-semibold text-on-brand hover:bg-brand-strong">
          Start a campaign <ArrowRight size={16} />
        </Link>
      </PageBackdrop>
    );
  }

  const total = raised(c);
  const pct = c.goalUsd > 0 ? total / c.goalUsd : 0;
  const donors = new Set(c.donations.map((d) => d.from.toLowerCase())).size;

  return (
    <PageBackdrop>
      <CornerLogo />
      <div className="fixed top-4 right-5 z-30"><WalletChip w={wallet} onConnect={() => (wallet.onchain ? wallet.connect() : setConnectOpen(true))} /></div>

      {/* the first screen: laid out like /launch, the chain on the same stage */}
      <div className="relative mx-auto flex h-dvh max-w-[1200px] flex-col px-5 pt-[60px] pb-3 lg:px-8">
        <section className="relative flex min-h-0 flex-1 flex-col">
          <div className="relative z-10 flex shrink-0 flex-col items-center text-center">
            <h1 className={cx(DISPLAY, "text-[36px] leading-[1] [view-transition-name:hero-title] sm:text-[52px] lg:text-[60px]")}>
              Help audit {c.projectName}
              <span className="block text-faint">before someone else breaks it.</span>
            </h1>
            <div className="mt-4 max-w-[560px] text-[15px] leading-relaxed text-ink-2 [view-transition-name:hero-sub]">
              <p className="flex flex-wrap items-center justify-center gap-x-2">
                {c.source.kind === "github" ? (
                  <a href={c.source.repo} target="_blank" rel="noreferrer" className="font-mono text-[13.5px] underline-offset-4 hover:text-ink hover:underline">{sourceLabel(c.source)}</a>
                ) : (
                  <span className="font-mono text-[13.5px]">{sourceLabel(c.source)}</span>
                )}
                <span className="text-muted">by</span>
                <span className="inline-flex items-center gap-1.5 font-mono text-[13.5px]"><AddressDot address={c.owner} size={14} />{shortAddress(c.owner)}</span>
              </p>
              <p>
                <CountUp value={total} prefix="$" delay={sending || splash ? 1.1 : 0} className="font-display text-[17px] font-bold tracking-[-0.02em] text-ink" /> raised of ${c.goalUsd.toLocaleString()} target ·{" "}
                <CountUp value={Math.round(pct * 100)} suffix="%" delay={sending || splash ? 1.1 : 0} className="font-semibold text-ink" /> · {donors} donor{donors === 1 ? "" : "s"}
              </p>
            </div>

          {/* donate */}
            <div className="relative mt-5 flex w-full max-w-[640px] flex-col items-center gap-2 [view-transition-name:hero-bar]">
              <div className="flex w-full flex-col gap-2 rounded-[22px] border border-line bg-surface p-2 shadow-[0_20px_50px_-30px_rgba(11,11,12,0.45)] sm:h-16 sm:flex-row sm:items-center sm:rounded-full">
                <div className="flex flex-1 items-center gap-1 rounded-full bg-ink/[0.05] p-1">
                  {AMOUNTS.map((a) => (
                    <button
                      key={a} onClick={() => { setAmount(a); setCustom(""); }}
                      className={cx("relative h-10 flex-1 rounded-full text-[14px] font-semibold transition-colors", !custom && amount === a ? "text-on-ink" : "text-muted hover:text-ink")}
                    >
                      {!custom && amount === a && <motion.span layoutId="amt" className="absolute inset-0 rounded-full bg-ink" transition={{ type: "spring", stiffness: 500, damping: 38 }} />}
                      <span className="relative">${a}</span>
                    </button>
                  ))}
                  <label className={cx("flex h-10 flex-1 items-center rounded-full px-3 transition-colors", custom ? "bg-surface ring-2 ring-ink" : "")}>
                    <span className="font-mono text-[13px] text-faint">$</span>
                    <input inputMode="numeric" value={custom} onChange={(e) => setCustom(e.target.value.replace(/[^0-9]/g, ""))} placeholder="other" aria-label="Other amount" className="w-full min-w-0 bg-transparent px-1 font-mono text-[14px] outline-none placeholder:text-faint" />
                  </label>
                </div>
                <button
                  onClick={onDonate} disabled={sending || value < 1}
                  className="inline-flex h-12 items-center justify-center gap-2 rounded-full bg-brand px-6 text-[15px] font-semibold whitespace-nowrap text-on-brand transition-colors hover:bg-brand-strong disabled:opacity-60"
                >
                  {sending ? <><LoaderCircle size={16} className="animate-spin" /> Confirming…</> : <>Donate ${value} <ArrowRight size={16} /></>}
                </button>
              </div>
              <span className="relative h-5 text-[12.5px] text-muted">
                <AnimatePresence mode="wait" initial={false}>
                  <motion.span key={thanks !== null ? "thanks" : error ? "error" : "hint"} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -4 }} transition={{ duration: 0.18 }} className="inline-flex items-center gap-1.5">
                    {thanks !== null ? (
                      <><span className="flex size-4 items-center justify-center rounded-full bg-brand text-on-brand"><Check size={10} strokeWidth={3.5} /></span><span className="font-semibold text-ink">Thank you. ${thanks} is in the pool.</span></>
                    ) : error ? (
                      <span className="text-bad">{error}</span>
                    ) : wallet.address ? "Your donation is listed below with your wallet address." : "You connect a wallet to donate. The target is a placeholder until pricing is set."}
                  </motion.span>
                </AnimatePresence>
              </span>
            </div>
          </div>

          <ChainStage>
            <FundPool raised={total} goal={c.goalUsd} donations={c.donations} splash={splash} compact={compact} />
          </ChainStage>

          <button
            onClick={() => document.getElementById("details")?.scrollIntoView({ behavior: "smooth" })}
            className="absolute inset-x-0 bottom-0 mx-auto hidden w-fit items-center gap-2 font-mono text-[10.5px] tracking-[0.16em] text-faint uppercase hover:text-ink sm:flex"
          >
            ↓ From the team · every donation
          </button>
        </section>
      </div>

      <main id="details" className="relative mx-auto max-w-[1200px] px-5 pt-10 pb-24 lg:px-8">
        <section className="grid grid-cols-1 gap-8 lg:grid-cols-[1fr_440px]">
          <div>
            <h2 className={cx(DISPLAY, "text-[22px] tracking-[-0.02em]")}>From the team</h2>
            {c.brief ? <p className="mt-3 max-w-[620px] text-[15px] leading-relaxed whitespace-pre-line text-ink-2">{c.brief}</p> : <p className="mt-3 text-[14px] text-muted">No brief given. The audit checks everything.</p>}
            {c.focus.length > 0 && (
              <div className="mt-4 flex flex-wrap gap-2">
                {c.focus.map((f) => <span key={f} className="inline-flex h-7 items-center rounded-full border border-line-strong bg-surface px-3 text-[12px] font-medium text-ink-2">{f}</span>)}
              </div>
            )}
            <div className="mt-8 grid max-w-[620px] grid-cols-1 gap-3 sm:grid-cols-3">
              {[
                ["01", "Attacked in a sandbox", "AI agents and fuzzers try to break it on a private chain."],
                ["02", "Proven by tests", "Every finding comes with a test that fails on the code."],
                ["03", "Fixed and re-attacked", "Fixes are attacked again until the checks pass."],
              ].map(([n, t, d]) => (
                <div key={n} className="rounded-[16px] border border-line bg-surface/80 p-4">
                  <span className="font-mono text-[11px] text-faint">{n}</span>
                  <div className="mt-1 text-[13.5px] font-semibold">{t}</div>
                  <div className="mt-1 text-[12.5px] leading-relaxed text-muted">{d}</div>
                </div>
              ))}
            </div>
          </div>
          <Donors c={c} />
        </section>
      </main>

      <ConnectDialog w={wallet} open={connectOpen} onClose={() => { setConnectOpen(false); if (!wallet.address) setPending(null); }} />
    </PageBackdrop>
  );
}

/* ------------------------------------------------------------------ donors */

function Donors({ c }: { c: CampaignT }) {
  const [all, setAll] = useState(false);
  const list = all ? c.donations : c.donations.slice(0, 8);
  return (
    <section className="rounded-(--radius-card) border border-line bg-surface">
      <div className="flex items-baseline justify-between border-b border-line px-5 py-4">
        <h2 className={cx(DISPLAY, "text-[17px] tracking-[-0.02em]")}>Donations</h2>
        <span className="font-mono text-[11px] text-muted">every wallet, in the open</span>
      </div>
      {c.donations.length === 0 ? (
        <p className="px-5 py-10 text-center text-[13.5px] text-muted">No donations yet. Be the first.</p>
      ) : (
        <ul>
          <AnimatePresence initial={false}>
            {list.map((d) => (
              <motion.li
                key={d.tx} layout
                initial={{ opacity: 0, height: 0, backgroundColor: `${brand.base}59` }} animate={{ opacity: 1, height: "auto", backgroundColor: `${brand.base}00` }}
                transition={{ duration: 0.45, backgroundColor: { duration: 2 } }}
                className="border-b border-line last:border-0"
              >
                <div className="flex items-center gap-3 px-5 py-3 text-[13px]">
                  <AddressDot address={d.from} size={26} />
                  <div className="min-w-0 flex-1">
                    <div className="font-mono text-ink" title={d.from}>{shortAddress(d.from)}</div>
                    <div className="font-mono text-[11px] text-faint" title={d.tx}>tx {d.tx.slice(0, 10)}…{d.tx.slice(-6)}</div>
                  </div>
                  <div className="text-right">
                    <div className="font-semibold">${d.amountUsd.toLocaleString()}</div>
                    <div className="text-[11px] text-muted">{ago(d.at)}</div>
                  </div>
                </div>
              </motion.li>
            ))}
          </AnimatePresence>
        </ul>
      )}
      {c.donations.length > 8 && (
        <button onClick={() => setAll((a) => !a)} className="w-full border-t border-line py-3 text-[13px] font-medium text-muted hover:text-ink">
          {all ? "Show fewer" : `Show all ${c.donations.length}`}
        </button>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------ bits */

/**
 * A number that counts to its new value when it changes, with a short lime flash: the header
 * total after a donation. `delay` lets it wait for the coins to land in the pool.
 */
function CountUp({ value, prefix = "", suffix = "", delay = 0, className }: { value: number; prefix?: string; suffix?: string; delay?: number; className?: string }) {
  const ref = useRef<HTMLSpanElement>(null);
  const shown = useRef(value);
  const reduce = useReducedMotion();
  const fmt = (n: number) => `${prefix}${Math.round(n).toLocaleString()}${suffix}`;
  useEffect(() => {
    const el = ref.current;
    if (!el || shown.current === value) return;
    if (reduce) { el.textContent = fmt(value); shown.current = value; return; }
    const from = shown.current;
    shown.current = value;
    const count = animate(from, value, { delay, duration: 0.9, ease: [0.22, 1, 0.36, 1], onUpdate: (n) => { el.textContent = fmt(n); } });
    const pop = animate(el, { color: ["var(--color-ink)", brand.deep, "var(--color-ink)"], scale: [1, 1.08, 1] }, { delay, duration: 1.1 });
    return () => { count.stop(); pop.stop(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value]);
  // render what is shown, not the target: the animation, not React, moves it to the new value
  return <span ref={ref} className={cx("inline-block", className)}>{fmt(shown.current)}</span>;
}

/** True on small screens, where the pool visual closes in on the block. */
function useNarrow() {
  const q = "(max-width: 639px)";
  const [narrow, setNarrow] = useState(() => window.matchMedia(q).matches);
  useEffect(() => {
    const m = window.matchMedia(q);
    const on = () => setNarrow(m.matches);
    m.addEventListener("change", on);
    return () => m.removeEventListener("change", on);
  }, []);
  return narrow;
}

function CornerLogo() {
  return (
    <Link to="/launch" viewTransition aria-label="BreachZero" className="fixed top-5 left-6 z-30 flex items-center gap-2 text-ink/55 transition-colors [view-transition-name:corner-logo] hover:text-ink">
      <Mark size={18} color="currentColor" />
      <span className="font-display text-[14px] font-bold tracking-[-0.01em]">BreachZero</span>
    </Link>
  );
}

function WalletChip({ w, onConnect }: { w: FlowWallet; onConnect: () => void }) {
  if (!w.address)
    return (
      <button onClick={onConnect} className="inline-flex h-10 items-center gap-2 rounded-full border border-line-strong bg-surface/80 px-4 text-[13px] font-semibold backdrop-blur transition-colors hover:border-ink">
        <Wallet size={15} /> Connect wallet
      </button>
    );
  return (
    <button onClick={w.disconnect ?? onConnect} title={w.disconnect ? "Disconnect" : "Wallet"} className="group inline-flex h-10 items-center gap-2 rounded-full border border-line-strong bg-surface/80 pr-3.5 pl-1.5 font-mono text-[12.5px] backdrop-blur transition-colors hover:border-ink">
      <AddressDot address={w.address} size={26} />
      {shortAddress(w.address)}
      {w.kind === "demo" && <span className="rounded bg-brand px-1 font-sans text-[9.5px] font-bold text-on-brand">DEMO</span>}
      {w.disconnect && <X size={13} className="text-faint group-hover:text-ink" />}
    </button>
  );
}

function ConnectDialog({ w, open, onClose }: { w: FlowWallet; open: boolean; onClose: () => void }) {
  useEffect(() => {
    if (!open) return;
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [open, onClose]);
  return (
    <AnimatePresence>
      {open && (
        <motion.div className="fixed inset-0 z-50 flex items-center justify-center p-4" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
          <div className="absolute inset-0 bg-ink/30 backdrop-blur-sm" onClick={onClose} />
          <motion.div
            role="dialog" aria-modal="true"
            className="relative w-full max-w-[420px] rounded-(--radius-card) border border-line bg-surface p-6 shadow-pop"
            initial={{ y: 20, scale: 0.97 }} animate={{ y: 0, scale: 1 }} exit={{ y: 12, scale: 0.98 }} transition={{ type: "spring", stiffness: 420, damping: 32 }}
          >
            <button onClick={onClose} aria-label="Close" className="absolute top-4 right-4 rounded-lg p-1.5 text-muted hover:bg-ink/5 hover:text-ink"><X size={17} /></button>
            <h2 className={cx(DISPLAY, "text-[24px] leading-tight")}>Connect to donate.</h2>
            <p className="mt-1 mb-5 text-[13px] text-muted">Your donation is sent from this wallet and listed publicly on the page.</p>
            <div className="flex flex-col gap-2.5">
              <Row icon={<Wallet size={18} />} title={w.connecting ? "Waiting for your wallet…" : "Browser wallet"} sub={hasBrowserWallet() ? "MetaMask, Rabby, Coinbase Wallet." : "No wallet extension found in this browser."} disabled={!hasBrowserWallet() || w.connecting} onClick={() => w.connect("injected")} />
              <Row icon={<Zap size={18} />} title="Demo wallet" sub="A random address, for trying the page." onClick={() => w.connect("demo")} />
            </div>
            {w.error && <p className="mt-3 text-[13px] text-bad">{w.error}</p>}
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

function Row({ icon, title, sub, onClick, disabled }: { icon: ReactNode; title: string; sub: string; onClick: () => void; disabled?: boolean }) {
  return (
    <button onClick={onClick} disabled={disabled} className="group flex items-center gap-4 rounded-[16px] border border-line bg-surface px-4 py-3.5 text-left transition-colors hover:border-ink disabled:opacity-50 disabled:hover:border-line">
      <span className="flex size-10 shrink-0 items-center justify-center rounded-full bg-sunken transition-colors group-hover:bg-ink group-hover:text-on-ink group-disabled:bg-sunken group-disabled:text-ink">{icon}</span>
      <span className="min-w-0 flex-1">
        <span className="block text-[14.5px] font-semibold">{title}</span>
        <span className="block text-[12.5px] text-muted">{sub}</span>
      </span>
      <ArrowUpRight size={16} className="text-faint group-hover:text-ink" />
    </button>
  );
}

function ago(t: number): string {
  const s = Math.max(1, Math.round((Date.now() - t) / 1000));
  if (s < 60) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} h ago`;
  return `${Math.round(h / 24)} d ago`;
}
