/**
 * The two hero screens of the request flow: the first screen and the funding step.
 *
 * Badge, a headline in the dashboard's voice, one line, then a single command bar (the repo and
 * who pays on the first screen; who pays, target and contact on the funding step). Under it, the
 * chain visual, sized to whatever height is left so the screen fits the window.
 */
import { AnimatePresence, motion } from "motion/react";
import type { ReactNode } from "react";
import { ArrowLeft, ArrowRight, ArrowUpRight, Check, LoaderCircle, Mail, Users, Wallet } from "lucide-react";
import { Link } from "react-router-dom";
import { cx } from "../components/ui";
import type { RepoCheck } from "../lib/github";
import { ChainStage, STAGE_VIEWBOX } from "./stage";
import { ChainVisual } from "./visuals";

type Funding = "self" | "community" | null;
export type HeroCtx = {
  repo: string; setRepo: (v: string) => void; check: RepoCheck;
  funding: Funding; setFunding: (f: "self" | "community") => void;
  goal: number; setGoal: (n: number) => void; contact: string; setContact: (s: string) => void;
  projectName: string; next: () => void; back: () => void; fundingOk: boolean;
  /** The repo field holds an org/repo that GitHub has not said is missing. */
  repoOk: boolean;
  /** Opening the campaign on the escrow: the step it is on, and why it failed. */
  opening?: string | null; openError?: string | null;
};

const DISPLAY = "font-display font-bold tracking-[-0.04em]";
const cleanRepo = (v: string) => v.replace(/^(https?:\/\/)?(www\.)?github\.com\//, "");

export function HeroScreen({ screen, ctx }: { screen: "start" | "fund"; ctx: HeroCtx }) {
  const start = screen === "start";
  return (
    <section className="relative flex min-h-0 flex-1 flex-col">
      <div className="relative z-10 flex shrink-0 flex-col items-center text-center">
        <h1 className={cx(DISPLAY, "text-[36px] leading-[1] [view-transition-name:hero-title] sm:text-[52px] lg:text-[60px]")}>
          {start ? "Get your contract attacked" : "Fund the audit"}
          <span className="block text-faint">{start ? "before someone else does." : "yourself, or with your community."}</span>
        </h1>
        {start && (
          <p className="mt-4 max-w-[540px] text-[15px] leading-relaxed text-ink-2 [view-transition-name:hero-sub]">
            AI agents attack it in an isolated sandbox. Every finding comes with a test that proves it. You pay, or your community does.
          </p>
        )}
        <div className={cx("flex w-full justify-center [view-transition-name:hero-bar]", start ? "mt-5" : "mt-7")}>{start ? <CommandBar ctx={ctx} /> : <FundBar ctx={ctx} />}</div>
      </div>

      {/* the stage: the same place and view as on the campaign page */}
      <ChainStage><ChainVisual mode={start ? "attack" : "fund"} viewBox={start ? STAGE_VIEWBOX : undefined} /></ChainStage>

      <div className={cx("absolute inset-x-0 bottom-0 hidden flex-wrap items-center justify-center gap-x-8 gap-y-1", start && "sm:flex")}>
        <span className="font-mono text-[10.5px] tracking-[0.16em] text-faint uppercase">What attacks your contract</span>
        {["Slither", "Mythril", "Echidna", "Medusa", "Foundry", "Claude"].map((t) => (
          <span key={t} className="font-display text-[16px] font-bold tracking-[-0.02em] text-ink/30">{t}</span>
        ))}
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ command bars */

const BAR = "flex w-full flex-col gap-2 rounded-[22px] border border-line bg-surface p-2 shadow-[0_20px_50px_-30px_rgba(11,11,12,0.45)] sm:h-16 sm:flex-row sm:items-center sm:rounded-full";
const GO = "inline-flex h-12 items-center justify-center gap-2 rounded-full bg-brand px-6 text-[15px] font-semibold whitespace-nowrap text-on-brand transition-colors hover:bg-brand-strong disabled:opacity-40";

function CommandBar({ ctx }: { ctx: HeroCtx }) {
  return (
    <div className="flex w-full max-w-[600px] flex-col items-center gap-3">
      <div className={BAR}>
        {/* The whole field is the label: a click anywhere in it, the prefix included, starts typing. */}
        <label className="flex h-12 min-w-0 flex-1 cursor-text items-center">
          <span className="pl-4 font-mono text-[14px] text-faint select-none">github.com/</span>
          <input
            spellCheck={false} value={ctx.repo} placeholder="org/repo" aria-label="GitHub repository"
            onChange={(e) => ctx.setRepo(cleanRepo(e.target.value))}
            className="h-full min-w-0 flex-1 bg-transparent font-mono text-[15px] outline-none placeholder:text-faint"
          />
          {ctx.check.state === "checking" && <LoaderCircle size={16} className="mr-2 animate-spin text-muted" />}
          {ctx.check.state === "found" && <span className="mr-2 flex size-5 items-center justify-center rounded-full bg-ink text-on-ink"><Check size={11} strokeWidth={3} /></span>}
        </label>
        <button onClick={ctx.next} disabled={!ctx.repoOk} title={ctx.repoOk ? undefined : "Enter a public GitHub repository first"} className={GO}>Start <ArrowRight size={16} /></button>
      </div>
      <Link to="/c/demo" viewTransition className="inline-flex items-center gap-1 text-[13px] font-medium text-muted underline-offset-4 hover:text-ink hover:underline">
        or see a campaign first <ArrowUpRight size={14} />
      </Link>
    </div>
  );
}

const PRESETS = [1000, 2500, 5000];

/** Who pays: two choices side by side, then the fields that choice needs, then the action. */
function FundBar({ ctx }: { ctx: HeroCtx }) {
  const community = ctx.funding === "community";
  return (
    <div className="flex w-full max-w-[760px] flex-col items-center gap-3">
      <div className="w-full rounded-[24px] border border-line bg-surface p-2 text-left">
        <div className="grid gap-2 sm:grid-cols-2">
          <PayChoice
            on={ctx.funding === "self"} onClick={() => ctx.setFunding("self")} icon={<Wallet size={17} />}
            title="I'll pay" sub="We send you a quote. You pay when you accept it."
          />
          <PayChoice
            on={community} onClick={() => ctx.setFunding("community")} icon={<Users size={17} />}
            title="Community" sub="A public page. Anyone chips in, every donation listed."
          />
        </div>

        <AnimatePresence initial={false}>
          {ctx.funding && (
            <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }} className="overflow-hidden">
              <div className="mt-2 flex flex-col gap-2 border-t border-line px-2 pt-3 pb-1 sm:flex-row sm:items-center">
                {community && (
                  <div className="flex h-12 shrink-0 items-center gap-1 rounded-full bg-sunken pr-1.5 pl-4" title="A placeholder until pricing is set">
                    <span className="mr-1 text-[12px] text-muted">Target</span>
                    <span className="font-mono text-[14px] text-faint">$</span>
                    <input
                      inputMode="numeric" value={ctx.goal ? ctx.goal.toLocaleString("en-US") : ""} aria-label="Funding target in dollars"
                      onChange={(e) => ctx.setGoal(Math.max(0, Number(e.target.value.replace(/[^0-9]/g, "")) || 0))}
                      className="w-[58px] bg-transparent font-mono text-[14px] font-semibold outline-none"
                    />
                    <span className="flex gap-0.5">
                      {PRESETS.map((v) => (
                        <button key={v} onClick={() => ctx.setGoal(v)} className={cx("h-9 rounded-full px-2.5 font-mono text-[11.5px] transition-colors", ctx.goal === v ? "bg-ink text-on-ink" : "text-muted hover:bg-surface hover:text-ink")}>
                          {v / 1000}k
                        </button>
                      ))}
                    </span>
                  </div>
                )}
                <label className="flex h-12 min-w-0 flex-1 items-center gap-2.5 rounded-full px-4 transition-colors focus-within:bg-sunken">
                  <Mail size={15} className="shrink-0 text-faint" />
                  <input
                    value={ctx.contact} onChange={(e) => ctx.setContact(e.target.value)} placeholder={community ? "Quote to (optional)" : "Email or Telegram for the quote"}
                    className="h-full min-w-0 flex-1 bg-transparent text-[14px] outline-none placeholder:text-faint"
                  />
                </label>
                <button onClick={ctx.next} disabled={!ctx.fundingOk || !!ctx.opening} className={GO}>
                  {ctx.opening ? <><LoaderCircle size={16} className="animate-spin" /> Opening…</> : <>{community ? "Create page" : "Send request"} <ArrowRight size={16} /></>}
                </button>
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
      <div className="flex items-center gap-4 text-[13px] text-muted">
        <button onClick={ctx.back} className="inline-flex items-center gap-1.5 font-medium hover:text-ink"><ArrowLeft size={14} /> Back <kbd className="ml-0.5 font-mono text-[11px] text-faint">esc</kbd></button>
        {ctx.openError ? <span className="max-w-[560px] truncate text-bad" title={ctx.openError}>{ctx.openError}</span>
          : ctx.opening ? <span className="text-ink">{ctx.opening}</span>
          : <span>{community ? "Nothing is charged now. The target is a placeholder until pricing is set." : "Nothing is charged now."}</span>}
      </div>
    </div>
  );
}

/** One way to pay, as a card: the chosen one is outlined in ink and ticked. */
function PayChoice({ on, onClick, icon, title, sub }: { on: boolean; onClick: () => void; icon: ReactNode; title: string; sub: string }) {
  return (
    <button
      onClick={onClick} aria-pressed={on}
      className={cx("group flex items-center gap-3.5 rounded-[16px] border px-4 py-3 text-left transition-colors", on ? "border-ink bg-surface shadow-[inset_0_0_0_1px_var(--color-ink)]" : "border-transparent bg-sunken hover:border-line-strong")}
    >
      <span className={cx("flex size-10 shrink-0 items-center justify-center rounded-full transition-colors", on ? "bg-ink text-on-ink" : "bg-surface text-ink-2")}>{icon}</span>
      <span className="min-w-0 flex-1">
        <span className="block text-[15px] font-semibold">{title}</span>
        <span className="block text-[12.5px] leading-snug text-muted">{sub}</span>
      </span>
      <span className={cx("flex size-[18px] shrink-0 items-center justify-center rounded-full border transition-colors", on ? "border-ink bg-ink text-on-ink" : "border-line-strong")}>
        {on && <Check size={11} strokeWidth={3.5} />}
      </span>
    </button>
  );
}
