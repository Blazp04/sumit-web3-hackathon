/**
 * One finding in full, told as a story.
 *
 * The header shows the finding's life: raised, proven by a test, fixed. Below it the details
 * run down a numbered rail in the order someone would ask about them: where it is, what is
 * wrong, how it is exploited, the impact, the fix, and the proof the harness checked.
 */
import { AnimatePresence, motion } from "motion/react";
import { Check, X } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { CodeBlock, SeverityTag, cx } from "../components/ui";
import { api, type Finding } from "../lib/api";
import { titleCase } from "../lib/format";
import type { FindingView } from "../lib/run";

/* ------------------------------------------------------------------ reading a finding */

/** "YieldPool.unstake (src/YieldPool.sol:53)" becomes a name and a place. */
function locationsOf(f: Finding) {
  return f.affected.map((a) => {
    const m = a.match(/^(.*?)\s*\(([^()]+:\d+)\)$/);
    return m ? { what: m[1], where: m[2] } : { what: a, where: null };
  });
}

/** "1. Deposit\n2. Withdraw" becomes its steps. */
const stepsOf = (text: string) => text.split("\n").map((l) => l.replace(/^\s*\d+[.)]\s*/, "").trim()).filter(Boolean);

/** Raw analyser output (indented, bulleted) reads better set as output than as prose. */
const isToolOutput = (text: string) => text.includes("\t") || /\n\s*-\s/.test(text);

/** "slither:reentrancy-eth" becomes "Slither · reentrancy-eth". */
function toolName(t: string) {
  const [tool, rule] = t.split(":");
  const name = tool === "manual" ? "Manual review" : tool.charAt(0).toUpperCase() + tool.slice(1);
  return rule ? `${name} · ${rule}` : name;
}

/** Where the finding is in its life: raised, proven by the harness, fixed. */
function lifecycleOf(v: FindingView): { label: string; state: "done" | "now" | "todo" }[] {
  const proven = v.status === "confirmed" || v.status === "resolved";
  return [
    { label: `Found in v${v.foundIn}`, state: "done" },
    {
      label: proven ? "Proven by a test" : v.status === "verifying" ? "Being verified" : v.status === "unreproduced" ? "Not reproduced" : v.status === "false_positive" ? "Dismissed" : "Not validated",
      state: proven ? "done" : v.status === "verifying" ? "now" : "todo",
    },
    { label: v.status === "resolved" ? `Fixed in v${v.resolvedIn ?? "?"}` : "Not fixed", state: v.status === "resolved" ? "done" : "todo" },
  ];
}

function useFile(runId: string, path: string | null) {
  const [text, setText] = useState<string | null>(null);
  useEffect(() => {
    setText(null);
    if (!path) return;
    let alive = true;
    api.get<string>(`/api/runs/${runId}/file?path=${encodeURIComponent(path)}`).then((t) => alive && setText(t)).catch(() => {});
    return () => {
      alive = false;
    };
  }, [runId, path]);
  return text;
}

/* ------------------------------------------------------------------ the steps of the story */
interface Section {
  key: string;
  title: string;
  node: ReactNode;
}

const PROSE = "text-[13.5px] leading-relaxed text-ink-2";

/** The sections a finding has something to say in, in reading order. */
function sectionsOf(f: Finding, test: string | null): Section[] {
  const steps = stepsOf(f.exploit_scenario ?? "");
  const path = f.regression_test;
  const all: (Section | false | null | undefined | "")[] = [
    f.affected.length > 0 && {
      key: "where", title: "Where it is",
      node: (
        <ul className="space-y-1.5">
          {locationsOf(f).map((l, i) => (
            <li key={i} className="flex items-baseline justify-between gap-4">
              <code className="min-w-0 font-mono text-[12.5px] font-medium break-words">{l.what}</code>
              {l.where && <span className="shrink-0 font-mono text-[11.5px] text-muted">{l.where}</span>}
            </li>
          ))}
        </ul>
      ),
    },
    {
      key: "wrong", title: "What is wrong",
      node: isToolOutput(f.description)
        ? <pre className="scroll-thin overflow-x-auto rounded-[12px] bg-sunken px-3.5 py-3 font-mono text-[12px] leading-relaxed whitespace-pre-wrap text-ink-2">{f.description.replace(/\t/g, "  ")}</pre>
        : <p className={PROSE}>{f.description}</p>,
    },
    steps.length > 0 && {
      key: "attack", title: "How it is exploited",
      node: (
        <ol className="space-y-2">
          {steps.map((s, i) => (
            <li key={i} className="flex gap-3">
              <span className="mt-px flex size-[21px] shrink-0 items-center justify-center rounded-full border border-line-strong font-mono text-[11px] font-semibold text-ink-2">{i + 1}</span>
              <span className="text-[13.5px] leading-snug text-ink-2">{s}</span>
            </li>
          ))}
        </ol>
      ),
    },
    f.impact && { key: "impact", title: "Impact", node: <p className={PROSE}>{f.impact}</p> },
    f.recommendation && { key: "fix", title: "Recommended fix", node: <p className={PROSE}>{f.recommendation}</p> },
    f.false_positive_reason && { key: "dismissed", title: "Why it was dismissed", node: <p className={PROSE}>{f.false_positive_reason}</p> },
    f.evidence.length > 0 && {
      key: "proof", title: "Evidence checked by the harness",
      node: (
        <ol className="space-y-2">
          {f.evidence.map((e, i) => (
            <li key={i} className="rounded-[12px] border border-line bg-sunken px-3.5 py-2.5">
              <div className="text-[13px] leading-snug text-ink-2">{e.description}</div>
              {e.test_name && <div className="mt-1 font-mono text-[11.5px] break-words text-muted">{e.test_name}</div>}
              {e.output_excerpt && <div className="mt-1.5 font-mono text-[11.5px] break-words text-bad">{e.output_excerpt}</div>}
            </li>
          ))}
        </ol>
      ),
    },
    path && {
      key: "test", title: `Regression test · ${path.split("/").pop()}`,
      node: (
        <>
          {test ? <CodeBlock code={test} maxHeight={300} /> : <div className="skeleton h-28" />}
          <p className="mt-2 text-[12px] text-muted">The test asserts the safe behaviour, so it fails while the bug exists and passes once it is fixed.</p>
        </>
      ),
    },
    f.source_tools.length > 0 && {
      key: "tools", title: "Found with",
      node: (
        <div className="flex flex-wrap gap-1.5">
          {f.source_tools.map((t) => <span key={t} className="inline-flex h-6 items-center rounded-full border border-line-strong px-2.5 text-[12px] font-medium whitespace-nowrap text-ink-2">{toolName(t)}</span>)}
        </div>
      ),
    },
  ];
  return all.filter((s): s is Section => !!s);
}

/* ------------------------------------------------------------------ the panel */
export function FindingDrawer({ runId, finding, onClose }: { runId: string; finding: FindingView | null; onClose: () => void }) {
  // Keep the last finding while the panel animates out.
  const last = useRef(finding);
  if (finding) last.current = finding;
  const v = finding ?? last.current;
  const f = v?.full;
  const test = useFile(runId, finding?.full?.regression_test ?? null);
  const sections = f ? sectionsOf(f, test) : [];

  useEffect(() => {
    if (!finding) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [finding, onClose]);

  return (
    <AnimatePresence>
      {finding && (
        <motion.div key="shade" className="fixed inset-0 z-40 bg-ink/30" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.18 }} onClick={onClose} />
      )}
      {finding && v && (
        <motion.aside
          key="panel" role="dialog" aria-modal="true"
          className="fixed top-0 right-0 bottom-0 z-50 flex w-[580px] max-w-[94vw] flex-col overflow-hidden bg-surface shadow-pop"
          initial={{ x: 40, opacity: 0 }} animate={{ x: 0, opacity: 1 }} exit={{ x: 40, opacity: 0 }} transition={{ type: "spring", stiffness: 420, damping: 38 }}
        >
          <header className="shrink-0 border-b border-line px-6 pt-4 pb-5">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <span className="font-mono text-[12px] text-muted">{v.id}</span>
                <SeverityTag severity={v.severity} />
                <span className="text-[12px] text-muted">{titleCase(v.category)}</span>
              </div>
              <button onClick={onClose} aria-label="Close" className="-mr-1.5 flex size-8 shrink-0 items-center justify-center rounded-full text-muted transition-colors hover:bg-ink/5 hover:text-ink">
                <X size={17} />
              </button>
            </div>
            <h2 className="mt-2 text-[22px] leading-7 font-bold tracking-[-0.03em]">{v.title}</h2>
            <ol className="mt-4 flex items-center">
              {lifecycleOf(v).map((s, i) => (
                <li key={i} className={cx("flex items-center", i > 0 && "min-w-0 flex-1")}>
                  {i > 0 && <span className={cx("mx-2.5 h-px min-w-3 flex-1", s.state === "done" ? "bg-ink" : "bg-line-strong")} />}
                  <span className={cx("flex shrink-0 items-center gap-1.5 text-[12.5px] font-semibold whitespace-nowrap", s.state === "todo" ? "text-faint" : "text-ink")}>
                    <span className={cx("flex size-[18px] items-center justify-center rounded-full border", s.state === "done" ? "border-ink bg-ink text-brand" : s.state === "now" ? "border-ink" : "border-line-strong")}>
                      {s.state === "done" && <Check size={11} strokeWidth={3.5} />}
                      {s.state === "now" && <span className="size-2 animate-breathe rounded-full bg-ink" />}
                    </span>
                    {s.label}
                  </span>
                </li>
              ))}
            </ol>
          </header>
          <ol key={v.id} className="scroll-thin min-h-0 flex-1 overflow-y-auto px-6 py-6">
            {!f && <li className="text-[13.5px] text-muted">The harness is re-running the regression test for this claim. Details appear once it has a result.</li>}
            {sections.map((s, i) => (
              <li key={s.key} className="relative flex gap-4 pb-7 last:pb-0">
                {i < sections.length - 1 && <span className="absolute top-8 bottom-1 left-[13.5px] w-px bg-line" />}
                <span className="flex size-7 shrink-0 items-center justify-center rounded-full bg-ink font-mono text-[11px] font-semibold text-on-ink">{String(i + 1).padStart(2, "0")}</span>
                <div className="min-w-0 flex-1">
                  <h3 className="mb-2 font-display text-[16px] leading-7 font-bold tracking-[-0.02em]">{s.title}</h3>
                  {s.node}
                </div>
              </li>
            ))}
          </ol>
        </motion.aside>
      )}
    </AnimatePresence>
  );
}
