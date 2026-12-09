/**
 * The verdict at the top of a finished audit. The score is the headline: how many acceptance
 * criteria the final version met. Next to it, the sentence that qualifies the result and four
 * figures. The strip is lime when every criterion was met and white otherwise.
 */
import { motion } from "motion/react";
import { TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";
import { cx } from "../components/ui";
import { duration } from "../lib/format";
import type { RunState } from "../lib/run";

interface Stat {
  label: string;
  value: ReactNode;
  note?: string;
  noteTone?: "ok" | "bad";
}

const TITLE = "font-display font-bold tracking-[-0.03em]";

export function Verdict({ view, status, error, elapsed }: { view: RunState; status: string; error: string | null; elapsed: number }) {
  const failed = status === "failed";
  const ok = !failed && view.accepted === true;
  const resolved = view.findings.filter((f) => f.status === "resolved").length;
  const open = view.findings.filter((f) => ["confirmed", "suspected", "unreproduced"].includes(f.status)).length;
  const last = view.iterations[view.iterations.length - 1];
  const title = failed ? "The audit did not finish" : ok ? `Acceptance criteria met on v${view.iteration}` : "Acceptance criteria not met";
  const text = failed ? (error ?? "The run stopped before a verdict was reached.") : (view.verdict ?? "");
  // A run that stopped early has no score to show, only the reason.
  const score = !failed && view.criteria ? { passed: view.criteria.filter((c) => c.passed).length, total: view.criteria.length } : null;
  const stats: Stat[] = failed ? [] : [
    { label: "Findings", value: view.findings.length, note: open ? `${open} open` : resolved ? `${resolved} resolved` : undefined, noteTone: open ? "bad" : "ok" },
    { label: "Tests", value: last?.tests ? `${last.tests.passed}/${last.tests.total}` : "–" },
    { label: "Versions", value: view.iterations.length },
    { label: "Duration", value: duration(elapsed) },
  ];

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }}
      className={cx("mb-3.5 flex shrink-0 items-center gap-6 rounded-(--radius-card) py-3 pr-7 pl-6", ok ? "bg-brand text-on-brand" : "bg-surface")}
    >
      {score ? (
        <div className={cx(TITLE, "shrink-0 text-[56px] leading-[0.9] tracking-[-0.06em] tabular-nums", !ok && "text-bad")} title={`${score.passed} of ${score.total} acceptance criteria met`}>
          {score.passed}<span className="text-[27px] tracking-[-0.03em]">/{score.total}</span>
        </div>
      ) : (
        <span className={cx("flex size-12 shrink-0 items-center justify-center rounded-full text-on-status", failed ? "bg-bad" : "bg-warn")}>
          <TriangleAlert size={23} strokeWidth={2} />
        </span>
      )}
      <div className="min-w-0 flex-1">
        <div className={cx(TITLE, "text-[20px] leading-6")}>{title}</div>
        <p className={cx("mt-1 line-clamp-2 max-w-3xl text-[12.5px] leading-snug", ok ? "text-on-brand/90" : "text-muted")} title={text}>{text}</p>
      </div>
      {stats.length > 0 && (
        <dl className="hidden shrink-0 gap-7 md:flex">
          {stats.map((s) => (
            <div key={s.label}>
              <dt className={cx("text-[11.5px] font-medium", ok ? "text-on-brand/80" : "text-muted")}>{s.label}</dt>
              <dd className={cx(TITLE, "mt-0.5 text-[22px] leading-7 whitespace-nowrap tabular-nums")}>
                {s.value}
                {s.note && <span className={cx("ml-1.5 font-sans text-[11.5px] font-semibold tracking-normal", s.noteTone === "bad" ? "text-bad" : ok ? "text-on-brand/90" : "text-ok")}>{s.note}</span>}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </motion.div>
  );
}
