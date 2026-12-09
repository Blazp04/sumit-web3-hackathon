/** A short sequence of visible steps (API call, wallet transaction, confirmation) run one after another. */
import { Check, Circle, Loader2, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { cx } from "../components/ui";
import { errorText, shortHash } from "../lib/market";

export type StepStatus = "pending" | "running" | "done" | "failed";

export interface StepDef {
  id: string;
  label: string;
  /** Does the work. May return a short detail to show next to the step (a transaction hash, a note). */
  run: () => Promise<string | void>;
}

export interface StepView {
  id: string;
  label: string;
}

export function useSteps() {
  const [states, setStates] = useState<Record<string, { status: StepStatus; detail?: string }>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  /** Run the steps in order. Stops at the first failure and reports it; returns whether all of them finished. */
  const run = useCallback(async (steps: StepDef[]): Promise<boolean> => {
    setBusy(true);
    setError(null);
    setStates((prev) => {
      const next = { ...prev };
      for (const s of steps) next[s.id] = { status: "pending" };
      return next;
    });
    let ok = true;
    for (const step of steps) {
      if (alive.current) setStates((prev) => ({ ...prev, [step.id]: { status: "running" } }));
      try {
        const detail = await step.run();
        if (alive.current) setStates((prev) => ({ ...prev, [step.id]: { status: "done", detail: detail || undefined } }));
      } catch (e) {
        ok = false;
        if (alive.current) {
          setStates((prev) => ({ ...prev, [step.id]: { status: "failed" } }));
          setError(errorText(e));
        }
        break;
      }
    }
    if (alive.current) setBusy(false);
    return ok;
  }, []);

  const reset = useCallback(() => {
    setStates({});
    setError(null);
  }, []);

  return { states, busy, error, run, reset };
}

export function StepList({ steps, states, className }: { steps: StepView[]; states: Record<string, { status: StepStatus; detail?: string }>; className?: string }) {
  return (
    <ol className={cx("space-y-1.5", className)}>
      {steps.map((s, i) => {
        const st = states[s.id]?.status ?? "pending";
        const detail = states[s.id]?.detail;
        return (
          <li key={s.id} className="flex items-center gap-2.5 text-[13px]">
            <span
              className={cx(
                "flex size-[18px] shrink-0 items-center justify-center rounded-full",
                st === "done" && "bg-ink text-on-ink",
                st === "failed" && "bg-bad text-on-status",
                st === "running" && "text-ink",
                st === "pending" && "text-faint",
              )}
            >
              {st === "done" ? <Check size={11} strokeWidth={3} /> : st === "failed" ? <X size={11} strokeWidth={3} /> : st === "running" ? <Loader2 size={15} className="animate-spin" /> : <Circle size={13} />}
            </span>
            <span className={cx(st === "pending" ? "text-muted" : "text-ink", st === "running" && "font-medium")}>
              <span className="mr-1.5 font-mono text-[11.5px] text-faint">{i + 1}</span>
              {s.label}
            </span>
            {detail && <span className="truncate font-mono text-[11.5px] text-muted" title={detail}>{detail.startsWith("0x") ? shortHash(detail, 8, 4) : detail}</span>}
          </li>
        );
      })}
    </ol>
  );
}
