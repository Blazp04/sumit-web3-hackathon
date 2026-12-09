import { AnimatePresence, motion } from "motion/react";
import { X } from "lucide-react";
import { useEffect, type ButtonHTMLAttributes, type ReactNode } from "react";
import type { FindingStatus, Severity } from "../lib/api";
import { sevColor, sevLabel } from "../lib/format";

export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(" ");
}

/* ------------------------------------------------------------------ buttons */
type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost";
  size?: "sm" | "md";
  icon?: ReactNode;
};

export function Button({ variant = "secondary", size = "md", icon, className, children, ...rest }: ButtonProps) {
  return (
    <button
      {...rest}
      className={cx(
        "inline-flex items-center justify-center gap-1.5 rounded-[8px] font-medium whitespace-nowrap transition-colors duration-150 disabled:opacity-40",
        size === "md" ? "h-9 px-3.5 text-[13.5px]" : "h-7.5 px-2.5 text-[12.5px]",
        variant === "primary" && "bg-brand text-on-brand hover:bg-brand-strong",
        variant === "secondary" && "border border-line-strong bg-surface text-ink hover:border-ink",
        variant === "ghost" && "text-ink-2 hover:bg-ink/5",
        className,
      )}
    >
      {icon}
      {children}
    </button>
  );
}

/* ------------------------------------------------------------------ surfaces */
export function Card({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={cx("panel rounded-(--radius-card)", className)}>{children}</div>;
}

export function PageHeader({ title, sub, actions, eyebrow }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode; eyebrow?: ReactNode }) {
  return (
    <div className="mb-7 flex items-end justify-between gap-6">
      <div className="min-w-0">
        {eyebrow && <div className="label-micro mb-1.5">{eyebrow}</div>}
        <h1 className="text-[30px] leading-9 font-bold tracking-[-0.035em]">{title}</h1>
        {sub && <p className="mt-1 text-[13.5px] text-muted">{sub}</p>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </div>
  );
}

export function SectionTitle({ children, aside }: { children: ReactNode; aside?: ReactNode }) {
  return (
    <div className="mb-3 flex items-baseline justify-between">
      <h2 className="text-[15px] font-bold tracking-[-0.01em]">{children}</h2>
      {aside && <div className="text-[12.5px] text-muted">{aside}</div>}
    </div>
  );
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center px-6 py-12 text-center">
      <div className="text-[14px] font-medium">{title}</div>
      {children && <p className="mt-1 max-w-sm text-[13px] text-muted">{children}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cx("skeleton", className)} />;
}

export function ErrorNote({ children }: { children: ReactNode }) {
  return <div className="rounded-xl border border-bad-line bg-bad-soft px-4 py-3 text-[13px] text-bad">{children}</div>;
}

/* ------------------------------------------------------------------ status system */
type Tone = "ok" | "warn" | "bad" | "live" | "idle";

const toneClass: Record<Tone, string> = {
  ok: "bg-ok-soft text-ok border-ok-line",
  warn: "bg-warn-soft text-warn border-warn-line",
  bad: "bg-bad-soft text-bad border-bad-line",
  live: "bg-ink text-on-ink border-ink",
  idle: "bg-sunken text-muted border-line",
};

export function Pill({ tone = "idle", children, pulse, className }: { tone?: Tone; children: ReactNode; pulse?: boolean; className?: string }) {
  return (
    <span className={cx("inline-flex h-[22px] items-center gap-1.5 rounded-[6px] border px-2 text-[11.5px] font-medium whitespace-nowrap", toneClass[tone], className)}>
      {pulse && (
        <span className="relative flex size-1.5">
          <span className="absolute inline-flex size-full animate-ping rounded-full bg-current opacity-60" />
          <span className="relative inline-flex size-1.5 rounded-full bg-current" />
        </span>
      )}
      {children}
    </span>
  );
}

export function SeverityTag({ severity, compact }: { severity: Severity; compact?: boolean }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-[12px] font-medium whitespace-nowrap" style={{ color: sevColor[severity] }}>
      <span className="size-1.5 rounded-[2px]" style={{ background: sevColor[severity] }} />
      {!compact && sevLabel[severity]}
    </span>
  );
}

const findingTone: Record<FindingStatus | "verifying", { tone: Tone; label: string }> = {
  verifying: { tone: "live", label: "Verifying" },
  confirmed: { tone: "bad", label: "Confirmed" },
  suspected: { tone: "warn", label: "Suspected" },
  unreproduced: { tone: "idle", label: "Not reproduced" },
  false_positive: { tone: "idle", label: "False positive" },
  resolved: { tone: "ok", label: "Resolved" },
};

export function FindingStatusPill({ status }: { status: FindingStatus | "verifying" }) {
  const s = findingTone[status];
  return (
    <Pill tone={s.tone} pulse={status === "verifying"}>
      {s.label}
    </Pill>
  );
}

export function RunStatusPill({ status, accepted }: { status: "running" | "finished" | "failed" | "waiting"; accepted: boolean | null }) {
  if (status === "running" || status === "waiting") return <Pill tone="live" pulse>Running</Pill>;
  if (status === "failed") return <Pill tone="bad">Failed</Pill>;
  return accepted ? <Pill tone="ok">Criteria met</Pill> : <Pill tone="warn">Criteria not met</Pill>;
}

/** Findings by severity as a row of small counts. Zero severities are left out. */
export function SeverityCounts({ counts }: { counts: Record<Severity, number> }) {
  const shown = (Object.keys(sevLabel) as Severity[]).filter((s) => counts[s] > 0);
  if (!shown.length) return <span className="text-faint">None</span>;
  return (
    <span className="inline-flex items-center gap-2.5">
      {shown.map((s) => (
        <span key={s} className="inline-flex items-center gap-1 font-mono text-[12px] tabular-nums" title={`${counts[s]} ${sevLabel[s]}`} style={{ color: sevColor[s] }}>
          <span className="size-1.5 rounded-[2px]" style={{ background: sevColor[s] }} />
          {counts[s]}
        </span>
      ))}
    </span>
  );
}

/* ------------------------------------------------------------------ drawer */
export function Drawer({ open, onClose, title, eyebrow, children, width = 520 }: {
  open: boolean; onClose: () => void; title?: ReactNode; eyebrow?: ReactNode; children: ReactNode; width?: number;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  return (
    <AnimatePresence>
      {open && (
        <>
          <motion.div
            className="fixed inset-0 z-40 bg-ink/25"
            initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.18 }}
            onClick={onClose}
          />
          <motion.aside
            role="dialog" aria-modal="true"
            className="fixed top-0 right-0 bottom-0 z-50 flex max-w-[94vw] flex-col overflow-hidden border-l border-line bg-surface shadow-pop"
            style={{ width }}
            initial={{ x: 40, opacity: 0 }} animate={{ x: 0, opacity: 1 }} exit={{ x: 40, opacity: 0 }}
            transition={{ type: "spring", stiffness: 420, damping: 38 }}
          >
            <div className="flex items-start justify-between gap-4 border-b border-line px-6 py-4">
              <div className="min-w-0">
                {eyebrow && <div className="mb-1.5">{eyebrow}</div>}
                {title && <div className="text-[16px] leading-snug font-semibold">{title}</div>}
              </div>
              <button onClick={onClose} aria-label="Close" className="-mr-2 rounded-lg p-1.5 text-muted hover:bg-ink/5 hover:text-ink">
                <X size={17} />
              </button>
            </div>
            <div className="scroll-thin flex-1 overflow-y-auto px-6 py-5">{children}</div>
          </motion.aside>
        </>
      )}
    </AnimatePresence>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="mb-5">
      <div className="label-micro mb-1.5">{label}</div>
      <div className="text-[13.5px] leading-relaxed whitespace-pre-line text-ink-2">{children}</div>
    </div>
  );
}

/* ------------------------------------------------------------------ segmented control */
export function Segmented<T extends string>({ options, value, onChange, size = "md" }: {
  options: { id: T; label: string; count?: number | string; disabled?: boolean }[]; value: T; onChange: (id: T) => void; size?: "sm" | "md";
}) {
  return (
    <div role="tablist" className="inline-flex shrink-0 rounded-full bg-ink/[0.07] p-[3px]">
      {options.map((o) => {
        const on = value === o.id;
        return (
          <button
            key={o.id} role="tab" aria-selected={on} disabled={o.disabled} onClick={() => onChange(o.id)}
            className={cx(
              "flex items-center gap-1.5 rounded-full font-semibold whitespace-nowrap transition-colors disabled:opacity-35",
              size === "md" ? "h-[30px] px-3.5 text-[13px]" : "h-7 px-3 text-[12.5px]",
              on ? "bg-ink text-on-ink" : "text-muted hover:text-ink",
            )}
          >
            {o.label}
            {o.count !== undefined && <span className={cx("font-mono text-[11px] font-medium tabular-nums", on ? "text-on-ink/60" : "text-faint")}>{o.count}</span>}
          </button>
        );
      })}
    </div>
  );
}

/* ------------------------------------------------------------------ code */
export function CodeBlock({ code, maxHeight = 360 }: { code: string; maxHeight?: number }) {
  const lines = code.replace(/\n$/, "").split("\n");
  return (
    <div className="scroll-thin overflow-auto rounded-[10px] border border-line bg-sunken" style={{ maxHeight }}>
      <pre className="min-w-max py-3 font-mono text-[12px] leading-[1.65]">
        {lines.map((l, i) => (
          <div key={i} className="flex pr-4">
            <span className="w-11 shrink-0 pr-3 text-right text-faint select-none">{i + 1}</span>
            <span className="text-ink-2">{l || " "}</span>
          </div>
        ))}
      </pre>
    </div>
  );
}

export function DiffBlock({ lines, maxHeight }: { lines: string[]; maxHeight?: number }) {
  return (
    <div className="scroll-thin overflow-auto rounded-xl border border-line bg-surface" style={{ maxHeight }}>
      <pre className="min-w-max py-2 font-mono text-[12px] leading-[1.65]">
        {lines.map((l, i) => {
          const kind = l.startsWith("@@") ? "hunk" : l.startsWith("+") ? "add" : l.startsWith("-") ? "del" : "ctx";
          return (
            <div
              key={i}
              className={cx(
                "flex px-4",
                kind === "add" && "bg-ok-soft/70 text-ok",
                kind === "del" && "bg-bad-soft/70 text-bad",
                kind === "hunk" && "mt-1 bg-sunken py-0.5 text-faint",
                kind === "ctx" && "text-ink-2",
              )}
            >
              <span className="w-4 shrink-0 select-none">{kind === "add" ? "+" : kind === "del" ? "−" : ""}</span>
              <span>{kind === "hunk" ? l : l.slice(1) || " "}</span>
            </div>
          );
        })}
      </pre>
    </div>
  );
}
