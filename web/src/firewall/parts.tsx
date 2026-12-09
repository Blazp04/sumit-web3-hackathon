/** The small pieces every firewall view is built from: names, twins, errors, meters, switches. */
import { Check, ShieldCheck, ShieldOff, X } from "lucide-react";
import type { ReactNode } from "react";
import { SeverityTag, cx } from "../components/ui";
import { shortAddr } from "../lib/format";
import { codeText } from "./format";
import type { Reason, Twin } from "./types";

export const DISPLAY = "font-display font-bold tracking-[-0.03em]";
export const TILE = "rounded-(--radius-card) bg-surface";

export function Micro({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx("label-micro", className)}>{children}</div>;
}

/** A party by the name the drill or the deployment gave it, else its address cut short. The full address is the tooltip. */
export function Who({ name, address, className }: { name?: string | null; address?: string | null; className?: string }) {
  if (name) return <span className={className} title={address ?? undefined}>{name}</span>;
  return <span className={cx("font-mono text-[0.92em]", className)} title={address ?? undefined}>{address ? shortAddr(address, 6, 4) : "unknown"}</span>;
}

/** A transaction hash or other long hex value, cut in the middle. */
export function Hex({ value, head = 6, tail = 4, className }: { value: string | null | undefined; head?: number; tail?: number; className?: string }) {
  if (!value) return null;
  return <span className={cx("font-mono", className)} title={value}>{shortAddr(value, head, tail)}</span>;
}

export const twinLabel: Record<Twin, string> = { open: "Unprotected twin", guarded: "Guarded twin" };

export function TwinTag({ twin, className }: { twin: Twin; className?: string }) {
  const Icon = twin === "guarded" ? ShieldCheck : ShieldOff;
  return (
    <span className={cx("inline-flex items-center gap-1 text-[11.5px] font-semibold whitespace-nowrap", twin === "guarded" ? "text-ink" : "text-bad", className)}>
      <Icon size={13} strokeWidth={2} />
      {twinLabel[twin]}
    </span>
  );
}

/**
 * The name of the error the guard reverted with. Lime is the product's own action, and a named
 * revert is the guard acting, so this is the one place a step shows it.
 */
export function ErrorChip({ name, size = "md", title }: { name: string; size?: "sm" | "md" | "lg"; title?: string }) {
  return (
    <code
      title={title ?? name}
      className={cx(
        "inline-block max-w-full rounded-[7px] bg-brand font-mono font-semibold text-on-brand",
        size === "lg" ? "px-2.5 py-1 text-[19px] leading-7 wrap-anywhere 2xl:text-[22px]" : "truncate align-middle",
        size === "md" && "px-1.5 py-0.5 text-[12.5px] leading-5",
        size === "sm" && "px-1.5 text-[11px] leading-[18px]",
      )}
    >
      {name}
    </code>
  );
}

/**
 * Whether something went as the drill said it would. A word and an icon, so it never rests on
 * colour. A step with no result is running while the drill moves; in a recording that ends there
 * it was cut off.
 */
export function Expectation({ ok, moving = true, className }: { ok: boolean | null; moving?: boolean; className?: string }) {
  if (ok === null && !moving)
    return <span className={cx("inline-flex h-[22px] items-center rounded-[6px] border border-warn-line bg-warn-soft px-2 text-[11.5px] font-semibold whitespace-nowrap text-warn", className)}>No result</span>;
  if (ok === null)
    return (
      <span className={cx("inline-flex h-[22px] items-center gap-1.5 rounded-[6px] bg-ink px-2 text-[11.5px] font-semibold whitespace-nowrap text-on-ink", className)}>
        <span className="size-1.5 animate-breathe rounded-full bg-on-ink" />
        Running
      </span>
    );
  return ok ? (
    <span className={cx("inline-flex h-[22px] items-center gap-1 rounded-[6px] border border-ok-line bg-ok-soft px-2 text-[11.5px] font-semibold whitespace-nowrap text-ok", className)}>
      <Check size={12} strokeWidth={3} />
      As expected
    </span>
  ) : (
    <span className={cx("inline-flex h-[22px] items-center gap-1 rounded-[6px] bg-bad px-2 text-[11.5px] font-semibold whitespace-nowrap text-on-status", className)}>
      <X size={12} strokeWidth={3} />
      Not as expected
    </span>
  );
}

/** Yes or no in a table cell. */
export function Tick({ ok, yes, no }: { ok: boolean; yes: string; no: string }) {
  return (
    <span className={cx("inline-flex items-center gap-1.5 text-[12.5px] font-semibold whitespace-nowrap", ok ? "text-ok" : "text-bad")}>
      <span className={cx("flex size-[14px] shrink-0 items-center justify-center rounded-full text-on-status", ok ? "bg-ok" : "bg-bad")}>
        {ok ? <Check size={9} strokeWidth={3.5} /> : <X size={9} strokeWidth={3.5} />}
      </span>
      {ok ? yes : no}
    </span>
  );
}

/** Why a service decided what it did: the code it gives, then its own sentence. */
export function Reasons({ reasons, className }: { reasons: Reason[]; className?: string }) {
  if (!reasons.length) return null;
  return (
    <ul className={cx("space-y-1.5", className)}>
      {reasons.map((r, i) => (
        <li key={i} className="text-[12.5px] leading-snug text-ink-2">
          <span className="mr-2 inline-flex items-center gap-2 align-baseline">
            <code className="rounded-[5px] bg-ink/[0.07] px-1.5 font-mono text-[11px] leading-[18px] text-ink">{codeText(r.code)}</code>
            {r.severity && <SeverityTag severity={r.severity} />}
          </span>
          <span className="wrap-anywhere">{r.detail}</span>
        </li>
      ))}
    </ul>
  );
}

/** Label and value rows for the raw facts behind a card. Values break anywhere, so a long one stays whole. */
export function Facts({ rows, className }: { rows: [string, ReactNode][]; className?: string }) {
  return (
    <dl className={cx("overflow-hidden rounded-[10px] border border-line bg-sunken", className)}>
      {rows.map(([k, v], i) => (
        <div key={i} className="flex gap-3 border-b border-line px-3 py-1.5 last:border-0">
          <dt className="w-[92px] shrink-0 text-[11.5px] text-muted">{k}</dt>
          <dd className="min-w-0 flex-1 font-mono text-[11.5px] leading-relaxed break-all text-ink-2">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

/** How much of a limit is in use. */
export function Meter({ value, label }: { value: number; label: string }) {
  return (
    <span className="block h-1.5 overflow-hidden rounded-full bg-line" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(value * 100)} aria-label={label}>
      <span className={cx("block h-full rounded-full transition-[width] duration-300", value >= 0.8 ? "bg-bad" : "bg-ink")} style={{ width: `${value > 0 ? Math.max(value * 100, 2) : 0}%` }} />
    </span>
  );
}

export function Switch({ checked, onChange, label, disabled }: { checked: boolean; onChange: (next: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button
      type="button" role="switch" aria-checked={checked} aria-label={label} disabled={disabled} onClick={() => onChange(!checked)}
      className={cx("relative h-[22px] w-[38px] shrink-0 rounded-full transition-colors disabled:opacity-40", checked ? "bg-ink" : "bg-line-strong")}
    >
      <span className={cx("absolute top-[3px] left-[3px] size-4 rounded-full bg-surface transition-transform duration-150", checked && "translate-x-4")} />
    </button>
  );
}

/** A heading for a tile, with a quiet note on the right. */
export function TileHead({ title, aside, className }: { title: ReactNode; aside?: ReactNode; className?: string }) {
  return (
    <div className={cx("flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1", className)}>
      <h2 className={cx(DISPLAY, "text-[18px] tracking-[-0.02em]")}>{title}</h2>
      {aside && <div className="text-[12px] text-muted">{aside}</div>}
    </div>
  );
}
