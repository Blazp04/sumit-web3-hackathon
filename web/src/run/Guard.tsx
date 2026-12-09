/**
 * The Firewall guard tab of a finished audit. The audit's last phase writes a guard for the
 * contract and replays the audit's own exploit tests against the guarded, still-vulnerable
 * original. The headline is what that replay measured; under it, test by test, what the guard
 * blocked and what it cannot, how each function is treated, the limits and invariants and how
 * they were arrived at, and the caveats, which carry the same weight as the result.
 */
import { ChevronDown, TriangleAlert } from "lucide-react";
import { motion } from "motion/react";
import { useState, type ReactNode } from "react";
import { cx } from "../components/ui";
import { bps, errorTitleFromText, eth, ethExact, gas, span } from "../firewall/format";
import { ErrorChip, Tick } from "../firewall/parts";
import type { GuardMeasurement, GuardSpec } from "../lib/api";
import { plural, titleCase } from "../lib/format";

const TITLE = "font-display font-bold tracking-[-0.03em]";
const TILE = "rounded-(--radius-card) bg-surface";
const TH = "label-micro px-3 py-2 text-left font-normal first:pl-0 last:pr-0";
const TD = "border-t border-line px-3 py-2 align-top first:pl-0 last:pr-0";

function Micro({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx("label-micro", className)}>{children}</div>;
}

function Head({ title, aside }: { title: string; aside?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
      <h2 className={cx(TITLE, "text-[17px] tracking-[-0.02em]")}>{title}</h2>
      {aside && <div className="text-[12px] text-muted">{aside}</div>}
    </div>
  );
}

function Table({ head, children, min }: { head: ReactNode; children: ReactNode; min: number }) {
  return (
    <div className="scroll-thin overflow-x-auto">
      <table className="w-full text-[13px]" style={{ minWidth: min }}>
        <thead><tr>{head}</tr></thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

/** The spec writes identifiers between backticks. Draw those as code and drop the backticks. */
function Prose({ text }: { text: string }) {
  const parts = text.split("`");
  if (parts.length < 3) return <>{text}</>;
  return <>{parts.map((part, i) => (i % 2 ? <code key={i} className="rounded-[4px] bg-ink/[0.06] px-1 font-mono text-[0.92em] text-ink">{part}</code> : part))}</>;
}

/** `test/security/F001_X.t.sol::test_name` as the test's name, with the file one hover away. */
function TestName({ test }: { test: string }) {
  const [file, name] = test.includes("::") ? test.split("::") : ["", test];
  return (
    <span className="block min-w-0" title={test}>
      <span className="block font-mono text-[12px] break-all text-ink">{name}</span>
      {file && <span className="block truncate text-[11.5px] text-muted">{file.split("/").pop()}</span>}
    </span>
  );
}

/** A limit as a reader would say it. The raw value is the tooltip. */
function limitValue(field: string, v: boolean | number | string): { text: string; raw: string } {
  const raw = String(v);
  if (typeof v === "boolean") return { text: v ? "on" : "off", raw };
  if (/Bps$/.test(field) && typeof v === "number") return { text: bps(v), raw: `${v} basis points` };
  // A ceiling of zero means there is none: the percentage caps are bounded by the floor only.
  if (/Ceiling$/.test(field) && /^0+$/.test(raw)) return { text: "none", raw: "0: no ceiling" };
  if (/(Threshold|Floor|Ceiling)$/.test(field) && /^\d+$/.test(raw)) return BigInt(raw) >= 2n ** 128n - 1n ? { text: "off", raw } : { text: eth(raw), raw: ethExact(raw) };
  if (/(Seconds|Delay|Duration|Cooldown)$/.test(field) && typeof v === "number") return { text: span(v), raw: `${v} seconds` };
  return { text: raw, raw };
}

function LimitValue({ field, value }: { field: string; value: boolean | number | string }) {
  const v = limitValue(field, value);
  return <span className="font-mono text-[12.5px] font-semibold whitespace-nowrap tabular-nums" title={v.raw}>{v.text}</span>;
}

/* ------------------------------------------------------------------ headline */
function Headline({ g }: { g: GuardSpec }) {
  const m = g.measurement;
  if (g.status !== "generated" || !m) {
    const refused = g.status === "refused";
    return (
      <section className={cx(TILE, "flex items-start gap-5 py-4 pr-7 pl-6")}>
        <span className={cx("flex size-12 shrink-0 items-center justify-center rounded-full text-on-status", refused ? "bg-warn" : "bg-bad")}>
          <TriangleAlert size={23} strokeWidth={2} />
        </span>
        <div className="min-w-0 flex-1">
          <div className={cx(TITLE, "text-[20px] leading-6")}>{refused ? "This contract was not given a guard" : "The guard could not be generated"}</div>
          <p className="mt-1 max-w-3xl text-[13px] leading-snug text-ink-2 wrap-anywhere">{g.reason ?? "No reason was recorded."}</p>
          <p className="mt-1.5 max-w-3xl text-[12.5px] leading-snug text-muted">
            {refused
              ? "The generator declines a contract it cannot instrument without changing what it does. No exploit test was replayed, so nothing was measured. The audit's own result is not affected."
              : "The phase broke before the replay ran, so nothing was measured. The audit's own result is not affected."}
          </p>
        </div>
      </section>
    );
  }
  const x = m.exploits, f = m.functional;
  const stats: { label: string; value: ReactNode; note?: string; bad?: boolean }[] = [
    { label: "Exploit tests blocked", value: `${x.blocked ?? 0}/${x.total ?? 0}`, note: x.inconclusive ? `${x.inconclusive} inconclusive` : undefined },
    { label: "Intended behaviour intact", value: `${f.passes ?? 0}/${f.total ?? 0}`, note: f.broken_by_guard ? `${f.broken_by_guard} broken by the guard` : undefined, bad: !!f.broken_by_guard },
    { label: "Invariants in force", value: m.invariants_in_force.length },
  ];
  return (
    <section className={cx(TILE, "flex flex-wrap items-start gap-x-8 gap-y-4 py-5 pr-7 pl-6")}>
      <div className="min-w-0 flex-1 basis-[440px]">
        <Micro className="mb-1.5">Measured by replaying this audit's tests against the guarded original{g.contract ? ` (${g.contract.name} ${g.contract.version})` : ""}</Micro>
        <div className={cx(TITLE, "text-[22px] leading-[1.2]")}>{m.summary}</div>
        <p className="mt-2 max-w-[820px] text-[13px] leading-relaxed text-ink-2"><Prose text={m.measured} /></p>
      </div>
      <dl className="flex shrink-0 flex-wrap gap-x-8 gap-y-3 pt-1">
        {stats.map((s) => (
          <div key={s.label}>
            <dt className="text-[11.5px] font-medium text-muted">{s.label}</dt>
            <dd className={cx(TITLE, "mt-0.5 text-[26px] leading-8 whitespace-nowrap tabular-nums")}>
              {s.value}
              {s.note && <span className={cx("ml-1.5 font-sans text-[11.5px] font-semibold tracking-normal", s.bad ? "text-bad" : "text-muted")}>{s.note}</span>}
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

/* ------------------------------------------------------------------ replay */
const RESULT_WORD = { blocked: "Blocked", not_blocked: "Not blocked", inconclusive: "Inconclusive" } as const;

function ExploitReplay({ g, m }: { g: GuardSpec; m: GuardMeasurement }) {
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <Head title="Exploit tests, replayed with the guard on" aside="The vulnerable code is unchanged" />
      <div className="mt-2">
        <Table min={560} head={<><th className={cx(TH, "w-[150px]")}>Finding</th><th className={TH}>Test</th><th className={TH}>With the guard</th></>}>
          {m.exploit_tests.map((t) => {
            const note = g.findings.find((f) => f.id === t.finding);
            return (
              <tr key={t.test}>
                <td className={TD}>
                  <div className="font-mono text-[12.5px] font-semibold">{t.finding}</div>
                  {note && <div className="text-[11.5px] text-muted">{titleCase(note.category)}</div>}
                </td>
                <td className={cx(TD, "max-w-[260px]")}>
                  <TestName test={t.test} />
                  <div className="mt-1 text-[11.5px] leading-snug text-muted wrap-anywhere" title={t.without_guard}>Without the guard it {t.without_guard}</div>
                </td>
                <td className={TD}>
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
                    {t.result === "inconclusive" ? <span className="text-[12.5px] font-semibold text-warn">Inconclusive</span> : <Tick ok={t.result === "blocked"} yes={RESULT_WORD.blocked} no={RESULT_WORD.not_blocked} />}
                    {t.guard_errors.map((e) => <ErrorChip key={e} name={errorTitleFromText(e)} title={e} />)}
                  </div>
                  <p className="mt-1 text-[12px] leading-snug text-ink-2 wrap-anywhere">{t.covered_by ?? t.how}</p>
                  {note && <p className="mt-1 text-[11.5px] leading-snug text-muted"><Prose text={note.treatment} /></p>}
                </td>
              </tr>
            );
          })}
        </Table>
        {m.exploit_tests.length === 0 && <p className="border-t border-line pt-3 text-[13px] text-muted">The audit confirmed no finding with a regression test, so there was nothing to replay.</p>}
      </div>
    </section>
  );
}

/** What the measurement does not show. A tile like the result's own, with text at the same size. */
function Caveats({ items }: { items: string[] }) {
  if (!items.length) return null;
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <Head title="What this does not show" aside={plural(items.length, "caveat")} />
      <ol className="mt-3 space-y-2.5">
        {items.map((x, i) => (
          <li key={i} className="flex gap-3 text-[13px] leading-snug text-ink">
            <span className="shrink-0 pt-px font-mono text-[11px] text-faint">{String(i + 1).padStart(2, "0")}</span>
            <span className="min-w-0 wrap-anywhere"><Prose text={x} /></span>
          </li>
        ))}
      </ol>
    </section>
  );
}

function FunctionalTests({ m }: { m: GuardMeasurement }) {
  const [open, setOpen] = useState(false);
  const f = m.functional;
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <Head title="Intended behaviour, with the guard on" aside={`${f.passes ?? 0} of ${f.total ?? 0} still pass`} />
      <ul className="mt-2">
        {m.functional_tests.map((t) => (
          <li key={t.test} className="flex items-start gap-3 border-t border-line py-2 first:border-0">
            <span className="min-w-0 flex-1"><TestName test={t.test} />{t.detail && <span className="mt-0.5 block text-[11.5px] leading-snug text-muted wrap-anywhere">{t.detail}</span>}</span>
            {t.result === "failed_otherwise" ? <span className="shrink-0 text-[12.5px] font-semibold text-warn">Failed for another reason</span> : <Tick ok={t.result === "passes"} yes="Passes" no="Broken by the guard" />}
          </li>
        ))}
        {m.functional_tests.length === 0 && <li className="text-[13px] text-muted">The audit has no intended-behaviour test, so false positives were not measured.</li>}
      </ul>
      {m.other_security_tests.length > 0 && (
        <div className="mt-2 border-t border-line pt-2.5">
          <button type="button" onClick={() => setOpen((v) => !v)} aria-expanded={open} className="group flex w-full items-center justify-between gap-3 text-left">
            <Micro>Other security tests · {m.other_security_tests.length} · listed, not counted</Micro>
            <ChevronDown size={14} className={cx("shrink-0 text-faint transition-transform group-hover:text-ink", open && "rotate-180")} />
          </button>
          {open && (
            <ul className="mt-1.5">
              {m.other_security_tests.map((t) => (
                <li key={t.test} className="border-t border-line py-2 first:border-0">
                  <TestName test={t.test} />
                  <div className="mt-0.5 text-[11.5px] leading-snug text-muted wrap-anywhere">Without the guard: {t.without_guard}. With it: {t.with_guard}. {t.note}</div>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------ the spec */
function Functions({ g }: { g: GuardSpec }) {
  if (!g.functions.length) return null;
  const gated = g.functions.filter((f) => f.attestation_gated).length;
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <Head
        title={g.status === "generated" ? "How each function is treated" : "How each function would be treated"}
        aside={g.status === "generated" ? `${g.functions.filter((f) => f.guarded).length} of ${g.functions.length} guarded, ${gated} need an attestation` : "Classification only: no guard was generated"}
      />
      <p className="mt-1 max-w-[820px] text-[12.5px] leading-snug text-muted">
        A scope is a named group of functions that can be paused on its own. An attestation is a short-lived signature from the screener that lets one account make one exact call; in production a function marked for it reverts without one.
      </p>
      <div className="mt-2">
        <Table min={680} head={<><th className={TH}>Function</th><th className={TH}>Class</th><th className={TH}>Scope</th><th className={TH}>In production</th><th className={TH}>Why</th></>}>
          {g.functions.map((f) => (
            <tr key={f.signature}>
              <td className={cx(TD, "font-mono text-[12.5px] font-semibold whitespace-nowrap")} title={f.selector ?? undefined}>{f.signature}</td>
              <td className={cx(TD, "whitespace-nowrap")}>{titleCase(f.class)}</td>
              <td className={cx(TD, "font-mono text-[12px] whitespace-nowrap")}>{f.scope ?? <span className="font-sans text-faint">none</span>}</td>
              <td className={cx(TD, "whitespace-nowrap")}>
                {!f.guarded ? <span className="text-muted">Not guarded</span> : f.attestation_gated ? <span className="font-semibold">Always needs an attestation</span> : "Guarded: limits and invariants"}
              </td>
              <td className={cx(TD, "min-w-[220px] text-[12px] leading-snug text-muted wrap-anywhere")}><Prose text={f.reason} /></td>
            </tr>
          ))}
        </Table>
      </div>
    </section>
  );
}

function Limits({ g }: { g: GuardSpec }) {
  const { config, relaxations, calibration } = g.limits;
  if (!config.length) return null;
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <Head title="Limits, and how each was chosen" aside={relaxations.length ? `${plural(relaxations.length, "relaxation")} forced by tests` : "No relaxation needed"} />
      {calibration && <p className="mt-1 text-[12.5px] leading-snug text-muted">{calibration}</p>}
      <div className="mt-2">
        <Table min={460} head={<><th className={TH}>Limit</th><th className={cx(TH, "text-right")}>Value</th><th className={TH}>How it was chosen</th></>}>
          {config.map((c) => (
            <tr key={c.field}>
              <td className={cx(TD, "font-mono text-[12px] whitespace-nowrap")}>{c.field}</td>
              <td className={cx(TD, "text-right")}><LimitValue field={c.field} value={c.value} /></td>
              <td className={cx(TD, "text-[12px] leading-snug wrap-anywhere", c.how.startsWith("calibrated") ? "text-ink-2" : "text-muted")}><Prose text={c.how} /></td>
            </tr>
          ))}
        </Table>
      </div>
      {relaxations.length > 0 && (
        <div className="mt-3 border-t border-line pt-3">
          <Micro className="mb-1.5">Relaxations calibration forced</Micro>
          <ul className="space-y-2">
            {relaxations.map((r, i) => (
              <li key={i} className="rounded-[12px] bg-sunken px-3.5 py-2.5 text-[12.5px] leading-snug">
                <div className="flex flex-wrap items-baseline gap-x-2">
                  <span className="font-mono text-[12px] font-semibold">{r.field}</span>
                  <span className="text-muted">from</span> <LimitValue field={r.field} value={r.before} />
                  <span className="text-muted">to</span> <LimitValue field={r.field} value={r.after} />
                </div>
                <div className="mt-1 text-[12px] text-ink-2 wrap-anywhere" title={r.test}>
                  An intended-behaviour test needed it: <span className="font-mono text-[11.5px]">{r.test.split("::").pop()}</span> reverted with <span className="font-mono text-[11.5px]">{r.error}</span>
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}

const INVARIANT = {
  validated: { word: "Validated", cls: "border-ok-line bg-ok-soft text-ok" },
  rejected: { word: "Rejected", cls: "border-bad-line bg-bad-soft text-bad" },
  unvalidated: { word: "Not validated", cls: "border-line bg-sunken text-muted" },
} as const;

function Invariants({ g }: { g: GuardSpec }) {
  if (!g.invariants.length) return null;
  const validated = g.invariants.filter((i) => i.status === "validated").length;
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <Head title="Invariants" aside={`${validated} of ${g.invariants.length} validated`} />
      <p className="mt-1 text-[12.5px] leading-snug text-muted">
        A condition the guard checks after every guarded call, reverting the transaction when it does not hold. Validated means it compiles and the intended-behaviour tests still pass with it, not that it is sufficient.
      </p>
      <ul className="mt-2">
        {g.invariants.map((inv) => {
          const st = INVARIANT[inv.status] ?? INVARIANT.unvalidated;
          return (
            <li key={inv.id} className="border-t border-line py-2.5 first:border-0">
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                <span className="font-mono text-[12.5px] font-semibold">{inv.id}</span>
                <span className={cx("inline-flex h-[20px] items-center rounded-[6px] border px-1.5 text-[11px] font-semibold whitespace-nowrap", st.cls)}>{st.word}</span>
                <span className="text-[11.5px] text-muted">proposed by {inv.proposed_by.map((p) => p.replace(/^heuristic:/, "rule: ").replace(/^finding:/, "finding ").replace(/^agent$/, "the audit agent")).join(", ")}</span>
              </div>
              <p className="mt-1 text-[12.5px] leading-snug text-ink-2"><Prose text={inv.description} /></p>
              <code className="mt-1 block rounded-[8px] bg-sunken px-2.5 py-1.5 font-mono text-[11.5px] break-all text-ink-2 [font-variant-ligatures:none]">{inv.condition}</code>
              {inv.reason && <p className={cx("mt-1 text-[12px] leading-snug wrap-anywhere", inv.status === "rejected" ? "text-bad" : "text-muted")}>{inv.status === "rejected" ? "Rejected: " : ""}{inv.reason}</p>}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function Gas({ m }: { m: GuardMeasurement }) {
  const g = m.gas;
  if (!g || !g.functions.length) return null;
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <Head title="Gas" aside={g.runtime_size_original != null && g.runtime_size_guarded != null ? `runtime code ${gas(g.runtime_size_original)} to ${gas(g.runtime_size_guarded)} bytes` : undefined} />
      <p className="mt-1 text-[12.5px] leading-snug text-muted">{g.note}</p>
      <div className="mt-2">
        <Table min={420} head={<><th className={TH}>Function</th><th className={cx(TH, "text-right")}>Original</th><th className={cx(TH, "text-right")}>Guarded</th><th className={cx(TH, "text-right")}>Overhead</th></>}>
          {g.functions.map((f) => (
            <tr key={f.function}>
              <td className={cx(TD, "font-mono text-[12.5px]")}>{f.function}</td>
              <td className={cx(TD, "text-right font-mono text-[12.5px] whitespace-nowrap text-muted tabular-nums")}>{gas(f.original)}</td>
              <td className={cx(TD, "text-right font-mono text-[12.5px] whitespace-nowrap tabular-nums")}>{gas(f.guarded)}</td>
              <td className={cx(TD, "text-right font-mono text-[12.5px] whitespace-nowrap tabular-nums")}>+{gas(f.overhead)}</td>
            </tr>
          ))}
        </Table>
      </div>
    </section>
  );
}

function Notes({ g }: { g: GuardSpec }) {
  const files = Object.entries(g.artifacts ?? {});
  if (!g.notes.length && !g.hold_path?.note && !files.length) return null;
  return (
    <section className={cx(TILE, "px-6 py-5")}>
      <Head title="Notes on this guard" />
      <ul className="mt-2 space-y-2">
        {g.hold_path?.note && (
          <li className="flex gap-2.5 text-[12.5px] leading-snug text-ink-2">
            <span className="mt-[6px] size-1.5 shrink-0 rounded-full bg-sev-medium" />
            <span className="min-w-0"><span className="font-semibold text-ink">Hold path {g.hold_path.generated ? "generated" : "not generated"}.</span> <Prose text={g.hold_path.note} /></span>
          </li>
        )}
        {g.notes.map((n, i) => (
          <li key={i} className="flex gap-2.5 text-[12.5px] leading-snug text-ink-2">
            <span className="mt-[6px] size-1.5 shrink-0 rounded-full bg-line-strong" />
            <span className="min-w-0 wrap-anywhere"><Prose text={n} /></span>
          </li>
        ))}
      </ul>
      {files.length > 0 && (
        <p className="mt-3 border-t border-line pt-2.5 font-mono text-[11px] leading-relaxed break-all text-faint">
          In the run folder: {files.map(([, path]) => path).join(" · ")}
        </p>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------ tab */
export function GuardTab({ guard }: { guard: GuardSpec }) {
  const m = guard.status === "generated" ? guard.measurement : null;
  return (
    <motion.div className="flex flex-col gap-3.5" initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.22 }}>
      <Headline g={guard} />
      {m && (
        <div className="grid grid-cols-1 gap-3.5 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
          <ExploitReplay g={guard} m={m} />
          <Caveats items={m.caveats} />
        </div>
      )}
      <Functions g={guard} />
      <div className="grid grid-cols-1 items-start gap-3.5 xl:grid-cols-2">
        <Limits g={guard} />
        <Invariants g={guard} />
        {m && <FunctionalTests m={m} />}
        {m && <Gas m={m} />}
      </div>
      <Notes g={guard} />
    </motion.div>
  );
}
