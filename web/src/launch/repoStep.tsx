/**
 * The code step of /launch. The repo was named on the first screen, so this one is about the exact
 * code: the repo as GitHub has it, the branch, and the commit on it that the request pins.
 */
import { Check, ChevronDown, Folder, GitBranch, GitCommitHorizontal, LoaderCircle, Search, Star } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { cx } from "../components/ui";
import { relTime } from "../lib/format";
import type { Commit, RepoCheck, SolDir } from "../lib/github";

type Found = Extract<RepoCheck, { state: "found" }>;

export function RepoCard({ c, onChange }: { c: Found; onChange: () => void }) {
  return (
    <div className="flex items-center gap-4 rounded-[16px] border border-line bg-surface px-5 py-4">
      <span className="flex size-10 shrink-0 items-center justify-center rounded-full bg-ink text-on-ink">
        <svg viewBox="0 0 16 16" width="18" height="18" fill="currentColor" aria-hidden><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z" /></svg>
      </span>
      <span className="min-w-0 flex-1">
        <span className="block truncate font-mono text-[14.5px] font-semibold">{c.fullName}</span>
        {c.description && <span className="block truncate text-[13px] text-muted">{c.description}</span>}
        <span className="mt-0.5 flex flex-wrap items-center gap-x-3 font-mono text-[11.5px] text-muted">
          <span className="inline-flex items-center gap-1"><Star size={11} /> {c.stars.toLocaleString()}</span>
          {c.language && <span>{c.language}</span>}
          {c.pushedAt && <span>updated {relTime(c.pushedAt)}</span>}
        </span>
      </span>
      <button onClick={onChange} className="shrink-0 text-[12.5px] font-medium text-muted underline-offset-4 hover:text-ink hover:underline">Change repo</button>
    </div>
  );
}

type Option = { value: string; label: ReactNode; search: string; aside?: ReactNode };

/**
 * One card that opens into a list: the current choice on the card, and on click a dropdown with a
 * search, the options and their counts. Arrows move, Enter picks, Escape or a click outside closes.
 */
function PickDropdown({ label, icon, options, value, onChange, placeholder, empty }: {
  label: string; icon: ReactNode; options: Option[]; value: string; onChange: (v: string) => void; placeholder: string; empty: string;
}) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [hi, setHi] = useState(0);
  const box = useRef<HTMLDivElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const current = options.find((o) => o.value === value) ?? options[0];
  const shown = q.trim() ? options.filter((o) => o.search.toLowerCase().includes(q.trim().toLowerCase())) : options;

  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false); };
    window.addEventListener("mousedown", close);
    return () => window.removeEventListener("mousedown", close);
  }, [open]);
  useEffect(() => { list.current?.querySelector<HTMLElement>(`[data-i="${hi}"]`)?.scrollIntoView({ block: "nearest" }); }, [hi]);

  function toggle() {
    setQ("");
    setHi(Math.max(0, options.findIndex((o) => o.value === value)));
    setOpen((v) => !v);
  }
  function pick(o: Option | undefined) {
    if (!o) return;
    onChange(o.value);
    setOpen(false);
  }
  function onKey(e: KeyboardEvent) {
    // The wizard reads Enter and Escape on the window: inside the dropdown they belong to it.
    if (["ArrowDown", "ArrowUp", "Enter", "Escape"].includes(e.key)) { e.preventDefault(); e.stopPropagation(); }
    if (e.key === "ArrowDown") setHi((i) => Math.min(shown.length - 1, i + 1));
    if (e.key === "ArrowUp") setHi((i) => Math.max(0, i - 1));
    if (e.key === "Enter") pick(shown[hi]);
    if (e.key === "Escape") setOpen(false);
  }

  return (
    <div ref={box} className="relative min-w-0">
      <button
        type="button" onClick={toggle} aria-expanded={open}
        className={cx("flex w-full items-center gap-3 rounded-[16px] border bg-surface px-4 py-3 text-left transition-colors", open ? "border-ink shadow-[inset_0_0_0_1px_var(--color-ink)]" : "border-line hover:border-ink")}
      >
        <span className="flex size-9 shrink-0 items-center justify-center rounded-full bg-sunken text-ink-2">{icon}</span>
        <span className="min-w-0 flex-1">
          <span className="block text-[11.5px] text-muted">{label}</span>
          <span className="flex min-w-0 items-center gap-2">
            <span className="truncate font-mono text-[14px] font-semibold">{current?.label}</span>
            {current?.aside}
          </span>
        </span>
        <ChevronDown size={16} className={cx("shrink-0 text-muted transition-transform", open && "rotate-180")} />
      </button>
      <AnimatePresence>
        {open && (
          <motion.div
            initial={{ opacity: 0, y: -6, scale: 0.98 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, y: -4, scale: 0.98 }} transition={{ duration: 0.14 }}
            className="absolute top-full right-0 left-0 z-30 mt-2 origin-top overflow-hidden rounded-[16px] border border-line bg-surface shadow-[0_12px_32px_rgba(0,0,0,0.14)]"
          >
            <label className="flex h-11 items-center gap-2.5 border-b border-line px-4">
              <Search size={14} className="shrink-0 text-faint" />
              <input
                autoFocus value={q} onChange={(e) => { setQ(e.target.value); setHi(0); }} onKeyDown={onKey} placeholder={placeholder}
                className="min-w-0 flex-1 bg-transparent font-mono text-[13px] outline-none placeholder:text-faint"
              />
              <span className="shrink-0 font-mono text-[11px] text-faint tabular-nums">{shown.length}</span>
            </label>
            <div ref={list} className="scroll-thin max-h-[264px] overflow-y-auto p-1.5">
              {shown.map((o, i) => {
                const on = o.value === value;
                return (
                  <button
                    key={o.value} type="button" data-i={i} onClick={() => pick(o)} onMouseMove={() => setHi(i)}
                    className={cx("flex w-full items-center gap-3 rounded-[10px] px-3 py-2 text-left", i === hi ? "bg-sunken" : "")}
                  >
                    <span className={cx("flex size-4 shrink-0 items-center justify-center rounded-full", on ? "bg-ink text-on-ink" : "")}>{on && <Check size={10} strokeWidth={3.5} />}</span>
                    <span className="min-w-0 flex-1 truncate font-mono text-[13px]">{o.label}</span>
                    {o.aside}
                  </button>
                );
              })}
              {!shown.length && <p className="px-3 py-2.5 text-[13px] text-muted">{empty} “{q}”.</p>}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

const DefaultTag = () => <span className="shrink-0 rounded-[6px] bg-brand px-1.5 py-0.5 font-sans text-[10.5px] font-semibold text-on-brand">default</span>;
const Count = ({ n }: { n: number | null }) => <span className="shrink-0 font-mono text-[11.5px] font-normal text-muted tabular-nums">{n ?? "–"} .sol</span>;

/** The branch, default first and the rest by name. */
export function BranchPicker({ branches, value, defaultBranch, onChange }: { branches: string[]; value: string; defaultBranch: string; onChange: (b: string) => void }) {
  const all = branches.length ? branches : [defaultBranch];
  const sorted = [defaultBranch, ...all.filter((b) => b !== defaultBranch).sort((a, b) => a.localeCompare(b))];
  return (
    <PickDropdown
      label={`Branch · ${all.length}`} icon={<GitBranch size={16} />} placeholder="Find a branch" empty="No branch matches"
      value={value} onChange={(b) => onChange(b === defaultBranch ? "" : b)}
      options={sorted.map((b) => ({ value: b, label: b, search: b, aside: b === defaultBranch ? <DefaultTag /> : undefined }))}
    />
  );
}

/**
 * Where the contracts are: the whole repo, or one of the folders that hold Solidity files, so the
 * attack does not wander through tests, scripts and examples. Nested folders show their parent dimmed.
 */
export function FolderPicker({ dirs, total, value, onChange }: { dirs: SolDir[]; total: number | null; value: string; onChange: (dir: string) => void }) {
  const options: Option[] = [
    { value: "", label: "whole repo", search: "whole repo", aside: <Count n={total} /> },
    ...dirs.map((d) => {
      const parent = d.path.includes("/") ? d.path.slice(0, d.path.lastIndexOf("/") + 1) : "";
      return { value: d.path, search: d.path, aside: <Count n={d.count} />, label: <>{parent && <span className="font-normal text-faint">{parent}</span>}{d.path.slice(parent.length)}/</> };
    }),
  ];
  return <PickDropdown label={`Contracts folder · ${dirs.length}`} icon={<Folder size={16} />} placeholder="Find a folder" empty="No folder matches" value={value} onChange={onChange} options={options} />;
}

/** The commit the request pins: the newest on the branch, and how much Solidity is in it. */
export function PinnedCommit({ commit, loading, solFiles }: { commit: Commit | null; loading: boolean; solFiles: number | null }) {
  return (
    <div className="mt-4 flex items-center gap-4 rounded-[16px] border border-line bg-surface px-5 py-3.5">
      <span className="flex size-9 shrink-0 items-center justify-center rounded-full bg-sunken text-ink-2"><GitCommitHorizontal size={17} /></span>
      <div className="min-w-0 flex-1">
        <div className="text-[11.5px] text-muted">We attack this exact commit</div>
        <AnimatePresence mode="wait" initial={false}>
          <motion.div key={commit?.sha ?? (loading ? "loading" : "none")} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={{ duration: 0.15 }}>
            {commit ? (
              <>
                <div className="mt-0.5 flex min-w-0 items-baseline gap-2.5">
                  <span className="shrink-0 rounded-[5px] bg-brand px-1.5 font-mono text-[12.5px] font-semibold text-on-brand">{commit.sha.slice(0, 7)}</span>
                  <span className="truncate text-[14px] font-medium">{commit.message}</span>
                </div>
                <div className="mt-0.5 font-mono text-[11.5px] text-muted">{[commit.author, commit.date && relTime(commit.date)].filter(Boolean).join(" · ")}</div>
              </>
            ) : loading ? (
              <div className="mt-1 flex items-center gap-2 text-[13px] text-muted"><LoaderCircle size={14} className="animate-spin" /> Reading the branch</div>
            ) : (
              <div className="mt-1 text-[13px] text-muted">The newest commit is pinned when the request opens.</div>
            )}
          </motion.div>
        </AnimatePresence>
      </div>
      <div className="shrink-0 text-right">
        <div className={cx("font-display text-[24px] leading-none font-bold tracking-[-0.03em] tabular-nums", solFiles === 0 && "text-warn", solFiles === -1 && "text-bad")}>
          {solFiles === null ? "–" : solFiles === -1 ? "!" : solFiles.toLocaleString()}
        </div>
        <div className="mt-1 text-[11.5px] text-muted">{solFiles === -1 ? "no such branch" : solFiles === 0 ? "no Solidity here" : "Solidity files"}</div>
      </div>
    </div>
  );
}
