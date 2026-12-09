/**
 * Form building blocks shared by the pages that start work: New audit and Request an audit.
 *
 * Step      a numbered section ("01 Contract")
 * Choice    an option card; selection is black, with a check that springs in
 * FileDrop  drop zone for .sol files, listing each file with its line count
 */
import { motion } from "motion/react";
import { Check, X } from "lucide-react";
import { useRef, useState, type ReactNode } from "react";
import { Button, cx } from "./ui";

export type Upload = { name: string; content: string };

export function Step({ n, title, aside, children }: { n: number; title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section className="mb-9">
      <div className="mb-3.5 flex items-center gap-2.5">
        <span className="font-mono text-[12px] text-faint">0{n}</span>
        <h2 className="text-[15px] font-medium">{title}</h2>
        {aside && <span className="ml-auto text-[12.5px] text-muted">{aside}</span>}
      </div>
      {children}
    </section>
  );
}

export function Choice({ selected, disabled, onClick, title, tag, note, icon, children }: {
  selected: boolean; disabled?: boolean; onClick: () => void; title: string; tag?: string; note?: string; icon?: ReactNode; children: ReactNode;
}) {
  return (
    <button
      type="button" onClick={onClick} disabled={disabled} aria-pressed={selected}
      className={cx(
        "relative flex flex-col rounded-[12px] border bg-surface px-4 py-3.5 text-left transition-colors duration-150",
        selected ? "border-ink shadow-[inset_0_0_0_1px_var(--color-ink)]" : "border-line hover:border-line-strong",
        disabled && "!cursor-not-allowed !bg-sunken opacity-55 hover:!border-line",
      )}
    >
      <span className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-[14px] font-medium">{icon}{title}</span>
        {selected ? (
          <motion.span initial={{ scale: 0 }} animate={{ scale: 1 }} className="flex size-[18px] items-center justify-center rounded-full bg-ink text-on-ink">
            <Check size={11} strokeWidth={3} />
          </motion.span>
        ) : tag ? (
          <span className="label-micro">{tag}</span>
        ) : null}
      </span>
      <span className="mt-1.5 text-[12.5px] leading-relaxed text-muted">{children}</span>
      {note && <span className="mt-2 text-[12px] font-medium text-warn">{note}</span>}
    </button>
  );
}

export function FileDrop({ label, hint, files, onChange, required }: { label: string; hint: string; files: Upload[]; onChange: (f: Upload[]) => void; required?: boolean }) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  async function add(list: FileList | null) {
    if (!list) return;
    const read = await Promise.all([...list].filter((f) => f.name.endsWith(".sol")).map(async (f) => ({ name: f.name, content: await f.text() })));
    onChange([...files.filter((f) => !read.some((r) => r.name === f.name)), ...read]);
  }
  return (
    <div
      onDragOver={(e) => { e.preventDefault(); setOver(true); }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => { e.preventDefault(); setOver(false); add(e.dataTransfer.files); }}
      className={cx("rounded-[12px] border border-dashed px-4 py-3.5 transition-colors", over ? "border-ink bg-sunken" : "border-line-strong bg-surface")}
    >
      <div className="flex items-center justify-between gap-3">
        <div>
          <div className="text-[13px] font-medium">{label}{required && <span className="text-bad"> *</span>}</div>
          <div className="text-[12px] text-muted">Drop .sol files or browse · {hint}</div>
        </div>
        <Button size="sm" onClick={() => input.current?.click()}>Browse</Button>
        <input ref={input} type="file" accept=".sol" multiple hidden onChange={(e) => { add(e.target.files); e.target.value = ""; }} />
      </div>
      {files.length > 0 && (
        <ul className="mt-3 space-y-1">
          {files.map((f) => (
            <li key={f.name} className="flex items-center justify-between rounded-lg bg-sunken px-2.5 py-1.5 font-mono text-[12px]">
              <span className="truncate">{f.name}</span>
              <span className="flex items-center gap-2 text-muted">
                {f.content.split("\n").length} lines
                <button onClick={() => onChange(files.filter((x) => x.name !== f.name))} aria-label={`Remove ${f.name}`} className="rounded p-0.5 hover:bg-ink/10 hover:text-ink">
                  <X size={12} />
                </button>
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** A text input in the form style (inputs are 8px radius, like buttons). */
export function TextInput({ value, onChange, placeholder, mono, invalid, className, onBlur, autoFocus }: {
  value: string; onChange: (v: string) => void; placeholder?: string; mono?: boolean; invalid?: boolean; className?: string; onBlur?: () => void; autoFocus?: boolean;
}) {
  return (
    <input
      value={value}
      onChange={(e) => onChange(e.target.value)}
      onBlur={onBlur}
      autoFocus={autoFocus}
      placeholder={placeholder}
      spellCheck={false}
      className={cx(
        "h-10 min-w-0 rounded-[8px] border bg-surface px-3 text-[13.5px] text-ink outline-none transition-colors placeholder:text-faint focus:border-ink",
        invalid ? "border-bad" : "border-line-strong",
        mono && "font-mono text-[13px]",
        className,
      )}
    />
  );
}
