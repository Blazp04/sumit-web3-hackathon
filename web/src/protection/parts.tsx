/** Small pieces shared by the Protection pages. */
import { cx } from "../components/ui";

export type Level = "watched" | "guarded";

export const LEVEL_HINT: Record<Level, string> = {
  watched: "The monitor reads this contract and raises alerts. Nothing on the contract acts on them.",
  guarded: "The contract inherits the guard. The monitor's alerts reach the guardian, and the screener and verdict service decide large calls and exits.",
};

/** Watched is drawn as an outline, guarded as a solid tag: the guarded contract has more around it. */
export function LevelTag({ level, className }: { level: Level; className?: string }) {
  return (
    <span
      title={LEVEL_HINT[level]}
      className={cx(
        "inline-flex h-[22px] shrink-0 items-center rounded-[6px] px-2 text-[11.5px] font-semibold whitespace-nowrap",
        level === "guarded" ? "bg-ink text-on-ink" : "border border-line-strong text-ink-2",
        className,
      )}
    >
      {level === "guarded" ? "Guarded" : "Watched"}
    </span>
  );
}
