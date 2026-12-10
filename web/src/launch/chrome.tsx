/**
 * The page chrome of the request flow (there is no navbar): a faint mark and name in the top left
 * corner, which leads back to the first screen, and the current step in the top right.
 */
import { Link } from "react-router-dom";
import { Mark } from "../components/Brand";

const STEPS = ["Wallet", "Code", "Funding"];

/** step: 1..3 inside the flow, 0 on the first screen, 4 when done. */
export function PageChrome({ step, onHome }: { step: number; onHome: () => void }) {
  return (
    <>
      <Link to="/launch" onClick={onHome} aria-label="BreachZero" className="fixed top-5 left-6 z-30 flex items-center gap-2 text-ink/55 transition-colors [view-transition-name:corner-logo] hover:text-ink">
        <Mark size={18} color="currentColor" />
        <span className="font-display text-[14px] font-bold tracking-[-0.01em]">BreachZero</span>
      </Link>
      {step >= 1 && step <= 3 && (
        <span className="fixed top-6 right-6 z-30 font-mono text-[12px] text-muted tabular-nums">
          {STEPS[step - 1]} <span className="text-faint">· 0{step} / 03</span>
        </span>
      )}
    </>
  );
}
