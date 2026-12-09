import type { Severity } from "./api";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "informational"];

export const sevLabel: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  informational: "Info",
};

export const sevColor: Record<Severity, string> = {
  critical: "var(--color-sev-critical)",
  high: "var(--color-sev-high)",
  medium: "var(--color-sev-medium)",
  low: "var(--color-sev-low)",
  informational: "var(--color-sev-info)",
};

export function duration(seconds: number): string {
  if (!isFinite(seconds) || seconds < 0) return "0s";
  if (seconds < 10) return `${seconds.toFixed(1)}s`;
  if (seconds < 60) return `${Math.round(seconds)}s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  if (m < 60) return `${m}m ${String(s).padStart(2, "0")}s`;
  return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, "0")}m`;
}

export function clock(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

export function relTime(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "";
  const d = (now - new Date(iso).getTime()) / 1000;
  if (d < 45) return "just now";
  if (d < 3600) return `${Math.round(d / 60)} min ago`;
  if (d < 86400) return `${Math.round(d / 3600)} h ago`;
  if (d < 86400 * 7) return `${Math.round(d / 86400)} d ago`;
  return new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short" });
}

export function exactTime(iso: string | null | undefined): string {
  if (!iso) return "";
  return new Date(iso).toLocaleString(undefined, {
    day: "numeric",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function between(a: string | null | undefined, b: string | null | undefined): number | null {
  if (!a || !b) return null;
  return (new Date(b).getTime() - new Date(a).getTime()) / 1000;
}

export function shortAddr(a: string | null | undefined, head = 6, tail = 4): string {
  if (!a) return "";
  return a.length > head + tail + 2 ? `${a.slice(0, head)}…${a.slice(-tail)}` : a;
}

export function plural(n: number, one: string, many = one + "s"): string {
  return `${n} ${n === 1 ? one : many}`;
}

export function titleCase(s: string): string {
  return s.replace(/[-_]/g, " ").replace(/^\w/, (c) => c.toUpperCase());
}

export const modeLabel: Record<string, string> = {
  ai: "AI agents",
  scripted: "Scripted playbook",
  tools: "Tools only",
};

export const criterionLabel: Record<string, string> = {
  compiles: "Sources compile",
  deploys: "Deploys to the sandbox",
  functional_tests: "Intended-behaviour tests pass",
  security_regression_tests: "Security regression tests pass",
  invariants_and_fuzzing: "Fuzzing found no violation",
  no_open_findings: "No open findings",
  tool_findings_triaged: "Tool results triaged",
  independent_reaudit: "Clean re-audit of this version",
};

/** How a criterion reads in a "not met" list. */
export const criterionShort: Record<string, string> = {
  compiles: "build",
  deploys: "sandbox deployment",
  functional_tests: "intended-behaviour tests",
  security_regression_tests: "security regression tests",
  invariants_and_fuzzing: "fuzzing",
  no_open_findings: "open findings",
  tool_findings_triaged: "tool-result triage",
  independent_reaudit: "re-audit",
};

/** The harness's raw criterion detail, tidied for display. */
export function criterionDetail(name: string, detail: string): string {
  let d = detail.replace(/;\s*failing:\s*$/, "").replace(/(echidna|medusa):\w+:\s*(echidna|medusa):\s*/g, (_m, tool) => `${tool[0].toUpperCase()}${tool.slice(1)} `);
  if (name === "independent_reaudit" && d === "done") d = "";
  return d;
}
