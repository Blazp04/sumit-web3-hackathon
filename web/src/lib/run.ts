/**
 * Turns the audit event stream into the state the run view draws.
 * One reducer serves live runs, finished runs and replays, so they can never disagree.
 */
import type { BzEvent, AuditReport, Criterion, Finding, FindingStatus, GuardSpec, RunMode, Severity, ToolFinding } from "./api";

/** `guard` comes once, at the very end: the firewall guard written from the audit and replayed against its exploit tests. */
export type PhaseName = "build" | "deploy" | "baseline" | "audit" | "verify" | "criteria" | "remediate" | "guard";
export type ToolKey = "slither" | "mythril" | "forge" | "echidna" | "medusa";
export type AgentKey = "auditor" | "remediator";
export type Actor = "harness" | "sandbox" | ToolKey | AgentKey;
export type Tone = "info" | "ok" | "bad" | "warn" | "say";

export const TOOL_KEYS: ToolKey[] = ["slither", "mythril", "forge", "echidna", "medusa"];

export const TOOL_META: Record<ToolKey, { name: string; mono: string; role: string }> = {
  slither: { name: "Slither", mono: "Sl", role: "Static analysis" },
  mythril: { name: "Mythril", mono: "My", role: "Symbolic engine" },
  forge: { name: "Foundry", mono: "Fo", role: "Build and tests" },
  echidna: { name: "Echidna", mono: "Ec", role: "Property fuzzing" },
  medusa: { name: "Medusa", mono: "Me", role: "Parallel fuzzing" },
};

export const AGENT_META: Record<AgentKey, { name: string; role: string }> = {
  auditor: { name: "Audit agent", role: "Attacks the contract and proves each issue" },
  remediator: { name: "Remediation agent", role: "Fixes the source; cannot touch tests" },
};

export const ACTOR_NAME: Record<Actor, string> = {
  harness: "Harness",
  sandbox: "Sandbox",
  auditor: "Audit agent",
  remediator: "Remediation agent",
  slither: "Slither",
  mythril: "Mythril",
  forge: "Foundry",
  echidna: "Echidna",
  medusa: "Medusa",
};

export const PHASE_LABEL: Record<PhaseName, string> = {
  build: "Build",
  deploy: "Deploy",
  baseline: "Baseline scan",
  audit: "Audit",
  verify: "Verify",
  criteria: "Score",
  remediate: "Remediate",
  guard: "Firewall guard",
};

export interface ToolView {
  state: "idle" | "running" | "done" | "failed" | "missing";
  since?: number;
  budget?: number;
  short?: string;
  tone?: Tone;
  runs: number;
}

export interface AgentView {
  state: "idle" | "active" | "done" | "stopped";
  turn: number;
  maxTurns: number;
  action?: string;
  passes: number;
}

export interface FindingView {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  status: FindingStatus | "verifying";
  foundIn: number;
  resolvedIn?: number | null;
  full?: Finding;
  seq: number;
}

export interface PhaseView {
  status: "started" | "done" | "failed";
  detail?: string;
  at: number;
  ended?: number;
}

export interface IterationView {
  n: number;
  sha?: string;
  phases: Partial<Record<PhaseName, PhaseView>>;
  criteria?: Criterion[];
  accepted?: boolean;
  tests?: { passed: number; total: number };
  deployed?: Record<string, string>;
  sandbox?: { url: string; chainId: number; up: boolean };
  startedAt: number;
}

export interface FeedItem {
  seq: number;
  t: number;
  actor: Actor;
  tone: Tone;
  text: string;
  meta?: string;
}

export interface Narration {
  actor: Actor;
  text: string;
  since: number;
  budget?: number;
  tone?: Tone;
}

export interface Fx {
  seq: number;
  kind: "hit" | "heal" | "deploy" | "tx" | "score" | "version";
}

export interface AgentReport {
  agent: AgentKey;
  iteration: number;
  summary?: string;
  coverage?: string;
  residual_risks?: string[];
  changes?: { finding_id: string; change: string; rationale: string }[];
  notes?: string;
}

export interface RunState {
  status: "waiting" | "running" | "finished" | "failed";
  target: string;
  contracts: string[];
  mode: RunMode;
  agentLabel: string | null;
  maxIterations: number;
  startedAt: number;
  endedAt?: number;
  lastT: number;
  iteration: number;
  iterations: IterationView[];
  phase: PhaseName | null;
  tools: Record<ToolKey, ToolView>;
  running: Record<string, ToolKey>;
  agents: Record<AgentKey, AgentView>;
  findings: FindingView[];
  toolFindings: ToolFinding[];
  criteria: Criterion[] | null;
  accepted: boolean | null;
  verdict?: string;
  error?: string;
  feed: FeedItem[];
  narration: Narration | null;
  quote: { agent: AgentKey; text: string; thinking?: boolean } | null;
  fx: Fx[];
  diff: { added: number; removed: number } | null;
  reports: AgentReport[];
}

const idleTool = (): ToolView => ({ state: "idle", runs: 0 });
const idleAgent = (): AgentView => ({ state: "idle", turn: 0, maxTurns: 0, passes: 0 });

export function initialRun(): RunState {
  return {
    status: "waiting",
    target: "",
    contracts: [],
    mode: "tools",
    agentLabel: null,
    maxIterations: 1,
    startedAt: 0,
    lastT: 0,
    iteration: 0,
    iterations: [],
    phase: null,
    tools: { slither: idleTool(), mythril: idleTool(), forge: idleTool(), echidna: idleTool(), medusa: idleTool() },
    running: {},
    agents: { auditor: idleAgent(), remediator: idleAgent() },
    findings: [],
    toolFindings: [],
    criteria: null,
    accepted: null,
    feed: [],
    narration: null,
    quote: null,
    fx: [],
    diff: null,
    reports: [],
  };
}

export const OPEN_STATUSES = new Set(["confirmed", "suspected", "unreproduced", "verifying"]);

export function openFindings(s: RunState): FindingView[] {
  return s.findings.filter((f) => OPEN_STATUSES.has(f.status));
}

export function phasesFor(mode: RunMode): PhaseName[] {
  return mode === "tools"
    ? ["build", "deploy", "baseline", "verify", "criteria", "guard"]
    : ["build", "deploy", "baseline", "audit", "verify", "criteria", "remediate", "guard"];
}

function toolKey(tool: string): ToolKey | null {
  if (tool === "forge-build" || tool === "forge-test") return "forge";
  return (TOOL_KEYS as string[]).includes(tool) ? (tool as ToolKey) : null;
}

const base = (p: string) => p.split("/").pop() ?? p;

export function shortSummary(tool: string, summary: string): { short: string; tone: Tone } {
  const s = summary.replace(/^(slither|mythril|echidna|medusa):\s*/i, "");
  if (tool === "slither") {
    const n = (k: string) => Number(new RegExp(`(\\d+) ${k}`).exec(s)?.[1] ?? 0);
    const hi = n("High"), med = n("Medium"), rest = n("Low") + n("Informational") + n("Optimization");
    if (hi + med === 0) return { short: rest ? `${rest} low-impact` : "clean", tone: "ok" };
    return { short: [hi ? `${hi} High` : "", med ? `${med} Med` : ""].filter(Boolean).join(" · "), tone: "warn" };
  }
  if (tool === "mythril") {
    const n = Number(/(\d+) issue/.exec(s)?.[1] ?? 0);
    return { short: n ? `${n} issue${n === 1 ? "" : "s"}` : "clean", tone: n ? "warn" : "ok" };
  }
  if (tool === "echidna") {
    const m = /(\d+) failed \/ (\d+)/.exec(s);
    if (m) return Number(m[1]) ? { short: `${m[1]} of ${m[2]} broken`, tone: "bad" } : { short: `${m[2]} of ${m[2]} held`, tone: "ok" };
  }
  if (tool === "medusa") {
    const m = /(\d+) failed, (\d+) passed/.exec(s);
    if (m) return Number(m[1]) ? { short: `${m[1]} broken`, tone: "bad" } : { short: `${m[2]} of ${m[2]} held`, tone: "ok" };
  }
  if (tool === "forge-test") {
    const m = /(\d+)\/(\d+) tests passed/.exec(s);
    if (m) return { short: `${m[1]}/${m[2]} passed`, tone: m[1] === m[2] ? "ok" : "warn" };
  }
  if (tool === "forge-build") return { short: /success/.test(s) ? "compiled" : "build failed", tone: /success/.test(s) ? "ok" : "bad" };
  return { short: s.slice(0, 40), tone: "info" };
}

function fnName(sig: string | undefined): string {
  return (sig ?? "").replace(/\(.*$/, "") + "()";
}

function callNarration(name: string, a: Record<string, any>): string | null {
  switch (name) {
    case "list_workspace":
      return "Listing the workspace";
    case "read_file":
      return `Reading ${a.path ?? "a file"}`;
    case "write_test":
      return `Writing ${base(a.path ?? "a test")}`;
    case "write_source":
      return `Rewriting ${base(a.path ?? "the source")}`;
    case "sandbox_cast": {
      const args: string[] = a.args ?? [];
      if (args[0] === "send") return `Sending ${fnName(args[2])} to the sandbox as ${a.role ?? "attacker"}`;
      if (args[0] === "call") return `Reading ${fnName(args[2])} from the sandbox`;
      return `Querying the sandbox chain (${args[0] ?? "cast"})`;
    }
    case "record_finding":
      return `Claiming: ${a.title ?? "a finding"}`;
    case "triage_tool_finding":
      return `Triaging tool result ${a.tool_finding_id ?? ""}`;
    case "finish_audit":
      return "Submitting the audit";
    case "finish_remediation":
      return "Submitting the fix";
    default:
      return null; // run_* tools narrate themselves when the tool starts
  }
}

const RUN_TOOL_LABEL: Record<string, string> = {
  run_forge_tests: "Running tests",
  run_slither: "Running Slither",
  run_mythril: "Running Mythril",
  run_echidna: "Fuzzing with Echidna",
  run_medusa: "Fuzzing with Medusa",
};

function upsertFinding(list: FindingView[], f: FindingView): FindingView[] {
  const i = list.findIndex((x) => x.id === f.id);
  if (i < 0) return [...list, f];
  const next = list.slice();
  next[i] = { ...list[i], ...f };
  return next;
}

export function reduceRun(prev: RunState, ev: BzEvent): RunState {
  const s: RunState = { ...prev, lastT: ev.t };
  const feed = (actor: Actor, tone: Tone, text: string, meta?: string) => {
    s.feed = [...s.feed, { seq: ev.seq, t: ev.t, actor, tone, text, meta }];
  };
  const say = (actor: Actor, text: string, extra: Partial<Narration> = {}) => {
    s.narration = { actor, text, since: ev.t, ...extra };
  };
  const fx = (kind: Fx["kind"]) => {
    s.fx = [...s.fx.slice(-11), { seq: ev.seq, kind }];
  };
  const iter = (n: number, patch: (it: IterationView) => IterationView) => {
    s.iterations = s.iterations.map((it) => (it.n === n ? patch(it) : it));
  };
  const cur = s.iteration;

  switch (ev.type) {
    case "run.started": {
      s.status = "running";
      s.target = ev.target;
      s.contracts = ev.contracts ?? [];
      s.mode = !ev.use_ai ? "tools" : ev.agent === "scripted playbook" ? "scripted" : "ai";
      s.agentLabel = ev.agent ?? null;
      s.maxIterations = ev.max_iterations ?? 1;
      s.startedAt = ev.t;
      const avail: Record<string, boolean> = ev.tools ?? {};
      const tools = { ...s.tools };
      const missing: [ToolKey, string][] = [["slither", "slither"], ["mythril", "myth"], ["forge", "forge"], ["echidna", "echidna"], ["medusa", "medusa"]];
      for (const [k, bin] of missing) if (avail[bin] === false) tools[k] = { ...tools[k], state: "missing", short: "not installed" };
      s.tools = tools;
      say("harness", "Preparing an isolated workspace");
      feed("harness", "info", `Audit started for ${ev.target}`);
      break;
    }
    case "iteration.started": {
      s.iteration = ev.iteration;
      s.iterations = [...s.iterations, { n: ev.iteration, sha: ev.sha, phases: {}, startedAt: ev.t }];
      s.criteria = null;
      const tools = { ...s.tools };
      for (const k of TOOL_KEYS) if (tools[k].state !== "missing") tools[k] = { state: "idle", runs: 0 };
      s.tools = tools;
      if (ev.iteration > 0) {
        fx("version");
        say("harness", `Snapshot v${ev.iteration} taken. Every check runs again on the fixed version.`);
        feed("harness", "info", `Version v${ev.iteration} snapshotted`, ev.sha?.slice(0, 7));
      }
      break;
    }
    case "phase": {
      const name = ev.phase as PhaseName;
      const n = ev.iteration ?? cur;
      iter(n, (it) => ({
        ...it,
        phases: {
          ...it.phases,
          [name]: ev.status === "started" ? { status: "started", at: ev.t } : { ...(it.phases[name] ?? { at: ev.t }), status: ev.status, detail: ev.detail, ended: ev.t },
        },
      }));
      if (ev.status === "started") {
        s.phase = name;
        const open = openFindings(s).length;
        const text: Record<string, string> = {
          build: `Compiling v${n}`,
          deploy: "Starting a fresh sandbox chain",
          baseline: "Baseline scan: static analysis, symbolic execution and the existing tests",
          audit: n === 0 ? "Handing the contract to the audit agent" : "Re-audit: testing the fixes and looking for new issues",
          verify: "Final verification: every test again, then fuzzing",
          remediate: `Remediation agent takes over with ${open} open finding${open === 1 ? "" : "s"}`,
          guard: "Writing the firewall guard and replaying the exploit tests against the guarded original",
        };
        if (text[name]) say(name === "audit" ? "auditor" : name === "remediate" ? "remediator" : "harness", text[name]);
      } else if (ev.status === "failed" && name !== "guard") {
        // The guard phase explains itself in `guard.spec`: a contract it declines to guard is not a failed audit.
        feed("harness", "bad", `${PHASE_LABEL[name] ?? name} failed`, ev.detail);
      }
      break;
    }
    case "guard.spec": {
      const spec = ev.spec as GuardSpec | null;
      if (spec?.status === "generated" && spec.measurement) {
        say("harness", `Firewall guard: ${spec.measurement.summary}`);
        feed("harness", "info", `Firewall guard: ${spec.measurement.summary}`);
      } else {
        const why = spec?.reason ?? ev.error ?? undefined;
        const text = spec?.status === "refused" ? "Firewall guard: this contract was not instrumented, so nothing was replayed" : "Firewall guard: the guard could not be generated";
        say("harness", text, { tone: "warn" });
        feed("harness", "warn", why ? `${text}. ${why}` : text);
      }
      break;
    }
    case "sandbox.started": {
      iter(ev.iteration ?? cur, (it) => ({ ...it, sandbox: { url: ev.url, chainId: ev.chain_id, up: true } }));
      break;
    }
    case "sandbox.deployed": {
      const names = Object.keys(ev.deployed ?? {});
      iter(ev.iteration ?? cur, (it) => ({ ...it, deployed: ev.deployed }));
      if (names.length) {
        fx("deploy");
        say("sandbox", `Deployed ${names.join(", ")} to the sandbox chain`);
        feed("sandbox", "info", `Deployed ${names.join(", ")} to a fresh sandbox`, String(Object.values(ev.deployed)[0] ?? ""));
      }
      break;
    }
    case "sandbox.stopped": {
      iter(ev.iteration ?? cur, (it) => (it.sandbox ? { ...it, sandbox: { ...it.sandbox, up: false } } : it));
      break;
    }
    case "sandbox.tx": {
      const args: string[] = ev.args ?? [];
      const out = String(ev.output ?? "");
      const failed = /error|revert/i.test(out);
      fx("tx");
      if (ev.kind === "send") {
        const reason = /revert(?:ed)?:?\s*([^"\n,]+)/i.exec(out)?.[1]?.trim();
        const hostile = ev.role === "attacker";
        const tone: Tone = !hostile ? "info" : failed ? "ok" : "warn";
        feed("sandbox", tone, `${fnName(args[1])} sent as ${ev.role}: ${failed ? `rejected${reason ? ` (${reason})` : ""}` : "accepted"}`);
        say("sandbox", `The sandbox ${failed ? "rejected" : "accepted"} ${fnName(args[1])} from the ${ev.role} account`, { tone: hostile ? tone : undefined });
      } else if (ev.kind === "call") {
        feed("sandbox", "info", `${fnName(args[1])} returned ${out.length > 24 ? `${out.slice(0, 8)}…${out.slice(-4)}` : out}`);
      }
      break;
    }
    case "tool.started": {
      const k = toolKey(ev.tool);
      if (!k) break;
      s.running = { ...s.running, [ev.id]: k };
      s.tools = { ...s.tools, [k]: { ...s.tools[k], state: "running", since: ev.t, budget: ev.budget_s } };
      const agentBusy = s.agents.auditor.state === "active" || s.agents.remediator.state === "active";
      const text: Record<string, string> = {
        "forge-build": "Compiling",
        "forge-test": ev.scope ? `Running ${String(ev.scope).replace("test/", "").replace("/*", " tests")}` : "Running the full test suite",
        slither: "Slither is analysing the source",
        mythril: `Mythril is exploring transaction sequences${ev.target ? ` in ${ev.target}` : ""}`,
        echidna: `Echidna is fuzzing ${ev.target ?? "the properties"}`,
        medusa: `Medusa is fuzzing ${ev.target ?? "the properties"}`,
      };
      // Builds triggered by an agent writing a file are noise next to what the agent is doing.
      if (!(ev.tool === "forge-build" && agentBusy) && !(ev.tool === "forge-test" && s.narration?.actor === "harness" && /regression test/.test(s.narration.text)))
        say(k, text[ev.tool] ?? ev.tool, { budget: ev.budget_s });
      break;
    }
    case "tool.finished": {
      const k = toolKey(ev.tool);
      if (!k) break;
      const { [ev.id]: _done, ...rest } = s.running;
      s.running = rest;
      const still = Object.values(rest).includes(k);
      const { short, tone } = shortSummary(ev.tool, ev.summary ?? "");
      const failed = ev.available === false || (!ev.ok && ev.tool !== "forge-test");
      s.tools = {
        ...s.tools,
        [k]: {
          ...s.tools[k],
          state: ev.available === false ? "missing" : still ? "running" : failed ? "failed" : "done",
          short: ev.available === false ? "not installed" : short,
          tone: failed ? "bad" : tone,
          runs: s.tools[k].runs + 1,
        },
      };
      if (ev.tool === "forge-build" && ev.ok) break;
      if (ev.tool === "forge-test" && s.findings.some((f) => f.status === "verifying")) break;
      const name = ev.tool === "forge-test" ? "Tests" : ev.tool === "forge-build" ? "Build" : TOOL_META[k].name;
      feed(k, failed ? "bad" : tone, `${name}: ${(ev.summary ?? "").replace(/^(slither|mythril|echidna|medusa):\s*/i, "") || (ev.ok ? "done" : "failed")}`, `${Number(ev.duration_s ?? 0).toFixed(1)}s`);
      break;
    }
    case "tool_findings": {
      s.toolFindings = ev.items ?? [];
      break;
    }
    case "tests": {
      iter(ev.iteration ?? cur, (it) => ({ ...it, tests: { passed: ev.passed, total: ev.total } }));
      break;
    }
    case "agent.started": {
      const a = ev.agent as AgentKey;
      s.agents = { ...s.agents, [a]: { state: "active", turn: 0, maxTurns: ev.max_turns ?? 0, passes: s.agents[a].passes + 1 } };
      break;
    }
    case "agent.turn": {
      const a = ev.agent as AgentKey;
      s.agents = { ...s.agents, [a]: { ...s.agents[a], turn: ev.turn, maxTurns: ev.max_turns ?? s.agents[a].maxTurns } };
      break;
    }
    case "agent.thinking": {
      s.quote = { agent: ev.agent, text: ev.text, thinking: true };
      break;
    }
    case "agent.say": {
      s.quote = { agent: ev.agent, text: ev.text };
      feed(ev.agent, "say", ev.text);
      break;
    }
    case "agent.tool_call": {
      const a = ev.agent as AgentKey;
      const text = callNarration(ev.name, ev.args ?? {});
      s.agents = { ...s.agents, [a]: { ...s.agents[a], action: text ?? RUN_TOOL_LABEL[ev.name] ?? ev.name } };
      if (text) say(a, text);
      if (ev.name === "read_file" || ev.name === "list_workspace") feed(a, "info", text ?? ev.name);
      break;
    }
    case "agent.tool_result": {
      if (ev.is_error) {
        const first = String(ev.excerpt ?? "").split("\n")[0].slice(0, 160);
        feed(ev.agent, "bad", `${ev.name} was refused: ${first}`);
        say("harness", `Blocked ${ev.name}: ${first}`, { tone: "bad" });
      }
      break;
    }
    case "file.written": {
      const a: AgentKey = ev.kind === "source" ? "remediator" : "auditor";
      if (ev.kind === "source") {
        s.diff = { added: (s.diff?.added ?? 0) + ev.added, removed: (s.diff?.removed ?? 0) + ev.removed };
        feed(a, "info", `Rewrote ${ev.path}`, `+${ev.added} −${ev.removed}`);
      } else {
        feed(a, "info", `Wrote ${ev.path}`, `${ev.lines} lines`);
      }
      break;
    }
    case "finding.claimed": {
      s.findings = upsertFinding(s.findings, {
        id: ev.id, title: ev.title, severity: ev.severity, category: ev.category, status: "verifying", foundIn: cur, seq: ev.seq,
      });
      say("harness", `Harness is re-running the regression test for ${ev.id}`);
      break;
    }
    case "finding": {
      const f = ev.finding as Finding;
      const before = s.findings.find((x) => x.id === f.id)?.status;
      s.findings = upsertFinding(s.findings, {
        id: f.id, title: f.title, severity: f.severity, category: f.category, status: f.status,
        foundIn: f.found_in_iteration, resolvedIn: f.resolved_in_iteration, full: f, seq: ev.seq,
      });
      if (f.status === before) break;
      if (f.status === "confirmed") {
        fx("hit");
        say("harness", `${f.id} confirmed: its regression test fails on v${cur}`, { tone: "bad" });
        feed("harness", "bad", `${f.id} confirmed: ${f.title}`, f.severity);
      } else if (f.status === "resolved") {
        fx("heal");
        const burst = s.narration?.since === ev.t && /resolved/.test(s.narration.text) ? Number(/^(\d+)/.exec(s.narration.text)?.[1] ?? 1) + 1 : 1;
        say("harness", burst > 1 ? `${burst} findings resolved: their tests now pass on v${cur}` : `${f.id} resolved: the same test now passes on v${cur}`, { tone: "ok" });
        feed("harness", "ok", `${f.id} resolved on v${cur}: ${f.title}`);
      } else if (f.status === "unreproduced") {
        say("harness", `${f.id} not reproduced: the test passes on the audited version`, { tone: "warn" });
        feed("harness", "warn", `${f.id} not reproduced: ${f.title}`);
      } else if (f.status === "suspected") {
        feed("harness", "warn", `${f.id} recorded as suspected: ${f.title}`);
      } else if (f.status === "false_positive") {
        feed("harness", "info", `${f.id} dismissed as a false positive`);
      }
      break;
    }
    case "triage": {
      s.toolFindings = s.toolFindings.map((t) => (t.id === ev.tool_finding_id ? { ...t, triage: ev.verdict, linked_finding: ev.finding_id } : t));
      feed("auditor", "info", `Triaged ${TOOL_META[ev.tool as ToolKey]?.name ?? ev.tool} ${ev.title}: ${ev.verdict === "true_positive" ? `real, linked to ${ev.finding_id}` : "false positive"}`);
      break;
    }
    case "agent.finished": {
      const a = ev.agent as AgentKey;
      s.agents = { ...s.agents, [a]: { ...s.agents[a], state: ev.stop === "finished" ? "done" : "stopped", action: undefined } };
      if (s.quote?.agent === a) s.quote = null;
      if (ev.stop !== "finished") feed(a, "bad", `${AGENT_META[a].name} stopped early (${ev.stop})`, ev.refusal ?? ev.error ?? undefined);
      break;
    }
    case "agent.report": {
      s.reports = [...s.reports, { agent: ev.agent, iteration: ev.iteration, summary: ev.summary, coverage: ev.coverage, residual_risks: ev.residual_risks, changes: ev.changes, notes: ev.notes }];
      if (ev.summary) feed(ev.agent, "info", ev.agent === "auditor" ? `Audit submitted: ${ev.summary}` : `Fix submitted: ${ev.summary}`);
      break;
    }
    case "criteria": {
      const items: Criterion[] = ev.items ?? [];
      const n = ev.iteration ?? cur;
      iter(n, (it) => ({ ...it, criteria: items, accepted: ev.accepted, phases: { ...it.phases, criteria: { status: "done", at: ev.t, ended: ev.t } } }));
      s.criteria = items;
      s.phase = "criteria";
      const passed = items.filter((c) => c.passed).length;
      fx("score");
      say("harness", `Acceptance check on v${n}: ${passed} of ${items.length} criteria met`, { tone: ev.accepted ? "ok" : "warn" });
      feed("harness", ev.accepted ? "ok" : "warn", `Acceptance on v${n}: ${passed} of ${items.length} criteria met`);
      break;
    }
    case "run.finished": {
      s.status = "finished";
      s.accepted = !!ev.accepted;
      s.verdict = ev.verdict;
      s.endedAt = ev.t;
      s.phase = null;
      for (const f of (ev.findings ?? []) as Finding[])
        s.findings = upsertFinding(s.findings, {
          id: f.id, title: f.title, severity: f.severity, category: f.category, status: f.status,
          foundIn: f.found_in_iteration, resolvedIn: f.resolved_in_iteration, full: f, seq: s.findings.find((x) => x.id === f.id)?.seq ?? ev.seq,
        });
      say("harness", ev.accepted ? `All acceptance criteria met on v${ev.final_version ?? cur}` : "Acceptance criteria not met", { tone: ev.accepted ? "ok" : "bad" });
      feed("harness", ev.accepted ? "ok" : "bad", ev.accepted ? `Criteria met on v${ev.final_version ?? cur}` : "Criteria not met");
      break;
    }
    case "run.failed": {
      s.status = "failed";
      s.error = ev.error;
      s.endedAt = ev.t;
      say("harness", "The audit stopped with an error", { tone: "bad" });
      feed("harness", "bad", "Audit failed", ev.error);
      break;
    }
  }
  return s;
}

export function reduceAll(events: BzEvent[], from: RunState = initialRun()): RunState {
  let s = from;
  for (const ev of events) s = reduceRun(s, ev);
  return s;
}

/** Runs made by the CLI have a report but no event log. Rebuild a coarse timeline from the report. */
export function eventsFromReport(r: AuditReport, mode: RunMode): BzEvent[] {
  const out: BzEvent[] = [];
  let t = Date.parse(r.started_at) / 1000;
  const push = (type: string, data: Record<string, unknown> = {}) => out.push({ seq: out.length, t, type, ...data });
  push("run.started", {
    target: r.target, contracts: r.target.split(", "), use_ai: mode !== "tools",
    agent: (r.llm_usage?.model as string) ?? null, max_iterations: r.iterations.length, tools: r.tools_available,
  });
  for (const it of r.iterations) {
    push("iteration.started", { iteration: it.iteration, sha: it.contract_sha256 });
    for (const tr of it.tool_runs) {
      const id = `r${out.length}`;
      push("tool.started", { id, tool: tr.tool });
      t += tr.duration_s;
      push("tool.finished", { id, tool: tr.tool, ok: tr.ok, available: tr.available, duration_s: tr.duration_s, summary: tr.summary });
    }
    push("tests", { iteration: it.iteration, passed: it.test_outcomes.filter((o) => o.passed).length, total: it.test_outcomes.length });
    // The report does not time the phases; mark the ones this mode goes through as done.
    for (const phase of phasesFor(mode)) {
      if (phase === "criteria" || phase === "guard" || (phase === "remediate" && !it.remediation_summary)) continue;
      push("phase", { iteration: it.iteration, phase, status: "done" });
    }
    push("criteria", { iteration: it.iteration, accepted: it.criteria.every((c) => c.passed || !c.required), items: it.criteria });
  }
  if (r.guard && r.iterations.length) {
    const iteration = r.iterations[r.iterations.length - 1].iteration;
    push("phase", { iteration, phase: "guard", status: r.guard.status === "generated" ? "done" : "failed", detail: r.guard.measurement?.summary ?? r.guard.reason });
    push("guard.spec", { iteration, spec: r.guard, error: r.guard.status === "generated" ? null : r.guard.reason });
  }
  if (r.finished_at) t = Date.parse(r.finished_at) / 1000;
  push("run.finished", { accepted: r.accepted, verdict: r.verdict, findings: r.findings, final_version: r.iterations.length - 1 });
  return out;
}
