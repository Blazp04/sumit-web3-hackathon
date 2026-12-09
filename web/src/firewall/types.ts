/**
 * What the contract firewall sends: the `/api/firewall/*` responses and the events of a drill.
 * Every amount is wei as a decimal string (`*_wei`); read it with BigInt, never Number.
 */
import type { Alert, Severity } from "../lib/api";

export type Twin = "open" | "guarded";

export interface Layer {
  layer: number;
  name: string;
  where: string;
  fails: string;
}

/** Why a service decided what it did. `detector` is set when one of the monitor's detectors is behind it. */
export interface Reason {
  code: string;
  detail: string;
  detector: string | null;
  severity: Severity | null;
}

/** A custom error of the guard, decoded. Large numbers arrive as strings. */
export interface DecodedError {
  name: string;
  signature: string;
  args: Record<string, unknown>;
}

/** The guard's limits. Thresholds, the cap floor and the cap ceiling ("0" for none) are wei strings, the rest plain numbers. */
export type GuardConfig = Record<string, boolean | number | string>;

/* ------------------------------------------------------------------ services */
export interface Decision {
  id: string;
  t: number;
  guard: string;
  guard_name: string;
  account: string;
  selector: string;
  function: string | null;
  decision: "approve" | "decline";
  route: "hold" | null;
  reasons: Reason[];
  attestation: Record<string, string | number> | null;
  signatures: string | null;
  attested_calldata: string | null;
  simulation: {
    ok: boolean;
    revert: DecodedError | null;
    gas_used: number | null;
    outflow_wei: string | null;
    block: number | null;
    alerts: { detector: string; severity: Severity; risk_score: number; title: string; suspected_behavior: string }[];
  } | null;
  latency_ms: number;
}

export interface Verdict {
  id: string;
  t: number;
  guard: string;
  guard_name: string;
  hold_id: number;
  account: string;
  amount_wei: string;
  scope: string;
  forced: boolean;
  release_at: number;
  verdict: "approve" | "cancel" | "leave";
  reasons: Reason[];
  executed: boolean;
  proposed: unknown;
  tx: string | null;
  finalize_tx: string | null;
  request_tx?: string | null;
  request_block?: number | null;
  /** `holdDigest` of the hold as it was judged: a verdict names the hold by id and by this. */
  hold_digest?: string | null;
  simulation?: { ok: boolean; revert: DecodedError | null; error: string | null; at: number; note: string } | null;
}

export interface Hold {
  guard: string;
  guard_name: string;
  hold_id: number;
  account: string;
  account_name?: string | null;
  amount_wei: string;
  scope: string;
  status: "none" | "pending" | "released" | "cancelled";
  forced: boolean;
  approved: boolean;
  requested_at: number;
  release_at: number;
  releasable: boolean;
  seconds_left: number;
  /** What the verdict service ruled, once it has: only the word. The full verdict is in `verdicts`. */
  verdict?: Verdict["verdict"] | null;
  /** `holdDigest(id)`: what a verdict has to name besides the id, so it cannot land on another hold. */
  digest?: string;
  /** What the account's next hold would be: forced after a verdict cancelled one, however much later it asks. */
  next_hold?: { forced: boolean; delay: number } | null;
}

/** A hold paid out by a `finalizeHold` the verdict service sent after the delay. */
export interface Release {
  id: string;
  t: number;
  guard: string;
  guard_name: string;
  hold_id: number;
  account: string;
  amount_wei: string;
  scope: string;
  forced: boolean;
  release_at: number;
  executed: boolean;
  tx: string | null;
  outcome: string;
}

export interface GuardianAction {
  id: string;
  t: number;
  guard: string;
  guard_name: string;
  scope: string | null;
  action: "pause" | "watch" | "none";
  duration: number;
  until: number | null;
  reasons: Reason[];
  trigger: { alert_id: string; detector: string; severity: Severity; title: string; block: number | null; transactions: string[] } | null;
  executed: boolean;
  proposed: unknown;
  tx: string | null;
  outcome: string;
  watched: string[];
}

/* ------------------------------------------------------------------ HTTP API */
export interface ServiceState {
  available: boolean;
  enabled: boolean;
  error: string | null;
  mode?: "execute" | "propose";
  decisions?: { approve: number; decline: number };
  verdicts?: { approve: number; cancel: number; leave: number };
  pauses?: number;
  watched?: number;
  pause_seconds?: number;
  last_error?: string | null;
}

export type ServiceName = "screener" | "verdicts" | "guardian";
export type Services = Record<ServiceName, ServiceState>;

export interface Deployment {
  chain_id: number;
  rpc: string;
  sandbox: boolean;
  source: string;
  contracts: Record<string, string>;
  roles: Record<string, string>;
  guards: { name: string; kind: string; address: string }[];
  config_delay: number;
  attached_at: string;
}

export interface FirewallStatus {
  artifacts_built: boolean;
  anvil: boolean;
  attached: boolean;
  attaching: boolean;
  reason: string | null;
  manifest: string | null;
  manifest_env: string;
  deployment: Deployment | null;
  services: Services;
  layers: Layer[];
  drill: { available: boolean; running: string | null; reason: string | null };
}

export interface DrillSession {
  id: string;
  kind: "firewall-drill";
  title: string;
  status: "running" | "finished" | "failed";
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  chain_id: number;
  sandbox: boolean;
  contracts: { name: string; address: string; twin: Twin | null }[];
  ok: boolean | null;
  stopped: boolean;
  steps_total: number | null;
  steps_passed: number | null;
  has_events?: boolean;
}

export interface CapUsage {
  used_wei: string;
  cap_wei: string;
  /** A block number for the block cap, the chain time at which the window ends for the window cap, 0 for the transaction cap. */
  resets_at: number;
}

export interface ScopeState {
  name: string;
  paused: boolean;
  paused_until: number;
  pause_available_at: number;
  cooling_down: boolean;
}

export interface GuardState {
  address: string;
  name: string;
  kind: string;
  version: string;
  block: number;
  now: number;
  config: GuardConfig;
  config_delay: number;
  pending_config: { hash: string; eta: number } | null;
  roles: Record<string, string | string[] | number>;
  role_names: Record<string, string | null>;
  guarded_assets_wei: string;
  caps: { tx: CapUsage; block: CapUsage; window: CapUsage };
  scopes: ScopeState[];
  holds: { count: number; pending_total_wei: string; items: Hold[] };
}

export interface LiveState {
  attached: true;
  deployment: Deployment;
  block: number;
  /** Chain time of the latest block. Delays and pauses are measured against this, not the wall clock. */
  now: number;
  guards: GuardState[];
  services: Services;
}

export interface DecisionsState {
  enabled: boolean;
  available: boolean;
  counts: { approve: number; decline: number };
  decisions: Decision[];
}

export interface HoldsState {
  enabled: boolean;
  available: boolean;
  mode: "execute" | "propose" | null;
  pending: Hold[];
  verdicts: Verdict[];
}

export interface PausesState {
  enabled: boolean;
  available: boolean;
  mode: "execute" | "propose" | null;
  state: (Omit<ScopeState, "name"> & { guard: string; guard_name: string; scope: string; now: number })[];
  actions: GuardianAction[];
  watched: { address: string; guard: string; guard_name: string; signal: string; since_block: number | null; detector: string }[];
}

/* ------------------------------------------------------------------ drill events */
/** `firewall.started`: what the drill deployed and who plays which part. */
export interface DrillInfo {
  chain_id: number;
  rpc: string;
  sandbox: boolean;
  contracts: { name: string; address: string; kind: string; twin: Twin | null }[];
  actors: Record<string, string>;
  guards: { name: string; address: string; kind: string; scopes: string[] }[];
  config: GuardConfig;
  config_delay: number;
  signers: { attester: string[]; verdict_signer: string; guardian: string };
  monitor_thresholds: Record<string, number>;
  layers: Layer[];
  acts: { act: number; title: string; layer: number }[];
}

export interface BalanceChange {
  name: string;
  address: string;
  before_wei: string;
  after_wei: string;
  /** Signed. For the sender it leaves out the gas fee, so it is what the call itself moved. */
  delta_wei: string;
}

/** `firewall.tx`: one transaction as the chain processed it. */
export interface DrillTx {
  step: string;
  label: string;
  actor: string;
  from: string;
  to: string | null;
  target: string;
  twin: Twin | null;
  /** true on the guarded twin, false on the open one, null when the call touches neither. */
  protected: boolean | null;
  call: string;
  value_wei: string;
  status: "mined" | "reverted";
  error: DecodedError | null;
  error_text: string | null;
  gas_used: number;
  fee_wei: string;
  tx_hash: string;
  block: number;
  created: string | null;
  legitimate: boolean;
  balances: BalanceChange[];
}

export interface ServiceSwitches {
  screener: boolean;
  verdicts: boolean;
  guardian: boolean;
}

/** One side of an exploit in the summary: what the attack took from the twin it ran against. */
export interface ExploitSide {
  step: string;
  /** null when the drill was stopped before this side ran. */
  status: "mined" | "reverted" | null;
  taken_wei: string;
  lost_wei: string;
  error?: string | null;
  error_text?: string | null;
}

export interface DrillSummary {
  wording: string;
  exploits: {
    id: string;
    title: string;
    kind: string;
    layer: number;
    stopped_by: string | null;
    blocked: boolean;
    note: string;
    open: ExploitSide;
    guarded: ExploitSide;
  }[];
  legitimate: { passed: number; total: number; calls: { step: string; label: string; status: "mined" | "reverted" }[] };
  gas: { call: string; open_gas: number; guarded_gas: number; overhead_gas: number; overhead_pct: number; note: string }[];
  screener: {
    requests: number;
    approved: number;
    declined: number;
    latency_ms: { min: number; median: number; max: number } | null;
    decisions: { step: string; account: string; function: string | null; decision: "approve" | "decline"; route: string | null; codes: string[]; latency_ms: number }[];
  };
  holds: { step: string; hold_id: number; account: string; amount_wei: string; forced: boolean; outcome: string }[];
  /** Every field is null or false when the drill did not get to the pause. */
  pause: { scope: string | null; duration_s: number | null; until: number | null; expired: boolean; second_refused: boolean; refused_with: string | null } | null;
  liveness: { id: string; title: string; shown: boolean; steps: string[]; detail: string }[];
  limits: string[];
}

export type { Alert };
