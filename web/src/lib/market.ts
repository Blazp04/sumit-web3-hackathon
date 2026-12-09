/**
 * The community-funded audit marketplace: response shapes of `/api/market/*` and `/api/auth/*`,
 * and the helpers every marketplace view shares (amounts, chain time, status wording).
 *
 * Two rules live here because they must hold everywhere:
 *  - amounts are decimal strings in the token's smallest unit, and times are unix seconds on the
 *    chain's clock (compare against `block_time` from the same response, never `Date.now()`);
 *  - a mock proof artifact is a demonstration and is never worded or coloured as a verified proof.
 */
import { formatUnits, parseUnits, type Abi } from "viem";
import { ApiError, type Severity } from "./api";

/* ------------------------------------------------------------------ configuration and sign-in */
export interface TokenInfo {
  address: string;
  symbol: string;
  decimals: number;
  native: boolean;
}

export interface Fixture {
  id: string;
  title: string;
  description: string;
  setup_contract: string;
  target_contract: string;
  invariants: InvariantChoice[];
}

export interface ChainConfig {
  chain_id: number;
  local: boolean;
  rpc_url: string | null;
  escrow: string;
  escrow_kind: string;
  escrows?: Record<string, string | null>;
  tokens: TokenInfo[];
  native: TokenInfo;
  abi: Abi;
  block_time: number;
  operator?: string;
  arbiter?: string;
  can_sign?: boolean;
  program_vkey_matches?: boolean;
  demo_target?: string | null;
  dev_accounts?: Record<string, string> | null;
}

export interface MarketConfig {
  chain: ChainConfig | null;
  tier_names: string[];
  default_tier_bps: number[];
  fixtures: Fixture[];
  prover?: { available: boolean; groth16_feasible?: boolean; blockers?: string[] };
  proof_mode?: string;
  llm?: { configured?: boolean; provider?: string; model?: string; local?: boolean; error?: string };
}

export interface AuthMe {
  authenticated: boolean;
  address: string | null;
  chain_id?: number | null;
  roles: string[];
}

/* ------------------------------------------------------------------ requests */
export interface Terms {
  repoCommit: string;
  target: string;
  targetChainId: number;
  token: string;
  goal: string | number;
  minDonation: string | number;
  fundingDeadline: number;
  lockDeadline: number;
  startWindow: number;
  ackWindow: number;
  disclosureDelay: number;
  challengeWindow: number;
  baseFeeBps: number;
  tierBps: number[];
  /** 0 | 1 in proposed terms, the policy name once read back from the escrow. */
  leftover: number | string;
}

export interface Funding {
  collected: string;
  goal: string;
  bps: number;
  remaining: string;
}

export interface Commitments {
  delivered: boolean;
  report_commitment: string | null;
  findings_root: string | null;
  run_hash: string | null;
  findings_tree_size: number | null;
  report_revealed: boolean;
}

export interface PactInvariant {
  id: number;
  name: string | null;
  selector: string;
  tier: number;
  tier_name: string;
  doc?: string | null;
}

export interface PactPublic {
  status: string; // draft | signed | registered
  setup_contract: string;
  target_contract: string;
  setup_hash: string;
  invariants_hash: string;
  target_code_hash: string;
  signer: string | null;
  registered_tx: string | null;
  attacker_budget?: string;
  limits?: { tx_gas_limit?: number; max_transactions?: number };
  block_environment?: Record<string, unknown>;
  invariants: PactInvariant[];
}

export interface RequestCard {
  id: string;
  title: string;
  description: string;
  repo: string;
  commit: string | null;
  target: string | null;
  target_chain_id: number | null;
  target_contract: string | null;
  audit_type: string | null;
  chain_id: number;
  escrow: string;
  escrow_kind: string | null;
  demonstration: boolean;
  onchain_id: number | null;
  draft: boolean;
  requester: string | null;
  controller_verified: boolean;
  token: TokenInfo | null;
  terms: Terms | null;
  funding: Funding;
  phase: string;
  phase_label: string;
  chain_phase: string | null;
  commitments: Commitments;
  pact: PactPublic | null;
  disclosure: { require_fix_before_disclosure?: boolean; publish_technical_report?: boolean } | null;
  block_time: number | null;
  created_at: string | null;
  external: boolean;
}

/** `GET /api/market/requests`: the card plus the addresses that sponsored it. */
export interface RequestListItem extends RequestCard {
  sponsors?: string[];
}

export interface Donation {
  from: string;
  amount: string;
  matched: string;
  at: number;
  tx: string;
}

export interface SponsorContribution {
  sponsor: string;
  amount: string;
  kind: string;
  at: number;
  tx: string;
}

export interface Matching {
  sponsor: string;
  pool: string;
  per_address_cap: string;
}

export interface Refund {
  to: string;
  amount: string;
  tx: string;
}

export interface TimelineStep {
  event: string;
  label: string;
  done: boolean;
  at: number | null;
  tx: string | null;
  // Only on the closing `deadlines` entry.
  funding_deadline?: number;
  ack_deadline?: number | null;
  disclosure_at?: number | null;
  lock_deadline?: number;
}

export interface Attestation {
  backend: string;
  uid: string;
  schema?: string;
  schema_uid?: string;
  attester?: string;
  recipient?: string;
  time?: number;
  onchain?: boolean;
  note?: string;
  tx?: string | null;
  fields?: Record<string, unknown>;
}

/** A finding as the escrow holds it. */
export interface OnchainFinding {
  onchain_id: number;
  key: string;
  status: string; // none | pending | rejected | finalized
  tier: number;
  paid: boolean;
  invariant_id: number;
  challenge_end: number;
  claimant: string;
  nominal: string;
  reward: string;
}

export interface ProofRef {
  artifact?: Record<string, unknown> | null;
  merkle_proof?: string[] | null;
  tx?: string | null;
  exploit_commitment?: string | null;
  finding_leaf?: string | null;
}

/** Fields that decide how a verification result may be worded. */
export interface VerificationFacts {
  track?: string | null;
  verification_status?: string | null;
  verification_label?: string | null;
  demonstration?: boolean;
  cryptographic?: boolean;
}

export interface DisclosedFinding extends VerificationFacts {
  id: string;
  title: string | null;
  category: string | null;
  affected: string[];
  tier: number | null;
  tier_name: string | null;
  invariant: string | null;
  fix_status: string | null;
  proof: ProofRef | null;
  attestations: Attestation[];
  onchain: OnchainFinding | null;
  disclosed_at: string | null;
  // Added by the registry.
  request?: string;
  commit?: string | null;
}

export interface SummaryFinding extends VerificationFacts {
  id: string;
  title: string;
  category: string;
  affected: string[];
  tier: number | null;
  tier_name: string | null;
  invariant: string | null;
  fix_status: string | null;
}

export interface ReportSummary {
  schema?: string;
  request?: string;
  onchain_id?: number;
  escrow?: string;
  chain_id?: number;
  repository?: string;
  commit?: string;
  target?: string;
  generated_at?: string;
  findings_total?: number;
  findings_by_tier?: Record<string, number>;
  findings_attested?: number;
  findings?: SummaryFinding[];
  limitations?: string[];
}

export interface Disclosed {
  findings: DisclosedFinding[];
  report: {
    revealed: boolean;
    summary: ReportSummary | null;
    summary_hash: string | null;
    technical_hash: string | null;
    salt: string | null;
    commitment: string | null;
    tx: string | null;
  };
}

export interface Settlement {
  phase: string;
  collected: string;
  base_fee: string;
  base_fee_paid: boolean;
  reward_budget: string;
  leftover: string;
  paid_out: string;
  pending_findings: number;
  findings: OnchainFinding[];
}

export interface Contribution {
  contributed: string;
  matched: string;
  refund: string;
  refund_claimed: boolean;
}

export interface Viewer {
  address: string | null;
  roles: string[];
  contribution: Contribution | null;
  is_draft_owner: boolean;
}

export interface MarketAction {
  id: string;
  label: string;
  by: string; // wallet | backend | link
}

export interface PendingCreate {
  metadata_uri: string;
  terms: Terms;
}

export interface RequestDetail extends RequestCard {
  donations: Donation[];
  sponsors: SponsorContribution[];
  matching: Matching | null;
  refunds?: Refund[];
  timeline: TimelineStep[];
  disclosed: Disclosed | null;
  settlement: Settlement | null;
  viewer: Viewer;
  actions: MarketAction[];
  pending_create?: PendingCreate;
}

export interface CreateRequestResponse {
  id: string;
  escrow: string;
  chain_id: number;
  metadata_uri: string;
  terms: Terms;
  token: TokenInfo;
}

/** Body of `POST /api/market/requests` (`NewRequest` in the backend). */
export interface NewRequestBody {
  title: string;
  description: string;
  repo: string;
  commit: string;
  target: string;
  audit_type: string;
  setup_contract: string;
  target_contract: string;
  token: string; // usdc | native
  goal: string;
  min_donation: string;
  funding_days: number;
  start_window_days: number;
  ack_window_days: number;
  disclosure_delay_days: number;
  challenge_window_days: number;
  base_fee_bps: number;
  tier_bps: number[];
  leftover: string; // refund_pro_rata | fix_bounty
  require_fix_before_disclosure: boolean;
  publish_technical_report: boolean;
}

/* ------------------------------------------------------------------ registry and public verification */
export interface RegistryView {
  target: string;
  requests: {
    id: string;
    title: string;
    onchain_id: number;
    commit: string | null;
    repo: string;
    escrow: string;
    demonstration: boolean;
    phase: string;
    phase_label: string;
  }[];
  findings: DisclosedFinding[];
}

export interface Check {
  name: string;
  passed: boolean;
  detail?: string;
}

/** `GET /api/market/findings/{rid}/{fid}/verify`. An attested finding answers with `track` and `note` only. */
export interface VerifyResult {
  verified: boolean;
  cryptographic?: boolean;
  demonstration?: boolean;
  mode?: string | null;
  status?: string;
  track?: string;
  note?: string;
  public?: Record<string, unknown>;
  checks?: Check[];
  merkle?: boolean | null;
  onchain_verifier?: { accepted: boolean; detail: string };
  attestations?: Attestation[];
}

/* ------------------------------------------------------------------ controller dashboard */
export interface TypedDataPayload {
  types: Record<string, { name: string; type: string }[]>;
  primaryType: string;
  domain: Record<string, unknown>;
  message: Record<string, unknown>;
}

export interface VerificationMethod {
  method: string;
  ok: boolean;
  detail: string;
  evidence?: Record<string, unknown>;
  at?: string;
}

export interface VerificationRecord {
  id: string;
  address: string;
  status: string; // pending | verified
  nonce: string;
  methods: VerificationMethod[];
  verified_at: string | null;
  onchain_tx: string | null;
  onchain_error?: string;
  config_file: string;
  config_content: unknown;
  message: string;
  typed_data: TypedDataPayload;
  policy: string;
  available_methods: string[];
}

export interface ControllerStatus {
  record: VerificationRecord | null;
  controller: string | null;
  verified: boolean;
}

export interface InvariantChoice {
  name: string;
  tier: number;
}

export interface PactView {
  pact: PactPublic | null;
  suggested_invariants?: InvariantChoice[] | null;
  defaults?: Record<string, unknown>;
  onchain_matches?: boolean | null;
  typed_data?: TypedDataPayload;
  register_args?: {
    id: number;
    setupHash: string;
    targetCodeHash: string;
    specs: { selector: string; tier: number }[];
  };
}

export interface Requirement {
  name: string;
  met: boolean;
  detail: string;
}

export interface PrivateFindingRow {
  id: string;
  title: string | null;
  audit_severity: string | null;
  category: string | null;
  affected: string[] | null;
  source: string;
  track: string | null;
  zk_status: string;
  fix_status: string;
  tier: number | null;
  tier_name: string | null;
  agent_status: string;
  stage: string | null;
  needs_review: number;
  demonstration: boolean;
  disclosure_approved: boolean;
  disclosed: boolean;
  in_tree: boolean;
  requirements: Requirement[];
  summary: string | null;
}

export interface Job {
  id: string;
  kind: string;
  key?: string;
  meta?: Record<string, unknown>;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  result?: unknown;
  attempt?: number;
  request_id?: string;
  status: string; // running | finished | failed | interrupted
}

export interface LlmConsent {
  source: boolean;
  exploit: boolean;
  by?: string;
  at?: string;
}

export interface PrivateFindings {
  request: string;
  phase: string;
  findings: PrivateFindingRow[];
  jobs: Job[];
  llm_consent: LlmConsent | null;
  audit: { status: string; job: string | null } | null;
}

export interface JobEvent {
  seq: number;
  t: number;
  type: string;
  [key: string]: unknown;
}

export interface StageRecord {
  name: string;
  status: string; // pending | running | done | skipped | failed
  detail: string;
  mode: string;
  provider: string | null;
  model: string | null;
  started_at: string | null;
  finished_at: string | null;
}

export interface FindingAnalysis {
  title?: string;
  description?: string;
  root_cause?: string;
  affected_contracts?: string[];
  affected_functions?: string[];
  evidence?: string[];
  recommended_invariant_id?: number | null;
  proof_eligible?: boolean;
  confidence?: number;
  reasoning_summary?: string;
}

export interface InvariantMapping {
  eligibility?: string;
  invariant_id?: number | null;
  justification?: string;
  suggested_invariant?: string | null;
}

export interface ZkOutcome {
  status?: string;
  label?: string;
  requested_mode?: string;
  mode?: string | null;
  cryptographic?: boolean;
  demonstration?: boolean;
  note?: string;
  error?: { code?: string; message?: string; kind?: string } | null;
  invariant_before?: string | null;
  invariant_after?: string | null;
  public?: Record<string, unknown>;
  checks?: Check[];
  duration_ms?: number;
}

export interface DiffEntry {
  file: string;
  lines: string[];
  added: number;
  removed: number;
}

export interface Remediation {
  status: string;
  summary?: string;
  root_cause?: string;
  affected_functions?: string[];
  notes?: string;
  files?: string[];
  diff?: DiffEntry[];
  build_ok?: boolean | null;
  existing_tests?: { passed: number; total: number; failing: string[] } | null;
  regression_test?: {
    path?: string;
    test_name?: string;
    description?: string;
    fails_on_original?: boolean | null;
    passes_on_fixed?: boolean | null;
  } | null;
  scenario_recheck?: {
    ran?: boolean;
    invariants_hold_after_setup?: boolean;
    execution_status?: string;
    invariant_before?: string;
    invariant_after?: string;
    error_code?: string;
    scenario_no_longer_violates?: boolean;
  } | null;
  new_target_code_hash?: string | null;
  problems?: string[];
  model?: string | null;
  provider?: string | null;
}

export interface LlmUsage {
  provider?: string;
  model?: string;
  scripted?: boolean;
  calls?: number;
  failed?: number;
  input_tokens?: number;
  output_tokens?: number;
  latency_ms?: number;
  estimated_cost_usd?: number | null;
  cost_complete?: boolean;
  models?: Record<string, number>;
}

export interface AgentState {
  run_id?: string;
  status?: string;
  stage?: string;
  stages?: StageRecord[];
  analysis?: FindingAnalysis | null;
  mapping?: InvariantMapping | null;
  track?: string | null;
  invariant?: { id: number; name: string | null; selector?: string; tier: number; tier_name?: string } | null;
  scenario?: { steps?: number; invariant_id?: number; source?: string; attempts?: number } | null;
  validation?: { ok: boolean; issues?: { level: string; code: string; message: string }[] } | null;
  zk_status?: string;
  zk?: ZkOutcome | null;
  remediation?: Remediation | null;
  report?: { verification?: ZkOutcome | null; fix_label?: string; summary?: string } | null;
  human_review?: string[];
  data_policy?: { provider_external?: boolean; source_context?: boolean; exploit_context?: boolean; witness?: boolean; notes?: string[] };
  llm?: LlmUsage | null;
  started_at?: string | null;
  finished_at?: string | null;
  error?: string | null;
}

export interface ScenarioPlan {
  invariant_id: number;
  steps: { contract?: string; function: string; args?: unknown[]; value_wei?: string }[];
  rationale?: string;
}

export interface FixReview {
  by: string;
  at: string;
  approved: boolean;
  note: string;
  tested?: boolean;
}

export interface PrivateFindingDetail {
  id: string;
  index: {
    track: string | null;
    zk_status: string;
    fix_status: string;
    tier: number | null;
    in_tree: boolean;
    disclosure_approved: boolean;
    disclosed: boolean;
    fix_review: FixReview | null;
    attested: false | null | { by: string; at: string; note: string };
    attestations?: Attestation[] | null;
    proof_ref?: ProofRef | null;
  };
  input: {
    id?: string;
    title?: string;
    severity?: string;
    category?: string;
    affected?: string[];
    description?: string;
    impact?: string;
    exploit_scenario?: string;
    recommendation?: string;
    evidence?: string[];
    source?: string;
  } | null;
  state: AgentState | null;
  scenario_plan: ScenarioPlan | null;
  regression_test: { path?: string; test_name?: string; content?: string; description?: string } | null;
  requirements: Requirement[];
}

export interface PrivateReport {
  commitment: string;
  findings_root: string;
  run_hash: string;
  summary_hash: string;
  technical_hash: string;
  committed_tx: string | null;
  revealed: boolean;
  summary: ReportSummary | null;
}

export interface DeploymentCheck {
  chain_id: number;
  address: string;
  tx?: string;
  reported_by?: string;
  at?: string;
  ok?: boolean;
  code_hash?: string | null;
  detail?: string;
}

/* ------------------------------------------------------------------ amounts */
type Amount = string | number | bigint | null | undefined;

export function toBig(x: Amount): bigint {
  try {
    return BigInt(x ?? 0);
  } catch {
    return 0n;
  }
}

/** "1,250.5" from an amount in the token's smallest unit. */
export function fmtUnits(x: Amount, decimals = 18, maxFraction = 4): string {
  const [int, frac = ""] = formatUnits(toBig(x), decimals).split(".");
  const grouped = int.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const shown = frac.slice(0, maxFraction).replace(/0+$/, "");
  return shown ? `${grouped}.${shown}` : grouped;
}

export function fmtToken(x: Amount, token: TokenInfo | null | undefined, maxFraction = 4): string {
  return `${fmtUnits(x, token?.decimals ?? 18, maxFraction)} ${token?.symbol ?? ""}`.trim();
}

/** What the user typed, in the token's smallest unit. Null when it is not a positive amount. */
export function parseAmount(text: string, decimals: number): bigint | null {
  const clean = text.trim().replace(/,/g, "");
  if (!/^(\d+\.?\d*|\.\d+)$/.test(clean)) return null;
  try {
    const v = parseUnits(clean, decimals);
    return v > 0n ? v : null;
  } catch {
    return null;
  }
}

/** Basis points as a percentage: 3000 -> "30%", 150 -> "1.5%". */
export function bpsPct(bps: number | string | null | undefined): string {
  const n = Number(bps ?? 0) / 100;
  return `${Number.isInteger(n) ? n : n.toFixed(2).replace(/0+$/, "")}%`;
}

const LEFTOVER = ["refund_pro_rata", "fix_bounty"];
export const leftoverLabel: Record<string, string> = {
  refund_pro_rata: "Refunded to donors pro rata",
  fix_bounty: "Kept as a bounty for the fix",
};

export function leftoverName(v: number | string | null | undefined): string {
  return typeof v === "number" ? (LEFTOVER[v] ?? String(v)) : (v ?? "");
}

/** `Terms` as the argument of `AuditEscrow.createRequest`: wide integers as bigint, the rest as numbers. */
export function termsArg(t: Terms) {
  return {
    repoCommit: t.repoCommit,
    target: t.target,
    targetChainId: toBig(t.targetChainId),
    token: t.token,
    goal: toBig(t.goal),
    minDonation: toBig(t.minDonation),
    fundingDeadline: toBig(t.fundingDeadline),
    lockDeadline: toBig(t.lockDeadline),
    startWindow: Number(t.startWindow),
    ackWindow: Number(t.ackWindow),
    disclosureDelay: Number(t.disclosureDelay),
    challengeWindow: Number(t.challengeWindow),
    baseFeeBps: Number(t.baseFeeBps),
    tierBps: t.tierBps.map(Number),
    leftover: typeof t.leftover === "number" ? t.leftover : Math.max(0, LEFTOVER.indexOf(t.leftover)),
  };
}

/* ------------------------------------------------------------------ addresses, hashes, time */
export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

export function isZeroAddress(a: string | null | undefined): boolean {
  return !a || /^0x0*$/i.test(a);
}

export function sameAddress(a: string | null | undefined, b: string | null | undefined): boolean {
  return !!a && !!b && a.toLowerCase() === b.toLowerCase();
}

export function isAddress(a: string): boolean {
  return /^0x[0-9a-fA-F]{40}$/.test(a.trim());
}

export function shortHash(h: string | null | undefined, head = 10, tail = 6): string {
  if (!h) return "";
  return h.length > head + tail + 1 ? `${h.slice(0, head)}…${h.slice(-tail)}` : h;
}

/** A unix-seconds timestamp as a date. Used for chain times, which can be far from the wall clock. */
export function chainDate(ts: number | null | undefined, withTime = true): string {
  if (!ts) return "";
  return new Date(ts * 1000).toLocaleString(undefined, {
    day: "numeric",
    month: "short",
    year: "numeric",
    ...(withTime ? { hour: "2-digit", minute: "2-digit" } : {}),
  });
}

function span(seconds: number): string {
  const s = Math.abs(seconds);
  if (s < 90) return `${Math.round(s)} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  if (s < 36 * 3600) return `${Math.round(s / 3600)} h`;
  return `${Math.round(s / 86400)} days`;
}

/** "in 6 days" or "3 h ago", measured on the chain's clock (`now` is `block_time`). */
export function timeLeft(target: number | null | undefined, now: number | null | undefined): string {
  if (!target || !now) return "";
  const d = target - now;
  return d >= 0 ? `in ${span(d)}` : `${span(d)} ago`;
}

export function isoDate(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return isNaN(d.getTime()) ? iso : d.toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}

export function seconds(n: number | null | undefined): string {
  return n ? span(Number(n)) : "none";
}

const EXPLORERS: Record<number, string> = { 84532: "https://sepolia.basescan.org" };

/** A block explorer link for a transaction, or null on a chain that has none (the local node). */
export function txUrl(chainId: number | null | undefined, hash: string | null | undefined): string | null {
  const base = chainId ? EXPLORERS[chainId] : undefined;
  return base && hash ? `${base}/tx/${hash}` : null;
}

export function chainName(id: number | null | undefined): string {
  if (id === 31337) return "Local chain (31337)";
  if (id === 84532) return "Base Sepolia (84532)";
  return id ? `Chain ${id}` : "";
}

/* ------------------------------------------------------------------ status wording */
export type Tone = "ok" | "warn" | "bad" | "live" | "idle";

/** Public and private phases. The public API sends its own label; the private phase is a bare value. */
export const phaseLabel: Record<string, string> = {
  FUNDING: "Collecting funds",
  FUNDED: "Funded, audit not started",
  AUDIT_IN_PROGRESS: "Audit in progress",
  REPORT_COMMITTED: "Report delivered",
  ACKNOWLEDGED: "Report acknowledged, under embargo",
  REMEDIATION: "Remediation",
  DISCLOSURE_READY: "Ready for disclosure",
  DISCLOSED: "Disclosed",
  SETTLED: "Settled",
  FAILED: "Failed, refunds available",
};

export function phaseTone(phase: string | null | undefined): Tone {
  if (phase === "AUDIT_IN_PROGRESS" || phase === "FUNDING") return "live";
  if (phase === "FAILED") return "bad";
  if (phase === "SETTLED" || phase === "DISCLOSED") return "ok";
  if (phase === "REMEDIATION" || phase === "DISCLOSURE_READY") return "warn";
  return "idle";
}

export const DEMO_LABEL = "Demonstration only — mock artifact, not a cryptographic proof";
export const ATTESTED_LABEL = "Attested by an operator (no ZK proof)";
export const GROTH16_LABEL = "Groth16 proof verified";

/** ZK workflow statuses as the private dashboard words them. MOCK_VERIFIED is never "verified". */
export const zkStatusView: Record<string, { label: string; tone: Tone }> = {
  NOT_STARTED: { label: "Not verified through the ZK workflow", tone: "idle" },
  SCENARIO_PREPARED: { label: "Scenario prepared", tone: "idle" },
  EXECUTION_PASSED: { label: "Scenario executed, no proof yet", tone: "idle" },
  EXECUTION_REJECTED: { label: "Execution rejected", tone: "bad" },
  PROVING: { label: "Proving", tone: "live" },
  PROOF_GENERATED: { label: "Proof generated, not yet verified", tone: "idle" },
  PROOF_VERIFIED: { label: "Proof verified", tone: "ok" },
  PROOF_FAILED: { label: "Proof failed", tone: "bad" },
  MOCK_VERIFIED: { label: "Demonstration (mock)", tone: "warn" },
  REQUIRES_HUMAN_REVIEW: { label: "Needs human review", tone: "warn" },
};

/**
 * How a published verification result may be shown. Only `cryptographic: true` reads as a
 * verified proof; a demonstration always carries the demonstration label, whatever else is set.
 */
export function verificationView(f: VerificationFacts): { label: string; tone: Tone; demonstration: boolean } {
  if (f.demonstration || f.verification_status === "MOCK_VERIFIED") return { label: DEMO_LABEL, tone: "warn", demonstration: true };
  if (f.cryptographic === true) return { label: GROTH16_LABEL, tone: "ok", demonstration: false };
  if (f.track === "attested") return { label: ATTESTED_LABEL, tone: "idle", demonstration: false };
  // A proof status without the `cryptographic` flag (the report summary has none): the server's own words, in a neutral colour.
  if (f.verification_status === "PROOF_VERIFIED") return { label: f.verification_label || "Reported as proof-verified", tone: "idle", demonstration: false };
  const known = f.verification_status ? zkStatusView[f.verification_status] : undefined;
  return { label: known?.label ?? f.verification_label ?? "Not verified through the ZK workflow", tone: known?.tone === "bad" ? "bad" : "idle", demonstration: false };
}

export const fixStatusView: Record<string, { label: string; tone: Tone }> = {
  none: { label: "No fix proposed", tone: "idle" },
  proposed: { label: "Fix proposed, not tested", tone: "warn" },
  locally_tested: { label: "Fix tested locally", tone: "warn" },
  controller_approved: { label: "Fix approved by the controller", tone: "live" },
  deployed: { label: "Fix reported as deployed", tone: "live" },
  verified_across_deployments: { label: "Fix verified across registered deployments", tone: "ok" },
  rejected: { label: "Fix rejected", tone: "bad" },
};

const SEVERITIES = ["informational", "low", "medium", "high", "critical"];

/** A tier or audit-severity name as one of the app's severities, or null when it is something else. */
export function asSeverity(name: string | null | undefined): Severity | null {
  return name && SEVERITIES.includes(name) ? (name as Severity) : null;
}

export const stageLabel: Record<string, string> = {
  repository_understanding: "Repository understanding",
  finding_analysis: "Finding analysis",
  invariant_mapping: "Invariant mapping",
  scenario_preparation: "Scenario preparation",
  scenario_validation: "Scenario validation",
  zk_execution: "ZK execution",
  zk_proving: "ZK proving",
  proof_verification: "Proof verification",
  remediation: "Remediation",
  report: "Report",
};

export const methodLabel: Record<string, string> = {
  repo_file: "Repository file",
  signed_message: "Signed message",
  eip712: "Typed data signature (EIP-712)",
  eip1271: "Contract wallet signature (EIP-1271)",
  sourcify: "Sourcify verification",
  operator_attested: "Operator attestation",
};

export const requirementLabel: Record<string, string> = {
  report_acknowledged: "Report acknowledged",
  embargo_elapsed: "Disclosure date reached",
  verified: "Verified through the ZK workflow",
  in_committed_tree: "In the committed findings tree",
  attested: "Attested by an operator",
  fix_deployed: "Fix deployed, or waived",
  controller_approved: "Disclosure approved by the controller",
};

/* ------------------------------------------------------------------ errors */
function findCause(e: unknown, test: (x: Record<string, unknown>) => boolean): Record<string, unknown> | null {
  let cur: unknown = e;
  for (let i = 0; i < 12 && cur && typeof cur === "object"; i++) {
    if (test(cur as Record<string, unknown>)) return cur as Record<string, unknown>;
    cur = (cur as { cause?: unknown }).cause;
  }
  return null;
}

/** Standard ERC-20 errors (ERC-6093) by selector. */
const TOKEN_ERRORS: Record<string, string> = {
  "0xfb8f41b2": "the escrow is not allowed to take that amount (allowance too low)",
  "0xe450d38c": "the wallet does not hold that amount",
};

/** One plain sentence for a failed API call, wallet request or contract call. */
export function errorText(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (findCause(e, (x) => x.name === "UserRejectedRequestError" || x.code === 4001)) return "The wallet rejected the request.";
  const revert = findCause(e, (x) => x.name === "ContractFunctionRevertedError");
  if (revert) {
    const name = (revert.data as { errorName?: string } | undefined)?.errorName ?? (revert.reason as string | undefined);
    if (name) return `The contract rejected the call: ${name.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase()} (${name}).`;
    // The token's own errors are not in the escrow ABI, so they arrive as a bare selector.
    const token = TOKEN_ERRORS[String(revert.signature ?? "")];
    if (token) return `The token rejected the transfer: ${token}.`;
  }
  const any = e as { shortMessage?: string; message?: string } | null;
  return any?.shortMessage || any?.message || String(e);
}
