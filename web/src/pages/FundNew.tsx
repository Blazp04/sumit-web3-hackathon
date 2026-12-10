import { Send } from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Button, ErrorNote, Segmented } from "../components/ui";
import { api } from "../lib/api";
import { titleCase } from "../lib/format";
import { ZERO_ADDRESS, isAddress, leftoverLabel, type ChainConfig, type CreateRequestResponse, type MarketConfig, type NewRequestBody } from "../lib/market";
import { useAuth, useMarket, useWallet } from "../lib/wallet";
import { OPEN_STEPS, openOnChain } from "../market/open";
import { BackLink, ChainGate, Checkbox, ConnectPrompt, Input, Labeled, Select } from "../market/parts";
import { StepList, useSteps, type StepDef } from "../market/steps";

const OTHER = "other";
const DEMO_FIXTURE = "fixture:demo-vault";
const SUBMIT_STEPS = [{ id: "save", label: "Save the request" }, ...OPEN_STEPS];

export default function FundNew() {
  const market = useMarket();
  return (
    <div className="mx-auto max-w-[860px]">
      <BackLink to="/fund">Fund</BackLink>
      <div className="label-micro mb-1.5">New request</div>
      <h1 className="text-[24px] leading-8 font-medium tracking-[-0.02em]">Ask the community to fund an audit</h1>
      <p className="mt-1 mb-8 text-[13.5px] text-muted">
        The terms you set here are written to the escrow when the request is opened and cannot be changed afterwards. Donations are held by the escrow, not by BreachZero.
      </p>
      <ChainGate>{market.config && market.chain && <RequestForm config={market.config} chain={market.chain} />}</ChainGate>
    </div>
  );
}

function num(text: string): number {
  return Number(text.trim().replace(/,/g, ""));
}

function RequestForm({ config, chain }: { config: MarketConfig; chain: ChainConfig }) {
  const nav = useNavigate();
  const auth = useAuth();
  const wallet = useWallet();
  const steps = useSteps();

  const fixtures = config.fixtures ?? [];
  const tierNames = config.tier_names?.length === 5 ? config.tier_names : ["informational", "low", "medium", "high", "critical"];
  const usdc = chain.tokens?.[0] ?? null;

  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [repoChoice, setRepoChoice] = useState<string>(fixtures[0]?.id ?? OTHER);
  const [otherRepo, setOtherRepo] = useState("");
  const [commit, setCommit] = useState("");
  const [target, setTarget] = useState("");
  const [setupContract, setSetupContract] = useState("");
  const [targetContract, setTargetContract] = useState("");
  const [auditType, setAuditType] = useState("zk-invariant");
  const [token, setToken] = useState<"usdc" | "native">(usdc ? "usdc" : "native");
  const [goal, setGoal] = useState("1000");
  const [minDonation, setMinDonation] = useState("1");
  const [fundingDays, setFundingDays] = useState("7");
  const [baseFeePct, setBaseFeePct] = useState("30");
  const [tierPct, setTierPct] = useState<string[]>(() => (config.default_tier_bps?.length === 5 ? config.default_tier_bps : [0, 100, 500, 1500, 4000]).map((b) => String(b / 100)));
  const [leftover, setLeftover] = useState<"refund_pro_rata" | "fix_bounty">("refund_pro_rata");
  const [ackDays, setAckDays] = useState("7");
  const [delayDays, setDelayDays] = useState("30");
  const [challengeDays, setChallengeDays] = useState("3");
  const [startDays, setStartDays] = useState("14");
  const [requireFix, setRequireFix] = useState(true);
  const [publishTechnical, setPublishTechnical] = useState(false);
  const [draft, setDraft] = useState<CreateRequestResponse | null>(null);

  const fixture = fixtures.find((f) => f.id === repoChoice) ?? null;
  // The fixtures are the demo's: when Demo mode flips they come and go with the configuration.
  useEffect(() => {
    if (repoChoice !== OTHER && !fixture) setRepoChoice(fixtures[0]?.id ?? OTHER);
  }, [repoChoice, fixture, fixtures]);
  const demoTarget = chain.demo_target ?? "";

  // The demonstration fixture has a deployed target on the local chain: offer it.
  useEffect(() => {
    if (repoChoice === DEMO_FIXTURE && demoTarget) setTarget(demoTarget);
    else setTarget((t) => (t === demoTarget ? "" : t));
  }, [repoChoice, demoTarget]);

  const symbol = token === "usdc" ? (usdc?.symbol ?? "token") : (chain.native?.symbol ?? "ETH");
  const locked = !!draft || steps.busy;

  const problems = useMemo(() => {
    const out: string[] = [];
    if (title.trim().length < 3) out.push("Give the request a title of at least 3 characters.");
    if (repoChoice === OTHER && otherRepo.trim().length < 3) out.push("Name the repository URL or path.");
    if (target.trim() && !isAddress(target)) out.push("The target contract is not an address.");
    const g = num(goal);
    const m = num(minDonation);
    if (!(g > 0)) out.push("The funding goal must be a positive amount.");
    else if (!(m > 0 && m <= g)) out.push("The minimum donation must be above 0 and not above the goal.");
    const fee = Number(baseFeePct);
    if (!(fee >= 0 && fee <= 100)) out.push("The base fee must be between 0 and 100%.");
    const tiers = tierPct.map(Number);
    if (tiers.some((t) => !(t >= 0 && t <= 100))) out.push("Each tier reward must be between 0 and 100% of the goal.");
    else if (tiers.some((t, i) => i > 0 && t < tiers[i - 1])) out.push("Tier rewards must not decrease from informational to critical.");
    const days: [string, string, number][] = [["Funding period", fundingDays, 0], ["Acknowledgement window", ackDays, 0], ["Challenge window", challengeDays, 0]];
    for (const [name, v] of days) if (!(Number(v) > 0)) out.push(`${name} must be more than 0 days.`);
    if (!(Number(delayDays) >= 0) || !(Number(startDays) >= 0)) out.push("Windows cannot be negative.");
    return out;
  }, [title, repoChoice, otherRepo, target, goal, minDonation, baseFeePct, tierPct, fundingDays, ackDays, challengeDays, delayDays, startDays]);

  async function submit() {
    let saved = draft;
    // The two on-chain steps need the saved draft, so they are built when the first of them runs.
    let chainSteps: StepDef[] | null = null;
    const onChain = (): StepDef[] => {
      if (!saved) throw new Error("The request was not saved.");
      chainSteps ??= openOnChain({ wallet, chain, id: saved.id, escrow: saved.escrow, terms: saved.terms, metadataUri: saved.metadata_uri });
      return chainSteps;
    };
    const ok = await steps.run([
      {
        id: "save",
        label: SUBMIT_STEPS[0].label,
        run: async () => {
          if (saved) return `draft ${saved.id}`;
          const body: NewRequestBody = {
            title: title.trim(),
            description: description.trim(),
            repo: repoChoice === OTHER ? otherRepo.trim() : repoChoice,
            commit: commit.trim(),
            target: target.trim() || ZERO_ADDRESS,
            audit_type: auditType,
            setup_contract: repoChoice === OTHER ? setupContract.trim() : "",
            target_contract: repoChoice === OTHER ? targetContract.trim() : "",
            token,
            goal: goal.trim().replace(/,/g, ""),
            min_donation: minDonation.trim().replace(/,/g, ""),
            funding_days: Number(fundingDays),
            start_window_days: Number(startDays),
            ack_window_days: Number(ackDays),
            disclosure_delay_days: Number(delayDays),
            challenge_window_days: Number(challengeDays),
            base_fee_bps: Math.round(Number(baseFeePct) * 100),
            tier_bps: tierPct.map((p) => Math.round(Number(p) * 100)),
            leftover,
            require_fix_before_disclosure: requireFix,
            publish_technical_report: publishTechnical,
          };
          saved = await api.post<CreateRequestResponse>("/api/market/requests", body);
          setDraft(saved);
          return `draft ${saved.id}`;
        },
      },
      { id: "open", label: SUBMIT_STEPS[1].label, run: () => onChain()[0].run() },
      { id: "confirm", label: SUBMIT_STEPS[2].label, run: () => onChain()[1].run() },
    ]);
    if (ok && saved) nav(`/fund/${saved.id}`);
  }

  return (
    <div>
      <FormStep n={1} title="What to audit">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Labeled label="Title" className="sm:col-span-2">
            <Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Community vault audit" maxLength={120} disabled={locked} />
          </Labeled>
          <Labeled label="Description" className="sm:col-span-2" hint="Optional. Shown on the public request page.">
            <textarea
              value={description} onChange={(e) => setDescription(e.target.value)} maxLength={2000} rows={2} disabled={locked}
              className="w-full rounded-lg border border-line-strong bg-surface px-2.5 py-2 text-[13.5px] text-ink placeholder:text-faint disabled:bg-sunken disabled:text-muted"
            />
          </Labeled>
          <Labeled label="Repository" hint={fixture ? fixture.description : "A repository URL or a path the backend can read."}>
            <Select value={repoChoice} onChange={(e) => setRepoChoice(e.target.value)} disabled={locked}>
              {fixtures.map((f) => <option key={f.id} value={f.id}>{f.title} ({f.id})</option>)}
              <option value={OTHER}>Other repository URL or path</option>
            </Select>
          </Labeled>
          {repoChoice === OTHER ? (
            <Labeled label="Repository URL or path">
              <Input value={otherRepo} onChange={(e) => setOtherRepo(e.target.value)} placeholder="https://github.com/org/project" maxLength={300} disabled={locked} />
            </Labeled>
          ) : (
            <Labeled label="Contracts" hint="Named by the fixture.">
              <Input value={fixture ? `${fixture.target_contract} (setup: ${fixture.setup_contract})` : ""} readOnly disabled />
            </Labeled>
          )}
          <Labeled label="Commit" hint={fixture ? "Optional for a fixture." : "The commit the audit is pinned to."}>
            <Input value={commit} onChange={(e) => setCommit(e.target.value)} placeholder={fixture ? fixture.id.replace("fixture:", "") : "commit hash"} maxLength={64} className="font-mono" disabled={locked} />
          </Labeled>
          <Labeled label="Target contract address" hint="The deployed contract, if there is one. Leave empty when it is not deployed yet.">
            <Input value={target} onChange={(e) => setTarget(e.target.value)} placeholder="0x…" className="font-mono" disabled={locked} />
          </Labeled>
          {repoChoice === OTHER && (
            <>
              <Labeled label="Setup contract" hint="The contract that deploys the target and declares the invariants.">
                <Input value={setupContract} onChange={(e) => setSetupContract(e.target.value)} placeholder="VaultSetup" className="font-mono" disabled={locked} />
              </Labeled>
              <Labeled label="Target contract name">
                <Input value={targetContract} onChange={(e) => setTargetContract(e.target.value)} placeholder="Vault" className="font-mono" disabled={locked} />
              </Labeled>
            </>
          )}
          <Labeled label="Audit type">
            <Select value={auditType} onChange={(e) => setAuditType(e.target.value)} disabled={locked}>
              <option value="zk-invariant">ZK invariant audit (zk-invariant)</option>
            </Select>
          </Labeled>
        </div>
      </FormStep>

      <FormStep n={2} title="Funding">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div className="sm:col-span-3">
            <div className="label-micro mb-1.5">Funding token</div>
            <Segmented
              size="sm" value={token} onChange={(v) => !locked && setToken(v)}
              options={[
                ...(usdc ? [{ id: "usdc" as const, label: usdc.symbol }] : []),
                { id: "native" as const, label: `${chain.native?.symbol ?? "ETH"} (native)` },
              ]}
            />
          </div>
          <Labeled label={`Goal (${symbol})`}>
            <Input value={goal} onChange={(e) => setGoal(e.target.value)} inputMode="decimal" disabled={locked} />
          </Labeled>
          <Labeled label={`Minimum donation (${symbol})`}>
            <Input value={minDonation} onChange={(e) => setMinDonation(e.target.value)} inputMode="decimal" disabled={locked} />
          </Labeled>
          <Labeled label="Funding period (days)">
            <Input value={fundingDays} onChange={(e) => setFundingDays(e.target.value)} inputMode="decimal" disabled={locked} />
          </Labeled>
        </div>
      </FormStep>

      <FormStep n={3} title="Proposed rewards">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <Labeled label="Base fee (% of the funds collected)" hint="Paid for running the audit, whatever it finds.">
            <Input value={baseFeePct} onChange={(e) => setBaseFeePct(e.target.value)} inputMode="decimal" disabled={locked} />
          </Labeled>
        </div>
        <div className="label-micro mt-5 mb-1.5">Reward per finding, by tier (% of the goal)</div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
          {tierNames.map((name, i) => (
            <Labeled key={name} label={titleCase(name)}>
              <Input value={tierPct[i] ?? ""} onChange={(e) => setTierPct((prev) => prev.map((p, j) => (j === i ? e.target.value : p)))} inputMode="decimal" disabled={locked} />
            </Labeled>
          ))}
        </div>
        <div className="label-micro mt-5 mb-1.5">Money left after fees and rewards</div>
        <Segmented
          size="sm" value={leftover} onChange={(v) => !locked && setLeftover(v)}
          options={[
            { id: "refund_pro_rata", label: leftoverLabel.refund_pro_rata },
            { id: "fix_bounty", label: leftoverLabel.fix_bounty },
          ]}
        />
      </FormStep>

      <FormStep n={4} title="Disclosure">
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <Labeled label="Start window (days)" hint="Time to start the audit once funded.">
            <Input value={startDays} onChange={(e) => setStartDays(e.target.value)} inputMode="decimal" disabled={locked} />
          </Labeled>
          <Labeled label="Acknowledgement (days)" hint="Time the controller has to acknowledge the report.">
            <Input value={ackDays} onChange={(e) => setAckDays(e.target.value)} inputMode="decimal" disabled={locked} />
          </Labeled>
          <Labeled label="Disclosure delay (days)" hint="Embargo after acknowledgement.">
            <Input value={delayDays} onChange={(e) => setDelayDays(e.target.value)} inputMode="decimal" disabled={locked} />
          </Labeled>
          <Labeled label="Challenge window (days)" hint="Time to challenge a published finding.">
            <Input value={challengeDays} onChange={(e) => setChallengeDays(e.target.value)} inputMode="decimal" disabled={locked} />
          </Labeled>
        </div>
        <div className="mt-4 space-y-2">
          <Checkbox checked={requireFix} onChange={setRequireFix} disabled={locked}>Require a deployed fix before a finding is disclosed</Checkbox>
          <Checkbox checked={publishTechnical} onChange={setPublishTechnical} disabled={locked}>Publish the technical report at disclosure (the summary is always published)</Checkbox>
        </div>
      </FormStep>

      <div className="border-t border-line pt-6">
        {!auth.signedIn ? (
          <ConnectPrompt>Connect a wallet and sign in to open a request. The connected account becomes the requester.</ConnectPrompt>
        ) : (
          <>
            {(steps.busy || steps.error || draft) && <StepList steps={SUBMIT_STEPS} states={steps.states} className="mb-4" />}
            {steps.error && <div className="mb-4"><ErrorNote>{steps.error}</ErrorNote></div>}
            {draft && !steps.busy && (
              <p className="mb-4 text-[13px] text-muted">
                The request is saved as draft <span className="font-mono text-ink-2">{draft.id}</span> and its terms are fixed. Retry the on-chain steps here, or{" "}
                <Link to={`/fund/${draft.id}`} className="underline underline-offset-2 hover:text-ink">open the draft</Link> and finish later.
              </p>
            )}
            {!draft && problems.length > 0 && (
              <ul className="mb-4 space-y-0.5 text-[12.5px] text-warn">
                {problems.map((p) => <li key={p}>{p}</li>)}
              </ul>
            )}
            <div className="flex flex-wrap items-center gap-3">
              <Button variant="primary" onClick={submit} disabled={steps.busy || (!draft && problems.length > 0)} icon={<Send size={14} />} className="h-10 px-5">
                {steps.busy ? "Working" : draft ? "Retry opening on-chain" : "Open request"}
              </Button>
              {draft && !steps.busy && <Button onClick={() => { setDraft(null); steps.reset(); }}>Start over with a new draft</Button>}
              <span className="text-[12.5px] text-muted">Three steps: save, one wallet transaction to the escrow, confirmation.</span>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function FormStep({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <section className="mb-9">
      <div className="mb-3.5 flex items-center gap-2.5">
        <span className="font-mono text-[12px] text-faint">0{n}</span>
        <h2 className="text-[15px] font-medium">{title}</h2>
      </div>
      {children}
    </section>
  );
}
