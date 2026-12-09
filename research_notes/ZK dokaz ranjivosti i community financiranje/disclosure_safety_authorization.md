# Responsible disclosure, attack-safety of public ZK bug reports, and audit authorization for BreachZero

Research date: 2026-11-28. Items older than 2025 are marked [older]. Items seen only in secondary coverage are marked [secondary]. Nothing here is legal advice.

## 1. Disclosure norms and timelines: what do Project Zero, CERT/CC, ISO 29147, Immunefi, SEAL say, and do they allow announcing that a bug EXISTS before the fix?

### Takeaway
Mainstream CVD (coordinated vulnerability disclosure) is moving toward shorter, fixed deadlines because AI makes bugs faster to find and exploit. Project Zero announced "Full X" in Nov 2026: 90 days now, 60 from 2 Feb 2027, 30 from 3 Jan 2028, with no patch grace period. Project Zero does publicly announce existence (vendor, product, date) soon after reporting, but withholds anything that "would materially assist discovery." Web3 norms (Immunefi, SEAL) are stricter. Nothing may be published about an unfixed bug except protective guidance for users. For live contracts, SEAL forbids testing on mainnet.

### Cited Findings
**Google Project Zero (traditional software)**
- **Reporting Transparency trial (July 2025).** It started 29 July 2025 and covers issues reported since 1 June 2025. Within about a week of reporting, P0 publicly names the vendor or open-source project, the affected product, the report date and the 90-day deadline. "No technical details, proof-of-concept code, or information that we believe would materially assist discovery will be released until the deadline." The stated goal is to shrink the "upstream patch gap." — [Project Zero blog, Tim Willis, 2025-07](https://projectzero.google/2025/07/reporting-transparency.html); [Reporting Transparency page](https://projectzero.google/reporting-transparency.html)
- **Current policy is "Full X", where X is currently 90.** Details are published "regardless of when the vulnerability is fixed." Planned "Full 60" on 2 Feb 2027 and "Full 30" on 3 Jan 2028. Actively exploited (in-the-wild) bugs: 7 days. Exceptions are possible if disclosure "is likely to cause wild-scale user harm," but only 5 were granted in 12 years. The policy page still says vendor, product and report date go on the Reporting Transparency page "soon after they are reported." — [Project Zero vulnerability disclosure policy](https://projectzero.google/vulnerability-disclosure-policy.html)
- **What changed in Nov 2026 [secondary].** The 30-day "soak" grace period was removed immediately. Disclosure no longer depends on severity, because attackers find low-severity bugs as easily as high. P0 no longer verifies that the patch works before publishing. Rationale from P0's Natalie Silvanovich: "LLMs have increased the speed at which attackers can find and exploit vulnerabilities" and "A vulnerability reported today presents a much higher immediate risk to users than one reported last year." — [CSO Online, 2026-11-17](https://www.csoonline.com/article/4249915/google-and-anthropic-push-for-faster-patches-as-ai-collapses-bug-discovery-timelines.html)
- **Anthropic's parallel change [secondary].** Its Frontier Red Team's disclosure deadline drops to 30 days for high and critical issues and 45 days for others, for reports from 1 Jan 2027. It will add "actionable guidance with each report," plus a patch or mitigation where possible. — [CSO Online](https://www.csoonline.com/article/4249915/google-and-anthropic-push-for-faster-patches-as-ai-collapses-bug-discovery-timelines.html); [BleepingComputer](https://bleepingcomputer.com/news/security/google-project-zero-cuts-bug-disclosure-deadline-to-30-days-amid-ai-threats)
- **Conflicting coverage.** Dark Reading frames the change as "120 days to 30." It also claims every 2026 report against a volunteer-maintained project was fixed within 30 days except one. I could not verify the second claim (Dark Reading returned 403). Most coverage instead describes it as 90 days plus 30 days of grace, going to 30. — [Dark Reading](https://darkreading.com/vulnerabilities-threats/google-project-zero-bug-disclosure-deadlines); [search summary of SecurityWeek, ITPro](https://securityweek.com/google-project-zero-sets-course-for-30-day-disclosure-deadline)
- **[older] 90+30 policy (2021).** Before Nov 2026, vendors had 90 days to fix, then 30 more days for users to patch before details came out. — [Project Zero 2021 policy post](https://projectzero.google/2021/04/policy-and-disclosure-2021-edition.html)

**CERT/CC, ISO 29147, OpenSSL (precedents)**
- **CERT/CC [older origin, Oct 2000].** It generally targets publishing details 45 days after first contact with the vendor, adjustable by agreement or circumstance. If a vendor never responds, it alerts downstream vendors before the disclosure date. — [CERT/CC Disclosure Policy](https://certcc.github.io/certcc_disclosure_policy/); [CERT/CC policy (Confluence)](https://vuls.cert.org/confluence/x/A4DTAQ)
- **ISO/IEC 29147 (disclosure) and ISO/IEC 30111 (handling).** These are the reference standards vendors cite, e.g. Rapid7. — [Rapid7 disclosure policy](https://www.rapid7.com/security/disclosure/). I did not obtain the standard's text (paywalled); see Gaps.
- **OpenSSL pre-notification: a precedent for announcing existence without details.** About one week ahead, OpenSSL publicly announces the release date, time and severity of the fixed issues, and "No further information about embargoed issues will be given." For Critical, High and Moderate issues, vetted distros and partners get details and patches about two weeks ahead. Organisations that leak are removed. — [OpenSSL Security Policy](https://openssl-library.org/policies/general/security-policy/)

**Web3-specific norms**
- **Immunefi Responsible Publication categories:**
  - Category 1 (Transparent): payout, severity and project name may be published immediately. The report itself only after it is fixed and paid.
  - Category 2 (Notice Required): only payout and severity immediately. The project name only after a 21-day review period.
  - Category 3 (Approval Required): only severity immediately. No project name or payout without explicit consent.
  - Reports closed as unfixed "cannot be published under any category." "Whitehats may not publish information about a bug report while mediation is ongoing."
  - An unresponsive project gives no automatic right to publish.
  - [Immunefi Responsible Publication Policy](https://immunefi.com/responsible-publication/)
- **Program rules.** Many Immunefi programs make public disclosure grounds for losing the bounty, e.g. Rootstock. Breaking the rules can lead to suspension or a ban. — [Immunefi rules](https://immunefi.com/rules/); [Rootstock bug bounty](https://dev.rootstock.io/resources/contribute/bug-bounty.md)
- **SEAL Vulnerability Disclosure framework (current):**
  - Researchers keep details private until users are protected.
  - Organizations warn forks and integrators under embargo before any advisory.
  - "On-chain fixes are public, so a fix can reveal the bug before every deployment is protected."
  - "A fix or advisory from one party discloses the bug for all the others." With several affected parties: one coordinator and one disclosure date.
  - "Publish what users need first and add details later."
  - [SEAL VD overview](https://frameworks.securityalliance.org/vulnerability-disclosure/overview); [SEAL Exceptional Cases](https://frameworks.securityalliance.org/vulnerability-disclosure/exceptional-cases)
- **SEAL "Reporting a Vulnerability":**
  - "Mainnet or public testnet testing of contracts is not allowed. Reproduce on a local fork." Live systems may be tested "only when the policy authorizes it." The only exception is a rescue under an adopted SEAL Safe Harbor.
  - If the organization is unresponsive past the deadline, publish only protective information: which contracts to avoid, which approvals to revoke, whether to withdraw. "Hold back a ready-to-run exploit while unpatched deployments are known to exist."
  - Escalation: same channel, then other channels, then ask publicly for someone to check the inbox without sharing details, then a coordinator (bounty platform, CERT/CC, or SEAL 911 for funds at immediate risk), then final written notice.
  - Reference points: 90 days (Project Zero), 120 days (Zero Day Initiative); ZDI may publish "15 business days after first contact" if a vendor never responds.
  - [SEAL Reporting a Vulnerability](https://frameworks.securityalliance.org/vulnerability-disclosure/reporting-a-vulnerability)
- **SEAL Whitehat Safe Harbor (v0.0.3, work in progress):**
  - Applies only to active or imminent exploits. It "is not a substitute for bug bounties or pre-exploit responsible disclosure" and does not cover bug bounty reports.
  - Rescued funds go to official recovery addresses within 72 hours.
  - It is a public unilateral offer, adopted via on-chain registration. Adopters are listed at safeharbor.securityalliance.org.
  - [SEAL Safe Harbor overview](https://frameworks.securityalliance.org/safe-harbor/overview)
  - SEAL's initiatives page cites a 10% bounty capped at $1M. Adopters include Uniswap, ENS, Lido, Euler, Balancer and Polymarket. — [SEAL our work](https://securityalliance.org/our-work); [Uniswap adopts SEAL Safe Harbor](https://www.securityalliance.org/news/Uniswap-SEAL-Safe-Harbor); [ENS EP 6.19](https://docs.ens.domains/dao/proposals/6.19)
  - SEAL also runs a Legal Defence Fund for good-faith whitehats. — [Mondaq](https://webiis10.mondaq.com/australia/security/1485564/seal-launches-legal-defence-fund-for-whitehats)

### Inferences
- **The closest TradFi precedent is Project Zero Reporting Transparency**, plus OpenSSL pre-notification. Both are "existence + vendor/product + severity/date, no details." Both work for large codebases (Chrome, OpenSSL), where "a bug exists" barely narrows the search. For a single DeFi protocol of a few hundred to a few thousand lines, the same disclosure narrows the search space enormously (see Q2). P0's own rule, to withhold information that "would materially assist discovery," arguably forbids naming the contract or function category in Web3.
- **BreachZero's planned public report is stricter than Immunefi Category 1 and more revealing than Categories 2 and 3.** The plan is project name + severity counts + short per-bug descriptions + a proof, before the fix. Even the most permissive Web3 category (1) allows only name, severity and payout before the fix, never descriptions. Category 3 does not even allow the name.
- **For immutable contracts, "disclose by deadline regardless of fix" is unsafe.** A fixed deadline (P0 Full X style) makes sense when users can patch. In Web3 the only user-side mitigation is "withdraw / revoke approvals", which is the protective-only content SEAL allows.

### Gaps
- I did not obtain ISO/IEC 29147:2018 text (paywalled). I could not confirm its exact wording on advisories before remediation.
- I did not find P0's own Nov 2026 explainer post (only the policy page and secondary coverage). The exact announcement date (13 vs 16 Nov 2026) is inconsistent across outlets.
- SEAL's "Publishing Security Advisories" subpage URL returned 404. Its specific timeline guidance was not retrieved.

## 2. Information leakage: does revealing "critical bug in contract X / category Y / invariant Z" help attackers? How fast is rediscovery with AI? Patch-diffing? What leaks even with ZK?

### Takeaway
Yes, materially. 2025-2026 AI exploit agents succeed on 51-65% of contracts known to be vulnerable, at about $1-2 per run. Most of the cost of AI zero-day hunting is finding which contract is vulnerable ($1,738 per vulnerable contract found in Anthropic's scan). A public "critical bug exists in contract X" removes exactly that cost. Real incidents show exploitation within 3-5 days of an existence announcement or patch release. In 2026, attackers automated patch diffing. A ZK proof hides the exploit but still leaks the target, the fact that an exploit exists at a given state, timing, and whatever the public statement encodes.

### Cited Findings
**AI exploit capability (2025-2026)**
- **Anthropic SCONE-bench (1 Dec 2025):**
  - Benchmark: 405 contracts with real historical exploits (DefiHackLabs).
  - Across 10 models (Best@8), exploits for 207 (51.11%), worth $550.1M simulated.
  - Post-knowledge-cutoff contracts: Opus 4.5, Sonnet 4.5 and GPT-5 exploited 19 of 34 (55.8%), up to $4.6M. Opus 4.5 alone exploited 13 of 20 post-June-2025 contracts (65%).
  - Exploit revenue doubled about every 1.3 months. Tokens per successful exploit fell 70.2% across four Claude generations.
  - [Anthropic research: smart contracts](https://www.anthropic.com/research/smart-contracts)
- **Economics of blind hunting vs known-target exploitation (same source).**
  - Zero-day scan: 2,849 freshly deployed BSC contracts gave 2 novel vulns ($3,694 simulated).
  - GPT-5 cost: average $1.22 per agent run, $1,738 per vulnerable contract identified, $1,847 average revenue per exploit.
  - Independent rediscovery: for vulnerability #2, "a real attacker exploited the same flaw four days after the agent found it."
  - Disclosure handling: for vuln #1, developers did not respond; Anthropic coordinated with SEAL and an anonymous whitehat recovered the funds. For vuln #2, no contact was found.
  - [Anthropic research](https://www.anthropic.com/research/smart-contracts)
- **A1 (Gervais & Zhou, arXiv 2507.05558, v1 July 2025, v4 Jan 2026).** An agent turns any LLM into an end-to-end exploit generator. 63% success on the VERITE benchmark of real vulnerable contracts. Up to $8.59M per exploit. The authors argue attackers profit at $6,000 exploit values while defenders need $60,000. — [arXiv A1](https://arxiv.org/abs/2507.05558v4); [The Register](https://www.theregister.com/2025/07/10/ai_agents_automatically_steal_cryptocurrency/)
- **Broader 2026 context [secondary].** More than 100,000 CVEs were issued in 2026, over double the previous year. Anthropic's Glasswing public ledger lists 37,966 findings; only 217 of 7,349 public flaws were fixed. Best models produced complete fixes for about one third of flaws (XOR benchmark). — [CSO Online](https://www.csoonline.com/article/4249915/google-and-anthropic-push-for-faster-patches-as-ai-collapses-bug-discovery-timelines.html)

**Patch diffing**
- **GTIG "exploit_agent" (reported 16 Nov 2026) [secondary].** Google Threat Intelligence found a multi-agent framework on an exposed staging server. It diffs code before and after patches, identifies the fixed bug, drafts an exploit and runs it, with no step-by-step operator. No measured patch-to-exploit time was published. — [CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-gtig-exploit-agent-patch-diffing-20261118/); [CSO Online](https://www.csoonline.com/article/4249915/google-and-anthropic-push-for-faster-patches-as-ai-collapses-bug-discovery-timelines.html)
- **[older] Geth CVE-2021-39137.** Patched in v1.10.8, released 24 Aug 2021, announced as high severity without details. Exploited on mainnet at block 13107518 (27 Aug 2021), causing a minority chain split. Many nodes had not upgraded (about 73% of Geth nodes on old versions per one estimate). The attacker was reportedly funded via Tornado Cash. — [GitHub advisory GHSA-9856-9gg9-qcmq](https://github.com/ethereum/go-ethereum/security/advisories/GHSA-9856-9gg9-qcmq); [The Block](https://www.theblock.co/post/115822/bug-impacting-over-50-of-ethereum-clients-leads-to-fork)
- **SEAL notes that on-chain fixes are public**, so the fix itself can disclose the bug to unpatched deployments and forks. — [SEAL VD overview](https://frameworks.securityalliance.org/vulnerability-disclosure/overview)
- **Timelocked upgrades.** OWASP recommends announcing upgrade proposals and allowing review time. Vendor blogs argue a public timelock gives attackers a known window to analyze the new code before it activates. I found no documented incident proving this. — [OWASP SC10](https://scs.owasp.org/sctop10/SC10-ProxyAndUpgradeabilityVulnerabilities/); [Chainscore blog (vendor opinion)](https://www.chainscorelabs.com/blog/network-states-and-pop-up-cities/crisis-management-and-resilience/why-time-locked-upgrades-are-a-double-edged-sword)

**Announcing existence: Web3 case**
- **[older] Balancer, Aug 2023.** On 22 Aug 2023 Balancer publicly announced a critical vulnerability in V2 boosted pools and urged LPs to withdraw. It could not pause some pools. On 27 Aug the flaw was exploited for about $0.9-2.1M (figures vary). The whitehat report had arrived 11 Aug. Immunefi's review says the bug could have drained boosted pools, about 20% of Balancer's ~$1B TVL. — [The Block](https://www.theblock.co/post/247665/balancer-vulnerability-exploit); [Immunefi Balancer bugfix review](https://immunefi.com/blog/bug-fix-reviews/balancer-rounding-error/); [Decrypt](https://decrypt.co/154002/balancer-suffers-nearly-1m-exploit-team-urges-users-withdraw-funds)

**ZK proof-of-exploit leakage**
- **zkPoEX.** A RISC Zero zkVM proof that the prover knows a transaction producing an undesirable state change, without revealing it. The proposed workflow: proof, then the team verifies and funds escrow, then the auditor reveals. In one implementation the target ("Challenge") contract is public and included in the proof, while the exploit contract stays hidden. Public inputs include the chain ID and the target's code hash. Proving costs about 16 GB RAM and 4 minutes for a simple reentrancy (another implementation: 200 GB+). — [RISC Zero blog: zkPoEX](https://www.risczero.com/blog/zkpoex); [proof-of-exploit CLI](https://www.github.com/proof-of-exploit/cli); [zk-proof-of-evm-challenge](https://github.com/zemse/zk-proof-of-evm-challenge)
- **Academic follow-up.** "A Framework for Zero-Knowledge Proofs of Exploits in Solidity Smart Contracts" (ACM SAC '26). — [Crossref DOI 10.1145/3748522.3779811](https://api.crossref.org/works/10.1145%2F3748522.3779811)

### Inferences
- **A public existence claim turns the attacker's problem from search into confirmation.** SCONE-bench and A1 measure success on contracts known to be exploitable (51-65%). Anthropic's blind scan shows finding the vulnerable contract dominates cost ($1,738 per hit vs $1.22 per run). "Critical bug exists in contract X" gives attackers the expensive part for free. A category ("access control", "rounding") or invariant ("balance must not decrease") shrinks the search further. Both Balancer (5 days) and Anthropic's independent rediscovery (4 days) predate the 2026 models.
- **Even with a perfect zero-knowledge property, a ZK proof leaks:**
  - (a) Target identity: address or code hash are public inputs, and the project listing is public anyway.
  - (b) An existence oracle: a valid proof against state at block N means "an exploit exists now." This is the single most valuable bit for an attacker.
  - (c) The predicate or invariant in the public statement.
  - (d) Timing: on-chain verification and escrow release are timestamped, and a later upgrade transaction lets attackers line up "fix = this diff."
  - (e) Circuit or verifier-key specificity: if the circuit or guest program is specialized per finding, its code may reveal the function or bug class.
  - (f) Count leakage: one proof per bug reveals the number of bugs.
  - (g) Side channels such as proof-generation time or which state slots are committed.
  - ZK hides the how, not the that and the where. With 2026 agents, the that and the where are most of the work.
- **The fix is itself a disclosure.** Once maintainers push a fix (a public GitHub commit, a timelocked upgrade proposal, a new deployment), patch-diffing agents can reconstruct the bug. Forks and other deployments sharing the code remain vulnerable. So "publish after fix" must mean after the fix is executed on every deployment and known forks are warned.

### Gaps
- No peer-reviewed measurement of time-to-rediscovery given only an existence and severity announcement for smart contracts. Balancer and Geth are anecdotes.
- No primary GTIG report retrieved; exploit_agent details come from secondary coverage.
- No study found on side-channel leakage of zkVM proofs of exploit (e.g., cycle counts, public journal contents) beyond project docs.

## 3. Mitigation patterns and cryptographic tools: embargoes, commit-reveal, time-lock and threshold encryption, encrypted-to-maintainer reports, pre-launch vs live

### Takeaway
The practical toolset:
- An embargo with a protective-only public message.
- A commit-reveal hash on-chain at audit time, so priority and integrity are provable without content.
- Encryption to verified maintainer keys immediately (Hats Finance pattern).
- Time-lock (drand tlock) or threshold encryption for automatic later release.

Time-lock is irrevocable. It must only wrap material that is safe at the deadline even if unfixed, never a working exploit for an immutable contract. Pre-launch code can use fast public disclosure; live funds need strict embargo.

### Cited Findings
- **Hats Finance submission flow (design pattern; hosted frontend wound down 31 Dec 2025).**
  - The submitter encrypts the report with the project's PGP key and posts only the hash of the ciphertext on-chain.
  - A bot verifies the on-chain hash and forwards the ciphertext (on IPFS) to the vault committee. "Nobody (including the Hats team) can see the vulnerability report." Only committee members with the private key can decrypt.
  - The transaction fee acts as a spam filter. The committee validates and triggers payout.
  - [Uniswap governance: Hats proposal](https://gov.uniswap.org/t/bug-bounty-vault-proposal-by-hats-finance/21908); [Giveth forum](https://forum.giveth.io/t/create-bug-bounty-vault/853); [Inverse Finance](https://inverse.finance/blog/posts/en-US/inverse-commits-20-000-dola-to-hats-finance-bug-bounty-program); [hats-contracts](https://github.com/hats-finance/hats-contracts)
  - Hats announced on 1 Dec 2025 that its hosted UI and servers would go offline 31 Dec 2025, while the on-chain DAO contracts persist. — [KuCoin news flash](https://www.kucoin.com/news/flash/hats-finance-to-cease-centralized-custody-operations-by-end-of-2025); [ChainCatcher](https://www.chaincatcher.com/en/article/2225329)
- **drand timelock encryption (tlock).**
  - Identity-based encryption to a future drand round. Anyone can decrypt offline once that round's beacon is published, with no third party at decryption time.
  - Runs on the "quicknet" chain: 3-second rounds, unchained, G1 signatures. The older fastnet support is from 2023 [older].
  - Libraries: Go tlock (audited by Kudelski Security), tlock-js, and Rust dee.
  - Not quantum-resistant.
  - [drand docs: timelock encryption](https://docs.drand.love/docs/timelock-encryption/); [drand blog 2023](https://docs.drand.love/blog/2023/03/28/timelock-on-fastnet); [tlock-js](https://github.com/drand/tlock-js)
- **Embargo plus protective-only messaging (SEAL).** Tell users the team is aware, what to do now, and where updates appear. Exploit details only after fixes are live everywhere. — [SEAL Exceptional Cases](https://frameworks.securityalliance.org/vulnerability-disclosure/exceptional-cases); [SEAL Reporting](https://frameworks.securityalliance.org/vulnerability-disclosure/reporting-a-vulnerability)
- **Staged disclosure precedent.** P0 publishes details 30 days after a fix ships (pre-Nov-2026 practice cited by SEAL). Under the new Full X, the grace period is gone. — [SEAL Reporting](https://frameworks.securityalliance.org/vulnerability-disclosure/reporting-a-vulnerability); [P0 policy](https://projectzero.google/vulnerability-disclosure-policy.html)
- **Escrow-then-reveal is the canonical ZK bounty flow.** Proof, then the team verifies and funds escrow, then reveal. — [RISC Zero zkPoEX](https://www.risczero.com/blog/zkpoex)

### Inferences
- **Commit-reveal is safe and cheap.** At audit completion, post `H(report_ciphertext || salt)` plus the audited commit hash or code hash on-chain. It proves the report existed at time T and is unaltered without leaking content. But posting a commitment only when bugs exist is itself an existence oracle. The commitment must be posted for every audit, including clean ones, with constant-size ciphertext.
- **Time-lock vs threshold vs maintainer-key:**
  - tlock is ideal for guaranteed eventual publication: donors get assurance, and the platform cannot quietly bury findings. But it cannot be extended. If a live, immutable contract is still unfixed at T, a tlocked exploit becomes public automatically.
  - Use tlock only for the redacted public report (summary, severity, CWE-like class, fix status), or with a long deadline once the fix is confirmed.
  - The full technical report goes encrypted to the maintainer's key, plus a threshold committee (e.g., k-of-n of BreachZero, SEAL-style coordinator, maintainer) that can extend embargoes.
  - Trust assumption to state: drand security relies on a threshold of League of Entropy nodes not colluding to compute future beacons early. This is a property of threshold BLS; not verified in this session beyond the docs.
- **Decouple payment from disclosure.** If escrow release requires on-chain verification of a proof of bug, the payment event itself is the leak. Alternatives:
  - (i) Verify on-chain a proof of audit completion over the committed code (same shape whether 0 or 10 findings) and release payment on that.
  - (ii) Verify proofs of bug off-chain by the maintainer or a committee now, and publish the on-chain verification only after the fix or embargo.
  - (iii) Delay escrow release to the embargo deadline. Donors are told up front that payout settles at disclosure.
- **Pre-launch vs live.**
  - Undeployed code, or code with negligible TVL, has no funds at risk. Findings can be shared with maintainers immediately and published soon after the fixing commit.
  - Live contracts holding funds need: verified maintainer, full embargo, protective-only public messaging, and publication only after on-chain remediation on all chains and forks.
  - Immutable, unfixable contracts get only "withdraw / revoke" guidance, coordinated via SEAL 911.

### Gaps
- I did not verify current drand chain hashes or round parameters for 2026 production use; check docs.drand.love before implementation.
- No 2026 source found on threshold-encryption committees for vulnerability escrow specifically (e.g., Shutter-style keypers or Lit Protocol); design suggestions above are inference.

## 4. Authorization and consent: if anyone can list a project, how do we avoid becoming an attack tool? Verification options; EU/Croatian legal context

### Takeaway
The platform must separate who can list or fund from who receives results. Anyone may crowdfund an audit of a public repo. Detailed results, and any public signal tied to a live contract, should go only to a verified controller: GitHub repo admin plus an in-repo signed file, and for deployed code, a signature from the on-chain owner, admin, multisig or deployer. If no controller verifies, route through a coordinator (SEAL 911, the `@custom:security-contact`) and never publish details. Legally, static analysis of public source code and simulation on a local fork is the low-risk zone. Executing anything against live mainnet contracts is what Croatian and EU computer-crime law targets.

### Cited Findings
- **SEAL on testing and contacts:**
  - No mainnet or public-testnet testing; reproduce on a local fork. A `security.txt` or `SECURITY.md` alone does not grant permission to test live systems.
  - Confirm a security contact "in at least two independent places, such as the website and the repository." "Never use a contact someone gives you in a direct message." "Impersonating a project's security team is a known way to steal vulnerability details." Encrypt with a published OpenPGP key.
  - [SEAL Reporting a Vulnerability](https://frameworks.securityalliance.org/vulnerability-disclosure/reporting-a-vulnerability)
- **On-chain security contact standards:**
  - OpenZeppelin recommends the NatSpec tag `/// @custom:security-contact security@example.com`. Its Smart Contract Security Registry pulls contacts from verified contracts whose metadata is on Sourcify. — [OpenZeppelin SECURITY.md](https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/HEAD/SECURITY.md); [OpenZeppelin Security Registry, 2021-11 [older]](https://www.openzeppelin.com/news/smart-contract-security-registry)
  - ERC-5437 (status: stagnant) proposes an on-chain `setSecurityContact` and an event. — [ERC-5437](https://eips.ethereum.org/EIPS/eip-5437)
- **Precedent for unreachable maintainers.** Anthropic contacted developers via source-code contact info; with no answer, it coordinated with SEAL, and an anonymous whitehat rescued the funds. — [Anthropic research](https://www.anthropic.com/research/smart-contracts)
- **EU Cyber Resilience Act (Regulation (EU) 2024/2847):**
  - Article 14 reporting of actively exploited vulnerabilities and severe incidents applies to manufacturers from 11 Sept 2026, via ENISA's Single Reporting Platform: 24-hour early warning, 72-hour notification, 14-day final report.
  - Most other obligations (essential requirements, conformity) apply from 11 Dec 2027.
  - [ENISA CRA SRP factsheet](https://www.enisa.europa.eu/sites/default/files/2026-07/ENISA_CRA_SRP_Factsheet_v1.0_0.pdf); [Hogan Lovells](https://www.hoganlovells.com/en/publications/eu-cyber-resilience-act-preparing-for-vulnerability-and-incident-reporting); [Travers Smith](https://www.traverssmith.com/knowledge/knowledge-container/the-eu-cyber-resilience-acts-vulnerability-and-incident-reporting-requirements-are-now-live/)
  - Sources conflict on open-source stewards (Art. 24(3)). Patchstack and TechTarget say from 11 Sept 2026; a CSA note and Stacker say 11 Dec 2027. — [CSA note](https://labs.cloudsecurityalliance.org/research/csa-research-note-eu-cra-reporting-deadline-20260903-csa-sty/); [Patchstack](https://patchstack.com/cra-article14-for-open-source-maintainers/)
- **NIS2 Article 12:**
  - Each Member State designates one CSIRT as the CVD coordinator, a trusted intermediary that can keep the reporter anonymous on request.
  - ENISA runs the European Vulnerability Database (EUVD). It is operational; the launch date of 13 May 2025 comes from a CSA note.
  - [ENISA: responsible disclosure in Europe](https://enisa.europa.eu/news/another-step-forward-towards-responsible-vulnerability-disclosure-in-europe); [ENISA: EUVD](https://www.enisa.europa.eu/news/consult-the-european-vulnerability-database-to-enhance-your-digital-security); [Advisera NIS2 Art. 12](https://advisera.com/nis2/coordinated-vulnerability-disclosure-and-a-european-vulnerability-database/)
- **Croatia:**
  - NIS2 was transposed by the Zakon o kibernetičkoj sigurnosti (NN 14/24, in force 15 Feb 2024; consolidated through NN 53/26), with implementing Uredba NN 135/2024. — [Narodne novine](https://narodne-novine.nn.hr/clanci/sluzbeni/2024_02_14_254.html); [zakon.hr consolidated](https://www.zakon.hr/z/3718/zakon-o-kiberneti%C4%8Dkoj-sigurnosti); [PwC NIS2 Croatia](https://legal.pwc.de/content/services/NIS-2/nis-2-croatia.pdf)
  - Kazneni zakon (KZ/11), chapter on offences against computer systems: Art. 266 unauthorized access (prosecution in some cases on the injured party's request, per DORH), Art. 267 interference with a computer system, Art. 268 damage to data, Art. 271 computer fraud, Art. 272 misuse of devices. — [DORH notice](https://dorh.hr/hr/priopcenja/opcinsko-drzavno-odvjetnistvo-u-osijeku-odbacena-kaznena-prijava-protiv-cetiri-osobe); [Hrčak article](https://hrcak.srce.hr/file/209347); [Hrčak, Vuletić & Nedić 2014](https://hrcak.srce.hr/file/193902)

### Inferences
**Recommended verification ladder (combine, don't pick one):**
1. GitHub OAuth showing the user has admin or maintain permission on the canonical repo.
2. A challenge file committed to the default branch, e.g. `.well-known/breachzero.json` with a platform nonce. Ideally use a signed commit from a maintainer key. This proves write control, not just an account.
3. For deployed contracts, an EIP-191/EIP-712 signature (EIP-1271 for multisigs) from the address returned by `owner()`, the proxy admin or a governance timelock, or the deployer EOA. Plus a Sourcify or Etherscan full-match check that the deployed bytecode equals the audited commit.
4. Optional: a DNS TXT record on the project's domain, or an ENS text record. Cross-check against `@custom:security-contact` and `SECURITY.md`, following SEAL's two-independent-places rule.

**Consent model:**
- Anyone can list a project and pledge funds. The audit may run on public source.
- Results are released only to a verified controller.
- If nobody verifies within N days (e.g., 14), BreachZero acts as a coordinator: contact the published security contact, then SEAL 911 if funds are at risk. Donors get only a "completed / pending maintainer" status, with refunds or an escrow rollover option.

**Legal (not legal advice):**
- Running an AI auditor on public GitHub source, and simulating exploits on a local mainnet fork, does not touch anyone's system and is in line with SEAL norms.
- Sending exploit transactions to mainnet, or even "proof" transactions that move funds, risks KZ Art. 266, 267 and 271 exposure. Do it only under an explicit Safe Harbor rescue.
- Whether a DeFi smart contract is a "product with digital elements" under the CRA is unsettled. If BreachZero discovers actively exploited bugs, the CSIRT coordinator route (NIS2 Art. 12) is an available intermediary.

### Gaps
- I did not confirm which Croatian CSIRT is formally designated as the national CVD coordinator under NIS2 Art. 12 (likely CARNET's National CERT and/or ZSIS, but unverified).
- No authoritative source on whether the CRA applies to deployed smart contracts or to non-commercial community DeFi; needs counsel.
- Full statutory text and penalties of KZ Art. 266/271 not retrieved.

## 5. What goes in the public report vs the private report, so it is useful to donors but not to attackers?

### Takeaway
Before the fix, the public artifact should not depend on the findings: same shape and same timing whether the audit found 0 or 10 bugs. That gives donors proof of work, not proof of bug. Severity counts, per-bug descriptions and per-bug ZK proofs become public only after remediation on all deployments (or the embargo deadline for non-live code). The private report carries the exploit, the PoC, the affected functions and the fix. For live contracts that cannot be fixed, the only public content is protective guidance coordinated with SEAL.

### Cited Findings
- **Immunefi categories** set the Web3 precedent for what may be published before a fix: at most name, severity and payout (Category 1), less under Categories 2 and 3. Never descriptions while unfixed. — [Immunefi Responsible Publication](https://immunefi.com/responsible-publication/)
- **Project Zero Reporting Transparency** shares only vendor, product and dates pre-deadline, explicitly not anything that "would materially assist discovery." — [P0 blog](https://projectzero.google/2025/07/reporting-transparency.html)
- **SEAL:** publish what users need first; add exploit details only once fixes are live everywhere and forks are checked. Send the organization a draft before publishing. — [SEAL Reporting](https://frameworks.securityalliance.org/vulnerability-disclosure/reporting-a-vulnerability)
- **Immunefi bugfix reviews** are the established post-fix public format (root cause, fix, payout). — [Immunefi: How to write a bugfix review](https://immunefi.com/blog/bug-fix-reviews/how-to-write-a-bugfix-review/)

### Inferences

**Public report, by phase**

| Phase | Live contract with funds | Undeployed / pre-launch code |
|---|---|---|
| P0: audit done, unfixed | Audited commit hash. Audit-completion attestation or proof. Report-ciphertext commitment hash (posted for every audit). Status "findings delivered to verified maintainer / pending verification". Embargo end date. No severity counts, no categories, no per-bug proofs. | Same, optionally plus aggregate severity counts once maintainers acknowledge. Risk is low but still lets attackers target the launch. |
| P1: fix merged but not deployed or executed | Unchanged (the fix diff is already a leak; don't add to it). | Severity counts + short descriptions + per-bug ZK proofs bound to the old commit hash. |
| P2: fix live on all chains, forks warned | Severity counts, per-bug summaries (class, impact, fix commit), on-chain verification of the per-bug ZK proofs (bound to the pre-fix code hash), escrow release. | Full technical write-up. |
| P3: e.g. +30 days, or maintainer consent | Full technical write-up / bugfix review. | — |
| Unfixable live contract | Only "users should withdraw / revoke approvals" via SEAL. Never the class or invariant. | — |

**Private report to the verified maintainer (encrypted to their key):**
- Full findings and the exact function, line and invariant violated.
- A PoC test runnable on a fork.
- The ZK proof inputs (witness) if they want to verify themselves.
- A suggested patch, and deployment and fork map guidance.
- The disclosure timeline. Default 90 days to align with today's P0 X; shorter (30-45 days) for undeployed code, mirroring P0's 2027-28 and Anthropic's 2027 trajectory. For live funds, extendable by the threshold committee.

**Donor-facing proof that money bought real work, without leaking:**
- (a) An attestation that the pipeline ran over the committed code (commit hash, model, run log hash).
- (b) A commitment to the full report ciphertext, plus a tlock-encrypted redacted summary that auto-opens at the embargo date.
- (c) Maintainer acknowledgment signed by the verified controller key.
- (d) After remediation: the per-bug ZK proofs verified on-chain against the pre-fix code hash, so the proof shows "this was real" exactly when it can no longer hurt.

### Concrete recommendations for BreachZero
1. **Change the escrow trigger.** Release on audit-completion attestation plus maintainer acknowledgment, or delay release to P2. Do not verify per-bug exploit proofs on-chain while the target is live and unfixed: the verification transaction is an existence oracle.
2. **Constant-shape publication.** Every audit, clean or not, publishes the same artifacts (commit hash, report commitment, completion proof) on the same schedule. Never publish severity counts, bug classes or invariants for a live, unfixed target.
3. **Bind proofs to the pre-fix code hash or state root**, and publish them only after the fix is executed on every deployment. This keeps them meaningful for donors and harmless to users.
4. **Tiered authorization.** Results go only to a controller verified via GitHub admin + in-repo nonce file + an on-chain owner/admin/deployer signature (EIP-1271 for multisigs), cross-checked with Sourcify and `@custom:security-contact`. If unverified: coordinator path (security contact, then SEAL 911), with refund or rollover to donors.
5. **Split by risk.** Pre-launch or undeployed repos: fast lane (30-45 day embargo, counts after acknowledgment). Live contracts with TVL: strict lane (protective-only messaging, publication after on-chain fix, threshold-committee embargo extension). Immutable and unfixable: SEAL-coordinated withdraw advisory only.
6. **Encryption stack.** Full report encrypted to maintainer PGP/age keys (Hats pattern). Ciphertext hash on-chain at completion. Redacted summary tlock-encrypted (drand quicknet) to the embargo date. Never tlock a working exploit for live code.
7. **Never touch mainnet.** All exploit validation and ZK witness generation on a local fork at a pinned block, per SEAL and to stay clear of KZ Art. 266/267/271 (not legal advice). Publish a disclosure policy (SEAL template) and adopt or point projects to SEAL Safe Harbor.
8. **Expect the fix to leak.** Advise maintainers to deploy fixes on all chains before pushing the public commit where possible, to use emergency pause or guardian paths rather than long public timelocks for critical fixes, and to pre-warn forks under embargo (SEAL).

### Gaps
- No empirical study measuring attacker uplift from severity counts alone for a single named protocol. The recommendation to withhold counts for live targets is precautionary, based on the Balancer case and SCONE-bench/A1 economics.
- No existing platform found that runs crowdfunded AI audits with ZK proofs, so there is no direct operational precedent to cite.
