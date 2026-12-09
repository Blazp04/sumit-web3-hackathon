# On-chain crowdfunding of security audits and bug bounties: platforms, funding mechanisms, and lessons for BreachZero

Research date: 2026-11-28. Items marked **[older]** come from before 2026 and may be out of date. Fee and price figures move fast, so re-check them before the pitch.

## 1. Hats Finance: vault mechanics, governance, current status, lessons

### Takeaway
Hats Finance is the closest existing model to "crowdfunded bounty escrow". Each bounty lived in an on-chain vault that anyone could top up. Reports were PGP-encrypted, and only the report's hash went on-chain. A project committee proposed payouts, and an arbitrator could challenge them during a challenge period. Hats shut down its hosted frontend and servers on 31 Dec 2025, calling them "no longer sustainable". The contracts still run on-chain under the DAO. The lesson: the immutable contracts outlived the company, but the off-chain operations (triage, frontend, report routing) did not.

### Cited Findings
- **Anyone could deposit.** Vault liquidity could be added permissionlessly in the project's native or yield-bearing token (e.g. $RPL, $rETH). "Investors, DAO members, and community members" could all top up a bounty to make it more attractive to researchers. **[older, Sept 2023]** — [Rocket Pool DAO forum: Hats bug bounty vault proposal](https://dao.rocketpool.net/t/bug-bounty-vault-proposal-by-hats-finance/2186)
- **Depositors carried liquidity risk.** In return they were promised $HAT liquidity-mining rewards after the token generation event. The proposal called this "a cost negative opportunity" for the DAO. **[older]** — [Rocket Pool DAO forum](https://dao.rocketpool.net/t/bug-bounty-vault-proposal-by-hats-finance/2186); the Hats FAQ also says contributing liquidity "enables liquidity mining for contributors upon TGE" — [Hats FAQ](https://docs.hats.finance/welcome-to-hats-finance/faqs.md)
- **Submission privacy.** The report is encrypted with the project's PGP key, and only the hash of the encrypted report is posted on-chain. A routing bot checks the hash and forwards the ciphertext to the committee. The transaction fee works as a spam filter and "may be raised later". **[older]** — [Rocket Pool DAO forum](https://dao.rocketpool.net/t/bug-bounty-vault-proposal-by-hats-finance/2186)
- **Committee duties (as proposed for Rocket Pool).** The committee should be the project's multisig. It must reply to reporters within 12 hours, approve claims within 6 days at most, and keep a list of covered contracts by severity. **[older]** — [Rocket Pool DAO forum](https://dao.rocketpool.net/t/bug-bounty-vault-proposal-by-hats-finance/2186)
- **Claims flow (v2 contracts).**
  - Only the committee can call `submitClaim(beneficiary, bountyPercentage)`, and only during a "safety period".
  - Two timers apply: `challengePeriod` and `challengeTimeoutPeriod`. If nobody challenges, *anyone* can approve the claim at the committee's percentage.
  - The arbitrator can challenge a claim, then approve or dismiss it. The `arbitratorCanChangeBounty` flag decides whether the arbitrator may change the percentage.
  - The registry owner is "challenger of last resort".
  - The default arbitrator is an expert multisig appointed by Hats. Kleros and UMA integrations were described as "in progress".

  — [hats-contracts docs/claims.md](https://github.com/hats-finance/hats-contracts/blob/develop/docs/claims.md)
- **Payout split.** The bounty is split into native-token parts (`hacker`, `hackerVested`, `committee`) and HAT-swapped parts (`hackerHatVested`, `governanceHat`). Two caps apply: the committee's share "cannot exceed 20% of the native token part", and the HAT-swapped part "cannot exceed 20% of the total bounty". — [hats-contracts docs/payout.md](https://github.com/hats-finance/hats-contracts/blob/develop/docs/payout.md)
- **Fees and committee default.**
  - Hats said it "will retain 10% of the payout as fee from the security researcher". **[older, 2023]** — [Rocket Pool DAO forum](https://dao.rocketpool.net/t/bug-bounty-vault-proposal-by-hats-finance/2186)
  - A DAO proposal describes a default committee share of 5% per approved claim. This is a forum description, not contract code. — [Idle DAO proposal via Goverland](https://gl.app/dao/idlefinance.eth/proposals/bafkreihffgebuspa5zd663ewf73azn45nggj4afraq2lpv7rpsa6hiwdrm)
- **"Pay only for results".** Hats pays only the first valid, unique submission, which it says allows higher rewards. Pricing combines a management fee and a success fee, with no public percentages. If a researcher disagrees with the committee, they can go to a third-party arbitrator such as Kleros. — [Hats FAQ](https://docs.hats.finance/welcome-to-hats-finance/faqs.md); [Hats pricing structures](https://docs.hats.finance/for-projects/pricing-structures.md)
- **Later product line-up.**
  - Audit competitions (public, or private with whitelisted auditors) run first-come-first-served.
  - Solo auditors get "a base fee for auditing and triaging submissions, with extra rewards for valid bugs".
  - The on-chain submission system is described as a spam filter.

  — [Hats overview](https://docs.hats.finance/welcome-to-hats-finance/master.md)
- **Competition dispute ladder.** Payout disputes went to an Expert Committee first, then to the Kleros court if the committee could not agree. — [Intuition audit competition post (Medium)](https://medium.com/0xintuition/intuition-v1-contracts-audit-competition-267dc1b9ff3c)
- **Shutdown.**
  - Announced on X on 1 Dec 2025. The hosted UI and servers went offline on 31 Dec 2025, and withdrawals through the hosted UI were possible until 17 Dec 2025. After that, users must call the contracts directly.
  - Hats said running a centralized UI and servers is "no longer sustainable", and it has no plan for a new legal or operational framework.
  - The protocol stays on-chain, managed by the DAO. An IPFS frontend exists, but payments to hosting providers such as Pinata stopped, so its availability is not guaranteed.

  — [ChainCatcher](https://www.chaincatcher.com/en/article/2225329); [KuCoin news](https://www.kucoin.com/news/flash/hats-finance-to-cease-centralized-custody-operations-by-end-of-2025)

### Inferences
- Hats proves the "anyone can top up the bounty" pattern works technically. But its depositor incentive was a speculative token: depositors earned $HAT for putting their capital at risk of paying a bounty. Pure donors, as in BreachZero's case, do not expect yield, so the BreachZero design does not need that token hook.
- The pieces worth copying are: hash-on-chain plus encrypted off-chain report, a committee proposal, a time-boxed challenge window, an arbitrator, and caps on non-researcher cuts.
- The weak point was the off-chain service layer (routing bot, triage, hosting). A hackathon prototype should make clear which parts survive if the operator disappears (funds withdrawable or refundable directly from the contract) and which do not.
- Hats paid the *first* valid finding only. That rewards speed. For a single AI auditor run, a fixed audit window plus a dedup-by-root-cause rule fits better.

### Gaps
- I found no public post-mortem with figures (TVL history, total paid, HAT token performance) explaining the shutdown beyond "not sustainable".
- I did not confirm default values for `challengePeriod`, `maxBounty`, or the withdrawal safety and withdraw periods. The docs list parameters but give no defaults.
- I could not confirm whether the DAO-run contracts still hold meaningful funds in late 2026.

## 2. Immunefi, Sherlock, Cantina/Spearbit, Code4rena, Secure3: payout models, severity standards, disputes, KYC

### Takeaway
The market splits into three payout models:
- **Fixed-fee private reviews:** Spearbit/Cantina, Sherlock collaborative audits.
- **Contest pools split by severity-weighted points:** Code4rena (High = 10 shares, Med = 3, decayed for duplicates), Cantina (H = 10, M = 3), and Sherlock (issue points, with fixed pay for a Lead Senior Watson). Sherlock now also uses severity-gated "feature unlock" pools.
- **Per-finding bug bounties:** Immunefi; critical pays about 10% of funds at risk, with floors and caps.

Severity is impact-based, and Immunefi v2.3 is the de facto standard. Disputes are settled by a judge or mediator first, with escalation to a committee or oracle (UMA, Kleros) or binding arbitration. KYC is typically required only at payout time and is set by the paying project. Code4rena announced its wind-down on 13 May 2026, and Immunefi is onboarding its bug-bounty customers and researchers (verified, The Block).

### Cited Findings
**Code4rena (wound down in 2026)**
- **Shutdown, 13 May 2026.** The only reason given: "After careful consideration, we've made the decision to wind down Code4rena." Open contests and bounties would still be completed. Immunefi will "onboard its bug bounty customers and security researchers" and help move bounty scopes, rules, and reward structures. The article does not say whether audit *contests* transfer. — [The Block, 13 May 2026](https://www.theblock.co/post/401179)
- **History.** Paradigm invested $6M in 2023. Zellic acquired Code4rena in 2024. — [The Block](https://www.theblock.co/post/401179)
- **Market context.** DefiLlama recorded more than 20 exploits in April 2026, a monthly record. DeFi TVL fell from about $160B (Oct 2025) to about $83B in May 2026. — [The Block](https://www.theblock.co/post/401179)
- **Award formula.**
  - High slice = `10 × 0.85^(n−1) / n`; Med slice = `3 × 0.85^(n−1) / n`, where n is the number of duplicates. Older contests used a 0.9 decay factor.
  - Duplicates are grouped by the underlying "functional vulnerability" regardless of the severity claimed. Partial credit is possible.
  - Judges make the final call on severity after sponsor input, and can downgrade overstated severity.

  — [Code4rena awarding docs](https://docs.code4rena.com/awarding); [Code4rena judging criteria](https://docs.code4rena.com/competitions/judging-criteria)

**Immunefi**
- **Severity Classification System v2.3.** Four levels, "largely" determined by impact. Elevated privileges or uncommon user interaction can mean a downgrade or rejection.
  - **Critical (smart contracts):** governance vote manipulation; direct theft of user funds or NFTs; permanent freezing of funds; unauthorized minting; manipulable randomness; protocol insolvency.
  - **High:** theft or permanent freezing of unclaimed yield or royalties; temporary freezing of funds.
  - **Medium:** contract unable to operate due to lack of token funds; block stuffing; griefing; gas theft; unbounded gas consumption.
  - **Low:** contract fails to deliver promised returns but loses no value.
  - **Default out-of-scope:** third-party oracle data errors (oracle manipulation and flash-loan attacks are *not* excluded); 51% attacks; lack of liquidity; Sybil attacks; centralization risks; attacks needing privileged keys.
  - **Testing rule:** mainnet and public-testnet testing is prohibited; local forks are required.

  — [Immunefi Severity Classification v2.3](https://immunefi.com/immunefi-vulnerability-severity-classification-system-v2-3/)
- **Per-program versions.** Each program states which classification version it uses. — [Immunefi Severity Classification Systems index](https://immunefi.com/severity-classification-systems)
- **Reward sizing.**
  - Immunefi's own program terms: critical smart-contract reward = 10% of funds directly affected, up to $50,000, with a $10,000 minimum "to discourage security researchers from withholding a bug report".
  - The Immunefi Standard requires scaling critical rewards at 10%, with a minimum of $50k or 25% of the maximum critical reward, whichever is lower.
  - Floors vary by program. Twyne's critical tier, for example, pays a $20k minimum and a $50k maximum.
  - Large programs go much higher. LayerZero's Group 1 pays at least $250k, or 10% of value at risk, with a $15M cap. This figure came from a search snippet of an Immunefi program page, and I did not capture or verify the exact URL.

  — [Immunefi bug bounty program page](https://immunefi.com/bug-bounty/immunefi/); [What is the Immunefi Standard?](https://immunefi.com/blog/expert-insights/immunefi-standard/); [Twyne program on Immunefi](https://immunefi.com/bug-bounty/twyne/information/)
- **KYC.** KYC is requested after a report is confirmed valid, and some programs ask for government ID and proof of residency. Not supplying KYC within a reasonable time can forfeit the payout. Under Immunefi's Safe Harbor terms, the sponsoring project sets the KYC/AML requirements and pays the bounty directly. — [Immunefi rules](https://immunefi.com/rules/); [Immunefi Safe Harbor](https://immunefi.com/bug-bounty/immunefi/safe-harbor/)
- **Disputes.**
  - Immunefi mediation is non-binding. Immunefi contacts the requesting party within 72 hours (excluding weekends) and asks the parties to stop direct contact.
  - If the project enabled it, either side can then request arbitration, which Immunefi describes as legally binding.

  — [Immunefi Mediation help article](https://immunefisupport.zendesk.com/hc/en-us/articles/16752800332177-Mediation); [Immunefi Arbitration announcement](https://immunefi.com/blog/company-announcement/immunefi-arbitration-a-new-era-for-onchain-dispute-resolution/)
- **2024 public dispute.** Immunefi suspended Trust Security for 90 days. — [Cointelegraph](https://cointelegraph.com/news/immunefi-suspends-trustsec-over-bounty-payment-dispute)
- **AI-generated reports.** In 2023, Immunefi permanently banned accounts that submitted ChatGPT-generated reports, which cited non-existent functions. These accounted for 21% of bans at the time. The current rules prohibit "AI-generated/automated scanner bug reports" that lack required impact information. — [The Block, 2023](https://www.theblock.co/amp/post/240758/immunefi-chatgpt-generated-web3-bug-bounty-reports); [Immunefi rules](https://immunefi.com/rules/)

**Sherlock**
- **Contest payouts.** A researcher's share of total Issue Points, multiplied by the prize pool. Senior Watsons are the top 10% and need at least 28 contest-days. The Lead Senior Watson gets fixed pay of about $10k per audit week. Payout criteria (at least 2 valid issues, plus an issues ratio) gate USDC payouts. These doc pages are marked as replaced by Sherlock's newer "audit engine". — [Sherlock Watsons docs](https://docs.sherlock.xyz/audits/watsons); [Lead Senior Watson selection](https://docs.sherlock.xyz/audits/watsons/lead-senior-watson-selection-process)
- **Feature-unlock pool, 2026 example.** In the Sherlock × Ripple contest (13–27 Apr 2026, up to $550k), the pool unlocks per feature by the highest valid severity found: Low $8k, Medium $20k, High $50k, Critical $110k per feature. The unlocked total is then split across valid findings by severity weight. — [The Block, 14 Apr 2026](https://www.theblock.co/post/397376)
- **Scale and products.** The same article cites the EF $2M Fusaka contest (510+ researchers, 4 Highs) and the Aave V4 contest (936 researchers). Sherlock's products: AI analysis, collaborative private audits, open contests, bounties, and coverage. — [The Block](https://www.theblock.co/post/397376)
- **Bounty dispute ladder.**
  1. Sherlock Bounty Judge.
  2. Sherlock Protocol Claims Committee (4-of-7 multisig, $1k escalation fee, decides within 1 week).
  3. UMA Optimistic Oracle (about $15k fee).

  Negotiation is capped at 14 days. A project that "ghosts" the process risks removal and legal enforcement. — [Sherlock dispute resolution docs](https://docs.sherlock.xyz/bug-bounties/post-launch-bounty/dispute-resolution)

**Cantina / Spearbit**
- **Origins.** Spearbit raised $7M in 2023 to launch Cantina as an open security marketplace. A stated goal was price transparency: "Right now there's no price transparency." **[older]** — [TechCrunch, Aug 2023](https://techcrunch.com/2023/08/10/spearbit-raises-7m-to-improve-security-audits-in-crypto-through-its-open-marketplace)
- **Private review pricing.** Depends on codebase size, format, and timeline; there is no public price list. — [Cantina docs: how audits work](https://docs.cantina.xyz/for-organizations/security-solutions/how-audits-work.md)
- **Bounty pricing options.** A flat percentage of bounties paid, a fixed annual fee with triage, or a monthly subscription. — [Cantina bounties](https://cantina.xyz/solutions/bounties)
- **Competitions.**
  - Fixed prize pools, from tens of thousands of dollars to over $2M. — [Cantina competitions](https://cantina.xyz/solutions/competitions)
  - Scoring: High = 10 points, Medium = 3, with an optional separate low-severity pool. Example: Morpho Midnight reserved $20k of an up-to-$400k pool for low and informational findings. — [Cantina scoring](https://docs.cantina.xyz/evaluations-and-standards/judging-processes/scoring); [Morpho Midnight](https://cantina.xyz/competitions/4679e0fa-85f7-4ea5-8827-ee6c70bdee6b)
  - Escalations cost a $100 penalty if invalid, and Cantina's decision is final. — [Cantina competitions terms](https://cantina.xyz/terms/competitions)
  - 2026 examples: Royco Dawn ($50k pool, 262 findings submitted); Reserve Governor ($30k, PoC required for High and Medium). — [Royco Dawn](https://cantina.xyz/competitions/9c6e38e2-535e-47b2-83ef-29df91fbb774); [Reserve Governor](https://cantina.xyz/competitions/980a5976-9a7d-4014-b2e1-c248b4c6fa44)

**Secure3**
- Runs competitive audit contests in which the project sets the time and budget. It claims a community of about 500 auditors with background checks. None of the sources is dated or confirms the platform is still active in 2026. — [ChainCatcher article](https://chaincatcher.com/en/article/2137986); [Alchemy dapp listing](https://alchemy.com/dapps/secure3)

### Inferences
- BreachZero's severity tiers should reuse Immunefi v2.3 *impact* categories verbatim, with smart-contract impacts only. That gives donors and projects a recognized external standard and avoids inventing one.
- Every major platform decides severity through a party separate from the finder: a judge, the sponsor plus a judge, or a committee. Escalation costs money ($100 at Cantina, $1k and about $15k at Sherlock) to deter frivolous appeals. BreachZero is the finder, so it cannot also be the judge.
- Two market trends point the same way: Code4rena's wind-down despite VC backing and an acquisition, and Immunefi's consolidation. Contest-platform economics are thin. A community crowdfunding layer should stay minimal and cheap to run.
- Immunefi's ban history means "AI-generated" is a red flag in this market. BreachZero findings should ship with an executable PoC (e.g. a Foundry test on a fork) and a stated impact category, or they will be treated as spam.

### Gaps
- I did not find primary posts from Code4rena or Immunefi on the transition, beyond secondary coverage. I also did not confirm whether Code4rena's audit-contest clients moved anywhere.
- No public project-side fee percentages for Immunefi or Sherlock turned up.
- I found nothing on the current (2026) status or volume of Secure3.

## 3. Public-goods funding mechanisms, and which ones fund security audits

### Takeaway
General public-goods mechanisms (Gitcoin QF, Optimism Retro Funding, Octant, Giveth, Drips, Protocol Guild, Juicebox) fund open-source *work* broadly, and none is built for audits. Gitcoin's own stack (Grants Stack, Allo) went into wind-down or maintenance mode in 2025, and Optimism paused Retro Funding in its Year 4. Audit funding instead comes from **ecosystem audit-subsidy programs**:
- EF Ethereum Security Subsidy Program ($1M, up to 30% of cost, April 2026)
- Arbitrum Audit Program (30M ARB, about $1.23M committed by April 2026)
- Optimism Grants Council Audit Grants (whitelisted providers, roughly 450k–990k OP per season)
- Uniswap Foundation Security Fund (up to 100% subsidy)

These are all top-down, foundation-funded, and paid to auditors directly. None is community-crowdfunded per audit, which is the gap BreachZero targets.

### Cited Findings
**Gitcoin / Allo / Passport**
- **2025 wind-down.** Gitcoin announced in April 2025 that it would shut down Grants Stack and wind down the Allo Protocol. Gitcoin's own Allo page says Allo entered "maintenance mode" after Gitcoin Labs and Grants Stack were wound down in May 2025. — [The Block, Apr 2025](https://www.theblock.co/post/352055/ethereum-public-goods-funding-protocol-gitcoin-winding-down-its-software-division); [Gitcoin: Allo Protocol](https://gitcoin.co/apps/allo-protocol)
- **GG24 (Oct–Nov 2025), the first "Gitcoin 3.0" round.**
  - Over $1.8M distributed across 6 domains: Gitcoin $1.175M matching plus about $632.5k from partners.
  - Dev Tooling QF on Giveth had $200k matching on Arbitrum; Interop had $100k on Celo.
  - The two OSS QF rounds supported 78 projects with about 1,300 unique donors. $36,657 in direct donations was matched with $300k, roughly 8:1.
  - Other domains used MACI, hypercerts, milestone grants, and conviction voting. The case study does not mention security or audits.

  — [Gitcoin GG24 case study](https://gitcoin.co/case-studies/gg24-first-funding-round-of-gitcoin-3-0)
- **Sybil resistance.**
  - Gitcoin uses Connection-Oriented Cluster Matching (COCM), which down-weights matching when a project's donors cluster. It has distributed over $5.5M across 20+ rounds. Gitcoin admits that "exploits exist" and that with donation data alone, "complete Sybil Resistance is impossible in any QF mechanism". — [Gitcoin blog on COCM](https://www.gitcoin.co/blog/leveling-the-field-how-connection-oriented-cluster-matching-strengthens-quadratic-funding); [Gitcoin GG20 sybil strategy](https://gov.gitcoin.co//t/our-sybil-resistance-strategy-for-gg20)
  - Gitcoin Passport was acquired by Holonym Foundation (announced 10 Feb 2025) and renamed Human Passport. It has about 2M users and about 34.5M credentials, and its score has secured over $200M in airdrops. Cointelegraph reported a $10M price and a late-2024 close; I could not confirm either. — [Decrypt / Chainwire](https://decrypt.co/305249); [Cointelegraph via TradingView](https://tr.tradingview.com/news/cointelegraph:c7467773e094b:0-zk-identity-project-holonym-acquires-gitcoin-passport-for-10m)
- **Gitcoin's own security bounty** pays for bugs in Gitcoin's code. It does not fund third-party audits. — [Gitcoin security bounty program](https://support.gitcoin.co/misc/gitcoin-security-bounty-program)

**Optimism**
- **Retro Funding paused.** No new rounds or missions started in Optimism's Year 4, after the Season 7 missions ended. — [Optimism: Year 4 budget update / Year 5 outlook](https://gov.optimism.io/t/collective-year-4-budget-update-and-year-5-budget-outlook/10796)
- **Season 8 proposal [older, 2025].** Dev Tooling was to get at least 3.65M OP, rewarded by usage by onchain builders. Draft figures conflict. — [Budget Board proposal S8](https://gov.optimism.io/t/budget-board-proposal-for-retro-funding-for-season-8/10097)
- **Optimism Audit Grants.**
  - The Grants Council approves a project, and a whitelisted provider runs the audit.
  - Providers include ChainSecurity, OpenZeppelin, Immunefi, Certora, and Hacken.
  - Audit grants were about 990k OP (10.6% of the budget) in Season 7, and Season 8 had over 450k OP through end-2025.
  - The program is selective: 2 of 12 applications were approved in Cycle 41.
  - A vendor page lists Season 9 applications opening 9 Feb 2026.

  — [Optimism S7 Grants Council impact analysis](https://gov.optimism.io/t/s7-grants-council-impact-analysis/10055); [Nethermind blog](https://www.nethermind.io/blog/how-to-apply-for-optimisms-season-8-audit-grant-and-secure-your-interop-ready-system); [Hacken: Superchain audit grants](https://hacken.io/services/superchain-audit-grants/)

**Ethereum Foundation and other ecosystem subsidies (audit-specific)**
- **EF Ethereum Security Subsidy Program (14 Apr 2026).**
  - $1M; covers up to 30% of audit cost.
  - Administered by Areta Market with 20+ audit firms (incl. Blocksec, Hacken, Immunefi, Quantstamp). Chainlink and Nethermind help vet applicants.
  - Monthly cohorts. Eligibility favors projects aligned with censorship resistance, open source, privacy, and security ("CROPS").
  - Areta previously ran a similar $1M subsidy for Solana.

  — [The Block, 14 Apr 2026](https://www.theblock.co/post/397427/ethereum-foundation-launches-1-million-crypto-security-subsidy-providing-access-to-over-20-audit-firms)
- **Arbitrum Audit Program.**
  - Budget: 30M ARB, reported variously as $10M or $14M.
  - Third transparency report (Feb–Apr 2026): $1,225,120 committed across 14 completed audits, 5 of them in production.
  - Average audit cost: $46,363, or about $45 per line of code (about $15/LoC above 3,000 LoC).
  - 367 applications; 2–3 weeks from application to decision.
  - Proposed successor: an "Arbitrum Security Program" adding AI-assisted screening and a bug bounty.

  — [Arbitrum Audit Program Transparency Report #3](https://forum.arbitrum.foundation/t/arbitrum-audit-program-transparency-report-3/30976); [Arbitrum Security Program proposal](https://forum.arbitrum.foundation/t/arbitrum-security-program/31207); [The Block, Jul 2025](https://www.theblock.co/post/364348/arbitrum-foundation-10-million-in-arb-subsidize-security-audits)
- **Uniswap Foundation Security Fund.** Up to 100% subsidy on a professional audit, with Areta, limited to the Uniswap ecosystem; it had a June 2026 cohort. — [Uniswap governance forum: UFSF thread](https://gov.uniswap.org/t/uniswap-foundation-security-fund-ufsf-announcement-thread/24878?page=2)
- **Grant programs in general [older, Mar 2024].** Only about 10 web3 grant programs explicitly mentioned security audits: Stacks, Zcash, ink!ubator, Aave, Compound, PoolTogether, Fuse, 1inch, Atom, Ethereum. Least Authority recommended subsidies or vouchers with security firms. — [Least Authority, Mar 2024](https://leastauthority.com/blog/the-state-of-grant-funding-for-the-security-of-web3/)
- **Non-web3 open-source security funds.** OSTIF (Bug Resilience Program, funded by the Sovereign Tech Agency), Mozilla MOSS Secure Open Source, and the GitHub Secure Open Source Fund. — [OSTIF](https://ostif.org/ostif-helps-foundations/); [Mozilla MOSS](https://www.mozilla.org/en-CA/moss/secure-open-source/); [GitHub blog](https://github.blog/news-insights/company-news/announcing-github-secure-open-source-fund/)

**Other mechanisms (general, not audit-specific)**
- **Protocol Guild:** an on-chain, time-weighted vesting split to Ethereum L1 core contributors. Its ongoing campaign window is May 2022 to Dec 2026. — [Gitcoin: Protocol Guild campaign](https://gitcoin.co/campaigns/protocol-guild-ongoing)
- **Octant:** staking yield used for matching, with about $1–2M per epoch. — [Gitcoin apps directory](https://explore.gitcoin.co/apps)
- **Drips:** continuous streaming to open-source dependencies via "Drip Lists". — [Gitcoin apps directory](https://explore.gitcoin.co/apps)
- **Giveth:** zero-fee donations with QF. — [Gitcoin apps](https://gitcoin.co/apps)
- **Juicebox:** a programmable treasury. Surplus can be reclaimed pro rata by token holders, and at a 0% cash-out tax rate each holder gets a proportional share. Cash-outs pay a 2.5% JBX fee when the tax rate is above 0%. — [Juicebox v4 docs: surplus](https://juice-docs.vercel.app/v4/learn/glossary/surplus); [cash-out tax rate](https://juice-docs.vercel.app/v4/learn/glossary/cash-out-tax-rate)
- **Gitcoin's Dec 2025 view:** a pluralistic funding landscape that no single allocator dominates. — [Gitcoin research: Reforming ETH PGF 2026+](https://gitcoin.co/research/reforming-eth-public-goods-funding-2026)

### Inferences
- Real-world audit costs set the scale of the crowdfunding goal: Arbitrum's average was $46k for human audits. A cheap AI audit (well under $1k of compute) puts crowdfunding goals in reach of micro-donors. That is the core pitch.
- Foundation programs struggle to deploy capital. Arbitrum committed only about $1.2–2M of a $10–14M budget and itself cited low visibility. Sponsors with idle security budgets could become **matching sponsors** on BreachZero.
- GG24's 8:1 matching ratio on small donations shows matching is what moves small-donor rounds. A "sponsor matches community donations up to a cap" mechanic is simpler and less Sybil-prone than full QF. Full QF would need Human Passport or COCM, and Allo is in maintenance mode.
- Optimism and EF programs pay whitelisted auditors directly. BreachZero could plausibly seek a "whitelisted provider" role in such programs, or let the subsidy count as a sponsor contribution to an escrow.

### Gaps
- I found no evidence of a Gitcoin round dedicated to security audits.
- I found no Base-specific audit subsidy program.
- I could not confirm whether Optimism Retro Funding resumed in 2026, or the status of GG25 / Gitcoin rounds in 2026.
- I did not verify the Protocol Guild on-chain governance claim (May 2026, from IQ.wiki) or Octant v2 details.

## 4. All-or-nothing escrow patterns, pro-rata refunds, and gas-efficient micro-donations on L2s

### Takeaway
Kickstarter-style escrow (goal + deadline + refund) is easy to build. Two rules matter: refunds and leftover distribution must be **pull-based** (each donor claims; no loops over donors), and accounting should be per donor or per share token. OpenZeppelin removed `RefundEscrow`, `ConditionalEscrow`, `Escrow`, and `PullPayment` in v5, so teams write their own small state machine. Juicebox's surplus cash-out is a production example of pro-rata reclaim. For micro-donations, L2 fees in late 2026 are fractions of a cent: growthepie's cross-L2 median was 0.11¢ per tx in Sept 2026. USDC with EIP-3009 `transferWithAuthorization`, EIP-2612 permit, or an ERC-4337 paymaster (e.g. Coinbase CDP on Base) can make donations single-step or gasless for the donor.

### Cited Findings
- **OpenZeppelin v5.0.0** removed `Escrow`, `ConditionalEscrow`, `RefundEscrow`, `PullPayment` and `PaymentSplitter`. — [OpenZeppelin contracts-upgradeable v5.0.0 release](https://www.github.com/OpenZeppelin/openzeppelin-contracts-upgradeable/releases/tag/v5.0.0); [OZ forum on escrow/PullPayment deprecation](https://forum.openzeppelin.com/t/escrow-pullpayment-deprecated-in-4-0/6619)
- **Juicebox v4 surplus.** "Surplus" is the treasury balance minus what can be paid out, and is reclaimable by cashing out tokens along a bonding curve. A 0% tax rate gives a proportional share, and 100% disables cash-outs. The docs say surplus "can also serve as a refund or rebate mechanism".
  - Risk notes: data hooks are "highly trusted" and can change cash-out math, and pending reserved tokens reduce per-token reclaim value.

  — [Juicebox v4 surplus](https://juice-docs.vercel.app/v4/learn/glossary/surplus); [Juicebox v4 risks](https://juice-docs.vercel.app/v4/learn/risks)
- **L2 fees, late 2026.**
  - growthepie: median Ethereum L2 user fee 0.11¢ per tx (Sept 2026, published 10 Oct 2026). — [growthepie: are L2 fees getting cheaper](https://www.growthepie.com/answers/are-ethereum-l2-fees-getting-cheaper)
  - growthepie snapshot of 28 Nov 2026: OP Mainnet monthly median fee 0.00307¢. Base and Arbitrum were not in that top-3 table. — [growthepie: lowest fee L2](https://www.growthepie.com/answers/lowest-fee-ethereum-l2)
  - l2fees.info: Arbitrum One $0.09 and OP Mainnet $0.09 to send ETH, versus $1.10 on Ethereum. The page still carries old "throttled while in beta" text and does not list Base, so treat it as possibly stale. — [l2fees.info](https://l2fees.info/)
  - Secondary 2026 blogs conflict widely, from about $0.009–$0.05 to $0.6–$0.8 for Aave transactions. One measured roughly 4× fee spikes during L1 congestion. — [spotedcrypto](https://www.spotedcrypto.com/defi-layer-2-comparison-guide-2026/); [The Ledger Mind](https://theledgermind.com/?p=740); [BlockEden](https://blockeden.xyz/blog/2026/03/01/l2-fee-war-endgame-zero-cost-transactions/)
- **Base fee floor.** Base raised its minimum base fee in early 2026: 1,000,000 wei (22 Jan), 2,000,000 wei (2 Feb), 5,000,000 wei (19 Feb). Ethereum's Fusaka EIP-7918 added a blob fee floor that ended "zero-fee blobs". — [Base configuration changelog](https://docs.base.org/base-chain/network-information/configuration-changelog); [growthepie](https://www.growthepie.com/answers/are-ethereum-l2-fees-getting-cheaper)
- **EIP-3009 `transferWithAuthorization`.** The donor signs an off-chain authorization for one transfer of a fixed amount to a fixed recipient within a time window. A relayer submits it and pays gas. This is the mechanism behind x402 payments. — [DEV: gasless payments with ERC-3009](https://dev.to/jimquote/building-a-gasless-crypto-payment-flow-how-erc-3009-eliminates-user-gas-fees-29mk); [Arc docs: EIP-3009 relayer](https://docs.arc.io/integrate/relayers-and-paymasters/eip-3009-relayer.md)
- **ERC-4337 paymaster on Base.** Base's `paymasterService` capability lets apps sponsor user transactions through ERC-4337 paymaster web services; the docs say it is "not yet finalized". One secondary source reports that Coinbase CDP Paymaster bills sponsored gas plus 7% (unverified). — [Base docs: paymasterService](https://docs.base.org/base-account/reference/core/capabilities/paymasterService.md); [spark.money](https://www.spark.money/research/stablecoin-gas-fee-abstraction-ux)

### Inferences
- **Suggested state machine:** `Open → (goal reached) Funded → AuditRunning → ReportSubmitted → ChallengeWindow → Settled`, or `Open → (deadline passed, goal not met) Failed`.
  - In `Failed`, `claimRefund()` is pull-based.
  - In `Settled`, the leftover is either distributed by claim (`refund_i = leftover × contrib_i / totalRaised`) or routed by rule to a project fix-bounty or bug-bounty vault.
  - Never loop over donor arrays.
- **Rough gas math (illustrative only).** A donation that does `transferFrom` plus one new storage slot is about 80–100k gas. At Base's 0.005 gwei minimum base fee that is about 5e-7 ETH of L2 execution fee, around $0.001–0.002 at an assumed $2–4k ETH. The L1 data fee comes on top. Per-donation gas is negligible compared with a $1 donation, so batching is optional. The bigger costs are UX (approve + donate is two transactions) and dust spam.
- **USDC vs ETH.**
  - USDC keeps the "critical = X" payout schedule stable in fiat terms, so donors and the project know the real budget, and it supports EIP-3009 for one-signature donations.
  - ETH avoids issuer freeze risk but makes fixed-ETH severity tiers volatile.
  - A pragmatic choice: denominate goals and tiers in USDC on Base, and accept ETH via swap or wrap if needed.
- **Dust and Sybil control.** Set a minimum donation (e.g. $1). If sponsor matching is per-donor or QF-style, gate it with Human Passport or similar, since QF is inherently Sybil-prone per Gitcoin's own admission.

### Gaps
- I found no reliable per-chain *USDC transfer* cost for Base or Arbitrum in Nov 2026. growthepie's live per-chain page did not render via fetch. Check live on growthepie or l2fees before the pitch.
- I did not verify Coinbase CDP Paymaster pricing on Coinbase's own docs.
- I found no production example of a crowdfunded-audit escrow (goal + deadline + severity-tiered release) to cite as prior art. It appears to be genuinely novel, but absence is hard to prove.

## 5. Incentive design pitfalls: per-bug vs flat fee, no-findings, auditor-as-claimant conflict, donor and sponsor expectations

### Takeaway
Pure per-finding pay invites severity inflation, bug splitting, and spam. Pure flat fee invites shallow work. Existing platforms mitigate this with:
- independent judges, plus deduplication by root cause (Code4rena);
- downgrades for overstated severity;
- PoC requirements (Cantina, Immunefi);
- escalation fees (Cantina $100, Sherlock $1k / about $15k);
- caps per feature or component (Sherlock pays only the highest valid severity per feature);
- base fee plus bonus hybrids (Hats solo auditors; Sherlock Lead Senior Watson fixed pay plus pool).

BreachZero is both auditor and claimant, so it needs an external verifier before any severity-tied payout. The most credible is the project's committee, plus a challenge window and an arbitrator, ideally backed by an executable PoC. Sponsor early access to unpatched findings conflicts with responsible-disclosure norms and should be avoided.

### Cited Findings
- **Duplicates and severity games.** Code4rena groups duplicates by "functional vulnerability" regardless of claimed severity, splits shares among duplicates, gives partial credit when severity is not well argued, and lets judges downgrade overstated severity. — [Code4rena awarding](https://docs.code4rena.com/awarding); [Code4rena judging criteria](https://docs.code4rena.com/competitions/judging-criteria)
- **Severity caps by component.** Sherlock's 2026 feature-unlock model counts only the highest valid severity per feature, then splits by severity weight. — [The Block, Apr 2026](https://www.theblock.co/post/397376)
- **Shallow coverage in contests.**
  - Prizes are weighted to high severity, so lower-impact code may be "overlooked entirely".
  - Duplicates dilute payouts, sometimes to under $1 per person for a common low bug.
  - Remediation and re-audit are weaker than with a dedicated firm.
  - Runtime Verification recommends capping contest prizes at about 50% of the security budget and pairing contests with a dedicated audit.

  **[older, Aug 2024]** — [Runtime Verification: On the limitations of audit competitions](https://runtimeverification.com/blog/on-the-limitations-of-audit-competitions)
- **Hybrid pay exists in practice.** Hats solo auditors got a base fee plus rewards per valid bug. — [Hats overview](https://docs.hats.finance/welcome-to-hats-finance/master.md). Sherlock Lead Senior Watsons get about $10k per week fixed pay on top of contest points. — [Sherlock Watsons docs](https://docs.sherlock.xyz/audits/watsons)
- **Floors against withholding.** Immunefi sets minimum rewards (e.g. $10k on its own program) "to discourage security researchers from withholding a bug report". — [Immunefi program page](https://immunefi.com/bug-bounty/immunefi/)
- **Separation of finder and judge.**
  - Immunefi: project, then non-binding mediation, then binding arbitration. — [Immunefi mediation](https://immunefisupport.zendesk.com/hc/en-us/articles/16752800332177-Mediation)
  - Sherlock: judge, then committee, then UMA. — [Sherlock disputes](https://docs.sherlock.xyz/bug-bounties/post-launch-bounty/dispute-resolution)
  - Hats: committee proposes, arbitrator can challenge. — [hats claims.md](https://github.com/hats-finance/hats-contracts/blob/develop/docs/claims.md)
- **PoC requirements and anti-spam.** Cantina's Reserve Governor contest required PoC code for High and Medium. — [Cantina](https://cantina.xyz/competitions/980a5976-9a7d-4014-b2e1-c248b4c6fa44). Immunefi prohibits AI or scanner reports that lack impact information. — [Immunefi rules](https://immunefi.com/rules/)
- **Encrypted, project-only disclosure as the norm.** Hats encrypted reports to the project's PGP key and posted only the hash on-chain. — [Rocket Pool forum](https://dao.rocketpool.net/t/bug-bounty-vault-proposal-by-hats-finance/2186)

### Inferences
- **Payout structure for BreachZero (proposal, not sourced practice):**
  1. A **base fee** (e.g. 20–30% of escrow) released when a full report is delivered. It covers compute and makes "no findings" a legitimate outcome that still gets paid.
  2. A **severity bonus** per *unique root cause*, using fixed USDC tiers mapped to Immunefi v2.3 impacts. It is capped per component or feature, Sherlock-style, and total severity payouts are capped at the remaining escrow.
  3. The **remainder** goes by donor-agreed default: (a) a fix bounty to the project, released when a fix lands and a re-scan passes; (b) seed for a standing Hats-style bug-bounty vault; or (c) a pro-rata refund.
- **Conflict of interest.** BreachZero proposes severity, so payout should need either (a) project committee confirmation, or (b) no successful challenge within N days, with an arbitrator (Kleros, UMA, or an expert multisig) able to downgrade.
  - The strongest objective evidence is an executable PoC that passes on a fork. A ZK proof of exploit, which this folder's other research covers, could let the PoC be verified without revealing it before the fix.
  - The project also has the *opposite* incentive: to downplay severity to recover funds. Unconfirmed claims should therefore default to *approve after the timeout*, as in Hats, not to rejection.
- **No-findings outcome.** Present it as "no issues at or above severity X found in scope Y by method Z", never "secure". Donors should be told upfront that the base fee is spent either way. This manages expectations that the money "buys bugs".
- **Sponsor perks: what is ethically OK and what is not.**
  - OK: branding on the request and report, matching multipliers, a "secured by" badge, and receiving the final report at the same time as the public after the fix window.
  - Problematic: early access to *unpatched* vulnerability details. It creates insider information that could be exploited or traded, breaks responsible-disclosure norms (findings go only to the project until fixed), and could expose the platform to liability.
  - Only the project's committee should see findings before the fix. Donors and sponsors see severity counts only, e.g. "2 High, 1 Medium found".
- **Donor-side Sybil and wash risk.** A project could "donate" to itself to unlock matching. Mitigate with matching caps per request, Passport gating for matched donations, and by excluding the requester's own wallets from matching.

### Gaps
- I found no academic or industry study that quantifies severity inflation in per-finding models. The evidence is design countermeasures, such as downgrade rules, not measured rates.
- I found no platform precedent for an *AI agent* as the paid claimant against a crowdfunded escrow.
- I found no explicit industry guidance on sponsor early access. The ethics point above is inference from disclosure norms.

## 6. Regulatory and legal notes: crowdfunding donations, crypto bounty payouts, KYC/AML, tax (not legal advice)

### Takeaway
This is not legal advice. In the EU, MiCA regulates crypto-asset *service providers* (custody, exchange, transfer), not donation recipients. Donation-based crowdfunding is generally outside the EU crowdfunding regulation (ECSPR). But crowdfunding platforms are being added as obliged entities under the new EU AML package. The Travel Rule (Transfer of Funds Regulation) applies to CASPs with no minimum threshold. A non-custodial smart-contract escrow lowers but does not remove regulatory exposure. Bounty platforms routinely require KYC at payout, and the paying project sets those requirements.

### Cited Findings
- **MiCA.** MiCA regulates service providers, not donation recipients. An entity that only accepts crypto donations and offers no regulated services (custody, exchange, etc.) is outside MiCA's direct scope. — [Morgan Lewis, Jul 2025](https://morganlewis.com/pubs/2025/07/crypto-donations-the-state-of-play-opportunities-regulations-and-tax-treatment-in-the-eu-and-france)
- **ECSPR.** Donation-based crowdfunding is generally exempt from the EU crowdfunding regulation. — [KPMG, Feb 2025](https://kpmg.com/de/en/home/insights/2025/02/terrorism-financing-risks-in-crowdfunding.html). Investment-type tokens are not excluded just because they are crypto. — [Elliptic](https://www.elliptic.co/blog/analysis/how-the-european-crowdfunding-service-provider-regulation-impacts-crypto)
- **AML package.** Crowdfunding platforms are included as obliged entities, which "will significantly increase their compliance burden". AMLA technical guidance was still pending at the time of writing. — [ECNL: Unpacking the EU AML/CFT package](https://ecnl.org/news/unpacking-eu-amlcft-package-key-insights-and-implications-non-profit-sector); [Bird & Bird](https://www.twobirds.com/en/insights/2023/global/ecspr-amlr-will-crowdfunding-platforms-be-subject-to-money-laundering-obligations)
- **Travel Rule.** The Transfer of Funds Regulation extends the travel rule to crypto transfers by CASPs. — [Baker McKenzie MiCAR AML toolkit](https://www.bakermckenzie.com/-/media/files/insight/publications/resources/micar-compliance-toolkit/micarantimoney-laundering-requirements.pdf). The EU has no minimum threshold. — [Sumsub](https://sumsub.com/media/eu-crypto-regulations)
- **KYC at payout.** Immunefi requires KYC after validation, sometimes ID plus proof of residency, and the project sets KYC/AML requirements under Safe Harbor. Failing KYC can forfeit the payout. — [Immunefi rules](https://immunefi.com/rules/); [Immunefi Safe Harbor](https://immunefi.com/bug-bounty/immunefi/safe-harbor/)

### Inferences
- **Lower-risk prototype posture:**
  - Non-custodial escrow contracts (the platform never holds keys to funds).
  - Payouts only to the BreachZero legal entity, so the operator is KYC'd once, not per donor.
  - No investment-like return for donors: refunds are of unspent principal, never yield or profit.
  - Optional sanctions screening of donor wallets on the frontend.
- **Hats is a cautionary example.** It cited the lack of a sustainable "legal or operational framework" as part of its reason to shut down its hosted service. — [ChainCatcher](https://www.chaincatcher.com/en/article/2225329)
- **Tax.** Bounty or audit income is presumably taxable business income for BreachZero, and donors probably cannot deduct gifts to a non-charity. Both points need country-specific advice.

### Gaps
- I did not research tax treatment of crypto bounty income or donations in specific jurisdictions (e.g. Croatia/EU, US).
- I did not research US rules (FinCEN money-transmitter status for escrow operators, OFAC sanctions screening obligations).
- I found no regulator guidance specific to smart-contract-only (non-custodial) donation escrows.
