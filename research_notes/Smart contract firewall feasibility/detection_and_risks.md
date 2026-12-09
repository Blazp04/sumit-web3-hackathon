# Smart contract transaction firewalls: detection techniques, accuracy, failure modes and adoption barriers (as of late Nov 2026)

Scope note: research done 2026-11-28. Every date is given explicitly. "Vendor claim" means self-reported marketing or blog material with no published methodology. "Academic" means peer-reviewed or arXiv work with a stated dataset. Where vendor numbers disagree with each other or with academic numbers, both are listed.

## 1. Detection techniques for malicious transactions and their reported accuracy (what is easy and what is hard pre-execution)

### Takeaway
Five families are in use. (1) AI scoring of a simulated transaction (Forta FORTRESS, Hypernative, BlockSec Phalcon). (2) Classifiers that flag the attacker's contract at deployment, before the attack transaction (LookAhead, Skyeye, FinDet, Forta's earlier "malicious contract" bot). (3) Invariant or assertion guards inside the contract (Trace2Inv). (4) Price-manipulation detectors run on transaction traces (DeFiScope, DeFort, DeFiRanger). (5) Runtime guards that front-run the attack (FlashGuard, BlockSec Phalcon Block). Vendors claim more than 99% detection with false-positive rates of 1 in 100k to 1 in 5M transactions, but none publish their methodology. Independent academic numbers are much weaker. The best attacker-contract detectors reach about 87% recall at 0.16% FPR in the lab, and recall falls to 30-50% on attack types the model has not seen. Price-manipulation detectors catch only 18-29% of a broad 2026 benchmark of 276 real attacks. Pre-execution detection works best for single-transaction, profit-visible exploits whose attacker contract is deployed in advance. It works worst for key or admin compromise, cross-chain message forgery, multi-transaction "economic state" manipulation and novel bug classes such as reentrancy variants and rounding errors.

### Cited Findings

**Vendor claims (no published methodology or test set):**
- Forta's current docs say FORTRESS gives each simulated transaction a risk score from 0 to 1, with a block threshold set per rollup or protocol. They claim more than 99% recall on exploits, an FPR under 0.0002% (1 in 500,000 transactions) and latency under 60 ms. The model is "trained on past exploits" and fine-tuned on newly screened transactions. — [Forta Docs: Security Screening](https://docs.forta.network/en/latest/forta-firewall-security-screening/)
- Forta's own figures are inconsistent over time. The launch-era post said FPR under 0.001% (1 in 100,000) and latency under 50 ms. Messari later cited latency under 10 ms. Forta's 2025 year-end review (18 Dec 2025) claims 1 false positive per 5 million transactions for the exploit-detection module, latency under 10 ms at p95, 700M+ transactions screened in 2025 and 99.99% uptime. — [Forta: Firewall is live](https://www.forta.org/blog/forta-firewall-is-live-ushering-in-a-new-era-of-onchain-security-and-compliance); [Messari report](https://messari.io/report/forta-firewall-security-and-compliance-infrastructure-for-rollups); [Forta 2025 review](https://forta.org/blog/forta-2025-a-breakout-year-for-on-chain-risk-management-infrastructure)
- The Forta 2025 review gives **no figure for exploits blocked or value protected**. — [Forta 2025 review](https://forta.org/blog/forta-2025-a-breakout-year-for-on-chain-risk-management-infrastructure)
- Hypernative claims it has prevented more than $2B in losses, detects 99.5% of hacks, and has an FPR below 0.001%. — [Hypernative blog](https://www.hypernative.io/blog/the-real-time-advantage-security-as-strategy)
- Hypernative ran a CEX "benchmark" of its own. On one dataset it says it identified 96% of tested addresses as scam-related, against 28% and 40% for two unnamed competitors. The dataset's composition is not described. — [Hypernative CEX benchmark](https://www.hypernative.io/insights/blog/not-all-crypto-fraud-tools-prevent-fraud-cex-benchmark-study-puts-numbers-to-the-gap-1c1d9)
- BlockSec Phalcon claims FPR under 0.001% and "minimal to zero FPs". Its post of 22 May 2024 claims more than 20 attacks blocked over 2 years of internal use, saving more than $15M. The product page claims $20M saved and "99.9% of hacks detected". The two totals disagree. — [BlockSec blog, 22 May 2024](https://blocksec.com/blog/blockchain-transaction-security-monitoring-tool-with-the-lowest-false-positive-rate); [Phalcon page](https://blocksec.com/phalcon/security)
- Venn's docs describe off-chain "security operators", run as an EigenLayer AVS, that check each transaction and reach consensus. An on-chain firewall then blocks flagged transactions. Venn claims it "prevented over $2 million in hacks this year" and backtested against most hacks of the past two years. At testnet launch (around 2024) it reported 45 launch partners and more than 60 hacks tested on a private testnet. — [Venn docs](https://docs.venn.build/); [Venn testnet blog](https://www.venn.build/blogs/venn-network-launches-testnet-to-proactively-secure-transactions)
- Hexagate claims (via Chainalysis, Dec 2024) that its products prevented more than $1B in customer losses. — [Decrypt](https://decrypt.co/297729/chainalysis-scoops-up-blockchain-security-firm-hexagate-amid-surge-in-crypto-hacks)

**Academic: detecting the attacker's contract before the attack**
- **LookAhead** (Ren et al., FSE 2025 / PACMSE; arXiv v6, Apr 2025):
  - Data: 375 adversarial contracts (142 on Ethereum, 233 on BSC, Apr 2020-Jul 2024) and 210,643 benign Ethereum contracts.
  - Results: precision 0.9286, recall 0.8667, F1 0.8966, FPR 0.16%.
  - Forta's malicious-contract detector as baseline: precision 0.8778, recall 0.5520, F1 0.6208.
  - Only 1.6% of adversarial contracts were source-verified. Removing the "verified" feature drops F1 to 0.8696.
  - Live run: 23,463 contracts analysed, 129 flagged, 62 of those had follow-up transactions, and only 26 were confirmed true positives.
  - The authors state "most of the false positives are related to arbitrage".
  - Out of scope: attackers who deploy and attack in a single transaction, and attacks sent straight from EOAs.
  - [LookAhead arXiv 2401.07261v6](https://arxiv.org/html/2401.07261v6)
- **FinDet** (Liu et al., Nanjing Univ., arXiv Sep 2025), a training-free LLM detector working on bytecode. It re-evaluated earlier detectors:
  - LookAhead: TPR 0.49, FPR 0.0008, balanced accuracy 0.7446.
  - Skyeye: TPR 0.765, FPR 0.0022.
  - FinDet: TPR 0.895, FPR 0.0484, balanced accuracy 0.9233.
  - On **unseen attack types**, LookAhead's false-negative rate rose to 0.66-0.70. For reentrancy, LookAhead caught 1 of 10 cases and Skyeye 3 of 10.
  - [FinDet arXiv 2509.18934](https://arxiv.org/html/2509.18934v1)

**Academic: invariant and assertion guards**
- **Trace2Inv** (Chen et al., FSE 2024) mined invariants from past transactions for 42 contracts hit by 27 exploits on Ethereum:
  - The best single guard type blocks 18 of 27 exploits. Combining guards blocks up to 23 of 27, with an FPR as low as 0.28%.
  - It found 2 previously unreported exploit transactions.
  - Guard templates include access control (EOA-only), time locks, money-flow and data-flow bounds.
  - [Trace2Inv arXiv 2404.14580](https://arxiv.org/pdf/2404.14580); [FSE'24 PDF](https://www.cs.toronto.edu/~fanl/papers/trace2inv-fse24.pdf)

**Academic: price-manipulation detectors on traces**
- **DeFiScope** (arXiv Feb 2025) uses LLM reasoning. It flagged 153 suspected attacks, of which 147 were confirmed (96% precision). Recall was 80%, and it detects single-transaction attacks only. — [DeFiScope arXiv 2502.11521](https://arxiv.org/pdf/2502.11521)
- A third-party benchmark (TxShield, PriceAttackBench) measured DeFiScope at 73 of 91 attacks (80.2%). — [TxShield GitHub](https://github.com/oumo0/TxShield)
- **"Price is Only the Symptom"** (Wu et al., arXiv 2611.00587, Oct 2026) tested existing tools on 276 real "economic-state manipulation" attacks (about $524M in losses) and 441 benign DeFi apps:
  - SmartCat 139/276, GPTScan 134 (54 benign false positives), DeFiTainter 96 (7 FPs), PMDetector 87 (13 FPs), DeFiScope 76 (0 FPs), DeFiRanger 69 (0 FPs), DeFort 50 (0 FPs).
  - Trace-based tools miss attacks that show no clear trading pattern, price change or attacker profit.
  - LLM tools could not analyse 148 cases because no verified source code existed.
  - The paper also cites recalls of 52.6% for DeFort and 80% for DeFiScope, which do not match its own 276-attack counts. Different denominators are likely.
  - [arXiv 2611.00587](https://arxiv.org/html/2611.00587)

**Academic: runtime front-running guards and on-chain ML**
- **FlashGuard** (Alhaidari et al., CODASPY 2025) watches the function signatures a flash-loan transaction calls. On detection it sends a "dusting" counter-transaction to miners that changes the victim's state so the attack reverts. Reported results on 20 historical attacks: 150 ms detection latency, accuracy above 99.93%, 411 ms to disrupt, and a hypothetical $405.7M rescued. **No FPR is reported in the abstract.** — [arXiv 2503.01944](https://arxiv.org/abs/2503.01944)
- Alhaidari et al. (arXiv Oct 2025) argue that static analysis, public-mempool screening, attacker-contract detection and off-chain monitors "can't stop exploits sent through private relays or malicious contracts that act within the same block". They propose fully on-chain ML inference governed by a "Proof-of-Improvement" protocol. Their dataset covers 298 exploits, 402 exploit transactions, 8 EVM chains and $3.74B in losses. — [arXiv 2510.16024](https://arxiv.org/abs/2510.16024)

**Why many hacks are out of reach for a function-level firewall (2025-2026 loss mix):**
- TRM Labs, H1 2026: about $972M stolen in 207 incidents. Infrastructure and operational compromise (signing keys, credentials) made up about 15% of incidents but about 76% of losses. Smart-contract exploits made up 125 of 207 incidents but only a small share of value, and these increasingly "chain multiple smart contract manipulations into one exploit". — [TRM H1 2026](https://trmlabs.com/resources/blog/h1-2026-crypto-hacks-reach-record-high-as-losses-fall-below-usd-1-billion)
- Other H1 2026 totals: CertiK $1.32B; Blockaid more than $1B across a record number of exploits. — [Forklog/CertiK](https://forklog.com/en/news/certik-says-crypto-hack-losses-hit-1-32b-in-h1-2026); [The Block/Blockaid](https://www.theblock.co/post/409944)
- Radiant Capital (Oct 2024) was drained through compromised signing devices. The malicious transactions were "completely undetectable" during manual review in the Safe UI and in Tenderly simulation. — [Radiant post-mortem](https://medium.com/@RadiantCapital/radiant-post-mortem-fecd6cd38081)

### Inferences
- LookAhead's live run implies far lower real-world precision than its lab figure. Only 26 of 129 flags were confirmed, though flags with no follow-up cannot be judged. Lab precision near 93% should not be quoted as deployment precision.
- Base rates matter. Even a 0.16% FPR on contract deployments means many false flags per day at Ethereum or BSC deployment volume. FinDet's 4.8% FPR would make it unusable for automatic blocking without a second stage.
- The 99%+ vendor recall claims are probably measured on backtests of known historical exploits, possibly ones in the training set. The independent unseen-type results (LookAhead FNR about 0.7, Skyeye about 0.5) are the better guide for zero-days.
- Classes that are easier to catch before execution:
  - Single-transaction price or oracle manipulation with visible profit.
  - Attacks whose attacker contract is deployed some time before the exploit.
  - Copycats of an exploit that is already public.
  - Payloads of malicious governance proposals, which can be simulated (BlockSec's Loot case, section 7).
- Classes that are hard to catch:
  - Admin or key compromise and cross-chain message forgery. Here the protocol-side transaction is "authorized" (Drift, Kelp, Radiant).
  - Multi-transaction economic-state manipulation.
  - Novel bug classes such as reentrancy variants and rounding (Balancer).
  - Attacks sent straight from EOAs, or deployed and executed in one transaction.
- For the founder: invariant guards (Trace2Inv style) are the technique with the strongest independent results, about 85% of benchmark exploits blocked at about 0.28% FPR. They also need no off-chain service, which avoids many of the liveness and trust failures in section 4. An AI audit tool that already reasons about a protocol could generate protocol-specific invariants. That is a better fit than a generic ML transaction classifier.

### Gaps
- No vendor publishes its methodology, dataset, or how FPR is counted for FORTRESS, Hypernative, Phalcon, Venn or Hexagate. For example, it is unclear whether FPR is per transaction screened across all chain traffic, where nearly all traffic is trivially benign, or per transaction touching protected functions.
- I found no independent third-party benchmark that tests commercial firewalls against each other on unseen exploits.
- Latency for Venn, Hypernative and Phalcon could not be found.
- I could not extract FlashGuard's false-positive data or the gas cost of on-chain inference in arXiv 2510.16024 (PDFs unreadable in this environment).

## 2. Flash-loan attacks and oracle or price manipulation: signatures, and separating them from legitimate arbitrage, MEV and liquidations

### Takeaway
The classic heuristic stack overlaps heavily with legitimate MEV: flash loan, large price impact, an unverified freshly deployed contract, a fresh or Tornado-funded address and a private relay. Arbitrage bots are the documented main source of false positives. Better signals come from the victim protocol's side: invariant breaks such as a jump in share price or exchange rate, or accounting deltas larger than fees. Profit that comes out of one protocol's reserves, rather than from a price gap between venues, is another such signal. Current detectors also miss most multi-transaction and non-price "economic state" attacks.

### Cited Findings
- Flash loans are atomic, single-transaction loans that carry no default risk for the lender. The same mechanism serves arbitrage, liquidation and collateral swaps. — [Qin et al., "Attacking the DeFi Ecosystem with Flash Loans" (FC 2021)](https://arxiv.org/pdf/2003.03810); [Wang et al., flash-loan measurement study](https://arxiv.org/pdf/2010.12252)
- A 2023 empirical review estimates that about 50% of DeFi attack incidents involve flash loans. The main flash-loan attack types are pump-and-arbitrage, price manipulation and reentrancy. — [arXiv 2309.02391](https://arxiv.org/pdf/2309.02391)
- Dual use of the same tooling: a 2021 paper shows the same transaction-synthesis tooling can run a liquidation bot that earned $3.6M or carry out a multi-protocol exploit. — [arXiv 2102.00626](https://arxiv.org/pdf/2102.00626)
- LookAhead's features: contract verification status, deployer nonce and funding source (for example Tornado), among others. The authors note "most of the false positives are related to arbitrage". Attackers can evade by funding from KYC exchanges or obfuscating the control flow. — [LookAhead](https://arxiv.org/html/2401.07261v6)
- FinDet shows the nonce feature can be faked by sending benign transactions before deploying. Setting "verified" to true on adversarial contracts raised LookAhead's FNR to 0.565 and Skyeye's to 0.325. — [FinDet](https://arxiv.org/html/2509.18934v1)
- Euler Finance (13 Mar 2023, $197M) showed the classic pre-attack signals:
  - Forta's Tornado Cash funding bot fired about 10 min before the exploit.
  - Its ML malicious-contract bot flagged the attacker's deployment about 2 min before.
  - Its Attack Detector V3 fired about 3 min before, and a victim-identification bot named Euler.
  - [Forta Euler retrospective](https://forta.org/blog/detecting-a-197-million-hack-before-exploitation-euler-finance-hack-retrospective)
- Kinetic Market (Flare, 31 Oct 2024) shows how close an attack can look to a legitimate liquidation:
  - The attack combined flash loans, a permission bug in a whitelisted liquidator disguised as a Uniswap pool, price manipulation, and a kUSDT collateral factor plus liquidation bonus that made self-liquidation profitable.
  - Hypernative's signals were the attacker's first contract creation at 08:19:55 UTC and a failed transaction that came before the first hack transaction and revealed the target. Its alert came at 08:26:02, before the first hack transaction.
  - [Hypernative Kinetic case](https://www.hypernative.io/insights/blog/how-kinetic-stopped-a-hack-and-saved-5m-with-hypernative)
- DeFiScope reached 96% precision with zero false alarms on benign token price changes in its own evaluation, but covers single-transaction attacks only. — [DeFiScope](https://arxiv.org/pdf/2502.11521)
- The Oct 2026 "economic-state manipulation" study argues that price distortion is only a symptom. Its taxonomy covers price-source trust, protocol-internal accounting, AMM and liquidity state integrity, and execution-time protection. Trace-based detectors relying on "observable trading patterns, price changes, or attacker profit" miss many such attacks. The XDK case, a repeated transfer-recycle-sync-skim cycle, is given as an example of long multi-step state preparation that DeFiScope struggles with. — [arXiv 2611.00587](https://arxiv.org/html/2611.00587)
- FlashGuard targets *non-price* flash-loan attacks, which often exploit zero-day bugs, by watching function-signature sequences. — [arXiv 2503.01944](https://arxiv.org/abs/2503.01944)

### Inferences
- A protocol-embedded firewall has one structural advantage over generic screeners. It knows the protocol's own invariants: share price, collateral ratios, oracle deviation bands, per-block outflow limits. It can therefore judge whether a transaction harmed *this protocol*, instead of trying to judge whether the actor is "malicious". Arbitrage and liquidations usually keep protocol invariants intact. Exploits usually break them, for example an exchange-rate jump within one transaction or outflow beyond expected bonuses.
- Flash loan + price impact + fresh contract should be treated as a raising factor in a risk score, never as a blocking rule on its own. As a standalone rule it would block MEV searchers and liquidators. These are often the protocol's own critical counterparties, and liquidators in particular keep lending markets solvent.
- Oracle manipulation that unfolds over several blocks, such as TWAP manipulation or slow state poisoning, cannot be seen by single-transaction simulation. Cross-transaction state tracking is needed for it.

### Gaps
- I found no recent (2023-2026) large-scale measurement giving the share of flash-loan transactions that are arbitrage, liquidation or attack, so no figure on the base rate of malicious flash loans.
- No published false-positive breakdown by actor type (MEV bot, liquidator, aggregator) for any commercial firewall.

## 3. Phishing and drainers: protocol-side firewall versus wallet-side screening

### Takeaway
Drainers abuse users' own signatures (Permit, Permit2, approvals) to drain wallets. The protocol whose token or router is used never sees a "malicious" call to its sensitive functions, so a protocol-side firewall is mostly the wrong layer. Wallet-side simulation and warnings (Blockaid in MetaMask and Coinbase Wallet, Pocket Universe, Wallet Guard, Hypernative Wallet Protect) are the standard defence. Drainer losses fell 83% in 2025, which some attribute partly to these tools. Protocols can still play a small role by screening front-end compromises and the approval or permit flows of their own token.

### Cited Findings
- Scam Sniffer 2025 annual figures (EVM chains only):
  - Drainer and phishing losses were about $83.85M, down about 83% from about $494M in 2024, across about 106,106 victims.
  - Only 11 incidents exceeded $1M, against 30 in 2024. The average loss was about $790 per victim.
  - Scam Sniffer says the ecosystem is still active.
  - [KuCoin summary of Scam Sniffer](https://www.kucoin.com/news/flash/2025-crypto-phishing-losses-drop-83-to-83-85m-drainer-ecosystem-remains-active); [CoinCentral](https://coincentral.com/scam-sniffer-crypto-phishing-losses-fall-to-83m-in-2025/)
- The largest single 2025 phishing theft was about $6.5M, from one Permit signature. Permit and Permit2 approvals made up about 38% of losses in the largest cases. — [CyberSecurityNews](https://cybersecuritynews.com/crypto-wallet-drainer-malicious-approvals/); [Criptolog](https://www.criptolog.com/investing/crypto-hack-losses-plunge-in-december-even-as-a-few-mega-scams-dominate-the-damage/)
- Some outlets credit wallet warnings and transaction simulation for the decline. This is commentary, not causal evidence. — [TrustSwap](https://trustswap.com/arc/wallet-drainers)
- Blockaid in Coinbase Wallet (about 5 months, early 2024): about 800k connections to malicious dApps blocked from 114M transactions and dApp connections scanned, and "over $75M saved". The dollar figure was computed from warning screens shown, so it is a vendor or partner estimate. — [The Block](https://theblock.co/post/282230/coinbase-wallet-blockaid-75-million-usd)
- Blockaid in MetaMask:
  - In the beta, 576k users opted in and more than 30k malicious transactions were prevented.
  - Alerts became on by default in Feb 2024, across several chains.
  - About 100 compromised dApp front-ends were hit while opted-in users were protected, with about $1.15M preserved.
  - Simulation runs locally for privacy.
  - [Fortune, 20 Feb 2024](https://fortune.com/crypto/2024/02/20/leading-crypto-wallet-metamask-rolls-out-real-time-security-alerts-after-really-encouraging-beta-phase/); [MetaMask support](https://support.metamask.io/stay-safe/safety-in-web3/using-transaction-security-providers-to-protect-yourself-from-scams)
- Hypernative extended its enterprise screening to individual wallets ("Wallet Protect"), a sign that vendors see user-side screening as a separate product. — [Hypernative](https://www.hypernative.io/insights/blog/hypernative-expands-enterprise-grade-threat-prevention-to-individual-wallet-users-with-wallet-protect)
- Wallet simulators have their own weakness, the "red pill" attack (ZenGo, 2023):
  - Malicious contracts can detect simulation, for example a null `COINBASE` value, and behave benignly while simulated.
  - Coinbase Wallet, Rabby, Blowfish, Pocket Universe and Fire were affected. No in-the-wild use was found.
  - [ZenGo](https://zengo.com/?p=32399); [Tenderly mitigation](https://blog.tenderly.co/how-to-protect-wallet-users-from-the-red-pill-attack/)

### Inferences
- A "Cloudflare for smart contracts" sold to protocols should not lead with drainer protection. Buyers already get that free from their users' wallets. The protocol-side hook that makes sense is narrow: screening the protocol's own front-end and deployment pipeline, and its token's permit and approval paths.
- The 83% fall in drainer losses together with more than $1B in H1 2026 hack losses dominated by key compromise suggests where the money is. In 2026 the attack surface with large losses is protocol infrastructure and admin keys, not end-user phishing.

### Gaps
- No 2025-2026 Blockaid, Wallet Guard or Pocket Universe statistics were found. The figures above date from 2024.
- No independent measurement of wallet-warning precision, or of how often users click through warnings.

## 4. Failure modes of firewalls: liveness, latency, censorship, signer keys, attestation bypass, griefing, composability, governance capture, regulation

### Takeaway
Every in-path firewall adds a new trusted component. That means an off-chain signer or operator set, an admin who can change policy, and a service whose outage either freezes the protocol (fail-closed) or removes protection (fail-open). The one public audit of an on-chain firewall (OpenZeppelin on Ironblocks, the predecessor of Venn, 2024) found several problems: a single centralized signer shared by all customers, a high-severity signature-replay bug, a policy admin able to unsubscribe protection just before a transaction, and breakage with meta-transactions, bundlers and nested calls. Circuit-breaker standards (ERC-7265) drew criticism for griefing and DoS. Sequencer-level screening (Forta on rollups) has moved toward sanctions and compliance, which feeds the censorship critique.

### Cited Findings

**Signer and admin keys as attack surface, and centralization:**
- OpenZeppelin audited the Ironblocks on-chain firewall (audit 5-27 Feb 2024, published 26 Mar 2024). Findings:
  - A `SIGNER_ROLE` signs ordered call sequences off-chain, each with an expiry. Ironblocks said this role "could be centralized and held by them" at first. The audit notes "There is only one SIGNER who needs to sign hashes for all consumers, all tx.origin, and all calls."
  - High-severity signature replay (resolved): a shared signer and nonces starting at 0 let "a user reuse the same signature across each different policy instance".
  - A malicious consumer admin can unsubscribe a protection policy just before a user's transaction.
  - A disapproved (compromised) policy keeps running on existing consumers until each one removes it.
  - `safeFunctionCall` lets anyone reach approved targets with the consumer's own permissions, which can expose approvals the consumer holds.
  - A front-running DoS exists on `safeFunctionCall`.
  - `staticCallCheck` can be bypassed with a low-level call.
  - [OpenZeppelin audit](https://www.openzeppelin.com/news/ironblocks-onchain-firewall-audit)
- With Venn's dApp SDK, the front-end calls `approve()` to get a signed transaction from Venn. "Unsigned calls to protected protocols will revert." — [Venn dApp SDK README](https://unpkg.com/@vennbuild/venn-dapp-sdk@0.8.8/README.md)
- The Kinto integration guide: "transactions need to be approved via Venn Network before they can be submitted on chain", through a hosted `/sign` endpoint. The firewall is opt-in per contract and can be removed with a script. — [Kinto docs: Firewall (Venn)](https://docs.kinto.xyz/kinto-the-modular-exchange/building-on-kinto/tools/firewall-venn)
- A circuit breaker is "useless against internal rug pulls" because the controlling team can switch it off. — [Cointelegraph on ERC-7265](https://cointelegraph.com/learn/erc-7265-eth-token-standard-for-defi-security)

**Composability:**
- OpenZeppelin warns that `tx.origin` "can represent a third-party entity, a trusted forwarder, or a bundler", so meta-transactions and account abstraction break firewall assumptions. Nested protected calls can trigger `NonReentrantPolicy` reverts. — [OpenZeppelin audit](https://www.openzeppelin.com/news/ironblocks-onchain-firewall-audit)
- An academic survey notes that DeFi "Money Lego" stacking means risk can arrive through other protocols. — [Survey arXiv 2206.11821](https://arxiv.org/pdf/2206.11821)

**Liveness and latency:**
- Forta claims 99.99% uptime in 2025 and latency under 10 ms at p95. Its docs elsewhere say under 60 ms. — [Forta 2025 review](https://forta.org/blog/forta-2025-a-breakout-year-for-on-chain-risk-management-infrastructure); [Forta Docs](https://docs.forta.network/en/latest/forta-firewall-security-screening/)
- The Forta docs, Venn docs and Kinto/Venn guide I read do **not** say what happens when the screening service is unavailable, whether it fails open or closed. — [Forta Docs](https://docs.forta.network/en/latest/forta-firewall-security-screening/); [Venn docs](https://docs.venn.build/); [Kinto docs](https://docs.kinto.xyz/kinto-the-modular-exchange/building-on-kinto/tools/firewall-venn)

**Griefing and DoS through forced triggers or false positives:**
- Zellic's audit of a circuit breaker found that "anyone with sufficient capital can hold funds hostage, transferring large amounts in order to trigger the Circuit Breaker". — [Zellic report](https://reports.zellic.io/publications/yeet/sections/circuitbreaker-complexity-introduces-unnecessary-attack-surfaces-circuitbreaker-complexity)
- A co-author of ERC-7265 acknowledged that a "false positive" could in theory amount to a denial-of-service attack on a protocol. — [Blockworks](https://blockworks.co/news/defi-circuit-breaker-stop-hacks)

**Simulation-versus-execution divergence (attestation bypass):**
- In ZenGo's red pill attack, contracts detect simulator artefacts and act benignly while simulated, then maliciously on-chain. Security commentator Jeff Williams doubted tools can reliably detect every possible red pill. — [ZenGo](https://zengo.com/?p=32399); [TechTarget](https://www.techtarget.com/cybersecurity/news/365533432/ZenGo-finds-transaction-simulation-flaw-in-Coinbase-others)
- FinDet lists proxy contracts that delegate malicious logic to another contract as a likely evasion. — [FinDet](https://arxiv.org/html/2509.18934v1)
- In the Ironblocks firewall, approvals carry an expiry. `approveCallsViaSignature` can overwrite approved calls that have not yet run when approvals and executions fall out of sync. — [OpenZeppelin audit](https://www.openzeppelin.com/news/ironblocks-onchain-firewall-audit)

**Censorship, permissioned DeFi and regulation:**
- An ethresear.ch post (24 Apr 2025) criticises sequencer-level screening by Forta, Ironblocks and Blockaid:
  - Main motives are compliance and revenue, with vendor conflicts of interest.
  - The operator, not the asset owner, defines what counts as malicious.
  - False positives "can be exceptionally destructive".
  - It does not solve L1.
  - [ethresear.ch](https://ethresear.ch/t/centralized-sequencer-security-vs-on-chain-trust-networks/22208)
- Forta's Dec 2025 review lists compliance modules (sanctions, OFAC one-hop screening, allow and block lists) first. In Aug 2026 Ink (Kraken's L2) became the first OP Enterprise chain to use Forta to screen for sanctioned addresses and enforce a freeze list at the sequencer. — [Forta 2025 review](https://forta.org/blog/forta-2025-a-breakout-year-for-on-chain-risk-management-infrastructure); [Forta on OP Enterprise](https://forta.org/blog/forta-firewall-on-op-enterprise-a-sequencer)
- Hypernative's "Firewall" pushes risk flags on-chain, including "sanctions list verification at the smart contract level". — [Hypernative Screener listing](https://web3connect.com/product/hypernative-screener-kycaml-address-risk-intelligence-hypernative)
- After the Bitget hack (24 Sep 2026, about $387.5M), Bitget asked THORChain to block attacker addresses and THORChain declined. A contributor argued that "if THORChain were able to block specific stolen funds, it would not be permissionless". NEAR Intents' SHIELD layer did intercept flows. — [Cointelegraph Magazine](https://cointelegraph.com/magazine/furious-debate-about-thorchain-vs-near-shows-idealism-has-limits); [crypto.news](https://crypto.news/near-intents-says-it-stopped-50m-bitget-laundering-bid/)
- On 20 Apr 2026 the Arbitrum Security Council froze 30,766 ETH (about $71M) tied to the KelpDAO exploit, by 9 of 12 votes. Critics called a 12-member council acting without a full governance vote a centralization risk. — [CoinDesk](https://www.coindesk.com/markets/2026/04/21/arbitrum-freezes-usd71-million-in-ether-tied-to-kelp-dao-exploit); [Phemex](https://phemex.com/blogs/arbitrum-freezes-71m-eth-kelp-hacker-centralization-debate)

### Inferences
- **Fail-closed or fail-open is the central design choice.** With a Venn-style "unsigned calls revert" design, the off-chain signer is a liveness dependency, and an outage freezes the protected functions. Any bypass path, such as a timeout or a governance override, is itself an attack path. Forta's 99.99% uptime claim still allows about 52 minutes of downtime a year.
- **A compromised firewall signer cannot by itself steal funds.** It can only approve transactions the protocol would have allowed without a firewall. The real risks come from extra powers given to the firewall: `safeFunctionCall`-style executors, pause rights, or a policy admin who can unsubscribe protections. These turn the firewall into a new privileged actor. The design rule is to keep the firewall subtractive only: it may block, never act.
- **Composability:** a signer-attestation design breaks every caller that does not go through the protocol's front-end SDK. That includes DEX aggregators, other protocols' contracts, ERC-4337 bundlers, keepers, liquidators and arbitrageurs. Whitelisting known integrators re-creates a permissioned system. Screening only "sensitive" functions such as large withdrawals, admin calls or oracle updates limits the damage.
- **Time-of-check vs time-of-use:** an attestation computed against block N state can be executed in block N+k against different state. An attacker can get approval for a benign-looking transaction, then change state in the same block, for example by front-running their own approved call with a manipulation transaction or by upgrading a proxy. Approvals should therefore be bound to a short deadline and, where possible, to state preconditions. On-chain invariant checks evaluated at execution time avoid this class entirely.
- **Griefing:** if detection triggers an automatic protocol-wide pause rather than a per-transaction revert, anyone able to produce a detector-triggering transaction can halt the protocol at will. Per-transaction blocking contains the harm to the attacker's own transaction.
- **Regulatory pull:** once a protocol can block transactions, it may be pressed to use that power for sanctions or freeze requests. The vendors' shift to OFAC modules and the THORChain/NEAR and Arbitrum freeze debates show this pull is already real in 2026.

### Gaps
- I found no documented incident in which a firewall signer key was compromised, or a firewall outage froze a protocol.
- I found no public data on the gas overhead of Venn, Forta or Hypernative on-chain checks.
- I found no explicit Forta or Venn documentation of their fail-open or fail-closed behaviour.

## 5. Adversarial adaptation: how attackers evade detection

### Takeaway
Attackers moved to private order flow (56% of Ethereum attacks in 2022-2024, 78% by H2 2023), which defeats public-mempool front-running defences. Detectors that look at attacker contracts can be evaded by verifying source, padding nonces, funding through KYC exchanges, obfuscating control flow, using proxies, or deploying and attacking in the same transaction. Simulators can be fooled with environment checks ("red pills"). The biggest 2026 thefts sidestepped transaction screening entirely through long social-engineering campaigns and key or infrastructure compromise.

### Cited Findings
- 80 of 142 Ethereum attacks (56.3%) in LookAhead's dataset used private mempool services, rising from 44.4% in H1 2022 to 77.8% in H2 2023. — [LookAhead](https://arxiv.org/html/2401.07261v6)
- More than 60% of attacks had a gap of at least 100 s between attacker-contract deployment and the first attack transaction. In LookAhead's live run, only 2 attacks deployed and attacked in the same block. Attackers who batch deployment and attack into one transaction are outside LookAhead's threat model. — [LookAhead](https://arxiv.org/html/2401.07261v6)
- Evasion vectors shown or listed in research:
  - In FinDet's re-evaluation, setting the verified-source feature on adversarial contracts raised LookAhead's FNR from 0.51 to 0.565 and Skyeye's from 0.235 to 0.325.
  - Nonce padding with benign transactions.
  - Delegating malicious logic through proxies.
  - Code obfuscation that changes the control-flow graph.
  - Funding from KYC exchanges instead of Tornado.
  - [FinDet](https://arxiv.org/html/2509.18934v1); [LookAhead](https://arxiv.org/html/2401.07261v6)
- Detectors degrade on unseen attack types: LookAhead balanced accuracy 0.67 and Skyeye 0.74-0.75 on held-out classes. — [FinDet](https://arxiv.org/html/2509.18934v1)
- Simulation evasion through red pills. — [ZenGo](https://zengo.com/?p=32399)
- Drift (1 Apr 2026, about $285M; estimates range from $136M to $285M):
  - No smart-contract bug was involved.
  - Attackers used Solana durable nonces to pre-sign admin transactions weeks ahead, then took over the Security Council's admin powers.
  - They drained about 20 vaults with 31 withdrawals in about 12 minutes.
  - Drift tied it to a roughly 6-month social-engineering operation by suspected DPRK actors.
  - [Halborn](https://www.halborn.com/blog/post/explained-the-drift-hack-april-2026); [The Block](https://www.theblock.co/post/396361); [The Hacker News](https://thehackernews.com/2026/04/drift-loses-285-million-in-durable.html)
- KelpDAO (18 Apr 2026, about $292M rsETH): two LayerZero-hosted RPC nodes were compromised to feed forged data to a 1-of-1 DVN while returning truthful data to other systems. — [Chainalysis](https://www.chainalysis.com/blog/kelpdao-bridge-exploit-april-2026/)
- TRM reports that smart-contract exploits in H1 2026 increasingly chain multiple manipulations into one exploit. — [TRM H1 2026](https://trmlabs.com/resources/blog/h1-2026-crypto-hacks-reach-record-high-as-losses-fall-below-usd-1-billion)
- After the Balancer exploit (3 Nov 2025), copycat transactions emerged quickly and the attack spread across chains and forks. — [BlockSec Balancer analysis](https://blocksec.com/blog/balancer-v2-incident-a-rounding-inconsistency-breaks-the-invariant-and-propagates-across-chains)
- Alhaidari et al. argue that off-chain monitors and attacker-contract detection cannot stop exploits that use private relays or act within one block. — [arXiv 2510.16024](https://arxiv.org/abs/2510.16024)

### Inferences
- Any detector that is public or queryable becomes an oracle attackers can test against. A firewall exposed as a signing API (Venn-style `/sign`) lets attackers iterate their payload until it is approved, at no cost and without revealing themselves. Rate limits, approval tied to identity, and keeping some checks private help, at the price of more friction for users.
- The advance warning between attacker-contract deployment and exploit (minutes in Euler and Kinetic) is shrinking as attackers learn that deployment-time detectors exist. In-transaction invariant enforcement does not depend on that window.
- Attackers adapt toward "authorized" paths: admin keys, cross-chain messages, governance votes. A protocol firewall therefore needs to screen privileged functions as well, such as admin upgrades, oracle and config changes and bridge mints. Guards here are time locks plus anomaly checks, not just flags on the user-facing actions.

### Gaps
- No public data found on attackers deliberately probing a commercial firewall or detector before an attack, beyond the academic threat models.
- No measurement found of how often 2025-2026 exploits deploy and execute in a single transaction.
- AI-assisted exploit generation by attackers was not covered by the sources I reached.

## 6. Adoption barriers and business viability

### Takeaway
Top DeFi DAOs buy *monitoring and incident response* (Hypernative, Forta signals, Cyvers, OpenZeppelin), not in-path firewalls that can veto user transactions. I found no Aave, Compound or Uniswap governance proposal to put a blocking firewall in the transaction path. Firewall vendors have mostly moved to (a) rollup or sequencer-level screening sold to chains, with emphasis shifting toward sanctions and compliance (Forta), (b) monitoring with automated pause hooks (Hypernative), or (c) acquisition by compliance firms (Hexagate by Chainalysis, Dec 2024). Barriers are composability breakage, centralization optics, liveness risk, re-audit and upgrade cost for immutable contracts, unclear accuracy, and a loss mix in which code exploits are a minority of value.

### Cited Findings
- **Procurement looks like monitoring, not firewalls:**
  - Olympus DAO voted unanimously (Mar 2024) to renew Hypernative for real-time monitoring and "proactive threat prevention". — [Hypernative on Olympus](https://www.hypernative.io/insights/blog/why-olympus-dao-chose-hypernative-to-address-its-evolving-security-needs)
  - Balancer DAO funded Hypernative as "security advisor" (BIP-456) and renewed it (BIP-775). — [BIP-456](https://forum.balancer.fi/t/bip-456-funding-hypernative-as-balancer-security-advisor/5244); [BIP-775](https://forum.balancer.fi/t/bip-775-fund-hypernative-security-services-renewal/6329)
  - stake.link's SLURP-21 proposed Hypernative at $25,000 a year. — [stake.link forum](https://talk.stake.link/t/slurp-21-proposal-to-procure-hypernative-services-for-enhanced-security-and-monitoring/162)
  - Compound's Security Service Provider RFP responses mention "Forta + OSINT integrations" and Hypernative alongside the bidders. — [Compound SSP RFP](https://www.comp.xyz/t/request-for-proposal-rfp-compound-dao-security-service-provider-ssp/6955)
- **Forta has repositioned at the chain level:**
  - The Dec 2025 review names only chains (Kraken Ink, Celo, Plume) and RaaS partners (Conduit, Gelato, Gateway, QuickNode).
  - It names no protocol integrating at the contract level and says integration "does not require any dev work".
  - Compliance modules are listed first.
  - [Forta 2025 review](https://forta.org/blog/forta-2025-a-breakout-year-for-on-chain-risk-management-infrastructure); [Forta on OP Enterprise (Aug 2026)](https://forta.org/blog/forta-firewall-on-op-enterprise-a-sequencer)
- **Venn and Ironblocks:** 45 launch partners at testnet (around 2024) and a claimed "over $2 million in hacks" prevented in one year. I found no 2025-2026 evidence of a top-20 DeFi protocol integration. — [Venn testnet](https://www.venn.build/blogs/venn-network-launches-testnet-to-proactively-secure-transactions); [Venn docs](https://docs.venn.build/)
- **Consolidation:** Chainalysis acquired Hexagate on 19 Dec 2024. Terms were undisclosed, with industry estimates around $60M. Hexagate's total prior funding was about $8.6M. CEO Jonathan Levin said Chainalysis needed to expand "beyond investigations and into prevention". — [Decrypt](https://decrypt.co/297729/chainalysis-scoops-up-blockchain-security-firm-hexagate-amid-surge-in-crypto-hacks); [Ynet](https://www.ynetnews.com/business/article/s1yadtlhkx); [CB Insights](https://www.cbinsights.com/company/hexagate/financials)
- **Loss mix:** DeFi exploit losses have fallen 74% from their 2022 peak ($2.62B to $680.3M, per Immunefi). Key and infrastructure compromise drove about 76% of H1 2026 value. — [The Block/Immunefi](https://www.theblock.co/post/407707); [TRM](https://trmlabs.com/resources/blog/h1-2026-crypto-hacks-reach-record-high-as-losses-fall-below-usd-1-billion)
- **Ideological pushback:**
  - The ethresear.ch critique frames vendor-run screening as driven by compliance and revenue. — [ethresear.ch](https://ethresear.ch/t/centralized-sequencer-security-vs-on-chain-trust-networks/22208)
  - The THORChain refusal shows some protocols reject blocking as incompatible with being permissionless. — [Cointelegraph Magazine](https://cointelegraph.com/magazine/furious-debate-about-thorchain-vs-near-shows-idealism-has-limits)
  - 2026 commentary describes a drift toward "permissioned DeFi" tiers. This is opinion content. — [Smart Liquidity Research](https://smartliquidity.info/2026/04/03/permissioned-defi-the-quiet-shift-reshaping-open-finance/)
- **ERC-7265:** its proposers acknowledged it is "not suitable for every protocol" and opt-in, and must balance protection against false positives. — [Cointelegraph](https://cointelegraph.com/news/defi-circuit-breaker-could-cut-hack-losses-by-seventy-percent)

### Inferences
- Large blue-chip protocols (Aave, Compound, Uniswap) have immutable or slowly governed core contracts and deep integrator ecosystems. A veto layer would need a governance vote, a re-audit, and integrator coordination, and would carry reputational cost from censorship. The value proposition is strongest for new or smaller protocols, upgradeable contracts, RWA or permissioned venues, and app-chains. Forta's move to rollups and RWA chains (Plume) is consistent with this.
- Positioning the founder's product as *monitoring plus automatic, narrowly scoped protective actions* fits observed demand better than an in-path veto on every user transaction. Such actions include pausing a specific market, rate-limiting outflows, and invariant reverts on sensitive functions. The founder already has a monitor, so this path builds on it.
- Pricing data point: about $25k a year for a mid-size DAO's monitoring subscription (stake.link). In-path firewalls would need to justify a premium against that anchor.

### Gaps
- I found no Aave, Compound, Uniswap or Arbitrum DAO forum thread proposing or rejecting an in-path firewall such as Venn or Forta at contract level. Direct forum searches could confirm this.
- I found no documented case of a protocol publicly *removing* a firewall.
- No revenue or ARR data for Venn, Forta Firewall, Hypernative or BlockSec Phalcon. I also found no 2025-2026 funding details for Hypernative or Blockaid.

## 7. Real incidents where monitoring or firewalls succeeded or failed (dates and amounts)

### Takeaway
The recurring pattern: detection often fires minutes before or during the exploit, but losses are avoided only when an automated, pre-wired response exists (front-run rescue, automated pause or in-path block). Manual multisig responses are too slow. Successes are mostly small to mid-size, $0.5M-$5M saved per case, and all are vendor-reported. The 2025-2026 nine-figure losses were key, infrastructure or novel-math exploits that transaction screening did not or could not stop. Chain or app-level interception (Arbitrum freeze, NEAR SHIELD) recovered only a fraction.

### Cited Findings

**Successes (vendor-reported):**
- **Loot DAO:** BlockSec Phalcon blocked a malicious governance proposal to drain 477 ETH (about $1.2M). Undated on the page. — [BlockSec Loot](https://blocksec.com/blog/how-phlacon-block-helped-loot-block-1-m-usd-hack)
- **Paraspace:** a BlockSec front-run rescue saved about 2,906 ETH (about $5M). **Saddle Finance:** about $3.8M rescued. — [BlockSec Paraspace](https://blocksec.com/blog/blocked-paraspace-attack-industry-s-most-important-block-that-rescued-5-000-000); [BlockSec Saddle](https://blocksec.com/blog/blocked-saddle-finance-attack-industry-s-first-influential-blocking-to-rescue-3-800-000)
- **Kinetic Market** (Flare, 31 Oct 2024): Hypernative alerted at 08:26:02 UTC, before the first hack transaction. Kinetic paused the market shortly after, saving about $5M. The pause was not yet fully automated. — [Hypernative](https://www.hypernative.io/insights/blog/how-kinetic-stopped-a-hack-and-saved-5m-with-hypernative)
- **Numa Money** (Arbitrum, 18 Apr 2025, $506K exploit): Hypernative says it detected the exploit about 7 minutes before execution. — [Hypernative](https://www.hypernative.io/insights/blog/hypernative-detection-506k-exploit-of-numa-money-on-arbitrum)
- **NEAR Intents SHIELD** after the Bitget hack (24 Sep 2026, about $387.5M stolen):
  - It flagged more than $50M of attempted laundering flows.
  - It froze only about $503K during execution, and about $166K passed before detection.
  - It cannot freeze wallets or reverse completed transactions.
  - Figures are NEAR's own.
  - [crypto.news](https://crypto.news/near-intents-says-it-stopped-50m-bitget-laundering-bid/); [Bankless](https://www.bankless.com/read/near-stopped-bitget-s-hackers-without-breaking-privacy)

**Detection without prevention:**
- **Euler Finance** (13 Mar 2023, $197M): Forta bots fired 2-10 min before the exploit, but a multisig manual pause was too slow. Forta concluded an automated "emergency shutoff valve" was needed. — [Forta](https://forta.org/blog/detecting-a-197-million-hack-before-exploitation-euler-finance-hack-retrospective)
- **Olympus DAO bond exploit:** Forta flagged it before it happened, but the drain went through. Forta said human intervention might not have prevailed and argued for circuit breakers. The hacker later returned the funds. — [Cryptonews](https://cryptonews.net/news/security/14961215/)
- **Cork Protocol** (28 May 2025): the Hypernative alert came about 4 minutes *after* the exploit and the team paused the vault. Post-incident, Cork said it planned to build its own monitoring as well. — [Cork post-mortem](https://www.cork.tech/blog/post-mortem)
- **Radiant Capital** (Oct 2024): the attack used compromised signing devices and was undetectable in the Safe UI and Tenderly simulation during signing. — [Radiant post-mortem](https://medium.com/@RadiantCapital/radiant-post-mortem-fecd6cd38081)

**Failures or misses:**
- **Balancer V2** (3 Nov 2025):
  - Cause: a rounding error in the Stable Pool "exact out" swap path.
  - Losses: about $94.8M per Balancer's post-mortem, $120M+ including forks (OpenZeppelin), $128M (Check Point).
  - Copycats followed quickly across chains.
  - Berachain validators halted the chain and hard-forked, and $19.3M was recovered by a white-hat counter-exploit.
  - Balancer had funded Hypernative security services through BIP-456 and BIP-775. Whether they were active on 3 Nov 2025 was not verified.
  - [Balancer post-mortem](https://medium.com/balancer-protocol/nov-3-exploit-post-mortem-51dcbeb6b020); [OpenZeppelin](https://www.openzeppelin.com/news/understanding-the-balancer-v2-exploit); [Check Point](https://research.checkpoint.com/2025/how-an-attacker-drained-128m-from-balancer-through-rounding-error-exploitation/); [BlockSec](https://blocksec.com/blog/balancer-v2-incident-a-rounding-inconsistency-breaks-the-invariant-and-propagates-across-chains); [DappRadar](https://dappradar.com/blog/balancer-exploit-november-2025); [BIP-775](https://forum.balancer.fi/t/bip-775-fund-hypernative-security-services-renewal/6329)
- **Kinto K token** (Arbitrum, 10 Jul 2025, about $1.55M):
  - Cause: a backdoor in an ERC-1967 proxy.
  - Venn, Dedaub and SEAL 911 had quietly coordinated patches across "thousands of vulnerable contracts" after tracking the flaw for months, but Kinto "slipped between the cracks". There were about 12 hours between disclosure and attack.
  - Kinto, which had published Venn firewall integration docs for its chain, announced its shutdown on 7 Sep 2025.
  - [Rekt](https://rekt.news/just-bad-luck); [The Block](https://www.theblock.co/amp/post/369731/ethereum-layer-2-kinto-shuts-down-in-wake-of-1-6-million-july-exploit); [Kinto docs](https://docs.kinto.xyz/kinto-the-modular-exchange/building-on-kinto/tools/firewall-venn)
- **Drift** (1 Apr 2026, about $285M): an admin and Security Council takeover through pre-signed durable-nonce transactions. No contract bug. — [Halborn](https://www.halborn.com/blog/post/explained-the-drift-hack-april-2026)
- **KelpDAO** (18 Apr 2026, about $292M):
  - Cause: forged cross-chain messages through compromised RPC nodes feeding a 1-of-1 DVN.
  - The Arbitrum Security Council later froze 30,766 ETH (about $71M) after the fact.
  - [Chainalysis](https://www.chainalysis.com/blog/kelpdao-bridge-exploit-april-2026/); [CoinDesk](https://www.coindesk.com/markets/2026/04/21/arbitrum-freezes-usd71-million-in-ether-tied-to-kelp-dao-exploit)
- **Governance attack wave (2026):** an aggregator relaying a Hypernative report describes a "$53.5M attack wave" following a buy-votes, write-proposal, win-vote, execute pattern. Not verified against the primary source. — [GitHub digest (aggregator)](https://github.com/Ricosworks1/governance-research-reports/releases/tag/governance-dao-voting-defense-week-20261020)

### Inferences
- The documented "saves" ($0.5M-$5M each) are one to two orders of magnitude smaller than the misses ($95M-$292M). The misses fall into classes that function-level transaction screening does not address well: key compromise, cross-chain message forgery, and novel math bugs at scale.
- The detect-then-pause model depends on a minutes-long window: Euler 2-10 min, Kinetic about 6 min from staging to alert, Numa about 7 min. Cork, with its alert 4 min after the exploit, shows the model fails when the attack is atomic or fast. In-transaction invariant reverts are the only pattern that works with zero warning.
- Balancer is the key lesson for an invariant-based design. The exploit broke a pool invariant through rounding, so a per-transaction invariant guard on pool value-per-share could plausibly have reverted it and its copycats. This is untested here.

### Gaps
- No independent verification exists for any vendor "save" figure.
- I could not confirm whether Hypernative or another monitor alerted on Balancer (3 Nov 2025) and with what lead time.
- I could not confirm whether Kinto's K token contract was actually behind the Venn firewall.
- Search results mentioned that Forta flagged the Team Finance (2022) exploit contract about 1 hour early with no subscriber acting on it. The primary source was not retrieved.
- 2026 incidents where an in-path contract-level firewall (Venn, Forta, Hypernative on-chain) actively blocked an exploit could not be found.
