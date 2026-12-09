# Wallet-only login, on-chain finding registries, and hackathon feasibility for BreachZero (as of 2026-11-28)

Scope note: These notes come from web research done on 2026-11-28 plus a look at the BreachZero repo. The repo uses React ^19.3.1, Vite ^8.3.8, TypeScript ^7.0.2, Tailwind 4 and react-router 7 on the web side, and Python >=3.11 with `web3>=7.0`, `pydantic>=2.7` and `fastapi>=0.115` on the backend. Version numbers are the ones the sources showed when fetched. Several ethglobal.com pages returned HTTP 403, so some prize details rest on search snippets only. Those places are flagged.

## 1. Sign-In with Ethereum: best practice, Python backend verification, smart wallets / EIP-7702, frontend kits, and the quickest path for React 19 + Vite + FastAPI

### Takeaway
The quickest robust stack is RainbowKit 2.2.x on wagmi v2 + viem. Use RainbowKit's custom `AuthenticationAdapter` to call two FastAPI endpoints (`/auth/nonce`, `/auth/verify`). On the backend, verify with siwe-py (`pip install signinwithethereum`, imported as `siwe`) and pass it a web3 provider so that ERC-1271 and ERC-6492 smart-wallet signatures also verify. RainbowKit has listed React 19 support since 2.2.2. Its changelog shows only wagmi 2.x compatibility, so do not upgrade to wagmi v3 if you use RainbowKit.

### Cited Findings
**Protocol and nonce/session best practice**
- SIWE is the EIP-4361 standard. Best practice is a fresh random nonce for every attempt, server-side tracking of used nonces to prevent replay, and always verifying the signature on the backend — [Coinbase CDP: signInWithEthereum capability](https://docs.cdp.coinbase.com/coinbase-wallet/reference/core/capabilities/signInWithEthereum)
- siwe-py leaves replay protection to the caller: the server must issue a single-use nonce, pass it to `verify`, and consume it on success. siwe-py itself has no documented `generate_nonce` helper — [signinwithethereum/siwe-py README](https://github.com/signinwithethereum/siwe-py)

**Python backend (siwe-py / web3.py)**
- siwe-py is a Python implementation of EIP-4361. It installs with `pip install signinwithethereum`, imports as `siwe`, and is licensed Apache-2.0/MIT. The README says it has not had a formal security audit — [siwe-py README](https://github.com/signinwithethereum/siwe-py)
- API: `SiweMessage.from_message(message=...)` parses the message, and `SiweMessage` is a pydantic `BaseModel`. `verify(signature, domain, nonce, uri, chain_id, strict, provider)` checks structure, the EIP-191 signer and time validity. `strict=True` requires domain, uri, chain_id and nonce. The exceptions are `ExpiredMessage`, `DomainMismatch`, `NonceMismatch`, `InvalidSignature` and `VerificationError` — [siwe-py README](https://github.com/signinwithethereum/siwe-py)
- With a web3 `provider`, siwe-py first tries EOA recovery, then calls on-chain `isValidSignature` (ERC-1271). It verifies ERC-6492-suffixed signatures from undeployed wallets via `eth_call`. The provider's chain ID must match the message's `chain_id`. The library only verifies and never deploys the wallet — [siwe-py README](https://github.com/signinwithethereum/siwe-py)
- The older PyPI name is `siwe` (releases 0.1.x–2.1.1), and its 1.0.1 page listed "support for contract wallets" as a TODO. The newer distribution is `signinwithethereum` (5.0.1 seen on a CERN PyPI mirror) — [PyPI siwe 1.0.1](https://pypi.python.org/pypi/siwe/1.0.1); [signinwithethereum 5.0.1 mirror](https://simple-repository.app.cern.ch/project/signinwithethereum)

**Smart-contract wallets, ERC-6492, EIP-7702**
- Coinbase/Base Account SIWE: the `signInWithEthereum` capability works only with `wallet_connect`, not `eth_requestAccounts`. Its parameters are `nonce` and `chainId` (hex, e.g. `0x2105` = Base mainnet), and it returns `{message, signature}`. The docs say to verify with viem `verifyMessage`, which handles ERC-6492-wrapped signatures from undeployed smart wallets automatically. Packages: `@base-org/account` (`createBaseAccountSDK`) and `@base-org/account-ui/react` (`SignInWithBaseButton`) — [CDP signInWithEthereum](https://docs.cdp.coinbase.com/coinbase-wallet/reference/core/capabilities/signInWithEthereum)
- The old Base Smart Wallet SIWE guide page now says the Base Account SDK docs moved to Coinbase Developer Platform as the "Coinbase Wallet SDK", with the package still `@base-org/account`. The same page says OnchainKit is retired and recommends building directly with wagmi + viem — [docs.base.org SIWE guide (redirect notice)](https://docs.base.org/identity/smart-wallet/guides/siwe). Only this one page showed the notice; I could not confirm its date.
- viem's `verifySiweMessage(message, signature, address?, domain?, nonce?, scheme?, time?, blockTag?/blockNumber?/blockHash?)` returns a boolean. The block parameters are used to check whether a Smart Contract Account is deployed. viem also ships `createSiweMessage` and `generateSiweNonce` — [viem verifySiweMessage](https://viem.sh/docs/siwe/actions/verifySiweMessage)
- A viem v3 docs search snippet describes SIWE verify as supporting "Smart Contract Accounts (ERC-1271/6492/8010) and Externally Owned Accounts". I saw this only in the snippet and did not fetch the page — [v3.viem.sh siwe verify](https://v3.viem.sh/docs/actions/public/siwe/verify)
- EIP-7702: a delegated EOA has code, so verifiers should call ERC-1271 `isValidSignature` instead of plain `ecrecover`. Raw ECDSA bytes may not match what the delegate contract expects, so verification can fail — [Privy: ERC-1271 signatures](https://docs.privy.io/recipes/evm/erc-1271-signatures)
- The ERC-7913 draft describes the same branch: use ERC-1271 if the address has code, otherwise `ecrecover` — [EIP-7913](https://eips.ethereum.org/EIPS/eip-7913)
- The ERC-8010 draft (pre-delegated signature verification) lets verifiers simulate a delegation and validate it before it is on-chain. It is still a proposal — [Ethereum Magicians ERC-8010](https://ethereum-magicians.org/t/erc-8010-pre-delegated-signature-verification/25201)
- There is no standardized way for dApps to request EIP-7702 authorizations directly — [ethereum.org EIP-7702](https://ethereum.org/nb/roadmap/pectra/7702/)
- An IACR preprint, DelegProof (ePrint 2026/2060), describes an "ERC-1271 substitution" attack involving delegated accounts. It is not peer-reviewed — [IACR ePrint 2026/2060](https://eprint.iacr.org/2026/2060)

**Frontend kits and React 19 / wagmi v3 compatibility**
- RainbowKit's latest changelog entry is 2.2.11, which renames the Base connector to canonical `base` (the `baseAccount`/`coinbaseWallet` aliases still work) and lets `AuthenticationAdapter.createMessage` return a Promise, so a SIWE message can be built server-side. Other entries: 2.2.9 made `baseAccount` replace `coinbaseWallet` in the default list, 2.2.6 added paymaster and sub-account options to `coinbaseWallet`, and 2.2.2 added "Support for React 19" — [RainbowKit CHANGELOG](https://github.com/rainbow-me/rainbowkit/blob/main/packages/rainbowkit/CHANGELOG.md)
- RainbowKit 2.2.0 added ERC-1271/ERC-6492 verification support and deprecated the `siwe`/`ethers` peer dependencies in favour of `viem/siwe` (`createSiweMessage`, `parseSiweMessage`, `validateSiweMessage`, `generateSiweNonce`). The changelog references only wagmi `^2.x` (e.g. a fix for wagmi `^2.17.0` in 2.2.9) and never mentions wagmi v3 — [RainbowKit CHANGELOG](https://github.com/rainbow-me/rainbowkit/blob/main/packages/rainbowkit/CHANGELOG.md)
- wagmi v3 breaking changes:
  - Connector SDKs are no longer bundled; they are optional peer dependencies. Versions listed: `@base-org/account@^2.5.1`, `@coinbase/wallet-sdk@^4.3.6`, `@metamask/connect-evm@^2.1.0`, `@walletconnect/ethereum-provider@^2.21.1`, plus the Safe packages.
  - Hook renames: `useAccount`→`useConnection`, `useAccountEffect`→`useConnectionEffect`, `useSwitchAccount`→`useSwitchConnection`.
  - `connectors` was removed from `useConnect` (use `useConnectors`), and mutations now go through `.mutate`/`.mutateAsync`.
  - The minimum TypeScript version is now 5.9.3.
  - Source: [wagmi v2→v3 migration](https://wagmi.sh/react/guides/migrate-from-v2-to-v3)
- MetaMask's wagmi quickstart targets `wagmi@^3.6.0` with `@wagmi/connectors@^8.0.0` — [MetaMask Connect wagmi quickstart](https://docs.metamask.io/metamask-connect/evm/quickstart/wagmi/)
- Dynamic's docs say wagmi v3.x "may work (v3.1.0 has been tested)" but is outside its declared peer range. Privy's wagmi SDK changelog lists React 19 support — [Dynamic: using wagmi](https://www.dynamic.xyz/docs/react-sdk/using-wagmi); [Privy wagmi changelog](https://docs.privy.io/reference/sdk/wagmi/changelog)
- Kit positioning (these are third-party and partly vendor-authored comparisons):
  - RainbowKit is lean, EVM-only, wallet UI only, and free.
  - Reown AppKit (formerly Web3Modal, the official WalletConnect SDK) recommends the wagmi adapter for EVM and reports 18K+ apps.
  - Privy and Dynamic provide email/social login with embedded wallets. Privy's free tier is reportedly about 1K MAU.
  - The same comparisons report that Stripe acquired Privy and Fireblocks acquired Dynamic.
  - Sources: [Wallet connector comparison 2026](https://doug-aillm.github.io/blog/wallet-connector-comparison-2026); [ethereum.org Reown AppKit](https://ethereum.org/developers/tools/reown-appkit-ex-web3modalwalletconnect-sdk/); [Dynamic vs RainbowKit (vendor)](https://www.dynamic.xyz/compare/dynamic-vs-rainbowkit)

### Inferences
- **Recommended path, fastest to integrate.** This is a design proposal, not something taken from a source.
  - Packages: `@rainbow-me/rainbowkit@2.2.x`, `wagmi@2.x`, `viem@2.x`, `@tanstack/react-query@5`.
  - Use `createAuthenticationAdapter`. `getNonce` calls `GET /auth/nonce`, which stores the nonce with a TTL in Postgres/SQLite or in memory. `createMessage` uses `viem/siwe` `createSiweMessage`. `verify` calls `POST /auth/verify`.
  - FastAPI verifies with `siwe.SiweMessage.from_message(...).verify(signature, domain=..., nonce=..., chain_id=..., provider=Web3.HTTPProvider(RPC))`. It marks the nonce used and sets an HttpOnly, SameSite=Lax session cookie (or returns a short-lived JWT). The wallet address then becomes the user primary key, so no account table with passwords is needed.
  - Estimated effort: about 3–5 hours for one developer.
- **Alternative, fewer dependencies.** Use wagmi v3 directly with the `injected()` and `baseAccount()` connectors and a hand-built button. This avoids RainbowKit's wagmi-v2 pin, but you build the modal yourself. Pick this only if the team wants wagmi v3 hooks.
- **Non-crypto users.** Add the Base Account connector (`baseAccount`, now named `base` in RainbowKit 2.2.11), whose smart wallet can be created in the browser. Its signatures arrive ERC-6492-wrapped before the wallet is deployed, so the backend verifier must have an RPC provider for the right chain (Base Sepolia 84532 or Base 8453). On a local Anvil chain (31337), Base Account wallets do not exist, so local login demos should use MetaMask/injected EOAs.
- **Python fallback without siwe-py.** `eth_account.messages.encode_defunct` with `Account.recover_message` covers EOAs only (general knowledge, no source fetched for this). It would reject smart-wallet and EIP-7702 delegated-account signatures, which is why siwe-py with a provider is preferred.
- **EIP-7702.** For login this means treating any address that has code as needing ERC-1271. siwe-py's "EOA recovery first, then ERC-1271" order handles the common case. A 7702-delegated MetaMask account that signs with the raw EOA key still recovers via `ecrecover`.
- Privy, Dynamic and Reown each add a vendor dashboard, project IDs and pricing tiers. For a 24–48h hackathon with a self-hosted FastAPI session, RainbowKit with SIWE has the fewest moving parts. Reown and WalletConnect mobile support still needs a free WalletConnect projectId, which RainbowKit's `getDefaultConfig` also requests (general knowledge).

### Gaps
- I could not confirm whether RainbowKit has a release that supports wagmi v3 after 2.2.11, or the date of 2.2.11.
- I could not confirm that wagmi, viem and RainbowKit type-check under TypeScript 7.x, the native compiler the repo pins at `^7.0.2`. Only "min TS 5.9.3" is documented. This is a real risk in this repo; consider pinning `typescript@5.9` for the web build if type errors appear.
- I could not confirm the exact siwe-py release number on PyPI or its tested web3.py version range. The repo pins `web3>=7.0`.
- I fetched no source on Auth.js SIWE (NextAuth). It is irrelevant to a Vite + FastAPI stack anyway, since Auth.js targets Next.js and other JS server frameworks.
- ConnectKit's 2026 status and React 19/wagmi v3 support were not checked.

## 2. Gasless / easy micro-donations: paymasters, Base Account sub-accounts and spend permissions, USDC on Base, typical tx cost

### Takeaway
Base is the most practical chain for micro-donations. The CDP Paymaster sponsors gas on Base and Base Sepolia, is ERC-7677 compliant, and is documented as sponsoring all Base Sepolia transactions for Coinbase Smart Wallet. The CDP Faucet gives testnet ETH and USDC. Base fees are sub-cent to a few cents, but I found no authoritative 2026 average. Spend permissions and sub-accounts exist but add integration risk; for a hackathon, a plain USDC `approve`+`donate` (or ETH `donate{value}`) is enough.

### Cited Findings
- The CDP Paymaster supports Base Mainnet and Base Sepolia only and is ERC-7677 compliant, so it works with other compatible wallets and SDKs — [CDP Paymaster docs](https://docs.cdp.coinbase.com/paymaster/introduction/welcome)
- Gas credits: the sources conflict. CDP docs mention applying for up to $15K via the "Base Gasless Campaign", while other CDP pages mention $600 or $100 in free sign-up credits — [CDP Paymaster](https://docs.cdp.coinbase.com/paymaster/introduction/welcome); [CDP Paymaster features](https://docs.cdp.coinbase.com/paymaster/docs/paymaster-features)
- CDP pages say all user operations on Base Sepolia are sponsored by default in the CDP wallet API flow, and all transactions are sponsored on Base Sepolia when using Coinbase Smart Wallet — [CDP Paymaster need-to-knows](https://docs.cdp.coinbase.com/paymaster/need-to-knows/features); [CDP gas sponsorship](https://docs.cdp.coinbase.com/wallet-api-v2/docs/gas-sponsorship)
- The CDP Faucet is a separate product. It gives up to 0.1 Base Sepolia ETH per 24h and also dispenses USDC, EURC and cbBTC — [Base network faucets](https://docs.base.org/chain/network-faucets)
- Sub Accounts are app-specific wallet accounts embedded in the app, and the app must call `wallet_addSubAccount` each session. Spend Permissions let a sub account (or a designated `spender`) draw from the parent Base Account balance. Since SDK 2.1.0, "Auto Spend Permissions" are on by default. Base recommends a paymaster when integrating Sub Accounts — [Base: Sub Accounts](https://docs.base.org/base-account/improve-ux/sub-accounts); [Base: Spend Permissions](https://docs.base.org/base-account/improve-ux/spend-permissions.md)
- Spend permissions can implement recurring USDC subscriptions on Base. One Base doc says Spend Permissions for Base App mini-apps are "coming soon", so check current status — [Base: accept recurring payments](https://docs.base.org/base-account/guides/accept-recurring-payments); [Base mini-apps: Base Account](https://docs.base.org/mini-apps/core-concepts/base-account)
- Base Mainnet's minimum base fee is 5,000,000 wei (0.005 gwei), excluding the priority fee and the L1 security/data fee — [Base docs: fees](https://docs.base.org/chain/fees)
- A secondary source puts Base fees under $0.10 as of February 2026. That is a ceiling, not an average — [Coinpaprika Base guide](https://coinpaprika.com/education/what-is-base-complete-guide-to-the-base-blockchain-ecosystem/)
- A 2024 post-Dencun figure put the average Base fee at about $0.09. This is outdated — [The Block](https://www.theblock.co/post/283056/base-dencun-transactions-users-surge)
- RainbowKit 2.2.6 added paymaster and sub-account options to its Coinbase/Base wallet connector — [RainbowKit CHANGELOG](https://github.com/rainbow-me/rainbowkit/blob/main/packages/rainbowkit/CHANGELOG.md)

### Inferences
- **Back-of-envelope cost.** An ERC-20 transfer or donate call of about 50–80k gas at the 0.005 gwei floor costs roughly 3–4×10⁻⁷ ETH in L2 execution, about $0.001 at an ETH price of $3,000. The L1 data fee is added on top. So a micro-donation costs on the order of a cent or less, which makes $1–$5 donations economically sensible on Base. This is my own calculation, not a published 2026 average.
- **Hackathon recommendation.**
  - Demo donations in testnet USDC from the CDP Faucet, or in plain ETH on Anvil.
  - If the demo targets Base Sepolia with the Base Account connector, gas sponsorship can be shown almost for free: the docs say Base Sepolia smart-wallet transactions are sponsored. That buys a "gasless donation" wow moment at low cost.
  - Keep spend permissions, sub-accounts and recurring "subscribe to fund audits" for the pitch roadmap.
- Pimlico and Alchemy paymasters are alternatives for multi-chain or ERC-4337 flows. I did not research their 2026 terms (see Gaps). CDP is the natural choice if the team targets Base or a Coinbase sponsor prize.

### Gaps
- No authoritative 2026 average Base transaction cost in USD. Check basescan, L2Fees or `eth_feeHistory` live before quoting a number in the pitch.
- Current CDP credit amount (conflicting $100/$600/$15K figures).
- Pimlico and Alchemy Gas Manager 2026 pricing and testnet terms were not researched.
- The exact USDC contract addresses on Base and Base Sepolia were not fetched. Take them from Circle's or Base's docs at build time.

## 3. On-chain registry / attestation: EAS on Base, Sign Protocol, custom events, ERC-7512, ERC-5192

### Takeaway
EAS is the best fit and is effectively native on Base. EAS and SchemaRegistry are predeploys at fixed addresses (`0x4200…0021` / `0x4200…0020`) on Base, Base Sepolia and Optimism. Base already hosts millions of attestations, and the SDK supports on-chain, off-chain, delegated (third party pays gas) and Merkle "private data" attestations. Private data fits the "commit now, reveal report later" requirement directly. ERC-7512 is still a Draft (since 2023) with no reference implementation, but its `AuditSummary` fields (`auditHash`, `auditUri`, contract chainId+address) are a good template for the schema. ERC-5192 is Final and is the simple standard for soulbound auditor badges.

### Cited Findings
**EAS deployments and SDK**
- EAS deployments ([eas-contracts README](https://github.com/ethereum-attestation-service/eas-contracts)):

  | Network | Version | EAS | SchemaRegistry |
  |---|---|---|---|
  | Base mainnet | v1.0.1 | `0x4200000000000000000000000000000000000021` | `0x4200000000000000000000000000000000000020` |
  | Base Sepolia | v1.2.0 | `0x4200000000000000000000000000000000000021` | `0x4200000000000000000000000000000000000020` |
  | Optimism | v1.0.1 | same predeploys | same predeploys |
  | Ethereum Sepolia | v0.26 | `0xC2679fBD37d54388Ce493F1DB75320D236e1815e` | `0x0a7E2Ff54e76B8E6659aedc9103FB21c038050D0` |

- EASSCAN counted 3,644,502 attestations on Base on 2026-10-19, more than 1M of them for Coinbase schemas (723,690 for Coinbase's verified-account schema). The same article stresses that an attestation proves who signed a statement, not that the statement is true — [CoinTribune](https://www.cointribune.com/en/blockchain-attestations-signing-is-not-proving/)
- SDK `@ethereum-attestation-service/eas-sdk` (uses ethers):
  - Schemas: `SchemaRegistry.register({schema, resolverAddress, revocable})`. `SchemaEncoder("…").encodeData([...])` builds the attestation data.
  - On-chain attestations: `eas.attest({schema, data:{recipient, expirationTime, revocable, refUID, data, value}})` resolves to an attestation UID. `multiAttest` handles batches.
  - Off-chain attestations: `signOffchainAttestation` / `verifyOffchainAttestationSignature`.
  - Delegated: `signDelegatedAttestation` plus `attestByDelegation`, so a different account pays gas.
  - Private data: `PrivateData`, `getFullTree()` and `generateMultiProof()` for selective reveal of fields under an attested Merkle root.
  - Revocation and reads: `revoke`, `revokeOffchain`, `getAttestation(uid)`.
  - Source: [eas-sdk README](https://github.com/ethereum-attestation-service/eas-sdk)

**Sign Protocol**
- Sign Protocol positions itself as an omni-chain attestation protocol competing with EAS. A 2026 profile rates it 4.6/10 and says attestation adoption is slow. I found no 2026 usage numbers for it — [CoinClear: Sign Protocol](https://coinclear.pages.dev/infrastructure/sign-protocol); [CoinEx Academy](https://www.coinex.com/en/academy/detail/2535-sign-protocol-the-future-of-blockchain-agnostic-attestation)

**ERC-7512**
- Status: Draft, Standards Track ERC, created 2023-09-05, requires EIP-712. Authors come from Safe, OtterSec, ChainSecurity, Ackee, OpenZeppelin, Hats Finance and Omniscia — [EIP-7512](https://eips.ethereum.org/EIPS/eip-7512)
- Structs:
  - `Auditor{name, uri, authors[]}`
  - `Contract{chainId (bytes32), deployment (address)}`
  - `AuditSummary{auditor, issuedAt, ercs[], auditedContract, auditHash, auditUri}`
  - `SignedAuditSummary` adds `signedAt` and `auditorSignature`
  - `Signature{type ∈ {SECP256K1, BLS (TBD), ERC1271, SECP256R1}, data}`
  - The EIP-712 domain name in the text is "ERC-7652: Onchain Audit Representation", version 1.0. The number looks like a typo in the draft.
  - Source: [EIP-7512](https://eips.ethereum.org/EIPS/eip-7512)
- ERC-7512 states that a signed audit summary is not an attestation of security; it only shows that an audit happened. The reference implementation is still TBD. Its intended flow is a verifier contract that trusts a set of auditor keys (example: a bridge gating token listings) — [EIP-7512](https://eips.ethereum.org/EIPS/eip-7512)

**ERC-5192**
- Status: Final, created 2022-07-01. Interface: `locked(uint256)`, `Locked` and `Unlocked` events, and interface ID `0xb45a3c0e` declared through ERC-721 `supportsInterface` — [EIP-5192](https://eips.ethereum.org/EIPS/eip-5192)

### Inferences
- **Proposed registry design.** Combine a custom escrow contract with EAS.
  - On-chain flow: a custom `BountyVault` holds donations per target and pays out. When a finding is proven, the backend (oracle/attester key, or the contract via a resolver) creates an EAS attestation.
  - Suggested schema: `address target, uint256 targetChainId, bytes32 findingId, uint8 severity, bytes32 reportHash, bytes32 pocHash, string reportURI, address finder, uint256 payout`. It mirrors ERC-7512's `auditedContract`/`auditHash`/`auditUri`.
  - Commit-reveal: the first attestation carries only `reportHash` (or a `PrivateData` Merkle root) with an empty `reportURI`. On reveal, publish a second attestation with `refUID` pointing to the commitment and the full `reportURI`, or reveal fields via `generateMultiProof`. Anyone can then check that the revealed report hashes to the earlier commitment.
  - Querying "all findings for contract X" works with EASSCAN or the EAS GraphQL indexer, filtering on schema and recipient (set recipient = target contract address).
  - EAS attestations look much more "real" to judges than bespoke events, because they show up immediately on base-sepolia.easscan.org (general knowledge of EASSCAN; URL not fetched).
- **Fallback without EAS.** A custom `FindingRegistry` that emits `FindingCommitted(target, findingId, reportHash, severity)` and `FindingRevealed(findingId, uri)` events, with a mapping for reads. It is simplest on local Anvil, where the EAS predeploy does not exist unless you deploy EAS from eas-contracts or fork Base Sepolia (see section 4).
- **ERC-7512.** Use it as a narrative reference ("our attestation schema is ERC-7512-compatible") rather than implementing the full EIP-712 signed struct. It is a Draft without a reference implementation. Its authors (OpenZeppelin, Hats, OtterSec and others) give the "industry standard" story credibility in a pitch.
- **ERC-5192 auditor badges.** These are cheap to add (an ERC-721 plus `locked()` returning true and transfers reverting), but they are roadmap-tier for a 24–48h build unless one person has spare time.
- **AI attester honesty.** Both the CoinTribune caveat and ERC-7512's own disclaimer support saying it plainly in the pitch: the on-chain record proves which attester (BreachZero's key, or a ZK verifier) asserted the finding, not ground truth. That is the motivation for the PoC/ZK "proven" step.

### Gaps
- I could not fetch docs.attest.org pages; they render only a title for the fetcher. The GraphQL endpoint URL for Base Sepolia, and whether EAS indexes `recipient` for per-target queries, were not confirmed.
- I found no evidence of any production deployment using ERC-7512 in 2026.
- Sign Protocol's 2026 deployments and SDK state were not verified.

## 4. Deployment: Base Sepolia vs Sepolia, faucets, explorer verification, Anvil for demos, Foundry scripts

### Takeaway
Use local Anvil (31337) as the primary demo chain for determinism and time-travel. Deploy the same contracts to Base Sepolia (chain ID 84532) for the "it's live on a public testnet" moment and for EAS, which is a predeploy there. Verify with Foundry through the Etherscan V2 multichain API (`?chainid=84532`) or Blockscout. Anvil can fork Base Sepolia (`--fork-url`), which gives EAS predeploys locally, and can persist state between rehearsals (`--state`).

### Cited Findings
- Base Sepolia's chain ID is 84532 — [Tenderly Foundry verification docs](https://docs.tenderly.co/contract-verification/foundry.md)
- Foundry `forge verify-contract` has built-in `--verifier etherscan|blockscout|sourcify`. For Etherscan V2, the chain is selected via the verifier URL, e.g. `https://api.etherscan.io/v2/api?chainid=<id>`, with a single Etherscan API key — [Etherscan V2: verify with Foundry](https://docs.etherscan.io/contract-verification/verify-with-foundry.md); [Foundry forge verify-contract](https://getfoundry.sh/reference/forge/verify-contract)
- Blockscout verification uses `--verifier blockscout` with an explorer URL ending in `/api?`, and passes `--etherscan-api-key` even though it is not an Etherscan key — [Blockscout Foundry verification](https://docs.blockscout.com/devs/verification/foundry-verification)
- A base/docs PR switched one testnet's (Ink Sepolia) verification instructions to Blockscout flags. Check which explorer a given chain actually uses — [base/docs PR #1572](https://github.com/base/docs/pull/1572)
- A common pitfall is compiler-setting drift between deploy and verify, which causes "Bytecode does not match" — [Tenderly docs](https://docs.tenderly.co/llms-full.txt)
- The CDP Faucet gives 0.1 Base Sepolia ETH per 24h, plus testnet USDC — [Base network faucets](https://docs.base.org/chain/network-faucets)
- Anvil flags: `--fork-url <URL>`, `--fork-block-number <N>`, `--block-time <s>`, `--chain-id`, and `--state <PATH>` (alias for `--load-state` + `--dump-state`, to persist and restore a demo chain) — [Anvil reference](https://getfoundry.sh/anvil/reference/anvil)
- On Base Sepolia, EAS and SchemaRegistry are predeploys at `0x4200…0021`/`0x4200…0020`. On Ethereum Sepolia they are ordinary deployments at different addresses — [eas-contracts README](https://github.com/ethereum-attestation-service/eas-contracts)

### Inferences
- **Base Sepolia vs Sepolia.** Base Sepolia is the better choice because of the EAS predeploys, the CDP faucet that includes USDC, the CDP paymaster (Base and Base Sepolia only), Base Account smart wallets, and alignment with Base/CDP sponsor prizes. Ethereum Sepolia only makes sense if a sponsor requires L1.
- **Time-dependent demos on Anvil.** Use Anvil's standard JSON-RPC cheat methods `evm_increaseTime` + `evm_mine` (or `anvil_mine`), `evm_snapshot`/`evm_revert`, `anvil_setBalance` and `anvil_impersonateAccount` for reveal timelocks, dispute windows and refunds. These methods are well-known Anvil behaviour, but the CLI reference page I fetched did not list them, so confirm in the Foundry docs. A backend "demo controls" endpoint calling them through web3.py (`w3.provider.make_request("evm_increaseTime", [86400])`) lets the presenter skip 7 days live.
- **Foundry scripts.** Use `forge script script/Deploy.s.sol --rpc-url $RPC --broadcast --verify` with the Etherscan V2 URL or `--verifier blockscout` for one-shot deploy plus verification. Keep a `deployments/<chainId>.json` that both FastAPI and the web app read (general Foundry practice; not separately sourced).
- **Running both chains.** Run the local Anvil demo (31337) alongside a Base Sepolia deployment. In wagmi config include `anvil`/`foundry` and `baseSepolia` from `viem/chains`, and make the backend SIWE verifier chain-aware (one provider per chain ID). Anvil's default chain ID is 31337 per the project context; the fetched page did not state a default.
- Forking Base Sepolia into Anvil gives local EAS for free. This is the cleanest way to demo EAS attestations deterministically offline.

### Gaps
- Whether `sepolia.basescan.org` is the default Base Sepolia explorer in late 2026 or Base now favours Blockscout. Both appear in docs; the evidence is mixed.
- Anvil RPC method names were not confirmed from the fetched page (see Inferences).
- Faucet rate limits for Base Sepolia USDC were not confirmed.

## 5. Prior art at hackathons, fitting sponsor bounties, and what judges reward

### Takeaway
"AI auditor" alone is crowded at ETHGlobal: many projects, and prizes mostly came from sponsor tracks (Phala, Nethermind, NEAR, Push), not top finalist slots. "Bug bounty escrow" and "ZK proof of exploit" each have prior hackathon wins (ProofOfHack at ETHGlobal Paris 2023, zkPoEX at ETHDenver 2023). No project I found combines an autonomous AI auditor, a community-funded escrow, a proven-finding on-chain registry and a delayed reveal. That combination is BreachZero's originality angle. Sponsor fit is strongest with Base/Coinbase CDP (paymaster, wallets, x402), Succinct SP1 or RISC Zero (ZK proof of exploit), and possibly EAS. ETHGlobal judges score technicality, originality, practicality, usability and wow factor, and only about 20% of projects advance to live judging.

### Cited Findings
**Prior art: AI auditors and bounty escrow at ETHGlobal**
- AuditGPT, an AI agent auditing contracts pre-deployment, placed in several sponsor tracks: Phala "Best use of Agent Contract" 3rd, Nethermind "Best AI x Blockchain Data" 2nd, and a NEAR winner listing — [ETHGlobal showcase: AuditGPT](https://ethglobal.com/showcase/auditgpt-0fti1). From the search snippet only; the page returned 403 and the event and year were not confirmed.
- Auditron, an AI-enabled auditor, won Push Protocol "Best Use of Push Protocol Creative Bounty" — [ETHGlobal showcase: Auditron](https://ethglobal.com/showcase/auditron-p14s8)
- a(i)udit, a natural-language tool for authoring, auditing and deploying contracts, was an ETHGlobal Waterloo 2023 finalist — [ETHGlobal showcase: a(i)udit](https://ethglobal.com/showcase/a-i-udit-ja32i)
- Other AI-auditor showcase entries had no visible prizes, which shows how saturated the space is — [ETHGlobal: SmartGuard AI Audits](https://ethglobal.com/showcase/smartguard-ai-audits-tq7yy); [ETHGlobal: AI Auditor](https://ethglobal.com/showcase/ai-auditor-fcvat)
- BlockBounty: a bug-bounty escrow that holds funds on bounty creation and releases them on verified completion, built with Foundry and Solidity. No prize visible — [ETHGlobal: BlockBounty](https://ethglobal.com/showcase/blockbounty-bouft)
- BountyNet: a bounty marketplace where AI agents fix failing CI builds and are paid via escrow. Not security — [ETHGlobal: BountyNet](https://ethglobal.com/showcase/bountynet-1mvz7)

**Prior art: ZK proof of exploit**
- ProofOfHack (ETHGlobal Paris, 2023) lets whitehats prove they can find a vulnerability without exploiting it, and won the zkBob prize — [ETHGlobal: ProofOfHack](https://ethglobal.com/showcase/proofofhack-kssv2)
- zkPoEX won first place in the ETHDenver hackathon DeFi track. It is built on the RISC Zero zkVM and is a proof of concept for a simple reentrancy case, so auditors can prove an exploit without revealing it — search snippet of [RISC Zero blog: zkPoEX](https://www.risczero.com/blog/zkpoex) (the page now returns 404); [zkPoEX repo mirror](https://rustrepo.com/repo/zkoranges-zkPoEX)
- Other "proof of exploit" projects: the Proof of Exploit CLI on Devfolio and SecureFi — [Devfolio: Proof of Exploit](https://devfolio.co/projects/proof-of-exploit-9b8d); [proof-of-exploit/cli](https://www.github.com/proof-of-exploit/cli); [SecureFi](https://github.com/Nakshatra05/SecureFi)
- Research lineage: Trail of Bits with Johns Hopkins (Matthew Green) on ZK vulnerability disclosure, 2020 — [Trail of Bits blog](https://blog.trailofbits.com/2020/05/21/reinventing-vulnerability-disclosure-using-zero-knowledge-proofs/)

**Industry context useful for the pitch**
- Anthropic's Frontier Red Team built a benchmark (SCONE-bench) of AI agents exploiting smart contracts. A reported full GPT-5 scan of 2,849 contracts averaged $1.22 per run, and the team coordinated with Security Alliance (SEAL) and a whitehat to rescue funds from a live bug — [Anthropic research](https://www.anthropic.com/research/smart-contracts); [CryptoSlate](https://cryptoslate.com/anthropic-ai-smart-contract-exploits/)
- OpenAI's EVMbench includes an exploit task on a local Foundry chain — [EVMbench PDF](https://cdn.openai.com/evmbench/evmbench.pdf)
- The A1 agent paper reports exploit success probability of 86–89% with immediate detection, falling to 6–21% with week-long delays — [arXiv 2507.05558](https://arxiv.org/abs/2507.05558v3)

**Sponsor bounties (historical examples; 2026 lineup unconfirmed)**
- ETHGlobal Trifecta: Succinct "best use of SP1" $2,500, plus a $2,500 Coinbase CDP prize — [ETHGlobal Trifecta prizes](https://ethglobal.com/events/trifecta/prizes)
- ETHGlobal Buenos Aires (about Nov 2025): a $20,000 CDP pool for onchain apps using at least one CDP tool (Embedded Wallets, Server Wallets, x402 with the CDP Facilitator) — [ETHGlobal Buenos Aires prizes](https://ethglobal.com/events/buenosaires/prizes)
- ETHGlobal Agentic Ethereum (early 2025): a $10,000 Base/CDP prize for AI-powered apps on Base using AgentKit — [ETHGlobal Agentic Ethereum: CDP](https://ethglobal.com/events/agents/prizes/coinbase-developer-platform)
- ETHOnline 2026 and HackMoney 2026 prize pages exist. Search snippets list sponsors such as Arc, Circle and Sui, not Base/CDP or Succinct. The pages returned 403 to my fetcher — [ETHOnline 2026 prizes](https://ethglobal.com/events/ethonline2026/prizes); [HackMoney 2026 prizes](https://ethglobal.com/events/hackmoney2026/prizes)
- Succinct runs an SP1 bug bounty on Code4rena ($250 to $150,000). SP1 Hypercube is marketed as real-time Ethereum proving, and the Succinct Prover Network mainnet with the PROVE token launched in Aug 2025 — [Code4rena SP1 bounty](https://code4rena.com/bounties/Succinct); [The Block: SP1 Hypercube](https://www.theblock.co/post/355013/succinct-introduces-zkvm-sp1-hypercube-claims-real-time-ethereum-proving); [The Block: Prover Network mainnet](https://www.theblock.co/post/365606/succinct-mainnet-prove-token)

**Judging criteria**
- ETHGlobal's five criteria: Technicality (problem complexity and sophistication of the solution), Originality, Practicality (how complete and functional; usable by its audience today), Usability (UI/UX/DX) and WOW factor. Typically only the top 20% of projects advance to live judging — [ETHGlobal LFGHO judging details](https://ethglobal.com/events/lfgho/info/details)
- Devfolio uses nearly identical categories and notes that organizers may set their own criteria — [Devfolio judging guide](https://guide.devfolio.co/docs/guide/judging)

### Inferences
- What wins sponsor prizes is visible, idiomatic use of the sponsor's primitive in the demo path, for example an EAS attestation visible on EASSCAN, a CDP paymaster-sponsored transaction, or an SP1 proof verified on-chain. A logo slide is not enough. This pattern runs through the cited track descriptions, e.g. "using at least one CDP tool".
- **Differentiation.** Lead with "proven, not claimed" (Foundry PoC executed in the sandbox, then the escrow pays out) and "community-funded audits for open-source contracts", not with "AI auditor", which judges have seen many times (see the showcase list).
- The Anthropic and A1 data (cheap AI scans, value of speed) is a strong "why now" for the story: attackers have AI too, and open-source protocols cannot afford audits. That supports the community-funding plus fast-AI-audit framing.
- Plausible prize stacking for a 2026 event: Base/CDP (wallet login with Base Account, paymaster-sponsored donations, USDC escrow), a ZK sponsor (Succinct or RISC Zero) if any real proof is shown, and an AI/agents track. Check the specific event's prize page; 2026 lineups vary.

### Gaps
- I could not open most ETHGlobal showcase and prize pages (403), so prize amounts, events and years for AuditGPT, and the full 2026 sponsor lists, are unconfirmed.
- I found no 2026 Succinct or RISC Zero hackathon bounty specifically.
- I found no EAS-sponsored bounty in 2025–2026 prize lists.
- No reliable data on which security-themed projects reached ETHGlobal finalist stage in 2025–2026.
- Chainlink and The Graph bounty fit was not researched in depth. Chainlink Automation/Functions could trigger reveal deadlines, and a The Graph subgraph could index registry events; both would be optional.

## 6. Realistic hackathon scope (24–48h, 3–4 people)

### Takeaway
Build one complete, real, on-chain loop: wallet login, donate to a target's bounty pool, AI audit finds a bug, the Foundry PoC proves it in the sandbox, escrow pays out, and the finding is recorded on-chain (EAS or registry), with the report revealed after a timelock. Run it on Anvil with time-travel and mirror the contracts on Base Sepolia. Mock or roadmap the ZK (SP1) proof, disputes/DAO, soulbound reputation and recurring spend-permission funding.

### Cited Findings
- Judges weight practicality ("complete and functional") and usability alongside technicality, originality and wow, and only about the top 20% go to live judging — [ETHGlobal LFGHO judging](https://ethglobal.com/events/lfgho/info/details)
- zkPoEX, a hackathon-winning ZK proof of exploit, covered only a simple reentrancy case. Even a narrow ZK PoC is hackathon-sized, but a general one is not — snippet of [RISC Zero blog: zkPoEX](https://www.risczero.com/blog/zkpoex)
- SP1 Hypercube's real-time proving claims assume GPU clusters; reports cite 16× RTX 5090 or about 200× RTX 4090 — [The Block: SP1 Hypercube](https://www.theblock.co/post/355013/succinct-introduces-zkvm-sp1-hypercube-claims-real-time-ethereum-proving); [KuCoin news](https://www.kucoin.com/news/flash/succinct-launches-sp1-hypercube-for-real-time-ethereum-proofs-at-home-level-cost)
- The building blocks are documented and available: SIWE verification with smart-wallet support in Python ([siwe-py](https://github.com/signinwithethereum/siwe-py)), RainbowKit with an auth adapter and React 19 support ([RainbowKit CHANGELOG](https://github.com/rainbow-me/rainbowkit/blob/main/packages/rainbowkit/CHANGELOG.md)), EAS predeploys on Base Sepolia ([eas-contracts](https://github.com/ethereum-attestation-service/eas-contracts)), the CDP faucet and paymaster ([Base faucets](https://docs.base.org/chain/network-faucets); [CDP Paymaster](https://docs.cdp.coinbase.com/paymaster/introduction/welcome)), and Anvil fork and state persistence ([Anvil reference](https://getfoundry.sh/anvil/reference/anvil))

### Inferences
**Build fully** (real code and real transactions in the demo):
1. **Wallet-only login, about 0.5 person-day.** RainbowKit 2.2.x + wagmi 2 + viem with a SIWE adapter talking to FastAPI. The backend uses siwe-py with a provider, a nonce table and an HttpOnly session cookie. The address is the user ID, and the existing Postgres/SQLite gets a `users(address PK, created_at)` and a `nonces` table.
2. **`BountyVault.sol`, about 1 person-day including Foundry tests.**
   - `donate(target)` payable, or `donateERC20(target, amount)` for USDC.
   - `submitFinding(target, findingId, reportHash)` as the commit.
   - `resolveFinding(findingId, finder, amount)` restricted to a `verifier` role (BreachZero backend key), which pays out.
   - `reveal(findingId, uri)` after `revealAt`.
   - `refund` after a deadline if nothing is found (optional).
   - Events for every step.
3. **Proof of finding.** The existing BreachZero pipeline already runs Foundry PoCs in an Anvil sandbox. The "proven" signal is that the PoC test passes against a fork. The backend then calls `resolveFinding` plus an EAS `attest`, or emits a registry event on Anvil.
4. **Public registry page per target contract.** A React page listing findings (severity, commit hash, payout transaction, revealed/locked badge, countdown), read from contract events via viem or from the backend DB mirror.
5. **Timelocked reveal demo.** A "fast-forward 7 days" button calling `evm_increaseTime`/`evm_mine` on Anvil, then reveal. The UI checks that `keccak(report) == reportHash` live, which gives a visible "verified" checkmark: wow plus technicality.
6. **Base Sepolia mirror, about 0.5 person-day.** Deploy plus verify (Etherscan V2 or Blockscout), with at least one real EAS attestation on Base Sepolia linked from the UI to EASSCAN.

**Mock or simplify:**
- Use test USDC/ETH from the CDP faucet; no real money.
- The verifier is a single trusted backend key (centralized oracle). Say so honestly and show the ZK/multi-verifier path as the roadmap.
- ZK proof: show the PoC trace hash committed on-chain and label it "SP1 proof slot". Or, if one person has ZK experience, prove a trivial fixed program (e.g. a hash of the PoC result) with SP1 and verify it with the SP1 verifier contract. Do not attempt a general EVM-exploit ZK proof in 48h; zkPoEX handled only a toy reentrancy case.
- Donor accounting: a simple per-target balance, with no share tokens or quadratic funding.

**Pitch/roadmap only:**
- SP1/RISC Zero zero-knowledge proof of exploit, so the bug is proven without revealing it.
- Disputes/DAO arbitration and multi-verifier quorum.
- ERC-5192 soulbound auditor reputation badges.
- ERC-7512-compatible signed audit summaries.
- Recurring community funding via Base spend permissions or sub-accounts.
- Paymaster-sponsored gasless donations on mainnet (on Base Sepolia this can be demoed cheaply if time permits).
- Cross-chain targets; fiat on-ramp.

**Suggested team split (4 people):**
- (A) Contracts + Foundry tests + deploy scripts
- (B) FastAPI SIWE auth + chain service (web3.py: resolve, attest, timelock controls)
- (C) React wallet login + donate + registry pages
- (D) Integration with the existing audit pipeline + demo script/pitch + Base Sepolia deployment and EAS.

With 3 people, merge B and D.

**Demo-risk controls:**
- Pre-record a backup video.
- Run Anvil with `--state demo.json` so a pre-seeded chain (funded pools, one pending finding) loads instantly.
- Keep the Base Sepolia transaction hashes ready in case live RPC or faucets fail.

### Gaps
- No team-specific velocity data. The person-day estimates are judgment, not sourced benchmarks.
- I found no published scope breakdown from a winning security-marketplace hackathon team to calibrate against.
