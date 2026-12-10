# Front end

This document covers the marketplace part of the web app in `web/`: the five routes and what each
page shows and does, the wallet stack (RainbowKit 2, wagmi 2, viem) with its Sign-In with Ethereum
adapter, the local development accounts offered as wallets, how the interface labels
demonstrations so a mock artifact is never shown as a proof, and how to run it. The pre-existing
pages (audit runs, monitoring, settings) are described in `web/.studio/map.md`. What has and has
not been exercised in a browser is listed under [State and limitations](#state-and-limitations).

## Routes

Registered in `web/src/App.tsx`. The navigation rail (`components/Shell.tsx`) has a **Fund** entry
and, at its foot, the wallet button.

| Route | Page | Who | Shows |
|---|---|---|---|
| `/fund` | `pages/Fund.tsx` | anyone | the public list of requests |
| `/fund/new` | `pages/FundNew.tsx` | a signed-in wallet | the form that creates a request and opens it on the escrow |
| `/fund/:id` | `pages/FundRequest.tsx` | anyone | one request: funding, actions, scope, timeline, and after disclosure the findings, report and settlement |
| `/fund/:id/controller` | `pages/Controller.tsx` | signed in; the private half only for the verified controller and operators | controller verification, the scope pact, the private report, findings and jobs |
| `/registry/:target` | `pages/Registry.tsx` | anyone | what has been disclosed about one target contract |

Every page sits inside `ChainGate`: while the configuration loads it shows a skeleton, and when
`/api/market/config` has no chain it says the chain is not available and offers to check again.
The rest of the app keeps working without a chain.

### `/fund`

Reads `GET /api/market/requests` every five seconds. Each request is a tile with its title,
repository and commit, target, phase, collected amount against the goal with a progress bar, the
funding deadline and the sponsors. A request in the mock-verifier escrow carries the "Local
demonstration" tag.

### `/fund/new`

A form in four parts: what to audit (a built-in fixture or another repository, commit, target),
funding (token, goal, minimum donation, funding period), proposed rewards (base fee and the five
tier percentages, what happens to money left over) and disclosure (the windows, whether a fix is
required before disclosure, whether the technical report is published). Submitting runs three
visible steps:

1. save the request: `POST /api/market/requests`, which returns the draft and its terms;
2. open it on-chain: the wallet sends `createRequest(terms, metadataURI)` to the escrow;
3. confirm: `POST /api/market/requests/{id}/confirm` with the transaction hash.

The connected account becomes the requester. If step 2 or 3 fails the draft stays saved with its
terms fixed; the page offers to retry the on-chain steps, and the draft's own page has a "Finish
opening on-chain" card for its creator.

### `/fund/:id`

Reads `GET /api/market/requests/{id}` every four seconds and draws only what it returns.

| Section | Source |
|---|---|
| Funding, Donations, Sponsors | `funding`, `donations`, `sponsors`; amounts as the escrow reports them |
| Available actions | the server's `actions` list for this viewer |
| Request | repository, commit, target (with a link to its registry page), terms, disclosure policy |
| Public commitments | `commitments`: report commitment, findings root, run hash |
| Registered scope | `pact`: hashes, invariants and their tiers |
| Timeline, Deadlines | escrow events and on-chain deadlines, measured on the chain's clock |
| Disclosed findings, Report summary, Settlement | only when the API returns `disclosed` / `settlement`. Before that the page shows nothing about findings |
| Local clock | on a local chain, for an operator: buttons that move the node's clock 1, 7 or 31 days |

Actions are not decided in the browser. `market/RequestActions.tsx` draws a control for each
action id the server lists and nothing else:

| Action | What the control does |
|---|---|
| `donate`, `sponsor` | wallet: checks the ERC-20 allowance, sends `approve` if needed, then `donate` or `sponsor` on the escrow |
| `acknowledge`, `mark_failed`, `claim_refund` | wallet: the escrow call of the same name |
| `start_audit`, `disclose`, `settle` | `POST` to the backend route; the operator backend sends the transaction |
| `verify_controller`, `register_pact`, `open_controller` | a link to the controller dashboard, at the matching section |

An action id this version has no control for is shown as a note instead of being dropped. Every
action is checked again by the server or the contract when it is attempted, and a refusal is
shown in the contract's or the server's own words.

### `/fund/:id/controller`

Asks for a signed-in wallet first. Then, top to bottom:

| Section | Component | Does |
|---|---|---|
| Controller verification | `market/controller/Verification.tsx` | requests a challenge, signs it (`personal_sign` or EIP-712) and submits the evidence, re-checks the repository file, lists every recorded attempt; an operator gets the attestation form |
| Audit scope | `market/controller/Pact.tsx` | prepares the pact, signs it (EIP-712), sends `registerPact` from the wallet, confirms |
| Data sharing with the AI provider | `market/controller/Private.tsx` | the controller's consent for source and exploit context |
| Private report | same | summary and technical part with their hashes |
| Private findings | same, `FindingDrawer.tsx` | one row per finding; the drawer shows the analysis, mapping, agent stages, ZK result, scenario plan, proposed fix with its test results, review notes, model usage, the disclosure requirements, and the decisions |
| Jobs | same | audit and agent jobs with their event feed, polled while a job runs |

Verification and scope are open to any signed-in address, because that is how a controller gets
verified in the first place. The sections below them call the private routes; when those answer
`403` the page explains that the dashboard is for the verified controller and points back to the
verification section. The decisions in the drawer are the fix lifecycle and disclosure routes
([remediation-workflow.md](remediation-workflow.md#the-status-ladder),
[disclosure-policy.md](disclosure-policy.md#requirements-for-publishing-a-finding)): review the
fix, report it deployed, verify deployments, approve disclosure, and for an operator run the
agent again or attest a finding.

### `/registry/:target`

Reads `GET /api/market/registry/{target}`: the target, the audit requests that name it, and the
published findings as `FindingCard`s. A card shows the title, category, affected locations, tier,
the verification badge, the fix status, the on-chain record, the exploit commitment and the
attestation. For a finding with a proof it has a **Verify independently** button that calls
`GET /api/market/findings/{rid}/{fid}/verify` and lists every check
([disclosure-policy.md](disclosure-policy.md#checking-a-published-finding)).

## Data layer

`web/src/lib/market.ts` holds the hand-written types of the `/api/market/*` and `/api/auth/*`
responses and the helpers every marketplace view shares. Two rules live there because they must
hold everywhere:

- amounts are decimal strings in the token's smallest unit and are handled as `bigint`
  (`toBig`, `fmtToken`, `parseAmount`); times are unix seconds on the chain's clock and are
  compared with `block_time` from the same response, never with `Date.now()`, because a local
  chain's clock can be far from the wall clock;
- a mock proof artifact is a demonstration and is never worded or coloured as a verified proof.

Pages load data with the existing `useApi(path, intervalMs)` hook and keep what they have while
it refreshes.

## Wallet stack

`@rainbow-me/rainbowkit` 2, `wagmi` 2, `viem` 2 and `@tanstack/react-query` 5 (`web/package.json`).

**`lib/wallet.tsx`.** `WalletRoot` wraps the app. It loads `/api/market/config` and
`/api/auth/me` and provides three hooks:

| Hook | Gives |
|---|---|
| `useMarket()` | the marketplace configuration (chain, escrow, ABI, tokens, fixtures), or why it is missing |
| `useAuth()` | who is signed in and the roles the server reports; nothing in the browser computes a role |
| `useWallet()` | the connected account and five operations: `send`, `read`, `balanceOf`, `signMessage`, `signTypedData` |

The wallet libraries need the chain before they can start, so they live in a second module,
`lib/walletRuntime.tsx`, loaded as its own chunk and mounted beside the app once the
configuration has a chain the app knows (31337 or Base Sepolia, 84532). Nothing else imports
them. Without a chain, or if that chunk fails to load, the app keeps working and
`useWallet().status` is `unavailable` with the reason.

**`lib/walletRuntime.tsx`.** Builds one wagmi configuration for the configured chain (the local
node at the `rpc_url` from the configuration, or Base Sepolia) and RainbowKit's providers, themed
from the app's own design tokens.

- **Wallets offered.** The browser's injected wallet. With a WalletConnect project id in
  `VITE_WALLETCONNECT_PROJECT_ID` at build time also MetaMask, Coinbase Wallet and WalletConnect.
  On a local chain, the development accounts (below).
- **Sending a transaction.** `send` switches the wallet to the app's chain if needed, simulates
  the call first so a call that would revert fails with the contract's own error before the
  wallet is asked, sends it, and waits for the receipt.
- **The button.** RainbowKit's `ConnectButton` is drawn through a portal into the slot the Shell
  marked. `market/WalletButton.tsx` shows one of five states: loading, connect wallet, wrong
  network, sign in, signed in (with the address and the server's roles).

### Sign-In with Ethereum

RainbowKit's authentication adapter is wired to the backend's routes
([authentication.md](authentication.md)):

| Adapter step | Does |
|---|---|
| `getNonce` | `GET /api/auth/nonce` |
| `createMessage` | viem's `createSiweMessage` with `domain: window.location.host`, `uri: window.location.origin`, the connected address and chain, and the statement "Sign in to BreachZero. This does not send a transaction." |
| `verify` | `POST /api/auth/verify`; a refusal is shown under the wallet button in the server's words |
| `signOut` | `POST /api/auth/logout`, only when there is a session |

The domain and URI come from the page's own location because the backend rejects a message
issued for another host. The session lives in the backend's HttpOnly cookie; the browser never
sees the token. The session follows the wallet: when the connected account is not the address
the session belongs to, or the wallet disconnects, the session is ended. `/api/auth/me` is polled
every 20 seconds and when the tab becomes visible, because roles change on the server (a
controller gets verified, a donation is indexed).

## Local development accounts

On a local chain, `/api/market/config` lists the node's development accounts in
`chain.dev_accounts` (deployer, operator, treasury, arbiter, requester, controller, donor A and B,
sponsor, claimant; [local-blockchain.md](local-blockchain.md#accounts)). The connect dialog
offers each as a wallet named after its role, for example "Controller (local)", in a group
called "Local development accounts".

Each is built on wagmi's `mock` connector for that one address. The connector forwards
`personal_sign`, `eth_signTypedData_v4` and `eth_sendTransaction` to the node, which holds the
unlocked accounts. There are no private keys in the browser. The last development wallet used is
remembered in `localStorage`, so it reconnects after a reload.

This is what makes the whole flow walkable by one person: connect as the requester to open a
request, as the controller to verify and register the scope, as a donor to fund, as the operator
to start the audit and move the clock. The backend sends `dev_accounts` only for chain 31337 on a
loopback RPC, so the group does not exist anywhere else.

## How the interface labels demonstrations

The rule is enforced in two places so that a view cannot skip it: `verificationView` in
`lib/market.ts` decides the wording, and `VerificationBadge` in `market/status.tsx` is the only
component that draws a verification result.

| What | Where | Shown as |
|---|---|---|
| A request in the mock-verifier escrow (`demonstration: true`) | list tiles, request header, controller dashboard header, registry rows | the tag "Local demonstration", in the warning colour, with the tooltip "This request lives in the escrow with a mock verifier. Its proof artifacts are demonstrations, not cryptographic proofs." |
| A published finding with a mock artifact | `FindingCard`, registry | "Demonstration only — mock artifact, not a cryptographic proof", warning colour |
| A published finding with `cryptographic: true` | same | "Groth16 proof verified", the only wording in the success colour |
| An attested finding | same | "Attested by an operator (no ZK proof)" |
| `MOCK_VERIFIED` on the private dashboard | `ZkStatusPill` | "Demonstration (mock)", never "verified" |
| The result of verifying a mock artifact again | `VerifyPanel` | the demonstration badge, the sentence "The checks below passed for a mock artifact. They show that it is well formed and bound to this request. They do not prove the finding.", check marks in a neutral colour, and "(this escrow uses a mock verifier)" next to the verifier contract's answer |
| A run made with the scripted provider | `FindingDrawer` | "Scripted playbook (no model was called)"; stages and the patch are attributed to "the scripted playbook" |

The same care applies to fixes: a fix is described by exactly the stage it reached ("Fix tested
locally", "Fix reported as deployed", "Fix verified across registered deployments"), the approval
control says "Approving records your decision. Nothing is deployed by it.", and nothing calls a
contract safe. Money is captioned "Amounts as the escrow reports them".

## Running it

```bash
npm --prefix web install
npm --prefix web run dev                                        # http://127.0.0.1:5174, proxies /api to :8787
BREACHZERO_API=http://127.0.0.1:8788 npm --prefix web run dev   # against the dev-chain server
```

The Vite dev server proxies `/api` without changing the `Host` header, so the SIWE domain is the
address in the browser's address bar (`127.0.0.1:5174`), which the backend accepts as a loopback
host. `npm --prefix web run build` writes `web/dist`, which `breachzero serve` then serves itself.
Starting the API and a chain is in [local-development.md](local-development.md).

## State and limitations

- **What was checked in a browser.** With the dev-chain stack ([local-development.md](local-development.md)),
  the scripted provider and the "Controller (local)" development account, these were clicked through
  and worked: the request list; a settled request's page (disclosed findings, revealed summary,
  settlement, timeline); connecting a development account and signing in; the controller dashboard
  with the private report and a finding's drawer; `acknowledge` sent from the wallet; a donation
  (`approve`, then `donate`); opening a new request from the form (save, `createRequest`, confirm);
  the registry; and "Verify independently". `npm --prefix web run build` passes.
- **Not clicked through.** Sponsoring, the controller verification and scope sections as an
  unverified visitor, the fix review and disclosure decisions in the drawer, the local clock
  buttons, a native-token request, and any real wallet (injected, MetaMask, WalletConnect). The
  backend routes behind them are covered by `tests/test_market_e2e.py`; the controls themselves
  are untested.
- Wallets other than the injected one need `VITE_WALLETCONNECT_PROJECT_ID`.
- The app knows two chains, 31337 and Base Sepolia. Only the local chain has been used.
- The job feed is polled (`/events` every 1.5 seconds while a job runs), not streamed, although
  the backend also offers the stream over SSE.
- API types are written by hand in `lib/market.ts` and are not generated from the backend.
- There is no page for the arbiter, and none for opening a matching pool: both are escrow calls
  made from a wallet outside the app.
- The wallet libraries add a second JavaScript chunk of about 670 kB (210 kB gzipped), loaded only
  when the configuration has a chain.
