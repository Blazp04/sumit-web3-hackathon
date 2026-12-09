# EVM-level mechanics and standards that decide whether an on-chain "transaction firewall" works

Research date: 2026-11-28. Specs were pulled from the canonical `ethereum/EIPs` and `ethereum/ERCs` repos. Firewall code was read directly from GitHub (Forta `forta-firewall-contracts` master, last push 2025-06-23; Venn/Ironblocks `onchain-firewall` main, last push 2024-09-18; `firewall-consumer-v2`, last push 2025-05-22). Chainlink docs were read in their 2026 versions.

**Bottom line for the founder.** Part (b) of the original idea cannot work as described. A transaction cannot pause, ask an oracle, and then revert itself. Chainlink Functions, the product the idea depends on, has also been deprecated: mainnet shutdown was June 30, 2026. Two designs do work:
1. **Synchronous pre-approval.** An off-chain service simulates the transaction and signs an attestation. The transaction carries that attestation and the contract checks it with `ecrecover` in the same transaction. This is what Forta Firewall and Venn ship.
2. **Asynchronous hold.** The transaction only requests the action. An off-chain verdict arrives later in a separate transaction, which finalizes or cancels it.

Both should sit next to purely on-chain, same-transaction invariant checks.

---

## Q1. EVM atomicity: can a transaction wait for an off-chain or oracle answer mid-execution? Which Chainlink products are synchronous and which are asynchronous?

### Takeaway
No. Each transaction runs to completion inside one block with no I/O. Every "off-chain compute" oracle (Chainlink Functions, now CRE, and Automation) answers in a **separate, later transaction** through a callback. The only Chainlink products you can use **inside the same transaction** are reads of data that is already on-chain (Data Feeds via `latestRoundData()`) and **signed reports that the caller fetched beforehand and passes in as calldata** (Data Streams, verified by `VerifierProxy.verify()`). The second shape is the same as the attestation pattern in Q2.

### Cited Findings
- EIP-3668 exists because contracts cannot fetch external data themselves. The contract *reverts* with `OffchainLookup(...)`. The **client** (wallet or library), not the EVM, makes the HTTP request and then *calls again* with the response: "Clients supporting this specification then make an RPC call to a URL from `urls`… Finally, clients call the function specified by `callbackFunction` on the contract." — [EIP-3668](https://eips.ethereum.org/EIPS/eip-3668)
- **Chainlink Functions (CLF) is deprecated.** The docs say: "Chainlink Functions has been deprecated (mainnet: June 30, 2026, testnet: June 15, 2026)". The migration guide is written "for developers… migrating… after the mainnet shutdown on June 30, 2026." The CLF docs pages (architecture, service limits) now return "Page not found." — [Chainlink: Migrate from Functions to CRE (updated 2026-05-11)](https://docs.chain.link/cre/reference/clf-migration-ts)
- How CLF worked: "you trigger an execution by calling `sendRequest()` on your Functions consumer contract, which calls `_sendRequest()` on the Functions Router… The DON runs the JS, reaches consensus on the return value, and posts it back to your consumer's `fulfillRequest()` callback." The callback was `fulfillRequest(bytes32 requestId, bytes response, bytes err)`. — [Chainlink migration guide](https://docs.chain.link/cre/reference/clf-migration-ts); [FunctionsClient API reference](https://docs.chain.link/chainlink-functions/api-reference/functions-client)
- **Chainlink Runtime Environment (CRE)** replaced CLF. It launched publicly on November 4, 2025 ([Chainlink blog](https://chain.link/blog/chainlink-runtime-environment-now-live)). In CRE, "the unit of execution is a workflow… compiled to WebAssembly", started by triggers ("cron schedule, HTTP request, or onchain log event"). An on-chain request is now an **EVM Log trigger**, which "replaces on-chain entry path". Results come back through a DON-signed report delivered by `writeReport()` through a per-chain `KeystoneForwarder` to `_onReport(bytes metadata, bytes payload)` on an `IReceiver` consumer. That delivery is itself a new transaction. The cron trigger's minimum interval is 30 s. — [Chainlink migration guide](https://docs.chain.link/cre/reference/clf-migration-ts)
- CRE reports can be delivered **on-chain** (`writeReport()`) or **off-chain** (`sendReport()`), and "Receivers verify with `Report.parse()`". A "Report" is "a cryptographically signed package your workflow DON produces… payload bytes, report context, and DON signatures." CRE also offers "Confidential Workflows (beta)" that run handlers in an enclave. — [CRE Key Terms (updated 2026-10-19)](https://docs.chain.link/cre/key-terms)
- **Data Streams** is pull-based. It "delivers low-latency market data offchain that you can verify onchain", with "sub-second data latency through WebSocket subscriptions." The client fetches a signed report. "Onchain verification submits that payload to Chainlink's `VerifierProxy` contract, which checks the DON's signature and returns the decoded report data your contract can use". That means the report is verified *inside your own transaction*. `verifyBulk()` verifies several feeds in one transaction. Data Streams "does not charge a per-report onchain verification fee" (subscription billing; pass empty `parameterPayload`). — [Data Streams Architecture](https://docs.chain.link/data-streams/architecture); [Onchain report verification (EVM)](https://docs.chain.link/data-streams/reference/data-streams-api/onchain-verification)
- **StreamsLookup / Streams Trade** is the asynchronous variant, and it is being deprecated. A user transaction emits a log. An Automation upkeep's `checkLog` "uses a `revert` with a custom error called `StreamsLookup`" that "aligns with EIP-3668". Automation fetches the report and then calls `performUpkeep` (a **separate transaction**), which calls `verify`. The docs say: "Streams Trade is being deprecated in favor of Chainlink CRE." — [Data Streams Architecture](https://docs.chain.link/data-streams/architecture)
- **Data Feeds** are push-based values already in contract storage, read synchronously with `dataFeed.latestRoundData()`, which returns `(roundId, answer, startedAt, updatedAt, answeredInRound)`. — [Using Data Feeds](https://docs.chain.link/data-feeds/using-data-feeds)
- Forta, a production firewall, works *before* execution, not during it: "Firewall integrates at the smart contract level to require that specified transactions are accompanied by an on-chain attestation… Transactions that are flagged as high risk do not receive attestations and will revert on-chain." — [Forta docs: What is Forta Firewall](https://docs.forta.network/en/latest/what-is-forta-firewall/)

### Inferences
- **Synchronous (same transaction):** Data Feeds reads; Data Streams report verification, when the caller supplies the report; verification of any DON- or attester-signed blob passed in as calldata, including a CRE report delivered off-chain with `sendReport()`.
- **Asynchronous (next transaction or later):** CRE `writeReport` callbacks (the CLF successor), Automation `performUpkeep`, StreamsLookup flows.
- A CRE workflow with an HTTP trigger that runs screening logic and returns a DON-signed report off-chain would be a **decentralized attestation service**. It has the same shape as Forta's signed attestations, but uses Chainlink DON signatures instead of a single attester key. This is a design idea, not a documented Chainlink use case.
- The founder's sequence (call firewall → firewall asks oracle → oracle answers → original transaction reverts) is impossible. By the time the oracle sees the request, the requesting transaction has already been mined. All that can be undone afterwards is state the protocol deliberately kept *pending*. See Q7.

### Gaps
- Typical end-to-end latency for CLF and for CRE `writeReport` is not on the current docs pages; the CLF pages are removed. The CLF limits (callback gas limit, maximum execution time) could not be re-verified from primary sources.
- No primary figure was found for Automation upkeep latency or for Data Streams report freshness in milliseconds beyond "sub-second."

---

## Q2. The pre-approval (attestation) pattern: what should the attestation bind to, and where is it weak?

### Takeaway
This is the pattern production firewalls actually use. An off-chain screener simulates the transaction, signs approval for a specific call (or call path), and the protected contract verifies the signature synchronously.
- **Forta** binds an EIP-712 signature to a *deadline* plus an *ordered chain of execution hashes*. Each hash is computed from (caller, protected contract, selector, quantized argument) and is stored in transient storage for the single transaction.
- **Venn** binds a signature to `keccak(consumer, sender, tx.origin, calldata, value)` hashes plus expiration, `tx.origin`, a nonce, the policy address and `chainid`.

The core weakness is time-of-check vs time-of-use. The attestation covers the *inputs or path*, not the *state* at execution time, and simulation can be evaded.

### Cited Findings
- **Forta `Attestation` struct:** `{ uint256 deadline; bytes32[] executionHashes; }`. Its EIP-712 typehash is `Attestation(uint256 deadline,bytes32[] executionHashes)` under domain `EIP712("SecurityValidator","1")`, so `chainId` and `verifyingContract` come from the EIP-712 domain. The signer is recovered with `ECDSA.recover`. — [Attestation.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/interfaces/Attestation.sol); [SecurityValidator.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/SecurityValidator.sol)
- **Forta execution-hash chain:** `executionHashFrom(checkpointHash, caller, prev) = keccak256(abi.encode(checkpointHash, caller, prev))`. Every checkpoint must reproduce the next attested hash in order, otherwise the call reverts with `InvalidExecutionHash`. Running more checkpoints than attested reverts with `HashCountExceeded`. `validateFinalState()` requires that all attested hashes were consumed. — [SecurityValidator.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/SecurityValidator.sol)
- **Forta checkpoint hash:** `keccak256(abi.encode(caller, address(this), selector, input))`. `input` is either a **quantized** 32-byte argument taken from a configured calldata byte range, or `keccak256` of a larger range. `quantize(n)` "zeroes the smaller digits" so that small value differences between simulation and execution still match. — [Firewall.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/Firewall.sol); [Quantization.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/Quantization.sol)
- **Forta delivery modes:**
  - (a) `saveAttestation()` writes the attestation into **EIP-1153 transient storage** in the same transaction, before the protected call. A helper, `attestedCall(attestation, sig, data)`, does both in one call.
  - (b) `storeAttestation()` / `storeAttestationForOrigin()` save it in **persistent storage** keyed by `tx.origin` and the first execution hash, for use in a later transaction. The stored copy is deleted once it is consumed.
  - (c) The `trustedOrigin` option skips hash checks when `tx.origin` is itself a trusted attester, meaning the screener relays the transaction.

  — [SecurityValidator.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/SecurityValidator.sol); [Checkpoint.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/interfaces/Checkpoint.sol); [Firewall.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/Firewall.sol)
- **Forta simulation hook:** `BYPASS_FLAG = 0x…00f01274` ("forta" in leetspeak). If no attester is set and code exists at that address, checkpoints are bypassed. The code says this "can be set… from the trace state override". This is how the attester simulates a transaction and computes the hashes it will sign. — [SecurityValidator.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/SecurityValidator.sol)
- **Forta activation modes per selector:** `Inactive`, `AlwaysBlocked`, `AlwaysActive`, `ConstantThreshold` (attestation needed only if the argument ≥ threshold) and `AccumulatedThreshold`. The last one sums values per `(selector, msg.sender)` in **transient storage** across the whole transaction, which defeats splitting a large amount into many small calls within one transaction. — [Activation.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/interfaces/Activation.sol); [Firewall.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/Firewall.sol)
- **Venn `ApprovedCallsPolicy`:**
  - The call hash is `keccak256(abi.encodePacked(consumer, sender, origin, data, value))`.
  - The signed message is `keccak256(abi.encodePacked(_callHashes, expiration, txOrigin, nonce, address(this), block.chainid))`. It uses the EIP-191 `personal_sign` prefix, not EIP-712.
  - The signer must hold `SIGNER_ROLE`, and the nonce increments per `txOrigin`.
  - Approved hashes sit in **persistent storage** (`mapping(address txOrigin => bytes32[])`) and are popped one per protected call, in order, in `preExecution`.

  — [ApprovedCallsPolicy.sol](https://github.com/ironblocks/onchain-firewall/blob/main/packages/onchain-firewall/contracts/policies/ApprovedCallsPolicy.sol)
- **Venn v2 `safeFunctionCall`:** the user calls the protocol's `safeFunctionCall`. It first forwards the approval payload to an `attestationCenterProxy` (selector `approveCallsViaSignature`) and then executes the target function in the same transaction. Transient slots track the caller and the user-paid fee. — [VennFirewallConsumerBase.sol (v2)](https://github.com/ironblocks/firewall-consumer-v2/blob/main/contracts/consumers/VennFirewallConsumerBase.sol)
- **Off-chain screening speed (vendor claims):** Forta docs say FORTRESS returns a 0–1 risk score with latency under 60 ms. The Nov 2024 launch coverage said under 50 ms. The marketing page claims under 10 ms. Claimed accuracy is >99% recall and a false-positive rate of <0.0002%. Treat these as vendor marketing, not verified figures. — [Forta FORTRESS docs](https://docs.forta.network/en/latest/FORTRESS-ai-based-risk-scoring/); [The Block, 2024-11-19](https://www.theblock.co/news/regulation/2024-11-19-a16z-forta-firewall-smart-contract-exploits-327244); [forta.org/firewall](https://www.forta.org/firewall)
- **Liveness and censorship:** Forta says "transactions flagged as high risk are not permanently blocked, but delayed, with details revealed only to the Firewall user and giving them time to respond." — [Forta docs](https://docs.forta.network/en/latest/what-is-forta-firewall/)
- **`tx.origin` is a weak identity anchor:**
  - EIP-7702 (live since Pectra, mainnet timestamp 1746612311, i.e. 2025-05-07) "breaks the invariant that `msg.sender == tx.origin` only happens in the topmost execution frame".
  - EIP-7702 says relying on `tx.origin` against atomic sandwiches "is considered bad practice".
  - Under ERC-4337, `tx.origin` is the bundler, not the user (see Q6).

  — [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702); [EIP-7600 (Pectra)](https://eips.ethereum.org/EIPS/eip-7600)

### Inferences
- **Recommended binding (synthesis of Forta and Venn practice):**
  - EIP-712 domain: name, version, `chainId`, `verifyingContract`.
  - Message fields:
    - the *effective* user, meaning the smart-account address (not `tx.origin`) when ERC-4337 or EIP-7702 is in play;
    - the target contract;
    - the selector plus a calldata hash, or quantized key arguments if exact amounts can drift;
    - `msg.value`;
    - a one-time nonce or attestation id;
    - a short `deadline` (timestamp) and optionally `maxBlockNumber`;
    - for multi-call transactions, an ordered list or chain of per-call hashes, as Forta does.
  - Consume the attestation once: transient storage clears automatically at the end of the transaction, and persistent copies should be deleted or popped.
- **Known weaknesses:**
  1. **State drift.** The attestation does not cover pre-state. A manipulation transaction placed earlier in the same block (oracle or pool skew, donation) can make an attested call harmful. The deadline only bounds the window. Mitigation: short deadlines, a block-number bound, and synchronous checks on the protected side (Q8).
  2. **Simulation evasion.** The attestation covers only what checkpoints observe (caller, selector, argument). An attacker contract can branch on environment differences, such as `block.coinbase`, `gasleft()`, timestamp, or presence of code at Forta's public `BYPASS_FLAG` address, to act benignly in simulation and maliciously on-chain while producing the same checkpoint inputs. Binding the *full* execution path (Forta's chain of every checkpoint across the transaction) narrows this but does not remove it.
  3. **Replay.** Handled with nonces (Venn), one-time consumption, deadlines, and `chainId` / `verifyingContract`. Venn v1 uses `personal_sign` with `address(this)` and `chainid` inside the message, which is acceptable but non-standard compared with EIP-712.
  4. **Centralization and liveness.** If the attester key is compromised, attestations can be forged. If the attester is down, protected functions stop. Threshold activation (attest only above X) limits that blast radius.
  5. **Gas.** Transient-storage attestations (Forta) are far cheaper than persistent ones (Venn v1). See Q4 and Q8.

### Gaps
- Neither Forta nor Venn publishes measured per-transaction gas overhead (Venn's FAQ only says there is "an added fee on top of the original transaction fees"). Estimates in Q8 are derived from opcode costs.
- Neither project documents how it handles simulation-evasion attacks in detail.

---

## Q3. EIP-3668 (CCIP Read): how it works, whether it works for state-changing transactions, library support, and use by firewalls

### Takeaway
CCIP Read is **Final**. It is a *client-side* retry loop triggered by a revert. The spec explicitly permits it for transactions: the client "preflights" with `eth_call` or `eth_estimateGas`, fetches gateway data, and then sends the *transaction* to the callback. Mainstream libraries implement it for reads only. It is therefore not a mid-execution hook, but a way to automate fetching an attestation before signing.

### Cited Findings
- Status: Final (ERC, created 2020-07-19, author Nick Johnson). The error is `OffchainLookup(address sender, string[] urls, bytes callData, bytes4 callbackFunction, bytes extraData)`. The callback must have signature `(bytes response, bytes extraData)`. Clients "MUST implement a limit on the number of lookups… this limit SHOULD be at least 4". — [EIP-3668](https://eips.ethereum.org/EIPS/eip-3668)
- The section "Use of CCIP read for transactions" says: "it is simple to use this method for sending transactions (eg, `eth_sendTransaction` or `eth_sendRawTransaction`)… While 'preflighting' a transaction using `eth_estimateGas` or `eth_call`, a client that receives an `OffchainLookup` revert can follow the procedure… substituting a transaction for the call in the last step. This functionality is ideal for applications such as making onchain claims supported by offchain proof data." — [EIP-3668](https://eips.ethereum.org/EIPS/eip-3668)
- Security requirements:
  - Contracts "MUST include sufficient information in the `extraData`" to validate gateway responses, for example "verifying a signature by a trusted signer over the response data".
  - For transactions, "Any sanity/permission checks performed on input data for the initial call MUST be repeated on the data passed through the `extraData` field in the callback."
  - The spec warns about HTTP fingerprinting: the gateway can link a wallet address to an IP address.

  — [EIP-3668](https://eips.ethereum.org/EIPS/eip-3668)
- Nested calls: a CCIP-aware contract calling another "MUST catch all `OffchainLookup` errors thrown by the callee, and revert with a different error if the `sender` field… does not match". In other words, lookups do not bubble cleanly through composed calls. — [EIP-3668](https://eips.ethereum.org/EIPS/eip-3668)
- Library support: the ethers maintainer said in Nov 2022, "Ethers only supported CCIP-read for read operations currently. The 'deferred write' operations are still early draft". Commenters there confirm that the spec itself does not distinguish reads from writes. — [ethers.js discussion #3080](https://github.com/ethers-io/ethers.js/discussions/3080)
- The related "write deferral" standard, ERC-5559 (Cross Chain Write Deferral Protocol, created 2022-06-23), is **Stagnant**. — [ERC-5559](https://eips.ethereum.org/EIPS/eip-5559)
- Chainlink Automation's `StreamsLookup` is the main production reuse of the EIP-3668 revert pattern, executed by Automation nodes rather than user wallets. — [Data Streams Architecture](https://docs.chain.link/data-streams/architecture)

### Inferences
- **How a firewall could use it:** the protected function reverts with `OffchainLookup` pointing at the screening gateway when no attestation is supplied. A CCIP-aware dApp front-end catches the revert during gas estimation, fetches the signed attestation, and sends `callback(attestation, extraData)` as the real transaction. This is UX plumbing around the Q2 pattern; it adds no new security property.
- Wallets that do not implement write-side CCIP Read, which by the evidence above is most of them, will simply show a failed estimate. Firewalls therefore distribute attestations through their own SDK or RPC instead. I found no evidence that Forta or Venn use EIP-3668: Forta uses `attestedCall` / `saveAttestation`, and Venn uses `safeFunctionCall` plus a dApp SDK.

### Gaps
- I could not confirm from viem docs whether `writeContract` or `sendTransaction` follow `OffchainLookup`. Search found only read-side `ccipRead` client configuration. This needs a direct test.

---

## Q4. EIP-1153 transient storage (TSTORE/TLOAD): costs and how firewalls use it

### Takeaway
Transient storage is per-transaction, cross-call-frame storage that is cleared at the end of the transaction. TSTORE and TLOAD cost **100 gas each**, versus 2,100 for a cold SLOAD and 20,000 for an SSTORE from zero to non-zero. It has been live on mainnet since Dencun (2024-03-13). It is the natural place for "this transaction was attested", "checkpoint index", "accumulated outflow this transaction" and reentrancy locks. Forta's SecurityValidator is built on it.

### Cited Findings
- EIP-1153 status: Final. Opcodes `TLOAD (0x5c)` and `TSTORE (0x5d)`. The gas cost of TSTORE "is the same as a warm `SSTORE` of a dirty slot… currently 100 gas", and TLOAD is the same as a hot `SLOAD`, "currently 100 gas". Transient storage "is discarded after every transaction". — [EIP-1153](https://eips.ethereum.org/EIPS/eip-1153)
- Listed use cases include "Reentrancy locks", "Single transaction ERC-20 approvals", and the "Till" pattern ("allowing users to perform all actions as part of a callback, and checking the 'till' is balanced at the end"). — [EIP-1153](https://eips.ethereum.org/EIPS/eip-1153)
- Pitfalls named in the spec:
  - Revert semantics: "If a frame reverts, all writes to transient storage that took place between entry to the frame and the return are reverted, including those that took place in inner calls. This mimics the behavior of persistent storage." Unlike memory, values *persist across call frames* for the rest of the transaction.
  - Developers should "only leave transient storage slots with nonzero values when those slots are intended to be used by future calls within the same transaction".
  - Maximum allocation is about 9.15 MB per 30M gas.

  — [EIP-1153](https://eips.ethereum.org/EIPS/eip-1153)
- Activation: Dencun meta-EIP-7569 includes EIP-1153, mainnet epoch 269568, timestamp 1710338135 (2024-03-13). — [EIP-7569](https://eips.ethereum.org/EIPS/eip-7569)
- Comparison gas constants (go-ethereum): `ColdSloadCostEIP2929 = 2100`, `WarmStorageReadCostEIP2929 = 100`, `SstoreSetGasEIP2200 = 20000`, `SstoreResetGasEIP2200 = 5000`, `ColdAccountAccessCostEIP2929 = 2600`, `EcrecoverGas = 3000`, `TxGas = 21000`. — [go-ethereum params/protocol_params.go](https://github.com/ethereum/go-ethereum/blob/master/params/protocol_params.go)
- Compiler support:
  - Solidity 0.8.24 (Jan 2024) added `tstore()` / `tload()` as inline-assembly builtins only. ([Solidity 0.8.24 announcement](https://soliditylang.org/blog/2024/01/26/solidity-0.8.24-release-announcement/))
  - 0.8.28 (Oct 2024) added the `transient` state-variable keyword for value types only. ([Solidity 0.8.28 announcement](https://soliditylang.org/blog/2024/10/09/solidity-0.8.28-release-announcement/))
  - 0.8.34 fixed a via-IR bug in 0.8.28–0.8.33 affecting `delete` on transient variables. ([Solidity forum: v0.8.34](https://forum.soliditylang.org/t/solidity-v0-8-34-is-out/3669))
- OpenZeppelin ships `ReentrancyGuardTransient.sol` in `contracts/utils/` (file exists on master). — [OpenZeppelin Contracts](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/master/contracts/utils/ReentrancyGuardTransient.sol)
- Forta keeps the active attester, current execution hash, hash count, cursor and every attested hash in transient slots 0..4+N, via OZ `TransientSlot`. That lets "multiple contracts that operate in the same transaction… call a singleton of this contract". This gives **cross-contract, same-transaction tracking**: one attestation covers checkpoints in several protected contracts. — [SecurityValidator.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/SecurityValidator.sol)
- Forta's `AccumulatedThreshold` adds each call's value into a transient slot `keccak(selector, msg.sender)`. Venn v2 uses transient slots for the safe-function-call flag, the caller and the fee. — [Firewall.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/Firewall.sol); [VennFirewallConsumerBase.sol](https://github.com/ironblocks/firewall-consumer-v2/blob/main/contracts/consumers/VennFirewallConsumerBase.sol)

### Inferences
- **Firewall uses of transient storage:**
  - (1) Attestation staged earlier in the same transaction, consumed at the protected call, and cleared automatically, which makes cross-transaction replay impossible.
  - (2) Per-transaction outflow accumulators, to catch splitting.
  - (3) "Entered protocol X in this transaction" flags shared via a singleton, for cross-contract reentrancy or a "deposit and withdraw in the same transaction" ban.
  - (4) Snapshots for pre/post invariant checks.
- Transient storage is per transaction, not per block, so **per-block** limits still need persistent storage keyed by `block.number`, which costs 20k gas for the first write in a block.
- On chains without Cancun opcodes, transient designs will not deploy. Check L2 support per chain.

### Gaps
- No published benchmark of Forta's full per-transaction gas cost.

---

## Q5. ERC-2771 trusted forwarders, the Dec-2023 Multicall spoofing bug, and gateway vs hook architecture

### Takeaway
ERC-2771 lets a forwarder append the real sender's 20 bytes to calldata. Combining it with any self-`delegatecall` multicall allowed **arbitrary `_msgSender()` spoofing**, which was exploited in Dec 2023. The founder's "gateway" design (protected contract only accepts calls from the firewall) needs exactly this sender-forwarding trick and breaks composability. Production firewalls use the **hook pattern** instead: the protocol calls the firewall itself, with the user calling the protocol directly. Some also offer a proxy-layer interceptor that preserves `msg.sender` via `delegatecall`.

### Cited Findings
- ERC-2771 (Final): "The Trusted Forwarder… MUST append the address of the Transaction Signer (20 bytes of data) to the end of the call data." The recipient should "Extract the Transaction Signer address from the last 20 bytes of the call data… If the `msg.sender` is not a trusted forwarder… return the original `msg.sender`". `isTrustedForwarder` "SHOULD NOT consume more than 50,000 gas". — [ERC-2771](https://eips.ethereum.org/EIPS/eip-2771)
- OpenZeppelin disclosure: "On Monday, December 4th, 2023 at 9 pm UTC, OpenZeppelin received a security disclosure from the thirdweb team… Any contract implementing both Multicall and ERC-2771 is vulnerable to address spoofing… An attacker can wrap malicious calldata within a forwarded request and use Multicall's delegatecall feature to manipulate the `_msgSender()` resolution in the subcalls." It listed attacks in the wild of 84.59 ETH, 17,394 USDC, and several smaller ones. — [OpenZeppelin public disclosure, Dec 7, 2023](https://www.openzeppelin.com/news/arbitrary-address-spoofing-vulnerability-erc2771context-multicall-public-disclosure)
- OpenZeppelin's fix: the new `Multicall` "comes with a context suffix length for the ERC2771context data… any call from a trusted forwarder will be identified and adapted to every subcall." Its docs now warn "any expectations on the received `msg.data` could be bypassed by wrapping a call in Multicall." Mitigation steps were: disable trusted forwarders, pause, revoke approvals, upgrade. — [OpenZeppelin disclosure](https://www.openzeppelin.com/news/arbitrary-address-spoofing-vulnerability-erc2771context-multicall-public-disclosure)
- Follow-on bug: porting the fix to 4.9.4 introduced a duplicated `delegatecall`, so each subcall executed twice. It was fixed in 4.9.5 and 4.9.4 was deprecated. — [GHSA-699g-q6qh-q4v8](https://github.com/OpenZeppelin/openzeppelin-contracts/security/advisories/GHSA-699g-q6qh-q4v8)
- First on-chain victim: the TIME token (thirdweb code). `_msgSender()` was spoofed as the Uniswap pool to burn the pool's tokens, a loss of about 89.5 ETH according to CertiK. This is a secondary source. — [CertiK](https://www.certik.com/resources/blog/time)
- **Hook pattern (Venn):**
  - The `firewallProtected` modifier calls `IFirewall(firewall).preExecution(_msgSender(), _msgData(), value)` before the function body and `postExecution(...)` after it.
  - An `invariantProtected` variant snapshots storage slots before and after.
  - Venn warns that "Applying this modifier on functions that exit execution flow by an inline assembly 'return' call will prevent the postExecution hook from running".
  - `safeFunctionCall` enforces `require(msg.sender == _msgSender(), "FirewallConsumer: No meta transactions")`.

  — [FirewallConsumerBase.sol](https://github.com/ironblocks/onchain-firewall/blob/main/packages/onchain-firewall/contracts/FirewallConsumerBase.sol)
- **Forta's three integration styles:** `InternalFirewall` (inherit), `ExternalFirewall` (separate contract the protected contract calls) and `ProxyFirewall`. `ProxyFirewall` is "an intermediary contract between a proxy and a logic contract… intercepts any calls… and falls back to the original logic contract with delegatecall… This contract preserves msg.sender, msg.sig and msg.data". — [forta-firewall-contracts src/](https://github.com/forta-network/forta-firewall-contracts/tree/master/src); [ProxyFirewall.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/ProxyFirewall.sol)

### Inferences
- **Gateway / forwarder pattern** (founder's (a): `require(msg.sender == firewall)`, firewall forwards):
  - (1) The protocol sees `msg.sender = firewall`, so it needs ERC-2771-style sender appending, which brings in the Dec-2023 class of bugs whenever the protocol also has multicall, delegatecall batching or a second forwarder.
  - (2) Every integrator (aggregators, vaults, liquidators, other protocols) must route through the firewall or be blocked.
  - (3) Callbacks (flash-loan receivers, ERC-721/1155 hooks, Uniswap-style callbacks) re-enter the protocol directly and must also be gated, or they bypass the gateway.
  - (4) The firewall becomes a single choke point that holds approvals and value flow.
  - (5) Its only real advantage is that it can be bolted onto *new* deployments without touching function bodies.
- **Hook pattern:**
  - It keeps `msg.sender`, direct calls and composability (other contracts call the protocol as before).
  - It supports **post-execution checks** (balance deltas, invariants), which a gateway can only do from outside.
  - Costs: code changes or a proxy upgrade, per-call gas, and a hard runtime dependency on the firewall contract and its admin keys (if it reverts, the protocol halts).
- For composability, hook or proxy interception is clearly better. All production firewalls I found (Forta, Venn) use it.

### Gaps
- No primary list of all contracts affected by the ERC-2771 + Multicall bug. Secondary sources cite 515 thirdweb tokens and 25 exploited, which is unverified.

---

## Q6. ERC-7265 Circuit Breaker and other relevant ERCs/EIPs (7512, 7702, 4337, 7540, 5559)

### Takeaway
ERC-7265 **never made it into the ERC repository**. Its PR was closed during the EIPs/ERCs split in Oct 2023, and I found no re-submission in `ethereum/ERCs` as of Nov 2026. It is a useful design reference (rate-limited outflows with "revert" or "delayed settlement" modes) but not a live standard. ERC-7512 (on-chain audit records) is still Draft. EIP-7702 (live since May 2025) breaks the `tx.origin`/EOA heuristics firewalls once used. ERC-7540 (Final) is the closest finished standard for async request→claim flows.

### Cited Findings
- **ERC-7265 status:**
  - `ethereum/EIPs` PR #7265 "Add EIP: Circuit Breaker" was opened 2023-07-03 by diyahir and closed unmerged on 2023-10-25. The closing comment: "closing this pull request because we are in the process of separating EIPs and ERCs into distinct repositories… every pull request will need to be re-opened manually."
  - A GitHub search of `ethereum/ERCs` PRs for "7265" returns 0 results.
  - The Magicians thread has 5 posts, the last on 2023-10-24.

  — [EIPs PR #7265](https://github.com/ethereum/EIPs/pull/7265); [Ethereum Magicians thread](https://ethereum-magicians.org/t/eip-7265-circuit-breaker-standard/14909)
- **ERC-7265 mechanism (draft text, status "Draft" in the PR, created 2023-07-03):**
  - It "triggers a temporary halt on protocol-wide token outflows when a threshold is exceeded for a predefined metric".
  - Protected contracts call `onTokenInflow` / `onTokenOutflow(token, amount, recipient, _revertOnRateLimit)` and the native-asset equivalents.
  - When a limit triggers and `_revertOnRateLimit` is false, funds are recorded as locked (delayed settlement) and later released with `claimLockedFunds`.
  - Admin powers: `overrideRateLimit`, `startGracePeriod`, `markAsNotOperational`, `migrateFundsAfterExploit`, plus `overrideExpiredRateLimit` callable by anyone after cooldown.
  - It recommends percentage-of-TVL limits and a `minAmountToLimit` floor for bootstrapping.

  — [ERC-7265 draft text (PR head)](https://github.com/DeFi-Circuit-Breaker/EIPs/blob/ac1fc064ebdf2a7190fab1b36d7d8b2fb7edc21c/EIPS/eip-7265.md)
- **ERC-7265 criticisms and rationale:**
  - A reviewer: "Admin have way privileged roles here… `updateAssetParams`, `overrideRateLimit`, `startGracePeriod` anytime, which may raise centralized risk concerns", suggesting a timelock. ([PR #7265 comments](https://github.com/ethereum/EIPs/pull/7265))
  - frangio (OpenZeppelin) asked whether tokens could be approved and pulled with `transferFrom` instead of pre-transferred, for efficiency. ([Magicians](https://ethereum-magicians.org/t/eip-7265-circuit-breaker-standard/14909))
  - The spec itself concedes "Hacks are inherently social constructs" and that remediation needs social consensus. ([draft text](https://github.com/DeFi-Circuit-Breaker/EIPs/blob/ac1fc064ebdf2a7190fab1b36d7d8b2fb7edc21c/EIPS/eip-7265.md))
- **ERC-7512** (Onchain Representation for Audits): status **Draft**, created 2023-09-05, requires EIP-712. Authors are from Safe, OtterSec, ChainSecurity, Ackee, OpenZeppelin, Hats and Omniscia. Purpose: "a contract parseable representation of audit reports… verify that an audit has been made for a specific contract". The example is a bridge accepting only tokens with audits signed by trusted auditors. — [ERC-7512](https://eips.ethereum.org/EIPS/eip-7512)
- **EIP-7702** (Final; Pectra mainnet timestamp 1746612311 = 2025-05-07): EOAs get a delegation designator `0xef0100 || address`. It "breaks the invariant that `msg.sender == tx.origin` only happens in the topmost execution frame". `require(msg.sender == tx.origin)` used as EOA-only protection "is not affected" (tx.origin is still an EOA), but its use against "atomic sandwich attacks like flash loans… would be broken". For a delegated account, `EXTCODESIZE` returns 23. Delegated accounts "can invoke multiple calls per transaction." — [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702); [EIP-7600](https://eips.ethereum.org/EIPS/eip-7600)
- **ERC-4337** (Final): UserOperations are submitted through the `EntryPoint` by bundlers. "All EIP-7702 delegated Smart Contract Account implementations MUST check that all calls to the initialization function originate from the `entryPoint.senderCreator()`". — [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337)
- **ERC-7540** (Asynchronous ERC-4626 Tokenized Vaults): status **Final**, created 2023-10-18. Defines Request (`requestDeposit` / `requestRedeem`) → Pending → Claimable → Claimed. — [ERC-7540](https://eips.ethereum.org/EIPS/eip-7540)
- **ERC-5559** (Cross Chain Write Deferral): **Stagnant**. — [ERC-5559](https://eips.ethereum.org/EIPS/eip-5559)

### Inferences
- **Contract vs EOA detection is effectively dead as a security signal:**
  - `EXTCODESIZE == 0` fails for constructors, and since 7702 EOAs can have code.
  - `msg.sender == tx.origin` now holds for 7702 self-sponsored batches at depth > 0.
  - Under 4337, `tx.origin` is the bundler.
  - Venn's `OnlyEOAPolicy` and any attestation keyed on `tx.origin` (Venn `ApprovedCallsPolicy`, Forta stored attestations) bind to the bundler or relayer for smart-account users. They must bind to `msg.sender` / the smart-account address instead.
- ERC-7265 is a good *spec* to cite for the "delay instead of revert" idea, but adopting it does not give standards compliance. Rate-limit primitives in production live in bespoke systems (Wormhole Governor, Q7).
- ERC-7512 could become a policy input ("only interact with audited targets"), but it remains Draft.

### Gaps
- I found no authoritative list of protocols that deployed the ERC-7265 reference implementation in production.
- Whether `xERC20` / ERC-7281 bridge rate limits were ever merged could not be confirmed (no file on ERCs master).

---

## Q7. Async-compatible designs: two-step withdrawals, timelocks and escrow, threshold-based holds

### Takeaway
The asynchronous oracle idea becomes valid if the protocol never releases value in the first transaction. Withdraw becomes request → pending → finalize, or cancel on a negative verdict, with a timeout so users are never stuck. Production precedents:
- **Wormhole Governor**: 24 h delay for large transfers, plus a sliding 24 h notional cap.
- **ERC-7540** async vaults (Final).
- **ERC-7265**'s delayed-settlement mode.
- **Forta**'s "delay rather than block".

Chainlink CRE (EVM-log trigger → workflow → `writeReport` → `onReport`) is the current Chainlink-native way to deliver that verdict.

### Cited Findings
- Wormhole Governor rationale: "If token bridge transfers are unlimited and instantaneous, a bug in a single connected chain could cause the entire token bridge to be drained."
  - Mechanism: a per-chain single-transaction threshold and a 24 h threshold in USD.
  - "All large transactions have an imposed 24h finality delay before Wormhole Guardians sign them."
  - Small transfers count against a 24 h sliding-window "daily limit" and are queued when it is exceeded. Inbound transfers can "flow cancel".
  - Designed to resist sybil splitting.
  - Prices come from the maximum of several sources.
  - Acknowledged weaknesses: "Excessively high transfer activity, even if manufactured… will cause transactions to be delayed by up to 24h", and guardians "need to manually respond… within the 24h time window."

  — [Wormhole whitepaper 0007: Governor](https://github.com/wormhole-foundation/wormhole/blob/main/whitepapers/0007_governor.md)
- ERC-7540 standardizes async exits: `requestRedeem` moves shares in, the request is Pending until the vault makes it Claimable, then `redeem` / `withdraw` claims. — [ERC-7540](https://eips.ethereum.org/EIPS/eip-7540)
- ERC-7265 delayed settlement: "Delayed settlement is beneficial for cases where token outflow or token withdrawal logic is mixed with other types of logic, for instance a withdrawal function that also closes a financial position." Locked funds are claimable later or recoverable by admin after an exploit. — [ERC-7265 draft](https://github.com/DeFi-Circuit-Breaker/EIPs/blob/ac1fc064ebdf2a7190fab1b36d7d8b2fb7edc21c/EIPS/eip-7265.md)
- Forta Firewall: high-risk transactions "are not permanently blocked, but delayed… giving them time to respond." — [Forta docs](https://docs.forta.network/en/latest/what-is-forta-firewall/)
- CRE async flow building blocks: EVM Log trigger → workflow (HTTP fetches, on-chain reads, business logic) → `runtime.report()` → `evmClient.writeReport()` → `IReceiver._onReport(metadata, payload)` through `KeystoneForwarder`. — [Chainlink migration guide](https://docs.chain.link/cre/reference/clf-migration-ts)

### Inferences
- **Reference design for the founder's oracle idea:**
  1. `requestWithdraw(amount)` checks synchronous rules (Q8). Small amounts below threshold T finalize immediately. Larger ones are escrowed as `Pending{user, amount, deadline}` and emit `WithdrawRequested`.
  2. A CRE workflow, a Forta/Venn screener, or a guardian set triggers on the log, analyzes, and calls `onReport` with approve or cancel.
  3. Approve releases the funds. Cancel returns them to the protocol, or freezes them for governance.
  4. After a timeout D with no verdict, the user can call `finalize()` permissionlessly. That gives liveness and censorship resistance, so the oracle can delay but never confiscate.
  5. Use accumulated per-window caps, Governor-style, so splitting does not bypass T.
- **UX and composability cost:** any integration that expects atomic withdraws (flash-loan-based liquidations, routers, aggregators) breaks above T. Keep T high, or apply holds only to anomalous flows. Large or abnormal withdrawals are where exploit value concentrates.
- The two-step design defends against exploits whose profit must leave the protocol. It does not help with damage done *inside* one transaction that never touches the held asset, such as minting bad debt or corrupting accounting. Those still need synchronous invariants.

### Gaps
- No primary data on false-positive rates or user-impact metrics for delayed-withdrawal systems in production.
- CRE `writeReport` delivery latency is not documented.

---

## Q8. What can be checked purely on-chain, synchronously, in the same transaction? Can a flash loan be detected? Gas overhead

### Takeaway
On-chain, in the same transaction, you can enforce:
- reentrancy locks (transient);
- per-call and per-transaction balance-delta or outflow caps (Venn `BalanceChangePolicy`, Forta `AccumulatedThreshold`);
- per-block caps (storage keyed by block number);
- oracle sanity checks (Chainlink feed `updatedAt` staleness, deviation between spot and feed or TWAP, verified Data Streams reports);
- same-block deposit→withdraw bans;
- post-execution protocol invariants (Venn `invariantProtected`, Phylax-style assertions).

You **cannot reliably detect a flash loan** from inside the callee. There is no opcode or context flag for borrowed funds, and `tx.origin` tricks are broken (7702) or bypassable. You defend against the *effects* instead: price deviation, same-block round trips, outflow size. Typical overhead is a few thousand gas for transient checks, plus about 3k for `ecrecover`, plus about 2.6k per cold external firewall call. Persistent-storage policies cost tens of thousands.

### Cited Findings
- Venn `BalanceChangePolicy` "asserts that a consumer contract's balance change (for eth or tokens) doesn't exceed a configurable amount for a function call… by comparing the balance of the consumer before and after the function call". It does a `balanceOf` per monitored token in `preExecution` and `postExecution` and stores pre-balances in persistent mappings. — [BalanceChangePolicy.sol](https://github.com/ironblocks/onchain-firewall/blob/main/packages/onchain-firewall/contracts/policies/BalanceChangePolicy.sol)
- Venn's other policy contracts include `NonReentrantPolicy`, `OnlyEOAPolicy`, `AllowlistPolicy`, `BlocklistPolicy`, `ForbiddenMethodsPolicy`, `AdminCallPolicy`, `ApprovedVectorsPolicy`, `CombinedPoliciesPolicy`, plus private-invariant policies. — [onchain-firewall policies/](https://github.com/ironblocks/onchain-firewall/tree/main/packages/onchain-firewall/contracts/policies)
- Forta `AccumulatedThreshold` sums argument values per `(selector, msg.sender)` in transient storage across a transaction and requires an attestation once the sum reaches the threshold. — [Firewall.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/Firewall.sol)
- EIP-1153 lists the "till" pattern (do everything in a callback, check balance at the end) and transient reentrancy locks as intended uses. — [EIP-1153](https://eips.ethereum.org/EIPS/eip-1153)
- Data Feeds expose `updatedAt` for staleness checks (`latestRoundData`). Data Streams reports can be verified in-transaction with `verify` / `verifyBulk`. — [Using Data Feeds](https://docs.chain.link/data-feeds/using-data-feeds); [Data Streams onchain verification](https://docs.chain.link/data-streams/reference/data-streams-api/onchain-verification)
- On flash-loan and atomic-sandwich detection, EIP-7702 says: "The only execution context which is safe from atomic sandwich attacks is the topmost context, and `tx.origin == msg.sender` is the only way to detect that context". 7702 breaks this, and "relying on `tx.origin` in this way is considered bad practice, and can already be circumvented by miners conditionally including transactions in a block." — [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702)
- Research on flash-loan attack detection focuses on *external* monitoring of pending transactions (for example FrontDef and FlashGuard scanning the mempool), not detection from inside the callee. Non-price flash-loan attacks "mostly exploit zero-day vulnerabilities and usually have unique attack patterns". — [Search summary of academic sources, e.g. arXiv 2102.00626](https://arxiv.org/pdf/2102.00626) (secondary; the exact attribution of each quote to a paper was not verified)
- Sequencer-level alternative: on Linea, Phylax's Credible Layer runs "as a sidecar alongside the network's sequencer… The sidecar simulates the transaction and runs all relevant assertions… If any assertion fails → transaction is dropped and never executes." Assertions run "off-chain with higher gas limits", and "no contract modifications are required". The example assertion test costs about 805k gas, far more than an in-contract check could afford. The Linea integration was announced 2026-01-28. — [Linea docs: write and deploy assertions](https://docs.linea.build/network/how-to/write-and-deploy-assertions); [The Block](https://www.theblock.co/news/regulation/2026-01-28-consensys-backed-linea-integrates-phylaxs-credible-layer-to-proactive-prevent-smart-contract-exploits-386915)
- Opcode and gas references: `EcrecoverGas = 3000`; cold account access 2600; cold SLOAD 2100; warm read 100; SSTORE 0→non-0 20000; `Keccak256Gas = 30` + 6 per word; `TxGas = 21000`. go-ethereum also defines `MaxTxGas = 1<<24` (16,777,216) per EIP-7825, a ceiling on how much checking any single transaction can do. — [go-ethereum protocol_params.go](https://github.com/ethereum/go-ethereum/blob/master/params/protocol_params.go)

### Inferences
- **Flash-loan detection inside the callee:**
  - The callee sees `msg.sender`, `tx.origin`, calldata, state and balances. Nothing marks funds as borrowed.
  - Heuristics (caller is a contract, `tx.origin != msg.sender`, a large balance appearing in the caller this block) all have false positives (smart accounts, aggregators, 4337) and are trivially bypassed: 7702 batching, or splitting the attack across two transactions in one block.
  - Workable proxies:
    - (a) no deposit-and-withdraw or borrow in the same block per account (persistent `lastActionBlock[user]`, about 20k gas the first time in a block, about 2.9k–5k after);
    - (b) reject when the spot price used deviates from the Chainlink feed or a TWAP by more than X%;
    - (c) per-transaction and per-block outflow caps;
    - (d) post-execution invariants (solvency, share price monotonicity, total assets ≥ liabilities).
- **Gas estimates (derived from the constants above, not measured):**

  | Check | Approximate overhead per protected call |
  |---|---|
  | Transient reentrancy lock (TSTORE set + TLOAD + TSTORE clear) | about 300 gas |
  | Forta-style attestation, delivered in the same transaction | about 3,000 (ecrecover) + about 1–2k (EIP-712 hashing, calldata decode) + 100×(4+N) TSTOREs + about 2,600 (cold call to the validator singleton), then per checkpoint about 100 (warm call) + keccak + 3–4 TLOAD/TSTOREs. Total roughly **8k–15k gas** per transaction. |
  | Venn-v1-style persistent approval | first-time SSTOREs at 20k each (array length, each hash, expiration, nonce). Easily **40k–80k+ gas**, partly refunded on pop (refunds capped at 20% of transaction gas by EIP-3529, per the EIP-1153 text). |
  | Hook calling an external firewall that fans out to K policies | about 2,600 per cold contract touched + about 2,100 per cold SLOAD of config. A `BalanceChangePolicy` adds 2 external `balanceOf` calls per token plus SSTOREs. Realistically **20k–60k+ gas**. |
  | Chainlink Data Feed staleness and deviation check | one cold external call (about 2,600) + a few SLOADs inside the aggregator. Roughly **5k–10k gas**. |
  | Data Streams in-transaction verification | signature verification of a DON report. Not quantified in the docs, beyond "per-report cryptographic verification cost is the same" for `verify` and `verifyBulk`. |

- **Sequencer-level enforcement** (Phylax on Linea, Forta's rollup mode, which filters "before they get to the sequencer") is the only place where heavy off-chain-style analysis can block a transaction *before* execution without the user supplying an attestation. It exists only on L2s whose sequencer opts in, and it is centralized by construction. On Ethereum L1 there is no equivalent hook, because builders and proposers are not protocol-bound to run a firewall.

### Gaps
- No measured gas numbers from Forta or Venn.
- No primary-source benchmark of Data Streams `verify()` gas.
- I found no primary source stating outright "a flash loan is undetectable from the callee". The conclusion above is reasoned from EVM semantics and the EIP-7702 rationale.

---

## Q9. Upgradeability: can an already-deployed immutable contract be protected?

### Takeaway
A truly immutable contract **cannot be given a modifier after the fact**. You can only protect it from outside:
- an L2 sequencer-level firewall (Phylax/Linea explicitly targets immutable contracts);
- moving funds out via existing admin powers;
- front-end or RPC filtering, which does not stop direct calls.

Contracts behind proxies **can** be retrofitted, either by upgrading the implementation to one using the firewall modifiers or by inserting a proxy-layer firewall. Both Forta (`ProxyFirewall`) and Venn (`FirewallProxyIntercept`, `TransparentProxyFirewallConsumer`, `BeaconProxyFirewallConsumer`) ship such components.

### Cited Findings
- Forta `ProxyFirewall` sits between an ERC-1967 proxy and the logic contract and falls back to the logic with `delegatecall`, preserving `msg.sender`, `msg.sig` and `msg.data`. Its storage is namespaced (ERC-7201) so it does not collide. For UUPS: "To upgrade to the proxy firewall atomically, the logic contract should be invoked to modify the implementation storage on the proxy… As a next action in the same transaction, the proxy firewall should be pointed to the logic contract", using `upgradeToAndCall()` / `upgradeNextAndCall()`. — [ProxyFirewall.sol](https://github.com/forta-network/forta-firewall-contracts/blob/master/src/ProxyFirewall.sol)
- Venn ships a "Firewall protected TransparentUpgradeableProxy" that "acts the same as OpenZeppelins `TransparentUpgradeableProxy` contract, but with Ironblocks firewall built in to the proxy layer". The documented tradeoff: block explorers cannot find the implementation slot, and the `Upgraded` event fires on firewall-config changes. Venn also has `TransparentProxyFirewallConsumer` and `BeaconProxyFirewallConsumer` presets. — [FirewallProxyIntercept.sol](https://github.com/ironblocks/onchain-firewall/blob/main/packages/onchain-firewall/contracts/proxy/FirewallProxyIntercept.sol); [firewall-consumer-v2 presets](https://github.com/ironblocks/firewall-consumer-v2/tree/main/contracts/consumers/presets/proxy)
- Phylax Credible Layer: "no contract modifications are required. This means you can add protection to any contract, including immutable ones". Assertions are registered on-chain and become enforced "after a timelock period". This only applies where the sequencer runs the sidecar, currently Linea. — [Linea docs](https://docs.linea.build/network/how-to/write-and-deploy-assertions)
- ERC-7265's security considerations list "Upgradeable" as a criterion for suitable protocols. — [ERC-7265 draft](https://github.com/DeFi-Circuit-Breaker/EIPs/blob/ac1fc064ebdf2a7190fab1b36d7d8b2fb7edc21c/EIPS/eip-7265.md)
- In the ERC-2771 incident, OpenZeppelin's mitigation steps for deployed contracts were "Disable every trusted forwarder (if possible)", "Pause your contract (if possible)", "Prepare an upgrade (if possible)". Retrofitting depends entirely on pre-existing admin hooks. — [OpenZeppelin disclosure](https://www.openzeppelin.com/news/arbitrary-address-spoofing-vulnerability-erc2771context-multicall-public-disclosure)

### Inferences
- **Product implication:** the addressable market for an L1 modifier-style firewall is (a) new deployments and (b) upgradeable (proxy) protocols. Immutable protocols can only be covered on cooperating L2 sequencers, or partially via a wrapper or vault migration.
- **Upgrading to a firewall adds an upgrade/admin trust surface:** who can change checkpoints, attesters or the firewall address. ERC-7265 reviewers flagged the same concern, so put firewall admin actions behind a timelock and multisig.
- A proxy-layer firewall can only screen on calldata and `msg.value` pre-execution, plus state, unless it also wraps post-execution. Forta's `ProxyFirewall` runs checkpoints before falling through. Post-execution invariants need hook-style code in the implementation.

### Gaps
- No public adoption numbers for Forta `ProxyFirewall` or Venn proxy presets on mainnet.
- It is not documented which L2s besides Linea run Phylax's sidecar as of Nov 2026.
