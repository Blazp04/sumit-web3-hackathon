#!/usr/bin/env bash
# End-to-end demonstration on the local chain, from a seeded environment to final payouts.
#
#   demo.sh [--mode mock|groth16]
#
# mock    (default) proofs are mock artifacts checked by LocalMockVerifier. No cryptography.
# groth16 real SP1 Groth16 proofs checked by the vendored SP1VerifierGroth16 (v6.1.0). Needs
#         hardware that can prove (see `bzprove env` and docs/zk-proof-generation.md).
#
# Request 1 (mUSDC) carries two findings; request 2 (native token) is a clean audit. Both go
# through the same public steps.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
bz_need cast jq
bz_require_local
bz_ensure_bzprove

MODE=mock
while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    *) bz_die "unknown argument $1" ;;
  esac
done
case "$MODE" in
  mock) ESCROW="$(bz_manifest .contracts.AuditEscrow.address)"; VERIFY_FLAGS=(--allow-mock) ;;
  groth16) ESCROW="$(bz_manifest .contracts.AuditEscrowGroth16.address)"; VERIFY_FLAGS=() ;;
  *) bz_die "--mode must be mock or groth16" ;;
esac
USDC="$(bz_manifest .contracts.MockUSDC.address)"
CLAIMANT="$(bz_manifest .roles.claimant)"
TREASURY="$(bz_manifest .roles.treasury)"
W="$BZ_WORK_DIR/demo-$MODE"
mkdir -p "$W"

phase() { bz_call "$ESCROW" "phaseOf(uint256)(uint8)" "$1"; }
usdc_of() { bz_call "$USDC" "balanceOf(address)(uint256)" "$1" | awk '{print $1}'; }
fmt_usdc() { awk -v v="$1" 'BEGIN { printf "%.2f", v / 1000000 }'; }
# Expect a call to revert with a given custom error.
expect_revert() {
  local what="$1" error="$2"; shift 2
  local selector out
  selector="$(cast sig "$error")"
  if out="$(cast call --rpc-url "$BZ_RPC_URL" "$@" 2>&1)"; then
    bz_die "$what: expected revert $error, but the call succeeded"
  fi
  echo "$out" | grep -qi -e "${selector#0x}" -e "${error%%(*}" \
    || bz_die "$what: expected $error, got: $out"
  bz_log "rejected as expected: $what ($error)"
}

[ "$(phase 1)" = 3 ] && [ "$(phase 2)" = 3 ] \
  || bz_die "requests 1 and 2 must be in phase Auditing; run scripts/local/seed.sh --mode $MODE on a fresh deployment"

# ---------------------------------------------------------------- 1. execute and prove
prove_one() { # <name> <scenario>
  local name="$1" scenario="$2"
  "$BZPROVE" demo-request \
    --setup-artifact "$BZ_CONTRACTS/out/DemoVaultSetup.sol/DemoVaultSetup.json" \
    --escrow "$ESCROW" --request-id 1 --claimant "$CLAIMANT" \
    --scenario "$scenario" --output "$W/$name.request.json" >/dev/null
  local exec_out
  # Fix the salt once so execute and prove describe the same commitment.
  jq --arg salt "0x$(openssl rand -hex 32)" '.scenario.salt = $salt' "$W/$name.request.json" >"$W/$name.tmp" \
    && mv "$W/$name.tmp" "$W/$name.request.json"
  exec_out="$("$BZPROVE" execute --input "$W/$name.request.json")"
  bz_log "$name: invariant $(echo "$exec_out" | jq -r .invariantId) $(echo "$exec_out" | jq -r .invariantBefore) -> $(echo "$exec_out" | jq -r .invariantAfter) in the SP1 guest ($(echo "$exec_out" | jq -r .diagnostics.cycles) cycles)"
  "$BZPROVE" prove --mode "$MODE" --input "$W/$name.request.json" \
    --output "$W/$name.proof.json" --witness-out "$W/$name.witness.json" >/dev/null
  "$BZPROVE" verify --input "$W/$name.proof.json" "${VERIFY_FLAGS[@]}" >/dev/null
  bz_log "$name: $MODE artifact written and verified ($(jq -r '.cryptographic | if . then "cryptographic proof" else "NOT a cryptographic proof" end' "$W/$name.proof.json"))"
}
prove_one solvency solvency
prove_one fee-recipient fee-recipient

# ---------------------------------------------------------------- 2. deliver (commitments only)
field() { jq -er "$2" "$W/$1.proof.json"; }
"$BZPROVE" findings-tree \
  --finding "$(field solvency .exploitCommitment):$(field solvency .invariantId)" \
  --finding "$(field fee-recipient .exploitCommitment):$(field fee-recipient .invariantId)" \
  --output "$W/tree-1.json" >/dev/null
"$BZPROVE" findings-tree --output "$W/tree-2.json" >/dev/null   # clean audit: random leaves only
ROOT1="$(jq -er .root "$W/tree-1.json")"; ROOT2="$(jq -er .root "$W/tree-2.json")"

commitment() { cast keccak "$(cast abi-encode "f(bytes32,bytes32,bytes32)" "$1" "$2" "$3")"; }
SUMMARY1="$(cast keccak "request 1: two findings, both fixed")"; TECH1="$(cast keccak "request 1 technical write-up")"
SUMMARY2="$(cast keccak "request 2: no findings at tier low or above")"; TECH2="$(cast keccak "request 2 technical write-up")"
SALT1="0x$(openssl rand -hex 32)"; SALT2="0x$(openssl rand -hex 32)"
RUN_HASH="$(cast keccak "pipeline=breachzero-demo;model=scripted")"

bz_send "$BZ_OPERATOR" "$ESCROW" "commitReport(uint256,bytes32,bytes32,bytes32)" 1 "$(commitment "$SUMMARY1" "$TECH1" "$SALT1")" "$ROOT1" "$RUN_HASH"
bz_send "$BZ_OPERATOR" "$ESCROW" "commitReport(uint256,bytes32,bytes32,bytes32)" 2 "$(commitment "$SUMMARY2" "$TECH2" "$SALT2")" "$ROOT2" "$RUN_HASH"
bz_log "reports delivered: request 1 (2 findings) and request 2 (clean) expose the same artifact shape"
bz_log "  request 1 findingsRoot $ROOT1"
bz_log "  request 2 findingsRoot $ROOT2"

# ---------------------------------------------------------------- 3. acknowledgement, base fee
TREASURY_BEFORE="$(usdc_of "$TREASURY")"
bz_send "$BZ_CONTROLLER" "$ESCROW" "acknowledge(uint256)" 1
bz_send "$BZ_DONOR_B" "$ESCROW" "releaseBaseFee(uint256)" 1
bz_log "request 1 acknowledged by the controller; base fee $(fmt_usdc $(( $(usdc_of "$TREASURY") - TREASURY_BEFORE ))) mUSDC released to the treasury"

SOLVENCY_ARGS=(1 "$(field solvency .publicValues)" "$(field solvency .proof)" "$(jq -c '.findings[0].proof' "$W/tree-1.json" | tr -d '"')")
FEE_ARGS=(1 "$(field fee-recipient .publicValues)" "$(field fee-recipient .proof)" "$(jq -c '.findings[1].proof' "$W/tree-1.json" | tr -d '"')")
SUBMIT_SIG="submitFinding(uint256,bytes,bytes,bytes32[])"
expect_revert "finding submitted before the disclosure date" "DisclosureNotReached()" "$ESCROW" "$SUBMIT_SIG" "${SOLVENCY_ARGS[@]}"

# Request 2: the controller stays silent, so the acknowledgement window has to lapse.
bz_warp $((7 * 86400 + 1))
bz_send "$BZ_DONOR_A" "$ESCROW" "releaseBaseFee(uint256)" 2
bz_log "request 2: acknowledgement window lapsed, base fee released by a donor (no operator involved)"

# ---------------------------------------------------------------- 4. disclosure, findings
bz_warp $((30 * 86400))
bz_log "clock moved past the 30 day embargo"
# Request 2 reached its disclosure date a second ago: even the operator cannot settle it until a
# full challenge window has passed, so a finding could still be submitted.
expect_revert "operator settling before findings had their window" "SettlementNotAllowed()" --from "$(bz_manifest .roles.operator)" "$ESCROW" "settle(uint256)" 2
CLAIMANT_BEFORE="$(usdc_of "$CLAIMANT")"
# Submitted by a donor: any account can relay, the reward still goes to the committed claimant.
bz_send "$BZ_DONOR_B" "$ESCROW" "$SUBMIT_SIG" "${SOLVENCY_ARGS[@]}"
bz_send "$BZ_DONOR_B" "$ESCROW" "$SUBMIT_SIG" "${FEE_ARGS[@]}"
bz_log "both findings accepted by the $MODE verifier escrow; severity read from the pact (tiers 4 and 3)"
expect_revert "the same finding submitted twice" "CommitmentAlreadyUsed()" "$ESCROW" "$SUBMIT_SIG" "${SOLVENCY_ARGS[@]}"

bz_warp $((3 * 86400 + 1))
bz_send "$BZ_DONOR_A" "$ESCROW" "finalizeFinding(uint256,bytes32)" 1 "$(field solvency .exploitCommitment)"
bz_send "$BZ_DONOR_A" "$ESCROW" "finalizeFinding(uint256,bytes32)" 1 "$(field fee-recipient .exploitCommitment)"
# Anyone holding the summary can reveal it; only the operator can say where it is hosted.
bz_send "$BZ_DONOR_A" "$ESCROW" "revealReport(uint256,bytes32,bytes32,bytes32)" 1 "$SUMMARY1" "$TECH1" "$SALT1"
bz_send "$BZ_DONOR_A" "$ESCROW" "revealReport(uint256,bytes32,bytes32,bytes32)" 2 "$SUMMARY2" "$TECH2" "$SALT2"
bz_send "$BZ_OPERATOR" "$ESCROW" "publishReportURI(uint256,string)" 1 "ipfs://breachzero-demo/report-1"
bz_send "$BZ_OPERATOR" "$ESCROW" "publishReportURI(uint256,string)" 2 "ipfs://breachzero-demo/report-2"
bz_log "challenge window over: findings finalized, both report summaries revealed and matched to their commitments"

# ---------------------------------------------------------------- 5. settlement and payouts
bz_send "$BZ_OPERATOR" "$ESCROW" "settle(uint256)" 1
bz_send "$BZ_OPERATOR" "$ESCROW" "settle(uint256)" 2
bz_send "$BZ_DONOR_B" "$ESCROW" "withdrawReward(uint256,bytes32)" 1 "$(field solvency .exploitCommitment)"
bz_send "$BZ_DONOR_B" "$ESCROW" "withdrawReward(uint256,bytes32)" 1 "$(field fee-recipient .exploitCommitment)"
expect_revert "a reward withdrawn twice" "RewardAlreadyPaid()" "$ESCROW" "withdrawReward(uint256,bytes32)" 1 "$(field solvency .exploitCommitment)"
bz_log "rewards paid to the claimant: $(fmt_usdc $(( $(usdc_of "$CLAIMANT") - CLAIMANT_BEFORE ))) mUSDC (critical 400 + high 150)"

for role in donorA donorB sponsor; do
  account="$(bz_manifest ".roles.$role")"
  before="$(usdc_of "$account")"
  bz_send "$BZ_DONOR_B" "$ESCROW" "claimRefund(uint256,address)" 1 "$account"
  bz_log "request 1 leftover refund to $role: $(fmt_usdc $(( $(usdc_of "$account") - before ))) mUSDC"
done
for role in donorA donorB; do
  account="$(bz_manifest ".roles.$role")"
  owed="$(bz_call "$ESCROW" "refundOf(uint256,address)(uint256)" 2 "$account" | awk '{print $1}')"
  bz_send "$BZ_DONOR_B" "$ESCROW" "claimRefund(uint256,address)" 2 "$account"
  bz_log "request 2 (clean audit) refund to $role: $(cast from-wei "$owed") ETH"
done

[ "$(phase 1)" = 7 ] && [ "$(phase 2)" = 7 ] || bz_die "requests did not reach phase Settled"
bz_log "done: both requests settled. Disclosed findings on request 1: $(bz_call "$ESCROW" "findingCount(uint256)(uint256)" 1), on request 2: $(bz_call "$ESCROW" "findingCount(uint256)(uint256)" 2)"
bz_log "artifacts in $W (the *.witness.json and tree files are private until disclosure)"
