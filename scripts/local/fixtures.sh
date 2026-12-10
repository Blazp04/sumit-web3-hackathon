#!/usr/bin/env bash
# Regenerates the committed test fixtures in zk/fixtures from the current contracts and guest.
#
#   fixtures.sh
#
# Run it after changing the demo contracts, the compiler settings or the guest program (which
# changes the program vkey). The fixtures use fixed salts so the vectors are reproducible; real
# runs always draw a fresh random salt.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
bz_need forge jq
bz_ensure_bzprove

OUT="$BZ_ZK/fixtures"
# Address of the mock-verifier escrow on a fresh local deployment (deployer nonce 3).
ESCROW=0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9
CLAIMANT=0xa0Ee7A142d267C1f36714E4a8F75612F20a79720
ARTIFACT="$BZ_CONTRACTS/out/DemoVaultSetup.sol/DemoVaultSetup.json"
mkdir -p "$OUT" "$BZ_WORK_DIR"
(cd "$BZ_CONTRACTS" && forge build >/dev/null)

gen() { # <name> <scenario> <salt byte>
  local salt; salt="0x$(printf "%0.s$3" $(seq 1 32))"
  "$BZPROVE" demo-request --setup-artifact "$ARTIFACT" --escrow "$ESCROW" --request-id 1 \
    --claimant "$CLAIMANT" --scenario "$2" --salt "$salt" --output "$OUT/$1.request.json" >/dev/null
  "$BZPROVE" prove --mode mock --input "$OUT/$1.request.json" --output "$OUT/$1.mock-proof.json" \
    --metrics-out "$BZ_WORK_DIR/fixture-$1.metrics.json" >/dev/null
}
gen demo-solvency solvency 11
gen demo-fee-recipient fee-recipient 22

PACT="$("$BZPROVE" pact --input "$OUT/demo-solvency.request.json")"
jq -n \
  --argjson pact "$PACT" \
  --slurpfile solvency "$OUT/demo-solvency.mock-proof.json" \
  --slurpfile fee "$OUT/demo-fee-recipient.mock-proof.json" \
  '{
    note: "Reference vectors produced by the Rust side (bzprove). contracts/test/ProofTypes.t.sol recomputes every value in Solidity from the request files.",
    programVKey: $solvency[0].programVKey,
    setupHash: $pact.setupHash,
    invariantsHash: $pact.invariantsHash,
    targetCodeHash: $pact.targetCodeHash,
    setupAddress: $pact.setupAddress,
    targetAddress: $pact.targetAddress,
    solvency: ($solvency[0] | {invariantId, exploitCommitment, findingLeaf, publicValues, proof}),
    feeRecipient: ($fee[0] | {invariantId, exploitCommitment, findingLeaf, publicValues, proof})
  }' >"$OUT/vectors.json"
bz_log "fixtures written to $OUT"
ls -1 "$OUT" >&2
