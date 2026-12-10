#!/usr/bin/env bash
# Generates a REAL SP1 Groth16 proof of the demo scenario and installs it as the fixture for
# contracts/test/Groth16Fixture.t.sol. Run this on hardware that can prove; check first with
#
#   zk/target/release/bzprove --pretty env
#
# This script never produces a mock: if real proving is not possible it stops with an error.
#
#   groth16-fixture.sh [solvency|fee-recipient]
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
bz_need forge jq
bz_ensure_bzprove

SCENARIO="${1:-solvency}"
# Address of the Groth16-verifier escrow on a fresh local deployment (deployer nonce 4). The proof
# is bound to this address; the test places the escrow code there.
ESCROW=0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9
CLAIMANT=0xa0Ee7A142d267C1f36714E4a8F75612F20a79720
W="$BZ_WORK_DIR/groth16-fixture"
mkdir -p "$W"
(cd "$BZ_CONTRACTS" && forge build >/dev/null)

"$BZPROVE" demo-request --setup-artifact "$BZ_CONTRACTS/out/DemoVaultSetup.sol/DemoVaultSetup.json" \
  --escrow "$ESCROW" --request-id 1 --claimant "$CLAIMANT" --scenario "$SCENARIO" \
  --output "$W/request.json" >/dev/null

bz_log "proving (this takes a while and needs the hardware listed in docs/zk-proof-generation.md)"
"$BZPROVE" prove --mode groth16 --input "$W/request.json" --output "$W/proof.json" \
  --witness-out "$W/witness.json" >/dev/null
"$BZPROVE" verify --input "$W/proof.json" >/dev/null
[ "$(jq -r .cryptographic "$W/proof.json")" = true ] || bz_die "artifact is not a cryptographic proof"

mkdir -p "$BZ_CONTRACTS/test/fixtures"
cp "$W/proof.json" "$BZ_CONTRACTS/test/fixtures/groth16-proof.json"
bz_log "real Groth16 proof verified off-chain and installed; now run:"
bz_log "  (cd contracts && forge test --match-contract Groth16FixtureTest -vv)"
