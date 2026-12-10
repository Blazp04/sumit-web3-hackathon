#!/usr/bin/env bash
# Prepares the pact with bzprove and initialises the two demo requests (see script/SeedDemo.s.sol).
#
#   seed.sh [--mode mock|groth16]     which escrow to seed (default: mock)
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
bz_need forge cast jq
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
  mock) BZ_ESCROW="$(bz_manifest .contracts.AuditEscrow.address)" ;;
  groth16) BZ_ESCROW="$(bz_manifest .contracts.AuditEscrowGroth16.address)" ;;
  *) bz_die "--mode must be mock or groth16" ;;
esac
export BZ_ESCROW
mkdir -p "$BZ_WORK_DIR"

# The pact is derived from the public setup only: no scenario is involved.
"$BZPROVE" demo-request \
  --setup-artifact "$BZ_CONTRACTS/out/DemoVaultSetup.sol/DemoVaultSetup.json" \
  --escrow "$BZ_ESCROW" --request-id 1 --claimant "$(bz_manifest .roles.claimant)" \
  --scenario none --output "$BZ_WORK_DIR/pact-request.json" >/dev/null
PACT="$("$BZPROVE" pact --input "$BZ_WORK_DIR/pact-request.json")"
echo "$PACT" | jq . >"$BZ_WORK_DIR/pact.json"
BZ_SETUP_HASH="$(echo "$PACT" | jq -er .setupHash)"
BZ_TARGET_CODE_HASH="$(echo "$PACT" | jq -er .targetCodeHash)"
export BZ_SETUP_HASH BZ_TARGET_CODE_HASH
bz_log "pact: all $(echo "$PACT" | jq '.invariants | length') invariants hold after setup"
bz_log "setupHash      $BZ_SETUP_HASH"
bz_log "targetCodeHash $BZ_TARGET_CODE_HASH"

cd "$BZ_CONTRACTS"
forge script script/SeedDemo.s.sol --broadcast --rpc-url "$BZ_RPC_URL" >"$BZ_ANVIL_DIR/seed.log" 2>&1 \
  || { tail -40 "$BZ_ANVIL_DIR/seed.log" >&2; bz_die "seeding failed"; }

for id in 1 2; do
  read -r collected goal bps < <(bz_call "$BZ_ESCROW" "fundingProgress(uint256)(uint256,uint256,uint256)" "$id" | awk '{print $1}' | xargs)
  bz_log "request $id: collected $collected of $goal ($((bps / 100))%), phase $(bz_call "$BZ_ESCROW" "phaseOf(uint256)(uint8)" "$id") (3 = Auditing)"
done
