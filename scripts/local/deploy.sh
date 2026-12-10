#!/usr/bin/env bash
# Deploys the BreachZero demo environment to the local chain and writes the deployment manifest.
#
#   deploy.sh
#
# Equivalent to:
#   BZ_PROGRAM_VKEY=$(bzprove vkey | jq -r .programVKey) \
#     forge script script/Deploy.s.sol --broadcast --rpc-url http://127.0.0.1:8545
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
bz_need forge cast jq
bz_require_local
bz_ensure_bzprove

BZ_PROGRAM_VKEY="$("$BZPROVE" vkey | jq -er .programVKey)"
export BZ_PROGRAM_VKEY
bz_log "program vkey $BZ_PROGRAM_VKEY"

cd "$BZ_CONTRACTS"
forge script script/Deploy.s.sol --broadcast --rpc-url "$BZ_RPC_URL" >"$BZ_ANVIL_DIR/deploy.log" 2>&1 \
  || { tail -40 "$BZ_ANVIL_DIR/deploy.log" >&2; bz_die "deployment failed"; }

bz_log "deployed; manifest at $BZ_MANIFEST"
jq -r '.contracts | to_entries[] | "\(.key)\t\(.value.address)"' "$BZ_MANIFEST" | column -t >&2
