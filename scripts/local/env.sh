#!/usr/bin/env bash
# Shared settings for the local BreachZero environment. Source this file; do not execute it.
#
# Everything here targets one chain only: a local Anvil node with chain id 31337. The helper
# `bz_require_local` is called by every script before it sends a transaction.

BZ_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export BZ_ROOT
export BZ_RPC_URL="${BZ_RPC_URL:-http://127.0.0.1:8545}"
export BZ_CHAIN_ID=31337
export BZ_CONTRACTS="$BZ_ROOT/contracts"
export BZ_ZK="$BZ_ROOT/zk"
export BZ_MANIFEST="$BZ_CONTRACTS/deployments/31337.json"
export BZ_ANVIL_DIR="$BZ_CONTRACTS/.anvil"
export BZ_WORK_DIR="${BZ_WORK_DIR:-$BZ_ZK/artifacts}"
# Anvil's public development mnemonic. These keys are known to everyone.
export BZ_MNEMONIC="test test test test test test test test test test test junk"
# Genesis timestamp of the local chain (2026-01-01T00:00:00Z), so runs start from the same clock.
export BZ_GENESIS_TIMESTAMP=1767225600

export PATH="$HOME/.cargo/bin:$HOME/.sp1/bin:$HOME/.foundry/bin:$PATH"
if [ -z "${PROTOC:-}" ] && [ -x "$BZ_ZK/.tools/protoc/bin/protoc" ]; then
  export PROTOC="$BZ_ZK/.tools/protoc/bin/protoc"
fi
export BZPROVE="${BZPROVE:-$BZ_ZK/target/release/bzprove}"

# Account roles (indices into the development mnemonic). Keep in sync with script/DemoConfig.sol.
export BZ_DEPLOYER=0 BZ_OPERATOR=1 BZ_TREASURY=2 BZ_ARBITER=3 BZ_REQUESTER=4 BZ_CONTROLLER=5
export BZ_DONOR_A=6 BZ_DONOR_B=7 BZ_SPONSOR=8 BZ_CLAIMANT=9

bz_log() { printf '\033[1;36m==>\033[0m %s\n' "$*" >&2; }
bz_die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

bz_need() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 || bz_die "$tool is not installed (see docs/development-setup.md)"
  done
}

# Private key / address of a role index.
bz_key() { cast wallet private-key "$BZ_MNEMONIC" "$1"; }
bz_role_addr() { cast wallet address --private-key "$(bz_key "$1")"; }

# Refuse to talk to anything but the local development chain.
bz_require_local() {
  case "$BZ_RPC_URL" in
    http://127.0.0.1:*|http://localhost:*) ;;
    *) bz_die "BZ_RPC_URL must point at 127.0.0.1 or localhost, got $BZ_RPC_URL" ;;
  esac
  local id
  id="$(cast chain-id --rpc-url "$BZ_RPC_URL" 2>/dev/null)" \
    || bz_die "no node at $BZ_RPC_URL (start one with scripts/local/chain.sh start)"
  [ "$id" = "$BZ_CHAIN_ID" ] || bz_die "chain id is $id, expected $BZ_CHAIN_ID; refusing to continue"
}

# Value from the deployment manifest, e.g. `bz_manifest .contracts.AuditEscrow.address`.
bz_manifest() {
  [ -f "$BZ_MANIFEST" ] || bz_die "no deployment manifest; run scripts/local/deploy.sh first"
  jq -er "$1" "$BZ_MANIFEST"
}

# bz_send <role index> <to> <signature> [args...]  (extra cast flags may follow the args)
bz_send() {
  local role="$1"; shift
  cast send --rpc-url "$BZ_RPC_URL" --private-key "$(bz_key "$role")" "$@" >/dev/null
}

bz_call() { cast call --rpc-url "$BZ_RPC_URL" "$@"; }

# Move the local chain's clock forward and mine a block.
bz_warp() {
  cast rpc --rpc-url "$BZ_RPC_URL" evm_increaseTime "$1" >/dev/null
  cast rpc --rpc-url "$BZ_RPC_URL" evm_mine >/dev/null
}

# Build bzprove (and with it the SP1 guest) if it is not there yet.
bz_ensure_bzprove() {
  if [ ! -x "$BZPROVE" ]; then
    bz_need cargo
    bz_log "building bzprove (first build takes several minutes)"
    (cd "$BZ_ZK" && cargo build --release -p bzprove) || bz_die "bzprove build failed"
  fi
}
