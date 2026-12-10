#!/usr/bin/env bash
# Local blockchain lifecycle (Anvil, chain id 31337).
#
#   chain.sh start           start Anvil in the background
#   chain.sh stop            stop it
#   chain.sh status          show whether it runs, block number and timestamp
#   chain.sh reset           wipe the chain back to an empty genesis (restart)
#   chain.sh save <name>     save the current chain state under <name>
#   chain.sh restore <name>  restart Anvil and load a saved state
#   chain.sh states          list saved states
#   chain.sh warp <seconds>  move the clock forward and mine a block
#   chain.sh fund <address> [eth] [musdc]   top up a demo account
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
bz_need anvil cast jq

PID_FILE="$BZ_ANVIL_DIR/anvil.pid"
LOG_FILE="$BZ_ANVIL_DIR/anvil.log"
STATE_DIR="$BZ_ANVIL_DIR/states"
PORT="${BZ_RPC_URL##*:}"
mkdir -p "$STATE_DIR"

running() { [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; }

start() {
  if running; then bz_log "anvil already running (pid $(cat "$PID_FILE"))"; return; fi
  if cast chain-id --rpc-url "$BZ_RPC_URL" >/dev/null 2>&1; then
    bz_die "something else already answers at $BZ_RPC_URL; stop it or set BZ_RPC_URL"
  fi
  nohup anvil --host 127.0.0.1 --port "$PORT" --chain-id "$BZ_CHAIN_ID" --hardfork prague \
    --accounts 10 --balance 10000 --mnemonic "$BZ_MNEMONIC" \
    --timestamp "$BZ_GENESIS_TIMESTAMP" >"$LOG_FILE" 2>&1 &
  echo $! >"$PID_FILE"
  for _ in $(seq 1 50); do
    cast chain-id --rpc-url "$BZ_RPC_URL" >/dev/null 2>&1 && break
    sleep 0.1
  done
  bz_require_local
  bz_log "anvil running at $BZ_RPC_URL (pid $(cat "$PID_FILE"), log $LOG_FILE)"
}

# JSON-RPC call whose single parameter is the contents of a file. The state blob is too large to
# pass on a command line.
rpc_with_file() { # <method> <file>
  local payload="$BZ_ANVIL_DIR/rpc-payload.json" out
  jq -n --arg method "$1" --rawfile blob "$2" \
    '{jsonrpc: "2.0", id: 1, method: $method, params: [$blob | rtrimstr("\n")]}' >"$payload"
  out="$(curl -sS -H 'content-type: application/json' --data-binary @"$payload" "$BZ_RPC_URL")"
  rm -f "$payload"
  echo "$out" | jq -e '.result == true' >/dev/null || bz_die "$1 failed: $(echo "$out" | head -c 300)"
}

stop() {
  if running; then
    kill "$(cat "$PID_FILE")" && bz_log "anvil stopped"
    for _ in $(seq 1 50); do running || break; sleep 0.1; done
  else
    bz_log "anvil is not running"
  fi
  rm -f "$PID_FILE"
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  status)
    if cast chain-id --rpc-url "$BZ_RPC_URL" >/dev/null 2>&1; then
      bz_require_local
      echo "running   $BZ_RPC_URL  chain $BZ_CHAIN_ID"
      echo "block     $(cast block-number --rpc-url "$BZ_RPC_URL")"
      echo "timestamp $(cast block latest --field timestamp --rpc-url "$BZ_RPC_URL")"
    else
      echo "stopped"
    fi ;;
  reset)
    stop
    rm -f "$BZ_MANIFEST"
    start
    bz_log "chain reset to genesis; run scripts/local/deploy.sh to redeploy" ;;
  save)
    [ -n "${2:-}" ] || bz_die "usage: chain.sh save <name>"
    bz_require_local
    # anvil_dumpState returns the whole chain (state, blocks, clock) as one hex blob.
    cast rpc --rpc-url "$BZ_RPC_URL" anvil_dumpState | jq -r . >"$STATE_DIR/$2.state"
    [ -f "$BZ_MANIFEST" ] && cp "$BZ_MANIFEST" "$STATE_DIR/$2.manifest.json"
    bz_log "saved state '$2' ($(wc -c <"$STATE_DIR/$2.state" | tr -d ' ') bytes)" ;;
  restore)
    [ -n "${2:-}" ] || bz_die "usage: chain.sh restore <name>"
    [ -f "$STATE_DIR/$2.state" ] || bz_die "no saved state '$2' (see: chain.sh states)"
    stop
    start
    rpc_with_file anvil_loadState "$STATE_DIR/$2.state"
    [ -f "$STATE_DIR/$2.manifest.json" ] && cp "$STATE_DIR/$2.manifest.json" "$BZ_MANIFEST"
    bz_log "restored state '$2' (block $(cast block-number --rpc-url "$BZ_RPC_URL"))" ;;
  states) ls -1 "$STATE_DIR" 2>/dev/null | sed -n 's/\.state$//p' | sort ;;
  warp)
    [ -n "${2:-}" ] || bz_die "usage: chain.sh warp <seconds>"
    bz_require_local
    bz_warp "$2"
    bz_log "clock moved forward by $2 s; now $(cast block latest --field timestamp --rpc-url "$BZ_RPC_URL")" ;;
  fund)
    [ -n "${2:-}" ] || bz_die "usage: chain.sh fund <address> [eth] [musdc]"
    bz_require_local
    eth="${3:-100}"; musdc="${4:-10000}"
    cast rpc --rpc-url "$BZ_RPC_URL" anvil_setBalance "$2" "$(cast to-hex "$(cast to-wei "$eth")")" >/dev/null
    if [ -f "$BZ_MANIFEST" ]; then
      bz_send "$BZ_DEPLOYER" "$(bz_manifest .contracts.MockUSDC.address)" "mint(address,uint256)" "$2" "$((musdc * 1000000))"
    fi
    bz_log "funded $2 with $eth ETH and $musdc mUSDC" ;;
  *) sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
