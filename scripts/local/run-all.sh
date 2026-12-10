#!/usr/bin/env bash
# Fresh chain -> deploy -> seed -> full demonstration, in one command.
#
#   run-all.sh [--mode mock|groth16]
set -euo pipefail
HERE="$(dirname "${BASH_SOURCE[0]}")"
source "$HERE/env.sh"
(cd "$BZ_CONTRACTS" && forge build >/dev/null)
"$HERE/chain.sh" reset
"$HERE/deploy.sh"
"$HERE/seed.sh" "$@"
"$HERE/chain.sh" save demo-funded
"$HERE/demo.sh" "$@"
