#!/usr/bin/env bash
# Run a prover subcommand and print stdout. Foundry FFI captures stdout.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="/usr/local/go/bin:${PATH}"
export PPK_KEYS="${PPK_KEYS:-$ROOT/prover/keys}"
BIN="${PPK_BIN:-/tmp/ppk}"
if [[ ! -x "$BIN" ]]; then
  (cd "$ROOT/prover" && go build -o "$BIN" ./cmd/ppk)
fi
"$BIN" "$@"
