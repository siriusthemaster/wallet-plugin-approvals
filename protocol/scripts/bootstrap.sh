#!/usr/bin/env bash
# Build the prover and, on a clean checkout, run the local trusted setup.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/usr/local/go/bin:${HOME}/.foundry/bin:${PATH}"
(cd prover && go build -o /tmp/ppk ./cmd/ppk)
if [[ ! -f prover/keys/proving.key || ! -f prover/keys/circuit.ccs ]]; then
  echo "proving key missing; running setup"
  (cd prover && /tmp/ppk setup keys)
fi
cp prover/keys/Groth16Verifier.sol contracts/verifier/Groth16Verifier.sol
