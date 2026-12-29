#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/usr/local/go/bin:${HOME}/.foundry/bin:${HOME}/.local/bin:${PATH}"
bash scripts/bootstrap.sh
SHA=$(git -C .. rev-parse HEAD)
SEED=$(python3 - << PY
import hashlib
print(int(hashlib.sha256(b"$SHA").hexdigest()[:16], 16))
PY
)
echo "fuzz seed from commit $SHA: $SEED"
forge test --fuzz-seed "$SEED"
(cd prover && go test ./...)
if [[ -f package.json ]]; then
  npm test
  npm run conformance
fi
