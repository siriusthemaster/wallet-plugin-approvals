#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export PATH="/usr/local/go/bin:${HOME}/.foundry/bin:${HOME}/.local/bin:${PATH}"
bash scripts/bootstrap.sh
node --experimental-strip-types src/demo/plugin-demo.ts
