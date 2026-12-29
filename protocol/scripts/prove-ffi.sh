#!/usr/bin/env bash
# Print only the prover JSON. Foundry FFI captures stdout.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="/usr/local/go/bin:${PATH}"
export PPK_KEYS="${PPK_KEYS:-$ROOT/prover/keys}"
BIN="${PPK_BIN:-/tmp/ppk}"
if [[ ! -x "$BIN" ]]; then
  (cd "$ROOT/prover" && go build -o "$BIN" ./cmd/ppk)
fi
if [[ -n "${PPK_ADDR:-}" ]]; then
  python3 - "$1" "$PPK_ADDR" << 'PY'
import json, socket, sys
req = open(sys.argv[1]).read().strip()
host, port = sys.argv[2].split(":")
s = socket.create_connection((host, int(port)), timeout=180)
s.sendall(req.encode() + b"\n")
data = b""
while not data.endswith(b"\n"):
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
d = json.loads(data)
if "error" in d:
    raise SystemExit(d["error"])
d["proofHex"] = "0x" + d["proofHex"].removeprefix("0x")
print(json.dumps(d))
PY
else
  out="$("$BIN" prove "$1")"
  printf '%s\n' "$out" | awk '/^\{/{line=$0} END{print line}' | python3 -c 'import json,sys; d=json.load(sys.stdin); d["proofHex"]="0x"+d["proofHex"].removeprefix("0x"); print(json.dumps(d))'
fi
