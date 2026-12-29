#!/usr/bin/env bash
# Recover CREATE2 accounts from the secret after 2000 blocks on a mainnet fork.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="${HOME}/.foundry/bin:${PATH}"
RPC_FORK="${MAINNET_RPC:-https://ethereum.publicnode.com}"
FORK_BLOCK="${FORK_BLOCK:-$(cast block-number --rpc-url "$RPC_FORK")}"
PORT=8548
LOCAL="http://127.0.0.1:${PORT}"
KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80

anvil --port "$PORT" --hardfork prague --fork-url "$RPC_FORK" --fork-block-number "$FORK_BLOCK" --retries 8 --fork-retry-backoff 1000 >/tmp/ppk-fork-anvil.log 2>&1 &
ANVIL_PID=$!
cleanup() { kill "$ANVIL_PID" >/dev/null 2>&1 || true; }
trap cleanup EXIT

for _ in $(seq 1 60); do
  if cast chain-id --rpc-url "$LOCAL" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
cast chain-id --rpc-url "$LOCAL" >/dev/null

INNER=$(forge create contracts/verifier/Groth16Verifier.sol:Verifier --rpc-url "$LOCAL" --private-key "$KEY" --broadcast --json | python3 -c "import sys,json; print(json.load(sys.stdin)['deployedTo'])")
VERIFIER=$(forge create contracts/PolicyVerifier.sol:PolicyVerifier --rpc-url "$LOCAL" --private-key "$KEY" --broadcast --json --constructor-args "$INNER" | python3 -c "import sys,json; print(json.load(sys.stdin)['deployedTo'])")
STORE=$(forge create contracts/PolicyStore.sol:PolicyStore --rpc-url "$LOCAL" --private-key "$KEY" --broadcast --json --constructor-args "$VERIFIER" | python3 -c "import sys,json; print(json.load(sys.stdin)['deployedTo'])")
FACTORY=$(forge create contracts/AccountFactory.sol:AccountFactory --rpc-url "$LOCAL" --private-key "$KEY" --broadcast --json --constructor-args "$STORE" "$VERIFIER" | python3 -c "import sys,json; print(json.load(sys.stdin)['deployedTo'])")

python3 - "$FACTORY" "$LOCAL" "$KEY" "$RPC_FORK" << 'PY'
import json, subprocess, sys
from Crypto.Hash import keccak

factory, rpc, key, fork = sys.argv[1:]

def k(data):
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()

def run(cmd):
    return subprocess.check_output(cmd, text=True).strip()

secret = bytes([0x11]) * 32
policy_key = k(secret + bytes([0x22]) * 32)
created = []
for index in range(3):
    salt = k(secret + index.to_bytes(8, "big"))
    sph = k(salt + policy_key)
    run(["cast", "send", factory, "create(bytes32)", "0x" + sph.hex(), "--rpc-url", rpc, "--private-key", key])
    predicted = run(["cast", "call", factory, "predict(bytes32)(address)", "0x" + sph.hex(), "--rpc-url", rpc]).split()[0]
    created.append(predicted)

pending_salt = k(secret + (3).to_bytes(8, "big"))
pending_sph = k(pending_salt + policy_key)
pending = run(["cast", "call", factory, "predict(bytes32)(address)", "0x" + pending_sph.hex(), "--rpc-url", rpc]).split()[0]
run(["cast", "send", pending, "--value", "1ether", "--rpc-url", rpc, "--private-key", key])
pending_code = run(["cast", "code", pending, "--rpc-url", rpc])
if pending_code not in ("0x", "0x0"):
    raise SystemExit("counterfactual account was already deployed")

for _ in range(2001):
    run(["cast", "rpc", "evm_mine", "--rpc-url", rpc])

for index, expected in enumerate(created):
    salt = k(secret + index.to_bytes(8, "big"))
    sph = k(salt + policy_key)
    predicted = run(["cast", "call", factory, "predict(bytes32)(address)", "0x" + sph.hex(), "--rpc-url", rpc]).split()[0]
    if predicted.lower() != expected.lower():
        raise SystemExit("recovered address mismatch")
    code = run(["cast", "code", predicted, "--rpc-url", rpc])
    if code in ("0x", "0x0"):
        raise SystemExit("recovered account has no code")
    stored = run(["cast", "call", predicted, "senderPolicyHash()(bytes32)", "--rpc-url", rpc]).split()[0]
    if stored.lower() != "0x" + sph.hex():
        raise SystemExit("recovered policy hash mismatch")

recovered_pending = run(["cast", "call", factory, "predict(bytes32)(address)", "0x" + pending_sph.hex(), "--rpc-url", rpc]).split()[0]
if recovered_pending.lower() != pending.lower():
    raise SystemExit("recovery missed the funded undeployed account")
if run(["cast", "code", recovered_pending, "--rpc-url", rpc]) not in ("0x", "0x0"):
    raise SystemExit("undeployed account unexpectedly has code")
pending_balance = run(["cast", "balance", recovered_pending, "--rpc-url", rpc]).split()[0]
if int(pending_balance) != 10**18:
    raise SystemExit("recovery missed the funded undeployed balance")

foreign = bytes([0x99]) * 32
foreign_key = k(foreign + bytes([0x22]) * 32)
foreign_salt = k(foreign + (0).to_bytes(8, "big"))
foreign_sph = k(foreign_salt + foreign_key)
foreign_addr = run(["cast", "call", factory, "predict(bytes32)(address)", "0x" + foreign_sph.hex(), "--rpc-url", rpc]).split()[0]
code = run(["cast", "code", foreign_addr, "--rpc-url", rpc])
if code not in ("0x", "0x0"):
    raise SystemExit("foreign key recovered an account")
print(json.dumps({"fork": fork, "accounts": created, "foreign": foreign_addr, "blocks": 2001}))
PY
