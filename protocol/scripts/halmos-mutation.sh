#!/usr/bin/env bash
# Each Halmos check must fail when the guarded contract check is removed.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="${HOME}/.foundry/bin:${HOME}/.local/bin:${PATH}"

run_halmos() {
  halmos --contract PolicyStoreHalmosTest --function "$1" --solver-timeout-assertion 0
}

run_note_halmos() {
  halmos --contract NotePoolHalmosTest --function "$1" --solver-timeout-assertion 0
}

forge build --ast --force >/dev/null

echo "baseline checks"
run_halmos check_zeroCommitmentReverts
run_halmos check_defaultPolicyRestoreReverts
run_halmos check_staleRootReverts
run_halmos check_nonceIncrements
run_halmos check_rootValidAtAge64AndStaleAt65
run_halmos check_replayReverts
run_halmos check_sighashBindsRecipient

mutate_and_expect_failure() {
  local file="$1"
  local from="$2"
  local to="$3"
  local check="$4"
  cp "$file" "$file.bak"
  python3 - "$file" "$from" "$to" << 'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
old, new = sys.argv[2], sys.argv[3]
if old not in text:
    raise SystemExit(f"mutation target missing in {path}")
path.write_text(text.replace(old, new, 1))
PY
  forge build --ast --force >/dev/null
  set +e
  run_halmos "$check"
  status=$?
  set -e
  mv "$file.bak" "$file"
  forge build --ast --force >/dev/null
  if [[ $status -eq 0 ]]; then
    echo "mutation of $check did not fail"
    exit 1
  fi
  echo "mutation of $check failed as required"
}

mutate_and_expect_failure \
  contracts/PolicyStore.sol \
  'if (newCommitment == bytes32(0)) revert ZeroCommitment();' \
  'if (false && newCommitment == bytes32(0)) revert ZeroCommitment();' \
  check_zeroCommitmentReverts

mutate_and_expect_failure \
  contracts/PolicyStore.sol \
  'if (newCommitment == policyKey) revert DefaultPolicyRestore();' \
  'if (false && newCommitment == policyKey) revert DefaultPolicyRestore();' \
  check_defaultPolicyRestoreReverts

mutate_and_expect_failure \
  contracts/PolicyStore.sol \
  'if (replaced == 0 || block.number < replaced || block.number - replaced > MAX_ROOT_AGE) {' \
  'if (false && (replaced == 0 || block.number < replaced || block.number - replaced > MAX_ROOT_AGE)) {' \
  check_staleRootReverts

mutate_and_expect_failure \
  contracts/PolicyStore.sol \
  'nonces[policyKey] = nonce;' \
  'nonces[policyKey] = nonce - 1;' \
  check_nonceIncrements

mutate_and_expect_failure \
  contracts/PolicyStore.sol \
  'block.number - replaced > MAX_ROOT_AGE' \
  'block.number - replaced > MAX_ROOT_AGE + 1' \
  check_rootValidAtAge64AndStaleAt65

mutate_and_expect_failure \
  contracts/StealthAccount.sol \
  'nonce += 1;' \
  'nonce += 0;' \
  check_replayReverts

mutate_and_expect_failure \
  contracts/StealthAccount.sol \
  $'            recipient,\n            amount,\n            keccak256(data),' \
  $'            address(0),\n            amount,\n            keccak256(data),' \
  check_sighashBindsRecipient

echo "note pool baseline checks"
run_note_halmos check_replayReverts
run_note_halmos check_sighashBindsRecipient
run_note_halmos check_expiredReverts
run_note_halmos check_staleRootReverts

mutate_note_and_expect_failure() {
  local file="$1"
  local from="$2"
  local to="$3"
  local check="$4"
  cp "$file" "$file.bak"
  python3 - "$file" "$from" "$to" << 'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
old, new = sys.argv[2], sys.argv[3]
if old not in text:
    raise SystemExit(f"mutation target missing in {path}")
path.write_text(text.replace(old, new, 1))
PY
  forge build --ast --force >/dev/null
  set +e
  run_note_halmos "$check"
  status=$?
  set -e
  mv "$file.bak" "$file"
  forge build --ast --force >/dev/null
  if [[ $status -eq 0 ]]; then
    echo "mutation of $check did not fail"
    exit 1
  fi
  echo "mutation of $check failed as required"
}

mutate_note_and_expect_failure \
  contracts/NotePoolStandIn.sol \
  'if (spent[nullifier]) revert AlreadySpent();' \
  'if (false && spent[nullifier]) revert AlreadySpent();' \
  check_replayReverts

mutate_note_and_expect_failure \
  contracts/NotePoolStandIn.sol \
  $'            commitment,\n            nullifier,\n            recipient,' \
  $'            commitment,\n            nullifier,\n            address(0),' \
  check_sighashBindsRecipient

mutate_note_and_expect_failure \
  contracts/NotePoolStandIn.sol \
  'if (block.timestamp > expiry) revert Expired();' \
  'if (false && block.timestamp > expiry) revert Expired();' \
  check_expiredReverts

mutate_note_and_expect_failure \
  contracts/NotePoolStandIn.sol \
  'store.requireRecentRoot(root);' \
  'if (false) store.requireRecentRoot(root);' \
  check_staleRootReverts

echo "halmos mutation checks passed"
