# Measurements

These numbers come from the local demo on this machine. They are not mainnet measurements.

The prover process stays loaded. Setup time is the wallet daemon start plus proving-key load. Approval time is consent, signing, and proving after that setup.

Measured on 29 December 2026 with `bash demo-plugin.sh`.

| Phase | Wall ms | Prover proveMillis |
| --- | --- | --- |
| Wallet daemon and proving-key load | 96841 | |
| Proving-key load reported by the prover | 96409 | |
| Stealth approval and prove | 17589 | 17184 |
| Note-pool stand-in approval and prove | 24260 | 23880 |

Both spends verified on the local chain. The note stand-in spend revealed the note opening.

## Proof system reused from the keystore reference

| Item | Value |
| --- | --- |
| Proof system | Groth16 over BLS12-381 |
| Constraints | 692506 |
| Public inputs | 17 |
| Proof size | 576 bytes |
| Circuit compile | 5.328 s |
| Local setup | 1 min 55.474 s |
| Proving key | 209919837 bytes |
| Verifying key | 1552 bytes |

Circuit compile, local setup, and key sizes were measured when this circuit was set up. The circuit was not changed in this pass.

## Fork recovery

`protocol/scripts/plugin-recovery.sh` recovered three stealth accounts from the location secret after 2001 mined blocks on a fork of Ethereum mainnet from `https://ethereum.publicnode.com`, pinned at block 26738918. A foreign secret did not recover an account.

## Slither

`slither contracts --exclude-dependencies` reported 30 results and exited 255. Contract logic was not changed to silence a linter.

| Finding | Where | Triage |
| --- | --- | --- |
| Arbitrary ETH send and low-level call | `StealthAccount`, `NotePoolStandIn` | Expected. A spend pays the recipient and the relayer named in the authorized operation. |
| `block.timestamp` comparison | `StealthAccount`, `NotePoolStandIn` | Expected. Expiry is a unix time bound into the sighash. |
| Sibling index `cursor ^ 1` | `PolicyStore` | False positive. This is a Merkle sibling index, not exponentiation. |
| Strict equality on replaced root | `PolicyStore.requireRecentRoot` | Expected. `replaced == 0` means the root is still current. |
| Assembly | generated `Groth16Verifier` | Expected in the reused verifier. |
| Naming, unused constant, long literals | generated verifier and Poseidon2 | Style findings in reused code. |
| `encodePacked` with creation code | `AccountFactory.predict` | CREATE2 init hash. The packed fields have fixed roles. |
