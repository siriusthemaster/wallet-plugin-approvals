# Wallet approval interface

This is a proposal with a working prototype. It is not a standard.

Kohaku at commit `80ab3b587178514f931dc367f341c73da928410b` (still current master on 29 December 2026) gives every plugin a `Host` with `network`, `storage`, `keystore`, and `provider`. `Keystore.deriveAt(path)` returns a private key. `scopeKeystore` limits paths. The plugin still receives the key.

This prototype keeps that host shape and adds `approvals` next to `keystore`.

## Host extension

```ts
type ApprovalHost = Host & {
  approvals: {
    describe(request: AuthorizationRequest): Promise<string>;
    requestApproval(request: AuthorizationRequest): Promise<Approval>;
    proveOperation(request: AuthorizationRequest, approval: Approval): Promise<OperationProof>;
  };
};
```

A plugin on this path receives a frozen facade with those three methods, and a keystore whose `deriveAt` always throws. `scopeApprovals` limits the plugin to one protocol id, the same way `scopeKeystore` limits paths.

The wallet process holds the policy secrets. Plugins talk to it with structured messages. Unknown methods are refused.

## Request

| Field | Meaning |
| --- | --- |
| `protocolId` | registered protocol id, such as `ppk-stealth-v1` or `note-pool-standin-v1` |
| `chainId` | canonical quantity of the chain the operation will run on |
| `commitment` | `keccak256("WPA_OP_V1" \|\| protocolIdHash \|\| chainId \|\| expiry \|\| preimage)` |
| `expiry` | unix time after which the wallet refuses |
| `preimage` | canonical encoding of the exact operation |
| `pluginSummary` | optional. If present and different from the wallet summary, the wallet refuses |

The wallet decodes `preimage` with a registered decoder, recomputes `commitment`, and derives the displayed summary from the decoded fields. It does not display plugin-supplied text. Trailing bytes, non-canonical hex, and unknown protocol kinds are refused.

Stealth preimage fields: account, index, recipient, amount, calldata, nonce, fee recipient, fee amount, expiry. Non-empty calldata is refused unless the wallet is set to show the full calldata.

Note preimage fields: pool, note index, commitment, nullifier, recipient, amount, fee recipient, fee amount, expiry. The note index selects the salt. Notes of one policy are not forced onto index 0.

## Approval

| Field | Meaning |
| --- | --- |
| `handle` | opaque single-purpose handle |
| `requestDigest` | `keccak256("WPA_REQ_V1" \|\| protocolIdHash \|\| chainId \|\| commitment \|\| expiry)` |
| `protocolId`, `chainId`, `commitment`, `expiry` | copied from the checked request |
| `policyRoot` | policy-store root the proof will cite |

The k-of-n EdDSA signatures stay inside the wallet. The plugin cannot spend from the handle alone. `proveOperation` looks the handle up, proves, and marks the handle used.

The on-chain sighash is protocol-specific:

- stealth: `PPK_SPEND_V2` encoding from the keystore reference
- note stand-in: `NOTE_SPEND_V1` encoding, which binds pool, note commitment, nullifier, recipient, amount, fee, and expiry

An approval for one protocol cannot authorize the other, because the sighash domain differs and the request digest binds `protocolId`.

## Consent and ownership

A missing consent callback refuses the request. After consent returns, the wallet rechecks expiry and refuses if the policy root changed while consent was pending. Expiry cannot be more than the wallet cap, default 3600 seconds. An optional fee cap refuses a larger relayer fee.

A stealth spend is accepted only when the account matches the registered factory prediction for that index. A note spend is accepted only when the pool is a registered deployment.

## Who proves

In this design the wallet is the prover. The policy witness stays in the wallet. The plugin receives a proof, not the witness.

A plugin-side prover variant would be different. The plugin would build the Groth16 proof itself. That needs the policy witness, or at least the viewing material required by the circuit: location secret, salt, policy encoding, and the approval signatures. Those values would then cross the plugin boundary. This prototype does not do that.

## Errors

`SUMMARY_MISMATCH`, `COMMITMENT_MISMATCH`, `EXPIRED`, `EXPIRY_TOO_FAR`, `UNKNOWN_PROTOCOL`, `CHAIN_MISMATCH`, `PREIMAGE_INVALID`, `HEX_INVALID`, `PROTOCOL_MISMATCH`, `APPROVAL_BINDING`, `KEYSTORE_DENIED`, `POLICY_REPLACED`, `USER_REJECTED`, `CONSENT_REQUIRED`, `CALLDATA_REFUSED`, `FEE_CAP`, `ACCOUNT_MISMATCH`, `POOL_UNREGISTERED`, `DEPLOYMENT_UNVERIFIED`, `HANDLE_UNKNOWN`.

## What still crosses the boundary

Policy signing keys, update keys, guardian keys, the location secret, the salt, the policy encoding, and the EdDSA signatures stay in the wallet in this prototype.

The stealth plugin still sees the account address, recipient, amount, proof bytes, and the proof public inputs. Those public inputs include `senderPolicyHash`, which is already stored on the stealth account. That hash is a viewing identifier for one account. It is not a signing key, and it is not the location secret.

The note-pool stand-in still holds note openings: note secret, amount, and `senderPolicyHash`. Those are protocol viewing secrets. A spend reveals the opening on chain. This stand-in is not a private pool. The wallet still proves the policy authorization, so the note plugin does not receive policy signing keys.

## Root window

A replaced policy root stays acceptable for 64 blocks, matching the keystore reference. An approval that cites a root inside that window can still be proved. After the window the wallet refuses with `POLICY_REPLACED`, and the chain rejects the stale root.

## Conformance

`src/conformance/suite.ts` can be run against any object that implements `ApprovalAuthority`. Set `CONFORMANCE_MODULE` to a module that exports `loadConformanceTarget()`.
