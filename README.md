# Wallet approvals for privacy-protocol plugins

This is a proposal with a working prototype. It is not a standard.

A privacy-protocol plugin asks the primary wallet to approve one committed operation. The plugin does not receive spending keys.

Prior art:

- [Smart-contract or EOA spend authority for private accounts](https://ethresear.ch/t/smart-contract-or-eoa-spend-authority-for-private-accounts/23422) separates a controlling account from a proving key.
- [Private AA and client-side proving](https://hackmd.io/@clientsideproving/private-aa-csp) discusses controlling a private account with an existing Ethereum account and proving on the client.
- [Private account abstraction](https://ethresear.ch/t/private-account-abstraction/26517) and [draft ERC Private Policy Keystore](https://github.com/ethereum/ERCs/pull/2413) describe a hidden policy that can control accounts and notes.

The current Kohaku host (`ethereum/kohaku` commit `80ab3b5`, still master on 29 December 2026) exposes `Keystore.deriveAt`, which returns a private key. This prototype keeps that host and adds an approval method next to it. Details are in [protocol/docs/KOHAKU.md](protocol/docs/KOHAKU.md) and [protocol/docs/SPEC.md](protocol/docs/SPEC.md).

The policy proof path is reused from the private policy keystore reference. The circuit is unchanged. Approvals are k-of-n EdDSA signatures that stay inside the wallet. The stealth plugin and the note-pool stand-in both consume an opaque approval handle. The wallet is the prover. A plugin-side prover would need viewing secrets this prototype keeps in the wallet.

## What works

- The wallet decodes the operation preimage, recomputes the commitment, and derives the summary it shows. Every security-relevant field is in that summary or the request is refused. Non-empty stealth calldata is refused by default.
- Two plugins share the request format: a stealth-account plugin and a minimal note-pool stand-in. No separate note-pool plugin was available, so this prototype ships its own stand-in.
- A third protocol can be added by registering a wallet-trusted decoder. The core wallet does not need a closed protocol list.
- Policy signing keys stay in the wallet. Plugins on this path get a frozen facade and a `deriveAt` that throws. The demo runs the wallet in a child process.
- A stealth spend and a stand-in note spend each carry a real Groth16 proof over BLS12-381, verified on a local chain.
- Negative cases: protocol replay, changed operation, expiry, summary mismatch, missing consent, calldata, ownership, canonical parsing, and a replaced policy root before and after the 64-block window.
- Receive addresses are shown only after chain and deployment config are verified. The display path makes 0 fetch, storage, IndexedDB, WebSocket, or clipboard calls.
- Stealth receive addresses can be recovered from the location secret after 2001 blocks on a mainnet fork. A foreign secret does not recover them.

## What still crosses the plugin boundary

Policy signing keys, update keys, guardian keys, the location secret, the salt, the policy encoding, and the EdDSA approval signatures stay in the wallet.

The stealth plugin still sees the account address, recipient, amount, proof bytes, and proof public inputs. Those public inputs include `senderPolicyHash`, which is already stored on the account.

The note-pool stand-in still holds note openings. A spend reveals the opening on chain. That stand-in is not a private pool.

## Run

Requirements: Node 22+, Go 1.27, Foundry with the Prague hardfork, Python 3.

```bash
cd protocol
npm install
npm test
npm run conformance
bash demo-plugin.sh
```

The demo starts a local chain, deploys the reused keystore contracts plus the note-pool stand-in, loads the proving key once, and spends through both plugins.

Another wallet can run the same conformance suite:

```bash
CONFORMANCE_MODULE=./my-wallet.ts npm run conformance
```

The module must export `loadConformanceTarget()`.

Contract tests:

```bash
cd protocol
bash scripts/test.sh
bash scripts/halmos-mutation.sh
bash scripts/plugin-recovery.sh
slither contracts --exclude-dependencies
```

`scripts/test.sh` derives the Foundry fuzz seed from the current commit SHA.

## Proof system

The proof is Groth16 over BLS12-381, reused from the keystore reference. It is hiding. It is not BN254. It is not post-quantum. The trusted setup is local. Spending on a public network with this verifier is not post-quantum.

## What is simulated

- The note-pool stand-in stores a hash commitment and reveals the note opening at spend time. It does not hide which deposit was spent. The policy authorization of that spend is a real proof. Note privacy is not.
- Unit tests of the TypeScript interface use a mock signer. The demo and the Foundry proof tests use real EdDSA signatures and real Groth16 proofs.
- The demo consent callback prints the derived summary and returns true. A production wallet would wait for the policy signers.

## What proofs and tests do not cover

- They do not cover a production trusted setup or a multi-party ceremony.
- They do not cover BN254, LeanVM, or a hash-based on-chain verifier.
- They do not cover a private note membership proof. The stand-in is public at spend time.
- They do not cover a plugin that builds its own proof. That plugin would need viewing secrets this prototype keeps in the wallet.
- They do not cover Kohaku plugins that still call `deriveAt`. Those plugins still receive keys.
- They do not cover mainnet deployment, and they do not claim that a public spend with this verifier is post-quantum.
- They do not cover hardware signers, relayer markets, or a wallet UI beyond the derived summary string.
- Slither findings are triaged in [protocol/docs/MEASUREMENTS.md](protocol/docs/MEASUREMENTS.md). Contract logic was not changed to silence a linter.
- Isolation tests scan the recorded plugin boundary and a hostile plugin process. They do not cover a compromised wallet process.
- Foundry tests that use an accepting verifier check contract guards only. Groth16 verification is exercised by the proof tests and the demo.
- Halmos checks the store, account, and note-pool guards with an accepting verifier. Each check is repeated with the guard removed and must fail.

## License

MIT. See [LICENSE](LICENSE).
