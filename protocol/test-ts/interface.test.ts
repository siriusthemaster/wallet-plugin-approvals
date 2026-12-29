import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createStealthPlugin } from "../src/plugins/stealth/plugin.ts";
import { createNotePoolPlugin, noteCommitment, noteNullifier } from "../src/plugins/note-pool/plugin.ts";
import { buildRequest, assertApprovalBound } from "../src/plugins/approval.ts";
import { deriveSummary } from "../src/wallet/display.ts";
import { decodeOperation, encodeOperation } from "../src/spec/encoding.ts";
import { Errors } from "../src/spec/errors.ts";
import { ACC, hostFor, makeWallet, POOL, PROTOCOL_NOTE, PROTOCOL_STEALTH, REC, ZERO } from "./helpers.ts";
import type { Hex, NoteSpend, StealthSpend } from "../src/spec/types.ts";
import { instrumentHost, containsSecret, containsIn, type BoundaryLog } from "../src/wallet/boundary.ts";
import { showReceiveAddress } from "../src/plugins/stealth/address.ts";
import { instrumentAddressSurfaces } from "../src/wallet/boundary.ts";
import { saltOf } from "../src/wallet/policy.ts";

function stealthOp(expiry: bigint): StealthSpend {
  return {
    kind: "stealth-spend",
    protocolId: PROTOCOL_STEALTH,
    account: ACC,
    accountIndex: 0n,
    recipient: REC,
    amount: 10n ** 16n,
    data: "0x",
    nonce: 0n,
    feeRecipient: ZERO,
    feeAmount: 0n,
    expiry,
  };
}

describe("wallet approval interface", () => {
  it("derives the summary from the preimage and ignores unused plugin text only after matching", async () => {
    const { wallet, clock } = makeWallet();
    const host = hostFor(wallet, PROTOCOL_STEALTH);
    const plugin = createStealthPlugin(host, 31337n);
    const op = stealthOp(clock.now() + 100n);
    const prepared = await plugin.prepareSpend(op);
    const expected = deriveSummary(31337n, op);
    assert.equal(prepared.summary, expected);
    assert.equal(wallet.lastSummary, expected);
  });

  it("refuses a plugin summary that does not match the preimage", async () => {
    const { wallet, clock } = makeWallet();
    const host = hostFor(wallet, PROTOCOL_STEALTH);
    const op = stealthOp(clock.now() + 100n);
    const request = buildRequest(PROTOCOL_STEALTH, 31337n, op, "pay 1 ETH to attacker");
    await assert.rejects(() => host.approvals.requestApproval(request), (err: Error) => err.message.includes("plugin summary"));
  });

  it("refuses a commitment that does not match the preimage", async () => {
    const { wallet, clock } = makeWallet();
    const host = hostFor(wallet, PROTOCOL_STEALTH);
    const op = stealthOp(clock.now() + 100n);
    const request = buildRequest(PROTOCOL_STEALTH, 31337n, op);
    request.commitment = (`0x${"ff".repeat(32)}`) as Hex;
    await assert.rejects(() => host.approvals.requestApproval(request), (err: Error) => err.message.includes("commitment"));
  });

  it("refuses an expired request", async () => {
    const { wallet, clock } = makeWallet();
    const host = hostFor(wallet, PROTOCOL_STEALTH);
    const op = stealthOp(clock.now() - 1n);
    const request = buildRequest(PROTOCOL_STEALTH, 31337n, op);
    await assert.rejects(() => host.approvals.requestApproval(request), (err: Error) => (err as { code?: string }).code === "EXPIRED");
  });

  it("rejects an approval for protocol A replayed in protocol B", async () => {
    const { wallet, clock } = makeWallet();
    const stealthHost = hostFor(wallet, PROTOCOL_STEALTH);
    const op = stealthOp(clock.now() + 100n);
    const request = buildRequest(PROTOCOL_STEALTH, 31337n, op);
    const approval = await stealthHost.approvals.requestApproval(request);
    assert.throws(() => assertApprovalBound(PROTOCOL_NOTE, request, approval), (err: Error) => (err as { code?: string }).code === "PROTOCOL_MISMATCH");
  });

  it("rejects an approval reused for a changed operation", async () => {
    const { wallet, clock } = makeWallet();
    const host = hostFor(wallet, PROTOCOL_STEALTH);
    const op = stealthOp(clock.now() + 100n);
    const request = buildRequest(PROTOCOL_STEALTH, 31337n, op);
    const approval = await host.approvals.requestApproval(request);
    const changed = { ...op, recipient: ACC };
    const changedReq = buildRequest(PROTOCOL_STEALTH, 31337n, changed);
    assert.throws(() => assertApprovalBound(PROTOCOL_STEALTH, changedReq, approval));
    await assert.rejects(() => wallet.proveOperation(changedReq, approval));
  });

  it("lets a note-pool stand-in spend through the same interface", async () => {
    const { wallet, clock } = makeWallet();
    const host = hostFor(wallet, PROTOCOL_NOTE);
    const sph = (`0x${"44".repeat(32)}`) as Hex;
    const secret = (`0x${"55".repeat(32)}`) as Hex;
    const plugin = createNotePoolPlugin(host, 31337n, [
      { noteSecret: secret, amount: 10n ** 18n, noteIndex: 7n, senderPolicyHash: sph, spent: false },
    ]);
    const prepared = await plugin.prepareSpend({
      note: plugin.notes[0],
      pool: POOL,
      recipient: REC,
      feeRecipient: ZERO,
      feeAmount: 0n,
      expiry: clock.now() + 50n,
    });
    assert.match(prepared.summary, /note-pool stand-in spend/);
    assert.equal(prepared.spend.commitment, noteCommitment(secret, 10n ** 18n, sph));
    assert.equal(prepared.nullifier, noteNullifier(secret));
    assert.equal(prepared.spend.noteIndex, 7n);
  });

  it("round-trips preimage encoding", () => {
    const op = stealthOp(99n);
    const decoded = decodeOperation(encodeOperation(op));
    assert.deepEqual(decoded, op);
    const note: NoteSpend = {
      kind: "note-spend",
      protocolId: PROTOCOL_NOTE,
      pool: POOL,
      noteIndex: 3n,
      commitment: (`0x${"66".repeat(32)}`) as Hex,
      nullifier: (`0x${"77".repeat(32)}`) as Hex,
      recipient: REC,
      amount: 5n,
      feeRecipient: ZERO,
      feeAmount: 0n,
      expiry: 12n,
    };
    assert.deepEqual(decodeOperation(encodeOperation(note)), note);
  });
});

describe("key isolation", () => {
  it("plugin receives 0 private keys and 0 policy secrets, and approval makes 0 outbound calls", async () => {
    const { wallet, clock, policy } = makeWallet();
    const log: BoundaryLog = { calls: [], outbound: [] };
    const host = instrumentHost(hostFor(wallet, PROTOCOL_STEALTH), log);
    const plugin = createStealthPlugin(host, 31337n);
    const prepared = await plugin.prepareSpend(stealthOp(clock.now() + 20n));
    await assert.rejects(() => host.keystore.deriveAt("m/44'/60'/0'/0/0"));
    const seen = { calls: log.calls, prepared };
    assert.equal(containsSecret(log, policy.locationSecret), false);
    assert.equal(containsIn(seen, policy.locationSecret), false);
    assert.equal(containsIn(seen, policy.policy), false);
    assert.equal(containsIn(seen, policy.policyKey), false);
    assert.equal(containsIn(seen, saltOf(policy.locationSecret, 0n)), false);
    for (const k of [...policy.spend, ...policy.update, ...policy.guardian]) {
      assert.equal(containsIn(seen, k.secret), false);
    }
    const approvalCalls = log.calls.filter((c) => c.method.startsWith("approvals."));
    assert.ok(approvalCalls.length >= 2);
    assert.equal(log.outbound.length, 0);
    assert.equal("signatures" in prepared, false);
  });

  it("note stand-in still holds note openings, and still receives 0 policy signing keys", async () => {
    const { wallet, clock, policy } = makeWallet();
    const log: BoundaryLog = { calls: [], outbound: [] };
    const host = instrumentHost(hostFor(wallet, PROTOCOL_NOTE), log);
    const sph = (`0x${"44".repeat(32)}`) as Hex;
    const secret = (`0x${"55".repeat(32)}`) as Hex;
    const plugin = createNotePoolPlugin(host, 31337n, [
      { noteSecret: secret, amount: 10n ** 18n, noteIndex: 7n, senderPolicyHash: sph, spent: false },
    ]);
    const prepared = await plugin.prepareSpend({
      note: plugin.notes[0],
      pool: POOL,
      recipient: REC,
      feeRecipient: ZERO,
      feeAmount: 0n,
      expiry: clock.now() + 50n,
    });
    assert.equal(prepared.noteSecret, secret);
    assert.equal(containsIn(log.calls, policy.locationSecret), false);
    assert.equal(containsIn(log.calls, policy.policy), false);
    for (const k of [...policy.spend, ...policy.update, ...policy.guardian]) {
      assert.equal(containsIn(log.calls, k.secret), false);
    }
    assert.equal(log.outbound.length, 0);
  });
});

describe("receive address display", () => {
  it("shows an address only when chain and deployment config are verified, with 0 outbound calls", () => {
    const surfaces = instrumentAddressSurfaces();
    try {
      const locationSecret = (`0x${"11".repeat(32)}`) as Hex;
      const policyKey = (`0x${"88".repeat(32)}`) as Hex;
      const init = (`0x${"aa".repeat(32)}`) as Hex;
      const unverified = showReceiveAddress(locationSecret, policyKey, 0n, {
        chainId: 31337n,
        factory: ACC,
        factoryCodeHash: (`0x${"99".repeat(32)}`) as Hex,
        verified: false,
      }, { chainId: 31337n, factory: ACC, factoryCodeHash: (`0x${"99".repeat(32)}`) as Hex }, init);
      assert.equal(unverified.shown, false);
      assert.equal(unverified.address, undefined);

      const wrongChain = showReceiveAddress(locationSecret, policyKey, 0n, {
        chainId: 31337n,
        factory: ACC,
        factoryCodeHash: (`0x${"99".repeat(32)}`) as Hex,
        verified: true,
      }, { chainId: 1n, factory: ACC, factoryCodeHash: (`0x${"99".repeat(32)}`) as Hex }, init);
      assert.equal(wrongChain.shown, false);
      assert.equal(wrongChain.address, undefined);

      const shown = showReceiveAddress(locationSecret, policyKey, 0n, {
        chainId: 31337n,
        factory: ACC,
        factoryCodeHash: (`0x${"99".repeat(32)}`) as Hex,
        verified: true,
      }, { chainId: 31337n, factory: ACC, factoryCodeHash: (`0x${"99".repeat(32)}`) as Hex }, init);
      assert.equal(shown.shown, true);
      assert.ok(shown.address);
      assert.equal(surfaces.hits.length, 0);
      assert.throws(() => {
        (globalThis as { fetch: (input: string) => unknown }).fetch("https://example.invalid");
      });
      assert.ok(surfaces.hits.includes("fetch"));
    } finally {
      surfaces.restore();
    }
  });
});

describe("policy root window", () => {
  it("accepts an approval while the replaced root is inside the window and refuses after", async () => {
    const { wallet, clock } = makeWallet();
    const host = hostFor(wallet, PROTOCOL_STEALTH);
    const op = stealthOp(clock.now() + 1000n);
    const request = buildRequest(PROTOCOL_STEALTH, 31337n, op);
    const approval = await host.approvals.requestApproval(request);
    const oldRoot = approval.policyRoot;
    const newRoot = (`0x${"ee".repeat(32)}`) as Hex;
    wallet.noteRootReplacement(oldRoot, newRoot, clock.blockNumber());
    clock.mine(64n);
    wallet.bindApproval(request, approval);
    const still = await wallet.proveOperation(request, approval);
    assert.ok(still.proof);
    clock.mine(1n);
    assert.throws(() => wallet.bindApproval(request, approval), (err: Error) => (err as { code?: string }).code === "POLICY_REPLACED");
  });
});

void Errors;
