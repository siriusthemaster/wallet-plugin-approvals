import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest } from "../src/plugins/approval.ts";
import { deriveSummary } from "../src/wallet/display.ts";
import { decodeOperation, encodeOperation, operationCommitment } from "../src/spec/encoding.ts";
import { parseHex, parseQuantity } from "../src/spec/hex.ts";
import { registerProtocol, type ProtocolDecoder } from "../src/spec/registry.ts";
import { Errors } from "../src/spec/errors.ts";
import { ACC, defaultOwnership, dummyPolicy, FACTORY, hostFor, makeWallet, POOL, PROTOCOL_NOTE, PROTOCOL_STEALTH, REC, ZERO } from "./helpers.ts";
import type { Hex, NoteSpend, Operation, StealthSpend } from "../src/spec/types.ts";
import { startWalletDaemon } from "../src/wallet/remote.ts";
import { saltOf, senderPolicyHash } from "../src/wallet/policy.ts";
import { pluginHost } from "../src/host/scoped.ts";
import { memoryHost } from "./helpers.ts";
import { runWalletConformance, sampleStealth } from "../src/conformance/suite.ts";

function stealthOp(expiry: bigint, extra: Partial<StealthSpend> = {}): StealthSpend {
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
    ...extra,
  };
}

function noteOp(expiry: bigint, extra: Partial<NoteSpend> = {}): NoteSpend {
  return {
    kind: "note-spend",
    protocolId: PROTOCOL_NOTE,
    pool: POOL,
    noteIndex: 7n,
    commitment: (`0x${"66".repeat(32)}`) as Hex,
    nullifier: (`0x${"77".repeat(32)}`) as Hex,
    recipient: REC,
    amount: 5n,
    feeRecipient: ZERO,
    feeAmount: 0n,
    expiry,
    ...extra,
  };
}

describe("hardening: blind signing", () => {
  it("refuses non-empty stealth calldata by default and shows every security-relevant field", async () => {
    const { wallet, clock } = makeWallet();
    const host = hostFor(wallet, PROTOCOL_STEALTH);
    const approveData = (`0x095ea7b3${"00".repeat(64)}`) as Hex;
    const hidden = stealthOp(clock.now() + 40n, { data: approveData, amount: 0n });
    const request = buildRequest(PROTOCOL_STEALTH, 31337n, hidden);
    await assert.rejects(() => host.approvals.describe(request), (err: Error) => (err as { code?: string }).code === "CALLDATA_REFUSED");

    const shown = deriveSummary(31337n, stealthOp(clock.now() + 40n));
    for (const field of [ACC, "index 0", REC, "empty calldata", "nonce 0", "expiry"]) {
      assert.match(shown, new RegExp(field.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
    }
  });

  it("shows full calldata when the wallet is set to allow it", async () => {
    const { wallet, clock } = makeWallet({ allowCalldata: true });
    const data = (`0x095ea7b3${"11".repeat(8)}`) as Hex;
    const op = stealthOp(clock.now() + 40n, { data });
    const summary = await wallet.describe(buildRequest(PROTOCOL_STEALTH, 31337n, op));
    assert.match(summary, new RegExp(data));
    assert.match(summary, /index 0/);
  });
});

describe("hardening: opaque approval", () => {
  it("returns a handle and keeps signatures inside the wallet", async () => {
    const { wallet, clock, policy } = makeWallet();
    const request = buildRequest(PROTOCOL_STEALTH, 31337n, stealthOp(clock.now() + 40n));
    const approval = await wallet.requestApproval(request);
    assert.ok(approval.handle);
    assert.equal("signatures" in approval, false);
    const blob = JSON.stringify(approval).toLowerCase();
    for (const key of policy.spend) {
      assert.equal(blob.includes(key.secret.slice(2)), false);
    }
    const proof = await wallet.proveOperation(request, approval);
    assert.ok(proof.proof);
    await assert.rejects(() => wallet.proveOperation(request, approval), (err: Error) => (err as { code?: string }).code === "HANDLE_UNKNOWN");
  });
});

describe("hardening: consent", () => {
  it("requires explicit consent and rechecks expiry after the awaited consent", async () => {
    const { clock } = makeWallet();
    const missing = makeWallet({ approve: undefined });
    const request = buildRequest(PROTOCOL_STEALTH, 31337n, stealthOp(clock.now() + 40n));
    await assert.rejects(() => missing.wallet.requestApproval(request), (err: Error) => (err as { code?: string }).code === "CONSENT_REQUIRED");

    const late = makeWallet({
      approve: async () => {
        late.clock.advance(100n);
        return true;
      },
    });
    const expiring = buildRequest(PROTOCOL_STEALTH, 31337n, stealthOp(late.clock.now() + 10n));
    await assert.rejects(() => late.wallet.requestApproval(expiring), (err: Error) => (err as { code?: string }).code === "EXPIRED");
  });

  it("rechecks policy rotation after consent, caps expiry, and enforces an optional fee cap", async () => {
    const rotating = makeWallet({
      approve: async () => {
        rotating.wallet.noteRootReplacement(rotating.wallet.currentRoot(), (`0x${"ee".repeat(32)}`) as Hex, rotating.clock.blockNumber());
        rotating.clock.mine(65n);
        return true;
      },
    });
    const req = buildRequest(PROTOCOL_STEALTH, 31337n, stealthOp(rotating.clock.now() + 40n));
    await assert.rejects(() => rotating.wallet.requestApproval(req), (err: Error) => (err as { code?: string }).code === "POLICY_REPLACED");

    const capped = makeWallet({ maxExpirySeconds: 30n, maxFeeAmount: 1n });
    await assert.rejects(
      () => capped.wallet.requestApproval(buildRequest(PROTOCOL_STEALTH, 31337n, stealthOp(capped.clock.now() + 31n))),
      (err: Error) => (err as { code?: string }).code === "EXPIRY_TOO_FAR",
    );
    await assert.rejects(
      () =>
        capped.wallet.requestApproval(
          buildRequest(PROTOCOL_STEALTH, 31337n, stealthOp(capped.clock.now() + 10n, { feeAmount: 2n, feeRecipient: REC })),
        ),
      (err: Error) => (err as { code?: string }).code === "FEE_CAP",
    );
  });
});

describe("hardening: ownership", () => {
  it("refuses a stealth account that does not match the index and a pool that is not registered", async () => {
    const { wallet, clock } = makeWallet();
    const wrongAccount = stealthOp(clock.now() + 40n, { account: REC, accountIndex: 0n });
    await assert.rejects(
      () => wallet.requestApproval(buildRequest(PROTOCOL_STEALTH, 31337n, wrongAccount)),
      (err: Error) => (err as { code?: string }).code === "ACCOUNT_MISMATCH",
    );
    const wrongIndex = stealthOp(clock.now() + 40n, { account: ACC, accountIndex: 1n });
    await assert.rejects(
      () => wallet.requestApproval(buildRequest(PROTOCOL_STEALTH, 31337n, wrongIndex)),
      (err: Error) => (err as { code?: string }).code === "ACCOUNT_MISMATCH",
    );
    const foreignPool = noteOp(clock.now() + 40n, { pool: ACC });
    await assert.rejects(
      () => wallet.requestApproval(buildRequest(PROTOCOL_NOTE, 31337n, foreignPool)),
      (err: Error) => (err as { code?: string }).code === "POOL_UNREGISTERED",
    );
  });

  it("scopes a plugin host to one protocol id and uses a per-note index", async () => {
    const { wallet, clock, policy } = makeWallet();
    const stealthHost = pluginHost(memoryHost(), wallet.facade(), PROTOCOL_STEALTH);
    const noteRequest = buildRequest(PROTOCOL_NOTE, 31337n, noteOp(clock.now() + 40n));
    await assert.rejects(() => stealthHost.approvals.describe(noteRequest), (err: Error) => (err as { code?: string }).code === "UNKNOWN_PROTOCOL");

    const sph0 = senderPolicyHash(saltOf(policy.locationSecret, 0n), policy.policyKey);
    const sph7 = senderPolicyHash(saltOf(policy.locationSecret, 7n), policy.policyKey);
    assert.notEqual(sph0, sph7);
    const approval = await wallet.requestApproval(noteRequest);
    const proof = await wallet.proveOperation(noteRequest, approval);
    assert.ok(proof.proof);
  });
});

describe("hardening: isolation", () => {
  it("keeps secrets in private fields and hands plugins a frozen facade", async () => {
    const { wallet, policy } = makeWallet();
    assert.equal("config" in wallet, false);
    assert.equal((wallet as unknown as { config?: unknown }).config, undefined);
    const facade = wallet.facade();
    assert.equal(Object.isFrozen(facade), true);
    assert.deepEqual(Object.keys(facade).sort(), ["describe", "proveOperation", "requestApproval"]);
    const blob = JSON.stringify(wallet).toLowerCase();
    assert.equal(blob.includes(policy.locationSecret.slice(2)), false);
  });

  it("a hostile plugin process cannot reach wallet secrets", async () => {
    const policy = dummyPolicy();
    const root = (`0x${"ab".repeat(32)}`) as Hex;
    const socketPath = join(mkdtempSync(join(tmpdir(), "wpa-sock-")), "wallet.sock");
    const daemon = await startWalletDaemon(
      {
        socketPath,
        chainId: "31337",
        policy,
        now: "1700000000",
        blockNumber: "1",
        currentRoot: root,
        roots: [{ root, replacedAt: null }],
        treeOps: [],
        storedCommitment: (`0x${"00".repeat(32)}`) as Hex,
        maxRootAge: "64",
        factory: FACTORY,
        pools: [POOL],
        accounts: { "0": ACC },
        sign: "mock",
        prove: "mock",
      },
      () => true,
    );
    try {
      const request = buildRequest(PROTOCOL_STEALTH, 31337n, stealthOp(1_700_000_040n));
      const needles = [
        policy.locationSecret,
        policy.policy,
        policy.policyKey,
        ...policy.spend.map((k) => k.secret),
        ...policy.update.map((k) => k.secret),
        ...policy.guardian.map((k) => k.secret),
      ];
      const report = await new Promise<{ leaks: string[]; replies: unknown[] }>((resolve, reject) => {
        const child = fork(new URL("../src/plugins/hostile.ts", import.meta.url), [], {
          execArgv: ["--experimental-strip-types"],
          stdio: ["ignore", "inherit", "inherit", "ipc"],
        });
        child.on("message", (msg: { type: string; leaks: string[]; replies: unknown[] }) => {
          if (msg.type === "report") {
            child.kill();
            resolve(msg);
          }
        });
        child.on("error", reject);
        child.send({ type: "attack", socketPath, needles, request });
      });
      assert.deepEqual(report.leaks, []);
      const refused = report.replies.slice(0, 4) as { ok: boolean; error?: { code: string } }[];
      for (const reply of refused) {
        assert.equal(reply.ok, false);
        assert.equal(reply.error?.code, "METHOD_REFUSED");
      }
      const described = report.replies[4] as { ok: boolean; result?: string };
      assert.equal(described.ok, true);
    } finally {
      daemon.close();
    }
  });
});

describe("hardening: canonical parsing", () => {
  it("rejects non-canonical hex, lengths, ranges, and trailing bytes with typed errors", () => {
    assert.throws(() => parseHex("deadbeef"), (err: Error) => (err as { code?: string }).code === "HEX_INVALID");
    assert.throws(() => parseHex("0xgg"), (err: Error) => (err as { code?: string }).code === "HEX_INVALID");
    assert.throws(() => parseHex("0xabc"), (err: Error) => (err as { code?: string }).code === "HEX_INVALID");
    assert.throws(() => parseQuantity("0x00", 8), (err: Error) => (err as { code?: string }).code === "HEX_INVALID");
    assert.throws(() => parseQuantity("0x", 8), (err: Error) => (err as { code?: string }).code === "HEX_INVALID");
    assert.throws(() => parseQuantity("7a69", 8), (err: Error) => (err as { code?: string }).code === "HEX_INVALID");
    assert.equal(parseQuantity("0x7a69", 8), 31337n);
    assert.equal(parseQuantity("0xa", 8), 10n);

    const op = stealthOp(99n);
    const encoded = encodeOperation(op);
    const trailing = (`${encoded}00`) as Hex;
    assert.throws(() => decodeOperation(trailing), (err: Error) => (err as { code?: string }).code === "PREIMAGE_INVALID");
  });

  it("refuses a request whose chain id is not a canonical quantity", async () => {
    const { wallet, clock } = makeWallet();
    const request = buildRequest(PROTOCOL_STEALTH, 31337n, stealthOp(clock.now() + 20n));
    request.chainId = "0x007a69" as Hex;
    await assert.rejects(() => wallet.describe(request), (err: Error) => (err as { code?: string }).code === "HEX_INVALID");
  });
});

describe("hardening: extensibility", () => {
  it("adds a third protocol through the registry without editing the core wallet", async () => {
    const id = "example-third-v1";
    const decoder: ProtocolDecoder = {
      id,
      kind: 9,
      decode(reader) {
        const expiry = reader.u64();
        const feeAmount = reader.u256();
        return { kind: "example-third", protocolId: id, expiry, feeAmount, tag: reader.b32() };
      },
      encode(op) {
        const tag = String(op.tag);
        const expiry = op.expiry;
        const fee = op.feeAmount;
        const out = new Uint8Array(1 + 8 + 32 + 32);
        out[0] = 9;
        let v = expiry;
        for (let i = 8; i >= 1; i--) {
          out[i] = Number(v & 0xffn);
          v >>= 8n;
        }
        let f = fee;
        for (let i = 40; i >= 9; i--) {
          out[i] = Number(f & 0xffn);
          f >>= 8n;
        }
        out.set(parseHex(tag), 41);
        return out;
      },
      summary(chainId, op) {
        return `example third on chain ${chainId}; tag ${String(op.tag)}; expiry ${op.expiry}`;
      },
      sighash(_chainId, op) {
        return String(op.tag) as Hex;
      },
      sender(_chainId, op) {
        return String(op.tag) as Hex;
      },
      indexOf() {
        return 0n;
      },
      feeAmount(op) {
        return op.feeAmount;
      },
    };
    registerProtocol(decoder);
    const { wallet, clock } = makeWallet();
    const op = {
      kind: "example-third",
      protocolId: id,
      expiry: clock.now() + 20n,
      feeAmount: 0n,
      tag: (`0x${"ab".repeat(32)}`) as Hex,
    } as Operation;
    const request = buildRequest(id, 31337n, op);
    const summary = await wallet.describe(request);
    assert.match(summary, /example third/);
    const approval = await wallet.requestApproval(request);
    assert.equal(approval.protocolId, id);
    const decoded = decodeOperation(request.preimage);
    assert.equal(decoded.protocolId, id);
    const commitment = operationCommitment(id, 31337n, op.expiry, request.preimage);
    assert.equal(commitment, request.commitment);
  });

  it("runs the conformance suite against the wallet facade", async () => {
    const { wallet, clock } = makeWallet();
    const result = await runWalletConformance(wallet.facade(), 31337n, clock.now());
    assert.ok(result.approval.handle);
    assert.equal("signatures" in result.approval, false);
    void sampleStealth;
  });
});

void Errors;
void defaultOwnership;
