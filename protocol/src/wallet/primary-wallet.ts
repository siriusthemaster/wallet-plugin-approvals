import { randomBytes } from "node:crypto";
import { Errors } from "../spec/errors.ts";
import {
  decodeOperation,
  operationCommitment,
  protocolFor,
  requestDigest,
  senderFor,
  sighashFor,
} from "../spec/encoding.ts";
import { canonicalHex, parseHexExact, parseQuantity } from "../spec/hex.ts";
import { protocolById } from "../spec/registry.ts";
import type { Approval, AuthorizationRequest, Hex, Operation, OperationProof } from "../spec/types.ts";
import { merkle, prove, sign } from "./crypto.ts";
import { saltOf, senderPolicyHash, type PolicyMaterial } from "./policy.ts";
import type { ApprovalAuthority } from "../host/kohaku.ts";

export type SignFn = (secret: Hex, sender: Hex, sighash: Hex) => Hex;
export type ProveFn = (
  req: Record<string, unknown>,
) =>
  | { proofHex: Hex; publicInputs: string[]; proveMillis: number }
  | Promise<{ proofHex: Hex; publicInputs: string[]; proveMillis: number }>;

export type Clock = { now(): bigint; blockNumber(): bigint };

export type RootRecord = { root: Hex; replacedAt: bigint | null };

export type PolicySnapshot = {
  root: Hex;
  policy: PolicyMaterial;
  storedCommitment: Hex;
  treeOps: { key: string; value: string }[];
};

export type Ownership = {
  factory: Hex;
  pools: Hex[];
  accountFor(index: bigint): Hex;
};

export type WalletConfig = {
  chainId: bigint;
  policy: PolicyMaterial;
  clock: Clock;
  currentRoot: Hex;
  roots: RootRecord[];
  treeOps: { key: string; value: string }[];
  storedCommitment: Hex;
  maxRootAge: bigint;
  previous?: PolicySnapshot;
  approve?: (summary: string, request: AuthorizationRequest) => Promise<boolean> | boolean;
  signFn?: SignFn;
  proveFn?: ProveFn;
  maxExpirySeconds?: bigint;
  maxFeeAmount?: bigint;
  allowCalldata?: boolean;
  ownership: Ownership;
};

type StoredApproval = {
  approval: Approval;
  signatures: { slot: number; signature: Hex }[];
  used: boolean;
};

function hexToBig(hex: string, maxBytes: number): bigint {
  return parseQuantity(hex, maxBytes);
}

export class PrimaryWallet implements ApprovalAuthority {
  #config: WalletConfig;
  #approvals = new Map<string, StoredApproval>();
  lastSummary = "";

  constructor(config: WalletConfig) {
    this.#config = config;
  }

  facade(): ApprovalAuthority {
    return Object.freeze({
      describe: (request: AuthorizationRequest) => this.describe(request),
      requestApproval: (request: AuthorizationRequest) => this.requestApproval(request),
      proveOperation: (request: AuthorizationRequest, approval: Approval) => this.proveOperation(request, approval),
    });
  }

  rotatePolicy(
    next: PolicyMaterial,
    newRoot: Hex,
    blockNumber: bigint,
    storedCommitment?: Hex,
    treeOps?: { key: string; value: string }[],
  ) {
    this.noteRootReplacement(this.#config.currentRoot, newRoot, blockNumber, next, storedCommitment, treeOps);
  }

  noteRootReplacement(
    oldRoot: Hex,
    newRoot: Hex,
    blockNumber: bigint,
    next?: PolicyMaterial,
    storedCommitment?: Hex,
    treeOps?: { key: string; value: string }[],
  ) {
    this.#config.previous = {
      root: oldRoot,
      policy: this.#config.policy,
      storedCommitment: this.#config.storedCommitment,
      treeOps: this.#config.treeOps,
    };
    this.#config.roots = this.#config.roots.map((r) => (r.root === oldRoot ? { root: r.root, replacedAt: blockNumber } : r));
    this.#config.currentRoot = newRoot;
    if (next) this.#config.policy = next;
    if (storedCommitment !== undefined) this.#config.storedCommitment = storedCommitment;
    if (treeOps !== undefined) this.#config.treeOps = treeOps;
    if (!this.#config.roots.some((r) => r.root === newRoot)) {
      this.#config.roots.push({ root: newRoot, replacedAt: null });
    }
  }

  currentRoot(): Hex {
    return this.#config.currentRoot;
  }

  snapshotFor(root: Hex): PolicySnapshot {
    if (root.toLowerCase() === this.#config.currentRoot.toLowerCase()) {
      return {
        root: this.#config.currentRoot,
        policy: this.#config.policy,
        storedCommitment: this.#config.storedCommitment,
        treeOps: this.#config.treeOps,
      };
    }
    if (this.#config.previous && this.#config.previous.root.toLowerCase() === root.toLowerCase() && this.rootAccepted(root)) {
      return this.#config.previous;
    }
    throw Errors.policyReplaced();
  }

  rootAccepted(root: Hex): boolean {
    if (root.toLowerCase() === this.#config.currentRoot.toLowerCase()) return true;
    const rec = this.#config.roots.find((r) => r.root.toLowerCase() === root.toLowerCase());
    if (!rec || rec.replacedAt === null) return false;
    const age = this.#config.clock.blockNumber() - rec.replacedAt;
    return age <= this.#config.maxRootAge;
  }

  #checkOwnership(op: Operation) {
    parseHexExact(this.#config.ownership.factory, 20);
    if (op.kind === "stealth-spend") {
      const expected = this.#config.ownership.accountFor(op.accountIndex);
      if (op.account.toLowerCase() !== expected.toLowerCase()) throw Errors.accountMismatch();
      return;
    }
    if (op.kind === "note-spend") {
      const pool = op.pool.toLowerCase();
      if (!this.#config.ownership.pools.some((p) => p.toLowerCase() === pool)) throw Errors.poolUnregistered();
    }
  }

  inspect(request: AuthorizationRequest) {
    const protocolId = request.protocolId;
    protocolById(protocolId);
    const chainId = hexToBig(request.chainId, 8);
    if (chainId !== this.#config.chainId) throw Errors.chainMismatch();
    const expiry = hexToBig(request.expiry, 8);
    const now = this.#config.clock.now();
    if (now > expiry) throw Errors.expired();
    const maxExpiry = this.#config.maxExpirySeconds ?? 3600n;
    if (expiry > now + maxExpiry) throw Errors.expiryTooFar();
    const preimage = canonicalHex(request.preimage);
    const op = decodeOperation(preimage);
    if (protocolFor(op) !== protocolId) throw Errors.unknownProtocol();
    if (op.expiry !== expiry) throw Errors.preimageInvalid();
    const commitment = operationCommitment(protocolId, chainId, expiry, preimage);
    parseHexExact(request.commitment, 32);
    if (commitment.toLowerCase() !== canonicalHex(request.commitment).toLowerCase()) throw Errors.commitmentMismatch();
    const decoder = protocolById(protocolId);
    if (this.#config.maxFeeAmount !== undefined && decoder.feeAmount(op) > this.#config.maxFeeAmount) {
      throw Errors.feeCap();
    }
    this.#checkOwnership(op);
    const summary = decoder.summary(chainId, op, { allowCalldata: Boolean(this.#config.allowCalldata) });
    if (request.pluginSummary !== undefined && request.pluginSummary !== summary) throw Errors.summaryMismatch();
    return { op, chainId, expiry, commitment, summary, preimage };
  }

  async describe(request: AuthorizationRequest): Promise<string> {
    const { summary } = this.inspect(request);
    this.lastSummary = summary;
    return summary;
  }

  async requestApproval(request: AuthorizationRequest): Promise<Approval> {
    const first = this.inspect(request);
    this.lastSummary = first.summary;
    const rootBefore = this.#config.currentRoot;
    if (!this.rootAccepted(rootBefore)) throw Errors.policyReplaced();
    if (!this.#config.approve) throw Errors.consentRequired();
    const allowed = await this.#config.approve(first.summary, request);
    if (!allowed) throw Errors.userRejected();

    const again = this.inspect(request);
    if (this.#config.currentRoot.toLowerCase() !== rootBefore.toLowerCase()) throw Errors.policyReplaced();
    if (!this.rootAccepted(this.#config.currentRoot)) throw Errors.policyReplaced();

    const sighash = sighashFor(again.chainId, again.op);
    const sender = senderFor(again.chainId, again.op);
    const signatures = [];
    for (let i = 0; i < this.#config.policy.spendThreshold; i++) {
      signatures.push({
        slot: i,
        signature: (this.#config.signFn ?? sign)(this.#config.policy.spend[i].secret, sender, sighash),
      });
    }
    const handle = (`0x${randomBytes(32).toString("hex")}`) as Hex;
    const approval: Approval = {
      handle,
      requestDigest: requestDigest(request.protocolId, again.chainId, again.commitment, again.expiry),
      protocolId: request.protocolId,
      chainId: request.chainId,
      commitment: again.commitment,
      expiry: request.expiry,
      policyRoot: this.#config.currentRoot,
    };
    this.#approvals.set(handle.toLowerCase(), { approval, signatures, used: false });
    return approval;
  }

  bindApproval(request: AuthorizationRequest, approval: Approval) {
    const inspected = this.inspect(request);
    const digest = requestDigest(request.protocolId, inspected.chainId, inspected.commitment, inspected.expiry);
    if (approval.protocolId !== request.protocolId) throw Errors.protocolMismatch();
    if (approval.commitment.toLowerCase() !== inspected.commitment.toLowerCase()) throw Errors.approvalBinding();
    if (approval.requestDigest.toLowerCase() !== digest.toLowerCase()) throw Errors.approvalBinding();
    if (approval.chainId.toLowerCase() !== request.chainId.toLowerCase()) throw Errors.approvalBinding();
    if (!this.rootAccepted(approval.policyRoot)) throw Errors.policyReplaced();
    const stored = this.#approvals.get(approval.handle.toLowerCase());
    if (!stored || stored.used) throw Errors.handleUnknown();
    return { inspected, stored };
  }

  async proveOperation(request: AuthorizationRequest, approval: Approval): Promise<OperationProof> {
    const { inspected, stored } = this.bindApproval(request, approval);
    stored.used = true;
    const { op, chainId } = inspected;
    const snap = this.snapshotFor(approval.policyRoot);
    const policy = snap.policy;
    const sighash = sighashFor(chainId, op);
    const sender = senderFor(chainId, op);
    const index = protocolById(op.protocolId).indexOf(op);
    const salt = saltOf(policy.locationSecret, index);
    const sph = senderPolicyHash(salt, policy.policyKey);
    const authSig = ["", "", ""];
    const authUsed = [0, 0, 0];
    for (const s of stored.signatures) {
      authSig[s.slot] = s.signature.replace(/^0x/, "");
      authUsed[s.slot] = 1;
    }
    const rootHex = approval.policyRoot.replace(/^0x/, "").padStart(64, "0");
    const req = {
      secret: policy.locationSecret.replace(/^0x/, ""),
      salt: salt.replace(/^0x/, ""),
      policyKey: policy.policyKey.replace(/^0x/, ""),
      policy: policy.policy.replace(/^0x/, ""),
      stored: snap.storedCommitment.replace(/^0x/, ""),
      senderCommitment: sender.replace(/^0x/, ""),
      sighash: sighash.replace(/^0x/, ""),
      root: rootHex,
      senderPolicyHash: sph.replace(/^0x/, ""),
      policyKeyPublic: "00".repeat(32),
      policyHashPublic: "00".repeat(32),
      verifierId: policy.verifierId.replace(/^0x/, ""),
      senderPolicyPresent: 1,
      publicPath: 0,
      isUpdate: 0,
      recovery: 0,
      authUsed,
      authSig,
      treeOps: snap.treeOps,
    };
    try {
      const out = await (this.#config.proveFn ?? prove)(req);
      return { proof: out.proofHex, root: approval.policyRoot, publicInputs: out.publicInputs, proveMillis: out.proveMillis };
    } catch (err) {
      stored.used = false;
      throw err;
    }
  }
}

export function mockClock(start = 1_700_000_000n, block = 1n): Clock & { advance(seconds: bigint): void; mine(n: bigint): void } {
  let now = start;
  let bn = block;
  return {
    now: () => now,
    blockNumber: () => bn,
    advance(seconds: bigint) {
      now += seconds;
    },
    mine(n: bigint) {
      bn += n;
    },
  };
}

export { merkle };
