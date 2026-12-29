/**
 * Conformance suite a wallet or plugin author can run against any
 * ApprovalAuthority implementation. The suite does not require signatures
 * to cross the plugin boundary.
 */
import assert from "node:assert/strict";
import { buildRequest, assertApprovalBound } from "../plugins/approval.ts";
import { deriveSummary } from "../wallet/display.ts";
import type { ApprovalAuthority } from "../host/kohaku.ts";
import type { Hex, ProtocolId, StealthSpend } from "../spec/types.ts";
import { PROTOCOL_NOTE, PROTOCOL_STEALTH } from "../spec/types.ts";

export type ConformanceWallet = ApprovalAuthority & {
  lastSummary?: string;
};

const ACC = "0x1111111111111111111111111111111111111111" as Hex;
const REC = "0x2222222222222222222222222222222222222222" as Hex;
const ZERO = "0x0000000000000000000000000000000000000000" as Hex;

export function sampleStealth(expiry: bigint): StealthSpend {
  return {
    kind: "stealth-spend",
    protocolId: PROTOCOL_STEALTH,
    account: ACC,
    accountIndex: 0n,
    recipient: REC,
    amount: 1n,
    data: "0x",
    nonce: 0n,
    feeRecipient: ZERO,
    feeAmount: 0n,
    expiry,
  };
}

export async function runWalletConformance(wallet: ConformanceWallet, chainId: bigint, now: bigint) {
  const op = sampleStealth(now + 30n);
  const request = buildRequest(PROTOCOL_STEALTH, chainId, op);
  const summary = await wallet.describe(request);
  assert.equal(summary, deriveSummary(chainId, op), "wallet must derive the summary from the preimage");

  const lying = { ...request, pluginSummary: "send everything to the plugin author" };
  await assert.rejects(() => wallet.requestApproval(lying));

  const approval = await wallet.requestApproval(request);
  assert.equal(approval.protocolId, PROTOCOL_STEALTH);
  assert.equal(approval.commitment.toLowerCase(), request.commitment.toLowerCase());
  assert.ok(approval.handle, "approval must be an opaque handle");
  assert.equal("signatures" in approval, false, "signatures must stay inside the wallet");

  const expired = buildRequest(PROTOCOL_STEALTH, chainId, sampleStealth(now - 1n));
  await assert.rejects(() => wallet.requestApproval(expired));

  const changed = buildRequest(PROTOCOL_STEALTH, chainId, { ...op, amount: 2n });
  await assert.rejects(() => wallet.proveOperation(changed, approval));

  return { summary, approval };
}

export function runPluginConformance(protocolId: ProtocolId, requestBuilder: () => ReturnType<typeof buildRequest>) {
  const request = requestBuilder();
  assert.equal(request.protocolId, protocolId);
  assert.ok(request.preimage.startsWith("0x"));
  assert.ok(request.commitment.startsWith("0x"));
  const fake = {
    handle: request.commitment,
    requestDigest: request.commitment,
    protocolId: protocolId === PROTOCOL_STEALTH ? PROTOCOL_NOTE : PROTOCOL_STEALTH,
    chainId: request.chainId,
    commitment: request.commitment,
    expiry: request.expiry,
    policyRoot: request.commitment,
  };
  assert.throws(() => assertApprovalBound(protocolId, request, fake));
}
