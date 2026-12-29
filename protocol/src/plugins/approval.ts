import { Errors } from "../spec/errors.ts";
import {
  decodeOperation,
  encodeOperation,
  operationCommitment,
  protocolFor,
  requestDigest,
} from "../spec/encoding.ts";
import { parseQuantity, quantityHex } from "../spec/hex.ts";
import type { Approval, AuthorizationRequest, Operation, ProtocolId } from "../spec/types.ts";
import type { ApprovalHost } from "../host/kohaku.ts";

export function buildRequest(protocolId: ProtocolId, chainId: bigint, op: Operation, pluginSummary?: string): AuthorizationRequest {
  if (protocolFor(op) !== protocolId) throw Errors.unknownProtocol();
  const preimage = encodeOperation(op);
  const expiry = op.expiry;
  const commitment = operationCommitment(protocolId, chainId, expiry, preimage);
  return {
    protocolId,
    chainId: quantityHex(chainId),
    commitment,
    expiry: quantityHex(expiry),
    preimage,
    pluginSummary,
  };
}

export function assertApprovalBound(protocolId: ProtocolId, request: AuthorizationRequest, approval: Approval) {
  if (approval.protocolId !== protocolId) throw Errors.protocolMismatch();
  if (request.protocolId !== protocolId) throw Errors.protocolMismatch();
  if ("signatures" in approval) throw Errors.approvalBinding();
  const chainId = parseQuantity(request.chainId, 8);
  const expiry = parseQuantity(request.expiry, 8);
  const op = decodeOperation(request.preimage);
  const commitment = operationCommitment(protocolId, chainId, expiry, encodeOperation(op));
  if (commitment.toLowerCase() !== request.commitment.toLowerCase()) throw Errors.commitmentMismatch();
  if (approval.commitment.toLowerCase() !== commitment.toLowerCase()) throw Errors.approvalBinding();
  const digest = requestDigest(protocolId, chainId, commitment, expiry);
  if (approval.requestDigest.toLowerCase() !== digest.toLowerCase()) throw Errors.approvalBinding();
  if (!approval.handle) throw Errors.approvalBinding();
}

export async function authorize(host: ApprovalHost, protocolId: ProtocolId, chainId: bigint, op: Operation) {
  const request = buildRequest(protocolId, chainId, op);
  const summary = await host.approvals.describe(request);
  const approval = await host.approvals.requestApproval(request);
  assertApprovalBound(protocolId, request, approval);
  const proof = await host.approvals.proveOperation(request, approval);
  return { request, summary, approval, proof };
}
