import type { Approval, AuthorizationRequest, OperationProof, ProtocolId } from "../spec/types.ts";
import { Errors } from "../spec/errors.ts";
import type { ApprovalAuthority, ApprovalHost, Host, Keystore } from "./kohaku.ts";

/** Keystore handed to plugins on this path. Every deriveAt call fails. */
export function denyKeystore(): Keystore {
  return Object.freeze({
    async deriveAt(_path: string) {
      throw Errors.keystoreDenied();
    },
  });
}

/**
 * Limit an approval authority to one protocol id, the same way scopeKeystore
 * limits derivation paths.
 */
export function scopeApprovals(inner: ApprovalAuthority, protocolId: ProtocolId): ApprovalAuthority {
  const check = (request: AuthorizationRequest) => {
    if (request.protocolId !== protocolId) throw Errors.unknownProtocol();
  };
  return Object.freeze({
    async describe(request: AuthorizationRequest) {
      check(request);
      return inner.describe(request);
    },
    async requestApproval(request: AuthorizationRequest): Promise<Approval> {
      check(request);
      return inner.requestApproval(request);
    },
    async proveOperation(request: AuthorizationRequest, approval: Approval): Promise<OperationProof> {
      check(request);
      if (approval.protocolId !== protocolId) throw Errors.protocolMismatch();
      return inner.proveOperation(request, approval);
    },
  });
}

export function pluginHost(base: Host, approvals: ApprovalAuthority, protocolId: ProtocolId): ApprovalHost {
  return Object.freeze({
    network: base.network,
    storage: base.storage,
    provider: base.provider,
    keystore: denyKeystore(),
    approvals: scopeApprovals(approvals, protocolId),
    externalSyncProvider: base.externalSyncProvider,
  });
}
