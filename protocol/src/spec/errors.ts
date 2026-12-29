export class ApprovalError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "ApprovalError";
    this.code = code;
  }
}

export const Errors = {
  summaryMismatch: () =>
    new ApprovalError("SUMMARY_MISMATCH", "plugin summary does not match the summary derived from the preimage"),
  commitmentMismatch: () =>
    new ApprovalError("COMMITMENT_MISMATCH", "request commitment does not match the preimage"),
  expired: () => new ApprovalError("EXPIRED", "authorization request has expired"),
  expiryTooFar: () => new ApprovalError("EXPIRY_TOO_FAR", "authorization request expiry is beyond the wallet cap"),
  unknownProtocol: () => new ApprovalError("UNKNOWN_PROTOCOL", "protocol id is not registered"),
  chainMismatch: () => new ApprovalError("CHAIN_MISMATCH", "request chain id does not match the wallet"),
  preimageInvalid: () => new ApprovalError("PREIMAGE_INVALID", "operation preimage could not be decoded"),
  hexInvalid: () => new ApprovalError("HEX_INVALID", "hex value is not canonical"),
  protocolMismatch: () =>
    new ApprovalError("PROTOCOL_MISMATCH", "approval protocol id does not match this plugin"),
  approvalBinding: () =>
    new ApprovalError("APPROVAL_BINDING", "approval is not bound to this operation"),
  keystoreDenied: () =>
    new ApprovalError("KEYSTORE_DENIED", "this host does not return private keys to plugins"),
  policyReplaced: () =>
    new ApprovalError("POLICY_REPLACED", "cited policy root is outside the acceptance window"),
  userRejected: () => new ApprovalError("USER_REJECTED", "policy signers did not approve the request"),
  consentRequired: () =>
    new ApprovalError("CONSENT_REQUIRED", "explicit consent is required before an approval is issued"),
  calldataRefused: () =>
    new ApprovalError("CALLDATA_REFUSED", "non-empty stealth calldata is refused unless the wallet is set to show it in full"),
  feeCap: () => new ApprovalError("FEE_CAP", "relayer fee exceeds the wallet fee cap"),
  accountMismatch: () =>
    new ApprovalError("ACCOUNT_MISMATCH", "stealth account does not match the registered factory and index"),
  poolUnregistered: () =>
    new ApprovalError("POOL_UNREGISTERED", "note pool is not a registered deployment"),
  deploymentUnverified: () =>
    new ApprovalError("DEPLOYMENT_UNVERIFIED", "chain or deployment config is not verified"),
  handleUnknown: () => new ApprovalError("HANDLE_UNKNOWN", "approval handle is unknown or already used"),
} as const;
