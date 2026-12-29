/** Hex string with 0x prefix. */
export type Hex = `0x${string}`;

export const PROTOCOL_STEALTH = "ppk-stealth-v1";
export const PROTOCOL_NOTE = "note-pool-standin-v1";

export type ProtocolId = string;

/**
 * Authorization request a plugin sends to the primary wallet.
 * The wallet ignores pluginSummary for display. If pluginSummary is present
 * and differs from the summary derived from preimage, the wallet refuses.
 */
export type AuthorizationRequest = {
  protocolId: ProtocolId;
  chainId: Hex;
  commitment: Hex;
  expiry: Hex;
  preimage: Hex;
  pluginSummary?: string;
};

/**
 * Opaque approval handle. Signatures stay inside the wallet.
 * The plugin cannot spend from this object alone.
 */
export type Approval = {
  handle: Hex;
  requestDigest: Hex;
  protocolId: ProtocolId;
  chainId: Hex;
  commitment: Hex;
  expiry: Hex;
  policyRoot: Hex;
};

export type OperationProof = {
  proof: Hex;
  root: Hex;
  publicInputs: string[];
  proveMillis?: number;
};

export type StealthSpend = {
  kind: "stealth-spend";
  protocolId: string;
  account: Hex;
  accountIndex: bigint;
  recipient: Hex;
  amount: bigint;
  data: Hex;
  nonce: bigint;
  feeRecipient: Hex;
  feeAmount: bigint;
  expiry: bigint;
};

export type NoteSpend = {
  kind: "note-spend";
  protocolId: string;
  pool: Hex;
  noteIndex: bigint;
  commitment: Hex;
  nullifier: Hex;
  recipient: Hex;
  amount: bigint;
  feeRecipient: Hex;
  feeAmount: bigint;
  expiry: bigint;
};

export type Operation = StealthSpend | NoteSpend | RegisteredOperation;

export type RegisteredOperation = {
  kind: string;
  protocolId: string;
  expiry: bigint;
  feeAmount: bigint;
  [field: string]: unknown;
};
