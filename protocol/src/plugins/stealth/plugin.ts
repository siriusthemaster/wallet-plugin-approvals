import type { ApprovalHost } from "../../host/kohaku.ts";
import type { Hex, StealthSpend } from "../../spec/types.ts";
import { PROTOCOL_STEALTH } from "../../spec/types.ts";
import { authorize } from "../approval.ts";

export type StealthPlugin = {
  prepareSpend(op: Omit<StealthSpend, "kind" | "protocolId"> & Partial<Pick<StealthSpend, "kind" | "protocolId">>): Promise<{
    summary: string;
    approvalDigest: Hex;
    handle: Hex;
    proof: Hex;
    root: Hex;
    proveMillis?: number;
    call: StealthSpend;
  }>;
};

/**
 * Stealth account plugin. It builds the operation, asks the wallet for an
 * approval handle, and asks the wallet to prove. It never calls keystore.deriveAt.
 *
 * Viewing data this plugin still sees: the account address, senderPolicyHash
 * if the wallet or chain reveals it, recipient, amount, and the proof bytes.
 * It does not see policy signing keys, the location secret, the salt, the
 * policy encoding, or the EdDSA approval signatures.
 */
export function createStealthPlugin(host: ApprovalHost, chainId: bigint): StealthPlugin {
  return {
    async prepareSpend(input) {
      const op: StealthSpend = {
        kind: "stealth-spend",
        protocolId: PROTOCOL_STEALTH,
        account: input.account,
        accountIndex: input.accountIndex,
        recipient: input.recipient,
        amount: input.amount,
        data: input.data,
        nonce: input.nonce,
        feeRecipient: input.feeRecipient,
        feeAmount: input.feeAmount,
        expiry: input.expiry,
      };
      const { summary, approval, proof } = await authorize(host, PROTOCOL_STEALTH, chainId, op);
      return {
        summary,
        approvalDigest: approval.requestDigest,
        handle: approval.handle,
        proof: proof.proof,
        root: proof.root,
        proveMillis: proof.proveMillis,
        call: op,
      };
    },
  };
}
