import { keccak, toHex, concat, fromHex, bytes32, u256 } from "../../spec/encoding.ts";
import type { ApprovalHost } from "../../host/kohaku.ts";
import type { Hex, NoteSpend } from "../../spec/types.ts";
import { PROTOCOL_NOTE } from "../../spec/types.ts";
import { authorize } from "../approval.ts";

export type StandInNote = {
  noteSecret: Hex;
  amount: bigint;
  noteIndex: bigint;
  senderPolicyHash: Hex;
  spent: boolean;
};

export function noteCommitment(noteSecret: Hex, amount: bigint, senderPolicyHash: Hex): Hex {
  return toHex(keccak(concat([bytes32(noteSecret), u256(amount), bytes32(senderPolicyHash)])));
}

export function noteNullifier(noteSecret: Hex): Hex {
  const domain = new Uint8Array(32);
  domain.set(new TextEncoder().encode("NOTE_NULL_V1"), 0);
  return toHex(keccak(concat([domain, bytes32(noteSecret)])));
}

export type NotePoolPlugin = {
  notes: StandInNote[];
  prepareSpend(args: {
    note: StandInNote;
    pool: Hex;
    recipient: Hex;
    feeRecipient: Hex;
    feeAmount: bigint;
    expiry: bigint;
  }): Promise<{
    summary: string;
    approvalDigest: Hex;
    handle: Hex;
    proof: Hex;
    root: Hex;
    proveMillis?: number;
    spend: NoteSpend;
    noteSecret: Hex;
    senderPolicyHash: Hex;
    nullifier: Hex;
  }>;
};

/**
 * Minimal note-pool stand-in. This prototype ships its own stand-in because
 * no separate note-pool plugin is available here.
 *
 * This plugin still holds note openings: noteSecret, amount, senderPolicyHash.
 * Those are protocol viewing secrets. Spending a note reveals the opening on
 * chain, so this stand-in is not private. Policy signing keys stay in the
 * wallet. The plugin does not call deriveAt. Each note uses its own index so
 * notes of one policy are not forced onto the same senderPolicyHash.
 */
export function createNotePoolPlugin(host: ApprovalHost, chainId: bigint, notes: StandInNote[] = []): NotePoolPlugin {
  return {
    notes,
    async prepareSpend({ note, pool, recipient, feeRecipient, feeAmount, expiry }) {
      const locked = note.amount;
      const payout = locked - feeAmount;
      const commitment = noteCommitment(note.noteSecret, locked, note.senderPolicyHash);
      const nullifier = noteNullifier(note.noteSecret);
      const spend: NoteSpend = {
        kind: "note-spend",
        protocolId: PROTOCOL_NOTE,
        pool,
        noteIndex: note.noteIndex,
        commitment,
        nullifier,
        recipient,
        amount: payout,
        feeRecipient,
        feeAmount,
        expiry,
      };
      const { summary, approval, proof } = await authorize(host, PROTOCOL_NOTE, chainId, spend);
      return {
        summary,
        approvalDigest: approval.requestDigest,
        handle: approval.handle,
        proof: proof.proof,
        root: proof.root,
        proveMillis: proof.proveMillis,
        spend,
        noteSecret: note.noteSecret,
        senderPolicyHash: note.senderPolicyHash,
        nullifier,
      };
    },
  };
}

export { fromHex };
