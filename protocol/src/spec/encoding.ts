import { keccak_256 } from "@noble/hashes/sha3";
import { Errors } from "./errors.ts";
import { parseHex, parseHexExact, requireU64, toHex } from "./hex.ts";
import {
  decodeOperation,
  encodeOperation,
  protocolById,
  registerProtocol,
  type ProtocolDecoder,
} from "./registry.ts";
import type { Hex, NoteSpend, Operation, ProtocolId, StealthSpend } from "./types.ts";
import { PROTOCOL_NOTE, PROTOCOL_STEALTH } from "./types.ts";
import { deriveSummary } from "../wallet/display.ts";

export { decodeOperation, encodeOperation, registerProtocol, protocolById };
export { parseHex, toHex, canonicalHex, parseQuantity, quantityHex } from "./hex.ts";

const te = new TextEncoder();

export function keccak(data: Uint8Array): Uint8Array {
  return keccak_256(data);
}

export function fromHex(hex: string): Uint8Array {
  return parseHex(hex);
}

export function concat(parts: Uint8Array[]): Uint8Array {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function u64(n: bigint): Uint8Array {
  requireU64(n);
  const out = new Uint8Array(8);
  let v = n;
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function u256(n: bigint): Uint8Array {
  if (n < 0n || n >= 1n << 256n) throw Errors.preimageInvalid();
  const out = new Uint8Array(32);
  let v = n;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function addr(hex: string): Uint8Array {
  return parseHexExact(hex, 20);
}

export function bytes32(hex: string): Uint8Array {
  return parseHexExact(hex, 32);
}

export function protocolIdBytes(id: ProtocolId): Uint8Array {
  return keccak(te.encode(id));
}

export function leftPad32(label: string): Uint8Array {
  const raw = te.encode(label);
  if (raw.length > 32) throw new Error("label too long");
  const out = new Uint8Array(32);
  out.set(raw, 0);
  return out;
}

function encodeStealth(op: StealthSpend): Uint8Array {
  const data = parseHex(op.data);
  if (data.length > 4096) throw Errors.preimageInvalid();
  return concat([
    Uint8Array.of(1),
    addr(op.account),
    u64(op.accountIndex),
    addr(op.recipient),
    u256(op.amount),
    u256(BigInt(data.length)),
    data,
    u64(op.nonce),
    addr(op.feeRecipient),
    u256(op.feeAmount),
    u64(op.expiry),
  ]);
}

function encodeNote(op: NoteSpend): Uint8Array {
  return concat([
    Uint8Array.of(2),
    addr(op.pool),
    u64(op.noteIndex),
    bytes32(op.commitment),
    bytes32(op.nullifier),
    addr(op.recipient),
    u256(op.amount),
    addr(op.feeRecipient),
    u256(op.feeAmount),
    u64(op.expiry),
  ]);
}

export function operationCommitment(protocolId: ProtocolId, chainId: bigint, expiry: bigint, preimage: Hex): Hex {
  return toHex(
    keccak(
      concat([
        leftPad32("WPA_OP_V1"),
        protocolIdBytes(protocolId),
        u64(chainId),
        u64(expiry),
        parseHex(preimage),
      ]),
    ),
  );
}

export function requestDigest(protocolId: ProtocolId, chainId: bigint, commitment: Hex, expiry: bigint): Hex {
  return toHex(
    keccak(concat([leftPad32("WPA_REQ_V1"), protocolIdBytes(protocolId), u64(chainId), bytes32(commitment), u64(expiry)])),
  );
}

export function stealthSighash(chainId: bigint, op: StealthSpend): Hex {
  return toHex(
    keccak(
      concat([
        leftPad32("PPK_SPEND_V2"),
        u64(chainId),
        addr(op.account),
        addr(op.recipient),
        u256(op.amount),
        keccak(parseHex(op.data)),
        u64(op.nonce),
        addr(op.feeRecipient),
        u256(op.feeAmount),
        u64(op.expiry),
      ]),
    ),
  );
}

export function noteSighash(chainId: bigint, op: NoteSpend): Hex {
  return toHex(
    keccak(
      concat([
        leftPad32("NOTE_SPEND_V1"),
        u64(chainId),
        addr(op.pool),
        bytes32(op.commitment),
        bytes32(op.nullifier),
        addr(op.recipient),
        u256(op.amount),
        addr(op.feeRecipient),
        u256(op.feeAmount),
        u64(op.expiry),
      ]),
    ),
  );
}

export function senderCommitmentAddress(chainId: bigint, account: Hex): Hex {
  return toHex(keccak(concat([u64(chainId), addr(account)])));
}

export function senderCommitmentNote(chainId: bigint, commitment: Hex): Hex {
  return toHex(keccak(concat([u64(chainId), bytes32(commitment)])));
}

export function protocolFor(op: Operation): ProtocolId {
  return op.protocolId;
}

export function sighashFor(chainId: bigint, op: Operation): Hex {
  return protocolById(op.protocolId).sighash(chainId, op);
}

export function senderFor(chainId: bigint, op: Operation): Hex {
  return protocolById(op.protocolId).sender(chainId, op);
}

const stealthDecoder: ProtocolDecoder = {
  id: PROTOCOL_STEALTH,
  kind: 1,
  decode(reader) {
    const op: StealthSpend = {
      kind: "stealth-spend",
      protocolId: PROTOCOL_STEALTH,
      account: reader.addr(),
      accountIndex: reader.u64(),
      recipient: reader.addr(),
      amount: reader.u256(),
      data: "0x",
      nonce: 0n,
      feeRecipient: "0x0000000000000000000000000000000000000000",
      feeAmount: 0n,
      expiry: 0n,
    };
    const dataLen = reader.u256();
    if (dataLen > 4096n) throw Errors.preimageInvalid();
    op.data = toHex(reader.take(Number(dataLen)));
    op.nonce = reader.u64();
    op.feeRecipient = reader.addr();
    op.feeAmount = reader.u256();
    op.expiry = reader.u64();
    return op;
  },
  encode(op) {
    if (op.kind !== "stealth-spend") throw Errors.preimageInvalid();
    return encodeStealth(op as StealthSpend);
  },
  summary(chainId, op, opts) {
    return deriveSummary(chainId, op, opts);
  },
  sighash(chainId, op) {
    return stealthSighash(chainId, op as StealthSpend);
  },
  sender(chainId, op) {
    return senderCommitmentAddress(chainId, (op as StealthSpend).account);
  },
  indexOf(op) {
    return (op as StealthSpend).accountIndex;
  },
  feeAmount(op) {
    return (op as StealthSpend).feeAmount;
  },
};

const noteDecoder: ProtocolDecoder = {
  id: PROTOCOL_NOTE,
  kind: 2,
  decode(reader) {
    const op: NoteSpend = {
      kind: "note-spend",
      protocolId: PROTOCOL_NOTE,
      pool: reader.addr(),
      noteIndex: reader.u64(),
      commitment: reader.b32(),
      nullifier: reader.b32(),
      recipient: reader.addr(),
      amount: reader.u256(),
      feeRecipient: reader.addr(),
      feeAmount: reader.u256(),
      expiry: reader.u64(),
    };
    return op;
  },
  encode(op) {
    if (op.kind !== "note-spend") throw Errors.preimageInvalid();
    return encodeNote(op as NoteSpend);
  },
  summary(chainId, op, opts) {
    return deriveSummary(chainId, op, opts);
  },
  sighash(chainId, op) {
    return noteSighash(chainId, op as NoteSpend);
  },
  sender(chainId, op) {
    return senderCommitmentNote(chainId, (op as NoteSpend).commitment);
  },
  indexOf(op) {
    return (op as NoteSpend).noteIndex;
  },
  feeAmount(op) {
    return (op as NoteSpend).feeAmount;
  },
};

registerProtocol(stealthDecoder);
registerProtocol(noteDecoder);
