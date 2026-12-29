import { Errors } from "./errors.ts";
import { parseHex, toHex } from "./hex.ts";
import type { Hex, Operation, ProtocolId } from "./types.ts";

export type Reader = {
  take(n: number): Uint8Array;
  u64(): bigint;
  u256(): bigint;
  addr(): Hex;
  b32(): Hex;
  rest(): Uint8Array;
  done(): void;
};

export type ProtocolDecoder = {
  id: ProtocolId;
  kind: number;
  decode(reader: Reader): Operation;
  encode(op: Operation): Uint8Array;
  summary(chainId: bigint, op: Operation, opts: { allowCalldata: boolean }): string;
  sighash(chainId: bigint, op: Operation): Hex;
  sender(chainId: bigint, op: Operation): Hex;
  indexOf(op: Operation): bigint;
  feeAmount(op: Operation): bigint;
};

const byId = new Map<string, ProtocolDecoder>();
const byKind = new Map<number, ProtocolDecoder>();

export function registerProtocol(decoder: ProtocolDecoder) {
  if (byId.has(decoder.id) || byKind.has(decoder.kind)) {
    throw new Error(`protocol already registered: ${decoder.id}`);
  }
  byId.set(decoder.id, decoder);
  byKind.set(decoder.kind, decoder);
}

export function protocolById(id: ProtocolId): ProtocolDecoder {
  const found = byId.get(id);
  if (!found) throw Errors.unknownProtocol();
  return found;
}

export function protocolByKind(kind: number): ProtocolDecoder {
  const found = byKind.get(kind);
  if (!found) throw Errors.preimageInvalid();
  return found;
}

export function registeredProtocols(): ProtocolDecoder[] {
  return [...byId.values()];
}

export function encodeOperation(op: Operation): Hex {
  const decoder = protocolById(op.protocolId);
  return toHex(decoder.encode(op));
}

export function decodeOperation(preimage: Hex): Operation {
  const bytes = parseHex(preimage);
  if (bytes.length < 1) throw Errors.preimageInvalid();
  const decoder = protocolByKind(bytes[0]);
  const reader = makeReader(bytes.subarray(1));
  const op = decoder.decode(reader);
  reader.done();
  if (op.protocolId !== decoder.id) throw Errors.preimageInvalid();
  return op;
}

export function makeReader(buf: Uint8Array): Reader {
  let o = 0;
  return {
    take(n: number) {
      if (n < 0 || o + n > buf.length) throw Errors.preimageInvalid();
      const s = buf.subarray(o, o + n);
      o += n;
      return s;
    },
    u64() {
      const b = this.take(8);
      let v = 0n;
      for (const x of b) v = (v << 8n) + BigInt(x);
      return v;
    },
    u256() {
      const b = this.take(32);
      let v = 0n;
      for (const x of b) v = (v << 8n) + BigInt(x);
      return v;
    },
    addr() {
      return toHex(this.take(20));
    },
    b32() {
      return toHex(this.take(32));
    },
    rest() {
      return buf.subarray(o);
    },
    done() {
      if (o !== buf.length) throw Errors.preimageInvalid();
    },
  };
}
