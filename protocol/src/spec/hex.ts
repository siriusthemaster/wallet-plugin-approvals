import { Errors } from "./errors.ts";
import type { Hex } from "./types.ts";

const BYTES = /^0x[0-9a-fA-F]*$/;
const QUANTITY = /^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/;

/** Strict hex bytes: 0x prefix, even length, hex digits only. */
export function parseHex(value: string): Uint8Array {
  if (typeof value !== "string" || !BYTES.test(value) || value.length % 2 !== 0) {
    throw Errors.hexInvalid();
  }
  return Uint8Array.from(Buffer.from(value.slice(2), "hex"));
}

export function toHex(bytes: Uint8Array): Hex {
  return `0x${Buffer.from(bytes).toString("hex")}` as Hex;
}

export function canonicalHex(value: string): Hex {
  return toHex(parseHex(value));
}

export function parseHexExact(value: string, length: number): Uint8Array {
  const bytes = parseHex(value);
  if (bytes.length !== length) throw Errors.hexInvalid();
  return bytes;
}

/** Canonical quantity: 0x, no leading zeros, fits in maxBytes. Odd nibble counts are allowed. */
export function parseQuantity(value: string, maxBytes: number): bigint {
  if (typeof value !== "string" || !QUANTITY.test(value)) throw Errors.hexInvalid();
  const nibbles = value.length - 2;
  const bytes = Math.ceil(nibbles / 2);
  if (bytes === 0 || bytes > maxBytes) throw Errors.hexInvalid();
  return BigInt(value);
}

export function quantityHex(n: bigint): Hex {
  if (n < 0n) throw Errors.hexInvalid();
  if (n === 0n) return "0x0";
  return (`0x${n.toString(16)}`) as Hex;
}

export function requireU64(n: bigint): bigint {
  if (n < 0n || n > 0xffffffffffffffffn) throw Errors.preimageInvalid();
  return n;
}
