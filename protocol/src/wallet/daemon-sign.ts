import { keccak, toHex, concat, fromHex } from "../spec/encoding.ts";
import type { Hex } from "../spec/types.ts";

export function mockSignForDaemon(secret: Hex, sender: Hex, sighash: Hex): Hex {
  return toHex(concat([keccak(concat([fromHex(secret), fromHex(sender), fromHex(sighash)])), keccak(fromHex(secret))]));
}
