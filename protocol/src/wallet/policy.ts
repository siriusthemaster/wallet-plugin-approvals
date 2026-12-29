import { keccak, toHex, fromHex, concat, bytes32 } from "../spec/encoding.ts";
import type { Hex } from "../spec/types.ts";
import { keygen } from "./crypto.ts";

export type PolicyKey = { secret: Hex; public: Hex };

export type PolicyMaterial = {
  locationSecret: Hex;
  spend: PolicyKey[];
  update: PolicyKey[];
  guardian: PolicyKey[];
  spendThreshold: number;
  updateThreshold: number;
  guardianThreshold: number;
  kind: number;
  policy: Hex;
  policyKey: Hex;
  verifierId: Hex;
};

export function encodePolicy(
  spend: PolicyKey[],
  update: PolicyKey[],
  guardian: PolicyKey[],
  spendT: number,
  updateT: number,
  guardT: number,
  kind: number,
  verifierId: Hex,
): Hex {
  const policy = new Uint8Array(328);
  policy[0] = 1;
  policy[1] = kind;
  policy[2] = spendT;
  policy[3] = updateT;
  policy[4] = guardT;
  policy[5] = spend.length;
  policy[6] = update.length;
  policy[7] = guardian.length;
  const put = (offset: number, keys: PolicyKey[]) => {
    keys.forEach((k, i) => policy.set(fromHex(k.public), offset + i * 32));
  };
  put(8, spend);
  put(104, update);
  put(200, guardian);
  policy.set(fromHex(verifierId), 296);
  return toHex(policy);
}

export function policyKeyOf(secret: Hex, policy: Hex): Hex {
  const program = keccak(fromHex(policy));
  return toHex(keccak(concat([fromHex(secret), program])));
}

export function saltOf(secret: Hex, index: bigint): Hex {
  const idx = new Uint8Array(8);
  let v = index;
  for (let i = 7; i >= 0; i--) {
    idx[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return toHex(keccak(concat([fromHex(secret), idx])));
}

export function senderPolicyHash(salt: Hex, policyKey: Hex): Hex {
  return toHex(keccak(concat([bytes32(salt), bytes32(policyKey)])));
}

export function freshPolicy(verifierId: Hex, locationSecret?: Hex): PolicyMaterial {
  const spend = [keygen(), keygen(), keygen()];
  const update = [keygen(), keygen(), keygen()];
  const guardian = [keygen(), keygen(), keygen()];
  const secret = locationSecret ?? (`0x${"11".repeat(32)}` as Hex);
  const policy = encodePolicy(spend, update, guardian, 2, 2, 2, 1, verifierId);
  return {
    locationSecret: secret,
    spend,
    update,
    guardian,
    spendThreshold: 2,
    updateThreshold: 2,
    guardianThreshold: 2,
    kind: 1,
    policy,
    policyKey: policyKeyOf(secret, policy),
    verifierId,
  };
}
