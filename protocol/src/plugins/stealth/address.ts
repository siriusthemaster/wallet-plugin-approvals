import { keccak, toHex, concat, fromHex, bytes32, u64 } from "../../spec/encoding.ts";
import { saltOf, senderPolicyHash } from "../../wallet/policy.ts";
import { Errors } from "../../spec/errors.ts";
import type { Hex } from "../../spec/types.ts";

export type DeploymentConfig = {
  chainId: bigint;
  factory: Hex;
  factoryCodeHash: Hex;
  verified: boolean;
};

/**
 * Derive a stealth receive address only after chain and deployment config
 * have been verified. This function performs no fetch, storage, IndexedDB,
 * WebSocket, or clipboard access.
 */
export function showReceiveAddress(
  locationSecret: Hex,
  policyKey: Hex,
  index: bigint,
  config: DeploymentConfig,
  observed: { chainId: bigint; factory: Hex; factoryCodeHash: Hex },
  initCodeHash: Hex,
): { address?: Hex; senderPolicyHash: Hex; shown: boolean; reason?: string } {
  if (!config.verified) {
    return { senderPolicyHash: "0x", shown: false, reason: "deployment config is not verified" };
  }
  if (observed.chainId !== config.chainId) {
    return { senderPolicyHash: "0x", shown: false, reason: "chain id does not match verified config" };
  }
  if (observed.factory.toLowerCase() !== config.factory.toLowerCase()) {
    return { senderPolicyHash: "0x", shown: false, reason: "factory address does not match verified config" };
  }
  if (observed.factoryCodeHash.toLowerCase() !== config.factoryCodeHash.toLowerCase()) {
    return { senderPolicyHash: "0x", shown: false, reason: "factory code hash does not match verified config" };
  }
  const salt = saltOf(locationSecret, index);
  const sph = senderPolicyHash(salt, policyKey);
  return { address: predictCreate2(config.factory, sph, initCodeHash), senderPolicyHash: sph, shown: true };
}

export function predictCreate2(factory: Hex, senderPolicyHash_: Hex, initCodeHash: Hex): Hex {
  const packed = concat([
    Uint8Array.of(0xff),
    fromHex(factory),
    bytes32(senderPolicyHash_),
    bytes32(initCodeHash),
  ]);
  const hash = keccak(packed);
  return toHex(hash.subarray(12));
}

export function requireVerified(config: DeploymentConfig) {
  if (!config.verified) throw Errors.deploymentUnverified();
}

export { u64 };
