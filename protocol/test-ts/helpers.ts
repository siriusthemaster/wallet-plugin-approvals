import { keccak, toHex, concat, fromHex } from "../src/spec/encoding.ts";
import type { Hex } from "../src/spec/types.ts";
import { encodePolicy, policyKeyOf, type PolicyMaterial } from "../src/wallet/policy.ts";
import { mockClock, PrimaryWallet, type WalletConfig } from "../src/wallet/primary-wallet.ts";
import type { ApprovalHost, Host } from "../src/host/kohaku.ts";
import { pluginHost } from "../src/host/scoped.ts";
import { PROTOCOL_NOTE, PROTOCOL_STEALTH, type ProtocolId } from "../src/spec/types.ts";

export const ZERO = "0x0000000000000000000000000000000000000000" as Hex;
export const ACC = "0x1111111111111111111111111111111111111111" as Hex;
export const REC = "0x2222222222222222222222222222222222222222" as Hex;
export const POOL = "0x3333333333333333333333333333333333333333" as Hex;
export const FACTORY = "0x4444444444444444444444444444444444444444" as Hex;

export function dummyKey(n: number) {
  const secret = toHex(keccak(new TextEncoder().encode(`dummy-policy-key-${n}`)));
  const pub = toHex(keccak(fromHex(secret)));
  return { secret, public: pub };
}

export function dummyPolicy(): PolicyMaterial {
  const spend = [dummyKey(1), dummyKey(2), dummyKey(3)];
  const update = [dummyKey(4), dummyKey(5), dummyKey(6)];
  const guardian = [dummyKey(7), dummyKey(8), dummyKey(9)];
  const locationSecret = (`0x${"11".repeat(32)}`) as Hex;
  const verifierId = (`0x${"22".repeat(32)}`) as Hex;
  const policy = encodePolicy(spend, update, guardian, 2, 2, 2, 1, verifierId);
  return {
    locationSecret,
    spend,
    update,
    guardian,
    spendThreshold: 2,
    updateThreshold: 2,
    guardianThreshold: 2,
    kind: 1,
    policy,
    policyKey: policyKeyOf(locationSecret, policy),
    verifierId,
  };
}

export function mockSign(secret: Hex, sender: Hex, sighash: Hex): Hex {
  return toHex(concat([keccak(concat([fromHex(secret), fromHex(sender), fromHex(sighash)])), keccak(fromHex(secret))]));
}

export function defaultOwnership() {
  return {
    factory: FACTORY,
    pools: [POOL],
    accountFor(index: bigint) {
      if (index === 0n) return ACC;
      return (`0x${index.toString(16).padStart(40, "0")}`) as Hex;
    },
  };
}

export function makeWallet(overrides: Partial<WalletConfig> = {}) {
  const clock = mockClock();
  const policy = dummyPolicy();
  const root = (`0x${"ab".repeat(32)}`) as Hex;
  const wallet = new PrimaryWallet({
    chainId: 31337n,
    policy,
    clock,
    currentRoot: root,
    roots: [{ root, replacedAt: null }],
    treeOps: [],
    storedCommitment: (`0x${"00".repeat(32)}`) as Hex,
    maxRootAge: 64n,
    signFn: mockSign,
    proveFn: () => ({ proofHex: (`0x${"cd".repeat(32)}`) as Hex, publicInputs: [], proveMillis: 0 }),
    approve: () => true,
    ownership: defaultOwnership(),
    ...overrides,
  });
  return { wallet, clock, policy };
}

export function memoryHost(): Host {
  const data = new Map<string, string>();
  return {
    network: {
      async fetch() {
        throw new Error("network disabled in unit host");
      },
    },
    storage: {
      _brand: "Storage",
      async set(key, value) {
        data.set(key, value);
      },
      async get(key) {
        return data.get(key) ?? null;
      },
    },
    keystore: {
      async deriveAt() {
        throw new Error("base keystore should not be handed to plugins");
      },
    },
    provider: {
      async request() {
        return "0x7a69";
      },
    },
  };
}

export function hostFor(wallet: PrimaryWallet, protocolId: ProtocolId): ApprovalHost {
  return pluginHost(memoryHost(), wallet.facade(), protocolId);
}

export { PROTOCOL_NOTE, PROTOCOL_STEALTH };
