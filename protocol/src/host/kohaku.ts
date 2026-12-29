/**
 * Kohaku host types, matching @kohaku-eth/plugins at commit
 * 80ab3b587178514f931dc367f341c73da928410b (24 Nov 2026), which is still the
 * current master of ethereum/kohaku as of 29 Dec 2026.
 *
 * The upstream Keystore still exposes only deriveAt(path), which returns a
 * private key. This prototype keeps that shape so a wallet can still host
 * existing plugins, and adds an approval authority next to it.
 */

import type { Approval, AuthorizationRequest, Hex, OperationProof } from "../spec/types.ts";

export type Network = {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
};

export type Storage = {
  readonly _brand: "Storage";
  set(key: string, value: string): Promise<void>;
  get(key: string): Promise<string | null>;
};

export type Keystore = {
  deriveAt(path: string): Promise<Hex>;
};

export type EthereumProvider = {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
};

export type ExternalSyncProvider = {
  streamEvents(params: { chainId: Hex; address: Hex; fromBlock: Hex; toBlock: Hex }): AsyncIterable<unknown>;
  firstCoveredBlock(params: { chainId: Hex; address: Hex }): Promise<Hex>;
  lastCoveredBlock(params: { chainId: Hex; address: Hex }): Promise<Hex>;
};

export type Host = {
  network: Network;
  storage: Storage;
  keystore: Keystore;
  provider: EthereumProvider;
  externalSyncProvider?: ExternalSyncProvider;
};

/**
 * Extension of the Kohaku host. Plugins that use this path never call deriveAt.
 * requestApproval is the new method. proveOperation keeps the policy witness
 * inside the wallet so the plugin does not need viewing secrets to build the
 * Groth16 proof.
 */
export type ApprovalAuthority = {
  requestApproval(request: AuthorizationRequest): Promise<Approval>;
  proveOperation(request: AuthorizationRequest, approval: Approval): Promise<OperationProof>;
  describe(request: AuthorizationRequest): Promise<string>;
};

export type ApprovalHost = Host & {
  approvals: ApprovalAuthority;
};
