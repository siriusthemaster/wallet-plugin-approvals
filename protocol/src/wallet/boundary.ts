import type { Approval, AuthorizationRequest, Hex, OperationProof } from "../spec/types.ts";
import type { ApprovalAuthority, ApprovalHost, Host, Keystore, Network, Storage } from "../host/kohaku.ts";

export type BoundaryLog = {
  calls: { method: string; args: unknown; result: unknown }[];
  outbound: { kind: string; detail: string }[];
};

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value, (_k, v) => (typeof v === "bigint" ? v.toString() : v))) as T;
}

function record(log: BoundaryLog, method: string, args: unknown, result: unknown) {
  log.calls.push({ method, args: clone(args), result: clone(result) });
}

/**
 * Wrap a host so every value that crosses to a plugin is recorded.
 * Network, storage, and provider calls are counted as outbound.
 */
export function instrumentHost(host: ApprovalHost, log: BoundaryLog): ApprovalHost {
  const network: Network = {
    async fetch(input, init) {
      log.outbound.push({ kind: "fetch", detail: String(input) });
      return host.network.fetch(input, init);
    },
  };
  const storage: Storage = {
    _brand: "Storage",
    async set(key, value) {
      log.outbound.push({ kind: "storage.set", detail: key });
      return host.storage.set(key, value);
    },
    async get(key) {
      log.outbound.push({ kind: "storage.get", detail: key });
      return host.storage.get(key);
    },
  };
  const keystore: Keystore = {
    async deriveAt(path: string) {
      const result = await host.keystore.deriveAt(path);
      record(log, "keystore.deriveAt", { path }, result);
      return result;
    },
  };
  const approvals: ApprovalAuthority = {
    async describe(request: AuthorizationRequest) {
      const result = await host.approvals.describe(request);
      record(log, "approvals.describe", request, result);
      return result;
    },
    async requestApproval(request: AuthorizationRequest): Promise<Approval> {
      const result = await host.approvals.requestApproval(request);
      record(log, "approvals.requestApproval", request, result);
      return result;
    },
    async proveOperation(request: AuthorizationRequest, approval: Approval): Promise<OperationProof> {
      const result = await host.approvals.proveOperation(request, approval);
      record(log, "approvals.proveOperation", { request, approval }, result);
      return result;
    },
  };
  return {
    network,
    storage,
    keystore,
    provider: {
      async request(args) {
        log.outbound.push({ kind: "provider", detail: args.method });
        return host.provider.request(args);
      },
    },
    approvals,
    externalSyncProvider: host.externalSyncProvider,
  };
}

export function flatten(value: unknown): string {
  return JSON.stringify(value, (_k, v) => (typeof v === "bigint" ? v.toString() : v)).toLowerCase();
}

export function containsSecret(log: BoundaryLog, secretHex: Hex | string): boolean {
  return containsIn(log.calls, secretHex);
}

export function containsIn(value: unknown, secretHex: Hex | string): boolean {
  const needle = secretHex.toLowerCase().replace(/^0x/, "");
  if (needle.length < 32) return false;
  const blob = flatten(value);
  return blob.includes(`0x${needle}`) || blob.includes(`"${needle}"`);
}

type SurfaceHost = {
  fetch?: (...args: unknown[]) => unknown;
  localStorage?: { setItem?: (key: string, value: string) => void; getItem?: (key: string) => string | null };
  indexedDB?: { open?: (...args: unknown[]) => unknown };
  WebSocket?: unknown;
  navigator?: { clipboard?: { writeText?: (text: string) => unknown; write?: (...args: unknown[]) => unknown } };
};

/**
 * Patch fetch, storage, IndexedDB, WebSocket and clipboard so a receive-address
 * display can be checked for 0 outbound calls and 0 writes.
 */
export function instrumentAddressSurfaces() {
  const hits: string[] = [];
  const g = globalThis as typeof globalThis & SurfaceHost;
  const previous = {
    fetch: g.fetch,
    localStorage: g.localStorage,
    indexedDB: g.indexedDB,
    WebSocket: g.WebSocket,
    clipboard: g.navigator?.clipboard,
  };

  g.fetch = ((..._args: unknown[]) => {
    hits.push("fetch");
    throw new Error("fetch blocked");
  }) as typeof g.fetch;

  const storage = {
    setItem(key: string, _value: string) {
      hits.push(`storage:${key}`);
    },
    getItem(_key: string) {
      hits.push("storage:get");
      return null;
    },
  };
  Object.defineProperty(g, "localStorage", { configurable: true, value: storage });

  Object.defineProperty(g, "indexedDB", {
    configurable: true,
    value: {
      open(..._args: unknown[]) {
        hits.push("indexedDB");
        throw new Error("indexedDB blocked");
      },
    },
  });

  g.WebSocket = class {
    constructor(..._args: unknown[]) {
      hits.push("websocket");
      throw new Error("websocket blocked");
    }
  } as unknown as typeof g.WebSocket;

  const clipboard = {
    writeText(text: string) {
      hits.push(`clipboard:${text.length}`);
      return Promise.resolve();
    },
    write(..._args: unknown[]) {
      hits.push("clipboard:write");
      return Promise.resolve();
    },
  };
  if (!g.navigator) {
    Object.defineProperty(g, "navigator", { configurable: true, value: { clipboard } });
  } else {
    Object.defineProperty(g.navigator, "clipboard", { configurable: true, value: clipboard });
  }

  return {
    hits,
    restore() {
      g.fetch = previous.fetch as typeof g.fetch;
      if (previous.localStorage === undefined) {
        delete g.localStorage;
      } else {
        Object.defineProperty(g, "localStorage", { configurable: true, value: previous.localStorage });
      }
      if (previous.indexedDB === undefined) {
        delete g.indexedDB;
      } else {
        Object.defineProperty(g, "indexedDB", { configurable: true, value: previous.indexedDB });
      }
      g.WebSocket = previous.WebSocket as typeof g.WebSocket;
      if (g.navigator) {
        Object.defineProperty(g.navigator, "clipboard", { configurable: true, value: previous.clipboard });
      }
    },
  };
}
