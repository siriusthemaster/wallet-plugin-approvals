/**
 * Wallet daemon. Secrets stay in this process. Plugins talk over a unix socket
 * with structured JSON messages. Unknown methods are refused.
 */
import { spawnSync } from "node:child_process";
import { createServer, type Socket } from "node:net";
import { unlinkSync } from "node:fs";
import { PrimaryWallet, mockClock, type Clock, type WalletConfig } from "./primary-wallet.ts";
import { mockSignForDaemon } from "./daemon-sign.ts";
import { startProver, stopProver } from "./crypto.ts";
import type { Approval, AuthorizationRequest, Hex } from "../spec/types.ts";
import type { PolicyMaterial } from "./policy.ts";
import { ApprovalError, Errors } from "../spec/errors.ts";

export type DaemonInit = {
  socketPath: string;
  chainId: string;
  policy: PolicyMaterial;
  now: string;
  blockNumber: string;
  currentRoot: Hex;
  roots: { root: Hex; replacedAt: string | null }[];
  treeOps: { key: string; value: string }[];
  storedCommitment: Hex;
  maxRootAge: string;
  maxExpirySeconds?: string;
  maxFeeAmount?: string;
  allowCalldata?: boolean;
  factory: Hex;
  pools: Hex[];
  accounts: Record<string, Hex>;
  sign: "mock" | "real";
  prove: "mock" | "real";
  rpc?: string;
};

type ParentMsg =
  | { type: "init"; config: DaemonInit }
  | { type: "consent-reply"; id: number; allowed: boolean }
  | { type: "clock"; now?: string; blockNumber?: string }
  | { type: "rotate"; root: Hex; blockNumber: string }
  | { type: "shutdown" };

const PLUGIN_METHODS = new Set(["describe", "requestApproval", "proveOperation"]);

let wallet: PrimaryWallet | null = null;
let clock: Clock & { advance?(seconds: bigint): void; mine?(n: bigint): void } = mockClock();
let pendingConsent = new Map<number, (allowed: boolean) => void>();
let consentSeq = 1;

function sendParent(msg: unknown) {
  if (process.send) process.send(msg);
}

function fail(err: unknown) {
  if (err instanceof ApprovalError) return { code: err.code, message: err.message };
  const code = (err as { code?: string }).code ?? "INTERNAL";
  return { code, message: err instanceof Error ? err.message : String(err) };
}

function chainClock(rpc: string): Clock {
  const castInt = (args: string[]) => {
    const out = spawnSync("cast", [...args, "--rpc-url", rpc], { encoding: "utf8" });
    if (out.status !== 0) throw new Error(out.stderr || out.stdout);
    return BigInt(out.stdout.trim().split(/\s+/)[0]);
  };
  return {
    now: () => castInt(["block", "--field", "timestamp"]),
    blockNumber: () => castInt(["block-number"]),
  };
}

async function handlePlugin(method: string, params: { request?: AuthorizationRequest; approval?: Approval }) {
  if (!wallet) throw new Error("wallet not ready");
  if (!PLUGIN_METHODS.has(method)) {
    const err = new Error("method refused");
    (err as { code?: string }).code = "METHOD_REFUSED";
    throw err;
  }
  if (method === "describe") return wallet.describe(params.request!);
  if (method === "requestApproval") return wallet.requestApproval(params.request!);
  return wallet.proveOperation(params.request!, params.approval!);
}

function attachSocket(socket: Socket) {
  let buf = "";
  socket.on("data", (chunk) => {
    buf += String(chunk);
    let idx;
    while ((idx = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, idx);
      buf = buf.slice(idx + 1);
      void (async () => {
        let id = 0;
        try {
          const msg = JSON.parse(line) as {
            id: number;
            method: string;
            params?: { request?: AuthorizationRequest; approval?: Approval };
          };
          id = msg.id;
          const result = await handlePlugin(msg.method, msg.params ?? {});
          socket.write(`${JSON.stringify({ id, ok: true, result })}\n`);
        } catch (err) {
          socket.write(`${JSON.stringify({ id, ok: false, error: fail(err) })}\n`);
        }
      })();
    }
  });
}

async function boot(config: DaemonInit) {
  clock = config.rpc ? chainClock(config.rpc) : mockClock(BigInt(config.now), BigInt(config.blockNumber));
  let loadMillis = 0;
  if (config.prove === "real") {
    const started = await startProver();
    loadMillis = started.loadMillis;
  }
  const walletConfig: WalletConfig = {
    chainId: BigInt(config.chainId),
    policy: config.policy,
    clock,
    currentRoot: config.currentRoot,
    roots: config.roots.map((r) => ({ root: r.root, replacedAt: r.replacedAt === null ? null : BigInt(r.replacedAt) })),
    treeOps: config.treeOps,
    storedCommitment: config.storedCommitment,
    maxRootAge: BigInt(config.maxRootAge),
    maxExpirySeconds: config.maxExpirySeconds ? BigInt(config.maxExpirySeconds) : 3600n,
    maxFeeAmount: config.maxFeeAmount ? BigInt(config.maxFeeAmount) : undefined,
    allowCalldata: Boolean(config.allowCalldata),
    signFn: config.sign === "mock" ? mockSignForDaemon : undefined,
    proveFn:
      config.prove === "mock"
        ? () => ({ proofHex: (`0x${"cd".repeat(32)}`) as Hex, publicInputs: [], proveMillis: 0 })
        : undefined,
    ownership: {
      factory: config.factory,
      pools: config.pools,
      accountFor(index: bigint) {
        const found = config.accounts[index.toString()];
        if (!found) throw Errors.accountMismatch();
        return found;
      },
    },
    approve: (summary, request) =>
      new Promise<boolean>((resolve) => {
        const id = consentSeq++;
        pendingConsent.set(id, resolve);
        sendParent({ type: "consent", id, summary, request });
      }),
  };
  wallet = new PrimaryWallet(walletConfig);
  try {
    unlinkSync(config.socketPath);
  } catch {
    // first start
  }
  const server = createServer(attachSocket);
  await new Promise<void>((resolve, reject) => {
    server.listen(config.socketPath, () => resolve());
    server.on("error", reject);
  });
  sendParent({ type: "ready", loadMillis, socketPath: config.socketPath });
}

process.on("message", (msg: ParentMsg) => {
  void (async () => {
    if (msg.type === "init") {
      try {
        await boot(msg.config);
      } catch (err) {
        sendParent({ type: "error", error: fail(err) });
      }
      return;
    }
    if (msg.type === "consent-reply") {
      const resolve = pendingConsent.get(msg.id);
      pendingConsent.delete(msg.id);
      resolve?.(msg.allowed);
      return;
    }
    if (msg.type === "clock" && clock.advance && clock.mine) {
      if (msg.now) clock.advance(BigInt(msg.now) - clock.now());
      if (msg.blockNumber) clock.mine(BigInt(msg.blockNumber) - clock.blockNumber());
      return;
    }
    if (msg.type === "rotate" && wallet) {
      wallet.noteRootReplacement(wallet.currentRoot(), msg.root, BigInt(msg.blockNumber));
      return;
    }
    if (msg.type === "shutdown") {
      stopProver();
      process.exit(0);
    }
  })();
});

function shutdown() {
  stopProver();
  process.exit(0);
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

setInterval(() => {}, 1 << 30);
