import { fork, type ChildProcess } from "node:child_process";
import { createConnection } from "node:net";
import { ApprovalError } from "../spec/errors.ts";
import type { Approval, AuthorizationRequest, Hex, OperationProof } from "../spec/types.ts";
import type { ApprovalAuthority } from "../host/kohaku.ts";
import type { DaemonInit } from "./daemon.ts";

export type ConsentFn = (summary: string, request: AuthorizationRequest) => Promise<boolean> | boolean;

export type RemoteWallet = {
  approvals: ApprovalAuthority;
  loadMillis: number;
  child: ChildProcess;
  setClock(now?: bigint, blockNumber?: bigint): void;
  rotate(root: Hex, blockNumber: bigint): void;
  close(): void;
};

function rpcCall(socketPath: string, method: string, params: unknown): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const socket = createConnection(socketPath, () => {
      socket.write(`${JSON.stringify({ id: 1, method, params })}\n`);
    });
    let buf = "";
    socket.on("data", (chunk) => {
      buf += String(chunk);
      const nl = buf.indexOf("\n");
      if (nl < 0) return;
      socket.end();
      try {
        const msg = JSON.parse(buf.slice(0, nl)) as { ok: boolean; result?: unknown; error?: { code: string; message: string } };
        if (!msg.ok) {
          reject(new ApprovalError(msg.error?.code ?? "INTERNAL", msg.error?.message ?? "wallet call failed"));
          return;
        }
        resolve(msg.result);
      } catch (err) {
        reject(err);
      }
    });
    socket.on("error", reject);
  });
}

export function remoteApprovals(socketPath: string): ApprovalAuthority {
  return Object.freeze({
    async describe(request: AuthorizationRequest) {
      return (await rpcCall(socketPath, "describe", { request })) as string;
    },
    async requestApproval(request: AuthorizationRequest) {
      return (await rpcCall(socketPath, "requestApproval", { request })) as Approval;
    },
    async proveOperation(request: AuthorizationRequest, approval: Approval) {
      return (await rpcCall(socketPath, "proveOperation", { request, approval })) as OperationProof;
    },
  });
}

export async function startWalletDaemon(config: DaemonInit, consent: ConsentFn): Promise<RemoteWallet> {
  const child = fork(new URL("./daemon.ts", import.meta.url), [], {
    execArgv: ["--experimental-strip-types"],
    stdio: ["ignore", "inherit", "inherit", "ipc"],
  });
  let started = false;
  const ready = await new Promise<{ loadMillis: number }>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("wallet daemon did not start")), 300_000);
    child.on("message", (msg: {
      type: string;
      id?: number;
      summary?: string;
      request?: AuthorizationRequest;
      loadMillis?: number;
      error?: { message: string };
    }) => {
      if (msg.type === "ready") {
        started = true;
        clearTimeout(timer);
        resolve({ loadMillis: msg.loadMillis ?? 0 });
      } else if (msg.type === "error") {
        clearTimeout(timer);
        reject(new Error(msg.error?.message ?? "wallet daemon failed"));
      } else if (msg.type === "consent" && msg.id !== undefined && msg.summary && msg.request) {
        void Promise.resolve(consent(msg.summary, msg.request)).then((allowed) => {
          child.send({ type: "consent-reply", id: msg.id, allowed });
        });
      }
    });
    child.on("exit", (code) => {
      if (!started) {
        clearTimeout(timer);
        reject(new Error(`wallet daemon exited: ${code}`));
      }
    });
    child.send({ type: "init", config });
  });
  return {
    approvals: remoteApprovals(config.socketPath),
    loadMillis: ready.loadMillis,
    child,
    setClock(now, blockNumber) {
      child.send({
        type: "clock",
        now: now === undefined ? undefined : now.toString(),
        blockNumber: blockNumber === undefined ? undefined : blockNumber.toString(),
      });
    },
    rotate(root, blockNumber) {
      child.send({ type: "rotate", root, blockNumber: blockNumber.toString() });
    },
    close() {
      try {
        child.send({ type: "shutdown" });
      } catch {
        // already gone
      }
      setTimeout(() => {
        if (!child.killed) child.kill("SIGTERM");
      }, 500);
    },
  };
}
