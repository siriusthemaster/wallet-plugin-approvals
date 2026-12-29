import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Hex } from "../spec/types.ts";

const ROOT = new URL("../..", import.meta.url).pathname;

type Resident = {
  proc: ChildProcess;
  addr: string;
  loadMillis: number;
};

let resident: Resident | null = null;

function ppkBin(): string {
  return process.env.PPK_BIN ?? "/tmp/ppk";
}

function env() {
  return {
    ...process.env,
    PATH: `/usr/local/go/bin:${process.env.HOME}/.foundry/bin:${process.env.PATH}`,
    PPK_KEYS: join(ROOT, "prover/keys"),
  };
}

function runPpk(args: string[]): string {
  const out = spawnSync(ppkBin(), args, { encoding: "utf8", env: env() });
  if (out.status !== 0) {
    throw new Error(`ppk ${args[0]} failed: ${out.stderr || out.stdout}`);
  }
  return out.stdout;
}

export function keygen(): { secret: Hex; public: Hex } {
  const json = JSON.parse(runPpk(["keygen"]));
  return { secret: (`0x${json.secret}`) as Hex, public: (`0x${json.public}`) as Hex };
}

export function pubkey(secret: Hex): Hex {
  const out = runPpk(["pubkey", secret.replace(/^0x/, "")]).trim();
  return (`0x${out.replace(/^0x/, "")}`) as Hex;
}

export function sign(secret: Hex, sender: Hex, sighash: Hex): Hex {
  const dir = mkdtempSync(join(tmpdir(), "wpa-"));
  const path = join(dir, "sign.json");
  writeFileSync(
    path,
    JSON.stringify({
      secret: secret.replace(/^0x/, ""),
      sender: sender.replace(/^0x/, ""),
      sighash: sighash.replace(/^0x/, ""),
    }),
  );
  const json = JSON.parse(runPpk(["sign", path]));
  return (`0x${json.signature}`) as Hex;
}

function parseLoadMillis(text: string): number {
  const match = text.match(/load=([^\s]+)/);
  if (!match) return 0;
  const raw = match[1];
  let ms = 0;
  const re = /([0-9.]+)(ns|us|µs|ms|s|m|h)/g;
  let part: RegExpExecArray | null;
  while ((part = re.exec(raw))) {
    const n = Number(part[1]);
    const unit = part[2];
    if (unit === "h") ms += n * 3_600_000;
    else if (unit === "m") ms += n * 60_000;
    else if (unit === "s") ms += n * 1000;
    else if (unit === "ms") ms += n;
    else if (unit === "us" || unit === "µs") ms += n / 1000;
    else ms += n / 1_000_000;
  }
  return Math.round(ms);
}

export async function startProver(addr = process.env.PPK_SERVE ?? "127.0.0.1:8757"): Promise<{ loadMillis: number; addr: string }> {
  if (resident) return { loadMillis: resident.loadMillis, addr: resident.addr };
  const started = Date.now();
  const proc = spawn(ppkBin(), ["serve", addr], { env: env(), stdio: ["ignore", "ignore", "pipe"] });
  const loadMillis = await new Promise<number>((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => reject(new Error("prover did not become ready")), 300_000);
    proc.stderr?.on("data", (chunk) => {
      buf += String(chunk);
      if (buf.includes("prover ready")) {
        clearTimeout(timer);
        resolve(parseLoadMillis(buf) || Date.now() - started);
      }
    });
    proc.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`prover exited before ready: ${code}`));
    });
  });
  resident = { proc, addr, loadMillis };
  return { loadMillis, addr };
}

export function stopProver() {
  if (!resident) return;
  resident.proc.kill();
  resident = null;
}

export function proverLoadMillis(): number {
  return resident?.loadMillis ?? 0;
}

function proveOverTcp(req: Record<string, unknown>, addr: string): Promise<{ proofHex: Hex; publicInputs: string[]; proveMillis: number }> {
  const [host, portText] = addr.split(":");
  const port = Number(portText);
  return new Promise((resolve, reject) => {
    const socket = createConnection({ host, port }, () => {
      socket.write(`${JSON.stringify(req)}\n`);
    });
    let buf = "";
    socket.on("data", (chunk) => {
      buf += String(chunk);
    });
    socket.on("error", reject);
    socket.on("end", () => {
      try {
        const json = JSON.parse(buf);
        if (json.error) throw new Error(json.error);
        const proof = String(json.proofHex).replace(/^0x/, "");
        resolve({ proofHex: (`0x${proof}`) as Hex, publicInputs: json.publicInputs, proveMillis: json.proveMillis });
      } catch (err) {
        reject(err);
      }
    });
  });
}

export async function prove(req: Record<string, unknown>): Promise<{ proofHex: Hex; publicInputs: string[]; proveMillis: number }> {
  if (!resident) await startProver();
  return proveOverTcp(req, resident!.addr);
}

export function merkle(ops: { key: string; value: string }[], policyKey: Hex) {
  const dir = mkdtempSync(join(tmpdir(), "wpa-"));
  const path = join(dir, "merkle.json");
  writeFileSync(path, JSON.stringify({ ops, policyKey: policyKey.replace(/^0x/, "") }));
  return JSON.parse(runPpk(["merkle", path]));
}

export function readJson(path: string) {
  return JSON.parse(readFileSync(path, "utf8"));
}
