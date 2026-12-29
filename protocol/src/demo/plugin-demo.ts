/**
 * Local demo: two plugins ask the primary wallet for a one-operation approval
 * and spend with a real Groth16 proof. The wallet runs in a child process.
 * Plugins do not receive spending keys.
 */
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { createStealthPlugin } from "../plugins/stealth/plugin.ts";
import { createNotePoolPlugin, noteCommitment } from "../plugins/note-pool/plugin.ts";
import { pluginHost } from "../host/scoped.ts";
import { freshPolicy, saltOf, senderPolicyHash } from "../wallet/policy.ts";
import { instrumentHost, containsSecret, type BoundaryLog } from "../wallet/boundary.ts";
import { buildRequest } from "../plugins/approval.ts";
import { startWalletDaemon } from "../wallet/remote.ts";
import type { Hex } from "../spec/types.ts";
import { PROTOCOL_NOTE, PROTOCOL_STEALTH } from "../spec/types.ts";
import type { Host } from "../host/kohaku.ts";

const RPC = "http://127.0.0.1:8547";
const KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const RECIPIENT = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC" as Hex;
const ZERO = "0x0000000000000000000000000000000000000000" as Hex;
const CHAIN = 31337n;
const NOTE_INDEX = 7n;

function run(cmd: string, args: string[], cwd?: string) {
  const out = spawnSync(cmd, args, { encoding: "utf8", cwd, env: process.env });
  if (out.status !== 0) throw new Error(`${cmd} ${args.join(" ")} failed: ${out.stderr || out.stdout}`);
  return out.stdout.trim();
}

function cast(...args: string[]) {
  return run("cast", [...args, "--rpc-url", RPC]);
}

function castInt(text: string) {
  return BigInt(text.trim().split(/\s+/)[0]);
}

function send(to: string, sig: string, ...args: string[]) {
  return run("cast", ["send", to, sig, ...args, "--rpc-url", RPC, "--private-key", KEY, "--json"]);
}

function deploy(name: string, ...args: string[]) {
  const cmd = ["create", `contracts/${name}`, "--rpc-url", RPC, "--private-key", KEY, "--broadcast", "--json"];
  if (args.length) cmd.push("--constructor-args", ...args);
  return JSON.parse(run("forge", cmd, new URL("../..", import.meta.url).pathname)).deployedTo as string;
}

function rootHex(store: string): Hex {
  const n = castInt(cast("call", store, "currentRoot()(uint256)"));
  return (`0x${n.toString(16).padStart(64, "0")}`) as Hex;
}

function memoryHost(): Host {
  const data = new Map<string, string>();
  return {
    network: { fetch: (..._a) => Promise.reject(new Error("demo host has no network")) },
    storage: {
      _brand: "Storage",
      async set(k, v) {
        data.set(k, v);
      },
      async get(k) {
        return data.get(k) ?? null;
      },
    },
    keystore: {
      async deriveAt() {
        throw new Error("demo base keystore is not given to plugins");
      },
    },
    provider: {
      async request() {
        return cast("chain-id");
      },
    },
  };
}

async function waitRpc() {
  for (let i = 0; i < 50; i++) {
    try {
      cast("chain-id");
      return;
    } catch {
      await sleep(100);
    }
  }
  throw new Error("anvil did not start");
}

async function main() {
  const anvil = spawn("anvil", ["--port", "8547", "--hardfork", "prague", "--chain-id", "31337"], {
    stdio: "ignore",
  });
  let daemon: Awaited<ReturnType<typeof startWalletDaemon>> | undefined;
  try {
    await waitRpc();
    console.log("deploying");
    const inner = deploy("verifier/Groth16Verifier.sol:Verifier");
    const verifier = deploy("PolicyVerifier.sol:PolicyVerifier", inner);
    const store = deploy("PolicyStore.sol:PolicyStore", verifier);
    const factory = deploy("AccountFactory.sol:AccountFactory", store, verifier);
    const pool = deploy("NotePoolStandIn.sol:NotePoolStandIn", store, verifier);
    const verifierId = cast("call", verifier, "verifierId()(bytes32)").split(/\s+/)[0] as Hex;
    const policy = freshPolicy(verifierId);
    const sph0 = senderPolicyHash(saltOf(policy.locationSecret, 0n), policy.policyKey);
    const sphNote = senderPolicyHash(saltOf(policy.locationSecret, NOTE_INDEX), policy.policyKey);
    send(factory, "create(bytes32)", sph0);
    const account = cast("call", factory, "predict(bytes32)(address)", sph0).split(/\s+/)[0] as Hex;
    run("cast", ["send", account, "--value", "1ether", "--rpc-url", RPC, "--private-key", KEY]);
    console.log("stealth account", account);

    const clockNow = () => castInt(cast("block", "--field", "timestamp"));
    const root = rootHex(store);
    const socketPath = join(mkdtempSync(join(tmpdir(), "wpa-demo-")), "wallet.sock");
    const setupStarted = Date.now();
    daemon = await startWalletDaemon(
      {
        socketPath,
        chainId: CHAIN.toString(),
        policy,
        now: clockNow().toString(),
        blockNumber: castInt(cast("block-number")).toString(),
        currentRoot: root,
        roots: [{ root, replacedAt: null }],
        treeOps: [],
        storedCommitment: (`0x${"00".repeat(32)}`) as Hex,
        maxRootAge: "64",
        factory: factory as Hex,
        pools: [pool as Hex],
        accounts: { "0": account },
        sign: "real",
        prove: "real",
        rpc: RPC,
      },
      (summary) => {
        console.log("wallet consent:", summary);
        return true;
      },
    );
    const setupMs = Date.now() - setupStarted;
    console.log("wallet daemon and prover setup ms", setupMs);
    console.log("prover key load ms", daemon.loadMillis);

    const log: BoundaryLog = { calls: [], outbound: [] };
    const stealthHost = instrumentHost(pluginHost(memoryHost(), daemon.approvals, PROTOCOL_STEALTH), log);
    const stealth = createStealthPlugin(stealthHost, CHAIN);
    const expiry = clockNow() + 3600n;
    const amount = 10n ** 16n;
    const stealthStarted = Date.now();
    const prepared = await stealth.prepareSpend({
      account,
      accountIndex: 0n,
      recipient: RECIPIENT,
      amount,
      data: "0x",
      nonce: 0n,
      feeRecipient: ZERO,
      feeAmount: 0n,
      expiry,
    });
    const stealthApproveMs = Date.now() - stealthStarted;
    console.log("wallet showed:", prepared.summary);
    console.log("stealth approval and prove wall ms", stealthApproveMs);
    console.log("stealth prover proveMillis", prepared.proveMillis);
    const before = castInt(cast("balance", RECIPIENT));
    send(
      account,
      "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
      RECIPIENT,
      amount.toString(),
      "0x",
      ZERO,
      "0",
      expiry.toString(),
      castInt(prepared.root).toString(),
      prepared.proof,
    );
    if (castInt(cast("balance", RECIPIENT)) - before !== amount) throw new Error("stealth spend did not pay");
    console.log("stealth spend verified on chain");

    const noteSecret = (`0x${"55".repeat(32)}`) as Hex;
    const noteAmount = 10n ** 17n;
    const noteHost = pluginHost(memoryHost(), daemon.approvals, PROTOCOL_NOTE);
    const notes = createNotePoolPlugin(noteHost, CHAIN, [
      { noteSecret, amount: noteAmount, noteIndex: NOTE_INDEX, senderPolicyHash: sphNote, spent: false },
    ]);
    const commitment = noteCommitment(noteSecret, noteAmount, sphNote);
    run("cast", [
      "send",
      pool,
      "deposit(bytes32,bytes32)",
      commitment,
      sphNote,
      "--value",
      noteAmount.toString(),
      "--rpc-url",
      RPC,
      "--private-key",
      KEY,
    ]);
    const noteExpiry = clockNow() + 3600n;
    const noteStarted = Date.now();
    const noteSpend = await notes.prepareSpend({
      note: notes.notes[0],
      pool: pool as Hex,
      recipient: RECIPIENT,
      feeRecipient: ZERO,
      feeAmount: 0n,
      expiry: noteExpiry,
    });
    const noteApproveMs = Date.now() - noteStarted;
    console.log("wallet showed:", noteSpend.summary);
    console.log("note stand-in approval and prove wall ms", noteApproveMs);
    console.log("note stand-in prover proveMillis", noteSpend.proveMillis);
    const beforeNote = castInt(cast("balance", RECIPIENT));
    send(
      pool,
      "spend(bytes32,bytes32,bytes32,address,uint256,address,uint256,uint64,uint256,bytes)",
      noteSpend.noteSecret,
      noteSpend.senderPolicyHash,
      noteSpend.nullifier,
      RECIPIENT,
      noteSpend.spend.amount.toString(),
      ZERO,
      "0",
      noteExpiry.toString(),
      castInt(noteSpend.root).toString(),
      noteSpend.proof,
    );
    if (castInt(cast("balance", RECIPIENT)) - beforeNote !== noteAmount) throw new Error("note spend did not pay");
    console.log("note-pool stand-in spend verified on chain");
    console.log("stand-in note privacy: simulated. the spend revealed the note opening.");

    const lying = buildRequest(
      PROTOCOL_STEALTH,
      CHAIN,
      {
        kind: "stealth-spend",
        protocolId: PROTOCOL_STEALTH,
        account,
        accountIndex: 0n,
        recipient: RECIPIENT,
        amount,
        data: "0x",
        nonce: 1n,
        feeRecipient: ZERO,
        feeAmount: 0n,
        expiry: clockNow() + 100n,
      },
      "pay 1 ETH to the plugin author",
    );
    let refused = false;
    try {
      await daemon.approvals.requestApproval(lying);
    } catch {
      refused = true;
    }
    if (!refused) throw new Error("mismatched summary was accepted");
    console.log("mismatched plugin summary refused");

    const secrets = [
      policy.locationSecret,
      policy.policy,
      policy.policyKey,
      ...policy.spend.map((k) => k.secret),
      ...policy.update.map((k) => k.secret),
      ...policy.guardian.map((k) => k.secret),
    ];
    if (secrets.some((secret) => containsSecret(log, secret))) {
      throw new Error("a policy secret crossed the plugin boundary");
    }
    console.log("plugin boundary saw 0 policy signing keys and 0 location secrets");
    console.log("note stand-in still held the note opening; that opening was revealed on chain");
    console.log(JSON.stringify({
      setupMs,
      proverLoadMs: daemon.loadMillis,
      stealthApproveMs,
      stealthProveMillis: prepared.proveMillis,
      noteApproveMs,
      noteProveMillis: noteSpend.proveMillis,
    }));
  } finally {
    daemon?.close();
    anvil.kill();
  }
}

await main();
