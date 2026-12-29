/**
 * Run the conformance suite against this prototype, or against another
 * implementation:
 *
 *   CONFORMANCE_MODULE=./my-wallet.ts node --experimental-strip-types src/conformance/run.ts
 *
 * The module must export `loadConformanceTarget()` returning
 * `{ wallet, chainId, now }`.
 */
import { pathToFileURL } from "node:url";
import { runPluginConformance, runWalletConformance, sampleStealth } from "./suite.ts";
import { makeWallet, PROTOCOL_NOTE, PROTOCOL_STEALTH } from "../../test-ts/helpers.ts";
import { buildRequest } from "../plugins/approval.ts";
import type { ConformanceWallet } from "./suite.ts";

async function loadTarget(): Promise<{ wallet: ConformanceWallet; chainId: bigint; now: bigint }> {
  const custom = process.env.CONFORMANCE_MODULE;
  if (custom) {
    const mod = await import(pathToFileURL(custom).href);
    if (typeof mod.loadConformanceTarget !== "function") {
      throw new Error("CONFORMANCE_MODULE must export loadConformanceTarget()");
    }
    return mod.loadConformanceTarget();
  }
  const { wallet, clock } = makeWallet();
  return { wallet: wallet.facade(), chainId: 31337n, now: clock.now() };
}

const target = await loadTarget();
const result = await runWalletConformance(target.wallet, target.chainId, target.now);
runPluginConformance(PROTOCOL_STEALTH, () => buildRequest(PROTOCOL_STEALTH, target.chainId, sampleStealth(target.now + 10n)));
runPluginConformance(PROTOCOL_NOTE, () =>
  buildRequest(PROTOCOL_NOTE, target.chainId, {
    kind: "note-spend",
    protocolId: PROTOCOL_NOTE,
    pool: "0x3333333333333333333333333333333333333333",
    noteIndex: 7n,
    commitment: `0x${"66".repeat(32)}`,
    nullifier: `0x${"77".repeat(32)}`,
    recipient: "0x2222222222222222222222222222222222222222",
    amount: 1n,
    feeRecipient: "0x0000000000000000000000000000000000000000",
    feeAmount: 0n,
    expiry: target.now + 10n,
  }),
);
console.log(JSON.stringify({ ok: true, summary: result.summary, handle: result.approval.handle }));
