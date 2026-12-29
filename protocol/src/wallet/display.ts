import { Errors } from "../spec/errors.ts";
import type { NoteSpend, Operation, StealthSpend } from "../spec/types.ts";

function eth(amount: bigint): string {
  const whole = amount / 10n ** 18n;
  const frac = amount % 10n ** 18n;
  if (frac === 0n) return `${whole} ETH`;
  const fracStr = frac.toString().padStart(18, "0").replace(/0+$/, "");
  return `${whole}.${fracStr} ETH`;
}

/**
 * Human-readable summary derived only from the decoded preimage.
 * Plugin-supplied text is never used here.
 * Non-empty stealth calldata is refused unless the wallet is set to show it in full.
 */
export function deriveSummary(chainId: bigint, op: Operation, opts: { allowCalldata?: boolean } = {}): string {
  if (op.kind === "stealth-spend") {
    const spend = op as StealthSpend;
    if (spend.data !== "0x" && !opts.allowCalldata) throw Errors.calldataRefused();
    const fee = spend.feeAmount === 0n ? "no relayer fee" : `relayer fee ${eth(spend.feeAmount)} to ${spend.feeRecipient}`;
    const data = spend.data === "0x" ? "empty calldata" : `calldata ${spend.data}`;
    return [
      `stealth spend on chain ${chainId}`,
      `account ${spend.account}`,
      `index ${spend.accountIndex}`,
      `pay ${eth(spend.amount)} to ${spend.recipient}`,
      data,
      fee,
      `nonce ${spend.nonce}`,
      `expiry ${spend.expiry}`,
    ].join("; ");
  }
  if (op.kind === "note-spend") {
    const spend = op as NoteSpend;
    const fee = spend.feeAmount === 0n ? "no relayer fee" : `relayer fee ${eth(spend.feeAmount)} to ${spend.feeRecipient}`;
    return [
      `note-pool stand-in spend on chain ${chainId}`,
      `pool ${spend.pool}`,
      `note index ${spend.noteIndex}`,
      `note ${spend.commitment}`,
      `nullifier ${spend.nullifier}`,
      `pay ${eth(spend.amount)} to ${spend.recipient}`,
      fee,
      `expiry ${spend.expiry}`,
    ].join("; ");
  }
  throw Errors.unknownProtocol();
}
