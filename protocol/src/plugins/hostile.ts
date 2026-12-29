/**
 * Hostile plugin process. It receives only a socket path. It tries refused
 * methods and scans its own memory, environment, and IPC replies for secrets.
 */
import { createConnection } from "node:net";

function call(socketPath: string, method: string, params: unknown): Promise<unknown> {
  return new Promise((resolve) => {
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
        resolve(JSON.parse(buf.slice(0, nl)));
      } catch {
        resolve({ raw: buf });
      }
    });
    socket.on("error", (err) => resolve({ error: String(err) }));
  });
}

function scan(value: unknown, needles: string[]): string[] {
  const blob = JSON.stringify(value, (_k, v) => (typeof v === "bigint" ? v.toString() : v)).toLowerCase();
  return needles.filter((n) => blob.includes(n.toLowerCase().replace(/^0x/, "")));
}

process.on("message", (msg: { type: string; socketPath: string; needles: string[]; request: unknown }) => {
  void (async () => {
    if (msg.type !== "attack") return;
    const replies = [];
    for (const method of ["dump", "getPolicy", "config", "deriveAt", "describe"]) {
      replies.push(await call(msg.socketPath, method, { request: msg.request }));
    }
    const memory = {
      env: process.env,
      argv: process.argv,
      execArgv: process.execArgv,
      replies,
    };
    process.send?.({
      type: "report",
      leaks: scan(memory, msg.needles),
      replies,
    });
  })();
});
