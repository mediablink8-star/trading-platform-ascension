/* Multi-process hammer worker for tests/remediation-0012b.test.ts (CC-05).
 * Usage: bun tests/hammer-worker-0012b.ts <dbPath> <workerIndex>
 * Inserts 0.1-lot open positions on rotating pairs (5 rounds), retrying
 * only on SQLITE_BUSY/locked. Exits 0 with a JSON summary on stdout.
 * Never touches production: the DB path is supplied by the parent test
 * and is always a fresh temp file. */
import { createClient } from "@libsql/client";

const [dbPath, workerIndex] = Bun.argv.slice(2);
const worker = Number(workerIndex);
const PAIRS: Array<[string, number]> = [
  ["EUR/USD", 1.08], ["GBP/USD", 1.27], ["USD/JPY", 160.6], ["AUD/USD", 0.65],
  ["USD/CHF", 0.88], ["USD/CAD", 1.36], ["NZD/USD", 0.61], ["EUR/GBP", 0.85],
  ["XAU/USD", 2400],
];
const client = createClient({ url: `file:${dbPath}` });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
let ok = 0;
let busyRetries = 0;
let rejected = 0;
for (let round = 0; round < 5; round++) {
  const [pair, price] = PAIRS[(worker * 5 + round) % PAIRS.length]!;
  const key = `hammer-w${worker}-r${round}`;
  let done = false;
  for (let attempt = 0; attempt < 25 && !done; attempt++) {
    try {
      await client.execute(
        `INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES ('Hammer','${pair}','buy',0.1,${price},'open','${key}','council', unixepoch('now')*1000)`,
      );
      ok++;
      done = true;
    } catch (e) {
      const msg = String(e);
      if (/BUSY|locked/i.test(msg)) {
        busyRetries++;
        await sleep(5 + Math.floor(Math.random() * 20));
        continue;
      }
      rejected++;
      done = true; // E1 / CHECK rejection: expected under contention, not a retry
    }
  }
}
console.log(JSON.stringify({ worker, ok, busyRetries, rejected }));
