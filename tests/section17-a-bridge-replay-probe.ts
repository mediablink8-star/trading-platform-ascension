/**
 * Section 17 Task A — restart replay probe (child process for test A14).
 * Replays a recorded bridge envelope against the same DB file from a
 * FRESH process, proving the claim + nonce state survives a restart.
 * Usage:
 *   bun tests/section17-a-bridge-replay-probe.ts <dbPath> <probeJsonPath>
 * Probe JSON: { action, auth, payload }. It contains NO key material —
 * the envelope is self-contained (the signature travels with it).
 * Prints one JSON line: { ok, result } or { ok: false, error }.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { readFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";

const [dbPath, probePath] = process.argv.slice(2);
if (!dbPath || !probePath) {
  console.log(JSON.stringify({ ok: false, error: "usage: replay-probe.ts <dbPath> <probeJsonPath>" }));
  process.exit(2);
}
const probe = JSON.parse(readFileSync(probePath, "utf8")) as { action: string; auth: unknown; payload: Record<string, unknown> };
const probeClient = createClient({ url: `file:${dbPath}` });
const probeDb = drizzle(probeClient, { schema });
const ctx = { db: () => probeDb as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } } as never;
try {
  const handler = (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[probe.action];
  if (!handler) throw new Error(`unknown action ${probe.action}`);
  const res = await handler.handler(ctx, { auth: probe.auth, ...probe.payload } as never);
  console.log(JSON.stringify({ ok: true, result: res }));
} catch (e) {
  console.log(JSON.stringify({ ok: false, error: (e as Error).message }));
}
