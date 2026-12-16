/**
 * Section 17 Task B — crash worker for the SIGKILL durability test.
 *
 * Spawned by tests/section17-taskB.test.ts (F03). It re-opens an
 * existing temp DB, arms production mode against the SAME (corrupt)
 * anchor file the parent broke, engages the kill switch through the
 * real owner action, prints ENGAGED, and then sleeps — the parent
 * SIGKILLs it mid-sleep, so nothing graceful ever runs. The parent
 * then verifies in a fresh process that the flip and the emergency
 * outbox row survived the hard kill.
 *
 * Usage: bun tests/section17-taskB-crash-worker.ts --db <path> --anchor <path>
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { setAuditAnchorGate, setIntegrityAnchorStore } from "../server/src/execution";
import { FileAuditAnchorStore } from "../server/src/auditAnchor";
import { setSecurityConfig } from "../server/src/securityMode";

const args = process.argv.slice(2);
const getArg = (name: string) => {
  const i = args.indexOf(name);
  if (i < 0 || !args[i + 1]) throw new Error(`missing ${name} <value>`);
  return args[i + 1]!;
};
const dbPath = getArg("--db");
const anchorPath = getArg("--anchor");

const client = createClient({ url: `file:${dbPath}` });
const db = drizzle(client, { schema });
const store = new FileAuditAnchorStore(anchorPath, { strict: true });
setAuditAnchorGate(store as never);
setIntegrityAnchorStore(store as never);
setSecurityConfig({ mode: "production", modeRaw: "production", invalidReason: null, anchor: { kind: "file", store: store as never, path: anchorPath } });

const ctx = {
  db: () => db as never,
  invalidateQueries: () => {},
  viewer: { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true },
} as never;

const res = await (Actions as never as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>).setKillSwitch.handler(ctx, { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-crashworker-1" } as never);
console.log(`ENGAGED ${JSON.stringify(res)}`);
// Sleep: the parent SIGKILLs us here. No cleanup, no graceful exit.
await Bun.sleep(60_000);
console.log("WORKER SURVIVED (unexpected — the parent should have killed it)");
client.close();
