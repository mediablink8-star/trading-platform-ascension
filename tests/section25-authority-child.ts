/**
 * Section 25 R24-2 restart probe (child process).
 *
 * A FRESH Bun process: it either calls initializeFreezeAuthority()
 * (simulating runtime startup registration from the persisted env
 * config, S25_CHILD_INIT=1) or it does not (S25_CHILD_INIT=0), then
 * attempts a Forex entry against the DB at S25_CHILD_DB (which the
 * parent left in the forged P3 state). Exit 0 = entry refused
 * (enforcement active); exit 1 = entry executed (unenforced).
 * Stdout carries a JSON line with the outcome.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import * as schema from "../server/src/schema";
import { executeEntry, setIntegrityAnchorStore } from "../server/src/execution";
import { requireOwnerOrSchedule } from "../server/src/auth";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { initializeFreezeAuthority } from "../server/src/authorityConfig";

const dbPath = process.env.S25_CHILD_DB!;
const doInit = process.env.S25_CHILD_INIT === "1";
const client = createClient({ url: `file:${dbPath}` });
const db = drizzle(client, { schema });
setIntegrityAnchorStore(new InMemoryAuditAnchorStore());
let initStatus: unknown = null;
if (doInit) {
  initStatus = await initializeFreezeAuthority();
}
// §26 R25-2: the child entry is a council entry, so it carries the
// schedule caller proof (executeEntry now refuses an absent caller).
const SCHEDULE_VIEWER = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true, delegate: "schedule" };
// §28 fixture migration: viewer admission is guard-pinned (P07C/fix2b).
// In production the council entry arrives via the tick handler, which
// runs requireOwnerOrSchedule before executeEntry; admit the viewer
// through that real guard here too. Without it the child refused on the
// caller leg (caller_unverified) before the authority leg under test —
// S25-R242-06 passed vacuously and S25-R242-07 lost its pinned
// in-transaction fail-closed reason. Admission is in-process only; it
// does not arm or configure freeze authority, so the armed/unconfigured
// distinction the parent asserts is preserved.
requireOwnerOrSchedule({ viewer: SCHEDULE_VIEWER as never });
const res = await executeEntry({ db: () => db, viewer: SCHEDULE_VIEWER } as never, {
  server: "forex", decisionId: null, idempotencyKey: `s25-child-${Date.now()}`,
  origin: "council", asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
  lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091,
  price: { instrument: "EUR/USD", instrumentClass: "forex", price: 1.085, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" },
  provenance: "ai",
});
const positions = Number(((await client.execute("SELECT COUNT(*) n FROM positions")).rows[0] as { n: number }).n);
console.log(JSON.stringify({ init: doInit, initStatus, entryOk: res.ok, reason: res.reason ?? null, positions }));
process.exit(res.ok ? 1 : 0);
