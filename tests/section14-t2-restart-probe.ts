/**
 * Section 14 Task 2 — restart probe (F-03).
 *
 * Run by tests/section14-t2-production-fallback.test.ts as a SEPARATE
 * OS process, so the module-load pinning of the security config is
 * exercised for real: a restart re-resolves TRADING_SECURITY_MODE +
 * AUDIT_ANCHOR_PATH from the environment.
 *
 * Usage:
 *   TRADING_SECURITY_MODE=production AUDIT_ANCHOR_PATH=/tmp/x.jsonl \
 *     bun tests/section14-t2-restart-probe.ts --db /tmp/s14-t2-probe.db
 *
 * Prints one JSON line:
 *   { mode, anchorKind, anchorPathConfigured, allowed, error,
 *     auditBefore, auditAfter }
 * `allowed` is whether writeAuditEvent succeeded. The probe writes
 * exactly one audit row when allowed, none when blocked.
 *
 * The DB must already exist with all migrations applied (the caller
 * prepares it). The probe never touches production.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions"; // pins the security config at module load
import { getSecurityConfig } from "../server/src/securityMode";
import { writeAuditEvent } from "../server/src/execution";

void Actions; // import for its module-load side effect (config pinning)

const dbArg = process.argv.indexOf("--db");
const dbPath = dbArg >= 0 ? process.argv[dbArg + 1] : "";
if (!dbPath) {
  console.log(JSON.stringify({ error: "missing --db <path>" }));
  process.exit(2);
}

const client = createClient({ url: `file:${dbPath}` });
const db = drizzle(client, { schema });

async function countAudit(): Promise<number> {
  const rows = await client.execute("SELECT COUNT(*) n FROM audit_events");
  return (rows.rows[0] as unknown as { n: number }).n;
}

const cfg = getSecurityConfig();
const before = await countAudit();
let allowed = false;
let error = "";
try {
  await writeAuditEvent(db as never, "probe", "restart_probe", "probe", null, null, { probe: true });
  allowed = true;
} catch (e) {
  error = e instanceof Error ? e.message : String(e);
}
const after = await countAudit();
console.log(
  JSON.stringify({
    mode: cfg.mode,
    anchorKind: cfg.anchor.kind,
    anchorPathConfigured: cfg.anchor.path !== null,
    allowed,
    error: error.slice(0, 300),
    auditBefore: before,
    auditAfter: after,
  }),
);
client.close();
