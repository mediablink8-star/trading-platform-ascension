/**
 * Section 12 Phase 4 — getHealth integrity wiring (P4).
 * Runs ONLY against a fresh temp database built from all migrations in drizzle/.
 * Never touches production. Run with Bun from the repo copy root:
 *   bun tests/remediation-0012c.test.ts
 *
 * Proves the Phase 3 detection modules are actually WIRED into a running
 * action (getHealth), not library-only:
 * - ledgers recomputed independently of the triggers (verifyLedgerConsistency)
 * - trigger inventory checked (checkTriggerInventory)
 * - audit head anchored on first health read and verified on later reads
 *   (anchorAuditHead / verifyAuditAgainstAnchor, in-memory store — see the
 *   limits documented at auditAnchorStore in server/src/actions.ts)
 * Checks are named 12C-xx. Bun 1.4.4 (installed); the programme pins
 * 1.3.10 but no 1.3.10 binary exists in this VM.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { writeAuditEvent } from "../server/src/execution";
import { AuthorizationError } from "../server/src/auth";

const DB_PATH = "/tmp/remediation-0012c-test.db";
rmSync(DB_PATH, { force: true });
const client = createClient({ url: `file:${DB_PATH}` });
const db = drizzle(client, { schema });

function applyMigration(file: string) {
  const sqlText = readFileSync(file, "utf8");
  const stmts = sqlText
    .split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
    .filter(Boolean);
  return (async () => {
    for (const s of stmts) await client.execute(s);
  })();
}

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const PEER = { source: "peer", museId: "peer-1", role: "view", isOwner: false };

function ctxFor(viewer?: unknown) {
  const base: Record<string, unknown> = {
    db: () => db as never,
    invalidateQueries: () => {},
    agent: { spawnTask: async () => ({ ok: false }) },
  };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}

type Health = { integrity: { ledgersOk: boolean; triggersOk: boolean; missingTriggers: string[]; ledgerMismatches: number; auditAnchor: string; auditDetail: string | null } };
const getHealth = async (viewer?: unknown) =>
  (await (Actions.getHealth.handler as (c: never, a: never) => Promise<Health>)(ctxFor(viewer), {}));

async function main() {
  const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
  const files = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
  for (const f of files) await applyMigration(MIG_DIR + f);
  console.log(`applied ${files.length} migrations (0001-current)`);

  // Seed the account row getHealth expects via ensureAccount.
  await client.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");

  // 12C-01: unauthenticated health read is denied (no public surface).
  try {
    await getHealth(undefined);
    check("12C-01 unauthenticated getHealth denied", false, "succeeded without a viewer");
  } catch (e) {
    check("12C-01 unauthenticated getHealth denied", e instanceof AuthorizationError, (e as Error).message.slice(0, 100));
  }

  // 12C-02: first read anchors the head. The log is NOT empty: migration
  // 0016 seeds a genesis audit row (seq 1), so the anchor is "anchored"
  // at seq 1 — not "empty" (the "empty" state only occurs on a database
  // whose audit log has no rows at all).
  const h1 = await getHealth(OWNER_HUMAN);
  check("12C-02 first read: ledgers ok, triggers ok, audit head anchored at genesis seq 1",
    h1.integrity.ledgersOk === true && h1.integrity.triggersOk === true && h1.integrity.missingTriggers.length === 0 && h1.integrity.auditAnchor === "anchored" && (h1.integrity.auditDetail ?? "").includes("seq 1"),
    JSON.stringify(h1.integrity));

  // 12C-03: peer may read health (general read) — integrity is not sensitive data.
  const hPeer = await getHealth(PEER);
  check("12C-03 peer getHealth succeeds (general read)", hPeer.integrity.ledgersOk === true, JSON.stringify(hPeer.integrity.auditAnchor));

  // 12C-04: after one audit event, the next read verifies against the
  // anchor (seq 1) and advances it to the new head (seq 2).
  await writeAuditEvent(db as never, "tester", "12c_probe_1", "probe", 1, null, { a: 1 });
  const h2 = await getHealth(OWNER_HUMAN);
  check("12C-04 second read verifies ok and advances the anchor to seq 2",
    h2.integrity.auditAnchor === "ok" && (h2.integrity.auditDetail ?? "").includes("anchor seq 1") && (h2.integrity.auditDetail ?? "").includes("seq 2"),
    JSON.stringify(h2.integrity));

  // 12C-05: a later read verifies ok; legitimate appends advance the head without alarm.
  await writeAuditEvent(db as never, "tester", "12c_probe_2", "probe", 2, null, { a: 2 });
  const h3 = await getHealth(OWNER_HUMAN);
  check("12C-05 third read verifies ok after a legitimate append (anchor advanced to seq 3)",
    h3.integrity.auditAnchor === "ok" && (h3.integrity.auditDetail ?? "").includes("seq 3"),
    JSON.stringify(h3.integrity));

  // 12C-06: ledger drift is detected by the independent recompute.
  // Drop the update guard, forge an inconsistent forex row, read health.
  // (The forex row exists — migration 0016 seeds zero rows for both
  // servers — so an UPDATE forges it; no INSERT path is needed. The
  // forgery must pass the table CHECKs — open_count<=3, lots<=0.9,
  // notional>=0 with no upper bound — so it is open_count=1, 0.1 lots,
  // $10,000 notional against a true zero book: CHECK-clean, recompute-
  // wrong. That is exactly what the independent recompute exists to catch.)
  await client.execute("DROP TRIGGER led_g_upd");
  await client.execute("UPDATE exposure_ledger SET open_count=1, total_lots=0.1, total_notional_usd=10000 WHERE server='forex'");
  const h4 = await getHealth(OWNER_HUMAN);
  check("12C-06 forged ledger value detected: ledgersOk false, mismatches > 0",
    h4.integrity.ledgersOk === false && h4.integrity.ledgerMismatches > 0,
    JSON.stringify(h4.integrity));
  // Restore: write the true zero values back while the guard is still
  // down, then re-create led_g_upd verbatim from migration 0023.
  await client.execute("UPDATE exposure_ledger SET open_count=0, total_lots=0, total_notional_usd=0 WHERE server='forex'");
  const mig23 = readFileSync(new URL("../drizzle/0023_remediation_db_invariants.sql", import.meta.url).pathname, "utf8");
  const ledUpdStmt = mig23
    .split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
    .find((s) => s.startsWith("CREATE TRIGGER `led_g_upd`"));
  if (!ledUpdStmt) throw new Error("led_g_upd statement not found in 0023");
  await client.execute(ledUpdStmt);
  const h5 = await getHealth(OWNER_HUMAN);
  check("12C-07 after restoring the guard and the true values, ledgers verify ok again",
    h5.integrity.ledgersOk === true && h5.integrity.ledgerMismatches === 0,
    JSON.stringify(h5.integrity));

  // 12C-08: a dropped trigger is reported by the inventory check.
  await client.execute("DROP TRIGGER aud_g_del");
  const h6 = await getHealth(OWNER_HUMAN);
  check("12C-08 dropped aud_g_del reported: triggersOk false, missing lists it",
    h6.integrity.triggersOk === false && h6.integrity.missingTriggers.includes("aud_g_del"),
    JSON.stringify(h6.integrity));

  // 12C-09: tail truncation while the guard is down is caught by the anchor
  // (the attack verifyAuditChain cannot see). Guard is still dropped here.
  await client.execute("DELETE FROM audit_events WHERE seq=(SELECT MAX(seq) FROM audit_events)");
  const h7 = await getHealth(OWNER_HUMAN);
  check("12C-09 tail truncation detected by the anchor (auditAnchor failed, tail-truncation detail)",
    h7.integrity.auditAnchor === "failed" && (h7.integrity.auditDetail ?? "").includes("newest row"),
    JSON.stringify(h7.integrity));

  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass).length;
  console.log(`\n${passed} passed, ${failed} failed${failed ? " — " + results.filter((r) => !r.pass).map((r) => r.id).join(", ") : ""}`);
  writeFileSync(new URL("../../evidence/test-0012c-evidence.json", import.meta.url).pathname, JSON.stringify({ passed, failed, results, bun: Bun.version }, null, 2));
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
