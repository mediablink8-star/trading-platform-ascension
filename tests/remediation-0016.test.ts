/**
 * Isolated verification for migration 0016 + server/src/execution.ts.
 * Runs ONLY against a fresh temp database built from all migrations in drizzle/.
 * Never touches production. Run with Bun 1.3.10 from the repo copy root:
 *   bun tests/remediation-0016.test.ts
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { eq } from "drizzle-orm";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import { createHash } from "node:crypto";
import * as schema from "../server/src/schema";
import { executeEntry, settlePosition, writeAuditEvent, verifyAuditChain, recoverPendingExecutions } from "../server/src/execution";
import { requireOwnerOrSchedule } from "../server/src/auth";

// Merge M4 (§27 fail-closed default, W4): this suite runs unconfigured on
// disposable DBs — a local-only harness. Without this the fail-closed
// default refuses the suite's mutations at the authority leg (see
// s27-merge-log.md / the full-regression triage). The opt-in restores
// exactly the pre-W4 conditions so the legs under test decide; no check
// in this file pins the unconfigured-refusal reason, and the authority
// leg itself is covered by section27-artifact and section26-r253-startup.
// Never set this in a suite that asserts production behaviour.
process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const DB_PATH = "/tmp/remediation-0016-test.db";
rmSync(DB_PATH, { force: true });
const client = createClient({ url: `file:${DB_PATH}` });
const db = drizzle(client, { schema });

function applyMigration(file: string) {
  const sql = readFileSync(file, "utf8");
  const stmts = sql
    .split("--> statement-breakpoint")
    .map((s) =>
      s
        .split("\n")
        .filter((line) => !line.trim().startsWith("--"))
        .join("\n")
        .trim(),
    )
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
async function expectReject(id: string, fn: () => Promise<unknown>, detail = "") {
  try {
    await fn();
    check(id, false, `expected rejection but succeeded ${detail}`);
  } catch (e) {
    check(id, true, `rejected: ${(e as Error).message.slice(0, 120)}`);
  }
}

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const files = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
for (const f of files) await applyMigration(MIG_DIR + f);
console.log(`applied ${files.length} migrations`);

// Seed minimal rows the engine expects.
await client.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
await client.execute("INSERT INTO meme_account (id, balance, starting_balance, updated_at) VALUES (1, 1000, 1000, unixepoch('now')*1000)");
await client.execute("INSERT INTO risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
await client.execute("INSERT INTO meme_risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");

// Mock ctx for the shared execution paths (defined here — the A2 closes
// below settle through the real path, see the Task 3 note there).
// §26 R25-2: council entries run as the scheduled tick in production
// (requireOwnerOrSchedule), so the harness carries the schedule caller
// proof — executeEntry now refuses an absent caller.
const SCHEDULE = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true, delegate: "schedule" };
// §28 fixture migration: viewer admission is guard-pinned (P07C/fix2b) —
// a fabricated viewer that never passed a require* guard mints no proof
// and executeEntry/settlePosition refuse it (caller_unverified) before
// any write. Admit SCHEDULE through requireOwnerOrSchedule, the real
// tick guard the production council path runs. Same migration as
// remediation-0013c; assertions unchanged.
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
const ctx = { db: () => db as never, viewer: SCHEDULE };

// --- A2 ledger guards ---
await expectReject("A2-01 direct ledger INSERT rejected", () =>
  client.execute("INSERT INTO exposure_ledger VALUES ('forex', 9, 9, 9)"));
await expectReject("A2-02 direct ledger UPDATE rejected", () =>
  client.execute("UPDATE exposure_ledger SET open_count=9 WHERE server='forex'"));
await expectReject("A2-03 direct ledger DELETE rejected", () =>
  client.execute("DELETE FROM exposure_ledger WHERE server='forex'"));
await expectReject("A2-04 direct currency ledger INSERT rejected", () =>
  client.execute("INSERT INTO currency_exposure_ledger VALUES ('forex','EUR',1,1)"));
await client.execute("UPDATE ledger_permit SET flag=1");
const permitRow = await client.execute("SELECT flag FROM ledger_permit");
const permitWritable = (permitRow.rows[0] as { flag: number }).flag === 1;
await client.execute("UPDATE ledger_permit SET flag=0");
check("A2-05 permit direct-write limitation documented (F-01 residual: permit is writable by arbitrary SQL; containment is the trigger-only lifecycle rule, not a DB privilege)", permitWritable === true, "permit flag set to 1 by direct SQL, then reset to 0");

// --- Position trigger maintenance (Forex) ---
await client.execute(
  "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES (1,'Jarvis','EUR/USD','buy',0.1,1.08,'open','t-forex-1','council', unixepoch('now')*1000)",
);
let led = await client.execute("SELECT open_count, total_lots FROM exposure_ledger WHERE server='forex'");
check("A2-06 forex insert maintains ledger", (led.rows[0] as { open_count: number }).open_count === 1 && Math.abs((led.rows[0] as { total_lots: number }).total_lots - 0.1) < 1e-9, JSON.stringify(led.rows[0]));
let cur = await client.execute("SELECT net_usd, gross_usd FROM currency_exposure_ledger WHERE server='forex' AND currency='EUR'");
check("A2-07 forex insert maintains currency ledger", Math.abs((cur.rows[0] as { net_usd: number }).net_usd - 10800) < 0.01, JSON.stringify(cur.rows[0]));

// Fill to the 3-open cap, then exceed it (open_count CHECK).
const extraPairs = ["GBP/USD", "USD/CAD"];
for (let i = 0; i < extraPairs.length; i++) {
  const [pair, price] = extraPairs[i] === "GBP/USD" ? ["GBP/USD", 1.3] : ["USD/CAD", 1.42];
  await client.execute(
    `INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES (1,'Jarvis','${pair}','buy',0.1,${price},'open','t-forex-${i + 2}','council', unixepoch('now')*1000)`,
  );
}
await expectReject("E1-01 second open same asset+direction rejected by partial unique index", () =>
  client.execute("INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES (1,'Jarvis','GBP/USD','buy',0.1,1.30,'open','t-forex-e1','council', unixepoch('now')*1000)"));
await expectReject("A2-08a 4th open position over open_count CHECK rejected", () =>
  client.execute("INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES (1,'Jarvis','AUD/USD','buy',0.1,0.65,'open','t-forex-10','council', unixepoch('now')*1000)"));
led = await client.execute("SELECT open_count, total_lots FROM exposure_ledger WHERE server='forex'");
check("A2-09 ledger unchanged after rejected insert", (led.rows[0] as { open_count: number }).open_count === 3, JSON.stringify(led.rows[0]));

// Close one, then test the caps: 0.2 lots open. A 0.9-lot insert is now
// rejected by the migration-0023 per-position CHECK (lot_size <= 0.3,
// owner-approved cap), not by the ledger total — the rejection is the
// same, the enforcing layer moved to the position row itself (D-4).
// Task 3 (0013c): these closes go through the REAL settlePosition path,
// not direct SQL. A direct-SQL close that credits no balance and
// records no settlement_id leaves exactly the state the
// Critical-integrity gate must refuse to build on (balance-mismatch +
// settlement-id-missing), which would block every later executeEntry
// in this file. Settling for real keeps the balance + settlement
// invariants true; the A2 assertions below only read ledger caps.
const a2s1 = await settlePosition(ctx as never, "forex", 1, 1.09, "test", "a2-settle-1");
check("A2-08a-close settles via settlePosition", a2s1.ok === true, JSON.stringify(a2s1));
await expectReject("A2-08b 0.9-lot single position over per-position CHECK cap rejected", () =>
  client.execute("INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES (1,'Jarvis','AUD/USD','buy',0.9,0.65,'open','t-forex-11','council', unixepoch('now')*1000)"));
await expectReject("A2-08c 0.31-lot single position just over per-position CHECK cap rejected", () =>
  client.execute("INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES (1,'Jarvis','AUD/USD','buy',0.31,0.65,'open','t-forex-11b','council', unixepoch('now')*1000)"));
// Reach exactly the 0.9 total-lots cap with three legal 0.3-lot positions.
await client.execute("INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES (1,'Jarvis','AUD/USD','buy',0.3,0.65,'open','t-forex-12','council', unixepoch('now')*1000)");
const a2s2 = await settlePosition(ctx as never, "forex", 2, 1.31, "test", "a2-settle-2");
check("A2-10-close-2 settles via settlePosition", a2s2.ok === true, JSON.stringify(a2s2));
await client.execute("INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES (1,'Jarvis','NZD/USD','buy',0.3,0.61,'open','t-forex-13','council', unixepoch('now')*1000)");
const a2s3 = await settlePosition(ctx as never, "forex", 3, 1.43, "test", "a2-settle-3");
check("A2-10-close-3 settles via settlePosition", a2s3.ok === true, JSON.stringify(a2s3));
await client.execute("INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES (1,'Jarvis','USD/CHF','buy',0.3,0.88,'open','t-forex-14','council', unixepoch('now')*1000)");
led = await client.execute("SELECT open_count, total_lots FROM exposure_ledger WHERE server='forex'");
check("A2-10 lots at exactly the 0.9 cap allowed (3 x 0.3)", Math.abs((led.rows[0] as { total_lots: number }).total_lots - 0.9) < 1e-9 && (led.rows[0] as { open_count: number }).open_count === 3, JSON.stringify(led.rows[0]));

// --- executeEntry (shared path) via mock ctx ---
// (ctx is defined above the A2 section — the A2 closes settle through it.)
// T-05: executeEntry now requires a fresh provenanced quote. Test quotes
// are DexScreener-sourced with the fetch time as the source timestamp.
const freshQuote = (instrument: string, price: number) => ({
  instrument, instrumentClass: "meme" as const, price,
  priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "dexscreener" as const,
});
// Meme entry through the shared path.
const r1 = await executeEntry(ctx as never, {
  server: "meme", decisionId: 101, idempotencyKey: "exec-meme-1", origin: "council",
  asset: "PEPE", direction: "buy", agentId: 1, agentName: "Moonshot",
  entryPrice: 0.0000037, notionalUsd: 74.79, quantity: 20216216, stopLossPrice: 0.0000034, takeProfitPrice: 0.0000044,
  price: freshQuote("PEPE", 0.0000037), provenance: "ai",
});
check("T03-01 executeEntry meme ok", r1.ok === true, JSON.stringify(r1));
const r2 = await executeEntry(ctx as never, {
  server: "meme", decisionId: 101, idempotencyKey: "exec-meme-1", origin: "council",
  asset: "PEPE", direction: "buy", agentId: 1, agentName: "Moonshot",
  entryPrice: 0.0000037, notionalUsd: 74.79, quantity: 20216216,
  price: freshQuote("PEPE", 0.0000037), provenance: "ai",
});
check("T03-02 idempotency replay returns original", r2.ok === true && r2.replayed === true && r2.positionId === (r1 as { positionId: number }).positionId, JSON.stringify(r2));
const r3 = await executeEntry(ctx as never, {
  server: "meme", decisionId: 102, idempotencyKey: "exec-meme-2", origin: "council",
  asset: "PEPE", direction: "buy", agentId: 1, agentName: "Moonshot",
  entryPrice: 0.0000037, notionalUsd: 74.79, quantity: 20216216,
  price: freshQuote("PEPE", 0.0000037), provenance: "ai",
});
check("T03-03 same asset+direction rejected (exposure policy E1)", r3.ok === false, JSON.stringify(r3));
const r4 = await executeEntry(ctx as never, {
  server: "meme", decisionId: 103, idempotencyKey: "exec-meme-3", origin: "council",
  asset: "DOGE", direction: "buy", agentId: 1, agentName: "Moonshot",
  entryPrice: 0.05, notionalUsd: 74.79, quantity: 1495,
  price: freshQuote("DOGE", 0.05), provenance: "ai",
});
check("T03-04 different asset executes", r4.ok === true, JSON.stringify(r4));
const mled = await client.execute("SELECT open_count, total_notional_usd FROM exposure_ledger WHERE server='meme'");
check("T03-05 meme ledger counts 2 open", (mled.rows[0] as { open_count: number }).open_count === 2, JSON.stringify(mled.rows[0]));

// --- settlePosition (C-8.2) ---
const memePosId = (r1 as { positionId: number }).positionId;
const balBefore = (await client.execute("SELECT balance FROM meme_account WHERE id=1")).rows[0] as { balance: number };
const s1 = await settlePosition(ctx as never, "meme", memePosId, 0.00000363, "test exit", "settle-test-001");
check("T04-01 settle ok", s1.ok === true && s1.replayed === false, JSON.stringify(s1));
const balAfter = (await client.execute("SELECT balance FROM meme_account WHERE id=1")).rows[0] as { balance: number };
check("T04-02 balance credited exactly once", Math.abs(balAfter.balance - balBefore.balance - (s1 as { pnl: number }).pnl) < 0.01, `before=${balBefore.balance} after=${balAfter.balance} pnl=${(s1 as { pnl: number }).pnl}`);
const s2 = await settlePosition(ctx as never, "meme", memePosId, 0.00000363, "test exit", "settle-test-001");
check("T04-03 same settlement_id replay returns original, no double credit", s2.ok === true && s2.replayed === true, JSON.stringify(s2));
const balAfterReplay = (await client.execute("SELECT balance FROM meme_account WHERE id=1")).rows[0] as { balance: number };
check("T04-04 balance unchanged after replay", Math.abs(balAfterReplay.balance - balAfter.balance) < 0.01, `after=${balAfter.balance} replay=${balAfterReplay.balance}`);
const s3 = await settlePosition(ctx as never, "meme", memePosId, 0.00000363, "test exit", "settle-test-002");
check("T04-05 different settlement_id on closed position rejected", s3.ok === false, JSON.stringify(s3));
const outbox = await client.execute("SELECT COUNT(*) AS n FROM settlement_outbox WHERE settlement_id='settle-test-001'");
check("T04-06 exactly one outbox event", (outbox.rows[0] as { n: number }).n === 1, JSON.stringify(outbox.rows[0]));
const s4 = await settlePosition(ctx as never, "meme", 999999, 0.05, "test", "settle-test-404");
check("T04-07 nonexistent position rejected", s4.ok === false, JSON.stringify(s4));

// --- Audit chain ---
await writeAuditEvent(db as never, "tester", "test_event", "positions", memePosId, null, { note: "chain check" });
const broken = await verifyAuditChain(db as never);
check("T02-01 audit chain verifies", broken === null, `broken seq=${broken}`);
// Tamper: direct SQL edit of an audit row is now REJECTED by the D-3 (0023)
// append-only guard (updated 2026-12-09, Section 12 Phase 3). The
// tamper-DETECTION property is preserved via the dropped-guard attack path:
// drop the guard, tamper, verify the chain breaks, then restore the guard.
await expectReject("T02-02a direct audit tamper rejected by the append-only guard", () =>
  client.execute("UPDATE audit_events SET after_json='{\"tampered\":true}' WHERE seq=2"));
await client.execute("DROP TRIGGER aud_g_upd");
// Task 3 (0013c): capture the original row first — after proving the
// tamper is detected, the fixture restores it, because a chain left
// broken here is exactly what the Critical-integrity gate must refuse
// to build on, and every later executeEntry in this file would be
// refused. Restoring after_json restores the chain: the stored hash
// was computed over the original value.
const seq2Before = (await client.execute("SELECT after_json FROM audit_events WHERE seq=2")).rows[0] as { after_json: string };
await client.execute("UPDATE audit_events SET after_json='{\"tampered\":true}' WHERE seq=2");
const broken2 = await verifyAuditChain(db as never);
check("T02-02 tampered audit row detected", broken2 !== null, `broken seq=${broken2}`);
await db.update(schema.auditEvents).set({ afterJson: seq2Before.after_json }).where(eq(schema.auditEvents.seq, 2));
const broken2b = await verifyAuditChain(db as never);
check("T02-02b chain whole again after the fixture restores the tampered row", broken2b === null, `broken seq=${broken2b}`);
await client.execute("CREATE TRIGGER `aud_g_upd` BEFORE UPDATE ON `audit_events` BEGIN SELECT RAISE(ABORT, 'audit_events are append-only: UPDATE prohibited'); END");

// --- Concurrent duplicate attempts (historical defect, AT-01/AT-02) ---
// Two separate clients = two connections, like two overlapping ticks.
const client2 = createClient({ url: `file:${DB_PATH}` });
const db2 = drizzle(client2, { schema });
// §28 fixture migration: ctx2 is the same scheduled tick on a second
// connection, so it carries the same guard-admitted SCHEDULE viewer —
// a viewer-less ctx would refuse on the caller leg and AT01-01 would
// pass without the same-decision race being contested.
const ctx2 = { db: () => db2 as never, viewer: SCHEDULE };
const concA = executeEntry(ctx as never, {
  server: "meme", decisionId: 201, idempotencyKey: "exec-conc-a", origin: "council",
  asset: "BONK", direction: "buy", agentId: 1, agentName: "Moonshot",
  entryPrice: 0.0000019, notionalUsd: 50, quantity: 26315789,
  price: freshQuote("BONK", 0.0000019), provenance: "ai",
});
const concB = executeEntry(ctx2 as never, {
  server: "meme", decisionId: 201, idempotencyKey: "exec-conc-b", origin: "council",
  asset: "BONK", direction: "buy", agentId: 1, agentName: "Moonshot",
  entryPrice: 0.0000019, notionalUsd: 50, quantity: 26315789,
  price: freshQuote("BONK", 0.0000019), provenance: "ai",
});
const [concARes, concBRes] = await Promise.all([concA, concB]);
const concOk = [concARes, concBRes].filter((r) => r.ok).length;
check("AT01-01 concurrent same-decision entries: exactly one succeeds", concOk === 1, JSON.stringify([concARes, concBRes]));
const bonkCount = await client.execute("SELECT COUNT(*) AS n FROM meme_positions WHERE coin='BONK' AND status='open'");
check("AT01-02 exactly one BONK position committed", (bonkCount.rows[0] as { n: number }).n === 1, JSON.stringify(bonkCount.rows[0]));

// --- Startup recovery ---
await client.execute("INSERT INTO execution_requests (idempotency_key, server, decision_id, asset, direction, origin, status, created_at, updated_at) VALUES ('exec-orphan-1','meme',NULL,'SHIB','buy','manual','pending',unixepoch('now')*1000,unixepoch('now')*1000)");
const rec = await recoverPendingExecutions(ctx as never);
check("T03-06 recovery abandons never-executed request", rec.abandoned === 1, JSON.stringify(rec));

// --- Evidence ---
const evidence = { results, bun: Bun.version, db: DB_PATH, migrations: files };
const hash = createHash("sha256").update(JSON.stringify(evidence)).digest("hex");
console.log(`\n${results.filter((r) => r.pass).length}/${results.length} passed — evidence sha256 ${hash}`);
console.log(JSON.stringify(evidence, null, 2));
process.exit(results.every((r) => r.pass) ? 0 : 1);
