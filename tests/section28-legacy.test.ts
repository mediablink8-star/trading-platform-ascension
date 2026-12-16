/**
 * Section 28 — legacy settlement-id fix (staging-rehearsal defect).
 *
 * Migration 0016 backfills idempotency_key='legacy-forex-<id>' /
 * 'legacy-meme-<id>' on every pre-existing position, but ledgerVerify
 * only treated a closed position as legacy (warning) when its key was
 * EMPTY. On a genuinely migrated DB every legacy closed position was
 * therefore a CRITICAL settlement-id-missing discrepancy and entries /
 * kill-switch release were bricked. Test 13C-23 never saw it: it seeds
 * key='' directly post-migration.
 *
 * This suite builds the REAL legacy shape: apply migrations 0001-0015
 * (pre-0016 schema: no idempotency_key / settlement_id columns at all),
 * seed legacy closed Forex+Meme positions with pre-migration
 * timestamps and internally consistent balances, then apply
 * 0016-0033, each file in its own transaction (rehearsal finding:
 * autocommit failure leaves 0 triggers + leftover *_new tables).
 *
 * A new suite rather than extending section28-ungated: that suite is
 * about ungated low-severity writes; this one needs pre-migration DB
 * construction, which no existing §28 suite has.
 *
 * Forgery binding under test: the legacy exemption must require the
 * exact 0016-backfilled shape — key exactly 'legacy-<server>-<id>',
 * decision_id NULL, origin 'council' (the 0016 blanket default), no
 * execution request / position_opened / position_settled audit event /
 * settlement outbox row, and opened_at + closed_at at or before the
 * 0016 genesis audit row (migration epoch). A NEW position merely
 * labelled 'legacy-forex-<id>' must still be critical.
 *
 * Synthetic disposable DBs only. Run: bun tests/section28-legacy.test.ts
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import * as schema from "../server/src/schema";
import { executeEntry, setIntegrityAnchorStore } from "../server/src/execution";
import { verifyFullIntegrity, InMemoryAuditAnchorStore, type IntegrityReport } from "../server/src/ledgerVerify";
import { requireOwner } from "../server/src/auth";

process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const PRE_0016 = MIG_FILES.filter((f) => f < "0016");
const POST_0016 = MIG_FILES.filter((f) => f >= "0016");

type Client = ReturnType<typeof createClient>;
type Db = ReturnType<typeof drizzle>;

/** Apply one migration file in its own transaction (all-or-nothing). */
async function applyMigrationTx(c: Client, file: string) {
  const stmts = readFileSync(MIG_DIR + file, "utf8")
    .split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim())
    .filter(Boolean);
  const tx = await c.transaction("write");
  try {
    for (const s of stmts) await tx.execute(s);
    await tx.commit();
  } catch (e) {
    await tx.rollback();
    throw e;
  }
}

const DAY = 86_400_000;
const FOREX_CLOSED = 20;
const MEME_CLOSED = 30;
const FOREX_PNL_EACH = -5; // sum -100 -> balance 400 on 500 start
const MEME_PNL_EACH = -2; // sum -60 -> balance 940 on 1000 start

/** Pre-0016 DB (0001-0015) seeded with legacy closed positions, then
 * migrated 0016-0033 per-file transactional. Kill switches OFF and
 * freeze inactive (0029 seed) so the entry-path check isolates the
 * integrity gate; other gates are exercised elsewhere. */
async function migratedLegacyDb(tag: string): Promise<{ client: Client; db: Db }> {
  const path = `/tmp/section28-legacy-${tag}.db`;
  rmSync(path, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  for (const f of PRE_0016) await applyMigrationTx(client, f);
  const now = Date.now();
  await client.execute({ sql: "INSERT INTO account (id, balance, starting_balance, kill_switch, updated_at) VALUES (1, ?, 500, 0, ?)", args: [500 + FOREX_CLOSED * FOREX_PNL_EACH, now] });
  await client.execute({ sql: "INSERT INTO meme_account (id, balance, starting_balance, kill_switch, updated_at) VALUES (1, ?, 1000, 0, ?)", args: [1000 + MEME_CLOSED * MEME_PNL_EACH, now] });
  await client.execute({ sql: "INSERT INTO risk_settings (id, updated_at) VALUES (1, ?)", args: [now] });
  await client.execute({ sql: "INSERT INTO meme_risk_settings (id, max_position_usd, updated_at) VALUES (1, 150, ?)", args: [now] });
  const pairs = ["EUR/USD", "GBP/USD", "USD/JPY", "AUD/USD", "USD/CHF"];
  for (let i = 0; i < FOREX_CLOSED; i++) {
    const opened = now - (40 - i) * DAY;
    await client.execute({
      sql: "INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, close_price, stop_loss, take_profit, pnl, status, close_reason, opened_at, closed_at) VALUES ('Jarvis', ?, 'buy', 0.1, 1.085, 1.08, 1.082, 1.091, ?, 'closed', 'sl', ?, ?)",
      args: [pairs[i % pairs.length]!, FOREX_PNL_EACH, opened, opened + DAY],
    });
  }
  const coins = ["DOGE", "PEPE", "SHIB", "WIF", "BONK"];
  for (let i = 0; i < MEME_CLOSED; i++) {
    const opened = now - (40 - i) * DAY;
    await client.execute({
      sql: "INSERT INTO meme_positions (agent_name, coin, direction, notional_usd, quantity, entry_price, close_price, stop_loss_price, take_profit_price, pnl, status, close_reason, opened_at, closed_at) VALUES ('Moonshot', ?, 'buy', 50, 1000, 0.05, 0.048, 0.045, 0.06, ?, 'closed', 'sl', ?, ?)",
      args: [coins[i % coins.length]!, MEME_PNL_EACH, opened, opened + DAY],
    });
  }
  for (const f of POST_0016) await applyMigrationTx(client, f);
  setIntegrityAnchorStore(new InMemoryAuditAnchorStore());
  return { client, db };
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
// §28 P07C fixture pattern: admit the viewer through the real guard.
requireOwner({ viewer: OWNER_HUMAN as never });
async function attemptEntry(db: Db, tag: string) {
  const ctx = { db: () => db as never, viewer: OWNER_HUMAN };
  return executeEntry(ctx as never, {
    server: "forex", decisionId: null, idempotencyKey: `${tag}-entry-1`, origin: "manual",
    asset: "USD/JPY", direction: "buy", agentId: 1, agentName: "Jarvis",
    lotSize: 0.1, entryPrice: 150, stopLoss: 149.7, takeProfit: 150.6,
    price: { instrument: "USD/JPY", instrumentClass: "forex" as const, price: 150, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" as const },
    provenance: "ai",
  });
}
const criticals = (r: IntegrityReport, code: string) =>
  r.discrepancies.filter((d) => d.code === code && d.severity === "critical");
const warnings = (r: IntegrityReport, code: string) =>
  r.discrepancies.filter((d) => d.code === code && d.severity === "warning");

/** Insert a NEW closed forex position post-migration with the given
 * key/timestamps/origin/decision, P&L credited so the balance still
 * recomputes (the forgery must be caught by the settlement check, not
 * by an incidental balance mismatch). Returns its id. */
async function insertForgedClosed(client: Client, opts: {
  key: (id: number) => string; openedAt: number; closedAt: number;
  origin?: string; decisionId?: number | null; pnl?: number;
}): Promise<number> {
  const pnl = opts.pnl ?? 10;
  const ins = await client.execute({
    sql: "INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, close_price, pnl, status, close_reason, idempotency_key, origin, decision_id, opened_at, closed_at) VALUES ('Jarvis','EUR/USD','buy',0.1,1.08,1.09,?,'closed','tp','forged-temp',?,?,?,?)",
    args: [pnl, opts.origin ?? "council", opts.decisionId ?? null, opts.openedAt, opts.closedAt],
  });
  const id = Number(ins.lastInsertRowid);
  await client.execute({ sql: "UPDATE positions SET idempotency_key=? WHERE id=?", args: [opts.key(id), id] });
  await client.execute({ sql: "UPDATE account SET balance=balance+? WHERE id=1", args: [pnl] });
  return id;
}

async function main() {
  // S28L-01 real migrated legacy shape: integrity clean for legacy rows.
  {
    const { client, db } = await migratedLegacyDb("main");
    const keys = await client.execute("SELECT COUNT(*) AS n FROM positions WHERE idempotency_key='legacy-forex-'||id");
    const mkeys = await client.execute("SELECT COUNT(*) AS n FROM meme_positions WHERE idempotency_key='legacy-meme-'||id");
    check("S28L-01a 0016 backfilled exact legacy keys (20 forex + 30 meme)",
      Number(keys.rows[0]!.n) === FOREX_CLOSED && Number(mkeys.rows[0]!.n) === MEME_CLOSED,
      `forex=${keys.rows[0]!.n} meme=${mkeys.rows[0]!.n}`);
    const r = await verifyFullIntegrity(db);
    console.log(`  integrity: ok=${r.ok} entriesBlocked=${r.entriesBlocked} critical=${r.criticalCount} warning=${r.warningCount} codes=${JSON.stringify(r.discrepancies.map((d) => `${d.severity}:${d.code}`))}`);
    check("S28L-01b migrated legacy DB: 0 criticals, entries not blocked, legacy rows are warnings",
      r.ok === true && r.entriesBlocked === false && r.criticalCount === 0
      && criticals(r, "settlement-id-missing").length === 0
      && warnings(r, "legacy-closed-no-settlement").length === FOREX_CLOSED + MEME_CLOSED
      && r.balances.forex.stored === 400 && r.balances.forex.expected === 400
      && r.balances.meme.stored === 940 && r.balances.meme.expected === 940,
      JSON.stringify({ critical: r.criticalCount, legacyWarnings: warnings(r, "legacy-closed-no-settlement").length, balances: r.balances }));
    const entry = await attemptEntry(db, "s28l01");
    check("S28L-01c entry path not blocked by integrity gate on migrated legacy DB",
      entry.ok === true, JSON.stringify(entry).slice(0, 300));

    // S28L-02 schema facts on the final tree (rehearsal: 49/30/34).
    const t = await client.execute("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'");
    const tr = await client.execute("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='trigger'");
    const ix = await client.execute("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'");
    const ixAll = await client.execute("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='index'");
    console.log(`  schema: tables=${t.rows[0]!.n} triggers=${tr.rows[0]!.n} indexes(non-sqlite)=${ix.rows[0]!.n} indexes(all)=${ixAll.rows[0]!.n}`);
    check("S28L-02 schema facts: 49 tables, 30 triggers, 34 indexes",
      Number(t.rows[0]!.n) === 49 && Number(tr.rows[0]!.n) === 30 && Number(ix.rows[0]!.n) === 34,
      `tables=${t.rows[0]!.n} triggers=${tr.rows[0]!.n} indexes=${ix.rows[0]!.n} indexesAll=${ixAll.rows[0]!.n}`);
  }

  const past = Date.now() - 30 * DAY;

  // S28L-03 forged legacy label, NEW timestamps (post-migration epoch).
  {
    const { client, db } = await migratedLegacyDb("forge-new");
    const now = Date.now();
    const id = await insertForgedClosed(client, { key: (i) => `legacy-forex-${i}`, openedAt: now, closedAt: now });
    const r = await verifyFullIntegrity(db);
    check("S28L-03 new position labelled legacy-forex-<id> (post-migration timestamps) still critical",
      criticals(r, "settlement-id-missing").some((d) => d.entity === "positions" && d.entityId === id) && r.entriesBlocked === true,
      JSON.stringify(r.discrepancies.filter((d) => d.severity === "critical").map((d) => d.code)));
  }

  // S28L-04 wrong-server / id-mismatch legacy labels, backdated.
  {
    const { client, db } = await migratedLegacyDb("forge-shape");
    const a = await insertForgedClosed(client, { key: (i) => `legacy-meme-${i}`, openedAt: past, closedAt: past + DAY });
    const b = await insertForgedClosed(client, { key: () => "legacy-forex-999999", openedAt: past, closedAt: past + DAY });
    const r = await verifyFullIntegrity(db);
    const ids = criticals(r, "settlement-id-missing").filter((d) => d.entity === "positions").map((d) => d.entityId);
    check("S28L-04 wrong-server and id-mismatch legacy labels still critical (even backdated)",
      ids.includes(a) && ids.includes(b), `criticalIds=${JSON.stringify(ids)} a=${a} b=${b}`);
  }

  // S28L-05 exact label + backdated, but post-0016 provenance present:
  // decision link / manual origin / execution request / opened audit.
  {
    const { client, db } = await migratedLegacyDb("forge-prov");
    const a = await insertForgedClosed(client, { key: (i) => `legacy-forex-${i}`, openedAt: past, closedAt: past + DAY, decisionId: 424242 });
    const b = await insertForgedClosed(client, { key: (i) => `legacy-forex-${i}`, openedAt: past, closedAt: past + DAY, origin: "manual" });
    const c = await insertForgedClosed(client, { key: (i) => `legacy-forex-${i}`, openedAt: past, closedAt: past + DAY });
    await client.execute({
      sql: "INSERT INTO execution_requests (idempotency_key, server, asset, direction, status, position_id, created_at, updated_at) VALUES (?, 'forex', 'EUR/USD', 'buy', 'committed', ?, ?, ?)",
      args: [`legacy-forex-${c}`, c, past, past],
    });
    const r = await verifyFullIntegrity(db);
    const ids = criticals(r, "settlement-id-missing").filter((d) => d.entity === "positions").map((d) => d.entityId);
    check("S28L-05 exact legacy label with decision link / manual origin / execution request still critical",
      ids.includes(a) && ids.includes(b) && ids.includes(c), `criticalIds=${JSON.stringify(ids)} a=${a} b=${b} c=${c}`);
  }

  // S28L-06 non-legacy missing settlement still critical; empty-key
  // legacy (13C-23 shape) still warning.
  {
    const { client, db } = await migratedLegacyDb("mixed");
    const a = await insertForgedClosed(client, { key: () => "ordinary-key-1", openedAt: past, closedAt: past + DAY });
    const b = await insertForgedClosed(client, { key: () => "", openedAt: past, closedAt: past + DAY });
    const r = await verifyFullIntegrity(db);
    check("S28L-06 non-legacy key missing settlement critical; empty-key legacy remains warning",
      criticals(r, "settlement-id-missing").some((d) => d.entity === "positions" && d.entityId === a)
      && !criticals(r, "settlement-id-missing").some((d) => d.entity === "positions" && d.entityId === b)
      && warnings(r, "legacy-closed-no-settlement").some((d) => d.entity === "positions" && d.entityId === b),
      JSON.stringify(r.discrepancies.filter((d) => d.entity === "positions" && (d.entityId === a || d.entityId === b)).map((d) => `${d.severity}:${d.code}:${d.entityId}`)));
  }

  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass).length;
  console.log(`\n${passed} passed, ${failed} failed${failed ? " — " + results.filter((r) => !r.pass).map((r) => r.id).join(", ") : ""}`);
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
