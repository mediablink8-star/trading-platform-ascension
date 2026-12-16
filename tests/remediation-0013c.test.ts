/**
 * Task 3 — Independent position and ledger integrity (0013c).
 * Runs ONLY against fresh temp databases built from all migrations in drizzle/.
 * Never touches production. Run with Bun from the repo copy root:
 *   bun tests/remediation-0013c.test.ts
 *
 * Extends getHealth (and ledgerVerify.ts) to reconcile, each independently
 * derived from source records rather than comparing two copies of the same
 * potentially corrupted value:
 * - Forex + Meme positions vs their `position_opened` audit events and
 *   their `execution_requests` rows (tampered entry price / lots /
 *   direction; deleted position rows via orphaned committed requests).
 * - Currency exposure ledger: net/gross USD per currency recomputed
 *   from open positions. Aggregate exposure: open-count / total-lots /
 *   notional recomputed from positions vs the ledger.
 * - Account balances: starting balance + SUM(closed P&L) vs the stored
 *   balance; each settled position must have exactly one settlement_id
 *   and one balance credit (double credit shows as stored != expected).
 * - Settlement records: exactly one outbox row per settlement_id, no
 *   reused settlement_id, no settlement without a position.
 * - Audit chain (full walk) + external anchor (existing interface).
 * Critical-integrity gate: while any Critical discrepancy stands,
 * executeEntry refuses NEW entries (fail-closed); idempotency replays
 * of already-committed keys still return the original result, and
 * settlement is never gated (closing reduces exposure).
 * Checks are named 13C-xx. Bun 1.4.4 (installed); the programme pins
 * 1.3.10 but no 1.3.10 binary exists in this VM.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { executeEntry, settlePosition, writeAuditEvent, setIntegrityAnchorStore } from "../server/src/execution";
import {
  verifyFullIntegrity, anchorAuditHead,
  InMemoryAuditAnchorStore, type IntegrityReport,
} from "../server/src/ledgerVerify";

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const MIG_0023 = readFileSync(MIG_DIR + "0023_remediation_db_invariants.sql", "utf8");

type Client = ReturnType<typeof createClient>;
type Db = ReturnType<typeof drizzle>;

async function applyMigration(c: Client, file: string) {
  const sqlText = readFileSync(file, "utf8");
  const stmts = sqlText
    .split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
    .filter(Boolean);
  for (const s of stmts) await c.execute(s);
}

async function freshDb(tag: string): Promise<{ client: Client; db: Db; store: InMemoryAuditAnchorStore }> {
  const path = `/tmp/remediation-0013c-${tag}.db`;
  rmSync(path, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  for (const f of MIG_FILES) await applyMigration(client, MIG_DIR + f);
  await client.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, updated_at) VALUES (1, 1000, 1000, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  // Every fresh DB gets its own anchor store, registered as the gate's
  // store. (The actions.ts module store belongs to the getHealth DB in
  // Part A; reusing it across DBs would compare one DB's log against
  // another DB's anchor and false-positive.)
  const store = new InMemoryAuditAnchorStore();
  setIntegrityAnchorStore(store);
  return { client, db, store } as { client: Client; db: Db; store: InMemoryAuditAnchorStore };
}

const fxQuote = (pair: string, price: number) => ({
  instrument: pair, instrumentClass: "forex" as const, price,
  priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" as const,
});
const memeQuote = (coin: string, price: number) => ({
  instrument: coin, instrumentClass: "meme" as const, price,
  priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "dexscreener" as const,
});

/** Healthy book: EUR/USD + GBP/USD forex opens, DOGE meme open, then the
 * EUR/USD settles (+$100: 100 pips x 0.1 lots). Returns ids + the
 * settlement id of the closed forex position. */
async function openHealthy(client: Client, db: Db, tag: string) {
  // §26 R25-2: council entries run as the scheduled tick in production
// (requireOwnerOrSchedule), so the harness carries the schedule caller
// proof — executeEntry now refuses an absent caller.
  const ctx = { db: () => db as never, viewer: SCHEDULE };
  const eur = await executeEntry(ctx as never, {
    server: "forex", decisionId: null, idempotencyKey: `${tag}-eur-1`, origin: "council",
    asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
    lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091,
    price: fxQuote("EUR/USD", 1.085), provenance: "ai",
  });
  if (!eur.ok) throw new Error(`healthy setup EUR open failed: ${JSON.stringify(eur)}`);
  const eurId = (eur as { positionId: number }).positionId;
  const gbp = await executeEntry(ctx as never, {
    server: "forex", decisionId: null, idempotencyKey: `${tag}-gbp-1`, origin: "council",
    asset: "GBP/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
    lotSize: 0.1, entryPrice: 1.3, stopLoss: 1.297, takeProfit: 1.306,
    price: fxQuote("GBP/USD", 1.3), provenance: "ai",
  });
  if (!gbp.ok) throw new Error(`healthy setup GBP open failed: ${JSON.stringify(gbp)}`);
  const gbpId = (gbp as { positionId: number }).positionId;
  const doge = await executeEntry(ctx as never, {
    server: "meme", decisionId: null, idempotencyKey: `${tag}-doge-1`, origin: "council",
    asset: "DOGE", direction: "buy", agentId: 1, agentName: "Moonshot",
    entryPrice: 0.05, notionalUsd: 50, quantity: 1000, stopLossPrice: 0.045, takeProfitPrice: 0.06,
    price: memeQuote("DOGE", 0.05), provenance: "ai",
  });
  if (!doge.ok) throw new Error(`healthy setup DOGE open failed: ${JSON.stringify(doge)}`);
  const dogeId = (doge as { positionId: number }).positionId;
  const settled = await settlePosition(ctx as never, "forex", eurId, 1.095, "test exit", `${tag}-settle-eur`);
  if (!settled.ok) throw new Error(`healthy setup EUR settle failed: ${JSON.stringify(settled)}`);
  const eurPnl = (settled as { pnl: number }).pnl;
  const eurSettlementId = (settled as { settlementId: string }).settlementId;
  return { ctx, eurId, gbpId, dogeId, eurPnl, eurSettlementId };
}

/** A fresh entry on an asset not in the book — must succeed on a healthy
 * DB and be refused by the integrity gate on a corrupted one. */
async function attemptFreshEntry(db: Db, tag: string, server: "forex" | "meme" = "forex") {
  // §26 R25-2: manual-origin entries carry the owner caller proof.
  const ctx = { db: () => db as never, viewer: OWNER_HUMAN };
  if (server === "forex") {
    return executeEntry(ctx as never, {
      server: "forex", decisionId: null, idempotencyKey: `${tag}-attempt-1`, origin: "manual",
      asset: "USD/JPY", direction: "buy", agentId: 1, agentName: "Jarvis",
      lotSize: 0.1, entryPrice: 150, stopLoss: 149.7, takeProfit: 150.6,
      price: fxQuote("USD/JPY", 150), provenance: "ai",
    });
  }
  return executeEntry(ctx as never, {
    server: "meme", decisionId: null, idempotencyKey: `${tag}-attempt-1`, origin: "manual",
    asset: "SHIB", direction: "buy", agentId: 1, agentName: "Moonshot",
    entryPrice: 0.00002, notionalUsd: 50, quantity: 2500000, stopLossPrice: 0.000018, takeProfitPrice: 0.000024,
    price: memeQuote("SHIB", 0.00002), provenance: "ai",
  });
}

async function recreateTrigger(client: Client, name: string) {
  const stmt = MIG_0023
    .split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
    .find((s) => s.startsWith(`CREATE TRIGGER \`${name}\``));
  if (!stmt) throw new Error(`trigger ${name} statement not found in 0023`);
  await client.execute(stmt);
}

const hasCritical = (r: IntegrityReport, code: string) =>
  r.discrepancies.some((d) => d.code === code && d.severity === "critical");

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
// §28 fixture migration: viewer admission is guard-pinned (P07C/fix2b) —
// a fabricated viewer that never passed a require* guard mints no proof
// and executeEntry/settlePosition refuse it (caller_unverified) before
// any write. Admit both viewer objects through the real guards the
// production paths run: SCHEDULE via requireOwnerOrSchedule (the tick
// guard, for council entries/settles/replays in openHealthy, 13C-17,
// 13C-21) and OWNER_HUMAN via requireOwnerHuman (for manual-origin
// entries in attemptFreshEntry). Same migration as remediation-0017 /
// section23-freeze; assertions unchanged — every check now reaches the
// integrity gate under test instead of refusing early on the caller leg.
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
requireOwnerHuman({ viewer: OWNER_HUMAN as never });
function ctxFor(db: Db, viewer?: unknown) {
  const base: Record<string, unknown> = {
    db: () => db as never,
    invalidateQueries: () => {},
    agent: { spawnTask: async () => ({ ok: false }) },
  };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
type Health = { integrity: { ledgersOk: boolean; triggersOk: boolean; missingTriggers: string[]; ledgerMismatches: number; auditAnchor: string; auditDetail: string | null; reconciliation: IntegrityReport } };
const getHealth = async (db: Db, viewer?: unknown) =>
  (await (Actions.getHealth.handler as (c: never, a: never) => Promise<Health>)(ctxFor(db, viewer), {}));

async function main() {
  // Merge M4 (§27 fail-closed default, W4): this suite runs unconfigured on
  // disposable DBs — a local-only harness. Without this the fail-closed
  // default refuses the suite's mutations at the authority leg (see
  // s27-merge-log.md / the full-regression triage). The opt-in restores
  // exactly the pre-W4 conditions so the legs under test decide; no check
  // in this file pins the unconfigured-refusal reason, and the authority
  // leg itself is covered by section27-artifact and section26-r253-startup.
  // Never set this in a suite that asserts production behaviour.
  process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
  /* ================= Part A — getHealth reconciliation surface (one DB:
     the module-level anchor store in actions.ts is process-global, so all
     getHealth reads here share dbA) ================= */
  const a = await freshDb("a");
  const bookA = await openHealthy(a.client, a.db, "a");
  const h1 = await getHealth(a.db, OWNER_HUMAN);
  check("13C-01 healthy baseline via getHealth: reconciliation ok, entries not blocked, balances recompute exact",
    h1.integrity.reconciliation.ok === true && h1.integrity.reconciliation.entriesBlocked === false
    && h1.integrity.reconciliation.criticalCount === 0
    && h1.integrity.reconciliation.balances.forex.stored === 600 && h1.integrity.reconciliation.balances.forex.expected === 600
    && h1.integrity.reconciliation.balances.meme.stored === 1000 && h1.integrity.reconciliation.balances.meme.expected === 1000,
    JSON.stringify(h1.integrity.reconciliation.balances));

  // Tampered entry price on the open GBP/USD position — the triggers
  // keep the ledgers consistent with the corrupted price, so only the
  // audit/execution-request cross-check can catch it.
  await a.client.execute(`UPDATE positions SET entry_price=1.35 WHERE id=${bookA.gbpId}`);
  const h2 = await getHealth(a.db, OWNER_HUMAN);
  check("13C-02 tampered forex entry price detected by getHealth (position-field-mismatch, entries blocked)",
    h2.integrity.reconciliation.ok === false && h2.integrity.reconciliation.entriesBlocked === true
    && hasCritical(h2.integrity.reconciliation, "position-field-mismatch"),
    JSON.stringify(h2.integrity.reconciliation.discrepancies));
  await a.client.execute(`UPDATE positions SET entry_price=1.3 WHERE id=${bookA.gbpId}`);
  const h2b = await getHealth(a.db, OWNER_HUMAN);
  check("13C-02b after restoring the true entry price, reconciliation is ok again",
    h2b.integrity.reconciliation.ok === true && h2b.integrity.reconciliation.entriesBlocked === false,
    JSON.stringify(h2b.integrity.reconciliation.discrepancies));

  // Double credit: credit the settled EUR/USD P&L a second time by hand.
  await a.client.execute(`UPDATE account SET balance = balance + ${bookA.eurPnl} WHERE id=1`);
  const h3 = await getHealth(a.db, OWNER_HUMAN);
  check("13C-03 double balance credit detected by getHealth (balance-mismatch, entries blocked)",
    h3.integrity.reconciliation.ok === false && h3.integrity.reconciliation.entriesBlocked === true
    && hasCritical(h3.integrity.reconciliation, "balance-mismatch")
    && h3.integrity.reconciliation.balances.forex.stored === 700 && h3.integrity.reconciliation.balances.forex.expected === 600,
    JSON.stringify(h3.integrity.reconciliation.balances));
  await a.client.execute(`UPDATE account SET balance = balance - ${bookA.eurPnl} WHERE id=1`);
  const h3b = await getHealth(a.db, OWNER_HUMAN);
  check("13C-03b after restoring the true balance, reconciliation is ok again",
    h3b.integrity.reconciliation.ok === true,
    JSON.stringify(h3b.integrity.reconciliation.discrepancies));

  // Tail truncation (terminal for dbA): the anchor was established and
  // advanced by the reads above; deleting the newest audit row is
  // invisible to the chain walk and caught only by the anchor.
  await a.client.execute("DROP TRIGGER aud_g_del");
  await a.client.execute("DELETE FROM audit_events WHERE seq=(SELECT MAX(seq) FROM audit_events)");
  const h4 = await getHealth(a.db, OWNER_HUMAN);
  check("13C-04 tail truncation detected by getHealth (auditAnchor failed, audit-anchor-failed critical, entries blocked)",
    h4.integrity.auditAnchor === "failed" && h4.integrity.reconciliation.ok === false
    && h4.integrity.reconciliation.entriesBlocked === true
    && hasCritical(h4.integrity.reconciliation, "audit-anchor-failed"),
    JSON.stringify({ anchor: h4.integrity.auditAnchor, detail: h4.integrity.auditDetail }));

  /* ================= Part B — corruption injection + entry gate
     (fresh DB per case; each gets its own anchor store) ================= */

  // 13C-05 healthy baseline: full report ok, fresh entry succeeds.
  {
    const { client, db } = await freshDb("b05");
    await openHealthy(client, db, "b05");
    const r = await verifyFullIntegrity(db, { anchorStore: new InMemoryAuditAnchorStore() });
    const entry = await attemptFreshEntry(db, "b05");
    check("13C-05 healthy baseline: report ok, entries not blocked, fresh entry succeeds",
      r.ok === true && r.entriesBlocked === false && r.criticalCount === 0 && entry.ok === true,
      `critical=${r.criticalCount} warnings=${r.warningCount} entry=${JSON.stringify(entry)}`);
  }

  // 13C-06 tampered lots: triggers keep the ledgers consistent with the
  // corrupted lots (the known Phase 3 residual) — ledgersOk stays true
  // and ONLY the audit cross-check catches it.
  {
    const { client, db } = await freshDb("b06");
    const book = await openHealthy(client, db, "b06");
    await client.execute(`UPDATE positions SET lot_size=0.3 WHERE id=${book.gbpId}`);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b06");
    check("13C-06 tampered lots detected (audit cross-check; ledgers stay consistent with corrupted lots), entry refused",
      r.ok === false && r.entriesBlocked === true && r.ledgersOk === true
      && hasCritical(r, "position-field-mismatch") && entry.ok === false
      && (entry as { reason: string }).reason.includes("critical integrity"),
      JSON.stringify({ ledgersOk: r.ledgersOk, codes: r.discrepancies.map((d) => d.code), entry }));
  }

  // 13C-07 tampered direction.
  {
    const { client, db } = await freshDb("b07");
    const book = await openHealthy(client, db, "b07");
    await client.execute(`UPDATE positions SET direction='sell' WHERE id=${book.gbpId}`);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b07");
    check("13C-07 tampered direction detected (audit + request cross-check), entry refused",
      r.ok === false && hasCritical(r, "position-field-mismatch") && hasCritical(r, "position-request-mismatch")
      && entry.ok === false && (entry as { reason: string }).reason.includes("critical integrity"),
      JSON.stringify(r.discrepancies.map((d) => d.code)));
  }

  // 13C-08 tampered meme notional.
  {
    const { client, db } = await freshDb("b08");
    const book = await openHealthy(client, db, "b08");
    await client.execute(`UPDATE meme_positions SET notional_usd=80 WHERE id=${book.dogeId}`);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b08", "meme");
    check("13C-08 tampered meme notional detected, meme entry refused",
      r.ok === false && hasCritical(r, "position-field-mismatch")
      && entry.ok === false && (entry as { reason: string }).reason.includes("critical integrity"),
      JSON.stringify(r.discrepancies.map((d) => d.code)));
  }

  // 13C-09 deleted open position row (pos_del keeps the ledgers true;
  // the orphaned committed execution request is the detector).
  {
    const { client, db } = await freshDb("b09");
    const book = await openHealthy(client, db, "b09");
    await client.execute(`DELETE FROM positions WHERE id=${book.gbpId}`);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b09");
    check("13C-09 deleted open position row detected (orphaned committed request), entry refused",
      r.ok === false && r.ledgersOk === true && hasCritical(r, "position-row-deleted")
      && entry.ok === false,
      JSON.stringify(r.discrepancies.map((d) => d.code)));
  }

  // 13C-10 deleted exposure ledger row (guard dropped, row deleted,
  // guard restored verbatim so the inventory is whole again).
  {
    const { client, db } = await freshDb("b10");
    await openHealthy(client, db, "b10");
    await client.execute("DROP TRIGGER led_g_del");
    await client.execute("DELETE FROM exposure_ledger WHERE server='forex'");
    await recreateTrigger(client, "led_g_del");
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b10");
    check("13C-10 deleted aggregate ledger row detected (ledger-row-missing), entry refused",
      r.ok === false && hasCritical(r, "ledger-row-missing") && r.triggersOk === true
      && entry.ok === false,
      JSON.stringify(r.discrepancies.map((d) => d.code)));
  }

  // 13C-11 deleted settlement outbox row.
  {
    const { client, db } = await freshDb("b11");
    const book = await openHealthy(client, db, "b11");
    await client.execute(`DELETE FROM settlement_outbox WHERE settlement_id='${book.eurSettlementId}'`);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b11");
    check("13C-11 deleted settlement outbox row detected (settlement-outbox-missing), entry refused",
      r.ok === false && hasCritical(r, "settlement-outbox-missing") && entry.ok === false,
      JSON.stringify(r.discrepancies.map((d) => d.code)));
  }

  // 13C-12 deleted currency ledger row with live exposure (GBP leg of
  // the open GBP/USD position).
  {
    const { client, db } = await freshDb("b12");
    await openHealthy(client, db, "b12");
    await client.execute("DROP TRIGGER cur_g_del");
    await client.execute("DELETE FROM currency_exposure_ledger WHERE server='forex' AND currency='GBP'");
    await recreateTrigger(client, "cur_g_del");
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b12");
    check("13C-12 deleted currency ledger row detected (currency mismatch), entry refused",
      r.ok === false && r.currencyMismatches > 0 && hasCritical(r, "ledger-row-missing") && entry.ok === false,
      JSON.stringify(r.discrepancies.map((d) => d.code)));
  }

  // 13C-13 forged aggregate exposure value (guard dropped, value forged,
  // guard restored — the independent recompute catches it).
  {
    const { client, db } = await freshDb("b13");
    await openHealthy(client, db, "b13");
    await client.execute("DROP TRIGGER led_g_upd");
    await client.execute("UPDATE exposure_ledger SET total_notional_usd = total_notional_usd + 5000 WHERE server='forex'");
    await recreateTrigger(client, "led_g_upd");
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b13");
    check("13C-13 forged aggregate exposure value detected, entry refused",
      r.ok === false && r.aggregateMismatches > 0 && hasCritical(r, "ledger-mismatch") && entry.ok === false,
      JSON.stringify(r.discrepancies.map((d) => d.code)));
  }

  // 13C-14 double credit (balance credited a second time by hand).
  {
    const { client, db } = await freshDb("b14");
    const book = await openHealthy(client, db, "b14");
    await client.execute(`UPDATE account SET balance = balance + ${book.eurPnl} WHERE id=1`);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b14");
    check("13C-14 double credit detected (balance-mismatch), entry refused",
      r.ok === false && hasCritical(r, "balance-mismatch")
      && r.balances.forex.stored === 700 && r.balances.forex.expected === 600
      && entry.ok === false,
      JSON.stringify(r.balances));
  }

  // 13C-15 closed position with no settlement_id.
  {
    const { client, db } = await freshDb("b15");
    const book = await openHealthy(client, db, "b15");
    await client.execute(`UPDATE positions SET settlement_id=NULL WHERE id=${book.eurId}`);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b15");
    check("13C-15 closed position without settlement_id detected, entry refused",
      r.ok === false && hasCritical(r, "settlement-id-missing") && entry.ok === false,
      JSON.stringify(r.discrepancies.map((d) => d.code)));
  }

  // 13C-16 settlement outbox row with no position at all.
  {
    const { client, db } = await freshDb("b16");
    await openHealthy(client, db, "b16");
    await client.execute("INSERT INTO settlement_outbox (settlement_id, server, position_id, pnl, close_price, close_reason, status, created_at) VALUES ('13c-fake-1','forex',999999,25,1.09,'test','pending',unixepoch('now')*1000)");
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b16");
    check("13C-16 settlement without a position detected, entry refused",
      r.ok === false && hasCritical(r, "settlement-without-position") && entry.ok === false,
      JSON.stringify(r.discrepancies.map((d) => d.code)));
  }

  // 13C-17 one settlement_id carried by two closed positions.
  {
    const { client, db } = await freshDb("b17");
    const book = await openHealthy(client, db, "b17");
    const ctx = { db: () => db as never, viewer: SCHEDULE }; // §27 FIX-3 fixture: settle requires verified caller (FIX-2)
    const s2 = await settlePosition(ctx as never, "forex", book.gbpId, 1.31, "test exit", "b17-settle-gbp");
    if (!s2.ok) throw new Error(`13C-17 second settle failed: ${JSON.stringify(s2)}`);
    await client.execute(`UPDATE positions SET settlement_id='${book.eurSettlementId}' WHERE id=${book.gbpId}`);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b17");
    check("13C-17 reused settlement_id detected, entry refused",
      r.ok === false && hasCritical(r, "settlement-id-reused") && entry.ok === false,
      JSON.stringify(r.discrepancies.map((d) => d.code)));
  }

  // 13C-18 audit-chain tamper (a probe event, not a position event, so
  // the chain walk is isolated from the position cross-checks).
  {
    const { client, db } = await freshDb("b18");
    await openHealthy(client, db, "b18");
    await writeAuditEvent(db as never, "tester", "13c_probe", "probe", 1, null, { a: 1 });
    const probe = (await client.execute("SELECT seq FROM audit_events WHERE action='13c_probe'")).rows[0] as { seq: number };
    await client.execute("DROP TRIGGER aud_g_upd");
    await client.execute(`UPDATE audit_events SET after_json='{"tampered":true}' WHERE seq=${probe.seq}`);
    await recreateTrigger(client, "aud_g_upd");
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b18");
    check("13C-18 audit-chain tamper detected (audit-chain-broken), entry refused",
      r.ok === false && r.auditChainOk === false && r.brokenAtSeq === probe.seq
      && hasCritical(r, "audit-chain-broken") && entry.ok === false,
      JSON.stringify({ brokenAtSeq: r.brokenAtSeq, codes: r.discrepancies.map((d) => d.code) }));
  }

  // 13C-19 tail truncation with an anchor: the chain still verifies
  // (tail truncation is chain-invisible); only the anchor sees it, and
  // the gate — which verifies against the registered store — blocks.
  {
    const { client, db, store } = await freshDb("b19");
    await openHealthy(client, db, "b19");
    const head = await anchorAuditHead(db as never, store);
    if (!head) throw new Error("13C-19 anchor failed");
    await client.execute("DROP TRIGGER aud_g_del");
    await client.execute("DELETE FROM audit_events WHERE seq=(SELECT MAX(seq) FROM audit_events)");
    const r = await verifyFullIntegrity(db, { anchorStore: store });
    const entry = await attemptFreshEntry(db, "b19");
    check("13C-19 tail truncation detected via the anchor (audit-anchor-failed; chain still verifies), entry refused",
      r.ok === false && r.auditChainOk === true && r.auditAnchor === "failed"
      && hasCritical(r, "audit-anchor-failed") && entry.ok === false
      && (entry as { reason: string }).reason.includes("audit-anchor-failed"),
      JSON.stringify({ anchor: r.auditAnchor, chainOk: r.auditChainOk }));
  }

  // 13C-20 dropped guard trigger with NO forgery yet — detection
  // precedes any damage, and the gate blocks while protection is gone.
  {
    const { client, db } = await freshDb("b20");
    await openHealthy(client, db, "b20");
    await client.execute("DROP TRIGGER led_g_upd");
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b20");
    check("13C-20 dropped guard trigger detected (trigger-missing), entry refused before any forgery",
      r.ok === false && r.triggersOk === false && r.missingTriggers.includes("led_g_upd")
      && hasCritical(r, "trigger-missing") && entry.ok === false,
      JSON.stringify(r.missingTriggers));
  }

  // 13C-21 idempotency replay still returns the original while the gate
  // blocks fresh entries (a replay creates no new entry).
  {
    const { client, db } = await freshDb("b21");
    const book = await openHealthy(client, db, "b21");
    await client.execute(`UPDATE positions SET entry_price=1.35 WHERE id=${book.gbpId}`);
    const ctx = { db: () => db as never, viewer: SCHEDULE };
    const replay = await executeEntry(ctx as never, {
      server: "forex", decisionId: null, idempotencyKey: "b21-gbp-1", origin: "council",
      asset: "GBP/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
      lotSize: 0.1, entryPrice: 1.3, stopLoss: 1.297, takeProfit: 1.306,
      price: fxQuote("GBP/USD", 1.3), provenance: "ai",
    });
    const fresh = await attemptFreshEntry(db, "b21");
    check("13C-21 replay of a committed key still returns the original while fresh entries are blocked",
      replay.ok === true && (replay as { replayed: boolean }).replayed === true
      && (replay as { positionId: number }).positionId === book.gbpId && fresh.ok === false,
      JSON.stringify({ replay, freshOk: fresh.ok }));
  }

  // 13C-22 a reset legitimately explains orphans: archive-first reset
  // (archive audit event, then delete positions + reset the balance, as
  // resetAccount does) leaves committed requests + outbox rows orphaned
  // — warnings, not criticals — and entries stay open. §15 T4: the
  // fixture must include the COMPLETED event too, exactly as the real
  // reset path now writes it — an archive alone is a Critical phantom
  // reset and explains nothing.
  {
    const { client, db } = await freshDb("b22");
    await openHealthy(client, db, "b22");
    await writeAuditEvent(db as never, "owner", "account_reset_archived", "account", null,
      { positions: 2, openPositions: 1 }, { balanceBefore: 600, startingBalanceBefore: 500, startingBalanceAfter: 500 });
    await client.execute("DELETE FROM positions");
    await client.execute("UPDATE account SET balance=500, starting_balance=500 WHERE id=1");
    await writeAuditEvent(db as never, "owner", "account_reset_completed", "account", 1, null,
      { counts: { positions: 2 }, balanceAfter: 500, startingBalanceAfter: 500 });
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b22");
    check("13C-22 reset-explained orphans are warnings (not criticals); entries stay open",
      r.ok === true && r.entriesBlocked === false && r.criticalCount === 0
      && r.discrepancies.some((d) => d.code === "position-orphaned-by-reset")
      && r.discrepancies.some((d) => d.code === "settlement-orphaned-by-reset")
      && entry.ok === true,
      JSON.stringify({ critical: r.criticalCount, warnings: r.warningCount, codes: r.discrepancies.map((d) => d.code) }));
  }

  // 13C-23 a pre-remediation legacy closed trade (no idempotency key, no
  // settlement_id, P&L credited to the balance) is a warning, not a
  // critical — its P&L is still counted in the balance recompute.
  {
    const { client, db } = await freshDb("b23");
    await client.execute("INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, close_price, pnl, status, close_reason, idempotency_key, origin, opened_at, closed_at) VALUES ('Jarvis','EUR/USD','buy',0.1,1.08,1.09,10,'closed','test','','council',unixepoch('now')*1000,unixepoch('now')*1000)");
    await client.execute("UPDATE account SET balance=510 WHERE id=1");
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b23");
    check("13C-23 legacy closed trade without settlement_id is a warning; balance still recomputes; entries stay open",
      r.ok === true && r.entriesBlocked === false
      && r.discrepancies.some((d) => d.code === "legacy-closed-no-settlement")
      && r.balances.forex.stored === 510 && r.balances.forex.expected === 510
      && entry.ok === true,
      JSON.stringify({ codes: r.discrepancies.map((d) => d.code), balances: r.balances }));
  }

  // 13C-24 tampered forex entry price (Part B / gate version of 13C-02).
  {
    const { client, db } = await freshDb("b24");
    const book = await openHealthy(client, db, "b24");
    await client.execute(`UPDATE positions SET entry_price=1.35 WHERE id=${book.gbpId}`);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "b24");
    check("13C-24 tampered forex entry price detected by the gate, entry refused",
      r.ok === false && hasCritical(r, "position-field-mismatch")
      && entry.ok === false && (entry as { reason: string }).reason.includes("position-field-mismatch"),
      JSON.stringify(r.discrepancies.map((d) => d.code)));
  }

  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass).length;
  console.log(`\n${passed} passed, ${failed} failed${failed ? " — " + results.filter((r) => !r.pass).map((r) => r.id).join(", ") : ""}`);
  writeFileSync(new URL("../../evidence/test-0013c-evidence.json", import.meta.url).pathname, JSON.stringify({ passed, failed, results, bun: Bun.version }, null, 2));
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
