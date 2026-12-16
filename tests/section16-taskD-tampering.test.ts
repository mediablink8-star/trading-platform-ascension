/**
 * Section 16 Task D — Schema-tampering adversarial tests.
 * Runs ONLY against fresh temp databases built from all migrations in drizzle/.
 * Never touches production. Run with Bun from the repo copy root:
 *   bun tests/section16-taskD-tampering.test.ts
 *
 * Closes the name-only trigger-inventory gap (§15/§16 analysis): a DROP +
 * CREATE of a same-name permissive trigger used to pass checkTriggerInventory.
 * Since this task the inventory ALSO compares each stored trigger BODY
 * against the SHA-256 of its migration-file body (EXPECTED_TRIGGER_BODY_HASHES,
 * hashTriggerSql in server/src/ledgerVerify.ts), and assertAuditWritable
 * runs the full trigger + unique-index inventory before every protected
 * owner mutation — except settlement, which deliberately opts out
 * (requireChainIntact: false) per the S14-TR-04 / GB design decision:
 * closing a position reduces exposure, so settlement must still succeed
 * while a guard is missing or replaced.
 *
 * Checks are named S16-D-*. Bun 1.4.4 (installed); the programme pins
 * 1.3.10 but no 1.3.10 binary exists in this environment.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import {
  executeEntry, settlePosition, setIntegrityAnchorStore,
  verifyAuditChain, sha256Hex,
} from "../server/src/execution";
import {
  verifyFullIntegrity, checkTriggerInventory, checkIndexInventory,
  EXPECTED_TRIGGERS, EXPECTED_TRIGGER_BODY_HASHES, EXPECTED_UNIQUE_INDEXES,
  normalizeTriggerSql, hashTriggerSql,
  InMemoryAuditAnchorStore, verifyLedgerConsistency, type IntegrityReport,
} from "../server/src/ledgerVerify";

const results: { id: string; group: string; title: string; pass: boolean; detail: string }[] = [];
function check(id: string, group: string, title: string, pass: boolean, detail = "") {
  results.push({ id, group, title, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} ${detail}`);
}

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const MIG_0023 = readFileSync(MIG_DIR + "0023_remediation_db_invariants.sql", "utf8");
const MIG_0024 = readFileSync(MIG_DIR + "0024_remediation_permission_authority.sql", "utf8");
// §23: migration 0029 adds the three freeze triggers (freeze_state_guard,
// pos_frz, mpos_frz); the inventory count is now 24, not 21.
// §24: migration 0030 deletes pos_frz / mpos_frz (entry enforcement
// moved in-transaction into the MutationService, REG-S23-1); the
// inventory count is now 22, not 24.
// §27: migration 0032 adds eight authority guards (gen_g_*, ckpt_g_*,
// cfgseen_g_*); the inventory count is now 30, not 22.
const MIG_0029 = readFileSync(MIG_DIR + "0029_section23_freeze.sql", "utf8");
const MIG_0032 = readFileSync(MIG_DIR + "0032_section27_authority_genesis.sql", "utf8");

type Client = ReturnType<typeof createClient>;
type Db = ReturnType<typeof drizzle>;
type Row = Record<string, number | string | null>;

async function q(c: Client, s: string, args?: unknown[]): Promise<Row[]> {
  return (await c.execute(args === undefined ? s : { sql: s, args: args as never })).rows as Row[];
}
async function applyMigrationFile(c: Client, file: string) {
  const sqlText = readFileSync(MIG_DIR + file, "utf8");
  const stmts = sqlText.split("--> statement-breakpoint").map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
  for (const s of stmts) await c.execute(s);
}
async function applyAll(c: Client) {
  for (const f of MIG_FILES) await applyMigrationFile(c, f);
}
async function freshDb(tag: string): Promise<{ client: Client; db: Db; store: InMemoryAuditAnchorStore }> {
  const path = `/tmp/section16-taskD-${tag}.db`;
  rmSync(path, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  await applyAll(client);
  await client.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, updated_at) VALUES (1, 1000, 1000, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  const store = new InMemoryAuditAnchorStore();
  setIntegrityAnchorStore(store);
  return { client, db, store };
}

/** Extract every CREATE TRIGGER statement (raw file chunk) from 0023+0024+0029+0032. */
function fileTriggerChunks(): Map<string, string> {
  const out = new Map<string, string>();
  for (const src of [MIG_0023, MIG_0024, MIG_0029, MIG_0032]) {
    for (const chunk of src.split("--> statement-breakpoint")) {
      const m = chunk.match(/CREATE\s+TRIGGER\s+(?:IF\s+NOT\s+EXISTS\s+)?`(\w+)`/i);
      if (m) out.set(m[1]!, chunk.trim());
    }
  }
  // §24: migration 0030 deletes pos_frz / mpos_frz. Their CREATE chunks
  // still sit in the 0029 file (historical), but they are no longer
  // part of the live inventory — drop them here so the file-derived
  // check verifies exactly the 22 triggers that must exist.
  out.delete("pos_frz");
  out.delete("mpos_frz");
  return out;
}

const fxQuote = (pair: string, price: number) => ({ instrument: pair, instrumentClass: "forex" as const, price, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" as const });
const memeQuote = (coin: string, price: number) => ({ instrument: coin, instrumentClass: "meme" as const, price, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "dexscreener" as const });

async function openHealthy(client: Client, db: Db, tag: string) {
  // §26 R25-2: council entries run as the scheduled tick in production
// (requireOwnerOrSchedule), so the harness carries the schedule caller
// proof — executeEntry now refuses an absent caller.
  const ctx = { db: () => db as never, viewer: SCHEDULE };
  const eur = await executeEntry(ctx as never, { server: "forex", decisionId: null, idempotencyKey: `${tag}-eur-1`, origin: "council", asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091, price: fxQuote("EUR/USD", 1.085), provenance: "ai" });
  if (!eur.ok) throw new Error(`healthy setup EUR open failed: ${JSON.stringify(eur)}`);
  const eurId = (eur as { positionId: number }).positionId;
  const gbp = await executeEntry(ctx as never, { server: "forex", decisionId: null, idempotencyKey: `${tag}-gbp-1`, origin: "council", asset: "GBP/USD", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: 1.3, stopLoss: 1.297, takeProfit: 1.306, price: fxQuote("GBP/USD", 1.3), provenance: "ai" });
  if (!gbp.ok) throw new Error(`healthy setup GBP open failed: ${JSON.stringify(gbp)}`);
  const gbpId = (gbp as { positionId: number }).positionId;
  const doge = await executeEntry(ctx as never, { server: "meme", decisionId: null, idempotencyKey: `${tag}-doge-1`, origin: "council", asset: "DOGE", direction: "buy", agentId: 1, agentName: "Moonshot", entryPrice: 0.05, notionalUsd: 50, quantity: 1000, stopLossPrice: 0.045, takeProfitPrice: 0.06, price: memeQuote("DOGE", 0.05), provenance: "ai" });
  if (!doge.ok) throw new Error(`healthy setup DOGE open failed: ${JSON.stringify(doge)}`);
  const dogeId = (doge as { positionId: number }).positionId;
  const settled = await settlePosition(ctx as never, "forex", eurId, 1.095, "test exit", `${tag}-settle-eur`);
  if (!settled.ok) throw new Error(`healthy setup EUR settle failed: ${JSON.stringify(settled)}`);
  return { ctx, eurId, gbpId, dogeId };
}

async function attemptFreshEntry(db: Db, tag: string) {
  // §26 R25-2: manual-origin entries carry the owner caller proof.
  const ctx = { db: () => db as never, viewer: OWNER_HUMAN };
  return executeEntry(ctx as never, { server: "forex", decisionId: null, idempotencyKey: `${tag}-attempt-1`, origin: "manual", asset: "USD/JPY", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: 150, stopLoss: 149.7, takeProfit: 150.6, price: fxQuote("USD/JPY", 150), provenance: "ai" });
}

function recreateTrigger(client: Client, name: string) {
  for (const src of [MIG_0023, MIG_0024]) {
    const stmt = src.split("--> statement-breakpoint").map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim()).find((s) => s.startsWith("CREATE TRIGGER") && s.includes(`\`${name}\``));
    if (stmt) return client.execute(stmt);
  }
  throw new Error(`trigger ${name} statement not found in 0023/0024`);
}

const hasCritical = (r: IntegrityReport, code: string) => r.discrepancies.some((d) => d.code === code && d.severity === "critical");
const hasAny = (r: IntegrityReport, code: string) => r.discrepancies.some((d) => d.code === code);

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
// §28 fixture migration: viewer admission is guard-pinned (P07C/fix2b) —
// a fabricated viewer that never passed a require* guard mints no proof
// and executeEntry/settlePosition refuse it (caller_unverified) before
// any write. Admit both viewer objects through the real guards the
// production paths run: SCHEDULE via requireOwnerOrSchedule (the tick
// guard, for council entries/settles/replays) and OWNER_HUMAN via
// requireOwnerHuman (for manual-origin entries). Same migration as
// remediation-0013c; assertions unchanged — every check now reaches the
// gate under test instead of refusing early on the caller leg.
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
requireOwnerHuman({ viewer: OWNER_HUMAN as never });
function ctxFor(db: Db, viewer?: unknown) {
  const base: Record<string, unknown> = { db: () => db as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);
const setPerm = (db: Db, viewer: unknown, key: string, enabled: boolean, reason: string) =>
  call(db, "setExecutionPermission", viewer, { key, enabled, reason });
async function auditCount(c: Client) {
  return Number((await q(c, "SELECT COUNT(*) n FROM audit_events"))[0]!.n);
}
async function permEnabled(c: Client, key: string) {
  return (await q(c, "SELECT enabled FROM execution_permissions WHERE `key` = ?", [key]))[0]?.enabled as number | undefined;
}
type Health = { integrity: { triggersOk: boolean; missingTriggers: string[]; tamperedTriggers: string[]; reconciliation: IntegrityReport } };
const getHealth = async (db: Db, viewer?: unknown) =>
  (await (Actions.getHealth.handler as (c: never, a: never) => Promise<Health>)(ctxFor(db, viewer), {}));

/** A direct SQL write that must be rejected by a guard trigger. Returns true when rejected. */
async function directWriteRejected(c: Client, sqlText: string): Promise<boolean> {
  try {
    await c.execute(sqlText);
    return false;
  } catch {
    return true;
  }
}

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
  /* ================= HASH — file-derived self-check + normalisation ================= */
  {
    const chunks = fileTriggerChunks();
    const stored = new Map<string, string>(
      ((await (async () => { const { client } = await freshDb("hash0"); const rows = await q(client, "SELECT name, sql FROM sqlite_master WHERE type='trigger'"); client.close(); return rows; })()) as Row[]).map((r) => [String(r.name), String(r.sql)]),
    );
    let fileMatch = 0;
    const fileBad: string[] = [];
    let coverageBad: string[] = [];
    for (const name of EXPECTED_TRIGGERS) {
      const want = EXPECTED_TRIGGER_BODY_HASHES[name];
      if (want === undefined || want.length !== 64) { coverageBad.push(name); continue; }
      const chunk = chunks.get(name);
      if (!chunk) { fileBad.push(`${name}:no-file-chunk`); continue; }
      if (hashTriggerSql(chunk) === want) fileMatch++;
      else fileBad.push(`${name}:file-hash-mismatch`);
      if (stored.get(name) !== undefined && hashTriggerSql(stored.get(name)!) !== want) fileBad.push(`${name}:stored-hash-mismatch`);
    }
    const extraHashes = Object.keys(EXPECTED_TRIGGER_BODY_HASHES).filter((k) => !EXPECTED_TRIGGERS.includes(k));
    check("S16-D-01", "HASH", "file-derived self-check: all 30 migration-file trigger bodies hash to EXPECTED_TRIGGER_BODY_HASHES, every expected trigger has a 64-char hash, and stored bodies match too (§24: pos_frz/mpos_frz deleted by 0030, no longer inventoried; §27: 0032 adds 8 authority guards)",
      fileMatch === 30 && fileBad.length === 0 && coverageBad.length === 0 && extraHashes.length === 0 && chunks.size === 30,
      `fileMatch=${fileMatch}/30 bad=${JSON.stringify(fileBad)} coverageBad=${JSON.stringify(coverageBad)} extraHashes=${JSON.stringify(extraHashes)} fileChunks=${chunks.size}`);
  }
  {
    const a = "CREATE TRIGGER IF NOT EXISTS `led_g_ins` BEFORE INSERT ON `exposure_ledger` BEGIN SELECT 1; END;";
    const b = "create trigger `led_g_ins` before insert on `exposure_ledger` begin select 1; end";
    const c = "CREATE TRIGGER `led_g_ins` BEFORE INSERT ON `exposure_ledger` BEGIN\n-- a comment line\n  SELECT   1 ;\nEND";
    const normOk = normalizeTriggerSql(a) === normalizeTriggerSql(b) && normalizeTriggerSql(a) === normalizeTriggerSql(c) && hashTriggerSql(a) === hashTriggerSql(b);
    // A semantic change must hash differently: WHEN 1=0, and a changed literal.
    const d = a.replace("SELECT 1", "SELECT 2");
    const e = "CREATE TRIGGER `pos_ins` AFTER INSERT ON `positions` WHEN NEW.`status` = 'open' BEGIN SELECT 1; END";
    const f = "CREATE TRIGGER `pos_ins` AFTER INSERT ON `positions` WHEN 1 = 0 BEGIN SELECT 1; END";
    check("S16-D-02", "HASH", "normalisation: IF NOT EXISTS / case / whitespace / trailing semicolon / -- comments are ignored, but a changed literal or WHEN clause hashes differently",
      normOk && hashTriggerSql(a) !== hashTriggerSql(d) && hashTriggerSql(e) !== hashTriggerSql(f),
      `normOk=${normOk} literalDiffers=${hashTriggerSql(a) !== hashTriggerSql(d)} whenDiffers=${hashTriggerSql(e) !== hashTriggerSql(f)}`);
  }

  /* ================= DROP — trigger missing blocks owner actions ================= */
  {
    const { client, db } = await freshDb("drop1");
    const book = await openHealthy(client, db, "drop1");
    await client.execute("DROP TRIGGER led_g_ins");
    const inv = await checkTriggerInventory(db as never);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "drop1");
    const beforePerm = await permEnabled(client, "rules_only");
    const beforeAudit = await auditCount(client);
    let ownerThrew = false;
    let ownerErr = "";
    try {
      await setPerm(db, OWNER_HUMAN, "rules_only", true, "s16-d-03 owner attempt while led_g_ins missing");
    } catch (e) { ownerThrew = true; ownerErr = e instanceof Error ? e.message : String(e); }
    const afterPerm = await permEnabled(client, "rules_only");
    const afterAudit = await auditCount(client);
    check("S16-D-03", "DROP", "FIXED: while led_g_ins is missing, inventory flags it, entries are refused, and the owner permission change is refused BEFORE any mutation (row + audit log unchanged)",
      inv.ok === false && inv.missing.includes("led_g_ins") && hasCritical(r, "trigger-missing") && entry.ok === false && (entry as { reason: string }).reason.includes("trigger-missing")
      && ownerThrew && ownerErr.includes("guard inventory failed") && afterPerm === beforePerm && afterAudit === beforeAudit,
      `missing=${JSON.stringify(inv.missing)} entryReason=${(entry as { reason: string }).reason?.slice(0, 80)} ownerThrew=${ownerThrew} ownerErr=${ownerErr.slice(0, 100)} permBefore=${beforePerm} permAfter=${afterPerm} auditBefore=${beforeAudit} auditAfter=${afterAudit}`);
    void book;
    client.close();
  }

  /* ================= REPLACE — permissive same-name trigger ================= */
  {
    const { client, db } = await freshDb("repl1");
    await openHealthy(client, db, "repl1");
    // Replace the UPDATE guard (led_g_upd) with a no-op: the UPDATE
    // below is the guarded write for this trigger. (Replacing led_g_ins
    // instead would prove nothing by INSERT: exposure_ledger holds one
    // row per server, so any INSERT fails on the PRIMARY KEY whether
    // the guard is there or not.)
    await client.execute("DROP TRIGGER led_g_upd");
    await client.execute("CREATE TRIGGER led_g_upd BEFORE UPDATE ON `exposure_ledger` BEGIN SELECT 1; END");
    const inv = await checkTriggerInventory(db as never);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "repl1");
    let ownerThrew = false;
    try { await setPerm(db, OWNER_HUMAN, "rules_only", true, "s16-d-04 owner attempt while led_g_upd replaced"); } catch { ownerThrew = true; }
    // The replacement is genuinely permissive: a direct ledger UPDATE now SUCCEEDS.
    const forgedWriteSucceeded = !(await directWriteRejected(client, "UPDATE exposure_ledger SET total_notional_usd = total_notional_usd + 5000 WHERE server='forex'"));
    // Undo the forged write while the no-op is still in place, restore the real trigger, prove recovery.
    await client.execute("UPDATE exposure_ledger SET total_notional_usd = total_notional_usd - 5000 WHERE server='forex'");
    await client.execute("DROP TRIGGER led_g_upd");
    await recreateTrigger(client, "led_g_upd");
    const invAfter = await checkTriggerInventory(db as never);
    const entryAfter = await attemptFreshEntry(db, "repl1b");
    check("S16-D-04", "REPLACE", "FIXED: a same-name permissive led_g_upd passes the NAME inventory but is flagged tampered by body hash; entries + owner action refused; the guarded write succeeds while replaced (detection, not prevention); restoring the real trigger recovers",
      inv.missing.length === 0 && inv.tampered.includes("led_g_upd") && inv.ok === false && hasCritical(r, "trigger-tampered")
      && entry.ok === false && (entry as { reason: string }).reason.includes("trigger-tampered") && ownerThrew === true
      && forgedWriteSucceeded === true && invAfter.ok === true && entryAfter.ok === true,
      `missing=${JSON.stringify(inv.missing)} tampered=${JSON.stringify(inv.tampered)} entryReason=${(entry as { reason: string }).reason?.slice(0, 80)} ownerThrew=${ownerThrew} forgedWriteSucceeded=${forgedWriteSucceeded} invAfterOk=${invAfter.ok} entryAfterOk=${entryAfter.ok}`);
    client.close();
  }

  /* ================= REPLACE — WHEN-clause forgery on pos_ins ================= */
  {
    const { client, db } = await freshDb("when1");
    await openHealthy(client, db, "when1");
    const chunks = fileTriggerChunks();
    const forged = chunks.get("pos_ins")!.replace("WHEN NEW.`status` = 'open'", "WHEN 1 = 0");
    if (forged === chunks.get("pos_ins")) throw new Error("S16-D-05 setup: WHEN clause not found in pos_ins file chunk");
    await client.execute("DROP TRIGGER pos_ins");
    await client.execute(forged);
    const inv = await checkTriggerInventory(db as never);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "when1");
    // The forgery is effective: a direct open-position insert no longer maintains the ledger.
    const before = (await q(client, "SELECT open_count, total_lots FROM exposure_ledger WHERE server='forex'"))[0]!;
    await client.execute("INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES ('Jarvis','AUD/USD','buy',0.1,0.65,'open','when1-direct-1','council',unixepoch('now')*1000)");
    const after = (await q(client, "SELECT open_count, total_lots FROM exposure_ledger WHERE server='forex'"))[0]!;
    const ledgerUnmoved = before.open_count === after.open_count && before.total_lots === after.total_lots;
    const ledgers = await verifyLedgerConsistency(db as never);
    check("S16-D-05", "REPLACE", "FIXED: a WHEN 1=0 forgery of pos_ins is flagged trigger-tampered and blocks entries; the forged trigger really stops maintaining the ledger (direct insert leaves it unmoved, recompute mismatch follows)",
      inv.tampered.includes("pos_ins") && hasCritical(r, "trigger-tampered") && entry.ok === false && (entry as { reason: string }).reason.includes("trigger-tampered")
      && ledgerUnmoved === true && ledgers.ok === false,
      `tampered=${JSON.stringify(inv.tampered)} ledgerBefore=${JSON.stringify(before)} ledgerAfter=${JSON.stringify(after)} recomputeOk=${ledgers.ok} mismatches=${ledgers.mismatches.length}`);
    client.close();
  }

  /* ================= DROP — unique index ================= */
  {
    const { client, db } = await freshDb("idx1");
    await openHealthy(client, db, "idx1");
    const idxSql = String((await q(client, "SELECT sql FROM sqlite_master WHERE type='index' AND name='positions_open_asset_unique'"))[0]!.sql);
    await client.execute("DROP INDEX positions_open_asset_unique");
    const inv = await checkIndexInventory(db as never);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "idx1");
    let ownerThrew = false;
    try { await setPerm(db, OWNER_HUMAN, "rules_only", true, "s16-d-06 owner attempt while index missing"); } catch { ownerThrew = true; }
    // Prevention is gone: a duplicate open position for an already-open asset now inserts.
    let dupSucceeded = false;
    try {
      await client.execute("INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES ('Jarvis','GBP/USD','buy',0.1,1.3,'open','idx1-dup-1','council',unixepoch('now')*1000)");
      dupSucceeded = true;
    } catch { dupSucceeded = false; }
    await client.execute("DELETE FROM positions WHERE idempotency_key='idx1-dup-1'");
    await client.execute(idxSql);
    const invAfter = await checkIndexInventory(db as never);
    check("S16-D-06", "DROP", "FIXED: dropping positions_open_asset_unique is flagged, blocks entries AND owner actions; the duplicate open insert succeeds while it is missing (detection, not prevention); recreating the index recovers",
      inv.ok === false && inv.missing.includes("positions_open_asset_unique") && hasCritical(r, "unique-index-missing")
      && entry.ok === false && (entry as { reason: string }).reason.includes("unique-index-missing") && ownerThrew === true
      && dupSucceeded === true && invAfter.ok === true,
      `missing=${JSON.stringify(inv.missing)} ownerThrew=${ownerThrew} dupSucceeded=${dupSucceeded} invAfterOk=${invAfter.ok}`);
    client.close();
  }

  /* ================= DROP — whole tables ================= */
  {
    const { client, db } = await freshDb("tbl1");
    const book = await openHealthy(client, db, "tbl1");
    await client.execute("DROP TABLE exposure_ledger");
    const entry = await attemptFreshEntry(db, "tbl1");
    // The settlement opt-out cannot help here: settlePosition's batch
    // references exposure_ledger, so even the meme settlement throws
    // SQLITE_ERROR "no such table" — louder than the missing-trigger
    // case (S16-D-11), where the table exists and settlement succeeds.
    // That throw is the pre-existing settlement implementation, not
    // the Task D gate (the gate itself is skipped for settlement).
    let settleThrew = false;
    let settleErr = "";
    try {
      await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "meme", book.dogeId, 0.055, "test exit", "tbl1-settle-doge");
    } catch (e) { settleThrew = true; settleErr = e instanceof Error ? e.message : String(e); }
    check("S16-D-07a", "DROP", "DROP TABLE exposure_ledger: fresh entries are refused fail-closed (its triggers drop with it, so the inventory gate fires); settlement cannot run at all — its batch references the missing table and throws, which is louder than the missing-trigger case where settlement succeeds",
      entry.ok === false && settleThrew === true && /no such table: .*exposure_ledger/i.test(settleErr),
      `entryOk=${entry.ok} entryReason=${(entry as { reason: string }).reason?.slice(0, 100)} settleThrew=${settleThrew} settleErr=${settleErr.slice(0, 100)}`);
    client.close();
  }
  {
    const { client, db } = await freshDb("tbl2");
    await openHealthy(client, db, "tbl2");
    await client.execute("DROP TABLE audit_events");
    let threw = false;
    let rootMsg = "";
    try { await attemptFreshEntry(db, "tbl2"); } catch (e) {
      threw = true;
      let cur: unknown = e;
      for (let i = 0; i < 5 && cur instanceof Error && (cur as { cause?: unknown }).cause instanceof Error; i++) cur = (cur as { cause: unknown }).cause;
      rootMsg = cur instanceof Error ? cur.message : String(cur);
    }
    check("S16-D-07b", "DROP", "RESIDUAL (pre-existing, not introduced by Task D): DROP TABLE audit_events makes a fresh entry THROW instead of returning a clean refusal — the chain check selects from the missing table before the gate can answer",
      threw === true && /no such table: audit_events/i.test(rootMsg),
      `threw=${threw} rootCause=${rootMsg.slice(0, 120)}`);
    client.close();
  }

  /* ================= REPLAY — 0024 no-op, 0016 loud failure ================= */
  {
    const { client, db } = await freshDb("rep24");
    await openHealthy(client, db, "rep24");
    const before = await checkTriggerInventory(db as never);
    const permBefore = await permEnabled(client, "rules_only");
    let replayThrew = false;
    try { await applyMigrationFile(client, "0024_remediation_permission_authority.sql"); } catch { replayThrew = true; }
    const after = await checkTriggerInventory(db as never);
    const entry = await attemptFreshEntry(db, "rep24");
    check("S16-D-08", "REPLAY", "migration 0024 re-applies as a no-op: no throw, all 22 trigger bodies still hash identically, permission rows unchanged, entries still work (§24: pos_frz/mpos_frz deleted by 0030)",
      replayThrew === false && before.ok === true && after.ok === true && after.tampered.length === 0 && (await permEnabled(client, "rules_only")) === permBefore && entry.ok === true,
      `replayThrew=${replayThrew} beforeOk=${before.ok} afterOk=${after.ok} tampered=${JSON.stringify(after.tampered)} entryOk=${entry.ok}`);
    client.close();
  }
  {
    const { client, db } = await freshDb("rep16");
    await openHealthy(client, db, "rep16");
    let replayThrew = false;
    let errMsg = "";
    try { await applyMigrationFile(client, "0016_remediation_exposure_audit_settlement.sql"); } catch (e) { replayThrew = true; errMsg = e instanceof Error ? e.message : String(e); }
    const invAfter = await checkTriggerInventory(db as never);
    const entry = await attemptFreshEntry(db, "rep16");
    const chainBroken = await verifyAuditChain(db as never);
    check("S16-D-09", "REPLAY", "migration 0016 re-apply fails LOUDLY at its first statement (CREATE TABLE exposure_ledger already exists) and applies nothing: hashes intact, chain intact, entries still work",
      replayThrew === true && /already exists/i.test(errMsg) && invAfter.ok === true && invAfter.tampered.length === 0 && entry.ok === true && chainBroken === null,
      `replayThrew=${replayThrew} err=${errMsg.slice(0, 100)} invOk=${invAfter.ok} entryOk=${entry.ok} chainBroken=${chainBroken}`);
    client.close();
  }

  /* ================= DIRECT WRITES — rejected while guards intact ================= */
  {
    const { client, db } = await freshDb("dir1");
    await openHealthy(client, db, "dir1");
    const cases: [string, string][] = [
      ["exposure_ledger UPDATE", "UPDATE exposure_ledger SET total_notional_usd = total_notional_usd + 1 WHERE server='forex'"],
      ["exposure_ledger DELETE", "DELETE FROM exposure_ledger WHERE server='forex'"],
      ["audit_events UPDATE", "UPDATE audit_events SET after_json='{}' WHERE seq=2"],
      ["audit_events DELETE", "DELETE FROM audit_events WHERE seq=2"],
      ["execution_permissions UPDATE", "UPDATE execution_permissions SET enabled=1 WHERE `key`='rules_only'"],
    ];
    const rejected: string[] = [];
    const allowed: string[] = [];
    for (const [name, sqlText] of cases) {
      if (await directWriteRejected(client, sqlText)) rejected.push(name);
      else allowed.push(name);
    }
    const r = await verifyFullIntegrity(db);
    check("S16-D-10", "DIRECT", "with guards intact, every direct write (ledger update/delete, audit update/delete, permission flip) is rejected by a trigger — prevention holds here",
      allowed.length === 0 && r.ok === true,
      `rejected=${rejected.length}/5 allowed=${JSON.stringify(allowed)} integrityOk=${r.ok}`);
    client.close();
  }
  {
    // D-10b — the permit row is the ONE unguarded write: no trigger
    // exists on ledger_permit (0023 guards the ledgers, not the permit
    // that gates them). Flipping flag=1 succeeds — but it buys the
    // attacker nothing: the ledger guards are VALUE-verifying, not
    // permit-only, so a forged value is still rejected while flag=1,
    // and the stuck flag is itself a Critical discrepancy
    // (ledger-permit-flag, GB-08) that blocks entries until restored.
    const { client, db } = await freshDb("dir2");
    await openHealthy(client, db, "dir2");
    const flipSucceeded = !(await directWriteRejected(client, "UPDATE ledger_permit SET flag=1"));
    const flagNow = Number((await q(client, "SELECT flag FROM ledger_permit"))[0]!.flag);
    const rStuck = await verifyFullIntegrity(db);
    const entryStuck = await attemptFreshEntry(db, "dir2");
    const forgedWhileOpen = !(await directWriteRejected(client, "UPDATE exposure_ledger SET total_notional_usd = total_notional_usd + 5000 WHERE server='forex'"));
    await client.execute("UPDATE ledger_permit SET flag=0");
    const rRestored = await verifyFullIntegrity(db);
    const entryRestored = await attemptFreshEntry(db, "dir2b");
    check("S16-D-10b", "DIRECT", "GAP (unprevented, harmless, detected): flipping ledger_permit flag=1 succeeds — no guard trigger exists on the permit row — but the ledger guards are value-verifying, so a forged value is STILL rejected while the flag is open; the stuck flag is Critical (ledger-permit-flag) and blocks entries until restored",
      flipSucceeded === true && flagNow === 1 && hasCritical(rStuck, "ledger-permit-flag") && entryStuck.ok === false
      && forgedWhileOpen === false && rRestored.ok === true && entryRestored.ok === true,
      `flipSucceeded=${flipSucceeded} flag=${flagNow} stuckCritical=${hasCritical(rStuck, "ledger-permit-flag")} entryStuckOk=${entryStuck.ok} forgedWhileOpen=${forgedWhileOpen} restoredOk=${rRestored.ok} entryRestoredOk=${entryRestored.ok}`);
    client.close();
  }

  /* ================= SETTLEMENT OPT-OUT — missing and tampered ================= */
  {
    const { client, db } = await freshDb("set1");
    const book = await openHealthy(client, db, "set1");
    await client.execute("DROP TRIGGER led_g_upd");
    const entry = await attemptFreshEntry(db, "set1");
    const settled = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", book.gbpId, 1.31, "test exit", "set1-settle-gbp");
    let ownerThrew = false;
    try { await setPerm(db, OWNER_HUMAN, "rules_only", true, "s16-d-11 owner attempt while trigger missing"); } catch { ownerThrew = true; }
    check("S16-D-11", "SETTLE", "TR-04/GB design preserved under the new gate: while led_g_upd is missing, fresh entries AND owner actions are refused, but settlement still succeeds (closing reduces exposure)",
      entry.ok === false && settled.ok === true && ownerThrew === true,
      `entryOk=${entry.ok} settleOk=${settled.ok} ownerThrew=${ownerThrew}`);
    client.close();
  }
  {
    const { client, db } = await freshDb("set2");
    const book = await openHealthy(client, db, "set2");
    await client.execute("DROP TRIGGER led_g_ins");
    await client.execute("CREATE TRIGGER led_g_ins BEFORE INSERT ON `exposure_ledger` BEGIN SELECT 1; END");
    const entry = await attemptFreshEntry(db, "set2");
    const settled = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", book.gbpId, 1.31, "test exit", "set2-settle-gbp");
    check("S16-D-12", "SETTLE", "settlement opt-out also covers a TAMPERED (replaced) trigger: entry refused with trigger-tampered, settlement still succeeds",
      entry.ok === false && (entry as { reason: string }).reason.includes("trigger-tampered") && settled.ok === true,
      `entryReason=${(entry as { reason: string }).reason?.slice(0, 80)} settleOk=${settled.ok}`);
    client.close();
  }

  /* ================= BENIGN RE-CREATE + EXTRA TRIGGER + HEALTH ================= */
  {
    const { client, db } = await freshDb("ben1");
    await openHealthy(client, db, "ben1");
    const stored = String((await q(client, "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='led_g_ins'"))[0]!.sql);
    const mangled = stored.replace(/ /g, "   \n\t ").replace("BEGIN", "-- injected comment\nBEGIN");
    await client.execute("DROP TRIGGER led_g_ins");
    await client.execute(mangled);
    const inv = await checkTriggerInventory(db as never);
    const entry = await attemptFreshEntry(db, "ben1");
    check("S16-D-13", "HASH", "benign re-create: a whitespace-mangled, comment-injected led_g_ins hashes identically — inventory ok, no tampered flag, entries work (no false positive)",
      inv.ok === true && inv.tampered.length === 0 && entry.ok === true,
      `invOk=${inv.ok} tampered=${JSON.stringify(inv.tampered)} entryOk=${entry.ok}`);
    client.close();
  }
  {
    const { client, db } = await freshDb("ext1");
    await openHealthy(client, db, "ext1");
    await client.execute("CREATE TRIGGER s16_probe AFTER INSERT ON `positions` BEGIN SELECT 1; END");
    const inv = await checkTriggerInventory(db as never);
    const r = await verifyFullIntegrity(db);
    const posBefore = Number((await q(client, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    const entry = await attemptFreshEntry(db, "ext1");
    const posAfterRefusal = Number((await q(client, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    // §28 latent-drift update (RT-D09 foreign-trigger inventory,
    // 109b33b): the policy this check originally pinned — extra trigger
    // warned (trigger-extra) but entries NOT blocked — was deliberately
    // replaced by fail-closed refusal: a foreign trigger planted between
    // mutations refuses every mutation rather than letting a planted
    // chain fire inside it (protective paths drop it instead). Assert
    // the new policy at equal-or-stronger strength: still listed +
    // warned, entry now REFUSED naming the foreign trigger, no position
    // created, and dropping the probe restores entries (discrimination,
    // not a permanent wedge).
    await client.execute("DROP TRIGGER s16_probe");
    const entryAfterDrop = await attemptFreshEntry(db, "ext1b"); // fresh key: the refused attempt may have recorded ext1-attempt-1
    check("S16-D-14", "EXTRA", "an unexpected extra trigger is listed and warned (trigger-extra) and, per §28 RT-D09, BLOCKS entries fail-closed (foreign-trigger refusal, no position created) until removed — dropping it restores entries",
      inv.ok === true && inv.extra.includes("s16_probe") && hasAny(r, "trigger-extra") && r.discrepancies.find((d) => d.code === "trigger-extra")?.severity === "warning"
      && entry.ok === false && (entry as { reason: string }).reason.includes("foreign trigger") && (entry as { reason: string }).reason.includes("s16_probe")
      && posAfterRefusal === posBefore && entryAfterDrop.ok === true,
      `extra=${JSON.stringify(inv.extra)} invOk=${inv.ok} entryOk=${entry.ok} entryReason=${(entry as { reason?: string }).reason?.slice(0, 140)} pos=${posBefore}->${posAfterRefusal} afterDropOk=${entryAfterDrop.ok}`);
    client.close();
  }
  {
    const { client, db } = await freshDb("hea1");
    await openHealthy(client, db, "hea1");
    await client.execute("DROP TRIGGER led_g_ins");
    await client.execute("CREATE TRIGGER led_g_ins BEFORE INSERT ON `exposure_ledger` BEGIN SELECT 1; END");
    const h = await getHealth(db, OWNER_HUMAN);
    check("S16-D-15", "HEALTH", "getHealth surfaces a replaced trigger: reconciliation carries critical trigger-tampered and integrity.tamperedTriggers lists it",
      h.integrity.triggersOk === false && h.integrity.tamperedTriggers.includes("led_g_ins") && hasCritical(h.integrity.reconciliation, "trigger-tampered"),
      `triggersOk=${h.integrity.triggersOk} tampered=${JSON.stringify(h.integrity.tamperedTriggers)}`);
    client.close();
  }

  /* ================= REPLAY — 0023 on a POPULATED db (partial replay) ================= */
  {
    const { client, db } = await freshDb("rep23");
    const book = await openHealthy(client, db, "rep23");
    const snap = async () => JSON.stringify({
      pos: await q(client, "SELECT * FROM positions ORDER BY id"),
      mpos: await q(client, "SELECT * FROM meme_positions ORDER BY id"),
      led: await q(client, "SELECT * FROM exposure_ledger ORDER BY server"),
      cur: await q(client, "SELECT * FROM currency_exposure_ledger ORDER BY server, currency"),
      acct: await q(client, "SELECT balance, starting_balance FROM account WHERE id=1"),
      macct: await q(client, "SELECT balance, starting_balance FROM meme_account WHERE id=1"),
      auditN: await auditCount(client),
    });
    const before = await snap();
    const chainBefore = await verifyAuditChain(db as never);
    let replayThrew = false;
    let errMsg = "";
    try { await applyMigrationFile(client, "0023_remediation_db_invariants.sql"); } catch (e) { replayThrew = true; errMsg = e instanceof Error ? e.message : String(e); }
    const after = await snap();
    const invAfter = await checkTriggerInventory(db as never);
    const chainAfter = await verifyAuditChain(db as never);
    const entry = await attemptFreshEntry(db, "rep23");
    check("S16-D-16", "REPLAY", "0023 re-apply on a POPULATED db is a PARTIAL replay, not a no-op: it drops 14 guards, rebuilds both position tables and recreates 16 triggers, then fails at statement 51 (aud_g_upd already exists — the replay never drops the two 0023 audit guards). Post-failure state is still intact: all 22 bodies hash, positions/ledgers/balances/audit unchanged, chain intact, entries work — but any write landing mid-replay ran unguarded. §24: the replay no longer drops any enforced entry backstop (pos_frz/mpos_frz deleted by 0030; enforcement is in-transaction in the MutationService — S24-04 proves entries still refuse while frozen after this replay)",
      replayThrew === true && /trigger `aud_g_upd` already exists/i.test(errMsg) && invAfter.ok === true && invAfter.tampered.length === 0
      && before === after && chainBefore === null && chainAfter === null && entry.ok === true,
      `replayThrew=${replayThrew} err=${errMsg.slice(0, 90)} invOk=${invAfter.ok} snapIdentical=${before === after} chainBefore=${chainBefore} chainAfter=${chainAfter} entryOk=${entry.ok}`);
    void book;
    client.close();
  }

  /* ================= PRAGMA — CHECK-only caps are bypassable and undetected ================= */
  {
    const { client, db } = await freshDb("prg1");
    await openHealthy(client, db, "prg1");
    let offRejected = false;
    try {
      await client.execute("INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES ('Jarvis','AUD/USD','buy',0.5,0.65,'open','prg1-off-1','council',unixepoch('now')*1000)");
    } catch (e) { offRejected = /CHECK constraint failed/i.test(e instanceof Error ? e.message : String(e)); }
    await client.execute("PRAGMA ignore_check_constraints = ON");
    await client.execute("INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES ('Jarvis','AUD/USD','buy',0.5,0.65,'open','prg1-on-1','council',unixepoch('now')*1000)");
    await client.execute("PRAGMA ignore_check_constraints = OFF");
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "prg1");
    check("S16-D-17", "PRAGMA", "RESIDUAL: PRAGMA ignore_check_constraints bypasses the CHECK-only D-4 per-position cap (lot_size 0.5 > 0.3) on that connection — the pragma is per-connection and does not disable triggers (pos_ins still maintained the ledger) — and verification does NOT catch it: the oversized row is only a position-unverifiable WARNING and the recompute agrees with the ledger",
      offRejected === true && r.ok === true && hasAny(r, "position-unverifiable") && !hasCritical(r, "position-field-mismatch") && entry.ok === true,
      `offRejected=${offRejected} integrityOk=${r.ok} codes=${JSON.stringify(r.discrepancies.map((d) => `${d.code}:${d.severity}`))} entryOk=${entry.ok}`);
    client.close();
  }

  /* ================= SUMMARY ================= */
  const sqliteVersion = ((await q((await freshDb("ver")).client, "SELECT sqlite_version() AS v"))[0]!.v as string);
  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass);
  const byGroup = new Map<string, { pass: number; fail: number }>();
  for (const r of results) {
    const g = byGroup.get(r.group) ?? { pass: 0, fail: 0 };
    if (r.pass) g.pass++; else g.fail++;
    byGroup.set(r.group, g);
  }
  console.log(`\n==== section16-taskD: ${passed}/${results.length} PASS ====`);
  for (const [g, c] of [...byGroup.entries()].sort()) console.log(`  ${g}: ${c.pass} pass / ${c.fail} fail`);
  if (failed.length) { console.log("FAILURES:"); for (const r of failed) console.log(`  ${r.id} ${r.title} :: ${r.detail}`); }
  const evidence = {
    suite: "section16-taskD",
    task: "Section 16 Task D — schema-tampering adversarial tests (body-hash tripwire + inventory gate)",
    bun: Bun.version,
    sqlite: sqliteVersion,
    total: results.length,
    passed,
    failed: failed.length,
    groups: Object.fromEntries(byGroup),
    results,
  };
  writeFileSync(new URL("../../evidence/test-section16-taskD-evidence.json", import.meta.url).pathname, JSON.stringify(evidence, null, 2));
  console.log("evidence: ../../../evidence/test-section16-taskD-evidence.json");
  if (failed.length) process.exit(1);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
