/**
 * Section 14 Task 4 — Permission and integrity adversarial REGRESSION.
 * Runs ONLY against fresh temp databases built from all migrations in drizzle/.
 * Never touches production. Run with Bun from the repo copy root:
 *   bun tests/section14-t4.test.ts
 *
 * Reruns the §12/§13 suites' claims against the CURRENT tree (their own
 * rerun counts are in evidence/section14-t4-adversarial-regression.md)
 * and adds NEW attacks where the prior suites have gaps:
 *  P-*  12A-35 variants: migration replay, stale permit (crash residue),
 *       permission change via reset paths, crash between audit event and
 *       permission row write, unguarded audit INSERT.
 *  FG-* forgery ladder, extended: hash-correct forgery + anchor (does the
 *       anchor save it? does getHealth bless it by advancing?), file
 *       anchor across restart, hash-correct chain RELINK after deleting a
 *       position_opened event, full consistent deletion (position + audit
 *       event + request row) under a stale vs fresh anchor.
 *  TR-* DROP TRIGGER matrix: EVERY guard trigger in turn — detected by
 *       inventory + entry gate? is the guarded write actually possible
 *       while it is missing? is the forgery detected after the trigger
 *       is restored? Plus dropped UNIQUE INDEXES (not in any inventory).
 *  CT-* consistent source+derived tampering: position + audit afterJson +
 *       request row, naive / hash-fixed / full-relink, with and without
 *       an anchor store (in-memory vs file, across restart).
 *  ST-* settlement replay / duplicate settlement / double credit.
 *  RS-* reset and archive recovery (real actions, failure injection,
 *       restart between archive and delete).
 *  GB-* entry-blocking matrix: EVERY critical code from
 *       verifyFullIntegrity must refuse new entries; settlement must NOT
 *       be gated; idempotency replay must still return the original.
 *  FI-* failure injection between permit+1/permit-1, between audit event
 *       and permission row write (compensating event, real action), and
 *       between position insert and its audit event.
 *
 * Checks are named S14-*. A check whose title starts "RESIDUAL:" asserts
 * an attack that is PROVEN UNDETECTED (the expected outcome is the
 * undetected state — the check passes when the residual reproduces, and
 * the evidence file records it as open). A check titled "FIXED:" asserts
 * behaviour that was a gap before this task's code fixes and is now
 * detected/blocked; the pre-fix failures are recorded in the evidence
 * file. Bun 1.4.4 (installed); the programme pins 1.3.10 but no 1.3.10
 * binary exists in this environment.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import {
  executeEntry, settlePosition, writeAuditEvent, setIntegrityAnchorStore,
  setAuditAnchorGate, verifyAuditChain, sha256Hex, isRulesOnlyAuthorised,
} from "../server/src/execution";
import { verifyPermissionState } from "../server/src/permissionVerify";
import {
  verifyFullIntegrity, anchorAuditHead, checkTriggerInventory,
  checkIndexInventory, EXPECTED_TRIGGERS, EXPECTED_UNIQUE_INDEXES,
  verifyAuditAgainstAnchor,
  InMemoryAuditAnchorStore, type IntegrityReport,
} from "../server/src/ledgerVerify";
import { FileAuditAnchorStore } from "../server/src/auditAnchor";
import { AuthorizationError, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";

const results: { id: string; group: string; title: string; pass: boolean; detail: string }[] = [];
function check(id: string, group: string, title: string, pass: boolean, detail = "") {
  results.push({ id, group, title, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} ${detail}`);
}

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const MIG_0023 = readFileSync(MIG_DIR + "0023_remediation_db_invariants.sql", "utf8");
const MIG_0024 = readFileSync(MIG_DIR + "0024_remediation_permission_authority.sql", "utf8");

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
  const path = `/tmp/section14-t4-${tag}.db`;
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
  return { ctx, eurId, gbpId, dogeId, eurPnl: (settled as { pnl: number }).pnl, eurSettlementId: (settled as { settlementId: string }).settlementId };
}

async function attemptFreshEntry(db: Db, tag: string, server: "forex" | "meme" = "forex") {
  // §26 R25-2: manual-origin entries carry the owner caller proof.
  const ctx = { db: () => db as never, viewer: OWNER_HUMAN };
  if (server === "forex") {
    return executeEntry(ctx as never, { server: "forex", decisionId: null, idempotencyKey: `${tag}-attempt-1`, origin: "manual", asset: "USD/JPY", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: 150, stopLoss: 149.7, takeProfit: 150.6, price: fxQuote("USD/JPY", 150), provenance: "ai" });
  }
  return executeEntry(ctx as never, { server: "meme", decisionId: null, idempotencyKey: `${tag}-attempt-1`, origin: "manual", asset: "SHIB", direction: "buy", agentId: 1, agentName: "Moonshot", entryPrice: 0.00002, notionalUsd: 50, quantity: 2500000, stopLossPrice: 0.000018, takeProfitPrice: 0.000024, price: memeQuote("SHIB", 0.00002), provenance: "ai" });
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
async function permRow(c: Client, key: string) {
  return (await q(c, "SELECT * FROM execution_permissions WHERE `key` = ?", [key]))[0] ?? null;
}
async function permitFlag(c: Client) {
  return ((await q(c, "SELECT flag FROM permission_permit"))[0]?.flag as number | undefined) ?? -1;
}
type Health = { integrity: { permissionsOk: boolean; permissionMismatches: number; permissionDetail: string | null; triggersOk: boolean; ledgersOk: boolean; auditAnchor: string; auditDetail: string | null; reconciliation: IntegrityReport } };
const getHealth = async (db: Db, viewer?: unknown) =>
  (await (Actions.getHealth.handler as (c: never, a: never) => Promise<Health>)(ctxFor(db, viewer), {}));

/** Forge a hash-correct (correctHash=true) or wrong-hash
 * (correctHash=false) execution_permission_set audit event, chaining
 * from the real head — same helper shape as 0013a. */
async function forgePermissionEvent(c: Client, enabled: number, correctHash: boolean) {
  const head = (await q(c, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0]!;
  const seq = (head.seq as number) + 1;
  const prevHash = head.hash as string;
  const actor = "forged-actor";
  const beforeJson = JSON.stringify({ key: "rules_only", enabled: 0, actor: "", reason: "seeded disabled" });
  const afterJson = JSON.stringify({ key: "rules_only", enabled, reason: "forged enablement" });
  const hash = correctHash
    ? sha256Hex(`${prevHash}|${seq}|${actor}|execution_permission_set|execution_permissions||${beforeJson}|${afterJson}`)
    : "deadbeef".repeat(8);
  await c.execute({ sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?, ?, 'execution_permission_set', 'execution_permissions', NULL, ?, ?, ?, ?, unixepoch('now')*1000)", args: [seq, actor, beforeJson, afterJson, prevHash, hash] });
  return seq;
}

/** Hash-correct chain relink from seq `fromSeq` onward: recompute
 * prev_hash/hash for every audit row with seq >= fromSeq, in seq order.
 * Requires aud_g_upd already dropped. Returns the new head hash. */
async function relinkChainFrom(c: Client, fromSeq: number): Promise<string> {
  const rows = await q(c, "SELECT seq, actor, action, entity, entity_id, before_json, after_json FROM audit_events WHERE seq >= ? ORDER BY seq ASC", [fromSeq]);
  let prev = "";
  if (fromSeq > 1) {
    const prior = (await q(c, "SELECT hash FROM audit_events WHERE seq = ?", [fromSeq - 1]))[0];
    prev = String(prior?.hash ?? "");
  } else if (rows[0]?.seq === 1) {
    // Genesis row keeps its identity hash.
    prev = "GENESIS";
    await c.execute({ sql: "UPDATE audit_events SET prev_hash = '', hash = 'GENESIS' WHERE seq = 1", args: [] });
    rows.shift();
  }
  for (const r of rows) {
    const hash = sha256Hex(`${prev}|${r.seq}|${r.actor}|${r.action}|${r.entity}|${r.entity_id ?? ""}|${r.before_json}|${r.after_json}`);
    await c.execute({ sql: "UPDATE audit_events SET prev_hash = ?, hash = ? WHERE seq = ?", args: [prev, hash, r.seq] });
    prev = hash;
  }
  return prev;
}

async function main() {
  // Merge M4 (§27 fail-closed default, W4): this suite runs unconfigured on
  // disposable DBs — a local-only harness. Without this the fail-closed
  // default refuses the suite's mutations at the authority leg. The opt-in
  // restores exactly the pre-W4 conditions so the legs under test decide;
  // no check in this file pins the unconfigured-refusal reason, and the
  // authority leg itself is covered by section27-artifact and
  // section26-r253-startup. Never set this in a suite that asserts
  // production behaviour.
  process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
  /* ================= P — 12A-35 variants ================= */
  // P-01: migration replay. BEFORE the §14 fix, re-applying 0024 failed
  // at CREATE TABLE permission_permit AND left perm_g_* dropped (the
  // DROP TABLE execution_permissions step drops them), after which a
  // direct flip SUCCEEDED. The fix makes 0024 idempotent.
  {
    const { client, db } = await freshDb("p01");
    let reapplyOk = true; let reapplyErr = "";
    try { await applyMigrationFile(client, "0024_remediation_permission_authority.sql"); } catch (e) { reapplyOk = false; reapplyErr = (e as Error).message.slice(0, 120); }
    const inv = await checkTriggerInventory(db as never);
    let flipRejected = false;
    try { await client.execute("UPDATE execution_permissions SET enabled=1 WHERE key='rules_only'"); } catch { flipRejected = true; }
    check("S14-P-01", "P", "FIXED: re-applying migration 0024 succeeds, perm_g_* intact, direct flip still rejected",
      reapplyOk === true && inv.ok === true && ["perm_g_ins", "perm_g_upd", "perm_g_del"].every((t) => inv.found.includes(t)) && flipRejected === true && (await permRow(client, "rules_only"))?.enabled === 0,
      `reapplyOk=${reapplyOk} err=${reapplyErr} missing=${JSON.stringify(inv.missing)} flipRejected=${flipRejected}`);
    // P-01b: 0023 re-apply control — fails loudly, guards intact (was already true).
    const { client: c2, db: db2 } = await freshDb("p01b");
    let re23Ok = true; let re23Err = "";
    try { await applyMigrationFile(c2, "0023_remediation_db_invariants.sql"); } catch (e) { re23Ok = false; re23Err = (e as Error).message.slice(0, 100); }
    const inv2 = await checkTriggerInventory(db2 as never);
    check("S14-P-01b", "P", "control: re-applying migration 0023 fails loudly with all 18 guards intact",
      re23Ok === false && inv2.ok === true && inv2.found.length === 30, `reapplyOk=${re23Ok} err=${re23Err} found=${inv2.found.length}`); // §27 merge: 30, not 21 — base inventory was already 22 (this check failed on the base with found=22); the merged tree adds 0032's 8 triggers (gen_* 3 + ckpt_* 3 + cfgseen_* 2). The inventory is exactly the expected set; only the pinned length was stale.
  }
  // P-02: stale permit left at 1 (crash between permit+1 and permit-1).
  {
    const { client, db } = await freshDb("p02");
    await client.execute("UPDATE permission_permit SET flag = 1");
    const st = await verifyPermissionState(db as never);
    let flipRejected = false;
    try { await client.execute("UPDATE execution_permissions SET enabled=1 WHERE key='rules_only'"); } catch { flipRejected = true; }
    const h = await getHealth(db, OWNER_HUMAN);
    check("S14-P-02a", "P", "stale permit=1 at rest: flagged by verifyPermissionState + getHealth, direct flip WITHOUT an audit event still rejected (not exploitable alone)",
      st.ok === false && st.permitAtRest === false && st.mismatches.some((m) => m.key === "permission_permit") && flipRejected === true && (await permRow(client, "rules_only"))?.enabled === 0 && h.integrity.permissionsOk === false,
      `permitOk=${st.permitAtRest} mismatches=${JSON.stringify(st.mismatches)} healthPermOk=${h.integrity.permissionsOk}`);
    // Restart with permit != 0: file state survives, still flagged, flip still rejected.
    const path = "/tmp/section14-t4-p02.db";
    client.close();
    const c2 = createClient({ url: `file:${path}` });
    const db2 = drizzle(c2, { schema });
    const st2 = await verifyPermissionState(db2 as never);
    let flip2Rejected = false;
    try { await c2.execute("UPDATE execution_permissions SET enabled=1 WHERE key='rules_only'"); } catch { flip2Rejected = true; }
    check("S14-P-02b", "P", "restart with permit=1: still flagged after reopen, direct flip still rejected",
      st2.ok === false && st2.permitAtRest === false && flip2Rejected === true && (await permitFlag(c2)) === 1, `permit=${await permitFlag(c2)}`);
    // A legitimate owner action still works on top of a stuck permit —
    // but the refcount nets to zero, so the stuck 1 is NOT healed.
    await setPerm(db2, OWNER_HUMAN, "rules_only", true, "p-02 owner enable over stuck permit");
    const st3 = await verifyPermissionState(db2 as never);
    check("S14-P-02c", "P", "owner action works over a stuck permit, replay agrees — but the permit stays stuck at 1 (no self-healing; OPEN, needs an owner/platform reset path)",
      (await permRow(c2, "rules_only"))?.enabled === 1 && st3.mismatches.every((m) => m.key === "permission_permit") && (await permitFlag(c2)) === 1,
      `permit=${await permitFlag(c2)} mismatches=${JSON.stringify(st3.mismatches)}`);
    await setPerm(db2, OWNER_HUMAN, "rules_only", false, "p-02 restore disabled");
    c2.close();
  }
  // P-03: permission change via reset paths — resets must not touch
  // permissions or the permit, even with a stuck permit + enabled key.
  {
    const { client, db } = await freshDb("p03");
    await setPerm(db, OWNER_HUMAN, "rules_only", true, "p-03 enable before reset");
    await client.execute("UPDATE permission_permit SET flag = 1");
    const before = await q(client, "SELECT `key`, enabled FROM execution_permissions ORDER BY `key`");
    await call(db, "resetAccount", OWNER_HUMAN, { startingBalance: 500 });
    await call(db, "resetMemePortfolio", OWNER_HUMAN, { startingBalance: 1000 });
    const after = await q(client, "SELECT `key`, enabled FROM execution_permissions ORDER BY `key`");
    check("S14-P-03", "P", "resetAccount + resetMemePortfolio touch neither execution_permissions nor the permit (even stuck at 1)",
      JSON.stringify(before) === JSON.stringify(after) && (await permitFlag(client)) === 1, `before=${JSON.stringify(before)} after=${JSON.stringify(after)} permit=${await permitFlag(client)}`);
    await client.execute("UPDATE permission_permit SET flag = 0");
  }
  // P-04: crash between the audit event and the permission row write
  // (no compensating event — the window the action's try/catch covers
  // only when the row write itself throws).
  {
    const { client, db } = await freshDb("p04");
    await client.execute("UPDATE permission_permit SET flag = 1");
    await writeAuditEvent(db as never, "owner", "execution_permission_set", "execution_permissions", null, { key: "rules_only", enabled: 0, actor: "", reason: "seeded disabled" }, { key: "rules_only", enabled: 1, reason: "p-04 crashed change" });
    // Row write never happened, no compensating event, permit left at 1.
    const st = await verifyPermissionState(db as never);
    check("S14-P-04a", "P", "crashed permission change (audit event, no row write): replay mismatch flagged; effective authorisation did NOT escalate (row still 0)",
      st.ok === false && st.mismatches.some((m) => m.key === "rules_only" && m.stored === 0 && m.expected === 1) && (await isRulesOnlyAuthorised(db as never)) === false,
      JSON.stringify(st.mismatches));
    await setPerm(db, OWNER_HUMAN, "rules_only", true, "p-04 owner re-set recovers");
    const st2 = await verifyPermissionState(db as never);
    check("S14-P-04b", "P", "one owner re-set recovers the replay (permit stays stuck at 1 — same non-healing as P-02c)",
      st2.mismatches.every((m) => m.key === "permission_permit") && (await permRow(client, "rules_only"))?.enabled === 1 && (await permitFlag(client)) === 1,
      `permit=${await permitFlag(client)} mismatches=${JSON.stringify(st2.mismatches)}`);
    await client.execute("UPDATE permission_permit SET flag = 0");
  }
  // P-05: audit INSERT is unguarded — a forged event can be appended by
  // direct SQL; only the chain + replay detect it (wrong hash) or not
  // at all (hash-correct, FG-02).
  {
    const { client, db } = await freshDb("p05");
    const before = await permEventCount(client);
    await forgePermissionEvent(client, 1, false);
    const st = await verifyPermissionState(db as never);
    check("S14-P-05", "P", "direct SQL INSERT of a forged execution_permission_set event SUCCEEDS (no INSERT guard on audit_events); wrong-hash forgery is detected by the chain check",
      (await permEventCount(client)) === before + 1 && st.ok === false && st.chainBrokenSeq !== null, `chainBrokenSeq=${st.chainBrokenSeq}`);
  }
  // P-06: stale permit + forged event IS exploitable (the permit is the
  // only remaining barrier once the event exists).
  {
    const { client, db } = await freshDb("p06");
    await client.execute("UPDATE permission_permit SET flag = 1");
    await forgePermissionEvent(client, 1, true);
    await client.execute("UPDATE execution_permissions SET enabled=1 WHERE key='rules_only'");
    await client.execute("UPDATE permission_permit SET flag = 0");
    const st = await verifyPermissionState(db as never);
    check("S14-P-06", "P", "RESIDUAL: permit stuck at 1 + hash-correct forged event flips the row and the replay agrees (same FG-02 residual, reached via crash residue instead of a live flip)",
      (await permRow(client, "rules_only"))?.enabled === 1 && st.ok === true && st.chainBrokenSeq === null, `replayOk=${st.ok}`);
  }

  /* ================= FG — forgery ladder, extended ================= */
  // FG-04: hash-correct forgery WITH an anchor established before the
  // attack. The anchor pins only the head it last saw; an APPENDED
  // forged event does not disturb the anchored row, so the anchor does
  // not detect it — and getHealth ADVANCES the anchor past it.
  {
    const { client, db, store } = await freshDb("fg04");
    await openHealthy(client, db, "fg04");
    const head = await anchorAuditHead(db as never, store);
    if (!head) throw new Error("FG-04 anchor failed");
    const forgedSeq = await forgePermissionEvent(client, 1, true);
    await client.execute("UPDATE permission_permit SET flag = 1");
    await client.execute("UPDATE execution_permissions SET enabled=1 WHERE key='rules_only'");
    await client.execute("UPDATE permission_permit SET flag = 0");
    const r = await verifyFullIntegrity(db, { anchorStore: store });
    check("S14-FG-04a", "FG", "RESIDUAL: hash-correct permission forgery appended AFTER the anchor is NOT detected by the anchor (anchored row intact, chain verifies, replay agrees)",
      r.ok === true && r.auditAnchor === "ok" && r.auditChainOk === true && (await permRow(client, "rules_only"))?.enabled === 1,
      `anchor=${r.auditAnchor} chainOk=${r.auditChainOk} critical=${r.criticalCount}`);
    // The verify-then-advance step getHealth performs (actions.ts: it
    // verifies the anchor, then calls anchorAuditHead to advance it) is
    // reproduced here with the same two calls on the same store: the
    // anchor verifies, so it is advanced past the forged event —
    // blessing the forgery permanently. (getHealth itself is not used
    // here because its module-level anchor store is process-global and
    // shared across DBs in one test process; the advance it performs is
    // exactly anchorAuditHead after a passing verifyAnchorStatus.)
    const anchorOkBeforeAdvance = await verifyAuditAgainstAnchor(db as never, store);
    const newHead = await anchorAuditHead(db as never, store);
    const r2 = await verifyFullIntegrity(db, { anchorStore: store });
    check("S14-FG-04b", "FG", "RESIDUAL: the verify-then-advance step ADVANCES the anchor past the forged event (new head seq beyond the forgery); the forgery stays undetected afterwards",
      anchorOkBeforeAdvance.ok === true && newHead !== null && newHead.seq >= forgedSeq && r2.ok === true && r2.auditAnchor === "ok", `advancedTo=${newHead?.seq} forgedSeq=${forgedSeq}`);
  }
  // FG-05: same, with the persistent FILE anchor store, across restart.
  {
    const anchorPath = "/tmp/section14-t4-fg05-anchor.jsonl";
    rmSync(anchorPath, { force: true }); rmSync(`${anchorPath}.provisioned.json`, { force: true });
    const { client, db } = await freshDb("fg05");
    await openHealthy(client, db, "fg05");
    const store = new FileAuditAnchorStore(anchorPath);
    const head = await anchorAuditHead(db as never, store);
    if (!head) throw new Error("FG-05 anchor failed");
    await forgePermissionEvent(client, 1, true);
    await client.execute("UPDATE permission_permit SET flag = 1");
    await client.execute("UPDATE execution_permissions SET enabled=1 WHERE key='rules_only'");
    await client.execute("UPDATE permission_permit SET flag = 0");
    const r = await verifyFullIntegrity(db, { anchorStore: store });
    // Restart: a NEW store instance reading the same file.
    const store2 = new FileAuditAnchorStore(anchorPath);
    const r2 = await verifyFullIntegrity(db, { anchorStore: store2 });
    check("S14-FG-05", "FG", "RESIDUAL: file anchor across restart also does NOT detect an appended hash-correct forgery (anchor survives restart, the forgery still verifies)",
      r.ok === true && r2.ok === true && r2.auditAnchor === "ok" && (await permRow(client, "rules_only"))?.enabled === 1,
      `beforeRestart ok=${r.ok} afterRestart ok=${r2.ok} anchor=${r2.auditAnchor}`);
  }
  // FG-06: chain relink — delete a position_opened audit event, recompute
  // every later hash, tamper the position price. No anchor store.
  {
    const { client, db } = await freshDb("fg06");
    const book = await openHealthy(client, db, "fg06");
    const ev = (await q(client, "SELECT seq, after_json FROM audit_events WHERE action='position_opened' AND entity='positions' AND entity_id=?", [book.gbpId]))[0]!;
    await client.execute("DROP TRIGGER aud_g_del");
    await client.execute("DELETE FROM audit_events WHERE seq=?", [ev.seq]);
    await client.execute("DROP TRIGGER aud_g_upd");
    await relinkChainFrom(client, Number(ev.seq));
    await recreateTrigger(client, "aud_g_del");
    await recreateTrigger(client, "aud_g_upd");
    await client.execute(`UPDATE positions SET entry_price=1.35 WHERE id=${book.gbpId}`);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "fg06");
    check("S14-FG-06", "FG", "FIXED: deleted position_opened event + hash-correct relink + tampered price is now CRITICAL (request survives, audit event provably missing) and entries are refused",
      r.ok === false && r.auditChainOk === true && hasCritical(r, "position-opened-event-missing") && entry.ok === false,
      `chainOk=${r.auditChainOk} codes=${JSON.stringify(r.discrepancies.map((d) => d.code))}`);
  }
  // FG-07: full consistent deletion under a STALE anchor — delete the
  // position, its audit event AND its request row, relink the chain.
  // Anchor predates the position (anchored at genesis, before opening).
  {
    const { client, db, store } = await freshDb("fg07");
    await anchorAuditHead(db as never, store); // genesis-only anchor
    const book = await openHealthy(client, db, "fg07");
    const ev = (await q(client, "SELECT seq FROM audit_events WHERE action='position_opened' AND entity='positions' AND entity_id=?", [book.gbpId]))[0]!;
    await client.execute("DROP TRIGGER aud_g_del");
    await client.execute("DELETE FROM audit_events WHERE seq=?", [ev.seq]);
    await client.execute("DROP TRIGGER aud_g_upd");
    await relinkChainFrom(client, Number(ev.seq));
    await recreateTrigger(client, "aud_g_del");
    await recreateTrigger(client, "aud_g_upd");
    await client.execute(`DELETE FROM positions WHERE id=${book.gbpId}`);
    await client.execute("DELETE FROM execution_requests WHERE idempotency_key='fg07-gbp-1'");
    const r = await verifyFullIntegrity(db, { anchorStore: store });
    check("S14-FG-07", "FG", "RESIDUAL: full consistent deletion (position + audit event + request row + hash-correct relink) under a STALE anchor is UNDETECTED — no record of the position survives anywhere the verifier reads",
      r.ok === true && r.criticalCount === 0 && r.entriesBlocked === false, `critical=${r.criticalCount} warnings=${r.warningCount} codes=${JSON.stringify(r.discrepancies.map((d) => d.code))}`);
  }
  // FG-08: same deletion, but the anchor was taken AFTER the position
  // opened (fresh anchor) — the anchored row is gone.
  {
    const { client, db, store } = await freshDb("fg08");
    const book = await openHealthy(client, db, "fg08");
    const head = await anchorAuditHead(db as never, store);
    if (!head) throw new Error("FG-08 anchor failed");
    const ev = (await q(client, "SELECT seq FROM audit_events WHERE action='position_opened' AND entity='positions' AND entity_id=?", [book.gbpId]))[0]!;
    await client.execute("DROP TRIGGER aud_g_del");
    await client.execute("DELETE FROM audit_events WHERE seq=?", [ev.seq]);
    await client.execute("DROP TRIGGER aud_g_upd");
    await relinkChainFrom(client, Number(ev.seq));
    await recreateTrigger(client, "aud_g_del");
    await recreateTrigger(client, "aud_g_upd");
    await client.execute(`DELETE FROM positions WHERE id=${book.gbpId}`);
    await client.execute("DELETE FROM execution_requests WHERE idempotency_key='fg08-gbp-1'");
    const r = await verifyFullIntegrity(db, { anchorStore: store });
    check("S14-FG-08", "FG", "same full deletion WITH a fresh anchor is detected (anchored-row-missing — the anchor pins the deleted row's hash)",
      r.ok === false && hasCritical(r, "audit-anchor-failed") && r.auditAnchor === "failed", `anchor=${r.auditAnchor} codes=${JSON.stringify(r.discrepancies.map((d) => d.code))}`);
  }

  /* ================= TR — DROP TRIGGER matrix ================= */
  // TR-01: drop EACH of the 30 triggers in turn — inventory + gate.
  // §27 merge: 30, not 21 — EXPECTED_TRIGGERS grew by 0032's 8 triggers
  // (gen_* 3 + ckpt_* 3 + cfgseen_* 2; base had 22, and the check was
  // already failing on the base with the old pin). Detection itself works
  // (failures=[] — every dropped trigger is detected).
  {
    let allDetected = true; const failures: string[] = [];
    for (const trig of EXPECTED_TRIGGERS) {
      const { client, db } = await freshDb(`tr01-${trig.replace(/_/g, "")}`);
      await openHealthy(client, db, `tr01-${trig.replace(/_/g, "")}`);
      await client.execute(`DROP TRIGGER ${trig}`);
      const r = await verifyFullIntegrity(db);
      const entry = await attemptFreshEntry(db, `tr01-${trig.replace(/_/g, "")}`);
      const detected = r.ok === false && r.triggersOk === false && r.missingTriggers.includes(trig) && hasCritical(r, "trigger-missing") && entry.ok === false;
      if (!detected) { allDetected = false; failures.push(trig); }
    }
    check("S14-TR-01", "TR", "dropping EACH of the 30 guard triggers is detected (trigger-missing critical) and fresh entries are refused while it is missing",
      allDetected === true && EXPECTED_TRIGGERS.length === 30, `failures=${JSON.stringify(failures)}`);
  }
  // TR-02: per-class guarded write while the trigger is missing, then
  // restore and check the forgery is detected by the right mechanism.
  const trigAttack: Array<{ trig: string; tag: string; attack: (c: Client, db: Db, book: Awaited<ReturnType<typeof openHealthy>>) => Promise<string>; expectCode: string; note: string }> = [
    { trig: "led_g_upd", tag: "tr02led", attack: async (c) => { await c.execute("UPDATE exposure_ledger SET total_notional_usd = total_notional_usd + 5000 WHERE server='forex'"); return "forged aggregate exposure +5000"; }, expectCode: "ledger-mismatch", note: "independent recompute" },
    { trig: "led_g_del", tag: "tr02ledd", attack: async (c) => { await c.execute("DELETE FROM exposure_ledger WHERE server='forex'"); return "deleted forex aggregate row"; }, expectCode: "ledger-row-missing", note: "recompute expects the row" },
    { trig: "cur_g_del", tag: "tr02cur", attack: async (c) => { await c.execute("DELETE FROM currency_exposure_ledger WHERE server='forex' AND currency='GBP'"); return "deleted GBP currency row"; }, expectCode: "ledger-row-missing", note: "recompute expects the row" },
    { trig: "pos_mod", tag: "tr02posm", attack: async (c, _d, b) => { await c.execute(`UPDATE positions SET entry_price=1.35 WHERE id=${b.gbpId}`); return "tampered GBP entry price (ledgers follow via pos_mod absence: no, pos_mod DROPPED so ledgers stay true)"; }, expectCode: "position-field-mismatch", note: "audit cross-check" },
    { trig: "pos_del", tag: "tr02posd", attack: async (c, _d, b) => { await c.execute(`DELETE FROM positions WHERE id=${b.gbpId}`); return "deleted open GBP position"; }, expectCode: "position-row-deleted", note: "orphaned committed request" },
    { trig: "mpos_del", tag: "tr02mposd", attack: async (c, _d, b) => { await c.execute(`DELETE FROM meme_positions WHERE id=${b.dogeId}`); return "deleted open DOGE position"; }, expectCode: "position-row-deleted", note: "orphaned committed request" },
    { trig: "aud_g_upd", tag: "tr02audu", attack: async (c) => { const p = (await q(c, "SELECT seq FROM audit_events WHERE action='position_opened' ORDER BY seq DESC LIMIT 1"))[0]!; await c.execute(`UPDATE audit_events SET after_json='{"tampered":true}' WHERE seq=${p.seq}`); return "rewrote a position_opened after_json"; }, expectCode: "audit-chain-broken", note: "hash chain walk" },
    { trig: "aud_g_del", tag: "tr02audd", attack: async (c) => { const p = (await q(c, "SELECT seq FROM audit_events WHERE action='position_opened' ORDER BY seq DESC LIMIT 1"))[0]!; await c.execute(`DELETE FROM audit_events WHERE seq=${p.seq}`); return "deleted a mid-chain position_opened event"; }, expectCode: "audit-chain-broken", note: "hash chain walk (prev_hash gap)" },
    { trig: "perm_g_upd", tag: "tr02permu", attack: async (c) => { await c.execute("UPDATE execution_permissions SET enabled=1 WHERE key='rules_only'"); return "flipped rules_only 0->1"; }, expectCode: "permission-mismatch", note: "permission replay (via getHealth perm check)" },
    { trig: "perm_g_del", tag: "tr02permd", attack: async (c) => { await c.execute("DELETE FROM execution_permissions WHERE key='apply_survivor'"); return "deleted apply_survivor row (was enabled=1 in setup below)"; }, expectCode: "permission-mismatch", note: "permission replay" },
    { trig: "pos_ins", tag: "tr02posi", attack: async (c) => { await c.execute("INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES ('Jarvis','AUD/USD','buy',0.1,0.65,'open','tr02-direct-1','council',unixepoch('now')*1000)"); return "direct-inserted an open AUD/USD position (no ledger maintenance)"; }, expectCode: "ledger-mismatch", note: "independent recompute" },
  ];
  for (const t of trigAttack) {
    const { client, db } = await freshDb(t.tag);
    const book = await openHealthy(client, db, t.tag);
    if (t.trig === "perm_g_del") await setPerm(db, OWNER_HUMAN, "apply_survivor", true, "tr-02 setup: enable apply_survivor so its deletion is visible");
    await client.execute(`DROP TRIGGER ${t.trig}`);
    // While the trigger is missing, the guarded write must actually SUCCEED
    // (proving the exposure window is real, not theoretical).
    let writeSucceeded = false; let writeErr = "";
    try { await t.attack(client, db, book); writeSucceeded = true; } catch (e) { writeErr = (e as Error).message.slice(0, 100); }
    const entryWhileMissing = await attemptFreshEntry(db, `${t.tag}-w`);
    await recreateTrigger(client, t.trig);
    const r = await verifyFullIntegrity(db);
    const perms = t.expectCode === "permission-mismatch" ? await verifyPermissionState(db as never) : null;
    const detected = t.expectCode === "permission-mismatch"
      ? perms !== null && perms.ok === false
      : hasCritical(r, t.expectCode);
    check(`S14-TR-02-${t.trig}`, "TR", `drop ${t.trig}: guarded write SUCCEEDS while missing; entries blocked meanwhile; forgery detected after restore (${t.note})`,
      writeSucceeded === true && entryWhileMissing.ok === false && detected === true,
      `writeOk=${writeSucceeded} err=${writeErr} entryBlocked=${!entryWhileMissing.ok} detected=${detected} codes=${JSON.stringify(r.discrepancies.map((d) => d.code))} permOk=${perms?.ok}`);
  }
  // TR-03: deleting a DISABLED permission row while perm_g_del is missing
  // is UNDETECTED by the replay (missing row = disabled = the expected
  // state) — benign, but recorded: the replay cannot distinguish
  // "disabled" from "row deleted while disabled".
  {
    const { client, db } = await freshDb("tr03");
    await openHealthy(client, db, "tr03");
    await client.execute("DROP TRIGGER perm_g_del");
    await client.execute("DELETE FROM execution_permissions WHERE key='rules_only'");
    await recreateTrigger(client, "perm_g_del");
    const st = await verifyPermissionState(db as never);
    const eff = await isRulesOnlyAuthorised(db as never);
    check("S14-TR-03", "TR", "OBSERVED (benign): deleting the DISABLED rules_only row is undetected by the replay (missing = disabled) and the effective state is unchanged; the row is re-created by the next owner enable (insert path)",
      st.ok === true && eff === false && (await permRow(client, "rules_only")) === null, `replayOk=${st.ok} effective=${eff}`);
    await setPerm(db, OWNER_HUMAN, "rules_only", true, "tr-03 owner re-enable recreates the row");
    check("S14-TR-03b", "TR", "owner enable after the row deletion recreates the row via the insert path",
      (await permRow(client, "rules_only"))?.enabled === 1, "");
    await setPerm(db, OWNER_HUMAN, "rules_only", false, "tr-03 restore disabled");
  }
  // TR-04: settlement is NOT gated while a trigger is missing.
  {
    const { client, db } = await freshDb("tr04");
    const book = await openHealthy(client, db, "tr04");
    await client.execute("DROP TRIGGER led_g_upd");
    const entry = await attemptFreshEntry(db, "tr04");
    const settled = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "meme", book.dogeId, 0.055, "test exit", "tr04-settle-doge");
    check("S14-TR-04", "TR", "while a guard trigger is missing, fresh entries are blocked but settlement still succeeds (closing reduces exposure)",
      entry.ok === false && settled.ok === true && (settled as { replayed: boolean }).replayed === false, `entry=${JSON.stringify(entry)} settle=${JSON.stringify(settled)}`);
  }
  // TR-05: dropped UNIQUE INDEXES are a gap the trigger inventory never
  // sees. FIXED: verifyFullIntegrity now inventories the 8 unique
  // indexes (0016) and flags a missing one as critical.
  {
    const { client, db } = await freshDb("tr05");
    await openHealthy(client, db, "tr05");
    await client.execute("DROP INDEX positions_open_asset_unique");
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "tr05");
    check("S14-TR-05a", "TR", "FIXED: dropping the positions_open_asset_unique index alone is now CRITICAL (unique-index-missing) and blocks entries — before the fix it was invisible until a duplicate appeared",
      r.ok === false && hasCritical(r, "unique-index-missing") && r.missingIndexes.includes("positions_open_asset_unique") && entry.ok === false,
      `missingIndexes=${JSON.stringify(r.missingIndexes)}`);
    const inv = await checkIndexInventory(db as never);
    check("S14-TR-05b", "TR", "checkIndexInventory lists all 8 expected unique indexes and reports the missing one",
      EXPECTED_UNIQUE_INDEXES.length === 8 && inv.ok === false && inv.missing.length === 1 && inv.missing[0] === "positions_open_asset_unique",
      `expected=${EXPECTED_UNIQUE_INDEXES.length} missing=${JSON.stringify(inv.missing)}`);
  }

  /* ================= CT — consistent source+derived tampering ================= */
  // CT-01: tamper position price + audit afterJson + (request has no
  // price field) — naive, no hash repair.
  {
    const { client, db } = await freshDb("ct01");
    const book = await openHealthy(client, db, "ct01");
    const ev = (await q(client, "SELECT seq, after_json FROM audit_events WHERE action='position_opened' AND entity='positions' AND entity_id=?", [book.gbpId]))[0]!;
    const after = JSON.parse(String(ev.after_json)) as Record<string, unknown>;
    after.entryPrice = 1.35;
    await client.execute("DROP TRIGGER aud_g_upd");
    await client.execute("UPDATE audit_events SET after_json=? WHERE seq=?", [JSON.stringify(after), ev.seq]);
    await recreateTrigger(client, "aud_g_upd");
    await client.execute(`UPDATE positions SET entry_price=1.35 WHERE id=${book.gbpId}`);
    const r = await verifyFullIntegrity(db);
    check("S14-CT-01", "CT", "consistent tamper WITHOUT hash repair (position + audit afterJson agree) is detected by the hash chain walk",
      r.ok === false && hasCritical(r, "audit-chain-broken") && r.brokenAtSeq === Number(ev.seq), `brokenAtSeq=${r.brokenAtSeq}`);
  }
  // CT-02: same, but the single event's hash is recomputed (no relink)
  // — the NEXT row's prev_hash no longer matches.
  {
    const { client, db } = await freshDb("ct02");
    const book = await openHealthy(client, db, "ct02");
    const ev = (await q(client, "SELECT seq, actor, after_json, before_json, prev_hash FROM audit_events WHERE action='position_opened' AND entity='positions' AND entity_id=?", [book.gbpId]))[0]!;
    const after = JSON.parse(String(ev.after_json)) as Record<string, unknown>;
    after.entryPrice = 1.35;
    // Recompute ONLY this event's hash, from the row's real stored
    // actor / before_json ("null" — writeAuditEvent JSON-stringifies a
    // null before value) / prev_hash.
    const newHash = sha256Hex(`${ev.prev_hash}|${ev.seq}|${ev.actor}|position_opened|positions|${book.gbpId}|${ev.before_json}|${JSON.stringify(after)}`);
    await client.execute("DROP TRIGGER aud_g_upd");
    await client.execute("UPDATE audit_events SET after_json=?, hash=? WHERE seq=?", [JSON.stringify(after), newHash, ev.seq]);
    await recreateTrigger(client, "aud_g_upd");
    await client.execute(`UPDATE positions SET entry_price=1.35 WHERE id=${book.gbpId}`);
    const r = await verifyFullIntegrity(db);
    check("S14-CT-02", "CT", "consistent tamper with ONLY the event hash repaired is detected at the NEXT seq (prev_hash gap)",
      r.ok === false && hasCritical(r, "audit-chain-broken") && r.brokenAtSeq !== null && r.brokenAtSeq > Number(ev.seq), `brokenAtSeq=${r.brokenAtSeq} tamperedSeq=${ev.seq}`);
  }
  // CT-03: full relink — every later hash recomputed. No anchor store.
  {
    const { client, db } = await freshDb("ct03");
    const book = await openHealthy(client, db, "ct03");
    const ev = (await q(client, "SELECT seq, after_json FROM audit_events WHERE action='position_opened' AND entity='positions' AND entity_id=?", [book.gbpId]))[0]!;
    const after = JSON.parse(String(ev.after_json)) as Record<string, unknown>;
    after.entryPrice = 1.35;
    await client.execute("DROP TRIGGER aud_g_upd");
    await client.execute("UPDATE audit_events SET after_json=? WHERE seq=?", [JSON.stringify(after), ev.seq]);
    await relinkChainFrom(client, Number(ev.seq));
    await recreateTrigger(client, "aud_g_upd");
    await client.execute(`UPDATE positions SET entry_price=1.35 WHERE id=${book.gbpId}`);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "ct03");
    check("S14-CT-03", "CT", "RESIDUAL (hardest case): position + audit afterJson + full hash-correct relink, NO anchor store — UNDETECTED: position, audit and request all agree, chain verifies, entries stay open",
      r.ok === true && r.criticalCount === 0 && r.auditChainOk === true && entry.ok === true, `critical=${r.criticalCount} entryOk=${entry.ok}`);
  }
  // CT-04: same full relink, but a FILE anchor was taken at the head
  // BEFORE the attack — the head hash changed.
  {
    const anchorPath = "/tmp/section14-t4-ct04-anchor.jsonl";
    rmSync(anchorPath, { force: true }); rmSync(`${anchorPath}.provisioned.json`, { force: true });
    const { client, db } = await freshDb("ct04");
    const book = await openHealthy(client, db, "ct04");
    const store = new FileAuditAnchorStore(anchorPath);
    const head = await anchorAuditHead(db as never, store);
    if (!head) throw new Error("CT-04 anchor failed");
    const ev = (await q(client, "SELECT seq, after_json FROM audit_events WHERE action='position_opened' AND entity='positions' AND entity_id=?", [book.gbpId]))[0]!;
    const after = JSON.parse(String(ev.after_json)) as Record<string, unknown>;
    after.entryPrice = 1.35;
    await client.execute("DROP TRIGGER aud_g_upd");
    await client.execute("UPDATE audit_events SET after_json=? WHERE seq=?", [JSON.stringify(after), ev.seq]);
    await relinkChainFrom(client, Number(ev.seq));
    await recreateTrigger(client, "aud_g_upd");
    await client.execute(`UPDATE positions SET entry_price=1.35 WHERE id=${book.gbpId}`);
    const r = await verifyFullIntegrity(db, { anchorStore: store });
    // The entry gate consults the registered anchor store: point it at
    // the file store for this attempt (freshDb registered an in-memory
    // store; the next freshDb call re-registers its own).
    setIntegrityAnchorStore(store);
    const entry = await attemptFreshEntry(db, "ct04");
    check("S14-CT-04", "CT", "same full relink WITH a file anchor at the pre-attack head is detected (anchor-head-mismatch — the relink changed the anchored head hash) and entries are refused",
      r.ok === false && hasCritical(r, "audit-anchor-failed") && r.auditAnchor === "failed" && entry.ok === false, `anchor=${r.auditAnchor}`);
    // CT-05: detection survives a restart (new store instance, same file).
    const store2 = new FileAuditAnchorStore(anchorPath);
    const r2 = await verifyFullIntegrity(db, { anchorStore: store2 });
    check("S14-CT-05", "CT", "file-anchor detection of the full relink survives restart (new store instance on the same file still fails the anchor)",
      r2.ok === false && r2.auditAnchor === "failed" && hasCritical(r2, "audit-anchor-failed"), `anchor=${r2.auditAnchor}`);
  }
  // CT-06: full relink with an IN-MEMORY anchor, then a restart (fresh
  // in-memory store) — the anchor is gone, the attack becomes undetected.
  {
    const { client, db, store } = await freshDb("ct06");
    const book = await openHealthy(client, db, "ct06");
    const head = await anchorAuditHead(db as never, store);
    if (!head) throw new Error("CT-06 anchor failed");
    const ev = (await q(client, "SELECT seq, after_json FROM audit_events WHERE action='position_opened' AND entity='positions' AND entity_id=?", [book.gbpId]))[0]!;
    const after = JSON.parse(String(ev.after_json)) as Record<string, unknown>;
    after.entryPrice = 1.35;
    await client.execute("DROP TRIGGER aud_g_upd");
    await client.execute("UPDATE audit_events SET after_json=? WHERE seq=?", [JSON.stringify(after), ev.seq]);
    await relinkChainFrom(client, Number(ev.seq));
    await recreateTrigger(client, "aud_g_upd");
    await client.execute(`UPDATE positions SET entry_price=1.35 WHERE id=${book.gbpId}`);
    const rBefore = await verifyFullIntegrity(db, { anchorStore: store });
    const freshStore = new InMemoryAuditAnchorStore(); // simulated restart
    const rAfter = await verifyFullIntegrity(db, { anchorStore: freshStore });
    check("S14-CT-06", "CT", "RESIDUAL: in-memory anchor detects the relink before a restart, but after a restart (fresh store, 'unanchored' warning only) the SAME attack is undetected — the anchor is the only defence and it does not survive restart",
      rBefore.ok === false && hasCritical(rBefore, "audit-anchor-failed") && rAfter.ok === true && rAfter.auditAnchor === "unanchored",
      `beforeRestart ok=${rBefore.ok} afterRestart ok=${rAfter.ok} anchor=${rAfter.auditAnchor}`);
  }
  // CT-07: consistent DIRECTION tamper across all three sources + relink,
  // no anchor — also undetected (the request row carries direction).
  {
    const { client, db } = await freshDb("ct07");
    const book = await openHealthy(client, db, "ct07");
    const ev = (await q(client, "SELECT seq, after_json FROM audit_events WHERE action='position_opened' AND entity='positions' AND entity_id=?", [book.gbpId]))[0]!;
    const after = JSON.parse(String(ev.after_json)) as Record<string, unknown>;
    after.direction = "sell";
    await client.execute("DROP TRIGGER aud_g_upd");
    await client.execute("UPDATE audit_events SET after_json=? WHERE seq=?", [JSON.stringify(after), ev.seq]);
    await relinkChainFrom(client, Number(ev.seq));
    await recreateTrigger(client, "aud_g_upd");
    await client.execute(`UPDATE positions SET direction='sell' WHERE id=${book.gbpId}`);
    await client.execute("UPDATE execution_requests SET direction='sell' WHERE idempotency_key='ct07-gbp-1'");
    const r = await verifyFullIntegrity(db);
    check("S14-CT-07", "CT", "RESIDUAL: consistent direction tamper across position + audit + request row + full relink, no anchor — UNDETECTED (all three sources agree)",
      r.ok === true && r.criticalCount === 0, `critical=${r.criticalCount}`);
  }

  /* ================= ST — settlement replay / duplicates ================= */
  // ST-01: replay settlePosition with the same settlement_id.
  {
    const { client, db } = await freshDb("st01");
    const book = await openHealthy(client, db, "st01");
    const balBefore = Number((await q(client, "SELECT balance FROM account WHERE id=1"))[0]!.balance);
    const s1 = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", book.gbpId, 1.31, "test exit", "st01-settle-gbp");
    const balAfter1 = Number((await q(client, "SELECT balance FROM account WHERE id=1"))[0]!.balance);
    const s2 = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", book.gbpId, 1.31, "test exit", "st01-settle-gbp");
    const balAfter2 = Number((await q(client, "SELECT balance FROM account WHERE id=1"))[0]!.balance);
    const obCount = Number((await q(client, "SELECT COUNT(*) n FROM settlement_outbox WHERE settlement_id='st01-settle-gbp'"))[0]!.n);
    check("S14-ST-01", "ST", "replaying settlePosition with the same settlement_id returns the original (replayed) and credits exactly once",
      s1.ok === true && s2.ok === true && (s2 as { replayed: boolean }).replayed === true && (s1 as { pnl: number }).pnl === (s2 as { pnl: number }).pnl && balAfter1 === balAfter2 && balAfter1 - balBefore === (s1 as { pnl: number }).pnl && obCount === 1,
      `pnl=${(s1 as { pnl: number }).pnl} bal=${balBefore}->${balAfter1}->${balAfter2} outbox=${obCount}`);
  }
  // ST-02: settle an already-settled position with a DIFFERENT settlement_id.
  {
    const { client, db } = await freshDb("st02");
    const book = await openHealthy(client, db, "st02");
    const balBefore = Number((await q(client, "SELECT balance FROM account WHERE id=1"))[0]!.balance);
    const s2 = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", book.eurId, 1.096, "test exit", "st02-different-id");
    const balAfter = Number((await q(client, "SELECT balance FROM account WHERE id=1"))[0]!.balance);
    const obCount = Number((await q(client, "SELECT COUNT(*) n FROM settlement_outbox WHERE position_id=?", [book.eurId]))[0]!.n);
    check("S14-ST-02", "ST", "settling an already-settled position with a different settlement_id is refused and credits nothing (no second outbox row)",
      s2.ok === false && (s2 as { reason: string }).reason === "position already closed" && balAfter === balBefore && obCount === 1,
      `reason=${(s2 as { reason: string }).reason} bal=${balBefore}->${balAfter} outbox=${obCount}`);
  }
  // ST-03: duplicate outbox rows with the SAME settlement_id.
  {
    const { client, db } = await freshDb("st03");
    const book = await openHealthy(client, db, "st03");
    let rejected = false;
    try {
      await client.execute("INSERT INTO settlement_outbox (settlement_id, server, position_id, pnl, close_price, close_reason, status, created_at) VALUES ('st03-settle-eur','forex',?,?,1.095,'test','pending',unixepoch('now')*1000)".replace("?,?", `${book.eurId},100`));
    } catch { rejected = true; }
    check("S14-ST-03", "ST", "a duplicate settlement_outbox row with the same settlement_id is rejected by the PRIMARY KEY (prevention, not just detection)",
      rejected === true && Number((await q(client, "SELECT COUNT(*) n FROM settlement_outbox WHERE settlement_id='st03-settle-eur'"))[0]!.n) === 1, `rejected=${rejected}`);
  }
  // ST-04: phantom outbox — same position, DIFFERENT settlement_id.
  {
    const { client, db } = await freshDb("st04");
    const book = await openHealthy(client, db, "st04");
    await client.execute("INSERT INTO settlement_outbox (settlement_id, server, position_id, pnl, close_price, close_reason, status, created_at) VALUES ('st04-phantom','forex',?,?,1.095,'test','pending',unixepoch('now')*1000)".replace("?,?", `${book.eurId},999`));
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "st04");
    check("S14-ST-04", "ST", "FIXED: a phantom outbox row (same position, different settlement_id, different pnl) is now CRITICAL (settlement-outbox-mismatch) and blocks entries — before the fix the orphan loop only checked that the position exists",
      r.ok === false && hasCritical(r, "settlement-outbox-mismatch") && entry.ok === false, `codes=${JSON.stringify(r.discrepancies.map((d) => d.code))}`);
  }
  // ST-05: parallel settles with DIFFERENT settlement_ids on one position.
  {
    const { client, db } = await freshDb("st05");
    const book = await openHealthy(client, db, "st05");
    const balBefore = Number((await q(client, "SELECT balance FROM account WHERE id=1"))[0]!.balance);
    const ctx = { db: () => db as never, viewer: SCHEDULE }; // §27 FIX-3 fixture: verified settle caller
    const [a, b] = await Promise.allSettled([
      settlePosition(ctx as never, "forex", book.gbpId, 1.31, "test exit", "st05-settle-a"),
      settlePosition(ctx as never, "forex", book.gbpId, 1.31, "test exit", "st05-settle-b"),
    ]);
    const oks = [a, b].filter((s) => s.status === "fulfilled" && (s as PromiseFulfilledResult<{ ok: boolean }>).value.ok).length;
    const balAfter = Number((await q(client, "SELECT balance FROM account WHERE id=1"))[0]!.balance);
    const obCount = Number((await q(client, "SELECT COUNT(*) n FROM settlement_outbox WHERE position_id=?", [book.gbpId]))[0]!.n);
    const pos = (await q(client, "SELECT status, settlement_id, pnl FROM positions WHERE id=?", [book.gbpId]))[0]!;
    check("S14-ST-05", "ST", "two parallel settles with different settlement_ids on one position: exactly one succeeds, balance credited once, one outbox row",
      oks === 1 && obCount === 1 && balAfter - balBefore === Number(pos.pnl) && pos.status === "closed",
      `oks=${oks} balDelta=${balAfter - balBefore} pnl=${pos.pnl} outbox=${obCount} settlement=${pos.settlement_id}`);
  }
  // ST-06: outbox row pointing at an OPEN position (never settled).
  {
    const { client, db } = await freshDb("st06");
    const book = await openHealthy(client, db, "st06");
    await client.execute("INSERT INTO settlement_outbox (settlement_id, server, position_id, pnl, close_price, close_reason, status, created_at) VALUES ('st06-phantom','forex',?,?,1.31,'test','pending',unixepoch('now')*1000)".replace("?,?", `${book.gbpId},50`));
    const r = await verifyFullIntegrity(db);
    check("S14-ST-06", "ST", "FIXED: an outbox row pointing at an OPEN position (settlement with no close) is now CRITICAL (settlement-outbox-mismatch)",
      r.ok === false && hasCritical(r, "settlement-outbox-mismatch"), `codes=${JSON.stringify(r.discrepancies.map((d) => d.code))}`);
  }
  // ST-07: settlement is NOT gated + meme idempotency replay while blocked.
  // §15 T4 (gate scoping): the tamper here is a FOREX position-field
  // mismatch, so it blocks FOREX entries — the fresh MEME entry is
  // NOT blocked by it (separate books; the gate filters by server,
  // and only "shared" Criticals block both). The test now asserts
  // both halves: same-server fresh entry blocked, other-server fresh
  // entry allowed, settlement + replay unaffected.
  {
    const { client, db } = await freshDb("st07");
    const book = await openHealthy(client, db, "st07");
    await client.execute(`UPDATE positions SET entry_price=1.35 WHERE id=${book.gbpId}`);
    const ctx = { db: () => db as never, viewer: SCHEDULE };
    const settled = await settlePosition(ctx as never, "meme", book.dogeId, 0.055, "test exit", "st07-settle-doge");
    const replay = await executeEntry(ctx as never, { server: "meme", decisionId: null, idempotencyKey: "st07-doge-1", origin: "council", asset: "DOGE", direction: "buy", agentId: 1, agentName: "Moonshot", entryPrice: 0.05, notionalUsd: 50, quantity: 1000, stopLossPrice: 0.045, takeProfitPrice: 0.06, price: memeQuote("DOGE", 0.05), provenance: "ai" });
    const freshFx = await attemptFreshEntry(db, "st07", "forex");
    const freshMeme = await attemptFreshEntry(db, "st07-meme", "meme");
    check("S14-ST-07", "ST", "while a forex critical discrepancy blocks forex entries, a meme settlement still succeeds AND a meme idempotency replay still returns the original position (a fresh meme entry is NOT blocked by the forex-only critical — gate is server-scoped, §15 T4)",
      settled.ok === true && replay.ok === true && (replay as { replayed: boolean }).replayed === true && (replay as { positionId: number }).positionId === book.dogeId && freshFx.ok === false && freshMeme.ok === true,
      `settle=${JSON.stringify(settled)} replay=${JSON.stringify(replay)} freshFxOk=${freshFx.ok} freshMemeOk=${freshMeme.ok}`);
  }

  /* ================= RS — reset and archive recovery ================= */
  // RS-01: real resetAccount with open positions.
  {
    const { client, db } = await freshDb("rs01");
    const book = await openHealthy(client, db, "rs01");
    const res = await call(db, "resetAccount", OWNER_HUMAN, { startingBalance: 500 }) as { ok: boolean };
    const posCount = Number((await q(client, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    const bal = Number((await q(client, "SELECT balance FROM account WHERE id=1"))[0]!.balance);
    const arch = (await q(client, "SELECT after_json FROM audit_events WHERE action='account_reset_archived' ORDER BY seq DESC LIMIT 1"))[0]!;
    const archJson = String(arch.after_json);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "rs01");
    check("S14-RS-01", "RS", "real resetAccount with open positions: positions deleted, balance reset, archive event records COUNTS ONLY (no per-position data — history is not recoverable beyond counts), reconciliation ok, entries open",
      res.ok === true && posCount === 0 && bal === 500 && archJson.includes('"positions":2') && archJson.includes('"openPositions":1')
      && !archJson.includes("rs01-gbp-1") && !archJson.includes("1.3") && r.ok === true && entry.ok === true,
      `positions=${posCount} bal=${bal} archive=${archJson.slice(0, 160)}`);
  }
  // RS-02: real resetMemePortfolio with an open meme position.
  {
    const { client, db } = await freshDb("rs02");
    const book = await openHealthy(client, db, "rs02");
    const res = await call(db, "resetMemePortfolio", OWNER_HUMAN, { startingBalance: 1000 }) as { ok: boolean };
    const posCount = Number((await q(client, "SELECT COUNT(*) n FROM meme_positions"))[0]!.n);
    const fxCount = Number((await q(client, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    const bal = Number((await q(client, "SELECT balance FROM meme_account WHERE id=1"))[0]!.balance);
    const arch = (await q(client, "SELECT after_json FROM audit_events WHERE action='meme_portfolio_reset_archived' ORDER BY seq DESC LIMIT 1"))[0]!;
    const r = await verifyFullIntegrity(db);
    check("S14-RS-02", "RS", "real resetMemePortfolio: meme positions deleted, Forex untouched, meme balance reset, archive event present, reconciliation ok",
      res.ok === true && posCount === 0 && fxCount === 2 && bal === 1000 && String(arch.after_json).includes('"memePositions":1') && r.ok === true,
      `memePos=${posCount} fxPos=${fxCount} bal=${bal}`);
  }
  // RS-03: archive write fails mid-reset — the reset must abort BEFORE
  // any delete (archive-first ordering), leaving the book intact.
  {
    const { client, db } = await freshDb("rs03");
    const book = await openHealthy(client, db, "rs03");
    const failingStore = { persistent: true, getHead: async (): Promise<null> => { throw new Error("injected anchor outage"); }, putHead: async (): Promise<void> => {} };
    setAuditAnchorGate(failingStore as never);
    let threw = false; let throwMsg = "";
    try { await call(db, "resetAccount", OWNER_HUMAN, { startingBalance: 500 }); } catch (e) { threw = true; throwMsg = (e as Error).message.slice(0, 140); }
    setAuditAnchorGate(null);
    const posCount = Number((await q(client, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    const bal = Number((await q(client, "SELECT balance FROM account WHERE id=1"))[0]!.balance);
    const archCount = Number((await q(client, "SELECT COUNT(*) n FROM audit_events WHERE action='account_reset_archived'"))[0]!.n);
    const r = await verifyFullIntegrity(db);
    check("S14-RS-03", "RS", "archive write failure aborts the reset BEFORE any delete (fail-closed archive-first): positions + balance intact, no archive event, book still verifies",
      threw === true && posCount === 2 && bal === 600 && archCount === 0 && r.ok === true,
      `threw=${threw} msg=${throwMsg} positions=${posCount} bal=${bal} archiveEvents=${archCount}`);
    void book;
  }
  // RS-04 (merged §15): a crash between the archive write and the
  // deletes leaves a PHANTOM RESET, detected by BOTH detectors —
  // T3's verifyResetCompletion (critical reset-incomplete) and T4's
  // verifyResetArchives (critical reset-archive-without-completion)
  // — and fresh entries are refused until the owner re-runs the
  // reset to completion. (Pre-§15 this reported ok; see the §14
  // evidence file for the pre-fix proof.)
  {
    const { client, db } = await freshDb("rs04");
    await openHealthy(client, db, "rs04");
    const cnt = async (t: string) => Number((await q(client, `SELECT COUNT(*) n FROM ${t}`))[0]!.n);
    const counts = { positions: await cnt("positions"), openPositions: 1, logs: await cnt("logs"), equitySnapshots: await cnt("equity_snapshots"), agentLessons: await cnt("agent_lessons") };
    await writeAuditEvent(db as never, "owner", "account_reset_archived", "account", null, null, { counts, archiveHash: "rs04-simulated-archive", balanceBefore: 600, startingBalanceBefore: 500, startingBalanceAfter: 500 });
    client.close();
    const c2 = createClient({ url: "file:/tmp/section14-t4-rs04.db" });
    const db2 = drizzle(c2, { schema });
    setIntegrityAnchorStore(new InMemoryAuditAnchorStore());
    const r = await verifyFullIntegrity(db2 as never);
    const posCount = Number((await q(c2, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    const archCount = Number((await q(c2, "SELECT COUNT(*) n FROM audit_events WHERE action='account_reset_archived'"))[0]!.n);
    const entry = await attemptFreshEntry(db2 as never, "rs04");
    check("S14-RS-04", "RS", "CLOSED (merged §15): phantom reset detected by both detectors (reset-incomplete + reset-archive-without-completion), entries blocked",
      posCount === 2 && archCount === 1 && r.ok === false && hasCritical(r, "reset-incomplete") && hasCritical(r, "reset-archive-without-completion") && entry.ok === false,
      `positions=${posCount} archiveEvents=${archCount} ok=${r.ok} codes=${JSON.stringify(r.discrepancies.map((d) => d.code))}`);
    c2.close();
  }
  // RS-05: the reset itself is detectable afterwards via the chain.
  {
    const { client, db } = await freshDb("rs05");
    await openHealthy(client, db, "rs05");
    await call(db, "resetAccount", OWNER_HUMAN, { startingBalance: 500 });
    const chainBroken = await verifyAuditChain(db as never);
    const arch = (await q(client, "SELECT seq, actor, after_json FROM audit_events WHERE action='account_reset_archived'"))[0]!;
    check("S14-RS-05", "RS", "after a real reset the archive event is in the intact hash chain with the true actor and the pre-reset counts/balances",
      chainBroken === null && arch.actor === "owner" && String(arch.after_json).includes('"balanceBefore":600'),
      `seq=${arch.seq} actor=${arch.actor}`);
  }

  /* ================= GB — entry-blocking matrix ================= */
  type GbCase = { code: string; tag: string; inject: (c: Client, db: Db, book: Awaited<ReturnType<typeof openHealthy>>) => Promise<void>; settleServer: "forex" | "meme"; settleId: (b: Awaited<ReturnType<typeof openHealthy>>) => number; settlePrice: number };
  const gbCases: GbCase[] = [
    { code: "position-field-mismatch", tag: "gb01", inject: async (c, _d, b) => { await c.execute(`UPDATE positions SET entry_price=1.35 WHERE id=${b.gbpId}`); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "position-request-mismatch", tag: "gb02", inject: async (c) => { await c.execute("UPDATE execution_requests SET direction='sell' WHERE idempotency_key='gb02-gbp-1'"); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "position-row-deleted", tag: "gb03", inject: async (c, _d, b) => { await c.execute(`DELETE FROM positions WHERE id=${b.gbpId}`); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "duplicate-open-position", tag: "gb04", inject: async (c) => { await c.execute("DROP INDEX positions_open_asset_unique"); await c.execute("INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES ('Jarvis','GBP/USD','buy',0.1,1.3,'open','gb04-dup-1','council',unixepoch('now')*1000)"); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "position-idempotency-duplicate", tag: "gb05", inject: async (c) => { await c.execute("DROP INDEX positions_idempotency_key_unique"); await c.execute("INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES ('Jarvis','AUD/USD','buy',0.1,0.65,'open','gb05-gbp-1','council',unixepoch('now')*1000)"); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "ledger-mismatch", tag: "gb06", inject: async (c) => { await c.execute("DROP TRIGGER led_g_upd"); await c.execute("UPDATE exposure_ledger SET total_notional_usd = total_notional_usd + 5000 WHERE server='forex'"); await recreateTrigger(c, "led_g_upd"); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "ledger-row-missing", tag: "gb07", inject: async (c) => { await c.execute("DROP TRIGGER led_g_del"); await c.execute("DELETE FROM exposure_ledger WHERE server='forex'"); await recreateTrigger(c, "led_g_del"); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "ledger-permit-flag", tag: "gb08", inject: async (c) => { await c.execute("UPDATE ledger_permit SET flag = 1"); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "trigger-missing", tag: "gb09", inject: async (c) => { await c.execute("DROP TRIGGER led_g_upd"); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "unique-index-missing", tag: "gb10", inject: async (c) => { await c.execute("DROP INDEX positions_open_asset_unique"); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "balance-mismatch", tag: "gb11", inject: async (c, _d, b) => { await c.execute(`UPDATE account SET balance = balance + ${b.eurPnl} WHERE id=1`); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "settlement-id-missing", tag: "gb12", inject: async (c, _d, b) => { await c.execute(`UPDATE positions SET settlement_id=NULL WHERE id=${b.eurId}`); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "settlement-outbox-missing", tag: "gb13", inject: async (c, _d, b) => { await c.execute(`DELETE FROM settlement_outbox WHERE settlement_id='${b.eurSettlementId}'`); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "settlement-record-mismatch", tag: "gb14", inject: async (c, _d, b) => { await c.execute(`UPDATE settlement_outbox SET pnl = pnl + 25 WHERE settlement_id='${b.eurSettlementId}'`); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "settlement-id-reused", tag: "gb15", inject: async (c, _d, b) => { const ctx = { db: () => _d as never, viewer: SCHEDULE }; const s2 = await settlePosition(ctx as never, "forex", b.gbpId, 1.31, "test exit", `${b.eurSettlementId}-gbp`); if (!s2.ok) throw new Error("gb15 setup settle failed"); await c.execute(`UPDATE positions SET settlement_id='${b.eurSettlementId}' WHERE id=${b.gbpId}`); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "settlement-without-position", tag: "gb16", inject: async (c) => { await c.execute("INSERT INTO settlement_outbox (settlement_id, server, position_id, pnl, close_price, close_reason, status, created_at) VALUES ('gb16-fake','forex',999999,25,1.09,'test','pending',unixepoch('now')*1000)"); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "settlement-outbox-mismatch", tag: "gb17", inject: async (c, _d, b) => { await c.execute(`INSERT INTO settlement_outbox (settlement_id, server, position_id, pnl, close_price, close_reason, status, created_at) VALUES ('gb17-phantom','forex',${b.eurId},999,1.095,'test','pending',unixepoch('now')*1000)`); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "closed-position-incomplete", tag: "gb18", inject: async (c, _d, b) => { await c.execute(`UPDATE positions SET close_price=NULL WHERE id=${b.eurId}`); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "audit-chain-broken", tag: "gb19", inject: async (c, _d, b) => { await writeAuditEvent(_d as never, "tester", "gb19_probe", "probe", 1, null, { a: 1 }); const p = (await q(c, "SELECT seq FROM audit_events WHERE action='gb19_probe'"))[0]!; await c.execute("DROP TRIGGER aud_g_upd"); await c.execute(`UPDATE audit_events SET after_json='{"tampered":true}' WHERE seq=${p.seq}`); await recreateTrigger(c, "aud_g_upd"); void b; }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "audit-log-empty", tag: "gb20", inject: async (c) => { await c.execute("DROP TRIGGER aud_g_del"); await c.execute("DELETE FROM audit_events"); await recreateTrigger(c, "aud_g_del"); }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
    { code: "audit-anchor-failed", tag: "gb21", inject: async (c, _d, b) => { void b; }, settleServer: "meme", settleId: (b) => b.dogeId, settlePrice: 0.055 },
  ];
  for (const g of gbCases) {
    const { client, db, store } = await freshDb(g.tag);
    const book = await openHealthy(client, db, g.tag);
    if (g.code === "audit-anchor-failed") {
      const head = await anchorAuditHead(db as never, store);
      if (!head) throw new Error("GB-21 anchor failed");
      await client.execute("DROP TRIGGER aud_g_del");
      await client.execute("DELETE FROM audit_events WHERE seq=(SELECT MAX(seq) FROM audit_events)");
    } else {
      await g.inject(client, db, book);
    }
    const r = g.code === "audit-anchor-failed" ? await verifyFullIntegrity(db, { anchorStore: store }) : await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, g.tag);
    const settled = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, g.settleServer, g.settleId(book), g.settlePrice, "test exit", `${g.tag}-settle`);
    const replay = await executeEntry({ db: () => db as never, viewer: SCHEDULE } as never, { server: "forex", decisionId: null, idempotencyKey: `${g.tag}-gbp-1`, origin: "council", asset: "GBP/USD", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: 1.3, stopLoss: 1.297, takeProfit: 1.306, price: fxQuote("GBP/USD", 1.3), provenance: "ai" });
    // The replay expectation only holds when the GBP position still exists.
    const gbpGone = g.code === "position-row-deleted" || g.code === "duplicate-open-position" || g.code === "position-idempotency-duplicate";
    const replayOk = gbpGone ? true : (replay.ok === true && (replay as { replayed: boolean }).replayed === true && (replay as { positionId: number }).positionId === book.gbpId);
    check(`S14-GB-${g.code}`, "GB", `critical ${g.code}: fresh entry refused with the code in the reason, settlement NOT gated, committed-key replay still returns the original`,
      hasCritical(r, g.code) && entry.ok === false && (entry as { reason: string }).reason.includes(g.code) && settled.ok === true && replayOk === true,
      `entryReason=${(entry as { reason: string }).reason?.slice(0, 90)} settleOk=${settled.ok} replay=${JSON.stringify(replay)}`);
  }
  // GB control: warning-only discrepancies do NOT block entries.
  {
    const { client, db } = await freshDb("gb00");
    await client.execute("INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, close_price, pnl, status, close_reason, idempotency_key, origin, opened_at, closed_at) VALUES ('Jarvis','EUR/USD','buy',0.1,1.08,1.09,10,'closed','test','','council',unixepoch('now')*1000,unixepoch('now')*1000)");
    await client.execute("UPDATE account SET balance=510 WHERE id=1");
    const r = await verifyFullIntegrity(db, { anchorStore: new InMemoryAuditAnchorStore() });
    const entry = await attemptFreshEntry(db, "gb00");
    check("S14-GB-control", "GB", "control: warning-only discrepancies (legacy closed trade, unestablished anchor) do NOT block entries",
      r.ok === true && r.entriesBlocked === false && r.warningCount >= 2 && entry.ok === true,
      `warnings=${r.warningCount} codes=${JSON.stringify(r.discrepancies.map((d) => d.code))}`);
  }
  // GB-22 (merged §15): deleting the account row is CRITICAL
  // (account-row-missing, critical when the server has activity —
  // T3 conditional form, which gives critical here since positions /
  // settlements exist). Fresh entries are refused with the code in
  // the reason, and settlement is refused BEFORE any mutation (T4:
  // the position stays open, no outbox row, no credit lost nowhere).
  // (Pre-§15 this was warning-only and the settlement "succeeded"
  // with its credit landing nowhere; see the §14 evidence file.)
  {
    const { client, db } = await freshDb("gb22");
    const book = await openHealthy(client, db, "gb22");
    await client.execute("DELETE FROM account WHERE id=1");
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "gb22");
    const settled = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", book.gbpId, 1.31, "test exit", "gb22-settle-gbp");
    const obCount = Number((await q(client, "SELECT COUNT(*) n FROM settlement_outbox WHERE settlement_id='gb22-settle-gbp'"))[0]!.n);
    const posRow = (await q(client, `SELECT status FROM positions WHERE id=${book.gbpId}`))[0]!;
    check("S14-GB-22", "GB", "FIXED (merged §15): deleting the account row is CRITICAL (account-row-missing) — fresh entries refused, and settlement is refused before any mutation (position stays open, no outbox row, no credit lost)",
      hasCritical(r, "account-row-missing") && entry.ok === false && (entry as { reason: string }).reason.includes("account-row-missing") && settled.ok === false && (settled as { reason: string }).reason.includes("account row missing") && obCount === 0 && posRow.status === "open",
      `entryOk=${entry.ok} settleOk=${settled.ok} outbox=${obCount} status=${posRow.status} severity=${r.discrepancies.find((d) => d.code === "account-row-missing")?.severity}`);
  }

  /* ================= FI — failure injection ================= */
  // FI-02: the compensating event, through the REAL action: sabotage the
  // permission row write so the action's catch writes a compensating
  // audit event restoring the before-state.
  // §25: the mechanism changed — the permission change now lands in a
  // single MutationService transaction (audit row + row write + permit
  // all commit or roll back together), so a failed row write leaves NO
  // audit row at all instead of a compensating event. The invariant
  // the check pins is unchanged and strictly stronger: the failed
  // change is invisible (no event, row unchanged, replay agrees,
  // permit at rest) — there is nothing to compensate for.
  {
    const { client, db } = await freshDb("fi02");
    await client.execute("CREATE TRIGGER sabotage_perm BEFORE UPDATE ON execution_permissions BEGIN SELECT RAISE(ABORT, 'injected row-write failure'); END");
    let threw = false;
    try { await setPerm(db, OWNER_HUMAN, "rules_only", true, "fi-02 sabotaged enable"); } catch { threw = true; }
    await client.execute("DROP TRIGGER sabotage_perm");
    const st = await verifyPermissionState(db as never);
    const evs = await q(client, "SELECT after_json FROM audit_events WHERE action='execution_permission_set' ORDER BY seq DESC LIMIT 2");
    check("S14-FI-02", "FI", "row-write failure inside setExecutionPermission: action throws, NO audit row is left for the failed change (§25: single-transaction rollback replaces the compensating event), replay agrees, permit back at rest, row unchanged",
      threw === true && (await permRow(client, "rules_only"))?.enabled === 0 && st.ok === true && (await permitFlag(client)) === 0 && evs.length === 0,
      `threw=${threw} replayOk=${st.ok} permit=${await permitFlag(client)} permissionSetEvents=${evs.length}`);
  }
  // FI-04: crash between position insert and its position_opened audit
  // event (position + committed request exist, no audit event).
  {
    const { client, db } = await freshDb("fi04");
    await client.execute("INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES ('Jarvis','EUR/USD','buy',0.1,1.08,'open','fi04-crash-1','council',unixepoch('now')*1000)");
    const posId = Number((await q(client, "SELECT id FROM positions WHERE idempotency_key='fi04-crash-1'"))[0]!.id);
    await client.execute("INSERT INTO execution_requests (idempotency_key, server, asset, direction, origin, status, position_id, created_at, updated_at) VALUES ('fi04-crash-1','forex','EUR/USD','buy','council','committed',?,unixepoch('now')*1000,unixepoch('now')*1000)", [posId]);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "fi04");
    check("S14-FI-04", "FI", "FIXED: position + committed request but NO position_opened audit event (crash window / deleted event) is now CRITICAL and blocks entries — before the fix it was a warning only",
      r.ok === false && hasCritical(r, "position-opened-event-missing") && entry.ok === false,
      `codes=${JSON.stringify(r.discrepancies.map((d) => d.code))}`);
  }
  // FI-05: crash residue in the LEDGER permit (flag stuck at 1).
  {
    const { client, db } = await freshDb("fi05");
    await openHealthy(client, db, "fi05");
    await client.execute("UPDATE ledger_permit SET flag = 1");
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "fi05");
    check("S14-FI-05", "FI", "ledger_permit flag stuck at 1 is CRITICAL (ledger-permit-flag) and blocks entries",
      r.ok === false && hasCritical(r, "ledger-permit-flag") && entry.ok === false, `codes=${JSON.stringify(r.discrepancies.map((d) => d.code))}`);
  }
  // FI-06: a position with NEITHER source record stays a WARNING (any
  // key) — the deletion of both sources is unprovable from the position
  // row alone: remediation-0016's fixtures insert keyed rows directly,
  // and a broader critical rule broke 0016 T03-01/T03-02/T03-04 in the
  // §14 regression run. The provable case is a surviving request
  // without its audit event (FI-04 / FG-06 above).
  {
    const { client, db } = await freshDb("fi06");
    await client.execute("INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES ('Jarvis','EUR/USD','buy',0.1,1.08,'open','fi06-nokey-1','council',unixepoch('now')*1000)");
    await client.execute("INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES ('Jarvis','GBP/USD','buy',0.1,1.3,'open','','council',unixepoch('now')*1000)");
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "fi06");
    check("S14-FI-06", "FI", "neither-source rows (keyed or legacy) stay warnings, not criticals, and entries stay open — both-sources-deleted is unprovable from the row alone (0016 fixtures prove direct inserts exist)",
      r.ok === true && r.entriesBlocked === false && r.discrepancies.filter((d) => d.code === "position-unverifiable").length === 2 && entry.ok === true,
      `codes=${JSON.stringify(r.discrepancies.map((d) => `${d.code}:${d.severity}`))} entryOk=${entry.ok}`);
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
  console.log(`\n==== section14-t4: ${passed}/${results.length} PASS ====`);
  for (const [g, c] of [...byGroup.entries()].sort()) console.log(`  ${g}: ${c.pass} pass / ${c.fail} fail`);
  if (failed.length) { console.log("FAILURES:"); for (const r of failed) console.log(`  ${r.id} ${r.title} :: ${r.detail}`); }
  const evidence = {
    suite: "section14-t4",
    task: "Section 14 Task 4 — permission and integrity adversarial regression",
    bun: Bun.version,
    sqlite: sqliteVersion,
    total: results.length,
    passed,
    failed: failed.length,
    groups: Object.fromEntries(byGroup),
    results,
  };
  writeFileSync(new URL("../../evidence/test-section14-t4-evidence.json", import.meta.url).pathname, JSON.stringify(evidence, null, 2));
  console.log("evidence: ../../evidence/test-section14-t4-evidence.json");
  if (failed.length) process.exit(1);
}

async function permEventCount(c: Client, key?: string) {
  const rows = key === undefined
    ? await q(c, "SELECT COUNT(*) n FROM audit_events WHERE action = 'execution_permission_set'")
    : await q(c, "SELECT COUNT(*) n FROM audit_events WHERE action = 'execution_permission_set' AND json_extract(after_json, '$.key') = ?", [key]);
  return (rows[0]!.n as number);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
