/**
 * Section 15 Task 4 — Detection surface: make silent failure loud.
 * Runs ONLY against fresh temp databases built from all migrations in drizzle/.
 * Never touches production. Run with Bun from the repo copy root:
 *   bun tests/section15-t4.test.ts
 *
 * What this suite proves (S15-*), against the §14 residuals:
 *  GAP-*  Anchor-advance gap: events that reach the log without an
 *         anchor advance. A gap of >1 above a PERSISTENT anchored head
 *         is Critical (audit-anchor-gap), and the advance refuses to
 *         bless ≥2 FOREIGN unanchored events (a write may cover at
 *         most one foreign event — the O-1 crash window — and a
 *         concurrent writer may advance to its own seq only); reads
 *         (getHealth) never bless a gap >1. A gap of exactly 1 stays
 *         an accepted residual (O-1 crash window) — the checks titled
 *         RESIDUAL assert the single-event forgery is STILL
 *         undetectable, honestly, not as a pass-by-silence.
 *  RS-*   Phantom reset: an archive event with no later completed
 *         event is Critical (reset-archive-without-completion); only
 *         a completed reset explains orphans; re-running the reset
 *         recovers. Orphan explanation is ordered by audit SEQ, not
 *         wall-clock time (same-ms rows are not orderable by
 *         createdAt).
 *  AC-*   Account-row deletion: Critical (account-row-missing);
 *         entries refused AND settlements refused pre-mutation (no
 *         credit lost nowhere). Plus the getHealth self-heal
 *         observation: ensureAccount re-seeds a deleted row at
 *         $100,000, and the lost P&L then surfaces as
 *         balance-mismatch. Plus gate scoping: a missing row blocks
 *         only its own server's entries, never the other server's
 *         (AC-04 — the 11c regression).
 *  MF-*   Both-components-rolled-back-together, via the new
 *         owner-only verifyBackupManifest action against a stored
 *         manifest: DB rollback, anchor rollback, both-together vs a
 *         NEWER manifest (detected) and vs the SAME-POINT manifest
 *         (undetectable — asserted as the documented residual).
 *  GT-*   The Critical-integrity gate end to end: entries blocked
 *         while Critical (incl. the new codes) under off mode AND
 *         production mode; settlements NOT integrity-gated in off
 *         mode (but refused when the account row is missing, and
 *         blocked in production mode while the anchor is down);
 *         corrupt/unavailable anchor store interaction (clean
 *         rejection in off mode, throw in production mode); replay
 *         of a committed key still returns the original while fresh
 *         entries are blocked.
 *
 * Checks are named S15-*. A check titled "RESIDUAL:" asserts an attack
 * that is PROVEN UNDETECTED (the expected outcome is the undetected
 * state — the check passes when the residual reproduces, and the
 * evidence file records it as open). Bun 1.4.4 (installed); the
 * programme pins 1.3.10 but no 1.3.10 binary exists in this
 * environment.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import {
  executeEntry, settlePosition, writeAuditEvent, setIntegrityAnchorStore,
  setAuditAnchorGate, verifyAuditChain, sha256Hex,
  advanceAuditAnchor, resetStartupAnchorVerification,
  reconcileEmergencyOutbox,
} from "../server/src/execution";
import {
  verifyFullIntegrity, anchorAuditHead,
  InMemoryAuditAnchorStore, type IntegrityReport,
} from "../server/src/ledgerVerify";
import { FileAuditAnchorStore, verifyAnchorStatus } from "../server/src/auditAnchor";
import { captureBackupManifest, type BackupManifest } from "../server/src/auditBackup";
import {
  resolveSecurityConfig, setSecurityConfig, resetSecurityConfig,
} from "../server/src/securityMode";

const results: { id: string; group: string; title: string; pass: boolean; detail: string }[] = [];
function check(id: string, group: string, title: string, pass: boolean, detail = "") {
  results.push({ id, group, title, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} ${detail}`);
}

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const TMP = "/tmp/section15-t4";
rmSync(TMP, { force: true, recursive: true });
mkdirSync(TMP, { recursive: true });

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
function dbPath(tag: string) {
  return `${TMP}/${tag}.db`;
}
async function freshDb(tag: string): Promise<{ client: Client; db: Db; path: string }> {
  const path = dbPath(tag);
  rmSync(path, { force: true });
  rmSync(`${path}-wal`, { force: true });
  rmSync(`${path}-shm`, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  await applyAll(client);
  await client.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, updated_at) VALUES (1, 1000, 1000, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  return { client, db, path };
}
async function reopenDb(path: string): Promise<{ client: Client; db: Db }> {
  const client = createClient({ url: `file:${path}` });
  return { client, db: drizzle(client, { schema }) };
}
async function closeDb(client: Client) {
  try { await client.execute("PRAGMA wal_checkpoint(TRUNCATE)"); } catch { /* not WAL */ }
  const c = client as unknown as { close?: () => unknown };
  if (typeof c.close === "function") await c.close();
}

/** Pin the process-wide security config + gate stores for one scenario
 * (the equivalent of a process starting with this environment), exactly
 * as section14-t2's pinConfig does. Returns the file store. */
function pinOff(anchorPath: string) {
  resetSecurityConfig();
  const cfg = resolveSecurityConfig({ AUDIT_ANCHOR_PATH: anchorPath });
  setSecurityConfig(cfg);
  const store = cfg.anchor.store as FileAuditAnchorStore;
  setAuditAnchorGate(store);
  setIntegrityAnchorStore(store);
  resetStartupAnchorVerification();
  return store;
}
function pinProd(anchorPath: string) {
  resetSecurityConfig();
  const cfg = resolveSecurityConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: anchorPath });
  setSecurityConfig(cfg);
  const store = cfg.anchor.store as FileAuditAnchorStore;
  setAuditAnchorGate(store);
  setIntegrityAnchorStore(store);
  resetStartupAnchorVerification();
  return store;
}
function unpin() {
  resetSecurityConfig();
  setAuditAnchorGate(null);
  setIntegrityAnchorStore(null);
  resetStartupAnchorVerification();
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

const hasCritical = (r: IntegrityReport, code: string) => r.discrepancies.some((d) => d.code === code && d.severity === "critical");
const hasAny = (r: IntegrityReport, code: string) => r.discrepancies.some((d) => d.code === code);

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
// §28 viewer admission: direct executeEntry/settlePosition (and other
// internal entry points) refuse fabricated viewers; admit the honest
// fixture viewers through the real guards, matching their classes —
// owner via the owner guard, schedule via the tick guard.
requireOwnerHuman({ viewer: OWNER_HUMAN } as never);
requireOwnerOrSchedule({ viewer: SCHEDULE } as never);
function ctxFor(db: Db, viewer?: unknown) {
  const base: Record<string, unknown> = { db: () => db as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);
type Health = { integrity: { permissionsOk: boolean; permissionMismatches: number; auditAnchor: string; auditDetail: string | null; unanchoredEvents: number; security: { productionReady: boolean; productionBlockReason: string | null }; reconciliation: IntegrityReport } };
const getHealth = async (db: Db, viewer?: unknown) =>
  (await (Actions.getHealth.handler as (c: never, a: never) => Promise<Health>)(ctxFor(db, viewer), {}));

/** Append one hash-correct audit event by direct SQL, bypassing
 * writeAuditEvent (and therefore bypassing the anchor advance) —
 * the attacker's-eye view of "an event reached the log without an
 * anchor advance". Returns its seq. */
async function forgeEvent(c: Client, action: string, after: unknown): Promise<number> {
  const head = (await q(c, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0]!;
  const seq = (head.seq as number) + 1;
  const prevHash = head.hash as string;
  const actor = "forged-actor";
  const beforeJson = "null";
  const afterJson = JSON.stringify(after);
  const hash = sha256Hex(`${prevHash}|${seq}|${actor}|${action}|probe||${beforeJson}|${afterJson}`);
  await c.execute({ sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?, ?, ?, 'probe', NULL, ?, ?, ?, ?, unixepoch('now')*1000)", args: [seq, actor, action, beforeJson, afterJson, prevHash, hash] });
  return seq;
}

/** Hash-correct chain relink from seq `fromSeq` onward (same shape as
 * section14-t4). Requires aud_g_upd already dropped. */
async function relinkChainFrom(c: Client, fromSeq: number): Promise<string> {
  const rows = await q(c, "SELECT seq, actor, action, entity, entity_id, before_json, after_json FROM audit_events WHERE seq >= ? ORDER BY seq ASC", [fromSeq]);
  let prev = "";
  if (fromSeq > 1) {
    const prior = (await q(c, "SELECT hash FROM audit_events WHERE seq = ?", [fromSeq - 1]))[0];
    prev = String(prior?.hash ?? "");
  }
  for (const r of rows) {
    const hash = sha256Hex(`${prev}|${r.seq}|${r.actor}|${r.action}|${r.entity}|${r.entity_id ?? ""}|${r.before_json}|${r.after_json}`);
    await c.execute({ sql: "UPDATE audit_events SET prev_hash = ?, hash = ? WHERE seq = ?", args: [prev, hash, r.seq] });
    prev = hash;
  }
  return prev;
}

async function maxSeq(c: Client): Promise<number> {
  return Number((await q(c, "SELECT MAX(seq) m FROM audit_events"))[0]!.m);
}

const MIG_0023 = readFileSync(MIG_DIR + "0023_remediation_db_invariants.sql", "utf8");
const MIG_0024 = readFileSync(MIG_DIR + "0024_remediation_permission_authority.sql", "utf8");
function recreateTrigger(client: Client, name: string) {
  for (const src of [MIG_0023, MIG_0024]) {
    const stmt = src.split("--> statement-breakpoint").map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim()).find((s) => s.startsWith("CREATE TRIGGER") && s.includes(`\`${name}\``));
    if (stmt) return client.execute(stmt);
  }
  throw new Error(`trigger ${name} statement not found in 0023/0024`);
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
  /* ================= GAP — anchor-advance gap ================= */
  // GAP-01: two forged events appended after a persistent anchor —
  // Critical audit-anchor-gap, the advance refuses, health refuses.
  {
    const anchorPath = `${TMP}/gap01-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    const { client, db } = await freshDb("gap01");
    const store = pinOff(anchorPath);
    const book = await openHealthy(client, db, "gap01");
    void book;
    const anchored = await store.getHead();
    const f1 = await forgeEvent(client, "s15_probe", { n: 1 });
    const f2 = await forgeEvent(client, "s15_probe", { n: 2 });
    const r = await verifyFullIntegrity(db as never, { anchorStore: store });
    const entry = await attemptFreshEntry(db, "gap01");
    let advanceErr = "";
    try { await advanceAuditAnchor(db as never); } catch (e) { advanceErr = (e as Error).message; }
    const headAfter = await store.getHead();
    const h = await getHealth(db, OWNER_HUMAN);
    const headAfterHealth = await store.getHead();
    check("S15-GAP-01", "GAP", "FIXED: two events appended after a persistent anchor are Critical audit-anchor-gap; fresh entries refused with the code; the advance refuses (anchor head unchanged) and getHealth reports failed without advancing",
      anchored !== null && f2 === f1 + 1 && hasCritical(r, "audit-anchor-gap") && entry.ok === false && (entry as { reason: string }).reason.includes("audit-anchor-gap")
      && advanceErr.includes("refusing to advance") && headAfter?.seq === anchored.seq
      && h.integrity.auditAnchor === "failed" && headAfterHealth?.seq === anchored.seq,
      `anchored=${anchored?.seq} forged=${f1},${f2} gapCodes=${JSON.stringify(r.discrepancies.map((d) => d.code))} advanceErr=${advanceErr.slice(0, 100)} health=${h.integrity.auditAnchor}`);
    unpin();
  }
  // GAP-02: ONE forged event — the accepted residual. Gap of 1 is
  // indistinguishable from the O-1 commit→putHead crash window, so
  // verification passes and the next advance blesses it. Asserted
  // honestly as STILL UNDETECTED.
  {
    const anchorPath = `${TMP}/gap02-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    const { client, db } = await freshDb("gap02");
    const store = pinOff(anchorPath);
    await openHealthy(client, db, "gap02");
    const anchored = await store.getHead();
    const f1 = await forgeEvent(client, "s15_probe", { n: 1 });
    const r = await verifyFullIntegrity(db as never, { anchorStore: store });
    const h = await getHealth(db, OWNER_HUMAN);
    const headAfter = await store.getHead();
    check("S15-GAP-02", "GAP", "RESIDUAL: ONE forged event (gap of 1) is STILL UNDETECTED — verification ok, and the next health read advances the anchor past it (blessed); only the O-1 crash window makes this indistinguishable, and no in-system check can tell them apart",
      anchored !== null && r.ok === true && r.auditAnchor === "ok" && h.integrity.auditAnchor === "ok" && headAfter !== null && headAfter.seq >= f1,
      `anchored=${anchored?.seq} forged=${f1} ok=${r.ok} health=${h.integrity.auditAnchor} headAfter=${headAfter?.seq}`);
    unpin();
  }
  // GAP-03 (CORRECTED 2026-12-09 after the 14T-7 deadlock): one
  // forgery + one legitimate write is BLESSED by the write — and that
  // is CORRECT, not a bug. A single foreign unanchored event is
  // indistinguishable from the O-1 crash window (a legitimate writer
  // committed one event and died before advancing), and §14 T1's
  // 14T-9c3 REQUIRES the next write to heal a stranded event. The two
  // requirements are contradictory on this log: any rule that refuses
  // to bless one forgery also bricks the system after a single crash
  // (every later write would refuse, forever, until an owner
  // re-anchors). The sound rule is therefore "at most ONE foreign
  // unanchored event" — the write may cover one foreign event (the
  // crash window) and refuses two or more (GAP-01). A lone forgery is
  // thus the irreducible residual: it is never flagged, and the next
  // write or health read blesses it. Closing it needs an authority
  // outside this log (D-7 external/timestamping anchor). Asserted
  // honestly as STILL UNDETECTED, with the mechanism made explicit.
  {
    const anchorPath = `${TMP}/gap03-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    const { client, db } = await freshDb("gap03");
    const store = pinOff(anchorPath);
    await openHealthy(client, db, "gap03");
    const anchored = await store.getHead();
    const f1 = await forgeEvent(client, "s15_probe", { n: 1 });
    let writeErr = "";
    try { await writeAuditEvent(db as never, "tester", "s15_legit", "probe", 1, null, { a: 1 }); } catch (e) { writeErr = (e as Error).message; }
    const headAfter = await store.getHead();
    const r = await verifyFullIntegrity(db as never, { anchorStore: store });
    check("S15-GAP-03", "GAP", "RESIDUAL (corrected): one forgery followed by one legitimate write is BLESSED by the write — the write succeeds, the anchor advances past the forgery (foreign=1, the O-1 crash window), and verification afterwards is ok; this is the same path that heals a crash-stranded event (14T-9c3) and cannot be distinguished from it, so a lone forgery is undetectable and only ≥2 foreign events are refused (GAP-01)",
      anchored !== null && writeErr === "" && (await maxSeq(client)) === f1 + 1
      && headAfter !== null && headAfter.seq === f1 + 1 && r.ok === true,
      `anchored=${anchored?.seq} forged=${f1} maxSeq=${await maxSeq(client)} writeErr=${writeErr.slice(0, 90)} headAfter=${headAfter?.seq} ok=${r.ok}`);
    unpin();
  }
  // GAP-04: two plain direct-SQL writes bypassing writeAuditEvent
  // (no forgery, just bypass) — same Critical gap.
  {
    const anchorPath = `${TMP}/gap04-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    const { client, db } = await freshDb("gap04");
    const store = pinOff(anchorPath);
    await openHealthy(client, db, "gap04");
    const anchored = await store.getHead();
    await forgeEvent(client, "s15_probe", { n: 1 });
    await forgeEvent(client, "s15_probe", { n: 2 });
    const r = await verifyFullIntegrity(db as never, { anchorStore: store });
    const entry = await attemptFreshEntry(db, "gap04");
    check("S15-GAP-04", "GAP", "FIXED: two direct-SQL audit writes bypassing writeAuditEvent are Critical audit-anchor-gap and block fresh entries (the bypass itself is now loud, not just the content)",
      anchored !== null && hasCritical(r, "audit-anchor-gap") && entry.ok === false && (entry as { reason: string }).reason.includes("audit-anchor-gap"),
      `anchored=${anchored?.seq} codes=${JSON.stringify(r.discrepancies.map((d) => d.code))}`);
    unpin();
  }
  // GAP-05 control: legitimate writes advance cleanly — gap stays 0,
  // anchor tracks the head, entries open.
  {
    const anchorPath = `${TMP}/gap05-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    const { client, db } = await freshDb("gap05");
    const store = pinOff(anchorPath);
    await openHealthy(client, db, "gap05");
    await writeAuditEvent(db as never, "tester", "s15_legit", "probe", 1, null, { a: 1 });
    await writeAuditEvent(db as never, "tester", "s15_legit", "probe", 2, null, { a: 2 });
    const st = await verifyAnchorStatus(db as never, store);
    const r = await verifyFullIntegrity(db as never, { anchorStore: store });
    const entry = await attemptFreshEntry(db, "gap05");
    check("S15-GAP-05", "GAP", "control: legitimate writes through writeAuditEvent keep the gap at 0, the anchor tracks the head, and entries stay open",
      st.status === "ok" && st.unanchoredCount === 0 && r.ok === true && entry.ok === true,
      `status=${st.status} unanchored=${st.status === "ok" ? st.unanchoredCount : "?"} ok=${r.ok}`);
    unpin();
  }
  // GAP-06 control: tampering an ANCHORED event (rewrite + hash-correct
  // relink) IS detected — the head hash moves, anchor-head-mismatch.
  {
    const anchorPath = `${TMP}/gap06-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    const { client, db } = await freshDb("gap06");
    const store = pinOff(anchorPath);
    const book = await openHealthy(client, db, "gap06");
    const anchored = await store.getHead();
    const ev = (await q(client, "SELECT seq FROM audit_events WHERE action='position_opened' AND entity='positions' AND entity_id=?", [book.gbpId]))[0]!;
    await client.execute("DROP TRIGGER aud_g_upd");
    await client.execute(`UPDATE audit_events SET after_json='{\"tampered\":true}' WHERE seq=${ev.seq}`);
    await relinkChainFrom(client, Number(ev.seq));
    await recreateTrigger(client, "aud_g_upd");
    const r = await verifyFullIntegrity(db as never, { anchorStore: store });
    const entry = await attemptFreshEntry(db, "gap06");
    check("S15-GAP-06", "GAP", "control: in-place tampering of an ANCHORED event + hash-correct relink is detected (anchor-head-mismatch critical) and entries are refused",
      anchored !== null && hasCritical(r, "audit-anchor-failed") && r.auditAnchor === "failed" && entry.ok === false,
      `anchored=${anchored?.seq} anchor=${r.auditAnchor} codes=${JSON.stringify(r.discrepancies.map((d) => d.code))}`);
    unpin();
  }
  // GAP-07: in-place tampering confined to the single UNANCHORED tail
  // event is STILL UNDETECTED (residual — same O-1 window as GAP-02).
  {
    const anchorPath = `${TMP}/gap07-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    const { client, db } = await freshDb("gap07");
    const store = pinOff(anchorPath);
    await openHealthy(client, db, "gap07");
    const anchored = await store.getHead();
    const f1 = await forgeEvent(client, "s15_probe", { n: 1 });
    // Tamper the forged tail event in place and fix its hash (it is
    // the head, so no relink is needed — the chain still verifies).
    const head = (await q(client, "SELECT prev_hash FROM audit_events WHERE seq=?", [f1]))[0]!;
    const newAfter = JSON.stringify({ n: 999, tampered: true });
    const newHash = sha256Hex(`${head.prev_hash as string}|${f1}|forged-actor|s15_probe|probe||null|${newAfter}`);
    await client.execute("DROP TRIGGER aud_g_upd");
    await client.execute({ sql: "UPDATE audit_events SET after_json=?, hash=? WHERE seq=?", args: [newAfter, newHash, f1] });
    await recreateTrigger(client, "aud_g_upd");
    const r = await verifyFullIntegrity(db as never, { anchorStore: store });
    check("S15-GAP-07", "GAP", "RESIDUAL: in-place tampering confined to the single unanchored tail event is STILL UNDETECTED — chain verifies, anchored row intact, gap is 1 (the O-1 window again); only an authority outside this log (out-of-band manifest / external anchor) could see it",
      anchored !== null && r.ok === true && r.auditChainOk === true && r.auditAnchor === "ok",
      `anchored=${anchored?.seq} forged=${f1} ok=${r.ok} chainOk=${r.auditChainOk}`);
    unpin();
  }
  // GAP-08: reanchorAudit over a gap NAMES the blessing — the returned
  // detail counts the events being blessed, and the anchor advances
  // only by that explicit owner act.
  {
    const anchorPath = `${TMP}/gap08-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    const { client, db } = await freshDb("gap08");
    const store = pinOff(anchorPath);
    await openHealthy(client, db, "gap08");
    const anchored = await store.getHead();
    await forgeEvent(client, "s15_probe", { n: 1 });
    await forgeEvent(client, "s15_probe", { n: 2 });
    const before = await verifyFullIntegrity(db as never, { anchorStore: store });
    // §25: the re-anchor is now audited (one audit_reanchored event),
    // so maxSeq AFTER the call is one higher than the head that was
    // anchored. The anchored head is the head as it stood when the
    // re-anchor ran — capture it before the call; the audit event
    // itself is covered by the post-commit anchor advance.
    const maxBefore = await maxSeq(client);
    const re = await call(db, "reanchorAudit", OWNER_HUMAN, {}) as { anchoredSeq: number; detail: string };
    const after = await verifyFullIntegrity(db as never, { anchorStore: store });
    const reanchorEvents = Number(((await client.execute("SELECT COUNT(*) c FROM audit_events WHERE action = 'audit_reanchored'")).rows[0] as { c: number }).c);
    check("S15-GAP-08", "GAP", "FIXED: the explicit owner re-anchor over a gap names the blessing in its detail (2 events) and only then clears the gap — the blessing is recorded, not silent (§25: anchoredSeq is the pre-call head; the +1 is the re-anchor's own audit event)",
      anchored !== null && hasCritical(before, "audit-anchor-gap") && re.detail.includes("2 event(s)") && after.ok === true && re.anchoredSeq === maxBefore && reanchorEvents === 1,
      `anchored=${anchored?.seq} detail=${re.detail.slice(0, 200)} afterOk=${after.ok} maxBefore=${maxBefore} reanchorEvents=${reanchorEvents}`);
    unpin();
  }

  /* ================= RS — phantom reset ================= */
  // RS-01: real resetAccount writes BOTH archive and completed events
  // (with the counts actually deleted), verification is ok, and the
  // orphaned requests/outbox rows are warnings, not criticals.
  {
    const { client, db } = await freshDb("rs01");
    const book = await openHealthy(client, db, "rs01");
    void book;
    const res = await call(db, "resetAccount", OWNER_HUMAN, { startingBalance: 500 }) as { ok: boolean };
    const posCount = Number((await q(client, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    const bal = Number((await q(client, "SELECT balance FROM account WHERE id=1"))[0]!.balance);
    const arch = (await q(client, "SELECT after_json FROM audit_events WHERE action='account_reset_archived' ORDER BY seq DESC LIMIT 1"))[0]!;
    const comp = (await q(client, "SELECT seq, after_json FROM audit_events WHERE action='account_reset_completed' ORDER BY seq DESC LIMIT 1"))[0]!;
    const archSeq = Number((await q(client, "SELECT seq FROM audit_events WHERE action='account_reset_archived' ORDER BY seq DESC LIMIT 1"))[0]!.seq);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "rs01");
    check("S15-RS-01", "RS", "FIXED: real resetAccount writes archive AND completed events (completed counts match the deletes), verification ok, orphans are warnings, entries open",
      res.ok === true && posCount === 0 && bal === 500 && String(arch.after_json).includes('"positions":2')
      && String(comp.after_json).includes('"positions":2') && Number(comp.seq) > archSeq
      && r.ok === true && r.discrepancies.some((d) => d.code === "position-orphaned-by-reset")
      && r.discrepancies.some((d) => d.code === "settlement-orphaned-by-reset") && entry.ok === true,
      `positions=${posCount} bal=${bal} completed=${String(comp.after_json).slice(0, 120)} ok=${r.ok} codes=${JSON.stringify(r.discrepancies.map((d) => d.code))}`);
  }
  // RS-02: real resetMemePortfolio — same, meme side, Forex untouched.
  {
    const { client, db } = await freshDb("rs02");
    const book = await openHealthy(client, db, "rs02");
    const res = await call(db, "resetMemePortfolio", OWNER_HUMAN, { startingBalance: 1000 }) as { ok: boolean };
    const posCount = Number((await q(client, "SELECT COUNT(*) n FROM meme_positions"))[0]!.n);
    const fxCount = Number((await q(client, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    const bal = Number((await q(client, "SELECT balance FROM meme_account WHERE id=1"))[0]!.balance);
    const comp = (await q(client, "SELECT after_json FROM audit_events WHERE action='meme_portfolio_reset_completed' ORDER BY seq DESC LIMIT 1"))[0]!;
    const r = await verifyFullIntegrity(db);
    check("S15-RS-02", "RS", "FIXED: real resetMemePortfolio writes archive AND completed events, Forex untouched, verification ok",
      res.ok === true && posCount === 0 && fxCount === 2 && bal === 1000 && String(comp.after_json).includes('"memePositions":1') && r.ok === true,
      `memePos=${posCount} fxPos=${fxCount} bal=${bal} ok=${r.ok}`);
    void book;
  }
  // RS-03: phantom archive, then RECOVERY by re-running the reset —
  // the re-run's completion satisfies the dangling archive too.
  {
    const { client, db } = await freshDb("rs03");
    await openHealthy(client, db, "rs03");
    await writeAuditEvent(db as never, "owner", "account_reset_archived", "account", null, { positions: 2, openPositions: 1 }, { balanceBefore: 600, startingBalanceBefore: 500, startingBalanceAfter: 500 });
    const rBefore = await verifyFullIntegrity(db);
    const entryBefore = await attemptFreshEntry(db, "rs03");
    const res = await call(db, "resetAccount", OWNER_HUMAN, { startingBalance: 500 }) as { ok: boolean };
    const rAfter = await verifyFullIntegrity(db);
    // NOTE: a fresh idempotency key — the pre-reset attempt's key
    // stays durably REJECTED, and replaying it would (correctly)
    // return that rejection, not a fresh entry.
    const entryAfter = await attemptFreshEntry(db, "rs03b");
    const compCount = Number((await q(client, "SELECT COUNT(*) n FROM audit_events WHERE action='account_reset_completed'"))[0]!.n);
    check("S15-RS-03", "RS", "FIXED: a phantom archive blocks entries (Critical reset-archive-without-completion); re-running the reset to completion clears it — verification ok, entries open again",
      hasCritical(rBefore, "reset-archive-without-completion") && entryBefore.ok === false
      && res.ok === true && compCount === 1 && rAfter.ok === true && entryAfter.ok === true,
      `beforeOk=${rBefore.ok} afterOk=${rAfter.ok} completed=${compCount} entryAfter=${entryAfter.ok}`);
  }
  // RS-04: meme phantom — archive with no completion, meme server.
  {
    const { client, db } = await freshDb("rs04");
    await openHealthy(client, db, "rs04");
    await writeAuditEvent(db as never, "owner", "meme_portfolio_reset_archived", "meme_account", null, { memePositions: 1, openPositions: 1 }, { balanceBefore: 1000, startingBalanceBefore: 1000, startingBalanceAfter: 1000 });
    const r = await verifyFullIntegrity(db);
    const memeEntry = await attemptFreshEntry(db, "rs04", "meme");
    const fxEntry = await attemptFreshEntry(db, "rs04-fx", "forex");
    check("S15-RS-04", "RS", "FIXED: a meme phantom archive is Critical reset-archive-without-completion (server meme) and blocks MEME entries — the gate is server-scoped, so a forex entry on the healthy server still opens (AC-04)",
      hasCritical(r, "reset-archive-without-completion") && r.discrepancies.find((d) => d.code === "reset-archive-without-completion")?.server === "meme" && memeEntry.ok === false && fxEntry.ok === true,
      `codes=${JSON.stringify(r.discrepancies.map((d) => `${d.code}:${d.server}`))} memeEntry=${memeEntry.ok} fxEntry=${fxEntry.ok}`);
  }
  // RS-05: an orphan created AFTER the completed reset is NOT
  // explained — Critical position-row-deleted.
  {
    const { client, db } = await freshDb("rs05");
    await openHealthy(client, db, "rs05");
    await call(db, "resetAccount", OWNER_HUMAN, { startingBalance: 500 });
    const fresh = await attemptFreshEntry(db, "rs05");
    if (!fresh.ok) throw new Error(`rs05 setup entry failed: ${JSON.stringify(fresh)}`);
    const posId = (fresh as { positionId: number }).positionId;
    await client.execute(`DELETE FROM positions WHERE id=${posId}`);
    const r = await verifyFullIntegrity(db);
    check("S15-RS-05", "RS", "a position deleted AFTER a completed reset is Critical position-row-deleted for THAT position (the pre-reset orphans stay warnings — only the post-reset deletion is critical)",
      hasCritical(r, "position-row-deleted") && r.discrepancies.some((d) => d.code === "position-row-deleted" && d.entityId === posId),
      `codes=${JSON.stringify(r.discrepancies.map((d) => `${d.code}:${d.entityId}`))}`);
  }

  /* ================= AC — account-row deletion ================= */
  // AC-01: forex account row deleted — Critical; entry refused;
  // settlement refused pre-mutation; restoring the row recovers.
  {
    const { client, db } = await freshDb("ac01");
    const book = await openHealthy(client, db, "ac01");
    await client.execute("DELETE FROM account WHERE id=1");
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "ac01");
    const settled = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", book.gbpId, 1.31, "test exit", "ac01-settle-gbp");
    const obCount = Number((await q(client, "SELECT COUNT(*) n FROM settlement_outbox WHERE settlement_id='ac01-settle-gbp'"))[0]!.n);
    const posRow = (await q(client, `SELECT status FROM positions WHERE id=${book.gbpId}`))[0]!;
    // Owner restores the row with the true balance (500 start + 100
    // closed EUR P&L = 600): verification goes ok and settlement works.
    await client.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 600, 500, unixepoch('now')*1000)");
    const r2 = await verifyFullIntegrity(db);
    const settled2 = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", book.gbpId, 1.31, "test exit", "ac01-settle-gbp2");
    check("S15-AC-01", "AC", "FIXED: deleted forex account row is Critical account-row-missing — entries refused, settlement refused BEFORE any mutation (position stays open, no outbox row); restoring the row recovers verification and settlement",
      hasCritical(r, "account-row-missing") && entry.ok === false && (entry as { reason: string }).reason.includes("account-row-missing")
      && settled.ok === false && (settled as { reason: string }).reason.includes("account row missing") && obCount === 0 && posRow.status === "open"
      && r2.ok === true && settled2.ok === true,
      `entryOk=${entry.ok} settleOk=${settled.ok} outbox=${obCount} status=${posRow.status} afterOk=${r2.ok} settle2=${JSON.stringify(settled2)}`);
  }
  // AC-02: meme account row deleted — same, meme side.
  {
    const { client, db } = await freshDb("ac02");
    const book = await openHealthy(client, db, "ac02");
    await client.execute("DELETE FROM meme_account WHERE id=1");
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "ac02", "meme");
    const settled = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "meme", book.dogeId, 0.055, "test exit", "ac02-settle-doge");
    const obCount = Number((await q(client, "SELECT COUNT(*) n FROM settlement_outbox WHERE settlement_id='ac02-settle-doge'"))[0]!.n);
    check("S15-AC-02", "AC", "FIXED: deleted meme account row is Critical account-row-missing (server meme) — meme entries refused, meme settlement refused pre-mutation (no outbox row)",
      hasCritical(r, "account-row-missing") && r.discrepancies.find((d) => d.code === "account-row-missing")?.server === "meme"
      && entry.ok === false && settled.ok === false && obCount === 0,
      `entryOk=${entry.ok} settleOk=${settled.ok} outbox=${obCount}`);
  }
  // AC-03: getHealth SELF-HEALS a deleted row — and that is itself
  // observable: ensureAccount re-seeds it (unaudited, pre-existing).
  // §28 fix2b changed the seed from the legacy $100,000 defaults to
  // the SAFE state (zero balance, kill switch ON), so a deletion can
  // no longer resurrect a tradable-scale balance; the closed-trade
  // P&L lost in between still surfaces as a balance-mismatch
  // Critical. This check pins the new seed at equal strength.
  {
    const { client, db } = await freshDb("ac03");
    const book = await openHealthy(client, db, "ac03");
    void book;
    await client.execute("DELETE FROM account WHERE id=1");
    const h = await getHealth(db, OWNER_HUMAN);
    const row = (await q(client, "SELECT balance, starting_balance, kill_switch FROM account WHERE id=1"))[0]!;
    const r = await verifyFullIntegrity(db);
    check("S15-AC-03", "AC", "OBSERVED (residual): a getHealth read recreates a deleted account row at the §28 safe seed (zero balance, kill switch ON — never the legacy $100,000) — the deletion is self-healed silently, but the lost closed P&L stays visible as a Critical balance-mismatch (stored 0 vs expected 100)",
      Number(row.balance) === 0 && Number(row.starting_balance) === 0 && Number(row.kill_switch) === 1
      && hasCritical(r, "balance-mismatch") && r.balances.forex.stored === 0 && r.balances.forex.expected === 100,
      `recreated=${JSON.stringify(row)} healthReconOk=${h.integrity.reconciliation.ok} stored=${r.balances.forex.stored} expected=${r.balances.forex.expected}`);
  }

  // AC-04: gate scoping — a missing account row blocks ONLY its own
  // server. (Regression: the first version of the §15 escalation made
  // the gate block on ANY Critical, so a missing meme row blocked
  // forex entries too and broke 11c F01/F10 outright — forex-only
  // fixtures never seed a meme row. The gate now filters by server;
  // "shared" Criticals still block both.)
  {
    const { client, db } = await freshDb("ac04");
    await openHealthy(client, db, "ac04");
    await client.execute("DELETE FROM meme_account WHERE id=1");
    const fxEntry = await attemptFreshEntry(db, "ac04-fx", "forex");
    const memeEntry = await attemptFreshEntry(db, "ac04-meme", "meme");
    await client.execute("INSERT INTO meme_account (id, balance, starting_balance, updated_at) VALUES (1, 1000, 1000, unixepoch('now')*1000)");
    await client.execute("DELETE FROM account WHERE id=1");
    const fxEntry2 = await attemptFreshEntry(db, "ac04-fx2", "forex");
    const memeEntry2 = await attemptFreshEntry(db, "ac04-meme2", "meme");
    check("S15-AC-04", "AC", "FIXED (regression): the entry gate is server-scoped — a missing meme account row blocks meme entries but NOT forex entries (and vice versa); shared Criticals still block both",
      fxEntry.ok === true && memeEntry.ok === false && (memeEntry as { reason: string }).reason.includes("account-row-missing")
      && fxEntry2.ok === false && (fxEntry2 as { reason: string }).reason.includes("account-row-missing") && memeEntry2.ok === true,
      `fxWithMemeRowGone=${fxEntry.ok} memeWithMemeRowGone=${memeEntry.ok} fxWithFxRowGone=${fxEntry2.ok} memeWithFxRowGone=${memeEntry2.ok}`);
  }

  /* ================= MF — out-of-band manifest action ================= */
  // Shared setup: live system at v1 (manifest m1 + file copies), then
  // advanced to v2 (manifest m2 + file copies). Restores swap the live
  // pair for a backed-up pair; the action compares against a manifest.
  const MF_ROOT = `${TMP}/mf`;
  mkdirSync(MF_ROOT, { recursive: true });
  async function snapshotPair(dbPathStr: string, anchorPath: string, destDir: string) {
    mkdirSync(destDir, { recursive: true });
    copyFileSync(dbPathStr, `${destDir}/app.db`);
    copyFileSync(anchorPath, `${destDir}/anchor.jsonl`);
    // §16 Task B: the provisioning marker is part of the anchor
    // component, so a backup snapshot must carry it with the anchor
    // file (same fix as §14 T3 snapshotPair). A snapshot taken before
    // any anchor existed has no marker to copy.
    if (existsSync(`${anchorPath}.provisioned.json`)) copyFileSync(`${anchorPath}.provisioned.json`, `${destDir}/anchor.jsonl.provisioned.json`);
  }
  async function restorePair(dbPathStr: string, anchorPath: string, srcDir: string) {
    copyFileSync(`${srcDir}/app.db`, dbPathStr);
    copyFileSync(`${srcDir}/anchor.jsonl`, anchorPath);
    if (existsSync(`${srcDir}/anchor.jsonl.provisioned.json`)) copyFileSync(`${srcDir}/anchor.jsonl.provisioned.json`, `${anchorPath}.provisioned.json`);
    else rmSync(`${anchorPath}.provisioned.json`, { force: true });
    rmSync(`${dbPathStr}-wal`, { force: true });
    rmSync(`${dbPathStr}-shm`, { force: true });
  }
  const mfAnchor = `${MF_ROOT}/anchor.jsonl`;
  rmSync(mfAnchor, { force: true });
  let mf = await freshDb("mf-live");
  let mfStore = pinOff(mfAnchor);
  await writeAuditEvent(mf.db as never, "operator", "mf_v1_a", "probe", 1, null, {});
  await writeAuditEvent(mf.db as never, "operator", "mf_v1_b", "probe", 2, null, {});
  const m1 = await captureBackupManifest(mf.db as never, mfStore);
  await closeDb(mf.client);
  await snapshotPair(mf.path, mfAnchor, `${MF_ROOT}/v1`);
  {
    const r = await reopenDb(mf.path);
    mf = { client: r.client, db: r.db, path: mf.path };
  }
  mfStore = pinOff(mfAnchor);
  await writeAuditEvent(mf.db as never, "operator", "mf_v2_a", "probe", 3, null, {});
  await writeAuditEvent(mf.db as never, "operator", "mf_v2_b", "probe", 4, null, {});
  const m2 = await captureBackupManifest(mf.db as never, mfStore);
  await closeDb(mf.client);
  await snapshotPair(mf.path, mfAnchor, `${MF_ROOT}/v2`);
  const callManifest = async (manifest: BackupManifest, viewer: unknown = OWNER_HUMAN) => {
    // Re-pin a FRESH store instance over the (possibly restored)
    // anchor file: a restored file can share size+mtime with the
    // cached one, and the check must read the live bytes.
    const store = pinOff(mfAnchor);
    const r = await reopenDb(mf.path);
    const out = await call(r.db, "verifyBackupManifest", viewer, { manifest }) as { ok: boolean; verdict: string; checks: { id: string; pass: boolean; detail: string }[] };
    await closeDb(r.client);
    void store;
    return out;
  };
  // MF-01: live v2 pair vs its own manifest → ok.
  {
    const v = await callManifest(m2);
    check("S15-MF-01", "MF", "owner action verifyBackupManifest: live v2 pair matches its own manifest — ok, every check passes",
      v.ok === true && v.checks.every((c) => c.pass), `verdict=${v.verdict} checks=${JSON.stringify(v.checks.map((c) => `${c.id}:${c.pass}`))}`);
  }
  // MF-02: DB rolled back (v1 DB + v2 anchor) vs m2 → db-head fails.
  {
    await restorePair(mf.path, mfAnchor, `${MF_ROOT}/v1`);
    // Restore only the DB to v1: put the v2 anchor back.
    copyFileSync(`${MF_ROOT}/v2/anchor.jsonl`, mfAnchor);
    const v = await callManifest(m2);
    const dbHead = v.checks.find((c) => c.id === "db-head");
    const anchorHead = v.checks.find((c) => c.id === "anchor-head");
    check("S15-MF-02", "MF", "FIXED (runnable): DB rolled back alone vs the newer manifest is REJECTED by the action — db-head fails (anchor-head still passes; the anchor is current)",
      v.ok === false && dbHead !== undefined && dbHead.pass === false && anchorHead !== undefined && anchorHead.pass === true,
      `verdict=${v.verdict} checks=${JSON.stringify(v.checks.map((c) => `${c.id}:${c.pass}`))}`);
  }
  // MF-03: anchor rolled back (v2 DB + v1 anchor) vs m2 → anchor-head fails.
  {
    await restorePair(mf.path, mfAnchor, `${MF_ROOT}/v2`);
    copyFileSync(`${MF_ROOT}/v1/anchor.jsonl`, mfAnchor);
    const v = await callManifest(m2);
    const dbHead = v.checks.find((c) => c.id === "db-head");
    const anchorHead = v.checks.find((c) => c.id === "anchor-head");
    check("S15-MF-03", "MF", "FIXED (runnable): anchor rolled back alone vs the newer manifest is REJECTED by the action — anchor-head fails (db-head still passes; the live anchor check alone would have passed this)",
      v.ok === false && anchorHead !== undefined && anchorHead.pass === false && dbHead !== undefined && dbHead.pass === true,
      `verdict=${v.verdict} checks=${JSON.stringify(v.checks.map((c) => `${c.id}:${c.pass}`))}`);
  }
  // MF-04: BOTH rolled back (v1 pair) vs the NEWER m2 → rejected.
  {
    await restorePair(mf.path, mfAnchor, `${MF_ROOT}/v1`);
    const v = await callManifest(m2);
    const dbHead = v.checks.find((c) => c.id === "db-head");
    const anchorHead = v.checks.find((c) => c.id === "anchor-head");
    check("S15-MF-04", "MF", "FIXED (runnable): BOTH components rolled back together vs the NEWER out-of-band manifest are REJECTED by the action — both head checks fail",
      v.ok === false && dbHead !== undefined && dbHead.pass === false && anchorHead !== undefined && anchorHead.pass === false,
      `verdict=${v.verdict} checks=${JSON.stringify(v.checks.map((c) => `${c.id}:${c.pass}`))}`);
  }
  // MF-05: BOTH rolled back (v1 pair) vs the SAME-POINT m1 → passes.
  // This is the documented residual: the manifest is the only
  // authority that can tell a legitimate restore from a rollback, and
  // a manifest rolled back WITH the pair cannot do it.
  {
    await restorePair(mf.path, mfAnchor, `${MF_ROOT}/v1`);
    const v = await callManifest(m1);
    check("S15-MF-05", "MF", "RESIDUAL: BOTH components rolled back together vs the SAME-POINT manifest are UNDETECTABLE — every check passes, because the reference itself was rolled back with the pair; only a NEWER out-of-band manifest (MF-04) catches it",
      v.ok === true && v.checks.every((c) => c.pass), `verdict=${v.verdict}`);
  }
  // MF-06: non-owner cannot invoke the action.
  {
    await restorePair(mf.path, mfAnchor, `${MF_ROOT}/v2`);
    let threw = false;
    let msg = "";
    try { await callManifest(m2, { source: "local", authenticated: false, isOwner: false }); } catch (e) { threw = true; msg = (e as Error).message; }
    check("S15-MF-06", "MF", "verifyBackupManifest is owner-only: an unauthenticated caller is refused",
      threw === true, `threw=${threw} msg=${msg.slice(0, 120)}`);
  }
  // MF-07: a malformed manifest is rejected, not verified against.
  {
    const bad = { ...m2, kind: "not-a-backup" };
    let threw = false;
    try { await callManifest(bad as unknown as BackupManifest); } catch (e) { threw = true; }
    check("S15-MF-07", "MF", "a malformed manifest (wrong kind) is rejected with an error, never verified-against",
      threw === true, `threw=${threw}`);
  }
  unpin();

  /* ================= GT — gate end to end ================= */
  // GT-01: production + healthy file anchor → entry + settlement allowed.
  {
    const anchorPath = `${TMP}/gt01-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    const { client, db } = await freshDb("gt01");
    pinProd(anchorPath);
    await call(db, "reanchorAudit", OWNER_HUMAN, {});
    const pos = await attemptFreshEntry(db, "gt01");
    if (!pos.ok) throw new Error(`gt01 setup entry failed: ${JSON.stringify(pos)}`);
    const posId = (pos as { positionId: number }).positionId;
    const settled = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", posId, 151, "test exit", "gt01-settle");
    const h = await getHealth(db, OWNER_HUMAN);
    check("S15-GT-01", "GT", "production + healthy anchor: fresh entry allowed, settlement allowed, health reports productionReady",
      settled.ok === true && h.integrity.security.productionReady === true,
      `settle=${JSON.stringify(settled)} productionReady=${h.integrity.security.productionReady}`);
    unpin();
  }
  // GT-02: production + corrupt anchor → entry THROWS (production
  // gate, before any write); settlement SUCCEEDS (§17 Task B
  // supersedes the §14 T2/§15 refusal: settlement is Class 1
  // PROTECTIVE — it closes during an audit outage with its event in
  // the durable emergency outbox). Health reports not ready.
  {
    const anchorPath = `${TMP}/gt02-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    const { client, db } = await freshDb("gt02");
    const store = pinProd(anchorPath);
    await call(db, "reanchorAudit", OWNER_HUMAN, {});
    const pos = await attemptFreshEntry(db, "gt02");
    if (!pos.ok) throw new Error(`gt02 setup entry failed: ${JSON.stringify(pos)}`);
    const posId = (pos as { positionId: number }).positionId;
    void store;
    writeFileSync(anchorPath, "garbage\n");
    let entryErr = "";
    try { await attemptFreshEntry(db, "gt02b"); } catch (e) { entryErr = (e as Error).message; }
    let settleErr = "";
    let settled: { ok: boolean; pnl?: number; auditOutboxed?: boolean } = { ok: false };
    try { settled = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", posId, 151, "test exit", "gt02-settle"); } catch (e) { settleErr = (e as Error).message; }
    const posRow = (await q(client, `SELECT status FROM positions WHERE id=${posId}`))[0]!;
    const bal = Number((await q(client, "SELECT balance FROM account WHERE id=1"))[0]!.balance);
    const outbox = Number((await q(client, "SELECT COUNT(*) n FROM emergency_outbox WHERE action='position_settled' AND status='pending'"))[0]!.n);
    const h = await getHealth(db, OWNER_HUMAN);
    check("S15-GT-02", "GT", "production + corrupt anchor: entry THROWS (production gate); settlement SUCCEEDS (§17-B, Class 1 protective) with its event outboxed; health reports productionReady false",
      entryErr.includes("store unavailable") && settleErr === "" && settled.ok === true && settled.auditOutboxed === true && posRow.status === "closed" && bal === 500 + (settled.pnl ?? 0) && outbox === 1 && h.integrity.security.productionReady === false,
      `entryErr=${entryErr.slice(0, 90)} settleErr=${settleErr.slice(0, 90)} status=${posRow.status} bal=${bal} pnl=${settled.pnl} outbox=${outbox} ready=${h.integrity.security.productionReady}`);
    unpin();
  }
  // GT-03: production + anchor file deleted mid-run → entry throws;
  // restore the file + owner re-anchor → entries allowed again.
  {
    const anchorPath = `${TMP}/gt03-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    const { client, db } = await freshDb("gt03");
    pinProd(anchorPath);
    await call(db, "reanchorAudit", OWNER_HUMAN, {});
    const pos = await attemptFreshEntry(db, "gt03");
    if (!pos.ok) throw new Error(`gt03 setup entry failed: ${JSON.stringify(pos)}`);
    const backup = readFileSync(anchorPath, "utf8");
    rmSync(anchorPath, { force: true });
    let entryErr = "";
    try { await attemptFreshEntry(db, "gt03b"); } catch (e) { entryErr = (e as Error).message; }
    writeFileSync(anchorPath, backup);
    const re = await call(db, "reanchorAudit", OWNER_HUMAN, {}) as { anchoredSeq: number };
    // The setup position still holds USD/JPY open, so settle it first
    // (proving settlement works again too) before retrying the entry.
    const posId = (pos as { positionId: number }).positionId;
    const settled = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", posId, 151, "test exit", "gt03-settle");
    const pos2 = await attemptFreshEntry(db, "gt03c");
    check("S15-GT-03", "GT", "production + anchor file deleted mid-run: entry THROWS; restoring the file and an explicit owner re-anchor unblocks entries (and settlements) again",
      entryErr.includes("store unavailable") && re.anchoredSeq > 0 && settled.ok === true && pos2.ok === true,
      `entryErr=${entryErr.slice(0, 90)} reanchoredSeq=${re.anchoredSeq} settleOk=${settled.ok} retryOk=${pos2.ok}`);
    unpin();
  }
  // GT-04: off mode + corrupt anchor → CLEAN rejection (no throw) and
  // recovery after the file is repaired (mirrors fixed G-11 end to end).
  // (Merged §15: T3's pre-mutation gate refuses BEFORE the idempotency
  // insert, so there is NO execution_requests row — stronger than T4's
  // expectation of a durable rejected row. The refusal is complete:
  // nothing lands unaudited, and the retry after anchor recovery
  // succeeds.)
  {
    const anchorPath = `${TMP}/gt04-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    const { client, db } = await freshDb("gt04");
    pinOff(anchorPath);
    await openHealthy(client, db, "gt04");
    const goodAnchor = readFileSync(anchorPath, "utf8");
    writeFileSync(anchorPath, "garbage\n");
    const res = await attemptFreshEntry(db, "gt04");
    const rej = await q(client, "SELECT status FROM execution_requests WHERE idempotency_key='gt04-attempt-1'");
    // Recovery: the owner restores the last known-good anchor file
    // (the anchor itself is append-only evidence — a corrupt file is
    // never repaired by deleting it and re-anchoring from the same
    // store instance, which rightly treats a disappearance after
    // records as an outage). With the good file back, the anchor
    // verifies and entries work again — no re-anchor needed.
    writeFileSync(anchorPath, goodAnchor);
    const res2 = await attemptFreshEntry(db, "gt04b");
    check("S15-GT-04", "GT", "off mode + corrupt anchor: entry is refused with a CLEAN rejection (no throw, no request row — refused before any write); restoring the last known-good anchor file recovers entries",
      res.ok === false && (res as { reason: string }).reason.includes("audit-anchor-store-unavailable")
      && rej.length === 0 && res2.ok === true,
      `reason=${(res as { reason: string }).reason?.slice(0, 90)} requestRows=${rej.length} retryOk=${res2.ok}`);
    unpin();
  }
  // GT-05: production + forged gap → production gate passes (anchor
  // verifies), but the INTEGRITY gate refuses with audit-anchor-gap.
  {
    const anchorPath = `${TMP}/gt05-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    const { client, db } = await freshDb("gt05");
    const store = pinProd(anchorPath);
    await call(db, "reanchorAudit", OWNER_HUMAN, {});
    await openHealthy(client, db, "gt05");
    void store;
    await forgeEvent(client, "s15_probe", { n: 1 });
    await forgeEvent(client, "s15_probe", { n: 2 });
    const res = await attemptFreshEntry(db, "gt05");
    check("S15-GT-05", "GT", "production + forged gap: the production gate passes (anchor verifies) but the integrity gate refuses the entry with audit-anchor-gap in the reason",
      res.ok === false && (res as { reason: string }).reason.includes("audit-anchor-gap"),
      `result=${JSON.stringify(res)}`);
    unpin();
  }
  // GT-06: off mode — settlement is NOT integrity-gated: a Critical
  // position tamper blocks fresh entries but a healthy position still
  // settles; a committed-key replay still returns the original.
  {
    const { client, db } = await freshDb("gt06");
    const book = await openHealthy(client, db, "gt06");
    await client.execute(`UPDATE positions SET entry_price=1.35 WHERE id=${book.gbpId}`);
    const r = await verifyFullIntegrity(db);
    const entry = await attemptFreshEntry(db, "gt06");
    const settled = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "meme", book.dogeId, 0.055, "test exit", "gt06-settle-doge");
    const replay = await executeEntry({ db: () => db as never, viewer: SCHEDULE } as never, { server: "forex", decisionId: null, idempotencyKey: "gt06-gbp-1", origin: "council", asset: "GBP/USD", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: 1.3, stopLoss: 1.297, takeProfit: 1.306, price: fxQuote("GBP/USD", 1.3), provenance: "ai" });
    check("S15-GT-06", "GT", "off mode: Critical position-field-mismatch blocks fresh entries, but settlement of a healthy position still succeeds (closing reduces exposure) and a committed-key replay still returns the original position",
      hasCritical(r, "position-field-mismatch") && entry.ok === false && settled.ok === true
      && replay.ok === true && (replay as { replayed: boolean }).replayed === true && (replay as { positionId: number }).positionId === book.gbpId,
      `entryOk=${entry.ok} settleOk=${settled.ok} replay=${JSON.stringify(replay)}`);
  }
  // GT-07: R-2 SUPERSEDED by §17 Task B. Settlement is Class 1
  // PROTECTIVE: a corrupt anchor no longer refuses the close — the
  // settlement lands, its event enters the durable emergency outbox,
  // and the retry after anchor recovery returns the replay (no
  // double credit). Reconciliation then moves the event into the
  // audit log.
  {
    const anchorPath = `${TMP}/gt07-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    const { client, db } = await freshDb("gt07");
    pinOff(anchorPath);
    const book = await openHealthy(client, db, "gt07");
    const balBefore = Number((await q(client, "SELECT balance FROM account WHERE id=1"))[0]!.balance);
    const audBefore = Number((await q(client, "SELECT COUNT(*) n FROM audit_events WHERE action='position_settled'"))[0]!.n);
    const goodAnchor = readFileSync(anchorPath, "utf8");
    writeFileSync(anchorPath, "garbage\n");
    let threw = false;
    let msg = "";
    let settled: { ok: boolean; pnl?: number; auditOutboxed?: boolean } = { ok: false };
    try { settled = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", book.gbpId, 1.31, "test exit", "gt07-settle-gbp"); } catch (e) { threw = true; msg = (e as Error).message; }
    const posRow = (await q(client, `SELECT status, pnl FROM positions WHERE id=${book.gbpId}`))[0]!;
    const obCount = Number((await q(client, "SELECT COUNT(*) n FROM emergency_outbox WHERE action='position_settled' AND status='pending'"))[0]!.n);
    const balAfter = Number((await q(client, "SELECT balance FROM account WHERE id=1"))[0]!.balance);
    // Recovery: the owner restores the last known-good anchor file
    // (as in GT-04) and retries the same settlement id.
    writeFileSync(anchorPath, goodAnchor);
    const retry = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", book.gbpId, 1.31, "test exit", "gt07-settle-gbp");
    const balRetry = Number((await q(client, "SELECT balance FROM account WHERE id=1"))[0]!.balance);
    const rec = await reconcileEmergencyOutbox(db as never);
    const audRows = Number((await q(client, "SELECT COUNT(*) n FROM audit_events WHERE action='position_settled'"))[0]!.n);
    check("S15-GT-07", "GT", "§17-B SUPERSEDES R-2: off-mode settlement with a corrupt anchor SUCCEEDS (protective) with its event outboxed; retry after anchor recovery replays without double credit; reconciliation moves the event into the audit log",
      threw === false && settled.ok === true && settled.auditOutboxed === true && posRow.status === "closed" && obCount === 1 && balAfter === balBefore + (settled.pnl ?? 0) && retry.ok === true && (retry as { replayed?: boolean }).replayed === true && balRetry === balAfter && rec.reconciled === 1 && audRows === audBefore + 1,
      `threw=${threw} msg=${msg.slice(0, 90)} status=${posRow.status} outbox=${obCount} bal ${balBefore}->${balAfter} retryOk=${retry.ok} replayed=${(retry as { replayed?: boolean }).replayed} reconciled=${rec.reconciled} auditRows=${audRows} (before=${audBefore})`);
    unpin();
  }

  /* ================= SUMMARY ================= */
  unpin();
  const sqliteVersion = ((await q((await freshDb("ver")).client, "SELECT sqlite_version() AS v"))[0]!.v as string);
  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass);
  const byGroup = new Map<string, { pass: number; fail: number }>();
  for (const r of results) {
    const g = byGroup.get(r.group) ?? { pass: 0, fail: 0 };
    if (r.pass) g.pass++; else g.fail++;
    byGroup.set(r.group, g);
  }
  console.log(`\n==== section15-t4: ${passed}/${results.length} PASS ====`);
  for (const [g, c] of [...byGroup.entries()].sort()) console.log(`  ${g}: ${c.pass} pass / ${c.fail} fail`);
  if (failed.length) { console.log("FAILURES:"); for (const r of failed) console.log(`  ${r.id} ${r.title} :: ${r.detail}`); }
  const evidence = {
    suite: "section15-t4",
    task: "Section 15 Task 4 — detection surface: make silent failure loud",
    bun: Bun.version,
    sqlite: sqliteVersion,
    total: results.length,
    passed,
    failed: failed.length,
    groups: Object.fromEntries(byGroup),
    results,
  };
  writeFileSync(new URL("../../evidence/test-section15-t4-evidence.json", import.meta.url).pathname, JSON.stringify(evidence, null, 2));
  console.log("evidence: ../../evidence/test-section15-t4-evidence.json");
  if (failed.length) process.exit(1);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
