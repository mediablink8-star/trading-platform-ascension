/**
 * Section 17 Task B — Tick mutation and protective shutdown.
 *
 * Runs ONLY against fresh temp libsql DBs built from all migrations in
 * drizzle/ (0001-0027). Never touches production. Run with Bun 1.4.4
 * from the repo copy root:  bun tests/section17-taskB.test.ts
 *
 * What is proven here (adversarial, audit outage injected):
 * - A: the three-class mutation inventory is load-bearing in code
 *   (requireMutationClass; entries/resumes/releases are Class 2,
 *   settlements/kill-switch engages/pauses are Class 1).
 * - B: protective actions (kill-switch engage, agent pause) SUCCEED
 *   while the audit authority is unavailable, with their events
 *   durably queued in the emergency outbox — never refused, never
 *   silently lost.
 * - C: risk-increasing operations (new entry, position increase,
 *   kill-switch release, agent resume, fleet start) FAIL CLOSED
 *   during an audit outage, with state unchanged.
 * - D: a tick whose audit authority is unavailable BEFORE the tick,
 *   or fails DURING the tick, still runs its protective work
 *   (SL/TP settlement, auto-kill) in protective-only mode and opens
 *   nothing; startup recovery is deferred, never skipped.
 * - E: startup recovery after an interrupted tick (linked /
 *   abandoned / blocked) and its fail-closed gate.
 * - F: the emergency outbox against the SIMULATED independent audit
 *   authority (tests/section16-a-authority.ts): lost acknowledgement
 *   (duplicate receipt, exactly-once), duplicate protective events,
 *   out-of-order reconciliation (head-of-line stop), reconciliation
 *   failure + recovery after the authority returns, independently
 *   verifiable receipts (Ed25519).
 * - G: real process restarts / SIGKILL: outbox records survive a
 *   hard kill and reconcile in a fresh process; concurrent ticks and
 *   concurrent engages produce exactly one close / one event.
 * - H: no automatic recovery silently resumes trading (kill switch
 *   and pauses are sticky); health reports pending outbox events.
 *
 * Bun used here is 1.4.4 (the only version installed; the programme
 * pins 1.3.10 — never claimed). Local libsql only; D1 UNVERIFIED.
 * Gate A: NOT PASSED. No deployed independent authority exists yet
 * (D-7): the authority in these tests is the §16A simulation.
 */
import { createClient, type Client } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { eq, sql } from "drizzle-orm";
import { createHash, verify as edVerify, createPublicKey } from "node:crypto";
import { readFileSync, readdirSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import {
  executeEntry, settlePosition, writeAuditEvent, verifyAuditChain,
  assertAuditWritable, recoverPendingExecutions, runStartupRecoveryOnce,
  resetStartupRecovery, resetStartupAnchorVerification, resetTickStartupAudit,
  isTickStartupAuditOk, setAuditAnchorGate, setIntegrityAnchorStore,
  assertProductionGate, classifyMutation, requireMutationClass, MUTATION_INVENTORY,
  engageProtectiveShutdown, recordProtectiveEvent, reconcileEmergencyOutbox,
  type AuditAuthorityClient,
} from "../server/src/execution";
import { emergencyEventHash } from "../server/src/emergencyOutbox";
import { verifyFullIntegrity, InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { FileAuditAnchorStore, verifyAnchorStatus, type AuditAnchorStore } from "../server/src/auditAnchor";
import { setSecurityConfig, resetSecurityConfig } from "../server/src/securityMode";
import type { QuoteProvenance } from "../server/src/marketdata";

// Merge M4 (§27 fail-closed default, W4): this suite runs unconfigured on
// disposable DBs — a local-only harness. Without this the fail-closed
// default refuses the suite's mutations at the authority leg (see
// s27-merge-log.md / the full-regression triage). The opt-in restores
// exactly the pre-W4 conditions so the legs under test decide; no check
// in this file pins the unconfigured-refusal reason, and the authority
// leg itself is covered by section27-artifact and section26-r253-startup.
// Never set this in a suite that asserts production behaviour.
process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const EVIDENCE_DIR = new URL("../../evidence/", import.meta.url).pathname;
const WT = new URL("../", import.meta.url).pathname;

/* No network in this suite except the simulated authority on localhost:
   any other fetch (Yahoo, DexScreener, Nvidia) is a bug — ticks run on
   seeded market caches. */
const AUTH_PORT = 18741;
const AUTH_URL = `http://127.0.0.1:${AUTH_PORT}`;
const _realFetch = globalThis.fetch;
globalThis.fetch = (async (input: unknown, init?: unknown) => {
  const url = String(typeof input === "string" ? input : (input as { url?: string }).url ?? input);
  if (url.startsWith(AUTH_URL)) return _realFetch(input as never, init as never);
  throw new Error(`17TB harness: unexpected network fetch to ${url}`);
}) as typeof fetch;

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
async function freshDb(tag: string) {
  const path = `/tmp/section17-taskB-${tag}.db`;
  rmSync(path, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  for (const f of MIG_FILES) {
    const sqlText = readFileSync(MIG_DIR + f, "utf8");
    const stmts = sqlText.split("--> statement-breakpoint").map((s) => s.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
    for (const s of stmts) await client.execute(s);
  }
  const ctx = { db: () => db as never, invalidateQueries: () => {}, viewer: { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true } };
  return { path, client, db, ctx: ctx as never };
}
type Db = ReturnType<typeof drizzle>;
const q = async (client: Client, text: string, args: unknown[] = []) =>
  (await client.execute({ sql: text, args: args as never[] })).rows as Record<string, unknown>[];
const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
const ctxFor = (db: Db, viewer: unknown = OWNER_HUMAN) =>
  ({ db: () => db as never, invalidateQueries: () => {}, viewer }) as never;
const call = (db: Db, name: string, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db), args as never);
const auditCount = async (client: Client, action?: string) =>
  Number((await q(client, action ? "SELECT COUNT(*) n FROM audit_events WHERE action=?" : "SELECT COUNT(*) n FROM audit_events", action ? [action] : []))[0]!.n);
const outboxRows = async (client: Client, status?: string) =>
  q(client, status ? "SELECT * FROM emergency_outbox WHERE status=? ORDER BY id" : "SELECT * FROM emergency_outbox ORDER BY id", status ? [status] : []);
const outboxCount = async (client: Client, status?: string) => (await outboxRows(client, status)).length;

async function seedBase(db: Db) {
  await db.insert(schema.account).values({ id: 1, balance: 500, startingBalance: 500, killSwitch: 0, peakEquity: 500, dayStartEquity: 500, dayAnchor: "" });
  await db.insert(schema.memeAccount).values({ id: 1, balance: 1000, startingBalance: 1000, killSwitch: 0, peakEquity: 1000, dayStartEquity: 1000, dayAnchor: "" });
  await db.insert(schema.riskSettings).values({
    id: 1, dailyLossCapPct: 25, dailyLossCapUsd: 125, maxDrawdownPct: 10, maxDrawdownUsd: 50,
    maxLotPerTrade: 0.3, maxTotalLots: 0.9, maxOpenPositions: 3, maxTradesPerDay: 50,
    sizingMode: "risk_percent", sizingRiskPct: 10, volSizing: 1, guardianVetoPct: 50, autoKill: 1,
  });
  await db.insert(schema.memeRiskSettings).values({ id: 1, riskPctPerTrade: 0.5, dailyLossCapPct: 3, maxDrawdownPct: 8, maxPositionUsd: 100, maxOpenPositions: 3, stopLossPct: 8, takeProfitPct: 20, autoKill: 1 });
  await db.insert(schema.agents).values({
    id: 1, name: "Jarvis", description: "t", endpointUrl: "", apiKey: "", credentialRef: null,
    modelName: "m", strategy: "trend", pairs: "EUR/USD", timeframe: "M15",
    riskPercent: 10, lotSize: 0.1, maxPositions: 3, stopLossPips: 30, takeProfitPips: 60, status: "running",
  });
  await db.insert(schema.agents).values({
    id: 2, name: "Analyst", description: "t", endpointUrl: "", apiKey: "", credentialRef: null,
    modelName: "m", strategy: "trend", pairs: "EUR/USD", timeframe: "M15",
    riskPercent: 10, lotSize: 0.1, maxPositions: 3, stopLossPips: 30, takeProfitPips: 60, status: "paused",
  });
  await db.insert(schema.memeAgents).values({
    id: 1, name: "Moonshot", role: "Meme Chief", description: "t", strategy: "momentum_surge",
    coins: "DOGE", status: "running", endpointUrl: "", credentialRef: null,
  });
}

/** Seed a fresh Forex market cache so ticks never fetch Yahoo. */
async function seedFxMarket(db: Db, prices: Record<string, number>) {
  const now = Date.now();
  const pairs: Record<string, unknown> = {};
  for (const [pair, price] of Object.entries(prices)) {
    const history = Array.from({ length: 30 }, (_, i) => price + (29 - i) * 0.0001);
    pairs[pair] = { price, open: price, history, source: "yahoo", priceAtMs: now, fetchedAtMs: now };
  }
  const data = JSON.stringify({ pairs, fetchedAt: now, attemptedAt: now });
  const existing = await db.select().from(schema.marketState).limit(1);
  if (existing[0]) await db.update(schema.marketState).set({ data, updatedAt: new Date() }).where(eq(schema.marketState.id, 1));
  else await db.insert(schema.marketState).values({ id: 1, data });
}

/** Seed a fresh Meme market cache (id 1) + an empty pump tape (id 2). */
async function seedMemeMarket(db: Db, prices: Record<string, number>) {
  const now = Date.now();
  const coins: Record<string, unknown> = {};
  for (const [coin, price] of Object.entries(prices)) {
    const history = Array.from({ length: 30 }, (_, i) => price + (29 - i) * 0.00001);
    coins[coin] = { price, open: price, history, source: "yahoo", priceAtMs: now, fetchedAtMs: now };
  }
  const data = JSON.stringify({ coins, fetchedAt: now, attemptedAt: now });
  const existing = await db.select().from(schema.memeMarketState).where(eq(schema.memeMarketState.id, 1)).limit(1);
  if (existing[0]) await db.update(schema.memeMarketState).set({ data, updatedAt: new Date() }).where(eq(schema.memeMarketState.id, 1));
  else await db.insert(schema.memeMarketState).values({ id: 1, data });
  const pump = JSON.stringify({ launches: [], fetchedAt: now });
  const existing2 = await db.select().from(schema.memeMarketState).where(eq(schema.memeMarketState.id, 2)).limit(1);
  if (existing2[0]) await db.update(schema.memeMarketState).set({ data: pump, updatedAt: new Date() }).where(eq(schema.memeMarketState.id, 2));
  else await db.insert(schema.memeMarketState).values({ id: 2, data: pump });
}

const fxQuote = (pair: string, price: number, now = Date.now()): QuoteProvenance =>
  ({ instrument: pair, instrumentClass: "forex", price, priceAtMs: now, fetchedAtMs: now, source: "yahoo" });
const memeQuote = (coin: string, price: number, now = Date.now()): QuoteProvenance =>
  ({ instrument: coin, instrumentClass: "meme", price, priceAtMs: now, fetchedAtMs: now, source: "yahoo" });

async function openFx(db: Db, tag: string, price = 1.085, sl = 1.082, tp = 1.091) {
  const r = await executeEntry(ctxFor(db) as never, {
    server: "forex", decisionId: null, idempotencyKey: `${tag}-entry`, origin: "manual",
    asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
    lotSize: 0.1, entryPrice: price, stopLoss: sl, takeProfit: tp,
    price: fxQuote("EUR/USD", price), provenance: "ai",
  });
  if (!r.ok) throw new Error(`openFx failed: ${JSON.stringify(r)}`);
  return (r as { positionId: number }).positionId;
}
async function openMeme(db: Db, tag: string, price = 0.2, sl = 0.184, tp = 0.24) {
  const r = await executeEntry(ctxFor(db) as never, {
    server: "meme", decisionId: null, idempotencyKey: `${tag}-meme-entry`, origin: "manual",
    asset: "DOGE", direction: "buy", agentId: 1, agentName: "Moonshot",
    entryPrice: price, quantity: 100, notionalUsd: 20, stopLossPrice: sl, takeProfitPrice: tp,
    price: memeQuote("DOGE", price), provenance: "ai",
  });
  if (!r.ok) throw new Error(`openMeme failed: ${JSON.stringify(r)}`);
  return (r as { positionId: number }).positionId;
}

/* ---------- audit-authority arming ---------- */
/** Arm production mode with a healthy persistent anchor (owner
 * reanchorAudit establishes the first anchor). Returns the store,
 * anchor path and a backup of the healthy anchor file bytes. */
async function armProduction(tag: string, db: Db) {
  const anchorPath = `/tmp/section17-taskB-${tag}-anchor.jsonl`;
  rmSync(anchorPath, { force: true });
  rmSync(`${anchorPath}.bak`, { force: true });
  // The provisioning marker is a sidecar file — a stale marker from a
  // previous run would make the fresh store report "anchor lost".
  rmSync(`${anchorPath}.provisioned.json`, { force: true });
  rmSync(`${anchorPath}.lock`, { force: true });
  const store = new FileAuditAnchorStore(anchorPath, { strict: true });
  setAuditAnchorGate(store as never);
  setIntegrityAnchorStore(store as never);
  setSecurityConfig({ mode: "production", modeRaw: "production", invalidReason: null, anchor: { kind: "file", store: store as never, path: anchorPath } });
  const re = await call(db, "reanchorAudit") as { anchoredSeq: number };
  if (re.anchoredSeq < 1) throw new Error(`reanchorAudit failed to establish an anchor: ${JSON.stringify(re)}`);
  await assertProductionGate(db as never); // healthy: must pass
  const backup = readFileSync(anchorPath);
  writeFileSync(`${anchorPath}.bak`, backup);
  return { store, anchorPath };
}
/** Break the armed anchor store by corrupting its file (the outage).
 * Restorable with restoreAnchor (writes the healthy bytes back). */
function breakAnchor(anchorPath: string) {
  writeFileSync(anchorPath, "this is not json\n");
}
function restoreAnchor(anchorPath: string) {
  writeFileSync(anchorPath, readFileSync(`${anchorPath}.bak`));
}
/** Reset every process-global the tests touch. */
function disarmAll() {
  setAuditAnchorGate(null);
  setIntegrityAnchorStore(null);
  resetSecurityConfig();
  resetStartupAnchorVerification();
  resetTickStartupAudit();
  resetStartupRecovery();
}

/** A store that delegates to a healthy file store for the first N
 * getHead calls, then throws — the audit service dying mid-tick. */
class FlakyAnchorStore implements AuditAnchorStore {
  readonly persistent = true;
  private calls = 0;
  constructor(private inner: FileAuditAnchorStore, private failFromCall: number) {}
  getCalls() { return this.calls; }
  async getHead() {
    this.calls++;
    if (this.calls >= this.failFromCall) throw new Error("flaky store: anchor file unreachable (simulated mid-tick outage)");
    return this.inner.getHead();
  }
  async putHead(head: { seq: number; hash: string }) { return this.inner.putHead(head); }
  probeWritable() { return this.inner.probeWritable(); }
}

/* ---------- simulated independent audit authority (§16A) ---------- */
const SUBMIT_KEY = "s17b-submit-test-only";
const READ_KEY = "s17b-read-test-only";
const ADMIN_KEY = "s17b-admin-test-only";
function spawnAuthority(port: number, dir: string) {
  rmSync(dir, { recursive: true, force: true });
  return Bun.spawn(["bun", join(WT, "tests/section16-a-authority.ts")], {
    env: { ...process.env, S16A_PORT: String(port), S16A_DIR: dir, S16A_SUBMIT_KEY: SUBMIT_KEY, S16A_READ_KEY: READ_KEY, S16A_ADMIN_KEY: ADMIN_KEY },
    stdout: "ignore", stderr: "ignore",
  });
}
async function waitAuthorityUp(port: number, tries = 50) {
  for (let i = 0; i < tries; i++) {
    try {
      const r = await _realFetch(`http://127.0.0.1:${port}/health`);
      if (r.ok) return true;
    } catch { /* not up yet */ }
    await Bun.sleep(100);
  }
  return false;
}
async function authorityCount(port: number): Promise<number> {
  const r = await _realFetch(`http://127.0.0.1:${port}/events?from=1&to=10000`, { headers: { "x-read-key": READ_KEY } });
  if (!r.ok) throw new Error(`authority /events ${r.status}`);
  const body = await r.json() as { events: unknown[] };
  return body.events.length;
}
async function authorityEvents(port: number) {
  const r = await _realFetch(`http://127.0.0.1:${port}/events?from=1&to=10000`, { headers: { "x-read-key": READ_KEY } });
  if (!r.ok) throw new Error(`authority /events ${r.status}`);
  const body = await r.json() as { events: Record<string, unknown>[] };
  return body.events;
}
/** The production-code AuditAuthorityClient, implemented over HTTP
 * against the §16A simulated authority. */
class HttpAuthorityClient implements AuditAuthorityClient {
  constructor(private port: number) {}
  async head() {
    const r = await _realFetch(`http://127.0.0.1:${this.port}/head`, { headers: { "x-read-key": READ_KEY } });
    if (!r.ok) throw new Error(`authority /head ${r.status}`);
    const body = await r.json() as { hash: string; authoritySeq: number };
    return { hash: body.hash, authoritySeq: body.authoritySeq };
  }
  async submit(event: Parameters<AuditAuthorityClient["submit"]>[0]) {
    const r = await _realFetch(`http://127.0.0.1:${this.port}/submit`, {
      method: "POST", headers: { "content-type": "application/json", "x-submit-key": SUBMIT_KEY },
      body: JSON.stringify(event),
    });
    const body = await r.json() as Record<string, unknown>;
    if (!r.ok) throw new Error(`authority /submit ${r.status}: ${JSON.stringify(body)}`);
    return {
      accepted: body.accepted as boolean, duplicate: body.duplicate as boolean,
      authoritySeq: body.authoritySeq as number, receipt: body.receipt as string, authorityTs: body.authorityTs as string,
    };
  }
}
/** Verify a §16A receipt: Ed25519 over the canonical record. */
async function verifyReceipt(port: number, eventId: string): Promise<{ ok: boolean; detail: string }> {
  const events = await authorityEvents(port);
  const e = events.find((x) => x.eventId === eventId);
  if (!e) return { ok: false, detail: `event ${eventId} not in authority log` };
  const pkRes = await _realFetch(`http://127.0.0.1:${port}/public-key`);
  const { publicKeyPem } = await pkRes.json() as { publicKeyPem: string };
  const pubKey = createPublicKey(publicKeyPem);
  const canonical = JSON.stringify({
    authoritySeq: e.authoritySeq, eventId: e.eventId, localSeq: e.localSeq, actor: e.actor,
    action: e.action, entity: e.entity, entityId: e.entityId, beforeJson: e.beforeJson,
    afterJson: e.afterJson, prevHash: e.prevHash, hash: e.hash, clientTs: e.clientTs,
    authorityTs: e.authorityTs, submittedBy: e.submittedBy, prevAuthorityHash: e.prevAuthorityHash,
  });
  const ok = edVerify(null, Buffer.from(canonical, "utf8"), pubKey, Buffer.from(String(e.receipt), "base64"));
  return { ok, detail: ok ? `receipt verifies (authoritySeq ${e.authoritySeq})` : `receipt signature INVALID for ${eventId}` };
}
const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

/* ================= A — the inventory is load-bearing ================= */
{
  const expected: Record<string, string> = {
    execute_entry: "risk_increasing", meme_council_entry: "risk_increasing",
    broker_order_queue: "risk_increasing", kill_switch_release: "risk_increasing",
    agent_start_resume: "risk_increasing", breaker_reset: "risk_increasing",
    risk_settings_update: "risk_increasing", execution_permission_enable: "risk_increasing",
    manual_entry: "risk_increasing",
    settle_sl_tp: "protective", settle_analytics_exit: "protective",
    settle_meme_close: "protective", auto_kill_switch: "protective",
    meme_auto_kill_switch: "protective", kill_switch_engage: "protective",
    agent_pause_stop: "protective", manual_close: "protective",
    breaker_trip_record: "protective",
    startup_recovery_link: "administrative", startup_recovery_abandon: "administrative",
    market_state_refresh: "administrative",
    // §24: trial_finalize reclassified administrative → risk_increasing
    // (§23 R-13: finalising lifts the trial lock).
    trial_finalize: "risk_increasing",
    record_decision: "administrative", terminal_log: "administrative",
    learning_lesson: "administrative", virality_spawn_record: "administrative",
    reconcile_outbox: "administrative",
    ensure_account_bootstrap: "administrative", risk_snapshot: "administrative",
    ai_decision_record: "administrative", ensure_meme_account_bootstrap: "administrative",
    meme_market_refresh: "administrative", meme_record_decision: "administrative",
    // §23 freeze authority (migration 0029).
    freeze_engage: "protective", freeze_release: "risk_increasing",
    freeze_engage_noop: "administrative", freeze_release_refused: "administrative",
    // §24: the 21 newly-inventoried entries (TOCTOU migration).
    agent_create: "risk_increasing", agent_update: "risk_increasing",
    agent_delete: "risk_increasing", agent_credential_ref: "risk_increasing",
    broker_credential_ref: "risk_increasing", trial_start: "risk_increasing",
    trial_end: "risk_increasing", reset_account: "risk_increasing",
    reset_meme_portfolio: "risk_increasing", clear_logs: "risk_increasing",
    apply_survivor: "risk_increasing", broker_connection_save: "risk_increasing",
    bridge_key_reveal: "risk_increasing", bridge_key_rotate: "risk_increasing",
    broker_connection_verify: "risk_increasing", broker_execution_enable: "risk_increasing",
    bridge_poll_orders: "risk_increasing", bridge_report_execution: "risk_increasing", save_virality_signals: "risk_increasing",
    permission_permit_reset: "risk_increasing", reanchor_audit: "risk_increasing",
    recover_truncated_anchor: "risk_increasing",
    // §27 FIX-2 added these two ids (59 -> 61); FIX-3 coordinator
    // decision D: broker_disconnect is protective (removes the live
    // broker path), bridge_sync_snapshot stays administrative.
    broker_disconnect: "protective", bridge_sync_snapshot: "administrative",
    // §28 ungated: research-evidence ids (61 -> 64).
    backtest_run: "risk_increasing", backtest_delete: "risk_increasing", optimizer_run: "risk_increasing",
  };
  let bad = 0;
  for (const [id, cls] of Object.entries(expected)) {
    const e = classifyMutation(id);
    if (!e || e.mutationClass !== cls) { bad++; console.log(`  inventory mismatch: ${id} -> ${e?.mutationClass ?? "MISSING"} (want ${cls})`); }
  }
  // Completeness: every inventory entry must be pinned above — an
  // unclassified mutation must fail the test, not slip through as
  // "administrative by default" (classifyMutation returns undefined
  // for unknown ids, and requireMutationClass throws on those).
  const unpinned = MUTATION_INVENTORY.filter((e) => !(e.id in expected)).map((e) => e.id);
  if (unpinned.length > 0) console.log(`  unpinned inventory entries: ${unpinned.join(", ")}`);
  check("17B-A-01", bad === 0 && unpinned.length === 0 && Object.keys(expected).length === 64 && MUTATION_INVENTORY.length === 64 && Object.keys(expected).length === MUTATION_INVENTORY.length && (classifyMutation("execute_entry")?.increasesExposure === true) && (classifyMutation("settle_sl_tp")?.increasesExposure === false),
    `inventory classifies ${Object.keys(expected).length} mutations as expected (${bad} mismatches, ${unpinned.length} unpinned, inventory total ${MUTATION_INVENTORY.length})`);
  let threwUnknown = false;
  try { requireMutationClass("no_such_mutation", "protective"); } catch { threwUnknown = true; }
  let threwWrong = false;
  try { requireMutationClass("execute_entry", "protective"); } catch { threwWrong = true; }
  check("17B-A-02", threwUnknown && threwWrong, "requireMutationClass throws on unknown id and on wrong-class assertion");
}

/* ================= B — protective actions during outage ================= */
{ // B01 (req 4): kill switch engages while audit unavailable.
  const { client, db } = await freshDb("b01");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("b01", db as never);
  try {
    breakAnchor(anchorPath);
    const res = await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-17taskb-383" }) as { ok: boolean };
    const ks = Number((await q(client, "SELECT kill_switch ks FROM account WHERE id=1"))[0]!.ks);
    const paused = Number((await q(client, "SELECT COUNT(*) n FROM agents WHERE status='paused'"))[0]!.n);
    check("17B-B-01", res.ok === true && ks === 1 && paused === 2 && (await auditCount(client, "kill_switch_engaged")) === 0 && (await outboxCount(client, "pending")) === 1,
      `engage during outage: ok=${res.ok} ks=${ks} paused=${paused} auditRows=0 outboxPending=${await outboxCount(client, "pending")}`);
    const row = (await outboxRows(client, "pending"))[0]!;
    check("17B-B-01b", row.action === "kill_switch_engaged" && String(row.event_id).startsWith("evt_") && row.hash === emergencyEventHash(String(row.prev_hash), String(row.event_id), { actor: String(row.actor), action: String(row.action), entity: String(row.entity), entityId: row.entity_id as number | null, before: JSON.parse(String(row.before_json)), after: JSON.parse(String(row.after_json)) }),
      `outbox row is a well-formed kill_switch_engaged event (${String(row.event_id)}) with a valid payload hash`);
    const h = await call(db, "getHealth") as { integrity: { emergencyOutboxPending: number } };
    check("17B-B-01c", h.integrity.emergencyOutboxPending === 1, `getHealth reports emergencyOutboxPending=1 (got ${h.integrity.emergencyOutboxPending})`);
  } finally { disarmAll(); client.close(); }
}
{ // B02 (req 5): protective pause while audit unavailable.
  const { client, db } = await freshDb("b02");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("b02", db as never);
  try {
    breakAnchor(anchorPath);
    const res = await call(db, "setAgentStatus", { id: 1, status: "paused" }) as { ok: boolean };
    const st = String((await q(client, "SELECT status s FROM agents WHERE id=1"))[0]!.s);
    check("17B-B-02", res.ok === true && st === "paused" && (await outboxCount(client, "pending")) === 1 && (await auditCount(client, "agent_status_changed")) === 0,
      `pause during outage: ok=${res.ok} status=${st} outboxPending=1 auditRows=0`);
    const resM = await call(db, "setMemeAgentStatus", { id: 1, status: "stopped" }) as { ok: boolean };
    const stM = String((await q(client, "SELECT status s FROM meme_agents WHERE id=1"))[0]!.s);
    check("17B-B-02b", resM.ok === true && stM === "stopped" && (await outboxCount(client, "pending")) === 2,
      `meme stop during outage: ok=${resM.ok} status=${stM} outboxPending=2`);
  } finally { disarmAll(); client.close(); }
}
{ // B03 (req 6): new entry attempted during outage is refused, nothing lands.
  const { client, db } = await freshDb("b03");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("b03", db as never);
  try {
    breakAnchor(anchorPath);
    // The production gate throws (Section 14 Task 2 behaviour) while
    // the audit gate returns {ok:false} — either surface is a refusal;
    // what matters is that NOTHING lands.
    let refused = false;
    let reason = "";
    try {
      const r = await executeEntry(ctxFor(db) as never, {
        server: "forex", decisionId: null, idempotencyKey: "b03-entry", origin: "manual",
        asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
        lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091,
        price: fxQuote("EUR/USD", 1.085), provenance: "ai",
      });
      refused = r.ok === false;
      reason = (r as { reason?: string }).reason ?? "";
    } catch (e) {
      refused = /anchor|audit/i.test((e as Error).message);
      reason = (e as Error).message;
    }
    const positions = Number((await q(client, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    const requests = Number((await q(client, "SELECT COUNT(*) n FROM execution_requests WHERE idempotency_key='b03-entry'"))[0]!.n);
    check("17B-B-03", refused && positions === 0 && requests === 0,
      `entry during outage refused before any write: ${reason.slice(0, 80)} positions=${positions} requests=${requests}`);
  } finally { disarmAll(); client.close(); }
}
{ // B04 (req 7): position increase / release / resume refused during outage.
  const { client, db } = await freshDb("b04");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("b04", db as never);
  try {
    const posId = await openFx(db as never, "b04");
    await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-17taskb-447" }); // healthy engage (audited)
    const ksBefore = Number((await q(client, "SELECT kill_switch ks FROM account WHERE id=1"))[0]!.ks);
    breakAnchor(anchorPath);
    let incRefused = false;
    let incReason = "";
    try {
      const inc = await executeEntry(ctxFor(db) as never, {
        server: "forex", decisionId: null, idempotencyKey: "b04-increase", origin: "manual",
        asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
        lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091,
        price: fxQuote("EUR/USD", 1.085), provenance: "ai",
      });
      incRefused = inc.ok === false;
      incReason = (inc as { reason?: string }).reason ?? "";
    } catch (e) {
      incRefused = /anchor|audit/i.test((e as Error).message);
      incReason = (e as Error).message;
    }
    let releaseThrew = false;
    try { await call(db, "setKillSwitch", { enabled: false, confirmed: true, expectedCurrent: true, reason: "s24 test update: confirmed kill-switch release", operationId: "s24-ks-17taskb-466" }); } catch { releaseThrew = true; }
    let resumeThrew = false;
    try { await call(db, "setAgentStatus", { id: 1, status: "running" }); } catch { resumeThrew = true; }
    let fleetThrew = false;
    try { await call(db, "startAllAgents", {}); } catch { fleetThrew = true; }
    const ksAfter = Number((await q(client, "SELECT kill_switch ks FROM account WHERE id=1"))[0]!.ks);
    const stAfter = String((await q(client, "SELECT status s FROM agents WHERE id=1"))[0]!.s);
    const positions = Number((await q(client, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    check("17B-B-04", incRefused && releaseThrew && resumeThrew && fleetThrew && ksBefore === 1 && ksAfter === 1 && stAfter === "paused" && positions === 1,
      `increase refused (${incReason.slice(0, 50)}), release/resume/fleet all threw, ks stayed 1, agent stayed paused, positions stayed 1 (pos ${posId})`);
  } finally { disarmAll(); client.close(); }
}
{ // B05 control: healthy engage is audited normally, outbox stays empty.
  const { client, db } = await freshDb("b05");
  await seedBase(db as never);
  await armProduction("b05", db as never);
  try {
    const res = await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-17taskb-483" }) as { ok: boolean };
    check("17B-B-05", res.ok === true && (await auditCount(client, "kill_switch_engaged")) === 1 && (await outboxCount(client)) === 0,
      `healthy engage: audited 1 row, outbox 0`);
  } finally { disarmAll(); client.close(); }
}

/* ================= C — ticks during outage ================= */
{ // C01 (req 1): audit unavailable BEFORE the tick — protective-only.
  const { client, db } = await freshDb("c01");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("c01", db as never);
  try {
    const posId = await openFx(db as never, "c01", 1.085, 1.082, 1.091);
    const balBefore = Number((await q(client, "SELECT balance b FROM account WHERE id=1"))[0]!.b);
    await seedFxMarket(db as never, { "EUR/USD": 1.081 }); // below SL 1.082
    breakAnchor(anchorPath);
    const res = await call(db, "tickEngine", {}) as { ok: boolean; opened: number; closed: number };
    const pos = (await q(client, "SELECT status s, pnl FROM positions WHERE id=?", [posId]))[0]!;
    const balAfter = Number((await q(client, "SELECT balance b FROM account WHERE id=1"))[0]!.b);
    const settled = await outboxRows(client, "pending");
    const protLog = Number((await q(client, "SELECT COUNT(*) n FROM logs WHERE message LIKE '%protective-only%'"))[0]!.n);
    check("17B-C-01", res.ok === true && res.opened === 0 && res.closed === 1 && pos.s === "closed" && settled.some((r) => r.action === "position_settled") && protLog >= 1,
      `protective-only tick: ok=${res.ok} opened=${res.opened} closed=${res.closed} position=${pos.s} pnl=${pos.pnl} balance ${balBefore}->${balAfter} outboxSettled=${settled.some((r) => r.action === "position_settled")} protectiveLog=${protLog}`);
    check("17B-C-01b", Math.abs((balAfter - balBefore) - Number(pos.pnl)) < 0.005 && Number((await q(client, "SELECT COUNT(*) n FROM settlement_outbox"))[0]!.n) === 1,
      `settlement credited exactly once (delta ${Math.round((balAfter - balBefore) * 100) / 100} == pnl ${pos.pnl}, outbox rows 1)`);
  } finally { disarmAll(); client.close(); }
}
{ // C02 (req 1, meme): tickMeme protective-only settles, opens nothing.
  const { client, db } = await freshDb("c02");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("c02", db as never);
  try {
    const posId = await openMeme(db as never, "c02", 0.2, 0.184, 0.24);
    await seedMemeMarket(db as never, { DOGE: 0.18 }); // below SL 0.184
    breakAnchor(anchorPath);
    const res = await call(db, "tickMeme", {}) as { ok: boolean; opened: number; closed: number };
    const pos = (await q(client, "SELECT status s FROM meme_positions WHERE id=?", [posId]))[0]!;
    check("17B-C-02", res.ok === true && res.opened === 0 && res.closed === 1 && pos.s === "closed" && (await outboxRows(client, "pending")).some((r) => r.action === "position_settled"),
      `meme protective-only tick: ok=${res.ok} opened=${res.opened} closed=${res.closed} position=${pos.s} outboxSettled=true`);
  } finally { disarmAll(); client.close(); }
}
{ // C03: overshoot breaker trip during outage is recorded (protective).
  const { client, db } = await freshDb("c03");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("c03", db as never);
  try {
    await openFx(db as never, "c03", 1.085, 1.082, 1.091);
    await seedFxMarket(db as never, { "EUR/USD": 1.081 }); // fill 1.081 vs trigger 1.082: ratio 0.33 > 0.25 -> asset trip
    breakAnchor(anchorPath);
    const res = await call(db, "tickEngine", {}) as { ok: boolean; closed: number };
    const trips = Number((await q(client, "SELECT COUNT(*) n FROM breaker_trips"))[0]!.n);
    const tripOutboxed = (await outboxRows(client, "pending")).some((r) => r.action === "breaker_trip");
    check("17B-C-03", res.closed === 1 && trips === 1 && tripOutboxed,
      `overshoot trip during outage: closed=${res.closed} breakerTrips=${trips} breaker_trip outboxed=${tripOutboxed}`);
  } finally { disarmAll(); client.close(); }
}
{ // C04 (req 2): audit fails DURING the tick — degrade, don't abort.
  const { client, db } = await freshDb("c04");
  await seedBase(db as never);
  const { anchorPath, store } = await armProduction("c04", db as never);
  try {
    const posId = await openFx(db as never, "c04", 1.085, 1.082, 1.091);
    // A pending request that recovery would abandon — it must STAY
    // pending when recovery is degraded, proving recovery never ran.
    await db.insert(schema.executionRequests).values({
      idempotencyKey: "c04-pending", server: "forex", decisionId: null,
      asset: "GBP/USD", direction: "buy", origin: "manual", status: "pending",
      createdAt: new Date(), updatedAt: new Date(),
    });
    await seedFxMarket(db as never, { "EUR/USD": 1.081 });
    // Swap in the flaky store: startup verification passes, the
    // recovery gate fails. Each verifyAnchorStatus costs TWO getHead
    // calls (one in verifyAnchorStatus, one in
    // verifyAuditAgainstAnchor), and assertTickStartupAudit runs it
    // twice (startup latch + armed-store check) = 4 calls — so the
    // outage starts at call 5, inside recovery. Latches are
    // per-process, so reset them to force a fresh startup in this tick.
    resetStartupAnchorVerification(); resetTickStartupAudit(); resetStartupRecovery();
    const flaky = new FlakyAnchorStore(store, 5);
    setAuditAnchorGate(flaky as never);
    setIntegrityAnchorStore(flaky as never);
    setSecurityConfig({ mode: "production", modeRaw: "production", invalidReason: null, anchor: { kind: "file", store: flaky as never, path: anchorPath } });
    const res = await call(db, "tickEngine", {}) as { ok: boolean; opened: number; closed: number };
    const pos = (await q(client, "SELECT status s FROM positions WHERE id=?", [posId]))[0]!;
    const pending = (await q(client, "SELECT status s FROM execution_requests WHERE idempotency_key='c04-pending'"))[0]!;
    const degradeLog = Number((await q(client, "SELECT COUNT(*) n FROM logs WHERE message LIKE '%degrading to protective-only%'"))[0]!.n);
    check("17B-C-04", res.ok === true && res.opened === 0 && res.closed === 1 && pos.s === "closed" && pending.s === "pending" && isTickStartupAuditOk() === true && degradeLog >= 1,
      `mid-tick outage: tick returned ok (not throw), opened=0 closed=1, startup latch passed, recovery degraded (pending stayed pending), degrade logged (${degradeLog})`);
  } finally { disarmAll(); client.close(); }
}
{ // C05 (req: trial finalisation deferred in protective-only mode).
  const { client, db } = await freshDb("c05");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("c05", db as never);
  try {
    await seedFxMarket(db as never, { "EUR/USD": 1.085 });
    const now = Date.now();
    await db.insert(schema.paperTrials).values({
      label: "c05-trial", status: "active", weeks: 4,
      startedAt: new Date(now - 29 * 86400_000), endsAt: new Date(now - 86400_000),
      startBalance: 500, startEquity: 500, startClosedTrades: 0,
    });
    breakAnchor(anchorPath);
    await call(db, "tickEngine", {});
    const stOutage = String((await q(client, "SELECT status s FROM paper_trials WHERE label='c05-trial'"))[0]!.s);
    restoreAnchor(anchorPath);
    resetStartupAnchorVerification(); resetTickStartupAudit(); resetStartupRecovery();
    await call(db, "tickEngine", {});
    const stHealthy = String((await q(client, "SELECT status s FROM paper_trials WHERE label='c05-trial'"))[0]!.s);
    check("17B-C-05", stOutage === "active" && (stHealthy === "passed" || stHealthy === "failed"),
      `expired trial stays active during outage (got ${stOutage}), finalised once audit returns (${stHealthy})`);
  } finally { disarmAll(); client.close(); }
}

/* ================= D — startup recovery after an interrupted tick ================= */
{ // D01 (req 8): pending + committed position -> linked.
  const { client, db } = await freshDb("d01");
  await seedBase(db as never);
  await armProduction("d01", db as never);
  try {
    const posId = await openFx(db as never, "d01");
    await client.execute({ sql: "UPDATE execution_requests SET status='pending', position_id=NULL WHERE idempotency_key='d01-entry'", args: [] });
    const res = await runStartupRecoveryOnce(ctxFor(db) as never);
    const req = (await q(client, "SELECT status s, position_id p FROM execution_requests WHERE idempotency_key='d01-entry'"))[0]!;
    check("17B-D-01", res.ran === true && res.linked === 1 && req.s === "committed" && Number(req.p) === posId,
      `interrupted tick: pending request linked to committed position ${posId} (linked=${res.linked})`);
  } finally { disarmAll(); client.close(); }
}
{ // D02: pending, no position, no candidate -> abandoned.
  const { client, db } = await freshDb("d02");
  await seedBase(db as never);
  await armProduction("d02", db as never);
  try {
    await db.insert(schema.executionRequests).values({
      idempotencyKey: "d02-pending", server: "forex", decisionId: null,
      asset: "GBP/USD", direction: "buy", origin: "manual", status: "pending",
      createdAt: new Date(), updatedAt: new Date(),
    });
    const res = await runStartupRecoveryOnce(ctxFor(db) as never);
    const req = (await q(client, "SELECT status s FROM execution_requests WHERE idempotency_key='d02-pending'"))[0]!;
    check("17B-D-02", res.abandoned === 1 && req.s === "rejected",
      `never-executed pending request abandoned (abandoned=${res.abandoned})`);
  } finally { disarmAll(); client.close(); }
}
{ // D03: pending + same-asset open position (different key) -> blocked.
  const { client, db } = await freshDb("d03");
  await seedBase(db as never);
  await armProduction("d03", db as never);
  try {
    await openFx(db as never, "d03");
    await db.insert(schema.executionRequests).values({
      idempotencyKey: "d03-ambiguous", server: "forex", decisionId: null,
      asset: "EUR/USD", direction: "buy", origin: "manual", status: "pending",
      createdAt: new Date(), updatedAt: new Date(),
    });
    const res = await runStartupRecoveryOnce(ctxFor(db) as never);
    const req = (await q(client, "SELECT status s FROM execution_requests WHERE idempotency_key='d03-ambiguous'"))[0]!;
    check("17B-D-03", res.blocked === 1 && req.s === "pending",
      `ambiguous pending request blocked, left pending (blocked=${res.blocked})`);
  } finally { disarmAll(); client.close(); }
}
{ // D04: recovery itself requires audit — it throws during an outage (the tick defers it; recovery does not silently proceed).
  const { client, db } = await freshDb("d04");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("d04", db as never);
  try {
    breakAnchor(anchorPath);
    let threw = false;
    try { await runStartupRecoveryOnce(ctxFor(db) as never); } catch { threw = true; }
    check("17B-D-04", threw === true, "recoverPendingExecutions throws during an audit outage (fail-closed; the tick defers it instead)");
  } finally { disarmAll(); client.close(); }
}

/* ================= E — outbox vs the independent authority ================= */
const AUTH_DIR = "/tmp/s17-authority";
let authProc: ReturnType<typeof Bun.spawn> | null = null;
async function startAuthority() {
  authProc = spawnAuthority(AUTH_PORT, AUTH_DIR);
  const up = await waitAuthorityUp(AUTH_PORT);
  if (!up) throw new Error("simulated authority did not come up");
}
function stopAuthority() {
  try { authProc?.kill(); } catch { /* already dead */ }
  authProc = null;
}
await startAuthority();
try {
  { // E01 (req 9): duplicate protective events — one flip, one row, one receipt.
    const { client, db } = await freshDb("e01");
    await seedBase(db as never);
    const { anchorPath } = await armProduction("e01", db as never);
    try {
      breakAnchor(anchorPath);
      await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-17taskb-676" });
      await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-17taskb-677" }); // second engage: no-op
      check("17B-E-01", (await outboxCount(client, "pending")) === 1,
        `duplicate engages produce exactly 1 outbox row (got ${await outboxCount(client, "pending")})`);
      restoreAnchor(anchorPath);
      const res = await reconcileEmergencyOutbox(db as never, { authority: new HttpAuthorityClient(AUTH_PORT) });
      const row = (await outboxRows(client, "reconciled"))[0]!;
      const receipt = await verifyReceipt(AUTH_PORT, String(row.event_id));
      check("17B-E-01b", res.reconciled === 1 && res.failed === 0 && Number(row.authority_seq) >= 1 && row.receipt !== null && receipt.ok,
        `reconciled once with an independently verifiable receipt (${receipt.detail})`);
      check("17B-E-01c", (await authorityCount(AUTH_PORT)) >= 1 && (await auditCount(client, "kill_switch_engaged")) === 1,
        `authority holds the event; local audit holds exactly 1 kill_switch_engaged row`);
      const res2 = await reconcileEmergencyOutbox(db as never, { authority: new HttpAuthorityClient(AUTH_PORT) });
      check("17B-E-01d", res2.examined === 0 && res2.reconciled === 0 && (await auditCount(client, "kill_switch_engaged")) === 1,
        `second reconciliation is a no-op (examined=0, still 1 audit row)`);
    } finally { disarmAll(); client.close(); }
  }
  { // E02 (req 3): acknowledgement lost — resubmission returns the original receipt.
    const { client, db } = await freshDb("e02");
    await seedBase(db as never);
    const { anchorPath } = await armProduction("e02", db as never);
    try {
      breakAnchor(anchorPath);
      await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-17taskb-699" });
      const row = (await outboxRows(client, "pending"))[0]!;
      const before = await authorityCount(AUTH_PORT);
      // The local audit is HEALTHY again here (anchor restored) — the
      // only failure in this scenario is the lost acknowledgement.
      restoreAnchor(anchorPath);
      // A client that submits successfully and then LOSES the ack.
      const ackLost: AuditAuthorityClient = {
        head: () => new HttpAuthorityClient(AUTH_PORT).head(),
        submit: async (event) => {
          const res = await new HttpAuthorityClient(AUTH_PORT).submit(event);
          throw new Error("simulated ack loss: receipt never arrived");
        },
      };
      const res1 = await reconcileEmergencyOutbox(db as never, { authority: ackLost });
      const afterAckLoss = await authorityCount(AUTH_PORT);
      const rowAfter = (await outboxRows(client, "pending"))[0]!;
      check("17B-E-02", res1.failed === 1 && res1.reconciled === 0 && afterAckLoss === before + 1 && String(rowAfter.event_id) === String(row.event_id) && Number(rowAfter.attempts) === 1,
        `ack lost: authority accepted (count ${before}->${afterAckLoss}) but the row stayed pending (attempts=1)`);
      const res2 = await reconcileEmergencyOutbox(db as never, { authority: new HttpAuthorityClient(AUTH_PORT) });
      const afterRetry = await authorityCount(AUTH_PORT);
      // The retry reuses the local audit row (alreadyReconciled) and
      // the authority returns the ORIGINAL receipt (duplicate:true):
      // the authority count must not move and no second audit row
      // may appear.
      check("17B-E-02b", res2.reconciled + res2.alreadyReconciled === 1 && afterRetry === afterAckLoss && (await auditCount(client, "kill_switch_engaged")) === 1,
        `retry resubmitted the same eventId: authority returned the original receipt (count unchanged at ${afterRetry}), exactly 1 local audit row (res2=${JSON.stringify(res2)} auditRows=${await auditCount(client, "kill_switch_engaged")})`);
    } finally { disarmAll(); client.close(); }
  }
  { // E03 (req 10): out-of-order reconciliation is refused (head-of-line stop).
    const { client, db } = await freshDb("e03");
    await seedBase(db as never);
    const { anchorPath } = await armProduction("e03", db as never);
    try {
      breakAnchor(anchorPath);
      await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-17taskb-734" }); // event A (engage)
      await call(db, "setAgentStatus", { id: 2, status: "stopped" }); // event B (pause)
      const rows = await outboxRows(client, "pending");
      const [A, B] = [rows[0]!, rows[1]!];
      // Local audit is healthy again (anchor restored) — the failure
      // in this scenario is genuinely the authority refusing A.
      restoreAnchor(anchorPath);
      const failingFirst: AuditAuthorityClient = {
        head: () => new HttpAuthorityClient(AUTH_PORT).head(),
        submit: async (event) => {
          if (event.eventId === String(A.event_id)) throw new Error("simulated authority refusal on first event");
          return new HttpAuthorityClient(AUTH_PORT).submit(event);
        },
      };
      const res1 = await reconcileEmergencyOutbox(db as never, { authority: failingFirst });
      const stillPending = await outboxRows(client, "pending");
      check("17B-E-03", res1.failed === 1 && res1.stoppedAtEventId === String(A.event_id) && stillPending.length === 2 && res1.reconciled === 0,
        `first event failed: reconciliation stopped, B never applied past A (pending still 2, reconciled 0)`);
      const res2 = await reconcileEmergencyOutbox(db as never, { authority: new HttpAuthorityClient(AUTH_PORT) });
      const done = await outboxRows(client, "reconciled");
      const aRow = done.find((r) => String(r.event_id) === String(A.event_id))!;
      const bRow = done.find((r) => String(r.event_id) === String(B.event_id))!;
      // A was already inserted locally by the failed first attempt
      // (audit-first order), so the retry counts it as
      // alreadyReconciled and only B as reconciled — the ORDER is
      // what matters, and no audit row is duplicated.
      check("17B-E-03b", res2.reconciled + res2.alreadyReconciled === 2 && Number(aRow.authority_seq) < Number(bRow.authority_seq) && Number(aRow.local_seq) < Number(bRow.local_seq) && (await auditCount(client, "kill_switch_engaged")) === 1,
        `healthy retry reconciled both in creation order (authoritySeq ${aRow.authority_seq}<${bRow.authority_seq}, localSeq ${aRow.local_seq}<${bRow.local_seq}; A reused its local row, no duplicate)`);
    } finally { disarmAll(); client.close(); }
  }
  { // E04 (req 12 + 14): reconciliation failure, then recovery after the authority returns.
    const { client, db } = await freshDb("e04");
    await seedBase(db as never);
    const { anchorPath } = await armProduction("e04", db as never);
    try {
      breakAnchor(anchorPath);
      await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-17taskb-770" });
      const row = (await outboxRows(client, "pending"))[0]!;
      // Local audit is healthy again (anchor restored) — the failure
      // in this scenario is genuinely the authority being down. The
      // local audit insert succeeds first (audit-first order), so
      // the event IS in the local log after the failed attempt; the
      // outbox row stays pending with no receipt until the retry.
      restoreAnchor(anchorPath);
      stopAuthority(); // authority DOWN
      const downClient: AuditAuthorityClient = new HttpAuthorityClient(AUTH_PORT);
      const res1 = await reconcileEmergencyOutbox(db as never, { authority: downClient });
      const stillPending = (await outboxRows(client, "pending"))[0]!;
      check("17B-E-04", res1.failed === 1 && Number(stillPending.attempts) === 1 && (await auditCount(client, "kill_switch_engaged")) === 1 && (await outboxCount(client, "reconciled")) === 0,
        `authority down: reconciliation failed, row stayed pending (attempts=1, no receipt); local audit row exists but the outbox row is unreconciled`);
      await startAuthority(); // authority RETURNS (same dir: log persists)
      const res2 = await reconcileEmergencyOutbox(db as never, { authority: new HttpAuthorityClient(AUTH_PORT) });
      const receipt = await verifyReceipt(AUTH_PORT, String(row.event_id));
      check("17B-E-04b", res2.reconciled + res2.alreadyReconciled === 1 && receipt.ok && (await auditCount(client, "kill_switch_engaged")) === 1,
        `authority back: reconciled with a verifiable receipt (${receipt.detail})`);
    } finally { disarmAll(); client.close(); }
  }
} finally {
  stopAuthority();
}
{ // E05 (req 14, local): after the audit returns, entries work again.
  const { client, db } = await freshDb("e05");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("e05", db as never);
  try {
    breakAnchor(anchorPath);
    await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-17taskb-800" });
    restoreAnchor(anchorPath);
    const res = await reconcileEmergencyOutbox(db as never); // local-only
    const entry = await executeEntry(ctxFor(db) as never, {
      server: "forex", decisionId: null, idempotencyKey: "e05-entry", origin: "manual",
      asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
      lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091,
      price: fxQuote("EUR/USD", 1.085), provenance: "ai",
    });
    // The kill switch is still engaged (sticky): the entry must still
    // be refused — by the SWITCH, not by the audit gate. Release it
    // (healthy audit) and the entry succeeds: the gate is open again.
    check("17B-E-05", res.reconciled === 1 && entry.ok === false && /kill switch/.test((entry as { reason?: string }).reason ?? ""),
      `after restore+reconcile: entry still refused, but now by the (sticky) kill switch, not the audit gate`);
    await call(db, "setKillSwitch", { enabled: false, confirmed: true, expectedCurrent: true, reason: "s24 test update: confirmed kill-switch release", operationId: "s24-ks-17taskb-814" });
    const entry2 = await executeEntry(ctxFor(db) as never, {
      server: "forex", decisionId: null, idempotencyKey: "e05-entry2", origin: "manual",
      asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
      lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091,
      price: fxQuote("EUR/USD", 1.085), provenance: "ai",
    });
    check("17B-E-05b", entry2.ok === true, `after release: entry succeeds again (position ${(entry2 as { positionId?: number }).positionId})`);
  } finally { disarmAll(); client.close(); }
}

/* ================= F — concurrency + hard kills ================= */
{ // F01 (req 13): concurrent ticks settle the same position exactly once.
  const { client, db } = await freshDb("f01");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("f01", db as never);
  try {
    const posId = await openFx(db as never, "f01", 1.085, 1.082, 1.091);
    const balBefore = Number((await q(client, "SELECT balance b FROM account WHERE id=1"))[0]!.b);
    await seedFxMarket(db as never, { "EUR/USD": 1.081 });
    breakAnchor(anchorPath);
    const [r1, r2] = await Promise.all([
      call(db, "tickEngine", {}) as Promise<{ ok: boolean; opened: number; closed: number }>,
      call(db, "tickEngine", {}) as Promise<{ ok: boolean; opened: number; closed: number }>,
    ]);
    const pos = (await q(client, "SELECT status s, pnl FROM positions WHERE id=?", [posId]))[0]!;
    const balAfter = Number((await q(client, "SELECT balance b FROM account WHERE id=1"))[0]!.b);
    const outboxN = Number((await q(client, "SELECT COUNT(*) n FROM settlement_outbox"))[0]!.n);
    const settledEvents = Number((await q(client, "SELECT COUNT(*) n FROM audit_events WHERE action='position_settled'"))[0]!.n)
      + Number((await q(client, "SELECT COUNT(*) n FROM emergency_outbox WHERE action='position_settled'"))[0]!.n);
    check("17B-F-01", r1.ok === true && r2.ok === true && r1.closed + r2.closed === 1 && pos.s === "closed" && outboxN === 1 && settledEvents === 1,
      `concurrent ticks: both ok, total closed=${r1.closed + r2.closed}, balance delta ${Math.round((balAfter - balBefore) * 100) / 100} == pnl ${pos.pnl}, settlement_outbox=1, settled events=1`);
  } finally { disarmAll(); client.close(); }
}
{ // F02 (req 13): concurrent kill-switch engages produce one event.
  const { client, db } = await freshDb("f02");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("f02", db as never);
  try {
    breakAnchor(anchorPath);
    const [r1, r2] = await Promise.all([
      call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-17taskb-855" }) as Promise<{ ok: boolean }>,
      call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-17taskb-856" }) as Promise<{ ok: boolean }>,
    ]);
    const ks = Number((await q(client, "SELECT kill_switch ks FROM account WHERE id=1"))[0]!.ks);
    check("17B-F-02", r1.ok === true && r2.ok === true && ks === 1 && (await outboxCount(client, "pending")) === 1 && (await auditCount(client, "kill_switch_engaged")) === 0,
      `concurrent engages: both ok, ks=1, exactly 1 outbox event (got ${await outboxCount(client, "pending")})`);
  } finally { disarmAll(); client.close(); }
}
{ // F03 (req 11): SIGKILL restart with emergency outbox records.
  const { client, db } = await freshDb("f03");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("f03", db as never);
  try {
    breakAnchor(anchorPath);
    const worker = Bun.spawn(["bun", join(WT, "tests/section17-taskB-crash-worker.ts"), "--db", `/tmp/section17-taskB-f03.db`, "--anchor", anchorPath], {
      stdout: "pipe", stderr: "pipe",
    });
    // Wait until the worker's engage has committed (outbox row visible),
    // then SIGKILL it mid-sleep — no graceful shutdown, no cleanup.
    let engaged = false;
    for (let i = 0; i < 100 && !engaged; i++) {
      await Bun.sleep(100);
      engaged = (await outboxCount(client, "pending")) >= 1;
    }
    check("17B-F-03a", engaged, "crash worker engaged the kill switch during the outage (outbox row visible)");
    worker.kill(9);
    const exitCode = await worker.exited;
    check("17B-F-03b", exitCode !== 0, `worker died by SIGKILL (exit ${exitCode})`);
    // Fresh process view: re-read the same file with a new client.
    client.close();
    const client2 = createClient({ url: `file:/tmp/section17-taskB-f03.db` });
    const db2 = drizzle(client2, { schema });
    const ks = Number((await q(client2, "SELECT kill_switch ks FROM account WHERE id=1"))[0]!.ks);
    const rows = await outboxRows(client2, "pending");
    const row = rows[0]!;
    const hashOk = row ? row.hash === emergencyEventHash(String(row.prev_hash), String(row.event_id), { actor: String(row.actor), action: String(row.action), entity: String(row.entity), entityId: row.entity_id as number | null, before: JSON.parse(String(row.before_json)), after: JSON.parse(String(row.after_json)) }) : false;
    check("17B-F-03c", ks === 1 && rows.length === 1 && hashOk,
      `after SIGKILL: killSwitch=1, outbox row survived with a valid payload hash (rows=${rows.length} hashOk=${hashOk})`);
    // Reconcile in the fresh process (audit restored from backup).
    restoreAnchor(anchorPath);
    const store2 = new FileAuditAnchorStore(anchorPath, { strict: true });
    setAuditAnchorGate(store2 as never);
    setIntegrityAnchorStore(store2 as never);
    setSecurityConfig({ mode: "production", modeRaw: "production", invalidReason: null, anchor: { kind: "file", store: store2 as never, path: anchorPath } });
    const res = await reconcileEmergencyOutbox(db2 as never);
    const auditN = Number((await q(client2, "SELECT COUNT(*) n FROM audit_events WHERE after_json LIKE '%\"emergency_event_id\":\"' || (SELECT event_id FROM emergency_outbox LIMIT 1) || '\"%'"))[0]!.n);
    check("17B-F-03d", res.reconciled === 1 && auditN === 1,
      `fresh-process reconciliation: reconciled=1, exactly 1 audit row carries the emergency event id`);
    client2.close();
  } finally { disarmAll(); try { client.close(); } catch { /* already closed */ } }
}
{ // F04 (req: no silent resume) + G01 (health visibility).
  const { client, db } = await freshDb("f04");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("f04", db as never);
  try {
    breakAnchor(anchorPath);
    await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-17taskb-912" });
    await seedFxMarket(db as never, { "EUR/USD": 1.085 });
    const h1 = await call(db, "getHealth") as { integrity: { emergencyOutboxPending: number } };
    restoreAnchor(anchorPath);
    const res = await reconcileEmergencyOutbox(db as never);
    const h2 = await call(db, "getHealth") as { integrity: { emergencyOutboxPending: number; emergencyOutboxReconciled: number } };
    const ks = Number((await q(client, "SELECT kill_switch ks FROM account WHERE id=1"))[0]!.ks);
    const st = String((await q(client, "SELECT status s FROM agents WHERE id=1"))[0]!.s);
    const tick = await call(db, "tickEngine", {}) as { ok: boolean; opened: number; closed: number };
    check("17B-F-04", res.reconciled === 1 && ks === 1 && st === "paused" && tick.ok === true && tick.opened === 0,
      `recovery does not resume trading: reconciled=1, ks still 1, agent still paused, healthy tick opened=0`);
    check("17B-G-01", h1.integrity.emergencyOutboxPending === 1 && h2.integrity.emergencyOutboxPending === 0 && h2.integrity.emergencyOutboxReconciled === 1,
      `health visibility: pending 1 during outage -> 0 pending / 1 reconciled after`);
  } finally { disarmAll(); client.close(); }
}
{ // G02: outbox tamper-evidence — a changed payload no longer matches its hash.
  const { client, db } = await freshDb("g02");
  await seedBase(db as never);
  const { anchorPath } = await armProduction("g02", db as never);
  try {
    breakAnchor(anchorPath);
    await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-17taskb-933" });
    const row = (await outboxRows(client, "pending"))[0]!;
    const good = row.hash === emergencyEventHash(String(row.prev_hash), String(row.event_id), { actor: String(row.actor), action: String(row.action), entity: String(row.entity), entityId: row.entity_id as number | null, before: JSON.parse(String(row.before_json)), after: JSON.parse(String(row.after_json)) });
    await client.execute({ sql: "UPDATE emergency_outbox SET after_json=? WHERE id=?", args: [JSON.stringify({ enabled: true, reason: "TAMPERED" }), row.id] });
    const tampered = (await outboxRows(client, "pending"))[0]!;
    const stillGood = tampered.hash === emergencyEventHash(String(tampered.prev_hash), String(tampered.event_id), { actor: String(tampered.actor), action: String(tampered.action), entity: String(tampered.entity), entityId: tampered.entity_id as number | null, before: JSON.parse(String(tampered.before_json)), after: JSON.parse(String(tampered.after_json)) });
    check("17B-G-02", good === true && stillGood === false,
      `stored hash verifies on the true payload and FAILS after direct-SQL tampering of after_json`);
  } finally { disarmAll(); client.close(); }
}

/* ================= summary ================= */
const failed = results.filter((r) => !r.pass);
console.log(`\nSection 17 Task B: ${results.length - failed.length}/${results.length} checks passed, ${failed.length} failed`);
for (const f of failed) console.log(`  FAILED ${f.id} ${f.detail}`);
if (failed.length > 0) process.exit(1);
