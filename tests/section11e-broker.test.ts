/**
 * Section 11E — Broker isolation verification (Priority 7).
 * Bun (measured 1.4.4 in this environment; prior suites recorded 1.3.10),
 * fresh temp libsql DB built from migrations 0001–0025 (the harness
 * applies every .sql file in drizzle/, sorted).
 *
 * Scope: the fail-closed broker gate in server/src/broker.ts and the two
 * enforcement points in server/src/actions.ts — queueBrokerOrder (queue
 * time) and bridgePollOrders (EA pickup time) — plus setBrokerExecution
 * (the explicit go-ahead) and bridgeSync (the EA heartbeat input).
 *
 * ALL EA / MT5 inputs here are STUBS: no MT5 terminal exists in this
 * environment, no WebRequest is ever made, no network call is made, and
 * no broker order is submitted to any broker. Seeded connection values
 * (server "FundedNext-Server3", login "35620796", Stellar 2-Step $15k)
 * are STUB copies of the values recorded for the saved connection in the
 * preserved baseline copy — they stand in for the EA's inputs only.
 * "sent" below is a database status set by the stubbed bridgePollOrders
 * handler; it means "handed to the (absent, stubbed) EA poll", never that
 * an order reached MT5. The EA itself (JarvisBridge v1.13, §20 Task I;
 * v1.12 fixture retained as the defective S-1 baseline) is
 * verified only as source text: the embedded copy (getBroker eaCode)
 * against tests/fixtures/JarvisBridge-v1.13.mq5. The forensic export
 * ~/workspace/forensic-export/raw/JarvisBridge_v1.11.mq5 is retained
 * read-only as the superseded v1.11 baseline.
 *
 * What "BLOCKED" means per gate:
 *  - queue time (live mode): status "blocked" with the failed
 *    preconditions recorded in the note; never "pending".
 *  - pickup time (live mode): orders [] + blocked:true, and every
 *    pending row is re-marked "blocked"; never returned to the EA.
 *  - read-only mode is a deliberate exception to the word "blocked":
 *    orders are recorded as "shadow" (never sent, never handed to the
 *    EA) and bridgePollOrders returns [] without touching them. That is
 *    fail-closed in effect (nothing can be sent) but the status string
 *    is "shadow", not "blocked" — asserted explicitly below (E28/E29/
 *    E46/E47) so the distinction is not mistaken for a bypass.
 *  - no connection saved at all: queueBrokerOrder inserts nothing.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { asc, eq } from "drizzle-orm";
import * as fs from "node:fs";
import * as path from "node:path";
import * as schema from "../server/src/schema";
import { buildBridgeAuth } from "../server/src/bridgeAuth";
import {
  brokerGuardStatus, brokerExecutionPreconditions, canSubmitBrokerOrder,
  brokerSafeLot, isBridgeFresh, BRIDGE_FRESH_MS, type BrokerSnapshot,
} from "../server/src/broker";
import { Actions, queueBrokerOrder } from "../server/src/actions";
import { requireOwnerHuman } from "../server/src/auth";
import type { Ctx } from "@hatch/space-sdk";

const REPO = path.resolve(import.meta.dir, "..");
const DB_PATH = "/tmp/section11e-broker-test.db";
try { fs.unlinkSync(DB_PATH); } catch { /* fresh */ }
const client = createClient({ url: `file:${DB_PATH}` });
const db = drizzle(client, { schema });

/* STUB ctx: only db + invalidateQueries are used by the broker handlers
   exercised here (bridgeSync / bridgePollOrders / setBrokerExecution /
   getBroker / queueBrokerOrder via addLog). No privileged calls, no
   inference, no network. §12 P2: carries an OWNER viewer (LocalViewer,
   isOwner, no delegate) because setBrokerExecution is owner-gated.
   The bridge actions authenticate by SIGNED ENVELOPE (protocol v2, §17)
   on a device-only channel — they REJECT any viewer, so bridge calls
   use bridgeCtx below (no viewer). Authorisation itself is covered by
   tests/remediation-0012a.test.ts and tests/section17-a-bridge.ts. */
const ctx = {
  db: (() => db as never) as Ctx["db"],
  viewer: { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true },
  invalidateQueries: () => {},
  executePrivileged: async () => { throw new Error("stub ctx: no privileged executor"); },
  slug: "stub", invocationId: "stub-11e", spaceDir: REPO, blobs: {} as never,
} as unknown as Ctx;
// §28 viewer admission: queueBrokerOrder is invoked directly (not via
// a guarded handler) and its mutation now refuses a fabricated
// viewer. Admit the honest owner fixture viewer through the real
// owner guard, matching its intended class. The bridge ctx below
// stays viewer-less: bridge actions authenticate by signed envelope.
requireOwnerHuman(ctx as never);
/* Device-only ctx for the bridge channel: no viewer at all. */
const bridgeCtx = {
  db: (() => db as never) as Ctx["db"],
  invalidateQueries: () => {},
} as unknown as Ctx;

/* Monotonic bridge nonce, reset whenever seedBroker re-inserts the
   connection row (bridge_last_nonce returns to 0 with it). */
let bridgeNonce = 0;
function signedEnvelope(action: "bridgeSync" | "bridgePollOrders", key: string, deviceId: string, payload: Record<string, unknown>) {
  const auth = buildBridgeAuth(key, action, deviceId, payload, { requestId: randomUUID(), nonce: ++bridgeNonce });
  return { auth, ...payload };
}

async function applyMigrations() {
  const dir = path.join(REPO, "drizzle");
  const files = fs.readdirSync(dir).filter((f) => /^\d{4}_.*\.sql$/.test(f)).sort();
  for (const f of files) {
    const sql = fs.readFileSync(path.join(dir, f), "utf8");
    for (const stmt of sql.split("--> statement-breakpoint")) {
      const clean = stmt.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim();
      if (!clean) continue;
      await client.execute(clean);
    }
  }
}

let passed = 0, failed = 0;
const failures: string[] = [];
/* Invariant recorded WHILE sent rows exist (later seeds wipe the
   orders table): every row the stub poll marked "sent" must carry no
   MT5 ticket and no fill price — i.e. no EA ever reported executing. */
const sentInvariants: boolean[] = [];
async function recordSentInvariant(tag: string) {
  const sent = await ordersByStatus("sent");
  sentInvariants.push(sent.length > 0 && sent.every((r) => r.mt5Ticket === "" && r.fillPrice == null));
  return sent;
}
function check(id: string, ok: boolean, detail = "") {
  if (ok) { passed++; console.log(`PASS ${id}${detail ? " — " + detail : ""}`); }
  else { failed++; failures.push(id); console.log(`FAIL ${id}${detail ? " — " + detail : ""}`); }
}

/* --- STUB broker connection (see header) --- */
const STUB_SERVER = "FundedNext-Server3";
const STUB_LOGIN = "35620796";
const STUB_KEY = "stub-bridge-key-0123456789abcdef";

type BrokerSeed = {
  liveEquity?: number | null; liveBalance?: number | null;
  heartbeatAgeMs?: number | null; verified?: boolean; addon?: boolean;
  live?: boolean; dayStartEquity?: number; peakEquity?: number;
};
async function seedBroker(s: BrokerSeed = {}) {
  const now = Date.now();
  bridgeNonce = 0; // fresh row => bridge_last_nonce restarts at 0
  await db.delete(schema.brokerOrders);
  await db.delete(schema.brokerConnections);
  await db.insert(schema.brokerConnections).values({
    id: 1, broker: "FundedNext", platform: "MT5", plan: "stellar_2step",
    accountSize: 15000, server: STUB_SERVER, login: STUB_LOGIN, password: "",
    eaAddonConfirmed: s.addon === false ? 0 : 1,
    mode: s.live === false ? "read_only" : "live",
    executionEnabled: s.live === false ? 0 : 1,
    bridgeKey: STUB_KEY, safeRiskPct: 1, dailyGuardPct: 4,
    maxDrawdownGuardPct: 8, maxLotPerTrade: 0.5,
    liveBalance: s.liveBalance === undefined ? 15000 : s.liveBalance,
    liveEquity: s.liveEquity === undefined ? 15000 : s.liveEquity,
    lastHeartbeatAt: s.heartbeatAgeMs === undefined ? new Date(now - 30_000)
      : s.heartbeatAgeMs === null ? null : new Date(now - s.heartbeatAgeMs),
    verifiedAt: s.verified === false ? null : new Date(now - 3_600_000),
    dayStartEquity: s.dayStartEquity ?? 15000, peakEquity: s.peakEquity ?? 15000,
    dayAnchor: "",
  });
  return (await db.select().from(schema.brokerConnections).limit(1))[0]!;
}
function snapshotOf(row: typeof schema.brokerConnections.$inferSelect): BrokerSnapshot {
  return {
    liveEquity: row.liveEquity, liveBalance: row.liveBalance,
    dayStartEquity: row.dayStartEquity, peakEquity: row.peakEquity,
    dailyGuardPct: row.dailyGuardPct, maxDrawdownGuardPct: row.maxDrawdownGuardPct,
    plan: row.plan, lastHeartbeatAt: row.lastHeartbeatAt,
    eaAddonConfirmed: row.eaAddonConfirmed, verifiedAt: row.verifiedAt,
    executionEnabled: row.executionEnabled, mode: row.mode,
    server: row.server, login: row.login,
  };
}
async function queueOne() {
  await queueBrokerOrder(ctx, {
    paperPositionId: 999, agentName: "Jarvis", pair: "EUR/USD",
    direction: "buy", paperLotSize: 0.1, stopLossPips: 30, takeProfitPips: 60,
    stopLossPrice: 1.08, takeProfitPrice: 1.09,
  });
  return db.select().from(schema.brokerOrders).orderBy(asc(schema.brokerOrders.id));
}
async function insertPending(n = 1, status: "pending" | "blocked" | "shadow" = "pending") {
  for (let i = 0; i < n; i++) {
    await db.insert(schema.brokerOrders).values({
      paperPositionId: 900 + i, agentName: "Jarvis", pair: "EUR/USD",
      direction: "buy", lotSize: 0.5, paperLotSize: 0.1, stopLossPips: 30,
      takeProfitPips: 60, stopLossPrice: 1.08, takeProfitPrice: 1.09,
      status, note: status === "blocked" ? "seeded blocked (stub)" : "seeded pending (stub)",
    });
  }
  return db.select().from(schema.brokerOrders).orderBy(asc(schema.brokerOrders.id));
}
async function poll() {
  return (Actions as any).bridgePollOrders.handler(bridgeCtx, signedEnvelope("bridgePollOrders", STUB_KEY, STUB_LOGIN, { login: STUB_LOGIN }));
}
async function ordersByStatus(status: string) {
  return db.select().from(schema.brokerOrders).where(eq(schema.brokerOrders.status, status as any));
}

const NOW = Date.now();
function healthySnapshot(over: Partial<BrokerSnapshot> = {}): BrokerSnapshot {
  return {
    liveEquity: 15000, liveBalance: 15000, dayStartEquity: 15000, peakEquity: 15000,
    dailyGuardPct: 4, maxDrawdownGuardPct: 8, plan: "stellar_2step",
    lastHeartbeatAt: new Date(NOW - 30_000), eaAddonConfirmed: 1,
    verifiedAt: new Date(NOW - 3_600_000), executionEnabled: 1, mode: "live",
    server: STUB_SERVER, login: STUB_LOGIN, ...over,
  };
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
  await applyMigrations();

  // ============ (1) Heartbeat: fresh vs stale vs missing, threshold ============
  check("E01 fresh heartbeat (30s old) is fresh", isBridgeFresh(healthySnapshot(), NOW));
  check("E02 heartbeat EXACTLY at threshold (120000ms) is STALE (strict <)",
    !isBridgeFresh(healthySnapshot({ lastHeartbeatAt: new Date(NOW - BRIDGE_FRESH_MS) }), NOW));
  check("E03 heartbeat 1ms inside threshold (119999ms) is fresh",
    isBridgeFresh(healthySnapshot({ lastHeartbeatAt: new Date(NOW - BRIDGE_FRESH_MS + 1) }), NOW));
  check("E04 heartbeat 1ms past threshold (120001ms) is stale",
    !isBridgeFresh(healthySnapshot({ lastHeartbeatAt: new Date(NOW - BRIDGE_FRESH_MS - 1) }), NOW));
  check("E05 missing heartbeat (null) is not fresh", !isBridgeFresh(healthySnapshot({ lastHeartbeatAt: null }), NOW));
  check("E06 future heartbeat (clock skew -5s) counts fresh — documented, not relied on",
    isBridgeFresh(healthySnapshot({ lastHeartbeatAt: new Date(NOW + 5_000) }), NOW));
  check("E07 BRIDGE_FRESH_MS is exactly 120000ms (2 minutes)", BRIDGE_FRESH_MS === 120_000);
  const noEq = brokerGuardStatus(healthySnapshot({ liveEquity: null }));
  check("E08 guard: fresh heartbeat + NO equity blocks fail-closed, pcts zeroed",
    noEq.blocked && noEq.blockReason.includes("cannot be verified") && noEq.dailyLossPct === 0 && noEq.drawdownPct === 0);
  const staleG = brokerGuardStatus(healthySnapshot({ lastHeartbeatAt: new Date(NOW - 600_000) }));
  check("E09 guard: live equity + STALE heartbeat blocks fail-closed ('stale', pcts zeroed)",
    staleG.blocked && staleG.blockReason.includes("stale") && staleG.dailyLossPct === 0 && staleG.drawdownPct === 0);
  const nullHb = brokerGuardStatus(healthySnapshot({ lastHeartbeatAt: null }));
  check("E10 guard: live equity + MISSING heartbeat blocks fail-closed",
    nullHb.blocked && nullHb.blockReason.includes("cannot be verified"));
  const healthy = brokerGuardStatus(healthySnapshot());
  check("E11 guard: healthy snapshot is not blocked", !healthy.blocked && healthy.dailyLossPct === 0 && healthy.drawdownPct === 0);
  const daily = brokerGuardStatus(healthySnapshot({ liveEquity: 14000 }));
  check("E12 guard: equity 14000/15000 trips daily guard (6.67% >= 4%)", daily.blocked && daily.dailyLossPct === 6.67);
  const dd = brokerGuardStatus(healthySnapshot({ liveEquity: 13650, dayStartEquity: 13650 }));
  check("E13 guard: drawdown-only trip (9% from peak, 0% today) blocks", dd.blocked && dd.drawdownPct === 9 && dd.dailyLossPct === 0);
  const atGuard = brokerGuardStatus(healthySnapshot({ liveEquity: 14400 }));
  check("E14 guard: exactly AT daily guard (4.00%) blocks (>=)", atGuard.blocked && atGuard.dailyLossPct === 4);
  const underGuard = brokerGuardStatus(healthySnapshot({ liveEquity: 14401 }));
  check("E15 guard: just UNDER daily guard (3.99%) does not block", !underGuard.blocked && underGuard.dailyLossPct === 3.99);

  // ============ (4a) Fail-closed precondition matrix (pure functions) ============
  const preHealthy = brokerExecutionPreconditions(healthySnapshot());
  check("E16 healthy live snapshot passes ALL 7 preconditions", preHealthy.length === 7 && preHealthy.every((c) => c.ok));
  check("E17a canSubmit false with NO equity (fails 'Live equity present' + guards)",
    (() => { const r = canSubmitBrokerOrder(healthySnapshot({ liveEquity: null })); return !r.ok && r.failed.some((f) => f.label === "Live equity present") && r.failed.some((f) => f.label === "FundedNext guards clear"); })());
  check("E17b canSubmit false with STALE heartbeat (fails 'EA heartbeat fresh' + guards)",
    (() => { const r = canSubmitBrokerOrder(healthySnapshot({ lastHeartbeatAt: new Date(NOW - 600_000) })); return !r.ok && r.failed.some((f) => f.label === "EA heartbeat fresh"); })());
  check("E17c canSubmit false with MISSING heartbeat",
    !canSubmitBrokerOrder(healthySnapshot({ lastHeartbeatAt: null })).ok);
  check("E17d canSubmit false when UNVERIFIED (fails 'Connection verified')",
    (() => { const r = canSubmitBrokerOrder(healthySnapshot({ verifiedAt: null })); return !r.ok && r.failed.some((f) => f.label === "Connection verified"); })());
  check("E17e canSubmit false when ADD-ON UNCONFIRMED",
    (() => { const r = canSubmitBrokerOrder(healthySnapshot({ eaAddonConfirmed: 0 })); return !r.ok && r.failed.some((f) => f.label === "EA add-on confirmed"); })());
  check("E17f canSubmit false when EXECUTION OFF / read-only",
    (() => { const r = canSubmitBrokerOrder(healthySnapshot({ executionEnabled: 0, mode: "read_only" })); return !r.ok && r.failed.some((f) => f.label === "Live execution enabled"); })());
  check("E17g canSubmit false with NO connection saved (null snapshot)",
    (() => { const r = canSubmitBrokerOrder(null); return !r.ok && r.failed.length === 1 && r.failed[0]!.label === "Connection saved"; })());
  check("E17h canSubmit false with guards tripped (daily loss)",
    !canSubmitBrokerOrder(healthySnapshot({ liveEquity: 14000 })).ok);
  check("E18 HEARTBEAT != PERMISSION (pure): fresh heartbeat ok AND live-execution check fails when off",
    (() => { const pre = brokerExecutionPreconditions(healthySnapshot({ executionEnabled: 0, mode: "read_only" })); return pre.find((c) => c.label === "EA heartbeat fresh")?.ok === true && pre.find((c) => c.label === "Live execution enabled")?.ok === false && !canSubmitBrokerOrder(healthySnapshot({ executionEnabled: 0, mode: "read_only" })).ok; })());
  check("E19 brokerSafeLot is NOT fail-closed on equity (falls back to account size) — sizing only, gate still blocks",
    brokerSafeLot({ liveEquity: null, accountSize: 15000, safeRiskPct: 1, maxLotPerTrade: 0.5 }, 30) === 0.5
    && !canSubmitBrokerOrder(healthySnapshot({ liveEquity: null })).ok,
    "safe lot 0.5 from account size, but canSubmit false");

  // ============ (2) Order queueing — real queueBrokerOrder against the DB ============
  await seedBroker({}); // live + healthy (stub)
  let rows = await queueOne();
  check("E20 queue LIVE+healthy -> PENDING, safe lot 0.50, live note",
    rows.length === 1 && rows[0]!.status === "pending" && rows[0]!.lotSize === 0.5 && rows[0]!.note.includes("waiting for the MT5 EA"));

  await seedBroker({ heartbeatAgeMs: 600_000 });
  rows = await queueOne();
  check("E21 queue LIVE+stale heartbeat -> BLOCKED, reason recorded (heartbeat)",
    rows.length === 1 && rows[0]!.status === "blocked" && rows[0]!.note.includes("Live execution blocked") && rows[0]!.note.includes("EA heartbeat fresh"));
  await seedBroker({ heartbeatAgeMs: null });
  rows = await queueOne();
  check("E22 queue LIVE+missing heartbeat -> BLOCKED", rows.length === 1 && rows[0]!.status === "blocked" && rows[0]!.note.includes("No sync received yet"));
  await seedBroker({ liveEquity: null, liveBalance: null });
  rows = await queueOne();
  check("E23 queue LIVE+no equity -> BLOCKED, reason recorded (equity/guards)",
    rows.length === 1 && rows[0]!.status === "blocked" && (rows[0]!.note.includes("Live equity present") || rows[0]!.note.includes("guards cannot be verified")));
  await seedBroker({ verified: false });
  rows = await queueOne();
  /* FINDING F-11E-1 (verified, not assumed): queueBrokerOrder decides
     shadow-vs-live from `executionEnabled && mode==="live" &&
     !!verifiedAt` BEFORE the precondition list is consulted, so an
     UNVERIFIED connection queues as SHADOW, not BLOCKED. That is still
     fail-closed in effect (a shadow order is never handed to the EA —
     see E47), and the pure gate DOES fail it (canSubmit false,
     "Connection verified"), but the recorded status is "shadow", not
     "blocked". The "blocked" status at queue time only arises when
     mode + execution + verification already hold and a LATER
     precondition (heartbeat / equity / guards / add-on) fails. */
  const snapUnverified = snapshotOf((await db.select().from(schema.brokerConnections).limit(1))[0]!);
  check("E24 queue LIVE-mode-row+UNVERIFIED -> SHADOW (F-11E-1), never pending/sent; pure gate still fails it",
    rows.length === 1 && rows[0]!.status === "shadow" && rows[0]!.note.includes("Read-only mode")
    && !canSubmitBrokerOrder(snapUnverified).ok
    && canSubmitBrokerOrder(snapUnverified).failed.some((f) => f.label === "Connection verified"));
  await seedBroker({ addon: false });
  rows = await queueOne();
  check("E25 queue LIVE+add-on unconfirmed -> BLOCKED", rows.length === 1 && rows[0]!.status === "blocked" && rows[0]!.note.includes("EA add-on confirmed"));
  await seedBroker({ liveEquity: 14000, liveBalance: 14000 });
  rows = await queueOne();
  check("E26 queue LIVE+daily guard tripped -> BLOCKED", rows.length === 1 && rows[0]!.status === "blocked" && rows[0]!.note.includes("FundedNext guards clear"));
  await seedBroker({ liveEquity: 13650, liveBalance: 13650, dayStartEquity: 13650 });
  rows = await queueOne();
  check("E27 queue LIVE+drawdown guard tripped -> BLOCKED", rows.length === 1 && rows[0]!.status === "blocked" && rows[0]!.note.includes("FundedNext guards clear"));
  await seedBroker({ heartbeatAgeMs: 600_000, liveEquity: null, liveBalance: null, addon: false });
  rows = await queueOne();
  check("E28 queue LIVE+several preconditions failing (stale hb, no equity, add-on) -> BLOCKED, several reasons recorded",
    rows.length === 1 && rows[0]!.status === "blocked" && rows[0]!.note.includes("EA heartbeat fresh") && rows[0]!.note.includes("EA add-on confirmed") && rows[0]!.note.includes("Live equity present"));
  await seedBroker({ heartbeatAgeMs: 600_000, liveEquity: null, liveBalance: null, verified: false, addon: false });
  rows = await queueOne();
  check("E28b queue ALL preconditions failing incl. UNVERIFIED -> SHADOW per F-11E-1 (verification gates the live branch itself)",
    rows.length === 1 && rows[0]!.status === "shadow");
  await seedBroker({ live: false, heartbeatAgeMs: 600_000, liveEquity: null, liveBalance: null, verified: false, addon: false });
  rows = await queueOne();
  check("E29 queue READ-ONLY (all else failing) -> SHADOW, never pending/blocked/sent",
    rows.length === 1 && rows[0]!.status === "shadow" && rows[0]!.note.includes("Read-only mode"));
  await seedBroker({ live: false });
  rows = await queueOne();
  check("E30 queue READ-ONLY+healthy -> SHADOW (read-only never queues live)",
    rows.length === 1 && rows[0]!.status === "shadow");
  await db.delete(schema.brokerOrders);
  await db.delete(schema.brokerConnections);
  await queueOne(); // no connection saved: silent early return, nothing inserted
  rows = await db.select().from(schema.brokerOrders);
  check("E31 queue with NO connection saved -> inserts NOTHING, throws nothing", rows.length === 0);
  await seedBroker({});
  await queueOne(); await queueOne();
  rows = await db.select().from(schema.brokerOrders);
  check("E32 queue twice healthy -> two PENDING rows (no dedupe; each paper position mirrors once)",
    rows.length === 2 && rows.every((r) => r.status === "pending"));

  // ============ (3) EA pickup — real bridgePollOrders handler against the DB ============
  await seedBroker({});
  await insertPending(2);
  let res = await poll();
  let sent = await recordSentInvariant("E40");
  check("E40 pickup LIVE+healthy -> returns 2 pending, marks them SENT, blocked:false",
    res.orders.length === 2 && res.blocked === false && res.blockReason === "" && sent.length === 2);

  await seedBroker({ heartbeatAgeMs: 600_000 });
  await insertPending(1);
  res = await poll();
  let blocked = await ordersByStatus("blocked");
  check("E41 pickup with heartbeat gone STALE -> orders [], blocked:true, pending row BLOCKED with pickup note",
    res.orders.length === 0 && res.blocked === true && res.blockReason.includes("EA heartbeat fresh")
    && blocked.length === 1 && blocked[0]!.note.includes("Blocked at EA pickup"));
  await seedBroker({ liveEquity: null, liveBalance: null });
  await insertPending(1);
  res = await poll();
  blocked = await ordersByStatus("blocked");
  check("E42 pickup with NO equity -> orders [], blocked:true, pending BLOCKED",
    res.orders.length === 0 && res.blocked === true && blocked.length === 1);
  await seedBroker({ liveEquity: 14000, liveBalance: 14000 });
  await insertPending(1);
  res = await poll();
  blocked = await ordersByStatus("blocked");
  check("E43 pickup with guards tripped after queue -> orders [], blocked:true, pending BLOCKED",
    res.orders.length === 0 && res.blocked === true && res.blockReason.includes("FundedNext guards clear") && blocked.length === 1);
  await seedBroker({ verified: false });
  await insertPending(1);
  res = await poll();
  check("E44 pickup UNVERIFIED -> orders [], blocked:true, pending BLOCKED",
    res.orders.length === 0 && res.blocked === true && (await ordersByStatus("blocked")).length === 1);
  await seedBroker({ addon: false });
  await insertPending(1);
  res = await poll();
  check("E45 pickup ADD-ON UNCONFIRMED -> orders [], blocked:true, pending BLOCKED",
    res.orders.length === 0 && res.blocked === true && (await ordersByStatus("blocked")).length === 1);
  await seedBroker({});
  await insertPending(1);
  await db.update(schema.brokerConnections).set({ mode: "read_only", executionEnabled: 0 }).where(eq(schema.brokerConnections.id, 1));
  res = await poll();
  let stillPending = await ordersByStatus("pending");
  check("E46 pickup after execution turned OFF -> orders [], blocked:false, pending row LEFT pending (not sent, not blocked)",
    res.orders.length === 0 && res.blocked === false && stillPending.length === 1);
  await seedBroker({ live: false });
  await insertPending(1, "shadow");
  res = await poll();
  const shadows = await ordersByStatus("shadow");
  check("E47 pickup READ-ONLY never returns SHADOW orders; shadow rows untouched",
    res.orders.length === 0 && res.blocked === false && shadows.length === 1);
  await seedBroker({});
  await insertPending(1, "blocked");
  await insertPending(1, "pending");
  res = await poll();
  await recordSentInvariant("E48");
  check("E48 pickup NEVER returns a BLOCKED order (only the pending one; blocked stays blocked)",
    res.orders.length === 1 && (await ordersByStatus("blocked")).length === 1 && (await ordersByStatus("sent")).length === 1);
  await seedBroker({});
  await insertPending(1);
  let threw = "";
  try { await (Actions as any).bridgePollOrders.handler(bridgeCtx, signedEnvelope("bridgePollOrders", "wrong-key", STUB_LOGIN, { login: STUB_LOGIN })); } catch (e: any) { threw = String(e?.message ?? e); }
  check("E49 pickup with WRONG bridge key throws (auth) and sends nothing",
    threw.includes("Bridge authentication failed") && (await ordersByStatus("pending")).length === 1 && (await ordersByStatus("sent")).length === 0);
  threw = "";
  try { await (Actions as any).bridgePollOrders.handler(bridgeCtx, signedEnvelope("bridgePollOrders", STUB_KEY, STUB_LOGIN, { login: "99999999" })); } catch (e: any) { threw = String(e?.message ?? e); }
  check("E50 pickup with WRONG login throws (login mismatch) and sends nothing",
    threw.includes("Bridge login mismatch") && (await ordersByStatus("pending")).length === 1);
  await seedBroker({});
  await insertPending(12);
  res = await poll();
  sent = await ordersByStatus("sent");
  stillPending = await ordersByStatus("pending");
  check("E51 pickup batches at LIMIT 10: 12 pending -> 10 returned/sent, 2 remain pending",
    res.orders.length === 10 && sent.length === 10 && stillPending.length === 2);
  res = await poll();
  await recordSentInvariant("E52");
  check("E52 second pickup returns the remaining 2 (not lost, not blocked)",
    res.orders.length === 2 && (await ordersByStatus("sent")).length === 12 && (await ordersByStatus("pending")).length === 0);
  await seedBroker({});
  res = await poll();
  check("E53 pickup with ZERO pending, healthy -> orders [], blocked:false", res.orders.length === 0 && res.blocked === false);

  // ============ Enable gate — real setBrokerExecution handler ============
  await seedBroker({});
  let mode = await (Actions as any).setBrokerExecution.handler(ctx, { enabled: true, confirm: true });
  let row = (await db.select().from(schema.brokerConnections).limit(1))[0]!;
  check("E54 setBrokerExecution enable LIVE+healthy -> mode live", mode.mode === "live" && row.mode === "live" && row.executionEnabled === 1);
  /* Seeded READ-ONLY here: the enable call must throw AND leave the
     row read-only. (Seeding a row directly in live mode with a stale
     heartbeat would be an inconsistent stub state — live mode is only
     reachable through this gate when fresh.) */
  await seedBroker({ live: false, heartbeatAgeMs: 600_000 });
  threw = "";
  try { await (Actions as any).setBrokerExecution.handler(ctx, { enabled: true, confirm: true }); } catch (e: any) { threw = String(e?.message ?? e); }
  check("E55 setBrokerExecution enable with STALE heartbeat throws, stays read-only",
    threw.includes("not reporting") && (await db.select().from(schema.brokerConnections).limit(1))[0]!.mode === "read_only"
    && (await db.select().from(schema.brokerConnections).limit(1))[0]!.executionEnabled === 0);
  await seedBroker({ verified: false });
  threw = "";
  try { await (Actions as any).setBrokerExecution.handler(ctx, { enabled: true, confirm: true }); } catch (e: any) { threw = String(e?.message ?? e); }
  check("E56 setBrokerExecution enable UNVERIFIED throws", threw.includes("not verified"));
  await seedBroker({ addon: false });
  threw = "";
  try { await (Actions as any).setBrokerExecution.handler(ctx, { enabled: true, confirm: true }); } catch (e: any) { threw = String(e?.message ?? e); }
  check("E57 setBrokerExecution enable ADD-ON UNCONFIRMED throws", threw.includes("EA add-on"));
  await seedBroker({});
  threw = "";
  try { await (Actions as any).setBrokerExecution.handler(ctx, { enabled: true, confirm: false }); } catch (e: any) { threw = String(e?.message ?? e); }
  check("E58 setBrokerExecution enable WITHOUT confirm throws", threw.includes("explicit confirmation"));
  await seedBroker({});
  mode = await (Actions as any).setBrokerExecution.handler(ctx, { enabled: false, confirm: false });
  check("E59 setBrokerExecution disable -> read_only immediately", mode.mode === "read_only");

  // ============ Heartbeat input — stub bridgeSync round-trip ============
  await seedBroker({ heartbeatAgeMs: null, liveEquity: null, liveBalance: null, verified: false });
  await insertPending(1);
  res = await poll();
  check("E60a before any sync: pickup blocked (no heartbeat, no equity)",
    res.orders.length === 0 && res.blocked === true && (await ordersByStatus("blocked")).length === 1);
  // STUB EA sync: signed envelope, correct key + matching login, healthy account read.
  const sync = await (Actions as any).bridgeSync.handler(bridgeCtx, signedEnvelope("bridgeSync", STUB_KEY, STUB_LOGIN, {
    login: STUB_LOGIN, server: STUB_SERVER,
    balance: 15000, equity: 15000, margin: 0, freeMargin: 15000, leverage: 100, positions: [],
  }));
  row = (await db.select().from(schema.brokerConnections).limit(1))[0]!;
  check("E60b STUB bridgeSync accepted: heartbeat + equity now present and fresh",
    sync.ok === true && row.liveEquity === 15000 && row.lastHeartbeatAt != null
    && isBridgeFresh(snapshotOf(row), Date.now()));
  // Re-seed verified + live (sync alone does not verify or enable live),
  // then queue + poll must succeed end-to-end on the stubbed heartbeat.
  await db.update(schema.brokerConnections).set({ verifiedAt: new Date(), mode: "live", executionEnabled: 1 }).where(eq(schema.brokerConnections.id, 1));
  rows = await queueOne();
  res = await poll();
  await recordSentInvariant("E60c");
  check("E60c after STUB sync + verified + live: queue PENDING and pickup returns it (stubbed EA round-trip)",
    rows[rows.length - 1]!.status === "pending" && res.orders.length === 1 && res.blocked === false);
  await seedBroker({ heartbeatAgeMs: null, liveEquity: null, liveBalance: null });
  threw = "";
  try {
    await (Actions as any).bridgeSync.handler(bridgeCtx, signedEnvelope("bridgeSync", "wrong-key", STUB_LOGIN, {
      login: STUB_LOGIN, server: STUB_SERVER,
      balance: 15000, equity: 15000, margin: 0, freeMargin: 15000, leverage: 100, positions: [],
    }));
  } catch (e: any) { threw = String(e?.message ?? e); }
  row = (await db.select().from(schema.brokerConnections).limit(1))[0]!;
  check("E61 STUB bridgeSync with WRONG key throws, heartbeat stays null",
    threw.includes("Bridge authentication failed") && row.lastHeartbeatAt == null && row.liveEquity == null);
  threw = "";
  try {
    await (Actions as any).bridgeSync.handler(bridgeCtx, signedEnvelope("bridgeSync", STUB_KEY, STUB_LOGIN, {
      login: "99999999", server: STUB_SERVER,
      balance: 15000, equity: 15000, margin: 0, freeMargin: 15000, leverage: 100, positions: [],
    }));
  } catch (e: any) { threw = String(e?.message ?? e); }
  row = (await db.select().from(schema.brokerConnections).limit(1))[0]!;
  check("E62 STUB bridgeSync with LOGIN MISMATCH throws, heartbeat stays null",
    threw.includes("Bridge login mismatch") && row.lastHeartbeatAt == null);

  // ============ (5) MT5 error 4014 — EA source (read-only) ============
  const forensicPath = "/home/hatch/workspace/forensic-export/raw/JarvisBridge_v1.11.mq5";
  const forensic = fs.readFileSync(forensicPath, "utf8");
  const view = await (Actions as any).getBroker.handler(ctx, {});
  const embedded: string = view.eaCode;
  check("E63 forensic EA contains error 4014 as 'URL is not allowed' (WebRequest allow-list)",
    forensic.includes("if(err == 4014)") && forensic.includes("error 4014 usually means the URL is not allowed"));
  check("E64 forensic EA distinguishes HTTP 1001: connect/timeout, request NEVER reached the platform",
    forensic.includes("HTTP 1001") && forensic.includes("never reached the platform") && forensic.includes("could not connect"));
  const fixtureV112 = fs.readFileSync(path.join(REPO, "tests/fixtures/JarvisBridge-v1.12.mq5"), "utf8");
  const fixtureV113 = fs.readFileSync(path.join(REPO, "tests/fixtures/JarvisBridge-v1.13.mq5"), "utf8");
  check("E65 EMBEDDED EA code (getBroker eaCode) is byte-identical to the v1.13 fixture (signed requests, §17; S-1 direction fix + v2.1 signed responses, §20 Task I)",
    embedded === fixtureV113, `embedded ${embedded.length} chars vs fixture ${fixtureV113.length} chars`);
  check("E65b forensic v1.11 file is retained as the superseded baseline (differs from the embedded v1.13)",
    forensic !== embedded && forensic.includes("JarvisBridge v1.11") && embedded.includes("JarvisBridge v1.13"),
    `forensic ${forensic.length} chars vs embedded ${embedded.length} chars`);
  check("E65c §20 Task I: v1.12 fixture is retained as the defective baseline (still contains the S-1 4-char direction window) and v1.13 does not",
    fixtureV112.includes('StringSubstr(resp, dirPos + 13, 4)') && !fixtureV113.includes('StringSubstr(resp, dirPos + 13, 4)')
    && fixtureV113.includes("ParseDirection") && fixtureV113.includes("VerifySignedResponse"),
    "v1.12 keeps the bug for the record; v1.13 parses directions quote-delimited and verifies signed responses");
  check("E66 embedded EA also carries the 4014 hint (not only the forensic copy)",
    embedded.includes("if(err == 4014)") && embedded.includes("URL is not allowed"));
  check("E75 embedded v1.13 EA signs every request (HMAC-SHA256, canonical payload, monotonic nonce, epoch) and never sends the bare key",
    embedded.includes("BuildAuthJson") && embedded.includes("HmacSha256Hex") && embedded.includes("NonceEpoch")
    && embedded.includes("JarvisBridge_Nonce_") && embedded.includes("\\\"auth\\\"") && !embedded.includes('"bridgeKey"'),
    "BuildAuthJson/HmacSha256Hex/NonceEpoch present; no \"bridgeKey\" JSON field");
  const pollIdx = forensic.indexOf("void PollOrders()");
  const pollBody = forensic.slice(pollIdx, forensic.indexOf("int OnInit()", pollIdx));
  check("E67 EA PollOrders returns early unless AllowLiveTrading (default false) — polling is opt-in on the EA side",
    pollBody.includes("if(!AllowLiveTrading) return;") && forensic.includes("input bool   AllowLiveTrading = false;"));
  check("E68 EA executes ONLY orders returned by bridgePollOrders (trade.Buy/Sell after the poll POST, inside PollOrders)",
    pollBody.includes("bridgePollOrders") && pollBody.indexOf("bridgePollOrders") < pollBody.indexOf("trade.Buy")
    && pollBody.includes("trade.Buy") && pollBody.includes("trade.Sell"));
  const syncIdx = forensic.indexOf("void SyncAccount()");
  const syncBody = forensic.slice(syncIdx, forensic.indexOf("void PollOrders()", syncIdx));
  check("E69 EA SyncAccount NEVER trades: no trade.Buy/trade.Sell in the sync path (heartbeat is a read, not an order)",
    !syncBody.includes("trade.Buy") && !syncBody.includes("trade.Sell") && syncBody.includes("bridgeSync"));
  check("E70 EA timer syncs FIRST, then polls (OnTimer: SyncAccount(); PollOrders();)",
    forensic.includes("void OnTimer() { SyncAccount(); PollOrders(); }"));
  check("E71 heartbeat success CANNOT imply execution permission: EA still needs AllowLiveTrading=true AND the server-side live gate",
    forensic.includes("It only places orders when the") && forensic.includes("live execution ON and AllowLiveTrading is true")
    && !canSubmitBrokerOrder(healthySnapshot({ executionEnabled: 0, mode: "read_only" })).ok);

  // ============ Final isolation sweep: nothing reachable by a broker ============
  const filledFinal = await ordersByStatus("filled");
  check("E72 FINAL SWEEP: zero broker_orders in 'filled' state in this temp DB (no MT5 fill ever reported)",
    filledFinal.length === 0, `filled=${filledFinal.length}`);
  check("E73 FINAL SWEEP: every 'sent' row observed during the run had EMPTY mt5Ticket and NULL fillPrice — no EA ever reported executing anything",
    sentInvariants.length === 4 && sentInvariants.every(Boolean),
    `recorded at E40/E48/E52/E60c: ${sentInvariants.map((v) => (v ? "clean" : "DIRTY")).join(", ")} (stubbed poll handoffs only — no EA, no WebRequest, no network)`);
  const allOrders = await db.select().from(schema.brokerOrders).orderBy(asc(schema.brokerOrders.id));
  const byStatus = Object.entries(allOrders.reduce<Record<string, number>>((m, r) => { m[r.status] = (m[r.status] ?? 0) + 1; return m; }, {}))
    .map(([s, n]) => `${s}=${n}`).join(", ");
  check("E74 FINAL SWEEP: order-status census is fully accounted for (no order in an unknown state)",
    allOrders.every((r) => ["shadow", "pending", "sent", "filled", "failed", "blocked"].includes(r.status)),
    byStatus);

  console.log(`\n${passed} passed, ${failed} failed${failures.length ? " — " + failures.join(", ") : ""}`);
  if (failed > 0) process.exit(1);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
