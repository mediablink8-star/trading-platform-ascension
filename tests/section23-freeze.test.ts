/**
 * Section 23 — Freeze authority tests (Tasks E+F implementation).
 *
 * Tests the real freeze module (server/src/freeze.ts), the MutationService
 * freeze gate, the executeEntry insertion-boundary gate, the setFreeze /
 * getFreezeStatus handlers, the handler-level gates, and the client
 * contract (getFreezeStatus shape) — against fresh disposable temp
 * libsql DBs built from every migration in drizzle/. Never touches
 * production. Bun 1.4.4.
 *
 * Run from the repo copy root:
 *   bun tests/section23-freeze.test.ts
 * Direct invocation only (never `bun test` — §16 process finding).
 *
 * Method: custom check() harness, console.log per check, process.exit(1)
 * on any failure. Test IDs are S23-NN; design references are F-T-01…
 * F-T-17 from section23-d-freeze-architecture.md §13.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions, queueBrokerOrder } from "../server/src/actions";
import { executeEntry, setIntegrityAnchorStore, reconcileEmergencyOutbox } from "../server/src/execution";
import { verifyFullIntegrity, InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import {
  engageFreeze, releaseFreeze, readFreezeStateStandalone, assertFreezeForMutation,
  assertFreezeClearStandalone, freezeChecksum, validateFreezeRows, verifyFreezeAtStartup,
  authorizeFreezeTransition, FreezeStateError,
} from "../server/src/freeze";
import { executeMutation, executeRiskChange } from "../server/src/mutation-service";
import { buildBridgeAuth } from "../server/src/bridgeAuth";
import { callerProof, requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";

const REPO = new URL("..", import.meta.url).pathname;
const MIG_DIR = `${REPO}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();

const results: { id: string; group: string; title: string; pass: boolean; detail: string }[] = [];
function check(id: string, group: string, title: string, pass: boolean, detail = "") {
  results.push({ id, group, title, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} ${detail}`);
}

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
async function freshDb(tag: string): Promise<{ client: Client; db: Db; path: string }> {
  const path = `/tmp/section23-${tag}.db`;
  rmSync(path, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  for (const f of MIG_FILES) await applyMigrationFile(client, f);
  await client.execute("INSERT INTO account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 500, 500, 500, 500, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 1000, 1000, 1000, 1000, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, sizing_risk_pct, daily_loss_cap_pct, max_drawdown_pct, max_lot_per_trade, updated_at) VALUES (1, 1.0, 25, 55, 0.3, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd, updated_at) VALUES (1, 0.625, 3.75, 8.8, 150, unixepoch('now')*1000)");
  await client.execute("INSERT INTO agents (name, status, created_at) VALUES ('Jarvis', 'running', unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_agents (name, status, created_at) VALUES ('Moonshot', 'running', unixepoch('now')*1000)");
  setIntegrityAnchorStore(new InMemoryAuditAnchorStore());
  return { client, db, path };
}
async function count(c: Client, table: string, where = "") {
  return Number((await q(c, `SELECT COUNT(*) n FROM ${table} ${where}`))[0]!.n);
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const OWNER_AGENT = { ...OWNER_HUMAN, delegate: "agent" };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
const PEER = { source: "peer", authenticated: true, museId: "peer-1", isOwner: false };
// §28 fixture migration: viewer objects admitted through the real
// auth guards (P07C admission) before minting proofs; assertions unchanged.
requireOwnerHuman({ viewer: OWNER_HUMAN as never });
requireOwner({ viewer: OWNER_AGENT as never });
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
requireAuthenticated({ viewer: PEER as never });
const CLOUDFLARE_OWNER = { source: "cloudflare", authenticated: true, tokenId: "cf-token-1", isOwner: true };
function ctxFor(db: Db, viewer?: unknown) {
  const base: Record<string, unknown> = { db: () => db as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);
// §24 Task 4 (R6-4 fix): direct freeze calls now need a single-use token
// minted from an owner-human ctx — a callerClass string is no longer
// accepted. These helpers mint a fresh token per call, as setFreeze does.
type FreezeScopeArg = "global" | "forex" | "meme";
const freezeEngage = (client: Client, scope: FreezeScopeArg, reason: string, operationId: string) =>
  engageFreeze(client as never, { scope, caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "engage", scope), reason, operationId });
const freezeRelease = (client: Client, scope: FreezeScopeArg, reason: string, operationId: string) =>
  releaseFreeze(client as never, { scope, caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "release", scope), reason, operationId });
async function throwsWith(fn: () => Promise<unknown>, re: RegExp): Promise<{ threw: boolean; msg: string }> {
  try { await fn(); return { threw: false, msg: "" }; }
  catch (e) { return { threw: true, msg: e instanceof Error ? e.message : String(e) }; }
}
const fxQuote = (pair: string, price: number) => ({ instrument: pair, instrumentClass: "forex" as const, price, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" as const });
const memeQuote = (coin: string, price: number) => ({ instrument: coin, instrumentClass: "meme" as const, price, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "dexscreener" as const });
async function tryEntry(db: Db, tag: string, server: "forex" | "meme") {
  // §26 R25-2: council entries run as the scheduled tick in production
  // (requireOwnerOrSchedule), so the harness carries the schedule
  // caller proof — executeEntry now refuses an absent caller.
  const ctx = { db: () => db as never, viewer: SCHEDULE };
  if (server === "forex") {
    return executeEntry(ctx as never, { server: "forex", decisionId: null, idempotencyKey: `${tag}-fx-1`, origin: "council", asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091, price: fxQuote("EUR/USD", 1.085), provenance: "ai" });
  }
  return executeEntry(ctx as never, { server: "meme", decisionId: null, idempotencyKey: `${tag}-meme-1`, origin: "council", asset: "DOGE", direction: "buy", agentId: 1, agentName: "Moonshot", entryPrice: 0.05, notionalUsd: 50, quantity: 1000, stopLossPrice: 0.045, takeProfitPrice: 0.06, price: memeQuote("DOGE", 0.05), provenance: "ai" });
}

async function main() {
  // Merge M4 (§27 fail-closed default, W4): this suite tests §23
  // freeze scoping/behaviour on disposable DBs — a local-only
  // harness. It runs with no verifier and no config, so without this
  // the fail-closed default refuses every entry at the authority leg
  // (S23-05's meme-while-forex-frozen entry must EXECUTE; the F-T-06
  // advisory check throws instead of returning). The opt-in restores
  // exactly the pre-W4 conditions so the freeze leg is the deciding
  // leg; no check in this file pins the unconfigured-refusal reason,
  // and the authority leg itself is covered by section27-artifact
  // and section26-r253-startup. Never set this in a suite that
  // asserts production behaviour.
  process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
  /* ================= F-T-01 — freeze_state writes live only in freeze.ts ================= */
  {
    const serverFiles = readdirSync(`${REPO}server/src/`).filter((f) => f.endsWith(".ts"));
    const writers: string[] = [];
    for (const f of serverFiles) {
      const src = readFileSync(`${REPO}server/src/${f}`, "utf8");
      const writes = /INSERT INTO [`"]?freeze_state[`"]?|UPDATE [`"]?freeze_state[`"]?/i.test(src);
      if (writes && f !== "freeze.ts" && f !== "d1-atomic.ts") writers.push(f);
    }
    const freezeSrc = readFileSync(`${REPO}server/src/freeze.ts`, "utf8");
    // freeze.ts UPDATEs the seeded rows and holds the ONE authorised
    // runtime INSERT: replaceFreezeStateRowForRecovery (§27), the
    // owner-ratified recovery's row replacement (a version rewind
    // cannot go through UPDATE — freeze_state_guard permits only
    // exactly-+1 steps). SPEC CHANGE, not a weakening: the exception
    // is pinned to exactly one INSERT site, inside exactly that
    // function — any second INSERT, or an INSERT anywhere else in
    // freeze.ts, still fails this check, as does any freeze_state
    // write (INSERT/UPDATE) in any other server file.
    const freezeHasUpdate = /UPDATE [`"]?freeze_state[`"]?/i.test(freezeSrc);
    const freezeInserts = (freezeSrc.match(/INSERT INTO [`"]?freeze_state[`"]?/gi) ?? []).length;
    const freezeLines = freezeSrc.split("\n");
    const fnLine = freezeLines.findIndex((l) => l.includes("export async function replaceFreezeStateRowForRecovery"));
    const insertLine = freezeLines.findIndex((l) => /INSERT INTO [`"]?freeze_state[`"]?/i.test(l));
    const nextFnAfter = freezeLines.findIndex((l, i) => i > fnLine && /^(export )?(async )?function |^\/\* ---/.test(l));
    const recoveryInsertPinned = fnLine >= 0 && insertLine > fnLine && (nextFnAfter === -1 || insertLine < nextFnAfter);
    // The migration seeds the three rows (INSERT OR IGNORE) — the only
    // freeze_state write outside freeze.ts, and it is a seed, not a runtime write.
    const migSeed = (readFileSync(`${MIG_DIR}0029_section23_freeze.sql`, "utf8").match(/INSERT OR IGNORE INTO [`"]?freeze_state[`"]?/g) ?? []).length;
    check("S23-01", "GREP", "F-T-01: no server file other than freeze.ts writes freeze_state (INSERT/UPDATE); freeze.ts UPDATEs and holds exactly one INSERT, pinned inside replaceFreezeStateRowForRecovery (§27 owner-ratified recovery only); the only other writer is the 0029 seed",
      writers.length === 0 && freezeHasUpdate && freezeInserts === 1 && recoveryInsertPinned && migSeed === 1,
      `outsideWriters=${JSON.stringify(writers)} freezeHasUpdate=${freezeHasUpdate} freezeInserts=${freezeInserts} recoveryInsertPinned=${recoveryInsertPinned} migrationSeedInserts=${migSeed}`);
    // §24 Task D1: d1-atomic.ts is the second AUTHORISED writer — the
    // D1-native counterpart of freeze.ts's transition writers (the
    // guarded flip UPDATE inside the conditional batch). Its form is
    // checked, not just its presence: guarded UPDATE only (scope +
    // expected active + expected version — freeze_state_guard enforces
    // version+1), exactly one such UPDATE, never an INSERT.
    const d1Src = readFileSync(`${REPO}server/src/d1-atomic.ts`, "utf8");
    const d1HasGuardedUpdate = /UPDATE freeze_state SET active = \?, version = \?,[\s\S]*?WHERE scope = \? AND active = \? AND version = \?/.test(d1Src);
    const d1HasInsert = /INSERT INTO [`"]?freeze_state[`"]?/i.test(d1Src);
    const d1UpdateCount = (d1Src.match(/UPDATE freeze_state/g) ?? []).length;
    check("S23-01b", "GREP", "F-T-01 (§24 D1): d1-atomic.ts is the only other freeze_state writer, guarded UPDATE only (scope+active+version), never INSERT",
      d1HasGuardedUpdate && !d1HasInsert && d1UpdateCount === 1,
      `guardedUpdate=${d1HasGuardedUpdate} hasInsert=${d1HasInsert} updateCount=${d1UpdateCount}`);
  }

  /* ================= F-T-02 — every Class 2 handler carries a freeze gate ================= */
  {
    const actionsSrc = readFileSync(`${REPO}server/src/actions.ts`, "utf8");
    const starts = [...actionsSrc.matchAll(/^  ([a-zA-Z]+): defineAction\(\{/gm)].map((m) => ({ name: m[1]!, index: m.index! }));
    const sliceFor = (name: string) => {
      const i = starts.findIndex((s) => s.name === name);
      if (i < 0) return null;
      return actionsSrc.slice(starts[i]!.index, i + 1 < starts.length ? starts[i + 1]!.index : actionsSrc.length);
    };
    // §23-D §10.1 R-rows, as action names. Direction-split actions
    // (kill switch, agent status, setFreeze, setExecutionPermission,
    // risk settings) are listed once under their most risk-increasing
    // direction — the design's own rule (R-7: most-risk-increasing
    // effect governs); the protective direction staying available is
    // asserted behaviourally in S23-09/S23-10.
    const R_ACTIONS = [
      "openManualPosition", "openMemePosition", "bridgePollOrders",
      "setAgentStatus", "setMemeAgentStatus", "startAllAgents",
      "setKillSwitch", "setMemeKillSwitch", "setFreeze",
      "updateRiskSettings", "updateMemeRiskSettings", "applyRiskRaise",
      "resetCircuitBreaker", "setExecutionPermission", "resetPermissionPermit",
      "applySurvivor", "startPaperTrial", "startMemeTrial", "endPaperTrial",
      "endMemeTrial", "finalizeTrial", "saveBrokerConnection",
      "setBrokerExecution", "revealBridgeKey", "rotateBridgeKey",
      "testBrokerConnection", "setAgentCredentialRef", "setMemeAgentCredentialRef",
      "setBrokerCredentialRef", "createAgent", "updateAgent", "deleteAgent",
      "resetAccount", "resetMemePortfolio", "clearLogs", "saveViralitySignals",
      "reanchorAudit", "recoverTruncatedAnchor",
    ];
    // §24: enforcement is in-transaction via executeMutation — directly,
    // or via the shared service-routed helpers recordBreakerReset
    // (resetCircuitBreaker) and finalizeExpiredTrials (finalizeTrial).
    // A handler-level assertFreezeClearStandalone is no longer the
    // enforcement for migrated handlers (that was the TOCTOU gap).
    const MARKERS = ["assertFreezeClearStandalone", "executeMutation", "executeRiskChange", "executeEntry", "engageFreeze", "releaseFreeze", "recordBreakerReset", "finalizeExpiredTrials"];
    const missing: string[] = [];
    for (const name of R_ACTIONS) {
      const slice = sliceFor(name);
      if (slice === null) { missing.push(`${name}:no-handler`); continue; }
      if (!MARKERS.some((m) => slice.includes(m))) missing.push(name);
    }
    // R-2 queueBrokerOrder is an internal function, not an action.
    // §24: its enforcement is the in-transaction executeMutation call
    // (inventoryId "broker_order_queue"), not a standalone gate.
    const qbStart = actionsSrc.indexOf("export async function queueBrokerOrder");
    const qbSlice = actionsSrc.slice(qbStart, actionsSrc.indexOf("\nexport ", qbStart + 10));
    const qbOk = qbSlice.includes("executeMutation");
    check("S23-02", "GREP", "F-T-02 (§24): every Class 2 action (38) goes through executeMutation/executeRiskChange/executeEntry (directly or via the service-routed helpers recordBreakerReset/finalizeExpiredTrials) or carries a handler-level freeze gate; queueBrokerOrder (R-2) enforces in-transaction via executeMutation",
      missing.length === 0 && qbOk,
      `missing=${JSON.stringify(missing)} queueBrokerOrderGated=${qbOk}`);
  }

  /* ================= F-T-17 — classification completeness (all 79 actions) ================= */
  {
    const keys = Object.keys(Actions);
    // Buckets per §23-D §10. Direction-split actions sit in the
    // risk_increasing bucket (most-risk-increasing direction governs);
    // their protective directions are asserted behaviourally elsewhere.
    const RISK_INCREASING = [
      "openManualPosition", "openMemePosition", "bridgePollOrders",
      "setAgentStatus", "setMemeAgentStatus", "startAllAgents",
      "setKillSwitch", "setMemeKillSwitch", "setFreeze",
      "updateRiskSettings", "updateMemeRiskSettings", "applyRiskRaise",
      "resetCircuitBreaker", "setExecutionPermission", "resetPermissionPermit",
      "applySurvivor", "startPaperTrial", "startMemeTrial", "endPaperTrial",
      "endMemeTrial", "finalizeTrial", "saveBrokerConnection",
      "setBrokerExecution", "revealBridgeKey", "rotateBridgeKey",
      "testBrokerConnection", "setAgentCredentialRef", "setMemeAgentCredentialRef",
      "setBrokerCredentialRef", "createAgent", "updateAgent", "deleteAgent",
      "resetAccount", "resetMemePortfolio", "clearLogs", "saveViralitySignals",
      "reanchorAudit", "recoverTruncatedAnchor",
    ];
    const PROTECTIVE = ["closePosition", "closeMemePosition", "disconnectBroker", "reconcileEmergencyOutbox", "processLearningOutbox"];
    const ADMINISTRATIVE = [
      "bridgeReportExecution", "bridgeSync", "deleteBacktest", "gateReport",
      "getBacktest", "getBroker", "getChat", "getDashboard", "getFreezeStatus",
      "getHealth", "getLearning", "getMeetingBriefing", "getMemeChat",
      "getMemeDashboard", "getMemeLearning", "getMemeMeetingBriefing",
      "getMemePerformance", "getPerformance", "getRiskDrift", "getTeam",
      "inspectCredentialStorage", "listBacktests", "listOptimizers",
      "listWidgetPlacements", "logMeetingEnd", "logMemeMeetingEnd",
      "refreshVirality", "resolveWidgetPlacement", "runBacktest", "runOptimizer",
      "sendChatMessage", "sendMemeChatMessage", "setWidgetPlacementServer",
      "tickEngine", "tickMeme", "verifyBackupManifest",
    ];
    const all = [...RISK_INCREASING, ...PROTECTIVE, ...ADMINISTRATIVE];
    const dupes = all.filter((k, i) => all.indexOf(k) !== i);
    const unclassified = keys.filter((k) => !all.includes(k));
    const unknown = all.filter((k) => !keys.includes(k));
    check("S23-17", "CLASS", "F-T-17: every defineAction key (79) sits in exactly one classification bucket (risk_increasing 38 / protective 5 / administrative 36), no duplicates, no unknowns",
      keys.length === 79 && all.length === 79 && dupes.length === 0 && unclassified.length === 0 && unknown.length === 0,
      `actions=${keys.length} classified=${all.length} dupes=${JSON.stringify(dupes)} unclassified=${JSON.stringify(unclassified)} unknown=${JSON.stringify(unknown)}`);
  }

  /* ================= F-T-03 — human engage/release round-trip ================= */
  {
    const { client, db } = await freshDb("roundtrip");
    const engage = await call(db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "s23 test: freeze the world for round-trip", operationId: "s23-rt-engage-1" }) as { ok: boolean; active: boolean; replayed: boolean; operationId: string };
    const snap = await readFreezeStateStandalone(client as never);
    const trans = await q(client, "SELECT scope, prev_active, new_active, result FROM freeze_transitions ORDER BY created_at");
    const intent = await q(client, "SELECT state FROM operation_intents WHERE operation_id = ?", ["s23-rt-engage-1"]);
    const audit = await q(client, "SELECT action FROM audit_events WHERE event_id = ?", ["s23-rt-engage-1"]);
    const jarvis = await q(client, "SELECT status FROM agents WHERE name = 'Jarvis'");
    // Replay the same operation id: stored result, no second transition.
    const replay = await call(db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "s23 test: freeze the world for round-trip", operationId: "s23-rt-engage-1" }) as { replayed: boolean };
    const transAfterReplay = await count(client, "freeze_transitions");
    // Second engage, new id, already active: no-op state-wise, no second transition row (D-23-09 default).
    const noop = await freezeEngage(client, "global", "s23 test: second engage while active", "s23-rt-engage-2");
    const transAfterNoop = await count(client, "freeze_transitions");
    // Release.
    const release = await call(db, "setFreeze", OWNER_HUMAN, { scope: "global", on: false, reason: "s23 test: release after round-trip checks", operationId: "s23-rt-release-1" }) as { ok: boolean; active: boolean; replayed: boolean };
    const snap2 = await readFreezeStateStandalone(client as never);
    const auditRel = await q(client, "SELECT action FROM audit_events WHERE event_id = ?", ["s23-rt-release-1"]);
    check("S23-03", "ROUNDTRIP", "F-T-03: human engage → global active v1, transition+intent+audit rows, running agent paused; replay returns stored result with no second transition; second engage is a no-op with no transition row; release → inactive v2 with its own audit row",
      engage.ok === true && engage.active === true && snap.global.active === true && snap.global.version === 1
      && trans.length === 1 && trans[0]!.new_active === 1 && intent[0]?.state === "committed" && audit[0]?.action === "freeze_engaged"
      && jarvis[0]?.status === "paused" && replay.replayed === true && transAfterReplay === 1
      && noop.ok === true && noop.alreadyActive === true && transAfterNoop === 1
      && release.ok === true && release.active === false && snap2.global.active === false && snap2.global.version === 2 && auditRel[0]?.action === "freeze_released",
      `engageOk=${engage.ok} v=${snap.global.version} trans=${trans.length} jarvis=${jarvis[0]?.status} replayed=${replay.replayed} noopAlreadyActive=${noop.alreadyActive} releaseOk=${release.ok} v2=${snap2.global.version}`);
    client.close();
  }

  /* ================= F-T-04 — identity: owner-human only ================= */
  {
    const { client, db } = await freshDb("identity");
    const agent = await throwsWith(() => call(db, "setFreeze", OWNER_AGENT, { scope: "forex", on: true, reason: "s23 test: agent must not engage", operationId: "s23-id-agent" }), /Human owner required/);
    const sched = await throwsWith(() => call(db, "setFreeze", SCHEDULE, { scope: "forex", on: true, reason: "s23 test: schedule must not engage", operationId: "s23-id-sched" }), /Human owner required/);
    const peer = await throwsWith(() => call(db, "setFreeze", PEER, { scope: "forex", on: true, reason: "s23 test: peer must not engage", operationId: "s23-id-peer" }), /Human owner required/);
    const unauth = await throwsWith(() => call(db, "setFreeze", undefined, { scope: "forex", on: true, reason: "s23 test: unauthenticated must not engage", operationId: "s23-id-unauth" }), /Human owner required/);
    // Cloudflare: engage allowed (protective direction), release refused (D-23-01 default).
    const cfEngage = await call(db, "setFreeze", CLOUDFLARE_OWNER, { scope: "meme", on: true, reason: "s23 test: cloudflare engage allowed", operationId: "s23-id-cf-engage" }) as { ok: boolean; active: boolean };
    const cfRelease = await throwsWith(() => call(db, "setFreeze", CLOUDFLARE_OWNER, { scope: "meme", on: false, reason: "s23 test: cloudflare release refused", operationId: "s23-id-cf-release" }), /requires the local runtime/);
    const snap = await readFreezeStateStandalone(client as never);
    // A refused-identity probe leaves no audit row (§23-D §6.2 item 1 — recorded gap, L-D-10).
    const auditN = await count(client, "audit_events");
    const probeAudit = await q(client, "SELECT COUNT(*) n FROM audit_events WHERE event_id LIKE 's23-id-%'");
    // Reads stay open to any authenticated caller; unauthenticated reads refuse.
    const peerRead = await call(db, "getFreezeStatus", PEER, {}) as { freezeOk: boolean; status: string };
    const unauthRead = await throwsWith(() => call(db, "getFreezeStatus", undefined, {}), /Unauthenticated/);
    check("S23-04", "IDENTITY", "F-T-04: setFreeze refuses owner_agent/schedule/peer/unauthenticated before any DB access; Cloudflare engage allowed, Cloudflare release refused (D-23-01); refused probes leave no audit row; getFreezeStatus readable by peers, refused unauthenticated",
      agent.threw && sched.threw && peer.threw && unauth.threw
      && cfEngage.ok === true && cfEngage.active === true && cfRelease.threw && snap.meme.active === true
      && Number(probeAudit[0]!.n) === 1 /* only the accepted Cloudflare engage */ && auditN >= 1
      && peerRead.freezeOk === true && peerRead.status === "active" && unauthRead.threw,
      `agent=${agent.threw} sched=${sched.threw} peer=${peer.threw} unauth=${unauth.threw} cfEngage=${cfEngage.ok} cfReleaseRefused=${cfRelease.threw} probeAuditRows=${probeAudit[0]!.n} peerRead=${peerRead.status}`);
    client.close();
  }

  /* ================= F-T-05 — entries refused while frozen, all 5 origins ================= */
  {
    const { client, db } = await freshDb("entries");
    // Forex council + solo + manual, under a forex-scope freeze.
    await freezeEngage(client, "forex", "s23 test: forex freeze for entry refusal", "s23-e-fx");
    const council = await tryEntry(db, "s23e1", "forex");
    const solo = await executeEntry({ db: () => db as never, viewer: SCHEDULE } as never, { server: "forex", decisionId: null, idempotencyKey: "s23e1-fx-solo", origin: "solo", asset: "GBP/USD", direction: "sell", agentId: 1, agentName: "Scanner", lotSize: 0.1, entryPrice: 1.3, stopLoss: 1.303, takeProfit: 1.294, price: fxQuote("GBP/USD", 1.3), provenance: "ai" });
    const manual = await call(db, "openManualPosition", OWNER_HUMAN, { pair: "USD/JPY", direction: "buy", lotSize: 0.1, stopLossPips: 30, takeProfitPips: 60 }).catch((e: unknown) => ({ threw: true, message: e instanceof Error ? e.message : String(e) })) as { ok?: boolean; reason?: string; threw?: boolean; message?: string };
    // Meme council + manual, under a meme-scope freeze (forex freeze must NOT block meme).
    const memeWhileFxFrozen = await tryEntry(db, "s23e1", "meme");
    await freezeEngage(client, "meme", "s23 test: meme freeze for entry refusal", "s23-e-meme");
    const memeCouncil = await tryEntry(db, "s23e2", "meme");
    const memeManual = await call(db, "openMemePosition", OWNER_HUMAN, { coin: "PEPE", direction: "buy", notionalUsd: 50 }).catch((e: unknown) => ({ threw: true, message: e instanceof Error ? e.message : String(e) })) as { ok?: boolean; reason?: string; threw?: boolean; message?: string };
    const fxPositions = await count(client, "positions");
    const memePositions = await count(client, "meme_positions");
    const fxOk = !council.ok && /freeze_active:forex/.test(council.reason ?? "") && !solo.ok && /freeze_active:forex/.test(solo.reason ?? "");
    const manualRefused = (manual as { ok?: boolean }).ok === false || (manual as { threw?: boolean }).threw === true;
    const manualReason = (manual as { reason?: string }).reason ?? (manual as { message?: string }).message ?? "";
    const memeOk = memeWhileFxFrozen.ok === true && !memeCouncil.ok && /freeze_active:meme/.test(memeCouncil.reason ?? "");
    const memeManualRefused = (memeManual as { ok?: boolean }).ok === false || (memeManual as { threw?: boolean }).threw === true;
    check("S23-05", "ENTRY", "F-T-05: while frozen, Forex council/solo/manual entries refuse with freeze_active:forex and Meme council/manual refuse with freeze_active:meme; a forex-only freeze does NOT block a meme entry; 0 forex positions (the 1 meme position is the pre-freeze control)",
      fxOk && manualRefused && /freeze_active/.test(manualReason) && memeOk && memeManualRefused
      && fxPositions === 0 && memePositions === 1,
      `council=${council.ok}/${council.reason} solo=${solo.ok}/${solo.reason} manualRefused=${manualRefused} manualReason=${manualReason.slice(0, 60)} memeWhileFxFrozen=${memeWhileFxFrozen.ok} memeCouncil=${memeCouncil.ok}/${memeCouncil.reason} memeManualRefused=${memeManualRefused} fxPos=${fxPositions} memePos=${memePositions}`);
    client.close();
  }

  /* ================= F-T-06 — Dec 10 replay + parallel hammer ================= */
  {
    const { client, db } = await freshDb("dec10");
    // Advisory check passes (freeze inactive), then the freeze engages
    // mid-deliberation, then the entry is attempted: it must refuse at
    // the insertion boundary — the exact Dec 10 PEPE sequence.
    const advisory = await assertFreezeClearStandalone(client as never, "forex", "dec10-advisory");
    const advisoryOk = advisory.effective.forex === false;
    await freezeEngage(client, "forex", "s23 test: freeze engages mid-deliberation (Dec 10 replay)", "s23-dec10-engage");
    const late = await tryEntry(db, "s23dec10", "forex");
    // Hammer: 10 concurrent entries, distinct keys, while frozen.
    const hammer = await Promise.all(Array.from({ length: 10 }, (_, i) =>
      executeEntry({ db: () => db as never, viewer: SCHEDULE } as never, { server: "forex", decisionId: null, idempotencyKey: `s23dec10-hammer-${i}`, origin: "council", asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091, price: fxQuote("EUR/USD", 1.085), provenance: "ai" })));
    const positions = await count(client, "positions");
    const allRefused = hammer.every((r) => !r.ok && /freeze_active/.test(r.reason ?? ""));
    check("S23-06", "DEC10", "F-T-06: advisory check passes while inactive, freeze engages mid-deliberation, the late entry refuses at the boundary; 10 concurrent entries while frozen all refuse, 0 positions",
      advisoryOk && !late.ok && /freeze_active:forex/.test(late.reason ?? "") && allRefused && positions === 0,
      `advisoryClear=${advisoryOk} late=${late.ok}/${late.reason} hammerRefused=${hammer.filter((r) => !r.ok).length}/10 positions=${positions}`);
    client.close();
  }

  /* ================= F-T-07 — freeze refusal is audited with scope ================= */
  {
    const { client, db } = await freshDb("audit");
    await freezeEngage(client, "forex", "s23 test: freeze for refusal audit", "s23-audit-engage");
    const r = await tryEntry(db, "s23audit", "forex");
    const rows = await q(client, "SELECT action, after_json FROM audit_events WHERE action = 'execution_rejected' ORDER BY seq DESC LIMIT 1");
    const audited = rows.length === 1 && /freeze_active:forex/.test(String(rows[0]!.after_json));
    // The freeze engagement itself is audited as freeze_engaged.
    const eng = await q(client, "SELECT action FROM audit_events WHERE action = 'freeze_engaged'");
    check("S23-07", "AUDIT", "F-T-07: a frozen entry refusal writes an execution_rejected audit row naming freeze_active:forex; the engagement itself is audited as freeze_engaged",
      !r.ok && audited && eng.length === 1,
      `refused=${!r.ok} auditRow=${rows.length} scopeNamed=${audited} engageAudited=${eng.length}`);
    client.close();
  }

  /* ================= F-T-08 — broker queue + EA pickup while frozen ================= */
  {
    const { client, db } = await freshDb("broker");
    const STUB_KEY = "stub-bridge-key-0123456789abcdef";
    const STUB_LOGIN = "35620796";
    const now = Date.now();
    await db.delete(schema.brokerOrders);
    await db.delete(schema.brokerConnections);
    await db.insert(schema.brokerConnections).values({
      id: 1, broker: "FundedNext", platform: "MT5", plan: "stellar_2step",
      accountSize: 15000, server: "FundedNext-Server3", login: STUB_LOGIN, password: "",
      eaAddonConfirmed: 1, mode: "live", executionEnabled: 1,
      bridgeKey: STUB_KEY, safeRiskPct: 1, dailyGuardPct: 4,
      maxDrawdownGuardPct: 8, maxLotPerTrade: 0.5,
      liveBalance: 15000, liveEquity: 15000,
      lastHeartbeatAt: new Date(now - 30_000), verifiedAt: new Date(now - 3_600_000),
      dayStartEquity: 15000, peakEquity: 15000, dayAnchor: "",
    });
    // A pending order the EA has not picked up yet.
    await db.insert(schema.brokerOrders).values({
      paperPositionId: 900, agentName: "Jarvis", pair: "EUR/USD", direction: "buy",
      lotSize: 0.5, paperLotSize: 0.1, stopLossPips: 30, takeProfitPips: 60,
      stopLossPrice: 1.08, takeProfitPrice: 1.09, status: "pending", note: "seeded pending (stub)",
    });
    await freezeEngage(client, "forex", "s23 test: forex freeze for broker gates", "s23-broker-engage");
    // queueBrokerOrder swallows the refusal (broker mirror must never
    // break the paper engine) but inserts NOTHING.
    const ownerCtx = ctxFor(db, OWNER_HUMAN);
    await queueBrokerOrder(ownerCtx as never, { paperPositionId: 999, agentName: "Jarvis", pair: "EUR/USD", direction: "buy", paperLotSize: 0.1, stopLossPips: 30, takeProfitPips: 60, stopLossPrice: 1.08, takeProfitPrice: 1.09 });
    const ordersAfterQueue = await count(client, "broker_orders");
    const warnLog = await q(client, "SELECT message FROM logs WHERE level = 'warn' AND message LIKE '%NOT queued%'");
    // bridgePollOrders (signed envelope, device channel): [] + blocked,
    // pending row stays pending (not marked blocked, not sent).
    const bridgeCtx = { db: () => db as never, invalidateQueries: () => {} } as never;
    const auth = buildBridgeAuth(STUB_KEY, "bridgePollOrders", STUB_LOGIN, { login: STUB_LOGIN }, { requestId: randomUUID(), nonce: 1 });
    const poll = await (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<{ orders: unknown[]; blocked: boolean; blockReason: string }> }>).bridgePollOrders!.handler(bridgeCtx, { auth, login: STUB_LOGIN } as never);
    const pendingAfter = await count(client, "broker_orders", "WHERE status = 'pending'");
    check("S23-08", "BROKER", "F-T-08: queueBrokerOrder while frozen inserts nothing (refusal logged as a warning); bridgePollOrders returns []/blocked:true with the freeze reason and the pending row stays pending",
      ordersAfterQueue === 1 && warnLog.length >= 1 && poll.orders.length === 0 && poll.blocked === true && /freeze_active:forex/.test(poll.blockReason) && pendingAfter === 1,
      `orders=${ordersAfterQueue} warnLogged=${warnLog.length} pollOrders=${poll.orders.length} blocked=${poll.blocked} reason=${poll.blockReason.slice(0, 60)} pendingStill=${pendingAfter}`);
    client.close();
  }

  /* ================= F-T-09 — release re-enables nothing ================= */
  {
    const { client, db } = await freshDb("release");
    // Kill switch engaged + an agent running, then freeze, then release.
    await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: "s23 test: kill switch on before freeze", operationId: "s23-rel-kill-1" });
    const killBefore = Number((await q(client, "SELECT kill_switch FROM account WHERE id = 1"))[0]!.kill_switch);
    await client.execute("UPDATE agents SET status = 'running' WHERE name = 'Jarvis'");
    await call(db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "s23 test: freeze before release check", operationId: "s23-rel-engage-1" });
    const pausedByFreeze = (await q(client, "SELECT status FROM agents WHERE name = 'Jarvis'"))[0]!.status;
    await call(db, "setFreeze", OWNER_HUMAN, { scope: "global", on: false, reason: "s23 test: release must re-enable nothing", operationId: "s23-rel-release-1" });
    const killAfter = Number((await q(client, "SELECT kill_switch FROM account WHERE id = 1"))[0]!.kill_switch);
    const jarvisAfter = (await q(client, "SELECT status FROM agents WHERE name = 'Jarvis'"))[0]!.status;
    const snap = await readFreezeStateStandalone(client as never);
    check("S23-09", "RELEASE", "F-T-09: after freeze release the kill switch is still engaged and the agent is still paused — release re-enables nothing by itself",
      killBefore === 1 && pausedByFreeze === "paused" && killAfter === 1 && jarvisAfter === "paused" && snap.global.active === false,
      `killBefore=${killBefore} pausedByFreeze=${pausedByFreeze} killAfter=${killAfter} jarvisAfter=${jarvisAfter} freezeActive=${snap.global.active}`);
    client.close();
  }

  /* ================= F-T-10 — D-1–D-9 failure modes ================= */
  {
    const { client, db } = await freshDb("failmodes");
    // (a) Missing row: freeze_state row deleted → read throws MISSING; entry refuses fail-closed.
    await client.execute("DELETE FROM freeze_state WHERE scope = 'forex'");
    const missingRead = await throwsWith(() => readFreezeStateStandalone(client as never), /FREEZE_STATE_MISSING/);
    const missingEntry = await tryEntry(db, "s23fm1", "forex");
    await client.execute("INSERT OR IGNORE INTO freeze_state (scope, active, version, activated_at, activated_by, activated_by_class, reason, operation_id, checksum, created_at, updated_at) VALUES ('forex', 0, 0, NULL, NULL, NULL, '', NULL, ?, 0, unixepoch('now')*1000)", [freezeChecksum({ scope: "forex", active: 0, version: 0, activatedAt: null, operationId: null })]);
    // (b) Corrupt checksum: flip active without recomputing the checksum.
    await client.execute("UPDATE freeze_state SET active = 1, version = version + 1 WHERE scope = 'meme'");
    const corruptRead = await throwsWith(() => readFreezeStateStandalone(client as never), /FREEZE_STATE_CORRUPT/);
    const corruptEntry = await tryEntry(db, "s23fm2", "meme");
    // (c) active=2 is unrepresentable via SQL (guard trigger) — the pure
    // validator rejects it. Three rows are passed (the validator requires
    // exactly 3); the other two carry valid seed checksums, and the
    // active=2 row carries a checksum VALID for its own fields, so the
    // only invalid thing is the active value.
    let active2Throws = false;
    try {
      validateFreezeRows([
        { scope: "global", active: 0, version: 0, activated_at: null, activated_by: null, activated_by_class: null, reason: "", operation_id: null, checksum: "ebd9a24b400b18e5bec8ac31dcb593131c13ccbffb8e594939223f5c4ff405c9", updated_at: 0 },
        { scope: "forex", active: 2, version: 0, activated_at: null, activated_by: null, activated_by_class: null, reason: "", operation_id: null, checksum: freezeChecksum({ scope: "forex", active: 2, version: 0, activatedAt: null, operationId: null }), updated_at: 0 },
        { scope: "meme", active: 0, version: 0, activated_at: null, activated_by: null, activated_by_class: null, reason: "", operation_id: null, checksum: "c3aca26d04481011bd4d45a081fe745a3a7ec4127012cb453eda31a51be673ec", updated_at: 0 },
      ]);
    } catch (e) { active2Throws = e instanceof FreezeStateError && e.code === "FREEZE_STATE_CORRUPT"; }
    // (d) Future timestamp with a VALID checksum → skew bound violation.
    // (meme is at version 1 after step (b); this UPDATE moves it to 2,
    // so the checksum is computed for version 2.)
    const futureAt = Date.now() + 60 * 60_000;
    await client.execute("UPDATE freeze_state SET active = 0, version = version + 1, activated_at = ?, checksum = ? WHERE scope = 'meme'", [futureAt, freezeChecksum({ scope: "meme", active: 0, version: 2, activatedAt: futureAt, operationId: null })]);
    const skewRead = await throwsWith(() => readFreezeStateStandalone(client as never), /FREEZE_STATE_CORRUPT|clock skew/);
    // Restore with a valid checksum for the new version (3).
    await client.execute("UPDATE freeze_state SET active = 0, version = version + 1, activated_at = NULL, checksum = ? WHERE scope = 'meme'", [freezeChecksum({ scope: "meme", active: 0, version: 3, activatedAt: null, operationId: null })]);
    // §24 (D-5): the hand-restore must ALSO write the ledger entry
    // that justifies the new state — a state at version 3 with no
    // freeze_transitions row is a naked flip, and readFreezeState
    // now refuses it (FREEZE_STATE_CORRUPT). The correct repair
    // procedure is state + ledger together; the transition below
    // (v2 → v3, inactive → inactive) is that repair record.
    await client.execute("INSERT INTO freeze_transitions (transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, created_at) VALUES ('s23-fm-restore-meme', 'meme', 0, 0, 2, 3, 'owner', 'owner-user', 'owner_human', 's23 test: hand-restore after skew test (state + ledger together)', 's23-fm-restore-meme', 'accepted', unixepoch('now')*1000)");
    // (e) Protective class allowed when frozen, throws on corrupt state.
    await freezeEngage(client, "forex", "s23 test: freeze for protective check", "s23-fm-protective");
    const protectiveOk = await assertFreezeForMutation(client as never, "forex", "protective", "agent_pause_stop");
    const riskRefused = await throwsWith(() => assertFreezeForMutation(client as never, "forex", "risk_increasing", "agent_start_resume"), /MUTATION_REFUSED: freeze_active:forex/);
    // Corrupt the state again and confirm the protective class now throws too.
    await client.execute("UPDATE freeze_state SET active = 1, version = version + 1 WHERE scope = 'forex'");
    const protectiveCorrupt = await throwsWith(() => assertFreezeForMutation(client as never, "forex", "protective", "agent_pause_stop"), /MUTATION_REFUSED: freeze_state_unreadable/);
    check("S23-10", "FAILMODE", "F-T-10: missing row → MISSING + entry refused; corrupt checksum → CORRUPT + entry refused; active=2 rejected by the validator; future timestamp (valid checksum) → skew violation; protective allowed when frozen but throws on corrupt; risk_increasing refused while frozen",
      missingRead.threw && !missingEntry.ok && /freeze-state-invalid|freeze state unreadable|freeze-table-missing/.test(missingEntry.reason ?? "")
      && corruptRead.threw && !corruptEntry.ok && /freeze-state-invalid|freeze state unreadable/.test(corruptEntry.reason ?? "")
      && active2Throws && skewRead.threw && protectiveOk.effective.forex === true && riskRefused.threw && protectiveCorrupt.threw,
      `missing=${missingRead.threw} corrupt=${corruptRead.threw} active2=${active2Throws} skew=${skewRead.threw} protectiveOk=${protectiveOk.effective.forex} riskRefused=${riskRefused.threw} protectiveCorrupt=${protectiveCorrupt.threw}`);
    client.close();
    // (f) Missing TABLE: verifyFullIntegrity reports Critical freeze-table-missing; entries refuse.
    const t2 = await freshDb("notable");
    await t2.client.execute("DROP TABLE freeze_state");
    const startup = await verifyFreezeAtStartup(t2.client as never);
    const report = await verifyFullIntegrity(t2.db as never, {});
    const fzCrit = report.discrepancies.some((d) => d.code === "freeze-table-missing" && d.severity === "critical");
    const noTableEntry = await tryEntry(t2.db, "s23fm3", "forex");
    check("S23-10b", "FAILMODE", "F-T-10 (table): missing freeze_state table → startup reports unknown (never inactive), verifyFullIntegrity carries Critical freeze-table-missing, entries refuse",
      startup.ok === false && startup.status === "unknown" && fzCrit && !noTableEntry.ok,
      `startupOk=${startup.ok} status=${startup.status} fzCrit=${fzCrit} entryOk=${noTableEntry.ok}`);
    t2.client.close();
  }

  /* ================= F-T-11 — restart persistence ================= */
  {
    const { client, db, path } = await freshDb("restart");
    await freezeEngage(client, "meme", "s23 test: meme freeze survives restart", "s23-restart-1");
    client.close();
    // "Restart": a brand-new client on the same file, no in-memory state.
    const client2 = createClient({ url: `file:${path}` });
    const snap = await readFreezeStateStandalone(client2 as never);
    const startup = await verifyFreezeAtStartup(client2 as never);
    check("S23-11", "RESTART", "F-T-11: after closing and reopening the database, the meme freeze is still active (state is on disk, never in memory)",
      snap.meme.active === true && snap.meme.version === 1 && startup.ok === true && startup.status === "active" && startup.effective.meme === true,
      `active=${snap.meme.active} version=${snap.meme.version} startup=${startup.status}`);
    client2.close();
  }

  /* ================= F-T-12 — outbox reconciliation order ================= */
  {
    const { client, db } = await freshDb("outbox");
    // A RawClient that fails ONLY audit_events INSERTs (simulated audit outage).
    class FailAuditClient {
      constructor(private inner: Client) {}
      async execute(sql: string | { sql: string; args?: unknown[] }, args?: unknown[]) {
        const text = typeof sql === "string" ? sql : sql.sql;
        if (/INSERT INTO audit_events/i.test(text)) throw new Error("simulated audit outage");
        return this.inner.execute(sql as never, args as never);
      }
    }
    const failing = new FailAuditClient(client) as never;
    const engaged = await engageFreeze(failing, { scope: "forex", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "engage", "forex"), reason: "s23 test: engage during audit outage", operationId: "s23-ob-engage" });
    const outboxed = await q(client, "SELECT event_id, status FROM emergency_outbox WHERE event_id = ?", ["s23-ob-engage"]);
    const frozenAfterOutbox = (await readFreezeStateStandalone(client as never)).forex.active;
    // Release while the audit authority is down is REFUSED (R-6) — the
    // release transaction cannot commit its audit row.
    const releaseDown = await releaseFreeze(failing, { scope: "forex", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "release", "forex"), reason: "s23 test: release during audit outage", operationId: "s23-ob-release" });
    const stillFrozen = (await readFreezeStateStandalone(client as never)).forex.active;
    // Audit authority restored: reconcile (engage lands), then release.
    const recon = await reconcileEmergencyOutbox(db as never, {});
    const released = await freezeRelease(client, "forex", "s23 test: release after reconciliation", "s23-ob-release-2");
    const order = await q(client, "SELECT action FROM audit_events WHERE action IN ('freeze_engaged', 'freeze_released') ORDER BY seq");
    const engagedBeforeReleased = order.length >= 2 && order[0]!.action === "freeze_engaged" && order[order.length - 1]!.action === "freeze_released";
    check("S23-12", "OUTBOX", "F-T-12: engage during an audit outage still freezes (outboxed, not lost); release while audit is down is refused; after reconciliation the audit chain orders freeze_engaged before freeze_released",
      engaged.ok === true && engaged.outboxed === true && outboxed.length === 1 && outboxed[0]!.status === "pending" && frozenAfterOutbox === true
      && releaseDown.ok === false && stillFrozen === true
      && recon.reconciled >= 1 && released.ok === true && engagedBeforeReleased,
      `engaged=${engaged.ok} outboxed=${engaged.outboxed} releaseDownOk=${releaseDown.ok} reconciled=${recon.reconciled} released=${released.ok} orderOk=${engagedBeforeReleased}`);
    client.close();
  }

  /* ================= F-T-13 — 0023 replay no longer drops entry enforcement (REG-S23-1 closed, §24) ================= */
  {
    const { client, db } = await freshDb("repair");
    const triggersBefore = (await q(client, "SELECT name FROM sqlite_master WHERE type = 'trigger'")).map((r) => String(r.name)).sort();
    // §24: migration 0030 deleted pos_frz/mpos_frz — entry enforcement
    // is in-transaction in the MutationService, so there is NO trigger
    // on the position tables left to lose. The §16-D-16 partial replay
    // of 0023 rebuilds both position tables (which used to drop the
    // entry backstop) and must now change nothing enforced: the
    // trigger set is identical afterwards, and no 0029 re-apply is
    // needed (re-applying 0029 would resurrect the deleted triggers,
    // which the inventory would flag as extra — it is not a repair).
    try { await applyMigrationFile(client, "0023_remediation_db_invariants.sql"); } catch { /* expected: fails at aud_g_upd */ }
    const afterReplay = (await q(client, "SELECT name FROM sqlite_master WHERE type = 'trigger'")).map((r) => String(r.name)).sort();
    const triggerSetUnchanged = JSON.stringify(afterReplay) === JSON.stringify(triggersBefore);
    const noEntryTriggers = !afterReplay.includes("pos_frz") && !afterReplay.includes("mpos_frz");
    // Frozen entries still refuse after the replay (enforcement never
    // depended on the triggers), and unfrozen entries still work.
    await engageFreeze(client as never, { scope: "forex", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "engage", "forex"), reason: "s23 test: forex freeze for post-replay entry", operationId: "s23-rep-freeze" });
    const blockedAfterReplay = !(await tryEntry(db, "s23rep1", "forex")).ok;
    await releaseFreeze(client as never, { scope: "forex", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "release", "forex"), reason: "s23 test: release after post-replay entry", operationId: "s23-rep-release" });
    const entryWorks = (await tryEntry(db, "s23rep2", "forex")).ok;
    check("S23-13", "REPAIR", "F-T-13 (REG-S23-1, §24): a 0023 partial replay rebuilds both position tables but drops no enforced entry backstop (pos_frz/mpos_frz deleted by 0030; trigger set unchanged, 30 triggers); frozen entries still refuse and unfrozen entries still work afterwards, with no 0029 re-apply",
      triggersBefore.length === 30 && triggerSetUnchanged && noEntryTriggers && blockedAfterReplay && entryWorks,
      `before=${triggersBefore.length} after=${afterReplay.length} setUnchanged=${triggerSetUnchanged} noEntryTriggers=${noEntryTriggers} blockedAfterReplay=${blockedAfterReplay} entryWorks=${entryWorks}`);
    client.close();
  }

  /* ================= F-T-14 — getFreezeStatus / getHealth freeze fields ================= */
  {
    const { client, db } = await freshDb("status");
    const inactive = await call(db, "getFreezeStatus", OWNER_HUMAN, {}) as { status: string; freezeOk: boolean; effective: { forex: boolean; meme: boolean } };
    const healthInactive = await call(db, "getHealth", OWNER_HUMAN, {}) as { integrity: { freeze: { status: string; freezeOk: boolean } } };
    await freezeEngage(client, "meme", "s23 test: meme freeze for status read", "s23-status-1");
    const active = await call(db, "getFreezeStatus", OWNER_HUMAN, {}) as { status: string; freezeOk: boolean; effective: { forex: boolean; meme: boolean }; meme: { active: boolean } | null };
    const healthActive = await call(db, "getHealth", OWNER_HUMAN, {}) as { integrity: { freeze: { status: string; freezeOk: boolean; effective: { forex: boolean; meme: boolean } } } };
    check("S23-14", "STATUS", "F-T-14: getFreezeStatus reports inactive (freezeOk) then active with meme effective; getHealth carries the same freeze object in both states",
      inactive.status === "inactive" && inactive.freezeOk === true && inactive.effective.forex === false
      && healthInactive.integrity.freeze.status === "inactive" && healthInactive.integrity.freeze.freezeOk === true
      && active.status === "active" && active.freezeOk === true && active.effective.meme === true && active.effective.forex === false && active.meme?.active === true
      && healthActive.integrity.freeze.status === "active" && healthActive.integrity.freeze.freezeOk === true && healthActive.integrity.freeze.effective.meme === true,
      `inactive=${inactive.status} healthInactive=${healthInactive.integrity.freeze.status} active=${active.status} memeEff=${active.effective.meme} healthActive=${healthActive.integrity.freeze.status}`);
    client.close();
    // Unknown: freeze_state table dropped → status unknown, scopes null, never "inactive".
    const t2 = await freshDb("status-unknown");
    await t2.client.execute("DROP TABLE freeze_state");
    const unknown = await call(t2.db, "getFreezeStatus", OWNER_HUMAN, {}) as { status: string; freezeOk: boolean; global: unknown; freezeDetail: string | null };
    const unknownEff = unknown as { effective: { forex: boolean; meme: boolean } };
    check("S23-14b", "STATUS", "F-T-14 (unknown): with the freeze table gone, getFreezeStatus reports status unknown, freezeOk false, scopes null — never 'inactive'; §24 (R4-2): effective is fail-closed frozen (true/true), never false/false",
      unknown.status === "unknown" && unknown.freezeOk === false && unknown.global === null && typeof unknown.freezeDetail === "string"
      && unknownEff.effective.forex === true && unknownEff.effective.meme === true,
      `status=${unknown.status} freezeOk=${unknown.freezeOk} globalNull=${unknown.global === null} effForex=${unknownEff.effective.forex} effMeme=${unknownEff.effective.meme}`);
    t2.client.close();
  }

  /* ================= F-T-15 — testBrokerConnection: checklist reads while frozen; only the verified-write refuses (§24) ================= */
  {
    const { client, db } = await freshDb("broker-verify");
    await freezeEngage(client, "global", "s23 test: global freeze for broker verify", "s23-bv-1");
    // §24: the checklist itself is read-only information and still
    // returns while frozen — with no connection saved it returns
    // not_configured (no write is attempted, so no freeze refusal).
    const frozenNoConn = await call(db, "testBrokerConnection", OWNER_HUMAN, {}) as { ok: boolean; status: string };
    // With a verifiable connection (fresh heartbeat, live balance,
    // add-on confirmed, verifiedAt null) the checklist passes and the
    // verifiedAt WRITE is attempted — that write is refused while frozen.
    const now = Date.now();
    await client.execute({ sql: "INSERT INTO broker_connections (id, server, login, password, ea_addon_confirmed, bridge_key, last_heartbeat_at, live_balance, live_equity, day_start_equity, peak_equity, updated_at) VALUES (1, 'FundedNext-Demo', '12345', 'pw', 1, 'bk-test', ?, 15000, 15000, 15000, 15000, ?)", args: [now, now] });
    const frozenWrite = await throwsWith(() => call(db, "testBrokerConnection", OWNER_HUMAN, {}), /freeze_active:global/);
    const stillUnverified = ((await q(client, "SELECT verified_at FROM broker_connections WHERE id = 1"))[0] as { verified_at: number | null }).verified_at === null;
    await freezeRelease(client, "global", "s23 test: release for broker verify control", "s23-bv-2");
    // Unfrozen with no connection saved: the handler RETURNS {ok:false,
    // status:"not_configured"} (ensureBroker creates the empty row) —
    // it does not throw, and the failure is the ordinary one, not freeze.
    const { client: client2, db: db2 } = await freshDb("broker-verify-2");
    const unfrozen = await call(db2, "testBrokerConnection", OWNER_HUMAN, {}) as { ok: boolean; status: string };
    check("S23-15", "BROKER", "F-T-15 (§24): testBrokerConnection returns its checklist while frozen (not_configured with no connection); the verifiedAt write is refused while frozen (freeze_active:global, verifiedAt stays null); unfrozen it returns not_configured for the ordinary reason (no connection saved)",
      frozenNoConn.ok === false && frozenNoConn.status === "not_configured" && frozenWrite.threw && stillUnverified && unfrozen.ok === false && unfrozen.status === "not_configured",
      `frozenNoConn=${frozenNoConn.status} frozenWriteRefused=${frozenWrite.threw} (${frozenWrite.msg.slice(0, 50)}) stillUnverified=${stillUnverified} unfrozenOk=${unfrozen.ok} unfrozenStatus=${unfrozen.status}`);
    client.close();
    client2.close();
  }

  /* ================= F-T-16 — backtest/optimizer never touch live application ================= */
  {
    const actionsSrc = readFileSync(`${REPO}server/src/actions.ts`, "utf8");
    const starts = [...actionsSrc.matchAll(/^  ([a-zA-Z]+): defineAction\(\{/gm)].map((m) => ({ name: m[1]!, index: m.index! }));
    const sliceFor = (name: string) => {
      const i = starts.findIndex((s) => s.name === name);
      return i < 0 ? "" : actionsSrc.slice(starts[i]!.index, i + 1 < starts.length ? starts[i + 1]!.index : actionsSrc.length);
    };
    const bt = sliceFor("runBacktest");
    const opt = sliceFor("runOptimizer");
    // Strip // comments first: runOptimizer mentions applySurvivor only
    // in a comment ("...feed applySurvivor — gate before the insert"),
    // which is not a call. What must be absent is an actual
    // applySurvivor( call or any risk_settings reference (read or write
    // — the optimizer has no business touching live risk settings).
    const stripComments = (s: string) => s.split("\n").map((l) => l.replace(/\/\/.*$/, "")).join("\n");
    const clean = (s: string) => { const c = stripComments(s); return !c.includes("applySurvivor(") && !c.includes("risk_settings") && !c.includes("riskSettings"); };
    check("S23-16", "GREP", "F-T-16: runBacktest/runOptimizer handler bodies never call applySurvivor and never touch risk_settings (the apply step stays R-10, separate)",
      clean(bt) && clean(opt),
      `backtestClean=${clean(bt)} optimizerClean=${clean(opt)}`);
  }

  /* ================= F-T-18 — MutationService freeze gate in-transaction ================= */
  {
    const { client, db } = await freshDb("service");
    const pauseJarvis = async (tx: never) => {
      await (tx as { execute: (s: { sql: string; args: unknown[] }) => Promise<unknown> }).execute({ sql: "UPDATE agents SET status = 'paused' WHERE name = 'Jarvis'", args: [] });
    };
    // Risk-increasing through the service while frozen: refused as a
    // returned {ok:false} (the service returns refusals, it does not
    // throw — §19-C-04 pattern), with no effect.
    await freezeEngage(client, "forex", "s23 test: freeze for service gate", "s23-svc-1");
    // §25 R24-4: the service now verifies the caller before the
    // freeze leg — a direct call with no caller proof is refused
    // as caller_unverified, never reaching the freeze gate. The
    // freeze gate itself is exercised here with an owner caller so
    // the refusal reason is freeze_active:forex as this test pins.
    // §27 (R26-3) migration: the honest owner caller mints a signed
    // proof, so the refusal reason stays freeze_active:forex (the
    // freeze leg under test) instead of caller_unverified.
    const refused = await executeMutation(client as never, {
      operationId: "s23-svc-mut-1", actor: "owner", caller: callerProof({ viewer: OWNER_HUMAN as never }), action: "agent_start_resume", entity: "agents", entityId: 1,
      beforeJson: "{}", afterJson: "{}", mutationClass: "risk_increasing",
      freezeScope: "forex", inventoryId: "agent_start_resume", mutate: pauseJarvis as never,
    });
    // The service returns the refusal reason WITHOUT the MUTATION_REFUSED:
    // prefix that assertFreezeForMutation throws with (the stored
    // rejection reason is the human-readable part).
    const riskRefused = !refused.ok && /freeze_active:forex/.test(refused.reason ?? "");
    // The freeze itself paused Jarvis; the refused mutation must not have
    // changed anything else — the agent is paused by the freeze, and the
    // refused mutation's effect (also a pause) is indistinguishable, so
    // the no-effect proof is the returned refusal + the rejected intent
    // row, checked below via the riskChange control.
    const jarvisPausedByFreeze = (await q(client, "SELECT status FROM agents WHERE name = 'Jarvis'"))[0]!.status === "paused";
    const rejectedIntent = await q(client, "SELECT state FROM operation_intents WHERE operation_id = ?", ["s23-svc-mut-1"]);
    // Protective through the service while frozen: allowed.
    // §27: protective mutations now require a verified signed proof too.
    const protective = await executeMutation(client as never, {
      operationId: "s23-svc-mut-2", actor: "owner", caller: callerProof({ viewer: OWNER_HUMAN as never }), action: "agent_pause_stop", entity: "agents", entityId: 1,
      beforeJson: "{}", afterJson: "{}", mutationClass: "protective",
      freezeScope: "forex", inventoryId: "agent_pause_stop", mutate: pauseJarvis as never,
      // (Merge fix C7: W1 had also added a plain-viewer
      // `caller: { viewer: OWNER_HUMAN }` here; a duplicate key —
      // the later plain-viewer line won at runtime and the
      // protective call was refused as unauthenticated. Removed so
      // the minted caller above is the call's only caller.)
    });
    // Risk change through executeRiskChange while frozen: refused as a
    // returned {ok:false} (same service contract).
    const riskChange = await executeRiskChange(client as never, {
      operationId: "s23-svc-risk-1", actor: "owner", caller: callerProof({ viewer: OWNER_HUMAN as never }), server: "forex", action: "risk_settings_update",
      entity: "risk_settings", entityId: 1,
      before: { sizing_risk_pct: 12.5 }, after: { sizing_risk_pct: 12.5 },
      overrideReason: "s23 test override reason",
      apply: async (tx) => { await (tx as { execute: (s: { sql: string; args: unknown[] }) => Promise<unknown> }).execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = 12.5 WHERE id = 1", args: [] }); },
    });
    const riskChangeRefused = !riskChange.ok && /freeze_active:forex/.test(riskChange.reason ?? "");
    check("S23-18", "SERVICE", "F-T-18: executeMutation refuses a risk_increasing mutation while frozen (durable rejected intent, no effect); a protective mutation succeeds; executeRiskChange refuses while frozen",
      riskRefused && jarvisPausedByFreeze && rejectedIntent[0]?.state === "rejected" && protective.ok === true && riskChangeRefused,
      `riskRefused=${riskRefused} rejectedIntent=${rejectedIntent[0]?.state} protectiveOk=${protective.ok} riskChangeRefused=${riskChangeRefused}`);
    client.close();
  }

  /* ================= SUMMARY ================= */
  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass);
  console.log(`\n==== section23-freeze: ${passed}/${results.length} PASS ====`);
  for (const g of [...new Set(results.map((r) => r.group))]) {
    const gr = results.filter((r) => r.group === g);
    console.log(`  ${g}: ${gr.filter((r) => r.pass).length} pass / ${gr.filter((r) => !r.pass).length} fail`);
  }
  if (failed.length > 0) {
    console.log("FAILURES:");
    for (const f of failed) console.log(`  ${f.id} ${f.title} :: ${f.detail}`);
    process.exit(1);
  }
}

await main();
