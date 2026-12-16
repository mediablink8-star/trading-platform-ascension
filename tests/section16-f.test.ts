/**
 * Section 16 Task F — Security gate and mutation-order review (P1).
 * Runs ONLY against a fresh temp database built from drizzle/ migrations
 * 0001-0027. Never touches production. Run from the repo copy root:
 *   bun tests/section16-f.test.ts
 *
 * Method: real action handlers invoked directly with fake ctx viewers for
 * EACH caller class (owner_human, owner_agent, schedule, peer,
 * unauthenticated, malformed). Direct invocation bypasses zod shape
 * validation (shape only, never identity), so every result is a statement
 * about the handler's own authorisation + mutation ordering.
 *
 * Bun used here was 1.4.4 (installed); the programme pins 1.3.10 but no
 * 1.3.10 binary exists in this VM.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { buildBridgeAuth } from "../server/src/bridgeAuth";
import { executeEntry, setIntegrityAnchorStore } from "../server/src/execution";
import { AuthorizationError } from "../server/src/auth";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { getSecurityConfig } from "../server/src/securityMode";
import { eq, sql } from "drizzle-orm";

// Local-only harness opt-in (same pattern as remediation-0012a):
// this suite runs unconfigured on a disposable DB; without it the
// fail-closed authority leg refuses honest owner-human mutations
// (kill_switch_release) before the caller legs under test decide.
// No check here pins the unconfigured-refusal reason; the
// authority leg is covered by section27-artifact /
// section26-r253-startup. Latent behind the 16F-05 delegate
// crash (F-1/D-02); exposed when the human release path runs.
process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const DB_PATH = "/tmp/section16-f-test.db";
rmSync(DB_PATH, { force: true });
const client = createClient({ url: `file:${DB_PATH}` });
const db = drizzle(client, { schema });

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}

const migFiles = readdirSync("drizzle").filter((f) => f.endsWith(".sql")).sort();
for (const f of migFiles) {
  const sqlText = readFileSync(`drizzle/${f}`, "utf8");
  const stmts = sqlText
    .split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
    .filter(Boolean);
  for (const s of stmts) await client.execute(s);
}
// §24: count is 30, not 29 — migration 0030 (drop pos_frz /
// mpos_frz, REG-S23-1) was added. The check is not weakened: it
// still asserts the applied inventory matches the tree exactly;
// the old count was wrong after 0030 landed, not because the
// property changed.
// §25: 0031 (authority checkpoint) takes it to 31. The check still
// asserts the applied inventory matches the tree exactly; the old
// count was wrong after 0031 landed, not because the property changed.
// §27: 0032 (authority genesis) + 0033 (reconcile quarantine) take
// it to 33. Same pattern — the check still asserts the applied
// inventory matches the tree exactly.
check("16F-00-migrations", migFiles.length === 33, `${migFiles.length} migration files applied (0001-0033)`);

// ---- Caller classes ----
const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const OWNER_AGENT = { ...OWNER_HUMAN, delegate: "agent" };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
const PEER = { source: "peer", museId: "peer-1", role: "view", isOwner: false };
const PEER_EDIT = { source: "peer", museId: "peer-2", role: "edit", isOwner: false };
const CLOUDFLARE_OWNER = { source: "cloudflare", shareId: "s1", isOwner: true, tokenId: "t1", tokenExpiresAt: Date.now() + 3600000 };
const MALFORMED_DELEGATE = { source: "local", authenticated: true, userId: "x", ownerUserId: "x", isOwner: true, delegate: "admin" };
const MALFORMED_SOURCE = { source: "bogus", isOwner: true };
const MALFORMED_DELEGATE_NO_OWNER = { source: "local", authenticated: true, userId: "x", ownerUserId: "x", isOwner: false, delegate: "schedule" };

function ctxFor(viewer?: unknown) {
  const base: Record<string, unknown> = {
    db: () => db as never,
    invalidateQueries: () => {},
    agent: { spawnTask: async () => ({ ok: true }) },
  };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
type Handler = (c: never, a: never) => Promise<unknown>;
const call = (name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: Handler }>)[name]!.handler(ctxFor(viewer), args as never);

const isDeny = (e: unknown) =>
  e instanceof AuthorizationError ||
  /Owner authority|Unauthenticated|Tick operations|not available to shared|Human owner required|Bridge authentication failed|device credentials only/.test((e as Error).message);

async function expectDeny(id: string, fn: () => Promise<unknown>) {
  try {
    await fn();
    check(id, false, "expected denial but SUCCEEDED");
  } catch (e) {
    check(id, isDeny(e), isDeny(e) ? `denied: ${(e as Error).message.slice(0, 110)}` : `rejected with WRONG error: ${(e as Error).message.slice(0, 140)}`);
  }
}
async function expectPastGuard(id: string, fn: () => Promise<unknown>) {
  // Passes the authorisation guard (may still fail later on state/market).
  try {
    await fn();
    check(id, true, "passed guard and succeeded");
  } catch (e) {
    check(id, !isDeny(e), isDeny(e) ? `DENIED at guard: ${(e as Error).message.slice(0, 110)}` : `past guard, later failure (ok): ${(e as Error).message.slice(0, 110)}`);
  }
}

const countRows = async (table: string) =>
  ((await client.execute(`SELECT COUNT(*) c FROM ${table}`)).rows[0] as { c: number }).c;
const auditCount = () => countRows("audit_events");

async function refreshMarketCache() {
  const now = Date.now();
  const marketJson = JSON.stringify({
    pairs: { "EUR/USD": { price: 1.08, open: 1.08, history: [1.08], source: "yahoo", priceAtMs: now, fetchedAtMs: now } },
    fetchedAt: now, attemptedAt: now,
  });
  await client.execute({ sql: "INSERT INTO market_state (id, data, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at", args: [marketJson, now] });
  const memeJson = JSON.stringify({
    coins: { DOGE: { price: 0.2, open: 0.2, history: [0.2], source: "yahoo", priceAtMs: now, fetchedAtMs: now } },
    fetchedAt: now, attemptedAt: now,
  });
  await client.execute({ sql: "INSERT INTO meme_market_state (id, data, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at", args: [memeJson, now] });
  const pumpJson = JSON.stringify({ launches: [], fetchedAt: now });
  await client.execute({ sql: "INSERT INTO meme_market_state (id, data, updated_at) VALUES (2, ?, ?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at", args: [pumpJson, now] });
}

// ---- 16F-01: enumeration + first-statement guard parse (source-level) ----
{
  const src = readFileSync("server/src/actions.ts", "utf8");
  const lines = src.split("\n");
  const defRe = /^  (\w+): defineAction\(\{$/;
  const names: string[] = [];
  const guards: Record<string, string> = {};
  for (let i = 0; i < lines.length; i++) {
    const m = defRe.exec(lines[i]!);
    if (!m) continue;
    const name = m[1]!;
    names.push(name);
    // find handler( then first non-comment, non-blank statement line
    let h = -1;
    for (let j = i; j < lines.length; j++) {
      if (/\bhandler\s*\(/.test(lines[j]!)) { h = j; break; }
    }
    for (let k = h + 1; k < lines.length; k++) {
      const t = lines[k]!.trim();
      if (!t || t.startsWith("//") || t === "{" || t.startsWith("/*") || t.startsWith("*")) continue;
      guards[name] = t;
      break;
    }
  }
  const runtimeKeys = Object.keys(Actions);
  check("16F-01a-action-count", names.length === 79 && runtimeKeys.length === 79, `source ${names.length}, runtime ${runtimeKeys.length}`); // §23: 79, not 77 — setFreeze + getFreezeStatus added. Exact-count check, not weakened.
  check("16F-01b-no-missing-or-extra", names.every((n) => runtimeKeys.includes(n)) && runtimeKeys.every((n) => names.includes(n)), "source and runtime action sets identical");
  const counts = { owner: 0, auth: 0, tick: 0, bridge: 0, other: 0 };
  const bad: string[] = [];
  for (const n of names) {
    const g = guards[n] ?? "";
    if (g.startsWith("requireOwner(ctx)")) counts.owner++;
    else if (g.startsWith("requireOwnerHuman(ctx)")) counts.owner++; // human-only owner actions (§17 reveal/rotate)
    else if (g.startsWith("requireAuthenticated(ctx)")) counts.auth++;
    else if (g.startsWith("requireOwnerOrSchedule(ctx)")) counts.tick++;
    else if (g.startsWith("const authed = await authenticateBridgeRequest")) counts.bridge++;
    else { counts.other++; bad.push(`${n}: ${g.slice(0, 80)}`); }
  }
  check("16F-01c-first-statement-guards", counts.other === 0, `owner ${counts.owner} · auth ${counts.auth} · tick ${counts.tick} · bridge ${counts.bridge} · other ${counts.other}${bad.length ? " — " + bad.join("; ") : ""}`);
  check("16F-01d-guard-counts", counts.owner === 58 && counts.auth === 16 && counts.tick === 2 && counts.bridge === 3, "58/16/2/3 as reconciled (§12 49/15/2/3 + reanchorAudit, resetPermissionPermit, verifyBackupManifest, recoverTruncatedAnchor + §17 revealBridgeKey, rotateBridgeKey, reconcileEmergencyOutbox + §19 getRiskDrift, requireOwner + §23 setFreeze requireOwnerHuman, getFreezeStatus requireAuthenticated)");
  // No handler reads ctx.viewer / isOwner directly; no caller-supplied identity field is read.
  check("16F-01e-no-direct-viewer-reads", !/ctx\.viewer|\.isOwner/.test(src.replace(/import \{[^}]*\} from "\.\/auth";/, "")), "actions.ts never reads ctx.viewer/isOwner outside the auth import");
  check("16F-01f-no-caller-identity-args", !/args\.(actor|role|isOwner|userId|caller|owner|onBehalfOf|viewer)\b/.test(src), "no args.actor/role/isOwner/userId/caller/owner/onBehalfOf/viewer read anywhere in actions.ts");
}

// ---- 16F-02: unauthenticated denied on ALL 79 actions (§23: 79, not 77 — setFreeze + getFreezeStatus added) ----
{
  let denied = 0;
  const failures: string[] = [];
  for (const name of Object.keys(Actions)) {
    try {
      await call(name, undefined, {});
      failures.push(name);
    } catch (e) {
      if (isDeny(e)) denied++;
      else failures.push(`${name} (wrong error: ${(e as Error).message.slice(0, 60)})`);
    }
  }
  check("16F-02-unauth-denied-all", denied === 79 && failures.length === 0, `${denied}/79 denied${failures.length ? " — failures: " + failures.join(", ") : ""}`);
}

// ---- 16F-03: peer denied on owner actions + ticks; peer passes guard on reads ----
{
  const ownerActions = ["refreshVirality", "saveViralitySignals", "openMemePosition", "closeMemePosition", "setMemeAgentStatus", "setMemeKillSwitch", "resetCircuitBreaker", "updateMemeRiskSettings", "startMemeTrial", "endMemeTrial", "resetMemePortfolio", "sendMemeChatMessage", "getMemeMeetingBriefing", "logMemeMeetingEnd", "createAgent", "updateAgent", "setAgentCredentialRef", "setMemeAgentCredentialRef", "setBrokerCredentialRef", "inspectCredentialStorage", "deleteAgent", "setAgentStatus", "startAllAgents", "openManualPosition", "closePosition", "setKillSwitch", "resetAccount", "clearLogs", "updateRiskSettings", "processLearningOutbox", "runBacktest", "deleteBacktest", "sendChatMessage", "getMeetingBriefing", "logMeetingEnd", "runOptimizer", "setExecutionPermission", "resetPermissionPermit", "applySurvivor", "startPaperTrial", "endPaperTrial", "finalizeTrial", "gateReport", "applyRiskRaise", "reanchorAudit", "verifyBackupManifest", "recoverTruncatedAnchor", "reconcileEmergencyOutbox", "getBroker", "saveBrokerConnection", "revealBridgeKey", "rotateBridgeKey", "testBrokerConnection", "disconnectBroker", "setBrokerExecution", "setWidgetPlacementServer"];
  let denied = 0;
  const failures: string[] = [];
  for (const name of ownerActions) {
    try {
      await call(name, PEER, {});
      failures.push(name);
    } catch (e) {
      if (isDeny(e)) denied++;
      else failures.push(`${name} (wrong error: ${(e as Error).message.slice(0, 60)})`);
    }
  }
  check("16F-03a-peer-denied-owner", denied === 56 && failures.length === 0, `${denied}/56 owner actions denied for peer${failures.length ? " — " + failures.join(", ") : ""}`);
  await expectDeny("16F-03b-peer-denied-tickEngine", () => call("tickEngine", PEER, {}));
  await expectDeny("16F-03c-peer-denied-tickMeme", () => call("tickMeme", PEER, {}));
  await expectDeny("16F-03d-peer-edit-denied-owner", () => call("setKillSwitch", PEER_EDIT, { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-16f-199" }));
}

// ---- 16F-04: schedule denied on owner actions; ticks accept schedule ----
{
  await expectDeny("16F-04a-schedule-denied-setKillSwitch", () => call("setKillSwitch", SCHEDULE, { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-16f-204" }));
  await expectDeny("16F-04b-schedule-denied-resetAccount", () => call("resetAccount", SCHEDULE, {}));
  await expectDeny("16F-04c-schedule-denied-setBrokerExecution", () => call("setBrokerExecution", SCHEDULE, { enabled: false }));
  await expectDeny("16F-04d-schedule-denied-saveVirality", () => call("saveViralitySignals", SCHEDULE, { signals: [] }));
  await refreshMarketCache();
  const t1 = await call("tickEngine", SCHEDULE, {}) as { ok: boolean; opened: number; closed: number };
  check("16F-04e-schedule-tickEngine-ok", t1.ok === true && t1.opened === 0 && t1.closed === 0, JSON.stringify(t1));
  const t2 = await call("tickMeme", SCHEDULE, {}) as { ok: boolean; opened: number; closed: number };
  check("16F-04f-schedule-tickMeme-ok", t2.ok === true && t2.opened === 0 && t2.closed === 0, JSON.stringify(t2));
}

// ---- 16F-05: D-02 ANSWERED (owner decision 2026-12-13): delegation
// disallowed entirely. The owner_agent delegate may still ENGAGE
// the kill switch (protective direction, not an owner-only id),
// but RELEASE is owner-human only and the delegate is refused
// with the policy reason, state intact. Malformed viewers fail
// closed. (Superseded expectation: delegate release succeeded.)
{
  // Setup: human releases first so the delegate engage below is a
  // real flip (the account seeds with the switch ON).
  await call("setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: "s28 d02 test: human release before delegate engage", operationId: "s28-ks-16f-217" });
  const before = await auditCount();
  await call("setKillSwitch", OWNER_AGENT, { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-16f-218" });
  const ev = (await client.execute({ sql: "SELECT actor FROM audit_events WHERE action='kill_switch_engaged' ORDER BY seq DESC LIMIT 1", args: [] })).rows[0] as { actor: string };
  check("16F-05a-owner-agent-killswitch", ev?.actor === "owner:agent", `audit actor = ${ev?.actor}`);
  check("16F-05b-owner-agent-audited", (await auditCount()) === before + 1, "one audit row for the owner-agent flip");
  const auditBeforeRelease = await auditCount();
  let releaseMsg = "";
  try {
    await call("setKillSwitch", OWNER_AGENT, { enabled: false, confirmed: true, expectedCurrent: true, reason: "s24 test update: confirmed kill-switch release", operationId: "s24-ks-16f-222" });
  } catch (e) { releaseMsg = (e as Error).message; }
  const ksAfterRefused = ((await client.execute("SELECT kill_switch FROM account WHERE id=1")).rows[0] as { kill_switch: number }).kill_switch;
  check("16F-05b2-owner-agent-release-refused-d02", /delegation is DISALLOWED by owner decision 2026-12-13/.test(releaseMsg) && ksAfterRefused === 1 && (await auditCount()) === auditBeforeRelease,
    `msg=${releaseMsg.slice(0, 140)} ks=${ksAfterRefused} auditDelta=${(await auditCount()) - auditBeforeRelease}`);
  // Human release restores the OFF state the following sections expect.
  await call("setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: "s28 d02 test: human release after delegate refusal", operationId: "s28-ks-16f-222h" });
  await expectDeny("16F-05c-malformed-delegate", () => call("setKillSwitch", MALFORMED_DELEGATE, { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-16f-223" }));
  await expectDeny("16F-05d-malformed-source", () => call("setKillSwitch", MALFORMED_SOURCE, { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-16f-224" }));
  await expectDeny("16F-05e-schedule-without-owner", () => call("tickEngine", MALFORMED_DELEGATE_NO_OWNER, {}));
  const cf = await call("getHealth", CLOUDFLARE_OWNER, {}) as { version: string };
  check("16F-05f-cloudflare-owner-read", typeof cf.version === "string", `version ${cf.version}`);
}

// ---- 16F-06: pre-mutation audit gate blocks on a broken chain (owner action + entry) ----
// NOTE: first attempt here used UPDATE audit_events SET hash='tampered' —
// migration 0023's append-only trigger rejected it outright
// (SQLITE_CONSTRAINT_TRIGGER: audit_events are append-only: UPDATE
// prohibited), a positive control for 12A-35. The chain is broken instead
// by appending a bogus row on a SEPARATE throwaway DB (the main DB's chain
// stays intact; the gate DB is discarded afterwards).
{
  const GATE_DB = "/tmp/section16-f-gate.db";
  rmSync(GATE_DB, { force: true });
  const gclient = createClient({ url: `file:${GATE_DB}` });
  const gdb = drizzle(gclient, { schema });
  for (const f of migFiles) {
    const sqlText = readFileSync(`drizzle/${f}`, "utf8");
    const stmts = sqlText
      .split("--> statement-breakpoint")
      .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
      .filter(Boolean);
    for (const s of stmts) await gclient.execute(s);
  }
  const gctx = (viewer?: unknown) => {
    const base: Record<string, unknown> = { db: () => gdb as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } };
    if (viewer !== undefined) base.viewer = viewer;
    return base as never;
  };
  // §17 Task B: the Class 2 gate (assertRiskIncreasingAllowed) now
  // runs the entry-integrity gate, which verifies the audit log
  // against the process-global anchor store. That store was anchored
  // to the MAIN db by getHealth in 16F-05f — verifying this throwaway
  // gate db against it would report tail-truncation (anchored seq 3
  // vs this db's max seq 1) and refuse every gate-db operation for
  // the wrong reason. The gate db therefore gets its own fresh
  // in-memory store for this block, restored afterwards. (In
  // production there is exactly one db per process, so the shared
  // store cannot be contaminated this way.)
  const mainAnchorStore = getSecurityConfig().anchor.store;
  setIntegrityAnchorStore(new InMemoryAuditAnchorStore());
  const gcall = (name: string, viewer: unknown, args: unknown = {}) =>
    (Actions as unknown as Record<string, { handler: Handler }>)[name]!.handler(gctx(viewer), args as never);
  // One legitimate audit row first (via a real owner action), then a bogus append.
  await gcall("setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: "s24 test update: confirmed kill-switch release", operationId: "s24-ks-16f-270" });
  const gAuditBefore = ((await gclient.execute("SELECT COUNT(*) c FROM audit_events")).rows[0] as { c: number }).c;
  await gclient.execute({ sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?, 'attacker', 'forged', 'audit_events', NULL, '', '{}', 'wrong-prev', 'bogus-hash', ?)", args: [gAuditBefore + 1, Date.now()] });
  let gateErr = "";
  try {
    // §17 Task B: ENGAGE is Class 1 PROTECTIVE and deliberately
    // bypasses the pre-mutation audit gate, so it can no longer prove
    // the gate blocks on a broken chain. The gate is now proven with
    // a Class 2 action instead — a kill-switch RELEASE (re-enabling
    // entries) must refuse while the chain is broken.
    await gcall("setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: "s24 test update: confirmed kill-switch release", operationId: "s24-ks-16f-280" });
  } catch (e) {
    gateErr = (e as Error).message;
  }
  const gAuditAfter = ((await gclient.execute("SELECT COUNT(*) c FROM audit_events")).rows[0] as { c: number }).c;
  check("16F-06a-gate-blocks-owner-action", /audit (hash chain broken|write probe failed)/.test(gateErr) && gAuditAfter === gAuditBefore + 1, `refused: ${gateErr.slice(0, 90)}; audit rows ${gAuditBefore}→${gAuditAfter} (bogus append only)`);
  const entry = await executeEntry(gctx(OWNER_HUMAN), {
    server: "forex", decisionId: null, idempotencyKey: "16f-gate-test", origin: "manual",
    asset: "EUR/USD", direction: "buy", agentId: null, agentName: "Manual",
    lotSize: 0.1, entryPrice: 1.08, stopLoss: 1.077, takeProfit: 1.086, maxOpenPositions: 10,
    price: { instrument: "EUR/USD", instrumentClass: "forex", price: 1.08, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" },
    provenance: "fallback", requestedRiskUsd: 1, effectiveRiskUsd: 1, requestedRiskPct: 0.1, effectiveRiskPct: 0.1,
    monetaryRiskUsd: 1, conversionRate: null, conversionAt: null,
  } as never);
  check("16F-06b-gate-blocks-entry", entry.ok === false && /audit|integrity/.test(entry.reason), `entry refused: ${entry.reason.slice(0, 100)}`);
  check("16F-06c-no-request-row-on-refusal", ((await gclient.execute("SELECT COUNT(*) c FROM execution_requests")).rows[0] as { c: number }).c === 0, "gate refusal wrote no execution request");
  if (mainAnchorStore) setIntegrityAnchorStore(mainAnchorStore); // restore the process-global store before touching the main db (§17-B note above)
  // Healthy main DB still flips fine (gate recovers — nothing to restore there).
  await call("setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-16f-298" });
  check("16F-06d-main-db-unaffected", ((await client.execute("SELECT kill_switch FROM account WHERE id=1")).rows[0] as { kill_switch: number }).kill_switch === 1, "main DB kill switch flips normally");
  await call("setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: "s24 test update: confirmed kill-switch release", operationId: "s24-ks-16f-300" });
  gclient.close();
}

// ---- 16F-07: read-named actions mutate without any audit gate or audit row ----
{
  await refreshMarketCache();
  await client.execute("DELETE FROM equity_snapshots");
  const snapBefore = await countRows("equity_snapshots");
  const audBefore = await auditCount();
  await call("getPerformance", PEER, {});
  // §17 Task C (C-1) — COORDINATOR UPDATE 2026-12-10: the old 16F-07a asserted
  // the vulnerable behaviour (a peer read silently writes an equity
  // snapshot). Task C gates snapshot materialisation to owner-class callers,
  // so a peer read must now write nothing; the owner read still records
  // exactly one snapshot (17C-02d proves the same on the Task C suite).
  check("16F-07a-peer-getPerformance-no-snapshot", (await countRows("equity_snapshots")) === snapBefore, `peer read: snapshots ${snapBefore}→${await countRows("equity_snapshots")}`);
  await call("getPerformance", OWNER_HUMAN, {});
  check("16F-07a2-owner-getPerformance-writes-snapshot", (await countRows("equity_snapshots")) === snapBefore + 1, `owner read: snapshots ${snapBefore}→${await countRows("equity_snapshots")}`);
  check("16F-07b-getPerformance-no-audit", (await auditCount()) === audBefore, "no audit row for the snapshot write");
  const chatBefore = await countRows("chat_messages");
  const audBefore2 = await auditCount();
  await call("sendChatMessage", OWNER_HUMAN, { text: "hello fleet" });
  check("16F-07c-sendChatMessage-writes-no-audit", (await countRows("chat_messages")) > chatBefore && (await auditCount()) === audBefore2, "chat rows inserted, audit count unchanged");
  const wBefore = await countRows("widget_placements");
  const audBefore3 = await auditCount();
  await call("resolveWidgetPlacement", PEER, { instanceId: "16f-peer-widget", widgetId: "account", size: "medium" });
  // §17 Task C (C-4) — COORDINATOR UPDATE 2026-12-10: the old 16F-07d asserted
  // the vulnerable behaviour (peer registers a placement row with NO audit
  // row). Task C gates new-placement registration on audit writability and
  // audits it first, so the row is still inserted for a peer — but now with
  // exactly one widget_placement_registered audit event (17C-11b proves the
  // same on the Task C suite).
  check("16F-07d-peer-widget-placement-now-audited", (await countRows("widget_placements")) === wBefore + 1 && (await auditCount()) === audBefore3 + 1, "peer inserted a widget placement row WITH one audit row");
}

// ---- 16F-08: bridge channel (§17 protocol v2) — F-16F-03/F-16F-04 closed ----
// The §16 finding was: peer viewer + right key synced $424,242 with no
// audit row, and save/getBroker returned the full key on every poll.
// Under protocol v2 the bridge is a device-only channel (any viewer is
// rejected), requests are HMAC-signed envelopes with a monotonic nonce,
// and the key is never returned by a polling endpoint — only via the
// audited owner-human reveal.
{
  const saved = await call("saveBrokerConnection", OWNER_HUMAN, { plan: "stellar_2step", accountSize: 15000, server: "FundedNext-Demo", login: "555001", password: "pw", eaAddonConfirmed: true, safeRiskPct: 1, dailyGuardPct: 4, maxDrawdownGuardPct: 8, maxLotPerTrade: 0.5 }) as { ok: boolean; bridgeKeySet: boolean; bridgeKeyHint: string };
  check("16F-08a-save-returns-no-key", saved.bridgeKeySet === true && typeof saved.bridgeKeyHint === "string" && !("bridgeKey" in saved), `save returns ok/bridgeKeySet/bridgeKeyHint only (hint ${saved.bridgeKeyHint})`);
  const revealed = await call("revealBridgeKey", OWNER_HUMAN, {}) as { bridgeKey: string };
  check("16F-08a2-reveal-returns-key-once", typeof revealed.bridgeKey === "string" && revealed.bridgeKey.length === 48, `revealed key length ${revealed.bridgeKey.length}`);
  const bridgeKey = revealed.bridgeKey;
  const broker = await call("getBroker", OWNER_HUMAN, {}) as { bridgeKeySet: boolean; bridgeKeyHint: string };
  check("16F-08b-getBroker-returns-no-full-key", broker.bridgeKeySet === true && !("bridgeKey" in broker) && broker.bridgeKeyHint.includes("..."), `getBroker returns hint only (${broker.bridgeKeyHint})`);
  await expectDeny("16F-08c-bridge-wrong-key", () => call("bridgeSync", undefined, { bridgeKey: "0".repeat(48), balance: 15000, equity: 15000 }));
  let bridgeNonce = 0;
  const syncPayload = (balance: number) => ({ login: "555001", server: "FundedNext-Demo", balance, equity: balance, margin: 0, freeMargin: balance, leverage: 100, positions: [] });
  const audBefore = await auditCount();
  // 08d: the §16 attack, replayed verbatim in intent — peer viewer with a
  // CORRECTLY SIGNED envelope (valid key, fresh, nonce 1). The denial
  // must come from the device-only channel, not a bad signature.
  let peerErr = "";
  try {
    const payload = syncPayload(424242);
    const auth = buildBridgeAuth(bridgeKey, "bridgeSync", "555001", payload, { requestId: randomUUID(), nonce: ++bridgeNonce });
    await call("bridgeSync", PEER, { auth, ...payload });
  } catch (e) {
    peerErr = (e as Error).message;
  }
  const live = ((await client.execute("SELECT live_balance FROM broker_connections WHERE id=1")).rows[0] as { live_balance: number | null }).live_balance;
  check("16F-08d-peer-signed-sync-denied", /device credentials only/.test(peerErr) && live !== 424242, `peer + signed envelope denied: ${peerErr.slice(0, 90)}; live ${live}`);
  // 08e: the same sync from the device channel (no viewer) applies and IS audited.
  const payload = syncPayload(15000);
  const auth = buildBridgeAuth(bridgeKey, "bridgeSync", "555001", payload, { requestId: randomUUID(), nonce: ++bridgeNonce });
  const synced = await call("bridgeSync", undefined, { auth, ...payload }) as { ok: boolean };
  const live2 = ((await client.execute("SELECT live_balance FROM broker_connections WHERE id=1")).rows[0] as { live_balance: number }).live_balance;
  const syncEvents = ((await client.execute("SELECT COUNT(*) c FROM audit_events WHERE action='bridge_sync'")).rows[0] as { c: number }).c;
  const syncActor = ((await client.execute("SELECT actor FROM audit_events WHERE action='bridge_sync' ORDER BY seq DESC LIMIT 1")).rows[0] as { actor: string }).actor;
  check("16F-08e-signed-sync-applies-and-audited", synced.ok === true && live2 === 15000 && (await auditCount()) === audBefore + 1 && syncEvents === 1 && syncActor === "bridge_device:555001", `live ${live2}, audit +1, bridge_sync actor ${syncActor}`);
  const order = await client.execute({ sql: "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, paper_lot_size, stop_loss_pips, take_profit_pips, status, note) VALUES (0,'Manual','EUR/USD','buy',0.1,0.1,30,60,'shadow','test') RETURNING id", args: [] });
  const orderId = (order.rows[0] as { id: number }).id;
  let reportErr = "";
  try {
    const reportPayload = { orderId, status: "filled", ticket: "T1", price: 1.08 };
    const reportAuth = buildBridgeAuth(bridgeKey, "bridgeReportExecution", "555001", reportPayload, { requestId: randomUUID(), nonce: ++bridgeNonce });
    await call("bridgeReportExecution", undefined, { auth: reportAuth, ...reportPayload });
  } catch (e) {
    reportErr = (e as Error).message;
  }
  check("16F-08f-bridge-report-refuses-shadow", /shadow/.test(reportErr), `refused: ${reportErr.slice(0, 90)}`);
}

// ---- 16F-09: tick auto-kill engages the kill switch AND audits it
// (§17 Task B closes F-16F-01: enforceRiskBreach / the meme inline
// auto-kill now go through engageProtectiveShutdown, which records a
// kill_switch_engaged audit event — or a durable outbox event when
// the audit service is down) ----
{
  // Forex: breach the daily-loss cap so enforceRiskBreach auto-kills.
  // starting_balance/peak set explicitly: the §28 safe bootstrap
  // seeds starting_balance=0, which zeroes the USD caps
  // (min(capUsd, pct% * startingBalance)) so no breach can fire.
  // Latent fixture drift behind the 16F-05 crash, not D-02.
  await client.execute({ sql: "UPDATE account SET balance=100, starting_balance=1000, peak_equity=1000, day_start_equity=1000, day_anchor=? WHERE id=1", args: [new Date().toISOString().slice(0, 10)] });
  const audBefore = await auditCount();
  const logBefore = await countRows("logs");
  const engagedBefore = ((await client.execute("SELECT COUNT(*) c FROM audit_events WHERE action='kill_switch_engaged'")).rows[0] as { c: number }).c;
  await refreshMarketCache();
  const t = await call("tickEngine", SCHEDULE, {}) as { ok: boolean; opened: number; closed: number };
  const ks = ((await client.execute("SELECT kill_switch FROM account WHERE id=1")).rows[0] as { kill_switch: number }).kill_switch;
  const engagedAfter = ((await client.execute("SELECT COUNT(*) c FROM audit_events WHERE action='kill_switch_engaged'")).rows[0] as { c: number }).c;
  check("16F-09a-forex-auto-kill-engages", t.ok === true && ks === 1, `tick ok=${t.ok} killSwitch=${ks}`);
  check("16F-09b-forex-auto-kill-is-audited", (await auditCount()) === audBefore + 1 && engagedAfter === engagedBefore + 1, `§17-B closes F-16F-01: the auto-kill writes one kill_switch_engaged audit row (audit ${audBefore}->${await auditCount()})`);
  check("16F-09c-forex-auto-kill-logged-and-audited", (await countRows("logs")) > logBefore && engagedAfter === engagedBefore + 1, "terminal log line AND a kill_switch_engaged audit row record it");
  // Release via the audited owner path, and confirm that path IS audited.
  // §17-B: the breach setup above (balance=100 by direct SQL, with no
  // closed trade to explain it) leaves a genuine Critical
  // balance-mismatch, and the Class 2 gate now correctly refuses a
  // release on a book that does not reconcile. Restore a consistent
  // balance first (test scaffolding only — the breach was simulated),
  // then the release succeeds and is audited.
  await client.execute({ sql: "UPDATE account SET balance=1000 WHERE id=1", args: [] }); // = starting_balance above, so the book reconciles
  const audBefore2 = await auditCount();
  await call("setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: "s24 test update: confirmed kill-switch release", operationId: "s24-ks-16f-416" });
  check("16F-09d-owner-release-is-audited", (await auditCount()) === audBefore2 + 1, "owner release writes one audit row");
  // Meme: same breach on the meme book.
  // kill_switch=0 explicit: the §28 safe bootstrap seeds it ON,
  // so without this the auto-kill is an already-engaged no-op.
  await client.execute({ sql: "UPDATE meme_account SET balance=100, starting_balance=1000, peak_equity=1000, day_start_equity=1000, kill_switch=0, day_anchor=? WHERE id=1", args: [new Date().toISOString().slice(0, 10)] }); // starting_balance explicit: §28 bootstrap seeds 0
  const audBefore3 = await auditCount();
  const logBefore3 = await countRows("logs");
  await refreshMarketCache();
  const tm = await call("tickMeme", SCHEDULE, {}) as { ok: boolean; opened: number; closed: number };
  const mks = ((await client.execute("SELECT kill_switch FROM meme_account WHERE id=1")).rows[0] as { kill_switch: number }).kill_switch;
  check("16F-09e-meme-auto-kill-engages", tm.ok === true && mks === 1, `tick ok=${tm.ok} memeKillSwitch=${mks}`);
  check("16F-09f-meme-auto-kill-audited", (await auditCount()) === audBefore3 + 1 && (await countRows("logs")) === logBefore3, "§17-B closes F-16F-01 for meme too: one kill_switch_engaged audit row, no log row (the meme path logs only on failure/outbox)");
  // Same §17-B balance-restore as the forex release above: the meme
  // breach setup (balance=100 by direct SQL) leaves a Critical
  // balance-mismatch that the Class 2 gate correctly refuses to
  // release over. Restore the seeded meme balance (1000) first.
  await client.execute({ sql: "UPDATE meme_account SET balance=1000 WHERE id=1", args: [] });
  await call("setMemeKillSwitch", OWNER_HUMAN, { on: false, confirmed: true, expectedCurrent: true, reason: "s25 test update: confirmed meme kill-switch release", operationId: "s25-16f-meme-rel1" });
}

// ---- summary ----
const passed = results.filter((r) => r.pass).length;
console.log(`\nsection16-f: ${passed}/${results.length} PASS`);
if (passed !== results.length) {
  for (const r of results.filter((r) => !r.pass)) console.log(`FAILED: ${r.id} ${r.detail}`);
  process.exit(1);
}
