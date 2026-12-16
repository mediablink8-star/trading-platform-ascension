/**
 * Section 15 Task 3 — Audit-authority hardening (isolated repo only).
 *
 * Runs ONLY against fresh temp libsql DBs built from all migrations in
 * drizzle/. Never touches production. Run with Bun 1.4.4 from the repo
 * copy root:  bun tests/section15-t3.test.ts
 *
 * What is proven here (adversarial, audit-write failure injected):
 * - G: assertAuditWritable() — the pre-mutation gate (anchor/chain +
 *   a real audit-insert probe rolled back) passes healthy and refuses
 *   on a corrupt anchor store, a broken chain, and a sabotaged
 *   audit_events INSERT trigger.
 * - A: owner mutation actions (kill switches, risk, permissions,
 *   breaker reset, credential refs, trials, resets, broker, agents)
 *   refuse with state UNCHANGED when the audit write cannot land,
 *   and land WITH their audit row when it can.
 *   EXCEPTION (§17 Task B supersedes, S15-A-01/A-05/A-27): engaging a
 *   kill switch is Class 1 PROTECTIVE — it SUCCEEDS during an audit
 *   outage with its event in the durable emergency outbox. Release
 *   still refuses; see §17-B.
 * - S: off-mode settlement no longer half-commits (R-2).
 *   §17 Task B SUPERSEDES R-2: settlement is Class 1 PROTECTIVE —
 *   it closes during an audit outage with its event outboxed, never
 *   refused; S15-S-01/S-02/S-03 now assert that.
 * - E: business rejections stay clean {ok:false} and audited; an
 *   audit outage refuses BEFORE any write (R-3, as designed).
 * - R: recoverPendingExecutions is wired into the tick startup path
 *   (R-4) — once per process, audit-first outcomes.
 * - P: a stuck permission permit is flagged by getHealth and healed
 *   only by the explicit owner action, only when the replay agrees.
 * - C/K: phantom-reset detection + conditional account-row critical.
 * - H: invalid security mode never auto-anchors (R-9).
 *
 * Bun used here is 1.4.4 (the only version installed; the programme
 * pins 1.3.10 — never claimed). Local libsql only; D1 UNVERIFIED.
 * Gate A: NOT PASSED.
 */
import { createClient, type Client } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { eq, sql } from "drizzle-orm";
import { readFileSync, readdirSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import {
  executeEntry, settlePosition, writeAuditEvent, verifyAuditChain,
  assertAuditWritable, recoverPendingExecutions, runStartupRecoveryOnce,
  resetStartupRecovery, setAuditAnchorGate, AuditWriteUnavailableError,
  reconcileEmergencyOutbox,
} from "../server/src/execution";
import { verifyFullIntegrity, verifyResetCompletion, InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { verifyPermissionState, healStuckPermissionPermit } from "../server/src/permissionVerify";
import { FileAuditAnchorStore } from "../server/src/auditAnchor";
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
const WALL_START = new Date().toISOString();

/* No network in this suite: any fetch is a bug (trial starts and
   ticks must not reach Yahoo). */
globalThis.fetch = (async (url: unknown) => {
  throw new Error(`15T3 harness: unexpected network fetch to ${String(url)}`);
}) as typeof fetch;

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
async function freshDb(tag: string) {
  const path = `/tmp/section15-t3-${tag}.db`;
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
// §28 viewer admission: direct executeEntry/settlePosition (and other
// internal entry points) refuse fabricated viewers; admit the honest
// fixture viewers through the real guards, matching their classes —
// owner via the owner guard, schedule via the tick guard.
requireOwnerHuman({ viewer: OWNER_HUMAN } as never);
requireOwnerOrSchedule({ viewer: SCHEDULE } as never);
const ctxFor = (db: Db, viewer: unknown = OWNER_HUMAN) =>
  ({ db: () => db as never, invalidateQueries: () => {}, viewer }) as never;
const call = (db: Db, name: string, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db), args as never);
const auditCount = async (client: Client, action?: string) =>
  Number((await q(client, action ? "SELECT COUNT(*) n FROM audit_events WHERE action=?" : "SELECT COUNT(*) n FROM audit_events", action ? [action] : []))[0]!.n);
const auditRows = async (client: Client, action: string) => q(client, "SELECT * FROM audit_events WHERE action=? ORDER BY seq", [action]);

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
    riskPercent: 10, lotSize: 0.1, maxPositions: 3, stopLossPips: 30, takeProfitPips: 60, status: "paused",
  });
  await db.insert(schema.memeAgents).values({
    id: 1, name: "Moonshot", role: "Meme Chief", description: "t", strategy: "momentum_surge",
    coins: "DOGE", status: "paused", endpointUrl: "", credentialRef: null,
  });
}

const fxQuote = (pair: string, price: number, now = Date.now()): QuoteProvenance =>
  ({ instrument: pair, instrumentClass: "forex", price, priceAtMs: now, fetchedAtMs: now, source: "yahoo" });

async function openFx(db: Db, tag: string, pair = "EUR/USD", price = 1.085) {
  // §26 R25-2: manual-origin entries carry the owner caller proof.
  const ctx = { db: () => db as never, viewer: OWNER_HUMAN };
  const r = await executeEntry(ctx as never, {
    server: "forex", decisionId: null, idempotencyKey: `${tag}-entry`, origin: "manual",
    asset: pair, direction: "buy", agentId: 1, agentName: "Jarvis",
    lotSize: 0.1, entryPrice: price, stopLoss: price - 0.003, takeProfit: price + 0.006,
    price: fxQuote(pair, price), provenance: "ai",
  });
  if (!r.ok) throw new Error(`openFx failed: ${JSON.stringify(r)}`);
  return (r as { positionId: number }).positionId;
}

/* Arm a corrupt persistent anchor store (off-mode fail-closed gate).
   Returns a disarm function; callers must disarm in finally. */
function armCorruptAnchor(tag: string) {
  const anchorPath = `/tmp/section15-t3-${tag}-anchor.jsonl`;
  writeFileSync(anchorPath, "this is not json\n");
  const store = new FileAuditAnchorStore(anchorPath);
  setAuditAnchorGate(store as never);
  return () => setAuditAnchorGate(null);
}
async function armSabotageTrigger(client: Client) {
  await client.execute("CREATE TRIGGER s15_sabotage BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 's15 injected audit failure'); END");
}
async function disarmSabotageTrigger(client: Client) {
  await client.execute("DROP TRIGGER IF EXISTS s15_sabotage");
}
function armProductionNoAnchor() {
  setSecurityConfig({ mode: "production", modeRaw: "production", invalidReason: null, anchor: { kind: "memory", store: new InMemoryAuditAnchorStore(), path: null } });
}
function disarmProduction() {
  resetSecurityConfig();
}

/* ================= H — invalid mode never auto-anchors (R-9) ============= */
/* These run FIRST: getHealth advances the process-global in-memory
   anchor store, so the invalid-mode no-anchor state only exists before
   the first health read in this process. */
{
  const { client, db } = await freshDb("h01");
  await seedBase(db as never);
  setSecurityConfig({ mode: "invalid", modeRaw: "banana", invalidReason: "TRADING_SECURITY_MODE has unsupported value \"banana\" — expected \"production\" or \"off\"", anchor: { kind: "memory", store: new InMemoryAuditAnchorStore(), path: null } });
  const h = await (Actions.getHealth.handler as (c: never, a: never) => Promise<{ integrity: { auditAnchor: string; auditDetail: string; security: { productionReady: boolean } } }>)(ctxFor(db), {});
  resetSecurityConfig();
  check("S15-H-01", "invalid TRADING_SECURITY_MODE: getHealth reports auditAnchor failed (not anchored) and productionReady false — no silent auto-anchor",
    h.integrity.auditAnchor === "failed" && h.integrity.security.productionReady === false && !/anchored at seq/.test(h.integrity.auditDetail),
    `anchor=${h.integrity.auditAnchor} ready=${h.integrity.security.productionReady} detail=${h.integrity.auditDetail.slice(0, 120)}`);
  client.close();
}
{
  const { client, db } = await freshDb("h02");
  await seedBase(db as never);
  const h = await (Actions.getHealth.handler as (c: never, a: never) => Promise<{ integrity: { auditAnchor: string } }>)(ctxFor(db), {});
  check("S15-H-02", "control: off mode + genesis-only log still bootstraps (auditAnchor anchored)",
    h.integrity.auditAnchor === "anchored", `anchor=${h.integrity.auditAnchor}`);
  client.close();
}

/* ================= G — the pre-mutation gate itself ================= */
{
  const { client, db } = await freshDb("g01");
  await seedBase(db as never);
  let ok = false;
  try { await assertAuditWritable(db as never); ok = true; } catch (e) { check("S15-G-01", false, `gate threw on healthy DB: ${(e as Error).message}`); }
  if (ok) check("S15-G-01", true, "gate passes on a healthy DB");
  client.close();
}
{
  const { client, db } = await freshDb("g02");
  await seedBase(db as never);
  const disarm = armCorruptAnchor("g02");
  try {
    await assertAuditWritable(db as never);
    check("S15-G-02", false, "gate passed with a corrupt armed anchor store");
  } catch (e) {
    check("S15-G-02", /anchor store unavailable/.test((e as Error).message), `gate refused: ${(e as Error).message.slice(0, 120)}`);
  } finally { disarm(); }
  client.close();
}
{
  const { client, db } = await freshDb("g03");
  await seedBase(db as never);
  // Break the chain with a wrong-hash row appended by direct SQL.
  const head = (await q(client, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0]!;
  await client.execute(`INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (${(head.seq as number) + 1}, 'x', 'tampered', 'account', 1, '', '{}', 'wrong-prev', 'wrong-hash', unixepoch('now')*1000)`);
  const broken = await verifyAuditChain(db as never);
  try {
    await assertAuditWritable(db as never);
    check("S15-G-03", false, `gate passed with a broken chain (brokenAt=${broken})`);
  } catch (e) {
    check("S15-G-03", broken !== null && /chain broken/.test((e as Error).message), `brokenAt=${broken} refused: ${(e as Error).message.slice(0, 100)}`);
  }
  client.close();
}
{
  const { client, db } = await freshDb("g04");
  await seedBase(db as never);
  await armSabotageTrigger(client);
  try {
    await assertAuditWritable(db as never);
    check("S15-G-04", false, "gate passed with a sabotaged audit INSERT (probe did not catch it)");
  } catch (e) {
    check("S15-G-04", e instanceof AuditWriteUnavailableError && /probe failed/.test((e as Error).message), `probe caught the sabotage: ${(e as Error).message.slice(0, 120)}`);
  }
  // Control: the same sabotage also breaks the real audit write.
  let threw = false;
  try { await writeAuditEvent(db as never, "system", "probe", "account", 1, null, {}); } catch { threw = true; }
  check("S15-G-04b", threw, "control: writeAuditEvent itself throws under the sabotage trigger");
  await disarmSabotageTrigger(client);
  let ok = false;
  try { await assertAuditWritable(db as never); ok = true; } catch { /* no-op */ }
  check("S15-G-05", ok, "gate passes again after the sabotage trigger is dropped");
  client.close();
}
{
  const { client, db } = await freshDb("g06");
  await seedBase(db as never);
  armProductionNoAnchor();
  try {
    await assertAuditWritable(db as never);
    check("S15-G-06", false, "gate passed in production mode with no anchor");
  } catch (e) {
    check("S15-G-06", /persistent audit anchor/.test((e as Error).message), `production no-anchor refused: ${(e as Error).message.slice(0, 110)}`);
  } finally { disarmProduction(); }
  client.close();
}
{
  // G-07: concurrent probes on one connection both pass — the probe
  // retries BEGIN contention with jittered backoff (same rule as
  // writeAuditEvent's seq allocation). Without the retry, the second
  // concurrent probe throws "cannot start a transaction within a
  // transaction" (0013a CC-01 / 0016 AT-01 regression).
  const { client, db } = await freshDb("g07");
  await seedBase(db as never);
  const [a, b] = await Promise.allSettled([assertAuditWritable(db as never), assertAuditWritable(db as never)]);
  check("S15-G-07", a.status === "fulfilled" && b.status === "fulfilled",
    `concurrent probes: ${a.status} / ${b.status}${b.status === "rejected" ? ` (${(b.reason as Error).message.slice(0, 90)})` : ""}`);
  client.close();
}

/* ================= A — owner actions: fail-closed, then audited ======== */
async function expectRefusedUnchanged(id: string, fn: () => Promise<unknown>, state: () => Promise<string>) {
  const before = await state();
  let threw = false; let msg = "";
  try { await fn(); } catch (e) { threw = true; msg = (e as Error).message; }
  const after = await state();
  check(id, threw && before === after, threw ? `refused (${msg.slice(0, 100)}), state unchanged` : `SUCCEEDED — mutation landed: before=${before} after=${after}`);
  return threw;
}
{
  // A-01/A-02 setKillSwitch (the §14 T2 B-02 proof case).
  // §17 Task B SUPERSEDES the §15 expectation for ENGAGE: engaging
  // the kill switch is Class 1 PROTECTIVE and must SUCCEED while the
  // audit service is down (flip first, audit best-effort + durable
  // outbox) — neither refused (§15) nor landed silently (B-02).
  // RELEASE still refuses under outage; see §17-B B-04.
  const { client, db } = await freshDb("a01");
  await seedBase(db as never);
  const ks = async () => String((await q(client, "SELECT kill_switch FROM account WHERE id=1"))[0]!.kill_switch);
  const outboxKill = async () => Number((await q(client, "SELECT COUNT(*) n FROM emergency_outbox WHERE action='kill_switch_engaged'"))[0]!.n);
  const disarm = armCorruptAnchor("a01");
  const res0 = await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-15t3-283" }) as { ok: boolean };
  check("S15-A-01", res0.ok === true && (await ks()) === "1" && (await auditCount(client, "kill_switch_engaged")) === 0 && (await outboxKill()) === 1,
    `§17-B: engage during outage succeeds with a durable outbox record (ok=${res0.ok} ks=${await ks()} auditRows=0 outbox=${await outboxKill()})`);
  disarm();
  // Release (healthy, audited), then re-engage (healthy, audited) —
  // the audit-first release/engage path is unchanged.
  await call(db, "setKillSwitch", { enabled: false, confirmed: true, expectedCurrent: true, reason: "s24 test update: confirmed kill-switch release", operationId: "s24-ks-15t3-289" });
  const res = await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-15t3-290" }) as { ok: boolean };
  const rows = await auditRows(client, "kill_switch_engaged");
  check("S15-A-02", res.ok === true && (await ks()) === "1" && rows.length === 1 && JSON.parse(String(rows[0]!.after_json)).enabled === true && JSON.parse(String(rows[0]!.before_json)).enabled === false,
    `ok=${res.ok} killSwitch=${await ks()} auditRows=${rows.length}`);
  client.close();
}
{
  // A-03/A-04 updateRiskSettings.
  const { client, db } = await freshDb("a03");
  await seedBase(db as never);
  const riskArgs = { dailyLossCapPct: 20, dailyLossCapUsd: 100, maxDrawdownPct: 9, maxDrawdownUsd: 45, maxLotPerTrade: 0.25, maxTotalLots: 0.75, maxOpenPositions: 3, maxTradesPerDay: 40, sizingMode: "risk_percent", sizingRiskPct: 11, volSizing: true, guardianVetoPct: 50, autoKill: true };
  const pct = async () => String((await q(client, "SELECT sizing_risk_pct FROM risk_settings WHERE id=1"))[0]!.sizing_risk_pct);
  const disarm = armCorruptAnchor("a03");
  await expectRefusedUnchanged("S15-A-03", () => call(db, "updateRiskSettings", riskArgs), pct);
  disarm();
  await call(db, "updateRiskSettings", riskArgs);
  check("S15-A-04", (await pct()) === "11" && (await auditCount(client, "risk_settings_updated")) === 1, `riskPct=${await pct()} auditRows=${await auditCount(client, "risk_settings_updated")}`);
  client.close();
}
{
  // A-05 setMemeKillSwitch under corrupt anchor.
  // §17 Task B SUPERSEDES the §15 refusal expectation for ENGAGE
  // (Class 1 PROTECTIVE — see S15-A-01). The flip lands and the
  // event enters the durable emergency outbox.
  const { client, db } = await freshDb("a05");
  await seedBase(db as never);
  const mks = async () => String((await q(client, "SELECT kill_switch FROM meme_account WHERE id=1"))[0]!.kill_switch);
  const outboxMemeKill = async () => Number((await q(client, "SELECT COUNT(*) n FROM emergency_outbox WHERE action='kill_switch_engaged' AND entity='meme_account'"))[0]!.n);
  const disarm = armCorruptAnchor("a05");
  const res0 = await call(db, "setMemeKillSwitch", { on: true, confirmed: true, expectedCurrent: false, reason: "s25 test update: confirmed meme kill-switch engage", operationId: "s25-15t3-a05-eng1" }) as { ok: boolean };
  check("S15-A-05", res0.ok === true && (await mks()) === "1" && (await outboxMemeKill()) === 1,
    `§17-B: meme engage during outage succeeds with a durable outbox record (ok=${res0.ok} mks=${await mks()} outbox=${await outboxMemeKill()})`);
  disarm();
  await call(db, "setMemeKillSwitch", { on: false, confirmed: true, expectedCurrent: true, reason: "s25 test update: confirmed meme kill-switch release", operationId: "s25-15t3-a05-rel1" });
  await call(db, "setMemeKillSwitch", { on: true, confirmed: true, expectedCurrent: false, reason: "s25 test update: confirmed meme kill-switch engage", operationId: "s25-15t3-a05-eng2" });
  check("S15-A-05b", (await mks()) === "1" && (await auditCount(client, "kill_switch_engaged")) === 1, `memeKillSwitch=${await mks()}`);
  client.close();
}
{
  // A-06/A-07 setExecutionPermission (audit-first already; gate added).
  const { client, db } = await freshDb("a06");
  await seedBase(db as never);
  const perm = async () => String((await q(client, "SELECT enabled FROM execution_permissions WHERE `key`='rules_only'"))[0]?.enabled ?? "missing");
  const flag = async () => String((await q(client, "SELECT flag FROM permission_permit"))[0]!.flag);
  const disarm = armCorruptAnchor("a06");
  await expectRefusedUnchanged("S15-A-06", () => call(db, "setExecutionPermission", { key: "rules_only", enabled: true, reason: "s15 test" }), perm);
  check("S15-A-06b", (await flag()) === "0", `permit back at rest after refused change (flag=${await flag()})`);
  disarm();
  const res = await call(db, "setExecutionPermission", { key: "rules_only", enabled: true, reason: "s15 test enable" }) as { ok: boolean };
  const state = await verifyPermissionState(db as never);
  check("S15-A-07", res.ok === true && (await perm()) === "1" && (await flag()) === "0" && state.ok === true,
    `enabled=${await perm()} flag=${await flag()} replayOk=${state.ok}`);
  client.close();
}
{
  // A-08/A-09 resetCircuitBreaker via recordBreakerReset's gate.
  const { client, db } = await freshDb("a08");
  await seedBase(db as never);
  const resetArgs = { scope: "asset", server: "forex", asset: "EUR/USD", reason: "s15 test reset reason", defectNotConfirmedAcknowledged: true, evidenceReviewed: true, evidenceSummary: "s15" };
  const resets = async () => String((await q(client, "SELECT COUNT(*) n FROM breaker_resets"))[0]!.n);
  const disarm = armCorruptAnchor("a08");
  await expectRefusedUnchanged("S15-A-08", () => call(db, "resetCircuitBreaker", resetArgs), resets);
  disarm();
  const res = await call(db, "resetCircuitBreaker", resetArgs) as { ok: boolean };
  check("S15-A-09", res.ok === true && (await resets()) === "1" && (await auditCount(client, "breaker_reset")) === 1, `ok=${res.ok} resets=${await resets()}`);
  client.close();
}
{
  // A-10/A-11 setAgentCredentialRef (clears nothing here, but the ref
  // change itself must not land unaudited).
  const { client, db } = await freshDb("a10");
  await seedBase(db as never);
  const ref = async () => String((await q(client, "SELECT credential_ref FROM agents WHERE id=1"))[0]!.credential_ref ?? "null");
  const disarm = armCorruptAnchor("a10");
  await expectRefusedUnchanged("S15-A-10", () => call(db, "setAgentCredentialRef", { id: 1, credentialRef: "vault://forex/nvidia-main" }), ref);
  disarm();
  await call(db, "setAgentCredentialRef", { id: 1, credentialRef: "vault://forex/nvidia-main" });
  const rows = await auditRows(client, "agent_credential_ref_set");
  check("S15-A-11", (await ref()) === "vault://forex/nvidia-main" && rows.length === 1 && !String(rows[0]!.after_json).includes("nvidia-main"),
    `ref=${await ref()} auditRows=${rows.length} (masked: no secret in the audit row)`);
  client.close();
}

{
  // A-12/A-13 endPaperTrial (trial row seeded directly — starting a
  // trial would fetch the live market, which this suite never does).
  const { client, db } = await freshDb("a12");
  await seedBase(db as never);
  await client.execute("INSERT INTO paper_trials (label, status, weeks, started_at, ends_at, start_balance, start_equity, start_closed_trades, verdict, created_at) VALUES ('s15 trial', 'active', 4, unixepoch('now')*1000, unixepoch('now')*1000 + 2419200000, 500, 500, 0, '', unixepoch('now')*1000)");
  const status = async () => String((await q(client, "SELECT status FROM paper_trials WHERE id=1"))[0]!.status);
  const disarm = armCorruptAnchor("a12");
  await expectRefusedUnchanged("S15-A-12", () => call(db, "endPaperTrial", {}), status);
  disarm();
  await call(db, "endPaperTrial", {});
  check("S15-A-13", (await status()) === "failed" && (await auditCount(client, "trial_ended_early")) === 1, `status=${await status()} auditRows=${await auditCount(client, "trial_ended_early")}`);
  client.close();
}
{
  // A-14/A-15 finalizeTrial on a completed trial (endsAt in the past).
  const { client, db } = await freshDb("a14");
  await seedBase(db as never);
  await client.execute("INSERT INTO paper_trials (label, status, weeks, started_at, ends_at, start_balance, start_equity, start_closed_trades, verdict, created_at) VALUES ('s15 completed', 'active', 4, unixepoch('now')*1000 - 2419200000, unixepoch('now')*1000 - 1000, 500, 500, 0, '', unixepoch('now')*1000)");
  const status = async () => String((await q(client, "SELECT status FROM paper_trials WHERE id=1"))[0]!.status);
  const disarm = armCorruptAnchor("a14");
  await expectRefusedUnchanged("S15-A-14", () => call(db, "finalizeTrial", { server: "forex" }), status);
  disarm();
  const res = await call(db, "finalizeTrial", { server: "forex" }) as { finalized: boolean; status: string };
  check("S15-A-15", res.finalized === true && (await status()) !== "active" && (await auditCount(client, "trial_finalized")) === 1,
    `finalized=${res.finalized} status=${await status()} auditRows=${await auditCount(client, "trial_finalized")}`);
  client.close();
}
{
  // A-16/A-17 resetAccount: corrupt store aborts before any delete;
  // healthy reset writes archive AND completion events.
  const { client, db } = await freshDb("a16");
  await seedBase(db as never);
  await openFx(db as never, "a16");
  const pos = async () => String((await q(client, "SELECT COUNT(*) n FROM positions"))[0]!.n);
  const disarm = armCorruptAnchor("a16");
  await expectRefusedUnchanged("S15-A-16", () => call(db, "resetAccount", { startingBalance: 500 }), pos);
  check("S15-A-16b", (await auditCount(client, "account_reset_archived")) === 0, "no archive event for the refused reset");
  disarm();
  await call(db, "resetAccount", { startingBalance: 500 });
  check("S15-A-17", (await pos()) === "0" && (await auditCount(client, "account_reset_archived")) === 1 && (await auditCount(client, "account_reset_completed")) === 1,
    `positions=${await pos()} archive=${await auditCount(client, "account_reset_archived")} completed=${await auditCount(client, "account_reset_completed")}`);
  client.close();
}
{
  // A-18/A-19 clearLogs.
  const { client, db } = await freshDb("a18");
  await seedBase(db as never);
  await db.insert(schema.logs).values({ agentName: "SYSTEM", level: "info", message: "s15 log row" });
  const logs = async () => String((await q(client, "SELECT COUNT(*) n FROM logs"))[0]!.n);
  const disarm = armCorruptAnchor("a18");
  await expectRefusedUnchanged("S15-A-18", () => call(db, "clearLogs", {}), logs);
  disarm();
  await call(db, "clearLogs", {});
  check("S15-A-19", (await logs()) === "1" && (await auditCount(client, "logs_archived")) === 1, `logs after clear=${await logs()} (only the Terminal-cleared row) archiveEvents=1`);
  client.close();
}
{
  // A-20/A-21 broker execution on/off is now audited (audit-first).
  const { client, db } = await freshDb("a20");
  await seedBase(db as never);
  await client.execute("INSERT INTO broker_connections (id, broker, platform, plan, account_size, server, login, password, credential_ref, ea_addon_confirmed, mode, execution_enabled, bridge_key, safe_risk_pct, daily_guard_pct, max_drawdown_guard_pct, max_lot_per_trade, verified_at, last_heartbeat_at, live_balance, live_equity, day_start_equity, peak_equity) VALUES (1, 'FundedNext', 'MT5', 'stellar_2step', 15000, 'test.mt5', '12345', '', NULL, 1, 'read_only', 0, 'k-test', 1, 4, 8, 0.5, unixepoch('now')*1000, unixepoch('now')*1000, 15000, 15000, 15000, 15000)");
  const mode = async () => String((await q(client, "SELECT mode FROM broker_connections WHERE id=1"))[0]!.mode);
  const en = await call(db, "setBrokerExecution", { enabled: true, confirm: true }) as { ok: boolean; mode: string };
  check("S15-A-20", en.ok === true && en.mode === "live" && (await mode()) === "live" && (await auditCount(client, "broker_execution_enabled")) === 1,
    `mode=${await mode()} enabledEvents=${await auditCount(client, "broker_execution_enabled")}`);
  const disarm = armCorruptAnchor("a20");
  await expectRefusedUnchanged("S15-A-21", () => call(db, "setBrokerExecution", { enabled: false }), mode);
  check("S15-A-21b", (await auditCount(client, "broker_execution_disabled")) === 0, "no disabled audit row for the refused disable");
  disarm();
  await call(db, "setBrokerExecution", { enabled: false });
  check("S15-A-21c", (await mode()) === "read_only" && (await auditCount(client, "broker_execution_disabled")) === 1, `mode=${await mode()}`);
  client.close();
}
{
  // A-22 saveBrokerConnection refused under corrupt anchor.
  const { client, db } = await freshDb("a22");
  await seedBase(db as never);
  const conn = async () => String((await q(client, "SELECT COUNT(*) n FROM broker_connections"))[0]!.n);
  const saveArgs = { plan: "stellar_2step", accountSize: 15000, server: "s15.mt5", login: "999", password: "pw", eaAddonConfirmed: false, safeRiskPct: 1, dailyGuardPct: 4, maxDrawdownGuardPct: 8, maxLotPerTrade: 0.5 };
  const disarm = armCorruptAnchor("a22");
  await expectRefusedUnchanged("S15-A-22", () => call(db, "saveBrokerConnection", saveArgs), conn);
  check("S15-A-22b", (await auditCount(client, "broker_key_revealed")) === 0, "no broker_key_revealed row for the refused save");
  disarm();
  const res = await call(db, "saveBrokerConnection", saveArgs) as { ok: boolean; bridgeKeySet: boolean };
  // §17 Task A — COORDINATOR UPDATE 2026-12-10: the old A-22c asserted the
  // vulnerable behaviour (saveBrokerConnection RETURNED the full bridge key).
  // Task A closed F-16F-04: save now returns ok/bridgeKeySet only; the key is
  // disclosed solely via the audited owner-human revealBridgeKey (17A-P3,
  // 12A-13b prove the same). The save itself still writes one
  // broker_connection_saved audit row.
  check("S15-A-22c", res.ok === true && !("bridgeKey" in res) && res.bridgeKeySet === true && (await conn()) === "1" && (await auditCount(client, "broker_connection_saved")) === 1,
    `saved=${await conn()} keyReturned=${"bridgeKey" in res} bridgeKeySet=${res.bridgeKeySet}`);
  const revealed = await call(db, "revealBridgeKey", {}) as { bridgeKey: string };
  check("S15-A-22c2", typeof revealed.bridgeKey === "string" && revealed.bridgeKey.length === 48 && (await auditCount(client, "broker_key_revealed")) === 1,
    `revealed len=${revealed?.bridgeKey?.length ?? 0} revealAudited=${await auditCount(client, "broker_key_revealed")}`);
  client.close();
}
{
  // A-23/A-24 agent status + create refused under corrupt anchor.
  const { client, db } = await freshDb("a23");
  await seedBase(db as never);
  const st = async () => String((await q(client, "SELECT status FROM agents WHERE id=1"))[0]!.status);
  const disarm = armCorruptAnchor("a23");
  await expectRefusedUnchanged("S15-A-23", () => call(db, "setAgentStatus", { id: 1, status: "running" }), st);
  disarm();
  await call(db, "setAgentStatus", { id: 1, status: "running" });
  check("S15-A-23b", (await st()) === "running" && (await auditCount(client, "agent_status_changed")) === 1, `status=${await st()}`);
  const disarm2 = armCorruptAnchor("a23b");
  const agents = async () => String((await q(client, "SELECT COUNT(*) n FROM agents"))[0]!.n);
  const createArgs = { name: "S15New", description: "t", endpointUrl: "", apiKey: "", modelName: "m", strategy: "trend", pairs: ["EUR/USD"], timeframe: "M15", riskPercent: 10, lotSize: 0.1, maxPositions: 3, stopLossPips: 30, takeProfitPips: 60 };
  await expectRefusedUnchanged("S15-A-24", () => call(db, "createAgent", createArgs), agents);
  disarm2();
  await call(db, "createAgent", createArgs);
  check("S15-A-24b", (await agents()) === "2" && (await auditCount(client, "agent_created")) === 1, `agents=${await agents()}`);
  client.close();
}
{
  // A-25/A-26 applyRiskRaise: corrupt store refuses before any row
  // changes; healthy apply lands with exactly one audit row, and a
  // re-apply is a no-op that writes no second row.
  const { client, db } = await freshDb("a25");
  await seedBase(db as never);
  const pct = async () => String((await q(client, "SELECT sizing_risk_pct FROM risk_settings WHERE id=1"))[0]!.sizing_risk_pct);
  const disarm = armCorruptAnchor("a25");
  await expectRefusedUnchanged("S15-A-25", () => call(db, "applyRiskRaise", {}), pct);
  disarm();
  const res = await call(db, "applyRiskRaise", {}) as { alreadyApplied: boolean };
  check("S15-A-26", res.alreadyApplied === false && (await pct()) === "12.5" && (await auditCount(client, "risk_raise_applied")) === 1,
    `riskPct=${await pct()} auditRows=${await auditCount(client, "risk_raise_applied")}`);
  const res2 = await call(db, "applyRiskRaise", {}) as { alreadyApplied: boolean };
  check("S15-A-26b", res2.alreadyApplied === true && (await auditCount(client, "risk_raise_applied")) === 1, "re-apply is a no-op with no second audit row");
  client.close();
}
{
  // A-27 production mode, no anchor: setKillSwitch ENGAGE (B-02, the
  // original proof case).
  // §17 Task B SUPERSEDES the §15 refusal expectation for ENGAGE:
  // engaging is Class 1 PROTECTIVE and must succeed even with no
  // anchor established (flip first, event to the durable outbox).
  // RELEASE still refuses; see §17-B B-04.
  const { client, db } = await freshDb("a27");
  await seedBase(db as never);
  const ks = async () => String((await q(client, "SELECT kill_switch FROM account WHERE id=1"))[0]!.kill_switch);
  armProductionNoAnchor();
  let res0: { ok: boolean } = { ok: false };
  try {
    res0 = await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-15t3-520" }) as { ok: boolean };
  } finally { disarmProduction(); }
  check("S15-A-27", res0.ok === true && (await ks()) === "1" && (await auditCount(client, "kill_switch_engaged")) === 0 && Number((await q(client, "SELECT COUNT(*) n FROM emergency_outbox WHERE action='kill_switch_engaged'"))[0]!.n) === 1,
    `§17-B: production no-anchor engage succeeds with a durable outbox record (ok=${res0.ok} ks=${await ks()} auditRows=0 outbox=1)`);
  client.close();
}

/* ================= S — settlement half-commit (R-2) ================= */
{
  const { client, db } = await freshDb("s01");
  await seedBase(db as never);
  const posId = await openFx(db as never, "s01");
  const state = async () => {
    const p = (await q(client, "SELECT status FROM positions WHERE id=?", [posId]))[0]!;
    const b = (await q(client, "SELECT balance FROM account WHERE id=1"))[0]!;
    return `${p.status}/${b.balance}`;
  };
  const disarm = armCorruptAnchor("s01");
  const res0 = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", posId, 1.095, "test exit", "s01-settle");
  const after = await state();
  check("S15-S-01", res0.ok === true && (res0 as { auditOutboxed?: boolean }).auditOutboxed === true && after === "closed/600",
    `§17-B SUPERSEDES §15 R-2: settlement is Class 1 PROTECTIVE — it closes during an audit outage with its event in the durable outbox, not refused (state=${after} auditOutboxed=${(res0 as { auditOutboxed?: boolean }).auditOutboxed})`);
  check("S15-S-01b", (await auditCount(client, "position_settled")) === 0 && Number((await q(client, "SELECT COUNT(*) n FROM emergency_outbox WHERE action='position_settled' AND status='pending'"))[0]!.n) === 1,
    "no position_settled audit row yet; exactly 1 pending outbox event");
  disarm();
  const res = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", posId, 1.095, "test exit", "s01-settle");
  check("S15-S-02", res.ok === true && (res as { replayed?: boolean }).replayed === true && (await state()) === "closed/600",
    `replay of the same settlement id returns the original, no double credit (state=${await state()})`);
  const rec = await reconcileEmergencyOutbox(db as never);
  check("S15-S-02b", rec.reconciled === 1 && (await auditCount(client, "position_settled")) === 1,
    `outbox reconciled after the outage (reconciled=${rec.reconciled}, auditRows=${await auditCount(client, "position_settled")})`);
  client.close();
}
{
  // S-03: sabotage INSERT trigger — the gate's probe catches it before
  // the settlement batch runs.
  // §17 Task B SUPERSEDES the §15 R-2 refusal here: settlement is
  // Class 1 PROTECTIVE, so a sabotaged audit insert no longer blocks
  // the close — the settlement lands and the event is outboxed.
  const { client, db } = await freshDb("s03");
  await seedBase(db as never);
  const posId = await openFx(db as never, "s03");
  await armSabotageTrigger(client);
  const res0 = await settlePosition({ db: () => db as never, viewer: SCHEDULE } as never, "forex", posId, 1.095, "test exit", "s03-settle");
  const st = String((await q(client, "SELECT status FROM positions WHERE id=?", [posId]))[0]!.status);
  check("S15-S-03", res0.ok === true && (res0 as { auditOutboxed?: boolean }).auditOutboxed === true && st === "closed" && (await auditCount(client, "position_settled")) === 0 && Number((await q(client, "SELECT COUNT(*) n FROM emergency_outbox WHERE action='position_settled' AND status='pending'"))[0]!.n) === 1,
    `§17-B: sabotaged audit insert no longer blocks the protective close — settlement landed, event outboxed (status=${st})`);
  await disarmSabotageTrigger(client);
  client.close();
}

/* ================= E — entry rejections stay clean (R-3) ============= */
{
  const { client, db } = await freshDb("e01");
  await seedBase(db as never);
  // Business rejection (kill switch engaged): clean {ok:false}, audited.
  await call(db, "setKillSwitch", { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-15t3-576" });
  const ctx = { db: () => db as never, viewer: OWNER_HUMAN };
  const r = await executeEntry(ctx as never, {
    server: "forex", decisionId: null, idempotencyKey: "e01-entry", origin: "manual",
    asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
    lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091,
    price: fxQuote("EUR/USD", 1.085), provenance: "ai",
  });
  check("S15-E-01", r.ok === false && /kill switch/.test(r.reason) && (await auditCount(client, "execution_rejected")) === 1,
    `clean rejection: ok=${r.ok} reason=${r.reason.slice(0, 60)} audited=${await auditCount(client, "execution_rejected")}`);
  client.close();
}
{
  // Audit outage: the entry is cleanly refused BEFORE any write — an
  // outage is not a business rejection, but executeEntry returns result
  // objects (a throw would crash the council/tick), so the refusal
  // surfaces as {ok:false} with an audit reason and zero side effects.
  const { client, db } = await freshDb("e02");
  await seedBase(db as never);
  const disarm = armCorruptAnchor("e02");
  const r = await executeEntry({ db: () => db as never, viewer: OWNER_HUMAN } as never, {
    server: "forex", decisionId: null, idempotencyKey: "e02-entry", origin: "manual",
    asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
    lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091,
    price: fxQuote("EUR/USD", 1.085), provenance: "ai",
  });
  const reqs = Number((await q(client, "SELECT COUNT(*) n FROM execution_requests"))[0]!.n);
  const pos = Number((await q(client, "SELECT COUNT(*) n FROM positions"))[0]!.n);
  check("S15-E-02", r.ok === false && /audit unavailable/.test(r.reason) && reqs === 0 && pos === 0, `audit outage cleanly refuses before any write (ok=${r.ok} requests=${reqs} positions=${pos}): ${r.reason.slice(0, 90)}`);
  disarm();
  client.close();
}
{
  // E-03: replay-first — a broken chain blocks FRESH entries but must
  // not destroy already-committed outcomes: the committed-key replay
  // still returns the original position (read-only pre-lookup, before
  // the gate), while a fresh key is refused with the chain code in the
  // reason (13C-21 / s14-t4 GB matrix).
  const { client, db } = await freshDb("e03");
  await seedBase(db as never);
  const posId = await openFx(db as never, "e03");
  const head = (await q(client, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0]!;
  await client.execute(`INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (${(head.seq as number) + 1}, 'x', 'tampered', 'account', 1, '', '{}', 'wrong-prev', 'wrong-hash', unixepoch('now')*1000)`);
  const entryArgs = {
    server: "forex" as const, decisionId: null, origin: "manual" as const,
    asset: "EUR/USD", direction: "buy" as const, agentId: 1, agentName: "Jarvis",
    lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091,
    price: fxQuote("EUR/USD", 1.085), provenance: "ai" as const,
  };
  const replay = await executeEntry({ db: () => db as never, viewer: OWNER_HUMAN } as never, { ...entryArgs, idempotencyKey: "e03-entry" });
  const fresh = await executeEntry({ db: () => db as never, viewer: OWNER_HUMAN } as never, { ...entryArgs, idempotencyKey: "e03-fresh" });
  check("S15-E-03", replay.ok === true && (replay as { replayed: boolean }).replayed === true && (replay as { positionId: number }).positionId === posId,
    `committed-key replay still returns the original (replayed=${(replay as { replayed: boolean }).replayed} positionId=${(replay as { positionId: number }).positionId})`);
  check("S15-E-03b", fresh.ok === false && /audit-chain-broken/.test(fresh.reason),
    `fresh entry on the broken chain refused with the code in the reason: ${fresh.reason.slice(0, 90)}`);
  client.close();
}

/* ================= R — startup recovery is wired (R-4) ================ */
{
  const { client, db } = await freshDb("r01");
  await seedBase(db as never);
  const ctx = { db: () => db as never };
  // Pending request whose position DID commit (crash between insert
  // and finalisation): recovery links it, audit-first.
  await client.execute("INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES (1,'Jarvis','EUR/USD','buy',0.1,1.085,'open','r01-linked','manual', unixepoch('now')*1000)");
  const posId = Number((await q(client, "SELECT id FROM positions WHERE idempotency_key='r01-linked'"))[0]!.id);
  await client.execute("INSERT INTO execution_requests (idempotency_key, server, decision_id, asset, direction, origin, status, created_at, updated_at) VALUES ('r01-linked', 'forex', NULL, 'EUR/USD', 'buy', 'manual', 'pending', unixepoch('now')*1000, unixepoch('now')*1000)");
  // Pending request that never executed, no candidates: abandoned.
  await client.execute("INSERT INTO execution_requests (idempotency_key, server, decision_id, asset, direction, origin, status, created_at, updated_at) VALUES ('r01-ghost', 'forex', NULL, 'USD/JPY', 'buy', 'manual', 'pending', unixepoch('now')*1000, unixepoch('now')*1000)");
  const res = await recoverPendingExecutions(ctx as never);
  const linked = (await q(client, "SELECT status, position_id FROM execution_requests WHERE idempotency_key='r01-linked'"))[0]!;
  const ghost = (await q(client, "SELECT status FROM execution_requests WHERE idempotency_key='r01-ghost'"))[0]!;
  check("S15-R-01", res.linked === 1 && res.abandoned === 1 && linked.status === "committed" && linked.position_id === posId && ghost.status === "rejected",
    `linked=${res.linked} abandoned=${res.abandoned}`);
  check("S15-R-01b", (await auditCount(client, "execution_recovered_linked")) === 1 && (await auditCount(client, "execution_recovered_abandoned")) === 1,
    "both recovery outcomes have audit-first events");
  client.close();
}
{
  // Ambiguous: same-asset open position exists -> blocked, stays pending.
  const { client, db } = await freshDb("r02");
  await seedBase(db as never);
  const ctx = { db: () => db as never };
  await client.execute("INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES (1,'Jarvis','GBP/USD','buy',0.1,1.30,'open','r02-other','manual', unixepoch('now')*1000)");
  await client.execute("INSERT INTO execution_requests (idempotency_key, server, decision_id, asset, direction, origin, status, created_at, updated_at) VALUES ('r02-ambig', 'forex', NULL, 'GBP/USD', 'buy', 'manual', 'pending', unixepoch('now')*1000, unixepoch('now')*1000)");
  const res = await recoverPendingExecutions(ctx as never);
  const row = (await q(client, "SELECT status FROM execution_requests WHERE idempotency_key='r02-ambig'"))[0]!;
  check("S15-R-02", res.blocked === 1 && row.status === "pending" && (await auditCount(client, "recovery_blocked_unresolved")) === 1,
    `blocked=${res.blocked} status=${row.status}`);
  client.close();
}
{
  // Recovery refuses (nothing mutates) when the audit write cannot land.
  const { client, db } = await freshDb("r03");
  await seedBase(db as never);
  await client.execute("INSERT INTO execution_requests (idempotency_key, server, decision_id, asset, direction, origin, status, created_at, updated_at) VALUES ('r03-ghost', 'forex', NULL, 'USD/JPY', 'buy', 'manual', 'pending', unixepoch('now')*1000, unixepoch('now')*1000)");
  const disarm = armCorruptAnchor("r03");
  let threw = false;
  try { await recoverPendingExecutions({ db: () => db as never } as never); } catch { threw = true; }
  const row = (await q(client, "SELECT status FROM execution_requests WHERE idempotency_key='r03-ghost'"))[0]!;
  check("S15-R-03", threw === true && row.status === "pending", `recovery refused under audit outage, request still pending (threw=${threw})`);
  disarm();
  client.close();
}
{
  // Once-per-process latch.
  const { client, db } = await freshDb("r04");
  await seedBase(db as never);
  resetStartupRecovery();
  const ctx = { db: () => db as never };
  const first = await runStartupRecoveryOnce(ctx as never);
  const second = await runStartupRecoveryOnce(ctx as never);
  check("S15-R-04", first.ran === true && second.ran === false, `first ran=${first.ran}, second ran=${second.ran}`);
  resetStartupRecovery();
  const third = await runStartupRecoveryOnce(ctx as never);
  check("S15-R-04b", third.ran === true, "resetStartupRecovery re-arms the once-per-process latch (test seam)");
  client.close();
}
{
  // Wiring: both tick actions call runStartupRecoveryOnce (source
  // check), and a real tickEngine reconciles a pending request even
  // though the market fetch is stubbed to throw.
  const actionsText = readFileSync(new URL("../server/src/actions.ts", import.meta.url).pathname, "utf8");
  const tickMemeCalls = /tickMeme: defineAction\(\{[\s\S]*?runStartupRecoveryOnce\(ctx\)/.test(actionsText);
  const tickEngineCalls = /tickEngine: defineAction\(\{[\s\S]*?runStartupRecoveryOnce\(ctx\)/.test(actionsText);
  check("S15-R-05", tickMemeCalls && tickEngineCalls, `tickMeme calls recovery: ${tickMemeCalls}; tickEngine calls recovery: ${tickEngineCalls}`);
  const { client, db } = await freshDb("r05");
  await seedBase(db as never);
  await client.execute("INSERT INTO execution_requests (idempotency_key, server, decision_id, asset, direction, origin, status, created_at, updated_at) VALUES ('r05-ghost', 'forex', NULL, 'USD/JPY', 'buy', 'manual', 'pending', unixepoch('now')*1000, unixepoch('now')*1000)");
  resetStartupRecovery();
  try {
    await (Actions.tickEngine.handler as (c: never, a: never) => Promise<unknown>)(ctxFor(db, SCHEDULE), {});
  } catch (e) {
    // The stubbed fetch may or may not fail the tick after recovery;
    // recovery runs before the market fetch either way.
    console.log(`  (tickEngine threw after recovery, as allowed: ${(e as Error).message.slice(0, 80)})`);
  }
  const row = (await q(client, "SELECT status FROM execution_requests WHERE idempotency_key='r05-ghost'"))[0]!;
  check("S15-R-05b", row.status === "rejected" && (await auditCount(client, "execution_recovered_abandoned")) === 1,
    `tick reconciled the pending request (status=${row.status})`);
  resetStartupRecovery();
  client.close();
}

/* ================= P — stuck permission permit (R-14-06) ============= */
{
  const { client, db } = await freshDb("p01");
  await seedBase(db as never);
  // Stuck permit, replay agrees (rules_only seeded disabled, no
  // permission events yet): getHealth must surface it.
  await client.execute("UPDATE permission_permit SET flag=1");
  const h = await (Actions.getHealth.handler as (c: never, a: never) => Promise<{ integrity: { permissionsOk: boolean; permissionDetail: string | null } }>)(ctxFor(db), {});
  check("S15-P-01", h.integrity.permissionsOk === false && String(h.integrity.permissionDetail ?? "").includes("permission_permit"),
    `getHealth flags the stuck permit: ok=${h.integrity.permissionsOk} detail=${String(h.integrity.permissionDetail ?? "").slice(0, 110)}`);
  const res = await call(db, "resetPermissionPermit", { reason: "s15 test heal of a crash-stuck permit" }) as { ok: boolean; flagBefore?: number };
  const flag = Number((await q(client, "SELECT flag FROM permission_permit"))[0]!.flag);
  const state = await verifyPermissionState(db as never);
  check("S15-P-02", res.ok === true && res.flagBefore === 1 && flag === 0 && state.ok === true && (await auditCount(client, "permission_permit_reset")) === 1,
    `healed: ok=${res.ok} flagBefore=${res.flagBefore} flag=${flag} replayOk=${state.ok}`);
  // A permission change works after the heal.
  await call(db, "setExecutionPermission", { key: "rules_only", enabled: true, reason: "s15 post-heal change" });
  const perm = String((await q(client, "SELECT enabled FROM execution_permissions WHERE `key`='rules_only'"))[0]!.enabled);
  check("S15-P-02b", perm === "1" && (await verifyPermissionState(db as never)).ok === true, `post-heal setExecutionPermission works (enabled=${perm})`);
  client.close();
}
{
  // Heal refuses when the permit is already at rest.
  const { client, db } = await freshDb("p03");
  await seedBase(db as never);
  const res = await call(db, "resetPermissionPermit", { reason: "s15 nothing stuck" }) as { ok: boolean; reason?: string };
  check("S15-P-03", res.ok === false && /already at rest/.test(res.reason ?? ""), `refused: ${res.reason?.slice(0, 90)}`);
  client.close();
}
{
  // Heal refuses when the replay disagrees (stuck permit + flipped row
  // = evidence of tampering, not a crash). The flip is staged by
  // dropping the guard trigger, flipping, and restoring it.
  const { client, db } = await freshDb("p04");
  await seedBase(db as never);
  await client.execute("UPDATE permission_permit SET flag=1");
  await client.execute("DROP TRIGGER perm_g_upd");
  await client.execute("UPDATE execution_permissions SET enabled=1 WHERE `key`='rules_only'");
  const mig24 = readFileSync(MIG_DIR + "0024_remediation_permission_authority.sql", "utf8");
  const trig = mig24.split("--> statement-breakpoint").map((s) => s.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim()).find((s) => s.startsWith("CREATE TRIGGER") && s.includes("`perm_g_upd`"))!;
  await client.execute(trig);
  const state = await verifyPermissionState(db as never);
  const res = await call(db, "resetPermissionPermit", { reason: "s15 heal attempt on a mismatched state" }) as { ok: boolean; reason?: string };
  const flag = Number((await q(client, "SELECT flag FROM permission_permit"))[0]!.flag);
  check("S15-P-04", state.ok === false && res.ok === false && /disagrees/.test(res.reason ?? "") && flag === 1,
    `mismatch present (ok=${state.ok}); heal refused, flag stays 1: ${(res.reason ?? "").slice(0, 90)}`);
  client.close();
}
{
  // Heal refuses while a permission change may still be in flight
  // (latest event < 60s old) — via the action; the helper with an
  // aged clock shows the same state is healable.
  const { client, db } = await freshDb("p05");
  await seedBase(db as never);
  await call(db, "setExecutionPermission", { key: "rules_only", enabled: true, reason: "s15 fresh change" });
  await client.execute("UPDATE permission_permit SET flag=1");
  const res = await call(db, "resetPermissionPermit", { reason: "s15 too-soon heal" }) as { ok: boolean; reason?: string };
  check("S15-P-05", res.ok === false && /in flight/.test(res.reason ?? ""), `too-soon heal refused: ${(res.reason ?? "").slice(0, 100)}`);
  const aged = await healStuckPermissionPermit(db as never, "owner", "s15 aged heal", { nowMs: Date.now() + 61_000 });
  check("S15-P-05b", aged.ok === true && Number((await q(client, "SELECT flag FROM permission_permit"))[0]!.flag) === 0,
    "the same stuck permit heals once the latest event is older than 60s (helper with aged clock)");
  client.close();
}

/* ================= C/K — reset completion + account row (R-14-04/05) == */
{
  // C-01: real resetAccount writes the completion event; full
  // integrity stays ok and entries stay open.
  const { client, db } = await freshDb("c01");
  await seedBase(db as never);
  await openFx(db as never, "c01");
  await call(db, "resetAccount", { startingBalance: 500 });
  const r = await verifyFullIntegrity(db as never);
  check("S15-C-01", (await auditCount(client, "account_reset_completed")) === 1 && r.ok === true,
    `completed event present; integrity ok=${r.ok}`);
  client.close();
}
{
  // C-02: phantom archive (real shape, counts matching live tables, no
  // completion) is critical reset-incomplete and blocks entries.
  const { client, db } = await freshDb("c02");
  await seedBase(db as never);
  await openFx(db as never, "c02");
  const cnt = async (t: string) => Number((await q(client, `SELECT COUNT(*) n FROM ${t}`))[0]!.n);
  const counts = { positions: await cnt("positions"), openPositions: 1, logs: await cnt("logs"), equitySnapshots: await cnt("equity_snapshots"), agentLessons: await cnt("agent_lessons") };
  await writeAuditEvent(db as never, "owner", "account_reset_archived", "account", null, null, { counts, archiveHash: "c02", balanceBefore: 500, startingBalanceBefore: 500, startingBalanceAfter: 500 });
  const r = await verifyFullIntegrity(db as never);
  const entry = await executeEntry({ db: () => db as never, viewer: OWNER_HUMAN } as never, {
    server: "forex", decisionId: null, idempotencyKey: "c02-attempt", origin: "manual",
    asset: "USD/JPY", direction: "buy", agentId: 1, agentName: "Jarvis",
    lotSize: 0.1, entryPrice: 150, stopLoss: 149.7, takeProfit: 150.6,
    price: fxQuote("USD/JPY", 150), provenance: "ai",
  });
  check("S15-C-02", r.discrepancies.some((d) => d.code === "reset-incomplete" && d.severity === "critical") && entry.ok === false,
    `phantom reset detected critical; fresh entry blocked (ok=${entry.ok})`);
  client.close();
}
{
  // C-03: archive + a LATER completion event does not flag (the
  // completion suppresses the detector), even with matching counts.
  const { client, db } = await freshDb("c03");
  await seedBase(db as never);
  await openFx(db as never, "c03");
  const cnt = async (t: string) => Number((await q(client, `SELECT COUNT(*) n FROM ${t}`))[0]!.n);
  const counts = { positions: await cnt("positions"), openPositions: 1, logs: await cnt("logs"), equitySnapshots: await cnt("equity_snapshots"), agentLessons: await cnt("agent_lessons") };
  await writeAuditEvent(db as never, "owner", "account_reset_archived", "account", null, null, { counts, archiveHash: "c03", balanceBefore: 500, startingBalanceBefore: 500, startingBalanceAfter: 500 });
  await writeAuditEvent(db as never, "owner", "account_reset_completed", "account", 1, null, { balanceAfter: 500, startingBalanceAfter: 500 });
  const r = await verifyResetCompletion(db as never);
  check("S15-C-03", r.discrepancies.length === 0, "archive with a later completion event is not flagged");
  client.close();
}
{
  // C-04: pre-§15 completed reset (archive, no completion event, but
  // the tables were actually emptied) does NOT flag — counts differ.
  const { client, db } = await freshDb("c04");
  await seedBase(db as never);
  await openFx(db as never, "c04");
  await writeAuditEvent(db as never, "owner", "account_reset_archived", "account", null, null, { counts: { positions: 1, openPositions: 1, logs: 0, equitySnapshots: 0, agentLessons: 0 }, archiveHash: "c04", balanceBefore: 500, startingBalanceBefore: 500, startingBalanceAfter: 500 });
  await client.execute("DELETE FROM positions");
  const r = await verifyResetCompletion(db as never);
  check("S15-C-04", r.discrepancies.length === 0, "archive whose counts no longer match the (emptied) tables is not flagged — no false positive on old completed resets");
  client.close();
}
{
  // K-01: missing account row WITH activity is critical and blocks entries.
  const { client, db } = await freshDb("k01");
  await seedBase(db as never);
  await openFx(db as never, "k01");
  await client.execute("DELETE FROM account WHERE id=1");
  const r = await verifyFullIntegrity(db as never);
  const entry = await executeEntry({ db: () => db as never, viewer: OWNER_HUMAN } as never, {
    server: "forex", decisionId: null, idempotencyKey: "k01-attempt", origin: "manual",
    asset: "USD/JPY", direction: "buy", agentId: 1, agentName: "Jarvis",
    lotSize: 0.1, entryPrice: 150, stopLoss: 149.7, takeProfit: 150.6,
    price: fxQuote("USD/JPY", 150), provenance: "ai",
  });
  check("S15-K-01", r.discrepancies.some((d) => d.code === "account-row-missing" && d.severity === "critical") && entry.ok === false,
    "account row missing with positions present: critical, entries blocked");
  client.close();
}
{
  // K-02: missing account row with NO activity on that server stays a
  // warning and does not block entries (legitimately unseeded).
  const { client, db } = await freshDb("k02");
  await seedBase(db as never);
  await client.execute("DELETE FROM account WHERE id=1");
  const r = await verifyFullIntegrity(db as never);
  const d = r.discrepancies.find((x) => x.code === "account-row-missing" && x.server === "forex");
  const entry = await executeEntry({ db: () => db as never, viewer: OWNER_HUMAN } as never, {
    server: "forex", decisionId: null, idempotencyKey: "k02-attempt", origin: "manual",
    asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
    lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091,
    price: fxQuote("EUR/USD", 1.085), provenance: "ai",
  });
  check("S15-K-02", d?.severity === "warning" && entry.ok === true,
    `no-activity missing row stays warning (severity=${d?.severity}); entry ok=${entry.ok}`);
  client.close();
}

/* ================= summary + evidence ================= */
const passed = results.filter((r) => r.pass).length;
const failed = results.filter((r) => !r.pass);
console.log(`\nSection 15 Task 3: ${passed}/${results.length} PASS, ${failed.length} FAIL`);
if (failed.length) for (const f of failed) console.log(`  FAIL ${f.id} ${f.detail}`);
mkdirSync(EVIDENCE_DIR, { recursive: true });
writeFileSync(EVIDENCE_DIR + "section15-t3-test-evidence.json", JSON.stringify({
  suite: "section15-t3",
  bun: Bun.version,
  wallClockRunAt: WALL_START,
  passed,
  total: results.length,
  failedIds: failed.map((f) => f.id),
  results,
}, null, 2));
if (failed.length) process.exit(1);
