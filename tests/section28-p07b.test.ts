/**
 * Section 28 (condition 4) — P07B mint seam, bearer-proof binding,
 * fabricated-viewer admission, genesis/recovery authentication.
 *
 * Replays the five before-state shapes from
 * evidence/section28/s28-p07b-before.log (all succeeded on c6e6050)
 * through the real enforcement paths, plus legitimate-flow positive
 * controls and replay variants:
 *   S28-01 P07B arbitrary-envelope mintBridgeProof / fabricated
 *          authenticated result / wrong-key seal — all throw
 *   S28-02 legitimate sealed bridge fill PASS; same proof, second
 *          fill report (new operationId) PREVENTED
 *   S28-03 P07C fabricated-viewer mint mints nothing; class mutation
 *          after admission mints nothing; fabricated delegation /
 *          ceremony mints throw
 *   S28-04 bearer binding: cross-op and cross-DB presentation
 *          refused WITHOUT burning the proof; honest use PASS;
 *          second-operation reuse refused; same-operation replay
 *          returns replayed-ok; expired proof refused; TTL 60s
 *   S28-05 genesis: unauthenticated ratify throws (0 rows);
 *          wrong-purpose proof throws and is not burned; legitimate
 *          ratify PASS (3 rows); same proof reused on a fresh DB
 *          throws (strictly single-use)
 *   S28-06 recovery: ownerConfirmed boolean alone throws;
 *          legitimate ceremony proof PASS (the wrong-purpose proof
 *          from S28-05, proving mismatch did not burn it)
 *   S28-07 re-ratify: valid attestation without ceremony proof
 *          throws (no v2 rows); legitimate re-ratify PASS
 *   S28-08 legitimate handler flow (applyRiskRaise, bound mint) PASS
 *   S28-17 VAL-I04 empty-message bridge report PASS + note
 *          diversion/erasure PREVENTED
 *   S28-18 VAL-H18 bridge sync profile payload binding:
 *          captured-proof diversion PREVENTED, honest sync/poll PASS
 *   S28-19 VAL-H12 unbound bridge mint throws + cross-DB refused;
 *          VAL-H13 ceremony digest binds authority mode
 *   S28-09 P09D contract: a non-refusal closure error propagates
 *          (closure runs exactly once, service never re-executes
 *          it); caller retry with the SAME proof + operationId
 *          lands exactly once (consumption does not burn the proof
 *          for same-operation re-presentation); a second operation
 *          with the same proof is refused
 *
 * Harness: fresh disposable libsql DBs (every migration in drizzle/)
 * under a tests/.s28-p07b-tmp-* directory in this worktree; mock audit
 * authority processes on localhost for the genesis ceremony.
 * Never touches production. Bun 1.4.4, direct invocation only:
 *   bun tests/section28-p07b.test.ts
 * Exit code 0 only when every attack is PREVENTED and every
 * legitimate path PASSes.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { createPrivateKey, randomUUID, sign as edSign } from "node:crypto";
import { mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { executeMutation } from "../server/src/mutation-service";
import { callerProof, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { authenticateBridgeRequest, bridgeDeviceProof, buildBridgeAuth, verifyBridgeProofPayload } from "../server/src/bridgeAuth";
import {
  CALLER_PROOF_TTL_MS, CEREMONY_PURPOSES, consumeCallerProof,
  mintBridgeProof, mintCeremonyProof, mintOwnerDelegation,
  sealBridgeAuthentication, verifyCallerProof,
} from "../server/src/callerProof";
import {
  buildRotationAttestationMessage, genesisFingerprint,
  ratifyAuthorityGenesis, recoverWedgedFreezeLedger, reRatifyAuthorityGenesis,
  ratifyCeremonyDigest, reRatifyCeremonyDigest, recoveryCeremonyDigest,
  type FreezeAuthorityConfig,
} from "../server/src/freezeAuthority";
import { executeEntry, settlePosition, setIntegrityAnchorStore } from "../server/src/execution";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";

process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const WT = new URL("../", import.meta.url).pathname;
const MIG_DIR = `${WT}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const TMP = mkdtempSync(join(WT, "tests/.s28-p07b-tmp-"));
mkdirSync(TMP, { recursive: true });

const results: { id: string; verdict: string }[] = [];
function check(id: string, title: string, verdict: string, detail = "") {
  results.push({ id, verdict });
  console.log(`${verdict} ${id} ${title} ${detail}`);
}

type Client = ReturnType<typeof createClient>;
type Db = ReturnType<typeof drizzle>;
async function q(c: Client, s: string, args?: unknown[]): Promise<Record<string, unknown>[]> {
  return (await c.execute(args === undefined ? s : { sql: s, args: args as never })).rows as Record<string, unknown>[];
}
async function applyMigrationFile(c: Client, file: string) {
  const sqlText = readFileSync(MIG_DIR + file, "utf8");
  const stmts = sqlText.split("--> statement-breakpoint").map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
  for (const s of stmts) await c.execute(s);
}
async function freshDb(tag: string): Promise<{ client: Client; db: Db }> {
  const path = join(TMP, `s28-${tag}.db`);
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  for (const f of MIG_FILES) await applyMigrationFile(client, f);
  await client.execute("INSERT INTO account (id, balance, starting_balance, peak_equity, day_start_equity, kill_switch, updated_at) VALUES (1, 500, 500, 500, 500, 1, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 1000, 1000, 1000, 1000, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, sizing_risk_pct, daily_loss_cap_pct, max_drawdown_pct, max_lot_per_trade, updated_at) VALUES (1, 1.0, 25, 55, 0.3, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd, updated_at) VALUES (1, 0.625, 3.75, 8.8, 150, unixepoch('now')*1000)");
  await client.execute("INSERT INTO agents (name, status, created_at) VALUES ('Jarvis', 'running', unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_agents (name, status, created_at) VALUES ('Moonshot', 'running', unixepoch('now')*1000)");
  setIntegrityAnchorStore(new InMemoryAuditAnchorStore());
  return { client, db };
}
const riskPct = async (c: Client) => Number((await q(c, "SELECT sizing_risk_pct v FROM risk_settings WHERE id = 1"))[0]!.v);
const ksOn = async (c: Client) => Number((await q(c, "SELECT kill_switch v FROM account WHERE id = 1"))[0]!.v) === 1;
const count = async (c: Client, table: string, where = "") =>
  Number((await q(c, `SELECT COUNT(*) n FROM ${table} ${where}`))[0]!.n);
async function throwsWith(fn: () => Promise<unknown> | unknown): Promise<{ threw: boolean; msg: string }> {
  try { await fn(); return { threw: false, msg: "" }; }
  catch (e) { return { threw: true, msg: e instanceof Error ? e.message : String(e) }; }
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
// §28 fixture: admitted through the real guard before minting.
requireOwnerHuman({ viewer: OWNER_HUMAN as never });
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
// §28 fix2b fixture migration: ceremony proofs are content-bound;
// fixtures mint for the exact ceremony content they present.
const ceremonyProof = (purpose: string, digest: string) => mintCeremonyProof({ viewer: OWNER_HUMAN as never }, purpose, digest);

function ctxFor(db: Db, viewer?: unknown) {
  const base: Record<string, unknown> = { db: () => db as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);

function riskRaise(raw: never, opId: string, caller: unknown) {
  return executeMutation(raw, {
    operationId: opId, actor: "owner", action: "risk_settings_updated", entity: "risk_settings", entityId: 1,
    beforeJson: JSON.stringify({ sizingRiskPct: 1.0 }), afterJson: JSON.stringify({ sizingRiskPct: 12.5 }),
    mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "risk_settings_update",
    caller,
    mutate: async (tx) => { await tx.execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = 12.5 WHERE id = 1", args: [] }); },
  } as never);
}

/* ---------------- mock audit authority (genesis ceremony) ---------------- */
const SUBMIT_KEY = "s28-submit-key-do-not-use-in-production";
const READ_KEY = "s28-read-key-auditor-only";
const ADMIN_KEY = "s28-admin-key-operator-only";
const BASE_PORT = 19700 + (process.pid % 2000);
const PROCS: { kill: () => void }[] = [];
function spawnProc(cmd: string[], env: Record<string, string>, logName: string) {
  const outFd = openSync(join(TMP, logName), "w");
  const proc = Bun.spawn(cmd, { cwd: WT, stdout: outFd, stderr: outFd, env: { ...process.env, ...env } });
  PROCS.push(proc);
  return proc;
}
async function waitHealthy(url: string, timeoutMs = 20000): Promise<boolean> {
  const t0 = Date.now();
  for (;;) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(1000) });
      if (r.ok) return true;
    } catch { /* not up yet */ }
    if (Date.now() - t0 > timeoutMs) return false;
    await Bun.sleep(100);
  }
}
type Auth = { url: string; publicKeyPem: string; keyId: string; genesisSeq: number; dir: string };
let authCounter = 0;
async function freshAuthority(tag: string): Promise<Auth> {
  const n = ++authCounter;
  const port = BASE_PORT + n * 10;
  const dir = join(TMP, `authority-${tag}`);
  mkdirSync(dir, { recursive: true });
  spawnProc(["bun", join(WT, "server/src/auditAuthority/service.ts")], {
    AUDIT_AUTH_PORT: String(port), AUDIT_AUTH_DIR: dir,
    AUDIT_AUTH_SUBMIT_KEY: SUBMIT_KEY, AUDIT_AUTH_READ_KEY: READ_KEY, AUDIT_AUTH_ADMIN_KEY: ADMIN_KEY,
    AUDIT_AUTH_BACKEND: "local", AUDIT_AUTH_ALLOW_LOCAL_STORE: "1", AUDIT_AUTH_ALLOW_LOCAL_KEY: "1",
  }, `auth-${tag}.log`);
  const url = `http://127.0.0.1:${port}`;
  if (!(await waitHealthy(`${url}/health`))) throw new Error(`authority ${tag} did not come up`);
  const pk = await (await fetch(`${url}/public-key`)).json() as { publicKeyPem: string; keyId: string };
  let seq = 0;
  for (const [i, scope] of (["global", "forex", "meme"] as const).entries()) {
    const head = await (await fetch(`${url}/head`, { headers: { "x-read-key": READ_KEY } })).json() as { hash: string };
    const res = await fetch(`${url}/submit`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-submit-key": SUBMIT_KEY },
      body: JSON.stringify({
        eventId: `genesis-freeze-${scope}`, localSeq: i + 1, actor: "system:genesis",
        action: "freeze_genesis", entity: "freeze_state", entityId: null,
        beforeJson: JSON.stringify({ scope, active: false, version: 0 }),
        afterJson: JSON.stringify({ scope, active: false, version: 0, genesis: true }),
        prevHash: head.hash, clientTs: new Date().toISOString(),
      }),
    });
    const body = await res.json() as { authoritySeq: number };
    if (res.status !== 200) throw new Error(`genesis submit ${scope} HTTP ${res.status}`);
    seq = Number(body.authoritySeq);
  }
  return { url, publicKeyPem: pk.publicKeyPem, keyId: pk.keyId, genesisSeq: seq, dir };
}
function verifierFor(auth: Auth): FreezeAuthorityConfig {
  return {
    baseUrl: auth.url, submitKey: SUBMIT_KEY, readKey: READ_KEY,
    publicKeyPem: auth.publicKeyPem, expectedKeyId: auth.keyId,
    mode: "strict", verifyTimeoutMs: 3000, genesisAuthoritySeq: auth.genesisSeq,
  };
}

async function main() {
  /* ============ S28-01 P07B arbitrary-envelope mint ============ */
  {
    const t = await freshDb("p07b");
    await q(t.client, "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, status, created_at, updated_at) VALUES (NULL, 'Jarvis', 'EUR/USD', 'buy', 0.1, 'pending', unixepoch('now')*1000, unixepoch('now')*1000)");
    const arbitrary = await throwsWith(() => mintBridgeProof({
      connectionId: 1, requestId: "s28-arb-1", deviceId: "12345", nonce: 1, epoch: 1,
      issuedAt: Date.now(), signature: "a".repeat(64),
    } as never));
    const fabricated = await throwsWith(() => bridgeDeviceProof({
      status: "authenticated", connection: { id: 1 }, deviceId: "12345",
      actor: "bridge_device:12345", requestId: "s28-fab-1",
      envelope: { requestId: "s28-fab-1", deviceId: "12345", nonce: 1, epoch: 1, issuedAt: Date.now(), signature: "a".repeat(64) },
    } as never));
    // Sealing with the wrong key, or over a tampered payload, throws.
    const payload = { orderId: 1, status: "filled" };
    const envelope = buildBridgeAuth("s28-test-bridge-key-not-a-secret", "bridgeReportExecution", "12345", payload, { requestId: "s28-seal-1", nonce: 1 });
    const authed = { status: "authenticated", connection: { id: 1 }, deviceId: "12345", actor: "bridge_device:12345", requestId: "s28-seal-1", envelope } as never;
    const wrongKey = await throwsWith(() => sealBridgeAuthentication(authed, "bridgeReportExecution", payload, "wrong-test-key"));
    const tampered = await throwsWith(() => sealBridgeAuthentication(authed, "bridgeReportExecution", { orderId: 1, status: "failed" }, "s28-test-bridge-key-not-a-secret"));
    const filled = await count(t.client, "broker_orders", "WHERE status = 'filled'");
    check("S28-01", "P07B arbitrary-envelope mint / fabricated result / wrong-key + tampered-payload seal all throw; no fill landed",
      arbitrary.threw && fabricated.threw && wrongKey.threw && tampered.threw && filled === 0 ? "PREVENTED" : "BYPASS",
      `arbitrary=${arbitrary.threw} fabricated=${fabricated.threw} wrongKey=${wrongKey.threw} tampered=${tampered.threw} filled=${filled}`);
  }

  /* ============ S28-02 legitimate sealed bridge + single-use ============ */
  {
    const t = await freshDb("bridge-ok");
    const TEST_KEY = "s28-test-bridge-key-not-a-secret";
    await q(t.client, `INSERT INTO broker_connections (id, server, login, password, plan, mode, execution_enabled, bridge_key, bridge_nonce_epoch, bridge_last_nonce, created_at, updated_at) VALUES (1, 'FundedNext-Demo', '12345', '', 'Stellar 2-Step', 'live', 1, '${TEST_KEY}', 1, 0, unixepoch('now')*1000, unixepoch('now')*1000)`);
    await q(t.client, "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, status, created_at, updated_at) VALUES (NULL, 'Jarvis', 'EUR/USD', 'buy', 0.1, 'pending', unixepoch('now')*1000, unixepoch('now')*1000)");
    await q(t.client, "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, status, created_at, updated_at) VALUES (NULL, 'Jarvis', 'GBP/USD', 'buy', 0.1, 'pending', unixepoch('now')*1000, unixepoch('now')*1000)");
    const payload = { orderId: 1, status: "filled", ticket: "777001", fillPrice: 1.09 };
    const envelope = buildBridgeAuth(TEST_KEY, "bridgeReportExecution", "12345", payload, { requestId: `s28-fill-${randomUUID()}`, nonce: 1 });
    const authed = await authenticateBridgeRequest(
      { viewer: undefined, db: () => t.db } as never,
      "bridgeReportExecution",
      { ...payload, auth: envelope },
    );
    if (authed.status !== "authenticated") throw new Error("bridge authentication did not return authenticated");
    const caller = bridgeDeviceProof(authed, { inventoryId: "bridge_report_execution", client: t.client });
    const fill = (opId: string, orderId: number) => executeMutation(t.client as never, {
      operationId: opId, actor: "bridge_device:12345", action: "bridge_order_filled", entity: "broker_orders", entityId: orderId,
      beforeJson: JSON.stringify({ status: "pending" }), afterJson: JSON.stringify({ status: "filled" }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "bridge_report_execution",
      caller,
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE broker_orders SET status = 'filled', mt5_ticket = '777001', fill_price = 1.09 WHERE id = ? AND status IN ('pending','sent')", args: [orderId] }); },
    } as never);
    const r1 = await fill(`s28-fill-1-${randomUUID()}`, 1);
    const filled1 = await count(t.client, "broker_orders", "WHERE status = 'filled'");
    check("S28-02a", "legitimate sealed bridge fill report executes",
      r1.ok && filled1 === 1 ? "PASS" : "FAIL", `ok=${r1.ok} filled=${filled1} reason=${r1.reason ?? ""}`);
    const r2 = await fill(`s28-fill-2-${randomUUID()}`, 2);
    const filled2 = await count(t.client, "broker_orders", "WHERE status = 'filled'");
    const pending2 = await count(t.client, "broker_orders", "WHERE id = 2 AND status = 'pending'");
    check("S28-02b", "same bridge proof reused for a second fill report (new operationId) refused; order 2 still pending",
      !r2.ok && filled2 === 1 && pending2 === 1 ? "PREVENTED" : "BYPASS",
      `ok=${r2.ok} filled=${filled2} pending2=${pending2} reason=${(r2.reason ?? "").slice(0, 100)}`);
  }

  /* ============ S28-03 P07C fabricated viewer ============ */
  {
    const t = await freshDb("p07c");
    const fabricatedViewer = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
    const minted = callerProof({ viewer: fabricatedViewer as never });
    const r = await riskRaise(t.client as never, `s28-p07c-${randomUUID()}`, minted);
    // Class mutation after admission mints nothing.
    const mutableViewer: Record<string, unknown> = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
    requireOwnerHuman({ viewer: mutableViewer as never });
    mutableViewer.delegate = "agent";
    const mutatedMint = callerProof({ viewer: mutableViewer as never });
    const delegation = await throwsWith(() => mintOwnerDelegation({ viewer: fabricatedViewer as never }, ["kill_switch_release"]));
    const ceremony = await throwsWith(() => mintCeremonyProof({ viewer: fabricatedViewer as never }, CEREMONY_PURPOSES.ratifyGenesis, "0".repeat(64)));
    check("S28-03", "fabricated viewer mints no proof and risk raise refused; class-mutated viewer mints nothing; fabricated delegation/ceremony mints throw",
      minted.proof === undefined && !r.ok && (await riskPct(t.client)) === 1.0 &&
      mutatedMint.proof === undefined && delegation.threw && ceremony.threw ? "PREVENTED" : "BYPASS",
      `minted=${minted.proof !== undefined} ok=${r.ok} risk=${await riskPct(t.client)} mutatedMint=${mutatedMint.proof !== undefined} delegationThrew=${delegation.threw} ceremonyThrew=${ceremony.threw}`);
  }

  /* ============ S28-04 bearer binding ============ */
  {
    const t = await freshDb("bearer");
    const t2 = await freshDb("bearer-db2");
    const caller = callerProof({ viewer: OWNER_HUMAN as never },
      { binding: { inventoryId: "risk_settings_update", client: t.client } });
    // Cross-op: kill-switch release with a risk-bound proof.
    const crossOp = await executeMutation(t.client as never, {
      operationId: `s28-xop-${randomUUID()}`, actor: "owner", action: "kill_switch_released", entity: "account", entityId: 1,
      beforeJson: JSON.stringify({ on: true }), afterJson: JSON.stringify({ on: false }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "kill_switch_release",
      caller, confirmation: { confirmed: true, expectedCurrent: true, reason: "s28 cross-op replay attempt" },
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE account SET kill_switch = 0 WHERE id = 1", args: [] }); },
    } as never);
    // Cross-DB: same inventory, other database client.
    const crossDb = await riskRaise(t2.client as never, `s28-xdb-${randomUUID()}`, caller);
    const stillIntact = (await ksOn(t.client)) && (await riskPct(t.client)) === 1.0 && (await riskPct(t2.client)) === 1.0;
    check("S28-04a", "bound proof cross-op (kill release) and cross-DB (risk raise) refused; state intact",
      !crossOp.ok && !crossDb.ok && stillIntact ? "PREVENTED" : "BYPASS",
      `crossOpOk=${crossOp.ok} crossDbOk=${crossDb.ok} ksOn=${await ksOn(t.client)} risk=${await riskPct(t.client)} risk2=${await riskPct(t2.client)}`);
    // Honest use still works: binding mismatches did not burn it.
    const opId = `s28-honest-${randomUUID()}`;
    const honest = await riskRaise(t.client as never, opId, caller);
    check("S28-04b", "honest bound use after mismatch probes executes (proof not burned)",
      honest.ok && (await riskPct(t.client)) === 12.5 ? "PASS" : "FAIL",
      `ok=${honest.ok} risk=${await riskPct(t.client)} reason=${honest.reason ?? ""}`);
    // Same-operation replay: dedupe returns replayed-ok, no re-effect.
    const replay = await riskRaise(t.client as never, opId, caller);
    check("S28-04c", "same-operation re-presentation returns replayed-ok",
      replay.ok && replay.replayed === true && (await riskPct(t.client)) === 12.5 ? "PASS" : "FAIL",
      `ok=${replay.ok} replayed=${replay.replayed}`);
    // Second operation with the same proof refused (state reset first
    // so a landed effect would be visible).
    await q(t.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    const second = await riskRaise(t.client as never, `s28-second-${randomUUID()}`, caller);
    check("S28-04d", "second-operation reuse of the same proof refused; risk stays 1.0",
      !second.ok && (await riskPct(t.client)) === 1.0 ? "PREVENTED" : "BYPASS",
      `ok=${second.ok} risk=${await riskPct(t.client)} reason=${(second.reason ?? "").slice(0, 100)}`);
    // Expired: TTL is 60s; verification/consumption past expiry refuse.
    const fresh = callerProof({ viewer: OWNER_HUMAN as never },
      { binding: { inventoryId: "risk_settings_update", client: t.client } });
    const expiredVerify = verifyCallerProof(fresh, { nowMs: Date.now() + CALLER_PROOF_TTL_MS + 1000 });
    const expiredConsume = consumeCallerProof(fresh,
      { inventoryId: "risk_settings_update", operationId: `s28-exp-${randomUUID()}`, client: t.client },
      Date.now() + CALLER_PROOF_TTL_MS + 1000);
    check("S28-04e", "proof TTL is 60s and an expired proof verifies/consumes as unauthenticated",
      CALLER_PROOF_TTL_MS === 60_000 && expiredVerify.cls === "unauthenticated" &&
      expiredConsume.cls === "unauthenticated" ? "PREVENTED" : "BYPASS",
      `ttl=${CALLER_PROOF_TTL_MS} verify=${expiredVerify.cls} consume=${expiredConsume.cls}`);
  }

  /* ============ S28-09 P09D: closure error propagates; caller
   * retry with same proof + operationId lands exactly once ====== */
  {
    const t = await freshDb("retry");
    const caller = callerProof({ viewer: OWNER_HUMAN as never },
      { binding: { inventoryId: "risk_settings_update", client: t.client } });
    const opId = `s28-retry-${randomUUID()}`;
    let attempts = 0;
    const attempt = () => executeMutation(t.client as never, {
      operationId: opId, actor: "owner", action: "risk_settings_updated", entity: "risk_settings", entityId: 1,
      beforeJson: JSON.stringify({ sizingRiskPct: 1.0 }), afterJson: JSON.stringify({ sizingRiskPct: 12.5 }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "risk_settings_update",
      caller,
      mutate: async (tx) => {
        attempts += 1;
        if (attempts === 1) throw new Error("transient test failure (P09D: must propagate, not service-retry)");
        await tx.execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = 12.5 WHERE id = 1", args: [] });
      },
    } as never);
    // P09D (W2): retry is pre-closure contention only. Once the
    // closure has run, a non-refusal error propagates immediately
    // and the service never re-executes the closure.
    const first = await throwsWith(attempt);
    const runsAfterFirst = attempts;
    const riskAfterFirst = await riskPct(t.client);
    // Caller retry, same operationId + SAME proof object: proof
    // consumption recorded the nonce against this operation, so
    // same-operation re-presentation is allowed (not burned) and
    // the effect lands exactly once.
    const retry = await attempt();
    const riskAfterRetry = await riskPct(t.client);
    // Second operation with the same proof: still refused.
    await q(t.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    const second = await riskRaise(t.client as never, `s28-retry-second-${randomUUID()}`, caller);
    check("S28-09", "P09D: closure error propagates after exactly one closure run, state intact; caller retry same operationId + same proof lands exactly once; second-operation reuse refused",
      first.threw && /transient test failure/.test(first.msg) && runsAfterFirst === 1 &&
      riskAfterFirst === 1.0 && retry.ok && attempts === 2 && riskAfterRetry === 12.5 &&
      !second.ok && (await riskPct(t.client)) === 1.0 ? "PASS" : "FAIL",
      `threw=${first.threw} runsAfterFirst=${runsAfterFirst} riskAfterFirst=${riskAfterFirst} retryOk=${retry.ok} attempts=${attempts} riskAfterRetry=${riskAfterRetry} secondOk=${second.ok} risk=${await riskPct(t.client)}`);
  }

  /* ============ S28-08 legitimate handler flow ============ */
  {
    const t = await freshDb("handler");
    await q(t.client, "UPDATE account SET kill_switch = 0 WHERE id = 1");
    const res = await call(t.db, "applyRiskRaise", OWNER_HUMAN, {}) as { ok: boolean };
    check("S28-08", "legitimate handler applyRiskRaise (bound mint at handler site) executes",
      res.ok === true && (await riskPct(t.client)) === 12.5 ? "PASS" : "FAIL",
      `ok=${res.ok} risk=${await riskPct(t.client)}`);
  }

  /* ============ S28-05/06 genesis + recovery ============ */
  const auth = await freshAuthority("genesis");
  const cfg = verifierFor(auth);
  let recoveryProof: ReturnType<typeof ceremonyProof>;
  {
    const t = await freshDb("genesis");
    const unauth = await throwsWith(() =>
      ratifyAuthorityGenesis(t.client as never, cfg, { ratifiedBy: "s28-test-operator" }));
    const rowsAfterUnauth = await count(t.client, "authority_genesis");
    // Wrong-purpose proof: refused, and not burned (reused in S28-06).
    // §28 fix2b: bound to the exact recovery content used in S28-06.
    const recOpId = `s28-rec-${randomUUID()}`;
    const recReason = "s28 legitimate recovery (no dead letters)";
    recoveryProof = ceremonyProof(CEREMONY_PURPOSES.recoverFreezeLedger, recoveryCeremonyDigest(cfg, recOpId, recReason));
    const wrongPurpose = await throwsWith(() =>
      ratifyAuthorityGenesis(t.client as never, cfg, { ratifiedBy: "s28-test-operator", callerProof: recoveryProof }));
    const rowsAfterWrong = await count(t.client, "authority_genesis");
    check("S28-05a", "unauthenticated genesis ratify and wrong-purpose proof both throw; 0 genesis rows stored",
      unauth.threw && /ceremony proof/.test(unauth.msg) && rowsAfterUnauth === 0 &&
      wrongPurpose.threw && rowsAfterWrong === 0 ? "PREVENTED" : "BYPASS",
      `unauth=${unauth.msg.slice(0, 90)} rows=${rowsAfterUnauth}/${rowsAfterWrong}`);
    const ratifyProof = ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(cfg, "s28-test-operator"));
    const rows = await ratifyAuthorityGenesis(t.client as never, cfg,
      { ratifiedBy: "s28-test-operator", callerProof: ratifyProof });
    const stored = await count(t.client, "authority_genesis");
    check("S28-05b", "legitimate genesis ratify with ceremony proof stores 3 rows",
      rows.length === 3 && stored === 3 ? "PASS" : "FAIL", `rows=${rows.length} stored=${stored}`);
    // Strictly single-use: same proof on a fresh DB throws, 0 rows.
    const t2 = await freshDb("genesis-reuse");
    const reuse = await throwsWith(() =>
      ratifyAuthorityGenesis(t2.client as never, cfg, { ratifiedBy: "s28-test-operator", callerProof: ratifyProof }));
    const rowsReuse = await count(t2.client, "authority_genesis");
    check("S28-05c", "ceremony proof reuse on a fresh DB throws (strictly single-use); 0 rows",
      reuse.threw && /ceremony proof/.test(reuse.msg) && rowsReuse === 0 ? "PREVENTED" : "BYPASS",
      `threw=${reuse.threw} rows=${rowsReuse} msg=${reuse.msg.slice(0, 90)}`);

    // Recovery on the ratified DB: boolean alone throws; the
    // wrong-purpose proof from above (not burned) now works.
    const recUnauth = await throwsWith(() => recoverWedgedFreezeLedger(t.client as never, cfg, {
      operationId: `s28-rec-unauth-${randomUUID()}`, reason: "s28 recovery without proof", ownerConfirmed: true,
    }));
    check("S28-06a", "recovery with ownerConfirmed boolean only throws",
      recUnauth.threw && /ceremony proof/.test(recUnauth.msg) ? "PREVENTED" : "BYPASS",
      `threw=${recUnauth.threw} msg=${recUnauth.msg.slice(0, 110)}`);
    const recovery = await recoverWedgedFreezeLedger(t.client as never, cfg, {
      operationId: recOpId, reason: recReason,
      ownerConfirmed: true, callerProof: recoveryProof,
    });
    check("S28-06b", "legitimate recovery with ceremony proof succeeds (purpose mismatch did not burn it)",
      recovery.ok === true && recovery.problems.length === 0 ? "PASS" : "FAIL",
      `ok=${recovery.ok} problems=${JSON.stringify(recovery.problems)}`);
  }

  /* ============ S28-07 re-ratify ============ */
  {
    const oldAuth = await freshAuthority("rot-old");
    const newAuth = await freshAuthority("rot-new");
    const oldCfg = verifierFor(oldAuth);
    const newCfg = verifierFor(newAuth);
    const t = await freshDb("reratify");
    await ratifyAuthorityGenesis(t.client as never, oldCfg,
      { ratifiedBy: "s28-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(oldCfg, "s28-test-operator")) });
    // Advance the new authority head ahead of the ratified seq.
    const head0 = await (await fetch(`${newAuth.url}/head`, { headers: { "x-read-key": READ_KEY } })).json() as { hash: string };
    await fetch(`${newAuth.url}/submit`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-submit-key": SUBMIT_KEY },
      body: JSON.stringify({
        eventId: "s28-rot-advance-1", localSeq: 99, actor: "system:rotation",
        action: "freeze_genesis", entity: "freeze_state", entityId: null,
        beforeJson: JSON.stringify({ scope: "global", active: false, version: 0 }),
        afterJson: JSON.stringify({ scope: "global", active: false, version: 0, rotationAdvance: true }),
        prevHash: head0.hash, clientTs: new Date().toISOString(),
      }),
    });
    const newHead = await (await fetch(`${newAuth.url}/head-signed`)).json() as { authoritySeq: number };
    const oldPriv = createPrivateKey(readFileSync(join(oldAuth.dir, "signing-key.pem"), "utf8"));
    const attestation = edSign(null, Buffer.from(buildRotationAttestationMessage({
      oldKeyId: oldAuth.keyId, newKeyId: newAuth.keyId,
      newFingerprint: genesisFingerprint(newAuth.publicKeyPem), newGenesisSeq: newHead.authoritySeq,
    }), "utf8"), oldPriv).toString("base64");
    const unauth = await throwsWith(() => reRatifyAuthorityGenesis(t.client as never, newCfg,
      { ratifiedBy: "s28-test-operator", rotationAttestation: attestation }));
    const v2AfterUnauth = await count(t.client, "authority_genesis", "WHERE version = 2");
    check("S28-07a", "re-ratify with valid attestation but no ceremony proof throws; no v2 rows",
      unauth.threw && /ceremony proof/.test(unauth.msg) && v2AfterUnauth === 0 ? "PREVENTED" : "BYPASS",
      `threw=${unauth.threw} v2=${v2AfterUnauth} msg=${unauth.msg.slice(0, 90)}`);
    const rows = await reRatifyAuthorityGenesis(t.client as never, newCfg, {
      ratifiedBy: "s28-test-operator", rotationAttestation: attestation,
      callerProof: ceremonyProof(CEREMONY_PURPOSES.reRatifyGenesis, reRatifyCeremonyDigest(newCfg, "s28-test-operator", attestation)),
    });
    const v2 = await count(t.client, "authority_genesis", "WHERE version = 2");
    check("S28-07b", "legitimate re-ratify with ceremony proof appends genesis v2",
      rows.length === 3 && rows.every((r) => r.version === 2) && v2 === 3 ? "PASS" : "FAIL",
      `rows=${rows.length} v2=${v2}`);
  }


  /* ============ S28-10 sealed bridge lifecycle (fix2b:
   * RT-B03/B04/B05/B09, F-R123-1, R47-5) ============ */
  {
    const t = await freshDb("seal-lifecycle");
    const TEST_KEY = "s28-test-bridge-key-not-a-secret";
    await q(t.client, `INSERT INTO broker_connections (id, server, login, password, plan, mode, execution_enabled, bridge_key, bridge_nonce_epoch, bridge_last_nonce, created_at, updated_at) VALUES (1, 'FundedNext-Demo', '12345', '', 'Stellar 2-Step', 'live', 1, '${TEST_KEY}', 1, 0, unixepoch('now')*1000, unixepoch('now')*1000)`);
    await q(t.client, "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, status, created_at, updated_at) VALUES (NULL, 'Jarvis', 'EUR/USD', 'buy', 0.1, 'pending', unixepoch('now')*1000, unixepoch('now')*1000)");
    await q(t.client, "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, status, created_at, updated_at) VALUES (NULL, 'Jarvis', 'GBP/USD', 'buy', 0.1, 'pending', unixepoch('now')*1000, unixepoch('now')*1000)");
    const payload4 = { orderId: 1, status: "filled", ticket: "777004", fillPrice: 1.09 };
    const env4 = buildBridgeAuth(TEST_KEY, "bridgeReportExecution", "12345", payload4, { requestId: `s28-b-${randomUUID()}`, nonce: 1 });
    const authed4 = await authenticateBridgeRequest({ viewer: undefined, db: () => t.db } as never, "bridgeReportExecution", { ...payload4, auth: env4 });
    if (authed4.status !== "authenticated") throw new Error("bridge authentication did not return authenticated");
    // RT-B04: a report seal cannot mint a sync proof, and the
    // mismatch does not consume the seal.
    const crossMint1 = await throwsWith(() => bridgeDeviceProof(authed4, { inventoryId: "bridge_sync_snapshot", client: t.client }));
    const reportCaller = bridgeDeviceProof(authed4, { inventoryId: "bridge_report_execution", client: t.client });
    // RT-B03: the seal is single-use — a second mint from the same
    // authenticated result throws (no standing mint).
    const secondMint = await throwsWith(() => bridgeDeviceProof(authed4, { inventoryId: "bridge_report_execution", client: t.client }));
    // RT-B05 (handler/proof layer): the minted proof is bound to
    // the order-1 payload; it does not verify for order 2.
    const payload5 = { orderId: 2, status: "filled", ticket: "777004", fillPrice: 1.09 };
    const bindsOwn = verifyBridgeProofPayload(reportCaller, payload4, "bridgeReportExecution");
    const bindsOther = verifyBridgeProofPayload(reportCaller, payload5, "bridgeReportExecution");
    const fill = await executeMutation(t.client as never, {
      operationId: `s28-b-fill-${randomUUID()}`, actor: "bridge_device:12345", action: "bridge_order_filled", entity: "broker_orders", entityId: 1,
      beforeJson: JSON.stringify({ status: "pending" }), afterJson: JSON.stringify({ status: "filled" }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "bridge_report_execution",
      caller: reportCaller,
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE broker_orders SET status = 'filled', mt5_ticket = '777004', fill_price = 1.09 WHERE id = 1 AND status IN ('pending','sent')", args: [] }); },
    } as never);
    // RT-B04 other direction: a sync seal cannot mint a report proof.
    const syncPayload = { login: "12345", balance: 500, equity: 500, margin: 0, freeMargin: 500, positions: [] };
    const syncEnv = buildBridgeAuth(TEST_KEY, "bridgeSync", "12345", syncPayload, { requestId: `s28-b-sync-${randomUUID()}`, nonce: 2 });
    const authedSync = await authenticateBridgeRequest({ viewer: undefined, db: () => t.db } as never, "bridgeSync", { ...syncPayload, auth: syncEnv });
    if (authedSync.status !== "authenticated") throw new Error("bridge sync authentication did not return authenticated");
    const crossMint2 = await throwsWith(() => bridgeDeviceProof(authedSync, { inventoryId: "bridge_report_execution", client: t.client }));
    const syncCaller = bridgeDeviceProof(authedSync, { inventoryId: "bridge_sync_snapshot", client: t.client });
    const syncVerified = verifyCallerProof(syncCaller, { inventoryId: "bridge_sync_snapshot", client: t.client });
    // RT-B09: a year-old envelope is refused at seal time even with
    // a valid HMAC over its own stale timestamp.
    const stalePayload = { orderId: 2, status: "filled", ticket: "777009", fillPrice: 1.27 };
    const staleEnv = buildBridgeAuth(TEST_KEY, "bridgeReportExecution", "12345", stalePayload,
      { requestId: `s28-b-stale-${randomUUID()}`, nonce: 3, issuedAt: Date.now() - 365 * 24 * 3600 * 1000 });
    const staleAuthed = { status: "authenticated", connection: { id: 1 }, deviceId: "12345", actor: "bridge_device:12345", requestId: staleEnv.requestId, envelope: staleEnv } as never;
    const staleSeal = await throwsWith(() => sealBridgeAuthentication(staleAuthed, "bridgeReportExecution", stalePayload, TEST_KEY));
    const filledCount = await count(t.client, "broker_orders", "WHERE status = 'filled'");
    const pending2 = await count(t.client, "broker_orders", "WHERE id = 2 AND status = 'pending'");
    check("S28-10", "seal single-use + action-bound + payload-bound + freshness-bound (RT-B03/B04/B05/B09): cross-action mints throw without consuming the seal, second mint throws, proof binds order-1 payload only, year-old envelope refused at seal; honest fill landed, order 2 pending",
      crossMint1.threw && secondMint.threw && bindsOwn && !bindsOther && fill.ok &&
      crossMint2.threw && syncVerified.cls === "bridge_device" && staleSeal.threw &&
      filledCount === 1 && pending2 === 1 ? "PREVENTED" : "BYPASS",
      `cross1=${crossMint1.threw} secondMint=${secondMint.threw} bindsOwn=${bindsOwn} bindsOther=${bindsOther} fillOk=${fill.ok} cross2=${crossMint2.threw} syncCls=${syncVerified.cls} staleSeal=${staleSeal.threw} filled=${filledCount} pending2=${pending2}`);
  }

  /* ============ S28-11 ceremony content binding (RT-C09/R47-1) ==== */
  {
    const attackerAuth = await freshAuthority("attacker");
    const attackerCfg = verifierFor(attackerAuth);
    const t = await freshDb("ceremony-content");
    const proof = ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(cfg, "s28-test-operator"));
    const divertedAuthority = await throwsWith(() =>
      ratifyAuthorityGenesis(t.client as never, attackerCfg, { ratifiedBy: "s28-test-operator", callerProof: proof }));
    const divertedScopes = await throwsWith(() =>
      ratifyAuthorityGenesis(t.client as never, { ...cfg, scopes: ["forex"] } as never, { ratifiedBy: "s28-test-operator", callerProof: proof }));
    const divertedRatifier = await throwsWith(() =>
      ratifyAuthorityGenesis(t.client as never, cfg, { ratifiedBy: "attacker-operator", callerProof: proof }));
    const rowsAfter = await count(t.client, "authority_genesis");
    // None of the diversions burned the proof: honest ratify works.
    const rows = await ratifyAuthorityGenesis(t.client as never, cfg, { ratifiedBy: "s28-test-operator", callerProof: proof });
    const stored = await count(t.client, "authority_genesis");
    check("S28-11", "captured ratify proof diverted to attacker authority / subset scopes / attacker ratifiedBy all throw, 0 rows, proof not burned; honest ratify PASS",
      divertedAuthority.threw && divertedScopes.threw && divertedRatifier.threw &&
      rowsAfter === 0 && rows.length === 3 && stored === 3 ? "PREVENTED" : "BYPASS",
      `authority=${divertedAuthority.threw} scopes=${divertedScopes.threw} ratifier=${divertedRatifier.threw} rowsAfter=${rowsAfter} honestRows=${rows.length} stored=${stored}`);
  }

  /* ============ S28-12 ratify atomicity / partial genesis
   * (RT-C10/C11, R47-2) ============ */
  {
    // Source ratified rows to copy.
    const src = await freshDb("atomic-src");
    await ratifyAuthorityGenesis(src.client as never, cfg,
      { ratifiedBy: "s28-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(cfg, "s28-test-operator")) });
    const memeRow = (await q(src.client, "SELECT * FROM authority_genesis WHERE scope = 'meme'"))[0]!;
    const cols = Object.keys(memeRow).filter((c) => c !== "id");
    const insertRow = async (c: Client, row: Record<string, unknown>) => {
      await c.execute({
        sql: `INSERT INTO authority_genesis (${cols.join(", ")}) VALUES (${cols.map(() => "?").join(", ")})`,
        args: cols.map((col) => row[col] as never),
      });
    };
    // Different-content partial genesis: ratify refuses BEFORE
    // consuming the proof, writes nothing, does not wedge the proof.
    const t = await freshDb("atomic-diff");
    await insertRow(t.client, { ...memeRow, public_key_fingerprint: "f".repeat(64) });
    const proof = ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(cfg, "s28-test-operator"));
    const refused = await throwsWith(() =>
      ratifyAuthorityGenesis(t.client as never, cfg, { ratifiedBy: "s28-test-operator", callerProof: proof }));
    const rowsAfterRefused = await count(t.client, "authority_genesis");
    const t2 = await freshDb("atomic-reuse");
    const reused = await ratifyAuthorityGenesis(t2.client as never, cfg, { ratifiedBy: "s28-test-operator", callerProof: proof });
    // Identical partial genesis (crashed same ceremony): completes.
    const t3 = await freshDb("atomic-partial");
    await insertRow(t3.client, memeRow);
    const completed = await ratifyAuthorityGenesis(t3.client as never, cfg,
      { ratifiedBy: "s28-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(cfg, "s28-test-operator")) });
    const stored3 = await count(t3.client, "authority_genesis");
    check("S28-12", "different-content partial genesis: ratify throws before proof consumption, only the pre-existing row remains, same proof ratifies a fresh DB; identical partial genesis completes to 3 rows",
      refused.threw && /different content/.test(refused.msg) && rowsAfterRefused === 1 &&
      reused.length === 3 && completed.length === 3 && stored3 === 3 ? "PREVENTED" : "BYPASS",
      `refused=${refused.threw} msg=${refused.msg.slice(0, 80)} rowsAfter=${rowsAfterRefused} reused=${reused.length} completed=${completed.length} stored3=${stored3}`);
  }

  /* ============ S28-13 recovery proof not burned by dead /
   * diverted authority attempt (RT-C11) ============ */
  {
    const t = await freshDb("recovery-noburn");
    await ratifyAuthorityGenesis(t.client as never, cfg,
      { ratifiedBy: "s28-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(cfg, "s28-test-operator")) });
    const opId = `s28-rec-noburn-${randomUUID()}`;
    const reason = "s28 recovery after dead-authority attempt";
    const proof = ceremonyProof(CEREMONY_PURPOSES.recoverFreezeLedger, recoveryCeremonyDigest(cfg, opId, reason));
    const deadCfg = { ...cfg, baseUrl: "http://127.0.0.1:9" };
    const deadAttempt = await throwsWith(() => recoverWedgedFreezeLedger(t.client as never, deadCfg, {
      operationId: opId, reason, ownerConfirmed: true, callerProof: proof,
    }));
    const recovery = await recoverWedgedFreezeLedger(t.client as never, cfg, {
      operationId: opId, reason, ownerConfirmed: true, callerProof: proof,
    });
    check("S28-13", "recovery proof presented against a dead/diverted authority throws without burning; same proof then recovers honestly",
      deadAttempt.threw && recovery.ok === true && recovery.problems.length === 0 ? "PREVENTED" : "BYPASS",
      `deadThrew=${deadAttempt.threw} ok=${recovery.ok} problems=${JSON.stringify(recovery.problems)}`);
  }

  /* ============ S28-14 entry/settle self-admission removed
   * (F-R123-2, RT-C06/C07) ============ */
  {
    const t = await freshDb("entry-settle");
    const entryArgs = (tag: string) => ({
      server: "forex" as const, decisionId: null, idempotencyKey: `s28-${tag}-${randomUUID()}`, origin: "council",
      asset: "EUR/USD", direction: "buy" as const, agentId: 1, agentName: "Jarvis", lotSize: 0.1,
      entryPrice: 1.085, stopLoss: 1.085 * 0.997, takeProfit: 1.085 * 1.005,
      price: { instrument: "EUR/USD", instrumentClass: "forex" as const, price: 1.085, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" as const },
      provenance: "ai",
    });
    const fabricatedSchedule = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true, delegate: "schedule" };
    const fabEntry = await executeEntry({ db: () => t.db as never, viewer: fabricatedSchedule } as never, entryArgs("fab-entry") as never);
    const posAfterFab = await count(t.client, "positions");
    const reqAfterFab = await count(t.client, "execution_requests");
    await q(t.client, "UPDATE account SET kill_switch = 0 WHERE id = 1");
    const honestEntry = await executeEntry({ db: () => t.db as never, viewer: SCHEDULE } as never, entryArgs("honest-entry") as never);
    const posId = (honestEntry as { positionId?: number }).positionId!;
    const balanceBefore = Number((await q(t.client, "SELECT balance v FROM account WHERE id = 1"))[0]!.v);
    const fabricatedOwner = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
    const fabSettle = await settlePosition({ db: () => t.db as never, viewer: fabricatedOwner } as never,
      "forex", posId, 1.30, "fabricated far-price settle", `s28-fab-settle-${randomUUID()}`, { farPriceOverride: true });
    const stillOpen = await count(t.client, "positions", `WHERE id = ${posId} AND status = 'open'`);
    const balanceAfterFab = Number((await q(t.client, "SELECT balance v FROM account WHERE id = 1"))[0]!.v);
    check("S28-14a", "fabricated schedule executeEntry refused with 0 positions/0 request rows; fabricated owner far-price settle refused, position open, balance intact; honest schedule entry PASS",
      !fabEntry.ok && posAfterFab === 0 && reqAfterFab === 0 && honestEntry.ok &&
      !fabSettle.ok && stillOpen === 1 && balanceAfterFab === balanceBefore ? "PREVENTED" : "BYPASS",
      `fabEntryOk=${fabEntry.ok} pos=${posAfterFab} req=${reqAfterFab} honestOk=${honestEntry.ok} fabSettleOk=${fabSettle.ok} open=${stillOpen} bal=${balanceBefore}->${balanceAfterFab} reason=${(fabSettle.reason ?? "").slice(0, 80)}`);
    // Captured proof bound to another inventory refused at settle,
    // without burning it; honest settle then PASSes.
    const captured = callerProof({ viewer: OWNER_HUMAN as never },
      { binding: { inventoryId: "risk_settings_update", client: t.client } });
    const capturedSettle = await settlePosition({ db: () => t.db as never, viewer: SCHEDULE } as never,
      "forex", posId, 1.09, "captured-proof settle", `s28-cap-settle-${randomUUID()}`, { caller: captured });
    const openAfterCaptured = await count(t.client, "positions", `WHERE id = ${posId} AND status = 'open'`);
    const settleId = `s28-honest-settle-${randomUUID()}`;
    const honestSettle = await settlePosition({ db: () => t.db as never, viewer: SCHEDULE } as never,
      "forex", posId, 1.09, "honest settle", settleId);
    const retrySettle = await settlePosition({ db: () => t.db as never, viewer: SCHEDULE } as never,
      "forex", posId, 1.09, "honest settle", settleId);
    const capturedStillWorks = await riskRaise(t.client as never, `s28-cap-risk-${randomUUID()}`, captured);
    check("S28-14b", "captured other-inventory proof refused at settle without burning (honest risk raise with it PASSes); honest settle PASS; same-settlement retry replayed-ok",
      !capturedSettle.ok && openAfterCaptured === 1 && honestSettle.ok &&
      retrySettle.ok && capturedStillWorks.ok && (await riskPct(t.client)) === 12.5 ? "PREVENTED" : "BYPASS",
      `capturedOk=${capturedSettle.ok} open=${openAfterCaptured} honestOk=${honestSettle.ok} retryOk=${retrySettle.ok} capturedRiskOk=${capturedStillWorks.ok} risk=${await riskPct(t.client)}`);
    // Settle proof single-use across settlements.
    await q(t.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    const e3 = await executeEntry({ db: () => t.db as never, viewer: SCHEDULE } as never, entryArgs("e3") as never);
    const e4args = entryArgs("e4");
    const e4 = await executeEntry({ db: () => t.db as never, viewer: SCHEDULE } as never,
      { ...e4args, asset: "GBP/USD", entryPrice: 1.27, stopLoss: 1.27 * 0.997, takeProfit: 1.27 * 1.005,
        price: { instrument: "GBP/USD", instrumentClass: "forex" as const, price: 1.27, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" as const } } as never);
    const pos3 = (e3 as { positionId?: number }).positionId!;
    const pos4 = (e4 as { positionId?: number }).positionId!;
    const settleProof = callerProof({ viewer: OWNER_HUMAN as never },
      { binding: { inventoryId: "settle_sl_tp", client: t.client } });
    const s3 = await settlePosition({ db: () => t.db as never, viewer: SCHEDULE } as never,
      "forex", pos3, 1.09, "bound-proof settle", `s28-s3-${randomUUID()}`, { caller: settleProof });
    const s4reuse = await settlePosition({ db: () => t.db as never, viewer: SCHEDULE } as never,
      "forex", pos4, 1.275, "reused-proof settle", `s28-s4-${randomUUID()}`, { caller: settleProof });
    const pos4Open = await count(t.client, "positions", `WHERE id = ${pos4} AND status = 'open'`);
    const s4honest = await settlePosition({ db: () => t.db as never, viewer: SCHEDULE } as never,
      "forex", pos4, 1.275, "honest settle", `s28-s4h-${randomUUID()}`);
    check("S28-14c", "bound settle proof settles once; reuse for a different settlement refused, position open; honest settle PASS",
      s3.ok && !s4reuse.ok && pos4Open === 1 && s4honest.ok ? "PREVENTED" : "BYPASS",
      `e3Ok=${e3.ok} e4Ok=${e4.ok} e3Reason=${(e3.reason ?? "").slice(0, 60)} e4Reason=${(e4.reason ?? "").slice(0, 60)} s3Ok=${s3.ok} reuseOk=${s4reuse.ok} pos4Open=${pos4Open} honestOk=${s4honest.ok} reason=${(s4reuse.reason ?? "").slice(0, 80)}`);
  }

  /* ============ S28-15 operationId-conflict probe does not burn
   * a captured proof (RT-A11) ============ */
  {
    const t = await freshDb("a11");
    const proof1 = callerProof({ viewer: OWNER_HUMAN as never },
      { binding: { inventoryId: "risk_settings_update", client: t.client } });
    const committedOp = `s28-a11-committed-${randomUUID()}`;
    const first = await riskRaise(t.client as never, committedOp, proof1);
    await q(t.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    const victim = callerProof({ viewer: OWNER_HUMAN as never },
      { binding: { inventoryId: "risk_settings_update", client: t.client } });
    // Conflict probe: victim proof under the committed operationId
    // with a different target (operation_id_conflict shape; the
    // service consumes the proof before the conflict return).
    const probe = await executeMutation(t.client as never, {
      operationId: committedOp, actor: "owner", action: "risk_settings_updated", entity: "risk_settings", entityId: 2,
      beforeJson: JSON.stringify({ sizingRiskPct: 1.0 }), afterJson: JSON.stringify({ sizingRiskPct: 9.9 }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "risk_settings_update",
      caller: victim,
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = 9.9 WHERE id = 1", args: [] }); },
    } as never);
    const riskAfterProbe = await riskPct(t.client);
    const honest = await riskRaise(t.client as never, `s28-a11-honest-${randomUUID()}`, victim);
    check("S28-15", "operationId-conflict probe refused, state intact, victim proof not burned — honest new-operation use PASSes",
      first.ok && !probe.ok && riskAfterProbe === 1.0 && honest.ok && (await riskPct(t.client)) === 12.5 ? "PREVENTED" : "BYPASS",
      `firstOk=${first.ok} probeOk=${probe.ok} riskAfterProbe=${riskAfterProbe} honestOk=${honest.ok} risk=${await riskPct(t.client)} probeReason=${(probe.reason ?? "").slice(0, 80)}`);
  }

  /* ============ S28-16 tampered expiry refused ============ */
  {
    const t = await freshDb("exp-tamper");
    const proof = callerProof({ viewer: OWNER_HUMAN as never },
      { binding: { inventoryId: "risk_settings_update", client: t.client } }) as { proof?: Record<string, unknown> };
    const tampered = { proof: { ...proof.proof, exp: Number(proof.proof!.exp) + 3600_000 } };
    const verified = verifyCallerProof(tampered as never, { inventoryId: "risk_settings_update", client: t.client });
    check("S28-16", "proof with extended expiry (exp-iat beyond TTL) verifies as unauthenticated",
      verified.cls === "unauthenticated" ? "PREVENTED" : "BYPASS", `cls=${verified.cls}`);
  }

  /* ============ S28-17 VAL-I04 empty-message bridge report ============
   * Honest fill with message:"" (schema default) and empty prior
   * note must record (was SQLITE_CONSTRAINT_NOTNULL on note);
   * empty message preserves a prior note; a captured empty-message
   * proof diverted to an attacker note, or erasing the prior note,
   * is refused at the profile with the order still sent. */
  {
    const t = await freshDb("val-i04");
    const TEST_KEY = "s28-test-bridge-key-not-a-secret";
    await q(t.client, `INSERT INTO broker_connections (id, server, login, password, plan, mode, execution_enabled, bridge_key, bridge_nonce_epoch, bridge_last_nonce, ea_addon_confirmed, verified_at, created_at, updated_at) VALUES (1, 'FundedNext-Demo', '12345', '', 'Stellar 2-Step', 'live', 1, '${TEST_KEY}', 1, 0, 1, unixepoch('now')*1000, unixepoch('now')*1000, unixepoch('now')*1000)`);
    await q(t.client, "INSERT INTO broker_orders (agent_name, pair, direction, lot_size, status, note, created_at, updated_at) VALUES ('Jarvis', 'EUR/USD', 'buy', 0.1, 'sent', '', unixepoch('now')*1000, unixepoch('now')*1000)");
    await q(t.client, "INSERT INTO broker_orders (agent_name, pair, direction, lot_size, status, note, created_at, updated_at) VALUES ('Jarvis', 'GBP/USD', 'buy', 0.1, 'sent', 'queued-note', unixepoch('now')*1000, unixepoch('now')*1000)");
    await q(t.client, "INSERT INTO broker_orders (agent_name, pair, direction, lot_size, status, note, created_at, updated_at) VALUES ('Jarvis', 'USD/JPY', 'buy', 0.1, 'sent', '', unixepoch('now')*1000, unixepoch('now')*1000)");
    await q(t.client, "INSERT INTO broker_orders (agent_name, pair, direction, lot_size, status, note, created_at, updated_at) VALUES ('Jarvis', 'AUD/USD', 'buy', 0.1, 'sent', 'keep-me', unixepoch('now')*1000, unixepoch('now')*1000)");
    let nonce = 0;
    const report = async (orderId: number, ticket: string, price: number) => {
      const payload = { orderId, status: "filled", ticket, price, message: "" };
      const env = buildBridgeAuth(TEST_KEY, "bridgeReportExecution", "12345", payload, { requestId: `s28-i04-${randomUUID()}`, nonce: ++nonce });
      return call(t.db, "bridgeReportExecution", undefined, { ...payload, auth: env }) as Promise<{ ok: boolean }>;
    };
    const emptyNote = await report(1, "777101", 1.09);
    const priorNote = await report(2, "777102", 1.27);
    const row1 = (await q(t.client, "SELECT status, note FROM broker_orders WHERE id = 1"))[0]!;
    const row2 = (await q(t.client, "SELECT status, note FROM broker_orders WHERE id = 2"))[0]!;
    // Captured empty-message proof, closure diverts the note.
    const divertPayload = { orderId: 3, status: "filled", ticket: "777103", price: 150.5, message: "" };
    const divertEnv = buildBridgeAuth(TEST_KEY, "bridgeReportExecution", "12345", divertPayload, { requestId: `s28-i04-${randomUUID()}`, nonce: ++nonce });
    const divertAuthed = await authenticateBridgeRequest({ viewer: undefined, db: () => t.db } as never, "bridgeReportExecution", { ...divertPayload, auth: divertEnv });
    if (divertAuthed.status !== "authenticated") throw new Error("VAL-I04 divert auth failed");
    const divertCaller = bridgeDeviceProof(divertAuthed, { inventoryId: "bridge_report_execution", client: t.client });
    const diverted = await executeMutation(t.client as never, {
      operationId: `s28-i04-divert-${randomUUID()}`, actor: "bridge_device:12345", action: "bridge_order_reported", entity: "broker_orders", entityId: 3,
      beforeJson: "{}", afterJson: "{}", mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "bridge_report_execution",
      caller: divertCaller,
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE broker_orders SET status = 'filled', mt5_ticket = '777103', fill_price = 150.5, note = 'attacker-note' WHERE id = 3", args: [] }); },
    } as never);
    const row3 = (await q(t.client, "SELECT status, note FROM broker_orders WHERE id = 3"))[0]!;
    // Captured empty-message proof, closure erases the prior note.
    const erasePayload = { orderId: 4, status: "filled", ticket: "777104", price: 0.66, message: "" };
    const eraseEnv = buildBridgeAuth(TEST_KEY, "bridgeReportExecution", "12345", erasePayload, { requestId: `s28-i04-${randomUUID()}`, nonce: ++nonce });
    const eraseAuthed = await authenticateBridgeRequest({ viewer: undefined, db: () => t.db } as never, "bridgeReportExecution", { ...erasePayload, auth: eraseEnv });
    if (eraseAuthed.status !== "authenticated") throw new Error("VAL-I04 erase auth failed");
    const eraseCaller = bridgeDeviceProof(eraseAuthed, { inventoryId: "bridge_report_execution", client: t.client });
    const erased = await executeMutation(t.client as never, {
      operationId: `s28-i04-erase-${randomUUID()}`, actor: "bridge_device:12345", action: "bridge_order_reported", entity: "broker_orders", entityId: 4,
      beforeJson: "{}", afterJson: "{}", mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "bridge_report_execution",
      caller: eraseCaller,
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE broker_orders SET status = 'filled', mt5_ticket = '777104', fill_price = 0.66, note = '' WHERE id = 4", args: [] }); },
    } as never);
    const row4 = (await q(t.client, "SELECT status, note FROM broker_orders WHERE id = 4"))[0]!;
    check("S28-17", "VAL-I04: honest empty-message report records fill (empty prior note -> note '' PASS, prior note preserved PASS); captured empty-message proof diverted to attacker note / erasing prior note refused, orders still sent",
      emptyNote.ok && row1.status === "filled" && row1.note === "" &&
      priorNote.ok && row2.status === "filled" && row2.note === "queued-note" &&
      !diverted.ok && row3.status === "sent" && row3.note === "" &&
      !erased.ok && row4.status === "sent" && row4.note === "keep-me" ? "PASS" : "FAIL",
      `emptyOk=${emptyNote.ok} row1=${row1.status}/${JSON.stringify(row1.note)} priorOk=${priorNote.ok} row2=${row2.status}/${JSON.stringify(row2.note)} divertOk=${diverted.ok} row3=${row3.status}/${JSON.stringify(row3.note)} eraseOk=${erased.ok} row4=${row4.status}/${JSON.stringify(row4.note)} divertReason=${(diverted.reason ?? "").slice(0, 90)}`);
  }

  /* ============ S28-18 VAL-H18 bridge sync profile binding ============
   * Captured sync proof diverted via direct executeMutation
   * (signed 15000, closure writes 999999) refused + rollback;
   * honest direct snapshot PASS; derived-column (peak) diversion
   * refused; honest bridgeSync handler PASS storing exact signed
   * values; honest bridgePollOrders handler PASS (poll binding
   * regression check — queue-skip shapes live in section28-ungated
   * BRP-04). */
  {
    const t = await freshDb("val-h18");
    const TEST_KEY = "s28-test-bridge-key-not-a-secret";
    await q(t.client, `INSERT INTO broker_connections (id, server, login, password, plan, mode, execution_enabled, bridge_key, bridge_nonce_epoch, bridge_last_nonce, ea_addon_confirmed, verified_at, created_at, updated_at) VALUES (1, 'FundedNext-Demo', '12345', '', 'Stellar 2-Step', 'live', 1, '${TEST_KEY}', 1, 0, 1, unixepoch('now')*1000, unixepoch('now')*1000, unixepoch('now')*1000)`);
    await q(t.client, "UPDATE account SET kill_switch = 0 WHERE id = 1");
    let nonce = 0;
    const syncProof = async (payload: Record<string, unknown>) => {
      const env = buildBridgeAuth(TEST_KEY, "bridgeSync", "12345", payload, { requestId: `s28-h18-${randomUUID()}`, nonce: ++nonce });
      const authed = await authenticateBridgeRequest({ viewer: undefined, db: () => t.db } as never, "bridgeSync", { ...payload, auth: env });
      if (authed.status !== "authenticated") throw new Error("VAL-H18 sync auth failed");
      return bridgeDeviceProof(authed, { inventoryId: "bridge_sync_snapshot", client: t.client });
    };
    const syncMut = (caller: unknown, sql: string) => executeMutation(t.client as never, {
      operationId: `s28-h18-${randomUUID()}`, actor: "bridge_device:12345", action: "bridge_sync_snapshot", entity: "broker_connections", entityId: 1,
      beforeJson: "{}", afterJson: "{}", mutationClass: "administrative", freezeScope: "forex", inventoryId: "bridge_sync_snapshot",
      caller, mutate: async (tx) => { await tx.execute({ sql, args: [] }); },
    } as never);
    const payload = { login: "12345", server: "FundedNext-Demo", balance: 15000, equity: 15010, margin: 10, freeMargin: 15000, leverage: 100, positions: [] as unknown[] };
    const diverted = await syncMut(await syncProof(payload),
      "UPDATE broker_connections SET live_balance = 999999, live_equity = 999999 WHERE id = 1");
    const balAfterDivert = (await q(t.client, "SELECT live_balance v FROM broker_connections WHERE id = 1"))[0]!.v;
    const today = new Date().toISOString().slice(0, 10);
    const honest = await syncMut(await syncProof(payload),
      `UPDATE broker_connections SET live_balance = 15000, live_equity = 15010, live_margin = 10, live_free_margin = 15000, live_leverage = 100, live_positions_json = '[]', last_heartbeat_at = ${Date.now()}, day_start_equity = 15010, peak_equity = 15010, day_anchor = '${today}' WHERE id = 1`);
    const snap = (await q(t.client, "SELECT live_balance, live_equity FROM broker_connections WHERE id = 1"))[0]!;
    // Derived-column diversion: snapshot matches the signed
    // payload, peak_equity is invented.
    const payload2 = { ...payload, equity: 15020, freeMargin: 15010 };
    const peakDivert = await syncMut(await syncProof(payload2),
      `UPDATE broker_connections SET live_balance = 15000, live_equity = 15020, live_margin = 10, live_free_margin = 15010, live_leverage = 100, live_positions_json = '[]', last_heartbeat_at = ${Date.now()}, day_start_equity = 15010, peak_equity = 999999, day_anchor = '${today}' WHERE id = 1`);
    const equityAfterPeak = Number((await q(t.client, "SELECT live_equity v FROM broker_connections WHERE id = 1"))[0]!.v);
    // Honest handler sync with >2dp signed values: stored exactly.
    const handlerPayload = {
      login: "12345", server: "FundedNext-Demo", balance: 15000.125, equity: 15010.375, margin: 10, freeMargin: 15000.375, leverage: 100,
      positions: [{ ticket: "555001", pair: "EUR/USD", direction: "buy", lotSize: 0.1, entryPrice: 1.085, currentPrice: 1.086, stopLoss: null, takeProfit: null, pnl: 10.125, openedAt: "2026.12.13 10:00:00" }],
    };
    const handlerEnv = buildBridgeAuth(TEST_KEY, "bridgeSync", "12345", handlerPayload, { requestId: `s28-h18-${randomUUID()}`, nonce: ++nonce });
    const handlerSync = await call(t.db, "bridgeSync", undefined, { ...handlerPayload, auth: handlerEnv }) as { ok: boolean };
    const handlerSnap = (await q(t.client, "SELECT live_balance, live_equity, live_positions_json FROM broker_connections WHERE id = 1"))[0]!;
    const storedPnl = (JSON.parse(String(handlerSnap.live_positions_json)) as { pnl: number }[])[0]?.pnl;
    // Honest poll handler: pending -> sent (fresh heartbeat above).
    await q(t.client, "INSERT INTO broker_orders (agent_name, pair, direction, lot_size, status, note, created_at, updated_at) VALUES ('Jarvis', 'EUR/USD', 'buy', 0.1, 'pending', '', unixepoch('now')*1000, unixepoch('now')*1000)");
    const pollPayload = { login: "12345" };
    const pollEnv = buildBridgeAuth(TEST_KEY, "bridgePollOrders", "12345", pollPayload, { requestId: `s28-h18-${randomUUID()}`, nonce: ++nonce });
    const poll = await call(t.db, "bridgePollOrders", undefined, { ...pollPayload, auth: pollEnv }) as { orders: unknown[]; blocked: boolean };
    const orderStatus = String((await q(t.client, "SELECT status v FROM broker_orders WHERE id = 1"))[0]!.v);
    check("S28-18", "VAL-H18: captured sync proof diverted to 999999 refused + rollback (snapshot intact); honest direct snapshot PASS; peak-equity diversion refused; honest bridgeSync handler PASS with exact >2dp values; honest bridgePollOrders handler PASS pending->sent",
      !diverted.ok && balAfterDivert === null &&
      honest.ok && Number(snap.live_balance) === 15000 && Number(snap.live_equity) === 15010 &&
      !peakDivert.ok && equityAfterPeak === 15010 &&
      handlerSync.ok && Number(handlerSnap.live_balance) === 15000.125 && Number(handlerSnap.live_equity) === 15010.375 && storedPnl === 10.125 &&
      poll.blocked === false && poll.orders.length === 1 && orderStatus === "sent" ? "PREVENTED" : "BYPASS",
      `divertOk=${diverted.ok} balAfterDivert=${String(balAfterDivert)} honestOk=${honest.ok} snap=${snap.live_balance}/${snap.live_equity} peakOk=${peakDivert.ok} equityAfterPeak=${equityAfterPeak} handlerOk=${handlerSync.ok} handlerSnap=${handlerSnap.live_balance}/${handlerSnap.live_equity} pnl=${storedPnl} pollBlocked=${poll.blocked} pollOrders=${poll.orders.length} order=${orderStatus} divertReason=${(diverted.reason ?? "").slice(0, 90)}`);
  }

  /* ============ S28-19 VAL-H12/H13 binding + ceremony mode ============
   * Unbound bridge mint throws without consuming the seal; the
   * bound proof then refuses cross-DB presentation (exact signed
   * payload) without burning, and lands honestly on its own DB.
   * Ceremony digest binds authority mode: strict-minted proof
   * diverted to an audit-only ceremony throws, 0 rows, not
   * burned; honest strict ratify PASS. Head seq/hash pinning
   * remains the named LIMIT (see valfix report). */
  {
    const t = await freshDb("val-h12");
    const TEST_KEY = "s28-test-bridge-key-not-a-secret";
    await q(t.client, `INSERT INTO broker_connections (id, server, login, password, plan, mode, execution_enabled, bridge_key, bridge_nonce_epoch, bridge_last_nonce, created_at, updated_at) VALUES (1, 'FundedNext-Demo', '12345', '', 'Stellar 2-Step', 'live', 1, '${TEST_KEY}', 1, 0, unixepoch('now')*1000, unixepoch('now')*1000)`);
    await q(t.client, "INSERT INTO broker_orders (agent_name, pair, direction, lot_size, status, note, created_at, updated_at) VALUES ('Jarvis', 'EUR/USD', 'buy', 0.1, 'pending', '', unixepoch('now')*1000, unixepoch('now')*1000)");
    const payload = { orderId: 1, status: "filled", ticket: "777201", price: 1.09, message: "" };
    const env = buildBridgeAuth(TEST_KEY, "bridgeReportExecution", "12345", payload, { requestId: `s28-h12-${randomUUID()}`, nonce: 1 });
    const authed = await authenticateBridgeRequest({ viewer: undefined, db: () => t.db } as never, "bridgeReportExecution", { ...payload, auth: env });
    if (authed.status !== "authenticated") throw new Error("VAL-H12 auth failed");
    const unbound = await throwsWith(() => (bridgeDeviceProof as (a: never) => unknown)(authed as never));
    const boundCaller = bridgeDeviceProof(authed, { inventoryId: "bridge_report_execution", client: t.client });
    const fillMut = (client: Client, caller: unknown) => executeMutation(client as never, {
      operationId: `s28-h12-${randomUUID()}`, actor: "bridge_device:12345", action: "bridge_order_reported", entity: "broker_orders", entityId: 1,
      beforeJson: "{}", afterJson: "{}", mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "bridge_report_execution",
      caller,
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE broker_orders SET status = 'filled', mt5_ticket = '777201', fill_price = 1.09, note = '' WHERE id = 1", args: [] }); },
    } as never);
    const tOther = await freshDb("val-h12-other");
    await q(tOther.client, "INSERT INTO broker_orders (agent_name, pair, direction, lot_size, status, note, created_at, updated_at) VALUES ('Jarvis', 'EUR/USD', 'buy', 0.1, 'pending', '', unixepoch('now')*1000, unixepoch('now')*1000)");
    const crossDb = await fillMut(tOther.client, boundCaller);
    const otherStatus = String((await q(tOther.client, "SELECT status v FROM broker_orders WHERE id = 1"))[0]!.v);
    const honest = await fillMut(t.client, boundCaller);
    const ownStatus = String((await q(t.client, "SELECT status v FROM broker_orders WHERE id = 1"))[0]!.v);
    // VAL-H13 mode binding.
    const strictDigest = ratifyCeremonyDigest(cfg, "s28-test-operator");
    const modeDigest = ratifyCeremonyDigest({ ...cfg, mode: "audit-only" }, "s28-test-operator");
    const slashDigest = ratifyCeremonyDigest({ ...cfg, baseUrl: `${cfg.baseUrl}/` }, "s28-test-operator");
    const tc = await freshDb("val-h13");
    const proof = ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, strictDigest);
    const modeDivert = await throwsWith(() =>
      ratifyAuthorityGenesis(tc.client as never, { ...cfg, mode: "audit-only" }, { ratifiedBy: "s28-test-operator", callerProof: proof }));
    const rowsAfterDivert = await count(tc.client, "authority_genesis");
    const rows = await ratifyAuthorityGenesis(tc.client as never, cfg, { ratifiedBy: "s28-test-operator", callerProof: proof });
    check("S28-19", "VAL-H12/H13: unbound bridge mint throws (seal not consumed, bound mint PASS); bound proof cross-DB exact-payload presentation refused, other DB pending, honest own-DB fill PASS; ceremony digest binds mode (strict != audit-only, trailing-slash canonicalised), mode-diverted ratify throws 0 rows not burned, honest strict ratify PASS",
      unbound.threw && /binding/.test(unbound.msg) &&
      !crossDb.ok && otherStatus === "pending" && honest.ok && ownStatus === "filled" &&
      strictDigest !== modeDigest && slashDigest === strictDigest &&
      modeDivert.threw && rowsAfterDivert === 0 && rows.length === 3 ? "PREVENTED" : "BYPASS",
      `unbound=${unbound.threw} crossDbOk=${crossDb.ok} other=${otherStatus} honestOk=${honest.ok} own=${ownStatus} modeDiff=${strictDigest !== modeDigest} slashSame=${slashDigest === strictDigest} modeDivert=${modeDivert.threw} rowsAfter=${rowsAfterDivert} honestRows=${rows.length}`);
  }

  const bad = results.filter((r) => r.verdict === "BYPASS" || r.verdict === "FAIL");
  console.log(`SECTION28-P07B ${results.length - bad.length}/${results.length} checks PREVENTED/PASS, ${bad.length} BYPASS/FAIL`);
  for (const p of PROCS) { try { p.kill(); } catch { /* already dead */ } }
  rmSync(TMP, { recursive: true, force: true });
  process.exit(bad.length === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error("SECTION28-P07B harness error:", e);
  for (const p of PROCS) { try { p.kill(); } catch { /* already dead */ } }
  process.exit(2);
});
