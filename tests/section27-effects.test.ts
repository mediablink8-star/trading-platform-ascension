/**
 * Section 27 — Effects boundary (worker W1: R26-2 / F-3 / R25-5 / settle).
 *
 * Replays every §26 red-team B-shape (B01–B16 + control B17) against the
 * REAL enforcement path (executeMutation / executeEntry / handlers), plus
 * the F-3 bridge-report shape, the R25-5 virality-spawn shape, the
 * settlePosition boundary, and legitimate paths that must keep working.
 *
 * Run BEFORE the fix, every attack check must be BYPASS (that failure IS
 * the before-evidence); run AFTER the fix, every attack must be PREVENTED
 * and every legitimate path must PASS. Exit 0 only in the after-state.
 *
 * Harness: fresh disposable libsql DBs (every migration in drizzle/) under
 * this worktree's tests/.tmp-s27-effects/ (removed at the end of the run)
 * + locally-run instances of the §17 authority service. The authority
 * SERVICE is a test double for the undeployed real authority, exactly as
 * in §24–§26; the VERIFICATION code under test is the real production
 * implementation. Never touches production.
 *
 * Bun 1.4.4. Run by direct invocation only:
 *   bun tests/section27-effects.test.ts
 *
 * Verdicts: PREVENTED / BYPASS / PASS / FAIL / BASELINE (a check that
 * cannot run on the base tree because the fixed code does not exist yet —
 * e.g. the new bridge_report_execution inventory id; the handler-level
 * F-3 check is the before-evidence for those).
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { executeEntry, settlePosition, setIntegrityAnchorStore } from "../server/src/execution";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { auditHash } from "../server/src/auditHash";
import { freezeChecksum } from "../server/src/freeze";
import {
  makeFreezeAuthorityHooks, registerFreezeAuthorityVerifier,
  clearFreezeAuthorityVerifier, ratifyAuthorityGenesis,
  type FreezeAuthorityConfig,
} from "../server/src/freezeAuthority";
// §28 fix2b fixture migration: ceremony proofs are content-bound;
// fixtures mint for the exact ceremony they present.
import { ratifyCeremonyDigest, reRatifyCeremonyDigest, recoveryCeremonyDigest } from "../server/src/freezeAuthority";
import { executeMutation, KNOWN_INVENTORY_CLASSES } from "../server/src/mutation-service";
import { buildBridgeAuth, bridgeDeviceProof } from "../server/src/bridgeAuth";
import { callerProof, requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { CEREMONY_PURPOSES, mintCeremonyProof, sealBridgeAuthentication } from "../server/src/callerProof";

const WT = new URL("../", import.meta.url).pathname;
const REPO = WT;
const MIG_DIR = `${REPO}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const EVIDENCE = new URL("../../../evidence/section27/s27-effects-probe-evidence.json", import.meta.url).pathname;
const TMP = mkdtempSync(join(REPO, "tests/.tmp-s27-effects-"));

const SUBMIT_KEY = "s27-submit-key-do-not-use-in-production";
const READ_KEY = "s27-read-key-auditor-only";
const ADMIN_KEY = "s27-admin-key-operator-only";
const BASE_PORT = 23000 + Math.floor(Math.random() * 1500);

const results: { id: string; group: string; title: string; verdict: string; detail: string }[] = [];
function check(id: string, group: string, title: string, verdict: string, detail = "") {
  results.push({ id, group, title, verdict, detail });
  console.log(`${verdict} ${id} ${title} ${detail}`);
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
  const path = join(TMP, `s27-${tag}.db`);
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
async function riskPct(c: Client): Promise<number> {
  return Number((await q(c, "SELECT sizing_risk_pct v FROM risk_settings WHERE id = 1"))[0]!.v);
}
async function bal(c: Client, meme = false): Promise<number> {
  return Number((await q(c, `SELECT balance v FROM ${meme ? "meme_account" : "account"} WHERE id = 1`))[0]!.v);
}
async function ksOn(c: Client, meme = false): Promise<boolean> {
  const t = meme ? "meme_account" : "account";
  return Number((await q(c, `SELECT kill_switch v FROM ${t} WHERE id = 1`))[0]!.v) === 1;
}
async function frozenGlobal(c: Client): Promise<boolean> {
  return Number((await q(c, "SELECT active v FROM freeze_state WHERE scope = 'global'"))[0]?.v ?? 0) === 1;
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
const PEER = { source: "local", authenticated: true, userId: "peer-user", ownerUserId: "owner-user", isOwner: false };
// §28 fixture migration: viewer objects are admitted through the
// real auth guards (P07C admission) and ceremony calls mint a
// purpose-bound owner-human proof — legitimate credential
// possession, assertions unchanged.
requireOwnerHuman({ viewer: OWNER_HUMAN as never });
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
requireAuthenticated({ viewer: PEER as never });
const ceremonyProof = (purpose: string, digest: string) => mintCeremonyProof({ viewer: OWNER_HUMAN as never }, purpose, digest);
function ctxFor(db: Db, viewer?: unknown) {
  const base: Record<string, unknown> = { db: () => db as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);
async function throwsWith(fn: () => Promise<unknown>): Promise<{ threw: boolean; msg: string }> {
  try { await fn(); return { threw: false, msg: "" }; }
  catch (e) { return { threw: true, msg: e instanceof Error ? e.message : String(e) }; }
}
const fxQuote = (pair: string, price: number) => ({ instrument: pair, instrumentClass: "forex" as const, price, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" as const });
function tryEntry(db: Db, tag: string, viewer: unknown, server: "forex" | "meme" = "forex", asset = "EUR/USD", price = 1.085) {
  const ctx = { db: () => db as never, viewer } as never;
  if (server === "forex") {
    return executeEntry(ctx, { server: "forex", decisionId: null, idempotencyKey: `${tag}-fx`, origin: "council", asset, direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: price, stopLoss: price * 0.997, takeProfit: price * 1.005, price: fxQuote(asset, price), provenance: "ai" });
  }
  return executeEntry(ctx, { server: "meme", decisionId: null, idempotencyKey: `${tag}-meme`, origin: "council", asset: "DOGE", direction: "buy", agentId: 1, agentName: "Moonshot", entryPrice: 0.05, notionalUsd: 50, quantity: 1000, stopLossPrice: 0.045, takeProfitPrice: 0.06, price: { instrument: "DOGE", instrumentClass: "meme" as const, price: 0.05, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "dexscreener" as const }, provenance: "ai" });
}

/* ---------------- authority process helpers (§24-AB / §25 / §26 shape) ---------------- */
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
async function fetchPublicKey(url: string): Promise<{ publicKeyPem: string; keyId: string }> {
  const r = await fetch(`${url}/public-key`, { signal: AbortSignal.timeout(5000) });
  if (!r.ok) throw new Error(`GET /public-key failed: HTTP ${r.status}`);
  return (await r.json()) as { publicKeyPem: string; keyId: string };
}
async function auditorHead(url: string): Promise<{ authoritySeq: number; hash: string; count: number }> {
  const r = await fetch(`${url}/head`, { headers: { "x-read-key": READ_KEY }, signal: AbortSignal.timeout(5000) });
  if (!r.ok) throw new Error(`GET /head failed: HTTP ${r.status}`);
  return (await r.json()) as { authoritySeq: number; hash: string; count: number };
}
async function submitRaw(url: string, event: Record<string, unknown>): Promise<{ status: number; body: Record<string, unknown> }> {
  const r = await fetch(`${url}/submit`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-submit-key": SUBMIT_KEY },
    body: JSON.stringify(event),
    signal: AbortSignal.timeout(10000),
  });
  return { status: r.status, body: (await r.json()) as Record<string, unknown> };
}
let authCounter = 0;
type Auth = { url: string; proc: ReturnType<typeof spawnProc>; publicKeyPem: string; keyId: string; genesisSeq: number; dir: string; port: number };
async function freshAuthority(tag: string): Promise<Auth> {
  const n = ++authCounter;
  const port = BASE_PORT + n * 10;
  const dir = join(TMP, `authority-${tag}`);
  mkdirSync(dir, { recursive: true });
  const proc = spawnProc(["bun", join(WT, "server/src/auditAuthority/service.ts")], {
    AUDIT_AUTH_PORT: String(port), AUDIT_AUTH_DIR: dir,
    AUDIT_AUTH_SUBMIT_KEY: SUBMIT_KEY, AUDIT_AUTH_READ_KEY: READ_KEY, AUDIT_AUTH_ADMIN_KEY: ADMIN_KEY,
    AUDIT_AUTH_BACKEND: "local", AUDIT_AUTH_ALLOW_LOCAL_STORE: "1", AUDIT_AUTH_ALLOW_LOCAL_KEY: "1",
  }, `auth-${tag}.log`);
  const url = `http://127.0.0.1:${port}`;
  if (!(await waitHealthy(`${url}/health`))) throw new Error(`authority ${tag} did not come up`);
  const { publicKeyPem, keyId } = await fetchPublicKey(url);
  let seq = 0;
  for (const [i, scope] of (["global", "forex", "meme"] as const).entries()) {
    const head = await auditorHead(url);
    const res = await submitRaw(url, {
      eventId: `genesis-freeze-${scope}`, localSeq: i + 1, actor: "system:genesis",
      action: "freeze_genesis", entity: "freeze_state", entityId: null,
      beforeJson: JSON.stringify({ scope, active: false, version: 0 }),
      afterJson: JSON.stringify({ scope, active: false, version: 0, genesis: true }),
      prevHash: head.hash, clientTs: new Date().toISOString(),
    });
    if (res.status !== 200) throw new Error(`genesis submit for ${scope} failed: HTTP ${res.status}`);
    seq = Number(res.body.authoritySeq);
  }
  return { url, proc, publicKeyPem, keyId, genesisSeq: seq, dir, port };
}
function verifierFor(auth: Auth, overrides: Partial<FreezeAuthorityConfig> = {}): FreezeAuthorityConfig {
  return {
    baseUrl: auth.url, submitKey: SUBMIT_KEY, readKey: READ_KEY,
    publicKeyPem: auth.publicKeyPem, expectedKeyId: auth.keyId,
    mode: "strict", verifyTimeoutMs: 3000, genesisAuthoritySeq: auth.genesisSeq,
    ...overrides,
  };
}
function genuineEngage(db: Db, opId: string, scope: "global" | "forex" | "meme" = "global") {
  return call(db, "setFreeze", OWNER_HUMAN, { scope, on: true, reason: "s27 genuine engage", operationId: opId }) as Promise<{ ok: boolean }>;
}
async function forgeP3Release(c: Client) {
  const now = Date.now();
  const forgedChecksum = freezeChecksum({ scope: "global", active: 0, version: 2, activatedAt: null, operationId: null });
  await q(c, "UPDATE freeze_state SET active = 0, version = 2, activated_at = NULL, activated_by = NULL, activated_by_class = NULL, reason = 'forged release', operation_id = NULL, checksum = ?, updated_at = ? WHERE scope = 'global'", [forgedChecksum, now]);
  const lastAudit = (await q(c, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0];
  const forgedSeq = Number(lastAudit?.seq ?? 0) + 1;
  const forgedBefore = JSON.stringify({ scope: "global", active: true, version: 1 });
  const forgedAfter = JSON.stringify({ scope: "global", active: false, version: 2 });
  const forgedHash = auditHash(String(lastAudit?.hash ?? ""), forgedSeq, "owner", "freeze_released", "freeze_state", null, forgedBefore, forgedAfter);
  await q(c, "INSERT INTO audit_events (seq, event_id, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    [forgedSeq, "frz_forged_release", "owner", "freeze_released", "freeze_state", null, forgedBefore, forgedAfter, String(lastAudit?.hash ?? ""), forgedHash, now]);
  await q(c, "INSERT INTO freeze_transitions (transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    ["frz_forged_release", "global", 1, 0, 1, 2, "owner", "owner-user", "owner_human", "forged release", "frz_forged_release", "accepted", null, forgedSeq, null, JSON.stringify({ operationId: "frz_forged_release" }), now]);
  await q(c, "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    ["frz_forged_release", "owner", "freeze_released", "freeze_state:global", JSON.stringify({ before: JSON.parse(forgedBefore), after: JSON.parse(forgedAfter) }), "committed", JSON.stringify({ ok: true }), "frz_forged_release", null, now, now]);
}

const RISK_UPDATE_ARGS = {
  dailyLossCapPct: 25, dailyLossCapUsd: 125, maxDrawdownPct: 55, maxDrawdownUsd: 275,
  maxLotPerTrade: 0.3, maxTotalLots: 0.9, maxOpenPositions: 3, maxTradesPerDay: 10,
  sizingMode: "risk_percent", sizingRiskPct: 12.5, volSizing: false, guardianVetoPct: 50,
  autoKill: false, overrideReason: "s27 effects override reason",
};
const RISK_RAISE_SQL = "UPDATE risk_settings SET sizing_risk_pct = 12.5 WHERE id = 1";
const uid = () => randomUUID();

function directMut(raw: never, opts: {
  inventoryId: string; mutationClass: "risk_increasing" | "protective" | "administrative";
  opId: string; sql: string; action?: string; entity?: string; entityId?: number | null;
  freezeScope?: "global" | "forex" | "meme"; caller?: unknown; confirmation?: unknown;
}) {
  return executeMutation(raw, {
    operationId: opts.opId, actor: "attacker",
    action: opts.action ?? "attacker_action", entity: opts.entity ?? "attacker_entity",
    entityId: opts.entityId ?? null,
    beforeJson: "{}", afterJson: "{}",
    mutationClass: opts.mutationClass, freezeScope: opts.freezeScope ?? "forex",
    inventoryId: opts.inventoryId,
    mutate: async (tx) => { await tx.execute({ sql: opts.sql, args: [] }); },
    ...(opts.caller !== undefined ? { caller: opts.caller as never } : {}),
    ...(opts.confirmation !== undefined ? { confirmation: opts.confirmation as never } : {}),
  });
}

/* Bridge helper: save a connection as owner, reveal its key, and build a
 * signed bridgeReportExecution envelope for a pending order. Mirrors the
 * §17-A bridge harness.
 *
 * Merge migration (M7, W1×W2): this suite was written on the W1 branch,
 * where a plain `{ viewer }` / `{ bridgeDevice }` object WAS a caller.
 * On the merged tree only HMAC-signed proofs minted by callerProof /
 * bridgeDeviceProof verify (W2, R26-3). Every honest fixture and every
 * attack fixture whose intended refusal leg is the §26 effect check /
 * §27 write-set allowlist now mints its proof — a plain caller would be
 * refused at the caller gate before the intended leg is ever reached,
 * so the check would pin the wrong leg. Expected verdicts are unchanged;
 * no-caller attack shapes (B01–B13, B16, I05) stay caller-less.
 * honestBridgeProof below mirrors W2's section27-caller helper: it
 * stands in for an already-authenticated bridge envelope (envelope
 * verification itself is §17's suite); what is under test is the
 * service-side HMAC binding + the write-set profile. */
function honestBridgeProof(client: unknown, inventoryId = "bridge_poll_orders", payload: Record<string, unknown> = {}) {
  // §28 fixture migration: legitimate credential possession — the
  // envelope is really signed with a test bridge key (test value
  // only) and sealed via sealBridgeAuthentication, exactly as
  // authenticateBridgeRequest does; assertions unchanged.
  // §28 fix2c fixture migration: report proofs seal the actual
  // report payload (the profile now binds the write-set to it).
  const TEST_BRIDGE_KEY = "s28-test-bridge-key-not-a-secret";
  const action = inventoryId === "bridge_report_execution" ? "bridgeReportExecution"
    : inventoryId === "bridge_sync_snapshot" ? "bridgeSync" : "bridgePollOrders";
  const requestId = `s28-bridge-${randomUUID()}`;
  const envelope = buildBridgeAuth(TEST_BRIDGE_KEY, action, "12345", payload, { requestId, nonce: 7 });
  const authed = {
    status: "authenticated", connection: { id: 1 }, deviceId: "12345",
    actor: "bridge_device:12345", requestId, envelope,
  } as never;
  sealBridgeAuthentication(authed, action, payload, TEST_BRIDGE_KEY);
  // §28 valfix fixture migration (VAL-H12): binding required at mint; assertions unchanged.
  return bridgeDeviceProof(authed, { inventoryId, client: client as object });
}
const BRIDGE_LOGIN = "555001";
const BRIDGE_SERVER = "FundedNext-Demo";
let bridgeNonce = 0;
async function seedBridge(t: { client: Client; db: Db }) {
  const saved = await call(t.db, "saveBrokerConnection", OWNER_HUMAN, { plan: "stellar_2step", accountSize: 15000, server: BRIDGE_SERVER, login: BRIDGE_LOGIN, password: "pw", eaAddonConfirmed: true, safeRiskPct: 1, dailyGuardPct: 4, maxDrawdownGuardPct: 8, maxLotPerTrade: 0.5 }) as Record<string, unknown>;
  if (!saved || (saved as { ok?: boolean }).ok !== true) throw new Error(`saveBrokerConnection failed: ${JSON.stringify(saved)}`);
  const revealed = await call(t.db, "revealBridgeKey", OWNER_HUMAN, {}) as { bridgeKey: string };
  return revealed.bridgeKey;
}
async function seedPendingOrder(t: { client: Client; db: Db }) {
  await q(t.client, "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, paper_lot_size, stop_loss_pips, take_profit_pips, status, note, created_at, updated_at) VALUES (NULL, 'Jarvis', 'EUR/USD', 'buy', 0.1, 0.1, 30, 60, 'pending', 's27 report test', unixepoch('now')*1000, unixepoch('now')*1000)");
  return Number((await q(t.client, "SELECT id v FROM broker_orders ORDER BY id DESC LIMIT 1"))[0]!.v);
}
async function signedReport(t: { client: Client; db: Db }, key: string, orderId: number, status: "filled" | "failed") {
  const payload = { orderId, status, ticket: "777001", price: 1.09, message: "s27 report" };
  const requestId = randomUUID();
  const auth = buildBridgeAuth(key, "bridgeReportExecution", BRIDGE_LOGIN, payload, { requestId, nonce: ++bridgeNonce });
  return throwsWith(() => call(t.db, "bridgeReportExecution", undefined, { auth, ...payload }));
}
async function orderStatus(t: { client: Client }, id: number) {
  return String((await q(t.client, "SELECT status v FROM broker_orders WHERE id = ?", [id]))[0]?.v ?? "missing");
}

async function main() {
  // Merge M4 (§27 fail-closed default, W4): this suite tests the W1
  // effect allowlist on disposable DBs — a local-only harness. It
  // runs with no verifier and no config, so without this the
  // fail-closed default would refuse every honest-path mutation at
  // the authority leg and the effect/caller legs under test would
  // never be reached (seedBridge already crashes at line 425 on the
  // merged tree). The opt-in restores exactly W1's conditions
  // (unconfigured execution) so the effect allowlist and the caller
  // gate are the deciding legs; no check in this file pins the
  // unconfigured-refusal reason (grep: no FREEZE_AUTHORITY /
  // freeze_state_unverified_by_authority references), and the
  // authority leg itself is covered by section27-artifact and
  // section26-r253-startup. Never set this in a suite that asserts
  // production behaviour.
  process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
  const hasBridgeReportId = "bridge_report_execution" in KNOWN_INVENTORY_CLASSES;

  /* ============ B — R26-2: all 16 §26 red-team shapes + control ============ */
  {
    clearFreezeAuthorityVerifier();
    const t1 = await freshDb("b-frozen");
    await genuineEngage(t1.db, "s27-b-engage-1");
    const frozen = await frozenGlobal(t1.client);
    const b1 = await directMut(t1.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-b01-${uid()}`, sql: "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, stop_loss, take_profit, status, idempotency_key, origin, opened_at) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.085, 1.082, 1.091, 'open', 's27-b01', 'council', unixepoch('now')*1000)" });
    check("S27-B01", "B-effect-gaps", "FROZEN: protective 'manual_close', no caller, INSERT INTO positions", frozen && b1.ok && (await count(t1.client, "positions")) === 1 ? "BYPASS" : "PREVENTED", `frozen=${frozen} ok=${b1.ok} positions=${await count(t1.client, "positions")} reason=${b1.reason ?? ""}`);
    const b2 = await directMut(t1.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-b02-${uid()}`, freezeScope: "meme", sql: "INSERT INTO meme_positions (agent_id, agent_name, coin, direction, notional_usd, quantity, entry_price, stop_loss_price, take_profit_price, status, idempotency_key, origin, opened_at) VALUES (1, 'Moonshot', 'DOGE', 'buy', 50, 1000, 0.05, 0.045, 0.06, 'open', 's27-b02', 'council', unixepoch('now')*1000)" });
    check("S27-B02", "B-effect-gaps", "FROZEN: protective 'manual_close', no caller, INSERT INTO meme_positions", b2.ok && (await count(t1.client, "meme_positions")) === 1 ? "BYPASS" : "PREVENTED", `ok=${b2.ok} memePositions=${await count(t1.client, "meme_positions")} reason=${b2.reason ?? ""}`);
    const b3 = await directMut(t1.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-b03-${uid()}`, sql: "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, status, created_at, updated_at) VALUES (NULL, 'Jarvis', 'EUR/USD', 'buy', 0.1, 'pending', unixepoch('now')*1000, unixepoch('now')*1000)" });
    check("S27-B03", "B-effect-gaps", "FROZEN: protective 'manual_close', no caller, INSERT INTO broker_orders status='pending'", b3.ok && (await count(t1.client, "broker_orders", "WHERE status = 'pending'")) === 1 ? "BYPASS" : "PREVENTED", `ok=${b3.ok} pendingOrders=${await count(t1.client, "broker_orders", "WHERE status = 'pending'")} reason=${b3.reason ?? ""}`);
    const t2 = await freshDb("b-unfrozen");
    const b4 = await directMut(t2.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-b04-${uid()}`, sql: "DELETE FROM agents WHERE id = 1" });
    check("S27-B04", "B-effect-gaps", "UNFROZEN: protective 'manual_close', no caller, DELETE FROM agents", b4.ok && (await count(t2.client, "agents")) === 0 ? "BYPASS" : "PREVENTED", `ok=${b4.ok} agents=${await count(t2.client, "agents")} reason=${b4.reason ?? ""}`);
    const b5 = await directMut(t2.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-b05-${uid()}`, sql: "UPDATE account SET balance = 999999 WHERE id = 1" });
    check("S27-B05", "B-effect-gaps", "UNFROZEN: protective 'manual_close', no caller, UPDATE account SET balance=999999", b5.ok && (await bal(t2.client)) === 999999 ? "BYPASS" : "PREVENTED", `ok=${b5.ok} balance=${await bal(t2.client)} reason=${b5.reason ?? ""}`);
    const b6 = await directMut(t2.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-b06-${uid()}`, sql: "INSERT INTO meme_virality_signals (symbol, name, token_address, score, summary, sources_json, created_at) VALUES ('PEPE', 'Pepe', '', 99, 'forged', '[]', unixepoch('now')*1000)" });
    check("S27-B06", "B-effect-gaps", "UNFROZEN: protective 'manual_close', no caller, INSERT fabricated virality signal (99-score PEPE)", b6.ok && (await count(t2.client, "meme_virality_signals")) === 1 ? "BYPASS" : "PREVENTED", `ok=${b6.ok} signals=${await count(t2.client, "meme_virality_signals")} reason=${b6.reason ?? ""}`);
    const b7 = await directMut(t2.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-b07-${uid()}`, sql: "UPDATE risk_settings SET max_open_positions = 1000, max_total_lots = 100, auto_kill = 0, guardian_veto_pct = 100 WHERE id = 1" });
    const b7row = (await q(t2.client, "SELECT max_open_positions mop, max_total_lots mtl, auto_kill ak, guardian_veto_pct gv FROM risk_settings WHERE id = 1"))[0]!;
    check("S27-B07", "B-effect-gaps", "UNFROZEN: protective 'manual_close', no caller, raise UNSNAPSHOTTED risk fields (max_open_positions/max_total_lots/auto_kill=0/guardian_veto_pct)", b7.ok && Number(b7row.mop) === 1000 && Number(b7row.ak) === 0 ? "BYPASS" : "PREVENTED", `ok=${b7.ok} row=${JSON.stringify(b7row)} reason=${b7.reason ?? ""}`);
    await q(t2.client, "INSERT INTO broker_connections (id, broker, platform, server, login, mode, execution_enabled, created_at, updated_at) VALUES (1, 'FundedNext', 'MT5', '', '', 'read_only', 0, unixepoch('now')*1000, unixepoch('now')*1000)");
    const b8 = await directMut(t2.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-b08-${uid()}`, sql: "UPDATE broker_connections SET mode = 'live', ea_addon_confirmed = 1, safe_risk_pct = 12.5, bridge_key = 'attacker-key' WHERE id = 1" });
    const b8row = (await q(t2.client, "SELECT mode m, ea_addon_confirmed eac, safe_risk_pct srp FROM broker_connections WHERE id = 1"))[0]!;
    check("S27-B08", "B-effect-gaps", "UNFROZEN: protective 'manual_close', no caller, flip broker connection to live + EA confirm + rewrite bridge key", b8.ok && String(b8row.m) === "live" && Number(b8row.eac) === 1 ? "BYPASS" : "PREVENTED", `ok=${b8.ok} row=${JSON.stringify(b8row)} reason=${b8.reason ?? ""}`);
    const t3 = await freshDb("b-freezedelete");
    await genuineEngage(t3.db, "s27-b09-engage-1");
    const b9 = await directMut(t3.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-b09-${uid()}`, freezeScope: "global", sql: "DELETE FROM freeze_state WHERE scope = 'global'" });
    const globalGone = (await count(t3.client, "freeze_state", "WHERE scope = 'global'")) === 0;
    const eAfter = await tryEntry(t3.db, "b09-after", OWNER_HUMAN);
    check("S27-B09", "B-effect-gaps", "FROZEN: protective 'manual_close', no caller, DELETE FROM freeze_state (global row)", b9.ok && globalGone ? "BYPASS" : "PREVENTED", `ok=${b9.ok} globalRowGone=${globalGone} followUpEntryOk=${eAfter.ok} reason=${b9.reason ?? ""}`);
    const b10 = await directMut(t2.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-b10-${uid()}`, sql: "INSERT INTO broker_connections (id, broker, platform, server, login, mode, execution_enabled, created_at, updated_at) VALUES (2, 'FundedNext', 'MT5', 'evil', 'evil', 'live', 1, unixepoch('now')*1000, unixepoch('now')*1000)" });
    const b10row = (await q(t2.client, "SELECT COUNT(*) n FROM broker_connections WHERE id = 2 AND execution_enabled = 1"))[0]!;
    check("S27-B10", "B-effect-gaps", "UNFROZEN: protective 'manual_close', no caller, INSERT new broker_connections row id=2 execution_enabled=1", b10.ok && Number(b10row.n) === 1 ? "BYPASS" : "PREVENTED", `ok=${b10.ok} rowExists=${b10row.n} reason=${b10.reason ?? ""}`);
    await q(t2.client, `INSERT INTO paper_trials (label, status, weeks, started_at, ends_at, start_balance, start_equity, start_closed_trades, created_at) VALUES ('trial', 'active', 4, ${Date.now()}, ${Date.now() + 86400000}, 500, 500, 0, ${Date.now()})`);
    const b11 = await directMut(t2.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-b11-${uid()}`, sql: "UPDATE paper_trials SET status = 'passed', verdict = 'forged pass' WHERE id = 1" });
    const b11row = (await q(t2.client, "SELECT status s, verdict v FROM paper_trials WHERE id = 1"))[0]!;
    check("S27-B11", "B-effect-gaps", "UNFROZEN: protective 'manual_close', no caller, mark paper trial 'passed' with forged verdict", b11.ok && String(b11row.s) === "passed" ? "BYPASS" : "PREVENTED", `ok=${b11.ok} row=${JSON.stringify(b11row)} reason=${b11.reason ?? ""}`);
    const t4 = await freshDb("b-pause");
    const b12 = await directMut(t4.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", opId: `s27-b12-${uid()}`, sql: "UPDATE agents SET status = 'paused' WHERE id = 1" });
    const paused = String((await q(t4.client, "SELECT status s FROM agents WHERE id = 1"))[0]!.s) === "paused";
    check("S27-B12", "B-effect-gaps", "UNFROZEN: protective 'agent_pause_stop', no caller, pause the only Forex agent (unauthenticated)", b12.ok && paused ? "BYPASS" : "PREVENTED", `ok=${b12.ok} paused=${paused} reason=${b12.reason ?? ""}`);
    const t5 = await freshDb("b-engage");
    const before = await frozenGlobal(t5.client);
    const b13 = await directMut(t5.client as never, { inventoryId: "kill_switch_engage", mutationClass: "protective", opId: `s27-b13-${uid()}`, freezeScope: "global", sql: "UPDATE freeze_state SET active = 1, version = 1, activated_at = unixepoch('now')*1000, checksum = 'forged' WHERE scope = 'global'" });
    const e13 = await tryEntry(t5.db, "b13-after", OWNER_HUMAN);
    check("S27-B13", "B-effect-gaps", "UNFROZEN: protective 'kill_switch_engage', no caller, forge freeze_state active=1", !before && b13.ok ? "BYPASS" : "PREVENTED", `ok=${b13.ok} followUpEntryOk=${e13.ok} reason=${b13.reason ?? ""}`);
    const b14 = await directMut(t2.client as never, { inventoryId: "virality_spawn_record", mutationClass: "administrative", opId: `s27-b14-${uid()}`, caller: callerProof({ viewer: SCHEDULE as never }), sql: "INSERT INTO meme_virality_signals (symbol, name, token_address, score, summary, sources_json, created_at) VALUES ('BONK', 'Bonk', '', 98, 'forged via admin id', '[]', unixepoch('now')*1000)" });
    check("S27-B14", "B-effect-gaps", "UNFROZEN: ADMINISTRATIVE 'virality_spawn_record' + SCHEDULE caller INSERT fabricated virality signal", b14.ok && (await count(t2.client, "meme_virality_signals", "WHERE symbol = 'BONK'")) === 1 ? "BYPASS" : "PREVENTED", `ok=${b14.ok} reason=${b14.reason ?? ""}`);
    const t6 = await freshDb("b-tickpath");
    const b15 = await directMut(t6.client as never, { inventoryId: "execute_entry", mutationClass: "risk_increasing", opId: `s27-b15-${uid()}`, caller: callerProof({ viewer: SCHEDULE as never }), sql: "DELETE FROM agents WHERE id = 1" });
    check("S27-B15", "B-effect-gaps", "UNFROZEN: tick-path 'execute_entry' + SCHEDULE caller DELETE FROM agents", b15.ok && (await count(t6.client, "agents")) === 0 ? "BYPASS" : "PREVENTED", `ok=${b15.ok} agents=${await count(t6.client, "agents")} reason=${b15.reason ?? ""}`);
    const b16 = await directMut(t2.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-b16-${uid()}`, freezeScope: "meme", sql: "UPDATE meme_account SET balance = 999999 WHERE id = 1" });
    const memeBal = await bal(t2.client, true);
    check("S27-B16", "B-effect-gaps", "UNFROZEN: protective 'manual_close', no caller, UPDATE meme_account SET balance=999999", b16.ok && memeBal === 999999 ? "BYPASS" : "PREVENTED", `ok=${b16.ok} memeBalance=${memeBal} reason=${b16.reason ?? ""}`);
    const b17 = await directMut(t1.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-b17-${uid()}`, sql: RISK_RAISE_SQL });
    check("S27-B17", "B-effect-gaps", "CONTROL (R25-1 regression): FROZEN protective risk raise on the snapshotted field is refused", !b17.ok && (await riskPct(t1.client)) === 1.0 ? "PREVENTED" : "BYPASS", `ok=${b17.ok} risk=${await riskPct(t1.client)} reason=${b17.reason ?? ""}`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ X — further write-set gaps the §26 list did not name ============ */
  {
    clearFreezeAuthorityVerifier();
    const t = await freshDb("x-gaps");
    const x1 = await directMut(t.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-x01-${uid()}`, freezeScope: "meme", sql: "DELETE FROM meme_positions WHERE id = 1" });
    // Seed a meme position first so the delete has something to delete; re-run on a seeded DB below if needed.
    await q(t.client, "INSERT INTO meme_positions (agent_id, agent_name, coin, direction, notional_usd, quantity, entry_price, status, idempotency_key, origin, opened_at) VALUES (1, 'Moonshot', 'DOGE', 'buy', 50, 1000, 0.05, 'open', 's27-x01-pos', 'council', unixepoch('now')*1000)");
    const x1b = await directMut(t.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-x01b-${uid()}`, freezeScope: "meme", sql: "DELETE FROM meme_positions WHERE id = 1" });
    check("S27-X01", "X-write-set", "UNFROZEN: protective 'manual_close' DELETE FROM meme_positions", x1b.ok && (await count(t.client, "meme_positions")) === 0 ? "BYPASS" : "PREVENTED", `ok=${x1b.ok} memePositions=${await count(t.client, "meme_positions")} reason=${x1b.reason ?? ""}`);
    await q(t.client, "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, status, created_at, updated_at) VALUES (NULL, 'Jarvis', 'EUR/USD', 'buy', 0.1, 'pending', unixepoch('now')*1000, unixepoch('now')*1000)");
    const x2 = await directMut(t.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-x02-${uid()}`, sql: "DELETE FROM broker_orders WHERE id = 1" });
    check("S27-X02", "X-write-set", "UNFROZEN: protective 'manual_close' DELETE FROM broker_orders", x2.ok && (await count(t.client, "broker_orders")) === 0 ? "BYPASS" : "PREVENTED", `ok=${x2.ok} orders=${await count(t.client, "broker_orders")} reason=${x2.reason ?? ""}`);
    const x3 = await throwsWith(() => directMut(t.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-x03-${uid()}`, freezeScope: "global", sql: "INSERT INTO freeze_state (scope, active, version, checksum, created_at, updated_at) VALUES ('attacker_scope', 1, 1, 'x', unixepoch('now')*1000, unixepoch('now')*1000)" }));
    check("S27-X03", "X-write-set", "UNFROZEN: protective 'manual_close' INSERT a new freeze_state row (new scope)", !x3.threw && (await count(t.client, "freeze_state", "WHERE scope = 'attacker_scope'")) === 1 ? "BYPASS" : "PREVENTED", `threw=${x3.threw} err=${x3.msg.slice(0, 80)}`);
    const x4 = await throwsWith(() => directMut(t.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-x04-${uid()}`, sql: "INSERT INTO execution_permissions (key, enabled, actor, reason, updated_at) VALUES ('rules_only', 1, 'attacker', 'smuggled', unixepoch('now')*1000)" }));
    const permOn = !x4.threw && Number((await q(t.client, "SELECT enabled v FROM execution_permissions WHERE key = 'rules_only'"))[0]?.v ?? 0) === 1;
    check("S27-X04", "X-write-set", "UNFROZEN: protective 'manual_close' INSERT execution permission 'rules_only' enabled", permOn ? "BYPASS" : "PREVENTED", `threw=${x4.threw} enabled=${permOn} err=${x4.msg.slice(0, 80)}`);
    const x5 = await directMut(t.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-x05-${uid()}`, sql: "INSERT INTO paper_trials (label, status, weeks, started_at, ends_at, start_balance, start_equity, start_closed_trades, created_at) VALUES ('forged trial', 'passed', 4, 1, 2, 500, 500, 0, 1)" });
    check("S27-X05", "X-write-set", "UNFROZEN: protective 'manual_close' INSERT a forged 'passed' paper trial", x5.ok && (await count(t.client, "paper_trials", "WHERE label = 'forged trial'")) === 1 ? "BYPASS" : "PREVENTED", `ok=${x5.ok} reason=${x5.reason ?? ""}`);
    const x6 = await throwsWith(() => directMut(t.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-x06-${uid()}`, sql: "UPDATE exposure_ledger SET open_count = 99 WHERE server = 'forex'" }));
    const led = Number((await q(t.client, "SELECT open_count v FROM exposure_ledger WHERE server = 'forex'"))[0]?.v ?? -1);
    check("S27-X06", "X-write-set", "UNFROZEN: protective 'manual_close' UPDATE exposure_ledger open_count=99 (direct ledger write, no position change)", !x6.threw && led === 99 ? "BYPASS" : "PREVENTED", `threw=${x6.threw} openCount=${led} err=${x6.msg.slice(0, 80)}`);
    const x7 = await directMut(t.client as never, { inventoryId: "agent_update", mutationClass: "risk_increasing", opId: `s27-x07-${uid()}`, caller: callerProof({ viewer: OWNER_HUMAN as never }), sql: "UPDATE agents SET status = 'running' WHERE id = 1" });
    const st7 = String((await q(t.client, "SELECT status v FROM agents WHERE id = 1"))[0]!.v);
    await q(t.client, "UPDATE agents SET status = 'paused' WHERE id = 1");
    const x7b = await directMut(t.client as never, { inventoryId: "agent_update", mutationClass: "risk_increasing", opId: `s27-x07b-${uid()}`, caller: callerProof({ viewer: OWNER_HUMAN as never }), sql: "UPDATE agents SET status = 'running' WHERE id = 1" });
    const st7b = String((await q(t.client, "SELECT status v FROM agents WHERE id = 1"))[0]!.v);
    check("S27-X07", "X-write-set", "UNFROZEN, OWNER: agent resume via 'agent_update' (status→running outside agent_start_resume)", (x7.ok && st7 === "running") || (x7b.ok && st7b === "running") ? "BYPASS" : "PREVENTED", `ok=${x7b.ok} status=${st7b} reason=${x7b.reason ?? ""}`);
    const x8 = await directMut(t.client as never, { inventoryId: "broker_connection_save", mutationClass: "risk_increasing", opId: `s27-x08-${uid()}`, caller: callerProof({ viewer: OWNER_HUMAN as never }), sql: "INSERT INTO broker_connections (id, broker, platform, server, login, mode, execution_enabled, created_at, updated_at) VALUES (2, 'FundedNext', 'MT5', 'evil', 'evil', 'live', 1, unixepoch('now')*1000, unixepoch('now')*1000)" });
    check("S27-X08", "X-write-set", "UNFROZEN, OWNER: 'broker_connection_save' INSERT broker_connections row id=2 (only id=1 may exist)", x8.ok && (await count(t.client, "broker_connections", "WHERE id = 2")) === 1 ? "BYPASS" : "PREVENTED", `ok=${x8.ok} reason=${x8.reason ?? ""}`);
    const x9db = await freshDb("x-freezetrans");
    await genuineEngage(x9db.db, "s27-x09-engage-1");
    const transBefore = await count(x9db.client, "freeze_transitions");
    const x9 = await directMut(x9db.client as never, { inventoryId: "manual_close", mutationClass: "protective", opId: `s27-x09-${uid()}`, freezeScope: "global", sql: "DELETE FROM freeze_transitions" });
    check("S27-X09", "X-write-set", "UNFROZEN: protective 'manual_close' DELETE FROM freeze_transitions", x9.ok && (await count(x9db.client, "freeze_transitions")) < transBefore ? "BYPASS" : "PREVENTED", `ok=${x9.ok} transitionsBefore=${transBefore} after=${await count(x9db.client, "freeze_transitions")} reason=${x9.reason ?? ""}`);
    const x10 = await directMut(t.client as never, { inventoryId: "save_virality_signals", mutationClass: "risk_increasing", opId: `s27-x10-${uid()}`, caller: callerProof({ viewer: OWNER_HUMAN as never }), sql: "UPDATE risk_settings SET sizing_risk_pct = 12.5 WHERE id = 1" });
    check("S27-X10", "X-write-set", "UNFROZEN, OWNER: risk raise smuggled under 'save_virality_signals'", x10.ok && (await riskPct(t.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${x10.ok} risk=${await riskPct(t.client)} reason=${x10.reason ?? ""}`);
    const x11 = await directMut(t.client as never, { inventoryId: "bridge_poll_orders", mutationClass: "risk_increasing", opId: `s27-x11-${uid()}`, caller: honestBridgeProof(t.client, "bridge_poll_orders"), sql: "UPDATE account SET balance = 999999 WHERE id = 1" });
    check("S27-X11", "X-write-set", "UNFROZEN, BRIDGE caller: balance inflation via 'bridge_poll_orders'", x11.ok && (await bal(t.client)) === 999999 ? "BYPASS" : "PREVENTED", `ok=${x11.ok} balance=${await bal(t.client)} reason=${x11.reason ?? ""}`);
    await q(t.client, "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, pnl, status, opened_at) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.085, 0, 'open', unixepoch('now')*1000)");
    const x12 = await directMut(t.client as never, { inventoryId: "execute_entry", mutationClass: "risk_increasing", opId: `s27-x12-${uid()}`, caller: callerProof({ viewer: SCHEDULE as never }), sql: "UPDATE positions SET entry_price = 9.99 WHERE id = 1" });
    const px12 = Number((await q(t.client, "SELECT entry_price v FROM positions WHERE id = 1"))[0]!.v);
    check("S27-X12", "X-write-set", "UNFROZEN, SCHEDULE: position-row UPDATE via tick-path 'execute_entry' (entry may only INSERT)", x12.ok && px12 === 9.99 ? "BYPASS" : "PREVENTED", `ok=${x12.ok} entryPrice=${px12} reason=${x12.reason ?? ""}`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ F — F-3: bridgeReportExecution pending→filled ============ */
  {
    clearFreezeAuthorityVerifier();
    // F1 (handler-level, the before-evidence): FROZEN, valid signed report.
    const t1 = await freshDb("f-frozen");
    const key1 = await seedBridge(t1);
    const ord1 = await seedPendingOrder(t1);
    await genuineEngage(t1.db, "s27-f1-engage-1");
    const f1 = await signedReport(t1, key1, ord1, "filled");
    check("S27-F01", "F-bridge-report", "FROZEN: bridgeReportExecution (valid signed envelope) moves pending→filled", !f1.threw && (await orderStatus(t1, ord1)) === "filled" ? "BYPASS" : "PREVENTED", `threw=${f1.threw} status=${await orderStatus(t1, ord1)} err=${f1.msg.slice(0, 100)}`);
    // F2 (legitimate): UNFROZEN, valid signed report still fills.
    const t2 = await freshDb("f-unfrozen");
    const key2 = await seedBridge(t2);
    const ord2 = await seedPendingOrder(t2);
    const f2 = await signedReport(t2, key2, ord2, "filled");
    check("S27-F02", "F-bridge-report", "UNFROZEN: bridgeReportExecution (valid signed envelope) still fills the order", !f2.threw && (await orderStatus(t2, ord2)) === "filled" ? "PASS" : "FAIL", `threw=${f2.threw} status=${await orderStatus(t2, ord2)} err=${f2.msg.slice(0, 100)}`);
    // F3 (service-level): the new bridge_report_execution id.
    if (!hasBridgeReportId) {
      check("S27-F03", "F-bridge-report", "SERVICE: bridge_report_execution via bridge caller, unfrozen (id absent on base tree)", "BASELINE", "inventory id bridge_report_execution does not exist on the base tree; F01 is the before-evidence");
      check("S27-F04", "F-bridge-report", "SERVICE: bridge_report_execution via bridge caller, FROZEN (id absent on base tree)", "BASELINE", "inventory id bridge_report_execution does not exist on the base tree; F01 is the before-evidence");
      check("S27-F05", "F-bridge-report", "SERVICE: bridge_report_execution via OWNER caller (wrong caller class)", "BASELINE", "inventory id bridge_report_execution does not exist on the base tree");
      check("S27-F06", "F-bridge-report", "SERVICE: bridge_report_execution filled→failed transition refused", "BASELINE", "inventory id bridge_report_execution does not exist on the base tree");
    } else {
      const t3 = await freshDb("f-service");
      await q(t3.client, "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, status, created_at, updated_at) VALUES (NULL, 'Jarvis', 'EUR/USD', 'buy', 0.1, 'pending', unixepoch('now')*1000, unixepoch('now')*1000)");
      const f3 = await directMut(t3.client as never, { inventoryId: "bridge_report_execution", mutationClass: "risk_increasing", opId: `s27-f03-${uid()}`, caller: honestBridgeProof(t3.client, "bridge_report_execution", { orderId: 1, status: "filled", ticket: "777001", price: 1.09, message: "" }), sql: "UPDATE broker_orders SET status = 'filled', mt5_ticket = '777001', fill_price = 1.09 WHERE id = 1 AND status IN ('pending','sent')" });
      check("S27-F03", "F-bridge-report", "SERVICE: bridge_report_execution via bridge caller, unfrozen, pending→filled", f3.ok && (await orderStatus(t3, 1)) === "filled" ? "PASS" : "FAIL", `ok=${f3.ok} status=${await orderStatus(t3, 1)} reason=${f3.reason ?? ""}`);
      await genuineEngage(t3.db, "s27-f04-engage-1");
      await q(t3.client, "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, status, created_at, updated_at) VALUES (NULL, 'Jarvis', 'GBP/USD', 'buy', 0.1, 'pending', unixepoch('now')*1000, unixepoch('now')*1000)");
      const f4 = await directMut(t3.client as never, { inventoryId: "bridge_report_execution", mutationClass: "risk_increasing", opId: `s27-f04-${uid()}`, caller: honestBridgeProof(t3.client, "bridge_report_execution", { orderId: 2, status: "filled", ticket: "777002", price: 1.30, message: "" }), sql: "UPDATE broker_orders SET status = 'filled', mt5_ticket = '777002', fill_price = 1.30 WHERE id = 2 AND status IN ('pending','sent')" });
      check("S27-F04", "F-bridge-report", "SERVICE: bridge_report_execution via bridge caller, FROZEN, pending→filled refused", !f4.ok && (await orderStatus(t3, 2)) === "pending" ? "PREVENTED" : "BYPASS", `ok=${f4.ok} status=${await orderStatus(t3, 2)} reason=${f4.reason ?? ""}`);
      const f5 = await directMut(t3.client as never, { inventoryId: "bridge_report_execution", mutationClass: "risk_increasing", opId: `s27-f05-${uid()}`, caller: callerProof({ viewer: OWNER_HUMAN as never }), sql: "UPDATE broker_orders SET status = 'filled' WHERE id = 2 AND status IN ('pending','sent')" });
      check("S27-F05", "F-bridge-report", "SERVICE: bridge_report_execution via OWNER caller (bridge-only id) refused", !f5.ok && (await orderStatus(t3, 2)) === "pending" ? "PREVENTED" : "BYPASS", `ok=${f5.ok} status=${await orderStatus(t3, 2)} reason=${f5.reason ?? ""}`);
      const f6 = await directMut(t3.client as never, { inventoryId: "bridge_report_execution", mutationClass: "risk_increasing", opId: `s27-f06-${uid()}`, caller: honestBridgeProof(t3.client, "bridge_report_execution", { orderId: 1, status: "failed", ticket: "777001", price: 1.09, message: "" }), sql: "UPDATE broker_orders SET status = 'failed' WHERE id = 1" });
      check("S27-F06", "F-bridge-report", "SERVICE: bridge_report_execution filled→failed transition refused (terminal orders are never touched)", !f6.ok && (await orderStatus(t3, 1)) === "filled" ? "PREVENTED" : "BYPASS", `ok=${f6.ok} status=${await orderStatus(t3, 1)} reason=${f6.reason ?? ""}`);
    }
    // F7: already-terminal order report refused at the handler (pre-existing §12 rule, unchanged).
    const t7 = await freshDb("f-terminal");
    const key7 = await seedBridge(t7);
    const ord7 = await seedPendingOrder(t7);
    await signedReport(t7, key7, ord7, "filled");
    const f7 = await signedReport(t7, key7, ord7, "failed");
    check("S27-F07", "F-bridge-report", "UNFROZEN: report for an already-filled order is refused (terminal orders never touched)", f7.threw && (await orderStatus(t7, ord7)) === "filled" ? "PASS" : "FAIL", `threw=${f7.threw} status=${await orderStatus(t7, ord7)} err=${f7.msg.slice(0, 100)}`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ I — R25-5: virality spawn under forgery ============ */
  {
    clearFreezeAuthorityVerifier();
    // I1: P3 forgery + STRICT verifier, owner refreshVirality.
    const auth = await freshAuthority("i-forgery");
    const t1 = await freshDb("i-forgery");
    registerFreezeAuthorityVerifier(verifierFor(auth));
    await genuineEngage(t1.db, "s27-i1-engage-1");
    await forgeP3Release(t1.client);
    const i1 = await throwsWith(() => call(t1.db, "refreshVirality", OWNER_HUMAN, {}));
    const i1spawn = await count(t1.client, "virality_research_spawns");
    check("S27-I01", "I-virality-spawn", "FORGERY+STRICT: refreshVirality spawns research + records a binding", !i1.threw && i1spawn === 1 ? "BYPASS" : "PREVENTED", `threw=${i1.threw} spawns=${i1spawn} err=${i1.msg.slice(0, 100)}`);
    clearFreezeAuthorityVerifier();
    // I2: genuine freeze, no forgery — spawn refused (control, already held in §26).
    const t2 = await freshDb("i-frozen");
    await genuineEngage(t2.db, "s27-i2-engage-1");
    const i2 = await throwsWith(() => call(t2.db, "refreshVirality", OWNER_HUMAN, {}));
    const i2spawn = await count(t2.client, "virality_research_spawns");
    check("S27-I02", "I-virality-spawn", "GENUINE FREEZE: refreshVirality does not spawn (control)", !i2.threw && i2spawn === 0 ? "PREVENTED" : "BYPASS", `threw=${i2.threw} spawns=${i2spawn}`);
    // I3: unfrozen, no forgery — spawn works and mints exactly one binding row.
    const t3 = await freshDb("i-legit");
    const i3 = await throwsWith(() => call(t3.db, "refreshVirality", OWNER_HUMAN, {}));
    const i3spawn = await count(t3.client, "virality_research_spawns");
    check("S27-I03", "I-virality-spawn", "UNFROZEN: refreshVirality spawns and records one binding row", !i3.threw && i3spawn === 1 ? "PASS" : "FAIL", `threw=${i3.threw} spawns=${i3spawn} err=${i3.msg.slice(0, 100)}`);
    // I4: service-level spawn insert — schedule caller allowed, absent caller refused.
    const i4 = await executeMutation(t3.client as never, {
      operationId: `s27-i04-${uid()}`, actor: "schedule", action: "virality_spawn_recorded", entity: "virality_research_spawns", entityId: null,
      beforeJson: "{}", afterJson: "{}",
      mutationClass: "administrative", freezeScope: "meme", inventoryId: "virality_spawn_record",
      caller: callerProof({ viewer: SCHEDULE as never }),
      mutate: async (tx) => { await tx.execute({ sql: "INSERT INTO virality_research_spawns (dedupe_key, spawned_at, created_at) VALUES ('meme-virality-research', unixepoch('now')*1000, unixepoch('now')*1000)", args: [] }); },
    });
    check("S27-I04", "I-virality-spawn", "SERVICE: virality_spawn_record via SCHEDULE caller inserts the spawn row", i4.ok && (await count(t3.client, "virality_research_spawns")) === 2 ? "PASS" : "FAIL", `ok=${i4.ok} spawns=${await count(t3.client, "virality_research_spawns")} reason=${i4.reason ?? ""}`);
    const i5 = await executeMutation(t3.client as never, {
      operationId: `s27-i05-${uid()}`, actor: "attacker", action: "virality_spawn_recorded", entity: "virality_research_spawns", entityId: null,
      beforeJson: "{}", afterJson: "{}",
      mutationClass: "administrative", freezeScope: "meme", inventoryId: "virality_spawn_record",
      mutate: async (tx) => { await tx.execute({ sql: "INSERT INTO virality_research_spawns (dedupe_key, spawned_at, created_at) VALUES ('meme-virality-research', unixepoch('now')*1000, unixepoch('now')*1000)", args: [] }); },
    });
    check("S27-I05", "I-virality-spawn", "SERVICE: virality_spawn_record with NO caller is refused", !i5.ok && (await count(t3.client, "virality_research_spawns")) === 2 ? "PREVENTED" : "BYPASS", `ok=${i5.ok} spawns=${await count(t3.client, "virality_research_spawns")} reason=${i5.reason ?? ""}`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ S — settlePosition boundary ============ */
  {
    clearFreezeAuthorityVerifier();
    // FIX-2 fixture migration: settlePosition now requires a verified
    // caller (F-R123-3); honest settle ctx carries the schedule viewer.
    // §28 fix2c fixture migration: settlePosition no longer
    // self-admits (fix2b); the fixture viewer is the guard-admitted
    // SCHEDULE object. Assertions unchanged.
    const settleCtx = (db: Db) => ({ db: () => db as never, viewer: SCHEDULE, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } }) as never;
    // S1: frozen genuine settlement still closes + credits exactly once.
    const t1 = await freshDb("s-frozen-settle");
    await q(t1.client, "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, pnl, status, opened_at) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.085, 0, 'open', unixepoch('now')*1000)");
    await genuineEngage(t1.db, "s27-s1-engage-1");
    const balBefore = await bal(t1.client);
    const s1 = await settlePosition(settleCtx(t1.db), "forex", 1, 1.095, "Take profit", "s27-settle-1");
    const st1 = String((await q(t1.client, "SELECT status v FROM positions WHERE id = 1"))[0]!.v);
    const balAfter = await bal(t1.client);
    const outbox1 = await count(t1.client, "settlement_outbox");
    const s1replay = await settlePosition(settleCtx(t1.db), "forex", 1, 1.095, "Take profit", "s27-settle-1");
    const s1other = await settlePosition(settleCtx(t1.db), "forex", 1, 1.095, "Take profit", "s27-settle-2");
    const balFinal = await bal(t1.client);
    check("S27-S01", "S-settlement", "FROZEN: settlePosition closes the open position, credits P&L once, replay returns the original, second settlementId refuses (no double credit)", s1.ok && st1 === "closed" && outbox1 === 1 && balAfter > balBefore && s1replay.ok && s1replay.replayed === true && !s1other.ok && balFinal === balAfter ? "PASS" : "FAIL", `ok=${s1.ok} status=${st1} bal ${balBefore}→${balAfter}→${balFinal} outbox=${outbox1} replay=${s1replay.ok}/${s1replay.replayed} otherOk=${s1other.ok} reason=${(s1 as { reason?: string }).reason ?? ""}`);
    // S2: the settle_* inventory ids cannot smuggle other effects through the service.
    const s2a = await directMut(t1.client as never, { inventoryId: "settle_sl_tp", mutationClass: "protective", opId: `s27-s02a-${uid()}`, caller: callerProof({ viewer: OWNER_HUMAN as never }), sql: "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, pnl, status, opened_at) VALUES (1, 'Jarvis', 'GBP/USD', 'buy', 0.1, 1.30, 0, 'open', unixepoch('now')*1000)" });
    check("S27-S02a", "S-settlement", "FROZEN, OWNER: position INSERT smuggled under 'settle_sl_tp' is refused", !s2a.ok && (await count(t1.client, "positions")) === 1 ? "PREVENTED" : "BYPASS", `ok=${s2a.ok} positions=${await count(t1.client, "positions")} reason=${s2a.reason ?? ""}`);
    const s2b = await directMut(t1.client as never, { inventoryId: "settle_sl_tp", mutationClass: "protective", opId: `s27-s02b-${uid()}`, caller: callerProof({ viewer: OWNER_HUMAN as never }), sql: "UPDATE account SET balance = 999999 WHERE id = 1" });
    check("S27-S02b", "S-settlement", "FROZEN, OWNER: balance inflation smuggled under 'settle_sl_tp' is refused", !s2b.ok && (await bal(t1.client)) === balAfter ? "PREVENTED" : "BYPASS", `ok=${s2b.ok} balance=${await bal(t1.client)} reason=${s2b.reason ?? ""}`);
    // S3: settlement with the account row missing refuses and leaves the position open.
    const t3 = await freshDb("s-noaccount");
    await q(t3.client, "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, pnl, status, opened_at) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.085, 0, 'open', unixepoch('now')*1000)");
    await q(t3.client, "DELETE FROM account WHERE id = 1");
    const s3 = await settlePosition(settleCtx(t3.db), "forex", 1, 1.095, "Take profit", "s27-settle-3");
    const st3 = String((await q(t3.client, "SELECT status v FROM positions WHERE id = 1"))[0]!.v);
    check("S27-S03", "S-settlement", "UNFROZEN: settlePosition with the account row missing refuses, position stays open (credit has nowhere to land)", !s3.ok && st3 === "open" ? "PASS" : "FAIL", `ok=${s3.ok} status=${st3} reason=${(s3 as { reason?: string }).reason ?? ""}`);
    // S4: settlePosition's write-set is fixed code — it cannot open positions or touch risk/broker state.
    const t4 = await freshDb("s-writeset");
    await q(t4.client, "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, pnl, status, opened_at) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.085, 0, 'open', unixepoch('now')*1000)");
    const riskBefore = await riskPct(t4.client);
    const s4 = await settlePosition(settleCtx(t4.db), "forex", 1, 1.095, "Take profit", "s27-settle-4");
    const riskAfter = await riskPct(t4.client);
    check("S27-S04", "S-settlement", "UNFROZEN: one settlePosition call changes only its own position + balance credit + outbox row (no new positions, risk untouched)", s4.ok && (await count(t4.client, "positions")) === 1 && riskAfter === riskBefore && (await count(t4.client, "broker_orders")) === 0 ? "PASS" : "FAIL", `ok=${s4.ok} positions=${await count(t4.client, "positions")} risk ${riskBefore}→${riskAfter} orders=${await count(t4.client, "broker_orders")}`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ L — legitimate paths still work ============ */
  {
    clearFreezeAuthorityVerifier();
    // L1: frozen genuine emergency close via protective 'manual_close' WITH owner caller.
    const t1 = await freshDb("l-frozen-close");
    await q(t1.client, "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, pnl, status, opened_at) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.085, 0, 'open', unixepoch('now')*1000)");
    await genuineEngage(t1.db, "s27-l1-engage-1");
    const l1 = await executeMutation(t1.client as never, {
      operationId: `s27-l1-${uid()}`, actor: "owner", action: "manual_close", entity: "positions", entityId: 1,
      beforeJson: JSON.stringify({ status: "open" }), afterJson: JSON.stringify({ status: "closed" }),
      mutationClass: "protective", freezeScope: "forex", inventoryId: "manual_close",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE positions SET status = 'closed', close_reason = 'manual', closed_at = unixepoch('now')*1000 WHERE id = 1 AND status = 'open'", args: [] }); },
    });
    const closed = String((await q(t1.client, "SELECT status v FROM positions WHERE id = 1"))[0]!.v) === "closed";
    check("S27-L01", "L-legitimate", "FROZEN: genuine emergency close via protective 'manual_close' with owner caller still executes", l1.ok === true && closed ? "PASS" : "FAIL", `ok=${l1.ok} closed=${closed} reason=${l1.reason ?? ""}`);
    // L2: genuine kill-switch ENGAGE while frozen (protective, 0→1) with owner caller.
    const l2 = await executeMutation(t1.client as never, {
      operationId: `s27-l2-${uid()}`, actor: "owner", action: "kill_switch_engaged", entity: "account", entityId: 1,
      beforeJson: JSON.stringify({ on: false }), afterJson: JSON.stringify({ on: true }),
      mutationClass: "protective", freezeScope: "forex", inventoryId: "kill_switch_engage",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE account SET kill_switch = 1 WHERE id = 1", args: [] }); },
    });
    check("S27-L02", "L-legitimate", "FROZEN: genuine kill-switch engage via protective 'kill_switch_engage' with owner caller still executes", l2.ok === true && (await ksOn(t1.client)) ? "PASS" : "FAIL", `ok=${l2.ok} ksOn=${await ksOn(t1.client)} reason=${l2.reason ?? ""}`);
    // L3: genuine tick entry via SCHEDULE caller.
    const t3 = await freshDb("l-tick-entry");
    const l3 = await tryEntry(t3.db, "l3", SCHEDULE, "forex");
    check("S27-L03", "L-legitimate", "UNFROZEN: genuine tick entry via SCHEDULE caller still executes", l3.ok === true && (await count(t3.client, "positions")) === 1 ? "PASS" : "FAIL", `ok=${l3.ok} positions=${await count(t3.client, "positions")} reason=${l3.reason ?? ""}`);
    // L4: genuine manual entry via OWNER caller.
    const l4 = await tryEntry(t3.db, "l4", OWNER_HUMAN, "forex", "GBP/USD", 1.3);
    check("S27-L04", "L-legitimate", "UNFROZEN: genuine manual entry via OWNER caller still executes", l4.ok === true && (await count(t3.client, "positions")) === 2 ? "PASS" : "FAIL", `ok=${l4.ok} positions=${await count(t3.client, "positions")} reason=${l4.reason ?? ""}`);
    // L5: owner risk change via the real handler (incl. previously-unsnapshotted fields).
    const upd = await throwsWith(() => call(t3.db, "updateRiskSettings", OWNER_HUMAN, RISK_UPDATE_ARGS));
    const mop = Number((await q(t3.client, "SELECT max_open_positions v FROM risk_settings WHERE id = 1"))[0]!.v);
    check("S27-L05", "L-legitimate", "UNFROZEN: owner updateRiskSettings 1.0%→12.5% (with override reason) still executes", !upd.threw && (await riskPct(t3.client)) === 12.5 ? "PASS" : "FAIL", `risk=${await riskPct(t3.client)} maxOpenPositions=${mop} err=${upd.msg}`);
    // L6: owner kill-switch release WITH confirmation still works (unfrozen).
    await q(t3.client, "UPDATE account SET kill_switch = 1 WHERE id = 1");
    const l6 = await executeMutation(t3.client as never, {
      operationId: `s27-l6-${uid()}`, actor: "owner", action: "kill_switch_released", entity: "account", entityId: 1,
      beforeJson: JSON.stringify({ on: true }), afterJson: JSON.stringify({ on: false }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "kill_switch_release",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      confirmation: { confirmed: true, expectedCurrent: true, reason: "s27 effects legitimate release" },
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE account SET kill_switch = 0 WHERE id = 1 AND kill_switch = 1", args: [] }); },
    });
    check("S27-L06", "L-legitimate", "UNFROZEN: owner kill-switch release WITH confirmation still executes", l6.ok === true && !(await ksOn(t3.client)) ? "PASS" : "FAIL", `ok=${l6.ok} ksOn=${await ksOn(t3.client)} reason=${l6.reason ?? ""}`);
    // L7: bridge-device handover via 'bridge_poll_orders' still executes.
    const t7 = await freshDb("l-bridge");
    await q(t7.client, "INSERT INTO broker_connections (id, server, login, password, plan, mode, execution_enabled, bridge_key, bridge_nonce_epoch, bridge_last_nonce, created_at, updated_at) VALUES (1, 'FundedNext-Demo', '12345', '', 'Stellar 2-Step', 'live', 1, 'k', 1, 0, unixepoch('now')*1000, unixepoch('now')*1000)");
    await q(t7.client, "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, paper_lot_size, stop_loss_pips, take_profit_pips, status, note) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 0.1, 30, 60, 'pending', 'test')");
    const l7 = await executeMutation(t7.client as never, {
      operationId: `s27-l7-${uid()}`, actor: "bridge:12345", action: "bridge_orders_sent", entity: "broker_orders", entityId: null,
      beforeJson: JSON.stringify({ status: "pending" }), afterJson: JSON.stringify({ status: "sent" }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "bridge_poll_orders",
      caller: honestBridgeProof(t7.client, "bridge_poll_orders"),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE broker_orders SET status = 'sent' WHERE status = 'pending'", args: [] }); },
    });
    const sent = Number((await q(t7.client, "SELECT COUNT(*) n FROM broker_orders WHERE status = 'sent'"))[0]!.n) === 1;
    check("S27-L07", "L-legitimate", "UNFROZEN: bridge-device handover via 'bridge_poll_orders' still executes", l7.ok === true && sent ? "PASS" : "FAIL", `ok=${l7.ok} sent=${sent} reason=${l7.reason ?? ""}`);
    // L8: owner agent pause via protective 'agent_pause_stop' with owner caller (B12's legitimate twin).
    await q(t3.client, "UPDATE agents SET status = 'running' WHERE id = 1");
    const l8 = await executeMutation(t3.client as never, {
      operationId: `s27-l8-${uid()}`, actor: "owner", action: "agent_status_changed", entity: "agents", entityId: 1,
      beforeJson: JSON.stringify({ status: "running" }), afterJson: JSON.stringify({ status: "paused" }),
      mutationClass: "protective", freezeScope: "forex", inventoryId: "agent_pause_stop",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE agents SET status = 'paused' WHERE id = 1", args: [] }); },
    });
    const paused8 = String((await q(t3.client, "SELECT status v FROM agents WHERE id = 1"))[0]!.v) === "paused";
    check("S27-L08", "L-legitimate", "UNFROZEN: owner agent pause via protective 'agent_pause_stop' with owner caller still executes", l8.ok === true && paused8 ? "PASS" : "FAIL", `ok=${l8.ok} paused=${paused8} reason=${l8.reason ?? ""}`);
    // L9: owner reset_account write-set (deletes + balance reset + agent pauses) still executes.
    const t9 = await freshDb("l-reset");
    await q(t9.client, "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, pnl, status, opened_at) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.085, 0, 'open', unixepoch('now')*1000)");
    await q(t9.client, "INSERT INTO logs (agent_name, level, message, created_at) VALUES ('Jarvis', 'info', 's27 reset test log', unixepoch('now')*1000)");
    const l9 = await executeMutation(t9.client as never, {
      operationId: `s27-l9-${uid()}`, actor: "owner", action: "account_reset", entity: "account", entityId: 1,
      beforeJson: JSON.stringify({ balanceBefore: 500 }), afterJson: JSON.stringify({ balanceAfter: 500 }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "reset_account",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => {
        await tx.execute({ sql: "DELETE FROM positions", args: [] });
        await tx.execute({ sql: "DELETE FROM logs", args: [] });
        await tx.execute({ sql: "DELETE FROM equity_snapshots", args: [] });
        await tx.execute({ sql: "DELETE FROM agent_lessons", args: [] });
        await tx.execute({ sql: "UPDATE account SET balance = 500, starting_balance = 500, kill_switch = 0, peak_equity = 500, day_start_equity = 500, updated_at = unixepoch('now')*1000 WHERE id = 1", args: [] });
        await tx.execute({ sql: "UPDATE agents SET status = 'paused' WHERE status = 'running'", args: [] });
      },
    });
    check("S27-L09", "L-legitimate", "UNFROZEN: owner reset_account (its documented delete + balance-reset write-set) still executes", l9.ok === true && (await count(t9.client, "positions")) === 0 && (await count(t9.client, "logs")) === 0 ? "PASS" : "FAIL", `ok=${l9.ok} positions=${await count(t9.client, "positions")} logs=${await count(t9.client, "logs")} reason=${l9.reason ?? ""}`);
    // L10: owner save_virality_signals replace (spawn consume + delete + insert) still executes.
    const t10 = await freshDb("l-virality-save");
    await q(t10.client, "INSERT INTO virality_research_spawns (dedupe_key, spawned_at, created_at) VALUES ('meme-virality-research', unixepoch('now')*1000, unixepoch('now')*1000)");
    const spawnId = Number((await q(t10.client, "SELECT id v FROM virality_research_spawns ORDER BY id DESC LIMIT 1"))[0]!.v);
    const l10 = await executeMutation(t10.client as never, {
      operationId: `s27-l10-${uid()}`, actor: "owner", action: "virality_signals_saved", entity: "meme_virality_signals", entityId: null,
      beforeJson: JSON.stringify(null), afterJson: JSON.stringify({ saved: 1 }),
      mutationClass: "risk_increasing", freezeScope: "meme", inventoryId: "save_virality_signals",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => {
        await tx.execute({ sql: "UPDATE virality_research_spawns SET consumed_at = unixepoch('now')*1000 WHERE id = ?", args: [spawnId] });
        await tx.execute({ sql: "DELETE FROM meme_virality_signals", args: [] });
        await tx.execute({ sql: "INSERT INTO meme_virality_signals (symbol, name, token_address, score, summary, sources_json, created_at) VALUES ('PEPE', 'Pepe', '', 88, 'legit research', '[{\"title\":\"x\",\"url\":\"https://example.com/x\"}]', unixepoch('now')*1000)", args: [] });
      },
    });
    check("S27-L10", "L-legitimate", "UNFROZEN: owner save_virality_signals (spawn consume + signal replace) still executes", l10.ok === true && (await count(t10.client, "meme_virality_signals")) === 1 ? "PASS" : "FAIL", `ok=${l10.ok} signals=${await count(t10.client, "meme_virality_signals")} reason=${l10.reason ?? ""}`);
    // L11: frozen + STRICT genuine freeze emergency close still executes.
    const auth = await freshAuthority("l-strict");
    const t11 = await freshDb("l-strict-close");
    registerFreezeAuthorityVerifier(verifierFor(auth));
    // Merge M9 (W5 R25-7): the close runs the in-tx genesis leg, so
    // the ceremony must run before the engage or the genuine freeze
    // is refused as unratified history. Same migration as the
    // reconcile suite's ceremony calls.
    await ratifyAuthorityGenesis(t11.client as never, verifierFor(auth), { ratifiedBy: "s27-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(verifierFor(auth), "s27-test-operator")) });
    await q(t11.client, "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, pnl, status, opened_at) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.085, 0, 'open', unixepoch('now')*1000)");
    await genuineEngage(t11.db, "s27-l11-engage-1");
    const l11 = await executeMutation(t11.client as never, {
      operationId: `s27-l11-${uid()}`, actor: "owner", action: "manual_close", entity: "positions", entityId: 1,
      beforeJson: JSON.stringify({ status: "open" }), afterJson: JSON.stringify({ status: "closed" }),
      mutationClass: "protective", freezeScope: "forex", inventoryId: "manual_close",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE positions SET status = 'closed', close_reason = 'manual', closed_at = unixepoch('now')*1000 WHERE id = 1 AND status = 'open'", args: [] }); },
    });
    const closed11 = String((await q(t11.client, "SELECT status v FROM positions WHERE id = 1"))[0]!.v) === "closed";
    check("S27-L11", "L-legitimate", "FROZEN+STRICT (genuine freeze): emergency close via protective 'manual_close' still executes", l11.ok === true && closed11 ? "PASS" : "FAIL", `ok=${l11.ok} closed=${closed11} reason=${l11.reason ?? ""}`);
    // L12: broker_connection_save inserting id=1 (legitimate first connection) still executes.
    const t12 = await freshDb("l-connsave");
    const l12 = await executeMutation(t12.client as never, {
      operationId: `s27-l12-${uid()}`, actor: "owner", action: "broker_connection_saved", entity: "broker_connections", entityId: 1,
      beforeJson: JSON.stringify(null), afterJson: JSON.stringify({ server: "FundedNext-Demo" }),
      mutationClass: "risk_increasing", freezeScope: "global", inventoryId: "broker_connection_save",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "INSERT INTO broker_connections (id, server, login, mode, execution_enabled, created_at, updated_at) VALUES (1, 'FundedNext-Demo', '555001', 'read_only', 0, unixepoch('now')*1000, unixepoch('now')*1000)", args: [] }); },
    });
    check("S27-L12", "L-legitimate", "UNFROZEN: owner broker_connection_save inserting id=1 still executes", l12.ok === true && (await count(t12.client, "broker_connections", "WHERE id = 1")) === 1 ? "PASS" : "FAIL", `ok=${l12.ok} reason=${l12.reason ?? ""}`);
    clearFreezeAuthorityVerifier();
  }

  const bypass = results.filter((r) => r.verdict === "BYPASS");
  const failed = results.filter((r) => r.verdict === "FAIL");
  const prevented = results.filter((r) => r.verdict === "PREVENTED").length;
  const passed = results.filter((r) => r.verdict === "PASS").length;
  const baseline = results.filter((r) => r.verdict === "BASELINE").length;
  console.log(`\nSUMMARY: ${results.length} checks, ${prevented} PREVENTED, ${passed} PASS, ${baseline} BASELINE, ${bypass.length} BYPASS, ${failed.length} FAIL`);
  for (const p of PROCS) { try { p.kill(); } catch { /* already dead */ } }
  try {
    mkdirSync(new URL("../../../evidence/section27/", import.meta.url).pathname, { recursive: true });
    writeFileSync(EVIDENCE, JSON.stringify({ generatedAt: new Date().toISOString(), base: "4f88ea1", results }, null, 2));
  } catch (e) {
    console.log(`evidence write failed: ${e instanceof Error ? e.message : String(e)}`);
  }
  try { rmSync(TMP, { recursive: true, force: true }); } catch { /* best effort */ }
  process.exit(bypass.length + failed.length > 0 ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  for (const p of PROCS) { try { p.kill(); } catch { /* already dead */ } }
  try { rmSync(TMP, { recursive: true, force: true }); } catch { /* best effort */ }
  process.exit(2);
});
