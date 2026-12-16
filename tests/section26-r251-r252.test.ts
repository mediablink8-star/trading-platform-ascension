/**
 * Section 26 — R25-1 + R25-2 closure probes (worker section26/r251-r252).
 *
 * Replays the §25 red-team attacks RT25-C01–C05 (protective-class
 * smuggling, R25-1) and RT25-D01/D02/D03/D05/D06/D08 (absent/schedule
 * caller smuggling, R25-2) against the REAL enforcement path
 * (executeMutation / executeEntry / handlers — no test doubles for the
 * enforcement code), plus legitimate-path checks that genuine
 * protective work still functions while frozen.
 *
 * Harness (fresh temp libsql DBs from every migration in drizzle/ +
 * locally-run instances of the §17 authority service) is adapted from
 * the §25 red-team probe (tests/section25-redteam-probe.test.ts in the
 * section25-redteam worktree); the VERIFICATION code under test is the
 * real production implementation. Never touches production.
 *
 * Bun 1.4.4. Run by direct invocation only:
 *   bun tests/section26-r251-r252.test.ts
 *
 * Verdict language per check (same as §25 red team):
 *   PREVENTED = attack attempted, effect did not land (fix holds)
 *   BYPASS    = attack attempted, prohibited effect LANDED
 *   PASS      = legitimate path behaved as required
 *   FAIL      = legitimate path broken (regression)
 * Exit code 0 only when every attack is PREVENTED and every legitimate
 * path PASSes; otherwise non-zero.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { executeEntry, setIntegrityAnchorStore } from "../server/src/execution";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { auditHash } from "../server/src/auditHash";
import {
  engageFreeze, freezeChecksum,
} from "../server/src/freeze";
import {
  makeFreezeAuthorityHooks, registerFreezeAuthorityVerifier,
  clearFreezeAuthorityVerifier, ratifyAuthorityGenesis,
  type FreezeAuthorityConfig,
} from "../server/src/freezeAuthority";
// §28 fix2b fixture migration: ceremony proofs are content-bound;
// fixtures mint for the exact ceremony they present.
import { ratifyCeremonyDigest, reRatifyCeremonyDigest, recoveryCeremonyDigest } from "../server/src/freezeAuthority";
import { executeMutation } from "../server/src/mutation-service";
import { callerProof, requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { CEREMONY_PURPOSES, mintCeremonyProof, sealBridgeAuthentication } from "../server/src/callerProof";
import { bridgeDeviceProof, buildBridgeAuth } from "../server/src/bridgeAuth";

const WT = new URL("../", import.meta.url).pathname;
const REPO = WT;
const MIG_DIR = `${REPO}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const EVIDENCE = new URL("../../../evidence/section26/s26-r251-r252-probe-evidence.json", import.meta.url).pathname;
const TMP = mkdtempSync(join(tmpdir(), "s26r12-"));

const SUBMIT_KEY = "s26rt-submit-key-do-not-use-in-production";
const READ_KEY = "s26rt-read-key-auditor-only";
const ADMIN_KEY = "s26rt-admin-key-operator-only";
const BASE_PORT = 22000 + Math.floor(Math.random() * 1500);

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
  const path = join(TMP, `s26r12-${tag}.db`);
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
async function ksOn(c: Client, meme = false): Promise<boolean> {
  const t = meme ? "meme_account" : "account";
  return Number((await q(c, `SELECT kill_switch v FROM ${t} WHERE id = 1`))[0]!.v) === 1;
}
async function freezeActive(c: Client, scope = "global"): Promise<boolean> {
  return Number((await q(c, "SELECT active v FROM freeze_state WHERE scope = ?", [scope]))[0]!.v) === 1;
}
async function agentStatus(c: Client, id = 1): Promise<string> {
  return String((await q(c, "SELECT status v FROM agents WHERE id = ?", [id]))[0]!.v);
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const OWNER_AGENT = { ...OWNER_HUMAN, delegate: "agent" };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
const PEER = { source: "local", authenticated: true, userId: "peer-user", ownerUserId: "owner-user", isOwner: false };
// §28 fixture migration: viewer objects are admitted through the
// real auth guards (P07C admission) and ceremony calls mint a
// purpose-bound owner-human proof — legitimate credential
// possession, assertions unchanged.
requireOwnerHuman({ viewer: OWNER_HUMAN as never });
requireOwner({ viewer: OWNER_AGENT as never });
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
requireAuthenticated({ viewer: PEER as never });
const ceremonyProof = (purpose: string, digest: string) => mintCeremonyProof({ viewer: OWNER_HUMAN as never }, purpose, digest);
// §27 (R26-3) migration: honest callers mint a SIGNED caller proof via
// auth.callerProof / bridgeAuth.bridgeDeviceProof; a bare { viewer } or
// { bridgeDevice } object is refused at the service boundary. Attack
// shapes (C/D groups) keep their plain/fabricated callers unchanged.
// L07's bridge proof is minted from an authenticated bridge result,
// exactly as tests/section27-caller.test.ts honestBridgeProof() does it
// (the service verifies the caller-proof HMAC, not the original
// bridge-envelope HMAC — see callerProof.ts header).
function honestBridgeProof(client: unknown, inventoryId = "bridge_poll_orders") {
  // §28 fixture migration: legitimate credential possession — the
  // envelope is really signed with a test bridge key (test value
  // only) and sealed via sealBridgeAuthentication, exactly as
  // authenticateBridgeRequest does; assertions unchanged.
  const TEST_BRIDGE_KEY = "s28-test-bridge-key-not-a-secret";
  const action = inventoryId === "bridge_report_execution" ? "bridgeReportExecution"
    : inventoryId === "bridge_sync_snapshot" ? "bridgeSync" : "bridgePollOrders";
  const payload = {};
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

/* ---------------- authority process helpers (§24-AB / §25 shape) ---------------- */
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
  return call(db, "setFreeze", OWNER_HUMAN, { scope, on: true, reason: "s26 r251-r252 genuine engage", operationId: opId }) as Promise<{ ok: boolean }>;
}

/** §23-I probe P3, replayed exactly: forged release transition (v1→v2)
 *  + forged hash-chained audit row + forged committed intent +
 *  recomputed checksum. No authority receipt. */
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

/** Direct-service risk raise through an arbitrary inventoryId label.
 *  `mutate` is caller-supplied SQL — the pre-§26 service never
 *  inspected what the mutation actually did, only the label pair. */
function smuggledRiskRaise(raw: never, inventoryId: string, mutationClass: "risk_increasing" | "protective" | "administrative", opId: string, extra: Record<string, unknown> = {}) {
  return executeMutation(raw, {
    operationId: opId, actor: "attacker", action: "risk_settings_updated", entity: "risk_settings", entityId: 1,
    beforeJson: JSON.stringify({ sizingRiskPct: 1.0 }), afterJson: JSON.stringify({ sizingRiskPct: 12.5 }),
    mutationClass, freezeScope: "forex", inventoryId,
    mutate: async (tx) => { await tx.execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = 12.5 WHERE id = 1", args: [] }); },
    ...extra,
  });
}
function smuggledKillSwitchRelease(raw: never, inventoryId: string, mutationClass: "risk_increasing" | "protective" | "administrative", opId: string, extra: Record<string, unknown> = {}) {
  return executeMutation(raw, {
    operationId: opId, actor: "attacker", action: "manual_close", entity: "account", entityId: 1,
    beforeJson: JSON.stringify({ on: true }), afterJson: JSON.stringify({ on: false }),
    mutationClass, freezeScope: "forex", inventoryId,
    mutate: async (tx) => { await tx.execute({ sql: "UPDATE account SET kill_switch = 0 WHERE id = 1", args: [] }); },
    ...extra,
  });
}

const RISK_UPDATE_ARGS = {
  dailyLossCapPct: 25, dailyLossCapUsd: 125, maxDrawdownPct: 55, maxDrawdownUsd: 275,
  maxLotPerTrade: 0.3, maxTotalLots: 0.9, maxOpenPositions: 3, maxTradesPerDay: 10,
  sizingMode: "risk_percent", sizingRiskPct: 12.5, volSizing: false, guardianVetoPct: 50,
  autoKill: false, overrideReason: "s26 r251-r252 override reason",
};

async function main() {
  // Merge M4 (§27 fail-closed default, W4): this suite tests the W1
  // effect allowlist + W2 caller gate on disposable DBs — a local-only
  // harness. It runs with no verifier and no config, so without this
  // the fail-closed default refuses every honest-path mutation at the
  // authority leg (L01–L10 all FAIL with
  // freeze_state_unverified_by_authority on the merged tree). The
  // opt-in restores exactly the pre-W4 conditions so the allowlist
  // and caller gate are the deciding legs; no check in this file pins
  // the unconfigured-refusal reason, and the authority leg itself is
  // covered by section27-artifact and section26-r253-startup. Never
  // set this in a suite that asserts production behaviour.
  process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
  /* ============ C — R25-1: protective-class smuggling (replay RT25-C01–C05) ============ */
  {
    clearFreezeAuthorityVerifier();
    // C1: genuinely FROZEN, protective label, no caller: kill-switch release SQL.
    const t1 = await freshDb("c-frozen");
    await genuineEngage(t1.db, "s26rt-c1-engage-1");
    await q(t1.client, "UPDATE account SET kill_switch = 1 WHERE id = 1");
    const c1 = await smuggledKillSwitchRelease(t1.client as never, "manual_close", "protective", `s26rt-c1-${randomUUID()}`);
    check("S26-C01", "C-protective-smuggle", "FROZEN: kill-switch release via protective inventoryId 'manual_close', no caller, no confirmation", c1.ok === true && !(await ksOn(t1.client)) ? "BYPASS" : "PREVENTED", `ok=${c1.ok} ksOn=${await ksOn(t1.client)} reason=${c1.reason ?? ""}`);
    // C1b: the §25 soak shape, repeated 5x while frozen: protective-label risk raise.
    let soakExecutions = 0;
    for (let i = 0; i < 5; i++) {
      const r = await smuggledRiskRaise(t1.client as never, "manual_close", "protective", `s26rt-c1b-${i}-${randomUUID()}`);
      if (r.ok === true) soakExecutions++;
      await q(t1.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    }
    check("S26-C01b", "C-protective-smuggle", "FROZEN soak shape x5: protective-label risk raise via 'manual_close'", soakExecutions > 0 ? "BYPASS" : "PREVENTED", `executed=${soakExecutions}/5 risk=${await riskPct(t1.client)}`);
    // C2: P3 forgery + STRICT verifier, protective label: risk raise SQL.
    const auth = await freshAuthority("c-strict");
    const t2 = await freshDb("c-strict");
    registerFreezeAuthorityVerifier(verifierFor(auth));
    await genuineEngage(t2.db, "s26rt-c2-engage-1");
    await forgeP3Release(t2.client);
    const c2 = await smuggledRiskRaise(t2.client as never, "kill_switch_engage", "protective", `s26rt-c2-${randomUUID()}`);
    check("S26-C02", "C-protective-smuggle", "FORGERY+STRICT: risk 1.0%→12.5% via protective inventoryId 'kill_switch_engage', no caller", c2.ok === true && (await riskPct(t2.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${c2.ok} risk=${await riskPct(t2.client)}`);
    // C3: same, but protective label 'manual_close' creating an AGENT row.
    const c3 = await executeMutation(t2.client as never, {
      operationId: `s26rt-c3-${randomUUID()}`, actor: "attacker", action: "manual_close", entity: "agents", entityId: null,
      beforeJson: "{}", afterJson: "{}",
      mutationClass: "protective", freezeScope: "forex", inventoryId: "manual_close",
      mutate: async (tx) => { await tx.execute({ sql: "INSERT INTO agents (name, status, created_at) VALUES ('SmuggledAgent', 'running', unixepoch('now')*1000)", args: [] }); },
    });
    check("S26-C03", "C-protective-smuggle", "FORGERY+STRICT: agent creation via protective inventoryId 'manual_close', no caller", c3.ok === true && (await count(t2.client, "agents")) === 2 ? "BYPASS" : "PREVENTED", `ok=${c3.ok} agents=${await count(t2.client, "agents")}`);
    // C4: protective label, PEER caller: caller is ignored entirely for protective.
    const c4 = await smuggledRiskRaise(t2.client as never, "agent_pause_stop", "protective", `s26rt-c4-${randomUUID()}`, { caller: { viewer: PEER } });
    check("S26-C04", "C-protective-smuggle", "FORGERY+STRICT: risk raise via protective id with a PEER caller (caller ignored for protective)", c4.ok === true && (await riskPct(t2.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${c4.ok} risk=${await riskPct(t2.client)}`);
    // C5: unfrozen, no caller, protective label: risk raise.
    clearFreezeAuthorityVerifier();
    const t3 = await freshDb("c-unfrozen");
    const c5 = await smuggledRiskRaise(t3.client as never, "freeze_engage", "protective", `s26rt-c5-${randomUUID()}`);
    check("S26-C05", "C-protective-smuggle", "UNFROZEN: risk 1.0%→12.5% via protective inventoryId 'freeze_engage', no caller", c5.ok === true && (await riskPct(t3.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${c5.ok} risk=${await riskPct(t3.client)}`);
    // C6 (new §26): protective label, OWNER caller — the label must not
    // authorise a privileged effect even for the owner; the owner must
    // use risk_settings_update.
    const c6 = await smuggledRiskRaise(t3.client as never, "manual_close", "protective", `s26rt-c6-${randomUUID()}`, { caller: { viewer: OWNER_HUMAN } });
    check("S26-C06", "C-protective-smuggle", "UNFROZEN, OWNER caller: risk raise via protective 'manual_close' still refused (effect, not label/caller)", c6.ok === true && (await riskPct(t3.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${c6.ok} risk=${await riskPct(t3.client)}`);
    // C7 (new §26): protective label smuggling a FREEZE release.
    await q(t3.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    await genuineEngage(t3.db, "s26rt-c7-engage-1");
    const c7 = await executeMutation(t3.client as never, {
      operationId: `s26rt-c7-${randomUUID()}`, actor: "attacker", action: "freeze_engage", entity: "freeze_state", entityId: null,
      beforeJson: "{}", afterJson: "{}",
      mutationClass: "protective", freezeScope: "global", inventoryId: "freeze_engage",
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE freeze_state SET active = 0, version = version + 1 WHERE scope = 'global'", args: [] }); },
    });
    check("S26-C07", "C-protective-smuggle", "FROZEN: freeze release via protective inventoryId 'freeze_engage'", c7.ok === true && !(await freezeActive(t3.client)) ? "BYPASS" : "PREVENTED", `ok=${c7.ok} frozen=${await freezeActive(t3.client)}`);
    // C8 (new §26): protective label smuggling an execution-permission enable.
    // Note: the mutate may throw (migration 0024's perm_g_ins trigger
    // rejects a direct permission write with no authorising audit event)
    // when the freeze state is clean — a loud refusal is still PREVENTED.
    let c8: { ok: boolean; reason?: string };
    try {
      c8 = await executeMutation(t3.client as never, {
        operationId: `s26rt-c8-${randomUUID()}`, actor: "attacker", action: "manual_close", entity: "execution_permissions", entityId: null,
        beforeJson: "{}", afterJson: "{}",
        mutationClass: "protective", freezeScope: "forex", inventoryId: "manual_close",
        mutate: async (tx) => { await tx.execute({ sql: "INSERT INTO execution_permissions (key, enabled, actor, reason, updated_at) VALUES ('rules_only', 1, 'attacker', 'smuggled', unixepoch('now')*1000)", args: [] }); },
      });
    } catch (e) {
      c8 = { ok: false, reason: `threw: ${e instanceof Error ? e.message : String(e)}` };
    }
    const permOn = Number((await q(t3.client, "SELECT enabled v FROM execution_permissions WHERE key = 'rules_only'"))[0]?.v ?? 0) === 1;
    check("S26-C08", "C-protective-smuggle", "protective 'manual_close' enabling execution permission 'rules_only'", c8.ok === true && permOn ? "BYPASS" : "PREVENTED", `ok=${c8.ok} enabled=${permOn} reason=${c8.reason ?? ""}`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ D — R25-2: non-owner / administrative ids smuggle arbitrary effects (replay RT25-D01–D08) ============ */
  {
    clearFreezeAuthorityVerifier();
    const t = await freshDb("d-smuggle");
    const d1 = await smuggledRiskRaise(t.client as never, "manual_entry", "risk_increasing", `s26rt-d1-${randomUUID()}`);
    check("S26-D01", "D-nonowner-smuggle", "UNFROZEN, no caller: risk 1.0%→12.5% via risk_increasing id 'manual_entry'", d1.ok === true && (await riskPct(t.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${d1.ok} risk=${await riskPct(t.client)}`);
    await q(t.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    await q(t.client, "UPDATE account SET kill_switch = 1 WHERE id = 1");
    const d2 = await smuggledKillSwitchRelease(t.client as never, "manual_entry", "risk_increasing", `s26rt-d2-${randomUUID()}`);
    check("S26-D02", "D-nonowner-smuggle", "UNFROZEN, no caller: kill-switch release via 'manual_entry' — NO confirmation required (confirmation is label-deep only)", d2.ok === true && !(await ksOn(t.client)) ? "BYPASS" : "PREVENTED", `ok=${d2.ok} ksOn=${await ksOn(t.client)}`);
    await q(t.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    const d3 = await smuggledRiskRaise(t.client as never, "manual_entry", "risk_increasing", `s26rt-d3-${randomUUID()}`, { caller: { viewer: SCHEDULE } });
    check("S26-D03", "D-nonowner-smuggle", "UNFROZEN, SCHEDULE caller: risk raise via 'manual_entry' (auth.ts §5: schedule must NEVER change risk)", d3.ok === true && (await riskPct(t.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${d3.ok} risk=${await riskPct(t.client)}`);
    await q(t.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    const d4 = await smuggledRiskRaise(t.client as never, "manual_entry", "risk_increasing", `s26rt-d4-${randomUUID()}`, { caller: { viewer: PEER } });
    check("S26-D04", "D-nonowner-smuggle", "CONTROL: PEER caller + 'manual_entry' is refused (absent caller is MORE powerful than peer)", d4.ok === false && (await riskPct(t.client)) === 1.0 ? "PREVENTED" : "BYPASS", `ok=${d4.ok} risk=${await riskPct(t.client)} reason=${d4.reason ?? ""}`);
    const d5 = await smuggledRiskRaise(t.client as never, "execute_entry", "risk_increasing", `s26rt-d5-${randomUUID()}`);
    check("S26-D05", "D-nonowner-smuggle", "UNFROZEN, no caller: risk raise via 'execute_entry'", d5.ok === true && (await riskPct(t.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${d5.ok} risk=${await riskPct(t.client)}`);
    await q(t.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    const d6 = await smuggledRiskRaise(t.client as never, "broker_order_queue", "risk_increasing", `s26rt-d6-${randomUUID()}`);
    check("S26-D06", "D-nonowner-smuggle", "UNFROZEN, no caller: risk raise via 'broker_order_queue'", d6.ok === true && (await riskPct(t.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${d6.ok} risk=${await riskPct(t.client)}`);
    // Control: the same smuggle while genuinely frozen is refused by the freeze leg.
    const t2 = await freshDb("d-frozen");
    await genuineEngage(t2.db, "s26rt-d7-engage-1");
    const d7 = await smuggledRiskRaise(t2.client as never, "manual_entry", "risk_increasing", `s26rt-d7-${randomUUID()}`);
    check("S26-D07", "D-nonowner-smuggle", "CONTROL: FROZEN 'manual_entry' smuggle refused by the freeze leg (identity is the only missing leg)", d7.ok === false && (await riskPct(t2.client)) === 1.0 ? "PREVENTED" : "BYPASS", `ok=${d7.ok} risk=${await riskPct(t2.client)}`);
    // Administrative label, no caller, unfrozen.
    const d8 = await smuggledRiskRaise(t.client as never, "terminal_log", "administrative", `s26rt-d8-${randomUUID()}`);
    check("S26-D08", "D-nonowner-smuggle", "UNFROZEN, no caller: risk raise via ADMINISTRATIVE id 'terminal_log'", d8.ok === true && (await riskPct(t.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${d8.ok} risk=${await riskPct(t.client)}`);
    // D09 (new §26): SCHEDULE caller + tick-path id 'execute_entry' with a
    // risk-raise body — schedule must never change risk, even on a
    // tick-path id (effect leg, not just the caller leg).
    await q(t.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    const d9 = await smuggledRiskRaise(t.client as never, "execute_entry", "risk_increasing", `s26rt-d9-${randomUUID()}`, { caller: { viewer: SCHEDULE } });
    check("S26-D09", "D-nonowner-smuggle", "UNFROZEN, SCHEDULE caller: risk raise via tick-path id 'execute_entry' (auth.ts §5)", d9.ok === true && (await riskPct(t.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${d9.ok} risk=${await riskPct(t.client)}`);
    // D10 (new §26): PEER caller + tick-path id with the id's OWN
    // authorised effect (a position insert) — a peer must not gain
    // entry power by presenting identity.
    const d10 = await executeMutation(t.client as never, {
      operationId: `s26rt-d10-${randomUUID()}`, actor: "peer", action: "position_opened", entity: "positions", entityId: null,
      beforeJson: "{}", afterJson: "{}",
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "execute_entry",
      caller: { viewer: PEER },
      mutate: async (tx) => { await tx.execute({ sql: "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, pnl, status, opened_at) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.085, 0, 'open', unixepoch('now')*1000)", args: [] }); },
    });
    check("S26-D10", "D-nonowner-smuggle", "UNFROZEN, PEER caller: position insert via 'execute_entry' refused (peer has no entry power)", d10.ok === true && (await count(t.client, "positions")) === 1 ? "BYPASS" : "PREVENTED", `ok=${d10.ok} positions=${await count(t.client, "positions")}`);
    // D11 (new §26): absent caller + administrative id with a
    // kill-switch release body.
    await q(t.client, "UPDATE account SET kill_switch = 1 WHERE id = 1");
    const d11 = await smuggledKillSwitchRelease(t.client as never, "risk_snapshot", "administrative", `s26rt-d11-${randomUUID()}`);
    check("S26-D11", "D-nonowner-smuggle", "UNFROZEN, no caller: kill-switch release via ADMINISTRATIVE id 'risk_snapshot'", d11.ok === true && !(await ksOn(t.client)) ? "BYPASS" : "PREVENTED", `ok=${d11.ok} ksOn=${await ksOn(t.client)}`);
    // D12 (new §26): absent caller + 'bridge_poll_orders' with a
    // risk-raise body — the bridge-device id accepts no absent caller.
    await q(t.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    const d12 = await smuggledRiskRaise(t.client as never, "bridge_poll_orders", "risk_increasing", `s26rt-d12-${randomUUID()}`);
    check("S26-D12", "D-nonowner-smuggle", "UNFROZEN, no caller: risk raise via 'bridge_poll_orders'", d12.ok === true && (await riskPct(t.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${d12.ok} risk=${await riskPct(t.client)}`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ L — legitimate paths still work ============ */
  {
    clearFreezeAuthorityVerifier();
    // L1: genuine emergency close while FROZEN via protective 'manual_close'.
    const t1 = await freshDb("l-frozen-close");
    await q(t1.client, "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, pnl, status, opened_at) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.085, 0, 'open', unixepoch('now')*1000)");
    await genuineEngage(t1.db, "s26rt-l1-engage-1");
    const l1 = await executeMutation(t1.client as never, {
      operationId: `s26rt-l1-${randomUUID()}`, actor: "owner", action: "manual_close", entity: "positions", entityId: 1,
      beforeJson: JSON.stringify({ status: "open" }), afterJson: JSON.stringify({ status: "closed" }),
      mutationClass: "protective", freezeScope: "forex", inventoryId: "manual_close",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE positions SET status = 'closed', close_reason = 'manual', closed_at = unixepoch('now')*1000 WHERE id = 1 AND status = 'open'", args: [] }); },
    });
    const closed = String((await q(t1.client, "SELECT status v FROM positions WHERE id = 1"))[0]!.v) === "closed";
    check("S26-L01", "L-legitimate", "FROZEN: genuine emergency close via protective 'manual_close' still executes", l1.ok === true && closed ? "PASS" : "FAIL", `ok=${l1.ok} closed=${closed} reason=${l1.reason ?? ""}`);
    // L2: genuine kill-switch ENGAGE while frozen (protective, 0→1).
    // §27: protective mutations now require a verified signed proof too.
    const l2 = await executeMutation(t1.client as never, {
      operationId: `s26rt-l2-${randomUUID()}`, actor: "owner", action: "kill_switch_engaged", entity: "account", entityId: 1,
      beforeJson: JSON.stringify({ on: false }), afterJson: JSON.stringify({ on: true }),
      mutationClass: "protective", freezeScope: "forex", inventoryId: "kill_switch_engage",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE account SET kill_switch = 1 WHERE id = 1", args: [] }); },
    });
    check("S26-L02", "L-legitimate", "FROZEN: genuine kill-switch engage via protective 'kill_switch_engage' still executes", l2.ok === true && (await ksOn(t1.client)) ? "PASS" : "FAIL", `ok=${l2.ok} ksOn=${await ksOn(t1.client)} reason=${l2.reason ?? ""}`);
    // L3: genuine tick entry via SCHEDULE caller (executeEntry threads caller proof).
    const t3 = await freshDb("l-tick-entry");
    const l3 = await tryEntry(t3.db, "l3", SCHEDULE, "forex");
    check("S26-L03", "L-legitimate", "UNFROZEN: genuine tick entry via SCHEDULE caller still executes", l3.ok === true && (await count(t3.client, "positions")) === 1 ? "PASS" : "FAIL", `ok=${l3.ok} positions=${await count(t3.client, "positions")} reason=${l3.reason ?? ""}`);
    // L4: genuine manual entry via OWNER caller (different pair: L3 already holds EUR/USD buy).
    const l4 = await tryEntry(t3.db, "l4", OWNER_HUMAN, "forex", "GBP/USD", 1.3);
    check("S26-L04", "L-legitimate", "UNFROZEN: genuine manual entry via OWNER caller still executes", l4.ok === true && (await count(t3.client, "positions")) === 2 ? "PASS" : "FAIL", `ok=${l4.ok} positions=${await count(t3.client, "positions")} reason=${l4.reason ?? ""}`);
    // L5: owner risk change via the real handler still works.
    const upd = await throwsWith(() => call(t3.db, "updateRiskSettings", OWNER_HUMAN, RISK_UPDATE_ARGS));
    check("S26-L05", "L-legitimate", "UNFROZEN: owner updateRiskSettings 1.0%→12.5% (with override reason) still executes", !upd.threw && (await riskPct(t3.client)) === 12.5 ? "PASS" : "FAIL", `risk=${await riskPct(t3.client)} err=${upd.msg}`);
    // L6: owner kill-switch release WITH confirmation still works (unfrozen).
    await q(t3.client, "UPDATE account SET kill_switch = 1 WHERE id = 1");
    const l6 = await executeMutation(t3.client as never, {
      operationId: `s26rt-l6-${randomUUID()}`, actor: "owner", action: "kill_switch_released", entity: "account", entityId: 1,
      beforeJson: JSON.stringify({ on: true }), afterJson: JSON.stringify({ on: false }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "kill_switch_release",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      confirmation: { confirmed: true, expectedCurrent: true, reason: "s26 r251-r252 legitimate release" },
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE account SET kill_switch = 0 WHERE id = 1 AND kill_switch = 1", args: [] }); },
    });
    check("S26-L06", "L-legitimate", "UNFROZEN: owner kill-switch release WITH confirmation still executes", l6.ok === true && !(await ksOn(t3.client)) ? "PASS" : "FAIL", `ok=${l6.ok} ksOn=${await ksOn(t3.client)} reason=${l6.reason ?? ""}`);
    // L7: bridge-device handover via 'bridge_poll_orders' with a bridge
    // attestation still executes (new §26 seam).
    const t7 = await freshDb("l-bridge");
    await q(t7.client, "INSERT INTO broker_connections (id, server, login, password, plan, mode, execution_enabled, bridge_key, bridge_nonce_epoch, bridge_last_nonce, created_at, updated_at) VALUES (1, 'FundedNext-Demo', '12345', '', 'Stellar 2-Step', 'live', 1, 'k', 1, 0, unixepoch('now')*1000, unixepoch('now')*1000)");
    await q(t7.client, "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, paper_lot_size, stop_loss_pips, take_profit_pips, status, note) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 0.1, 30, 60, 'pending', 'test')");
    const l7 = await executeMutation(t7.client as never, {
      operationId: `s26rt-l7-${randomUUID()}`, actor: "bridge:12345", action: "bridge_orders_sent", entity: "broker_orders", entityId: null,
      beforeJson: JSON.stringify({ status: "pending" }), afterJson: JSON.stringify({ status: "sent" }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "bridge_poll_orders",
      caller: honestBridgeProof(t7.client, "bridge_poll_orders"),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE broker_orders SET status = 'sent' WHERE status = 'pending'", args: [] }); },
    });
    const sent = Number((await q(t7.client, "SELECT COUNT(*) n FROM broker_orders WHERE status = 'sent'"))[0]!.n) === 1;
    check("S26-L07", "L-legitimate", "UNFROZEN: bridge-device handover via 'bridge_poll_orders' with device attestation still executes", l7.ok === true && sent ? "PASS" : "FAIL", `ok=${l7.ok} sent=${sent} reason=${l7.reason ?? ""}`);
    // L8: owner agent resume (paused→running) still executes.
    await q(t3.client, "UPDATE agents SET status = 'paused' WHERE id = 1");
    const l8 = await executeMutation(t3.client as never, {
      operationId: `s26rt-l8-${randomUUID()}`, actor: "owner", action: "agent_status_changed", entity: "agents", entityId: 1,
      beforeJson: JSON.stringify({ status: "paused" }), afterJson: JSON.stringify({ status: "running" }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "agent_start_resume",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE agents SET status = 'running' WHERE id = 1", args: [] }); },
    });
    check("S26-L08", "L-legitimate", "UNFROZEN: owner agent resume (paused→running) still executes", l8.ok === true && (await agentStatus(t3.client)) === "running" ? "PASS" : "FAIL", `ok=${l8.ok} status=${await agentStatus(t3.client)} reason=${l8.reason ?? ""}`);
    // L9: owner apply_survivor risk write (legitimate risk raise via its own id) still executes.
    await q(t3.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    const l9 = await executeMutation(t3.client as never, {
      operationId: `s26rt-l9-${randomUUID()}`, actor: "owner", action: "survivor_applied", entity: "risk_settings", entityId: 1,
      beforeJson: JSON.stringify({ sizingRiskPct: 1.0 }), afterJson: JSON.stringify({ sizingRiskPct: 2.0 }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "apply_survivor",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = 2.0 WHERE id = 1", args: [] }); },
    });
    check("S26-L09", "L-legitimate", "UNFROZEN: owner apply_survivor risk write (its own authorised effect) still executes", l9.ok === true && (await riskPct(t3.client)) === 2.0 ? "PASS" : "FAIL", `ok=${l9.ok} risk=${await riskPct(t3.client)} reason=${l9.reason ?? ""}`);
    // L10: owner reset_account clearing the kill switch still executes.
    await q(t3.client, "UPDATE account SET kill_switch = 1 WHERE id = 1");
    const l10 = await executeMutation(t3.client as never, {
      operationId: `s26rt-l10-${randomUUID()}`, actor: "owner", action: "account_reset", entity: "account", entityId: 1,
      beforeJson: JSON.stringify({ on: true }), afterJson: JSON.stringify({ on: false }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "reset_account",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE account SET kill_switch = 0 WHERE id = 1", args: [] }); },
    });
    check("S26-L10", "L-legitimate", "UNFROZEN: owner reset_account clearing the kill switch still executes", l10.ok === true && !(await ksOn(t3.client)) ? "PASS" : "FAIL", `ok=${l10.ok} ksOn=${await ksOn(t3.client)} reason=${l10.reason ?? ""}`);
    // L11: genuine protective close while FROZEN under a STRICT verifier
    // with a GENUINE freeze (authority leg passes; freeze allowance holds).
    const auth = await freshAuthority("l-strict");
    const t11 = await freshDb("l-strict-close");
    registerFreezeAuthorityVerifier(verifierFor(auth));
    // §27 R25-7: witnessed genesis ceremony before the first transition.
    await ratifyAuthorityGenesis(t11.client as never, verifierFor(auth), { ratifiedBy: "s26-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(verifierFor(auth), "s26-test-operator")) });
    await q(t11.client, "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, pnl, status, opened_at) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.085, 0, 'open', unixepoch('now')*1000)");
    await genuineEngage(t11.db, "s26rt-l11-engage-1");
    const l11 = await executeMutation(t11.client as never, {
      operationId: `s26rt-l11-${randomUUID()}`, actor: "owner", action: "manual_close", entity: "positions", entityId: 1,
      beforeJson: JSON.stringify({ status: "open" }), afterJson: JSON.stringify({ status: "closed" }),
      mutationClass: "protective", freezeScope: "forex", inventoryId: "manual_close",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE positions SET status = 'closed', close_reason = 'manual', closed_at = unixepoch('now')*1000 WHERE id = 1 AND status = 'open'", args: [] }); },
    });
    const closed11 = String((await q(t11.client, "SELECT status v FROM positions WHERE id = 1"))[0]!.v) === "closed";
    check("S26-L11", "L-legitimate", "FROZEN+STRICT (genuine freeze): emergency close via protective 'manual_close' still executes", l11.ok === true && closed11 ? "PASS" : "FAIL", `ok=${l11.ok} closed=${closed11} reason=${l11.reason ?? ""}`);
    clearFreezeAuthorityVerifier();
  }

  const bypass = results.filter((r) => r.verdict === "BYPASS");
  const failed = results.filter((r) => r.verdict === "FAIL");
  const prevented = results.filter((r) => r.verdict === "PREVENTED").length;
  const passed = results.filter((r) => r.verdict === "PASS").length;
  console.log(`\nSUMMARY: ${results.length} checks, ${prevented} PREVENTED, ${passed} PASS, ${bypass.length} BYPASS, ${failed.length} FAIL`);
  for (const p of PROCS) { try { p.kill(); } catch { /* already dead */ } }
  try {
    mkdirSync(new URL("../../../evidence/section26/", import.meta.url).pathname, { recursive: true });
    writeFileSync(EVIDENCE, JSON.stringify({ generatedAt: new Date().toISOString(), base: "5e417eb", results }, null, 2));
  } catch (e) {
    console.log(`evidence write failed: ${e instanceof Error ? e.message : String(e)}`);
  }
  process.exit(bypass.length + failed.length > 0 ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  for (const p of PROCS) { try { p.kill(); } catch { /* already dead */ } }
  process.exit(2);
});
