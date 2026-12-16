/**
 * Section 26 — R25-3 (strict-mode downgrade) + production startup arming.
 *
 * R25-3 (HIGH, §25 red team RT25-F): a valid `audit-only` config
 * silently dropped enforcement, and a malformed strict config did NOT
 * fail closed in the transaction path — the misconfiguration refusal
 * in `assertFreezeForMutation` was unreachable because a config error
 * yields `mode: null`, not `"strict"`, and the only fail-closed path
 * (startup `initializeFreezeAuthority()`) was never called by any
 * production path.
 *
 * THE RULE (§26, STRICT-OR-FAIL — documented in
 * `server/src/authorityConfig.ts`): enforcement is armed unless
 * strict mode is explicitly and validly configured.
 *  - In-transaction: a malformed config (any mode) refuses, and a
 *    configured non-strict mode (`audit-only`) refuses. Unconfigured
 *    (no mode anywhere) ALSO refuses in-transaction since §27
 *    (F03/K02 closure): before §27 it stayed local-only — the
 *    pre-deployment default pinned by S25-R242-07 — because the
 *    startup gate below was supposed to be what kept that state out
 *    of a real server boot. §27 closed that residual: a library
 *    import that reaches the mutation path with no config, no
 *    directly-registered verifier, and no explicit local-only
 *    opt-in (`FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY=1`, disposable
 *    harness only) is refused. The old control S26-R253-23 pinned
 *    the bypass; it now asserts the refusal (see §27 report).
 *  - At startup (real worker boot): the process FAILS unless strict
 *    mode is explicitly configured, valid, and armed. Missing,
 *    invalid, incomplete, or audit-only config all fail the boot.
 *    An unreachable authority does NOT fail the boot (outage is not
 *    misconfiguration; the in-transaction receipt checks need no
 *    network and stay fail-closed).
 *
 * Every check asserts the FIXED behaviour. Run BEFORE the fix the
 * attack checks FAIL (the bypass reproduces — that failure IS the
 * before-evidence); run AFTER the fix they PASS. LIMIT/control
 * checks pin behaviour that is intentionally unchanged and always
 * pass, carrying the residual in `detail`.
 *
 * Run by DIRECT invocation only (never `bun test`):
 *   bun tests/section26-r253-startup.test.ts
 *
 * Disposable temp libsql DBs + a locally-run instance of the §17
 * authority service (local JSONL store + local-file Ed25519 key) as
 * a separate Bun process — the authority SERVICE here is a test
 * double for the undeployed real authority, exactly as in §24-AB /
 * §25; the VERIFICATION code under test (config loading, startup
 * gate, in-transaction refusal, module-load arming) is the real
 * production implementation. NEVER against production, NEVER with
 * production credentials.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as schema from "../server/src/schema";
import { requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { CEREMONY_PURPOSES, mintCeremonyProof } from "../server/src/callerProof";
import { Actions } from "../server/src/actions";
import { executeEntry, setIntegrityAnchorStore } from "../server/src/execution";
import { verifyFullIntegrity, InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { auditHash } from "../server/src/auditHash";
import {
  engageFreeze, releaseFreeze, readFreezeStateStandalone, assertFreezeClearStandalone,
  freezeChecksum, authorizeFreezeTransition,
} from "../server/src/freeze";
import {
  makeFreezeAuthorityHooks, registerFreezeAuthorityVerifier,
  clearFreezeAuthorityVerifier, getFreezeAuthorityVerifier,
  ratifyAuthorityGenesis,
  type FreezeAuthorityConfig,
} from "../server/src/freezeAuthority";
// §28 fix2b fixture migration: ceremony proofs are content-bound;
// fixtures mint for the exact ceremony they present.
import { ratifyCeremonyDigest, reRatifyCeremonyDigest, recoveryCeremonyDigest } from "../server/src/freezeAuthority";
import { executeMutation } from "../server/src/mutation-service";

// §26 module under test — does not exist before the fix. Dynamic import
// so the suite still runs (and records the gap) on the unmodified tree.
let authorityConfig: typeof import("../server/src/authorityConfig") | null = null;
try {
  authorityConfig = await import("../server/src/authorityConfig");
} catch {
  authorityConfig = null;
}

const WT = new URL("../", import.meta.url).pathname;
const REPO = WT;
const MIG_DIR = `${REPO}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const EVIDENCE = new URL("../../../evidence/section26/s26-r253-startup-test-evidence.json", import.meta.url).pathname;
const TMP = mkdtempSync(join(tmpdir(), "s26r253-"));

const SUBMIT_KEY = "s26-submit-key-do-not-use-in-production";
const READ_KEY = "s26-read-key-auditor-only";
const ADMIN_KEY = "s26-admin-key-operator-only";
const BASE_PORT = 19500 + (process.pid % 2000);

const results: { id: string; group: string; title: string; pass: boolean; detail: string }[] = [];
function check(id: string, group: string, title: string, pass: boolean, detail = "") {
  results.push({ id, group, title, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} ${detail}`);
}

type Client = ReturnType<typeof createClient>;
type Db = ReturnType<typeof drizzle>;

async function q(c: Client, s: string, args?: unknown[]): Promise<Row[]> {
  return (await c.execute(args === undefined ? s : { sql: s, args: args as never })).rows as Row[];
}
type Row = Record<string, number | string | null>;
async function applyMigrationFile(c: Client, file: string) {
  const sqlText = readFileSync(MIG_DIR + file, "utf8");
  const stmts = sqlText.split("--> statement-breakpoint").map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
  for (const s of stmts) await c.execute(s);
}
async function freshDb(tag: string): Promise<{ client: Client; db: Db; path: string }> {
  const path = join(TMP, `section26-${tag}.db`);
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

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
// §28 fixture migration: viewer objects are admitted through the
// real auth guards (P07C admission) and ceremony calls mint a
// purpose-bound owner-human proof — legitimate credential
// possession, assertions unchanged.
requireOwnerHuman({ viewer: OWNER_HUMAN as never });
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
async function tryEntry(db: Db, tag: string) {
  // §26 MERGE: direct executeEntry call carries an owner caller —
  // the merged R25-2 service boundary refuses execute_entry
  // (risk_increasing) without caller proof, and executeEntry
  // forwards callerProof(ctx). Production handlers run under
  // requireOwner/requireOwnerOrSchedule so ctx.viewer is always
  // present; this fixture emulates that forwarding. Same step the
  // §25 merge took at 5e417eb for direct service calls in two
  // suites. Without it the checks below refuse for the wrong
  // reason (caller_unverified) instead of the dimension under test.
  const ctx = { db: () => db as never, viewer: OWNER_HUMAN };
  return executeEntry(ctx as never, { server: "forex", decisionId: null, idempotencyKey: `${tag}-fx-1`, origin: "council", asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091, price: fxQuote("EUR/USD", 1.085), provenance: "ai" });
}

/* ---------------- authority process helpers (copied §24-AB / §25 shape) ---------------- */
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
async function freshAuthority(tag: string): Promise<{ url: string; proc: ReturnType<typeof spawnProc>; publicKeyPem: string; keyId: string; genesisSeq: number }> {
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
  if (!(await waitHealthy(`${url}/health`))) throw new Error(`authority ${tag} did not come up (see ${join(TMP, `auth-${tag}.log`)})`);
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
    if (res.status !== 200) throw new Error(`genesis submit for ${scope} failed: HTTP ${res.status} ${JSON.stringify(res.body)}`);
    seq = Number(res.body.authoritySeq);
  }
  return { url, proc, publicKeyPem, keyId, genesisSeq: seq };
}
function verifierFor(auth: { url: string; publicKeyPem: string; keyId: string; genesisSeq: number }, overrides: Partial<FreezeAuthorityConfig> = {}): FreezeAuthorityConfig {
  return {
    baseUrl: auth.url, submitKey: SUBMIT_KEY, readKey: READ_KEY,
    publicKeyPem: auth.publicKeyPem, expectedKeyId: auth.keyId,
    mode: "strict", verifyTimeoutMs: 3000, genesisAuthoritySeq: auth.genesisSeq,
    ...overrides,
  };
}

/** §23-I probe P3, replayed exactly (same SQL as §24-AB-03 / §25):
 *  forged release transition (v1→v2) + forged hash-chained audit row +
 *  forged committed intent + recomputed checksum. No authority
 *  receipt — a forger without the authority private key cannot mint one. */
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

/* ---------------- env helpers ---------------- */
const AUTH_ENV_KEYS = ["FREEZE_AUTHORITY_MODE", "FREEZE_AUTHORITY_URL", "FREEZE_AUTHORITY_SUBMIT_KEY", "FREEZE_AUTHORITY_PUBLIC_KEY_PATH", "FREEZE_AUTHORITY_PUBLIC_KEY_PEM", "FREEZE_AUTHORITY_EXPECTED_KEY_ID", "FREEZE_AUTHORITY_CONFIG_PATH", "FREEZE_AUTHORITY_VERIFY_TIMEOUT_MS", "FREEZE_AUTHORITY_GENESIS_SEQ"];
function saveEnv(): Record<string, string | undefined> {
  const saved: Record<string, string | undefined> = {};
  for (const k of AUTH_ENV_KEYS) saved[k] = process.env[k];
  return saved;
}
function restoreEnv(saved: Record<string, string | undefined>) {
  for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
}
function clearAuthEnv() {
  for (const k of AUTH_ENV_KEYS) delete process.env[k];
}
function setStrictEnv(auth: { url: string; keyId: string }, pemPath: string) {
  process.env.FREEZE_AUTHORITY_MODE = "strict";
  process.env.FREEZE_AUTHORITY_URL = auth.url;
  process.env.FREEZE_AUTHORITY_SUBMIT_KEY = SUBMIT_KEY;
  process.env.FREEZE_AUTHORITY_PUBLIC_KEY_PATH = pemPath;
  process.env.FREEZE_AUTHORITY_EXPECTED_KEY_ID = auth.keyId;
}
function setAuditOnlyEnv(auth: { url: string; keyId: string }, pemPath: string) {
  setStrictEnv(auth, pemPath);
  process.env.FREEZE_AUTHORITY_MODE = "audit-only";
}

/* ---------------- child-process helpers ---------------- */
async function runChild(env: Record<string, string | undefined>, tag: string): Promise<{ out: string; err: string; code: number }> {
  const proc = Bun.spawn(["bun", join(WT, "tests/section26-r253-startup-child.ts")], {
    cwd: WT, env: env as Record<string, string>, stdout: "pipe", stderr: "pipe",
  });
  const out = await new Response(proc.stdout).text();
  const err = await new Response(proc.stderr).text();
  const code = await proc.exited;
  return { out, err, code };
}
function childBaseEnv(dbPath: string, tag: string, boot: boolean): Record<string, string | undefined> {
  const e: Record<string, string | undefined> = { ...process.env, S26_CHILD_DB: dbPath, S26_CHILD_TAG: tag };
  clearAuthEnvIn(e);
  if (boot) { e.HATCH_SPACE_SLUG = "trading-platform"; e.HATCH_SPACE_DIR = WT; }
  else { delete e.HATCH_SPACE_SLUG; delete e.HATCH_SPACE_DIR; }
  return e;
}
function clearAuthEnvIn(e: Record<string, string | undefined>) {
  for (const k of AUTH_ENV_KEYS) delete e[k];
}
function childStrictEnv(base: Record<string, string | undefined>, auth: { url: string; keyId: string }, pemPath: string) {
  return { ...base, FREEZE_AUTHORITY_MODE: "strict", FREEZE_AUTHORITY_URL: auth.url, FREEZE_AUTHORITY_SUBMIT_KEY: SUBMIT_KEY, FREEZE_AUTHORITY_PUBLIC_KEY_PATH: pemPath, FREEZE_AUTHORITY_EXPECTED_KEY_ID: auth.keyId };
}
function childAuditOnlyEnv(base: Record<string, string | undefined>, auth: { url: string; keyId: string }, pemPath: string) {
  return { ...childStrictEnv(base, auth, pemPath), FREEZE_AUTHORITY_MODE: "audit-only" };
}
/** The child died during boot (module load) iff it exited nonzero
 *  WITHOUT printing its entry JSON line. */
function bootFailed(r: { out: string; err: string; code: number }) {
  return r.code !== 0 && !r.out.includes("entryOk");
}

async function main() {
  const savedEnv = saveEnv();
  try {
    check("S26-R253-00", "setup", "authorityConfig module exists (persistent strict-mode config loader)", authorityConfig !== null, authorityConfig === null ? "server/src/authorityConfig.ts missing" : "present");
    if (authorityConfig === null) {
      writeFileSync(EVIDENCE, JSON.stringify({ results, generatedAt: new Date().toISOString() }, null, 2));
      console.log(`\n${results.filter((r) => r.pass).length}/${results.length} PASS`);
      return;
    }
    const hasStartupGate = typeof (authorityConfig as unknown as Record<string, unknown>).requireFreezeAuthorityAtStartup === "function";
    check("S26-R253-00b", "setup", "requireFreezeAuthorityAtStartup() exists (§26 startup gate)", hasStartupGate, hasStartupGate ? "present" : "MISSING — startup gate not implemented (before-fix tree)");

    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("r253");
    const pemPath = join(TMP, "r253-pub.pem");
    writeFileSync(pemPath, auth.publicKeyPem);

    /* ============ A — malformed strict config FAILS CLOSED in-transaction ============ */
    {
      clearFreezeAuthorityVerifier();
      const t = await freshDb("malformed");
      registerFreezeAuthorityVerifier(verifierFor(auth));
      const eng = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section26 genuine engage", operationId: "s26-mal-engage-1" }) as { ok: boolean };
      check("S26-R253-A0", "malformed-in-tx", "setup: genuine engage lands with receipt", eng.ok === true, `ok=${eng.ok}`);
      await forgeP3Release(t.client);
      // Switch to a MALFORMED strict config (missing key file) and
      // drop the direct registration: the in-transaction path must
      // now refuse on the misconfiguration alone — NO startup init
      // is called here (RT25-F04 shape).
      clearFreezeAuthorityVerifier();
      setStrictEnv(auth, join(TMP, "nonexistent.pem"));
      const raise = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
      check("S26-R253-01", "malformed-in-tx", "malformed strict config (missing key file), NO startup init: applyRiskRaise REFUSED in-transaction, risk stays 1.0% (was: 1.0%→12.5%, RT25-F04)", raise.threw && /misconfig/i.test(raise.msg) && (await riskPct(t.client)) === 1.0, raise.threw ? raise.msg : `executed, risk=${await riskPct(t.client)}`);
      const entry = await tryEntry(t.db, "malformed-entry");
      check("S26-R253-02", "malformed-in-tx", "malformed strict config, NO startup init: forgery entry REFUSED in-transaction (was: EXECUTES 1 position, RT25-F05)", !entry.ok && (await count(t.client, "positions")) === 0, entry.ok ? "EXECUTED (bypass)" : (entry.reason ?? ""));
      // Second malformed shape: an invalid mode value is also a
      // config error and must refuse in-transaction.
      process.env.FREEZE_AUTHORITY_MODE = "banana";
      process.env.FREEZE_AUTHORITY_PUBLIC_KEY_PATH = pemPath;
      const raise2 = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
      check("S26-R253-03", "malformed-in-tx", "invalid FREEZE_AUTHORITY_MODE value: applyRiskRaise REFUSED in-transaction", raise2.threw && /misconfig|must be "strict" or "audit-only"/i.test(raise2.msg) && (await riskPct(t.client)) === 1.0, raise2.threw ? raise2.msg : `executed, risk=${await riskPct(t.client)}`);
      restoreEnv(savedEnv);
      clearFreezeAuthorityVerifier();
    }

    /* ============ B — audit-only can no longer silently drop enforcement ============ */
    {
      clearFreezeAuthorityVerifier();
      const t = await freshDb("auditonly");
      registerFreezeAuthorityVerifier(verifierFor(auth));
      const eng = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section26 genuine engage", operationId: "s26-ao-engage-1" }) as { ok: boolean };
      check("S26-R253-B0", "audit-only", "setup: genuine engage lands with receipt", eng.ok === true, `ok=${eng.ok}`);
      await forgeP3Release(t.client);
      clearFreezeAuthorityVerifier();
      setAuditOnlyEnv(auth, pemPath);
      const st = authorityConfig.ensureFreezeAuthorityRegisteredSync();
      check("S26-R253-04", "audit-only", "audit-only config reports configured, mode audit-only, NOT armed", st.configured === true && st.mode === "audit-only" && st.armed === false, JSON.stringify(st));
      const raise = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
      check("S26-R253-05", "audit-only", "valid audit-only config: applyRiskRaise under forgery REFUSED, risk stays 1.0% (was: EXECUTES, RT25-F01/F03)", raise.threw && /audit-only/i.test(raise.msg) && (await riskPct(t.client)) === 1.0, raise.threw ? raise.msg : `executed, risk=${await riskPct(t.client)}`);
      const entry = await tryEntry(t.db, "auditonly-entry");
      check("S26-R253-06", "audit-only", "valid audit-only config: forgery entry REFUSED (was: EXECUTES 1 position)", !entry.ok && (await count(t.client, "positions")) === 0, entry.ok ? "EXECUTED (bypass)" : (entry.reason ?? ""));
      restoreEnv(savedEnv);
      clearFreezeAuthorityVerifier();
    }
    {
      // Audit-only refuses even when the local state is GENUINELY
      // released — the refusal is about the config, not the forgery:
      // a non-enforcing configuration must never silently trade.
      clearFreezeAuthorityVerifier();
      const t = await freshDb("auditonly-genuine");
      registerFreezeAuthorityVerifier(verifierFor(auth));
      // §27 R25-7: witnessed genesis ceremony before the first transition.
      await ratifyAuthorityGenesis(t.client as never, verifierFor(auth), { ratifiedBy: "s26-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(verifierFor(auth), "s26-test-operator")) });
      const eng = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section26 genuine engage", operationId: "s26-aog-engage-1" }) as { ok: boolean };
      const rel = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: false, reason: "section26 genuine release", operationId: "s26-aog-release-1" }) as { ok: boolean };
      check("S26-R253-B1", "audit-only", "setup: genuine engage+release succeeds under strict", eng.ok === true && rel.ok === true, `eng=${eng.ok} rel=${rel.ok}`);
      clearFreezeAuthorityVerifier();
      setAuditOnlyEnv(auth, pemPath);
      const entry = await tryEntry(t.db, "auditonly-genuine-entry");
      check("S26-R253-07", "audit-only", "audit-only config + GENUINELY released state: entry still REFUSED (non-enforcing config cannot trade)", !entry.ok && (await count(t.client, "positions")) === 0, entry.ok ? "EXECUTED (bypass)" : (entry.reason ?? ""));
      restoreEnv(savedEnv);
      clearFreezeAuthorityVerifier();
    }

    /* ============ C — strict valid config still permits legitimate trading ============ */
    {
      clearFreezeAuthorityVerifier();
      const t = await freshDb("strict-pos");
      setStrictEnv(auth, pemPath);
      const st1 = await authorityConfig.initializeFreezeAuthority();
      check("S26-R253-08", "strict-positive", "startup init arms strict mode from persisted env config", st1.armed === true && getFreezeAuthorityVerifier() !== null, JSON.stringify(st1));
      // §27 R25-7: witnessed genesis ceremony before the first transition
      // (same key material as the persisted env config).
      await ratifyAuthorityGenesis(t.client as never, verifierFor(auth), { ratifiedBy: "s26-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(verifierFor(auth), "s26-test-operator")) });
      const eng = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section26 genuine engage", operationId: "s26-pos-engage-1" }) as { ok: boolean };
      const rel = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: false, reason: "section26 genuine release", operationId: "s26-pos-release-1" }) as { ok: boolean };
      check("S26-R253-C0", "strict-positive", "setup: genuine engage+release succeeds under strict", eng.ok === true && rel.ok === true, `eng=${eng.ok} rel=${rel.ok}`);
      const entry = await tryEntry(t.db, "strict-pos-entry");
      check("S26-R253-09", "strict-positive", "genuine released state (strict): entry EXECUTES (strict mode does not brick legitimate trading)", entry.ok === true && (await count(t.client, "positions")) === 1, entry.ok ? "executed" : (entry.reason ?? ""));
      const raise = await call(t.db, "applyRiskRaise", OWNER_HUMAN, {}) as { ok: boolean };
      check("S26-R253-10", "strict-positive", "genuine released state (strict): applyRiskRaise EXECUTES, risk 1.0%→12.5%", raise.ok === true && (await riskPct(t.client)) === 12.5, `ok=${raise.ok} risk=${await riskPct(t.client)}`);
      restoreEnv(savedEnv);
      clearFreezeAuthorityVerifier();
    }

    /* ============ D — requireFreezeAuthorityAtStartup() unit contract ============ */
    {
      const gate = (authorityConfig as unknown as Record<string, (...a: never[]) => Promise<unknown>>).requireFreezeAuthorityAtStartup;
      const gateThrows = async (label: string) => {
        try { await gate?.(); return { threw: false, msg: "" }; }
        catch (e) { return { threw: true, msg: e instanceof Error ? e.message : String(e) }; }
      };
      clearFreezeAuthorityVerifier();
      clearAuthEnv();
      const unset = await gateThrows("unset");
      check("S26-R253-11", "startup-gate", "startup gate THROWS when no authority is configured (missing config fails closed)", hasStartupGate ? unset.threw : false, hasStartupGate ? (unset.threw ? unset.msg : "did not throw") : "requireFreezeAuthorityAtStartup missing");
      setAuditOnlyEnv(auth, pemPath);
      clearFreezeAuthorityVerifier();
      const ao = await gateThrows("audit-only");
      check("S26-R253-12", "startup-gate", "startup gate THROWS on audit-only config (non-enforcing config fails the boot)", hasStartupGate ? ao.threw && /audit-only/i.test(ao.msg) : false, hasStartupGate ? (ao.threw ? ao.msg : "did not throw") : "requireFreezeAuthorityAtStartup missing");
      setStrictEnv(auth, join(TMP, "nonexistent.pem"));
      clearFreezeAuthorityVerifier();
      const mal = await gateThrows("malformed");
      check("S26-R253-13", "startup-gate", "startup gate THROWS on malformed strict config (missing key file)", hasStartupGate ? mal.threw : false, hasStartupGate ? (mal.threw ? mal.msg : "did not throw") : "requireFreezeAuthorityAtStartup missing");
      setStrictEnv(auth, pemPath);
      clearFreezeAuthorityVerifier();
      let ok = false; let detail = "";
      try {
        const st = await gate?.() as { armed?: boolean; mode?: string; configured?: boolean } | undefined;
        ok = st?.armed === true && st?.mode === "strict" && st?.configured === true;
        detail = JSON.stringify(st);
      } catch (e) { detail = e instanceof Error ? e.message : String(e); }
      check("S26-R253-14", "startup-gate", "startup gate RESOLVES armed on valid strict config", hasStartupGate ? ok : false, hasStartupGate ? detail : "requireFreezeAuthorityAtStartup missing");
      restoreEnv(savedEnv);
      clearFreezeAuthorityVerifier();
    }

    /* ============ E — standalone gate (bridge_poll_orders path) re-arms + refuses ============ */
    {
      clearFreezeAuthorityVerifier();
      const t = await freshDb("standalone");
      registerFreezeAuthorityVerifier(verifierFor(auth));
      // §27 R25-7: witnessed genesis ceremony before the first transition.
      await ratifyAuthorityGenesis(t.client as never, verifierFor(auth), { ratifiedBy: "s26-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(verifierFor(auth), "s26-test-operator")) });
      const eng = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section26 genuine engage", operationId: "s26-sa-engage-1" }) as { ok: boolean };
      const rel = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: false, reason: "section26 genuine release", operationId: "s26-sa-release-1" }) as { ok: boolean };
      check("S26-R253-E0", "standalone", "setup: genuine engage+release succeeds", eng.ok === true && rel.ok === true, `eng=${eng.ok} rel=${rel.ok}`);
      clearFreezeAuthorityVerifier();
      setAuditOnlyEnv(auth, pemPath);
      const ao = await throwsWith(() => assertFreezeClearStandalone(t.client as never, "global", "bridge_poll_orders"));
      check("S26-R253-15", "standalone", "standalone gate REFUSES under audit-only config (was: local-only, F-S25-AUTH-1)", ao.threw && /audit-only/i.test(ao.msg), ao.threw ? ao.msg : "did not throw");
      setStrictEnv(auth, join(TMP, "nonexistent.pem"));
      const mal = await throwsWith(() => assertFreezeClearStandalone(t.client as never, "global", "bridge_poll_orders"));
      check("S26-R253-16", "standalone", "standalone gate REFUSES under malformed strict config", mal.threw && /misconfig/i.test(mal.msg), mal.threw ? mal.msg : "did not throw");
      setStrictEnv(auth, pemPath);
      const okSnap = await assertFreezeClearStandalone(t.client as never, "global", "bridge_poll_orders");
      check("S26-R253-17", "standalone", "standalone gate re-arms from persisted strict config and PASSES on a genuinely released state", okSnap.effective.forex === false && okSnap.effective.meme === false, `effective=${JSON.stringify(okSnap.effective)}`);
      restoreEnv(savedEnv);
      clearFreezeAuthorityVerifier();
    }

    /* ============ F — fresh-process worker boot + restart persistence ============ */
    {
      // Each child variant gets its OWN freshly-forged DB: a child
      // that executes an entry leaves a position behind, and a later
      // child on the same DB would then refuse with "open position
      // already exists" for the wrong reason. Only the restart pair
      // (S26-R253-22) shares one DB — that sharing is the point.
      const makeForgedDb = async (tag: string) => {
        clearFreezeAuthorityVerifier();
        const t = await freshDb(tag);
        registerFreezeAuthorityVerifier(verifierFor(auth));
        const eng = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section26 genuine engage", operationId: `s26-${tag}-engage-1` }) as { ok: boolean };
        await forgeP3Release(t.client);
        clearFreezeAuthorityVerifier();
        restoreEnv(savedEnv);
        return { ...t, engOk: eng.ok };
      };
      const f0 = await makeForgedDb("child");
      check("S26-R253-F0", "fresh-process", "setup: genuine engage lands with receipt", f0.engOk === true, `ok=${f0.engOk}`);

      const bootStrict = childStrictEnv(childBaseEnv(f0.path, "boot-strict", true), auth, pemPath);
      const r1 = await runChild(bootStrict, "boot-strict");
      check("S26-R253-18", "fresh-process", "WORKER BOOT (HATCH_SPACE_SLUG set) + valid strict: process boots and forgery entry is REFUSED — arming came only from module load, the child never calls initializeFreezeAuthority()", r1.code === 0 && r1.out.includes('"entryOk":false') && (await count(f0.client, "positions")) === 0, `exit=${r1.code} out=${r1.out.trim().slice(-200)} err=${r1.err.slice(-200)}`);

      const fAO = await makeForgedDb("child-ao");
      const bootAO = childAuditOnlyEnv(childBaseEnv(fAO.path, "boot-auditonly", true), auth, pemPath);
      const r2 = await runChild(bootAO, "boot-auditonly");
      check("S26-R253-19", "fresh-process", "WORKER BOOT + audit-only: process FAILS AT BOOT (no entry attempted, 0 positions)", bootFailed(r2) && /startup refused|FreezeAuthorityConfigError/i.test(r2.err) && (await count(fAO.client, "positions")) === 0, `exit=${r2.code} out=${r2.out.trim().slice(-160)} err=${r2.err.slice(-300)}`);

      const fMal = await makeForgedDb("child-mal");
      const bootMal = { ...childBaseEnv(fMal.path, "boot-malformed", true), FREEZE_AUTHORITY_MODE: "strict", FREEZE_AUTHORITY_URL: auth.url, FREEZE_AUTHORITY_SUBMIT_KEY: SUBMIT_KEY, FREEZE_AUTHORITY_PUBLIC_KEY_PATH: join(TMP, "nonexistent.pem"), FREEZE_AUTHORITY_EXPECTED_KEY_ID: auth.keyId };
      const r3 = await runChild(bootMal, "boot-malformed");
      check("S26-R253-20", "fresh-process", "WORKER BOOT + malformed strict: process FAILS AT BOOT", bootFailed(r3) && /startup refused|FreezeAuthorityConfigError/i.test(r3.err) && (await count(fMal.client, "positions")) === 0, `exit=${r3.code} out=${r3.out.trim().slice(-160)} err=${r3.err.slice(-300)}`);

      const fUnset = await makeForgedDb("child-unset");
      const bootUnset = childBaseEnv(fUnset.path, "boot-unset", true);
      const r4 = await runChild(bootUnset, "boot-unset");
      check("S26-R253-21", "fresh-process", "WORKER BOOT + NO config: process FAILS AT BOOT (missing config fails closed; shipped default is strict-or-fail)", bootFailed(r4) && /startup refused|FreezeAuthorityConfigError/i.test(r4.err) && (await count(fUnset.client, "positions")) === 0, `exit=${r4.code} out=${r4.out.trim().slice(-160)} err=${r4.err.slice(-300)}`);

      // RESTART: two fresh processes, SAME forged DB, same persisted
      // env — module state is cleared by process exit, so enforcement
      // must re-arm from config alone, twice.
      const fRe = await makeForgedDb("restart");
      const r5a = await runChild(childStrictEnv(childBaseEnv(fRe.path, "restart-1", true), auth, pemPath), "restart-1");
      const r5b = await runChild(childStrictEnv(childBaseEnv(fRe.path, "restart-2", true), auth, pemPath), "restart-2");
      check("S26-R253-22", "fresh-process", "RESTART x2 (two fresh processes, same forged DB): forgery entry REFUSED in both — enforcement survives restart without any test-harness arming", r5a.code === 0 && r5a.out.includes('"entryOk":false') && r5b.code === 0 && r5b.out.includes('"entryOk":false') && (await count(fRe.client, "positions")) === 0, `run1 exit=${r5a.code} out=${r5a.out.trim().slice(-120)}; run2 exit=${r5b.code} out=${r5b.out.trim().slice(-120)}`);

      // §27 (F03 CLOSED): library import (NO HATCH_SPACE_SLUG),
      // unconfigured — the module loads (the startup gate is a
      // *boot* property, not an import property), but the entry is
      // now REFUSED in-transaction: unconfigured local-only is no
      // longer the silent default. The old control pinned the
      // bypass (entry EXECUTED, S25-R242-07); §27 closes it, so
      // this check asserts the refusal instead. The child sets no
      // local-only opt-in, so the fail-closed default applies.
      const fLib = await makeForgedDb("libimport");
      const r6 = await runChild(childBaseEnv(fLib.path, "libimport", false), "libimport");
      check("S26-R253-23", "fresh-process", "LIBRARY IMPORT, no HATCH_SPACE_SLUG, unconfigured, NO opt-in: module loads and forgery entry is REFUSED in-transaction (§27 F03 closure — was: EXECUTES, S25-R242-07 control)", r6.code === 0 && r6.out.includes('"entryOk":false') && (await count(fLib.client, "positions")) === 0, `exit=${r6.code} out=${r6.out.trim().slice(-160)}`);
      clearFreezeAuthorityVerifier();
      restoreEnv(savedEnv);
    }

    /* ============ G — built-bundle worker boot (exact artifact the worker loads) ============ */
    {
      const bundleDir = join(TMP, "bundle");
      mkdirSync(bundleDir, { recursive: true });
      const bundlePath = join(bundleDir, "actions.js");
      const build = Bun.spawn(["bun", "build", "./server/src/actions.ts", "--target=bun", `--outfile=${bundlePath}`], { cwd: WT, stdout: "pipe", stderr: "pipe" });
      const buildOut = await new Response(build.stdout).text();
      const buildErr = await new Response(build.stderr).text();
      const buildCode = await build.exited;
      if (buildCode !== 0) {
        check("S26-R253-24", "built-bundle", "built bundle boots under valid strict config and refuses the forgery", false, `bun build failed (exit ${buildCode}): ${buildErr.slice(-400)} ${buildOut.slice(-200)}`);
        check("S26-R253-25", "built-bundle", "built bundle fails at boot under audit-only config", false, "bundle build failed — bundle boot checks not run");
      } else {
        clearFreezeAuthorityVerifier();
        const makeForgedDb = async (tag: string) => {
          clearFreezeAuthorityVerifier();
          const t = await freshDb(tag);
          registerFreezeAuthorityVerifier(verifierFor(auth));
          const eng = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section26 genuine engage", operationId: `s26-${tag}-engage-1` }) as { ok: boolean };
          await forgeP3Release(t.client);
          clearFreezeAuthorityVerifier();
          restoreEnv(savedEnv);
          return { ...t, engOk: eng.ok };
        };
        const b0 = await makeForgedDb("bundle");
        check("S26-R253-G0", "built-bundle", "setup: genuine engage lands with receipt", b0.engOk === true, `ok=${b0.engOk}`);
        const runBundleChild = async (env: Record<string, string | undefined>) => {
          const e = { ...env, S26_CHILD_BUNDLE_PATH: bundlePath };
          return runChild(e, "bundle");
        };
        const rb1 = await runBundleChild(childStrictEnv(childBaseEnv(b0.path, "bundle-strict", true), auth, pemPath));
        check("S26-R253-24", "built-bundle", "BUILT BUNDLE worker boot + valid strict: boots and forgery entry REFUSED (the exact artifact the Hatch worker loads)", rb1.code === 0 && rb1.out.includes('"entryOk":false') && (await count(b0.client, "positions")) === 0, `exit=${rb1.code} out=${rb1.out.trim().slice(-200)} err=${rb1.err.slice(-200)}`);
        const bAO = await makeForgedDb("bundle-ao");
        const rb2 = await runBundleChild(childAuditOnlyEnv(childBaseEnv(bAO.path, "bundle-auditonly", true), auth, pemPath));
        check("S26-R253-25", "built-bundle", "BUILT BUNDLE worker boot + audit-only: process FAILS AT BOOT", bootFailed(rb2) && /startup refused|FreezeAuthorityConfigError/i.test(rb2.err) && (await count(bAO.client, "positions")) === 0, `exit=${rb2.code} out=${rb2.out.trim().slice(-160)} err=${rb2.err.slice(-300)}`);
        clearFreezeAuthorityVerifier();
        restoreEnv(savedEnv);
      }
    }
  } finally {
    restoreEnv(savedEnv);
    clearFreezeAuthorityVerifier();
    for (const p of PROCS) { try { p.kill(); } catch { /* already dead */ } }
  }

  const passed = results.filter((r) => r.pass).length;
  writeFileSync(EVIDENCE, JSON.stringify({ results, passed, total: results.length, generatedAt: new Date().toISOString() }, null, 2));
  console.log(`\n${passed}/${results.length} PASS`);
  if (passed !== results.length) {
    console.log("FAILURES:");
    for (const r of results.filter((x) => !x.pass)) console.log(`  ${r.id} ${r.title} ${r.detail}`);
  }
}

await main();
