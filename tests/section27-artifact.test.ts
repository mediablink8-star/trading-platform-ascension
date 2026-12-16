/**
 * Section 27 — shipped artifact + startup (A09, R25-3 residuals F03/F06,
 * R24-2 restart persistence K01/K02).
 *
 * A09 (HIGH, decisive, §26 §4): the committed `server/dist/actions.js`
 * — the file the worker loads via `loadActions` — contained 0/6
 * enforcement markers, its meta inputs listed only `src/actions.ts` +
 * `src/schema.ts`, and `git diff 6d80338 4f88ea1 -- server/dist/` was
 * empty. No §24/§25/§26 worker rebuilt it. This suite proves the
 * committed artifact is rebuilt from HEAD source and enforces.
 *
 * R25-3 residuals (§26 red team): F06 — `HATCH_SPACE_SLUG='__probe__'`
 * skipped the startup gate and a fresh process with no config executed
 * the forgery; F03 — unconfigured local-only remained reachable via
 * library import (pinned by control S26-R253-23). §27 closes both:
 * the probe exclusion is gone (any set slug is a worker boot and must
 * pass the strict-or-fail gate), and a library import that reaches
 * the mutation path without configuration — and without the explicit
 * local-only opt-in — now FAILS CLOSED in-transaction instead of
 * executing unenforced. The opt-in is `FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY=1`:
 * an explicit, deliberate declaration for disposable test harnesses
 * only; it NEVER rescues a worker boot (the startup gate still
 * requires strict mode), and an unreachable authority still does NOT
 * fail the boot (outage ≠ misconfiguration, by design).
 *
 * R24-2 restart persistence: the armed strict verifier must re-arm
 * from PERSISTED configuration at startup. K01 (armed from persisted
 * config) re-verified; K02 (restart with NO persisted config) now
 * fails closed — the boot refuses to run unenforced, and a library
 * import refuses in-transaction.
 *
 * R25-3 core (carried): malformed strict config fails closed
 * in-transaction and at startup; audit-only cannot silently drop
 * enforcement. Re-verified here on this branch.
 *
 * Every check asserts the FIXED behaviour. Run BEFORE the fix the
 * attack checks FAIL (the bypass reproduces — that failure IS the
 * before-evidence); run AFTER the fix they PASS.
 *
 * Run by DIRECT invocation only (never `bun test`):
 *   bun tests/section27-artifact.test.ts
 *
 * Disposable temp libsql DBs live under the worktree
 * (tests/.tmp-s27-artifact/, removed at the end) — NEVER /tmp (shared
 * 512 MB tmpfs) and NEVER production. The authority SERVICE here is
 * a locally-run instance of the §17 authority (local JSONL store +
 * local-file Ed25519 key) as a separate Bun process — a test double
 * for the undeployed real authority, exactly as in §24-AB / §25; the
 * VERIFICATION code under test (config loading, startup gate,
 * in-transaction refusal, module-load arming, bundle markers) is the
 * real production implementation.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as schema from "../server/src/schema";
import { requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { CEREMONY_PURPOSES, mintCeremonyProof } from "../server/src/callerProof";
import { Actions } from "../server/src/actions";
import { executeEntry, setIntegrityAnchorStore } from "../server/src/execution";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { auditHash } from "../server/src/auditHash";
import {
  engageFreeze, releaseFreeze, readFreezeStateStandalone, assertFreezeClearStandalone,
  freezeChecksum,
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

// §27 module under test — does not exist before the fix in this
// form. Dynamic import so the suite still runs (and records the
// gap) on the unmodified tree.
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
const EVIDENCE = new URL("../../../evidence/section27/s27-artifact-test-evidence.json", import.meta.url).pathname;
const TMP = mkdtempSync(join(WT, "tests/.tmp-s27-artifact-"));
const DIST_PATH = join(WT, "server/dist/actions.js");
const VERIFY_SCRIPT = join(WT, "scripts/verify-bundle.sh");

// §28 (R47-4): marker pin extended from the §26/§27 six to the full
// 18-marker set scripts/verify-bundle.sh enforces, so this suite's
// A-checks fail on a bundle missing §28 enforcement (e.g. the §27
// dist), not only via G1. Strengthening only; no assertion weakened.
// §28 final: +2 markers for source that changed after the first §28
// dist rebuild (553a13a4…) — isGenuineLegacy (0016 legacy-shape fix)
// and the VAL-H18 bridge-sync payload-binding refusal string; both
// absent from the prior §28 dist, the §27 dist, and the baseline.
const MARKERS = ["MUTATION_REFUSED", "effect_forbidden", "caller_unverified", "verifyTransitionReceiptHistory", "requireFreezeAuthorityAtStartup", "freeze_state_unverified_by_authority", "sealBridgeAuthentication", "verifyBridgeProofPayload", "consumeCallerProof", "CONTENT_DIGEST_SHAPE", "captureSessions", "foreign trigger(s)", "DELEGATION_POLICY_REFUSAL", '"backtest_run"', '"backtest_delete"', '"optimizer_run"', "balance: 0, startingBalance: 0, killSwitch: 1", "killSwitch: 1, peakEquity: MEME_START_BALANCE", "isGenuineLegacy", "a captured sync proof may only land its own signed snapshot"];

const SUBMIT_KEY = "s27-submit-key-do-not-use-in-production";
const READ_KEY = "s27-read-key-auditor-only";
const ADMIN_KEY = "s27-admin-key-operator-only";
const BASE_PORT = 23100 + (process.pid % 400);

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
  const path = join(TMP, `section27-${tag}.db`);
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
const AUTH_ENV_KEYS = ["FREEZE_AUTHORITY_MODE", "FREEZE_AUTHORITY_URL", "FREEZE_AUTHORITY_SUBMIT_KEY", "FREEZE_AUTHORITY_PUBLIC_KEY_PATH", "FREEZE_AUTHORITY_PUBLIC_KEY_PEM", "FREEZE_AUTHORITY_EXPECTED_KEY_ID", "FREEZE_AUTHORITY_CONFIG_PATH", "FREEZE_AUTHORITY_VERIFY_TIMEOUT_MS", "FREEZE_AUTHORITY_GENESIS_SEQ", "FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY"];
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
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) if (v !== undefined) clean[k] = v;
  const proc = Bun.spawn(["bun", join(WT, "tests/section27-artifact-child.ts")], {
    cwd: WT, env: clean, stdout: "pipe", stderr: "pipe",
  });
  const out = await new Response(proc.stdout).text();
  const err = await new Response(proc.stderr).text();
  const code = await proc.exited;
  return { out, err, code };
}
/** Base child env: forged DB, NO authority config, NO slug (library
 *  import), NO local-only opt-in. Variants add exactly what they
 *  need — nothing is inherited by accident. */
function childBaseEnv(dbPath: string, tag: string): Record<string, string | undefined> {
  const e: Record<string, string | undefined> = { ...process.env, S27_CHILD_DB: dbPath, S27_CHILD_TAG: tag };
  for (const k of AUTH_ENV_KEYS) delete e[k];
  delete e.HATCH_SPACE_SLUG; delete e.HATCH_SPACE_DIR;
  return e;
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
async function runShell(cmd: string[], cwd: string): Promise<{ out: string; err: string; code: number }> {
  const proc = Bun.spawn(cmd, { cwd, stdout: "pipe", stderr: "pipe" });
  const out = await new Response(proc.stdout).text();
  const err = await new Response(proc.stderr).text();
  const code = await proc.exited;
  return { out, err, code };
}

async function main() {
  const savedEnv = saveEnv();
  try {
    /* ============ A — A09: committed dist contains all enforcement markers ============ */
    {
      const distText = existsSync(DIST_PATH) ? readFileSync(DIST_PATH, "utf8") : "";
      for (const m of MARKERS) {
        const n = distText.split(m).length - 1;
        check(`S27-ART-A-${m}`, "a09-markers", `committed server/dist/actions.js contains enforcement marker "${m}"`, n >= 1, `occurrences=${n}`);
      }
      const log = await runShell(["git", "log", "-1", "--format=%H %s", "--", "server/dist/actions.js"], WT);
      const lastDistCommit = log.out.trim().split(" ")[0] ?? "";
      check("S27-ART-A07", "a09-markers", "last commit touching server/dist/ is NOT the baseline 6d80338 (the dist was rebuilt in this section)", lastDistCommit !== "" && !lastDistCommit.startsWith("6d80338"), log.out.trim().slice(0, 120));
      const diff = await runShell(["git", "diff", "6d80338", "HEAD", "--", "server/dist/"], WT);
      check("S27-ART-A08", "a09-markers", "git diff 6d80338 HEAD -- server/dist/ is NON-EMPTY (the committed artifact changed since baseline)", diff.out.trim().length > 0, `diff lines=${diff.out.split("\n").length}`);
    }

    check("S27-ART-00", "setup", "authorityConfig module exists (persistent strict-mode config loader)", authorityConfig !== null, authorityConfig === null ? "server/src/authorityConfig.ts missing" : "present");
    if (authorityConfig === null) {
      writeFileSync(EVIDENCE, JSON.stringify({ results, generatedAt: new Date().toISOString() }, null, 2));
      console.log(`\n${results.filter((r) => r.pass).length}/${results.length} PASS`);
      return;
    }
    const hasStartupGate = typeof (authorityConfig as unknown as Record<string, unknown>).requireFreezeAuthorityAtStartup === "function";
    check("S27-ART-00b", "setup", "requireFreezeAuthorityAtStartup() exists (§26 startup gate)", hasStartupGate, hasStartupGate ? "present" : "MISSING");

    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("s27");
    const pemPath = join(TMP, "s27-pub.pem");
    writeFileSync(pemPath, auth.publicKeyPem);

    const makeForgedDb = async (tag: string) => {
      clearFreezeAuthorityVerifier();
      const t = await freshDb(tag);
      registerFreezeAuthorityVerifier(verifierFor(auth));
      const eng = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section27 genuine engage", operationId: `s27-${tag}-engage-1` }) as { ok: boolean };
      await forgeP3Release(t.client);
      clearFreezeAuthorityVerifier();
      restoreEnv(savedEnv);
      return { ...t, engOk: eng.ok };
    };

    /* ============ B — F06: __probe__ slug no longer skips the gate ============ */
    {
      const f = await makeForgedDb("probe");
      check("S27-ART-B0", "f06-probe", "setup: genuine engage lands with receipt", f.engOk === true, `ok=${f.engOk}`);
      const env = { ...childBaseEnv(f.path, "probe"), HATCH_SPACE_SLUG: "__probe__", HATCH_SPACE_DIR: WT };
      const r = await runChild(env, "probe");
      check("S27-ART-B1", "f06-probe", "FRESH PROCESS, HATCH_SPACE_SLUG='__probe__', NO config: process FAILS AT BOOT (the probe exclusion is gone; was: gate skipped, forgery entry EXECUTED, F06)", bootFailed(r) && /startup refused|FreezeAuthorityConfigError/i.test(r.err) && (await count(f.client, "positions")) === 0, `exit=${r.code} out=${r.out.trim().slice(-160)} err=${r.err.slice(-300)}`);
      clearFreezeAuthorityVerifier();
      restoreEnv(savedEnv);
    }

    /* ============ C — F03: unconfigured library import fails closed ============ */
    {
      const f = await makeForgedDb("libimport");
      check("S27-ART-C0", "f03-library", "setup: genuine engage lands with receipt", f.engOk === true, `ok=${f.engOk}`);
      const r = await runChild(childBaseEnv(f.path, "libimport"), "libimport");
      check("S27-ART-C1", "f03-library", "LIBRARY IMPORT (no HATCH_SPACE_SLUG), NO config, NO opt-in: forgery entry REFUSED in-transaction — local-only no longer the silent default (was: EXECUTES 1 position, F03 / S26-R253-23 control)", r.code === 0 && r.out.includes('"entryOk":false') && (await count(f.client, "positions")) === 0, `exit=${r.code} out=${r.out.trim().slice(-200)} err=${r.err.slice(-200)}`);
      clearFreezeAuthorityVerifier();
      restoreEnv(savedEnv);
    }

    /* ============ D — K02: restart with NO persisted config fails closed ============ */
    {
      const f = await makeForgedDb("k02-restart");
      check("S27-ART-D0", "k02-restart", "setup: genuine engage lands with receipt", f.engOk === true, `ok=${f.engOk}`);
      // Two fresh processes, SAME forged DB, NO persisted config —
      // module state is cleared by process exit, so each process
      // must refuse from the fail-closed default alone.
      const r1 = await runChild(childBaseEnv(f.path, "k02-1"), "k02-1");
      const r2 = await runChild(childBaseEnv(f.path, "k02-2"), "k02-2");
      check("S27-ART-D1", "k02-restart", "RESTART x2, NO persisted config (library import): forgery entry REFUSED in both fresh processes (was: EXECUTES, K02)", r1.code === 0 && r1.out.includes('"entryOk":false') && r2.code === 0 && r2.out.includes('"entryOk":false') && (await count(f.client, "positions")) === 0, `run1 exit=${r1.code} out=${r1.out.trim().slice(-120)}; run2 exit=${r2.code} out=${r2.out.trim().slice(-120)}`);
      // Same shape as a worker boot: no config must fail the boot.
      const fBoot = await makeForgedDb("k02-boot");
      const rb = await runChild({ ...childBaseEnv(fBoot.path, "k02-boot"), HATCH_SPACE_SLUG: "trading-platform", HATCH_SPACE_DIR: WT }, "k02-boot");
      check("S27-ART-D2", "k02-restart", "WORKER BOOT + NO config: process FAILS AT BOOT (the boot must refuse to run unenforced)", bootFailed(rb) && /startup refused|FreezeAuthorityConfigError/i.test(rb.err) && (await count(fBoot.client, "positions")) === 0, `exit=${rb.code} out=${rb.out.trim().slice(-160)} err=${rb.err.slice(-300)}`);
      clearFreezeAuthorityVerifier();
      restoreEnv(savedEnv);
    }

    /* ============ E — R25-3 core, re-verified on this branch ============ */
    {
      // Malformed strict config refuses in-transaction (no startup init).
      clearFreezeAuthorityVerifier();
      const t = await freshDb("malformed");
      registerFreezeAuthorityVerifier(verifierFor(auth));
      const eng = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section27 genuine engage", operationId: "s27-mal-engage-1" }) as { ok: boolean };
      check("S27-ART-E0", "r253-core", "setup: genuine engage lands with receipt", eng.ok === true, `ok=${eng.ok}`);
      await forgeP3Release(t.client);
      clearFreezeAuthorityVerifier();
      setStrictEnv(auth, join(TMP, "nonexistent.pem"));
      const raise = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
      check("S27-ART-E1", "r253-core", "malformed strict config (missing key file), NO startup init: applyRiskRaise REFUSED in-transaction, risk stays 1.0%", raise.threw && /misconfig/i.test(raise.msg) && (await riskPct(t.client)) === 1.0, raise.threw ? raise.msg : `executed, risk=${await riskPct(t.client)}`);
      const entry = await tryEntry(t.db, "malformed-entry");
      check("S27-ART-E2", "r253-core", "malformed strict config, NO startup init: forgery entry REFUSED in-transaction", !entry.ok && (await count(t.client, "positions")) === 0, entry.ok ? "EXECUTED (bypass)" : (entry.reason ?? ""));
      restoreEnv(savedEnv);
      clearFreezeAuthorityVerifier();
    }
    {
      // Audit-only refuses in-transaction even on a genuinely released state.
      clearFreezeAuthorityVerifier();
      const t = await freshDb("auditonly-genuine");
      registerFreezeAuthorityVerifier(verifierFor(auth));
      // Merge M9 (W5 R25-7): the genuine release below runs the
      // genesis leg, so the ceremony must run first or the release
      // is refused for unratified history (not the audit-only
      // behaviour under test). Same migration as the reconcile
      // suite's ceremony calls.
      await ratifyAuthorityGenesis(t.client as never, verifierFor(auth), { ratifiedBy: "s27-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(verifierFor(auth), "s27-test-operator")) });
      const eng = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section27 genuine engage", operationId: "s27-aog-engage-1" }) as { ok: boolean };
      const rel = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: false, reason: "section27 genuine release", operationId: "s27-aog-release-1" }) as { ok: boolean };
      check("S27-ART-E3", "r253-core", "setup: genuine engage+release succeeds under strict", eng.ok === true && rel.ok === true, `eng=${eng.ok} rel=${rel.ok}`);
      clearFreezeAuthorityVerifier();
      setAuditOnlyEnv(auth, pemPath);
      const entry = await tryEntry(t.db, "auditonly-genuine-entry");
      check("S27-ART-E4", "r253-core", "audit-only config + GENUINELY released state: entry still REFUSED (non-enforcing config cannot trade)", !entry.ok && (await count(t.client, "positions")) === 0, entry.ok ? "EXECUTED (bypass)" : (entry.reason ?? ""));
      restoreEnv(savedEnv);
      clearFreezeAuthorityVerifier();
    }
    {
      // Startup gate unit contract.
      const gate = (authorityConfig as unknown as Record<string, (...a: never[]) => Promise<unknown>>).requireFreezeAuthorityAtStartup;
      const gateThrows = async () => {
        try { await gate?.(); return { threw: false, msg: "" }; }
        catch (e) { return { threw: true, msg: e instanceof Error ? e.message : String(e) }; }
      };
      clearFreezeAuthorityVerifier();
      clearAuthEnv();
      const unset = await gateThrows();
      check("S27-ART-E5", "r253-core", "startup gate THROWS when no authority is configured", hasStartupGate ? unset.threw : false, hasStartupGate ? (unset.threw ? unset.msg : "did not throw") : "requireFreezeAuthorityAtStartup missing");
      setAuditOnlyEnv(auth, pemPath);
      clearFreezeAuthorityVerifier();
      const ao = await gateThrows();
      check("S27-ART-E6", "r253-core", "startup gate THROWS on audit-only config", hasStartupGate ? ao.threw && /audit-only/i.test(ao.msg) : false, hasStartupGate ? (ao.threw ? ao.msg : "did not throw") : "requireFreezeAuthorityAtStartup missing");
      setStrictEnv(auth, join(TMP, "nonexistent.pem"));
      clearFreezeAuthorityVerifier();
      const mal = await gateThrows();
      check("S27-ART-E7", "r253-core", "startup gate THROWS on malformed strict config (missing key file)", hasStartupGate ? mal.threw : false, hasStartupGate ? (mal.threw ? mal.msg : "did not throw") : "requireFreezeAuthorityAtStartup missing");
      setStrictEnv(auth, pemPath);
      clearFreezeAuthorityVerifier();
      let ok = false; let detail = "";
      try {
        const st = await gate?.() as { armed?: boolean; mode?: string; configured?: boolean } | undefined;
        ok = st?.armed === true && st?.mode === "strict" && st?.configured === true;
        detail = JSON.stringify(st);
      } catch (e) { detail = e instanceof Error ? e.message : String(e); }
      check("S27-ART-E8", "r253-core", "startup gate RESOLVES armed on valid strict config", hasStartupGate ? ok : false, hasStartupGate ? detail : "requireFreezeAuthorityAtStartup missing");
      restoreEnv(savedEnv);
      clearFreezeAuthorityVerifier();
    }
    {
      // Unreachable authority does NOT fail the boot (outage ≠
      // misconfiguration, by design — kept). Fresh process, valid
      // strict config, dead authority URL: boots, forgery refused.
      const f = await makeForgedDb("unreachable");
      const env = { ...childBaseEnv(f.path, "unreachable"), HATCH_SPACE_SLUG: "trading-platform", HATCH_SPACE_DIR: WT,
        FREEZE_AUTHORITY_MODE: "strict", FREEZE_AUTHORITY_URL: "http://127.0.0.1:9", FREEZE_AUTHORITY_SUBMIT_KEY: SUBMIT_KEY,
        FREEZE_AUTHORITY_PUBLIC_KEY_PATH: pemPath, FREEZE_AUTHORITY_EXPECTED_KEY_ID: auth.keyId };
      const r = await runChild(env, "unreachable");
      check("S27-ART-E9", "r253-core", "WORKER BOOT + valid strict config + UNREACHABLE authority: process BOOTS (outage is not misconfiguration) and forgery entry is REFUSED", r.code === 0 && r.out.includes('"entryOk":false') && (await count(f.client, "positions")) === 0, `exit=${r.code} out=${r.out.trim().slice(-200)} err=${r.err.slice(-200)}`);
      clearFreezeAuthorityVerifier();
      restoreEnv(savedEnv);
    }

    /* ============ F — R24-2 K01: restart re-arms from persisted config ============ */
    {
      const f = await makeForgedDb("k01-restart");
      check("S27-ART-F0", "k01-restart", "setup: genuine engage lands with receipt", f.engOk === true, `ok=${f.engOk}`);
      const env1 = { ...childStrictEnv(childBaseEnv(f.path, "k01-1"), auth, pemPath), HATCH_SPACE_SLUG: "trading-platform", HATCH_SPACE_DIR: WT };
      const env2 = { ...childStrictEnv(childBaseEnv(f.path, "k01-2"), auth, pemPath), HATCH_SPACE_SLUG: "trading-platform", HATCH_SPACE_DIR: WT };
      const r1 = await runChild(env1, "k01-1");
      const r2 = await runChild(env2, "k01-2");
      check("S27-ART-F1", "k01-restart", "RESTART x2 (two fresh processes, same forged DB, same PERSISTED strict env): forgery entry REFUSED in both — the armed strict verifier re-arms from persisted config at startup", r1.code === 0 && r1.out.includes('"entryOk":false') && r2.code === 0 && r2.out.includes('"entryOk":false') && (await count(f.client, "positions")) === 0, `run1 exit=${r1.code} out=${r1.out.trim().slice(-120)}; run2 exit=${r2.code} out=${r2.out.trim().slice(-120)}`);
      clearFreezeAuthorityVerifier();
      restoreEnv(savedEnv);
    }

    /* ============ G — deploy-step bundle check + committed-bundle boot ============ */
    {
      const scriptExists = existsSync(VERIFY_SCRIPT);
      check("S27-ART-G0", "bundle-check", "deploy-step bundle-check script exists (scripts/verify-bundle.sh)", scriptExists, scriptExists ? VERIFY_SCRIPT : "MISSING — before-fix tree");
      if (scriptExists) {
        const okCommitted = await runShell(["bash", VERIFY_SCRIPT, DIST_PATH], WT);
        check("S27-ART-G1", "bundle-check", "verify-bundle.sh PASSES on the committed server/dist/actions.js", okCommitted.code === 0, `exit=${okCommitted.code} out=${okCommitted.out.trim().slice(-300)}`);
        // Stale baseline artifact, extracted from git (never from a live path).
        const stale = await runShell(["git", "show", "6d80338:server/dist/actions.js"], WT);
        const stalePath = join(TMP, "stale-actions.js");
        writeFileSync(stalePath, stale.out);
        const badStale = await runShell(["bash", VERIFY_SCRIPT, stalePath], WT);
        check("S27-ART-G2", "bundle-check", "verify-bundle.sh FAILS on the stale baseline artifact (6d80338 server/dist/actions.js, 0/20 markers)", badStale.code !== 0 && /MISSING|FAIL/i.test(badStale.out + badStale.err), `exit=${badStale.code} out=${badStale.out.trim().slice(-300)}`);
        const badMissing = await runShell(["bash", VERIFY_SCRIPT, join(TMP, "does-not-exist.js")], WT);
        check("S27-ART-G3", "bundle-check", "verify-bundle.sh FAILS on a missing bundle file", badMissing.code !== 0, `exit=${badMissing.code} out=${badMissing.out.trim().slice(-200)}`);
      } else {
        check("S27-ART-G1", "bundle-check", "verify-bundle.sh PASSES on the committed server/dist/actions.js", false, "script missing — before-fix tree");
        check("S27-ART-G2", "bundle-check", "verify-bundle.sh FAILS on the stale baseline artifact (6d80338 server/dist/actions.js, 0/20 markers)", false, "script missing — before-fix tree");
        check("S27-ART-G3", "bundle-check", "verify-bundle.sh FAILS on a missing bundle file", false, "script missing — before-fix tree");
      }
    }
    {
      // The COMMITTED bundle itself boots enforced: the exact file
      // the worker loads, not a temp rebuild. NOTE on
      // discrimination: the entry attempt in the child goes through
      // source executeEntry (as in §26 group G); what these checks
      // prove about the bundle itself is the module-load gate
      // throwing from bundle code (G5/G6 fail on the stale bundle,
      // whose import succeeds and then refuses only in-transaction).
      // Jointly with the 6/6 marker check (group A) they prove the
      // committed artifact IS the fixed code.
      const runBundleChild = async (env: Record<string, string | undefined>) => runChild({ ...env, S27_CHILD_BUNDLE_PATH: DIST_PATH }, "bundle");
      const f = await makeForgedDb("bundle-strict");
      check("S27-ART-G4", "bundle-boot", "setup: genuine engage lands with receipt", f.engOk === true, `ok=${f.engOk}`);
      const rb1 = await runBundleChild({ ...childStrictEnv(childBaseEnv(f.path, "bundle-strict"), auth, pemPath), HATCH_SPACE_SLUG: "trading-platform", HATCH_SPACE_DIR: WT });
      check("S27-ART-G5", "bundle-boot", "COMMITTED BUNDLE worker boot + valid strict: boots and forgery entry REFUSED", rb1.code === 0 && rb1.out.includes('"entryOk":false') && (await count(f.client, "positions")) === 0, `exit=${rb1.code} out=${rb1.out.trim().slice(-200)} err=${rb1.err.slice(-200)}`);
      const fAO = await makeForgedDb("bundle-ao");
      const rb2 = await runBundleChild({ ...childAuditOnlyEnv(childBaseEnv(fAO.path, "bundle-auditonly"), auth, pemPath), HATCH_SPACE_SLUG: "trading-platform", HATCH_SPACE_DIR: WT });
      check("S27-ART-G6", "bundle-boot", "COMMITTED BUNDLE worker boot + audit-only: process FAILS AT BOOT (gate throws from bundle code)", bootFailed(rb2) && /startup refused|FreezeAuthorityConfigError/i.test(rb2.err) && (await count(fAO.client, "positions")) === 0, `exit=${rb2.code} out=${rb2.out.trim().slice(-160)} err=${rb2.err.slice(-300)}`);
      const fUnset = await makeForgedDb("bundle-unset");
      const rb3 = await runBundleChild({ ...childBaseEnv(fUnset.path, "bundle-unset"), HATCH_SPACE_SLUG: "trading-platform", HATCH_SPACE_DIR: WT });
      check("S27-ART-G7", "bundle-boot", "COMMITTED BUNDLE worker boot + NO config: process FAILS AT BOOT", bootFailed(rb3) && /startup refused|FreezeAuthorityConfigError/i.test(rb3.err) && (await count(fUnset.client, "positions")) === 0, `exit=${rb3.code} out=${rb3.out.trim().slice(-160)} err=${rb3.err.slice(-300)}`);
      clearFreezeAuthorityVerifier();
      restoreEnv(savedEnv);
    }

    /* ============ H — explicit local-only opt-in: escape hatch with a boot guard ============ */
    {
      // Positive control: the opt-in restores local-only for a
      // disposable harness that declares it explicitly.
      // §28 fixture migration: the child now admits its viewer
      // through requireOwnerOrSchedule (guard-pinned admission,
      // P07C/fix2b) before executeEntry — H1's intent is the
      // opt-in control executing honestly, not unadmitted-viewer
      // behaviour (that refusal is asserted in the §28 suites).
      // Assertion unchanged: entryOk true + exactly 1 position.
      const f = await makeForgedDb("optin");
      check("S27-ART-H0", "optin", "setup: genuine engage lands with receipt", f.engOk === true, `ok=${f.engOk}`);
      const r = await runChild({ ...childBaseEnv(f.path, "optin"), FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY: "1" }, "optin");
      check("S27-ART-H1", "optin", "CONTROL: library import + explicit FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY=1, NO config: entry EXECUTES (the opt-in is the deliberate harness escape hatch, not a silent default)", r.code === 1 && r.out.includes('"entryOk":true') && (await count(f.client, "positions")) === 1, `exit=${r.code} out=${r.out.trim().slice(-160)}`);
      // Guard: the opt-in must NEVER rescue a worker boot.
      const fBoot = await makeForgedDb("optin-boot");
      const rb = await runChild({ ...childBaseEnv(fBoot.path, "optin-boot"), HATCH_SPACE_SLUG: "trading-platform", HATCH_SPACE_DIR: WT, FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY: "1" }, "optin-boot");
      check("S27-ART-H2", "optin", "GUARD: worker boot + opt-in + NO strict config: process STILL FAILS AT BOOT (the opt-in is in-transaction only, never a boot bypass)", bootFailed(rb) && /startup refused|FreezeAuthorityConfigError/i.test(rb.err) && (await count(fBoot.client, "positions")) === 0, `exit=${rb.code} out=${rb.out.trim().slice(-160)} err=${rb.err.slice(-300)}`);
      clearFreezeAuthorityVerifier();
      restoreEnv(savedEnv);
    }
  } finally {
    restoreEnv(savedEnv);
    clearFreezeAuthorityVerifier();
    for (const p of PROCS) { try { p.kill(); } catch { /* already dead */ } }
    rmSync(TMP, { recursive: true, force: true });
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
