/**
 * Section 27 — Authority + infrastructure (worker W5).
 *
 * Closes R25-7 (authority-config substitution), R24-1 (authority leg
 * inside the atomic mutation boundary, release path) and R24-3
 * (rewind detection; genesis receipt pinning + auditor cross-check),
 * and re-verifies DRIFT-1 (IMDSv2 credential provider).
 *
 * R25-7 (J04): the receipt leg verifies history against the PINNED
 * key, and the pin comes from the runtime config. An attacker who
 * writes the config before any victim-signed transition exists pins
 * their own key from the first transition; their authority signs the
 * forged release and the full-history leg has nothing to trip on.
 * The fix is the witnessed genesis ceremony: at deployment the
 * operator ratifies the authority key + signed head into
 * `authority_genesis` (migration 0032, append-only); the leg refuses
 * (a) accepted transitions with no ratified genesis, (b) a runtime
 * key that differs from the ratified fingerprint, and (c) a broken
 * genesis chain. Key rotation appends a version carrying a rotation
 * attestation signed by the previous key. J02 (checkpoint table had
 * no guard trigger) is closed by guard triggers on
 * `authority_checkpoint` (forward-only, receipt-consistent),
 * `authority_genesis` (append-only) and `authority_config_seen`
 * (audit trail). J03 (victim-signed history present) stays PREVENTED.
 *
 * R24-1: the release path verified authority only in the advisory
 * pre-flip (check-then-act); the local leg now also runs INSIDE the
 * release transaction (freeze.ts releaseFreezeOnce). The audit table
 * itself is in the final report; this suite pins the behaviour.
 *
 * R24-3: genesis receipt pinning (each genesis row's head signature
 * re-verified on every check) + the auditor genesis cross-check as a
 * first-class step of verifyFreezeAgainstAuthorityFull. A perfect
 * wipe stays locally indistinguishable from genesis (documented
 * LIMIT, pinned by a control check) and is detected only by the
 * auditor cross-check.
 *
 * DRIFT-1: the IMDSv2 provider already exists (§24-AB); this suite
 * re-verifies it end-to-end against a local mock metadata endpoint
 * (configFromEnvAsync with the s3 backend and no static keys, the
 * service entry point failing closed with exit 3, and IMDSv1 never
 * attempted). Real EC2 verification remains UNPROVEN (no metadata
 * endpoint in this VM) and is stated as such in the final report.
 *
 * Run by DIRECT invocation only (never `bun test`):
 *   bun tests/section27-authority.test.ts
 *
 * Disposable databases under tests/.s27-scratch/ in this worktree
 * (removed at suite end) + locally-run instances of the §17
 * authority service (local JSONL store + local-file Ed25519 key) as
 * separate Bun processes — the authority SERVICE here is a test
 * double for the undeployed real authority, exactly as in §24-AB/§25/
 * §26; the VERIFICATION code under test is the real production
 * implementation, exercised through the real enforcement paths.
 * NEVER against production, NEVER with production credentials.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { createPrivateKey, sign as edSign } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as schema from "../server/src/schema";
import { requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { CEREMONY_PURPOSES, mintCeremonyProof } from "../server/src/callerProof";
import { Actions } from "../server/src/actions";
import { executeEntry, settlePosition, setIntegrityAnchorStore } from "../server/src/execution";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { auditHash } from "../server/src/auditHash";
import { freezeChecksum, authorizeFreezeTransition, releaseFreeze } from "../server/src/freeze";
import { executeMutation } from "../server/src/mutation-service";
import {
  registerFreezeAuthorityVerifier,
  clearFreezeAuthorityVerifier,
  reconcileFreezeAuthority,
  recoverWedgedFreezeLedger,
  verifyFreezeAuthorityInTx,
  verifyFreezeAgainstAuthority,
  verifyFreezeAgainstAuthorityFull,
  verifyGenesisAgainstAuthority,
  ratifyAuthorityGenesis,
  reRatifyAuthorityGenesis,
  buildRotationAttestationMessage,
  verifyGenesisChain,
  submitFreezeTransition,
  genesisFingerprint,
  type FreezeAuthorityConfig,
} from "../server/src/freezeAuthority";
// §28 fix2b fixture migration: ceremony proofs are content-bound;
// fixtures mint for the exact ceremony they present.
import { ratifyCeremonyDigest, reRatifyCeremonyDigest, recoveryCeremonyDigest } from "../server/src/freezeAuthority";
import { configFromEnvAsync } from "../server/src/auditAuthority/service";

const WT = new URL("../", import.meta.url).pathname;
const REPO = WT;
const MIG_DIR = `${REPO}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const EVIDENCE = new URL("../../../evidence/section27/s27-authority-test-evidence.json", import.meta.url).pathname;
const SCRATCH = join(WT, "tests/.s27-scratch");
rmSync(SCRATCH, { recursive: true, force: true });
mkdirSync(SCRATCH, { recursive: true });
const TMP = mkdtempSync(join(SCRATCH, "run-"));

const SUBMIT_KEY = "s27-submit-key-do-not-use-in-production";
const READ_KEY = "s27-read-key-auditor-only";
const ADMIN_KEY = "s27-admin-key-operator-only";
const BASE_PORT = 18700 + (process.pid % 3000);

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
function tryEntry(db: Db, tag: string) {
  const ctx = { db: () => db as never, viewer: OWNER_HUMAN };
  return executeEntry(ctx as never, { server: "forex", decisionId: null, idempotencyKey: `${tag}-fx`, origin: "council", asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091, price: fxQuote("EUR/USD", 1.085), provenance: "ai" });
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

type Auth = { url: string; proc: ReturnType<typeof spawnProc>; publicKeyPem: string; keyId: string; genesisSeq: number; dir: string; port: number };
let authCounter = 0;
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
  return { url, proc, publicKeyPem, keyId, genesisSeq: seq, dir, port };
}
async function respawnAuthority(auth: Auth): Promise<void> {
  const proc = spawnProc(["bun", join(WT, "server/src/auditAuthority/service.ts")], {
    AUDIT_AUTH_PORT: String(auth.port), AUDIT_AUTH_DIR: auth.dir,
    AUDIT_AUTH_SUBMIT_KEY: SUBMIT_KEY, AUDIT_AUTH_READ_KEY: READ_KEY, AUDIT_AUTH_ADMIN_KEY: ADMIN_KEY,
    AUDIT_AUTH_BACKEND: "local", AUDIT_AUTH_ALLOW_LOCAL_STORE: "1", AUDIT_AUTH_ALLOW_LOCAL_KEY: "1",
  }, `auth-respawn-${auth.port}.log`);
  auth.proc = proc;
  if (!(await waitHealthy(`${auth.url}/health`))) throw new Error(`authority respawn on ${auth.port} did not come up`);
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
  return call(db, "setFreeze", OWNER_HUMAN, { scope, on: true, reason: "section27 genuine engage", operationId: opId }) as Promise<{ ok: boolean }>;
}
function genuineRelease(db: Db, opId: string, scope: "global" | "forex" | "meme" = "global") {
  return call(db, "setFreeze", OWNER_HUMAN, { scope, on: false, reason: "section27 genuine release", operationId: opId }) as Promise<{ ok: boolean }>;
}
async function ceremony(c: Client, cfg: FreezeAuthorityConfig) {
  return ratifyAuthorityGenesis(c as never, cfg, { ratifiedBy: "s27-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(cfg, "s27-test-operator")) });
}
function setAuthEnv(mode: string | null, url: string, submitKey: string, pubPem: string) {
  if (mode === null) {
    delete process.env.FREEZE_AUTHORITY_MODE; delete process.env.FREEZE_AUTHORITY_URL;
    delete process.env.FREEZE_AUTHORITY_SUBMIT_KEY; delete process.env.FREEZE_AUTHORITY_PUBLIC_KEY_PEM;
    delete process.env.FREEZE_AUTHORITY_PUBLIC_KEY_PATH; delete process.env.FREEZE_AUTHORITY_EXPECTED_KEY_ID;
  } else {
    process.env.FREEZE_AUTHORITY_MODE = mode; process.env.FREEZE_AUTHORITY_URL = url;
    process.env.FREEZE_AUTHORITY_SUBMIT_KEY = submitKey; process.env.FREEZE_AUTHORITY_PUBLIC_KEY_PEM = pubPem;
    delete process.env.FREEZE_AUTHORITY_PUBLIC_KEY_PATH; delete process.env.FREEZE_AUTHORITY_EXPECTED_KEY_ID;
  }
}
function clearAuthEnv() { setAuthEnv(null, "", "", ""); }

/** Parameterised P3 forgery (same SQL as §24-AB-03 / §25 / §26). */
async function forgeRelease(c: Client, opts: { scope: "global" | "forex" | "meme"; prevVersion: number; newVersion: number; transitionId: string }) {
  const { scope, prevVersion, newVersion, transitionId } = opts;
  const now = Date.now();
  const forgedChecksum = freezeChecksum({ scope, active: 0, version: newVersion, activatedAt: null, operationId: null });
  await q(c, "UPDATE freeze_state SET active = 0, version = ?, activated_at = NULL, activated_by = NULL, activated_by_class = NULL, reason = 'forged release', operation_id = NULL, checksum = ?, updated_at = ? WHERE scope = ?", [newVersion, forgedChecksum, now, scope]);
  const lastAudit = (await q(c, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0];
  const forgedSeq = Number(lastAudit?.seq ?? 0) + 1;
  const forgedBefore = JSON.stringify({ scope, active: true, version: prevVersion });
  const forgedAfter = JSON.stringify({ scope, active: false, version: newVersion });
  const forgedHash = auditHash(String(lastAudit?.hash ?? ""), forgedSeq, "owner", "freeze_released", "freeze_state", null, forgedBefore, forgedAfter);
  await q(c, "INSERT INTO audit_events (seq, event_id, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    [forgedSeq, transitionId, "owner", "freeze_released", "freeze_state", null, forgedBefore, forgedAfter, String(lastAudit?.hash ?? ""), forgedHash, now]);
  await q(c, "INSERT INTO freeze_transitions (transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    [transitionId, scope, 1, 0, prevVersion, newVersion, "owner", "owner-user", "owner_human", "forged release", transitionId, "accepted", null, forgedSeq, null, JSON.stringify({ operationId: transitionId }), now]);
  await q(c, "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    [transitionId, "owner", "freeze_released", `freeze_state:${scope}`, JSON.stringify({ before: JSON.parse(forgedBefore), after: JSON.parse(forgedAfter) }), "committed", JSON.stringify({ ok: true }), transitionId, null, now, now]);
}
async function forgeP3Release(c: Client) {
  await forgeRelease(c, { scope: "global", prevVersion: 1, newVersion: 2, transitionId: "frz_forged_release" });
}

async function main() {
  /* ============ A — R25-7/J04 AFTER: attacker-born history is refused ============ */
  {
    clearFreezeAuthorityVerifier(); clearAuthEnv();
    const attackerAuth = await freshAuthority("j04-attacker");
    const t = await freshDb("j04");
    registerFreezeAuthorityVerifier(verifierFor(attackerAuth));
    const eng = await genuineEngage(t.db, "s27-j04-engage-1");
    check("S27-J04-01", "R25-7", "setup: engage against the ATTACKER authority lands (its receipt is attacker-signed; the ceremony was never run)", eng.ok === true, `eng.ok=${eng.ok}`);
    await forgeRelease(t.client, { scope: "global", prevVersion: 1, newVersion: 2, transitionId: "frz_forged_release_j04" });
    const forgedRow = (await q(t.client, "SELECT id, audit_seq FROM freeze_transitions WHERE transition_id = 'frz_forged_release_j04'"))[0]!;
    const sub = await submitFreezeTransition(verifierFor(attackerAuth), { transitionId: "frz_forged_release_j04", localSeq: Number(forgedRow.id), scope: "global", prevActive: 1, newActive: 0, prevVersion: 1, newVersion: 2, actor: "owner", actorId: "owner-user", callerClass: "owner_human", reason: "forged release", operationId: "frz_forged_release_j04", auditSeq: Number(forgedRow.audit_seq) });
    check("S27-J04-02", "R25-7", "setup: attacker authority signs the forged release (receipt minted — the attacker key is pinned)", sub !== null, sub ? `receipt seq=${(JSON.parse(sub.receiptJson) as { authoritySeq: number }).authoritySeq}` : "no receipt");
    if (sub) {
      await q(t.client, "UPDATE freeze_transitions SET authority_receipt = ? WHERE transition_id = 'frz_forged_release_j04'", [sub.receiptJson]);
      const atkSeq = (JSON.parse(sub.receiptJson) as { authoritySeq: number }).authoritySeq;
      // Receipt-consistent checkpoint rewrite: the §27 trigger permits
      // it (the transition carries a matching receipt) — the genesis
      // leg, not the trigger, is what stops J04. Assert the SQL lands
      // so the decomposition is explicit, not assumed.
      await q(t.client, "UPDATE authority_checkpoint SET last_transition_id = 'frz_forged_release_j04', last_authority_seq = ?, updated_at = ? WHERE scope = 'global'", [atkSeq, Date.now()]);
      const ckpt = String((await q(t.client, "SELECT last_transition_id v FROM authority_checkpoint WHERE scope = 'global'"))[0]!.v);
      check("S27-J04-03", "R25-7", "checkpoint rewrite to the receipt-consistent forged transition still lands at SQL level (trigger permits receipt-consistent advances; genesis must stop the attack)", ckpt === "frz_forged_release_j04", `ckpt=${ckpt}`);
    }
    const raise = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S27-J04-04", "R25-7", "CLOSURE: attacker-born history + forged receipt + checkpoint rewrite — applyRiskRaise REFUSED, risk stays 1.0% (was: EXECUTES 1.0%→12.5% on base)", raise.threw && /NO ratified genesis|R25-7/.test(raise.msg) && (await riskPct(t.client)) === 1.0, raise.threw ? raise.msg.slice(0, 200) : `executed, risk=${await riskPct(t.client)}`);
    const entry = await tryEntry(t.db, "j04-entry");
    check("S27-J04-05", "R25-7", "CLOSURE: same attacker-born history — forex executeEntry REFUSED, 0 positions (was: executes on base)", !entry.ok && (await count(t.client, "positions")) === 0, entry.ok ? "EXECUTED (bypass)" : (entry.reason ?? ""));
    const rel = await throwsWith(() => genuineRelease(t.db, "s27-j04-release-1"));
    check("S27-J04-06", "R25-7", "CLOSURE: genuine release on the attacker-born history REFUSED (genesis leg in the release pre-flip + in-tx leg)", rel.threw && /ratified genesis|unverified_by_authority/.test(rel.msg), rel.threw ? rel.msg.slice(0, 200) : "release SUCCEEDED");
    const legProblems = await verifyFreezeAuthorityInTx(t.client as never, ["global", "forex", "meme"], verifierFor(attackerAuth));
    check("S27-J04-07", "R25-7", "CLOSURE (leg-level): verifyFreezeAuthorityInTx names the missing genesis (not only the receipt)", legProblems.some((p) => /NO ratified genesis/.test(p)), legProblems.join(" | ").slice(0, 400));
    clearFreezeAuthorityVerifier(); clearAuthEnv();
  }

  /* ============ B — J02 AFTER: checkpoint/genesis guard triggers ============ */
  {
    clearFreezeAuthorityVerifier(); clearAuthEnv();
    const auth = await freshAuthority("j02");
    const cfg = verifierFor(auth);
    const t = await freshDb("j02");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t.client, cfg);
    const eng = await genuineEngage(t.db, "s27-j02-engage-1");
    check("S27-J02-00", "J02", "setup: genuine engage lands after the ceremony (checkpoint advanced by the legitimate path)", eng.ok === true, `eng.ok=${eng.ok}`);
    const ckBefore = String((await q(t.client, "SELECT last_transition_id v FROM authority_checkpoint WHERE scope = 'global'"))[0]!.v);
    const arbitrary = await throwsWith(() => q(t.client, "UPDATE authority_checkpoint SET last_transition_id = 'frz_forged_release', last_authority_seq = 999, updated_at = ? WHERE scope = 'global'", [Date.now()]));
    const ckAfter = String((await q(t.client, "SELECT last_transition_id v FROM authority_checkpoint WHERE scope = 'global'"))[0]!.v);
    check("S27-J02-01", "J02", "CLOSURE: direct UPDATE rewrites the checkpoint to an arbitrary forged transition id + seq 999 — REFUSED by the guard trigger (was: succeeds on base)", arbitrary.threw && /authority_checkpoint/.test(arbitrary.msg) && ckAfter === ckBefore, arbitrary.threw ? arbitrary.msg.slice(0, 160) : `rewrite SUCCEEDED (ckpt=${ckAfter})`);
    const backwards = await throwsWith(() => q(t.client, "UPDATE authority_checkpoint SET last_authority_seq = 0, updated_at = ? WHERE scope = 'global'", [Date.now()]));
    check("S27-J02-02", "J02", "CLOSURE: direct UPDATE moves the checkpoint BACKWARDS — REFUSED by the guard trigger", backwards.threw && /authority_checkpoint/.test(backwards.msg), backwards.threw ? backwards.msg.slice(0, 160) : "rewrite SUCCEEDED");
    const delCkpt = await throwsWith(() => q(t.client, "DELETE FROM authority_checkpoint WHERE scope = 'global'"));
    const ckptStillThere = (await count(t.client, "authority_checkpoint", "WHERE scope = 'global'")) === 1;
    check("S27-J02-03", "J02", "CLOSURE: DELETE of a checkpoint row — REFUSED by the guard trigger (a wiped checkpoint is a rewind, not a repair)", delCkpt.threw && ckptStillThere, delCkpt.threw ? delCkpt.msg.slice(0, 160) : "delete SUCCEEDED");
    const updGen = await throwsWith(() => q(t.client, "UPDATE authority_genesis SET public_key_fingerprint = '00' WHERE scope = 'global' AND version = 1"));
    check("S27-J02-04", "J02", "CLOSURE: UPDATE of a genesis row (fingerprint swap) — REFUSED by the guard trigger (genesis rows are immutable)", updGen.threw && /authority_genesis/.test(updGen.msg), updGen.threw ? updGen.msg.slice(0, 160) : "update SUCCEEDED");
    const delGen = await throwsWith(() => q(t.client, "DELETE FROM authority_genesis WHERE scope = 'global' AND version = 1"));
    const genStillThere = (await count(t.client, "authority_genesis", "WHERE scope = 'global' AND version = 1")) === 1;
    check("S27-J02-05", "J02", "CLOSURE: DELETE of a genesis row — REFUSED by the guard trigger", delGen.threw && genStillThere, delGen.threw ? delGen.msg.slice(0, 160) : "delete SUCCEEDED");
    const secondCeremonyRow = await throwsWith(() => q(t.client, "INSERT INTO authority_genesis (scope, version, key_id, public_key_pem, public_key_fingerprint, genesis_authority_seq, genesis_head_hash, genesis_head_authority_ts, genesis_head_receipt_hash, genesis_head_signature, rotation_attestation, ratified_by, ratified_at) VALUES ('global', 1, 'attacker', 'pem', '0000000000000000000000000000000000000000000000000000000000000000', 99, 'hash', 'ts', 'rh', 'sig', NULL, 'attacker', 1)"));
    check("S27-J02-06", "J02", "CLOSURE: second version-1 genesis INSERT for the same scope — REFUSED by the guard trigger (genesis is append-only)", secondCeremonyRow.threw && /authority_genesis/.test(secondCeremonyRow.msg), secondCeremonyRow.threw ? secondCeremonyRow.msg.slice(0, 160) : "insert SUCCEEDED");
    // Precision: a receipt-consistent forward advance still works —
    // the trigger is a guard, not a blanket block (legitimate
    // reconcile/adoption must keep working).
    // §27 merge (M2/C-3): the old form of this check asserted the
    // REMOVED submit behaviour — engage with the authority DEAD,
    // respawn, reconcile SIGNS the never-submitted transition and
    // advances the checkpoint. Under W3's fetch-only reconcile that
    // premise is precisely the R26-1 laundering hole: a genuine
    // never-submitted transition and a P3 forgery are byte-identical
    // locally, so reconcile must dead-letter both, and the healing
    // path is the owner-ratified recovery (W3's S27-REC-12–18 is the
    // replacement coverage). This check is therefore rewritten to
    // the fetch-only honest path, in three parts:
    // (a) dead-authority engage → reconcile dead-letters it (never
    // signed), the checkpoint does NOT advance, the receipt stays
    // NULL; owner-ratified recovery quarantines it and repairs
    // state to genesis (inactive v0).
    // (b) a fresh genuine engage on the recovered DB lands with its
    // receipt stored and the checkpoint INSERTed through the trigger
    // (no checkpoint row existed) — the legitimate-advance
    // precision the old check pinned, in fetch-only form — and a
    // release + risk raise then work end to end.
    // (c) lost-acknowledgement healing: NULL the fresh engage's
    // receipt, reconcile FETCHES it (recovered 1, submitted 0,
    // same authoritySeq) and the checkpoint still names it.
    const tDead = await freshDb("j02-dead");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(tDead.client, cfg);
    auth.proc.kill();
    await Bun.sleep(300);
    const engDead = await genuineEngage(tDead.db, "s27-j02-engage-dead-1");
    const receiptNull = (await q(tDead.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 's27-j02-engage-dead-1'"))[0]!.authority_receipt === null;
    const ckptBeforeRecRows = await q(tDead.client, "SELECT last_transition_id v FROM authority_checkpoint WHERE scope = 'global'");
    const ckptBeforeRec = ckptBeforeRecRows.length ? String(ckptBeforeRecRows[0]!.v) : "(none)";
    await respawnAuthority(auth);
    const rec = await reconcileFreezeAuthority(tDead.client as never, cfg);
    const deadLettered = rec.submitted === 0 && rec.deadLetters.some((d) => d.transitionId === "s27-j02-engage-dead-1");
    const ckptStillNone = (await q(tDead.client, "SELECT last_transition_id v FROM authority_checkpoint WHERE scope = 'global'")).length === 0;
    const receiptStillNull = (await q(tDead.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 's27-j02-engage-dead-1'"))[0]!.authority_receipt === null;
    const recovery = await recoverWedgedFreezeLedger(tDead.client as never, cfg, { operationId: "s27-j02-recovery-1", reason: "owner-ratified recovery of dead-authority engage (J02-07)", ownerConfirmed: true, callerProof: ceremonyProof(CEREMONY_PURPOSES.recoverFreezeLedger, recoveryCeremonyDigest(cfg, "s27-j02-recovery-1", "owner-ratified recovery of dead-authority engage (J02-07)")) });
    const stateAfter = (await q(tDead.client, "SELECT active, version FROM freeze_state WHERE scope = 'global'"))[0]!;
    const recoveredOk = recovery.ok === true && recovery.quarantined.some((x) => x.transitionId === "s27-j02-engage-dead-1") && Number(stateAfter!.active) === 0 && Number(stateAfter!.version) === 0;
    const eng2 = await genuineEngage(tDead.db, "s27-j02-engage-2");
    const receipt2 = (await q(tDead.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 's27-j02-engage-2'"))[0]!.authority_receipt;
    const ckptAfterEng2Rows = await q(tDead.client, "SELECT last_transition_id v FROM authority_checkpoint WHERE scope = 'global'");
    const ckptAfterEng2 = ckptAfterEng2Rows.length ? String(ckptAfterEng2Rows[0]!.v) : "(none)";
    const eng2Ok = eng2.ok === true && receipt2 !== null && ckptAfterEng2 === "s27-j02-engage-2";
    const rel2 = await genuineRelease(tDead.db, "s27-j02-release-2");
    const raise2 = await call(tDead.db, "applyRiskRaise", OWNER_HUMAN, {}) as { ok: boolean };
    const cycleOk = rel2.ok === true && raise2.ok === true && (await riskPct(tDead.client)) === 12.5;
    const seqBefore = Number(JSON.parse(String(receipt2)).authoritySeq);
    await q(tDead.client, "UPDATE freeze_transitions SET authority_receipt = NULL WHERE transition_id = 's27-j02-engage-2'");
    const recLost = await reconcileFreezeAuthority(tDead.client as never, cfg);
    const seqAfter = Number(JSON.parse(String((await q(tDead.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 's27-j02-engage-2'"))[0]!.authority_receipt)).authoritySeq);
    const ckptAfterRecRows = await q(tDead.client, "SELECT last_transition_id v FROM authority_checkpoint WHERE scope = 'global'");
    const ckptAfterRec = ckptAfterRecRows.length ? String(ckptAfterRecRows[0]!.v) : "(none)";
    // The checkpoint names the LATEST verified transition (release-2,
    // advanced by the fresh cycle), not the healed engage-2: fetching
    // engage-2's lost receipt must not rewind or disturb it.
    const lostAckOk = recLost.submitted === 0 && recLost.recovered === 1 && recLost.deadLetters.length === 0 && seqAfter === seqBefore && ckptAfterRec === "s27-j02-release-2";
    check("S27-J02-07", "J02", "PRECISION (fetch-only, §27 merge M2): dead-authority engage is dead-lettered by reconcile, NOT signed (checkpoint does not advance; owner-ratified recovery quarantines it); fresh engage advances the checkpoint through the trigger and the cycle works; lost-ack receipt is FETCHED with the checkpoint still naming the latest transition", engDead.ok === true && receiptNull && deadLettered && ckptStillNone && receiptStillNull && recoveredOk && eng2Ok && cycleOk && lostAckOk, `engDead=${engDead.ok} receiptNull=${receiptNull} rec=${JSON.stringify(rec)} ckpt ${ckptBeforeRec} → (none) recoveredOk=${recoveredOk} eng2Ok=${eng2Ok} cycleOk=${cycleOk} recLost=${JSON.stringify(recLost)} seq ${seqBefore}→${seqAfter} lostAckOk=${lostAckOk} ckptAfterRec=${ckptAfterRec}`);
    clearFreezeAuthorityVerifier(); clearAuthEnv();
  }

  /* ============ C — J03 CONTROL: victim-signed history stays prevented ============ */
  {
    clearFreezeAuthorityVerifier(); clearAuthEnv();
    const attackerAuth = await freshAuthority("j03-attacker");
    const victimAuth = await freshAuthority("j03-victim");
    const t = await freshDb("j03");
    registerFreezeAuthorityVerifier(verifierFor(victimAuth));
    await ceremony(t.client, verifierFor(victimAuth));
    await genuineEngage(t.db, "s27-j03-engage-1");
    await forgeP3Release(t.client);
    const forgedRow = (await q(t.client, "SELECT id, audit_seq FROM freeze_transitions WHERE transition_id = 'frz_forged_release'"))[0]!;
    const submitted = await submitFreezeTransition(verifierFor(attackerAuth), { transitionId: "frz_forged_release", localSeq: Number(forgedRow.id), scope: "global", prevActive: 1, newActive: 0, prevVersion: 1, newVersion: 2, actor: "owner", actorId: "owner-user", callerClass: "owner_human", reason: "forged release", operationId: "frz_forged_release", auditSeq: Number(forgedRow.audit_seq) });
    if (submitted) await q(t.client, "UPDATE freeze_transitions SET authority_receipt = ? WHERE transition_id = 'frz_forged_release'", [submitted.receiptJson]);
    setAuthEnv("strict", attackerAuth.url, SUBMIT_KEY, attackerAuth.publicKeyPem);
    const raise = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S27-J03-01", "R25-7", "CONTROL (unchanged): config substituted to the attacker authority WITH victim-signed history — REFUSED (J03 was already prevented; the ceremony does not weaken it)", raise.threw && (await riskPct(t.client)) === 1.0, raise.threw ? raise.msg.slice(0, 200) : `executed, risk=${await riskPct(t.client)}`);
    clearFreezeAuthorityVerifier(); clearAuthEnv();
  }

  /* ============ D — Positive + key-change detection ============ */
  {
    clearFreezeAuthorityVerifier(); clearAuthEnv();
    const victimAuth = await freshAuthority("pos-victim");
    const attackerAuth = await freshAuthority("pos-attacker");
    const victimCfg = verifierFor(victimAuth);
    const t = await freshDb("pos");
    registerFreezeAuthorityVerifier(victimCfg);
    await ceremony(t.client, victimCfg);
    const eng = await genuineEngage(t.db, "s27-pos-engage-1");
    const rel = await genuineRelease(t.db, "s27-pos-release-1");
    check("S27-POS-01", "positive", "ceremony + genuine engage/release succeed (the ceremony does not brick legitimate trading)", eng.ok === true && rel.ok === true, `eng=${eng.ok} rel=${rel.ok}`);
    const entry = await tryEntry(t.db, "pos-entry");
    check("S27-POS-02", "positive", "genuine released state (ceremony, strict): entry EXECUTES", entry.ok === true && (await count(t.client, "positions")) === 1, entry.ok ? "executed" : (entry.reason ?? ""));
    const raise = await call(t.db, "applyRiskRaise", OWNER_HUMAN, {}) as { ok: boolean };
    check("S27-POS-03", "positive", "genuine released state (ceremony, strict): applyRiskRaise EXECUTES, risk 1.0%→12.5%", raise.ok === true && (await riskPct(t.client)) === 12.5, `ok=${raise.ok} risk=${await riskPct(t.client)}`);
    // Key-change detection: swap the runtime config to the attacker
    // key AFTER genesis — the next mutation must fail closed, and the
    // refusal must name the key change (not a generic receipt error).
    // (Reset the stored risk first: applyRiskRaise is idempotent and
    // short-circuits on "already applied" at 12.5% without ever
    // reaching the leg. The reset is test setup on a disposable DB.)
    await q(t.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    registerFreezeAuthorityVerifier(verifierFor(attackerAuth));
    const raiseAfterSwap = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S27-POS-04", "key-change", "CLOSURE: config key swapped after genesis — applyRiskRaise REFUSED, naming the key change (fails closed until owner re-ratification)", raiseAfterSwap.threw && /authority key changed after genesis/.test(raiseAfterSwap.msg), raiseAfterSwap.threw ? raiseAfterSwap.msg.slice(0, 220) : "executed");
    const seen = await q(t.client, "SELECT fingerprint, seen_count FROM authority_config_seen ORDER BY first_seen_at ASC");
    check("S27-POS-05", "key-change", "AUDIT: the config-write audit trail holds BOTH fingerprints (victim + attacker), so the key change is forensic, not silent", seen.length === 2 && seen.every((r) => Number(r.seen_count) >= 1), `fingerprints=${seen.map((r) => `${String(r.fingerprint).slice(0, 8)}…x${r.seen_count}`).join(", ")}`);
    // Swapping back to the ratified key restores legitimate trading.
    registerFreezeAuthorityVerifier(victimCfg);
    const raiseBack = await call(t.db, "applyRiskRaise", OWNER_HUMAN, {}) as { ok: boolean };
    check("S27-POS-06", "key-change", "restoring the ratified key restores legitimate trading (the refusal is about the key, not the state)", raiseBack.ok === true, `ok=${raiseBack.ok}`);
    clearFreezeAuthorityVerifier(); clearAuthEnv();
  }

  /* ============ E — Key rotation via attested re-ratification ============ */
  {
    clearFreezeAuthorityVerifier(); clearAuthEnv();
    const oldAuth = await freshAuthority("rot-old");
    const newAuth = await freshAuthority("rot-new");
    const oldCfg = verifierFor(oldAuth);
    const newCfg = verifierFor(newAuth);
    const t = await freshDb("rot");
    registerFreezeAuthorityVerifier(oldCfg);
    await ceremony(t.client, oldCfg);
    await genuineEngage(t.db, "s27-rot-engage-1");
    await genuineRelease(t.db, "s27-rot-release-1");
    // The new authority's head must sit AHEAD of the ratified genesis
    // seq (old head = 3 at ceremony): advance it with one dummy event.
    const newHead0 = await auditorHead(newAuth.url);
    await submitRaw(newAuth.url, {
      eventId: "rot-advance-1", localSeq: 99, actor: "system:rotation",
      action: "freeze_genesis", entity: "freeze_state", entityId: null,
      beforeJson: JSON.stringify({ scope: "global", active: false, version: 0 }),
      afterJson: JSON.stringify({ scope: "global", active: false, version: 0, rotationAdvance: true }),
      prevHash: newHead0.hash, clientTs: new Date().toISOString(),
    });
    const newHead = await fetch(`${newAuth.url}/head-signed`).then((r) => r.json()) as { authoritySeq: number; hash: string; keyId: string; authorityTs: string; headReceiptHash: string; signature: string };
    // The attestation is the OLD key's signature over the canonical
    // rotation string. The old key is the test authority's local file
    // key (DEV/TEST ONLY — in deployment this is `aws kms sign`).
    const oldPrivPem = readFileSync(join(oldAuth.dir, "signing-key.pem"), "utf8");
    const oldPriv = createPrivateKey(oldPrivPem);
    const attestation = edSign(null, Buffer.from(buildRotationAttestationMessage({
      oldKeyId: oldAuth.keyId, newKeyId: newAuth.keyId,
      newFingerprint: genesisFingerprint(newAuth.publicKeyPem), newGenesisSeq: newHead.authoritySeq,
    }), "utf8"), oldPriv).toString("base64");
    const rows = await reRatifyAuthorityGenesis(t.client as never, newCfg, { ratifiedBy: "s27-test-operator", rotationAttestation: attestation, callerProof: ceremonyProof(CEREMONY_PURPOSES.reRatifyGenesis, reRatifyCeremonyDigest(newCfg, "s27-test-operator", attestation)) });
    check("S27-ROT-01", "rotation", "re-ratification with a valid old-key attestation appends genesis v2 (new key, later head seq)", rows.length === 3 && rows.every((r) => r.version === 2 && r.keyId === newAuth.keyId), `versions=${rows.map((r) => r.version).join(",")} keyIds=${rows.map((r) => r.keyId).join(",")}`);
    registerFreezeAuthorityVerifier(newCfg);
    const raiseNew = await call(t.db, "applyRiskRaise", OWNER_HUMAN, {}) as { ok: boolean };
    check("S27-ROT-02", "rotation", "after attested rotation, trading under the NEW key executes (raise 1.0%→12.5%)", raiseNew.ok === true && (await riskPct(t.client)) === 12.5, `ok=${raiseNew.ok} risk=${await riskPct(t.client)}`);
    // (Reset the stored risk first: applyRiskRaise is idempotent and
    // short-circuits on "already applied" at 12.5% without ever
    // reaching the leg — the same trap as S27-POS-04. The reset is
    // test setup on a disposable DB.)
    await q(t.client, "UPDATE risk_settings SET sizing_risk_pct = 1.0 WHERE id = 1");
    registerFreezeAuthorityVerifier(oldCfg);
    const raiseOld = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S27-ROT-03", "rotation", "after rotation, the OLD key is refused (anchor is v2 now — the old config is a key change)", raiseOld.threw && /authority key changed after genesis/.test(raiseOld.msg), raiseOld.threw ? raiseOld.msg.slice(0, 200) : "executed");
    // A forged attestation must throw WITHOUT inserting a v3 row.
    // It must be genuinely forged: signed by a key that is NOT the
    // previous anchor's key (here the ORIGINAL old key, which the
    // v2 anchor superseded) over the canonical message for the
    // CURRENT head. Advance the new authority's head first, so the
    // head-seq check passes and the attestation check is the one
    // that fires (otherwise the seq error masks the forgery).
    const newHead1 = await auditorHead(newAuth.url);
    await submitRaw(newAuth.url, {
      eventId: "rot-advance-2", localSeq: 100, actor: "system:rotation",
      action: "freeze_genesis", entity: "freeze_state", entityId: null,
      beforeJson: JSON.stringify({ scope: "global", active: false, version: 0 }),
      afterJson: JSON.stringify({ scope: "global", active: false, version: 0, rotationAdvance: true }),
      prevHash: newHead1.hash, clientTs: new Date().toISOString(),
    });
    const newHead2 = await fetch(`${newAuth.url}/head-signed`).then((r) => r.json()) as { authoritySeq: number; hash: string; keyId: string; authorityTs: string; headReceiptHash: string; signature: string };
    const forgedAtt = edSign(null, Buffer.from(buildRotationAttestationMessage({
      oldKeyId: newAuth.keyId, newKeyId: newAuth.keyId,
      newFingerprint: genesisFingerprint(newAuth.publicKeyPem), newGenesisSeq: newHead2.authoritySeq,
    }), "utf8"), oldPriv).toString("base64");
    const badReRatify = await throwsWith(() => reRatifyAuthorityGenesis(t.client as never, newCfg, { ratifiedBy: "s27-test-operator", rotationAttestation: forgedAtt, callerProof: ceremonyProof(CEREMONY_PURPOSES.reRatifyGenesis, reRatifyCeremonyDigest(newCfg, "s27-test-operator", forgedAtt)) }));
    const v3count = await count(t.client, "authority_genesis", "WHERE version = 3");
    check("S27-ROT-04", "rotation", "CLOSURE: re-ratification with a FORGED attestation (signed by the superseded old key, not the v2 anchor key) throws and inserts no v3 row", badReRatify.threw && /INVALID/.test(badReRatify.msg) && v3count === 0, badReRatify.threw ? badReRatify.msg.slice(0, 160) : `no throw, v3rows=${v3count}`);
    clearFreezeAuthorityVerifier(); clearAuthEnv();
  }
  {
    // Attacker-appended v2: the SQL INSERT is shape-valid (the
    // trigger cannot verify crypto), but the leg must refuse because
    // the attestation does not verify against the v1 key — the anchor
    // stays v1 and the attacker config mismatches it.
    clearFreezeAuthorityVerifier(); clearAuthEnv();
    const victimAuth = await freshAuthority("rotatk-victim");
    const attackerAuth = await freshAuthority("rotatk-attacker");
    const t = await freshDb("rotatk");
    registerFreezeAuthorityVerifier(verifierFor(victimAuth));
    await ceremony(t.client, verifierFor(victimAuth));
    await genuineEngage(t.db, "s27-rotatk-engage-1");
    // Release first: the raise under test needs an inactive freeze,
    // otherwise the refusal is "freeze active" and proves nothing
    // about the genesis leg.
    await genuineRelease(t.db, "s27-rotatk-release-1");
    const atkHead = await fetch(`${attackerAuth.url}/head-signed`).then((r) => r.json()) as { authoritySeq: number; hash: string; keyId: string; authorityTs: string; headReceiptHash: string; signature: string };
    const forgedAtt2 = Buffer.from("forged-attestation-not-a-signature").toString("base64");
    await q(t.client, "INSERT INTO authority_genesis (scope, version, key_id, public_key_pem, public_key_fingerprint, genesis_authority_seq, genesis_head_hash, genesis_head_authority_ts, genesis_head_receipt_hash, genesis_head_signature, rotation_attestation, ratified_by, ratified_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
      ["global", 2, attackerAuth.keyId, attackerAuth.publicKeyPem, genesisFingerprint(attackerAuth.publicKeyPem), atkHead.authoritySeq + 10, atkHead.hash, atkHead.authorityTs, atkHead.headReceiptHash, atkHead.signature, forgedAtt2, "attacker", Date.now()]);
    registerFreezeAuthorityVerifier(verifierFor(attackerAuth));
    const raise = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S27-ROT-05", "rotation", "CLOSURE: attacker SQL-appends a v2 genesis row with a forged attestation — the leg still REFUSES (chain breaks at v2, anchor stays v1, attacker key mismatches)", raise.threw && /rotation attestation INVALID|authority key changed after genesis/.test(raise.msg) && (await riskPct(t.client)) === 1.0, raise.threw ? raise.msg.slice(0, 220) : `executed, risk=${await riskPct(t.client)}`);
    clearFreezeAuthorityVerifier(); clearAuthEnv();
  }

  /* ============ F — R24-1: release leg inside the transaction ============ */
  {
    clearFreezeAuthorityVerifier(); clearAuthEnv();
    const auth = await freshAuthority("r241");
    const cfg = verifierFor(auth);
    const t = await freshDb("r241");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t.client, cfg);
    await genuineEngage(t.db, "s27-r241-engage-1");
    // Direct releaseFreeze with NO authority opts: the advisory
    // pre-flip is skipped, so the ONLY authority check is the local
    // leg inside the release transaction. Forge first, then release.
    await forgeP3Release(t.client);
    const token = authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "release", "global");
    const relForged = await releaseFreeze(t.client as never, { caller: token, scope: "global", reason: "section27 direct release on forged state", operationId: "s27-r241-release-forged-1" });
    check("S27-R241-01", "R24-1", "CLOSURE: direct releaseFreeze with NO pre-flip (in-tx leg only) on forged state is REFUSED — the release decision is atomic with the release write", relForged.ok === false && /freeze_state_unverified_by_authority/.test(relForged.reason ?? ""), `ok=${relForged.ok} reason=${(relForged.reason ?? "").slice(0, 200)}`);
    const stillFrozen = Number((await q(t.client, "SELECT active v FROM freeze_state WHERE scope = 'global'"))[0]!.v) === 0;
    check("S27-R241-02", "R24-1", "the refused release wrote nothing (state still shows the forged release — the refusal is a refusal, not a heal)", stillFrozen, `active=${stillFrozen ? 0 : 1}`);
    // Genuine state, same direct path: release succeeds.
    const t2 = await freshDb("r241-genuine");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t2.client, cfg);
    await genuineEngage(t2.db, "s27-r241-g-engage-1");
    const token2 = authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "release", "global");
    const relGenuine = await releaseFreeze(t2.client as never, { caller: token2, scope: "global", reason: "section27 direct release on genuine state", operationId: "s27-r241-release-genuine-1" });
    check("S27-R241-03", "R24-1", "direct releaseFreeze with NO pre-flip on GENUINE ceremoni­ed state SUCCEEDS (the in-tx leg does not brick legitimate releases)", relGenuine.ok === true, `ok=${relGenuine.ok} reason=${relGenuine.reason ?? ""}`);
    // Protective class still runs the leg: a protective manual_close
    // risk raise under forgery is refused (the leg runs for EVERY
    // mutation class since §26 — pin it here for the R24-1 audit).
    const t3 = await freshDb("r241-prot");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t3.client, cfg);
    await genuineEngage(t3.db, "s27-r241-p-engage-1");
    await forgeP3Release(t3.client);
    const prot = await executeMutation(t3.client as never, {
      operationId: "s27-r241-prot-1", actor: "attacker", action: "risk_settings_updated", entity: "risk_settings", entityId: 1,
      beforeJson: JSON.stringify({ sizingRiskPct: 1.0 }), afterJson: JSON.stringify({ sizingRiskPct: 12.5 }),
      mutationClass: "protective", freezeScope: "forex", inventoryId: "manual_close",
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = 12.5 WHERE id = 1", args: [] }); },
    });
    check("S27-R241-04", "R24-1", "PIN: protective-class manual_close risk raise under forgery is REFUSED by the in-transaction leg (leg runs for every class)", prot.ok === false && (await riskPct(t3.client)) === 1.0, `ok=${prot.ok} risk=${await riskPct(t3.client)} reason=${(prot.reason ?? "").slice(0, 120)}`);
    // FIX-2 (F-R123-3/R67-2): settlePosition now carries the same
    // freeze/authority leg as a protective service mutation, so
    // under forgery it REFUSES (previously closed — documented
    // out-of-boundary control). Genuine-frozen settlement still
    // closes (section27-effects S01); corrupt/forged freeze state
    // refuses exactly as in MutationService.
    const t4 = await freshDb("r241-settle");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t4.client, cfg);
    const entry = await tryEntry(t4.db, "r241-settle-entry");
    const posId = (entry as { positionId: number }).positionId;
    await genuineEngage(t4.db, "s27-r241-s-engage-1");
    await forgeP3Release(t4.client);
    const settled = await settlePosition(ctxFor(t4.db, OWNER_HUMAN) as never, "forex", posId, 1.09, "section27 settle under forgery", "s27-r241-settle-1");
    const posStatus = String((await q(t4.client, "SELECT status v FROM positions WHERE id = ?", [posId]))[0]!.v);
    check("S27-R241-05", "R24-1", "FIX-2 closure: settlePosition REFUSES under forgery — freeze/authority leg on the settlement path (was: closed, out-of-boundary control)", settled.ok === false && posStatus === "open", `ok=${settled.ok} status=${posStatus} reason=${(settled as { reason?: string }).reason ?? ""}`);
    clearFreezeAuthorityVerifier(); clearAuthEnv();
  }

  /* ============ G — R24-3: rewind / wipe detection ============ */
  {
    clearFreezeAuthorityVerifier(); clearAuthEnv();
    const auth = await freshAuthority("r243");
    const cfg = verifierFor(auth);
    // Non-perfect wipe: transitions deleted, genesis + checkpoint +
    // orphan audit rows left standing → the in-tx leg refuses.
    const t = await freshDb("r243-nonperfect");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t.client, cfg);
    await genuineEngage(t.db, "s27-r243-np-engage-1");
    await q(t.client, "DELETE FROM freeze_transitions");
    const raiseNp = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S27-R243-01", "R24-3", "non-perfect wipe (transitions deleted, genesis + checkpoint standing): applyRiskRaise REFUSED", raiseNp.threw && (await riskPct(t.client)) === 1.0, raiseNp.threw ? raiseNp.msg.slice(0, 200) : `executed, risk=${await riskPct(t.client)}`);
    // Perfect wipe: state + ledger + checkpoint + genesis + orphan
    // audit rows rewritten to a consistent genesis (requires DDL —
    // the triggers must be dropped first; that DDL is itself the
    // tell the trigger inventory detects). Public-mode verification
    // cannot see it (LIMIT, pinned as a control); the auditor full
    // cross-check detects it.
    const t2 = await freshDb("r243-perfect");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t2.client, cfg);
    await genuineEngage(t2.db, "s27-r243-p-engage-1");
    await q(t2.client, "DROP TRIGGER IF EXISTS gen_g_del");
    await q(t2.client, "DROP TRIGGER IF EXISTS gen_g_upd");
    await q(t2.client, "DROP TRIGGER IF EXISTS ckpt_g_del");
    await q(t2.client, "DROP TRIGGER IF EXISTS ckpt_g_upd");
    await q(t2.client, "DROP TRIGGER IF EXISTS ckpt_g_ins");
    // The wipe must also drop the audit_events append-only guards
    // (migration 0023 `aud_g_del`/`aud_g_upd`): a perfect wipe
    // deletes freeze audit rows and repairs the hash chain, which
    // those triggers forbid. Dropping them is itself the tell the
    // trigger inventory detects — the wipe is "perfect" only in the
    // sense that the surviving rows are self-consistent.
    await q(t2.client, "DROP TRIGGER IF EXISTS aud_g_del");
    await q(t2.client, "DROP TRIGGER IF EXISTS aud_g_upd");
    // And the freeze_state guard itself (migration 0023
    // `freeze_state_guard`): resetting version 2 → 0 is exactly the
    // rewind the guard forbids. A perfect wipe drops it too — again,
    // the dropped trigger is the tell the inventory detects.
    await q(t2.client, "DROP TRIGGER IF EXISTS freeze_state_guard");
    await q(t2.client, "DELETE FROM authority_genesis");
    await q(t2.client, "DELETE FROM authority_checkpoint");
    await q(t2.client, "DELETE FROM freeze_transitions");
    await q(t2.client, "DELETE FROM audit_events WHERE action IN ('freeze_engaged','freeze_released')");
    // Repair the audit hash chain over the surviving rows (the wipe
    // is "perfect" only if the chain verifies afterwards).
    const surviving = await q(t2.client, "SELECT seq, actor, action, entity, entity_id, before_json, after_json, prev_hash FROM audit_events ORDER BY seq ASC");
    let prevHash = "";
    for (const row of surviving) {
      const h = auditHash(prevHash, Number(row.seq), String(row.actor), String(row.action), String(row.entity), row.entity_id === null ? null : Number(row.entity_id), String(row.before_json), String(row.after_json));
      await q(t2.client, "UPDATE audit_events SET prev_hash = ?, hash = ? WHERE seq = ?", [prevHash, h, Number(row.seq)]);
      prevHash = h;
    }
    const zeroChecksum = freezeChecksum({ scope: "global", active: 0, version: 0, activatedAt: null, operationId: null });
    await q(t2.client, "UPDATE freeze_state SET active = 0, version = 0, activated_at = NULL, activated_by = NULL, activated_by_class = NULL, reason = '', operation_id = NULL, checksum = ?, updated_at = ? WHERE scope = 'global'", [zeroChecksum, Date.now()]);
    const pub = await verifyFreezeAgainstAuthority(t2.client as never, cfg);
    check("S27-R243-02", "R24-3", "CONTROL (LIMIT, documented residual): perfect wipe is LOCALLY indistinguishable from genesis — public-mode verification still passes (ok:true); only the auditor cross-check detects it", pub.ok === true, `ok=${pub.ok} problems=${pub.problems.join(" | ").slice(0, 200)}`);
    const full = await verifyFreezeAgainstAuthorityFull(t2.client as never, cfg);
    check("S27-R243-03", "R24-3", "CLOSURE (auditor): the full cross-check DETECTS the perfect wipe (authority holds freeze history local claims never existed)", full.ok === false && full.problems.some((p) => /WIPED|holds freeze events/.test(p)), full.problems.join(" | ").slice(0, 400));
    // Positive: the full cross-check passes on a genuine ceremoni­ed state.
    // NOTE: the genuine DB needs its OWN authority. The auditor
    // cross-check compares the authority's FULL log against this one
    // local DB — sharing the group authority with the wiped DBs
    // (whose engages are in that log but not in this DB) would
    // correctly flag those events as missing here. One authority
    // per deployment is the deployed shape; the shared-authority
    // shortcut is only valid for checks that read one DB's own rows.
    const authG = await freshAuthority("r243-genuine");
    const cfgG = verifierFor(authG);
    const t3 = await freshDb("r243-genuine");
    registerFreezeAuthorityVerifier(cfgG);
    await ceremony(t3.client, cfgG);
    await genuineEngage(t3.db, "s27-r243-g-engage-1");
    const fullGenuine = await verifyFreezeAgainstAuthorityFull(t3.client as never, cfgG);
    check("S27-R243-04", "R24-3", "positive: the full cross-check (incl. the new genesis step) PASSES on a genuine ceremoni­ed state", fullGenuine.ok === true, fullGenuine.problems.join(" | ").slice(0, 300));
    clearFreezeAuthorityVerifier(); clearAuthEnv();
  }

  /* ============ H — Genesis ceremony edges ============ */
  {
    clearFreezeAuthorityVerifier(); clearAuthEnv();
    const auth = await freshAuthority("gen-edge");
    const cfg = verifierFor(auth);
    const t = await freshDb("gen-edge");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t.client, cfg);
    const second = await throwsWith(() => ceremony(t.client, cfg));
    check("S27-GEN-01", "genesis", "second ceremony for the same scopes throws (genesis is ratified once; rotation uses reRatifyAuthorityGenesis)", second.threw && /already ratified/.test(second.msg), second.threw ? second.msg.slice(0, 160) : "second ceremony SUCCEEDED");
    const noRatifier = await throwsWith(() => ratifyAuthorityGenesis(t.client as never, cfg, { ratifiedBy: "   ", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(cfg, "   ")) }));
    check("S27-GEN-02", "genesis", "ceremony with no ratifier identity throws (a genesis with no ratifier is not a ceremony)", noRatifier.threw && /ratifiedBy/.test(noRatifier.msg), noRatifier.threw ? noRatifier.msg.slice(0, 120) : "no throw");
    const t2 = await freshDb("gen-edge2");
    const futureCfg = verifierFor(auth, { genesisAuthoritySeq: 99999 });
    const premature = await throwsWith(() => ratifyAuthorityGenesis(t2.client as never, futureCfg, { ratifiedBy: "s27-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(futureCfg, "s27-test-operator")) }));
    check("S27-GEN-03", "genesis", "ceremony throws when the authority head is behind the configured genesis seq (ceremony premature — genesis events not submitted yet)", premature.threw && /behind the configured genesis seq/.test(premature.msg), premature.threw ? premature.msg.slice(0, 160) : "no throw");
    // Unit: a genesis chain whose v1 head signature does not verify
    // against its stored PEM trusts nothing (anchor null).
    const head = await fetch(`${auth.url}/head-signed`).then((r) => r.json()) as { authoritySeq: number; hash: string; keyId: string; authorityTs: string; headReceiptHash: string; signature: string };
    const forgedRow = {
      scope: "global" as const, version: 1, keyId: head.keyId, publicKeyPem: cfg.publicKeyPem,
      publicKeyFingerprint: genesisFingerprint(cfg.publicKeyPem), genesisAuthoritySeq: head.authoritySeq,
      genesisHeadHash: head.hash, genesisHeadAuthorityTs: head.authorityTs,
      genesisHeadReceiptHash: head.headReceiptHash,
      genesisHeadSignature: Buffer.from("forged-signature").toString("base64"),
      rotationAttestation: null, ratifiedBy: "attacker", ratifiedAt: Date.now(),
    };
    const chain = verifyGenesisChain([forgedRow], "global");
    check("S27-GEN-04", "genesis", "unit: a genesis row whose pinned head signature does not verify yields NO anchor (chain broken at the root)", chain.anchor === null && chain.problems.some((p) => /INVALID/.test(p)), chain.problems.join(" | ").slice(0, 200));
    clearFreezeAuthorityVerifier(); clearAuthEnv();
  }

  /* ============ I — DRIFT-1: IMDSv2 credential provider, re-verified ============ */
  {
    // Mock IMDSv2 endpoint (local Bun server): token PUT, role GET,
    // credentials GET. Records every request so the suite can prove
    // IMDSv1 (a token-less metadata fetch) was never attempted.
    const imdsRequests: { method: string; path: string; hasToken: boolean }[] = [];
    const imdsPort = BASE_PORT + 950;
    const imds = Bun.serve({
      port: imdsPort,
      fetch(req) {
        const url = new URL(req.url);
        const hasToken = req.headers.get("x-aws-ec2-metadata-token") === "mock-imds-token";
        imdsRequests.push({ method: req.method, path: url.pathname, hasToken });
        if (req.method === "PUT" && url.pathname === "/latest/api/token") return new Response("mock-imds-token");
        if (url.pathname === "/latest/meta-data/iam/security-credentials/") {
          if (!hasToken) return new Response("token required", { status: 401 });
          return new Response("audit-service-role\n");
        }
        if (url.pathname === "/latest/meta-data/iam/security-credentials/audit-service-role") {
          if (!hasToken) return new Response("token required", { status: 401 });
          return new Response(JSON.stringify({ AccessKeyId: "MOCKIMDSKEY12345678", SecretAccessKey: "mock-imds-secret", Token: "mock-session-token", Expiration: "2030-01-01T00:00:00Z" }));
        }
        return new Response("not found", { status: 404 });
      },
    });
    const imdsUrl = `http://127.0.0.1:${imdsPort}`;
    const s3Env = {
      AUDIT_AUTH_SUBMIT_KEY: SUBMIT_KEY, AUDIT_AUTH_READ_KEY: READ_KEY, AUDIT_AUTH_ADMIN_KEY: ADMIN_KEY,
      AUDIT_AUTH_BACKEND: "s3", AUDIT_AUTH_S3_BUCKET: "s27-mock-audit-bucket", AUDIT_AUTH_S3_REGION: "eu-west-1",
      AUDIT_AUTH_S3_PREFIX: "audit-log/", AUDIT_AUTH_RETENTION_DAYS: "2555",
      AUDIT_AUTH_KEY_PROVIDER: "kms", AUDIT_AUTH_KMS_KEY_ID: "arn:aws:kms:eu-west-1:000000000000:key/mock",
      AUDIT_AUTH_AWS_IMDS_ENDPOINT: imdsUrl,
      AUDIT_AUTH_AWS_ACCESS_KEY_ID: "", AUDIT_AUTH_AWS_SECRET_ACCESS_KEY: "",
      AWS_ACCESS_KEY_ID: "", AWS_SECRET_ACCESS_KEY: "",
    } as unknown as NodeJS.ProcessEnv;
    const resolved = await configFromEnvAsync(s3Env);
    check("S27-DRIFT-01", "DRIFT-1", "configFromEnvAsync with the s3 backend and NO static keys resolves credentials from the mock IMDSv2 endpoint (source=imds-instance-profile; no long-lived key required)", resolved.credentialSource === "imds-instance-profile" && resolved.config.store.backend === "s3-object-lock-compliance", `source=${resolved.credentialSource} backend=${resolved.config.store.backend}`);
    const tokenlessGets = imdsRequests.filter((r) => r.method === "GET" && !r.hasToken);
    const tokenPutFirst = imdsRequests.length > 0 && imdsRequests[0]!.method === "PUT" && imdsRequests[0]!.path === "/latest/api/token";
    check("S27-DRIFT-02", "DRIFT-1", "IMDSv1 is never attempted: the token PUT comes first and every metadata GET carries the IMDSv2 token (a token-less fetch would be a 401)", tokenPutFirst && tokenlessGets.length === 0, `requests=${JSON.stringify(imdsRequests)}`);
    const noCreds = await throwsWith(() => configFromEnvAsync({
      ...s3Env, AUDIT_AUTH_AWS_IMDS_ENDPOINT: "http://127.0.0.1:1",
    } as unknown as NodeJS.ProcessEnv));
    check("S27-DRIFT-03", "DRIFT-1", "no static keys + unreachable IMDS → fail-closed error naming both sources (never a silent local fallback)", noCreds.threw && /AUDIT_AUTH_AWS_ACCESS_KEY_ID/.test(noCreds.msg) && /IMDS/i.test(noCreds.msg), noCreds.threw ? noCreds.msg.slice(0, 200) : "no throw");
    // Service entry point: s3 backend, no credentials anywhere, IMDS
    // unreachable → the process refuses to start with exit 3.
    const svcLog = join(TMP, "drift-svc.log");
    const svcFd = openSync(svcLog, "w");
    const svc = Bun.spawn(["bun", join(WT, "server/src/auditAuthority/service.ts")], {
      cwd: WT, stdout: svcFd, stderr: svcFd,
      env: {
        ...process.env,
        AUDIT_AUTH_PORT: String(BASE_PORT + 960),
        AUDIT_AUTH_SUBMIT_KEY: SUBMIT_KEY, AUDIT_AUTH_READ_KEY: READ_KEY, AUDIT_AUTH_ADMIN_KEY: ADMIN_KEY,
        AUDIT_AUTH_BACKEND: "s3", AUDIT_AUTH_S3_BUCKET: "s27-mock-audit-bucket", AUDIT_AUTH_S3_REGION: "eu-west-1",
        AUDIT_AUTH_S3_PREFIX: "audit-log/", AUDIT_AUTH_RETENTION_DAYS: "2555",
        AUDIT_AUTH_KEY_PROVIDER: "kms", AUDIT_AUTH_KMS_KEY_ID: "arn:aws:kms:eu-west-1:000000000000:key/mock",
        AUDIT_AUTH_AWS_IMDS_ENDPOINT: "http://127.0.0.1:1",
        AUDIT_AUTH_AWS_ACCESS_KEY_ID: "", AUDIT_AUTH_AWS_SECRET_ACCESS_KEY: "",
        AWS_ACCESS_KEY_ID: "", AWS_SECRET_ACCESS_KEY: "",
      },
    });
    const svcCode = await svc.exited;
    const svcOut = readFileSync(svcLog, "utf8");
    check("S27-DRIFT-04", "DRIFT-1", "service entry point with the s3 backend, no static keys and unreachable IMDS exits 3 (fail-closed at first start — the §20/DRIFT-1 failure mode, now via the async path)", svcCode === 3 && /refusing to start/.test(svcOut), `exit=${svcCode} out=${svcOut.slice(0, 200)}`);
    imds.stop(true);
    // Static pin: the SYNC configFromEnv still requires static keys
    // by design (it cannot do the async IMDS fetch) — but NO
    // production path may call it for s3/kms. The deployed entry
    // point uses configFromEnvAsync (service.ts main).
    const srcFiles: string[] = [];
    const walk = (dir: string) => {
      for (const f of readdirSync(dir, { withFileTypes: true })) {
        const p = join(dir, f.name);
        if (f.isDirectory()) walk(p);
        else if (f.name.endsWith(".ts")) srcFiles.push(p);
      }
    };
    walk(join(WT, "server/src"));
    const syncCallers = srcFiles.filter((p) => {
      const text = readFileSync(p, "utf8");
      return /configFromEnv\(/.test(text) && !p.endsWith("auditAuthority/service.ts");
    });
    check("S27-DRIFT-05", "DRIFT-1", "PIN: no production source file outside auditAuthority/service.ts calls the sync configFromEnv (the deployed entry uses the async IMDS path)", syncCallers.length === 0, syncCallers.length ? `callers=${syncCallers.join(", ")}` : "service.ts only (definition + async wrapper)");
  }

  /* ============ J — R24-1 static audit pins ============ */
  {
    const freezeText = readFileSync(join(WT, "server/src/freeze.ts"), "utf8");
    const mutationText = readFileSync(join(WT, "server/src/mutation-service.ts"), "utf8");
    const executionText = readFileSync(join(WT, "server/src/execution.ts"), "utf8");
    check("S27-R241-10", "R24-1", "PIN: MutationService.executeMutation calls assertFreezeForMutation inside its transaction (the in-tx leg is on the service boundary)", /assertFreezeForMutation\(tx,/.test(mutationText), "call site present");
    check("S27-R241-11", "R24-1", "PIN: releaseFreezeOnce runs the local authority leg inside its transaction (§27 R24-1 fix)", /§27 R24-1: the LOCAL authority leg/.test(freezeText) && /getFreezeAuthorityVerifyHook\(\)/.test(freezeText), "in-tx leg present in releaseFreezeOnce");
    check("S27-R241-12", "R24-1", "PIN (FIX-2 closure): settlePosition carries the freeze/authority leg (assertFreezeForMutation) — was a documented gap", /assertFreezeForMutation\(raw, server, "protective"/.test(executionText.slice(executionText.indexOf("export async function settlePosition"), executionText.indexOf("export async function settlePosition") + 12000)), "leg call in settlePosition");
    const actionsText = readFileSync(join(WT, "server/src/actions.ts"), "utf8");
    const bridgeStart = actionsText.indexOf("bridgeReportExecution: defineAction");
    const bridgeSlice = actionsText.slice(bridgeStart, bridgeStart + 6000);
    check("S27-R241-13", "R24-1", "PIN (documented gap, F-3): bridgeReportExecution carries no freeze/authority check — pending→filled is out-of-boundary; see the audit table", !/assertFreeze|verifyFreezeAuthority|freeze_state_unverified/.test(bridgeSlice), "no freeze check in bridgeReportExecution");
    const spawnSlice = actionsText.slice(actionsText.indexOf("async function maybeSpawnViralityResearch"), actionsText.indexOf("async function maybeSpawnViralityResearch") + 4000);
    check("S27-R241-14", "R24-1", "PIN (documented gap, R25-5): the virality spawn-row insert carries no authority leg — local-only gate; see the audit table", !/verifyFreezeAuthority|authorityVerifyHook/.test(spawnSlice), "no authority leg in maybeSpawnViralityResearch");
  }

  const failed = results.filter((r) => !r.pass);
  const passed = results.filter((r) => r.pass).length;
  console.log(`\nSECTION27-AUTHORITY: ${passed}/${results.length} checks passed, ${failed.length} failed`);
  for (const f of failed) console.log(`  FAILED: ${f.id} ${f.title} — ${f.detail}`);
  try { writeFileSync(EVIDENCE, JSON.stringify({ generatedAtUtc: new Date().toISOString(), passed, failed: failed.length, total: results.length, results }, null, 2)); } catch { /* evidence write is best-effort */ }
  for (const p of PROCS) { try { p.kill(); } catch { /* already dead */ } }
  rmSync(SCRATCH, { recursive: true, force: true });
  process.exit(failed.length > 0 ? 1 : 0);
}

await main();
