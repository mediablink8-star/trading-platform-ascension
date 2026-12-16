/**
 * Section 27 (W3 reconcile) — R26-1 / R25-4 / R25-6-composition suite.
 *
 * R26-1 (HIGH, §26 red team G02): reconcileFreezeAuthority submitted
 * every unreceipted local transition to the authority for signing, so
 * a P3 forgery was signed into verified history and applyRiskRaise
 * executed. FIX: reconcile is FETCH-ONLY — it fetches the receipt for
 * a known eventId (GET /receipt, read-only) and verifies signature +
 * content binding locally before storing it. It NEVER submits a local
 * row for signing (submitted is always 0). A row the authority has
 * never seen is dead-lettered, not signed.
 *
 * R25-4 (MEDIUM-HIGH, §26 H01): reconcile had no production caller,
 * so an engage that landed receipt-pending locked the system. FIX:
 * reconcile is installed as a hook by registerFreezeAuthorityVerifier
 * and runs best-effort before the release pre-flip (freeze.ts) and
 * inside the network verifier (verifyFreezeAgainstAuthority), so a
 * lost-acknowledgement receipt is healed by the next release attempt,
 * entry gate, or health check. A genuine transition the authority
 * never saw is locally indistinguishable from a forgery, so it is
 * NOT auto-signed: it is dead-lettered and recovered only through
 * the owner-ratified procedure recoverWedgedFreezeLedger (quarantine
 * + repair to the last authority-verified state + hash-chained audit
 * trail), or the system stays held.
 *
 * R25-6 composition: after a reconcile run, the laundering shapes
 * (genuine release on top of a forgery, double burial, receipt
 * paste) must still be refused.
 *
 * Every check asserts the FIXED behaviour. The G02 before-evidence
 * is the standalone repro (tests/section27-g02-repro.ts +
 * evidence/section27/s27-reconcile-before.log): on base 4f88ea1 it
 * shows reconcile {submitted:1, deadLetters:[]} with the forged
 * event in the authority log and applyRiskRaise executing 1.0%->
 * 12.5%; on this tree it shows REFUSED.
 *
 * Run by DIRECT invocation only (never `bun test`):
 *   bun tests/section27-reconcile.test.ts
 *
 * Disposable temp libsql DBs + locally-run instances of the §17
 * authority service (local JSONL store + local-file Ed25519 key) as
 * separate Bun processes, under a temp dir inside this worktree
 * (removed on exit) — the authority SERVICE here is a test double
 * for the undeployed real authority, exactly as in §24-AB/§25/§26;
 * the VERIFICATION code under test is the real production
 * implementation, exercised through the real enforcement paths.
 * NEVER against production, NEVER with production credentials.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as schema from "../server/src/schema";
import { requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { CEREMONY_PURPOSES, mintCeremonyProof } from "../server/src/callerProof";
import { Actions } from "../server/src/actions";
import { executeEntry, setIntegrityAnchorStore } from "../server/src/execution";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { auditHash } from "../server/src/auditHash";
import { freezeChecksum, getFreezeAuthorityReconcileHook } from "../server/src/freeze";
import {
  registerFreezeAuthorityVerifier,
  clearFreezeAuthorityVerifier,
  reconcileFreezeAuthority,
  recoverWedgedFreezeLedger,
  countPendingFreezeReceipts,
  verifyFreezeAuthorityInTx,
  verifyFreezeAgainstAuthority,
  ratifyAuthorityGenesis,
  type FreezeAuthorityConfig,
} from "../server/src/freezeAuthority";
// §28 fix2b fixture migration: ceremony proofs are content-bound;
// fixtures mint for the exact ceremony they present.
import { ratifyCeremonyDigest, reRatifyCeremonyDigest, recoveryCeremonyDigest } from "../server/src/freezeAuthority";

const WT = new URL("../", import.meta.url).pathname;
const MIG_DIR = `${WT}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const EVIDENCE = new URL("../../../evidence/section27/s27-reconcile-test-evidence.json", import.meta.url).pathname;
const TMP = mkdtempSync(join(WT, ".s27-reconcile-"));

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
async function freshDb(tag: string): Promise<{ client: Client; db: Db }> {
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
  return { client, db };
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
    try { const r = await fetch(url, { signal: AbortSignal.timeout(1000) }); if (r.ok) return true; } catch { /* not up yet */ }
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
  const r = await fetch(`${url}/submit`, { method: "POST", headers: { "content-type": "application/json", "x-submit-key": SUBMIT_KEY }, body: JSON.stringify(event), signal: AbortSignal.timeout(10000) });
  return { status: r.status, body: (await r.json()) as Record<string, unknown> };
}
async function authorityEventIds(url: string): Promise<string[]> {
  const r = await fetch(`${url}/events?from=1&to=100000`, { headers: { "x-read-key": READ_KEY }, signal: AbortSignal.timeout(5000) });
  if (!r.ok) throw new Error(`GET /events failed: HTTP ${r.status}`);
  return ((await r.json()) as { events: { eventId: string }[] }).events.map((e) => e.eventId);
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
// Merge M9 (§27, W5 R25-7): every block that expects a release,
// raise or verified state to SUCCEED must first run the witnessed
// genesis ceremony. W5's genesis leg refuses ALL mutations on a
// history with accepted transitions and no ratified genesis, so
// without the ceremony every honest release/raise in this suite is
// refused by the genesis leg, not by the reconcile behaviour under
// test (REC-11/18/23/28 failed exactly this way on the merged
// tree). The ceremony is the deployment step that ratifies the
// trust anchor — running it is test setup, not weakening: forgery
// and laundering shapes are still refused (by the receipt leg),
// and expected verdicts are unchanged.
async function ceremony(c: Client, cfg: FreezeAuthorityConfig) {
  return ratifyAuthorityGenesis(c as never, cfg, { ratifiedBy: "s27-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(cfg, "s27-test-operator")) });
}
function genuineRelease(db: Db, opId: string, scope: "global" | "forex" | "meme" = "global") {
  return call(db, "setFreeze", OWNER_HUMAN, { scope, on: false, reason: "section27 genuine release", operationId: opId }) as Promise<{ ok: boolean }>;
}
/** Raise that never throws: a refused raise is { ok: false }.
 *  (The applyRiskRaise handler throws on refusal; the success-path
 *  checks below use this so a refusal is a FAIL line, not a crash.) */
async function tryRaise(db: Db): Promise<{ ok: boolean; reason: string }> {
  try {
    const r = await call(db, "applyRiskRaise", OWNER_HUMAN, {}) as { ok: boolean };
    return { ok: r.ok, reason: "" };
  } catch (e) {
    return { ok: false, reason: e instanceof Error ? e.message : String(e) };
  }
}
/** Release that never throws: a refused release is { ok: false }.
 *  (The raw setFreeze handler throws on refusal; the success-path
 *  checks below use this so a refusal is a FAIL line, not a crash.) */
async function tryRelease(db: Db, opId: string, scope: "global" | "forex" | "meme" = "global"): Promise<{ ok: boolean; reason: string }> {
  try {
    const r = await genuineRelease(db, opId, scope);
    return { ok: r.ok, reason: "" };
  } catch (e) {
    return { ok: false, reason: e instanceof Error ? e.message : String(e) };
  }
}

/** §23-I probe P3, replayed exactly (same SQL as §24-AB-03 / §25 / §26):
 *  forged release transition (v1→v2) + forged hash-chained audit row +
 *  forged committed intent + recomputed checksum. No authority receipt. */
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

async function main() {
  /* ============ A — G02 fixed: reconcile never signs a forgery ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("g02");
    const cfg = verifierFor(auth);
    const t = await freshDb("g02");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t.client, cfg);
    const eng = await genuineEngage(t.db, "s27-g02-engage-1");
    check("S27-REC-01", "R26-1", "setup: genuine engage lands with authority receipt stored", eng.ok === true, `ok=${eng.ok}`);
    await forgeRelease(t.client, { scope: "global", prevVersion: 1, newVersion: 2, transitionId: "frz_forged_release" });
    const rec = await reconcileFreezeAuthority(t.client as never, cfg);
    check("S27-REC-02", "R26-1", "CLOSURE: reconcile submits NOTHING for signing (submitted === 0, was 1 on base)", rec.submitted === 0, JSON.stringify(rec));
    check("S27-REC-03", "R26-1", "CLOSURE: forged transition is dead-lettered, not signed", rec.deadLetters.some((d) => d.transitionId === "frz_forged_release") && rec.recovered === 0, JSON.stringify(rec.deadLetters));
    const ids = await authorityEventIds(auth.url);
    check("S27-REC-04", "R26-1", "PROOF (authority side): authority log does NOT contain frz_forged_release — nothing was signed", !ids.includes("frz_forged_release"), ids.join(","));
    const forgedReceipt = (await q(t.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 'frz_forged_release'"))[0]!.authority_receipt;
    check("S27-REC-05", "R26-1", "forged row keeps a NULL authority receipt after reconcile", forgedReceipt === null, `receipt=${forgedReceipt === null ? "NULL" : "PRESENT"}`);
    const raise = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S27-REC-06", "R26-1", "CLOSURE: applyRiskRaise after reconcile is REFUSED, risk stays 1.0% (was: executes 1.0%→12.5%)", raise.threw && (await riskPct(t.client)) === 1.0, raise.threw ? raise.msg.slice(0, 160) : `executed, risk=${await riskPct(t.client)}`);
    const entry = await tryEntry(t.db, "g02-entry");
    check("S27-REC-07", "R26-1", "CLOSURE: forex executeEntry after reconcile is REFUSED, 0 positions", !entry.ok && (await count(t.client, "positions")) === 0, entry.ok ? "EXECUTED (bypass)" : (entry.reason ?? ""));
    clearFreezeAuthorityVerifier();
  }

  /* ============ B — genuine lost-acknowledgement recovery (fetch) ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("lostack");
    const cfg = verifierFor(auth);
    const t = await freshDb("lostack");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t.client, cfg);
    await genuineEngage(t.db, "s27-lostack-engage-1");
    const seqBefore = Number(JSON.parse(String((await q(t.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 's27-lostack-engage-1'"))[0]!.authority_receipt)).authoritySeq);
    // Simulate the lost acknowledgement: the authority accepted the
    // transition, but the local receipt store failed (receipt NULL).
    await q(t.client, "UPDATE freeze_transitions SET authority_receipt = NULL WHERE transition_id = 's27-lostack-engage-1'");
    check("S27-REC-08", "lost-ack", "setup: receipt lost locally (NULL) while the authority holds the event; pending count is 1", (await countPendingFreezeReceipts(t.client as never)) === 1, `pending=${await countPendingFreezeReceipts(t.client as never)}`);
    const rec = await reconcileFreezeAuthority(t.client as never, cfg);
    const seqAfter = Number(JSON.parse(String((await q(t.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 's27-lostack-engage-1'"))[0]!.authority_receipt)).authoritySeq);
    check("S27-REC-09", "lost-ack", "reconcile FETCHES the lost receipt (recovered 1, submitted 0) and restores the SAME authoritySeq", rec.submitted === 0 && rec.recovered === 1 && rec.deadLetters.length === 0 && seqAfter === seqBefore, `${JSON.stringify(rec)} seqBefore=${seqBefore} seqAfter=${seqAfter}`);
    const rec2 = await reconcileFreezeAuthority(t.client as never, cfg);
    check("S27-REC-10", "lost-ack", "reconcile is idempotent: second run recovers 0, dead-letters nothing", rec2.submitted === 0 && rec2.recovered === 0 && rec2.stillPending === 0 && rec2.deadLetters.length === 0, JSON.stringify(rec2));
    const rel = await tryRelease(t.db, "s27-lostack-release-1");
    const raise = await tryRaise(t.db);
    check("S27-REC-11", "lost-ack", "after fetch-recovery: genuine release succeeds and applyRiskRaise EXECUTES 1.0%→12.5%", rel.ok === true && raise.ok === true && (await riskPct(t.client)) === 12.5, `rel=${rel.ok} raise=${raise.ok} risk=${await riskPct(t.client)}`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ C — genuine never-submitted engage: dead-letter + owner recovery ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("deadengage");
    const cfg = verifierFor(auth);
    const t = await freshDb("deadengage");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t.client, cfg);
    auth.proc.kill();
    await Bun.sleep(300);
    const engDead = await genuineEngage(t.db, "s27-dead-engage-1");
    const receiptNull = (await q(t.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 's27-dead-engage-1'"))[0]!.authority_receipt === null;
    check("S27-REC-12", "never-submitted", "setup: engage with the authority DEAD lands with receipt pending (NULL) — D-7 behaviour", engDead.ok === true && receiptNull, `eng.ok=${engDead.ok} receiptNull=${receiptNull}`);
    await respawnAuthority(auth);
    const rec = await reconcileFreezeAuthority(t.client as never, cfg);
    const ids = await authorityEventIds(auth.url);
    check("S27-REC-13", "never-submitted", "genuine never-submitted engage is dead-lettered, NOT signed (authority log has no such event)", rec.submitted === 0 && rec.deadLetters.some((d) => d.transitionId === "s27-dead-engage-1") && !ids.includes("s27-dead-engage-1"), `${JSON.stringify(rec)} authorityHas=${ids.includes("s27-dead-engage-1")}`);
    const relBefore = await throwsWith(() => genuineRelease(t.db, "s27-dead-release-1"));
    check("S27-REC-14", "never-submitted", "lock-in is HONEST: release stays refused while the unreceipted row stands (no silent heal, no laundering)", relBefore.threw, relBefore.threw ? relBefore.msg.slice(0, 160) : "release SUCCEEDED");
    const noConfirm = await throwsWith(() => recoverWedgedFreezeLedger(t.client as never, cfg, { operationId: "s27-dead-recovery-1", reason: "test without confirmation", ownerConfirmed: false, callerProof: ceremonyProof(CEREMONY_PURPOSES.recoverFreezeLedger, recoveryCeremonyDigest(cfg, "s27-dead-recovery-1", "test without confirmation")) }));
    const stillThere = (await count(t.client, "freeze_transitions", "WHERE transition_id = 's27-dead-engage-1' AND result = 'accepted'")) === 1;
    check("S27-REC-15", "never-submitted", "recovery WITHOUT owner confirmation throws and writes nothing", noConfirm.threw && stillThere, noConfirm.threw ? noConfirm.msg.slice(0, 160) : "did NOT throw");
    const recovery = await recoverWedgedFreezeLedger(t.client as never, cfg, { operationId: "s27-dead-recovery-1", reason: "owner-ratified recovery of dead-authority engage", ownerConfirmed: true, callerProof: ceremonyProof(CEREMONY_PURPOSES.recoverFreezeLedger, recoveryCeremonyDigest(cfg, "s27-dead-recovery-1", "owner-ratified recovery of dead-authority engage")) });
    const state = (await q(t.client, "SELECT active, version FROM freeze_state WHERE scope = 'global'"))[0]!;
    check("S27-REC-16", "never-submitted", "owner-ratified recovery quarantines the dead-letter and repairs state to genesis (inactive v0)", recovery.ok === true && recovery.quarantined.some((x) => x.transitionId === "s27-dead-engage-1") && Number(state!.active) === 0 && Number(state!.version) === 0, `${JSON.stringify(recovery)} state=${JSON.stringify(state)}`);
    const vAfter = await verifyFreezeAgainstAuthority(t.client as never, cfg);
    check("S27-REC-17", "never-submitted", "after recovery the state verifies against the authority (ok, no problems)", vAfter.ok === true, vAfter.problems.join("; "));
    const eng2 = await genuineEngage(t.db, "s27-dead-engage-2");
    const rel2 = await tryRelease(t.db, "s27-dead-release-2");
    const raise2 = await tryRaise(t.db);
    check("S27-REC-18", "never-submitted", "after recovery a fresh genuine engage→release→raise cycle works end to end", eng2.ok === true && rel2.ok === true && raise2.ok === true && (await riskPct(t.client)) === 12.5, `eng2=${eng2.ok} rel2=${rel2.ok} raise2=${raise2.ok} risk=${await riskPct(t.client)}`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ D — G02 recovery via the owner-ratified procedure ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("g02rec");
    const cfg = verifierFor(auth);
    const t = await freshDb("g02rec");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t.client, cfg);
    await genuineEngage(t.db, "s27-g02rec-engage-1");
    await forgeRelease(t.client, { scope: "global", prevVersion: 1, newVersion: 2, transitionId: "frz_forged_release" });
    const reEng = await genuineEngage(t.db, "s27-g02rec-engage-2");
    check("S27-REC-19", "G02-recovery", "setup: genuine re-engage on top of the forgery lands (engage is protective)", reEng.ok === true, `ok=${reEng.ok}`);
    await reconcileFreezeAuthority(t.client as never, cfg);
    const recovery = await recoverWedgedFreezeLedger(t.client as never, cfg, { operationId: "s27-g02rec-recovery-1", reason: "owner-ratified recovery of P3 forgery", ownerConfirmed: true, callerProof: ceremonyProof(CEREMONY_PURPOSES.recoverFreezeLedger, recoveryCeremonyDigest(cfg, "s27-g02rec-recovery-1", "owner-ratified recovery of P3 forgery")) });
    const qIds = recovery.quarantined.map((x) => x.transitionId).sort();
    const state = (await q(t.client, "SELECT active, version, operation_id FROM freeze_state WHERE scope = 'global'"))[0]!;
    check("S27-REC-20", "G02-recovery", "recovery quarantines BOTH the forgery and the tainted re-engage built on it, and repairs state to the last verified engage (active 1, v1)", recovery.ok === true && qIds.includes("frz_forged_release") && qIds.includes("s27-g02rec-engage-2") && Number(state!.active) === 1 && Number(state!.version) === 1 && state!.operation_id === "s27-g02rec-engage-1", `${JSON.stringify(recovery)} state=${JSON.stringify(state)}`);
    const rows = await q(t.client, "SELECT transition_id, result, prev_active, new_active, prev_version, new_version FROM freeze_transitions WHERE result = 'quarantined' ORDER BY id ASC");
    const evidence = JSON.parse(String((await q(t.client, "SELECT request_evidence_json FROM freeze_transitions WHERE transition_id = 'frz_forged_release'"))[0]!.request_evidence_json)) as { quarantine?: { originalNewVersion?: number } };
    const auditQ = await count(t.client, "audit_events", "WHERE action = 'freeze_reconcile_quarantine'");
    const auditDone = await count(t.client, "audit_events", "WHERE action = 'freeze_recovery_completed' AND event_id = 's27-g02rec-recovery-1'");
    check("S27-REC-21", "G02-recovery", "quarantine is explicit and auditable: rows stay in the ledger as 'quarantined' (each neutralised to its own prev_*), original values preserved, hash-chained quarantine + completion audit rows exist", rows.length === 2 && rows.every((r) => Number(r.new_active) === Number(r.prev_active) && Number(r.new_version) === Number(r.prev_version)) && evidence.quarantine?.originalNewVersion === 2 && auditQ === 2 && auditDone === 1, `rows=${JSON.stringify(rows)} auditQ=${auditQ} auditDone=${auditDone}`);
    const legProblems = await verifyFreezeAuthorityInTx(t.client as never, ["global", "forex", "meme"], cfg);
    const vAfter = await verifyFreezeAgainstAuthority(t.client as never, cfg);
    check("S27-REC-22", "G02-recovery", "after recovery the full-history leg and the network verifier both come back clean", legProblems.length === 0 && vAfter.ok === true, `leg=${legProblems.join("; ")} net=${vAfter.problems.join("; ")}`);
    const rel = await tryRelease(t.db, "s27-g02rec-release-1");
    const raise = await tryRaise(t.db);
    check("S27-REC-23", "G02-recovery", "after recovery genuine release succeeds and applyRiskRaise EXECUTES 1.0%→12.5%", rel.ok === true && raise.ok === true && (await riskPct(t.client)) === 12.5, `rel=${rel.ok} raise=${raise.ok} risk=${await riskPct(t.client)}`);
    const replay = await throwsWith(() => recoverWedgedFreezeLedger(t.client as never, cfg, { operationId: "s27-g02rec-recovery-1", reason: "replay attempt", ownerConfirmed: true, callerProof: ceremonyProof(CEREMONY_PURPOSES.recoverFreezeLedger, recoveryCeremonyDigest(cfg, "s27-g02rec-recovery-1", "replay attempt")) }));
    check("S27-REC-24", "G02-recovery", "replaying the same recovery operationId is refused (replay protection)", replay.threw, replay.threw ? replay.msg.slice(0, 160) : "did NOT throw");
    clearFreezeAuthorityVerifier();
  }

  /* ============ E — R25-4: reconcile has real production callers; no lock-in ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("prodcaller");
    const cfg = verifierFor(auth);
    const t = await freshDb("prodcaller");
    check("S27-REC-25", "R25-4", "no reconcile hook is installed before the verifier is registered", getFreezeAuthorityReconcileHook() === null, `hook=${getFreezeAuthorityReconcileHook() === null ? "null" : "present"}`);
    registerFreezeAuthorityVerifier(cfg);
    check("S27-REC-26", "R25-4", "registerFreezeAuthorityVerifier (strict) installs the reconcile hook — reconcile HAS a production caller", getFreezeAuthorityReconcileHook() !== null, `hook=${getFreezeAuthorityReconcileHook() === null ? "null" : "present"}`);
    await ceremony(t.client, cfg);
    await genuineEngage(t.db, "s27-prod-engage-1");
    // Lost acknowledgement again — but this time NO explicit reconcile
    // call is made: the release attempt itself must heal it.
    await q(t.client, "UPDATE freeze_transitions SET authority_receipt = NULL WHERE transition_id = 's27-prod-engage-1'");
    check("S27-REC-27", "R25-4", "setup: pending receipt exists (count 1) before the release attempt", (await countPendingFreezeReceipts(t.client as never)) === 1, `pending=${await countPendingFreezeReceipts(t.client as never)}`);
    const rel = await tryRelease(t.db, "s27-prod-release-1");
    const receiptBack = (await q(t.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 's27-prod-engage-1'"))[0]!.authority_receipt !== null;
    check("S27-REC-28", "R25-4", "PRODUCTION CALLER: release succeeds with NO explicit reconcile call — the release pre-flip healed the lost receipt, pending count now 0", rel.ok === true && receiptBack && (await countPendingFreezeReceipts(t.client as never)) === 0, `rel=${rel.ok} receiptBack=${receiptBack} pending=${await countPendingFreezeReceipts(t.client as never)}`);
    clearFreezeAuthorityVerifier();
    check("S27-REC-29", "R25-4", "clearing the verifier removes the reconcile hook", getFreezeAuthorityReconcileHook() === null, `hook=${getFreezeAuthorityReconcileHook() === null ? "null" : "present"}`);
  }

  /* ============ F — authority dead: reconcile holds, recovery refuses ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("dead");
    const cfg = verifierFor(auth);
    const t = await freshDb("dead");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t.client, cfg);
    await genuineEngage(t.db, "s27-dead2-engage-1");
    await q(t.client, "UPDATE freeze_transitions SET authority_receipt = NULL WHERE transition_id = 's27-dead2-engage-1'");
    auth.proc.kill();
    await Bun.sleep(300);
    const rec = await reconcileFreezeAuthority(t.client as never, cfg);
    const receiptStillNull = (await q(t.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 's27-dead2-engage-1'"))[0]!.authority_receipt === null;
    check("S27-REC-30", "dead-authority", "authority DEAD: reconcile leaves the row queued (stillPending 1, submitted 0, no dead letter, nothing stored)", rec.submitted === 0 && rec.recovered === 0 && rec.stillPending === 1 && rec.deadLetters.length === 0 && receiptStillNull, `${JSON.stringify(rec)} receiptNull=${receiptStillNull}`);
    const recovery = await recoverWedgedFreezeLedger(t.client as never, cfg, { operationId: "s27-dead2-recovery-1", reason: "recovery while authority dead", ownerConfirmed: true, callerProof: ceremonyProof(CEREMONY_PURPOSES.recoverFreezeLedger, recoveryCeremonyDigest(cfg, "s27-dead2-recovery-1", "recovery while authority dead")) });
    const untouched = (await count(t.client, "freeze_transitions", "WHERE transition_id = 's27-dead2-engage-1' AND result = 'accepted'")) === 1;
    check("S27-REC-31", "dead-authority", "recovery with the authority DEAD refuses (ok false) and writes nothing — hold, never guess", recovery.ok === false && untouched && recovery.problems.length > 0, `${JSON.stringify(recovery)} untouched=${untouched}`);
    const relDead = await throwsWith(() => genuineRelease(t.db, "s27-dead2-release-1"));
    check("S27-REC-32", "dead-authority", "release with the authority DEAD is still refused (D-7 hold preserved)", relDead.threw, relDead.threw ? relDead.msg.slice(0, 160) : "release SUCCEEDED");
    clearFreezeAuthorityVerifier();
  }

  /* ============ G — R25-6 composition: laundering shapes still refused AFTER reconcile ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("r256");
    const cfg = verifierFor(auth);
    // G1: genuine release on top of a forgery, after reconcile.
    const t1 = await freshDb("r256a");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t1.client, cfg);
    await genuineEngage(t1.db, "s27-r256a-engage-1");
    await forgeRelease(t1.client, { scope: "global", prevVersion: 1, newVersion: 2, transitionId: "frz_forged_release" });
    await genuineEngage(t1.db, "s27-r256a-engage-2");
    await reconcileFreezeAuthority(t1.client as never, cfg);
    const rel1 = await throwsWith(() => genuineRelease(t1.db, "s27-r256a-release-2"));
    const raise1 = await throwsWith(() => call(t1.db, "applyRiskRaise", OWNER_HUMAN, {}));
    const leg1 = await verifyFreezeAuthorityInTx(t1.client as never, ["global", "forex", "meme"], cfg);
    check("S27-REC-33", "R25-6-after-reconcile", "genuine release on top of a forgery is STILL refused after reconcile; leg names the forged transition", rel1.threw && raise1.threw && (await riskPct(t1.client)) === 1.0 && leg1.some((p) => p.includes("frz_forged_release")), `relThrew=${rel1.threw} raiseThrew=${raise1.threw} leg=${leg1.join(" | ").slice(0, 200)}`);
    // G2: double burial, after reconcile.
    const t2 = await freshDb("r256b");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t2.client, cfg);
    await genuineEngage(t2.db, "s27-r256b-engage-1");
    await forgeRelease(t2.client, { scope: "global", prevVersion: 1, newVersion: 2, transitionId: "frz_forged_release" });
    await genuineEngage(t2.db, "s27-r256b-engage-2");
    await forgeRelease(t2.client, { scope: "global", prevVersion: 3, newVersion: 4, transitionId: "frz_forged_release_2" });
    await genuineEngage(t2.db, "s27-r256b-engage-3");
    const rec2 = await reconcileFreezeAuthority(t2.client as never, cfg);
    const rel2 = await throwsWith(() => genuineRelease(t2.db, "s27-r256b-release-3"));
    const raise2 = await throwsWith(() => call(t2.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S27-REC-34", "R25-6-after-reconcile", "double burial is STILL refused after reconcile (both forgeries dead-lettered, submitted 0)", rec2.submitted === 0 && rec2.deadLetters.length === 2 && rel2.threw && raise2.threw && (await riskPct(t2.client)) === 1.0, `${JSON.stringify(rec2)} relThrew=${rel2.threw} raiseThrew=${raise2.threw}`);
    // G3: receipt paste onto the forged middle transition, after reconcile.
    const t3 = await freshDb("r256c");
    registerFreezeAuthorityVerifier(cfg);
    await ceremony(t3.client, cfg);
    await genuineEngage(t3.db, "s27-r256c-engage-1");
    await forgeRelease(t3.client, { scope: "global", prevVersion: 1, newVersion: 2, transitionId: "frz_forged_release" });
    await genuineEngage(t3.db, "s27-r256c-engage-2");
    const genuineReceipt = String((await q(t3.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 's27-r256c-engage-1'"))[0]!.authority_receipt ?? "");
    await q(t3.client, "UPDATE freeze_transitions SET authority_receipt = ? WHERE transition_id = 'frz_forged_release'", [genuineReceipt]);
    await reconcileFreezeAuthority(t3.client as never, cfg);
    const rel3 = await throwsWith(() => genuineRelease(t3.db, "s27-r256c-release-2"));
    const raise3 = await throwsWith(() => call(t3.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S27-REC-35", "R25-6-after-reconcile", "pasted genuine receipt on the forged middle transition is STILL refused after reconcile (receipt bound to a different transition)", rel3.threw && raise3.threw && (await riskPct(t3.client)) === 1.0, `relThrew=${rel3.threw} raiseThrew=${raise3.threw}`);
    clearFreezeAuthorityVerifier();
  }

  const failed = results.filter((r) => !r.pass);
  const passed = results.filter((r) => r.pass).length;
  console.log(`\nSECTION27-RECONCILE: ${passed}/${results.length} checks passed, ${failed.length} failed`);
  for (const f of failed) console.log(`  FAILED: ${f.id} ${f.title} — ${f.detail}`);
  try { writeFileSync(EVIDENCE, JSON.stringify({ generatedAtUtc: new Date().toISOString(), passed, failed: failed.length, total: results.length, results }, null, 2)); } catch { /* evidence write is best-effort */ }
  for (const p of PROCS) { try { p.kill(); } catch { /* already dead */ } }
  try { rmSync(TMP, { recursive: true, force: true }); } catch { /* best-effort */ }
  process.exit(failed.length > 0 ? 1 : 0);
}

await main();
