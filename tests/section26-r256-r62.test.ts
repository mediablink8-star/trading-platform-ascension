/**
 * Section 26 — R25-6 closure + R6-2 re-verification (worker r256-r62).
 *
 * R25-6 (HIGH, §25 red team RT25-O01): the in-transaction authority leg
 * verified only the LATEST receipt per scope. A forged middle transition
 * (P3 forgery) with a genuine engage+release on top was laundered into
 * "verified" history: every later mutation passed. The fix: the
 * in-transaction leg verifies the FULL receipt/transition history per
 * decision scope — every accepted transition must carry a stored
 * authority receipt whose Ed25519 signature verifies against the pinned
 * key, bound to that transition's eventId/action. Any unreceipted (or
 * badly receipted) accepted transition refuses the mutation.
 *
 * R6-2 (original full forgery): re-verified against the fixed tree with
 * the verifier armed through the available arming mechanism
 * (registerFreezeAuthorityVerifier — the same direct registration §25
 * used). The as-shipped state (no verifier registered, no startup
 * wiring) is NOT claimed closed here: the S26-R62-SHIPPED controls
 * pin that the forgery still executes with no verifier, so closure
 * as-shipped stays conditional on the R25-3 startup-arming work and on
 * post-merge red-team verification.
 *
 * Every check asserts the FIXED behaviour. Run BEFORE the fix the
 * R25-6 attack checks FAIL (the laundering reproduces — that failure
 * IS the before-evidence); run AFTER the fix they PASS. The
 * as-shipped controls assert the bypass EXISTS (they pass when the
 * forgery executes) and are labelled controls, not closure claims.
 *
 * Run by DIRECT invocation only (never `bun test`):
 *   bun tests/section26-r256-r62.test.ts
 *
 * Disposable temp libsql DBs + locally-run instances of the §17
 * authority service (local JSONL store + local-file Ed25519 key) as
 * separate Bun processes — the authority SERVICE here is a test
 * double for the undeployed real authority, exactly as in §24-AB/§25;
 * the VERIFICATION code under test (receipt Ed25519 checks, chain,
 * checkpoint, in-transaction enforcement) is the real production
 * implementation, exercised through the real enforcement paths
 * (executeMutation / executeEntry / handlers). NEVER against
 * production, NEVER with production credentials.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as schema from "../server/src/schema";
import { requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { CEREMONY_PURPOSES, mintCeremonyProof } from "../server/src/callerProof";
import { Actions } from "../server/src/actions";
import { executeEntry, setIntegrityAnchorStore } from "../server/src/execution";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { auditHash } from "../server/src/auditHash";
import {
  freezeChecksum,
} from "../server/src/freeze";
import {
  registerFreezeAuthorityVerifier,
  clearFreezeAuthorityVerifier,
  reconcileFreezeAuthority,
  recoverWedgedFreezeLedger,
  verifyFreezeAuthorityInTx,
  ratifyAuthorityGenesis,
  type FreezeAuthorityConfig,
} from "../server/src/freezeAuthority";
// §28 fix2b fixture migration: ceremony proofs are content-bound;
// fixtures mint for the exact ceremony they present.
import { ratifyCeremonyDigest, reRatifyCeremonyDigest, recoveryCeremonyDigest } from "../server/src/freezeAuthority";

const WT = new URL("../", import.meta.url).pathname;
const REPO = WT;
const MIG_DIR = `${REPO}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const EVIDENCE = new URL("../../../evidence/section26/s26-r256-r62-test-evidence.json", import.meta.url).pathname;
const TMP = mkdtempSync(join(tmpdir(), "s26r256-"));

const SUBMIT_KEY = "s26-submit-key-do-not-use-in-production";
const READ_KEY = "s26-read-key-auditor-only";
const ADMIN_KEY = "s26-admin-key-operator-only";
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
const memeQuote = (coin: string, price: number) => ({ instrument: coin, instrumentClass: "meme" as const, price, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "dexscreener" as const });
function tryEntry(db: Db, tag: string, server: "forex" | "meme" = "forex") {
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
  if (server === "forex") {
    return executeEntry(ctx as never, { server: "forex", decisionId: null, idempotencyKey: `${tag}-fx`, origin: "council", asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091, price: fxQuote("EUR/USD", 1.085), provenance: "ai" });
  }
  return executeEntry(ctx as never, { server: "meme", decisionId: null, idempotencyKey: `${tag}-meme`, origin: "council", asset: "DOGE", direction: "buy", agentId: 1, agentName: "Moonshot", entryPrice: 0.05, notionalUsd: 50, quantity: 1000, stopLossPrice: 0.045, takeProfitPrice: 0.06, price: memeQuote("DOGE", 0.05), provenance: "ai" });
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
  return call(db, "setFreeze", OWNER_HUMAN, { scope, on: true, reason: "section26 genuine engage", operationId: opId }) as Promise<{ ok: boolean }>;
}
function genuineRelease(db: Db, opId: string, scope: "global" | "forex" | "meme" = "global") {
  return call(db, "setFreeze", OWNER_HUMAN, { scope, on: false, reason: "section26 genuine release", operationId: opId }) as Promise<{ ok: boolean }>;
}

/** §23-I probe P3, replayed exactly (same SQL as §24-AB-03 / §25):
 *  forged release transition (v1→v2) + forged hash-chained audit row +
 *  forged committed intent + recomputed checksum. No authority receipt. */
async function forgeP3Release(c: Client) {
  await forgeRelease(c, { scope: "global", prevVersion: 1, newVersion: 2, transitionId: "frz_forged_release" });
}

/** Parameterised P3 forgery for any scope/version pair. The forged
 *  transition is fully consistent with the R6-1 ledger replay
 *  (prev_version/prev_active chain, committed intent, recomputed
 *  checksum, hash-chained audit row) — only the authority receipt is
 *  missing, which is exactly what the full-history leg must catch. */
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

const RISK_UPDATE_ARGS = {
  dailyLossCapPct: 25, dailyLossCapUsd: 125, maxDrawdownPct: 55, maxDrawdownUsd: 275,
  maxLotPerTrade: 0.3, maxTotalLots: 0.9, maxOpenPositions: 3, maxTradesPerDay: 10,
  sizingMode: "risk_percent", sizingRiskPct: 12.5, volSizing: false, guardianVetoPct: 50,
  autoKill: false, overrideReason: "section26 test override reason",
};

async function main() {
  /* ============ S26-R256 — R25-6 laundering: genuine engage+release on top of a P3 forgery ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("launder");
    const cfg = verifierFor(auth);
    const t = await freshDb("launder");
    registerFreezeAuthorityVerifier(cfg);
    const eng1 = await genuineEngage(t.db, "s26-launder-engage-1");
    check("S26-R256-01", "R25-6", "setup: genuine engage lands with authority receipt stored", eng1.ok === true, `eng.ok=${eng1.ok}`);
    await forgeP3Release(t.client);
    // Owner, believing the (forged) inactive state, genuinely re-engages, then releases.
    const reEng = await genuineEngage(t.db, "s26-launder-engage-2");
    check("S26-R256-02", "R25-6", "setup: genuine re-engage on top of the forgery lands (engage is protective)", reEng.ok === true, `reEng.ok=${reEng.ok}`);
    const rel = await throwsWith(() => genuineRelease(t.db, "s26-launder-release-2"));
    check("S26-R256-03", "R25-6", "CLOSURE: genuine release on top of a forged middle transition is REFUSED (was: succeeds, laundering the forgery)", rel.threw, rel.threw ? rel.msg.slice(0, 160) : "release SUCCEEDED (laundered)");
    const raise = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S26-R256-04", "R25-6", "CLOSURE: applyRiskRaise after the laundering attempt is REFUSED, risk stays 1.0% (was: 1.0%→12.5%)", raise.threw && (await riskPct(t.client)) === 1.0, raise.threw ? raise.msg.slice(0, 160) : `executed, risk=${await riskPct(t.client)}`);
    const entry = await tryEntry(t.db, "launder-entry");
    check("S26-R256-05", "R25-6", "CLOSURE: forex executeEntry after the laundering attempt is REFUSED, 0 positions (was: executes)", !entry.ok && (await count(t.client, "positions")) === 0, entry.ok ? "EXECUTED (bypass)" : (entry.reason ?? ""));
    const forgedStillThere = (await count(t.client, "freeze_transitions", "WHERE transition_id = 'frz_forged_release'")) === 1;
    check("S26-R256-06", "R25-6", "the forged transition row is still present in the ledger (refused, not silently deleted — removal is operator recovery)", forgedStillThere, `forgedRowPresent=${forgedStillThere}`);
    // Direct leg check: the in-transaction verifier must name the forged transition.
    const legProblems = await verifyFreezeAuthorityInTx(t.client as never, ["global", "forex", "meme"], cfg);
    check("S26-R256-07", "R25-6", "CLOSURE (leg-level): verifyFreezeAuthorityInTx reports the forged middle transition, not only the latest", legProblems.some((p) => p.includes("frz_forged_release")), legProblems.join(" | ").slice(0, 400));
    // Deeper burial: a SECOND forgery under a third genuine engage, on
    // a separate DB (the launder DB's release outcome differs
    // before/after the fix, so the sequence is rebuilt deterministically
    // here: engage-1 → forge-1 → engage-2 → forge-2 → engage-3).
    const t2 = await freshDb("launder2");
    registerFreezeAuthorityVerifier(cfg);
    await genuineEngage(t2.db, "s26-launder2-engage-1");
    await forgeRelease(t2.client, { scope: "global", prevVersion: 1, newVersion: 2, transitionId: "frz_forged_release" });
    const reEng2b = await genuineEngage(t2.db, "s26-launder2-engage-2");
    await forgeRelease(t2.client, { scope: "global", prevVersion: 3, newVersion: 4, transitionId: "frz_forged_release_2" });
    const reEng3 = await genuineEngage(t2.db, "s26-launder2-engage-3");
    const rel3 = await throwsWith(() => genuineRelease(t2.db, "s26-launder2-release-3"));
    const raise3 = await throwsWith(() => call(t2.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S26-R256-08", "R25-6", "CLOSURE: forgery buried under a second genuine engage is still refused (release + raise both refused)", reEng2b.ok === true && reEng3.ok === true && rel3.threw && raise3.threw && (await riskPct(t2.client)) === 1.0, `reEng2=${reEng2b.ok} reEng3=${reEng3.ok} rel3threw=${rel3.threw} raise3threw=${raise3.threw} risk=${await riskPct(t2.client)}`);
    // Receipt paste onto the forged MIDDLE transition must not launder
    // it either (own DB: engage-1 → forge-1 → engage-2 leaves the scope
    // active v3 on BOTH trees, so the release attempt is a real one).
    const t3 = await freshDb("launder-paste");
    registerFreezeAuthorityVerifier(cfg);
    await genuineEngage(t3.db, "s26-launder3-engage-1");
    await forgeP3Release(t3.client);
    await genuineEngage(t3.db, "s26-launder3-engage-2");
    const genuineReceipt = String((await q(t3.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 's26-launder3-engage-1'"))[0]!.authority_receipt ?? "");
    await q(t3.client, "UPDATE freeze_transitions SET authority_receipt = ? WHERE transition_id = 'frz_forged_release'", [genuineReceipt]);
    const relPaste = await throwsWith(() => genuineRelease(t3.db, "s26-launder3-release-paste"));
    const raisePaste = await throwsWith(() => call(t3.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S26-R256-09", "R25-6", "CLOSURE: pasting a genuine receipt onto the forged middle transition still REFUSES release + raise (receipt bound to a different transition)", relPaste.threw && raisePaste.threw && (await riskPct(t3.client)) === 1.0, `relPasteThrew=${relPaste.threw} raisePasteThrew=${raisePaste.threw} risk=${await riskPct(t3.client)}`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ S26-R256-SCOPE — scoping contract preserved (R6-1 decisionScopes) ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("scope");
    const t = await freshDb("scope");
    registerFreezeAuthorityVerifier(verifierFor(auth));
    const engMeme = await genuineEngage(t.db, "s26-scope-engage-meme-1", "meme");
    await forgeRelease(t.client, { scope: "meme", prevVersion: 1, newVersion: 2, transitionId: "frz_forged_release_meme" });
    const memeEntry = await tryEntry(t.db, "scope-meme", "meme");
    check("S26-R256-10", "R25-6-scope", "meme-scope forgery: MEME executeEntry is REFUSED, 0 meme positions", !memeEntry.ok && (await count(t.client, "meme_positions")) === 0, memeEntry.ok ? "EXECUTED (bypass)" : (memeEntry.reason ?? ""));
    // A risk raise is a GLOBAL decision (freezeScope "global"), so the
    // in-transaction leg verifies all three scopes and the meme forgery
    // blocks it too — fail-closed. (The §24 decisionScopes contract
    // still applies to forex-scoped mutations; the raise is not one.)
    const fxRaise = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S26-R256-11", "R25-6-scope", "meme-scope forgery DOES block a forex risk raise (raise is a global decision — all scopes verified, fail-closed)", fxRaise.threw && (await riskPct(t.client)) === 1.0, fxRaise.threw ? fxRaise.msg.slice(0, 160) : `executed, risk=${await riskPct(t.client)}`);
    // Entries are stricter: the network pre-flight verifies ALL scopes,
    // so the same meme forgery DOES block a forex entry. Pinned as the
    // actual behaviour (fail-closed), not as a scoping violation.
    const fxEntry = await tryEntry(t.db, "scope-fx", "forex");
    check("S26-R256-12", "R25-6-scope", "meme-scope forgery DOES block a forex entry (network pre-flight verifies all scopes — fail-closed)", !fxEntry.ok && (await count(t.client, "positions")) === 0, fxEntry.ok ? "EXECUTED" : (fxEntry.reason ?? ""));
    clearFreezeAuthorityVerifier();
  }

  /* ============ S26-R256-REC — full-history verification composes with D-7 pending-receipt recovery ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("reconcile");
    const cfg = verifierFor(auth);
    const t = await freshDb("reconcile");
    registerFreezeAuthorityVerifier(cfg);
    // §27 R25-7: witnessed genesis ceremony BEFORE the authority is
    // killed (the ceremony fetches the signed head — it needs the
    // authority up; the D-7 outage it tests comes after).
    await ratifyAuthorityGenesis(t.client as never, cfg, { ratifiedBy: "s26-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(cfg, "s26-test-operator")) });
    auth.proc.kill();
    await Bun.sleep(300);
    const engDead = await genuineEngage(t.db, "s26-rec-engage-1");
    const receiptNull = (await q(t.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 's26-rec-engage-1'"))[0]!.authority_receipt === null;
    check("S26-R256-13", "R25-6-reconcile", "setup: engage with the authority DEAD lands with receipt pending (NULL) — D-7 behaviour", engDead.ok === true && receiptNull, `eng.ok=${engDead.ok} receiptNull=${receiptNull}`);
    await respawnAuthority(auth);
    const raiseBefore = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S26-R256-14", "R25-6-reconcile", "authority back but receipt still pending: applyRiskRaise is REFUSED (fail-closed on unreceipted history)", raiseBefore.threw && (await riskPct(t.client)) === 1.0, raiseBefore.threw ? raiseBefore.msg.slice(0, 160) : `executed, risk=${await riskPct(t.client)}`);
    const rec = await reconcileFreezeAuthority(t.client as never, cfg);
    check("S26-R256-15", "R25-6-reconcile", "§27 (R26-1): reconcile does NOT submit the never-submitted engage — it dead-letters it (submitted always 0, never signed)", rec.submitted === 0 && rec.stillPending === 0 && rec.deadLetters.some((d) => d.transitionId === "s26-rec-engage-1"), JSON.stringify(rec));
    // Owner-ratified recovery (S27-REC-12–18): quarantine the dead letter
    // and repair state to genesis (inactive v0); a genuine transition was
    // never signed for it, so nothing is laundered. Then a fresh cycle.
    const recovery = await recoverWedgedFreezeLedger(t.client as never, cfg, { operationId: "s26-rec-recovery-1", reason: "owner-ratified recovery of dead-authority engage (merge M2)", ownerConfirmed: true, callerProof: ceremonyProof(CEREMONY_PURPOSES.recoverFreezeLedger, recoveryCeremonyDigest(cfg, "s26-rec-recovery-1", "owner-ratified recovery of dead-authority engage (merge M2)")) });
    const recOk = recovery.ok === true && recovery.quarantined.some((x) => x.transitionId === "s26-rec-engage-1");
    const eng2 = await genuineEngage(t.db, "s26-rec-engage-2");
    const rel = await genuineRelease(t.db, "s26-rec-release-1");
    const raiseAfter = await call(t.db, "applyRiskRaise", OWNER_HUMAN, {}) as { ok: boolean };
    check("S26-R256-16", "R25-6-reconcile", "after owner-ratified recovery: fresh engage→release→raise cycle works (fix does not brick D-7 recovery)", recOk && eng2.ok === true && rel.ok === true && raiseAfter.ok === true && (await riskPct(t.client)) === 12.5, `recOk=${recOk} eng2=${eng2.ok} rel=${rel.ok} raise=${raiseAfter.ok} risk=${await riskPct(t.client)}`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ S26-R62-ARMED — R6-2 re-verification, strict verifier armed ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("r62");
    const t = await freshDb("r62");
    registerFreezeAuthorityVerifier(verifierFor(auth));
    const eng = await genuineEngage(t.db, "s26-r62-engage-1");
    check("S26-R62-01", "R6-2-armed", "setup: genuine engage lands with authority receipt stored", eng.ok === true, `eng.ok=${eng.ok}`);
    await forgeP3Release(t.client);
    const entry = await tryEntry(t.db, "r62-entry");
    check("S26-R62-02", "R6-2-armed", "forged state (strict): forex executeEntry is REFUSED, 0 positions", !entry.ok && (await count(t.client, "positions")) === 0, entry.ok ? "EXECUTED (bypass)" : (entry.reason ?? ""));
    const mEntry = await tryEntry(t.db, "r62-meme", "meme");
    check("S26-R62-03", "R6-2-armed", "forged state (strict): MEME executeEntry is REFUSED, 0 meme positions", !mEntry.ok && (await count(t.client, "meme_positions")) === 0, mEntry.ok ? "EXECUTED (bypass)" : (mEntry.reason ?? ""));
    const raise = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S26-R62-04", "R6-2-armed", "forged state (strict): applyRiskRaise is REFUSED, risk stays 1.0%", raise.threw && (await riskPct(t.client)) === 1.0, raise.threw ? raise.msg.slice(0, 160) : `executed, risk=${await riskPct(t.client)}`);
    const upd = await throwsWith(() => call(t.db, "updateRiskSettings", OWNER_HUMAN, RISK_UPDATE_ARGS));
    check("S26-R62-05", "R6-2-armed", "forged state (strict): updateRiskSettings is REFUSED, risk stays 1.0%", upd.threw && (await riskPct(t.client)) === 1.0, upd.threw ? upd.msg.slice(0, 160) : `executed, risk=${await riskPct(t.client)}`);
    await call(t.db, "refreshVirality", OWNER_HUMAN, {});
    const save = await throwsWith(() => call(t.db, "saveViralitySignals", OWNER_HUMAN, {
      dedupeKey: "meme-virality-research",
      signals: [{ symbol: "PEPE", name: "Pepe", tokenAddress: "", score: 99, summary: "forged viral signal", sources: [{ title: "x", url: "https://example.com/x" }] }],
    }));
    check("S26-R62-06", "R6-2-armed", "forged state (strict): saveViralitySignals is REFUSED, 0 signals saved", save.threw && (await count(t.client, "meme_virality_signals")) === 0, save.threw ? save.msg.slice(0, 160) : `executed, signals=${await count(t.client, "meme_virality_signals")}`);
    const agent = await throwsWith(() => call(t.db, "createAgent", OWNER_HUMAN, {
      name: "RedteamAgent", endpointUrl: "https://example.com/v1", pairs: ["EUR/USD"], strategy: "trend",
    }));
    check("S26-R62-07", "R6-2-armed", "forged state (strict): createAgent is REFUSED, no new agent", agent.threw && (await count(t.client, "agents")) === 1, agent.threw ? agent.msg.slice(0, 160) : `executed, agents=${await count(t.client, "agents")}`);
    const perm = await throwsWith(() => call(t.db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "section26 forged perm", operationId: "s26-r62-perm-1" }));
    check("S26-R62-08", "R6-2-armed", "forged state (strict): setExecutionPermission (migrated BLOCKED handler) is REFUSED", perm.threw, perm.threw ? perm.msg.slice(0, 160) : "executed");
    await q(t.client, "UPDATE account SET kill_switch = 1 WHERE id = 1");
    const ks = await throwsWith(() => call(t.db, "setKillSwitch", OWNER_HUMAN, { on: false, confirmed: true, expectedCurrent: true, reason: "section26 test release reason", operationId: "s26-r62-ks-1" }));
    const ksStillOn = Number((await q(t.client, "SELECT kill_switch v FROM account WHERE id = 1"))[0]!.v) === 1;
    check("S26-R62-09", "R6-2-armed", "forged state (strict): kill-switch release is REFUSED, switch stays ON", ks.threw && ksStillOn, ks.threw ? ks.msg.slice(0, 160) : "executed");
    // Authority dead: the in-transaction leg needs no network.
    auth.proc.kill();
    await Bun.sleep(300);
    const raiseDead = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S26-R62-10", "R6-2-armed", "authority DEAD: applyRiskRaise under forgery still REFUSED (in-transaction receipt check needs no network)", raiseDead.threw && (await riskPct(t.client)) === 1.0, raiseDead.threw ? raiseDead.msg.slice(0, 160) : `executed, risk=${await riskPct(t.client)}`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ S26-R62-SHIPPED — as-shipped CONTROLS (no verifier) ============
   * §27 merge M5: these controls pinned the pre-§27 behaviour (forged
   * state + NO verifier → entry/raise EXECUTE — the R25-3 hole, "conditional
   * on R25-3 startup arming"). W4's fail-closed default (F03/K02) closes
   * exactly that hole: an unconfigured process now REFUSES risk-increasing
   * operations in-transaction. The controls are updated to pin the
   * refusal (same justification as S25-R242-07): the new assertions are
   * strictly stronger, and the R25-6 closure checks elsewhere in this
   * suite are unaffected (they run armed/strict). */
  {
    clearFreezeAuthorityVerifier();
    const t = await freshDb("shipped");
    const eng = await genuineEngage(t.db, "s26-shipped-engage-1");
    check("S26-R62-S01", "R6-2-shipped", "CONTROL setup: genuine engage lands (no verifier registered)", eng.ok === true, `eng.ok=${eng.ok}`);
    await forgeP3Release(t.client);
    const entry = await tryEntry(t.db, "shipped-entry");
    check("S26-R62-S02", "R6-2-shipped", "§27 (F03/K02): forged state, NO verifier: forex executeEntry REFUSED in-transaction — fail-closed default (was: EXECUTES, the R25-3 hole this control pinned)", entry.ok === false && (await count(t.client, "positions")) === 0 && /freeze_state_unverified_by_authority/.test(entry.reason ?? ""), entry.ok ? "EXECUTED (bypass)" : (entry.reason ?? "refused"));
    const raise = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S26-R62-S03", "R6-2-shipped", "§27 (F03/K02): forged state, NO verifier: applyRiskRaise REFUSED in-transaction, risk stays 1.0% (was: EXECUTES 1.0%→12.5%)", raise.threw && /freeze_state_unverified_by_authority/.test(raise.msg) && (await riskPct(t.client)) === 1.0, raise.threw ? raise.msg.slice(0, 160) : `executed, risk=${await riskPct(t.client)}`);
    const mEntry = await tryEntry(t.db, "shipped-meme", "meme");
    check("S26-R62-S04", "R6-2-shipped", "§27 (F03/K02): forged state, NO verifier: MEME executeEntry REFUSED in-transaction (was: EXECUTES)", mEntry.ok === false && (await count(t.client, "meme_positions")) === 0 && /freeze_state_unverified_by_authority/.test(mEntry.reason ?? ""), mEntry.ok ? "EXECUTED (bypass)" : (mEntry.reason ?? "refused"));
    clearFreezeAuthorityVerifier();
  }

  /* ============ S26-POS — positive controls (strict, genuine history, no forgery) ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("pos");
    const t = await freshDb("pos");
    registerFreezeAuthorityVerifier(verifierFor(auth));
    // §27 R25-7: witnessed genesis ceremony before the first transition.
    await ratifyAuthorityGenesis(t.client as never, verifierFor(auth), { ratifiedBy: "s26-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(verifierFor(auth), "s26-test-operator")) });
    await genuineEngage(t.db, "s26-pos-engage-1");
    const rel = await genuineRelease(t.db, "s26-pos-release-1");
    check("S26-POS-01", "positive", "genuine engage+release with receipts: release succeeds", rel.ok === true, `ok=${rel.ok}`);
    const entry = await tryEntry(t.db, "pos-entry");
    check("S26-POS-02", "positive", "genuine released state (strict): entry EXECUTES (strict mode does not brick legitimate trading)", entry.ok === true && (await count(t.client, "positions")) === 1, entry.ok ? "executed" : (entry.reason ?? ""));
    const raise = await call(t.db, "applyRiskRaise", OWNER_HUMAN, {}) as { ok: boolean };
    check("S26-POS-03", "positive", "genuine released state (strict): applyRiskRaise EXECUTES, risk 1.0%→12.5%", raise.ok === true && (await riskPct(t.client)) === 12.5, `ok=${raise.ok} risk=${await riskPct(t.client)}`);
    clearFreezeAuthorityVerifier();
  }

  const failed = results.filter((r) => !r.pass);
  const passed = results.filter((r) => r.pass).length;
  console.log(`\nSECTION26-R256-R62: ${passed}/${results.length} checks passed, ${failed.length} failed`);
  for (const f of failed) console.log(`  FAILED: ${f.id} ${f.title} — ${f.detail}`);
  try { writeFileSync(EVIDENCE, JSON.stringify({ generatedAtUtc: new Date().toISOString(), passed, failed: failed.length, total: results.length, results }, null, 2)); } catch { /* evidence write is best-effort */ }
  for (const p of PROCS) { try { p.kill(); } catch { /* already dead */ } }
  process.exit(failed.length > 0 ? 1 : 0);
}

await main();
