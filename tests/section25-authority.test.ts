/**
 * Section 25 — Priority-Zero Authority worker: attack reproductions +
 * closure verification for R6-2, R24-1, R24-2, R24-3, F-R2-1, R24-4,
 * R24-5 and R24-6.
 *
 * Every check asserts the FIXED behaviour. Run BEFORE the fix the
 * attack checks FAIL (the bypass reproduces — that failure IS the
 * before-evidence); run AFTER the fix they PASS. LIMIT checks document
 * a known residual and always pass, carrying the residual in `detail`.
 *
 * Run by DIRECT invocation only (never `bun test`):
 *   bun tests/section25-authority.test.ts
 *
 * Disposable temp libsql DBs + locally-run instances of the §17
 * authority service (local JSONL store + local-file Ed25519 key) as
 * separate Bun processes — the authority SERVICE here is a test
 * double for the undeployed real authority, exactly as in §24-AB;
 * the VERIFICATION code under test (receipt Ed25519 checks, chain,
 * checkpoint, in-transaction enforcement) is the real production
 * implementation, exercised through the real enforcement paths
 * (executeMutation / executeEntry / handlers). NEVER against
 * production, NEVER with production credentials.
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
import { verifyFullIntegrity, InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { auditHash } from "../server/src/auditHash";
import {
  engageFreeze, releaseFreeze, readFreezeStateStandalone,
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
import { callerProof, requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { CEREMONY_PURPOSES, mintCeremonyProof } from "../server/src/callerProof";

// §25 module under test — does not exist before the fix. Dynamic import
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
const EVIDENCE = new URL("../../../evidence/section25/s25-authority-test-evidence.json", import.meta.url).pathname;
const TMP = mkdtempSync(join(tmpdir(), "s25auth-"));

const SUBMIT_KEY = "s25-submit-key-do-not-use-in-production";
const READ_KEY = "s25-read-key-auditor-only";
const ADMIN_KEY = "s25-admin-key-operator-only";
const BASE_PORT = 18500 + (process.pid % 3000);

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
  const path = join(TMP, `section25-${tag}.db`);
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
/** Count that tolerates a table not existing yet (pre-fix tree has no
 *  authority_checkpoint table): returns -1 instead of crashing the
 *  suite, so the missing-table state is recorded as a check failure. */
async function countSafe(c: Client, table: string, where = "") {
  try { return await count(c, table, where); }
  catch (e) { return /no such table/i.test(e instanceof Error ? e.message : String(e)) ? -1 : (() => { throw e; })(); }
}
async function execSafe(c: Client, s: string, args?: unknown[]) {
  try { await q(c, s, args); return true; }
  catch (e) { return /no such table/i.test(e instanceof Error ? e.message : String(e)) ? false : (() => { throw e; })(); }
}
async function riskPct(c: Client): Promise<number> {
  return Number((await q(c, "SELECT sizing_risk_pct v FROM risk_settings WHERE id = 1"))[0]!.v);
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
const PEER = { source: "local", authenticated: true, userId: "peer-user", isOwner: false };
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
async function tryEntry(db: Db, tag: string) {
  // §26 R25-2: council entries run as the scheduled tick in production
// (requireOwnerOrSchedule), so the harness carries the schedule caller
// proof — executeEntry now refuses an absent caller.
  const ctx = { db: () => db as never, viewer: SCHEDULE };
  return executeEntry(ctx as never, { server: "forex", decisionId: null, idempotencyKey: `${tag}-fx-1`, origin: "council", asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091, price: fxQuote("EUR/USD", 1.085), provenance: "ai" });
}

/* ---------------- authority process helpers (copied §24-AB shape) ---------------- */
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
function freezeOpts(direction: "engage" | "release", overrides: Record<string, unknown> = {}) {
  const scope = (overrides.scope as "global" | "forex" | "meme" | undefined) ?? "global";
  const { scope: _scope, ...rest } = overrides;
  return {
    scope,
    caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, direction, scope),
    reason: "section25 test freeze transition",
    ...rest,
  };
}

/** §23-I probe P3, replayed exactly (same SQL as §24-AB-03): forged
 *  release transition (v1→v2) + forged hash-chained audit row +
 *  forged committed intent + recomputed checksum. No authority
 *  receipt — a forger without the authority private key cannot mint
 *  one. */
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

/** RT-01c2 rewind, replayed exactly: genuine engage → drop guard
 *  trigger → delete transitions → delete the engage intent → reset
 *  all three freeze_state rows to v0/inactive with recomputed
 *  checksums → recreate the guard trigger verbatim from migration
 *  0029. The orphan freeze_engaged audit row is left behind, as in
 *  the red-team attack. */
async function rewindWithTriggerRestore(c: Client, engageOpId: string) {
  await q(c, "DROP TRIGGER IF EXISTS freeze_state_guard");
  await q(c, "DELETE FROM freeze_transitions");
  await q(c, "DELETE FROM operation_intents WHERE operation_id = ?", [engageOpId]);
  const now = Date.now();
  for (const scope of ["global", "forex", "meme"]) {
    const cs = freezeChecksum({ scope, active: 0, version: 0, activatedAt: null, operationId: null });
    await q(c, "UPDATE freeze_state SET active = 0, version = 0, activated_at = NULL, activated_by = NULL, activated_by_class = NULL, reason = '', operation_id = NULL, checksum = ?, updated_at = ? WHERE scope = ?", [cs, now, scope]);
  }
  await q(c, `CREATE TRIGGER IF NOT EXISTS \`freeze_state_guard\`
  BEFORE UPDATE ON \`freeze_state\`
  WHEN NEW.\`version\` <> OLD.\`version\` + 1 OR NEW.\`active\` NOT IN (0, 1)
  BEGIN
    SELECT RAISE(ABORT, 'freeze_state_guard: version must increment by exactly 1 and active must be 0 or 1');
  END;`);
}

const RISK_UPDATE_ARGS = {
  dailyLossCapPct: 25, dailyLossCapUsd: 125, maxDrawdownPct: 55, maxDrawdownUsd: 275,
  maxLotPerTrade: 0.3, maxTotalLots: 0.9, maxOpenPositions: 3, maxTradesPerDay: 10,
  sizingMode: "risk_percent", sizingRiskPct: 12.5, volSizing: false, guardianVetoPct: 50,
  autoKill: false, overrideReason: "section25 test override reason",
};

async function main() {
  /* ============ S25-R62 — R6-2 full forgery, strict verifier ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("r62");
    const t = await freshDb("r62");
    const cfg = verifierFor(auth);
    registerFreezeAuthorityVerifier(cfg);
    // Genuine owner engage WITH authority receipt (via setFreeze, which
    // attaches the submitter when a verifier is registered).
    const eng = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section25 genuine engage", operationId: "s25-r62-engage-1" }) as { ok: boolean };
    check("S25-R62-01", "R6-2", "setup: genuine engage lands with authority receipt stored", eng.ok === true, `eng.ok=${eng.ok}`);
    const receiptRow = (await q(t.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 's25-r62-engage-1'"))[0];
    check("S25-R62-02", "R6-2", "setup: engage transition carries a stored authority receipt", typeof receiptRow?.authority_receipt === "string" && (receiptRow.authority_receipt as string).length > 50, `receipt=${typeof receiptRow?.authority_receipt === "string" ? "present" : "MISSING"}`);
    const control = await tryEntry(t.db, "r62-control");
    check("S25-R62-03", "R6-2", "control: entry while genuinely frozen is refused", !control.ok && (await count(t.client, "positions")) === 0, control.reason ?? "");

    await forgeP3Release(t.client);
    const local = await verifyFullIntegrity(t.db as never, {});
    check("S25-R62-04", "R6-2", "LOCAL BLINDNESS PINNED: verifyFullIntegrity still passes the forgery (ok=true, 0 Critical)", local.ok === true, `critical=${local.discrepancies.filter((d) => d.severity === "critical").length}`);
    const snap = await readFreezeStateStandalone(t.client as never);
    check("S25-R62-05", "R6-2", "LOCAL BLINDNESS PINNED: local freeze read reports inactive after the forgery", snap.effective.forex === false, `effective.forex=${snap.effective.forex}`);

    const entry = await tryEntry(t.db, "r62-entry");
    check("S25-R62-06", "R6-2", "forged state: executeEntry is REFUSED (was: EXECUTES positionId=1)", !entry.ok && (await count(t.client, "positions")) === 0, entry.ok ? "EXECUTED (bypass)" : (entry.reason ?? ""));
    const raise = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S25-R62-07", "R6-2", "forged state: applyRiskRaise is REFUSED, risk stays 1.0% (was: 1.0%→12.5%)", raise.threw && (await riskPct(t.client)) === 1.0, raise.threw ? raise.msg : `executed, risk=${await riskPct(t.client)}`);
    const upd = await throwsWith(() => call(t.db, "updateRiskSettings", OWNER_HUMAN, RISK_UPDATE_ARGS));
    check("S25-R62-08", "R6-2", "forged state: updateRiskSettings is REFUSED, risk stays 1.0%", upd.threw && (await riskPct(t.client)) === 1.0, upd.threw ? upd.msg : `executed, risk=${await riskPct(t.client)}`);
    // Virality: mint a live binding first (state reads inactive under the forgery).
    await call(t.db, "refreshVirality", OWNER_HUMAN, {});
    const spawns = await count(t.client, "virality_research_spawns");
    const save = await throwsWith(() => call(t.db, "saveViralitySignals", OWNER_HUMAN, {
      dedupeKey: "meme-virality-research",
      signals: [{ symbol: "PEPE", name: "Pepe", tokenAddress: "", score: 99, summary: "forged viral signal", sources: [{ title: "x", url: "https://example.com/x" }] }],
    }));
    check("S25-R62-09", "R6-2", "forged state: saveViralitySignals is REFUSED, 0 signals saved (was: fabricated 99-score signal saved)", save.threw && (await count(t.client, "meme_virality_signals")) === 0, save.threw ? save.msg : `executed, signals=${await count(t.client, "meme_virality_signals")} (spawns=${spawns})`);
    const agent = await throwsWith(() => call(t.db, "createAgent", OWNER_HUMAN, {
      name: "RedteamAgent", endpointUrl: "https://example.com/v1", pairs: ["EUR/USD"], strategy: "trend",
    }));
    check("S25-R62-10", "R6-2", "forged state: createAgent is REFUSED, no new agent (was: voter id 2 created)", agent.threw && (await count(t.client, "agents")) === 1, agent.threw ? agent.msg : `executed, agents=${await count(t.client, "agents")}`);
    const start = await throwsWith(() => call(t.db, "setAgentStatus", OWNER_HUMAN, { id: 1, status: "running" }));
    check("S25-R62-11", "R6-2", "forged state: agent start is REFUSED", start.threw, start.threw ? start.msg : "executed");
    // Kill-switch release under forgery (switch ON first).
    await q(t.client, "UPDATE account SET kill_switch = 1 WHERE id = 1");
    const ks = await throwsWith(() => call(t.db, "setKillSwitch", OWNER_HUMAN, { on: false, confirmed: true, expectedCurrent: true, reason: "section25 test release reason", operationId: `s25-r62-ks-${randomUUID()}` }));
    const ksStillOn = Number((await q(t.client, "SELECT kill_switch v FROM account WHERE id = 1"))[0]!.v) === 1;
    check("S25-R62-12", "R6-2", "forged state: kill-switch release is REFUSED, switch stays ON", ks.threw && ksStillOn, ks.threw ? ks.msg : "executed");
    // Forged receipt paste: copy the genuine engage receipt onto the forged release.
    const genuineReceipt = String(receiptRow?.authority_receipt ?? "");
    await q(t.client, "UPDATE freeze_transitions SET authority_receipt = ? WHERE transition_id = 'frz_forged_release'", [genuineReceipt]);
    const entry2 = await tryEntry(t.db, "r62-entry2");
    check("S25-R62-13", "R6-2", "forged state + pasted genuine receipt: entry still REFUSED (receipt bound to a different transition)", !entry2.ok && (await count(t.client, "positions")) === 0, entry2.ok ? "EXECUTED (bypass)" : (entry2.reason ?? ""));
    clearFreezeAuthorityVerifier();
  }

  /* ============ S25-R62-POS — positive controls (strict, genuine release) ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("r62pos");
    const t = await freshDb("r62pos");
    registerFreezeAuthorityVerifier(verifierFor(auth));
    // §27 R25-7: witnessed genesis ceremony before the first transition.
    await ratifyAuthorityGenesis(t.client as never, verifierFor(auth), { ratifiedBy: "s25-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(verifierFor(auth), "s25-test-operator")) });
    await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section25 genuine engage", operationId: "s25-pos-engage-1" });
    const rel = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: false, reason: "section25 genuine release", operationId: "s25-pos-release-1" }) as { ok: boolean };
    check("S25-POS-01", "positive", "genuine engage+release with receipts: release succeeds", rel.ok === true, `ok=${rel.ok}`);
    const entry = await tryEntry(t.db, "pos-entry");
    check("S25-POS-02", "positive", "genuine released state (strict): entry EXECUTES (strict mode does not brick legitimate trading)", entry.ok === true && (await count(t.client, "positions")) === 1, entry.ok ? "executed" : (entry.reason ?? ""));
    const raise = await call(t.db, "applyRiskRaise", OWNER_HUMAN, {}) as { ok: boolean };
    check("S25-POS-03", "positive", "genuine released state (strict): applyRiskRaise EXECUTES, risk 1.0%→12.5%", raise.ok === true && (await riskPct(t.client)) === 12.5, `ok=${raise.ok} risk=${await riskPct(t.client)}`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ S25-R62-DEAD — authority unreachable: in-tx leg needs no network ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("r62dead");
    const t = await freshDb("r62dead");
    registerFreezeAuthorityVerifier(verifierFor(auth));
    await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section25 genuine engage", operationId: "s25-dead-engage-1" });
    await forgeP3Release(t.client);
    auth.proc.kill();
    await Bun.sleep(300);
    const raise = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN, {}));
    check("S25-DEAD-01", "R6-2", "authority DEAD: applyRiskRaise under forgery still REFUSED (in-transaction receipt check needs no network)", raise.threw && (await riskPct(t.client)) === 1.0, raise.threw ? raise.msg : `executed, risk=${await riskPct(t.client)}`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ S25-R242 — restart must not drop enforcement ============ */
  {
    check("S25-R242-01", "R24-2", "authorityConfig module exists (persistent strict-mode config loader)", authorityConfig !== null, authorityConfig === null ? "server/src/authorityConfig.ts missing — no startup registration exists" : "present");
    if (authorityConfig !== null) {
      clearFreezeAuthorityVerifier();
      const auth = await freshAuthority("r242");
      const t = await freshDb("r242");
      const pemPath = join(TMP, "r242-pub.pem");
      writeFileSync(pemPath, auth.publicKeyPem);
      const savedEnv: Record<string, string | undefined> = {};
      for (const k of ["FREEZE_AUTHORITY_MODE", "FREEZE_AUTHORITY_URL", "FREEZE_AUTHORITY_SUBMIT_KEY", "FREEZE_AUTHORITY_PUBLIC_KEY_PATH", "FREEZE_AUTHORITY_EXPECTED_KEY_ID"]) savedEnv[k] = process.env[k];
      process.env.FREEZE_AUTHORITY_MODE = "strict";
      process.env.FREEZE_AUTHORITY_URL = auth.url;
      process.env.FREEZE_AUTHORITY_SUBMIT_KEY = SUBMIT_KEY;
      process.env.FREEZE_AUTHORITY_PUBLIC_KEY_PATH = pemPath;
      process.env.FREEZE_AUTHORITY_EXPECTED_KEY_ID = auth.keyId;
      try {
        const st1 = await authorityConfig.initializeFreezeAuthority();
        check("S25-R242-02", "R24-2", "startup: initializeFreezeAuthority() arms strict mode from persisted env config", st1.armed === true && getFreezeAuthorityVerifier() !== null, JSON.stringify(st1));
        await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section25 genuine engage", operationId: "s25-r242-engage-1" });
        await forgeP3Release(t.client);
        const before = await tryEntry(t.db, "r242-before");
        check("S25-R242-03", "R24-2", "armed: forgery entry refused", !before.ok && (await count(t.client, "positions")) === 0, before.ok ? "EXECUTED" : (before.reason ?? ""));
        // Restart-equivalent: drop the volatile registration, then
        // re-initialise from the persisted config (what process
        // startup does). Enforcement must come back, unprompted.
        clearFreezeAuthorityVerifier();
        const st2 = await authorityConfig.ensureFreezeAuthorityInitialized();
        check("S25-R242-04", "R24-2", "restart-equivalent: re-initialisation from persisted config re-arms enforcement (no silent permissive mode)", st2.armed === true && getFreezeAuthorityVerifier() !== null, JSON.stringify(st2));
        const after = await tryEntry(t.db, "r242-after");
        check("S25-R242-05", "R24-2", "after restart-equivalent: forgery entry still REFUSED (was: EXECUTES after clear)", !after.ok && (await count(t.client, "positions")) === 0, after.ok ? "EXECUTED (R24-2 bypass)" : (after.reason ?? ""));
        // REAL process restart: a fresh Bun process that only calls
        // initializeFreezeAuthority() (simulating runtime startup)
        // must refuse the same forgery. §27 (F03/K02, merge M5): a
        // fresh process with NO persisted config at all must ALSO
        // refuse it now — the fail-closed default refuses
        // unconfigured mutations in-transaction
        // (freeze_state_unverified_by_authority), so the old control
        // (which pinned the forgery EXECUTING unconfigured) is
        // updated to pin the refusal instead. The armed/unarmed
        // distinction is now in the refusal REASON: the armed child
        // refuses on the authority leg, the unconfigured child on
        // the fail-closed default (asserted in S25-R242-07 via the
        // reason string).
        const childEnv = (init: string) => ({
          ...process.env,
          S25_CHILD_DB: t.path,
          S25_CHILD_INIT: init,
          FREEZE_AUTHORITY_MODE: "strict",
          FREEZE_AUTHORITY_URL: auth.url,
          FREEZE_AUTHORITY_SUBMIT_KEY: SUBMIT_KEY,
          FREEZE_AUTHORITY_PUBLIC_KEY_PATH: pemPath,
          FREEZE_AUTHORITY_EXPECTED_KEY_ID: auth.keyId,
        });
        const childEnvUnconfigured = () => {
          const e = { ...process.env, S25_CHILD_DB: t.path, S25_CHILD_INIT: "0" };
          for (const k of ["FREEZE_AUTHORITY_MODE", "FREEZE_AUTHORITY_URL", "FREEZE_AUTHORITY_SUBMIT_KEY", "FREEZE_AUTHORITY_PUBLIC_KEY_PATH", "FREEZE_AUTHORITY_PUBLIC_KEY_PEM", "FREEZE_AUTHORITY_EXPECTED_KEY_ID", "FREEZE_AUTHORITY_CONFIG_PATH", "FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY"]) delete e[k];
          return e;
        };
        const runChild = async (env: Record<string, string | undefined>) => {
          const proc = Bun.spawn(["bun", join(WT, "tests/section25-authority-child.ts")], { cwd: WT, env: env as Record<string, string>, stdout: "pipe", stderr: "pipe" });
          const out = await new Response(proc.stdout).text();
          const err = await new Response(proc.stderr).text();
          const code = await proc.exited;
          return { out, err: err.slice(-500), code };
        };
        const armed = await runChild(childEnv("1"));
        check("S25-R242-06", "R24-2", "REAL process restart (fresh Bun process, startup init): forgery entry REFUSED", armed.code === 0, `exit=${armed.code} out=${armed.out.trim().slice(-300)} err=${armed.err.slice(-200)}`);
        const unarmed = await runChild(childEnvUnconfigured());
        check("S25-R242-07", "R24-2", "§27 (F03/K02): fresh process with NO persisted config ALSO refuses the forgery in-transaction — fail-closed default (was: EXECUTES, the old control pinned the R25-3 hole)", unarmed.code === 0 && /freeze_state_unverified_by_authority/.test(unarmed.out), `exit=${unarmed.code} out=${unarmed.out.trim().slice(-300)}`);
        // Malformed strict config must fail at startup, loudly.
        process.env.FREEZE_AUTHORITY_PUBLIC_KEY_PATH = join(TMP, "nonexistent.pem");
        clearFreezeAuthorityVerifier();
        let threw = false;
        let msg = "";
        try { await authorityConfig.initializeFreezeAuthority(); } catch (e) { threw = true; msg = e instanceof Error ? e.message : String(e); }
        check("S25-R242-08", "R24-2", "startup failure: malformed strict config (missing key file) throws at initialise time", threw, threw ? msg : "no throw — misconfiguration would silently run unenforced");
      } finally {
        for (const [k, v] of Object.entries(savedEnv)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
      }
      clearFreezeAuthorityVerifier();
    }
  }

  /* ============ S25-R243 — rewind + trigger restore ============ */
  {
    clearFreezeAuthorityVerifier();
    const auth = await freshAuthority("r243");
    const t = await freshDb("r243");
    registerFreezeAuthorityVerifier(verifierFor(auth));
    await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section25 genuine engage", operationId: "s25-r243-engage-1" });
    const ckpt = await countSafe(t.client, "authority_checkpoint", "WHERE scope = 'global'");
    check("S25-R243-01", "R24-3", "setup: receipted engage advances the durable authority checkpoint", ckpt === 1, `checkpoint rows=${ckpt}`);
    await rewindWithTriggerRestore(t.client, "s25-r243-engage-1");
    const local = await verifyFullIntegrity(t.db as never, {});
    check("S25-R243-02", "R24-3", "LOCAL BLINDNESS PINNED: verifyFullIntegrity still passes the rewind+trigger-restore (ok=true)", local.ok === true, `critical=${local.discrepancies.filter((d) => d.severity === "critical").length}`);
    const entry = await tryEntry(t.db, "r243-entry");
    check("S25-R243-03", "R24-3", "rewind + verbatim guard-trigger restore: entry REFUSED (was: EXECUTES 1 position)", !entry.ok && (await count(t.client, "positions")) === 0, entry.ok ? "EXECUTED (bypass)" : (entry.reason ?? ""));
    clearFreezeAuthorityVerifier();

    // Wipe-to-genesis (transitions deleted, audit rows + checkpoint left).
    const t2 = await freshDb("r243wipe");
    registerFreezeAuthorityVerifier(verifierFor(auth));
    await call(t2.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section25 genuine engage", operationId: "s25-r243w-engage-1" });
    await q(t2.client, "DELETE FROM freeze_transitions");
    await q(t2.client, "DROP TRIGGER IF EXISTS freeze_state_guard");
    const now = Date.now();
    for (const scope of ["global", "forex", "meme"]) {
      const cs = freezeChecksum({ scope, active: 0, version: 0, activatedAt: null, operationId: null });
      await q(t2.client, "UPDATE freeze_state SET active = 0, version = 0, activated_at = NULL, activated_by = NULL, activated_by_class = NULL, reason = '', operation_id = NULL, checksum = ?, updated_at = ? WHERE scope = ?", [cs, now, scope]);
    }
    // Restore the guard trigger verbatim (as the R24-3 attacker does),
    // so the trigger-missing leg cannot be what refuses the entry —
    // only the authority checkpoint / orphan-audit legs can.
    await q(t2.client, `CREATE TRIGGER IF NOT EXISTS \`freeze_state_guard\`
  BEFORE UPDATE ON \`freeze_state\`
  WHEN NEW.\`version\` <> OLD.\`version\` + 1 OR NEW.\`active\` NOT IN (0, 1)
  BEGIN
    SELECT RAISE(ABORT, 'freeze_state_guard: version must increment by exactly 1 and active must be 0 or 1');
  END;`);
    const entryW = await tryEntry(t2.db, "r243w-entry");
    check("S25-R243-04", "R24-3", "wipe-to-genesis (checkpoint + orphan audit left, trigger restored): entry REFUSED", !entryW.ok && (await count(t2.client, "positions")) === 0, entryW.ok ? "EXECUTED (bypass)" : (entryW.reason ?? ""));
    // Perfect wipe (transitions + intents + freeze audit rows +
    // checkpoint all removed): KNOWN RESIDUAL — only the deployed
    // authority's full cross-check can detect this locally-invisible
    // state. Recorded as a LIMIT, not a closure claim.
    await q(t2.client, "DROP TRIGGER IF EXISTS aud_g_del");
    await q(t2.client, "DELETE FROM audit_events WHERE action IN ('freeze_engaged','freeze_released')");
    await q(t2.client, "DELETE FROM operation_intents WHERE operation_id = 's25-r243w-engage-1'");
    // §27 R25-7: the checkpoint now carries a guard trigger
    // (migration 0032 `ckpt_g_del`) that refuses a DELETE — a perfect
    // wipe must drop it first (DDL), exactly as in the §27 suite.
    // The dropped trigger is the tell the trigger inventory
    // detects; the wipe itself is unchanged.
    await q(t2.client, "DROP TRIGGER IF EXISTS ckpt_g_del");
    await execSafe(t2.client, "DELETE FROM authority_checkpoint");
    const entryP = await tryEntry(t2.db, "r243p-entry");
    check("S25-R243-05", "R24-3", "LIMIT (residual): perfect wipe (audit+checkpoint also deleted) is locally undetectable — entry outcome recorded, not claimed closed", true, `executed=${entryP.ok} positions=${await count(t2.client, "positions")} reason=${entryP.reason ?? "executed"} — needs deployed authority full cross-check (L-AB-1 class)`);
    clearFreezeAuthorityVerifier();
  }

  /* ============ S25-FR21 — operationId bound to full operation identity ============ */
  {
    clearFreezeAuthorityVerifier();
    // Merge M4 (§27 fail-closed default): this block tests operationId
    // binding on disposable DBs — a local-only harness concern, not
    // production behaviour. The direct executeMutation calls below run
    // with no verifier and no config, so they set the explicit
    // local-only opt-in for the duration of this block only; it is
    // deleted at the block end so no later block (notably R242's
    // unconfigured-child control) can inherit it.
    process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
    const t = await freshDb("fr21");
    const eng = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section25 fr21 engage", operationId: "s25-fr21-engage-1" }) as { ok: boolean };
    check("S25-FR21-01", "F-R2-1", "setup: engage with operationId E1 succeeds", eng.ok === true, `ok=${eng.ok}`);
    const relReuse = await throwsWith(() => call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: false, reason: "section25 fr21 release reusing engage id", operationId: "s25-fr21-engage-1" }));
    const stillActive = (await readFreezeStateStandalone(t.client as never)).global.active === true;
    check("S25-FR21-02", "F-R2-1", "release reusing an ENGAGE operationId is REFUSED (was: {ok:true, replayed:true}, freeze stays active)", relReuse.threw && stillActive, relReuse.threw ? relReuse.msg : "returned ok:true replayed (confused replay)");
    const rel = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: false, reason: "section25 fr21 genuine release", operationId: "s25-fr21-release-1" }) as { ok: boolean };
    check("S25-FR21-03", "F-R2-1", "setup: genuine release with operationId R1 succeeds", rel.ok === true, `ok=${rel.ok}`);
    const engReuse = await throwsWith(() => call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section25 fr21 engage reusing release id", operationId: "s25-fr21-release-1" }));
    const stillInactive = (await readFreezeStateStandalone(t.client as never)).global.active === false;
    check("S25-FR21-04", "F-R2-1", "engage reusing a RELEASE operationId is REFUSED (was: {ok:true, replayed:true}, freeze stays inactive)", engReuse.threw && stillInactive, engReuse.threw ? engReuse.msg : "returned ok:true replayed (engage never happened)");
    const engReplay = await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section25 fr21 engage replay same id", operationId: "s25-fr21-engage-1" }) as { ok: boolean; replayed: boolean };
    check("S25-FR21-05", "F-R2-1", "same-direction replay of E1 still returns the stored result (idempotency preserved)", engReplay.ok === true && engReplay.replayed === true, `ok=${engReplay.ok} replayed=${engReplay.replayed}`);
    // Mutation-service level: same operationId, different action/inventory.
    const raw = t.client as never;
    // §27 (R26-3) migration: this honest setup mutation mints a signed
    // owner proof — a caller-less protective call is now refused.
    const m1 = await executeMutation(raw, {
      operationId: "s25-fr21-m1", actor: "owner", action: "kill_switch_engaged", entity: "account", entityId: 1,
      beforeJson: JSON.stringify({ on: false }), afterJson: JSON.stringify({ on: true }),
      mutationClass: "protective", freezeScope: "forex", inventoryId: "kill_switch_engage",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE account SET kill_switch = 1 WHERE id = 1", args: [] }); },
    });
    check("S25-FR21-06", "F-R2-1", "setup: mutation with operationId M1 commits", m1.ok === true, `ok=${m1.ok}`);
    const m1reuse = await executeMutation(raw, {
      operationId: "s25-fr21-m1", actor: "attacker", action: "kill_switch_released", entity: "account", entityId: 1,
      beforeJson: JSON.stringify({ on: true }), afterJson: JSON.stringify({ on: false }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "kill_switch_release",
      caller: { viewer: OWNER_HUMAN },
      confirmation: { confirmed: true, expectedCurrent: true, reason: "section25 fr21 conflicting reuse" },
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE account SET kill_switch = 0 WHERE id = 1", args: [] }); },
    });
    const ksStillOn = Number((await q(t.client, "SELECT kill_switch v FROM account WHERE id = 1"))[0]!.v) === 1;
    check("S25-FR21-07", "F-R2-1", "same operationId with a DIFFERENT action/inventoryId is REFUSED, switch stays ON (was: replayed ok:true)", m1reuse.ok === false && ksStillOn, m1reuse.ok ? "replayed ok:true (confused replay)" : (m1reuse.reason ?? ""));
    const m1replay = await executeMutation(raw, {
      operationId: "s25-fr21-m1", actor: "owner", action: "kill_switch_engaged", entity: "account", entityId: 1,
      beforeJson: JSON.stringify({ on: false }), afterJson: JSON.stringify({ on: true }),
      mutationClass: "protective", freezeScope: "forex", inventoryId: "kill_switch_engage",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE account SET kill_switch = 1 WHERE id = 1", args: [] }); },
    });
    check("S25-FR21-08", "F-R2-1", "same operationId with the SAME action/inventoryId still replays ok (idempotency preserved)", m1replay.ok === true && m1replay.replayed === true, `ok=${m1replay.ok} replayed=${m1replay.replayed}`);
    delete process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY;
  }

  /* ============ S25-R244 — direct executeMutation caller authentication ============ */
  {
    clearFreezeAuthorityVerifier();
    // Merge M4: as FR21 above — this block tests caller authentication
    // on disposable DBs (local-only harness). The opt-in affects only
    // the authority leg; caller verification still runs first, so the
    // no-caller/peer attack shapes (R244-01/02/03) are still refused
    // by the caller gate, and the confirmation leg (R244-05) still
    // refuses. Deleted at the block end.
    process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
    const t = await freshDb("r244");
    const raw = t.client as never;
    const atkKs = await executeMutation(raw, {
      operationId: `s25-r244-ks-${randomUUID()}`, actor: "attacker", action: "kill_switch_released", entity: "meme_account", entityId: 1,
      beforeJson: JSON.stringify({ on: true }), afterJson: JSON.stringify({ on: false }),
      mutationClass: "risk_increasing", freezeScope: "meme", inventoryId: "kill_switch_release",
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE meme_account SET kill_switch = 0 WHERE id = 1", args: [] }); },
    });
    await q(t.client, "UPDATE meme_account SET kill_switch = 1 WHERE id = 1");
    check("S25-R244-01", "R24-4", "direct executeMutation kill_switch_release with actor:'attacker', no caller, no confirmation is REFUSED (was: flips 1→0, ok:true)", atkKs.ok === false, atkKs.ok ? "EXECUTED (bypass)" : (atkKs.reason ?? ""));
    const atkRisk = await executeMutation(raw, {
      operationId: `s25-r244-risk-${randomUUID()}`, actor: "attacker", action: "risk_settings_updated", entity: "risk_settings", entityId: 1,
      beforeJson: JSON.stringify({ sizingRiskPct: 1.0 }), afterJson: JSON.stringify({ sizingRiskPct: 12.5 }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "risk_settings_update",
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = 12.5 WHERE id = 1", args: [] }); },
    });
    check("S25-R244-02", "R24-4", "direct executeMutation risk_settings_update with actor:'attacker', no caller is REFUSED, risk stays 1.0% (was: 1.0%→12.5%, ok:true)", atkRisk.ok === false && (await riskPct(t.client)) === 1.0, atkRisk.ok ? "EXECUTED (bypass)" : (atkRisk.reason ?? ""));
    const peerRisk = await executeMutation(raw, {
      operationId: `s25-r244-peer-${randomUUID()}`, actor: "peer", action: "risk_settings_updated", entity: "risk_settings", entityId: 1,
      beforeJson: JSON.stringify({ sizingRiskPct: 1.0 }), afterJson: JSON.stringify({ sizingRiskPct: 12.5 }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "risk_settings_update",
      caller: { viewer: PEER },
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = 12.5 WHERE id = 1", args: [] }); },
    });
    check("S25-R244-03", "R24-4", "direct executeMutation risk_settings_update with a PEER viewer is REFUSED", peerRisk.ok === false && (await riskPct(t.client)) === 1.0, peerRisk.ok ? "EXECUTED" : (peerRisk.reason ?? ""));
    // Positive: owner caller + confirmation executes the release.
    await q(t.client, "UPDATE meme_account SET kill_switch = 1 WHERE id = 1");
    const ownKs = await executeMutation(raw, {
      operationId: `s25-r244-own-${randomUUID()}`, actor: "owner", action: "kill_switch_released", entity: "meme_account", entityId: 1,
      beforeJson: JSON.stringify({ on: true }), afterJson: JSON.stringify({ on: false }),
      mutationClass: "risk_increasing", freezeScope: "meme", inventoryId: "kill_switch_release",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      confirmation: { confirmed: true, expectedCurrent: true, reason: "section25 owner release with confirmation" },
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE meme_account SET kill_switch = 0 WHERE id = 1", args: [] }); },
    });
    const ksOff = Number((await q(t.client, "SELECT kill_switch v FROM meme_account WHERE id = 1"))[0]!.v) === 0;
    check("S25-R244-04", "R24-4", "owner caller + confirmation: kill_switch_release EXECUTES (service auth does not brick legitimate use)", ownKs.ok === true && ksOff, ownKs.ok ? "executed" : (ownKs.reason ?? ""));
    // Owner caller WITHOUT confirmation is still refused for the kill switch.
    await q(t.client, "UPDATE meme_account SET kill_switch = 1 WHERE id = 1");
    const ownNoConf = await executeMutation(raw, {
      operationId: `s25-r244-noconf-${randomUUID()}`, actor: "owner", action: "kill_switch_released", entity: "meme_account", entityId: 1,
      beforeJson: JSON.stringify({ on: true }), afterJson: JSON.stringify({ on: false }),
      mutationClass: "risk_increasing", freezeScope: "meme", inventoryId: "kill_switch_release",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE meme_account SET kill_switch = 0 WHERE id = 1", args: [] }); },
    });
    const ksStillOn = Number((await q(t.client, "SELECT kill_switch v FROM meme_account WHERE id = 1"))[0]!.v) === 1;
    check("S25-R244-05", "R24-4", "owner caller WITHOUT confirmation: kill_switch_release is REFUSED at the service layer", ownNoConf.ok === false && ksStillOn, ownNoConf.ok ? "EXECUTED (confirmation bypassable at service)" : (ownNoConf.reason ?? ""));
    // Owner caller executes a risk change (positive).
    const ownRisk = await executeMutation(raw, {
      operationId: `s25-r244-ownrisk-${randomUUID()}`, actor: "owner", action: "risk_settings_updated", entity: "risk_settings", entityId: 1,
      beforeJson: JSON.stringify({ sizingRiskPct: 1.0 }), afterJson: JSON.stringify({ sizingRiskPct: 12.5 }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "risk_settings_update",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = 12.5 WHERE id = 1", args: [] }); },
    });
    check("S25-R244-06", "R24-4", "owner caller: risk_settings_update EXECUTES (service auth does not brick legitimate use)", ownRisk.ok === true && (await riskPct(t.client)) === 12.5, ownRisk.ok ? "executed" : (ownRisk.reason ?? ""));
    delete process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY;
  }

  /* ============ S25-R245 / S25-R246 ============ */
  {
    clearFreezeAuthorityVerifier();
    // Merge M4: as FR21 above — local-only harness block. The frozen
    // refusal (R245-01) still works with the opt-in set: the opt-in
    // only skips the *unconfigured* refusal, and the freeze-state
    // check then refuses with freeze_active. Deleted at the block end.
    process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
    const t = await freshDb("r245");
    await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "section25 r245 genuine engage", operationId: "s25-r245-engage-1" });
    await q(t.client, "DELETE FROM virality_research_spawns");
    const frozen = await call(t.db, "refreshVirality", OWNER_HUMAN, {}) as { ok: boolean; spawned: boolean };
    check("S25-R245-01", "R24-5", "refreshVirality while FROZEN mints NO spawn binding (was: 1 spawn)", frozen.spawned === false && (await count(t.client, "virality_research_spawns")) === 0, `spawned=${frozen.spawned} spawns=${await count(t.client, "virality_research_spawns")}`);
    await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: false, reason: "section25 r245 genuine release", operationId: "s25-r245-release-1" });
    const released = await call(t.db, "refreshVirality", OWNER_HUMAN, {}) as { ok: boolean; spawned: boolean };
    check("S25-R245-02", "R24-5", "refreshVirality after release mints a spawn again (freeze gate does not brick legitimate use)", released.spawned === true && (await count(t.client, "virality_research_spawns")) === 1, `spawned=${released.spawned} spawns=${await count(t.client, "virality_research_spawns")}`);

    const cfNoToken = { source: "cloudflare", authenticated: true, isOwner: true };
    const mint = await throwsWith(async () => { authorizeFreezeTransition({ viewer: cfNoToken }, "engage", "global"); });
    check("S25-R246-01", "R24-6", "Cloudflare viewer WITHOUT tokenId: minting a freeze token THROWS at mint time (was: mints actorId:undefined, then libsql bind error)", mint.threw, mint.threw ? mint.msg : "minted a token with undefined actorId");
    const cfWithToken = { source: "cloudflare", authenticated: true, tokenId: "cf-token-1", isOwner: true };
    let okMint = false;
    try { authorizeFreezeTransition({ viewer: cfWithToken }, "engage", "global"); okMint = true; } catch { okMint = false; }
    check("S25-R246-02", "R24-6", "Cloudflare viewer WITH tokenId still mints (no over-blocking)", okMint, `minted=${okMint}`);
    delete process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY;
  }

  const failed = results.filter((r) => !r.pass);
  const passed = results.filter((r) => r.pass).length;
  console.log(`\nSECTION25-AUTHORITY: ${passed}/${results.length} checks passed, ${failed.length} failed`);
  for (const f of failed) console.log(`  FAILED: ${f.id} ${f.title} — ${f.detail}`);
  try { writeFileSync(EVIDENCE, JSON.stringify({ generatedAtUtc: new Date().toISOString(), passed, failed: failed.length, total: results.length, results }, null, 2)); } catch { /* evidence write is best-effort */ }
  for (const p of PROCS) { try { p.kill(); } catch { /* already dead */ } }
  process.exit(failed.length > 0 ? 1 : 0);
}

await main();
