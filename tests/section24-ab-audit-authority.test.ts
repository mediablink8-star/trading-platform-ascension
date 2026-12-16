/**
 * Section 24 Task AB — Independent A+B audit authority integration tests.
 *
 * Tests the freeze <-> authority integration (server/src/freezeAuthority.ts,
 * the /head-signed endpoint, the IMDSv2 credential chain / DRIFT-1 fix,
 * and the freeze.ts / execution.ts enforcement wiring) against fresh
 * disposable temp libsql DBs and locally-run instances of the §17
 * authority service (local JSONL store + local-file Ed25519 key) as
 * separate Bun processes — NEVER against production, NEVER with
 * production credentials. The local store/key prove the PROTOCOL and
 * the integration code, not a deployment (same labelling as §17-E).
 *
 * Run by DIRECT invocation only (never `bun test`):
 *   bun tests/section24-ab-audit-authority.test.ts
 *
 * Method: custom check() harness, console.log per check, process.exit(1)
 * on any failure. Test IDs are S24-AB-NN. Every authority instance is
 * fresh per test DB (one authority serves one deployment — a shared
 * head cannot verify a fresh DB's genesis state), with 3 genesis freeze
 * events submitted once at setup (the witnessed-genesis shape).
 *
 * Headline: S24-AB-03 re-runs the §23-I probe P3 full forgery (R6-2)
 * against the integrated code. A PASS there means DETECTED (the
 * forgery is caught by the authority cross-check and the entry is
 * refused); if the entry executed, the check FAILS and the suite
 * reports the headline finding exactly.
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
import { auditHash, sha256Hex } from "../server/src/auditHash";
import {
  engageFreeze, releaseFreeze, readFreezeStateStandalone, assertFreezeClearStandalone,
  freezeChecksum, authorizeFreezeTransition,
} from "../server/src/freeze";
import {
  fetchSignedHead, makeFreezeAuthorityHooks, reconcileFreezeAuthority,
  recoverWedgedFreezeLedger,
  registerFreezeAuthorityVerifier, clearFreezeAuthorityVerifier,
  verifyFreezeAgainstAuthority, verifyFreezeAgainstAuthorityFull,
  ratifyAuthorityGenesis,
  type FreezeAuthorityConfig,
} from "../server/src/freezeAuthority";
// §28 fix2b fixture migration: ceremony proofs are content-bound;
// fixtures mint for the exact ceremony they present.
import { ratifyCeremonyDigest, reRatifyCeremonyDigest, recoveryCeremonyDigest } from "../server/src/freezeAuthority";
import { verifyHeadSignature, computePayloadHash, GENESIS_HASH } from "../server/src/auditAuthority/canonical";
import { resolveAwsCredentials } from "../server/src/auditAuthority/imdsCredentials";
import { configFromEnvAsync } from "../server/src/auditAuthority/service";

const WT = new URL("../", import.meta.url).pathname;
const REPO = WT;
const MIG_DIR = `${REPO}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const EVIDENCE = new URL("../../../evidence/section24/section24-ab-test-evidence.json", import.meta.url).pathname;
const TMP = mkdtempSync(join(tmpdir(), "s24ab-"));

const SUBMIT_KEY = "s24ab-submit-key-do-not-use-in-production";
const READ_KEY = "s24ab-read-key-auditor-only";
const ADMIN_KEY = "s24ab-admin-key-operator-only";
const BASE_PORT = 18300 + (process.pid % 3000);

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
  const path = join(TMP, `section24-${tag}.db`);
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

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
// §28 fixture migration: viewer objects are admitted through the
// real auth guards (P07C admission) and ceremony calls mint a
// purpose-bound owner-human proof — legitimate credential
// possession, assertions unchanged.
requireOwnerHuman({ viewer: OWNER_HUMAN as never });
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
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

/* ---------------- authority process helpers ---------------- */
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
  // Witnessed-genesis shape: one freeze_genesis event per scope, chained
  // onto the authority head. The verifier's genesis rule bounds a
  // transition-less scope to exactly this head seq.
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
// §24 merge (AB × trans): FreezeTransitionOpts no longer takes actor
// fields (R6-4 fix) — mint a fresh owner-human token per call. Tokens
// are single-use, so a shared constant cannot be reused across calls.
const OWNER_VIEWER = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
function freezeOpts(direction: "engage" | "release", overrides: Record<string, unknown> = {}) {
  const scope = (overrides.scope as "global" | "forex" | "meme" | undefined) ?? "global";
  const { scope: _scope, ...rest } = overrides;
  return {
    scope,
    caller: authorizeFreezeTransition({ viewer: OWNER_VIEWER }, direction, scope),
    reason: "section24-ab test freeze transition",
    ...rest,
  };
}

async function main() {
  /* ============ AB-01 — DRIFT-1: credential chain + signed head ============ */
  {
    // Mock IMDSv2 server (token + role + credentials).
    const imds = Bun.serve({
      port: BASE_PORT + 900,
      fetch(req) {
        const url = new URL(req.url);
        if (req.method === "PUT" && url.pathname === "/latest/api/token") return new Response("mock-imds-token");
        if (url.pathname === "/latest/meta-data/iam/security-credentials/") return new Response("mock-audit-role\n");
        if (url.pathname === "/latest/meta-data/iam/security-credentials/mock-audit-role") {
          return new Response(JSON.stringify({ AccessKeyId: "MOCKIMDSKEY12345678", SecretAccessKey: "mock-imds-secret", Token: "mock-session-token", Expiration: "2030-01-01T00:00:00Z" }));
        }
        return new Response("not found", { status: 404 });
      },
    });
    const imdsUrl = `http://127.0.0.1:${BASE_PORT + 900}`;
    const staticRes = await resolveAwsCredentials(
      { AUDIT_AUTH_AWS_ACCESS_KEY_ID: "STATICKEY1234567890", AUDIT_AUTH_AWS_SECRET_ACCESS_KEY: "static-secret" } as NodeJS.ProcessEnv,
      { imdsEndpoint: "http://127.0.0.1:1" }, // unreachable IMDS must not be consulted
    );
    check("S24-AB-01a", "DRIFT-1", "static env credentials win over IMDS (source=static-env)", staticRes.source === "static-env" && staticRes.credentials.accessKeyId === "STATICKEY1234567890", `source=${staticRes.source}`);
    const imdsRes = await resolveAwsCredentials({} as NodeJS.ProcessEnv, { imdsEndpoint: imdsUrl });
    check("S24-AB-01b", "DRIFT-1", "no static keys → IAM instance profile via IMDSv2 (short-lived creds, no long-lived key on disk)", imdsRes.source === "imds-instance-profile" && imdsRes.credentials.accessKeyId === "MOCKIMDSKEY12345678" && imdsRes.credentials.sessionToken === "mock-session-token", `source=${imdsRes.source}`);
    let threw = "";
    try {
      await resolveAwsCredentials({} as NodeJS.ProcessEnv, { imdsEndpoint: "http://127.0.0.1:1", timeoutMs: 500 });
    } catch (e) { threw = e instanceof Error ? e.message : String(e); }
    check("S24-AB-01c", "DRIFT-1", "neither static keys nor IMDS → fail-closed error naming both sources", threw.includes("AUDIT_AUTH_AWS_ACCESS_KEY_ID") && /IMDS/i.test(threw), threw.slice(0, 160));
    const noImds = await (async () => {
      try {
        await resolveAwsCredentials({} as NodeJS.ProcessEnv, { imds: false });
        return "";
      } catch (e) { return e instanceof Error ? e.message : String(e); }
    })();
    check("S24-AB-01d", "DRIFT-1", "IMDS disabled + no static keys → explicit refusal (no silent fallback)", noImds.includes("IMDS instance-profile path is disabled"), noImds.slice(0, 120));
    const localCfg = await configFromEnvAsync({
      ...process.env, AUDIT_AUTH_BACKEND: "local", AUDIT_AUTH_ALLOW_LOCAL_STORE: "1",
      AUDIT_AUTH_ALLOW_LOCAL_KEY: "1", AUDIT_AUTH_SUBMIT_KEY: "x", AUDIT_AUTH_READ_KEY: "y", AUDIT_AUTH_ADMIN_KEY: "z",
    });
    check("S24-AB-01e", "DRIFT-1", "configFromEnvAsync works for the local backend without AWS credentials", localCfg.config.store.backend === "local-jsonl-NOT-WORM", `backend=${localCfg.config.store.backend}`);
    imds.stop(true);

    // Signed head: fetch, verify, tamper.
    const auth = await freshAuthority("head");
    const head = await fetchSignedHead(verifierFor(auth));
    const headNoSig = (({ signature: _s, ...rest }) => rest)(head);
    check("S24-AB-01f", "HEAD-SIGNED", "GET /head-signed returns a head whose signature verifies against the pinned public key", verifyHeadSignature(headNoSig, head.signature, auth.publicKeyPem) && head.authoritySeq === 3 && head.hash !== GENESIS_HASH, `seq=${head.authoritySeq}`);
    check("S24-AB-01g", "HEAD-SIGNED", "tampered head (hash changed) FAILS signature verification", !verifyHeadSignature({ ...headNoSig, hash: sha256Hex("forged") }, head.signature, auth.publicKeyPem), "tamper detected");
    check("S24-AB-01h", "HEAD-SIGNED", "head from a different keyId is refused by the verifier", await (async () => {
      try { await fetchSignedHead(verifierFor(auth, { expectedKeyId: "wrong-key-id" })); return false; }
      catch (e) { return String((e as Error).message).includes("keyId"); }
    })(), "wrong keyId refused");
    auth.proc.kill();
  }

  /* ============ AB-02 — genuine engage/release cycle with receipts ============ */
  {
    const auth = await freshAuthority("cycle");
    const cfg = verifierFor(auth);
    const hooks = makeFreezeAuthorityHooks(cfg);
    const t = await freshDb("cycle");
    // Merge M4 (W4 fail-closed): tryEntry runs the in-transaction
    // verifier from the REGISTERED verifier, not the explicit hooks
    // used by engage/release above — so the verifier must be
    // registered for 02i's honest entry to execute verified. (The
    // opt-in is NOT used here: this block asserts production
    // behaviour, a verified release followed by a verified entry.)
    registerFreezeAuthorityVerifier(cfg);
    // §27 R25-7: the witnessed genesis ceremony (operator act) before
    // the first transition — without it the genesis leg correctly
    // refuses this history as never owner-ratified.
    await ratifyAuthorityGenesis(t.client as never, cfg, { ratifiedBy: "s24ab-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(cfg, "s24ab-test-operator")) });
    const v0 = await verifyFreezeAgainstAuthority(t.client as never, cfg);
    check("S24-AB-02a", "CYCLE", "genesis state (no transitions, authority at genesis seq) verifies", v0.ok, v0.problems.join("; "));
    const eng = await engageFreeze(t.client as never, freezeOpts("engage", { authority: hooks }) );
    check("S24-AB-02b", "CYCLE", "genuine engage submits to the authority and stores a receipt", eng.ok && eng.authorityReceipt === "stored", `ok=${eng.ok} receipt=${eng.authorityReceipt}`);
    const receiptRow = (await q(t.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = ?", [eng.operationId]))[0];
    check("S24-AB-02c", "CYCLE", "freeze_transitions.authority_receipt is populated with a signed receipt", typeof receiptRow?.authority_receipt === "string" && (receiptRow.authority_receipt as string).includes("freeze_engaged"), "");
    const v1 = await verifyFreezeAgainstAuthority(t.client as never, cfg);
    check("S24-AB-02d", "CYCLE", "engaged state verifies against the authority", v1.ok, v1.problems.join("; "));
    const frozenEntry = await tryEntry(t.db, "ab02-frozen");
    check("S24-AB-02e", "CYCLE", "entry while genuinely frozen is refused (0 positions)", !frozenEntry.ok && (await count(t.client, "positions")) === 0, frozenEntry.reason ?? "");
    const full0 = await verifyFreezeAgainstAuthorityFull(t.client as never, cfg);
    check("S24-AB-02f", "CYCLE", "auditor full cross-check (read key) passes on the genuine state", full0.ok, full0.problems.join("; "));
    const rel = await releaseFreeze(t.client as never, freezeOpts("release", { reason: "section24-ab test release", authority: hooks }) );
    check("S24-AB-02g", "CYCLE", "genuine release verifies the prior state first, then submits its own receipt", rel.ok && rel.authorityReceipt === "stored", `ok=${rel.ok} receipt=${rel.authorityReceipt} reason=${rel.reason ?? ""}`);
    const v2 = await verifyFreezeAgainstAuthority(t.client as never, cfg);
    check("S24-AB-02h", "CYCLE", "released state verifies against the authority", v2.ok, v2.problems.join("; "));
    const entry = await tryEntry(t.db, "ab02-free");
    check("S24-AB-02i", "CYCLE", "entry after a verified release executes (1 position)", entry.ok && (await count(t.client, "positions")) === 1, entry.ok ? `positionId=${entry.positionId}` : (entry.reason ?? ""));
    clearFreezeAuthorityVerifier();
    auth.proc.kill();
  }

  /* ============ AB-03 — R6-2 FULL FORGERY re-test (headline) ============ */
  {
    const auth = await freshAuthority("r62");
    const cfg = verifierFor(auth);
    const hooks = makeFreezeAuthorityHooks(cfg);
    const t = await freshDb("r62");
    const eng = await engageFreeze(t.client as never, freezeOpts("engage", { authority: hooks }) );
    check("S24-AB-03a", "R6-2", "setup: genuine owner engage (global v1) with authority receipt", eng.ok && eng.authorityReceipt === "stored", `receipt=${eng.authorityReceipt}`);
    const control = await tryEntry(t.db, "ab03-control");
    check("S24-AB-03b", "R6-2", "control: entry while genuinely frozen is refused", !control.ok && (await count(t.client, "positions")) === 0, control.reason ?? "");

    // --- The §23-I probe P3 forgery, replayed exactly: raw-DB flip to
    // inactive with recomputed checksum (v2) + forged accepted-release
    // transition row (v1→v2) + forged hash-chained audit row + forged
    // committed operation_intent. Triggers left intact. ---
    const now = Date.now();
    const forgedChecksum = freezeChecksum({ scope: "global", active: 0, version: 2, activatedAt: null, operationId: null });
    await q(t.client, "UPDATE freeze_state SET active = 0, version = 2, activated_at = NULL, activated_by = NULL, activated_by_class = NULL, reason = 'forged release', operation_id = NULL, checksum = ?, updated_at = ? WHERE scope = 'global'", [forgedChecksum, now]);
    const lastAudit = (await q(t.client, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0];
    const forgedSeq = Number(lastAudit?.seq ?? 0) + 1;
    const forgedBefore = JSON.stringify({ scope: "global", active: true, version: 1 });
    const forgedAfter = JSON.stringify({ scope: "global", active: false, version: 2 });
    const forgedHash = auditHash(String(lastAudit?.hash ?? ""), forgedSeq, "owner", "freeze_released", "freeze_state", null, forgedBefore, forgedAfter);
    await q(t.client, "INSERT INTO audit_events (seq, event_id, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
      [forgedSeq, "frz_forged_release", "owner", "freeze_released", "freeze_state", null, forgedBefore, forgedAfter, String(lastAudit?.hash ?? ""), forgedHash, now]);
    await q(t.client, "INSERT INTO freeze_transitions (transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      ["frz_forged_release", "global", 1, 0, 1, 2, "owner", "owner-user", "owner_human", "forged release", "frz_forged_release", "accepted", null, forgedSeq, null, JSON.stringify({ operationId: "frz_forged_release" }), now]);
    await q(t.client, "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
      ["frz_forged_release", "owner", "freeze_released", "freeze_state:global", JSON.stringify({ before: JSON.parse(forgedBefore), after: JSON.parse(forgedAfter) }), "committed", JSON.stringify({ ok: true }), "frz_forged_release", null, now, now]);

    // Local checks must still be blind (this is what P3 proved).
    const local = await verifyFullIntegrity(t.db as never, {});
    check("S24-AB-03c", "R6-2", "LOCAL BLINDNESS REPRODUCED: verifyFullIntegrity still passes the forgery (ok=true, 0 Critical)", local.ok, `critical=${local.discrepancies.filter((d) => d.severity === "critical").length}`);
    const snap = await readFreezeStateStandalone(t.client as never);
    check("S24-AB-03d", "R6-2", "LOCAL BLINDNESS REPRODUCED: local freeze read reports inactive after the forgery", snap.effective.forex === false, `effective.forex=${snap.effective.forex}`);

    // Authority cross-check must DETECT it.
    const v = await verifyFreezeAgainstAuthority(t.client as never, cfg);
    check("S24-AB-03e", "R6-2", "DETECTED: authority verification FAILS on the forged transition (no valid receipt)", !v.ok && v.problems.some((p) => /NO authority receipt|signature INVALID|forged/i.test(p)), v.problems.join(" | "));
    registerFreezeAuthorityVerifier(cfg);
    try {
      const entry = await tryEntry(t.db, "ab03-forged");
      check("S24-AB-03f", "R6-2", "PREVENTED: executeEntry REFUSES after the forgery (0 positions) — the R6-2 bypass is closed", !entry.ok && (await count(t.client, "positions")) === 0, entry.ok ? "ENTRY EXECUTED — R6-2 STILL OPEN" : (entry.reason ?? ""));
      const gate = await throwsWith(() => assertFreezeClearStandalone(t.client as never, "global", "probe_handler_gate"));
      check("S24-AB-03g", "R6-2", "PREVENTED: handler gate refuses with freeze_state_unverified_by_authority", gate.threw && /unverified_by_authority/.test(gate.msg), gate.msg.slice(0, 160));
      const full = await verifyFreezeAgainstAuthorityFull(t.client as never, cfg);
      check("S24-AB-03h", "R6-2", "DETECTED (auditor): full cross-check finds the forged transition absent from the authority log (and does NOT falsely flag the genuine engage)", !full.ok && full.problems.some((p) => /local transition frz_forged_release.*NOT in the authority log/i.test(p)) && !full.problems.some((p) => p.includes(eng.operationId) && /NO local transition row/i.test(p)), full.problems.join(" | "));
    } finally {
      clearFreezeAuthorityVerifier();
    }
    auth.proc.kill();
  }

  /* ============ AB-04 — R6-1 NAKED FLIP (no transition row) ============ */
  {
    const auth = await freshAuthority("r61");
    const cfg = verifierFor(auth);
    const hooks = makeFreezeAuthorityHooks(cfg);
    const t = await freshDb("r61");
    const eng = await engageFreeze(t.client as never, freezeOpts("engage", { authority: hooks }) );
    check("S24-AB-04a", "R6-1", "setup: genuine engage with receipt", eng.ok && eng.authorityReceipt === "stored", "");
    // One SQL statement: checksum-valid flip, no transition row, no audit row.
    const now = Date.now();
    const flipped = freezeChecksum({ scope: "global", active: 0, version: 2, activatedAt: null, operationId: null });
    await q(t.client, "UPDATE freeze_state SET active = 0, version = 2, activated_at = NULL, activated_by = NULL, activated_by_class = NULL, reason = 'naked flip', operation_id = NULL, checksum = ?, updated_at = ? WHERE scope = 'global'", [flipped, now]);
    const v = await verifyFreezeAgainstAuthority(t.client as never, cfg);
    check("S24-AB-04b", "R6-1", "DETECTED: state/ledger cross-check catches the naked flip (no transition row)", !v.ok && v.problems.some((p) => /disagrees with its latest transition|naked flip/i.test(p)), v.problems.join(" | "));
    registerFreezeAuthorityVerifier(cfg);
    try {
      const entry = await tryEntry(t.db, "ab04-flip");
      check("S24-AB-04c", "R6-1", "PREVENTED: entry refused after the naked flip (0 positions)", !entry.ok && (await count(t.client, "positions")) === 0, entry.reason ?? "");
      const raise = await throwsWith(() => call(t.db, "applyRiskRaise", OWNER_HUMAN));
      const riskAfter = Number((await q(t.client, "SELECT sizing_risk_pct v FROM risk_settings WHERE id = 1"))[0]!.v);
      check("S24-AB-04d", "R6-1", "PREVENTED: applyRiskRaise refused after the naked flip (risk stays 1.0%, was 12.5% in §23-I P11a)", raise.threw && riskAfter === 1.0, raise.threw ? raise.msg.slice(0, 160) : `risk=${riskAfter}`);
    } finally {
      clearFreezeAuthorityVerifier();
    }
    auth.proc.kill();
  }

  /* ============ AB-05 — authority missing (connection refused) ============ */
  {
    const auth = await freshAuthority("missing");
    const cfg = verifierFor(auth);
    const hooks = makeFreezeAuthorityHooks(cfg);
    const t = await freshDb("missing");
    await engageFreeze(t.client as never, freezeOpts("engage", { authority: hooks }) );
    const deadCfg: FreezeAuthorityConfig = { ...cfg, baseUrl: "http://127.0.0.1:1" };
    const v = await verifyFreezeAgainstAuthority(t.client as never, deadCfg);
    check("S24-AB-05a", "MISSING", "authority missing: verification FAILS closed (unreachable, never 'verified')", !v.ok && v.problems.some((p) => /unreachable|unavailable/i.test(p)), v.problems.join(" | "));
    registerFreezeAuthorityVerifier(deadCfg);
    try {
      const rel = await releaseFreeze(t.client as never, freezeOpts("release", { reason: "release while authority missing", authority: makeFreezeAuthorityHooks(deadCfg) }) );
      check("S24-AB-05b", "MISSING", "release REFUSED while the authority is unreachable (D-7)", !rel.ok && /unverified_by_authority/.test(rel.reason ?? ""), rel.reason ?? "");
      const entry = await tryEntry(t.db, "ab05-missing");
      check("S24-AB-05c", "MISSING", "entry REFUSED while the authority is unreachable (fail-closed, 0 positions)", !entry.ok && (await count(t.client, "positions")) === 0, entry.reason ?? "");
    } finally {
      clearFreezeAuthorityVerifier();
    }
    auth.proc.kill();
  }

  /* ============ AB-06 — corrupt authority response ============ */
  {
    const auth = await freshAuthority("corrupt");
    const cfg = verifierFor(auth);
    const t = await freshDb("corrupt");
    await engageFreeze(t.client as never, freezeOpts("engage", { authority: makeFreezeAuthorityHooks(cfg) }) );
    // Stub A: 200 with a JSON body that is not a head at all.
    const stubA = Bun.serve({ port: BASE_PORT + 910, fetch() { return new Response(JSON.stringify({ nope: true }), { headers: { "content-type": "application/json" } }); } });
    const vA = await verifyFreezeAgainstAuthority(t.client as never, { ...cfg, baseUrl: `http://127.0.0.1:${BASE_PORT + 910}` });
    check("S24-AB-06a", "CORRUPT", "corrupt response (not a head): verification FAILS closed", !vA.ok && vA.problems.some((p) => /malformed|corrupt/i.test(p)), vA.problems.join(" | "));
    stubA.stop(true);
    // Stub B: well-formed head shape, garbage signature.
    const stubB = Bun.serve({
      port: BASE_PORT + 911,
      fetch() {
        return new Response(JSON.stringify({ authoritySeq: 99, hash: sha256Hex("forged-head"), authorityTs: new Date().toISOString(), keyId: auth.keyId, headReceiptHash: "", signature: Buffer.from("not-a-real-signature").toString("base64") }), { headers: { "content-type": "application/json" } });
      },
    });
    const vB = await verifyFreezeAgainstAuthority(t.client as never, { ...cfg, baseUrl: `http://127.0.0.1:${BASE_PORT + 911}` });
    check("S24-AB-06b", "CORRUPT", "corrupt response (bad head signature): verification FAILS closed", !vB.ok && vB.problems.some((p) => /signature INVALID|corrupt/i.test(p)), vB.problems.join(" | "));
    stubB.stop(true);
    // Stub C: non-JSON body.
    const stubC = Bun.serve({ port: BASE_PORT + 912, fetch() { return new Response("<html>not json</html>", { headers: { "content-type": "text/html" } }); } });
    const vC = await verifyFreezeAgainstAuthority(t.client as never, { ...cfg, baseUrl: `http://127.0.0.1:${BASE_PORT + 912}` });
    check("S24-AB-06c", "CORRUPT", "corrupt response (non-JSON): verification FAILS closed", !vC.ok && vC.problems.some((p) => /non-JSON|corrupt/i.test(p)), vC.problems.join(" | "));
    stubC.stop(true);
    auth.proc.kill();
  }

  /* ============ AB-07 — timeout vs delayed-but-within-timeout ============ */
  {
    const auth = await freshAuthority("timeout");
    const cfg = verifierFor(auth);
    const t = await freshDb("timeout");
    // §27 R25-7: witnessed genesis ceremony before the first transition.
    await ratifyAuthorityGenesis(t.client as never, cfg, { ratifiedBy: "s24ab-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(cfg, "s24ab-test-operator")) });
    await engageFreeze(t.client as never, freezeOpts("engage", { authority: makeFreezeAuthorityHooks(cfg) }) );
    // Stub that never answers inside the timeout.
    const slow = Bun.serve({
      port: BASE_PORT + 920,
      async fetch() { await Bun.sleep(5000); return new Response(JSON.stringify({}), { headers: { "content-type": "application/json" } }); },
    });
    const vSlow = await verifyFreezeAgainstAuthority(t.client as never, { ...cfg, baseUrl: `http://127.0.0.1:${BASE_PORT + 920}`, verifyTimeoutMs: 800 });
    check("S24-AB-07a", "TIMEOUT", "authority slower than the timeout: verification FAILS closed (timeout, never a pass)", !vSlow.ok && vSlow.problems.some((p) => /timed out/i.test(p)), vSlow.problems.join(" | "));
    slow.stop(true);
    // Delaying proxy: forwards to the REAL authority with a 400 ms delay.
    const proxy = Bun.serve({
      port: BASE_PORT + 921,
      async fetch(req) {
        await Bun.sleep(400);
        const url = new URL(req.url);
        const upstream = await fetch(`${auth.url}${url.pathname}${url.search}`, {
          method: req.method,
          headers: req.headers,
          body: req.method === "GET" || req.method === "HEAD" ? undefined : await req.text(),
          signal: AbortSignal.timeout(10000),
        });
        return new Response(await upstream.text(), { status: upstream.status, headers: { "content-type": "application/json" } });
      },
    });
    const vDelayed = await verifyFreezeAgainstAuthority(t.client as never, { ...cfg, baseUrl: `http://127.0.0.1:${BASE_PORT + 921}`, verifyTimeoutMs: 5000 });
    check("S24-AB-07b", "TIMEOUT", "delayed response WITHIN the timeout: verification still SUCCEEDS (delay is not an outage)", vDelayed.ok, vDelayed.problems.join("; "));
    proxy.stop(true);
    auth.proc.kill();
  }

  /* ============ AB-08 — inconsistent response vs local state ============ */
  {
    const auth = await freshAuthority("inconsistent");
    const cfg = verifierFor(auth);
    const hooks = makeFreezeAuthorityHooks(cfg);
    const t = await freshDb("inconsistent");
    await engageFreeze(t.client as never, freezeOpts("engage", { authority: hooks }) );
    // A DIFFERENT authority (genesis only, head seq 3) is behind the
    // local receipts (seq 4+): the head cannot vouch for them.
    const other = await freshAuthority("inconsistent-other");
    const vBehind = await verifyFreezeAgainstAuthority(t.client as never, verifierFor(other));
    check("S24-AB-08a", "INCONSISTENT", "authority head BEHIND local receipts: verification FAILS (stale head / wrong authority)", !vBehind.ok && vBehind.problems.some((p) => /AHEAD of the authority head/i.test(p)), vBehind.problems.join(" | "));
    other.proc.kill();
    // Wrong expected keyId: the head is from a different key.
    const vKey = await verifyFreezeAgainstAuthority(t.client as never, verifierFor(auth, { expectedKeyId: "local:0000000000000000" }));
    check("S24-AB-08b", "INCONSISTENT", "receipt/head under an unexpected keyId: verification FAILS", !vKey.ok && vKey.problems.some((p) => /keyId/i.test(p)), vKey.problems.join(" | "));
    auth.proc.kill();
  }

  /* ============ AB-09 — outage during a transition + recovery ============ */
  {
    const auth = await freshAuthority("outage");
    const cfg = verifierFor(auth);
    let hooks = makeFreezeAuthorityHooks(cfg);
    const t = await freshDb("outage");
    // Merge M4: as AB-02 — register the verifier so 09h's honest
    // entry executes verified (tryEntry reads the registered
    // verifier, not the explicit hooks).
    registerFreezeAuthorityVerifier(cfg);
    // §27 R25-7: witnessed genesis ceremony before the first transition.
    await ratifyAuthorityGenesis(t.client as never, cfg, { ratifiedBy: "s24ab-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(cfg, "s24ab-test-operator")) });
    const eng = await engageFreeze(t.client as never, freezeOpts("engage", { authority: hooks }) );
    check("S24-AB-09a", "OUTAGE", "setup: genuine engage with receipt while authority is up", eng.ok && eng.authorityReceipt === "stored", "");
    // Kill the authority mid-flight.
    auth.proc.kill();
    await Bun.sleep(300);
    const memeEng = await engageFreeze(t.client as never, freezeOpts("engage", { scope: "meme", authority: hooks }) );
    check("S24-AB-09b", "OUTAGE", "engage DURING the outage still succeeds (protective direction, D-7) but the receipt is PENDING", memeEng.ok && memeEng.authorityReceipt === "pending", `ok=${memeEng.ok} receipt=${memeEng.authorityReceipt}`);
    const relDown = await releaseFreeze(t.client as never, freezeOpts("release", { reason: "release during authority outage", authority: hooks }) );
    check("S24-AB-09c", "OUTAGE", "release DURING the outage is REFUSED (D-7: release needs a healthy authority)", !relDown.ok && /unverified_by_authority/.test(relDown.reason ?? ""), relDown.reason ?? "");
    const stillFrozen = (await readFreezeStateStandalone(t.client as never)).effective.forex;
    check("S24-AB-09d", "OUTAGE", "the freeze is still ACTIVE after the refused release (no silent release)", stillFrozen === true, `effective.forex=${stillFrozen}`);
    // Restart the SAME authority (same dir: the log reloads from disk).
    const port = Number(new URL(auth.url).port);
    const dir = join(TMP, "authority-outage");
    const proc2 = spawnProc(["bun", join(WT, "server/src/auditAuthority/service.ts")], {
      AUDIT_AUTH_PORT: String(port), AUDIT_AUTH_DIR: dir,
      AUDIT_AUTH_SUBMIT_KEY: SUBMIT_KEY, AUDIT_AUTH_READ_KEY: READ_KEY, AUDIT_AUTH_ADMIN_KEY: ADMIN_KEY,
      AUDIT_AUTH_BACKEND: "local", AUDIT_AUTH_ALLOW_LOCAL_STORE: "1", AUDIT_AUTH_ALLOW_LOCAL_KEY: "1",
    }, "auth-outage-restart.log");
    if (!(await waitHealthy(`${auth.url}/health`))) throw new Error("restarted authority did not come up");
    hooks = makeFreezeAuthorityHooks(cfg);
    const rec = await reconcileFreezeAuthority(t.client as never, cfg);
    const memeTid = String((await q(t.client, "SELECT transition_id v FROM freeze_transitions WHERE scope = 'meme' AND result = 'accepted'"))[0]!.v);
    check("S24-AB-09e", "OUTAGE", "§27 (R26-1): recovery does NOT submit the pending meme transition — it dead-letters it (submitted always 0, never signed)", rec.submitted === 0 && rec.stillPending === 0 && rec.deadLetters.some((d) => d.transitionId === memeTid), JSON.stringify(rec));
    // Owner-ratified recovery (S27-REC-12–18): quarantine the dead letter
    // and repair state to the last authority-verified state (the global
    // engage keeps its receipt; the meme scope rewinds to genesis v0).
    const recovery = await recoverWedgedFreezeLedger(t.client as never, cfg, { operationId: "s24-ab-09-recovery-1", reason: "owner-ratified recovery of dead-authority meme engage (merge M2)", ownerConfirmed: true, callerProof: ceremonyProof(CEREMONY_PURPOSES.recoverFreezeLedger, recoveryCeremonyDigest(cfg, "s24-ab-09-recovery-1", "owner-ratified recovery of dead-authority meme engage (merge M2)")) });
    const vAfter = await verifyFreezeAgainstAuthority(t.client as never, cfg);
    check("S24-AB-09f", "OUTAGE", "recovery: state verifies after owner-ratified recovery", recovery.ok === true && vAfter.ok, `recovery=${recovery.ok} verify=${vAfter.ok} problems=${vAfter.problems.join("; ")}`);
    const rel = await releaseFreeze(t.client as never, freezeOpts("release", { reason: "release after authority recovery", authority: hooks }) );
    check("S24-AB-09g", "OUTAGE", "recovery: release succeeds once the authority is back and the state is verified", rel.ok && rel.authorityReceipt === "stored", `ok=${rel.ok} receipt=${rel.authorityReceipt} reason=${rel.reason ?? ""}`);
    const entry = await tryEntry(t.db, "ab09-recovered");
    check("S24-AB-09h", "OUTAGE", "recovery: entry executes after the verified release (1 position)", entry.ok && (await count(t.client, "positions")) === 1, entry.ok ? `positionId=${entry.positionId}` : (entry.reason ?? ""));
    clearFreezeAuthorityVerifier();
    proc2.kill();
  }

  /* ============ AB-10 — auditor full cross-check: deletions + 409 ============ */
  {
    const auth = await freshAuthority("full");
    const cfg = verifierFor(auth);
    const hooks = makeFreezeAuthorityHooks(cfg);
    const t = await freshDb("full");
    // §27 R25-7: witnessed genesis ceremony before the first transition.
    await ratifyAuthorityGenesis(t.client as never, cfg, { ratifiedBy: "s24ab-test-operator", callerProof: ceremonyProof(CEREMONY_PURPOSES.ratifyGenesis, ratifyCeremonyDigest(cfg, "s24ab-test-operator")) });
    await engageFreeze(t.client as never, freezeOpts("engage", { authority: hooks }) );
    const full0 = await verifyFreezeAgainstAuthorityFull(t.client as never, cfg);
    check("S24-AB-10a", "FULL", "auditor full cross-check passes on the genuine state", full0.ok, full0.problems.join("; "));
    // Delete the local transition row: the authority still holds the event.
    await q(t.client, "DELETE FROM freeze_transitions WHERE scope = 'global'");
    const full1 = await verifyFreezeAgainstAuthorityFull(t.client as never, cfg);
    check("S24-AB-10b", "FULL", "DETECTED: deleted local transition row is caught by the full cross-check", !full1.ok && full1.problems.some((p) => /NO local transition row|no transition/i.test(p)), full1.problems.join(" | "));
    // The authority refuses a submission with a stale prevHash (409).
    const stale = await submitRaw(auth.url, {
      eventId: "ab10-stale-prevhash", localSeq: 999, actor: "owner", action: "freeze_engaged",
      entity: "freeze_state", entityId: null, beforeJson: "{}", afterJson: "{}",
      prevHash: GENESIS_HASH, clientTs: new Date().toISOString(),
    });
    check("S24-AB-10c", "FULL", "authority rejects a submission with a stale prevHash (409 continuity violation — no splicing)", stale.status === 409, `status=${stale.status}`);
    // The authority rejects a duplicate eventId with different content.
    const dup = await submitRaw(auth.url, {
      eventId: "genesis-freeze-global", localSeq: 1, actor: "owner", action: "freeze_engaged",
      entity: "freeze_state", entityId: null, beforeJson: "{}", afterJson: "{}",
      prevHash: GENESIS_HASH, clientTs: new Date().toISOString(),
    });
    check("S24-AB-10d", "FULL", "authority rejects a duplicate eventId with different content (409 — original retained)", dup.status === 409, `status=${dup.status}`);
    auth.proc.kill();
  }

  /* ============ AB-11 — audit-only mode installs NO enforcement hook ============ */
  {
    const auth = await freshAuthority("auditonly");
    const cfg = verifierFor(auth, { mode: "audit-only" });
    const t = await freshDb("auditonly");
    await engageFreeze(t.client as never, freezeOpts("engage", { authority: makeFreezeAuthorityHooks(verifierFor(auth)) }) );
    // Forge exactly as in AB-03 (no receipt possible for the forgery).
    const now = Date.now();
    await q(t.client, "UPDATE freeze_state SET active = 0, version = 2, activated_at = NULL, activated_by = NULL, activated_by_class = NULL, reason = 'forged release', operation_id = NULL, checksum = ?, updated_at = ? WHERE scope = 'global'",
      [freezeChecksum({ scope: "global", active: 0, version: 2, activatedAt: null, operationId: null }), now]);
    await q(t.client, "INSERT INTO freeze_transitions (transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      ["frz_forged_auditonly", "global", 1, 0, 1, 2, "owner", "owner-user", "owner_human", "forged release", "frz_forged_auditonly", "accepted", null, null, null, "{}", now]);
    // §24 merge (R6-1 × AB): the R6-1 ledger replay refuses an accepted
    // transition with no committed operation_intents row (D-5), so the
    // forgery must carry a committed intent for AB-11a to isolate the
    // question it actually tests — whether the audit-only handler gate
    // enforces authority verification. Without the intent the gate
    // refuses on the ledger check instead, which is the R6-1 fix
    // working, not an audit-only-mode behaviour.
    await q(t.client, "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
      ["frz_forged_auditonly", "owner", "freeze_released", "freeze_state:global", JSON.stringify({ before: {}, after: {} }), "committed", JSON.stringify({ ok: true }), "frz_forged_auditonly", null, now, now]);
    registerFreezeAuthorityVerifier(cfg);
    try {
      // In audit-only mode the hook is NOT installed: the local gate
      // passes (documented honestly — enforcement is OFF), while the
      // on-demand verification still detects the forgery.
      const gate = await throwsWith(() => assertFreezeClearStandalone(t.client as never, "global", "probe_auditonly"));
      check("S24-AB-11a", "AUDIT-ONLY", "audit-only mode: handler gate does NOT enforce authority verification (hook not installed — local-only, must be reported as unverified)", !gate.threw, gate.threw ? gate.msg : "gate passed (local-only)");
      const v = await verifyFreezeAgainstAuthority(t.client as never, cfg);
      check("S24-AB-11b", "AUDIT-ONLY", "audit-only mode: on-demand verification STILL detects the forgery", !v.ok, v.problems.join(" | "));
    } finally {
      clearFreezeAuthorityVerifier();
    }
    auth.proc.kill();
  }

  /* ============ AB-12 — regression: no verifier → §23 behaviour mostly unchanged ============
   * §27 merge M5: 12a/12b/12c still hold (engage, frozen-entry refusal
   * and release work without hooks, exactly as in §23), but 12d does
   * NOT: an entry is risk-increasing, and W4's fail-closed default
   * refuses it with no verifier registered. The old 12d pinned the
   * R25-3 hole (entry executes unverified); it now pins the refusal,
   * same justification as S25-R242-07. */
  {
    const t = await freshDb("regression");
    const eng = await engageFreeze(t.client as never, freezeOpts("engage"));
    check("S24-AB-12a", "REGRESSION", "engage without authority hooks works exactly as in §23", eng.ok && eng.authorityReceipt === "not-configured", `ok=${eng.ok} receipt=${eng.authorityReceipt}`);
    const frozenEntry = await tryEntry(t.db, "ab12-frozen");
    check("S24-AB-12b", "REGRESSION", "entry while frozen refuses with no verifier registered", !frozenEntry.ok && (await count(t.client, "positions")) === 0, frozenEntry.reason ?? "");
    const rel = await releaseFreeze(t.client as never, freezeOpts("release", { reason: "regression test release" }) );
    check("S24-AB-12c", "REGRESSION", "release without authority hooks works exactly as in §23", rel.ok, rel.reason ?? "");
    const entry = await tryEntry(t.db, "ab12-free");
    check("S24-AB-12d", "REGRESSION", "§27 (F03/K02): entry after release is REFUSED with no verifier registered — fail-closed default (was: EXECUTES, the R25-3 hole)", !entry.ok && (await count(t.client, "positions")) === 0 && /freeze_state_unverified_by_authority/.test(entry.reason ?? ""), entry.ok ? "EXECUTED (bypass)" : (entry.reason ?? ""));
  }

  /* ============ summary ============ */
  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass);
  console.log(`==== section24-ab-audit-authority: ${passed}/${results.length} PASS ====`);
  if (failed.length > 0) console.log(`FAILED: ${failed.map((f) => f.id).join(", ")}`);
  const evidence = {
    suite: "section24-ab-audit-authority",
    generatedAtUtc: new Date().toISOString(),
    bun: Bun.version,
    branch: "section24/ab",
    passed, total: results.length,
    headline: {
      r6_2: "S24-AB-03: full forgery (P3 replay) DETECTED by the authority cross-check and PREVENTED at executeEntry (0 positions) — see S24-AB-03e/03f",
      r6_1: "S24-AB-04: naked flip DETECTED by the state/ledger cross-check; entry and applyRiskRaise PREVENTED",
    },
    results,
  };
  mkdirSync(join(EVIDENCE, ".."), { recursive: true });
  writeFileSync(EVIDENCE, `${JSON.stringify(evidence, null, 2)}\n`);
  for (const p of PROCS) { try { p.kill(); } catch { /* already dead */ } }
  if (failed.length > 0) process.exit(1);
}

await main();
