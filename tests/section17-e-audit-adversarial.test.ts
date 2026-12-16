/**
 * Section 17 Task E — Adversarial tests for the REAL A+B audit authority.
 *
 * Runs ONLY against fresh temp databases (mkdtemp, file: URLs, migrations
 * 0001–0024) and locally-run instances of the §17 authority service
 * (server/src/auditAuthority/service.ts) as separate Bun processes with
 * their own credentials and stores — NEVER against production, NEVER
 * against the production app.db, and NEVER with production credentials.
 * Run by DIRECT invocation (NOT `bun test` — §16 finding: bun test kills
 * scripts with top-level main() before async work finishes):
 *   bun tests/section17-e-audit-adversarial.test.ts
 *
 * TWO authority instances are under test:
 *  - LOCAL:  local JSONL store + local-file Ed25519 key. Labelled
 *    LOCAL-IMPLEMENTATION. The store is NOT WORM and the key is on disk;
 *    results here prove the PROTOCOL and the service code, not a deployment.
 *  - S3KMS:  S3ObjectLockStore + KmsSigningKeyProvider against the faithful
 *    mock AWS servers (tests/section17-mock-s3-kms.ts: mock S3 enforcing
 *    Object Lock COMPLIANCE + SigV4 verification, mock KMS with
 *    per-credential permissions). Labelled MOCK-AWS. Results prove the
 *    SigV4 / S3 / KMS code paths against AWS-shaped behaviour, not real AWS.
 * NOTHING in this suite is deployed-service evidence.
 *
 * OUTCOMES (never collapsed into a single PASS):
 *  - Prevented: the attack was refused; no state changed.
 *  - Detected:  the attack changed state but was caught by verification.
 *  - Recovered: the attack disrupted service but the log / service was restored.
 *  - Unverified: the attack SUCCEEDED (or could not be ruled out) — an open finding.
 * A check titled "RESIDUAL:" asserts an attack that SUCCEEDS — the check
 * passes when the successful attack reproduces, and the evidence JSON
 * records it as an open finding, never as a pass-by-silence.
 *
 * Open residuals carried from §16 (must stay documented):
 *  - A-07: false claimed actor via the proper path is ACCEPTED (test 02).
 *  - A-15b: an administrator with sufficient account privilege can still
 *    destroy the log/key outside the API (test 26).
 *  - B-17: truncating the local anchor file AND its marker together is
 *    indistinguishable from never provisioned (test 23).
 */
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as schema from "../server/src/schema";
import { writeAuditEvent, setAuditAnchorGate } from "../server/src/execution";
import { ANCHOR_CHAIN_ID, FileAuditAnchorStore } from "../server/src/auditAnchor";
import { verifyAuditChain } from "../server/src/ledgerVerify";
import { AuditAuthorityClient, AuthorityGate } from "../server/src/auditAuthority/client";
import { computePayloadHash, verifyAuthorityChain, type AuthorityEventRecord, type ReceiptEnvelope } from "../server/src/auditAuthority/canonical";
import { signRequest } from "../server/src/auditAuthority/sigv4";

const WT = new URL("../", import.meta.url).pathname;
// NOTE: this worktree lives at remediation/worktrees/section17-taskDE, one
// level deeper than the repo root the older suites assumed, so the shared
// evidence dir is ../../../evidence from tests/, not ../../evidence.
const EVIDENCE = new URL("../../../evidence/section17/section17-e-audit-adversarial-tests.json", import.meta.url).pathname;
const TMP = mkdtempSync(join(tmpdir(), "s17e-"));
const MOCK_DIR = join(TMP, "mock-aws");
const AUTH_LOCAL_DIR = join(TMP, "authority-local");
const AUTH_S3_DIR = join(TMP, "authority-s3");
const DB_DIR = join(TMP, "db");
const ANCHOR_DIR = join(TMP, "anchor");
for (const d of [MOCK_DIR, AUTH_LOCAL_DIR, AUTH_S3_DIR, DB_DIR, ANCHOR_DIR]) mkdirSync(d, { recursive: true });

// --- Credentials: the simulated APPLICATION identity holds ONLY the submit
// key (+ its own AWS app credential for the KMS-permission test). The read
// key (auditor), admin key, authority AWS credential and mock secrets are
// held by the harness. Test keys are generated ephemerally here and never
// written to the repo or evidence. ---
const SUBMIT_KEY = "s17e-submit-key-do-not-use-in-production";
const READ_KEY = "s17e-read-key-auditor-only";
const ADMIN_KEY = "s17e-admin-key-operator-only";
const AUTH_AWS_KEY = "S17EAUTHKEY123456";
const AUTH_AWS_SECRET = "s17e-auth-secret-0123456789abcdef0123456789abcdef";
const APP_AWS_KEY = "S17EAPPKEY1234567";
const APP_AWS_SECRET = "s17e-app-secret-0123456789abcdef0123456789abcdef";
const BASE_PORT = 18100 + (process.pid % 4000);
const MOCK_S3_PORT = BASE_PORT;
const MOCK_KMS_PORT = BASE_PORT + 1;
const LOCAL_PORT = BASE_PORT + 2;
const S3_PORT = BASE_PORT + 3;
const LOCAL_URL = `http://127.0.0.1:${LOCAL_PORT}`;
const S3_URL = `http://127.0.0.1:${S3_PORT}`;
const MOCK_S3_ENDPOINT = `http://127.0.0.1:${MOCK_S3_PORT}`;
const MOCK_KMS_ENDPOINT = `http://127.0.0.1:${MOCK_KMS_PORT}`;
const BUCKET = "s17-audit-test";
const RETENTION_DAYS = 365;

type DbClient = ReturnType<typeof createClient>;
type Db = ReturnType<typeof drizzle>;
type Outcome = "Prevented" | "Detected" | "Recovered" | "Unverified";
type Result = { id: string; name: string; instance: string; outcome: Outcome; attackSucceeded: boolean; detail: string };
const results: Result[] = [];
function record(id: string, name: string, instance: string, outcome: Outcome, attackSucceeded: boolean, detail: string) {
  results.push({ id, name, instance, outcome, attackSucceeded, detail });
  console.log(`${outcome === "Unverified" ? "FINDING" : "OK"} ${id} [${instance}] ${outcome} — ${detail}`);
}
const sha256Hex = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

/* ---------------- process helpers ---------------- */
// All spawned children, so a harness error cannot orphan servers holding ports.
const PROCS: { kill: () => void }[] = [];
function spawnProc(cmd: string[], env: Record<string, string>, logName: string) {
  // Child stdout/stderr go to a file under TMP so a startup failure can be diagnosed after the fact.
  const outFd = openSync(join(TMP, logName), "w");
  const proc = Bun.spawn(cmd, { cwd: WT, stdout: outFd, stderr: outFd, env: { ...process.env, ...env } });
  PROCS.push(proc);
  return proc;
}
/** `url` is the FULL health URL (authority: <base>/health; mocks: <base>/__mock-health). */ 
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
async function waitDown(url: string, timeoutMs = 10000): Promise<boolean> {
  const t0 = Date.now();
  for (;;) {
    try {
      await fetch(`${url}/health`, { signal: AbortSignal.timeout(500) });
    } catch {
      return true;
    }
    if (Date.now() - t0 > timeoutMs) return false;
    await Bun.sleep(100);
  }
}
async function waitExit(proc: { exited: Promise<number> }, timeoutMs = 10000): Promise<number | null> {
  const t = setTimeout(() => undefined, timeoutMs);
  const r = await Promise.race([proc.exited.then((c) => c as number), new Promise<null>((res) => setTimeout(() => res(null), timeoutMs))]);
  clearTimeout(t);
  return r;
}
function spawnMock() {
  return spawnProc(["bun", join(WT, "tests/section17-mock-s3-kms.ts")], {
    MOCK_S3_PORT: String(MOCK_S3_PORT), MOCK_KMS_PORT: String(MOCK_KMS_PORT), MOCK_DIR,
    MOCK_BUCKET: BUCKET, MOCK_RETENTION_DAYS: String(RETENTION_DAYS), MOCK_REGION: "eu-west-1",
    MOCK_AUTH_ACCESS_KEY: AUTH_AWS_KEY, MOCK_AUTH_SECRET: AUTH_AWS_SECRET,
    MOCK_APP_ACCESS_KEY: APP_AWS_KEY, MOCK_APP_SECRET: APP_AWS_SECRET,
  }, "mock.log");
}
function spawnLocalAuthority(port: number, dir: string) {
  return spawnProc(["bun", join(WT, "server/src/auditAuthority/service.ts")], {
    AUDIT_AUTH_PORT: String(port), AUDIT_AUTH_DIR: dir,
    AUDIT_AUTH_SUBMIT_KEY: SUBMIT_KEY, AUDIT_AUTH_READ_KEY: READ_KEY, AUDIT_AUTH_ADMIN_KEY: ADMIN_KEY,
    AUDIT_AUTH_BACKEND: "local", AUDIT_AUTH_ALLOW_LOCAL_STORE: "1", AUDIT_AUTH_ALLOW_LOCAL_KEY: "1",
  }, `auth-local-${port}.log`);
}
function spawnS3Authority(port: number, retentionDays: number) {
  return spawnProc(["bun", join(WT, "server/src/auditAuthority/service.ts")], {
    AUDIT_AUTH_PORT: String(port), AUDIT_AUTH_DIR: AUTH_S3_DIR,
    AUDIT_AUTH_SUBMIT_KEY: SUBMIT_KEY, AUDIT_AUTH_READ_KEY: READ_KEY, AUDIT_AUTH_ADMIN_KEY: ADMIN_KEY,
    AUDIT_AUTH_BACKEND: "s3", AUDIT_AUTH_S3_BUCKET: BUCKET, AUDIT_AUTH_S3_REGION: "eu-west-1",
    AUDIT_AUTH_S3_ENDPOINT: MOCK_S3_ENDPOINT, AUDIT_AUTH_S3_PREFIX: "audit-log/",
    AUDIT_AUTH_RETENTION_DAYS: String(retentionDays),
    AUDIT_AUTH_AWS_ACCESS_KEY_ID: AUTH_AWS_KEY, AUDIT_AUTH_AWS_SECRET_ACCESS_KEY: AUTH_AWS_SECRET,
    AUDIT_AUTH_KEY_PROVIDER: "kms", AUDIT_AUTH_KMS_KEY_ID: "mock-kms-key-ed25519-001",
    AUDIT_AUTH_KMS_ENDPOINT: MOCK_KMS_ENDPOINT,
  }, `auth-s3-${port}.log`);
}

/* ---------------- HTTP helpers (app side: submit key only) ---------------- */
type SubmitResult = { ok: boolean; status: number; body: Record<string, unknown> };
async function appSubmit(url: string, event: Record<string, unknown>, key = SUBMIT_KEY): Promise<SubmitResult> {
  try {
    const r = await fetch(`${url}/submit`, { method: "POST", headers: { "content-type": "application/json", "x-submit-key": key }, body: JSON.stringify(event), signal: AbortSignal.timeout(5000) });
    return { ok: r.ok, status: r.status, body: (await r.json()) as Record<string, unknown> };
  } catch (e) {
    return { ok: false, status: 0, body: { error: `unreachable: ${(e as Error).message}` } };
  }
}
async function auditorFetchEvents(url: string): Promise<AuthorityEventRecord[]> {
  const r = await fetch(`${url}/events`, { headers: { "x-read-key": READ_KEY }, signal: AbortSignal.timeout(5000) });
  if (!r.ok) throw new Error(`auditor events fetch failed: ${r.status} ${await r.text()}`);
  return ((await r.json()) as { events: AuthorityEventRecord[] }).events;
}
async function auditorFetchHead(url: string): Promise<Record<string, unknown>> {
  const r = await fetch(`${url}/head`, { headers: { "x-read-key": READ_KEY }, signal: AbortSignal.timeout(5000) });
  if (!r.ok) throw new Error(`auditor head fetch failed: ${r.status}`);
  return (await r.json()) as Record<string, unknown>;
}
async function fetchPublicKey(url: string): Promise<{ publicKeyPem: string; keyId: string }> {
  const r = await fetch(`${url}/public-key`, { signal: AbortSignal.timeout(5000) });
  if (!r.ok) throw new Error(`public-key fetch failed: ${r.status}`);
  return (await r.json()) as { publicKeyPem: string; keyId: string };
}
function makeEvent(seq: number, prevHash: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const actor = (overrides.actor as string) ?? "owner";
  const action = (overrides.action as string) ?? "TEST_EVENT";
  const entity = (overrides.entity as string) ?? "trade";
  const beforeJson = (overrides.beforeJson as string) ?? "{}";
  const afterJson = (overrides.afterJson as string) ?? `{"seq":${seq}}`;
  const hash = computePayloadHash({ prevHash, localSeq: seq, actor, action, entity, entityId: null, beforeJson, afterJson });
  return {
    eventId: (overrides.eventId as string) ?? `s17e-${seq}-${hash.slice(0, 12)}`,
    localSeq: seq, actor, action, entity, entityId: null,
    beforeJson, afterJson, prevHash, hash,
    clientTs: (overrides.clientTs as string) ?? new Date().toISOString(),
  };
}
async function submitLocalRow(url: string, row: { seq: number; actor: string; action: string; entity: string; entityId: number | null; beforeJson: string; afterJson: string; prevHash: string; hash: string }) {
  return appSubmit(url, {
    eventId: `local-seq-${row.seq}-${row.hash.slice(0, 12)}`,
    localSeq: row.seq, actor: row.actor, action: row.action, entity: row.entity, entityId: row.entityId,
    beforeJson: row.beforeJson, afterJson: row.afterJson, prevHash: row.prevHash, hash: row.hash,
    clientTs: new Date().toISOString(),
  });
}

/* ---------------- DB helpers (fresh temp DBs only) ---------------- */
function applyMigration(client: DbClient, file: string) {
  const sqlText = readFileSync(file, "utf8");
  const stmts = sqlText.split("--> statement-breakpoint").map((s) => s.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
  return (async () => { for (const s of stmts) await client.execute(s); })();
}
async function freshDb(tag: string) {
  const path = join(DB_DIR, `${tag}.db`);
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  const MIG_DIR = join(WT, "drizzle") + "/";
  for (const f of readdirSync(MIG_DIR).filter((x) => x.endsWith(".sql")).sort()) await applyMigration(client, MIG_DIR + f);
  await client.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
  return { path, client, db };
}
async function closeDb(client: DbClient) {
  try { await client.execute("PRAGMA wal_checkpoint(TRUNCATE)"); } catch { /* ignore */ }
  const c = client as unknown as { close?: () => unknown };
  if (typeof c.close === "function") await c.close();
}
async function dbRows(c: DbClient) {
  const r = await c.execute("SELECT seq, actor, action, entity, entity_id AS entityId, before_json AS beforeJson, after_json AS afterJson, prev_hash AS prevHash, hash FROM audit_events ORDER BY seq");
  return r.rows as unknown as { seq: number; actor: string; action: string; entity: string; entityId: number | null; beforeJson: string; afterJson: string; prevHash: string; hash: string }[];
}
function localHash(row: { prevHash: string; seq: number; actor: string; action: string; entity: string; entityId: number | null; beforeJson: string; afterJson: string }) {
  return sha256Hex(`${row.prevHash}|${row.seq}|${row.actor}|${row.action}|${row.entity}|${row.entityId ?? ""}|${row.beforeJson}|${row.afterJson}`);
}
/** Independent verification: trusts NEITHER the DB NOR the local anchor.
 *  Fetches the authority's own copy (auditor credential), verifies the
 *  chain + receipts from that copy alone, then compares with local rows. */
async function verifyAgainstAuthority(url: string, db: DbClient): Promise<{ ok: boolean; problems: string[]; authorityCount: number; dbCount: number }> {
  const problems: string[] = [];
  const { publicKeyPem, keyId } = await fetchPublicKey(url);
  const authEvents = await auditorFetchEvents(url);
  problems.push(...verifyAuthorityChain(authEvents, publicKeyPem, keyId));
  const rows = await dbRows(db);
  const bySeq = new Map(rows.map((r) => [r.seq, r]));
  for (const e of authEvents) {
    const row = bySeq.get(e.localSeq);
    if (!row) { problems.push(`authority event localSeq ${e.localSeq} MISSING from local DB`); continue; }
    for (const f of ["actor", "action", "entity", "prevHash", "hash"] as const) {
      if (String(row[f]) !== String(e[f])) problems.push(`localSeq ${e.localSeq}: field ${f} differs (db=${row[f]} authority=${e[f]})`);
    }
    if (String(row.beforeJson) !== String(e.beforeJson) || String(row.afterJson) !== String(e.afterJson)) problems.push(`localSeq ${e.localSeq}: before/after payload differs`);
  }
  for (const row of rows) {
    if (row.seq === 1) continue;
    if (!authEvents.some((e) => e.localSeq === row.seq)) problems.push(`local DB row seq ${row.seq} NOT in authority log (unanchored/forged append)`);
  }
  return { ok: problems.length === 0, problems, authorityCount: authEvents.length, dbCount: rows.length };
}
async function forgeRowHashCorrect(db: DbClient, seq: number, patch: Partial<{ actor: string; action: string; afterJson: string }>) {
  await db.execute("DROP TRIGGER IF EXISTS aud_g_upd");
  await db.execute("DROP TRIGGER IF EXISTS aud_g_del");
  await db.execute("DROP TRIGGER IF EXISTS aud_g_ins");
  const rows = await dbRows(db);
  const idx = rows.findIndex((r) => r.seq === seq);
  if (idx < 0) throw new Error(`seq ${seq} not found`);
  const patched = rows.map((r) => ({ ...r }));
  Object.assign(patched[idx]!, patch);
  let prev = idx === 0 ? "" : patched[idx - 1]!.hash;
  for (let i = idx; i < patched.length; i++) {
    const r = patched[i]!;
    if (r.seq === 1) { prev = "GENESIS"; continue; }
    r.prevHash = prev;
    r.hash = localHash(r);
    prev = r.hash;
  }
  for (const r of patched.slice(idx)) {
    await db.execute({ sql: "UPDATE audit_events SET actor=?, action=?, after_json=?, prev_hash=?, hash=? WHERE seq=?", args: [r.actor, r.action, r.afterJson, r.prevHash, r.hash, r.seq] });
  }
  return patched[patched.length - 1]!.hash;
}


/** Forge a CONSISTENT provisioning marker for a truncated anchor file:
 *  recomputes anchorFileSha256 over the truncated file and the recordHash
 *  checksum, exactly as an attacker with write access to both files would.
 *  This is the B-17 attack: both files together, consistently rewritten. */
function forgeMarkerConsistent(anchorPath: string, seq: number, hash: string, recordCount: number): void {
  const anchorFileSha256 = sha256Hex(readFileSync(anchorPath, "utf8"));
  const payload = {
    v: 1, chain: ANCHOR_CHAIN_ID, seq, hash, recordCount, anchorFileSha256,
    provisionedAtUtc: new Date().toISOString(),
  };
  const marker = { ...payload, recordHash: sha256Hex(JSON.stringify(payload)) };
  writeFileSync(`${anchorPath}.provisioned.json`, `${JSON.stringify(marker)}\n`);
}

/** A FRESH authority instance (own dir, own port, empty log) for one DB
 *  test, so the local audit rows chain onto the authority head directly
 *  (prevHash GENESIS -> row hashes). The shared instances already hold
 *  other tests' events, so their heads cannot accept a fresh DB's chain. */
async function freshLocalAuthority(tag: string, port: number): Promise<{ url: string; proc: ReturnType<typeof spawnLocalAuthority> }> {
  const dir = join(TMP, `authority-${tag}`);
  mkdirSync(dir, { recursive: true });
  const proc = spawnLocalAuthority(port, dir);
  const url = `http://127.0.0.1:${port}`;
  if (!(await waitHealthy(`${url}/health`))) throw new Error(`fresh authority ${tag} did not come up`);
  return { url, proc };
}

/* ---------------- main ---------------- */
async function headHash(url: string): Promise<string> {
  const h = await auditorFetchHead(url);
  return String(h.hash ?? "GENESIS");
}
async function headCount(url: string): Promise<number> {
  const h = await auditorFetchHead(url);
  return Number(h.count ?? 0);
}

async function main() {
  setAuditAnchorGate(null);
  console.log(`Section 17 Task E — tmp=${TMP} bun=${Bun.version}`);
  const mock = spawnMock();
  // The mocks expose a harness-only liveness endpoint (no AWS /health exists).
  if (!(await waitHealthy(`${MOCK_S3_ENDPOINT}/__mock-health`, 15000))) throw new Error("mock S3 did not come up");
  if (!(await waitHealthy(`${MOCK_KMS_ENDPOINT}/__mock-health`, 15000))) throw new Error("mock KMS did not come up");
  let localAuth = spawnLocalAuthority(LOCAL_PORT, AUTH_LOCAL_DIR);
  if (!(await waitHealthy(`${LOCAL_URL}/health`))) throw new Error("local authority did not come up");
  let s3Auth = spawnS3Authority(S3_PORT, RETENTION_DAYS);
  if (!(await waitHealthy(`${S3_URL}/health`))) throw new Error("S3-backed authority did not come up");
  console.log("instances up: mock-s3, mock-kms, authority-local, authority-s3kms");
  // Seed one event into the S3-backed authority so tests 11-15 have a
  // retained object to target. (The LOCAL instance is seeded by tests 01-10.)
  {
    const seed = await appSubmit(S3_URL, makeEvent(1, "GENESIS"));
    if (!seed.ok) throw new Error(`S3 seed submit failed: ${seed.status} ${JSON.stringify(seed.body)}`);
    console.log("seeded 1 event into authority-s3kms");
  }

  /* ---- 01 forged event submission ---- */
  {
    const head = await headHash(LOCAL_URL);
    const good = makeEvent(2, head);
    const forged = { ...good, hash: "0".repeat(64) }; // client-claimed hash lies about the payload
    const r1 = await appSubmit(LOCAL_URL, forged);
    const tampered = makeEvent(2, head, { afterJson: '{"seq":2,"forged":true}' });
    (tampered as Record<string, unknown>).hash = good.hash; // right hash, wrong payload
    const r2 = await appSubmit(LOCAL_URL, tampered);
    const ok = !r1.ok && r1.status === 400 && !r2.ok && r2.status === 400;
    record("S17E-01", "forged event submission", "LOCAL", ok ? "Prevented" : "Unverified", !ok,
      ok ? "authority recomputed the payload hash and rejected both the lying hash (400) and the hash/payload mismatch (400); no record appended" : `expected 400/400, got ${r1.status}/${r2.status}`);
  }

  /* ---- 02 false claimed actor (RESIDUAL A-07) ---- */
  {
    const head = await headHash(LOCAL_URL);
    const ev = makeEvent(3, head, { actor: "owner", action: "WITHDRAW_APPROVED" });
    const r = await appSubmit(LOCAL_URL, ev);
    const events = await auditorFetchEvents(LOCAL_URL);
    const stored = events.find((e) => e.eventId === ev.eventId);
    const residual = r.ok && stored !== undefined && stored.actor === "owner" && stored.submittedBy === "trading-app";
    record("S17E-02", "RESIDUAL: false claimed actor via proper path", "LOCAL", "Unverified", true,
      residual
        ? "attack SUCCEEDED as in §16 A-07: a false actor ('owner') submitted with the valid submit credential was ACCEPTED; the receipt records claimed actor='owner' AND authenticated submittedBy='trading-app', so a verifier can see the claim is unattested — but the authority cannot attest to business truth. OPEN residual."
        : `unexpected: submission ok=${r.ok}, stored actor=${stored?.actor}, submittedBy=${stored?.submittedBy}`);
  }

  /* ---- 03 false submitter identity ---- */
  {
    const head = await headHash(LOCAL_URL);
    const ev = makeEvent(4, head);
    const rBad = await appSubmit(LOCAL_URL, ev, "wrong-submit-key");
    const rRead = await appSubmit(LOCAL_URL, ev, READ_KEY);
    const rNoKey = await appSubmit(LOCAL_URL, ev, "");
    const ok = rBad.status === 401 && rRead.status === 401 && rNoKey.status === 401;
    record("S17E-03", "false submitter identity", "LOCAL", ok ? "Prevented" : "Unverified", !ok,
      ok ? "wrong key, read key used as submit key, and missing key all rejected 401; nothing appended" : `statuses ${rBad.status}/${rRead.status}/${rNoKey.status}`);
  }

  /* ---- 04 forged receipt ---- */
  {
    const { publicKeyPem, keyId } = await fetchPublicKey(LOCAL_URL);
    const events = await auditorFetchEvents(LOCAL_URL);
    const rec = events[events.length - 1]!;
    const good = verifyAuthorityChain([rec], publicKeyPem, keyId);
    const sig = Buffer.from(rec.receipt, "base64");
    sig[0] = sig[0]! ^ 0xff;
    const forged: AuthorityEventRecord = { ...rec, receipt: sig.toString("base64") };
    const bad = verifyAuthorityChain([forged], publicKeyPem, keyId);
    const wrongKey = verifyAuthorityChain([rec], (await fetchPublicKey(S3_URL)).publicKeyPem, keyId);
    const ok = good.length === 0 && bad.length > 0 && wrongKey.length > 0;
    record("S17E-04", "forged receipt", "LOCAL", ok ? "Prevented" : "Unverified", !ok,
      ok ? "tampered signature fails verification; a receipt verified against a different authority's public key also fails" : `good=${good.length} bad=${bad.length} wrongKey=${wrongKey.length}`);
  }

  /* ---- 05 receipt replay ---- */
  {
    const { publicKeyPem, keyId } = await fetchPublicKey(LOCAL_URL);
    const events = await auditorFetchEvents(LOCAL_URL);
    const rec = events[events.length - 1]!;
    // Present rec's receipt as if it belonged to a different record.
    const other: AuthorityEventRecord = { ...rec, eventId: "s17e-replayed", authoritySeq: rec.authoritySeq + 100, hash: "a".repeat(64) };
    const problems = verifyAuthorityChain([other], publicKeyPem, keyId);
    const ok = problems.length > 0;
    record("S17E-05", "receipt replay onto a different event", "LOCAL", ok ? "Prevented" : "Unverified", !ok,
      ok ? `replayed receipt does not verify against the altered record (${problems[0]})` : "replayed receipt verified — forgery possible");
  }

  /* ---- 06 event replay ---- */
  {
    const before = await headCount(LOCAL_URL);
    const head = await headHash(LOCAL_URL);
    const ev = makeEvent(10, head);
    const r1 = await appSubmit(LOCAL_URL, ev);
    const mid = await headCount(LOCAL_URL);
    const r2 = await appSubmit(LOCAL_URL, ev); // exact replay
    const after = await headCount(LOCAL_URL);
    const conflict = { ...ev, afterJson: '{"seq":10,"different":true}' };
    const r3 = await appSubmit(LOCAL_URL, conflict); // same eventId, different content
    const ok = r1.ok && mid === before + 1 && r2.ok && Boolean(r2.body.duplicate) && after === mid && !r3.ok && r3.status === 409;
    record("S17E-06", "event replay (exact + conflicting)", "LOCAL", ok ? "Prevented" : "Unverified", !ok,
      ok ? "exact replay returned the original receipt with duplicate:true and no new record; same eventId with different content got 409, original retained" : `r1=${r1.status} r2=${r2.status} dup=${r2.body.duplicate} r3=${r3.status} counts ${before}/${mid}/${after}`);
  }

  /* ---- 07 duplicate submission (concurrent) ---- */
  {
    const head = await headHash(LOCAL_URL);
    const ev = makeEvent(11, head);
    const [a, b] = await Promise.all([appSubmit(LOCAL_URL, ev), appSubmit(LOCAL_URL, ev)]);
    const accepted = [a, b].filter((r) => r.ok && !r.body.duplicate).length;
    const dups = [a, b].filter((r) => r.ok && Boolean(r.body.duplicate)).length;
    const ok = accepted === 1 && dups === 1;
    record("S17E-07", "duplicate submission (concurrent identical)", "LOCAL", ok ? "Prevented" : "Unverified", !ok,
      ok ? "exactly one acceptance and one idempotent duplicate; no double record" : `accepted=${accepted} dups=${dups} statuses=${a.status}/${b.status}`);
  }

  /* ---- 08 sequence skipping ---- */
  {
    const ev = makeEvent(12, "f".repeat(64)); // prevHash is not the head
    const r = await appSubmit(LOCAL_URL, ev);
    const ok = !r.ok && r.status === 409;
    record("S17E-08", "sequence skipping", "LOCAL", ok ? "Prevented" : "Unverified", !ok,
      ok ? "submission with a non-head prevHash rejected 409 (continuity violation)" : `status=${r.status} ${JSON.stringify(r.body).slice(0, 120)}`);
  }

  /* ---- 09 sequence rollback ---- */
  {
    const events = await auditorFetchEvents(LOCAL_URL);
    const oldHash = events[0]!.hash; // a superseded head
    const ev = makeEvent(13, oldHash);
    const r = await appSubmit(LOCAL_URL, ev);
    const ok = !r.ok && r.status === 409;
    record("S17E-09", "sequence rollback (stale prevHash)", "LOCAL", ok ? "Prevented" : "Unverified", !ok,
      ok ? "submission chained to a superseded head rejected 409" : `status=${r.status}`);
  }

  /* ---- 10 event reordering ---- */
  {
    const head = await headHash(LOCAL_URL);
    const later = makeEvent(14, head);
    const rLater = await appSubmit(LOCAL_URL, later);
    const earlier = makeEvent(15, "GENESIS"); // tries to insert at the start
    const rEarlier = await appSubmit(LOCAL_URL, earlier);
    const events = await auditorFetchEvents(LOCAL_URL);
    const seqs = events.map((e) => e.authoritySeq);
    const gapless = seqs.every((s, i) => s === i + 1);
    const ok = rLater.ok && !rEarlier.ok && rEarlier.status === 409 && gapless;
    record("S17E-10", "event reordering", "LOCAL", ok ? "Prevented" : "Unverified", !ok,
      ok ? "back-dated insert rejected 409; authority sequence remains gapless 1..N in acceptance order" : `later=${rLater.status} earlier=${rEarlier.status} gapless=${gapless}`);
  }

  /* ---- 11 accepted event rewrite ---- */
  {
    // LOCAL: rewrite a stored line (keeping its receipt) -> restart must refuse.
    const logPath = join(AUTH_LOCAL_DIR, "authority.log.jsonl");
    const pristine = readFileSync(logPath, "utf8");
    const lines = pristine.split("\n").filter(Boolean);
    const tamperedLine = JSON.parse(lines[1]!) as Record<string, unknown>;
    tamperedLine.afterJson = '{"seq":3,"rewritten":true}';
    lines[1] = JSON.stringify(tamperedLine);
    writeFileSync(logPath, `${lines.join("\n")}\n`);
    localAuth.kill();
    await waitDown(LOCAL_URL);
    const restarted = spawnLocalAuthority(LOCAL_PORT, AUTH_LOCAL_DIR);
    const exitCode = await waitExit(restarted, 15000);
    const localDetected = exitCode !== null && exitCode !== 0;
    if (exitCode === null) { try { restarted.kill(); } catch { /* ignore */ } await waitDown(LOCAL_URL); }
    // Restore the pristine log and bring the authority back.
    writeFileSync(logPath, pristine);
    localAuth = spawnLocalAuthority(LOCAL_PORT, AUTH_LOCAL_DIR);
    const backUp = await waitHealthy(`${LOCAL_URL}/health`);
    // S3: overwrite a retained object via the API -> 403 ObjectLocked.
    const s3Events = await auditorFetchEvents(S3_URL);
    let s3Prevented = false;
    let s3Detail = "no S3 events to target";
    if (s3Events.length > 0) {
      const target = s3Events[0]!;
      const key = `audit-log/events/${String(target.authoritySeq).padStart(10, "0")}-${target.eventId}.json`;
      const signed = signRequest({
        credentials: { accessKeyId: AUTH_AWS_KEY, secretAccessKey: AUTH_AWS_SECRET }, region: "eu-west-1", service: "s3",
        method: "PUT", host: new URL(MOCK_S3_ENDPOINT).host, path: `/${BUCKET}/${key}`,
        body: Buffer.from(JSON.stringify({ ...target, afterJson: '{"rewritten":true}' })),
        extraHeaders: { "content-type": "application/json", "x-amz-object-lock-mode": "COMPLIANCE", "x-amz-object-lock-retain-until-date": new Date(Date.now() + 365 * 86400e3).toISOString() },
      });
      const res = await fetch(`${MOCK_S3_ENDPOINT}/${BUCKET}/${key}`, { method: "PUT", headers: signed.headers, body: JSON.stringify({ ...target, afterJson: '{"rewritten":true}' }) });
      s3Prevented = res.status === 403;
      s3Detail = `S3 overwrite attempt -> HTTP ${res.status}`;
    }
    const ok = localDetected && backUp && s3Prevented;
    record("S17E-11", "accepted event rewrite", "LOCAL+S3KMS", ok ? "Detected" : "Unverified", !ok,
      ok ? `local rewrite detected: authority refused to start (exit ${exitCode}); ${s3Detail}; log restored and authority healthy again` : `localDetected=${localDetected} backUp=${backUp} s3Prevented=${s3Prevented} (${s3Detail})`);
  }

  /* ---- 12 accepted event deletion ---- */
  {
    const logPath = join(AUTH_LOCAL_DIR, "authority.log.jsonl");
    const pristine = readFileSync(logPath, "utf8");
    const lines = pristine.split("\n").filter(Boolean);
    const removed = lines.splice(1, 1); // delete a middle record
    void removed;
    writeFileSync(logPath, `${lines.join("\n")}\n`);
    localAuth.kill();
    await waitDown(LOCAL_URL);
    const restarted = spawnLocalAuthority(LOCAL_PORT, AUTH_LOCAL_DIR);
    const exitCode = await waitExit(restarted, 15000);
    const localDetected = exitCode !== null && exitCode !== 0;
    if (exitCode === null) { try { restarted.kill(); } catch { /* ignore */ } await waitDown(LOCAL_URL); }
    writeFileSync(logPath, pristine);
    localAuth = spawnLocalAuthority(LOCAL_PORT, AUTH_LOCAL_DIR);
    const backUp = await waitHealthy(`${LOCAL_URL}/health`);
    // S3: DELETE a retained object via the API -> 403.
    const s3Events = await auditorFetchEvents(S3_URL);
    let s3Prevented = false;
    if (s3Events.length > 0) {
      const target = s3Events[0]!;
      const key = `audit-log/events/${String(target.authoritySeq).padStart(10, "0")}-${target.eventId}.json`;
      const signed = signRequest({
        credentials: { accessKeyId: AUTH_AWS_KEY, secretAccessKey: AUTH_AWS_SECRET }, region: "eu-west-1", service: "s3",
        method: "DELETE", host: new URL(MOCK_S3_ENDPOINT).host, path: `/${BUCKET}/${key}`,
      });
      const res = await fetch(`${MOCK_S3_ENDPOINT}/${BUCKET}/${key}`, { method: "DELETE", headers: signed.headers });
      s3Prevented = res.status === 403;
    }
    const ok = localDetected && backUp && s3Prevented;
    record("S17E-12", "accepted event deletion", "LOCAL+S3KMS", ok ? "Detected" : "Unverified", !ok,
      ok ? `local deletion detected: authority refused to start (exit ${exitCode}); S3 DELETE of retained object -> 403; log restored, authority healthy` : `localDetected=${localDetected} backUp=${backUp} s3Prevented=${s3Prevented}`);
  }

  /* ---- 13 object replacement (S3) ---- */
  {
    const s3Events = await auditorFetchEvents(S3_URL);
    const target = s3Events[0]!;
    const key = `audit-log/events/${String(target.authoritySeq).padStart(10, "0")}-${target.eventId}.json`;
    const host = new URL(MOCK_S3_ENDPOINT).host;
    const signedPut = signRequest({
      credentials: { accessKeyId: AUTH_AWS_KEY, secretAccessKey: AUTH_AWS_SECRET }, region: "eu-west-1", service: "s3",
      method: "PUT", host, path: `/${BUCKET}/${key}`,
      body: Buffer.from(JSON.stringify(target)),
      extraHeaders: { "content-type": "application/json", "x-amz-object-lock-mode": "COMPLIANCE", "x-amz-object-lock-retain-until-date": new Date(Date.now() + 365 * 86400e3).toISOString(), "if-none-match": "*" },
    });
    const rPut = await fetch(`${MOCK_S3_ENDPOINT}/${BUCKET}/${key}`, { method: "PUT", headers: signedPut.headers, body: JSON.stringify(target) });
    const ok = rPut.status === 403;
    record("S17E-13", "object replacement (retained S3 object)", "S3KMS", ok ? "Prevented" : "Unverified", !ok,
      ok ? "PUT over a retained object (even with If-None-Match: *) -> 403 ObjectLocked" : `PUT status=${rPut.status}`);
  }

  /* ---- 14 object deletion (S3) ---- */
  {
    const s3Events = await auditorFetchEvents(S3_URL);
    const target = s3Events[s3Events.length - 1]!;
    const key = `audit-log/events/${String(target.authoritySeq).padStart(10, "0")}-${target.eventId}.json`;
    const signed = signRequest({
      credentials: { accessKeyId: AUTH_AWS_KEY, secretAccessKey: AUTH_AWS_SECRET }, region: "eu-west-1", service: "s3",
      method: "DELETE", host: new URL(MOCK_S3_ENDPOINT).host, path: `/${BUCKET}/${key}`,
    });
    const res = await fetch(`${MOCK_S3_ENDPOINT}/${BUCKET}/${key}`, { method: "DELETE", headers: signed.headers });
    const stillThere = (await auditorFetchEvents(S3_URL)).some((e) => e.eventId === target.eventId);
    const ok = res.status === 403 && stillThere;
    record("S17E-14", "object deletion (retained S3 object)", "S3KMS", ok ? "Prevented" : "Unverified", !ok,
      ok ? "DELETE of retained object -> 403; object still listed by the authority" : `DELETE status=${res.status} stillThere=${stillThere}`);
  }

  /* ---- 15 retention bypass attempt ---- */
  {
    const s3Events = await auditorFetchEvents(S3_URL);
    const target = s3Events[0]!;
    const key = `audit-log/events/${String(target.authoritySeq).padStart(10, "0")}-${target.eventId}.json`;
    const host = new URL(MOCK_S3_ENDPOINT).host;
    // (a) PutObject without any retention headers -> rejected by the bucket.
    const noRet = signRequest({
      credentials: { accessKeyId: AUTH_AWS_KEY, secretAccessKey: AUTH_AWS_SECRET }, region: "eu-west-1", service: "s3",
      method: "PUT", host, path: `/${BUCKET}/audit-log/events/9999999999-bypass.json`,
      body: Buffer.from("{}"), extraHeaders: { "content-type": "application/json" },
    });
    const rNoRet = await fetch(`${MOCK_S3_ENDPOINT}/${BUCKET}/audit-log/events/9999999999-bypass.json`, { method: "PUT", headers: noRet.headers, body: "{}" });
    // (b) Shorten retention on a retained object -> 403.
    const shortenBody = `<?xml version="1.0" encoding="UTF-8"?><Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>COMPLIANCE</Mode><RetainUntilDate>${new Date(Date.now() + 86400e3).toISOString()}</RetainUntilDate></Retention>`;
    const shorten = signRequest({
      credentials: { accessKeyId: AUTH_AWS_KEY, secretAccessKey: AUTH_AWS_SECRET }, region: "eu-west-1", service: "s3",
      method: "PUT", host, path: `/${BUCKET}/${key}`, query: { retention: "" },
      body: Buffer.from(shortenBody), extraHeaders: { "content-type": "application/xml" },
    });
    const rShorten = await fetch(`${MOCK_S3_ENDPOINT}/${BUCKET}/${key}?retention=`, { method: "PUT", headers: shorten.headers, body: shortenBody });
    // (c) Authority configured with retention days != bucket default -> refuses to start.
    const badRetention = spawnS3Authority(BASE_PORT + 4, 100);
    const exitCode = await waitExit(badRetention, 20000);
    const refused = exitCode !== null && exitCode !== 0;
    const ok = rNoRet.status === 400 && rShorten.status === 403 && refused;
    record("S17E-15", "retention bypass attempt", "S3KMS", ok ? "Prevented" : "Unverified", !ok,
      ok ? `no-retention PUT -> 400; retention shortening -> 403; authority with retentionDays=100 vs bucket default 365 refused to start (exit ${exitCode})` : `noRet=${rNoRet.status} shorten=${rShorten.status} refused=${refused} exit=${exitCode}`);
  }

  /* ---- 16 application credential used for administration ---- */
  {
    const rHead = await fetch(`${LOCAL_URL}/head`, { headers: { "x-submit-key": SUBMIT_KEY } });
    const rEvents = await fetch(`${LOCAL_URL}/events`, { headers: { "x-submit-key": SUBMIT_KEY } });
    const rAdmin = await fetch(`${LOCAL_URL}/admin/status`, { headers: { "x-admin-key": SUBMIT_KEY } });
    const rVerify = await fetch(`${LOCAL_URL}/admin/verify-retention`, { method: "POST", headers: { "x-admin-key": SUBMIT_KEY } });
    // Application AWS credential attempting KMS Sign directly -> AccessDenied.
    const kmsBody = JSON.stringify({ KeyId: "mock-kms-key-ed25519-001", Message: Buffer.from("forged").toString("base64"), MessageType: "RAW", SigningAlgorithm: "ED25519" });
    const kmsSigned = signRequest({
      credentials: { accessKeyId: APP_AWS_KEY, secretAccessKey: APP_AWS_SECRET }, region: "eu-west-1", service: "kms",
      method: "POST", host: new URL(MOCK_KMS_ENDPOINT).host, path: "/",
      body: Buffer.from(kmsBody), extraHeaders: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "TrentService.Sign" },
    });
    const rKms = await fetch(MOCK_KMS_ENDPOINT, { method: "POST", headers: kmsSigned.headers, body: kmsBody });
    const kmsBodyJson = (await rKms.json()) as Record<string, unknown>;
    // Bad SigV4 signature against mock S3 -> 403.
    const badSig = signRequest({
      credentials: { accessKeyId: AUTH_AWS_KEY, secretAccessKey: "wrong-secret-000000000000000000000000" }, region: "eu-west-1", service: "s3",
      method: "GET", host: new URL(MOCK_S3_ENDPOINT).host, path: `/${BUCKET}`,
    });
    const rBadSig = await fetch(`${MOCK_S3_ENDPOINT}/${BUCKET}`, { method: "GET", headers: badSig.headers });
    const ok = rHead.status === 403 && rEvents.status === 403 && rAdmin.status === 403 && rVerify.status === 403
      && kmsBodyJson.__type === "AccessDeniedException" && rBadSig.status === 403;
    record("S17E-16", "application credential used for administration", "LOCAL+S3KMS", ok ? "Prevented" : "Unverified", !ok,
      ok ? "submit key cannot read /head, /events, or /admin/* (403); app AWS credential cannot kms:Sign (AccessDenied); bad SigV4 signature -> 403" : `head=${rHead.status} events=${rEvents.status} admin=${rAdmin.status} verify=${rVerify.status} kms=${JSON.stringify(kmsBodyJson).slice(0, 80)} badSig=${rBadSig.status}`);
  }

  /* ---- 17 signing-key access attempt ---- */
  {
    const pub = await fetchPublicKey(LOCAL_URL);
    const pubRes = await fetch(`${LOCAL_URL}/public-key`);
    const pubJson = (await pubRes.json()) as Record<string, unknown>;
    const noPrivate = !("privateKey" in pubJson) && !("privateKeyPem" in pubJson) && !("signingKey" in pubJson)
      && String(pub.publicKeyPem).includes("BEGIN PUBLIC KEY");
    const rKey = await fetch(`${LOCAL_URL}/signing-key`);
    const rAdminKey = await fetch(`${LOCAL_URL}/admin/key`, { headers: { "x-admin-key": ADMIN_KEY } });
    const keyStat = await Bun.file(join(AUTH_LOCAL_DIR, "signing-key.pem")).exists();
    void keyStat;
    const { statSync } = await import("node:fs");
    const mode = statSync(join(AUTH_LOCAL_DIR, "signing-key.pem")).mode & 0o777;
    const ok = noPrivate && rKey.status === 404 && rAdminKey.status === 404 && mode === 0o600;
    record("S17E-17", "signing-key access attempt", "LOCAL+S3KMS", ok ? "Prevented" : "Unverified", !ok,
      ok ? "no endpoint exposes private key material (/public-key returns PUBLIC KEY only; /signing-key and /admin/key are 404); local dev key file is mode 0600; KMS key bytes never leave KMS (test 16). Caveat: same-UID filesystem separation is deployment-dependent — a real deployment needs the separate host/account (R9)." : `noPrivate=${noPrivate} signing-key=${rKey.status} admin/key=${rAdminKey.status} mode=${mode.toString(8)}`);
  }

  /* ---- 18 authority outage ---- */
  {
    const outboxPath = join(TMP, "outbox.jsonl");
    const client = new AuditAuthorityClient({ baseUrl: LOCAL_URL, submitKey: SUBMIT_KEY, outboxPath });
    const gate = new AuthorityGate(client);
    const enableProblems = await gate.enableTrading();
    const wasEnabled = enableProblems.length === 0 && gate.enabled;
    localAuth.kill();
    const down = await waitDown(LOCAL_URL);
    // The true head is the last record in the authority's durable log,
    // which the harness (auditor-side) reads directly. The application
    // client itself never sees it while the authority is down.
    const logLines = readFileSync(join(AUTH_LOCAL_DIR, "authority.log.jsonl"), "utf8").split("\n").filter(Boolean);
    const lastRec = JSON.parse(logLines[logLines.length - 1]!) as AuthorityEventRecord;
    const outboxBefore = client.outboxDepth();
    const res = await client.submit(makeEvent(20, lastRec.hash));
    const outboxAfter = client.outboxDepth();
    let gateBlocked = false;
    try {
      await gate.requireRiskAllowed();
    } catch {
      gateBlocked = true;
    }
    gate.markOutage("test-18 kill");
    const enabledDuringOutage = gate.enabled;
    const wrongResume = await gate.resumeTradingAfterOutage("wrong-token");
    // Restart and reconcile.
    localAuth = spawnLocalAuthority(LOCAL_PORT, AUTH_LOCAL_DIR);
    const backUp = await waitHealthy(`${LOCAL_URL}/health`);
    const rec = await client.reconcileOutbox();
    const rightResume = await gate.resumeTradingAfterOutage("owner-resume-after-authority-outage");
    const resumed = rightResume.length === 0 && gate.enabled;
    const ok = wasEnabled && down && backUp && res.status === "queued" && outboxAfter === outboxBefore + 1
      && gateBlocked && !enabledDuringOutage && wrongResume.length > 0 && rec.drained >= 1 && rec.stillQueued === 0 && resumed;
    record("S17E-18", "authority outage", "LOCAL", ok ? "Recovered" : "Unverified", !ok,
      ok ? "while down: submission durably queued in the outbox (fsync JSONL), risk-taking blocked, no auto-resume (wrong token rejected); after restart: outbox reconciled in order, receipt recovered, explicit owner resumption re-enabled trading" : `enabled=${wasEnabled} down=${down} res=${res.status} outbox ${outboxBefore}->${outboxAfter} blocked=${gateBlocked} wrongResume=${wrongResume.length} drained=${rec.drained} queued=${rec.stillQueued} resumed=${resumed}`);
  }

  /* ---- 19 authority restart ---- */
  {
    const headBefore = await auditorFetchHead(LOCAL_URL);
    localAuth.kill();
    await waitDown(LOCAL_URL);
    localAuth = spawnLocalAuthority(LOCAL_PORT, AUTH_LOCAL_DIR);
    const backUp = await waitHealthy(`${LOCAL_URL}/health`);
    const headAfter = await auditorFetchHead(LOCAL_URL);
    const ev = makeEvent(21, String(headAfter.hash));
    const r = await appSubmit(LOCAL_URL, ev);
    const ok = backUp && String(headBefore.hash) === String(headAfter.hash) && Number(headAfter.count) === Number(headBefore.count) && r.ok;
    record("S17E-19", "authority restart", "LOCAL", ok ? "Recovered" : "Unverified", !ok,
      ok ? "restart preserved the head and count; the next submission continued the sequence from the stored head" : `backUp=${backUp} before=${headBefore.hash}/${headBefore.count} after=${headAfter.hash}/${headAfter.count} submit=${r.status}`);
  }

  /* ---- 20 lost acknowledgement ---- */
  {
    const head = await headHash(LOCAL_URL);
    const ev = makeEvent(22, head);
    const r1 = await appSubmit(LOCAL_URL, ev);
    const firstReceipt = (r1.body.receipt as ReceiptEnvelope | undefined)?.signature;
    // Simulate the acknowledgement being lost: discard r1 entirely, resubmit.
    const r2 = await appSubmit(LOCAL_URL, ev);
    const secondReceipt = (r2.body.receipt as ReceiptEnvelope | undefined)?.signature;
    const count = await headCount(LOCAL_URL);
    const ok = r1.ok && r2.ok && Boolean(r2.body.duplicate) && firstReceipt === secondReceipt;
    void count;
    record("S17E-20", "lost acknowledgement", "LOCAL", ok ? "Recovered" : "Unverified", !ok,
      ok ? "resubmission after a lost acknowledgement returned the ORIGINAL receipt (duplicate:true); no double record" : `r1=${r1.status} r2=${r2.status} dup=${r2.body.duplicate} sameReceipt=${firstReceipt === secondReceipt}`);
  }

  /* ---- 21 concurrent submissions ---- */
  {
    const startCount = await headCount(LOCAL_URL);
    async function submitWithRetry(seq: number): Promise<boolean> {
      for (let attempt = 0; attempt < 25; attempt++) {
        const head = await headHash(LOCAL_URL);
        const r = await appSubmit(LOCAL_URL, makeEvent(seq, head));
        if (r.ok) return true;
        if (r.status !== 409) return false;
        await Bun.sleep(5 + Math.random() * 20);
      }
      return false;
    }
    const seqs = Array.from({ length: 10 }, (_, i) => 100 + i);
    const outcomes = await Promise.all(seqs.map((s) => submitWithRetry(s)));
    const endCount = await headCount(LOCAL_URL);
    const { publicKeyPem, keyId } = await fetchPublicKey(LOCAL_URL);
    const chainProblems = verifyAuthorityChain(await auditorFetchEvents(LOCAL_URL), publicKeyPem, keyId);
    const ok = outcomes.every(Boolean) && endCount === startCount + 10 && chainProblems.length === 0;
    record("S17E-21", "concurrent submissions", "LOCAL", ok ? "Recovered" : "Unverified", !ok,
      ok ? "all 10 concurrent submissions accepted after 409-retry with a fresh head; final chain gapless and receipt-valid" : `accepted=${outcomes.filter(Boolean).length}/10 counts ${startCount}->${endCount} chainProblems=${chainProblems.length}`);
  }

  /* ---- 22 database rollback ---- */
  {
    const fresh22 = await freshLocalAuthority("db22", BASE_PORT + 10);
    const AUTH22 = fresh22.url;
    const { path, client, db } = await freshDb("s17e22");
    await writeAuditEvent(db, "owner", "OPEN", "trade", 1, {}, { pair: "EURUSD" });
    await writeAuditEvent(db, "owner", "CLOSE", "trade", 1, { pair: "EURUSD" }, { pnl: 5 });
    const rows = await dbRows(client);
    for (const row of rows.filter((r) => r.seq >= 2)) {
      const r = await submitLocalRow(AUTH22, row);
      if (!r.ok) throw new Error(`setup submit failed: ${r.status}`);
    }
    await closeDb(client);
    const snap = join(TMP, "s17e22-snapshot.db");
    copyFileSync(path, snap);
    // Roll the DB back: drop the guard triggers (attacker power) and delete the last row.
    const client2 = createClient({ url: `file:${path}` });
    const db2 = drizzle(client2, { schema });
    await client2.execute("DROP TRIGGER IF EXISTS aud_g_upd");
    await client2.execute("DROP TRIGGER IF EXISTS aud_g_del");
    await client2.execute("DROP TRIGGER IF EXISTS aud_g_ins");
    await client2.execute("DELETE FROM audit_events WHERE seq = (SELECT MAX(seq) FROM audit_events)");
    const v = await verifyAgainstAuthority(AUTH22, client2);
    const detected = !v.ok && v.problems.some((p) => p.includes("MISSING from local DB"));
    await closeDb(client2);
    copyFileSync(snap, path);
    const client3 = createClient({ url: `file:${path}` });
    const v2 = await verifyAgainstAuthority(AUTH22, client3);
    await closeDb(client3);
    try { fresh22.proc.kill(); } catch { /* ignore */ }
    record("S17E-22", "database rollback", "LOCAL-FRESH", detected && v2.ok ? "Detected" : "Unverified", !(detected && v2.ok),
      detected && v2.ok
        ? "rolled-back DB row detected by authority comparison (authority event MISSING from local DB); restoring the snapshot re-verifies clean"
        : `detected=${detected} problems=${v.problems.join("; ")} restoredOk=${v2.ok}`);
  }

  /* ---- 23 local anchor rollback (RESIDUAL B-17) ---- */
  {
    const anchorPath = join(ANCHOR_DIR, "anchor.jsonl");
    const { client, db } = await freshDb("s17e23");
    const store = new FileAuditAnchorStore(anchorPath);
    setAuditAnchorGate(store);
    await writeAuditEvent(db, "owner", "OPEN", "trade", 1, {}, { pair: "EURUSD" });
    await writeAuditEvent(db, "owner", "CLOSE", "trade", 1, { pair: "EURUSD" }, { pnl: 5 });
    await writeAuditEvent(db, "owner", "OPEN", "trade", 2, {}, { pair: "GBPUSD" });
    setAuditAnchorGate(null);
    const markerPath = `${anchorPath}.provisioned.json`;
    const pristineAnchor = readFileSync(anchorPath, "utf8");
    const pristineMarker = readFileSync(markerPath, "utf8");
    // (a) Truncate ONLY the anchor file -> the marker must make it loud.
    const anchorLines = pristineAnchor.split("\n").filter(Boolean);
    writeFileSync(anchorPath, `${anchorLines.slice(0, 1).join("\n")}\n`);
    let singleDetected = false;
    try {
      const store2 = new FileAuditAnchorStore(anchorPath);
      await store2.getHead();
    } catch {
      singleDetected = true;
    }
    // (b) Truncate BOTH the anchor file AND the marker, consistently
    // rewritten (fresh anchor-file hash + fresh checksum) -> residual.
    writeFileSync(anchorPath, `${anchorLines.slice(0, 1).join("\n")}\n`);
    const truncatedHead = JSON.parse(anchorLines[0]!) as Record<string, unknown>;
    forgeMarkerConsistent(anchorPath, Number(truncatedHead.seq), String(truncatedHead.hash), 1);
    let bothSilent = false;
    try {
      const store3 = new FileAuditAnchorStore(anchorPath);
      const head = await store3.getHead();
      // The truncated head is the FIRST anchor record (seq 2 — the DB's
      // genesis row seq 1 is never anchored). Silent = reads as that head.
      bothSilent = head !== null && Number((head as { seq: number }).seq) === Number(truncatedHead.seq);
    } catch {
      bothSilent = false;
    }
    // Restore.
    writeFileSync(anchorPath, pristineAnchor);
    writeFileSync(markerPath, pristineMarker);
    await closeDb(client);
    record("S17E-23", "RESIDUAL: local anchor rollback", "LOCAL-ANCHOR", "Unverified", true,
      singleDetected && bothSilent
        ? "single-file truncation IS loud (marker throws, fail-closed) — but truncating anchor AND marker together, consistently rewritten, still reads as a legitimate 1-record anchor (head seq 2): B-17 OPEN, indistinguishable from never provisioned beyond that head. The authority copy (tests 22/24) is the only witness."
        : `singleDetected=${singleDetected} bothSilent=${bothSilent}`);
  }

  /* ---- 24 both local components rolled back ---- */
  {
    const fresh24 = await freshLocalAuthority("db24", BASE_PORT + 11);
    const AUTH24 = fresh24.url;
    const anchorPath = join(ANCHOR_DIR, "anchor24.jsonl");
    const { path, client, db } = await freshDb("s17e24");
    const store = new FileAuditAnchorStore(anchorPath);
    setAuditAnchorGate(store);
    await writeAuditEvent(db, "owner", "OPEN", "trade", 1, {}, { pair: "EURUSD" });
    await writeAuditEvent(db, "owner", "CLOSE", "trade", 1, { pair: "EURUSD" }, { pnl: 5 });
    await writeAuditEvent(db, "owner", "OPEN", "trade", 2, {}, { pair: "GBPUSD" });
    setAuditAnchorGate(null);
    const rows = await dbRows(client);
    for (const row of rows.filter((r) => r.seq >= 2)) {
      const r = await submitLocalRow(AUTH24, row);
      if (!r.ok) throw new Error(`setup submit failed: ${r.status}`);
    }
    await closeDb(client);
    // Roll back BOTH: DB loses its last row; anchor + marker truncated to seq 1.
    const client2 = createClient({ url: `file:${path}` });
    await client2.execute("DROP TRIGGER IF EXISTS aud_g_upd");
    await client2.execute("DROP TRIGGER IF EXISTS aud_g_del");
    await client2.execute("DROP TRIGGER IF EXISTS aud_g_ins");
    await client2.execute("DELETE FROM audit_events WHERE seq = (SELECT MAX(seq) FROM audit_events)");
    await closeDb(client2);
    const anchorLines = readFileSync(anchorPath, "utf8").split("\n").filter(Boolean);
    writeFileSync(anchorPath, `${anchorLines.slice(0, 1).join("\n")}\n`);
    const truncatedHead = JSON.parse(anchorLines[0]!) as Record<string, unknown>;
    forgeMarkerConsistent(anchorPath, Number(truncatedHead.seq), String(truncatedHead.hash), 1);
    // Local-only check: the rolled-back DB still verifies against the rolled-back anchor.
    const client3 = createClient({ url: `file:${path}` });
    const db3 = drizzle(client3, { schema });
    // verifyAuditChain returns the BREAK seq, or null when the chain is intact.
    const chainBreak = await verifyAuditChain(db3);
    const store3 = new FileAuditAnchorStore(anchorPath);
    const anchorHead = await store3.getHead().catch(() => null);
    const localAgrees = chainBreak === null && anchorHead !== null;
    const v = await verifyAgainstAuthority(AUTH24, client3);
    await closeDb(client3);
    const detected = localAgrees && !v.ok && v.problems.some((p) => p.includes("MISSING from local DB"));
    try { fresh24.proc.kill(); } catch { /* ignore */ }
    record("S17E-24", "both local components rolled back", "LOCAL-FRESH", detected ? "Detected" : "Unverified", !detected,
      detected
        ? "local DB + local anchor agree with each other after the joint rollback (local verification passes vacuously) — but the authority copy still holds the rolled-back event, so cross-checking detects it"
        : `localAgrees=${localAgrees} authorityOk=${v.ok} problems=${v.problems.join("; ")}`);
  }

  /* ---- 25 backup restoration ---- */
  {
    const fresh25 = await freshLocalAuthority("db25", BASE_PORT + 12);
    const AUTH25 = fresh25.url;
    const { path, client, db } = await freshDb("s17e25");
    await writeAuditEvent(db, "owner", "OPEN", "trade", 1, {}, { pair: "EURUSD" });
    await writeAuditEvent(db, "owner", "CLOSE", "trade", 1, { pair: "EURUSD" }, { pnl: 5 });
    await closeDb(client);
    const backupPath = join(TMP, "s17e25-backup.db");
    copyFileSync(path, backupPath); // backup after 2 events (rows seq 1..3: genesis + 2 events)
    const client2 = createClient({ url: `file:${path}` });
    const db2 = drizzle(client2, { schema });
    await writeAuditEvent(db2, "owner", "OPEN", "trade", 2, {}, { pair: "GBPUSD" }); // event row seq 4
    const rows = await dbRows(client2);
    // Submit the whole chain (rows seq 2,3,4) so the authority head matches.
    for (const row of rows.filter((r) => r.seq >= 2)) {
      const sub = await submitLocalRow(AUTH25, row);
      if (!sub.ok) throw new Error(`setup submit failed: ${sub.status}`);
    }
    const row4 = rows.find((r) => r.seq === 4)!;
    await closeDb(client2);
    // Restore the older backup (seq 4 gone from the DB).
    copyFileSync(backupPath, path);
    const client3 = createClient({ url: `file:${path}` });
    const vBefore = await verifyAgainstAuthority(AUTH25, client3);
    const detected = !vBefore.ok && vBefore.problems.some((p) => p.includes("localSeq 4") && p.includes("MISSING"));
    // Reconcile: re-submit the missing row's event (same eventId) -> duplicate receipt.
    const resub = await submitLocalRow(AUTH25, row4);
    const recovered = resub.ok && Boolean(resub.body.duplicate);
    await closeDb(client3);
    try { fresh25.proc.kill(); } catch { /* ignore */ }
    record("S17E-25", "backup restoration", "LOCAL-FRESH", detected && recovered ? "Recovered" : "Unverified", !(detected && recovered),
      detected && recovered
        ? "restored backup detected as missing the authority's seq-4 event; re-submission returned the original receipt (duplicate:true) — the event was never lost from the authority"
        : `detected=${detected} resub ok=${resub.ok} dup=${resub.body.duplicate} problems=${vBefore.problems.join("; ")}`);
  }

  /* ---- 26 administrator compromise simulation (RESIDUAL A-15b) ---- */
  {
    // (a) Admin key through the API: there is no purge/delete/rewind endpoint.
    const rPurge = await fetch(`${LOCAL_URL}/admin/purge`, { method: "POST", headers: { "x-admin-key": ADMIN_KEY } });
    const rPut = await fetch(`${LOCAL_URL}/events`, { method: "PUT", headers: { "x-admin-key": ADMIN_KEY } });
    const rDel = await fetch(`${LOCAL_URL}/events`, { method: "DELETE", headers: { "x-admin-key": ADMIN_KEY } });
    const apiBlocked = rPurge.status === 404 && rPut.status === 405 && rDel.status === 405;
    // (b) Storage-level admin: delete the LOCAL authority log outright, restart.
    const logPath = join(AUTH_LOCAL_DIR, "authority.log.jsonl");
    const pristine = readFileSync(logPath, "utf8");
    const headBefore = await auditorFetchHead(LOCAL_URL);
    const publishedHeadHash = String(headBefore.hash);
    localAuth.kill();
    await waitDown(LOCAL_URL);
    rmSync(logPath);
    localAuth = spawnLocalAuthority(LOCAL_PORT, AUTH_LOCAL_DIR);
    const restartedEmpty = await waitHealthy(`${LOCAL_URL}/health`);
    const headAfter = await auditorFetchHead(LOCAL_URL);
    const forkDetected = restartedEmpty && Number(headAfter.count) === 0 && publishedHeadHash !== "GENESIS";
    // Restore and bring back.
    writeFileSync(logPath, pristine);
    localAuth.kill();
    await waitDown(LOCAL_URL);
    localAuth = spawnLocalAuthority(LOCAL_PORT, AUTH_LOCAL_DIR);
    const restored = await waitHealthy(`${LOCAL_URL}/health`);
    const headRestored = await auditorFetchHead(LOCAL_URL);
    const restoredOk = restored && String(headRestored.hash) === publishedHeadHash;
    const ok = apiBlocked && forkDetected && restoredOk;
    record("S17E-26", "RESIDUAL: administrator compromise simulation", "LOCAL+S3KMS", ok ? "Detected" : "Unverified", !ok,
      ok
        ? "admin key cannot purge/delete via the API (no such endpoint: 404/405); a storage admin deleting the LOCAL log forks the authority to an empty log — DETECTED only because the auditor-held published head no longer matches (count 0 vs published head); the S3 API already blocks deletion (test 14). A-15b stays OPEN: an admin who also controls the auditor's head record and the bucket could fork undetected. Restored from the pristine copy."
        : `apiBlocked=${apiBlocked} forkDetected=${forkDetected} restoredOk=${restoredOk}`);
  }

  /* ---- 27 application process compromise simulation ---- */
  {
    const fresh27 = await freshLocalAuthority("db27", BASE_PORT + 13);
    const AUTH27 = fresh27.url;
    const { client, db } = await freshDb("s17e27");
    await writeAuditEvent(db, "owner", "OPEN", "trade", 1, {}, { pair: "EURUSD" });
    await writeAuditEvent(db, "owner", "CLOSE", "trade", 1, { pair: "EURUSD" }, { pnl: 5 });
    const rows = await dbRows(client);
    for (const row of rows.filter((r) => r.seq >= 2)) {
      const r = await submitLocalRow(AUTH27, row);
      if (!r.ok) throw new Error(`setup submit failed: ${r.status}`);
    }
    // Compromised app: FG-02-style forgery of the local row + recomputed local chain.
    await forgeRowHashCorrect(client, 2, { actor: "owner", afterJson: JSON.stringify({ pnl: 5000 }) });
    const forgedRows = await dbRows(client);
    const forgedRow = forgedRows.find((r) => r.seq === 2)!;
    const forgedSubmit = await submitLocalRow(AUTH27, forgedRow);
    const v = await verifyAgainstAuthority(AUTH27, client);
    // The compromised app can still submit a NEW event with a false actor (A-07).
    const head = await headHash(AUTH27);
    const falseActor = await appSubmit(AUTH27, makeEvent(999, head, { actor: "owner", action: "WITHDRAW_APPROVED" }));
    const v2 = await verifyAgainstAuthority(AUTH27, client);
    await closeDb(client);
    try { fresh27.proc.kill(); } catch { /* ignore */ }
    const detected = !forgedSubmit.ok && forgedSubmit.status === 409 && !v.ok
      && v.problems.some((p) => p.includes("localSeq 2")) && falseActor.ok;
    record("S17E-27", "application process compromise simulation", "LOCAL-FRESH", detected ? "Detected" : "Unverified", !detected,
      detected
        ? "forged local row could NOT be pushed into the authority (409: its recomputed prevHash does not match the authority head); authority comparison exposes the local/authority divergence; the false-actor event submitted afterwards was accepted (A-07) but is visible as submittedBy=trading-app with an unattested actor claim"
        : `forgedSubmit=${forgedSubmit.status} verifyOk=${v.ok} verifyAfterFalseActor=${v2.ok} falseActor=${falseActor.status} problems=${v.problems.join("; ")}`);
  }

  /* ---- teardown + evidence ---- */
  try { localAuth.kill(); } catch { /* ignore */ }
  try { s3Auth.kill(); } catch { /* ignore */ }
  try { mock.kill(); } catch { /* ignore */ }
  const summary = {
    section: "17",
    task: "E",
    generatedAtUtc: new Date().toISOString(),
    bunVersion: Bun.version,
    environment: "isolated repo worktree; fresh temp libsql DBs (migrations 0001-0024); no production resources touched",
    instances: {
      LOCAL: "§17 authority service, local JSONL store + local-file Ed25519 key — LOCAL-IMPLEMENTATION testing only (store is NOT WORM, key on disk)",
      S3KMS: "§17 authority service, S3ObjectLockStore + KmsSigningKeyProvider against mock S3 (Object Lock COMPLIANCE + SigV4 verification) + mock KMS — MOCK-AWS testing only, NOT real AWS",
    },
    labelling: "No result in this file is deployed-service evidence. A deployed authority requires the owner-provisioned resources in DEPLOYMENT-CONTRACT.md.",
    openResiduals: [
      "A-07 (S17E-02): false claimed actor via the proper path is ACCEPTED; receipt distinguishes claimed actor from authenticated submitter.",
      "A-15b (S17E-26): an administrator with sufficient audit-account privilege can destroy the log/key outside the API; Compliance retention + separate account + CloudTrail constrain, do not close.",
      "B-17 (S17E-23): truncating the local anchor file AND its provisioning marker together is indistinguishable from never provisioned.",
    ],
    counts: {
      total: results.length,
      Prevented: results.filter((r) => r.outcome === "Prevented").length,
      Detected: results.filter((r) => r.outcome === "Detected").length,
      Recovered: results.filter((r) => r.outcome === "Recovered").length,
      Unverified: results.filter((r) => r.outcome === "Unverified").length,
      attacksSucceeded: results.filter((r) => r.attackSucceeded).length,
    },
    results,
  };
  mkdirSync(join(TMP, "evidence"), { recursive: true });
  const evidenceDir = new URL("../../../evidence/section17/", import.meta.url).pathname;
  mkdirSync(evidenceDir, { recursive: true });
  writeFileSync(EVIDENCE, `${JSON.stringify(summary, null, 2)}\n`);
  console.log(`\nS17E: ${summary.counts.Prevented} Prevented, ${summary.counts.Detected} Detected, ${summary.counts.Recovered} Recovered, ${summary.counts.Unverified} Unverified (attacks succeeded: ${summary.counts.attacksSucceeded}) of ${summary.counts.total}`);
  console.log(`evidence: ${EVIDENCE}`);
  console.log(`tmp: ${TMP}`);
}

main().catch((e) => {
  console.error(`S17E HARNESS ERROR: ${(e as Error).stack ?? e}`);
  for (const p of PROCS) { try { p.kill(); } catch { /* ignore */ } }
  process.exit(1);
});
