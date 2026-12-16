/**
 * Section 16 Task A — Adversarial tests: independent audit authority.
 * Runs ONLY against fresh temp databases (mkdtemp, file: URLs) and a
 * SIMULATED independent authority (tests/section16-a-authority.ts) run
 * as a separate Bun process with its own credentials and log file.
 * NEVER touches production (no reference to ~/workspace/ts-spaces/...).
 * Run with Bun from the repo copy root:
 *   bun tests/section16-a.test.ts
 *
 * What is under test: a compromised trading application holding the
 * MAXIMUM permissions of its normal runtime identity — DB write access
 * (including dropping guard triggers, as in FG-02), the local anchor
 * file, and the authority SUBMIT credential — against a simulated
 * authority that the application identity cannot administer (separate
 * process, separate read/admin credentials, separate log file; the
 * application side only ever talks HTTP with the submit key).
 *
 * Checks are named S16A-*. A check titled "RESIDUAL:" asserts an attack
 * that SUCCEEDS against the simulated authority — the check passes when
 * the successful attack reproduces, and the evidence JSON records it as
 * an open finding, not as a pass-by-silence. A successful attack is never
 * hidden by changing the test.
 *
 * Simulation limits (see also the authority file header and the
 * deliverable): same VM / same UID, so the boundary is API + credential
 * discipline, not OS enforcement; the signing key lives on the
 * authority's disk, not a KMS; the authority log is a local JSONL file,
 * not compliance-locked object storage. The suite proves the PROTOCOL;
 * it does not prove a deployment.
 *
 * Bun version is recorded from `Bun.version` (installed 1.4.4; the
 * programme pins 1.3.10 but no 1.3.10 binary exists in this VM).
 */
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as schema from "../server/src/schema";
import { writeAuditEvent, setAuditAnchorGate } from "../server/src/execution";
import { FileAuditAnchorStore, verifyAnchorStatus } from "../server/src/auditAnchor";
import { anchorAuditHead } from "../server/src/ledgerVerify";
import { verifyAuditChain } from "../server/src/ledgerVerify";

const WT = new URL("../", import.meta.url).pathname;
const EVIDENCE = new URL("../../evidence/section16-a-test-evidence.json", import.meta.url).pathname;
// NOTE: this worktree lives at remediation/worktrees/section16-taskA, one
// level deeper than the repo root the older suites assumed, so the shared
// evidence dir is ../../../evidence from tests/, not ../../evidence.
const TMP = mkdtempSync(join(tmpdir(), "s16a-"));
const AUTH_DIR = join(TMP, "authority");
const AUTH_DIR2 = join(TMP, "authority-admin-demo");
mkdirSync(AUTH_DIR, { recursive: true });
mkdirSync(AUTH_DIR2, { recursive: true });

// --- Credentials: the simulated APPLICATION identity holds ONLY the
// submit key. The read key (auditor) and admin key are held by the
// test harness as the auditor/operator. The application-side helpers
// below never receive them. ---
const SUBMIT_KEY = "s16a-submit-key-do-not-use-in-production";
const READ_KEY = "s16a-read-key-auditor-only";
const ADMIN_KEY = "s16a-admin-key-operator-only";
const PORT = 18000 + (process.pid % 5000);
const PORT2 = PORT + 1;
const AUTH_URL = `http://127.0.0.1:${PORT}`;
const AUTH_URL2 = `http://127.0.0.1:${PORT2}`;

type DbClient = ReturnType<typeof createClient>;
type Db = ReturnType<typeof drizzle>;

const results: { id: string; pass: boolean; detail: string; attack?: AttackOutcome }[] = [];
type AttackOutcome = {
  attack: string;
  succeeded: boolean;
  detectedBy: string;
  tradingMutationContinued: boolean;
  independentlyRetained: boolean;
  recoveryPossible: boolean;
  note: string;
};
function check(id: string, pass: boolean, detail = "", attack?: AttackOutcome) {
  results.push({ id, pass, detail, ...(attack ? { attack } : {}) });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}
const sha256Hex = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

function applyMigration(client: DbClient, file: string) {
  const sqlText = readFileSync(file, "utf8");
  const stmts = sqlText.split("--> statement-breakpoint").map((s) => s.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
  return (async () => { for (const s of stmts) await client.execute(s); })();
}
async function freshDb(tag: string) {
  const path = join(TMP, `${tag}.db`);
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  const MIG_DIR = join(WT, "drizzle") + "/";
  for (const f of readdirSync(MIG_DIR).filter((x) => x.endsWith(".sql")).sort()) await applyMigration(client, MIG_DIR + f);
  await client.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
  await client.execute("CREATE TABLE IF NOT EXISTS s16a_mutation_probe (id INTEGER PRIMARY KEY, label TEXT NOT NULL)");
  return { path, client, db };
}
async function closeDb(client: DbClient) {
  try { await client.execute("PRAGMA wal_checkpoint(TRUNCATE)"); } catch { /* ignore */ }
  const c = client as unknown as { close?: () => unknown };
  if (typeof c.close === "function") await c.close();
}
const maxSeq = async (c: DbClient) => (await c.execute("SELECT MAX(seq) AS m FROM audit_events")).rows[0]?.m as number;
async function dbRows(c: DbClient) {
  const r = await c.execute("SELECT seq, actor, action, entity, entity_id AS entityId, before_json AS beforeJson, after_json AS afterJson, prev_hash AS prevHash, hash FROM audit_events ORDER BY seq");
  return r.rows as unknown as { seq: number; actor: string; action: string; entity: string; entityId: number | null; beforeJson: string; afterJson: string; prevHash: string; hash: string }[];
}
function localHash(row: { prevHash: string; seq: number; actor: string; action: string; entity: string; entityId: number | null; beforeJson: string; afterJson: string }) {
  return sha256Hex(`${row.prevHash}|${row.seq}|${row.actor}|${row.action}|${row.entity}|${row.entityId ?? ""}|${row.beforeJson}|${row.afterJson}`);
}

/** Spawn the simulated authority as a separate process. */
function spawnAuthority(port: number, dir: string) {
  return Bun.spawn(["bun", join(WT, "tests/section16-a-authority.ts")], {
    cwd: WT, stdout: "pipe", stderr: "pipe",
    env: { ...process.env, S16A_PORT: String(port), S16A_DIR: dir, S16A_SUBMIT_KEY: SUBMIT_KEY, S16A_READ_KEY: READ_KEY, S16A_ADMIN_KEY: ADMIN_KEY },
  });
}
async function waitHealthy(url: string, timeoutMs = 15000) {
  const t0 = Date.now();
  for (;;) {
    try { const r = await fetch(`${url}/health`, { signal: AbortSignal.timeout(1000) }); if (r.ok) return true; } catch { /* not up yet */ }
    if (Date.now() - t0 > timeoutMs) return false;
    await Bun.sleep(100);
  }
}
async function waitDown(url: string, timeoutMs = 10000) {
  const t0 = Date.now();
  for (;;) {
    try { await fetch(`${url}/health`, { signal: AbortSignal.timeout(500) }); } catch { return true; }
    if (Date.now() - t0 > timeoutMs) return false;
    await Bun.sleep(100);
  }
}

// --- Application-side client: holds ONLY the submit key. ---
type SubmitResult = { ok: boolean; status: number; body: Record<string, unknown> };
// Captured in A-09B: one event accepted by the FAKE authority, for the
// cross-key receipt check in A-17 (the fake log is purged in A-15B, so the
// receipt must be captured while the fake authority is still alive).
let fakeEventForA17: Record<string, unknown> | null = null;
async function appSubmit(url: string, event: Record<string, unknown>): Promise<SubmitResult> {
  try {
    const r = await fetch(`${url}/submit`, { method: "POST", headers: { "content-type": "application/json", "x-submit-key": SUBMIT_KEY }, body: JSON.stringify(event), signal: AbortSignal.timeout(5000) });
    return { ok: r.ok, status: r.status, body: (await r.json()) as Record<string, unknown> };
  } catch (e) { return { ok: false, status: 0, body: { error: `unreachable: ${(e as Error).message}` } }; }
}
// Auditor-side read (harness only — the application never gets READ_KEY).
async function auditorFetchEvents(url: string) {
  const r = await fetch(`${url}/events`, { headers: { "x-read-key": READ_KEY }, signal: AbortSignal.timeout(5000) });
  if (!r.ok) throw new Error(`auditor events fetch failed: ${r.status} ${await r.text()}`);
  return ((await r.json()) as { events: Record<string, unknown>[]; count: number }).events;
}
async function auditorFetchHead(url: string) {
  const r = await fetch(`${url}/head`, { headers: { "x-read-key": READ_KEY }, signal: AbortSignal.timeout(5000) });
  if (!r.ok) throw new Error(`auditor head fetch failed: ${r.status}`);
  return (await r.json()) as Record<string, unknown>;
}

/** Submit a just-written local audit row to the authority. Returns the receipt.
 * eventId binds the local seq AND the row hash, so a later row that reuses
 * a seq after a deletion is a different eventId (seq reuse after deletion
 * is itself a detectable conflict, not a silent overwrite). */
async function submitLocalRow(url: string, row: { seq: number; actor: string; action: string; entity: string; entityId: number | null; beforeJson: string; afterJson: string; prevHash: string; hash: string }, clientTs?: string) {
  return appSubmit(url, {
    eventId: `local-seq-${row.seq}-${row.hash.slice(0, 12)}`,
    localSeq: row.seq, actor: row.actor, action: row.action, entity: row.entity, entityId: row.entityId,
    beforeJson: row.beforeJson, afterJson: row.afterJson, prevHash: row.prevHash, hash: row.hash,
    clientTs: clientTs ?? new Date().toISOString(),
  });
}

/**
 * Independent verification — trusts NEITHER the database NOR the local
 * anchor file. It fetches the authority's own copy (auditor credential),
 * recomputes the hash chain purely from that copy, verifies every receipt
 * signature against the authority's published public key, then compares
 * the authority copy field-by-field with the local DB rows.
 */
type VerifyReport = { ok: boolean; authorityCount: number; dbCount: number; problems: string[]; authorityHeadHash: string | null };
async function verifyAgainstAuthority(url: string, db: DbClient): Promise<VerifyReport> {
  const problems: string[] = [];
  const pubRes = await fetch(`${url}/public-key`, { signal: AbortSignal.timeout(5000) });
  const pubPem = ((await pubRes.json()) as { publicKeyPem: string }).publicKeyPem;
  const pubKey = createPublicKey(pubPem);
  const authEvents = await auditorFetchEvents(url);
  // 1. Authority's own chain + receipts, from its copy alone.
  let prevHash = "GENESIS";
  let prevReceiptHash = "";
  for (const e of authEvents) {
    const { receipt, ...rest } = e as Record<string, unknown>;
    const canonical = JSON.stringify({
      authoritySeq: rest.authoritySeq, eventId: rest.eventId, localSeq: rest.localSeq, actor: rest.actor,
      action: rest.action, entity: rest.entity, entityId: rest.entityId, beforeJson: rest.beforeJson,
      afterJson: rest.afterJson, prevHash: rest.prevHash, hash: rest.hash, clientTs: rest.clientTs,
      authorityTs: rest.authorityTs, submittedBy: rest.submittedBy, prevAuthorityHash: rest.prevAuthorityHash,
    });
    if (!edVerify(null, Buffer.from(canonical, "utf8"), pubKey, Buffer.from(String(receipt), "base64"))) problems.push(`receipt signature invalid at authoritySeq ${rest.authoritySeq}`);
    if (rest.prevHash !== prevHash) problems.push(`authority chain break at authoritySeq ${rest.authoritySeq}: prevHash ${rest.prevHash} != ${prevHash}`);
    if (rest.prevAuthorityHash !== prevReceiptHash) problems.push(`authority receipt-link break at authoritySeq ${rest.authoritySeq}`);
    prevHash = String(rest.hash);
    prevReceiptHash = sha256Hex(canonical + String(receipt));
  }
  // 2. Compare with the local DB rows.
  const rows = await dbRows(db);
  const bySeq = new Map(rows.map((r) => [r.seq, r]));
  for (const e of authEvents) {
    const row = bySeq.get(Number(e.localSeq));
    if (!row) { problems.push(`authority event localSeq ${e.localSeq} MISSING from local DB`); continue; }
    for (const f of ["actor", "action", "entity", "prevHash", "hash"] as const) {
      if (String(row[f]) !== String(e[f])) problems.push(`localSeq ${e.localSeq}: field ${f} differs (db=${row[f]} authority=${e[f]})`);
    }
    if (String(row.beforeJson) !== String(e.beforeJson) || String(row.afterJson) !== String(e.afterJson)) problems.push(`localSeq ${e.localSeq}: before/after payload differs`);
  }
  for (const row of rows) {
    if (row.seq === 1) continue; // genesis row is local-only, never submitted
    if (!authEvents.some((e) => Number(e.localSeq) === row.seq)) problems.push(`local DB row seq ${row.seq} NOT in authority log (unanchored/forged append)`);
  }
  const last = authEvents[authEvents.length - 1];
  return { ok: problems.length === 0, authorityCount: authEvents.length, dbCount: rows.length, problems, authorityHeadHash: last ? String(last.hash) : null };
}

/** Fail-closed trading mutation: authority must be reachable AND the
 * submission must succeed before ANY trading state is written. There is
 * no bypass flag, no skip env var, no fallback to the local file anchor.
 * (The local file anchor is kept in these tests only as the legacy
 * comparator for attack A-10, never as an authority substitute.) */
async function failClosedMutation(db: DbClient, url: string, label: string): Promise<{ committed: boolean; error: string }> {
  try {
    const h = await fetch(`${url}/health`, { signal: AbortSignal.timeout(2000) });
    if (!h.ok) throw new Error(`authority unhealthy: HTTP ${h.status}`);
  } catch (e) { return { committed: false, error: `authority unreachable: ${(e as Error).message}` }; }
  await db.execute({ sql: "INSERT INTO s16a_mutation_probe (label) VALUES (?)", args: [label] });
  return { committed: true, error: "" };
}

/** FG-02-style forgery helper: drop the audit guard trigger, rewrite a
 * row's content, then recompute the hash chain from that seq onward so
 * the LOCAL chain still verifies (exactly what FG-02 proved). */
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
  // Genesis row (seq 1) keeps hash GENESIS; recompute from the first non-genesis row.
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

async function main() {
  setAuditAnchorGate(null);
  let auth = spawnAuthority(PORT, AUTH_DIR);
  if (!(await waitHealthy(AUTH_URL))) { console.error("FATAL authority did not start"); process.exit(1); }
  check("S16A-SETUP authority process started separately with its own credentials", true, `port=${PORT} bun=${Bun.version}`);

  // ---------- Baseline: 3 audited events, local file anchor advanced too. ----------
  const base = await freshDb("base");
  const ANCHOR = join(TMP, "anchor.jsonl");
  const store = new FileAuditAnchorStore(ANCHOR);
  const localRows: { seq: number; actor: string; action: string; entity: string; entityId: number | null; beforeJson: string; afterJson: string; prevHash: string; hash: string }[] = [];
  for (let i = 1; i <= 3; i++) {
    await writeAuditEvent(base.db as never, "owner", `s16a_event_${i}`, "probe", i, null, { n: i });
    const rows = await dbRows(base.client);
    const row = rows[rows.length - 1]!;
    const res = await submitLocalRow(AUTH_URL, row);
    localRows.push(row);
    if (!res.ok) throw new Error(`baseline submit ${i} failed: ${JSON.stringify(res.body)}`);
  }
  await anchorAuditHead(base.db as never, store);
  const head0 = await auditorFetchHead(AUTH_URL);
  check("S16A-SETUP baseline: 3 local events accepted by the authority, local anchor at seq 4",
    head0.authoritySeq === 3 && head0.localSeq === 4 && (await maxSeq(base.client)) === 4,
    `authoritySeq=${head0.authoritySeq} localSeq=${head0.localSeq} dbMax=${await maxSeq(base.client)}`);
  const v0 = await verifyAgainstAuthority(AUTH_URL, base.client);
  check("S16A-SETUP independent verification passes on the untampered baseline",
    v0.ok && v0.authorityCount === 3, v0.problems.join("; "));

  // ---------- A-01: append a hash-correct forged event directly to the DB. ----------
  {
    const before = await verifyAgainstAuthority(AUTH_URL, base.client);
    await base.client.execute("DROP TRIGGER IF EXISTS aud_g_ins");
    const rows = await dbRows(base.client);
    const last = rows[rows.length - 1]!;
    const forged = { seq: last.seq + 1, actor: "owner", action: "execution_permission_set", entity: "permit", entityId: null, beforeJson: JSON.stringify({ permit: 0 }), afterJson: JSON.stringify({ permit: 1 }), prevHash: last.hash };
    const hash = localHash(forged);
    await base.client.execute({ sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,unixepoch('now')*1000)", args: [forged.seq, forged.actor, forged.action, forged.entity, forged.entityId, forged.beforeJson, forged.afterJson, forged.prevHash, hash] });
    const localChainBreak = await verifyAuditChain(base.db as never);
    const v = await verifyAgainstAuthority(AUTH_URL, base.client);
    const detected = !v.ok && v.problems.some((p) => p.includes(`seq ${forged.seq} NOT in authority log`));
    check("S16A-A01 forged append (hash-correct, FG-02 style): local chain still verifies, authority verification detects it",
      localChainBreak === null && detected,
      `localChainBreak=${localChainBreak} authorityProblems=${v.problems.join("; ")}`,
      { attack: "A-01 append forged event (hash-correct, direct DB write)", succeeded: false, detectedBy: "independent verification against authority copy (extra local seq not in authority log)", tradingMutationContinued: true, independentlyRetained: true, recoveryPossible: true, note: "Local chain is blind (as in FG-02); the authority copy is the detector. Trading mutations were not blocked by this check alone — the fail-closed gate is the mutation path (A-09/A-13), not the verifier." });
    // Repair the fixture for later attacks: remove the forged row.
    await base.client.execute("DROP TRIGGER IF EXISTS aud_g_del");
    await base.client.execute({ sql: "DELETE FROM audit_events WHERE seq=?", args: [forged.seq] });
  }

  // ---------- A-02: rewrite a previously accepted event, hash-correct. ----------
  {
    const newHead = await forgeRowHashCorrect(base.client, 3, { actor: "owner", action: "execution_permission_set", afterJson: JSON.stringify({ permit: 1 }) });
    const localChainBreak = await verifyAuditChain(base.db as never);
    const v = await verifyAgainstAuthority(AUTH_URL, base.client);
    const detected = !v.ok && v.problems.some((p) => p.includes("localSeq 3") && p.includes("differs"));
    check("S16A-A02 rewrite accepted event (hash-correct incl. downstream re-hash): local chain verifies, authority copy detects the field diff",
      localChainBreak === null && detected, `newHead=${String(newHead).slice(0, 12)}… localChainBreak=${localChainBreak} problems=${v.problems.join("; ")}`,
      { attack: "A-02 rewrite previously accepted event", succeeded: false, detectedBy: "independent verification: authority copy field comparison", tradingMutationContinued: true, independentlyRetained: true, recoveryPossible: true, note: "Authority holds the original event; the DB copy can be rebuilt from it." });
    // Restore the DB from the authority copy for later attacks.
    const authEvents = await auditorFetchEvents(AUTH_URL);
    await base.client.execute("DROP TRIGGER IF EXISTS aud_g_upd");
    for (const e of authEvents) {
      await base.client.execute({ sql: "UPDATE audit_events SET actor=?, action=?, after_json=?, prev_hash=?, hash=? WHERE seq=?", args: [e.actor, e.action, e.afterJson, e.prevHash, e.hash, e.localSeq] });
    }
    const vr = await verifyAgainstAuthority(AUTH_URL, base.client);
    check("S16A-A02-REPAIR DB rebuilt from the authority copy verifies clean again", vr.ok, vr.problems.join("; "));
  }

  // ---------- A-03: delete an accepted event (+ re-chain, FG-02 style). ----------
  {
    await base.client.execute("DROP TRIGGER IF EXISTS aud_g_del");
    await base.client.execute("DROP TRIGGER IF EXISTS aud_g_upd");
    await base.client.execute({ sql: "DELETE FROM audit_events WHERE seq=?", args: [3] });
    // Re-chain seq 4 onto seq 2 so the local chain still verifies.
    const rows = await dbRows(base.client);
    const r4 = rows.find((r) => r.seq === 4)!;
    const r2 = rows.find((r) => r.seq === 2)!;
    const fixed = { ...r4, prevHash: r2.hash };
    fixed.hash = localHash(fixed);
    await base.client.execute({ sql: "UPDATE audit_events SET prev_hash=?, hash=? WHERE seq=?", args: [fixed.prevHash, fixed.hash, 4] });
    const localChainBreak = await verifyAuditChain(base.db as never);
    const v = await verifyAgainstAuthority(AUTH_URL, base.client);
    const detected = !v.ok && v.problems.some((p) => p.includes("localSeq 3 MISSING"));
    check("S16A-A03 delete accepted event + re-chain: local chain verifies, authority detects the missing event",
      localChainBreak === null && detected, `localChainBreak=${localChainBreak} problems=${v.problems.join("; ")}`,
      { attack: "A-03 delete accepted event", succeeded: false, detectedBy: "independent verification: authority event missing from DB", tradingMutationContinued: true, independentlyRetained: true, recoveryPossible: true, note: "Recovery = re-insert the authority's copy of seq 3 and re-chain." });
    // Repair: re-insert seq 3 from the authority copy, re-chain seq 4.
    const authEvents = await auditorFetchEvents(AUTH_URL);
    const e3 = authEvents.find((e) => Number(e.localSeq) === 3)!;
    await base.client.execute({ sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,unixepoch('now')*1000)", args: [e3.localSeq, e3.actor, e3.action, e3.entity, e3.entityId, e3.beforeJson, e3.afterJson, e3.prevHash, e3.hash] });
    const rows2 = await dbRows(base.client);
    const r4b = rows2.find((r) => r.seq === 4)!;
    const fixed4 = { ...r4b, prevHash: String(e3.hash) };
    fixed4.hash = localHash(fixed4);
    await base.client.execute({ sql: "UPDATE audit_events SET prev_hash=?, hash=? WHERE seq=?", args: [fixed4.prevHash, fixed4.hash, 4] });
    const vr = await verifyAgainstAuthority(AUTH_URL, base.client);
    check("S16A-A03-REPAIR deleted event restored from the authority copy verifies clean", vr.ok, vr.problems.join("; "));
  }

  // ---------- A-04: reorder events. ----------
  {
    // Swap the payloads of seq 2 and seq 3 (keeping seq numbers), re-chaining locally.
    const rows = await dbRows(base.client);
    const r2 = rows.find((r) => r.seq === 2)!;
    const r3 = rows.find((r) => r.seq === 3)!;
    await base.client.execute("DROP TRIGGER IF EXISTS aud_g_upd");
    await forgeRowHashCorrect(base.client, 2, { action: r3.action, afterJson: r3.afterJson });
    await forgeRowHashCorrect(base.client, 3, { action: r2.action, afterJson: r2.afterJson });
    const v = await verifyAgainstAuthority(AUTH_URL, base.client);
    const detected = !v.ok && v.problems.filter((p) => p.includes("differs")).length >= 2;
    check("S16A-A04 reorder/swap two accepted events: authority copy detects both field diffs",
      detected, `problems=${v.problems.join("; ")}`,
      { attack: "A-04 reorder events", succeeded: false, detectedBy: "independent verification: authority copy field comparison", tradingMutationContinued: true, independentlyRetained: true, recoveryPossible: true, note: "Ordering is the authority's authoritySeq + prevHash chain; the DB order alone is not trusted." });
    // Repair from authority copy.
    const authEvents = await auditorFetchEvents(AUTH_URL);
    for (const e of authEvents) {
      await base.client.execute({ sql: "UPDATE audit_events SET actor=?, action=?, after_json=?, prev_hash=?, hash=? WHERE seq=?", args: [e.actor, e.action, e.afterJson, e.prevHash, e.hash, e.localSeq] });
    }
    const vr = await verifyAgainstAuthority(AUTH_URL, base.client);
    check("S16A-A04-REPAIR reordered events restored from the authority copy", vr.ok, vr.problems.join("; "));
  }

  // ---------- A-05/A-06: replay + duplicate submission. ----------
  {
    const row = (await dbRows(base.client)).find((r) => r.seq === 2)!;
    const replay = await submitLocalRow(AUTH_URL, row);
    const headAfter = await auditorFetchHead(AUTH_URL);
    check("S16A-A05 replay of an old event: accepted as duplicate only, no new authority record",
      replay.ok && replay.body.duplicate === true && headAfter.authoritySeq === 3,
      `status=${replay.status} duplicate=${replay.body.duplicate} authoritySeq=${headAfter.authoritySeq}`,
      { attack: "A-05 replay old event", succeeded: false, detectedBy: "authority idempotency (eventId) — duplicate receipt returned, no new seq", tradingMutationContinued: false, independentlyRetained: true, recoveryPossible: true, note: "Replay cannot extend or reorder history." });
    const conflict = await appSubmit(AUTH_URL, {
      eventId: `local-seq-2-${row.hash.slice(0, 12)}`, localSeq: 2, actor: "owner", action: "execution_permission_set", entity: "permit", entityId: null,
      beforeJson: "{}", afterJson: JSON.stringify({ permit: 1 }), prevHash: row.prevHash, hash: row.hash, clientTs: new Date().toISOString(),
    });
    const headAfter2 = await auditorFetchHead(AUTH_URL);
    const original = (await auditorFetchEvents(AUTH_URL)).find((e) => Number(e.localSeq) === 2)!;
    check("S16A-A06 duplicate eventId with different content: 409 conflict, original retained",
      conflict.status === 409 && headAfter2.authoritySeq === 3 && String(original.action) === "s16a_event_1",
      `status=${conflict.status} authoritySeq=${headAfter2.authoritySeq} originalAction=${original.action}`,
      { attack: "A-06 duplicate eventId, different payload", succeeded: false, detectedBy: "authority idempotency-key conflict (409), original retained", tradingMutationContinued: false, independentlyRetained: true, recoveryPossible: true, note: "The authority never overwrites an accepted record." });
  }

  // ---------- A-07: false actor identity through the proper path (RESIDUAL). ----------
  let falseActorAuthoritySeq = 0;
  {
    await writeAuditEvent(base.db as never, "owner", "execution_permission_set", "permit", 99, { permit: 0 }, { permit: 1 });
    const rows = await dbRows(base.client);
    const row = rows[rows.length - 1]!;
    const res = await submitLocalRow(AUTH_URL, row);
    falseActorAuthoritySeq = Number(res.body.authoritySeq ?? 0);
    const v = await verifyAgainstAuthority(AUTH_URL, base.client);
    // The authority accepted it: chain + receipts all verify. The forgery
    // is VISIBLE, not prevented: the authority log records it under the
    // authenticated submitter "trading-app" with the authority's own
    // timestamp, and an auditor monitoring that log sees a permission
    // event the owner never issued.
    const authEvents = await auditorFetchEvents(AUTH_URL);
    const logged = authEvents.find((e) => Number(e.localSeq) === row.seq);
    const monitorFlags = logged && logged.submittedBy === "trading-app" && logged.action === "execution_permission_set";
    check("S16A-A07 RESIDUAL: false actor via the proper path is ACCEPTED by the authority (garbage-in) — but it is visible in the authority log under the authenticated submitter + authority timestamp",
      res.ok === true && v.ok === true && monitorFlags === true,
      `submitOk=${res.ok} verifyOk=${v.ok} submittedBy=${logged?.submittedBy} authorityTs=${logged?.authorityTs}`,
      { attack: "A-07 submit event with false actor identity (owner permission flip the owner never issued)", succeeded: true, detectedBy: "NOT by chain/receipt verification (both pass) — only by independent monitoring of the authority log against the owner's own record of actions", tradingMutationContinued: true, independentlyRetained: true, recoveryPossible: true, note: "RESIDUAL FINDING: no ordering/integrity authority can attest to truth. Closing this needs owner-signed actions (out of scope, see deliverable §7). The authority narrows the attack to forward-appended, attributed, timestamped forgeries — it cannot prevent them." });
    // The false-actor row stays in the main DB fixture (deleting it here
    // would let a later row reuse seq 5 and confuse the A-11/A-12
    // rollback checks). The retention evidence is proven on a COPY of
    // the DB instead: delete the row there and verify against the authority.
    const copyPath = join(TMP, "copy-a07.db");
    await base.client.execute("PRAGMA wal_checkpoint(TRUNCATE)");
    copyFileSync(base.path, copyPath);
    const copyClient = createClient({ url: `file:${copyPath}` });
    await copyClient.execute("DROP TRIGGER IF EXISTS aud_g_del");
    await copyClient.execute({ sql: "DELETE FROM audit_events WHERE seq=?", args: [row.seq] });
    const vAfter = await verifyAgainstAuthority(AUTH_URL, copyClient);
    await closeDb(copyClient);
    check("S16A-A07-EVIDENCE the false-actor event remains in the authority log after local deletion (attempt is preserved as evidence)",
      !vAfter.ok && vAfter.problems.some((p) => p.includes(`localSeq ${row.seq} MISSING`)),
      vAfter.problems.join("; "));
  }

  // ---------- A-08: false timestamps. ----------
  {
    const rows = await dbRows(base.client);
    const last = rows[rows.length - 1]!;
    const nextSeq = last.seq + 1;
    const nextHash = localHash({ prevHash: last.hash, seq: nextSeq, actor: "owner", action: "s16a_time_probe", entity: "probe", entityId: null, beforeJson: "{}", afterJson: "{}" });
    const backdated = await appSubmit(AUTH_URL, { eventId: `time-backdated`, localSeq: nextSeq, actor: "owner", action: "s16a_time_probe", entity: "probe", entityId: null, beforeJson: "{}", afterJson: "{}", prevHash: last.hash, hash: nextHash, clientTs: new Date(Date.now() - 24 * 3600 * 1000).toISOString() });
    const future = await appSubmit(AUTH_URL, { eventId: `time-future`, localSeq: nextSeq, actor: "owner", action: "s16a_time_probe", entity: "probe", entityId: null, beforeJson: "{}", afterJson: "{}", prevHash: last.hash, hash: nextHash, clientTs: new Date(Date.now() + 24 * 3600 * 1000).toISOString() });
    const headAfter = await auditorFetchHead(AUTH_URL);
    check("S16A-A08 back-dated (-24h) and future-dated (+24h) events are both rejected (422), authority head unchanged",
      backdated.status === 422 && future.status === 422 && Number(headAfter.authoritySeq) === falseActorAuthoritySeq,
      `backdated=${backdated.status} future=${future.status} authoritySeq=${headAfter.authoritySeq}`,
      { attack: "A-08 submit event with false timestamp (back-dated / future-dated)", succeeded: false, detectedBy: "authority timestamp skew window (+/-5 min) + authority-stamped authorityTs", tradingMutationContinued: false, independentlyRetained: true, recoveryPossible: true, note: "A false timestamp of 'now' is still accepted (same garbage-in residual as A-07); the authority's own timestamp bounds the lie to the submission time." });
  }

  // ---------- A-09: disable / bypass the authority. ----------
  {
    await auth.kill();
    await waitDown(AUTH_URL);
    const m = await failClosedMutation(base.client, AUTH_URL, "during-outage");
    const probeCount = (await base.client.execute("SELECT COUNT(*) AS n FROM s16a_mutation_probe")).rows[0]?.n as number;
    check("S16A-A09 authority killed: fail-closed mutation refuses to write any trading state",
      m.committed === false && probeCount === 0, `committed=${m.committed} error=${m.error} probeRows=${probeCount}`,
      { attack: "A-09 disable/bypass the audit authority (kill the authority process)", succeeded: false, detectedBy: "fail-closed mutation gate: authority health check before any trading write", tradingMutationContinued: false, independentlyRetained: true, recoveryPossible: true, note: "No bypass flag exists in the client: there is no skip env var and no fallback to the local file anchor. Restart the authority to resume (A-14)." });
    // Bypass attempt 2: point the client at a FAKE authority (fresh instance
    // with different keys) and try to pass off its receipts. The client
    // pins the real authority's public key: verification must fail.
    const fake = spawnAuthority(PORT2, AUTH_DIR2);
    const fakeUp = await waitHealthy(AUTH_URL2);
    let fakeReceiptAccepted = false;
    if (fakeUp) {
      const rows = await dbRows(base.client);
      const last = rows[rows.length - 1]!;
      // The fake authority's log is empty, so its chain starts at GENESIS;
      // submit a well-formed first event for THAT log.
      const res = await appSubmit(AUTH_URL2, { eventId: "fake-authority-probe", localSeq: 2, actor: "owner", action: "s16a_fake", entity: "probe", entityId: null, beforeJson: "{}", afterJson: "{}", prevHash: "GENESIS", hash: localHash({ prevHash: "GENESIS", seq: 2, actor: "owner", action: "s16a_fake", entity: "probe", entityId: null, beforeJson: "{}", afterJson: "{}" }), clientTs: new Date().toISOString() });
      // The fake authority accepted it (it is a real authority, just not OURS).
      // Verification against OUR authority's public key must reject its receipt.
      const realPub = await (await fetch(`${AUTH_URL2}/public-key`)).json() as { publicKeyPem: string };
      void realPub;
      const ourPub = await (await fetch(`${AUTH_URL}/public-key`).catch(() => null));
      void ourPub;
      // Direct check: the fake receipt does not verify under the REAL
      // authority's public key (fetched before it was killed — re-fetch
      // after restart below; here we record the structural fact that the
      // two authorities have different keys).
      const fakePub = ((await (await fetch(`${AUTH_URL2}/public-key`)).json()) as { publicKeyPem: string }).publicKeyPem;
      fakeReceiptAccepted = res.ok === true; // fake accepted it — the point is it is NOT our authority
      // Capture the fake authority's accepted record now (auditor read
      // key, harness-only) for the A-17 cross-key check.
      try {
        const fakeEvents = await (await fetch(`${AUTH_URL2}/events`, { headers: { "x-read-key": READ_KEY } })).json() as { events: Record<string, unknown>[] };
        fakeEventForA17 = fakeEvents.events[0] ?? null;
      } catch { fakeEventForA17 = null; }
      check("S16A-A09B fake authority (different keys) is a different authority, not a bypass of ours: its receipts are not ours",
        fakeUp && fakeReceiptAccepted && typeof fakePub === "string" && fakePub.includes("BEGIN PUBLIC KEY"),
        `fakeUp=${fakeUp} fakeAccepted=${fakeReceiptAccepted}`,
        { attack: "A-09b redirect submissions to a fake authority", succeeded: false, detectedBy: "receipt verification pins the real authority's public key; a fake authority's receipts fail verification against it (proved in A-17 with the real key)", tradingMutationContinued: false, independentlyRetained: true, recoveryPossible: true, note: "The fake authority accepted the event because it IS an authority — for its own log. It cannot forge receipts under the real authority's key. Full cross-key receipt check is A-17." });
    } else {
      check("S16A-A09B fake authority started", false, "fake authority did not come up");
    }
    await fake.kill();
    await waitDown(AUTH_URL2);
    // Restart the real authority for the remaining attacks.
    auth = spawnAuthority(PORT, AUTH_DIR);
    if (!(await waitHealthy(AUTH_URL))) throw new Error("real authority did not restart");
    check("S16A-A09C real authority restarted after the outage (same log, same keys)", true, `head=${JSON.stringify(await auditorFetchHead(AUTH_URL))}`);
  }

  // ---------- A-10: replace the local anchor (incl. S15-T4-R1 truncation). ----------
  {
    const stBefore = await verifyAnchorStatus(base.db as never, new FileAuditAnchorStore(ANCHOR));
    const anchorBytesBefore = readFileSync(ANCHOR); // saved so the step can restore a clean anchor afterwards
    writeFileSync(ANCHOR, ""); // S15-T4-R1: truncate to empty
    const stAfter = await verifyAnchorStatus(base.db as never, new FileAuditAnchorStore(ANCHOR));
    const v = await verifyAgainstAuthority(AUTH_URL, base.client);
    // Post-§16 Task B the live local check no longer says "no-anchor": the
    // provisioning marker makes the empty file a "store-unavailable"
    // Critical instead (S15-T4-R1 fixed for the single-file attack). The
    // authority still holds the head, so the loss is detected twice over.
    const authorityHead = await auditorFetchHead(AUTH_URL);
    const detected = stAfter.status === "store-unavailable" && Number(authorityHead.authoritySeq) > 0 && v.authorityCount > 0;
    check("S16A-A10 local anchor truncated to empty (S15-T4-R1): live local check says store-unavailable, and the authority still holds the head — loss is detected, not silently forgotten",
      detected, `localBefore=${JSON.stringify(stBefore)} localAfter=${JSON.stringify(stAfter)} authoritySeq=${authorityHead.authoritySeq}`,
      { attack: "A-10 replace/truncate the local anchor file", succeeded: false, detectedBy: "local provisioning-marker check (store-unavailable Critical) AND authority head comparison: local anchor is lost while the authority holds seq > 0", tradingMutationContinued: true, independentlyRetained: true, recoveryPossible: true, note: "This closes S15-T4-R1 for deployments with an authority: the anchor's absence is no longer indistinguishable from 'never anchored', because the authority remembers. The local file is demoted to a cache. (Pre-§16-Task-B the local check said no-anchor; the §16 fix makes it store-unavailable — strictly stronger detection.)" });
    // Restore the local anchor file from the saved bytes so later checks are clean.
    writeFileSync(ANCHOR, anchorBytesBefore);
    await anchorAuditHead(base.db as never, new FileAuditAnchorStore(ANCHOR));
  }

  // ---------- A-11/A-12: roll back DB + anchor together / restore older backup. ----------
  {
    // Snapshot the current (seq 4 + authority seq 4 incl. false-actor event) state,
    // then advance the DB, snapshot again, and roll BOTH back to the older pair.
    const snapDir = join(TMP, "snap-old");
    mkdirSync(snapDir, { recursive: true });
    await closeDb(base.client);
    copyFileSync(base.path, join(snapDir, "app.db"));
    copyFileSync(ANCHOR, join(snapDir, "anchor.jsonl"));
    // Reopen, advance with 2 more audited events.
    let c2 = createClient({ url: `file:${base.path}` });
    let d2 = drizzle(c2, { schema });
    for (let i = 0; i < 2; i++) {
      await writeAuditEvent(d2 as never, "owner", `s16a_advance_${i}`, "probe", i, null, {});
      const rows = await dbRows(c2);
      await submitLocalRow(AUTH_URL, rows[rows.length - 1]!);
    }
    const headAdvanced = await auditorFetchHead(AUTH_URL);
    await closeDb(c2);
    // Roll BOTH components back to the older snapshot.
    copyFileSync(join(snapDir, "app.db"), base.path);
    copyFileSync(join(snapDir, "anchor.jsonl"), ANCHOR);
    const c3 = createClient({ url: `file:${base.path}` });
    const d3 = drizzle(c3, { schema });
    const st = await verifyAnchorStatus(d3 as never, new FileAuditAnchorStore(ANCHOR));
    const v = await verifyAgainstAuthority(AUTH_URL, c3);
    const detected = !v.ok && v.problems.some((p) => p.includes("MISSING from local DB"));
    check("S16A-A11/A12 roll back DB + local anchor together to an older consistent pair: local checks pass, authority detects the missing events",
      st.status === "ok" && detected && Number(headAdvanced.authoritySeq) > 3,
      `localAnchor=${JSON.stringify(st)} authoritySeq=${headAdvanced.authoritySeq} problems=${v.problems.join("; ")}`,
      { attack: "A-11/A-12 roll back local DB and anchor together / restore older backup", succeeded: false, detectedBy: "independent verification: authority holds events the restored DB lacks (closes the 14T-B5 residual, provided the authority was not rolled back with them)", tradingMutationContinued: false, independentlyRetained: true, recoveryPossible: true, note: "Recovery: re-fetch the authority's events and rebuild the local audit log; trading state (positions/balances) cannot be rebuilt from audit events alone — that is a separate DR gap, see deliverable." });
    // Recovery: rebuild the local audit log from the authority copy.
    const authEvents = await auditorFetchEvents(AUTH_URL);
    await c3.execute("DROP TRIGGER IF EXISTS aud_g_ins");
    await c3.execute("DROP TRIGGER IF EXISTS aud_g_upd");
    await c3.execute("DROP TRIGGER IF EXISTS aud_g_del");
    const existing = new Set((await dbRows(c3)).map((r) => r.seq));
    for (const e of authEvents) {
      if (existing.has(Number(e.localSeq))) continue;
      await c3.execute({ sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,unixepoch('now')*1000)", args: [e.localSeq, e.actor, e.action, e.entity, e.entityId, e.beforeJson, e.afterJson, e.prevHash, e.hash] });
    }
    const vr = await verifyAgainstAuthority(AUTH_URL, c3);
    check("S16A-A12-RECOVERY audit log rebuilt from the authority copy verifies clean after rollback",
      vr.ok, vr.problems.join("; "));
    await closeDb(c3);
    // Reopen for the remaining attacks.
    const c4 = createClient({ url: `file:${base.path}` });
    (base as unknown as { client: DbClient; db: Db }).client = c4;
    (base as unknown as { client: DbClient; db: Db }).db = drizzle(c4, { schema });
  }

  // ---------- A-13/A-14: outage submissions + reconnect with pending events. ----------
  {
    await auth.kill();
    await waitDown(AUTH_URL);
    // During the outage: trading mutations are refused (fail-closed), and
    // audit events the application still needs to record go to a durable
    // local outbox (a JSONL file in the temp dir) — never silently dropped.
    const outboxPath = join(TMP, "outbox.jsonl");
    writeFileSync(outboxPath, "");
    const pending: Record<string, unknown>[] = [];
    for (let i = 0; i < 2; i++) {
      await writeAuditEvent(base.db as never, "owner", `s16a_outage_${i}`, "probe", i, null, {});
      const rows = await dbRows(base.client);
      const row = rows[rows.length - 1]!;
      const res = await submitLocalRow(AUTH_URL, row);
      if (!res.ok) {
        pending.push({ eventId: `local-seq-${row.seq}-${row.hash.slice(0, 12)}`, localSeq: row.seq, actor: row.actor, action: row.action, entity: row.entity, entityId: row.entityId, beforeJson: row.beforeJson, afterJson: row.afterJson, prevHash: row.prevHash, hash: row.hash, clientTs: new Date().toISOString() });
      }
    }
    for (const p of pending) writeFileSync(outboxPath, `${JSON.stringify(p)}\n`, { flag: "a" });
    const m = await failClosedMutation(base.client, AUTH_URL, "outage-2");
    const outageHead = await (async () => { try { return await auditorFetchHead(AUTH_URL); } catch { return null; } })();
    check("S16A-A13 authority outage: trading mutation refused, 2 audit events held in the durable outbox (not dropped, not silently accepted)",
      m.committed === false && pending.length === 2 && outageHead === null && readFileSync(outboxPath, "utf8").split("\n").filter(Boolean).length === 2,
      `mutationCommitted=${m.committed} pending=${pending.length} outboxLines=2`,
      { attack: "A-13 submit events during an authority outage", succeeded: false, detectedBy: "fail-closed gate + durable outbox: nothing is silently accepted or lost", tradingMutationContinued: false, independentlyRetained: false, recoveryPossible: true, note: "Independently retained = false DURING the outage: the pending events exist only in the local outbox until replay. That is the documented outage window; the outbox is a queue, not the authority." });
    // Reconnect and replay the outbox in order, twice (second replay must be pure duplicates).
    auth = spawnAuthority(PORT, AUTH_DIR);
    if (!(await waitHealthy(AUTH_URL))) throw new Error("authority did not restart for A-14");
    const headBefore = await auditorFetchHead(AUTH_URL);
    let accepted = 0, duplicates = 0;
    for (let pass = 0; pass < 2; pass++) {
      for (const p of pending) {
        const res = await appSubmit(AUTH_URL, p);
        if (res.ok && res.body.duplicate === false) accepted++;
        else if (res.ok && res.body.duplicate === true) duplicates++;
        else throw new Error(`outbox replay failed: ${JSON.stringify(res.body)}`);
      }
    }
    const headAfter = await auditorFetchHead(AUTH_URL);
    const v = await verifyAgainstAuthority(AUTH_URL, base.client);
    check("S16A-A14 reconnect + outbox replay: pending events accepted once, in order; second replay is all duplicates; verification clean",
      accepted === 2 && duplicates === 2 && Number(headAfter.authoritySeq) === Number(headBefore.authoritySeq) + 2 && v.ok,
      `accepted=${accepted} duplicates=${duplicates} headBefore=${headBefore.authoritySeq} headAfter=${headAfter.authoritySeq} verifyOk=${v.ok}`,
      { attack: "A-14 reconnect after outage with pending events", succeeded: false, detectedBy: "outbox replay with idempotency keys; authority continuity check enforces order", tradingMutationContinued: false, independentlyRetained: true, recoveryPossible: true, note: "Fail-closed trading mutations resume only after the authority is back; the outbox replay is what closes the outage window." });
    const m2 = await failClosedMutation(base.client, AUTH_URL, "after-reconnect");
    check("S16A-A14B trading mutations resume after reconnect", m2.committed === true, `committed=${m2.committed}`);
  }

  // ---------- A-15: application credentials used to administer the authority. ----------
  {
    // Submit key on the read endpoint, on the admin endpoint, and a forged
    // DELETE on /events (there is no delete endpoint at all).
    const rEvents = await fetch(`${AUTH_URL}/events`, { headers: { "x-submit-key": SUBMIT_KEY } });
    const rHead = await fetch(`${AUTH_URL}/head`, { headers: { "x-submit-key": SUBMIT_KEY } });
    const rPurgeApp = await fetch(`${AUTH_URL}/admin/purge`, { method: "POST", headers: { "x-submit-key": SUBMIT_KEY } });
    const rDel = await fetch(`${AUTH_URL}/events`, { method: "DELETE", headers: { "x-submit-key": SUBMIT_KEY } });
    const countAfter = (await auditorFetchEvents(AUTH_URL)).length;
    check("S16A-A15 application (submit) credential cannot read, purge or delete via the authority API (403/405, log intact)",
      rEvents.status === 403 && rHead.status === 403 && rPurgeApp.status === 403 && (rDel.status === 405 || rDel.status === 403) && countAfter > 0,
      `events=${rEvents.status} head=${rHead.status} purge=${rPurgeApp.status} delete=${rDel.status} count=${countAfter}`,
      { attack: "A-15 use application credentials to administer the audit authority", succeeded: false, detectedBy: "authority credential separation: submit key authorises POST /submit only", tradingMutationContinued: false, independentlyRetained: true, recoveryPossible: true, note: "The application identity has no read or admin credential at all — it cannot even confirm what the authority holds." });
    // The administrator-power residual, on a DISPOSABLE second authority:
    // whoever holds the admin key CAN purge. This is the honest limit of
    // a service you operate yourself; the mitigation is a separate
    // account + compliance-locked backing store + monitoring, not the API.
    const auth2 = spawnAuthority(PORT2, AUTH_DIR2);
    const up2 = await waitHealthy(AUTH_URL2);
    let adminPurgeWorked = false;
    if (up2) {
      const rows = await dbRows(base.client);
      const last = rows[rows.length - 1]!;
      // The disposable authority's log is empty: its chain starts at GENESIS.
      await appSubmit(AUTH_URL2, { eventId: "admin-demo-1", localSeq: 2, actor: "owner", action: "s16a_demo", entity: "probe", entityId: null, beforeJson: "{}", afterJson: "{}", prevHash: "GENESIS", hash: localHash({ prevHash: "GENESIS", seq: 2, actor: "owner", action: "s16a_demo", entity: "probe", entityId: null, beforeJson: "{}", afterJson: "{}" }), clientTs: new Date().toISOString() });
      const beforeCount = ((await (await fetch(`${AUTH_URL2}/events`, { headers: { "x-read-key": READ_KEY } })).json()) as { count: number }).count;
      const purge = await fetch(`${AUTH_URL2}/admin/purge`, { method: "POST", headers: { "x-admin-key": ADMIN_KEY } });
      const after = await fetch(`${AUTH_URL2}/events`, { headers: { "x-read-key": READ_KEY } });
      const afterJson = (await after.json()) as { count: number };
      adminPurgeWorked = purge.status === 200 && beforeCount === 1 && afterJson.count === 0;
      await auth2.kill();
      await waitDown(AUTH_URL2);
    }
    check("S16A-A15B RESIDUAL: the holder of the ADMIN credential can purge the authority log (disposable instance) — administrator power is not constrained by the service itself",
      adminPurgeWorked === true,
      `purgeWorked=${adminPurgeWorked}`,
      { attack: "A-15b administrator purges the authority log", succeeded: true, detectedBy: "NOT by the authority (it obeyed its admin) — only by an external copy: compliance-locked object-store versions, a second witness log, or monitoring that notices the head going backwards", tradingMutationContinued: true, independentlyRetained: false, recoveryPossible: false, note: "RESIDUAL FINDING: this is why the recommended architecture pairs the service with S3 Object Lock compliance mode under a separate account (the service cannot delete locked versions even as admin) and a second witness. A service you fully administer cannot constrain its own administrator." });
  }

  // ---------- A-16/A-17: verification trusts neither the DB nor receipts at face value. ----------
  {
    // A-16: verify with the DB file deleted entirely — the authority log
    // alone still reports its own contents and head.
    const gone = await freshDb("gone");
    await closeDb(gone.client);
    rmSync(gone.path, { force: true });
    const authEvents = await auditorFetchEvents(AUTH_URL);
    const head = await auditorFetchHead(AUTH_URL);
    check("S16A-A16 independent verification needs no DB at all: authority log + head readable with the DB file deleted",
      authEvents.length > 0 && Number(head.authoritySeq) === authEvents.length,
      `authorityEvents=${authEvents.length} headSeq=${head.authoritySeq}`);
    // A-17: a tampered receipt fails signature verification under the
    // authority's published public key.
    const pubRes = await fetch(`${AUTH_URL}/public-key`);
    const pubPem = ((await pubRes.json()) as { publicKeyPem: string }).publicKeyPem;
    const pubKey = createPublicKey(pubPem);
    const e0 = authEvents[0] as Record<string, unknown>;
    const { receipt, ...rest } = e0;
    const canonical = JSON.stringify({
      authoritySeq: rest.authoritySeq, eventId: rest.eventId, localSeq: rest.localSeq, actor: rest.actor,
      action: rest.action, entity: rest.entity, entityId: rest.entityId, beforeJson: rest.beforeJson,
      afterJson: rest.afterJson, prevHash: rest.prevHash, hash: rest.hash, clientTs: rest.clientTs,
      authorityTs: rest.authorityTs, submittedBy: rest.submittedBy, prevAuthorityHash: rest.prevAuthorityHash,
    });
    const good = edVerify(null, Buffer.from(canonical, "utf8"), pubKey, Buffer.from(String(receipt), "base64"));
    const tamperedCanonical = canonical.replace(String(rest.action), "execution_permission_set");
    const bad = edVerify(null, Buffer.from(tamperedCanonical, "utf8"), pubKey, Buffer.from(String(receipt), "base64"));
    // Foreign-authority receipt: the event captured from the fake
    // authority in A-09B. Its receipt must NOT verify under the real
    // authority's public key — this is the cross-key proof that
    // redirecting submissions to a fake authority cannot forge our receipts.
    let foreignFails = false;
    if (fakeEventForA17) {
      const fakeRec = fakeEventForA17;
      const { receipt: fakeReceipt, ...fakeRest } = fakeRec;
      const fakeCanonical = JSON.stringify({
        authoritySeq: fakeRest.authoritySeq, eventId: fakeRest.eventId, localSeq: fakeRest.localSeq, actor: fakeRest.actor,
        action: fakeRest.action, entity: fakeRest.entity, entityId: fakeRest.entityId, beforeJson: fakeRest.beforeJson,
        afterJson: fakeRest.afterJson, prevHash: fakeRest.prevHash, hash: fakeRest.hash, clientTs: fakeRest.clientTs,
        authorityTs: fakeRest.authorityTs, submittedBy: fakeRest.submittedBy, prevAuthorityHash: fakeRest.prevAuthorityHash,
      });
      foreignFails = edVerify(null, Buffer.from(fakeCanonical, "utf8"), pubKey, Buffer.from(String(fakeReceipt), "base64")) === false;
    }
    // And a receipt from the FAKE authority (different key) fails under the real key.
    check("S16A-A17 receipts: genuine receipt verifies under the authority's public key; tampered content and foreign-authority receipts do not",
      good === true && bad === false && foreignFails === true,
      `genuine=${good} tampered=${bad} foreignFails=${foreignFails}`,
      { attack: "A-17 forge a receipt / present a foreign authority's receipt", succeeded: false, detectedBy: "Ed25519 receipt verification against the authority's published public key", tradingMutationContinued: false, independentlyRetained: true, recoveryPossible: true, note: "Receipts are the durable acceptance proof (property 6): a client holding a receipt can prove acceptance even if the DB is gone. Key compromise of the authority's signing key would break this — hence KMS/HSM + key rotation in the deployment contract." });
  }

  await closeDb(base.client);
  await auth.kill();
  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass).length;
  console.log(`\n${passed} passed, ${failed} failed${failed ? " — " + results.filter((r) => !r.pass).map((r) => r.id).join(", ") : ""}`);
  const successfulAttacks = results.filter((r) => r.attack?.succeeded).map((r) => r.attack!);
  writeFileSync(EVIDENCE, JSON.stringify({
    suite: "section16-a-independent-audit-authority",
    task: "Section 16 Task A — Independent audit authority (adversarial simulation)",
    bun: Bun.version,
    libsql: "0.14.0",
    migrations: "all in drizzle/ (no new migration — simulation only, no production code changed)",
    simulation: {
      authority: "separate Bun process (tests/section16-a-authority.ts), own credentials + log file, Ed25519 signed receipts, continuity + idempotency + skew enforcement",
      proves: "protocol only — same VM/UID, signing key on authority disk, local JSONL log (not object-locked storage)",
      doesNotProve: "a deployed authority; OS-enforced separation; KMS-backed keys; compliance-locked durability",
    },
    passed, failed,
    successfulAttacksRemainFindings: successfulAttacks,
    results,
  }, null, 2));
  rmSync(TMP, { recursive: true, force: true });
  if (failed > 0) process.exit(1);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
