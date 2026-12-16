/**
 * Section 16 Task B — S15-T4-R1 anchor truncation (P0).
 * Runs ONLY against fresh temp databases built from all migrations in
 * drizzle/ plus temp anchor files. Never touches production. Run with
 * Bun from the repo copy root:
 *   bun tests/section16-b-anchor-truncation.test.ts
 *
 * What this suite proves (S16-B-*), against the §15 probe (head seq 3
 * truncated to "" -> fresh store getHead() === null, verifyAnchorStatus
 * "no-anchor", verifyFullIntegrity ok:true, protected write SUCCEEDED
 * and re-anchored at seq 4):
 * - B-01..B-03: truncation / deletion / rollback-after-provisioning
 *   are now LOUD: fresh store throws AnchorStoreError, verifyAnchorStatus
 *   is store-unavailable, verifyFullIntegrity is Critical
 *   audit-anchor-store-unavailable (ok:false, entries blocked), the
 *   protected write is refused, and nothing is re-initialised (the
 *   anchor file stays empty, the marker is unchanged).
 * - B-04..B-09: the full condition matrix — replacement with a
 *   different head at the same seq, truncated JSON, valid JSON with
 *   missing fields, invalid checksum, old-but-valid anchor (prefix),
 *   corrupt marker, unreadable anchor (directory in place of the
 *   file), missing parent directory (bootstrap preserved).
 * - B-10..B-12: restart persistence (a fresh store on every read still
 *   throws), concurrent health reads (all loud), concurrent write
 *   attempts (all refused, nothing appended).
 * - B-13..B-16: the marker itself — mode 0600, checksummed, refreshed
 *   by an idempotent putHead after a simulated crash between append
 *   and marker write; the owner recovery procedure (reanchorAudit
 *   refuses with a hint, recoverTruncatedAnchor refuses without
 *   confirm, succeeds with confirm, writes the recovery audit event
 *   carrying the lost head, and normal writes resume); recovery
 *   refusals (log rolled back below the marker, marker-row hash
 *   tampered, chain broken, never provisioned, intact anchor).
 * - B-17: bootstrap preserved (never-provisioned empty/missing file
 *   still reads as no-anchor; the first write provisions the marker).
 * - B-18 (RESIDUAL, asserted not hidden): truncating the anchor file
 *   AND deleting the marker together is still indistinguishable from
 *   never provisioned — the marker lives on the same disk under the
 *   same UID and is NOT an independent trust boundary (FG-02 class).
 * - B-19: the out-of-band manifest detects the truncation; restoring
 *   anchor+marker together from a snapshot is the same residual as
 *   B-18 (asserted).
 * - B-20: healthy concurrent writes still work with the marker in
 *   place (no regression from the marker write under the putHead lock).
 *
 * Checks are named S16-B-*. A check titled "RESIDUAL:" asserts an
 * attack that is PROVEN UNDETECTED (the expected outcome is the
 * undetected state — the check passes when the residual reproduces).
 * Bun 1.4.4 (installed); the programme pins 1.3.10 but no 1.3.10
 * binary exists in this environment.
 */
import { createHash } from "node:crypto";
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import {
  writeAuditEvent, setIntegrityAnchorStore, setAuditAnchorGate,
  verifyAuditChain, sha256Hex,
} from "../server/src/execution";
import { FileAuditAnchorStore, AnchorStoreError, verifyAnchorStatus, readProvisioningMarkerFile } from "../server/src/auditAnchor";
import { verifyFullIntegrity, anchorAuditHead, type IntegrityReport } from "../server/src/ledgerVerify";
import { captureBackupManifest, verifyRestoredPair, type BackupManifest } from "../server/src/auditBackup";
import { resolveSecurityConfig, setSecurityConfig, resetSecurityConfig } from "../server/src/securityMode";

const EVIDENCE = "/home/hatch/workspace/goals/forex-trading-platform-with-ai-agents/hidden_files/remediation/evidence/section16-b-test-evidence.json";
const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const TMP = "/tmp/section16-b";
rmSync(TMP, { force: true, recursive: true });
mkdirSync(TMP, { recursive: true });

type Client = ReturnType<typeof createClient>;
type Db = ReturnType<typeof drizzle>;

const results: { id: string; group: string; title: string; pass: boolean; detail: string }[] = [];
function check(id: string, group: string, title: string, pass: boolean, detail = "") {
  results.push({ id, group, title, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} ${detail}`);
}

async function q(c: Client, s: string, args?: unknown[]): Promise<Record<string, number | string | null>[]> {
  return (await c.execute(args === undefined ? s : { sql: s, args: args as never })).rows as Record<string, number | string | null>[];
}
async function applyMigrationFile(c: Client, file: string) {
  const sqlText = readFileSync(MIG_DIR + file, "utf8");
  const stmts = sqlText.split("--> statement-breakpoint").map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
  for (const s of stmts) await c.execute(s);
}
async function freshDb(tag: string): Promise<{ client: Client; db: Db; path: string }> {
  const path = `${TMP}/${tag}.db`;
  rmSync(path, { force: true });
  rmSync(`${path}-wal`, { force: true });
  rmSync(`${path}-shm`, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  for (const f of MIG_FILES) await applyMigrationFile(client, f);
  await client.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, updated_at) VALUES (1, 1000, 1000, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  return { client, db, path };
}
async function closeDb(client: Client) {
  try { await client.execute("PRAGMA wal_checkpoint(TRUNCATE)"); } catch { /* not WAL */ }
  const c = client as unknown as { close?: () => unknown };
  if (typeof c.close === "function") await c.close();
}
async function maxSeq(c: Client): Promise<number> {
  return Number((await q(c, "SELECT COALESCE(MAX(seq), 0) n FROM audit_events"))[0]!.n);
}

function pinOff(anchorPath: string) {
  resetSecurityConfig();
  const cfg = resolveSecurityConfig({ AUDIT_ANCHOR_PATH: anchorPath });
  setSecurityConfig(cfg);
  const store = cfg.anchor.store as FileAuditAnchorStore;
  setAuditAnchorGate(store);
  setIntegrityAnchorStore(store);
  return store;
}
function pinProd(anchorPath: string) {
  resetSecurityConfig();
  const cfg = resolveSecurityConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: anchorPath });
  setSecurityConfig(cfg);
  const store = cfg.anchor.store as FileAuditAnchorStore;
  setAuditAnchorGate(store);
  setIntegrityAnchorStore(store);
  return store;
}
function unpin() {
  resetSecurityConfig();
  setAuditAnchorGate(null);
  setIntegrityAnchorStore(null);
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const NON_OWNER = { source: "local", authenticated: true, userId: "someone-else", ownerUserId: "owner-user", isOwner: false };
function ctxFor(db: Db, viewer?: unknown) {
  const base: Record<string, unknown> = { db: () => db as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);
type Health = { integrity: { auditAnchor: string; auditDetail: string | null; unanchoredEvents: number; security: { productionReady: boolean; productionBlockReason: string | null }; reconciliation: IntegrityReport } };
const getHealth = async (db: Db, viewer?: unknown) =>
  (await (Actions.getHealth.handler as (c: never, a: never) => Promise<Health>)(ctxFor(db, viewer), {}));

const hasCritical = (r: IntegrityReport, code: string) => r.discrepancies.some((d) => d.code === code && d.severity === "critical");
const markerPath = (anchorPath: string) => `${anchorPath}.provisioned.json`;

/** Arm a persistent anchor with two probe events (head seq 3, the
 * §15 probe's exact shape) and return the store + head. */
async function armWithTwoEvents(db: Db, anchorPath: string) {
  const store = pinOff(anchorPath);
  await writeAuditEvent(db as never, "owner", "probe_event", "probe", 1, null, { n: 1 });
  await writeAuditEvent(db as never, "owner", "probe_event", "probe", 2, null, { n: 2 });
  const head = await store.getHead();
  if (!head || head.seq !== 3) throw new Error(`arming failed: head=${JSON.stringify(head)}`);
  return { store, head };
}

async function main() {
  // Merge M4 (§27 fail-closed default, W4): this suite runs unconfigured on
  // disposable DBs — a local-only harness. Without this the fail-closed
  // default refuses the suite's mutations at the authority leg (see
  // s27-merge-log.md / the full-regression triage). The opt-in restores
  // exactly the pre-W4 conditions so the legs under test decide; no check
  // in this file pins the unconfigured-refusal reason, and the authority
  // leg itself is covered by section27-artifact and section26-r253-startup.
  // Never set this in a suite that asserts production behaviour.
  process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
  /* ================= B-01: the §15 probe, after the fix ================= */
  {
    const anchorPath = `${TMP}/b01-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b01");
    const { head } = await armWithTwoEvents(db, anchorPath);
    const markerBefore = readFileSync(markerPath(anchorPath), "utf8");
    writeFileSync(anchorPath, ""); // (4) truncate to zero bytes
    const fresh = new FileAuditAnchorStore(anchorPath); // (5) restart
    let headErr = "";
    try { await fresh.getHead(); } catch (e) { headErr = (e as Error).message; }
    const status = await verifyAnchorStatus(db as never, fresh);
    const report = await verifyFullIntegrity(db as never, { anchorStore: fresh });
    // (7) attempt a protected write with the restarted gate store.
    setAuditAnchorGate(fresh);
    setIntegrityAnchorStore(fresh);
    let writeErr = "";
    try { await writeAuditEvent(db as never, "owner", "probe_event", "probe", 3, null, { n: 3 }); } catch (e) { writeErr = (e as Error).message; }
    const h = await getHealth(db, OWNER_HUMAN);
    const markerAfter = readFileSync(markerPath(anchorPath), "utf8");
    check("S16-B-01", "B", "FIXED (S15-T4-R1): truncating a provisioned anchor to empty is LOUD — fresh store throws (empty after provisioning to seq 3), verifyAnchorStatus store-unavailable, verifyFullIntegrity Critical audit-anchor-store-unavailable (ok:false), the protected write is refused, getHealth reports error, and NOTHING is re-initialised (file still 0 bytes, marker unchanged)",
      head.seq === 3
      && headErr.includes("is empty (0 bytes) after provisioning to seq 3")
      && status.status === "store-unavailable"
      && report.ok === false && report.auditAnchor === "failed" && hasCritical(report, "audit-anchor-store-unavailable")
      && writeErr.includes("store unavailable")
      && h.integrity.auditAnchor === "error" && hasCritical(h.integrity.reconciliation, "audit-anchor-store-unavailable")
      && readFileSync(anchorPath, "utf8").length === 0 && markerBefore === markerAfter
      && (await maxSeq(client)) === 3,
      `headErr=${headErr.slice(0, 110)} status=${status.status} ok=${report.ok} writeErr=${writeErr.slice(0, 80)} health=${h.integrity.auditAnchor} maxSeq=${await maxSeq(client)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-02: deletion after provisioning ================= */
  {
    const anchorPath = `${TMP}/b02-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b02");
    await armWithTwoEvents(db, anchorPath);
    rmSync(anchorPath, { force: true }); // deleted while stopped
    const fresh = new FileAuditAnchorStore(anchorPath);
    let headErr = "";
    try { await fresh.getHead(); } catch (e) { headErr = (e as Error).message; }
    const status = await verifyAnchorStatus(db as never, fresh);
    const report = await verifyFullIntegrity(db as never, { anchorStore: fresh });
    setAuditAnchorGate(fresh);
    let writeErr = "";
    try { await writeAuditEvent(db as never, "owner", "probe_event", "probe", 3, null, { n: 3 }); } catch (e) { writeErr = (e as Error).message; }
    check("S16-B-02", "B", "FIXED: deleting a provisioned anchor across a restart is an outage, not a silent no-anchor — fresh store throws (disappeared after provisioning to seq 3), verifyFullIntegrity Critical, writes refused (supersedes the §14 T1 14T-5 no-anchor expectation, which was itself the defect)",
      headErr.includes("disappeared after provisioning to seq 3")
      && status.status === "store-unavailable"
      && report.ok === false && hasCritical(report, "audit-anchor-store-unavailable")
      && writeErr.includes("store unavailable") && (await maxSeq(client)) === 3,
      `headErr=${headErr.slice(0, 110)} writeErr=${writeErr.slice(0, 80)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-03: replacement with an older valid anchor ================= */
  {
    const anchorPath = `${TMP}/b03-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b03");
    const { store } = await armWithTwoEvents(db, anchorPath);
    const oldBytes = readFileSync(anchorPath, "utf8"); // head seq 3
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 3, null, { n: 3 });
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 4, null, { n: 4 });
    const headNow = await store.getHead();
    writeFileSync(anchorPath, oldBytes); // restore the older valid file
    const fresh = new FileAuditAnchorStore(anchorPath);
    let headErr = "";
    try { await fresh.getHead(); } catch (e) { headErr = (e as Error).message; }
    const report = await verifyFullIntegrity(db as never, { anchorStore: fresh });
    check("S16-B-03", "B", "FIXED: replacing the anchor file with an older internally-valid file is detected — fresh store throws (rolled back below the provisioned head seq 5), verifyFullIntegrity Critical",
      headNow?.seq === 5 && headErr.includes("rolled back below the provisioned head (marker seq 5")
      && report.ok === false && hasCritical(report, "audit-anchor-store-unavailable"),
      `headNow=${headNow?.seq} headErr=${headErr.slice(0, 120)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-04: same seq, different head hash ================= */
  {
    const anchorPath = `${TMP}/b04-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b04");
    const { head } = await armWithTwoEvents(db, anchorPath);
    const lines = readFileSync(anchorPath, "utf8").trim().split("\n");
    const last = JSON.parse(lines[lines.length - 1]!) as Record<string, unknown>;
    last.hash = "0".repeat(64);
    const { recordHash: _drop, ...payload } = last;
    last.recordHash = createHash("sha256").update(JSON.stringify(payload), "utf8").digest("hex");
    lines[lines.length - 1] = JSON.stringify(last);
    writeFileSync(anchorPath, `${lines.join("\n")}\n`); // self-consistent file, different head hash
    const fresh = new FileAuditAnchorStore(anchorPath);
    let headErr = "";
    try { await fresh.getHead(); } catch (e) { headErr = (e as Error).message; }
    const report = await verifyFullIntegrity(db as never, { anchorStore: fresh });
    check("S16-B-04", "B", "FIXED: replacing the anchor file with a self-consistent file carrying a different head hash at the same seq is detected — fresh store throws (does not match the provisioned marker hash), verifyFullIntegrity Critical",
      head.seq === 3 && headErr.includes("does not match the provisioned marker hash")
      && report.ok === false && hasCritical(report, "audit-anchor-store-unavailable"),
      `headErr=${headErr.slice(0, 130)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-05..B-08: corrupt / truncated variants ================= */
  {
    // B-05: truncated JSON (file cut mid-record).
    const anchorPath = `${TMP}/b05-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b05");
    await armWithTwoEvents(db, anchorPath);
    const bytes = readFileSync(anchorPath, "utf8");
    writeFileSync(anchorPath, bytes.slice(0, Math.floor(bytes.length * 0.75))); // cut mid-record (3/4 through the file)
    const fresh = new FileAuditAnchorStore(anchorPath);
    let headErr = "";
    try { await fresh.getHead(); } catch (e) { headErr = (e as Error).message; }
    const report = await verifyFullIntegrity(db as never, { anchorStore: fresh });
    check("S16-B-05", "B", "truncated JSON (file cut mid-record) is corrupt, not a bootstrap — fresh store throws, verifyFullIntegrity Critical audit-anchor-store-unavailable",
      /not valid JSON|recordHash checksum mismatch|store is corrupt/.test(headErr)
      && report.ok === false && hasCritical(report, "audit-anchor-store-unavailable"),
      `headErr=${headErr.slice(0, 120)}`);
    unpin();
    await closeDb(client);
  }
  {
    // B-06: valid JSON with missing fields.
    const anchorPath = `${TMP}/b06-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b06");
    await armWithTwoEvents(db, anchorPath);
    const lines = readFileSync(anchorPath, "utf8").trim().split("\n");
    const rec = JSON.parse(lines[0]!) as Record<string, unknown>;
    delete rec.recordHash;
    delete rec.hash;
    lines[0] = JSON.stringify(rec);
    writeFileSync(anchorPath, `${lines.join("\n")}\n`);
    const fresh = new FileAuditAnchorStore(anchorPath);
    let headErr = "";
    try { await fresh.getHead(); } catch (e) { headErr = (e as Error).message; }
    check("S16-B-06", "B", "valid JSON with missing fields is corrupt — fresh store throws (bad hash / checksum), never a silent bootstrap",
      /bad hash|recordHash|store is corrupt/.test(headErr), `headErr=${headErr.slice(0, 120)}`);
    unpin();
    await closeDb(client);
  }
  {
    // B-07: invalid checksum (recordHash tampered).
    const anchorPath = `${TMP}/b07-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b07");
    await armWithTwoEvents(db, anchorPath);
    const lines = readFileSync(anchorPath, "utf8").trim().split("\n");
    const rec = JSON.parse(lines[lines.length - 1]!) as Record<string, unknown>;
    rec.recordHash = "f".repeat(64);
    lines[lines.length - 1] = JSON.stringify(rec);
    writeFileSync(anchorPath, `${lines.join("\n")}\n`);
    const fresh = new FileAuditAnchorStore(anchorPath);
    let headErr = "";
    try { await fresh.getHead(); } catch (e) { headErr = (e as Error).message; }
    check("S16-B-07", "B", "invalid checksum (recordHash tampered) is corrupt — fresh store throws (recordHash checksum mismatch)",
      headErr.includes("recordHash checksum mismatch"), `headErr=${headErr.slice(0, 120)}`);
    unpin();
    await closeDb(client);
  }
  {
    // B-08: old but internally valid anchor — a valid PREFIX of the file.
    const anchorPath = `${TMP}/b08-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b08");
    await armWithTwoEvents(db, anchorPath);
    const lines = readFileSync(anchorPath, "utf8").trim().split("\n");
    writeFileSync(anchorPath, `${lines[0]}\n`); // keep only the first (genesis) record
    const fresh = new FileAuditAnchorStore(anchorPath);
    let headErr = "";
    try { await fresh.getHead(); } catch (e) { headErr = (e as Error).message; }
    const report = await verifyFullIntegrity(db as never, { anchorStore: fresh });
    check("S16-B-08", "B", "an old but internally valid anchor (valid prefix, fewer records than the marker) is detected — fresh store throws (rolled back below the provisioned head / fewer records), verifyFullIntegrity Critical",
      (/rolled back below the provisioned head/.test(headErr) || /holds 1 record\(s\) but the provisioning marker records/.test(headErr))
      && report.ok === false && hasCritical(report, "audit-anchor-store-unavailable"),
      `headErr=${headErr.slice(0, 130)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-09: unreadable / corrupt marker ================= */
  {
    // B-09a: anchor path is a directory (unreadable as a file).
    const anchorPath = `${TMP}/b09a-anchor.jsonl`;
    rmSync(anchorPath, { force: true, recursive: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b09a");
    await armWithTwoEvents(db, anchorPath);
    rmSync(anchorPath, { force: true });
    mkdirSync(anchorPath);
    const fresh = new FileAuditAnchorStore(anchorPath);
    let headErr = "";
    try { await fresh.getHead(); } catch (e) { headErr = (e as Error).message; }
    const report = await verifyFullIntegrity(db as never, { anchorStore: fresh });
    check("S16-B-09a", "B", "unreadable anchor file (a directory in place of the file) is an outage — fresh store throws, verifyFullIntegrity Critical (never a silent bootstrap)",
      headErr.length > 0 && report.ok === false && hasCritical(report, "audit-anchor-store-unavailable"),
      `headErr=${headErr.slice(0, 120)}`);
    unpin();
    await closeDb(client);
    rmSync(anchorPath, { force: true, recursive: true });
  }
  {
    // B-09b: corrupt provisioning marker (invalid JSON) is an outage.
    const anchorPath = `${TMP}/b09b-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b09b");
    await armWithTwoEvents(db, anchorPath);
    writeFileSync(markerPath(anchorPath), "this is not json\n");
    const fresh = new FileAuditAnchorStore(anchorPath);
    let headErr = "";
    try { await fresh.getHead(); } catch (e) { headErr = (e as Error).message; }
    check("S16-B-09b", "B", "a corrupt provisioning marker (invalid JSON) is an outage, not a silent bootstrap — fresh store throws naming the marker",
      headErr.includes("provisioning marker") && /not valid JSON|corrupt/.test(headErr),
      `headErr=${headErr.slice(0, 130)}`);
    unpin();
    await closeDb(client);
  }
  {
    // B-09c: anchor path under a FILE (ENOTDIR) is an outage.
    const anchorPath = `${TMP}/b09c-notadir/anchor.jsonl`;
    rmSync(`${TMP}/b09c-notadir`, { force: true });
    writeFileSync(`${TMP}/b09c-notadir`, "a file, not a directory");
    const { client, db } = await freshDb("b09c");
    const fresh = new FileAuditAnchorStore(anchorPath);
    let headErr = "";
    try { await fresh.getHead(); } catch (e) { headErr = (e as Error).message; }
    check("S16-B-09c", "B", "an anchor path under a non-directory (ENOTDIR) is an outage — fresh store throws (cannot stat), never a silent no-anchor (§14 T3 stat-first behaviour preserved)",
      headErr.includes("cannot stat"), `headErr=${headErr.slice(0, 120)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-10: missing parent directory (bootstrap) ================= */
  {
    const anchorPath = `${TMP}/b10-missing-dir/anchor.jsonl`;
    rmSync(`${TMP}/b10-missing-dir`, { force: true, recursive: true });
    const { client, db } = await freshDb("b10");
    const fresh = new FileAuditAnchorStore(anchorPath);
    const status = await verifyAnchorStatus(db as never, fresh);
    const head = await fresh.getHead();
    check("S16-B-10", "B", "missing parent directory with NO marker is still the genuine never-provisioned bootstrap — fresh store reads no-anchor (head null), not an outage; the write then fails closed after commit exactly as §14 T1 14T-3a proved",
      status.status === "no-anchor" && head === null,
      `status=${JSON.stringify(status)} head=${JSON.stringify(head)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-11: restart persistence + concurrency ================= */
  {
    const anchorPath = `${TMP}/b11-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b11");
    await armWithTwoEvents(db, anchorPath);
    writeFileSync(anchorPath, "");
    // Restart after the condition, twice: the loss is durable state,
    // not in-memory — every fresh store throws.
    const errs: string[] = [];
    for (let i = 0; i < 2; i++) {
      try { await new FileAuditAnchorStore(anchorPath).getHead(); errs.push("NO-THROW"); } catch (e) { errs.push((e as Error).message); }
    }
    // Concurrent health reads: all loud, none silently passes.
    const reads = await Promise.all(
      Array.from({ length: 10 }, async () => {
        try {
          const r = await verifyFullIntegrity(db as never, { anchorStore: new FileAuditAnchorStore(anchorPath) });
          return r.ok ? "SILENT-OK" : "critical";
        } catch {
          return "threw";
        }
      }),
    );
    // Concurrent write attempts: all refused, nothing appended.
    setAuditAnchorGate(new FileAuditAnchorStore(anchorPath));
    const writes = await Promise.all(
      Array.from({ length: 5 }, async (_, i) => {
        try {
          await writeAuditEvent(db as never, "owner", "probe_event", "probe", 10 + i, null, { n: i });
          return "SUCCEEDED";
        } catch (e) {
          return (e as Error).message.includes("store unavailable") ? "refused" : `other:${(e as Error).message.slice(0, 40)}`;
        }
      }),
    );
    check("S16-B-11", "B", "restart persistence + concurrency: the truncation survives restarts (two fresh stores both throw) and concurrent readers/writers — 10 concurrent integrity reads all report Critical (none silently ok) and 5 concurrent protected writes are all refused with the file still empty and maxSeq still 3",
      errs.every((e) => e.includes("is empty (0 bytes) after provisioning"))
      && reads.every((r) => r === "critical")
      && writes.every((w) => w === "refused")
      && readFileSync(anchorPath, "utf8").length === 0 && (await maxSeq(client)) === 3,
      `restarts=${errs.map((e) => e.slice(0, 30)).join(" | ")} reads=${JSON.stringify(reads)} writes=${JSON.stringify(writes)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-12: production mode after truncation ================= */
  {
    const anchorPath = `${TMP}/b12-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b12");
    const store = pinProd(anchorPath);
    await call(db, "reanchorAudit", OWNER_HUMAN, {});
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 1, null, { n: 1 });
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 2, null, { n: 2 });
    const headBefore = await store.getHead();
    // §25: reanchorAudit now goes through the MutationService, so the
    // re-anchor itself is audited (one audit_reanchored event, seq 2
    // here) — the store head and maxSeq are therefore one higher than
    // under the old unaudited handler (3 → 4). The protected write
    // below is still refused and still adds no event.
    const reanchorEvents = Number(((await client.execute("SELECT COUNT(*) c FROM audit_events WHERE action = 'audit_reanchored'")).rows[0] as { c: number }).c);
    writeFileSync(anchorPath, "");
    const h = await getHealth(db, OWNER_HUMAN);
    let entryErr = "";
    try { await writeAuditEvent(db as never, "owner", "probe_event", "probe", 3, null, { n: 3 }); } catch (e) { entryErr = (e as Error).message; }
    check("S16-B-12", "B", "production mode after truncation: getHealth reports productionReady false with auditAnchor error, the protected write throws (production gate), and the anchor head before truncation was seq 4 (§25: +1 is the audited re-anchor event)",
      headBefore?.seq === 4 && h.integrity.auditAnchor === "error" && h.integrity.security.productionReady === false
      && entryErr.includes("store unavailable") && (await maxSeq(client)) === 4 && reanchorEvents === 1,
      `headBefore=${headBefore?.seq} health=${h.integrity.auditAnchor} ready=${h.integrity.security.productionReady} entryErr=${entryErr.slice(0, 90)} reanchorEvents=${reanchorEvents}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-13: the marker itself ================= */
  {
    const anchorPath = `${TMP}/b13-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b13");
    const { store, head } = await armWithTwoEvents(db, anchorPath);
    const marker = readProvisioningMarkerFile(anchorPath);
    const mode = statSync(markerPath(anchorPath)).mode & 0o777;
    // Simulated crash between the anchor append and the marker write:
    // delete the marker, then an idempotent putHead of the same head
    // must refresh it (the marker is a lower bound; a lagging marker
    // is legitimate and healed by the next putHead).
    rmSync(markerPath(anchorPath), { force: true });
    await store.putHead(head);
    const markerAfter = readProvisioningMarkerFile(anchorPath);
    // Marker content: checksummed, same chain, head matches.
    const raw = JSON.parse(readFileSync(markerPath(anchorPath), "utf8")) as Record<string, unknown>;
    const { recordHash: _rh, ...payload } = raw;
    const recomputed = createHash("sha256").update(JSON.stringify(payload), "utf8").digest("hex");
    check("S16-B-13", "B", "the marker is real state: it exists after provisioning (mode 0600), records the head seq/hash with a valid checksum, and an idempotent putHead refreshes it after a simulated crash between the anchor append and the marker write",
      marker !== null && marker.seq === 3 && marker.hash === head.hash && marker.recordCount === 2
      && mode === 0o600 && markerAfter !== null && markerAfter.seq === 3 && recomputed === raw.recordHash,
      `marker=${JSON.stringify(marker)} mode=${mode.toString(8)} after=${JSON.stringify(markerAfter)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-14: owner recovery procedure ================= */
  {
    // B-14a: truncation -> reanchorAudit refuses (with hint) ->
    // recoverTruncatedAnchor refuses without confirm, refuses for a
    // non-owner, succeeds with confirm -> recovery audit event ->
    // verifyFullIntegrity ok, writes resume.
    const anchorPath = `${TMP}/b14a-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b14a");
    const { head } = await armWithTwoEvents(db, anchorPath);
    writeFileSync(anchorPath, "");
    let reanchorErr = "";
    try { await call(db, "reanchorAudit", OWNER_HUMAN, {}); } catch (e) { reanchorErr = (e as Error).message; }
    let noConfirmErr = "";
    try { await call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: false }); } catch (e) { noConfirmErr = (e as Error).message; }
    let nonOwnerErr = "";
    try { await call(db, "recoverTruncatedAnchor", NON_OWNER, { confirm: true }); } catch (e) { nonOwnerErr = (e as Error).message; }
    const rec = await call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true }) as { anchoredSeq: number; lostSeq: number; lostHash: string; fileState: string; preservedPath: string | null; recoveryEventSeq: number; detail: string };
    const report = await verifyFullIntegrity(db as never, { anchorStore: new FileAuditAnchorStore(anchorPath) });
    const recoveryRow = (await q(client, "SELECT action, after_json FROM audit_events WHERE action='anchor_truncation_recovered'"))[0];
    const headAfter = await new FileAuditAnchorStore(anchorPath).getHead();
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 9, null, { n: 9 });
    const headFinal = await new FileAuditAnchorStore(anchorPath).getHead();
    check("S16-B-14a", "B", "owner recovery after TRUNCATION: reanchorAudit refuses (and names recoverTruncatedAnchor), recovery refuses without confirm and for a non-owner, succeeds with confirm (lostSeq 3, fileState empty, anchoredSeq 3), writes an anchor_truncation_recovered audit event carrying the lost head, verifyFullIntegrity is ok again, and normal writes resume",
      reanchorErr.includes("re-anchor refused") && reanchorErr.includes("recoverTruncatedAnchor")
      && noConfirmErr.includes("confirm=true")
      && nonOwnerErr.length > 0
      && rec.anchoredSeq === 3 && rec.lostSeq === 3 && rec.lostHash === head.hash && rec.fileState === "empty" && rec.preservedPath === null
      && recoveryRow !== undefined && String(recoveryRow.after_json).includes(head.hash)
      && report.ok === true && headAfter?.seq === rec.recoveryEventSeq && headFinal?.seq === rec.recoveryEventSeq + 1,
      `reanchorErr=${reanchorErr.slice(0, 100)} noConfirm=${noConfirmErr.slice(0, 70)} rec=${JSON.stringify(rec)} reportOk=${report.ok} headAfter=${headAfter?.seq} headFinal=${headFinal?.seq}`);
    unpin();
    await closeDb(client);
  }
  {
    // B-14b: recovery after DELETION (fileState deleted).
    const anchorPath = `${TMP}/b14b-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b14b");
    const { head } = await armWithTwoEvents(db, anchorPath);
    rmSync(anchorPath, { force: true });
    const rec = await call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true }) as { anchoredSeq: number; lostSeq: number; fileState: string };
    const report = await verifyFullIntegrity(db as never, { anchorStore: new FileAuditAnchorStore(anchorPath) });
    check("S16-B-14b", "B", "owner recovery after DELETION: succeeds with fileState deleted, lostSeq 3, verifyFullIntegrity ok again",
      rec.anchoredSeq === 3 && rec.lostSeq === 3 && rec.fileState === "deleted" && report.ok === true,
      `rec=${JSON.stringify(rec)} reportOk=${report.ok}`);
    unpin();
    await closeDb(client);
  }
  {
    // B-14c: recovery after CORRUPTION preserves the corrupt file.
    const anchorPath = `${TMP}/b14c-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b14c");
    await armWithTwoEvents(db, anchorPath);
    writeFileSync(anchorPath, "garbage — not json\n");
    const rec = await call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true }) as { anchoredSeq: number; fileState: string; preservedPath: string | null };
    const preserved = rec.preservedPath !== null && existsSync(rec.preservedPath) && readFileSync(rec.preservedPath, "utf8") === "garbage — not json\n";
    const report = await verifyFullIntegrity(db as never, { anchorStore: new FileAuditAnchorStore(anchorPath) });
    check("S16-B-14c", "B", "owner recovery after CORRUPTION: succeeds with fileState corrupt, the corrupt file is PRESERVED by renaming (bytes intact at the preserved path, never overwritten), verifyFullIntegrity ok again",
      rec.anchoredSeq === 3 && rec.fileState === "corrupt" && preserved && report.ok === true,
      `rec=${JSON.stringify(rec)} preserved=${preserved} reportOk=${report.ok}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-15: recovery refusals ================= */
  {
    // B-15a: log rolled back below the marker seq -> recovery refuses.
    const anchorPath = `${TMP}/b15a-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b15a");
    await armWithTwoEvents(db, anchorPath); // head seq 3
    writeFileSync(anchorPath, "");
    await client.execute("DROP TRIGGER IF EXISTS aud_g_del");
    await client.execute("DELETE FROM audit_events WHERE seq >= 3");
    // §28 fixture migration: restore the CANONICAL migration-0023 body.
    // The simplified body used pre-§28 is now (correctly) refused by the
    // guard-trigger canonical-body check before recovery reaches the
    // marker/rollback refusal asserted below; restoring the exact
    // canonical body keeps S16-B-15a proving the marker leg itself.
    await client.execute("CREATE TRIGGER `aud_g_del` BEFORE DELETE ON `audit_events` BEGIN SELECT RAISE(ABORT, 'audit_events are append-only: DELETE prohibited'); END");
    let recErr = "";
    try { await call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true }); } catch (e) { recErr = (e as Error).message; }
    check("S16-B-15a", "B", "recovery REFUSES when the log itself was rolled back below the provisioned head (head seq 2 < marker seq 3) — restore from backup, do not re-anchor over it",
      recErr.includes("BELOW the provisioned anchor head"),
      `recErr=${recErr.slice(0, 130)}`);
    unpin();
    await closeDb(client);
  }
  {
    // B-15b: row at the marker seq tampered (hash differs) -> refuses.
    const anchorPath = `${TMP}/b15b-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b15b");
    await armWithTwoEvents(db, anchorPath);
    writeFileSync(anchorPath, "");
    await client.execute("DROP TRIGGER aud_g_upd");
    await client.execute("UPDATE audit_events SET after_json='{\"tampered\":true}' WHERE seq=3");
    // Re-link the chain so the chain verifies but the seq-3 hash moved.
    const rows = await q(client, "SELECT seq, actor, action, entity, entity_id, before_json, after_json, prev_hash FROM audit_events ORDER BY seq ASC");
    let prev = "";
    for (const r of rows) {
      const seq = r.seq as number;
      if (seq === 1) { prev = "GENESIS"; continue; }
      const h = sha256Hex(`${prev}|${seq}|${r.actor}|${r.action}|${r.entity}|${r.entity_id ?? ""}|${r.before_json}|${r.after_json}`);
      await client.execute({ sql: "UPDATE audit_events SET prev_hash=?, hash=? WHERE seq=?", args: [prev, h, seq] });
      prev = h;
    }
    // §28 fixture migration: canonical migration-0023 body, as in
    // S16-B-15a — otherwise the canonical-body check refuses recovery
    // before the marker-hash refusal asserted below can fire.
    await client.execute("CREATE TRIGGER `aud_g_upd` BEFORE UPDATE ON `audit_events` BEGIN SELECT RAISE(ABORT, 'audit_events are append-only: UPDATE prohibited'); END");
    const chainBroken = await verifyAuditChain(db as never);
    let recErr = "";
    try { await call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true }); } catch (e) { recErr = (e as Error).message; }
    check("S16-B-15b", "B", "recovery REFUSES when the audit row at the provisioned seq no longer carries the marker hash (chain re-linked and verifying, so only the marker catches it)",
      chainBroken === null && recErr.includes("does not carry the marker hash"),
      `chainBroken=${chainBroken} recErr=${recErr.slice(0, 130)}`);
    unpin();
    await closeDb(client);
  }
  {
    // B-15c: never provisioned -> recovery refuses (use reanchorAudit).
    const anchorPath = `${TMP}/b15c-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b15c");
    // Pin the file store in the security config (so recovery sees a
    // file store) but disarm the write gate, so the probe event below
    // does NOT provision the marker — the store stays configured but
    // never provisioned.
    pinOff(anchorPath);
    setAuditAnchorGate(null);
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 1, null, { n: 1 });
    let recErr = "";
    try { await call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true }); } catch (e) { recErr = (e as Error).message; }
    check("S16-B-15c", "B", "recovery REFUSES when the store was never provisioned (no marker) — the normal reanchorAudit path applies, not provisioning-loss recovery",
      recErr.includes("no provisioning marker exists"),
      `recErr=${recErr.slice(0, 120)}`);
    unpin();
    await closeDb(client);
  }
  {
    // B-15d: intact anchor -> recovery refuses (not a loss).
    const anchorPath = `${TMP}/b15d-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b15d");
    await armWithTwoEvents(db, anchorPath);
    let recErr = "";
    try { await call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true }); } catch (e) { recErr = (e as Error).message; }
    check("S16-B-15d", "B", "recovery REFUSES when the anchor file is intact — this is not a provisioning loss; reanchorAudit is the path for an intact anchor",
      recErr.includes("anchor file is intact"),
      `recErr=${recErr.slice(0, 120)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-16: bootstrap preserved ================= */
  {
    const anchorPath = `${TMP}/b16-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b16");
    const fresh = new FileAuditAnchorStore(anchorPath);
    const statusBefore = await verifyAnchorStatus(db as never, fresh);
    const headBefore = await fresh.getHead();
    const store = pinOff(anchorPath);
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 1, null, { n: 1 });
    const headAfter = await store.getHead();
    const marker = readProvisioningMarkerFile(anchorPath);
    check("S16-B-16", "B", "bootstrap preserved: a never-provisioned missing file still reads as no-anchor (head null), the first guarded write succeeds, and that write provisions the marker (seq 2: genesis + 1 event)",
      statusBefore.status === "no-anchor" && headBefore === null
      && headAfter?.seq === 2 && marker !== null && marker.seq === 2 && marker.hash === headAfter.hash,
      `statusBefore=${statusBefore.status} headAfter=${JSON.stringify(headAfter)} marker=${JSON.stringify(marker)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-17: RESIDUAL — both files gone ================= */
  {
    const anchorPath = `${TMP}/b17-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b17");
    await armWithTwoEvents(db, anchorPath);
    writeFileSync(anchorPath, "");
    rmSync(markerPath(anchorPath), { force: true }); // attacker removes BOTH files' evidence
    const fresh = new FileAuditAnchorStore(anchorPath);
    const status = await verifyAnchorStatus(db as never, fresh);
    const report = await verifyFullIntegrity(db as never, { anchorStore: fresh });
    check("S16-B-17", "B", "RESIDUAL: truncating the anchor file AND deleting the marker together is STILL UNDETECTABLE — fresh store reports no-anchor and verifyFullIntegrity is ok (warning only). The marker lives on the same disk under the same UID as the anchor file and is NOT an independent trust boundary; only an out-of-band manifest or an external anchor (D-7) closes this",
      status.status === "no-anchor" && report.ok === true && report.auditAnchor === "unanchored",
      `status=${JSON.stringify(status)} ok=${report.ok} anchor=${report.auditAnchor}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-18: manifest + snapshot restore ================= */
  {
    const anchorPath = `${TMP}/b18-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b18");
    const store = pinOff(anchorPath);
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 1, null, { n: 1 });
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 2, null, { n: 2 });
    const manifest = await captureBackupManifest(db as never, store);
    const snapAnchor = readFileSync(anchorPath, "utf8");
    const snapMarker = readFileSync(markerPath(anchorPath), "utf8");
    // Truncate the anchor file: the manifest now rejects the pair.
    writeFileSync(anchorPath, "");
    const vTrunc = await verifyRestoredPair(db as never, new FileAuditAnchorStore(anchorPath), manifest);
    // Restore anchor+marker together from the snapshot: the pair
    // verifies again (the manifest is the out-of-band detector).
    writeFileSync(anchorPath, snapAnchor);
    writeFileSync(markerPath(anchorPath), snapMarker);
    const vRestored = await verifyRestoredPair(db as never, new FileAuditAnchorStore(anchorPath), manifest);
    // Restore the anchor file WITHOUT its marker: the marker check fails.
    rmSync(markerPath(anchorPath), { force: true });
    const vNoMarker = await verifyRestoredPair(db as never, new FileAuditAnchorStore(anchorPath), manifest);
    const markerCheck = vNoMarker.checks.find((c) => c.id === "anchor-marker-bytes");
    check("S16-B-18", "B", "manifest: a truncated anchor is REJECTED against the out-of-band manifest; restoring anchor+marker together verifies again; restoring the anchor file WITHOUT its marker fails the new anchor-marker-bytes check",
      vTrunc.ok === false && vRestored.ok === true
      && vNoMarker.ok === false && markerCheck !== undefined && markerCheck.pass === false,
      `truncOk=${vTrunc.ok} restoredOk=${vRestored.ok} noMarkerOk=${vNoMarker.ok} markerCheck=${JSON.stringify(markerCheck)} manifestMarkerSha=${String(manifest.anchorMarkerSha256).slice(0, 12)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-19: healthy concurrent writes (no regression) ================= */
  {
    const anchorPath = `${TMP}/b19-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("b19");
    pinOff(anchorPath);
    const writes = await Promise.all(
      Array.from({ length: 10 }, async (_, i) =>
        writeAuditEvent(db as never, "owner", "probe_event", "probe", i, null, { n: i }).then(
          () => "ok",
          (e) => `ERR ${(e as Error).message.slice(0, 60)}`,
        ),
      ),
    );
    const head = await new FileAuditAnchorStore(anchorPath).getHead();
    const marker = readProvisioningMarkerFile(anchorPath);
    const report = await verifyFullIntegrity(db as never, { anchorStore: new FileAuditAnchorStore(anchorPath) });
    check("S16-B-19", "B", "no regression: 10 concurrent guarded writes all succeed with the marker in place — anchor head tracks the log head (seq 11), the marker tracks the head, verifyFullIntegrity ok",
      writes.every((w) => w === "ok") && head?.seq === 11 && marker?.seq === 11 && marker.hash === head.hash && report.ok === true,
      `writes=${JSON.stringify(writes)} head=${JSON.stringify(head)} markerSeq=${marker?.seq} ok=${report.ok}`);
    unpin();
    await closeDb(client);
  }

  /* ================= B-20: cross-process hammer (14T-7 race guard) ================= */
  {
    // §16 marker-first race (found by 14T-7): readRecords used to read
    // the anchor file first and the marker second, so a concurrent
    // putHead landing between the two reads false-positived as
    // "rolled back" and refused a writer. Six separate processes x 5
    // writes must all land now (the marker is read first).
    const anchorPath = `${TMP}/b20-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(markerPath(anchorPath), { force: true });
    rmSync(`${anchorPath}.lock`, { force: true });
    const { client, db } = await freshDb("b20");
    await closeDb(client);
    const dbPath = `${TMP}/b20.db`;
    const WT = new URL("../", import.meta.url).pathname;
    const probe = `
const { createClient } = await import(${JSON.stringify(`${WT}node_modules/@libsql/client/lib-esm/node.js`)});
const { drizzle } = await import(${JSON.stringify(`${WT}node_modules/drizzle-orm/libsql/index.js`)});
const schema = await import(${JSON.stringify(`${WT}server/src/schema.ts`)});
const { setAuditAnchorGate, writeAuditEvent } = await import(${JSON.stringify(`${WT}server/src/execution.ts`)});
const { FileAuditAnchorStore } = await import(${JSON.stringify(`${WT}server/src/auditAnchor.ts`)});
const client = createClient({ url: "file:" + process.env.DB });
const db = drizzle(client, { schema });
setAuditAnchorGate(new FileAuditAnchorStore(process.env.ANCHOR));
const tag = process.env.TAG;
let fail = "";
let n = 0;
try {
  for (let i = 0; i < 5; i++) { await writeAuditEvent(db, tag, "hammer_" + i, "probe", i, null, { i }); n++; }
} catch (e) { fail = String(e?.message ?? e).slice(0, 300); }
console.log(JSON.stringify({ tag, n, fail }));
client.close();
`;
    const procs = [];
    for (let k = 0; k < 6; k++) {
      procs.push(Bun.spawn(["bun", "-e", probe], { env: { ...process.env, DB: dbPath, ANCHOR: anchorPath, TAG: `w${k}` }, stdout: "pipe", stderr: "pipe" }));
    }
    const outs: { tag: string; n: number; fail: string }[] = [];
    for (const p of procs) {
      const out = await new Response(p.stdout).text();
      await p.exited;
      try { outs.push(JSON.parse(out.trim())); } catch { outs.push({ tag: "?", n: 0, fail: `unparsable: ${out.slice(0, 150)}` }); }
    }
    const verifyClient = createClient({ url: `file:${dbPath}` });
    const rows = (await verifyClient.execute("SELECT seq FROM audit_events ORDER BY seq")).rows.map((r) => r.seq as number);
    const head = await new FileAuditAnchorStore(anchorPath).getHead();
    const marker = readProvisioningMarkerFile(anchorPath);
    const contiguous = rows.length === 31 && rows.every((s, i) => s === i + 1);
    check("S16-B-20", "B", "cross-process hammer (14T-7 race guard): 6 separate processes x 5 guarded writes all land (30 events, seqs contiguous 1..31), anchor head == DB head == 31, marker tracks the head — no writer is refused by a marker/file read-order race",
      outs.every((o) => o.fail === "" && o.n === 5) && contiguous && head?.seq === 31 && marker?.seq === 31 && marker.hash === head.hash,
      `writers=${JSON.stringify(outs.map((o) => `${o.tag}:${o.n}${o.fail ? ` FAIL ${o.fail.slice(0, 80)}` : ""}`))} rows=${rows.length} head=${head?.seq} markerSeq=${marker?.seq}`);
    verifyClient.close();
  }

  /* ================= SUMMARY ================= */
  unpin();
  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass);
  console.log(`\n==== section16-b: ${passed}/${results.length} PASS ====`);
  if (failed.length > 0) console.log(`FAILED: ${failed.map((f) => f.id).join(", ")}`);
  writeFileSync(EVIDENCE, JSON.stringify({
    suite: "section16-b-anchor-truncation",
    bun: Bun.version,
    dateUtc: new Date().toISOString(),
    passed, total: results.length,
    failedIds: failed.map((f) => f.id),
    checks: results,
  }, null, 2));
  console.log(`evidence: ${EVIDENCE}`);
  if (failed.length > 0) process.exit(1);
}

await main();
