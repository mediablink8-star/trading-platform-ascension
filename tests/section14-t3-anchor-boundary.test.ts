/**
 * Section 14 Task 3 — Independent anchor-store boundary (D-7 follow-up).
 * Runs ONLY against fresh temp databases built from all migrations in
 * drizzle/ plus temp anchor files. Never touches production. Run with
 * Bun from the repo copy root:
 *   bun tests/section14-t3-anchor-boundary.test.ts
 *
 * What this proves (checks are named 14T-xx):
 * - BACKUP: `captureBackupManifest` (server/src/auditBackup.ts) refuses
 *   to snapshot a system that is not verifiably consistent at capture
 *   time — unanchored events (skew), a broken chain, a corrupt anchor,
 *   or a populated log with no anchor. A backup is only taken from a
 *   single consistent point (14T-B2, B9, B10, P4).
 * - RESTORE: `verifyRestoredPair` detects a rolled-back DATABASE
 *   (older DB + newer anchor → tail-truncation, 14T-B3), a rolled-back
 *   ANCHOR (newer DB + older anchor — 14T-B4 shows the live anchor
 *   check alone PASSES here with unanchoredCount 2, and only the
 *   manifest comparison catches it), an anchor file REWRITTEN with the
 *   same last head (byte sha + record count, 14T-B7), and a DELETED
 *   anchor file (14T-B8). A consistent restore verifies ok (14T-B1).
 * - RESIDUAL, asserted not hidden: BOTH components rolled back
 *   together to an older consistent pair verify OK against the manifest
 *   from that same older point (14T-B5 — the test PASSES when the
 *   in-system checks report ok, because that IS the residual). The
 *   same pair is DETECTED when verified against the NEWER out-of-band
 *   manifest (14T-B6): the manifest only protects the restore if it
 *   was kept apart from the backup.
 * - PERMISSION BOUNDARY FIX (§14 T3, auditAnchor.ts): `readRecords`
 *   used to call `existsSync()` first, which returns false both when
 *   the file is absent AND when a parent directory cannot be traversed
 *   (EACCES) — a worker that could not REACH the anchor file silently
 *   treated it as "never anchored" and kept writing audit entries with
 *   no anchor at all (proven as nobody/UID 65534 in
 *   evidence/section14-t3-anchor-boundary.md, P-G2). It now stats the
 *   path first: only ENOENT means "absent"; any other stat failure is
 *   an outage (AnchorStoreError → the fail-closed gate refuses
 *   writes). 14T-P1/P3 prove the new behaviour with an ENOTDIR path
 *   (the same code path, runnable as root); 14T-P2 proves a genuinely
 *   missing file still reads as "no anchor" (bootstrap preserved).
 *
 * No migration for this task: the anchor lives outside the database,
 * and the manifest is a verification input, not stored state.
 * Bun version is recorded from `Bun.version` (installed 1.4.4; the
 * programme pins 1.3.10 but no 1.3.10 binary exists in this VM).
 */
import { createHash } from "node:crypto";
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { writeAuditEvent, setAuditAnchorGate } from "../server/src/execution";
import { FileAuditAnchorStore, AnchorStoreError, verifyAnchorStatus } from "../server/src/auditAnchor";
import { anchorAuditHead } from "../server/src/ledgerVerify";
import {
  captureBackupManifest,
  verifyRestoredPair,
  parseBackupManifest,
  outOfBandHeadLine,
  BackupError,
  type BackupManifest,
} from "../server/src/auditBackup";

const WT = new URL("../", import.meta.url).pathname; // worktree root, trailing slash
const EVIDENCE = new URL("../../evidence/section14-t3-test-evidence.json", import.meta.url).pathname;
const TMP = "/tmp/remediation-14t3";

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}

function applyMigration(client: ReturnType<typeof createClient>, file: string) {
  const sqlText = readFileSync(file, "utf8");
  const stmts = sqlText
    .split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
    .filter(Boolean);
  return (async () => {
    for (const s of stmts) await client.execute(s);
  })();
}

async function freshDb(tag: string) {
  const path = `${TMP}-${tag}.db`;
  rmSync(path, { force: true });
  rmSync(`${path}-wal`, { force: true });
  rmSync(`${path}-shm`, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
  const files = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
  for (const f of files) await applyMigration(client, MIG_DIR + f);
  await client.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
  return { path, client, db };
}

async function openDb(path: string) {
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  return { path, client, db };
}

async function closeDb(client: ReturnType<typeof createClient>) {
  try {
    await client.execute("PRAGMA wal_checkpoint(TRUNCATE)");
  } catch { /* journal mode may not be WAL; the copy below is still the checkpointed state after close */ }
  const c = client as unknown as { close?: () => unknown };
  if (typeof c.close === "function") await c.close();
}

/** Copy a live DB file (+ WAL sidecars if present) and an anchor file
 * into a snapshot dir. The client must already be closed.
 * §16 Task B: the provisioning marker (`<anchor>.provisioned.json`)
 * is part of the anchor component now — a snapshot that omits it
 * restores an anchor file whose marker is missing/stale, so the
 * marker is copied too (when present) and restored with the pair. */
function snapshotPair(dbPath: string, anchorPath: string, destDir: string) {
  mkdirSync(destDir, { recursive: true });
  copyFileSync(dbPath, `${destDir}/app.db`);
  for (const suffix of ["-wal", "-shm"]) {
    if (existsSync(dbPath + suffix)) copyFileSync(dbPath + suffix, `${destDir}/app.db${suffix}`);
  }
  copyFileSync(anchorPath, `${destDir}/anchor.jsonl`);
  if (existsSync(`${anchorPath}.provisioned.json`)) {
    copyFileSync(`${anchorPath}.provisioned.json`, `${destDir}/anchor.provisioned.json`);
  }
}

/** Restore a snapshot dir over the live paths, then reopen the DB.
 * The marker is restored with the anchor file when the snapshot has
 * one; when it does not, any live marker is removed, so a restored
 * pair never carries a marker from a different point than its file. */
function restorePair(srcDir: string, dbPath: string, anchorPath: string) {
  copyFileSync(`${srcDir}/app.db`, dbPath);
  for (const suffix of ["-wal", "-shm"]) {
    rmSync(dbPath + suffix, { force: true });
    if (existsSync(`${srcDir}/app.db${suffix}`)) copyFileSync(`${srcDir}/app.db${suffix}`, dbPath + suffix);
  }
  copyFileSync(`${srcDir}/anchor.jsonl`, anchorPath);
  if (existsSync(`${srcDir}/anchor.provisioned.json`)) {
    copyFileSync(`${srcDir}/anchor.provisioned.json`, `${anchorPath}.provisioned.json`);
  } else {
    rmSync(`${anchorPath}.provisioned.json`, { force: true });
  }
  const client = createClient({ url: `file:${dbPath}` });
  const db = drizzle(client, { schema });
  return { client, db };
}

const maxSeq = async (client: ReturnType<typeof createClient>) =>
  (await client.execute("SELECT MAX(seq) AS m FROM audit_events")).rows[0]?.m as number;
const auditHash = async (client: ReturnType<typeof createClient>, seq: number) =>
  (await client.execute({ sql: "SELECT hash FROM audit_events WHERE seq = ?", args: [seq] })).rows[0]?.hash as string;
const anchorLines = (path: string) => (existsSync(path) ? readFileSync(path, "utf8").split("\n").filter(Boolean) : []);

/** Build a one-record anchor file for (seq, hash) with a DIFFERENT
 * anchoredAtUtc than the original — same last head, different bytes.
 * (Test-only forgery: writes the file directly, never via putHead.) */
function forgeSingleRecordAnchor(path: string, seq: number, hash: string) {
  const payload = {
    v: 1,
    chain: "trading-platform-audit",
    seq,
    hash,
    prevSeq: 0,
    prevHash: "",
    anchoredAtUtc: "2031-01-01T00:00:00.000Z",
  };
  const recordHash = createHash("sha256").update(JSON.stringify(payload), "utf8").digest("hex");
  writeFileSync(path, `${JSON.stringify({ ...payload, recordHash })}\n`);
}

async function main() {
  setAuditAnchorGate(null); // gate disarmed while building fixtures (P3 arms it briefly)
  rmSync(TMP, { recursive: true, force: true });
  mkdirSync(TMP, { recursive: true });
  const ANCHOR = `${TMP}-anchor.jsonl`;
  rmSync(ANCHOR, { force: true });
  rmSync(`${ANCHOR}.provisioned.json`, { force: true }); // §16: a leftover marker from a previous run would (correctly) make the fresh store report a provisioning loss — setup removes the pair together

  // ---------- Build the seq-4 state: genesis + 3 events, anchored. ----------
  let cur = await freshDb("live");
  const genesisSeq = await maxSeq(cur.client);
  check("14T-SETUP fresh DB starts at genesis seq 1", genesisSeq === 1, `maxSeq=${genesisSeq}`);
  await writeAuditEvent(cur.db as never, "tester", "14t_1", "probe", 1, null, { a: 1 });
  await writeAuditEvent(cur.db as never, "tester", "14t_2", "probe", 2, null, { a: 2 });
  await writeAuditEvent(cur.db as never, "tester", "14t_3", "probe", 3, null, { a: 3 });
  const store4 = new FileAuditAnchorStore(ANCHOR);
  await anchorAuditHead(cur.db as never, store4); // anchor seq 4
  const M4 = await captureBackupManifest(cur.db as never, store4);
  await closeDb(cur.client);
  snapshotPair(cur.path, ANCHOR, `${TMP}-snap4`);
  cur = await openDb(cur.path); // reopen the same live DB for the next phase
  // The reopened live DB is already at seq 4 with anchor seq 4.

  // 14T-B1: a consistent restore verifies ok (real file-copy restore).
  const R1_DB = `${TMP}-r1.db`;
  const R1_ANCHOR = `${TMP}-r1-anchor.jsonl`;
  const r1 = restorePair(`${TMP}-snap4`, R1_DB, R1_ANCHOR);
  const r1client = r1.client;
  const r1db = r1.db;
  const v1 = await verifyRestoredPair(r1db as never, new FileAuditAnchorStore(R1_ANCHOR), M4);
  check("14T-B1 consistent restore (file-copied DB + anchor) verifies ok against its manifest",
    v1.ok && v1.checks.every((c) => c.skipped || c.pass) && v1.liveDbHead?.seq === 4 && v1.liveAnchorHead?.seq === 4,
    summarize(v1));
  await closeDb(r1client);

  // ---------- Advance live to seq 6 and snapshot the newer point. ----------
  await writeAuditEvent(cur.db as never, "tester", "14t_4", "probe", 4, null, { a: 4 });
  await writeAuditEvent(cur.db as never, "tester", "14t_5", "probe", 5, null, { a: 5 });

  // 14T-B2: capture refuses while events are unanchored (skew at capture).
  let b2err = "";
  try { await captureBackupManifest(cur.db as never, new FileAuditAnchorStore(ANCHOR)); } catch (e) { b2err = (e as Error).message; }
  check("14T-B2 capture refuses with 2 unanchored events (skew at capture time — advance the anchor first)",
    b2err.includes("unanchored event(s)") && b2err.includes("advance the anchor first"),
    b2err.slice(0, 200));
  await anchorAuditHead(cur.db as never, new FileAuditAnchorStore(ANCHOR)); // anchor seq 6
  const M6 = await captureBackupManifest(cur.db as never, new FileAuditAnchorStore(ANCHOR));
  await closeDb(cur.client);
  snapshotPair(cur.path, ANCHOR, `${TMP}-snap6`);

  // 14T-B3: older DB (seq 4) + newer anchor (seq 6) → tail-truncation.
  const R3_DB = `${TMP}-r3.db`;
  const R3_ANCHOR = `${TMP}-r3-anchor.jsonl`;
  copyFileSync(`${TMP}-snap4/app.db`, R3_DB);
  copyFileSync(`${TMP}-snap6/anchor.jsonl`, R3_ANCHOR);
  const r3client = createClient({ url: `file:${R3_DB}` });
  const r3db = drizzle(r3client, { schema });
  const st3 = await verifyAnchorStatus(r3db as never, new FileAuditAnchorStore(R3_ANCHOR));
  const v3 = await verifyRestoredPair(r3db as never, new FileAuditAnchorStore(R3_ANCHOR), M6);
  check("14T-B3 older DB + newer anchor: tail-truncation detected (db-head fails, anchor-status fails)",
    st3.status === "failed" && st3.reason === "tail-truncation" && !v3.ok &&
    v3.checks.find((c) => c.id === "db-head")?.pass === false &&
    v3.checks.find((c) => c.id === "anchor-status")?.pass === false &&
    (v3.checks.find((c) => c.id === "db-head")?.detail ?? "").includes("2 event(s) BEHIND"),
    `anchorStatus=${JSON.stringify(st3)} verify=${summarize(v3)}`);
  await closeDb(r3client);

  // 14T-B4: newer DB (seq 6) + older anchor (seq 4) — the live check
  // PASSES (older anchor still verifies); only the manifest catches it.
  const R4_DB = `${TMP}-r4.db`;
  const R4_ANCHOR = `${TMP}-r4-anchor.jsonl`;
  copyFileSync(`${TMP}-snap6/app.db`, R4_DB);
  copyFileSync(`${TMP}-snap4/anchor.jsonl`, R4_ANCHOR);
  const r4client = createClient({ url: `file:${R4_DB}` });
  const r4db = drizzle(r4client, { schema });
  const st4 = await verifyAnchorStatus(r4db as never, new FileAuditAnchorStore(R4_ANCHOR));
  const v4 = await verifyRestoredPair(r4db as never, new FileAuditAnchorStore(R4_ANCHOR), M6);
  check("14T-B4 newer DB + older anchor: live anchor check passes with unanchoredCount 2 (NOT an error) but the manifest comparison fails the restore",
    st4.status === "ok" && st4.unanchoredCount === 2 && !v4.ok &&
    v4.checks.find((c) => c.id === "anchor-head")?.pass === false &&
    (v4.checks.find((c) => c.id === "anchor-head")?.detail ?? "").includes("2 event(s) BEHIND"),
    `anchorStatus=${JSON.stringify(st4)} verify=${summarize(v4)}`);
  await closeDb(r4client);

  // 14T-B5: BOTH rolled back together to the older consistent pair,
  // verified against the OLD manifest — undetectable (asserted).
  const R5_DB = `${TMP}-r5.db`;
  const R5_ANCHOR = `${TMP}-r5-anchor.jsonl`;
  const r5 = restorePair(`${TMP}-snap4`, R5_DB, R5_ANCHOR);
  const r5client = r5.client;
  const r5db = r5.db;
  const v5 = await verifyRestoredPair(r5db as never, new FileAuditAnchorStore(R5_ANCHOR), M4);
  check("14T-B5 RESIDUAL (asserted, not hidden): both components rolled back together to an older consistent pair verify OK against that point's own manifest — no in-system check can see it (§16: the provisioning marker is part of the anchor component and is rolled back WITH the pair here, so the residual stands with three components instead of two)",
    v5.ok === true,
    summarize(v5));
  await closeDb(r5client);

  // 14T-B6: the SAME rolled-back pair, verified against the NEWER
  // out-of-band manifest (M6) — detected.
  const r5bclient = createClient({ url: `file:${R5_DB}` });
  const r5bdb = drizzle(r5bclient, { schema });
  const v6 = await verifyRestoredPair(r5bdb as never, new FileAuditAnchorStore(R5_ANCHOR), M6);
  check("14T-B6 same rolled-back pair verified against the newer out-of-band manifest: both head checks fail — the manifest only protects the restore if kept apart from the backup",
    !v6.ok &&
    v6.checks.find((c) => c.id === "db-head")?.pass === false &&
    v6.checks.find((c) => c.id === "anchor-head")?.pass === false,
    summarize(v6));
  await closeDb(r5bclient);

  // 14T-B7: anchor file rewritten with the SAME last head (single
  // forged record, different bytes) — head still reads seq 6, but the
  // byte comparison fails the restore.
  const R7_DB = `${TMP}-r7.db`;
  const R7_ANCHOR = `${TMP}-r7-anchor.jsonl`;
  copyFileSync(`${TMP}-snap6/app.db`, R7_DB);
  copyFileSync(`${TMP}-snap6/anchor.jsonl`, R7_ANCHOR);
  const r7client = createClient({ url: `file:${R7_DB}` });
  const r7db = drizzle(r7client, { schema });
  const hash6 = await auditHash(r7client, 6);
  forgeSingleRecordAnchor(R7_ANCHOR, 6, hash6);
  const forgedHead = await new FileAuditAnchorStore(R7_ANCHOR).getHead();
  const v7 = await verifyRestoredPair(r7db as never, new FileAuditAnchorStore(R7_ANCHOR), M6);
  check("14T-B7 anchor file rewritten with the same last head: getHead still reads seq 6, but anchor-file-bytes fails (sha + record count differ)",
    forgedHead?.seq === 6 && forgedHead?.hash === hash6 && !v7.ok &&
    v7.checks.find((c) => c.id === "anchor-head")?.pass === true &&
    v7.checks.find((c) => c.id === "anchor-file-bytes")?.pass === false,
    `forgedHead=${JSON.stringify(forgedHead)} verify=${summarize(v7)}`);
  await closeDb(r7client);

  // 14T-B8: anchor file deleted at restore, DB intact.
  const R8_DB = `${TMP}-r8.db`;
  const R8_ANCHOR = `${TMP}-r8-anchor.jsonl`;
  copyFileSync(`${TMP}-snap6/app.db`, R8_DB);
  rmSync(R8_ANCHOR, { force: true }); // no anchor file at all
  const r8client = createClient({ url: `file:${R8_DB}` });
  const r8db = drizzle(r8client, { schema });
  const v8 = await verifyRestoredPair(r8db as never, new FileAuditAnchorStore(R8_ANCHOR), M6);
  check("14T-B8 anchor file deleted at restore: restore rejected (anchor-status + anchor-head + file-bytes all fail)",
    !v8.ok &&
    v8.checks.find((c) => c.id === "anchor-status")?.pass === false &&
    v8.checks.find((c) => c.id === "anchor-head")?.pass === false &&
    v8.checks.find((c) => c.id === "anchor-file-bytes")?.pass === false,
    summarize(v8));
  await closeDb(r8client);

  // 14T-B9: capture refuses on a corrupt anchor file.
  const R9_DB = `${TMP}-r9.db`;
  const R9_ANCHOR = `${TMP}-r9-anchor.jsonl`;
  copyFileSync(`${TMP}-snap6/app.db`, R9_DB);
  copyFileSync(`${TMP}-snap6/anchor.jsonl`, R9_ANCHOR);
  const r9client = createClient({ url: `file:${R9_DB}` });
  const r9db = drizzle(r9client, { schema });
  const r9orig = readFileSync(R9_ANCHOR, "utf8");
  writeFileSync(R9_ANCHOR, r9orig + "garbage\n");
  let b9err = "";
  try { await captureBackupManifest(r9db as never, new FileAuditAnchorStore(R9_ANCHOR)); } catch (e) { b9err = (e as Error).message; }
  check("14T-B9 capture refuses on a corrupt anchor file (never snapshot a broken store)",
    b9err.includes("anchor store unavailable") || b9err.includes("not valid JSON"),
    b9err.slice(0, 200));
  writeFileSync(R9_ANCHOR, r9orig); // repair for the next check
  await closeDb(r9client);

  // 14T-B10: capture refuses when the audit chain is broken.
  const R10_DB = `${TMP}-r10.db`;
  const R10_ANCHOR = `${TMP}-r10-anchor.jsonl`;
  copyFileSync(`${TMP}-snap6/app.db`, R10_DB);
  copyFileSync(`${TMP}-snap6/anchor.jsonl`, R10_ANCHOR);
  const r10client = createClient({ url: `file:${R10_DB}` });
  const r10db = drizzle(r10client, { schema });
  await r10client.execute("DROP TRIGGER aud_g_upd");
  await r10client.execute("UPDATE audit_events SET hash='0000000000000000000000000000000000000000000000000000000000000000' WHERE seq=3");
  let b10err = "";
  try { await captureBackupManifest(r10db as never, new FileAuditAnchorStore(R10_ANCHOR)); } catch (e) { b10err = (e as Error).message; }
  check("14T-B10 capture refuses when the audit hash chain is broken (a backup must not launder tampering)",
    b10err.includes("chain is broken at seq 3"),
    b10err.slice(0, 200));
  await closeDb(r10client);

  // 14T-P4: capture refuses on a populated log with no anchor at all.
  const P4 = await freshDb("p4");
  await writeAuditEvent(P4.db as never, "tester", "14t_p4_1", "probe", 1, null, {});
  await writeAuditEvent(P4.db as never, "tester", "14t_p4_2", "probe", 2, null, {});
  const P4_ANCHOR = `${TMP}-p4-anchor.jsonl`;
  rmSync(P4_ANCHOR, { force: true });
  rmSync(`${P4_ANCHOR}.provisioned.json`, { force: true }); // §16: setup removes the pair together
  let p4err = "";
  try { await captureBackupManifest(P4.db as never, new FileAuditAnchorStore(P4_ANCHOR)); } catch (e) { p4err = (e as Error).message; }
  check("14T-P4 capture refuses on a populated log with no anchor (owner re-anchor first)",
    p4err.includes("no anchor is recorded") && p4err.includes("re-anchor"),
    p4err.slice(0, 200));
  await closeDb(P4.client);

  // ---------- Permission-boundary fix (auditAnchor.ts readRecords) ----------
  // 14T-P1: a path that cannot even be stat'ed for a non-ENOENT reason
  // (ENOTDIR: a regular file where a directory is expected) must be an
  // outage, not a silent "no anchor". Before the fix, existsSync()
  // returned false here and getHead() returned null.
  const blocker = `${TMP}-blocker`;
  writeFileSync(blocker, "not a directory\n");
  const enotdir = `${blocker}/anchor.jsonl`;
  let p1err = "";
  try { await new FileAuditAnchorStore(enotdir).getHead(); } catch (e) { p1err = `${(e as Error).constructor.name}: ${(e as Error).message}`; }
  check("14T-P1 unusable anchor path (ENOTDIR): getHead throws AnchorStoreError instead of silently reading 'no anchor'",
    p1err.startsWith("AnchorStoreError:") && p1err.includes("cannot stat"),
    p1err.slice(0, 200));

  // 14T-P2: a genuinely missing file still reads as "no anchor"
  // (bootstrap preserved — the fix must not turn absence into outage).
  const missing = `${TMP}-missing-anchor.jsonl`;
  rmSync(missing, { force: true });
  rmSync(`${missing}.provisioned.json`, { force: true }); // §16: a leftover marker would (correctly) make this an outage, not a bootstrap
  const p2head = await new FileAuditAnchorStore(missing).getHead();
  check("14T-P2 genuinely missing anchor file still reads as no anchor (null head, bootstrap preserved)",
    p2head === null, `head=${JSON.stringify(p2head)}`);

  // 14T-P3: the fail-closed gate refuses writes when the anchor path is
  // unusable (same code path as the EACCES case proven as nobody).
  const P3 = await freshDb("p3");
  setAuditAnchorGate(new FileAuditAnchorStore(enotdir));
  let p3err = "";
  try { await writeAuditEvent(P3.db as never, "tester", "14t_p3_blocked", "probe", 9, null, {}); } catch (e) { p3err = `${(e as Error).constructor.name}: ${(e as Error).message}`; }
  setAuditAnchorGate(null);
  check("14T-P3 gate armed + unusable anchor path: writeAuditEvent throws AnchorVerificationError (fail-closed, not silent bootstrap)",
    p3err.startsWith("AnchorVerificationError:") && p3err.includes("audit anchor store unavailable"),
    p3err.slice(0, 200));
  await closeDb(P3.client);

  // 14T-B11: manifest parsing + out-of-band head line.
  let b11bad = "";
  try { parseBackupManifest({ v: 2, kind: "trading-platform-audit-backup" }); } catch (e) { b11bad = (e as Error).message; }
  const roundTrip = parseBackupManifest(JSON.parse(JSON.stringify(M6)) as unknown);
  const oob = outOfBandHeadLine(M6);
  check("14T-B11 manifest parsing rejects a bad version, round-trips a good manifest, and the out-of-band head line names seq 6 + its hash",
    b11bad.includes("unsupported version") && roundTrip.dbHead?.seq === 6 && roundTrip.anchorHead?.seq === 6 &&
    oob.includes("seq=6") && oob.includes(M6.anchorHead!.hash),
    `bad=${b11bad} oob=${oob}`);

  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass).length;
  console.log(`\n${passed} passed, ${failed} failed${failed ? " — " + results.filter((r) => !r.pass).map((r) => r.id).join(", ") : ""}`);
  writeFileSync(EVIDENCE, JSON.stringify({
    suite: "section14-t3-anchor-boundary",
    task: "Section 14 Task 3 — independent anchor-store boundary",
    bun: Bun.version,
    libsql: "0.14.0",
    migrations: "0001-0024 (no new migration — anchor lives outside the DB; manifest is a verification input, not stored state)",
    passed, failed, results,
  }, null, 2));
  if (failed > 0) process.exit(1);
}

function summarize(v: { checks: { id: string; pass: boolean; skipped: boolean; detail: string }[]; verdict: string }): string {
  return v.checks.map((c) => `${c.id}=${c.skipped ? "skip" : c.pass ? "pass" : "FAIL"}`).join(",") + " | " + v.verdict.slice(0, 120);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
