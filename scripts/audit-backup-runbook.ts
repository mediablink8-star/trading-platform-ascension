/**
 * Audit backup / restore RUNBOOK — Section 14 Task 3.
 *
 * Executable form of the runbook in evidence/section14-t3-anchor-boundary.md.
 * Run from the repo copy root:
 *   bun scripts/audit-backup-runbook.ts
 *
 * It performs the whole procedure end-to-end against throwaway files
 * under /tmp/section14-t3-runbook (never production): build a DB,
 * anchor it, take a consistent snapshot (manifest + file copies),
 * advance the live system, take a second snapshot, then restore each
 * combination and verify. Exit code 0 only if every expected
 * detection / non-detection holds; any surprise fails the run.
 *
 * The operator procedure for a REAL backup is the same sequence with
 * real paths (see the evidence file):
 *   1. getHealth (advances the anchor) — no unanchored events may remain.
 *   2. captureBackupManifest → manifest.json (COPY IT OUT-OF-BAND too).
 *   3. Copy app.db + the anchor file to the backup location.
 *   4. To restore: copy back, then verifyRestoredPair against the
 *      OUT-OF-BAND manifest. Rejected = do not resume trading.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { writeAuditEvent, setAuditAnchorGate } from "../server/src/execution";
import { FileAuditAnchorStore, verifyAnchorStatus } from "../server/src/auditAnchor";
import { anchorAuditHead } from "../server/src/ledgerVerify";
import {
  captureBackupManifest,
  verifyRestoredPair,
  parseBackupManifest,
  outOfBandHeadLine,
  summarizeBackupVerification,
  type BackupManifest,
} from "../server/src/auditBackup";

const ROOT = "/tmp/section14-t3-runbook";
const DB = `${ROOT}/live/app.db`;
const ANCHOR = `${ROOT}/live/anchor.jsonl`;
const BACKUP_V1 = `${ROOT}/backup-v1`;
const BACKUP_V2 = `${ROOT}/backup-v2`;
const OUT_OF_BAND = `${ROOT}/out-of-band`;

const step = (n: string, text: string) => console.log(`\n### ${n} — ${text}`);
const note = (text: string) => console.log(`    ${text}`);

const expectations: { id: string; pass: boolean; detail: string }[] = [];
function expect(id: string, pass: boolean, detail = "") {
  expectations.push({ id, pass, detail });
  console.log(`${pass ? "EXPECT-OK  " : "EXPECT-FAIL"} ${id} ${detail}`);
}

async function freshDb(path: string) {
  rmSync(path, { force: true });
  rmSync(`${path}-wal`, { force: true });
  rmSync(`${path}-shm`, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
  for (const f of readdirSync(MIG_DIR).filter((x) => x.endsWith(".sql")).sort()) {
    const stmts = readFileSync(MIG_DIR + f, "utf8")
      .split("--> statement-breakpoint")
      .map((s) => s.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim())
      .filter(Boolean);
    for (const s of stmts) await client.execute(s);
  }
  await client.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
  return { path, client, db };
}

async function closeDb(client: ReturnType<typeof createClient>) {
  try { await client.execute("PRAGMA wal_checkpoint(TRUNCATE)"); } catch { /* not WAL */ }
  const c = client as unknown as { close?: () => unknown };
  if (typeof c.close === "function") await c.close();
}

function copyPair(dbPath: string, anchorPath: string, destDir: string) {
  mkdirSync(destDir, { recursive: true });
  copyFileSync(dbPath, `${destDir}/app.db`);
  copyFileSync(anchorPath, `${destDir}/anchor.jsonl`);
}

function restorePair(srcDir: string, dbPath: string, anchorPath: string) {
  mkdirSync(`${ROOT}/live`, { recursive: true });
  copyFileSync(`${srcDir}/app.db`, dbPath);
  copyFileSync(`${srcDir}/anchor.jsonl`, anchorPath);
  const client = createClient({ url: `file:${dbPath}` });
  return { client, db: drizzle(client, { schema }) };
}

function saveManifest(m: BackupManifest, where: string) {
  mkdirSync(where.slice(0, where.lastIndexOf("/")), { recursive: true });
  writeFileSync(where, JSON.stringify(m, null, 2) + "\n");
}

async function main() {
  setAuditAnchorGate(null);
  rmSync(ROOT, { recursive: true, force: true });
  mkdirSync(`${ROOT}/live`, { recursive: true });
  mkdirSync(OUT_OF_BAND, { recursive: true });

  step("1", "Build the live system and anchor it (seq 4)");
  let live = await freshDb(DB);
  await writeAuditEvent(live.db as never, "operator", "runbook_1", "probe", 1, null, {});
  await writeAuditEvent(live.db as never, "operator", "runbook_2", "probe", 2, null, {});
  await writeAuditEvent(live.db as never, "operator", "runbook_3", "probe", 3, null, {});
  await anchorAuditHead(live.db as never, new FileAuditAnchorStore(ANCHOR));
  note("live DB head seq 4, anchor head seq 4 (genesis + 3 events)");

  step("2", "Take backup v1: capture manifest, copy DB + anchor, keep the manifest OUT-OF-BAND too");
  const m1 = await captureBackupManifest(live.db as never, new FileAuditAnchorStore(ANCHOR));
  saveManifest(m1, `${BACKUP_V1}/manifest.json`);
  saveManifest(m1, `${OUT_OF_BAND}/manifest-v1.json`);
  await closeDb(live.client);
  copyPair(DB, ANCHOR, BACKUP_V1);
  note(`manifest v1: dbHead seq ${m1.dbHead?.seq}, anchorHead seq ${m1.anchorHead?.seq}, anchor sha256 ${m1.anchorFileSha256?.slice(0, 16)}…`);
  note(`OUT-OF-BAND head line (record this separately): ${outOfBandHeadLine(m1)}`);
  {
    const c = createClient({ url: `file:${DB}` });
    live = { path: DB, client: c, db: drizzle(c, { schema }) }; // reopen the same live DB
  }

  step("3", "Advance live to seq 6 and take backup v2");
  await writeAuditEvent(live.db as never, "operator", "runbook_4", "probe", 4, null, {});
  await writeAuditEvent(live.db as never, "operator", "runbook_5", "probe", 5, null, {});
  // NOTE: capturing now would REFUSE (2 unanchored events). Advance first:
  await anchorAuditHead(live.db as never, new FileAuditAnchorStore(ANCHOR));
  const m2 = await captureBackupManifest(live.db as never, new FileAuditAnchorStore(ANCHOR));
  saveManifest(m2, `${BACKUP_V2}/manifest.json`);
  saveManifest(m2, `${OUT_OF_BAND}/manifest-v2.json`);
  await closeDb(live.client);
  copyPair(DB, ANCHOR, BACKUP_V2);
  note(`manifest v2: dbHead seq ${m2.dbHead?.seq}, anchorHead seq ${m2.anchorHead?.seq}`);
  note(`OUT-OF-BAND head line (record this separately): ${outOfBandHeadLine(m2)}`);

  const loadManifest = (p: string) => parseBackupManifest(JSON.parse(readFileSync(p, "utf8")) as unknown);

  step("R1", "Restore backup v2, verify against the out-of-band v2 manifest — expect VERIFIED");
  {
    const r = restorePair(BACKUP_V2, DB, ANCHOR);
    const v = await verifyRestoredPair(r.db as never, new FileAuditAnchorStore(ANCHOR), loadManifest(`${OUT_OF_BAND}/manifest-v2.json`));
    console.log(summarizeBackupVerification(v));
    expect("R1 good restore verifies", v.ok === true);
    await closeDb(r.client);
  }

  step("R2", "Restore DB from v1 + anchor from v2, verify against v2 manifest — expect REJECTED (DB rolled back)");
  {
    mkdirSync(`${ROOT}/live`, { recursive: true });
    copyFileSync(`${BACKUP_V1}/app.db`, DB);
    copyFileSync(`${BACKUP_V2}/anchor.jsonl`, ANCHOR);
    const client = createClient({ url: `file:${DB}` });
    const db = drizzle(client, { schema });
    const st = await verifyAnchorStatus(db as never, new FileAuditAnchorStore(ANCHOR));
    note(`live anchor check alone: ${st.status} (${st.status === "failed" ? st.reason : ""})`);
    const v = await verifyRestoredPair(db as never, new FileAuditAnchorStore(ANCHOR), loadManifest(`${OUT_OF_BAND}/manifest-v2.json`));
    console.log(summarizeBackupVerification(v));
    expect("R2 DB rollback rejected", v.ok === false && v.checks.find((c) => c.id === "db-head")?.pass === false);
    await closeDb(client);
  }

  step("R3", "Restore DB from v2 + anchor from v1, verify against v2 manifest — expect REJECTED (anchor rolled back)");
  {
    copyFileSync(`${BACKUP_V2}/app.db`, DB);
    copyFileSync(`${BACKUP_V1}/anchor.jsonl`, ANCHOR);
    const client = createClient({ url: `file:${DB}` });
    const db = drizzle(client, { schema });
    const st = await verifyAnchorStatus(db as never, new FileAuditAnchorStore(ANCHOR));
    note(`live anchor check alone: ${st.status} with unanchoredCount ${(st as { unanchoredCount?: number }).unanchoredCount ?? "?"} — it PASSES; only the manifest catches this`);
    const v = await verifyRestoredPair(db as never, new FileAuditAnchorStore(ANCHOR), loadManifest(`${OUT_OF_BAND}/manifest-v2.json`));
    console.log(summarizeBackupVerification(v));
    expect("R3 anchor rollback rejected", v.ok === false && v.checks.find((c) => c.id === "anchor-head")?.pass === false);
    await closeDb(client);
  }

  step("R4", "Restore BOTH from v1 — verify against the v1 manifest (same backup) AND against the out-of-band v2 manifest");
  {
    const r = restorePair(BACKUP_V1, DB, ANCHOR);
    const vSame = await verifyRestoredPair(r.db as never, new FileAuditAnchorStore(ANCHOR), loadManifest(`${BACKUP_V1}/manifest.json`));
    console.log(summarizeBackupVerification(vSame));
    expect("R4a both rolled back, verified against the SAME (v1) manifest: passes — UNDETECTABLE, this is the residual", vSame.ok === true);
    const vOob = await verifyRestoredPair(r.db as never, new FileAuditAnchorStore(ANCHOR), loadManifest(`${OUT_OF_BAND}/manifest-v2.json`));
    console.log(summarizeBackupVerification(vOob));
    expect("R4b same pair verified against the NEWER out-of-band (v2) manifest: rejected", vOob.ok === false);
    await closeDb(r.client);
  }

  const failed = expectations.filter((e) => !e.pass);
  console.log(`\nRunbook result: ${expectations.length - failed.length}/${expectations.length} expectations held${failed.length ? ` — FAILED: ${failed.map((f) => f.id).join(", ")}` : ""}`);
  if (failed.length > 0) process.exit(1);
  console.log(`Artifacts under ${ROOT} (backup-v1, backup-v2, out-of-band manifests, live).`);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
