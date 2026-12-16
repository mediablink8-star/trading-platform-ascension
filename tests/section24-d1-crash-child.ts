/**
 * Section 24 Task D1 — crash child (test-only).
 *
 * Usage: bun tests/section24-d1-crash-child.ts <persistDir> <attemptLogFile> [opCount] [readyFile]
 * Applies all migrations to a fresh persisted local-D1, seeds the scratch
 * risk table, writes <readyFile> (if given), then applies risk-setting
 * mutations in a tight sequential loop, appending each attempted operation
 * id to <attemptLogFile> BEFORE the operation runs. The parent SIGKILLs
 * this process mid-loop; the parent then verifies no partial batch, no
 * duplicate seq, and intent/effect/audit consistency from a fresh process.
 * Never touches production. Disposable DB only.
 */
import { appendFileSync, writeFileSync } from "node:fs";
import { applyAllMigrations, applyRiskSetting, makeD1Backend, probeRiskVersion, seedScratch } from "./section24-d1-helpers";

const persistDir = process.argv[2]!;
const logFile = process.argv[3]!;
const opCount = Number(process.argv[4] ?? "200");
const readyFile = process.argv[5];

const backend = await makeD1Backend(persistDir);
const { db } = backend;
await applyAllMigrations((stmt) => backend.execOne(stmt));
await seedScratch(db);
if (readyFile) writeFileSync(readyFile, "ready\n");

for (let i = 0; i < opCount; i++) {
  const opId = `crash-op-${i}`;
  appendFileSync(logFile, opId + "\n");
  const v = await probeRiskVersion(db);
  const r = await applyRiskSetting(db, opId, v.version, 1.0 + i * 0.01);
  if (!r.ok && r.outcome !== "already_applied" && r.outcome !== "replayed") {
    console.log(`child op ${opId} non-ok: ${r.outcome} ${r.reason ?? ""}`);
  }
}
console.log("child finished all ops");
await backend.close();
