/**
 * Task 2 — Independent audit-anchor architecture (D-7).
 * Runs ONLY against fresh temp databases built from all migrations in drizzle/.
 * Never touches production. Run with Bun from the repo copy root:
 *   bun tests/remediation-0013b.test.ts
 *
 * What this proves (checks are named 13B-xx):
 * - A persistent anchor store exists: `FileAuditAnchorStore`
 *   (server/src/auditAnchor.ts) — a separate append-only file with one
 *   checksummed, hash-linked JSON record per anchored head, fsync on
 *   append, mode 0600. It survives process restarts (13B-A3 proves it
 *   across a real separate `bun -e` process) and DB reopens.
 * - Tamper detection: modifying, reordering, truncating or deleting
 *   local audit events is detected (anchor-head-mismatch, broken hash
 *   chain, tail-truncation, anchored-row-missing) and the anchor is
 *   NOT advanced while verification fails.
 * - Fail-closed new entries: `writeAuditEvent` throws
 *   AnchorVerificationError while a persistent anchor's verification
 *   fails or the store is unavailable/corrupt — no new entries are
 *   appended to a compromised chain.
 * - Unanchored-event reporting: `verifyAnchorStatus` and getHealth's
 *   `integrity.unanchoredEvents` report exactly how many rows were
 *   written since the anchor.
 * - Anchor-service outage: a corrupt anchor file, or a file that
 *   disappears after holding records, is reported as
 *   `auditAnchor: "error"` by getHealth and blocks new entries; a
 *   missing file is NEVER silently re-anchored past genesis — only the
 *   explicit owner-only `reanchorAudit` action may establish an anchor
 *   on a populated log, after a full chain verify.
 * - Store guards: putHead refuses rewinds, same-seq/different-hash
 *   re-anchors, and any append past a corrupt record; same head twice
 *   is an idempotent no-op.
 * - §14 T1 BEHAVIOUR CHANGE (2026-12-09): `writeAuditEvent` now
 *   advances the anchor synchronously after the DB commit, so the
 *   anchor is normally already at the newest seq and getHealth reports
 *   0 unanchored events. The checks below were updated for that: A2
 *   expects the advance on write (not on health), A4 constructs its
 *   unanchored events by direct insert (bypassing the write path),
 *   A5 tampers the CURRENT anchored row, and A8 builds its
 *   anchored-row-missing state with a bypassed row. See
 *   tests/section14-t1-durability.test.ts for the durability proof.
 * - Residuals, stated not hidden: a file on the same VM does NOT stop
 *   anyone with VM filesystem write access (they can delete/rewrite
 *   the file; deletion across a restart is reported by getHealth as a
 *   missing-anchor alarm, not blocked at write time — 13B-A10). With
 *   no persistent store configured the write gate is open by design
 *   (13B-C4). See evidence/task2-anchor-architecture.md for the full
 *   threat model, integration contract and owner decision.
 *
 * No migration for this task: the anchor lives outside the database,
 * so no schema change is needed.
 * Bun version is recorded from `Bun.version` (installed 1.4.4; the
 * programme pins 1.3.10 but no 1.3.10 binary exists in this VM).
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { appendFileSync, existsSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import * as schema from "../server/src/schema";
import { writeAuditEvent, verifyAuditChain, setAuditAnchorGate } from "../server/src/execution";
import {
  FileAuditAnchorStore,
  verifyAnchorStatus,
  resolveAuditAnchorStore,
} from "../server/src/auditAnchor";
import { anchorAuditHead, InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { AuthorizationError } from "../server/src/auth";

const WT = new URL("../", import.meta.url).pathname; // worktree root, trailing slash
const EVIDENCE = new URL("../../evidence/test-0013b-evidence.json", import.meta.url).pathname;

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
  const path = `/tmp/remediation-0013b-${tag}.db`;
  rmSync(path, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
  const files = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
  for (const f of files) await applyMigration(client, MIG_DIR + f);
  await client.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
  return { path, client, db };
}

const maxSeq = async (client: ReturnType<typeof createClient>) =>
  (await client.execute("SELECT MAX(seq) AS m FROM audit_events")).rows[0]?.m as number;
const auditHash = async (client: ReturnType<typeof createClient>, seq: number) =>
  (await client.execute({ sql: "SELECT hash FROM audit_events WHERE seq = ?", args: [seq] })).rows[0]?.hash as string;
const auditRow = async (client: ReturnType<typeof createClient>, seq: number) =>
  (await client.execute({ sql: "SELECT * FROM audit_events WHERE seq = ?", args: [seq] })).rows[0] as Record<string, unknown>;
const anchorLines = (path: string) => (existsSync(path) ? readFileSync(path, "utf8").split("\n").filter(Boolean) : []);
const anchorLastSeq = (path: string) => {
  const lines = anchorLines(path);
  return lines.length ? (JSON.parse(lines[lines.length - 1]!) as { seq: number }).seq : null;
};

/** Insert an audit row directly, bypassing writeAuditEvent (and therefore
 * the §14 T1 synchronous anchor advance): the pre-fix write path, used
 * where a check needs rows the anchor does not yet cover. Hash uses the
 * same formula as writeAuditEvent (before=null -> "null", after={} -> "{}"). */
async function directInsertAudit(client: ReturnType<typeof createClient>, actor: string, action: string, entityId: number) {
  const last = (await client.execute("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")).rows[0] as { seq: number; hash: string };
  const seq = (last?.seq ?? 0) + 1;
  const prevHash = last?.hash ?? "";
  const hash = createHash("sha256").update(`${prevHash}|${seq}|${actor}|${action}|probe|${entityId}|null|{}`, "utf8").digest("hex");
  await client.execute({
    sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
    args: [seq, actor, action, "probe", entityId, "null", "{}", prevHash, hash, Date.now()],
  });
  return { seq, hash };
}

function restoreTrigger(client: ReturnType<typeof createClient>, name: string) {
  const mig23 = readFileSync(new URL("../drizzle/0023_remediation_db_invariants.sql", import.meta.url).pathname, "utf8");
  const stmt = mig23
    .split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
    .find((s) => s.startsWith(`CREATE TRIGGER \`${name}\``));
  if (!stmt) throw new Error(`${name} statement not found in 0023`);
  return client.execute(stmt);
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
function ctxFor(db: unknown, viewer?: unknown) {
  const base: Record<string, unknown> = {
    db: () => db as never,
    invalidateQueries: () => {},
    agent: { spawnTask: async () => ({ ok: false }) },
  };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}

type Health = { integrity: { ledgersOk: boolean; triggersOk: boolean; missingTriggers: string[]; ledgerMismatches: number; auditAnchor: string; auditDetail: string | null; unanchoredEvents: number; anchorStore: string } };

/** Run a snippet in a separate `bun -e` process; values in via env. */
function runProbe(script: string, env: Record<string, string>) {
  const res = Bun.spawnSync(["bun", "-e", script], { env: { ...process.env, ...env }, stdout: "pipe", stderr: "pipe" });
  return { exitCode: res.exitCode, out: Buffer.from(res.stdout).toString("utf8"), err: Buffer.from(res.stderr).toString("utf8") };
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
  // ---------- Scenario A: wired getHealth + file store (env-configured) ----------
  const ANCHOR_A = "/tmp/remediation-0013b-a-anchor.jsonl";
  rmSync(ANCHOR_A, { force: true }); rmSync(`${ANCHOR_A}.provisioned.json`, { force: true });
  process.env.AUDIT_ANCHOR_PATH = ANCHOR_A;
  // Dynamic import AFTER setting the env: actions.ts resolves its anchor
  // store once at module load.
  const { Actions } = await import("../server/src/actions");
  const A = await freshDb("a");
  const getHealth = async (viewer?: unknown) =>
    (await (Actions.getHealth.handler as (c: never, a: never) => Promise<Health>)(ctxFor(A.db, viewer), {}));
  const reanchor = async (viewer?: unknown) =>
    (await (Actions.reanchorAudit.handler as (c: never, a: never) => Promise<{ anchoredSeq: number; hash: string; previousAnchorSeq: number | null; detail: string }>)(ctxFor(A.db, viewer), {}));

  // 13B-A1: first health read anchors genesis (seq 1) into the file.
  const h1 = await getHealth(OWNER_HUMAN);
  const lines1 = anchorLines(ANCHOR_A);
  const rec1 = lines1.length === 1 ? (JSON.parse(lines1[0]!) as Record<string, unknown>) : null;
  check("13B-A1 first getHealth anchors genesis seq 1 into the file store",
    h1.integrity.auditAnchor === "anchored" && h1.integrity.anchorStore === "file" && h1.integrity.unanchoredEvents === 0 &&
    lines1.length === 1 && rec1?.v === 1 && rec1?.chain === "trading-platform-audit" && rec1?.seq === 1 &&
    rec1?.hash === "GENESIS" && rec1?.prevSeq === 0 && rec1?.prevHash === "" &&
    typeof rec1?.anchoredAtUtc === "string" && !Number.isNaN(Date.parse(rec1.anchoredAtUtc as string)) &&
    typeof rec1?.recordHash === "string" && /^[0-9a-f]{64}$/.test(rec1.recordHash as string),
    JSON.stringify({ integrity: h1.integrity, record: rec1 }));

  // 13B-A2 (§14 T1): legitimate appends verify ok. The anchor now
  // advances on each write (synchronous advance in writeAuditEvent),
  // so by the time getHealth runs it is already at seq 4 and the
  // health report counts 0 unanchored events at verify time.
  await writeAuditEvent(A.db as never, "tester", "13b_a2_1", "probe", 1, null, { a: 1 });
  await writeAuditEvent(A.db as never, "tester", "13b_a2_2", "probe", 2, null, { a: 2 });
  await writeAuditEvent(A.db as never, "tester", "13b_a2_3", "probe", 3, null, { a: 3 });
  const h2 = await getHealth(OWNER_HUMAN);
  check("13B-A2 appends verify ok, anchor already at seq 4 from the writes, health reports 0 unanchored events",
    h2.integrity.auditAnchor === "ok" && h2.integrity.unanchoredEvents === 0 &&
    (h2.integrity.auditDetail ?? "").includes("verifies against anchor seq 4") && (h2.integrity.auditDetail ?? "").includes("0 unanchored event") &&
    anchorLastSeq(ANCHOR_A) === 4 && anchorLines(ANCHOR_A).length === 4,
    JSON.stringify(h2.integrity));

  // 13B-A3: restart survival — a separate process and a fresh store
  // instance on the same file both read the anchored head; a reopened
  // DB verifies against it.
  const hash4 = await auditHash(A.client, 4);
  const probe3 = runProbe(
    `const { FileAuditAnchorStore } = await import(${JSON.stringify(`${WT}server/src/auditAnchor.ts`)});` +
    `const s = new FileAuditAnchorStore(process.env.PROBE_ANCHOR);` +
    `console.log(JSON.stringify(await s.getHead()));`,
    { PROBE_ANCHOR: ANCHOR_A },
  );
  let probeHead: { seq: number; hash: string } | null = null;
  try { probeHead = JSON.parse(probe3.out.trim()) as { seq: number; hash: string }; } catch { /* stays null */ }
  const freshStore = new FileAuditAnchorStore(ANCHOR_A);
  const freshHead = await freshStore.getHead();
  // Reopen the SAME db file with a new client.
  const reopenClient = createClient({ url: `file:${A.path}` });
  const reopenDb = drizzle(reopenClient, { schema });
  const reopenStatus = await verifyAnchorStatus(reopenDb as never, new FileAuditAnchorStore(ANCHOR_A));
  check("13B-A3 anchor survives restart: separate process + fresh instance + reopened DB all read seq 4",
    probe3.exitCode === 0 && probeHead?.seq === 4 && probeHead?.hash === hash4 &&
    freshHead?.seq === 4 && freshHead?.hash === hash4 &&
    reopenStatus.status === "ok" && reopenStatus.anchoredSeq === 4 && reopenStatus.currentSeq === 4,
    `probe=${probe3.out.trim()} err=${probe3.err.slice(0, 200)} reopen=${JSON.stringify(reopenStatus)}`);

  // 13B-A4 (§14 T1): unanchored-event reporting. writeAuditEvent now
  // anchors on write, so the unanchored state is constructed by direct
  // insert (bypassing the write path); the report still counts exactly
  // the rows written since the anchor, and advancing covers them.
  await directInsertAudit(A.client, "tester", "13b_a4_1", 4);
  await directInsertAudit(A.client, "tester", "13b_a4_2", 5);
  const st4 = await verifyAnchorStatus(A.db as never, new FileAuditAnchorStore(ANCHOR_A));
  check("13B-A4 two bypassed appends since the anchor report unanchoredCount 2 (anchor still seq 4)",
    st4.status === "ok" && st4.unanchoredCount === 2 && st4.anchoredSeq === 4 && st4.currentSeq === 6,
    JSON.stringify(st4));
  const head4 = await anchorAuditHead(A.db as never, new FileAuditAnchorStore(ANCHOR_A));
  check("13B-A4b advancing the anchor covers the bypassed rows (anchor seq 6)",
    head4?.seq === 6 && anchorLastSeq(ANCHOR_A) === 6,
    JSON.stringify(head4));

  // Tamper phase: drop the audit guards (restored after 13B-A8).
  await A.client.execute("DROP TRIGGER aud_g_upd");
  await A.client.execute("DROP TRIGGER aud_g_del");

  // 13B-A5 (§14 T1): modify the CURRENT anchored row (seq 6 — the anchor
  // now sits at the newest row, so the tampered row is the head, not an
  // older row) → detected, anchor NOT advanced, new entries refused.
  const hash6orig = await auditHash(A.client, 6);
  await A.client.execute("UPDATE audit_events SET hash='0000000000000000000000000000000000000000000000000000000000000000' WHERE seq=6");
  const st5 = await verifyAnchorStatus(A.db as never, new FileAuditAnchorStore(ANCHOR_A));
  const h5 = await getHealth(OWNER_HUMAN);
  let w5err = "";
  try { await writeAuditEvent(A.db as never, "tester", "13b_a5_blocked", "probe", 9, null, {}); } catch (e) { w5err = (e as Error).message; }
  check("13B-A5 modify anchored row: anchor-head-mismatch + chain break, health failed, write refused, anchor still seq 6",
    st5.status === "failed" && st5.reason === "anchor-head-mismatch" &&
    h5.integrity.auditAnchor === "failed" && (h5.integrity.auditDetail ?? "").includes("chain broken at seq 6") &&
    w5err.includes("audit anchor verification failed") &&
    anchorLastSeq(ANCHOR_A) === 6 && anchorLines(ANCHOR_A).length === 5,
    `status=${JSON.stringify(st5)} health=${JSON.stringify(h5.integrity)} writeErr=${w5err.slice(0, 160)}`);
  await A.client.execute({ sql: "UPDATE audit_events SET hash=? WHERE seq=6", args: [hash6orig] });
  const h5b = await getHealth(OWNER_HUMAN);
  check("13B-A5b after restoring the hash, health verifies ok (anchor already seq 6)",
    h5b.integrity.auditAnchor === "ok" && anchorLastSeq(ANCHOR_A) === 6,
    JSON.stringify(h5b.integrity));

  // 13B-A6: reorder two mid-chain rows → chain break detected, no advance.
  await A.client.execute("UPDATE audit_events SET seq=999 WHERE seq=2");
  await A.client.execute("UPDATE audit_events SET seq=2 WHERE seq=3");
  await A.client.execute("UPDATE audit_events SET seq=3 WHERE seq=999");
  const h6 = await getHealth(OWNER_HUMAN);
  const chain6 = await verifyAuditChain(A.db as never);
  let w6err = "";
  try { await writeAuditEvent(A.db as never, "tester", "13b_a6_blocked", "probe", 9, null, {}); } catch (e) { w6err = (e as Error).message; }
  check("13B-A6 reorder rows 2<->3: chain broken at seq 2, health failed, write refused, anchor still seq 6",
    chain6 === 2 && h6.integrity.auditAnchor === "failed" && (h6.integrity.auditDetail ?? "").includes("chain broken at seq 2") &&
    w6err.includes("audit hash chain broken at seq 2") && anchorLastSeq(ANCHOR_A) === 6,
    `chainBrokenAt=${chain6} health=${JSON.stringify(h6.integrity)} writeErr=${w6err.slice(0, 160)}`);
  await A.client.execute("UPDATE audit_events SET seq=999 WHERE seq=2");
  await A.client.execute("UPDATE audit_events SET seq=2 WHERE seq=3");
  await A.client.execute("UPDATE audit_events SET seq=3 WHERE seq=999");
  const h6b = await getHealth(OWNER_HUMAN);
  check("13B-A6b after restoring the order, health verifies ok again",
    h6b.integrity.auditAnchor === "ok" && (await verifyAuditChain(A.db as never)) === null,
    JSON.stringify(h6b.integrity));

  // 13B-A7: truncate the tail → detected, re-anchor refused, anchor kept.
  const row6 = await auditRow(A.client, 6);
  await A.client.execute("DELETE FROM audit_events WHERE seq=6");
  const h7 = await getHealth(OWNER_HUMAN);
  let r7err = "";
  try { await reanchor(OWNER_HUMAN); } catch (e) { r7err = (e as Error).message; }
  let w7err = "";
  try { await writeAuditEvent(A.db as never, "tester", "13b_a7_blocked", "probe", 9, null, {}); } catch (e) { w7err = (e as Error).message; }
  check("13B-A7 tail truncation: health failed (tail-truncation), re-anchor refused, write refused, anchor still seq 6",
    h7.integrity.auditAnchor === "failed" && (h7.integrity.auditDetail ?? "").includes("newest row") &&
    r7err.includes("re-anchor refused") && w7err.includes("newest row") &&
    anchorLastSeq(ANCHOR_A) === 6 && anchorLines(ANCHOR_A).length === 5,
    `health=${JSON.stringify(h7.integrity)} reanchorErr=${r7err.slice(0, 160)} writeErr=${w7err.slice(0, 160)}`);
  await A.client.execute({
    sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
    args: [row6.seq, row6.actor, row6.action, row6.entity, row6.entity_id, row6.before_json, row6.after_json, row6.prev_hash, row6.hash, row6.created_at],
  });
  const h7b = await getHealth(OWNER_HUMAN);
  check("13B-A7b after restoring the truncated row, health verifies ok again",
    h7b.integrity.auditAnchor === "ok" && (await maxSeq(A.client)) === 6,
    JSON.stringify(h7b.integrity));

  // 13B-A8 (§14 T1): delete the anchored row while a newer row exists.
  // The anchor now always sits at the newest writeAuditEvent row, so
  // the newer row is built by direct insert (bypassing the write path):
  // write seq 7 (anchor -> 7), bypass-insert seq 8 (anchor stays 7),
  // delete seq 7. The direct anchor check reports anchored-row-missing;
  // getHealth reports the chain break first (seq 8's prevHash no longer
  // matches), which is the same failed verdict by the other detector.
  await writeAuditEvent(A.db as never, "tester", "13b_a8_1", "probe", 6, null, { a: 6 }); // seq 7, anchor -> 7
  await directInsertAudit(A.client, "tester", "13b_a8_2", 7); // seq 8, anchor stays 7
  const row7b = await auditRow(A.client, 7);
  await A.client.execute("DELETE FROM audit_events WHERE seq=7");
  const st8 = await verifyAnchorStatus(A.db as never, new FileAuditAnchorStore(ANCHOR_A));
  const h8 = await getHealth(OWNER_HUMAN);
  let w8err = "";
  try { await writeAuditEvent(A.db as never, "tester", "13b_a8_blocked", "probe", 9, null, {}); } catch (e) { w8err = (e as Error).message; }
  check("13B-A8 delete anchored row: anchored-row-missing (anchor check) / chain break at seq 8 (health), write refused, anchor still seq 7",
    st8.status === "failed" && st8.reason === "anchored-row-missing" &&
    h8.integrity.auditAnchor === "failed" && (h8.integrity.auditDetail ?? "").includes("chain broken at seq 8") &&
    w8err.includes("anchored row seq 7 is gone") && anchorLastSeq(ANCHOR_A) === 7,
    `status=${JSON.stringify(st8)} health=${JSON.stringify(h8.integrity)} writeErr=${w8err.slice(0, 160)}`);
  await A.client.execute({
    sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
    args: [row7b.seq, row7b.actor, row7b.action, row7b.entity, row7b.entity_id, row7b.before_json, row7b.after_json, row7b.prev_hash, row7b.hash, row7b.created_at],
  });
  const h8b = await getHealth(OWNER_HUMAN);
  check("13B-A8b after restoring the anchored row, health verifies ok and advances to seq 8",
    h8b.integrity.auditAnchor === "ok" && anchorLastSeq(ANCHOR_A) === 8,
    JSON.stringify(h8b.integrity));

  // Restore the audit guards; health must report a full trigger inventory.
  await restoreTrigger(A.client, "aud_g_upd");
  await restoreTrigger(A.client, "aud_g_del");
  const h8c = await getHealth(OWNER_HUMAN);
  check("13B-A8c guards restored: trigger inventory ok again",
    h8c.integrity.triggersOk === true && h8c.integrity.missingTriggers.length === 0,
    JSON.stringify(h8c.integrity));

  // 13B-A9: outage — corrupt anchor file.
  const fileBeforeCorrupt = readFileSync(ANCHOR_A, "utf8");
  appendFileSync(ANCHOR_A, "this is not json\n");
  const h9 = await getHealth(OWNER_HUMAN);
  let w9err = "";
  try { await writeAuditEvent(A.db as never, "tester", "13b_a9_blocked", "probe", 9, null, {}); } catch (e) { w9err = (e as Error).message; }
  let p9err = "";
  try { await anchorAuditHead(A.db as never, new FileAuditAnchorStore(ANCHOR_A)); } catch (e) { p9err = (e as Error).message; }
  check("13B-A9 corrupt anchor file: health error (store unavailable), writes refused, no append past corruption",
    h9.integrity.auditAnchor === "error" && (h9.integrity.auditDetail ?? "").includes("anchor store unavailable") &&
    w9err.includes("audit anchor store unavailable") && p9err.includes("not valid JSON") &&
    readFileSync(ANCHOR_A, "utf8").endsWith("this is not json\n"),
    `health=${JSON.stringify(h9.integrity)} writeErr=${w9err.slice(0, 160)} putErr=${p9err.slice(0, 160)}`);
  writeFileSync(ANCHOR_A, fileBeforeCorrupt); // test-only repair
  const h9b = await getHealth(OWNER_HUMAN);
  check("13B-A9b after repairing the file, health verifies ok again",
    h9b.integrity.auditAnchor === "ok", JSON.stringify(h9b.integrity));

  // 13B-A9c: outage — anchor file disappears while the worker is alive.
  writeFileSync(ANCHOR_A, fileBeforeCorrupt);
  rmSync(ANCHOR_A, { force: true }); rmSync(`${ANCHOR_A}.provisioned.json`, { force: true });
  const h9c = await getHealth(OWNER_HUMAN);
  let w9cerr = "";
  try { await writeAuditEvent(A.db as never, "tester", "13b_a9c_blocked", "probe", 9, null, {}); } catch (e) { w9cerr = (e as Error).message; }
  check("13B-A9c anchor file deleted while worker alive: health error, writes refused (outage, not silent no-anchor)",
    h9c.integrity.auditAnchor === "error" && (h9c.integrity.auditDetail ?? "").includes("disappeared") &&
    w9cerr.includes("disappeared"),
    `health=${JSON.stringify(h9c.integrity)} writeErr=${w9cerr.slice(0, 160)}`);
  writeFileSync(ANCHOR_A, fileBeforeCorrupt); // restore for the remaining checks
  const h9d = await getHealth(OWNER_HUMAN);
  check("13B-A9d after restoring the file, health verifies ok again",
    h9d.integrity.auditAnchor === "ok", JSON.stringify(h9d.integrity));

  // 13B-A11: explicit owner re-anchor works when verification passes;
  // unauthenticated re-anchor is denied.
  const r11 = await reanchor(OWNER_HUMAN);
  let r11anon = "";
  try { await reanchor(undefined); } catch (e) { r11anon = (e as Error).constructor.name; }
  check("13B-A11 owner re-anchor succeeds (seq 8, previous 8); anonymous re-anchor denied",
    r11.anchoredSeq === 8 && r11.previousAnchorSeq === 8 && r11anon === "AuthorizationError",
    JSON.stringify(r11) + " anon=" + r11anon);

  // ---------- Scenario A10: no silent re-anchor (separate process) ----------
  // DB-B: populated log, anchor file B never created. A fresh worker must
  // NOT auto-anchor it; only the explicit owner re-anchor may.
  setAuditAnchorGate(null); // disarm A's gate while seeding DB-B
  const B = await freshDb("b");
  await writeAuditEvent(B.db as never, "tester", "13b_b_1", "probe", 1, null, { a: 1 });
  await writeAuditEvent(B.db as never, "tester", "13b_b_2", "probe", 2, null, { a: 2 });
  await writeAuditEvent(B.db as never, "tester", "13b_b_3", "probe", 3, null, { a: 3 });
  const ANCHOR_B = "/tmp/remediation-0013b-b-anchor.jsonl";
  rmSync(ANCHOR_B, { force: true }); rmSync(`${ANCHOR_B}.provisioned.json`, { force: true });
  const probe10 = runProbe(
    `process.env.AUDIT_ANCHOR_PATH = process.env.PROBE_ANCHOR;` +
    `const { createClient } = await import(${JSON.stringify(`${WT}node_modules/@libsql/client/lib-esm/node.js`)});` +
    `const { drizzle } = await import(${JSON.stringify(`${WT}node_modules/drizzle-orm/libsql/index.js`)});` +
    `const schema = await import(${JSON.stringify(`${WT}server/src/schema.ts`)});` +
    `const { Actions } = await import(${JSON.stringify(`${WT}server/src/actions.ts`)});` +
    `const { existsSync } = await import("node:fs");` +
    `const client = createClient({ url: "file:" + process.env.PROBE_DB });` +
    `const db = drizzle(client, { schema });` +
    `const OWNER = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };` +
    `const ctx = { db: () => db, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: false }) }, viewer: OWNER };` +
    `const out = {};` +
    `const h1 = await Actions.getHealth.handler(ctx, {});` +
    `out.firstHealth = h1.integrity;` +
    `out.anchorFileExistsAfterFirstHealth = existsSync(process.env.PROBE_ANCHOR);` +
    `try { out.reanchor = await Actions.reanchorAudit.handler(ctx, {}); } catch (e) { out.reanchorError = String(e.message ?? e); }` +
    `const h2 = await Actions.getHealth.handler(ctx, {});` +
    `out.secondHealth = h2.integrity;` +
    `try { await Actions.reanchorAudit.handler({ ...ctx, viewer: undefined }, {}); out.unauthReanchor = "NOT DENIED"; } catch (e) { out.unauthReanchor = e.constructor.name; }` +
    `console.log(JSON.stringify(out));`,
    { PROBE_DB: B.path, PROBE_ANCHOR: ANCHOR_B },
  );
  let p10: Record<string, unknown> | null = null;
  try { p10 = JSON.parse(probe10.out.trim()) as Record<string, unknown>; } catch { /* stays null */ }
  const fh = p10?.firstHealth as Health["integrity"] | undefined;
  const sh = p10?.secondHealth as Health["integrity"] | undefined;
  const ra = p10?.reanchor as { anchoredSeq: number; detail: string } | undefined;
  check("13B-A10 no silent re-anchor: fresh worker reports missing anchor (failed), creates no file, explicit owner re-anchor recovers with a warning, then health ok",
    probe10.exitCode === 0 && fh?.auditAnchor === "failed" && (fh?.auditDetail ?? "").includes("explicit owner re-anchor") &&
    fh?.unanchoredEvents === 4 && p10?.anchorFileExistsAfterFirstHealth === false &&
    ra?.anchoredSeq === 4 && (ra?.detail ?? "").includes("cannot prove no truncation") &&
    sh?.auditAnchor === "ok" && p10?.unauthReanchor === "AuthorizationError",
    `probeOut=${probe10.out.trim().slice(0, 600)} err=${probe10.err.slice(0, 300)}`);

  // ---------- Scenario B: store-level guards ----------
  const ANCHOR_C = "/tmp/remediation-0013b-c-anchor.jsonl";
  rmSync(ANCHOR_C, { force: true }); rmSync(`${ANCHOR_C}.provisioned.json`, { force: true });
  const storeC = new FileAuditAnchorStore(ANCHOR_C);
  const H2 = "a".repeat(64);
  const H3 = "b".repeat(64);
  await storeC.putHead({ seq: 1, hash: "GENESIS" });
  const cLines1 = anchorLines(ANCHOR_C).length;
  await storeC.putHead({ seq: 1, hash: "GENESIS" }); // idempotent no-op
  let cRewind = "", cRewrite = "";
  try { await storeC.putHead({ seq: 1, hash: H2 }); } catch (e) { cRewrite = (e as Error).message; }
  try { await storeC.putHead({ seq: 0, hash: H2 }); } catch (e) { cRewind = (e as Error).message; }
  await storeC.putHead({ seq: 2, hash: H2 });
  const recsC = await storeC.readRecords();
  check("13B-B1 putHead guards: same head is a no-op, same-seq/different-hash and rewind refused, append links prevSeq/prevHash",
    cLines1 === 1 && anchorLines(ANCHOR_C).length === 2 &&
    cRewrite.includes("re-anchor seq 1 with a different hash") && cRewind.includes("rewind") &&
    recsC.length === 2 && recsC[1]?.prevSeq === 1 && recsC[1]?.prevHash === "GENESIS" && recsC[1]?.seq === 2,
    `rewrite=${cRewrite.slice(0, 120)} rewind=${cRewind.slice(0, 120)} records=${JSON.stringify(recsC)}`);
  await storeC.putHead({ seq: 3, hash: H3 });
  check("13B-B1b recordCount tracks appends (3 records)",
    (await storeC.recordCount()) === 3, `count=${await storeC.recordCount()}`);

  // 13B-B2: corrupt record (valid JSON, bad checksum) → unusable, no append.
  const ANCHOR_D = "/tmp/remediation-0013b-d-anchor.jsonl";
  writeFileSync(ANCHOR_D, readFileSync(ANCHOR_C, "utf8"));
  const dLines = readFileSync(ANCHOR_D, "utf8").split("\n").filter(Boolean);
  const dRec2 = JSON.parse(dLines[1]!) as Record<string, unknown>;
  dRec2.recordHash = "0".repeat(64);
  dLines[1] = JSON.stringify(dRec2);
  writeFileSync(ANCHOR_D, dLines.join("\n") + "\n");
  const storeD = new FileAuditAnchorStore(ANCHOR_D);
  let dGetErr = "", dPutErr = "";
  try { await storeD.getHead(); } catch (e) { dGetErr = (e as Error).message; }
  try { await storeD.putHead({ seq: 4, hash: "c".repeat(64) }); } catch (e) { dPutErr = (e as Error).message; }
  check("13B-B2 corrupt record (bad checksum): getHead and putHead both refuse — never append past corruption",
    dGetErr.includes("recordHash checksum mismatch") && dPutErr.includes("recordHash checksum mismatch") &&
    anchorLines(ANCHOR_D).length === 3,
    `get=${dGetErr.slice(0, 140)} put=${dPutErr.slice(0, 140)}`);

  // 13B-B3: file disappears after holding records → outage error.
  const storeC2 = new FileAuditAnchorStore(ANCHOR_C);
  await storeC2.getHead(); // marks everSeenRecords
  rmSync(ANCHOR_C, { force: true }); rmSync(`${ANCHOR_C}.provisioned.json`, { force: true });
  let b3err = "";
  try { await storeC2.getHead(); } catch (e) { b3err = (e as Error).message; }
  check("13B-B3 anchor file deleted after holding records: getHead throws (outage, not silent empty)",
    b3err.includes("disappeared"), b3err.slice(0, 160));

  // 13B-B4: resolver honours the env var, defaults to memory.
  const rFile = resolveAuditAnchorStore({ AUDIT_ANCHOR_PATH: "/tmp/x-anchor.jsonl" });
  const rMem = resolveAuditAnchorStore({});
  const rBlank = resolveAuditAnchorStore({ AUDIT_ANCHOR_PATH: "   " });
  check("13B-B4 resolveAuditAnchorStore: env path → file store; unset/blank → in-memory reference store",
    rFile.kind === "file" && (rFile.store as FileAuditAnchorStore).path === "/tmp/x-anchor.jsonl" &&
    rMem.kind === "memory" && rBlank.kind === "memory",
    `file=${rFile.kind} mem=${rMem.kind} blank=${rBlank.kind}`);

  // ---------- Scenario C: fail-closed gate semantics ----------
  const ANCHOR_E = "/tmp/remediation-0013b-e-anchor.jsonl";
  rmSync(ANCHOR_E, { force: true }); rmSync(`${ANCHOR_E}.provisioned.json`, { force: true });
  const E = await freshDb("e");
  const storeE = new FileAuditAnchorStore(ANCHOR_E);
  setAuditAnchorGate(storeE);

  // 13B-C1: bootstrap window (no anchor yet) allows writes; anchoring then
  // verifying keeps them allowed.
  await writeAuditEvent(E.db as never, "tester", "13b_c1_1", "probe", 1, null, {});
  await writeAuditEvent(E.db as never, "tester", "13b_c1_2", "probe", 2, null, {});
  await anchorAuditHead(E.db as never, storeE);
  await writeAuditEvent(E.db as never, "tester", "13b_c1_3", "probe", 3, null, {});
  const stC1 = await verifyAnchorStatus(E.db as never, storeE);
  check("13B-C1 gate armed, anchor healthy: writes allowed before and after anchoring",
    stC1.status === "ok" && stC1.currentSeq === 4 && stC1.anchoredSeq === 4,
    JSON.stringify(stC1));

  // 13B-C2: tamper → writes refused (fail-closed).
  await E.client.execute("DROP TRIGGER aud_g_upd");
  await E.client.execute("UPDATE audit_events SET hash='0000000000000000000000000000000000000000000000000000000000000000' WHERE seq=3");
  let c2err = "";
  try { await writeAuditEvent(E.db as never, "tester", "13b_c2_blocked", "probe", 9, null, {}); } catch (e) { c2err = `${(e as Error).constructor.name}: ${(e as Error).message}`; }
  check("13B-C2 gate armed + tampered head: writeAuditEvent throws AnchorVerificationError (fail-closed)",
    c2err.startsWith("AnchorVerificationError:") && c2err.includes("audit hash chain broken at seq 3"),
    c2err.slice(0, 200));
  // Restore the true hash (recompute from the row: prevHash|seq|actor|...).
  const row3 = await auditRow(E.client, 3);
  const { createHash } = await import("node:crypto");
  const trueHash3 = createHash("sha256").update(
    `${row3.prev_hash}|${row3.seq}|${row3.actor}|${row3.action}|${row3.entity}|${row3.entity_id ?? ""}|${row3.before_json}|${row3.after_json}`, "utf8",
  ).digest("hex");
  await E.client.execute({ sql: "UPDATE audit_events SET hash=? WHERE seq=3", args: [trueHash3] });
  await writeAuditEvent(E.db as never, "tester", "13b_c2_restored", "probe", 9, null, {});
  check("13B-C2b after restoring the hash, writes are allowed again",
    (await maxSeq(E.client)) === 5, `maxSeq=${await maxSeq(E.client)}`);

  // 13B-C3: corrupt store → writes refused.
  appendFileSync(ANCHOR_E, "garbage\n");
  let c3err = "";
  try { await writeAuditEvent(E.db as never, "tester", "13b_c3_blocked", "probe", 9, null, {}); } catch (e) { c3err = `${(e as Error).constructor.name}: ${(e as Error).message}`; }
  check("13B-C3 gate armed + corrupt anchor file: writes refused (outage, fail-closed)",
    c3err.startsWith("AnchorVerificationError:") && c3err.includes("audit anchor store unavailable"),
    c3err.slice(0, 200));
  // Repair: drop the garbage line.
  writeFileSync(ANCHOR_E, readFileSync(ANCHOR_E, "utf8").split("\n").filter((l) => l !== "garbage").join("\n") + "\n");

  // 13B-C4: no persistent store configured → gate open (documented
  // residual: the in-memory store never fails anything closed).
  await E.client.execute("UPDATE audit_events SET hash='0000000000000000000000000000000000000000000000000000000000000000' WHERE seq=3");
  setAuditAnchorGate(null);
  let c4a = "NOT WRITTEN";
  try { await writeAuditEvent(E.db as never, "tester", "13b_c4_gate_open", "probe", 9, null, {}); c4a = "WRITTEN"; } catch (e) { c4a = `THREW ${(e as Error).message.slice(0, 80)}`; }
  setAuditAnchorGate(new InMemoryAuditAnchorStore());
  let c4b = "NOT WRITTEN";
  try { await writeAuditEvent(E.db as never, "tester", "13b_c4_mem_open", "probe", 9, null, {}); c4b = "WRITTEN"; } catch (e) { c4b = `THREW ${(e as Error).message.slice(0, 80)}`; }
  setAuditAnchorGate(storeE); // re-arm for C5
  check("13B-C4 gate open without a persistent store: tampered chain still accepts writes (documented residual, not a pass of the anchor)",
    c4a === "WRITTEN" && c4b === "WRITTEN",
    `gateNull=${c4a} gateMemory=${c4b}`);
  // Restore the true hash again (seq 3) so C5's chain is intact.
  await E.client.execute({ sql: "UPDATE audit_events SET hash=? WHERE seq=3", args: [trueHash3] });

  // 13B-C5: anchor file deleted after holding records (same process) →
  // writes refused.
  await storeE.getHead(); // marks everSeenRecords on this instance
  rmSync(ANCHOR_E, { force: true }); rmSync(`${ANCHOR_E}.provisioned.json`, { force: true });
  let c5err = "";
  try { await writeAuditEvent(E.db as never, "tester", "13b_c5_blocked", "probe", 9, null, {}); } catch (e) { c5err = `${(e as Error).constructor.name}: ${(e as Error).message}`; }
  check("13B-C5 gate armed + anchor file deleted in-process: writes refused (outage, fail-closed)",
    c5err.startsWith("AnchorVerificationError:") && c5err.includes("disappeared"),
    c5err.slice(0, 200));
  setAuditAnchorGate(null);

  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass).length;
  console.log(`\n${passed} passed, ${failed} failed${failed ? " — " + results.filter((r) => !r.pass).map((r) => r.id).join(", ") : ""}`);
  writeFileSync(EVIDENCE, JSON.stringify({
    suite: "remediation-0013b",
    task: "Task 2 — independent audit-anchor architecture (D-7)",
    bun: Bun.version,
    libsql: "0.14.0",
    migrations: "0001-0023 (no new migration — anchor lives outside the DB)",
    passed, failed, results,
  }, null, 2));
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
