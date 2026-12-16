/**
 * Section 14 Task 1 — Prove audit anchoring durability.
 * Runs ONLY against fresh temp databases built from all migrations in drizzle/.
 * Never touches production. Run with Bun from the repo copy root:
 *   bun tests/section14-t1-durability.test.ts
 *
 * What this proves (checks are named 14T-x):
 * - WHEN an audit event becomes independently anchored: with the §14 T1
 *   change, `writeAuditEvent` advances the anchor synchronously after the
 *   DB commit (server/src/execution.ts `advanceAuditAnchor`), so the
 *   unanchored window is the commit→putHead interval of that one call —
 *   one event, only if the process dies in between. Before the change
 *   the anchor advanced ONLY on getHealth / reanchorAudit, so the window
 *   was unbounded (until the next health read) and a tail truncation
 *   inside it was UNDETECTABLE (14T-1b demonstrates the hole with a
 *   bypassed write; 14T-1a/1c prove the fix closes it for the write
 *   path; 14T-9c proves the one-event residual window that remains).
 * - Each crash scenario (1-9 in the task) with REAL process termination
 *   (kill -9 / separate `bun -e` processes / self-kill at an exact code
 *   point), and for each whether a missing event is detectable after
 *   restart, by what mechanism, and whether any loss is silent.
 * - Concurrent writers: in-process (Promise.all) and cross-process
 *   (6 x `bun -e` x 5 writes). Pre-fix observations that motivated the
 *   §14 T1 hardening, reproduced 2026-12-09 and recorded in
 *   evidence/section14-t1-durability.md:
 *   (a) cross-process putHead could append two records for the same
 *   seq (anchor file corrupt, all writes fail-closed until hand repair)
 *   — closed by the lock-file single-writer guard in
 *   FileAuditAnchorStore.putHead;
 *   (b) SQLITE_BUSY on rollback-journal SQLite fails instantly and a
 *   BUSY at COMMIT leaves the connection inside an open write
 *   transaction; exiting with it open leaves a hot journal, and 2 of 4
 *   pre-fix hammer runs lost 5 verified-committed rows (anchor seq 27,
 *   DB max seq 22) — closed by PRAGMA busy_timeout + `BEGIN IMMEDIATE`
 *   seq allocation (read-max and insert in one write transaction, so no
 *   two writers can read the same max) + explicit ROLLBACK on every
 *   error path in writeAuditEvent, plus an in-process async mutex and
 *   jittered-backoff retry for the residual cross-process contention;
 * - Persistence boundaries (14T-9): gate→insert, during insert,
 *   commit→return, commit→putHead, putHead writeSync→fsync (torn
 *   record), writeSync→fsync (page-cache survival), fsync→return,
 *   getHealth verify→advance. One boundary is NOT observable by
 *   process kill (writeSync→fsync protects against OS/power loss only)
 *   and is recorded as such, not claimed.
 *
 * No migration for this task: the anchor lives outside the database,
 * the lock file is a sidecar of the anchor file, and busy_timeout is
 * connection-local. Bun version is recorded from `Bun.version`
 * (installed 1.4.4; the programme pins 1.3.10 but no 1.3.10 binary
 * exists in this VM).
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { appendFileSync, chmodSync, existsSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import * as schema from "../server/src/schema";
import { writeAuditEvent, verifyAuditChain, setAuditAnchorGate, assertAuditAnchorHealthy } from "../server/src/execution";
import {
  FileAuditAnchorStore,
  verifyAnchorStatus,
  readAuditHead,
} from "../server/src/auditAnchor";
import { anchorAuditHead, sha256Hex } from "../server/src/ledgerVerify";

const WT = new URL("../", import.meta.url).pathname; // worktree root, trailing slash
const EVIDENCE = "/home/hatch/workspace/goals/forex-trading-platform-with-ai-agents/hidden_files/remediation/evidence/section14-t1-test-evidence.json";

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
  const path = `/tmp/s14t1-${tag}.db`;
  rmSync(path, { force: true });
  rmSync(`${path}-journal`, { force: true });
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
const anchorLastRecord = (path: string) => {
  const lines = anchorLines(path);
  return lines.length ? (JSON.parse(lines[lines.length - 1]!) as Record<string, unknown>) : null;
};

/** Insert an audit row directly, bypassing writeAuditEvent (and therefore
 * the synchronous anchor advance): the pre-fix write path, used to
 * demonstrate the unanchored window that existed before §14 T1. */
async function directInsertAudit(client: ReturnType<typeof createClient>, actor: string, action: string, entityId: number) {
  const last = (await client.execute("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")).rows[0] as { seq: number; hash: string };
  const seq = (last?.seq ?? 0) + 1;
  const prevHash = last?.hash ?? "";
  // Same hash formula as writeAuditEvent (before=null -> "null", after={} -> "{}").
  const hash = createHash("sha256").update(`${prevHash}|${seq}|${actor}|${action}|probe|${entityId}|null|{}`, "utf8").digest("hex");
  await client.execute({
    sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
    args: [seq, actor, action, "probe", entityId, "null", "{}", prevHash, hash, Date.now()],
  });
  return { seq, hash };
}

/** Run a snippet in a separate `bun -e` process; values in via env. */
function runProbe(script: string, env: Record<string, string>) {
  const res = Bun.spawnSync(["bun", "-e", script], { env: { ...process.env, ...env }, stdout: "pipe", stderr: "pipe" });
  return { exitCode: res.exitCode, out: Buffer.from(res.stdout).toString("utf8"), err: Buffer.from(res.stderr).toString("utf8") };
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

type Health = { integrity: { auditAnchor: string; auditDetail: string | null; unanchoredEvents: number; anchorStore: string } };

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
  // §16 Task B: the anchor file now has a provisioning marker sibling
  // (`<path>.provisioned.json`). Scenario setup removes anchor files
  // with rmSync, which leaves a previous run's marker behind — and a
  // leftover marker CORRECTLY makes the next run report a provisioning
  // loss. Wipe this suite's leftover markers (and lock files) up
  // front so every scenario starts from a genuinely unprovisioned
  // path, exactly as the anchor rmSync calls intend.
  for (const f of readdirSync("/tmp").filter((n) => n.startsWith("s14t1-") && n.endsWith(".provisioned.json"))) {
    rmSync(`/tmp/${f}`, { force: true });
  }
  // ---------- Scenario 1: DB event committed, anchor not yet advanced ----------
  const ANCHOR_1 = "/tmp/s14t1-1-anchor.jsonl";
  rmSync(ANCHOR_1, { force: true });
  rmSync(`${ANCHOR_1}.lock`, { force: true });
  const D1 = await freshDb("1");
  const store1 = new FileAuditAnchorStore(ANCHOR_1);
  setAuditAnchorGate(store1);

  // 14T-1a: with the §14 T1 synchronous advance, the anchor is at the
  // newest seq immediately after each write — no getHealth call needed.
  await writeAuditEvent(D1.db as never, "tester", "14t_1a_1", "probe", 1, null, { a: 1 });
  await writeAuditEvent(D1.db as never, "tester", "14t_1a_2", "probe", 2, null, { a: 2 });
  await writeAuditEvent(D1.db as never, "tester", "14t_1a_3", "probe", 3, null, { a: 3 });
  const st1a = await verifyAnchorStatus(D1.db as never, new FileAuditAnchorStore(ANCHOR_1));
  const rec1a = anchorLastRecord(ANCHOR_1);
  check("14T-1a writeAuditEvent anchors synchronously: anchor at seq 4 with 0 unanchored events and no getHealth call",
    st1a.status === "ok" && st1a.anchoredSeq === 4 && st1a.currentSeq === 4 && st1a.unanchoredCount === 0 &&
    anchorLines(ANCHOR_1).length === 3 && anchorLastSeq(ANCHOR_1) === 4 &&
    rec1a?.hash === (await auditHash(D1.client, 4)) && rec1a?.prevSeq === 3,
    `status=${JSON.stringify(st1a)} lastRecord=${JSON.stringify(rec1a)}`);

  // 14T-1b: the hole the fix closes — two rows written WITHOUT an anchor
  // advance (the pre-fix write path, reproduced by direct insert), then
  // deleted, are UNDETECTABLE: the truncated chain still verifies and
  // the anchor head is unchanged.
  await D1.client.execute("DROP TRIGGER aud_g_upd");
  await D1.client.execute("DROP TRIGGER aud_g_del");
  const bypass1 = await directInsertAudit(D1.client, "tester", "14t_1b_1", 11);
  const bypass2 = await directInsertAudit(D1.client, "tester", "14t_1b_2", 12);
  const st1bBefore = await verifyAnchorStatus(D1.db as never, new FileAuditAnchorStore(ANCHOR_1));
  await D1.client.execute("DELETE FROM audit_events WHERE seq IN (5, 6)");
  const st1bAfter = await verifyAnchorStatus(D1.db as never, new FileAuditAnchorStore(ANCHOR_1));
  const chain1b = await verifyAuditChain(D1.db as never);
  check("14T-1b PRE-FIX HOLE (bypassed advance): 2 unanchored rows deleted and NOTHING detects it — anchor ok, chain intact (silent loss)",
    st1bBefore.status === "ok" && st1bBefore.unanchoredCount === 2 && st1bBefore.currentSeq === 6 &&
    st1bAfter.status === "ok" && st1bAfter.anchoredSeq === 4 && st1bAfter.currentSeq === 4 &&
    chain1b === null && (await maxSeq(D1.client)) === 4,
    `before=${JSON.stringify(st1bBefore)} afterDelete=${JSON.stringify(st1bAfter)} chainBrokenAt=${chain1b} deletedSeqs=${bypass1.seq},${bypass2.seq}`);
  const mig23 = readFileSync(new URL("../drizzle/0023_remediation_db_invariants.sql", import.meta.url).pathname, "utf8");
  const restoreTrigger = (client: ReturnType<typeof createClient>, name: string) => {
    const stmt = mig23.split("--> statement-breakpoint").map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim()).find((s) => s.startsWith(`CREATE TRIGGER \`${name}\``));
    if (!stmt) throw new Error(`${name} statement not found in 0023`);
    return client.execute(stmt);
  };
  await restoreTrigger(D1.client, "aud_g_upd");
  await restoreTrigger(D1.client, "aud_g_del");

  // 14T-1c: with the fix, the same deletion IS detected, because the
  // anchor already covers the newest row.
  await writeAuditEvent(D1.db as never, "tester", "14t_1c_1", "probe", 5, null, { a: 5 }); // seq 5
  await writeAuditEvent(D1.db as never, "tester", "14t_1c_2", "probe", 6, null, { a: 6 }); // seq 6
  const row6 = await auditRow(D1.client, 6);
  await D1.client.execute("DROP TRIGGER aud_g_del");
  await D1.client.execute("DELETE FROM audit_events WHERE seq=6");
  const st1c = await verifyAnchorStatus(D1.db as never, new FileAuditAnchorStore(ANCHOR_1));
  let w1cErr = "";
  try { await writeAuditEvent(D1.db as never, "tester", "14t_1c_blocked", "probe", 9, null, {}); } catch (e) { w1cErr = (e as Error).message; }
  check("14T-1c with synchronous advance, deleting the newest row IS detected (tail-truncation) and new writes are refused",
    st1c.status === "failed" && st1c.reason === "tail-truncation" && st1c.anchoredSeq === 6 && st1c.currentSeq === 5 &&
    w1cErr.includes("newest row"),
    `status=${JSON.stringify(st1c)} writeErr=${w1cErr.slice(0, 140)}`);
  await D1.client.execute({
    sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
    args: [row6.seq, row6.actor, row6.action, row6.entity, row6.entity_id, row6.before_json, row6.after_json, row6.prev_hash, row6.hash, row6.created_at],
  });
  await restoreTrigger(D1.client, "aud_g_del");
  const st1c2 = await verifyAnchorStatus(D1.db as never, new FileAuditAnchorStore(ANCHOR_1));
  check("14T-1c2 after restoring the deleted row, verification is ok again (anchor seq 6)",
    st1c2.status === "ok" && st1c2.anchoredSeq === 6 && st1c2.currentSeq === 6,
    JSON.stringify(st1c2));
  setAuditAnchorGate(null);
  D1.client.close();

  // ---------- Scenario 2: anchor advanced, process crashes (kill -9) ----------
  const ANCHOR_2 = "/tmp/s14t1-2-anchor.jsonl";
  rmSync(ANCHOR_2, { force: true });
  rmSync(`${ANCHOR_2}.lock`, { force: true });
  const D2 = await freshDb("2");
  D2.client.close();
  const probe2 = `
const { createClient } = await import(${JSON.stringify(`${WT}node_modules/@libsql/client/lib-esm/node.js`)});
const { drizzle } = await import(${JSON.stringify(`${WT}node_modules/drizzle-orm/libsql/index.js`)});
const schema = await import(${JSON.stringify(`${WT}server/src/schema.ts`)});
const { setAuditAnchorGate, writeAuditEvent } = await import(${JSON.stringify(`${WT}server/src/execution.ts`)});
const { FileAuditAnchorStore } = await import(${JSON.stringify(`${WT}server/src/auditAnchor.ts`)});
const client = createClient({ url: "file:" + process.env.DB });
const db = drizzle(client, { schema });
setAuditAnchorGate(new FileAuditAnchorStore(process.env.ANCHOR));
for (let i = 0; i < 3; i++) await writeAuditEvent(db, "tester", "14t_2_" + i, "probe", i, null, { i });
console.log("READY");
await new Promise((r) => setTimeout(r, 30000));
`;
  const child2 = Bun.spawn(["bun", "-e", probe2], { env: { ...process.env, DB: D2.path, ANCHOR: ANCHOR_2 }, stdout: "pipe", stderr: "pipe" });
  // The child prints READY then sleeps 30s; poll the anchor file until
  // the third write has anchored (seq 4), then SIGKILL mid-sleep. Do
  // NOT await stdout first — the stream only ends when the child exits.
  for (let i = 0; i < 100 && anchorLastSeq(ANCHOR_2) !== 4; i++) await Bun.sleep(50);
  child2.kill("SIGKILL");
  const exit2 = await child2.exited;
  const err2 = await new Response(child2.stderr).text().catch(() => "");
  const verify2 = createClient({ url: `file:${D2.path}` });
  const verifyDb2 = drizzle(verify2, { schema });
  const st2 = await verifyAnchorStatus(verifyDb2 as never, new FileAuditAnchorStore(ANCHOR_2));
  const chain2 = await verifyAuditChain(verifyDb2 as never);
  const head2 = await readAuditHead(verifyDb2 as never);
  const rec2 = anchorLastRecord(ANCHOR_2);
  check("14T-2 anchor advanced, process SIGKILLed: fresh process verifies ok — anchor seq 4 == DB max seq 4, chain intact, anchor hash matches",
    exit2 !== 0 && st2.status === "ok" && st2.anchoredSeq === 4 && st2.currentSeq === 4 && st2.unanchoredCount === 0 &&
    chain2 === null && head2?.seq === 4 && rec2?.hash === head2?.hash,
    `exit=${exit2} status=${JSON.stringify(st2)} chainBrokenAt=${chain2} head=${JSON.stringify(head2)} err=${err2.slice(0, 200)}`);
  verify2.close();

  // ---------- Scenario 3: DB write succeeds, anchor write fails ----------
  const D3 = await freshDb("3");
  // 14T-3a: the anchor directory does not exist, so the advance fails
  // AFTER the DB commit. The write must report failure, the event must
  // already be in the DB, and the anchor must be unchanged (no anchor).
  const ANCHOR_3A = "/tmp/s14t1-3a-missing-dir/anchor.jsonl";
  rmSync("/tmp/s14t1-3a-missing-dir", { recursive: true, force: true });
  const store3a = new FileAuditAnchorStore(ANCHOR_3A);
  setAuditAnchorGate(store3a);
  let w3aErr = "";
  try { await writeAuditEvent(D3.db as never, "tester", "14t_3a_1", "probe", 1, null, {}); } catch (e) { w3aErr = `${(e as Error).constructor.name}: ${(e as Error).message}`; }
  const max3a = await maxSeq(D3.client);
  const st3a = await verifyAnchorStatus(D3.db as never, new FileAuditAnchorStore(ANCHOR_3A));
  check("14T-3a anchor dir missing: write reports AnchorVerificationError AFTER the commit — event is in the DB (maxSeq 2), anchor still absent",
    w3aErr.startsWith("AnchorVerificationError:") && w3aErr.includes("anchor advance failed after committing audit seq 2") &&
    max3a === 2 && st3a.status === "no-anchor" && st3a.currentSeq === 2,
    `err=${w3aErr.slice(0, 200)} maxSeq=${max3a} status=${JSON.stringify(st3a)}`);
  // Recovery: create the directory; the next successful advance covers it.
  const { mkdirSync } = await import("node:fs");
  mkdirSync("/tmp/s14t1-3a-missing-dir", { recursive: true });
  await anchorAuditHead(D3.db as never, new FileAuditAnchorStore(ANCHOR_3A));
  const st3a2 = await verifyAnchorStatus(D3.db as never, new FileAuditAnchorStore(ANCHOR_3A));
  await writeAuditEvent(D3.db as never, "tester", "14t_3a_2", "probe", 2, null, {});
  const st3a3 = await verifyAnchorStatus(D3.db as never, new FileAuditAnchorStore(ANCHOR_3A));
  check("14T-3a2 after the directory exists, the next advance covers the stranded event and writes resume (anchor seq 3, 0 unanchored)",
    st3a2.status === "ok" && st3a2.anchoredSeq === 2 && st3a3.status === "ok" && st3a3.anchoredSeq === 3 && st3a3.unanchoredCount === 0,
    `afterAdvance=${JSON.stringify(st3a2)} afterWrite=${JSON.stringify(st3a3)}`);

  // 14T-3b: corrupt anchor file — the gate blocks BEFORE the commit, so
  // no event is written at all (fail-closed, nothing stranded).
  const ANCHOR_3B = "/tmp/s14t1-3b-anchor.jsonl";
  rmSync(ANCHOR_3B, { force: true });
  const store3b = new FileAuditAnchorStore(ANCHOR_3B);
  setAuditAnchorGate(store3b);
  await writeAuditEvent(D3.db as never, "tester", "14t_3b_1", "probe", 3, null, {}); // seq 4, anchors fine
  const file3b = readFileSync(ANCHOR_3B, "utf8");
  appendFileSync(ANCHOR_3B, "garbage\n");
  let w3bErr = "";
  try { await writeAuditEvent(D3.db as never, "tester", "14t_3b_blocked", "probe", 9, null, {}); } catch (e) { w3bErr = `${(e as Error).constructor.name}: ${(e as Error).message}`; }
  const max3b = await maxSeq(D3.client);
  check("14T-3b corrupt anchor file: gate refuses BEFORE the commit — no event written (maxSeq still 4), AnchorVerificationError",
    w3bErr.startsWith("AnchorVerificationError:") && w3bErr.includes("audit anchor store unavailable") && max3b === 4,
    `err=${w3bErr.slice(0, 180)} maxSeq=${max3b}`);
  writeFileSync(ANCHOR_3B, file3b); // test-only repair
  await writeAuditEvent(D3.db as never, "tester", "14t_3b_2", "probe", 4, null, {});
  check("14T-3b2 after repairing the file, writes resume (maxSeq 5)",
    (await maxSeq(D3.client)) === 5, `maxSeq=${await maxSeq(D3.client)}`);
  setAuditAnchorGate(null);
  D3.client.close();

  // ---------- Scenario 4: anchor file deleted while the process is running ----------
  const ANCHOR_4 = "/tmp/s14t1-4-anchor.jsonl";
  rmSync(ANCHOR_4, { force: true });
  const D4 = await freshDb("4");
  const store4 = new FileAuditAnchorStore(ANCHOR_4);
  setAuditAnchorGate(store4);
  await writeAuditEvent(D4.db as never, "tester", "14t_4_1", "probe", 1, null, {});
  await writeAuditEvent(D4.db as never, "tester", "14t_4_2", "probe", 2, null, {});
  const file4 = readFileSync(ANCHOR_4, "utf8");
  rmSync(ANCHOR_4, { force: true });
  let w4Err = "";
  try { await writeAuditEvent(D4.db as never, "tester", "14t_4_blocked", "probe", 9, null, {}); } catch (e) { w4Err = `${(e as Error).constructor.name}: ${(e as Error).message}`; }
  const st4 = await verifyAnchorStatus(D4.db as never, store4);
  check("14T-4 anchor deleted while running: same store instance reports store-unavailable, writes refused (outage, not silent no-anchor)",
    w4Err.startsWith("AnchorVerificationError:") && w4Err.includes("disappeared") &&
    st4.status === "store-unavailable" && (st4.detail ?? "").includes("disappeared"),
    `writeErr=${w4Err.slice(0, 160)} status=${JSON.stringify(st4)}`);
  writeFileSync(ANCHOR_4, file4);
  await writeAuditEvent(D4.db as never, "tester", "14t_4_3", "probe", 3, null, {});
  check("14T-4b after restoring the file, writes resume (maxSeq 4)",
    (await maxSeq(D4.client)) === 4, `maxSeq=${await maxSeq(D4.client)}`);
  setAuditAnchorGate(null);
  D4.client.close();

  // ---------- Scenario 5: anchor file deleted while the process is stopped ----------
  const ANCHOR_5 = "/tmp/s14t1-5-anchor.jsonl";
  rmSync(ANCHOR_5, { force: true });
  const D5 = await freshDb("5");
  const store5 = new FileAuditAnchorStore(ANCHOR_5);
  setAuditAnchorGate(store5);
  await writeAuditEvent(D5.db as never, "tester", "14t_5_1", "probe", 1, null, {});
  await writeAuditEvent(D5.db as never, "tester", "14t_5_2", "probe", 2, null, {});
  await writeAuditEvent(D5.db as never, "tester", "14t_5_3", "probe", 3, null, {});
  setAuditAnchorGate(null);
  D5.client.close();
  rmSync(ANCHOR_5, { force: true }); // deleted while stopped
  const freshStore5 = new FileAuditAnchorStore(ANCHOR_5);
  const reopen5 = createClient({ url: `file:${D5.path}` });
  const reopenDb5 = drizzle(reopen5, { schema });
  const st5 = await verifyAnchorStatus(reopenDb5 as never, freshStore5);
  check("14T-5 anchor deleted while stopped: fresh instance reports store-unavailable (disappeared after provisioning to seq 4) — §16 Task B supersedes the old no-anchor expectation: cross-restart deletion is now an outage, not a silent 'no anchor', because the provisioning marker remembers the head (the old expectation was itself the S15-T4-R1 defect)",
    st5.status === "store-unavailable" && (st5.detail ?? "").includes("disappeared after provisioning to seq 4"),
    JSON.stringify(st5));
  reopen5.close();

  // ---------- Scenario 6: application restarts with a missing anchor (separate processes) ----------
  const ANCHOR_6 = "/tmp/s14t1-6-anchor.jsonl";
  rmSync(ANCHOR_6, { force: true });
  const D6 = await freshDb("6");
  D6.client.close();
  const probe6a = `
const { createClient } = await import(${JSON.stringify(`${WT}node_modules/@libsql/client/lib-esm/node.js`)});
const { drizzle } = await import(${JSON.stringify(`${WT}node_modules/drizzle-orm/libsql/index.js`)});
const schema = await import(${JSON.stringify(`${WT}server/src/schema.ts`)});
const { setAuditAnchorGate, writeAuditEvent } = await import(${JSON.stringify(`${WT}server/src/execution.ts`)});
const { FileAuditAnchorStore } = await import(${JSON.stringify(`${WT}server/src/auditAnchor.ts`)});
const client = createClient({ url: "file:" + process.env.DB });
const db = drizzle(client, { schema });
setAuditAnchorGate(new FileAuditAnchorStore(process.env.ANCHOR));
for (let i = 0; i < 3; i++) await writeAuditEvent(db, "tester", "14t_6_" + i, "probe", i, null, { i });
console.log(JSON.stringify({ wrote: 3 }));
client.close();
`;
  const r6a = runProbe(probe6a, { DB: D6.path, ANCHOR: ANCHOR_6 });
  rmSync(ANCHOR_6, { force: true }); // anchor lost across the restart
  const probe6b = `
process.env.AUDIT_ANCHOR_PATH = process.env.PROBE_ANCHOR;
const { createClient } = await import(${JSON.stringify(`${WT}node_modules/@libsql/client/lib-esm/node.js`)});
const { drizzle } = await import(${JSON.stringify(`${WT}node_modules/drizzle-orm/libsql/index.js`)});
const schema = await import(${JSON.stringify(`${WT}server/src/schema.ts`)});
const { Actions } = await import(${JSON.stringify(`${WT}server/src/actions.ts`)});
const { existsSync } = await import("node:fs");
const client = createClient({ url: "file:" + process.env.PROBE_DB });
const db = drizzle(client, { schema });
const OWNER = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const ctx = { db: () => db, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: false }) }, viewer: OWNER };
const out = {};
const h1 = await Actions.getHealth.handler(ctx, {});
out.firstHealth = h1.integrity;
out.anchorFileExistsAfterFirstHealth = existsSync(process.env.PROBE_ANCHOR);
try { out.reanchor = await Actions.reanchorAudit.handler(ctx, {}); } catch (e) { out.reanchorError = String(e.message ?? e); }
try { out.recovery = await Actions.recoverTruncatedAnchor.handler(ctx, { confirm: true }); } catch (e) { out.recoveryError = String(e.message ?? e); }
const h2 = await Actions.getHealth.handler(ctx, {});
out.secondHealth = h2.integrity;
console.log(JSON.stringify(out));
`;
  const r6b = runProbe(probe6b, { PROBE_DB: D6.path, PROBE_ANCHOR: ANCHOR_6 });
  let p6: Record<string, unknown> | null = null;
  try { p6 = JSON.parse(r6b.out.trim()) as Record<string, unknown>; } catch { /* stays null */ }
  const fh6 = p6?.firstHealth as Health["integrity"] | undefined;
  const sh6 = p6?.secondHealth as Health["integrity"] | undefined;
  const ra6 = p6?.reanchor as { anchoredSeq: number; detail: string } | undefined;
  const rc6 = p6?.recovery as { anchoredSeq: number; detail: string; lostSeq: number; fileState: string } | undefined;
  check("14T-6 restart with missing anchor: getHealth alarms (error, store-unavailable, no file created); plain reanchorAudit now REFUSES a provisioning loss and names the recovery action; the explicit owner recoverTruncatedAnchor (confirm=true) recovers at seq 4 with the loss recorded; then health ok — §16 Task B supersedes the old reanchor-based recovery for this case (the old path would silently re-anchor over a loss)",
    r6a.exitCode === 0 && r6b.exitCode === 0 &&
    fh6?.auditAnchor === "error" && (fh6?.auditDetail ?? "").includes("store unavailable") &&
    fh6?.unanchoredEvents === -1 && p6?.anchorFileExistsAfterFirstHealth === false &&
    ra6 === undefined && String(p6?.reanchorError ?? "").includes("recoverTruncatedAnchor") &&
    rc6?.anchoredSeq === 4 && rc6?.lostSeq === 4 && rc6?.fileState === "deleted" && (rc6?.detail ?? "").includes("provisioning loss") &&
    sh6?.auditAnchor === "ok",
    `firstHealth=${JSON.stringify(fh6)} reanchorErr=${String(p6?.reanchorError ?? "").slice(0, 120)} recovery=${JSON.stringify(rc6)} secondHealth=${JSON.stringify(sh6)} probeErr=${r6b.err.slice(0, 300)}`);

  // 14T-6b: genesis-only log + missing anchor = bootstrap, by design.
  const ANCHOR_6B = "/tmp/s14t1-6b-anchor.jsonl";
  rmSync(ANCHOR_6B, { force: true });
  const D6b = await freshDb("6b");
  D6b.client.close();
  const r6c = runProbe(probe6b, { PROBE_DB: D6b.path, PROBE_ANCHOR: ANCHOR_6B });
  let p6c: Record<string, unknown> | null = null;
  try { p6c = JSON.parse(r6c.out.trim()) as Record<string, unknown>; } catch { /* stays null */ }
  const fh6c = p6c?.firstHealth as Health["integrity"] | undefined;
  // §25: the probe's reanchorAudit now writes one audit_reanchored
  // event (the re-anchor is audited through the MutationService), so
  // the anchor file's last seq is 2, not 1 — the bootstrap still
  // anchors genesis (seq 1) first; the +1 is the re-anchor's own
  // audit event.
  check("14T-6b genesis-only log + missing anchor: first getHealth bootstraps (anchored seq 1) — nothing lost, genesis is a known constant (§25: anchor file last seq is 2 — the audited re-anchor event)",
    r6c.exitCode === 0 && fh6c?.auditAnchor === "anchored" && fh6c?.unanchoredEvents === 0 && anchorLastSeq(ANCHOR_6B) === 2,
    `firstHealth=${JSON.stringify(fh6c)} probeErr=${r6c.err.slice(0, 200)}`);

  // ---------- Scenario 7: multiple audit writers execute concurrently ----------
  const ANCHOR_7 = "/tmp/s14t1-7-anchor.jsonl";
  rmSync(ANCHOR_7, { force: true });
  rmSync(`${ANCHOR_7}.lock`, { force: true });
  const D7 = await freshDb("7");
  D7.client.close();
  const probe7 = `
const { createClient } = await import(${JSON.stringify(`${WT}node_modules/@libsql/client/lib-esm/node.js`)});
const { drizzle } = await import(${JSON.stringify(`${WT}node_modules/drizzle-orm/libsql/index.js`)});
const schema = await import(${JSON.stringify(`${WT}server/src/schema.ts`)});
const { setAuditAnchorGate, writeAuditEvent } = await import(${JSON.stringify(`${WT}server/src/execution.ts`)});
const { FileAuditAnchorStore } = await import(${JSON.stringify(`${WT}server/src/auditAnchor.ts`)});
const client = createClient({ url: "file:" + process.env.DB });
const db = drizzle(client, { schema });
setAuditAnchorGate(new FileAuditAnchorStore(process.env.ANCHOR));
const tag = process.env.TAG;
const seqs = [];
let fail = "";
try {
  for (let i = 0; i < 5; i++) {
    const id = await writeAuditEvent(db, tag, "hammer_" + i, "probe", i, null, { i });
    const row = (await client.execute({ sql: "SELECT seq FROM audit_events WHERE id = ?", args: [id] })).rows[0];
    seqs.push(row?.seq);
  }
} catch (e) { fail = String(e?.message ?? e).slice(0, 300); }
console.log(JSON.stringify({ tag, seqs, fail }));
client.close();
`;
  async function runHammer() {
    const procs = [];
    for (let k = 0; k < 6; k++) {
      procs.push(Bun.spawn(["bun", "-e", probe7], { env: { ...process.env, DB: D7.path, ANCHOR: ANCHOR_7, TAG: `w${k}` }, stdout: "pipe", stderr: "pipe" }));
    }
    const outs: { tag: string; seqs: (number | undefined)[]; fail: string; exit: number }[] = [];
    for (const p of procs) {
      const out = await new Response(p.stdout).text();
      const exit = await p.exited;
      try { outs.push({ ...JSON.parse(out.trim()), exit }); } catch { outs.push({ tag: "?", seqs: [], fail: `unparsable output: ${out.slice(0, 200)}`, exit }); }
    }
    return outs;
  }
  const hammerOuts = await runHammer();
  const hammerOk = hammerOuts.every((o) => o.fail === "" && o.seqs.length === 5);
  const verify7 = createClient({ url: `file:${D7.path}` });
  const verifyDb7 = drizzle(verify7, { schema });
  const rows7 = (await verify7.execute("SELECT seq FROM audit_events ORDER BY seq")).rows.map((r) => r.seq as number);
  const dupes7 = (await verify7.execute("SELECT seq, COUNT(*) c FROM audit_events GROUP BY seq HAVING c > 1")).rows;
  const chain7 = await verifyAuditChain(verifyDb7 as never);
  const st7 = await verifyAnchorStatus(verifyDb7 as never, new FileAuditAnchorStore(ANCHOR_7));
  const head7 = await readAuditHead(verifyDb7 as never);
  const recs7 = await new FileAuditAnchorStore(ANCHOR_7).readRecords();
  const seqs7ok = rows7.length === 31 && rows7.every((s, i) => s === i + 1);
  check("14T-7 six concurrent processes x 5 writes: all 30 land, seqs contiguous 1..31, no duplicates, chain intact, anchor head == DB head == 31",
    hammerOk && seqs7ok && dupes7.length === 0 && chain7 === null &&
    st7.status === "ok" && st7.anchoredSeq === 31 && st7.currentSeq === 31 && st7.unanchoredCount === 0 &&
    head7?.seq === 31 && recs7[recs7.length - 1]?.seq === 31 && recs7[recs7.length - 1]?.hash === head7?.hash &&
    !existsSync(`${D7.path}-journal`) && !existsSync(`${ANCHOR_7}.lock`),
    `writers=${JSON.stringify(hammerOuts.map((o) => `${o.tag}:${o.seqs.length}${o.fail ? ` FAIL ${o.fail.slice(0, 80)}` : ""}`))} rows=${rows7.length} dupes=${dupes7.length} chainBrokenAt=${chain7} status=${JSON.stringify(st7)} anchorRecords=${recs7.length}`);
  verify7.close();

  // ---------- Scenario 8: two events receive conflicting sequence allocations ----------
  const D8 = await freshDb("8");
  // 8a — mechanism: the UNIQUE index is the guard the retry loop relies on.
  // Insert one VALID row at seq 2 (correct hash, chain intact), then a
  // second row at the same seq must be rejected by the UNIQUE index.
  const dupHash = createHash("sha256").update("GENESIS|2|tester|dup|probe|0|null|{}", "utf8").digest("hex");
  await D8.client.execute({ sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (2, 'tester', 'dup', 'probe', 0, 'null', '{}', 'GENESIS', ?, 1)", args: [dupHash] });
  let dupErr = "";
  try {
    await D8.client.execute("INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (2, 'tester', 'dup2', 'probe', 0, 'null', '{}', 'GENESIS', 'y', 1)");
  } catch (e) { dupErr = String((e as Error)?.message ?? e); }
  const ANCHOR_8 = "/tmp/s14t1-8-anchor.jsonl";
  rmSync(ANCHOR_8, { force: true });
  const store8 = new FileAuditAnchorStore(ANCHOR_8);
  setAuditAnchorGate(store8);
  // 8b — outcome: 20 concurrent in-process writers all resolve their
  // collisions through the retry loop; the chain stays intact and the
  // anchor covers every event.
  const writers8 = Array.from({ length: 20 }, (_, i) =>
    writeAuditEvent(D8.db as never, `w${i}`, `14t_8_${i}`, "probe", i, null, { i }));
  await Promise.all(writers8);
  const rows8 = (await D8.client.execute("SELECT seq FROM audit_events ORDER BY seq")).rows.map((r) => r.seq as number);
  const dupes8 = (await D8.client.execute("SELECT seq, COUNT(*) c FROM audit_events GROUP BY seq HAVING c > 1")).rows;
  const chain8 = await verifyAuditChain(D8.db as never);
  const st8 = await verifyAnchorStatus(D8.db as never, new FileAuditAnchorStore(ANCHOR_8));
  check("14T-8 conflicting seq allocations: duplicate seq insert is rejected by UNIQUE(seq); 20 concurrent in-process writers resolve via retry — seqs contiguous, no dupes, chain intact, anchor covers all",
    dupErr.includes("UNIQUE constraint failed") &&
    rows8.length === 22 && rows8.every((s, i) => s === i + 1) && dupes8.length === 0 && chain8 === null &&
    st8.status === "ok" && st8.anchoredSeq === 22 && st8.unanchoredCount === 0,
    `dupErr=${dupErr.slice(0, 100)} rows=${rows8.length} dupes=${dupes8.length} chainBrokenAt=${chain8} status=${JSON.stringify(st8)}`);
  setAuditAnchorGate(null);
  D8.client.close();

  // ---------- Scenario 9: process terminates between every persistence boundary ----------
  // Boundaries (write path with the §14 T1 synchronous advance):
  //   B0 gate -> DB insert | B1 during DB insert | B2 commit -> return
  //   B3 commit -> anchor putHead | B4 putHead writeSync -> fsync (torn record)
  //   B5 writeSync -> fsync (page-cache survival) | B6 fsync -> return
  //   B7 getHealth verify -> advance
  const ANCHOR_9 = "/tmp/s14t1-9-anchor.jsonl";
  rmSync(ANCHOR_9, { force: true });
  const D9 = await freshDb("9");
  const store9 = new FileAuditAnchorStore(ANCHOR_9);
  setAuditAnchorGate(store9);
  await writeAuditEvent(D9.db as never, "tester", "14t_9_seed", "probe", 0, null, {}); // seq 2, anchor 2

  // 9a B0 — self-kill after the gate, before the insert: no event, nothing lost.
  const probe9a = `
const { createClient } = await import(${JSON.stringify(`${WT}node_modules/@libsql/client/lib-esm/node.js`)});
const { drizzle } = await import(${JSON.stringify(`${WT}node_modules/drizzle-orm/libsql/index.js`)});
const schema = await import(${JSON.stringify(`${WT}server/src/schema.ts`)});
const { assertAuditAnchorHealthy, setAuditAnchorGate } = await import(${JSON.stringify(`${WT}server/src/execution.ts`)});
const { FileAuditAnchorStore } = await import(${JSON.stringify(`${WT}server/src/auditAnchor.ts`)});
const client = createClient({ url: "file:" + process.env.DB });
const db = drizzle(client, { schema });
setAuditAnchorGate(new FileAuditAnchorStore(process.env.ANCHOR));
await assertAuditAnchorHealthy(db);
process.kill(process.pid, "SIGKILL");
`;
  const r9a = runProbe(probe9a, { DB: D9.path, ANCHOR: ANCHOR_9 });
  check("14T-9a B0 kill after gate, before insert: no event written, anchor unchanged (seq 2), chain intact",
    (await maxSeq(D9.client)) === 2 && anchorLastSeq(ANCHOR_9) === 2 && (await verifyAuditChain(D9.db as never)) === null,
    `probeExit=${r9a.exitCode} maxSeq=${await maxSeq(D9.client)} anchorLast=${anchorLastSeq(ANCHOR_9)}`);

  // 9b B1 — kill -9 a looping writer mid-flight: each insert is atomic,
  // so the log is a contiguous prefix; the gap to the anchor is reported.
  const probe9b = `
const { createClient } = await import(${JSON.stringify(`${WT}node_modules/@libsql/client/lib-esm/node.js`)});
const { drizzle } = await import(${JSON.stringify(`${WT}node_modules/drizzle-orm/libsql/index.js`)});
const schema = await import(${JSON.stringify(`${WT}server/src/schema.ts`)});
const { setAuditAnchorGate, writeAuditEvent } = await import(${JSON.stringify(`${WT}server/src/execution.ts`)});
const { FileAuditAnchorStore } = await import(${JSON.stringify(`${WT}server/src/auditAnchor.ts`)});
const client = createClient({ url: "file:" + process.env.DB });
const db = drizzle(client, { schema });
setAuditAnchorGate(new FileAuditAnchorStore(process.env.ANCHOR));
let i = 0;
while (true) { await writeAuditEvent(db, "looper", "14t_9b_" + i, "probe", i, null, { i }); i++; }
`;
  const child9b = Bun.spawn(["bun", "-e", probe9b], { env: { ...process.env, DB: D9.path, ANCHOR: ANCHOR_9 }, stdout: "pipe", stderr: "pipe" });
  await Bun.sleep(400);
  child9b.kill("SIGKILL");
  await child9b.exited;
  const rows9b = (await D9.client.execute("SELECT seq FROM audit_events ORDER BY seq")).rows.map((r) => r.seq as number);
  const chain9b = await verifyAuditChain(D9.db as never);
  const st9b = await verifyAnchorStatus(D9.db as never, new FileAuditAnchorStore(ANCHOR_9));
  const contiguous9b = rows9b.length > 2 && rows9b.every((s, i) => s === i + 1);
  check("14T-9b B1 kill -9 mid-loop: log is a contiguous prefix (no partial row), chain intact, anchor gap reported as unanchored events",
    contiguous9b && chain9b === null && st9b.status === "ok" &&
    st9b.currentSeq === rows9b.length && (st9b.unanchoredCount === 0 || st9b.unanchoredCount === 1),
    `rows=${rows9b.length} maxSeq=${rows9b[rows9b.length - 1]} chainBrokenAt=${chain9b} status=${JSON.stringify(st9b)}`);

  // 9c B2/B3 — self-kill between the DB commit and the anchor advance:
  // the event exists but is unanchored (the ONE-event residual window).
  // Deleting it before the next advance is SILENT; without deletion the
  // next advance covers it.
  const probe9c = `
const { createClient } = await import(${JSON.stringify(`${WT}node_modules/@libsql/client/lib-esm/node.js`)});
const { drizzle } = await import(${JSON.stringify(`${WT}node_modules/drizzle-orm/libsql/index.js`)});
const schema = await import(${JSON.stringify(`${WT}server/src/schema.ts`)});
const { writeAuditEvent } = await import(${JSON.stringify(`${WT}server/src/execution.ts`)});
const { createHash } = await import("node:crypto");
const client = createClient({ url: "file:" + process.env.DB });
const db = drizzle(client, { schema });
// Manual insert identical to writeAuditEvent's, then die BEFORE any
// anchor advance: reproduces a crash in the commit -> putHead window.
const last = (await client.execute("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")).rows[0];
const seq = last.seq + 1;
const hash = createHash("sha256").update(last.hash + "|" + seq + "|tester|14t_9c|probe|99|null|{}", "utf8").digest("hex");
await client.execute({ sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)", args: [seq, "tester", "14t_9c", "probe", 99, "null", "{}", last.hash, hash, Date.now()] });
process.kill(process.pid, "SIGKILL");
`;
  const maxBefore9c = await maxSeq(D9.client);
  // Normalise: advance the anchor to the current head first, so the
  // probe's single stranded event is exactly the 9b kill-window
  // residue (if any) plus one — measured precisely below.
  await anchorAuditHead(D9.db as never, new FileAuditAnchorStore(ANCHOR_9));
  const anchorBefore9c = anchorLastSeq(ANCHOR_9);
  const r9c = runProbe(probe9c, { DB: D9.path, ANCHOR: ANCHOR_9 });
  const maxAfter9c = await maxSeq(D9.client);
  const st9c = await verifyAnchorStatus(D9.db as never, new FileAuditAnchorStore(ANCHOR_9));
  check("14T-9c B2/B3 kill between commit and putHead: event IS in the DB (maxSeq +1) but the anchor is stale by exactly 1 (residual one-event window)",
    maxAfter9c === maxBefore9c + 1 && anchorBefore9c === maxBefore9c &&
    st9c.status === "ok" && st9c.unanchoredCount === 1 && st9c.anchoredSeq === maxBefore9c && st9c.currentSeq === maxAfter9c,
    `probeExit=${r9c.exitCode} maxSeq ${maxBefore9c}->${maxAfter9c} status=${JSON.stringify(st9c)}`);
  // The silent-loss half of the residual window: delete that one
  // unanchored row before any advance and nothing detects it.
  const doomedSeq = maxAfter9c;
  await D9.client.execute("DROP TRIGGER aud_g_del");
  await D9.client.execute({ sql: "DELETE FROM audit_events WHERE seq = ?", args: [doomedSeq] });
  const st9c2 = await verifyAnchorStatus(D9.db as never, new FileAuditAnchorStore(ANCHOR_9));
  const chain9c2 = await verifyAuditChain(D9.db as never);
  check("14T-9c2 RESIDUAL WINDOW (honest gap): the one unanchored row deleted before the next advance is UNDETECTABLE — anchor ok, chain intact (silent loss of 1 event)",
    st9c2.status === "ok" && st9c2.currentSeq === maxBefore9c && chain9c2 === null && (await maxSeq(D9.client)) === maxBefore9c,
    `status=${JSON.stringify(st9c2)} chainBrokenAt=${chain9c2} deletedSeq=${doomedSeq}`);
  await restoreTrigger(D9.client, "aud_g_del");
  // And the non-adversarial half: had it NOT been deleted, the next
  // write's advance (or getHealth) would have covered it.
  await writeAuditEvent(D9.db as never, "tester", "14t_9c3", "probe", 99, null, {});
  const st9c3 = await verifyAnchorStatus(D9.db as never, new FileAuditAnchorStore(ANCHOR_9));
  check("14T-9c3 without deletion, the next write's synchronous advance covers the stranded event (0 unanchored)",
    st9c3.status === "ok" && st9c3.unanchoredCount === 0,
    JSON.stringify(st9c3));

  // 9d B4 — torn anchor record (writeSync cut mid-line, as an OS crash
  // mid-append would leave it): the store refuses to read or append.
  const file9 = readFileSync(ANCHOR_9, "utf8");
  const lines9 = file9.split("\n").filter(Boolean);
  const torn = lines9.slice(0, -1).join("\n") + "\n" + lines9[lines9.length - 1]!.slice(0, 20);
  writeFileSync(ANCHOR_9, torn);
  const store9d = new FileAuditAnchorStore(ANCHOR_9);
  let g9dErr = "", w9dErr = "";
  try { await store9d.getHead(); } catch (e) { g9dErr = (e as Error).message; }
  try { await writeAuditEvent(D9.db as never, "tester", "14t_9d_blocked", "probe", 9, null, {}); } catch (e) { w9dErr = `${(e as Error).constructor.name}: ${(e as Error).message}`; }
  check("14T-9d B4 torn anchor record: getHead refuses (not valid JSON), writes refused fail-closed (store unavailable), nothing appended past the corruption",
    g9dErr.includes("not valid JSON") && w9dErr.startsWith("AnchorVerificationError:") && w9dErr.includes("audit anchor store unavailable") &&
    readFileSync(ANCHOR_9, "utf8") === torn,
    `getErr=${g9dErr.slice(0, 120)} writeErr=${w9dErr.slice(0, 160)}`);
  writeFileSync(ANCHOR_9, file9); // test-only repair: drop the partial line
  const st9d = await verifyAnchorStatus(D9.db as never, new FileAuditAnchorStore(ANCHOR_9));
  check("14T-9d2 after manually dropping the partial last line, the store verifies ok again (no owner repair tool exists — open item)",
    st9d.status === "ok", JSON.stringify(st9d));

  // 9e B5 — writeSync without fsync, then SIGKILL: the record survives
  // (page cache survives process death). fsync protects against OS /
  // power loss only, which a process kill cannot simulate.
  const probe9e = `
const { openSync, writeSync, closeSync } = await import("node:fs");
const { createHash } = await import("node:crypto");
const payload = { v: 1, chain: "trading-platform-audit", seq: 9001, hash: "a".repeat(64), prevSeq: 0, prevHash: "", anchoredAtUtc: new Date().toISOString() };
const record = { ...payload, recordHash: createHash("sha256").update(JSON.stringify(payload), "utf8").digest("hex") };
const fd = openSync(process.env.ANCHOR, "a", 0o600);
writeSync(fd, JSON.stringify(record) + "\\n");
// NO fsync on purpose: kill -9 here must NOT lose the record.
closeSync(fd);
process.kill(process.pid, "SIGKILL");
`;
  const ANCHOR_9E = "/tmp/s14t1-9e-anchor.jsonl";
  rmSync(ANCHOR_9E, { force: true });
  const r9e = runProbe(probe9e, { ANCHOR: ANCHOR_9E });
  const store9e = new FileAuditAnchorStore(ANCHOR_9E);
  const head9e = await store9e.getHead().catch((e) => `ERR ${(e as Error).message.slice(0, 100)}`);
  check("14T-9e B5 writeSync without fsync + SIGKILL: record still readable afterwards (page cache survives process death; fsync is for OS/power loss, unobservable by kill)",
    typeof head9e === "object" && head9e !== null && (head9e as { seq: number }).seq === 9001,
    `probeExit=${r9e.exitCode} head=${JSON.stringify(head9e)}`);

  // 9f B6 — write + fsync + SIGKILL: durable, fresh process verifies ok.
  const probe9f = `
const { createClient } = await import(${JSON.stringify(`${WT}node_modules/@libsql/client/lib-esm/node.js`)});
const { drizzle } = await import(${JSON.stringify(`${WT}node_modules/drizzle-orm/libsql/index.js`)});
const schema = await import(${JSON.stringify(`${WT}server/src/schema.ts`)});
const { setAuditAnchorGate, writeAuditEvent } = await import(${JSON.stringify(`${WT}server/src/execution.ts`)});
const { FileAuditAnchorStore } = await import(${JSON.stringify(`${WT}server/src/auditAnchor.ts`)});
const client = createClient({ url: "file:" + process.env.DB });
const db = drizzle(client, { schema });
setAuditAnchorGate(new FileAuditAnchorStore(process.env.ANCHOR));
await writeAuditEvent(db, "tester", "14t_9f", "probe", 1, null, {});
process.kill(process.pid, "SIGKILL");
`;
  const ANCHOR_9F = "/tmp/s14t1-9f-anchor.jsonl";
  rmSync(ANCHOR_9F, { force: true });
  const D9f = await freshDb("9f");
  D9f.client.close();
  const r9f = runProbe(probe9f, { DB: D9f.path, ANCHOR: ANCHOR_9F });
  const verify9f = createClient({ url: `file:${D9f.path}` });
  const verifyDb9f = drizzle(verify9f, { schema });
  const st9f = await verifyAnchorStatus(verifyDb9f as never, new FileAuditAnchorStore(ANCHOR_9F));
  check("14T-9f B6 after fsync + SIGKILL: fresh process verifies ok, anchor seq 2 == DB max seq 2",
    st9f.status === "ok" && st9f.anchoredSeq === 2 && st9f.currentSeq === 2 && st9f.unanchoredCount === 0,
    `probeExit=${r9f.exitCode} status=${JSON.stringify(st9f)}`);
  verify9f.close();

  // 9g B7 — self-kill inside getHealth between verify and advance: the
  // anchor is stale, the gap is reported, the next advance covers it.
  const probe9g = `
const { createClient } = await import(${JSON.stringify(`${WT}node_modules/@libsql/client/lib-esm/node.js`)});
const { drizzle } = await import(${JSON.stringify(`${WT}node_modules/drizzle-orm/libsql/index.js`)});
const schema = await import(${JSON.stringify(`${WT}server/src/schema.ts`)});
const { verifyAnchorStatus } = await import(${JSON.stringify(`${WT}server/src/auditAnchor.ts`)});
const { verifyAuditChain } = await import(${JSON.stringify(`${WT}server/src/ledgerVerify.ts`)});
const { FileAuditAnchorStore } = await import(${JSON.stringify(`${WT}server/src/auditAnchor.ts`)});
const client = createClient({ url: "file:" + process.env.DB });
const db = drizzle(client, { schema });
const store = new FileAuditAnchorStore(process.env.ANCHOR);
const st = await verifyAnchorStatus(db, store);
const broken = await verifyAuditChain(db);
if (st.status !== "ok" || broken !== null) { console.log("UNEXPECTED " + JSON.stringify(st) + " broken=" + broken); process.exit(2); }
// Die here, exactly where getHealth would call anchorAuditHead next.
process.kill(process.pid, "SIGKILL");
`;
  const maxBefore9g = await maxSeq(D9.client);
  const anchorBefore9g = anchorLastSeq(ANCHOR_9);
  const r9g = runProbe(probe9g, { DB: D9.path, ANCHOR: ANCHOR_9 });
  const st9g = await verifyAnchorStatus(D9.db as never, new FileAuditAnchorStore(ANCHOR_9));
  check("14T-9g B7 kill between getHealth verify and advance: anchor NOT advanced, but the gap is reported (unanchoredCount matches) and the next advance covers it",
    anchorLastSeq(ANCHOR_9) === anchorBefore9g && st9g.status === "ok" &&
    st9g.unanchoredCount === Math.max(0, maxBefore9g - anchorBefore9g),
    `probeExit=${r9g.exitCode} anchorBefore=${anchorBefore9g} maxSeq=${maxBefore9g} status=${JSON.stringify(st9g)}`);
  await anchorAuditHead(D9.db as never, new FileAuditAnchorStore(ANCHOR_9));
  const st9g2 = await verifyAnchorStatus(D9.db as never, new FileAuditAnchorStore(ANCHOR_9));
  check("14T-9g2 after the next advance, 0 unanchored",
    st9g2.status === "ok" && st9g2.unanchoredCount === 0, JSON.stringify(st9g2));
  setAuditAnchorGate(null);
  D9.client.close();

  // ---------- Lock-file guard unit checks ----------
  const ANCHOR_L = "/tmp/s14t1-lock-anchor.jsonl";
  rmSync(ANCHOR_L, { force: true });
  rmSync(`${ANCHOR_L}.lock`, { force: true });
  const storeL = new FileAuditAnchorStore(ANCHOR_L);
  await storeL.putHead({ seq: 1, hash: "GENESIS" });
  const lockGone = !existsSync(`${ANCHOR_L}.lock`);
  // Stale lock (dead PID) is stolen, not fatal.
  writeFileSync(`${ANCHOR_L}.lock`, "999999\n1\n");
  await storeL.putHead({ seq: 2, hash: "b".repeat(64) });
  const lockGone2 = !existsSync(`${ANCHOR_L}.lock`);
  check("14T-L1 putHead lock file: no lock left after a successful append; a stale lock (dead PID) is stolen and the append succeeds",
    lockGone && anchorLastSeq(ANCHOR_L) === 2 && lockGone2,
    `lockAfterFirst=${!lockGone} lastSeq=${anchorLastSeq(ANCHOR_L)} lockAfterStale=${!lockGone2}`);

  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass).length;
  console.log(`\n${passed} passed, ${failed} failed${failed ? " — " + results.filter((r) => !r.pass).map((r) => r.id).join(", ") : ""}`);
  writeFileSync(EVIDENCE, JSON.stringify({
    suite: "section14-t1-durability",
    task: "Section 14 Task 1 — prove audit anchoring durability",
    bun: Bun.version,
    libsql: "0.14.0",
    migrations: "0001-0024 (no new migration — anchor lives outside the DB)",
    passed, failed, results,
  }, null, 2));
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
