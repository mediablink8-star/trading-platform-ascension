/**
 * Section 16 Task C — O-1 commit→anchor window (P0).
 * Runs ONLY against fresh temp databases built from all migrations in
 * drizzle/ plus temp anchor files. Never touches production. Run with
 * Bun from the repo copy root:
 *   bun tests/section16-c-o1-window.test.ts
 *
 * What this suite proves (S16-C-*): the crash matrix for the window
 * between committing an audit event and advancing the local anchor
 * (§14 T1 shrank it to one call / one event; this task asks whether
 * it can be eliminated, narrowed, or made independently detectable).
 * Every state is shown as the triple the task requires — whether the
 * trading mutation is committed, whether the audit event is accepted
 * (anchored), and what recovery does:
 * - C-01 crash BEFORE the DB commit (real SIGKILL mid-transaction):
 *   nothing committed, nothing anchored, recovery is a no-op.
 * - C-02 crash AFTER the DB commit but BEFORE the anchor advance
 *   (direct-SQL commit + real SIGKILL inside putHead): the event IS
 *   committed and NOT anchored (gap 1); the tail is now a WARNING
 *   (audit-anchor-unanchored-tail, was silence); startup
 *   reconciliation HEALS it and the next write succeeds.
 * - C-03 crash DURING submission (torn anchor append + SIGKILL):
 *   the event is committed, the anchor is corrupt/unreadable, writes
 *   refuse fail-closed; recovery is manual (drop the partial line)
 *   then the startup reconciliation heals the 1-event tail.
 * - C-04 external acceptance followed by a local crash (putHead
 *   appends + fsyncs, then SIGKILL before the caller learns success):
 *   the event IS committed AND anchored; a retry of the same logical
 *   audit write creates a second event (audit writes are not
 *   idempotent by content) — no corruption, but the duplicate is real.
 * - C-05 duplicate retry (trading mutation): an executeEntry replay
 *   returns the original position (replayed:true) — exactly-once at
 *   the trading layer, via the idempotency key.
 * - C-06 out-of-order retry: 20 concurrent writers + a late advance
 *   for an already-covered seq are both no-ops; the anchor ends at
 *   the head with gap 0 and no duplicates.
 * - C-07 external service unavailable: a corrupt anchor refuses the
 *   write BEFORE the commit (nothing stranded); a missing anchor
 *   directory fails the advance AFTER the commit (one stranded
 *   event, healed by reconciliation once the directory is back).
 * - C-08 DB unavailable: the write throws before touching the
 *   anchor (no file, no marker, no partial state).
 * - C-09 process restart with pending events: a restarted worker
 *   (fresh store + runStartupRecoveryOnce) heals the stranded tail
 *   and recovers pending executions; a gap >1 at startup is REFUSED
 *   (anchor-gap) while pending-execution recovery still runs.
 * - C-10 the tail warning itself: gap 1 warns without blocking
 *   entries; gap 0 warns nothing; a gap >1 is Critical and blocks.
 * - C-11 reconciliation refusals: no persistent store -> skipped;
 *   no anchor -> skipped; store unavailable (truncated anchor) ->
 *   refused (reconciliation never invents or re-anchors a store it
 *   cannot read).
 * - C-12 (RESIDUAL, asserted not hidden): the window is NOT
 *   eliminated — a crash in the window still leaves exactly one
 *   event committed-but-unanchored, and that event is still
 *   indistinguishable from a single forged event. The code narrows
 *   the window to "healed at the next startup" and makes it visible;
 *   elimination needs an authority outside this process (see
 *   evidence/section16-c-o1-window.md).
 *
 * Checks are named S16-C-*. Crash modes run in real subprocesses
 * (tests/section16-c-crash-worker.ts) killed with SIGKILL, as §14
 * T1 did. Bun 1.4.4 (installed); the programme pins 1.3.10 but no
 * 1.3.10 binary exists in this environment.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { requireOwnerHuman } from "../server/src/auth";
import {
  writeAuditEvent, setIntegrityAnchorStore, setAuditAnchorGate,
  verifyAuditChain, sha256Hex, executeEntry,
  advanceAuditAnchor, reconcileUnanchoredAuditTail,
  runStartupRecoveryOnce, resetStartupRecovery, checkEntryIntegrityGate,
} from "../server/src/execution";
import { FileAuditAnchorStore, verifyAnchorStatus } from "../server/src/auditAnchor";
import { verifyFullIntegrity, type IntegrityReport } from "../server/src/ledgerVerify";
import { resolveSecurityConfig, setSecurityConfig, resetSecurityConfig } from "../server/src/securityMode";

const EVIDENCE = "/home/hatch/workspace/goals/forex-trading-platform-with-ai-agents/hidden_files/remediation/evidence/section16-c-test-evidence.json";
const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const TMP = "/tmp/section16-c";
const WT = new URL("../", import.meta.url).pathname;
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
async function reopenDb(path: string): Promise<{ client: Client; db: Db }> {
  const client = createClient({ url: `file:${path}` });
  return { client, db: drizzle(client, { schema }) };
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
function unpin() {
  resetSecurityConfig();
  setAuditAnchorGate(null);
  setIntegrityAnchorStore(null);
}

/** Arm a DB + anchor with two probe events (head seq 3), then close
 * the client so a crash-worker subprocess can own the files. */
async function arm(tag: string): Promise<{ dbPath: string; anchorPath: string }> {
  const dbPath = `${TMP}/${tag}.db`;
  const anchorPath = `${TMP}/${tag}-anchor.jsonl`;
  rmSync(anchorPath, { force: true });
  rmSync(`${anchorPath}.provisioned.json`, { force: true });
  rmSync(`${anchorPath}.lock`, { force: true });
  const { client, db } = await freshDb(tag);
  pinOff(anchorPath);
  await writeAuditEvent(db as never, "owner", "probe_event", "probe", 1, null, { n: 1 });
  await writeAuditEvent(db as never, "owner", "probe_event", "probe", 2, null, { n: 2 });
  await closeDb(client);
  unpin();
  return { dbPath, anchorPath };
}

type SpawnResult = { exitCode: number | null; signal: string | null; out: string; err: string };
async function runWorker(dbPath: string, anchorPath: string, mode: string): Promise<SpawnResult> {
  const p = Bun.spawn(["bun", `${WT}tests/section16-c-crash-worker.ts`, "--db", dbPath, "--anchor", anchorPath, "--mode", mode], {
    stdout: "pipe", stderr: "pipe",
  });
  const out = await new Response(p.stdout).text();
  const err = await new Response(p.stderr).text();
  const exitCode = await p.exited;
  // Bun: a signal-killed child reports exitCode null and
  // p.signalCode set (e.g. "SIGKILL"); a normal exit reports the code.
  const signal = (p as unknown as { signalCode?: string | null }).signalCode ?? (exitCode === null ? "SIGKILL" : null);
  return { exitCode, signal, out, err };
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
// §28 fixture migration: viewer admission is guard-pinned (P07C/fix2b) —
// a fabricated viewer that never passed a require* guard mints no proof
// and executeEntry refuses it (caller_unverified) before any write.
// Admit OWNER_HUMAN through requireOwnerHuman, the real guard for the
// manual-origin entry in S16-C-05. Same migration as
// remediation-0013c; assertions unchanged.
requireOwnerHuman({ viewer: OWNER_HUMAN as never });
function ctxFor(db: Db, viewer?: unknown) {
  const base: Record<string, unknown> = { db: () => db as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);

const hasWarning = (r: IntegrityReport, code: string) => r.discrepancies.some((d) => d.code === code && d.severity === "warning");
const hasCritical = (r: IntegrityReport, code: string) => r.discrepancies.some((d) => d.code === code && d.severity === "critical");
const fxQuote = (pair: string, price: number) => ({ instrument: pair, instrumentClass: "forex" as const, price, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" as const });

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
  /* ================= C-01: crash BEFORE the DB commit ================= */
  {
    const { dbPath, anchorPath } = await arm("c01");
    const r = await runWorker(dbPath, anchorPath, "before-commit");
    const { client, db } = await reopenDb(dbPath);
    const head = await new FileAuditAnchorStore(anchorPath).getHead();
    const report = await verifyFullIntegrity(db as never, { anchorStore: new FileAuditAnchorStore(anchorPath) });
    check("S16-C-01", "C", "crash BEFORE the DB commit (real SIGKILL mid-transaction): NOTHING committed (maxSeq still 3), anchor still 3, verifyFullIntegrity ok — the transaction rolled back and recovery is a no-op",
      r.signal === "SIGKILL" && (await maxSeq(client)) === 3 && head?.seq === 3 && report.ok === true,
      `signal=${r.signal} maxSeq=${await maxSeq(client)} head=${head?.seq} ok=${report.ok} err=${r.err.slice(0, 120)}`);
    await closeDb(client);
  }

  /* ================= C-02: crash AFTER commit, BEFORE advance ================= */
  for (const mode of ["commit-only", "during-puthead"] as const) {
    const tag = mode === "commit-only" ? "c02a" : "c02b";
    const { dbPath, anchorPath } = await arm(tag);
    const r = await runWorker(dbPath, anchorPath, mode);
    const { client, db } = await reopenDb(dbPath);
    const store = pinOff(anchorPath);
    const status = await verifyAnchorStatus(db as never, store);
    const reportBefore = await verifyFullIntegrity(db as never, { anchorStore: store });
    const gate = await checkEntryIntegrityGate(db as never);
    const recon = await reconcileUnanchoredAuditTail(db as never);
    const headAfter = await store.getHead();
    const reportAfter = await verifyFullIntegrity(db as never, { anchorStore: store });
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 9, null, { n: 9 });
    const headFinal = await store.getHead();
    check(`S16-C-02-${mode === "commit-only" ? "a" : "b"}`, "C", `crash AFTER the DB commit but BEFORE the anchor advance (${mode}, real SIGKILL): the event IS committed (maxSeq 4) and NOT anchored (gap 1, anchor 3); the tail is now a WARNING audit-anchor-unanchored-tail (was silence) and does NOT block entries; startup reconciliation HEALS it (anchor 4); the next write succeeds (head 5)`,
      r.signal === "SIGKILL" && (await maxSeq(client)) === 5
      && status.status === "ok" && status.unanchoredCount === 1
      && reportBefore.ok === true && hasWarning(reportBefore, "audit-anchor-unanchored-tail")
      && gate.blocked === false
      && recon.action === "healed" && (recon as { healedSeq: number }).healedSeq === 4
      && headAfter?.seq === 4 && reportAfter.ok === true && !hasWarning(reportAfter, "audit-anchor-unanchored-tail")
      && headFinal?.seq === 5,
      `signal=${r.signal} status=${JSON.stringify(status)} warnBefore=${hasWarning(reportBefore, "audit-anchor-unanchored-tail")} recon=${JSON.stringify(recon)} headAfter=${headAfter?.seq} headFinal=${headFinal?.seq}`);
    unpin();
    await closeDb(client);
  }

  /* ================= C-03: crash DURING submission (torn append) ================= */
  {
    const { dbPath, anchorPath } = await arm("c03");
    const r = await runWorker(dbPath, anchorPath, "torn-append");
    const { client, db } = await reopenDb(dbPath);
    const store = pinOff(anchorPath);
    let headErr = "";
    try { await store.getHead(); } catch (e) { headErr = (e as Error).message; }
    const report = await verifyFullIntegrity(db as never, { anchorStore: store });
    // Recovery: the owner drops the partial last line (the §14 T1 14T-9d2
    // manual repair), then the startup reconciliation heals the tail.
    const lines = readFileSync(anchorPath, "utf8").split("\n").filter((l) => l.length > 0);
    const repaired = lines.filter((l) => { try { JSON.parse(l); return true; } catch { return false; } });
    writeFileSync(anchorPath, `${repaired.join("\n")}\n`);
    const headRepaired = await new FileAuditAnchorStore(anchorPath).getHead();
    const recon = await reconcileUnanchoredAuditTail(db as never);
    const headFinal = await store.getHead();
    check("S16-C-03", "C", "crash DURING submission (torn anchor append + SIGKILL): the event IS committed (maxSeq 4) but the anchor is corrupt/unreadable (getHead throws) and verifyFullIntegrity is Critical — writes refuse fail-closed; recovery is manual (drop the partial line) and then the startup reconciliation heals the 1-event tail (anchor 4)",
      r.signal === "SIGKILL" && (await maxSeq(client)) === 4
      && /not valid JSON/.test(headErr) && report.ok === false && hasCritical(report, "audit-anchor-store-unavailable")
      && headRepaired?.seq === 3 && recon.action === "healed" && headFinal?.seq === 4,
      `signal=${r.signal} headErr=${headErr.slice(0, 90)} ok=${report.ok} headRepaired=${headRepaired?.seq} recon=${JSON.stringify(recon)} headFinal=${headFinal?.seq}`);
    unpin();
    await closeDb(client);
  }

  /* ================= C-04: acceptance + local crash; duplicate retry ================= */
  {
    const { dbPath, anchorPath } = await arm("c04");
    const r = await runWorker(dbPath, anchorPath, "after-puthead");
    const { client, db } = await reopenDb(dbPath);
    const store = pinOff(anchorPath);
    const status = await verifyAnchorStatus(db as never, store);
    const report = await verifyFullIntegrity(db as never, { anchorStore: store });
    // The caller never learned the write succeeded. Retrying the same
    // logical audit write creates a SECOND event: audit writes are not
    // idempotent by content (only trading mutations are, via keys).
    await writeAuditEvent(db as never, "crasher", "c16_after_puthead", "probe", 1, null, {});
    const headFinal = await store.getHead();
    const dupes = Number((await q(client, "SELECT COUNT(*) n FROM audit_events WHERE action='c16_after_puthead'"))[0]!.n);
    check("S16-C-04", "C", "external acceptance followed by a local crash (anchor appended + fsynced, then SIGKILL before the caller learns success): the event IS committed AND anchored (gap 0, verifyFullIntegrity ok); a retry of the same logical audit write creates a SECOND event (2 rows for the action) — audit writes are not idempotent by content, so a caller that cannot tell success from failure duplicates the record rather than corrupting anything",
      r.signal === "SIGKILL" && status.status === "ok" && status.unanchoredCount === 0 && status.anchoredSeq === 4
      && report.ok === true && (await maxSeq(client)) === 5 && dupes === 2 && headFinal?.seq === 5,
      `signal=${r.signal} status=${JSON.stringify(status)} ok=${report.ok} maxSeq=${await maxSeq(client)} dupes=${dupes} headFinal=${headFinal?.seq}`);
    unpin();
    await closeDb(client);
  }

  /* ================= C-05: duplicate retry at the trading layer ================= */
  {
    const { client, db } = await freshDb("c05");
    pinOff(`${TMP}/c05-anchor.jsonl`);
    // §26 R25-2: manual-origin entries carry the owner caller proof.
    const ctx = { db: () => db as never, viewer: OWNER_HUMAN };
    const req = { server: "forex" as const, decisionId: null, idempotencyKey: "c05-key-1", origin: "manual" as const, asset: "EUR/USD", direction: "buy" as const, agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091, price: fxQuote("EUR/USD", 1.085), provenance: "ai" as const };
    const first = await executeEntry(ctx as never, req);
    const retry = await executeEntry(ctx as never, req);
    const posCount = Number((await q(client, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    const reqCount = Number((await q(client, "SELECT COUNT(*) n FROM execution_requests WHERE idempotency_key='c05-key-1'"))[0]!.n);
    check("S16-C-05", "C", "duplicate retry (trading mutation): replaying the same idempotency key returns the ORIGINAL position (replayed:true, same id) — exactly-once at the trading layer; one position row and one request row exist, so a retry after an unknown outcome never double-opens",
      first.ok === true && retry.ok === true && (retry as { replayed: boolean }).replayed === true
      && (retry as { positionId: number }).positionId === (first as { positionId: number }).positionId
      && posCount === 1 && reqCount === 1,
      `first=${JSON.stringify(first)} retry=${JSON.stringify(retry)} positions=${posCount} requests=${reqCount}`);
    unpin();
    await closeDb(client);
  }

  /* ================= C-06: out-of-order retry ================= */
  {
    const { client, db } = await freshDb("c06");
    const store = pinOff(`${TMP}/c06-anchor.jsonl`);
    const writes = await Promise.all(
      Array.from({ length: 20 }, async (_, i) =>
        writeAuditEvent(db as never, "owner", "probe_event", "probe", i, null, { n: i }).then(
          () => "ok",
          (e) => `ERR ${(e as Error).message.slice(0, 80)}`,
        ),
      ),
    );
    const head = await store.getHead();
    const status = await verifyAnchorStatus(db as never, store);
    // A late advance for an already-covered seq is a no-op.
    await advanceAuditAnchor(db as never, 5);
    const headAfterLate = await store.getHead();
    const dupes = Number((await q(client, "SELECT COUNT(*) n FROM (SELECT seq FROM audit_events GROUP BY seq HAVING COUNT(*) > 1)"))[0]!.n);
    check("S16-C-06", "C", "out-of-order retry: 20 concurrent writers all land (seqs contiguous, no duplicates), the anchor ends at the head with gap 0, and a late advance for an already-covered seq (ownSeq 5, anchor 21) is a no-op — the head does not move backwards",
      writes.every((w) => w === "ok") && (await maxSeq(client)) === 21 && head?.seq === 21
      && status.status === "ok" && status.unanchoredCount === 0 && dupes === 0 && headAfterLate?.seq === 21,
      `writes=${JSON.stringify(writes)} head=${head?.seq} headAfterLate=${headAfterLate?.seq} dupes=${dupes}`);
    unpin();
    await closeDb(client);
  }

  /* ================= C-07: external service unavailable ================= */
  {
    // C-07a: corrupt anchor -> the gate refuses BEFORE the commit.
    const { client, db } = await freshDb("c07a");
    const anchorPath = `${TMP}/c07a-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(`${anchorPath}.provisioned.json`, { force: true });
    const store = pinOff(anchorPath);
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 1, null, { n: 1 });
    writeFileSync(anchorPath, "garbage\n");
    let writeErr = "";
    try { await writeAuditEvent(db as never, "owner", "probe_event", "probe", 2, null, { n: 2 }); } catch (e) { writeErr = (e as Error).message; }
    check("S16-C-07a", "C", "external service unavailable (corrupt anchor): the write is refused BEFORE the commit — nothing is stranded (maxSeq still 2), the failure is fail-closed at the gate",
      writeErr.includes("store unavailable") && (await maxSeq(client)) === 2,
      `writeErr=${writeErr.slice(0, 100)} maxSeq=${await maxSeq(client)}`);
    unpin();
    await closeDb(client);
  }
  {
    // C-07b: missing anchor directory -> the advance fails AFTER the
    // commit (one stranded event). Deleting the directory also deletes
    // the anchor file AND its marker, so the store afterwards is
    // genuinely never-provisioned — the recovery is the explicit owner
    // re-anchor on the populated log (which warns that the anchor
    // cannot prove no truncation happened before it), not the tail
    // reconciliation (which never invents an anchor).
    const { client, db } = await freshDb("c07b");
    const dir = `${TMP}/c07b-dir`;
    const anchorPath = `${dir}/anchor.jsonl`;
    rmSync(dir, { force: true, recursive: true });
    mkdirSync(dir, { recursive: true });
    const store = pinOff(anchorPath);
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 1, null, { n: 1 });
    rmSync(dir, { force: true, recursive: true }); // anchor directory gone
    let writeErr = "";
    try { await writeAuditEvent(db as never, "owner", "probe_event", "probe", 2, null, { n: 2 }); } catch (e) { writeErr = (e as Error).message; }
    const stranded = await maxSeq(client);
    mkdirSync(dir, { recursive: true });
    const re = await call(db, "reanchorAudit", OWNER_HUMAN, {}) as { anchoredSeq: number; detail: string };
    const headFinal = await store.getHead();
    const statusFinal = await verifyAnchorStatus(db as never, store);
    check("S16-C-07b", "C", "external service unavailable (anchor directory deleted): the advance fails AFTER the commit — the event IS committed (maxSeq 3) and stranded; the directory held the anchor file AND its marker, so the store is genuinely never-provisioned afterwards and the recovery is the explicit owner re-anchor (anchoredSeq 3, with the cannot-prove-no-truncation warning), not an automatic heal (§25: store head is 4 — the re-anchor's own audit event, advanced by the service)",
      writeErr.includes("anchor advance failed after committing audit seq 3") && stranded === 3
      && re.anchoredSeq === 3 && re.detail.includes("cannot prove no truncation")
      && headFinal?.seq === 4 && statusFinal.status === "ok" && statusFinal.unanchoredCount === 0,
      `writeErr=${writeErr.slice(0, 110)} stranded=${stranded} re=${JSON.stringify(re)} headFinal=${headFinal?.seq} status=${JSON.stringify(statusFinal)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= C-08: DB unavailable ================= */
  {
    const anchorPath = `${TMP}/c08-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(`${anchorPath}.provisioned.json`, { force: true });
    const missingDb = `${TMP}/c08-missing-dir/app.db`;
    let writeErr = "";
    let badClient: Client | null = null;
    try {
      // libsql's local client opens the file eagerly: a DB in a
      // non-existent directory throws at construction time, before
      // any write is attempted.
      badClient = createClient({ url: `file:${missingDb}` });
    } catch (e) {
      writeErr = (e as Error).message;
    }
    if (badClient) {
      const badDb = drizzle(badClient, { schema });
      pinOff(anchorPath);
      try { await writeAuditEvent(badDb as never, "owner", "probe_event", "probe", 1, null, { n: 1 }); } catch (e) { writeErr = (e as Error).message; }
      unpin();
      try { await closeDb(badClient); } catch { /* already dead */ }
    }
    check("S16-C-08", "C", "DB unavailable (database file in a non-existent directory): the write throws before touching the anchor — no anchor file, no marker, no partial state",
      writeErr.length > 0 && !existsSync(anchorPath) && !existsSync(`${anchorPath}.provisioned.json`),
      `writeErr=${writeErr.slice(0, 110)} anchorExists=${existsSync(anchorPath)}`);
  }

  /* ================= C-09: restart with pending events ================= */
  {
    // C-09a: crash leaves a stranded event + a pending execution
    // request; a restarted worker (fresh store, runStartupRecoveryOnce)
    // heals the tail AND abandons the never-executed request.
    const { dbPath, anchorPath } = await arm("c09a");
    const { client: c0, db: db0 } = await reopenDb(dbPath);
    await c0.execute("INSERT INTO execution_requests (idempotency_key, server, decision_id, asset, direction, origin, status, created_at, updated_at) VALUES ('c09a-pending-1', 'forex', NULL, 'EUR/USD', 'buy', 'manual', 'pending', unixepoch('now')*1000, unixepoch('now')*1000)");
    await closeDb(c0);
    const r = await runWorker(dbPath, anchorPath, "commit-only");
    const { client, db } = await reopenDb(dbPath);
    const store = pinOff(anchorPath);
    resetStartupRecovery();
    const recovery = await runStartupRecoveryOnce({ db: () => db as never } as never);
    const headAfter = await store.getHead();
    const reqRow = (await q(client, "SELECT status FROM execution_requests WHERE idempotency_key='c09a-pending-1'"))[0]!;
    const report = await verifyFullIntegrity(db as never, { anchorStore: store });
    check("S16-C-09a", "C", "process restart with pending events: after a commit-only crash, a restarted worker's runStartupRecoveryOnce heals the stranded tail (anchor 4, anchorTail healed) AND abandons the never-executed pending request (status rejected); verifyFullIntegrity is ok and the worker is ready to trade again",
      r.signal === "SIGKILL" && recovery.ran === true && recovery.anchorTail?.action === "healed"
      && recovery.abandoned === 1 && reqRow.status === "rejected" && headAfter?.seq === 5 && report.ok === true,
      `signal=${r.signal} recovery=${JSON.stringify(recovery)} headAfter=${headAfter?.seq} reqStatus=${reqRow.status} ok=${report.ok}`);
    unpin();
    await closeDb(client);
  }
  {
    // C-09b: a gap >1 at startup is REFUSED by reconciliation, while
    // pending-execution recovery still runs (it has its own gate).
    const { client, db } = await freshDb("c09b");
    const anchorPath = `${TMP}/c09b-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(`${anchorPath}.provisioned.json`, { force: true });
    const store = pinOff(anchorPath);
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 1, null, { n: 1 });
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 2, null, { n: 2 });
    // Two direct-SQL events bypassing the guarded path (gap 2).
    const head = (await q(client, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0]!;
    for (const n of [1, 2]) {
      const seq = (head.seq as number) + n;
      const prevHash = n === 1 ? (head.hash as string) : sha256Hex(`${head.hash as string}|${(head.seq as number) + 1}|forged|s15_probe|probe||null|${JSON.stringify({ n: 1 })}`);
      const hash = sha256Hex(`${prevHash}|${seq}|forged|s15_probe|probe||null|${JSON.stringify({ n })}`);
      await client.execute({ sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?, ?, ?, 'probe', NULL, ?, ?, ?, ?, unixepoch('now')*1000)", args: [seq, "forged", "s15_probe", "null", JSON.stringify({ n }), prevHash, hash] });
    }
    const recon = await reconcileUnanchoredAuditTail(db as never);
    const headAfter = await store.getHead();
    const report = await verifyFullIntegrity(db as never, { anchorStore: store });
    resetStartupRecovery();
    const recovery = await runStartupRecoveryOnce({ db: () => db as never } as never);
    check("S16-C-09b", "C", "restart with a gap >1: reconciliation REFUSES (anchor-gap — at most 1 foreign event is explicable by one crash), the anchor head does not move, verifyFullIntegrity is Critical audit-anchor-gap, and pending-execution recovery still runs (its own audit gate passes) rather than being blocked by the refusal",
      recon.action === "refused" && (recon as { reason: string }).reason === "anchor-gap"
      && headAfter?.seq === 3 && report.ok === false && hasCritical(report, "audit-anchor-gap")
      && recovery.ran === true && recovery.anchorTail?.action === "refused",
      `recon=${JSON.stringify(recon)} headAfter=${headAfter?.seq} ok=${report.ok} recovery=${JSON.stringify(recovery)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= C-10: the tail warning ================= */
  {
    const { client, db } = await freshDb("c10");
    const anchorPath = `${TMP}/c10-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(`${anchorPath}.provisioned.json`, { force: true });
    const store = pinOff(anchorPath);
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 1, null, { n: 1 });
    const reportGap0 = await verifyFullIntegrity(db as never, { anchorStore: store });
    // One direct-SQL event: gap 1.
    const head = (await q(client, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0]!;
    const seq = (head.seq as number) + 1;
    const hash = sha256Hex(`${head.hash as string}|${seq}|forged|s15_probe|probe||null|${JSON.stringify({ n: 1 })}`);
    await client.execute({ sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?, ?, ?, 'probe', NULL, ?, ?, ?, ?, unixepoch('now')*1000)", args: [seq, "forged", "s15_probe", "null", JSON.stringify({ n: 1 }), head.hash as string, hash] });
    const reportGap1 = await verifyFullIntegrity(db as never, { anchorStore: store });
    const tailWarning = reportGap1.discrepancies.find((d) => d.code === "audit-anchor-unanchored-tail");
    const gate = await checkEntryIntegrityGate(db as never);
    check("S16-C-10", "C", "the tail warning: gap 0 produces no unanchored-tail warning; gap 1 produces a WARNING (not Critical) naming the unanchored seq and hash, and does NOT block entries — the window is visible without false-positive blocking on a transient gap",
      !hasWarning(reportGap0, "audit-anchor-unanchored-tail")
      && reportGap1.ok === true && hasWarning(reportGap1, "audit-anchor-unanchored-tail")
      && tailWarning !== undefined && String(tailWarning.detail).includes(`seq ${seq}`) && String(tailWarning.detail).includes(hash)
      && gate.blocked === false,
      `gap0warn=${hasWarning(reportGap0, "audit-anchor-unanchored-tail")} gap1ok=${reportGap1.ok} tail=${JSON.stringify(tailWarning)} gateBlocked=${gate.blocked}`);
    unpin();
    await closeDb(client);
  }

  /* ================= C-11: reconciliation refusals / skips ================= */
  {
    // No persistent store armed -> skipped.
    const { client, db } = await freshDb("c11a");
    unpin();
    const skipped = await reconcileUnanchoredAuditTail(db as never);
    check("S16-C-11a", "C", "reconciliation with no persistent store armed is SKIPPED (an in-memory store has no tail to reconcile — it never advances)",
      skipped.action === "skipped" && (skipped as { reason: string }).reason === "no-persistent-store",
      `recon=${JSON.stringify(skipped)}`);
    await closeDb(client);
  }
  {
    // No anchor established -> skipped (never invents one).
    const { client, db } = await freshDb("c11b");
    const anchorPath = `${TMP}/c11b-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(`${anchorPath}.provisioned.json`, { force: true });
    pinOff(anchorPath);
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 1, null, { n: 1 });
    // Disarm the gate so the write above did not advance... (it did
    // advance; instead use a fresh file store over the same DB with
    // the anchor file removed but NO marker — genuinely no anchor.)
    const anchorPath2 = `${TMP}/c11b2-anchor.jsonl`;
    rmSync(anchorPath2, { force: true });
    rmSync(`${anchorPath2}.provisioned.json`, { force: true });
    const store2 = new FileAuditAnchorStore(anchorPath2);
    const skipped = await reconcileUnanchoredAuditTail(db as never, store2);
    const headAfter = await store2.getHead().catch(() => "threw");
    check("S16-C-11b", "C", "reconciliation with no anchor established is SKIPPED and invents nothing — the fresh store still reads head null after the call",
      skipped.action === "skipped" && (skipped as { reason: string }).reason === "no-anchor" && headAfter === null,
      `recon=${JSON.stringify(skipped)} headAfter=${JSON.stringify(headAfter)}`);
    unpin();
    await closeDb(client);
  }
  {
    // Store unavailable (truncated anchor) -> refused, never healed.
    const { client, db } = await freshDb("c11c");
    const anchorPath = `${TMP}/c11c-anchor.jsonl`;
    rmSync(anchorPath, { force: true });
    rmSync(`${anchorPath}.provisioned.json`, { force: true });
    const store = pinOff(anchorPath);
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 1, null, { n: 1 });
    await writeAuditEvent(db as never, "owner", "probe_event", "probe", 2, null, { n: 2 });
    writeFileSync(anchorPath, "");
    const refused = await reconcileUnanchoredAuditTail(db as never);
    check("S16-C-11c", "C", "reconciliation with a store outage (truncated anchor) is REFUSED — it never invents an anchor or re-anchors a store it cannot read; the provisioning-loss path (owner recovery) is the only way back",
      refused.action === "refused" && (refused as { reason: string }).reason === "store-unavailable" && readFileSync(anchorPath, "utf8").length === 0,
      `recon=${JSON.stringify(refused)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= C-12: RESIDUAL — the window is not eliminated ================= */
  {
    const { dbPath, anchorPath } = await arm("c12");
    const r = await runWorker(dbPath, anchorPath, "commit-only");
    const { client, db } = await reopenDb(dbPath);
    const store = pinOff(anchorPath);
    const status = await verifyAnchorStatus(db as never, store);
    check("S16-C-12", "C", "RESIDUAL: the O-1 window is NOT eliminated — a real SIGKILL in the commit→advance window still leaves exactly one event committed-but-unanchored (maxSeq 4, anchor 3, gap 1), and that event is still indistinguishable from a single forged event. What changed is narrowing + detection (warning, startup heal); elimination needs an authority outside this process (D-7)",
      r.signal === "SIGKILL" && (await maxSeq(client)) === 4 && status.status === "ok" && status.unanchoredCount === 1,
      `signal=${r.signal} maxSeq=${await maxSeq(client)} status=${JSON.stringify(status)}`);
    unpin();
    await closeDb(client);
  }

  /* ================= SUMMARY ================= */
  unpin();
  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass);
  console.log(`\n==== section16-c: ${passed}/${results.length} PASS ====`);
  if (failed.length > 0) console.log(`FAILED: ${failed.map((f) => f.id).join(", ")}`);
  writeFileSync(EVIDENCE, JSON.stringify({
    suite: "section16-c-o1-window",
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
