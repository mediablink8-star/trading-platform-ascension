/**
 * Section 18 Task C — F-16F-15 proof of concept (POC VERIFIED).
 * Runs ONLY against fresh disposable temp libsql DBs + temp authority
 * files under /tmp/section18-c/. Never touches production.
 * Run with Bun from the repo copy root:
 *   bun tests/section18-c-f16f15-poc.test.ts
 *
 * What this suite proves (S18-C-*): the recommended hybrid architecture
 * (section18-c-f16f15-architecture.md §4) behaves as specified under the
 * exact failure modes F-16F-15 names. It is a PATTERN proof, not a
 * production implementation: the miniature MutationService below lives
 * only in this test file, it does not modify server/src/*, and the mock
 * independent authority is an in-process stand-in for the §17-D service
 * (durable JSONL store, dedupe on stable event ID, signed receipts).
 *
 * The miniature service implements the hybrid's core:
 * - Class 2 (risk-increasing): re-validation + intent + conditional
 *   mutation + hash-chained audit row in ONE raw BEGIN IMMEDIATE
 *   transaction; authority submission after commit, at-least-once with
 *   dedupe on the stable event ID.
 * - Class 1 (protective): intent + mutation in one transaction, audit
 *   attempted after; on audit failure the event goes to a durable
 *   outbox (same rule as emergency_outbox) instead of failing the
 *   protective mutation.
 * - Reconciler: links pending intents whose effect landed, abandons
 *   pending intents whose effect did not, resubmits unacknowledged
 *   events by stable event ID; re-running it is a no-op.
 *
 * Checks:
 * - P-00 batch atomicity probe (does db.batch() commit partially?)
 * - P-01 concurrent conflicting mutations (20 writers, one target)
 * - P-02 permission revocation during execution (old pattern vs new)
 * - P-03 duplicate request IDs (sequential + concurrent)
 * - P-04 process termination (SIGKILL before COMMIT / after COMMIT)
 * - P-05 DB failure (audit insert fails mid-transaction; class 1 fallback)
 * - P-06 audit acknowledgement loss (authority persists, ack lost)
 * - P-07 recovery after restart (reconciler link/abandon/resubmit)
 * - P-08 conflicting mutations (kill-switch engage vs release race)
 * - P-09 replay attempts (after restart, committed + rejected)
 *
 * Bun 1.4.4 (installed); the programme pins 1.3.10 but no 1.3.10 binary
 * exists in this environment.
 */
import { createHash, randomUUID } from "node:crypto";
import { createClient, type Client } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { sqliteTable, integer, real, text } from "drizzle-orm/sqlite-core";
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

const TMP = "/tmp/section18-c";
const WORKER = new URL("./section18-c-crash-worker.ts", import.meta.url).pathname;
rmSync(TMP, { force: true, recursive: true });
mkdirSync(TMP, { recursive: true });

const results: { id: string; group: string; title: string; pass: boolean; detail: string }[] = [];
function check(id: string, group: string, title: string, pass: boolean, detail = "") {
  results.push({ id, group, title, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} ${detail}`);
}

function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/* ---------------- schema (miniature mirror of the real tables) -------- */
const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS operation_intents (
  operation_id TEXT PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL, payload_json TEXT NOT NULL, state TEXT NOT NULL,
  result_json TEXT, audit_event_id TEXT, authority_receipt_json TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS risk_settings (
  id INTEGER PRIMARY KEY, max_risk_pct REAL NOT NULL, version INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS permissions (
  key TEXT PRIMARY KEY, enabled INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS kill_switch (
  id INTEGER PRIMARY KEY, engaged INTEGER NOT NULL, version INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, seq INTEGER NOT NULL UNIQUE,
  event_id TEXT NOT NULL UNIQUE, actor TEXT NOT NULL, action TEXT NOT NULL,
  entity TEXT NOT NULL, entity_id INTEGER, before_json TEXT NOT NULL,
  after_json TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS outbox (
  event_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, hash TEXT NOT NULL,
  status TEXT NOT NULL, created_at INTEGER NOT NULL);
`;

type Conn = Client;
async function freshDb(tag: string): Promise<{ client: Conn; path: string }> {
  const path = `${TMP}/${tag}.db`;
  rmSync(path, { force: true });
  rmSync(`${path}-wal`, { force: true });
  rmSync(`${path}-shm`, { force: true });
  const client = createClient({ url: `file:${path}` });
  await client.execute("PRAGMA busy_timeout = 5000");
  for (const stmt of SCHEMA_SQL.split(";").map((s) => s.trim()).filter(Boolean)) await client.execute(stmt);
  const now = Date.now();
  await client.execute({ sql: "INSERT INTO risk_settings (id, max_risk_pct, version, updated_at) VALUES (1, 5, 1, ?)", args: [now] });
  await client.execute("INSERT INTO permissions (key, enabled) VALUES ('rules_only', 1)");
  await client.execute({ sql: "INSERT INTO kill_switch (id, engaged, version, updated_at) VALUES (1, 0, 1, ?)", args: [now] });
  return { client, path };
}
async function newConn(path: string): Promise<Conn> {
  const c = createClient({ url: `file:${path}` });
  await c.execute("PRAGMA busy_timeout = 5000");
  return c;
}
async function count(client: Conn, table: string, where = ""): Promise<number> {
  const rows = (await client.execute(`SELECT COUNT(*) AS n FROM ${table} ${where}`)).rows as { n: number }[];
  return rows[0]!.n;
}
async function getRisk(client: Conn): Promise<{ maxRiskPct: number; version: number }> {
  const rows = (await client.execute("SELECT max_risk_pct, version FROM risk_settings WHERE id = 1")).rows as {
    max_risk_pct: number; version: number;
  }[];
  return { maxRiskPct: rows[0]!.max_risk_pct, version: rows[0]!.version };
}
async function getIntent(client: Conn, opId: string): Promise<Record<string, unknown> | null> {
  const rows = (await client.execute({ sql: "SELECT * FROM operation_intents WHERE operation_id = ?", args: [opId] })).rows as Record<string, unknown>[];
  return rows[0] ?? null;
}

/* ---------------- mock independent audit authority -------------------- */
/** Durable JSONL store; dedupe on stable eventId; signed receipts.
 * Modes: 'normal' | 'lose-ack' (persist, then throw = crash after
 * accept, before the caller learns success) | 'down' (throw first). */
class MockAuthority {
  readonly file: string;
  private mode: "normal" | "lose-ack" | "down";
  private lostAckOnce = new Set<string>();
  constructor(file: string, mode: "normal" | "lose-ack" | "down" = "normal") {
    this.file = file;
    this.mode = mode;
    if (!existsSync(file)) writeFileSync(file, "");
  }
  setMode(m: "normal" | "lose-ack" | "down") { this.mode = m; }
  events(): { eventId: string; receipt: string }[] {
    const raw = readFileSync(this.file, "utf8").trim();
    if (!raw) return [];
    return raw.split("\n").map((l) => JSON.parse(l));
  }
  count(): number { return this.events().length; }
  async submit(eventId: string, payload: unknown): Promise<{ eventId: string; authoritySeq: number; signature: string }> {
    const existing = this.events().find((e) => e.eventId === eventId);
    if (existing) return JSON.parse(existing.receipt); // dedupe: original receipt
    if (this.mode === "down") throw new Error("mock authority unavailable");
    const authoritySeq = this.events().length + 1;
    const receipt = {
      eventId,
      authoritySeq,
      signature: sha256Hex(`authority|${eventId}|${authoritySeq}|${JSON.stringify(payload)}`),
    };
    appendFileSync(this.file, JSON.stringify({ eventId, receipt: JSON.stringify(receipt) }) + "\n");
    if (this.mode === "lose-ack" && !this.lostAckOnce.has(eventId)) {
      this.lostAckOnce.add(eventId);
      throw new Error("mock authority: receipt lost after accept (simulated crash)");
    }
    return receipt;
  }
}

/* ---------------- miniature MutationService (the hybrid's core) ------- */
/** In-process single-writer mutex (same pattern as production's
 * `withAuditWriteLock`, execution.ts:1102). REQUIRED, not optional:
 * the local libsql driver executes synchronously, so a waiter's
 * SQLITE_BUSY busy-wait blocks the event loop and starves the lock
 * holder — a concurrent BEGIN IMMEDIATE in this process waits out its
 * full busy_timeout and fails even after the holder commits (proven by
 * the S18-C-BUSY probe during this task). In-process writers MUST
 * serialise in JS before touching SQLite; busy_timeout + retry below
 * is only the cross-process backstop (where the holder runs on its own
 * event loop and the wait works). */
let writeLock: Promise<void> = Promise.resolve();
async function withWriteLock<T>(fn: () => Promise<T>): Promise<T> {
  let release!: () => void;
  const willLock = new Promise<void>((resolve) => { release = resolve; });
  const prev = writeLock;
  writeLock = prev.then(() => willLock);
  await prev;
  try {
    return await fn();
  } finally {
    release();
  }
}

/** BEGIN IMMEDIATE with SQLITE_BUSY retry (jittered backoff, mirroring
 * production's insertAuditEventRow: 5 attempts). Cross-process
 * contention only — in-process contention is removed by withWriteLock. */
async function beginImmediate(conn: Conn): Promise<void> {
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      await conn.execute("BEGIN IMMEDIATE");
      return;
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (/SQLITE_BUSY|database is locked/i.test(msg) && attempt < 4) {
        await Bun.sleep(10 * 2 ** attempt + Math.random() * 20);
        continue;
      }
      throw e;
    }
  }
  throw new Error("beginImmediate: could not acquire write lock");
}
type OpResult =
  | { ok: true; replayed: boolean; result: unknown; authorityReceipt?: unknown; authorityPending?: boolean }
  | { ok: false; reason: string; replayed: boolean; conflict?: boolean; pending?: boolean };

type OpSpec = {
  operationId: string;
  actor: string;
  action: string;
  target: string;
  payload: unknown;
  /** Re-validation inside the txn. Return {ok:false,reason} to refuse. May sleep (P-02c). */
  check: (c: Conn) => Promise<{ ok: true } | { ok: false; reason: string }>;
  /** Conditional mutation inside the txn. Return affected row count. */
  mutate: (c: Conn) => Promise<{ affected: number; result: unknown; before: unknown; after: unknown }>;
  entity: string;
  entityId: number | null;
  cls: "class2" | "class1";
  authority: MockAuthority;
};

async function insertAuditRow(c: Conn, opId: string, actor: string, action: string, entity: string, entityId: number | null, before: unknown, after: unknown): Promise<number> {
  const last = (await c.execute("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")).rows[0] as
    | { seq: number; hash: string }
    | undefined;
  const seq = (last?.seq ?? 0) + 1;
  const prevHash = last?.hash ?? "";
  const beforeJson = JSON.stringify(before ?? null);
  const afterJson = JSON.stringify(after ?? null);
  const hash = sha256Hex(`${prevHash}|${seq}|${actor}|${action}|${entity}|${entityId ?? ""}|${beforeJson}|${afterJson}`);
  await c.execute({
    sql: "INSERT INTO audit_events (seq, event_id, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    args: [seq, opId, actor, action, entity, entityId, beforeJson, afterJson, prevHash, hash, Date.now()],
  });
  return seq;
}

async function executeOp(conn: Conn, spec: OpSpec): Promise<OpResult> {
  return withWriteLock(() => executeOpInner(conn, spec));
}

async function executeOpInner(conn: Conn, spec: OpSpec): Promise<OpResult> {
  const now = Date.now();
  const payloadJson = JSON.stringify(spec.payload);
  if (spec.cls === "class2") {
    // --- Class 2: ONE transaction for re-validation + intent + mutation + audit row.
    try {
      await beginImmediate(conn);
    } catch (e) {
      return { ok: false, reason: `begin failed: ${e instanceof Error ? e.message : String(e)}`, replayed: false };
    }
    try {
      // (1) Replay-first, inside the txn.
      const prior = await getIntent(conn, spec.operationId);
      if (prior) {
        await conn.execute("ROLLBACK");
        if (prior.state === "committed") return { ok: true, replayed: true, result: JSON.parse(String(prior.result_json ?? "null")) };
        if (prior.state === "rejected") return { ok: false, reason: JSON.parse(String(prior.result_json ?? "{}")).reason ?? "previously rejected", replayed: true };
        return { ok: false, reason: "operation already pending", replayed: false, pending: true };
      }
      // (2) Re-validate authority, inside the txn (snapshot as of first read).
      const chk = await spec.check(conn);
      if (!chk.ok) {
        await conn.execute({
          sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,'rejected',?,?,?, ?,?)",
          args: [spec.operationId, spec.actor, spec.action, spec.target, payloadJson, JSON.stringify({ reason: chk.reason }), spec.operationId, null, now, now],
        });
        await conn.execute("COMMIT");
        return { ok: false, reason: chk.reason, replayed: false };
      }
      // (3) Durable intent, pending.
      await conn.execute({
        sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,'pending',?,?,?, ?,?)",
        args: [spec.operationId, spec.actor, spec.action, spec.target, payloadJson, null, spec.operationId, null, now, now],
      });
      // (4) Conditional mutation; affected==0 is a defined conflict.
      const m = await spec.mutate(conn);
      if (m.affected === 0) {
        await conn.execute({
          sql: "UPDATE operation_intents SET state='rejected', result_json=?, updated_at=? WHERE operation_id=?",
          args: [JSON.stringify({ reason: "conflict: precondition no longer holds", result: m.result }), Date.now(), spec.operationId],
        });
        await conn.execute("COMMIT");
        return { ok: false, reason: "conflict: precondition no longer holds", replayed: false, conflict: true };
      }
      // (5) Audit row in the same transaction.
      await insertAuditRow(conn, spec.operationId, spec.actor, spec.action, spec.entity, spec.entityId, m.before, m.after);
      // (6) Commit, then flip intent to committed (idempotent second step).
      await conn.execute("COMMIT");
      await conn.execute({
        sql: "UPDATE operation_intents SET state='committed', result_json=?, updated_at=? WHERE operation_id=?",
        args: [JSON.stringify(m.result), Date.now(), spec.operationId],
      });
    } catch (e) {
      try { await conn.execute("ROLLBACK"); } catch { /* nothing open */ }
      return { ok: false, reason: `transaction failed, rolled back: ${e instanceof Error ? e.message : String(e)}`, replayed: false };
    }
    // (7) Post-commit authority submission, at-least-once with dedupe.
    try {
      const receipt = await spec.authority.submit(spec.operationId, spec.payload);
      await conn.execute({
        sql: "UPDATE operation_intents SET authority_receipt_json=? WHERE operation_id=?",
        args: [JSON.stringify(receipt), spec.operationId],
      });
      return { ok: true, replayed: false, result: spec.payload, authorityReceipt: receipt };
    } catch (e) {
      // Ack lost (or authority down): retry once — the authority dedupes.
      try {
        const receipt = await spec.authority.submit(spec.operationId, spec.payload);
        await conn.execute({
          sql: "UPDATE operation_intents SET authority_receipt_json=? WHERE operation_id=?",
          args: [JSON.stringify(receipt), spec.operationId],
        });
        return { ok: true, replayed: false, result: spec.payload, authorityReceipt: receipt };
      } catch (e2) {
        return { ok: true, replayed: false, result: spec.payload, authorityPending: true };
      }
    }
  }
  // --- Class 1 (protective): txn for intent + mutation only; audit after,
  // outbox fallback on audit failure. The mutation is never refused for
  // audit reasons.
  let m: { affected: number; result: unknown; before: unknown; after: unknown };
  try {
    await beginImmediate(conn);
    const prior = await getIntent(conn, spec.operationId);
    if (prior) {
      await conn.execute("ROLLBACK");
      if (prior.state === "committed") return { ok: true, replayed: true, result: JSON.parse(String(prior.result_json ?? "null")) };
      return { ok: false, reason: "operation already pending", replayed: false, pending: true };
    }
    await conn.execute({
      sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,'pending',?,?,?, ?,?)",
      args: [spec.operationId, spec.actor, spec.action, spec.target, payloadJson, null, spec.operationId, null, now, now],
    });
    m = await spec.mutate(conn);
    if (m.affected === 0) {
      await conn.execute({
        sql: "UPDATE operation_intents SET state='rejected', result_json=?, updated_at=? WHERE operation_id=?",
        args: [JSON.stringify({ reason: "conflict: precondition no longer holds", result: m.result }), Date.now(), spec.operationId],
      });
      await conn.execute("COMMIT");
      return { ok: false, reason: "conflict: precondition no longer holds", replayed: false, conflict: true };
    }
    await conn.execute("COMMIT");
    await conn.execute({
      sql: "UPDATE operation_intents SET state='committed', result_json=?, updated_at=? WHERE operation_id=?",
      args: [JSON.stringify(m.result), Date.now(), spec.operationId],
    });
  } catch (e) {
    try { await conn.execute("ROLLBACK"); } catch { /* nothing open */ }
    return { ok: false, reason: `transaction failed, rolled back: ${e instanceof Error ? e.message : String(e)}`, replayed: false };
  }
  // Audit-or-outbox (never throws for audit reasons).
  try {
    await insertAuditRowStandalone(conn, spec, m!);
    return { ok: true, replayed: false, result: m!.result };
  } catch (e) {
    const payload = { actor: spec.actor, action: spec.action, entity: spec.entity, entityId: spec.entityId, before: m!.before, after: m!.after };
    const hash = sha256Hex(`outbox|${spec.operationId}|${JSON.stringify(payload)}`);
    await conn.execute({
      sql: "INSERT INTO outbox (event_id, payload_json, hash, status, created_at) VALUES (?,?,?,'pending',?) ON CONFLICT(event_id) DO NOTHING",
      args: [spec.operationId, JSON.stringify(payload), hash, Date.now()],
    });
    return { ok: true, replayed: false, result: m!.result, authorityPending: true };
  }
}

async function insertAuditRowStandalone(conn: Conn, spec: OpSpec, m: { before: unknown; after: unknown }): Promise<void> {
  await beginImmediate(conn);
  try {
    await insertAuditRow(conn, spec.operationId, spec.actor, spec.action, spec.entity, spec.entityId, m.before, m.after);
    await conn.execute("COMMIT");
  } catch (e) {
    try { await conn.execute("ROLLBACK"); } catch { /* nothing open */ }
    throw e;
  }
}

/* ---------------- reconciler ------------------------------------------ */
async function reconcile(conn: Conn, authority: MockAuthority): Promise<{ linked: number; abandoned: number; resubmitted: number; blocked: number }> {
  let linked = 0, abandoned = 0, resubmitted = 0, blocked = 0;
  const pendings = (await conn.execute("SELECT * FROM operation_intents WHERE state = 'pending'")).rows as Record<string, unknown>[];
  for (const intent of pendings) {
    const payload = JSON.parse(String(intent.payload_json));
    // Link predicate for the PoC's risk-settings ops: the row carries the
    // intended post-state (maxRiskPct + version). Other targets: no
    // predicate known -> blocked (never guess).
    if (String(intent.target).startsWith("risk_settings:")) {
      const risk = await getRisk(conn);
      if (risk.maxRiskPct === payload.maxRiskPct && risk.version === payload.version) {
        await conn.execute({
          sql: "UPDATE operation_intents SET state='committed', result_json=?, updated_at=? WHERE operation_id=?",
          args: [JSON.stringify({ maxRiskPct: risk.maxRiskPct, version: risk.version }), Date.now(), String(intent.operation_id)],
        });
        linked++;
        continue;
      }
      await conn.execute({
        sql: "UPDATE operation_intents SET state='abandoned', result_json=?, updated_at=? WHERE operation_id=?",
        args: [JSON.stringify({ reason: "effect absent at recovery; abandoned, never executed" }), Date.now(), String(intent.operation_id)],
      });
      abandoned++;
      continue;
    }
    blocked++;
  }
  // Resubmit unacknowledged committed events by stable event id.
  const unacked = (await conn.execute("SELECT operation_id, payload_json FROM operation_intents WHERE state='committed' AND authority_receipt_json IS NULL")).rows as { operation_id: string; payload_json: string }[];
  for (const row of unacked) {
    try {
      const receipt = await authority.submit(row.operation_id, JSON.parse(row.payload_json));
      await conn.execute({
        sql: "UPDATE operation_intents SET authority_receipt_json=? WHERE operation_id=?",
        args: [JSON.stringify(receipt), row.operation_id],
      });
      resubmitted++;
    } catch {
      /* still down: stays unacknowledged for the next sweep */
    }
  }
  return { linked, abandoned, resubmitted, blocked };
}

/* ---------------- helpers to build risk-update specs ------------------ */
function riskUpdateSpec(opId: string, newPct: number, expectedVersion: number, authority: MockAuthority, extra?: Partial<OpSpec>): OpSpec {
  return {
    operationId: opId, actor: "owner", action: "risk_settings_update", target: "risk_settings:1",
    payload: { maxRiskPct: newPct, version: expectedVersion + 1 },
    check: async (c) => {
      const rows = (await c.execute("SELECT enabled FROM permissions WHERE key='rules_only'")).rows as { enabled: number }[];
      return rows[0]?.enabled === 1 ? { ok: true } : { ok: false, reason: "rules_only permission revoked" };
    },
    mutate: async (c) => {
      const before = await getRisk(c);
      const res = await c.execute({
        sql: "UPDATE risk_settings SET max_risk_pct=?, version=version+1, updated_at=? WHERE id=1 AND version=?",
        args: [newPct, Date.now(), expectedVersion],
      });
      const affected = res.rowsAffected ?? 0;
      const after = affected ? await getRisk(c) : before;
      return { affected, result: { maxRiskPct: newPct, version: expectedVersion + 1 }, before, after };
    },
    entity: "risk_settings", entityId: 1, cls: "class2", authority,
    ...extra,
  };
}

/* ====================================================================== */
async function main() {
  /* ---- P-00: batch atomicity probe ---------------------------------- */
  {
    const { client, path } = await freshDb("p00-batch");
    // Drizzle batch, as production code uses it: two statements, the
    // second violating the PRIMARY KEY. Does the first commit?
    const probeTable = sqliteTable("probe_batch", {
      id: integer("id").primaryKey(),
      v: real("v").notNull(),
      note: text("note"),
    });
    const db = drizzle(client, { schema: { probeTable } });
    await client.execute("CREATE TABLE probe_batch (id INTEGER PRIMARY KEY, v REAL NOT NULL, note TEXT)");
    let batchThrew = false;
    try {
      await db.batch([
        db.insert(probeTable).values({ id: 1, v: 1.5, note: "first" }),
        db.insert(probeTable).values({ id: 1, v: 2.5, note: "second-duplicate-pk" }),
      ]);
    } catch {
      batchThrew = true;
    }
    const n = await count(client, "probe_batch");
    check("S18-C-P00a", "P-00 batch", "failing batch throws", batchThrew, `threw=${batchThrew}`);
    // CORRECTED expectation (see results file §P-00): the local
    // @libsql/client batch() wraps its statements in BEGIN/COMMIT with
    // ROLLBACK on failure — it IS atomic on local libsql. The
    // codebase's "batch is sequential, not atomic" (§16-F §2) is wrong
    // for the local driver (D1 batch atomicity via the SDK stays
    // UNVERIFIED, U-02). A failed batch therefore commits NOTHING.
    check("S18-C-P00b", "P-00 batch", "failed batch commits nothing (batch IS atomic on local libsql)", n === 0, `rows=${n}`);
    void path;
  }
  /* ---- P-00c/d: in-process busy-wait hazard (why the mutex is required) */
  {
    const { client, path } = await freshDb("p00-busy");
    const contender = await newConn(path);
    await contender.execute("PRAGMA busy_timeout = 500");
    const holdP = (async () => {
      await client.execute("BEGIN IMMEDIATE");
      await client.execute("UPDATE risk_settings SET max_risk_pct=6 WHERE id=1");
      await Bun.sleep(300); // holder awaits mid-transaction
      await client.execute("COMMIT");
    })();
    await Bun.sleep(50);
    const t0 = Date.now();
    let rawFailed = false;
    try {
      await contender.execute("BEGIN IMMEDIATE");
      await contender.execute("COMMIT");
    } catch {
      rawFailed = true;
    }
    const waited = Date.now() - t0;
    await holdP;
    check("S18-C-P00c", "P-00 busy", "raw concurrent BEGIN IMMEDIATE in-process fails: sync busy-wait blocks the event loop and starves the holder", rawFailed && waited >= 450, `failed=${rawFailed} waitedMs=${waited}`);
    check("S18-C-P00d", "P-00 busy", "holder still commits after the contender gives up (no poisoned state)", (await getRisk(client)).maxRiskPct === 6, `pct=${(await getRisk(client)).maxRiskPct}`);
    void path;
  }

  /* ---- P-01: concurrent conflicting mutations ------------------------ */
  {
    const { client, path } = await freshDb("p01-concurrent");
    const authority = new MockAuthority(`${TMP}/p01-authority.jsonl`);
    const conns = await Promise.all(Array.from({ length: 20 }, () => newConn(path)));
    const results20 = await Promise.all(
      conns.map((conn, i) => executeOp(conn, riskUpdateSpec(`op-p01-${i}`, 6 + i * 0.1, 1, authority))),
    );
    const successes = results20.filter((r) => r.ok);
    const conflicts = results20.filter((r) => !r.ok && (r as { conflict?: boolean }).conflict);
    const risk = await getRisk(client);
    const auditRows = await count(client, "audit_events");
    const intentsCommitted = await count(client, "operation_intents", "WHERE state='committed'");
    check("S18-C-P01a", "P-01 concurrent", "exactly one of 20 concurrent versioned updates succeeds", successes.length === 1, `successes=${successes.length}`);
    check("S18-C-P01b", "P-01 concurrent", "the other 19 are defined conflicts, not silent losers", conflicts.length === 19, `conflicts=${conflicts.length}`);
    check("S18-C-P01c", "P-01 concurrent", "final state is exactly the winner's value at version 2", risk.version === 2 && successes[0]?.ok && (successes[0] as { result: { maxRiskPct: number } }).result.maxRiskPct === risk.maxRiskPct, `version=${risk.version} pct=${risk.maxRiskPct}`);
    check("S18-C-P01d", "P-01 concurrent", "audit rows == successful mutations (1)", auditRows === 1, `audit=${auditRows}`);
    check("S18-C-P01e", "P-01 concurrent", "intents: 1 committed, 19 rejected-conflict", intentsCommitted === 1, `committed=${intentsCommitted}`);
    check("S18-C-P01f", "P-01 concurrent", "authority holds exactly 1 event", authority.count() === 1, `authority=${authority.count()}`);
  }

  /* ---- P-02: permission revocation during execution ------------------- */
  {
    // P-02a: OLD pattern (check, delay, write — separate statements).
    const { client, path } = await freshDb("p02-old");
    const revoker = await newConn(path);
    async function oldPatternUpdate(): Promise<boolean> {
      const rows = (await client.execute("SELECT enabled FROM permissions WHERE key='rules_only'")).rows as { enabled: number }[];
      if (rows[0]?.enabled !== 1) return false; // check
      await Bun.sleep(80); // work between check and write (council/AI latency in reality)
      const res = await client.execute("UPDATE risk_settings SET max_risk_pct=9, version=version+1 WHERE id=1");
      return (res.rowsAffected ?? 0) === 1; // write lands regardless
    }
    const p = oldPatternUpdate();
    await Bun.sleep(20);
    await revoker.execute("UPDATE permissions SET enabled=0 WHERE key='rules_only'"); // revocation commits DURING the window
    const landed = await p;
    const risk = await getRisk(client);
    check("S18-C-P02a", "P-02 revocation", "OLD check-then-write: revoked write still lands (vulnerability demonstrated)", landed && risk.maxRiskPct === 9, `landed=${landed} pct=${risk.maxRiskPct}`);
    // P-02b: NEW pattern, revocation committed BEFORE the operation.
    {
      const { client: c2, path: p2 } = await freshDb("p02b-new-revoked-first");
      const authority = new MockAuthority(`${TMP}/p02b-authority.jsonl`);
      await c2.execute("UPDATE permissions SET enabled=0 WHERE key='rules_only'");
      const r = await executeOp(c2, riskUpdateSpec("op-p02b", 9, 1, authority));
      const risk2 = await getRisk(c2);
      const audit = await count(c2, "audit_events");
      const intent = await getIntent(c2, "op-p02b");
      check("S18-C-P02b", "P-02 revocation", "NEW transactional: revocation committed first -> operation refused, nothing lands", !r.ok && risk2.maxRiskPct === 5 && risk2.version === 1 && audit === 0, `ok=${r.ok} pct=${risk2.maxRiskPct} audit=${audit}`);
      check("S18-C-P02c", "P-02 revocation", "refusal itself is durable (rejected intent recorded)", intent?.state === "rejected", `state=${intent?.state}`);
      void p2;
    }
    // P-02d: NEW pattern, revocation ISSUED concurrently during the txn.
    {
      const { client: c3, path: p3 } = await freshDb("p02d-new-concurrent");
      const authority = new MockAuthority(`${TMP}/p02d-authority.jsonl`);
      const spec = riskUpdateSpec("op-p02d", 8, 1, authority, {
        check: async (c) => {
          await Bun.sleep(300); // hold the write lock; revoker queues on the service mutex
          const rows = (await c.execute("SELECT enabled FROM permissions WHERE key='rules_only'")).rows as { enabled: number }[];
          return rows[0]?.enabled === 1 ? { ok: true } : { ok: false, reason: "rules_only permission revoked" };
        },
      });
      const opP = executeOp(c3, spec);
      await Bun.sleep(50);
      // Revocation issued while the txn holds the lock, THROUGH THE
      // SAME SERVICE (same in-process mutex): it queues behind the
      // running transaction and applies after it commits. A raw
      // BEGIN IMMEDIATE on a second connection in this process would
      // busy-wait the full 5 s and fail (sync driver blocks the event
      // loop — see the BUSY finding in the results file), which is why
      // all mutations must go through the one service.
      const revokeSpec: OpSpec = {
        operationId: "op-p02d-revoke", actor: "owner", action: "execution_permission_disabled", target: "permissions:rules_only",
        payload: { enabled: 0 },
        check: async () => ({ ok: true }),
        mutate: async (c) => {
          const before = (await c.execute("SELECT enabled FROM permissions WHERE key='rules_only'")).rows[0] as { enabled: number };
          const res = await c.execute("UPDATE permissions SET enabled=0 WHERE key='rules_only' AND enabled=1");
          const affected = res.rowsAffected ?? 0;
          const after = (await c.execute("SELECT enabled FROM permissions WHERE key='rules_only'")).rows[0] as { enabled: number };
          return { affected, result: { enabled: 0 }, before, after };
        },
        entity: "execution_permissions", entityId: 1, cls: "class2", authority,
      };
      const revokeP = executeOp(await newConn(p3), revokeSpec);
      const r = await opP;
      await revokeP;
      const risk3 = await getRisk(c3);
      const perm = (await c3.execute("SELECT enabled FROM permissions WHERE key='rules_only'")).rows[0] as { enabled: number };
      const seqs = (await c3.execute("SELECT event_id, seq FROM audit_events ORDER BY seq")).rows as { event_id: string; seq: number }[];
      const mutSeq = seqs.find((s) => s.event_id === "op-p02d")?.seq;
      const revSeq = seqs.find((s) => s.event_id === "op-p02d-revoke")?.seq;
      check("S18-C-P02d", "P-02 revocation", "NEW transactional: concurrent revocation serialises AFTER the mutation (correct linearization)", r.ok === true && risk3.maxRiskPct === 8, `ok=${r.ok} pct=${risk3.maxRiskPct}`);
      check("S18-C-P02e", "P-02 revocation", "revocation still applies afterwards (final state revoked)", perm.enabled === 0, `enabled=${perm.enabled}`);
      check("S18-C-P02f", "P-02 revocation", "audit seq order proves the linearization (mutation < revocation)", mutSeq !== undefined && revSeq !== undefined && mutSeq < revSeq, `mutSeq=${mutSeq} revSeq=${revSeq}`);
    }
  }

  /* ---- P-03: duplicate request IDs ----------------------------------- */
  {
    const { client, path } = await freshDb("p03-duplicate");
    const authority = new MockAuthority(`${TMP}/p03-authority.jsonl`);
    const opId = "op-p03-dup";
    const first = await executeOp(client, riskUpdateSpec(opId, 6, 1, authority));
    const second = await executeOp(client, riskUpdateSpec(opId, 6, 1, authority));
    const risk = await getRisk(client);
    const audit = await count(client, "audit_events");
    check("S18-C-P03a", "P-03 duplicate", "sequential duplicate returns the stored result as a replay", first.ok && second.ok && (second as { replayed: boolean }).replayed === true, `firstOk=${first.ok} replayed=${(second as { replayed?: boolean }).replayed}`);
    check("S18-C-P03b", "P-03 duplicate", "sequential duplicate causes no second mutation and no second audit row", risk.version === 2 && audit === 1, `version=${risk.version} audit=${audit}`);
    check("S18-C-P03c", "P-03 duplicate", "authority holds exactly 1 event for the duplicated id", authority.count() === 1, `authority=${authority.count()}`);
    // Concurrent duplicates.
    const c1 = await newConn(path);
    const c2 = await newConn(path);
    const [d1, d2] = await Promise.all([
      executeOp(c1, riskUpdateSpec("op-p03-conc", 7, 2, authority)),
      executeOp(c2, riskUpdateSpec("op-p03-conc", 7, 2, authority)),
    ]);
    const okCount = [d1, d2].filter((r) => r.ok).length;
    const replayedCount = [d1, d2].filter((r) => (r as { replayed?: boolean }).replayed).length;
    const risk2 = await getRisk(client);
    const audit2 = await count(client, "audit_events");
    check("S18-C-P03d", "P-03 duplicate", "concurrent duplicates: both succeed, exactly one executes", okCount === 2 && replayedCount === 1, `ok=${okCount} replayed=${replayedCount}`);
    check("S18-C-P03e", "P-03 duplicate", "concurrent duplicates: one mutation, one audit row", risk2.version === 3 && audit2 === 2, `version=${risk2.version} audit=${audit2}`);
  }

  /* ---- P-04: process termination (real SIGKILL subprocess) ------------ */
  {
    // before-commit: nothing may land.
    const { client, path } = await freshDb("p04-before-commit");
    const run1 = spawnSync("bun", [WORKER, "--db", path, "--mode", "before-commit", "--op", "op-p04a"], { encoding: "utf8" });
    const risk = await getRisk(client);
    const intents = await count(client, "operation_intents");
    const audit = await count(client, "audit_events");
    check("S18-C-P04a", "P-04 termination", "SIGKILL before COMMIT: no intent, no mutation, no audit row", (run1.status === null || run1.signal === "SIGKILL") && risk.maxRiskPct === 5 && risk.version === 1 && intents === 0 && audit === 0, `signal=${run1.signal} pct=${risk.maxRiskPct} intents=${intents} audit=${audit}`);
    // after-commit: everything durable, intent pending with effect present.
    const { client: c2, path: p2 } = await freshDb("p04-after-commit");
    const authority = new MockAuthority(`${TMP}/p04-authority.jsonl`);
    const run2 = spawnSync("bun", [WORKER, "--db", p2, "--mode", "after-commit", "--op", "op-p04b"], { encoding: "utf8" });
    const risk2 = await getRisk(c2);
    const intent2 = await getIntent(c2, "op-p04b");
    const audit2 = await count(c2, "audit_events");
    check("S18-C-P04b", "P-04 termination", "SIGKILL after COMMIT: mutation + audit row durable, intent pending", (run2.status === null || run2.signal === "SIGKILL") && risk2.maxRiskPct === 7.5 && risk2.version === 2 && intent2?.state === "pending" && audit2 === 1, `signal=${run2.signal} pct=${risk2.maxRiskPct} state=${intent2?.state} audit=${audit2}`);
    const rec = await reconcile(c2, authority);
    const intent2b = await getIntent(c2, "op-p04b");
    check("S18-C-P04c", "P-04 termination", "recovery after restart links the pending intent and submits the event (no duplicate)", rec.linked === 1 && rec.resubmitted === 1 && intent2b?.state === "committed" && authority.count() === 1, `linked=${rec.linked} resubmitted=${rec.resubmitted} state=${intent2b?.state} authority=${authority.count()}`);
  }

  /* ---- P-05: DB failure ---------------------------------------------- */
  {
    const { client, path } = await freshDb("p05-dbfailure");
    const authority = new MockAuthority(`${TMP}/p05-authority.jsonl`);
    // Simulate a broken audit store installed mid-action: a trigger that
    // rejects every audit insert (stands in for a corrupt/unavailable
    // anchor store or a trigger installed after the probe).
    await client.execute("CREATE TRIGGER audit_fail BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'simulated audit store failure'); END");
    const r = await executeOp(client, riskUpdateSpec("op-p05", 9, 1, authority));
    const risk = await getRisk(client);
    const intents = await count(client, "operation_intents");
    const audit = await count(client, "audit_events");
    check("S18-C-P05a", "P-05 DB failure", "class 2: failing audit insert rolls back the whole transaction (mutation included)", !r.ok && risk.maxRiskPct === 5 && risk.version === 1 && intents === 0 && audit === 0, `ok=${r.ok} pct=${risk.maxRiskPct} intents=${intents} audit=${audit}`);
    await client.execute("DROP TRIGGER audit_fail");
    const r2 = await executeOp(client, riskUpdateSpec("op-p05", 9, 1, authority));
    const risk2 = await getRisk(client);
    check("S18-C-P05b", "P-05 DB failure", "after the store heals, the same operation id succeeds (no poisoned state)", r2.ok === true && risk2.maxRiskPct === 9 && risk2.version === 2, `ok=${r2.ok} pct=${risk2.maxRiskPct}`);
    // Class 1: audit failure must NOT fail the protective mutation.
    const { client: c3, path: p3 } = await freshDb("p05-class1");
    const authority3 = new MockAuthority(`${TMP}/p05c1-authority.jsonl`);
    await c3.execute("CREATE TRIGGER audit_fail1 BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'simulated audit store failure'); END");
    const killSpec: OpSpec = {
      operationId: "op-p05c1", actor: "owner", action: "kill_switch_engage", target: "kill_switch:1",
      payload: { engaged: 1 },
      check: async () => ({ ok: true }),
      mutate: async (c) => {
        const before = (await c.execute("SELECT engaged, version FROM kill_switch WHERE id=1")).rows[0] as { engaged: number; version: number };
        const res = await c.execute({ sql: "UPDATE kill_switch SET engaged=1, version=version+1, updated_at=? WHERE id=1 AND engaged=0", args: [Date.now()] });
        const affected = res.rowsAffected ?? 0;
        const after = (await c.execute("SELECT engaged, version FROM kill_switch WHERE id=1")).rows[0] as { engaged: number; version: number };
        return { affected, result: { engaged: 1, version: after.version }, before, after };
      },
      entity: "kill_switch", entityId: 1, cls: "class1", authority: authority3,
    };
    const r3 = await executeOp(c3, killSpec);
    const ks = (await c3.execute("SELECT engaged FROM kill_switch WHERE id=1")).rows[0] as { engaged: number };
    const outboxed = await count(c3, "outbox");
    check("S18-C-P05c", "P-05 DB failure", "class 1: protective mutation lands during audit outage, event durably outboxed", r3.ok === true && ks.engaged === 1 && outboxed === 1, `ok=${r3.ok} engaged=${ks.engaged} outbox=${outboxed}`);
    void path; void p3;
  }

  /* ---- P-06: audit acknowledgement loss ------------------------------- */
  {
    const { client } = await freshDb("p06-ackloss");
    const authority = new MockAuthority(`${TMP}/p06-authority.jsonl`, "lose-ack");
    const r = await executeOp(client, riskUpdateSpec("op-p06", 6, 1, authority));
    const intent = await getIntent(client, "op-p06");
    check("S18-C-P06a", "P-06 ack loss", "authority persists then loses the ack: retry returns the ORIGINAL receipt", r.ok === true && (r as { authorityReceipt?: { authoritySeq: number } }).authorityReceipt?.authoritySeq === 1, `ok=${r.ok} seq=${(r as { authorityReceipt?: { authoritySeq: number } }).authorityReceipt?.authoritySeq}`);
    check("S18-C-P06b", "P-06 ack loss", "no duplicate event at the authority (dedupe on stable event id)", authority.count() === 1, `authority=${authority.count()}`);
    check("S18-C-P06c", "P-06 ack loss", "intent carries the receipt after the retry", intent?.authority_receipt_json !== null, `receipt=${intent?.authority_receipt_json ? "present" : "missing"}`);
  }

  /* ---- P-07: recovery after restart ----------------------------------- */
  {
    const { client, path } = await freshDb("p07-recovery");
    const authority = new MockAuthority(`${TMP}/p07-authority.jsonl`);
    // Pending intent WITH effect present (crash after commit, before flip).
    await client.execute("BEGIN IMMEDIATE");
    await client.execute({
      sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES ('op-p07-linked','owner','risk_settings_update','risk_settings:1','{\"maxRiskPct\":6,\"version\":2}','pending',NULL,'op-p07-linked',NULL,?,?)",
      args: [Date.now(), Date.now()],
    });
    await client.execute("UPDATE risk_settings SET max_risk_pct=6, version=2 WHERE id=1");
    await insertAuditRow(client, "op-p07-linked", "owner", "risk_settings_update", "risk_settings", 1, { maxRiskPct: 5, version: 1 }, { maxRiskPct: 6, version: 2 });
    await client.execute("COMMIT");
    // Pending intent with NO effect (crash before any mutation in a
    // two-phase variant; the single-txn design cannot produce this, but
    // the reconciler must still handle it).
    await client.execute({
      sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES ('op-p07-orphan','owner','risk_settings_update','risk_settings:1','{\"maxRiskPct\":99,\"version\":99}','pending',NULL,'op-p07-orphan',NULL,?,?)",
      args: [Date.now(), Date.now()],
    });
    const rec = await reconcile(client, authority);
    const linked = await getIntent(client, "op-p07-linked");
    const orphan = await getIntent(client, "op-p07-orphan");
    check("S18-C-P07a", "P-07 recovery", "pending intent with effect present is linked to committed", rec.linked === 1 && linked?.state === "committed", `linked=${rec.linked} state=${linked?.state}`);
    check("S18-C-P07b", "P-07 recovery", "pending intent with no effect is abandoned, never re-driven blindly", rec.abandoned === 1 && orphan?.state === "abandoned", `abandoned=${rec.abandoned} state=${orphan?.state}`);
    check("S18-C-P07c", "P-07 recovery", "linked event is resubmitted to the authority (receipt now held)", rec.resubmitted === 1 && authority.count() === 1, `resubmitted=${rec.resubmitted} authority=${authority.count()}`);
    const rec2 = await reconcile(client, authority);
    check("S18-C-P07d", "P-07 recovery", "re-running recovery is a no-op (idempotent reconciler)", rec2.linked === 0 && rec2.abandoned === 0 && rec2.resubmitted === 0, `linked=${rec2.linked} abandoned=${rec2.abandoned} resubmitted=${rec2.resubmitted}`);
    void path;
  }

  /* ---- P-08: conflicting mutations ------------------------------------ */
  {
    const { client, path } = await freshDb("p08-conflict");
    const authority = new MockAuthority(`${TMP}/p08-authority.jsonl`);
    const c1 = await newConn(path);
    const c2 = await newConn(path);
    const engage = (opId: string): OpSpec => ({
      operationId: opId, actor: "owner", action: "kill_switch_engage", target: "kill_switch:1",
      payload: { engaged: 1 },
      check: async () => ({ ok: true }),
      mutate: async (c) => {
        const before = (await c.execute("SELECT engaged, version FROM kill_switch WHERE id=1")).rows[0] as { engaged: number; version: number };
        const res = await c.execute({ sql: "UPDATE kill_switch SET engaged=1, version=version+1, updated_at=? WHERE id=1 AND engaged=0", args: [Date.now()] });
        const affected = res.rowsAffected ?? 0;
        const after = (await c.execute("SELECT engaged, version FROM kill_switch WHERE id=1")).rows[0] as { engaged: number; version: number };
        return { affected, result: { engaged: 1, version: after.version }, before, after };
      },
      entity: "kill_switch", entityId: 1, cls: "class1", authority,
    });
    const release = (opId: string): OpSpec => ({
      operationId: opId, actor: "owner", action: "kill_switch_release", target: "kill_switch:1",
      payload: { engaged: 0 },
      check: async () => ({ ok: true }),
      mutate: async (c) => {
        const before = (await c.execute("SELECT engaged, version FROM kill_switch WHERE id=1")).rows[0] as { engaged: number; version: number };
        const res = await c.execute({ sql: "UPDATE kill_switch SET engaged=0, version=version+1, updated_at=? WHERE id=1 AND engaged=1", args: [Date.now()] });
        const affected = res.rowsAffected ?? 0;
        const after = (await c.execute("SELECT engaged, version FROM kill_switch WHERE id=1")).rows[0] as { engaged: number; version: number };
        return { affected, result: { engaged: 0, version: after.version }, before, after };
      },
      entity: "kill_switch", entityId: 1, cls: "class2", authority,
    });
    // Two concurrent ENGAGEs on a disengaged switch: the mutex serialises
    // them, the conditional UPDATE lets exactly one win, the loser is a
    // defined conflict (no silent double-engage, no second audit row).
    const [e1, e2] = await Promise.all([executeOp(c1, engage("op-p08-engage1")), executeOp(c2, engage("op-p08-engage2"))]);
    const ks = (await client.execute("SELECT engaged, version FROM kill_switch WHERE id=1")).rows[0] as { engaged: number; version: number };
    const audit = await count(client, "audit_events");
    const oneWon = (e1.ok && !e2.ok) || (!e1.ok && e2.ok);
    const loserConflict = (!e1.ok && (e1 as { conflict?: boolean }).conflict) || (!e2.ok && (e2 as { conflict?: boolean }).conflict);
    check("S18-C-P08a", "P-08 conflict", "racing engages: exactly one transition wins", oneWon, `engage1Ok=${e1.ok} engage2Ok=${e2.ok}`);
    check("S18-C-P08b", "P-08 conflict", "the loser is a defined conflict, not a silent overwrite", loserConflict === true, `e1Conflict=${(e1 as { conflict?: boolean }).conflict} e2Conflict=${(e2 as { conflict?: boolean }).conflict}`);
    check("S18-C-P08c", "P-08 conflict", "final state is exactly one transition (version 2, engaged), audit rows == 1", ks.version === 2 && ks.engaged === 1 && audit === 1, `version=${ks.version} engaged=${ks.engaged} audit=${audit}`);
    // Engage then release SEQUENTIALLY: both are legitimate transitions;
    // the audit trail shows the ordered pair (seq order == version order).
    const rel = await executeOp(client, release("op-p08-release"));
    const ks2 = (await client.execute("SELECT engaged, version FROM kill_switch WHERE id=1")).rows[0] as { engaged: number; version: number };
    const seqs = (await client.execute("SELECT event_id, seq, after_json FROM audit_events ORDER BY seq")).rows as { event_id: string; seq: number; after_json: string }[];
    check("S18-C-P08d", "P-08 conflict", "sequential engage->release: both succeed as an ordered pair, version 3, audit rows == 2", rel.ok === true && ks2.version === 3 && ks2.engaged === 0 && seqs.length === 2, `ok=${rel.ok} version=${ks2.version} audit=${seqs.length}`);
    check("S18-C-P08e", "P-08 conflict", "audit seq order matches the transition order (engage before release)", seqs[0]!.event_id === "op-p08-engage1" || seqs[0]!.event_id === "op-p08-engage2", `first=${seqs[0]!.event_id} second=${seqs[1]!.event_id}`);
    // Re-engage after the release succeeds; a further engage is a conflict.
    const e3 = await executeOp(client, engage("op-p08-engage3"));
    const e4 = await executeOp(client, engage("op-p08-engage4"));
    check("S18-C-P08f", "P-08 conflict", "re-engage after release succeeds once, then conflicts (no duplicate audit row)", e3.ok === true && !e4.ok && (e4 as { conflict?: boolean }).conflict === true && (await count(client, "audit_events")) === 3, `e3Ok=${e3.ok} e4Ok=${e4.ok} e4Conflict=${(e4 as { conflict?: boolean }).conflict}`);
  }

  /* ---- P-09: replay attempts (after restart) -------------------------- */
  {
    const { client, path } = await freshDb("p09-replay");
    const authority = new MockAuthority(`${TMP}/p09-authority.jsonl`);
    const opId = "op-p09";
    await executeOp(client, riskUpdateSpec(opId, 6, 1, authority));
    // "Restart": new connections, same DB file, fresh service state.
    const c2 = await newConn(path);
    const replay = await executeOp(c2, riskUpdateSpec(opId, 6, 1, authority));
    const risk = await getRisk(c2);
    const audit = await count(c2, "audit_events");
    check("S18-C-P09a", "P-09 replay", "replay after restart returns the stored result, no re-execution", replay.ok === true && (replay as { replayed: boolean }).replayed === true, `ok=${replay.ok} replayed=${(replay as { replayed?: boolean }).replayed}`);
    check("S18-C-P09b", "P-09 replay", "replay after restart writes no new audit row and changes no state", audit === 1 && risk.version === 2, `audit=${audit} version=${risk.version}`);
    check("S18-C-P09c", "P-09 replay", "authority still holds exactly 1 event for the replayed id", authority.count() === 1, `authority=${authority.count()}`);
    // Replay of a REJECTED operation returns the stored rejection.
    await c2.execute("UPDATE permissions SET enabled=0 WHERE key='rules_only'");
    const rej = await executeOp(c2, riskUpdateSpec("op-p09-rej", 9, 2, authority));
    const rejReplay = await executeOp(c2, riskUpdateSpec("op-p09-rej", 9, 2, authority));
    check("S18-C-P09d", "P-09 replay", "replay of a rejection returns the stored rejection, no re-execution", !rej.ok && !rejReplay.ok && (rejReplay as { replayed: boolean }).replayed === true && (await count(c2, "audit_events")) === 1, `ok=${rej.ok} replayOk=${rejReplay.ok} replayed=${(rejReplay as { replayed?: boolean }).replayed}`);
  }

  /* ---- summary -------------------------------------------------------- */
  const failed = results.filter((r) => !r.pass);
  console.log(`\n${results.length - failed.length}/${results.length} PASS`);
  if (failed.length > 0) {
    console.log("FAILURES:");
    for (const f of failed) console.log(`  ${f.id} ${f.title} ${f.detail}`);
    process.exit(1);
  }
  process.exit(0);
}

await main();
