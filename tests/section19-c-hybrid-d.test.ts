/**
 * Section 19 — Task C: Hybrid D MutationService tests (REAL service code).
 *
 * Tests server/src/mutation-service.ts (not a PoC copy) plus the real
 * updateMemeRiskSettings / updateRiskSettings handlers, against fresh
 * disposable temp libsql DBs. Never touches production.
 *
 * Run from the repo copy root:
 *   bun tests/section19-c-hybrid-d.test.ts
 * Direct invocation only (never `bun test` — §16 process finding).
 *
 * Method: custom check() harness, console.log per check, process.exit(1)
 * on any failure. The crash scenarios use a real subprocess killed with
 * SIGKILL (tests/section19-c-crash-worker.ts) and the REAL reconciler
 * for recovery. The mock authority is in-memory with dedupe on the stable
 * event id and a simulated ack-loss mode.
 *
 * What is asserted is the NEW property in each case (exactly-once effect,
 * transactional atomicity, intent-baseline refusal, drift detection), not
 * merely the old behaviour. Bun 1.4.4; @libsql/client 0.14.0 (pinned —
 * 0.18.0 does not preserve transactions across executes).
 */
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { rmSync, mkdirSync, readFileSync, readdirSync } from "node:fs";
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import {
  executeMutation,
  executeRiskChange,
  reconcilePendingIntents,
  checkRiskDrift,
  readRiskIntentBaseline,
  type RawClient,
  type AuthorityClient,
} from "../server/src/mutation-service";

const DIR = "/tmp/section19-c";
rmSync(DIR, { recursive: true, force: true });
mkdirSync(DIR, { recursive: true });
const DB_PATH = `${DIR}/hybrid-d.db`;
const HANDLER_DB_PATH = `${DIR}/handler.db`;

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}
function sha256Hex(s: string) {
  return createHash("sha256").update(s, "utf8").digest("hex");
}

/* ---------- minimal schema (mirrors the real tables the service uses) ---------- */
const MINIMAL_SCHEMA = `
CREATE TABLE operation_intents (operation_id TEXT PRIMARY KEY NOT NULL, actor TEXT NOT NULL DEFAULT 'system', action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', payload_json TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT 'pending', result_json TEXT, audit_event_id TEXT, authority_receipt_json TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE risk_intent_baseline (server TEXT PRIMARY KEY NOT NULL, risk_pct_per_trade REAL, daily_loss_cap_pct REAL, max_drawdown_pct REAL, max_position_usd REAL, max_lot_per_trade REAL, status TEXT NOT NULL DEFAULT 'proposed', ratified_by TEXT, ratified_at INTEGER, notes TEXT NOT NULL DEFAULT '');
INSERT INTO risk_intent_baseline (server, risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd, max_lot_per_trade, status, notes) VALUES
 ('meme', 0.625, 3.75, 8.8, 150, NULL, 'proposed', 's19 test baseline'),
 ('forex', 12.5, 25, 55, NULL, 0.3, 'proposed', 's19 test baseline');
CREATE TABLE meme_risk_settings (id INTEGER PRIMARY KEY, risk_pct_per_trade REAL NOT NULL DEFAULT 0.5, daily_loss_cap_pct REAL NOT NULL DEFAULT 3, max_drawdown_pct REAL NOT NULL DEFAULT 8, max_position_usd REAL NOT NULL DEFAULT 100, max_open_positions INTEGER NOT NULL DEFAULT 3, stop_loss_pct REAL NOT NULL DEFAULT 8, take_profit_pct REAL NOT NULL DEFAULT 20, auto_kill INTEGER NOT NULL DEFAULT 1, updated_at INTEGER NOT NULL);
INSERT INTO meme_risk_settings (id, risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd, max_open_positions, stop_loss_pct, take_profit_pct, auto_kill, updated_at) VALUES (1, 0.625, 3.75, 8.8, 150, 3, 8, 20, 1, 1765236213000);
CREATE TABLE risk_settings (id INTEGER PRIMARY KEY, sizing_risk_pct REAL NOT NULL DEFAULT 0.5, version INTEGER NOT NULL DEFAULT 1, daily_loss_cap_pct REAL NOT NULL DEFAULT 2, daily_loss_cap_usd REAL NOT NULL DEFAULT 2000, max_drawdown_pct REAL NOT NULL DEFAULT 10, max_drawdown_usd REAL NOT NULL DEFAULT 10000, max_lot_per_trade REAL NOT NULL DEFAULT 1, max_total_lots REAL NOT NULL DEFAULT 3, max_open_positions INTEGER NOT NULL DEFAULT 10, max_trades_per_day INTEGER NOT NULL DEFAULT 50, sizing_mode TEXT NOT NULL DEFAULT 'risk_percent', vol_sizing INTEGER NOT NULL DEFAULT 1, guardian_veto_pct REAL NOT NULL DEFAULT 50, auto_kill INTEGER NOT NULL DEFAULT 1, updated_at INTEGER NOT NULL);
INSERT INTO risk_settings (id, sizing_risk_pct, version, daily_loss_cap_pct, daily_loss_cap_usd, max_drawdown_pct, max_drawdown_usd, max_lot_per_trade, max_total_lots, updated_at) VALUES (1, 5, 1, 25, 125, 55, 275, 0.3, 0.9, 1765236213000);
CREATE TABLE audit_events (id INTEGER PRIMARY KEY AUTOINCREMENT, seq INTEGER NOT NULL, event_id TEXT NOT NULL UNIQUE, actor TEXT NOT NULL DEFAULT 'system', action TEXT NOT NULL, entity TEXT NOT NULL DEFAULT '', entity_id INTEGER, before_json TEXT NOT NULL DEFAULT '', after_json TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL DEFAULT '', hash TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE UNIQUE INDEX audit_events_seq_idx ON audit_events (seq);
CREATE TABLE meme_trials (id INTEGER PRIMARY KEY, status TEXT NOT NULL);
CREATE TABLE paper_trials (id INTEGER PRIMARY KEY, status TEXT NOT NULL);
CREATE TABLE emergency_outbox (event_id TEXT PRIMARY KEY NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, entity TEXT NOT NULL, entity_id INTEGER, before_json TEXT NOT NULL DEFAULT '', after_json TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL);
CREATE TABLE permissions (id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1);
INSERT INTO permissions (id, enabled) VALUES (1, 1);
-- §23: the MutationService now REQUIRES freeze_state (fail-closed).
CREATE TABLE freeze_state (scope TEXT PRIMARY KEY NOT NULL, active INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL DEFAULT 0, activated_at INTEGER, activated_by TEXT, activated_by_class TEXT, reason TEXT NOT NULL DEFAULT '', operation_id TEXT, checksum TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
INSERT INTO freeze_state (scope, active, version, activated_at, activated_by, activated_by_class, reason, operation_id, checksum, created_at, updated_at) VALUES
 ('global', 0, 0, NULL, NULL, NULL, '', NULL, 'ebd9a24b400b18e5bec8ac31dcb593131c13ccbffb8e594939223f5c4ff405c9', 0, 0),
 ('forex', 0, 0, NULL, NULL, NULL, '', NULL, 'b45323136e99dfa52aedd9aa97e116a2f95e8a7cfc5af917f78bff6add2750a3', 0, 0),
 ('meme', 0, 0, NULL, NULL, NULL, '', NULL, 'c3aca26d04481011bd4d45a081fe745a3a7ec4127012cb453eda31a51be673ec', 0, 0);
CREATE TABLE freeze_transitions (id INTEGER PRIMARY KEY AUTOINCREMENT, transition_id TEXT NOT NULL UNIQUE, scope TEXT NOT NULL, prev_active INTEGER NOT NULL, new_active INTEGER NOT NULL, prev_version INTEGER NOT NULL, new_version INTEGER NOT NULL, actor TEXT NOT NULL, actor_id TEXT, caller_class TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', operation_id TEXT NOT NULL, result TEXT NOT NULL, refusal_reason TEXT, audit_seq INTEGER, authority_receipt TEXT, request_evidence_json TEXT NOT NULL DEFAULT '{}', created_at INTEGER NOT NULL);
-- §27 red-team fix (R27-2): the write-set table list is derived from
-- the DB, so the old versioned_state stand-in is now visible and a
-- risk_settings_update writing to it is refused. The versioned row
-- IS the risk_settings row (sizing_risk_pct + fixture version
-- column) and account exists for the S19-C-07 kill-switch engage.
CREATE TABLE account (id INTEGER PRIMARY KEY, kill_switch INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL);
INSERT INTO account (id, kill_switch, updated_at) VALUES (1, 0, 1765236213000);
`;

const client = createClient({ url: `file:${DB_PATH}` });
for (const stmt of MINIMAL_SCHEMA.split(";").map((s) => s.trim()).filter(Boolean)) {
  await client.execute(stmt);
}

async function count(table: string, where = "") {
  const rows = (await client.execute(`SELECT COUNT(*) AS n FROM ${table} ${where}`)).rows as { n: number }[];
  return rows[0]!.n;
}
async function versionedPct() {
  const row = (await client.execute("SELECT sizing_risk_pct AS pct, version FROM risk_settings WHERE id = 1")).rows[0] as { pct: number; version: number };
  return row;
}
async function memeRisk() {
  return (await client.execute("SELECT risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd FROM meme_risk_settings WHERE id = 1")).rows[0] as Record<string, number>;
}

/* ---------- mock authority: durable in-memory store, dedupe, ack loss ---------- */
class MockAuthority implements AuthorityClient {
  events = new Map<string, { seq: number; receipt: string }>();
  loseAckOnce = false;
  nextSeq = 0;
  async submit(e: { eventId: string; seq: number }): Promise<{ receipt: string; authoritySeq: number }> {
    const existing = this.events.get(e.eventId);
    if (existing) {
      if (this.loseAckOnce) {
        this.loseAckOnce = false;
        throw new Error("simulated ack loss (event already persisted)");
      }
      return { receipt: existing.receipt, authoritySeq: existing.seq };
    }
    this.nextSeq++;
    const receipt = `rcpt-${this.nextSeq}-${sha256Hex(e.eventId).slice(0, 12)}`;
    this.events.set(e.eventId, { seq: this.nextSeq, receipt });
    if (this.loseAckOnce) {
      this.loseAckOnce = false;
      throw new Error("simulated ack loss (event persisted, ack lost)");
    }
    return { receipt, authoritySeq: this.nextSeq };
  }
}

const authority = new MockAuthority();

/* ---------- generic versioned mutation helper ---------- */
import { callerProof, requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";

// §27 (R26-3) migration: honest callers mint a FRESH signed owner proof
// per call (15-min TTL — a single module-level proof could expire mid-suite).
// The merged R24-4 service boundary refuses risk_settings_update
// (owner-only) without one. Production handlers forward
// callerProof(ctx); this fixture emulates that.
const S19_OWNER_VIEWER = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
// §28 fixture migration: viewer objects admitted through the real
// auth guards (P07C admission) before minting proofs; assertions unchanged.
requireOwnerHuman({ viewer: S19_OWNER_VIEWER as never });
const ownerCaller = () => callerProof({ viewer: S19_OWNER_VIEWER as never });
function versionedMutation(pct: number) {
  return {
    actor: "owner",
    caller: ownerCaller(),
    action: "risk_settings_update",
    entity: "risk_settings",
    entityId: 1,
    beforeJson: JSON.stringify({ pct: 5 }),
    afterJson: JSON.stringify({ pct }),
    mutationClass: "risk_increasing" as const,
    // §24 (D-1): the service now refuses unclassified inventory ids —
    // this fixture's calls are classified risk_settings_update.
    freezeScope: "forex" as const,
    inventoryId: "risk_settings_update" as const,
    revalidate: async (tx: RawClient) => {
      const row = (await tx.execute("SELECT enabled FROM permissions WHERE id = 1")).rows[0] as { enabled: number };
      if (row.enabled !== 1) throw new Error("MUTATION_REFUSED: permission revoked");
    },
    mutate: async (tx: RawClient) => {
      const r = await tx.execute({
        sql: "UPDATE risk_settings SET sizing_risk_pct = ?, version = version + 1, updated_at = ? WHERE id = 1 AND version = 1",
        args: [pct, Date.now()],
      });
      if (r.rowsAffected !== 1) throw new Error("MUTATION_REFUSED: version conflict — state already moved");
    },
    effectCheck: async (tx: RawClient) => {
      const row = (await tx.execute("SELECT sizing_risk_pct AS pct, version FROM risk_settings WHERE id = 1")).rows[0] as { pct: number; version: number };
      return row.pct === pct && row.version === 2;
    },
    authority,
  };
}

async function main() {
  // Merge M4 (§27 fail-closed default, W4): this suite tests the
  // MutationService's exactly-once semantics on a disposable DB with
  // an in-memory mock authority — a local-only harness. It runs with
  // no verifier and no config, so without this the fail-closed
  // default refuses every mutation at the authority leg (all 20
  // checks fail with ok=0 on the merged tree). The opt-in restores
  // exactly the pre-W4 conditions so the idempotency/concurrency
  // legs are the deciding legs; no check in this file pins the
  // unconfigured-refusal reason, and the authority leg itself is
  // covered by section27-artifact and section26-r253-startup. Never
  // set this in a suite that asserts production behaviour.
  process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
  /* ---- S19-C-01: concurrent duplicate operation ids ---- */
  {
    const op = "op-s19-dup-concurrent";
    const runs = await Promise.all(
      Array.from({ length: 10 }, () => executeMutation(client, { ...versionedMutation(6), operationId: op })),
    );
    const ok = runs.filter((r) => r.ok).length;
    const replayed = runs.filter((r) => r.replayed).length;
    const v = await versionedPct();
    check("S19-C-01a concurrent duplicates: all calls succeed", ok === 10, `ok=${ok}`);
    check("S19-C-01b concurrent duplicates: exactly one executes, rest replay", replayed === 9, `replayed=${replayed}`);
    check("S19-C-01c concurrent duplicates: one mutation only", v.pct === 6 && v.version === 2, `pct=${v.pct} version=${v.version}`);
    check("S19-C-01d concurrent duplicates: one audit row", (await count("audit_events")) === 1, `audit=${await count("audit_events")}`);
    check("S19-C-01e concurrent duplicates: authority holds exactly 1 event", authority.events.size === 1, `authority=${authority.events.size}`);
  }

  /* ---- S19-C-02: sequential duplicate ---- */
  {
    const before = await count("audit_events");
    const r1 = await executeMutation(client, { ...versionedMutation(6), operationId: "op-s19-dup-concurrent" });
    const v = await versionedPct();
    check("S19-C-02a sequential duplicate returns stored result as replay", r1.ok && r1.replayed === true, `replayed=${r1.replayed}`);
    check("S19-C-02b sequential duplicate writes no second audit row", (await count("audit_events")) === before, `audit=${await count("audit_events")}`);
    check("S19-C-02c sequential duplicate changes no state", v.pct === 6 && v.version === 2, `pct=${v.pct} version=${v.version}`);
  }

  /* ---- S19-C-03: replay after restart (new client, same DB) ---- */
  {
    const client2 = createClient({ url: `file:${DB_PATH}` });
    const r = await executeMutation(client2, { ...versionedMutation(6), operationId: "op-s19-dup-concurrent" });
    const v = await versionedPct();
    check("S19-C-03a replay after restart returns stored result", r.ok && r.replayed === true, `replayed=${r.replayed}`);
    check("S19-C-03b replay after restart changes no state", v.pct === 6 && v.version === 2, `pct=${v.pct} version=${v.version}`);
    check("S19-C-03c replay after restart writes no new audit row", (await count("audit_events")) === 1, `audit=${await count("audit_events")}`);
  }

  /* ---- S19-C-04: revocation during execution (revalidate refuses) ---- */
  {
    await client.execute("UPDATE permissions SET enabled = 0 WHERE id = 1");
    const r = await executeMutation(client, { ...versionedMutation(9), operationId: "op-s19-revoked" });
    const v = await versionedPct();
    check("S19-C-04a revoked operation is refused", r.ok === false, `ok=${r.ok} reason=${r.reason ?? ""}`);
    check("S19-C-04b revoked operation lands no mutation", v.pct === 6 && v.version === 2, `pct=${v.pct} version=${v.version}`);
    check("S19-C-04c revoked operation writes no audit row", (await count("audit_events")) === 1, `audit=${await count("audit_events")}`);
    const r2 = await executeMutation(client, { ...versionedMutation(9), operationId: "op-s19-revoked" });
    check("S19-C-04d replay of a rejection returns the stored rejection", r2.ok === false && r2.replayed === true, `replayed=${r2.replayed}`);
    await client.execute("UPDATE permissions SET enabled = 1 WHERE id = 1");
  }

  /* ---- S19-C-05: conflicting mutations (version guard) ---- */
  {
    const runs = await Promise.allSettled(
      Array.from({ length: 5 }, (_, i) =>
        executeMutation(client, { ...versionedMutation(8 + i), operationId: `op-s19-conflict-${i}` }),
      ),
    );
    // All five target version 1 -> 2, but version is already 2: every one
    // must refuse with a version conflict (none silently overwrites).
    const refused = runs.filter((r) => r.status === "fulfilled" && (r.value as { ok: boolean }).ok === false).length;
    const v = await versionedPct();
    check("S19-C-05a conflicting mutations: all refused, none overwrites", refused === 5, `refused=${refused}`);
    check("S19-C-05b conflicting mutations: state unchanged", v.pct === 6 && v.version === 2, `pct=${v.pct} version=${v.version}`);
  }

  /* ---- S19-C-06: Class 2 audit failure rolls back the mutation ---- */
  {
    const failing: RawClient = {
      async execute(sql: unknown, args?: unknown[]) {
        const text = typeof sql === "string" ? sql : (sql as { sql: string }).sql;
        if (text.includes("INSERT INTO audit_events")) throw new Error("simulated audit store failure");
        return client.execute(sql as never, args as never);
      },
    };
    let threw = false;
    try {
      await executeMutation(failing, {
        ...versionedMutation(9),
        operationId: "op-s19-audit-fail",
        mutate: async (tx: RawClient) => {
          await tx.execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = ?, version = 3, updated_at = ? WHERE id = 1", args: [9, Date.now()] });
        },
        effectCheck: async (tx: RawClient) => {
          const row = (await tx.execute("SELECT sizing_risk_pct AS pct FROM risk_settings WHERE id = 1")).rows[0] as { pct: number };
          return row.pct === 9;
        },
      });
    } catch {
      threw = true;
    }
    // The audit failure aborts the transaction; the service retries 3x and
    // then throws — the mutation must NOT be present afterwards.
    check("S19-C-06a class 2 audit failure: call fails (no silent success)", threw, `threw=${threw}`);
    const v = await versionedPct();
    check("S19-C-06b class 2 audit failure: mutation rolled back", v.pct === 6 && v.version === 2, `pct=${v.pct} version=${v.version}`);
    check("S19-C-06c class 2 audit failure: no intent left committed", (await count("operation_intents", "WHERE operation_id = 'op-s19-audit-fail' AND state = 'committed'")) === 0, "");
    // Same operation id after the store heals succeeds (no poisoned state).
    const r2 = await executeMutation(client, {
      ...versionedMutation(9),
      operationId: "op-s19-audit-fail",
      mutate: async (tx: RawClient) => {
        await tx.execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = ?, version = 3, updated_at = ? WHERE id = 1", args: [9, Date.now()] });
      },
      effectCheck: async (tx: RawClient) => {
        const row = (await tx.execute("SELECT sizing_risk_pct AS pct FROM risk_settings WHERE id = 1")).rows[0] as { pct: number };
        return row.pct === 9;
      },
    });
    const v2 = await versionedPct();
    check("S19-C-06d same operation id succeeds after the store heals", r2.ok === true && v2.pct === 9, `ok=${r2.ok} pct=${v2.pct}`);
    // Reset for later checks.
    await client.execute("UPDATE risk_settings SET sizing_risk_pct = 6, version = 2 WHERE id = 1");
  }

  /* ---- S19-C-07: Class 1 protective mutation lands during audit outage ---- */
  {
    const failing: RawClient = {
      async execute(sql: unknown, args?: unknown[]) {
        const text = typeof sql === "string" ? sql : (sql as { sql: string }).sql;
        if (text.includes("INSERT INTO audit_events")) throw new Error("simulated audit store failure");
        return client.execute(sql as never, args as never);
      },
    };
    const r = await executeMutation(failing, {
      actor: "owner",
      action: "kill_switch_engaged",
      entity: "risk_settings",
      entityId: 1,
      beforeJson: JSON.stringify({ pct: 6 }),
      afterJson: JSON.stringify({ pct: 6, killSwitch: 1 }),
      mutationClass: "protective",
      // §24 (D-1): classified kill_switch_engage (protective).
      freezeScope: "forex" as const,
      inventoryId: "kill_switch_engage" as const,
      // §27 (R26-3) migration: protective mutations now require a
      // verified signed proof too — this honest owner call mints one,
      // so the check keeps testing the audit-outage leg, not the
      // caller leg. (Merge fix C6: W1 had also added a plain-viewer
      // `caller: S19_OWNER_CALLER` here; a duplicate key — the later
      // minted caller won at runtime, but the stale plain-viewer
      // line is removed so the call has exactly one caller.)
      caller: ownerCaller(),
      operationId: "op-s19-protective",
      mutate: async (tx: RawClient) => {
        await tx.execute({ sql: "UPDATE account SET kill_switch = 1, updated_at = ? WHERE id = 1", args: [Date.now()] });
      },
    });
    check("S19-C-07a class 1 protective mutation lands during audit outage", r.ok === true, `ok=${r.ok}`);
    check("S19-C-07b class 1 audit failure is reported, not hidden", r.audited === false, `audited=${r.audited}`);
    check("S19-C-07c class 1 failed audit is durably outboxed", r.outboxed === true && (await count("emergency_outbox", "WHERE event_id = 'op-s19-protective'")) === 1, `outboxed=${r.outboxed}`);
  }

  /* ---- S19-C-08: authority ack loss — retry returns the ORIGINAL receipt ---- */
  {
    authority.loseAckOnce = true;
    const r = await executeMutation(client, {
      ...versionedMutation(6),
      operationId: "op-s19-ack-loss",
      mutate: async (tx: RawClient) => {
        await tx.execute({ sql: "UPDATE risk_settings SET updated_at = ? WHERE id = 1", args: [Date.now()] });
      },
      effectCheck: async () => true,
    });
    check("S19-C-08a authority ack loss: mutation still commits", r.ok === true, `ok=${r.ok}`);
    check("S19-C-08b authority ack loss: no duplicate event at the authority", authority.events.size === 3, `authority=${authority.events.size}`);
    // NOTE (expectation corrected 2026-12-10): the count is 3, not 2 —
    // the healed op-s19-audit-fail write (S19-C-06d) also submitted its
    // event, so the authority holds dup-concurrent + audit-fail + ack-loss.
    const receiptRow = (await client.execute("SELECT authority_receipt_json FROM operation_intents WHERE operation_id = 'op-s19-ack-loss'")).rows[0] as { authority_receipt_json: string | null };
    check("S19-C-08c authority ack loss: intent carries no receipt yet", receiptRow.authority_receipt_json == null, `receipt=${receiptRow.authority_receipt_json}`);
    const again = await authority.submit({ eventId: "op-s19-ack-loss", seq: 0 });
    check("S19-C-08d authority retry returns the ORIGINAL receipt", again.receipt === authority.events.get("op-s19-ack-loss")!.receipt, `receipt=${again.receipt}`);
  }

  /* ---- S19-C-09: reconciler — link present effect, abandon absent effect ---- */
  {
    const now = Date.now();
    await client.execute({ sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)", args: ["op-s19-rec-link", "owner", "risk_settings_update", "risk_settings:1", JSON.stringify({ pct: 6 }), "pending", null, "op-s19-rec-link", null, now, now] });
    await client.execute({ sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)", args: ["op-s19-rec-abandon", "owner", "risk_settings_update", "risk_settings:1", JSON.stringify({ pct: 99 }), "pending", null, "op-s19-rec-abandon", null, now, now] });
    const res = await reconcilePendingIntents(client, {
      effectCheck: async (opId) => opId === "op-s19-rec-link",
      authority,
    });
    check("S19-C-09a reconciler links the pending intent with effect present", res.linked === 1, `linked=${res.linked}`);
    check("S19-C-09b reconciler abandons the pending intent with no effect", res.abandoned === 1, `abandoned=${res.abandoned}`);
    const res2 = await reconcilePendingIntents(client, {
      effectCheck: async () => true,
      authority,
    });
    check("S19-C-09c re-running the reconciler is a no-op", res2.linked === 0 && res2.abandoned === 0 && res2.resubmitted === 0, `linked=${res2.linked} abandoned=${res2.abandoned}`);
  }

  /* ---- S19-C-10/11: real SIGKILL before/after COMMIT ---- */
  async function runCrashWorker(mode: string, op: string, dbPath: string): Promise<{ signal: string | null; code: number | null }> {
    return new Promise((resolve) => {
      const p = spawn("bun", ["tests/section19-c-crash-worker.ts", "--db", dbPath, "--mode", mode, "--op", op], { cwd: process.cwd(), stdio: "ignore" });
      p.on("exit", (code, signal) => resolve({ signal, code }));
    });
  }
  {
    const crashDb = `${DIR}/crash-before.db`;
    const c = createClient({ url: `file:${crashDb}` });
    for (const stmt of MINIMAL_SCHEMA.split(";").map((s) => s.trim()).filter(Boolean)) await c.execute(stmt);
    const res = await runCrashWorker("before-commit", "op-s19-crash-before", crashDb);
    const v = (await c.execute("SELECT sizing_risk_pct AS pct, version FROM risk_settings WHERE id = 1")).rows[0] as { pct: number; version: number };
    check("S19-C-10a SIGKILL before COMMIT: worker died by SIGKILL", res.signal === "SIGKILL", `signal=${res.signal}`);
    check("S19-C-10b SIGKILL before COMMIT: no mutation landed", v.pct === 5 && v.version === 1, `pct=${v.pct} version=${v.version}`);
    check("S19-C-10c SIGKILL before COMMIT: no intent landed", (await c.execute("SELECT COUNT(*) AS n FROM operation_intents")).rows[0] !== undefined && ((await c.execute("SELECT COUNT(*) AS n FROM operation_intents")).rows[0] as { n: number }).n === 0, "");
    check("S19-C-10d SIGKILL before COMMIT: no audit row landed", ((await c.execute("SELECT COUNT(*) AS n FROM audit_events")).rows[0] as { n: number }).n === 0, "");
  }
  {
    const crashDb = `${DIR}/crash-after.db`;
    const c = createClient({ url: `file:${crashDb}` });
    for (const stmt of MINIMAL_SCHEMA.split(";").map((s) => s.trim()).filter(Boolean)) await c.execute(stmt);
    const res = await runCrashWorker("after-commit", "op-s19-crash-after", crashDb);
    const v = (await c.execute("SELECT sizing_risk_pct AS pct, version FROM risk_settings WHERE id = 1")).rows[0] as { pct: number; version: number };
    const intent = (await c.execute("SELECT state FROM operation_intents WHERE operation_id = 'op-s19-crash-after'")).rows[0] as { state: string };
    check("S19-C-11a SIGKILL after COMMIT: worker died by SIGKILL", res.signal === "SIGKILL", `signal=${res.signal}`);
    check("S19-C-11b SIGKILL after COMMIT: mutation + audit durable", v.pct === 7.5 && v.version === 2 && ((await c.execute("SELECT COUNT(*) AS n FROM audit_events")).rows[0] as { n: number }).n === 1, `pct=${v.pct} version=${v.version}`);
    check("S19-C-11c SIGKILL after COMMIT: intent stays pending", intent.state === "pending", `state=${intent.state}`);
    const auth2 = new MockAuthority();
    const rec = await reconcilePendingIntents(c, {
      effectCheck: async () => true,
      authority: auth2,
    });
    check("S19-C-11d recovery after restart links the pending intent", rec.linked === 1, `linked=${rec.linked}`);
    check("S19-C-11e recovery after restart submits the event once", rec.resubmitted === 1 && auth2.events.size === 1, `resubmitted=${rec.resubmitted} authority=${auth2.events.size}`);
    const replay = await executeMutation(c, { ...versionedMutation(7.5), operationId: "op-s19-crash-after" });
    check("S19-C-11f replay after recovery returns the stored result", replay.ok === true && replay.replayed === true, `replayed=${replay.replayed}`);
  }

  /* ---- S19-C-12: intent-baseline refusals (REM-14) ---- */
  {
    const base = { riskPctPerTrade: 0.625, dailyLossCapPct: 3.75, maxDrawdownPct: 8.8, maxPositionUsd: 150, maxOpenPositions: 3, stopLossPct: 8, takeProfitPct: 20, autoKill: 1 };
    const applyMeme = async (after: typeof base, op: string, overrideReason?: string) =>
      executeRiskChange(client, {
        operationId: op,
        actor: "owner",
        caller: ownerCaller(),
        server: "meme",
        action: "meme_risk_settings_updated",
        entity: "meme_risk_settings",
        entityId: 1,
        before: base,
        after,
        overrideReason,
        apply: async (tx: RawClient) => {
          await tx.execute({ sql: "UPDATE meme_risk_settings SET risk_pct_per_trade = ?, daily_loss_cap_pct = ?, max_drawdown_pct = ?, max_position_usd = ?, max_open_positions = ?, stop_loss_pct = ?, take_profit_pct = ?, auto_kill = ?, updated_at = ? WHERE id = 1", args: [after.riskPctPerTrade, after.dailyLossCapPct, after.maxDrawdownPct, after.maxPositionUsd, after.maxOpenPositions, after.stopLossPct, after.takeProfitPct, after.autoKill, Date.now()] });
        },
        effectCheck: async (tx: RawClient) => {
          const row = (await tx.execute("SELECT daily_loss_cap_pct, max_drawdown_pct FROM meme_risk_settings WHERE id = 1")).rows[0] as { daily_loss_cap_pct: number; max_drawdown_pct: number };
          return row.daily_loss_cap_pct === after.dailyLossCapPct && row.max_drawdown_pct === after.maxDrawdownPct;
        },
      });
    const auditBefore = await count("audit_events");
    const r1 = await applyMeme({ ...base, dailyLossCapPct: 10, maxDrawdownPct: 25 }, "op-s19-intent-1");
    const m1 = await memeRisk();
    check("S19-C-12a production values (10/25) refused without override", r1.ok === false && (r1.reason ?? "").includes("INTENT REFUSAL"), `ok=${r1.ok} reason=${(r1.reason ?? "").slice(0, 60)}`);
    check("S19-C-12b refused write lands no mutation", m1.daily_loss_cap_pct === 3.75 && m1.max_drawdown_pct === 8.8, `daily=${m1.daily_loss_cap_pct} dd=${m1.max_drawdown_pct}`);
    check("S19-C-12c refused write lands no audit row", (await count("audit_events")) === auditBefore, "");
    const r1b = await applyMeme({ ...base, dailyLossCapPct: 10, maxDrawdownPct: 25 }, "op-s19-intent-1");
    check("S19-C-12d replay of an intent refusal returns the stored refusal", r1b.ok === false && r1b.replayed === true, `replayed=${r1b.replayed}`);
    const r2 = await applyMeme({ ...base, dailyLossCapPct: 10, maxDrawdownPct: 25 }, "op-s19-intent-2", "owner override for test: deliberate max-cap probe");
    const m2 = await memeRisk();
    check("S19-C-12e override with reason succeeds and is flagged", r2.ok === true && r2.intentOverride === true, `ok=${r2.ok} override=${r2.intentOverride}`);
    check("S19-C-12f override mutation lands", m2.daily_loss_cap_pct === 10 && m2.max_drawdown_pct === 25, `daily=${m2.daily_loss_cap_pct} dd=${m2.max_drawdown_pct}`);
    const auditRow = (await client.execute("SELECT after_json FROM audit_events ORDER BY seq DESC LIMIT 1")).rows[0] as { after_json: string };
    check("S19-C-12g override is recorded in the audit afterJson", auditRow.after_json.includes("_intentOverride"), "");
    // Boundary: exactly the baseline is allowed (inclusive bound).
    const r3 = await applyMeme({ ...base }, "op-s19-intent-3");
    check("S19-C-12h writing exactly the baseline is allowed", r3.ok === true && r3.intentOverride === false, `ok=${r3.ok}`);
    const m3 = await memeRisk();
    check("S19-C-12i baseline write restores the intended values", m3.daily_loss_cap_pct === 3.75 && m3.max_drawdown_pct === 8.8, `daily=${m3.daily_loss_cap_pct} dd=${m3.max_drawdown_pct}`);
    // Short override reason is not an override.
    const r4 = await applyMeme({ ...base, maxPositionUsd: 500 }, "op-s19-intent-4", "too short");
    check("S19-C-12j override reason under 10 chars is refused", r4.ok === false, `ok=${r4.ok}`);
  }

  /* ---- S19-C-13: drift detection ---- */
  // §27 red-team fix fixture note: the versioned-mutation checks
  // above moved risk_settings.sizing_risk_pct 5 -> 6; restore the
  // intent value (12.5, the baseline) so the drift checks below
  // measure the meme production values they were written for.
  await client.execute("UPDATE risk_settings SET sizing_risk_pct = 12.5 WHERE id = 1");
  {
    await client.execute("UPDATE meme_risk_settings SET daily_loss_cap_pct = 10, max_drawdown_pct = 25 WHERE id = 1");
    const drift = await checkRiskDrift(client);
    const daily = drift.entries.find((e) => e.server === "meme" && e.field === "dailyLossCapPct");
    const dd = drift.entries.find((e) => e.server === "meme" && e.field === "maxDrawdownPct");
    check("S19-C-13a drift detector flags the production values", drift.drifted === true && daily?.live === 10 && daily?.intended === 3.75 && dd?.live === 25 && dd?.intended === 8.8, `drifted=${drift.drifted}`);
    check("S19-C-13b drift detector reports baselines as proposed, not ratified", drift.baselines.find((b) => b.server === "meme")?.status === "proposed", "");
    await client.execute("UPDATE meme_risk_settings SET daily_loss_cap_pct = 3.75, max_drawdown_pct = 8.8 WHERE id = 1");
    const drift2 = await checkRiskDrift(client);
    check("S19-C-13c drift detector clears once values match intent", drift2.drifted === false, `drifted=${drift2.drifted}`);
  }

  /* ---- S19-C-14: audit hash chain verifies under the shared formula ---- */
  {
    const rows = (await client.execute("SELECT seq, prev_hash, hash, actor, action, entity, entity_id, before_json, after_json FROM audit_events ORDER BY seq")).rows as Record<string, unknown>[];
    let prev = "";
    let okChain = rows.length > 0;
    for (const r of rows) {
      if (r.prev_hash !== prev) okChain = false;
      const h = sha256Hex(`${r.prev_hash}|${r.seq}|${r.actor}|${r.action}|${r.entity}|${r.entity_id ?? ""}|${r.before_json}|${r.after_json}`);
      if (h !== r.hash) okChain = false;
      prev = r.hash as string;
    }
    check("S19-C-14a audit hash chain recomputes under the shared formula", okChain, `rows=${rows.length}`);
    const baseline = await readRiskIntentBaseline(client, "meme");
    check("S19-C-14b intent baseline reads back as proposed", baseline?.status === "proposed" && baseline?.dailyLossCapPct === 3.75, `status=${baseline?.status}`);
  }
}

async function handlerPart() {
  /* ---- S19-C-15: real handler integration (full migrations 0001–0028) ---- */
  const hClient = createClient({ url: `file:${HANDLER_DB_PATH}` });
  const hDb = drizzle(hClient, { schema });
  const migDir = "drizzle/";
  const files = readdirSync(migDir).filter((f) => f.endsWith(".sql")).sort();
  for (const f of files) {
    const sqlText = readFileSync(migDir + f, "utf8");
    const stmts = sqlText
      .split("--> statement-breakpoint")
      .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
      .filter(Boolean);
    for (const s of stmts) await hClient.execute(s);
  }
  // §25 merge: 31 migration files (0001–0031; the authority branch
  // added 0031). Stale-count pin updated following the §19 precedent,
  // as the authority worker did for 17C-00/16F-00.
  // §27 merge: 33 migration files (0001–0033; 0032 authority genesis
  // + 0033 reconcile quarantine). Same pattern.
  check("S19-C-15a handler DB applies all migrations incl. 0033", files.length === 33, `files=${files.length}`);
  const hasIntents = ((await hClient.execute("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name='operation_intents'")).rows[0] as { n: number }).n === 1;
  const hasBaseline = ((await hClient.execute("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name='risk_intent_baseline'")).rows[0] as { n: number }).n === 1;
  check("S19-C-15b migration 0028 tables exist", hasIntents && hasBaseline, "");
  const baselineRows = (await hClient.execute("SELECT server, status FROM risk_intent_baseline ORDER BY server")).rows as { server: string; status: string }[];
  check("S19-C-15c baselines seeded as proposed", baselineRows.length === 2 && baselineRows.every((r) => r.status === "proposed"), JSON.stringify(baselineRows));

  await hClient.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
  await hClient.execute("INSERT INTO meme_account (id, balance, starting_balance, updated_at) VALUES (1, 1000, 1000, unixepoch('now')*1000)");
  await hClient.execute("INSERT INTO risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  await hClient.execute("INSERT INTO meme_risk_settings (id, risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd, updated_at) VALUES (1, 0.625, 3.75, 8.8, 150, unixepoch('now')*1000)");

  const ownerCtx = {
    db: () => hDb as never,
    invalidateQueries: () => {},
    viewer: { source: "local", isOwner: true },
    agent: { spawnTask: async () => ({ ok: false }) },
  } as never;

  const memeArgs = {
    riskPctPerTrade: 0.625, dailyLossCapPct: 3.75, maxDrawdownPct: 8.8, maxPositionUsd: 150,
    maxOpenPositions: 3, stopLossPct: 8, takeProfitPct: 20, autoKill: true,
  };
  // 15d: within-intent handler write succeeds; intent + audit + log all land.
  const auditBefore = ((await hClient.execute("SELECT COUNT(*) AS n FROM audit_events")).rows[0] as { n: number }).n;
  const logBefore = ((await hClient.execute("SELECT COUNT(*) AS n FROM logs")).rows[0] as { n: number }).n;
  const res1 = await (Actions.updateMemeRiskSettings.handler as (c: never, a: never) => Promise<unknown>)(ownerCtx, { ...memeArgs, operationId: "op-s19-handler-1" });
  check("S19-C-15d handler within-intent write succeeds", (res1 as { ok: boolean }).ok === true, "");
  const intent1 = (await hClient.execute("SELECT state FROM operation_intents WHERE operation_id = 'op-s19-handler-1'")).rows[0] as { state: string } | undefined;
  check("S19-C-15e handler write records a committed intent", intent1?.state === "committed", `state=${intent1?.state}`);
  const auditAfter = ((await hClient.execute("SELECT COUNT(*) AS n FROM audit_events")).rows[0] as { n: number }).n;
  check("S19-C-15f handler write records one audit row", auditAfter === auditBefore + 1, `before=${auditBefore} after=${auditAfter}`);
  const logAfter = ((await hClient.execute("SELECT COUNT(*) AS n FROM logs")).rows[0] as { n: number }).n;
  check("S19-C-15g handler write records a terminal log row (REM-14 limb)", logAfter === logBefore + 1, `before=${logBefore} after=${logAfter}`);
  // 15h: duplicate operation id replays without a second audit row or log row.
  const res2 = await (Actions.updateMemeRiskSettings.handler as (c: never, a: never) => Promise<unknown>)(ownerCtx, { ...memeArgs, operationId: "op-s19-handler-1" });
  const auditAfter2 = ((await hClient.execute("SELECT COUNT(*) AS n FROM audit_events")).rows[0] as { n: number }).n;
  check("S19-C-15h handler duplicate operation id replays", (res2 as { ok: boolean }).ok === true && auditAfter2 === auditAfter, `audit=${auditAfter2}`);
  // 15i: production values refused without override.
  let refused = false;
  try {
    await (Actions.updateMemeRiskSettings.handler as (c: never, a: never) => Promise<unknown>)(ownerCtx, { ...memeArgs, dailyLossCapPct: 10, maxDrawdownPct: 25, operationId: "op-s19-handler-2" });
  } catch (e) {
    refused = (e as Error).message.includes("INTENT REFUSAL");
  }
  const liveRow = (await hClient.execute("SELECT daily_loss_cap_pct, max_drawdown_pct FROM meme_risk_settings WHERE id = 1")).rows[0] as { daily_loss_cap_pct: number; max_drawdown_pct: number };
  check("S19-C-15i handler refuses production values without override", refused && liveRow.daily_loss_cap_pct === 3.75 && liveRow.max_drawdown_pct === 8.8, `refused=${refused} daily=${liveRow.daily_loss_cap_pct}`);
  // 15j: same values succeed WITH an override reason, and the log says so.
  const res3 = await (Actions.updateMemeRiskSettings.handler as (c: never, a: never) => Promise<unknown>)(ownerCtx, { ...memeArgs, dailyLossCapPct: 10, maxDrawdownPct: 25, operationId: "op-s19-handler-3", overrideReason: "handler test override: deliberate max-cap probe" });
  const liveRow2 = (await hClient.execute("SELECT daily_loss_cap_pct, max_drawdown_pct FROM meme_risk_settings WHERE id = 1")).rows[0] as { daily_loss_cap_pct: number; max_drawdown_pct: number };
  const lastLog = (await hClient.execute("SELECT message FROM logs ORDER BY id DESC LIMIT 1")).rows[0] as { message: string };
  check("S19-C-15j handler override succeeds and is logged as INTENT OVERRIDE", (res3 as { ok: boolean }).ok === true && liveRow2.daily_loss_cap_pct === 10 && lastLog.message.includes("INTENT OVERRIDE"), `daily=${liveRow2.daily_loss_cap_pct}`);
  // 15k: anonymous caller is still refused (owner gate first).
  const anonCtx = { db: () => hDb as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: false }) } } as never;
  let anonRefused = false;
  try {
    await (Actions.updateMemeRiskSettings.handler as (c: never, a: never) => Promise<unknown>)(anonCtx, { ...memeArgs, operationId: "op-s19-handler-4" });
  } catch {
    anonRefused = true;
  }
  check("S19-C-15k handler still refuses anonymous callers", anonRefused, "");
  // 15l: drift action reports the override state (detection, not repair).
  const drift = await (Actions.getRiskDrift.handler as (c: never, a: never) => Promise<{ drifted: boolean; entries: unknown[] }>)(ownerCtx, {});
  check("S19-C-15l getRiskDrift reports drift after the override write", drift.drifted === true, `drifted=${drift.drifted}`);
}

await main();
await handlerPart();

const failed = results.filter((r) => !r.pass);
console.log(`\n${results.length - failed.length}/${results.length} PASS`);
if (failed.length > 0) {
  console.log(`FAILURES: ${failed.map((f) => f.id).join(", ")}`);
  process.exit(1);
}
