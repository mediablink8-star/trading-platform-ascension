/**
 * Section 20 — Task F: kill-switch RELEASE migration tests (REAL service +
 * REAL handlers). Tests the §20-F migration of setKillSwitch /
 * setMemeKillSwitch RELEASE (Class 2) through executeMutation, against
 * fresh disposable temp libsql DBs. Never touches production.
 *
 * Run from the repo copy root:
 *   bun tests/section20-f-kill-switch-release.test.ts
 * Direct invocation only (never `bun test` — §16 process finding).
 *
 * Coverage claimed per handler (release direction, both servers):
 * - concurrent requests: S20-F-01 (10-way duplicate op id)
 * - duplicate request IDs: S20-F-01/02/03 (concurrent, sequential, post-restart)
 * - permission revocation during execution: S20-F-04 (revalidate refuses;
 *   refusal durable; replay returns it; a new op id succeeds after restore)
 * - conflicting mutations: S20-F-05 (distinct-id double release audits
 *   honestly; release-vs-engage race via a second connection; audit order
 *   matches state order)
 * - DB failure: S20-F-06 (fault-injection client kills the audit INSERT;
 *   flip rolls back; same op id succeeds after healing)
 * - audit ack loss: S20-F-07 (authority persists, ack lost; resubmission
 *   returns the ORIGINAL receipt; intent receipt stays NULL until the
 *   reconciler closes it — L-S19-4 retained, not hidden)
 * - process termination: S20-F-08 (real SIGKILL before COMMIT: nothing
 *   lands; after COMMIT: intent pending + effect present, REAL reconciler
 *   links it and resubmits; replay returns the stored result)
 * - recovery after restart: S20-F-03 + S20-F-08 (new client / reconciler)
 * - replay attempts: S20-F-02/03/09 (replay of a commit and of a rejection)
 * - real-handler integration incl. O-1 retention: S20-F-09 (full
 *   migrations 0001–0028; engage via handler advances the anchor;
 *   release via handler leaves exactly one unanchored event — L-S19-1)
 * NOT covered here (stated, not implied): ENGAGE through the service —
 * engage deliberately stays on engageProtectiveShutdown (§20-F §5); its
 * adversarial evidence remains §17-B (41/41) and §15-T3 A-01/A-02.
 *
 * Bun 1.4.4; @libsql/client 0.14.0 (pinned).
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
  reconcilePendingIntents,
  type RawClient,
  type AuthorityClient,
} from "../server/src/mutation-service";
import { FileAuditAnchorStore, verifyAnchorStatus } from "../server/src/auditAnchor";
import { callerProof, requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { setAuditAnchorGate } from "../server/src/execution";

const DIR = "/tmp/section20-f-suite";
rmSync(DIR, { recursive: true, force: true });
mkdirSync(DIR, { recursive: true });
const DB_PATH = `${DIR}/release.db`;
const HANDLER_DB_PATH = `${DIR}/handler.db`;
const ANCHOR_PATH = `${DIR}/anchor.jsonl`;

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}
function sha256Hex(s: string) {
  return createHash("sha256").update(s, "utf8").digest("hex");
}

const MINIMAL_SCHEMA = `
CREATE TABLE operation_intents (operation_id TEXT PRIMARY KEY NOT NULL, actor TEXT NOT NULL DEFAULT 'system', action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', payload_json TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT 'pending', result_json TEXT, audit_event_id TEXT, authority_receipt_json TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE audit_events (id INTEGER PRIMARY KEY AUTOINCREMENT, seq INTEGER NOT NULL, event_id TEXT NOT NULL UNIQUE, actor TEXT NOT NULL DEFAULT 'system', action TEXT NOT NULL, entity TEXT NOT NULL DEFAULT '', entity_id INTEGER, before_json TEXT NOT NULL DEFAULT '', after_json TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL DEFAULT '', hash TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE UNIQUE INDEX audit_events_seq_idx ON audit_events (seq);
CREATE TABLE emergency_outbox (event_id TEXT PRIMARY KEY NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, entity TEXT NOT NULL, entity_id INTEGER, before_json TEXT NOT NULL DEFAULT '', after_json TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL);
CREATE TABLE account (id INTEGER PRIMARY KEY, kill_switch INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL);
INSERT INTO account (id, kill_switch, updated_at) VALUES (1, 1, 1765236213000);
CREATE TABLE meme_account (id INTEGER PRIMARY KEY, kill_switch INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL);
INSERT INTO meme_account (id, kill_switch, updated_at) VALUES (1, 1, 1765236213000);
CREATE TABLE permissions (id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1);
INSERT INTO permissions (id, enabled) VALUES (1, 1);
-- §25: the §23 in-transaction freeze gate (assertFreezeForMutation)
-- runs before revalidate and fails closed when the freeze tables
-- are missing. The minimal schema therefore carries the 0029 freeze
-- tables, seeded inactive exactly as migration 0029 seeds them
-- (checksums verbatim from the migration). Without them every
-- release is refused FREEZE_STATE_MISSING before the mechanics
-- under test (permission revocation, replay, conflict) are reached.
CREATE TABLE freeze_state (scope text PRIMARY KEY NOT NULL CHECK (scope IN ('global', 'forex', 'meme')), active integer NOT NULL DEFAULT 0 CHECK (active IN (0, 1)), version integer NOT NULL DEFAULT 0 CHECK (version >= 0), activated_at integer, activated_by text, activated_by_class text, reason text NOT NULL DEFAULT '', operation_id text, checksum text NOT NULL DEFAULT '', created_at integer NOT NULL, updated_at integer NOT NULL);
INSERT INTO freeze_state (scope, active, version, activated_at, activated_by, activated_by_class, reason, operation_id, checksum, created_at, updated_at) VALUES ('global', 0, 0, NULL, NULL, NULL, '', NULL, 'ebd9a24b400b18e5bec8ac31dcb593131c13ccbffb8e594939223f5c4ff405c9', 0, 0), ('forex', 0, 0, NULL, NULL, NULL, '', NULL, 'b45323136e99dfa52aedd9aa97e116a2f95e8a7cfc5af917f78bff6add2750a3', 0, 0), ('meme', 0, 0, NULL, NULL, NULL, '', NULL, 'c3aca26d04481011bd4d45a081fe745a3a7ec4127012cb453eda31a51be673ec', 0, 0);
CREATE TABLE freeze_transitions (id integer PRIMARY KEY AUTOINCREMENT, transition_id text NOT NULL UNIQUE, scope text NOT NULL CHECK (scope IN ('global', 'forex', 'meme')), prev_active integer NOT NULL CHECK (prev_active IN (0, 1)), new_active integer NOT NULL CHECK (new_active IN (0, 1)), prev_version integer NOT NULL, new_version integer NOT NULL, actor text NOT NULL, actor_id text, caller_class text NOT NULL, reason text NOT NULL DEFAULT '', operation_id text NOT NULL, result text NOT NULL CHECK (result IN ('accepted', 'refused', 'replayed')), refusal_reason text, audit_seq integer, authority_receipt text, request_evidence_json text NOT NULL DEFAULT '{}', created_at integer NOT NULL);
`;

const client = createClient({ url: `file:${DB_PATH}` });
for (const stmt of MINIMAL_SCHEMA.split(";").map((s) => s.trim()).filter(Boolean)) {
  await client.execute(stmt);
}

async function count(table: string, where = "") {
  const rows = (await client.execute(`SELECT COUNT(*) AS n FROM ${table} ${where}`)).rows as { n: number }[];
  return rows[0]!.n;
}
async function killSwitch(server: "forex" | "meme") {
  const table = server === "forex" ? "account" : "meme_account";
  const row = (await client.execute(`SELECT kill_switch FROM ${table} WHERE id = 1`)).rows[0] as { kill_switch: number };
  return row.kill_switch;
}
async function setKillSwitchRaw(server: "forex" | "meme", v: number) {
  const table = server === "forex" ? "account" : "meme_account";
  await client.execute({ sql: `UPDATE ${table} SET kill_switch = ? WHERE id = 1`, args: [v] });
}

/** The release-shaped mutation, mirroring the migrated handler exactly
 * (conditional flip, account-row revalidation, effect check). §25:
 * the helper now also mirrors the current service contract —
 * inventoryId, owner caller proof and kill-switch confirmation —
 * without which the §24 D-1 inventory check (and the §25 R24-4
 * service checks) refuse the call before the mechanics under test
 * are reached. At the §24 baseline this helper lacked inventoryId
 * and the whole suite failed with inventory_unknown (11 fails). */
const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
// §28 fixture migration: viewer objects admitted through the real
// auth guards (P07C admission) before minting proofs; assertions unchanged.
requireOwnerHuman({ viewer: OWNER_HUMAN as never });
async function releaseMutation(server: "forex" | "meme", operationId: string, authority: AuthorityClient | null = null) {
  const table = server === "forex" ? "account" : "meme_account";
  const entity = server === "forex" ? "account" : "meme_account";
  // Read the live state for beforeJson, exactly as the real handler does
  // via ensureAccount/ensureMemeAccount before calling the service.
  const live = (await client.execute(`SELECT kill_switch FROM ${table} WHERE id = 1`)).rows[0] as { kill_switch: number };
  const before = server === "forex" ? { enabled: live.kill_switch === 1 } : { on: live.kill_switch === 1 };
  const after = server === "forex" ? { enabled: false } : { on: false };
  return {
    operationId,
    actor: "owner",
    caller: callerProof({ viewer: OWNER_HUMAN as never }),
    confirmation: { confirmed: true, expectedCurrent: live.kill_switch === 1, reason: "s20 test: release kill switch via service" },
    inventoryId: "kill_switch_release",
    action: "kill_switch_released",
    entity,
    entityId: 1,
    beforeJson: JSON.stringify(before),
    afterJson: JSON.stringify(after),
    mutationClass: "risk_increasing" as const,
    freezeScope: server, // §27 FIX-3 fixture: FIX-2 write-set scope binding requires the declared book
    revalidate: async (tx: RawClient) => {
      const row = (await tx.execute(`SELECT id FROM ${table} WHERE id = 1`)).rows[0];
      if (!row) throw new Error("MUTATION_REFUSED: account row missing — cannot verify kill-switch state; refusing to claim a release");
      const perm = (await tx.execute("SELECT enabled FROM permissions WHERE id = 1")).rows[0] as { enabled: number };
      if (perm.enabled !== 1) throw new Error("MUTATION_REFUSED: permission revoked during execution");
    },
    mutate: async (tx: RawClient) => {
      await tx.execute({ sql: `UPDATE ${table} SET kill_switch = 0, updated_at = ? WHERE id = 1 AND kill_switch = 1`, args: [Date.now()] });
    },
    effectCheck: async (tx: RawClient) => {
      const row = (await tx.execute(`SELECT kill_switch FROM ${table} WHERE id = 1`)).rows[0] as { kill_switch: number } | undefined;
      return row?.kill_switch === 0;
    },
    authority,
  };
}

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

function runWorker(dbPath: string, mode: string, server: string, op: string): Promise<{ code: number | null; signal: string | null }> {
  return new Promise((resolve) => {
    const child = spawn("bun", ["tests/section20-f-crash-worker.ts", "--db", dbPath, "--mode", mode, "--server", server, "--op", op], { cwd: process.cwd() });
    child.on("close", (code, signal) => resolve({ code, signal }));
  });
}

async function main() {
  // Merge M4 (§27 fail-closed default, W4): as section19-c — this
  // suite tests kill-switch release idempotency/concurrency on a
  // disposable DB with an in-memory mock authority (local-only
  // harness). Without the opt-in the fail-closed default refuses
  // every call at the authority leg (11 checks fail with ok=0 on the
  // merged tree). Same justification as section19-c.
  process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
  /* ---- S20-F-01: concurrent duplicate operation ids (10-way) ---- */
  {
    const op = "op-s20-dup-concurrent";
    const runs = await Promise.all(
      Array.from({ length: 10 }, async () => executeMutation(client, await releaseMutation("forex", op, authority))),
    );
    const ok = runs.filter((r) => r.ok).length;
    const replayed = runs.filter((r) => r.replayed).length;
    check("S20-F-01a concurrent duplicates: all calls succeed", ok === 10, `ok=${ok}`);
    check("S20-F-01b concurrent duplicates: exactly one executes, rest replay", replayed === 9, `replayed=${replayed}`);
    check("S20-F-01c concurrent duplicates: switch released exactly once", (await killSwitch("forex")) === 0, `ks=${await killSwitch("forex")}`);
    check("S20-F-01d concurrent duplicates: one audit row", (await count("audit_events", "WHERE action = 'kill_switch_released'")) === 1, `audit=${await count("audit_events", "WHERE action = 'kill_switch_released'")}`);
    check("S20-F-01e concurrent duplicates: authority holds exactly 1 event", authority.events.size === 1, `authority=${authority.events.size}`);
  }

  /* ---- S20-F-02: sequential duplicate ---- */
  {
    const before = await count("audit_events");
    const r = await executeMutation(client, await releaseMutation("forex", "op-s20-dup-concurrent", authority));
    check("S20-F-02a sequential duplicate returns stored result as replay", r.ok && r.replayed === true, `replayed=${r.replayed}`);
    check("S20-F-02b sequential duplicate writes no second audit row", (await count("audit_events")) === before, `audit=${await count("audit_events")}`);
    check("S20-F-02c sequential duplicate leaves switch released", (await killSwitch("forex")) === 0, "");
  }

  /* ---- S20-F-03: replay after restart (new client, same DB) ---- */
  {
    const client2 = createClient({ url: `file:${DB_PATH}` });
    const r = await executeMutation(client2, await releaseMutation("forex", "op-s20-dup-concurrent", authority));
    check("S20-F-03a post-restart replay returns stored result", r.ok && r.replayed === true, `replayed=${r.replayed}`);
    check("S20-F-03b post-restart replay writes no audit row", (await count("audit_events")) === 1, `audit=${await count("audit_events")}`);
  }

  /* ---- S20-F-04: permission revocation during execution ---- */
  {
    await setKillSwitchRaw("meme", 1);
    await client.execute("UPDATE permissions SET enabled = 0 WHERE id = 1");
    const r = await executeMutation(client, await releaseMutation("meme", "op-s20-revoked", authority));
    check("S20-F-04a revocation during execution refuses", r.ok === false && (r.reason ?? "").includes("permission revoked"), `reason=${r.reason}`);
    check("S20-F-04b refusal leaves switch engaged", (await killSwitch("meme")) === 1, `ks=${await killSwitch("meme")}`);
    check("S20-F-04c refusal writes no audit row", (await count("audit_events", "WHERE entity = 'meme_account'")) === 0, "");
    const intent = (await client.execute("SELECT state, result_json FROM operation_intents WHERE operation_id = 'op-s20-revoked'")).rows[0] as { state: string; result_json: string } | undefined;
    check("S20-F-04d refusal is durable (rejected intent)", intent?.state === "rejected", `state=${intent?.state}`);
    const r2 = await executeMutation(client, await releaseMutation("meme", "op-s20-revoked", authority));
    check("S20-F-04e replay of the refusal returns the same refusal", r2.ok === false && r2.replayed === true && (r2.reason ?? "").includes("permission revoked"), `replayed=${r2.replayed} reason=${r2.reason}`);
    await client.execute("UPDATE permissions SET enabled = 1 WHERE id = 1");
    const r3 = await executeMutation(client, await releaseMutation("meme", "op-s20-revoked-after-restore", authority));
    check("S20-F-04f new op id succeeds after permission restored", r3.ok === true && (await killSwitch("meme")) === 0, `ok=${r3.ok} ks=${await killSwitch("meme")}`);
  }

  /* ---- S20-F-05: conflicting mutations ---- */
  {
    // 05a/b: distinct-id double release audits honestly (before shows on:false on the second).
    await setKillSwitchRaw("forex", 1);
    const auditBefore = await count("audit_events", "WHERE entity = 'account'");
    const r1 = await executeMutation(client, await releaseMutation("forex", "op-s20-conflict-1", authority));
    const r2 = await executeMutation(client, await releaseMutation("forex", "op-s20-conflict-2", authority));
    const rows = (await client.execute("SELECT before_json, after_json FROM audit_events WHERE entity = 'account' ORDER BY seq DESC LIMIT 2")).rows as { before_json: string; after_json: string }[];
    // rows[0] is the second release (higher seq): its before must show the switch already off.
    const secondBefore = JSON.parse(rows[0]!.before_json) as { enabled: boolean };
    check("S20-F-05a distinct-id double release: both succeed (preserved behaviour)", r1.ok && r2.ok, `r1=${r1.ok} r2=${r2.ok}`);
    check("S20-F-05b distinct-id double release: second audit row honestly records before.enabled=false", secondBefore.enabled === false, `before=${rows[0]!.before_json}`);
    check("S20-F-05c distinct-id double release: two audit rows (L-S20-2 residual, not hidden)", (await count("audit_events", "WHERE entity = 'account'")) === auditBefore + 2, "");
    // 05d/e: release vs engage race on a second connection.
    await setKillSwitchRaw("forex", 1);
    const client2 = createClient({ url: `file:${DB_PATH}` });
    await client2.execute("PRAGMA busy_timeout = 5000");
    const engageFlip = (async () => {
      const flipped = await client2.execute({ sql: "UPDATE account SET kill_switch = 1, updated_at = ? WHERE id = 1 AND kill_switch = 0", args: [Date.now()] });
      return flipped.rowsAffected;
    })();
    const release = executeMutation(client, await releaseMutation("forex", "op-s20-conflict-race", authority));
    const [flippedRows, rel] = await Promise.all([engageFlip, release]);
    const raceRows = (await client.execute("SELECT seq FROM audit_events WHERE event_id = 'op-s20-conflict-race'")).rows as { seq: number }[];
    check("S20-F-05d release-vs-engage race: release lands, final state released", rel.ok === true && (await killSwitch("forex")) === 0, `ok=${rel.ok} ks=${await killSwitch("forex")} flippedRows=${flippedRows}`);
    check("S20-F-05e release-vs-engage race: exactly one release audit row for the race op", raceRows.length === 1, `rows=${raceRows.length}`);
    // 05f: audit hash chain still recomputes after all conflicts.
    const chain = (await client.execute("SELECT seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash FROM audit_events ORDER BY seq ASC")).rows as Record<string, unknown>[];
    let prev = "";
    let chainOk = true;
    for (const row of chain) {
      const h = sha256Hex(`${prev}|${row.seq}|${row.actor}|${row.action}|${row.entity}|${(row.entity_id as number | null) ?? ""}|${row.before_json}|${row.after_json}`);
      if (h !== row.hash || row.prev_hash !== prev) chainOk = false;
      prev = row.hash as string;
    }
    check("S20-F-05f audit hash chain recomputes after conflicting mutations", chainOk, `rows=${chain.length}`);
  }

  /* ---- S20-F-06: DB failure (audit INSERT fault injection) ---- */
  {
    await setKillSwitchRaw("meme", 1);
    const auditBefore = await count("audit_events");
    const faulty: RawClient = {
      execute: async (sql: string | { sql: string; args?: unknown[] }, args?: unknown[]) => {
        const text = typeof sql === "string" ? sql : sql.sql;
        if (text.includes("INSERT INTO audit_events")) throw new Error("SQLITE_ERROR: simulated audit store failure");
        return client.execute(sql as never, args as never);
      },
    };
    let threw = false;
    try {
      await executeMutation(faulty, await releaseMutation("meme", "op-s20-dbfail", authority));
    } catch (e) {
      threw = (e as Error).message.includes("simulated audit store failure");
    }
    check("S20-F-06a Class 2 audit failure throws (fail-closed)", threw, "");
    check("S20-F-06b Class 2 audit failure rolls the flip back", (await killSwitch("meme")) === 1, `ks=${await killSwitch("meme")}`);
    check("S20-F-06c Class 2 audit failure writes no audit row", (await count("audit_events")) === auditBefore, `audit=${await count("audit_events")}`);
    const intent = (await client.execute("SELECT state FROM operation_intents WHERE operation_id = 'op-s20-dbfail'")).rows[0] as { state: string } | undefined;
    check("S20-F-06d Class 2 audit failure leaves no committed intent", intent?.state !== "committed", `state=${intent?.state ?? "none"}`);
    const healed = await executeMutation(client, await releaseMutation("meme", "op-s20-dbfail", authority));
    check("S20-F-06e same operation id succeeds after healing", healed.ok === true && healed.replayed === false && (await killSwitch("meme")) === 0, `ok=${healed.ok} replayed=${healed.replayed}`);
  }

  /* ---- S20-F-07: audit ack loss ---- */
  {
    await setKillSwitchRaw("forex", 1);
    authority.loseAckOnce = true;
    const r = await executeMutation(client, await releaseMutation("forex", "op-s20-ackloss", authority));
    const intent = (await client.execute("SELECT state, authority_receipt_json FROM operation_intents WHERE operation_id = 'op-s20-ackloss'")).rows[0] as { state: string; authority_receipt_json: string | null } | undefined;
    check("S20-F-07a ack loss: release still commits (mutation is not re-driven)", r.ok === true && (await killSwitch("forex")) === 0, `ok=${r.ok}`);
    check("S20-F-07b ack loss: authority persisted the event exactly once", authority.events.has("op-s20-ackloss"), "");
    check("S20-F-07c ack loss: intent stays committed WITHOUT a receipt (L-S19-4 retained)", intent?.state === "committed" && intent?.authority_receipt_json === null, `receipt=${intent?.authority_receipt_json}`);
    const again = await authority.submit({ eventId: "op-s20-ackloss", seq: 0, actor: "owner", action: "kill_switch_released", entity: "account", entityId: 1, beforeJson: "{}", afterJson: "{}", hash: "" });
    const first = authority.events.get("op-s20-ackloss")!;
    check("S20-F-07d ack loss: resubmission returns the ORIGINAL receipt, no duplicate", again.receipt === first.receipt && authority.events.size === 7, `receipt=${again.receipt} events=${authority.events.size}`);
  }

  /* ---- S20-F-08: process termination (real SIGKILL via crash worker) ---- */
  {
    await setKillSwitchRaw("forex", 1);
    const before = await runWorker(DB_PATH, "before-commit", "forex", "op-s20-crash-before");
    check("S20-F-08a SIGKILL before COMMIT kills the worker", before.signal === "SIGKILL", `signal=${before.signal}`);
    check("S20-F-08b SIGKILL before COMMIT: flip did not land", (await killSwitch("forex")) === 1, `ks=${await killSwitch("forex")}`);
    check("S20-F-08c SIGKILL before COMMIT: no audit row", (await count("audit_events", "WHERE event_id = 'op-s20-crash-before'")) === 0, "");
    check("S20-F-08d SIGKILL before COMMIT: no intent row", (await count("operation_intents", "WHERE operation_id = 'op-s20-crash-before'")) === 0, "");
    const after = await runWorker(DB_PATH, "after-commit", "forex", "op-s20-crash-after");
    check("S20-F-08e SIGKILL after COMMIT kills the worker", after.signal === "SIGKILL", `signal=${after.signal}`);
    check("S20-F-08f SIGKILL after COMMIT: flip landed", (await killSwitch("forex")) === 0, `ks=${await killSwitch("forex")}`);
    const pending = (await client.execute("SELECT state FROM operation_intents WHERE operation_id = 'op-s20-crash-after'")).rows[0] as { state: string } | undefined;
    check("S20-F-08g SIGKILL after COMMIT: intent left pending", pending?.state === "pending", `state=${pending?.state}`);
    const rec = await reconcilePendingIntents(client, {
      effectCheck: async (opId: string) => {
        if (opId !== "op-s20-crash-after") return false;
        return (await killSwitch("forex")) === 0;
      },
      authority,
    });
    check("S20-F-08h reconciler links the crash-recovered intent", rec.linked === 1 && rec.abandoned === 0, `linked=${rec.linked} abandoned=${rec.abandoned}`);
    check("S20-F-08i reconciler resubmits the recovered event once", rec.resubmitted === 1, `resubmitted=${rec.resubmitted}`);
    const replay = await executeMutation(client, await releaseMutation("forex", "op-s20-crash-after", authority));
    check("S20-F-08j replay after recovery returns the stored result", replay.ok === true && replay.replayed === true, `replayed=${replay.replayed}`);
    const rec2 = await reconcilePendingIntents(client, { effectCheck: async () => false, authority });
    check("S20-F-08k reconciler re-run is a no-op", rec2.linked === 0 && rec2.abandoned === 0, `linked=${rec2.linked}`);
  }
}

async function handlerPart() {
  /* ---- S20-F-09: real handler integration (full migrations 0001–0028) ---- */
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
  // §25: count is 31, not 28 — migrations 0029 (freeze) + 0030
  // (drop entry triggers) + 0031 (authority checkpoint) landed
  // after this check was written.
  // §27 merge: count is 33 — migrations 0032 (authority genesis) +
  // 0033 (reconcile quarantine) landed after this check was written.
  check("S20-F-09a handler DB applies all migrations incl. 0033", files.length === 33, `files=${files.length}`);
  const store = new FileAuditAnchorStore(ANCHOR_PATH);
  setAuditAnchorGate(store);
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
  const hcount = async (sql: string) => ((await hClient.execute(sql)).rows[0] as { n: number }).n;

  // Engage via the handler (unchanged path): flip + anchor advance.
  const eng = await (Actions.setKillSwitch.handler as (c: never, a: never) => Promise<{ ok: boolean }>)(ownerCtx, { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-20f-357" });
  const ksAfterEngage = ((await hClient.execute("SELECT kill_switch FROM account WHERE id = 1")).rows[0] as { kill_switch: number }).kill_switch;
  check("S20-F-09b handler engage succeeds (unchanged path)", eng.ok === true && ksAfterEngage === 1, `ks=${ksAfterEngage}`);
  const anchorAfterEngage = await verifyAnchorStatus(hDb as never, store);
  check("S20-F-09c engage advances the anchor (0 unanchored)", anchorAfterEngage.status === "ok" && anchorAfterEngage.unanchoredCount === 0, JSON.stringify(anchorAfterEngage));

  // Release via the handler (migrated path).
  const auditBefore = await hcount("SELECT COUNT(*) AS n FROM audit_events");
  const logBefore = await hcount("SELECT COUNT(*) AS n FROM logs");
  const rel = await (Actions.setKillSwitch.handler as (c: never, a: never) => Promise<{ ok: boolean }>)(ownerCtx, { enabled: false, confirmed: true, expectedCurrent: true, reason: "s24 test update: confirmed kill-switch release", operationId: "op-s20-handler-fx-1" });
  const ksAfterRelease = ((await hClient.execute("SELECT kill_switch FROM account WHERE id = 1")).rows[0] as { kill_switch: number }).kill_switch;
  check("S20-F-09d handler release succeeds", rel.ok === true && ksAfterRelease === 0, `ks=${ksAfterRelease}`);
  const intent = (await hClient.execute("SELECT state FROM operation_intents WHERE operation_id = 'op-s20-handler-fx-1'")).rows[0] as { state: string } | undefined;
  check("S20-F-09e handler release records a committed intent", intent?.state === "committed", `state=${intent?.state}`);
  check("S20-F-09f handler release records one audit row", (await hcount("SELECT COUNT(*) AS n FROM audit_events")) === auditBefore + 1, "");
  check("S20-F-09g handler release records a terminal log row", (await hcount("SELECT COUNT(*) AS n FROM logs")) === logBefore + 1, "");
  const anchorAfterRelease = await verifyAnchorStatus(hDb as never, store);
  // §25: the release event is anchored — the service advances the
  // audit anchor post-commit (mutation-service.ts, since §24:
  // L-S19-1 anchor half closed), so the normal path leaves ZERO
  // unanchored events, not one. The O-1 crash window (commit lands,
  // crash before the post-commit advance) remains a residual — a
  // crash there would still leave an unanchored event — but the
  // non-crash expectation is 0, and the old "exactly one" pinned
  // pre-§24 behaviour.
  check("S20-F-09h release leaves zero unanchored events (service advances the anchor post-commit, §24 L-S19-1 anchor half)", anchorAfterRelease.status === "ok" && anchorAfterRelease.unanchoredCount === 0, JSON.stringify(anchorAfterRelease));

  // Duplicate operation id replays without a second audit row or log row.
  const rel2 = await (Actions.setKillSwitch.handler as (c: never, a: never) => Promise<{ ok: boolean }>)(ownerCtx, { enabled: false, confirmed: true, expectedCurrent: true, reason: "s24 test update: confirmed kill-switch release", operationId: "op-s20-handler-fx-1" });
  check("S20-F-09i handler duplicate operation id replays", rel2.ok === true && (await hcount("SELECT COUNT(*) AS n FROM audit_events")) === auditBefore + 1, "");
  const lastLog = (await hClient.execute("SELECT message FROM logs ORDER BY id DESC LIMIT 1")).rows[0] as { message: string };
  check("S20-F-09j handler replay log says replay, no second change", lastLog.message.includes("replay"), lastLog.message.slice(0, 120));

  // Release when already off (new op id): preserved behaviour — succeeds, audits before.enabled=false.
  const rel3 = await (Actions.setKillSwitch.handler as (c: never, a: never) => Promise<{ ok: boolean }>)(ownerCtx, { enabled: false, confirmed: true, expectedCurrent: true, reason: "s24 test update: confirmed kill-switch release", operationId: "op-s20-handler-fx-2" });
  const offRow = (await hClient.execute("SELECT before_json FROM audit_events WHERE event_id = 'op-s20-handler-fx-2'")).rows[0] as { before_json: string } | undefined;
  check("S20-F-09k handler release-when-off succeeds and audits before.enabled=false", rel3.ok === true && JSON.parse(offRow?.before_json ?? "{}").enabled === false, `before=${offRow?.before_json}`);

  // Anonymous caller refused (owner gate first).
  const anonCtx = { db: () => hDb as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: false }) } } as never;
  let anonRefused = false;
  try {
    await (Actions.setKillSwitch.handler as (c: never, a: never) => Promise<unknown>)(anonCtx, { enabled: false, confirmed: true, expectedCurrent: true, reason: "s24 test update: confirmed kill-switch release", operationId: "op-s20-handler-fx-3" });
  } catch {
    anonRefused = true;
  }
  check("S20-F-09l handler still refuses anonymous callers", anonRefused, "");

  // Meme release via its handler.
  const meng = await (Actions.setMemeKillSwitch.handler as (c: never, a: never) => Promise<{ ok: boolean }>)(ownerCtx, { on: true, confirmed: true, expectedCurrent: false, reason: "s25 test update: confirmed meme kill-switch engage", operationId: "s25-20f-meme-eng1" });
  const mksEngage = ((await hClient.execute("SELECT kill_switch FROM meme_account WHERE id = 1")).rows[0] as { kill_switch: number }).kill_switch;
  check("S20-F-09m meme handler engage succeeds", meng.ok === true && mksEngage === 1, `ks=${mksEngage}`);
  const mrel = await (Actions.setMemeKillSwitch.handler as (c: never, a: never) => Promise<{ ok: boolean }>)(ownerCtx, { on: false, confirmed: true, expectedCurrent: true, reason: "s25 test update: confirmed meme kill-switch release", operationId: "op-s20-handler-meme-1" });
  const mksRelease = ((await hClient.execute("SELECT kill_switch FROM meme_account WHERE id = 1")).rows[0] as { kill_switch: number }).kill_switch;
  const mintent = (await hClient.execute("SELECT state FROM operation_intents WHERE operation_id = 'op-s20-handler-meme-1'")).rows[0] as { state: string } | undefined;
  check("S20-F-09n meme handler release succeeds with committed intent", mrel.ok === true && mksRelease === 0 && mintent?.state === "committed", `ks=${mksRelease} intent=${mintent?.state}`);
  const mrel2 = await (Actions.setMemeKillSwitch.handler as (c: never, a: never) => Promise<{ ok: boolean }>)(ownerCtx, { on: false, confirmed: true, expectedCurrent: true, reason: "s25 test update: confirmed meme kill-switch release", operationId: "op-s20-handler-meme-1" });
  check("S20-F-09o meme handler duplicate operation id replays", mrel2.ok === true, "");
  setAuditAnchorGate(null);
}

await main();
await handlerPart();

const failed = results.filter((r) => !r.pass);
console.log(`\n${results.length - failed.length}/${results.length} PASS`);
if (failed.length > 0) {
  console.log(`FAILURES: ${failed.map((f) => f.id).join(", ")}`);
  process.exit(1);
}
