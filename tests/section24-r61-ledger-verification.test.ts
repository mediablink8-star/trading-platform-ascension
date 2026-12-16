/**
 * Section 24 — Task R6-1: freeze ledger verification tests.
 *
 * Tests the §24 R6-1 fix in server/src/freeze.ts: the enforcement read
 * replays the full freeze_transitions ledger inside the same
 * transaction as the read, and refuses (FREEZE_STATE_CORRUPT) when the
 * reconstructed state disagrees with freeze_state. Covers the original
 * R6-1 naked-flip probe (re-run against the fixed code — it must now
 * refuse), plus missing / duplicated / reordered / altered /
 * truncated-ledger cases, stale-state-after-restart, a concurrent
 * flip during a mutation, and the R6-3 laundering shape. R61-10 is
 * the documented LIMIT: a fully consistent forgery (R6-2 class) and a
 * rewind of state + ledger to a consistent earlier prefix are NOT
 * detectable locally, and the checks assert exactly that — they pin
 * the boundary rather than claiming a detection that does not exist.
 *
 * Fresh disposable temp libsql DBs built from every migration in
 * drizzle/. Never touches production. Bun 1.4.4.
 *
 * Run from the repo copy root:
 *   bun tests/section24-r61-ledger-verification.test.ts
 * Direct invocation only (never `bun test` — §16 process finding).
 *
 * Method: custom check() harness, console.log per check, process.exit(1)
 * on any failure. Test IDs are R61-NN.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { executeEntry, setIntegrityAnchorStore } from "../server/src/execution";
import { verifyFullIntegrity, InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import {
  engageFreeze, releaseFreeze, readFreezeStateStandalone, readFreezeState,
  assertFreezeClearStandalone, freezeChecksum, verifyFreezeAtStartup,
  authorizeFreezeTransition, FreezeStateError,
} from "../server/src/freeze";
import { executeRiskChange } from "../server/src/mutation-service";
import { callerProof, requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";

const REPO = new URL("..", import.meta.url).pathname;
const MIG_DIR = `${REPO}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const EVIDENCE_DIR = `${REPO}../../evidence/section24/`;

const results: { id: string; group: string; title: string; pass: boolean; detail: string }[] = [];
function check(id: string, group: string, title: string, pass: boolean, detail = "") {
  results.push({ id, group, title, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} ${detail}`);
}

type Client = ReturnType<typeof createClient>;
type Db = ReturnType<typeof drizzle>;
type Row = Record<string, number | string | null>;

async function q(c: Client, s: string, args?: unknown[]): Promise<Row[]> {
  return (await c.execute(args === undefined ? s : { sql: s, args: args as never })).rows as Row[];
}
async function applyMigrationFile(c: Client, file: string) {
  const sqlText = readFileSync(MIG_DIR + file, "utf8");
  const stmts = sqlText.split("--> statement-breakpoint").map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
  for (const s of stmts) await c.execute(s);
}
async function freshDb(tag: string): Promise<{ client: Client; db: Db; path: string }> {
  const path = `/tmp/section24-r61-${tag}.db`;
  rmSync(path, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  for (const f of MIG_FILES) await applyMigrationFile(client, f);
  await client.execute("INSERT INTO account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 500, 500, 500, 500, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 1000, 1000, 1000, 1000, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, sizing_risk_pct, daily_loss_cap_pct, max_drawdown_pct, max_lot_per_trade, updated_at) VALUES (1, 1.0, 25, 55, 0.3, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd, updated_at) VALUES (1, 0.625, 3.75, 8.8, 150, unixepoch('now')*1000)");
  await client.execute("INSERT INTO agents (name, status, created_at) VALUES ('Jarvis', 'running', unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_agents (name, status, created_at) VALUES ('Moonshot', 'running', unixepoch('now')*1000)");
  setIntegrityAnchorStore(new InMemoryAuditAnchorStore());
  return { client, db, path };
}
async function riskPct(c: Client) {
  return Number((await q(c, "SELECT sizing_risk_pct FROM risk_settings WHERE id = 1"))[0]!.sizing_risk_pct);
}
async function count(c: Client, table: string, where = "") {
  return Number((await q(c, `SELECT COUNT(*) n FROM ${table} ${where}`))[0]!.n);
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
// §28 fixture migration: viewer objects admitted through the real
// auth guards (P07C admission) before minting proofs; assertions unchanged.
requireOwnerHuman({ viewer: OWNER_HUMAN as never });
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
function ctxFor(db: Db, viewer?: unknown) {
  const base: Record<string, unknown> = { db: () => db as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);
/** throwsWith that actually tests the message (the §23 suite's version ignored its regex — R7-2).
 * Matches against "code message" so FREEZE_STATE_CORRUPT (carried on
 * the error's `code`, not in its text) can be asserted. */
async function throwsWith(fn: () => Promise<unknown>, re: RegExp): Promise<{ threw: boolean; matched: boolean; msg: string; code: string }> {
  try { await fn(); return { threw: false, matched: false, msg: "", code: "" }; }
  catch (e) { const msg = e instanceof Error ? e.message : String(e); const code = typeof (e as { code?: unknown }).code === "string" ? (e as { code: string }).code : ""; return { threw: true, matched: re.test(`${code} ${msg}`), msg, code }; }
}
const fxQuote = (pair: string, price: number) => ({ instrument: pair, instrumentClass: "forex" as const, price, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" as const });
async function tryEntry(db: Db, tag: string) {
  // §26 R25-2: council entries run as the scheduled tick in production
// (requireOwnerOrSchedule), so the harness carries the schedule caller
// proof — executeEntry now refuses an absent caller.
  const ctx = { db: () => db as never, viewer: SCHEDULE };
  return executeEntry(ctx as never, { server: "forex", decisionId: null, idempotencyKey: `${tag}-fx-1`, origin: "council", asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091, price: fxQuote("EUR/USD", 1.085), provenance: "ai" });
}
async function engageGlobal(c: Client, opId: string) {
  // §24 merge (R6-1 × trans): FreezeTransitionOpts no longer takes
  // actor fields (R6-4 fix) — mint a fresh owner-human token per call.
  return engageFreeze(c as never, { scope: "global", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "engage", "global"), reason: "r61 test: engage the global freeze", operationId: opId });
}
/** The exact R6-1 attack: one raw-SQL statement, checksum recomputed,
 * no transition row, no audit row, no intent row. */
async function nakedFlip(c: Client, scope: string) {
  const row = (await q(c, "SELECT version FROM freeze_state WHERE scope = ?", [scope]))[0]!;
  const newVersion = Number(row.version) + 1;
  await c.execute({
    sql: "UPDATE freeze_state SET active = 0, version = ?, activated_at = NULL, activated_by = NULL, activated_by_class = NULL, reason = ?, operation_id = NULL, checksum = ?, updated_at = ? WHERE scope = ?",
    args: [newVersion, "r61 test: naked flip", freezeChecksum({ scope, active: 0, version: newVersion, activatedAt: null, operationId: null }), Date.now(), scope],
  });
  return newVersion;
}
async function riskRaiseAttempt(c: Client, opId: string) {
  return executeRiskChange(c as never, {
    // §25 R24-4: direct service calls need caller proof, else the
    // refusal is caller_unverified and the R6-1 ledger leg is never
    // reached. These checks exercise the ledger leg, so they call
    // as the owner.
    operationId: opId, actor: "owner", caller: callerProof({ viewer: OWNER_HUMAN as never }), server: "forex", action: "risk_settings_update",
    entity: "risk_settings", entityId: 1,
    before: { sizing_risk_pct: 12.5 }, after: { sizing_risk_pct: 12.5 },
    overrideReason: "r61 test override reason",
    apply: async (tx) => { await (tx as { execute: (s: { sql: string; args: unknown[] }) => Promise<unknown> }).execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = 12.5 WHERE id = 1", args: [] }); },
  });
}
async function seedViralitySpawn(c: Client) {
  await c.execute("INSERT INTO virality_research_spawns (dedupe_key, spawned_at, created_at) VALUES ('meme-virality-research', unixepoch('now')*1000, unixepoch('now')*1000)");
}
const FAKE_SIGNAL = {
  dedupeKey: "meme-virality-research",
  signals: [{ symbol: "FAKE", name: "Fake", tokenAddress: "", score: 99, summary: "fabricated 99-score signal for the r61 probe", sources: [{ title: "x", url: "https://x.com/" }] }],
};

async function main() {
  // Merge M4 (§27 fail-closed default, W4): this suite tests §24
  // ledger verification (local naked-flip detection, concurrent-flip
  // locking) on disposable DBs — a local-only harness. It runs with
  // no verifier and no config, so without this the fail-closed
  // default refuses the risk change / entry in the R61-08 (after
  // commit) and R61-11 (control round-trip) honest paths at the
  // authority leg, not the ledger leg under test. The opt-in restores
  // exactly the pre-W4 conditions; no check in this file pins the
  // unconfigured-refusal reason, and the authority leg itself is
  // covered by section27-artifact and section26-r253-startup. Never
  // set this in a suite that asserts production behaviour.
  process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
  /* ================= R61-01 — the original R6-1 naked-flip probe, re-run ================= */
  {
    const { client, db } = await freshDb("naked-flip");
    const engaged = await engageGlobal(client, "r61-01-engage");
    const flippedVersion = await nakedFlip(client, "global");
    // (a) The enforcement read itself refuses — the D-5 gap is closed.
    const read = await throwsWith(() => readFreezeStateStandalone(client as never), /FREEZE_STATE_CORRUPT/);
    const readNamesLedger = /ledger mismatch/.test(read.msg);
    check("R61-01a", "NAKED-FLIP", "R6-1 re-run (a): after a genuine global engage + a checksum-valid flip with no transition row, readFreezeStateStandalone throws FREEZE_STATE_CORRUPT naming the ledger mismatch",
      engaged.ok === true && flippedVersion === 2 && read.threw && read.matched && readNamesLedger,
      `engaged=${engaged.ok} flippedVersion=${flippedVersion} threw=${read.threw} msg=${read.msg.slice(0, 160)}`);
    // (b) applyRiskRaise (P11a) is refused and the risk is unchanged.
    const raise = await throwsWith(() => call(db, "applyRiskRaise", OWNER_HUMAN, {}), /FREEZE_STATE_CORRUPT|ledger mismatch/);
    const pctAfterRaise = await riskPct(client);
    check("R61-01b", "NAKED-FLIP", "R6-1 re-run (b): applyRiskRaise is refused after the naked flip (P11a shape) and Forex risk stays 1.0% (was 12.5% before the fix)",
      raise.threw && raise.matched && pctAfterRaise === 1.0,
      `threw=${raise.threw} msg=${raise.msg.slice(0, 120)} riskPct=${pctAfterRaise}`);
    // (c) updateRiskSettings via the MutationService (P11c) is refused, in-transaction.
    const riskChange = await riskRaiseAttempt(client, "r61-01-risk-1");
    const pctAfterChange = await riskPct(client);
    const rejectedIntent = await q(client, "SELECT state FROM operation_intents WHERE operation_id = ?", ["r61-01-risk-1"]);
    check("R61-01c", "NAKED-FLIP", "R6-1 re-run (c): updateRiskSettings via executeRiskChange returns ok:false after the naked flip (P11c shape), risk stays 1.0%, durable rejected intent recorded",
      !riskChange.ok && /freeze_state_unreadable|ledger mismatch/.test(riskChange.reason ?? "") && pctAfterChange === 1.0 && rejectedIntent[0]?.state === "rejected",
      `ok=${riskChange.ok} reason=${(riskChange.reason ?? "").slice(0, 120)} riskPct=${pctAfterChange} intent=${rejectedIntent[0]?.state}`);
    // (d) saveViralitySignals (P11b) is refused; no fabricated signal lands.
    await seedViralitySpawn(client);
    const virality = await throwsWith(() => call(db, "saveViralitySignals", OWNER_HUMAN, FAKE_SIGNAL), /FREEZE_STATE_CORRUPT|ledger mismatch/);
    const signalsSaved = await count(client, "meme_virality_signals");
    check("R61-01d", "NAKED-FLIP", "R6-1 re-run (d): saveViralitySignals is refused after the naked flip (P11b shape); the fabricated 99-score FAKE signal is not saved",
      virality.threw && virality.matched && signalsSaved === 0,
      `threw=${virality.threw} msg=${virality.msg.slice(0, 120)} signals=${signalsSaved}`);
    // (e) Position entry refuses (integrity gate now agrees with the enforcement read).
    const entry = await tryEntry(db, "r61-01");
    const positions = await count(client, "positions");
    check("R61-01e", "NAKED-FLIP", "R6-1 re-run (e): a Forex entry is refused after the naked flip and 0 positions exist",
      !entry.ok && positions === 0,
      `entryOk=${entry.ok} reason=${(entry.reason ?? "").slice(0, 120)} positions=${positions}`);
    client.close();
  }

  /* ================= R61-02 — missing transition ================= */
  {
    const { client, db } = await freshDb("missing-transition");
    await engageFreeze(client as never, { scope: "forex", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "engage", "forex"), reason: "r61 test: forex freeze for missing-transition", operationId: "r61-02-engage" });
    await client.execute("DELETE FROM freeze_transitions WHERE scope = 'forex'");
    const read = await throwsWith(() => readFreezeStateStandalone(client as never), /FREEZE_STATE_CORRUPT/);
    const entry = await tryEntry(db, "r61-02");
    check("R61-02", "MISSING", "Missing transition: an active forex freeze whose transition row was deleted is refused by the enforcement read (ledger says version 0/inactive, state says version 1/active) and entries refuse",
      read.threw && read.matched && /ledger mismatch/.test(read.msg) && !entry.ok,
      `threw=${read.threw} msg=${read.msg.slice(0, 160)} entryOk=${entry.ok}`);
    client.close();
  }

  /* ================= R61-03 — duplicated transitions ================= */
  {
    const { client } = await freshDb("dup-version");
    await engageGlobal(client, "r61-03-engage");
    // (a) A second row claiming the same new_version (different ids).
    await client.execute({
      sql: "INSERT INTO freeze_transitions (transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      args: ["r61-03-dup-version", "global", 0, 1, 0, 1, "owner", "owner-user", "owner_human", "r61 test: duplicate version", "r61-03-dup-version", "accepted", null, null, null, "{}", Date.now()],
    });
    const dupVersion = await throwsWith(() => readFreezeStateStandalone(client as never), /FREEZE_STATE_CORRUPT/);
    check("R61-03a", "DUPLICATED", "Duplicated transition (a): a second transition row claiming the same new_version for the scope is refused — the version chain can advance through each version exactly once",
      dupVersion.threw && dupVersion.matched && /ledger mismatch/.test(dupVersion.msg),
      `msg=${dupVersion.msg.slice(0, 200)}`);
    client.close();
  }
  {
    const { client } = await freshDb("dup-opid");
    await engageGlobal(client, "r61-03b-engage");
    // (b) A second row reusing the same operation_id (different transition_id).
    await client.execute({
      sql: "INSERT INTO freeze_transitions (transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      args: ["r61-03b-dup-opid", "global", 1, 0, 1, 2, "owner", "owner-user", "owner_human", "r61 test: duplicate operation_id", "r61-03b-engage", "accepted", null, null, null, "{}", Date.now()],
    });
    const dupOp = await throwsWith(() => readFreezeStateStandalone(client as never), /FREEZE_STATE_CORRUPT/);
    check("R61-03b", "DUPLICATED", "Duplicated transition (b): a second transition row reusing an operation_id is refused — one operation_id authorises one transition",
      dupOp.threw && dupOp.matched && /ledger mismatch/.test(dupOp.msg),
      `msg=${dupOp.msg.slice(0, 200)}`);
    client.close();
  }

  /* ================= R61-04 — reordered transitions ================= */
  {
    const { client } = await freshDb("reordered");
    await engageGlobal(client, "r61-04-engage");
    await releaseFreeze(client as never, { scope: "global", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "release", "global"), reason: "r61 test: release for reorder probe", operationId: "r61-04-release" });
    await engageGlobal(client, "r61-04-engage-2");
    const ids = (await q(client, "SELECT id, transition_id FROM freeze_transitions WHERE scope = 'global' ORDER BY id")).map((r) => Number(r.id));
    // Swap the ledger (id) order of the first two transitions.
    await client.execute("UPDATE freeze_transitions SET id = 9000 WHERE id = ?", [ids[0]]);
    await client.execute("UPDATE freeze_transitions SET id = ? WHERE id = ?", [ids[0], ids[1]]);
    await client.execute("UPDATE freeze_transitions SET id = ? WHERE id = 9000", [ids[1]]);
    const read = await throwsWith(() => readFreezeStateStandalone(client as never), /FREEZE_STATE_CORRUPT/);
    check("R61-04", "REORDERED", "Reordered transitions: swapping the ledger order of two transitions breaks the version chain (prev_version no longer follows the replayed state) and the read refuses",
      read.threw && read.matched && /version-chain gap/.test(read.msg),
      `msg=${read.msg.slice(0, 220)}`);
    client.close();
  }

  /* ================= R61-05 — altered transition ================= */
  {
    const { client } = await freshDb("altered");
    await engageGlobal(client, "r61-05-engage");
    // Alter the recorded outcome: the engage transition now says it left the freeze inactive.
    await client.execute("UPDATE freeze_transitions SET new_active = 0 WHERE transition_id = 'r61-05-engage'");
    const read = await throwsWith(() => readFreezeStateStandalone(client as never), /FREEZE_STATE_CORRUPT/);
    check("R61-05", "ALTERED", "Altered transition: changing an engage transition's new_active to 0 makes the replay disagree with the active state and the read refuses",
      read.threw && read.matched && /ledger mismatch/.test(read.msg),
      `msg=${read.msg.slice(0, 200)}`);
    client.close();
  }

  /* ================= R61-06 — truncated ledger ================= */
  {
    const { client, db } = await freshDb("truncated");
    await engageGlobal(client, "r61-06-engage");
    await releaseFreeze(client as never, { scope: "global", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "release", "global"), reason: "r61 test: release for truncation probe", operationId: "r61-06-release" });
    await engageGlobal(client, "r61-06-engage-2");
    // Truncate the ledger to only the first transition; the state still stands at version 3/active.
    await client.execute("DELETE FROM freeze_transitions WHERE scope = 'global' AND transition_id <> 'r61-06-engage'");
    const read = await throwsWith(() => readFreezeStateStandalone(client as never), /FREEZE_STATE_CORRUPT/);
    const entry = await tryEntry(db, "r61-06");
    check("R61-06", "TRUNCATED", "Truncated ledger: deleting the later transitions while the state stands at version 3/active is refused by the enforcement read and entries refuse",
      read.threw && read.matched && /ledger mismatch/.test(read.msg) && !entry.ok,
      `msg=${read.msg.slice(0, 200)} entryOk=${entry.ok}`);
    client.close();
  }

  /* ================= R61-07 — stale state after restart ================= */
  {
    const { client, db, path } = await freshDb("restart");
    await engageFreeze(client as never, { scope: "meme", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "engage", "meme"), reason: "r61 test: meme freeze survives restart", operationId: "r61-07-engage" });
    client.close();
    // (a) Restart control: close/reopen, the freeze is still active AND ledger-verified.
    const client2 = createClient({ url: `file:${path}` });
    const snap = await readFreezeStateStandalone(client2 as never);
    const startup = await verifyFreezeAtStartup(client2 as never);
    check("R61-07a", "RESTART", "Stale state after restart (a, control): after closing and reopening the database, the meme freeze is still active and the ledger verifies — a restart never silently clears or re-blesses the state",
      snap.meme.active === true && snap.meme.version === 1 && startup.ok === true && startup.status === "active" && startup.effective.meme === true,
      `active=${snap.meme.active} version=${snap.meme.version} startup=${startup.status}`);
    client2.close();
    // (b) Tamper while down: flip the meme freeze with no transition row, then restart.
    const tamperer = createClient({ url: `file:${path}` });
    await nakedFlip(tamperer, "meme");
    tamperer.close();
    const client3 = createClient({ url: `file:${path}` });
    const db3 = drizzle(client3, { schema });
    const read = await throwsWith(() => readFreezeStateStandalone(client3 as never), /FREEZE_STATE_CORRUPT/);
    const startupBad = await verifyFreezeAtStartup(client3 as never);
    const entry = await tryEntry(db3, "r61-07");
    check("R61-07b", "RESTART", "Stale state after restart (b): a naked flip made while the process was down is detected on the first read after restart — startup reports unknown with effective {true,true} and entries refuse",
      read.threw && read.matched && startupBad.ok === false && startupBad.status === "unknown" && startupBad.effective.forex === true && startupBad.effective.meme === true && !entry.ok,
      `threw=${read.threw} startup=${startupBad.status} effective=${JSON.stringify(startupBad.effective)} entryOk=${entry.ok}`);
    client3.close();
    void db;
  }

  /* ================= R61-08 — concurrent flip during a mutation ================= */
  {
    const { client, db, path } = await freshDb("concurrent");
    // Hold a BEGIN IMMEDIATE transaction open on client A and verify
    // the freeze inside it (the MutationService boundary shape).
    await client.execute("PRAGMA busy_timeout = 5000");
    await client.execute("BEGIN IMMEDIATE");
    let inTxnOk = false;
    try {
      const snap = await readFreezeState(client as never, ["global", "forex"]);
      inTxnOk = snap.global.active === false && snap.forex.active === false;
    } catch { inTxnOk = false; }
    // The attacker, on a second connection, tries the naked flip while
    // the mutation transaction holds the write lock. It must fail
    // (SQLITE_BUSY on a short timeout), not interleave.
    const attacker = createClient({ url: `file:${path}` });
    await attacker.execute("PRAGMA busy_timeout = 100");
    const flipAttempt = await throwsWith(() => nakedFlip(attacker, "global"), /BUSY|busy|locked|timeout/i);
    await client.execute("COMMIT");
    attacker.close();
    // After the commit the flip never landed: the state is still the
    // verified one, and a risk change now succeeds on it.
    const afterSnap = await readFreezeStateStandalone(client as never);
    const riskChange = await riskRaiseAttempt(client, "r61-08-risk-1");
    const pct = await riskPct(client);
    check("R61-08", "CONCURRENT", "Concurrent flip during a mutation: a naked flip attempted on a second connection while a BEGIN IMMEDIATE mutation transaction holds the write lock fails (SQLITE_BUSY) instead of interleaving; after commit the state is still verified and the risk change succeeds",
      inTxnOk && flipAttempt.threw && flipAttempt.matched && afterSnap.global.active === false && afterSnap.global.version === 0 && riskChange.ok === true && pct === 12.5,
      `inTxnOk=${inTxnOk} flipThrew=${flipAttempt.threw} flipMsg=${flipAttempt.msg.slice(0, 80)} version=${afterSnap.global.version} riskOk=${riskChange.ok} riskPct=${pct}`);
    client.close();
    void db;
  }

  /* ================= R61-09 — laundering (R6-3) no longer heals ================= */
  {
    const { client } = await freshDb("laundering");
    await engageGlobal(client, "r61-09-engage");
    await nakedFlip(client, "global");
    const db = drizzle(client, { schema });
    const raise2 = await throwsWith(() => call(db, "applyRiskRaise", OWNER_HUMAN, {}), /FREEZE_STATE_CORRUPT|ledger mismatch/);
    const pctAfterRaise = await riskPct(client);
    // A genuine re-engage must now REFUSE: it would build a transition
    // whose prev_version (2) has no producing transition, "healing"
    // the discrepancy the way §23's latest-only FZ-2 allowed.
    const reEngage = await engageGlobal(client, "r61-09-reengage");
    const readStillBad = await throwsWith(() => readFreezeStateStandalone(client as never), /FREEZE_STATE_CORRUPT/);
    const releaseAttempt = await releaseFreeze(client as never, { scope: "global", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "release", "global"), reason: "r61 test: release after laundering attempt", operationId: "r61-09-release" });
    check("R61-09", "LAUNDERING", "R6-3 laundering: after a naked flip the risk raise is refused (risk stays 1.0%), a genuine re-engage is refused instead of healing the discrepancy, the release is refused, and every read still throws — the forgery stays fail-closed for investigation, with no automatic heal path",
      raise2.threw && raise2.matched && pctAfterRaise === 1.0 && reEngage.ok === false && /ledger mismatch/.test(reEngage.reason ?? "") && readStillBad.threw && releaseAttempt.ok === false,
      `raiseThrew=${raise2.threw} riskPct=${pctAfterRaise} reEngageOk=${reEngage.ok} reEngageReason=${(reEngage.reason ?? "").slice(0, 120)} readThrew=${readStillBad.threw} releaseOk=${releaseAttempt.ok}`);
    client.close();
  }

  /* ================= R61-10 — the documented LIMIT (R6-2 class): NOT detected locally ================= */
  {
    const { client } = await freshDb("full-forgery");
    await engageGlobal(client, "r61-10-engage");
    // Forge a FULLY consistent release: state + transition + committed
    // intent, all agreeing, checksums recomputed. This is the R6-2
    // class. The enforcement read ACCEPTS it — that is the expected
    // outcome of this check, and the boundary of the fix.
    const now = Date.now();
    await client.execute({
      sql: "INSERT INTO freeze_transitions (transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      args: ["r61-10-forged-release", "global", 1, 0, 1, 2, "owner", "owner-user", "owner_human", "r61 test: forged release", "r61-10-forged-release", "accepted", null, null, null, "{}", now],
    });
    await client.execute({
      sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
      args: ["r61-10-forged-release", "owner", "freeze_released", "freeze_state:global", JSON.stringify({ before: {}, after: {} }), "committed", JSON.stringify({ ok: true }), "r61-10-forged-release", null, now, now],
    });
    await client.execute({
      sql: "UPDATE freeze_state SET active = 0, version = 2, activated_at = NULL, activated_by = NULL, activated_by_class = NULL, reason = ?, operation_id = NULL, checksum = ?, updated_at = ? WHERE scope = 'global'",
      args: ["r61 test: forged release", freezeChecksum({ scope: "global", active: 0, version: 2, activatedAt: null, operationId: null }), now],
    });
    let forgedAccepted = false;
    try {
      const snap = await readFreezeStateStandalone(client as never);
      forgedAccepted = snap.global.active === false && snap.global.version === 2;
    } catch { forgedAccepted = false; }
    check("R61-10a", "LIMIT", "LIMIT (expected, R6-2 class): a fully consistent forgery of state + transition + committed intent is ACCEPTED by the local read — this fix cannot detect it; only an external anchor (A+B authority, NOT DEPLOYED) could. This check passes when the bypass is confirmed present.",
      forgedAccepted,
      `forgedAccepted=${forgedAccepted}`);
    client.close();
  }
  {
    const { client } = await freshDb("rewind");
    await engageGlobal(client, "r61-10b-engage");
    // Rewind BOTH state and ledger to the consistent seed prefix. A
    // raw-DB writer can drop the guard trigger first (L-D-01: the
    // trigger is defence in depth, not enforcement), so the version
    // decrement lands.
    await client.execute("DROP TRIGGER IF EXISTS freeze_state_guard");
    await client.execute("DELETE FROM freeze_transitions WHERE scope = 'global'");
    await client.execute("DELETE FROM operation_intents WHERE operation_id = 'r61-10b-engage'");
    await client.execute({
      sql: "UPDATE freeze_state SET active = 0, version = 0, activated_at = NULL, activated_by = NULL, activated_by_class = NULL, reason = '', operation_id = NULL, checksum = ?, updated_at = ? WHERE scope = 'global'",
      args: [freezeChecksum({ scope: "global", active: 0, version: 0, activatedAt: null, operationId: null }), Date.now()],
    });
    let rewindAccepted = false;
    try {
      const snap = await readFreezeStateStandalone(client as never);
      rewindAccepted = snap.global.active === false && snap.global.version === 0;
    } catch { rewindAccepted = false; }
    check("R61-10b", "LIMIT", "LIMIT (expected): rewinding both state and ledger to the consistent seed prefix is ACCEPTED by the local read — a consistent earlier prefix is indistinguishable from 'never engaged' without an external anchor. This check passes when the rewind is confirmed undetectable.",
      rewindAccepted,
      `rewindAccepted=${rewindAccepted}`);
    client.close();
  }

  /* ================= R61-11 — control: legitimate flows still work ================= */
  {
    const { client, db } = await freshDb("control");
    const e1 = await engageFreeze(client as never, { scope: "forex", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "engage", "forex"), reason: "r61 test: control engage", operationId: "r61-11-e1" });
    const snapActive = await readFreezeStateStandalone(client as never);
    const r1 = await releaseFreeze(client as never, { scope: "forex", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "release", "forex"), reason: "r61 test: control release", operationId: "r61-11-r1" });
    const snapInactive = await readFreezeStateStandalone(client as never);
    const e2 = await engageFreeze(client as never, { scope: "meme", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "engage", "meme"), reason: "r61 test: control meme engage", operationId: "r61-11-e2" });
    const r2 = await releaseFreeze(client as never, { scope: "meme", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "release", "meme"), reason: "r61 test: control meme release", operationId: "r61-11-r2" });
    const riskChange = await riskRaiseAttempt(client, "r61-11-risk-1");
    const entry = await tryEntry(db, "r61-11");
    const positions = await count(client, "positions");
    check("R61-11", "CONTROL", "Control: engage→release→engage round-trips on both servers verify cleanly at every step, a risk change succeeds while unfrozen (1.0%→12.5%), and an entry succeeds (1 position) — the verification does not brick legitimate operation",
      e1.ok && snapActive.forex.active === true && r1.ok && snapInactive.forex.active === false && e2.ok && r2.ok && riskChange.ok === true && (await riskPct(client)) === 12.5 && entry.ok === true && positions === 1,
      `e1=${e1.ok} active=${snapActive.forex.active} r1=${r1.ok} inactive=${!snapInactive.forex.active} e2=${e2.ok} r2=${r2.ok} riskOk=${riskChange.ok} entryOk=${entry.ok} positions=${positions}`);
    client.close();
  }

  /* ================= R61-12 — unknown state reports effective frozen (R4-2) ================= */
  {
    const { client, db } = await freshDb("unknown-effective");
    await client.execute("DROP TABLE freeze_state");
    const status = await call(db, "getFreezeStatus", OWNER_HUMAN, {}) as { status: string; freezeOk: boolean; effective: { forex: boolean; meme: boolean } };
    const startup = await verifyFreezeAtStartup(client as never);
    check("R61-12", "UNKNOWN", "Unknown state (R4-2): with the freeze table gone, getFreezeStatus reports status unknown with effective {forex:true, meme:true} (was {false,false}), and verifyFreezeAtStartup agrees — no consumer reading `effective` alone can take an unverified state as 'unfrozen'",
      status.status === "unknown" && status.freezeOk === false && status.effective.forex === true && status.effective.meme === true && startup.status === "unknown" && startup.effective.forex === true && startup.effective.meme === true,
      `status=${status.status} effective=${JSON.stringify(status.effective)} startup=${startup.status}`);
    client.close();
  }

  /* ================= R61-13 — health (FZ-2) agrees with enforcement ================= */
  {
    const { client, db } = await freshDb("health-agrees");
    await engageGlobal(client, "r61-13-engage");
    const healthyBefore = await verifyFullIntegrity(db as never, {});
    await nakedFlip(client, "global");
    const report = await verifyFullIntegrity(db as never, {});
    const fzMismatch = report.discrepancies.some((d) => d.code === "freeze-state-mismatch" && d.severity === "critical");
    check("R61-13", "HEALTH", "Health agrees with enforcement: verifyFullIntegrity is clean on a genuine engage and carries a Critical freeze-state-mismatch after the naked flip (FZ-2 is now the same full replay the enforcement read uses)",
      healthyBefore.discrepancies.length === 0 && fzMismatch,
      `cleanBefore=${healthyBefore.discrepancies.length === 0} fzMismatch=${fzMismatch} totalDiscrepancies=${report.discrepancies.length}`);
    client.close();
  }

  /* ================= SUMMARY ================= */
  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass);
  console.log(`\n==== section24-r61-ledger-verification: ${passed}/${results.length} PASS ====`);
  for (const g of [...new Set(results.map((r) => r.group))]) {
    const gr = results.filter((r) => r.group === g);
    console.log(`  ${g}: ${gr.filter((r) => r.pass).length} pass / ${gr.filter((r) => !r.pass).length} fail`);
  }
  if (failed.length > 0) {
    console.log("FAILURES:");
    for (const f of failed) console.log(`  ${f.id} ${f.title} :: ${f.detail}`);
  }
  try {
    mkdirSync(EVIDENCE_DIR, { recursive: true });
    writeFileSync(`${EVIDENCE_DIR}section24-r61-test-results.json`, JSON.stringify({
      suite: "tests/section24-r61-ledger-verification.test.ts",
      bun: "1.4.4",
      ranAt: new Date().toISOString(),
      passed, failed: failed.length, total: results.length,
      results: results.map((r) => ({ id: r.id, group: r.group, title: r.title, pass: r.pass, detail: r.detail })),
    }, null, 2));
    console.log(`evidence: ${EVIDENCE_DIR}section24-r61-test-results.json`);
  } catch (e) {
    console.log(`evidence write failed (non-fatal): ${e instanceof Error ? e.message : String(e)}`);
  }
  if (failed.length > 0) process.exit(1);
}

await main();
