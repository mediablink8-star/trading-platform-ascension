/**
 * Section 24 — TOCTOU + executeEntry migration tests.
 *
 * Closes §23 L-S23-2 (32 handler gates were check-then-act; the red team
 * slipped applyRiskRaise 10/10 rounds) and REG-S23-1 (entry enforcement
 * depended on pos_frz/mpos_frz triggers that a 0023 partial replay
 * deletes). Every gated handler now enforces inside one MutationService
 * BEGIN IMMEDIATE transaction; migration 0030 deletes the triggers.
 * S24-19 pins the L-S19-1 closure: the service advances the audit
 * anchor to its committed row (outside the retry loop, fail-closed),
 * so back-to-back service entries no longer strand events above the
 * anchored head (§15-T4 GT-05 regression).
 *
 * Disposable libsql DBs built from every migration in drizzle/. Never
 * touches production. Run from the repo copy root:
 *   bun tests/section24-toctou.test.ts
 * Bun in this VM is 1.4.4 only (recorded honestly).
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions, queueBrokerOrder } from "../server/src/actions";
import { requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { executeEntry, setIntegrityAnchorStore, setAuditAnchorGate, resetStartupAnchorVerification } from "../server/src/execution";
import { FileAuditAnchorStore, provisioningMarkerPath } from "../server/src/auditAnchor";
import { sha256Hex } from "../server/src/auditHash";
import { resolveSecurityConfig, setSecurityConfig, resetSecurityConfig } from "../server/src/securityMode";
import { verifyFullIntegrity, InMemoryAuditAnchorStore, EXPECTED_TRIGGERS, EXPECTED_TRIGGER_BODY_HASHES } from "../server/src/ledgerVerify";
import {
  engageFreeze, releaseFreeze, readFreezeStateStandalone, freezeChecksum,
  authorizeFreezeTransition, authorizeCompensatingReengage,
} from "../server/src/freeze";
import { executeMutation, KNOWN_INVENTORY_CLASSES } from "../server/src/mutation-service";
import { MUTATION_INVENTORY } from "../server/src/execution";

const REPO = new URL("..", import.meta.url).pathname;
const MIG_DIR = `${REPO}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();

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
  const path = `/tmp/section24-${tag}.db`;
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
async function count(c: Client, table: string, where = "") {
  return Number((await q(c, `SELECT COUNT(*) n FROM ${table} ${where}`))[0]!.n);
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
// §28 viewer admission: direct executeEntry/settlePosition (and other
// internal entry points) refuse fabricated viewers; admit the honest
// fixture viewers through the real guards, matching their classes —
// owner via the owner guard, schedule via the tick guard.
requireOwnerHuman({ viewer: OWNER_HUMAN } as never);
requireOwnerOrSchedule({ viewer: SCHEDULE } as never);
function ctxFor(db: Db, viewer?: unknown) {
  const base: Record<string, unknown> = { db: () => db as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);
async function throwsWith(fn: () => Promise<unknown>, re: RegExp): Promise<{ threw: boolean; msg: string }> {
  try { await fn(); return { threw: false, msg: "" }; }
  catch (e) { return { threw: true, msg: e instanceof Error ? e.message : String(e) }; }
}
const fxQuote = (pair: string, price: number) => ({ instrument: pair, instrumentClass: "forex" as const, price, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" as const });
const memeQuote = (coin: string, price: number) => ({ instrument: coin, instrumentClass: "meme" as const, price, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "dexscreener" as const });
// asset/price are parameters so repeated entries on one DB use
// distinct (asset, direction) pairs — the E1 duplicate-open rule
// refuses a second open position on the same asset+direction, which
// would otherwise masquerade as a freeze refusal.
async function tryEntry(db: Db, tag: string, server: "forex" | "meme", asset?: string, price?: number) {
  // §26 R25-2: council entries run as the scheduled tick in production
// (requireOwnerOrSchedule), so the harness carries the schedule caller
// proof — executeEntry now refuses an absent caller.
  const ctx = { db: () => db as never, viewer: SCHEDULE };
  if (server === "forex") {
    const pair = asset ?? "EUR/USD";
    const p = price ?? 1.085;
    return executeEntry(ctx as never, { server: "forex", decisionId: null, idempotencyKey: `${tag}-fx-1`, origin: "council", asset: pair, direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1, entryPrice: p, stopLoss: p * 0.997, takeProfit: p * 1.005, price: fxQuote(pair, p), provenance: "ai" });
  }
  const coin = asset ?? "DOGE";
  return executeEntry(ctx as never, { server: "meme", decisionId: null, idempotencyKey: `${tag}-meme-1`, origin: "council", asset: coin, direction: "buy", agentId: 1, agentName: "Moonshot", entryPrice: 0.05, notionalUsd: 50, quantity: 1000, stopLossPrice: 0.045, takeProfitPrice: 0.06, price: memeQuote(coin, 0.05), provenance: "ai" });
}
const HAMMER_FX: [string, number][] = [["EUR/USD", 1.085], ["GBP/USD", 1.3], ["USD/JPY", 150], ["AUD/USD", 0.65], ["EUR/GBP", 0.85], ["USD/CHF", 0.88], ["NZD/USD", 0.6], ["EUR/JPY", 170], ["GBP/JPY", 190], ["USD/CAD", 1.35], ["AUD/JPY", 95], ["EUR/AUD", 1.6]];
async function engage(client: Client, scope: "global" | "forex" | "meme", op: string) {
  return engageFreeze(client as never, { scope, caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "engage", scope), reason: `s24 test: ${op}`, operationId: op });
}
async function release(client: Client, scope: "global" | "forex" | "meme", op: string) {
  return releaseFreeze(client as never, { scope, caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "release", scope), reason: `s24 test: ${op}`, operationId: op });
}
async function freezeActivatedAt(client: Client, scope: string): Promise<number | null> {
  const rows = await q(client, "SELECT activated_at FROM freeze_state WHERE scope = ?", [scope]);
  return (rows[0]?.activated_at as number | null) ?? null;
}
async function latestIntentCreatedAt(client: Client, action: string): Promise<number | null> {
  const rows = await q(client, "SELECT created_at FROM operation_intents WHERE action = ? ORDER BY created_at DESC LIMIT 1", [action]);
  return rows[0] ? Number(rows[0].created_at) : null;
}

async function main() {
  // Merge M4 (§27 fail-closed default, W4): this suite tests §24
  // TOCTOU/race behaviour on disposable DBs — a local-only harness.
  // It runs with no verifier and no config, so without this the
  // fail-closed default refuses every unfrozen entry at the authority
  // leg (S24-03/04/05 all fail on entry behaviour, and S24-13
  // crashes at line 412 on an undefined positionId — a cascade of
  // the refused control entry). The opt-in restores exactly the
  // pre-W4 conditions so the freeze/race legs are the deciding legs;
  // no check in this file pins the unconfigured-refusal reason, and
  // the authority leg itself is covered by section27-artifact and
  // section26-r253-startup. Never set this in a suite that asserts
  // production behaviour.
  process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
  /* ================= S24-01 — inventory sync (D-1): service map == MUTATION_INVENTORY ================= */
  {
    const invIds = MUTATION_INVENTORY.map((e) => e.id).sort();
    const knownIds = Object.keys(KNOWN_INVENTORY_CLASSES).sort();
    const classMismatches = MUTATION_INVENTORY.filter((e) => KNOWN_INVENTORY_CLASSES[e.id] !== e.mutationClass).map((e) => e.id);
    check("S24-01", "INVENTORY", "D-1: KNOWN_INVENTORY_CLASSES (service) has exactly the MUTATION_INVENTORY ids (64) with matching classes — an unclassified id or a wrong-class call is refused in-transaction",
      JSON.stringify(invIds) === JSON.stringify(knownIds) && classMismatches.length === 0,
      `inventory=${invIds.length} known=${knownIds.length} classMismatches=${JSON.stringify(classMismatches)}`);
  }

  /* ================= S24-02 — triggers absent after full migration (0030) ================= */
  {
    const { client, db } = await freshDb("triggers");
    const triggers = (await q(client, "SELECT name FROM sqlite_master WHERE type = 'trigger'")).map((r) => String(r.name));
    const hasPosFrz = triggers.includes("pos_frz") || triggers.includes("mpos_frz");
    const inv = await verifyFullIntegrity(db as never, {});
    const triggerIssues = inv.discrepancies.filter((d) => /trigger/i.test(d.code));
    check("S24-02", "TRIGGERS", "REG-S23-1 (migration 0030): pos_frz/mpos_frz are gone from the live DB; EXPECTED_TRIGGERS has 30 entries with no entry triggers (§27: 0032 adds 8 authority guards); integrity reports no trigger discrepancies",
      !hasPosFrz && triggers.length === 30 && EXPECTED_TRIGGERS.length === 30 && !EXPECTED_TRIGGERS.includes("pos_frz" as never) && !("pos_frz" in EXPECTED_TRIGGER_BODY_HASHES) && !("mpos_frz" in EXPECTED_TRIGGER_BODY_HASHES) && triggerIssues.length === 0,
      `triggers=${triggers.length} hasPosFrz=${hasPosFrz} expected=${EXPECTED_TRIGGERS.length} triggerIssues=${triggerIssues.length}`);
    client.close();
  }

  /* ================= S24-03 — entries refuse while frozen without triggers; work unfrozen ================= */
  {
    const { client, db } = await freshDb("entry-frozen");
    const fxBefore = await tryEntry(db, "s24e1", "forex", "EUR/USD", 1.085);
    const memeBefore = await tryEntry(db, "s24e1", "meme", "DOGE");
    await engage(client, "forex", "s24-e-fx");
    const fxFrozen = await tryEntry(db, "s24e2", "forex", "GBP/USD", 1.3);
    const memeWhileFxFrozen = await tryEntry(db, "s24e2", "meme", "SHIB");
    await engage(client, "meme", "s24-e-meme");
    const memeFrozen = await tryEntry(db, "s24e3", "meme", "PEPE");
    await release(client, "forex", "s24-e-rfx");
    await release(client, "meme", "s24-e-rmeme");
    const fxAfter = await tryEntry(db, "s24e4", "forex", "USD/JPY", 150);
    check("S24-03", "ENTRY", "executeEntry (in-transaction, no triggers): entries work unfrozen on both servers; forex-frozen refuses forex but not meme; meme-frozen refuses meme; release restores entries",
      fxBefore.ok === true && memeBefore.ok === true && fxFrozen.ok === false && /freeze_active:forex/.test(fxFrozen.reason ?? "")
      && memeWhileFxFrozen.ok === true && memeFrozen.ok === false && /freeze_active:meme/.test(memeFrozen.reason ?? "") && fxAfter.ok === true,
      `fxBefore=${fxBefore.ok} memeBefore=${memeBefore.ok} fxFrozen=${fxFrozen.ok} memeWhileFx=${memeWhileFxFrozen.ok} memeFrozen=${memeFrozen.ok} fxAfter=${fxAfter.ok}`);
    client.close();
  }

  /* ================= S24-04 — REG-S23-1: 0023 replay no longer opens an entry path ================= */
  {
    const { client, db } = await freshDb("reg-replay");
    try { await applyMigrationFile(client, "0023_remediation_db_invariants.sql"); } catch { /* expected: fails at aud_g_upd */ }
    const afterReplay = (await q(client, "SELECT name FROM sqlite_master WHERE type = 'trigger'")).map((r) => String(r.name)).sort();
    const inv = await verifyFullIntegrity(db as never, {});
    const triggerIssues = inv.discrepancies.filter((d) => /trigger/i.test(d.code));
    await engage(client, "forex", "s24-reg-fx");
    const frozenRefused = await tryEntry(db, "s24reg1", "forex");
    await release(client, "forex", "s24-reg-rfx");
    const unfrozenWorks = await tryEntry(db, "s24reg2", "forex");
    check("S24-04", "REGRESSION", "REG-S23-1: after the 0023 partial replay the trigger set is unchanged (30, no entry triggers, no inventory discrepancies); frozen entries still refuse and unfrozen entries still work — the replay drops nothing enforced",
      afterReplay.length === 30 && !afterReplay.includes("pos_frz") && !afterReplay.includes("mpos_frz") && triggerIssues.length === 0
      && frozenRefused.ok === false && /freeze_active:forex/.test(frozenRefused.reason ?? "") && unfrozenWorks.ok === true,
      `triggers=${afterReplay.length} triggerIssues=${triggerIssues.length} frozenRefused=${frozenRefused.ok} unfrozenWorks=${unfrozenWorks.ok}`);
    client.close();
  }

  /* ================= S24-05 — R6-1: naked flip is refused as corrupt on every migrated path ================= */
  {
    const { client, db } = await freshDb("naked-flip");
    // Baseline: one unfrozen entry works (control).
    const control = await tryEntry(db, "s24nf0", "forex");
    // Naked flip: meme 0→1 with a VALID checksum, no transition row.
    await client.execute("UPDATE freeze_state SET active = 1, version = version + 1, checksum = ? WHERE scope = 'meme'", [freezeChecksum({ scope: "meme", active: 1, version: 1, activatedAt: null, operationId: null })]);
    const corruptRead = await throwsWith(() => readFreezeStateStandalone(client as never), /FREEZE_STATE_CORRUPT/);
    const entry = await tryEntry(db, "s24nf1", "meme");
    const raise = await throwsWith(() => call(db, "applyRiskRaise", OWNER_HUMAN, {}), /freeze_state_unreadable|FREEZE_STATE_CORRUPT/);
    const create = await throwsWith(() => call(db, "createAgent", OWNER_HUMAN, { name: "Flip", description: "", endpointUrl: "", apiKey: "", credentialRef: "", modelName: "", strategy: "trend", pairs: ["EUR/USD"], timeframe: "M15", riskPercent: 1, lotSize: 0.1, maxPositions: 3, stopLossPips: 30, takeProfitPips: 60 }), /freeze_state_unreadable|FREEZE_STATE_CORRUPT/);
    const start = await throwsWith(() => call(db, "setAgentStatus", OWNER_HUMAN, { id: 1, status: "running" }), /freeze_state_unreadable|FREEZE_STATE_CORRUPT/);
    const status = await call(db, "getFreezeStatus", OWNER_HUMAN, {}) as { status: string; effective: { forex: boolean; meme: boolean } };
    check("S24-05", "R6-1", "R6-1 (naked flip): a checksum-valid freeze_state flip with no transition row is CORRUPT — readFreezeState throws, executeEntry / applyRiskRaise / createAgent / setAgentStatus-start all refuse, and getFreezeStatus reports unknown with effective frozen (never 'not frozen')",
      control.ok === true && corruptRead.threw && entry.ok === false && /freeze-state-invalid|freeze state unreadable/.test(entry.reason ?? "")
      && raise.threw && create.threw && start.threw && status.status === "unknown" && status.effective.forex === true && status.effective.meme === true,
      `control=${control.ok} corruptRead=${corruptRead.threw} entryOk=${entry.ok} raiseThrew=${raise.threw} createThrew=${create.threw} startThrew=${start.threw} status=${status.status} eff=${JSON.stringify(status.effective)}`);
    client.close();
  }

  /* ================= S24-06 — R6-4: direct freeze calls refuse non-owner callers ================= */
  {
    const { client } = await freshDb("caller");
    // §24 merge adaptation (trans token API): a hand-built token object —
    // even one labelled peer / unauthenticated — carries no authority; the
    // module checks WeakSet membership, not the label. The system caller
    // engages only through the compensate token bound to one operation.
    const forgedPeer = { direction: "engage", scope: "forex", purpose: "owner", actor: "peer", actorId: "peer-1", callerClass: "peer", source: "local", boundOperationId: null, issuedAtMs: Date.now() };
    const forgedUnauth = { direction: "engage", scope: "forex", purpose: "owner", actor: "?", actorId: "?", callerClass: "unauthenticated", source: "local", boundOperationId: null, issuedAtMs: Date.now() };
    const peerEngage = await engageFreeze(client as never, { scope: "forex", caller: forgedPeer as never, reason: "s24 test: peer engage", operationId: "s24-c-peer-eng" });
    const unauthEngage = await engageFreeze(client as never, { scope: "forex", caller: forgedUnauth as never, reason: "s24 test: unauth engage", operationId: "s24-c-unauth-eng" });
    const peerRelease = await releaseFreeze(client as never, { scope: "forex", caller: forgedPeer as never, reason: "s24 test: peer release", operationId: "s24-c-peer-rel" });
    const sysEngage = await engageFreeze(client as never, { scope: "forex", caller: authorizeCompensatingReengage("s24-c-sys", "forex"), reason: "s24 test: system re-engage (compensating)", operationId: "s24-c-sys-compensate" });
    const transitions = await count(client, "freeze_transitions", "WHERE scope = 'forex'");
    const state = (await q(client, "SELECT active, version FROM freeze_state WHERE scope = 'forex'"))[0]!;
    check("S24-06", "R6-4", "R6-4: direct engageFreeze/releaseFreeze refuse peer and unauthenticated callers (ok:false, no state change, no transition row); the system caller may engage (compensating re-engage) — exactly one transition row exists for the system engage",
      peerEngage.ok === false && unauthEngage.ok === false && peerRelease.ok === false && sysEngage.ok === true
      && transitions === 1 && state.active === 1 && state.version === 1,
      `peerEng=${peerEngage.ok} unauthEng=${unauthEngage.ok} peerRel=${peerRelease.ok} sysEng=${sysEngage.ok} transitions=${transitions} active=${state.active} version=${state.version}`);
    client.close();
  }

  /* ================= S24-07 — R4-2: unknown freeze state reports effective frozen ================= */
  {
    const { client, db } = await freshDb("unknown-eff");
    await client.execute("DROP TABLE freeze_state");
    const unknown = await call(db, "getFreezeStatus", OWNER_HUMAN, {}) as { status: string; freezeOk: boolean; effective: { forex: boolean; meme: boolean }; global: unknown };
    check("S24-07", "R4-2", "R4-2: with the freeze table gone, getFreezeStatus reports status unknown, freezeOk false, scopes null, and effective {forex:true, meme:true} (fail-closed display)",
      unknown.status === "unknown" && unknown.freezeOk === false && unknown.global === null && unknown.effective.forex === true && unknown.effective.meme === true,
      `status=${unknown.status} freezeOk=${unknown.freezeOk} eff=${JSON.stringify(unknown.effective)}`);
    client.close();
  }

  /* ================= S24-08 — D-1 behaviour: unknown id / wrong class are durable refusals ================= */
  {
    const { client } = await freshDb("d1");
    const raw = client as never;
    const unknown = await executeMutation(raw, {
      actor: "owner", action: "test_unknown", entity: "agents", entityId: null,
      beforeJson: "{}", afterJson: "{}", mutationClass: "risk_increasing",
      freezeScope: "forex", inventoryId: "no_such_mutation",
      mutate: async () => { /* must never run */ },
    });
    const wrongClass = await executeMutation(raw, {
      actor: "owner", action: "test_wrong_class", entity: "agents", entityId: null,
      beforeJson: "{}", afterJson: "{}", mutationClass: "protective",
      freezeScope: "forex", inventoryId: "agent_create",
      mutate: async () => { /* must never run */ },
    });
    const unknownIntent = await q(client, "SELECT state FROM operation_intents WHERE operation_id = ?", [unknown.operationId]);
    const wrongIntent = await q(client, "SELECT state FROM operation_intents WHERE operation_id = ?", [wrongClass.operationId]);
    check("S24-08", "D-1", "D-1: executeMutation refuses an unclassified inventory id (inventory_unknown) and a right-id/wrong-class call (inventory_class_mismatch) as durable rejections — the mutate callback never runs, and both intents are stored rejected",
      unknown.ok === false && /inventory_unknown/.test(unknown.reason ?? "") && unknownIntent[0]?.state === "rejected"
      && wrongClass.ok === false && /inventory_class_mismatch/.test(wrongClass.reason ?? "") && wrongIntent[0]?.state === "rejected",
      `unknownOk=${unknown.ok} unknownReason=${unknown.reason} unknownIntent=${unknownIntent[0]?.state} wrongOk=${wrongClass.ok} wrongReason=${wrongClass.reason} wrongIntent=${wrongIntent[0]?.state}`);
    client.close();
  }
  /* ================= Hammer helper (S24-09..S24-14) =================
     One round races a protected mutation against a freeze engage.
     Slip = the effect is present AND the service intent was created
     AFTER the freeze activated (created_at > activated_at). A tie
     (same millisecond) is inconclusive, never a slip. A mutation that
     lands before the freeze activates is legitimate (not a slip); a
     refusal is the frozen outcome. The engage is started in the same
     tick as the handler, so it can land during the handler's
     pre-service work — the exact window the §23 red team exploited. */
  type HammerOutcome = "refused" | "landed-before-freeze" | "SLIP" | "inconclusive-tie" | "inconclusive-no-record" | "error";
  async function hammerRound(args: {
    client: Client; db: Db; scope: "global" | "forex" | "meme"; op: string;
    run: () => Promise<unknown>; effect: () => Promise<boolean>; intentAction: string;
  }): Promise<HammerOutcome> {
    const [r1, r2] = await Promise.allSettled([args.run(), engage(args.client, args.scope, args.op)]);
    if (r2.status === "rejected" || (r2.status === "fulfilled" && (r2.value as { ok: boolean }).ok !== true)) return "error";
    const effectPresent = await args.effect();
    if (!effectPresent) return "refused";
    const activated = await freezeActivatedAt(args.client, args.scope);
    const intentCreated = await latestIntentCreatedAt(args.client, args.intentAction);
    if (activated == null || intentCreated == null) return "inconclusive-no-record";
    if (intentCreated > activated) return "SLIP";
    if (intentCreated === activated) return "inconclusive-tie";
    return "landed-before-freeze";
  }
  function hammerSummary(outcomes: HammerOutcome[]) {
    const tally = (o: HammerOutcome) => outcomes.filter((x) => x === o).length;
    return { slips: tally("SLIP"), refused: tally("refused"), landed: tally("landed-before-freeze"), ties: tally("inconclusive-tie"), noRecord: tally("inconclusive-no-record"), errors: tally("error") };
  }

  /* ================= S24-09 — hammer: applyRiskRaise (the §23 10/10 demo path) ================= */
  {
    const outcomes: HammerOutcome[] = [];
    for (let i = 0; i < 12; i++) {
      const { client, db } = await freshDb(`hammer-raise-${i}`);
      outcomes.push(await hammerRound({
        client, db, scope: "global", op: `s24-hammer-raise-${i}`,
        run: () => call(db, "applyRiskRaise", OWNER_HUMAN, {}),
        effect: async () => Number((await q(client, "SELECT sizing_risk_pct FROM risk_settings WHERE id = 1"))[0]!.sizing_risk_pct) === 12.5,
        intentAction: "risk_raise_applied",
      }));
      client.close();
    }
    const t = hammerSummary(outcomes);
    check("S24-09", "HAMMER", "TOCTOU hammer (12 rounds, fresh DB each): applyRiskRaise racing a global freeze engage — 0 slips; the raise either lands before the freeze or is refused",
      t.slips === 0 && t.errors === 0 && t.refused >= 1 && t.noRecord === 0,
      `slips=${t.slips} refused=${t.refused} landed=${t.landed} ties=${t.ties} errors=${t.errors} outcomes=${JSON.stringify(outcomes)}`);
  }

  /* ================= S24-10 — hammer: resetAccount ================= */
  {
    const outcomes: HammerOutcome[] = [];
    for (let i = 0; i < 12; i++) {
      const { client, db } = await freshDb(`hammer-reset-${i}`);
      outcomes.push(await hammerRound({
        client, db, scope: "forex", op: `s24-hammer-reset-${i}`,
        run: () => call(db, "resetAccount", OWNER_HUMAN, { startingBalance: 777 }),
        effect: async () => Number((await q(client, "SELECT balance FROM account WHERE id = 1"))[0]!.balance) === 777,
        intentAction: "account_reset",
      }));
      client.close();
    }
    const t = hammerSummary(outcomes);
    check("S24-10", "HAMMER", "TOCTOU hammer (12 rounds, fresh DB each): resetAccount racing a forex freeze engage — 0 slips; the reset either lands before the freeze or is refused",
      t.slips === 0 && t.errors === 0 && t.refused >= 1 && t.noRecord === 0,
      `slips=${t.slips} refused=${t.refused} landed=${t.landed} ties=${t.ties} errors=${t.errors}`);
  }

  /* ================= S24-11 — hammer: createAgent + setAgentStatus-start ================= */
  {
    const { client, db } = await freshDb("hammer-agents");
    const createOutcomes: HammerOutcome[] = [];
    for (let i = 0; i < 12; i++) {
      const before = await count(client, "agents");
      createOutcomes.push(await hammerRound({
        client, db, scope: "forex", op: `s24-hammer-create-${i}`,
        run: () => call(db, "createAgent", OWNER_HUMAN, { name: `Hammer${i}`, description: "", endpointUrl: "", apiKey: "", credentialRef: "", modelName: "", strategy: "trend", pairs: ["EUR/USD"], timeframe: "M15", riskPercent: 1, lotSize: 0.1, maxPositions: 3, stopLossPips: 30, takeProfitPips: 60 }),
        effect: async () => (await count(client, "agents")) > before,
        intentAction: "agent_created",
      }));
      await release(client, "forex", `s24-hammer-create-rel-${i}`);
    }
    const tc = hammerSummary(createOutcomes);
    const startOutcomes: HammerOutcome[] = [];
    for (let i = 0; i < 12; i++) {
      await client.execute("UPDATE agents SET status = 'paused' WHERE name = 'Jarvis'");
      startOutcomes.push(await hammerRound({
        client, db, scope: "forex", op: `s24-hammer-start-${i}`,
        run: () => call(db, "setAgentStatus", OWNER_HUMAN, { id: 1, status: "running" }),
        effect: async () => String((await q(client, "SELECT status FROM agents WHERE id = 1"))[0]!.status) === "running",
        intentAction: "agent_status_changed",
      }));
      await release(client, "forex", `s24-hammer-start-rel-${i}`);
    }
    const ts = hammerSummary(startOutcomes);
    check("S24-11", "HAMMER", "TOCTOU hammer (12 rounds each): createAgent and setAgentStatus-start racing a forex freeze engage — 0 slips on either; the write either lands before the freeze or is refused",
      tc.slips === 0 && tc.errors === 0 && tc.refused >= 1 && tc.noRecord === 0
      && ts.slips === 0 && ts.errors === 0 && ts.refused >= 1 && ts.noRecord === 0,
      `create: slips=${tc.slips} refused=${tc.refused} landed=${tc.landed} ties=${tc.ties} errors=${tc.errors} | start: slips=${ts.slips} refused=${ts.refused} landed=${ts.landed} ties=${ts.ties} errors=${ts.errors}`);
    client.close();
  }

  /* ================= S24-12 — hammer: saveViralitySignals (spawn binding) + executeEntry ================= */
  {
    const { client, db } = await freshDb("hammer-vir-entry");
    const virOutcomes: HammerOutcome[] = [];
    for (let i = 0; i < 12; i++) {
      const now = Date.now();
      await client.execute({ sql: "INSERT INTO virality_research_spawns (dedupe_key, spawned_at, created_at) VALUES ('meme-virality-research', ?, ?)", args: [now, now] });
      virOutcomes.push(await hammerRound({
        client, db, scope: "meme", op: `s24-hammer-vir-${i}`,
        run: () => call(db, "saveViralitySignals", OWNER_HUMAN, {
          dedupeKey: "meme-virality-research",
          signals: [{ symbol: "DOGE", name: "Dogecoin", tokenAddress: "", score: 88, summary: "Going viral on X", sources: [{ title: "X post", url: "https://x.com/example/1" }] }],
        }),
        effect: async () => (await count(client, "meme_virality_signals")) > 0,
        intentAction: "virality_signals_saved",
      }));
      await release(client, "meme", `s24-hammer-vir-rel-${i}`);
      await client.execute("DELETE FROM meme_virality_signals");
    }
    const tv = hammerSummary(virOutcomes);
    const entryOutcomes: HammerOutcome[] = [];
    for (let i = 0; i < 12; i++) {
      const tag = `s24-hammer-entry-${i}`;
      const [pair, price] = HAMMER_FX[i]!;
      entryOutcomes.push(await hammerRound({
        client, db, scope: "forex", op: `s24-hammer-entry-eng-${i}`,
        run: () => tryEntry(db, tag, "forex", pair, price),
        effect: async () => (await count(client, "positions", `WHERE idempotency_key = '${tag}-fx-1'`)) === 1,
        intentAction: "position_opened",
      }));
      await release(client, "forex", `s24-hammer-entry-rel-${i}`);
    }
    const te = hammerSummary(entryOutcomes);
    check("S24-12", "HAMMER", "TOCTOU hammer (12 rounds each): saveViralitySignals (spawn binding re-checked in-transaction) and executeEntry racing a freeze engage — 0 slips on either",
      tv.slips === 0 && tv.errors === 0 && tv.refused >= 1 && tv.noRecord === 0
      && te.slips === 0 && te.errors === 0 && te.refused >= 1 && te.noRecord === 0,
      `virality: slips=${tv.slips} refused=${tv.refused} landed=${tv.landed} ties=${tv.ties} errors=${tv.errors} | entry: slips=${te.slips} refused=${te.refused} landed=${te.landed} ties=${te.ties} errors=${te.errors}`);
    client.close();
  }

  /* ================= S24-13 — protective paths still work while frozen ================= */
  {
    const { client, db } = await freshDb("protective");
    const opened = await tryEntry(db, "s24prot", "forex");
    const positionId = (opened as { positionId: number }).positionId;
    await client.execute({ sql: "INSERT INTO broker_connections (id, server, login, password, bridge_key, updated_at) VALUES (1, 'FundedNext-Demo', '12345', 'pw', 'bk-test', ?)", args: [Date.now()] });
    await client.execute({ sql: "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, paper_lot_size, status, note) VALUES (?, 'Jarvis', 'EUR/USD', 'buy', 0.1, 0.1, 'shadow', 'test')", args: [positionId] });
    await engage(client, "forex", "s24-prot-fx");
    // Protective close via the shared settlement path (what closePosition calls).
    const ctx = { db: () => db as never, viewer: SCHEDULE }; // §27 FIX-3 fixture: verified settle caller
    const { settlePosition } = await import("../server/src/execution");
    const closed = await settlePosition(ctx as never, "forex", positionId, 1.095, "protective close while frozen", "s24prot-settle-1");
    // Kill-switch engage while frozen (protective, must succeed).
    const kill = await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test: confirmed kill-switch engage", operationId: "s24-prot-ks-1" }) as { ok: boolean };
    // Agent pause while frozen (protective-direct branch).
    const paused = await call(db, "setAgentStatus", OWNER_HUMAN, { id: 1, status: "paused" }) as { ok: boolean };
    // Disconnect broker while frozen (protective: removes the live path).
    const disc = await call(db, "disconnectBroker", OWNER_HUMAN, {}) as { ok: boolean };
    const brokerGone = (await count(client, "broker_connections")) === 0 && (await count(client, "broker_orders")) === 0;
    const killOn = Number((await q(client, "SELECT kill_switch FROM account WHERE id = 1"))[0]!.kill_switch) === 1;
    check("S24-13", "PROTECTIVE", "Protective operations stay available while frozen: settlement close lands, kill-switch engage succeeds, agent pause succeeds, disconnectBroker clears the broker mirror — none is refused by the freeze",
      opened.ok === true && closed.ok === true && kill.ok === true && killOn && paused.ok === true && disc.ok === true && brokerGone,
      `opened=${opened.ok} closed=${closed.ok} kill=${kill.ok} killOn=${killOn} paused=${paused.ok} disc=${disc.ok} brokerGone=${brokerGone}`);
    client.close();
  }

  /* ================= S24-14 — resetCircuitBreaker routes through the service ================= */
  {
    const { client, db } = await freshDb("breaker");
    await engage(client, "forex", "s24-brk-fx");
    // resetCircuitBreaker returns { ok:false } on refusal (it does not
    // throw) — the refusal reason must name the freeze.
    const frozen = await call(db, "resetCircuitBreaker", OWNER_HUMAN, { scope: "asset", server: "forex", asset: "EUR/USD", reason: "test reset reason long enough", defectNotConfirmedAcknowledged: true }) as { ok: boolean; reason?: string };
    const frozenRefused = frozen.ok === false && /freeze_active:forex/.test(frozen.reason ?? "");
    const resetsWhileFrozen = await count(client, "breaker_resets");
    await release(client, "forex", "s24-brk-rfx");
    const unfrozen = await call(db, "resetCircuitBreaker", OWNER_HUMAN, { scope: "asset", server: "forex", asset: "EUR/USD", reason: "test reset reason long enough", defectNotConfirmedAcknowledged: true }) as { ok: boolean };
    const rows = await q(client, "SELECT id FROM breaker_resets");
    const audit = await q(client, "SELECT entity_id FROM audit_events WHERE action = 'breaker_reset' ORDER BY seq DESC LIMIT 1");
    check("S24-14", "BREAKER", "resetCircuitBreaker (via recordBreakerReset → MutationService): refused while frozen (no reset row); unfrozen it lands with exactly one breaker_reset audit row whose entityId is the new reset id",
      frozenRefused && resetsWhileFrozen === 0 && unfrozen.ok === true && rows.length === 1
      && Number(audit[0]?.entity_id) === Number(rows[0]!.id),
      `frozenRefused=${frozenRefused} reason=${frozen.reason} resetsWhileFrozen=${resetsWhileFrozen} unfrozen=${unfrozen.ok} rows=${rows.length} auditEntityId=${audit[0]?.entity_id} resetId=${rows[0]?.id}`);
    client.close();
  }

  /* ================= S24-15 — queueBrokerOrder enforces in-transaction ================= */
  {
    const { client, db } = await freshDb("qb");
    await client.execute({ sql: "INSERT INTO broker_connections (id, server, login, password, bridge_key, updated_at) VALUES (1, 'FundedNext-Demo', '12345', 'pw', 'bk-test', ?)", args: [Date.now()] });
    await engage(client, "forex", "s24-qb-fx");
    const ctx = ctxFor(db, OWNER_HUMAN);
    await queueBrokerOrder(ctx as never, { paperPositionId: 1, agentName: "Jarvis", pair: "EUR/USD", direction: "buy", paperLotSize: 0.1, stopLossPips: 30, takeProfitPips: 60, stopLossPrice: 1.082, takeProfitPrice: 1.091 });
    const frozenRows = await count(client, "broker_orders");
    await release(client, "forex", "s24-qb-rfx");
    await queueBrokerOrder(ctx as never, { paperPositionId: 1, agentName: "Jarvis", pair: "EUR/USD", direction: "buy", paperLotSize: 0.1, stopLossPips: 30, takeProfitPips: 60, stopLossPrice: 1.082, takeProfitPrice: 1.091 });
    const unfrozenRows = await count(client, "broker_orders");
    const auditRow = await count(client, "audit_events", "WHERE action = 'broker_order_queued'");
    check("S24-15", "BROKER", "queueBrokerOrder (in-transaction, inventoryId broker_order_queue): stages nothing while frozen (refusal is warn-logged, the paper engine is not interrupted); unfrozen it stages the order with a broker_order_queued audit row",
      frozenRows === 0 && unfrozenRows === 1 && auditRow === 1,
      `frozenRows=${frozenRows} unfrozenRows=${unfrozenRows} auditRow=${auditRow}`);
    client.close();
  }

  /* ================= S24-16 — inventory reconciliation from source ================= */
  {
    const actionsSrc = readFileSync(`${REPO}server/src/actions.ts`, "utf8");
    // §25: the 4 BLOCKED handlers are migrated into executeMutation,
    // so the only remaining handler-level freeze gate is the
    // bridgePollOrders frozen-branch response gate (which only shapes
    // the blocked response — the handover itself is service-enforced
    // behind it).
    const gateSites = [...actionsSrc.matchAll(/await assertFreezeClearStandalone\(rawMutationClient\((?:db|ctx\.db<typeof schema>\(\)|db0)\), "([a-z]+)", "([a-z_]+)"\)/g)].map((m) => m[2]!);
    const gateSet = [...new Set(gateSites)].sort();
    // §25: the 4 formerly BLOCKED handlers join the migrated set.
    const MIGRATED_31 = [
      "saveViralitySignals", "setMemeAgentStatus", "resetCircuitBreaker", "startMemeTrial", "endMemeTrial",
      "resetMemePortfolio", "createAgent", "updateAgent", "setAgentCredentialRef", "setMemeAgentCredentialRef",
      "setBrokerCredentialRef", "deleteAgent", "setAgentStatus", "startAllAgents", "resetAccount", "clearLogs",
      "applySurvivor", "startPaperTrial", "endPaperTrial", "finalizeTrial", "applyRiskRaise",
      "saveBrokerConnection", "revealBridgeKey", "rotateBridgeKey", "testBrokerConnection", "setBrokerExecution",
      "bridgePollOrders",
      "setExecutionPermission", "resetPermissionPermit", "reanchorAudit", "recoverTruncatedAnchor",
    ];
    const starts = [...actionsSrc.matchAll(/^  ([a-zA-Z]+): defineAction\(\{/gm)].map((m) => ({ name: m[1]!, index: m.index! }));
    const sliceFor = (name: string) => {
      const i = starts.findIndex((s) => s.name === name);
      if (i < 0) return null;
      return actionsSrc.slice(starts[i]!.index, i + 1 < starts.length ? starts[i + 1]!.index : actionsSrc.length);
    };
    const notMigrated = MIGRATED_31.filter((n) => {
      const slice = sliceFor(n);
      return slice === null || (!slice.includes("executeMutation") && !slice.includes("recordBreakerReset") && !slice.includes("finalizeExpiredTrials"));
    });
    const classes = MUTATION_INVENTORY.reduce((acc, e) => { acc[e.mutationClass] = (acc[e.mutationClass] ?? 0) + 1; return acc; }, {} as Record<string, number>);
    // §27 F-3: bridge_report_execution joined MUTATION_INVENTORY as a
    // risk_increasing id; §27 FIX-2 added broker_disconnect +
    // bridge_sync_snapshot (61 total) and FIX-3 reclassified
    // broker_disconnect protective (coordinator decision D) —
    // 33 risk_increasing / 11 protective / 17 administrative. The
    // counts below are pinned to that inventory, and this check
    // exists to catch an uninventoried handler, not to freeze the count.
    check("S24-16", "INVENTORY", "Reconciliation from source (§25): exactly 1 assertFreezeClearStandalone call site remains (the bridgePollOrders frozen-branch response gate — the 4 BLOCKED handlers are migrated); all 31 migrated handlers route through executeMutation (or the service-routed helpers); MUTATION_INVENTORY is 64 entries (36 risk_increasing / 11 protective / 17 administrative)",
      JSON.stringify(gateSet) === JSON.stringify(["bridge_poll_orders"])
      && notMigrated.length === 0 && MUTATION_INVENTORY.length === 64 && classes["risk_increasing"] === 36 && classes["protective"] === 11 && classes["administrative"] === 17,
      `gateSites=${JSON.stringify(gateSet)} notMigrated=${JSON.stringify(notMigrated)} total=${MUTATION_INVENTORY.length} classes=${JSON.stringify(classes)}`);
  }

  /* ================= S24-17 — freeze release still works and re-enables nothing ================= */
  {
    const { client, db } = await freshDb("release");
    await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test: confirmed kill-switch engage", operationId: "s24-rel-ks-eng-1" });
    await engage(client, "global", "s24-rel-eng");
    const pausedByFreeze = String((await q(client, "SELECT status FROM agents WHERE name = 'Jarvis'"))[0]!.status);
    const rel = await call(db, "setFreeze", OWNER_HUMAN, { scope: "global", on: false, reason: "s24 test: release", operationId: "s24-rel-rel" }) as { ok: boolean };
    const killAfter = Number((await q(client, "SELECT kill_switch FROM account WHERE id = 1"))[0]!.kill_switch);
    const jarvisAfter = String((await q(client, "SELECT status FROM agents WHERE name = 'Jarvis'"))[0]!.status);
    // The kill switch is a SEPARATE control: entries are still refused
    // (by the kill switch, not the freeze) until it is released too.
    const entryWhileKillOn = await tryEntry(db, "s24rel", "forex");
    await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: "s24 test: confirmed kill-switch release", operationId: "s24-rel-ks-rel-1" });
    const entryWorks = await tryEntry(db, "s24rel2", "forex", "GBP/USD", 1.3);
    check("S24-17", "RELEASE", "Freeze release still works: after a global freeze + release the kill switch is still engaged and the agent is still paused (release re-enables nothing); entries are refused by the kill switch until it is released separately, then work again",
      pausedByFreeze === "paused" && rel.ok === true && killAfter === 1 && jarvisAfter === "paused"
      && entryWhileKillOn.ok === false && /kill switch/i.test(entryWhileKillOn.reason ?? "") && entryWorks.ok === true,
      `pausedByFreeze=${pausedByFreeze} rel=${rel.ok} killAfter=${killAfter} jarvisAfter=${jarvisAfter} entryWhileKillOn=${entryWhileKillOn.ok} (${entryWhileKillOn.reason}) entryWorks=${entryWorks.ok}`);
    client.close();
  }

  /* ================= S24-18 — service audit rows carry the real entity id (resolveEntityId) ================= */
  {
    const { client, db } = await freshDb("entityid");
    const entry = await tryEntry(db, "s24eid", "forex");
    const positionId = (entry as { positionId: number }).positionId;
    const openedEv = (await q(client, "SELECT entity_id, after_json FROM audit_events WHERE action = 'position_opened' ORDER BY seq DESC LIMIT 1"))[0]!;
    const openedAfter = JSON.parse(String(openedEv.after_json)) as { positionId: number | null };
    const created = await call(db, "createAgent", OWNER_HUMAN, { name: "Eid", description: "", endpointUrl: "", apiKey: "", credentialRef: "", modelName: "", strategy: "trend", pairs: ["EUR/USD"], timeframe: "M15", riskPercent: 1, lotSize: 0.1, maxPositions: 3, stopLossPips: 30, takeProfitPips: 60 }) as { id: number };
    const createdEv = (await q(client, "SELECT entity_id FROM audit_events WHERE action = 'agent_created' ORDER BY seq DESC LIMIT 1"))[0]!;
    check("S24-18", "ENTITY-ID", "resolveEntityId: the position_opened audit row carries entityId = the new position id (and afterJson.positionId matches); the agent_created row carries entityId = the new agent id — the integrity verifier's positions:<id> key holds",
      entry.ok === true && Number(openedEv.entity_id) === positionId && openedAfter.positionId === positionId
      && Number(createdEv.entity_id) === created.id,
      `entryOk=${entry.ok} positionId=${positionId} openedEntityId=${openedEv.entity_id} openedAfterPositionId=${openedAfter.positionId} agentId=${created.id} createdEntityId=${createdEv.entity_id}`);
    client.close();
  }

  /* ================= S24-19 — the service advances the audit anchor (L-S19-1 closed) ================= */
  {
    const anchorPath = "/tmp/section24-s19-anchor.jsonl";
    // Delete the anchor file AND its provisioning marker: a marker
    // without its file is a provisioning loss (§16-B) and the store
    // correctly refuses to treat it as a fresh bootstrap.
    rmSync(anchorPath, { force: true });
    rmSync(provisioningMarkerPath(anchorPath), { force: true });
    const { client, db } = await freshDb("s19");
    // Arm a PERSISTENT file anchor store (off mode — the pinOff shape
    // from section15-t4): the in-memory store in freshDb never arms
    // the advance, so it cannot prove anything here.
    resetSecurityConfig();
    const cfg = resolveSecurityConfig({ AUDIT_ANCHOR_PATH: anchorPath });
    setSecurityConfig(cfg);
    const store = cfg.anchor.store as FileAuditAnchorStore;
    setAuditAnchorGate(store);
    setIntegrityAnchorStore(store);
    resetStartupAnchorVerification();
    const e1 = await tryEntry(db, "s24s19a", "forex", "EUR/USD", 1.085);
    const e2 = await tryEntry(db, "s24s19b", "forex", "GBP/USD", 1.3);
    const e3 = await tryEntry(db, "s24s19c", "meme", "DOGE");
    const headAfter = await store.getHead();
    const logHead = (await q(client, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0]!;
    const anchored = headAfter != null && Number(headAfter.seq) === Number(logHead.seq) && headAfter.hash === logHead.hash;
    const e4 = await tryEntry(db, "s24s19d", "forex", "USD/JPY", 150);
    // Forge two hash-correct events by direct SQL (no anchor advance):
    // the next entry must refuse with audit-anchor-gap — the advance
    // blesses at most our own event + one foreign event, never two.
    const forge = async () => {
      const head = (await q(client, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0]!;
      const seq = Number(head.seq) + 1;
      const hash = sha256Hex(`${head.hash}|${seq}|forged-actor|s24_probe|probe||null|${JSON.stringify({ n: seq })}`);
      await client.execute({ sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?, 'forged-actor', 's24_probe', 'probe', NULL, 'null', ?, ?, ?, unixepoch('now')*1000)", args: [seq, JSON.stringify({ n: seq }), head.hash, hash] });
    };
    await forge();
    await forge();
    const e5 = await tryEntry(db, "s24s19e", "forex", "AUD/USD", 0.65);
    // Disarm the process-wide stores again.
    resetSecurityConfig();
    setAuditAnchorGate(null);
    setIntegrityAnchorStore(new InMemoryAuditAnchorStore());
    check("S24-19", "ANCHOR", "L-S19-1 closed: with a persistent file anchor store, three back-to-back service entries advance the anchor to the log head (gap 0) and a fourth entry works; two forged hash-correct events above the head make the next entry refuse with audit-anchor-gap",
      e1.ok === true && e2.ok === true && e3.ok === true && anchored && e4.ok === true
      && e5.ok === false && /audit-anchor-gap/.test((e5 as { reason?: string }).reason ?? ""),
      `e1=${e1.ok} e2=${e2.ok} e3=${e3.ok} anchored=${anchored} headSeq=${headAfter?.seq} logSeq=${logHead.seq} e4=${e4.ok} e5=${e5.ok} (${(e5 as { reason?: string }).reason ?? ""})`);
    client.close();
  }

  /* ================= SUMMARY ================= */
  const sqliteVersion = ((await q((await freshDb("ver")).client, "SELECT sqlite_version() AS v"))[0]!.v as string);
  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass);
  const byGroup = new Map<string, { pass: number; fail: number }>();
  for (const r of results) {
    const g = byGroup.get(r.group) ?? { pass: 0, fail: 0 };
    if (r.pass) g.pass++; else g.fail++;
    byGroup.set(r.group, g);
  }
  console.log(`\n==== section24-toctou: ${passed}/${results.length} PASS ====`);
  for (const [g, c] of [...byGroup.entries()].sort()) console.log(`  ${g}: ${c.pass} pass / ${c.fail} fail`);
  if (failed.length) { console.log("FAILURES:"); for (const r of failed) console.log(`  ${r.id} ${r.title} :: ${r.detail}`); }
  const evidence = {
    suite: "section24-toctou",
    task: "Section 24 Tasks 5+6 — TOCTOU close + executeEntry migration (L-S23-2, REG-S23-1, R6-1, R6-4, R4-2, D-1)",
    bun: Bun.version,
    sqlite: sqliteVersion,
    total: results.length,
    passed,
    failed: failed.length,
    groups: Object.fromEntries(byGroup),
    results: results.map((r) => ({ id: r.id, group: r.group, title: r.title, pass: r.pass, detail: r.detail })),
  };
  const { writeFileSync, existsSync, mkdirSync } = await import("node:fs");
  const evidenceDir = existsSync(`${REPO}../../evidence/section24`) ? `${REPO}../../evidence/section24` : `${REPO}../evidence/section24`;
  mkdirSync(evidenceDir, { recursive: true });
  writeFileSync(`${evidenceDir}/section24-toctou-test-evidence.json`, JSON.stringify(evidence, null, 2));
  console.log(`evidence: ${evidenceDir}/section24-toctou-test-evidence.json`);
  if (failed.length > 0) process.exit(1);
}

main();
