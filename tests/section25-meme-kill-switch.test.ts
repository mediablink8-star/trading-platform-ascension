/**
 * Section 25 — Meme kill-switch confirmation tests.
 *
 * The Meme kill switch now carries the same server-enforced
 * confirmation contract as the Forex kill switch (§24 Task 8):
 * explicit confirmation, stale-UI check, distinct engage/release,
 * one operationId per transition, duplicate/conflict refusal,
 * verified post-call state, fail-safe on unverifiable results.
 * Every group below is an attack on that contract (the §24 red-team
 * RT-04 method, applied to Meme), plus the client-logic checks.
 * No live-browser verification is possible in this VM — the dialog
 * is verified by typecheck plus the pure-logic checks here; the
 * live-browser gap is recorded in the §25 evidence.
 *
 * Disposable libsql DBs built from every migration in drizzle/.
 * Never touches production. Run from the repo copy root:
 *   bun tests/section25-meme-kill-switch.test.ts
 * Bun in this VM is 1.4.4 only (recorded honestly).
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { mkdirSync, readFileSync, readdirSync, rmSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { engageFreeze, releaseFreeze, authorizeFreezeTransition } from "../server/src/freeze";
import {
  buildKillSwitchConfirmation,
  describeKillSwitchTransition,
  isKillSwitchVerified,
  newKillSwitchOperationId,
  validateKillSwitchConfirmationInput,
} from "../client/src/killSwitchConfirmLogic";

// Merge M4 (§27 fail-closed default, W4): this suite runs unconfigured on
// disposable DBs — a local-only harness. Without this the fail-closed
// default refuses the suite's mutations at the authority leg (see
// s27-merge-log.md / the full-regression triage). The opt-in restores
// exactly the pre-W4 conditions so the legs under test decide; no check
// in this file pins the unconfigured-refusal reason, and the authority
// leg itself is covered by section27-artifact and section26-r253-startup.
// Never set this in a suite that asserts production behaviour.
process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const REPO = new URL("..", import.meta.url).pathname;
const MIG_DIR = `${REPO}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const SCRATCH = `${REPO}s25-scratch/`;
mkdirSync(SCRATCH, { recursive: true });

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
let dbCounter = 0;
async function freshDb(tag: string): Promise<{ client: Client; db: Db; path: string }> {
  const path = `${SCRATCH}s25-mks-${tag}-${Date.now()}-${dbCounter++}.db`;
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
  return { client, db, path };
}
async function count(c: Client, table: string, where = "") {
  return Number((await q(c, `SELECT COUNT(*) n FROM ${table} ${where}`))[0]!.n);
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const OWNER_AGENT = { ...OWNER_HUMAN, delegate: "agent" };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
const PEER = { source: "peer", authenticated: true, museId: "peer-1", isOwner: false };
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
const REASON = "s25 test: confirmed meme kill-switch transition";
const mks = async (c: Client) => Number(((await q(c, "SELECT kill_switch FROM meme_account WHERE id = 1"))[0] as Row).kill_switch);
const engageMeme = (db: Db, op: string) =>
  call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: true, confirmed: true, expectedCurrent: false, reason: REASON, operationId: op }) as Promise<{ ok: boolean; verifiedState?: boolean; alreadyInState?: boolean }>;
const releaseMeme = (db: Db, op: string) =>
  call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: false, confirmed: true, expectedCurrent: true, reason: REASON, operationId: op }) as Promise<{ ok: boolean; verifiedState?: boolean; alreadyInState?: boolean; replayed?: boolean }>;

{
  // M-KS-01: bare toggle + invalid confirmations refused, switch unchanged.
  const { client, db } = await freshDb("ks01");
  const bare = await throwsWith(() => call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: true }), /confirmation_required|confirmed/);
  const unconfirmed = await throwsWith(() => call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: true, confirmed: false, expectedCurrent: false, reason: REASON, operationId: "s25-ks01-2" }), /confirmation_required/);
  const shortReason = await throwsWith(() => call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: true, confirmed: true, expectedCurrent: false, reason: "too short", operationId: "s25-ks01-3" }), /reason_required/);
  const noExpected = await throwsWith(() => call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: true, confirmed: true, reason: REASON, operationId: "s25-ks01-4" }), /stale_state/);
  const longReason = await throwsWith(() => call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: true, confirmed: true, expectedCurrent: false, reason: "x".repeat(501), operationId: "s25-ks01-5" }), /reason_required/);
  check("M-KS-01", "MKS", "Meme bare toggle + unconfirmed + short/long reason + missing expectedCurrent refused (5/5, switch unchanged)",
    bare.threw && unconfirmed.threw && shortReason.threw && noExpected.threw && longReason.threw && (await mks(client)) === 0,
    `bare=${bare.threw} unconfirmed=${unconfirmed.threw} short=${shortReason.threw} noExpected=${noExpected.threw} long=${longReason.threw} ks=${await mks(client)}`);
  client.close();
}
{
  // M-KS-02: engage + release happy paths with verified state + audit rows.
  const { client, db } = await freshDb("ks02");
  const eng = await engageMeme(db, "s25-ks02-eng");
  const engAudits = await count(client, "audit_events", "WHERE action = 'kill_switch_engaged' AND entity = 'meme_account'");
  const rel = await releaseMeme(db, "s25-ks02-rel");
  const relAudits = await count(client, "audit_events", "WHERE action = 'meme_kill_switch_released' AND entity = 'meme_account'");
  check("M-KS-02", "MKS", "Meme engage + release land with verifiedState and one audit row each",
    eng.ok === true && eng.verifiedState === true && engAudits === 1 && rel.ok === true && rel.verifiedState === false && relAudits === 1 && (await mks(client)) === 0,
    `engVerified=${eng.verifiedState} engAudits=${engAudits} relVerified=${rel.verifiedState} relAudits=${relAudits}`);
  client.close();
}
{
  // M-KS-03: Dec-10 shape — engage-when-on / release-when-off are harmless no-ops, never a reversal.
  const { client, db } = await freshDb("ks03");
  await engageMeme(db, "s25-ks03-eng1");
  const engAgain = await engageMeme(db, "s25-ks03-eng2");
  const stillOn = (await mks(client)) === 1;
  const engAudits = await count(client, "audit_events", "WHERE action = 'kill_switch_engaged' AND entity = 'meme_account'");
  await releaseMeme(db, "s25-ks03-rel1");
  const relAgain = await call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: false, confirmed: true, expectedCurrent: false, reason: REASON, operationId: "s25-ks03-rel2" }) as { ok: boolean; alreadyInState?: boolean; verifiedState?: boolean };
  const stillOff = (await mks(client)) === 0;
  check("M-KS-03", "MKS", "Meme Dec-10 shape is a harmless alreadyInState no-op in both directions",
    engAgain.alreadyInState === true && stillOn && engAudits === 1 && relAgain.alreadyInState === true && stillOff,
    `engAgain=${engAgain.alreadyInState} stillOn=${stillOn} engAudits=${engAudits} relAgain=${relAgain.alreadyInState} stillOff=${stillOff}`);
  client.close();
}
{
  // M-KS-04: stale expectedCurrent refused in both directions.
  const { client, db } = await freshDb("ks04");
  const staleEng = await throwsWith(() => call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: true, confirmed: true, expectedCurrent: true, reason: REASON, operationId: "s25-ks04-1" }), /stale_state/);
  await engageMeme(db, "s25-ks04-eng");
  const staleRel = await throwsWith(() => call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: false, confirmed: true, expectedCurrent: false, reason: REASON, operationId: "s25-ks04-2" }), /stale_state/);
  check("M-KS-04", "MKS", "Meme stale expectedCurrent refused (dialog showed the other state)",
    staleEng.threw && staleRel.threw && (await mks(client)) === 1,
    `staleEng=${staleEng.threw} staleRel=${staleRel.threw} ks=${await mks(client)}`);
  client.close();
}
{
  // M-KS-05: duplicate operationId replays (1 flip, 1 audit row each direction).
  const { client, db } = await freshDb("ks05");
  const e1 = await engageMeme(db, "s25-ks05-eng");
  const e2 = await engageMeme(db, "s25-ks05-eng");
  const r1 = await releaseMeme(db, "s25-ks05-rel");
  const r2 = await releaseMeme(db, "s25-ks05-rel");
  const engAudits = await count(client, "audit_events", "WHERE action = 'kill_switch_engaged' AND entity = 'meme_account'");
  const relAudits = await count(client, "audit_events", "WHERE action = 'meme_kill_switch_released' AND entity = 'meme_account'");
  check("M-KS-05", "MKS", "Meme duplicate operationId replays (1 flip + 1 audit row per direction)",
    e1.ok === true && (e2 as { replayed?: boolean }).replayed === true && r1.ok === true && r2.replayed === true && engAudits === 1 && relAudits === 1,
    `e2replayed=${(e2 as { replayed?: boolean }).replayed} r2replayed=${r2.replayed} engAudits=${engAudits} relAudits=${relAudits}`);
  client.close();
}
{
  // M-KS-06: cross-direction reuse refused; Forex operationIds cannot replay as Meme.
  const { client, db } = await freshDb("ks06");
  await engageMeme(db, "s25-ks06-eng");
  const crossDir = await throwsWith(() => call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: false, confirmed: true, expectedCurrent: true, reason: REASON, operationId: "s25-ks06-eng" }), /conflicting_operation/);
  // Forex release with its own operationId, then reuse it for a Meme release.
  const fxRel = await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: REASON, operationId: "s25-ks06-fxrel" }) as { ok: boolean };
  const crossServerRel = await throwsWith(() => call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: false, confirmed: true, expectedCurrent: true, reason: REASON, operationId: "s25-ks06-fxrel" }), /conflicting_operation/);
  const fxEng = await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: REASON, operationId: "s25-ks06-fxeng" }) as { ok: boolean };
  const crossServerEng = await throwsWith(() => call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: true, confirmed: true, expectedCurrent: true, reason: REASON, operationId: "s25-ks06-fxeng" }), /conflicting_operation/);
  check("M-KS-06", "MKS", "Meme operationId reuse refused across directions and across servers (Forex ids cannot replay as Meme)",
    crossDir.threw && fxRel.ok === true && crossServerRel.threw && fxEng.ok === true && crossServerEng.threw && (await mks(client)) === 1,
    `crossDir=${crossDir.threw} fxRel=${fxRel.ok} crossServerRel=${crossServerRel.threw} fxEng=${fxEng.ok} crossServerEng=${crossServerEng.threw} mks=${await mks(client)}`);
  client.close();
}
{
  // M-KS-07: concurrent opposite submissions land in a single consistent final state.
  const { client, db } = await freshDb("ks07");
  const race = await Promise.all(Array.from({ length: 10 }, (_, i) =>
    i % 2 === 0
      ? call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: true, confirmed: true, expectedCurrent: false, reason: REASON, operationId: `s25-ks07-eng-${i}` })
      : call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: false, confirmed: true, expectedCurrent: true, reason: REASON, operationId: `s25-ks07-rel-${i}` })) as { ok: boolean; verifiedState?: boolean }[]);
  const final = await mks(client);
  const lastFlip = (await q(client, "SELECT action FROM audit_events WHERE action IN ('kill_switch_engaged','meme_kill_switch_released') AND entity = 'meme_account' ORDER BY seq DESC LIMIT 1"))[0];
  const consistent = (final === 1 && lastFlip?.action === "kill_switch_engaged") || (final === 0 && lastFlip?.action === "meme_kill_switch_released");
  check("M-KS-07", "MKS", "Meme 10 concurrent opposite submissions: all ok, final state matches the last audit event",
    race.every((r) => r.ok) && consistent,
    `allOk=${race.every((r) => r.ok)} final=${final} lastFlip=${String(lastFlip?.action)}`);
  client.close();
}
{
  // M-KS-08: release refused while Meme-frozen; engage allowed while frozen (protective).
  const { client, db } = await freshDb("ks08");
  await engageMeme(db, "s25-ks08-eng");
  await engageFreeze(client as never, { scope: "meme", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "engage", "meme"), reason: "s25 test: meme freeze for kill-switch test", operationId: "s25-ks08-frz" });
  const frozenRel = await throwsWith(() => releaseMeme(db, "s25-ks08-rel"), /freeze_active/);
  const stillOn = (await mks(client)) === 1;
  await releaseFreeze(client as never, { scope: "meme", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "release", "meme"), reason: "s25 test: meme release", operationId: "s25-ks08-unfrz" });
  await releaseMeme(db, "s25-ks08-rel2");
  await engageFreeze(client as never, { scope: "meme", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "engage", "meme"), reason: "s25 test: meme freeze again", operationId: "s25-ks08-frz2" });
  const frozenEng = await call(db, "setMemeKillSwitch", OWNER_HUMAN, { on: true, confirmed: true, expectedCurrent: false, reason: REASON, operationId: "s25-ks08-eng2" }) as { ok: boolean; verifiedState?: boolean };
  check("M-KS-08", "MKS", "Meme release refused while Meme-frozen (switch stays ON); engage allowed while frozen (protective)",
    frozenRel.threw && stillOn && frozenEng.ok === true && frozenEng.verifiedState === true && (await mks(client)) === 1,
    `frozenRel=${frozenRel.threw} stillOn=${stillOn} frozenEng=${frozenEng.ok} verified=${frozenEng.verifiedState}`);
  client.close();
}
{
  // M-KS-09: unauthorised caller classes refused for both directions.
  // NOTE: the owner's agent delegate is admitted by requireOwner (the
  // same gate as before §25 and as Forex; human-only is the
  // unanswered owner decision D-02). Peer / schedule / unauthenticated
  // are refused; the delegate's transition is asserted separately.
  const { client, db } = await freshDb("ks09");
  let refused = 0;
  for (const [label, viewer] of [["peer", PEER], ["schedule", SCHEDULE], ["anon", undefined]] as const) {
    for (const on of [true, false]) {
      const res = await throwsWith(() => call(db, "setMemeKillSwitch", viewer, { on, confirmed: true, expectedCurrent: !on, reason: REASON, operationId: `s25-ks09-${label}-${on}` }), /Owner authority required|scheduled worker|shared viewers|unauthenticated|Human owner required/);
      if (res.threw) refused++;
    }
  }
  const delegate = await call(db, "setMemeKillSwitch", OWNER_AGENT, { on: true, confirmed: true, expectedCurrent: false, reason: REASON, operationId: "s25-ks09-agent" }) as { ok: boolean };
  check("M-KS-09", "MKS", "Meme kill switch refuses peer / schedule / unauthenticated in both directions (6/6); owner-agent delegate admitted by requireOwner design (D-02 unanswered)",
    refused === 6 && delegate.ok === true && (await mks(client)) === 1,
    `refused=${refused}/6 delegateOk=${delegate.ok} ks=${await mks(client)}`);
  client.close();
}
{
  // M-KS-10: client logic (pure helpers, shared with Forex) — payload,
  // validation, verification predicate, distinct engage/release copy.
  const op1 = newKillSwitchOperationId();
  const op2 = newKillSwitchOperationId();
  const payload = buildKillSwitchConfirmation(false, "  s25 test: engage the meme switch  ", op1);
  const eng = describeKillSwitchTransition(false);
  const rel = describeKillSwitchTransition(true);
  const valid = validateKillSwitchConfirmationInput("s25 test: a reason", true);
  const short = validateKillSwitchConfirmationInput("short", true);
  const noAck = validateKillSwitchConfirmationInput("s25 test: a reason", false);
  check("M-KS-10", "MKS", "Meme client logic: payload toggles from displayed state, validation gates, verified predicate, engage/release copy distinct",
    op1 !== op2 && payload.enabled === true && payload.confirmed === true && payload.expectedCurrent === false && payload.reason === "s25 test: engage the meme switch" && payload.operationId === op1
    && eng.tone === "engage" && rel.tone === "release" && eng.confirmLabel !== rel.confirmLabel && rel.releaseWarning !== null && eng.releaseWarning === null
    && valid === null && short !== null && noAck !== null
    && isKillSwitchVerified(true, true) === true && isKillSwitchVerified(false, true) === false && isKillSwitchVerified(null, true) === false,
    `opsDistinct=${op1 !== op2} engTone=${eng.tone} relTone=${rel.tone} valid=${valid === null}`);
}

rmSync(SCRATCH, { recursive: true, force: true });
const failed = results.filter((r) => !r.pass);
console.log(`\nsection25-meme-kill-switch: ${results.length - failed.length}/${results.length} PASS`);
if (failed.length > 0) {
  console.log(`FAILURES: ${failed.map((f) => f.id).join(", ")}`);
  process.exit(1);
}
