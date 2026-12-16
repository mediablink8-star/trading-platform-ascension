/**
 * Section 24 — Tasks 4 + 8: freeze transitions + kill-switch
 * confirmation (isolated implementation, disposable test DBs only).
 *
 * Task 4 (freeze): R6-4 — engageFreeze/releaseFreeze verify the
 * caller INSIDE the module via single-use tokens minted from
 * ctx.viewer; R6-3 — a naked flip is surfaced by the ledger/state
 * consistency gate, never silently healed by a genuine transition.
 * Task 8 (kill switch): every Forex kill-switch transition needs an
 * explicit confirmation (confirmed + expectedCurrent + reason +
 * operationId); the server refuses unconfirmed, stale, duplicate and
 * conflicting submissions and returns the verified post-call state.
 *
 * Run from the repo copy root:
 *   bun tests/section24-transitions.test.ts
 * Direct invocation only (never `bun test` — §16 process finding).
 * Bun 1.4.4. Never touches production.
 *
 * Method: custom check() harness, console.log per check,
 * process.exit(1) on any failure. Test IDs are T24-NN (freeze) and
 * T24-KS-NN (kill switch).
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { setIntegrityAnchorStore } from "../server/src/execution";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import {
  engageFreeze, releaseFreeze, readFreezeStateStandalone,
  authorizeFreezeTransition, authorizeCompensatingReengage,
  freezeChecksum, validateFreezeRows,
} from "../server/src/freeze";
import {
  buildKillSwitchConfirmation, describeKillSwitchTransition,
  isKillSwitchVerified, newKillSwitchOperationId,
  validateKillSwitchConfirmationInput,
} from "../client/src/killSwitchConfirmLogic";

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
const OWNER_AGENT = { ...OWNER_HUMAN, delegate: "agent" };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
const PEER = { source: "peer", authenticated: true, museId: "peer-1", isOwner: false };
const CLOUDFLARE_OWNER = { source: "cloudflare", authenticated: true, tokenId: "cf-token-1", isOwner: true };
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

/** Mint a fresh owner-human token (the only mint path the tests use
 * for legitimate transitions — exactly what setFreeze does). */
const tokenFor = (viewer: unknown, direction: "engage" | "release", scope: "global" | "forex" | "meme") =>
  authorizeFreezeTransition({ viewer }, direction, scope);
const engageAs = (client: Client, viewer: unknown, scope: "global" | "forex" | "meme", reason: string, operationId: string) =>
  engageFreeze(client as never, { scope, caller: tokenFor(viewer, "engage", scope), reason, operationId });
const releaseAs = (client: Client, viewer: unknown, scope: "global" | "forex" | "meme", reason: string, operationId: string) =>
  releaseFreeze(client as never, { scope, caller: tokenFor(viewer, "release", scope), reason, operationId });

/** Full freeze-state snapshot for no-state-change proofs. */
async function freezeSnapshot(c: Client) {
  const rows = await q(c, "SELECT scope, active, version, activated_at, operation_id, checksum FROM freeze_state ORDER BY scope");
  return {
    rows: JSON.stringify(rows),
    transitions: await count(c, "freeze_transitions"),
    intents: await count(c, "operation_intents"),
    audit: await count(c, "audit_events"),
    outbox: await count(c, "emergency_outbox"),
  };
}
const KS_REASON = "s24 test: confirmed kill-switch transition";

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
  /* ================= T24-01 — R6-4: direct invocation per caller class ================= */
  {
    const { client, db } = await freshDb("r64");
    const before = await freezeSnapshot(client);
    // Token minting itself refuses every non-human caller.
    const mintPeer = await throwsWith(async () => tokenFor(PEER, "engage", "forex"), /Human owner required/);
    const mintUnauth = await throwsWith(async () => tokenFor(undefined, "engage", "forex"), /Human owner required/);
    const mintAgent = await throwsWith(async () => tokenFor(OWNER_AGENT, "release", "forex"), /agent delegate cannot/);
    const mintSched = await throwsWith(async () => tokenFor(SCHEDULE, "engage", "forex"), /scheduled worker cannot/);
    const mintCfRelease = await throwsWith(async () => tokenFor(CLOUDFLARE_OWNER, "release", "forex"), /requires the local runtime/);
    // A forged token object — even one with callerClass "owner_human"
    // and a plausible actor — carries no authority: the module checks
    // WeakSet membership, not the label.
    const forged = { direction: "engage", scope: "forex", purpose: "owner", actor: "owner", actorId: "owner-user", callerClass: "owner_human", source: "local", boundOperationId: null, issuedAtMs: Date.now() };
    const forgedEngage = await engageFreeze(client as never, { scope: "forex", caller: forged as never, reason: "s24 test: forged token engage", operationId: "t24-forged-1" });
    const forgedRelease = await releaseFreeze(client as never, { scope: "forex", caller: forged as never, reason: "s24 test: forged token release", operationId: "t24-forged-2" });
    // A token minted for the wrong direction / scope is refused.
    const wrongDirToken = tokenFor(OWNER_HUMAN, "engage", "forex");
    const wrongDir = await releaseFreeze(client as never, { scope: "forex", caller: wrongDirToken, reason: "s24 test: engage token used to release", operationId: "t24-wrongdir-1" });
    const wrongScopeToken = tokenFor(OWNER_HUMAN, "engage", "forex");
    const wrongScope = await engageFreeze(client as never, { scope: "meme", caller: wrongScopeToken, reason: "s24 test: forex token used on meme", operationId: "t24-wrongscope-1" });
    // A single-use token cannot be spent twice.
    const once = tokenFor(OWNER_HUMAN, "engage", "forex");
    const firstUse = await engageFreeze(client as never, { scope: "forex", caller: once, reason: "s24 test: token first use engages", operationId: "t24-once-1" });
    const secondUse = await engageFreeze(client as never, { scope: "forex", caller: once, reason: "s24 test: token second use must fail", operationId: "t24-once-2" });
    // Compensate tokens: engage-only, bound to one release operation.
    const comp = authorizeCompensatingReengage("t24-rel-9", "meme");
    const compRelease = await releaseFreeze(client as never, { scope: "meme", caller: comp, reason: "s24 test: compensate token must not release", operationId: "t24-comp-rel-1" });
    const compWrongOp = await engageFreeze(client as never, { scope: "meme", caller: authorizeCompensatingReengage("t24-rel-9", "meme"), reason: "s24 test: compensate token wrong operation", operationId: "t24-other-op-compensate" });
    const compOk = await engageFreeze(client as never, { scope: "meme", caller: authorizeCompensatingReengage("t24-rel-9", "meme"), reason: "s24 test: compensate token correct operation", operationId: "t24-rel-9-compensate" });
    // Owner-human local engage + release still work (control).
    const rel = await releaseAs(client, OWNER_HUMAN, "forex", "s24 test: owner-human release works", "t24-owner-rel-1");
    const snap = await readFreezeStateStandalone(client as never);
    const after = await freezeSnapshot(client);
    const legitTransitions = await count(client, "freeze_transitions");
    check("T24-01", "R6-4", "R6-4: token minting refuses peer/unauthenticated/owner_agent/schedule/Cloudflare-release; forged owner_human token, wrong-direction token, wrong-scope token and token reuse all return ok:false; compensate tokens cannot release and are bound to one operation; owner-human engage/release still work",
      mintPeer.threw && mintUnauth.threw && mintAgent.threw && mintSched.threw && mintCfRelease.threw
      && forgedEngage.ok === false && /not issued/.test(forgedEngage.reason ?? "") && forgedRelease.ok === false
      && wrongDir.ok === false && /minted for engage/.test(wrongDir.reason ?? "")
      && wrongScope.ok === false && /minted for scope forex/.test(wrongScope.reason ?? "")
      && firstUse.ok === true && secondUse.ok === false && /already been used/.test(secondUse.reason ?? "")
      && compRelease.ok === false && compWrongOp.ok === false && compOk.ok === true
      && rel.ok === true && snap.forex.active === false && snap.meme.active === true && legitTransitions === 3,
      `mintRefusals=${[mintPeer.threw, mintUnauth.threw, mintAgent.threw, mintSched.threw, mintCfRelease.threw].filter(Boolean).length}/5 forgedEngage=${forgedEngage.ok} forgedRelease=${forgedRelease.ok} wrongDir=${wrongDir.ok} wrongScope=${wrongScope.ok} reuse=${secondUse.ok} compRelease=${compRelease.ok} compWrongOp=${compWrongOp.ok} compOk=${compOk.ok} ownerRel=${rel.ok} transitions=${legitTransitions} snapAfter=${JSON.stringify(after)}`);
    client.close();
  }

  /* ================= T24-02 — unauthorised attempts change NOTHING ================= */
  {
    const { client } = await freshDb("nochange");
    const before = await freezeSnapshot(client);
    const forged = { direction: "release", scope: "global", purpose: "owner", actor: "owner", actorId: "owner-user", callerClass: "owner_human", source: "local", boundOperationId: null, issuedAtMs: Date.now() };
    await engageFreeze(client as never, { scope: "global", caller: forged as never, reason: "s24 test: forged engage attempt", operationId: "t24-nc-1" });
    await releaseFreeze(client as never, { scope: "global", caller: forged as never, reason: "s24 test: forged release attempt", operationId: "t24-nc-2" });
    await engageFreeze(client as never, { scope: "global", caller: undefined as never, reason: "s24 test: missing token attempt", operationId: "t24-nc-3" });
    await releaseFreeze(client as never, { scope: "global", caller: null as never, reason: "s24 test: null token attempt", operationId: "t24-nc-4" });
    const after = await freezeSnapshot(client);
    check("T24-02", "NOCHANGE", "Unauthorised transitions (forged token, missing token, null token, engage + release) leave freeze_state rows, freeze_transitions, operation_intents, audit_events and emergency_outbox byte-identical",
      JSON.stringify(before) === JSON.stringify(after),
      `before=${JSON.stringify(before)} after=${JSON.stringify(after)}`);
    client.close();
  }

  /* ================= T24-03 — every transition needs a reason ================= */
  {
    const { client } = await freshDb("reason");
    const empty = await engageAs(client, OWNER_HUMAN, "forex", "", "t24-rsn-1");
    const short = await engageAs(client, OWNER_HUMAN, "forex", "too short", "t24-rsn-2");
    const nine = await engageAs(client, OWNER_HUMAN, "forex", "123456789", "t24-rsn-3");
    const ten = await engageAs(client, OWNER_HUMAN, "forex", "1234567890", "t24-rsn-4");
    const snap = await readFreezeStateStandalone(client as never);
    check("T24-03", "REASON", "Freeze engage with an empty, 9-char or too-short reason is refused with no state change; a 10-char reason engages",
      empty.ok === false && short.ok === false && nine.ok === false && ten.ok === true && snap.forex.active === true && snap.forex.version === 1,
      `empty=${empty.ok} short=${short.ok} nine=${nine.ok} ten=${ten.ok} active=${snap.forex.active} v=${snap.forex.version}`);
    client.close();
  }

  /* ================= T24-04 — idempotent + concurrent transitions ================= */
  {
    const { client } = await freshDb("concurrent");
    // 10 concurrent engages, same operationId: one transition.
    const hammer = await Promise.all(Array.from({ length: 10 }, () =>
      engageAs(client, OWNER_HUMAN, "forex", "s24 test: concurrent same-id engage hammer", "t24-hammer-1")));
    const transAfterHammer = await count(client, "freeze_transitions", "WHERE operation_id = 't24-hammer-1'");
    const snap1 = await readFreezeStateStandalone(client as never);
    // Replay the same operationId on release: stored result, no second transition.
    const rel1 = await releaseAs(client, OWNER_HUMAN, "forex", "s24 test: release after hammer", "t24-hammer-rel-1");
    const relReplay = await releaseAs(client, OWNER_HUMAN, "forex", "s24 test: release after hammer", "t24-hammer-rel-1");
    const transRel = await count(client, "freeze_transitions", "WHERE operation_id = 't24-hammer-rel-1'");
    // 10 concurrent mixed engage/release, distinct ids: serialised,
    // snapshot still validates, checksum recomputes.
    const mixed = await Promise.all(Array.from({ length: 10 }, (_, i) =>
      i % 2 === 0
        ? engageAs(client, OWNER_HUMAN, "meme", "s24 test: concurrent mixed engage", `t24-mixed-eng-${i}`)
        : releaseAs(client, OWNER_HUMAN, "meme", "s24 test: concurrent mixed release", `t24-mixed-rel-${i}`)));
    const snap2 = await readFreezeStateStandalone(client as never);
    let validates = true;
    try { validateFreezeRows((await q(client, "SELECT scope, active, version, activated_at, activated_by, activated_by_class, reason, operation_id, checksum FROM freeze_state")).map((r) => ({ ...r }))); } catch { validates = false; }
    const allOk = hammer.every((r) => r.ok) && mixed.every((r) => r.ok);
    check("T24-04", "CONCURRENT", "10 concurrent engages with one operationId produce exactly 1 transition row; a release replay returns the stored result with no second row; 10 concurrent mixed engage/release with distinct ids all succeed and the snapshot still validates (checksums recompute)",
      transAfterHammer === 1 && snap1.forex.active === true && snap1.forex.version === 1
      && rel1.ok === true && relReplay.replayed === true && transRel === 1
      && allOk && validates && snap2.meme.version >= 1,
      `hammerTrans=${transAfterHammer} v1=${snap1.forex.version} relReplay=${relReplay.replayed} relTrans=${transRel} mixedOk=${mixed.filter((r) => r.ok).length}/10 validates=${validates} memeV=${snap2.meme.version}`);
    client.close();
  }

  /* ================= T24-05 — R6-3: naked flip is surfaced, never healed ================= */
  {
    const { client } = await freshDb("launder");
    await engageAs(client, OWNER_HUMAN, "forex", "s24 test: genuine engage before naked flip", "t24-lau-eng-1");
    await releaseAs(client, OWNER_HUMAN, "forex", "s24 test: genuine release before naked flip", "t24-lau-rel-1");
    const snapBefore = await readFreezeStateStandalone(client as never);
    // Naked flip: raw SQL, checksum recomputed so the row validator
    // cannot see it (that is the point — validateFreezeRows PASSES on
    // the flipped state), no transition row.
    const flipAt = Date.now();
    await client.execute("UPDATE freeze_state SET active = 1, version = 3, activated_at = ?, operation_id = 'naked-flip', checksum = ? WHERE scope = 'forex'",
      [flipAt, freezeChecksum({ scope: "forex", active: 1, version: 3, activatedAt: flipAt, operationId: "naked-flip" })]);
    let validatorSeesIt = true;
    try {
      validateFreezeRows((await q(client, "SELECT scope, active, version, activated_at, activated_by, activated_by_class, reason, operation_id, checksum FROM freeze_state")).map((r) => ({ ...r })));
      validatorSeesIt = false; // passes: the validator cannot see a well-formed naked flip
    } catch { validatorSeesIt = true; }
    const transBefore = await count(client, "freeze_transitions");
    const healEngage = await engageAs(client, OWNER_HUMAN, "forex", "s24 test: genuine re-engage must NOT heal the flip", "t24-lau-heal-1");
    const healRelease = await releaseAs(client, OWNER_HUMAN, "forex", "s24 test: genuine release must NOT transact on flipped state", "t24-lau-heal-2");
    const transAfter = await count(client, "freeze_transitions");
    // §24 merge (R6-1 × trans): the enforcement read now replays the
    // ledger, so reading the flipped state throws FREEZE_STATE_CORRUPT
    // instead of surfacing it — strictly stronger than the §23
    // behaviour this check was written against. The flipped row itself
    // is verified unchanged by a direct SQL read (not the enforcement
    // read, which now refuses it).
    const readAfterFlip = await throwsWith(() => readFreezeStateStandalone(client as never), /FREEZE_STATE_CORRUPT|ledger mismatch/);
    const flippedRow = (await q(client, "SELECT active, version FROM freeze_state WHERE scope = 'forex'"))[0]!;
    // Checksum-tampered flip (no recompute; version+1 so the DB's own
    // freeze_state_guard trigger stays out of the way — the stale
    // checksum is what the module gate must catch).
    await client.execute("UPDATE freeze_state SET active = 1, version = version + 1 WHERE scope = 'meme'");
    const tampered = await engageAs(client, OWNER_HUMAN, "meme", "s24 test: engage on checksum-tampered state", "t24-lau-tamper-1");
    // Control: a genuine engage on an untouched, ledger-consistent
    // scope (global, still seed v0) works — the gate blocks only
    // inconsistent state. (Restoring forex by SQL would itself be a
    // naked write; the legitimate recovery from a naked flip is a
    // forensic review + a forged-row-free repair, not another flip.)
    const control = await engageAs(client, OWNER_HUMAN, "global", "s24 test: engage works on ledger-consistent state", "t24-lau-control-1");
    check("T24-05", "R6-3", "R6-3: a checksum-valid naked flip passes the row validator but the next genuine engage AND release are both refused with a ledger-mismatch reason, no transition row is written and the flipped state is unchanged; a checksum-tampered flip is refused as corrupt state; a genuine engage on an untouched ledger-consistent scope still succeeds",
      snapBefore.forex.version === 2 && snapBefore.forex.active === false
      && validatorSeesIt === false
      && healEngage.ok === false && /ledger mismatch/.test(healEngage.reason ?? "")
      && healRelease.ok === false && /ledger mismatch/.test(healRelease.reason ?? "")
      && transAfter === transBefore && readAfterFlip.threw && flippedRow.active === 1 && flippedRow.version === 3
      && tampered.ok === false && /ledger mismatch|freeze state corrupt/.test(tampered.reason ?? "")
      && control.ok === true,
      `vBefore=${snapBefore.forex.version} validatorSeesFlip=${validatorSeesIt} healEngage=${healEngage.ok} healRelease=${healRelease.ok} transBefore=${transBefore} transAfter=${transAfter} readAfterFlipThrew=${readAfterFlip.threw} flippedStillV3=${flippedRow.version} tampered=${tampered.ok} control=${control.ok} healEngageReason=${healEngage.reason ?? ""} healReleaseReason=${healRelease.reason ?? ""} tamperedReason=${tampered.reason ?? ""}`);
    client.close();
  }

  /* ================= T24-06 — setFreeze action layer still enforces ================= */
  {
    const { client, db } = await freshDb("action");
    const before = await freezeSnapshot(client);
    const agent = await throwsWith(() => call(db, "setFreeze", OWNER_AGENT, { scope: "forex", on: true, reason: "s24 test: agent must not engage", operationId: "t24-act-agent" }), /Human owner required/);
    const sched = await throwsWith(() => call(db, "setFreeze", SCHEDULE, { scope: "forex", on: true, reason: "s24 test: schedule must not engage", operationId: "t24-act-sched" }), /Human owner required/);
    const peer = await throwsWith(() => call(db, "setFreeze", PEER, { scope: "forex", on: true, reason: "s24 test: peer must not engage", operationId: "t24-act-peer" }), /Human owner required/);
    const unauth = await throwsWith(() => call(db, "setFreeze", undefined, { scope: "forex", on: true, reason: "s24 test: unauth must not engage", operationId: "t24-act-unauth" }), /Human owner required/);
    const cfRelease = await throwsWith(() => call(db, "setFreeze", CLOUDFLARE_OWNER, { scope: "forex", on: false, reason: "s24 test: cloudflare release refused", operationId: "t24-act-cf-rel" }), /requires the local runtime/);
    const after = await freezeSnapshot(client);
    check("T24-06", "ACTION", "setFreeze still refuses owner_agent/schedule/peer/unauthenticated and Cloudflare release, with zero state change across all five refused attempts",
      agent.threw && sched.threw && peer.threw && unauth.threw && cfRelease.threw && JSON.stringify(before) === JSON.stringify(after),
      `refusals=${[agent.threw, sched.threw, peer.threw, unauth.threw, cfRelease.threw].filter(Boolean).length}/5 unchanged=${JSON.stringify(before) === JSON.stringify(after)}`);
    client.close();
  }

  /* ================= T24-KS-01 — confirmation is required ================= */
  {
    const { client, db } = await freshDb("ks-confirm");
    const ksBefore = Number((await q(client, "SELECT kill_switch FROM account WHERE id = 1"))[0]!.kill_switch);
    const auditBefore = await count(client, "audit_events");
    const noConfirm = await throwsWith(() => call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true }), /confirmation is required/);
    const falseConfirm = await throwsWith(() => call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: false, expectedCurrent: false, reason: KS_REASON, operationId: "t24-ks-nc-2" }), /confirmation is required/);
    const noReason = await throwsWith(() => call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, operationId: "t24-ks-nc-3" }), /reason of at least 10/);
    const shortReason = await throwsWith(() => call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: "too short", operationId: "t24-ks-nc-4" }), /reason of at least 10/);
    const noExpected = await throwsWith(() => call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, reason: KS_REASON, operationId: "t24-ks-nc-5" }), /expectedCurrent/);
    const ksAfter = Number((await q(client, "SELECT kill_switch FROM account WHERE id = 1"))[0]!.kill_switch);
    const auditAfter = await count(client, "audit_events");
    check("T24-KS-01", "KS-CONFIRM", "setKillSwitch refuses a bare call, confirmed:false, a missing/short reason and a missing expectedCurrent — all before any DB write (switch and audit counts unchanged)",
      noConfirm.threw && falseConfirm.threw && noReason.threw && shortReason.threw && noExpected.threw
      && ksBefore === 0 && ksAfter === 0 && auditBefore === auditAfter,
      `refusals=${[noConfirm.threw, falseConfirm.threw, noReason.threw, shortReason.threw, noExpected.threw].filter(Boolean).length}/5 ks=${ksBefore}->${ksAfter} audit=${auditBefore}->${auditAfter}`);
    client.close();
  }

  /* ================= T24-KS-02 — stale UI state (the Dec-10 shape) ================= */
  {
    const { client, db } = await freshDb("ks-stale");
    // Engage with a correct confirmation.
    const eng = await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: KS_REASON, operationId: "t24-ks-st-eng-1" }) as { ok: boolean; verifiedState?: boolean };
    // Dec-10 shape, engage direction: the owner "engages" a switch
    // that is ALREADY on (dialog showed OFF, server is ON). This must
    // be a harmless alreadyInState no-op — never a release.
    const dec10Engage = await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: KS_REASON, operationId: "t24-ks-st-eng-2" }) as { ok: boolean; alreadyInState?: boolean; verifiedState?: boolean };
    const stillOn = Number((await q(client, "SELECT kill_switch FROM account WHERE id = 1"))[0]!.kill_switch);
    // Dec-10 shape, release direction: the owner "releases" a switch
    // that is ALREADY off. Also a no-op, recorded by the service.
    const rel = await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: KS_REASON, operationId: "t24-ks-st-rel-1" }) as { ok: boolean; verifiedState?: boolean };
    const dec10Release = await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: KS_REASON, operationId: "t24-ks-st-rel-2" }) as { ok: boolean; alreadyInState?: boolean; verifiedState?: boolean };
    const stillOff = Number((await q(client, "SELECT kill_switch FROM account WHERE id = 1"))[0]!.kill_switch);
    // True stale refusals: the dialog showed the OPPOSITE of the
    // server state while a real flip is pending.
    const staleEngage = await throwsWith(() => call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: true, reason: KS_REASON, operationId: "t24-ks-st-eng-3" }), /state changed since the confirmation was shown/);
    await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: KS_REASON, operationId: "t24-ks-st-eng-4" });
    const staleRelease = await throwsWith(() => call(db, "setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: false, reason: KS_REASON, operationId: "t24-ks-st-rel-3" }), /state changed since the confirmation was shown/);
    const finalOn = Number((await q(client, "SELECT kill_switch FROM account WHERE id = 1"))[0]!.kill_switch);
    check("T24-KS-02", "KS-STALE", "Dec-10 shapes are harmless no-ops (engage-when-on stays ON with alreadyInState, release-when-off stays OFF); a genuinely stale confirmation (dialog showed the opposite of the server while a flip is pending) is refused in both directions",
      eng.ok === true && eng.verifiedState === true
      && dec10Engage.ok === true && dec10Engage.alreadyInState === true && stillOn === 1
      && rel.ok === true && rel.verifiedState === false
      && dec10Release.ok === true && dec10Release.alreadyInState === true && stillOff === 0
      && staleEngage.threw && staleRelease.threw && finalOn === 1,
      `eng=${eng.ok} dec10EngageAlready=${dec10Engage.alreadyInState} stillOn=${stillOn} rel=${rel.ok} dec10ReleaseAlready=${dec10Release.alreadyInState} stillOff=${stillOff} staleEngageRefused=${staleEngage.threw} staleReleaseRefused=${staleRelease.threw} finalOn=${finalOn}`);
    client.close();
  }

  /* ================= T24-KS-03 — duplicates, conflicts, concurrency ================= */
  {
    const { client, db } = await freshDb("ks-dupe");
    // Duplicate release, same operationId: one flip, one audit row.
    await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: KS_REASON, operationId: "t24-ks-dp-eng-1" });
    const rel1 = await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: KS_REASON, operationId: "t24-ks-dp-rel-1" }) as { ok: boolean; replayed?: boolean };
    const rel2 = await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: KS_REASON, operationId: "t24-ks-dp-rel-1" }) as { ok: boolean; replayed?: boolean };
    const relAudit = await count(client, "audit_events", "WHERE event_id = 't24-ks-dp-rel-1'");
    // Duplicate engage, same operationId: one flip, replayed.
    const eng1 = await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: KS_REASON, operationId: "t24-ks-dp-eng-2" }) as { ok: boolean; replayed?: boolean };
    const eng2 = await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: KS_REASON, operationId: "t24-ks-dp-eng-2" }) as { ok: boolean; replayed?: boolean };
    // Engage dedup evidence is the intent row (the protective audit
    // event carries a generated evt_ id, not the operationId).
    const engIntent = await count(client, "operation_intents", "WHERE operation_id = 't24-ks-dp-eng-2'");
    // Conflicting reuse: the same operationId for the other direction.
    const conflict = await throwsWith(() => call(db, "setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: KS_REASON, operationId: "t24-ks-dp-eng-2" }), /different action/);
    // Concurrent double-click: 10 releases, one operationId.
    await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: KS_REASON, operationId: "t24-ks-dp-eng-3" });
    const hammer = await Promise.all(Array.from({ length: 10 }, () =>
      call(db, "setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: KS_REASON, operationId: "t24-ks-dp-hammer-1" }) as Promise<{ ok: boolean; replayed?: boolean }>));
    const hammerAudit = await count(client, "audit_events", "WHERE event_id = 't24-ks-dp-hammer-1'");
    const hammerReplayed = hammer.filter((r) => r.replayed === true).length;
    const ksFinal = Number((await q(client, "SELECT kill_switch FROM account WHERE id = 1"))[0]!.kill_switch);
    check("T24-KS-03", "KS-DUPE", "Duplicate release/engage with one operationId replay the stored result (1 flip, 1 audit row each); reusing an operationId for the other direction is refused as a conflict; 10 concurrent releases with one operationId produce 1 audit row and 9 replays",
      rel1.ok === true && rel2.replayed === true && relAudit === 1
      && eng1.ok === true && eng2.replayed === true && engIntent === 1
      && conflict.threw && hammer.every((r) => r.ok) && hammerAudit === 1 && hammerReplayed === 9 && ksFinal === 0,
      `relReplay=${rel2.replayed} relAudit=${relAudit} engReplay=${eng2.replayed} engIntent=${engIntent} conflict=${conflict.threw} hammerOk=${hammer.filter((r) => r.ok).length}/10 hammerAudit=${hammerAudit} hammerReplayed=${hammerReplayed} ksFinal=${ksFinal}`);
    client.close();
  }

  /* ================= T24-KS-04 — concurrent conflicting submissions ================= */
  {
    const { client, db } = await freshDb("ks-conflict");
    // 5 engages + 5 releases, distinct operationIds, racing from OFF.
    // Serialised: both directions land in some order, both audited,
    // final state consistent with the audit trail (agents paused iff
    // an engage landed last — agents stay paused either way, since a
    // release never resumes them).
    const race = await Promise.all(Array.from({ length: 10 }, (_, i) =>
      i % 2 === 0
        ? call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: KS_REASON, operationId: `t24-ks-race-eng-${i}` }) as Promise<{ ok: boolean }>
        : call(db, "setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: KS_REASON, operationId: `t24-ks-race-rel-${i}` }) as Promise<{ ok: boolean }>));
    const ksFinal = Number((await q(client, "SELECT kill_switch FROM account WHERE id = 1"))[0]!.kill_switch);
    const engAudits = await count(client, "audit_events", "WHERE action = 'kill_switch_engaged'");
    const relAudits = await count(client, "audit_events", "WHERE action = 'kill_switch_released'");
    const allOk = race.every((r) => r.ok);
    // Agent pauses are best-effort inside engageProtectiveShutdown: a
    // pause that races a concurrent release's write lock can be lost
    // while the switch flip itself lands (the switch is the safety
    // state; pauses are secondary — §17-B design). So the pause is
    // asserted SEQUENTIALLY after the race: release (if on), then a
    // fresh engage, which must flip and pause.
    await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: ksFinal === 1, reason: KS_REASON, operationId: "t24-ks-race-rel-1" });
    const reEngage = await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: KS_REASON, operationId: "t24-ks-race-reeng-1" }) as { ok: boolean };
    const jarvis = (await q(client, "SELECT status FROM agents WHERE name = 'Jarvis'"))[0]!.status;
    check("T24-KS-04", "KS-RACE", "10 concurrent opposite-direction submissions (distinct ids) all succeed serialised, both directions are audited, the final switch state is a single consistent value; a sequential re-engage afterwards pauses the agent (pauses are best-effort inside a race, the switch is the safety state)",
      allOk && (ksFinal === 0 || ksFinal === 1) && engAudits >= 1 && relAudits >= 1 && reEngage.ok === true && jarvis === "paused",
      `allOk=${allOk} ksFinal=${ksFinal} engAudits=${engAudits} relAudits=${relAudits} reEngage=${reEngage.ok} jarvis=${jarvis}`);
    client.close();
  }

  /* ================= T24-KS-05 — authorisation + freeze gate ================= */
  {
    const { client, db } = await freshDb("ks-auth");
    const peer = await throwsWith(() => call(db, "setKillSwitch", PEER, { enabled: true, confirmed: true, expectedCurrent: false, reason: KS_REASON, operationId: "t24-ks-au-peer" }), /Owner authority required/);
    const sched = await throwsWith(() => call(db, "setKillSwitch", SCHEDULE, { enabled: true, confirmed: true, expectedCurrent: false, reason: KS_REASON, operationId: "t24-ks-au-sched" }), /Owner authority required/);
    const unauth = await throwsWith(() => call(db, "setKillSwitch", undefined, { enabled: true, confirmed: true, expectedCurrent: false, reason: KS_REASON, operationId: "t24-ks-au-unauth" }), /Owner authority required/);
    // Owner-agent delegate CAN transition with confirmation (requireOwner
    // is unchanged by §24 — human-only for the kill switch is an open
    // owner decision, not invented here).
    const agentEng = await call(db, "setKillSwitch", OWNER_AGENT, { enabled: true, confirmed: true, expectedCurrent: false, reason: KS_REASON, operationId: "t24-ks-au-agent-1" }) as { ok: boolean; verifiedState?: boolean };
    // Freeze gate: releasing while frozen is refused server-side.
    await engageAs(client, OWNER_HUMAN, "forex", "s24 test: freeze before kill-switch release", "t24-ks-au-frz-1");
    const frozenRel = await throwsWith(() => call(db, "setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: KS_REASON, operationId: "t24-ks-au-frz-rel-1" }), /freeze_active:forex/);
    const stillOn = Number((await q(client, "SELECT kill_switch FROM account WHERE id = 1"))[0]!.kill_switch);
    check("T24-KS-05", "KS-AUTH", "Kill-switch transitions refuse peer/schedule/unauthenticated callers; the owner-agent delegate succeeds with confirmation (documented, unchanged); a confirmed release while the Forex freeze is active is refused server-side and the switch stays ON",
      peer.threw && sched.threw && unauth.threw && agentEng.ok === true && agentEng.verifiedState === true && frozenRel.threw && stillOn === 1,
      `peer=${peer.threw} sched=${sched.threw} unauth=${unauth.threw} agentEng=${agentEng.ok} frozenRelRefused=${frozenRel.threw} stillOn=${stillOn}`);
    client.close();
  }

  /* ================= T24-KS-06 — client workflow logic (no browser) ================= */
  {
    // Payload: enabled is always the negation of the displayed state;
    // expectedCurrent is the displayed state; the reason is trimmed.
    const pEng = buildKillSwitchConfirmation(false, "  s24 test: engaging with padded reason  ", "t24-ks-logic-1");
    const pRel = buildKillSwitchConfirmation(true, "s24 test: releasing", "t24-ks-logic-2");
    const ids = new Set([newKillSwitchOperationId(), newKillSwitchOperationId(), newKillSwitchOperationId()]);
    const descEng = describeKillSwitchTransition(false);
    const descRel = describeKillSwitchTransition(true);
    const valShort = validateKillSwitchConfirmationInput("short", true);
    const valNoAck = validateKillSwitchConfirmationInput(KS_REASON, false);
    const valOk = validateKillSwitchConfirmationInput(KS_REASON, true);
    const verifiedMatch = isKillSwitchVerified(true, true) && isKillSwitchVerified(false, false);
    const verifiedMismatch = !isKillSwitchVerified(false, true) && !isKillSwitchVerified(true, false) && !isKillSwitchVerified(null, true) && !isKillSwitchVerified(undefined, false);
    check("T24-KS-06", "KS-LOGIC", "Client workflow helpers: payload toggles from the displayed state (enabled=!current, expectedCurrent=current, reason trimmed, operationId kept); engage/release copy is distinct (different titles/labels/tones); validation requires a ≥10-char reason + acknowledgement; verification is true only on an exact state match (null/undefined server state never verifies)",
      pEng.enabled === true && pEng.expectedCurrent === false && pEng.confirmed === true && pEng.reason === "s24 test: engaging with padded reason" && pEng.operationId === "t24-ks-logic-1"
      && pRel.enabled === false && pRel.expectedCurrent === true
      && ids.size === 3
      && descEng.tone === "engage" && descRel.tone === "release" && descEng.title !== descRel.title && descEng.confirmLabel !== descRel.confirmLabel
      && valShort !== null && valNoAck !== null && valOk === null
      && verifiedMatch && verifiedMismatch,
      `pEng=${JSON.stringify(pEng)} pRelEnabled=${pRel.enabled} uniqueIds=${ids.size} tones=${descEng.tone}/${descRel.tone} valShort=${valShort !== null} valNoAck=${valNoAck !== null} valOk=${valOk === null} verifiedMatch=${verifiedMatch} verifiedMismatch=${verifiedMismatch}`);
  }

  /* ================= SUMMARY ================= */
  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass);
  console.log(`\n==== section24-transitions: ${passed}/${results.length} PASS ====`);
  for (const g of [...new Set(results.map((r) => r.group))]) {
    const gr = results.filter((r) => r.group === g);
    console.log(`  ${g}: ${gr.filter((r) => r.pass).length} pass / ${gr.filter((r) => !r.pass).length} fail`);
  }
  if (failed.length > 0) {
    console.log("FAILURES:");
    for (const f of failed) console.log(`  ${f.id} ${f.title} :: ${f.detail}`);
    process.exit(1);
  }
}

await main();
