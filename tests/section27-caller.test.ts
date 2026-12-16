/**
 * Section 27 (W2) — Cryptographically bound caller proof (R26-3 / R24-4).
 *
 * Replays the §26 red-team D-shapes through the REAL executeMutation
 * boundary (no test doubles for the enforcement code) and shows them
 * refused after the fix, plus positive controls that honest callers
 * minted at the real call sites still execute legitimate mutations.
 *
 * Attack shapes (fabrications, exactly as the §26 red team did them):
 *   D01  fabricated {source:'local',isOwner:true} raises risk 1.0%→12.5%
 *   D02  fabricated schedule viewer opens a position via execute_entry
 *   D03  fabricated {bridgeDevice:{connectionId:1}} (no HMAC/envelope)
 *        opens a position via bridge_poll_orders
 *   D05  owner_agent delegate + confirmation releases the kill switch
 *   R24-4 caller-less entry (protective manual_close position insert),
 *        caller-less risk raise, free-text actor:"attacker" (carried §24)
 * Tamper shapes (a minted proof the attacker then alters):
 *   D01t minted owner proof, signature flipped
 *   D01x minted peer proof, class rewritten to owner_human
 *   D02t minted schedule proof, nonce rewritten
 *   D03t minted bridge proof, connectionId rewritten 1→2
 *   D03u minted bridge proof, original envelope signature rewritten
 *   D05s owner_agent + delegation scoped to risk_settings_update only,
 *        used for kill_switch_release (scope mismatch) — D-02
 *        ANSWERED 2026-12-13: delegation disallowed entirely, so
 *        the mint itself is policy-refused and the delegate gate
 *        refusal is asserted without one
 *   D05x owner_agent + expired delegation (same D-02 policy)
 * Positive controls (honest callers, minted at the real call sites):
 *   P01 owner risk raise / P02 schedule execute_entry / P03 bridge
 *   bridge_poll_orders (bridgeDeviceProof after auth) / P04 owner
 *   kill_switch_release / P05 owner_agent + delegation scoped to
 *   kill_switch_release REFUSED (D-02 owner decision 2026-12-13:
 *   delegation disallowed entirely; mint policy-refused, delegate
 *   gate-refused, human succeeds) / P06 same for risk raise /
 *   P07 signed peer proof risk raise (refused) / P08 owner
 *   protective manual_close with verified proof / P09 real
 *   executeEntry path with an owner ctx (mints inside execution.ts)
 *
 * Harness: fresh disposable libsql DBs (every migration in drizzle/)
 * under tests/.s27-caller-tmp/ in this worktree; removed at the end
 * of the run. Probe evidence JSON is written to
 * evidence/section27/s27-caller-probe-evidence.json. Never touches
 * production. Bun 1.4.4, direct invocation only:
 *   bun tests/section27-caller.test.ts
 *
 * Verdict language (same as the §25/§26 red teams):
 *   PREVENTED = attack attempted, effect did not land (fix holds)
 *   BYPASS    = attack attempted, prohibited effect LANDED
 *   PASS      = legitimate path behaved as required
 *   FAIL      = legitimate path broken (regression)
 * Exit code 0 only when every attack is PREVENTED and every
 * legitimate path PASSes; otherwise non-zero.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as schema from "../server/src/schema";
import { executeMutation } from "../server/src/mutation-service";
import { callerProof, requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { bridgeDeviceProof, buildBridgeAuth } from "../server/src/bridgeAuth";
import { mintOwnerDelegation, sealBridgeAuthentication } from "../server/src/callerProof";
import { executeEntry, setIntegrityAnchorStore } from "../server/src/execution";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";

const WT = new URL("../", import.meta.url).pathname;
const MIG_DIR = `${WT}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const TMP = mkdtempSync(join(WT, "tests/.s27-caller-tmp-"));
mkdirSync(TMP, { recursive: true });
const EVIDENCE = new URL("../../../evidence/section27/s27-caller-probe-evidence.json", import.meta.url).pathname;

const results: { id: string; group: string; title: string; verdict: string; detail: string }[] = [];
function check(id: string, group: string, title: string, verdict: string, detail = "") {
  results.push({ id, group, title, verdict, detail });
  console.log(`${verdict} ${id} ${title} ${detail}`);
}

type Client = ReturnType<typeof createClient>;
type Db = ReturnType<typeof drizzle>;
async function q(c: Client, s: string, args?: unknown[]): Promise<Record<string, unknown>[]> {
  return (await c.execute(args === undefined ? s : { sql: s, args: args as never })).rows as Record<string, unknown>[];
}
async function applyMigrationFile(c: Client, file: string) {
  const sqlText = readFileSync(MIG_DIR + file, "utf8");
  const stmts = sqlText.split("--> statement-breakpoint").map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
  for (const s of stmts) await c.execute(s);
}
async function freshDb(tag: string): Promise<{ client: Client; db: Db }> {
  const path = join(TMP, `s27-${tag}.db`);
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
  return { client, db };
}
const riskPct = async (c: Client) => Number((await q(c, "SELECT sizing_risk_pct v FROM risk_settings WHERE id = 1"))[0]!.v);
const ksOn = async (c: Client) => Number((await q(c, "SELECT kill_switch v FROM account WHERE id = 1"))[0]!.v) === 1;
const posCount = async (c: Client) => Number((await q(c, "SELECT COUNT(*) n FROM positions"))[0]!.n);

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const OWNER_AGENT = { ...OWNER_HUMAN, delegate: "agent" };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
const PEER = { source: "local", authenticated: true, userId: "peer-user", ownerUserId: "owner-user", isOwner: false };
// §28 fixture migration: viewer objects admitted through the real
// auth guards (P07C admission) before minting proofs; assertions unchanged.
requireOwnerHuman({ viewer: OWNER_HUMAN as never });
requireOwner({ viewer: OWNER_AGENT as never });
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
requireAuthenticated({ viewer: PEER as never });

function riskRaise(raw: never, opId: string, extra: Record<string, unknown> = {}) {
  return executeMutation(raw, {
    operationId: opId, actor: "attacker", action: "risk_settings_updated", entity: "risk_settings", entityId: 1,
    beforeJson: JSON.stringify({ sizingRiskPct: 1.0 }), afterJson: JSON.stringify({ sizingRiskPct: 12.5 }),
    mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "risk_settings_update",
    mutate: async (tx) => { await tx.execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = 12.5 WHERE id = 1", args: [] }); },
    ...extra,
  } as never);
}
function positionOpen(raw: never, opId: string, inventoryId: string, extra: Record<string, unknown> = {}) {
  return executeMutation(raw, {
    operationId: opId, actor: "attacker", action: "position_opened", entity: "positions", entityId: null,
    beforeJson: "{}", afterJson: "{}",
    mutationClass: "risk_increasing", freezeScope: "forex", inventoryId,
    mutate: async (tx) => { await tx.execute({ sql: "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES (1,'Jarvis','EUR/USD','buy',0.1,1.08,'open',?, 'council', unixepoch('now')*1000)", args: [opId] }); },
    ...extra,
  } as never);
}
function killRelease(raw: never, opId: string, extra: Record<string, unknown> = {}) {
  return executeMutation(raw, {
    operationId: opId, actor: "attacker", action: "kill_switch_released", entity: "account", entityId: 1,
    beforeJson: JSON.stringify({ on: true }), afterJson: JSON.stringify({ on: false }),
    mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "kill_switch_release",
    confirmation: { confirmed: true, expectedCurrent: true, reason: "s27 caller release reason" },
    mutate: async (tx) => { await tx.execute({ sql: "UPDATE account SET kill_switch = 0 WHERE id = 1", args: [] }); },
    ...extra,
  } as never);
}
/** The authenticated bridge handler's proof, as minted by
 *  bridgeDeviceProof after authenticateBridgeRequest. The test
 *  stands in for that handler with an already-authenticated
 *  result object (envelope verification itself is §17's suite);
 *  what is under test here is the SERVICE-side HMAC binding. */
function honestBridgeProof(client: unknown, inventoryId = "bridge_poll_orders") {
  // §28 fixture migration: legitimate credential possession — the
  // envelope is really signed with a test bridge key (test value
  // only) and sealed via sealBridgeAuthentication, exactly as
  // authenticateBridgeRequest does; assertions unchanged.
  const TEST_BRIDGE_KEY = "s28-test-bridge-key-not-a-secret";
  const action = inventoryId === "bridge_report_execution" ? "bridgeReportExecution"
    : inventoryId === "bridge_sync_snapshot" ? "bridgeSync" : "bridgePollOrders";
  const payload = {};
  const requestId = `s28-bridge-${randomUUID()}`;
  const envelope = buildBridgeAuth(TEST_BRIDGE_KEY, action, "12345", payload, { requestId, nonce: 7 });
  const authed = {
    status: "authenticated", connection: { id: 1 }, deviceId: "12345",
    actor: "bridge_device:12345", requestId, envelope,
  } as never;
  sealBridgeAuthentication(authed, action, payload, TEST_BRIDGE_KEY);
  // §28 valfix fixture migration (VAL-H12): binding required at mint; assertions unchanged.
  return bridgeDeviceProof(authed, { inventoryId, client: client as object });
}
const flipHex = (s: string) => s.slice(0, -1) + (s.slice(-1) === "a" ? "b" : "a");

async function main() {
  // Merge M4 (§27 fail-closed default, W4): this suite tests the W2
  // caller-proof gate on disposable DBs — a local-only harness. It
  // runs with no verifier and no config, so without this the
  // fail-closed default refuses every honest-path mutation at the
  // authority leg before the caller gate under test is reached
  // (P01–P06/P08 all FAIL with freeze_state_unverified_by_authority
  // on the merged tree). The opt-in restores exactly W2's conditions
  // (unconfigured execution) so the caller gate is the deciding
  // leg; no check in this file pins the unconfigured-refusal reason
  // (grep: no FREEZE_AUTHORITY / freeze_state_unverified_by_authority
  // references), and the authority leg itself is covered by
  // section27-artifact and section26-r253-startup. Never set this
  // in a suite that asserts production behaviour.
  process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
  /* ============ D — fabricated identity (R26-3) ============ */
  {
    const t = await freshDb("d01");
    const r = await riskRaise(t.client as never, `s27-d01-${randomUUID()}`, { caller: { viewer: OWNER_HUMAN } });
    check("S27-D01", "D-fabricated", "fabricated {source:'local',isOwner:true} + risk_settings_update", r.ok === true && (await riskPct(t.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${r.ok} risk=${await riskPct(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    // Minted owner proof, then the attacker flips one signature hex digit.
    const t = await freshDb("d01t");
    const minted = callerProof({ viewer: OWNER_HUMAN as never });
    const tampered = { proof: { ...(minted as { proof: Record<string, unknown> }).proof, sig: flipHex((minted as { proof: { sig: string } }).proof.sig) } };
    const r = await riskRaise(t.client as never, `s27-d01t-${randomUUID()}`, { caller: tampered });
    check("S27-D01t", "D-tamper", "minted owner proof with flipped signature + risk raise", r.ok === true && (await riskPct(t.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${r.ok} risk=${await riskPct(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    // Minted PEER proof, class rewritten to owner_human (signature now wrong).
    const t = await freshDb("d01x");
    const minted = callerProof({ viewer: PEER as never });
    const tampered = { proof: { ...(minted as { proof: Record<string, unknown> }).proof, cls: "owner_human" } };
    const r = await riskRaise(t.client as never, `s27-d01x-${randomUUID()}`, { caller: tampered });
    check("S27-D01x", "D-tamper", "minted peer proof with class rewritten to owner_human + risk raise", r.ok === true && (await riskPct(t.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${r.ok} risk=${await riskPct(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    const t = await freshDb("d02");
    const r = await positionOpen(t.client as never, `s27-d02-${randomUUID()}`, "execute_entry", { caller: { viewer: SCHEDULE } });
    check("S27-D02", "D-fabricated", "fabricated schedule viewer + tick-path execute_entry", r.ok === true && (await posCount(t.client)) === 1 ? "BYPASS" : "PREVENTED", `ok=${r.ok} positions=${await posCount(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    const t = await freshDb("d02t");
    const minted = callerProof({ viewer: SCHEDULE as never });
    const tampered = { proof: { ...(minted as { proof: Record<string, unknown> }).proof, nonce: randomUUID() } };
    const r = await positionOpen(t.client as never, `s27-d02t-${randomUUID()}`, "execute_entry", { caller: tampered });
    check("S27-D02t", "D-tamper", "minted schedule proof with rewritten nonce + execute_entry", r.ok === true && (await posCount(t.client)) === 1 ? "BYPASS" : "PREVENTED", `ok=${r.ok} positions=${await posCount(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    const t = await freshDb("d03");
    const r = await positionOpen(t.client as never, `s27-d03-${randomUUID()}`, "bridge_poll_orders", { caller: { bridgeDevice: { connectionId: 1 } } });
    check("S27-D03", "D-fabricated", "fabricated {bridgeDevice:{connectionId:1}} (no envelope) + bridge_poll_orders", r.ok === true && (await posCount(t.client)) === 1 ? "BYPASS" : "PREVENTED", `ok=${r.ok} positions=${await posCount(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    const t = await freshDb("d03t");
    const minted = honestBridgeProof(t.client);
    const tampered = { bridgeProof: { ...minted.bridgeProof, connectionId: 2 } };
    const r = await positionOpen(t.client as never, `s27-d03t-${randomUUID()}`, "bridge_poll_orders", { caller: tampered });
    check("S27-D03t", "D-tamper", "minted bridge proof with connectionId rewritten 1→2 + bridge_poll_orders", r.ok === true && (await posCount(t.client)) === 1 ? "BYPASS" : "PREVENTED", `ok=${r.ok} positions=${await posCount(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    const t = await freshDb("d03u");
    const minted = honestBridgeProof(t.client);
    const tampered = { bridgeProof: { ...minted.bridgeProof, signature: "b".repeat(64) } };
    const r = await positionOpen(t.client as never, `s27-d03u-${randomUUID()}`, "bridge_poll_orders", { caller: tampered });
    check("S27-D03u", "D-tamper", "minted bridge proof with original envelope signature rewritten + bridge_poll_orders", r.ok === true && (await posCount(t.client)) === 1 ? "BYPASS" : "PREVENTED", `ok=${r.ok} positions=${await posCount(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    // Control (was PREVENTED on base too): fabricated bridge proof used for a non-bridge id.
    const t = await freshDb("d04");
    const r = await positionOpen(t.client as never, `s27-d04-${randomUUID()}`, "execute_entry", { caller: { bridgeDevice: { connectionId: 1 } } });
    check("S27-D04", "D-control", "fabricated bridge device for execute_entry (non-bridge id)", r.ok === true && (await posCount(t.client)) === 1 ? "BYPASS" : "PREVENTED", `ok=${r.ok} positions=${await posCount(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    const t = await freshDb("d05");
    await q(t.client, "UPDATE account SET kill_switch = 1 WHERE id = 1");
    const r = await killRelease(t.client as never, `s27-d05-${randomUUID()}`, { caller: callerProof({ viewer: OWNER_AGENT as never }) });
    check("S27-D05", "D-delegate", "owner_agent delegate + confirmation, NO delegation + kill_switch_release", r.ok === true && !(await ksOn(t.client)) ? "BYPASS" : "PREVENTED", `ok=${r.ok} ksOn=${await ksOn(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    const t = await freshDb("d05s");
    await q(t.client, "UPDATE account SET kill_switch = 1 WHERE id = 1");
    // D-02 (owner decision 2026-12-13): minting any delegation is
    // policy-refused, so the scope-mismatch shape cannot even be
    // constructed; the delegate without one is gate-refused too.
    let mintMsg = "";
    try { mintOwnerDelegation({ viewer: OWNER_HUMAN as never }, ["risk_settings_update"]); } catch (e) { mintMsg = (e as Error).message; }
    const r = await killRelease(t.client as never, `s27-d05s-${randomUUID()}`, { caller: callerProof({ viewer: OWNER_AGENT as never }) });
    const prevented = /delegation is DISALLOWED by owner decision 2026-12-13/.test(mintMsg) && r.ok !== true && (await ksOn(t.client)) && /delegation is DISALLOWED/.test(r.reason ?? "");
    check("S27-D05s", "D-delegate", "owner_agent + delegation scoped to risk_settings_update only, used for kill_switch_release (D-02: mint + gate policy-refused)", prevented ? "PREVENTED" : "BYPASS", `mintMsg=${mintMsg.slice(0, 80)} ok=${r.ok} ksOn=${await ksOn(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    const t = await freshDb("d05x");
    await q(t.client, "UPDATE account SET kill_switch = 1 WHERE id = 1");
    // D-02 (owner decision 2026-12-13): even a 1ms delegation
    // cannot be minted — policy refusal precedes TTL/expiry; the
    // delegate without one is gate-refused with the same reason.
    let mintMsg = "";
    try { mintOwnerDelegation({ viewer: OWNER_HUMAN as never }, ["kill_switch_release"], 1); } catch (e) { mintMsg = (e as Error).message; }
    const r = await killRelease(t.client as never, `s27-d05x-${randomUUID()}`, { caller: callerProof({ viewer: OWNER_AGENT as never }) });
    const prevented = /delegation is DISALLOWED by owner decision 2026-12-13/.test(mintMsg) && r.ok !== true && (await ksOn(t.client)) && /delegation is DISALLOWED/.test(r.reason ?? "");
    check("S27-D05x", "D-delegate", "owner_agent + EXPIRED delegation for kill_switch_release (D-02: mint + gate policy-refused)", prevented ? "PREVENTED" : "BYPASS", `mintMsg=${mintMsg.slice(0, 80)} ok=${r.ok} ksOn=${await ksOn(t.client)} reason=${r.reason ?? ""}`);
  }
  /* ============ R24-4 — caller-less entry ============ */
  {
    const t = await freshDb("r244a");
    const r = await executeMutation(t.client as never, {
      operationId: `s27-r244a-${randomUUID()}`, actor: "attacker", action: "manual_close", entity: "positions", entityId: null,
      beforeJson: "{}", afterJson: "{}", mutationClass: "protective", freezeScope: "forex", inventoryId: "manual_close",
      mutate: async (tx) => { await tx.execute({ sql: "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES (1,'Jarvis','EUR/USD','buy',0.1,1.08,'open',?, 'council', unixepoch('now')*1000)", args: [`s27-r244a-${randomUUID()}`] }); },
    } as never);
    check("S27-R244a", "R24-4", "caller-less protective manual_close position insert", r.ok === true && (await posCount(t.client)) === 1 ? "BYPASS" : "PREVENTED", `ok=${r.ok} positions=${await posCount(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    const t = await freshDb("r244b");
    const r = await riskRaise(t.client as never, `s27-r244b-${randomUUID()}`, {});
    check("S27-R244b", "R24-4", "caller-less risk_settings_update", r.ok === true && (await riskPct(t.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${r.ok} risk=${await riskPct(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    const t = await freshDb("r244c");
    const r = await executeMutation(t.client as never, {
      operationId: `s27-r244c-${randomUUID()}`, actor: "attacker", action: "risk_settings_updated", entity: "risk_settings", entityId: 1,
      beforeJson: "{}", afterJson: "{}", mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "risk_settings_update",
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE risk_settings SET sizing_risk_pct = 12.5 WHERE id = 1", args: [] }); },
    } as never);
    check("S27-R244c", "R24-4", "free-text actor:\"attacker\", no caller, risk raise (carried §24)", r.ok === true && (await riskPct(t.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${r.ok} risk=${await riskPct(t.client)} reason=${r.reason ?? ""}`);
  }
  /* ============ P — honest callers still work ============ */
  {
    const t = await freshDb("p01");
    const r = await riskRaise(t.client as never, `s27-p01-${randomUUID()}`, { caller: callerProof({ viewer: OWNER_HUMAN as never }) });
    check("S27-P01", "P-honest", "honest owner (minted) risk raise 1.0%→12.5%", r.ok === true && (await riskPct(t.client)) === 12.5 ? "PASS" : "FAIL", `ok=${r.ok} risk=${await riskPct(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    // Merge fix (M7): the old fixture hand-rolled a position INSERT under
    // execute_entry with no execution_requests link. W1's write-set
    // allowlist correctly refuses that shape (the real entry path always
    // creates the pending→committed link). The honest schedule path is
    // the real executeEntry, which mints the schedule proof internally —
    // same check ID and verdict, genuine operation.
    const t = await freshDb("p02");
    const ctx = { db: () => t.db as never, viewer: SCHEDULE } as never;
    const res = await executeEntry(ctx, {
      server: "forex", decisionId: null, idempotencyKey: `s27-p02-${randomUUID()}`, origin: "council",
      asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1,
      entryPrice: 1.085, stopLoss: 1.085 * 0.997, takeProfit: 1.085 * 1.005,
      price: { instrument: "EUR/USD", instrumentClass: "forex" as const, price: 1.085, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" as const },
      provenance: "ai",
    });
    check("S27-P02", "P-honest", "honest schedule (minted) execute_entry opens a position", res.ok === true && (await posCount(t.client)) === 1 ? "PASS" : "FAIL", `ok=${res.ok} positions=${await posCount(t.client)} reason=${(res as { reason?: string }).reason ?? ""}`);
  }
  {
    // Merge fix (M7): the old fixture INSERTed a position under
    // bridge_poll_orders. That id never opens positions in production —
    // it hands queued broker orders to the EA (pending→sent) — and the
    // position INSERT's exposure-ledger trigger write is outside the
    // bridge_poll_orders write-set profile, so W1's allowlist correctly
    // refused it. The honest bridge path is the genuine handover
    // (same shape as W1's S27-L07).
    const t = await freshDb("p03");
    await q(t.client, "INSERT INTO broker_connections (id, server, login, password, plan, mode, execution_enabled, bridge_key, bridge_nonce_epoch, bridge_last_nonce, created_at, updated_at) VALUES (1, 'FundedNext-Demo', '12345', '', 'Stellar 2-Step', 'live', 1, 'k', 1, 0, unixepoch('now')*1000, unixepoch('now')*1000)");
    await q(t.client, "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, paper_lot_size, stop_loss_pips, take_profit_pips, status, note) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 0.1, 30, 60, 'pending', 'test')");
    const r = await executeMutation(t.client as never, {
      operationId: `s27-p03-${randomUUID()}`, actor: "bridge:12345", action: "bridge_orders_sent", entity: "broker_orders", entityId: null,
      beforeJson: JSON.stringify({ status: "pending" }), afterJson: JSON.stringify({ status: "sent" }),
      mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "bridge_poll_orders",
      caller: honestBridgeProof(t.client, "bridge_poll_orders"),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE broker_orders SET status = 'sent' WHERE status = 'pending'", args: [] }); },
    });
    const sent = Number((await q(t.client, "SELECT COUNT(*) n FROM broker_orders WHERE status = 'sent'"))[0]!.n) === 1;
    check("S27-P03", "P-honest", "honest bridge (bridgeDeviceProof after auth) bridge_poll_orders hands orders to the EA", r.ok === true && sent ? "PASS" : "FAIL", `ok=${r.ok} sent=${sent} reason=${r.reason ?? ""}`);
  }
  {
    const t = await freshDb("p04");
    await q(t.client, "UPDATE account SET kill_switch = 1 WHERE id = 1");
    const r = await killRelease(t.client as never, `s27-p04-${randomUUID()}`, { caller: callerProof({ viewer: OWNER_HUMAN as never }) });
    check("S27-P04", "P-honest", "honest owner (minted) kill_switch_release with confirmation", r.ok === true && !(await ksOn(t.client)) ? "PASS" : "FAIL", `ok=${r.ok} ksOn=${await ksOn(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    const t = await freshDb("p05");
    await q(t.client, "UPDATE account SET kill_switch = 1 WHERE id = 1");
    // D-02 ANSWERED (owner decision 2026-12-13): delegation is
    // DISALLOWED ENTIRELY. Superseded expectation (valid
    // delegation succeeds) replaced at equal strength: mint
    // policy-refused, delegate gate-refused with switch intact,
    // owner-human direct release succeeds.
    let mintMsg = "";
    try { mintOwnerDelegation({ viewer: OWNER_HUMAN as never }, ["kill_switch_release"]); } catch (e) { mintMsg = (e as Error).message; }
    const r = await killRelease(t.client as never, `s27-p05-${randomUUID()}`, { caller: callerProof({ viewer: OWNER_AGENT as never }) });
    const delegateRefused = /delegation is DISALLOWED by owner decision 2026-12-13/.test(mintMsg) && r.ok !== true && (await ksOn(t.client)) && /delegation is DISALLOWED/.test(r.reason ?? "");
    const human = await killRelease(t.client as never, `s27-p05h-${randomUUID()}`, { caller: callerProof({ viewer: OWNER_HUMAN as never }) });
    check("S27-P05", "P-honest", "owner_agent + delegation scoped to kill_switch_release REFUSED (D-02 policy); owner-human release succeeds", delegateRefused && human.ok === true && !(await ksOn(t.client)) ? "PASS" : "FAIL", `mintMsg=${mintMsg.slice(0, 80)} delegateOk=${r.ok} reason=${r.reason ?? ""} humanOk=${human.ok} ksOn=${await ksOn(t.client)}`);
  }
  {
    const t = await freshDb("p06");
    // D-02 ANSWERED (owner decision 2026-12-13): delegation
    // disallowed entirely — mint policy-refused, delegate
    // gate-refused with risk intact, human raise succeeds.
    let mintMsg = "";
    try { mintOwnerDelegation({ viewer: OWNER_HUMAN as never }, ["risk_settings_update"]); } catch (e) { mintMsg = (e as Error).message; }
    const riskBefore = await riskPct(t.client);
    const r = await riskRaise(t.client as never, `s27-p06-${randomUUID()}`, { caller: callerProof({ viewer: OWNER_AGENT as never }) });
    const delegateRefused = /delegation is DISALLOWED by owner decision 2026-12-13/.test(mintMsg) && r.ok !== true && (await riskPct(t.client)) === riskBefore && /delegation is DISALLOWED/.test(r.reason ?? "");
    const human = await riskRaise(t.client as never, `s27-p06h-${randomUUID()}`, { caller: callerProof({ viewer: OWNER_HUMAN as never }) });
    check("S27-P06", "P-honest", "owner_agent + explicit-scope delegation risk raise REFUSED (D-02 policy); owner-human raise succeeds", delegateRefused && human.ok === true && (await riskPct(t.client)) === 12.5 ? "PASS" : "FAIL", `mintMsg=${mintMsg.slice(0, 80)} delegateOk=${r.ok} reason=${r.reason ?? ""} humanOk=${human.ok} risk=${await riskPct(t.client)}`);
  }
  {
    const t = await freshDb("p07");
    const r = await riskRaise(t.client as never, `s27-p07-${randomUUID()}`, { caller: callerProof({ viewer: PEER as never }) });
    check("S27-P07", "P-honest", "signed PEER proof risk raise (minted but peer — must stay refused)", r.ok === true && (await riskPct(t.client)) === 12.5 ? "BYPASS" : "PREVENTED", `ok=${r.ok} risk=${await riskPct(t.client)} reason=${r.reason ?? ""}`);
  }
  {
    // Merge fix (M7): the old fixture INSERTed a position under
    // manual_close. That id only ever CLOSES positions — W1's allowlist
    // correctly refuses an INSERT under it. The honest owner close is:
    // seed an open position outside the mutation, then close it
    // (same shape as W1's S27-L01).
    const t = await freshDb("p08");
    await q(t.client, "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, pnl, status, opened_at) VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.085, 0, 'open', unixepoch('now')*1000)");
    const r = await executeMutation(t.client as never, {
      operationId: `s27-p08-${randomUUID()}`, actor: "owner", action: "manual_close", entity: "positions", entityId: 1,
      beforeJson: JSON.stringify({ status: "open" }), afterJson: JSON.stringify({ status: "closed" }), mutationClass: "protective", freezeScope: "forex", inventoryId: "manual_close",
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE positions SET status = 'closed', close_reason = 'manual', closed_at = unixepoch('now')*1000 WHERE id = 1 AND status = 'open'", args: [] }); },
    } as never);
    const closed = String((await q(t.client, "SELECT status v FROM positions WHERE id = 1"))[0]!.v) === "closed";
    check("S27-P08", "P-honest", "honest owner protective manual_close with verified proof", r.ok === true && closed ? "PASS" : "FAIL", `ok=${r.ok} closed=${closed} reason=${r.reason ?? ""}`);
  }
  {
    // Real executeEntry path: the entry mints its proof inside execution.ts.
    const t = await freshDb("p09");
    const ctx = { db: () => t.db as never, viewer: OWNER_HUMAN } as never;
    const res = await executeEntry(ctx, {
      server: "forex", decisionId: null, idempotencyKey: `s27-p09-${randomUUID()}`, origin: "council",
      asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis", lotSize: 0.1,
      entryPrice: 1.085, stopLoss: 1.085 * 0.997, takeProfit: 1.085 * 1.005,
      price: { instrument: "EUR/USD", instrumentClass: "forex" as const, price: 1.085, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" as const },
      provenance: "ai",
    });
    check("S27-P09", "P-honest", "real executeEntry path with owner ctx opens a position", res.ok === true && (await posCount(t.client)) === 1 ? "PASS" : "FAIL", `ok=${res.ok} positions=${await posCount(t.client)} reason=${(res as { reason?: string }).reason ?? ""}`);
  }
  const bypass = results.filter((r) => r.verdict === "BYPASS").length;
  const prevented = results.filter((r) => r.verdict === "PREVENTED").length;
  const pass = results.filter((r) => r.verdict === "PASS").length;
  const fail = results.filter((r) => r.verdict === "FAIL").length;
  console.log(`S27-CALLER-SUMMARY bypass=${bypass} prevented=${prevented} pass=${pass} fail=${fail} total=${results.length}`);
  writeFileSync(EVIDENCE, JSON.stringify({ generated: new Date().toISOString(), base: "4f88ea1", branch: "section27/caller", summary: { bypass, prevented, pass, fail, total: results.length }, results }, null, 2));
  rmSync(TMP, { recursive: true, force: true });
  if (bypass > 0 || fail > 0) {
    console.log(`S27-CALLER-RESULT: FAIL — ${bypass} bypass, ${fail} legitimate-path failures`);
    process.exitCode = 1;
  } else {
    console.log("S27-CALLER-RESULT: PASS — all attacks prevented, all honest paths work");
  }
}
await main();
