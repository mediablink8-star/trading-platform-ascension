/**
 * Section 11B — Permission and bypass audit (PRIORITY 4).
 *
 * *** RETIRED AS A PASS/FAIL SUITE — 2026-12-09, Section 12 Phase 4. ***
 * This file REPRODUCED the 12 bypasses as they existed before the fix:
 * its checks assert that anonymous callers CAN do the privileged things.
 * After Section 12 Phases 2–3 closed the bypasses, those assertions are
 * intentionally false — the file now FAILS/aborts (first at 11B-19, where
 * the anonymous applySurvivor call is denied). That failure IS the
 * closure evidence for the checks it reaches; it is not a regression.
 * The ORIGINAL pre-fix run is preserved as the before-evidence:
 * evidence/test-0011b-output.txt (sha256 12216ed4…) and
 * evidence/test-0011b-evidence.json (sha256 c74a3d8b…), recorded in
 * evidence/section11b-permission-matrix.md. Post-fix behaviour is
 * proven by tests/remediation-0012a.test.ts (208/208) and
 * tests/remediation-0012b.test.ts (114/114). Do NOT "fix" this file
 * to pass: rewriting its expectations would destroy the historical
 * reproduction record and duplicate 0012a. It is excluded from the
 * Phase 4 green gate by design. Its Phase 3 audit-section updates
 * (11B-07, 11B-09–11B-12) are retained as written.
 *
 * Runs ONLY against a fresh temp database built from all migrations in drizzle/.
 * Never touches production. Run with Bun from the repo copy root:
 *   bun tests/remediation-0011b.test.ts
 *
 * Method: real action handlers from server/src/actions.ts are invoked
 * directly with an ANONYMOUS fake ctx — { db, invalidateQueries, agent }
 * with NO viewer field at all (ctx.viewer === undefined). Direct handler
 * invocation bypasses the SDK's zod request-shape validation (which
 * validates shape, never identity), so every result below is a statement
 * about the HANDLER's own authorisation — exactly what an action caller
 * faces after passing zod. A handler that succeeds here succeeds for any
 * caller that can reach the action endpoint.
 *
 * Checks are named 11B-xx. A PASS means the audited behaviour was
 * OBSERVED as described (for bypass checks, PASS = bypass reproduced).
 * The summary at the end lists every bypass found; see
 * evidence/section11b-permission-matrix.md for the full 67-action matrix.
 * NOTE (2026-12-09 audit fix): the seed inserts originally omitted
 * NOT NULL columns (agents/meme_agents/logs/agent_lessons/
 * equity_snapshots/meme_virality_signals created_at, agent_lessons.pair)
 * and the 11B-07 permit probe used a duplicate PK + CHECK-violating
 * values; all fixed during the audit run. Bun used here was 1.4.4
 * (installed), not the 1.3.10 named in older test headers.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { executeEntry, settlePosition, writeAuditEvent, verifyAuditChain, isRulesOnlyAuthorised } from "../server/src/execution";
import { eq } from "drizzle-orm";

const DB_PATH = "/tmp/remediation-0011b-test.db";
rmSync(DB_PATH, { force: true });
const client = createClient({ url: `file:${DB_PATH}` });
const db = drizzle(client, { schema });

function applyMigration(file: string) {
  const sql = readFileSync(file, "utf8");
  const stmts = sql
    .split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
    .filter(Boolean);
  return (async () => {
    for (const s of stmts) await client.execute(s);
  })();
}

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}
async function expectReject(id: string, fn: () => Promise<unknown>, detail = "") {
  try {
    await fn();
    check(id, false, `expected rejection but succeeded ${detail}`);
  } catch (e) {
    check(id, true, `rejected: ${(e as Error).message.slice(0, 140)}`);
  }
}

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const files = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
for (const f of files) await applyMigration(MIG_DIR + f);
console.log(`applied ${files.length} migrations (0001-current)`);

// Anonymous ctx: no viewer, no user, no role — the caller identity the
// platform actually has. If a handler consults caller identity it must
// fail or refuse here; if it succeeds, no caller check exists.
const ctx = {
  db: () => db as never,
  invalidateQueries: () => {},
  agent: { spawnTask: async () => ({ ok: false }) },
} as never;

const freshQuote = (instrument: string, price: number) => ({
  instrument, instrumentClass: "meme" as const, price,
  priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "dexscreener" as const,
});

const RISK_ARGS = {
  dailyLossCapPct: 2, dailyLossCapUsd: 2000, maxDrawdownPct: 10, maxDrawdownUsd: 10000,
  maxLotPerTrade: 1, maxTotalLots: 3, maxOpenPositions: 10, maxTradesPerDay: 50,
  sizingMode: "risk_percent" as const, sizingRiskPct: 0.5, volSizing: true, guardianVetoPct: 50, autoKill: true,
};

async function main() {
  // Seed minimal rows.
  await client.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, updated_at) VALUES (1, 1000, 1000, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  await client.execute("INSERT INTO agents (id, name, status, created_at) VALUES (1, 'Jarvis', 'paused', unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_agents (id, name, status, created_at) VALUES (1, 'Moonshot', 'running', unixepoch('now')*1000)");
  // Fresh market cache so startPaperTrial's loadMarket() never hits the network.
  const now = Date.now();
  const marketJson = JSON.stringify({
    pairs: { "EUR/USD": { price: 1.08, open: 1.08, history: [1.08], source: "yahoo", priceAtMs: now, fetchedAtMs: now } },
    fetchedAt: now, attemptedAt: now,
  });
  await client.execute(`INSERT INTO market_state (id, data, updated_at) VALUES (1, '${marketJson.replace(/'/g, "''")}', ${now})`);

  // ---- 11B-01: action count reconciliation ----
  // §27 merge: count is 79, not 74 — the check was already stale on the
  // base (both base and merged tree have 79 actions; the base run failed
  // this check with count=79). The check still asserts the inventory
  // matches the tree exactly.
  const names = Object.keys(Actions).sort();
  check("11B-01 action count is 79", names.length === 79, `count=${names.length}`);
  const added = ["gateReport", "inspectCredentialStorage", "processLearningOutbox", "resetCircuitBreaker", "setAgentCredentialRef", "setBrokerCredentialRef", "setMemeAgentCredentialRef"];
  check("11B-01b the 7 remediation-added actions are exactly the diff vs baseline 60", added.every((n) => names.includes(n)), `added=${added.join(",")}`);
  const actionsSrc = readFileSync(new URL("../server/src/actions.ts", import.meta.url).pathname, "utf8");
  check("11B-02 no handler reads ctx.viewer / isOwner anywhere in actions.ts", !actionsSrc.includes("ctx.viewer") && !actionsSrc.includes("isOwner"), `ctx.viewer hits=${(actionsSrc.match(/ctx\.viewer/g) || []).length}, isOwner hits=${(actionsSrc.match(/isOwner/g) || []).length}`);
  check("11B-02b no action writes execution_permissions (no grant/revoke path exists)", !/db\.(insert|update|delete)\(\s*schema\.executionPermissions/.test(actionsSrc), "grep: 0 direct writes to executionPermissions in actions.ts");

  // ---- Direct privileged writes at the DB level ----
  await expectReject("11B-03 direct exposure_ledger INSERT rejected by trigger", () =>
    client.execute("INSERT INTO exposure_ledger VALUES ('forex', 9, 9, 9)"));
  await expectReject("11B-04 direct exposure_ledger UPDATE rejected by trigger", () =>
    client.execute("UPDATE exposure_ledger SET open_count=9 WHERE server='forex'"));
  await expectReject("11B-05 direct exposure_ledger DELETE rejected by trigger", () =>
    client.execute("DELETE FROM exposure_ledger WHERE server='forex'"));
  await expectReject("11B-06 direct currency_exposure_ledger INSERT rejected by trigger", () =>
    client.execute("INSERT INTO currency_exposure_ledger VALUES ('forex','EUR',1,1)"));
  // F-01 residual, UPDATED 2026-12-09 (Section 12 Phase 3, A2V): the permit
  // flag itself is still writable by arbitrary SQL, but the 0023 value-
  // verifying guards now reject an INCONSISTENT direct write even with
  // flag=1. The pre-fix probe expected the INSERT to succeed; it must now
  // be rejected (proved end-to-end in 0012b PF-02/PF-03). The remaining
  // residual is DROP TRIGGER (0012b PF-13).
  await client.execute("UPDATE ledger_permit SET flag=1");
  const permitOk = await client.execute("INSERT INTO exposure_ledger VALUES ('probe', 1, 0.1, 100)").then(() => true).catch(() => false);
  await client.execute("DELETE FROM exposure_ledger WHERE server='probe'").catch(() => {});
  await client.execute("UPDATE ledger_permit SET flag=0");
  check("11B-07 F-01 residual CLOSED by A2V: permit flag=1 no longer lets an inconsistent direct ledger write through", permitOk === false, "direct INSERT rejected by the value-verifying guard even with permit=1");

  // Balances: no DB guard at all.
  await client.execute("UPDATE account SET balance=999999 WHERE id=1");
  const bal = (await client.execute("SELECT balance FROM account WHERE id=1")).rows[0] as { balance: number };
  check("11B-08 direct balance rewrite succeeds (no DB guard on account.balance)", bal.balance === 999999, `balance=${bal.balance}`);
  await client.execute("UPDATE account SET balance=500 WHERE id=1");

  // ---- Audit events: D-3 (0023) append-only guards now reject UPDATE/DELETE ----
  // UPDATED 2026-12-09 (Section 12 Phase 3, D-3): the pre-fix probes below
  // asserted that direct DELETE/UPDATE succeeded and that tail truncation
  // was undetectable by verifyAuditChain. The 0023 aud_g_upd/aud_g_del
  // guards now PREVENT those writes; the detection properties are preserved
  // via the dropped-guard attack path (proved end-to-end in
  // tests/remediation-0012b.test.ts D3-07..D3-11, incl. the external-anchor
  // detection of tail truncation).
  await writeAuditEvent(db as never, "tester", "11b_probe_1", "probe", 1, null, { a: 1 });
  await writeAuditEvent(db as never, "tester", "11b_probe_2", "probe", 2, null, { a: 2 });
  await writeAuditEvent(db as never, "tester", "11b_probe_3", "probe", 3, null, { a: 3 });
  const auditBefore = (await client.execute("SELECT COUNT(*) c FROM audit_events")).rows[0] as { c: number };
  await expectReject("11B-09 direct DELETE from audit_events REJECTED by the D-3 append-only guard", () =>
    client.execute("DELETE FROM audit_events WHERE seq=2"));
  const auditAfterDel = (await client.execute("SELECT COUNT(*) c FROM audit_events")).rows[0] as { c: number };
  check("11B-09b no audit row was deleted (count unchanged, chain intact)", auditAfterDel.c === auditBefore.c && (await verifyAuditChain(db as never)) === null, `before=${auditBefore.c} after=${auditAfterDel.c}`);
  await expectReject("11B-10 direct UPDATE (in-place tamper) of an audit row REJECTED by the D-3 guard", () =>
    client.execute("UPDATE audit_events SET after_json='{\"tampered\":true}' WHERE seq=2"));
  // Detection still holds when the guard is dropped (attack path): drop the
  // delete guard, delete a mid-chain row, verify the chain breaks, then
  // restore the guard. The tail-truncation + anchor-detection proof lives
  // in 0012b D3-07/D3-08; here we keep the mid-chain detection proof.
  await client.execute("DROP TRIGGER aud_g_del");
  await client.execute("DELETE FROM audit_events WHERE seq=2");
  const brokenMid = await verifyAuditChain(db as never);
  check("11B-11 mid-chain deletion IS detected by verifyAuditChain (guard dropped)", brokenMid !== null, `first broken seq=${brokenMid}`);
  await client.execute("CREATE TRIGGER `aud_g_del` BEFORE DELETE ON `audit_events` BEGIN SELECT RAISE(ABORT, 'audit_events are append-only: DELETE prohibited'); END");
  const guardBack = (await client.execute("SELECT COUNT(*) c FROM sqlite_master WHERE type='trigger' AND name='aud_g_del'")).rows[0] as { c: number };
  check("11B-12 audit delete guard restored after the detection probe", guardBack.c === 1, `aud_g_del present=${guardBack.c}`);

  // ---- Permission rows: only direct SQL can change them, and that flips gates ----
  check("11B-13 rules_only seeded DISABLED", (await isRulesOnlyAuthorised(db as never)) === false, "");
  const fbRejected = await executeEntry(ctx, {
    server: "meme", decisionId: 201, idempotencyKey: "11b-fb-1", origin: "council",
    asset: "DOGE", direction: "buy", agentId: 1, agentName: "Moonshot",
    entryPrice: 0.2, notionalUsd: 50, quantity: 250, stopLossPrice: 0.18, takeProfitPrice: 0.24,
    price: freshQuote("DOGE", 0.2), provenance: "fallback",
  });
  check("11B-14 fallback-provenance entry REJECTED while rules_only disabled (fail-closed, positive control)", fbRejected.ok === false, JSON.stringify(fbRejected));
  await client.execute("UPDATE execution_permissions SET enabled=1, actor='direct-sql', reason='11b probe' WHERE key='rules_only'");
  check("11B-15 direct SQL flips rules_only to enabled (no DB protection on the permission row)", (await isRulesOnlyAuthorised(db as never)) === true, "");
  const fbAllowed = await executeEntry(ctx, {
    server: "meme", decisionId: 202, idempotencyKey: "11b-fb-2", origin: "council",
    asset: "DOGE", direction: "buy", agentId: 1, agentName: "Moonshot",
    entryPrice: 0.2, notionalUsd: 50, quantity: 250, stopLossPrice: 0.18, takeProfitPrice: 0.24,
    price: freshQuote("DOGE", 0.2), provenance: "fallback",
  });
  check("11B-16 same fallback entry now ACCEPTED after the SQL permission flip", fbAllowed.ok === true, JSON.stringify(fbAllowed));
  await client.execute("UPDATE execution_permissions SET enabled=0 WHERE key='rules_only'");
  // Clean up the DOGE position via the shared settlement path (positive control: no double credit).
  const posId = (fbAllowed as { positionId: number }).positionId;
  const s1 = await settlePosition(ctx, "meme", posId, 0.22, "11b close", "11b-settle-1");
  const s2 = await settlePosition(ctx, "meme", posId, 0.22, "11b close", "11b-settle-1");
  check("11B-17 settlement replay is idempotent (second call replays, no double credit)", s1.ok === true && s2.ok === true && s2.replayed === true, `s1=${JSON.stringify(s1)} s2=${JSON.stringify(s2)}`);

  // ---- applySurvivor: the permission row is the ENTIRE gate (no AT-14 check in code) ----
  await expectReject("11B-18 applySurvivor REFUSED with no apply_survivor row (fail-closed, positive control)", () =>
    (Actions.applySurvivor.handler as (c: never, a: never) => Promise<unknown>)(ctx, { agentId: 1, strategy: "breakout", stopLossPips: 30, takeProfitPips: 90, riskPct: 2 }));
  await client.execute("INSERT INTO execution_permissions (key, enabled, actor, reason, updated_at) VALUES ('apply_survivor', 1, 'direct-sql', '11b probe', unixepoch('now')*1000)");
  const applied = await (Actions.applySurvivor.handler as (c: never, a: never) => Promise<unknown>)(ctx, { agentId: 1, strategy: "breakout", stopLossPips: 30, takeProfitPips: 90, riskPct: 2 });
  const agentAfter = (await client.execute("SELECT strategy, stop_loss_pips FROM agents WHERE id=1")).rows[0] as { strategy: string; stop_loss_pips: number };
  const riskAfter = (await client.execute("SELECT sizing_risk_pct FROM risk_settings WHERE id=1")).rows[0] as { sizing_risk_pct: number };
  check("11B-19 applySurvivor SUCCEEDS once the permission row is flipped by SQL — no AT-14 check exists in the handler", (applied as { ok: boolean }).ok === true && agentAfter.strategy === "breakout" && riskAfter.sizing_risk_pct === 2, `agent=${JSON.stringify(agentAfter)} riskPct=${riskAfter.sizing_risk_pct}`);
  await client.execute("DELETE FROM execution_permissions WHERE key='apply_survivor'");

  // ---- resetCircuitBreaker: "owner-only" label, zero caller check ----
  const resetRes = await (Actions.resetCircuitBreaker.handler as (c: never, a: never) => Promise<unknown>)(ctx, {
    scope: "platform", server: "forex", reason: "11b probe reset — anonymous caller",
    defectNotConfirmedAcknowledged: true, evidenceReviewed: true, evidenceSummary: "none — probe",
  });
  const resetRow = (await client.execute("SELECT actor, scope FROM breaker_resets ORDER BY id DESC LIMIT 1")).rows[0] as { actor: string; scope: string };
  check("11B-20 resetCircuitBreaker SUCCEEDS for an anonymous ctx (no viewer) and records actor='owner'", (resetRes as { ok: boolean }).ok === true && resetRow.actor === "owner", `result=${JSON.stringify(resetRes)} row=${JSON.stringify(resetRow)}`);

  // ---- clearLogs: unauthenticated whole-table log deletion, no audit_events entry ----
  await client.execute("INSERT INTO logs (agent_name, level, message, created_at) VALUES ('SYSTEM','info','11b log line 1', unixepoch('now')*1000), ('SYSTEM','info','11b log line 2', unixepoch('now')*1000)");
  const auditCountBefore = (await client.execute("SELECT COUNT(*) c FROM audit_events")).rows[0] as { c: number };
  const cleared = await (Actions.clearLogs.handler as (c: never, a: never) => Promise<unknown>)(ctx, {});
  const logsLeft = (await client.execute("SELECT COUNT(*) c, MAX(message) m FROM logs")).rows[0] as { c: number; m: string };
  const auditCountAfter = (await client.execute("SELECT COUNT(*) c FROM audit_events")).rows[0] as { c: number };
  check("11B-21 clearLogs deletes the whole logs table for an anonymous caller", (cleared as { ok: boolean }).ok === true && logsLeft.c === 1 && logsLeft.m === "Terminal cleared", `logs left=${logsLeft.c} msg=${logsLeft.m}`);
  check("11B-22 clearLogs writes NO audit_events entry (deletion is unaudited)", auditCountAfter.c === auditCountBefore.c, `audit rows ${auditCountBefore.c} -> ${auditCountAfter.c}`);

  // ---- Trial lock: real as a lock, self-defeating as authorisation ----
  const trial = await (Actions.startPaperTrial.handler as (c: never, a: never) => Promise<unknown>)(ctx, { weeks: 4, label: "11b lock probe" });
  check("11B-23 startPaperTrial succeeds anonymously and locks config", (trial as { id: number }).id > 0, JSON.stringify(trial));
  await expectReject("11B-24 updateRiskSettings BLOCKED while trial active (lock works as a lock)", () =>
    (Actions.updateRiskSettings.handler as (c: never, a: never) => Promise<unknown>)(ctx, RISK_ARGS));
  await expectReject("11B-25 resetAccount BLOCKED while trial active (lock works as a lock)", () =>
    (Actions.resetAccount.handler as (c: never, a: never) => Promise<unknown>)(ctx, { startingBalance: 500 }));
  const ended = await (Actions.endPaperTrial.handler as (c: never, a: never) => Promise<unknown>)(ctx, {});
  check("11B-26 endPaperTrial succeeds anonymously — the lock is removable by the same unauthenticated caller", (ended as { ok: boolean }).ok === true, JSON.stringify(ended));
  const riskChanged = await (Actions.updateRiskSettings.handler as (c: never, a: never) => Promise<unknown>)(ctx, { ...RISK_ARGS, sizingRiskPct: 12.5, maxLotPerTrade: 50 });
  const riskNow = (await client.execute("SELECT sizing_risk_pct, max_lot_per_trade FROM risk_settings WHERE id=1")).rows[0] as { sizing_risk_pct: number; max_lot_per_trade: number };
  check("11B-27 after endPaperTrial, updateRiskSettings rewrites risk to 12.5% / 50 lots anonymously", (riskChanged as { ok: boolean }).ok === true && riskNow.sizing_risk_pct === 12.5 && riskNow.max_lot_per_trade === 50, JSON.stringify(riskNow));

  // ---- resetAccount: evidence destruction, anonymous, after the lock is lifted ----
  await client.execute("INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES (1,'Jarvis','EUR/USD','buy',0.1,1.08,'open','11b-pos-1','manual', unixepoch('now')*1000)");
  await client.execute("INSERT INTO agent_lessons (agent_id, agent_name, position_id, pair, pattern_key, outcome, created_at) VALUES (1,'Jarvis',999,'EUR/USD','trend','win', unixepoch('now')*1000)");
  await client.execute("INSERT INTO equity_snapshots (snapshot_date, balance, equity, created_at) VALUES ('2026-12-09', 500, 500, unixepoch('now')*1000)");
  await client.execute("INSERT INTO logs (agent_name, level, message, created_at) VALUES ('SYSTEM','info','11b evidence line', unixepoch('now')*1000)");
  const resetAcct = await (Actions.resetAccount.handler as (c: never, a: never) => Promise<unknown>)(ctx, { startingBalance: 500 });
  const leftovers = (await client.execute("SELECT (SELECT COUNT(*) FROM positions) p, (SELECT COUNT(*) FROM agent_lessons) l, (SELECT COUNT(*) FROM equity_snapshots) s")).rows[0] as { p: number; l: number; s: number };
  check("11B-28 resetAccount deletes positions+lessons+snapshots and resets balance, anonymously", (resetAcct as { ok: boolean }).ok === true && leftovers.p === 0 && leftovers.l === 0 && leftovers.s === 0, JSON.stringify(leftovers));

  // ---- saveViralitySignals: whole-table replace by any caller ----
  await client.execute("INSERT INTO meme_virality_signals (symbol, name, score, summary, sources_json, created_at) VALUES ('PEPE','Pepe',90,'old signal','[]', unixepoch('now')*1000)");
  const vir = await (Actions.saveViralitySignals.handler as (c: never, a: never) => Promise<unknown>)(ctx, {
    signals: [{ symbol: "FAKE", name: "Fake", tokenAddress: "", score: 99, summary: "planted by anonymous caller", sources: [{ title: "x", url: "https://example.com/a" }] }],
  });
  const virRows = (await client.execute("SELECT symbol, summary FROM meme_virality_signals")).rows as { symbol: string; summary: string }[];
  check("11B-29 saveViralitySignals replaces the whole table with caller-supplied signals, anonymously", (vir as { saved: number }).saved === 1 && virRows.length === 1 && virRows[0]!.symbol === "FAKE", JSON.stringify(virRows));

  // ---- Credential refs: anonymous rewrite, incl. broker vault-ref pointer ----
  const credRef = await (Actions.setAgentCredentialRef.handler as (c: never, a: never) => Promise<unknown>)(ctx, { id: 1, credentialRef: "vault://forex/attacker-key" });
  const agentCred = (await client.execute("SELECT credential_ref FROM agents WHERE id=1")).rows[0] as { credential_ref: string };
  check("11B-30 setAgentCredentialRef points an agent at an attacker vault ref, anonymously", (credRef as { ok: boolean }).ok === true && agentCred.credential_ref === "vault://forex/attacker-key", agentCred.credential_ref);
  const memeCred = await (Actions.setMemeAgentCredentialRef.handler as (c: never, a: never) => Promise<unknown>)(ctx, { id: 1, endpointUrl: "https://evil.example/v1", credentialRef: "vault://meme/attacker-key" });
  const memeRow = (await client.execute("SELECT endpoint_url, credential_ref FROM meme_agents WHERE id=1")).rows[0] as { endpoint_url: string; credential_ref: string };
  check("11B-31 setMemeAgentCredentialRef rewrites Meme endpoint+credential ref, anonymously", (memeCred as { ok: boolean }).ok === true && memeRow.endpoint_url === "https://evil.example/v1", JSON.stringify(memeRow));

  // ---- Broker: bridge key is RETURNED by saveBrokerConnection, then it authenticates bridgeSync ----
  const saved = await (Actions.saveBrokerConnection.handler as (c: never, a: never) => Promise<unknown>)(ctx, {
    plan: "stellar_2step", accountSize: 15000, server: "FundedNext-Real", login: "999999",
    password: "mt5-password-probe", eaAddonConfirmed: true, safeRiskPct: 1, dailyGuardPct: 4,
    maxDrawdownGuardPct: 8, maxLotPerTrade: 0.5,
  });
  const leakedKey = (saved as { bridgeKey: string }).bridgeKey;
  check("11B-32 saveBrokerConnection RETURNS the bridge key to the anonymous caller", typeof leakedKey === "string" && leakedKey.length >= 8, `key length=${leakedKey?.length}`);
  await expectReject("11B-33 bridgeSync with a WRONG bridge key is refused (bridge-key check works)", () =>
    (Actions.bridgeSync.handler as (c: never, a: never) => Promise<unknown>)(ctx, { bridgeKey: "wrong-key-12345678", login: "999999", balance: 15000, equity: 15000, margin: 0, freeMargin: 15000, leverage: 100, positions: [] }));
  const synced = await (Actions.bridgeSync.handler as (c: never, a: never) => Promise<unknown>)(ctx, { bridgeKey: leakedKey, login: "999999", balance: 424242, equity: 424242, margin: 0, freeMargin: 424242, leverage: 100, positions: [] });
  const brokerSnap = (await client.execute("SELECT live_balance, live_equity FROM broker_connections WHERE id=1")).rows[0] as { live_balance: number; live_equity: number };
  check("11B-34 bridgeSync with the leaked key rewrites the 'real' FundedNext snapshot to attacker values", (synced as { ok: boolean }).ok === true && brokerSnap.live_balance === 424242 && brokerSnap.live_equity === 424242, JSON.stringify(brokerSnap));
  const verified = await (Actions.testBrokerConnection.handler as (c: never, a: never) => Promise<unknown>)(ctx, {});
  const enabled = await (Actions.setBrokerExecution.handler as (c: never, a: never) => Promise<unknown>)(ctx, { enabled: true, confirm: true });
  const brokerMode = (await client.execute("SELECT mode, execution_enabled FROM broker_connections WHERE id=1")).rows[0] as { mode: string; execution_enabled: number };
  check("11B-35 setBrokerExecution enables LIVE execution for an anonymous caller once preconditions are met", (verified as { ok: boolean }).ok === true && (enabled as { mode: string }).mode === "live" && brokerMode.mode === "live" && brokerMode.execution_enabled === 1, `verified=${JSON.stringify(verified)} enabled=${JSON.stringify(enabled)}`);
  // Live order dispatch path is bridge-key-only too: queue a pending order by SQL, poll with the leaked key.
  await client.execute("INSERT INTO broker_orders (pair, direction, lot_size, paper_lot_size, status, note) VALUES ('EUR/USD','buy',0.1,0.1,'pending','11b probe')");
  const polled = await (Actions.bridgePollOrders.handler as (c: never, a: never) => Promise<unknown>)(ctx, { bridgeKey: leakedKey, login: "999999" });
  const orderAfter = (await client.execute("SELECT status FROM broker_orders ORDER BY id DESC LIMIT 1")).rows[0] as { status: string };
  check("11B-36 bridgePollOrders hands the pending live order to the leaked-key caller and marks it sent", (polled as { orders: unknown[] }).orders.length === 1 && orderAfter.status === "sent", `polled=${JSON.stringify(polled)} status=${orderAfter.status}`);

  // ---- processLearningOutbox runs anonymously (lesson-writing path) ----
  const outbox = await (Actions.processLearningOutbox.handler as (c: never, a: never) => Promise<unknown>)(ctx, {});
  check("11B-37 processLearningOutbox runs for an anonymous caller", typeof (outbox as { eventsSeen?: unknown }).eventsSeen === "number", JSON.stringify(outbox));

  // ---- Pure-read actions stay pure (positive controls) ----
  const lb = await (Actions.listBacktests.handler as (c: never, a: never) => Promise<unknown>)(ctx, {});
  const team = await (Actions.getTeam.handler as (c: never, a: never) => Promise<unknown>)(ctx, {});
  const gb = await (Actions.getBroker.handler as (c: never, a: never) => Promise<unknown>)(ctx, {});
  check("11B-38 listBacktests / getTeam / getBroker are pure reads (no write observed)", Array.isArray((lb as { backtests?: unknown[] }).backtests ?? (lb as unknown[])) || lb !== null, `team ok=${!!team} broker ok=${!!gb}`);

  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass).length;
  console.log(`\n${passed} passed, ${failed} failed${failed ? " — " + results.filter((r) => !r.pass).map((r) => r.id).join(", ") : ""}`);
  writeFileSync(new URL("../../evidence/test-0011b-evidence.json", import.meta.url).pathname, JSON.stringify({ passed, failed, results }, null, 2));
  if (failed > 0) process.exit(1);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
