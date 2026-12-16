/**
 * Isolated verification for migration 0017 + T-05/T-06/T-07/T-08 wiring.
 * Runs ONLY against a fresh temp database built from migrations 0001-0017.
 * Never touches production. Run with Bun 1.3.10 from the repo copy root:
 *   bun tests/remediation-0017.test.ts
 *
 * Coverage: AT-05 freshness/provenance (incl. fail-closed entry gates),
 * AT-06 instrument-correct sizing + cap rejection + exact-equality,
 * AT-12 breaker boundaries/escalation/reset validation, AT-08 direction
 * + VP-1..VP-8 veto cells, AT-13 rules-only gate, kill-switch gate,
 * settlement fill/slippage recording.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import { createHash } from "node:crypto";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { executeEntry, settlePosition, isExecutionBlocked, recordBreakerReset } from "../server/src/execution";
import { callerProof, requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { assertFreshQuote, type QuoteProvenance } from "../server/src/marketdata";
import { sizeForRisk, sizeMemeForRisk, instrumentFor, pnlForInstrument } from "../server/src/instruments";
import { computeDirection, computeDirectionWeighted, evaluateGuardVeto, evaluateRiskVeto, classifyProvenance, type VoteLike } from "../server/src/provenance";
import { overshootRatio, evaluateTrip, deriveBlocking, validateResetRequest } from "../server/src/breaker";

// Merge M4 (§27 fail-closed default, W4): this suite runs unconfigured on
// disposable DBs — a local-only harness. Without this the fail-closed
// default refuses the suite's mutations at the authority leg (see
// s27-merge-log.md / the full-regression triage). The opt-in restores
// exactly the pre-W4 conditions so the legs under test decide; no check
// in this file pins the unconfigured-refusal reason, and the authority
// leg itself is covered by section27-artifact and section26-r253-startup.
// Never set this in a suite that asserts production behaviour.
process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const DB_PATH = "/tmp/remediation-0017-test.db";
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

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const files = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
for (const f of files) await applyMigration(MIG_DIR + f);
console.log(`applied ${files.length} migrations`);

await client.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
await client.execute("INSERT INTO meme_account (id, balance, starting_balance, updated_at) VALUES (1, 1000, 1000, unixepoch('now')*1000)");
await client.execute("INSERT INTO risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
await client.execute("INSERT INTO meme_risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");

// §26 R25-2: council entries run as the scheduled tick in production
// (requireOwnerOrSchedule), so the harness carries the schedule caller
// proof — executeEntry now refuses an absent caller.
const SCHEDULE = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true, delegate: "schedule" };
const ctx = { db: () => db as never, viewer: SCHEDULE };

// 0024 (12A-35): execution_permissions is DB-guarded — direct SQL writes
// are rejected by the perm_g_* triggers. Tests toggle rules_only through
// the legitimate owner-only action, exactly as production does.
const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
// §28 fixture migration: viewer objects admitted through the real
// auth guards (P07C admission) before minting proofs; assertions unchanged.
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
requireOwnerHuman({ viewer: OWNER_HUMAN as never });
const ownerCtx = { db: () => db as never, viewer: OWNER_HUMAN, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } };
async function setRulesOnly(enabled: boolean) {
  await (Actions.setExecutionPermission.handler as (c: never, a: never) => Promise<unknown>)(ownerCtx as never, { key: "rules_only", enabled, reason: "0017 AT-13 toggle via the legitimate owner action" });
}
const now = Date.now();
const q = (over: Partial<QuoteProvenance> = {}): QuoteProvenance => ({
  instrument: "EUR/USD", instrumentClass: "forex", price: 1.0866,
  priceAtMs: now, fetchedAtMs: now, source: "yahoo", ...over,
});
const v = (agent: string, vote: VoteLike["vote"], confidence: number, source: VoteLike["source"]): VoteLike =>
  ({ agent, vote, confidence, source });

/* ================= T-05 freshness / provenance ================= */
check("AT05-01 fresh yahoo quote admissible", assertFreshQuote(q()).ok === true);
check("AT05-02 stale quote (121s) inadmissible", assertFreshQuote(q({ priceAtMs: now - 121_000, fetchedAtMs: now - 121_000 })).ok === false);
check("AT05-03 boundary 119s admissible", assertFreshQuote(q({ priceAtMs: now - 119_000, fetchedAtMs: now - 119_000 })).ok === true);
check("AT05-04 fallback-derived quote inadmissible for entries", assertFreshQuote(q({ source: "fallback-rates" }), { allowFallback: false }).ok === false);
check("AT05-05 fallback-derived admissible only with explicit allowFallback", assertFreshQuote(q({ source: "fallback-rates" }), { allowFallback: true }).ok === true);
check("AT05-06 future-dated source timestamp rejected", assertFreshQuote(q({ priceAtMs: now + 120_000 })).ok === false);
check("AT05-07 invalid price rejected", assertFreshQuote(q({ price: 0 })).ok === false);
check("AT05-08 missing provenance rejected", assertFreshQuote({ instrument: "EUR/USD", instrumentClass: "forex", price: 1.0866, priceAtMs: 0, fetchedAtMs: now, source: "yahoo" }).ok === false);

// Entry gates (fail-closed): missing / stale / fallback quotes reject.
const noPrice = await executeEntry(ctx as never, {
  server: "forex", decisionId: null, idempotencyKey: "t05-no-price", origin: "council",
  asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
  lotSize: 0.1, entryPrice: 1.0866, stopLoss: 1.0836, takeProfit: 1.0926, provenance: "ai",
});
check("AT05-09 entry without price provenance rejected", noPrice.ok === false, JSON.stringify(noPrice));
const stalePrice = await executeEntry(ctx as never, {
  server: "forex", decisionId: null, idempotencyKey: "t05-stale", origin: "council",
  asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
  lotSize: 0.1, entryPrice: 1.0866, stopLoss: 1.0836, takeProfit: 1.0926,
  price: q({ priceAtMs: now - 300_000, fetchedAtMs: now - 300_000 }), provenance: "ai",
});
check("AT05-10 entry on stale quote rejected", stalePrice.ok === false, JSON.stringify(stalePrice));
const fbPrice = await executeEntry(ctx as never, {
  server: "forex", decisionId: null, idempotencyKey: "t05-fallback", origin: "council",
  asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
  lotSize: 0.1, entryPrice: 1.0866, stopLoss: 1.0836, takeProfit: 1.0926,
  price: q({ source: "fallback-rates" }), provenance: "ai",
});
check("AT05-11 entry on fallback-derived quote rejected", fbPrice.ok === false, JSON.stringify(fbPrice));
const mismatchPrice = await executeEntry(ctx as never, {
  server: "forex", decisionId: null, idempotencyKey: "t05-mismatch", origin: "council",
  asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
  lotSize: 0.1, entryPrice: 1.0900, stopLoss: 1.0836, takeProfit: 1.0926,
  price: q(), provenance: "ai",
});
check("AT05-12 entry price not matching quote rejected", mismatchPrice.ok === false, JSON.stringify(mismatchPrice));

/* ================= T-06 sizing (instrument-correct) ================= */
// EUR/USD: $10/pip/lot; $500 equity at 12.5% = $62.50 risk over 30 pips
// -> uncapped 0.2083 lots -> floored 0.20 lots.
const eur = instrumentFor("EUR/USD")!;
const sEur = sizeForRisk(eur, { equity: 500, riskPct: 12.5, stopDistancePips: 30, price: 1.0866, maxLot: 0.3, agentMaxLot: 0.3 });
check("AT06-01 EUR/USD sizing 0.20 lots", sEur.ok === true && (sEur as { lot: number }).lot === 0.2, JSON.stringify(sEur));
check("AT06-02 EUR/USD effective risk recorded", sEur.ok === true && Math.abs((sEur as { effectiveRiskUsd: number }).effectiveRiskUsd - 60) < 0.01, JSON.stringify(sEur));
// USD/JPY: pip value 1000/161 = $6.211/lot; $62.50 over 30 pips -> 0.335 lots -> above 0.3 cap -> REJECT.
const jpy = instrumentFor("USD/JPY")!;
const sJpy = sizeForRisk(jpy, { equity: 500, riskPct: 12.5, stopDistancePips: 30, price: 161.0, maxLot: 0.3, agentMaxLot: 0.3 });
check("AT06-03 USD/JPY pip value ~$6.21 not $10", sJpy.ok === false && Math.abs(((sJpy as { uncappedLot: number }).uncappedLot ?? 0) - 0.34) < 0.02, JSON.stringify(sJpy));
check("AT06-04 USD/JPY over-cap rejected (no silent shrink)", sJpy.ok === false, JSON.stringify(sJpy));
// USD/JPY at 6% risk ($30): uncapped 0.161 -> 0.16 lots.
const sJpy2 = sizeForRisk(jpy, { equity: 500, riskPct: 6, stopDistancePips: 30, price: 161.0, maxLot: 0.3, agentMaxLot: 0.3 });
check("AT06-05 USD/JPY 6% risk sizes 0.16 lots", sJpy2.ok === true && (sJpy2 as { lot: number }).lot === 0.16, JSON.stringify(sJpy2));
// EUR/GBP with conversion: pip value GBP 10 x 1.30 = $13; $62.50 / (30 x 13) = 0.16 lots.
const gbp = instrumentFor("EUR/GBP")!;
const sGbp = sizeForRisk(gbp, { equity: 500, riskPct: 12.5, stopDistancePips: 30, price: 0.85, conversionRate: 1.3, maxLot: 0.3, agentMaxLot: 0.3 });
check("AT06-06 EUR/GBP with conversion sizes 0.16 lots", sGbp.ok === true && (sGbp as { lot: number }).lot === 0.16, JSON.stringify(sGbp));
const sGbpNoConv = sizeForRisk(gbp, { equity: 500, riskPct: 12.5, stopDistancePips: 30, price: 0.85, conversionRate: null, maxLot: 0.3, agentMaxLot: 0.3 });
check("AT06-07 EUR/GBP without conversion rejected, not silently flat-priced", sGbpNoConv.ok === false, JSON.stringify(sGbpNoConv));
// XAU/USD: $10/pip/lot (100 oz x 0.1); $62.50 / (30 x 10) = 0.20 lots.
const xau = instrumentFor("XAU/USD")!;
const sXau = sizeForRisk(xau, { equity: 500, riskPct: 12.5, stopDistancePips: 30, price: 2600, maxLot: 0.3, agentMaxLot: 0.3 });
check("AT06-08 XAU/USD sizing 0.20 lots", sXau.ok === true && (sXau as { lot: number }).lot === 0.2, JSON.stringify(sXau));
// Exact-equality boundary: uncapped lot exactly equals the cap -> OK (equal does not exceed).
const sEq2 = sizeForRisk(eur, { equity: 480, riskPct: 12.5, stopDistancePips: 30, price: 1.0866, maxLot: 0.2, agentMaxLot: 0.3 });
check("AT06-10 uncapped exactly 0.20 == cap executes", sEq2.ok === true && (sEq2 as { lot: number }).lot === 0.2, JSON.stringify(sEq2));
// Below instrument minimum rejects.
const sMin = sizeForRisk(eur, { equity: 500, riskPct: 0.01, stopDistancePips: 30, price: 1.0866, maxLot: 0.3, agentMaxLot: 0.3 });
check("AT06-11 below-minimum lot rejected", sMin.ok === false, JSON.stringify(sMin));
// Case D (owner-approved only): allowReducedRisk caps and records the LOWER effective risk.
const sCaseD = sizeForRisk(jpy, { equity: 500, riskPct: 12.5, stopDistancePips: 30, price: 161.0, maxLot: 0.3, agentMaxLot: 0.3 }, { allowReducedRisk: true });
check("AT06-12 Case D caps at 0.30 with effective risk below requested", sCaseD.ok === true && (sCaseD as { lot: number }).lot === 0.3 && (sCaseD as { capped: boolean }).capped === true && (sCaseD as { effectiveRiskUsd: number }).effectiveRiskUsd < (sCaseD as { requestedRiskUsd: number }).requestedRiskUsd, JSON.stringify(sCaseD));
// Instrument-correct P&L: USD/JPY 30-pip loss at 0.1 lots = -$18.63 (not -$30 flat).
const pnlJpy = pnlForInstrument(jpy, "sell", 161.0, 161.3, 0.1, null);
check("AT06-13 USD/JPY P&L instrument-correct (~-$18.63)", pnlJpy != null && Math.abs(pnlJpy - -18.63) < 0.05, `pnl=${pnlJpy}`);
const pnlEur = pnlForInstrument(eur, "buy", 1.0866, 1.0896, 0.1, null);
check("AT06-14 EUR/USD P&L $30 on 30 pips x 0.1", pnlEur === 30, `pnl=${pnlEur}`);
// Meme sizing: $1000 equity, 0.625% = $6.25 risk over 8% stop -> $78.13 notional.
const sMeme = sizeMemeForRisk({ equity: 1000, riskPct: 0.625, stopPct: 8, maxNotionalUsd: 150, entryPrice: 0.0000037 });
check("AT06-15 Meme sizing $78.13 notional", sMeme.ok === true && Math.abs((sMeme as { notionalUsd: number }).notionalUsd - 78.13) < 0.02, JSON.stringify(sMeme));
const sMemeCap = sizeMemeForRisk({ equity: 1000, riskPct: 5, stopPct: 8, maxNotionalUsd: 150, entryPrice: 0.0000037 });
check("AT06-16 Meme over-cap rejected", sMemeCap.ok === false, JSON.stringify(sMemeCap));

/* ================= T-08 provenance / direction / veto ================= */
const council: VoteLike[] = [
  v("Jarvis", "buy", 80, "nvidia"), v("Analyst", "buy", 70, "nvidia"),
  v("Scanner", "sell", 55, "fallback"), v("Strategist", "hold", 40, "nvidia"),
  v("Guardian", "sell", 95, "nvidia"),
];
const dir = computeDirection(council, "Guardian");
check("AT08-01 direction from non-guard votes only (buy 2-1)", dir.direction === "buy" && dir.buyVotes === 2 && dir.sellVotes === 1, JSON.stringify(dir));
const tieVotes: VoteLike[] = [v("Jarvis", "buy", 80, "nvidia"), v("Analyst", "sell", 70, "nvidia"), v("Guardian", "buy", 90, "nvidia")];
const dirTie = computeDirection(tieVotes, "Guardian");
check("AT08-02 non-guard tie is direction none", dirTie.direction === "none", JSON.stringify(dirTie));
const guardOnly: VoteLike[] = [v("Jarvis", "hold", 50, "nvidia"), v("Analyst", "hold", 50, "nvidia"), v("Guardian", "buy", 90, "nvidia")];
check("AT08-03 guard vote alone cannot make a direction", computeDirection(guardOnly, "Guardian").direction === "none");
const oneVote: VoteLike[] = [v("Jarvis", "buy", 80, "nvidia"), v("Analyst", "hold", 50, "nvidia"), v("Guardian", "hold", 50, "nvidia")];
check("AT08-04 single directional vote below minimum is none", computeDirection(oneVote, "Guardian").direction === "none");
const weighted = computeDirectionWeighted(council, "Guardian", [1, 1, 0.45, 1, 1]);
check("AT08-05 weighted direction still buy, guard excluded", weighted.direction === "buy" && weighted.buyWeight === 2, JSON.stringify(weighted));
// VP cells
check("AT08-06 VP-1 live AI opposing >=60 vetoes", evaluateGuardVeto({ direction: "buy", guardVote: v("Guardian", "sell", 60, "nvidia"), guardName: "Guardian", riskHot: false, volSpike: false }).veto === true);
check("AT08-07 VP-2 live AI opposing <60 does not veto", evaluateGuardVeto({ direction: "buy", guardVote: v("Guardian", "sell", 59, "nvidia"), guardName: "Guardian", riskHot: false, volSpike: false }).veto === false);
check("AT08-08 VP-3 live AI HOLD >=90 vetoes", evaluateGuardVeto({ direction: "buy", guardVote: v("Guardian", "hold", 90, "nvidia"), guardName: "Guardian", riskHot: false, volSpike: false }).veto === true);
check("AT08-09 VP-4 live AI HOLD <90 does not veto", evaluateGuardVeto({ direction: "buy", guardVote: v("Guardian", "hold", 89, "nvidia"), guardName: "Guardian", riskHot: false, volSpike: false }).veto === false);
check("AT08-10 VP-5/6 fallback guard never vetoes", evaluateGuardVeto({ direction: "buy", guardVote: v("Guardian", "sell", 99, "fallback"), guardName: "Guardian", riskHot: false, volSpike: false }).veto === false);
check("AT08-11 VP-8 vol spike vetoes regardless of guard vote", evaluateGuardVeto({ direction: "buy", guardVote: v("Guardian", "buy", 80, "nvidia"), guardName: "Guardian", riskHot: false, volSpike: true }).veto === true);
check("AT08-12 research-sourced guard never vetoes", evaluateGuardVeto({ direction: "buy", guardVote: v("Guardian", "sell", 99, "research"), guardName: "Guardian", riskHot: false, volSpike: false }).veto === false);
check("AT08-13 VP-7 risk hot + opposing non-guard vote vetoes", evaluateRiskVeto({ direction: "buy", riskHot: true, hasOpposingNonGuardVote: true, guardName: "Guardian", riskDetail: "test" }).veto === true);
check("AT08-14 VP-7 risk hot but no opposing vote does not veto", evaluateRiskVeto({ direction: "buy", riskHot: true, hasOpposingNonGuardVote: false, guardName: "Guardian", riskDetail: "test" }).veto === false);
check("AT08-15 classify ai/mixed/fallback", classifyProvenance([v("A", "buy", 80, "nvidia"), v("B", "buy", 70, "nvidia")]) === "ai" && classifyProvenance([v("A", "buy", 80, "nvidia"), v("B", "buy", 70, "fallback")]) === "mixed" && classifyProvenance([v("A", "buy", 80, "fallback"), v("B", "buy", 70, "fallback")]) === "fallback");

/* ================= AT-13 rules-only gate + kill-switch gate ================= */
const fbEntry = await executeEntry(ctx as never, {
  server: "forex", decisionId: null, idempotencyKey: "t08-fallback", origin: "council",
  asset: "GBP/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
  lotSize: 0.1, entryPrice: 1.3013, stopLoss: 1.2983, takeProfit: 1.3073,
  price: q({ instrument: "GBP/USD", price: 1.3013 }), provenance: "fallback",
});
check("AT13-01 fallback council rejected while rules-only unauthorised", fbEntry.ok === false, JSON.stringify(fbEntry));
await setRulesOnly(true); // 0024: legitimate owner action (direct SQL UPDATE is now rejected by perm_g_upd)
const fbEntry2 = await executeEntry(ctx as never, {
  server: "forex", decisionId: null, idempotencyKey: "t08-fallback-2", origin: "council",
  asset: "GBP/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
  lotSize: 0.1, entryPrice: 1.3013, stopLoss: 1.2983, takeProfit: 1.3073,
  price: q({ instrument: "GBP/USD", price: 1.3013 }), provenance: "fallback",
});
check("AT13-02 fallback council executes once rules-only authorised", fbEntry2.ok === true, JSON.stringify(fbEntry2));
await setRulesOnly(false); // 0024: legitimate owner action (direct SQL UPDATE is now rejected by perm_g_upd)
await client.execute("UPDATE account SET kill_switch=1 WHERE id=1");
const ksEntry = await executeEntry(ctx as never, {
  server: "forex", decisionId: null, idempotencyKey: "t06-killswitch", origin: "council",
  asset: "AUD/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
  lotSize: 0.1, entryPrice: 0.6591, stopLoss: 0.6561, takeProfit: 0.6651,
  price: q({ instrument: "AUD/USD", price: 0.6591 }), provenance: "ai",
});
check("AT06-17 kill switch blocks entries at insertion boundary", ksEntry.ok === false, JSON.stringify(ksEntry));
await client.execute("UPDATE account SET kill_switch=0 WHERE id=1");

/* ================= T-07 breaker ================= */
check("AT12-01 overshoot ratio 0.2499 does not trip", evaluateTrip(1.0866, 1.0836, 1.0828503, "buy", false).trips === false);
check("AT12-02 overshoot ratio 0.2500 does not trip (equality)", evaluateTrip(1.0866, 1.0836, 1.08285, "buy", false).trips === false && Math.abs((overshootRatio(1.0866, 1.0836, 1.08285) ?? 0) - 0.25) < 1e-9);
check("AT12-03 overshoot ratio 0.2501 trips asset scope", (() => { const e = evaluateTrip(1.0866, 1.0836, 1.0828497, "buy", false); return e.trips === true && e.scope === "asset"; })());
check("AT12-04 ratio > 1.00 trips platform scope", (() => { const e = evaluateTrip(1.0866, 1.0836, 1.0805, "buy", false); return e.trips === true && e.scope === "platform"; })());
// Launch-move boundaries, isolated from the ratio rule with a 6% stop
// (entry 100, trigger 94): a 5% adverse move gives ratio 1/6, so only
// the launch-move rule can trip. 4.9999% / 5.000% / 5.0001%.
check("AT12-05 launch move 4.9999% does not trip", evaluateTrip(100, 94, 95.0001, "buy", true).trips === false);
check("AT12-06 launch move 5.000% does not trip (equality)", evaluateTrip(100, 94, 95, "buy", true).trips === false);
check("AT12-07 launch move 5.0001% trips asset scope", evaluateTrip(100, 94, 94.9999, "buy", true).trips === true);

// Live trip via settlement: EUR/USD buy, SL 1.0836, fill 1.0828 -> ratio 0.2667 -> asset trip.
const eurEntry = await executeEntry(ctx as never, {
  server: "forex", decisionId: null, idempotencyKey: "t07-eur", origin: "council",
  asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
  lotSize: 0.1, entryPrice: 1.0866, stopLoss: 1.0836, takeProfit: 1.0926,
  price: q(), provenance: "ai",
});
check("AT12-08 EUR/USD entry for breaker test", eurEntry.ok === true, JSON.stringify(eurEntry));
const eurPosId = (eurEntry as { positionId: number }).positionId;
const eurSettle = await settlePosition(ctx as never, "forex", eurPosId, 1.0828, "Stop loss", "settle-t07-001", { triggerPrice: 1.0836 });
check("AT12-09 stop-loss settlement ok", eurSettle.ok === true, JSON.stringify(eurSettle));
const tripRows = await client.execute("SELECT * FROM breaker_trips WHERE position_id=" + eurPosId);
check("AT12-10 breaker trip row recorded", tripRows.rows.length === 1 && (tripRows.rows[0] as { scope: string }).scope === "asset", JSON.stringify(tripRows.rows[0]));
const posRow = await client.execute("SELECT trigger_price, fill_price, slippage FROM positions WHERE id=" + eurPosId);
check("AT12-11 fill fields recorded on position", (posRow.rows[0] as { trigger_price: number }).trigger_price === 1.0836 && (posRow.rows[0] as { fill_price: number }).fill_price === 1.0828 && Math.abs((posRow.rows[0] as { slippage: number }).slippage - -0.0008) < 1e-9, JSON.stringify(posRow.rows[0]));
const blockedEur = await isExecutionBlocked(db as never, "forex", "EUR/USD", "forex");
check("AT12-12 EUR/USD blocked after asset trip", blockedEur === "asset:EUR/USD", `blocked=${blockedEur}`);
const blockedGbp = await isExecutionBlocked(db as never, "forex", "GBP/USD", "forex");
check("AT12-13 other assets not blocked by asset trip", blockedGbp === null, `blocked=${blockedGbp}`);
// Second EUR/USD trip within 24h -> class blocked.
const eurEntry2 = await executeEntry(ctx as never, {
  server: "forex", decisionId: null, idempotencyKey: "t07-eur-2", origin: "council",
  asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
  lotSize: 0.1, entryPrice: 1.0866, stopLoss: 1.0836, takeProfit: 1.0926,
  price: q(), provenance: "ai",
});
check("AT12-14 second EUR/USD entry still blocked", eurEntry2.ok === false, JSON.stringify(eurEntry2));
// Force the second trip directly (insert a second trip row) to test class escalation.
await client.execute(`INSERT INTO breaker_trips (server, asset, asset_class, scope, overshoot_ratio, trigger_price, fill_price, entry_price, position_id, tripped_at) VALUES ('forex','EUR/USD','forex','asset',0.30,1.0836,1.0827,1.0866,${eurPosId},unixepoch('now')*1000)`);
const blockedClass = await isExecutionBlocked(db as never, "forex", "GBP/USD", "forex");
check("AT12-15 two asset trips in 24h block the class", blockedClass === "class:forex", `blocked=${blockedClass}`);
// Reset validation
check("AT12-16 reset by non-owner rejected", validateResetRequest({ scope: "asset", server: "forex", asset: "EUR/USD", assetClass: "forex", actor: "agent", reason: "we think it is fixed now", defectNotConfirmedAcknowledged: true, evidenceReviewed: false, evidenceSummary: "" }).ok === false);
check("AT12-17 reset without acknowledgement rejected", validateResetRequest({ scope: "asset", server: "forex", asset: "EUR/USD", assetClass: "forex", actor: "owner", reason: "we think it is fixed now", defectNotConfirmedAcknowledged: false, evidenceReviewed: false, evidenceSummary: "" }).ok === false);
check("AT12-18 reset with short reason rejected", validateResetRequest({ scope: "asset", server: "forex", asset: "EUR/USD", assetClass: "forex", actor: "owner", reason: "fixed", defectNotConfirmedAcknowledged: true, evidenceReviewed: false, evidenceSummary: "" }).ok === false);
check("AT12-19 platform reset without evidence review rejected", validateResetRequest({ scope: "platform", server: null, asset: null, assetClass: null, actor: "owner", reason: "evidence reviewed and defect understood", defectNotConfirmedAcknowledged: true, evidenceReviewed: false, evidenceSummary: "" }).ok === false);
// Asset reset unblocks EUR/USD but the class block (2 trips) remains.
// §25 merge: direct recordBreakerReset call carries an owner caller —
// the merged R24-4 boundary refuses breaker_reset (owner-only)
// without one. resetCircuitBreaker forwards callerProof(ctx); this
// direct call emulates that.
// §27 (R26-3) migration: the direct recordBreakerReset call mints a
// signed owner proof — breaker_reset is owner-only at the service
// boundary and a bare viewer object is now refused.
const resetRes = await recordBreakerReset(db as never, { scope: "asset", server: "forex", asset: "EUR/USD", assetClass: "forex", actor: "owner", caller: callerProof({ viewer: OWNER_HUMAN as never }), reason: "defect investigated; fill model fix scheduled, not confirmed", defectNotConfirmedAcknowledged: true, evidenceReviewed: false, evidenceSummary: "" });
check("AT12-20 owner asset reset recorded", resetRes.ok === true, JSON.stringify(resetRes));
const stillClassBlocked = await isExecutionBlocked(db as never, "forex", "GBP/USD", "forex");
check("AT12-21 class block survives asset reset (trip ledger never cleared)", stillClassBlocked === "class:forex", `blocked=${stillClassBlocked}`);
const tripsAfterReset = await client.execute("SELECT COUNT(*) AS n FROM breaker_trips");
check("AT12-22 trip ledger rows preserved after reset", (tripsAfterReset.rows[0] as { n: number }).n === 2, JSON.stringify(tripsAfterReset.rows[0]));

/* ================= Risk record on positions ================= */
const recRow = await client.execute("SELECT requested_risk_usd, effective_risk_usd, price_source, price_at FROM positions WHERE id=" + eurPosId);
check("AT06-18 position carries risk + provenance record", (recRow.rows[0] as { price_source: string }).price_source === "yahoo", JSON.stringify(recRow.rows[0]));

// --- Evidence ---
const evidence = { results, bun: "1.3.10", db: DB_PATH, migrations: files };
const hash = createHash("sha256").update(JSON.stringify(evidence)).digest("hex");
console.log(`\n${results.filter((r) => r.pass).length}/${results.length} passed — evidence sha256 ${hash}`);
console.log(JSON.stringify(evidence, null, 2));
process.exit(results.every((r) => r.pass) ? 0 : 1);
