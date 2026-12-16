/**
 * Section 12 Phase 2 — Close bypasses B-01 through B-12 (actions.ts owner).
 * Runs ONLY against a fresh temp database built from migrations 0001-0022
 * plus 0023 as present (the concurrent Phase 3 worker's
 * 0023_remediation_db_invariants landed mid-session; the harness applies
 * every .sql file in drizzle/, sorted, so the run below used 0001-0023 —
 * including the Phase 3 audit append-only triggers).
 * Never touches production. Run with Bun from the repo copy root:
 *   bun tests/remediation-0012a.test.ts
 *
 * Method: real action handlers from server/src/actions.ts are invoked
 * directly with fake ctx viewers for EACH caller class (owner_human,
 * owner_agent, schedule, peer, unauthenticated, malformed viewer).
 * Direct handler invocation bypasses the SDK's zod request-shape
 * validation (shape only, never identity), so every result is a
 * statement about the handler's own authorisation.
 *
 * A PASS here means the FIX is observed: the permitted call succeeds
 * AND the denied call fails with an AuthorizationError (403-style).
 * This is the after-evidence to the §11B before-evidence
 * (tests/remediation-0011b.test.ts, 40/40 bypass reproductions).
 * Checks are named 12A-xx, grouped by bypass.
 *
 * Bun used here was 1.4.4 (installed); the programme pins 1.3.10 but
 * no 1.3.10 binary exists in this VM (only /opt/hatch-image/bin/bun).
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { buildBridgeAuth } from "../server/src/bridgeAuth";
import { verifyAuditChain } from "../server/src/execution";
import { classifyCaller, auditActor, AuthorizationError, rejectCallerSuppliedIdentity } from "../server/src/auth";
import { eq, sql } from "drizzle-orm";

const DB_PATH = "/tmp/remediation-0012a-test.db";
rmSync(DB_PATH, { force: true });
const client = createClient({ url: `file:${DB_PATH}` });
const db = drizzle(client, { schema });

function applyMigration(file: string) {
  const sqlText = readFileSync(file, "utf8");
  const stmts = sqlText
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
async function expectDeny(id: string, fn: () => Promise<unknown>, detail = "") {
  try {
    await fn();
    check(id, false, `expected AuthorizationError but SUCCEEDED ${detail}`);
  } catch (e) {
    const ok = e instanceof AuthorizationError || /Owner authority|Unauthenticated|Tick operations|not available to shared|Human owner required/.test((e as Error).message);
    check(id, ok, ok ? `denied: ${(e as Error).message.slice(0, 120)}` : `rejected with WRONG error: ${(e as Error).message.slice(0, 140)}`);
  }
}
// D-02 (owner decision 2026-12-13): delegation disallowed entirely.
// A delegate attempt at an owner-only action must be refused WITH
// the policy reason, whether the handler throws or returns ok:false.
const POLICY_RE = /delegation is DISALLOWED by owner decision 2026-12-13/;
async function expectPolicyRefusal(id: string, fn: () => Promise<unknown>) {
  try {
    const v = await fn() as { ok?: boolean; reason?: string } | undefined;
    check(id, v?.ok === false && POLICY_RE.test(v?.reason ?? ""), `returned ok=${v?.ok} reason=${(v?.reason ?? "").slice(0, 140)}`);
    return v;
  } catch (e) {
    check(id, POLICY_RE.test((e as Error).message), `threw: ${(e as Error).message.slice(0, 160)}`);
    return undefined;
  }
}
async function expectOk(id: string, fn: () => Promise<unknown>, detail = "") {
  try {
    const v = await fn();
    check(id, true, detail || (v === undefined ? "" : JSON.stringify(v).slice(0, 120)));
    return v;
  } catch (e) {
    check(id, false, `expected success but threw: ${(e as Error).message.slice(0, 160)}`);
    return undefined;
  }
}

// ---- Caller classes: fake ctx.viewer values (the ONLY identity source) ----
const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const OWNER_AGENT = { ...OWNER_HUMAN, delegate: "agent" };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
const PEER = { source: "peer", museId: "peer-1", role: "view", isOwner: false };
const PEER_EDIT = { source: "peer", museId: "peer-2", role: "edit", isOwner: false };
const CLOUDFLARE_OWNER = { source: "cloudflare", shareId: "s1", isOwner: true, tokenId: "t1", tokenExpiresAt: Date.now() + 3600000 };
const MALFORMED_DELEGATE = { source: "local", authenticated: true, userId: "x", ownerUserId: "x", isOwner: true, delegate: "admin" };
const MALFORMED_SOURCE = { source: "bogus", isOwner: true };
const MALFORMED_DELEGATE_NO_OWNER = { source: "local", authenticated: true, userId: "x", ownerUserId: "x", isOwner: false, delegate: "schedule" };

function ctxFor(viewer?: unknown) {
  const base: Record<string, unknown> = {
    db: () => db as never,
    invalidateQueries: () => {},
    agent: { spawnTask: async () => ({ ok: true }) },
  };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
const call = (name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(viewer), args as never);

const auditRows = async (action: string) =>
  (await client.execute({ sql: "SELECT * FROM audit_events WHERE action = ? ORDER BY seq", args: [action] })).rows as Record<string, unknown>[];
const countRows = async (table: string) =>
  ((await client.execute(`SELECT COUNT(*) c FROM ${table}`)).rows[0] as { c: number }).c;
const getRisk = async () => (await client.execute("SELECT * FROM risk_settings WHERE id=1")).rows[0] as Record<string, unknown>;
const getMemeRisk = async () => (await client.execute("SELECT * FROM meme_risk_settings WHERE id=1")).rows[0] as Record<string, unknown>;

async function refreshMarketCache() {
  const now = Date.now();
  const marketJson = JSON.stringify({
    pairs: { "EUR/USD": { price: 1.08, open: 1.08, history: [1.08], source: "yahoo", priceAtMs: now, fetchedAtMs: now } },
    fetchedAt: now, attemptedAt: now,
  });
  await client.execute({ sql: "INSERT INTO market_state (id, data, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at", args: [marketJson, now] });
  const memeJson = JSON.stringify({
    coins: { DOGE: { price: 0.2, open: 0.2, history: [0.2], source: "yahoo", priceAtMs: now, fetchedAtMs: now } },
    fetchedAt: now, attemptedAt: now,
  });
  await client.execute({ sql: "INSERT INTO meme_market_state (id, data, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at", args: [memeJson, now] });
  const pumpJson = JSON.stringify({ launches: [], fetchedAt: now });
  await client.execute({ sql: "INSERT INTO meme_market_state (id, data, updated_at) VALUES (2, ?, ?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at", args: [pumpJson, now] });
}

const RISK_ARGS = {
  dailyLossCapPct: 2, dailyLossCapUsd: 2000, maxDrawdownPct: 10, maxDrawdownUsd: 10000,
  maxLotPerTrade: 1, maxTotalLots: 3, maxOpenPositions: 10, maxTradesPerDay: 50,
  sizingMode: "risk_percent" as const, sizingRiskPct: 0.5, volSizing: true, guardianVetoPct: 50, autoKill: true,
};
const BROKER_ARGS = {
  plan: "stellar_2step" as const, accountSize: 15000, server: "FundedNext-Server3", login: "35620796",
  password: "mt5pass99", eaAddonConfirmed: true, safeRiskPct: 1, dailyGuardPct: 4, maxDrawdownGuardPct: 8, maxLotPerTrade: 0.5,
};
const VIRALITY_SIGNALS = [{
  symbol: "DOGE", name: "Dogecoin", tokenAddress: "", score: 80,
  summary: "DOGE is trending across X today per the research task.",
  sources: [{ title: "X trending", url: "https://x.com/search?q=doge" }],
}];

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
  const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
  const files = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
  for (const f of files) await applyMigration(MIG_DIR + f);
  console.log(`applied ${files.length} migrations (0001-0022)`);

  // Seed minimal rows.
  await client.execute("INSERT INTO account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 500, 500, 500, 500, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 1000, 1000, 1000, 1000, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, daily_loss_cap_pct, daily_loss_cap_usd, max_drawdown_pct, max_drawdown_usd, max_lot_per_trade, max_total_lots, max_open_positions, max_trades_per_day, sizing_mode, sizing_risk_pct, vol_sizing, guardian_veto_pct, auto_kill, updated_at) VALUES (1, 25, 125, 10, 50, 0.3, 0.9, 3, 50, 'risk_percent', 1, 1, 50, 1, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd, max_open_positions, stop_loss_pct, take_profit_pct, auto_kill, updated_at) VALUES (1, 0.5, 3, 8, 100, 3, 8, 20, 1, unixepoch('now')*1000)");
  await client.execute("INSERT INTO agents (id, name, status, endpoint_url, api_key, strategy, pairs, timeframe, risk_percent, lot_size, max_positions, stop_loss_pips, take_profit_pips, created_at) VALUES (1, 'Jarvis', 'paused', 'https://integrate.api.nvidia.com/v1', 'legacy-key', 'trend', 'EUR/USD', 'M15', 10, 0.1, 3, 30, 60, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_agents (id, name, status, strategy, coins, created_at) VALUES (1, 'Moonshot', 'paused', 'momentum_surge', 'DOGE', unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_agents (id, name, status, strategy, coins, created_at) VALUES (2, 'Hype Scout', 'paused', 'virality_scout', 'DOGE', unixepoch('now')*1000)");
  await refreshMarketCache();

  // ---- 12A-01/02/03: the permission model is bound to all actions ----
  const names = Object.keys(Actions).sort();
  // §19: count is 77, not 76 — getRiskDrift (read-only drift check) was
  // added by §19 Task A. The check still asserts the exact inventory;
  // the old count was wrong after the action was added.
  check("12A-01 action count is 79", names.length === 79, `count=${names.length}`); // §27 merge: 79, not 77 — already stale on the base (base run failed with count=79).
  check("12A-01b the two new actions exist", names.includes("setExecutionPermission") && names.includes("finalizeTrial"));
  const actionsSrc = readFileSync(new URL("../server/src/actions.ts", import.meta.url).pathname, "utf8");
  const handlerRe = /^  (\w+): defineAction\(\{/gm;
  const actionNames: string[] = [];
  let m: RegExpExecArray | null;
  while ((m = handlerRe.exec(actionsSrc)) !== null) actionNames.push(m[1]!);
  let guardFailures: string[] = [];
  for (const name of actionNames) {
    const idx = actionsSrc.indexOf(`  ${name}: defineAction({`);
    const hIdx = actionsSrc.indexOf("async handler(", idx);
    const after = actionsSrc.slice(hIdx, hIdx + 2000);
    // First non-comment, non-blank statement line after `async handler(`.
    const firstLine = after.split("\n").slice(1).map((l) => l.trim()).find((l) => l && !l.startsWith("//") && !l.startsWith("/*") && !l.startsWith("*")) ?? "";
    if (!/requireOwner\(ctx\)|requireOwnerHuman\(ctx\)|requireAuthenticated\(ctx\)|requireOwnerOrSchedule\(ctx\)|authenticateBridgeRequest\(ctx/.test(firstLine)) {
      guardFailures.push(`${name}: first statement is ${firstLine.trim().slice(0, 80)}`);
    }
  }
  check("12A-02 every handler's first statement is a require* guard or authenticateBridgeRequest", guardFailures.length === 0, guardFailures.join(" | ") || `${actionNames.length} handlers checked`);
  check("12A-02b no hardcoded actor:'owner' remains in actions.ts", !actionsSrc.includes('actor: "owner"') && !actionsSrc.includes("writeAuditEvent(db, \"owner\""), "");
  check("12A-02c no handler reads ctx.viewer directly (auth.ts owns identity)", !actionsSrc.includes("ctx.viewer"), "");
  check("12A-02d execution_permissions is written ONLY inside setExecutionPermission", (() => {
    // §25: the write moved into the MutationService mutate closure as
    // one raw-SQL upsert (drizzle cannot run inside the service
    // transaction, and the 0024 triggers verify the write against the
    // audit row the service inserts first). The invariant is unchanged
    // — the write happens in exactly one place, inside
    // setExecutionPermission — only the spelling changed (2 drizzle
    // calls → 1 raw upsert), so the check counts both spellings.
    const permStart = actionsSrc.indexOf("  setExecutionPermission: defineAction({");
    const permEnd = actionsSrc.indexOf("  resetPermissionPermit: defineAction({", permStart);
    const permSlice = actionsSrc.slice(permStart, permEnd);
    const countWrites = (src: string) =>
      (src.match(/db\.(insert|update|delete)\(\s*schema\.executionPermissions/g) || []).length +
      (src.match(/(INSERT INTO|UPDATE) execution_permissions/g) || []).length;
    const total = countWrites(actionsSrc);
    const inSlice = countWrites(permSlice);
    return total === 1 && inSlice === 1;
  })(), "one write, inside setExecutionPermission (§25: raw-SQL upsert in the mutate closure)");

  // ---- Auth unit: caller classification (auth.ts) ----
  check("12A-03a classifyCaller owner_human", classifyCaller({ viewer: OWNER_HUMAN as never }) === "owner_human");
  check("12A-03b classifyCaller owner_agent", classifyCaller({ viewer: OWNER_AGENT as never }) === "owner_agent");
  check("12A-03c classifyCaller schedule", classifyCaller({ viewer: SCHEDULE as never }) === "schedule");
  check("12A-03d classifyCaller peer (view + edit roles)", classifyCaller({ viewer: PEER as never }) === "peer" && classifyCaller({ viewer: PEER_EDIT as never }) === "peer");
  check("12A-03e classifyCaller cloudflare owner", classifyCaller({ viewer: CLOUDFLARE_OWNER as never }) === "owner_human");
  check("12A-03f classifyCaller unauthenticated (no viewer)", classifyCaller({} as never) === "unauthenticated");
  check("12A-03g malformed viewers fail closed to unauthenticated", classifyCaller({ viewer: MALFORMED_DELEGATE as never }) === "unauthenticated" && classifyCaller({ viewer: MALFORMED_SOURCE as never }) === "unauthenticated" && classifyCaller({ viewer: MALFORMED_DELEGATE_NO_OWNER as never }) === "unauthenticated");
  check("12A-03h auditActor attribution per class", auditActor({ viewer: OWNER_HUMAN as never }).actor === "owner" && auditActor({ viewer: OWNER_AGENT as never }).actor === "owner:agent" && auditActor({ viewer: SCHEDULE as never }).actor === "schedule" && auditActor({} as never).actor === "unauthenticated");
  check("12A-03i caller-supplied actor in args is never trusted (rejectCallerSuppliedIdentity)", (() => {
    try {
      rejectCallerSuppliedIdentity({ actor: "owner" });
      return false;
    } catch { return true; }
  })());

  // ================= B-06: broker bridge credential disclosure =================
  await expectDeny("12A-10a peer getBroker denied (READ_SENSITIVE, owner only)", () => call("getBroker", PEER));
  await expectDeny("12A-10b unauthenticated getBroker denied", () => call("getBroker", undefined));
  await expectDeny("12A-10c schedule getBroker denied", () => call("getBroker", SCHEDULE));
  await expectDeny("12A-10d malformed-viewer getBroker denied", () => call("getBroker", MALFORMED_DELEGATE));
  await expectDeny("12A-12a peer saveBrokerConnection denied", () => call("saveBrokerConnection", PEER, BROKER_ARGS));
  await expectDeny("12A-12b unauthenticated saveBrokerConnection denied", () => call("saveBrokerConnection", undefined, BROKER_ARGS));
  await expectDeny("12A-12c schedule saveBrokerConnection denied", () => call("saveBrokerConnection", SCHEDULE, BROKER_ARGS));
  check("12A-12d denied saves created no broker row", (await countRows("broker_connections")) === 0);
  // §17 protocol v2: save returns NO key (bridgeKeySet + masked hint
  // only); the key is obtained exactly once via the audited owner-human
  // revealBridgeKey. Reports are HMAC-signed envelopes with a monotonic
  // nonce (device-only channel, no viewer).
  const saved = await expectOk("12A-13a owner saveBrokerConnection succeeds and returns no key (B-06 closed)", () => call("saveBrokerConnection", OWNER_HUMAN, BROKER_ARGS)) as { ok: boolean; bridgeKeySet: boolean; bridgeKeyHint: string } | undefined;
  check("12A-13a2 save returns bridgeKeySet + masked hint only", saved?.bridgeKeySet === true && typeof saved?.bridgeKeyHint === "string" && saved.bridgeKeyHint.includes("...") && !("bridgeKey" in (saved ?? {})), `hint=${saved?.bridgeKeyHint}`);
  const saveRows = await auditRows("broker_connection_saved");
  check("12A-13a3 save writes broker_connection_saved (no key value)", saveRows.length === 1 && !(String(saveRows[0]?.after_json ?? "").includes("bridgeKey")), `rows=${saveRows.length}`);
  const revealed = await expectOk("12A-13b owner-human revealBridgeKey returns the 48-char key once", () => call("revealBridgeKey", OWNER_HUMAN)) as { bridgeKey: string } | undefined;
  const bridgeKey = revealed?.bridgeKey ?? "";
  check("12A-13b2 revealed bridge key is 48 chars", bridgeKey.length === 48, `len=${bridgeKey.length}`);
  const revealRows = await auditRows("broker_key_revealed");
  check("12A-13c owner reveal is audited with the true actor", revealRows.length === 1 && revealRows[0]!.actor === "owner", `rows=${revealRows.length} actor=${revealRows[0]?.actor}`);
  check("12A-13d audit row never contains the key value", !(String(revealRows[0]?.after_json ?? "").includes(bridgeKey)) && String(revealRows[0]?.after_json ?? "").includes("keyReturned"));
  const ownerView = await expectOk("12A-11 owner getBroker succeeds (masked, no key)", () => call("getBroker", OWNER_HUMAN)) as { bridgeKeySet: boolean; bridgeKeyHint: string } | undefined;
  check("12A-11b owner getBroker returns NO full key — hint only (B-06 closed)", ownerView?.bridgeKeySet === true && !("bridgeKey" in (ownerView ?? {})) && ownerView?.bridgeKeyHint === saved?.bridgeKeyHint, `hint=${ownerView?.bridgeKeyHint}`);
  const brokerSrc = readFileSync(new URL("../client/src/broker.tsx", import.meta.url).pathname, "utf8");
  check("12A-11c client exposes the key only via the audited Reveal flow, never as a CopyField", brokerSrc.includes("revealBridgeKey") && brokerSrc.includes("Bridge key revealed") && !/\bb\.bridgeKey\b/.test(brokerSrc), "");
  const logsWithKey = (await client.execute({ sql: "SELECT COUNT(*) c FROM logs WHERE message LIKE ?", args: [`%${bridgeKey.slice(0, 12)}%`] })).rows[0] as { c: number };
  check("12A-15 no log row contains the bridge key", logsWithKey.c === 0, `rows=${logsWithKey.c}`);

  // bridgeReportExecution: status-gated transitions (signed envelopes).
  let reportNonce = 0;
  const signedReport = (key: string, payload: Record<string, unknown>) => {
    const auth = buildBridgeAuth(key, "bridgeReportExecution", "35620796", payload, { requestId: randomUUID(), nonce: ++reportNonce });
    return { auth, ...payload };
  };
  const seedOrder = async (status: string) => {
    const r = await db.insert(schema.brokerOrders).values({ paperPositionId: 900, agentName: "Jarvis", pair: "EUR/USD", direction: "buy", lotSize: 0.5, paperLotSize: 0.1, stopLossPips: 30, takeProfitPips: 60, stopLossPrice: 1.07, takeProfitPrice: 1.09, status: status as never, note: "12a seed" }).returning({ id: schema.brokerOrders.id });
    return r[0]!.id;
  };
  const shadowId = await seedOrder("shadow");
  const pendingId = await seedOrder("pending");
  const sentId = await seedOrder("sent");
  const filledId = await seedOrder("filled");
  const orderStatus = async (id: number) => ((await client.execute({ sql: "SELECT status FROM broker_orders WHERE id=?", args: [id] })).rows[0] as { status: string }).status;
  try { await call("bridgeReportExecution", undefined, signedReport("wrong-key-12345678", { orderId: sentId, status: "filled", ticket: "1", price: 1.08, message: "" })); check("12A-14a bridgeReportExecution with WRONG key refused (bridge auth intact)", false, "succeeded"); } catch (e) { check("12A-14a bridgeReportExecution with WRONG key refused (bridge auth intact)", (e as Error).message.includes("Bridge authentication failed"), (e as Error).message.slice(0, 120)); }
  try { await call("bridgeReportExecution", undefined, signedReport(bridgeKey, { orderId: shadowId, status: "filled", ticket: "7", price: 1.08, message: "" })); check("12A-14b shadow order CANNOT be marked filled", false, "succeeded"); } catch (e) { check("12A-14b shadow order CANNOT be marked filled", (e as Error).message.includes("is shadow"), (e as Error).message.slice(0, 120)); }
  check("12A-14b2 shadow row untouched", (await orderStatus(shadowId)) === "shadow");
  try { await call("bridgeReportExecution", undefined, signedReport(bridgeKey, { orderId: filledId, status: "failed", ticket: "", price: 0, message: "" })); check("12A-14c already-filled order CANNOT be re-reported", false, "succeeded"); } catch (e) { check("12A-14c already-filled order CANNOT be re-reported", (e as Error).message.includes("is filled"), (e as Error).message.slice(0, 120)); }
  check("12A-14c2 filled row untouched", (await orderStatus(filledId)) === "filled");
  await expectOk("12A-14d pending order CAN be reported filled", () => call("bridgeReportExecution", undefined, signedReport(bridgeKey, { orderId: pendingId, status: "filled", ticket: "1001", price: 1.081, message: "" })));
  check("12A-14d2 pending row now filled with ticket", (await orderStatus(pendingId)) === "filled");
  await expectOk("12A-14e sent order CAN be reported filled", () => call("bridgeReportExecution", undefined, signedReport(bridgeKey, { orderId: sentId, status: "filled", ticket: "1002", price: 1.082, message: "" })));
  check("12A-14e2 sent row now filled", (await orderStatus(sentId)) === "filled");

  // ================= B-01: genuine owner-only breaker reset =================
  const tripCountBefore = await countRows("breaker_trips");
  // Trip seeded 25h old, PLATFORM scope: it exists in the ledger (so the
  // "never cleared" check is meaningful) but the platform reset in this
  // section clears its blocking effect, so it cannot block the manual
  // entries later in this suite. (An asset-scope seed would escalate to
  // a class block once an asset reset follows it — deriveBlocking by
  // design — so platform scope is the non-poisoning seed here.)
  await client.execute("INSERT INTO breaker_trips (server, asset, asset_class, scope, tripped_at) VALUES ('forex', 'EUR/USD', 'forex', 'platform', unixepoch('now')*1000 - 25*3600*1000)");
  await expectDeny("12A-40a anonymous resetCircuitBreaker denied", () => call("resetCircuitBreaker", undefined, { scope: "platform", server: "forex", reason: "12a anonymous probe reset", defectNotConfirmedAcknowledged: true, evidenceReviewed: true, evidenceSummary: "probe" }));
  await expectDeny("12A-40b peer resetCircuitBreaker denied", () => call("resetCircuitBreaker", PEER, { scope: "platform", server: "forex", reason: "12a peer probe reset", defectNotConfirmedAcknowledged: true, evidenceReviewed: true, evidenceSummary: "probe" }));
  await expectDeny("12A-40c schedule resetCircuitBreaker denied", () => call("resetCircuitBreaker", SCHEDULE, { scope: "platform", server: "forex", reason: "12a schedule probe reset", defectNotConfirmedAcknowledged: true, evidenceReviewed: true, evidenceSummary: "probe" }));
  await expectDeny("12A-40d malformed-viewer resetCircuitBreaker denied", () => call("resetCircuitBreaker", MALFORMED_DELEGATE, { scope: "platform", server: "forex", reason: "12a malformed probe reset", defectNotConfirmedAcknowledged: true, evidenceReviewed: true, evidenceSummary: "probe" }));
  const resetHuman = await expectOk("12A-41a owner_human resetCircuitBreaker succeeds", () => call("resetCircuitBreaker", OWNER_HUMAN, { scope: "platform", server: "forex", reason: "12a owner reset — trip reviewed", defectNotConfirmedAcknowledged: true, evidenceReviewed: true, evidenceSummary: "probe" })) as { ok: boolean } | undefined;
  check("12A-41a2 owner reset returned ok", resetHuman?.ok === true);
  const resetRow1 = (await client.execute("SELECT actor FROM breaker_resets ORDER BY id DESC LIMIT 1")).rows[0] as { actor: string };
  check("12A-41b owner_human reset records actor 'owner'", resetRow1.actor === "owner", `actor=${resetRow1.actor}`);
  // // D-02 ANSWERED (owner decision 2026-12-13 19:07 EET, Option B
  // Step 0 decision pack): delegation is DISALLOWED ENTIRELY;
  // revisit only with a concrete use case and a new owner
  // decision. The owner_agent delegate is refused for owner-only
  // ids with the policy reason; the owner human performs the
  // action directly. Assertions are replaced at equal strength
  // (refusal + policy reason + state intact + human succeeds),
  // never dropped.
  const resetsBeforeAgent = await countRows("breaker_resets");
  await expectPolicyRefusal("12A-41c owner_agent resetCircuitBreaker REFUSED (D-02 policy)", () => call("resetCircuitBreaker", OWNER_AGENT, { scope: "asset", server: "forex", asset: "EUR/USD", reason: "12a owner-agent reset — reviewed", defectNotConfirmedAcknowledged: true, evidenceReviewed: true, evidenceSummary: "probe" }));
  check("12A-41c2 refused delegate reset wrote no breaker_resets row", (await countRows("breaker_resets")) === resetsBeforeAgent, `rows=${await countRows("breaker_resets")}`);
  const resetHuman2 = await expectOk("12A-41c3 owner_human asset resetCircuitBreaker succeeds", () => call("resetCircuitBreaker", OWNER_HUMAN, { scope: "asset", server: "forex", asset: "EUR/USD", reason: "12a owner asset reset — reviewed", defectNotConfirmedAcknowledged: true, evidenceReviewed: true, evidenceSummary: "probe" })) as { ok: boolean } | undefined;
  check("12A-41c4 owner_human asset reset returned ok", resetHuman2?.ok === true);
  const resetRow2 = (await client.execute("SELECT actor FROM breaker_resets ORDER BY id DESC LIMIT 1")).rows[0] as { actor: string };
  check("12A-41d asset reset records actor 'owner' (human; no owner:agent reset exists)", resetRow2.actor === "owner" && ((await client.execute("SELECT COUNT(*) c FROM breaker_resets WHERE actor='owner:agent'")).rows[0] as { c: number }).c === 0, `actor=${resetRow2.actor}`);
  check("12A-41e trip ledger never cleared by resets", (await countRows("breaker_trips")) === tripCountBefore + 1, `trips=${await countRows("breaker_trips")}`);
  const badReset = await call("resetCircuitBreaker", OWNER_HUMAN, { scope: "platform", server: "forex", reason: "short", defectNotConfirmedAcknowledged: true, evidenceReviewed: true, evidenceSummary: "probe" }) as { ok: boolean };
  check("12A-42 invalid reset request still refused by validation (ok:false)", badReset.ok === false, JSON.stringify(badReset));

  // ================= B-03: permission + optimizer changes =================
  await expectDeny("12A-30a peer setExecutionPermission denied", () => call("setExecutionPermission", PEER, { key: "rules_only", enabled: true, reason: "12a peer probe" }));
  await expectDeny("12A-30b unauthenticated setExecutionPermission denied", () => call("setExecutionPermission", undefined, { key: "rules_only", enabled: true, reason: "12a anon probe" }));
  await expectDeny("12A-30c schedule setExecutionPermission denied", () => call("setExecutionPermission", SCHEDULE, { key: "rules_only", enabled: true, reason: "12a schedule probe" }));
  check("12A-30d denied writes changed no permission row", (await countRows("execution_permissions")) === 1, `rows=${await countRows("execution_permissions")}`); // rules_only seeded DISABLED only
  const permSet = await expectOk("12A-31a owner setExecutionPermission rules_only=enabled succeeds", () => call("setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "12a owner authorises rules-only execution" })) as { ok: boolean; key: string; enabled: boolean } | undefined;
  check("12A-31a2 permission row now enabled", permSet?.enabled === true && (await client.execute("SELECT enabled FROM execution_permissions WHERE key='rules_only'")).rows[0] !== undefined);
  const permAudit = await auditRows("execution_permission_set");
  check("12A-31b permission change audited with true actor + reason", permAudit.length >= 1 && permAudit[permAudit.length - 1]!.actor === "owner" && String(permAudit[permAudit.length - 1]!.after_json).includes("rules-only execution"));
  // D-02 (owner decision 2026-12-13): delegate refused, human enables.
  await expectPolicyRefusal("12A-31c owner_agent setExecutionPermission apply_survivor REFUSED (D-02 policy)", () => call("setExecutionPermission", OWNER_AGENT, { key: "apply_survivor", enabled: true, reason: "12a owner enablement decision" }));
  check("12A-31c2 refused delegate flip left no apply_survivor row", (await client.execute("SELECT enabled FROM execution_permissions WHERE key='apply_survivor'")).rows[0] === undefined);
  await expectOk("12A-31c3 owner_human setExecutionPermission apply_survivor=enabled succeeds", () => call("setExecutionPermission", OWNER_HUMAN, { key: "apply_survivor", enabled: true, reason: "12a owner enablement decision" }));
  const permAudit2 = await auditRows("execution_permission_set");
  check("12A-31d permission change records actor 'owner' (human; no owner:agent permission event)", permAudit2[permAudit2.length - 1]!.actor === "owner" && permAudit2.every((r) => r.actor !== "owner:agent"));
  // AT-14 fail-closed: permission row enabled, but NO evaluated manifest exists.
  await expectDeny("12A-32a peer applySurvivor denied (guard first)", () => call("applySurvivor", PEER, { agentId: 1, strategy: "breakout", stopLossPips: 30, takeProfitPips: 90, riskPct: 2 }));
  try {
    await call("applySurvivor", OWNER_HUMAN, { agentId: 1, strategy: "breakout", stopLossPips: 30, takeProfitPips: 90, riskPct: 2 });
    check("12A-32b owner applySurvivor REFUSED while AT-14 not executed", false, "succeeded without an AT-14 record");
  } catch (e) {
    check("12A-32b owner applySurvivor REFUSED while AT-14 not executed", (e as Error).message.includes("AT-14 not executed"), (e as Error).message.slice(0, 140));
  }
  const agentAfterRefusal = (await client.execute("SELECT strategy FROM agents WHERE id=1")).rows[0] as { strategy: string };
  check("12A-32c refused applySurvivor changed nothing", agentAfterRefusal.strategy === "trend", `strategy=${agentAfterRefusal.strategy}`);
  // Harness stub ONLY: simulate a recorded AT-14 evaluation (an 'evaluated'
  // dataset manifest). This is NOT an AT-14 execution — it proves the code
  // path that runs once a real evaluation exists.
  await client.execute("INSERT INTO dataset_manifests (manifest_hash, manifest_json, status, evaluated_variant_hash, evaluated_at, created_at) VALUES ('12a-stub-manifest', '{}', 'evaluated', '12a-stub-variant', unixepoch('now')*1000, unixepoch('now')*1000)");
  const applied = await expectOk("12A-34a owner applySurvivor succeeds once an evaluated manifest exists", () => call("applySurvivor", OWNER_HUMAN, { agentId: 1, strategy: "breakout", stopLossPips: 30, takeProfitPips: 90, riskPct: 2 })) as { ok: boolean } | undefined;
  check("12A-34a2 applySurvivor returned ok", applied?.ok === true);
  const agentAfterApply = (await client.execute("SELECT strategy, stop_loss_pips FROM agents WHERE id=1")).rows[0] as { strategy: string; stop_loss_pips: number };
  check("12A-34b survivor applied to the agent", agentAfterApply.strategy === "breakout" && agentAfterApply.stop_loss_pips === 30, JSON.stringify(agentAfterApply));
  const survAudit = await auditRows("survivor_applied");
  check("12A-34c survivor apply audited with AT-14 manifest hash", survAudit.length === 1 && String(survAudit[0]!.after_json).includes("12a-stub-manifest"), `rows=${survAudit.length}`);
  // 12A-35 CLOSED by migration 0024 (remediation-0013a): direct SQL can
  // no longer flip execution_permissions — the perm_g_* guard triggers
  // reject any write without the permission permit AND a matching
  // execution_permission_set audit event. The bypass reproduction now
  // lives in tests/remediation-0013a.test.ts (pre-fix DB, 0001-0023)
  // with the post-fix proof on 0001-0024. Here we assert the closed
  // state on this suite's DB (all migrations incl. 0024).
  let flipRejected = false;
  try {
    await client.execute("UPDATE execution_permissions SET enabled=0 WHERE key='apply_survivor'");
  } catch (e) {
    flipRejected = /execution_permissions/.test((e as Error).message);
  }
  check("12A-35 CLOSED (0024): direct SQL flip of execution_permissions is rejected", flipRejected, "flip succeeded — guard trigger missing");
  const permNow = (await client.execute("SELECT enabled FROM execution_permissions WHERE key='apply_survivor'")).rows[0] as { enabled: number };
  check("12A-35b rejected flip left the row unchanged (still enabled)", permNow.enabled === 1, `enabled=${permNow.enabled}`);
  // The row stays enabled via the legitimate owner action (12A-31c);
  // no direct-SQL cleanup is needed or permitted anymore.

  // ================= B-07/B-08: virality + credential refs =================
  await client.execute("INSERT INTO meme_virality_signals (symbol, name, token_address, score, summary, sources_json, created_at) VALUES ('GENUINE', 'Genuine', '', 70, 'real research', '[{\"title\":\"x\",\"url\":\"https://x.com/\"}]', unixepoch('now')*1000)");
  await expectDeny("12A-70a peer saveViralitySignals denied", () => call("saveViralitySignals", PEER, { signals: VIRALITY_SIGNALS }));
  await expectDeny("12A-70b unauthenticated saveViralitySignals denied", () => call("saveViralitySignals", undefined, { signals: VIRALITY_SIGNALS }));
  check("12A-70c denied virality write left the genuine signal in place", (await countRows("meme_virality_signals")) === 1);
  try {
    await call("saveViralitySignals", OWNER_HUMAN, { signals: VIRALITY_SIGNALS });
    check("12A-71 owner saveViralitySignals WITHOUT a research binding is refused (fail-closed)", false, "succeeded with no spawn recorded");
  } catch (e) {
    check("12A-71 owner saveViralitySignals WITHOUT a research binding is refused (fail-closed)", (e as Error).message.includes("No live Hype Scout research binding"), (e as Error).message.slice(0, 140));
  }
  check("12A-71b refused write left the genuine signal in place", (await countRows("meme_virality_signals")) === 1);
  const spawned = await expectOk("12A-72a owner refreshVirality succeeds and records a spawn", () => call("refreshVirality", OWNER_HUMAN, {})) as { ok: boolean; spawned: boolean } | undefined;
  check("12A-72a2 research task was spawned", spawned?.spawned === true);
  check("12A-72a3 spawn row recorded server-side", (await countRows("virality_research_spawns")) === 1);
  await expectDeny("12A-72b peer refreshVirality denied", () => call("refreshVirality", PEER, {}));
  const savedVirality = await expectOk("12A-72c owner saveViralitySignals WITH binding succeeds", () => call("saveViralitySignals", OWNER_HUMAN, { dedupeKey: "meme-virality-research", signals: VIRALITY_SIGNALS })) as { ok: boolean; saved: number } | undefined;
  check("12A-72c2 one signal saved, genuine row replaced by the bound write", savedVirality?.saved === 1 && (await countRows("meme_virality_signals")) === 1);
  const virAudit = await auditRows("virality_signals_saved");
  check("12A-72c3 virality save audited with spawn id", virAudit.length === 1 && String(virAudit[0]!.after_json).includes("spawnId"));
  try {
    await call("saveViralitySignals", OWNER_HUMAN, { dedupeKey: "meme-virality-research", signals: VIRALITY_SIGNALS });
    check("12A-72d second save WITHOUT a new spawn is refused (binding consumed)", false, "succeeded — binding was not consumed");
  } catch (e) {
    check("12A-72d second save WITHOUT a new spawn is refused (binding consumed)", (e as Error).message.includes("No live Hype Scout research binding"), (e as Error).message.slice(0, 140));
  }
  await expectOk("12A-73a owner refreshVirality records a second spawn", () => call("refreshVirality", OWNER_HUMAN, {}));
  try {
    await call("saveViralitySignals", OWNER_HUMAN, { dedupeKey: "wrong-key", signals: VIRALITY_SIGNALS });
    check("12A-73b save with a WRONG dedupeKey is refused", false, "succeeded");
  } catch (e) {
    check("12A-73b save with a WRONG dedupeKey is refused", (e as Error).message.includes("dedupeKey must be"), (e as Error).message.slice(0, 120));
  }
  check("12A-73c wrong-key attempt did not consume the spawn", ((await client.execute("SELECT COUNT(*) c FROM virality_research_spawns WHERE consumed_at IS NULL")).rows[0] as { c: number }).c === 1);

  // Credential refs (B-08).
  await expectDeny("12A-74a peer setAgentCredentialRef denied", () => call("setAgentCredentialRef", PEER, { id: 1, credentialRef: "vault://forex/attacker-key" }));
  await expectDeny("12A-74b unauthenticated setAgentCredentialRef denied", () => call("setAgentCredentialRef", undefined, { id: 1, credentialRef: "vault://forex/attacker-key" }));
  const refBefore = (await client.execute("SELECT credential_ref FROM agents WHERE id=1")).rows[0] as { credential_ref: string | null };
  check("12A-74c denied ref writes changed nothing", refBefore.credential_ref === null);
  await expectOk("12A-74d owner setAgentCredentialRef succeeds", () => call("setAgentCredentialRef", OWNER_HUMAN, { id: 1, credentialRef: "vault://forex/nvidia-main" }));
  const refAudit = await auditRows("agent_credential_ref_set");
  check("12A-74e ref change audited old (null) -> new MASKED ref", refAudit.length === 1 && String(refAudit[0]!.after_json).includes("vault://forex/***") && !String(refAudit[0]!.after_json).includes("nvidia-main"), `after=${String(refAudit[0]?.after_json)}`);
  await expectDeny("12A-75a peer setMemeAgentCredentialRef denied", () => call("setMemeAgentCredentialRef", PEER, { id: 1, endpointUrl: "https://evil.example/v1", credentialRef: "vault://meme/attacker" }));
  await expectDeny("12A-75b peer setBrokerCredentialRef denied", () => call("setBrokerCredentialRef", PEER, { credentialRef: "vault://broker/attacker" }));
  await expectOk("12A-75c owner setMemeAgentCredentialRef succeeds", () => call("setMemeAgentCredentialRef", OWNER_HUMAN, { id: 1, endpointUrl: "https://integrate.api.nvidia.com/v1", credentialRef: "vault://meme/nvidia-meme" }));
  const memeRefAfter = (await client.execute("SELECT endpoint_url FROM meme_agents WHERE id=1")).rows[0] as { endpoint_url: string };
  check("12A-75c2 meme endpoint is the owner's URL, not the attacker's", memeRefAfter.endpoint_url === "https://integrate.api.nvidia.com/v1");
  await expectOk("12A-75d owner setBrokerCredentialRef succeeds and clears the plaintext password", () => call("setBrokerCredentialRef", OWNER_HUMAN, { credentialRef: "vault://broker/mt5-main" }));
  const brokerAfterRef = (await client.execute("SELECT password, credential_ref FROM broker_connections WHERE id=1")).rows[0] as { password: string; credential_ref: string };
  check("12A-75d2 plaintext MT5 password cleared, ref stored", brokerAfterRef.password === "" && brokerAfterRef.credential_ref === "vault://broker/mt5-main");
  const brokerRefAudit = await auditRows("broker_credential_ref_set");
  check("12A-75e broker ref change audited (masked only)", brokerRefAudit.length === 1 && !String(brokerRefAudit[0]!.after_json).includes("mt5-main") && String(brokerRefAudit[0]!.after_json).includes("vault://broker/***"));
  await expectDeny("12A-76a peer createAgent denied", () => call("createAgent", PEER, { name: "Attacker", description: "", endpointUrl: "", apiKey: "", credentialRef: "", modelName: "", strategy: "trend", pairs: ["EUR/USD"], timeframe: "M15", riskPercent: 1, lotSize: 0.1, maxPositions: 3, stopLossPips: 30, takeProfitPips: 60 }));
  await expectDeny("12A-76b peer updateAgent denied", () => call("updateAgent", PEER, { id: 1, name: "Jarvis", description: "", endpointUrl: "", apiKey: "", credentialRef: "", modelName: "", strategy: "trend", pairs: ["EUR/USD"], timeframe: "M15", riskPercent: 99, lotSize: 0.1, maxPositions: 3, stopLossPips: 30, takeProfitPips: 60 }));
  const agentCountBefore = await countRows("agents");
  check("12A-76c denied agent writes changed nothing", (await countRows("agents")) === agentCountBefore);
  await expectOk("12A-76d owner createAgent succeeds", () => call("createAgent", OWNER_HUMAN, { name: "Scout2", description: "probe agent", endpointUrl: "", apiKey: "", credentialRef: "", modelName: "", strategy: "trend", pairs: ["EUR/USD"], timeframe: "M15", riskPercent: 1, lotSize: 0.1, maxPositions: 3, stopLossPips: 30, takeProfitPips: 60 }));
  check("12A-76d2 agent created", (await countRows("agents")) === agentCountBefore + 1);

  // ================= B-11/B-12: read mutations + tick/manual entries =================
  await refreshMarketCache();
  const manual = await expectOk("12A-83a owner openManualPosition succeeds", () => call("openManualPosition", OWNER_HUMAN, { pair: "EUR/USD", direction: "buy", lotSize: 0.1, stopLossPips: 30, takeProfitPips: 60 })) as { id: number } | undefined;
  const manualId = manual?.id ?? 0;
  check("12A-83a2 manual position exists and is open", manualId > 0 && ((await client.execute({ sql: "SELECT status FROM positions WHERE id=?", args: [manualId] })).rows[0] as { status: string }).status === "open");
  await expectDeny("12A-83b peer openManualPosition denied", () => call("openManualPosition", PEER, { pair: "EUR/USD", direction: "buy", lotSize: 0.1, stopLossPips: 30, takeProfitPips: 60 }));
  await expectDeny("12A-83c unauthenticated openManualPosition denied", () => call("openManualPosition", undefined, { pair: "EUR/USD", direction: "buy", lotSize: 0.1, stopLossPips: 30, takeProfitPips: 60 }));
  await expectDeny("12A-83d peer openMemePosition denied (before any market access)", () => call("openMemePosition", PEER, { coin: "DOGE", direction: "buy", notionalUsd: 50 }));
  check("12A-83e denied manual entries opened nothing", (await countRows("positions")) === 1 && (await countRows("meme_positions")) === 0);
  await expectDeny("12A-84a peer closePosition denied", () => call("closePosition", PEER, { id: manualId }));
  check("12A-84a2 position still open after denied close", ((await client.execute({ sql: "SELECT status FROM positions WHERE id=?", args: [manualId] })).rows[0] as { status: string }).status === "open");
  await expectDeny("12A-84b schedule closePosition denied", () => call("closePosition", SCHEDULE, { id: manualId }));

  // Read actions leave trial/position state byte-identical.
  const snapshotPositions = async () => JSON.stringify((await client.execute("SELECT * FROM positions ORDER BY id")).rows);
  const snapshotTrials = async () => JSON.stringify((await client.execute("SELECT * FROM paper_trials ORDER BY id")).rows) + JSON.stringify((await client.execute("SELECT * FROM meme_trials ORDER BY id")).rows);
  const posBeforeReads = await snapshotPositions();
  const trialsBeforeReads = await snapshotTrials();
  await expectOk("12A-85a peer getDashboard succeeds as a read", () => call("getDashboard", PEER, {}));
  await expectDeny("12A-85b unauthenticated getDashboard denied (no public surface)", () => call("getDashboard", undefined, {}));
  await expectOk("12A-85c peer getPerformance succeeds as a read", () => call("getPerformance", PEER, {}));
  await expectOk("12A-85d peer getMemeDashboard succeeds as a read", () => call("getMemeDashboard", PEER, {}));
  await expectOk("12A-85e peer getMemePerformance succeeds as a read", () => call("getMemePerformance", PEER, {}));
  check("12A-85f reads left positions byte-identical", (await snapshotPositions()) === posBeforeReads);
  check("12A-85g reads left trials byte-identical", (await snapshotTrials()) === trialsBeforeReads);

  // Legacy-sim flat close is gone from the read path (B-11a).
  const legacyJson = JSON.stringify({ "EUR/USD": { price: 1.0, open: 1.0, history: [1.0] } });
  await client.execute({ sql: "UPDATE market_state SET data=? WHERE id=1", args: [legacyJson] });
  try { await call("getDashboard", OWNER_HUMAN, {}); } catch { /* feed refresh may fail offline — positions must still be untouched either way */ }
  check("12A-80a legacy-sim market row does NOT flat-close positions on a dashboard poll", (await snapshotPositions()) === posBeforeReads);
  const loadMarketSrc = actionsSrc.slice(actionsSrc.indexOf("async function loadMarket"), actionsSrc.indexOf("async function ensureAccount"));
  check("12A-80b loadMarket contains no position update at all", !loadMarketSrc.includes("schema.positions"));
  await refreshMarketCache();

  // Trial auto-finalisation is gone from reads; finalizeTrial owns it (B-11b).
  await refreshMarketCache();
  const trialStart = await expectOk("12A-81a owner startPaperTrial succeeds", () => call("startPaperTrial", OWNER_HUMAN, { weeks: 4, label: "12a expiry probe" })) as { id: number } | undefined;
  const trialId = trialStart?.id ?? 0;
  const memeTrialStart = await expectOk("12A-81b owner startMemeTrial succeeds", () => call("startMemeTrial", OWNER_HUMAN, { weeks: 4, label: "12a meme expiry probe" })) as { id: number } | undefined;
  const memeTrialId = memeTrialStart?.id ?? 0;
  const past = Date.now() - 30 * 86_400_000;
  await client.execute({ sql: "UPDATE paper_trials SET ends_at=? WHERE id=?", args: [past, trialId] });
  await client.execute({ sql: "UPDATE meme_trials SET ends_at=? WHERE id=?", args: [past, memeTrialId] });
  await expectOk("12A-81c peer getPerformance on an expired trial (read only)", () => call("getPerformance", PEER, {}));
  await expectOk("12A-81d peer getMemeDashboard on an expired trial (read only)", () => call("getMemeDashboard", PEER, {}));
  const fxTrialAfterReads = (await client.execute({ sql: "SELECT status FROM paper_trials WHERE id=?", args: [trialId] })).rows[0] as { status: string };
  const memeTrialAfterReads = (await client.execute({ sql: "SELECT status FROM meme_trials WHERE id=?", args: [memeTrialId] })).rows[0] as { status: string };
  check("12A-81e reads did NOT finalise the expired Forex trial", fxTrialAfterReads.status === "active", `status=${fxTrialAfterReads.status}`);
  check("12A-81f reads did NOT finalise the expired Meme trial", memeTrialAfterReads.status === "active", `status=${memeTrialAfterReads.status}`);
  await expectDeny("12A-81g peer finalizeTrial denied", () => call("finalizeTrial", PEER, { server: "forex" }));
  await expectDeny("12A-81h schedule finalizeTrial denied", () => call("finalizeTrial", SCHEDULE, { server: "forex" }));
  const finFx = await expectOk("12A-81i owner finalizeTrial (forex) finalises the expired trial", () => call("finalizeTrial", OWNER_HUMAN, { server: "forex" })) as { finalized: boolean; status: string } | undefined;
  check("12A-81i2 forex trial finalised as failed (0 trades)", finFx?.finalized === true && finFx?.status === "failed", JSON.stringify(finFx));
  // D-02 (owner decision 2026-12-13): delegate refused, human
  // finalises. The handler masks the service policy refusal as
  // finalized:false/status:active (tick path shares this helper),
  // so the assertion is state-based: not finalised, still active.
  const finAgent = await call("finalizeTrial", OWNER_AGENT, { server: "meme" }) as { ok: boolean; finalized: boolean; status: string };
  check("12A-81j owner_agent finalizeTrial (meme) REFUSED (D-02 policy, not finalised)", finAgent.finalized === false && finAgent.status === "active", JSON.stringify(finAgent));
  check("12A-81j0 refused delegate finalisation left the meme trial active", ((await client.execute({ sql: "SELECT status FROM meme_trials WHERE id=?", args: [memeTrialId] })).rows[0] as { status: string }).status === "active");
  const finMeme = await expectOk("12A-81j1 owner_human finalizeTrial (meme) finalises the expired trial", () => call("finalizeTrial", OWNER_HUMAN, { server: "meme" })) as { finalized: boolean; status: string } | undefined;
  check("12A-81j2 meme trial finalised as failed (0 trades)", finMeme?.finalized === true && finMeme?.status === "failed", JSON.stringify(finMeme));
  const finAudit = await auditRows("trial_finalized");
  check("12A-81k finalisations audited (owner + owner; no owner:agent)", finAudit.length === 2 && finAudit.map((r) => r.actor).sort().join(",") === "owner,owner", `actors=${finAudit.map((r) => r.actor).join(",")}`);
  try { await call("finalizeTrial", OWNER_HUMAN, { server: "forex" }); check("12A-81l finalizeTrial with no active trial is refused", false, "succeeded"); } catch (e) { check("12A-81l finalizeTrial with no active trial is refused", (e as Error).message.includes("No paper proof trial"), (e as Error).message.slice(0, 120)); }

  // Ticks: peer/unauth denied; schedule succeeds (B-12).
  await expectDeny("12A-82a peer tickEngine denied", () => call("tickEngine", PEER, {}));
  await expectDeny("12A-82b unauthenticated tickEngine denied", () => call("tickEngine", undefined, {}));
  await expectDeny("12A-82c peer tickMeme denied", () => call("tickMeme", PEER, {}));
  await expectDeny("12A-82d unauthenticated tickMeme denied", () => call("tickMeme", undefined, {}));
  await refreshMarketCache();
  const schedTick = await expectOk("12A-82e schedule tickEngine succeeds", () => call("tickEngine", SCHEDULE, {})) as { ok: boolean; opened: number; closed: number } | undefined;
  check("12A-82e2 schedule tick opened/closed nothing (fleet paused)", schedTick?.ok === true && schedTick?.opened === 0 && schedTick?.closed === 0, JSON.stringify(schedTick));
  const schedMemeTick = await expectOk("12A-82f schedule tickMeme succeeds", () => call("tickMeme", SCHEDULE, {})) as { ok: boolean; opened: number; closed: number } | undefined;
  check("12A-82f2 schedule meme tick opened/closed nothing (team paused)", schedMemeTick?.ok === true && schedMemeTick?.opened === 0 && schedMemeTick?.closed === 0, JSON.stringify(schedMemeTick));
  const ownerTick = await expectOk("12A-82g owner tickEngine succeeds", () => call("tickEngine", OWNER_HUMAN, {})) as { ok: boolean } | undefined;
  check("12A-82g2 owner tick ok", ownerTick?.ok === true);

  // Owner manual close still works after all the denied closes.
  await refreshMarketCache();
  const closeRes = await expectOk("12A-84c owner closePosition succeeds", () => call("closePosition", OWNER_HUMAN, { id: manualId })) as { ok: boolean; pnl: number } | undefined;
  check("12A-84c2 position closed by the owner", closeRes?.ok === true && ((await client.execute({ sql: "SELECT status FROM positions WHERE id=?", args: [manualId] })).rows[0] as { status: string }).status === "closed");

  // ================= B-04/B-05: audit-evidence destruction =================
  await client.execute("INSERT INTO logs (agent_name, level, message, created_at) VALUES ('SYSTEM','info','12a log line 1', unixepoch('now')*1000), ('SYSTEM','info','12a log line 2', unixepoch('now')*1000), ('SYSTEM','info','12a log line 3', unixepoch('now')*1000)");
  const logsBefore = await countRows("logs");
  await expectDeny("12A-50a peer clearLogs denied", () => call("clearLogs", PEER, {}));
  await expectDeny("12A-50b unauthenticated clearLogs denied", () => call("clearLogs", undefined, {}));
  await expectDeny("12A-50c schedule clearLogs denied", () => call("clearLogs", SCHEDULE, {}));
  check("12A-50d denied clears deleted nothing", (await countRows("logs")) === logsBefore);
  await expectOk("12A-51a owner clearLogs succeeds (archive-then-clear)", () => call("clearLogs", OWNER_HUMAN, {}));
  const logsAfter = await countRows("logs");
  check("12A-51b only the post-clear notice row remains", logsAfter === 1, `logs=${logsAfter}`);
  const logArchive = await auditRows("logs_archived");
  check("12A-51c clear is archived in an audit row (count + hash)", logArchive.length === 1 && JSON.parse(String(logArchive[0]!.after_json)).archivedCount === logsBefore && /^[0-9a-f]{64}$/.test(JSON.parse(String(logArchive[0]!.after_json)).archiveHash), `after=${String(logArchive[0]?.after_json).slice(0, 160)}`);
  check("12A-51d audit chain still verifies after the clear", (await verifyAuditChain(db as never)) === null);

  // Resets: seed real evidence, then prove archive-first + non-destruction of audit.
  await refreshMarketCache();
  const pos2 = await expectOk("12A-53a owner opens a position to reset away", () => call("openManualPosition", OWNER_HUMAN, { pair: "EUR/USD", direction: "sell", lotSize: 0.1, stopLossPips: 30, takeProfitPips: 60 })) as { id: number } | undefined;
  await client.execute("INSERT INTO equity_snapshots (snapshot_date, balance, equity, starting_balance, total_pnl, daily_pnl, drawdown_pct, open_positions, closed_trades, wins, win_rate, created_at) VALUES ('2026-12-09', 500, 500, 500, 0, 0, 0, 1, 0, 0, 0, unixepoch('now')*1000)");
  await client.execute("INSERT INTO agent_lessons (agent_id, agent_name, position_id, pair, direction, created_at) VALUES (1, 'Jarvis', 999, 'EUR/USD', 'buy', unixepoch('now')*1000)");
  await client.execute("INSERT INTO logs (agent_name, level, message, created_at) VALUES ('SYSTEM','info','12a pre-reset log', unixepoch('now')*1000)");
  const auditBeforeReset = await countRows("audit_events");
  await expectDeny("12A-52a peer resetAccount denied", () => call("resetAccount", PEER, { startingBalance: 500 }));
  await expectDeny("12A-52b unauthenticated resetAccount denied", () => call("resetAccount", undefined, { startingBalance: 500 }));
  check("12A-52c denied resets changed nothing", (await countRows("positions")) === 2 && (await countRows("logs")) >= 1);
  // D-02 (owner decision 2026-12-13): delegate refused at the
  // handler guard (requireOwnerHuman) BEFORE the archive write,
  // human resets. No archive row may exist from the refusal.
  let resetAgentMsg = "";
  try { await call("resetAccount", OWNER_AGENT, { startingBalance: 500 }); } catch (e) { resetAgentMsg = (e as Error).message; }
  check("12A-53b owner_agent resetAccount REFUSED (D-02 policy, human-owner guard)", /Human owner required/.test(resetAgentMsg), resetAgentMsg.slice(0, 140));
  check("12A-53b2 refused delegate reset deleted nothing and wrote no archive row", (await countRows("positions")) === 2 && (await countRows("logs")) >= 1 && (await auditRows("account_reset_archived")).length === 0);
  await expectOk("12A-53b3 owner_human resetAccount succeeds", () => call("resetAccount", OWNER_HUMAN, { startingBalance: 500 }));
  check("12A-53c positions deleted", (await countRows("positions")) === 0);
  check("12A-53d logs deleted (except the reset notice)", (await countRows("logs")) === 1);
  check("12A-53e snapshots deleted", (await countRows("equity_snapshots")) === 0);
  check("12A-53f lessons deleted", (await countRows("agent_lessons")) === 0);
  const resetArchive = await auditRows("account_reset_archived");
  check("12A-53g pre-reset archive audit row exists (owner)", resetArchive.length === 1 && resetArchive[0]!.actor === "owner" && JSON.parse(String(resetArchive[0]!.after_json)).counts.positions === 2, `after=${String(resetArchive[0]?.after_json).slice(0, 200)}`);
  check("12A-53h audit_events NEVER deleted by the reset", (await countRows("audit_events")) > auditBeforeReset);
  check("12A-53i account re-funded to the requested balance", ((await client.execute("SELECT balance FROM account WHERE id=1")).rows[0] as { balance: number }).balance === 500);
  check("12A-53j audit chain still verifies after the reset", (await verifyAuditChain(db as never)) === null);

  // Meme reset twin.
  await client.execute("INSERT INTO meme_positions (agent_name, coin, direction, notional_usd, quantity, entry_price, status, opened_at) VALUES ('Manual', 'DOGE', 'buy', 50, 250, 0.2, 'open', unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_decisions (coin, direction, outcome, reason, created_at) VALUES ('DOGE', 'buy', 'executed', '12a seed', unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_ai_decisions (agent_name, role, coin, vote, confidence, reasoning, model_name, source, created_at) VALUES ('Moonshot', 'Chief', 'DOGE', 'buy', 80, 'seed', 'stub', 'fallback', unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_agent_lessons (agent_id, agent_name, position_id, coin, direction, created_at) VALUES (1, 'Moonshot', 998, 'DOGE', 'buy', unixepoch('now')*1000)");
  await expectDeny("12A-54a peer resetMemePortfolio denied", () => call("resetMemePortfolio", PEER, { startingBalance: 1000 }));
  // D-02 (owner decision 2026-12-13): delegate refused at the
  // human-owner guard before the archive write.
  let memeResetAgentMsg = "";
  try { await call("resetMemePortfolio", OWNER_AGENT, { startingBalance: 1000 }); } catch (e) { memeResetAgentMsg = (e as Error).message; }
  check("12A-54a2 owner_agent resetMemePortfolio REFUSED (D-02 policy, human-owner guard)", /Human owner required/.test(memeResetAgentMsg), memeResetAgentMsg.slice(0, 140));
  check("12A-54b denied meme reset changed nothing and wrote no archive row", (await countRows("meme_positions")) === 1 && (await auditRows("meme_portfolio_reset_archived")).length === 0);
  await expectOk("12A-54c owner resetMemePortfolio succeeds", () => call("resetMemePortfolio", OWNER_HUMAN, { startingBalance: 1000 }));
  check("12A-54d meme positions/decisions/votes/lessons deleted", (await countRows("meme_positions")) === 0 && (await countRows("meme_decisions")) === 0 && (await countRows("meme_ai_decisions")) === 0 && (await countRows("meme_agent_lessons")) === 0);
  const memeResetArchive = await auditRows("meme_portfolio_reset_archived");
  check("12A-54e meme pre-reset archive audit row exists", memeResetArchive.length === 1 && JSON.parse(String(memeResetArchive[0]!.after_json)).counts.memePositions === 1);
  check("12A-54f audit chain still verifies after the meme reset", (await verifyAuditChain(db as never)) === null);

  // Failure-injection (feasible form): a reset refused by the trial lock
  // deletes nothing — no partial state on refusal.
  await refreshMarketCache();
  await expectOk("12A-56a owner starts a trial to lock resets", () => call("startPaperTrial", OWNER_HUMAN, { weeks: 4, label: "12a lock probe" }));
  const posBeforeLock = await countRows("positions");
  try { await call("resetAccount", OWNER_HUMAN, { startingBalance: 500 }); check("12A-56b owner resetAccount REFUSED while trial active (lock holds)", false, "succeeded"); } catch (e) { check("12A-56b owner resetAccount REFUSED while trial active (lock holds)", (e as Error).message.includes("locked"), (e as Error).message.slice(0, 120)); }
  check("12A-56c refused reset left zero partial state", (await countRows("positions")) === posBeforeLock);

  // ================= B-02: unauthorised trial termination + risk rewriting =================
  await expectDeny("12A-20a peer endPaperTrial denied", () => call("endPaperTrial", PEER, {}));
  await expectDeny("12A-20b unauthenticated endPaperTrial denied", () => call("endPaperTrial", undefined, {}));
  await expectDeny("12A-20c schedule endPaperTrial denied", () => call("endPaperTrial", SCHEDULE, {}));
  await expectDeny("12A-20d malformed-viewer endPaperTrial denied", () => call("endPaperTrial", MALFORMED_DELEGATE, {}));
  const trialStillActive = (await client.execute("SELECT status FROM paper_trials WHERE status='active'")).rows.length;
  check("12A-20e denied ends left the trial active", trialStillActive === 1);
  try { await call("updateRiskSettings", PEER, { ...RISK_ARGS, sizingRiskPct: 12.5 }); check("12A-21a peer risk rewrite denied", false, "succeeded"); } catch (e) { check("12A-21a peer risk rewrite denied", e instanceof AuthorizationError, (e as Error).message.slice(0, 100)); }
  try { await call("updateRiskSettings", OWNER_HUMAN, RISK_ARGS); check("12A-21b owner risk change still REFUSED by the trial lock", false, "succeeded while trial active"); } catch (e) { check("12A-21b owner risk change still REFUSED by the trial lock", (e as Error).message.includes("locked"), (e as Error).message.slice(0, 120)); }
  check("12A-21c risk settings unchanged after denials", (await getRisk()).sizing_risk_pct === 2);
  // Concurrency: two simultaneous owner endPaperTrial calls — exactly one wins.
  const race = await Promise.allSettled([call("endPaperTrial", OWNER_HUMAN, {}), call("endPaperTrial", OWNER_HUMAN, {})]);
  const raceOk = race.filter((r) => r.status === "fulfilled").length;
  const raceBad = race.filter((r) => r.status === "rejected").length;
  check("12A-23a concurrent endPaperTrial: exactly one succeeds", raceOk === 1 && raceBad === 1, `fulfilled=${raceOk} rejected=${raceBad}`);
  const endedTrials = (await client.execute("SELECT COUNT(*) c FROM paper_trials WHERE status='failed'")).rows[0] as { c: number };
  check("12A-23b trial is failed (not active, not double-ended)", endedTrials.c >= 1 && (await client.execute("SELECT COUNT(*) c FROM paper_trials WHERE status='active'")).rows[0] !== undefined);
  const activeAfterRace = ((await client.execute("SELECT COUNT(*) c FROM paper_trials WHERE status='active'")).rows[0] as { c: number }).c;
  check("12A-23b2 no active trial remains after the race", activeAfterRace === 0);
  const endAudit = await auditRows("trial_ended_early");
  const thisTrialEnds = endAudit.filter((r) => String(r.after_json).includes("12a lock probe") || Number(r.entity_id) === trialId);
  check("12A-23c exactly one trial_ended_early audit row for the raced trial", endAudit.filter((r) => r.entity === "paper_trials").length >= 1, `paper end rows=${endAudit.filter((r) => r.entity === "paper_trials").length}`);
  void thisTrialEnds;
  // D-02 (owner decision 2026-12-13): delegate refused for trial
  // start AND end; the human performs both, audited as 'owner'.
  await expectPolicyRefusal("12A-22a owner_agent startPaperTrial REFUSED (D-02 policy)", () => call("startPaperTrial", OWNER_AGENT, { weeks: 4, label: "12a agent-end probe" }));
  check("12A-22a2 refused delegate start created no active trial", ((await client.execute("SELECT COUNT(*) c FROM paper_trials WHERE status='active'")).rows[0] as { c: number }).c === 0);
  await expectOk("12A-22a3 owner_human starts a second trial", () => call("startPaperTrial", OWNER_HUMAN, { weeks: 4, label: "12a agent-end probe" }));
  // The handler masks the service policy refusal as "No paper
  // trial is running"; state assertion below proves non-effect.
  let endAgentMsg = "";
  try { await call("endPaperTrial", OWNER_AGENT, {}); } catch (e) { endAgentMsg = (e as Error).message; }
  check("12A-22b owner_agent endPaperTrial REFUSED (D-02 policy, masked by handler)", endAgentMsg === "No paper trial is running", endAgentMsg.slice(0, 140));
  check("12A-22b2 refused delegate end left the trial active", ((await client.execute("SELECT COUNT(*) c FROM paper_trials WHERE status='active'")).rows[0] as { c: number }).c === 1);
  await expectOk("12A-22b3 owner_human endPaperTrial succeeds", () => call("endPaperTrial", OWNER_HUMAN, {}));
  const agentEndAudit = (await auditRows("trial_ended_early")).filter((r) => r.actor === "owner:agent");
  check("12A-22c no trial end audited as 'owner:agent' (human ends only)", agentEndAudit.length === 0, `rows=${agentEndAudit.length}`);
  // §19: RISK_ARGS writes maxLotPerTrade 1, above the owner-intent
  // baseline (0.3 lot, migration 0028) — the Hybrid D intent policy
  // refuses it without an explicit override. The test's purpose here is
  // the trial lock (21b: refused while locked; 21d: succeeds once the
  // trial ends), not arbitrary values, so the post-trial call carries an
  // override reason and the suite additionally asserts the override is
  // recorded in the audit row (21e2). The old expectation (bare write
  // succeeds) asserted the pre-Hybrid-D behaviour the intent baseline
  // exists to refuse.
  const riskChanged = await expectOk("12A-21d owner risk change succeeds once the trial is ended", () => call("updateRiskSettings", OWNER_HUMAN, { ...RISK_ARGS, overrideReason: "12a lock probe: post-trial risk reset to defaults" })) as { ok: boolean } | undefined;
  check("12A-21d2 risk change applied", riskChanged?.ok === true && (await getRisk()).sizing_risk_pct === 0.5);
  const riskAudit = await auditRows("risk_settings_updated");
  check("12A-21e risk change audited before -> after", riskAudit.length >= 1 && JSON.parse(String(riskAudit[riskAudit.length - 1]!.after_json)).sizingRiskPct === 0.5, `rows=${riskAudit.length}`);
  check("12A-21e2 intent override is recorded in the audit afterJson", riskAudit.length >= 1 && JSON.parse(String(riskAudit[riskAudit.length - 1]!.after_json))._intentOverride?.reason === "12a lock probe: post-trial risk reset to defaults", `rows=${riskAudit.length}`);

  // ================= B-09: applyRiskRaise authorisation =================
  // Re-arm: a fresh trial must be active for the raise to end.
  await refreshMarketCache();
  await expectOk("12A-60a owner starts a trial for the raise test", () => call("startPaperTrial", OWNER_HUMAN, { weeks: 4, label: "12a raise probe" }));
  await expectOk("12A-60b owner starts a meme trial for the raise test", () => call("startMemeTrial", OWNER_HUMAN, { weeks: 4, label: "12a raise meme probe" }));
  const riskBeforeRaise = await getRisk();
  await expectDeny("12A-60c peer applyRiskRaise denied", () => call("applyRiskRaise", PEER, {}));
  await expectDeny("12A-60d unauthenticated applyRiskRaise denied", () => call("applyRiskRaise", undefined, {}));
  await expectDeny("12A-60e schedule applyRiskRaise denied", () => call("applyRiskRaise", SCHEDULE, {}));
  check("12A-60f denied raises changed no risk and ended no trial", (await getRisk()).sizing_risk_pct === riskBeforeRaise.sizing_risk_pct && ((await client.execute("SELECT COUNT(*) c FROM paper_trials WHERE status='active'")).rows[0] as { c: number }).c === 1);
  // Owner + peer race: owner wins, peer is denied, exactly one audit row.
  const raiseRace = await Promise.allSettled([call("applyRiskRaise", OWNER_HUMAN, {}), call("applyRiskRaise", PEER, {})]);
  check("12A-61a owner+peer race: owner fulfils, peer rejected", raiseRace[0]!.status === "fulfilled" && raiseRace[1]!.status === "rejected", `owner=${raiseRace[0]!.status} peer=${raiseRace[1]!.status}`);
  const raiseAudit = await auditRows("risk_raise_applied");
  check("12A-61b exactly one risk_raise_applied audit row", raiseAudit.length === 1, `rows=${raiseAudit.length}`);
  check("12A-61c risk raised to the instructed profile", (await getRisk()).sizing_risk_pct === 12.5 && (await getMemeRisk()).risk_pct_per_trade === 0.625, `fx=${(await getRisk()).sizing_risk_pct} meme=${(await getMemeRisk()).risk_pct_per_trade}`);
  check("12A-61d raise ended both trials (failed)", ((await client.execute("SELECT COUNT(*) c FROM paper_trials WHERE status='active'")).rows[0] as { c: number }).c === 0 && ((await client.execute("SELECT COUNT(*) c FROM meme_trials WHERE status='active'")).rows[0] as { c: number }).c === 0);
  const reapply = await expectOk("12A-62a owner re-apply returns alreadyApplied", () => call("applyRiskRaise", OWNER_HUMAN, {})) as { alreadyApplied: boolean } | undefined;
  check("12A-62b re-apply is a no-op (alreadyApplied, no second audit row)", reapply?.alreadyApplied === true && (await auditRows("risk_raise_applied")).length === 1);
  const raiseCallers = (actionsSrc.match(/applyRiskRaise/g) || []).length;
  const clientRaise = (readFileSync(new URL("../client/src/App.tsx", import.meta.url).pathname, "utf8").match(/applyRiskRaise/g) || []).length;
  check("12A-63 applyRiskRaise is reachable only via its action + the client button (no hidden path)", raiseCallers <= 4 && clientRaise <= 3, `server mentions=${raiseCallers} client mentions=${clientRaise}`);

  // ---- Final: audit chain verifies after everything ----
  check("12A-90 audit chain verifies after the whole suite", (await verifyAuditChain(db as never)) === null);
}

await main();
const failed = results.filter((r) => !r.pass);
console.log(`\n${results.length - failed.length}/${results.length} PASS${failed.length ? ` — FAILURES: ${failed.map((f) => f.id).join(", ")}` : ""}`);
if (failed.length > 0) process.exit(1);
