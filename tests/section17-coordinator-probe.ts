/**
 * Section 17 COORDINATOR independent reproduction probe (not a worker suite).
 * Runs ONLY against fresh disposable temp libsql DBs built from drizzle/
 * migrations 0001-0027. Never touches production. Run from the repo copy root:
 *   bun tests/section17-coordinator-probe.ts
 *
 * P16-C1: reproduce the §16 bridge exploit on the MERGED tree with the
 * coordinator's own parameters — peer viewer + bare v1.11 bridge key
 * attempting bridgeSync with balance 424242 (the §16 proof value), plus
 * peer + signed envelope, unauthenticated + bare key, and a positive
 * control (no viewer + signed envelope). The exploit must be blocked in
 * every viewer-present / unsigned case; the signed device control must
 * apply.
 * P16-C2: reproduce the tick-outage behaviour — corrupt the armed anchor
 * store, then a protective kill-switch engage must succeed via the
 * emergency outbox (no audit row), while a risk-increasing manual entry
 * must be refused before any write.
 * Bun 1.4.4 (installed); no 1.3.10 claim.
 */
import { createClient, type Client } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { buildBridgeAuth } from "../server/src/bridgeAuth";
import { FileAuditAnchorStore } from "../server/src/auditAnchor";
import { setAuditAnchorGate, setIntegrityAnchorStore } from "../server/src/execution";
import { setSecurityConfig, resetSecurityConfig } from "../server/src/securityMode";
import { resetStartupAnchorVerification, resetTickStartupAudit, resetStartupRecovery } from "../server/src/execution";

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
async function freshDb(tag: string) {
  const path = `/tmp/section17-coordinator-probe-${tag}.db`;
  rmSync(path, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  for (const f of MIG_FILES) {
    const sqlText = readFileSync(MIG_DIR + f, "utf8");
    const stmts = sqlText.split("--> statement-breakpoint").map((s) => s.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
    for (const s of stmts) await client.execute(s);
  }
  return { path, client, db };
}
type Db = ReturnType<typeof drizzle>;
const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const PEER = { source: "peer", museId: "peer-9", role: "view", isOwner: false };
const ctxFor = (db: Db, viewer: unknown) => ({ db: () => db as never, invalidateQueries: () => {}, viewer }) as never;
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);
const q = async (client: Client, text: string, args: unknown[] = []) =>
  (await client.execute({ sql: text, args: args as never[] })).rows as Record<string, unknown>[];

async function main() {
  // ---------- P16-C1: bridge exploit ----------
  {
    const { client, db } = await freshDb("bridge");
    await client.execute("INSERT INTO account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 500, 500, 500, 500, unixepoch('now')*1000)");
    await client.execute("INSERT INTO meme_account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 1000, 1000, 1000, 1000, unixepoch('now')*1000)");
    const saved = await call(db, "saveBrokerConnection", OWNER_HUMAN, { plan: "stellar_2step", accountSize: 15000, server: "FundedNext-Demo", login: "555001", password: "pw", eaAddonConfirmed: true, safeRiskPct: 1, dailyGuardPct: 4, maxDrawdownGuardPct: 8, maxLotPerTrade: 0.5 }) as Record<string, unknown>;
    check("P16-C1a-save-no-key", !("bridgeKey" in saved) && saved.bridgeKeySet === true, `save keys=${Object.keys(saved).join(",")}`);
    const revealed = await call(db, "revealBridgeKey", OWNER_HUMAN, {}) as { bridgeKey: string };
    const KEY = revealed.bridgeKey;
    check("P16-C1b-reveal-48", KEY.length === 48, `revealed len=${KEY.length}`);
    const snap = async () => (await q(client, "SELECT live_balance b FROM broker_connections WHERE id=1"))[0]?.b ?? null;
    const before = await snap();
    // Attempt 1: peer + bare v1.11 key, balance 424242 (the §16 proof value).
    let err1 = "";
    try { await call(db, "bridgeSync", PEER, { bridgeKey: KEY, login: "555001", balance: 424242, equity: 424242, margin: 0, freeMargin: 424242, leverage: 100, positions: [] }); } catch (e) { err1 = (e as Error).message; }
    const after1 = await snap();
    check("P16-C1c-peer-bare-key-blocked", err1.length > 0 && after1 === before && !err1.includes(KEY), `err=${err1.slice(0, 100)} live ${before}→${after1}`);
    // Attempt 2: peer + correctly signed envelope — device-only channel.
    let err2 = "";
    try {
      const payload = { login: "555001", server: "FundedNext-Demo", balance: 424242, equity: 424242, margin: 0, freeMargin: 424242, leverage: 100, positions: [] };
      const auth = buildBridgeAuth(KEY, "bridgeSync", "555001", payload, { requestId: randomUUID(), nonce: 1 });
      await call(db, "bridgeSync", PEER, { auth, ...payload });
    } catch (e) { err2 = (e as Error).message; }
    const after2 = await snap();
    check("P16-C1d-peer-signed-blocked", err2.length > 0 && after2 === before, `err=${err2.slice(0, 100)} live ${before}→${after2}`);
    // Attempt 3: unauthenticated + bare key.
    let err3 = "";
    try { await call(db, "bridgeSync", undefined, { bridgeKey: KEY, login: "555001", balance: 424242, equity: 424242, margin: 0, freeMargin: 424242, leverage: 100, positions: [] }); } catch (e) { err3 = (e as Error).message; }
    const after3 = await snap();
    check("P16-C1e-unauth-bare-key-blocked", err3.length > 0 && after3 === before, `err=${err3.slice(0, 100)} live ${before}→${after3}`);
    // Positive control: no viewer + signed envelope applies.
    const payload = { login: "555001", server: "FundedNext-Demo", balance: 15000, equity: 15000, margin: 0, freeMargin: 15000, leverage: 100, positions: [] };
    const auth = buildBridgeAuth(KEY, "bridgeSync", "555001", payload, { requestId: randomUUID(), nonce: 2 });
    const res = await call(db, "bridgeSync", undefined, { auth, ...payload }) as Record<string, unknown>;
    const after4 = await snap();
    check("P16-C1f-signed-device-applies", res.ok === true && after4 === 15000, `ok=${res.ok} live=${after4}`);
    // getBroker must not leak the key.
    const broker = await call(db, "getBroker", OWNER_HUMAN, {}) as Record<string, unknown>;
    check("P16-C1g-getBroker-no-key", !("bridgeKey" in broker) && !JSON.stringify(broker).includes(KEY), `keys=${Object.keys(broker).join(",")}`);
    client.close();
  }

  // ---------- P16-C2: tick outage ----------
  {
    const { client, db } = await freshDb("tick");
    await client.execute("INSERT INTO account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 500, 500, 500, 500, unixepoch('now')*1000)");
    await client.execute("INSERT INTO meme_account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 1000, 1000, 1000, 1000, unixepoch('now')*1000)");
    await client.execute("INSERT INTO agents (id, name, status, endpoint_url, api_key, strategy, pairs, timeframe, risk_percent, lot_size, max_positions, stop_loss_pips, take_profit_pips, created_at) VALUES (1, 'Jarvis', 'paused', 'https://integrate.api.nvidia.com/v1', 'legacy-key', 'trend', 'EUR/USD', 'M15', 10, 0.1, 3, 30, 60, unixepoch('now')*1000)");
    // Arm production with a healthy persistent anchor, then corrupt it.
    const anchorPath = "/tmp/section17-coordinator-probe-anchor.jsonl";
    rmSync(anchorPath, { force: true });
    rmSync(`${anchorPath}.provisioned.json`, { force: true });
    rmSync(`${anchorPath}.lock`, { force: true });
    const store = new FileAuditAnchorStore(anchorPath, { strict: true });
    setAuditAnchorGate(store as never);
    setIntegrityAnchorStore(store as never);
    setSecurityConfig({ mode: "production", modeRaw: "production", invalidReason: null, anchor: { kind: "file", store: store as never, path: anchorPath } });
    const re = await call(db, "reanchorAudit", OWNER_HUMAN, {}) as { anchoredSeq: number };
    check("P16-C2a-anchor-armed", re.anchoredSeq >= 1, `anchoredSeq=${re.anchoredSeq}`);
    writeFileSync(anchorPath, "this is not json\n"); // the outage
    // Protective engage during the outage must succeed via the emergency outbox.
    const ksBefore = Number((await q(client, "SELECT kill_switch k FROM account WHERE id=1"))[0]!.k);
    let engageErr = "";
    let engageRes: unknown = null;
    try { engageRes = await call(db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-coordprobe-1" }); } catch (e) { engageErr = (e as Error).message; }
    const ksAfter = Number((await q(client, "SELECT kill_switch k FROM account WHERE id=1"))[0]!.k);
    const outboxPending = Number((await q(client, "SELECT COUNT(*) n FROM emergency_outbox WHERE status='pending'"))[0]!.n);
    const auditKs = Number((await q(client, "SELECT COUNT(*) n FROM audit_events WHERE action='kill_switch_engaged'"))[0]!.n);
    check("P16-C2b-protective-engage-during-outage", engageErr === "" && ksBefore === 0 && ksAfter === 1 && outboxPending === 1 && auditKs === 0,
      `engage ok=${JSON.stringify(engageRes)} err=${engageErr.slice(0, 80)} ks ${ksBefore}→${ksAfter} outboxPending=${outboxPending} auditKs=${auditKs}`);
    // Risk-increasing manual entry during the outage must be refused before any write.
    const posBefore = Number((await q(client, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    let entryErr = "";
    try { await call(db, "openManualPosition", OWNER_HUMAN, { pair: "EUR/USD", direction: "buy", lot: 0.1 }); } catch (e) { entryErr = (e as Error).message; }
    const posAfter = Number((await q(client, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    check("P16-C2c-risk-entry-blocked-during-outage", entryErr.length > 0 && posAfter === posBefore, `err=${entryErr.slice(0, 100)} positions ${posBefore}→${posAfter}`);
    // P16-C2d: entry blocked by the OUTAGE gate alone (kill switch OFF) —
    // the C2c refusal above could be attributed to the engaged kill switch,
    // so prove the audit-outage gate refuses independently.
    const { client: client2, db: db2 } = await freshDb("tick2");
    await client2.execute("INSERT INTO account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 500, 500, 500, 500, unixepoch('now')*1000)");
    await client2.execute("INSERT INTO meme_account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 1000, 1000, 1000, 1000, unixepoch('now')*1000)");
    await client2.execute("INSERT INTO agents (id, name, status, endpoint_url, api_key, strategy, pairs, timeframe, risk_percent, lot_size, max_positions, stop_loss_pips, take_profit_pips, created_at) VALUES (1, 'Jarvis', 'paused', 'https://integrate.api.nvidia.com/v1', 'legacy-key', 'trend', 'EUR/USD', 'M15', 10, 0.1, 3, 30, 60, unixepoch('now')*1000)");
    // Production-like risk settings (12.5%/trade) + a fresh market cache, so
    // the entry would size cleanly (lot 0.208) and only the outage gate can refuse it.
    await client2.execute("INSERT INTO risk_settings (id, daily_loss_cap_pct, daily_loss_cap_usd, max_drawdown_pct, max_drawdown_usd, max_lot_per_trade, max_total_lots, max_open_positions, max_trades_per_day, sizing_mode, sizing_risk_pct, vol_sizing, guardian_veto_pct, auto_kill, updated_at) VALUES (1, 25, 125, 10, 50, 0.3, 0.9, 3, 50, 'risk_percent', 12.5, 1, 50, 1, unixepoch('now')*1000)");
    const now2 = Date.now();
    const h2: number[] = [];
    let p2 = 1.08;
    for (let i = 0; i < 60; i++) { h2.push(p2); p2 += 0.0002; }
    await db2.insert(schema.marketState).values({ id: 1, data: JSON.stringify({ pairs: { "EUR/USD": { price: p2, open: h2[0]!, history: h2, source: "yahoo", priceAtMs: now2, fetchedAtMs: now2 } }, fetchedAt: now2, attemptedAt: now2 }) });
    const anchorPath2 = "/tmp/section17-coordinator-probe-anchor2.jsonl";
    rmSync(anchorPath2, { force: true });
    rmSync(`${anchorPath2}.provisioned.json`, { force: true });
    rmSync(`${anchorPath2}.lock`, { force: true });
    const store2 = new FileAuditAnchorStore(anchorPath2, { strict: true });
    setAuditAnchorGate(store2 as never);
    setIntegrityAnchorStore(store2 as never);
    setSecurityConfig({ mode: "production", modeRaw: "production", invalidReason: null, anchor: { kind: "file", store: store2 as never, path: anchorPath2 } });
    const re2 = await call(db2, "reanchorAudit", OWNER_HUMAN, {}) as { anchoredSeq: number };
    check("P16-C2d-anchor-armed", re2.anchoredSeq >= 1, `anchoredSeq=${re2.anchoredSeq}`);
    writeFileSync(anchorPath2, "this is not json\n"); // the outage; kill switch stays OFF
    const ksOff = Number((await q(client2, "SELECT kill_switch k FROM account WHERE id=1"))[0]!.k);
    const posBefore2 = Number((await q(client2, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    let entryErr2 = "";
    try { await call(db2, "openManualPosition", OWNER_HUMAN, { pair: "EUR/USD", direction: "buy", lotSize: 0.3, stopLossPips: 30, takeProfitPips: 60 }); } catch (e) { entryErr2 = (e as Error).message; }
    const posAfter2 = Number((await q(client2, "SELECT COUNT(*) n FROM positions"))[0]!.n);
    check("P16-C2e-entry-blocked-by-outage-gate-alone", ksOff === 0 && entryErr2.length > 0 && posAfter2 === posBefore2,
      `ks=${ksOff} err=${entryErr2.slice(0, 110)} positions ${posBefore2}→${posAfter2}`);
    setAuditAnchorGate(null);
    setIntegrityAnchorStore(null);
    resetSecurityConfig();
    resetStartupAnchorVerification();
    resetTickStartupAudit();
    resetStartupRecovery();
    client2.close();
    // Cleanup process globals the probe touched.
    setAuditAnchorGate(null);
    setIntegrityAnchorStore(null);
    resetSecurityConfig();
    resetStartupAnchorVerification();
    resetTickStartupAudit();
    resetStartupRecovery();
    client.close();
  }

  const failed = results.filter((r) => !r.pass);
  console.log(`\nCOORDINATOR PROBE: ${results.length - failed.length}/${results.length} PASS${failed.length ? ` — FAILED: ${failed.map((f) => f.id).join(", ")}` : ""}`);
  if (failed.length) process.exit(1);
}

main().catch((e) => { console.error("PROBE CRASH", e); process.exit(2); });
