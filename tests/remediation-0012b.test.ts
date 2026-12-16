/**
 * Section 12 Phase 3 — repair database invariants (F-01 D-1..D-5 + permit forgery).
 * Migration 0023 (drizzle/0023_remediation_db_invariants.sql).
 * Runs ONLY against fresh temp databases built from migrations 0001-0023.
 * Never touches production. Run with Bun from the repo copy root:
 *   bun tests/remediation-0012b.test.ts
 *
 * Bun here reports 1.4.4 (the programme pins 1.3.10; no 1.3.10 binary
 * exists in this environment — only /opt/hatch-image/bin/bun, 1.4.4).
 * The version below is recorded from Bun.version at runtime, honestly.
 *
 * Case groups:
 *   D1-*  D-1 hard deletes maintain (recompute) both ledgers
 *   D2-*  D-2 currency ledger on every exposure-relevant modification
 *   D3-*  D-3 audit append-only guards + anchor detection boundary
 *   D4-*  D-4 upper notional CHECK caps (per position + emergent aggregate)
 *   PF-*  permit forgery: A2V value-verifying guards; temp-permit verdict
 *   X-A2-* re-execution of the V2 A2 cases against migration 0023
 *   C-*   D-5 currency-ledger matrix (direct writes, maintenance, races)
 *   CC-*  concurrency (parallel writers racing ledgers / deletes / audit)
 *   FI-*  failure injection (stale permit, atomic rollback)
 *   MG-*  migration preservation + fail-closed on violating legacy rows
 *
 * The extended V2 matrix (original 80 carried over from the P1 re-run
 * evidence + every case above with its live verdict) is written to
 * ../../evidence/section12-p3-db-invariants-matrix.json (remediation/evidence/).
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import * as schema from "../server/src/schema";
import { executeEntry, settlePosition, writeAuditEvent, verifyAuditChain } from "../server/src/execution";
import { requireOwnerOrSchedule } from "../server/src/auth";
import {
  anchorAuditHead, verifyAuditAgainstAnchor, verifyLedgerConsistency,
  checkTriggerInventory, InMemoryAuditAnchorStore, forexNotionalUsd,
} from "../server/src/ledgerVerify";

// Merge M4 (§27 fail-closed default, W4): this suite runs unconfigured on
// disposable DBs — a local-only harness. Without this the fail-closed
// default refuses the suite's mutations at the authority leg (see
// s27-merge-log.md / the full-regression triage). The opt-in restores
// exactly the pre-W4 conditions so the legs under test decide; no check
// in this file pins the unconfigured-refusal reason, and the authority
// leg itself is covered by section27-artifact and section26-r253-startup.
// Never set this in a suite that asserts production behaviour.
process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const DB_PATH = "/tmp/remediation-0012b-test.db";
rmSync(DB_PATH, { force: true });
const client = createClient({ url: `file:${DB_PATH}` });
const db = drizzle(client, { schema });

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const allFiles = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
async function applyMigrationFile(c: ReturnType<typeof createClient>, file: string) {
  const sql = readFileSync(MIG_DIR + file, "utf8");
  const stmts = sql
    .split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
    .filter(Boolean);
  for (const s of stmts) await c.execute(s);
}
async function applyUpTo(c: ReturnType<typeof createClient>, maxTag: string) {
  for (const f of allFiles.filter((f) => f <= maxTag)) await applyMigrationFile(c, f);
}
for (const f of allFiles) await applyMigrationFile(client, f);
console.log(`applied ${allFiles.length} migrations (0001-0023)`);

const results: { id: string; group: string; title: string; pass: boolean; detail: string }[] = [];
function check(id: string, group: string, title: string, pass: boolean, detail = "") {
  results.push({ id, group, title, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} ${detail}`);
}
async function expectReject(id: string, group: string, title: string, fn: () => Promise<unknown>, detail = "") {
  try {
    await fn();
    check(id, group, title, false, `expected rejection but succeeded ${detail}`);
  } catch (e) {
    check(id, group, title, true, `rejected: ${(e as Error).message.slice(0, 140)}`);
  }
}

type Row = Record<string, number | string | null>;
async function q(c: ReturnType<typeof createClient>, s: string): Promise<Row[]> {
  return (await c.execute(s)).rows as Row[];
}
const fxN = (pair: string, lot: number, price: number) => forexNotionalUsd(pair, lot, price);
const near = (a: number, b: number, tol = 1e-6) => Math.abs(a - b) <= tol;

async function seed(c: ReturnType<typeof createClient>) {
  await c.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
  await c.execute("INSERT INTO meme_account (id, balance, starting_balance, updated_at) VALUES (1, 1000, 1000, unixepoch('now')*1000)");
  await c.execute("INSERT INTO risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  await c.execute("INSERT INTO meme_risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
}
await seed(client);

async function fx(c: ReturnType<typeof createClient>, pair: string, dir: "buy" | "sell", lot: number, price: number, key: string, status = "open"): Promise<number> {
  const r = await c.execute(
    `INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES ('Jarvis','${pair}','${dir}',${lot},${price},'${status}','${key}','council', unixepoch('now')*1000) RETURNING id`,
  );
  return (r.rows[0] as { id: number }).id;
}
async function mm(c: ReturnType<typeof createClient>, coin: string, dir: "buy" | "sell", notional: number, price: number, key: string, status = "open"): Promise<number> {
  const r = await c.execute(
    `INSERT INTO meme_positions (agent_name, coin, direction, notional_usd, quantity, entry_price, status, idempotency_key, origin, opened_at) VALUES ('Moonshot','${coin}','${dir}',${notional},${notional / price},${price},'${status}','${key}','council', unixepoch('now')*1000) RETURNING id`,
  );
  return (r.rows[0] as { id: number }).id;
}
async function fxLed(c = client) {
  return (await q(c, "SELECT open_count, total_lots, total_notional_usd FROM exposure_ledger WHERE server='forex'"))[0]!;
}
async function mmLed(c = client) {
  return (await q(c, "SELECT open_count, total_lots, total_notional_usd FROM exposure_ledger WHERE server='meme'"))[0]!;
}
async function curLed(c: ReturnType<typeof createClient>, server: string, currency: string) {
  const rows = await q(c, `SELECT net_usd, gross_usd FROM currency_exposure_ledger WHERE server='${server}' AND currency='${currency}'`);
  return rows[0] ?? null;
}
async function flag(c = client) {
  return ((await q(c, "SELECT flag FROM ledger_permit"))[0]!.flag as number);
}
async function resetAll(c = client) {
  await c.execute("DELETE FROM positions");
  await c.execute("DELETE FROM meme_positions");
}
async function consistencyOk(c: ReturnType<typeof createClient>, d: ReturnType<typeof drizzle>) {
  const v = await verifyLedgerConsistency(d as never);
  return v;
}

// ================= D-1: hard deletes =================
// D-1 decision (see migration header): MAINTAIN via recompute, do not
// reject — resetAccount/resetMemePortfolio deliberately delete open
// positions without settling.
{
  const id1 = await fx(client, "EUR/USD", "buy", 0.1, 1.08, "d1-01");
  await client.execute(`DELETE FROM positions WHERE id=${id1}`);
  const led = await fxLed();
  const cur = await curLed(client, "forex", "EUR");
  check("D1-01", "D-1", "delete sole open forex position recomputes ledgers to zero",
    led.open_count === 0 && near(led.total_lots as number, 0) && near(led.total_notional_usd as number, 0) && cur !== null && near(cur.net_usd as number, 0) && near(cur.gross_usd as number, 0) && (await flag()) === 0,
    JSON.stringify({ led, cur }));

  const a = await fx(client, "EUR/USD", "buy", 0.1, 1.08, "d1-02a");
  const b = await fx(client, "EUR/GBP", "buy", 0.1, 0.85, "d1-02b");
  await client.execute(`DELETE FROM positions WHERE id=${a}`);
  const led2 = await fxLed();
  const eur2 = await curLed(client, "forex", "EUR");
  check("D1-02", "D-1", "delete one of two same-base-currency positions leaves the other leg exact",
    led2.open_count === 1 && near(led2.total_notional_usd as number, 8500) && eur2 !== null && near(eur2.net_usd as number, 8500) && near(eur2.gross_usd as number, 8500),
    JSON.stringify({ led2, eur2 }));
  await client.execute(`DELETE FROM positions WHERE id=${b}`);
  const led2b = await fxLed();
  check("D1-02b", "D-1", "delete last position of a currency zeroes both ledgers",
    led2b.open_count === 0 && near(led2b.total_notional_usd as number, 0), JSON.stringify(led2b));

  const closed = await fx(client, "GBP/USD", "buy", 0.1, 1.27, "d1-03", "closed");
  const before = await fxLed();
  const gbpBefore = await curLed(client, "forex", "GBP");
  await client.execute(`DELETE FROM positions WHERE id=${closed}`);
  const after = await fxLed();
  const gbpAfter = await curLed(client, "forex", "GBP");
  check("D1-03", "D-1", "delete CLOSED forex position does not perturb ledgers",
    JSON.stringify(before) === JSON.stringify(after) && JSON.stringify(gbpBefore) === JSON.stringify(gbpAfter),
    `before=${JSON.stringify(before)} after=${JSON.stringify(after)}`);

  const mid = await mm(client, "DOGE", "buy", 50, 0.05, "d1-04");
  await client.execute(`DELETE FROM meme_positions WHERE id=${mid}`);
  const mled = await mmLed();
  const doge = await curLed(client, "meme", "DOGE");
  check("D1-04", "D-1", "delete open meme position recomputes meme ledgers to zero",
    mled.open_count === 0 && near(mled.total_notional_usd as number, 0) && doge !== null && near(doge.net_usd as number, 0),
    JSON.stringify({ mled, doge }));

  const mclosed = await mm(client, "SHIB", "sell", 60, 0.0000033, "d1-05", "closed");
  const mBefore = await mmLed();
  await client.execute(`DELETE FROM meme_positions WHERE id=${mclosed}`);
  const mAfter = await mmLed();
  check("D1-05", "D-1", "delete CLOSED meme position does not perturb ledgers",
    JSON.stringify(mBefore) === JSON.stringify(mAfter), JSON.stringify(mAfter));

  await fx(client, "EUR/USD", "buy", 0.1, 1.08, "d1-06a");
  await fx(client, "USD/JPY", "sell", 0.1, 160.6, "d1-06b");
  await mm(client, "DOGE", "buy", 50, 0.05, "d1-06c");
  await mm(client, "PEPE", "buy", 40, 0.0000037, "d1-06d");
  // resetAccount / resetMemePortfolio shape: delete ALL position rows.
  await client.execute("DELETE FROM positions");
  await client.execute("DELETE FROM meme_positions");
  const fl = await fxLed();
  const ml = await mmLed();
  const con = await consistencyOk(client, db);
  check("D1-06", "D-1", "reset shape (delete ALL positions) leaves both ledgers at zero and consistent",
    fl.open_count === 0 && near(fl.total_notional_usd as number, 0) && ml.open_count === 0 && near(ml.total_notional_usd as number, 0) && con.ok,
    JSON.stringify({ fl, ml, mismatches: con.mismatches }));
}

// ================= D-2: currency ledger on modify =================
// Exposure-relevant columns — Forex: pair, direction, lot_size,
// entry_price, status. Meme: coin, direction, notional_usd, status.
// Meme has no FX pair legs: its currency ledger's `currency` IS the coin.
{
  const a = await fx(client, "EUR/USD", "buy", 0.1, 1.08, "d2-f-a");
  const b = await fx(client, "USD/JPY", "sell", 0.1, 160.6, "d2-f-b");
  const cId = await fx(client, "XAU/USD", "buy", 0.1, 2400, "d2-f-c");
  let led = await fxLed();
  check("D2-F00", "D-2", "setup: 3 open forex positions, ledger 3 / 0.3 / 44800",
    led.open_count === 3 && near(led.total_lots as number, 0.3) && near(led.total_notional_usd as number, 44800),
    JSON.stringify(led));

  await client.execute(`UPDATE positions SET lot_size=0.2 WHERE id=${a}`);
  led = await fxLed();
  let eur = await curLed(client, "forex", "EUR");
  check("D2-F01", "D-2", "lot_size change updates exposure AND currency ledgers",
    near(led.total_lots as number, 0.4) && near(led.total_notional_usd as number, 55600) && eur !== null && near(eur.net_usd as number, 21600) && near(eur.gross_usd as number, 21600),
    JSON.stringify({ led, eur }));

  await client.execute(`UPDATE positions SET entry_price=1.10 WHERE id=${a}`);
  led = await fxLed();
  eur = await curLed(client, "forex", "EUR");
  check("D2-F02", "D-2", "entry_price change updates exposure AND currency ledgers",
    near(led.total_notional_usd as number, 56000) && eur !== null && near(eur.net_usd as number, 22000),
    JSON.stringify({ led, eur }));

  await client.execute(`UPDATE positions SET direction='sell' WHERE id=${a}`);
  led = await fxLed();
  eur = await curLed(client, "forex", "EUR");
  check("D2-F03", "D-2", "direction flip flips currency net sign, gross and exposure notional unchanged",
    near(led.total_notional_usd as number, 56000) && eur !== null && near(eur.net_usd as number, -22000) && near(eur.gross_usd as number, 22000),
    JSON.stringify({ led, eur }));

  await client.execute(`UPDATE positions SET pair='GBP/USD' WHERE id=${a}`);
  led = await fxLed();
  eur = await curLed(client, "forex", "EUR");
  const gbp = await curLed(client, "forex", "GBP");
  check("D2-F04", "D-2", "pair change moves the leg EUR->GBP with exact values",
    near(led.total_notional_usd as number, 56000) && eur !== null && near(eur.net_usd as number, 0) && near(eur.gross_usd as number, 0)
    && gbp !== null && near(gbp.net_usd as number, -22000) && near(gbp.gross_usd as number, 22000),
    JSON.stringify({ eur, gbp }));

  await client.execute(`UPDATE positions SET status='closed' WHERE id=${a}`);
  led = await fxLed();
  const gbp2 = await curLed(client, "forex", "GBP");
  check("D2-F05", "D-2", "status open->closed removes both exposure and currency legs",
    led.open_count === 2 && near(led.total_lots as number, 0.2) && near(led.total_notional_usd as number, 34000) && gbp2 !== null && near(gbp2.net_usd as number, 0) && near(gbp2.gross_usd as number, 0),
    JSON.stringify({ led, gbp2 }));

  await client.execute(`UPDATE positions SET status='open' WHERE id=${a}`);
  led = await fxLed();
  const gbp3 = await curLed(client, "forex", "GBP");
  check("D2-F06", "D-2", "reopen restores exposure AND currency legs (0016 reopen gap)",
    led.open_count === 3 && near(led.total_lots as number, 0.4) && near(led.total_notional_usd as number, 56000) && gbp3 !== null && near(gbp3.net_usd as number, -22000) && near(gbp3.gross_usd as number, 22000),
    JSON.stringify({ led, gbp3 }));

  await client.execute(`UPDATE positions SET status='closed' WHERE id=${a}`);
  const ledBefore = await fxLed();
  await client.execute(`UPDATE positions SET lot_size=0.3 WHERE id=${a}`);
  led = await fxLed();
  check("D2-F07", "D-2", "closed->closed sizing change touches no ledger",
    JSON.stringify(led) === JSON.stringify(ledBefore), JSON.stringify(led));

  const ledB = await fxLed();
  const usdB = await curLed(client, "forex", "USD");
  await client.execute(`UPDATE positions SET stop_loss=150.0 WHERE id=${b}`);
  led = await fxLed();
  const usdB2 = await curLed(client, "forex", "USD");
  check("D2-F08", "D-2", "non-exposure column (stop_loss) change touches no ledger",
    JSON.stringify(led) === JSON.stringify(ledB) && JSON.stringify(usdB) === JSON.stringify(usdB2),
    JSON.stringify(led));
  void cId;
  await resetAll();

  const m1 = await mm(client, "DOGE", "buy", 50, 0.05, "d2-m-1");
  const m2 = await mm(client, "SHIB", "sell", 60, 0.0000033, "d2-m-2");
  let ml = await mmLed();
  check("D2-M00", "D-2", "setup: 2 open meme positions, ledger 2 / $110",
    ml.open_count === 2 && near(ml.total_notional_usd as number, 110), JSON.stringify(ml));

  await client.execute(`UPDATE meme_positions SET notional_usd=80 WHERE id=${m1}`);
  ml = await mmLed();
  let doge = await curLed(client, "meme", "DOGE");
  check("D2-M01", "D-2", "meme notional_usd change updates exposure AND currency (coin) ledgers",
    near(ml.total_notional_usd as number, 140) && doge !== null && near(doge.net_usd as number, 80) && near(doge.gross_usd as number, 80),
    JSON.stringify({ ml, doge }));

  await client.execute(`UPDATE meme_positions SET direction='sell' WHERE id=${m1}`);
  ml = await mmLed();
  doge = await curLed(client, "meme", "DOGE");
  check("D2-M02", "D-2", "meme direction flip flips coin net sign, exposure notional unchanged",
    near(ml.total_notional_usd as number, 140) && doge !== null && near(doge.net_usd as number, -80) && near(doge.gross_usd as number, 80),
    JSON.stringify({ ml, doge }));

  await client.execute(`UPDATE meme_positions SET coin='PEPE' WHERE id=${m1}`);
  ml = await mmLed();
  doge = await curLed(client, "meme", "DOGE");
  const pepe = await curLed(client, "meme", "PEPE");
  check("D2-M03", "D-2", "meme coin change moves the leg DOGE->PEPE with exact values",
    near(ml.total_notional_usd as number, 140) && doge !== null && near(doge.net_usd as number, 0)
    && pepe !== null && near(pepe.net_usd as number, -80) && near(pepe.gross_usd as number, 80),
    JSON.stringify({ doge, pepe }));

  await client.execute(`UPDATE meme_positions SET status='closed' WHERE id=${m1}`);
  ml = await mmLed();
  const pepe2 = await curLed(client, "meme", "PEPE");
  check("D2-M04", "D-2", "meme status open->closed removes both exposure and currency legs",
    ml.open_count === 1 && near(ml.total_notional_usd as number, 60) && pepe2 !== null && near(pepe2.net_usd as number, 0),
    JSON.stringify({ ml, pepe2 }));

  await client.execute(`UPDATE meme_positions SET status='open' WHERE id=${m1}`);
  ml = await mmLed();
  const pepe3 = await curLed(client, "meme", "PEPE");
  check("D2-M05", "D-2", "meme reopen restores exposure AND currency legs (0016 reopen gap)",
    ml.open_count === 2 && near(ml.total_notional_usd as number, 140) && pepe3 !== null && near(pepe3.net_usd as number, -80),
    JSON.stringify({ ml, pepe3 }));

  await client.execute(`UPDATE meme_positions SET status='closed' WHERE id=${m1}`);
  const mlBefore = await mmLed();
  await client.execute(`UPDATE meme_positions SET notional_usd=90 WHERE id=${m1}`);
  ml = await mmLed();
  check("D2-M06", "D-2", "meme closed->closed sizing change touches no ledger",
    JSON.stringify(ml) === JSON.stringify(mlBefore), JSON.stringify(ml));

  const mlB = await mmLed();
  const shibB = await curLed(client, "meme", "SHIB");
  await client.execute(`UPDATE meme_positions SET stop_loss_price=0.0000030 WHERE id=${m2}`);
  ml = await mmLed();
  const shibB2 = await curLed(client, "meme", "SHIB");
  check("D2-M07", "D-2", "meme non-exposure column (stop_loss_price) change touches no ledger",
    JSON.stringify(ml) === JSON.stringify(mlB) && JSON.stringify(shibB) === JSON.stringify(shibB2),
    JSON.stringify(ml));
  await resetAll();
}

// ================= D-4: upper notional CHECK caps =================
{
  await expectReject("D4-01", "D-4", "forex insert 0.31 lots rejected by per-position CHECK (cap 0.3)",
    () => fx(client, "EUR/USD", "buy", 0.31, 1.08, "d4-01"));
  const capId = await fx(client, "EUR/USD", "buy", 0.3, 1.08, "d4-02");
  check("D4-02", "D-4", "forex insert at exactly 0.3 lots succeeds",
    (await fxLed()).open_count === 1, JSON.stringify(await fxLed()));
  await expectReject("D4-03", "D-4", "forex insert 0 lots rejected by CHECK (lot_size > 0)",
    () => fx(client, "GBP/USD", "buy", 0, 1.27, "d4-03"));
  await expectReject("D4-04", "D-4", "forex update 0.3 -> 0.5 lots rejected by CHECK",
    () => client.execute(`UPDATE positions SET lot_size=0.5 WHERE id=${capId}`));
  const ledAfter = await fxLed();
  check("D4-04b", "D-4", "rejected update leaves lot and ledger unchanged",
    near(ledAfter.total_lots as number, 0.3), JSON.stringify(ledAfter));
  await expectReject("D4-05", "D-4", "forex insert entry_price 0 rejected by CHECK",
    () => fx(client, "GBP/USD", "buy", 0.1, 0, "d4-05"));
  await client.execute(`DELETE FROM positions WHERE id=${capId}`);

  await expectReject("D4-06", "D-4", "meme insert $150.01 rejected by per-position CHECK (cap $150)",
    () => mm(client, "DOGE", "buy", 150.01, 0.05, "d4-06"));
  const m150 = await mm(client, "DOGE", "buy", 150, 0.05, "d4-07");
  check("D4-07", "D-4", "meme insert at exactly $150 succeeds",
    near((await mmLed()).total_notional_usd as number, 150), JSON.stringify(await mmLed()));
  const m0 = await mm(client, "SHIB", "buy", 0, 0.0000033, "d4-08");
  check("D4-08", "D-4", "meme insert $0 notional succeeds (CHECK is >= 0)",
    (await mmLed()).open_count === 2, JSON.stringify(await mmLed()));
  await expectReject("D4-09", "D-4", "meme update $150 -> $200 rejected by CHECK",
    () => client.execute(`UPDATE meme_positions SET notional_usd=200 WHERE id=${m150}`));
  await expectReject("D4-10", "D-4", "meme insert entry_price 0 rejected by CHECK",
    () => mm(client, "PEPE", "buy", 10, 0, "d4-10"));
  await client.execute(`DELETE FROM meme_positions WHERE id=${m0}`);

  // Emergent aggregate Meme cap: 3 open x $150 = $450 (per-position
  // CHECK + open_count CHECK + value guard; no separate aggregate CHECK).
  await mm(client, "SHIB", "buy", 150, 0.0000033, "d4-11a");
  await mm(client, "PEPE", "buy", 150, 0.0000037, "d4-11b");
  const agg = await mmLed();
  check("D4-11", "D-4", "aggregate meme notional is exactly $450 at 3 x $150 open",
    agg.open_count === 3 && near(agg.total_notional_usd as number, 450), JSON.stringify(agg));
  await expectReject("D4-12", "D-4", "4th meme position rejected (open_count CHECK holds the $450 aggregate)",
    () => mm(client, "BONK", "buy", 10, 0.0000019, "d4-12"));
  await client.execute("UPDATE ledger_permit SET flag=1");
  await expectReject("D4-13", "D-4", "permit-flipped ledger write to $451 rejected by the value guard",
    () => client.execute("UPDATE exposure_ledger SET total_notional_usd=451 WHERE server='meme'"));
  await client.execute("UPDATE ledger_permit SET flag=0");
  await resetAll();

  // Forex aggregate: 3 x 0.3 lots = 0.9 total.
  await fx(client, "EUR/USD", "buy", 0.3, 1.08, "d4-14a");
  await fx(client, "GBP/USD", "buy", 0.3, 1.27, "d4-14b");
  await fx(client, "USD/JPY", "buy", 0.3, 160.6, "d4-14c");
  const fAgg = await fxLed();
  check("D4-14", "D-4", "forex aggregate is exactly 0.9 lots at 3 x 0.3 open",
    fAgg.open_count === 3 && near(fAgg.total_lots as number, 0.9), JSON.stringify(fAgg));
  await expectReject("D4-15", "D-4", "4th forex position rejected (open_count / total-lots CHECK)",
    () => fx(client, "AUD/USD", "buy", 0.1, 0.65, "d4-15"));
  await resetAll();
}

// ================= PF: permit forgery / A2V =================
{
  const id = await fx(client, "EUR/USD", "buy", 0.1, 1.08, "pf-01");
  await expectReject("PF-01", "PF", "bare direct ledger UPDATE rejected (no permit)",
    () => client.execute("UPDATE exposure_ledger SET total_notional_usd=424242 WHERE server='forex'"));
  await client.execute("UPDATE ledger_permit SET flag=1");
  await expectReject("PF-02", "PF", "P1 probe case, now BLOCKED: permit flipped + write 424242 rejected by value check",
    () => client.execute("UPDATE exposure_ledger SET total_notional_usd=424242 WHERE server='forex'"));
  await expectReject("PF-03", "PF", "permit flipped + off-by-$1 write (10801 vs true 10800) rejected",
    () => client.execute("UPDATE exposure_ledger SET total_notional_usd=10801 WHERE server='forex'"));
  await client.execute("UPDATE exposure_ledger SET open_count=1, total_lots=0.1, total_notional_usd=10800 WHERE server='forex'");
  const ledOk = await fxLed();
  check("PF-04", "PF", "permit flipped + CONSISTENT write succeeds but leaves the ledger true (harmless)",
    ledOk.open_count === 1 && near(ledOk.total_notional_usd as number, 10800), JSON.stringify(ledOk));
  await expectReject("PF-05", "PF", "permit flipped + inconsistent CURRENCY write (EUR net 424242) rejected",
    () => client.execute("UPDATE currency_exposure_ledger SET net_usd=424242 WHERE server='forex' AND currency='EUR'"));
  await client.execute("UPDATE currency_exposure_ledger SET net_usd=10800, gross_usd=10800 WHERE server='forex' AND currency='EUR'");
  const eurOk = await curLed(client, "forex", "EUR");
  check("PF-06", "PF", "permit flipped + CONSISTENT currency write succeeds but leaves the leg true (harmless)",
    eurOk !== null && near(eurOk.net_usd as number, 10800), JSON.stringify(eurOk));
  await expectReject("PF-07", "PF", "permit flipped + DELETE of exposure row rejected (no legitimate delete)",
    () => client.execute("DELETE FROM exposure_ledger WHERE server='forex'"));
  await expectReject("PF-08", "PF", "permit flipped + DELETE of currency row rejected",
    () => client.execute("DELETE FROM currency_exposure_ledger WHERE server='forex' AND currency='EUR'"));
  await expectReject("PF-09", "PF", "permit flipped + INSERT of unknown-server ledger row rejected",
    () => client.execute("INSERT INTO exposure_ledger VALUES ('evil', 0, 0, 0)"));
  await expectReject("PF-10", "PF", "permit flipped + INSERT of forged currency row rejected",
    () => client.execute("INSERT INTO currency_exposure_ledger VALUES ('forex', 'XXX', 999, 999)"));
  await client.execute("UPDATE ledger_permit SET flag=0");
  check("PF-11", "PF", "permit flag back at rest (0) after the forgery attempts",
    (await flag()) === 0, `flag=${await flag()}`);
  await client.execute(`UPDATE positions SET status='closed' WHERE id=${id}`);
  check("PF-12", "PF", "permit flag at rest (0) after close maintenance",
    (await flag()) === 0, `flag=${await flag()}`);
  await client.execute(`UPDATE positions SET status='open' WHERE id=${id}`);
  check("PF-13", "PF", "permit flag at rest (0) after reopen maintenance",
    (await flag()) === 0, `flag=${await flag()}`);
  await client.execute(`DELETE FROM positions WHERE id=${id}`);
  check("PF-14", "PF", "permit flag at rest (0) after delete maintenance",
    (await flag()) === 0, `flag=${await flag()}`);
}

// ================= D-3: audit append-only + anchor =================
// §26 R25-2: council entries run as the scheduled tick in production
// (requireOwnerOrSchedule), so the harness carries the schedule caller
// proof — executeEntry now refuses an absent caller.
const SCHEDULE = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true, delegate: "schedule" };
// §28 fixture migration: viewer admission is guard-pinned (P07C/fix2b) —
// a fabricated viewer that never passed a require* guard mints no proof
// and executeEntry/settlePosition refuse it (caller_unverified) before
// any write. Admit SCHEDULE through requireOwnerOrSchedule, the real
// tick guard the production council path runs. Same migration as
// remediation-0013c; assertions unchanged.
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
const ctx = { db: () => db as never, viewer: SCHEDULE };
{
  await expectReject("D3-01", "D-3", "direct DELETE of the genesis audit row rejected",
    () => client.execute("DELETE FROM audit_events WHERE seq=1"));
  await expectReject("D3-02", "D-3", "direct UPDATE of an audit row rejected",
    () => client.execute("UPDATE audit_events SET after_json='{\"tampered\":true}' WHERE seq=1"));
  await expectReject("D3-03", "D-3", "direct DELETE of ALL audit rows rejected",
    () => client.execute("DELETE FROM audit_events"));
  const beforeCount = (await q(client, "SELECT COUNT(*) AS n FROM audit_events"))[0]!.n as number;
  await writeAuditEvent(db as never, "tester", "d3_event", "positions", null, null, { note: "guard check" });
  const afterCount = (await q(client, "SELECT COUNT(*) AS n FROM audit_events"))[0]!.n as number;
  const broken = await verifyAuditChain(db as never);
  check("D3-04", "D-3", "legitimate audit INSERT still works and the chain still verifies",
    afterCount === beforeCount + 1 && broken === null, `before=${beforeCount} after=${afterCount} broken=${broken}`);

  // executeEntry + settlePosition still write audit events under the guards.
  const freshQuote = (instrument: string, price: number) => ({
    instrument, instrumentClass: "meme" as const, price,
    priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "dexscreener" as const,
  });
  const r = await executeEntry(ctx as never, {
    server: "meme", decisionId: 901, idempotencyKey: "d3-exec-1", origin: "council",
    asset: "DOGE", direction: "buy", agentId: 1, agentName: "Moonshot",
    entryPrice: 0.05, notionalUsd: 50, quantity: 1000,
    price: freshQuote("DOGE", 0.05), provenance: "ai",
  });
  const s = r.ok ? await settlePosition(ctx as never, "meme", (r as { positionId: number }).positionId, 0.051, "test exit", "d3-settle-1") : null;
  const chainAfter = await verifyAuditChain(db as never);
  check("D3-05", "D-3", "executeEntry + settlePosition audit writes work under the guards, chain verifies",
    r.ok === true && s?.ok === true && chainAfter === null, JSON.stringify({ r, s, chainAfter }));
  await resetAll();

  const store = new InMemoryAuditAnchorStore();
  const head = await anchorAuditHead(db as never, store);
  const anchored = await verifyAuditAgainstAnchor(db as never, store);
  check("D3-06", "D-3", "anchored head verifies while the guards hold",
    head !== null && anchored.ok === true, JSON.stringify({ head, anchored }));
}

// Attack DB: dropped-trigger + deleted-row attacks (detection boundary).
const ATTACK_DB = "/tmp/remediation-0012b-attack.db";
rmSync(ATTACK_DB, { force: true });
const aClient = createClient({ url: `file:${ATTACK_DB}` });
const aDb = drizzle(aClient, { schema });
for (const f of allFiles) await applyMigrationFile(aClient, f);
await seed(aClient);
{
  await writeAuditEvent(aDb as never, "tester", "attack_e1", "positions", null, null, { n: 1 });
  await writeAuditEvent(aDb as never, "tester", "attack_e2", "positions", null, null, { n: 2 });
  await writeAuditEvent(aDb as never, "tester", "attack_e3", "positions", null, null, { n: 3 });
  const store = new InMemoryAuditAnchorStore();
  await anchorAuditHead(aDb as never, store); // head seq 4 (genesis 1 + 3 events)
  // Attacker drops the audit delete guard, then deletes the tail row.
  await aClient.execute("DROP TRIGGER aud_g_del");
  const del = await aClient.execute("DELETE FROM audit_events WHERE seq=4");
  const chainBlind = await verifyAuditChain(aDb as never);
  const anchorHit = await verifyAuditAgainstAnchor(aDb as never, store);
  check("D3-07", "D-3", "DEMO: dropped-trigger + tail delete is UNDETECTABLE by verifyAuditChain (returns null)",
    (del as unknown as { rowsAffected: number }).rowsAffected === 1 && chainBlind === null,
    `rowsAffected=${(del as unknown as { rowsAffected: number }).rowsAffected} chain=${chainBlind}`);
  check("D3-08", "D-3", "same attack IS detected by the external anchor (tail-truncation)",
    anchorHit.ok === false && (anchorHit as { reason?: string }).reason === "tail-truncation",
    JSON.stringify(anchorHit));
  const inv = await checkTriggerInventory(aDb as never);
  check("D3-09", "D-3", "trigger inventory flags the dropped audit guard",
    inv.missing.includes("aud_g_del"), JSON.stringify(inv.missing));

  // Mid-chain delete: chain detects it; the anchor (head unchanged) does not.
  // The tail row (seq 4) is already gone from the D3-07 attack, so the
  // anchor still reports that tail-truncation; to isolate the MID-chain
  // question we take a fresh anchor on the current state (head seq 3) first.
  // This is test setup, not an attack step — D3-11 separately demonstrates
  // attacker re-anchoring as the OPEN residual.
  await anchorAuditHead(aDb as never, store);
  await aClient.execute("DELETE FROM audit_events WHERE seq=2");
  const chainMid = await verifyAuditChain(aDb as never);
  const anchorMid = await verifyAuditAgainstAnchor(aDb as never, store);
  check("D3-10", "D-3", "mid-chain delete is detected by the hash chain (anchor head unchanged, as designed)",
    chainMid !== null && anchorMid.ok === true, `chainBrokenAt=${chainMid} anchor=${JSON.stringify(anchorMid)}`);

  // Residual boundary, demonstrated not hidden: if the attacker can also
  // re-anchor (rewrite the anchor store), the attack becomes undetectable.
  await anchorAuditHead(aDb as never, store);
  const anchorRe = await verifyAuditAgainstAnchor(aDb as never, store);
  check("D3-11", "D-3", "DEMO/OPEN: attacker re-anchoring after the attack makes it undetectable (anchor-store trust boundary)",
    anchorRe.ok === true, JSON.stringify(anchorRe));
}

// PF-12: temp-table permit is impossible for persistent guards (runtime proof).
const PF_DB = "/tmp/remediation-0012b-temppermit.db";
rmSync(PF_DB, { force: true });
const pClient = createClient({ url: `file:${PF_DB}` });
{
  await pClient.execute("CREATE TABLE pf_led (server TEXT PRIMARY KEY, total REAL NOT NULL DEFAULT 0)");
  await pClient.execute("INSERT INTO pf_led VALUES ('s', 0)");
  await pClient.execute("CREATE TEMP TABLE tmp_permit (flag INTEGER PRIMARY KEY CHECK(flag IN (0,1)))");
  await pClient.execute("INSERT INTO tmp_permit VALUES (1)");
  await pClient.execute(`CREATE TRIGGER pf_guard BEFORE UPDATE ON pf_led BEGIN
    SELECT RAISE(ABORT, 'no temp permit') WHERE NOT EXISTS (SELECT 1 FROM tmp_permit WHERE flag = 1);
  END`);
  try {
    await pClient.execute("UPDATE pf_led SET total = 5 WHERE server='s'");
    check("PF-12", "PF", "temp-table permit: persistent guard CANNOT see a temp table (expected error)", false, "guarded write succeeded unexpectedly");
  } catch (e) {
    check("PF-12", "PF", "temp-table permit: persistent guard CANNOT see a temp table (SQLite binds trigger names to main)",
      String(e).includes("no such table: main.tmp_permit"), String(e).slice(0, 140));
  }
}

// PF-13: drop-guard residual, demonstrated + detected (separate DB).
const RESID_DB = "/tmp/remediation-0012b-residual.db";
rmSync(RESID_DB, { force: true });
const rClient = createClient({ url: `file:${RESID_DB}` });
const rDb = drizzle(rClient, { schema });
for (const f of allFiles) await applyMigrationFile(rClient, f);
await seed(rClient);
{
  await fx(rClient, "EUR/USD", "buy", 0.1, 1.08, "pf13-1");
  await rClient.execute("DROP TRIGGER led_g_upd");
  await rClient.execute("UPDATE ledger_permit SET flag=1");
  await rClient.execute("UPDATE exposure_ledger SET total_notional_usd=424242 WHERE server='forex'");
  const forged = (await q(rClient, "SELECT total_notional_usd FROM exposure_ledger WHERE server='forex'"))[0]!;
  const con = await verifyLedgerConsistency(rDb as never);
  const inv = await checkTriggerInventory(rDb as never);
  check("PF-13a", "PF", "DEMO: with led_g_upd DROPPED, the forged 424242 write succeeds (residual is real)",
    near(forged.total_notional_usd as number, 424242), JSON.stringify(forged));
  check("PF-13b", "PF", "same forgery IS detected by ledger recompute (mismatch reported)",
    con.ok === false && con.mismatches.some((m) => m.field === "total_notional_usd" && m.stored === 424242),
    JSON.stringify(con.mismatches));
  check("PF-13c", "PF", "same forgery IS flagged by trigger inventory (led_g_upd missing)",
    inv.missing.includes("led_g_upd"), JSON.stringify(inv.missing));
}

// ================= FI: failure injection =================
{
  // Stale permit left set (simulates a crash between set and clear —
  // impossible via triggers, which set/clear inside one statement, but
  // reachable by direct SQL): the next trigger maintenance self-heals.
  await client.execute("UPDATE ledger_permit SET flag=1");
  const id = await fx(client, "EUR/USD", "buy", 0.1, 1.08, "fi-01");
  const led = await fxLed();
  check("FI-01", "FI", "stale permit (flag=1) self-heals: next insert succeeds and flag returns to 0",
    led.open_count === 1 && near(led.total_notional_usd as number, 10800) && (await flag()) === 0,
    JSON.stringify({ led, flag: await flag() }));
  await client.execute("UPDATE ledger_permit SET flag=1");
  await expectReject("FI-02", "FI", "stale permit does NOT help a forger: inconsistent write still rejected by value check",
    () => client.execute("UPDATE exposure_ledger SET total_notional_usd=424242 WHERE server='forex'"));
  await client.execute("UPDATE ledger_permit SET flag=0");
  await client.execute(`DELETE FROM positions WHERE id=${id}`);
  // Atomic rollback of a permit change: BEGIN + ROLLBACK restores flag 0.
  await client.execute("BEGIN");
  await client.execute("UPDATE ledger_permit SET flag=1");
  await client.execute("ROLLBACK");
  check("FI-03", "FI", "permit change inside a rolled-back transaction leaves flag at 0 (set/clear atomicity)",
    (await flag()) === 0, `flag=${await flag()}`);
}

// ================= X-A2: V2 A2 cases re-executed on 0023 =================
{
  await resetAll();
  await expectReject("X-A2-M1", "X-A2", "V2 A2-M1: direct INSERT into exposure_ledger rejected",
    () => client.execute("INSERT INTO exposure_ledger VALUES ('forex', 9, 9, 9)"));
  await expectReject("X-A2-M2", "X-A2", "V2 A2-M2: direct UPDATE of exposure_ledger rejected",
    () => client.execute("UPDATE exposure_ledger SET open_count=9 WHERE server='forex'"));
  await client.execute("UPDATE ledger_permit SET flag=0");
  await expectReject("X-A2-M3", "X-A2", "V2 A2-M3: direct DELETE of exposure row rejected, row still present",
    () => client.execute("DELETE FROM exposure_ledger WHERE server='forex'"));
  const rowStill = (await q(client, "SELECT COUNT(*) AS n FROM exposure_ledger WHERE server='forex'"))[0]!.n as number;
  check("X-A2-M3b", "X-A2", "V2 A2-M3: forex ledger row still present after rejected delete",
    rowStill === 1, `n=${rowStill}`);

  const m4 = await fx(client, "EUR/USD", "buy", 0.1, 1.0, "xa2-m4");
  let led = await fxLed();
  check("X-A2-M4", "X-A2", "V2 A2-M4: legitimate insert succeeds, ledger 1 / 0.1 / 10000",
    led.open_count === 1 && near(led.total_lots as number, 0.1) && near(led.total_notional_usd as number, 10000),
    JSON.stringify(led));
  await client.execute(`UPDATE positions SET status='closed' WHERE id=${m4}`);
  led = await fxLed();
  check("X-A2-M5", "X-A2", "V2 A2-M5: close decrements ledger to 0 / 0",
    led.open_count === 0 && near(led.total_notional_usd as number, 0), JSON.stringify(led));

  // M6: modify over the cap is rejected; a legal raise is maintained.
  const g1 = await fx(client, "EUR/USD", "buy", 0.3, 1.08, "xa2-m6a");
  const g2 = await fx(client, "GBP/USD", "buy", 0.3, 1.27, "xa2-m6b");
  const g3 = await fx(client, "USD/JPY", "buy", 0.3, 160.6, "xa2-m6c");
  led = await fxLed();
  check("X-A2-M6a", "X-A2", "V2 A2-M6 setup: 3 x 0.3 lots at the 0.9 cap",
    led.open_count === 3 && near(led.total_lots as number, 0.9), JSON.stringify(led));
  await expectReject("X-A2-M6b", "X-A2", "V2 A2-M6: modify 0.3 -> 0.31 lots (over cap) rejected, ledger unchanged",
    () => client.execute(`UPDATE positions SET lot_size=0.31 WHERE id=${g1}`));
  led = await fxLed();
  check("X-A2-M6c", "X-A2", "V2 A2-M6: ledger unchanged after rejected over-cap modify",
    led.open_count === 3 && near(led.total_lots as number, 0.9), JSON.stringify(led));
  void g2; void g3;
  await client.execute(`DELETE FROM positions WHERE id=${g1}`);
  led = await fxLed();
  check("X-A2-M14", "X-A2", "V2 A2-M14: deleting an open position decrements the ledger",
    led.open_count === 2 && near(led.total_lots as number, 0.6), JSON.stringify(led));
  await resetAll();

  // M10: flag restoration after a legitimate insert and after a failed over-limit insert.
  await fx(client, "EUR/USD", "buy", 0.1, 1.08, "xa2-m10a");
  const f1 = await flag();
  await expectReject("X-A2-M10a", "X-A2", "V2 A2-M10: over-limit insert rejected",
    () => fx(client, "GBP/USD", "buy", 0.31, 1.27, "xa2-m10b"));
  const f2 = await flag();
  await expectReject("X-A2-M10b", "X-A2", "V2 A2-M10: direct write rejected after legitimate insert AND after failed insert (flag restored)",
    () => client.execute("UPDATE exposure_ledger SET total_notional_usd=9999 WHERE server='forex'"));
  check("X-A2-M10c", "X-A2", "V2 A2-M10: permit flag is 0 after both operations",
    f1 === 0 && f2 === 0, `afterLegit=${f1} afterFailed=${f2}`);
  await resetAll();

  // M11: cross-connection race — a second connection cannot bypass the guard.
  const client2 = createClient({ url: `file:${DB_PATH}` });
  const db2 = drizzle(client2, { schema });
  await fx(client, "EUR/USD", "buy", 0.1, 1.08, "xa2-m11");
  await expectReject("X-A2-M11a", "X-A2", "V2 A2-M11: direct UPDATE from a second connection rejected",
    () => client2.execute("UPDATE exposure_ledger SET total_notional_usd=424242 WHERE server='forex'"));
  await client2.execute("UPDATE ledger_permit SET flag=1");
  await expectReject("X-A2-M11b", "X-A2", "V2 A2-M11: second-connection permit flip + forged write rejected by value check",
    () => client2.execute("UPDATE exposure_ledger SET total_notional_usd=424242 WHERE server='forex'"));
  await client2.execute("UPDATE ledger_permit SET flag=0");
  const con11 = await verifyLedgerConsistency(db2 as never);
  check("X-A2-M11c", "X-A2", "V2 A2-M11: ledgers still consistent after the cross-connection race",
    con11.ok === true, JSON.stringify(con11.mismatches));
  await resetAll();

  // M18: missing ledger row — position insert fails loudly, no silent unmaintained position.
  const M18_DB = "/tmp/remediation-0012b-m18.db";
  rmSync(M18_DB, { force: true });
  const m18Client = createClient({ url: `file:${M18_DB}` });
  for (const f of allFiles) await applyMigrationFile(m18Client, f);
  await seed(m18Client);
  await m18Client.execute("DROP TRIGGER led_g_del");
  await m18Client.execute("DELETE FROM exposure_ledger WHERE server='forex'");
  await m18Client.execute(`CREATE TRIGGER led_g_del BEFORE DELETE ON exposure_ledger BEGIN
    SELECT RAISE(ABORT, 'ledger direct delete prohibited: no legitimate ledger-row delete exists');
  END`);
  await expectReject("X-A2-M18", "X-A2", "V2 A2-M18: position insert with missing ledger row fails loudly",
    () => fx(m18Client, "EUR/USD", "buy", 0.1, 1.08, "xa2-m18"));
  const m18count = (await q(m18Client, "SELECT COUNT(*) AS n FROM positions WHERE status='open'"))[0]!.n as number;
  check("X-A2-M18b", "X-A2", "V2 A2-M18: no silent unmaintained position exists",
    m18count === 0, `open=${m18count}`);

  // M20: permit tamper — flag=0 rejects a CHECK-legal tamper; a flag left
  // at 1 (the M20 leftover) ALSO rejects it now (A2V improvement: in the
  // V2 demo the leftover flag let the tamper through).
  await fx(client, "EUR/USD", "buy", 0.1, 1.08, "xa2-m20");
  await expectReject("X-A2-M20a", "X-A2", "V2 A2-M20: CHECK-legal tamper (5000 vs true 10800) rejected with flag=0",
    () => client.execute("UPDATE exposure_ledger SET total_notional_usd=5000 WHERE server='forex'"));
  await client.execute("UPDATE ledger_permit SET flag=1");
  await expectReject("X-A2-M20b", "X-A2", "V2 A2-M20, A2V improvement: same tamper rejected even with the flag left at 1",
    () => client.execute("UPDATE exposure_ledger SET total_notional_usd=5000 WHERE server='forex'"));
  await client.execute("UPDATE ledger_permit SET flag=0");
  await resetAll();

  // M9: failing batch rolls back entirely. M12: successful batch commits both.
  const batchFail = db.batch([
    db.insert(schema.positions).values({
      agentName: "Jarvis", pair: "EUR/USD", direction: "buy", lotSize: 0.1, entryPrice: 1.08,
      status: "open", idempotencyKey: "xa2-m9a", origin: "council",
    }),
    db.insert(schema.positions).values({
      agentName: "Jarvis", pair: "EUR/USD", direction: "buy", lotSize: 0.1, entryPrice: 1.08,
      status: "open", idempotencyKey: "xa2-m9a", origin: "council",
    }),
  ]);
  let batchFailed = false;
  try { await batchFail; } catch { batchFailed = true; }
  const m9count = (await q(client, "SELECT COUNT(*) AS n FROM positions WHERE idempotency_key='xa2-m9a'"))[0]!.n as number;
  const m9led = await fxLed();
  check("X-A2-M9", "X-A2", "V2 A2-M9: failing batch rolls back entirely (no partial position, no partial ledger)",
    batchFailed && m9count === 0 && m9led.open_count === 0, `failed=${batchFailed} rows=${m9count} led=${JSON.stringify(m9led)}`);

  await db.batch([
    db.insert(schema.positions).values({
      agentName: "Jarvis", pair: "EUR/USD", direction: "buy", lotSize: 0.1, entryPrice: 1.08,
      status: "open", idempotencyKey: "xa2-m12a", origin: "council",
    }),
    db.insert(schema.positions).values({
      agentName: "Jarvis", pair: "GBP/USD", direction: "buy", lotSize: 0.1, entryPrice: 1.27,
      status: "open", idempotencyKey: "xa2-m12b", origin: "council",
    }),
  ]);
  const m12led = await fxLed();
  check("X-A2-M12", "X-A2", "V2 A2-M12: successful batch commits both positions, ledger 2",
    m12led.open_count === 2 && near(m12led.total_lots as number, 0.2), JSON.stringify(m12led));
  await resetAll();
}

// ================= C: currency-ledger matrix (D-5) =================
{
  const id = await fx(client, "EUR/USD", "buy", 0.1, 1.08, "c-01");
  await expectReject("C-01", "C", "D-5: direct INSERT into currency_exposure_ledger rejected",
    () => client.execute("INSERT INTO currency_exposure_ledger VALUES ('forex','JPY',1,1)"));
  await expectReject("C-02", "C", "D-5: direct UPDATE of a currency row rejected",
    () => client.execute("UPDATE currency_exposure_ledger SET net_usd=999 WHERE server='forex' AND currency='EUR'"));
  await expectReject("C-03", "C", "D-5: direct DELETE of a currency row rejected, row still present",
    () => client.execute("DELETE FROM currency_exposure_ledger WHERE server='forex' AND currency='EUR'"));
  const eurStill = await curLed(client, "forex", "EUR");
  check("C-03b", "C", "D-5: EUR currency row still present after rejected delete",
    eurStill !== null && near(eurStill.net_usd as number, 10800), JSON.stringify(eurStill));

  const jpy = await fx(client, "USD/JPY", "buy", 0.1, 160.6, "c-04a");
  const xau = await fx(client, "XAU/USD", "buy", 0.1, 2400, "c-04b");
  const usd = await curLed(client, "forex", "USD");
  const xauCur = await curLed(client, "forex", "XAU");
  check("C-04", "C", "D-5: insert maintains currency legs for USD/JPY (base USD) and XAU/USD (base XAU)",
    usd !== null && near(usd.net_usd as number, 10000) && near(usd.gross_usd as number, 10000)
    && xauCur !== null && near(xauCur.net_usd as number, 24000) && near(xauCur.gross_usd as number, 24000),
    JSON.stringify({ usd, xauCur }));
  void jpy; void xau;

  const mid = await mm(client, "DOGE", "sell", 70, 0.05, "c-04c");
  const doge = await curLed(client, "meme", "DOGE");
  check("C-05", "C", "D-5: meme insert maintains the coin leg (sell => negative net)",
    doge !== null && near(doge.net_usd as number, -70) && near(doge.gross_usd as number, 70),
    JSON.stringify(doge));
  await client.execute(`UPDATE meme_positions SET status='closed' WHERE id=${mid}`);
  const doge2 = await curLed(client, "meme", "DOGE");
  check("C-06", "C", "D-5: meme close removes the coin leg",
    doge2 !== null && near(doge2.net_usd as number, 0) && near(doge2.gross_usd as number, 0),
    JSON.stringify(doge2));
  // C-07..C-09 are implemented by D2-F01..F04 / D1-01..D1-06 / PF-05..PF-06;
  // their verdicts are copied into the matrix with `implemented_by`.
  check("C-07", "C", "D-5: currency maintenance on modify (implemented by D2-F01..F04 — all PASS)",
    results.filter((r) => ["D2-F01", "D2-F02", "D2-F03", "D2-F04"].includes(r.id)).every((r) => r.pass),
    "implemented_by=D2-F01,D2-F02,D2-F03,D2-F04");
  check("C-08", "C", "D-5: currency maintenance on delete (implemented by D1-01,D1-02,D1-04,D1-06 — all PASS)",
    results.filter((r) => ["D1-01", "D1-02", "D1-04", "D1-06"].includes(r.id)).every((r) => r.pass),
    "implemented_by=D1-01,D1-02,D1-04,D1-06");
  check("C-09", "C", "D-5: permit-forgery attempts against the currency ledger (implemented by PF-05,PF-06 — both PASS)",
    results.filter((r) => ["PF-05", "PF-06"].includes(r.id)).every((r) => r.pass),
    "implemented_by=PF-05,PF-06");
  check("C-10", "C", "D-5: modify-consistency (implemented by D2-F01..F07,D2-M01..M06 — all PASS)",
    results.filter((r) => r.id.startsWith("D2-")).every((r) => r.pass),
    "implemented_by=D2-*");
  await resetAll();
  await client.execute(`DELETE FROM positions WHERE id=${id}`);
}

// ================= CC: concurrency =================
{
  // CC-01: two connections racing inserts on the SAME base currency.
  await resetAll();
  const cA = createClient({ url: `file:${DB_PATH}` });
  const cB = createClient({ url: `file:${DB_PATH}` });
  const [rA, rB] = await Promise.allSettled([
    fx(cA, "EUR/USD", "buy", 0.1, 1.08, "cc-01a"),
    fx(cB, "EUR/GBP", "buy", 0.1, 0.85, "cc-01b"),
  ]);
  const eur = await curLed(client, "forex", "EUR");
  const con = await verifyLedgerConsistency(db as never);
  check("CC-01", "CC", "parallel inserts racing the same currency row both land, EUR leg is the exact sum",
    rA.status === "fulfilled" && rB.status === "fulfilled" && eur !== null && near(eur.net_usd as number, 19300) && near(eur.gross_usd as number, 19300) && con.ok,
    JSON.stringify({ rA: rA.status, rB: rB.status, eur, mismatches: con.mismatches }));

  // CC-02: two connections racing deletes of the same currency's positions.
  const rows = await q(client, "SELECT id FROM positions WHERE status='open'");
  const [dA, dB] = await Promise.allSettled([
    cA.execute(`DELETE FROM positions WHERE id=${(rows[0] as { id: number }).id}`),
    cB.execute(`DELETE FROM positions WHERE id=${(rows[1] as { id: number }).id}`),
  ]);
  const eur2 = await curLed(client, "forex", "EUR");
  const con2 = await verifyLedgerConsistency(db as never);
  check("CC-02", "CC", "parallel deletes racing the same currency row leave ledgers exactly recomputed",
    dA.status === "fulfilled" && dB.status === "fulfilled" && eur2 !== null && near(eur2.net_usd as number, 0) && con2.ok,
    JSON.stringify({ dA: dA.status, dB: dB.status, eur2, mismatches: con2.mismatches }));

  // CC-03/CC-04: parallel audit deletes and ledger forgeries — all rejected.
  await writeAuditEvent(db as never, "tester", "cc_event", "positions", null, null, { n: 1 });
  const [aA, aB] = await Promise.allSettled([
    cA.execute("DELETE FROM audit_events WHERE seq=2"),
    cB.execute("DELETE FROM audit_events WHERE seq=2"),
  ]);
  const auditCount = (await q(client, "SELECT COUNT(*) AS n FROM audit_events"))[0]!.n as number;
  check("CC-03", "CC", "parallel audit deletes from two connections both rejected, rows intact",
    aA.status === "rejected" && aB.status === "rejected" && auditCount >= 2,
    `aA=${aA.status} aB=${aB.status} count=${auditCount}`);
  await cA.execute("UPDATE ledger_permit SET flag=1");
  const [fA, fB] = await Promise.allSettled([
    cA.execute("UPDATE exposure_ledger SET total_notional_usd=424242 WHERE server='forex'"),
    cB.execute("UPDATE exposure_ledger SET total_notional_usd=424242 WHERE server='forex'"),
  ]);
  await client.execute("UPDATE ledger_permit SET flag=0");
  const ledAfter = await fxLed();
  check("CC-04", "CC", "parallel permit-flipped forgeries from two connections both rejected, ledger unchanged",
    fA.status === "rejected" && fB.status === "rejected" && ledAfter.open_count === 0 && near(ledAfter.total_notional_usd as number, 0),
    `fA=${fA.status} fB=${fB.status} led=${JSON.stringify(ledAfter)}`);
  await resetAll();

  // CC-05: multi-process hammer — 6 processes x 5 rounds racing inserts.
  const HAMMER_DB = "/tmp/remediation-0012b-hammer.db";
  rmSync(HAMMER_DB, { force: true });
  const hClient = createClient({ url: `file:${HAMMER_DB}` });
  for (const f of allFiles) await applyMigrationFile(hClient, f);
  await seed(hClient);
  const hDb = drizzle(hClient, { schema });
  const workerPath = new URL("./hammer-worker-0012b.ts", import.meta.url).pathname;
  const procs = [];
  for (let w = 0; w < 6; w++) {
    procs.push(Bun.spawn([process.execPath, workerPath, HAMMER_DB, String(w)], { stdout: "pipe", stderr: "pipe" }));
  }
  const summaries: string[] = [];
  for (const p of procs) {
    await p.exited;
    summaries.push(await new Response(p.stdout).text());
  }
  const hCon = await verifyLedgerConsistency(hDb as never);
  const hLed = await fxLed(hClient);
  const hCount = (await q(hClient, "SELECT COUNT(*) AS n FROM positions WHERE status='open'"))[0]!.n as number;
  check("CC-05", "CC", "multi-process hammer (6 procs x 5 rounds): no overshoot, ledger == recompute",
    hCon.ok === true && (hLed.open_count as number) <= 3 && near(hLed.total_lots as number, hCount * 0.1, 1e-9) && (hLed.total_lots as number) <= 0.9,
    `led=${JSON.stringify(hLed)} open=${hCount} consistency=${hCon.ok} workers=${summaries.join("").trim()}`);
}

// ================= MG: migration preservation =================
{
  // MG-01: 0021 DB with legacy rows -> apply 0022+0023 -> rows + ledgers preserved.
  const MG_DB = "/tmp/remediation-0012b-mg01.db";
  rmSync(MG_DB, { force: true });
  const mgClient = createClient({ url: `file:${MG_DB}` });
  await applyUpTo(mgClient, "0021_remediation_trial_protocol.sql");
  await seed(mgClient);
  await fx(mgClient, "EUR/USD", "buy", 0.1, 1.08, "mg-01a");
  await fx(mgClient, "USD/JPY", "sell", 0.1, 160.6, "mg-01b");
  await fx(mgClient, "GBP/USD", "buy", 0.1, 1.27, "mg-01c", "closed");
  await mm(mgClient, "DOGE", "buy", 50, 0.05, "mg-01d");
  await mm(mgClient, "SHIB", "sell", 74.8, 0.0000033, "mg-01e");
  await mm(mgClient, "PEPE", "buy", 40, 0.0000037, "mg-01f", "closed");
  const preFx = await fxLed(mgClient);
  const preMm = await mmLed(mgClient);
  const preCount = (await q(mgClient, "SELECT COUNT(*) AS n FROM positions"))[0]!.n as number;
  const preMaxId = (await q(mgClient, "SELECT MAX(id) AS m FROM positions"))[0]!.m as number;
  for (const f of allFiles.filter((f) => f > "0021_remediation_trial_protocol.sql")) await applyMigrationFile(mgClient, f);
  const postFx = await fxLed(mgClient);
  const postMm = await mmLed(mgClient);
  const postCount = (await q(mgClient, "SELECT COUNT(*) AS n FROM positions"))[0]!.n as number;
  const newId = await fx(mgClient, "AUD/USD", "buy", 0.1, 0.65, "mg-01g");
  const mgDb = drizzle(mgClient, { schema });
  const mgCon = await verifyLedgerConsistency(mgDb as never);
  const mgInv = await checkTriggerInventory(mgDb as never);
  check("MG-01", "MG", "migration 0023 preserves legacy rows, ledgers and AUTOINCREMENT sequence",
    JSON.stringify(preFx) === JSON.stringify(postFx) && JSON.stringify(preMm) === JSON.stringify(postMm)
    && preCount === postCount && newId > (preMaxId as number) && mgCon.ok && mgInv.ok,
    `preFx=${JSON.stringify(preFx)} postFx=${JSON.stringify(postFx)} newId=${newId} prevMax=${preMaxId} consistency=${mgCon.ok} inventory=${mgInv.ok}`);

  // MG-02: violating legacy row fails the migration loudly, then re-apply succeeds after the fix.
  const MG2_DB = "/tmp/remediation-0012b-mg02.db";
  rmSync(MG2_DB, { force: true });
  const mg2Client = createClient({ url: `file:${MG2_DB}` });
  await applyUpTo(mg2Client, "0021_remediation_trial_protocol.sql");
  await seed(mg2Client);
  await fx(mg2Client, "EUR/USD", "buy", 0.5, 1.08, "mg-02a"); // violates the new 0.3 cap
  let applyFailed = false;
  try {
    for (const f of allFiles.filter((f) => f > "0021_remediation_trial_protocol.sql")) await applyMigrationFile(mg2Client, f);
  } catch (e) {
    applyFailed = String(e).includes("CHECK constraint failed");
  }
  check("MG-02a", "MG", "migration 0023 fails loudly on a legacy 0.5-lot row (fail-closed, no silent cap)",
    applyFailed, `applyFailed=${applyFailed}`);
  await mg2Client.execute("UPDATE positions SET lot_size=0.3 WHERE idempotency_key='mg-02a'");
  let reapplyOk = true;
  try {
    // Re-apply ONLY 0023: 0022 already applied in the first attempt and
    // is not idempotent (plain CREATE TABLE), so it must not be re-run.
    await applyMigrationFile(mg2Client, "0023_remediation_db_invariants.sql");
  } catch (e) {
    reapplyOk = false;
    console.log("re-apply error:", String(e).slice(0, 200));
  }
  const mg2Led = await fxLed(mg2Client);
  check("MG-02b", "MG", "after fixing the row, re-applying 0023 succeeds (migration is recoverable)",
    reapplyOk && mg2Led.open_count === 1 && near(mg2Led.total_lots as number, 0.3),
    `reapplyOk=${reapplyOk} led=${JSON.stringify(mg2Led)}`);
}

// Final invariant sweep on the main DB.
{
  const con = await verifyLedgerConsistency(db as never);
  const inv = await checkTriggerInventory(db as never);
  check("ZZ-01", "ZZ", "final sweep: main DB ledgers consistent, trigger inventory complete, permit at rest",
    con.ok && inv.ok && con.permitAtRest, JSON.stringify({ mismatches: con.mismatches, missing: inv.missing }));
}

// ================= Extended V2 matrix =================
const sqliteVersion = ((await q(client, "SELECT sqlite_version() AS v"))[0]!.v as string);
let libsqlVersion = "unknown";
try {
  libsqlVersion = (JSON.parse(readFileSync(new URL("../node_modules/@libsql/client/package.json", import.meta.url), "utf8")) as { version: string }).version;
} catch { /* keep unknown */ }
const v2raw = JSON.parse(readFileSync(new URL("../../evidence/f01-v2-matrix-rerun-2026-12-09.json", import.meta.url), "utf8")) as {
  counts: { total: number; PASS: number; FAIL: number; INCOMPLETE: number };
  cases: Array<{ id: string; candidate: string; title: string; status: string; detail?: unknown }>;
};
const carried = v2raw.cases.map((c) => ({
  id: `${c.candidate}-${c.id}`,
  group: "V2-carried",
  candidate: c.candidate,
  title: c.title,
  status: c.status,
  detail: c.detail ?? null,
  origin: "v2-rerun-2026-12-09",
  rerun_here: false,
  note: c.id === "M13" && c.candidate === "A1"
    ? "Known FAIL: the rejected A1 candidate's fail-open case — the reason A1 was rejected, not a regression."
    : c.candidate === "C" && ["M1", "M2", "M3"].includes(c.id)
      ? "Detection-only candidate C: PASS means the tamper succeeded as expected (demonstration)."
      : undefined,
}));
const fresh = results.map((r) => ({
  id: r.id,
  group: r.group,
  title: r.title,
  status: r.pass ? "PASS" : "FAIL",
  detail: r.detail,
  origin: "section12-p3-0012b",
  rerun_here: true,
}));
const allCases = [...carried, ...fresh];
const passCount = allCases.filter((c) => c.status === "PASS").length;
const failCount = allCases.filter((c) => c.status === "FAIL").length;
const matrix = {
  task: "Section 12 Phase 3 — extended V2 matrix (F-01 D-1..D-5 + permit forgery)",
  migration: "drizzle/0023_remediation_db_invariants.sql (renumbered from 0022: sibling Phase 2 took 0022 first)",
  run_at: new Date().toISOString(),
  bun: Bun.version,
  bun_note: "Programme pins Bun 1.3.10; no 1.3.10 binary exists in this environment (only /opt/hatch-image/bin/bun, 1.4.4). Recorded honestly as 1.4.4.",
  libsql_client: libsqlVersion,
  sqlite_version: sqliteVersion,
  d1_status: "UNVERIFIED — no D1 endpoint or deployment exists in this environment; nothing here is D1 proof.",
  counts: { total: allCases.length, PASS: passCount, FAIL: failCount, INCOMPLETE: 0 },
  carried_over: {
    source: "../../evidence/f01-v2-matrix-rerun-2026-12-09.json",
    counts: v2raw.counts,
    note: "The original 80 V2 cases run against the T-00 harness schema, not migrations 0001-0023; they are carried over verbatim (IDs prefixed by candidate). The A2-relevant cases are additionally RE-EXECUTED against 0023 as X-A2-* above (M1/M2/M3/M4/M5/M6/M14/M10/M11/M18/M20/M9/M12). M7/M7b (multi-process hammer) and M8a/M8b (SIGKILL crash/restart) are carried over only; CC-05 is the new-currency hammer on 0023.",
  },
  before_after: {
    "D-1": { before: "§11 P1 code reading: no pos_del/mpos_del trigger; hard DELETE of an open position leaves ledgers stale with no error.", after: "D1-01..D1-06: deletes recompute both ledgers exactly; closed deletes are no-ops." },
    "D-2": { before: "§11 P1 code reading: pos_mod/mpos_mod do not maintain currency_exposure_ledger; pos_reopen/mpos_reopen do not either.", after: "D2-F01..F08, D2-M01..M07: every exposure-relevant column (incl. reopen) maintains both ledgers." },
    "D-3": { before: "§11 P1 probe: DELETE FROM audit_events WHERE seq=1 -> rowsAffected=1, rows left 0; tail truncation UNDETECTABLE by verifyAuditChain.", after: "D3-01..D3-03: UPDATE/DELETE rejected by guards. D3-07: tail delete still undetectable by the chain — but D3-08 detects it via the external anchor. D3-11 OPEN: re-anchoring defeats the anchor." },
    "D-4": { before: "§11 P1: no upper notional CHECK; Meme total_lots cap effectively 999999999.", after: "D4-01..D4-15: per-position CHECKs (Forex lot <= 0.3, Meme notional <= $150) bind at the DB layer; aggregate Meme $450 emergent and proved." },
    "permit-forgery": { before: "§11 P1 probe: UPDATE ledger_permit SET flag=1 then UPDATE exposure_ledger SET total_notional_usd=424242 SUCCEEDS.", after: "PF-02/PF-03: the same attack is now REJECTED by the A2V value-verifying guard. PF-13: residual is DROP TRIGGER only, detected by recompute + inventory." },
  },
  method_notes: {
    concurrency: "CC-01..CC-04 use two live libsql connections with Promise.allSettled races; CC-05 spawns 6 real Bun processes (tests/hammer-worker-0012b.ts) against one file DB, autocommit + retry-on-BUSY.",
    demo_cases: "Cases prefixed DEMO (D3-07, D3-11, PF-13a) are demonstrations of an attack/residual: PASS means the attack behaved as documented (succeeded where prevention ends, or was detected where detection begins), not that the mechanism is good.",
    temp_permit: "PF-12 proves at runtime that a persistent guard trigger cannot read a temp table (SQLite binds trigger-body names to main). The temp-permit design is therefore rejected; A2V (permit + value verification) is the strengthening instead.",
  },
  cases: allCases,
};
const matrixPath = new URL("../../evidence/section12-p3-db-invariants-matrix.json", import.meta.url).pathname;
writeFileSync(matrixPath, JSON.stringify(matrix, null, 2));
const matrixHash = createHash("sha256").update(JSON.stringify(matrix)).digest("hex");
const evidence = {
  results, bun: Bun.version, libsql_client: libsqlVersion, sqlite_version: sqliteVersion,
  db: DB_PATH, migrations: allFiles,
  matrix_file: matrixPath, matrix_sha256: matrixHash,
  counts: matrix.counts,
};
writeFileSync(new URL("../../evidence/test-0012b-evidence.json", import.meta.url).pathname, JSON.stringify(evidence, null, 2));

const passed = results.filter((r) => r.pass).length;
console.log(`\n${passed}/${results.length} new cases passed — extended matrix ${passCount}/${allCases.length} PASS (${failCount} FAIL, incl. carried A1-M13) — matrix sha256 ${matrixHash}`);
console.log(`matrix: ${matrixPath}`);
process.exit(results.every((r) => r.pass) ? 0 : 1);
