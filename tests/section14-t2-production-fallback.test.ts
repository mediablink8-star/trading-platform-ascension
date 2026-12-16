/**
 * Section 14 Task 2 — Eliminate unsafe production fallback.
 * Runs ONLY against fresh temp databases + temp anchor files. Never
 * touches production. Run with Bun from the repo copy root:
 *   bun tests/section14-t2-production-fallback.test.ts
 *
 * Bun here reports its version from Bun.version at runtime (the
 * programme pins 1.3.10; only 1.4.4 exists in this environment).
 *
 * What is proven (each check is a row in the config matrix in
 * evidence/section14-t2-production-fallback.md):
 *   CFG-*  TRADING_SECURITY_MODE resolution (production / off /
 *          invalid / whitespace / case) + strict file store.
 *   G-*    executeEntry under every anchor configuration: unset,
 *          empty, directory, missing parent, corrupt file, no anchor,
 *          healthy anchor, in-memory store, invalid mode, off mode,
 *          mid-run replacement (different size AND same size+mtime),
 *          mid-run deletion, mid-run read-only remount, replay
 *          during an outage.
 *   S-*    settlePosition gating (blocked while the anchor is down;
 *          succeeds when healthy; off-mode half-commit residual).
 *          §17 Task B SUPERSEDES the S-01/S-03 refusals: settlement
 *          is Class 1 PROTECTIVE — it closes during an audit outage
 *          with its event in the durable emergency outbox.
 *   W-*    writeAuditEvent gating.
 *   T-*    startup verification: tickEngine/tickMeme DEGRADE to
 *          protective-only when the anchor cannot verify (§17 Task
 *          B supersedes the §14 T2 abort); the latch is per-process,
 *          keyed to the security config, and does not re-verify
 *          (per-entry gates are the backstop).
 *   F-*    env flips between restarts (in-process re-pin + a REAL
 *          subprocess restart probe, tests/section14-t2-restart-probe.ts).
 *   H-*    getHealth security reporting (effective mode, store type,
 *          path presence, productionReady) + no silent bootstrap in
 *          production mode.
 *   B-*    bypass audit: manual entry/close action paths, the
 *          mutate-then-audit residual (setKillSwitch), the single
 *          choke point (no direct position/audit inserts outside
 *          execution.ts), the unwired recoverPendingExecutions, and
 *          the learning consumer's classification.
 *
 * Results + the full config matrix are written to
 * ../../../evidence/section14-t2-test-results.json (the shared
 * remediation evidence dir when run from a worktree).
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { execSync, spawnSync } from "node:child_process";
import {
  existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync,
  utimesSync, writeFileSync,
} from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import {
  executeEntry, settlePosition, writeAuditEvent,
  setAuditAnchorGate, setIntegrityAnchorStore,
  assertProductionGate, assertStartupAnchorVerified, isStartupAnchorVerified,
  resetStartupAnchorVerification,
} from "../server/src/execution";
import {
  resolveAuditAnchorStore, FileAuditAnchorStore,
  verifyAnchorStatus, AnchorVerificationError,
} from "../server/src/auditAnchor";
import { anchorAuditHead, InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import {
  resolveSecurityConfig, resolveSecurityMode,
  setSecurityConfig, resetSecurityConfig, getSecurityConfig,
  SecurityConfigError,
} from "../server/src/securityMode";
import { processSettlementOutbox } from "../server/src/learning";

// Merge M4 (§27 fail-closed default, W4): this suite runs unconfigured on
// disposable DBs with file anchors in /tmp — a local-only harness. Its
// "production" is a security-mode flag, not a real deployment: the checks
// under test are the anchor/production-fallback rules (whether an entry is
// allowed given the anchor state and mode), and the freeze authority leg
// is orthogonal to them — the suite predates the freeze authority and
// never configures it. Without the opt-in the fail-closed default refuses
// every entry at the authority leg (G-07/G-10/G-12a fail with
// freeze_state_unverified_by_authority) before the anchor logic is
// reached. The opt-in restores exactly the pre-W4 conditions so the
// anchor/mode legs decide; no check in this file pins the
// unconfigured-refusal reason, and the authority leg itself is covered by
// section27-artifact and section26-r253-startup.
process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const BUN_VERSION: string = (globalThis as unknown as { Bun: { version: string } }).Bun.version;
const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const SRC_DIR = new URL("../server/src/", import.meta.url).pathname;
const EVIDENCE_PATH = new URL("../../evidence/section14-t2-test-results.json", import.meta.url).pathname;
const PROBE_PATH = new URL("./section14-t2-restart-probe.ts", import.meta.url).pathname;
const TMP = "/tmp/s14-t2";
rmSync(TMP, { force: true, recursive: true });
mkdirSync(TMP, { recursive: true });

const results: { id: string; group: string; title: string; pass: boolean; detail: string }[] = [];
const skipped: { id: string; title: string; detail: string }[] = [];
function check(id: string, group: string, title: string, pass: boolean, detail = "") {
  results.push({ id, group, title, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} ${detail}`);
}
function skip(id: string, title: string, detail = "") {
  skipped.push({ id, title, detail });
  console.log(`SKIP ${id} ${title} ${detail}`);
}
async function expectThrow(
  id: string, group: string, title: string, fn: () => Promise<unknown>,
  match: RegExp, detail = "",
): Promise<string> {
  try {
    await fn();
    check(id, group, title, false, `expected a throw matching ${match} but the call succeeded ${detail}`);
    return "";
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    const ok = match.test(msg);
    check(id, group, title, ok, ok ? `threw: ${msg.slice(0, 160)}` : `threw the WRONG error: ${msg.slice(0, 160)} (wanted ${match})`);
    return msg;
  }
}

const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
async function applyMigration(client: ReturnType<typeof createClient>, file: string) {
  const sqlText = readFileSync(MIG_DIR + file, "utf8");
  const stmts = sqlText
    .split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
    .filter(Boolean);
  for (const s of stmts) await client.execute(s);
}

type TestDb = { client: ReturnType<typeof createClient>; db: ReturnType<typeof drizzle> };
async function freshDb(tag: string): Promise<TestDb> {
  const path = `${TMP}/${tag}.db`;
  rmSync(path, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  for (const f of MIG_FILES) await applyMigration(client, f);
  await client.execute("INSERT INTO account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 500, 500, 500, 500, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, updated_at) VALUES (1, 1000, 1000, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  return { client, db };
}
async function countRows(client: ReturnType<typeof createClient>, table: string): Promise<number> {
  const rows = await client.execute(`SELECT COUNT(*) n FROM ${table}`);
  return (rows.rows[0] as unknown as { n: number }).n;
}
async function seedMarketCache(client: ReturnType<typeof createClient>) {
  const now = Date.now();
  const data = JSON.stringify({
    pairs: {
      "EUR/USD": { price: 1.085, open: 1.08, history: [1.08, 1.081, 1.082, 1.083, 1.084, 1.085], source: "yahoo", priceAtMs: now, fetchedAtMs: now },
      "USD/JPY": { price: 150, open: 149.5, history: [149.5, 149.6, 149.7, 149.8, 149.9, 150], source: "yahoo", priceAtMs: now, fetchedAtMs: now },
      "GBP/USD": { price: 1.3, open: 1.29, history: [1.29, 1.292, 1.294, 1.296, 1.298, 1.3], source: "yahoo", priceAtMs: now, fetchedAtMs: now },
    },
    fetchedAt: now, attemptedAt: now,
  });
  await client.execute({
    sql: "INSERT INTO market_state (id, data, updated_at) VALUES (1, ?, unixepoch('now')*1000) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
    args: [data],
  });
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
// §28 viewer admission: direct executeEntry/settlePosition (and other
// internal entry points) refuse fabricated viewers; admit the honest
// fixture viewers through the real guards, matching their classes —
// owner via the owner guard, schedule via the tick guard.
requireOwnerHuman({ viewer: OWNER_HUMAN } as never);
requireOwnerOrSchedule({ viewer: SCHEDULE } as never);
function ctxFor(db: ReturnType<typeof drizzle>, viewer?: unknown) {
  const base: Record<string, unknown> = {
    db: () => db as never,
    invalidateQueries: () => {},
    agent: { spawnTask: async () => ({ ok: true }) },
  };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
const callAction = (db: ReturnType<typeof drizzle>, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);

/** Pin the process-wide security config for one scenario (the
 * equivalent of a process starting with this environment). Returns
 * the resolved config. */
function pinConfig(env: NodeJS.ProcessEnv) {
  resetSecurityConfig();
  const cfg = resolveSecurityConfig(env);
  setSecurityConfig(cfg);
  setAuditAnchorGate(cfg.anchor.kind === "file" ? cfg.anchor.store : null);
  setIntegrityAnchorStore(cfg.anchor.store);
  resetStartupAnchorVerification();
  return cfg;
}

const fxQuote = (pair: string, price: number) => ({
  instrument: pair, instrumentClass: "forex" as const, price,
  priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" as const,
});
async function attemptEntry(db: ReturnType<typeof drizzle>, tag: string, asset = "USD/JPY", price = 150) {
  return executeEntry({ db: () => db as never, viewer: OWNER_HUMAN } as never, {
    server: "forex", decisionId: null, idempotencyKey: `${tag}-entry-1`, origin: "manual",
    asset, direction: "buy", agentId: 1, agentName: "Jarvis",
    lotSize: 0.1, entryPrice: price, stopLoss: price - 0.3, takeProfit: price + 0.6,
    price: fxQuote(asset, price), provenance: "ai",
  });
}
async function openPosition(db: ReturnType<typeof drizzle>, tag: string) {
  const r = await attemptEntry(db, tag);
  if (!r.ok) throw new Error(`setup entry failed: ${JSON.stringify(r)}`);
  return (r as { positionId: number }).positionId;
}
function anchorPath(tag: string) {
  return `${TMP}/${tag}-anchor.jsonl`;
}

// ================= CFG — mode resolution =================
{
  const off = resolveSecurityMode({});
  check("CFG-01", "CFG", "TRADING_SECURITY_MODE unset → off, memory store", off.mode === "off", JSON.stringify(off));
  check("CFG-02", "CFG", "TRADING_SECURITY_MODE '' → off", resolveSecurityMode({ TRADING_SECURITY_MODE: "" }).mode === "off");
  check("CFG-03", "CFG", "TRADING_SECURITY_MODE '   ' → off", resolveSecurityMode({ TRADING_SECURITY_MODE: "   " }).mode === "off");
  check("CFG-04", "CFG", "TRADING_SECURITY_MODE 'production' → production", resolveSecurityMode({ TRADING_SECURITY_MODE: "production" }).mode === "production");
  check("CFG-05", "CFG", "TRADING_SECURITY_MODE ' Production ' → production (trim+case-insensitive)", resolveSecurityMode({ TRADING_SECURITY_MODE: " Production " }).mode === "production");
  check("CFG-06", "CFG", "TRADING_SECURITY_MODE 'off' → off", resolveSecurityMode({ TRADING_SECURITY_MODE: "off" }).mode === "off");
  const bad = resolveSecurityMode({ TRADING_SECURITY_MODE: "banana" });
  check("CFG-07", "CFG", "TRADING_SECURITY_MODE 'banana' → invalid, reason names the value",
    bad.mode === "invalid" && (bad.invalidReason ?? "").includes('"banana"'), bad.invalidReason ?? "");
  check("CFG-08", "CFG", "AUDIT_ANCHOR_PATH '   ' → memory (whitespace path = unset)",
    resolveAuditAnchorStore({ AUDIT_ANCHOR_PATH: "   " }).kind === "memory");
  const prodCfg = resolveSecurityConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: "/tmp/s14-t2/x.jsonl" });
  check("CFG-09", "CFG", "production + path → file store, strict re-read on",
    prodCfg.anchor.kind === "file" && (prodCfg.anchor.store as FileAuditAnchorStore).strict === true);
  const offCfg = resolveSecurityConfig({ AUDIT_ANCHOR_PATH: "/tmp/s14-t2/x.jsonl" });
  check("CFG-10", "CFG", "off + path → file store, strict re-read off",
    offCfg.anchor.kind === "file" && (offCfg.anchor.store as FileAuditAnchorStore).strict === false);
}

// ================= G — executeEntry under every anchor config =================
{
  // G-01: production, path unset → blocked, names AUDIT_ANCHOR_PATH, no writes at all.
  const { client, db } = await freshDb("g01");
  pinConfig({ TRADING_SECURITY_MODE: "production" });
  await expectThrow("G-01", "G", "production + AUDIT_ANCHOR_PATH unset → entry BLOCKED",
    () => attemptEntry(db, "g01"), /AUDIT_ANCHOR_PATH is unset/);
  check("G-01b", "G", "blocked entry wrote no position and no execution request",
    (await countRows(client, "positions")) === 0 && (await countRows(client, "execution_requests")) === 0);
  client.close();

  // G-02: production, path empty string → blocked the same way.
  const g02 = await freshDb("g02");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: "" });
  await expectThrow("G-02", "G", "production + AUDIT_ANCHOR_PATH '' → entry BLOCKED",
    () => attemptEntry(g02.db, "g02"), /AUDIT_ANCHOR_PATH is unset/);
  check("G-02b", "G", "blocked entry wrote no position", (await countRows(g02.client, "positions")) === 0);
  g02.client.close();

  // G-03: production, path is a directory → store-unavailable (EISDIR), blocked.
  const g03dir = `${TMP}/g03-anchor-dir`;
  mkdirSync(g03dir, { recursive: true });
  const g03 = await freshDb("g03");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: g03dir });
  await expectThrow("G-03", "G", "production + path is a directory → entry BLOCKED (store unavailable)",
    () => attemptEntry(g03.db, "g03"), /store unavailable/);
  check("G-03b", "G", "blocked entry wrote no position", (await countRows(g03.client, "positions")) === 0);
  g03.client.close();

  // G-04: production, path in a non-existent directory → no-anchor, blocked.
  const g04 = await freshDb("g04");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: `${TMP}/no-such-dir/anchor.jsonl` });
  await expectThrow("G-04", "G", "production + path in missing directory → entry BLOCKED (no anchor established)",
    () => attemptEntry(g04.db, "g04"), /no audit anchor established/);
  g04.client.close();

  // G-05: production, corrupt anchor file → store-unavailable, blocked.
  const g05path = anchorPath("g05");
  writeFileSync(g05path, "this is not json\nnor is this\n");
  const g05 = await freshDb("g05");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: g05path });
  await expectThrow("G-05", "G", "production + corrupt anchor file → entry BLOCKED (store unavailable)",
    () => attemptEntry(g05.db, "g05"), /store unavailable/);
  check("G-05b", "G", "blocked entry wrote no position", (await countRows(g05.client, "positions")) === 0);
  g05.client.close();

  // G-06: production, valid file, NO anchor yet → bootstrap window closed, blocked.
  const g06path = anchorPath("g06");
  const g06 = await freshDb("g06");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: g06path });
  await expectThrow("G-06", "G", "production + valid file, no anchor → entry BLOCKED (bootstrap closed)",
    () => attemptEntry(g06.db, "g06"), /no audit anchor established/);
  check("G-06b", "G", "no anchor file was created by the blocked attempt", !existsSync(g06path));
  g06.client.close();

  // G-07: production, valid file, anchor established → entry ALLOWED.
  const g07path = anchorPath("g07");
  const g07 = await freshDb("g07");
  const cfg07 = pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: g07path });
  const head07 = await anchorAuditHead(g07.db as never, cfg07.anchor.store);
  check("G-07a", "G", "owner bootstrap anchors the genesis head (seq 1)",
    head07?.seq === 1 && head07?.hash === "GENESIS", JSON.stringify(head07));
  const r07 = await attemptEntry(g07.db, "g07");
  check("G-07", "G", "production + established anchor → entry ALLOWED",
    r07.ok === true, JSON.stringify(r07));
  check("G-07b", "G", "allowed entry created exactly one position",
    (await countRows(g07.client, "positions")) === 1);
  g07.client.close();

  // G-08: production + an in-memory store is NEVER accepted as protection.
  const g08 = await freshDb("g08");
  const mem08 = new InMemoryAuditAnchorStore();
  resetSecurityConfig();
  setSecurityConfig({ mode: "production", modeRaw: "production", invalidReason: null, anchor: { kind: "memory", store: mem08, path: null } });
  setAuditAnchorGate(null);
  setIntegrityAnchorStore(mem08);
  resetStartupAnchorVerification();
  await expectThrow("G-08", "G", "production + in-memory anchor → entry BLOCKED (persistent anchor required)",
    () => attemptEntry(g08.db, "g08"), /requires a persistent audit anchor/);
  check("G-08b", "G", "blocked entry wrote no position", (await countRows(g08.client, "positions")) === 0);
  g08.client.close();

  // G-09: invalid TRADING_SECURITY_MODE → blocked, names the bad value.
  const g09path = anchorPath("g09");
  const g09 = await freshDb("g09");
  pinConfig({ TRADING_SECURITY_MODE: "banana", AUDIT_ANCHOR_PATH: g09path });
  const err09 = await expectThrow("G-09", "G", "TRADING_SECURITY_MODE 'banana' → entry BLOCKED (invalid config)",
    () => attemptEntry(g09.db, "g09"), /"banana"/);
  check("G-09b", "G", "invalid-mode error is a SecurityConfigError",
    err09.includes("invalid production security configuration"), err09.slice(0, 120));
  g09.client.close();

  // G-10: off mode, path unset → entry ALLOWED (the unsafe default, documented).
  const g10 = await freshDb("g10");
  pinConfig({});
  const r10 = await attemptEntry(g10.db, "g10");
  check("G-10", "G", "off mode + no anchor → entry ALLOWED (unsafe default, pre-existing)",
    r10.ok === true, JSON.stringify(r10));
  g10.client.close();

  // G-11 (merged §15): off mode, corrupt file armed → still blocked, as a
  // clean refusal. The pre-mutation gate (T3) refuses BEFORE any write
  // and falls through to the integrity gate, whose reason carries the
  // audit-anchor-store-unavailable code; reject() (T4) never throws, so
  // the caller sees a clean {ok:false}. No position, no request row
  // (the gate runs before the idempotency insert) — T4's durable
  // rejected-row expectation does not apply to the merged code, where
  // the refusal happens before any row exists.
  const g11path = anchorPath("g11");
  writeFileSync(g11path, "garbage\n");
  const g11 = await freshDb("g11");
  pinConfig({ AUDIT_ANCHOR_PATH: g11path });
  const r11 = await attemptEntry(g11.db, "g11");
  check("G-11", "G", "off mode + corrupt file armed → entry BLOCKED (clean {ok:false}, reason carries audit-anchor-store-unavailable)",
    r11.ok === false && /audit-anchor-store-unavailable/.test((r11 as { reason: string }).reason ?? ""),
    `refused via the integrity fall-through: ${JSON.stringify(r11).slice(0, 200)}`);
  check("G-11b", "G", "blocked entry wrote no position", (await countRows(g11.client, "positions")) === 0);
  check("G-11c", "G", "blocked entry wrote no execution request (pre-mutation gate refuses before the insert)", (await countRows(g11.client, "execution_requests")) === 0);
  g11.client.close();

  // G-12: production, anchor established, file REPLACED mid-run (different size) → blocked.
  const g12path = anchorPath("g12");
  const g12 = await freshDb("g12");
  const cfg12 = pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: g12path });
  await anchorAuditHead(g12.db as never, cfg12.anchor.store);
  const r12a = await attemptEntry(g12.db, "g12");
  check("G-12a", "G", "healthy anchor: first entry allowed", r12a.ok === true, JSON.stringify(r12a));
  writeFileSync(g12path, "tampered — not valid anchor json at all, much longer than the original record\n");
  await expectThrow("G-12", "G", "anchor file replaced mid-run (corrupt) → next entry BLOCKED",
    () => attemptEntry(g12.db, "g12b", "EUR/USD", 1.085), /store unavailable/);
  check("G-12b", "G", "replacement added no position", (await countRows(g12.client, "positions")) === 1);
  g12.client.close();

  // G-13: same-size + same-mtime replacement — strict re-read catches it.
  // The mtime is pinned to a fixed whole-second value first, so the
  // "same size + same mtime" shape is exact (a raw restore of the
  // original mtime loses sub-millisecond precision and would miss the
  // cache for the wrong reason).
  const g13path = anchorPath("g13");
  const g13 = await freshDb("g13");
  const cfg13 = pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: g13path });
  await anchorAuditHead(g13.db as never, cfg13.anchor.store);
  const orig13 = readFileSync(g13path, "utf8");
  const fixedTime = new Date(1700000000000);
  utimesSync(g13path, fixedTime, fixedTime);
  writeFileSync(g13path, "X".repeat(orig13.length));
  utimesSync(g13path, fixedTime, fixedTime);
  const st13b = statSync(g13path);
  check("G-13a", "G", "replacement preserves size and mtime (same-size+mtime attack shape)",
    st13b.size === orig13.length && st13b.mtimeMs === fixedTime.getTime(), `size ${st13b.size} mtimeMs ${st13b.mtimeMs}`);
  await expectThrow("G-13", "G", "same-size+same-mtime replacement → next entry BLOCKED (strict re-read)",
    () => attemptEntry(g13.db, "g13", "EUR/USD", 1.085), /store unavailable/);
  // G-13b: the same replacement is INVISIBLE to a non-strict store's cache.
  const lax = new FileAuditAnchorStore(g13path);
  writeFileSync(g13path, orig13); // restore the valid file
  utimesSync(g13path, fixedTime, fixedTime);
  const headLax1 = await lax.getHead();
  check("G-13b", "G", "non-strict store reads the valid head (cache primed)",
    headLax1?.seq === 1, JSON.stringify(headLax1));
  writeFileSync(g13path, "Y".repeat(orig13.length));
  utimesSync(g13path, fixedTime, fixedTime);
  const headLax2 = await lax.getHead();
  check("G-13c", "G", "non-strict store returns the STALE cached head after same-size+mtime replacement (why strict exists)",
    headLax2?.seq === 1, JSON.stringify(headLax2));
  const strictStore = new FileAuditAnchorStore(g13path, { strict: true });
  await expectThrow("G-13d", "G", "strict store re-reads and rejects the same replacement",
    () => strictStore.getHead(), /corrupt/);
  g13.client.close();

  // G-14: anchor file DELETED mid-run after holding records → blocked.
  const g14path = anchorPath("g14");
  const g14 = await freshDb("g14");
  const cfg14 = pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: g14path });
  await anchorAuditHead(g14.db as never, cfg14.anchor.store);
  const r14a = await attemptEntry(g14.db, "g14");
  check("G-14a", "G", "healthy anchor: first entry allowed", r14a.ok === true, JSON.stringify(r14a));
  rmSync(g14path);
  await expectThrow("G-14", "G", "anchor file deleted mid-run → next entry BLOCKED (outage, not silent un-anchor)",
    () => attemptEntry(g14.db, "g14b", "EUR/USD", 1.085), /store unavailable|disappeared/);
  g14.client.close();

  // G-16: replay of an already-committed idempotency key during an outage is refused too.
  const g16path = anchorPath("g16");
  const g16 = await freshDb("g16");
  const cfg16 = pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: g16path });
  await anchorAuditHead(g16.db as never, cfg16.anchor.store);
  const r16a = await attemptEntry(g16.db, "g16");
  check("G-16a", "G", "healthy anchor: entry committed", r16a.ok === true, JSON.stringify(r16a));
  writeFileSync(g16path, "corrupt\n");
  await expectThrow("G-16", "G", "replay during anchor outage → REFUSED (fail-closed, retry after restore)",
    () => attemptEntry(g16.db, "g16"), /store unavailable/);
  check("G-16b", "G", "refused replay created no duplicate position",
    (await countRows(g16.client, "positions")) === 1);
  g16.client.close();
}

// ================= G-15 — anchor store readable but not appendable =================
{
  const roDir = `${TMP}/ro-mount`;
  const roPath = `${roDir}/anchor.jsonl`;
  mkdirSync(roDir, { recursive: true });
  rmSync(roPath, { force: true });
  const g15 = await freshDb("g15");
  const cfg15 = pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: roPath });
  await anchorAuditHead(g15.db as never, cfg15.anchor.store);
  const r15a = await attemptEntry(g15.db, "g15");
  check("G-15a", "G", "healthy anchor on writable mount: entry allowed", r15a.ok === true, JSON.stringify(r15a));
  let mounted = false;
  try {
    execSync(`mount --bind ${roDir} ${roDir} && mount -o remount,ro,bind ${roDir}`, { stdio: "pipe" });
    mounted = true;
  } catch (e) {
    skip("G-15", "anchor file on a read-only remount → entry BLOCKED (not writable)", `bind mount unavailable in this environment: ${(e as Error).message.slice(0, 120)}`);
  }
  try {
    if (mounted) {
      await expectThrow("G-15", "G", "anchor file on a read-only remount → entry BLOCKED (not writable)",
        () => attemptEntry(g15.db, "g15b", "EUR/USD", 1.085), /not writable/);
      check("G-15b", "G", "blocked entry wrote no position", (await countRows(g15.client, "positions")) === 1);
    }
  } finally {
    if (mounted) {
      try { execSync(`umount ${roDir}`, { stdio: "pipe" }); } catch { /* best effort cleanup */ }
    }
  }
  g15.client.close();
}

// ================= S — settlement gating =================
{
  // S-01: production, anchor lost after the position opened → settle
  // SUCCEEDS (§17 Task B supersedes the §14 T2 refusal: settlement
  // is Class 1 PROTECTIVE — it closes during an audit outage and
  // its event enters the durable emergency outbox, never refused).
  const s01path = anchorPath("s01");
  const s01 = await freshDb("s01");
  const cfg01 = pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: s01path });
  await anchorAuditHead(s01.db as never, cfg01.anchor.store);
  const posId = await openPosition(s01.db, "s01");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: anchorPath("s01-fresh") }); // no anchor on the fresh path
  let s01res: { ok: boolean; pnl?: number; auditOutboxed?: boolean } = { ok: false };
  let s01throw = "";
  try {
    s01res = await settlePosition({ db: () => s01.db as never, viewer: SCHEDULE } as never, "forex", posId, 151, "test exit", "s01-settle-1") as { ok: boolean; pnl?: number; auditOutboxed?: boolean };
  } catch (e) {
    s01throw = e instanceof Error ? e.message : String(e);
  }
  const posRow = (await s01.client.execute(`SELECT status FROM positions WHERE id = ${posId}`)).rows[0] as unknown as { status: string };
  check("S-01", "S", "§17-B: production + anchor lost → settle SUCCEEDS (protective) with its event outboxed",
    s01res.ok === true && s01res.auditOutboxed === true && posRow.status === "closed", s01throw ? `THREW: ${s01throw}` : JSON.stringify(s01res));
  const balRow = (await s01.client.execute("SELECT balance FROM account WHERE id = 1")).rows[0] as unknown as { balance: number };
  check("S-01b", "S", "settled position moved the money (balance = 500 + pnl)",
    balRow.balance === 500 + (s01res.pnl ?? 0), `balance=${balRow.balance} pnl=${s01res.pnl}`);
  const s01out = (await s01.client.execute("SELECT COUNT(*) n FROM emergency_outbox WHERE action='position_settled' AND status='pending'")).rows[0] as unknown as { n: number };
  const s01aud = (await s01.client.execute("SELECT COUNT(*) n FROM audit_events WHERE action='position_settled'")).rows[0] as unknown as { n: number };
  check("S-01c", "S", "no audit row yet; exactly 1 pending outbox event",
    s01aud.n === 0 && s01out.n === 1, `auditRows=${s01aud.n} outboxPending=${s01out.n}`);
  s01.client.close();

  // S-02: production, healthy anchor → settle succeeds.
  const s02path = anchorPath("s02");
  const s02 = await freshDb("s02");
  const cfg02 = pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: s02path });
  await anchorAuditHead(s02.db as never, cfg02.anchor.store);
  const pos02 = await openPosition(s02.db, "s02");
  const settled = await settlePosition({ db: () => s02.db as never, viewer: SCHEDULE } as never, "forex", pos02, 151, "test exit", "s02-settle-1");
  check("S-02", "S", "production + healthy anchor → settle SUCCEEDS",
    settled.ok === true && (settled as { pnl: number }).pnl > 0, JSON.stringify(settled));
  s02.client.close();

  // S-03 (CLOSED §15 T3, SUPERSEDED §17 Task B): settlement no
  // longer half-commits when the audit write fails — and it is no
  // longer refused either. Settlement is Class 1 PROTECTIVE: the
  // close lands and its event enters the durable emergency outbox.
  const s03path = anchorPath("s03");
  writeFileSync(s03path, "garbage\n");
  const s03 = await freshDb("s03");
  pinConfig({ AUDIT_ANCHOR_PATH: s03path }); // off mode, corrupt store armed
  // Open the position with the gate disarmed, then arm the corrupt store.
  setAuditAnchorGate(null);
  setIntegrityAnchorStore(new InMemoryAuditAnchorStore());
  const pos03 = await openPosition(s03.db, "s03");
  const balBefore03 = Number((await s03.client.execute("SELECT balance FROM account WHERE id=1")).rows[0].balance);
  setAuditAnchorGate(new FileAuditAnchorStore(s03path));
  setIntegrityAnchorStore(new FileAuditAnchorStore(s03path));
  let res03: { ok: boolean; reason?: string; pnl?: number; auditOutboxed?: boolean };
  try {
    res03 = await settlePosition({ db: () => s03.db as never, viewer: SCHEDULE } as never, "forex", pos03, 151, "test exit", "s03-settle-1");
  } catch (e) {
    res03 = { ok: false, reason: `THREW (regression — settle must not throw): ${e instanceof Error ? e.message : String(e)}` };
  }
  const pos03Row = (await s03.client.execute(`SELECT status, pnl FROM positions WHERE id = ${pos03}`)).rows[0] as unknown as { status: string; pnl: number };
  const balAfter03 = Number((await s03.client.execute("SELECT balance FROM account WHERE id=1")).rows[0].balance);
  const settledRows03 = Number((await s03.client.execute("SELECT COUNT(*) n FROM audit_events WHERE action='position_settled'")).rows[0].n);
  const outboxRows03 = Number((await s03.client.execute("SELECT COUNT(*) n FROM emergency_outbox WHERE action='position_settled' AND status='pending'")).rows[0].n);
  check("S-03", "S", "§17-B: settlement audit failure no longer refuses the close — position closed, balance moved by exactly the pnl, no audit row yet, exactly 1 pending outbox event",
    res03.ok === true && res03.auditOutboxed === true && pos03Row.status === "closed" && pos03Row.pnl === res03.pnl && balAfter03 === balBefore03 + (res03.pnl ?? 0) && settledRows03 === 0 && outboxRows03 === 1,
    `ok=${res03.ok} reason=${(res03.reason ?? "").slice(0, 90)}; position status=${pos03Row.status} pnl=${pos03Row.pnl} balance ${balBefore03}->${balAfter03} settledRows=${settledRows03} outboxPending=${outboxRows03}`);
  s03.client.close();
}

// ================= W — audit-write gating =================
{
  // W-01: production, no anchor → writeAuditEvent throws, no row written.
  const w01 = await freshDb("w01");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: anchorPath("w01") });
  const before01 = await countRows(w01.client, "audit_events");
  await expectThrow("W-01", "W", "production + no anchor → writeAuditEvent BLOCKED",
    () => writeAuditEvent(w01.db as never, "owner", "probe_write", "probe", null, null, { x: 1 }),
    /no audit anchor established/);
  check("W-01b", "W", "blocked audit write added no row",
    (await countRows(w01.client, "audit_events")) === before01, `before=${before01}`);
  w01.client.close();

  // W-02: production, healthy anchor → writeAuditEvent succeeds.
  const w02path = anchorPath("w02");
  const w02 = await freshDb("w02");
  const cfg02 = pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: w02path });
  await anchorAuditHead(w02.db as never, cfg02.anchor.store);
  const id02 = await writeAuditEvent(w02.db as never, "owner", "probe_write", "probe", null, null, { x: 1 });
  check("W-02", "W", "production + healthy anchor → writeAuditEvent SUCCEEDS",
    typeof id02 === "number" && id02 > 0, `id=${id02}`);
  w02.client.close();

  // W-03: invalid mode → writeAuditEvent throws SecurityConfigError.
  const w03 = await freshDb("w03");
  pinConfig({ TRADING_SECURITY_MODE: "banana", AUDIT_ANCHOR_PATH: anchorPath("w03") });
  await expectThrow("W-03", "W", "invalid mode → writeAuditEvent BLOCKED",
    () => writeAuditEvent(w03.db as never, "owner", "probe_write", "probe", null, null, { x: 1 }),
    /invalid production security configuration/);
  w03.client.close();
}

// ================= T — startup verification (tick workers) =================
{
  // T-01: production, no anchor → tickEngine DEGRADES to
  // protective-only (§17 Task B supersedes the §14 T2 abort: the
  // tick must not die at startup when audit is unavailable — it
  // runs its protective work and refuses new risk instead).
  const t01 = await freshDb("t01");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: anchorPath("t01") });
  const t01res = await callAction(t01.db, "tickEngine", SCHEDULE, {}) as { ok: boolean; opened: number; closed: number };
  check("T-01", "T", "§17-B: production + no anchor → tickEngine DEGRADES to protective-only (ok:true, opened:0), never throws",
    t01res.ok === true && t01res.opened === 0, JSON.stringify(t01res));
  const t01logs = (await t01.client.execute("SELECT COUNT(*) n FROM logs WHERE message LIKE '%protective-only%'")).rows[0] as unknown as { n: number };
  check("T-01b", "T", "degraded tick logged its protective-only mode loudly",
    t01logs.n >= 1, `protective-only log rows=${t01logs.n}`);
  check("T-01c", "T", "degraded tick opened no positions", (await countRows(t01.client, "positions")) === 0);
  check("T-01d", "T", "failed startup verification did NOT latch", isStartupAnchorVerified() === false);
  t01.client.close();

  // T-02: production, healthy anchor → tick runs, latches, second tick runs too.
  const t02path = anchorPath("t02");
  const t02 = await freshDb("t02");
  const cfg02 = pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: t02path });
  await anchorAuditHead(t02.db as never, cfg02.anchor.store);
  await seedMarketCache(t02.client);
  const tick1 = await callAction(t02.db, "tickEngine", SCHEDULE, {}) as { ok: boolean; opened: number; closed: number };
  check("T-02", "T", "production + healthy anchor → tickEngine RUNS",
    tick1.ok === true && tick1.opened === 0 && tick1.closed === 0, JSON.stringify(tick1));
  check("T-02b", "T", "successful startup verification latched", isStartupAnchorVerified() === true);
  const tick2 = await callAction(t02.db, "tickEngine", SCHEDULE, {}) as { ok: boolean; opened: number; closed: number };
  check("T-02c", "T", "second tick runs (latch held)", tick2.ok === true, JSON.stringify(tick2));

  // T-03: latch is NOT re-verification — corrupt the anchor after latching.
  writeFileSync(t02path, "corrupt after latch\n");
  await expectThrow("T-03", "T", "anchor corrupted after latch → production gate throws again",
    () => assertProductionGate(t02.db as never), /store unavailable/);
  check("T-03b", "T", "startup latch still reports verified (latch ≠ re-verification)",
    isStartupAnchorVerified() === true);
  await expectThrow("T-03c", "T", "per-entry gate is the backstop: entry blocked despite the latch",
    () => attemptEntry(t02.db, "t02c", "EUR/USD", 1.085), /store unavailable/);
  t02.client.close();

  // T-04: tickMeme degrades identically (§17 Task B; the old
  // BLOCKED expectation was a false pass — the tick-startup latch
  // was not keyed to the security config, so T-02's healthy latch
  // let this tick run as healthy and a later gate threw the
  // expected error for the wrong reason; the latch is now keyed,
  // so this tick genuinely re-verifies and degrades).
  const t04 = await freshDb("t04");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: anchorPath("t04") });
  const t04res = await callAction(t04.db, "tickMeme", SCHEDULE, {}) as { ok: boolean; opened: number; closed: number };
  check("T-04", "T", "§17-B: production + no anchor → tickMeme DEGRADES to protective-only (ok:true, opened:0), never throws",
    t04res.ok === true && t04res.opened === 0, JSON.stringify(t04res));
  check("T-04b", "T", "degraded meme tick opened no meme positions",
    (await countRows(t04.client, "meme_positions")) === 0);
  t04.client.close();
}

// ================= F — env flips between restarts =================
{
  // F-01 (in-process re-pin = new process's fresh store): file → memory.
  const f01path = anchorPath("f01");
  const f01 = await freshDb("f01");
  const cfg01 = pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: f01path });
  await anchorAuditHead(f01.db as never, cfg01.anchor.store);
  const r01a = await attemptEntry(f01.db, "f01");
  check("F-01a", "F", "restart 1 (file anchor): entry allowed", r01a.ok === true, JSON.stringify(r01a));
  pinConfig({ TRADING_SECURITY_MODE: "production" }); // restart: AUDIT_ANCHOR_PATH unset
  await expectThrow("F-01", "F", "restart 2 (path unset → memory) → entry BLOCKED",
    () => attemptEntry(f01.db, "f01b", "EUR/USD", 1.085), /requires a persistent audit anchor/);
  await expectThrow("F-01b", "F", "restart 2 (path unset → memory) → audit write BLOCKED",
    () => writeAuditEvent(f01.db as never, "owner", "probe_write", "probe", null, null, {}),
    /requires a persistent audit anchor/);
  f01.client.close();

  // F-02: memory → file. Off-mode trading, then production with a fresh file.
  const f02path = anchorPath("f02");
  const f02 = await freshDb("f02");
  pinConfig({}); // off mode, memory anchor
  const r02a = await attemptEntry(f02.db, "f02");
  check("F-02a", "F", "restart 1 (off, memory): entry allowed", r02a.ok === true, JSON.stringify(r02a));
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: f02path }); // restart: fresh file
  await expectThrow("F-02", "F", "restart 2 (production, fresh file, populated log) → entry BLOCKED until re-anchor",
    () => attemptEntry(f02.db, "f02b", "EUR/USD", 1.085), /no audit anchor established/);
  const re02 = await callAction(f02.db, "reanchorAudit", OWNER_HUMAN, {}) as { anchoredSeq: number; detail: string };
  check("F-02b", "F", "owner reanchorAudit unblocks the fresh file (first anchor on a populated log)",
    re02.anchoredSeq > 1 && /first anchor on a log/.test(re02.detail), JSON.stringify(re02));
  const r02b = await attemptEntry(f02.db, "f02c", "EUR/USD", 1.085);
  check("F-02c", "F", "after owner re-anchor → entry ALLOWED", r02b.ok === true, JSON.stringify(r02b));
  f02.client.close();

  // F-03: REAL subprocess restarts — the probe re-resolves config at module load.
  const f03path = anchorPath("f03");
  const f03dbPath = `${TMP}/f03-probe.db`;
  {
    const { client, db } = await freshDb("f03-probe");
    const cfg03 = pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: f03path });
    await anchorAuditHead(db as never, cfg03.anchor.store);
    client.close();
  }
  const runProbe = (env: Record<string, string | undefined>) => {
    const merged: Record<string, string> = {};
    for (const [k, v] of Object.entries(process.env)) if (v !== undefined) merged[k] = v;
    for (const [k, v] of Object.entries(env)) {
      if (v === undefined) delete merged[k];
      else merged[k] = v;
    }
    const out = spawnSync("bun", [PROBE_PATH, "--db", f03dbPath], { env: merged, encoding: "utf8" });
    if (out.status !== 0) throw new Error(`probe failed (status ${out.status}): ${(out.stderr as string).slice(0, 300)}`);
    return JSON.parse(out.stdout as string) as {
      mode: string; anchorKind: string; anchorPathConfigured: boolean;
      allowed: boolean; error: string; auditBefore: number; auditAfter: number;
    };
  };
  const pA = runProbe({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: f03path });
  check("F-03a", "F", "real restart, production + valid anchor file → probe write ALLOWED",
    pA.mode === "production" && pA.anchorKind === "file" && pA.allowed === true && pA.auditAfter === pA.auditBefore + 1, JSON.stringify(pA));
  const pB = runProbe({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: undefined });
  check("F-03", "F", "real restart, production + path unset (file→memory flip) → probe write BLOCKED",
    pB.mode === "production" && pB.anchorKind === "memory" && pB.allowed === false && /persistent audit anchor/.test(pB.error) && pB.auditAfter === pB.auditBefore, JSON.stringify(pB));
  const pC = runProbe({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: anchorPath("f03-fresh") });
  check("F-03b", "F", "real restart, production + fresh file (memory→file flip) → probe write BLOCKED",
    pC.mode === "production" && pC.anchorKind === "file" && pC.allowed === false && /no audit anchor established/.test(pC.error) && pC.auditAfter === pC.auditBefore, JSON.stringify(pC));
}

// ================= H — getHealth security reporting =================
{
  type Health = {
    integrity: {
      auditAnchor: string; auditDetail: string | null; unanchoredEvents: number;
      security: {
        mode: string; anchorStore: string; anchorPathConfigured: boolean;
        productionReady: boolean; productionBlockReason: string | null; startupVerified: boolean;
      };
    };
  };
  const getHealth = (db: ReturnType<typeof drizzle>) =>
    callAction(db, "getHealth", OWNER_HUMAN, {}) as Promise<Health>;

  // H-01: production, no anchor → failed, not ready, and health did NOT bootstrap.
  const h01path = anchorPath("h01");
  const h01 = await freshDb("h01");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: h01path });
  const hh01 = await getHealth(h01.db);
  check("H-01", "H", "production + no anchor → getHealth reports failed + not productionReady",
    hh01.integrity.auditAnchor === "failed"
    && hh01.integrity.security.mode === "production"
    && hh01.integrity.security.anchorStore === "file"
    && hh01.integrity.security.anchorPathConfigured === true
    && hh01.integrity.security.productionReady === false
    && (hh01.integrity.security.productionBlockReason ?? "").includes("not verified"),
    JSON.stringify(hh01.integrity.security));
  check("H-01b", "H", "getHealth did NOT silently bootstrap an anchor (no file created)",
    !existsSync(h01path), `auditDetail=${hh01.integrity.auditDetail ?? ""}`);

  // H-02: production, healthy anchor → ok + ready; anchor advances on the read.
  const cfg02 = getSecurityConfig();
  await anchorAuditHead(h01.db as never, cfg02.anchor.store);
  await writeAuditEvent(h01.db as never, "owner", "probe_write", "probe", null, null, {});
  const hh02 = await getHealth(h01.db);
  const anchorLines = readFileSync(h01path, "utf8").split("\n").filter(Boolean);
  check("H-02", "H", "production + healthy anchor → getHealth reports ok + productionReady",
    hh02.integrity.auditAnchor === "ok"
    && hh02.integrity.security.productionReady === true
    && hh02.integrity.security.productionBlockReason === null,
    JSON.stringify(hh02.integrity.security));
  check("H-02b", "H", "healthy getHealth advanced the anchor to the current head (2 records)",
    anchorLines.length === 2 && JSON.parse(anchorLines[1]!).seq === 2, `records=${anchorLines.length}`);
  h01.client.close();

  // H-03: off mode → honest unsafe-default report, genesis auto-anchor preserved.
  const h03 = await freshDb("h03");
  pinConfig({});
  const hh03 = await getHealth(h03.db);
  check("H-03", "H", "off mode → security.mode off, productionReady true with an honest reason, genesis auto-anchored",
    hh03.integrity.security.mode === "off"
    && hh03.integrity.security.anchorStore === "memory"
    && hh03.integrity.security.anchorPathConfigured === false
    && hh03.integrity.security.productionReady === true
    && (hh03.integrity.security.productionBlockReason ?? "").includes("off")
    && hh03.integrity.auditAnchor === "anchored",
    JSON.stringify(hh03.integrity.security));
  h03.client.close();

  // H-04: invalid mode → reported, not ready.
  const h04 = await freshDb("h04");
  pinConfig({ TRADING_SECURITY_MODE: "banana" });
  const hh04 = await getHealth(h04.db);
  check("H-04", "H", "invalid mode → security.mode invalid, productionReady false, reason names the value",
    hh04.integrity.security.mode === "invalid"
    && hh04.integrity.security.productionReady === false
    && (hh04.integrity.security.productionBlockReason ?? "").includes('"banana"'),
    JSON.stringify(hh04.integrity.security));
  h04.client.close();

  // H-05: production, corrupt file → error, not ready.
  const h05path = anchorPath("h05");
  writeFileSync(h05path, "garbage\n");
  const h05 = await freshDb("h05");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: h05path });
  const hh05 = await getHealth(h05.db);
  check("H-05", "H", "production + corrupt file → getHealth reports error + not productionReady",
    hh05.integrity.auditAnchor === "error"
    && hh05.integrity.security.productionReady === false,
    JSON.stringify(hh05.integrity.security));
  h05.client.close();
}

// ================= B — bypass audit =================
{
  // B-01: the manual-entry ACTION path (not just the library) is gated.
  const b01 = await freshDb("b01");
  // A $100k book so risk sizing passes (0.5% of $500 is below the
  // instrument minimum lot) and the production gate is what blocks.
  await b01.client.execute("UPDATE account SET balance=100000, starting_balance=100000, peak_equity=100000, day_start_equity=100000 WHERE id=1");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: anchorPath("b01") });
  await seedMarketCache(b01.client);
  await expectThrow("B-01", "B", "production + no anchor → openManualPosition action BLOCKED",
    () => callAction(b01.db, "openManualPosition", OWNER_HUMAN, { pair: "EUR/USD", direction: "buy", lotSize: 1.0, stopLossPips: 60, takeProfitPips: 120 }),
    /no audit anchor established/);
  check("B-01b", "B", "blocked manual entry queued no broker order and no execution request",
    (await countRows(b01.client, "broker_orders")) === 0 && (await countRows(b01.client, "execution_requests")) === 0);
  b01.client.close();

  // B-01b: the manual-close ACTION path is protective (§17 Task B
  // supersedes the §14 T2 refusal: closing reduces exposure, so
  // the close SUCCEEDS during an audit outage with its event
  // outboxed, never refused).
  const b01bpath = anchorPath("b01b");
  const b01b = await freshDb("b01b");
  const cfgb = pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: b01bpath });
  await anchorAuditHead(b01b.db as never, cfgb.anchor.store);
  const posB = await openPosition(b01b.db, "b01b");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: anchorPath("b01b-fresh") });
  await seedMarketCache(b01b.client);
  const closeRes = await callAction(b01b.db, "closePosition", OWNER_HUMAN, { id: posB }) as { ok: boolean };
  const posBRow = (await b01b.client.execute(`SELECT status FROM positions WHERE id = ${posB}`)).rows[0] as unknown as { status: string };
  check("B-01c", "B", "§17-B: production + anchor lost → closePosition action SUCCEEDS (protective)",
    closeRes.ok === true && posBRow.status === "closed", JSON.stringify(closeRes));
  const b01bOut = (await b01b.client.execute("SELECT COUNT(*) n FROM emergency_outbox WHERE action='position_settled' AND status='pending'")).rows[0] as unknown as { n: number };
  check("B-01d", "B", "manual close settled the position and outboxed its event",
    posBRow.status === "closed" && b01bOut.n === 1, `status=${posBRow.status} outboxPending=${b01bOut.n}`);
  b01b.client.close();

  // B-02 (CLOSED §15 T3, SUPERSEDED §17 Task B for ENGAGE):
  // engaging the kill switch is Class 1 PROTECTIVE — it SUCCEEDS
  // during an audit outage with its event in the durable outbox.
  // (Release still refuses; see §17-B B-04.)
  const b02 = await freshDb("b02");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: anchorPath("b02") });
  const auditBefore = await countRows(b02.client, "audit_events");
  const b02res = await callAction(b02.db, "setKillSwitch", OWNER_HUMAN, { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-14t2-804" }) as { ok: boolean };
  const ksRow = (await b02.client.execute("SELECT kill_switch FROM account WHERE id = 1")).rows[0] as unknown as { kill_switch: number };
  const ksAudit = (await b02.client.execute("SELECT COUNT(*) n FROM audit_events WHERE action = 'kill_switch_engaged'")).rows[0] as unknown as { n: number };
  const ksOut = (await b02.client.execute("SELECT COUNT(*) n FROM emergency_outbox WHERE action = 'kill_switch_engaged'")).rows[0] as unknown as { n: number };
  check("B-02", "B", "§17-B: production + no anchor → setKillSwitch ENGAGE SUCCEEDS (protective) with a durable outbox record",
    b02res.ok === true && ksRow.kill_switch === 1 && ksAudit.n === 0 && ksOut.n === 1,
    `ok=${b02res.ok} kill_switch=${ksRow.kill_switch} auditRows=${ksAudit.n} outbox=${ksOut.n}`);
  check("B-02b", "B", "no audit row was fabricated for the outage engage; the pre-existing audit rows are untouched",
    (await countRows(b02.client, "audit_events")) === auditBefore,
    `auditRows=${await countRows(b02.client, "audit_events")} before=${auditBefore}`);
  b02.client.close();

  // B-03: the choke point is real — no direct position/audit/execution inserts outside execution.ts.
  const srcFiles = readdirSync(SRC_DIR).filter((f) => f.endsWith(".ts"));
  const forbidden = [/\.insert\(schema\.positions\)/, /\.insert\(schema\.memePositions\)/, /\.insert\(schema\.auditEvents\)/, /\.insert\(schema\.executionRequests\)/];
  const offenders: string[] = [];
  for (const f of srcFiles) {
    if (f === "execution.ts") continue;
    const text = readFileSync(SRC_DIR + f, "utf8");
    for (const re of forbidden) if (re.test(text)) offenders.push(`${f}: ${re.source}`);
  }
  check("B-03", "B", "no direct position/audit/execution-request inserts outside execution.ts",
    offenders.length === 0, offenders.join("; ") || "none found");

  // B-04 (OPEN): startup recovery is unwired — recoverPendingExecutions has no call site.
  const actionsText = readFileSync(SRC_DIR + "actions.ts", "utf8");
  check("B-04", "B", "OPEN: recoverPendingExecutions is never called by any action (dead startup path)",
    !/recoverPendingExecutions\(/.test(actionsText), "no call sites in actions.ts");

  // B-05: the learning consumer writes no audit rows and no positions (derived data only).
  const b05 = await freshDb("b05");
  pinConfig({ TRADING_SECURITY_MODE: "production", AUDIT_ANCHOR_PATH: anchorPath("b05") });
  const auditBefore05 = await countRows(b05.client, "audit_events");
  const out05 = await processSettlementOutbox(b05.db as never);
  check("B-05", "B", "learning consumer on an empty outbox writes nothing protected",
    (await countRows(b05.client, "audit_events")) === auditBefore05
    && (await countRows(b05.client, "positions")) === 0
    && (await countRows(b05.client, "meme_positions")) === 0,
    JSON.stringify(out05));
  const learningText = readFileSync(SRC_DIR + "learning.ts", "utf8");
  check("B-05b", "B", "learning.ts never calls writeAuditEvent (it cannot bypass the anchor gate)",
    !/writeAuditEvent/.test(learningText));
  b05.client.close();
}

// ================= Summary =================
const passed = results.filter((r) => r.pass).length;
const failed = results.filter((r) => !r.pass);
console.log(`\nBun ${BUN_VERSION} — section14-t2: ${passed}/${results.length} passed, ${failed.length} failed, ${skipped.length} skipped`);
if (failed.length > 0) {
  for (const f of failed) console.log(`  FAILED ${f.id} ${f.title} ${f.detail}`);
}
const summary = {
  bunVersion: BUN_VERSION,
  generatedAtUtc: new Date().toISOString(),
  passed, failed: failed.length, skippedCount: skipped.length, total: results.length,
  results,
  skippedItems: skipped,
};
writeFileSync(EVIDENCE_PATH, JSON.stringify(summary, null, 2));
console.log(`results written to ${EVIDENCE_PATH}`);
if (failed.length > 0) process.exit(1);
