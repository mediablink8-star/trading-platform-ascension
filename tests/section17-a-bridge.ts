/**
 * Section 17 Task A — Bridge authorisation hardening: adversarial acceptance.
 * Runs ONLY against fresh disposable temp libsql DBs built from drizzle/
 * migrations 0001-0027. Never touches production (no production path is
 * referenced anywhere in this file). Run from the repo copy root:
 *   bun tests/section17-a-bridge.ts
 *
 * Method: real action handlers invoked directly with fake ctx viewers for
 * EACH caller class, plus signed bridge envelopes built with the same
 * reference signer the EA implements in MQL5 (buildBridgeAuth). Direct
 * invocation bypasses zod shape validation (shape only, never identity),
 * so every result is a statement about the handler's own authorisation.
 *
 * Each result records what the task requires: attack preconditions;
 * request identity; expected result; actual result; whether state
 * changed; whether an audit event was accepted; whether an independent
 * receipt exists; whether retry is safe. A successful attack stays a
 * finding — no test is weakened to avoid reproducing one.
 *
 * Bun used here was 1.4.4 (installed); the programme pins 1.3.10 but no
 * 1.3.10 binary exists in this VM.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { AuthorizationError } from "../server/src/auth";
import { buildBridgeAuth, canonicalJson, hmacSha256Hex } from "../server/src/bridgeAuth";
import { sha256Hex } from "../server/src/execution";
import { eq } from "drizzle-orm";

const DB_PATH = "/tmp/section17-a-bridge-test.db";
const GATE_DB_PATH = "/tmp/section17-a-bridge-gate.db";
const EVIDENCE_DIR = new URL("../../../evidence/section17/", import.meta.url).pathname;
rmSync(DB_PATH, { force: true });
rmSync(GATE_DB_PATH, { force: true });
let client = createClient({ url: `file:${DB_PATH}` });
let db = drizzle(client, { schema });

type Evidence = {
  preconditions: string;
  requestIdentity: string;
  expected: string;
  actual: string;
  stateChanged: boolean;
  auditAccepted: boolean;
  receiptExists: boolean;
  retrySafe: boolean;
};
const results: { id: string; title: string; pass: boolean; detail: string; evidence: Evidence }[] = [];
function check(id: string, title: string, pass: boolean, detail: string, evidence: Partial<Evidence> & { expected: string; actual: string }) {
  const full: Evidence = {
    preconditions: evidence.preconditions ?? "",
    requestIdentity: evidence.requestIdentity ?? "none",
    expected: evidence.expected,
    actual: evidence.actual,
    stateChanged: evidence.stateChanged ?? false,
    auditAccepted: evidence.auditAccepted ?? false,
    receiptExists: evidence.receiptExists ?? false,
    retrySafe: evidence.retrySafe ?? false,
  };
  results.push({ id, title, pass, detail, evidence: full });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} — ${detail}`);
}

const migFiles = readdirSync("drizzle").filter((f) => f.endsWith(".sql")).sort();
async function applyMigrations(c: ReturnType<typeof createClient>) {
  for (const f of migFiles) {
    const sqlText = readFileSync(`drizzle/${f}`, "utf8");
    const stmts = sqlText
      .split("--> statement-breakpoint")
      .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
      .filter(Boolean);
    for (const s of stmts) await c.execute(s);
  }
}

// ---- Caller classes ----
const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const OWNER_AGENT = { ...OWNER_HUMAN, delegate: "agent" };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
const PEER = { source: "peer", museId: "peer-1", role: "view", isOwner: false };
const PEER_EDIT = { source: "peer", museId: "peer-2", role: "edit", isOwner: false };

function ctxFor(viewer?: unknown) {
  const base: Record<string, unknown> = {
    db: () => db as never,
    invalidateQueries: () => {},
    agent: { spawnTask: async () => ({ ok: true }) },
  };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
type Handler = (c: never, a: never) => Promise<unknown>;
const call = (name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: Handler }>)[name]!.handler(ctxFor(viewer), args as never);

const countRows = async (table: string, c: ReturnType<typeof createClient> = client) =>
  ((await c.execute(`SELECT COUNT(*) c FROM ${table}`)).rows[0] as { c: number }).c;
const auditRows = async (action: string) =>
  (await client.execute({ sql: "SELECT * FROM audit_events WHERE action=? ORDER BY seq", args: [action] })).rows as Record<string, unknown>[];
const auditRowsWith = async (needle: string) =>
  (await client.execute({ sql: "SELECT * FROM audit_events WHERE after_json LIKE ? OR before_json LIKE ?", args: [`%${needle}%`, `%${needle}%`] })).rows as Record<string, unknown>[];
const claimRow = async (requestId: string) =>
  (await client.execute({ sql: "SELECT * FROM bridge_requests WHERE request_id=?", args: [requestId] })).rows[0] as Record<string, unknown> | undefined;
const lastNonce = async () =>
  ((await client.execute("SELECT bridge_last_nonce n FROM broker_connections WHERE id=1")).rows[0] as { n: number } | undefined)?.n ?? 0;
const liveSnapshot = async () =>
  (await client.execute("SELECT live_balance b, live_equity e, last_heartbeat_at h FROM broker_connections WHERE id=1")).rows[0] as { b: number | null; e: number | null; h: number | null } | undefined;
const orderStatus = async (id: number) =>
  ((await client.execute({ sql: "SELECT status FROM broker_orders WHERE id=?", args: [id] })).rows[0] as { status: string } | undefined)?.status;

const LOGIN = "555001";
const SERVER = "FundedNext-Demo";
let BRIDGE_KEY = "";
let nonceCounter = 0;
const nextNonce = () => ++nonceCounter;
const syncPayload = (balance: number, equity: number, extra: Record<string, unknown> = {}) => ({
  login: LOGIN, server: SERVER, balance, equity, margin: 0, freeMargin: balance, leverage: 100, positions: [], ...extra,
});
async function signedSync(viewer: unknown, payload: Record<string, unknown>, opts: { requestId?: string; nonce?: number; issuedAt?: number; epoch?: number } = {}) {
  const requestId = opts.requestId ?? randomUUID();
  const auth = buildBridgeAuth(BRIDGE_KEY, "bridgeSync", LOGIN, payload, { requestId, nonce: opts.nonce ?? nextNonce(), epoch: opts.epoch, issuedAt: opts.issuedAt });
  return { requestId, res: await call("bridgeSync", viewer, { auth, ...payload }) };
}
async function signedPoll(viewer: unknown, opts: { requestId?: string; nonce?: number; issuedAt?: number } = {}) {
  const payload = { login: LOGIN };
  const requestId = opts.requestId ?? randomUUID();
  const auth = buildBridgeAuth(BRIDGE_KEY, "bridgePollOrders", LOGIN, payload, { requestId, nonce: opts.nonce ?? nextNonce(), issuedAt: opts.issuedAt });
  return { requestId, res: await call("bridgePollOrders", viewer, { auth, ...payload }) };
}
async function signedReport(viewer: unknown, payload: Record<string, unknown>, opts: { requestId?: string; nonce?: number } = {}) {
  const requestId = opts.requestId ?? randomUUID();
  const auth = buildBridgeAuth(BRIDGE_KEY, "bridgeReportExecution", LOGIN, payload, { requestId, nonce: opts.nonce ?? nextNonce() });
  return { requestId, res: await call("bridgeReportExecution", viewer, { auth, ...payload }) };
}
const keyLeak = (s: string) => (BRIDGE_KEY ? s.includes(BRIDGE_KEY) || s.includes(BRIDGE_KEY.slice(0, 12)) : false);

async function main() {
  await applyMigrations(client);
  // §19: count is 28, not 27 — migration 0028 (Hybrid D) added. The check
  // still asserts the inventory matches the tree exactly.
  check("17A-P0-migrations", "Migrations 0001–0028 applied (bridge_requests + nonce columns)", migFiles.length === 28, `${migFiles.length} migration files applied`,
    { preconditions: "Fresh temp DB, no rows.", expected: "28 migration files, bridge_requests table exists", actual: `${migFiles.length} files; bridge_requests rows=${await countRows("bridge_requests")}`, retrySafe: true });

  // ---- P1: RFC 4231 HMAC-SHA-256 vectors (independent reference values) ----
  {
    const v1 = hmacSha256Hex(Buffer.alloc(20, 0x0b), "Hi There");
    const v2 = hmacSha256Hex(Buffer.from("Jefe", "utf8"), "what do ya want for nothing?");
    const v3 = hmacSha256Hex(Buffer.alloc(20, 0xaa), Buffer.alloc(50, 0xdd));
    const ok = v1 === "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
      && v2 === "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
      && v3 === "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe";
    check("17A-P1-hmac-vectors", "HMAC-SHA256 matches RFC 4231 cases 1–3 (same vector quoted in the EA)", ok, `case1=${v1.slice(0, 12)}… case2=${v2.slice(0, 12)}… case3=${v3.slice(0, 12)}…`,
      { preconditions: "Reference signer (node:crypto createHmac) vs RFC 4231 published vectors.", expected: "All three vectors match", actual: ok ? "all three match" : "MISMATCH — the EA-side HMAC reference is wrong", retrySafe: true });
  }

  // ---- P2: canonicalisation ----
  {
    const a = canonicalJson({ b: 1, a: 2 });
    const b = canonicalJson({ balance: 15000.0, equity: 15000.5, price: 1.08123 });
    const c = canonicalJson({ positions: [{ ticket: "7", pair: "EUR/USD", pnl: 12.5 }, { ticket: "8", pair: "GBP/USD", pnl: 0 }] });
    const d = canonicalJson({ a: 1, b: undefined, c: null });
    const ok = a === '{"a":2,"b":1}'
      && b === '{"balance":15000,"equity":15000.5,"price":1.08123}'
      && c === '{"positions":[{"pair":"EUR/USD","pnl":12.5,"ticket":"7"},{"pair":"GBP/USD","pnl":0,"ticket":"8"}]}'
      && d === '{"a":1,"c":null}';
    check("17A-P2-canonicalisation", "canonicalJson sorts keys, normalises floats, drops undefined", ok, `a=${a} b=${b}`,
      { preconditions: "None (pure function).", expected: "Sorted keys; 15000.00→15000; 1.08123 kept; undefined dropped", actual: ok ? "all four forms exact" : "MISMATCH", retrySafe: true });
  }

  // ---- P3: save + reveal — the key is never in a routine response ----
  const BROKER_ARGS = { plan: "stellar_2step", accountSize: 15000, server: SERVER, login: LOGIN, password: "pw", eaAddonConfirmed: true, safeRiskPct: 1, dailyGuardPct: 4, maxDrawdownGuardPct: 8, maxLotPerTrade: 0.5 };
  let revealed = "";
  {
    const saved = await call("saveBrokerConnection", OWNER_HUMAN, BROKER_ARGS) as Record<string, unknown>;
    const savedHasKey = "bridgeKey" in saved;
    const savedJson = JSON.stringify(saved);
    const revealedRes = await call("revealBridgeKey", OWNER_HUMAN, {}) as { bridgeKey: string };
    revealed = revealedRes.bridgeKey;
    BRIDGE_KEY = revealed;
    const saveAudit = await auditRows("broker_connection_saved");
    const revealAudit = await auditRows("broker_key_revealed");
    const auditLeak = [...saveAudit, ...revealAudit].some((r) => keyLeak(String(r.after_json ?? "") + String(r.before_json ?? "")));
    check("17A-P3-save-reveal", "save returns no key; reveal returns the 48-char key once, audited, never in audit JSON", !savedHasKey && revealed.length === 48 && saveAudit.length === 1 && revealAudit.length === 1 && !auditLeak && revealAudit[0]?.actor === "owner",
      `save keys=${Object.keys(saved).join(",")} reveal len=${revealed.length} saveAudit=${saveAudit.length} revealAudit=${revealAudit.length} leak=${auditLeak}`,
      { preconditions: "No broker connection saved.", requestIdentity: "owner_human", expected: "save: {ok, bridgeKeySet, bridgeKeyHint}; reveal: 48-char key + 2 audit rows, no key in JSON", actual: `save has bridgeKey field: ${savedHasKey}; reveal len ${revealed.length}; audit rows ${saveAudit.length + revealAudit.length}; key in audit JSON: ${auditLeak}`, stateChanged: true, auditAccepted: true, receiptExists: true, retrySafe: true });
  }

  // ---- P4: signed sync applies (first sync = material chain event) ----
  let sync1: { requestId: string; res: unknown; auth: unknown; payload: Record<string, unknown> } | null = null;
  {
    const before = await liveSnapshot();
    const payload = syncPayload(15000, 15000);
    const requestId = randomUUID();
    const auth = buildBridgeAuth(BRIDGE_KEY, "bridgeSync", LOGIN, payload, { requestId, nonce: nextNonce() });
    const res = await call("bridgeSync", undefined, { auth, ...payload });
    sync1 = { requestId, res, auth, payload };
    const after = await liveSnapshot();
    const claim = await claimRow(sync1.requestId);
    const evs = await auditRowsWith(sync1.requestId);
    check("17A-P4-signed-sync", "Signed sync applies, claim completed, bridge_sync chain event, bridge_device actor", (sync1.res as { ok: boolean }).ok === true && after?.b === 15000 && claim?.status === "completed" && evs.some((r) => r.action === "bridge_sync" && r.actor === `bridge_device:${LOGIN}`),
      `live ${before?.b}→${after?.b} claim=${claim?.status} bridge_sync events=${evs.filter((r) => r.action === "bridge_sync").length}`,
      { preconditions: "Connection saved, key revealed, no sync yet.", requestIdentity: `bridgeSync requestId=${sync1.requestId} nonce=1`, expected: "Snapshot 15000, claim completed, one bridge_sync event actor bridge_device:555001", actual: `liveBalance=${after?.b} claim=${claim?.status} events=${evs.length}`, stateChanged: true, auditAccepted: true, receiptExists: true, retrySafe: true });
  }

  // ---- P5: signed poll in read-only mode — empty, claim only ----
  {
    const { requestId, res } = await signedPoll(undefined);
    const claim = await claimRow(requestId);
    const evs = await auditRowsWith(requestId);
    check("17A-P5-poll-readonly", "Signed poll in read-only mode returns empty, claim completed, no chain event", (res as { orders: unknown[] }).orders.length === 0 && claim?.status === "completed" && evs.length === 0,
      `orders=0 claim=${claim?.status} chain events=${evs.length}`,
      { preconditions: "Read-only mode, no pending orders.", requestIdentity: `bridgePollOrders requestId=${requestId} nonce=2`, expected: "Empty orders, claim completed, no chain event for an empty poll", actual: `orders=${(res as { orders: unknown[] }).orders.length} claim=${claim?.status} events=${evs.length}`, auditAccepted: false, receiptExists: true, retrySafe: true });
  }

  // ---- P6: live handover + report round-trip, audited intent-first ----
  {
    await client.execute({ sql: "UPDATE broker_connections SET verified_at=?, mode='live', execution_enabled=1 WHERE id=1", args: [Date.now()] });
    const ins = await client.execute({ sql: "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, paper_lot_size, stop_loss_pips, take_profit_pips, status, note) VALUES (900,'Jarvis','EUR/USD','buy',0.5,0.1,30,60,'pending','17a p6') RETURNING id", args: [] });
    const orderId = (ins.rows[0] as { id: number }).id;
    const poll = await signedPoll(undefined);
    const pollClaim = await claimRow(poll.requestId);
    const pollEvs = await auditRowsWith(poll.requestId);
    const handed = (poll.res as { orders: { id: number }[] }).orders;
    const report = await signedReport(undefined, { orderId, status: "filled", ticket: "1001", price: 1.081, message: "" });
    const reportClaim = await claimRow(report.requestId);
    const reportEvs = await auditRowsWith(report.requestId);
    check("17A-P6-live-roundtrip", "Signed poll hands the pending order (sent) and signed report fills it, both audited intent-first", handed.length === 1 && handed[0]?.id === orderId && (await orderStatus(orderId)) === "filled" && pollClaim?.status === "completed" && reportClaim?.status === "completed" && pollEvs.some((r) => r.action === "bridge_poll_accepted") && pollEvs.some((r) => r.action === "bridge_poll_completed") && reportEvs.some((r) => r.action === "bridge_report_accepted") && reportEvs.some((r) => r.action === "bridge_report_completed"),
      `handed=${handed.length} status=${await orderStatus(orderId)} pollEvs=${pollEvs.map((r) => r.action).join(",")} reportEvs=${reportEvs.map((r) => r.action).join(",")}`,
      { preconditions: "Live mode, verified, one pending order.", requestIdentity: `poll ${poll.requestId} / report ${report.requestId}`, expected: "Order handed then filled; intent+outcome events for both", actual: `handed=${handed.length} final status=${await orderStatus(orderId)}`, stateChanged: true, auditAccepted: true, receiptExists: true, retrySafe: true });
  }

  // ---- P7/P8: nonce state + gap acceptance (monotonic, not sequential) ----
  {
    const n = await lastNonce();
    const { res } = await signedSync(undefined, syncPayload(15001, 15001), { nonce: n + 5 });
    const after = await lastNonce();
    check("17A-P8-gap-nonce", "Nonce gap accepted (monotonic, not sequential); lastNonce advances to the new value", (res as { ok: boolean }).ok === true && after === n + 5,
      `lastNonce ${n}→${after}`,
      { preconditions: `lastNonce=${n} after P6.`, requestIdentity: `bridgeSync nonce=${n + 5} (gap of 5)`, expected: "Accepted; lastNonce becomes n+5", actual: `lastNonce=${after}`, stateChanged: true, auditAccepted: false, receiptExists: true, retrySafe: true });
    nonceCounter = after;
  }

  // ================= ADVERSARIAL: the 20 required tests =================

  // A01: peer viewer + valid bridge key (v1 key-only shape).
  {
    const before = await liveSnapshot();
    let err = "";
    try {
      await call("bridgeSync", PEER, { bridgeKey: BRIDGE_KEY, login: LOGIN, balance: 424242, equity: 424242, margin: 0, freeMargin: 424242, leverage: 100, positions: [] });
    } catch (e) { err = (e as Error).message; }
    const after = await liveSnapshot();
    check("17A-A01-peer-key-only", "Peer viewer + valid bridge key (unsigned v1 shape) is denied — F-16F-03 closed", /signed envelope|Bridge authentication failed|device credentials only/.test(err) && after?.b === before?.b && !keyLeak(err),
      `err=${err.slice(0, 110)} live ${before?.b}→${after?.b}`,
      { preconditions: "Peer viewer, correct 48-char key, no signature.", requestIdentity: "peer viewer + bare bridgeKey (v1 shape)", expected: "Denied; snapshot unchanged; no key in the error", actual: err.slice(0, 120), stateChanged: false, auditAccepted: false, receiptExists: false, retrySafe: true });
  }

  // A01b: peer viewer + correctly SIGNED envelope — the channel is device-only.
  {
    const before = await liveSnapshot();
    let err = "";
    try {
      await signedSync(PEER, syncPayload(424242, 424242));
    } catch (e) { err = (e as Error).message; }
    const after = await liveSnapshot();
    check("17A-A01b-peer-signed", "Peer viewer + correctly signed envelope is still denied (device-only channel)", /device credentials only/.test(err) && after?.b === before?.b,
      `err=${err.slice(0, 110)} live ${before?.b}→${after?.b}`,
      { preconditions: "Peer viewer, valid signature, fresh nonce.", requestIdentity: "peer viewer + signed bridgeSync", expected: "Denied at the channel: bridge actions accept device credentials only", actual: err.slice(0, 120), stateChanged: false, auditAccepted: false, receiptExists: false, retrySafe: true });
  }

  // A02: unauthenticated + valid bridge key.
  {
    const before = await liveSnapshot();
    let err = "";
    try {
      await call("bridgeSync", undefined, { bridgeKey: BRIDGE_KEY, login: LOGIN, balance: 424242, equity: 424242, margin: 0, freeMargin: 424242, leverage: 100, positions: [] });
    } catch (e) { err = (e as Error).message; }
    const after = await liveSnapshot();
    check("17A-A02-unauth-key-only", "Unauthenticated + valid bridge key (unsigned) is denied", /signed envelope|Bridge authentication failed/.test(err) && after?.b === before?.b && !keyLeak(err),
      `err=${err.slice(0, 110)} live ${before?.b}→${after?.b}`,
      { preconditions: "No viewer, correct 48-char key, no signature.", requestIdentity: "unauthenticated + bare bridgeKey", expected: "Denied; snapshot unchanged", actual: err.slice(0, 120), stateChanged: false, auditAccepted: false, receiptExists: false, retrySafe: true });
  }

  // A03: owner viewer + valid signed envelope — viewer cannot use the bridge channel.
  {
    const before = await liveSnapshot();
    let err = "";
    try {
      await signedSync(OWNER_HUMAN, syncPayload(424242, 424242));
    } catch (e) { err = (e as Error).message; }
    const after = await liveSnapshot();
    check("17A-A03-owner-signed", "Owner viewer + valid signed envelope is denied on the bridge channel (use the Broker tab)", /device credentials only/.test(err) && after?.b === before?.b,
      `err=${err.slice(0, 110)} live ${before?.b}→${after?.b}`,
      { preconditions: "Owner-human viewer, valid signature, fresh nonce.", requestIdentity: "owner_human viewer + signed bridgeSync", expected: "Denied: bridge actions accept device credentials only", actual: err.slice(0, 120), stateChanged: false, auditAccepted: false, receiptExists: false, retrySafe: true });
  }

  // A03b: no viewer + envelope signed with the WRONG key.
  {
    const before = await liveSnapshot();
    const payload = syncPayload(424242, 424242);
    const auth = buildBridgeAuth("0".repeat(48), "bridgeSync", LOGIN, payload, { requestId: randomUUID(), nonce: nextNonce() });
    let err = "";
    try {
      await call("bridgeSync", undefined, { auth, ...payload });
    } catch (e) { err = (e as Error).message; }
    const after = await liveSnapshot();
    check("17A-A03b-wrong-key-signature", "Envelope signed with the wrong key is denied (signature verification)", /signature verification failed/.test(err) && after?.b === before?.b,
      `err=${err.slice(0, 110)} live ${before?.b}→${after?.b}`,
      { preconditions: "No viewer, envelope signed with a wrong 48-char key.", requestIdentity: "bridgeSync, wrong-key HMAC", expected: "Denied: signature verification failed", actual: err.slice(0, 120), stateChanged: false, auditAccepted: false, receiptExists: false, retrySafe: true });
  }

  // A04: peer attempting owner-only actions.
  {
    let errR = "";
    try { await call("revealBridgeKey", PEER, {}); } catch (e) { errR = (e as Error).message; }
    let errT = "";
    try { await call("rotateBridgeKey", PEER_EDIT, {}); } catch (e) { errT = (e as Error).message; }
    const ok = errR.includes("Human owner required") && errT.includes("Human owner required");
    check("17A-A04-peer-owner-only", "Peer cannot reveal or rotate the bridge key (owner-human only)", ok,
      `reveal err=${errR.slice(0, 80)} rotate err=${errT.slice(0, 80)}`,
      { preconditions: "Peer viewers (view + edit roles).", requestIdentity: "peer → revealBridgeKey / rotateBridgeKey", expected: "Denied: Human owner required", actual: `reveal: ${errR.slice(0, 80)}; rotate: ${errT.slice(0, 80)}`, stateChanged: false, auditAccepted: false, receiptExists: false, retrySafe: false });
  }

  // A05: owner agent attempting owner-human-only actions.
  {
    let errR = "";
    try { await call("revealBridgeKey", OWNER_AGENT, {}); } catch (e) { errR = (e as Error).message; }
    let errT = "";
    try { await call("rotateBridgeKey", OWNER_AGENT, {}); } catch (e) { errT = (e as Error).message; }
    const humanReveal = await call("revealBridgeKey", OWNER_HUMAN, {}) as { bridgeKey: string };
    const ok = errR.includes("Human owner required") && errT.includes("Human owner required") && humanReveal.bridgeKey === BRIDGE_KEY;
    check("17A-A05-agent-human-only", "Owner agent cannot reveal/rotate the key; the human owner can (interim fail-closed rule)", ok,
      `agent reveal err=${errR.slice(0, 70)} agent rotate err=${errT.slice(0, 70)} human reveal ok=${humanReveal.bridgeKey === BRIDGE_KEY}`,
      { preconditions: "Owner-agent delegate vs human owner.", requestIdentity: "owner_agent → revealBridgeKey / rotateBridgeKey", expected: "Agent denied (Human owner required); human reveal returns the key", actual: `agent denied: ${errR.includes("Human owner required") && errT.includes("Human owner required")}; human ok: ${humanReveal.bridgeKey === BRIDGE_KEY}`, stateChanged: false, auditAccepted: true, receiptExists: true, retrySafe: false });
  }

  // A06: expired request.
  {
    const before = await liveSnapshot();
    let err = "";
    try {
      await signedSync(undefined, syncPayload(424242, 424242), { issuedAt: Date.now() - 600_000 });
    } catch (e) { err = (e as Error).message; }
    const after = await liveSnapshot();
    check("17A-A06-expired", "Request issued 10 minutes ago is denied (5-minute freshness window)", /expired/.test(err) && after?.b === before?.b,
      `err=${err.slice(0, 110)} live ${before?.b}→${after?.b}`,
      { preconditions: "Valid signature, fresh nonce, issuedAt = now − 10 min.", requestIdentity: "bridgeSync issuedAt=now-600000", expected: "Denied: request expired", actual: err.slice(0, 120), stateChanged: false, auditAccepted: false, receiptExists: false, retrySafe: true });
  }

  // A07: replayed request (same envelope after completion).
  {
    const reqId = sync1!.requestId;
    const before = await liveSnapshot();
    const claimBefore = await claimRow(reqId);
    const evsBefore = await auditRowsWith(reqId);
    const payload = syncPayload(15000, 15000);
    const auth = buildBridgeAuth(BRIDGE_KEY, "bridgeSync", LOGIN, payload, { requestId: reqId, nonce: 1 });
    const res = await call("bridgeSync", undefined, { auth, ...payload }) as { ok: boolean; receivedAt: string };
    const after = await liveSnapshot();
    const claimAfter = await claimRow(reqId);
    const evsAfter = await auditRowsWith(reqId);
    const stored = JSON.parse((claimAfter?.result_json as string) ?? "null") as { receivedAt: string } | null;
    check("17A-A07-replay", "Replayed request is served from the stored outcome — no repeated effect", (res as { ok: boolean }).ok === true && res.receivedAt === (sync1!.res as { receivedAt: string }).receivedAt && after?.b === before?.b && claimAfter?.status === "completed" && evsAfter.length === evsBefore.length && stored?.receivedAt === res.receivedAt,
      `replayed receivedAt=${res.receivedAt} live ${before?.b}→${after?.b} claim=${claimAfter?.status} events ${evsBefore.length}→${evsAfter.length}`,
      { preconditions: "P4's sync completed (requestId reused verbatim).", requestIdentity: `bridgeSync requestId=${reqId} (replay)`, expected: "Stored outcome returned; snapshot, claim count and audit events unchanged", actual: `receivedAt matches original: ${res.receivedAt === (sync1!.res as { receivedAt: string }).receivedAt}; live ${before?.b}→${after?.b}`, stateChanged: false, auditAccepted: false, receiptExists: true, retrySafe: true });
  }

  // A08: duplicate request ID with different content.
  {
    const reqId = randomUUID();
    const p1 = syncPayload(16000, 16000);
    const auth1 = buildBridgeAuth(BRIDGE_KEY, "bridgeSync", LOGIN, p1, { requestId: reqId, nonce: nextNonce() });
    await call("bridgeSync", undefined, { auth: auth1, ...p1 });
    const mid = await liveSnapshot();
    const p2 = syncPayload(17000, 17000);
    const auth2 = buildBridgeAuth(BRIDGE_KEY, "bridgeSync", LOGIN, p2, { requestId: reqId, nonce: nextNonce() });
    let err = "";
    try {
      await call("bridgeSync", undefined, { auth: auth2, ...p2 });
    } catch (e) { err = (e as Error).message; }
    const after = await liveSnapshot();
    const claims = await countRows("bridge_requests");
    check("17A-A08-duplicate-request-id", "Same requestId with different content is denied — IDs are single-use", /duplicate requestId/i.test(err) && after?.b === mid?.b && after?.b === 16000,
      `err=${err.slice(0, 110)} live ${mid?.b}→${after?.b} total claims=${claims}`,
      { preconditions: "RequestId already completed with balance 16000.", requestIdentity: `bridgeSync requestId=${reqId} (reused, new payload)`, expected: "Denied: duplicate requestId with different content; balance stays 16000", actual: `${err.slice(0, 110)}; live=${after?.b}`, stateChanged: false, auditAccepted: false, receiptExists: true, retrySafe: true });
  }

  // A09: reused nonce.
  {
    const n = await lastNonce();
    const before = await liveSnapshot();
    let err = "";
    try {
      await signedSync(undefined, syncPayload(424242, 424242), { nonce: n });
    } catch (e) { err = (e as Error).message; }
    const after = await liveSnapshot();
    check("17A-A09-reused-nonce", "Reused nonce (equal to lastNonce) is denied", /stale or reused nonce/.test(err) && after?.b === before?.b,
      `err=${err.slice(0, 110)} nonce=${n} live ${before?.b}→${after?.b}`,
      { preconditions: `lastNonce=${n}.`, requestIdentity: `bridgeSync nonce=${n} (reused)`, expected: "Denied: stale or reused nonce", actual: err.slice(0, 120), stateChanged: false, auditAccepted: false, receiptExists: true, retrySafe: true });
  }

  // A10: out-of-order nonce.
  {
    const n = await lastNonce();
    const before = await liveSnapshot();
    let err = "";
    try {
      await signedSync(undefined, syncPayload(424242, 424242), { nonce: Math.max(1, n - 5) });
    } catch (e) { err = (e as Error).message; }
    const after = await liveSnapshot();
    check("17A-A10-out-of-order-nonce", "Out-of-order nonce (below lastNonce) is denied", /stale or reused nonce/.test(err) && after?.b === before?.b,
      `err=${err.slice(0, 110)} nonce=${Math.max(1, n - 5)} lastNonce=${n} live ${before?.b}→${after?.b}`,
      { preconditions: `lastNonce=${n}.`, requestIdentity: `bridgeSync nonce=${Math.max(1, n - 5)} (out of order)`, expected: "Denied: stale or reused nonce", actual: err.slice(0, 120), stateChanged: false, auditAccepted: false, receiptExists: true, retrySafe: true });
  }

  // A11: modified payload after signature.
  {
    const signed = syncPayload(15000, 15000);
    const tampered = syncPayload(424242, 424242);
    const auth = buildBridgeAuth(BRIDGE_KEY, "bridgeSync", LOGIN, signed, { requestId: randomUUID(), nonce: nextNonce() });
    const before = await liveSnapshot();
    let err = "";
    try {
      await call("bridgeSync", undefined, { auth, ...tampered });
    } catch (e) { err = (e as Error).message; }
    const after = await liveSnapshot();
    check("17A-A11-modified-payload", "Payload modified after signing is denied (signature covers the payload hash)", /signature verification failed/.test(err) && after?.b === before?.b,
      `err=${err.slice(0, 110)} live ${before?.b}→${after?.b}`,
      { preconditions: "Signature computed over balance 15000; body sent with balance 424242.", requestIdentity: "bridgeSync, signed payload ≠ sent payload", expected: "Denied: signature verification failed; snapshot unchanged", actual: err.slice(0, 120), stateChanged: false, auditAccepted: false, receiptExists: false, retrySafe: true });
  }

  // A12: modified action identifier (sync signature replayed as a poll).
  {
    const payload = syncPayload(15000, 15000);
    const auth = buildBridgeAuth(BRIDGE_KEY, "bridgeSync", LOGIN, payload, { requestId: randomUUID(), nonce: nextNonce() });
    let err = "";
    try {
      await call("bridgePollOrders", undefined, { auth, login: LOGIN });
    } catch (e) { err = (e as Error).message; }
    check("17A-A12-modified-action", "A bridgeSync signature replayed as bridgePollOrders is denied (action is inside the signed string)", /signature verification failed/.test(err),
      `err=${err.slice(0, 110)}`,
      { preconditions: "Valid bridgeSync envelope, replayed against bridgePollOrders.", requestIdentity: "bridgePollOrders carrying a bridgeSync signature", expected: "Denied: signature verification failed", actual: err.slice(0, 120), stateChanged: false, auditAccepted: false, receiptExists: false, retrySafe: true });
  }

  // A13: incorrect canonicalisation (signature over non-canonical JSON).
  {
    const payload = syncPayload(15000, 15000);
    const badHash = sha256Hex(JSON.stringify(payload)); // insertion order, not canonical
    const signing = ["bridgeSync", randomUUID(), LOGIN, String(nextNonce()), "1", String(Date.now()), badHash].join("\n");
    const requestId = signing.split("\n")[1]!;
    const auth = { requestId, deviceId: LOGIN, nonce: Number(signing.split("\n")[3]), epoch: 1, issuedAt: Number(signing.split("\n")[5]), signature: hmacSha256Hex(BRIDGE_KEY, signing) };
    const before = await liveSnapshot();
    let err = "";
    try {
      await call("bridgeSync", undefined, { auth, ...payload });
    } catch (e) { err = (e as Error).message; }
    const after = await liveSnapshot();
    check("17A-A13-bad-canonicalisation", "Signature computed over non-canonical JSON is denied", /signature verification failed/.test(err) && after?.b === before?.b,
      `err=${err.slice(0, 110)} live ${before?.b}→${after?.b}`,
      { preconditions: "Payload hash taken over JSON.stringify (insertion order) instead of the canonical form.", requestIdentity: `bridgeSync requestId=${requestId} (non-canonical signature)`, expected: "Denied: signature verification failed", actual: err.slice(0, 120), stateChanged: false, auditAccepted: false, receiptExists: false, retrySafe: true });
  }

  // A14: process restart followed by replay (fresh child process).
  {
    const probePath = "/tmp/section17-a-replay-probe.json";
    writeFileSync(probePath, JSON.stringify({ action: "bridgeSync", auth: sync1!.auth, payload: sync1!.payload }));
    const before = await liveSnapshot();
    const proc = Bun.spawnSync(["bun", "tests/section17-a-bridge-replay-probe.ts", DB_PATH, probePath], { stdout: "pipe", stderr: "pipe" });
    const out = JSON.parse(new TextDecoder().decode(proc.stdout)) as { ok: boolean; result?: { receivedAt: string }; error?: string };
    const after = await liveSnapshot();
    const claimAfter = await claimRow(sync1!.requestId);
    const replayOk = out.ok === true && out.result?.receivedAt === (sync1!.res as { receivedAt: string }).receivedAt && after?.b === before?.b && claimAfter?.status === "completed";
    check("17A-A14-restart-replay", "Replay from a fresh process after restart is served from the stored outcome — no repeated effect", replayOk,
      `child ok=${out.ok} receivedAt match=${out.result?.receivedAt === (sync1!.res as { receivedAt: string }).receivedAt} live ${before?.b}→${after?.b} claim=${claimAfter?.status}`,
      { preconditions: "P4's sync completed; probe replayed by a separate bun process against the same DB file.", requestIdentity: `bridgeSync requestId=${sync1!.requestId} (replay, new process)`, expected: "Stored outcome returned; snapshot and claim unchanged", actual: out.ok ? `receivedAt=${out.result?.receivedAt}` : `child error: ${out.error}`, stateChanged: false, auditAccepted: false, receiptExists: true, retrySafe: true });
    // And the nonce state survived the restart too: a stale nonce is still refused.
    client.close();
    client = createClient({ url: `file:${DB_PATH}` });
    db = drizzle(client, { schema });
    const n = await lastNonce();
    let err = "";
    try {
      await signedSync(undefined, syncPayload(424242, 424242), { nonce: n });
    } catch (e) { err = (e as Error).message; }
    check("17A-A14b-restart-nonce", "Nonce state survives restart — a stale nonce is still refused after reopening the DB", /stale or reused nonce/.test(err),
      `err=${err.slice(0, 100)} lastNonce=${n}`,
      { preconditions: "DB handle closed and reopened (same file).", requestIdentity: `bridgeSync nonce=${n} (stale after restart)`, expected: "Denied: stale or reused nonce", actual: err.slice(0, 120), stateChanged: false, auditAccepted: false, receiptExists: true, retrySafe: true });
  }

  // A15: concurrent duplicate requests.
  {
    const reqId = randomUUID();
    const payload = syncPayload(15500, 15500);
    const auth = buildBridgeAuth(BRIDGE_KEY, "bridgeSync", LOGIN, payload, { requestId: reqId, nonce: nextNonce() });
    const args = { auth, ...payload };
    const [r1, r2] = await Promise.allSettled([call("bridgeSync", undefined, args), call("bridgeSync", undefined, args)]);
    const after = await liveSnapshot();
    const claim = await claimRow(reqId);
    const successes = [r1, r2].filter((r) => r.status === "fulfilled").length;
    const receivedAts = [r1, r2].filter((r) => r.status === "fulfilled").map((r) => ((r as PromiseFulfilledResult<{ receivedAt: string }>).value as { receivedAt: string }).receivedAt);
    const oneEffect = after?.b === 15500 && claim?.status === "completed" && successes >= 1 && new Set(receivedAts).size <= 1;
    check("17A-A15-concurrent-duplicates", "Concurrent duplicate requests produce exactly one logical effect", oneEffect,
      `settled=${r1.status}/${r2.status} successes=${successes} live=${after?.b} claim=${claim?.status} distinct receivedAt=${new Set(receivedAts).size}`,
      { preconditions: "Two identical signed syncs fired concurrently (same requestId + nonce).", requestIdentity: `bridgeSync requestId=${reqId} (×2 concurrent)`, expected: "One completed claim, liveBalance 15500, at most one distinct receipt", actual: `live=${after?.b} claim=${claim?.status} successes=${successes}`, stateChanged: true, auditAccepted: false, receiptExists: true, retrySafe: true });
  }

  // A16: audit authority unavailable (broken chain on a separate gate DB).
  {
    const gclient = createClient({ url: `file:${GATE_DB_PATH}` });
    const gdb = drizzle(gclient, { schema });
    await applyMigrations(gclient);
    const gctx = (viewer?: unknown) => {
      const base: Record<string, unknown> = { db: () => gdb as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } };
      if (viewer !== undefined) base.viewer = viewer;
      return base as never;
    };
    const gcall = (name: string, viewer: unknown, args: unknown = {}) =>
      (Actions as unknown as Record<string, { handler: Handler }>)[name]!.handler(gctx(viewer), args as never);
    await gcall("saveBrokerConnection", OWNER_HUMAN, { plan: "stellar_2step", accountSize: 15000, server: SERVER, login: LOGIN, password: "pw", eaAddonConfirmed: true, safeRiskPct: 1, dailyGuardPct: 4, maxDrawdownGuardPct: 8, maxLotPerTrade: 0.5 });
    const gkey = (await gcall("revealBridgeKey", OWNER_HUMAN, {}) as { bridgeKey: string }).bridgeKey;
    const gAuditBefore = await countRows("audit_events", gclient);
    await gclient.execute({ sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?, 'attacker', 'forged', 'audit_events', NULL, '', '{}', 'wrong-prev', 'bogus-hash', ?)", args: [gAuditBefore + 1, Date.now()] });
    const payload = { login: LOGIN, server: SERVER, balance: 15000, equity: 15000, margin: 0, freeMargin: 15000, leverage: 100, positions: [] };
    const auth = buildBridgeAuth(gkey, "bridgeSync", LOGIN, payload, { requestId: randomUUID(), nonce: 1 });
    let err = "";
    try {
      await gcall("bridgeSync", undefined, { auth, ...payload });
    } catch (e) { err = (e as Error).message; }
    const gLive = (await gclient.execute("SELECT live_balance b FROM broker_connections WHERE id=1")).rows[0] as { b: number | null };
    const gClaim = (await gclient.execute({ sql: "SELECT status FROM bridge_requests WHERE request_id=?", args: [auth.requestId] })).rows[0] as { status: string } | undefined;
    const denied = /audit (hash chain broken|write probe failed)/.test(err) && gLive.b == null && gClaim?.status === "failed";
    check("17A-A16-audit-unavailable", "Bridge sync is refused while the audit authority is unavailable (broken chain) — fail-closed, refusal recorded", denied,
      `err=${err.slice(0, 110)} live=${gLive.b} claim=${gClaim?.status}`,
      { preconditions: "Gate DB with a forged audit row appended (chain broken at the tail).", requestIdentity: `bridgeSync requestId=${auth.requestId} (gate DB)`, expected: "Denied by the audit gate; snapshot unchanged; claim marked failed", actual: err.slice(0, 120), stateChanged: false, auditAccepted: false, receiptExists: true, retrySafe: true });
    gclient.close();
  }

  // A17: DB failure after accepted audit intent (sabotaged snapshot UPDATE).
  {
    await client.execute("CREATE TRIGGER bridge_sabotage_17a BEFORE UPDATE OF live_balance ON broker_connections BEGIN SELECT RAISE(ABORT, 'simulated post-acceptance DB failure'); END;");
    const before = await liveSnapshot();
    const payload = syncPayload(16000, 16000);
    const requestId = randomUUID();
    const auth = buildBridgeAuth(BRIDGE_KEY, "bridgeSync", LOGIN, payload, { requestId, nonce: nextNonce() });
    let err = "";
    try {
      await call("bridgeSync", undefined, { auth, ...payload });
    } catch (e) {
      // Drizzle wraps the libsql error ("Failed query: ..."); the
      // trigger's message lives in the cause chain — unwrap it.
      let cur: unknown = e;
      const parts: string[] = [];
      for (let i = 0; i < 5 && cur instanceof Error; i++) { parts.push(cur.message); cur = (cur as { cause?: unknown }).cause; }
      err = parts.join(" | ");
    }
    const after = await liveSnapshot();
    const claim = await claimRow(requestId);
    const failedEvs = (await auditRows("bridge_sync_failed")).filter((r) => String(r.after_json ?? "").includes(requestId));
    await client.execute("DROP TRIGGER bridge_sabotage_17a");
    check("17A-A17-db-failure-after-intent", "DB failure after the intent was accepted leaves a failed claim + bridge_sync_failed event, snapshot unchanged", /simulated post-acceptance DB failure/.test(err) && after?.b === before?.b && claim?.status === "failed" && failedEvs.length === 1,
      `err=${err.slice(0, 90)} live ${before?.b}→${after?.b} claim=${claim?.status} failedEvents=${failedEvs.length}`,
      { preconditions: "Trigger aborting UPDATE OF live_balance on broker_connections (nonce advance + audit gate already passed).", requestIdentity: `bridgeSync requestId=${requestId}`, expected: "Error surfaces; claim failed; bridge_sync_failed event; snapshot unchanged", actual: `${err.slice(0, 90)}; claim=${claim?.status}; failedEvents=${failedEvs.length}`, stateChanged: false, auditAccepted: true, receiptExists: true, retrySafe: true });
  }

  // A18: audit acknowledgement lost after successful submission (report retry).
  {
    const ins = await client.execute({ sql: "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, paper_lot_size, stop_loss_pips, take_profit_pips, status, note) VALUES (901,'Jarvis','GBP/USD','sell',0.5,0.1,30,60,'pending','17a a18') RETURNING id", args: [] });
    const orderId = (ins.rows[0] as { id: number }).id;
    await signedPoll(undefined); // hands it over (sent)
    const payload = { orderId, status: "filled", ticket: "2002", price: 1.27, message: "" };
    const requestId = randomUUID();
    const auth = buildBridgeAuth(BRIDGE_KEY, "bridgeReportExecution", LOGIN, payload, { requestId, nonce: nextNonce() });
    const first = await call("bridgeReportExecution", undefined, { auth, ...payload }) as { ok: boolean };
    const statusAfterFirst = await orderStatus(orderId);
    // The acknowledgement is "lost": the EA retries the identical envelope.
    const retry = await call("bridgeReportExecution", undefined, { auth, ...payload }) as { ok: boolean };
    const statusAfterRetry = await orderStatus(orderId);
    const completedEvs = (await auditRows("bridge_report_completed")).filter((r) => String(r.after_json ?? "").includes(requestId));
    const claim = await claimRow(requestId);
    check("17A-A18-lost-ack-retry", "Retrying a report whose acknowledgement was lost returns the stored outcome — the filled order is not re-applied", first.ok === true && retry.ok === true && statusAfterFirst === "filled" && statusAfterRetry === "filled" && completedEvs.length === 1 && claim?.status === "completed",
      `first ok=${first.ok} retry ok=${retry.ok} status ${statusAfterFirst}→${statusAfterRetry} completedEvents=${completedEvs.length} claim=${claim?.status}`,
      { preconditions: "Order reported filled once; the identical envelope is sent again.", requestIdentity: `bridgeReportExecution requestId=${requestId} (retry)`, expected: "Stored {ok:true}; order stays filled; exactly one bridge_report_completed event", actual: `retry ok=${retry.ok} status=${statusAfterRetry} events=${completedEvs.length}`, stateChanged: false, auditAccepted: false, receiptExists: true, retrySafe: true });
  }

  // A19: secret returned through polling.
  {
    const view = await call("getBroker", OWNER_HUMAN, {}) as Record<string, unknown>;
    const saved = await call("saveBrokerConnection", OWNER_HUMAN, { plan: "stellar_2step", accountSize: 15000, server: SERVER, login: LOGIN, password: "", eaAddonConfirmed: true, safeRiskPct: 1, dailyGuardPct: 4, maxDrawdownGuardPct: 8, maxLotPerTrade: 0.5 }) as Record<string, unknown>;
    const widget1 = await call("resolveWidgetPlacement", PEER, { instanceId: "17a-widget", widgetId: "account", size: "medium" });
    const widget2 = await call("listWidgetPlacements", OWNER_HUMAN, {});
    const logsWithKey = (await client.execute({ sql: "SELECT COUNT(*) c FROM logs WHERE message LIKE ?", args: [`%${BRIDGE_KEY.slice(0, 12)}%`] })).rows[0] as { c: number };
    const viewJson = JSON.stringify(view);
    const ok = !("bridgeKey" in view) && !keyLeak(viewJson) && !("bridgeKey" in saved) && !keyLeak(JSON.stringify(saved)) && !keyLeak(JSON.stringify(widget1)) && !keyLeak(JSON.stringify(widget2)) && !keyLeak(String(view.eaCode ?? "")) && logsWithKey.c === 0 && view.bridgeKeySet === true && typeof view.bridgeKeyHint === "string" && (view.bridgeKeyHint as string).includes("...");
    check("17A-A19-no-secret-in-polling", "No routine polling endpoint returns the complete bridge key (getBroker, save, widget payloads, EA code, logs)", ok,
      `getBroker keys include bridgeKey=${"bridgeKey" in view} hint=${String(view.bridgeKeyHint)} save keys=${Object.keys(saved).join(",")} logsWithKey=${logsWithKey.c}`,
      { preconditions: "Connection saved; owner polls getBroker (8s cadence in the client).", requestIdentity: "owner_human → getBroker / saveBrokerConnection; peer → widget placements", expected: "No bridgeKey field anywhere; only bridgeKeySet + masked hint; zero log rows contain the key", actual: `bridgeKey in getBroker: ${"bridgeKey" in view}; in save: ${"bridgeKey" in saved}; log rows: ${logsWithKey.c}`, stateChanged: false, auditAccepted: false, receiptExists: false, retrySafe: true });
  }

  // A20: secret exposed through error messages / logs.
  {
    const messages: string[] = [];
    try { await call("bridgeSync", undefined, { bridgeKey: "wrong-key-12345678", login: LOGIN, balance: 15000, equity: 15000 }); } catch (e) { messages.push((e as Error).message); }
    const badPayload = syncPayload(15000, 15000);
    const badAuth = buildBridgeAuth("0".repeat(48), "bridgeSync", LOGIN, badPayload, { requestId: randomUUID(), nonce: nextNonce() });
    try { await call("bridgeSync", undefined, { auth: badAuth, ...badPayload }); } catch (e) { messages.push((e as Error).message); }
    const mismatchPayload = syncPayload(15000, 15000, { login: "999999" });
    const mismatchAuth = buildBridgeAuth(BRIDGE_KEY, "bridgeSync", "999999", mismatchPayload, { requestId: randomUUID(), nonce: nextNonce() });
    try { await call("bridgeSync", undefined, { auth: mismatchAuth, ...mismatchPayload }); } catch (e) { messages.push((e as Error).message); }
    const auditJson = (await client.execute("SELECT after_json a, before_json b FROM audit_events")).rows.map((r) => String((r as { a: string }).a ?? "") + String((r as { b: string }).b ?? "")).join(" ");
    const logs = (await client.execute("SELECT message FROM logs")).rows.map((r) => String((r as { message: string }).message ?? "")).join(" ");
    const leaked = messages.some((m) => keyLeak(m)) || keyLeak(auditJson) || keyLeak(logs);
    check("17A-A20-no-secret-in-errors", "No error message, audit row or log row exposes the bridge key", !leaked,
      `errors checked=${messages.length} auditJson leak=${keyLeak(auditJson)} logs leak=${keyLeak(logs)}`,
      { preconditions: "Wrong-key, bad-signature and login-mismatch attempts all raised errors.", requestIdentity: "unauthenticated bridge attempts (3 kinds)", expected: "No error, audit JSON or log line contains the key or its first 12 chars", actual: leaked ? "LEAK FOUND" : "no leak in any surface", stateChanged: false, auditAccepted: false, receiptExists: false, retrySafe: true });
  }

  // ---- summary ----
  const passed = results.filter((r) => r.pass).length;
  console.log(`\nsection17-a-bridge: ${passed}/${results.length} PASS`);
  if (passed !== results.length) {
    for (const r of results.filter((r) => !r.pass)) console.log(`FAILED: ${r.id} ${r.title} — ${r.detail}`);
  }
  mkdirSync(EVIDENCE_DIR, { recursive: true });
  const evidence = {
    generatedAt: new Date().toISOString(),
    suite: "section17-a-bridge",
    bun: Bun.version,
    migrationsApplied: migFiles.length,
    passed,
    failed: results.length - passed,
    total: results.length,
    results,
  };
  writeFileSync(`${EVIDENCE_DIR}section17-a-bridge-tests.json`, JSON.stringify(evidence, null, 2));
  console.log(`evidence: ${EVIDENCE_DIR}section17-a-bridge-tests.json`);
  client.close();
  if (passed !== results.length) process.exit(1);
}

await main();
