/**
 * Section 20 Task I — EA v1.12 / MT5 safety: direction-parse fix (S-1),
 * signed responses (S-2 / protocol v2.1), MathRand seeding (S-4) and
 * blocked-pickup handling (S-5).
 *
 * Runs ONLY against a fresh disposable temp libsql DB built from
 * drizzle/ migrations 0001-0028. Never touches production (no production
 * path is referenced anywhere in this file). Run from the repo copy root:
 *   bun tests/section20-i-ea-mt5-safety.ts
 *
 * What this proves (and what it does NOT prove):
 *  - The v1.13 EA source fixes the S-1 defect as TEXT (the 4-char window
 *    is gone; directions are extracted quote-delimited and only
 *    buy/sell are accepted) and implements VerifySignedResponse.
 *  - The server signs bridge responses (v2.1) and the TS mirror of the
 *    EA verifier accepts valid envelopes and rejects unsigned, tampered,
 *    replayed and mis-bound ones — with the same checks, in the same
 *    order, as the MQL5 code. A Python harness
 *    (tests/section20-i-parser-harness.py) replicates the MQL5 string
 *    operations exactly and re-verifies the same envelopes plus the
 *    direction matrix, because MetaEditor/MT5 cannot run here.
 *  - It does NOT prove the MQL5 code compiles (MetaEditor F7 is still
 *    the only authority) and it does NOT run the EA in a terminal —
 *    both remain open until the MT5 4014 blocker clears (§18-G §6).
 *
 * Results are written to evidence/section20/section20-i-test-results.json
 * and the signed envelopes under test are exported to
 * evidence/section20/section20-i-signed-envelopes.json for the Python
 * harness. No test is weakened to avoid reproducing a failure.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { buildBridgeAuth, canonicalJson, hmacSha256Hex, signBridgeResponse, verifyBridgeResponse } from "../server/src/bridgeAuth";
import { sha256Hex } from "../server/src/execution";

const DB_PATH = "/tmp/section20-i-ea-test.db";
const EVIDENCE_DIR = new URL("../../../evidence/section20/", import.meta.url).pathname;
rmSync(DB_PATH, { force: true });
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
function check(id: string, title: string, pass: boolean, detail: string | (Partial<Evidence> & { expected: string; actual: string }), evidence?: Partial<Evidence> & { expected: string; actual: string }) {
  const ev = (typeof detail === "object" ? detail : evidence) ?? { expected: "", actual: "" };
  const detailStr = typeof detail === "string" ? detail : "";
  const full: Evidence = {
    preconditions: ev.preconditions ?? "",
    requestIdentity: ev.requestIdentity ?? "none",
    expected: ev.expected,
    actual: ev.actual,
    stateChanged: ev.stateChanged ?? false,
    auditAccepted: ev.auditAccepted ?? false,
    receiptExists: ev.receiptExists ?? false,
    retrySafe: ev.retrySafe ?? false,
  };
  results.push({ id, title, pass, detail: detailStr, evidence: full });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} — ${detailStr}`);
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

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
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

const LOGIN = "555001";
const SERVER = "FundedNext-Demo";
let BRIDGE_KEY = "";
let nonceCounter = 0;
const nextNonce = () => ++nonceCounter;
const syncPayload = (balance: number, equity: number) => ({
  login: LOGIN, server: SERVER, balance, equity, margin: 0, freeMargin: balance, leverage: 100, positions: [],
});

async function main() {
  await applyMigrations(client);
  check("20I-P0-migrations", "Migrations 0001–0028 applied", migFiles.length === 28, `${migFiles.length} migration files applied`,
    { preconditions: "Fresh temp DB, no rows.", expected: "28 migration files", actual: `${migFiles.length} files`, retrySafe: true });

  // ---- F: fixture / embedded source assertions ----
  const v112 = readFileSync("tests/fixtures/JarvisBridge-v1.12.mq5", "utf8");
  const v113 = readFileSync("tests/fixtures/JarvisBridge-v1.13.mq5", "utf8");
  check("20I-F1-v112-retains-defect", "v1.12 fixture still contains the S-1 4-char direction window (defective baseline, untouched)",
    v112.includes('StringSubstr(resp, dirPos + 13, 4)') && v112.includes('dir == "buy"'),
    { preconditions: "v1.12 fixture on disk.", expected: "4-char window present in v1.12", actual: "present", retrySafe: true });
  check("20I-F2-v113-no-4char-window", "v1.13 fixture has no 4-char direction window and no fixed-width direction read",
    !v113.includes("dirPos + 13") && !v113.includes('StringSubstr(resp, dirPos'),
    { preconditions: "v1.13 fixture on disk.", expected: "No fixed-width direction extraction", actual: "absent", retrySafe: true });
  const poll113 = v113.slice(v113.indexOf("void PollOrders()"), v113.indexOf("int OnInit()"));
  check("20I-F3-v113-direction-validation", "v1.13 PollOrders extracts direction/pair quote-delimited and accepts only buy/sell, rejecting anything else without executing",
    poll113.includes('string dir = ParseDirection(dirRaw);') && poll113.includes("REJECTED - direction")
    && poll113.includes('string pair = ExtractStringField(payloadJson, "pair"')
    && poll113.includes('if(dir == "")') && poll113.includes("never executed"),
    { preconditions: "v1.13 PollOrders body.", expected: "ParseDirection + rejection path, no default-to-sell", actual: "present", retrySafe: true });
  check("20I-F4-v113-blocked-and-http", "v1.13 PollOrders honours the blocked flag and refuses to parse non-2xx responses",
    poll113.includes('\\"blocked\\":true') && poll113.includes("server reports pickup BLOCKED")
    && poll113.includes("if(g_lastHttp < 200 || g_lastHttp >= 300)"),
    { preconditions: "v1.13 PollOrders body.", expected: "blocked check + non-2xx guard", actual: "present", retrySafe: true });
  check("20I-F5-v113-verifier-present", "v1.13 implements VerifySignedResponse + ExtractStringField + JsonUnescape + MathSrand seeding",
    v113.includes("bool VerifySignedResponse(string resp, string action, string requestId, long nonce)")
    && v113.includes("string ExtractStringField(string s, string key, int fromPos, int &endPosOut)")
    && v113.includes("string JsonUnescape(string s)")
    && v113.includes("MathSrand((uint)TimeGMT())")
    && v113.includes("g_lastVerifiedResponseId")
    && v113.includes('"response\\n" + action'),
    { preconditions: "v1.13 fixture on disk.", expected: "All v2.1 EA-side pieces present", actual: "present", retrySafe: true });
  check("20I-F6-v113-sync-verifies", "v1.13 SyncAccount verifies the signed sync response on 2xx before counting the sync OK",
    v113.includes('!VerifySignedResponse(resp, "bridgeSync", requestId, nonce)'),
    { preconditions: "v1.13 SyncAccount body.", expected: "Sync verification gate present", actual: "present", retrySafe: true });

  // Embedded copy (what the Broker tab serves) must be v1.13, byte-identical.
  const view = await call("getBroker", OWNER_HUMAN, {}) as { eaCode: string };
  check("20I-F7-embedded-is-v113", "Embedded MT5_EA_CODE (getBroker eaCode) is byte-identical to the v1.13 fixture",
    view.eaCode === v113, `embedded ${view.eaCode.length} chars vs fixture ${v113.length} chars`,
    { preconditions: "getBroker on temp DB.", expected: "Byte-identical to v1.13 fixture", actual: `embedded ${view.eaCode.length} vs fixture ${v113.length}`, retrySafe: true });

  // ---- R: response signer / verifier unit tests (TS mirror of the EA) ----
  const KEY = "a".repeat(48);
  const WRONG_KEY = "b".repeat(48);
  const DEVICE = LOGIN;
  const ACTION = "bridgePollOrders";
  const REQ = { requestId: "req-0001", nonce: 7 };
  const PAYLOAD = { orders: [{ id: 7, pair: "EUR/USD", direction: "buy", lotSize: 0.1, stopLossPrice: 1.08, takeProfitPrice: 1.09 }], blocked: false, blockReason: "" };
  const issuedAt = Date.now();
  const signed = signBridgeResponse(KEY, ACTION, { requestId: REQ.requestId, deviceId: DEVICE, nonce: REQ.nonce }, PAYLOAD, issuedAt);
  const full = { ...PAYLOAD, ...signed };
  check("20I-R1-valid-accepted", "Valid signed poll response verifies (TS mirror of the EA verifier)",
    verifyBridgeResponse(KEY, ACTION, DEVICE, REQ, full, new Set(), issuedAt).ok === true
    && signed.payload === canonicalJson(PAYLOAD),
    { preconditions: "Fresh signed envelope.", expected: "ok:true; payload is canonical JSON", actual: `payload=${signed.payload.slice(0, 60)}…`, retrySafe: true });
  check("20I-R2-unsigned-rejected", "Unsigned response (v2.0 shape, no signature) is rejected",
    verifyBridgeResponse(KEY, ACTION, DEVICE, REQ, PAYLOAD, new Set(), issuedAt).ok === false,
    { preconditions: "v2.0-shaped response (business fields only).", expected: "Rejected: missing signature", actual: "rejected", retrySafe: true });
  {
    const tampered = { ...full, payload: canonicalJson({ ...PAYLOAD, blocked: true }) };
    check("20I-R3-tampered-payload-rejected", "Response with a tampered payload (blocked flipped) is rejected",
      verifyBridgeResponse(KEY, ACTION, DEVICE, REQ, tampered, new Set(), issuedAt).ok === false,
      { preconditions: "Signed envelope, payload replaced after signing.", expected: "Rejected: signature verification failed", actual: "rejected", retrySafe: true });
  }
  {
    const badSig = { ...full, signature: "0".repeat(64) };
    check("20I-R4-bad-signature-rejected", "Response with a wrong signature is rejected",
      verifyBridgeResponse(KEY, ACTION, DEVICE, REQ, badSig, new Set(), issuedAt).ok === false,
      { preconditions: "Signed envelope, signature zeroed.", expected: "Rejected: signature verification failed", actual: "rejected", retrySafe: true });
  }
  check("20I-R5-wrong-key-rejected", "Response verified with the wrong bridge key is rejected",
    verifyBridgeResponse(WRONG_KEY, ACTION, DEVICE, REQ, full, new Set(), issuedAt).ok === false,
    { preconditions: "Valid envelope, wrong key.", expected: "Rejected: signature verification failed", actual: "rejected", retrySafe: true });
  {
    const seen = new Set<string>([REQ.requestId]);
    check("20I-R6-replay-rejected", "Re-presenting an already-verified response (same requestId in the seen set) is rejected",
      verifyBridgeResponse(KEY, ACTION, DEVICE, REQ, full, seen, issuedAt).ok === false,
      { preconditions: "requestId already in the seen set.", expected: "Rejected: replay", actual: "rejected", retrySafe: true });
  }
  check("20I-R7-wrong-request-binding-rejected", "Response bound to a different requestId is rejected",
    verifyBridgeResponse(KEY, ACTION, DEVICE, { requestId: "req-9999", nonce: REQ.nonce }, full, new Set(), issuedAt).ok === false,
    { preconditions: "Valid envelope, caller expects another requestId.", expected: "Rejected: binding failure", actual: "rejected", retrySafe: true });
  check("20I-R8-wrong-nonce-binding-rejected", "Response bound to a different nonce is rejected",
    verifyBridgeResponse(KEY, ACTION, DEVICE, { requestId: REQ.requestId, nonce: 999 }, full, new Set(), issuedAt).ok === false,
    { preconditions: "Valid envelope, caller expects another nonce.", expected: "Rejected: binding failure", actual: "rejected", retrySafe: true });
  {
    const stale = signBridgeResponse(KEY, ACTION, { requestId: "req-0002", deviceId: DEVICE, nonce: 8 }, PAYLOAD, issuedAt - 10 * 60_000);
    check("20I-R9-stale-rejected", "Response signed 10 minutes ago is rejected (5-minute freshness)",
      verifyBridgeResponse(KEY, ACTION, DEVICE, { requestId: "req-0002", nonce: 8 }, { ...PAYLOAD, ...stale }, new Set(), issuedAt).ok === false,
      { preconditions: "Envelope issuedAt = now − 10 min.", expected: "Rejected: more than 5 minutes from the clock", actual: "rejected", retrySafe: true });
  }
  check("20I-R10-wrong-action-rejected", "Response verified against the wrong action is rejected",
    verifyBridgeResponse(KEY, "bridgeSync", DEVICE, REQ, full, new Set(), issuedAt).ok === false,
    { preconditions: "Poll envelope verified as a sync response.", expected: "Rejected: signature verification failed", actual: "rejected", retrySafe: true });
  {
    const nonCanon = { ...full, payload: '{"blocked":false,"blockReason":"","orders":[{"pair":"EUR/USD","id":7,"direction":"buy","lotSize":0.1,"stopLossPrice":1.08,"takeProfitPrice":1.09}]}' };
    check("20I-R11-noncanonical-payload-rejected", "Response whose payload is valid JSON but not canonical is rejected",
      verifyBridgeResponse(KEY, ACTION, DEVICE, REQ, nonCanon, new Set(), issuedAt).ok === false,
      { preconditions: "Payload keys unsorted (pair before id).", expected: "Rejected: payload is not canonical JSON", actual: "rejected", retrySafe: true });
  }
  // The signing-string construction matches the request-side convention
  // (action is inside the signed string; "response" domain-separates it).
  {
    const payloadHash = sha256Hex(canonicalJson(PAYLOAD));
    const expect = hmacSha256Hex(KEY, ["response", ACTION, REQ.requestId, DEVICE, String(REQ.nonce), String(issuedAt), payloadHash].join("\n"));
    check("20I-R12-signing-string", "Response signature equals HMAC over the documented v2.1 signing string (independent recomputation)",
      expect === signed.signature,
      { preconditions: "Reference HMAC recomputed by hand in the test.", expected: "Signature matches", actual: "matches", retrySafe: true });
  }

  // ---- H: handler-level signed responses (temp DB, demo login) ----
  const BROKER_ARGS = { plan: "stellar_2step", accountSize: 15000, server: SERVER, login: LOGIN, password: "pw", eaAddonConfirmed: true, safeRiskPct: 1, dailyGuardPct: 4, maxDrawdownGuardPct: 8, maxLotPerTrade: 0.5 };
  await call("saveBrokerConnection", OWNER_HUMAN, BROKER_ARGS);
  const revealed = await call("revealBridgeKey", OWNER_HUMAN, {}) as { bridgeKey: string };
  BRIDGE_KEY = revealed.bridgeKey;
  check("20I-H0-setup", "Test broker connection saved, 48-char test bridge key revealed (isolated temp DB)",
    BRIDGE_KEY.length === 48,
    { preconditions: "Fresh temp DB.", expected: "48-char key", actual: `len=${BRIDGE_KEY.length}`, stateChanged: true, auditAccepted: true, receiptExists: true, retrySafe: true });

  const exported: Record<string, unknown> = { bridgeKeyHint: `${BRIDGE_KEY.slice(0, 3)}...${BRIDGE_KEY.slice(-2)} (${BRIDGE_KEY.length} chars)` };
  let syncRes: Record<string, unknown> | null = null;
  let syncReqId = "";
  let syncNonce = 0;
  {
    const payload = syncPayload(15000, 15000);
    syncReqId = randomUUID();
    syncNonce = nextNonce();
    const auth = buildBridgeAuth(BRIDGE_KEY, "bridgeSync", LOGIN, payload, { requestId: syncReqId, nonce: syncNonce });
    const res = await call("bridgeSync", undefined, { auth, ...payload }) as Record<string, unknown>;
    syncRes = res;
    const seen = new Set<string>();
    const v = verifyBridgeResponse(BRIDGE_KEY, "bridgeSync", LOGIN, { requestId: syncReqId, nonce: syncNonce }, res, seen, Date.now());
    check("20I-H1-signed-sync-verifies", "Handler bridgeSync returns a signed envelope that verifies, with receivedAt inside the signed payload",
      v.ok === true && typeof res.receivedAt === "string"
      && (JSON.parse(res.payload as string) as { receivedAt: string }).receivedAt === res.receivedAt,
      { preconditions: "Signed sync, nonce 1.", requestIdentity: `bridgeSync requestId=${syncReqId} nonce=${syncNonce}`, expected: "ok:true; payload.receivedAt == receivedAt", actual: v.ok ? "verified" : `rejected: ${(v as { reason: string }).reason}`, stateChanged: true, auditAccepted: true, receiptExists: true, retrySafe: true });
    exported.syncRequest = { action: "bridgeSync", requestId: syncReqId, nonce: syncNonce, deviceId: LOGIN };
    exported.syncResponse = res;
  }
  {
    // Idempotent replay: same request verbatim returns the STORED signed
    // outcome. Against a fresh seen-set it verifies (same envelope);
    // against the set that already recorded it, it is a replay.
    const payload = syncPayload(15000, 15000);
    const auth = buildBridgeAuth(BRIDGE_KEY, "bridgeSync", LOGIN, payload, { requestId: syncReqId, nonce: syncNonce });
    const res = await call("bridgeSync", undefined, { auth, ...payload }) as Record<string, unknown>;
    const freshSeen = new Set<string>();
    const vFresh = verifyBridgeResponse(BRIDGE_KEY, "bridgeSync", LOGIN, { requestId: syncReqId, nonce: syncNonce }, res, freshSeen, Date.now());
    const usedSeen = new Set<string>([syncReqId]);
    const vUsed = verifyBridgeResponse(BRIDGE_KEY, "bridgeSync", LOGIN, { requestId: syncReqId, nonce: syncNonce }, res, usedSeen, Date.now());
    check("20I-H2-replay-serves-signed-outcome", "Replaying the sync request verbatim returns the same stored signed outcome (verifies on a fresh seen-set, replay-rejected on a used one)",
      res.receivedAt === syncRes!.receivedAt && res.signature === syncRes!.signature && vFresh.ok === true && vUsed.ok === false,
      { preconditions: "Sync completed once.", requestIdentity: `bridgeSync requestId=${syncReqId} (replay)`, expected: "Same receivedAt + signature; fresh-set ok, used-set replay", actual: `sameOutcome=${res.receivedAt === syncRes!.receivedAt} fresh=${vFresh.ok} used=${vUsed.ok}`, stateChanged: false, auditAccepted: false, receiptExists: true, retrySafe: true });
  }
  let pollRes: Record<string, unknown> | null = null;
  {
    const requestId = randomUUID();
    const nonce = nextNonce();
    const auth = buildBridgeAuth(BRIDGE_KEY, "bridgePollOrders", LOGIN, { login: LOGIN }, { requestId, nonce });
    const res = await call("bridgePollOrders", undefined, { auth, login: LOGIN }) as Record<string, unknown>;
    pollRes = res;
    const seen = new Set<string>();
    const v = verifyBridgeResponse(BRIDGE_KEY, "bridgePollOrders", LOGIN, { requestId, nonce }, res, seen, Date.now());
    const orders = res.orders as unknown[];
    check("20I-H3-signed-poll-verifies", "Handler bridgePollOrders (read-only) returns empty orders plus a signed envelope that verifies",
      v.ok === true && Array.isArray(orders) && orders.length === 0 && res.blocked === false
      && res.payload === canonicalJson({ orders: [], blocked: false, blockReason: "" }),
      { preconditions: "Read-only mode, no pending orders.", requestIdentity: `bridgePollOrders requestId=${requestId} nonce=${nonce}`, expected: "ok:true; empty orders; canonical payload", actual: v.ok ? "verified, 0 orders" : `rejected: ${(v as { reason: string }).reason}`, stateChanged: false, auditAccepted: false, receiptExists: true, retrySafe: true });
    exported.pollRequest = { action: "bridgePollOrders", requestId, nonce, deviceId: LOGIN };
    exported.pollResponse = res;
    // A tampered copy of the same response must fail verification.
    const tampered = { ...res, payload: canonicalJson({ orders: [{ id: 7, pair: "EUR/USD", direction: "buy", lotSize: 0.1, stopLossPrice: 1.08, takeProfitPrice: 1.09 }], blocked: false, blockReason: "" }) };
    check("20I-H4-tampered-handler-response-rejected", "The same poll response with an injected BUY order in the payload is rejected by verification",
      verifyBridgeResponse(BRIDGE_KEY, "bridgePollOrders", LOGIN, { requestId, nonce }, tampered, new Set(), Date.now()).ok === false,
      { preconditions: "Signed empty poll, payload swapped for a BUY order.", requestIdentity: `bridgePollOrders requestId=${requestId}`, expected: "Rejected: signature verification failed", actual: "rejected", retrySafe: true });
  }

  // Export signed envelopes for the Python EA-verifier replica harness.
  mkdirSync(EVIDENCE_DIR, { recursive: true });
  writeFileSync(`${EVIDENCE_DIR}section20-i-signed-envelopes.json`, JSON.stringify(exported, null, 2));
  const failed = results.filter((r) => !r.pass);
  writeFileSync(`${EVIDENCE_DIR}section20-i-test-results.json`, JSON.stringify({ passed: results.filter((r) => r.pass).length, failed: failed.length, results }, null, 2));
  console.log(`\nSection 20 Task I: ${results.filter((r) => r.pass).length}/${results.length} PASS${failed.length ? ` — FAILURES: ${failed.map((f) => f.id).join(", ")}` : ""}`);
  if (failed.length > 0) process.exit(1);
}

await main();
