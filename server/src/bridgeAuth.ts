/**
 * Bridge (MT5 EA) authorisation — Section 17 Task A (P0).
 *
 * Replaces the v1 bridge trust root (a bare shared secret compared with
 * one string, §16 F-16F-03) with protocol v2: a signed, single-use,
 * expiring envelope bound to a registered device and one action.
 *
 * THE PROTOCOL (both sides must implement exactly this; the MQL5 side
 * lives in MT5_EA_CODE v1.12 in server/src/actions.ts):
 *
 *   payload   = the action's business fields (everything in `args`
 *               except `auth`). Never includes the bridge key.
 *   payloadHash = SHA-256 hex of canonicalJson(payload).
 *   signingString = action + "\n" + requestId + "\n" + deviceId + "\n"
 *                   + nonce + "\n" + epoch + "\n" + issuedAt + "\n"
 *                   + payloadHash          (all fields as decimal text)
 *   signature = HMAC-SHA256 hex, key = the bridge key string (UTF-8
 *               bytes of the 48 hex chars — NOT the decoded bytes).
 *
 * canonicalJson: object keys sorted lexicographically (recursively),
 * no whitespace; arrays in order; strings JSON-escaped; numbers
 * integer-valued as plain integers, otherwise rounded to 6 decimal
 * places with trailing zeros stripped (so 15000.00 -> "15000" and
 * 1.08123 -> "1.08123"); undefined keys dropped. The EA must emit its
 * payload JSON in exactly this form (sorted keys, CanonNum); the
 * server re-canonicalises the parsed values, so any deviation —
 * unsorted keys, %.2f floats, a reordered field — fails the signature.
 *
 * VERIFICATION ORDER (authenticateBridgeRequest) — each step fails
 * closed, and a failure records nothing the attacker can reuse:
 *   1. Device-only channel: a viewer-authenticated call is rejected.
 *      Bridge actions are not viewer actions; a peer (or owner) viewer
 *      presenting a key proves nothing here. This is what kills
 *      F-16F-03's "peer viewer + key" vector at the channel level.
 *   2. Envelope structure (requestId charset/length, integer nonce >=
 *      1, epoch >= 1, issuedAt integer, 64-hex signature).
 *   3. Device binding: deviceId must equal the registered connection's
 *      login, and a payload login (when present, non-empty) must match
 *      it too. The device identity model is login-anchored: a
 *      per-device key / device registry is the pending owner decision
 *      "bridge device identity model" — this binding is what code alone
 *      can safely decide, and it is recorded as such in the evidence.
 *   4. Freshness: |now - issuedAt| <= 5 minutes. Timestamps alone are
 *      NOT replay protection (clocks skew, and a 5-minute window still
 *      replays) — they only bound staleness.
 *   5. Signature: HMAC recomputed over the signing string and compared
 *      with timingSafeEqual. A modified payload, a modified action
 *      identifier, or a non-canonical payload all fail here, because
 *      the action and the payload hash are inside the signed string.
 *   6. Request claim: INSERT into bridge_requests (request_id PRIMARY
 *      KEY). A concurrent duplicate fails the insert instead of
 *      double-applying. On conflict the stored claim is compared:
 *      same action + payloadHash + nonce and status completed -> the
 *      stored outcome is served (idempotent replay, safe retry);
 *      same identity but different content -> rejected (requestId
 *      reuse); status accepted -> in-progress, retry with a new ID;
 *      status received/failed -> re-armed and re-processed.
 *   7. Nonce: conditional UPDATE ... WHERE bridge_last_nonce < :nonce.
 *      Zero rows affected means the nonce was reused or is out of
 *      order. The advance happens BEFORE the mutation, so a failed
 *      mutation still consumes its nonce — nonces are monotonic, not
 *      gapless, and a retry always uses a fresh nonce.
 *   8. Audit gate: assertAuditWritable. A bridge mutation is refused
 *      while the audit authority is unavailable — no sync, no poll, no
 *      report lands without an auditable record.
 *   9. Claim marked `accepted`: the intent record. From here the
 *      handler mutates, then marks the claim `completed` with the
 *      stored outcome, or `failed` on error. A claim stuck at
 *      `accepted` is the recoverable record of an interrupted
 *      operation; a retry uses a fresh requestId + nonce.
 *
 * CALLER CLASSES: a bridge-authenticated call is `bridge_device`. That
 * class is assigned HERE, after device authentication — never from
 * ctx.viewer (classifyCaller never returns it). bridge_device is NOT
 * owner authority: it passes no requireOwner/requireOwnerHuman/
 * requireAuthenticated check, and no bridge credential can substitute
 * for a viewer in a viewer action. Its ONLY permissions are the three
 * bridge actions, each with its own narrow scope (BRIDGE_PERMISSIONS):
 * bridgeSync writes the live snapshot only; bridgePollOrders reads
 * pending orders and marks them sent (or blocked); bridgeReportExecution
 * moves a pending/sent order to filled/failed. A bridge device cannot
 * save a connection, reveal or rotate a key, enable execution, or touch
 * anything else.
 *
 * AUDIT MODEL: every bridge request gets a durable claim row (intent +
 * outcome). The hash-chained audit log additionally records material
 * bridge transitions — never every 5-second heartbeat: a chain event
 * per sync would grow the chain ~17k rows/day and make every
 * assertAuditWritable chain verification in the programme O(chain).
 * Chain events: bridge_sync (first sync / recovery from stale /
 * position-set change / hourly liveness receipt), bridge_poll_* and
 * bridge_report_* (intent-first + outcome, on material paths only —
 * an empty poll writes no chain event), bridge_sync_failed /
 * bridge_poll_failed / bridge_report_failed (post-acceptance failure),
 * broker_key_revealed / broker_key_rotated (owner disclosure).
 * The claim table is the per-request audit record; the chain is the
 * material-transition record. Both are gated by assertAuditWritable.
 *
 * WHAT THIS DOES NOT DO (recorded, not hidden):
 * - It cannot prove the EA binary is genuine: possession of the bridge
 *   key + a correct signature is still the device credential. The key
 *   must stop being obtainable (getBroker/save no longer return it —
 *   see actions.ts) and must be rotated if it leaks (rotateBridgeKey).
 *   A per-device keypair / device registry awaits the owner decision.
 * - It cannot verify the MQL5 HMAC/canonicalisation implementation:
 *   the EA side is an explicit open dependency (user must install
 *   v1.12 in MT5; v1.11 is rejected). The server side is verified
 *   against RFC 4231 HMAC vectors and canonicalisation unit tests in
 *   tests/section17-a-bridge.ts.
 * - The bridge key is still stored in broker_connections.bridge_key
 *   (plaintext, as before). Moving it to a vault reference is the
 *   standing vault-choice owner decision (OPEN).
 */

import { timingSafeEqual } from "node:crypto";
import { mintBridgeProof, sealBridgeAuthentication, verifyBridgeProofPayload, type ProofBinding } from "./callerProof";
export { verifyBridgeProofPayload };
import {
  BridgeAuthError, bridgePayloadHash, canonicalJson, hmacSha256Hex,
  signBridgeRequest, type BridgeAuthEnvelope,
} from "./bridgeCanonical";
export {
  BridgeAuthError, bridgePayloadHash, bridgeSigningString, buildBridgeAuth,
  canonicalJson, hmacSha256Hex, signBridgeRequest, type BridgeAuthEnvelope,
} from "./bridgeCanonical";
import { and, eq, lt, sql } from "drizzle-orm";
import type { Ctx } from "@hatch/space-sdk";
import * as schema from "./schema";
import { assertAuditWritable, sha256Hex } from "./execution";

type Db = ReturnType<Ctx["db"]>;
type BrokerRow = typeof schema.brokerConnections.$inferSelect;

/** Freshness window for a bridge request (issuedAt skew tolerance). */
export const BRIDGE_REQUEST_TTL_MS = 5 * 60_000;

/** The three bridge actions. Nothing else may arrive on this channel. */
export const BRIDGE_ACTIONS = ["bridgeSync", "bridgePollOrders", "bridgeReportExecution"] as const;
export type BridgeAction = (typeof BRIDGE_ACTIONS)[number];

/** Explicit per-action permission: what a bridge device may do, and
 *  nothing else. Least privilege — the actions do not share a generic
 *  bridge permission. */
export const BRIDGE_PERMISSIONS: Record<BridgeAction, string> = {
  bridgeSync: "write live broker snapshot only (balance/equity/positions/heartbeat)",
  bridgePollOrders: "read pending live orders and mark them sent (or blocked at pickup)",
  bridgeReportExecution: "move a pending/sent order to filled/failed with ticket + fill price",
};


/**
 * Protocol v2.1 — SIGNED SERVER RESPONSES (Section 20 Task I).
 *
 * v2.0 signed requests only, so the EA trusted any HTTP 2xx body and
 * parsed it with fixed-width substrings (§18-G S-2). v2.1 signs every
 * bridge response with the same bridge key, so the EA can verify the
 * answer before it parses or executes anything:
 *
 *   payload   = canonicalJson(business result) — the exact string the
 *               EA hashes after JSON-unescaping the envelope's payload
 *               field (the EA's JsonUnescape is a single-pass unescape;
 *               the hash is computed over the unescaped canonical JSON,
 *               never over the escaped transport form).
 *   payloadHash = SHA-256 hex of canonicalJson(payload).
 *   signingString = "response" + "\n" + action + "\n" + requestId + "\n"
 *                   + deviceId + "\n" + nonce + "\n" + issuedAt + "\n"
 *                   + payloadHash
 *   signature = HMAC-SHA256 hex, key = the bridge key string (UTF-8
 *               bytes of the 48 hex chars — NOT the decoded bytes).
 *
 * The envelope echoes the REQUEST's requestId and nonce, binding the
 * response to exactly one request; issuedAt is the server time at
 * signing and must be within BRIDGE_RESPONSE_TTL_MS of the EA's clock.
 * The EA additionally refuses a response whose requestId it already
 * verified (replay guard, g_lastVerifiedResponseId) — the TS verifier
 * below takes the same guard as a caller-owned `seen` set.
 *
 * Transport shape (flat merge, deliberate): handlers return the
 * business result PLUS the envelope fields, so existing consumers and
 * tests that read result.orders / result.receivedAt / result.ok keep
 * working, and a v1.12 EA (which parses the top-level fields and never
 * looks at the envelope) keeps working against a v2.1 server with its
 * old transport-only trust. A v1.13 EA ignores the top-level business
 * fields entirely and parses ONLY the verified payload — tampering
 * with the unsigned top-level copy cannot affect it.
 *
 * The EA-side verifier (VerifySignedResponse in JarvisBridge v1.13)
 * checks, in this order: signature shape (64 lowercase hex), envelope
 * fields present, request binding (requestId + nonce), replay (seen),
 * freshness, then HMAC with a plain string comparison (MQL5 has no
 * timing-safe compare; the EA is not a shared service, so the timing
 * side channel is negligible — recorded, not hidden). The TS verifier
 * below mirrors the same checks in the same order and uses
 * timingSafeEqual. Any difference between the two is a bug in one of
 * them; the Section 20 test suite cross-checks both against the same
 * signed envelopes.
 */
export const BRIDGE_RESPONSE_TTL_MS = 5 * 60_000;

/** Signed response envelope fields (flat-merged onto the result). */
export interface BridgeResponseEnvelope {
  /** canonicalJson(business result) — the exact string that was signed. */
  payload: string;
  /** Echoes the request's requestId. */
  requestId: string;
  /** Echoes the request's nonce. */
  nonce: number;
  /** Server unix milliseconds at signing. */
  issuedAt: number;
  /** HMAC-SHA256 hex (64 lowercase hex chars). */
  signature: string;
}

export function bridgeResponseSigningString(
  action: string,
  requestId: string,
  deviceId: string,
  nonce: number,
  issuedAt: number,
  payloadHash: string,
): string {
  return ["response", action, requestId, deviceId, String(nonce), String(issuedAt), payloadHash].join("\n");
}

/** Sign one bridge response. `envelope` is the authenticated request's
 *  envelope (requestId / deviceId / nonce); `payload` is the business
 *  result object. Returns the envelope fields to flat-merge onto it. */
export function signBridgeResponse(
  key: string,
  action: BridgeAction,
  envelope: { requestId: string; deviceId: string; nonce: number },
  payload: unknown,
  issuedAt: number = Date.now(),
): BridgeResponseEnvelope {
  const payloadJson = canonicalJson(payload);
  const signature = hmacSha256Hex(
    key,
    bridgeResponseSigningString(action, envelope.requestId, envelope.deviceId, envelope.nonce, issuedAt, sha256Hex(payloadJson)),
  );
  return { payload: payloadJson, requestId: envelope.requestId, nonce: envelope.nonce, issuedAt, signature };
}

export type BridgeResponseVerifyResult = { ok: true } | { ok: false; reason: string };

/** Verify a signed bridge response — the TS mirror of the EA's
 *  VerifySignedResponse (same checks, same order). `request` is the
 *  request the response must be bound to; `seen` is the caller's set
 *  of already-verified response requestIds (replay guard, mirrors the
 *  EA's g_lastVerifiedResponseId). On success the caller MUST add
 *  requestId to `seen` — verification without recording is not replay
 *  protection. Returns { ok: false, reason } on the first failing
 *  check, never throws for a malformed envelope. */
export function verifyBridgeResponse(
  key: string,
  action: string,
  deviceId: string,
  request: { requestId: string; nonce: number },
  resp: unknown,
  seen: Set<string>,
  nowMs: number = Date.now(),
): BridgeResponseVerifyResult {
  if (!resp || typeof resp !== "object") return { ok: false, reason: "response is not an object" };
  const r = resp as Record<string, unknown>;
  if (typeof r.signature !== "string" || !/^[0-9a-f]{64}$/.test(r.signature)) {
    return { ok: false, reason: "missing or malformed signature (no signed envelope)" };
  }
  if (typeof r.requestId !== "string" || r.requestId === "" || typeof r.nonce !== "number" || !Number.isInteger(r.nonce) || typeof r.issuedAt !== "number" || !Number.isInteger(r.issuedAt)) {
    return { ok: false, reason: "envelope is missing requestId/nonce/issuedAt" };
  }
  if (r.requestId !== request.requestId) return { ok: false, reason: "response requestId does not match the request just sent (binding failure)" };
  if (r.nonce !== request.nonce) return { ok: false, reason: "response nonce does not match the request just sent (binding failure)" };
  if (seen.has(r.requestId as string)) return { ok: false, reason: "this response was already verified once (replay)" };
  if (Math.abs(nowMs - (r.issuedAt as number)) > BRIDGE_RESPONSE_TTL_MS) {
    return { ok: false, reason: "response issuedAt is more than 5 minutes from the clock" };
  }
  if (typeof r.payload !== "string" || r.payload === "") return { ok: false, reason: "envelope has no payload" };
  // The payload must be exactly the canonical JSON that was signed.
  try {
    if (canonicalJson(JSON.parse(r.payload as string)) !== r.payload) {
      return { ok: false, reason: "payload is not canonical JSON" };
    }
  } catch {
    return { ok: false, reason: "payload is not valid JSON" };
  }
  const payloadHash = sha256Hex(r.payload as string);
  const expected = Buffer.from(
    hmacSha256Hex(key, bridgeResponseSigningString(action, r.requestId as string, deviceId, r.nonce as number, r.issuedAt as number, payloadHash)),
    "utf8",
  );
  const presented = Buffer.from(r.signature as string, "utf8");
  if (expected.length !== presented.length || !timingSafeEqual(expected, presented)) {
    return { ok: false, reason: "signature verification failed" };
  }
  return { ok: true };
}

/** Masked key hint for polling responses and UI (first 3 + last 2 +
 *  length — same shape as the EA's MaskKey). Never the full key. */
export function maskBridgeKey(key: string): string {
  if (!key) return "";
  if (key.length <= 6) return "SET";
  return `${key.slice(0, 3)}...${key.slice(-2)} (${key.length} chars)`;
}

/** Actor label for bridge audit rows: the authenticated device, never
 *  a caller-supplied string. */
export function bridgeActor(connection: Pick<BrokerRow, "login">): string {
  return `bridge_device:${connection.login}`;
}

/**
 * §27 (R26-3) — bridge-device caller proof for the MutationService
 * boundary. The ONLY construction site for this attestation is a
 * bridge handler that has just run authenticateBridgeRequest()
 * successfully (signed HMAC envelope + device binding + nonce +
 * epoch + audit gate). Since §27 the proof is a SIGNED envelope
 * (callerProof.mintBridgeProof): it carries the authenticated
 * bridge envelope fields verbatim AND a caller-proof HMAC binding
 * (connectionId, requestId, deviceId, nonce, epoch, issuedAt).
 * The §26 shape — a bare `{connectionId}` with the signed
 * envelope stripped away — is gone: the service verifies the
 * caller-proof signature in-transaction and refuses any
 * unsigned bridge attestation (the exact D03 fabrication). The
 * service classifies it as bridge_device and admits it ONLY for
 * the inventory id the sealed action maps to (bridgeSync →
 * bridge_sync_snapshot, bridgePollOrders → bridge_poll_orders,
 * bridgeReportExecution → bridge_report_execution — §28 fix2b
 * RT-B04; the seal is single-use, action- and payload-bound, and
 * freshness-checked at seal and mint, RT-B03/B05/B09). This is attestation, not
 * authentication — same trust model as auth.callerProof (the
 * handler attests an identity the platform already verified); no
 * other call site may construct it. A caller carrying both a
 * viewer and this attestation is malformed and is refused by the
 * service.
 */
export function bridgeDeviceProof(
  authed: Extract<BridgeAuthResult, { status: "authenticated" }>,
  binding: ProofBinding,
): { bridgeProof: import("./callerProof").SignedBridgeProof } {
  // §28 P07B + fix2b: mintBridgeProof mints ONLY from the sealed
  // snapshot authenticateBridgeRequest created after re-verifying
  // the envelope HMAC against the bridge key, exactly ONCE per
  // seal, only for the sealed action's inventory id, carrying the
  // signed payload's hash. A fabricated authenticated-result
  // object throws here. Handler sites pass a binding
  // { inventoryId, client } (§28 bearer binding; required since
  // §28 valfix VAL-H12) and verify the payload hash before
  // applying the payload.
  return mintBridgeProof(authed, binding);
}

export type BridgeAuthResult =
  | { status: "authenticated"; connection: BrokerRow; deviceId: string; actor: string; requestId: string; envelope: BridgeAuthEnvelope }
  | { status: "replay"; storedResult: unknown; requestId: string };

function deny(message: string): never {
  throw new BridgeAuthError(message);
}

function validateEnvelope(auth: unknown): BridgeAuthEnvelope {
  if (!auth || typeof auth !== "object") deny("Bridge authentication failed — signed envelope (auth) is required. The v1.11 EA sends the bare key only; install JarvisBridge v1.12, which signs every request.");
  const a = auth as Record<string, unknown>;
  if (typeof a.requestId !== "string" || a.requestId.length < 8 || a.requestId.length > 128 || !/^[A-Za-z0-9-]+$/.test(a.requestId)) {
    deny("Bridge authentication failed — requestId must be 8–128 characters (letters, digits, hyphens).");
  }
  if (typeof a.deviceId !== "string" || a.deviceId.length < 1 || a.deviceId.length > 64) {
    deny("Bridge authentication failed — deviceId is missing or malformed.");
  }
  if (typeof a.nonce !== "number" || !Number.isInteger(a.nonce) || a.nonce < 1) {
    deny("Bridge authentication failed — nonce must be a positive integer.");
  }
  if (typeof a.epoch !== "number" || !Number.isInteger(a.epoch) || a.epoch < 1) {
    deny("Bridge authentication failed — epoch must be a positive integer.");
  }
  if (typeof a.issuedAt !== "number" || !Number.isInteger(a.issuedAt) || a.issuedAt < 0) {
    deny("Bridge authentication failed — issuedAt must be a unix-millisecond timestamp.");
  }
  if (typeof a.signature !== "string" || !/^[0-9a-f]{64}$/.test(a.signature)) {
    deny("Bridge authentication failed — signature must be 64 lowercase hex characters (HMAC-SHA256).");
  }
  return a as unknown as BridgeAuthEnvelope;
}

async function failClaim(db: Db, requestId: string): Promise<void> {
  try {
    await db
      .update(schema.bridgeRequests)
      .set({ status: "failed", updatedAt: new Date() })
      .where(eq(schema.bridgeRequests.requestId, requestId));
  } catch {
    /* best effort only — the claim insert itself may have failed */
  }
}

/** Mark a claim completed with its stored outcome (idempotent-replay
 *  receipt). Exported for handlers. */
export async function completeBridgeRequest(db: Db, requestId: string, result: unknown): Promise<void> {
  await db
    .update(schema.bridgeRequests)
    .set({ status: "completed", resultJson: JSON.stringify(result ?? null), updatedAt: new Date() })
    .where(eq(schema.bridgeRequests.requestId, requestId));
}

/** Mark a claim failed after acceptance (best-effort; never masks the
 *  original error). Exported for handlers. */
export async function failBridgeRequest(db: Db, requestId: string): Promise<void> {
  await failClaim(db, requestId);
}

/**
 * Authenticate + authorise one bridge request, and claim its requestId.
 * Returns `authenticated` (proceed with the mutation, then complete or
 * fail the claim) or `replay` (serve the stored outcome, mutate
 * nothing). Throws BridgeAuthError / AuditWriteUnavailableError on any
 * failure — fail-closed, before any mutation.
 *
 * `args` is the action's full request object: `auth` (the envelope) +
 * the business fields. The split happens here so the handler's first
 * statement IS this call (the §16 first-statement guard inventory
 * reads it as the bridge guard). `viewer` is rejected outright: the
 * bridge channel is device-only.
 */
export async function authenticateBridgeRequest(
  ctx: Pick<Ctx, "viewer" | "db">,
  action: BridgeAction,
  args: Record<string, unknown>,
): Promise<BridgeAuthResult> {
  // (1) Device-only channel. A viewer — peer, owner, anyone — cannot
  // invoke a bridge action, with or without a key.
  if (ctx.viewer !== undefined && ctx.viewer !== null) {
    deny("Bridge actions accept device credentials only — a viewer-authenticated caller cannot invoke a bridge action. Use the Broker tab actions.");
  }
  const { auth, ...payload } = args;
  const env = validateEnvelope(auth);
  const db = ctx.db<typeof schema>();
  // Concurrent bridge requests (a transport retry racing the original)
  // collide on the claim insert / nonce advance; busy_timeout makes the
  // loser wait on the lock instead of failing instantly with
  // SQLITE_BUSY. Same pattern as writeAuditEvent.
  try {
    await db.run(sql`PRAGMA busy_timeout = 5000`);
  } catch {
    /* best-effort only */
  }

  // (3) Device binding. There is exactly one connection row; the
  // registered device is its (server, login). A request for any other
  // device, or a payload login that does not match, is refused.
  const connection = (await db.select().from(schema.brokerConnections).limit(1))[0];
  if (!connection || !connection.bridgeKey) {
    deny("Bridge authentication failed — no bridge connection with a key is saved. Save the FundedNext connection first, then reveal the bridge key.");
  }
  if (env.deviceId !== connection.login) {
    deny("Bridge authentication failed — deviceId does not match the registered bridge device for this connection.");
  }
  const payloadLogin = payload["login"];
  if (typeof payloadLogin === "string" && payloadLogin !== "" && payloadLogin !== connection.login) {
    deny(`Bridge login mismatch — the EA is reporting account ${payloadLogin} but the saved connection is for ${connection.login}. Nothing was synced.`);
  }
  if (env.epoch !== connection.bridgeNonceEpoch) {
    deny(`Bridge authentication failed — nonce epoch ${env.epoch} does not match the current epoch ${connection.bridgeNonceEpoch}. The bridge key was rotated: update the EA inputs (new key + epoch ${connection.bridgeNonceEpoch}).`);
  }

  // (4) Freshness. Timestamps bound staleness only; replay protection
  // is the nonce + requestId below.
  const nowMs = Date.now();
  if (Math.abs(nowMs - env.issuedAt) > BRIDGE_REQUEST_TTL_MS) {
    deny("Bridge authentication failed — request expired (issuedAt is more than 5 minutes from the server time). Check the clock on the MT5 PC.");
  }

  // (5) Signature over (action, requestId, deviceId, nonce, epoch,
  // issuedAt, payloadHash). Any modification to the payload, the
  // action, or the canonicalisation fails here.
  const payloadHash = bridgePayloadHash(payload);
  const expected = Buffer.from(signBridgeRequest(connection.bridgeKey, action, env, payload), "utf8");
  const presented = Buffer.from(env.signature, "utf8");
  if (expected.length !== presented.length || !timingSafeEqual(expected, presented)) {
    deny("Bridge authentication failed — signature verification failed. Check the Bridge Key in the EA inputs against the Broker tab, and that JarvisBridge v1.12 (signed requests) is installed.");
  }

  // (6) Claim the requestId. The PRIMARY KEY makes a concurrent
  // duplicate fail here instead of double-applying.
  try {
    await db.insert(schema.bridgeRequests).values({
      requestId: env.requestId,
      deviceId: env.deviceId,
      action,
      nonce: env.nonce,
      epoch: env.epoch,
      payloadHash,
      status: "received",
    });
  } catch {
    const existing = (await db.select().from(schema.bridgeRequests).where(eq(schema.bridgeRequests.requestId, env.requestId)).limit(1))[0];
    if (!existing) throw new BridgeAuthError("Bridge authentication failed — the request claim could not be recorded. The bridge request was refused.");
    if (existing.action !== action || existing.payloadHash !== payloadHash || existing.nonce !== env.nonce) {
      deny("Bridge authentication failed — duplicate requestId with different content. Request IDs are single-use: every request needs a fresh requestId.");
    }
    if (existing.status === "completed") {
      let stored: unknown = null;
      try {
        stored = existing.resultJson ? JSON.parse(existing.resultJson) : null;
      } catch {
        stored = null;
      }
      return { status: "replay", storedResult: stored, requestId: env.requestId };
    }
    if (existing.status === "accepted") {
      deny("Bridge request already in progress — the same requestId is being processed. Retry with a fresh requestId (and a fresh nonce).");
    }
    // received / failed: re-arm the claim and re-process from the
    // nonce step. A retry that reaches here with a consumed nonce is
    // still refused by the conditional advance below.
    await db
      .update(schema.bridgeRequests)
      .set({ status: "received", updatedAt: new Date() })
      .where(eq(schema.bridgeRequests.requestId, env.requestId));
  }

  // (7) Nonce: conditional advance. Zero rows = reused or out-of-order.
  const advanced = await db
    .update(schema.brokerConnections)
    .set({ bridgeLastNonce: env.nonce, updatedAt: new Date() })
    .where(and(eq(schema.brokerConnections.id, 1), lt(schema.brokerConnections.bridgeLastNonce, env.nonce)))
    .returning({ id: schema.brokerConnections.id });
  if (advanced.length === 0) {
    await failClaim(db, env.requestId);
    deny(`Bridge authentication failed — stale or reused nonce ${env.nonce}. Nonces must increase strictly within epoch ${connection.bridgeNonceEpoch}; if the EA lost its counter, rotate the bridge key (which starts a new epoch).`);
  }

  // (8) Audit gate: refuse the mutation while the audit authority is
  // unavailable, before anything lands.
  try {
    await assertAuditWritable(db);
  } catch (e) {
    await failClaim(db, env.requestId);
    throw e;
  }

  // (9) Intent accepted — the claim is the record. The handler now
  // mutates and then completes (or fails) the claim.
  await db
    .update(schema.bridgeRequests)
    .set({ status: "accepted", updatedAt: new Date() })
    .where(eq(schema.bridgeRequests.requestId, env.requestId));

  const authed: Extract<BridgeAuthResult, { status: "authenticated" }> = {
    status: "authenticated", connection, deviceId: env.deviceId,
    actor: bridgeActor(connection), requestId: env.requestId, envelope: env,
  };
  // §28 P07B: seal before returning — independently re-verify the
  // envelope HMAC against the bridge key and snapshot it in
  // callerProof's module-private WeakMap. bridgeDeviceProof can
  // mint only from this sealed object; an arbitrary envelope cannot.
  sealBridgeAuthentication(authed, action, payload, connection.bridgeKey);
  return authed;
}
