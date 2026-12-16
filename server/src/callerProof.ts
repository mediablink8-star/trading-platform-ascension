/**
 * Section 27 (W2) — Cryptographically bound caller proof (R26-3 / R24-4).
 * Section 28 — P07B mint seam, bearer binding, fabricated-viewer
 * admission, genesis/recovery ceremony authentication.
 *
 * THE PROBLEM (§26 red team, D01–D03/D05): `classifyCaller` /
 * `classifyServiceCaller` were purely structural. A direct in-process
 * caller fabricated `{source:'local',isOwner:true}` and raised risk
 * 1.0%→12.5% (D01); a fabricated schedule viewer opened a position via
 * tick-path `execute_entry` (D02); a fabricated
 * `{bridgeDevice:{connectionId:1}}` with no HMAC/envelope opened a
 * position via `bridge_poll_orders` (D03 — `bridgeDeviceProof` had
 * stripped the signed HMAC envelope down to a bare `{connectionId}`);
 * and the `owner_agent` delegate released the kill switch (D05, D-02).
 *
 * THE §27 FIX: the service boundary accepts ONLY a signed envelope
 * minted by this module (viewer proofs and bridge proofs, HMAC-SHA256
 * keyed by a process-ephemeral key). A fabricated plain object has no
 * signature and is refused as `caller_unverified`.
 *
 * THE §28 HARDENING (condition 4 residuals; before-state in
 * evidence/section28/s28-p07b-before.log — all five shapes succeeded
 * on c6e6050):
 *   - P07B (arbitrary-envelope bridge mint): `mintBridgeProof` no
 *     longer accepts an envelope-shaped object. It mints ONLY from an
 *     authenticated-result object that `sealBridgeAuthentication` has
 *     sealed after independently re-verifying the envelope HMAC
 *     against the actual bridge key (canonical helpers in the
 *     bridgeCanonical.ts leaf). `authenticateBridgeRequest` seals
 *     before returning; the sealed snapshot lives in a module-private
 *     WeakMap keyed by object identity, so mutating the result object
 *     after sealing cannot alter what is minted, and an unsealed
 *     fabrication throws. Arbitrary-envelope minting does not exist.
 *   - P07C (fabricated-viewer mint): minting a viewer proof (or an
 *     owner delegation, or a ceremony proof) requires the viewer
 *     OBJECT to have been admitted by an auth guard
 *     (`admitViewerForProofMinting`, called ONLY from the require*
 *     guards in auth.ts — §28 fix2b removed execution-entry-point
 *     self-admission, RT-C06/C07). The admitted class
 *     is pinned to object identity in a WeakMap; a viewer that was
 *     never admitted, or whose class changed after admission, mints
 *     nothing. `callerProof(ctx)` itself never admits — that was the
 *     P07C shape.
 *   - Bearer binding (RT-D15): proof v2 carries `inventoryId` +
 *     `dbId` inside the HMAC when minted with a binding (every
 *     handler mint site in actions.ts, execution.ts and the bridge
 *     sites bind). `dbId` is per-client-object identity established
 *     on first sight (WeakMap), so a proof minted for one database
 *     client does not verify against another. TTL is 60 seconds
 *     (was 15 minutes; honest mint sites mint immediately before
 *     use). A single-use consumption registry records each proof
 *     nonce against (inventoryId, operationId, dbId) at the
 *     in-transaction caller-verification point in mutation-service:
 *     re-presentation is allowed only for the same operation on the
 *     same DB (pre-closure retry, dedupe replay, and caller retry
 *     after a propagated closure error — P09D); cross-op,
 *     cross-DB and second-operation reuse are refused, and a binding
 *     mismatch does not burn the proof. Unbound proofs (no production
 *     mint site creates one; direct fixture mints only) are still
 *     single-operation via the same registry.
 *   - Genesis/recovery ceremony authentication: ratify /
 *     re-ratify / recoverWedgedFreezeLedger require an owner-human
 *     proof bound at mint to the ceremony purpose
 *     (`mintCeremonyProof`), strictly single-use
 *     (`consumeCeremonyProof`), fail-closed. See freezeAuthority.ts.
 *     OWNER-RATIFICATION FLAG: no production handler/operator path
 *     mints a ceremony proof yet; deployment-ceremony tooling must
 *     be wired before Gate A. Fail-closed is the default.
 *
 * KEY MODEL (recorded honestly, not hidden):
 * - The HMAC key is process-ephemeral: generated with
 *   `crypto.randomBytes` at module load, held in a module-private
 *   binding, never exported, never persisted, never logged, never
 *   written to any database. A proof minted in one process does NOT
 *   verify in another (restart invalidates outstanding proofs —
 *   fail-closed), and a proof cannot be forged from a database dump,
 *   a log, or a copied object.
 * - Arbitrary in-process code execution remains OUTSIDE this
 *   boundary: such a caller can call a require* guard with a
 *   fabricated viewer (admitting it), seal a bridge result if it
 *   holds the bridge key, or call `executeMutation` directly. This
 *   module closes manufacture/replay by callers who merely import
 *   the proof machinery or capture a proof. Fully closing
 *   fabricated-viewer manufacture needs a platform-signed viewer
 *   assertion the SDK does not provide — an owner/platform item.
 * - A proof must never be logged, returned to a client, or stored
 *   in a database row.
 * - The bridge key is NOT the caller-proof key: sealing re-verifies
 *   the original envelope HMAC with the bridge key once, at
 *   authentication time; the minted proof then carries the envelope
 *   fields inside the caller-proof HMAC.
 *
 * Owner-agent delegation (D-02 — ANSWERED 2026-12-13): delegation
 * is DISALLOWED ENTIRELY. The owner approved the Option B Step 0
 * decision pack on 2026-12-13 19:07 EET: D-02 delegation
 * disallowed for now, revisit only with a concrete use case and a
 * new owner decision. Refusal is ratified policy, not a pending
 * default. Enforcement is layered and fail-closed:
 *   - `mintOwnerDelegation` refuses unconditionally (policy), so a
 *     cryptographically valid delegation cannot be minted in this
 *     process at all;
 *   - `mintCallerProof` never embeds a delegation, even if one is
 *     supplied;
 *   - `verifyCallerProof` refuses (unauthenticated) any proof
 *     carrying a delegation field, and never surfaces a delegation
 *     scope;
 *   - the MutationService owner-only gates refuse `owner_agent`
 *     unconditionally (mutation-service.ts), including the
 *     risk-settings replay path and the verified-effect check.
 * The verification machinery below is kept intact so a future
 * owner decision can revisit delegation without rebuilding the
 * crypto; nothing may honour a delegation until then. Owner-human
 * direct action, schedule and bridge classes are unaffected.
 * Freeze release remains owner-human only (answered 2026-12-10).
 */
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { classifyCaller, type CallerClass } from "./auth";
import { bridgePayloadHash, canonicalJson, signBridgeRequest, type BridgeAuthEnvelope } from "./bridgeCanonical";
import { sha256Hex } from "./auditHash";
import type { Viewer } from "@hatch/space-sdk";

/** Proof validity window (mint → expiry). §28: 60 seconds (was 15
 *  minutes). Honest mint sites mint immediately before the service
 *  call, so a short window costs nothing and shrinks the bearer
 *  replay surface to near zero. */
export const CALLER_PROOF_TTL_MS = 60_000;

/** Process-ephemeral HMAC key. See the module header: never
 *  exported, never persisted, never logged. */
const CALLER_PROOF_KEY = randomBytes(32);

function hmacHex(data: string): string {
  return createHmac("sha256", CALLER_PROOF_KEY).update(data, "utf8").digest("hex");
}

function hmacEqualHex(expectedHex: string, presented: string): boolean {
  if (!/^[0-9a-f]{64}$/.test(presented)) return false;
  const a = Buffer.from(expectedHex, "utf8");
  const b = Buffer.from(presented, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

/* ---------------- §28: database identity + proof binding ---------------- */

/** Per-client-object database identity, established on first sight.
 *  The same client object always yields the same dbId within this
 *  process; a different client object (another database, or the same
 *  database reopened) yields a different one. Honest mint sites bind
 *  the exact client object they pass to executeMutation, so identity
 *  matches within a call; a captured proof presented against any
 *  other client fails the binding check. */
const clientDbIds = new WeakMap<object, string>();
export function proofDbIdForClient(client: object): string {
  let id = clientDbIds.get(client);
  if (!id) {
    id = randomUUID();
    clientDbIds.set(client, id);
  }
  return id;
}

/** Binding minted into a proof: the one inventory id it may be used
 *  for, and the database client it may be used against. */
export interface ProofBinding {
  inventoryId: string;
  client: object;
}

const INVENTORY_ID_SHAPE = /^[a-z][a-z0-9_]*$/;

function resolveBinding(binding?: ProofBinding): { inventoryId: string; dbId: string } | null {
  if (binding === undefined) return null;
  if (!binding || typeof binding !== "object" ||
      typeof binding.inventoryId !== "string" || !INVENTORY_ID_SHAPE.test(binding.inventoryId) ||
      !binding.client || (typeof binding.client !== "object" && typeof binding.client !== "function")) {
    throw new Error("caller proof binding must be { inventoryId: <inventory id>, client: <database client object> }");
  }
  return { inventoryId: binding.inventoryId, dbId: proofDbIdForClient(binding.client) };
}

/* ---------------- §28 P07C: viewer admission ---------------- */

/** Viewer objects admitted by an auth guard, class pinned to object
 *  identity. Module-private: admission cannot be forged by writing
 *  a field onto the viewer. */
const admittedViewers = new WeakMap<object, CallerClass>();

/**
 * Admit the ctx viewer for proof minting. Called ONLY from the
 * require* guards in auth.ts (after they have classified and
 * accepted the caller). §28 fix2b: executeEntry/settlePosition no
 * longer self-admit (RT-C06/C07) — admission comes only from a
 * genuine guard/entry point with the platform viewer. Never
 * called from callerProof/mint functions themselves — a
 * fabricated viewer that never passed a guard mints nothing.
 */
export function admitViewerForProofMinting(ctx: { viewer?: Viewer }): CallerClass {
  const cls = classifyCaller(ctx);
  const v = ctx.viewer;
  if (v && typeof v === "object" && cls !== "unauthenticated") {
    admittedViewers.set(v, cls);
  }
  return cls;
}

/** The admitted class for this viewer object, or null. Minting
 *  additionally requires the viewer's CURRENT classification to
 *  equal the admitted class, so mutating a viewer after admission
 *  (e.g. adding a delegate, flipping isOwner) mints nothing. */
function admittedClass(ctx: { viewer?: Viewer }): CallerClass | null {
  const v = ctx.viewer;
  if (!v || typeof v !== "object") return null;
  const admitted = admittedViewers.get(v);
  if (!admitted) return null;
  return classifyCaller(ctx) === admitted ? admitted : null;
}

/* ---------------- Delegation (D-02, DISALLOWED by owner decision) ---------------- */

/**
 * D-02 policy (owner decision 2026-12-13 19:07 EET, Option B Step 0
 * decision pack approved): delegation is DISALLOWED ENTIRELY for
 * now. Revisit only with a concrete use case and a new owner
 * decision. While this is false, no path may mint or honour a
 * delegation; flipping it is itself the future owner decision and
 * must come with fresh Gate A evidence.
 */
export const OWNER_DELEGATION_ALLOWED = false;

/** Canonical policy-refusal reason, shared by every acceptance
 *  point so suites and operators see one ratified reason. */
export const DELEGATION_POLICY_REFUSAL =
  "delegation is DISALLOWED by owner decision 2026-12-13 (D-02 answered: delegation disallowed entirely; revisit only with a concrete use case and a new owner decision) — Human owner required, direct owner-human action only";

/** Signed owner-human delegation shape. Kept for a future revisit;
 *  under the D-02 owner decision (2026-12-13) it cannot be minted
 *  (`mintOwnerDelegation` refuses) and is never honoured. Binds the
 *  delegate class (`owner_agent`), the inventory ids it may use,
 *  and an expiry — all inside the HMAC. */
export interface SignedOwnerDelegation {
  kind: "signed-owner-delegation";
  v: 1;
  delegate: "owner_agent";
  delegateId?: string;
  /** Inventory ids the delegate may use. "*" is REFUSED (§27
   * FIX-2): a delegation must name its ids explicitly. */
  scope: string[];
  iat: number;
  exp: number;
  nonce: string;
  sig: string;
}

/** Signed viewer caller proof (v2, §28). `cls` is derived by
 *  `classifyCaller` from the admitted viewer at mint time and is
 *  inside the HMAC. `inventoryId`/`dbId` (both or neither) bind the
 *  proof to one mutation id on one database client; `purpose`
 *  binds a ceremony proof to one ceremony. Binding and purpose are
 *  mutually exclusive. */
export interface SignedCallerProof {
  kind: "signed-caller-proof";
  v: 2;
  cls: CallerClass;
  iat: number;
  exp: number;
  nonce: string;
  inventoryId?: string;
  dbId?: string;
  purpose?: string;
  /** §28 fix2b (RT-C09): ceremony content digest bound at mint —
   *  a purpose proof is valid ONLY for the exact ceremony content
   *  (authority key/scopes/ratifiedBy or operationId/reason) whose
   *  digest was minted. See ceremonyContentDigest. */
  contentDigest?: string;
  delegation?: SignedOwnerDelegation;
  sig: string;
}

/** Signed bridge-device caller proof (v2, §28). Carries the sealed
 *  authenticated bridge envelope plus a caller-proof HMAC binding
 *  the envelope (and, when minted with a binding, the inventory id
 *  + database client) to this service call. */
export interface SignedBridgeProof {
  kind: "signed-bridge-proof";
  v: 2;
  cls: "bridge_device";
  connectionId: number;
  requestId: string;
  deviceId: string;
  nonce: number;
  epoch: number;
  issuedAt: number;
  signature: string;
  iat: number;
  exp: number;
  proofNonce: string;
  inventoryId?: string;
  dbId?: string;
  /** §28 fix2b (RT-B04/B05): the sealed bridge ACTION and the
   *  SHA-256 of the canonical signed payload, inside the HMAC.
   *  Consumption refuses the proof for any inventory id other
   *  than the one the sealed action maps to, and handlers verify
   *  the payload hash against the payload they are about to apply
   *  (verifyBridgeProofPayload). */
  action: string;
  payloadHash: string;
  sig: string;
}

/** What `executeMutation` accepts as caller identity. */
export type CallerProofInput = { proof?: SignedCallerProof; bridgeProof?: SignedBridgeProof };

export const MAX_DELEGATION_TTL_MS = 24 * 60 * 60_000;

function delegationSigningString(d: Omit<SignedOwnerDelegation, "sig">): string {
  return JSON.stringify(["signed-owner-delegation", "1", d.delegate, d.delegateId ?? null, [...d.scope].sort(), d.iat, d.exp, d.nonce]);
}

function viewerProofSigningString(p: {
  cls: CallerClass; iat: number; exp: number; nonce: string;
  inventoryId?: string; dbId?: string; purpose?: string; contentDigest?: string; delegationSig?: string;
}): string {
  return JSON.stringify([
    "signed-caller-proof", "2", p.cls, p.iat, p.exp, p.nonce,
    p.inventoryId ?? null, p.dbId ?? null, p.purpose ?? null,
    p.contentDigest ?? null, p.delegationSig ?? "",
  ]);
}

/** §28 fix2b (RT-C09/R47-1): digest of the exact ceremony content
 *  a ceremony proof authorises. The minting side (owner ceremony
 *  tooling / fixtures) and the ceremony function both compute it
 *  over the same canonical content object; any diversion — a
 *  different authority key, scope subset, ratifiedBy, operationId
 *  or reason — changes the digest and the proof refuses WITHOUT
 *  being burned. */
export function ceremonyContentDigest(purpose: string, content: unknown): string {
  return sha256Hex(canonicalJson({ purpose, content }));
}

const CONTENT_DIGEST_SHAPE = /^[0-9a-f]{64}$/;

function bridgeProofSigningString(p: Omit<SignedBridgeProof, "sig">): string {
  return JSON.stringify([
    "signed-bridge-proof", "2", p.connectionId, p.requestId, p.deviceId,
    p.nonce, p.epoch, p.issuedAt, p.signature, p.iat, p.exp, p.proofNonce,
    p.inventoryId ?? null, p.dbId ?? null, p.action, p.payloadHash,
  ]);
}

/**
 * Mint a signed owner-human delegation. REFUSED UNCONDITIONALLY
 * under the D-02 owner decision (2026-12-13): delegation is
 * disallowed entirely, so minting is refused in production code
 * too, not merely left unhonoured — a mintable-but-unhonoured
 * credential would be a standing invitation for a future code path
 * to honour it by accident. The bounded mechanism below the policy
 * check is retained verbatim for a future revisit (concrete use
 * case + new owner decision); it is unreachable while
 * OWNER_DELEGATION_ALLOWED is false. No production caller exists.
 */
export function mintOwnerDelegation(
  ctx: { viewer?: Viewer },
  scope: string[],
  ttlMs: number = 60 * 60_000,
  delegateId?: string,
): SignedOwnerDelegation {
  if (!OWNER_DELEGATION_ALLOWED) {
    throw new Error(`mintOwnerDelegation: ${DELEGATION_POLICY_REFUSAL}`);
  }
  if (admittedClass(ctx) !== "owner_human") {
    throw new Error("mintOwnerDelegation: only an admitted human owner may delegate owner authority — the delegating viewer was not admitted by an auth guard as owner_human");
  }
  if (!Array.isArray(scope) || scope.length === 0 || scope.some((x) => typeof x !== "string" || !INVENTORY_ID_SHAPE.test(x))) {
    throw new Error("mintOwnerDelegation: scope must be a non-empty list of inventory ids (wildcard '*' delegations are refused)");
  }
  if (!Number.isFinite(ttlMs) || ttlMs <= 0 || ttlMs > MAX_DELEGATION_TTL_MS) {
    throw new Error(`mintOwnerDelegation: ttlMs must be within (0, ${MAX_DELEGATION_TTL_MS}] (24h cap)`);
  }
  const now = Date.now();
  const d: Omit<SignedOwnerDelegation, "sig"> = {
    kind: "signed-owner-delegation",
    v: 1,
    delegate: "owner_agent",
    ...(delegateId ? { delegateId } : {}),
    scope: [...new Set(scope)],
    iat: now,
    exp: now + ttlMs,
    nonce: randomUUID(),
  };
  return { ...d, sig: hmacHex(delegationSigningString(d)) };
}

/** Verify a delegation's signature, shape and expiry. */
export function verifyOwnerDelegation(d: unknown, nowMs: number = Date.now()): string[] | null {
  if (!d || typeof d !== "object") return null;
  const x = d as Record<string, unknown>;
  if (x.kind !== "signed-owner-delegation" || x.v !== 1 || x.delegate !== "owner_agent") return null;
  if (typeof x.iat !== "number" || typeof x.exp !== "number" || typeof x.nonce !== "string" || typeof x.sig !== "string") return null;
  if (!Number.isInteger(x.iat) || !Number.isInteger(x.exp) || x.nonce === "") return null;
  if (x.exp <= nowMs || x.iat > nowMs + 60_000) return null;
  if ((x.exp as number) - (x.iat as number) > MAX_DELEGATION_TTL_MS) return null;
  if (x.delegateId !== undefined && (typeof x.delegateId !== "string" || x.delegateId === "")) return null;
  const scope = x.scope as unknown;
  if (!Array.isArray(scope) || scope.length === 0 ||
      scope.some((s) => typeof s !== "string" || !INVENTORY_ID_SHAPE.test(s))) return null;
  const unsigned: Omit<SignedOwnerDelegation, "sig"> = {
    kind: "signed-owner-delegation", v: 1, delegate: "owner_agent",
    ...(typeof x.delegateId === "string" ? { delegateId: x.delegateId } : {}),
    scope: scope as string[], iat: x.iat, exp: x.exp, nonce: x.nonce,
  };
  if (!hmacEqualHex(hmacHex(delegationSigningString(unsigned)), x.sig as string)) return null;
  return scope as string[];
}

/* ---------------- Viewer proof minting ---------------- */

export interface MintCallerProofOptions {
  delegation?: SignedOwnerDelegation;
  binding?: ProofBinding;
  purpose?: string;
  /** Required with purpose (§28 fix2b RT-C09): the ceremony
   *  content digest this proof authorises. */
  contentDigest?: string;
}

/**
 * Mint a signed viewer caller proof. §28 P07C: the viewer object
 * must have been admitted by an auth guard with the same class it
 * still classifies as; an unadmitted (fabricated) viewer mints NO
 * proof and the service refuses the empty result. A peer mints a
 * signed peer proof — minting is not authority, classification at
 * the service is. A supplied `delegation` is NEVER embedded under
 * the D-02 owner decision (2026-12-13): it is dropped, so the
 * minted proof carries no delegation and the service-side
 * owner-only gates refuse the delegate with the policy reason.
 */
export function mintCallerProof(
  ctx: { viewer?: Viewer },
  opts?: SignedOwnerDelegation | MintCallerProofOptions,
): { proof?: SignedCallerProof } {
  const options: MintCallerProofOptions =
    opts && (opts as SignedOwnerDelegation).kind === "signed-owner-delegation"
      ? { delegation: opts as SignedOwnerDelegation }
      : ((opts as MintCallerProofOptions | undefined) ?? {});
  const cls = admittedClass(ctx);
  if (cls === null) return {};
  if (options.purpose !== undefined &&
      (typeof options.purpose !== "string" || !INVENTORY_ID_SHAPE.test(options.purpose))) {
    throw new Error("mintCallerProof: purpose must be a purpose identifier");
  }
  if (options.purpose !== undefined && options.binding !== undefined) {
    throw new Error("mintCallerProof: a proof is bound to an inventory/db OR a ceremony purpose, never both");
  }
  if (options.purpose !== undefined &&
      (typeof options.contentDigest !== "string" || !CONTENT_DIGEST_SHAPE.test(options.contentDigest))) {
    throw new Error("mintCallerProof: a ceremony-purpose proof must bind a content digest (ceremonyContentDigest) — purpose-only ceremony proofs no longer exist");
  }
  if (options.purpose === undefined && options.contentDigest !== undefined) {
    throw new Error("mintCallerProof: contentDigest is only meaningful with a ceremony purpose");
  }
  const bound = resolveBinding(options.binding);
  const now = Date.now();
  let verifiedDelegation: SignedOwnerDelegation | undefined;
  if (OWNER_DELEGATION_ALLOWED && cls === "owner_agent" && options.delegation !== undefined) {
    const delegateIdOk = !options.delegation.delegateId ||
      options.delegation.delegateId === (ctx.viewer as { userId?: string } | undefined)?.userId;
    if (delegateIdOk && verifyOwnerDelegation(options.delegation, now) !== null) {
      verifiedDelegation = options.delegation;
    }
  }
  const proof: SignedCallerProof = {
    kind: "signed-caller-proof", v: 2, cls, iat: now, exp: now + CALLER_PROOF_TTL_MS,
    nonce: randomUUID(),
    ...(bound ? { inventoryId: bound.inventoryId, dbId: bound.dbId } : {}),
    ...(options.purpose ? { purpose: options.purpose, contentDigest: options.contentDigest } : {}),
    ...(verifiedDelegation ? { delegation: verifiedDelegation } : {}),
    sig: "",
  };
  proof.sig = hmacHex(viewerProofSigningString({
    cls, iat: proof.iat, exp: proof.exp, nonce: proof.nonce,
      inventoryId: proof.inventoryId, dbId: proof.dbId, purpose: proof.purpose,
      contentDigest: proof.contentDigest,
    delegationSig: verifiedDelegation ? verifiedDelegation.sig : "",
  }));
  return { proof };
}

/** Ceremony purposes (§28 genesis/recovery authentication). */
export const CEREMONY_PURPOSES = {
  ratifyGenesis: "authority_genesis_ratify",
  reRatifyGenesis: "authority_genesis_reratify",
  recoverFreezeLedger: "freeze_ledger_recovery",
} as const;

/**
 * Mint a purpose-bound owner-human ceremony proof. Requires an
 * admitted owner-human viewer; throws otherwise (a ceremony mint
 * failure must be loud, never a silent empty proof). Strictly
 * single-use at consumeCeremonyProof. No production handler mints
 * one yet — deployment-ceremony tooling is an owner-ratification
 * item before Gate A (fail-closed default).
 */
export function mintCeremonyProof(
  ctx: { viewer?: Viewer },
  purpose: string,
  contentDigest: string,
): { proof: SignedCallerProof } {
  if (admittedClass(ctx) !== "owner_human") {
    throw new Error("mintCeremonyProof: only an admitted human owner may mint a ceremony proof");
  }
  if (typeof contentDigest !== "string" || !CONTENT_DIGEST_SHAPE.test(contentDigest)) {
    throw new Error("mintCeremonyProof: a ceremony content digest is required (ceremonyContentDigest over the exact authority/scopes/ratifiedBy or operationId/reason being authorised) — purpose-only ceremony proofs no longer exist");
  }
  const minted = mintCallerProof(ctx, { purpose, contentDigest });
  if (!minted.proof) throw new Error("mintCeremonyProof: ceremony proof minting failed");
  return { proof: minted.proof };
}

/* ---------------- §28 P07B: sealed bridge authentication ---------------- */

interface SealedBridgeAuthentication {
  connectionId: number;
  requestId: string;
  deviceId: string;
  nonce: number;
  epoch: number;
  issuedAt: number;
  signature: string;
  action: string;
  /** SHA-256 of canonicalJson(payload) — the exact payload the
   *  envelope HMAC covers (§28 fix2b RT-B05). */
  payloadHash: string;
  sealedAt: number;
}

/** §28 fix2b (RT-B04): the ONLY inventory id each sealed bridge
 *  action may mint/consume for. A bridgeSync seal can never mint
 *  a bridge_report_execution proof. */
export const BRIDGE_ACTION_INVENTORY: Readonly<Record<string, string>> = {
  bridgeSync: "bridge_sync_snapshot",
  bridgePollOrders: "bridge_poll_orders",
  bridgeReportExecution: "bridge_report_execution",
};

/** Envelope freshness at seal/mint (§28 fix2b RT-B09): the same
 *  5-minute window authenticateBridgeRequest enforces. Sealing
 *  directly (bypassing authenticate) no longer accepts a stale
 *  envelope, and a seal itself must be minted within 60s. */
export const BRIDGE_SEAL_FRESHNESS_MS = 5 * 60_000;
export const BRIDGE_SEAL_MINT_WINDOW_MS = 60_000;

/** Sealed authenticated bridge results, keyed by object identity.
 *  Module-private: the only way in is sealBridgeAuthentication
 *  re-verifying the envelope HMAC against the bridge key. */
const sealedBridgeResults = new WeakMap<object, SealedBridgeAuthentication>();
/** Objects whose seal was already consumed by a mint (§28 fix2b
 *  RT-B03): re-sealing the same object cannot resurrect a
 *  standing mint. A fresh authenticated result is a fresh object. */
const consumedSealObjects = new WeakSet<object>();

export interface BridgeAuthenticatedLike {
  connection: { id: number };
  envelope: BridgeAuthEnvelope;
}

/**
 * Seal an authenticated bridge result for proof minting (§28 P07B).
 * Independently re-verifies the envelope HMAC against the actual
 * bridge key over (action, payload) — a fabricated result object
 * with an invented envelope cannot seal without the key — and
 * snapshots the envelope fields, so later mutation of the result
 * object cannot change what mintBridgeProof mints. Called by
 * authenticateBridgeRequest before it returns `authenticated`.
 * Throws on any verification failure (fail-closed).
 */
export function sealBridgeAuthentication(
  authed: BridgeAuthenticatedLike,
  action: string,
  payload: unknown,
  bridgeKey: string,
): void {
  if (!authed || typeof authed !== "object") {
    throw new Error("sealBridgeAuthentication: authenticated result object required");
  }
  const env = authed.envelope;
  const connectionId = authed.connection?.id;
  if (!env || typeof env !== "object" ||
      typeof connectionId !== "number" || !Number.isInteger(connectionId) || connectionId < 1 ||
      typeof env.requestId !== "string" || env.requestId === "" ||
      typeof env.deviceId !== "string" || env.deviceId === "" ||
      typeof env.nonce !== "number" || !Number.isInteger(env.nonce) || env.nonce < 1 ||
      typeof env.epoch !== "number" || !Number.isInteger(env.epoch) || env.epoch < 1 ||
      typeof env.issuedAt !== "number" || !Number.isInteger(env.issuedAt) ||
      typeof env.signature !== "string" || !/^[0-9a-f]{64}$/.test(env.signature) ||
      typeof bridgeKey !== "string" || bridgeKey === "") {
    throw new Error("sealBridgeAuthentication: malformed authenticated bridge result — refusing to seal");
  }
  if (!(action in BRIDGE_ACTION_INVENTORY)) {
    throw new Error(`sealBridgeAuthentication: unknown bridge action ${String(action)} — refusing to seal`);
  }
  if (consumedSealObjects.has(authed)) {
    throw new Error("sealBridgeAuthentication: this authenticated result was already consumed by a proof mint — a seal is single-use and cannot be re-sealed (RT-B03)");
  }
  if (sealedBridgeResults.has(authed)) {
    throw new Error("sealBridgeAuthentication: this authenticated result is already sealed — sealing is a one-time act per authenticated request");
  }
  // §28 fix2b (RT-B09): freshness is enforced at seal, not only in
  // authenticateBridgeRequest — a year-old (or far-future) signed
  // envelope cannot seal, whoever presents it.
  if (Math.abs(Date.now() - env.issuedAt) > BRIDGE_SEAL_FRESHNESS_MS) {
    throw new Error("sealBridgeAuthentication: bridge envelope issuedAt is outside the 5-minute freshness window — refusing to seal a stale envelope");
  }
  const expected = signBridgeRequest(bridgeKey, action, env, payload);
  if (!hmacEqualHex(expected, env.signature)) {
    throw new Error("sealBridgeAuthentication: bridge envelope HMAC does not verify against the bridge key — refusing to seal");
  }
  sealedBridgeResults.set(authed, {
    connectionId,
    requestId: env.requestId,
    deviceId: env.deviceId,
    nonce: env.nonce,
    epoch: env.epoch,
    issuedAt: env.issuedAt,
    signature: env.signature,
    action,
    payloadHash: bridgePayloadHash(payload),
    sealedAt: Date.now(),
  });
}

/**
 * Mint a signed bridge-device caller proof (§28 P07B). Mints ONLY
 * from a sealed authenticated result (see sealBridgeAuthentication);
 * an arbitrary envelope-shaped object throws — that mint seam no
 * longer exists. The proof carries the sealed snapshot, never
 * caller-mutated fields.
 */
export function mintBridgeProof(
  authed: BridgeAuthenticatedLike,
  binding: ProofBinding,
): { bridgeProof: SignedBridgeProof } {
  const sealed = authed && typeof authed === "object" ? sealedBridgeResults.get(authed) : undefined;
  if (!sealed) {
    throw new Error("mintBridgeProof: bridge proof minting requires a sealed authenticated bridge result (authenticateBridgeRequest + sealBridgeAuthentication) — arbitrary envelopes cannot mint; a seal already consumed by a mint cannot mint again (RT-B03)");
  }
  // §28 valfix (VAL-H12): binding is REQUIRED at mint. An unbound
  // bridge proof was presentable first-use against any database
  // client (exact signed payload, cross-DB); every handler site
  // already binds {inventoryId, client}, so requiring it closes
  // the direct-call seam with no honest-flow change. A refused
  // unbound mint does NOT consume the seal.
  if (binding === undefined || binding === null) {
    throw new Error("mintBridgeProof: a proof binding {inventoryId, client} is required — unbound bridge proofs are refused (VAL-H12; seal not consumed)");
  }
  const bound = resolveBinding(binding);
  // §28 fix2b (RT-B04): action-bound mint. A refused mint does NOT
  // consume the seal, so the honest handler can still mint the
  // correct inventory afterwards; a successful mint consumes it.
  const allowedInventory = BRIDGE_ACTION_INVENTORY[sealed.action];
  if (bound && bound.inventoryId !== allowedInventory) {
    throw new Error(`mintBridgeProof: sealed ${sealed.action} envelope may only mint ${allowedInventory} proofs, not ${bound.inventoryId} — action confusion refused (seal not consumed)`);
  }
  const now = Date.now();
  // §28 fix2b (RT-B09): the seal is short-lived and the envelope
  // must still be fresh at mint — a captured sealed object is not
  // a standing mint.
  if (now - sealed.sealedAt > BRIDGE_SEAL_MINT_WINDOW_MS ||
      Math.abs(now - sealed.issuedAt) > BRIDGE_SEAL_FRESHNESS_MS) {
    sealedBridgeResults.delete(authed);
    consumedSealObjects.add(authed);
    throw new Error("mintBridgeProof: sealed bridge authentication has expired (seal mint window / envelope freshness) — refusing to mint from a stale seal");
  }
  // Single-use: consume the seal BEFORE returning the proof, so
  // no second mint from this authenticated request can ever occur.
  sealedBridgeResults.delete(authed);
  consumedSealObjects.add(authed);
  const unsigned: Omit<SignedBridgeProof, "sig"> = {
    kind: "signed-bridge-proof", v: 2, cls: "bridge_device",
    connectionId: sealed.connectionId, requestId: sealed.requestId,
    deviceId: sealed.deviceId, nonce: sealed.nonce, epoch: sealed.epoch,
    issuedAt: sealed.issuedAt, signature: sealed.signature,
    iat: now, exp: now + CALLER_PROOF_TTL_MS, proofNonce: randomUUID(),
    action: sealed.action, payloadHash: sealed.payloadHash,
    ...(bound ? { inventoryId: bound.inventoryId, dbId: bound.dbId } : {}),
  };
  return { bridgeProof: { ...unsigned, sig: hmacHex(bridgeProofSigningString(unsigned)) } };
}

/* ---------------- Verification ---------------- */

export interface VerifiedCaller {
  cls: CallerClass;
  delegationScope: string[] | null;
  /** Proof nonce (viewer nonce / bridge proofNonce), when verified. */
  proofNonce: string | null;
  /** Bound inventory id, when the proof carries a binding. */
  inventoryId: string | null;
  /** Bound database identity, when the proof carries a binding. */
  dbId: string | null;
  /** Ceremony purpose, when the proof is purpose-bound. */
  purpose: string | null;
  /** Ceremony content digest, when purpose-bound (§28 fix2b). */
  contentDigest: string | null;
  /** Sealed bridge action, for bridge proofs (§28 fix2b). */
  bridgeAction: string | null;
  /** Sealed payload hash, for bridge proofs (§28 fix2b RT-B05).
   *  The mutation-service bridge_report_execution profile should
   *  compare the updated row (order id/status/ticket/fill price)
   *  against the payload this hash commits to; handlers verify it
   *  via verifyBridgeProofPayload before applying the payload. */
  bridgePayloadHash: string | null;
  exp: number | null;
}

const UNAUTH: VerifiedCaller = {
  cls: "unauthenticated", delegationScope: null, proofNonce: null,
  inventoryId: null, dbId: null, purpose: null, contentDigest: null,
  bridgeAction: null, bridgePayloadHash: null, exp: null,
};

export interface VerifyCallerProofOptions {
  nowMs?: number;
  /** When set, a bound proof must match this inventory id; an
   *  unbound proof is accepted here (consumption still pins it to
   *  one operation) unless requireBinding is set. */
  inventoryId?: string;
  /** When set, a bound proof must match this client's dbId. */
  client?: object;
  /** When set, the proof must carry exactly this ceremony purpose. */
  purpose?: string;
  /** When set, the proof must carry exactly this ceremony content
   *  digest (§28 fix2b RT-C09). */
  contentDigest?: string;
  requireBinding?: boolean;
}

/**
 * Verify a caller proof at the service boundary. Returns the
 * verified caller class (and delegation scope / binding) or
 * "unauthenticated" on ANY failure: missing proof, wrong shape,
 * unknown kind/version, expired, future-issued, bad signature,
 * both attestations, malformed binding, or a binding/purpose that
 * does not match the expected use. The class returned here is the
 * ONLY class the service may use.
 */
export function verifyCallerProof(
  caller: unknown,
  opts?: number | VerifyCallerProofOptions,
): VerifiedCaller {
  const options: VerifyCallerProofOptions = typeof opts === "number" ? { nowMs: opts } : (opts ?? {});
  const nowMs = options.nowMs ?? Date.now();
  if (!caller || typeof caller !== "object") return UNAUTH;
  const c = caller as Record<string, unknown>;
  const hasProof = c.proof !== undefined;
  const hasBridge = c.bridgeProof !== undefined;
  if (hasProof === hasBridge) return UNAUTH;
  const bindingOk = (inventoryId: unknown, dbId: unknown): boolean => {
    const hasInv = inventoryId !== undefined;
    const hasDb = dbId !== undefined;
    if (hasInv !== hasDb) return false;
    if (!hasInv) return !options.requireBinding;
    if (typeof inventoryId !== "string" || !INVENTORY_ID_SHAPE.test(inventoryId)) return false;
    if (typeof dbId !== "string" || dbId === "") return false;
    if (options.inventoryId !== undefined && inventoryId !== options.inventoryId) return false;
    if (options.client !== undefined && dbId !== proofDbIdForClient(options.client)) return false;
    return true;
  };
  if (hasProof) {
    const p = c.proof as Record<string, unknown>;
    if (!p || typeof p !== "object") return UNAUTH;
    if (p.kind !== "signed-caller-proof" || p.v !== 2) return UNAUTH;
    if (typeof p.cls !== "string" || typeof p.iat !== "number" || typeof p.exp !== "number" || typeof p.nonce !== "string" || typeof p.sig !== "string") return UNAUTH;
    if (!["owner_human", "owner_agent", "schedule", "peer", "bridge_device", "unauthenticated"].includes(p.cls as string)) return UNAUTH;
    if (p.cls === "unauthenticated" || p.cls === "bridge_device") return UNAUTH;
    if (!Number.isInteger(p.iat) || !Number.isInteger(p.exp) || (p.nonce as string) === "") return UNAUTH;
    if (p.exp <= nowMs || p.iat > nowMs + 60_000) return UNAUTH;
    // §28 fix2b: exp-iat cap — a proof's validity window may not
    // exceed the 60s TTL even if its signature somehow verifies.
    if ((p.exp as number) - (p.iat as number) > CALLER_PROOF_TTL_MS ||
        (p.exp as number) - (p.iat as number) <= 0) return UNAUTH;
    if (p.purpose !== undefined &&
        (typeof p.purpose !== "string" || !INVENTORY_ID_SHAPE.test(p.purpose))) return UNAUTH;
    if (options.purpose !== undefined && p.purpose !== options.purpose) return UNAUTH;
    // §28 fix2b (RT-C09): purpose and content digest travel
    // together; either alone is malformed, and a digest mismatch
    // refuses (without burning — consumption checks this first).
    if ((p.purpose === undefined) !== (p.contentDigest === undefined)) return UNAUTH;
    if (p.contentDigest !== undefined &&
        (typeof p.contentDigest !== "string" || !CONTENT_DIGEST_SHAPE.test(p.contentDigest))) return UNAUTH;
    if (options.contentDigest !== undefined && p.contentDigest !== options.contentDigest) return UNAUTH;
    if (p.purpose !== undefined && (p.inventoryId !== undefined || p.dbId !== undefined)) return UNAUTH;
    if (!bindingOk(p.inventoryId, p.dbId)) return UNAUTH;
    // D-02 (owner decision 2026-12-13): delegation is disallowed
    // entirely. A proof carrying a delegation field is refused
    // outright — even a cryptographically valid one, should one
    // somehow exist — and no delegation scope is ever surfaced.
    // (verifyOwnerDelegation is retained for a future revisit.)
    if (!OWNER_DELEGATION_ALLOWED && p.delegation !== undefined) return UNAUTH;
    let delegationScope: string[] | null = null;
    let delegationSig = "";
    if (p.delegation !== undefined) {
      const scope = verifyOwnerDelegation(p.delegation, nowMs);
      if (scope === null) return UNAUTH;
      delegationScope = scope;
      delegationSig = (p.delegation as SignedOwnerDelegation).sig;
    }
    const expected = hmacHex(viewerProofSigningString({
      cls: p.cls as CallerClass, iat: p.iat as number, exp: p.exp as number,
      nonce: p.nonce as string,
      inventoryId: p.inventoryId as string | undefined,
      dbId: p.dbId as string | undefined,
      purpose: p.purpose as string | undefined,
      contentDigest: p.contentDigest as string | undefined,
      delegationSig,
    }));
    if (!hmacEqualHex(expected, p.sig as string)) return UNAUTH;
    return {
      cls: p.cls as CallerClass, delegationScope,
      proofNonce: p.nonce as string,
      inventoryId: (p.inventoryId as string | undefined) ?? null,
      dbId: (p.dbId as string | undefined) ?? null,
      purpose: (p.purpose as string | undefined) ?? null,
      contentDigest: (p.contentDigest as string | undefined) ?? null,
      bridgeAction: null, bridgePayloadHash: null,
      exp: p.exp as number,
    };
  }
  const b = c.bridgeProof as Record<string, unknown>;
  if (!b || typeof b !== "object") return UNAUTH;
  if (b.kind !== "signed-bridge-proof" || b.v !== 2 || b.cls !== "bridge_device") return UNAUTH;
  if (typeof b.connectionId !== "number" || !Number.isInteger(b.connectionId) || b.connectionId < 1) return UNAUTH;
  if (typeof b.requestId !== "string" || b.requestId === "" || typeof b.deviceId !== "string" || b.deviceId === "") return UNAUTH;
  if (typeof b.nonce !== "number" || !Number.isInteger(b.nonce) || b.nonce < 1) return UNAUTH;
  if (typeof b.epoch !== "number" || !Number.isInteger(b.epoch) || b.epoch < 1) return UNAUTH;
  if (typeof b.issuedAt !== "number" || !Number.isInteger(b.issuedAt)) return UNAUTH;
  if (typeof b.signature !== "string" || !/^[0-9a-f]{64}$/.test(b.signature as string)) return UNAUTH;
  if (typeof b.iat !== "number" || typeof b.exp !== "number" || typeof b.proofNonce !== "string" || typeof b.sig !== "string") return UNAUTH;
  if (!Number.isInteger(b.iat) || !Number.isInteger(b.exp) || (b.proofNonce as string) === "") return UNAUTH;
  if (b.exp <= nowMs || b.iat > nowMs + 60_000) return UNAUTH;
  if ((b.exp as number) - (b.iat as number) > CALLER_PROOF_TTL_MS ||
      (b.exp as number) - (b.iat as number) <= 0) return UNAUTH;
  if (options.purpose !== undefined || options.contentDigest !== undefined) return UNAUTH;
  // §28 fix2b (RT-B04/B05): sealed action + payload hash are
  // required, and the action's inventory is the only inventory
  // this proof may ever verify for.
  if (typeof b.action !== "string" || !(b.action in BRIDGE_ACTION_INVENTORY)) return UNAUTH;
  if (typeof b.payloadHash !== "string" || !CONTENT_DIGEST_SHAPE.test(b.payloadHash)) return UNAUTH;
  if (options.inventoryId !== undefined &&
      BRIDGE_ACTION_INVENTORY[b.action as string] !== options.inventoryId) return UNAUTH;
  if (b.inventoryId !== undefined &&
      BRIDGE_ACTION_INVENTORY[b.action as string] !== b.inventoryId) return UNAUTH;
  // §28 valfix (VAL-H12): bridge proofs must carry their binding —
  // an unbound bridge proof verifies as unauthenticated even if
  // somehow minted (mintBridgeProof now requires the binding).
  if (b.inventoryId === undefined || b.dbId === undefined) return UNAUTH;
  if (!bindingOk(b.inventoryId, b.dbId)) return UNAUTH;
  const expected = hmacHex(bridgeProofSigningString({
    kind: "signed-bridge-proof", v: 2, cls: "bridge_device",
    connectionId: b.connectionId as number, requestId: b.requestId as string,
    deviceId: b.deviceId as string, nonce: b.nonce as number, epoch: b.epoch as number,
    issuedAt: b.issuedAt as number, signature: b.signature as string,
    iat: b.iat as number, exp: b.exp as number, proofNonce: b.proofNonce as string,
    action: b.action as string, payloadHash: b.payloadHash as string,
    inventoryId: b.inventoryId as string | undefined,
    dbId: b.dbId as string | undefined,
  }));
  if (!hmacEqualHex(expected, b.sig as string)) return UNAUTH;
  return {
    cls: "bridge_device", delegationScope: null,
    proofNonce: b.proofNonce as string,
    inventoryId: (b.inventoryId as string | undefined) ?? null,
    dbId: (b.dbId as string | undefined) ?? null,
    purpose: null, contentDigest: null,
    bridgeAction: b.action as string,
    bridgePayloadHash: b.payloadHash as string,
    exp: b.exp as number,
  };
}

/* ---------------- §28: single-use consumption ---------------- */

interface ConsumedProof {
  inventoryId: string;
  operationId: string;
  dbId: string;
  exp: number;
}

/** nonce → the one (inventoryId, operationId, dbId) it was consumed
 *  for. Process-local, like the HMAC key: a restart invalidates
 *  proofs anyway (60s TTL + ephemeral key). */
const consumedProofs = new Map<string, ConsumedProof>();
const consumedCeremonyProofs = new Map<string, number>();

function pruneConsumed(nowMs: number): void {
  if (consumedProofs.size > 512) {
    for (const [nonce, rec] of consumedProofs) {
      if (rec.exp <= nowMs) consumedProofs.delete(nonce);
    }
  }
  if (consumedCeremonyProofs.size > 512) {
    for (const [nonce, exp] of consumedCeremonyProofs) {
      if (exp <= nowMs) consumedCeremonyProofs.delete(nonce);
    }
  }
}

/**
 * Verify AND consume a caller proof for one mutation operation
 * (§28 bearer binding). Called by mutation-service at the existing
 * in-transaction caller-verification point. A bound proof must match
 * (inventoryId, client dbId) — a mismatch refuses WITHOUT burning
 * the proof, so a captured proof probed against the wrong op/DB
 * cannot deny the honest operation. On first valid presentation the
 * nonce is recorded against (inventoryId, operationId, dbId);
 * re-presentation for the SAME operation on the same DB is allowed
 * (pre-closure retry, dedupe replay, and caller retry with the same
 * operationId after a propagated closure error — P09D: the service
 * never re-executes a closure, and consumption must not burn the
 * proof for that same-operation caller retry), any
 * other reuse — cross-op, cross-DB, second operation — refuses.
 * Returns unauthenticated on any failure.
 */
export function consumeCallerProof(
  caller: unknown,
  use: { inventoryId: string; operationId: string; client: object },
  nowMs: number = Date.now(),
): VerifiedCaller {
  const verified = verifyCallerProof(caller, {
    nowMs, inventoryId: use.inventoryId, client: use.client,
  });
  if (verified.cls === "unauthenticated" || !verified.proofNonce) return UNAUTH;
  // A purpose-bound ceremony proof is never a mutation caller.
  if (verified.purpose !== null) return UNAUTH;
  const dbId = proofDbIdForClient(use.client);
  pruneConsumed(nowMs);
  const prior = consumedProofs.get(verified.proofNonce);
  if (prior) {
    if (prior.inventoryId === use.inventoryId &&
        prior.operationId === use.operationId &&
        prior.dbId === dbId) {
      return verified;
    }
    return UNAUTH;
  }
  const record: ConsumedProof = {
    inventoryId: use.inventoryId,
    operationId: use.operationId,
    dbId,
    exp: verified.exp ?? nowMs + CALLER_PROOF_TTL_MS,
  };
  consumedProofs.set(verified.proofNonce, record);
  // §28 fix2b (RT-A11): operationId-conflict / replay probes must
  // not burn a captured proof. MutationService computes the
  // operation-identity conflict BEFORE consuming but returns it
  // AFTER consumption (mutation-service.ts is another worker's
  // file this round — see the fix2b report flag), so consumption
  // itself checks, on the same client/connection, whether an
  // intent for this operationId ALREADY existed in a terminal
  // state (committed/rejected) at presentation time. In that case
  // this presentation cannot execute a new mutation (replay,
  // rejected-replay or conflict return only), so the consumption
  // record is released. A pending intent (recovery may execute)
  // or no intent (this call creates it and may execute) keeps the
  // burn. The query is issued synchronously here, inside the
  // service transaction on the same connection, so it is ordered
  // before the conflict return's ROLLBACK on that connection.
  // The deterministic fix remains MutationService calling
  // releaseCallerProofConsumption on its conflict return.
  try {
    const client = use.client as { execute?: unknown };
    if (client && typeof client.execute === "function") {
      const nonce = verified.proofNonce;
      const pending = (client.execute as (q: unknown) => Promise<unknown>).call(client, {
        sql: "SELECT state FROM operation_intents WHERE operation_id = ?",
        args: [use.operationId],
      });
      void Promise.resolve(pending).then((res) => {
        const rows = (res as { rows?: Record<string, unknown>[] } | null)?.rows ?? [];
        const state = rows[0]?.state;
        if (state === "committed" || state === "rejected") {
          if (consumedProofs.get(nonce) === record) consumedProofs.delete(nonce);
        }
      }).catch(() => { /* fail-closed: keep the burn */ });
    }
  } catch { /* fail-closed: keep the burn */ }
  return verified;
}

/** Release a consumption record (§28 fix2b). For callers that
 *  know the presentation did not and will not execute — e.g.
 *  MutationService's operationId-conflict return, or a ceremony
 *  transaction that rolled back. Only releases the exact
 *  (inventoryId, operationId, dbId) record it names. */
export function releaseCallerProofConsumption(
  caller: unknown,
  use: { inventoryId: string; operationId: string; client: object },
): void {
  const verified = verifyCallerProof(caller, { inventoryId: use.inventoryId, client: use.client });
  if (!verified.proofNonce) return;
  const prior = consumedProofs.get(verified.proofNonce);
  if (prior && prior.inventoryId === use.inventoryId &&
      prior.operationId === use.operationId &&
      prior.dbId === proofDbIdForClient(use.client)) {
    consumedProofs.delete(verified.proofNonce);
  }
}

/** §28 fix2b (RT-B05): verify a bridge proof was minted for
 *  exactly this payload (and, when given, this action). Handlers
 *  call this with the payload they are about to apply, so an
 *  envelope signed for order 4 cannot be applied to order 5 at
 *  the handler layer. Returns false on any mismatch; never
 *  consumes the proof. */
export function verifyBridgeProofPayload(
  caller: unknown,
  payload: unknown,
  action?: string,
): boolean {
  const verified = verifyCallerProof(caller);
  if (verified.cls !== "bridge_device" || !verified.bridgePayloadHash) return false;
  if (action !== undefined && verified.bridgeAction !== action) return false;
  try {
    return verified.bridgePayloadHash === bridgePayloadHash(payload);
  } catch {
    return false;
  }
}

/**
 * Verify AND consume a ceremony proof (§28 genesis/recovery).
 * Requires an owner-human proof bound at mint to exactly this
 * purpose; strictly single-use — a second presentation refuses even
 * for the same purpose. A purpose mismatch refuses without burning.
 */
export function consumeCeremonyProof(
  caller: unknown,
  purpose: string,
  contentDigest: string,
  nowMs: number = Date.now(),
): boolean {
  const verified = verifyCallerProof(caller, { nowMs, purpose, contentDigest });
  if (verified.cls !== "owner_human" || !verified.proofNonce) return false;
  pruneConsumed(nowMs);
  if (consumedCeremonyProofs.has(verified.proofNonce)) return false;
  consumedCeremonyProofs.set(verified.proofNonce, verified.exp ?? nowMs + CALLER_PROOF_TTL_MS);
  return true;
}

/** Non-consuming ceremony proof check (§28 fix2b RT-C11): lets a
 *  ceremony validate the proof (purpose + content digest +
 *  single-use availability) BEFORE an operation that may fail
 *  for unrelated reasons (dead authority reconcile), so that
 *  failure does not burn the proof. Consumption still happens
 *  exactly once, at the point of no return. */
export function verifyCeremonyProof(
  caller: unknown,
  purpose: string,
  contentDigest: string,
  nowMs: number = Date.now(),
): boolean {
  const verified = verifyCallerProof(caller, { nowMs, purpose, contentDigest });
  if (verified.cls !== "owner_human" || !verified.proofNonce) return false;
  return !consumedCeremonyProofs.has(verified.proofNonce);
}

/** Release a ceremony consumption (§28 fix2b RT-C10/C11): only
 *  for a ceremony transaction that rolled back, so the owner can
 *  retry the SAME ceremony content with the same proof instead
 *  of being wedged by a burned proof. The proof stays bound to
 *  its purpose + content digest and its 60s expiry. */
export function releaseCeremonyProof(
  caller: unknown,
  purpose: string,
  contentDigest: string,
): void {
  const verified = verifyCallerProof(caller, { purpose, contentDigest });
  if (verified.cls !== "owner_human" || !verified.proofNonce) return;
  consumedCeremonyProofs.delete(verified.proofNonce);
}
