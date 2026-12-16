/**
 * Section 23 — central server-side freeze authority (isolated implementation).
 *
 * THE freeze boundary. Freeze state lives only in `freeze_state` (one row
 * per scope: global / forex / meme), seeded by migration 0029, never in
 * memory, never derived from client / scheduler / agent / kill-switch
 * state. The effective rule is a conjunction (AND): a risk-increasing
 * operation is allowed only when the global freeze AND the server freeze
 * are both clear AND the other gates (kill switch, breaker, audit,
 * integrity, provenance) are clear. Releasing one never releases another.
 *
 * Enforcement placement (see §23-D §4):
 * - Migrated paths: `MutationService.executeMutation` calls
 *   `assertFreezeForMutation` itself, inside the same BEGIN IMMEDIATE
 *   transaction as the mutation and the audit row, after the intent
 *   insert and before `revalidate`/`mutate`. A handler cannot opt out.
 * - `executeEntry` (§24): migrated into `MutationService.executeMutation`
 *   — the freeze decision, the kill-switch / breaker / provenance /
 *   permission / exposure re-checks, the position insert and the
 *   execution-request commit are one `BEGIN IMMEDIATE` transaction.
 *   The `pos_frz` / `mpos_frz` guard triggers from migration 0029 were
 *   deleted by migration 0030 (§24); entry enforcement no longer
 *   depends on any trigger (REG-S23-1 closed).
 * - Class 2 handlers (§24): all migrated handlers route through
 *   `MutationService.executeMutation`; the remaining handler-level
 *   gates are the 4 BLOCKED paths (see §24 evidence), whose reads
 *   through this module now cross-check the transition ledger (D-5).
 *
 * Fail-closed rules (D-1–D-9, §23-D §3): no failure of freeze-state
 * retrieval or validation is ever read as "not frozen". `readFreezeState`
 * throws a typed `FreezeStateError` on missing / corrupt / unreadable /
 * timeout state; callers do not catch it and continue. There is no
 * in-memory freeze cache and no `?? 0` / `?? false` / `catch { return
 * false }` default anywhere in this module.
 *
 * Identity (§24 Task 4 — R6-4 fix): freeze transitions require a
 * single-use caller token minted ONLY by `authorizeFreezeTransition`
 * from `ctx.viewer` (see below). `engageFreeze` / `releaseFreeze`
 * verify that token INSIDE this module before any DB access: a plain
 * `callerClass` string, a client-supplied role, or an agent name is
 * never accepted. The token is held in a module-private WeakSet, so
 * it cannot be forged by constructing an object literal — a forged
 * token object fails the WeakSet membership test and the transition
 * returns `{ok:false}` with NO state change and NO rows written.
 * Tokens are single-use (consumed on first verification) and bound
 * to one direction and one scope; a token minted for engage cannot
 * release, and vice versa. The compensating re-engage (§23-D §5.3
 * R-1) uses a purpose-bound token minted by
 * `authorizeCompensatingReengage`, which can ONLY engage, never
 * release, and is bound to the release operation it compensates.
 *
 * What this does NOT prove (recorded limits): the token's authority
 * ultimately rests on `ctx.viewer` as asserted by the platform
 * (daemon / Cloudflare headers) — see auth.ts. Code that can forge
 * a viewer (the platform itself, a test harness) can mint a token;
 * no in-process module can defend against that, and this module
 * does not claim to. What it closes is the R6-4 hole: any caller
 * that holds only a label ("peer", "owner_agent", an agent name, a
 * role string) — i.e. every future in-process caller, plugin, or
 * spawned task that does not go through the action layer — can no
 * longer transition the freeze.
 *
 * D1: the TOCTOU closure depends on BEGIN IMMEDIATE (local libsql).
 * D1 batch/transaction behaviour is UNVERIFIED (U-19/U-20); this
 * module is local-libsql-only until D1-T01–D1-T13 prove a mechanism
 * (D-23-14). Nothing here is D1 evidence.
 *
 * §24 Task R6-1 — ledger verification (branch section24/r61). The §23
 * read validated the checksum only, so a one-statement checksum-valid
 * flip with no transition row was accepted by the enforcement read
 * (R6-1, HIGH): `readFreezeState` now replays the full
 * `freeze_transitions` ledger inside the same transaction as the read
 * and refuses (FREEZE_STATE_CORRUPT) when the reconstructed state
 * disagrees with `freeze_state` — missing, duplicated, reordered,
 * altered or truncated transitions, a version-chain gap, a transition
 * with no committed `operation_intents` row, or an `activated_at`
 * that does not match the transition that set it. The checksum is no
 * longer treated as proof of authenticity: it only proves the row is
 * self-consistent, and the ledger replay is what proves the row is
 * the product of a recorded transition. What this does NOT prove is
 * stated in `replayFreezeLedger` and in the §24 R6-1 evidence file:
 * a fully consistent forgery of state + ledger + intents (R6-2) and
 * a rewind of both state and ledger to a consistent earlier prefix
 * are not detectable locally — only an external anchor (A+B
 * authority, NOT DEPLOYED) can catch those.
 *
 * Section 24 Task AB: this module gains two authority hook points
 * (FreezeAuthoritySubmitter / setFreezeAuthorityVerifyHook) implemented
 * by server/src/freezeAuthority.ts. The hooks are the enforcement
 * integration for the independent A+B audit authority: transitions are
 * submitted for KMS-signed receipts, and — in strict mode — every
 * enforcement read verifies the local state against the authority
 * (receipt signatures + signed head + state/ledger cross-check), so
 * the R6-2 full forgery (forged transition + hash-chained audit row +
 * recomputed checksum) is detected instead of passing every local
 * check. See freezeAuthority.ts for the verifier and the fail-closed
 * rules.
 *
 * Isolated repo only. Nothing in this file touches production.
 */
import { randomUUID } from "node:crypto";
import { auditHash, sha256Hex } from "./auditHash";
import { classifyCaller, auditActor, viewerSource, AuthorizationError } from "./auth";
import { ensureFreezeAuthorityRegisteredSync, ensureFreezeAuthorityInitialized, isLocalOnlyAllowed } from "./authorityConfig";
import type { RawClient, TxClient } from "./mutation-service";

export type FreezeScope = "global" | "forex" | "meme";
export type FreezeServer = "forex" | "meme";
export type FreezeMutationClass = "protective" | "risk_increasing" | "administrative";

/** Bounded clock skew for freeze timestamps (§23-D D-23-07, proposed 5 min, not ratified). */
export const FREEZE_CLOCK_SKEW_MS = 5 * 60_000;

export class FreezeStateError extends Error {
  readonly code:
    | "FREEZE_STATE_MISSING"
    | "FREEZE_STATE_CORRUPT"
    | "FREEZE_STATE_UNREADABLE"
    | "FREEZE_STATE_TIMEOUT";
  constructor(
    code: FreezeStateError["code"],
    detail: string,
  ) {
    super(detail);
    this.name = "FreezeStateError";
    this.code = code;
  }
}

/** Thrown by the handler-level gate when the freeze is active. */
export class FreezeRefusedError extends Error {
  readonly code = "freeze_active";
  readonly scope: FreezeScope;
  constructor(scope: FreezeScope, detail: string) {
    super(detail);
    this.name = "FreezeRefusedError";
    this.scope = scope;
  }
}

/* ---------------- Section 24 Task AB: audit-authority hooks ----------------
 * The freeze module itself never talks to the network and never imports
 * the authority client (that would be a circular import: the authority
 * verifier imports this module for freezeChecksum). Instead it defines
 * two narrow hook points, implemented by server/src/freezeAuthority.ts:
 *
 * - FreezeAuthoritySubmitter: attached to a transition call (engage /
 *   release). After the transition commits, the submitter sends the
 *   transition to the independent A+B authority and returns the signed
 *   receipt JSON, which this module stores in
 *   freeze_transitions.authority_receipt. A submit failure NEVER
 *   un-does a protective engage (D-7); it leaves the receipt NULL, and
 *   the transition is "unverified" until reconciliation fills it.
 *   A release, by contrast, is VERIFIED BEFORE the flip: if the
 *   submitter reports that the current state is not verified against
 *   the authority (receipt missing/invalid, authority unreachable,
 *   head mismatch), the release is refused — a release that lands
 *   without an independently verified prior state is the REM-14 shape.
 * - FreezeAuthorityVerifyFn: installed module-wide (only in strict
 *   mode) by registerFreezeAuthorityVerifier(). assertFreezeClearStandalone
 *   calls it after the local read; any problem refuses the operation
 *   with freeze_state_unverified_by_authority. The hook is NOT installed
 *   when no verifier is registered (authority not deployed) or when the
 *   verifier runs in audit-only mode — in those cases enforcement is
 *   local-only and MUST be reported as unverified by health/status
 *   callers, never claimed as authority-verified. There is no silent
 *   local-only fallback inside a strict verifier. */
export interface FreezeTransitionRecord {
  transitionId: string;
  /** freeze_transitions.id (AUTOINCREMENT) — the authority localSeq. */
  localSeq: number;
  scope: FreezeScope;
  prevActive: number;
  newActive: number;
  prevVersion: number;
  newVersion: number;
  actor: string;
  actorId: string | null;
  callerClass: string;
  reason: string;
  operationId: string;
  auditSeq: number | null;
}

export interface FreezeAuthoritySubmitter {
  /** Submit one committed transition; return the signed receipt JSON
   *  to store, or null when the authority is unreachable (the caller
   *  records the transition as pending reconciliation). Throwing is
   *  treated the same as null — never fatal to a protective engage. */
  submitTransition(t: FreezeTransitionRecord): Promise<string | null>;
  /** Verify the CURRENT freeze state against the authority. Returns
   *  problems (empty = verified). Any problem refuses a release. */
  verifyCurrentState(client: RawClient, scope: FreezeScope): Promise<string[]>;
}

export type FreezeAuthorityVerifyFn = (client: RawClient, scope: FreezeScope) => Promise<string[]>;

let authorityVerifyHook: FreezeAuthorityVerifyFn | null = null;

/** Network (signed-head) verification hook. Installed alongside the
 *  local hook by registerFreezeAuthorityVerifier() in strict mode.
 *  Advisory ONLY: it fetches the signed head over the network, so it
 *  must never run inside a BEGIN IMMEDIATE transaction (it would
 *  hold the write lock for the round-trip). Used by
 *  assertFreezeClearStandalone and checkEntryAuthorityGate, AFTER
 *  the local read. The local hook above is the binding one. */
let authorityNetworkVerifyHook: FreezeAuthorityVerifyFn | null = null;

export function setFreezeAuthorityVerifyHook(fn: FreezeAuthorityVerifyFn | null): void {
  authorityVerifyHook = fn;
}

export function getFreezeAuthorityVerifyHook(): FreezeAuthorityVerifyFn | null {
  return authorityVerifyHook;
}

export function setFreezeAuthorityNetworkVerifyHook(fn: FreezeAuthorityVerifyFn | null): void {
  authorityNetworkVerifyHook = fn;
}

export function getFreezeAuthorityNetworkVerifyHook(): FreezeAuthorityVerifyFn | null {
  return authorityNetworkVerifyHook;
}

/* ---------------- Section 27 (R25-4 / R26-1): reconcile hook ----------
 * The fetch-only reconcile (freezeAuthority.ts
 * reconcileFreezeAuthority) is the ONLY recovery for a pending
 * authority receipt, and §26 proved it had NO production caller
 * (red-team H01: an engage that lands receipt-pending locks the
 * system — release stays refused after recovery until reconcile
 * runs, and nothing ever runs it). This hook is the production
 * caller, installed by registerFreezeAuthorityVerifier() in strict
 * mode alongside the verify hooks. It runs best-effort BEFORE the
 * release pre-flip verification (releaseFreezeOnce) so a
 * lost-acknowledgement receipt is healed by the release attempt
 * itself, and it is also invoked inside the network verifier
 * (verifyFreezeAgainstAuthority) so entry gates and health checks
 * heal the same way. The hook NEVER submits a local row for
 * signing: it only fetches receipts the authority already issued,
 * so running it is safe at any choke point. A failure (authority
 * unreachable, hook absent) is swallowed here — the verification
 * that follows still refuses on an unverified history, so a
 * reconcile failure can only hold the system, never release it. */
export interface FreezeReconcileResult {
  /** Receipts fetched from the authority and stored (lost acks). */
  recovered: number;
  /** Rows left untouched because the authority could not be reached. */
  stillPending: number;
  /** Rows the authority has never seen — never signed, never submitted. */
  deadLetters: { transitionId: string; error: string }[];
}
export type FreezeAuthorityReconcileFn = (client: RawClient) => Promise<FreezeReconcileResult>;

let authorityReconcileHook: FreezeAuthorityReconcileFn | null = null;

export function setFreezeAuthorityReconcileHook(fn: FreezeAuthorityReconcileFn | null): void {
  authorityReconcileHook = fn;
}

export function getFreezeAuthorityReconcileHook(): FreezeAuthorityReconcileFn | null {
  return authorityReconcileHook;
}

/** Run the installed reconcile hook best-effort. Returns null when
 *  no hook is installed or the run throws; callers must treat null
 *  as "nothing healed" and let the verification that follows decide. */
export async function runFreezeAuthorityReconcileBestEffort(client: RawClient): Promise<FreezeReconcileResult | null> {
  const hook = authorityReconcileHook;
  if (!hook) return null;
  try {
    return await hook(client);
  } catch {
    return null;
  }
}

/* ---------------- Section 25: durable authority checkpoint ----------------
 * Migration 0031 table `authority_checkpoint`: one row per scope, the
 * last authority-verified transition (the highest authoritySeq the
 * authority signed for that scope). Advanced ONLY when a transition's
 * receipt is stored (submitTransitionReceipt / reconcile). Read by
 * verifyFreezeAuthorityInTx (freezeAuthority.ts) inside the mutation
 * transaction: a ledger head below the checkpoint is a rewind/wipe
 * and is refused. See the migration file for the honest limit
 * (perfect wipe). */
export interface AuthorityCheckpoint {
  scope: FreezeScope;
  transitionId: string;
  authoritySeq: number;
}

export async function readAuthorityCheckpoint(client: RawClient): Promise<Map<string, AuthorityCheckpoint>> {
  const rows = (
    await client.execute("SELECT scope, last_transition_id, last_authority_seq FROM authority_checkpoint")
  ).rows as unknown as { scope: string; last_transition_id: string; last_authority_seq: number }[];
  const out = new Map<string, AuthorityCheckpoint>();
  for (const r of rows) out.set(r.scope, { scope: r.scope as FreezeScope, transitionId: r.last_transition_id, authoritySeq: r.last_authority_seq });
  return out;
}

/** Advance a scope's checkpoint to a receipted transition. Forward-only:
 *  a lower authoritySeq never moves the checkpoint backwards (a rewind
 *  must be refused by the verifier, never silently adopted). */
export async function advanceAuthorityCheckpoint(
  client: RawClient,
  ckpt: AuthorityCheckpoint,
): Promise<void> {
  await client.execute({
    sql: `INSERT INTO authority_checkpoint (scope, last_transition_id, last_authority_seq, updated_at) VALUES (?,?,?,?)
          ON CONFLICT(scope) DO UPDATE SET last_transition_id = excluded.last_transition_id, last_authority_seq = excluded.last_authority_seq, updated_at = excluded.updated_at
          WHERE excluded.last_authority_seq > authority_checkpoint.last_authority_seq`,
    args: [ckpt.scope, ckpt.transitionId, ckpt.authoritySeq, Date.now()],
  });
}

/* ---------------- Section 27: genesis anchor + config audit ----------------
 * Migration 0032 tables `authority_genesis` (the witnessed genesis
 * ceremony record — R25-7) and `authority_config_seen` (the
 * config-write audit trail). The genesis row is the trust anchor
 * the runtime config alone cannot be: it pins the authority key the
 * OPERATOR ratified at deployment to the signed authority head that
 * was live then. Rows are append-only (guard triggers in 0032):
 * version 1 is the anchor; a key rotation appends version N+1 with
 * a rotation attestation signed by the previous key (verified by
 * verifyGenesisChain in freezeAuthority.ts — a DB writer cannot
 * forge a rotation to their own key without the previous private
 * key). See the migration header for the honest limit (perfect
 * wipe: only the auditor full cross-check detects it). */
export interface AuthorityGenesisRow {
  scope: FreezeScope;
  version: number;
  keyId: string;
  publicKeyPem: string;
  publicKeyFingerprint: string;
  genesisAuthoritySeq: number;
  genesisHeadHash: string;
  genesisHeadAuthorityTs: string;
  genesisHeadReceiptHash: string;
  genesisHeadSignature: string;
  rotationAttestation: string | null;
  ratifiedBy: string;
  ratifiedAt: number;
}

export async function readAuthorityGenesis(client: RawClient): Promise<Map<string, AuthorityGenesisRow[]>> {
  const rows = (
    await client.execute(
      "SELECT scope, version, key_id, public_key_pem, public_key_fingerprint, genesis_authority_seq, genesis_head_hash, genesis_head_authority_ts, genesis_head_receipt_hash, genesis_head_signature, rotation_attestation, ratified_by, ratified_at FROM authority_genesis ORDER BY scope ASC, version ASC",
    )
  ).rows as unknown as {
    scope: string; version: number; key_id: string; public_key_pem: string; public_key_fingerprint: string;
    genesis_authority_seq: number; genesis_head_hash: string; genesis_head_authority_ts: string;
    genesis_head_receipt_hash: string; genesis_head_signature: string; rotation_attestation: string | null;
    ratified_by: string; ratified_at: number;
  }[];
  const out = new Map<string, AuthorityGenesisRow[]>();
  for (const r of rows) {
    const row: AuthorityGenesisRow = {
      scope: r.scope as FreezeScope, version: r.version, keyId: r.key_id, publicKeyPem: r.public_key_pem,
      publicKeyFingerprint: r.public_key_fingerprint, genesisAuthoritySeq: r.genesis_authority_seq,
      genesisHeadHash: r.genesis_head_hash, genesisHeadAuthorityTs: r.genesis_head_authority_ts,
      genesisHeadReceiptHash: r.genesis_head_receipt_hash, genesisHeadSignature: r.genesis_head_signature,
      rotationAttestation: r.rotation_attestation, ratifiedBy: r.ratified_by, ratifiedAt: r.ratified_at,
    };
    const list = out.get(row.scope) ?? [];
    list.push(row);
    out.set(row.scope, list);
  }
  return out;
}

/** Record that the enforcement leg ran under a config fingerprint
 *  (migration 0032 `authority_config_seen`). Best-effort audit: a
 *  failure here never changes the freeze decision — the fingerprint
 *  comparison against the genesis anchor is the enforcement, this
 *  table is the forensic trail of WHEN a key changed. Called ONLY by
 *  `flushPendingAuthorityConfigSightings` (below), i.e. AFTER the
 *  caller's transaction settles — never inside it, so a refused
 *  mutation's rollback cannot erase the sighting. */
export async function recordAuthorityConfigSeen(
  client: RawClient,
  fingerprint: string,
  keyId: string | null,
): Promise<void> {
  try {
    await client.execute({
      sql: `INSERT INTO authority_config_seen (fingerprint, key_id, first_seen_at, last_seen_at, seen_count) VALUES (?,?,?,?,1)
            ON CONFLICT(fingerprint) DO UPDATE SET last_seen_at = excluded.last_seen_at, seen_count = authority_config_seen.seen_count + 1`,
      args: [fingerprint, keyId, Date.now(), Date.now()],
    });
  } catch {
    /* audit-only: never fail a mutation because the trail is unwritable */
  }
}

/* ---------------- Section 27: config-seen outbox (R25-7) ------------
 * `recordAuthorityConfigSeen` (above) writes the audit trail of which
 * authority keys the runtime has used. It MUST NOT run inside the
 * mutation transaction: a refused mutation rolls the transaction back,
 * and the rollback would erase exactly the sighting that matters
 * most — the refused key change. So the legs only ENQUEUE the
 * sighting here (in-memory, per-process; production runs one DB per
 * process), and the call sites flush it AFTER the transaction settles
 * (commit or rollback): executeMutation, releaseFreeze, and the
 * advisory network hook (which runs outside any transaction). The
 * flush is best-effort and never throws: a missing trail must not
 * fail a mutation. `discardPendingAuthorityConfigSightings` drops
 * pending sightings on verifier teardown (a verifier swap must not
 * leak a stale fingerprint into the next database). */
const pendingConfigSightings = new Map<string, string | null>();

export function enqueueAuthorityConfigSeen(fingerprint: string, keyId: string | null): void {
  pendingConfigSightings.set(fingerprint, keyId);
}

export function discardPendingAuthorityConfigSightings(): void {
  pendingConfigSightings.clear();
}

export async function flushPendingAuthorityConfigSightings(client: RawClient): Promise<void> {
  if (pendingConfigSightings.size === 0) return;
  const sightings = [...pendingConfigSightings.entries()];
  pendingConfigSightings.clear();
  for (const [fingerprint, keyId] of sightings) {
    await recordAuthorityConfigSeen(client, fingerprint, keyId);
  }
}

/** Store an authority receipt against a committed transition row.
 *  Best-effort bookkeeping: a failure here never changes the freeze
 *  state, it only leaves the receipt pending reconciliation. */
async function storeTransitionReceipt(client: RawClient, transitionId: string, receiptJson: string): Promise<boolean> {
  try {
    const res = await client.execute({
      sql: "UPDATE freeze_transitions SET authority_receipt = ? WHERE transition_id = ?",
      args: [receiptJson, transitionId],
    });
    return res.rowsAffected > 0;
  } catch {
    return false;
  }
}

async function submitTransitionReceipt(
  client: RawClient,
  submitter: FreezeAuthoritySubmitter | undefined,
  t: FreezeTransitionRecord,
): Promise<"stored" | "pending" | "not-configured"> {
  if (!submitter) return "not-configured";
  try {
    const receiptJson = await submitter.submitTransition(t);
    if (!receiptJson) return "pending";
    const stored = (await storeTransitionReceipt(client, t.transitionId, receiptJson)) ? "stored" : "pending";
    if (stored === "stored") {
      // §25 R24-3: a receipted transition advances the durable
      // checkpoint — the rewind detector. Best-effort bookkeeping
      // (a failure here never un-freezes); a missing authoritySeq in
      // the receipt simply leaves the checkpoint where it was.
      try {
        const parsed = JSON.parse(receiptJson) as { authoritySeq?: unknown };
        if (typeof parsed.authoritySeq === "number") {
          await advanceAuthorityCheckpoint(client, { scope: t.scope, transitionId: t.transitionId, authoritySeq: parsed.authoritySeq });
        }
      } catch {
        /* checkpoint advance failed; the receipt itself is stored */
      }
    }
    return stored;
  } catch {
    return "pending";
  }
}

async function transitionLocalSeq(client: RawClient, transitionId: string): Promise<number | null> {
  try {
    const row = (await client.execute({
      sql: "SELECT id FROM freeze_transitions WHERE transition_id = ?",
      args: [transitionId],
    })).rows[0] as { id: number } | undefined;
    return typeof row?.id === "number" ? row.id : null;
  } catch {
    return null;
  }
}

export interface FreezeState {
  scope: FreezeScope;
  active: boolean;
  version: number;
  activatedAt: number | null;
  activatedBy: string | null;
  activatedByClass: string | null;
  reason: string;
  operationId: string | null;
  checksum: string;
}

export interface FreezeSnapshot {
  global: FreezeState;
  forex: FreezeState;
  meme: FreezeState;
  /** Effective per-server decision: true = frozen. */
  effective: { forex: boolean; meme: boolean };
  readAtMs: number;
}

export function freezeChecksum(s: {
  scope: string;
  active: number;
  version: number;
  activatedAt: number | null;
  operationId: string | null;
}): string {
  return sha256Hex(`${s.scope}|${s.active}|${s.version}|${s.activatedAt ?? ""}|${s.operationId ?? ""}`);
}

export function effectiveFrozen(snap: FreezeSnapshot, server: FreezeServer): boolean {
  return snap.effective[server];
}

type FreezeRow = Record<string, unknown>;

function isInt(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v);
}

/**
 * Validate ONE raw freeze_state row into a FreezeState. Throws
 * FreezeStateError on every failure (D-1/D-2/D-9). Accepts both
 * raw-SQL rows (snake_case columns) and drizzle-select rows
 * (camelCase keys, Date values). Extracted from validateFreezeRows
 * (§24 R6-1) so the transition writers can validate the single scope
 * row they are about to build on without coupling that decision to
 * the other scopes' rows.
 */
export function validateFreezeRow(rawIn: FreezeRow): FreezeState {
  const raw = {
    scope: rawIn.scope,
    active: rawIn.active,
    version: rawIn.version,
    activated_at: (() => {
      const at = rawIn.activated_at ?? rawIn.activatedAt ?? null;
      return at instanceof Date ? at.getTime() : at;
    })(),
    activated_by: rawIn.activated_by ?? rawIn.activatedBy ?? null,
    activated_by_class: rawIn.activated_by_class ?? rawIn.activatedByClass ?? null,
    reason: rawIn.reason,
    operation_id: rawIn.operation_id ?? rawIn.operationId ?? null,
    checksum: rawIn.checksum,
  };
  const scope = raw.scope;
  if (scope !== "global" && scope !== "forex" && scope !== "meme") {
    throw new FreezeStateError("FREEZE_STATE_CORRUPT", `freeze state corrupt — unknown scope ${JSON.stringify(scope)}`);
  }
  const active = raw.active;
  if (!isInt(active) || (active !== 0 && active !== 1)) {
    throw new FreezeStateError("FREEZE_STATE_CORRUPT", `freeze state corrupt — scope ${scope} has non-binary active=${JSON.stringify(active)}`);
  }
  const version = raw.version;
  if (!isInt(version) || version < 0) {
    throw new FreezeStateError("FREEZE_STATE_CORRUPT", `freeze state corrupt — scope ${scope} has invalid version=${JSON.stringify(version)}`);
  }
  const activatedAt = raw.activated_at ?? null;
  if (activatedAt !== null && (!isInt(activatedAt) || !Number.isFinite(activatedAt))) {
    throw new FreezeStateError("FREEZE_STATE_CORRUPT", `freeze state corrupt — scope ${scope} has invalid activated_at=${JSON.stringify(activatedAt)}`);
  }
  if (activatedAt !== null && activatedAt > Date.now() + FREEZE_CLOCK_SKEW_MS) {
    throw new FreezeStateError("FREEZE_STATE_CORRUPT", `freeze state corrupt — scope ${scope} activated_at is in the future beyond the ${FREEZE_CLOCK_SKEW_MS / 60000}-minute skew bound`);
  }
  const operationId = raw.operation_id ?? null;
  if (operationId !== null && typeof operationId !== "string") {
    throw new FreezeStateError("FREEZE_STATE_CORRUPT", `freeze state corrupt — scope ${scope} has non-string operation_id`);
  }
  const activatedBy = raw.activated_by ?? null;
  if (activatedBy !== null && typeof activatedBy !== "string") {
    throw new FreezeStateError("FREEZE_STATE_CORRUPT", `freeze state corrupt — scope ${scope} has non-string activated_by`);
  }
  const activatedByClass = raw.activated_by_class ?? null;
  if (activatedByClass !== null && typeof activatedByClass !== "string") {
    throw new FreezeStateError("FREEZE_STATE_CORRUPT", `freeze state corrupt — scope ${scope} has non-string activated_by_class`);
  }
  const reason = raw.reason;
  if (typeof reason !== "string") {
    throw new FreezeStateError("FREEZE_STATE_CORRUPT", `freeze state corrupt — scope ${scope} has non-string reason`);
  }
  const checksum = raw.checksum;
  if (typeof checksum !== "string") {
    throw new FreezeStateError("FREEZE_STATE_CORRUPT", `freeze state corrupt — scope ${scope} has non-string checksum`);
  }
  // Cross-field consistency (D-2/D-5).
  if (active === 1 && (activatedAt === null || operationId === null)) {
    throw new FreezeStateError("FREEZE_STATE_CORRUPT", `freeze state corrupt — scope ${scope} is active but has no activated_at/operation_id`);
  }
  if (active === 0 && (activatedAt !== null || operationId !== null)) {
    throw new FreezeStateError("FREEZE_STATE_CORRUPT", `freeze state corrupt — scope ${scope} is inactive but carries activated_at/operation_id`);
  }
  const expected = freezeChecksum({ scope, active, version, activatedAt, operationId });
  if (checksum !== expected) {
    throw new FreezeStateError("FREEZE_STATE_CORRUPT", `freeze state corrupt — scope ${scope} checksum mismatch (stored ${checksum.slice(0, 16)}…, recomputed ${expected.slice(0, 16)}…)`);
  }
  return {
    scope,
    active: active === 1,
    version,
    activatedAt,
    activatedBy,
    activatedByClass,
    reason,
    operationId,
    checksum,
  };
}

/**
 * Validate raw freeze_state rows into a snapshot. Throws FreezeStateError
 * on every failure mode (D-1/D-2/D-5/D-6/D-9). Never returns a default.
 * Accepts both raw-SQL rows (snake_case columns) and drizzle-select rows
 * (camelCase keys, Date values) — the two read paths in this codebase.
 */
export function validateFreezeRows(rows: unknown[]): FreezeSnapshot {
  if (!Array.isArray(rows) || rows.length !== 3) {
    throw new FreezeStateError(
      "FREEZE_STATE_MISSING",
      `freeze state missing — expected exactly 3 freeze_state rows (global/forex/meme), got ${Array.isArray(rows) ? rows.length : "non-array"}`,
    );
  }
  const byScope = new Map<string, FreezeState>();
  for (const rawIn of rows as FreezeRow[]) {
    const state = validateFreezeRow(rawIn);
    if (byScope.has(state.scope)) {
      throw new FreezeStateError("FREEZE_STATE_CORRUPT", `freeze state corrupt — duplicate freeze_state row for scope ${state.scope}`);
    }
    byScope.set(state.scope, state);
  }
  const global = byScope.get("global")!;
  const forex = byScope.get("forex")!;
  const meme = byScope.get("meme")!;
  return {
    global,
    forex,
    meme,
    effective: { forex: global.active || forex.active, meme: global.active || meme.active },
    readAtMs: Date.now(),
  };
}

/* ---------------- §24 R6-1 — ledger verification ---------------- */

/** One freeze_transitions row, normalised (raw SQL or drizzle shape). */
export interface FreezeLedgerTransition {
  id: number;
  transitionId: string;
  scope: FreezeScope;
  prevActive: number;
  newActive: number;
  prevVersion: number;
  newVersion: number;
  operationId: string;
  result: string;
  /** ms epoch (drizzle Date values must be converted by the caller). */
  createdAt: number;
}

/**
 * Replay the freeze transition ledger and compare the reconstructed
 * state against the validated snapshot, for the given scopes.
 * Returns a list of discrepancy strings; empty means the state is
 * exactly the product of the recorded transitions.
 *
 * What is checked, per scope, in ledger (id) order from the seed
 * (version 0, inactive, no operation):
 * - every row's transition_id equals its operation_id, and no
 *   operation_id appears twice (duplicated transition);
 * - every accepted row's prev_version/prev_active equal the replayed
 *   state (a gap here is a missing, reordered or altered transition,
 *   or a later genuine transition built on a forged version — the
 *   R6-3 laundering shape, which the §23 latest-only FZ-2 check
 *   could not see);
 * - an accepted row either advances the version by exactly 1 while
 *   flipping active (engage 0→1, release 1→0), or is the
 *   already-inactive release record (same version, 0→0) — anything
 *   else is an altered transition;
 * - a non-accepted row (refused/replayed) claims no state change;
 * - every accepted transition has a committed operation_intents row
 *   (D-5: an operation_id with no intent is not a real transition).
 *   Pass `committedIntentIds === null` to skip the intent check
 *   (health-check callers whose intent table may be unreadable);
 *   the enforcement read always passes the real set.
 * - the replayed (version, active, operation_id, activated_at) equal
 *   the snapshot row — including activated_at, which must equal the
 *   created_at of the transition that set the scope active (the
 *   genuine writer sets both from the same `now`).
 *
 * WHAT THIS DOES NOT PROVE (stated plainly — R6-2 class): the replay
 * proves the state is consistent with the ledger *as it stands*. It
 * cannot prove the ledger itself is genuine. A writer who forges a
 * fully consistent state + transition chain + committed intents
 * (with recomputed checksums) passes this check — that is R6-2 and
 * needs the external A+B audit authority (NOT DEPLOYED). Likewise a
 * rewind of BOTH state and ledger to a consistent earlier prefix
 * (e.g. delete all transitions and restore the seed rows) replays
 * cleanly and is undetectable locally. What the replay does close is
 * the cheap attack: any inconsistency between state and ledger —
 * the naked flip, a deleted/duplicated/reordered/altered transition,
 * a truncated ledger with the state left standing — is refused.
 * The checksum alone proves nothing about authenticity: it is a
 * public formula over public inputs, and recomputing it is one SQL
 * statement. It is retained only as a self-consistency check on the
 * row, never as evidence the row was written by a transition.
 */
export function replayFreezeLedger(
  snap: FreezeSnapshot,
  transitions: FreezeLedgerTransition[],
  committedIntentIds: Set<string> | null,
  scopes: FreezeScope[],
): string[] {
  const discrepancies: string[] = [];
  const seenOperationIds = new Set<string>();
  for (const scope of scopes) {
    const rows = transitions
      .filter((t) => t.scope === scope)
      .sort((a, b) => a.id - b.id);
    let version = 0;
    let active = 0;
    let operationId: string | null = null;
    let activatedAt: number | null = null;
    for (const t of rows) {
      if (t.transitionId !== t.operationId) {
        discrepancies.push(`freeze ledger mismatch — scope ${scope}: transition id ${t.id} has transition_id ${t.transitionId} ≠ operation_id ${t.operationId}`);
      }
      if (seenOperationIds.has(t.operationId)) {
        discrepancies.push(`freeze ledger mismatch — scope ${scope}: duplicated transition for operation_id ${t.operationId} (transition ${t.transitionId})`);
      }
      seenOperationIds.add(t.operationId);
      if (t.result === "accepted") {
        if (committedIntentIds !== null && !committedIntentIds.has(t.operationId)) {
          discrepancies.push(`freeze ledger mismatch — scope ${scope}: accepted transition ${t.transitionId} has no committed operation_intents row for operation_id ${t.operationId} (D-5)`);
        }
        if (t.prevVersion !== version || t.prevActive !== active) {
          discrepancies.push(`freeze ledger mismatch — scope ${scope}: version-chain gap at transition ${t.transitionId} (id ${t.id}): prev_version ${t.prevVersion} / prev_active ${t.prevActive} but the replayed state is version ${version} / active ${active} — a transition is missing, reordered or altered, or a later transition was built on a forged version`);
          continue;
        }
        if (t.newVersion === t.prevVersion) {
          // Already-inactive release record: same version, 0→0 only.
          if (t.newActive !== t.prevActive || t.newActive !== 0) {
            discrepancies.push(`freeze ledger mismatch — scope ${scope}: transition ${t.transitionId} claims no version advance but changes active ${t.prevActive}→${t.newActive}`);
          }
          continue;
        }
        if (t.newVersion !== t.prevVersion + 1 || t.newActive === t.prevActive || (t.newActive !== 0 && t.newActive !== 1)) {
          discrepancies.push(`freeze ledger mismatch — scope ${scope}: altered transition ${t.transitionId}: prev_version ${t.prevVersion} / prev_active ${t.prevActive} → new_version ${t.newVersion} / new_active ${t.newActive} (a genuine transition advances the version by exactly 1 and flips active)`);
          continue;
        }
        version = t.newVersion;
        active = t.newActive;
        operationId = t.newActive === 1 ? t.operationId : null;
        activatedAt = t.newActive === 1 ? t.createdAt : null;
      } else {
        // A refused/replayed row must claim no state change at all.
        if (t.newVersion !== t.prevVersion || t.newActive !== t.prevActive) {
          discrepancies.push(`freeze ledger mismatch — scope ${scope}: ${t.result} transition ${t.transitionId} claims a state change ${t.prevActive}@v${t.prevVersion} → ${t.newActive}@v${t.newVersion}`);
        }
      }
    }
    const state = snap[scope];
    if (state.version !== version || (state.active ? 1 : 0) !== active) {
      discrepancies.push(`freeze ledger mismatch — scope ${scope}: freeze_state is version ${state.version} / active ${state.active ? 1 : 0} but replaying the transition ledger gives version ${version} / active ${active} — the state is not the product of the recorded transitions`);
    } else if (state.operationId !== operationId) {
      discrepancies.push(`freeze ledger mismatch — scope ${scope}: freeze_state operation_id is ${state.operationId ?? "null"} but the ledger's latest transition gives ${operationId ?? "null"}`);
    } else if (state.activatedAt !== activatedAt) {
      discrepancies.push(`freeze ledger mismatch — scope ${scope}: freeze_state activated_at is ${state.activatedAt ?? "null"} but the transition that set it active was created at ${activatedAt ?? "null"}`);
    }
  }
  return discrepancies;
}

/** Scopes whose ledger chains a decision on `scope` depends on.
 * A forex decision depends on global + forex; a meme decision on
 * global + meme; a global decision on all three. Verifying only the
 * decision's scopes keeps an inconsistency in an unrelated scope
 * from blocking a protective action on another scope (the §23
 * S23-10 shape: a tampered meme row must not block a forex engage),
 * while display / health / startup reads verify all three.
 * Anything that is not a valid scope verifies ALL three (fail-closed
 * default — a caller that forgot its scope, as the §19-C fixture
 * does, gets the strictest verification, never a skipped one). */
export function decisionScopes(scope: FreezeScope): FreezeScope[] {
  if (scope === "global") return ["global", "forex", "meme"];
  if (scope === "forex" || scope === "meme") return [scope, "global"];
  return ["global", "forex", "meme"];
}

/** Normalise a caller-supplied freeze scope: a valid scope passes
 * through, anything else (including a missing scope from a caller
 * written before the field was required) becomes "global" — the
 * strictest scope — so the freeze decision is never skipped. */
export function normaliseFreezeScope(scope: FreezeScope): FreezeScope {
  if (scope === "forex" || scope === "meme" || scope === "global") return scope;
  return "global";
}

/**
 * Verify the transition ledger against a validated snapshot, inside
 * the caller's transaction. Reads freeze_transitions for `scopes`
 * plus the committed operation_intents rows those transitions name,
 * replays the ledger, and throws FreezeStateError CORRUPT on any
 * discrepancy. A missing freeze_transitions / operation_intents table
 * is FREEZE_STATE_MISSING (fail-closed): a state whose history
 * cannot be read is not a state that can authorise anything.
 * Call this in the SAME transaction as the freeze read it verifies —
 * a verification done in a separate transaction would itself be a
 * TOCTOU gap.
 */
export async function verifyFreezeLedger(
  tx: TxClient,
  snap: FreezeSnapshot,
  scopes: FreezeScope[],
): Promise<void> {
  let transitionRows: Record<string, unknown>[];
  try {
    const placeholders = scopes.map(() => "?").join(",");
    transitionRows = (
      await tx.execute({
        sql: `SELECT id, transition_id, scope, prev_active, new_active, prev_version, new_version, operation_id, result, created_at FROM freeze_transitions WHERE scope IN (${placeholders}) ORDER BY id ASC`,
        args: [...scopes],
      })
    ).rows;
  } catch (err) {
    throw classifyReadError(err);
  }
  const transitions: FreezeLedgerTransition[] = transitionRows.map((r) => ({
    id: r.id as number,
    transitionId: r.transition_id as string,
    scope: r.scope as FreezeScope,
    prevActive: r.prev_active as number,
    newActive: r.new_active as number,
    prevVersion: r.prev_version as number,
    newVersion: r.new_version as number,
    operationId: r.operation_id as string,
    result: r.result as string,
    createdAt: r.created_at as number,
  }));
  let committedIntentIds: Set<string> | null = null;
  const operationIds = [...new Set(transitions.map((t) => t.operationId))];
  if (operationIds.length > 0) {
    try {
      const placeholders = operationIds.map(() => "?").join(",");
      const intentRows = (
        await tx.execute({
          sql: `SELECT operation_id FROM operation_intents WHERE operation_id IN (${placeholders}) AND state = 'committed'`,
          args: [...operationIds],
        })
      ).rows;
      committedIntentIds = new Set(intentRows.map((r) => r.operation_id as string));
    } catch (err) {
      throw classifyReadError(err);
    }
  } else {
    committedIntentIds = new Set();
  }
  const discrepancies = replayFreezeLedger(snap, transitions, committedIntentIds, scopes);
  if (discrepancies.length > 0) {
    throw new FreezeStateError(
      "FREEZE_STATE_CORRUPT",
      `freeze state corrupt — state disagrees with the transition ledger: ${discrepancies.join(" | ")}`,
    );
  }
}

/**
 * Verify the single scope a transition writer is about to build on:
 * that scope's row (checksum + cross-field, alone) plus its ledger
 * chain. Scoped deliberately — an inconsistency in an unrelated
 * scope must not block a protective engage/release on this scope,
 * and the writer's own flip is what the chain must justify. Throws
 * FreezeStateError on any failure; callers return ok:false.
 */
async function verifyFreezeScopeLedgerTx(tx: TxClient, scope: FreezeScope): Promise<void> {
  let rows: Record<string, unknown>[];
  try {
    rows = (
      await tx.execute({
        sql: "SELECT scope, active, version, activated_at, activated_by, activated_by_class, reason, operation_id, checksum, created_at, updated_at FROM freeze_state WHERE scope = ?",
        args: [scope],
      })
    ).rows;
  } catch (err) {
    throw classifyReadError(err);
  }
  if (!rows[0]) {
    throw new FreezeStateError("FREEZE_STATE_MISSING", `freeze state missing — no freeze_state row for scope ${scope}`);
  }
  const state = validateFreezeRow(rows[0]!);
  // A one-scope snapshot for the replay: only the verified scope is
  // compared; the other scopes are never read here.
  const snap = { global: state, forex: state, meme: state, effective: { forex: false, meme: false }, readAtMs: Date.now() } as FreezeSnapshot;
  await verifyFreezeLedger(tx, snap, [scope]);
}

const FREEZE_SELECT =
  "SELECT scope, active, version, activated_at, activated_by, activated_by_class, reason, operation_id, checksum, created_at, updated_at FROM freeze_state";

function classifyReadError(err: unknown): FreezeStateError {
  const msg = err instanceof Error ? err.message : String(err);
  if (err instanceof FreezeStateError) return err;
  if (/no such table/i.test(msg)) {
    return new FreezeStateError("FREEZE_STATE_MISSING", `freeze state missing — freeze_state table does not exist (migration 0029 not applied): ${msg}`);
  }
  if (/SQLITE_BUSY|busy|timeout|TIMEOUT/i.test(msg)) {
    return new FreezeStateError("FREEZE_STATE_TIMEOUT", `freeze state unreadable — lock timeout while reading freeze_state: ${msg}`);
  }
  return new FreezeStateError("FREEZE_STATE_UNREADABLE", `freeze state unreadable — ${msg}`);
}

/**
 * The ONLY freeze read that can authorise a risk-increasing operation.
 * Reads all three rows inside the caller's transaction, validates
 * them, AND replays the transition ledger for `scopes` in the same
 * transaction — the ledger verification is part of the read, not a
 * separate health check, so a state that disagrees with its history
 * can never authorise anything (§24 R6-1). `scopes` defaults to all
 * three (display / health / startup); enforcement callers pass
 * decisionScopes(scope) for the scope they depend on. Throws
 * FreezeStateError on any failure. Never returns a default, never
 * caches.
 */
export async function readFreezeState(tx: TxClient, scopes: FreezeScope[] = ["global", "forex", "meme"]): Promise<FreezeSnapshot> {
  let rows: Record<string, unknown>[];
  try {
    rows = (await tx.execute(FREEZE_SELECT)).rows;
  } catch (err) {
    throw classifyReadError(err);
  }
  const snap = validateFreezeRows(rows);
  await verifyFreezeLedger(tx, snap, scopes);
  return snap;
}

/** Same validation in its own short BEGIN IMMEDIATE read transaction, for
 * display paths (getFreezeStatus / getHealth) and handler-level gates. */
export async function readFreezeStateStandalone(client: RawClient, scopes: FreezeScope[] = ["global", "forex", "meme"]): Promise<FreezeSnapshot> {
  let began = false;
  try {
    await client.execute("PRAGMA busy_timeout = 5000");
    await client.execute("BEGIN IMMEDIATE");
    began = true;
    const snap = await readFreezeState(client, scopes);
    await client.execute("COMMIT");
    began = false;
    return snap;
  } catch (err) {
    if (began) {
      try {
        await client.execute("ROLLBACK");
      } catch {
        /* no transaction open */
      }
    }
    throw classifyReadError(err);
  }
}

function frozenForScope(snap: FreezeSnapshot, scope: FreezeScope): boolean {
  if (scope === "global") return snap.effective.forex || snap.effective.meme;
  return snap.effective[scope];
}

/**
 * THE boundary (MutationService step). Called by `executeMutation` inside
 * the mutation transaction, after the intent insert and before
 * `revalidate`/`mutate`.
 * - risk_increasing / administrative: frozen ⇒ throws
 *   `MUTATION_REFUSED: freeze_active:<scope>` (recorded by the service
 *   as a durable rejection); unreadable/corrupt ⇒ throws
 *   `MUTATION_REFUSED: freeze_state_unreadable`.
 * - protective: frozen ⇒ allowed (a frozen system must still close
 *   positions and pause agents); unreadable/corrupt ⇒ refused, so a
 *   corrupt freeze table is detected on protective paths too.
 * - §26 R25-1: the freeze-state read AND the authority leg below run
 *   for EVERY mutation class, protective included. The old protective
 *   early return skipped both, so a caller-declared "protective"
 *   label smuggled risk raises, agent creation and kill-switch
 *   releases past the freeze check and the authority leg while
 *   genuinely frozen and under an armed strict verifier (soak 11/11,
 *   §25). The freeze ALLOWANCE for genuine protective work is kept:
 *   protective mutations are not refused for frozen state — but
 *   they are refused when the state is unreadable, when the
 *   authority leg fails, and when their verified effect is not
 *   genuinely protective (MutationService effect check, §26).
 */
export async function assertFreezeForMutation(
  tx: TxClient,
  scope: FreezeScope,
  mutationClass: FreezeMutationClass,
  inventoryId: string,
): Promise<FreezeSnapshot> {
  let snap: FreezeSnapshot;
  try {
    // §24 R6-1: the ledger replay runs inside this same transaction,
    // for the scopes this decision depends on — a flip that landed
    // before the transaction opened is detected here, and a flip
    // cannot land while the transaction holds the write lock.
    // A missing/invalid scope normalises to "global" (verify all).
    snap = await readFreezeState(tx, decisionScopes(normaliseFreezeScope(scope)));
  } catch (err) {
    const code = err instanceof FreezeStateError ? err.code : "FREEZE_STATE_UNREADABLE";
    throw new Error(`MUTATION_REFUSED: freeze_state_unreadable (${code}) — ${inventoryId}: ${err instanceof Error ? err.message : String(err)}`);
  }
  // §26 R25-1: NO early return for "protective" — the freeze check
  // AND the authority leg below run for EVERY mutation class. The
  // old early return let a caller-declared "protective" label skip
  // both, so a risk raise / agent creation / kill-switch release
  // smuggled under a protective id executed while genuinely frozen
  // and under an armed strict verifier (soak 11/11, §25). The freeze
  // ALLOWANCE for genuine protective work is preserved by the class
  // check below: a frozen system must still close positions and
  // pause agents, so protective mutations are not refused for frozen
  // state — but they are refused when the state is unreadable
  // (above), when the authority leg fails (below), and when their
  // verified effect is not genuinely protective (MutationService
  // effect check, §26).
  // A missing/invalid scope is "global" (verify all, freeze on any).
  const effectiveScope = normaliseFreezeScope(scope);
  if (mutationClass !== "protective" && frozenForScope(snap, effectiveScope)) {
    throw new Error(
      `MUTATION_REFUSED: freeze_active:${effectiveScope} — operation ${inventoryId} refused: the ${effectiveScope === "global" ? "global" : effectiveScope} freeze is active`,
    );
  }
  // §25 R24-1: the authority leg, INSIDE this same transaction.
  // The hook installed by registerFreezeAuthorityVerifier() in strict
  // mode runs verifyFreezeAuthorityInTx: pure local verification
  // (Ed25519 receipt signatures against the pinned key, receipt
  // chain, durable checkpoint, orphan freeze audit rows) against
  // data already inside this transaction — no network inside BEGIN
  // IMMEDIATE, so the freeze decision, the authority decision and
  // the effect stay one atomic unit. A forged transition with a
  // recomputed local checksum passes the ledger replay above (R6-2);
  // only this leg catches it, for EVERY path through the service.
  // §26 R25-1: the leg runs for EVERY mutation class, protective
  // included — the old "protective skips it by design" carve-out
  // was the R25-1 hole (a forged state plus a protective label
  // executed risk raises under an armed strict verifier). A
  // genuinely frozen system still does its protective work: a
  // genuine freeze verifies cleanly, so the leg passes and the
  // emergency close proceeds. When no strict verifier is registered
  // the hook is null; §27 (F03/K02) refuses below unless a verifier
  // is registered or the explicit local-only opt-in is set — there
  // is no silent local-only fallthrough any more.
  // §25 R24-2: the persisted configuration is (re-)loaded here, so
  // a restart that cleared the volatile registration re-arms
  // enforcement from the persisted config before any mutation is
  // decided.
  // §26 R25-3 (STRICT-OR-FAIL): the refusal below fires whenever a
  // persisted configuration exists but enforcement cannot be
  // established — and the checks are deliberately NOT gated on
  // `init.mode === "strict"`, which made the §25 misconfiguration
  // refusal unreachable (a config error yields `mode: null`, so the
  // old `if (init.configured && init.mode === "strict")` never saw
  // it). (a) Any config error refuses, whatever the mode value.
  // (b) A configured NON-STRICT mode (`audit-only`) refuses: a
  // valid audit-only config must never silently drop enforcement
  // (RT25-F01/F03). (c) Strict configured but unarmed refuses.
  // (d) §27 (F03/K02) — UNCONFIGURED now refuses too, unless a
  // verifier is directly registered (a harness that armed
  // enforcement explicitly) or the process explicitly declares the
  // local-only opt-in (`FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY=1`,
  // disposable test harness only). Before §27 unconfigured stayed
  // local-only (S25-R242-07), which left the mutation path
  // reachable by library import with no config at all (F03) and
  // let a restart with no persisted config execute the forgery
  // (K02). The startup gate alone could not close those: it only
  // runs on a worker boot, and the `__probe__` carve-out (removed
  // in §27) skipped it. There is no silent local-only default any
  // more — silence is a refusal.
  const init = ensureFreezeAuthorityRegisteredSync();
  if (init.error) {
    throw new Error(
      `MUTATION_REFUSED: freeze_state_unverified_by_authority — risk-increasing operation ${inventoryId} refused: authority misconfigured: ${init.error}`,
    );
  }
  if (init.configured && init.mode !== "strict") {
    throw new Error(
      `MUTATION_REFUSED: freeze_state_unverified_by_authority — risk-increasing operation ${inventoryId} refused: freeze authority is configured in non-enforcing mode "${init.mode}" (audit-only) — strict mode must be explicitly and validly configured for enforcement; no silent local-only fallback`,
    );
  }
  if (init.configured && init.mode === "strict") {
    if (!init.armed || !authorityVerifyHook) {
      throw new Error(
        `MUTATION_REFUSED: freeze_state_unverified_by_authority — operation ${inventoryId} refused: strict-mode authority is configured but no verifier is registered`,
      );
    }
  }
  if (!init.configured && !init.verifierRegistered && !isLocalOnlyAllowed()) {
    throw new Error(
      `MUTATION_REFUSED: freeze_state_unverified_by_authority — operation ${inventoryId} refused: no freeze authority is configured and no verifier is registered — enforcement cannot be established, so the mutation is refused rather than executed unenforced; configure strict mode (FREEZE_AUTHORITY_MODE=strict) or declare the local-only harness opt-in (FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY=1) explicitly`,
    );
  }
  if (authorityVerifyHook) {
    let problems: string[];
    try {
      problems = await authorityVerifyHook(tx, effectiveScope);
    } catch (err) {
      problems = [`authority verification threw: ${err instanceof Error ? err.message : String(err)}`];
    }
    if (problems.length > 0) {
      throw new Error(
        `MUTATION_REFUSED: freeze_state_unverified_by_authority — operation ${inventoryId} refused: ${problems.join("; ")}`,
      );
    }
  }
  return snap;
}

/**
 * Handler-level fail-closed gate for Class 2 actions that have not yet
 * migrated into the MutationService. Own short BEGIN IMMEDIATE read
 * transaction; throws FreezeRefusedError when frozen, FreezeStateError
 * when the state cannot be read or validated. This is check-then-act
 * with a residual TOCTOU window until the path migrates (L-S23-2);
 * the binding enforcement for position creation and migrated paths is
 * in-transaction (see module header).
 */
export async function assertFreezeClearStandalone(
  client: RawClient,
  scope: FreezeScope,
  inventoryId: string,
): Promise<FreezeSnapshot> {
  // §24 R6-1: the standalone read replays the ledger for the scopes
  // this decision depends on, so a checksum-valid flip with no
  // transition row is refused here — the R6-1 probe shape. (Residual
  // L-S23-2: a flip landing between this read and the handler's own
  // write is still not caught by this gate; only the in-transaction
  // MutationService path closes that window.)
  // A missing/invalid scope normalises to "global" (verify all).
  const effectiveScope = normaliseFreezeScope(scope);
  const snap = await readFreezeStateStandalone(client, decisionScopes(effectiveScope));
  // §26 R25-3 (STRICT-OR-FAIL) + F-S25-AUTH-1: this gate previously
  // never (re-)armed from the persisted config and ran local-only
  // under audit-only/malformed configs. (Re-)arm here first, then
  // refuse on the same grounds as assertFreezeForMutation: any
  // config error refuses, and a configured non-strict mode
  // (`audit-only`) refuses. §27 (F03/K02): unconfigured refuses
  // too, on the same grounds as the in-transaction leg — no
  // verifier registered and no explicit local-only opt-in means
  // the gate cannot establish enforcement, so it refuses rather
  // than running local-only. (The sole live caller depending only
  // on this gate is `bridge_poll_orders`.)
  const init = ensureFreezeAuthorityRegisteredSync();
  if (init.error) {
    throw new FreezeRefusedError(
      effectiveScope,
      `freeze_state_unverified_by_authority — operation ${inventoryId} refused: authority misconfigured: ${init.error}`,
    );
  }
  if (init.configured && init.mode !== "strict") {
    throw new FreezeRefusedError(
      effectiveScope,
      `freeze_state_unverified_by_authority — operation ${inventoryId} refused: freeze authority is configured in non-enforcing mode "${init.mode}" (audit-only) — strict mode must be explicitly and validly configured for enforcement; no silent local-only fallback`,
    );
  }
  if (init.configured && init.mode === "strict" && (!init.armed || !authorityVerifyHook)) {
    throw new FreezeRefusedError(
      effectiveScope,
      `freeze_state_unverified_by_authority — operation ${inventoryId} refused: strict-mode authority is configured but no verifier is registered`,
    );
  }
  if (!init.configured && !init.verifierRegistered && !isLocalOnlyAllowed()) {
    throw new FreezeRefusedError(
      effectiveScope,
      `freeze_state_unverified_by_authority — operation ${inventoryId} refused: no freeze authority is configured and no verifier is registered — enforcement cannot be established, so the operation is refused rather than executed unenforced; configure strict mode (FREEZE_AUTHORITY_MODE=strict) or declare the local-only harness opt-in (FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY=1) explicitly`,
    );
  }
  // §24-AB / §25 R24-1: in strict mode the enforcement read must
  // verify the state against the independent authority, not merely
  // trust local rows. A forged transition with a recomputed local
  // checksum passes the read above (R6-2); only the authority
  // cross-check catches it. Two legs, both advisory here (this gate
  // is check-then-act; the binding leg is assertFreezeForMutation):
  //  - the LOCAL leg (in-transaction-safe receipt/chain/checkpoint/
  //    orphan verification, no network) — the same leg the service
  //    runs inside its transaction;
  //  - the NETWORK leg (signed head from the authority) — freshness
  //    the local leg cannot prove. Either leg failing refuses.
  // The hooks are installed only by registerFreezeAuthorityVerifier()
  // in strict mode. When no hook is present AND no config/verifier/
  // opt-in exists, the gate already refused above (§27 F03/K02) —
  // there is no local-only fallthrough any more. When a hook IS
  // present but the network leg is absent, callers must report the
  // read as unverified.
  if (authorityVerifyHook) {
    const problems = await authorityVerifyHook(client, effectiveScope);
    if (problems.length > 0) {
      throw new FreezeRefusedError(
        effectiveScope,
        `freeze_state_unverified_by_authority — operation ${inventoryId} refused: ${problems.join("; ")}`,
      );
    }
  }
  if (authorityNetworkVerifyHook) {
    let problems: string[];
    try {
      problems = await authorityNetworkVerifyHook(client, effectiveScope);
    } catch (err) {
      problems = [`authority verification threw: ${err instanceof Error ? err.message : String(err)}`];
    }
    if (problems.length > 0) {
      throw new FreezeRefusedError(
        effectiveScope,
        `freeze_state_unverified_by_authority — operation ${inventoryId} refused: ${problems.join("; ")}`,
      );
    }
  }
  if (frozenForScope(snap, effectiveScope)) {
    throw new FreezeRefusedError(
      effectiveScope,
      `freeze_active:${effectiveScope} — operation ${inventoryId} refused: the ${effectiveScope === "global" ? "global" : effectiveScope} freeze is active`,
    );
  }
  return snap;
}

/**
 * §27 R26-1 / R25-4 — owner-ratified freeze_state replacement.
 * THE SOLE exception to "freeze.ts UPDATEs but never INSERTs"
 * (S23-01, which pins this to exactly this function): the
 * freeze_state_guard trigger (migration 0029) permits an UPDATE
 * only when the version increments by exactly 1 — the normal
 * transition path. The owner-ratified recovery repairs a scope to
 * its last authority-verified state, which is a version REWIND
 * (e.g. v3 → v1 after quarantining a forgery and the genuine
 * transitions built on it); no UPDATE can express that, so the
 * repair replaces the row (DELETE + INSERT) in the caller's
 * transaction, preserving created_at and recomputing the checksum
 * here, in the designated writer file. The trigger itself is left
 * intact for every other writer. Call ONLY from
 * recoverWedgedFreezeLedger (freezeAuthority.ts), inside its
 * owner-ratified transaction, after the quarantine writes and
 * before its self-verification — never as a general freeze_state
 * writer, never outside that procedure.
 */
export async function replaceFreezeStateRowForRecovery(
  client: RawClient,
  row: { scope: FreezeScope; active: number; version: number; activatedAt: number | null; operationId: string | null; reason: string; createdAt: number },
): Promise<void> {
  const checksum = freezeChecksum({ scope: row.scope, active: row.active, version: row.version, activatedAt: row.activatedAt, operationId: row.operationId });
  await client.execute({ sql: "DELETE FROM freeze_state WHERE scope = ?", args: [row.scope] });
  await client.execute({
    sql: "INSERT INTO freeze_state (scope, active, version, activated_at, activated_by, activated_by_class, reason, operation_id, checksum, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    args: [row.scope, row.active, row.version, row.activatedAt, "system:recovery", "owner_ratified_recovery", row.reason, row.operationId, checksum, row.createdAt, Date.now()],
  });
}

/* ---------------- Transition writers (the ONLY freeze_state writers) ----------------
 * engageFreeze / releaseFreeze (below) are the only writers, plus
 * ONE narrow exception: replaceFreezeStateRowForRecovery (§27),
 * the owner-ratified recovery's row replacement. It lives in this
 * file — the designated writer file — so the S23-01 invariant ("no
 * server file other than freeze.ts writes freeze_state") still
 * holds; S23-01 pins the exception to exactly that one function. */

export interface FreezeTransitionOpts {
  scope: FreezeScope;
  /** Single-use token from authorizeFreezeTransition (owner) or
   * authorizeCompensatingReengage (R-1 compensation). The actor,
   * actorId and callerClass are taken from the token, never from
   * caller-supplied fields — there are no actor fields on this
   * interface by design (§24 R6-4 fix). */
  caller: FreezeCallerToken;
  reason: string;
  operationId?: string;
  /** Automatic engagement only (owner-approved trigger, disabled by default). */
  via?: "owner_action" | "automatic";
  trigger?: string;
  /** §24-AB: optional authority submitter. Engage submits after the
   *  flip commits (failure leaves the receipt pending, never un-freezes);
   *  release verifies the current state BEFORE the flip and refuses on
   *  any verification problem, then submits after the flip commits. */
  authority?: FreezeAuthoritySubmitter;
}

export interface FreezeTransitionResult {
  ok: boolean;
  operationId: string;
  replayed: boolean;
  alreadyActive?: boolean;
  alreadyInactive?: boolean;
  auditSeq?: number;
  outboxed?: boolean;
  outboxEventId?: string | null;
  agentsPaused?: number;
  /** §24-AB: "stored" = the authority signed a receipt for this
   *  transition; "pending" = the authority was unreachable and the
   *  receipt must be reconciled before the state counts as verified;
   *  "not-configured" = no authority submitter was attached. */
  authorityReceipt?: "stored" | "pending" | "not-configured";
  reason?: string;
}

/* ---------------- Caller authorisation (§24 Task 4, R6-4 fix) ---------------- */

/** Minimum/maximum reason length for a freeze transition (mirrors the
 * setFreeze zod bounds: a transition without a stated reason is not a
 * transition). Enforced inside this module, before any DB access. */
export const FREEZE_REASON_MIN = 10;
export const FREEZE_REASON_MAX = 500;

export type FreezeDirection = "engage" | "release";

/**
 * Single-use caller token for one freeze transition. Minted ONLY by
 * `authorizeFreezeTransition` (owner-human ctx) or by
 * `authorizeCompensatingReengage` (R-1 compensation, engage-only).
 * The token object itself carries no authority: authority is the
 * module-private `issuedFreezeTokens` WeakSet membership, checked by
 * `verifyFreezeToken`. Constructing a look-alike object — including
 * one with `callerClass: "owner_human"` — fails that check.
 */
export interface FreezeCallerToken {
  readonly direction: FreezeDirection;
  readonly scope: FreezeScope;
  readonly purpose: "owner" | "compensate";
  readonly actor: string;
  readonly actorId: string | null;
  readonly callerClass: string;
  readonly source: string | undefined;
  /** Compensate tokens only: the release operation id they compensate
   * (`<releaseOperationId>-compensate` is the engage operation id). */
  readonly boundOperationId: string | null;
  readonly issuedAtMs: number;
}

const issuedFreezeTokens = new WeakSet<object>();
const consumedFreezeTokens = new WeakSet<object>();

function mintFreezeToken(t: FreezeCallerToken): FreezeCallerToken {
  const token = Object.freeze({ ...t });
  issuedFreezeTokens.add(token);
  return token;
}

/**
 * Mint an owner transition token from the platform caller context.
 * Throws AuthorizationError unless the caller is the human owner
 * (owner_agent, schedule, peer, bridge_device and unauthenticated
 * callers are all refused — D-23-02: agents cannot release the
 * freeze, and by the same rule they cannot engage it either: the
 * freeze is a human-owner control in both directions). A release on
 * Cloudflare is refused (D-23-01: human/agent indistinguishable
 * there, so a human-only release cannot be verified). This is the
 * ONLY way to obtain an owner-purpose token; `engageFreeze` /
 * `releaseFreeze` never mint one themselves.
 */
export function authorizeFreezeTransition(
  ctx: { viewer?: unknown },
  direction: FreezeDirection,
  scope: FreezeScope,
): FreezeCallerToken {
  const cls = classifyCaller(ctx as never);
  if (cls !== "owner_human") {
    throw new AuthorizationError(
      cls === "owner_agent"
        ? "Human owner required — the owner's agent delegate cannot engage or release the freeze (D-23-02)."
        : cls === "schedule"
          ? "Human owner required — the scheduled worker cannot engage or release the freeze."
          : cls === "peer"
            ? "Human owner required — this operation is not available to shared viewers."
            : "Human owner required — unauthenticated caller.",
    );
  }
  if (direction === "release" && viewerSource(ctx as never) === "cloudflare") {
    throw new Error("Freeze release requires the local runtime — on Cloudflare the human owner and the owner's agent are indistinguishable, so a human-only release cannot be verified (D-23-01).");
  }
  const actor = auditActor(ctx as never);
  // §25 R24-6: a viewer with no stable actor id must never mint a
  // token. A Cloudflare viewer without tokenId yields actorId
  // undefined; the token would carry it into a freeze transition
  // and fail later with a confusing libsql bind error. Minting
  // rejects it here, fail-closed, before any DB access. (actorId
  // null is the unauthenticated shape, already refused above; an
  // owner-human viewer always carries a user/token id.)
  if (actor.actorId === undefined || actor.actorId === null) {
    throw new AuthorizationError(
      "Human owner required — the caller has no stable owner identifier (user id / token id) to attribute this freeze transition to, so no transition token can be minted.",
    );
  }
  return mintFreezeToken({
    direction,
    scope,
    purpose: "owner",
    actor: actor.actor,
    actorId: actor.actorId,
    callerClass: actor.callerClass,
    source: viewerSource(ctx as never),
    boundOperationId: null,
    issuedAtMs: Date.now(),
  });
}

/**
 * Mint a compensate token for the §23-D §5.3 R-1 compensating
 * re-engage. Callable ONLY from the `setFreeze` release path, after
 * an owner-human release was authorised and the audit-anchor advance
 * failed. The token can ONLY engage, is bound to the single
 * operation id `<releaseOperationId>-compensate`, and carries the
 * system actor — it is a protective re-freeze, never a release, so
 * minting it needs no second human confirmation (the human already
 * authorised the release whose failure it compensates; the safe
 * direction on anchor failure is back to frozen).
 */
export function authorizeCompensatingReengage(
  releaseOperationId: string,
  scope: FreezeScope,
): FreezeCallerToken {
  return mintFreezeToken({
    direction: "engage",
    scope,
    purpose: "compensate",
    actor: "system:anchor-advance-failed",
    actorId: null,
    callerClass: "system",
    source: undefined,
    boundOperationId: `${releaseOperationId}-compensate`,
    issuedAtMs: Date.now(),
  });
}

/* In-process single-writer guard (promise-chain mutex), mirroring
 * withMutationLock in mutation-service.ts. Load-bearing on local
 * libsql: two concurrent engageFreeze/releaseFreeze calls on one
 * client interleave their statements across each other's BEGIN
 * IMMEDIATE transactions (the sync driver's executes are not
 * transaction-scoped per async caller), so both read version V, both
 * compute V+1, and the second UPDATE trips the freeze_state_guard
 * trigger ("version must increment by exactly 1"). The mutex makes
 * concurrent transition attempts serial in-process; cross-process
 * writers still rely on BEGIN IMMEDIATE + busy_timeout, and a
 * cross-process loser surfaces as {ok:false} for the caller to retry
 * with a fresh token. */
let freezeTransitionLock: Promise<void> = Promise.resolve();
async function withFreezeTransitionLock<T>(fn: () => Promise<T>): Promise<T> {
  let release!: () => void;
  const willLock = new Promise<void>((resolve) => {
    release = resolve;
  });
  const prev = freezeTransitionLock;
  freezeTransitionLock = prev.then(() => willLock);
  await prev;
  try {
    return await fn();
  } finally {
    release();
  }
}

function verifyFreezeToken(
  token: unknown,
  direction: FreezeDirection,
  scope: FreezeScope,
  operationId: string,
): { ok: true; token: FreezeCallerToken } | { ok: false; reason: string } {
  if (!token || typeof token !== "object") {
    return { ok: false, reason: "Freeze transition refused — no caller authorisation token supplied (caller identity must come from authorizeFreezeTransition, never from a caller-supplied label)." };
  }
  if (!issuedFreezeTokens.has(token as object)) {
    return { ok: false, reason: "Freeze transition refused — the caller authorisation token was not issued by authorizeFreezeTransition (a forged or hand-built token carries no authority)." };
  }
  if (consumedFreezeTokens.has(token as object)) {
    return { ok: false, reason: "Freeze transition refused — the caller authorisation token has already been used (tokens are single-use; mint a fresh token per attempt)." };
  }
  const t = token as FreezeCallerToken;
  if (t.direction !== direction) {
    return { ok: false, reason: `Freeze transition refused — the caller token was minted for ${t.direction}, not ${direction}.` };
  }
  if (t.scope !== scope) {
    return { ok: false, reason: `Freeze transition refused — the caller token was minted for scope ${t.scope}, not ${scope}.` };
  }
  if (t.purpose === "compensate") {
    if (direction !== "engage") {
      return { ok: false, reason: "Freeze transition refused — a compensating token can only engage the freeze, never release it." };
    }
    if (t.boundOperationId !== null && t.boundOperationId !== operationId) {
      return { ok: false, reason: "Freeze transition refused — the compensating token is bound to a different release operation." };
    }
  }
  if (t.callerClass !== "owner_human" && t.purpose !== "compensate") {
    return { ok: false, reason: `Freeze transition refused — caller class ${JSON.stringify(t.callerClass)} may not transition the freeze.` };
  }
  consumedFreezeTokens.add(token as object);
  return { ok: true, token: t };
}

/**
 * §25 F-R2-1 — operationId identity binding for freeze transitions.
 * An operationId identifies exactly ONE transition: its direction
 * (freeze_engaged vs freeze_released) and its scope. A committed or
 * rejected intent for the same operationId but a different action or
 * target is a CONFLICT, not a replay: returning the stored result
 * would let a release "succeed" by replaying an engage (freeze stays
 * active while the caller believes it released), or an engage
 * "succeed" by replaying a release (freeze stays inactive while the
 * caller believes it engaged). Returns an error string on conflict,
 * null when the prior intent (if any) matches this transition.
 * Legacy intents with no action/target recorded are treated as
 * unbound (only pre-§25 rows can lack them; every writer since
 * §19 records both). */
function checkFreezeIntentBinding(
  prior: { action?: string | null; target?: string | null } | undefined,
  expectedAction: string,
  expectedTarget: string,
  operationId: string,
): string | null {
  if (!prior) return null;
  if (prior.action != null && prior.action !== expectedAction) {
    return `operationId ${operationId} was already used for a different transition (${prior.action}); an operationId identifies exactly one transition — a release cannot replay an engage (or vice versa). Generate a fresh operationId.`;
  }
  if (prior.target != null && prior.target !== expectedTarget) {
    return `operationId ${operationId} was already used for a different scope (${prior.target}); an operationId identifies exactly one transition. Generate a fresh operationId.`;
  }
  return null;
}

function validateFreezeReason(reason: unknown): string | null {
  if (typeof reason !== "string") return "Freeze transition refused — a reason is required (at least 10 characters).";
  const trimmed = reason.trim();
  if (trimmed.length < FREEZE_REASON_MIN) return `Freeze transition refused — a reason of at least ${FREEZE_REASON_MIN} characters is required (got ${trimmed.length}).`;
  if (trimmed.length > FREEZE_REASON_MAX) return `Freeze transition refused — the reason exceeds ${FREEZE_REASON_MAX} characters.`;
  return null;
}

/**
 * R6-3 mitigation — ledger/state consistency gate (§24 Task 4).
 * Before any flip, the current freeze_state row must agree with the
 * append-only transition ledger: its checksum must recompute, and
 * the latest transition for the scope (by autoincrement id) must
 * match the row's version and active flag; with no transitions the
 * row must still be the seed (version 0, inactive). A naked flip —
 * raw SQL that changes freeze_state without a transition row, with
 * or without a recomputed checksum — therefore does NOT get healed
 * by the next genuine engage/release: the transition is refused,
 * nothing is written, and the refusal names the discrepancy so the
 * operator runs verifyFullIntegrity instead of believing the freeze
 * is healthy again.
 *
 * (§27) The "latest transition" here is the latest ACCEPTED one:
 * refused / replayed / quarantined rows claim no state change by
 * construction (the ledger replay in verifyFreezeScopeLedgerTx,
 * which always runs before this gate in both writers, refuses a
 * non-accepted row that claims one) — so they cannot define the
 * state. In particular a quarantined row retired by the
 * owner-ratified recovery (result='quarantined', migration 0033)
 * must not block the next genuine transition: the state was
 * repaired to the last accepted transition, and that row is the one
 * this gate must agree with.
 *
 * What this does NOT close (stated plainly): a writer with raw DB
 * access who ALSO forges a consistent transition row (and checksum)
 * defeats this gate — that is the R6-1/R6-2 forgery shape, owned by
 * the §24 R6-1 worker, not this module. The gate's job is narrower:
 * the cheap naked flip can no longer be laundered by an ordinary
 * genuine transition, and any later genuine transition surfaces the
 * discrepancy instead of silently healing it.
 */
async function checkFreezeLedgerConsistent(
  tx: TxClient,
  scope: FreezeScope,
  beforeRow: Record<string, unknown>,
): Promise<string | null> {
  const active = beforeRow.active as number;
  const version = beforeRow.version as number;
  const activatedAt = (beforeRow.activated_at as number | null) ?? null;
  const operationId = (beforeRow.operation_id as string | null) ?? null;
  const storedChecksum = beforeRow.checksum as string;
  const expected = freezeChecksum({ scope, active, version, activatedAt, operationId });
  if (storedChecksum !== expected) {
    return `freeze state/ledger mismatch for scope ${scope} — stored checksum does not recompute (version ${version}, active ${active}); refusing to transact on possibly-tampered freeze state — run verifyFullIntegrity before any further freeze transition`;
  }
  const latest = (
    await tx.execute({ sql: "SELECT new_active, new_version FROM freeze_transitions WHERE scope = ? AND result = 'accepted' ORDER BY id DESC LIMIT 1", args: [scope] })
  ).rows[0] as { new_active: number; new_version: number } | undefined;
  if (!latest) {
    if (version !== 0 || active !== 0) {
      return `freeze state/ledger mismatch for scope ${scope} — freeze_state is at version ${version} (active ${active}) with no transition row in the ledger; refusing to transact on possibly-tampered freeze state — run verifyFullIntegrity before any further freeze transition`;
    }
    return null;
  }
  if (latest.new_version !== version || latest.new_active !== active) {
    return `freeze state/ledger mismatch for scope ${scope} — freeze_state is at version ${version} (active ${active}) but the latest ledger transition records version ${latest.new_version} (active ${latest.new_active}); refusing to transact on possibly-tampered freeze state — run verifyFullIntegrity before any further freeze transition`;
  }
  return null;
}

async function insertAuditRowTx(
  tx: TxClient,
  e: {
    eventId: string;
    actor: string;
    action: string;
    entity: string;
    entityId: number | null;
    beforeJson: string;
    afterJson: string;
  },
): Promise<number> {
  const last = (
    await tx.execute("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")
  ).rows[0] as { seq: number; hash: string } | undefined;
  const seq = (last?.seq ?? 0) + 1;
  const prevHash = last?.hash ?? "";
  const hash = auditHash(prevHash, seq, e.actor, e.action, e.entity, e.entityId, e.beforeJson, e.afterJson);
  await tx.execute({
    sql: "INSERT INTO audit_events (seq, event_id, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    args: [seq, e.eventId, e.actor, e.action, e.entity, e.entityId, e.beforeJson, e.afterJson, prevHash, hash, Date.now()],
  });
  return seq;
}

/** Pause every running agent for the affected scope(s). Best-effort:
 * a pause failure never un-freezes, and is counted, not hidden. */
async function pauseAgentsForFreeze(client: RawClient, scope: FreezeScope): Promise<{ paused: number; errors: string[] }> {
  const tables = scope === "global" ? ["agents", "meme_agents"] : scope === "forex" ? ["agents"] : ["meme_agents"];
  let paused = 0;
  const errors: string[] = [];
  for (const table of tables) {
    try {
      const res = await client.execute({
        sql: `UPDATE ${table} SET status = 'paused' WHERE status = 'running'`,
        args: [],
      });
      paused += res.rowsAffected;
    } catch (err) {
      errors.push(`${table}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return { paused, errors };
}

/**
 * Engage the freeze (0 → 1). Caller verification happens INSIDE this
 * module, before any DB access (R6-4 fix — see the token machinery
 * above); a failed verification writes nothing. Flip first
 * (conditional UPDATE, transition + intent in the same BEGIN
 * IMMEDIATE transaction), then pause agents,
 * then audit via a standalone audit insert with emergency-outbox
 * fallback — mirroring `engageProtectiveShutdown` (flip first, audit
 * best-effort, outbox on failure). Audit failure NEVER un-freezes.
 * Idempotent: a replay of the same operationId returns the stored
 * result; a second engage with a new operationId while already active
 * is a no-op state-wise (no second transition row — D-23-09 default).
 */
export async function engageFreeze(client: RawClient, opts: FreezeTransitionOpts): Promise<FreezeTransitionResult> {
  return withFreezeTransitionLock(() => engageFreezeOnce(client, opts));
}

async function engageFreezeOnce(client: RawClient, opts: FreezeTransitionOpts): Promise<FreezeTransitionResult> {
  const operationId = opts.operationId ?? `frz_${randomUUID()}`;
  // R6-4: caller verification INSIDE the module, before any DB access.
  // A failed verification writes nothing (no freeze_state change, no
  // transition/intent/audit row) and consumes nothing else.
  const tokenCheck = verifyFreezeToken(opts.caller, "engage", opts.scope, operationId);
  if (!tokenCheck.ok) {
    return { ok: false, operationId, replayed: false, reason: tokenCheck.reason };
  }
  const token = tokenCheck.token;
  const actor = token.actor;
  const actorId = token.actorId;
  const callerClass = token.callerClass;
  const reasonError = validateFreezeReason(opts.reason);
  if (reasonError) {
    return { ok: false, operationId, replayed: false, reason: reasonError };
  }
  const reason = opts.reason.trim();
  const now = Date.now();
  let began = false;
  try {
    await client.execute("PRAGMA busy_timeout = 5000");
    await client.execute("BEGIN IMMEDIATE");
    began = true;
    // Replay: a committed intent for this operation id returns the stored result.
    const prior = (
      await client.execute({
        sql: "SELECT state, action, target, result_json FROM operation_intents WHERE operation_id = ?",
        args: [operationId],
      })
    ).rows[0] as { state: string; action: string | null; target: string | null; result_json: string | null } | undefined;
    // §25 F-R2-1: the replay is only valid for the SAME transition
    // (engage + scope). A cross-direction/scope reuse is a conflict.
    const bindingError = checkFreezeIntentBinding(prior, "freeze_engaged", `freeze_state:${opts.scope}`, operationId);
    if (bindingError) {
      await client.execute("ROLLBACK");
      began = false;
      return { ok: false, operationId, replayed: false, reason: bindingError };
    }
    if (prior?.state === "committed") {
      await client.execute("ROLLBACK");
      began = false;
      const stored = prior.result_json ? JSON.parse(prior.result_json) : {};
      return { ok: true, operationId, replayed: true, alreadyActive: stored.alreadyActive === true };
    }
    if (prior?.state === "rejected") {
      await client.execute("ROLLBACK");
      began = false;
      const stored = prior.result_json ? JSON.parse(prior.result_json) : {};
      return { ok: false, operationId, replayed: true, reason: stored.reason ?? "previously rejected" };
    }
    // §24 R6-1: refuse to build a new transition on a state whose
    // ledger does not verify — a genuine engage after a naked flip
    // would otherwise write a transition whose prev_version references
    // the forged version and "heal" the discrepancy (R6-3). A refused
    // engage leaves the unverified state standing, fail-closed, for
    // investigation; there is no automatic heal path.
    try {
      await verifyFreezeScopeLedgerTx(client, opts.scope);
    } catch (err) {
      await client.execute("ROLLBACK");
      began = false;
      return { ok: false, operationId, replayed: false, reason: err instanceof Error ? err.message : String(err) };
    }
    // Read the current row. A missing table/row is a failure to engage:
    // claim nothing (D-1/D-6).
    let beforeRow: Record<string, unknown>;
    try {
      const rows = (await client.execute({ sql: "SELECT scope, active, version, activated_at, operation_id, checksum FROM freeze_state WHERE scope = ?", args: [opts.scope] })).rows;
      if (!rows[0]) throw new FreezeStateError("FREEZE_STATE_MISSING", `freeze state missing — no freeze_state row for scope ${opts.scope}`);
      beforeRow = rows[0]!;
    } catch (err) {
      await client.execute("ROLLBACK");
      began = false;
      return { ok: false, operationId, replayed: false, reason: err instanceof Error ? err.message : String(err) };
    }
    // R6-3 gate: refuse to transact on state the ledger disagrees with
    // (a naked flip is surfaced, never silently healed).
    const mismatch = await checkFreezeLedgerConsistent(client, opts.scope, beforeRow);
    if (mismatch) {
      await client.execute("ROLLBACK");
      began = false;
      return { ok: false, operationId, replayed: false, reason: mismatch };
    }
    const prevActive = beforeRow.active as number;
    const prevVersion = beforeRow.version as number;
    const newVersion = prevVersion + 1;
    const checksum = freezeChecksum({ scope: opts.scope, active: 1, version: newVersion, activatedAt: now, operationId });
    const flipped = await client.execute({
      sql: "UPDATE freeze_state SET active = 1, version = ?, activated_at = ?, activated_by = ?, activated_by_class = ?, reason = ?, operation_id = ?, checksum = ?, updated_at = ? WHERE scope = ? AND active = 0",
      args: [newVersion, now, actor, callerClass, reason, operationId, checksum, now, opts.scope],
    });
    if (flipped.rowsAffected === 0) {
      // Already active (or the row vanished mid-flight): re-read to tell apart.
      const recheck = (
        await client.execute({ sql: "SELECT active FROM freeze_state WHERE scope = ?", args: [opts.scope] })
      ).rows[0] as { active: number } | undefined;
      await client.execute("COMMIT");
      began = false;
      if (recheck?.active === 1) {
        return { ok: true, operationId, replayed: false, alreadyActive: true };
      }
      return { ok: false, operationId, replayed: false, reason: `freeze state row for scope ${opts.scope} vanished during engagement — refusing to claim the freeze is on` };
    }
    const before = { scope: opts.scope, active: prevActive === 1, version: prevVersion, activatedBy: null, reason: "" };
    const after = { scope: opts.scope, active: true, version: newVersion, activatedBy: actor, activatedByClass: callerClass, reason: reason, operationId };
    await client.execute({
      sql: "INSERT INTO freeze_transitions (transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      args: [
        operationId, opts.scope, prevActive, 1, prevVersion, newVersion, actor, actorId, callerClass,
        reason, operationId, "accepted", null, null, null,
        JSON.stringify({ via: token.purpose === "compensate" ? "automatic" : (opts.via ?? "owner_action"), trigger: token.purpose === "compensate" ? "anchor-advance-failed" : (opts.trigger ?? null), operationId }),
        now,
      ],
    });
    await client.execute({
      sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
      args: [
        operationId, actor, "freeze_engaged", `freeze_state:${opts.scope}`,
        JSON.stringify({ before, after, via: token.purpose === "compensate" ? "automatic" : (opts.via ?? "owner_action"), trigger: token.purpose === "compensate" ? "anchor-advance-failed" : (opts.trigger ?? null) }),
        "committed", JSON.stringify({ ok: true }), operationId, null, now, now,
      ],
    });
    await client.execute("COMMIT");
    began = false;
    // Pause agents (best-effort, never un-freezes) and audit (standalone
    // insert, outbox fallback). Both happen AFTER the flip committed.
    const pause = await pauseAgentsForFreeze(client, opts.scope);
    let auditSeq: number | undefined;
    let outboxed = false;
    let outboxEventId: string | null = null;
    try {
      await client.execute("BEGIN IMMEDIATE");
      try {
        auditSeq = await insertAuditRowTx(client, {
          eventId: operationId,
          actor: actor,
          action: "freeze_engaged",
          entity: "freeze_state",
          entityId: null,
          beforeJson: JSON.stringify(before),
          afterJson: JSON.stringify({ ...after, actorId: actorId, viewerSource: callerClass === "owner_human" ? "local" : callerClass, agentsPaused: pause.paused, pauseErrors: pause.errors }),
        });
        await client.execute("COMMIT");
      } catch (e) {
        try {
          await client.execute("ROLLBACK");
        } catch {
          /* no transaction open */
        }
        throw e;
      }
      // Fill in the transition's audit_seq (best-effort bookkeeping).
      try {
        await client.execute({
          sql: "UPDATE freeze_transitions SET audit_seq = ? WHERE transition_id = ?",
          args: [auditSeq, operationId],
        });
      } catch {
        /* bookkeeping only; the audit row itself exists */
      }
    } catch {
      // Outbox fallback: the engagement stands; the evidence is queued.
      try {
        await client.execute({
          sql: "INSERT INTO emergency_outbox (event_id, actor, action, entity, entity_id, before_json, after_json, status, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
          args: [operationId, actor, "freeze_engaged", "freeze_state", null, JSON.stringify(before), JSON.stringify(after), "pending", Date.now()],
        });
        outboxed = true;
        outboxEventId = operationId;
      } catch {
        outboxed = false;
      }
    }
    // §24-AB: submit the committed transition to the independent
    // authority AFTER the flip. A failure here never un-freezes (D-7:
    // engage is the protective direction); the receipt stays NULL and
    // the transition counts as unverified until reconciliation.
    const authorityReceipt = await submitTransitionReceipt(client, opts.authority, {
      transitionId: operationId, localSeq: (await transitionLocalSeq(client, operationId)) ?? 0,
      scope: opts.scope, prevActive, newActive: 1, prevVersion, newVersion,
      actor, actorId, callerClass,
      reason: opts.reason, operationId, auditSeq: auditSeq ?? null,
    });
    return { ok: true, operationId, replayed: false, alreadyActive: false, auditSeq, outboxed, outboxEventId, agentsPaused: pause.paused, authorityReceipt };
  } catch (err) {
    if (began) {
      try {
        await client.execute("ROLLBACK");
      } catch {
        /* no transaction open */
      }
    }
    return { ok: false, operationId, replayed: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Release the freeze (1 → 0). Caller verification happens INSIDE this
 * module, before any DB access (R6-4 fix — see the token machinery
 * above); a failed verification writes nothing. Class 2: the flip,
 * the transition row, the intent row AND the audit row land in ONE
 * BEGIN IMMEDIATE transaction — a release without an in-transaction
 * audit row does not happen (the REM-14 shape). The audit-anchor
 * advance and its compensating re-engage (§23-D §5.3 R-1) live in
 * the `setFreeze` action handler, which owns the drizzle Db and the
 * anchor store. A release request on an already-inactive freeze IS
 * audited (a security-relevant event even when it changes nothing —
 * §23-D §7.2). Before the flip, the ledger/state consistency gate
 * (§24 R6-3 mitigation) refuses to transact on a freeze_state row
 * that disagrees with the transition ledger.
 */
export async function releaseFreeze(client: RawClient, opts: FreezeTransitionOpts): Promise<FreezeTransitionResult> {
  try {
    return await withFreezeTransitionLock(() => releaseFreezeOnce(client, opts));
  } finally {
    // §27 R25-7: the transaction has settled — flush the
    // authority-config sightings the in-transaction leg enqueued
    // (including a REFUSED release's key-change sighting, which the
    // rollback would otherwise erase). Best-effort, never throws.
    await flushPendingAuthorityConfigSightings(client);
  }
}

async function releaseFreezeOnce(client: RawClient, opts: FreezeTransitionOpts): Promise<FreezeTransitionResult> {
  const operationId = opts.operationId ?? `frz_${randomUUID()}`;
  // R6-4: caller verification INSIDE the module, before any DB access.
  // A failed verification writes nothing (no freeze_state change, no
  // transition/intent/audit row).
  const tokenCheck = verifyFreezeToken(opts.caller, "release", opts.scope, operationId);
  if (!tokenCheck.ok) {
    return { ok: false, operationId, replayed: false, reason: tokenCheck.reason };
  }
  const token = tokenCheck.token;
  const actor = token.actor;
  const actorId = token.actorId;
  const callerClass = token.callerClass;
  const reasonError = validateFreezeReason(opts.reason);
  if (reasonError) {
    return { ok: false, operationId, replayed: false, reason: reasonError };
  }
  const reason = opts.reason.trim();
  const now = Date.now();
  // §27 R25-4: run the fetch-only reconcile BEFORE the release
  // verification (best-effort; a failure only leaves the history
  // unverified, which the check below then refuses on). A genuine
  // engage whose receipt was lost in transit is healed here, so the
  // release is not locked in by a pending receipt the system never
  // retries. A forged row is dead-lettered by reconcile, never
  // signed, so this call cannot launder anything the verification
  // would otherwise refuse.
  await runFreezeAuthorityReconcileBestEffort(client);
  // §24-AB: verify the CURRENT state against the independent authority
  // BEFORE the flip (and before opening the write transaction, so a
  // slow or unreachable authority never holds the write lock). A
  // forged or unverified engage must not be silently released, and a
  // release that lands while the authority is down would leave the
  // release itself unverified — D-7: release refuses when the
  // authority is unhealthy. A failed verification is a refusal, not
  // a fallback to local state.
  if (opts.authority) {
    let problems: string[];
    try {
      problems = await opts.authority.verifyCurrentState(client, opts.scope);
    } catch (err) {
      problems = [`authority verification failed: ${err instanceof Error ? err.message : String(err)}`];
    }
    if (problems.length > 0) {
      return { ok: false, operationId, replayed: false, reason: `freeze_state_unverified_by_authority: ${problems.join("; ")}` };
    }
  }
  let began = false;
  try {
    await client.execute("PRAGMA busy_timeout = 5000");
    await client.execute("BEGIN IMMEDIATE");
    began = true;
    const prior = (
      await client.execute({
        sql: "SELECT state, action, target, result_json FROM operation_intents WHERE operation_id = ?",
        args: [operationId],
      })
    ).rows[0] as { state: string; action: string | null; target: string | null; result_json: string | null } | undefined;
    // §25 F-R2-1: the replay is only valid for the SAME transition
    // (release + scope). A cross-direction/scope reuse is a conflict.
    const bindingError = checkFreezeIntentBinding(prior, "freeze_released", `freeze_state:${opts.scope}`, operationId);
    if (bindingError) {
      await client.execute("ROLLBACK");
      began = false;
      return { ok: false, operationId, replayed: false, reason: bindingError };
    }
    if (prior?.state === "committed") {
      await client.execute("ROLLBACK");
      began = false;
      return { ok: true, operationId, replayed: true };
    }
    if (prior?.state === "rejected") {
      await client.execute("ROLLBACK");
      began = false;
      const stored = prior.result_json ? JSON.parse(prior.result_json) : {};
      return { ok: false, operationId, replayed: true, reason: stored.reason ?? "previously rejected" };
    }
    // §24 R6-1: same rule as engage — never release from (or record
    // a release against) a state whose ledger does not verify.
    try {
      await verifyFreezeScopeLedgerTx(client, opts.scope);
    } catch (err) {
      await client.execute("ROLLBACK");
      began = false;
      return { ok: false, operationId, replayed: false, reason: err instanceof Error ? err.message : String(err) };
    }
    let beforeRow: Record<string, unknown>;
    try {
      const rows = (await client.execute({ sql: "SELECT scope, active, version, activated_at, activated_by, activated_by_class, reason, operation_id, checksum FROM freeze_state WHERE scope = ?", args: [opts.scope] })).rows;
      if (!rows[0]) throw new FreezeStateError("FREEZE_STATE_MISSING", `freeze state missing — no freeze_state row for scope ${opts.scope}`);
      beforeRow = rows[0]!;
    } catch (err) {
      await client.execute("ROLLBACK");
      began = false;
      return { ok: false, operationId, replayed: false, reason: err instanceof Error ? err.message : String(err) };
    }
    // R6-3 gate: refuse to transact on state the ledger disagrees with
    // (a naked flip is surfaced, never silently healed).
    const mismatch = await checkFreezeLedgerConsistent(client, opts.scope, beforeRow);
    if (mismatch) {
      await client.execute("ROLLBACK");
      began = false;
      return { ok: false, operationId, replayed: false, reason: mismatch };
    }
    // §27 R24-1: the LOCAL authority leg, INSIDE this transaction.
    // The pre-flip verification above is advisory (check-then-act):
    // a raw-DB writer landing a forgery between that check and this
    // commit would release on forged history and launder it with the
    // release's own genuine receipt (the R25-6 shape, via the release
    // itself). The local leg (verifyFreezeAuthorityInTx — pure local
    // receipt/chain/checkpoint/genesis verification, no network) runs
    // here, under the same BEGIN IMMEDIATE that commits the release,
    // so the history the release is granted on is the history that
    // is committed. No hook installed (no strict verifier) = unchanged
    // behaviour. A failure here is a refusal, never a fallback.
    // (Engage deliberately has no such leg: freezing is protective
    // and must always be engageable, even on unverified state.)
    const authorityHook = getFreezeAuthorityVerifyHook();
    if (authorityHook) {
      let legProblems: string[];
      try {
        legProblems = await authorityHook(client, opts.scope);
      } catch (err) {
        legProblems = [`authority verification threw: ${err instanceof Error ? err.message : String(err)}`];
      }
      if (legProblems.length > 0) {
        await client.execute("ROLLBACK");
        began = false;
        return { ok: false, operationId, replayed: false, reason: `freeze_state_unverified_by_authority: ${legProblems.join("; ")}` };
      }
    }
    const prevActive = beforeRow.active as number;
    const prevVersion = beforeRow.version as number;
    const before = {
      scope: opts.scope,
      active: prevActive === 1,
      version: prevVersion,
      activatedBy: (beforeRow.activated_by as string | null) ?? null,
      activatedByClass: (beforeRow.activated_by_class as string | null) ?? null,
      reason: (beforeRow.reason as string) ?? "",
      operationId: (beforeRow.operation_id as string | null) ?? null,
    };
    if (prevActive === 0) {
      // Already inactive: no state change, but the request IS audited.
      const after = { ...before, active: false, version: prevVersion };
      const auditSeq = await insertAuditRowTx(client, {
        eventId: operationId,
        actor: actor,
        action: "freeze_released",
        entity: "freeze_state",
        entityId: null,
        beforeJson: JSON.stringify(before),
        afterJson: JSON.stringify({ ...after, actorId: actorId, alreadyInactive: true, reason: reason }),
      });
      await client.execute({
        sql: "INSERT INTO freeze_transitions (transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        args: [
          operationId, opts.scope, 0, 0, prevVersion, prevVersion, actor, actorId, callerClass,
          reason, operationId, "accepted", null, auditSeq, null,
          JSON.stringify({ alreadyInactive: true, operationId }), now,
        ],
      });
      await client.execute({
        sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        args: [
          operationId, actor, "freeze_released", `freeze_state:${opts.scope}`,
          JSON.stringify({ before, after, alreadyInactive: true }), "committed",
          JSON.stringify({ ok: true, alreadyInactive: true }), operationId, null, now, now,
        ],
      });
      await client.execute("COMMIT");
      began = false;
      // §24-AB: an already-inactive release is still a security-relevant
      // transition — submit it so the authority log has no gap.
      const authorityReceipt = await submitTransitionReceipt(client, opts.authority, {
        transitionId: operationId, localSeq: (await transitionLocalSeq(client, operationId)) ?? 0,
        scope: opts.scope, prevActive: 0, newActive: 0, prevVersion, newVersion: prevVersion,
        actor, actorId, callerClass,
        reason: opts.reason, operationId, auditSeq,
      });
      return { ok: true, operationId, replayed: false, alreadyInactive: true, auditSeq, authorityReceipt };
    }
    const newVersion = prevVersion + 1;
    const checksum = freezeChecksum({ scope: opts.scope, active: 0, version: newVersion, activatedAt: null, operationId: null });
    const flipped = await client.execute({
      sql: "UPDATE freeze_state SET active = 0, version = ?, activated_at = NULL, activated_by = NULL, activated_by_class = NULL, reason = ?, operation_id = NULL, checksum = ?, updated_at = ? WHERE scope = ? AND active = 1",
      args: [newVersion, reason, checksum, now, opts.scope],
    });
    if (flipped.rowsAffected === 0) {
      await client.execute("ROLLBACK");
      began = false;
      return { ok: false, operationId, replayed: false, reason: `freeze state for scope ${opts.scope} changed during release — refusing to claim a release` };
    }
    const after = { scope: opts.scope, active: false, version: newVersion, activatedBy: null, activatedByClass: null, reason: reason, operationId: null };
    const auditSeq = await insertAuditRowTx(client, {
      eventId: operationId,
      actor: actor,
      action: "freeze_released",
      entity: "freeze_state",
      entityId: null,
      beforeJson: JSON.stringify(before),
      afterJson: JSON.stringify({ ...after, actorId: actorId }),
    });
    await client.execute({
      sql: "INSERT INTO freeze_transitions (transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      args: [
        operationId, opts.scope, 1, 0, prevVersion, newVersion, actor, actorId, callerClass,
        reason, operationId, "accepted", null, auditSeq, null,
        JSON.stringify({ operationId }), now,
      ],
    });
    await client.execute({
      sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
      args: [
        operationId, actor, "freeze_released", `freeze_state:${opts.scope}`,
        JSON.stringify({ before, after }), "committed",
        JSON.stringify({ ok: true, auditSeq }), operationId, null, now, now,
      ],
    });
    await client.execute("COMMIT");
    began = false;
    // §24-AB: submit the release transition. If the authority is
    // unreachable here the release has already been verified against
    // it (see the pre-flip check above) and the flip stands; the
    // release receipt is pending until reconciliation, and entries
    // stay refused until the release is verified (fail-closed).
    const authorityReceipt = await submitTransitionReceipt(client, opts.authority, {
      transitionId: operationId, localSeq: (await transitionLocalSeq(client, operationId)) ?? 0,
      scope: opts.scope, prevActive: 1, newActive: 0, prevVersion, newVersion,
      actor, actorId, callerClass,
      reason: opts.reason, operationId, auditSeq,
    });
    return { ok: true, operationId, replayed: false, auditSeq, authorityReceipt };
  } catch (err) {
    if (began) {
      try {
        await client.execute("ROLLBACK");
      } catch {
        /* no transaction open */
      }
    }
    return { ok: false, operationId, replayed: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Startup verification (§23-D §9). Reads freeze state from disk and
 * reports — never throws, never caches, never authorises. A restart
 * must not silently clear the freeze: the state is on disk, the read
 * is from disk, and a missing/unreadable state reports "unknown"
 * (protective-only), never "inactive".
 */
export async function verifyFreezeAtStartup(client: RawClient): Promise<{
  ok: boolean;
  status: "active" | "inactive" | "unknown";
  effective: { forex: boolean; meme: boolean };
  detail: string | null;
}> {
  // §25 R24-2: startup (re-)registers the authority verifier from
  // the persisted configuration, so a restart cannot silently drop
  // enforcement. Best-effort here (never throws): a misconfiguration
  // is reported in the detail and the enforcement paths refuse
  // mutations on it; the startup report itself stays non-throwing.
  const authority = await ensureFreezeAuthorityInitialized().catch(() => null);
  const authorityDetail = authority
    ? authority.configured
      ? `authority: ${authority.detail}`
      : "authority: not configured — mutations are refused until strict mode is configured"
    : "authority: initialisation unavailable";
  try {
    const snap = await readFreezeStateStandalone(client);
    const active = snap.effective.forex || snap.effective.meme;
    return {
      ok: true,
      status: active ? "active" : "inactive",
      effective: snap.effective,
      detail: active ? `freeze verified active at startup; ${authorityDetail}` : `freeze verified inactive at startup; ${authorityDetail}`,
    };
  } catch (err) {
    return {
      ok: false,
      status: "unknown",
      effective: { forex: true, meme: true },
      detail: `${err instanceof Error ? err.message : String(err)}; ${authorityDetail}`,
    };
  }
}
