/**
 * Section 24 Task D1 — D1-native atomicity (isolated implementation).
 *
 * A D1-compatible atomic design for (freeze-state transition +
 * protected mutation + audit write), replacing the local-libsql
 * `BEGIN IMMEDIATE` shape (U-19/U-20/U-23) with the only atomicity
 * primitive D1 offers: a single `batch()` call, which D1 commits as
 * one SQLite transaction, plus guarded statements and triggers.
 *
 * THE DESIGN (conditional batch):
 * D1 has no interactive transactions: `BEGIN`/`COMMIT`/`ROLLBACK` are
 * rejected outright (proven on local emulation, D1-A16), and a batch
 * cannot make decisions halfway through (later statements cannot read
 * earlier results). So the design never reads-then-decides inside the
 * atomic unit. Instead, ONE batch contains:
 *   1. the effect statements, each guarded by the SAME precondition
 *      (freeze clear for the scope, optimistic version, effect not
 *      already present) — a guarded UPDATE, or an INSERT into a table
 *      protected by a guard trigger (e.g. `pos_frz`/`mpos_frz`, REG-S23-1);
 *   2. an intent INSERT written as `INSERT ... SELECT ... WHERE
 *      <precondition>` — it runs FIRST, while the precondition still
 *      holds, and lands exactly when the effect may land. The intent
 *      row is the batch's own marker: EVERY later statement in the
 *      batch is additionally predicated on
 *      `EXISTS (SELECT 1 FROM operation_intents WHERE operation_id = ?
 *      AND state = 'committed')`, so a statement can only land when
 *      THIS batch's intent landed. A shared postcondition alone is
 *      NOT enough — a race loser would otherwise write a transition
 *      or audit row for an effect another operation applied (proven by
 *      the first A07/A08 run: losers wrote spurious audit/transition
 *      rows off the shared postcondition);
 *   3. (risk-increasing) an audit INSERT written as
 *      `INSERT ... SELECT ... WHERE <postcondition> AND <intent-marker>`
 *      — the postcondition (effect present with the new values) is
 *      evaluated AFTER the effect statements in the same batch, so the
 *      audit row lands exactly when the effect landed, and the
 *      intent-marker ties it to this batch. The intent and audit
 *      deliberately use DIFFERENT predicates: the effect statements
 *      change the very state the precondition tests, so a
 *      postcondition-based audit is the only form that can see the
 *      effect; and the intent must use the precondition, because a
 *      postcondition-based intent would land for an effect another
 *      operation applied earlier.
 * If the precondition is false at commit time the whole batch is a
 * no-op (every statement changes 0 rows, nothing partially lands);
 * the caller re-reads state and classifies the outcome
 * (already-applied / frozen / concurrent change). If it is true, all
 * three land or none do (batch atomicity — proven D1-A05). A batch
 * that fails (trigger abort, UNIQUE violation) lands nothing.
 *
 * AUDIT SEQ (Option A — candidate + UNIQUE retry, §20-G §5.2):
 * `seq` is allocated as MAX(seq)+1 read before the batch, the hash
 * chain is computed from the re-read head, and the audit INSERT relies
 * on UNIQUE(seq). Two concurrent writers read the same head and the
 * same candidate; D1's single-writer serialisation commits one batch
 * first and the second fails with a UNIQUE(seq) collision, which the
 * retry loop re-drives with a fresh head (bounded, 5 attempts). This
 * preserves contiguous seqs (no reservation gaps — Option B was
 * rejected because a crash between reservation and insert would leave
 * a gap the chain verifier must then tolerate) and keeps ONE seq
 * allocator for both the mutation path and the freeze-transition path
 * (no second allocator à la U-23(f)). The UNIQUE(seq) constraint is
 * the linearisation point.
 *
 * IDEMPOTENCY: the stable operation id is the intent PRIMARY KEY.
 * A replay pre-reads the intent and returns the stored result without
 * touching the database; a concurrent duplicate that races into the
 * same batch fails with UNIQUE(operation_id) and is resolved by
 * re-reading the intent. There is no `pending` state in this design:
 * intents are only ever written as `committed` (or `rejected`) inside
 * the batch, so a crash can never leave a half-written intent — the
 * reconciler's only states are committed / rejected / absent
 * (absent = safe to retry).
 *
 * FREEZE TRANSITIONS: flip + transition row + intent + audit land in
 * ONE batch — strictly stronger than the local `engageFreeze`, which
 * audits after the flip commits (outbox fallback). Agent pausing stays
 * post-commit best-effort, exactly as locally: a pause failure never
 * un-freezes. A release requested while already inactive is still
 * audited (a no-op-release transition row + intent + audit in one
 * batch, no freeze_state write — the `freeze_state_guard` trigger
 * aborts ANY freeze_state UPDATE whose version does not increment by
 * exactly 1, so a touch-UPDATE is not available).
 *
 * DRIVER: this module talks to the raw D1 binding (`D1DatabaseLike`,
 * structurally identical to Cloudflare's `D1Database`: `prepare` /
 * `bind` / `batch`), NOT to drizzle and NOT to `ctx.db` — the
 * `ctx.db` → D1 mapping is still the open platform question D-16(d).
 * A `drizzle-orm/d1` database object does not satisfy this interface;
 * that is deliberate: drizzle's `batch()` cannot express
 * `INSERT ... SELECT ... WHERE <precondition>` with bound parameters
 * as a first-class operation, and silently adapting it would hide the
 * mechanism under test. In a Worker the caller passes `env.DB`
 * directly. `node:crypto` hashing runs in the Worker/app, not in SQL;
 * a real Worker needs `nodejs_compat` for it (recorded, W-4).
 *
 * WHAT THIS IS NOT: local libsql success is not D1 success. This
 * module was proven against miniflare local D1 emulation (workerd
 * 1.20260730.1) — see tests/section24-d1-atomicity.test.ts and
 * evidence/section24/section24-d1-atomicity.md for the exact fidelity
 * limits. Real-D1 proof remains BLOCKED BY CREDENTIALS (D-23-14).
 *
 * Isolated repo only. Nothing in this file touches production.
 */
import { auditHash } from "./auditHash";
import {
  freezeChecksum,
  validateFreezeRows,
  type FreezeScope,
  type FreezeSnapshot,
} from "./freeze";

/* ---------------- D1 binding interface ---------------- */

/** One bound statement: the result of `db.prepare(sql).bind(...args)`. */
export interface D1BoundStatement {
  run(): Promise<{ success: boolean; meta: { changes: number } }>;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
}

export interface D1PreparedStatement {
  bind(...args: unknown[]): D1BoundStatement;
}

/**
 * Minimal D1 binding surface. Structurally identical to Cloudflare's
 * `D1Database` (and to miniflare's local emulation of it), so a real
 * `env.DB` satisfies it with no adapter. Deliberately NOT drizzle:
 * see the module header.
 */
export interface D1DatabaseLike {
  prepare(sql: string): D1PreparedStatement;
  batch(
    statements: D1BoundStatement[],
  ): Promise<{ success: boolean; meta: { changes: number } }[]>;
  exec(sql: string): Promise<unknown>;
}

/* ---------------- Shared reads ---------------- */

export interface AuditHead {
  seq: number;
  hash: string;
}

export async function d1ReadAuditHead(db: D1DatabaseLike): Promise<AuditHead> {
  const row = await db
    .prepare("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")
    .bind()
    .first<{ seq: number; hash: string }>();
  return { seq: row?.seq ?? 0, hash: row?.hash ?? "" };
}

export interface IntentRow {
  state: string;
  resultJson: string | null;
}

export async function d1ReadIntent(
  db: D1DatabaseLike,
  operationId: string,
): Promise<IntentRow | null> {
  const row = await db
    .prepare("SELECT state, result_json FROM operation_intents WHERE operation_id = ?")
    .bind(operationId)
    .first<{ state: string; result_json: string | null }>();
  return row ? { state: row.state, resultJson: row.result_json } : null;
}

/** Read + validate all three freeze_state rows. Throws FreezeStateError on
 *  any failure — never returns a default (freeze.ts D-1/D-2/D-5/D-6/D-9). */
export async function d1ReadFreezeSnapshot(db: D1DatabaseLike): Promise<FreezeSnapshot> {
  const { results } = await db
    .prepare(
      "SELECT scope, active, version, activated_at, activated_by, activated_by_class, reason, operation_id, checksum, created_at, updated_at FROM freeze_state",
    )
    .bind()
    .all<Record<string, unknown>>();
  return validateFreezeRows(results);
}

export function d1FrozenForScope(snap: FreezeSnapshot, scope: FreezeScope): boolean {
  if (scope === "global") return snap.effective.forex || snap.effective.meme;
  return snap.effective[scope];
}

/* ---------------- Error classification ---------------- */

function isUniqueSeqError(msg: string): boolean {
  return /unique constraint failed/i.test(msg) && /audit_events/i.test(msg) && /\bseq\b/i.test(msg);
}

function isUniqueOperationIdError(msg: string): boolean {
  return /unique constraint failed/i.test(msg) && /operation_intents/i.test(msg);
}

/**
 * UNIQUE failure on a dedup key: the audit event_id (0028 made it
 * UNIQUE — a second dedup key for the same operation id) or the
 * freeze transition_id. The intent-marker in the batch predicates on
 * `operation_id = ?`, so a concurrent duplicate that committed first
 * satisfies the marker for the loser — the loser's audit/transition
 * insert then collides on the dedup key instead of inserting 0 rows.
 * That collision is a replay signal, not a failure: re-read the intent.
 */
function isUniqueDedupError(msg: string): boolean {
  return (
    /unique constraint failed/i.test(msg) &&
    (/audit_events\.event_id/i.test(msg) || /freeze_transitions/i.test(msg))
  );
}

function isFreezeAbortError(msg: string): boolean {
  return /freeze_active:/i.test(msg);
}

function isBeginRejection(msg: string): boolean {
  return /BEGIN|transaction/i.test(msg) && /not supported|use the state\.storage|D1_ERROR|D1_EXEC_ERROR/i.test(msg);
}

export const d1ClassifyError = {
  isUniqueSeqError,
  isUniqueOperationIdError,
  isUniqueDedupError,
  isFreezeAbortError,
  isBeginRejection,
};

/* ---------------- Atomic mutation ---------------- */

export type D1MutationClass = "protective" | "risk_increasing";

export interface D1EffectStatement {
  sql: string;
  args?: unknown[];
}

export interface D1AtomicInput {
  operationId: string;
  actor: string;
  action: string;
  entity: string;
  entityId: number | null;
  beforeJson: string;
  afterJson: string;
  mutationClass: D1MutationClass;
  freezeScope: FreezeScope;
  inventoryId: string;
  /**
   * Precondition (SQL boolean expression, no leading WHERE) that is true
   * exactly when this batch may apply the effect: freeze clear for the
   * scope AND optimistic version AND effect not already present.
   * The intent INSERT is `INSERT ... SELECT ... WHERE <precondition>`
   * and runs FIRST in the batch, while the precondition still holds.
   * The effect statements MUST be guarded by the same precondition in
   * their own WHERE clauses — the module verifies post-batch that
   * intent/effect/audit are all-or-nothing and reports a mixed outcome
   * as a failure (caller bug), never as a success.
   */
  preconditionWhere: string;
  preconditionArgs: unknown[];
  /**
   * Postcondition used for the AUDIT insert and to classify a no-op
   * batch: true when the effect is present with the new values (e.g.
   * the row already carries the new version AND the new value).
   * Evaluated AFTER the effect statements inside the batch (audit) and
   * by a re-read after a no-op batch (classification). Must be
   * value-specific: another operation's value landing must NOT satisfy
   * it, or a race loser would misclassify as already_applied.
   */
  presentWhere: string;
  presentArgs: unknown[];
  /** Effect statements. Receives the candidate audit seq and `now` so a
   *  statement that records the audit seq (e.g. freeze_transitions)
   *  can use the per-attempt value. */
  buildEffect: (ctx: { candidateSeq: number; now: number }) => D1EffectStatement[];
  /**
   * Freeze transitions must run WHILE frozen (releasing the freeze is
   * the point): set true for them so the advisory freeze gate — both
   * the pre-batch read and the no-op classification — is skipped. The
   * batch-level precondition (optimistic version) still enforces
   * atomicity. Default false: ordinary risk-increasing mutations are
   * freeze-gated.
   */
  skipFreezeGate?: boolean;
  maxAttempts?: number;
}

export type D1AtomicOutcome =
  | "applied"
  | "replayed"
  | "already_applied"
  | "refused_frozen"
  | "refused_concurrent"
  | "failed";

export interface D1AtomicResult {
  ok: boolean;
  operationId: string;
  replayed: boolean;
  outcome: D1AtomicOutcome;
  auditSeq?: number;
  audited?: boolean;
  outboxed?: boolean;
  reason?: string;
  attempts: number;
}

const MAX_SEQ_ATTEMPTS = 5;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function parseStoredResult(resultJson: string | null): { auditSeq?: number } {
  try {
    return resultJson ? (JSON.parse(resultJson) as { auditSeq?: number }) : {};
  } catch {
    return {};
  }
}

async function d1InsertAuditRowStandalone(
  db: D1DatabaseLike,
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
  // Protective-class audit, after commit: candidate seq + UNIQUE retry.
  for (let attempt = 0; attempt < MAX_SEQ_ATTEMPTS; attempt++) {
    const head = await d1ReadAuditHead(db);
    const seq = head.seq + 1;
    const hash = auditHash(head.hash, seq, e.actor, e.action, e.entity, e.entityId, e.beforeJson, e.afterJson);
    try {
      await db
        .prepare(
          "INSERT INTO audit_events (seq, event_id, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(seq, e.eventId, e.actor, e.action, e.entity, e.entityId, e.beforeJson, e.afterJson, head.hash, hash, Date.now())
        .run();
      return seq;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (isUniqueSeqError(msg) && attempt < MAX_SEQ_ATTEMPTS - 1) {
        await sleep(10 * 2 ** attempt);
        continue;
      }
      throw err;
    }
  }
  throw new Error("d1InsertAuditRowStandalone: could not allocate audit seq");
}

/**
 * Execute one protected mutation atomically on D1. See the module header
 * for the conditional-batch design. Returns a no-op classification
 * (already_applied / refused_frozen / refused_concurrent) instead of
 * throwing when the precondition is false at commit time; throws only
 * on unexpected failures (mixed batch outcome, unreadable state).
 */
export async function d1ExecuteAtomicMutation(
  db: D1DatabaseLike,
  input: D1AtomicInput,
): Promise<D1AtomicResult> {
  const { operationId } = input;
  const maxAttempts = input.maxAttempts ?? MAX_SEQ_ATTEMPTS;

  // --- Replay pre-read: a committed/rejected intent returns its stored
  // result without touching the database. ---
  const prior = await d1ReadIntent(db, operationId);
  if (prior?.state === "committed") {
    const stored = parseStoredResult(prior.resultJson);
    return { ok: true, operationId, replayed: true, outcome: "replayed", auditSeq: stored.auditSeq, attempts: 0 };
  }
  if (prior?.state === "rejected") {
    return { ok: false, operationId, replayed: true, outcome: "failed", reason: "previously rejected", attempts: 0 };
  }

  // --- Advisory freeze read (diagnostic fast path only). Enforcement is
  // the batch/trigger: a freeze engaging between this read and the batch
  // is still caught, because the effect is freeze-guarded. ---
  if (input.mutationClass === "risk_increasing" && !input.skipFreezeGate) {
    const snap = await d1ReadFreezeSnapshot(db);
    if (d1FrozenForScope(snap, input.freezeScope)) {
      return {
        ok: false,
        operationId,
        replayed: false,
        outcome: "refused_frozen",
        reason: `freeze_active:${input.freezeScope} — refused before batch (advisory read; the batch would refuse identically)`,
        attempts: 0,
      };
    }
  }

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    // Re-check the intent on retries: a concurrent caller may have
    // committed this operation id while we were backing off.
    if (attempt > 0) {
      const again = await d1ReadIntent(db, operationId);
      if (again?.state === "committed") {
        const stored = parseStoredResult(again.resultJson);
        return { ok: true, operationId, replayed: true, outcome: "replayed", auditSeq: stored.auditSeq, attempts: attempt };
      }
      if (again?.state === "rejected") {
        return { ok: false, operationId, replayed: true, outcome: "failed", reason: "previously rejected", attempts: attempt };
      }
    }
    const now = Date.now();
    const head = await d1ReadAuditHead(db);
    const candidateSeq = head.seq + 1;
    const hash =
      input.mutationClass === "risk_increasing"
        ? auditHash(head.hash, candidateSeq, input.actor, input.action, input.entity, input.entityId, input.beforeJson, input.afterJson)
        : "";
    const target = `${input.entity}:${input.entityId ?? ""}`;
    const payloadJson = JSON.stringify({ before: input.beforeJson, after: input.afterJson, inventoryId: input.inventoryId });

    const effect = input.buildEffect({ candidateSeq, now });
    // Batch order is load-bearing: intent FIRST (precondition still
    // holds — the effect has not run yet), then the effect statements,
    // then the audit INSERT ... SELECT WHERE <postcondition> (the
    // effect has landed by then). Statements see prior writes inside
    // the one batch transaction.
    const statements: D1BoundStatement[] = [
      db
        .prepare(
          `INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) SELECT ?,?,?,?,?, 'committed',?,?,NULL,?,? WHERE ${input.preconditionWhere}`,
        )
        .bind(
          operationId,
          input.actor,
          input.action,
          target,
          payloadJson,
          JSON.stringify({ ok: true, auditSeq: input.mutationClass === "risk_increasing" ? candidateSeq : null }),
          operationId,
          now,
          now,
          ...input.preconditionArgs,
        ),
      ...effect.map((s) => db.prepare(s.sql).bind(...(s.args ?? []))),
    ];
    // Audit INSERT ... SELECT WHERE <postcondition> AND <intent-marker>
    // (risk-increasing only). The marker ties the audit row to THIS
    // batch: without it a race loser whose intent did not land could
    // still insert an audit row off the shared postcondition.
    if (input.mutationClass === "risk_increasing") {
      statements.push(
        db
          .prepare(
            `INSERT INTO audit_events (seq, event_id, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) SELECT ?,?,?,?,?,?,?,?,?,?,? WHERE ${input.presentWhere} AND EXISTS (SELECT 1 FROM operation_intents WHERE operation_id = ? AND state = 'committed')`,
          )
          .bind(
            candidateSeq,
            operationId,
            input.actor,
            input.action,
            input.entity,
            input.entityId,
            input.beforeJson,
            input.afterJson,
            head.hash,
            hash,
            now,
            ...input.presentArgs,
            operationId,
          ),
      );
    }

    let results: { success: boolean; meta: { changes: number } }[];
    try {
      results = await db.batch(statements);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (isUniqueSeqError(msg)) {
        // Lost the seq race: re-read the head and retry the whole batch.
        if (attempt < maxAttempts - 1) {
          await sleep(10 * 2 ** attempt);
          continue;
        }
        return { ok: false, operationId, replayed: false, outcome: "failed", reason: `audit seq allocation failed after ${maxAttempts} attempts: ${msg}`, attempts: attempt + 1 };
      }
      if (isUniqueOperationIdError(msg) || isUniqueDedupError(msg)) {
        // A concurrent caller committed this operation id first (the
        // audit event_id / transition_id UNIQUE indexes are second dedup
        // keys for the same id — see isUniqueDedupError).
        const raced = await d1ReadIntent(db, operationId);
        if (raced?.state === "committed") {
          const stored = parseStoredResult(raced.resultJson);
          return { ok: true, operationId, replayed: true, outcome: "replayed", auditSeq: stored.auditSeq, attempts: attempt + 1 };
        }
        if (attempt < maxAttempts - 1) continue;
        return { ok: false, operationId, replayed: false, outcome: "failed", reason: `operation id collision unresolved: ${msg}`, attempts: attempt + 1 };
      }
      if (isFreezeAbortError(msg)) {
        // Guard trigger aborted the batch: nothing landed (batch atomic).
        return { ok: false, operationId, replayed: false, outcome: "refused_frozen", reason: msg, attempts: attempt + 1 };
      }
      return { ok: false, operationId, replayed: false, outcome: "failed", reason: msg, attempts: attempt + 1 };
    }

    const intentChanges = results[0]?.meta.changes ?? 0;
    const effectChanges = results.slice(1, 1 + effect.length).map((r) => r.meta.changes);
    const auditChanges = input.mutationClass === "risk_increasing" ? (results[1 + effect.length]?.meta.changes ?? 0) : 0;
    const allEffectApplied = effectChanges.every((c) => c >= 1);

    if (intentChanges === 1 && allEffectApplied && (input.mutationClass === "protective" || auditChanges === 1)) {
      // Applied. Protective class: audit after commit, outbox fallback.
      if (input.mutationClass === "protective") {
        try {
          const auditSeq = await d1InsertAuditRowStandalone(db, {
            eventId: operationId,
            actor: input.actor,
            action: input.action,
            entity: input.entity,
            entityId: input.entityId,
            beforeJson: input.beforeJson,
            afterJson: input.afterJson,
          });
          return { ok: true, operationId, replayed: false, outcome: "applied", auditSeq, audited: true, outboxed: false, attempts: attempt + 1 };
        } catch {
          try {
            await db
              .prepare(
                "INSERT INTO emergency_outbox (event_id, actor, action, entity, entity_id, before_json, after_json, status, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
              )
              .bind(operationId, input.actor, input.action, input.entity, input.entityId, input.beforeJson, input.afterJson, "pending", Date.now())
              .run();
            return { ok: true, operationId, replayed: false, outcome: "applied", audited: false, outboxed: true, attempts: attempt + 1 };
          } catch {
            return { ok: true, operationId, replayed: false, outcome: "applied", audited: false, outboxed: false, attempts: attempt + 1 };
          }
        }
      }
      return { ok: true, operationId, replayed: false, outcome: "applied", auditSeq: candidateSeq, audited: true, outboxed: false, attempts: attempt + 1 };
    }

    if (intentChanges === 0 && effectChanges.every((c) => c === 0) && auditChanges === 0) {
      // No-op batch: the precondition was false at commit time. Re-read
      // and classify — nothing landed, so this is safe to report.
      const present = await db
        .prepare(`SELECT 1 AS one WHERE ${input.presentWhere}`)
        .bind(...input.presentArgs)
        .first<{ one: number }>();
      if (present) {
        return { ok: true, operationId, replayed: false, outcome: "already_applied", attempts: attempt + 1 };
      }
      if (input.mutationClass === "risk_increasing" && !input.skipFreezeGate) {
        const snap = await d1ReadFreezeSnapshot(db);
        if (d1FrozenForScope(snap, input.freezeScope)) {
          return { ok: false, operationId, replayed: false, outcome: "refused_frozen", reason: `freeze_active:${input.freezeScope}`, attempts: attempt + 1 };
        }
      }
      const raced = await d1ReadIntent(db, operationId);
      if (raced?.state === "committed") {
        const stored = parseStoredResult(raced.resultJson);
        return { ok: true, operationId, replayed: true, outcome: "replayed", auditSeq: stored.auditSeq, attempts: attempt + 1 };
      }
      return { ok: false, operationId, replayed: false, outcome: "refused_concurrent", reason: "precondition false at commit time (version moved, row vanished, or effect already superseded)", attempts: attempt + 1 };
    }

    // Mixed outcome: intent/effect/audit disagree. By construction this
    // means the caller's effect statements are not guarded by the same
    // precondition as the intent/audit INSERTs. Never report as success.
    return {
      ok: false,
      operationId,
      replayed: false,
      outcome: "failed",
      reason: `mixed batch outcome (caller bug): effect changes [${effectChanges.join(",")}], intent ${intentChanges}, audit ${auditChanges}`,
      attempts: attempt + 1,
    };
  }
  return { ok: false, operationId, replayed: false, outcome: "failed", reason: "unreachable", attempts: maxAttempts };
}

/* ---------------- Freeze transitions ---------------- */

export interface D1FreezeTransitionOpts {
  scope: FreezeScope;
  actor: string;
  actorId: string | null;
  callerClass: string;
  reason: string;
  operationId: string;
  direction: "engage" | "release";
}

export interface D1FreezeTransitionResult {
  ok: boolean;
  operationId: string;
  replayed: boolean;
  outcome: "applied" | "replayed" | "already_active" | "already_inactive" | "refused_frozen" | "refused_concurrent" | "failed";
  auditSeq?: number;
  agentsPaused?: number;
  reason?: string;
}

/**
 * Freeze engage/release as ONE D1 batch: flip + transition row + intent
 * + audit row, all predicated on (scope, expected active, expected
 * version). The `freeze_state_guard` trigger enforces version+1, so a
 * flip that does not increment the version by exactly 1 aborts the
 * batch. A no-op batch is classified by re-reading the scope row.
 * Agent pausing is post-commit best-effort (never un-freezes), as in
 * the local implementation.
 */
export async function d1TransitionFreeze(
  db: D1DatabaseLike,
  opts: D1FreezeTransitionOpts,
): Promise<D1FreezeTransitionResult> {
  const { scope, operationId } = opts;
  const engage = opts.direction === "engage";
  const expectedActive = engage ? 0 : 1;
  const newActive = engage ? 1 : 0;

  const row = await db
    .prepare("SELECT scope, active, version FROM freeze_state WHERE scope = ?")
    .bind(scope)
    .first<{ scope: string; active: number; version: number }>();
  if (!row) {
    return { ok: false, operationId, replayed: false, outcome: "failed", reason: `freeze state missing — no freeze_state row for scope ${scope}` };
  }
  const prevVersion = row.version;
  const newVersion = prevVersion + 1;
  // NOTE: the checksum is computed inside buildEffect from the SAME nowMs
  // the flip UPDATE writes: freezeChecksum covers activatedAt, so a
  // checksum computed from an earlier `now` would mismatch by milliseconds.
  const precondition = "EXISTS (SELECT 1 FROM freeze_state WHERE scope = ? AND active = ? AND version = ?)";
  const preconditionArgs: unknown[] = [scope, expectedActive, prevVersion];
  const presentWhere = "EXISTS (SELECT 1 FROM freeze_state WHERE scope = ? AND active = ? AND version = ?)";
  const presentArgs: unknown[] = [scope, newActive, newVersion];

  const result = await d1ExecuteAtomicMutation(db, {
    operationId,
    actor: opts.actor,
    action: engage ? "freeze_engaged" : "freeze_released",
    entity: "freeze_state",
    entityId: null,
    beforeJson: JSON.stringify({ scope, active: expectedActive === 1, version: prevVersion }),
    afterJson: JSON.stringify({
      scope,
      active: newActive === 1,
      version: newVersion,
      actorId: opts.actorId,
      reason: opts.reason,
    }),
    mutationClass: "risk_increasing",
    freezeScope: scope,
    inventoryId: engage ? "freeze_engage" : "freeze_release",
    skipFreezeGate: true,
    preconditionWhere: precondition,
    preconditionArgs,
    presentWhere,
    presentArgs,
    buildEffect: ({ candidateSeq, now: nowMs }) => {
      const checksum = freezeChecksum({
        scope,
        active: newActive,
        version: newVersion,
        activatedAt: engage ? nowMs : null,
        operationId: engage ? operationId : null,
      });
      return [
        {
          sql: "UPDATE freeze_state SET active = ?, version = ?, activated_at = ?, activated_by = ?, activated_by_class = ?, reason = ?, operation_id = ?, checksum = ?, updated_at = ? WHERE scope = ? AND active = ? AND version = ?",
          args: [
            newActive,
            newVersion,
            engage ? nowMs : null,
            engage ? opts.actor : null,
            engage ? opts.callerClass : null,
            opts.reason,
            engage ? operationId : null,
            checksum,
            nowMs,
            scope,
            expectedActive,
            prevVersion,
          ],
        },
        {
          sql: `INSERT INTO freeze_transitions (transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at) SELECT ?,?,?,?,?,?,?,?,?,?,?,'accepted',NULL,?,NULL,?,? WHERE ${presentWhere} AND EXISTS (SELECT 1 FROM operation_intents WHERE operation_id = ? AND state = 'committed')`,
          args: [
            operationId,
            scope,
            expectedActive,
            newActive,
            prevVersion,
            newVersion,
            opts.actor,
            opts.actorId,
            opts.callerClass,
            opts.reason,
            operationId,
            candidateSeq,
            JSON.stringify({ via: "owner_action", operationId }),
            nowMs,
            ...presentArgs,
            operationId,
          ],
        },
      ];
    },
  });

  if (result.outcome === "applied") {
    let agentsPaused = 0;
    if (engage) {
      // Post-commit best-effort, never un-freezes (mirrors local).
      const tables = scope === "global" ? ["agents", "meme_agents"] : scope === "forex" ? ["agents"] : ["meme_agents"];
      for (const table of tables) {
        try {
          const r = await db.prepare(`UPDATE ${table} SET status = 'paused' WHERE status = 'running'`).bind().run();
          agentsPaused += r.meta.changes;
        } catch {
          /* best-effort only */
        }
      }
    }
    return { ok: true, operationId, replayed: false, outcome: "applied", auditSeq: result.auditSeq, agentsPaused };
  }
  if (result.outcome === "replayed") {
    return { ok: true, operationId, replayed: true, outcome: "replayed", auditSeq: result.auditSeq };
  }
  if (result.outcome === "already_applied" || result.outcome === "refused_concurrent") {
    // The flip already landed (possibly by another operation id) or the
    // version moved under us: re-read the scope row and classify.
    // A no-op batch wrote nothing, so this re-read is safe.
    const snap = await d1ReadFreezeSnapshot(db);
    const rowNow = scope === "global" ? snap.global : scope === "forex" ? snap.forex : snap.meme;
    if (engage && rowNow.active) return { ok: true, operationId, replayed: false, outcome: "already_active" };
    if (!engage && !rowNow.active) {
      // Release requested while already inactive IS audited (local
      // §23-D §7.2). Record it as its own atomic operation: a
      // transition row + intent + audit, predicated on still-inactive.
      // No freeze_state write: freeze_state_guard aborts any UPDATE
      // whose version does not increment by exactly 1.
      const audit = await d1ExecuteAtomicMutation(db, {
        operationId: `${operationId}:noop`,
        actor: opts.actor,
        action: "freeze_released",
        entity: "freeze_state",
        entityId: null,
        beforeJson: JSON.stringify({ scope, active: false, version: rowNow.version }),
        afterJson: JSON.stringify({ scope, active: false, version: rowNow.version, actorId: opts.actorId, alreadyInactive: true, reason: opts.reason }),
        mutationClass: "risk_increasing",
        freezeScope: scope,
        inventoryId: "freeze_release",
        skipFreezeGate: true,
        preconditionWhere: "EXISTS (SELECT 1 FROM freeze_state WHERE scope = ? AND active = 0)",
        preconditionArgs: [scope],
        presentWhere: "EXISTS (SELECT 1 FROM freeze_transitions WHERE transition_id = ?)",
        presentArgs: [`${operationId}:noop`],
        buildEffect: ({ candidateSeq, now: nowMs }) => [
          {
            sql: `INSERT INTO freeze_transitions (transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at) SELECT ?,?,?,?,?,?,?,?,?,?,?,'accepted',NULL,?,NULL,?,? WHERE EXISTS (SELECT 1 FROM freeze_state WHERE scope = ? AND active = 0) AND EXISTS (SELECT 1 FROM operation_intents WHERE operation_id = ? AND state = 'committed')`,
            args: [
              `${operationId}:noop`,
              scope,
              0,
              0,
              rowNow.version,
              rowNow.version,
              opts.actor,
              opts.actorId,
              opts.callerClass,
              opts.reason,
              operationId,
              candidateSeq,
              JSON.stringify({ alreadyInactive: true, operationId }),
              nowMs,
              scope,
              `${operationId}:noop`,
            ],
          },
        ],
      });
      if (audit.outcome === "applied") {
        return { ok: true, operationId, replayed: false, outcome: "already_inactive", auditSeq: audit.auditSeq };
      }
      if (audit.outcome === "already_applied" || audit.outcome === "replayed") {
        return { ok: true, operationId, replayed: false, outcome: "already_inactive", auditSeq: audit.auditSeq };
      }
      return { ok: false, operationId, replayed: false, outcome: "failed", reason: `already-inactive release could not be audited: ${audit.reason ?? audit.outcome}` };
    }
    return { ok: false, operationId, replayed: false, outcome: "refused_concurrent", reason: `freeze version moved under this transition (scope ${scope} is now ${rowNow.active ? "active" : "inactive"} at version ${rowNow.version}) — retry with a fresh read` };
  }
  if (result.outcome === "refused_frozen") {
    return { ok: false, operationId, replayed: false, outcome: "refused_frozen", reason: result.reason };
  }
  // "already_applied" and "refused_concurrent" are handled by the
  // re-read branch above, so only "failed" can reach here.
  return { ok: false, operationId, replayed: false, outcome: "failed", reason: result.reason ?? result.outcome };
}

/* ---------------- Chain verification + reconciliation ---------------- */

export interface AuditChainRow {
  seq: number;
  prevHash: string;
  hash: string;
  actor: string;
  action: string;
  entity: string;
  entityId: number | null;
  beforeJson: string;
  afterJson: string;
}

export async function d1VerifyAuditChain(db: D1DatabaseLike): Promise<{
  ok: boolean;
  rows: number;
  gaps: number[];
  firstBadSeq: number | null;
  detail: string | null;
}> {
  const { results } = await db
    .prepare(
      "SELECT seq, prev_hash, hash, actor, action, entity, entity_id, before_json, after_json FROM audit_events ORDER BY seq ASC",
    )
    .bind()
    .all<AuditChainRow & { prev_hash: string; before_json: string; after_json: string; entity_id: number | null }>();
  const rows = results.map((r) => ({
    seq: r.seq,
    prevHash: r.prev_hash,
    hash: r.hash,
    actor: r.actor,
    action: r.action,
    entity: r.entity,
    entityId: r.entity_id,
    beforeJson: r.before_json,
    afterJson: r.after_json,
  }));
  const gaps: number[] = [];
  let prevHash = "";
  let prevSeq: number | null = null;
  for (const row of rows) {
    if (prevSeq !== null && row.seq !== prevSeq + 1) gaps.push(row.seq);
    // Genesis anchor (migration 0016): seq 1, prev_hash '', hash 'GENESIS'
    // — verified by identity, exactly as chainBreakSeq in ledgerVerify.ts.
    // Every subsequent row must chain from it.
    if (row.seq === 1 && row.prevHash === "" && row.hash === "GENESIS") {
      prevHash = "GENESIS";
      prevSeq = row.seq;
      continue;
    }
    if (row.prevHash !== prevHash) {
      return { ok: false, rows: rows.length, gaps, firstBadSeq: row.seq, detail: `prev_hash linkage broken at seq ${row.seq}` };
    }
    const recomputed = auditHash(row.prevHash, row.seq, row.actor, row.action, row.entity, row.entityId, row.beforeJson, row.afterJson);
    if (recomputed !== row.hash) {
      return { ok: false, rows: rows.length, gaps, firstBadSeq: row.seq, detail: `hash mismatch at seq ${row.seq}` };
    }
    prevHash = row.hash;
    prevSeq = row.seq;
  }
  if (gaps.length > 0) {
    return { ok: false, rows: rows.length, gaps, firstBadSeq: gaps[0] ?? null, detail: `seq gaps at ${gaps.join(",")}` };
  }
  return { ok: true, rows: rows.length, gaps, firstBadSeq: null, detail: null };
}

/**
 * Reconcile one operation id after a crash / retry. The D1 design has
 * no `pending` state: an intent is committed (or rejected) inside the
 * batch or absent. Absent = nothing landed = safe to retry.
 * A `pending` row (writable only by the old local BEGIN IMMEDIATE code)
 * is reported, never silently repaired.
 */
export async function d1Reconcile(
  db: D1DatabaseLike,
  operationId: string,
): Promise<{
  state: "committed" | "rejected" | "absent" | "pending";
  auditSeq?: number;
  safeToRetry: boolean;
}> {
  const intent = await d1ReadIntent(db, operationId);
  if (!intent) return { state: "absent", safeToRetry: true };
  if (intent.state === "committed") {
    return { state: "committed", auditSeq: parseStoredResult(intent.resultJson).auditSeq, safeToRetry: false };
  }
  if (intent.state === "rejected") return { state: "rejected", safeToRetry: false };
  return { state: "pending", safeToRetry: false };
}
