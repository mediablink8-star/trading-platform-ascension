/**
 * Emergency audit outbox — Section 17 Task B (migration 0026).
 *
 * The durable local store for protective (Class 1) audit events that
 * could not be written to `audit_events` when they happened because
 * the audit authority was unavailable. This module owns ONLY the
 * enqueue side; reconciliation lives in execution.ts next to
 * `writeAuditEvent` (it must re-chain events into the audit log, and
 * importing execution.ts here would be circular).
 *
 * Design constraints, all load-bearing:
 * - The enqueue path must NEVER depend on the audit anchor store, the
 *   audit hash chain, or any external authority. If it did, the
 *   outbox would fail in exactly the outage it exists to survive.
 *   The only dependency is the database file itself: the outbox row
 *   is inserted under BEGIN IMMEDIATE and committed, so a process
 *   killed (SIGKILL) after the commit still leaves the event durable.
 * - `eventId` (`evt_<uuid>`) is the stable identity of the event. It
 *   is the idempotency key the independent audit authority
 *   deduplicates on (a resubmission after a lost acknowledgement
 *   returns the original receipt, never a second event) and it is
 *   embedded in the reconciled audit row's after_json, so a crash
 *   between the audit insert and the outbox status update cannot
 *   produce a duplicate audit row.
 * - `hash` is a tamper-evidence fingerprint of the payload
 *   (sha256 over prev_hash|event_id|actor|action|entity|entity_id|
 *   before_json|after_json). It is NOT the audit hash-chain hash:
 *   at reconciliation the event is re-chained into audit_events with
 *   a fresh seq and chain hash, and this fingerprint is preserved
 *   inside the reconciled event as emergency_outbox_hash.
 * - `prevHash` is the last known audit head hash at enqueue time
 *   ("" when the log is unreadable). Best-effort forensic context,
 *   not a chain link — the outbox is not itself a hash chain.
 * - Rows are NEVER deleted and payload columns are NEVER updated by
 *   application code. Only reconcileEmergencyOutbox touches the
 *   bookkeeping columns. No DELETE endpoint, no purge, no rewrite.
 */
import { randomUUID } from "node:crypto";
import { sql } from "drizzle-orm";
import type { Ctx } from "@hatch/space-sdk";
import * as schema from "./schema";
import { sha256Hex } from "./ledgerVerify";

type Db = ReturnType<Ctx["db"]>;

export type EmergencyEventPayload = {
  actor: string;
  action: string;
  entity: string;
  entityId: number | null;
  before: unknown;
  after: unknown;
};

/** Canonical payload hash. Exported so reconciliation (and tests) can
 * verify a stored row's fingerprint without re-deriving the formula. */
export function emergencyEventHash(prevHash: string, eventId: string, payload: EmergencyEventPayload): string {
  const beforeJson = payload.before === undefined ? "" : JSON.stringify(payload.before);
  const afterJson = payload.after === undefined ? "" : JSON.stringify(payload.after);
  return sha256Hex(
    `${prevHash}|${eventId}|${payload.actor}|${payload.action}|${payload.entity}|${payload.entityId ?? ""}|${beforeJson}|${afterJson}`,
  );
}

/**
 * Durably enqueue one protective audit event. Returns its stable
 * eventId. Throws ONLY when the database itself cannot accept the
 * row (in that case the caller must report loudly — the protective
 * mutation has already landed and its audit record is genuinely
 * lost, which is a Critical integrity discrepancy, not a silent gap).
 * Never touches the anchor store, the chain, or the network.
 */
export async function enqueueEmergencyEvent(db: Db, payload: EmergencyEventPayload): Promise<{ eventId: string; id: number }> {
  const eventId = `evt_${randomUUID()}`;
  const beforeJson = payload.before === undefined ? "" : JSON.stringify(payload.before);
  const afterJson = payload.after === undefined ? "" : JSON.stringify(payload.after);
  // Best-effort last-known head hash. A failure here (unreadable log)
  // degrades prevHash to "" — it must never fail the enqueue.
  let prevHash = "";
  try {
    const last = await db
      .select({ hash: schema.auditEvents.hash })
      .from(schema.auditEvents)
      .orderBy(sql`${schema.auditEvents.seq} DESC`)
      .limit(1);
    prevHash = last[0]?.hash ?? "";
  } catch {
    prevHash = "";
  }
  const hash = emergencyEventHash(prevHash, eventId, payload);
  try {
    await db.run(sql`PRAGMA busy_timeout = 5000`);
  } catch {
    /* best-effort only */
  }
  let began = false;
  try {
    await db.run(sql`BEGIN IMMEDIATE`);
    began = true;
    const inserted = await db
      .insert(schema.emergencyOutbox)
      .values({
        eventId,
        actor: payload.actor,
        action: payload.action,
        entity: payload.entity,
        entityId: payload.entityId,
        beforeJson,
        afterJson,
        prevHash,
        hash,
        status: "pending",
        createdAt: new Date(),
      })
      .returning({ id: schema.emergencyOutbox.id });
    if (!inserted[0]) throw new Error("enqueueEmergencyEvent: insert returned no row");
    await db.run(sql`COMMIT`);
    began = false;
    return { eventId, id: inserted[0].id };
  } catch (err) {
    if (began) {
      try {
        await db.run(sql`ROLLBACK`);
      } catch {
        /* no transaction open, or the connection is gone */
      }
    }
    throw err;
  }
}

/**
 * The independent audit authority, as seen by reconciliation. This is
 * an interface, not an implementation: no authority is deployed yet
 * (D-7, owner decision pending). The §16A simulated authority
 * (tests/section16-a-authority.ts) implements this contract over HTTP
 * and is what the Task B tests reconcile against. A deployed
 * authority must honour the same contract:
 * - `head()` returns the authority's current head hash (its own
 *   chain's head, used as the prevHash of the next submission so the
 *   authority can enforce continuity — no splicing, no reordering).
 * - `submit()` is idempotent on eventId: an exact resubmission
 *   returns the ORIGINAL receipt with duplicate:true and no new
 *   record; the same eventId with different content is a conflict
 *   (the original wins). The receipt is the authority's signature
 *   over the canonical record — independently verifiable against the
 *   authority's public key.
 * When no authority is configured, reconciliation is local-only:
 * the event is re-chained into audit_events and the receipt is the
 * local anchor hash — verifiable against the local anchor, NOT an
 * independent receipt. That gap is recorded as a residual (§17-B
 * deliverable): an independent receipt needs the D-7 authority.
 */
export type AuditAuthorityClient = {
  head(): Promise<{ hash: string; authoritySeq: number }>;
  submit(event: {
    eventId: string;
    /** The LOCAL audit seq the event received when it was re-chained
     * into audit_events (reconciliation inserts locally FIRST, so
     * this is always known — the authority requires it). */
    localSeq: number;
    actor: string;
    action: string;
    entity: string;
    entityId: number | null;
    beforeJson: string;
    afterJson: string;
    prevHash: string;
    hash: string;
    clientTs: string;
  }): Promise<{
    accepted: boolean;
    duplicate: boolean;
    authoritySeq: number;
    receipt: string;
    authorityTs: string;
  }>;
};
