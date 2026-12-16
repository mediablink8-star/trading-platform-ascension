/**
 * Section 25 — BLOCKED-handler closure + Meme kill-switch confirmation
 * (isolated implementation).
 *
 * Closes the four §24 BLOCKED handlers (L-S23-2): `setExecutionPermission`,
 * `resetPermissionPermit`, `reanchorAudit`, `recoverTruncatedAnchor`.
 * All four were check-then-act: `assertFreezeClearStandalone` ran in its
 * own short transaction, then the handler read preconditions and wrote
 * across awaits, so a freeze engaging in between was not caught by the
 * gate. The red team raced them 36 rounds with 0 proven slips — the
 * window was narrow, not closed.
 *
 * Closure shape (same pattern as the §24 migrated handlers, adapted to
 * what each handler actually writes):
 *
 * - The freeze decision runs INSIDE `MutationService.executeMutation`'s
 *   BEGIN IMMEDIATE transaction (`assertFreezeForMutation`), in the
 *   same transaction as the effect and the audit row. A concurrent
 *   freeze engage blocks on the write lock until the transaction
 *   commits or rolls back, so it cannot land between the decision and
 *   the effect.
 * - Every precondition the old handler checked outside the transaction
 *   is re-checked INSIDE it, over the same transaction's reads, by the
 *   raw-SQL helpers in this module (`verifyAuditChainRaw`,
 *   `verifyPermissionStateRaw`, `checkPermTriggersRaw`). The helpers
 *   read through the transaction client (`TxClient`), never through
 *   drizzle, so they see exactly the rows the transaction will act on.
 *   The drizzle pre-flight checks (`assertAuditWritable`) are kept at
 *   the handler layer as fail-fast only (same L-S19-1 split as every
 *   §24 migrated handler); the binding check is the in-transaction one.
 * - `setExecutionPermission` needs one service extension (see
 *   `mutation-service.ts`, `auditBeforeMutate`): migration 0024's
 *   `perm_g_ins`/`perm_g_upd` triggers verify the permission write
 *   against the LATEST `execution_permission_set` audit event, so the
 *   audit row must exist BEFORE the permission row changes. The
 *   service normally writes its audit row after `mutate`; for this
 *   handler it writes it first, in the same transaction. A rollback
 *   removes the audit row with the permission row — strictly better
 *   than the old compensating-event pair.
 * - `reanchorAudit` / `recoverTruncatedAnchor` write an anchor FILE,
 *   which no DB transaction can contain. The file write runs INSIDE
 *   the service transaction (between the in-transaction freeze check
 *   and COMMIT), so it is serialised against freeze transitions by
 *   the same write lock — the TOCTOU window is closed. The residual
 *   is crash-consistency, not interleaving, and it is bounded and
 *   named per handler in actions.ts: a crash after the file write
 *   but before COMMIT leaves an anchor file that still verifies
 *   against the (unchanged) DB head, with the re-anchor/recovery
 *   audit event missing; the handler re-verifies the store head AND
 *   the audit event after commit and refuses to report success when
 *   either is missing. A file write is never claimed as atomic with
 *   the DB; it is claimed as serialised with the freeze decision.
 *
 * Operation classification (by verified effect — see the §25 evidence
 * note for the per-direction table):
 * - setExecutionPermission: risk_increasing when enabling (an enable
 *   authorises fallback-provenance entries / optimizer applies);
 *   risk-reducing when disabling. The action shares one gate and one
 *   inventory class (`risk_increasing`, fail-closed) for both
 *   directions — a disabling-only split is future work (D-23-11).
 * - resetPermissionPermit: risk_increasing in effect (it re-enables
 *   the permission-change path); it changes no permission value
 *   itself. Administrative in form, enabling in effect — gated as
 *   risk_increasing.
 * - reanchorAudit: administrative in form (establishes the anchor)
 *   with a trust consequence (it blesses the log since the previous
 *   anchor); gated as risk_increasing, owner-only, frozen-refused.
 * - recoverTruncatedAnchor: administrative recovery that blesses
 *   every event since the lost head; gated as risk_increasing,
 *   owner-only, frozen-refused, confirm=true required.
 *
 * Audit-authority behaviour (explicit, not assumed): none of these
 * paths consults the A+B authority inside the transaction —
 * `assertFreezeForMutation` has no authority leg (R24-1, HIGH, owned
 * by the parallel §25 authority worker). An authority outage
 * therefore does NOT block these handlers: they enforce against the
 * local freeze ledger only, exactly like every other migrated
 * handler at b3646da. When the authority worker lands the
 * in-transaction leg, these handlers inherit it with no further
 * change (they route through the same `executeMutation` call). This
 * module does NOT touch `freeze.ts` authority-verifier internals or
 * `executeMutation`'s authority leg.
 *
 * Operation-id binding (F-R2-1, executeMutation half): the service's
 * dedupe now binds a committed/pending intent to its recorded action
 * (see mutation-service.ts). The handler-level helper here,
 * `checkOperationIntentReuse`, gives the same refusal before the
 * service call so the caller gets the conflict reason without
 * spending a service round-trip. The freeze-transition half of F-R2-1
 * (direction/scope binding in freeze.ts) is NOT in this module.
 *
 * Isolated repo only. Nothing in this file touches production.
 */
import { sha256Hex } from "./auditHash";
import { EXPECTED_TRIGGER_BODY_HASHES, hashTriggerSql } from "./ledgerVerify";
import type { RawClient, TxClient } from "./mutation-service";

export const PERMISSION_KEYS_S25 = ["rules_only", "apply_survivor"] as const;

/** First broken audit seq, or null. Raw-SQL twin of
 * `chainBreakSeq` in ledgerVerify.ts (same formula, same GENESIS
 * special case), reading through the transaction client so the check
 * runs inside the mutation transaction. */
export async function verifyAuditChainRaw(tx: TxClient): Promise<number | null> {
  const rows = (
    await tx.execute(
      "SELECT seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash FROM audit_events ORDER BY seq ASC",
    )
  ).rows as {
    seq: number;
    actor: string;
    action: string;
    entity: string;
    entity_id: number | null;
    before_json: string;
    after_json: string;
    prev_hash: string;
    hash: string;
  }[];
  let prev = "";
  for (const row of rows) {
    if (row.seq === 1 && row.prev_hash === "" && row.hash === "GENESIS") {
      prev = "GENESIS";
      continue;
    }
    const expected = sha256Hex(
      `${row.prev_hash}|${row.seq}|${row.actor}|${row.action}|${row.entity}|${row.entity_id ?? ""}|${row.before_json}|${row.after_json}`,
    );
    if (row.prev_hash !== prev || row.hash !== expected) return row.seq;
    prev = row.hash;
  }
  return null;
}

/** Current audit head (max seq + hash) through the transaction. */
export async function readAuditHeadRaw(tx: TxClient): Promise<{ seq: number; hash: string } | null> {
  const row = (
    await tx.execute("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")
  ).rows[0] as { seq: number; hash: string } | undefined;
  return row ? { seq: Number(row.seq), hash: String(row.hash) } : null;
}

export type PermissionStateRaw = {
  ok: boolean;
  mismatches: { key: string; field: string; stored: string | number; expected: string | number }[];
  permitAtRest: boolean;
  permitFlag: number;
  permitRows: number;
  chainBrokenSeq: number | null;
  expected: Record<string, number>;
  actual: Record<string, number>;
};

/** Raw-SQL twin of `verifyPermissionState` (permissionVerify.ts),
 * reading through the transaction client: replay every
 * `execution_permission_set` event from the 0017 seed baseline and
 * compare with the live rows, plus the permit-at-rest check and the
 * in-transaction chain check. */
export async function verifyPermissionStateRaw(tx: TxClient): Promise<PermissionStateRaw> {
  const mismatches: PermissionStateRaw["mismatches"] = [];
  const expected: Record<string, number> = { rules_only: 0, apply_survivor: 0 };
  const actual: Record<string, number> = {};
  const permRows = (
    await tx.execute("SELECT key, enabled FROM execution_permissions")
  ).rows as { key: string; enabled: number }[];
  for (const row of permRows) {
    if ((PERMISSION_KEYS_S25 as readonly string[]).includes(row.key)) {
      actual[row.key] = Number(row.enabled);
    } else {
      mismatches.push({ key: row.key, field: "unknown_key", stored: Number(row.enabled), expected: "no such permission key" });
    }
  }
  for (const key of PERMISSION_KEYS_S25) if (!(key in actual)) actual[key] = 0;
  const events = (
    await tx.execute(
      "SELECT after_json FROM audit_events WHERE action = 'execution_permission_set' ORDER BY seq ASC",
    )
  ).rows as { after_json: string }[];
  for (const event of events) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(event.after_json) as unknown;
    } catch {
      mismatches.push({ key: "audit_event", field: "unparsable_after_json", stored: event.after_json.slice(0, 80), expected: "valid execution_permission_set JSON" });
      continue;
    }
    const after = parsed as { key?: unknown; enabled?: unknown };
    if (typeof after.key !== "string" || !(PERMISSION_KEYS_S25 as readonly string[]).includes(after.key)) {
      mismatches.push({ key: String(after.key ?? "?"), field: "unknown_key_in_audit_event", stored: String(after.key ?? "?"), expected: "a known permission key" });
      continue;
    }
    if (after.enabled !== 0 && after.enabled !== 1) {
      mismatches.push({ key: after.key, field: "invalid_enabled_in_audit_event", stored: String(after.enabled), expected: "0 or 1" });
      continue;
    }
    expected[after.key] = after.enabled;
  }
  for (const key of PERMISSION_KEYS_S25) {
    if (actual[key] !== expected[key]) {
      mismatches.push({ key, field: "enabled", stored: actual[key] as number, expected: expected[key] as number });
    }
  }
  const permit = (
    await tx.execute("SELECT flag FROM permission_permit")
  ).rows as { flag: number }[];
  const permitAtRest = permit.length === 1 && Number(permit[0]?.flag) === 0;
  if (!permitAtRest) {
    mismatches.push({ key: "permission_permit", field: "flag", stored: permit[0] != null ? Number(permit[0].flag) : -1, expected: 0 });
  }
  const chainBrokenSeq = await verifyAuditChainRaw(tx);
  return {
    ok: mismatches.length === 0 && chainBrokenSeq === null,
    mismatches,
    permitAtRest,
    permitFlag: permit.length === 1 ? Number(permit[0]?.flag) : -1,
    permitRows: permit.length,
    chainBrokenSeq,
    expected,
    actual,
  };
}

/** In-transaction guard-trigger check for the permission family:
 * `perm_g_ins` / `perm_g_upd` / `perm_g_del` must all be present and
 * their stored bodies must hash to the canonical migration bodies
 * (same comparison as `checkTriggerInventory`, raw). A trigger dropped
 * or replaced between the handler pre-flight and the transaction is
 * caught here, before the permission write. */
export async function checkPermTriggersRaw(tx: TxClient): Promise<{ ok: boolean; missing: string[]; tampered: string[] }> {
  const want = ["perm_g_ins", "perm_g_upd", "perm_g_del"];
  const rows = (
    await tx.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND name IN ('perm_g_ins','perm_g_upd','perm_g_del')")
  ).rows as { name: string; sql: string | null }[];
  const byName = new Map(rows.map((r) => [r.name, r.sql]));
  const missing = want.filter((n) => !byName.has(n));
  const tampered: string[] = [];
  for (const name of want) {
    if (!byName.has(name)) continue;
    const sqlText = byName.get(name);
    const wantHash = EXPECTED_TRIGGER_BODY_HASHES[name];
    if (sqlText == null || wantHash === undefined || hashTriggerSql(sqlText) !== wantHash) tampered.push(name);
  }
  return { ok: missing.length === 0 && tampered.length === 0, missing, tampered };
}

/** Latest `execution_permission_set` event age (ms) through the
 * transaction, or null when no such event exists. The stuck-permit
 * heal refuses while the latest permission change is younger than
 * the in-flight window — a change may still be between its permit
 * +1 and its finally −1. */
export async function latestPermissionEventAgeMs(tx: TxClient, nowMs: number): Promise<number | null> {
  const row = (
    await tx.execute(
      "SELECT created_at FROM audit_events WHERE action = 'execution_permission_set' ORDER BY seq DESC LIMIT 1",
    )
  ).rows[0] as { created_at: number } | undefined;
  if (!row) return null;
  return nowMs - Number(row.created_at);
}

export type PriorIntent = { state: string; action: string; resultJson: string | null; payloadJson: string | null };

/** Read a prior intent for this operationId (any handler). */
export async function findOperationIntent(client: RawClient, operationId: string): Promise<PriorIntent | null> {
  const row = (
    await client.execute({
      sql: "SELECT state, action, result_json, payload_json FROM operation_intents WHERE operation_id = ?",
      args: [operationId],
    })
  ).rows[0] as { state: string; action: string; result_json: string | null; payload_json: string | null } | undefined;
  return row ? { state: row.state, action: row.action, resultJson: row.result_json, payloadJson: row.payload_json } : null;
}

/**
 * Refuse a replayed operationId used for a different action, or
 * return the stored result for a same-action committed intent.
 * Returns null when there is no prior intent. Throws on conflict or
 * on a prior rejection (a rejected operationId is never retried under
 * the same id — generate a fresh one). Never writes.
 *
 * This is the handler-level half of the F-R2-1 binding: the service
 * enforces the same rule inside its dedupe branch, so a concurrent
 * same-id/different-action pair that both pass this pre-check is
 * still refused by the service. The pre-check exists so the common
 * sequential case gets the conflict reason without a service
 * round-trip.
 */
export function checkOperationIntentReuse(
  prior: PriorIntent | null,
  operationId: string,
  action: string,
): { replayed: boolean; result: Record<string, unknown> } | null {
  if (!prior) return null;
  if (prior.action !== action) {
    throw new Error(
      `conflicting_operation: operationId ${operationId} was already used for a different action (${prior.action}); an operationId identifies exactly one action. Generate a fresh operationId and confirm again.`,
    );
  }
  if (prior.state === "committed") {
    let stored: Record<string, unknown> = {};
    try {
      stored = prior.resultJson ? (JSON.parse(prior.resultJson) as Record<string, unknown>) : {};
    } catch {
      stored = {};
    }
    return { replayed: true, result: stored };
  }
  if (prior.state === "rejected") {
    let stored: Record<string, unknown> = {};
    try {
      stored = prior.resultJson ? (JSON.parse(prior.resultJson) as Record<string, unknown>) : {};
    } catch {
      stored = {};
    }
    throw new Error(
      `conflicting_operation: operationId ${operationId} was already used and rejected (${typeof stored.reason === "string" ? stored.reason : "previously rejected"}). Generate a fresh operationId and confirm again.`,
    );
  }
  throw new Error(
    `conflicting_operation: operationId ${operationId} is already in use (state ${prior.state}). Generate a fresh operationId and confirm again.`,
  );
}
