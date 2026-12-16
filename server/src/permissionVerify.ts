/**
 * Permission-state verification — Remediation Section 12, task 12A-35.
 *
 * This module is DETECTION for the cases migration 0024's triggers cannot
 * prevent, and it says so. What the database can prevent is enforced by
 * 0024's guard triggers (perm_g_ins / perm_g_upd require the permission
 * permit AND a matching `execution_permission_set` audit event;
 * perm_g_del rejects deletes; CHECKs bound the key vocabulary and
 * enabled to 0/1). What it cannot prevent — a DB writer DROPping a guard
 * trigger and then writing, or forging a hash-correct audit event to
 * accompany a flip — this module DETECTS, to the extent any in-DB check
 * can:
 *
 * - Audit replay: `verifyPermissionState` replays every
 *   `execution_permission_set` audit event from the 0017 seed baseline
 *   (rules_only disabled, apply_survivor absent = disabled) and compares
 *   the expected enabled value per key with the actual
 *   `execution_permissions` row. A flip with no authorising event (the
 *   12A-35 finding as stated, or a permit-only forgery, or a
 *   dropped-trigger flip) shows up here as a mismatch on the next health
 *   read — even though the trigger that should have rejected it is gone.
 * - Audit hash chain: the replay is only trustworthy if the chain is
 *   intact, so the same call runs `verifyAuditChain` and reports the
 *   first broken seq. A forged audit event with a WRONG hash is caught
 *   here (the trigger cannot check hashes — SQLite has no SHA-256).
 * - Permit at rest: the permission_permit flag must be 0. A flag left
 *   at 1 means a permission write was interrupted mid-flight (or the
 *   permit was flipped and the write never happened); either way the
 *   next health read flags it.
 *
 * RESIDUAL (honest, not downgraded — see also the 0024 migration
 * header): a DB writer who flips the permit AND forges a HASH-CORRECT
 * audit event AND flips the permission produces a state this module
 * reports as ok — the replay agrees and the chain verifies. That
 * forgery is detectable ONLY by human review of the audit trail (an
 * `execution_permission_set` event whose actor / reason no owner
 * recognises). The trusted boundary is the DB file itself and the
 * process that holds it; full prevention needs an authority outside
 * this database (D1 with separate credentials, or an external
 * append-only anchor store) — an owner/platform decision.
 *
 * COST NOTE: the chain check is O(audit rows) per call — the same order
 * as the ledger recompute getHealth already runs per read
 * (verifyLedgerConsistency). The audit log is never pruned, so on a
 * long-lived database this grows; a future optimisation is segment
 * verification from the anchored head (bounded scan) instead of the
 * full chain. Not implemented here — correctness of the authority check
 * comes first.
 */
import { sql } from "drizzle-orm";
import type { Ctx } from "@hatch/space-sdk";
import * as schema from "./schema";
import { verifyAuditChain, writeAuditEvent } from "./execution";

type Db = ReturnType<Ctx["db"]>;

/** The only permission keys that may exist. Adding one requires a
 * migration (0024 CHECK) — deliberate, for a security-critical
 * vocabulary. */
export const PERMISSION_KEYS = ["rules_only", "apply_survivor"] as const;
export type PermissionKey = (typeof PERMISSION_KEYS)[number];

/** Genesis state seeded by migration 0017: rules_only disabled;
 * apply_survivor has no row (absent = disabled — both gates fail
 * closed on a missing row). */
export const PERMISSION_SEED_STATE: Record<PermissionKey, number> = {
  rules_only: 0,
  apply_survivor: 0,
};

export type PermissionMismatch = {
  key: string;
  field: string;
  stored: string | number;
  expected: string | number;
};

export type PermissionState = {
  ok: boolean;
  mismatches: PermissionMismatch[];
  /** permission_permit flag is 0 at rest (exactly one row). */
  permitAtRest: boolean;
  /** First broken audit seq, or null when the chain verifies. */
  chainBrokenSeq: number | null;
  /** Expected enabled per key, from the audit replay. */
  expected: Record<string, number>;
  /** Actual effective enabled per key (missing row = 0 = disabled). */
  actual: Record<string, number>;
};

/** Replay the permission-change audit events and compare with the live
 * table. Returns ok=false with a mismatch list when the stored state is
 * not the state the audit trail authorises. */
export async function verifyPermissionState(db: Db): Promise<PermissionState> {
  const mismatches: PermissionMismatch[] = [];
  const expected: Record<string, number> = { ...PERMISSION_SEED_STATE };
  const actual: Record<string, number> = {};

  const rows = await db.select().from(schema.executionPermissions);
  for (const row of rows) {
    if ((PERMISSION_KEYS as readonly string[]).includes(row.key)) {
      actual[row.key] = row.enabled;
    } else {
      // A row with an unknown key cannot be created under 0024 (CHECK +
      // trigger), so one present here predates the guards or the guards
      // were dropped — flag it either way.
      mismatches.push({ key: row.key, field: "unknown_key", stored: row.enabled, expected: "no such permission key" });
    }
  }
  for (const key of PERMISSION_KEYS) {
    if (!(key in actual)) actual[key] = 0; // missing row = disabled (fail-closed)
  }

  // Replay: latest execution_permission_set event per key wins. An event
  // with an unknown key or a non-0/1 enabled value cannot authorise a
  // state change — flag it and ignore it.
  const events = await db
    .select({ afterJson: schema.auditEvents.afterJson })
    .from(schema.auditEvents)
    .where(sql`${schema.auditEvents.action} = 'execution_permission_set'`)
    .orderBy(schema.auditEvents.seq);
  for (const event of events) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(event.afterJson) as unknown;
    } catch {
      mismatches.push({ key: "audit_event", field: "unparsable_after_json", stored: event.afterJson.slice(0, 80), expected: "valid execution_permission_set JSON" });
      continue;
    }
    const after = parsed as { key?: unknown; enabled?: unknown };
    if (typeof after.key !== "string" || !(PERMISSION_KEYS as readonly string[]).includes(after.key)) {
      mismatches.push({ key: String(after.key ?? "?"), field: "unknown_key_in_audit_event", stored: String(after.key ?? "?"), expected: "a known permission key" });
      continue;
    }
    if (after.enabled !== 0 && after.enabled !== 1) {
      mismatches.push({ key: after.key, field: "invalid_enabled_in_audit_event", stored: String(after.enabled), expected: "0 or 1" });
      continue;
    }
    expected[after.key] = after.enabled;
  }

  for (const key of PERMISSION_KEYS) {
    if (actual[key] !== expected[key]) {
      mismatches.push({ key, field: "enabled", stored: actual[key] as number, expected: expected[key] as number });
    }
  }

  const permitRows = await db.select().from(schema.permissionPermit);
  const permitAtRest = permitRows.length === 1 && permitRows[0]?.flag === 0;
  if (!permitAtRest) {
    mismatches.push({ key: "permission_permit", field: "flag", stored: permitRows[0]?.flag ?? -1, expected: 0 });
  }

  // The replay is only trustworthy if the chain is intact: a forged
  // audit event with a wrong hash would otherwise "authorise" a flip.
  const chainBrokenSeq = await verifyAuditChain(db);

  return {
    ok: mismatches.length === 0 && chainBrokenSeq === null,
    mismatches,
    permitAtRest,
    chainBrokenSeq,
    expected,
    actual,
  };
}

/* ---------------- Stuck-permit recovery (§15 T3, R-14-06) ----------------
 * The permit is a refcount: every legitimate `setExecutionPermission`
 * nets to zero, so a permit stuck at 1 (a crash between the +1 and the
 * finally −1, or a permit flip whose write never happened) stays at 1
 * forever — flagged on every health read, never cleared. It is not
 * exploitable alone (a flip still needs a matching audit event), but
 * it is the only missing barrier once a forged audit event exists.
 *
 * `healStuckPermissionPermit` is the SAFE self-heal, usable only by the
 * explicit owner-only `resetPermissionPermit` action (never automatic,
 * never at startup — an automatic heal could race a legitimate
 * in-flight permission change and break its trigger check):
 *   - Refuses unless the permit is actually stuck (flag !== 0 or the
 *     row is missing/duplicated).
 *   - Refuses unless the audit replay AGREES with the live permission
 *     rows and the chain is intact. A stuck permit PLUS a replay
 *     mismatch is evidence of tampering, not of a crash — healing it
 *     would bless a forged state, so the owner must investigate
 *     instead (the mismatch stays flagged by getHealth).
 *   - Refuses when the latest `execution_permission_set` event is
 *     younger than `minEventAgeMs` (default 60s): a permission change
 *     may still be in flight, and its finally has not run yet.
 *   - Otherwise writes the `permission_permit_reset` audit event
 *     FIRST (audit-first) and then resets the flag to 0. If the flag
 *     update fails after the audit event, a compensating
 *     `permission_permit_reset_failed` event is written (best effort)
 *     and the error propagates — the permit stays stuck and flagged.
 * Returns {ok:false, reason} on any refusal; callers must surface the
 * reason, never heal silently. */
export type PermitHealResult =
  | { ok: true; flagBefore: number; replayAgrees: true }
  | { ok: false; reason: string };

export async function healStuckPermissionPermit(
  db: Db,
  actor: string,
  reason: string,
  opts: { minEventAgeMs?: number; nowMs?: number } = {},
): Promise<PermitHealResult> {
  const minEventAgeMs = opts.minEventAgeMs ?? 60_000;
  const nowMs = opts.nowMs ?? Date.now();
  const state = await verifyPermissionState(db);
  if (state.permitAtRest) {
    return { ok: false, reason: "permission permit is already at rest (flag 0) — nothing to heal" };
  }
  const nonPermitMismatches = state.mismatches.filter((m) => m.key !== "permission_permit");
  if (nonPermitMismatches.length > 0) {
    return {
      ok: false,
      reason: `refusing to heal a stuck permit while the audit replay disagrees with the live permission rows (${nonPermitMismatches.map((m) => `${m.key}.${m.field} stored=${m.stored} expected=${m.expected}`).join("; ")}) — investigate the mismatch first; healing would bless a possibly forged state`,
    };
  }
  if (state.chainBrokenSeq !== null) {
    return { ok: false, reason: `refusing to heal a stuck permit while the audit hash chain is broken at seq ${state.chainBrokenSeq}` };
  }
  const permitRows = await db.select().from(schema.permissionPermit);
  const flagBefore = permitRows.length === 1 ? (permitRows[0]?.flag ?? -1) : -1;
  // In-flight guard: the latest permission-change event must be old
  // enough that no legitimate setExecutionPermission can still be
  // between its permit +1 and its finally −1.
  const latest = await db
    .select({ createdAt: schema.auditEvents.createdAt })
    .from(schema.auditEvents)
    .where(sql`${schema.auditEvents.action} = 'execution_permission_set'`)
    .orderBy(sql`${schema.auditEvents.seq} DESC`)
    .limit(1);
  if (latest[0]) {
    const ageMs = nowMs - latest[0].createdAt.getTime();
    if (ageMs < minEventAgeMs) {
      return { ok: false, reason: `refusing to heal a stuck permit: the latest execution_permission_set event is only ${Math.max(0, Math.round(ageMs / 1000))}s old — a permission change may still be in flight; retry after ${Math.ceil(minEventAgeMs / 1000)}s` };
    }
  }
  if (permitRows.length !== 1) {
    return { ok: false, reason: `refusing to heal: permission_permit has ${permitRows.length} rows (expected exactly 1) — repair the table by hand, do not guess which row is authoritative` };
  }
  await writeAuditEvent(db, actor, "permission_permit_reset", "permission_permit", null, { flag: flagBefore }, { flag: 0, reason });
  try {
    await db.update(schema.permissionPermit).set({ flag: 0 });
  } catch (e) {
    try {
      await writeAuditEvent(db, actor, "permission_permit_reset_failed", "permission_permit", null, { flag: flagBefore }, { flag: flagBefore, reason: `${reason} (heal failed — permit still stuck)` });
    } catch {
      /* compensating write failed too: the stuck permit stays flagged by getHealth */
    }
    throw e;
  }
  return { ok: true, flagBefore, replayAgrees: true };
}
