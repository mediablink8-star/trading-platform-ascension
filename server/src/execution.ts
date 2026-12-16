/**
 * Shared execution + settlement + audit core — Remediation T-02/T-03/T-04.
 *
 * This module is the ONLY production path that inserts a position or settles
 * one. Every caller (Forex council, Forex solo, Forex manual, Meme council
 * `deliberate()`, Meme manual, Meme launches) must go through `executeEntry`
 * / `settlePosition` / `settleMemePosition`. Direct `db.insert(positions)` /
 * `db.insert(memePositions)` calls are forbidden elsewhere in actions.ts.
 *
 * Invariants (Rev 2.2 + C-1..C-8):
 * - I-1 One decision_id produces at most one position (partial UNIQUE).
 * - I-2 Replaying an idempotency key returns the original result.
 * - I-3 Exposure checks + position insertion are atomic: the database
 *   CHECK on exposure_ledger (maintained ONLY by position triggers, F-01/A2)
 *   is the enforcement; the app pre-check is advisory only.
 * - I-4 A closed asset is tradeable again by a NEW decision (E3).
 * - I-5 Settlement is conditional on exactly one open->closed transition
 *   carrying a unique settlement_id (C-8.2); zero-row closes change
 *   nothing; replays return the original result, never double-credit.
 * - I-6 Lessons are keyed UNIQUE(decision_id, agent_id) (C-8.5); manual
 *   positions (decision_id NULL) never produce lessons.
 * - I-7 Audit events are append-only, hash-chained, actor-attributed.
 *
 * The SDK exposes `ctx.db.batch()` and NO `transaction()` (server-contract).
 * Multi-statement write sets therefore use `batch()`; conditional effects
 * are expressed as guarded SQL (EXISTS / NOT EXISTS) inside the batch so a
 * zero-row guarded transition produces zero side effects.
 */
import { randomUUID } from "node:crypto";
import { and, desc, eq, inArray, sql } from "drizzle-orm";
import type { Ctx } from "@hatch/space-sdk";
import * as schema from "./schema";
import { enqueueEmergencyEvent, type AuditAuthorityClient } from "./emergencyOutbox";
import { AnchorVerificationError, FileAuditAnchorStore, readAuditHead, verifyAnchorStatus, advanceAuditAnchor, getAuditAnchorGate, setAuditAnchorGate } from "./auditAnchor";
// Re-exported so existing importers (actions.ts, tests) keep working.
export { advanceAuditAnchor, setAuditAnchorGate };
import { getSecurityConfig, SecurityConfigError } from "./securityMode";
import { assertFreshQuote, type QuoteProvenance } from "./marketdata";
import { evaluateTrip, deriveBlocking, validateResetRequest, type ResetRequest, type TripRow } from "./breaker";
import { type Provenance } from "./provenance";
import { callerProof } from "./auth";
import { instrumentFor, pnlForInstrument } from "./instruments";
// §24-AB: the authority hook (installed only in strict mode by
// registerFreezeAuthorityVerifier) lets the entry gate verify the
// freeze state against the independent A+B authority — the R6-2
// closure. Without a registered verifier the gate is local-only
// (unchanged §23 behaviour).
import { validateFreezeRows, replayFreezeLedger, decisionScopes, getFreezeAuthorityVerifyHook, getFreezeAuthorityNetworkVerifyHook, assertFreezeForMutation, type FreezeLedgerTransition } from "./freeze";
import { consumeCallerProof, verifyCallerProof, type CallerProofInput } from "./callerProof";
// §24: executeEntry is routed through MutationService.executeMutation —
// the freeze decision, the insertion-boundary re-checks, the position
// insert and the execution-request commit are one BEGIN IMMEDIATE
// transaction. mutation-service.ts imports only freeze.ts (leaf), so
// this import creates no cycle.
import { executeMutation, type RawClient, type TxClient } from "./mutation-service";
// Task 3: the Critical-integrity gate (verifyFullIntegrity) and the audit
// chain live in ledgerVerify.ts; re-exported here so existing import
// sites (actions.ts, tests) keep working unchanged.
import {
  verifyFullIntegrity,
  verifyAuditChain,
  checkTriggerInventory,
  checkIndexInventory,
  sha256Hex,
  type AuditAnchorStore,
} from "./ledgerVerify";
export { verifyAuditChain, sha256Hex };

type Db = ReturnType<Ctx["db"]>;

/* ---------------- Critical-integrity gate (Task 3) ----------------
 * When any Critical integrity discrepancy stands (see
 * verifyFullIntegrity in ledgerVerify.ts), executeEntry refuses NEW
 * entries, fail-closed. The anchor store is registered by actions.ts
 * (it owns the module-level store getHealth advances); until it is
 * registered the gate runs the DB-only checks and the anchor part is
 * "not-checked". The gate is read-only and never repairs anything.
 * Replays of an already-committed idempotency key return the original
 * result BEFORE the gate runs (a replay creates no new entry); every
 * fresh entry attempt passes the gate. Settlement is never gated —
 * closing a position reduces exposure. */
let integrityAnchorStore: AuditAnchorStore | null = null;

export function setIntegrityAnchorStore(store: AuditAnchorStore | null): void {
  integrityAnchorStore = store;
}

export async function checkEntryIntegrityGate(db: Db, server?: "forex" | "meme"): Promise<{ blocked: boolean; reasons: string[] }> {
  try {
    const report = await verifyFullIntegrity(db, integrityAnchorStore ? { anchorStore: integrityAnchorStore } : {});
    if (report.ok) return { blocked: false, reasons: [] };
    // §15 Task 4 — server-scoped (fixed 2026-12-09 after the 11c
    // regression): an entry is blocked only by Critical discrepancies
    // for ITS server, or by "shared" ones (the audit log, ledgers,
    // triggers and indexes are shared across servers, so a shared
    // Critical blocks both). The two servers are separate books with
    // separate accounts — a missing MEME account row must not block
    // FOREX entries, and vice versa. Before this fix the gate blocked
    // on ANY Critical, so escalating account-row-missing to Critical
    // (also §15 T4) made every forex-only fixture — which never seeds
    // a meme account row — fail every forex entry (11c F01/F10 broke
    // outright). The report itself is unchanged: getHealth still shows
    // every discrepancy on both servers; only the ENTRY GATE filters
    // by server. Callers that pass no server keep the old behaviour
    // (any Critical blocks) — fail-closed by default.
    const relevant = report.discrepancies.filter(
      (d) => d.severity === "critical" && (server == null || d.server === server || d.server === "shared"),
    );
    if (relevant.length === 0) return { blocked: false, reasons: [] };
    return {
      blocked: true,
      reasons: relevant.map((d) => `${d.code} — ${d.detail}`),
    };
  } catch (err) {
    // A self-check that throws cannot prove the book intact: refuse.
    return { blocked: true, reasons: [`integrity self-check failed: ${err instanceof Error ? err.message : String(err)}`] };
  }
}

/**
 * §24-AB — authority leg of the entry gate. Runs AFTER the local
 * integrity gate passes: a fully consistent local forgery (R6-2)
 * passes verifyFullIntegrity, so the local pass is not sufficient.
 * When a strict verifier is registered, the freeze state must also
 * verify against the independent authority (signed receipts + signed
 * head + state/ledger cross-check); any problem blocks the entry.
 * When no verifier is registered this is a no-op (authority not
 * deployed — unchanged §23 behaviour). A verification failure itself
 * blocks (fail-closed): an authority that cannot be reached cannot
 * vouch for the state.
 */
export async function checkEntryAuthorityGate(db: Db, server?: "forex" | "meme"): Promise<{ blocked: boolean; reasons: string[] }> {
  // §25 R24-1: this gate runs OUTSIDE any transaction (a pre-flight
  // before executeEntry's own BEGIN IMMEDIATE), so it uses the
  // NETWORK verifier when one is registered — the full authority
  // check (signed receipts + signed head + state/ledger cross-check
  // + checkpoint agreement). The LOCAL hook (in-transaction, receipt
  // + checkpoint only) is the fallback when no network verifier is
  // armed; the in-transaction assertFreezeForMutation leg inside
  // executeEntry runs either way, so the entry is never gated on
  // this pre-flight alone.
  const hook = getFreezeAuthorityNetworkVerifyHook() ?? getFreezeAuthorityVerifyHook();
  if (!hook) return { blocked: false, reasons: [] };
  const raw = (db as unknown as { $client?: { execute: (sql: string | { sql: string; args?: unknown[] }) => Promise<{ rows: unknown[]; rowsAffected: number }> } }).$client;
  if (!raw || typeof raw.execute !== "function") {
    return { blocked: true, reasons: ["freeze authority verification unavailable: no raw libsql client on this database connection"] };
  }
  try {
    const problems = await hook(raw as never, server ?? "global");
    if (problems.length === 0) return { blocked: false, reasons: [] };
    return { blocked: true, reasons: problems.map((p) => `freeze_state_unverified_by_authority — ${p}`) };
  } catch (err) {
    return { blocked: true, reasons: [`freeze authority verification failed: ${err instanceof Error ? err.message : String(err)}`] };
  }
}

/* ---------------- Audit (T-02) ---------------- */

/** Production-security gate (Section 14 Task 2). The single choke
 * point for every protected operation in production mode. No-op when
 * the mode is off; in production mode it requires ALL of:
 * - a persistent anchor store is configured (an in-memory anchor is
 *   NEVER accepted as production protection — it survives no restart
 *   and proves the mechanism only);
 * - the store is readable and the anchor verifies (corrupt /
 *   unavailable / tampered store → fail-closed);
 * - an anchor has actually been established — the bootstrap window is
 *   CLOSED in production mode ("no-anchor" blocks; the owner must run
 *   the explicit owner-only reanchorAudit first);
 * - the store is appendable right now (writability probe — a
 *   readable-but-read-only store would let entries through while the
 *   anchor can never advance);
 * - the full audit hash chain is intact.
 * An invalid TRADING_SECURITY_MODE value also throws (fail-closed).
 * Throws AnchorVerificationError (or SecurityConfigError for a bad
 * mode value); returns void when the operation may proceed. */
export async function assertProductionGate(db: Db): Promise<void> {
  const cfg = getSecurityConfig();
  if (cfg.mode === "off") return;
  if (cfg.mode === "invalid") {
    throw new SecurityConfigError(
      `invalid production security configuration: ${cfg.invalidReason} — protected operations are blocked until TRADING_SECURITY_MODE is set to "production" or "off"`,
    );
  }
  const store = cfg.anchor.store;
  if (!store.persistent) {
    throw new AnchorVerificationError(
      "production security mode requires a persistent audit anchor: AUDIT_ANCHOR_PATH is unset or empty — protected operations are blocked until a persistent anchor path is configured and the owner runs reanchorAudit",
    );
  }
  const status = await verifyAnchorStatus(db, store);
  if (status.status === "store-unavailable") {
    throw new AnchorVerificationError(
      `audit anchor store unavailable: ${status.detail} — refusing protected operations (fail-closed)`,
    );
  }
  if (status.status === "failed") {
    throw new AnchorVerificationError(
      `audit anchor verification failed: ${status.detail} — refusing protected operations (fail-closed)`,
    );
  }
  if (status.status === "no-anchor") {
    throw new AnchorVerificationError(
      `no audit anchor established under production security mode (audit log has ${status.currentSeq} event(s)) — protected operations are blocked until the owner runs reanchorAudit; the bootstrap window is closed in production mode`,
    );
  }
  try {
    store.probeWritable?.();
  } catch (e) {
    throw new AnchorVerificationError(
      `audit anchor store is not writable: ${e instanceof Error ? e.message : String(e)} — refusing protected operations (fail-closed)`,
    );
  }
  const brokenAt = await verifyAuditChain(db);
  if (brokenAt !== null) {
    throw new AnchorVerificationError(
      `audit hash chain broken at seq ${brokenAt} — refusing protected operations (fail-closed)`,
    );
  }
}

/* ---------------- Startup anchor verification (Section 14 Task 2) ------
 * An entry-capable worker (tickEngine / tickMeme) must not start before
 * the anchor is verified. `assertStartupAnchorVerified` is the first
 * statement after caller authorisation in both tick handlers. It runs
 * the full production gate once per process and latches on success; a
 * failed verification never latches, so the next tick retries (and
 * still cannot trade). In off mode it is a no-op. The latch is about
 * worker START only — per-entry gates still re-verify every entry, so
 * an anchor that breaks mid-run is caught at the next entry even
 * after the latch is set. Tests reset the latch with
 * `resetStartupAnchorVerification`. */
let startupAnchorVerified = false;

export function isStartupAnchorVerified(): boolean {
  return startupAnchorVerified;
}

export function resetStartupAnchorVerification(): void {
  startupAnchorVerified = false;
}

export async function assertStartupAnchorVerified(db: Db): Promise<void> {
  if (startupAnchorVerified) return;
  await assertProductionGate(db);
  startupAnchorVerified = true;
}

/* The audit-anchor gate store (`auditAnchorGateStore` /
 * `setAuditAnchorGate` / `getAuditAnchorGate`) and the anchor advance
 * (`advanceAuditAnchor`) live in auditAnchor.ts since §24 (moved so
 * MutationService can advance the anchor without an import cycle);
 * they are re-exported below for existing importers. */

export async function assertAuditAnchorHealthy(db: Db, opts: { requireChainIntact?: boolean } = {}): Promise<void> {
  // Section 14 Task 2: in production (or invalid) mode the production
  // gate replaces the legacy armed-store check — it is strictly
  // stronger (it also requires a persistent store and an established
  // anchor, closing the bootstrap window).
  if (getSecurityConfig().mode !== "off") {
    await assertProductionGate(db);
    return;
  }
  const store = getAuditAnchorGate();
  if (!store || !store.persistent) return; // no persistent anchor: gate open (documented above).
  const status = await verifyAnchorStatus(db, store);
  if (status.status === "store-unavailable") {
    throw new AnchorVerificationError(
      `audit anchor store unavailable: ${status.detail} — refusing to append audit entries (fail-closed)`,
    );
  }
  if (status.status === "failed") {
    throw new AnchorVerificationError(
      `audit anchor verification failed: ${status.detail} — refusing to append audit entries (fail-closed)`,
    );
  }
  // "no-anchor": bootstrap window — allowed (see above). "ok": continue.
  // The chain check is skipped when the caller only needs writability
  // (settlement — see assertAuditWritable's requireChainIntact option).
  if (opts.requireChainIntact === false) return;
  const brokenAt = await verifyAuditChain(db);
  if (brokenAt !== null) {
    throw new AnchorVerificationError(
      `audit hash chain broken at seq ${brokenAt} — refusing to append audit entries (fail-closed)`,
    );
  }
}

/* ---------------- Pre-mutation audit gate (Section 15 Task 3, R-1/R-2/R-3) --
 * The §14 T2 residual: owner actions mutate FIRST and audit SECOND, so
 * when the audit write throws the mutation has already landed with no
 * audit row (proven B-02: setKillSwitch flipped with 0 audit rows).
 * The SDK exposes `batch()` and NO `transaction()`, so a true atomic
 * mutate+audit is impossible. This gate is the strongest fail-closed
 * approximation, and every owner mutation action must call it BEFORE
 * its first mutation (after authorisation):
 *   1. `assertAuditAnchorHealthy` — the same fail-closed check
 *      `writeAuditEvent` runs first (production gate / armed-store
 *      gate + chain). Catches a corrupt/unavailable anchor store, a
 *      broken chain, production no-anchor, and an invalid mode.
 *   2. Full chain re-check (belt and braces — same order as the
 *      per-write check; cheap at this platform's volume). Skipped when
 *      the caller passes `{ requireChainIntact: false }` (settlement
 *      only — see below).
 *   2b. Guard-trigger + unique-index inventory (Section 16 Task D):
 *      every expected trigger must be present AND its stored body must
 *      hash to the migration-file body, and every expected unique index
 *      must be present. Before this step the gate checked only anchor
 *      health, chain intactness and writability — a dropped guard
 *      trigger (or a same-name permissive replacement, or a dropped
 *      unique index) passed the gate, and the owner action then
 *      mutated first and was audited second with its protection gone.
 *      The entry path already had this coverage via
 *      checkEntryIntegrityGate (verifyFullIntegrity); the ~30
 *      owner-action call sites did not. Skipped together with (2) when
 *      the caller passes `{ requireChainIntact: false }` — settlement
 *      only, by the documented TR-04/GB design decision: closing a
 *      position reduces exposure, so settlement must still succeed
 *      while a trigger is missing (the broken inventory stays flagged
 *      by verification, and fresh entries stay blocked).
 *   3. A writability PROBE of the exact statement `writeAuditEvent`
 *      will run: allocate the next seq, hash-chain a probe row and
 *      INSERT it inside `BEGIN IMMEDIATE`, then `ROLLBACK`. The probe
 *      row never commits (seq is not consumed, the chain is unchanged,
 *      the anchor is untouched), but the probe exercises the real
 *      insert path — including any trigger that would make the audit
 *      insert fail — and proves the database currently accepts a write
 *      transaction. A read-only / locked database fails here.
 * Residual (honest, not closable without SDK transactions): a failure
 * that arises BETWEEN this gate and the real audit write — a crash in
 * the window, a concurrent writer corrupting the store mid-action, or
 * a trigger installed after the probe — still leaves a mutation whose
 * audit write threw. The gate shrinks that window from "every audit
 * outage" to "a failure arising mid-action only". Actions whose audit
 * content is fully known before the mutation ALSO write the audit
 * event FIRST (audit-first + compensating event on mutation failure,
 * the setExecutionPermission pattern), which closes even that window
 * for the audit-write-failure case at the price of a crash-window
 * audit row for a change that never landed (documented per action).
 * D1 NOTE: D1 rejects explicit BEGIN/SAVEPOINT, so on D1 the probe
 * cannot run — a BEGIN failure whose ROOT cause names D1 / unsupported
 * transactions is treated as "probe unavailable, gate rests on (1)+(2)"
 * rather than a block. The carve-out applies ONLY to the BEGIN step:
 * an INSERT/SELECT failure inside the probe is ALWAYS a block, never
 * a carve-out. (Adversarial finding, §15 T3: the original carve-out
 * tested the whole rendered drizzle error message against
 * /transaction|BEGIN|SAVEPOINT|D1/i, and that regex matched the
 * substring "d1" inside the random hex probe hash — a sabotaged audit
 * INSERT was misclassified as "probe unavailable on D1" and the gate
 * PASSED. The regex is gone; step-scoped detection replaces it.)
 * Local libsql runs the full probe. D1 behaviour is UNVERIFIED (as is
 * the whole audit path, which already uses BEGIN IMMEDIATE for seq
 * allocation); the probe adds no new D1 incompatibility class. */
export class AuditWriteUnavailableError extends Error {}

export async function assertAuditWritable(db: Db, opts: { requireChainIntact?: boolean } = {}): Promise<void> {
  // (1) Anchor health — but only the writability-relevant part when
  // the caller passes requireChainIntact: false (settlement): a broken
  // chain does not make the audit write fail, and settlement closes
  // are never integrity-gated (GB matrix — closing reduces exposure),
  // so the chain check is the entry/owner-action path's job, not the
  // settlement gate's. A corrupt/unreadable anchor store or a failed
  // anchor verification still blocks, because writeAuditEvent itself
  // would throw on those and the settlement would half-commit.
  await assertAuditAnchorHealthy(db, opts);
  // (2) Chain intactness — skipped for settlement (see above).
  if (opts.requireChainIntact !== false) {
    const brokenAt = await verifyAuditChain(db);
    if (brokenAt !== null) {
      throw new AuditWriteUnavailableError(
        `audit hash chain broken at seq ${brokenAt} — refusing the mutation (fail-closed: the change would land with no auditable record)`,
      );
    }
    // (2b) Guard-trigger + unique-index inventory (Section 16 Task D).
    // Skipped for settlement together with (2): TR-04/GB require a
    // settlement to succeed while a guard trigger is missing (closing
    // reduces exposure). For every other protected operation a missing
    // guard, a replaced (same-name, different-body) guard, or a missing
    // unique index now refuses the mutation BEFORE it lands — the
    // inventory check runs before the writability probe and before any
    // caller mutation, so the refusal is complete.
    const [triggers, indexes] = await Promise.all([checkTriggerInventory(db), checkIndexInventory(db)]);
    if (!triggers.ok || !indexes.ok) {
      const parts: string[] = [];
      if (triggers.missing.length > 0) parts.push(`missing trigger(s): ${triggers.missing.join(", ")}`);
      if (triggers.tampered.length > 0) parts.push(`tampered trigger(s): ${triggers.tampered.join(", ")}`);
      if (indexes.missing.length > 0) parts.push(`missing unique index(es): ${indexes.missing.join(", ")}`);
      throw new AuditWriteUnavailableError(
        `guard inventory failed — refusing the mutation (fail-closed: the protection the operation relies on is gone or replaced): ${parts.join("; ")}`,
      );
    }
  }
  // Writability probe: real audit insert inside BEGIN IMMEDIATE, then
  // ROLLBACK. Never commits; never advances the anchor.
  try {
    await db.run(sql`PRAGMA busy_timeout = 5000`);
  } catch {
    /* best-effort only */
  }
  // Unwrap a drizzle/libsql error to its root cause (drizzle renders
  // the whole query + params into the outer message, which must never
  // be pattern-matched — it contains arbitrary data, including hex
  // hashes that can contain "d1"). Returns "code: message" of the
  // deepest cause, or the outer error when there is no cause chain.
  const rootCause = (err: unknown): string => {
    let cur: unknown = err;
    for (let i = 0; i < 5 && cur instanceof Error && (cur as { cause?: unknown }).cause instanceof Error; i++) cur = (cur as { cause: unknown }).cause;
    if (cur instanceof Error) {
      const code = (cur as { code?: unknown }).code;
      return typeof code === "string" && code ? `${code}: ${cur.message}` : cur.message;
    }
    return String(err);
  };
  // Contention only (same rule as writeAuditEvent's seq allocation):
  // two concurrent probes on one connection, or two connections on
  // one file, collide on BEGIN/INSERT with SQLITE_BUSY. A busy probe
  // is retried with jittered backoff; anything else fails fast.
  const isBusy = (root: string): boolean =>
    /SQLITE_BUSY|database is locked|cannot start a transaction within a transaction/i.test(root);
  for (let attempt = 0; attempt < 4; attempt++) {
    let began = false;
    try {
      // Step 1 — BEGIN. This is the ONLY step the D1 carve-out can
      // apply to: D1 rejects explicit transactions, so a BEGIN failure
      // whose root cause names D1 / unsupported transactions means the
      // probe cannot run there at all. Any other BEGIN failure is
      // fail-closed like any other probe failure — except contention,
      // which is retried below.
      try {
        await db.run(sql`BEGIN IMMEDIATE`);
      } catch (beginErr) {
        const root = rootCause(beginErr);
        if (/D1|explicit transaction|transactions? (are )?not supported|unsupported transaction/i.test(root)) return;
        throw beginErr;
      }
      began = true;
      const last = await db
        .select({ seq: schema.auditEvents.seq, hash: schema.auditEvents.hash })
        .from(schema.auditEvents)
        .orderBy(sql`${schema.auditEvents.seq} DESC`)
        .limit(1);
      const seq = (last[0]?.seq ?? 0) + 1;
      const prevHash = last[0]?.hash ?? "";
      const probeHash = sha256Hex(`${prevHash}|${seq}|system|audit_write_probe|audit_events||{"probe":true}`);
      await db.insert(schema.auditEvents).values({
        seq, actor: "system", action: "audit_write_probe", entity: "audit_events", entityId: null,
        beforeJson: "", afterJson: JSON.stringify({ probe: true }), prevHash, hash: probeHash, createdAt: new Date(),
      });
      await db.run(sql`ROLLBACK`);
      return; // probe passed: the audit insert path accepts a write.
    } catch (err) {
      if (began) {
        try {
          await db.run(sql`ROLLBACK`);
        } catch {
          /* no transaction open, or the connection is gone: nothing to clear */
        }
      }
      // A failure raised by the BEGIN step itself (re-thrown above)
      // arrives here unwrapped: distinguish it by message.
      const root = rootCause(err);
      if (isBusy(root) && attempt < 3) {
        // Contended writer: back off like the seq allocator does and
        // retry the whole probe. The other writer's ROLLBACK/commit
        // releases the lock; a permanently held transaction exhausts
        // the retries and fails closed below.
        await Bun.sleep(10 * 2 ** attempt + Math.random() * 20);
        continue;
      }
      throw new AuditWriteUnavailableError(
        `audit write probe failed — refusing the mutation (fail-closed: the change would land with no auditable record): ${root}`,
      );
    }
  }
  throw new AuditWriteUnavailableError(
    "audit write probe failed — refusing the mutation (fail-closed: the change would land with no auditable record): probe contended 4 times",
  );
}

/* ---------------- Section 17 Task B — tick mutation classes + protective shutdown ----------------
 * Core safety principle: protective shutdown must remain possible when
 * audit infrastructure is unavailable; new risk-taking must not. A
 * system must never continue opening positions simply because the
 * audit service is unavailable; it must also not lose the ability to
 * stop activity, engage a kill switch, or prevent further exposure.
 *
 * The three classes (classification rule: a mutation is classified by
 * the MOST risk-increasing effect it CAN have — a mutation that can
 * both tighten and relax a control is Class 2, never Class 1 or 3):
 * - Class 1 PROTECTIVE — engage kill switch, pause execution, stop
 *   new entries, cancel eligible pending actions, reduce/close
 *   exposure. Must remain available during audit outages. Its events
 *   go through `recordProtectiveEvent`: normal audit write first;
 *   on failure, durable enqueue into the emergency outbox (migration
 *   0026) for later reconciliation. Never silently discarded, never
 *   refused for audit reasons.
 * - Class 2 RISK-INCREASING — open a new position, increase exposure,
 *   enable execution, relax risk controls, raise position limits,
 *   resume a disabled strategy. Blocked while the required audit
 *   authority or the integrity checks are unavailable
 *   (`assertRiskIncreasingAllowed`). Fail-closed, always.
 * - Class 3 ADMINISTRATIVE / NEUTRAL — everything else, classified by
 *   its real effect in MUTATION_INVENTORY below. "Does not directly
 *   create a trade" is NOT enough to call a mutation harmless: a
 *   trial finalisation, a permission row, a market-cache write and a
 *   terminal log line have different blast radii, and the inventory
 *   says so per mutation.
 *
 * What this section FIXES (§16 F-16F-01 / F-16F-02):
 * - F-16F-01: `tickMeme`/`tickEngine` auto-kill and the owner
 *   setKillSwitch ENGAGE path flipped state with no audit event, or
 *   refused the flip outright when the audit gate failed. Both now go
 *   through `engageProtectiveShutdown` (flip first, audit best-effort,
 *   outbox on failure).
 * - F-16F-02: non-entry tick mutations bypassed the normal gate. The
 *   inventory below names every one of them, and the tick now runs in
 *   protective-only mode during an audit outage (see
 *   `assertTickStartupAudit` + the tick handlers in actions.ts):
 *   settlements + auto-kill run, entries/council/trial-finalisation/
 *   virality spawns do not, and startup recovery is deferred (its
 *   pending requests stay pending; entries are blocked anyway).
 *
 * What this section DELIBERATELY CHANGES (prior design decisions
 * superseded — see the §17-B deliverable for the full list):
 * - Settlement (§14 T2 / §15 R-2) no longer refuses while the anchor
 *   is down. A settlement is Class 1: it closes/reduces exposure.
 *   Refusing it left positions unclosable during an outage. It now
 *   proceeds and its audit events go through `recordProtectiveEvent`.
 * - Kill-switch ENGAGE and agent PAUSE/STOP (§15 A-01/A-05/A-23) no
 *   longer refuse while the audit is down. RELEASE and RESUME still
 *   refuse (Class 2) — see `assertRiskIncreasingAllowed`.
 *
 * What is NOT decided here (owner decisions pending — recorded as
 * blocked in the §17-B deliverable, not invented in code):
 * - protective-shutdown semantics during audit outages beyond what
 *   this section implements; whether protective events may be locally
 *   queued before external acceptance (the outbox queues them, but
 *   the external authority itself is D-7, undecided); emergency
 *   outbox durability requirements beyond BEGIN IMMEDIATE + commit
 *   on the local libsql file; audit-service outage policy beyond
 *   protective-only mode. */

export type MutationClass = "protective" | "risk_increasing" | "administrative";

export type MutationInventoryEntry = {
  /** Stable id used by `requireMutationClass` at the call site. */
  id: string;
  /** Where the mutation happens. */
  site: string;
  mutation: string;
  mutationClass: MutationClass;
  /** Can this mutation increase open exposure (a new/long-larger position, a queued broker order, a relaxed cap)? */
  increasesExposure: boolean;
  /** Does the normal (healthy-audit) path require the audit write to succeed before/around the mutation? */
  requiresAudit: boolean;
  /** Does it require an independently verifiable receipt (external authority)? Today the audit authority is the local
   *  hash-chained log + anchor store (D-7 external authority undecided), so this is false with a note wherever the
   *  local receipt is the only receipt that exists. Reconciled outbox events carry an authority receipt only when
   *  an authority client is configured for the reconciliation. */
  requiresIndependentReceipt: boolean;
  /** What survives a crash mid-mutation, and how the next start recovers it. */
  recoverableAfterCrash: string;
  /** Can running it twice produce a different end state than running it once? */
  idempotent: string;
  notes?: string;
};

/** The three-class inventory for every mutation in the tick cycle and
 * the owner actions the tick can reach. This is the authoritative
 * list: `requireMutationClass` makes the load-bearing call sites
 * assert their class against it at runtime, so a silent
 * reclassification breaks loudly instead of widening a gate. */
export const MUTATION_INVENTORY: MutationInventoryEntry[] = [
  // ---- Forex tick (tickEngine) ----
  { id: "startup_recovery_link", site: "execution.recoverPendingExecutions (tick startup)", mutation: "execution_requests pending → committed (position already exists)", mutationClass: "administrative", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Audit-first: the audit event is written BEFORE the status update; a crash between them leaves the request pending and the next start re-runs recovery (idempotent).", idempotent: "Yes — re-running links the same position id.", notes: "Deferred, not skipped, during an audit outage: the tick runs protective-only and the latch stays unset so the next healthy tick retries." },
  { id: "startup_recovery_abandon", site: "execution.recoverPendingExecutions (tick startup)", mutation: "execution_requests pending → rejected (never executed)", mutationClass: "administrative", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Audit-first, as above; a crash leaves the request pending for the next start.", idempotent: "Yes — re-running abandons the same request.", notes: "Ambiguous requests (same-asset open position exists) are BLOCKED, never auto-rejected." },
  { id: "ensure_account_bootstrap", site: "actions.ensureAccount (tick + reads)", mutation: "INSERT account id 1 when the row is missing", mutationClass: "administrative", increasesExposure: false, requiresAudit: false, requiresIndependentReceipt: false, recoverableAfterCrash: "Insert is conditional on the row being absent; a crash before/after is indistinguishable from never having run.", idempotent: "Yes — existence check first.", notes: "Bootstrap only; creates no exposure and no trading permission." },
  { id: "market_state_refresh", site: "actions.loadMarket (tick + reads)", mutation: "market_state upsert (cached live prices)", mutationClass: "administrative", increasesExposure: false, requiresAudit: false, requiresIndependentReceipt: false, recoverableAfterCrash: "Cache only; a crash leaves the previous cache, which is re-fetched when stale. Entries independently require a fresh quote (T-05 provenance).", idempotent: "Yes — upsert of the same feed snapshot.", notes: "Neutral cache. A stale cache can never authorise an entry on its own." },
  { id: "trial_finalize", site: "actions.finalizeExpiredTrials (tick)", mutation: "paper_trials / meme_trials active → passed/failed + verdict", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Audit-first + conditional UPDATE (status='active'); a crash leaves the trial active for the next tick to finalise; a concurrent finaliser cannot double-finalise.", idempotent: "Yes — conditional update, second run is a no-op.", notes: "§24 RECLASSIFIED administrative → risk_increasing: finalising lifts the trial lock that constrains all risk changes (§23-D R-13). The tick path still DEFERS finalisation while frozen (protective-only mode) rather than running it; the finalizeTrial action routes through executeMutation, which refuses while frozen. No behaviour change to the tick deferral." },
  { id: "settle_sl_tp", site: "execution.settlePosition via settlePositionClose (tick SL/TP loop)", mutation: "positions open → closed + balance credit + settlement_outbox row", mutationClass: "protective", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Guarded batch conditional on status='open' + unique settlement_id (C-8.2): exactly-once credit; a crash before the batch leaves the position open for the next tick; a crash after leaves it closed with its credit and outbox row.", idempotent: "Yes — replay of the same settlement_id returns the original; a different settlement_id on a closed position is refused (no double credit).", notes: "Class 1 since §17-B: proceeds during audit outages, audit events via recordProtectiveEvent (outbox fallback). Previously refused while the anchor was down (§14 T2/§15 R-2, superseded)." },
  { id: "settle_analytics_exit", site: "execution.settlePosition via settlePositionClose (tick analytics exit)", mutation: "positions open → closed + balance credit + settlement_outbox row (trend-flip / stale exit)", mutationClass: "protective", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Same C-8.2 guarded batch as settle_sl_tp.", idempotent: "Yes — same settlement_id replay protection.", notes: "An exit closes exposure; it is protective even though the trigger is discretionary analytics, not a stop." },
  { id: "risk_snapshot", site: "actions.recordSnapshot (tick)", mutation: "equity_snapshots upsert for today (derived equity/P&L)", mutationClass: "administrative", increasesExposure: false, requiresAudit: false, requiresIndependentReceipt: false, recoverableAfterCrash: "Derived and recomputable from positions + account; a crash leaves yesterday's/today's-stale row, rewritten next tick.", idempotent: "Yes — upsert keyed by snapshot date.", notes: "Runs in protective-only mode too: it is derived reporting, not a trading decision." },
  { id: "auto_kill_switch", site: "actions.enforceRiskBreach (tick) / tickMeme inline", mutation: "account kill_switch 0 → 1 + running agents → paused on hard daily-loss/drawdown breach", mutationClass: "protective", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Flip first, then pauses: a crash between them leaves the switch ON (entries blocked) with agents still running-but-blocked; the next tick re-pauses them. The switch is the safety state; the pauses are secondary.", idempotent: "Yes — guarded on killSwitch !== 1; a second engage is a no-op with no duplicate audit event or outbox row.", notes: "F-16F-01 fix: previously flipped with NO audit event at all. Now via engageProtectiveShutdown (audit best-effort + outbox)." },
  { id: "record_decision", site: "actions.recordDecision (council/solo)", mutation: "INSERT team_decisions / meme_team_decisions (deliberation record)", mutationClass: "administrative", increasesExposure: false, requiresAudit: false, requiresIndependentReceipt: false, recoverableAfterCrash: "Append-only record; a crash loses at most the in-flight decision row, never a position (positions are created only by executeEntry).", idempotent: "No — each call inserts a new row; but a duplicate decision row creates no exposure and is only a record.", notes: "Only reachable from the entry path, so it never runs during an outage (entries blocked)." },
  { id: "ai_decision_record", site: "actions.runCouncil / runMemeCouncil", mutation: "INSERT ai_decisions (vote provenance)", mutationClass: "administrative", increasesExposure: false, requiresAudit: false, requiresIndependentReceipt: false, recoverableAfterCrash: "Append-only; loss of a row loses provenance for one deliberation, never a position.", idempotent: "No — append-only; harmless duplication.", notes: "Entry path only; never runs during an outage." },
  { id: "execute_entry", site: "execution.executeEntry (council/solo/manual/launch)", mutation: "execution_requests INSERT + positions/meme_positions INSERT + exposure ledger (DB CHECK enforces)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Durable pending request first (C-8.4); a crash after the position insert but before finalisation is linked by startup recovery; a crash before leaves a pending request that recovery abandons.", idempotent: "Yes — idempotency key replay returns the original outcome, never a second position.", notes: "Class 2: §24 — routed through MutationService.executeMutation: freeze decision + insertion-boundary re-checks + position insert + request commit + audit row in ONE BEGIN IMMEDIATE transaction. Advisory pre-gates (assertProductionGate, assertAuditWritable, checkEntryIntegrityGate, freeze gate (e)) still run first for specific refusal reasons. The pos_frz/mpos_frz triggers were deleted by migration 0030 (REG-S23-1 closed). Local audit receipt today; independent receipt pending the D-7 authority decision." },
  { id: "broker_order_queue", site: "actions.queueBrokerOrder (after a successful entry)", mutation: "INSERT broker_orders (stages an order for the external MT5 bridge)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: false, requiresIndependentReceipt: false, recoverableAfterCrash: "Queued order rows are picked up by the bridge; a crash leaves the paper position open and the order queued — the bridge reports execution back, never silently.", idempotent: "No — a second queue call inserts a second order row; callers invoke it exactly once per successful entry.", notes: "Transitively gated: only reachable after a successful (audited) executeEntry, so it cannot run during an outage. Stages EXTERNAL execution — the one mutation whose effect leaves this database." },
  { id: "terminal_log", site: "actions.addLog (everywhere)", mutation: "INSERT logs (+ trim to newest 1,000)", mutationClass: "administrative", increasesExposure: false, requiresAudit: false, requiresIndependentReceipt: false, recoverableAfterCrash: "Observability only; a crash loses at most a log line.", idempotent: "No — append-only; harmless.", notes: "Never evidence, never gated. The trim DELETE is the only delete in the tick cycle and touches only log rows." },
  { id: "learning_lesson", site: "learning.processSettlementOutbox (after settlement)", mutation: "INSERT agent_lessons / meme_agent_lessons (UNIQUE(decision_id, agent_id))", mutationClass: "administrative", increasesExposure: false, requiresAudit: false, requiresIndependentReceipt: false, recoverableAfterCrash: "Derived from settled positions via the settlement outbox; a failure leaves the outbox event pending for redelivery, never blocking the settlement.", idempotent: "Yes — UNIQUE(decision_id, agent_id); reprocessing returns the existing lesson.", notes: "Derived data, recomputable. Runs after settlements, including protective-only settlements." },
  // ---- Meme tick (tickMeme) ----
  { id: "ensure_meme_account_bootstrap", site: "actions.ensureMemeAccount (tick + reads)", mutation: "INSERT meme_account id 1 when the row is missing", mutationClass: "administrative", increasesExposure: false, requiresAudit: false, requiresIndependentReceipt: false, recoverableAfterCrash: "Conditional on absence; same as the Forex bootstrap.", idempotent: "Yes — existence check first.", notes: "Bootstrap only; separate book from Forex." },
  { id: "meme_market_refresh", site: "actions.loadMemeMarket / loadPumpLaunches (tick)", mutation: "meme_market_state upsert (cached live meme prices / pump tape)", mutationClass: "administrative", increasesExposure: false, requiresAudit: false, requiresIndependentReceipt: false, recoverableAfterCrash: "Cache only; re-fetched when stale.", idempotent: "Yes — upsert.", notes: "Neutral cache; settlement pricing reads the fresh feed first." },
  { id: "settle_meme_close", site: "execution.settlePosition via settleMemeClose (tick SL/TP, analytics, launch-collapse)", mutation: "meme_positions open → closed + balance credit + settlement_outbox row", mutationClass: "protective", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Same C-8.2 guarded batch as Forex settlement.", idempotent: "Yes — settlement_id replay protection.", notes: "Class 1 since §17-B, same as Forex settlement." },
  { id: "meme_auto_kill_switch", site: "tickMeme inline hard-breach branch", mutation: "meme_account kill_switch 0 → 1 + running meme agents → paused", mutationClass: "protective", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Flip first, then pauses; same as Forex auto-kill.", idempotent: "Yes — guarded on killSwitch !== 1.", notes: "F-16F-01 fix (meme side): previously flipped with NO audit event. Now via engageProtectiveShutdown." },
  { id: "meme_council_entry", site: "execution.executeEntry via runMemeCouncil / deliberate()", mutation: "execution_requests INSERT + meme_positions INSERT", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Same C-8.4 pending-request recovery as Forex entries.", idempotent: "Yes — idempotency key replay.", notes: "Class 2: blocked during audit outages by the executeEntry gates." },
  { id: "virality_spawn_record", site: "actions.maybeSpawnViralityResearch (tickMeme)", mutation: "INSERT virality_research_spawns (binding for a later saveViralitySignals)", mutationClass: "administrative", increasesExposure: false, requiresAudit: false, requiresIndependentReceipt: false, recoverableAfterCrash: "A crash leaves a spawn row without a completed research task; the binding expires after 2h and the write is refused without a live binding.", idempotent: "No — each spawn inserts a row; spawns are throttled (30 min) and expire.", notes: "Skipped in protective-only mode: research spawns are not protective work and must not write during an outage. §25 R24-5: also skipped while the meme server (or platform) is frozen — a spawn mints the saveViralitySignals binding, and a frozen spawn would mint a live binding under a frozen council." },
  { id: "meme_record_decision", site: "actions.runMemeCouncil", mutation: "INSERT meme_team_decisions (deliberation record)", mutationClass: "administrative", increasesExposure: false, requiresAudit: false, requiresIndependentReceipt: false, recoverableAfterCrash: "Append-only record; entry path only.", idempotent: "No — append-only; harmless.", notes: "Entry path only; never runs during an outage." },
  // ---- Owner actions reachable from / affecting the tick ----
  { id: "kill_switch_engage", site: "actions.setKillSwitch / setMemeKillSwitch (on=true)", mutation: "account kill_switch 0 → 1 + running agents → paused", mutationClass: "protective", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Flip first, then pauses (engageProtectiveShutdown); a crash leaves the switch ON.", idempotent: "Yes — second engage is a no-op.", notes: "Class 1 since §17-B: must succeed during an audit outage (outbox fallback). The §15 A-01/A-05 refusal behaviour for ENGAGE is superseded; RELEASE still refuses (Class 2)." },
  { id: "kill_switch_release", site: "actions.setKillSwitch / setMemeKillSwitch (on=false)", mutation: "account kill_switch 1 → 0 (re-enables entries)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "§20 Hybrid D: intent + conditional flip + audit row in ONE transaction (executeMutation, Class 2); a crash before COMMIT lands nothing, after COMMIT lands all three. Replay of the same operationId returns the stored result.", idempotent: "Yes — same operationId replays without a second flip or audit row; releasing an already-released switch is a no-op state-wise (still audited, as before).", notes: "Class 2: re-enabling trading is risk-increasing. Blocked while audit/integrity checks are unavailable. Anchor advanced post-commit by the service since §24 (L-S19-1 anchor half closed); distinct-id double releases still double-audit (L-S20-2)." },
  { id: "agent_pause_stop", site: "actions.setAgentStatus / setMemeAgentStatus (paused/stopped)", mutation: "agents status running → paused/stopped", mutationClass: "protective", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Mutation first, audit best-effort + outbox; a crash leaves the agent paused (safe direction).", idempotent: "Yes — pausing a paused agent changes nothing.", notes: "Class 1 since §17-B: must succeed during an audit outage. §15 A-23's refusal behaviour for PAUSE is superseded; START still refuses (Class 2)." },
  { id: "agent_start_resume", site: "actions.setAgentStatus / setMemeAgentStatus (running) / startAllAgents", mutation: "agents status paused/stopped → running (resumes a disabled strategy)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Audit-first + update; a crash after the audit row leaves an audit record for a start that never landed.", idempotent: "Yes — starting a running agent changes nothing.", notes: "Class 2: resuming trading is risk-increasing. Blocked while audit/integrity checks are unavailable. Also blocked while the kill switch is on." },
  { id: "breaker_reset", site: "actions.resetCircuitBreaker", mutation: "breaker_resets INSERT (unblocks a tripped asset/class/platform scope)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Append-only reset row; the trip ledger is never cleared, so a crash loses at most the reset row and the block stands.", idempotent: "No — each reset inserts a row; the block state is derived from trips minus resets.", notes: "Class 2: relaxing a protective block is risk-increasing. Gated by assertAuditWritable (trigger/index inventory included)." },
  { id: "risk_settings_update", site: "actions.updateRiskSettings / updateMemeRiskSettings / applyRiskRaise", mutation: "risk_settings / meme_risk_settings UPDATE (caps, limits, sizing)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Audit-first + update; a crash after the audit row leaves an audit record for a change that never landed.", idempotent: "Yes — setting the same values twice is a no-op state-wise.", notes: "Classified by its most risk-increasing possible effect: the same action can TIGHTEN (protective direction) or RELAX (risk direction) limits. Code cannot tell which without comparing values, so the whole action is Class 2. A future tightening-only path could be split out as Class 1 — owner decision, not taken here." },
  { id: "execution_permission_enable", site: "actions.setExecutionPermission", mutation: "execution_permissions UPDATE (rules_only / apply_survivor enablement)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "§25: intent + audit row (written BEFORE the permission row, auditBeforeMutate — the perm_g_ins/upd triggers verify against the latest audit event) + permit-guarded update in ONE transaction; a crash rolls all three back together. The old audit-first + compensating-event pair is gone.", idempotent: "Yes — setting the same value twice is a no-op state-wise.", notes: "Class 2. Disabling a permission is the safe direction but shares the action; same split-out caveat as risk_settings_update." },
  { id: "manual_entry", site: "actions.openManualPosition / openMemePosition", mutation: "executeEntry (see execute_entry)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Same C-8.4 recovery as execute_entry.", idempotent: "Yes — idempotency key replay.", notes: "Class 2." },
  { id: "manual_close", site: "actions.closePosition / closeMemePosition", mutation: "settlePosition (see settle_sl_tp)", mutationClass: "protective", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Same C-8.2 guarded batch as settle_sl_tp.", idempotent: "Yes — settlement_id replay protection.", notes: "Class 1: an owner closing a position by hand is protective even though it is manual." },
  { id: "reconcile_outbox", site: "execution.reconcileEmergencyOutbox (owner action / startup)", mutation: "emergency_outbox pending → reconciled + audit_events INSERT (replay of the queued payload)", mutationClass: "administrative", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Crash between the audit insert and the status update is detected by the embedded emergency_event_id and healed without a duplicate audit row; a crash before the insert leaves the row pending.", idempotent: "Yes — dedupe on emergency_event_id; re-running reconciles nothing twice.", notes: "Never deletes, never reorders (head-of-line stop at the first failure), never rewrites history. Authority receipt attached only when an authority client is configured (D-7)." },
  { id: "breaker_trip_record", site: "execution.settlePosition step 3 / breaker.evaluateTrip", mutation: "INSERT breaker_trips (overshoot trip record)", mutationClass: "protective", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Append-only trip row; a crash loses at most the trip record for a settlement that already closed — the close itself is the protection and it stands.", idempotent: "No — append-only; a duplicate trip row would over-count trips, so the settlement path inserts it exactly once per settlement.", notes: "Record of a protective block, written via recordProtectiveEvent inside settlement." },
  // ---- Section 23 freeze authority (migration 0029) ----
  { id: "freeze_engage", site: "freeze.engageFreeze (via setFreeze on=true / automatic trigger)", mutation: "freeze_state active 0→1 (+ running agents → paused) for scope", mutationClass: "protective", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Flip + transition + intent in ONE BEGIN IMMEDIATE transaction; a crash before COMMIT lands nothing, after COMMIT lands all three. Audit row follows via standalone insert with emergency-outbox fallback — the engagement stands even when the audit authority is down.", idempotent: "Yes — same operationId replays the stored result; a second engage with a new id while already active is a no-op state-wise (no second transition row).", notes: "Class 1: engaging the freeze must succeed during an audit outage (outbox fallback). Owner-human only via setFreeze." },
  { id: "freeze_release", site: "freeze.releaseFreeze (via setFreeze on=false)", mutation: "freeze_state active 1→0 for scope", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Flip + transition + intent + audit row in ONE BEGIN IMMEDIATE transaction; a crash before COMMIT lands nothing. The audit-anchor advance after commit (with compensating re-engage on failure) is the §23-D §5.3 R-1 mitigation and lives in the setFreeze handler.", idempotent: "Yes — same operationId replays the stored result. A release request on an already-inactive freeze is still audited.", notes: "Class 2: releasing the freeze re-enables ALL risk-increasing operations. Owner-human only; refused on Cloudflare (human/agent indistinguishable there, D-23-01 default)." },
  { id: "freeze_engage_noop", site: "freeze.engageFreeze (already active)", mutation: "no state change", mutationClass: "administrative", increasesExposure: false, requiresAudit: false, requiresIndependentReceipt: false, recoverableAfterCrash: "Nothing to recover — no write happened.", idempotent: "Yes — a no-op engage changes nothing.", notes: "Not audited (D-23-09 default: an event that changes nothing is not an event)." },
  { id: "freeze_release_refused", site: "freeze.releaseFreeze / executeMutation revalidate", mutation: "no state change; durable rejected intent + transition row", mutationClass: "administrative", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "The refusal is the durable record; nothing to re-drive.", idempotent: "Yes — same operationId replays the stored refusal.", notes: "A refused release (audit down, wrong caller, state unreadable) leaves a record; a refused-identity probe leaves none (the handler throws before any DB access — §23-D §6.2 item 1)." },
  // ---- Section 24 (TOCTOU + executeEntry migration) ----
  // Every id below is a handler that §23 left check-then-act
  // (assertFreezeClearStandalone) and §24 routes through
  // MutationService.executeMutation, so the freeze decision and the
  // effect are one BEGIN IMMEDIATE transaction. The four ids §24 left
  // BLOCKED (permission_permit_reset, reanchor_audit,
  // recover_truncated_anchor — execution_permission_enable already
  // existed) are closed by §25 the same way, except the two anchor
  // handlers whose effect is a FILE write: the file write runs inside
  // the service transaction (serialised against freeze transitions by
  // the write lock) rather than atomically with it — see the §25
  // evidence for the bounded crash residual. All are
  // risk_increasing: each can raise exposure, re-arm a live path, lift
  // a protective block, or destroy the book/evidence.
  { id: "agent_create", site: "actions.createAgent", mutation: "agents INSERT (new voter with its own endpoint/key/strategy)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + insert + audit row in ONE transaction (executeMutation); a crash before COMMIT lands nothing.", idempotent: "Yes — same operationId replays without a second agent row.", notes: "§24: was handler-gated (L-S23-2). New agent starts paused." },
  { id: "agent_update", site: "actions.updateAgent", mutation: "agents UPDATE (endpoint/key/strategy/SL/TP/lots)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + update + audit row in ONE transaction.", idempotent: "Yes — setting the same config twice is a no-op state-wise.", notes: "§24: was handler-gated. Trial-locked; the lock is re-checked inside the transaction." },
  { id: "agent_delete", site: "actions.deleteAgent", mutation: "agents DELETE (trade history kept under the agent name)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + delete + audit row in ONE transaction.", idempotent: "Yes — deleting a deleted agent changes nothing.", notes: "§24: was handler-gated. Can remove a guard agent; trial-locked." },
  { id: "agent_credential_ref", site: "actions.setAgentCredentialRef / setMemeAgentCredentialRef", mutation: "agents/meme_agents credentialRef UPDATE (vault reference only, never a secret value)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + update + audit row in ONE transaction.", idempotent: "Yes — setting the same ref twice is a no-op state-wise.", notes: "§24: was handler-gated. Credential rotation waits for release (D-23-12 default). Masked refs only in the audit row." },
  { id: "broker_credential_ref", site: "actions.setBrokerCredentialRef", mutation: "broker_connections credentialRef UPDATE + stored MT5 password cleared", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + update + audit row in ONE transaction.", idempotent: "Yes — setting the same ref twice is a no-op state-wise.", notes: "§24: was handler-gated. Clears the plaintext password in the same transaction." },
  { id: "trial_start", site: "actions.startPaperTrial / startMemeTrial", mutation: "paper_trials/meme_trials INSERT (locked proof trial)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + insert + audit row in ONE transaction.", idempotent: "Yes — same operationId replays without a second trial row.", notes: "§24: was handler-gated. Refuses when a trial is already active (pre-check; the insert is the enforcement)." },
  { id: "trial_end", site: "actions.endPaperTrial / endMemeTrial", mutation: "paper_trials/meme_trials active → failed (ends early, unlocks trial-locked risk changes)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + conditional update + audit row in ONE transaction; a losing racer is a durable refusal, not a second audit row.", idempotent: "Yes — ending an ended trial changes nothing.", notes: "§24: was handler-gated. The conditional update (status='active') is the race guard." },
  { id: "reset_account", site: "actions.resetAccount", mutation: "positions/logs/equitySnapshots/agentLessons DELETE + account re-fund (killSwitch → 0) + running agents → paused", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Archive event first (outside the transaction, as before), then intent + deletes + account update + audit row in ONE transaction; completion event after commit.", idempotent: "Yes — same operationId replays without a second reset.", notes: "§24: was handler-gated. Destroys the book and disarms the kill switch as a side effect; trial-locked." },
  { id: "reset_meme_portfolio", site: "actions.resetMemePortfolio", mutation: "meme_positions/memeDecisions/memeAiDecisions/memeAgentLessons DELETE + meme_account re-fund (killSwitch → 0)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Archive first, then intent + deletes + account update + audit row in ONE transaction; completion event after commit.", idempotent: "Yes — same operationId replays without a second reset.", notes: "§24: was handler-gated. Forex untouched; trial-locked." },
  { id: "clear_logs", site: "actions.clearLogs", mutation: "logs DELETE (fingerprinted + archived to the audit chain first) + one 'Terminal cleared' row", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Archive event first, then intent + delete + audit row in ONE transaction.", idempotent: "Yes — same operationId replays without a second clear.", notes: "§24: was handler-gated. Destroys the only record of kill-switch toggles; the archive hash is the evidence." },
  { id: "apply_survivor", site: "actions.applySurvivor", mutation: "agents strategy/SL/TP UPDATE + risk_settings sizing UPDATE (optimizer survivor)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + both updates + audit row in ONE transaction (previously audit-first with a compensating event on partial failure).", idempotent: "Yes — applying the same survivor twice is a no-op state-wise.", notes: "§24: was handler-gated. Still refuses without an evaluated AT-14 manifest and the apply_survivor permission; trial-locked." },
  { id: "broker_connection_save", site: "actions.saveBrokerConnection", mutation: "broker_connections INSERT/UPDATE (FundedNext/MT5 setup; always lands read-only, execution OFF)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + upsert + audit row in ONE transaction.", idempotent: "Yes — same operationId replays without a second row.", notes: "§24: was handler-gated. The bridge key is generated server-side and never returned by this action." },
  { id: "bridge_key_reveal", site: "actions.revealBridgeKey", mutation: "no state change; disclosure of the bridge key to the human owner (audited)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "The key is read inside the transaction, after the freeze check; the service audit row (broker_key_revealed) is the disclosure record.", idempotent: "Yes — same operationId replays the stored refusal/result without a second disclosure audit row.", notes: "§24: was handler-gated. Read-only in the DB sense, risk-increasing in effect: the key is the credential for the outside world. Human owner only." },
  { id: "bridge_key_rotate", site: "actions.rotateBridgeKey", mutation: "broker_connections bridgeKey/epoch UPDATE (old key invalid immediately, verification cleared)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + update + audit row in ONE transaction.", idempotent: "Yes — same operationId replays without rotating twice.", notes: "§24: was handler-gated. New key generated before the transaction; human owner only." },
  { id: "broker_connection_verify", site: "actions.testBrokerConnection", mutation: "broker_connections verifiedAt UPDATE (only when the checklist passes)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + conditional update + audit row in ONE transaction; when the checklist fails no mutation runs at all.", idempotent: "Yes — setting verifiedAt twice is a no-op state-wise.", notes: "§24: was handler-gated. Verification unlocks live execution, so the write is Class 2 even though the action reads like a check." },
  { id: "broker_execution_enable", site: "actions.setBrokerExecution (enabled=true)", mutation: "broker_connections mode/executionEnabled → live/1", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + update + audit row in ONE transaction.", idempotent: "Yes — enabling live twice is a no-op state-wise.", notes: "§24: was handler-gated (enable path only). Disabling stays a direct protective write. Still requires verified connection + add-on + fresh heartbeat + confirm + clear guards (re-checked before the transaction)." },
  { id: "bridge_poll_orders", site: "actions.bridgePollOrders (handover branch)", mutation: "broker_orders pending → sent (hands staged orders to the MT5 EA)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + select + mark-sent + audit row in ONE transaction; the bridge claim/completion envelope wraps the call, as before.", idempotent: "Yes — same operationId (bridge requestId) replays the stored result without re-marking.", notes: "§24: was handler-gated. The blocked branch (preconditions failed → pending → blocked) is risk-reducing and stays a direct write after the gate." },
  { id: "bridge_report_execution", site: "actions.bridgeReportExecution (fill/failed report)", mutation: "broker_orders pending/sent → filled/failed (MT5 execution report closes the loop on a staged order)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + in-transaction pending/sent revalidation + conditional update + audit row in ONE transaction; a crash before COMMIT lands nothing, after COMMIT lands all three. A refused report leaves the order pending/sent for a re-report with a fresh requestId.", idempotent: "Yes — same operationId (bridge requestId) replays the stored result without re-applying; a report for an already-terminal order is refused, never re-applied.", notes: "§27 F-3: was a direct write with no freeze check and no service call — a signed report flipped any pending order to filled while frozen. Now routed through MutationService with the bridge-device caller (bridge_report_execution is bridge-only); frozen reports are refused in-transaction. An order already SENT before a freeze can still fill externally, but the fill is only recorded once the freeze lifts and the EA re-reports." },
  { id: "save_virality_signals", site: "actions.saveViralitySignals", mutation: "virality_research_spawns consume + meme_virality_signals DELETE + INSERT (whole-table replace)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + spawn-consume + replace + audit row in ONE transaction; the live-binding check runs inside the transaction (revalidate).", idempotent: "Yes — same operationId replays without consuming a second binding.", notes: "§24: was handler-gated — the most dangerous unauthenticated writer in §23-C. One spawn authorises exactly one save." },
  { id: "permission_permit_reset", site: "actions.resetPermissionPermit", mutation: "permission_permit flag → 0 (heals a stuck permit; re-enables the permission-change path)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "§25: replay-agreement + chain + no-in-flight-change preconditions re-checked INSIDE the service transaction (raw reads), conditional flag reset + audit row in ONE transaction; a crash rolls both back. The old healStuckPermissionPermit audit-first pair is no longer used by the action.", idempotent: "Yes — healing an already-0 flag changes nothing.", notes: "§25: migrated into MutationService (L-S23-2 closed for this entry). Risk-increasing in effect (re-enables the permission-change path); changes no permission value itself." },
  { id: "reanchor_audit", site: "actions.reanchorAudit", mutation: "audit anchor file (re-)established at the current audit head", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "§25: freeze decision + chain/anchor re-verification inside the service transaction; the anchor FILE write runs inside mutate (serialised against freeze transitions by the write lock) and the service audit row (audit_reanchored) lands in the same transaction. Bounded crash residual only: file written but transaction rolled back leaves a verifying anchor file with the re-anchor event missing — the handler re-verifies store head + audit event after commit and refuses to report success. The file write is serialised with the freeze decision, never claimed atomic with the DB.", idempotent: "Yes — re-anchoring the same head changes nothing.", notes: "§25: migrated into MutationService (L-S23-2 closed for this entry, serialised form). Administrative in form, trust-consequential (blesses the log since the previous anchor). Refuses on a broken chain or failed anchor verification." },
  { id: "broker_disconnect", site: "actions.disconnectBroker", mutation: "broker_connections + broker_orders DELETE (credentials/bridge key cleared, order mirror destroyed)", mutationClass: "protective", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Intent + deletes + audit row in ONE MutationService transaction; a crash before COMMIT lands nothing.", idempotent: "Yes — disconnecting a disconnected broker deletes nothing.", notes: "§27 FIX-2 (R67-3/F10) routed it through MutationService (global scope, owner-only, in-transaction); FIX-3 coordinator decision D reclassified it protective — disconnect removes the live broker path, so §17 protective shutdown survives freeze for an authorised owner caller, while schedule/unauthorised callers are refused at the service boundary." },
  { id: "bridge_sync_snapshot", site: "actions.bridgeSync", mutation: "broker_connections live snapshot/heartbeat UPDATE (EA-reported balance/equity/positions)", mutationClass: "administrative", increasesExposure: false, requiresAudit: false, requiresIndependentReceipt: false, recoverableAfterCrash: "Snapshot only; the next EA sync rewrites it. A crash leaves the previous snapshot.", idempotent: "Yes — upsert of the latest EA snapshot.", notes: "§27 FIX-2 (R67-3/F11): was a direct write under global freeze (fresh heartbeat is an execution precondition input). Now forex-scope, bridge-device caller only, freeze-gated: heartbeat cannot refresh while frozen. Material transitions still audit via writeAuditEvent after commit." },
  { id: "recover_truncated_anchor", site: "actions.recoverTruncatedAnchor", mutation: "audit anchor file restarted at the current head after a provisioning loss (blesses events since the lost head)", mutationClass: "risk_increasing", increasesExposure: true, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "§25: freeze decision + chain/marker/head preconditions re-checked INSIDE the service transaction; the anchor FILE restart (recoverAnchorFile, corrupt file preserved by rename) runs inside mutate (serialised against freeze transitions by the write lock) and the service audit row (anchor_truncation_recovered) lands in the same transaction. Bounded crash residual only (see reanchor_audit); a rollback after the file restart leaves the file healthy but the recovery event missing, so a re-run refuses as \"not a loss\" and the owner re-anchors explicitly.", idempotent: "Yes — recovering an already-recovered anchor changes nothing.", notes: "§25: migrated into MutationService (L-S23-2 closed for this entry, serialised form). Requires confirm=true (owner asserts the log was verified against a backup)." },
  // §28 ungated residuals: research-evidence writes routed through the service.
  { id: "backtest_run", site: "actions.runBacktest", mutation: "INSERT one backtest_runs evidence row per config", mutationClass: "risk_increasing", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Insert + audit row are one service transaction; a crash leaves neither or both.", idempotent: "No — each run is a new evidence row; operationId dedupe prevents double-insert on retry of the same call.", notes: "§28: owner-only, forex freeze scope (refused while frozen), bounded payloads, manifest/hash columns must stay NULL." },
  { id: "backtest_delete", site: "actions.deleteBacktest", mutation: "DELETE one backtest_runs evidence row", mutationClass: "risk_increasing", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Delete + audit row are one service transaction; the audit beforeJson preserves label/metrics of the deleted run.", idempotent: "Yes — deleting a missing id is a no-op success.", notes: "§28: owner-only, refused while frozen (evidence destruction during freeze), at most one row." },
  { id: "optimizer_run", site: "actions.runOptimizer", mutation: "INSERT one optimizer_runs evidence row (survivors feed applySurvivor)", mutationClass: "risk_increasing", increasesExposure: false, requiresAudit: true, requiresIndependentReceipt: false, recoverableAfterCrash: "Insert + audit row are one service transaction.", idempotent: "No — each optimizer run is a new evidence row.", notes: "§28: owner-only, forex freeze scope, bounded JSON, manifest/hash columns must stay NULL." },
];

export function classifyMutation(id: string): MutationInventoryEntry | undefined {
  return MUTATION_INVENTORY.find((e) => e.id === id);
}

/** Load-bearing classification check. Call sites that MUST be one
 * class assert it here: if the inventory is ever reclassified (or a
 * call site is pointed at the wrong id), the operation throws loudly
 * instead of silently running under the wrong gate. This is a
 * programming-error guard, not a runtime policy decision. */
export function requireMutationClass(id: string, expected: MutationClass): MutationInventoryEntry {
  const entry = classifyMutation(id);
  if (!entry) throw new Error(`mutation class unknown: ${id} — no inventory entry; refusing to run an unclassified mutation`);
  if (entry.mutationClass !== expected) {
    throw new Error(`mutation ${id} is classified ${entry.mutationClass}, not ${expected} — refusing to run it under the wrong gate`);
  }
  return entry;
}

/** Class 2 gate (Section 17 Task B). A risk-increasing operation may
 * proceed ONLY when the audit authority is available (the
 * pre-mutation writability gate, including the guard-trigger /
 * unique-index inventory) AND no Critical integrity discrepancy
 * stands for its server. Throws the underlying gate error
 * (AuditWriteUnavailableError / AnchorVerificationError) or
 * RiskIncreasingBlockedError — callers let it propagate, so the
 * operation is refused with state unchanged. */
export class RiskIncreasingBlockedError extends Error {}
export async function assertRiskIncreasingAllowed(db: Db, inventoryId: string, server?: "forex" | "meme"): Promise<void> {
  requireMutationClass(inventoryId, "risk_increasing");
  await assertAuditWritable(db);
  const gate = await checkEntryIntegrityGate(db, server);
  if (gate.blocked) {
    throw new RiskIncreasingBlockedError(
      `risk-increasing operation refused: critical integrity discrepancy — ${gate.reasons.join("; ")}`,
    );
  }
  // §24-AB: the authority leg. A fully consistent local forgery (R6-2)
  // passes the integrity gate above; in strict mode the freeze state
  // must also verify against the independent authority. No verifier
  // registered → no-op (authority not deployed).
  const authGate = await checkEntryAuthorityGate(db, server);
  if (authGate.blocked) {
    throw new RiskIncreasingBlockedError(
      `risk-increasing operation refused: freeze state not verified against the independent audit authority — ${authGate.reasons.join("; ")}`,
    );
  }
}

export type ProtectiveEventResult =
  | { audited: true; outboxed: false; eventId: null; anchorAdvanceFailed?: boolean; outboxError?: undefined }
  | { audited: false; outboxed: true; eventId: string; outboxError?: undefined }
  // Third variant covers BOTH "no event was needed" (idempotent
  // no-op — outboxError absent) and "event lost" (outboxError
  // present). Callers must check outboxError, not just the flags.
  | { audited: false; outboxed: false; eventId: null; outboxError?: string };

/** Class 1 audit path (Section 17 Task B). Records a protective
 * audit event with the strongest guarantee the current audit state
 * allows, in this order:
 * 1. Try the normal audit write (`writeAuditEvent` — hash-chained,
 *    anchor advanced synchronously). Healthy path: identical to
 *    every other audit write.
 * 2. If that throws, check the audit tail for an identical row: the
 *    write may have COMMITTED the row and failed only on the anchor
 *    advance (the O-1 commit→putHead window). An identical row
 *    (same actor/action/entity/after_json, written in the last 10
 *    minutes) means the event IS in the log — it is counted as
 *    audited (anchorAdvanceFailed) and NOT outboxed, or
 *    reconciliation would duplicate it. Identical content is the
 *    same fact, so attributing it is semantically safe.
 * 3. Otherwise enqueue the event durably in the emergency outbox
 *    (migration 0026) for later reconciliation. The enqueue never
 *    touches the anchor store, the chain, or the network, so it
 *    survives exactly the outage that killed step 1.
 * NEVER throws for audit reasons: the protective mutation has
 * already landed (or is about to — callers record the event after
 * the mutation), and an exception here would turn a successful
 * protective shutdown into a failed tick. The catastrophic case —
 * both the audit write AND the outbox enqueue fail — is returned,
 * not thrown, as outboxed:false + outboxError: the database itself
 * is then unusable, the caller must surface it loudly (the tick
 * logs it; the owner action throws), and the loss is visible to
 * health as a Critical discrepancy. */
export async function recordProtectiveEvent(
  db: Db,
  actor: string,
  action: string,
  entity: string,
  entityId: number | null,
  before: unknown,
  after: unknown,
): Promise<ProtectiveEventResult> {
  try {
    await writeAuditEvent(db, actor, action, entity, entityId, before, after);
    return { audited: true, outboxed: false, eventId: null };
  } catch (writeErr) {
    const writeMsg = writeErr instanceof Error ? writeErr.message : String(writeErr);
    // Step 2 — did the row commit while the anchor advance failed?
    try {
      const afterJson = after === undefined ? "" : JSON.stringify(after);
      const tail = await db
        .select({ id: schema.auditEvents.id, seq: schema.auditEvents.seq, createdAt: schema.auditEvents.createdAt })
        .from(schema.auditEvents)
        .where(
          and(
            eq(schema.auditEvents.actor, actor),
            eq(schema.auditEvents.action, action),
            eq(schema.auditEvents.entity, entity),
            eq(schema.auditEvents.afterJson, afterJson),
          ),
        )
        .orderBy(desc(schema.auditEvents.seq))
        .limit(1);
      const row = tail[0];
      if (row && Date.now() - new Date(row.createdAt).getTime() < 10 * 60_000) {
        return { audited: true, outboxed: false, eventId: null, anchorAdvanceFailed: true };
      }
    } catch {
      /* Tail check is best-effort: fall through to the outbox. */
    }
    // Step 3 — durable local queue.
    try {
      const { eventId } = await enqueueEmergencyEvent(db, { actor, action, entity, entityId, before, after });
      return { audited: false, outboxed: true, eventId };
    } catch (enqueueErr) {
      const enqueueMsg = enqueueErr instanceof Error ? enqueueErr.message : String(enqueueErr);
      return {
        audited: false,
        outboxed: false,
        eventId: null,
        outboxError: `protective audit event LOST — audit write failed (${writeMsg}) AND emergency-outbox enqueue failed (${enqueueMsg}); the protective mutation landed with no audit record`,
      };
    }
  }
}

/** Class 1 protective shutdown (Section 17 Task B) — the single path
 * for engaging a kill switch, used by the owner actions, the tick
 * auto-kill, and the meme auto-kill. F-16F-01 fix.
 *
 * Order is safety-first, never audit-first:
 * 1. Flip the kill switch (guarded: only when currently 0). This is
 *    the safety-critical state: from this instant no new entry can
 *    open (executeEntry re-checks the switch at the insertion
 *    boundary). If the flip itself fails, NOTHING is claimed: the
 *    result is ok:false and the caller must report it (the owner
 *    action throws; the tick logs it loudly and keeps settling).
 * 2. Pause every running agent for that server. Best-effort per
 *    agent: a pause failure never un-flips the switch, and entries
 *    are already blocked by the switch. Failures are reported in the
 *    result (and in the audit event) rather than hidden.
 * 3. Record the engagement via `recordProtectiveEvent` (normal audit
 *    write, or durable outbox enqueue when the audit service is
 *    down). Audit failure NEVER fails the shutdown.
 * Idempotent: engaging an already-engaged switch is a no-op that
 * writes no audit event and no outbox row. */
export async function engageProtectiveShutdown(
  db: Db,
  server: "forex" | "meme",
  actor: string,
  reason: string,
): Promise<{
  ok: boolean;
  alreadyEngaged: boolean;
  agentsPaused: number;
  event: ProtectiveEventResult;
  error?: string;
}> {
  requireMutationClass("kill_switch_engage", "protective");
  const acctTable = server === "forex" ? schema.account : schema.memeAccount;
  const agentTable = server === "forex" ? schema.agents : schema.memeAgents;
  const acctRows = await db.select().from(acctTable).where(eq(acctTable.id, 1)).limit(1);
  const acct = acctRows[0];
  if (!acct) {
    return {
      ok: false,
      alreadyEngaged: false,
      agentsPaused: 0,
      event: { audited: false, outboxed: false, eventId: null, outboxError: `${server} account row missing — cannot verify kill-switch state; refusing to claim engagement` },
      error: `${server} account row missing — cannot verify kill-switch state; refusing to claim engagement`,
    };
  }
  if (acct.killSwitch === 1) {
    return { ok: true, alreadyEngaged: true, agentsPaused: 0, event: { audited: false, outboxed: false, eventId: null } };
  }
  // Conditional flip: the UPDATE only affects a row whose switch is
  // still 0, and returning() reports whether THIS call flipped it. Two
  // concurrent engages therefore produce exactly ONE flip and ONE
  // audit/outbox event — the loser sees zero affected rows and takes
  // the already-engaged path (no duplicate event). Without the
  // condition, two callers that both read 0 would both flip and both
  // record an engagement (found by the §17-B concurrency test).
  let flipped: { id: number }[];
  try {
    flipped = await db
      .update(acctTable)
      .set({ killSwitch: 1, updatedAt: new Date() })
      .where(and(eq(acctTable.id, 1), eq(acctTable.killSwitch, 0)))
      .returning({ id: acctTable.id });
  } catch (e) {
    const msg = `kill-switch flip failed (${server}): ${e instanceof Error ? e.message : String(e)}`;
    return { ok: false, alreadyEngaged: false, agentsPaused: 0, event: { audited: false, outboxed: false, eventId: null, outboxError: msg }, error: msg };
  }
  if (flipped.length === 0) {
    // Someone else flipped it between our read and our update (or the
    // row vanished — re-read to tell the two apart).
    const recheck = await db.select().from(acctTable).where(eq(acctTable.id, 1)).limit(1);
    if (recheck[0]?.killSwitch === 1) {
      return { ok: true, alreadyEngaged: true, agentsPaused: 0, event: { audited: false, outboxed: false, eventId: null } };
    }
    const msg = `${server} account row missing — cannot verify kill-switch state; refusing to claim engagement`;
    return { ok: false, alreadyEngaged: false, agentsPaused: 0, event: { audited: false, outboxed: false, eventId: null, outboxError: msg }, error: msg };
  }
  let paused = 0;
  const pauseErrors: string[] = [];
  try {
    const running = await db.select().from(agentTable).where(eq(agentTable.status, "running"));
    for (const r of running) {
      try {
        await db.update(agentTable).set({ status: "paused" }).where(eq(agentTable.id, r.id));
        paused++;
      } catch (e) {
        pauseErrors.push(`agent ${r.id}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
  } catch (e) {
    pauseErrors.push(`agent pause scan failed: ${e instanceof Error ? e.message : String(e)}`);
  }
  const event = await recordProtectiveEvent(db, actor, "kill_switch_engaged", server === "forex" ? "account" : "meme_account", 1, { enabled: false }, { enabled: true, reason, agentsPaused: paused, pauseErrors });
  return {
    ok: true,
    alreadyEngaged: false,
    agentsPaused: paused,
    event,
    error: pauseErrors.length > 0 ? `kill switch engaged but ${pauseErrors.length} agent pause(s) failed: ${pauseErrors.join("; ")}` : undefined,
  };
}

/** Reconcile the emergency outbox (Section 17 Task B).
 *
 * Processes pending rows in creation order (id ASC) and STOPS at the
 * first failure — head-of-line blocking is deliberate: a later event
 * must never be reconciled past an earlier one (a kill-switch release
 * reconciled ahead of its engagement would invert the story). A
 * failed row stays pending with attempts/last_error recorded, for the
 * next run. Rows are never deleted, never reordered, never rewritten:
 * reconciliation only flips status → reconciled and fills the
 * bookkeeping columns.
 *
 * Per row, in order:
 * 1. Crash-window dedupe: if an earlier run already inserted this
 *    event into audit_events (found by the embedded
 *    emergency_event_id), reuse that row's seq — do NOT insert a
 *    second audit row.
 * 2. Otherwise insert the payload into audit_events via
 *    `writeAuditEvent`, embedding emergency_event_id /
 *    emergency_outbox_id / emergency_outbox_hash in after_json. The
 *    event is re-chained with a fresh seq — the outbox hash is a
 *    payload fingerprint, not the chain hash. If the audit service
 *    is still down, the write throws, the row stays pending, and
 *    reconciliation stops.
 * 3. Authority second (when a client is configured): submit under
 *    the stable eventId WITH the real localSeq from step 1/2, so the
 *    authority's record agrees with the local log (the §16A
 *    verification model compares them). The authority deduplicates
 *    on eventId, so a resubmission after a lost acknowledgement
 *    returns the ORIGINAL receipt (duplicate:true) — exactly-once
 *    at the authority. If the authority is unreachable or refuses,
 *    the row stays pending (its local audit row already exists and
 *    is reused by the next run) and reconciliation stops.
 *    Ordering matters: audit-first means a crash between the audit
 *    insert and the authority submit is healed by the next run
 *    (step 1 finds the audit row and submits it); authority-first
 *    would have left an authority record whose localSeq could never
 *    be known (the authority requires localSeq at submit time).
 * 4. Mark the row reconciled (guarded on status='pending', so two
 *    concurrent reconcilers cannot double-mark), recording the local
 *    seq, the authority seq and the receipt.
 *
 * Local-only reconciliation (no authority client — the deployed state
 * until D-7) produces a locally verifiable receipt only: the event
 * is re-chained into the audit log and covered by the anchor. That
 * is NOT an independent receipt; the deliverable records it as a
 * residual. */
export type OutboxReconciliation = {
  examined: number;
  reconciled: number;
  alreadyReconciled: number;
  failed: number;
  stoppedAtEventId: string | null;
  failures: { eventId: string; error: string }[];
};
export async function reconcileEmergencyOutbox(db: Db, opts: { authority?: AuditAuthorityClient } = {}): Promise<OutboxReconciliation> {
  const pending = await db
    .select()
    .from(schema.emergencyOutbox)
    .where(eq(schema.emergencyOutbox.status, "pending"))
    .orderBy(schema.emergencyOutbox.id);
  let reconciled = 0;
  let alreadyReconciled = 0;
  const failures: { eventId: string; error: string }[] = [];
  for (const row of pending) {
    try {
      // Step 1 — crash-window dedupe: did an earlier run already
      // insert this event into the local audit log?
      const marker = `"emergency_event_id":"${row.eventId}"`;
      const existing = await db
        .select({ id: schema.auditEvents.id, seq: schema.auditEvents.seq })
        .from(schema.auditEvents)
        .where(sql`instr(${schema.auditEvents.afterJson}, ${marker}) > 0`)
        .limit(1);
      let localSeq: number;
      // Whether the local audit row pre-existed (crash-window dedupe)
      // or was inserted by this run. The outcome counters below are
      // incremented ONLY after the row is marked reconciled — a row
      // whose authority step fails must not be counted as reconciled
      // merely because its local insert succeeded.
      let localRowPreExisted = false;
      if (existing[0]) {
        localSeq = existing[0].seq;
        localRowPreExisted = true;
      } else {
        // Step 2 — insert into the local audit log first, so the
        // authority submission below carries the REAL local seq.
        const after = {
          ...(row.afterJson ? (JSON.parse(row.afterJson) as Record<string, unknown>) : {}),
          emergency_event_id: row.eventId,
          emergency_outbox_id: row.id,
          emergency_outbox_hash: row.hash,
        };
        const before = row.beforeJson ? JSON.parse(row.beforeJson) : null;
        const auditId = await writeAuditEvent(db, row.actor, row.action, row.entity, row.entityId, before, after);
        const seqRow = await db
          .select({ seq: schema.auditEvents.seq })
          .from(schema.auditEvents)
          .where(eq(schema.auditEvents.id, auditId))
          .limit(1);
        if (!seqRow[0]) throw new Error(`reconciled audit row ${auditId} for ${row.eventId} has no seq — refusing to mark reconciled`);
        localSeq = seqRow[0].seq;
      }
      // Step 3 — authority second (when configured), with the real
      // local seq. A resubmission after a lost ack returns the
      // original receipt (duplicate:true); a failure here leaves the
      // row pending for the next run, which reuses the audit row.
      // §17 Task B (migration 0027): the submission parameters are
      // recorded on the row BEFORE submitting, and a retry reuses
      // them verbatim. Re-fetching the authority head on retry would
      // send a different prevHash (the event itself is the head by
      // then) and the authority would 409 it as "same eventId,
      // different content" — the lost ack would be unrecoverable.
      let authoritySeq: number | null = null;
      let receipt: string | null = null;
      if (opts.authority) {
        const submitPrevHash = row.submittedPrevHash ?? (await opts.authority.head()).hash;
        const submitClientTs = row.submittedClientTs ?? new Date(row.createdAt).toISOString();
        if (row.submittedPrevHash == null) {
          try {
            await db
              .update(schema.emergencyOutbox)
              .set({ submittedPrevHash: submitPrevHash, submittedClientTs: submitClientTs })
              .where(eq(schema.emergencyOutbox.id, row.id));
          } catch {
            /* Best-effort: the submit below still uses these values;
               a retry without them falls back to a fresh head fetch. */
          }
        }
        const res = await opts.authority.submit({
          eventId: row.eventId,
          localSeq,
          actor: row.actor,
          action: row.action,
          entity: row.entity,
          entityId: row.entityId,
          beforeJson: row.beforeJson,
          afterJson: row.afterJson,
          prevHash: submitPrevHash,
          hash: row.hash,
          clientTs: submitClientTs,
        });
        if (!res.accepted) throw new Error(`audit authority refused event ${row.eventId}`);
        authoritySeq = res.authoritySeq;
        receipt = res.receipt;
      }
      // Step 4 — mark reconciled (guarded on status='pending').
      await db
        .update(schema.emergencyOutbox)
        .set({ status: "reconciled", localSeq, authoritySeq, receipt, reconciledAt: new Date() })
        .where(and(eq(schema.emergencyOutbox.id, row.id), eq(schema.emergencyOutbox.status, "pending")));
      // Only now — the row is fully reconciled — do the counters move.
      if (localRowPreExisted) alreadyReconciled++;
      else reconciled++;
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      try {
        await db
          .update(schema.emergencyOutbox)
          .set({ attempts: sql`${schema.emergencyOutbox.attempts} + 1`, lastError: msg })
          .where(eq(schema.emergencyOutbox.id, row.id));
      } catch {
        /* Bookkeeping must not mask the reconciliation failure. */
      }
      failures.push({ eventId: row.eventId, error: msg });
      break; // head-of-line: never reconcile a later event past a failed earlier one.
    }
  }
  return {
    examined: pending.length,
    reconciled,
    alreadyReconciled,
    failed: failures.length,
    stoppedAtEventId: failures[0]?.eventId ?? null,
    failures,
  };
}

/* ---------------- Tick startup audit (Section 17 Task B) ----------------
 * The tick's startup check, split from the entry gate. The old tick
 * called `assertStartupAnchorVerified` and THREW on failure, so an
 * audit outage meant the tick could not start at all — no settlement,
 * no auto-kill, no protective work of any kind (the sharpest edge of
 * F-16F-01). The tick now calls `assertTickStartupAudit` and CATCHES
 * the failure: the tick runs in protective-only mode instead (see
 * tickEngine/tickMeme in actions.ts). The check itself is latched per
 * process once it passes: a failure never latches, so the next tick
 * retries, and recovery after the authority returns happens on the
 * next healthy tick (startup recovery is deferred, never skipped —
 * its latch stays unset while protective-only).
 * The check covers BOTH modes: in production mode it is the
 * production gate; in off mode it is the armed-store gate + chain
 * (an off-mode deployment with a corrupt armed anchor store must
 * also enter protective-only mode, not crash inside recovery). */
let tickStartupAuditOk = false;
/** The config the latch was earned under (mode + anchor path + store
 * instance). A security-config re-pin — the test harness's model of
 * a process restart — invalidates the latch: T-02 latching healthy
 * must not let a later tick under a DIFFERENT config (fresh anchor
 * path, fresh store) skip verification (the §14 T-04 false-pass:
 * the stale latch let tickMeme run as healthy and a later gate threw
 * the expected error for the wrong reason). In production the config
 * is pinned once per process, so the key never changes there. */
let tickStartupAuditKey: { mode: string; path: string | null; store: unknown } | null = null;
export function isTickStartupAuditOk(): boolean {
  return tickStartupAuditOk;
}
export function resetTickStartupAudit(): void {
  tickStartupAuditOk = false;
  tickStartupAuditKey = null;
}
export async function assertTickStartupAudit(db: Db): Promise<void> {
  const cfg = getSecurityConfig();
  const key = { mode: cfg.mode, path: cfg.anchor.path, store: cfg.anchor.store };
  if (
    tickStartupAuditOk && tickStartupAuditKey &&
    tickStartupAuditKey.mode === key.mode &&
    tickStartupAuditKey.path === key.path &&
    tickStartupAuditKey.store === key.store
  ) return;
  await assertStartupAnchorVerified(db);
  await assertAuditAnchorHealthy(db);
  tickStartupAuditOk = true;
  tickStartupAuditKey = key;
}

export async function writeAuditEvent(
  db: Db,
  actor: string,
  action: string,
  entity: string,
  entityId: number | null,
  before: unknown,
  after: unknown,
): Promise<number> {
  // §14 T1 — concurrent-writer hardening (see `insertAuditEventRow`
  // below for the full note). busy_timeout is set first so the
  // fail-closed gate's reads also wait on locks instead of failing
  // instantly with SQLITE_BUSY when another writer holds the database.
  try {
    await db.run(sql`PRAGMA busy_timeout = 5000`);
  } catch {
    /* best-effort only: a busy connection still writes, it just fails fast on locks */
  }
  await assertAuditAnchorHealthy(db); // fail-closed gate (Task 2); no-op unless a persistent store is armed.
  const beforeJson = before === undefined ? "" : JSON.stringify(before);
  const afterJson = after === undefined ? "" : JSON.stringify(after);
  // §14 T1 — single-writer guard for seq allocation + the anchor
  // advance. The read-max → insert → advance sequence runs under an
  // in-process async mutex, so concurrent writers IN THIS PROCESS never
  // read the same max seq (no UNIQUE collisions, no retry exhaustion —
  // reproduced 2026-12-09: 20 concurrent in-process writers exhausted
  // the old 5-attempt immediate retry loop). Writers in OTHER processes
  // still collide on the shared file; for them the UNIQUE(seq) index +
  // the jittered-backoff retry below is the guard. The mutex is held
  // across the anchor advance too, so one call's commit and its anchor
  // record are adjacent in both the DB and the anchor file.
  return withAuditWriteLock(async () => {
    const inserted = await insertAuditEventRow(db, actor, action, entity, entityId, beforeJson, afterJson);
    // §14 T1: synchronous anchor advance. Before this change the anchor
    // was advanced ONLY by getHealth / reanchorAudit, so every event
    // committed to the DB sat in an unbounded unanchored window until the
    // next health read — and a tail truncation inside that window was
    // UNDETECTABLE (the truncated chain still verifies and the anchor
    // head is unchanged). Advancing here, in the same call that committed
    // the row, shrinks the window to the commit→putHead interval of this
    // call (one event, only if the process dies in between). The advance
    // is fail-closed: if the persistent store cannot record the new head
    // the write reports failure (the row stays committed and unanchored,
    // visible via getHealth unanchoredEvents and re-anchored by the next
    // successful advance) rather than silently leaving the event
    // unprotected. A concurrent writer having already anchored a newer
    // head is benign — the hash chain commits to our row — and is not
    // an error. The advance is told OUR seq (`advanceAuditAnchor(db,
    // inserted.seq)`) so it can advance to our own event when we are
    // the immediate next writer in a concurrent burst — see
    // `advanceAuditAnchor`.
    await advanceAuditAnchor(db, inserted.seq);
    return inserted.id;
  });
}

/** In-process single-writer guard for the audit write path: a promise-
 * chain mutex. Concurrent `writeAuditEvent` calls in this process queue
 * behind each other instead of racing on the same max seq. Cross-process
 * writers are NOT serialised by this (they share no memory) — they rely
 * on the UNIQUE(seq) index + the backoff retry in `insertAuditEventRow`
 * and on the anchor lock file in `FileAuditAnchorStore.putHead`. */
let auditWriteLock: Promise<void> = Promise.resolve();
async function withAuditWriteLock<T>(fn: () => Promise<T>): Promise<T> {
  let release!: () => void;
  const willLock = new Promise<void>((resolve) => {
    release = resolve;
  });
  const prev = auditWriteLock;
  auditWriteLock = prev.then(() => willLock);
  await prev;
  try {
    return await fn();
  } finally {
    release();
  }
}

/** Allocate a sequence and insert one audit row, atomically across
 * processes.
 *
 * §14 T1 — seq allocation under a single-writer guard. The old code
 * read MAX(seq) and inserted in two separate autocommit statements, so
 * two writers in different processes routinely read the same max and
 * collided on UNIQUE(seq); the immediate 5-attempt retry loop could be
 * exhausted under contention (reproduced 2026-12-09: a writer in the
 * 6-process hammer failed 0/5). The allocation now runs inside an
 * explicit `BEGIN IMMEDIATE` transaction: RESERVED is held from the
 * read through the insert, so no other writer can commit between them
 * and a UNIQUE(seq) collision is impossible while the lock is held.
 * A failed COMMIT leaves the transaction open in SQLite (a failed
 * COMMIT does NOT roll back), so every error path issues an explicit
 * ROLLBACK — note a ROLLBACK with no active transaction itself throws
 * SQLITE_ERROR, which is why the rollback is always best-effort
 * (try/catch). `busy_timeout` (set at the top of `writeAuditEvent`)
 * makes BEGIN/COMMIT wait on locks instead of failing instantly; the
 * outer retry with jittered backoff covers the residual case where
 * the lock cannot be acquired at all. */
async function insertAuditEventRow(
  db: Db,
  actor: string,
  action: string,
  entity: string,
  entityId: number | null,
  beforeJson: string,
  afterJson: string,
): Promise<{ id: number; seq: number }> {
  for (let attempt = 0; attempt < 5; attempt++) {
    let began = false;
    try {
      await db.run(sql`BEGIN IMMEDIATE`);
      began = true;
      const last = await db
        .select({ seq: schema.auditEvents.seq, hash: schema.auditEvents.hash })
        .from(schema.auditEvents)
        .orderBy(sql`${schema.auditEvents.seq} DESC`)
        .limit(1);
      const seq = (last[0]?.seq ?? 0) + 1;
      const prevHash = last[0]?.hash ?? "";
      const hash = sha256Hex(`${prevHash}|${seq}|${actor}|${action}|${entity}|${entityId ?? ""}|${beforeJson}|${afterJson}`);
      const inserted = await db
        .insert(schema.auditEvents)
        .values({ seq, actor, action, entity, entityId, beforeJson, afterJson, prevHash, hash, createdAt: new Date() })
        .returning({ id: schema.auditEvents.id });
      if (!inserted[0]) throw new Error("writeAuditEvent: insert returned no row");
      await db.run(sql`COMMIT`);
      began = false;
      return { id: inserted[0].id, seq };
    } catch (err) {
      // Never leave an open transaction behind: a failed COMMIT (or a
      // failed statement mid-transaction) keeps the connection inside a
      // write transaction, which would poison later reads on this
      // connection and could leave a hot journal at process exit.
      if (began) {
        try {
          await db.run(sql`ROLLBACK`);
        } catch {
          /* no transaction open, or the connection is gone: nothing to clear */
        }
      }
      if (attempt === 4) throw err;
      // Jittered backoff so contending writers desynchronise.
      await Bun.sleep(10 * 2 ** attempt + Math.random() * 20);
    }
  }
  throw new Error("writeAuditEvent: could not allocate audit sequence");
}

/* `advanceAuditAnchor` lives in auditAnchor.ts since §24 — see there. */

/* ---------------- Anchor provisioning-loss recovery (§16 Task B, S15-T4-R1) --
 * The EXPLICIT owner recovery procedure for a provisioned anchor that
 * was lost (anchor file deleted, emptied, or corrupt — the states the
 * provisioning marker proves). No automatic reinitialisation and no
 * automatic re-anchoring ever happens: `writeAuditEvent`, `getHealth`
 * and `reanchorAudit` all refuse while the loss stands, and only this
 * function — reached through the owner-only `recoverTruncatedAnchor`
 * action — restores the anchor, after proving the LOG is intact:
 *
 *   1. the audit hash chain verifies end to end (a broken chain
 *      cannot be blessed — restore the log from backup instead);
 *   2. a provisioning marker exists (never-provisioned stores use
 *      the normal reanchorAudit path, not this one);
 *   3. the current log head is AT OR PAST the marker seq (a log
 *      rolled back below the provisioned head means the log itself
 *      moved — restore from backup, do not re-anchor);
 *   4. the audit row at the marker seq still carries the marker hash
 *      (the anchored row the marker commits to must still be the row
 *      the marker saw — otherwise the log was tampered at the
 *      anchored row and re-anchoring would bless it).
 *
 * Only then does the store restart its anchor file at the current head
 * (`FileAuditAnchorStore.recoverAnchorFile`, which preserves a corrupt
 * file by renaming it), and only then is the recovery itself written
 * as an audit event (`anchor_truncation_recovered`) carrying the full
 * evidence of the original failure — lost seq/hash, file state,
 * preserved corrupt path — so the loss stays in the audit log even
 * after the anchor is healthy again. The recovered anchor file holds
 * one record (the current head); the intermediate anchor history is
 * gone by construction, and the recovery event says so. Events written
 * after the marker head and before the recovery are blessed by it —
 * exactly as a reanchorAudit would bless them — so the owner must
 * have confirmed the log against a backup (or another out-of-band
 * head record) BEFORE invoking this. That confirmation is a human
 * judgement this code cannot make; the action's `confirm` flag is the
 * owner asserting it was done.
 *
 * What this does NOT do: it cannot distinguish a log that was
 * truncated AND re-anchored... it cannot recover a log whose marker
 * was deleted together with the anchor file (no marker → no proof a
 * head was ever held — indistinguishable from never provisioned, the
 * FG-02-class residual the marker cannot close on the same disk), and
 * it cannot prove events appended after the marker head are
 * legitimate (at most one is explicable by the O-1 crash window;
 * more than one is a gap the owner must investigate — a gap >1
 * above the marker head does NOT block recovery here, but it IS
 * named in the recovery event's detail so the blessing is recorded). */
export type AnchorRecoveryResult = {
  anchoredSeq: number;
  hash: string;
  recoveryEventSeq: number;
  lostSeq: number;
  lostHash: string;
  fileState: "deleted" | "empty" | "corrupt";
  preservedPath: string | null;
  detail: string;
};

export async function recoverTruncatedAnchor(db: Db, opts: { confirm?: boolean } = {}): Promise<AnchorRecoveryResult> {
  if (opts.confirm !== true) {
    throw new AnchorVerificationError(
      "anchor recovery refused: the owner must pass confirm=true, asserting the audit log was verified against a backup or another out-of-band head record before recovery — recovery blesses every event written since the lost anchor head, and that blessing must be a deliberate owner decision, never a default",
    );
  }
  const store = getSecurityConfig().anchor.store ?? getAuditAnchorGate();
  if (!store || !store.persistent || !(store instanceof FileAuditAnchorStore)) {
    throw new AnchorVerificationError(
      "anchor recovery refused: no persistent file anchor store is configured — provisioning-loss recovery only applies to a file anchor store with a provisioning marker",
    );
  }
  const brokenAt = await verifyAuditChain(db);
  if (brokenAt !== null) {
    throw new AnchorVerificationError(
      `anchor recovery refused: audit hash chain broken at seq ${brokenAt} — restore the log from backup; the anchor is preserved as evidence`,
    );
  }
  const marker = store.readProvisioningMarker();
  if (!marker) {
    throw new AnchorVerificationError(
      "anchor recovery refused: no provisioning marker exists — the store was never provisioned; use the explicit owner reanchorAudit action instead",
    );
  }
  const head = await readAuditHead(db);
  if (!head) {
    throw new AnchorVerificationError(
      "anchor recovery refused: audit log is empty — nothing to anchor",
    );
  }
  if (head.seq < marker.seq) {
    throw new AnchorVerificationError(
      `anchor recovery refused: the audit log head (seq ${head.seq}) sits BELOW the provisioned anchor head (seq ${marker.seq}, hash ${marker.hash}) — the log itself was rolled back; restore the log from backup, do not re-anchor over it`,
    );
  }
  const markerRows = await db
    .select({ hash: schema.auditEvents.hash })
    .from(schema.auditEvents)
    .where(eq(schema.auditEvents.seq, marker.seq))
    .limit(1);
  if (!markerRows[0] || markerRows[0].hash !== marker.hash) {
    throw new AnchorVerificationError(
      `anchor recovery refused: the audit row at the provisioned seq ${marker.seq} does not carry the marker hash ${marker.hash} (row ${markerRows[0] ? `hash ${markerRows[0].hash}` : "is gone"}) — the log was tampered at the anchored row; restore the log from backup, do not re-anchor over it`,
    );
  }
  const recovered = await store.recoverAnchorFile(head);
  const gapSinceMarker = head.seq - marker.seq;
  const detail =
    `audit anchor recovered after a provisioning loss: anchor file was ${recovered.fileState} after provisioning to seq ${recovered.lostSeq} (hash ${recovered.lostHash}); anchor restarted at the current head seq ${head.seq}` +
    (recovered.preservedPath ? `; the corrupt anchor file was preserved as ${recovered.preservedPath}` : "") +
    (gapSinceMarker > 1
      ? `; WARNING: this recovery blesses ${gapSinceMarker} event(s) written since the lost anchor head (at most 1 is explicable by a crash in the commit→anchor window) — the log was verified against a backup by the owner before recovery`
      : gapSinceMarker === 1
        ? `; 1 event was written since the lost anchor head (the O-1 crash window)`
        : `; no events were written since the lost anchor head`);
  const recoveryEventId = await writeAuditEvent(
    db,
    "owner",
    "anchor_truncation_recovered",
    "audit_anchor",
    null,
    { lostSeq: recovered.lostSeq, lostHash: recovered.lostHash, fileState: recovered.fileState, preservedPath: recovered.preservedPath },
    { anchoredSeq: head.seq, hash: head.hash, gapSinceMarker, detail },
  );
  const recoveryRows = await db
    .select({ seq: schema.auditEvents.seq })
    .from(schema.auditEvents)
    .where(eq(schema.auditEvents.id, recoveryEventId))
    .limit(1);
  return {
    anchoredSeq: head.seq,
    hash: head.hash,
    recoveryEventSeq: recoveryRows[0]?.seq ?? head.seq + 1,
    lostSeq: recovered.lostSeq,
    lostHash: recovered.lostHash,
    fileState: recovered.fileState,
    preservedPath: recovered.preservedPath,
    detail,
  };
}

/* ---------------- Unanchored-tail reconciliation (§16 Task C, O-1) ------
 * The O-1 window (commit → anchor advance) leaves at most one event
 * committed but unanchored when the process dies in between. That
 * event is indistinguishable from a single forged event — same seq,
 * same hash chain, same content shape — so no check on this log can
 * tell them apart (GAP-02/GAP-03, §15). What code CAN do, and this
 * function does, is reconcile the tail deterministically at startup:
 *
 * - gap 0: nothing to do.
 * - gap 1, chain intact, anchored row intact: HEAL — advance the
 *   anchor to the current head. This is the crash-heal path §14 T1's
 *   14T-9c3 requires (the next write would do the same); doing it at
 *   startup means a restarted worker does not carry a stranded event
 *   indefinitely, and the heal is recorded in the returned result
 *   (the event itself is not rewritten — the anchor advance IS the
 *   record that the tail was reconciled).
 * - gap >1: REFUSE — at most one foreign event is explicable by one
 *   crash; a larger gap is direct-SQL writes or forgery, and the
 *   anchor must not advance over it (Critical audit-anchor-gap stands
 *   in verifyFullIntegrity; the entry gate blocks).
 * - store unavailable / anchor verification failed / no anchor:
 *   REFUSE or SKIP — reconciliation never invents an anchor, never
 *   re-anchors a store it cannot read, and never touches a
 *   never-provisioned store.
 *
 * This narrows O-1 from "a stranded event sits unanchored until the
 * next write or health read happens to advance it" to "a stranded
 * event is healed at the next startup, and a gap that cannot be a
 * crash is refused loudly". It does NOT eliminate the window: between
 * the commit and the advance the event is still unanchored, and a
 * single forged event is still indistinguishable from a crash (see
 * evidence/section16-c-o1-window.md for the full evaluation, the
 * crash matrix, and why elimination needs an authority outside this
 * process). Wired into `runStartupRecoveryOnce` below, so the first
 * tick per process reconciles the tail before any new entry is
 * attempted; a refusal there does not block pending-execution
 * recovery (which has its own audit gate), but the result is returned
 * so the tick can log it. */
export type AnchorTailReconciliation =
  | { action: "healed"; healedSeq: number; anchoredSeq: number; detail: string }
  | { action: "none"; detail: string }
  | { action: "skipped"; reason: string; detail: string }
  | { action: "refused"; reason: string; detail: string };

export async function reconcileUnanchoredAuditTail(db: Db, store?: AuditAnchorStore): Promise<AnchorTailReconciliation> {
  const s = store ?? getAuditAnchorGate();
  if (!s || !s.persistent) {
    return { action: "skipped", reason: "no-persistent-store", detail: "no persistent anchor store is armed — the unanchored tail cannot be reconciled against an in-memory store" };
  }
  const status = await verifyAnchorStatus(db, s);
  if (status.status === "store-unavailable") {
    return { action: "refused", reason: "store-unavailable", detail: `audit anchor store unavailable: ${status.detail} — tail reconciliation refused, the anchor must be restored first` };
  }
  if (status.status === "failed") {
    return { action: "refused", reason: "anchor-failed", detail: `audit anchor verification failed: ${status.detail} — tail reconciliation refused` };
  }
  if (status.status === "no-anchor") {
    return { action: "skipped", reason: "no-anchor", detail: `no audit anchor established (log has ${status.currentSeq} event(s)) — reconciliation never invents an anchor; the owner establishes one explicitly` };
  }
  if (status.unanchoredCount === 0) {
    return { action: "none", detail: `anchor seq ${status.anchoredSeq} already covers the log head seq ${status.currentSeq} — no unanchored tail` };
  }
  if (status.unanchoredCount > 1) {
    return {
      action: "refused",
      reason: "anchor-gap",
      detail: `${status.unanchoredCount} audit event(s) sit above the anchored head (anchor seq ${status.anchoredSeq}, log seq ${status.currentSeq}) without an anchor advance — at most 1 is explicable by a crash in the commit→anchor window; refusing to advance the anchor over events that arrived outside the guarded write path`,
    };
  }
  const brokenAt = await verifyAuditChain(db);
  if (brokenAt !== null) {
    return { action: "refused", reason: "chain-broken", detail: `audit hash chain broken at seq ${brokenAt} — tail reconciliation refused` };
  }
  try {
    await advanceAuditAnchor(db);
  } catch (e) {
    return { action: "refused", reason: "advance-failed", detail: `anchor advance failed while healing the unanchored tail: ${e instanceof Error ? e.message : String(e)}` };
  }
  return {
    action: "healed",
    healedSeq: status.currentSeq,
    anchoredSeq: status.currentSeq,
    detail: `healed the unanchored tail: 1 event (seq ${status.currentSeq}) sat above the anchored head (seq ${status.anchoredSeq}) — consistent with a crash in the commit→anchor window (O-1) or a single foreign event, which are indistinguishable on this log; the anchor now covers seq ${status.currentSeq}`,
  };
}

/* ---------------- Shared execution (T-03) ---------------- */

export type EntryRequest = {
  server: "forex" | "meme";
  decisionId: number | null; // NULL for manual origin; never fabricated
  idempotencyKey: string; // caller-generated, globally unique per attempt
  origin: "council" | "solo" | "manual" | "launch";
  asset: string; // pair (Forex) or coin (Meme)
  direction: "buy" | "sell";
  agentId: number | null;
  agentName: string;
  maxOpenPositions?: number; // advisory pre-check cap; DB CHECK enforces
  tokenAddress?: string; // Meme launches
  // Forex sizing (ignored for Meme)
  lotSize?: number;
  entryPrice: number;
  stopLoss?: number | null;
  takeProfit?: number | null;
  // Meme sizing (ignored for Forex)
  notionalUsd?: number;
  quantity?: number;
  stopLossPrice?: number | null;
  takeProfitPrice?: number | null;
  // Risk record (T-06): requested vs effective, recorded per position.
  requestedRiskUsd?: number | null;
  effectiveRiskUsd?: number | null;
  requestedRiskPct?: number | null;
  effectiveRiskPct?: number | null;
  monetaryRiskUsd?: number | null;
  conversionRate?: number | null;
  conversionAt?: Date | number | null;
  // T-05 price provenance (REQUIRED — fail-closed): the quote this
  // entry price came from. Missing provenance rejects the entry.
  price?: QuoteProvenance;
  // T-08 council provenance: 'ai' (all votes live), 'mixed' (>=1 live),
  // 'fallback' (zero live votes — rules-only authorisation required),
  // 'research' (virality research vote). Defaults to 'ai' only for
  // manual entries priced from a live quote; council callers must pass
  // the classified provenance.
  provenance?: Provenance | "research";
  // T-06 Case D: reduced-risk execution is DISABLED unless the caller
  // passes allowReducedRisk=true with an explicit owner approval
  // recorded by the caller (audit event). Default false.
  allowReducedRisk?: boolean;
};

export type EntryResult =
  | { ok: true; positionId: number; replayed: boolean }
  | { ok: false; reason: string; replayed: boolean; positionId?: number };

const MAX_OPEN_POSITIONS = 3;

export async function executeEntry(ctx: Ctx, req: EntryRequest): Promise<EntryResult> {
  // §28 fix2b (F-R123-2/RT-C06): NO self-admission. Admission
  // comes only from a genuine require* guard with the platform
  // viewer (tick handlers: requireOwnerOrSchedule; manual/solo
  // handlers: requireOwner — traced in the fix2b report). A
  // fabricated viewer that never passed a guard mints no proof
  // and is refused here, before any write (including the
  // execution-request row and the replay oracle).
  {
    const entryCaller = verifyCallerProof(callerProof(ctx));
    if (!["owner_human", "owner_agent", "schedule"].includes(entryCaller.cls)) {
      return { ok: false, reason: `caller_unverified — executeEntry requires a guard-admitted owner or schedule platform viewer (caller class ${entryCaller.cls}); direct entry-point invocation with a fabricated viewer is refused`, replayed: false };
    }
  }
  const db = ctx.db<typeof schema>() as unknown as Db;
  // Section 17 Task B — an entry is Class 2 RISK-INCREASING (see
  // MUTATION_INVENTORY). The classification is asserted here so a
  // reclassification in the inventory breaks loudly at runtime
  // instead of silently widening this gate.
  requireMutationClass("execute_entry", "risk_increasing");
  // Section 14 Task 2: the production gate runs BEFORE the idempotency
  // insert — creating the execution request is itself a protected
  // write, and a replay during an anchor outage is refused (fail-closed;
  // the original outcome stays durable and the replay can be retried
  // after the anchor is restored). No-op unless production mode is on.
  await assertProductionGate(db);
  if (!req.idempotencyKey) return { ok: false, reason: "idempotency_key required", replayed: false };
  if (!Number.isFinite(req.entryPrice) || req.entryPrice <= 0) {
    return { ok: false, reason: "invalid entry price", replayed: false };
  }
  // Replay-first (read-only): a replay creates no new entry and writes
  // nothing, so it is answered BEFORE the audit gate — a broken chain
  // or a down audit store must not destroy already-committed outcomes
  // (13C-21 / s14-t4 GB matrix: the replay still returns the original).
  // The production gate above still runs first (Section 14 Task 2: a
  // replay during a production anchor outage is refused), so this
  // pre-lookup only softens the AUDIT gate, whose job is to stop NEW
  // unaudited mutations, not to re-litigate committed ones. The
  // onConflictDoNothing insert below keeps its replay branch as the
  // race safety net for two callers racing on the same key.
  {
    const prior = await db
      .select()
      .from(schema.executionRequests)
      .where(eq(schema.executionRequests.idempotencyKey, req.idempotencyKey))
      .limit(1);
    const row = prior[0];
    if (row) {
      if (row.status === "committed" && row.positionId) return { ok: true, positionId: row.positionId, replayed: true };
      return { ok: false, reason: row.rejectionReason ?? "previously rejected", replayed: true, positionId: row.positionId ?? undefined };
    }
  }
  // §15 T3 (R-3): verify audit writability BEFORE the idempotency
  // insert — a rejection below audits via `reject()`, and a rejection
  // whose audit write throws used to surface as a throw instead of a
  // clean {ok:false}. The gate makes that a between-gate-and-write
  // failure only; `reject()` still never throws (see below).
  // Surface: executeEntry returns result objects, and councils call it
  // in a hot path — a gate failure here is a clean {ok:false}, never a
  // throw (a throw would crash the council/tick). No write has happened
  // yet (the gate runs before the idempotency insert), so the refusal
  // is complete: nothing lands unaudited. The fall-through to the
  // integrity gate preserves the established rejection reasons — e.g.
  // a tail-truncated anchor still reports "audit-anchor-failed" and a
  // tampered chain still reports "audit-chain-broken" (13C-18/19) —
  // instead of the gate's own message. Only the production gate above
  // still throws (Section 14 Task 2 behaviour, unchanged).
  try {
    await assertAuditWritable(db);
  } catch (gateErr) {
    if (gateErr instanceof AuditWriteUnavailableError || gateErr instanceof AnchorVerificationError) {
      const gate = await checkEntryIntegrityGate(db);
      if (gate.blocked) {
        return { ok: false, reason: `critical integrity discrepancy — new entries blocked: ${gate.reasons.join("; ")}`, replayed: false };
      }
      return { ok: false, reason: `audit unavailable — entry refused before any write: ${gateErr instanceof Error ? gateErr.message : String(gateErr)}`, replayed: false };
    }
    throw gateErr;
  }

  // 1. Durable execution request (C-8.4): create pending, or replay.
  const existing = await db
    .insert(schema.executionRequests)
    .values({
      idempotencyKey: req.idempotencyKey,
      server: req.server,
      decisionId: req.decisionId,
      asset: req.asset,
      direction: req.direction,
      origin: req.origin,
      status: "pending",
      createdAt: new Date(),
      updatedAt: new Date(),
    })
    .onConflictDoNothing()
    .returning({ id: schema.executionRequests.id, status: schema.executionRequests.status, positionId: schema.executionRequests.positionId, rejectionReason: schema.executionRequests.rejectionReason });
  if (!existing[0]) {
    // Idempotency replay: return the original outcome, never re-execute.
    const prior = await db
      .select()
      .from(schema.executionRequests)
      .where(eq(schema.executionRequests.idempotencyKey, req.idempotencyKey))
      .limit(1);
    const row = prior[0];
    if (!row) return { ok: false, reason: "execution request lookup failed", replayed: true };
    if (row.status === "committed" && row.positionId) return { ok: true, positionId: row.positionId, replayed: true };
    return { ok: false, reason: row.rejectionReason ?? "previously rejected", replayed: true, positionId: row.positionId ?? undefined };
  }
  const requestId = existing[0].id;

  const reject = async (reason: string): Promise<EntryResult> => {
    await db
      .update(schema.executionRequests)
      .set({ status: "rejected", rejectionReason: reason, updatedAt: new Date() })
      .where(eq(schema.executionRequests.id, requestId));
    // §15 merged (T3 R-3 + T4): a rejection must surface as a clean
    // {ok:false}, never as a throw from its own audit write. The
    // pre-mutation gate above already verified audit writability, so a
    // throw here means the audit store failed BETWEEN the gate and this
    // write. The rejection row above is the durable record (status +
    // reason); the audit event is best-effort here on purpose: when the
    // anchor store is corrupt/unavailable, EVERY audit write throws —
    // and a throwing reject() would turn a clean, already-recorded
    // entry refusal into an exception that aborts the whole council /
    // tick (runCouncil only handles { ok: false }, it does not catch a
    // throw from executeEntry). The missing audit event is itself
    // visible in health (the anchor outage is a Critical
    // discrepancy), so swallowing the audit failure keeps the failure
    // loud without crashing the tick. Best-effort: leave the request
    // rejected rather than reverting it to pending, which would invite
    // a re-execution of a gate that already refused it.
    try {
      await writeAuditEvent(db, req.agentName, "execution_rejected", "execution_requests", requestId, null, { reason, ...req, entryPrice: req.entryPrice });
    } catch {
      /* rejection already recorded above; audit loss is surfaced by health */
    }
    return { ok: false, reason, replayed: false };
  };

  // (0) Critical-integrity gate (Task 3): a proven Critical discrepancy
  // blocks NEW entries, fail-closed. Runs after the idempotency replay
  // above (a replay creates no new entry) and before every other gate.
  // The rejection is audited like any other gate rejection. The gate
  // is scoped to this entry's server (§15 T4): a meme-only Critical
  // must not block a forex entry, and vice versa; "shared" Criticals
  // (audit log, ledgers, triggers, indexes) block both.
  {
    const gate = await checkEntryIntegrityGate(db, req.server);
    if (gate.blocked) {
      return reject(`critical integrity discrepancy — new entries blocked: ${gate.reasons.join("; ")}`);
    }
  }

  // (§24-AB, gate (0b) — AUTHORITY: a fully consistent local forgery
  // (R6-2) passes the integrity gate above, so the local pass is not
  // sufficient. In strict mode the freeze state must also verify
  // against the independent authority (signed receipts + signed head
  // + state/ledger cross-check). No verifier registered → no-op.
  {
    const authGate = await checkEntryAuthorityGate(db, req.server);
    if (authGate.blocked) {
      return reject(`freeze state not verified against the independent audit authority — new entries blocked: ${authGate.reasons.join("; ")}`);
    }
  }

  // --- T-05/T-06/T-07/T-08 insertion-boundary gates. Every gate is
  // re-checked HERE, immediately before insertion (C-8.3 pattern), so
  // a permission revoked or a breaker tripped while a council was
  // deliberating still blocks the entry. Each rejection is audited.
  const assetClass = req.origin === "launch" ? "launch" : req.server === "forex" ? "forex" : "meme";

  // (§23, gate (e) — FREEZE, checked FIRST so a frozen entry reports the
  // freeze reason ahead of every incidental reason. Advisory re-read:
  // this read alone does not authorise anything — the BINDING
  // enforcement is the in-transaction freeze check inside
  // MutationService.executeMutation (step 3 below), which re-reads the
  // freeze state — with the §24 D-5 transition-ledger cross-check —
  // in the same BEGIN IMMEDIATE transaction as the position insert.
  // The pos_frz / mpos_frz guard triggers from migration 0029 were
  // deleted by migration 0030 (§24, REG-S23-1 closed): entry
  // enforcement no longer depends on any trigger.
  // A missing/corrupt/unreadable freeze state refuses (D-1/D-2/D-6) —
  // it is never read as "not frozen". (§24 R6-1: the read also replays
  // the transition ledger for the scopes this entry depends on, so a
  // checksum-valid flip with no transition row refuses here too —
  // the same check the MutationService performs in-transaction. The
  // residual window is the flip landing between this read and the
  // batch below; only the Phase 1 MigrationService migration closes
  // it, and the pos_frz/mpos_frz triggers still backstop a genuine
  // freeze engaging in that window.)
  {
    let snap;
    try {
      const rows = await db.select().from(schema.freezeState);
      snap = validateFreezeRows(rows as unknown as Record<string, unknown>[]);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      return reject(`freeze state unreadable — entry refused (fail-closed): ${detail}`);
    }
    try {
      const scopes = decisionScopes(req.server);
      const transRows = await db.select().from(schema.freezeTransitions);
      const transitions: FreezeLedgerTransition[] = transRows
        .filter((t) => (scopes as string[]).includes(t.scope))
        .map((t) => ({
          id: t.id,
          transitionId: t.transitionId,
          scope: t.scope as "global" | "forex" | "meme",
          prevActive: t.prevActive,
          newActive: t.newActive,
          prevVersion: t.prevVersion,
          newVersion: t.newVersion,
          operationId: t.operationId,
          result: t.result,
          createdAt: t.createdAt instanceof Date ? t.createdAt.getTime() : (t.createdAt as unknown as number),
        }));
      const opIds = [...new Set(transitions.map((t) => t.operationId))];
      // Only committed intents count; the replay treats a missing
      // intent row as a discrepancy (D-5). (An intent in any other
      // state is not committed, so it is simply absent from the set.)
      const committedIds = new Set<string>();
      if (opIds.length > 0) {
        const states = await db.select({ operationId: schema.operationIntents.operationId, state: schema.operationIntents.state }).from(schema.operationIntents).where(inArray(schema.operationIntents.operationId, opIds));
        for (const r of states) if (r.state === "committed") committedIds.add(r.operationId);
      }
      const mismatches = replayFreezeLedger(snap, transitions, committedIds, scopes);
      if (mismatches.length > 0) {
        return reject(`freeze ledger mismatch — entry refused (fail-closed): ${mismatches.join(" | ")}`);
      }
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      return reject(`freeze state unreadable — entry refused (fail-closed): ${detail}`);
    }
    const frozen = req.server === "forex" ? snap.effective.forex : snap.effective.meme;
    if (frozen) {
      const scope = snap.global.active ? "global" : req.server;
      return reject(`freeze_active:${scope} — trading is frozen (${scope} freeze active${snap.global.active ? "; global freeze" : ""}); no new entries until the owner-human releases it`);
    }
  }
  // (a) Kill switch (T-06 unified semantics): engage blocks entries at
  // the insertion boundary, not only at tick start.
  {
    const acctTable = req.server === "forex" ? schema.account : schema.memeAccount;
    const acctRows = await db.select({ killSwitch: acctTable.killSwitch }).from(acctTable).where(eq(acctTable.id, 1)).limit(1);
    if (acctRows[0]?.killSwitch === 1) return reject("kill switch engaged — no new entries");
  }
  // (b) Circuit breaker (T-07/AT-12): platform / class / asset blocking
  // derived from committed trip rows + reset events.
  {
    const blocked = await isExecutionBlocked(db, req.server, req.asset, assetClass, Date.now());
    if (blocked) return reject(`circuit breaker blocks ${blocked} — entry rejected`);
  }
  // (c) Price provenance + freshness (T-05): missing provenance or a
  // stale / fallback-derived quote rejects the entry. Never substitute
  // another price.
  {
    if (!req.price) return reject("price provenance missing — entry rejected (fail-closed)");
    const fresh = assertFreshQuote(req.price, { allowFallback: false });
    if (!fresh.ok) return reject(`price inadmissible — ${fresh.reason}`);
    if (req.price.price !== req.entryPrice) return reject("entry price does not match the provenanced quote price");
  }
  // (d) Rules-only authorisation (T-08/AT-13, C-8.3): pure-fallback
  // councils may execute ONLY when the owner explicitly authorised
  // rules-only execution. Re-checked here, immediately before insert.
  if (req.provenance === "fallback") {
    const perm = await db
      .select({ enabled: schema.executionPermissions.enabled })
      .from(schema.executionPermissions)
      .where(eq(schema.executionPermissions.key, "rules_only"))
      .limit(1);
    if (perm[0]?.enabled !== 1) {
      return reject("rules-only execution not authorised by the owner — fallback council cannot execute");
    }
  }

  // 2. Advisory pre-checks (the DB CHECK is the enforcement, I-3).
  try {
    const ledger = await db
      .select()
      .from(schema.exposureLedger)
      .where(eq(schema.exposureLedger.server, req.server))
      .limit(1);
    if (!ledger[0]) return reject("exposure ledger row missing");
    if (ledger[0].openCount >= (req.maxOpenPositions ?? MAX_OPEN_POSITIONS)) return reject("max open positions reached");
    const table = req.server === "forex" ? schema.positions : schema.memePositions;
    const assetCol = req.server === "forex" ? schema.positions.pair : schema.memePositions.coin;
    const openSame = await db
      .select({ id: table.id })
      .from(table)
      .where(and(eq(assetCol as never, req.asset as never), eq(table.status, "open"), eq(table.direction, req.direction as never)))
      .limit(1);
    if (openSame[0]) return reject("open position already exists for asset+direction");
  } catch (err) {
    return reject(`exposure pre-check failed: ${err instanceof Error ? err.message : String(err)}`);
  }

  // 3. §24: the insertion boundary runs inside
  //    MutationService.executeMutation — the freeze decision, the
  //    insertion-boundary re-checks, the position insert and the
  //    execution-request commit are ONE BEGIN IMMEDIATE transaction
  //    (operationId = idempotencyKey, inventoryId "execute_entry").
  //    The advisory pre-gates above still run first so a refusal
  //    carries its specific reason; the revalidate() checks below are
  //    the BINDING enforcement: a freeze engaging, a breaker tripping,
  //    a permission revoked, or the kill switch engaging after the
  //    advisory read is refused here, in-transaction, before any
  //    position row exists. The durable pending execution request
  //    (step 1, C-8.4) already exists, so a crash between the request
  //    insert and this commit leaves a pending request that startup
  //    recovery abandons — the pre-§24 shape is preserved.
  //    The service audit row (action "position_opened") replaces the
  //    post-insert writeAuditEvent call: the audit row, the intent row
  //    and the position insert commit together. The service advances
  //    the audit anchor to the new row post-commit (L-S19-1 anchor
  //    half closed in §24 — the advance runs outside the retry loop,
  //    fail-closed). The service audit row's entityId
  //    is the new position id (resolveEntityId — the verifier keys
  //    position_opened events by positions:<id>); the position id is
  //    also in afterJson and in the committed execution_requests row,
  //    which remains the durable link from idempotency key to position.
  const raw = (db as unknown as { $client?: RawClient }).$client;
  if (!raw || typeof raw.execute !== "function") {
    return reject("MutationService unavailable: no raw libsql client on this database connection");
  }
  const nowMs = Date.now();
  let positionId: number | null = null;
  // Re-read the insertion-boundary gates inside the transaction.
  // Every check throws MUTATION_REFUSED with the specific reason so
  // executeEntry can record it as a durable rejection (via reject()).
  const revalidateEntry = async (tx: TxClient): Promise<void> => {
    // (e') Freeze is enforced by the service itself
    // (assertFreezeForMutation, in-transaction, D-5 ledger cross-check)
    // — no re-read here.
    // (a') Kill switch.
    const acctTable = req.server === "forex" ? "account" : "meme_account";
    const ks = (
      await tx.execute({ sql: `SELECT kill_switch FROM ${acctTable} WHERE id = 1`, args: [] })
    ).rows[0] as { kill_switch: number } | undefined;
    if (ks?.kill_switch === 1) throw new Error("MUTATION_REFUSED: kill switch engaged — no new entries");
    // (b') Circuit breaker, derived from committed trip + reset rows.
    const tripRowsRaw = (
      await tx.execute("SELECT id, server, asset, asset_class, scope, overshoot_ratio, trigger_price, fill_price, tripped_at FROM breaker_trips")
    ).rows as Record<string, number | string | null>[];
    const resetRowsRaw = (
      await tx.execute("SELECT scope, server, asset, asset_class, created_at FROM breaker_resets")
    ).rows as Record<string, number | string | null>[];
    const tripRows: TripRow[] = tripRowsRaw.map((t) => ({
      id: Number(t.id),
      server: String(t.server),
      asset: String(t.asset),
      assetClass: String(t.asset_class),
      scope: String(t.scope),
      overshootRatio: t.overshoot_ratio == null ? null : Number(t.overshoot_ratio),
      triggerPrice: t.trigger_price == null ? null : Number(t.trigger_price),
      fillPrice: t.fill_price == null ? null : Number(t.fill_price),
      trippedAt: new Date(Number(t.tripped_at)),
    }));
    const derived = deriveBlocking(
      tripRows,
      resetRowsRaw.map((r) => ({
        scope: String(r.scope),
        server: r.server == null ? null : String(r.server),
        asset: r.asset == null ? null : String(r.asset),
        assetClass: r.asset_class == null ? null : String(r.asset_class),
        createdAt: new Date(Number(r.created_at)),
      })),
      nowMs,
    );
    if (derived.platformBlocked) throw new Error("MUTATION_REFUSED: circuit breaker blocks platform — entry rejected");
    if (derived.blockedClasses.includes(assetClass)) throw new Error(`MUTATION_REFUSED: circuit breaker blocks class:${assetClass} — entry rejected`);
    if (derived.blockedAssets.includes(req.asset)) throw new Error(`MUTATION_REFUSED: circuit breaker blocks asset:${req.asset} — entry rejected`);
    // (c') Price provenance + freshness (pure; no DB read).
    if (!req.price) throw new Error("MUTATION_REFUSED: price provenance missing — entry rejected (fail-closed)");
    const fresh = assertFreshQuote(req.price, { allowFallback: false });
    if (!fresh.ok) throw new Error(`MUTATION_REFUSED: price inadmissible — ${fresh.reason}`);
    if (req.price.price !== req.entryPrice) throw new Error("MUTATION_REFUSED: entry price does not match the provenanced quote price");
    // (d') Rules-only authorisation (fallback provenance only).
    if (req.provenance === "fallback") {
      const perm = (
        await tx.execute({ sql: "SELECT enabled FROM execution_permissions WHERE `key` = 'rules_only' LIMIT 1", args: [] })
      ).rows[0] as { enabled: number } | undefined;
      if (perm?.enabled !== 1) throw new Error("MUTATION_REFUSED: rules-only execution not authorised by the owner — fallback council cannot execute");
    }
    // (2') Exposure pre-checks (the DB CHECK on the ledger is the
    // enforcement, I-3; these reads give the specific refusal reason).
    const ledger = (
      await tx.execute({ sql: "SELECT open_count FROM exposure_ledger WHERE server = ? LIMIT 1", args: [req.server] })
    ).rows[0] as { open_count: number } | undefined;
    if (!ledger) throw new Error("MUTATION_REFUSED: exposure ledger row missing");
    if (ledger.open_count >= (req.maxOpenPositions ?? MAX_OPEN_POSITIONS)) throw new Error("MUTATION_REFUSED: max open positions reached");
    const assetCol = req.server === "forex" ? "pair" : "coin";
    const posTable = req.server === "forex" ? "positions" : "meme_positions";
    const openSame = (
      await tx.execute({
        sql: `SELECT id FROM ${posTable} WHERE ${assetCol} = ? AND status = 'open' AND direction = ? LIMIT 1`,
        args: [req.asset, req.direction],
      })
    ).rows[0];
    if (openSame) throw new Error("MUTATION_REFUSED: open position already exists for asset+direction");
  };
  try {
    const res = await executeMutation(raw, {
      operationId: req.idempotencyKey,
      actor: req.agentName,
      // §26 R25-2: the entry carries the invoking handler's caller
      // proof (owner for manual/solo entries, schedule for the tick
      // council). The service refuses an absent caller for
      // execute_entry — the old caller-less shape let a direct
      // executeMutation call smuggle arbitrary SQL under this id.
      // Every production caller runs under requireOwner /
      // requireOwnerOrSchedule, so ctx.viewer is always present.
      caller: callerProof(ctx, { binding: { inventoryId: "execute_entry", client: raw } }),
      action: "position_opened",
      entity: req.server === "forex" ? "positions" : "meme_positions",
      entityId: null,
      beforeJson: JSON.stringify({ idempotencyKey: req.idempotencyKey, server: req.server, asset: req.asset, direction: req.direction }),
      afterJson: JSON.stringify({ ...req, entryPrice: req.entryPrice, positionId: null }),
      // §24: the static afterJson above is captured before mutate runs
      // (positionId is still null); the resolved one below is written
      // to the audit row after mutate, with the real position id.
      resolveAfterJson: () => JSON.stringify({ ...req, entryPrice: req.entryPrice, positionId }),
      mutationClass: "risk_increasing",
      freezeScope: req.server,
      inventoryId: "execute_entry",
      // §24: the audit row's entityId is the new position id — the
      // integrity verifier keys position_opened events by
      // `positions:<id>` / `meme_positions:<id>`, so a null entityId
      // would be a critical position-opened-event-missing
      // discrepancy that blocks entries. The id is only known after
      // the insert inside mutate, so it is resolved after mutate.
      resolveEntityId: () => positionId,
      revalidate: revalidateEntry,
      mutate: async (tx) => {
        if (req.server === "forex") {
          const ins = await tx.execute({
            sql: "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, stop_loss, take_profit, pnl, status, decision_id, idempotency_key, origin, requested_risk_usd, effective_risk_usd, requested_risk_pct, effective_risk_pct, monetary_risk_usd, conversion_rate, conversion_at, price_source, price_at, opened_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id",
            args: [
              req.agentId, req.agentName, req.asset, req.direction, req.lotSize ?? 0.1, req.entryPrice,
              req.stopLoss ?? null, req.takeProfit ?? null, 0, "open", req.decisionId, req.idempotencyKey, req.origin,
              req.requestedRiskUsd ?? null, req.effectiveRiskUsd ?? null, req.requestedRiskPct ?? null, req.effectiveRiskPct ?? null,
              req.monetaryRiskUsd ?? req.effectiveRiskUsd ?? null, req.conversionRate ?? null,
              req.conversionAt ?? null, req.price?.source ?? null, req.price ? req.price.priceAtMs : null, nowMs,
            ],
          });
          const id = (ins.rows[0] as { id: number } | undefined)?.id;
          if (!id) throw new Error("position insert returned no id");
          positionId = id;
        } else {
          const ins = await tx.execute({
            sql: "INSERT INTO meme_positions (agent_id, agent_name, coin, token_address, direction, notional_usd, quantity, entry_price, stop_loss_price, take_profit_price, pnl, status, decision_id, idempotency_key, origin, requested_risk_usd, effective_risk_usd, requested_risk_pct, effective_risk_pct, monetary_risk_usd, conversion_rate, conversion_at, price_source, price_at, opened_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id",
            args: [
              req.agentId, req.agentName, req.asset, req.tokenAddress ?? "", req.direction,
              req.notionalUsd ?? 0, req.quantity ?? 0, req.entryPrice, req.stopLossPrice ?? null, req.takeProfitPrice ?? null,
              0, "open", req.decisionId, req.idempotencyKey, req.origin,
              req.requestedRiskUsd ?? null, req.effectiveRiskUsd ?? null, req.requestedRiskPct ?? null, req.effectiveRiskPct ?? null,
              req.monetaryRiskUsd ?? req.effectiveRiskUsd ?? null, req.conversionRate ?? null,
              req.conversionAt ?? null, req.price?.source ?? null, req.price ? req.price.priceAtMs : null, nowMs,
            ],
          });
          const id = (ins.rows[0] as { id: number } | undefined)?.id;
          if (!id) throw new Error("position insert returned no id");
          positionId = id;
        }
        await tx.execute({
          sql: "UPDATE execution_requests SET status = 'committed', position_id = ?, updated_at = ? WHERE id = ? AND status = 'pending'",
          args: [positionId, nowMs, requestId],
        });
      },
      effectCheck: async (tx) => {
        const row = (
          await tx.execute({
            sql: "SELECT position_id FROM execution_requests WHERE idempotency_key = ? AND status = 'committed' LIMIT 1",
            args: [req.idempotencyKey],
          })
        ).rows[0] as { position_id: number | null } | undefined;
        if (row?.position_id) {
          positionId = row.position_id;
          return true;
        }
        return false;
      },
    });
    if (!res.ok) return reject(res.reason ?? "entry refused by the MutationService");
    if (positionId == null) {
      // Replayed commit whose id was not captured in this call (the
      // pre-lookup above normally answers replays first): re-read it.
      const row = (
        await db
          .select({ positionId: schema.executionRequests.positionId })
          .from(schema.executionRequests)
          .where(eq(schema.executionRequests.idempotencyKey, req.idempotencyKey))
          .limit(1)
      )[0];
      if (row?.positionId) positionId = row.positionId;
    }
    if (positionId == null) return reject("entry committed but no position id was recorded");
    return { ok: true, positionId, replayed: res.replayed };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return reject(`insert failed: ${message}`);
  }
}

/* ---------------- Circuit-breaker enforcement (T-07/AT-12) ---------------- */

/** Returns the blocking scope ('platform' | 'class:<name>' | 'asset:<name>')
 *  or null when the entry is not blocked. Reads committed trip rows and
 *  reset events and derives blocking via breaker.ts — never a mutable
 *  counter. Exits/closes are never blocked by this function. */
export async function isExecutionBlocked(
  db: Db,
  server: "forex" | "meme",
  asset: string,
  assetClass: string,
  nowMs: number = Date.now(),
): Promise<string | null> {
  const trips = await db.select().from(schema.breakerTrips);
  const resets = await db.select().from(schema.breakerResets);
  const tripRows: TripRow[] = trips.map((t) => ({
    id: t.id,
    server: t.server,
    asset: t.asset,
    assetClass: t.assetClass,
    scope: t.scope,
    overshootRatio: t.overshootRatio,
    triggerPrice: t.triggerPrice,
    fillPrice: t.fillPrice,
    trippedAt: t.trippedAt,
  }));
  const derived = deriveBlocking(tripRows, resets, nowMs);
  if (derived.platformBlocked) return "platform";
  if (derived.blockedClasses.includes(assetClass)) return `class:${assetClass}`;
  if (derived.blockedAssets.includes(asset)) return `asset:${asset}`;
  void server;
  return null;
}

/** Record an owner-only breaker reset (AT-12). Validates the request
 *  (owner actor, reason, defect-not-confirmed acknowledgement, platform
 *  evidence review) and writes both the reset row and an audit event.
 *  A reset changes blocking state only — the trip ledger is untouched. */
export async function recordBreakerReset(
  db: Db,
  req: ResetRequest,
): Promise<{ ok: true; resetId: number } | { ok: false; reason: string }> {
  const valid = validateResetRequest(req);
  if (!valid.ok) return valid;
  // §15 T3 (R-1): verify audit writability BEFORE the reset row is
  // written — a breaker reset that lands with no audit row would lift
  // a trading block silently. The gate stays at this layer (the
  // service does not enforce it, L-S19-1).
  await assertAuditWritable(db);
  // §24: the reset row, the freeze decision and the audit row land in
  // ONE MutationService transaction (inventoryId "breaker_reset") —
  // the §23 handler-level gate in resetCircuitBreaker is replaced by
  // this in-transaction enforcement. The reset row is inserted with
  // drizzle inside mutate(): drizzle writes share the raw client's
  // transaction (proven by the §24 probe), so they commit or roll
  // back with the freeze check. The service audit row (action
  // "breaker_reset") replaces the post-insert writeAuditEvent call;
  // its entityId is the new reset id (resolveEntityId — the reset id
  // is also in afterJson).
  // No trigger constrains breaker_resets inserts (unlike
  // execution_permissions), so the service's audit-after-mutate
  // ordering is safe here.
  const raw = (db as unknown as { $client?: RawClient }).$client;
  if (!raw || typeof raw.execute !== "function") {
    return { ok: false, reason: "MutationService unavailable: no raw libsql client on this database connection" };
  }
  let resetId: number | null = null;
  // Platform scope (or no server) enforces on the global freeze; a
  // server-scoped reset enforces on that server's freeze.
  const freezeScope = req.server === "forex" || req.server === "meme" ? req.server : "global";
  try {
    // §25: the caller proof is NOT part of the stored payload —
    // ctx.viewer is not JSON-stable (and may hold session objects);
    // it is verified inside the service and never persisted.
    const { caller: _callerProof, ...reqJson } = req;
    const res = await executeMutation(raw, {
      actor: req.actor,
      // §25 R24-4: breaker_reset is owner-only at the service
      // boundary — the handler must forward the caller proof.
      caller: req.caller,
      action: "breaker_reset",
      entity: "breaker_resets",
      entityId: null,
      beforeJson: JSON.stringify({ scope: req.scope, server: req.server, asset: req.asset, assetClass: req.assetClass }),
      afterJson: JSON.stringify({ ...reqJson, resetId: null }),
      resolveAfterJson: () => JSON.stringify({ ...reqJson, resetId }),
      mutationClass: "risk_increasing",
      freezeScope,
      inventoryId: "breaker_reset",
      // §24: the audit row's entityId is the new reset id (resolved
      // after mutate), as the old post-insert writeAuditEvent did.
      resolveEntityId: () => resetId,
      mutate: async () => {
        const inserted = await db
          .insert(schema.breakerResets)
          .values({
            scope: req.scope,
            server: req.server,
            asset: req.asset,
            assetClass: req.assetClass,
            actor: req.actor,
            reason: req.reason,
            defectNotConfirmedAcknowledged: req.defectNotConfirmedAcknowledged ? 1 : 0,
            evidenceReviewed: req.evidenceReviewed ? 1 : 0,
            evidenceSummary: req.evidenceSummary,
            createdAt: new Date(),
          })
          .returning({ id: schema.breakerResets.id });
        const id = inserted[0]?.id;
        if (!id) throw new Error("reset insert returned no id");
        resetId = id;
      },
    });
    if (!res.ok) return { ok: false, reason: res.reason ?? "breaker reset refused by the MutationService" };
    if (resetId == null) return { ok: false, reason: "breaker reset committed but no reset id was recorded" };
    return { ok: true, resetId };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

/** Is rules-only execution currently owner-authorised? (AT-13/C-8.3) */
export async function isRulesOnlyAuthorised(db: Db): Promise<boolean> {
  const rows = await db
    .select({ enabled: schema.executionPermissions.enabled })
    .from(schema.executionPermissions)
    .where(eq(schema.executionPermissions.key, "rules_only"))
    .limit(1);
  return rows[0]?.enabled === 1;
}

/* ---------------- Shared settlement (T-04, C-8.2) ---------------- */

export type SettleResult =
  | { ok: true; pnl: number; replayed: boolean; settlementId: string; auditOutboxed?: boolean; auditEventId?: string | null; auditError?: string }
  | { ok: false; reason: string; replayed: boolean };

export async function settlePosition(
  ctx: Ctx,
  server: "forex" | "meme",
  positionId: number,
  closePrice: number,
  reason: string,
  settlementId: string = randomUUID(),
  opts: {
    triggerPrice?: number | null; isLaunch?: boolean; assetClass?: string;
    /** §27 FIX-2 + §28 fix2b (F-R123-2): signed caller proof
     *  BOUND to the settle inventory id (settle_sl_tp /
     *  settle_meme_close) and this database client, consumed
     *  single-use against the settlementId (same-settlement
     *  retry re-presentation allowed). Defaults to a freshly
     *  minted bound proof from the guard-admitted platform
     *  viewer. A captured proof for another inventory/client, or
     *  an unbound proof, is refused without being burned. */
    caller?: CallerProofInput;
    /** Owner-human-only emergency override for a beyond-band close
     * price (genuine gap/collapse beyond the plausibility band).
     * No handler passes this today; it exists so a future
     * explicitly-confirmed owner action can close at any price
     * without weakening the schedule/delegate bound. */
    farPriceOverride?: boolean;
  } = {},
): Promise<SettleResult> {
  const db = ctx.db<typeof schema>() as unknown as Db;
  // Section 17 Task B — settlement is Class 1 PROTECTIVE (it closes /
  // reduces exposure). It MUST remain possible while the audit
  // authority is unavailable. The previous behaviour — the
  // production gate throwing (§14 T2) and assertAuditWritable
  // refusing (§15 R-2) — meant a broken anchor left positions
  // UNCLOSABLE: stop-losses could not fire and exposure could not be
  // reduced precisely when risk was highest. That is superseded here:
  // the settlement proceeds and its audit events go through
  // `recordProtectiveEvent` (normal audit write when healthy, durable
  // emergency-outbox enqueue when the audit service is down, for
  // later reconciliation). The position close + balance credit + the
  // settlement-outbox row still commit together in the guarded batch
  // below, so the settlement itself never half-commits; only the
  // audit event can be deferred, and the deferral is durable and
  // visible (the result carries auditOutboxed/auditError, and the
  // tick logs it). No gate runs before the mutation any more — for a
  // protective operation, refusing BEFORE mutating is the failure
  // mode, not the protection.
  if (!Number.isFinite(closePrice) || closePrice <= 0) {
    return { ok: false, reason: "invalid close price", replayed: false };
  }
  // §27 FIX-2 (F-R123-3/R67-2): settlePosition is gated like a
  // protective MutationService mutation — verified caller proof
  // (owner or schedule; no viewer / peer / bridge refused, BEFORE
  // the replay check so a replay is not a no-proof success oracle)
  // plus the freeze leg (state readable + authority leg; protective
  // work proceeds while frozen and while the kill switch is ON —
  // closing exposure is the safe direction — but a corrupt or
  // unverified freeze state refuses, exactly as in the service).
  // The declared close price is plausibility-bounded below.
  // §28 fix2b (F-R123-2/RT-C07): NO self-admission, and the
  // settle proof is bound-checked AND consumed single-use.
  // Admission comes only from a genuine guard (tick:
  // requireOwnerOrSchedule; manual close: requireOwner). The
  // proof — caller-supplied or freshly minted from the admitted
  // viewer — must be bound to this settle inventory id + client;
  // consumption is recorded against the settlementId, so a
  // same-settlement retry may re-present it, any other reuse is
  // refused, and a binding mismatch does not burn it.
  const settleRaw = (db as unknown as { $client?: RawClient }).$client;
  if (!settleRaw || typeof settleRaw.execute !== "function") {
    return { ok: false, reason: "settlePosition refused: no raw libsql client for the freeze leg (fail-closed)", replayed: false };
  }
  const settleInventoryId = server === "forex" ? "settle_sl_tp" : "settle_meme_close";
  const settleCaller = opts.caller ?? callerProof(ctx, {
    binding: { inventoryId: settleInventoryId, client: settleRaw },
  });
  // Verify bound first (mismatch refuses without burning), then
  // consume. requireBinding: an unbound captured proof is not a
  // settle credential.
  const boundCheck = verifyCallerProof(settleCaller, {
    inventoryId: settleInventoryId, client: settleRaw, requireBinding: true,
  });
  if (!["owner_human", "owner_agent", "schedule"].includes(boundCheck.cls)) {
    return { ok: false, reason: `caller_unverified — settlePosition requires a verified owner or schedule caller proof bound to ${settleInventoryId} on this database (caller class ${boundCheck.cls}); a fabricated viewer, an unbound proof, or a proof bound to another inventory/client is refused`, replayed: false };
  }
  const verifiedSettleCaller = consumeCallerProof(settleCaller, {
    inventoryId: settleInventoryId, operationId: settlementId, client: settleRaw,
  });
  if (!["owner_human", "owner_agent", "schedule"].includes(verifiedSettleCaller.cls)) {
    return { ok: false, reason: `caller_unverified — settle proof was already consumed for a different settlement (single-use); refusing to settle under a reused proof`, replayed: false };
  }
  {
    const raw = (db as unknown as { $client?: RawClient }).$client;
    if (!raw || typeof raw.execute !== "function") {
      return { ok: false, reason: "settlePosition refused: no raw libsql client for the freeze leg (fail-closed)", replayed: false };
    }
    let began = false;
    try {
      await raw.execute("PRAGMA busy_timeout = 5000");
      await raw.execute("BEGIN IMMEDIATE");
      began = true;
      await assertFreezeForMutation(raw, server, "protective", server === "forex" ? "settle_sl_tp" : "settle_meme_close");
      await raw.execute("COMMIT");
      began = false;
    } catch (e) {
      if (began) { try { await raw.execute("ROLLBACK"); } catch { /* no tx */ } }
      return { ok: false, reason: e instanceof Error ? e.message : String(e), replayed: false };
    }
  }
  const isForex = server === "forex";
  const posTable = isForex ? schema.positions : schema.memePositions;
  const accountTable = isForex ? schema.account : schema.memeAccount;

  // 0. Replay check: same settlement_id already settled this position.
  const priorOutbox = await db
    .select()
    .from(schema.settlementOutbox)
    .where(eq(schema.settlementOutbox.settlementId, settlementId))
    .limit(1);
  if (priorOutbox[0]) {
    return { ok: true, pnl: priorOutbox[0].pnl, replayed: true, settlementId };
  }
  const row = await db.select().from(posTable).where(eq(posTable.id, positionId)).limit(1);
  const pos = row[0] as unknown as { status: string; settlementId: string | null; pnl: number } | undefined;
  if (!pos) return { ok: false, reason: "position not found", replayed: false };
  if (pos.status === "closed") {
    // Already settled under a DIFFERENT settlement id: no double credit.
    return { ok: false, reason: "position already closed", replayed: false };
  }

  // §15 Task 4 — the account row is the only place the settlement
  // credit can land: the balance increment in the batch below targets
  // `account`/`meme_account` id 1, and with the row gone the UPDATE
  // affects zero rows while the position still closes and the outbox
  // row is still written — a settlement that "succeeds" while its
  // credit lands nowhere (§14 GB-22). Refuse BEFORE any mutation, so
  // the position stays open and the settlement can be retried after
  // the owner restores the row. The matching detection is the
  // Critical `account-row-missing` discrepancy in verifyFullIntegrity,
  // which blocks new entries while the row is missing.
  const acctRows = await db.select({ id: accountTable.id }).from(accountTable).where(eq(accountTable.id, 1)).limit(1);
  if (!acctRows[0]) {
    return { ok: false, reason: `${server} account row missing — settlement credit has nowhere to land; refusing to settle (position stays open)`, replayed: false };
  }

  // §27 FIX-2 price plausibility (same band as the MutationService
  // settle profile): [entry, SL, TP] expanded forex x0.85..x1.15,
  // meme x0.1..x5 for gap fills. Beyond-band declared prices refuse
  // (position stays open, no credit) unless an owner-human caller
  // explicitly overrides. The $10k shapes (EUR/USD 1.085->2.085,
  // meme 0.05->10.05) refuse for every non-override caller.
  {
    const full = pos as unknown as {
      entryPrice: number; stopLoss?: number | null; takeProfit?: number | null;
      stopLossPrice?: number | null; takeProfitPrice?: number | null;
    };
    const sl = isForex ? full.stopLoss : full.stopLossPrice;
    const tp = isForex ? full.takeProfit : full.takeProfitPrice;
    const refs = [full.entryPrice, ...(sl != null && sl > 0 ? [sl] : []), ...(tp != null && tp > 0 ? [tp] : [])];
    const lo = Math.min(...refs) * (isForex ? 0.85 : 0.1);
    const hi = Math.max(...refs) * (isForex ? 1.15 : 5);
    if ((closePrice < lo || closePrice > hi) &&
        !(opts.farPriceOverride === true && verifiedSettleCaller.cls === "owner_human")) {
      return { ok: false, reason: `declared close price ${closePrice} is outside the plausible band [${lo}, ${hi}] from entry/SL/TP (${refs.join("/")}) — refusing an unverifiable settlement credit (position stays open)`, replayed: false };
    }
  }

  // 1. Guarded transition, carrying the settlement id (C-8.2). The batch
  //    below is conditional on this row carrying `settlementId`: a zero-row
  //    transition produces zero side effects.
  const pnl = await computePnl(db, server, positionId, closePrice);
  if (pnl === null) return { ok: false, reason: "pnl computation failed", replayed: false };

  await db.batch([
    db
      .update(posTable)
      .set({ status: "closed", closePrice, pnl, closeReason: reason, closedAt: new Date(), settlementId })
      .where(and(eq(posTable.id, positionId), eq(posTable.status, "open"))),
    // Balance: only if the position carries this settlement_id AND no
    // outbox row exists for it yet (exactly-once).
    db
      .update(accountTable)
      .set({ balance: sql`round(${accountTable.balance} + ${pnl}, 2)`, updatedAt: new Date() })
      .where(
        and(
          eq(accountTable.id, 1),
          sql`EXISTS (SELECT 1 FROM ${isForex ? sql`positions` : sql`meme_positions`} WHERE ${sql`settlement_id`} = ${settlementId} AND ${sql`status`} = 'closed')`,
          sql`NOT EXISTS (SELECT 1 FROM ${sql`settlement_outbox`} WHERE ${sql`settlement_id`} = ${settlementId})`,
        ),
      ),
    // Outbox: insert-select from the position carrying this settlement_id.
    db
      .insert(schema.settlementOutbox)
      .select(
        db
          .select({
            settlementId: sql`${settlementId}`.as("settlement_id"),
            server: sql`${server}`.as("server"),
            positionId: sql`${positionId}`.as("position_id"),
            pnl: sql`${pnl}`.as("pnl"),
            closePrice: sql`${closePrice}`.as("close_price"),
            closeReason: sql`${reason}`.as("close_reason"),
            status: sql`'pending'`.as("status"),
            createdAt: sql`(unixepoch('now') * 1000)`.as("created_at"),
            processedAt: sql`NULL`.as("processed_at"),
          })
          .from(sql`(SELECT 1)`)
          .where(
            and(
              sql`EXISTS (SELECT 1 FROM ${isForex ? sql`positions` : sql`meme_positions`} WHERE ${sql`settlement_id`} = ${settlementId} AND ${sql`status`} = 'closed')`,
              sql`NOT EXISTS (SELECT 1 FROM ${sql`settlement_outbox`} WHERE ${sql`settlement_id`} = ${settlementId})`,
            ),
          ),
      )
      .onConflictDoNothing(),
  ]);

  // 2. Verify the transition actually happened (zero-row guard).
  const after = await db.select().from(posTable).where(eq(posTable.id, positionId)).limit(1);
  const afterRow = after[0] as unknown as { status: string; settlementId: string | null; pnl: number } | undefined;
  if (!afterRow || afterRow.status !== "closed" || afterRow.settlementId !== settlementId) {
    return { ok: false, reason: "settlement transition did not commit", replayed: false };
  }
  // 3. Fill record + overshoot breaker (T-07). Trigger price is the
  // stored SL/TP when the close reason is a stop/target; otherwise the
  // trigger is the close itself (non-stop close, never a breaker trip).
  // Slippage is recorded as fill - trigger (signed, in price units).
  // §17 Task B: the breaker_trip audit event below rides the
  // protective path; these two locals carry its disposition to the
  // settlement result so the caller can surface an audit loss loudly.
  let breakerAuditError: string | undefined;
  let breakerAuditOutboxed = false;
  {
    const full = after[0] as unknown as {
      entryPrice: number; direction: string; stopLoss?: number | null; takeProfit?: number | null;
      stopLossPrice?: number | null; takeProfitPrice?: number | null; pair?: string; coin?: string;
    };
    const isStopClose = /stop loss|take profit/i.test(reason);
    const triggerPrice = opts.triggerPrice ?? (isStopClose ? (isForex ? (pnl < 0 ? full.stopLoss : full.takeProfit) : (pnl < 0 ? full.stopLossPrice : full.takeProfitPrice)) : null) ?? null;
    const fillPrice = closePrice;
    const slippage = triggerPrice != null ? Math.round((fillPrice - triggerPrice) * 1e8) / 1e8 : 0;
    await db
      .update(posTable)
      .set({ triggerPrice, fillPrice, slippage })
      .where(eq(posTable.id, positionId));
    if (isStopClose && triggerPrice != null) {
      const asset = isForex ? (full.pair ?? "") : (full.coin ?? "");
      const assetClass = opts.assetClass ?? (opts.isLaunch ? "launch" : server === "forex" ? "forex" : "meme");
      const evalTrip = evaluateTrip(full.entryPrice, triggerPrice, fillPrice, full.direction as "buy" | "sell", !!opts.isLaunch);
      if (evalTrip.trips && evalTrip.scope) {
        await db.insert(schema.breakerTrips).values({
          server,
          asset,
          assetClass,
          scope: evalTrip.scope,
          overshootRatio: evalTrip.ratio,
          triggerPrice,
          fillPrice,
          entryPrice: full.entryPrice,
          launchMovePct: evalTrip.launchMovePct,
          positionId,
          trippedAt: new Date(),
        });
        // §17 Task B: a breaker trip is a protective record — it rides
        // the protective audit path (outbox fallback), never a throw.
        const tripEvent = await recordProtectiveEvent(db, "system", "breaker_trip", "breaker_trips", positionId, null, {
          server, asset, assetClass, scope: evalTrip.scope, ratio: evalTrip.ratio, reason: evalTrip.reason, settlementId,
        });
        if (!tripEvent.audited && !tripEvent.outboxed) breakerAuditError = tripEvent.outboxError ?? "breaker_trip audit event lost";
        else if (tripEvent.outboxed) breakerAuditOutboxed = true;
      }
    }
  }
  const settledEvent = await recordProtectiveEvent(db, "system", "position_settled", isForex ? "positions" : "meme_positions", positionId, { status: "open" }, { status: "closed", pnl, closePrice, reason, settlementId });
  const auditError = settledEvent.outboxError ?? breakerAuditError;
  return { ok: true, pnl, replayed: false, settlementId, auditOutboxed: settledEvent.outboxed || breakerAuditOutboxed, auditEventId: settledEvent.eventId, auditError };
}

async function computePnl(
  db: Db,
  server: "forex" | "meme",
  positionId: number,
  closePrice: number,
): Promise<number | null> {
  const isForex = server === "forex";
  const posTable = isForex ? schema.positions : schema.memePositions;
  const rows = await db.select().from(posTable).where(eq(posTable.id, positionId)).limit(1);
  const pos = rows[0] as unknown as
    | { direction: string; entryPrice: number; lotSize: number; pair: string; quantity: number; conversionRate: number | null }
    | undefined;
  if (!pos) return null;
  if (isForex) {
    // T-06: instrument-correct P&L (Rev 2.2 §T-06). The old flat
    // $10/pip rule mispriced USD/JPY (forensic §4.1: -$32.40 recorded
    // vs ~$20.11 real FX math) and EUR/GBP. When the instrument pip
    // value cannot be computed (EUR/GBP without a stored conversion
    // rate), fall back to the legacy flat rule and record that fact in
    // the position's conversion record — the fallback is explicit, not
    // silent. Applies prospectively only; historical recorded P&L is
    // never rewritten.
    const instrument = instrumentFor(pos.pair);
    if (instrument) {
      const correct = pnlForInstrument(instrument, pos.direction as "buy" | "sell", pos.entryPrice, closePrice, pos.lotSize, pos.conversionRate ?? null);
      if (correct != null) return correct;
    }
    const pipSize = pos.pair === "XAU/USD" ? 0.1 : pos.pair === "USD/JPY" ? 0.01 : 0.0001;
    const pips = (closePrice - pos.entryPrice) / pipSize;
    const signed = pos.direction === "buy" ? pips : -pips;
    return Math.round(signed * pos.lotSize * 10 * 100) / 100;
  }
  const signed = pos.direction === "buy" ? closePrice - pos.entryPrice : pos.entryPrice - closePrice;
  return Math.round(signed * pos.quantity * 100) / 100;
}

/* ---------------- Startup recovery (C-8.4) ---------------- */

/** Reconcile pending execution requests at startup. Returns counts.
 *
 * §15 T3 (R-4): this was a dead path — no action ever called it. It is
 * now wired into the real startup path: `runStartupRecoveryOnce`
 * (below), called by both tick actions after the startup anchor latch,
 * runs it exactly once per process. Ticks are the only worker entry
 * points in this codebase (no in-repo scheduler; the 5-minute runner
 * and the client's 5s/20s intervals both invoke the ticks), so the
 * first tick per process IS startup.
 *
 * Audit posture (§15 T3, R-1): recovery MUTATES request rows, so it
 * verifies audit writability up front, and every outcome is audited
 * FIRST (audit-first + the request stays pending if the audit write
 * throws, so a failed recovery never leaves a mutated request with no
 * audit row):
 * - linked: `execution_recovered_linked` (position already committed);
 * - abandoned: `execution_recovered_abandoned` (never executed);
 * - blocked: `recovery_blocked_unresolved` (ambiguous, unchanged).
 * A crash between the audit event and the status update leaves an
 * audit row for a recovery that never landed — the request stays
 * pending and the next process start re-runs recovery (idempotent:
 * the audit event is re-written and the outcome re-applied). */
export async function recoverPendingExecutions(ctx: Ctx): Promise<{
  abandoned: number;
  linked: number;
  rejected: number;
  blocked: number;
}> {
  const db = ctx.db<typeof schema>() as unknown as Db;
  await assertAuditWritable(db);
  const pending = await db
    .select()
    .from(schema.executionRequests)
    .where(eq(schema.executionRequests.status, "pending"));
  let abandoned = 0;
  let linked = 0;
  let rejected = 0;
  let blocked = 0;
  for (const req of pending) {
    // A position carrying this request's idempotency key means the insert
    // committed but finalisation did not: link it, do not re-insert.
    const table = req.server === "forex" ? schema.positions : schema.memePositions;
    const found = await db
      .select({ id: table.id })
      .from(table)
      .where(eq(table.idempotencyKey, req.idempotencyKey))
      .limit(1);
    if (found[0]) {
      await writeAuditEvent(db, "system", "execution_recovered_linked", "execution_requests", req.id, { status: "pending" }, { status: "committed", positionId: found[0].id });
      await db
        .update(schema.executionRequests)
        .set({ status: "committed", positionId: found[0].id, updatedAt: new Date() })
        .where(eq(schema.executionRequests.id, req.id));
      linked++;
      continue;
    }
    // Ambiguous: a decision exists but no position and no rejection.
    // Do NOT auto-reject blindly if a same-asset open position exists
    // that could be this request's (two-candidate case, C-8.4): block.
    const assetTable = req.server === "forex" ? schema.positions : schema.memePositions;
    const assetCol = req.server === "forex" ? schema.positions.pair : schema.memePositions.coin;
    const candidates = await db
      .select({ id: assetTable.id })
      .from(assetTable)
      .where(and(eq(assetCol as never, req.asset as never), eq(assetTable.status, "open")))
      .limit(2);
    if (candidates.length > 0) {
      blocked++;
      await writeAuditEvent(db, "system", "recovery_blocked_unresolved", "execution_requests", req.id, { status: "pending" }, { candidates: candidates.map((c) => c.id) });
      continue;
    }
    // No position and no candidate: the request never executed — abandon.
    await writeAuditEvent(db, "system", "execution_recovered_abandoned", "execution_requests", req.id, { status: "pending" }, { status: "rejected", reason: "abandoned at startup recovery: never executed" });
    await db
      .update(schema.executionRequests)
      .set({ status: "rejected", rejectionReason: "abandoned at startup recovery: never executed", updatedAt: new Date() })
      .where(eq(schema.executionRequests.id, req.id));
    abandoned++;
  }
  void rejected;
  return { abandoned, linked, rejected, blocked };
}

/* ---------------- Startup recovery, once per process (§15 T3, R-4) ------
 * The tick actions are the worker entry points, and they run every few
 * seconds while the page is open (plus the 5-minute runner), so
 * recovery must NOT run on every tick — it runs exactly once per
 * process, on the first tick after the startup anchor latch. The
 * result is returned so the tick can log it; a recovery that throws
 * (audit outage — the gate above) propagates to the tick, which fails
 * closed rather than trading on an unreconciled book. Tests reset the
 * latch with `resetStartupRecovery()`. */
let startupRecoveryDone = false;

export function isStartupRecoveryDone(): boolean {
  return startupRecoveryDone;
}

export function resetStartupRecovery(): void {
  startupRecoveryDone = false;
}

export async function runStartupRecoveryOnce(ctx: Ctx): Promise<{
  ran: boolean;
  abandoned: number;
  linked: number;
  rejected: number;
  blocked: number;
  anchorTail: AnchorTailReconciliation | null;
}> {
  if (startupRecoveryDone) return { ran: false, abandoned: 0, linked: 0, rejected: 0, blocked: 0, anchorTail: null };
  const db = ctx.db<typeof schema>() as unknown as Db;
  // §16 Task C (O-1): reconcile the unanchored audit tail FIRST, so a
  // worker restarted after a crash in the commit→anchor window does
  // not carry a stranded event indefinitely. A refusal here (gap >1,
  // store unavailable, chain broken) is reported, not fatal to the
  // pending-execution recovery below — that path has its own audit
  // gate and fails closed on its own terms — but the tick logs the
  // refusal, and the Critical audit-anchor-gap (if any) still blocks
  // new entries through the integrity gate.
  let anchorTail: AnchorTailReconciliation;
  try {
    anchorTail = await reconcileUnanchoredAuditTail(db);
  } catch (e) {
    anchorTail = { action: "refused", reason: "reconciliation-error", detail: `unanchored-tail reconciliation threw: ${e instanceof Error ? e.message : String(e)}` };
  }
  const result = await recoverPendingExecutions(ctx);
  startupRecoveryDone = true;
  return { ran: true, ...result, anchorTail };
}
