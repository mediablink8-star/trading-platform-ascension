/**
 * Production security mode — Section 14 Task 2.
 *
 * THE PROBLEM this module closes: before it, there was no way to say
 * "this deployment must be protected". `AUDIT_ANCHOR_PATH` unset meant
 * the in-memory reference anchor was silently used and every gate
 * stayed open; a persistent store armed but anchor-less meant new
 * entries were still allowed (the "bootstrap window"); and nothing
 * verified the anchor before an entry-capable worker started.
 *
 * CONFIGURATION (environment — the same channel `AUDIT_ANCHOR_PATH`
 * already used; no new platform mechanism is invented):
 * - `TRADING_SECURITY_MODE=production` — production security mode ON.
 * - unset / empty / `off` — OFF (pre-Task-2 behaviour: gates open
 *   unless a persistent store happens to be armed; the in-memory
 *   anchor is mechanism-only).
 * - any other value — INVALID: fail-closed, every protected
 *   operation is refused until the value is corrected. The value is
 *   matched case-insensitively after trimming.
 * - `AUDIT_ANCHOR_PATH=<path>` — the persistent anchor file. In
 *   production mode it must be set, must point at a readable +
 *   appendable file holding a valid anchor chain, and an anchor must
 *   have been established (see bootstrap below).
 *
 * PROTECTED OPERATIONS — the set production mode enforces, and where
 * each is gated (all fail-closed: the operation is refused and the
 * exact reason is surfaced, never silently allowed):
 * 1. Entries — `executeEntry` (all five paths: Forex council, Forex
 *    solo, Forex manual, Meme council/`deliberate`, Meme manual,
 *    Meme launches). Gated at the top of `executeEntry`, BEFORE the
 *    idempotency insert: creating the execution request is itself a
 *    protected write, and a replay during an anchor outage is refused
 *    (the original outcome stays durable; retry after the anchor is
 *    restored). See `assertProductionGate` in execution.ts.
 * 2. Settlements — `settlePosition` (every close path, via
 *    `settlePositionClose`). SUPERSEDED by Section 17 Task B: a
 *    settlement is Class 1 PROTECTIVE (it closes/reduces exposure),
 *    so it now PROCEEDS while the audit authority is unavailable and
 *    its audit events go through `recordProtectiveEvent` (normal audit
 *    write when healthy, durable emergency-outbox enqueue when down,
 *    reconciled later). The old rule — "a broken anchor blocks
 *    closing too, the owner restores the anchor and then settles" —
 *    left positions unclosable during an outage. The position close +
 *    balance credit + settlement-outbox row still commit together in
 *    the guarded batch, so a settlement never half-commits; only the
 *    audit event can be deferred, and the deferral is durable and
 *    visible (result carries auditOutboxed/auditError; health reports
 *    the pending outbox count).
 * 3. Audit writes — `writeAuditEvent`. Every audited owner/config/
 *    system write rides on it, so a broken anchor makes those actions
 *    fail loudly at the audit write. RESIDUAL (open, documented in
 *    evidence/section14-t2-production-fallback.md): most owner actions
 *    mutate first and audit second, so the mutation is NOT rolled back
 *    when the audit write throws — the action errors, but e.g. a kill
 *    switch flip already committed. The SDK exposes no transaction;
 *    closing that needs a pre-mutation gate in each action.
 * 4. Entry-capable workers at startup — `tickEngine` / `tickMeme`.
 *    `assertStartupAnchorVerified` runs as the first statement after
 *    caller authorisation, before any market fetch, trial finalisation
 *    or settlement. It latches per process: once verification passes,
 *    later ticks skip the re-check (per-entry gates still re-verify
 *    every entry). A failed first tick never latches.
 * 5. Broker order creation — transitively gated: `queueBrokerOrder`
 *    is only called after a successful `executeEntry`, so no broker
 *    order can be queued while entries are blocked.
 *
 * EXPLICITLY NOT in the protected set (with the reason recorded):
 * - Broker-queue status updates (`bridgeGetPendingOrders`,
 *   `bridgeReportExecution`): they only move already-created orders
 *   pending → sent/blocked/filled/failed and record an external fact
 *   (the EA's pickup / fill report). No new exposure is created.
 * - Learning consumer (`processSettlementOutbox` / `backfillLessons`):
 *   writes derived lessons from settlements; no position, balance or
 *   audit mutation. It only runs after settlements, so it is
 *   transitively gated by (2). Lessons are recomputable.
 * - `addLog` (logs table): observability, not evidence; never gated.
 * - Reads (`getHealth`, dashboards): never gated — a broken anchor
 *   must stay VISIBLE, and health is how the owner sees it.
 *
 * BOOTSTRAP (closing the bootstrap window): in production mode the
 * "no anchor yet" state BLOCKS protected operations. A fresh
 * deployment (or one whose anchor file was lost) is unblocked only by
 * the explicit owner-only `reanchorAudit` action, which refuses when
 * the hash chain is broken or the store is unavailable, and warns
 * when it anchors a populated log for the first time. `getHealth`
 * NEVER auto-anchors in production mode (it still does for a
 * genesis-only log when the mode is off, preserving prior behaviour).
 * Deployment order: set both env vars → start → owner runs
 * `reanchorAudit` once (anchors the migration-seeded genesis row,
 * seq 1) → protected operations are allowed.
 *
 * RESOLUTION: `resolveSecurityConfig()` reads the environment once.
 * `actions.ts` pins the result at module load (one store instance
 * shared by the gate, the integrity checks and getHealth — two
 * instances over one file would disagree about what they have seen).
 * A restart re-resolves from the environment, so flipping
 * `AUDIT_ANCHOR_PATH` between restarts takes effect: file → memory
 * (path unset) blocks everything in production mode; memory → file
 * blocks until the owner re-anchors (the fresh file holds no anchor
 * for the populated log). Tests re-pin via `setSecurityConfig` /
 * `resetSecurityConfig`; production never re-pins at runtime.
 */
import { resolveAuditAnchorStore, type ResolvedAnchorStore } from "./auditAnchor";

export type SecurityMode = "production" | "off" | "invalid";

export class SecurityConfigError extends Error {}

export type SecurityConfig = {
  mode: SecurityMode;
  /** Raw TRADING_SECURITY_MODE value as set (null when unset). */
  modeRaw: string | null;
  /** Why the mode is invalid (null unless mode === "invalid"). */
  invalidReason: string | null;
  anchor: ResolvedAnchorStore;
};

export type ResolvedSecurityMode = {
  mode: SecurityMode;
  raw: string | null;
  invalidReason: string | null;
};

/** Parse TRADING_SECURITY_MODE only. Unset/empty/"off" → off;
 * "production" → production (case-insensitive, trimmed); anything
 * else → invalid (fail-closed, never silently treated as off). */
export function resolveSecurityMode(env: NodeJS.ProcessEnv = process.env): ResolvedSecurityMode {
  const raw = env.TRADING_SECURITY_MODE ?? null;
  if (raw === null) return { mode: "off", raw: null, invalidReason: null };
  const v = raw.trim().toLowerCase();
  if (v === "" || v === "off") return { mode: "off", raw, invalidReason: null };
  if (v === "production") return { mode: "production", raw, invalidReason: null };
  return {
    mode: "invalid",
    raw,
    invalidReason: `TRADING_SECURITY_MODE has unsupported value ${JSON.stringify(raw)} — expected "production" or "off"`,
  };
}

/** Resolve mode + anchor store together. In production mode the file
 * store is strict: it re-reads the anchor file on every access instead
 * of trusting its size+mtime cache, so a file replaced mid-run is
 * detected even when the replacement has the same size and mtime. */
export function resolveSecurityConfig(env: NodeJS.ProcessEnv = process.env): SecurityConfig {
  const m = resolveSecurityMode(env);
  const anchor = resolveAuditAnchorStore(env, { strict: m.mode === "production" });
  return { mode: m.mode, modeRaw: m.raw, invalidReason: m.invalidReason, anchor };
}

/** The pinned process-wide config. `actions.ts` sets it at module load
 * from the environment; `getSecurityConfig()` lazily resolves (and
 * caches) it for direct library use. Tests re-pin per scenario with
 * `setSecurityConfig` / `resetSecurityConfig`. A restart is a new
 * process, so it re-resolves from the environment. */
let active: SecurityConfig | null = null;

export function getSecurityConfig(): SecurityConfig {
  if (!active) active = resolveSecurityConfig();
  return active;
}

export function setSecurityConfig(config: SecurityConfig): void {
  active = config;
}

export function resetSecurityConfig(): void {
  active = null;
}
