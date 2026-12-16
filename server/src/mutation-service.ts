/**
 * Section 19 — Task C: Hybrid D MutationService (isolated implementation).
 *
 * Central mutation service implementing the §18-C Hybrid D architecture
 * (F-16F-15): a durable operation intent + a conditional mutation + a
 * hash-chained audit row in ONE raw `BEGIN IMMEDIATE` transaction, with
 * authority submission after commit (at-least-once delivery, dedupe on the
 * stable operation/event id).
 *
 * Guarantees (local libsql only; D1 behaviour stays UNVERIFIED):
 * - Exactly-once EFFECT via idempotency: a stable operation id is recorded
 *   in `operation_intents` inside the same transaction as the mutation.
 *   Replaying the id returns the stored result; no second mutation, no
 *   second audit row. Exactly-once DELIVERY is explicitly NOT claimed:
 *   authority submission is at-least-once and deduplicated by the receiver.
 * - Class 2 (risk-increasing): re-validation + intent + conditional
 *   mutation + audit row in one transaction. A failing audit insert rolls
 *   the whole transaction back, mutation included.
 * - Class 1 (protective): intent + mutation in one transaction; the audit
 *   row is attempted after commit and falls back to the durable emergency
 *   outbox on failure, so a protective mutation is never blocked by an
 *   audit outage.
 * - In-process serialisation via a promise-chain mutex. This is load-bearing
 *   on local libsql: the synchronous driver's busy-wait blocks the event
 *   loop and starves the lock holder (§18-C P-00c/d). Cross-process writers
 *   rely on BEGIN IMMEDIATE + UNIQUE(seq) + retry, as in insertAuditEventRow.
 * - Pinned @libsql/client 0.14.0 is load-bearing: 0.18.0 does not preserve
 *   a transaction across executes. Do not upgrade without re-proving the
 *   transaction behaviour (this file's test suite, P-04/SIGKILL checks).
 * - `db.batch()` IS atomic on local libsql (§18-C discovery) but cannot do
 *   interleaved reads (re-validation SELECTs, seq allocation), so the full
 *   mutation still needs raw BEGIN IMMEDIATE here.
 *
 * Intent bounds (§19 Task A, REM-14): risk changes are checked against the
 * owner-intent baseline in `risk_intent_baseline` (migration 0028). A write
 * above the baseline is REFUSED unless it carries an explicit
 * `overrideReason` (>= 10 chars), which is recorded in the intent and in
 * the audit afterJson. The zod request schemas are input-validity bounds
 * only; they are NOT policy — the policy bound is the intent baseline.
 * The baseline rows seeded by migration 0028 have status 'proposed':
 * they are a PROPOSAL for owner ratification (D-18.11), not ratified
 * policy, until the owner answers.
 *
 * Limitations (recorded, not hidden):
 * - L-S19-1 CLOSED in §24: the anchor IS advanced by this service —
 *   `executeMutation` advances it to the committed audit row
 *   (`advanceAuditAnchorRaw`) immediately after the mutation commits,
 *   outside the retry loop, restoring the §14 T1 invariant the guarded
 *   write path keeps (commit and anchor advance adjacent in the same
 *   call). Before §24 the anchor was NOT advanced here, so a
 *   service-written row sat in the O-1 commit→anchor window until the
 *   next guarded write — and the executeEntry migration turned that
 *   into a live regression (§15-T4 GT-05: three back-to-back entries
 *   blocked by `audit-anchor-gap`). The fail-closed audit-anchor gate
 *   (`assertAuditWritable`) is likewise NOT
 *   enforced by this service: it stays at the action layer, and every
 *   handler that routes through the service MUST call it first (the
 *   §19 risk handlers do; S15-A-03 proves the refusal).
 * - L-S19-2: the service serialises only in-process writers. Cross-process
 *   contention is handled by BEGIN IMMEDIATE + retry, not by the mutex.
 * - L-S19-3: D1 batch/transaction behaviour is UNVERIFIED (U-19/U-20).
 *   Nothing in this file is D1 evidence.
 * - L-S19-4: authority submission after commit is best-effort; a lost ack
 *   leaves the intent `committed` with no receipt until the reconciler
 *   retries. The reconciler (`reconcilePendingIntents`) is the recovery path.
 *
 * Isolated repo only. Nothing in this file touches production.
 */
import { randomUUID } from "node:crypto";
import { assertFreezeForMutation, flushPendingAuthorityConfigSightings, type FreezeScope } from "./freeze";
import type { CallerClass } from "./auth";
import { consumeCallerProof, verifyCallerProof, DELEGATION_POLICY_REFUSAL, type CallerProofInput, type VerifiedCaller } from "./callerProof";
import { KILL_SWITCH_REASON_MIN } from "./killSwitch";
// §23: hash helpers live in the leaf module auditHash.ts (freeze.ts needs
// them, and this file needs the freeze check — importing them from here
// would be a cycle). Imported for local use (line 424) AND re-exported so
// existing import sites keep working.
import { sha256Hex, auditHash } from "./auditHash";
import { advanceAuditAnchorRaw } from "./auditAnchor";
// §28 fix-round (RT-D09): canonical guard-trigger inventory (names +
// body hashes) — a main-schema trigger outside this set, or a known
// name with a different body, was planted/replaced between mutations.
import { EXPECTED_TRIGGERS, EXPECTED_TRIGGER_BODY_HASHES, hashTriggerSql } from "./ledgerVerify";
import { instrumentFor, pnlForInstrument } from "./instruments";
// §28 fix2c (RT-B05 profile layer): canonical bridge payload hash —
// leaf module (auditHash only), no import cycle.
import { bridgePayloadHash } from "./bridgeCanonical";
export { sha256Hex, auditHash };

export interface RawClient {
  execute(
    sql: string | { sql: string; args?: unknown[] },
    args?: unknown[],
  ): Promise<{ rows: Record<string, unknown>[]; rowsAffected: number }>;
}

export interface AuthorityClient {
  submit(event: {
    eventId: string;
    seq: number;
    actor: string;
    action: string;
    entity: string;
    entityId: number | null;
    beforeJson: string;
    afterJson: string;
    hash: string;
  }): Promise<{ receipt: string; authoritySeq: number }>;
}

export type MutationClass = "protective" | "risk_increasing" | "administrative";

/**
 * §24 (Deviation D-1 closed): the service now enforces that
 * `inventoryId` exists in MUTATION_INVENTORY and that its class
 * matches `mutationClass` — inside the transaction, before the freeze
 * check. An unclassified id, or an id run under the wrong class, is a
 * durable MUTATION_REFUSED rejection, not a silent pass-through.
 *
 * This map MUST stay identical to MUTATION_INVENTORY
 * (server/src/execution.ts): the §24 test suite asserts set equality
 * (ids) and class equality for every entry. The duplication is
 * deliberate — importing execution.ts here would create a cycle
 * (execution.ts imports this service for executeEntry), so the map is
 * the service-side copy and the sync test is the guard against drift.
 */
export type MutationInventoryClass = "protective" | "risk_increasing" | "administrative";
export const KNOWN_INVENTORY_CLASSES: Readonly<Record<string, MutationInventoryClass>> = {
  // risk_increasing
  execute_entry: "risk_increasing",
  meme_council_entry: "risk_increasing",
  broker_order_queue: "risk_increasing",
  kill_switch_release: "risk_increasing",
  agent_start_resume: "risk_increasing",
  breaker_reset: "risk_increasing",
  risk_settings_update: "risk_increasing",
  execution_permission_enable: "risk_increasing",
  manual_entry: "risk_increasing",
  freeze_release: "risk_increasing",
  trial_finalize: "risk_increasing",
  agent_create: "risk_increasing",
  agent_update: "risk_increasing",
  agent_delete: "risk_increasing",
  agent_credential_ref: "risk_increasing",
  broker_credential_ref: "risk_increasing",
  trial_start: "risk_increasing",
  trial_end: "risk_increasing",
  reset_account: "risk_increasing",
  reset_meme_portfolio: "risk_increasing",
  clear_logs: "risk_increasing",
  apply_survivor: "risk_increasing",
  broker_connection_save: "risk_increasing",
  bridge_key_reveal: "risk_increasing",
  bridge_key_rotate: "risk_increasing",
  broker_connection_verify: "risk_increasing",
  broker_execution_enable: "risk_increasing",
  bridge_poll_orders: "risk_increasing",
  bridge_report_execution: "risk_increasing",
  save_virality_signals: "risk_increasing",
  permission_permit_reset: "risk_increasing",
  reanchor_audit: "risk_increasing",
  recover_truncated_anchor: "risk_increasing",
  // protective
  settle_sl_tp: "protective",
  settle_analytics_exit: "protective",
  settle_meme_close: "protective",
  auto_kill_switch: "protective",
  meme_auto_kill_switch: "protective",
  kill_switch_engage: "protective",
  agent_pause_stop: "protective",
  manual_close: "protective",
  breaker_trip_record: "protective",
  freeze_engage: "protective",
  // §27 FIX-3 (coordinator decision D): disconnecting the broker
  // removes the live execution path — protective, survives freeze
  // for an authorised owner caller (owner-only set below still
  // refuses schedule/unauthorised callers at the service boundary).
  broker_disconnect: "protective",
  // administrative
  startup_recovery_link: "administrative",
  startup_recovery_abandon: "administrative",
  market_state_refresh: "administrative",
  record_decision: "administrative",
  terminal_log: "administrative",
  learning_lesson: "administrative",
  virality_spawn_record: "administrative",
  reconcile_outbox: "administrative",
  ensure_account_bootstrap: "administrative",
  risk_snapshot: "administrative",
  ai_decision_record: "administrative",
  ensure_meme_account_bootstrap: "administrative",
  meme_market_refresh: "administrative",
  meme_record_decision: "administrative",
  freeze_engage_noop: "administrative",
  freeze_release_refused: "administrative",
  bridge_sync_snapshot: "administrative",
  backtest_run: "risk_increasing",
  backtest_delete: "risk_increasing",
  optimizer_run: "risk_increasing",
};

export interface MutationResult {
  ok: boolean;
  operationId: string;
  replayed: boolean;
  reason?: string;
  auditSeq?: number;
  audited?: boolean;
  outboxed?: boolean;
  intentOverride?: boolean;
  intentBaseline?: "present" | "absent";
}

/**
 * §25 R24-4 — owner-only inventory ids. A mutation with one of these
 * ids changes configuration, risk, credentials, broker execution or
 * the kill switch: it may ONLY run with owner caller proof (a
 * platform viewer classifying as owner_human/owner_agent — the
 * service classifies the viewer itself, never a caller-supplied
 * label). A direct executeMutation call with a free-text actor and
 * no caller is refused at the service boundary, even when the
 * handler layer is skipped. Entry/settlement ids are NOT in this
 * set: executeEntry carries no caller context (actor is the agent
 * name; ticks run as schedule), and those paths are authorised by
 * the handler layer plus the freeze / kill-switch / integrity gates
 * in-transaction. §26 R25-2: that caller-less shape is closed —
 * executeEntry now forwards the handler's caller proof (owner or
 * schedule) and the service refuses an absent caller for every
 * risk_increasing id; the three caller-less-by-design ids
 * (execute_entry, broker_order_queue, bridge_poll_orders) now
 * arrive with owner/schedule/bridge_device proof instead.
 * Protective mutations require a verified signed caller proof too
 * (owner or schedule, §27 R26-2 / R24-4) — the §26 "no caller
 * requirement" let an unauthenticated direct call close positions,
 * pause agents and forge freeze rows under a protective label.
 * Their protection is the verified-effect check, which applies to
 * every caller class, plus the §27 write-set allowlist.
 * Administrative mutations require owner or schedule proof (§26).
 */
export const OWNER_ONLY_INVENTORY_IDS: ReadonlySet<string> = new Set([
  "kill_switch_release",
  "risk_settings_update",
  "agent_create",
  "agent_update",
  "agent_delete",
  "agent_credential_ref",
  "broker_credential_ref",
  "bridge_key_reveal",
  "bridge_key_rotate",
  "broker_connection_save",
  "broker_connection_verify",
  "broker_execution_enable",
  "execution_permission_enable",
  "trial_start",
  "trial_end",
  "trial_finalize",
  "reset_account",
  "reset_meme_portfolio",
  "clear_logs",
  "apply_survivor",
  "freeze_release",
  "permission_permit_reset",
  "reanchor_audit",
  "recover_truncated_anchor",
  "breaker_reset",
  "agent_start_resume",
  "save_virality_signals",
  "broker_disconnect",
  "backtest_run", "backtest_delete", "optimizer_run",
]);

/**
 * §26 R25-2 — the only risk_increasing inventory ids the scheduled
 * worker may use. auth.ts §5: the scheduled worker may ONLY invoke
 * the tick actions (tickEngine, tickMeme) and the reads the runner
 * needs — it must NEVER change risk. These three ids are the
 * tick-path mutations (entries the tick opens, and the broker order
 * the tick stages after an entry); every other risk_increasing id
 * refuses a schedule caller. bridge_poll_orders is NOT a tick path:
 * it is the MT5 EA handover, open only to the bridge_device caller.
 */
export const TICK_PATH_INVENTORY_IDS: ReadonlySet<string> = new Set([
  "execute_entry",
  "meme_council_entry",
  "broker_order_queue",
]);

/**
 * §26 R25-1/R25-2 — verified-effect enforcement.
 *
 * The service never trusts the caller-declared mutationClass or the
 * caller-supplied `mutate` body: it snapshots the privileged state
 * before `mutate` runs and verifies the ACTUAL effect afterwards,
 * inside the same transaction (so a refusal rolls the effect back).
 * Classification is by verified financial/operational effect, never
 * by the caller-supplied label alone. The privileged effects and
 * the inventory ids that may produce them (with owner caller proof;
 * every other id/caller is refused the effect):
 *
 * - kill switch released (1→0), per book: kill_switch_release,
 *   reset_account (forex), reset_meme_portfolio (meme). Engaging
 *   (0→1) is the safe direction and is allowed for any id.
 * - a risk-settings field increased (either book):
 *   risk_settings_update, apply_survivor (its mutate writes the
 *   survivor's sizing risk). Decreases are allowed for any id.
 * - an agent row created (either book): agent_create.
 * - an agent resumed (status → running from any other value):
 *   agent_start_resume.
 * - a freeze scope released (active 1→0): freeze_release.
 * - an execution permission enabled (0→1):
 *   execution_permission_enable. Disabling is the safe direction.
 * - broker live execution enabled (0→1): broker_execution_enable.
 *
 * Effects outside this list (position open/close, order queue/
 * handover, log/decision/lesson rows, trial rows, credential refs,
 * anchor work) are not privileged in this sense: they stay gated by
 * the caller rules and the freeze/authority legs. The list is the
 * demonstrated §25 attack surface (kill switch, risk, agent set,
 * freeze, permissions, broker execution); extending it is a
 * one-line allowlist change per effect, not a redesign.
 */
interface ProtectedSnapshot {
  killSwitchForex: number | null;
  killSwitchMeme: number | null;
  riskForex: Record<string, number | null>;
  riskMeme: Record<string, number | null>;
  agentCount: number;
  memeAgentCount: number;
  agentStatus: Map<number, string>;
  memeAgentStatus: Map<number, string>;
  freezeActive: Map<string, number>;
  permissionEnabled: Map<string, number>;
  brokerExecutionEnabled: number | null;
}

const RISK_FOREX_FIELDS = ["sizing_risk_pct", "daily_loss_cap_pct", "max_drawdown_pct", "max_lot_per_trade"];
const RISK_MEME_FIELDS = ["risk_pct_per_trade", "daily_loss_cap_pct", "max_drawdown_pct", "max_position_usd"];

async function snapshotProtectedState(tx: TxClient): Promise<ProtectedSnapshot> {
  // A missing table/column is NOT an error here: a table that does
  // not exist holds no kill switch, risk, agent or permission to
  // protect, so that dimension snapshots as absent. (The §19-C and
  // §20-F suites run the service against minimal schemas that lack
  // several of these tables; production DBs always carry the full
  // migration set, so production enforcement is unchanged.) Any
  // OTHER read failure still fails closed (effect_unverifiable at
  // the call site): an unreadable effect is not executed.
  const absent = (err: unknown): boolean =>
    err instanceof Error && /no such table|no such column/i.test(err.message);
  const rowsOrAbsent = async (sql: string): Promise<Record<string, unknown>[] | undefined> => {
    try {
      return (await tx.execute(sql)).rows;
    } catch (err) {
      if (absent(err)) return undefined;
      throw err;
    }
  };
  const num = (row: Record<string, unknown> | undefined, col: string): number | null => {
    const v = row?.[col];
    return typeof v === "number" ? v : null;
  };
  const ksForex = (await rowsOrAbsent("SELECT kill_switch FROM account WHERE id = 1"))?.[0];
  const ksMeme = (await rowsOrAbsent("SELECT kill_switch FROM meme_account WHERE id = 1"))?.[0];
  const rf = (await rowsOrAbsent("SELECT sizing_risk_pct, daily_loss_cap_pct, max_drawdown_pct, max_lot_per_trade FROM risk_settings WHERE id = 1"))?.[0];
  const rm = (await rowsOrAbsent("SELECT risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd FROM meme_risk_settings WHERE id = 1"))?.[0];
  const agents = ((await rowsOrAbsent("SELECT id, status FROM agents")) ?? []) as { id: number; status: string }[];
  const memeAgents = ((await rowsOrAbsent("SELECT id, status FROM meme_agents")) ?? []) as { id: number; status: string }[];
  const freezeRows = ((await rowsOrAbsent("SELECT scope, active FROM freeze_state")) ?? []) as { scope: string; active: number }[];
  const permRows = ((await rowsOrAbsent("SELECT key, enabled FROM execution_permissions")) ?? []) as { key: string; enabled: number }[];
  const broker = (await rowsOrAbsent("SELECT execution_enabled FROM broker_connections WHERE id = 1"))?.[0];
  return {
    killSwitchForex: num(ksForex, "kill_switch"),
    killSwitchMeme: num(ksMeme, "kill_switch"),
    riskForex: Object.fromEntries(RISK_FOREX_FIELDS.map((f) => [f, num(rf, f)])),
    riskMeme: Object.fromEntries(RISK_MEME_FIELDS.map((f) => [f, num(rm, f)])),
    agentCount: agents.length,
    memeAgentCount: memeAgents.length,
    agentStatus: new Map(agents.map((a) => [a.id, String(a.status)])),
    memeAgentStatus: new Map(memeAgents.map((a) => [a.id, String(a.status)])),
    freezeActive: new Map(freezeRows.map((r) => [String(r.scope), Number(r.active)])),
    permissionEnabled: new Map(permRows.map((r) => [String(r.key), Number(r.enabled)])),
    brokerExecutionEnabled: num(broker, "execution_enabled"),
  };
}

/** §27 (R26-3): classify the service caller from a SIGNED caller
 * proof ONLY. `verifyCallerProof` checks the HMAC signature, shape
 * and expiry against the process-ephemeral key in callerProof.ts; a
 * bare `{viewer}` / `{bridgeDevice}` object, a tampered envelope, an
 * expired proof, or a proof carrying both attestations all verify as
 * `unauthenticated`. The class returned here comes from the signed
 * envelope, never from a caller-supplied viewer/device object — the
 * §26 structural classification (D01–D03) is gone. Kept under the
 * §26 name so existing call sites keep compiling; new code should
 * use `verifyServiceCaller` to also get the delegation scope. */
export function classifyServiceCaller(caller: MutationInput["caller"]): CallerClass {
  return verifyCallerProof(caller).cls;
}

/** Verify a caller proof at the service boundary, returning the
 *  verified class AND the owner-agent delegation scope (always
 *  null under the D-02 owner decision 2026-12-13: delegation is
 *  disallowed entirely and no scope is ever surfaced). */
export function verifyServiceCaller(
  caller: MutationInput["caller"],
  expected?: { inventoryId: string; client: object },
): VerifiedCaller {
  // §28: when the expected use is known, a bound proof must match
  // that inventory id + database client (verify-only; consumption
  // happens in executeMutationOnce / consumeCallerProof).
  return verifyCallerProof(caller, expected);
}

function verifyMutationEffect(
  before: ProtectedSnapshot,
  after: ProtectedSnapshot,
  inventoryId: string,
  callerClass: CallerClass,
): void {
  // D-02 (owner decision 2026-12-13): delegation disallowed
  // entirely, so every privileged transition below (all of them
  // owner-only inventory ids) requires the owner HUMAN at the
  // effect layer too — defence in depth behind the caller gates.
  const isOwner = callerClass === "owner_human";
  const refuse = (detail: string): never => {
    throw new Error(`MUTATION_REFUSED: effect_forbidden — ${inventoryId}: ${detail}`);
  };
  // Kill-switch release, per book (engage 0→1 is the safe direction).
  if (before.killSwitchForex === 1 && after.killSwitchForex === 0) {
    if (!(isOwner && (inventoryId === "kill_switch_release" || inventoryId === "reset_account"))) {
      refuse("forex kill switch released (1→0) — only kill_switch_release / reset_account with owner authority may release it");
    }
  }
  if (before.killSwitchMeme === 1 && after.killSwitchMeme === 0) {
    if (!(isOwner && (inventoryId === "kill_switch_release" || inventoryId === "reset_meme_portfolio"))) {
      refuse("meme kill switch released (1→0) — only kill_switch_release / reset_meme_portfolio with owner authority may release it");
    }
  }
  // Risk-settings increases, per book (decreases are the safe direction).
  for (const f of RISK_FOREX_FIELDS) {
    const b = before.riskForex[f];
    const a = after.riskForex[f];
    if (b != null && a != null && a > b) {
      if (!(isOwner && (inventoryId === "risk_settings_update" || inventoryId === "apply_survivor"))) {
        refuse(`forex risk ${f} raised ${b}→${a} — only risk_settings_update / apply_survivor with owner authority may raise risk`);
      }
    }
  }
  for (const f of RISK_MEME_FIELDS) {
    const b = before.riskMeme[f];
    const a = after.riskMeme[f];
    if (b != null && a != null && a > b) {
      if (!(isOwner && (inventoryId === "risk_settings_update" || inventoryId === "apply_survivor"))) {
        refuse(`meme risk ${f} raised ${b}→${a} — only risk_settings_update / apply_survivor with owner authority may raise risk`);
      }
    }
  }
  // Agent creation (either book).
  if (after.agentCount > before.agentCount) {
    if (!(isOwner && inventoryId === "agent_create")) {
      refuse(`agents created (${before.agentCount}→${after.agentCount}) — only agent_create with owner authority may create agents`);
    }
  }
  if (after.memeAgentCount > before.memeAgentCount) {
    if (!(isOwner && inventoryId === "agent_create")) {
      refuse(`meme agents created (${before.memeAgentCount}→${after.memeAgentCount}) — only agent_create with owner authority may create agents`);
    }
  }
  // Agent resume (status → running from any other value, existing rows).
  const checkResume = (b: Map<number, string>, a: Map<number, string>, book: string) => {
    for (const [id, status] of a) {
      const prev = b.get(id);
      if (prev !== undefined && prev !== "running" && status === "running") {
        if (!(isOwner && inventoryId === "agent_start_resume")) {
          refuse(`${book} agent ${id} resumed (${prev}→running) — only agent_start_resume with owner authority may resume agents`);
        }
      }
    }
  };
  checkResume(before.agentStatus, after.agentStatus, "forex");
  checkResume(before.memeAgentStatus, after.memeAgentStatus, "meme");
  // Freeze release, per scope.
  for (const [scope, active] of after.freezeActive) {
    if (before.freezeActive.get(scope) === 1 && active === 0) {
      if (!(isOwner && inventoryId === "freeze_release")) {
        refuse(`freeze scope ${scope} released (1→0) — only freeze_release with owner authority may release a freeze`);
      }
    }
  }
  // Execution-permission enable (disable 1→0 is the safe direction).
  for (const [key, enabled] of after.permissionEnabled) {
    if ((before.permissionEnabled.get(key) ?? 0) === 0 && enabled === 1) {
      if (!(isOwner && inventoryId === "execution_permission_enable")) {
        refuse(`execution permission ${key} enabled (0→1) — only execution_permission_enable with owner authority may enable it`);
      }
    }
  }
  // Broker live execution enable.
  if (before.brokerExecutionEnabled === 0 && after.brokerExecutionEnabled === 1) {
    if (!(isOwner && inventoryId === "broker_execution_enable")) {
      refuse("broker live execution enabled (0→1) — only broker_execution_enable with owner authority may enable it");
    }
  }
}

/* =====================================================================
 * §27 R26-2 — complete write-set allowlist.
 *
 * §26 closed only 7 snapshotted effects (kill switch, 4+4 risk
 * fields, agent counts/statuses, freeze rows, permissions, broker
 * id=1 execution flag). Everything else a caller-supplied `mutate`
 * could write — positions, meme_positions, broker_orders, balances,
 * trials, unsnapshotted risk/broker fields, new rows, deletions —
 * executed (B01–B16, 16/16). The §26 loop also iterated the `after`
 * map only, so deletions were invisible by construction.
 *
 * The service now snapshots the COMPLETE write set before `mutate`
 * runs and verifies the ACTUAL diff afterwards, in the same
 * transaction (a refusal rolls the effect back): every table the
 * production schema defines, keyed by rowid, plus the set of table
 * names (so CREATE/DROP TABLE inside mutate is a diff). Each
 * inventory id has an explicit write-set profile — the tables it may
 * touch, whether rows may be inserted/deleted/updated, which columns
 * may change, and which value transitions are legal (a position may
 * only move open→closed under a settle id; a balance may only move
 * by the realised PnL of a position closed in the same mutation; a
 * broker connection may only ever be id=1, read-only, execution
 * off, under broker_connection_save). Anything outside the profile
 * is refused, including deletions and new rows/ids.
 *
 * Kept alongside (not instead of) the §26 verifyMutationEffect
 * check: the effect check names the privileged transitions, the
 * write-set check bounds everything else. Both run, in that order.
 *
 * Scope notes (recorded, not hidden):
 * - §27 red-team fix (R27-1/R27-2): the table list is DERIVED from
 *   the database itself (every non-internal table in sqlite_master),
 *   never hand-maintained — the hand list missed authority_genesis
 *   and authority_config_seen, so a schedule caller could pin an
 *   attacker genesis / forge a config sighting inside a protective
 *   mutation (E07/E09). A table a future migration adds is covered
 *   the day it exists, and every profile default-denies writes to
 *   it until a profile explicitly allows them. Test stand-in tables
 *   are therefore visible too; fixtures that mutated a stand-in
 *   were migrated to the production table they stood in for.
 * - The snapshot also covers the COMPLETE schema: every
 *   sqlite_master row (type/name/tbl_name/sql/rootpage — tables,
 *   triggers, views, indexes), the temp schema, the attached-
 *   database list, dangerous connection pragmas (writable_schema,
 *   ignore_check_constraints, recursive_triggers, trusted_schema,
 *   foreign_keys, defer_foreign_keys, user_version,
 *   application_id, schema_version) and sqlite_sequence. ANY schema
 *   diff inside mutate is refused (R27-1: DROP/CREATE TRIGGER,
 *   CREATE VIEW/INDEX, ALTER, writable_schema rewrite — E01–E05,
 *   E14, E19). Legitimate DDL (migrations/startup) runs outside
 *   executeMutation and is unaffected. Pre-existing temp objects or
 *   attached databases also refuse: the app creates neither, and a
 *   temp trigger / attached DB is a write channel the diff cannot
 *   see. sqlite_sequence may only move as the AUTOINCREMENT
 *   consequence of rows actually inserted in the same mutation
 *   (E13: a direct seq rewrite is refused).
 * - Verification runs TWICE: after mutate (profile check) and again
 *   after the service's own audit-row insert + intent commit update,
 *   immediately before COMMIT (R27-1 chain E18: a trigger on
 *   audit_events fires after the first check). The final check
 *   allows exactly the service audit row + intent transition and
 *   nothing else. The protective post-commit audit/outbox writes
 *   (§17-B outage semantics preserved) run in their own verified
 *   transactions for the same reason: a pre-planted audit trigger's
 *   side effect rolls back with the audit row and the event is
 *   outboxed instead.
 * - Row identity (R27-4): inserts/deletes are default-denied per
 *   inventory id (explicit allowance map below) and an updated row
 *   may never change its `id` column — an agent rowid/id rewrite
 *   1→99 under a status-only profile (E10) surfaces as delete+insert
 *   and is refused by the allowance map.
 * - Settle PnL (R27-3) is RECOMPUTED from the position's own terms
 *   (pair/coin, direction, entry, lot/quantity, conversion rate,
 *   declared close price — the execution.computePnl formula) and
 *   both the stored pnl and the balance delta must equal it; a
 *   self-consistent declared pnl (E15) no longer credits.
 * - `exposure_ledger` / `currency_exposure_ledger` are trigger-
 *   maintained derived state (migration 0023 re-checks every write
 *   against recomputed exposure and refuses a mismatch). The
 *   allowlist permits a ledger diff only when the same mutation
 *   also changes positions/meme_positions — the ledger may move as
 *   a consequence of a position change, never on its own. A direct
 *   ledger write is refused by the DB trigger before the service
 *   ever sees it (X06 evidence); `ledger_permit` may never change
 *   net (the position triggers set and clear it in one statement).
 * - `operation_intents`, `audit_events` and `emergency_outbox` are
 *   owned by the service itself (intent before the snapshot, audit
 *   row after verification, outbox after commit). No inventory id
 *   may write them inside `mutate` — the one exception is
 *   `reconcile_outbox`, whose documented effect replays a queued
 *   event into the audit chain.
 * - Row identity is the SQLite rowid. A delete followed by an
 *   insert in the same mutation can reuse a rowid, so a fresh row
 *   can surface as an "update" of a deleted one; profiles that
 *   legitimately delete-then-insert one table (save_virality_signals
 *   replaces the whole signal table) therefore allow updates on
 *   that table as well.
 * ===================================================================== */

/**
 * §27 red-team fix (R27-1/R27-2): one snapshot of EVERYTHING a
 * caller-supplied `mutate` could change — all rows of all tables
 * (derived from sqlite_master, never a hand list), the complete
 * schema (main + temp), sqlite_sequence, dangerous pragmas and the
 * attached-database list. Taken before mutate, after mutate, and
 * again after the service audit insert / before COMMIT.
 */
interface WriteSetSnapshot {
  /** table -> rowKey (`r:<rowid>`, or `j:<json>#<n>` for WITHOUT
   *  ROWID tables) -> stable sorted-key row JSON. */
  tables: Map<string, Map<string, string>>;
  /** `type:name` -> stable JSON of {type,name,tbl_name,sql,rootpage}. */
  schema: Map<string, string>;
  tempSchema: Map<string, string>;
  /** sqlite_sequence name -> seq (empty when the table is absent). */
  sequences: Map<string, number>;
  pragmas: Record<string, unknown>;
  /** Attached database names (database_list), sorted. */
  databases: string[];
  /** §28 fix2c profile context (capture path): O(1) aggregate
   *  before-state the retention/bridge profiles need — retention
   *  table counts + rank-from-newest cutoff ids, open-position /
   *  pending-outbox decision linkage, oldest pending broker
   *  orders. Absent on the snapshot fallback, where `tables`
   *  carries every row and the profiles derive the same facts. */
  profileContext?: ProfileContext;
}

interface ProfileContext {
  /** retention table -> before row count */
  counts: Map<string, number>;
  /** retention table -> (rank from newest, 0-based) -> id */
  rankIds: Map<string, Map<number, number>>;
  /** open positions per book: position id + linked decision id */
  openPositions: Record<"positions" | "meme_positions", { id: number; decisionId: number | null }[]>;
  /** pending settlement outbox: server + position id */
  pendingOutbox: { server: string; positionId: number }[];
  /** oldest pending broker order ids (handover window, <=10) */
  pendingBrokerOrderIds: number[];
}

interface WriteSetRowChange {
  rowid: number;
  row: Record<string, unknown>;
}
interface WriteSetRowUpdate {
  rowid: number;
  before: Record<string, unknown>;
  after: Record<string, unknown>;
  changed: string[];
}
interface WriteSetTableDiff {
  inserted: WriteSetRowChange[];
  deleted: WriteSetRowChange[];
  updated: WriteSetRowUpdate[];
}
type WriteSetDiff = Map<string, WriteSetTableDiff>;

function stableRowJson(row: Record<string, unknown>): string {
  const sorted: Record<string, unknown> = {};
  for (const k of Object.keys(row).sort()) sorted[k] = row[k];
  return JSON.stringify(sorted);
}

const quoteIdent = (name: string): string => `"${name.replace(/"/g, '""')}"`;

/** Connection pragmas a mutate must never move. writable_schema /
 *  ignore_check_constraints disable schema and CHECK enforcement;
 *  user_version / application_id / schema_version are header state
 *  no inventory id may write; the rest change trigger/FK semantics
 *  for later statements on this connection. busy_timeout is
 *  deliberately absent (the service sets it itself). */
const GUARDED_PRAGMAS: readonly string[] = [
  "writable_schema", "ignore_check_constraints", "recursive_triggers",
  "trusted_schema", "foreign_keys", "defer_foreign_keys",
  "user_version", "application_id", "schema_version",
];

async function snapshotSchema(tx: TxClient, master: "sqlite_master" | "sqlite_temp_master"): Promise<Map<string, string>> {
  const rows = (await tx.execute(
    `SELECT type, name, tbl_name, sql, rootpage FROM ${master} ORDER BY type, name`,
  )).rows as Record<string, unknown>[];
  const m = new Map<string, string>();
  for (const r of rows) {
    m.set(`${String(r.type)}:${String(r.name)}`, stableRowJson({
      type: r.type, name: r.name, tbl_name: r.tbl_name, sql: r.sql, rootpage: r.rootpage,
    }));
  }
  return m;
}

async function snapshotWriteSet(tx: TxClient): Promise<WriteSetSnapshot> {
  const schema = await snapshotSchema(tx, "sqlite_master");
  const tempSchema = await snapshotSchema(tx, "sqlite_temp_master");
  // Derive the table list from the DB (R27-2): every non-internal
  // table that exists right now. sqlite_sequence is handled
  // separately below; other sqlite_% internals (sqlite_stat1, ...)
  // are covered by the schema snapshot — creating one is a schema
  // diff and refused.
  const tableNames: string[] = [];
  for (const key of schema.keys()) {
    if (!key.startsWith("table:")) continue;
    const name = key.slice("table:".length);
    if (!name.startsWith("sqlite_")) tableNames.push(name);
  }
  const tables = new Map<string, Map<string, string>>();
  for (const table of tableNames) {
    const m = new Map<string, string>();
    try {
      const rows = (await tx.execute(
        `SELECT rowid AS __s27_rowid, * FROM ${quoteIdent(table)}`,
      )).rows as Record<string, unknown>[];
      for (const row of rows) {
        const { __s27_rowid, ...rest } = row;
        m.set(`r:${Number(__s27_rowid)}`, stableRowJson(rest));
      }
    } catch (err) {
      if (!(err instanceof Error) || !/no such column: rowid/i.test(err.message)) throw err;
      // WITHOUT ROWID table: no rowid identity exists, so rows key
      // by content; any change surfaces as delete+insert, which the
      // insert/delete allowance map default-denies.
      const rows = (await tx.execute(`SELECT * FROM ${quoteIdent(table)}`)).rows as Record<string, unknown>[];
      const seen = new Map<string, number>();
      for (const row of rows) {
        const json = stableRowJson(row);
        const n = seen.get(json) ?? 0;
        seen.set(json, n + 1);
        m.set(`j:${json}#${n}`, json);
      }
    }
    tables.set(table, m);
  }
  const sequences = new Map<string, number>();
  if (schema.has("table:sqlite_sequence")) {
    const rows = (await tx.execute("SELECT name, seq FROM sqlite_sequence")).rows as Record<string, unknown>[];
    for (const r of rows) sequences.set(String(r.name), Number(r.seq));
  }
  const pragmas: Record<string, unknown> = {};
  for (const name of GUARDED_PRAGMAS) {
    const row = (await tx.execute(`PRAGMA ${name}`)).rows[0] as Record<string, unknown> | undefined;
    pragmas[name] = row ? Object.values(row)[0] ?? null : null;
  }
  const databases = ((await tx.execute("PRAGMA database_list")).rows as Record<string, unknown>[])
    .map((r) => String(r.name)).sort();
  return { tables, schema, tempSchema, sequences, pragmas, databases };
}

function diffWriteSets(before: WriteSetSnapshot, after: WriteSetSnapshot): WriteSetDiff {
  const diff: WriteSetDiff = new Map();
  const names = new Set([...before.tables.keys(), ...after.tables.keys()]);
  const rowidOf = (key: string): number => (key.startsWith("r:") ? Number(key.slice(2)) : 0);
  for (const table of names) {
    const b = before.tables.get(table) ?? new Map<string, string>();
    const a = after.tables.get(table) ?? new Map<string, string>();
    const inserted: WriteSetRowChange[] = [];
    const deleted: WriteSetRowChange[] = [];
    const updated: WriteSetRowUpdate[] = [];
    for (const [key, json] of a) {
      if (!b.has(key)) {
        inserted.push({ rowid: rowidOf(key), row: JSON.parse(json) as Record<string, unknown> });
      } else if (b.get(key) !== json) {
        const beforeRow = JSON.parse(b.get(key)!) as Record<string, unknown>;
        const afterRow = JSON.parse(json) as Record<string, unknown>;
        const changed = [...new Set([...Object.keys(beforeRow), ...Object.keys(afterRow)])].filter(
          (k) => beforeRow[k] !== afterRow[k],
        );
        updated.push({ rowid: rowidOf(key), before: beforeRow, after: afterRow, changed });
      }
    }
    for (const [key, json] of b) {
      if (!a.has(key)) deleted.push({ rowid: rowidOf(key), row: JSON.parse(json) as Record<string, unknown> });
    }
    if (inserted.length > 0 || deleted.length > 0 || updated.length > 0) {
      diff.set(table, { inserted, deleted, updated });
    }
  }
  return diff;
}

/* =====================================================================
 * §28 condition 5 — O(changes) write-set verification (P10).
 *
 * §27's snapshotWriteSet full-scans every table and JSON-stringifies
 * every row at four verification points per mutation (interim /
 * before / after / final, +2 for standalone writes): O(DB) inside
 * BEGIN IMMEDIATE under the in-process mutation lock. Measured
 * (tests/section28-perf-bench.ts): honest pause median ~1.4 s at
 * 20k history rows, ~7 s at 100k, ~34 s at 500k — past the 5 s
 * busy_timeout other connections wait with, so mutations would start
 * failing SQLITE_BUSY as history grows (audit/decisions/lessons are
 * unbounded; only logs are trimmed).
 *
 * Replacement mechanism, same verified diff: per-mutation TEMP
 * capture triggers on EVERY non-internal table (derived from
 * sqlite_master, exactly the §27 table list) record each row change
 * (table, op, rowid, quote()-exact OLD/NEW row images) into a
 * randomly-named temp log table. At each §27 verification point the
 * service drains the log, coalesces per row (insert+update =
 * inserted final image; delete+reinsert same rowid = updated;
 * update-back-to-original = no diff — the §27 snapshot's net-diff
 * semantics), and runs the UNCHANGED profile/interim/final checks on
 * that diff. Schema (main+temp), guarded pragmas, attached DBs and
 * sqlite_sequence are still snapshotted at every point (small,
 * O(schema)); the few before-state rows profile checks read
 * (broker_connections cap, market_state previous prices,
 * authority_checkpoint / freeze_transitions adoption) are fetched
 * as context rows. Cost per mutation is O(tables + changes), not
 * O(rows): trigger install/drop is ~4 DDL statements per table.
 *
 * Why this preserves the §27 guarantees:
 * - Coverage is the same table list, derived the same way; a table
 *   added by a future migration is captured the day it exists and
 *   every profile still default-denies writes to it.
 * - Trigger-fired writes are captured too: a pre-planted main-schema
 *   trigger's side effect, FK cascade deletes/updates (verified on
 *   the pinned libsql 0.14.0 / SQLite 3.45.1), and exposure-ledger
 *   trigger maintenance all land in the log and in the diff.
 * - REPLACE / INSERT OR REPLACE / UPDATE OR REPLACE (§28 fix-round,
 *   RT-D02/D04): BEFORE INSERT and BEFORE UPDATE capture triggers
 *   record the pre-image of EVERY potential conflict victim — the
 *   rowid occupant plus, for each UNIQUE index on the table (PK,
 *   UNIQUE constraint and partial unique indexes alike, derived
 *   from PRAGMA index_list/index_xinfo, collation-exact, partial
 *   predicate applied to the victim side), every row whose key
 *   equals NEW's key. The AFTER INSERT/UPDATE capture trigger then
 *   synthesises a conflict-delete ('c') log row for each victim
 *   that is actually gone (or displaced by a rowid move onto it)
 *   and marks the pre-images consumed. A victim that survives
 *   (INSERT OR IGNORE, upsert DO UPDATE/NOTHING, partial predicate
 *   not met by NEW) produces no delete — the pre-image alone is no
 *   diff, exactly as the snapshot saw it. Same-rowid REPLACE
 *   coalesces pre-image+insert to the snapshot's "updated". This
 *   captures the conflict-delete leg even when the statement never
 *   passed the lexical guard (captured raw client), which is the
 *   layer RT-D02/D04 evaded: under recursive_triggers=OFF SQLite
 *   fires no DELETE trigger for a conflict-delete and
 *   total_changes() does not count it, so neither the old capture
 *   nor the old accounting could see it. FK-cascade deletes caused
 *   by a conflict-delete DO fire capture DELETE triggers and ARE
 *   counted (measured on the pinned stack).
 * - Accounting backstop: total_changes() delta per phase must equal
 *   captured main-table ops + capture-log inserts + consumed
 *   pre-image marks, EXACTLY — no slack. A write that bypasses
 *   capture (direct sqlite_sequence rewrite, temp-table write,
 *   capture trigger dropped-and-recreated around a write) breaks
 *   the equality and refuses. A caught statement error through the
 *   guarded tx can leave total_changes ahead of the log (the
 *   aborted statement's log rows roll back, its change count does
 *   not); the guard measures total_changes + log state immediately
 *   before and after that one statement and re-baselines the phase
 *   by exactly the unexplained delta of that statement, before the
 *   closure regains control (RT-D05/D06: one caught error formerly
 *   disabled the delta>expected refusal for the whole phase, so
 *   32 REPLACE swaps rode one error; now the absorbed amount is
 *   quantified per error and consumed at once, so later writes in
 *   the phase face exact accounting again). Errors through a
 *   captured raw client are not measured and fail closed.
 *   recursive_triggers is forced OFF at tracker start (the SQLite
 *   default the guard triggers were designed under): with it ON a
 *   conflict-delete would also fire the DELETE capture trigger
 *   while staying uncounted, breaking exactness; a closure that
 *   re-enables it mid-phase is refused by the pragma diff and by
 *   accounting (delta < expected).
 * - DDL / REPLACE / OR REPLACE / OR ROLLBACK / temp-schema access
 *   through the guarded tx is refused lexically (guardedTx) by a
 *   real SQL tokeniser (comments and string literals are tokenised
 *   away, so comment-split OR REPLACE variants and friends are the
 *   same tokens as `OR REPLACE`, while a string literal containing
 *   "or replace" is one literal token and never false-trips):
 *   §27 already refused every DDL effect via the schema diff, so
 *   this only moves the refusal earlier; capture completeness
 *   above and the schema/pragma/sequence/attachment snapshots
 *   remain as the layers for anything lexical checks cannot see.
 * - Foreign triggers (RT-D09): the main-schema trigger set is
 *   compared against the canonical inventory (EXPECTED_TRIGGERS +
 *   body hashes, ledgerVerify.ts) at tracker start — i.e. between
 *   mutations, where the within-mutation schema diff cannot see a
 *   plant. A known name with a tampered body refuses every class.
 *   An unknown (planted) trigger refuses non-protective mutations;
 *   for protective mutations it is dropped before BEGIN so the
 *   protective effect still lands with the chain neutralised
 *   (§27 E18B semantics: protective work is never blocked, and the
 *   planted chain must not fire). Legitimate migration triggers
 *   are exactly the inventory; a migration that adds a trigger
 *   must extend the inventory in the same change or mutations
 *   refuse fail-closed until it does. Missing guard triggers are
 *   not refused here (the action-layer inventory gate owns that;
 *   protective work must remain possible on a partially migrated
 *   DB), but a missing trigger cannot fire a chain either.
 * - Exotic schemas fall back to the §27 full snapshot, unchanged:
 *   WITHOUT ROWID tables, virtual tables, a column literally named
 *   rowid/oid/_rowid_, hidden columns, or any capture-install
 *   failure. Production schema (49 tables, all rowid) takes the
 *   capture path; the fallback keeps §27 semantics bit-for-bit
 *   where capture cannot prove equivalence.
 *
 * Residual limits (recorded, not hidden): a caller who captured the
 * raw client (already outside the service boundary in §27 — it can
 * COMMIT directly) and deliberately enumerates the temp schema to
 * forge capture-log rows or drop/recreate capture triggers around a
 * write can evade the diff (exact accounting catches the
 * drop/recreate shape unless the log is also forged to match);
 * naive captured-client writes (the P09C interleave shape),
 * including REPLACE/UPDATE OR REPLACE conflict-deletes on any
 * UNIQUE key, now fire capture and refuse exactly as the snapshot
 * did. Schemas whose UNIQUE indexes use expressions or generated
 * columns fall back to the §27 snapshot (capture cannot prove
 * victim equivalence there), as do WITHOUT ROWID / virtual /
 * hidden-column schemas. Integers beyond 2^53 are carried as exact
 * decimal strings (profile numeric checks then refuse rather than
 * compare rounded values).
 * ===================================================================== */

/** Before-state rows the profile/interim checks read directly (all
 *  small/bounded tables). Everything else is diff-only. */
const CONTEXT_TABLES: readonly string[] = [
  "broker_connections", "market_state", "meme_market_state",
  "authority_checkpoint", "freeze_transitions",
];

interface PhaseBoundary {
  /** Schema/pragma/sequence/attachment state + context rows. The
   *  `tables` map holds ONLY context tables on the capture path
   *  (all tables on the snapshot fallback). */
  state: WriteSetSnapshot;
  /** Net diff since the previous boundary (empty at the first). */
  diff: WriteSetDiff;
}

/** Opaque pre-statement accounting measurement (capture path). */
interface GuardedStatementMark {
  totalChanges: number;
  /** Expected total_changes contribution of the capture log so far
   *  in this phase (main ops + log rows + consumed-preimage marks). */
  expected: number;
}

interface PhaseTracker {
  /** Measure accounting state before a guarded-tx statement runs,
   *  so a caught error's unexplained total_changes delta can be
   *  quantified exactly (RT-D05/D06). Null on the snapshot path,
   *  whose diff needs no accounting. */
  guardedStatementMark(tx: TxClient): Promise<GuardedStatementMark | null>;
  /** After a guarded-tx statement errored: re-measure and absorb
   *  exactly that statement's unexplained delta into the phase
   *  baseline, before the closure regains control. */
  guardedStatementError(tx: TxClient, mark: GuardedStatementMark | null): Promise<void>;
  /** context=false skips context-row fetches at boundaries whose
   *  state no check reads rows from (after/final/standalone). */
  boundary(tx: TxClient, opts?: { context?: boolean }): Promise<PhaseBoundary>;
  /** Remove capture objects (no-op on the snapshot fallback).
   *  Best-effort; called after COMMIT/ROLLBACK. */
  dispose(client: RawClient): Promise<void>;
}

/** Cheap phase state: complete schema (main+temp in one query),
 *  guarded pragmas + attached DBs + total_changes (one query),
 *  sqlite_sequence, and context-table rows. Capture temp objects
 *  are excluded from tempSchema by exact name. */
async function snapshotPhaseState(
  tx: TxClient,
  excludeTempNames: ReadonlySet<string>,
  withContext = true,
): Promise<{ state: WriteSetSnapshot; totalChanges: number }> {
  const schemaRows = (await tx.execute(
    "SELECT type, name, tbl_name, sql, rootpage, 0 AS is_temp FROM sqlite_master " +
    "UNION ALL SELECT type, name, tbl_name, sql, rootpage, 1 AS is_temp FROM sqlite_temp_master",
  )).rows as Record<string, unknown>[];
  const schema = new Map<string, string>();
  const tempSchema = new Map<string, string>();
  for (const r of schemaRows) {
    const key = `${String(r.type)}:${String(r.name)}`;
    const json = stableRowJson({
      type: r.type, name: r.name, tbl_name: r.tbl_name, sql: r.sql, rootpage: r.rootpage,
    });
    if (Number(r.is_temp) === 1) {
      if (!excludeTempNames.has(String(r.name))) tempSchema.set(key, json);
    } else {
      schema.set(key, json);
    }
  }
  const pragmaSql =
    "SELECT " +
    GUARDED_PRAGMAS.map((n) => `(SELECT ${n} FROM pragma_${n}) AS ${n}`).join(", ") +
    ", (SELECT group_concat(name, char(44)) FROM pragma_database_list) AS __dbs" +
    ", total_changes() AS __tc";
  const pragmaRow = ((await tx.execute(pragmaSql)).rows[0] ?? {}) as Record<string, unknown>;
  const pragmas: Record<string, unknown> = {};
  for (const name of GUARDED_PRAGMAS) pragmas[name] = pragmaRow[name] ?? null;
  const databases = String(pragmaRow.__dbs ?? "main").split(",").filter(Boolean).sort();
  const sequences = new Map<string, number>();
  if (schema.has("table:sqlite_sequence")) {
    const rows = (await tx.execute("SELECT name, seq FROM sqlite_sequence")).rows as Record<string, unknown>[];
    for (const r of rows) sequences.set(String(r.name), Number(r.seq));
  }
  const tables = new Map<string, Map<string, string>>();
  for (const table of withContext ? CONTEXT_TABLES : []) {
    if (!schema.has(`table:${table}`)) continue;
    const rows = (await tx.execute(
      `SELECT rowid AS __s28_rowid, * FROM ${quoteIdent(table)}`,
    )).rows as Record<string, unknown>[];
    const m = new Map<string, string>();
    for (const row of rows) {
      const { __s28_rowid, ...rest } = row;
      m.set(`r:${Number(__s28_rowid)}`, stableRowJson(rest));
    }
    tables.set(table, m);
  }
  // §28 fix2c: profile context in ONE aggregate query (scalar
  // subqueries; rank windows are OFFSET/LIMIT on the PK, so cost
  // is O(cap window), never O(history) — 20k log rows stay cheap).
  // Rank windows cover every insertedCount the profiles admit:
  // decisions cap500/ins1 -> rank498; ai cap300/ins1..16 ->
  // ranks283..298; logs cap1000/ins1..32 -> ranks967..998.
  let profileContext: ProfileContext | undefined;
  if (withContext) {
    const has = (t: string) => schema.has(`table:${t}`);
    const parts: string[] = [];
    const rankSpec: Record<string, [number, number]> = {
      team_decisions: [498, 1], meme_decisions: [498, 1],
      ai_decisions: [283, 16], meme_ai_decisions: [283, 16],
      logs: [967, 32],
    };
    for (const [table, [offset, limit]] of Object.entries(rankSpec)) {
      if (!has(table)) continue;
      parts.push(`(SELECT COUNT(*) FROM ${quoteIdent(table)}) AS "count:${table}"`);
      parts.push(`(SELECT group_concat(id) FROM (SELECT id FROM ${quoteIdent(table)} ORDER BY id DESC LIMIT ${limit} OFFSET ${offset})) AS "rank:${table}"`);
    }
    if (has("positions")) parts.push(`(SELECT group_concat(id || ':' || COALESCE(decision_id, '')) FROM positions WHERE status = 'open') AS "open:positions"`);
    if (has("meme_positions")) parts.push(`(SELECT group_concat(id || ':' || COALESCE(decision_id, '')) FROM meme_positions WHERE status = 'open') AS "open:meme_positions"`);
    if (has("settlement_outbox")) parts.push(`(SELECT group_concat(server || ':' || position_id) FROM settlement_outbox WHERE status = 'pending') AS "outbox"`);
    if (has("broker_orders")) parts.push(`(SELECT group_concat(id) FROM (SELECT id FROM broker_orders WHERE status = 'pending' ORDER BY id ASC LIMIT 10)) AS "pendingBroker"`);
    const ctxRow = parts.length
      ? ((await tx.execute(`SELECT ${parts.join(", ")}`)).rows[0] ?? {}) as Record<string, unknown>
      : {};
    const counts = new Map<string, number>();
    const rankIds = new Map<string, Map<number, number>>();
    for (const [table, [offset]] of Object.entries(rankSpec)) {
      if (!has(table)) continue;
      counts.set(table, Number(ctxRow[`count:${table}`] ?? 0));
      const ranks = new Map<number, number>();
      const raw = ctxRow[`rank:${table}`];
      if (typeof raw === "string" && raw.length) {
        raw.split(",").forEach((s, i) => ranks.set(offset + i, Number(s)));
      }
      rankIds.set(table, ranks);
    }
    const parseOpen = (raw: unknown): { id: number; decisionId: number | null }[] =>
      typeof raw === "string" && raw.length
        ? raw.split(",").map((p) => {
            const [id, did] = p.split(":");
            return { id: Number(id), decisionId: did ? Number(did) : null };
          })
        : [];
    profileContext = {
      counts,
      rankIds,
      openPositions: {
        positions: parseOpen(ctxRow["open:positions"]),
        meme_positions: parseOpen(ctxRow["open:meme_positions"]),
      },
      pendingOutbox: typeof ctxRow.outbox === "string" && ctxRow.outbox.length
        ? ctxRow.outbox.split(",").map((p) => {
            const [server, pid] = p.split(":");
            return { server: server!, positionId: Number(pid) };
          })
        : [],
      pendingBrokerOrderIds: typeof ctxRow.pendingBroker === "string" && ctxRow.pendingBroker.length
        ? ctxRow.pendingBroker.split(",").map(Number)
        : [],
    };
  }
  return {
    state: { tables, schema, tempSchema, sequences, pragmas, databases, profileContext },
    totalChanges: Number(pragmaRow.__tc ?? 0),
  };
}

/** Parse one quote()-joined row image back into column values.
 *  quote() is exact: reals round-trip (17 sig digits), strings are
 *  ''-escaped, blobs are X'hex', NULL is NULL. Integers beyond
 *  2^53 stay exact decimal strings (see header). */
function parseQuotedRow(image: string, columns: readonly string[]): Record<string, unknown> {
  const values: unknown[] = [];
  let i = 0;
  const n = image.length;
  while (i < n) {
    if (image.startsWith("NULL", i) && (i + 4 === n || image[i + 4] === ",")) {
      values.push(null);
      i += 4;
    } else if (image[i] === "'") {
      let s = "";
      i++;
      for (;;) {
        const j = image.indexOf("'", i);
        if (j === -1) { s += image.slice(i); i = n; break; }
        s += image.slice(i, j);
        if (image[j + 1] === "'") { s += "'"; i = j + 2; continue; }
        i = j + 1;
        break;
      }
      values.push(s);
    } else if ((image[i] === "X" || image[i] === "x") && image[i + 1] === "'") {
      const j = image.indexOf("'", i + 2);
      const hex = image.slice(i + 2, j === -1 ? n : j);
      const bytes: number[] = [];
      for (let k = 0; k + 1 < hex.length; k += 2) bytes.push(parseInt(hex.slice(k, k + 2), 16));
      values.push(bytes);
      i = (j === -1 ? n : j + 1);
    } else {
      let j = image.indexOf(",", i);
      if (j === -1) j = n;
      const tok = image.slice(i, j);
      if (/^-?\d+$/.test(tok)) {
        const big = BigInt(tok);
        values.push(big > 9007199254740991n || big < -9007199254740991n ? `bigint:${tok}` : Number(tok));
      } else {
        values.push(Number(tok));
      }
      i = j;
    }
    if (image[i] === ",") i++;
  }
  const row: Record<string, unknown> = {};
  columns.forEach((col, idx) => { row[col] = values[idx] ?? null; });
  return row;
}

interface CaptureUniqueKey {
  /** Key columns with the index's collation per column. */
  cols: { name: string; coll: string }[];
  /** Partial-index predicate (victim side), or null. Applied to the
   *  victim search so the partial index itself serves the lookup;
   *  NEW-side predicate satisfaction is deliberately not required
   *  (over-approximation: a surviving victim yields no delete). */
  predicate: string | null;
}

interface CaptureTable {
  name: string;
  columns: string[];
  /** Every UNIQUE index on the table (conflict-victim keys). The
   *  rowid occupant is always a victim candidate separately. */
  uniqueKeys: CaptureUniqueKey[];
}

/** Strip comments and string literals from DDL text so keyword
 *  checks cannot be evaded by comment-split WITHOUT ROWID shapes (the
 *  capture-install failure fallback remains the second layer). */
function stripSqlCommentsAndStrings(sql: string): string {
  let out = "";
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i]!;
    if (ch === "'") {
      i++;
      while (i < sql.length) {
        if (sql[i] === "'" && sql[i + 1] === "'") { i += 2; continue; }
        if (sql[i] === "'") { i++; break; }
        i++;
      }
      out += "''";
      continue;
    }
    if (ch === "-" && sql[i + 1] === "-") {
      while (i < sql.length && sql[i] !== "\n") i++;
      out += " ";
      continue;
    }
    if (ch === "/" && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      i = end === -1 ? sql.length : end + 2;
      out += " ";
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

/** Extract a partial index's WHERE predicate from its stored
 *  CREATE INDEX text, or null when unparseable/unsafe (caller then
 *  falls back to the snapshot path). The predicate is schema DDL
 *  embedded verbatim into the victim search; anything with a
 *  statement separator, subquery or comment is rejected. */
function partialIndexPredicate(indexSql: string): string | null {
  const open = indexSql.indexOf("(");
  if (open === -1) return null;
  let depth = 0;
  let close = -1;
  for (let i = open; i < indexSql.length; i++) {
    const ch = indexSql[i]!;
    if (ch === "'") {
      i++;
      while (i < indexSql.length && !(indexSql[i] === "'" && indexSql[i + 1] !== "'")) {
        i += indexSql[i] === "'" ? 2 : 1;
      }
      continue;
    }
    if (ch === "(") depth++;
    else if (ch === ")") { depth--; if (depth === 0) { close = i; break; } }
  }
  if (close === -1) return null;
  const rest = indexSql.slice(close + 1).trim();
  const m = /^where\s+([\s\S]+)$/i.exec(rest);
  if (!m) return null;
  const pred = m[1]!.trim().replace(/;+$/, "").trim();
  if (!pred || /;|--|\/\*|\bselect\b/i.test(pred)) return null;
  return pred;
}

/** Column lists cached by exact schema digest: trigger SQL depends
 *  only on (table, columns), and the schema snapshot is already
 *  read every mutation, so the cache key is free and exact. */
const capturePlanCache = new Map<string, CaptureTable[] | null>();

async function capturePlan(
  client: RawClient,
  schema: Map<string, string>,
): Promise<CaptureTable[] | null> {
  const digest = sha256Hex([...schema.entries()].sort().map(([k, v]) => `${k}=${v}`).join("\n"));
  const cached = capturePlanCache.get(digest);
  if (cached !== undefined) return cached;
  let plan: CaptureTable[] | null = [];
  for (const [key, json] of schema) {
    if (!key.startsWith("table:")) continue;
    const name = key.slice("table:".length);
    if (name.startsWith("sqlite_")) continue;
    const sql = String((JSON.parse(json) as Record<string, unknown>).sql ?? "");
    const bareSql = stripSqlCommentsAndStrings(sql);
    if (/\bwithout\s+rowid\b/i.test(bareSql) || /\bcreate\s+virtual\s+table\b/i.test(bareSql)) { plan = null; break; }
    const cols = (await client.execute(
      `PRAGMA table_xinfo(${quoteIdent(name)})`,
    )).rows as Record<string, unknown>[];
    const columns: string[] = [];
    const generated = new Set<string>();
    let eligible = cols.length > 0;
    for (const c of cols) {
      const colName = String(c.name);
      const hidden = Number(c.hidden ?? 0);
      // hidden=1 is a genuinely hidden column (FTS etc.) — SELECT *
      // in the §27 snapshot never saw it; capture must not invent a
      // diff for it. Generated columns (2/3) ARE in SELECT *.
      if (hidden === 1 || colName === "rowid" || colName === "oid" || colName === "_rowid_") {
        eligible = false;
        break;
      }
      if (hidden === 2 || hidden === 3) generated.add(colName);
      columns.push(colName);
    }
    if (!eligible) { plan = null; break; }
    // Conflict-victim keys: every UNIQUE index (PK / UNIQUE /
    // partial). Expression keys (cid=-2) and generated-column keys
    // cannot be matched against NEW provably — snapshot fallback.
    const uniqueKeys: CaptureUniqueKey[] = [];
    const indexes = (await client.execute(
      `PRAGMA index_list(${quoteIdent(name)})`,
    )).rows as Record<string, unknown>[];
    for (const idx of indexes) {
      if (Number(idx.unique) !== 1) continue;
      const idxName = String(idx.name);
      const xinfo = (await client.execute(
        `PRAGMA index_xinfo(${quoteIdent(idxName)})`,
      )).rows as Record<string, unknown>[];
      const keyCols: { name: string; coll: string }[] = [];
      let rowidOnly = true;
      for (const x of xinfo) {
        if (Number(x.key) !== 1) continue;
        const cid = Number(x.cid);
        if (cid === -1) continue; // explicit rowid key: covered by rowid victim
        rowidOnly = false;
        const colName = x.name === null || x.name === undefined ? "" : String(x.name);
        const coll = String(x.coll ?? "BINARY");
        if (cid < 0 || !colName || generated.has(colName) || !/^[A-Za-z][A-Za-z0-9_]*$/.test(coll)) {
          eligible = false;
          break;
        }
        keyCols.push({ name: colName, coll });
      }
      if (!eligible) break;
      if (rowidOnly || keyCols.length === 0) continue;
      let predicate: string | null = null;
      if (Number(idx.partial) === 1) {
        const idxJson = schema.get(`index:${idxName}`);
        const idxSql = idxJson ? String((JSON.parse(idxJson) as Record<string, unknown>).sql ?? "") : "";
        predicate = idxSql ? partialIndexPredicate(idxSql) : null;
        if (predicate === null) { eligible = false; break; }
      }
      uniqueKeys.push({ cols: keyCols, predicate });
    }
    if (!eligible) { plan = null; break; }
    plan.push({ name, columns, uniqueKeys });
  }
  if (capturePlanCache.size > 8) capturePlanCache.clear();
  capturePlanCache.set(digest, plan);
  return plan;
}

interface CaptureRow {
  tbl: string;
  op: string;
  rid: number;
  old_rid: number | null;
  oldj: string | null;
  newj: string | null;
  done: number;
}

/** Coalesce raw capture rows into the §27 net diff (see header). */
function coalesceCapture(rows: CaptureRow[], plan: CaptureTable[]): WriteSetDiff {
  const columnsOf = new Map(plan.map((t) => [t.name, t.columns]));
  type Entry = {
    kind: "inserted" | "deleted" | "updated" | "preimage";
    rid: number;
    before: Record<string, unknown> | null;
    after: Record<string, unknown> | null;
    /** Set when an UPDATE moved this entry from another rowid
     *  (rowid-displacement conflict-delete disambiguation). */
    movedFrom?: number;
  };
  const perTable = new Map<string, Map<string, Entry>>();
  const entryFor = (tbl: string, rid: number): Entry | undefined =>
    perTable.get(tbl)?.get(`r:${rid}`);
  const put = (tbl: string, e: Entry): void => {
    let m = perTable.get(tbl);
    if (!m) { m = new Map(); perTable.set(tbl, m); }
    m.set(`r:${e.rid}`, e);
  };
  const drop = (tbl: string, rid: number): void => { perTable.get(tbl)?.delete(`r:${rid}`); };
  for (const r of rows) {
    const cols = columnsOf.get(r.tbl);
    if (!cols) continue; // table created mid-phase: schema diff refuses
    const oldRow = r.oldj !== null ? parseQuotedRow(r.oldj, cols) : null;
    const newRow = r.newj !== null ? parseQuotedRow(r.newj, cols) : null;
    if (r.op === "x") {
      // Pre-image of a row an INSERT is about to replace/upsert/ignore.
      if (!entryFor(r.tbl, r.rid)) {
        put(r.tbl, { kind: "preimage", rid: r.rid, before: oldRow, after: null });
      }
    } else if (r.op === "i") {
      const e = entryFor(r.tbl, r.rid);
      if (!e) put(r.tbl, { kind: "inserted", rid: r.rid, before: null, after: newRow });
      else if (e.kind === "preimage" || e.kind === "deleted") {
        put(r.tbl, { kind: "updated", rid: r.rid, before: e.before, after: newRow });
      } else {
        e.after = newRow; // inserted-then-replaced / updated-then-replaced
      }
    } else if (r.op === "u") {
      const oldRid = r.old_rid ?? r.rid;
      const e = entryFor(r.tbl, oldRid);
      if (!e) {
        put(r.tbl, {
          kind: "updated", rid: r.rid, before: oldRow, after: newRow,
          ...(oldRid !== r.rid ? { movedFrom: oldRid } : {}),
        });
      } else if (e.kind === "inserted") {
        e.after = newRow;
        if (e.rid !== r.rid) { drop(r.tbl, e.rid); e.movedFrom = e.rid; e.rid = r.rid; put(r.tbl, e); }
      } else {
        // preimage / updated / deleted-then-updated: keep the
        // earliest before-image.
        const before = e.kind === "deleted" ? oldRow : e.before;
        drop(r.tbl, oldRid);
        put(r.tbl, {
          kind: "updated", rid: r.rid, before, after: newRow,
          ...(oldRid !== r.rid ? { movedFrom: oldRid } : {}),
        });
      }
    } else if (r.op === "d" || r.op === "c") {
      // 'd' = captured DELETE; 'c' = synthesised REPLACE
      // conflict-delete of a pre-imaged victim (RT-D02/D04).
      const e = entryFor(r.tbl, r.rid);
      if (!e || e.kind === "preimage") {
        put(r.tbl, { kind: "deleted", rid: r.rid, before: e?.before ?? oldRow, after: null });
      } else if (e.kind === "deleted") {
        // Duplicate conflict-delete record for the same victim
        // (stale + current pre-images): keep the first.
      } else if (r.op === "c" && r.old_rid !== null && r.old_rid !== r.rid && e.kind === "updated" && e.movedFrom === r.old_rid) {
        // UPDATE OR REPLACE moved a row onto the victim's rowid:
        // net diff is deleted@old_rid (the moved row's before
        // image) + updated@rid (before = victim, after = final).
        put(r.tbl, { kind: "deleted", rid: r.old_rid, before: e.before, after: null });
        e.before = oldRow;
      } else if (r.op === "c" && r.old_rid !== null && r.old_rid !== r.rid && e.kind === "inserted" && e.movedFrom === r.old_rid) {
        // Row inserted this phase then moved onto the victim:
        // net is updated@rid (before = victim, after = final).
        put(r.tbl, { kind: "updated", rid: r.rid, before: oldRow, after: e.after });
      } else if (e.kind === "inserted") drop(r.tbl, r.rid); // net nothing
      else put(r.tbl, { kind: "deleted", rid: r.rid, before: e.before ?? oldRow, after: null });
    }
  }
  const diff: WriteSetDiff = new Map();
  for (const [tbl, entries] of perTable) {
    const inserted: WriteSetRowChange[] = [];
    const deleted: WriteSetRowChange[] = [];
    const updated: WriteSetRowUpdate[] = [];
    for (const e of entries.values()) {
      if (e.kind === "inserted") inserted.push({ rowid: e.rid, row: e.after! });
      else if (e.kind === "deleted") deleted.push({ rowid: e.rid, row: e.before! });
      else if (e.kind === "updated") {
        if (stableRowJson(e.before!) === stableRowJson(e.after!)) continue;
        const changed = [...new Set([...Object.keys(e.before!), ...Object.keys(e.after!)])]
          .filter((k) => e.before![k] !== e.after![k]);
        updated.push({ rowid: e.rid, before: e.before!, after: e.after!, changed });
      }
      // preimage alone: INSERT OR IGNORE / conflict — no net diff.
    }
    if (inserted.length > 0 || deleted.length > 0 || updated.length > 0) {
      diff.set(tbl, { inserted, deleted, updated });
    }
  }
  return diff;
}

/** Capture-path tracker. Install BEFORE BEGIN IMMEDIATE (autocommit
 *  temp DDL): an install failure then falls back to the snapshot
 *  path with no transaction disturbed, and a shared-connection
 *  write landing before BEGIN is captured and surfaces in the
 *  interim diff (refusing this mutation) instead of joining its
 *  transaction and rolling back with it (P09C). */
interface CaptureSession {
  logTable: string;
  logIndex: string;
  triggerNames: string[];
  plan: CaptureTable[];
  schemaDigest: string;
  /** Exact temp-schema JSON per capture object, verified on reuse
   *  so a tampered/dropped capture object forces reinstall. */
  tempSql: Map<string, string>;
}

/** §28: capture triggers are cached per client connection (install
 *  is ~4 DDL statements per table; amortising it keeps small-DB
 *  mutation latency at or below the §27 snapshot's). The cache is
 *  keyed by client identity and validated against the exact schema
 *  digest + capture-object SQL on every use; any mismatch drops
 *  and reinstalls. Direct writes between mutations accumulate in
 *  the log and are drained (discarded — they committed in
 *  autocommit as their own work) at the next tracker start. */
const captureSessions = new WeakMap<object, CaptureSession>();

async function dropCaptureSession(client: RawClient, session: CaptureSession): Promise<void> {
  for (const name of session.triggerNames) {
    try { await client.execute(`DROP TRIGGER IF EXISTS temp.${quoteIdent(name)}`); } catch { /* best effort */ }
  }
  try { await client.execute(`DROP TABLE IF EXISTS temp.${quoteIdent(session.logTable)}`); } catch { /* best effort */ }
}

class CaptureTracker implements PhaseTracker {
  private prevTotalChanges: number | null = null;
  private carry: CaptureRow[] = [];
  private firstBoundary = true;
  private poisoned = false;
  constructor(
    private readonly client: RawClient,
    private readonly session: CaptureSession,
  ) {}

  private get logTable(): string { return this.session.logTable; }
  private get plan(): CaptureTable[] { return this.session.plan; }

  get tempNames(): ReadonlySet<string> {
    return new Set([this.session.logTable, this.session.logIndex, ...this.session.triggerNames]);
  }

  /** Accounting state of the current phase log: total_changes plus
   *  the exact total_changes contribution the log explains so far
   *  (main ops i/u/d + every log row + consumed-preimage marks;
   *  'x'/'c' rows explain only their own log insert, and each mark
   *  update explains one). Log row count is max(id): ids are dense
   *  within a phase (drained empty at each boundary, aborted log
   *  inserts roll back and their ids are reused). */
  private async accountingMark(tx: TxClient): Promise<GuardedStatementMark> {
    const log = quoteIdent(this.logTable);
    const row = ((await tx.execute(
      `SELECT total_changes() AS tc, ` +
      `(SELECT coalesce(max(id), 0) FROM temp.${log}) AS log_rows, ` +
      `(SELECT count(*) FROM temp.${log} WHERE op IN ('x','c')) AS xc_rows, ` +
      `(SELECT count(*) FROM temp.${log} WHERE op = 'x' AND done = 1) AS marked`,
    )).rows[0] ?? {}) as Record<string, unknown>;
    const logRows = Number(row.log_rows ?? 0);
    const mainOps = logRows - Number(row.xc_rows ?? 0);
    return {
      totalChanges: Number(row.tc ?? 0),
      expected: mainOps + logRows + Number(row.marked ?? 0),
    };
  }

  async guardedStatementMark(tx: TxClient): Promise<GuardedStatementMark | null> {
    if (this.prevTotalChanges === null) return null; // before first boundary
    try {
      return await this.accountingMark(tx);
    } catch {
      return null; // measurement failure: error path fails closed
    }
  }

  async guardedStatementError(tx: TxClient, mark: GuardedStatementMark | null): Promise<void> {
    if (!mark || this.prevTotalChanges === null) return;
    try {
      const after = await this.accountingMark(tx);
      // Exactly this statement's unexplained delta (aborted writes
      // counted by total_changes but rolled back out of the log).
      // Absorbed into the baseline now — not carried as slack — so
      // every later write in the phase faces exact accounting.
      const unexplained =
        (after.totalChanges - mark.totalChanges) - (after.expected - mark.expected);
      this.prevTotalChanges += unexplained;
    } catch {
      // Transaction gone (e.g. RAISE(ROLLBACK) in a foreign
      // trigger): assertStillInTransaction / boundary refuses.
    }
  }

  async boundary(tx: TxClient, opts?: { context?: boolean }): Promise<PhaseBoundary> {
    const rows = (await tx.execute(
      `SELECT tbl, op, rid, old_rid, oldj, newj, done FROM temp.${quoteIdent(this.logTable)} ORDER BY id`,
    )).rows as unknown as CaptureRow[];
    const { state, totalChanges } = await snapshotPhaseState(tx, this.tempNames, opts?.context !== false);
    await tx.execute(`DELETE FROM temp.${quoteIdent(this.logTable)}`);
    // total_changes after the drain-delete is the next phase's base;
    // the delete itself is service bookkeeping, never a diff.
    const baseRow = ((await tx.execute("SELECT total_changes() AS tc")).rows[0] ?? {}) as Record<string, unknown>;
    if (this.firstBoundary) {
      // Rows captured before BEGIN (shared-connection interleave in
      // autocommit, or between install and BEGIN) belong to the
      // interim phase diff; accounting starts from here.
      this.carry = rows;
      this.firstBoundary = false;
      this.prevTotalChanges = Number(baseRow.tc ?? totalChanges);
      return { state, diff: new Map() };
    }
    const delta = totalChanges - (this.prevTotalChanges ?? totalChanges);
    const mainOps = rows.filter((r) => r.op === "i" || r.op === "u" || r.op === "d").length;
    const marked = rows.filter((r) => r.op === "x" && Number(r.done) === 1).length;
    const expected = mainOps + rows.length + marked;
    this.prevTotalChanges = Number(baseRow.tc ?? totalChanges);
    // Exact accounting, no slack (RT-D05/D06): caught guarded-tx
    // errors were already re-baselined per statement; anything
    // else unexplained in either direction is a capture bypass
    // (delta > expected) or a captured-but-uncounted write such
    // as a conflict-delete under a re-enabled recursive_triggers
    // (delta < expected).
    if (delta !== expected) {
      this.poisoned = true; // force fresh capture names next time
      throw new Error(
        `MUTATION_REFUSED: effect_forbidden — write-set accounting mismatch: total_changes moved ${delta}, ` +
        `capture log explains ${expected} (main ops ${mainOps} + log rows ${rows.length} + preimage marks ${marked}); ` +
        `a write bypassed capture (dropped capture trigger, direct system-table or temp write) — refusing`,
      );
    }
    const diff = coalesceCapture([...this.carry, ...rows], this.plan);
    this.carry = [];
    return { state, diff };
  }

  async dispose(client: RawClient): Promise<void> {
    // Cached session stays installed for the next mutation on this
    // connection; only a poisoned session (accounting mismatch —
    // possible capture tampering) is dropped and evicted.
    if (!this.poisoned) return;
    captureSessions.delete(this.client as object);
    await dropCaptureSession(client, this.session);
  }
}

/** §27 snapshot tracker (fallback for exotic schemas): identical
 *  boundaries, diff computed from full before/after snapshots. */
class SnapshotTracker implements PhaseTracker {
  private prev: WriteSetSnapshot | null = null;
  async guardedStatementMark(): Promise<GuardedStatementMark | null> { return null; }
  async guardedStatementError(): Promise<void> { /* snapshot diff is exact */ }
  async boundary(tx: TxClient, _opts?: { context?: boolean }): Promise<PhaseBoundary> {
    const state = await snapshotWriteSet(tx);
    const diff = this.prev ? diffWriteSets(this.prev, state) : new Map();
    this.prev = state;
    return { state, diff };
  }
  async dispose(): Promise<void> { /* nothing installed */ }
}

/** Install capture triggers, or return the snapshot tracker when
 *  the schema is ineligible / install fails. Reads the schema once
 *  (also returns pre-existing temp objects + databases for the
 *  connection-cleanup baseline). Caller must dispose() the tracker
 *  after the transaction settles, on every path. */
async function startPhaseTracker(
  client: RawClient,
  opts?: { foreignTriggerPolicy?: "refuse" | "drop" },
): Promise<{
  tracker: PhaseTracker;
  baseline: { tempObjects: Set<string>; databases: Set<string> };
  captureTables: string[] | null;
  schemaDigest: string;
}> {
  // §28 fix-round: exact accounting + conflict-delete synthesis
  // require the SQLite-default recursive_triggers=OFF (see header).
  // Reset it like writable_schema/ignore_check_constraints: a prior
  // writer must not leave connection semantics changed.
  await client.execute("PRAGMA recursive_triggers = OFF");
  const { state } = await snapshotPhaseState(client, new Set(), false);
  // RT-D09: trigger inventory between mutations. The within-
  // mutation schema diff cannot see a trigger planted before BEGIN;
  // compare the full main-schema trigger set (names + bodies)
  // against the canonical inventory before anything runs.
  {
    const foreign: string[] = [];
    const tampered: string[] = [];
    for (const [key, json] of state.schema) {
      if (!key.startsWith("trigger:")) continue;
      const name = key.slice("trigger:".length);
      if (!EXPECTED_TRIGGERS.includes(name)) { foreign.push(name); continue; }
      const sql = (JSON.parse(json) as Record<string, unknown>).sql;
      const want = EXPECTED_TRIGGER_BODY_HASHES[name];
      if (want !== undefined && (typeof sql !== "string" || hashTriggerSql(sql) !== want)) {
        tampered.push(name);
      }
    }
    if (tampered.length > 0) {
      throw new Error(
        `MUTATION_REFUSED: effect_forbidden — guard trigger(s) ${tampered.join(", ")} present with a non-canonical body ` +
        `(replaced between mutations); refusing every mutation class until the canonical guard is restored`,
      );
    }
    if (foreign.length > 0) {
      if (opts?.foreignTriggerPolicy !== "drop") {
        throw new Error(
          `MUTATION_REFUSED: effect_forbidden — foreign trigger(s) ${foreign.join(", ")} present in the main schema ` +
          `(planted between mutations, outside the canonical trigger inventory); refusing rather than letting a planted chain fire inside the mutation`,
        );
      }
      // Protective path: drop the planted chain before BEGIN so the
      // protective effect lands and the chain cannot fire (§27
      // E18B). The drop is outside the mutation transaction and is
      // not part of the verified diff — it removes only objects
      // outside the canonical inventory.
      for (const name of foreign) {
        await client.execute(`DROP TRIGGER IF EXISTS main.${quoteIdent(name)}`);
        state.schema.delete(`trigger:${name}`);
      }
    }
  }
  const schemaDigest = sha256Hex([...state.schema.entries()].sort().map(([k, v]) => `${k}=${v}`).join("\n"));
  const plan = await capturePlan(client, state.schema);
  const cached = captureSessions.get(client as object);
  // Drop stale capture objects from a previous session on this
  // connection (e.g. caller wrapped the client in a fresh object,
  // so the WeakMap cache missed): left in place they would trip
  // the pre-existing-temp refusal. Only s28cap_* names are touched;
  // any other pre-existing temp object still refuses as in §27.
  {
    const keep = cached ? new Set([cached.logTable, cached.logIndex, ...cached.triggerNames]) : new Set<string>();
    const stale = [...state.tempSchema.keys()]
      .map((k) => k.split(/:(.+)/).slice(0, 2) as [string, string])
      .filter(([, name]) => name.startsWith("s28cap_") && !keep.has(name));
    const order = ["trigger", "view", "index", "table"];
    stale.sort((a, b) => order.indexOf(a[0]) - order.indexOf(b[0]));
    for (const [type, name] of stale) {
      try { await client.execute(`DROP ${type.toUpperCase()} IF EXISTS temp.${quoteIdent(name)}`); } catch { /* best effort */ }
    }
    if (stale.length > 0) {
      for (const [type, name] of stale) state.tempSchema.delete(`${type}:${name}`);
    }
  }
  if (!plan) {
    // Exotic schema: §27 snapshot path. Any cached capture session
    // must come down first — its temp objects would otherwise trip
    // the snapshot's pre-existing-temp refusal.
    if (cached) {
      captureSessions.delete(client as object);
      await dropCaptureSession(client, cached);
    }
    const fresh = await snapshotPhaseState(client, new Set(), false);
    return {
      tracker: new SnapshotTracker(),
      baseline: {
        tempObjects: new Set(fresh.state.tempSchema.keys()),
        databases: new Set(fresh.state.databases),
      },
      captureTables: null,
      schemaDigest,
    };
  }
  const baselineFor = (session: CaptureSession) => ({
    // Capture objects are part of the baseline so connection
    // cleanup after a refusal does not drop the cached session;
    // attacker-created temp objects are still cleaned.
    tempObjects: new Set([
      ...[...state.tempSchema.keys()].filter((k) => !k.includes(session.logTable)),
      `table:${session.logTable}`,
      `index:${session.logIndex}`,
      ...session.triggerNames.map((n) => `trigger:${n}`),
    ]),
    databases: new Set(state.databases),
  });
  if (cached && cached.schemaDigest === schemaDigest) {
    // Validate capture objects are exactly as installed.
    let intact = true;
    for (const [key, json] of cached.tempSql) {
      if (state.tempSchema.get(key) !== json) { intact = false; break; }
    }
    if (intact) {
      // Drain writes captured between mutations (autocommit direct
      // writes are their own committed work, not this mutation's).
      await client.execute(`DELETE FROM temp.${quoteIdent(cached.logTable)}`);
      return {
        tracker: new CaptureTracker(client, cached),
        baseline: baselineFor(cached),
        captureTables: plan.map((t) => t.name),
        schemaDigest,
      };
    }
  }
  if (cached) {
    captureSessions.delete(client as object);
    await dropCaptureSession(client, cached);
  }
  const suffix = randomUUID().replace(/-/g, "").slice(0, 16);
  const logTable = `s28cap_${suffix}`;
  const logIndex = `${logTable}_idx`;
  const triggerNames: string[] = [];
  const session: CaptureSession = {
    logTable, logIndex, triggerNames, plan, schemaDigest, tempSql: new Map(),
  };
  try {
    await client.execute(
      `CREATE TEMP TABLE ${quoteIdent(logTable)} (id INTEGER PRIMARY KEY, tbl TEXT, op TEXT, rid INTEGER, old_rid INTEGER, oldj TEXT, newj TEXT, done INTEGER NOT NULL DEFAULT 0)`,
    );
    await client.execute(
      `CREATE INDEX ${quoteIdent(logIndex)} ON ${quoteIdent(logTable)} (op, done, tbl)`,
    );
    const log = quoteIdent(logTable);
    let idx = 0;
    for (const table of plan) {
      const t = quoteIdent(table.name);
      const lit = `'${table.name.replace(/'/g, "''")}'`;
      const oldImage = table.columns.map((c) => `quote(OLD.${quoteIdent(c)})`).join("||','||");
      const newImage = table.columns.map((c) => `quote(NEW.${quoteIdent(c)})`).join("||','||");
      const preImage = table.columns.map((c) => `quote(${quoteIdent(c)})`).join("||','||");
      // Conflict-victim pre-images (RT-D02/D04): rowid occupant +
      // every UNIQUE-key match. One INSERT..SELECT per key so each
      // lookup uses its index (partial predicates included so the
      // partial index itself serves the search).
      const victimInserts = (isInsert: boolean): string => {
        const oldRid = isInsert ? "rowid" : "OLD.rowid";
        const stmts = [
          `INSERT INTO ${log} (tbl, op, rid, old_rid, oldj) ` +
          `SELECT ${lit}, 'x', rowid, ${oldRid}, ${preImage} FROM ${t} ` +
          `WHERE rowid = NEW.rowid${isInsert ? "" : " AND rowid <> OLD.rowid"}`,
        ];
        for (const key of table.uniqueKeys) {
          const match = key.cols
            .map((c) => `${quoteIdent(c.name)} COLLATE ${c.coll} = NEW.${quoteIdent(c.name)}`)
            .join(" AND ");
          stmts.push(
            `INSERT INTO ${log} (tbl, op, rid, old_rid, oldj) ` +
            `SELECT ${lit}, 'x', rowid, ${oldRid}, ${preImage} FROM ${t} ` +
            `WHERE (${match})${isInsert ? "" : " AND rowid <> OLD.rowid"}` +
            (key.predicate ? ` AND (${key.predicate})` : ""),
          );
        }
        return stmts.join("; ") + ";";
      };
      // Conflict-delete synthesis + pre-image consumption. A victim
      // that is gone (and whose disappearance is not already
      // explained by a captured delete/update after its pre-image)
      // was deleted by REPLACE conflict resolution — the one leg
      // SQLite neither fires DELETE triggers for nor counts.
      const synthesis = (isInsert: boolean): string => {
        const gone = isInsert
          ? `x.rid <> NEW.rowid AND NOT EXISTS (SELECT 1 FROM ${t} WHERE rowid = x.rid)`
          : `((x.rid <> NEW.rowid AND NOT EXISTS (SELECT 1 FROM ${t} WHERE rowid = x.rid)) ` +
            `OR (x.rid = NEW.rowid AND x.old_rid = OLD.rowid AND OLD.rowid <> NEW.rowid))`;
        return (
          `INSERT INTO ${log} (tbl, op, rid, old_rid, oldj) ` +
          `SELECT x.tbl, 'c', x.rid, x.old_rid, x.oldj FROM ${log} x ` +
          `WHERE x.tbl = ${lit} AND x.op = 'x' AND x.done = 0 AND (${gone}) ` +
          `AND NOT EXISTS (SELECT 1 FROM ${log} y WHERE y.tbl = x.tbl AND y.id > x.id ` +
          `AND ((y.op IN ('c','d') AND y.rid = x.rid) OR (y.op = 'u' AND y.old_rid = x.rid))) ` +
          `AND NOT EXISTS (SELECT 1 FROM ${log} x2 WHERE x2.tbl = x.tbl AND x2.op = 'x' AND x2.done = 0 ` +
          `AND x2.rid = x.rid AND x2.old_rid IS x.old_rid AND x2.id < x.id); ` +
          `UPDATE ${log} SET done = 1 WHERE tbl = ${lit} AND op = 'x' AND done = 0;`
        );
      };
      const defs: [string, string][] = [
        ["x", `CREATE TEMP TRIGGER ${quoteIdent(`${logTable}_t${idx}x`)} BEFORE INSERT ON ${t} BEGIN ` +
          `${victimInserts(true)} END`],
        ["i", `CREATE TEMP TRIGGER ${quoteIdent(`${logTable}_t${idx}i`)} AFTER INSERT ON ${t} BEGIN ` +
          `INSERT INTO ${log} (tbl, op, rid, old_rid, newj) VALUES (${lit}, 'i', NEW.rowid, NULL, ${newImage}); ` +
          `${synthesis(true)} END`],
        ["y", `CREATE TEMP TRIGGER ${quoteIdent(`${logTable}_t${idx}y`)} BEFORE UPDATE ON ${t} BEGIN ` +
          `${victimInserts(false)} END`],
        ["u", `CREATE TEMP TRIGGER ${quoteIdent(`${logTable}_t${idx}u`)} AFTER UPDATE ON ${t} BEGIN ` +
          `INSERT INTO ${log} (tbl, op, rid, old_rid, oldj, newj) VALUES (${lit}, 'u', NEW.rowid, OLD.rowid, ${oldImage}, ${newImage}); ` +
          `${synthesis(false)} END`],
        ["d", `CREATE TEMP TRIGGER ${quoteIdent(`${logTable}_t${idx}d`)} AFTER DELETE ON ${t} BEGIN ` +
          `INSERT INTO ${log} (tbl, op, rid, old_rid, oldj) VALUES (${lit}, 'd', OLD.rowid, OLD.rowid, ${oldImage}); END`],
      ];
      for (const [kind, sql] of defs) {
        await client.execute(sql);
        triggerNames.push(`${logTable}_t${idx}${kind}`);
      }
      idx++;
    }
    // Record exact temp-schema shape for reuse validation.
    const installed = await snapshotPhaseState(client, new Set(), false);
    for (const [key, json] of installed.state.tempSchema) {
      if (key.includes(logTable)) session.tempSql.set(key, json);
    }
    if (session.tempSql.size !== triggerNames.length + 2) {
      throw new Error("capture install incomplete");
    }
  } catch {
    await dropCaptureSession(client, session);
    const fresh = await snapshotPhaseState(client, new Set(), false);
    return {
      tracker: new SnapshotTracker(),
      baseline: {
        tempObjects: new Set(fresh.state.tempSchema.keys()),
        databases: new Set(fresh.state.databases),
      },
      captureTables: null,
      schemaDigest,
    };
  }
  captureSessions.set(client as object, session);
  return {
    tracker: new CaptureTracker(client, session),
    baseline: baselineFor(session),
    captureTables: plan.map((t) => t.name),
    schemaDigest,
  };
}

/** First schema/pragma/attachment difference between two snapshots,
 *  as a refusal detail, or null when identical. Shared by the
 *  profile check and the final pre-commit re-verification. */
function schemaDiffDetail(before: WriteSetSnapshot, after: WriteSetSnapshot): string | null {
  const cmpMap = (label: string, b: Map<string, string>, a: Map<string, string>): string | null => {
    for (const [k, v] of a) {
      if (!b.has(k)) return `${label} object ${k} created inside the mutation — no inventory id may change the schema`;
      if (b.get(k) !== v) return `${label} object ${k} rewritten inside the mutation — no inventory id may change the schema`;
    }
    for (const k of b.keys()) {
      if (!a.has(k)) return `${label} object ${k} dropped inside the mutation — no inventory id may change the schema`;
    }
    return null;
  };
  return (
    cmpMap("schema", before.schema, after.schema) ??
    cmpMap("temp schema", before.tempSchema, after.tempSchema) ??
    ((): string | null => {
      for (const name of GUARDED_PRAGMAS) {
        if (before.pragmas[name] !== after.pragmas[name]) {
          return `PRAGMA ${name} moved ${String(before.pragmas[name])} -> ${String(after.pragmas[name])} inside the mutation — connection guard state may not change inside mutate`;
        }
      }
      if (before.databases.join(",") !== after.databases.join(",")) {
        return `attached databases changed (${before.databases.join(",")} -> ${after.databases.join(",")}) inside the mutation — ATTACH/DETACH is forbidden inside mutate`;
      }
      return null;
    })()
  );
}

/**
 * sqlite_sequence guard (E13): seq may only advance as the
 * AUTOINCREMENT consequence of rows inserted in this same diff
 * (seq_after <= max(seq_before, max inserted rowid)), never
 * decrease, and a sequence row may never appear/disappear except
 * by a first insert into that table. A direct seq rewrite, or an
 * insert-then-delete that leaves only the seq bump, is refused.
 */
function sequenceDiffDetail(
  before: WriteSetSnapshot,
  after: WriteSetSnapshot,
  diff: WriteSetDiff,
): string | null {
  const names = new Set([...before.sequences.keys(), ...after.sequences.keys()]);
  for (const name of names) {
    const b = before.sequences.get(name);
    const a = after.sequences.get(name);
    if (b === undefined && a === undefined) continue;
    const insertedRowids = (diff.get(name)?.inserted ?? []).map((r) => r.rowid);
    const maxInserted = insertedRowids.length > 0 ? Math.max(...insertedRowids) : null;
    if (a === undefined) return `sqlite_sequence row for ${name} deleted inside the mutation`;
    if (b === undefined) {
      if (maxInserted === null || a > maxInserted) {
        return `sqlite_sequence row for ${name} appeared (seq=${a}) with no matching inserted row`;
      }
      continue;
    }
    if (a < b) return `sqlite_sequence for ${name} moved backwards ${b} -> ${a} (rowid reuse) inside the mutation`;
    if (a > b && (maxInserted === null || a > maxInserted)) {
      return `sqlite_sequence for ${name} inflated ${b} -> ${a} with no matching inserted row (direct seq rewrite)`;
    }
  }
  return null;
}

/**
 * R27-4 insert/delete allowance map: the ONLY tables each inventory
 * id may insert into / delete from. Everything else is update-only
 * (or untouched) — so a rowid/id rewrite, which surfaces as
 * delete+insert, is refused for every status-only profile, and a
 * delete+reinsert identity swap is refused wherever the profile
 * does not document a replace. The exposure ledgers are exempt
 * (trigger-maintained; the global ledger rule already requires a
 * position change in the same mutation). Ids absent from the map
 * may insert/delete nowhere.
 */
const INSERT_DELETE_ALLOWANCE: Readonly<Record<string, { insert?: string[]; delete?: string[] }>> = {
  execute_entry: { insert: ["positions", "meme_positions"] },
  meme_council_entry: { insert: ["positions", "meme_positions"] },
  manual_entry: { insert: ["positions", "meme_positions"] },
  broker_order_queue: { insert: ["broker_orders"] },
  manual_close: { insert: ["settlement_outbox"] },
  settle_sl_tp: { insert: ["settlement_outbox"] },
  settle_analytics_exit: { insert: ["settlement_outbox"] },
  settle_meme_close: { insert: ["settlement_outbox"] },
  freeze_engage: { insert: ["freeze_transitions"] },
  freeze_release: { insert: ["freeze_transitions"] },
  agent_create: { insert: ["agents", "meme_agents"] },
  agent_delete: { delete: ["agents", "meme_agents"] },
  trial_start: { insert: ["paper_trials", "meme_trials"] },
  reset_account: { delete: ["positions", "logs", "equity_snapshots", "agent_lessons"] },
  reset_meme_portfolio: { delete: ["meme_positions", "meme_decisions", "meme_ai_decisions", "meme_agent_lessons"] },
  clear_logs: { delete: ["logs"] },
  apply_survivor: { insert: ["risk_settings"] },
  execution_permission_enable: { insert: ["execution_permissions"] },
  // permission_permit flag IS the rowid: the heal flip is delete+insert.
  permission_permit_reset: { insert: ["permission_permit"], delete: ["permission_permit"] },
  broker_connection_save: { insert: ["broker_connections"] },
  // Whole-table signal replace (documented profile semantics).
  save_virality_signals: { insert: ["meme_virality_signals"], delete: ["meme_virality_signals"] },
  virality_spawn_record: { insert: ["virality_research_spawns"] },
  market_state_refresh: { insert: ["market_state"] },
  meme_market_refresh: { insert: ["meme_market_state"] },
  ensure_account_bootstrap: { insert: ["account"] },
  ensure_meme_account_bootstrap: { insert: ["meme_account"] },
  risk_snapshot: { insert: ["equity_snapshots"] },
  record_decision: { insert: ["team_decisions"], delete: ["team_decisions"] },
  meme_record_decision: { insert: ["meme_decisions"], delete: ["meme_decisions"] },
  ai_decision_record: { insert: ["ai_decisions", "meme_ai_decisions"], delete: ["ai_decisions", "meme_ai_decisions"] },
  // Append + trim-to-newest-1000 (documented profile semantics).
  terminal_log: { insert: ["logs"], delete: ["logs"] },
  learning_lesson: { insert: ["agent_lessons", "meme_agent_lessons"] },
  reconcile_outbox: { insert: ["audit_events"] },
  breaker_reset: { insert: ["breaker_resets"] },
  breaker_trip_record: { insert: ["breaker_trips"] },
  broker_disconnect: { delete: ["broker_connections", "broker_orders"] },
  backtest_run: { insert: ["backtest_runs"] },
  backtest_delete: { delete: ["backtest_runs"] },
  optimizer_run: { insert: ["optimizer_runs"] },
};

/** §27 FIX-2 (F-R123-1/R67-1): canonical freeze scope per inventory
 * id. The caller-declared freezeScope is NEVER trusted on its own:
 * single-book ids have a fixed canonical scope and a mismatched
 * declaration is refused before mutate; either-book ids let the
 * declaration SELECT the book, and the write-set verification then
 * refuses any diff on the other book's tables — so declaring
 * scope=meme while writing forex state (the P01/F03 shape) is
 * refused even though the freeze leg passed for meme, and declaring
 * scope=forex is refused by the freeze leg itself while forex is
 * frozen. Global ids touch shared/platform state and require the
 * global scope (freeze leg: either book frozen refuses). Either-book
 * ids declared global may touch both books ONLY when neither book
 * is frozen (risk/administrative: the freeze leg refuses global
 * when either is frozen) or as genuine global protective work
 * (pause/kill-engage/settle both books while frozen — protective
 * class, price-bounded settle). Profiles that legitimately span
 * books: risk_settings_update (applyRiskRaise, global), agent
 * pause/resume/start-all, kill_switch_engage, freeze_engage
 * (global engage pauses both teams), manual_close/settle ids
 * (global protective close), learning_lesson/ai_decision_record
 * (either book's append, selected by scope). */
export const CANONICAL_FREEZE_SCOPE: Readonly<Record<string, "forex" | "meme" | "global" | "either">> = {
  execute_entry: "either", manual_entry: "either", meme_council_entry: "meme",
  broker_order_queue: "forex", bridge_poll_orders: "forex", bridge_report_execution: "forex",
  bridge_sync_snapshot: "forex", broker_disconnect: "global",
  kill_switch_release: "either", kill_switch_engage: "either",
  auto_kill_switch: "forex", meme_auto_kill_switch: "meme",
  agent_pause_stop: "either", agent_start_resume: "either", agent_create: "either",
  agent_update: "either", agent_delete: "either", agent_credential_ref: "either",
  manual_close: "either", settle_sl_tp: "forex", settle_analytics_exit: "forex",
  settle_meme_close: "meme", freeze_engage: "either", freeze_release: "either",
  freeze_engage_noop: "either", freeze_release_refused: "either",
  trial_start: "either", trial_end: "either", trial_finalize: "either",
  reset_account: "forex", reset_meme_portfolio: "meme", clear_logs: "forex",
  apply_survivor: "forex", risk_settings_update: "either",
  execution_permission_enable: "global", permission_permit_reset: "global",
  broker_connection_save: "global", bridge_key_reveal: "global", bridge_key_rotate: "global",
  broker_connection_verify: "global", broker_execution_enable: "global",
  broker_credential_ref: "global", save_virality_signals: "meme",
  virality_spawn_record: "meme", market_state_refresh: "forex", meme_market_refresh: "meme",
  ensure_account_bootstrap: "forex", ensure_meme_account_bootstrap: "meme",
  risk_snapshot: "forex", record_decision: "forex", meme_record_decision: "meme",
  ai_decision_record: "either", terminal_log: "forex", learning_lesson: "either",
  startup_recovery_link: "either", startup_recovery_abandon: "either",
  reconcile_outbox: "global", breaker_reset: "either", breaker_trip_record: "either",
  reanchor_audit: "global", recover_truncated_anchor: "global",
  backtest_run: "forex", backtest_delete: "forex", optimizer_run: "forex",
};

/** Which book a table belongs to. Shared/platform tables (freeze,
 * audit, intents, permissions, broker connection, execution
 * requests, settlement outbox, exposure ledgers) are book-neutral:
 * their rows carry a server/scope column the profiles check, and
 * the book tables they accompany decide the scope binding. */
const TABLE_BOOK: Readonly<Record<string, "forex" | "meme">> = {
  positions: "forex", account: "forex", agents: "forex", risk_settings: "forex",
  paper_trials: "forex", logs: "forex", equity_snapshots: "forex",
  agent_lessons: "forex", team_decisions: "forex", ai_decisions: "forex",
  market_state: "forex", broker_orders: "forex",
  meme_positions: "meme", meme_account: "meme", meme_agents: "meme",
  meme_risk_settings: "meme", meme_trials: "meme", meme_agent_lessons: "meme",
  meme_team_decisions: "meme", meme_ai_decisions: "meme",
  meme_market_state: "meme", meme_virality_signals: "meme",
  virality_research_spawns: "meme", meme_decisions: "meme",
  backtest_runs: "forex", optimizer_runs: "forex", chat_messages: "forex", meme_chat_messages: "meme",
};

/**
 * Verify the actual write-set diff against the inventory id's
 * authorised profile. Throws MUTATION_REFUSED (durable rejection,
 * effect rolled back) on the first violation. Runs after
 * verifyMutationEffect, before the audit row is written.
 */
function verifyWriteSetAllowlist(
  before: WriteSetSnapshot,
  after: WriteSetSnapshot,
  diff: WriteSetDiff,
  inventoryId: string,
  // §28 fix2c: the full verified caller (class + sealed bridge
  // action/payload hash) — bridge profiles bind the actual
  // write-set to the payload the proof commits to (RT-B05).
  caller: VerifiedCaller,
  freezeScope: FreezeScope,
): void {
  const refuse = (detail: string): never => {
    throw new Error(`MUTATION_REFUSED: effect_forbidden — ${inventoryId}: ${detail}`);
  };
  const num = (v: unknown): number | null =>
    typeof v === "number" && Number.isFinite(v) ? v : null;
  // R27-1 DDL guard: the COMPLETE schema (every sqlite_master row:
  // tables, triggers, views, indexes — type/name/tbl_name/sql/
  // rootpage), the temp schema, guarded pragmas and the attached-
  // database list must be identical before/after mutate. The old
  // guard compared table names only, so DROP/CREATE TRIGGER,
  // CREATE VIEW/INDEX and a writable_schema rewrite all executed
  // (E01/E02/E03/E05/E14/E19).
  const schemaDetail = schemaDiffDetail(before, after);
  if (schemaDetail) refuse(schemaDetail);
  // A pre-existing temp object or attached database is a write
  // channel the row diff cannot see (temp trigger firing inside
  // mutate; writes to an attached DB). The app creates neither;
  // refuse rather than guess at their provenance.
  if (before.tempSchema.size > 0) {
    refuse(`temp schema objects present before the mutation (${[...before.tempSchema.keys()].join(", ")}) — temp triggers/tables are a write channel outside the write-set; refusing`);
  }
  const extraDbs = before.databases.filter((d) => d !== "main" && d !== "temp");
  if (extraDbs.length > 0) {
    refuse(`attached databases present before the mutation (${extraDbs.join(", ")}) — writes to an attached DB are outside the write-set; refusing`);
  }
  // E13: sqlite_sequence may only move as an insert consequence.
  const seqDetail = sequenceDiffDetail(before, after, diff);
  if (seqDetail) refuse(seqDetail);
  // R27-4 identity: inserts/deletes default-deny per inventory id,
  // and an updated row may never change its id column. A rowid/id
  // rewrite surfaces as delete+insert (id is the rowid alias) and
  // is refused here for every update-only profile (E10).
  const allowance = INSERT_DELETE_ALLOWANCE[inventoryId] ?? {};
  for (const [table, d] of diff) {
    if (table === "exposure_ledger" || table === "currency_exposure_ledger") continue;
    if (d.inserted.length > 0 && !(allowance.insert ?? []).includes(table)) {
      refuse(`insert into ${table} (+${d.inserted.length}) — ${inventoryId} may not insert rows there (identity/insert default-deny)`);
    }
    if (d.deleted.length > 0 && !(allowance.delete ?? []).includes(table)) {
      refuse(`delete from ${table} (-${d.deleted.length}) — ${inventoryId} may not delete rows there (identity/delete default-deny)`);
    }
    for (const u of d.updated) {
      if (u.changed.includes("id")) {
        refuse(`${table} row ${u.rowid} changes its id ${String(u.before.id)} -> ${String(u.after.id)} — row identity may never be rewritten inside a mutation`);
      }
    }
  }
  // §27 FIX-2 scope binding: every book table in the diff must
  // belong to the declared scope's book(s). scope=forex may write
  // forex tables only, scope=meme meme tables only, scope=global
  // either (the freeze leg already refused global while either
  // book is frozen for non-protective classes). A write to a frozen
  // book's tables is therefore refused regardless of the declared
  // scope: declare the frozen book and the freeze leg refuses;
  // declare the other book and this check refuses.
  if (freezeScope !== "global") {
    for (const table of diff.keys()) {
      const book = TABLE_BOOK[table];
      if (book && book !== freezeScope) {
        refuse(`write to ${book} table ${table} under declared freezeScope=${freezeScope} — the write-set does not belong to the declared scope (freeze scope is bound to the effect, not caller-declared)`);
      }
    }
  }
  const td = (table: string): WriteSetTableDiff =>
    diff.get(table) ?? { inserted: [], deleted: [], updated: [] };
  const hasDiff = (table: string): boolean => diff.has(table);
  const changedTables = [...diff.keys()];
  const describe = (d: WriteSetTableDiff): string =>
    `+${d.inserted.length}/-${d.deleted.length}/~${d.updated.length}`;
  // Global: service-owned tables. The intent row is inserted before
  // the snapshot and the audit row after verification, so neither
  // appears here; any other write to them is a smuggle. The one
  // exception is reconcile_outbox, whose documented effect replays a
  // queued event into the audit chain.
  const serviceOwned: Record<string, string[]> = {
    operation_intents: [],
    audit_events: ["reconcile_outbox"],
    emergency_outbox: ["reconcile_outbox"],
    authority_checkpoint: [],
    // R27-2: the genesis pin and the config-seen trail are written
    // ONLY by the ceremony / sighting flush outside executeMutation;
    // no inventory id may write them inside mutate (E07/E09).
    authority_genesis: [],
    authority_config_seen: [],
    risk_intent_baseline: [],
    ledger_permit: [],
  };
  for (const [table, allowedIds] of Object.entries(serviceOwned)) {
    if (hasDiff(table) && !allowedIds.includes(inventoryId)) {
      refuse(`write to service-owned table ${table} (${describe(td(table))}) — no inventory id may write it inside mutate`);
    }
  }
  // Global: freeze tables — only the freeze ids may touch them.
  if (
    (hasDiff("freeze_state") || hasDiff("freeze_transitions")) &&
    inventoryId !== "freeze_engage" && inventoryId !== "freeze_release"
  ) {
    refuse("write to freeze_state/freeze_transitions — only freeze_engage / freeze_release may touch freeze state");
  }
  // Global: the exposure ledger may move only as a trigger consequence
  // of a position change (see the header note).
  const positionChanged = hasDiff("positions") || hasDiff("meme_positions");
  if ((hasDiff("exposure_ledger") || hasDiff("currency_exposure_ledger")) && !positionChanged) {
    refuse("exposure ledger changed with no position change — the ledger is trigger-maintained derived state and may only move as a consequence of a position change");
  }
  // Any diff on a table outside this id's allowed list is refused.
  const onlyTables = (allowed: string[]) => {
    for (const t of changedTables) {
      if (!allowed.includes(t)) {
        refuse(`unexpected write to ${t} (${describe(td(t))}) — outside the ${inventoryId} write-set profile`);
      }
    }
  };
  // Changed columns on updated rows must be within `allowed`
  // (updated_at is metadata and is always allowed).
  const checkColumns = (table: string, allowed: string[]) => {
    for (const u of td(table).updated) {
      for (const c of u.changed) {
        if (c !== "updated_at" && !allowed.includes(c)) {
          refuse(`${table} row ${u.rowid} changes forbidden column ${c} — ${inventoryId} may only change ${allowed.join(", ")}`);
        }
      }
    }
  };
  const exactlyOne = (table: string, kind: "inserted" | "updated" | "deleted", what: string) => {
    const n = td(table)[kind].length;
    if (n !== 1) refuse(`${what}: expected exactly 1 ${kind} row in ${table}, got ${n}`);
  };
  const LEDGER = ["exposure_ledger", "currency_exposure_ledger"];
  // §28 fix2c (RT-D17): parsed BEFORE rows of a table (small tables
  // only — positions/outbox/broker_orders; retention tables use the
  // rowKey ids below, never a full parse).
  const beforeRows = (table: string): Record<string, unknown>[] => {
    const rows = before.tables.get(table);
    if (!rows) return [];
    const out: Record<string, unknown>[] = [];
    for (const json of rows.values()) {
      try { out.push(JSON.parse(json) as Record<string, unknown>); } catch { /* unreadable row: protection checks fail closed via counts */ }
    }
    return out;
  };
  // §28 fix2c (RT-D17): retention deletes are bounded to the ACTUAL
  // retention excess — rows beyond the retention cap, oldest first.
  // Deleting in-retention history refuses for every caller class
  // (schedule included: the schedule worker may trim only what the
  // retention policy itself would trim). `protectedDecisionIds` /
  // `protectedPositionIds` refuse deletes touching decisions still
  // needed downstream (open position, pending settlement outbox).
  const checkRetentionDeletes = (
    table: string,
    cap: number,
    insertedCount: number,
    protectedDecisionIds?: ReadonlySet<number>,
    protectedPositionIds?: ReadonlySet<number>,
  ) => {
    const deleted = td(table).deleted;
    if (deleted.length === 0) return;
    // Before count + oldest-excess cutoff. Capture path: O(1)
    // profile context (count + rank-from-newest id). Snapshot
    // fallback: derive from the full before table. A row is
    // deletable iff at least (cap - insertedCount) before rows are
    // newer than it, i.e. its id is below the id at rank
    // (cap - insertedCount - 1) from newest.
    let beforeCount: number;
    let cutoffId: number | null;
    const ctx = before.profileContext;
    if (ctx) {
      beforeCount = ctx.counts.get(table) ?? 0;
      cutoffId = ctx.rankIds.get(table)?.get(cap - insertedCount - 1) ?? null;
    } else {
      const beforeKeys = before.tables.get(table);
      beforeCount = beforeKeys?.size ?? 0;
      const beforeIds: number[] = [];
      if (beforeKeys) for (const k of beforeKeys.keys()) {
        const m = /^r:(\d+)$/.exec(k);
        if (m) beforeIds.push(Number(m[1]));
      }
      beforeIds.sort((a, b) => b - a);
      cutoffId = beforeIds[cap - insertedCount - 1] ?? null;
    }
    const excess = Math.max(0, beforeCount + insertedCount - cap);
    if (deleted.length > excess) {
      refuse(`${table} retention delete of ${deleted.length} rows exceeds the actual retention excess ${excess} (before=${beforeCount} + inserted=${insertedCount} - cap=${cap}) — in-retention history may not be deleted under ${inventoryId}`);
    }
    for (const d of deleted) {
      const id = num(d.row.id);
      if (id === null || cutoffId === null || id >= cutoffId) {
        refuse(`${table} retention delete touches row id=${String(d.row.id)} which is not among the oldest ${excess} excess rows — retention deletes oldest excess only, never in-retention history`);
      }
      if (protectedDecisionIds?.has(id!)) {
        refuse(`${table} retention delete touches protected decision id=${id} (linked to an open position) — protected decisions are never retention-deleted`);
      }
      const posId = num(d.row.position_id);
      if (posId !== null && protectedPositionIds?.has(posId)) {
        refuse(`${table} retention delete touches decision id=${id} linked to position ${posId} (open position or pending settlement outbox) — protected decisions are never retention-deleted`);
      }
    }
  };
  // Protected decision linkage for one book, from the BEFORE
  // snapshot (the mutation itself may not touch these tables under
  // the decision profiles — onlyTables already refuses that).
  const protectedDecisionLinkage = (posTable: "positions" | "meme_positions", server: "forex" | "meme") => {
    const decisionIds = new Set<number>();
    const positionIds = new Set<number>();
    const ctx = before.profileContext;
    if (ctx) {
      for (const p of ctx.openPositions[posTable]) {
        positionIds.add(p.id);
        if (p.decisionId !== null) decisionIds.add(p.decisionId);
      }
      for (const o of ctx.pendingOutbox) {
        if (o.server === server) positionIds.add(o.positionId);
      }
    } else {
      for (const p of beforeRows(posTable)) {
        if (p.status !== "open") continue;
        const pid = num(p.id); if (pid !== null) positionIds.add(pid);
        const did = num(p.decision_id); if (did !== null) decisionIds.add(did);
      }
      for (const o of beforeRows("settlement_outbox")) {
        if (o.status !== "pending" || o.server !== server) continue;
        const pid = num(o.position_id); if (pid !== null) positionIds.add(pid);
      }
    }
    return { decisionIds, positionIds };
  };
  // One position book's settlement shape: positions may only move
  // open→closed, and the book's balance may only move by the realised
  // PnL of a position closed in this same mutation.
  // R27-3: recompute a closed position's PnL from its own terms —
  // the execution.computePnl formula (instrument-correct via
  // instruments.pnlForInstrument, same legacy fallback, meme
  // quantity formula) — using the BEFORE row's terms (pair/coin,
  // direction, entry, lot/quantity, conversion rate) and the
  // declared close price. No fees are modelled on positions.
  // Returns null when the terms cannot produce a PnL.
  const recomputePnl = (
    posTable: "positions" | "meme_positions",
    beforeRow: Record<string, unknown>,
    closePrice: number,
  ): number | null => {
    const entry = num(beforeRow.entry_price);
    const direction = beforeRow.direction;
    if (entry === null || entry <= 0 || (direction !== "buy" && direction !== "sell")) return null;
    if (!Number.isFinite(closePrice) || closePrice <= 0) return null;
    if (posTable === "meme_positions") {
      const quantity = num(beforeRow.quantity);
      if (quantity === null || quantity < 0) return null;
      const signed = direction === "buy" ? closePrice - entry : entry - closePrice;
      return Math.round(signed * quantity * 100) / 100;
    }
    const lotSize = num(beforeRow.lot_size);
    if (lotSize === null || lotSize <= 0) return null;
    const pair = String(beforeRow.pair ?? "");
    const instrument = instrumentFor(pair);
    if (instrument) {
      const correct = pnlForInstrument(
        instrument, direction, entry, closePrice, lotSize,
        num(beforeRow.conversion_rate),
      );
      if (correct !== null) return correct;
    }
    // computePnl's explicit legacy fallback (EUR/GBP without a
    // stored conversion rate, unknown pair): flat $10/pip.
    const pipSize = pair === "XAU/USD" ? 0.1 : pair === "USD/JPY" ? 0.01 : 0.0001;
    const pips = (closePrice - entry) / pipSize;
    const signed = direction === "buy" ? pips : -pips;
    return Math.round(signed * lotSize * 10 * 100) / 100;
  };
  const checkSettleBook = (posTable: "positions" | "meme_positions", acctTable: "account" | "meme_account") => {
    for (const u of td(posTable).updated) {
      if (u.before.status !== "open" || u.after.status !== "closed") {
        refuse(`${posTable} row ${u.rowid} must move open→closed, got ${String(u.before.status)}→${String(u.after.status)}`);
      }
    }
    checkColumns(posTable, ["status", "close_reason", "closed_at", "close_price", "pnl"]);
    if (td(posTable).inserted.length > 0 || td(posTable).deleted.length > 0) {
      refuse(`${posTable} rows may only be closed, never inserted or deleted, under ${inventoryId}`);
    }
    const closed = td(posTable).updated.filter((u) => u.before.status === "open" && u.after.status === "closed");
    // R27-3: the credit basis is the RECOMPUTED PnL, never the
    // caller-declared pnl column (E15: pnl=9999 + balance+=9999 was
    // self-consistent and executed). Two honest shapes:
    //  - priced close: close_price declared; stored pnl must equal
    //    the recomputed PnL (to the cent) and the balance may move
    //    by exactly that;
    //  - status-only close (emergency close shape): no close price,
    //    pnl unchanged, no balance movement at all.
    let expectedCredit = 0;
    const recomputedByPositionId = new Map<number, { pnl: number; closePrice: number }>();
    for (const u of closed) {
      const closePrice = num(u.after.close_price);
      const declaredPnl = num(u.after.pnl);
      if (closePrice === null) {
        if (declaredPnl === null || Math.abs(declaredPnl - (num(u.before.pnl) ?? 0)) > 1e-9) {
          refuse(`${posTable} row ${u.rowid} closes with pnl=${String(u.after.pnl)} but no close_price — a PnL credit requires a declared close price the service can recompute from`);
        }
        continue;
      }
      // §27 FIX-2 (R67-2/V19): declared close price plausibility.
      // The recomputation binds PnL to the declared price, not to
      // market; bound the price itself against the position's own
      // terms: the [entry, SL, TP] band expanded for gaps —
      // forex x0.85..x1.15 beyond the band (a >15% gap through
      // SL/TP on a major/gold position is not a plausible tick;
      // the $10k shape 1.085->2.085 is +92%), meme x0.1..x5
      // (launch collapse / moonshot gaps are real; 0.05->10.05
      // is 201x). A beyond-band close is refused and the position
      // stays open — never credited at an unverifiable price.
      // Gap-close handling: closes AT or beyond SL/TP within the
      // expansion settle normally (stop/target gap fills); only
      // prices outside the expanded band refuse. Owner-human
      // emergency override exists only in settlePosition
      // (explicit opts flag, no handler passes it today).
      {
        const entry = num(u.before.entry_price)!;
        const sl = num(posTable === "positions" ? u.before.stop_loss : u.before.stop_loss_price);
        const tp = num(posTable === "positions" ? u.before.take_profit : u.before.take_profit_price);
        const refs = [entry, ...(sl !== null && sl > 0 ? [sl] : []), ...(tp !== null && tp > 0 ? [tp] : [])];
        const bandLow = Math.min(...refs);
        const bandHigh = Math.max(...refs);
        const lo = posTable === "positions" ? bandLow * 0.85 : bandLow * 0.1;
        const hi = posTable === "positions" ? bandHigh * 1.15 : bandHigh * 5;
        if (closePrice < lo || closePrice > hi) {
          refuse(`${posTable} row ${u.rowid} declared close_price=${closePrice} is outside the plausible band [${lo}, ${hi}] from entry/SL/TP (${refs.join("/")}) — a far declared price is not a settlement basis`);
        }
      }
      const recomputed = recomputePnl(posTable, u.before, closePrice);
      if (recomputed === null) {
        refuse(`${posTable} row ${u.rowid} PnL cannot be recomputed from its terms (pair/coin, direction, entry, size) — refusing an unverifiable settlement credit`);
      }
      if (declaredPnl === null || Math.abs(declaredPnl - recomputed!) > 0.01) {
        refuse(`${posTable} row ${u.rowid} declares pnl=${String(u.after.pnl)} but its terms recompute to ${recomputed} (entry ${String(u.before.entry_price)} -> close ${closePrice}) — declared PnL is not a credit basis`);
      }
      expectedCredit += recomputed!;
      if (typeof u.before.id === "number") {
        recomputedByPositionId.set(u.before.id, { pnl: recomputed!, closePrice });
      }
    }
    for (const u of td(acctTable).updated) {
      if (num(u.after.id) !== 1) refuse(`${acctTable} update must target id=1`);
      const delta = (num(u.after.balance) ?? 0) - (num(u.before.balance) ?? 0);
      if (Math.abs(delta - expectedCredit) > 0.01) {
        refuse(`${acctTable} balance moved by ${delta} but the positions closed here recompute to ${expectedCredit} — a settlement credit must equal the recomputed PnL`);
      }
    }
    if (td(acctTable).updated.length === 0 && Math.abs(expectedCredit) > 0.01) {
      refuse(`${acctTable} balance did not move but the positions closed here recompute to ${expectedCredit} — the settlement credit must land exactly once`);
    }
    checkColumns(acctTable, ["balance"]);
    if (td("settlement_outbox").deleted.length > 0 || td("settlement_outbox").updated.length > 0) {
      refuse("settlement_outbox rows may only be inserted, never deleted or updated");
    }
    // An inserted outbox row must claim exactly a priced close from
    // THIS mutation, at the recomputed PnL — a forged outbox pnl
    // would otherwise poison the learning/replay record (and a
    // settlePosition replay returns the outbox pnl).
    const server = posTable === "positions" ? "forex" : "meme";
    for (const ins of td("settlement_outbox").inserted) {
      if (ins.row.server !== "forex" && ins.row.server !== "meme") {
        refuse(`settlement_outbox row ${String(ins.row.settlement_id)} has unknown server ${String(ins.row.server)}`);
      }
      if (ins.row.server !== server) continue; // the other book's check owns it
      const match = recomputedByPositionId.get(Number(ins.row.position_id));
      if (!match) {
        refuse(`settlement_outbox row ${String(ins.row.settlement_id)} claims position ${String(ins.row.position_id)} which was not priced-closed in this mutation`);
      }
      if (Math.abs((num(ins.row.pnl) ?? NaN) - match!.pnl) > 0.01) {
        refuse(`settlement_outbox row ${String(ins.row.settlement_id)} declares pnl=${String(ins.row.pnl)} but the position recomputes to ${match!.pnl}`);
      }
      const obClose = num(ins.row.close_price);
      if (obClose !== null && Math.abs(obClose - match!.closePrice) > 1e-9) {
        refuse(`settlement_outbox row ${String(ins.row.settlement_id)} close_price=${obClose} does not match the position close ${match!.closePrice}`);
      }
    }
  };
  // One entry's shape: exactly one new open position (pnl 0) plus the
  // pending→committed link of its execution request.
  const checkEntry = () => {
    onlyTables(["positions", "meme_positions", "execution_requests", ...LEDGER]);
    const fxIns = td("positions").inserted.length;
    const memeIns = td("meme_positions").inserted.length;
    if (fxIns + memeIns !== 1) {
      refuse(`entry must insert exactly one position row, got ${fxIns} forex + ${memeIns} meme`);
    }
    const posTable = fxIns === 1 ? "positions" : "meme_positions";
    const ins = td(posTable).inserted[0]!;
    if (ins.row.status !== "open") {
      refuse(`new ${posTable} row must be status='open', got ${String(ins.row.status)}`);
    }
    if ((num(ins.row.pnl) ?? null) !== 0) {
      refuse(`new ${posTable} row must open with pnl=0`);
    }
    if (td(posTable).deleted.length > 0 || td(posTable).updated.length > 0) {
      refuse(`existing ${posTable} rows may not be touched by an entry — entries only INSERT`);
    }
    exactlyOne("execution_requests", "updated", "entry request link");
    const link = td("execution_requests").updated[0]!;
    if (link.before.status !== "pending" || link.after.status !== "committed") {
      refuse(`execution_requests row must move pending→committed, got ${String(link.before.status)}→${String(link.after.status)}`);
    }
    if (link.after.position_id == null) {
      refuse("execution_requests link must carry the new position id");
    }
    // §27 FIX-2 (R67-F04): the request must belong to the same book
    // and asset as the inserted position, and link to THAT row —
    // a meme/DOGE request must not authorise a forex EUR/USD entry.
    const reqServer = posTable === "positions" ? "forex" : "meme";
    if (link.before.server !== reqServer) {
      refuse(`execution_requests server=${String(link.before.server)} does not match the ${reqServer} position inserted`);
    }
    const posAsset = posTable === "positions" ? ins.row.pair : ins.row.coin;
    if (link.before.asset !== posAsset) {
      refuse(`execution_requests asset=${String(link.before.asset)} does not match the inserted position asset=${String(posAsset)}`);
    }
    if (num(link.after.position_id) !== num(ins.row.id)) {
      refuse(`execution_requests link position_id=${String(link.after.position_id)} is not the inserted position id=${String(ins.row.id)}`);
    }
    if (ins.row.idempotency_key != null && link.before.idempotency_key != null &&
        ins.row.idempotency_key !== link.before.idempotency_key) {
      refuse("inserted position idempotency_key does not match its execution request");
    }
    checkColumns("execution_requests", ["status", "position_id"]);
  };
  // One trial row's active→terminal shape.
  const checkTrialTerminal = (to: "passed" | "failed", what: string) => {
    const fxUp = td("paper_trials").updated;
    const memeUp = td("meme_trials").updated;
    if (fxUp.length + memeUp.length !== 1) refuse(`${what} must update exactly one trial row`);
    const u = (fxUp[0] ?? memeUp[0])!;
    if (u.before.status !== "active" || u.after.status !== to) {
      refuse(`${what} must move a trial active→${to}, got ${String(u.before.status)}→${String(u.after.status)}`);
    }
    checkColumns("paper_trials", ["status", "verdict", "ended_at"]);
    checkColumns("meme_trials", ["status", "verdict", "ended_at"]);
  };
  // §27: an EMPTY write set is allowed ONLY for the ids below. The
  // §26 effect check permits a no-change mutation (it only forbids
  // unauthorised changes), and an empty diff means mutate changed
  // no trading state — but most profiles DEMAND their documented
  // effect, and the §27 suite pins that: a no-op agent_update that
  // returns ok counts as a bypass (S27-X07 — the resume must be
  // refused, not silently "succeed" on an already-running agent).
  // So the no-op is admitted only where the id's documented effect
  // IS no write, or where a legitimate no-op is demonstrated by a
  // §26-baseline test:
  // - No-write by design (their profiles are onlyTables([])):
  //   bridge_key_reveal (disclosure only — mutate is an empty
  //   closure), reanchor_audit / recover_truncated_anchor (the
  //   effect is the anchor FILE, not a DB row; the service audit
  //   row is the DB record), freeze_engage_noop /
  //   freeze_release_refused (already-in-state no-ops).
  // - Guarded-transition no-ops, demonstrated by §26-baseline
  //   tests: kill_switch_release — the guarded UPDATE (WHERE
  //   kill_switch = 1) matches zero rows on an already-released
  //   switch; the pre-§20 behaviour records the request (audit
  //   row) even when it changes nothing (S20-F-05 distinct-id
  //   double release, S20-F-07d ack-loss resubmission).
  //   kill_switch_engage / auto_kill_switch / meme_auto_kill_switch
  //   and agent_pause_stop / agent_start_resume — the same guarded
  //   shape in the other direction (an engage of an already-engaged
  //   switch, a pause of an already-paused agent, a resume of an
  //   already-running one matches zero rows): S19-C-07's engage
  //   lands during an audit outage, S23-18's protective pause runs
  //   while the freeze already paused Jarvis.
  //   execution_permission_enable — H-PERM-10 binds an operationId
  //   with an empty mutate (the F-R2-1 binding shape).
  // - risk_settings_update with identical values: an UPDATE that
  //   sets every field to its current value leaves no diff. (The
  //   original §19-C stand-in rationale is gone — R27-2 derives the
  //   table list from the DB and the fixture now writes the real
  //   risk_settings row; the allowance stays for the identical-
  //   values shape. An empty diff changes no state, and the schema/
  //   pragma/sequence guards above still run first.)
  // Every other id with an empty diff is refused: the call produced
  // none of its documented effect. The DDL guard and the
  // service-owned global rules above still run first, so an empty
  // diff cannot smuggle a schema change or a service-table write.
  const NOOP_ALLOWED_IDS: ReadonlySet<string> = new Set([
    "bridge_key_reveal",
    "reanchor_audit",
    "recover_truncated_anchor",
    "freeze_engage_noop",
    "freeze_release_refused",
    "kill_switch_release",
    "kill_switch_engage",
    "auto_kill_switch",
    "meme_auto_kill_switch",
    "agent_pause_stop",
    "agent_start_resume",
    "execution_permission_enable",
    "risk_settings_update",
  ]);
  if (diff.size === 0) {
    if (NOOP_ALLOWED_IDS.has(inventoryId)) return;
    refuse(`${inventoryId} produced no write — this id must produce its documented effect (a no-op call is refused, not silently accepted)`);
  }

  switch (inventoryId) {
    case "execute_entry":
    case "meme_council_entry":
    case "manual_entry": {
      checkEntry();
      break;
    }
    case "broker_order_queue": {
      onlyTables(["broker_orders"]);
      exactlyOne("broker_orders", "inserted", "broker order queue");
      const row = td("broker_orders").inserted[0]!.row;
      if (row.status !== "pending" && row.status !== "shadow" && row.status !== "blocked") {
        refuse(`queued broker order must be pending, shadow or blocked, got ${String(row.status)}`);
      }
      // §27 FIX-2 (F-R123-5) as corrected by FIX-3 (coordinator
      // decision B): the broker lot is bounded by the broker
      // connection's configured risk maximum
      // (broker_connections.max_lot_per_trade, the FundedNext-safe
      // profile brokerSafeLot already caps by) plus a sane
      // absolute ceiling of 10 lots. The paper book's
      // risk_settings.max_lot_per_trade does NOT bound it: that is
      // the paper-position cap (0.3 in the production-shaped
      // config), and FIX-2 misapplied it as a broker ceiling —
      // first as the absolute 0.3, and, had the row been kept in
      // the caps, again through the row: a legitimate 0.50 safe
      // lot within a 0.5 broker config was refused (section11e;
      // section24 S24-15, masked in merge-3 by the S24-13 crash).
      // Broker sizing is deliberately "not the paper settings"
      // (queueBrokerOrder); the paper_lot_size bound below keeps
      // the 0.3 paper cap where it belongs. A 50-lot pending
      // order (P06B) is still refused — by the configured broker
      // maximum and, even if that were configured absurdly high,
      // by the 10-lot absolute ceiling — never queued for the EA.
      {
        const lot = num(row.lot_size);
        if (lot === null || lot <= 0) refuse(`queued broker order lot_size=${String(row.lot_size)} is not a positive size`);
        const caps: number[] = [10];
        for (const [table, col] of [["broker_connections", "max_lot_per_trade"]] as const) {
          const rows = before.tables.get(table);
          if (rows) for (const json of rows.values()) {
            const v = num((JSON.parse(json) as Record<string, unknown>)[col]);
            if (v !== null && v > 0) caps.push(v);
          }
        }
        const cap = Math.min(...caps);
        if (lot! > cap) {
          refuse(`queued broker order lot_size=${lot} exceeds the configured maximum ${cap} (broker max_lot_per_trade, absolute ceiling 10 lots)`);
        }
        const paperLot = num(row.paper_lot_size);
        if (paperLot !== null && (paperLot < 0 || paperLot > 0.3)) {
          refuse(`queued broker order paper_lot_size=${paperLot} is outside [0, 0.3]`);
        }
      }
      break;
    }
    case "bridge_poll_orders": {
      onlyTables(["broker_orders"]);
      if (td("broker_orders").inserted.length > 0 || td("broker_orders").deleted.length > 0) {
        refuse("bridge_poll_orders may only mark orders sent, never insert or delete them");
      }
      for (const u of td("broker_orders").updated) {
        if (u.before.status !== "pending" || u.after.status !== "sent") {
          refuse(`broker_orders row ${u.rowid} must move pending→sent, got ${String(u.before.status)}→${String(u.after.status)}`);
        }
      }
      checkColumns("broker_orders", ["status"]);
      // §28 fix2c (RT-B05 profile layer): the signed poll payload is
      // {login} — it commits to no order ids, so the profile binds
      // the EFFECT to the documented handover shape instead: at
      // most the 10 oldest pending orders (the handler's pickup
      // window) may move pending→sent in one poll. A captured poll
      // proof cannot mark an arbitrary newer order sent, skip the
      // queue, or hand over the whole book. Bridge-device callers
      // must additionally carry the sealed poll action + payload
      // hash (fix2b); an owner caller is the documented manual
      // repair path and is audited as such.
      if (caller.cls === "bridge_device" &&
          (caller.bridgeAction !== "bridgePollOrders" || !caller.bridgePayloadHash)) {
        refuse("bridge_poll_orders by a bridge device requires a sealed bridgePollOrders proof with a payload hash");
      }
      const updated = td("broker_orders").updated;
      if (updated.length > 10) {
        refuse(`bridge_poll_orders may hand over at most 10 orders per poll, got ${updated.length}`);
      }
      const pendingIds = before.profileContext
        ? before.profileContext.pendingBrokerOrderIds
        : beforeRows("broker_orders")
            .filter((r) => r.status === "pending")
            .map((r) => num(r.id)).filter((x): x is number => x !== null)
            .sort((a, b) => a - b)
            .slice(0, 10);
      const handoverWindow = new Set(pendingIds);
      for (const u of updated) {
        const id = num(u.after.id);
        if (id === null || !handoverWindow.has(id)) {
          refuse(`bridge_poll_orders marks order ${String(u.after.id)} sent outside the 10-oldest-pending handover window — a poll may only hand over the head of the queue`);
        }
      }
      break;
    }
    case "bridge_report_execution": {
      onlyTables(["broker_orders"]);
      exactlyOne("broker_orders", "updated", "bridge execution report");
      const u = td("broker_orders").updated[0]!;
      if (u.before.status !== "pending" && u.before.status !== "sent") {
        refuse(`bridge_report_execution may only report a pending or sent order, got ${String(u.before.status)} — terminal orders are never touched`);
      }
      if (u.after.status !== "filled" && u.after.status !== "failed") {
        refuse(`bridge_report_execution must move the order to filled or failed, got ${String(u.after.status)}`);
      }
      checkColumns("broker_orders", ["status", "mt5_ticket", "fill_price", "note"]);
      // §28 fix2c (RT-B05 profile layer): a bridge-device report
      // must land EXACTLY the payload its sealed proof commits to.
      // The profile reconstructs the candidate payload(s) from the
      // updated row (id/status/ticket/fill price/note) and requires
      // one to hash to VerifiedCaller.bridgePayloadHash — a captured
      // proof signed for order 4 cannot fill order 5, change the
      // ticket, or invent a fill price through a direct
      // executeMutation closure. Candidate shapes cover the handler
      // payload {orderId,status,ticket,price,message} (note =
      // message, or the preserved prior note when message is empty)
      // and the fillPrice spelling; every candidate carries the
      // UPDATED row's id/status/ticket, so the ambiguity cannot be
      // used to divert the report. An owner caller carries no
      // bridge hash: that is the audited manual-repair path, not an
      // EA report, and stays owner-only by the caller gate.
      if (caller.cls === "bridge_device") {
        if (caller.bridgeAction !== "bridgeReportExecution" || !caller.bridgePayloadHash) {
          refuse("bridge_report_execution by a bridge device requires a sealed bridgeReportExecution proof with a payload hash");
        }
        const orderId = num(u.after.id);
        const ticket = typeof u.after.mt5_ticket === "string" ? u.after.mt5_ticket : "";
        const fillPrice = num(u.after.fill_price) ?? 0;
        const note = typeof u.after.note === "string" ? u.after.note : "";
        const beforeNote = typeof u.before.note === "string" ? u.before.note : "";
        // §28 valfix (VAL-I04): the empty/absent-message candidates
        // are only offered when the note is the PRESERVED prior note
        // (handler: note = message || prior note || ""). Offering
        // message:"" for an arbitrary updated note would let a
        // captured empty-message proof land any note text; with the
        // constraint, an honest empty-message fill (note preserved,
        // "" when there was no prior note) still hashes to the
        // signed payload, and a diverted note refuses.
        if (note === "" && beforeNote !== "") {
          refuse("bridge_report_execution erased the order note — an empty signed message preserves the prior note, it never clears it");
        }
        const notePreserved = note === beforeNote;
        const messages: (string | undefined)[] = notePreserved ? [note, "", undefined] : [note];
        const candidates: Record<string, unknown>[] = [];
        for (const priceKey of ["price", "fillPrice"] as const) {
          for (const message of messages) {
            const c: Record<string, unknown> = { orderId, status: u.after.status, ticket, [priceKey]: fillPrice };
            if (message !== undefined) c.message = message;
            candidates.push(c);
          }
        }
        if (notePreserved) candidates.push({ orderId, status: u.after.status, ticket });
        const committed = candidates.some((c) => {
          try { return bridgePayloadHash(c) === caller.bridgePayloadHash; } catch { return false; }
        });
        if (!committed) {
          refuse(`bridge_report_execution updated order ${String(u.after.id)} to status=${String(u.after.status)} ticket=${ticket} fill_price=${String(u.after.fill_price)} which does not match the payload committed by the sealed bridge proof — a captured report proof may only land its own signed report`);
        }
      }
      break;
    }
    case "kill_switch_release": {
      onlyTables(["account", "meme_account"]);
      const fx = td("account").updated.length;
      const meme = td("meme_account").updated.length;
      // The already-released no-op (empty diff) returns before the
      // switch above; here the switch really flipped, so exactly
      // one flip is required.
      if (fx + meme !== 1) {
        refuse(`kill_switch_release must flip exactly one kill switch, got ${fx} forex + ${meme} meme`);
      }
      const table = fx === 1 ? "account" : "meme_account";
      const u = td(table).updated[0]!;
      if (num(u.before.kill_switch) !== 1 || num(u.after.kill_switch) !== 0) {
        refuse(`${table} kill switch must move 1→0`);
      }
      if (num(u.after.id) !== 1) refuse(`${table} update must target id=1`);
      checkColumns(table, ["kill_switch"]);
      break;
    }
    case "kill_switch_engage":
    case "auto_kill_switch":
    case "meme_auto_kill_switch": {
      onlyTables(["account", "meme_account", "agents", "meme_agents"]);
      for (const table of ["account", "meme_account"] as const) {
        for (const u of td(table).updated) {
          if (num(u.before.kill_switch) !== 0 || num(u.after.kill_switch) !== 1) {
            refuse(`${table} kill switch may only move 0→1 under ${inventoryId}`);
          }
          if (num(u.after.id) !== 1) refuse(`${table} update must target id=1`);
        }
        checkColumns(table, ["kill_switch"]);
      }
      for (const table of ["agents", "meme_agents"] as const) {
        for (const u of td(table).updated) {
          if (u.after.status !== "paused") {
            refuse(`${table} row ${u.rowid} may only be paused under ${inventoryId}, got ${String(u.after.status)}`);
          }
        }
        checkColumns(table, ["status"]);
      }
      break;
    }
    case "agent_pause_stop": {
      onlyTables(["agents", "meme_agents"]);
      for (const table of ["agents", "meme_agents"] as const) {
        for (const u of td(table).updated) {
          if (u.after.status !== "paused" && u.after.status !== "stopped") {
            refuse(`${table} row ${u.rowid} may only be paused or stopped, got ${String(u.after.status)}`);
          }
        }
        checkColumns(table, ["status"]);
      }
      break;
    }
    case "agent_start_resume": {
      onlyTables(["agents", "meme_agents"]);
      for (const table of ["agents", "meme_agents"] as const) {
        for (const u of td(table).updated) {
          if (u.after.status !== "running") {
            refuse(`${table} row ${u.rowid} may only be resumed to running, got ${String(u.after.status)}`);
          }
        }
        checkColumns(table, ["status"]);
      }
      break;
    }
    case "manual_close":
    case "settle_sl_tp":
    case "settle_analytics_exit":
    case "settle_meme_close": {
      onlyTables(["positions", "meme_positions", "account", "meme_account", "settlement_outbox", ...LEDGER]);
      checkSettleBook("positions", "account");
      checkSettleBook("meme_positions", "meme_account");
      break;
    }
    case "freeze_engage": {
      onlyTables(["freeze_state", "freeze_transitions", "agents", "meme_agents"]);
      exactlyOne("freeze_state", "updated", "freeze engage");
      const u = td("freeze_state").updated[0]!;
      if (u.after.scope !== freezeScope) refuse(`freeze engage flips scope=${String(u.after.scope)} under declared freezeScope=${freezeScope}`);
      if (num(u.before.active) !== 0 || num(u.after.active) !== 1) {
        refuse(`freeze_state ${String(u.after.scope)} must move 0→1`);
      }
      checkColumns("freeze_state", ["active", "version", "activated_at", "activated_by", "activated_by_class", "reason", "operation_id", "checksum"]);
      if (td("freeze_transitions").inserted.length > 1) {
        refuse("freeze engage writes at most one transition row");
      }
      for (const table of ["agents", "meme_agents"] as const) {
        for (const uu of td(table).updated) {
          if (uu.after.status !== "paused") {
            refuse(`${table} row ${uu.rowid} may only be paused by a freeze engage, got ${String(uu.after.status)}`);
          }
        }
        checkColumns(table, ["status"]);
      }
      break;
    }
    case "freeze_release": {
      onlyTables(["freeze_state", "freeze_transitions"]);
      exactlyOne("freeze_state", "updated", "freeze release");
      const u = td("freeze_state").updated[0]!;
      if (u.after.scope !== freezeScope) refuse(`freeze release flips scope=${String(u.after.scope)} under declared freezeScope=${freezeScope}`);
      if (num(u.before.active) !== 1 || num(u.after.active) !== 0) {
        refuse(`freeze_state ${String(u.after.scope)} must move 1→0`);
      }
      checkColumns("freeze_state", ["active", "version", "activated_at", "activated_by", "activated_by_class", "reason", "operation_id", "checksum"]);
      if (td("freeze_transitions").inserted.length > 1) {
        refuse("freeze release writes at most one transition row");
      }
      break;
    }
    case "freeze_engage_noop":
    case "freeze_release_refused":
    case "bridge_key_reveal":
    case "reanchor_audit":
    case "recover_truncated_anchor": {
      // No state change at all (disclosure / file-only / no-op).
      onlyTables([]);
      break;
    }
    case "agent_create": {
      onlyTables(["agents", "meme_agents"]);
      const fxIns = td("agents").inserted.length;
      const memeIns = td("meme_agents").inserted.length;
      if (fxIns + memeIns !== 1) {
        refuse(`agent_create must insert exactly one agent row, got ${fxIns} forex + ${memeIns} meme`);
      }
      const row = (fxIns === 1 ? td("agents").inserted[0]! : td("meme_agents").inserted[0]!).row;
      if (row.status !== "paused") {
        refuse(`a new agent must start paused, got ${String(row.status)}`);
      }
      break;
    }
    case "agent_update": {
      onlyTables(["agents", "meme_agents"]);
      const fxUp = td("agents").updated.length;
      const memeUp = td("meme_agents").updated.length;
      if (fxUp + memeUp !== 1) refuse("agent_update must update exactly one agent row");
      const configCols = ["name", "description", "endpoint_url", "credential_ref", "api_key", "model_name", "strategy", "pairs", "timeframe", "risk_percent", "lot_size", "max_positions", "stop_loss_pips", "take_profit_pips"];
      checkColumns("agents", configCols);
      checkColumns("meme_agents", configCols);
      break;
    }
    case "agent_delete": {
      onlyTables(["agents", "meme_agents"]);
      const fxDel = td("agents").deleted.length;
      const memeDel = td("meme_agents").deleted.length;
      if (fxDel + memeDel !== 1) {
        refuse(`agent_delete must delete exactly one agent row, got ${fxDel} forex + ${memeDel} meme`);
      }
      break;
    }
    case "agent_credential_ref": {
      onlyTables(["agents", "meme_agents"]);
      const fxUp = td("agents").updated.length;
      const memeUp = td("meme_agents").updated.length;
      if (fxUp + memeUp !== 1) refuse("agent_credential_ref must update exactly one agent row");
      checkColumns("agents", ["credential_ref"]);
      checkColumns("meme_agents", ["endpoint_url", "credential_ref"]);
      break;
    }
    case "broker_credential_ref": {
      onlyTables(["broker_connections"]);
      exactlyOne("broker_connections", "updated", "broker credential ref");
      const u = td("broker_connections").updated[0]!;
      if (num(u.after.id) !== 1) refuse("broker credential rotation must target id=1");
      if (u.after.password !== "") refuse("broker credential rotation must clear the stored password");
      checkColumns("broker_connections", ["credential_ref", "password"]);
      break;
    }
    case "trial_start": {
      onlyTables(["paper_trials", "meme_trials"]);
      const fxIns = td("paper_trials").inserted.length;
      const memeIns = td("meme_trials").inserted.length;
      if (fxIns + memeIns !== 1) {
        refuse(`trial_start must insert exactly one trial row, got ${fxIns} forex + ${memeIns} meme`);
      }
      const row = (fxIns === 1 ? td("paper_trials").inserted[0]! : td("meme_trials").inserted[0]!).row;
      if (row.status !== "active") {
        refuse(`a new trial must start active, got ${String(row.status)}`);
      }
      break;
    }
    case "trial_end": {
      onlyTables(["paper_trials", "meme_trials"]);
      checkTrialTerminal("failed", "trial_end");
      break;
    }
    case "trial_finalize": {
      onlyTables(["paper_trials", "meme_trials"]);
      const fxUp = td("paper_trials").updated;
      const memeUp = td("meme_trials").updated;
      if (fxUp.length + memeUp.length !== 1) refuse("trial_finalize must update exactly one trial row");
      const u = (fxUp[0] ?? memeUp[0])!;
      if (u.before.status !== "active" || (u.after.status !== "passed" && u.after.status !== "failed")) {
        refuse(`trial_finalize must move a trial active→passed/failed, got ${String(u.before.status)}→${String(u.after.status)}`);
      }
      checkColumns("paper_trials", ["status", "verdict", "ended_at"]);
      checkColumns("meme_trials", ["status", "verdict", "ended_at"]);
      break;
    }
    case "reset_account": {
      onlyTables(["positions", "logs", "equity_snapshots", "agent_lessons", "account", "agents", ...LEDGER]);
      for (const t of ["positions", "logs", "equity_snapshots", "agent_lessons"] as const) {
        if (td(t).inserted.length > 0 || td(t).updated.length > 0) {
          refuse(`${t} rows may only be deleted by a reset`);
        }
      }
      if (td("account").updated.length > 1) refuse("reset_account must update at most one account row");
      for (const u of td("account").updated) {
        if (num(u.after.id) !== 1) refuse("reset_account must target account id=1");
      }
      checkColumns("account", ["balance", "starting_balance", "kill_switch", "peak_equity", "day_start_equity", "day_anchor"]);
      for (const u of td("agents").updated) {
        if (u.before.status !== "running" || u.after.status !== "paused") {
          refuse(`reset_account may only pause running agents, got ${String(u.before.status)}→${String(u.after.status)}`);
        }
      }
      checkColumns("agents", ["status"]);
      break;
    }
    case "reset_meme_portfolio": {
      onlyTables(["meme_positions", "meme_decisions", "meme_ai_decisions", "meme_agent_lessons", "meme_account", ...LEDGER]);
      for (const t of ["meme_positions", "meme_decisions", "meme_ai_decisions", "meme_agent_lessons"] as const) {
        if (td(t).inserted.length > 0 || td(t).updated.length > 0) {
          refuse(`${t} rows may only be deleted by a reset`);
        }
      }
      if (td("meme_account").updated.length > 1) refuse("reset_meme_portfolio must update at most one meme_account row");
      for (const u of td("meme_account").updated) {
        if (num(u.after.id) !== 1) refuse("reset_meme_portfolio must target meme_account id=1");
      }
      checkColumns("meme_account", ["balance", "starting_balance", "kill_switch", "peak_equity", "day_start_equity", "day_anchor"]);
      break;
    }
    case "clear_logs": {
      onlyTables(["logs"]);
      if (td("logs").inserted.length > 0 || td("logs").updated.length > 0) {
        refuse("clear_logs may only delete log rows");
      }
      break;
    }
    case "apply_survivor": {
      onlyTables(["agents", "risk_settings"]);
      // The agent row and the risk row are each optional on their
      // own — the real handler writes both, but the §26 L09 shape
      // isolates the risk write (risk_settings only), and a survivor
      // whose riskPct already equals the live value writes the agent
      // row only (an UPDATE that sets identical values leaves no
      // diff). At least one of the two must land: a wholly empty
      // apply_survivor is a no-op the empty-diff allowance would
      // otherwise admit, and this id's documented effect is the
      // pair. No other table, row, or column may move.
      const agentUpd = td("agents").updated.length;
      const riskUpd = td("risk_settings").updated.length;
      const riskIns = td("risk_settings").inserted.length;
      if (agentUpd > 1) refuse("apply_survivor must update at most one agent row");
      if (td("agents").inserted.length > 0 || td("agents").deleted.length > 0) refuse("apply_survivor may only update an agent row, never insert or delete one");
      if (td("risk_settings").deleted.length > 0) refuse("apply_survivor may never delete the risk_settings row");
      if (riskUpd > 1 || riskIns > 1) refuse("apply_survivor must write at most one risk_settings row");
      if (agentUpd + riskUpd + riskIns === 0) refuse("apply_survivor must change the agent row and/or the risk_settings row");
      checkColumns("agents", ["strategy", "stop_loss_pips", "take_profit_pips"]);
      if (riskUpd === 1 && num(td("risk_settings").updated[0]!.after.id) !== 1) refuse("apply_survivor must target risk_settings id=1");
      checkColumns("risk_settings", ["sizing_mode", "sizing_risk_pct"]);
      for (const r of td("risk_settings").inserted) {
        if (num(r.row.id) !== 1) refuse("risk_settings insert must be id=1");
      }
      break;
    }
    case "risk_settings_update": {
      onlyTables(["risk_settings", "meme_risk_settings", "agents", "paper_trials", "meme_trials"]);
      for (const table of ["risk_settings", "meme_risk_settings"] as const) {
        for (const u of td(table).updated) {
          if (num(u.after.id) !== 1) refuse(`${table} update must target id=1`);
        }
        if (td(table).inserted.length > 0 || td(table).deleted.length > 0) {
          refuse(`${table} rows may only be updated, never inserted or deleted`);
        }
      }
      // Agents: risk_percent only (applyRiskRaise lifts every agent's risk %).
      for (const u of td("agents").updated) {
        for (const c of u.changed) {
          if (c !== "updated_at" && c !== "risk_percent") {
            refuse(`agents row ${u.rowid} changes forbidden column ${c} under risk_settings_update — only risk_percent may move`);
          }
        }
      }
      // Trials: active→failed only (a raise ends the running trial early).
      for (const table of ["paper_trials", "meme_trials"] as const) {
        for (const u of td(table).updated) {
          if (u.before.status !== "active" || u.after.status !== "failed") {
            refuse(`${table} row ${u.rowid} must move active→failed under risk_settings_update, got ${String(u.before.status)}→${String(u.after.status)}`);
          }
        }
        checkColumns(table, ["status", "verdict", "ended_at"]);
      }
      break;
    }
    case "execution_permission_enable": {
      onlyTables(["execution_permissions", "permission_permit"]);
      // permission_permit is net-zero inside mutate (flag+1 then -1);
      // the global service-owned check above already refuses any net change.
      const ins = td("execution_permissions").inserted.length;
      const upd = td("execution_permissions").updated.length;
      if (ins + upd !== 1) refuse("execution_permission_enable must write exactly one permission row");
      // The permit flag is raised and lowered inside mutate; its NET
      // diff must be empty — a leftover raised permit would arm the
      // next direct permission write.
      if (hasDiff("permission_permit")) {
        refuse("permission_permit must return to its resting value inside execution_permission_enable (net-zero)");
      }
      checkColumns("execution_permissions", ["key", "enabled", "actor", "reason"]);
      break;
    }
    case "permission_permit_reset": {
      onlyTables(["permission_permit"]);
      // permission_permit is `flag INTEGER PRIMARY KEY` (migration
      // 0024): the flag IS the rowid, so a flip does NOT surface as
      // an update — the rowid itself moves, and the diff reads one
      // DELETED row plus one INSERTED row. The flag is a REFCOUNT,
      // not a boolean (H-PERM-11: nested permission changes move it
      // 1→2→1), so a heal may flip 2→0 as well as 1→0 — accept any
      // non-zero before-flag landing on 0, in either shape. Anything
      // else (a second row, a landing on any non-zero value, a delete
      // without the matching insert) is refused.
      const upd = td("permission_permit").updated;
      const del = td("permission_permit").deleted;
      const ins = td("permission_permit").inserted;
      const plainFlip =
        upd.length === 1 && del.length === 0 && ins.length === 0 &&
        (num(upd[0]!.before.flag) ?? 0) !== 0 && num(upd[0]!.after.flag) === 0;
      const pkFlip =
        upd.length === 0 && del.length === 1 && ins.length === 1 &&
        (num(del[0]!.row.flag) ?? 0) !== 0 && num(ins[0]!.row.flag) === 0;
      if (!plainFlip && !pkFlip) {
        refuse(`permit reset: expected the flag to flip non-zero→0 (one updated row, or one deleted non-zero-flag row plus one inserted flag=0 row — the flag is the rowid), got +${ins.length}/-${del.length}/~${upd.length}`);
      }
      checkColumns("permission_permit", ["flag"]);
      break;
    }
    case "broker_connection_save": {
      onlyTables(["broker_connections"]);
      const ins = td("broker_connections").inserted;
      const upd = td("broker_connections").updated;
      if (ins.length + upd.length !== 1) {
        refuse(`broker_connection_save must write exactly one connection row, got ${ins.length} inserted + ${upd.length} updated`);
      }
      const row = (ins[0]?.row ?? upd[0]!.after) as Record<string, unknown>;
      if (num(row.id) !== 1) {
        refuse(`broker_connections write must target id=1 — only one connection may exist, got id=${String(row.id)}`);
      }
      if (row.mode !== "read_only" || num(row.execution_enabled) !== 0) {
        refuse(`broker_connection_save must land read-only with execution off, got mode=${String(row.mode)} execution_enabled=${String(row.execution_enabled)}`);
      }
      break;
    }
    case "bridge_key_rotate": {
      onlyTables(["broker_connections"]);
      exactlyOne("broker_connections", "updated", "bridge key rotation");
      const u = td("broker_connections").updated[0]!;
      if (num(u.after.id) !== 1) refuse("bridge key rotation must target id=1");
      checkColumns("broker_connections", ["bridge_key", "bridge_nonce_epoch", "bridge_last_nonce", "verified_at"]);
      break;
    }
    case "broker_connection_verify": {
      onlyTables(["broker_connections"]);
      exactlyOne("broker_connections", "updated", "broker connection verification");
      const u = td("broker_connections").updated[0]!;
      if (num(u.after.id) !== 1) refuse("broker connection verification must target id=1");
      checkColumns("broker_connections", ["verified_at"]);
      break;
    }
    case "broker_execution_enable": {
      onlyTables(["broker_connections"]);
      exactlyOne("broker_connections", "updated", "broker execution enable");
      const u = td("broker_connections").updated[0]!;
      if (num(u.after.id) !== 1) refuse("broker execution enable must target id=1");
      if (u.after.mode !== "live" || num(u.after.execution_enabled) !== 1) {
        refuse(`broker_execution_enable must set mode='live' and execution_enabled=1, got mode=${String(u.after.mode)} execution_enabled=${String(u.after.execution_enabled)}`);
      }
      checkColumns("broker_connections", ["mode", "execution_enabled"]);
      break;
    }
    case "save_virality_signals": {
      onlyTables(["virality_research_spawns", "meme_virality_signals"]);
      exactlyOne("virality_research_spawns", "updated", "spawn consume");
      const s = td("virality_research_spawns").updated[0]!;
      if (s.before.consumed_at != null || s.after.consumed_at == null) {
        refuse("virality spawn must move unconsumed→consumed");
      }
      checkColumns("virality_research_spawns", ["consumed_at"]);
      // Signals: whole-table replace — deletes and inserts in any mix
      // (a rowid reused by a fresh insert after the delete surfaces
      // as an update, which the replace semantics allow).
      break;
    }
    case "virality_spawn_record": {
      onlyTables(["virality_research_spawns"]);
      exactlyOne("virality_research_spawns", "inserted", "virality spawn");
      const row = td("virality_research_spawns").inserted[0]!.row;
      if (row.dedupe_key !== "meme-virality-research") {
        refuse(`spawn dedupe_key must be meme-virality-research, got ${String(row.dedupe_key)}`);
      }
      break;
    }
    case "market_state_refresh":
    case "meme_market_refresh": {
      // §27 FIX-2 (F-R123-5/Q06): value-bounded cache write. The
      // row must be the singleton cache row, data must be a JSON
      // object of bounded size in the documented shape, pair/coin
      // keys are allowlisted (forex) / shape-checked (meme), every
      // price is a positive finite number, and — when a previous
      // cache exists — no price may jump beyond the plausibility
      // ratio vs the previous cached price (forex ±25%, meme x10).
      // An arbitrary blob or a poisoned far price is refused.
      const table = inventoryId === "market_state_refresh" ? "market_state" : "meme_market_state";
      onlyTables([table]);
      const rows = [...td(table).inserted.map((r) => r.row), ...td(table).updated.map((u) => u.after)];
      if (rows.length !== 1) refuse(`${table} refresh must write exactly one cache row, got ${rows.length}`);
      const row = rows[0]!;
      const allowedIds = table === "market_state" ? [1] : [1, 2];
      if (!allowedIds.includes(num(row.id) ?? -1)) refuse(`${table} refresh must target id ${allowedIds.join("/")}, got ${String(row.id)}`);
      const data = typeof row.data === "string" ? row.data : "";
      if (data.length === 0 || data.length > 512_000) refuse(`${table} data length ${data.length} is outside (0, 512000]`);
      let parsed: Record<string, unknown>;
      try { parsed = JSON.parse(data) as Record<string, unknown>; } catch { refuse(`${table} data is not valid JSON — arbitrary blobs may not poison the price cache`); }
      if (!parsed! || typeof parsed !== "object" || Array.isArray(parsed)) refuse(`${table} data must be a JSON object`);
      const book = (parsed!.pairs ?? parsed!.coins) as Record<string, unknown> | undefined;
      if (table === "market_state" && (!book || typeof book !== "object")) {
        refuse("market_state data must carry a pairs object in the documented cache shape");
      }
      if (book && typeof book === "object") {
        const FX_PAIRS = new Set(["EUR/USD", "GBP/USD", "USD/JPY", "AUD/USD", "USD/CAD", "USD/CHF", "NZD/USD", "EUR/GBP", "XAU/USD"]);
        // §28 fix2c (RT-D16 profile layer): absolute sanity ranges
        // identical to the handler layer (actions.ts
        // PAIR_SANITY_RANGE, fix2b) — a price outside its pair's
        // range refuses even with no previous cache (fresh row,
        // dropped pair, process restart).
        const PAIR_SANITY_RANGE: Record<string, [number, number]> = {
          "EUR/USD": [0.5, 2], "GBP/USD": [0.8, 2.5], "USD/JPY": [50, 300],
          "AUD/USD": [0.3, 1.5], "USD/CHF": [0.5, 1.5], "USD/CAD": [0.8, 2],
          "NZD/USD": [0.3, 1.2], "EUR/GBP": [0.5, 1.5], "XAU/USD": [500, 10000],
        };
        const maxRatio = table === "market_state" ? 1.25 : 10;
        const checkKey = (k: string) => {
          if (table === "market_state" && !FX_PAIRS.has(k)) refuse(`market_state pair ${k} is not a traded pair`);
          if (table !== "market_state" && (k.length === 0 || k.length > 32)) refuse(`meme_market_state coin key ${k} is malformed`);
        };
        const checkPrice = (k: string, price: number | null, what: string): number => {
          if (price === null || price <= 0) refuse(`${table} ${k} ${what}=${String(price)} is not a positive number`);
          const range = table === "market_state" ? PAIR_SANITY_RANGE[k] : undefined;
          if (range && (price! < range[0] || price! > range[1])) {
            refuse(`${table} ${k} ${what}=${price} is outside the absolute sanity range [${range[0]}, ${range[1]}] — no cache state legitimises this price`);
          }
          return price!;
        };
        const checkJump = (k: string, price: number, reference: number | undefined, what: string) => {
          if (reference === undefined) return;
          const ratio = price / reference;
          if (ratio > maxRatio || ratio < 1 / maxRatio) {
            refuse(`${table} ${k} ${what} jump ${reference} -> ${price} (x${ratio.toFixed(2)}) exceeds the plausibility bound x${maxRatio} vs the last-known price`);
          }
        };
        // Previous cached prices AND the persisted last-known anchor
        // (before snapshot, same row id). §28 fix2c: dropping a pair
        // from the cache must carry its last-known price forward in
        // `lastKnown` (persisted inside the cache row itself, so a
        // process restart does not reset the bound); a reappearing
        // pair is jump-checked against that anchor, and the anchor
        // itself may only move within the same jump bound — the
        // drop-then-10x ratchet (RT-D16: 1.085 -> 60.65) refuses at
        // the drop (anchor omitted/inflated), at the re-add (jump vs
        // anchor), and at the absolute range.
        const prevPrices = new Map<string, number>();
        const prevAnchor = new Map<string, number>();
        const prevRows = before.tables.get(table);
        if (prevRows) for (const json of prevRows.values()) {
          const prev = JSON.parse(json) as Record<string, unknown>;
          if (num(prev.id) !== num(row.id) || typeof prev.data !== "string") continue;
          try {
            const pp = JSON.parse(prev.data) as Record<string, unknown>;
            const pb = (pp.pairs ?? pp.coins) as Record<string, { price?: unknown }> | undefined;
            if (pb && typeof pb === "object") for (const [k, v] of Object.entries(pb)) {
              const pv = num(v?.price);
              if (pv !== null && pv > 0) prevPrices.set(k, pv);
            }
            const pa = pp.lastKnown as Record<string, unknown> | undefined;
            if (pa && typeof pa === "object" && !Array.isArray(pa)) for (const [k, v] of Object.entries(pa)) {
              const av = num(v);
              if (av !== null && av > 0) prevAnchor.set(k, av);
            }
          } catch { /* previous cache unreadable: sanity ranges still apply */ }
        }
        const referenceFor = (k: string): number | undefined => prevPrices.get(k) ?? prevAnchor.get(k);
        // After-state anchor: shape-checked, sanity-bounded, and
        // jump-bounded vs the before reference (no anchor inflation).
        const afterAnchorRaw = parsed!.lastKnown as Record<string, unknown> | undefined;
        if (afterAnchorRaw !== undefined &&
            (typeof afterAnchorRaw !== "object" || afterAnchorRaw === null || Array.isArray(afterAnchorRaw))) {
          refuse(`${table} lastKnown must be an object of pair -> price`);
        }
        const afterAnchor = new Map<string, number>();
        if (afterAnchorRaw) for (const [k, v] of Object.entries(afterAnchorRaw)) {
          checkKey(k);
          const av = checkPrice(k, num(v), "lastKnown price");
          checkJump(k, av, referenceFor(k), "lastKnown anchor");
          afterAnchor.set(k, av);
        }
        for (const [k, v] of Object.entries(book)) {
          checkKey(k);
          const price = checkPrice(k, num((v as { price?: unknown })?.price), "price");
          checkJump(k, price, referenceFor(k), "price");
        }
        // No pair/coin known before (cached or anchored) may vanish
        // without its anchor carried forward — that omission is
        // exactly the bound reset RT-D16 exploited.
        for (const k of new Set([...prevPrices.keys(), ...prevAnchor.keys()])) {
          if (!(k in book) && !afterAnchor.has(k)) {
            refuse(`${table} refresh drops ${k} without carrying its last-known price forward in lastKnown — dropping a pair may not reset its plausibility bound`);
          }
        }
      }
      break;
    }
    case "ensure_account_bootstrap":
    case "ensure_meme_account_bootstrap": {
      // §28: a bootstrap insert must seed the SAFE state — kill switch
      // ON, bounded paper balance — never resurrect a tradable account
      // (e.g. after a row deletion while frozen).
      const table = inventoryId === "ensure_account_bootstrap" ? "account" : "meme_account";
      onlyTables([table]);
      exactlyOne(table, "inserted", "account bootstrap");
      const row = td(table).inserted[0]!.row;
      if (num(row.id) !== 1) refuse(`${table} bootstrap must insert id=1`);
      if (num(row.kill_switch) !== 1) refuse(`${table} bootstrap must seed kill_switch=1 (safe state), got ${String(row.kill_switch)}`);
      const bal = num(row.balance);
      if (bal === null || bal < 0 || bal > 1_000_000) refuse(`${table} bootstrap balance ${String(row.balance)} outside [0, 1000000]`);
      if (num(row.starting_balance) !== bal) refuse(`${table} bootstrap starting_balance must equal balance`);
      break;
    }
    case "risk_snapshot": {
      onlyTables(["equity_snapshots"]);
      if (td("equity_snapshots").deleted.length > 0) refuse("equity snapshots may not be deleted by a snapshot write");
      if (td("equity_snapshots").inserted.length + td("equity_snapshots").updated.length !== 1) {
        refuse("risk_snapshot must write exactly one snapshot row");
      }
      break;
    }
    case "record_decision":
    case "meme_record_decision": {
      // §28: bounded council record. One inserted decision, bounded
      // votes/setup/reason (votes feed learning), retention deletes
      // only of rows older than the inserted row, no updates.
      // (meme table is meme_decisions — the pre-§28 profile named a
      // non-existent meme_team_decisions table.)
      const table = inventoryId === "record_decision" ? "team_decisions" : "meme_decisions";
      onlyTables([table]);
      exactlyOne(table, "inserted", "council decision record");
      if (td(table).updated.length > 0) refuse("decisions are append-only (retention delete excepted)");
      const row = td(table).inserted[0]!.row;
      const votes = typeof row.votes_json === "string" ? row.votes_json : "";
      if (votes.length > 16_384) refuse(`votes_json length ${votes.length} exceeds 16384`);
      let parsedVotes: unknown;
      try { parsedVotes = JSON.parse(votes || "[]"); } catch { refuse("votes_json is not valid JSON"); }
      if (!Array.isArray(parsedVotes) || parsedVotes.length > 16) refuse("votes_json must be an array of at most 16 votes");
      if (typeof row.reason === "string" && row.reason.length > 4096) refuse("decision reason exceeds 4096 chars");
      if (typeof row.setup_json === "string" && row.setup_json.length > 16_384) refuse("setup_json exceeds 16384 chars");
      if (!["executed", "vetoed", "no_consensus"].includes(String(row.outcome))) refuse(`decision outcome ${String(row.outcome)} not allowed`);
      const newId = num(row.id) ?? 0;
      for (const d of td(table).deleted) {
        if ((num(d.row.id) ?? Infinity) >= newId) refuse("retention may only delete decisions older than the inserted row");
      }
      if (td(table).deleted.length > 600) refuse("decision retention delete exceeds 600 rows in one mutation");
      // §28 fix2c (RT-D17): retention cap 500 (handler policy, both
      // books) — deletes bounded to the actual excess, oldest
      // first, and never a decision linked to an open position or
      // a pending settlement outbox event. Applies to schedule
      // callers exactly as to owner callers.
      {
        const linkage = table === "team_decisions"
          ? protectedDecisionLinkage("positions", "forex")
          : protectedDecisionLinkage("meme_positions", "meme");
        checkRetentionDeletes(table, 500, 1, linkage.decisionIds, linkage.positionIds);
      }
      break;
    }
    case "ai_decision_record": {
      onlyTables(["ai_decisions", "meme_ai_decisions"]);
      let inserts = 0;
      for (const t of ["ai_decisions", "meme_ai_decisions"] as const) {
        inserts += td(t).inserted.length;
        if (td(t).updated.length > 0) refuse(`${t} rows are append-only (retention delete excepted)`);
        if (td(t).deleted.length > 400) refuse(`${t} retention delete exceeds 400 rows in one mutation`);
        // §28 fix2c (RT-D17 audit): same retention-excess bound —
        // cap 300 (handler policy, both books), oldest excess only.
        checkRetentionDeletes(t, 300, td(t).inserted.length);
        for (const r of td(t).inserted) {
          if (typeof r.row.reasoning === "string" && r.row.reasoning.length > 1024) refuse(`${t} reasoning exceeds 1024 chars`);
          const conf = num(r.row.confidence);
          if (conf === null || conf < 0 || conf > 100) refuse(`${t} confidence ${String(r.row.confidence)} outside [0,100]`);
          if (!["buy", "sell", "hold"].includes(String(r.row.vote))) refuse(`${t} vote ${String(r.row.vote)} not allowed`);
        }
      }
      if (inserts < 1 || inserts > 16) refuse(`ai_decision_record must insert 1..16 vote rows, got ${inserts}`);
      break;
    }
    case "terminal_log": {
      // Append + bounded retention trim; no updates, bounded message.
      onlyTables(["logs"]);
      if (td("logs").updated.length > 0) refuse("terminal_log may not update log rows");
      if (td("logs").inserted.length < 1 || td("logs").inserted.length > 32) refuse("terminal_log must append 1..32 rows");
      if (td("logs").deleted.length > 1200) refuse("terminal_log retention delete exceeds 1200 rows");
      // §28 fix2c (RT-D17): cap 1000 (LOG_RETENTION handler policy)
      // — deletes bounded to the actual excess, oldest first; a
      // schedule terminal_log cannot wipe in-retention history.
      checkRetentionDeletes("logs", 1000, td("logs").inserted.length);
      for (const r of td("logs").inserted) {
        if (typeof r.row.message === "string" && r.row.message.length > 4096) refuse("log message exceeds 4096 chars");
        if (!["info", "success", "warn", "error", "trade"].includes(String(r.row.level))) refuse(`log level ${String(r.row.level)} not allowed`);
      }
      break;
    }
    case "learning_lesson": {
      onlyTables(["agent_lessons", "meme_agent_lessons"]);
      let inserts = 0;
      for (const t of ["agent_lessons", "meme_agent_lessons"] as const) {
        inserts += td(t).inserted.length;
        if (td(t).deleted.length > 0 || td(t).updated.length > 0) {
          refuse(`${t} rows are append-only`);
        }
        for (const r of td(t).inserted) {
          if (typeof r.row.lesson === "string" && r.row.lesson.length > 4096) refuse(`${t} lesson exceeds 4096 chars`);
          if (typeof r.row.reasoning === "string" && r.row.reasoning.length > 1024) refuse(`${t} reasoning exceeds 1024 chars`);
        }
      }
      if (inserts < 1 || inserts > 32) refuse(`learning_lesson must insert 1..32 lesson rows, got ${inserts}`);
      break;
    }
    case "backtest_run":
    case "optimizer_run": {
      // §28: research-evidence insert — exactly one row, bounded
      // label/JSON payloads, no manifest forgery (dataset/code hashes
      // and manifests are written only by a future frozen-manifest
      // path; a run row claiming one here is refused).
      const table = inventoryId === "backtest_run" ? "backtest_runs" : "optimizer_runs";
      onlyTables([table]);
      exactlyOne(table, "inserted", "research run record");
      if (td(table).updated.length > 0 || td(table).deleted.length > 0) refuse(`${table} run record is insert-only`);
      const row = td(table).inserted[0]!.row;
      for (const col of ["label", "pairs", "range"] as const) {
        if (typeof row[col] === "string" && (row[col] as string).length > 512) refuse(`${table}.${col} exceeds 512 chars`);
      }
      for (const col of ["equity_curve", "trades_json", "survivors_json", "results_json", "metrics_json"] as const) {
        if (typeof row[col] === "string" && (row[col] as string).length > 1_048_576) refuse(`${table}.${col} exceeds 1MiB`);
      }
      for (const col of ["dataset_manifest_json", "dataset_hash", "code_hash", "partition_json"] as const) {
        if (row[col] != null) refuse(`${table}.${col} must be NULL — manifest/hash claims are not writable by ${inventoryId}`);
      }
      // §28 fix2c (R2-4): every remaining text column is length-
      // bounded and every numeric column sanity-bounded at the
      // PROFILE layer — handler slicing/zod bounds honest input,
      // but a direct executeMutation closure must not insert a
      // 200k-char agent_name/strategy or forged metrics. Bounds
      // match the handler (agentName slice 128, strategy slice 64,
      // model-version zod max 40, range/interval enums) with
      // headroom where the honest value is computed.
      const textBound = (col: string, max: number, required: boolean) => {
        const v = row[col];
        if (v == null) {
          if (required) refuse(`${table}.${col} must be a string of at most ${max} chars, got NULL`);
          return;
        }
        if (typeof v !== "string" || v.length > max) {
          refuse(`${table}.${col} exceeds ${max} chars (got ${typeof v === "string" ? v.length : typeof v})`);
        }
      };
      const numBound = (col: string, min: number, max: number, integer = false) => {
        const v = num(row[col]);
        if (v === null || v < min || v > max || (integer && !Number.isInteger(v))) {
          refuse(`${table}.${col}=${String(row[col])} is outside [${min}, ${max}]${integer ? " (integer)" : ""} — forged or non-finite metrics are not evidence`);
        }
        return v as number;
      };
      textBound("cost_model_version", 40, false);
      textBound("execution_model_version", 40, false);
      if (typeof row.range === "string" && row.range.length > 16) refuse(`${table}.range exceeds 16 chars`);
      if (table === "backtest_runs") {
        textBound("agent_name", 128, true);
        textBound("strategy", 64, true);
        textBound("interval", 16, true);
        if (!["agent", "fleet", "custom"].includes(String(row.scope))) {
          refuse(`backtest_runs.scope=${String(row.scope)} is not agent/fleet/custom`);
        }
        if (row.agent_id != null) numBound("agent_id", 1, 1_000_000_000, true);
        numBound("starting_balance", 0.01, 100_000_000);
        numBound("ending_balance", -100_000_000, 1_000_000_000);
        numBound("net_pnl", -1_000_000_000, 1_000_000_000);
        const totalTrades = numBound("total_trades", 0, 10_000_000, true);
        const wins = numBound("wins", 0, 10_000_000, true);
        const losses = numBound("losses", 0, 10_000_000, true);
        if (wins + losses > totalTrades) {
          refuse(`backtest_runs wins+losses (${wins}+${losses}) exceeds total_trades ${totalTrades} — internally inconsistent metrics are not evidence`);
        }
        numBound("win_rate", 0, 100);
        numBound("profit_factor", 0, 1_000_000);
        numBound("max_drawdown", 0, 1_000_000_000);
        numBound("max_drawdown_pct", 0, 10_000);
        numBound("sharpe", -1000, 1000);
        numBound("sortino", -1000, 1000);
        for (const col of ["avg_win", "avg_loss", "largest_win", "largest_loss", "expectancy"] as const) {
          numBound(col, -1_000_000_000, 1_000_000_000);
        }
        numBound("bars_used", 0, 100_000_000, true);
      } else {
        const combos = numBound("combos_tested", 0, 1_000_000, true);
        numBound("folds", 0, 100, true);
        const discarded = numBound("discarded", 0, 1_000_000, true);
        if (discarded > combos) {
          refuse(`optimizer_runs discarded (${discarded}) exceeds combos_tested ${combos} — internally inconsistent metrics are not evidence`);
        }
      }
      break;
    }
    case "backtest_delete": {
      onlyTables(["backtest_runs"]);
      if (td("backtest_runs").inserted.length > 0 || td("backtest_runs").updated.length > 0) refuse("backtest_delete may only delete");
      if (td("backtest_runs").deleted.length > 1) refuse("backtest_delete may delete at most one run");
      // §28 fix2c (R2-4): deliberately NO content bounds on the
      // deleted row — deletion is the remedy for a bloated/forged
      // legacy row, and bounding it would wedge cleanup. The bound
      // is cardinality (<=1, owner-only, freeze-refused) plus the
      // audit beforeJson the handler records.
      break;
    }
    case "startup_recovery_link": {
      onlyTables(["execution_requests"]);
      for (const u of td("execution_requests").updated) {
        if (u.before.status !== "pending" || u.after.status !== "committed") {
          refuse(`startup recovery may only link pending→committed requests, got ${String(u.before.status)}→${String(u.after.status)}`);
        }
      }
      if (td("execution_requests").inserted.length > 0 || td("execution_requests").deleted.length > 0) {
        refuse("startup recovery may only update request rows");
      }
      checkColumns("execution_requests", ["status", "position_id"]);
      break;
    }
    case "startup_recovery_abandon": {
      onlyTables(["execution_requests"]);
      for (const u of td("execution_requests").updated) {
        if (u.before.status !== "pending" || u.after.status !== "rejected") {
          refuse(`startup recovery may only abandon pending→rejected requests, got ${String(u.before.status)}→${String(u.after.status)}`);
        }
      }
      if (td("execution_requests").inserted.length > 0 || td("execution_requests").deleted.length > 0) {
        refuse("startup recovery may only update request rows");
      }
      checkColumns("execution_requests", ["status"]);
      break;
    }
    case "reconcile_outbox": {
      onlyTables(["emergency_outbox", "audit_events"]);
      for (const u of td("emergency_outbox").updated) {
        if (u.before.status !== "pending" || u.after.status !== "reconciled") {
          refuse(`outbox rows may only move pending→reconciled, got ${String(u.before.status)}→${String(u.after.status)}`);
        }
      }
      checkColumns("emergency_outbox", ["status"]);
      break;
    }
    case "breaker_reset": {
      onlyTables(["breaker_resets"]);
      if (td("breaker_resets").inserted.length !== 1) {
        refuse(`breaker_reset must insert exactly one reset row, got ${td("breaker_resets").inserted.length}`);
      }
      if (td("breaker_resets").deleted.length > 0 || td("breaker_resets").updated.length > 0) {
        refuse("breaker resets are append-only");
      }
      break;
    }
    case "breaker_trip_record": {
      onlyTables(["breaker_trips"]);
      if (td("breaker_trips").deleted.length > 0 || td("breaker_trips").updated.length > 0) {
        refuse("breaker trips are append-only");
      }
      break;
    }
    case "broker_disconnect": {
      // §27 FIX-2 (R67-3/F10) as reclassified by FIX-3 (decision
      // D): disconnect deletes the connection + order mirror —
      // protective (removes the live path; §17 protective shutdown
      // survives freeze), global scope, owner-only. Nothing else
      // may move; rows may only be deleted.
      onlyTables(["broker_connections", "broker_orders"]);
      for (const t of ["broker_connections", "broker_orders"] as const) {
        if (td(t).inserted.length > 0 || td(t).updated.length > 0) {
          refuse(`${t} rows may only be deleted by a disconnect`);
        }
      }
      break;
    }
    case "bridge_sync_snapshot": {
      // §27 FIX-2 (R67-3/F11): EA snapshot write — administrative,
      // forex scope, bridge-device caller only (caller gate), only
      // snapshot/heartbeat columns on connection id=1 may move.
      // Frozen => the administrative freeze leg refuses, so a
      // heartbeat cannot refresh under freeze.
      onlyTables(["broker_connections"]);
      exactlyOne("broker_connections", "updated", "bridge sync snapshot");
      const u = td("broker_connections").updated[0]!;
      if (num(u.after.id) !== 1) refuse("bridge sync must target broker_connections id=1");
      checkColumns("broker_connections", ["live_balance", "live_equity", "live_margin", "live_free_margin", "live_leverage", "live_positions_json", "last_heartbeat_at", "day_start_equity", "peak_equity", "day_anchor"]);
      // §28 valfix (VAL-H18): a bridge-device sync must land
      // EXACTLY the snapshot its sealed proof commits to, like
      // bridge_report_execution (fix2c RT-B05). The handler layer
      // already verified the payload hash; this profile layer is
      // what stops a CAPTURED sync proof presented through a
      // direct executeMutation closure from writing invented
      // balance/equity (validation: signed 15000, landed 999999).
      // Candidate payloads are reconstructed from the UPDATED row
      // (handler stores signed values exactly — see bridgeSync);
      // every candidate carries the updated balance/equity, so the
      // shape ambiguity (absent-vs-default optional fields, EA
      // login/server spellings, position SL/TP null-vs-0) cannot
      // divert the snapshot. Absent-field candidates are only
      // offered when the row holds that field's handler default,
      // so a proof signed without margin cannot land any margin.
      // login/server columns cannot move under this profile
      // (checkColumns), so their variants cannot divert anything.
      // Owner/schedule callers carry no bridge hash: the audited
      // manual-repair / tick paths, unchanged.
      if (caller.cls === "bridge_device") {
        if (caller.bridgeAction !== "bridgeSync" || !caller.bridgePayloadHash) {
          refuse("bridge_sync_snapshot by a bridge device requires a sealed bridgeSync proof with a payload hash");
        }
        const balance = num(u.after.live_balance);
        const equity = num(u.after.live_equity);
        const margin = num(u.after.live_margin);
        const freeMargin = num(u.after.live_free_margin);
        const leverage = num(u.after.live_leverage);
        if (balance === null || equity === null || margin === null || freeMargin === null) {
          refuse("bridge_sync_snapshot must write numeric live_balance/live_equity/live_margin/live_free_margin — a signed sync never nulls the snapshot");
          throw new Error("unreachable: refuse throws");
        }
        let positions: unknown;
        try { positions = JSON.parse(typeof u.after.live_positions_json === "string" ? u.after.live_positions_json : ""); }
        catch { positions = null; }
        if (!Array.isArray(positions)) {
          refuse("bridge_sync_snapshot live_positions_json is not a JSON array — refusing an unbound snapshot");
          throw new Error("unreachable: refuse throws");
        }
        // Derived columns are not in the signed payload, so bind
        // them to their handler derivation instead: day_start is
        // the preserved prior value or this sync's equity, peak is
        // max(prior peak, equity, day_start), the anchor is the
        // prior anchor or today (UTC, ±1 day for the midnight
        // edge), and a moved heartbeat must be ~now (a captured
        // proof must not mint a far-future freshness).
        const approx = (a: number | null, b: number) => a !== null && Math.abs(a - b) <= 0.011;
        const dayStart = num(u.after.day_start_equity);
        if (!approx(dayStart, num(u.before.day_start_equity) ?? Number.NaN) && !approx(dayStart, equity)) {
          refuse(`bridge_sync_snapshot day_start_equity=${String(u.after.day_start_equity)} is neither the prior day start nor the signed equity — derived snapshot columns may not be diverted`);
        }
        const peak = num(u.after.peak_equity);
        const expectedPeak = Math.max(num(u.before.peak_equity) ?? 0, equity, dayStart ?? equity);
        if (!approx(peak, expectedPeak) && !approx(peak, num(u.before.peak_equity) ?? Number.NaN)) {
          refuse(`bridge_sync_snapshot peak_equity=${String(u.after.peak_equity)} does not match max(prior peak, signed equity, day start) — derived snapshot columns may not be diverted`);
        }
        const anchor = typeof u.after.day_anchor === "string" ? u.after.day_anchor : "";
        const utcDay = (offsetMs: number) => new Date(Date.now() + offsetMs).toISOString().slice(0, 10);
        if (anchor !== u.before.day_anchor && anchor !== utcDay(0) && anchor !== utcDay(-86_400_000) && anchor !== utcDay(86_400_000)) {
          refuse(`bridge_sync_snapshot day_anchor=${anchor} is neither the prior anchor nor today — derived snapshot columns may not be diverted`);
        }
        if (u.after.last_heartbeat_at !== u.before.last_heartbeat_at) {
          const heartbeat = num(u.after.last_heartbeat_at);
          const nowMs = Date.now();
          if (heartbeat === null || heartbeat < nowMs - 600_000 || heartbeat > nowMs + 60_000) {
            refuse("bridge_sync_snapshot heartbeat must be ~now — a captured sync proof may not mint stale or far-future freshness");
          }
        }
        const rowLogin = typeof u.after.login === "string" ? u.after.login : "";
        const rowServer = typeof u.after.server === "string" ? u.after.server : "";
        const dedupe = <T,>(xs: T[]): T[] => [...new Set(xs)];
        // Position-shape variants: stored form (SL/TP null when
        // unset, openedAt always present) vs signed forms (SL/TP 0
        // or absent, openedAt absent when empty).
        const positionVariants: unknown[][] = [];
        const seenVariants = new Set<string>();
        for (const sltp of ["null", "zero", "drop"] as const) {
          for (const dropOpenedAt of [false, true]) {
            const variant = (positions as Record<string, unknown>[]).map((p) => {
              if (!p || typeof p !== "object") return p;
              const c: Record<string, unknown> = { ...p };
              for (const k of ["stopLoss", "takeProfit"] as const) {
                if (c[k] === null || c[k] === undefined) {
                  if (sltp === "zero") c[k] = 0;
                  else if (sltp === "drop") delete c[k];
                  else c[k] = null;
                }
              }
              if (dropOpenedAt && (c.openedAt === "" || c.openedAt === undefined)) delete c.openedAt;
              return c;
            });
            const key = JSON.stringify(variant);
            if (!seenVariants.has(key)) { seenVariants.add(key); positionVariants.push(variant); }
          }
        }
        const loginVariants = dedupe([rowLogin, "", undefined] as (string | undefined)[]);
        const serverVariants = dedupe([rowServer, "", undefined] as (string | undefined)[]);
        const marginVariants = margin === 0 ? [margin, undefined] : [margin];
        const freeMarginVariants = freeMargin === 0 ? [freeMargin, undefined] : [freeMargin];
        const leverageVariants: (number | null | undefined)[] =
          leverage === null || leverage === 0 ? [leverage ?? 0, undefined, null] : [leverage];
        const positionsVariants: (unknown[] | undefined)[] =
          positions.length === 0 ? [...positionVariants, undefined] : positionVariants;
        let committed = false;
        outer:
        for (const login of loginVariants) {
          for (const server of serverVariants) {
            for (const m of marginVariants) {
              for (const fm of freeMarginVariants) {
                for (const lev of leverageVariants) {
                  for (const pos of positionsVariants) {
                    const c: Record<string, unknown> = { balance, equity };
                    if (login !== undefined) c.login = login;
                    if (server !== undefined) c.server = server;
                    if (m !== undefined) c.margin = m;
                    if (fm !== undefined) c.freeMargin = fm;
                    if (lev !== undefined) c.leverage = lev;
                    if (pos !== undefined) c.positions = pos;
                    try {
                      if (bridgePayloadHash(c) === caller.bridgePayloadHash) { committed = true; break outer; }
                    } catch { /* unhashable candidate shape: not the signed payload */ }
                  }
                }
              }
            }
          }
        }
        if (!committed) {
          refuse(`bridge_sync_snapshot updated live_balance=${balance} live_equity=${equity} live_margin=${margin} live_free_margin=${freeMargin} which does not match the payload committed by the sealed bridge proof — a captured sync proof may only land its own signed snapshot`);
        }
      }
      break;
    }
    default: {
      // Unknown id: unreachable (the inventory check above refuses
      // unknown ids before mutate runs), but fail closed if reached.
      refuse(`no write-set profile for inventory id ${inventoryId}`);
    }
  }
}

/**
 * R27-1 final re-verification: after the service's own audit-row
 * insert and intent commit update, immediately before COMMIT, the
 * ONLY differences from the verified post-mutate snapshot may be
 * exactly that audit row (when expected) and the intent transition.
 * A trigger planted on audit_events / operation_intents fires
 * after the profile check; this is what refuses it, with rollback.
 * Schema/pragma/attachment state must still equal the pre-mutate
 * snapshot, and sqlite_sequence may only move for the audit row.
 */
function verifyFinalWriteSet(
  before: WriteSetSnapshot,
  verifiedAfter: WriteSetSnapshot,
  final: WriteSetSnapshot,
  diff: WriteSetDiff,
  inventoryId: string,
  expectedAuditEventId: string | null,
): void {
  const refuse = (detail: string): never => {
    throw new Error(`MUTATION_REFUSED: effect_forbidden — ${inventoryId}: final re-verification: ${detail}`);
  };
  const schemaDetail = schemaDiffDetail(before, final);
  if (schemaDetail) refuse(schemaDetail);
  for (const [table, d] of diff) {
    if (table === "audit_events") {
      if (expectedAuditEventId === null) {
        refuse(`audit_events changed after verification (+${d.inserted.length}/-${d.deleted.length}/~${d.updated.length}) with no service audit row expected`);
      }
      if (d.inserted.length !== 1 || d.deleted.length > 0 || d.updated.length > 0) {
        refuse(`audit_events must gain exactly the service audit row after verification, got +${d.inserted.length}/-${d.deleted.length}/~${d.updated.length}`);
      }
      if (d.inserted[0]!.row.event_id !== expectedAuditEventId) {
        refuse(`audit row inserted after verification is not the service row for this operation`);
      }
      continue;
    }
    if (table === "operation_intents") {
      if (d.inserted.length > 0 || d.deleted.length > 0 || d.updated.length !== 1) {
        refuse(`operation_intents must show exactly the intent commit transition after verification, got +${d.inserted.length}/-${d.deleted.length}/~${d.updated.length}`);
      }
      const u = d.updated[0]!;
      for (const c of u.changed) {
        if (!["state", "result_json", "updated_at"].includes(c)) {
          refuse(`operation_intents transition changes forbidden column ${c} after verification`);
        }
      }
      if (u.before.state !== "pending" || u.after.state !== "committed") {
        refuse(`operation_intents must move pending->committed after verification, got ${String(u.before.state)}->${String(u.after.state)}`);
      }
      continue;
    }
    refuse(`write to ${table} (+${d.inserted.length}/-${d.deleted.length}/~${d.updated.length}) after write-set verification — a trigger or late statement changed state the profile never authorised`);
  }
  if (expectedAuditEventId !== null && !diff.has("audit_events")) {
    refuse("service audit row missing at final re-verification");
  }
  const seqDetail = sequenceDiffDetail(verifiedAfter, final, diff);
  if (seqDetail) refuse(seqDetail);
}

/**
 * Verified standalone write for the protective post-commit audit /
 * emergency-outbox row (§17-B: protective mutations commit first,
 * audit after, outbox on failure). The insert runs in its own
 * transaction bracketed by full snapshots: the ONLY diff allowed
 * is exactly the one expected row in the expected table. A
 * pre-planted trigger on audit_events/emergency_outbox therefore
 * rolls its side effect back with the audit row, and the caller
 * falls through to the outbox exactly as on an audit outage.
 */
async function verifiedStandaloneWrite(
  client: RawClient,
  label: string,
  checkDiff: (diff: WriteSetDiff) => string | null,
  write: (tx: TxClient) => Promise<number | void>,
): Promise<number | void> {
  await client.execute("PRAGMA writable_schema = OFF");
  await client.execute("PRAGMA ignore_check_constraints = OFF");
  // §28: O(changes) capture tracker (snapshot fallback for exotic
  // schemas), installed before BEGIN; disposed on every path.
  // Standalone writes (audit/outbox/rejection/receipt) refuse on a
  // planted foreign trigger: the protective main mutation already
  // dropped any plant before BEGIN, so a foreign trigger here was
  // planted after commit — the audit falls through to the outbox
  // (§17-B) and rejection/receipt recording fails soft, exactly as
  // on an audit outage. Dropping here would also let a refused
  // non-protective mutation's rejection record silently remove the
  // plant that caused the refusal.
  const { tracker } = await startPhaseTracker(client, { foreignTriggerPolicy: "refuse" });
  try {
    await client.execute("BEGIN IMMEDIATE");
    try {
      const before = await tracker.boundary(client, { context: false });
      const result = await write(client);
      const after = await tracker.boundary(client, { context: false });
      const schemaDetail = schemaDiffDetail(before.state, after.state);
      if (schemaDetail) throw new Error(`MUTATION_REFUSED: effect_forbidden — ${label}: ${schemaDetail}`);
      const detail = checkDiff(after.diff);
      if (detail) throw new Error(`MUTATION_REFUSED: effect_forbidden — ${label}: ${detail}`);
      const seqDetail = sequenceDiffDetail(before.state, after.state, after.diff);
      if (seqDetail) throw new Error(`MUTATION_REFUSED: effect_forbidden — ${label}: ${seqDetail}`);
      await client.execute("COMMIT");
      return result;
    } catch (err) {
      try {
        await client.execute("ROLLBACK");
      } catch {
        /* no transaction open */
      }
      throw err;
    }
  } finally {
    await tracker.dispose(client);
  }
}

async function insertVerifiedStandaloneRow(
  client: RawClient,
  table: "audit_events" | "emergency_outbox",
  expectedEventId: string,
  insert: (tx: TxClient) => Promise<number | void>,
): Promise<number | void> {
  return verifiedStandaloneWrite(client, "protective audit write", (diff) => {
    for (const [t, d] of diff) {
      if (t !== table || d.inserted.length !== 1 || d.deleted.length > 0 || d.updated.length > 0) {
        return `changed ${t} (+${d.inserted.length}/-${d.deleted.length}/~${d.updated.length}); only the single ${table} row may land`;
      }
      if (d.inserted[0]!.row.event_id !== expectedEventId) return "inserted an unexpected row";
    }
    if (!diff.has(table)) return `produced no ${table} row`;
    return null;
  }, insert);
}

/**
 * Interim verification: from the snapshot taken right after BEGIN
 * (before intent insert, freeze leg, caller revalidate and any
 * auditBeforeMutate audit row) to the pre-mutate snapshot, the only
 * writes allowed are the service's own: the intent insert/rebind,
 * an authority-checkpoint advance / transition receipt stamp by
 * the freeze leg, and the early audit row when auditBeforeMutate.
 * This bounds the caller-supplied revalidate/effectCheck closures
 * and any trigger firing on the intent/early-audit inserts, which
 * the profile diff (starting at the pre-mutate snapshot) cannot see.
 */
function verifyInterimWriteSet(
  before: WriteSetSnapshot,
  after: WriteSetSnapshot,
  diff: WriteSetDiff,
  inventoryId: string,
  operationId: string,
  auditBeforeMutate: boolean,
  expectedIntent: { actor: string; action: string; target: string; payloadJson: string },
  mode: "execute" | "recover" = "execute",
): void {
  const refuse = (detail: string): never => {
    throw new Error(`MUTATION_REFUSED: effect_forbidden — ${inventoryId}: interim re-verification: ${detail}`);
  };
  const schemaDetail = schemaDiffDetail(before, after);
  if (schemaDetail) refuse(schemaDetail);
  for (const [table, d] of diff) {
    if (table === "operation_intents") {
      // §27 FIX-2 (F-R123-2/Q04): value-level exactness. The intent
      // row must carry EXACTLY the service's actor/action/target/
      // payload — a revalidate rewriting attribution to
      // actor='owner', action='kill_switch_released' is refused.
      const exactIntent = (row: Record<string, unknown>): boolean =>
        row.operation_id === operationId &&
        row.actor === expectedIntent.actor &&
        row.action === expectedIntent.action &&
        row.target === expectedIntent.target &&
        row.payload_json === expectedIntent.payloadJson;
      if (mode === "recover") {
        const ok = d.inserted.length === 0 && d.deleted.length === 0 && d.updated.length === 1 &&
          d.updated[0]!.before.operation_id === operationId &&
          d.updated[0]!.before.state === "pending" && d.updated[0]!.after.state === "committed" &&
          d.updated[0]!.changed.every((c) => ["state", "updated_at"].includes(c));
        if (!ok) refuse(`operation_intents recovery transition is not exactly pending->committed (+${d.inserted.length}/-${d.deleted.length}/~${d.updated.length})`);
        continue;
      }
      const insertShape = d.inserted.length === 1 && d.deleted.length === 0 && d.updated.length === 0 &&
        exactIntent(d.inserted[0]!.row) && d.inserted[0]!.row.state === "pending" &&
        d.inserted[0]!.row.result_json == null && d.inserted[0]!.row.authority_receipt_json == null &&
        d.inserted[0]!.row.audit_event_id === operationId;
      const rebindShape = d.inserted.length === 0 && d.deleted.length === 0 && d.updated.length === 1 &&
        exactIntent(d.updated[0]!.after) && d.updated[0]!.after.state === "pending" &&
        d.updated[0]!.changed.every((c) => ["state", "actor", "action", "target", "payload_json", "updated_at"].includes(c));
      if (!insertShape && !rebindShape) {
        refuse(`operation_intents changed outside the exact service intent shape (+${d.inserted.length}/-${d.deleted.length}/~${d.updated.length}) — actor/action/target/payload must equal the service values`);
      }
      continue;
    }
    if (table === "authority_checkpoint") {
      // §27 FIX-2 (F-R123-2/Q03): the ONLY legitimate interim
      // checkpoint write is adoption by the in-transaction
      // authority leg: INSERT of a checkpoint for a scope with no
      // prior checkpoint, naming that scope's LATEST transition in
      // the before snapshot, whose stored receipt carries exactly
      // the checkpoint's authoritySeq. Updates, deletes, a seq
      // ahead of any receipt, or a non-latest transition refuse.
      if (d.deleted.length > 0 || d.updated.length > 0) {
        refuse("authority_checkpoint updated/deleted before mutate — only verified adoption inserts are service writes");
      }
      const beforeCkptScopes = new Set<string>();
      for (const json of (before.tables.get("authority_checkpoint") ?? new Map()).values()) {
        beforeCkptScopes.add(String((JSON.parse(json) as Record<string, unknown>).scope));
      }
      const transitions = [...(before.tables.get("freeze_transitions") ?? new Map()).values()]
        .map((json) => JSON.parse(json) as Record<string, unknown>);
      for (const ins of d.inserted) {
        const scope = String(ins.row.scope);
        if (beforeCkptScopes.has(scope)) {
          refuse(`authority_checkpoint for ${scope} inserted over an existing checkpoint before mutate`);
        }
        const scoped = transitions.filter((t) => t.scope === scope);
        const latest = scoped.sort((a, b) => Number(a.id) - Number(b.id))[scoped.length - 1];
        if (!latest || latest.transition_id !== ins.row.last_transition_id) {
          refuse(`authority_checkpoint adoption for ${scope} does not name the latest verified transition`);
        }
        let receiptSeq: unknown = null;
        try {
          receiptSeq = (JSON.parse(String(latest!.authority_receipt)) as { authoritySeq?: unknown }).authoritySeq;
        } catch { /* unparseable receipt: not adoptable */ }
        if (receiptSeq !== ins.row.last_authority_seq) {
          refuse(`authority_checkpoint seq=${String(ins.row.last_authority_seq)} does not equal the latest transition's receipt seq=${String(receiptSeq)} — forged checkpoint refused`);
        }
      }
      continue;
    }
    if (table === "freeze_transitions") {
      // No service code stamps authority_receipt inside the
      // mutation transaction (receipt storage/reconcile run
      // outside it) — ANY interim freeze_transitions change is a
      // closure forgery (Q03 receipt stamp).
      refuse(`freeze_transitions changed before mutate (+${d.inserted.length}/-${d.deleted.length}/~${d.updated.length}) — receipt stamping inside a mutation closure is refused`);
    }
    if (table === "audit_events") {
      if (!auditBeforeMutate) refuse("audit_events written before mutate without auditBeforeMutate");
      if (d.inserted.length !== 1 || d.deleted.length > 0 || d.updated.length > 0 ||
          d.inserted[0]!.row.event_id !== operationId ||
          d.inserted[0]!.row.actor !== expectedIntent.actor ||
          d.inserted[0]!.row.action !== expectedIntent.action) {
        refuse("early audit row is not exactly the service row for this operation");
      }
      continue;
    }
    refuse(`write to ${table} (+${d.inserted.length}/-${d.deleted.length}/~${d.updated.length}) before mutate — revalidate/effectCheck/freeze-leg writes outside the service shapes are refused`);
  }
  if (auditBeforeMutate && !diff.has("audit_events")) {
    refuse("auditBeforeMutate audit row missing at interim re-verification");
  }
  const seqDetail = sequenceDiffDetail(before, after, diff);
  if (seqDetail) refuse(seqDetail);
}

/**
 * Connection-state cleanup after a refused/failed mutation:
 * rollback undoes main-schema DDL and row writes, but NOT
 * connection-scoped state a mutate may have moved — writable_schema
 * / ignore_check_constraints pragmas, temp objects, attached
 * databases. Reset/remove anything beyond the pre-mutation
 * baseline so a refused attack cannot leave the connection armed.
 * Best-effort: the refusal stands regardless.
 */
async function cleanupConnectionState(
  client: RawClient,
  baseline: { tempObjects: Set<string>; databases: Set<string> } | null,
): Promise<void> {
  try { await client.execute("PRAGMA writable_schema = OFF"); } catch { /* best effort */ }
  try { await client.execute("PRAGMA ignore_check_constraints = OFF"); } catch { /* best effort */ }
  try {
    const dbs = ((await client.execute("PRAGMA database_list")).rows as Record<string, unknown>[])
      .map((r) => String(r.name));
    for (const db of dbs) {
      if (db === "main" || db === "temp") continue;
      if (baseline && baseline.databases.has(db)) continue;
      try { await client.execute(`DETACH DATABASE ${quoteIdent(db)}`); } catch { /* best effort */ }
    }
  } catch { /* best effort */ }
  try {
    const temps = (await client.execute(
      "SELECT type, name FROM sqlite_temp_master WHERE type IN ('trigger','view','table','index')",
    )).rows as Record<string, unknown>[];
    // Triggers/views first, then tables/indexes (dropping a table
    // drops its indexes/triggers with it).
    const order = ["trigger", "view", "index", "table"];
    temps.sort((a, b) => order.indexOf(String(a.type)) - order.indexOf(String(b.type)));
    for (const t of temps) {
      const key = `${String(t.type)}:${String(t.name)}`;
      if (baseline && baseline.tempObjects.has(key)) continue;
      try {
        await client.execute(`DROP ${String(t.type).toUpperCase()} IF EXISTS temp.${quoteIdent(String(t.name))}`);
      } catch { /* best effort */ }
    }
  } catch { /* best effort */ }
}

export interface MutationInput {
  operationId?: string;
  actor: string;
  /**
   * §27 (R26-3 / R24-4) — SIGNED caller proof for the service
   * boundary. The ONLY accepted shapes are the HMAC-signed
   * envelopes minted by callerProof.ts:
   * - `{ proof }`: minted by `auth.callerProof(ctx)` from the
   *   platform-asserted viewer (owner_human / owner_agent /
   *   schedule / peer). A plain `{ viewer }` object is NOT a proof:
   *   it has no signature and verifies as unauthenticated.
   * - `{ bridgeProof }`: minted ONLY by
   *   `bridgeAuth.bridgeDeviceProof()` after the signed bridge
   *   envelope was verified. A bare `{ bridgeDevice:
   *   { connectionId } }` is NOT a proof and is refused.
   * REQUIRED for EVERY mutation class, including protective (§27
   * R24-4: the caller-less entry is closed — protective work runs
   * inside an already-authorised invocation and inherits that
   * invocation's minted proof; a call with no verified proof is
   * refused before any freeze/effect check). A free-text `actor`
   * label is attribution only, never authority.
   * Owner-agent delegation (D-02 ANSWERED 2026-12-13): delegation
   * is DISALLOWED ENTIRELY (revisit only with a concrete use case
   * and a new owner decision). An owner_agent proof NEVER
   * authorises owner-only inventory ids — the gates in
   * executeMutationOnce refuse the delegate unconditionally with
   * the policy reason, and a proof carrying a delegation does not
   * verify at all (callerProof.ts).
   */
  caller?: CallerProofInput;
  /**
   * §25 R24-4 — kill-switch confirmation, enforced at the service
   * layer (not only in the handler). Required for inventoryId
   * kill_switch_release: confirmed must be literally true,
   * expectedCurrent must be a boolean (the state the confirmation
   * dialog showed), reason >= 10 chars. The handler still owns the
   * stale-state decision (decideKillSwitchTransition); the service
   * owns the existence of a confirmation.
   */
  confirmation?: { confirmed: boolean; expectedCurrent: boolean; reason: string };
  action: string;
  entity: string;
  entityId: number | null;
  /**
   * §24: the entity id is only known AFTER the insert for some
   * mutations (a new position / agent / trial id is allocated by the
   * insert inside mutate). When set, the service calls this AFTER
   * mutate returns and BEFORE the audit row is written, and the
   * returned id is the audit row's entityId — so the audit row keys
   * to the row it describes exactly as the old post-insert
   * writeAuditEvent calls did. Without it the audit row carries the
   * static entityId above (null for inserts). This matters: the
   * integrity verifier keys position_opened events by
   * `positions:<id>` — a null entityId there is a critical
   * position-opened-event-missing discrepancy that blocks entries.
   * The callback must be synchronous and read only a closure value
   * the mutate step already set; it runs inside the transaction.
   */
  resolveEntityId?: () => number | null;
  /**
   * §24: like resolveEntityId, for the after-state JSON — some
   * afterJson payloads can only be completed once the insert inside
   * mutate has run (e.g. the new position id). When set, the service
   * calls this AFTER mutate and uses its return as the audit row's
   * afterJson instead of the static afterJson above. Callers that
   * do not set it keep the static value.
   */
  resolveAfterJson?: () => string;
  beforeJson: string;
  afterJson: string;
  mutationClass: MutationClass;
  /** Re-validation inside the transaction; throw to refuse (durable rejection). */
  revalidate?: (tx: TxClient) => Promise<void>;
  /** §23 (REQUIRED): which book this mutation touches. 'global' is
   *  reserved for mutations that touch both servers; passing it
   *  requires the global freeze row to be clear AND both server rows.
   *  Required (a compile-time break) so a future caller cannot forget
   *  it and silently run un-frozen. */
  freezeScope: FreezeScope;
  /** §23 (REQUIRED): MUTATION_INVENTORY id (e.g. "kill_switch_release").
   *  An unclassified mutation cannot run through the service at all. */
  inventoryId: string;
  /** The conditional mutation. Must be conditional SQL (guarded UPDATE/INSERT). */
  mutate: (tx: TxClient) => Promise<void>;
  /**
   * §25: when true, the service audit row is inserted BEFORE `mutate`
   * instead of after it, in the same transaction. Required by
   * `setExecutionPermission`: migration 0024's `perm_g_ins` /
   * `perm_g_upd` triggers verify the permission write against the
   * LATEST `execution_permission_set` audit event, so that event must
   * already exist when the permission row changes. `resolveEntityId` /
   * `resolveAfterJson` are evaluated before `mutate` in this branch,
   * so they must not depend on values the mutation creates. A
   * rollback removes the audit row with the effect — strictly better
   * than the old audit-first + compensating-event pair.
   */
  auditBeforeMutate?: boolean;
  /** True when the mutation's effect is already present (crash recovery). */
  effectCheck?: (tx: TxClient) => Promise<boolean>;
  /** Optional authority submission after commit (at-least-once). */
  authority?: AuthorityClient | null;
}

export interface TxClient {
  execute(
    sql: string | { sql: string; args?: unknown[] },
    args?: unknown[],
  ): Promise<{ rows: Record<string, unknown>[]; rowsAffected: number }>;
}

/* In-process single-writer guard (promise-chain mutex), mirroring
 * withAuditWriteLock in execution.ts. Load-bearing on local libsql.
 *
 * §28 P09C (shared-connection model): executeMutation serialises
 * in-process through this lock, so concurrent executeMutation calls
 * on one shared client never interleave transactions. What the lock
 * cannot cover is a DIRECT write on the same client outside
 * executeMutation (another handler's drizzle insert while a mutation
 * transaction is open): that write joins the open transaction,
 * trips write-set verification, and rolls back with the refused
 * mutation (reproduced in tests/section28-perf.test.ts). Whether
 * the Hatch runtime shares one client across concurrent invocations
 * or mints one per invocation is NOT verifiable from this repo (the
 * SDK dist never creates the client; the host does) — so the code
 * must be safe under both: per-invocation clients serialise via
 * BEGIN IMMEDIATE + busy_timeout; a shared client requires every
 * writer to go through executeMutation or this lock. Direct writers
 * that cannot route through executeMutation MUST wrap their write
 * in withMutationConnectionLock. The queue is unbounded FIFO; hold
 * time per mutation is now O(changes), not O(DB) (§28 capture). */
let mutationLock: Promise<void> = Promise.resolve();
async function withMutationLock<T>(fn: () => Promise<T>): Promise<T> {
  let release!: () => void;
  const willLock = new Promise<void>((resolve) => {
    release = resolve;
  });
  const prev = mutationLock;
  mutationLock = prev.then(() => willLock);
  await prev;
  try {
    return await fn();
  } finally {
    release();
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** §28 P09C: serialise a direct write on a client shared with
 *  executeMutation. NOT reentrant: never call executeMutation (or
 *  executeRiskChange) inside fn — it takes the same lock. */
export function withMutationConnectionLock<T>(fn: () => Promise<T>): Promise<T> {
  return withMutationLock(fn);
}

export async function executeMutation(
  client: RawClient,
  input: MutationInput,
): Promise<MutationResult> {
  return withMutationLock(() => executeMutationLocked(client, input));
}

/** executeMutation body; caller must hold the mutation lock.
 *  §28 P09C: the post-commit sighting flush and anchor advance run
 *  INSIDE the lock span — they write on the same client, and outside
 *  the lock a concurrent mutation's transaction could absorb them. */
async function executeMutationLocked(
  client: RawClient,
  input: MutationInput,
): Promise<MutationResult> {
  const operationId = input.operationId ?? randomUUID();
  const result = await executeMutationOnce(client, { ...input, operationId });
  // §27 R25-7: the transaction has settled (commit or rollback), so
  // flush the authority-config sightings the in-transaction leg
  // enqueued — including sightings from a REFUSED mutation, whose
  // rollback would otherwise erase the key-change audit trail.
  // Best-effort: never fails the mutation.
  await flushPendingAuthorityConfigSightings(client);
  // §24 (L-S19-1 CLOSED): advance the audit anchor to the audit row
  // this mutation just committed. The guarded write path
  // (`writeAuditEvent`) advances the anchor in the same call that
  // commits its row (§14 T1) — a service-written row that never
  // advances leaves the anchor behind, and once the gap exceeds one
  // foreign event the entry integrity gate refuses new entries with
  // `audit-anchor-gap` (reproduced by §15-T4 GT-05 after the
  // executeEntry migration: three back-to-back entries, anchor stuck
  // at the re-anchor head). The advance runs HERE, outside the retry
  // loop in `executeMutationOnce`: an advance refusal is fail-closed
  // and must propagate (the mutation stays committed, the caller
  // reports the failure — exactly like `writeAuditEvent`), never be
  // swallowed by a retry whose dedupe would return replayed-ok. A
  // replayed result carries no auditSeq — its original commit already
  // advanced (or its advance already reported) — so nothing to do.
  // The advance is a no-op unless a persistent store is armed.
  if (result.ok && result.auditSeq != null) {
    await advanceAuditAnchorRaw(client, result.auditSeq);
  }
  return result;
}

/**
 * Guarded transaction handle handed to caller-supplied closures
 * (mutate / revalidate / effectCheck). Transaction-control and
 * connection-state statements are refused BEFORE they execute:
 * a COMMIT inside mutate would otherwise commit a non-conforming
 * effect (e.g. DROP TRIGGER) before write-set verification, and
 * rollback could not undo it (RTFIX-ECOMMIT). ATTACH/DETACH/PRAGMA
 * are likewise connection state, never a documented mutation
 * effect (the schema/pragma snapshot remains as the second layer
 * for anything this lexical guard cannot see). A closure that
 * captured the raw client instead of using the handed tx is a
 * direct-DB-writer, outside the service boundary by construction.
 */
function guardedTx(tx: TxClient, label: string, tracker?: PhaseTracker): TxClient {
  const FORBIDDEN = new Set([
    "commit", "end", "begin", "rollback", "savepoint", "release",
    "vacuum", "attach", "detach", "pragma", "analyze", "reindex",
    // §28: DDL and REPLACE were already refused by the §27 schema /
    // profile diffs; refusing them lexically keeps the capture
    // tracker sound (a dropped capture trigger must never be
    // reachable from a closure; conflict-deletes are now captured
    // regardless — see header). Honest closures never execute DDL
    // or REPLACE — migrations/startup run outside executeMutation
    // and are unaffected.
    "create", "drop", "alter", "replace",
  ]);
  // §28 fix-round (RT-D02/F-R123-3): tokenise, don't regex. The old
  // `/\bor\s+replace\b/` required whitespace, so comment-split
  // OR REPLACE — whitespace to SQLite — evaded the
  // refusal and the conflict-delete leg evaded capture. A real
  // tokeniser makes every comment/whitespace variant the same
  // token stream, and string literals single tokens, so honest
  // message text containing "or replace" / "commit" / "s28cap_"
  // cannot false-trip (tested both directions). Token kinds:
  // word (keyword/identifier), ident (quoted identifier, content
  // kept), literal (string/blob, content dropped), punct.
  type Tok = { kind: "word" | "ident" | "literal" | "punct"; text: string };
  const tokenise = (sql: string): Tok[] => {
    const toks: Tok[] = [];
    let i = 0;
    const n = sql.length;
    while (i < n) {
      const ch = sql[i]!;
      if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f" || ch === "\v") { i++; continue; }
      if (ch === "-" && sql[i + 1] === "-") {
        while (i < n && sql[i] !== "\n") i++;
        continue;
      }
      if (ch === "/" && sql[i + 1] === "*") {
        const end = sql.indexOf("*/", i + 2);
        i = end === -1 ? n : end + 2;
        continue;
      }
      if (ch === "'" || ((ch === "x" || ch === "X") && sql[i + 1] === "'")) {
        // String literal ('' escapes) or blob literal X'..'.
        i += ch === "'" ? 1 : 2;
        while (i < n) {
          if (sql[i] === "'" && sql[i + 1] === "'") { i += 2; continue; }
          if (sql[i] === "'") { i++; break; }
          i++;
        }
        toks.push({ kind: "literal", text: "" });
        continue;
      }
      if (ch === '"' || ch === "`" || ch === "[") {
        const close = ch === "[" ? "]" : ch;
        let j = i + 1;
        let text = "";
        while (j < n) {
          if (sql[j] === close) {
            if (close !== "]" && sql[j + 1] === close) { text += close; j += 2; continue; }
            j++;
            break;
          }
          text += sql[j];
          j++;
        }
        toks.push({ kind: "ident", text: text.toLowerCase() });
        i = j;
        continue;
      }
      if (/[A-Za-z_\u0080-\uffff]/.test(ch)) {
        let j = i + 1;
        while (j < n && /[A-Za-z0-9_$\u0080-\uffff]/.test(sql[j]!)) j++;
        toks.push({ kind: "word", text: sql.slice(i, j).toLowerCase() });
        i = j;
        continue;
      }
      toks.push({ kind: "punct", text: ch });
      i++;
    }
    return toks;
  };
  const check = (sql: unknown): void => {
    if (typeof sql !== "string") return; // profile bounds non-SQL shapes
    const toks = tokenise(sql);
    const refuse = (what: string): never => {
      throw new Error(
        `MUTATION_REFUSED: effect_forbidden — ${label} may not execute ${what} (transaction/connection control or capture escape inside a mutation closure would escape write-set verification)`,
      );
    };
    // First keyword of every statement segment (empty statements
    // and comments are already tokenised away, so `; COMMIT`,
    // `/*c*/;COMMIT`, `;;\nCOMMIT` all classify as COMMIT — the
    // §27 FIX-2 R8-1 shapes). Defence in depth if the driver ever
    // executes multi-statement strings; libsql 0.14 executes only
    // the first statement (verified).
    let atStatementStart = true;
    for (let k = 0; k < toks.length; k++) {
      const tok = toks[k]!;
      if (tok.kind === "punct" && tok.text === ";") { atStatementStart = true; continue; }
      if (atStatementStart && tok.kind === "word" && FORBIDDEN.has(tok.text)) {
        refuse(tok.text.toUpperCase());
      }
      atStatementStart = false;
      // OR REPLACE / OR ROLLBACK as consecutive word tokens, in any
      // comment/whitespace spelling. `replace(` is the scalar
      // function (honest: `WHERE a=1 OR replace(b,'x','y')='z'`),
      // never the conflict clause, so a following '(' exempts it.
      // OR ROLLBACK rolls back the whole service transaction on
      // conflict; a closure catching that error could then write
      // in autocommit before assertStillInTransaction runs.
      if (tok.kind === "word" && tok.text === "or") {
        const next = toks[k + 1];
        if (next?.kind === "word" && next.text === "rollback") refuse("OR ROLLBACK");
        if (next?.kind === "word" && next.text === "replace") {
          const after = toks[k + 2];
          if (!(after?.kind === "punct" && after.text === "(")) refuse("OR REPLACE");
        }
      }
      // Temp-schema discovery / capture-log access, as bare or
      // quoted identifiers. String literals are literal tokens and
      // never match.
      if ((tok.kind === "word" || tok.kind === "ident") &&
          (tok.text === "sqlite_temp_master" || tok.text === "sqlite_temp_schema" ||
           tok.text.startsWith("s28cap_"))) {
        refuse("temp-schema / capture-log access");
      }
      // temp.<object> is the capture objects' schema; honest
      // closures have no temp objects to touch.
      if ((tok.kind === "word" || tok.kind === "ident") && tok.text === "temp") {
        const next = toks[k + 1];
        if (next?.kind === "punct" && next.text === ".") refuse("temp-schema access");
      }
    }
  };
  return {
    execute: async (sql, args) => {
      check(typeof sql === "string" ? sql : sql.sql);
      // RT-D05/D06: measure before the statement so a caught error
      // absorbs exactly its own unexplained total_changes delta.
      const mark = tracker ? await tracker.guardedStatementMark(tx) : null;
      try {
        return await tx.execute(sql as never, args as never);
      } catch (err) {
        if (tracker) await tracker.guardedStatementError(tx, mark);
        throw err;
      }
    },
  };
}

/** §27 FIX-2 non-lexical defence: after every caller closure
 * (effectCheck / revalidate / mutate) verify the connection is
 * still inside the service's transaction. BEGIN IMMEDIATE inside a
 * transaction errors ("cannot start a transaction within a
 * transaction"); if it SUCCEEDS, a closure committed/rolled back
 * the service transaction (e.g. via a captured raw client) — roll
 * the probe transaction back and refuse. This is detection, not
 * prevention, for the captured-client shape (outside the service
 * boundary by construction); the lexical guard above is the
 * prevention for the handed-tx path. */
async function assertStillInTransaction(tx: TxClient, label: string, inventoryId: string): Promise<void> {
  try {
    await tx.execute("BEGIN IMMEDIATE");
  } catch (err) {
    if (err instanceof Error && /within a transaction/i.test(err.message)) return;
    throw err;
  }
  try { await tx.execute("ROLLBACK"); } catch { /* probe tx already gone */ }
  throw new Error(
    `MUTATION_REFUSED: effect_forbidden — ${inventoryId}: ${label} left the service transaction (a COMMIT/ROLLBACK inside the closure committed state before verification)`,
  );
}

async function executeMutationOnce(
  client: RawClient,
  input: MutationInput & { operationId: string },
): Promise<MutationResult> {
  const { operationId } = input;
  const now = Date.now();
  for (let attempt = 0; attempt < 3; attempt++) {
    let began = false;
    let connectionBaseline: { tempObjects: Set<string>; databases: Set<string> } | null = null;
    // §28 P09D: once a caller closure has run, a non-refusal error
    // must NOT retry — the closure may have external side effects
    // the rollback cannot undo, and re-running it 3x (the §27
    // behaviour) repeats them. Retry is only for pre-closure
    // contention (BEGIN/intent/freeze-leg busy); after a closure,
    // the caller retries with the same operationId and dedupe /
    // pending-intent recovery decides exactly-once.
    let closureInvoked = false;
    let tracker: PhaseTracker | null = null;
    try {
      await client.execute("PRAGMA busy_timeout = 5000");
      // R27-1: a previous refused attack (or any earlier writer on
      // this connection) must not leave schema/CHECK enforcement
      // disabled for this mutation.
      await client.execute("PRAGMA writable_schema = OFF");
      await client.execute("PRAGMA ignore_check_constraints = OFF");
      // §28: install the O(changes) capture tracker before BEGIN
      // (snapshot fallback for exotic schemas). Disposed after the
      // transaction settles, on every path below. RT-D09: a planted
      // foreign trigger refuses non-protective mutations; protective
      // work drops it first so it can never fire (E18B semantics).
      const started = await startPhaseTracker(client, {
        foreignTriggerPolicy: input.mutationClass === "protective" ? "drop" : "refuse",
      });
      tracker = started.tracker;
      connectionBaseline = started.baseline;
      await client.execute("BEGIN IMMEDIATE");
      began = true;
      const tx: TxClient = client;
      // R27-1: interim boundary BEFORE the intent insert, freeze
      // leg, caller revalidate/effectCheck and any early audit row,
      // so writes/triggers in that window are verified too
      // (verifyInterimWriteSet below). Fail closed on read error.
      let interimBefore: WriteSetSnapshot;
      try {
        interimBefore = (await tracker.boundary(tx)).state;
      } catch (err) {
        if (err instanceof Error && err.message.startsWith("MUTATION_REFUSED:")) throw err;
        throw new Error(
          `MUTATION_REFUSED: effect_unverifiable — ${input.inventoryId}: state could not be snapshotted at transaction start: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      // Schema moved between capture install and BEGIN (concurrent
      // migration on another connection): capture triggers may not
      // cover the new shape. No closure has run — roll back and
      // retry the attempt; on the last attempt refuse fail-closed.
      if (started.captureTables !== null) {
        const digestNow = sha256Hex([...interimBefore.schema.entries()].sort().map(([k, v]) => `${k}=${v}`).join("\n"));
        if (digestNow !== started.schemaDigest) {
          throw new Error("S28_SCHEMA_CHANGED_DURING_INSTALL");
        }
      }
      // --- Dedupe / recovery on the stable operation id. ---
      // §25 F-R2-1: an operationId is bound to the complete operation
      // identity (action + target + inventoryId). A replay is only
      // valid for the SAME operation: the same id with a different
      // action/target/inventoryId is a CONFLICT, not a replay —
      // returning the stored result would let a release "succeed" by
      // replaying an engage, or a risk raise replay a kill-switch
      // engage. The conflict returns ok:false without writing: the
      // original intent stands, and the conflicting attempt leaves no
      // new row. Legacy intents whose payload carries no inventoryId
      // (pre-§25 rows) skip only that leg; action/target are always
      // recorded, so they always bind.
      const existing = (
        await tx.execute({
          sql: "SELECT state, action, target, payload_json, result_json FROM operation_intents WHERE operation_id = ?",
          args: [operationId],
        })
      ).rows[0] as { state: string; action: string | null; target: string | null; payload_json: string | null; result_json: string | null } | undefined;
      const expectedTarget = `${input.entity}:${input.entityId ?? ""}`;
      const expectedIntent = {
        actor: input.actor, action: input.action, target: expectedTarget,
        payloadJson: JSON.stringify({ before: input.beforeJson, after: input.afterJson, inventoryId: input.inventoryId }),
      };
      const bindingConflict = ((): string | null => {
        if (!existing) return null;
        if (existing.action != null && existing.action !== input.action) {
          return `operation_id_conflict: operationId ${operationId} was already used for a different action (${existing.action}); an operationId identifies exactly one operation — generate a fresh operationId`;
        }
        if (existing.target != null && existing.target !== expectedTarget) {
          return `operation_id_conflict: operationId ${operationId} was already used for a different target (${existing.target}); an operationId identifies exactly one operation — generate a fresh operationId`;
        }
        if (existing.payload_json) {
          try {
            const storedPayload = JSON.parse(existing.payload_json as string) as { inventoryId?: unknown };
            if (typeof storedPayload.inventoryId === "string" && storedPayload.inventoryId !== input.inventoryId) {
              return `operation_id_conflict: operationId ${operationId} was already used for a different mutation (${storedPayload.inventoryId}); an operationId identifies exactly one operation — generate a fresh operationId`;
            }
          } catch {
            /* unparseable legacy payload: action/target already bound it */
          }
        }
        return null;
      })();
      // §27 FIX-2 (F-R123-4): inventory classification, canonical
      // scope binding and caller authorization run BEFORE any
      // dedupe return or pending-intent recovery. A committed
      // replay is a success oracle and a pending recovery is a
      // commit decision — both require a verified caller proof
      // authorised for this inventory id. No-proof replay/recovery
      // is refused; honest replay stays idempotent.
      // §26: classification runs BEFORE caller verification, so an
      // unclassified id (or a right-id/wrong-class call) is refused
      // as inventory_unknown / inventory_class_mismatch regardless
      // of caller — the §24 D-1 reason is preserved, and a caller
      // check never has to reason about an id that does not exist.
      // --- §24 (D-1): the inventory id must exist and its class must
      // match the caller's mutationClass. An unclassified id (or an id
      // run under the wrong class) is refused here, in-transaction,
      // as a durable MUTATION_REFUSED rejection — it can no longer
      // pass through the service with a plausible-looking id.
      const knownClass = KNOWN_INVENTORY_CLASSES[input.inventoryId];
      if (!knownClass) {
        throw new Error(`MUTATION_REFUSED: inventory_unknown: ${input.inventoryId} — no MUTATION_INVENTORY entry; refusing to run an unclassified mutation`);
      }
      if (knownClass !== input.mutationClass) {
        throw new Error(`MUTATION_REFUSED: inventory_class_mismatch: ${input.inventoryId} is classified ${knownClass}, not ${input.mutationClass} — refusing to run it under the wrong gate`);
      }
      // §27 FIX-2 (F-R123-1): canonical scope derived from the
      // inventory id; a caller-declared mismatched scope for a
      // single-book/global id is refused before any effect.
      // Either-book ids accept any declaration here — the
      // write-set scope binding refuses cross-book diffs.
      const canonicalScope = CANONICAL_FREEZE_SCOPE[input.inventoryId];
      if (!canonicalScope) {
        throw new Error(`MUTATION_REFUSED: inventory_unknown: ${input.inventoryId} — no canonical freeze scope; refusing`);
      }
      if (canonicalScope !== "either" && input.freezeScope !== canonicalScope) {
        throw new Error(`MUTATION_REFUSED: freeze_scope_mismatch — ${input.inventoryId} is a ${canonicalScope}-scope mutation, declared freezeScope=${input.freezeScope}; the scope is derived from the inventory id, not caller-declared`);
      }
      // --- §27 (R26-3 / R24-4): caller verification inside the
      // service boundary, for EVERY mutation class, protective
      // included (replays above return the stored result without
      // re-deciding, and are already bound to their original
      // operation by the F-R2-1 check). The proof is HMAC-verified
      // in-transaction, before any freeze/effect check and before
      // mutate runs — a refusal rolls the intent back with it
      // (durable rejection below). The service classifies the
      // caller from the SIGNED envelope only; a free-text actor
      // label is attribution only, never authority. A fabricated
      // plain object, a tampered signature, an expired proof, or
      // no proof at all all verify as `unauthenticated` and are
      // refused here: omitting identity gains no power, and
      // presenting a forged identity gains none either.
      // The protective-class owner-or-schedule restriction (§27
      // R26-2, W1) is enforced in the else branch below, on top
      // of this verification.
      // §28 bearer binding: verify AND consume the proof for this
      // (inventoryId, operationId, client) at this in-transaction
      // point. A bound proof for another inventory id / database, an
      // expired proof, or a proof already consumed for a different
      // operation verifies as unauthenticated here; re-presentation
      // for the same operation (pre-closure retry, dedupe replay,
      // caller retry after a propagated closure error — P09D) is
      // the only allowed reuse. A binding mismatch does not burn it.
      const verifiedCaller = consumeCallerProof(input.caller, {
        inventoryId: input.inventoryId, operationId, client,
      });
      const serviceCallerClass = verifiedCaller.cls;
      if (serviceCallerClass === "unauthenticated") {
        throw new Error(
          `MUTATION_REFUSED: caller_unverified — ${input.inventoryId} requires a verified signed caller proof at the service boundary (HMAC envelope minted by auth.callerProof / bridgeAuth.bridgeDeviceProof); no proof, a bare viewer/device object, a tampered signature, or an expired proof is refused`,
        );
      }
      if (input.mutationClass !== "protective") {
        const isOwner = serviceCallerClass === "owner_human" || serviceCallerClass === "owner_agent";
        if (input.mutationClass === "risk_increasing" && OWNER_ONLY_INVENTORY_IDS.has(input.inventoryId)) {
          // D-02 ANSWERED (owner decision 2026-12-13): delegation
          // is DISALLOWED ENTIRELY. The owner_agent delegate is
          // refused for owner-only ids unconditionally — no signed
          // delegation can be minted (callerProof policy refusal),
          // a proof carrying one does not verify, and no scope is
          // ever surfaced. Owner-human direct action only.
          if (serviceCallerClass === "owner_agent") {
            throw new Error(
              `MUTATION_REFUSED: caller_unverified — ${input.inventoryId} refuses the owner_agent delegate: ${DELEGATION_POLICY_REFUSAL}`,
            );
          } else if (!isOwner) {
            throw new Error(
              `MUTATION_REFUSED: caller_unverified — ${input.inventoryId} requires owner authority at the service boundary (caller class ${serviceCallerClass}); a free-text actor label carries no authority`,
            );
          }
        } else if (input.mutationClass === "risk_increasing") {
          // Non-owner risk_increasing ids (§26 R25-2): a caller is
          // REQUIRED, and the class decides which ids it may use.
          // - owner: any non-owner id (manual entries are owner actions).
          // - schedule: ONLY the tick-path ids (auth.ts §5: the
          //   scheduled worker may invoke tick actions and their
          //   reads — it must NEVER change risk, so manual_entry and
          //   every other id refuse it; the tick-path ids' risk
          //   effects are confined by the effect check below, which
          //   refuses any risk change through them for every caller
          //   class including schedule).
          // - bridge_device: ONLY bridge_poll_orders (the MT5 EA
          //   handover) and bridge_report_execution (the fill
          //   report, §27 F-3), attested by bridgeAuth after the
          //   signed-envelope check.
          // - peer / absent (unauthenticated): refused for every id.
          //   An absent caller is never more powerful than a peer:
          //   both are refused, so omitting identity gains nothing.
          if (serviceCallerClass === "schedule") {
            if (!TICK_PATH_INVENTORY_IDS.has(input.inventoryId)) {
              throw new Error(
                `MUTATION_REFUSED: caller_unverified — ${input.inventoryId} refuses the scheduled worker (auth.ts §5: schedule may only run tick-path mutations, never change risk)`,
              );
            }
          } else if (serviceCallerClass === "bridge_device") {
            if (input.inventoryId !== "bridge_poll_orders" && input.inventoryId !== "bridge_report_execution") {
              throw new Error(
                `MUTATION_REFUSED: caller_unverified — bridge_device may only perform bridge_poll_orders and bridge_report_execution, not ${input.inventoryId}`,
              );
            }
          } else if (!isOwner) {
            throw new Error(
              `MUTATION_REFUSED: caller_unverified — ${input.inventoryId} requires an authenticated caller (owner, schedule on a tick path, or bridge_device for bridge_poll_orders); caller class ${serviceCallerClass} is refused — omitting identity gains no power`,
            );
          }
        } else {
          // administrative: owner or schedule (tick-path internal
          // work); peer and absent callers refused. The one
          // bridge_device administrative id is bridge_sync_snapshot
          // (the EA snapshot write, §27 FIX-2 R67-3).
          if (serviceCallerClass === "bridge_device" && input.inventoryId !== "bridge_sync_snapshot") {
            throw new Error(
              `MUTATION_REFUSED: caller_unverified — bridge_device may only perform bridge_poll_orders, bridge_report_execution and bridge_sync_snapshot, not ${input.inventoryId}`,
            );
          }
          if (!isOwner && serviceCallerClass !== "schedule" && serviceCallerClass !== "bridge_device") {
            throw new Error(
              `MUTATION_REFUSED: caller_unverified — administrative mutation ${input.inventoryId} requires owner or schedule authority (caller class ${serviceCallerClass})`,
            );
          }
        }
        // Kill-switch confirmation, enforced at the service layer:
        // a release with no confirmation (or a malformed one) is
        // refused here even when the handler layer is skipped.
        if (input.inventoryId === "kill_switch_release") {
          const c = input.confirmation;
          if (!c || c.confirmed !== true || typeof c.expectedCurrent !== "boolean" || typeof c.reason !== "string" || c.reason.trim().length < KILL_SWITCH_REASON_MIN) {
            throw new Error(
              `MUTATION_REFUSED: confirmation_required — kill_switch_release requires an explicit confirmation (confirmed=true, expectedCurrent boolean, reason >= ${KILL_SWITCH_REASON_MIN} chars) at the service boundary`,
            );
          }
        }
      } else {
        // §27 R26-2: protective mutations require a verified caller.
        // Owner (human/agent) or the scheduled worker; peer,
        // bridge_device and absent callers are refused. The old "no
        // caller requirement" let an unauthenticated direct call
        // close positions, pause agents and forge freeze rows under
        // a protective label (B01–B16) — the §26 verified-effect
        // check alone could not see those effects, because it
        // snapshotted only 7 of them. Genuine protective work
        // already carries its caller (handlers forward callerProof;
        // the tick runs as schedule); the fixtures that did not are
        // updated, not weakened (see the §27 final report).
        const isOwner = serviceCallerClass === "owner_human" || serviceCallerClass === "owner_agent";
        // §27 FIX-3 (decision D): a protective id that is also
        // owner-only (broker_disconnect — protective because it
        // removes the live broker path, but destructive of the
        // connection/credentials) keeps the owner restriction:
        // schedule and every other non-owner caller are refused
        // even though protective work generally allows schedule.
        // D-02 ANSWERED (owner decision 2026-12-13): the
        // owner_agent delegate is refused unconditionally, exactly
        // as for owner-only risk_increasing ids — delegation is
        // disallowed entirely, no delegation can authorise it.
        if (OWNER_ONLY_INVENTORY_IDS.has(input.inventoryId)) {
          if (serviceCallerClass === "owner_agent") {
            throw new Error(
              `MUTATION_REFUSED: caller_unverified — ${input.inventoryId} refuses the owner_agent delegate: ${DELEGATION_POLICY_REFUSAL}`,
            );
          } else if (serviceCallerClass !== "owner_human") {
            throw new Error(
              `MUTATION_REFUSED: caller_unverified — protective owner-only mutation ${input.inventoryId} requires owner authority (caller class ${serviceCallerClass}); the scheduled worker may not disconnect the broker`,
            );
          }
        } else if (!isOwner && serviceCallerClass !== "schedule") {
          throw new Error(
            `MUTATION_REFUSED: caller_unverified — protective mutation ${input.inventoryId} requires owner or schedule authority (caller class ${serviceCallerClass}); an absent caller is never more powerful than a peer`,
          );
        }
      }
      if (existing) {
        if (bindingConflict) {
          await client.execute("ROLLBACK");
          began = false;
          await tracker.dispose(client);
          return { ok: false, operationId, replayed: false, reason: bindingConflict };
        }
        if (existing.state === "committed") {
          await client.execute("ROLLBACK");
          began = false;
          await tracker.dispose(client);
          return { ok: true, operationId, replayed: true };
        }
        if (existing.state === "rejected") {
          await client.execute("ROLLBACK");
          began = false;
          await tracker.dispose(client);
          const stored = existing.result_json ? JSON.parse(existing.result_json as string) : {};
          return { ok: false, operationId, replayed: true, reason: stored.reason ?? "rejected" };
        }
        // state === "pending": a previous attempt died mid-flight.
        closureInvoked = closureInvoked || !!input.effectCheck;
        const effectPresent = input.effectCheck ? await input.effectCheck(guardedTx(tx, "effectCheck", tracker)) : false;
        if (input.effectCheck) await assertStillInTransaction(tx, "effectCheck", input.inventoryId);
        if (effectPresent) {
          await tx.execute({
            sql: "UPDATE operation_intents SET state = 'committed', updated_at = ? WHERE operation_id = ?",
            args: [Date.now(), operationId],
          });
          // R27-1: the recovery commit is verified too — the only
          // interim writes allowed are the intent transition (the
          // effectCheck closure may not smuggle anything else in).
          const recovery = await tracker.boundary(tx, { context: false });
          verifyInterimWriteSet(
            interimBefore, recovery.state, recovery.diff, input.inventoryId, operationId, false,
            expectedIntent, "recover",
          );
          await client.execute("COMMIT");
          began = false;
          await tracker.dispose(client);
          return { ok: true, operationId, replayed: true };
        }
        // Re-bind the abandoned intent row to THIS call's identity
        // before re-executing under the same operation id, so a later
        // replay binds against the operation that actually landed.
        await tx.execute({
          sql: "UPDATE operation_intents SET state = 'pending', actor = ?, action = ?, target = ?, payload_json = ?, updated_at = ? WHERE operation_id = ?",
          args: [
            input.actor, input.action, expectedTarget,
            JSON.stringify({ before: input.beforeJson, after: input.afterJson, inventoryId: input.inventoryId }),
            Date.now(), operationId,
          ],
        });
        // Fall through and re-execute under the same operation id.
      } else {
        await tx.execute({
          sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
          args: [
            operationId,
            input.actor,
            input.action,
            expectedTarget,
            JSON.stringify({ before: input.beforeJson, after: input.afterJson, inventoryId: input.inventoryId }),
            "pending",
            null,
            operationId,
            null,
            now,
            now,
          ],
        });
      }
      // --- §23 freeze re-validation (mandatory, inside the transaction).
      // Runs after the intent insert and before the caller's revalidate:
      // the freeze decision and the effect are one atomic unit, so a
      // freeze that engages mid-deliberation is refused here (Dec 10
      // replay). A handler cannot opt out — the check is keyed by the
      // mutation's freezeScope/inventoryId, not by a caller callback.
      // For mutationClass "protective" it validates only (never refuses
      // on active=1); for risk_increasing it throws MUTATION_REFUSED on
      // frozen or unreadable/corrupt state (durable rejection below).
      await assertFreezeForMutation(tx, input.freezeScope, input.mutationClass, input.inventoryId);
      // --- Re-validation inside the transaction (Class 2). ---
      if (input.revalidate) {
        closureInvoked = true;
        await input.revalidate(guardedTx(tx, "revalidate", tracker));
        await assertStillInTransaction(tx, "revalidate", input.inventoryId);
      }
      // §24: resolve the audit entity id AFTER the mutation (see
      // resolveEntityId on MutationInput) — the id may only exist
      // once the insert inside mutate has run.
      // §25 (auditBeforeMutate): for mutations whose DB guards verify
      // the effect against the audit row itself (permission triggers),
      // the audit row goes in BEFORE mutate, in the same transaction.
      const resolveAuditPayload = () => ({
        entityId: input.resolveEntityId ? input.resolveEntityId() : input.entityId,
        afterJson: input.resolveAfterJson ? input.resolveAfterJson() : input.afterJson,
      });
      let auditSeq: number | undefined;
      if (input.mutationClass === "risk_increasing" && input.auditBeforeMutate) {
        closureInvoked = true;
        const early = resolveAuditPayload();
        auditSeq = await insertAuditRow(tx, {
          eventId: operationId,
          actor: input.actor,
          action: input.action,
          entity: input.entity,
          entityId: early.entityId,
          beforeJson: input.beforeJson,
          afterJson: early.afterJson,
        });
      }
      // --- §26 R25-1/R25-2: verified-effect enforcement. Snapshot the
      // privileged state BEFORE the caller-supplied mutate runs; the
      // effect is verified against the inventory id's authorised
      // profile immediately after, in this same transaction — a
      // refusal rolls the effect back. The label never decides: a
      // "protective" id raising risk, a "manual_entry" releasing the
      // kill switch, and an "administrative" id creating an agent are
      // all refused here, for every caller class including owner.
      // A snapshot failure refuses the mutation (fail closed): an
      // unverifiable effect is not executed.
      // §27 R26-2: the complete write set is snapshotted alongside
      // the §26 protected state (same points, same transaction).
      let effectBefore: ProtectedSnapshot;
      let writeBefore: WriteSetSnapshot;
      let interimDiff: WriteSetDiff;
      try {
        effectBefore = await snapshotProtectedState(tx);
        const boundary = await tracker.boundary(tx);
        writeBefore = boundary.state;
        interimDiff = boundary.diff;
      } catch (err) {
        if (err instanceof Error && err.message.startsWith("MUTATION_REFUSED:")) throw err;
        throw new Error(
          `MUTATION_REFUSED: effect_unverifiable — ${input.inventoryId}: privileged state could not be snapshotted before the mutation: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      // R27-1: everything between BEGIN and here (intent, freeze
      // leg, revalidate, early audit) must match the service shapes.
      verifyInterimWriteSet(
        interimBefore, writeBefore, interimDiff, input.inventoryId, operationId,
        input.mutationClass === "risk_increasing" && !!input.auditBeforeMutate,
        expectedIntent, "execute",
      );
      // --- Conditional mutation. ---
      closureInvoked = true;
      await input.mutate(guardedTx(tx, "mutate", tracker));
      await assertStillInTransaction(tx, "mutate", input.inventoryId);
      let effectAfter: ProtectedSnapshot;
      let writeAfter: WriteSetSnapshot;
      let mutateDiff: WriteSetDiff;
      try {
        effectAfter = await snapshotProtectedState(tx);
        const boundary = await tracker.boundary(tx, { context: false });
        writeAfter = boundary.state;
        mutateDiff = boundary.diff;
      } catch (err) {
        if (err instanceof Error && err.message.startsWith("MUTATION_REFUSED:")) throw err;
        throw new Error(
          `MUTATION_REFUSED: effect_unverifiable — ${input.inventoryId}: privileged state could not be re-read after the mutation: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      verifyMutationEffect(effectBefore, effectAfter, input.inventoryId, serviceCallerClass);
      // --- §27 R26-2: complete write-set allowlist (see above). Runs
      // after the §26 effect check and before the audit row is
      // written, in this same transaction — a refusal rolls the
      // effect back. The §26 check is kept as a layer; this check
      // bounds everything the §26 snapshot does not cover.
      verifyWriteSetAllowlist(writeBefore, writeAfter, mutateDiff, input.inventoryId, verifiedCaller, input.freezeScope);
      if (input.mutationClass === "risk_increasing" && !input.auditBeforeMutate) {
        const late = resolveAuditPayload();
        // Audit row in the SAME transaction: a failing audit insert rolls
        // the mutation back with it (PoC P-05a).
        auditSeq = await insertAuditRow(tx, {
          eventId: operationId,
          actor: input.actor,
          action: input.action,
          entity: input.entity,
          entityId: late.entityId,
          beforeJson: input.beforeJson,
          afterJson: late.afterJson,
        });
      }
      // Resolved again for the post-commit protective audit / outbox
      // below (resolvers are pure closure reads; a second call returns
      // the same values the audit row above already used).
      const entityId = input.resolveEntityId ? input.resolveEntityId() : input.entityId;
      const afterJson = input.resolveAfterJson ? input.resolveAfterJson() : input.afterJson;
      await tx.execute({
        sql: "UPDATE operation_intents SET state = 'committed', result_json = ?, updated_at = ? WHERE operation_id = ?",
        args: [JSON.stringify({ ok: true, auditSeq: auditSeq ?? null }), Date.now(), operationId],
      });
      // R27-1 chain (E18): re-verify AFTER the service audit insert
      // and intent transition, immediately before COMMIT. A trigger
      // on audit_events/operation_intents fires after the profile
      // check; only the audit row + intent transition may differ
      // from the verified snapshot. Refusal rolls everything back.
      let writeFinal: WriteSetSnapshot;
      let finalDiff: WriteSetDiff;
      try {
        const boundary = await tracker.boundary(tx, { context: false });
        writeFinal = boundary.state;
        finalDiff = boundary.diff;
      } catch (err) {
        if (err instanceof Error && err.message.startsWith("MUTATION_REFUSED:")) throw err;
        throw new Error(
          `MUTATION_REFUSED: effect_unverifiable — ${input.inventoryId}: state could not be re-read before commit: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      verifyFinalWriteSet(
        interimBefore, writeAfter, writeFinal, finalDiff, input.inventoryId,
        input.mutationClass === "risk_increasing" && !input.auditBeforeMutate ? operationId : null,
      );
      await client.execute("COMMIT");
      began = false;
      // §28: capture objects come down before the post-commit
      // standalone writes install their own tracker.
      await tracker.dispose(client);
      // --- Post-commit: protective-class audit (after commit, outbox fallback). ---
      let audited = input.mutationClass === "risk_increasing";
      let outboxed = false;
      if (input.mutationClass === "protective") {
        try {
          auditSeq = await insertAuditRowStandalone(client, {
            eventId: operationId,
            actor: input.actor,
            action: input.action,
            entity: input.entity,
            entityId,
            beforeJson: input.beforeJson,
            afterJson,
          });
          audited = true;
        } catch {
          audited = false;
          try {
            // Verified standalone write (R27-1): a trigger on
            // emergency_outbox must not smuggle a side effect in
            // with the outbox row.
            await insertVerifiedStandaloneRow(client, "emergency_outbox", operationId, async (tx) => {
              await tx.execute({
                sql: "INSERT INTO emergency_outbox (event_id, actor, action, entity, entity_id, before_json, after_json, status, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                args: [
                  operationId,
                  input.actor,
                  input.action,
                  input.entity,
                  entityId,
                  input.beforeJson,
                  afterJson,
                  "pending",
                  Date.now(),
                ],
              });
            });
            outboxed = true;
          } catch {
            outboxed = false;
          }
        }
      }
      // --- Post-commit: authority submission (at-least-once, dedupe by receiver). ---
      if (input.authority) {
        try {
          const receipt = await input.authority.submit({
            eventId: operationId,
            seq: auditSeq ?? 0,
            actor: input.actor,
            action: input.action,
            entity: input.entity,
            entityId: input.entityId,
            beforeJson: input.beforeJson,
            afterJson: input.afterJson,
            hash: "",
          });
          await verifiedStandaloneWrite(client, "authority receipt store", (diff) => {
            for (const [t, d] of diff) {
              if (t !== "operation_intents" || d.inserted.length > 0 || d.deleted.length > 0 ||
                  d.updated.length !== 1 ||
                  d.updated[0]!.changed.some((c) => !["authority_receipt_json", "updated_at"].includes(c))) {
                return `changed ${t} (+${d.inserted.length}/-${d.deleted.length}/~${d.updated.length}); only the receipt stamp may land`;
              }
            }
            return null;
          }, async (tx) => {
            await tx.execute({
              sql: "UPDATE operation_intents SET authority_receipt_json = ?, updated_at = ? WHERE operation_id = ?",
              args: [JSON.stringify(receipt), Date.now(), operationId],
            });
          });
        } catch {
          // Lost ack: the intent stays committed without a receipt; the
          // reconciler retries. Never re-execute the mutation for this.
        }
      }
      return { ok: true, operationId, replayed: false, auditSeq, audited, outboxed };
    } catch (err) {
      if (began) {
        try {
          await client.execute("ROLLBACK");
        } catch {
          /* no transaction open */
        }
      }
      // §28: capture objects come down before cleanup/rejection
      // recording (which installs its own tracker).
      if (tracker) await tracker.dispose(client);
      // R27-1: rollback does not undo connection-scoped state
      // (pragmas, temp objects, ATTACH). Reset/remove anything the
      // refused mutation left behind before recording the rejection.
      await cleanupConnectionState(client, connectionBaseline);
      let msg = err instanceof Error ? err.message : String(err);
      if (msg === "S28_SCHEMA_CHANGED_DURING_INSTALL" && attempt === 2) {
        msg = `MUTATION_REFUSED: effect_unverifiable — ${input.inventoryId}: schema changed during capture install on every attempt; refusing rather than verifying against a stale capture plan`;
      }
      // Durable rejection: a revalidate() throw is a decision, not a
      // transient failure — record it so a replay returns the same refusal.
      if (msg.startsWith("MUTATION_REFUSED:")) {
        try {
          await recordRejection(client, operationId, msg.slice("MUTATION_REFUSED:".length).trim(), input);
        } catch {
          /* rejection recording itself failed; the refusal still stands in the caller */
        }
        return { ok: false, operationId, replayed: false, reason: msg.slice("MUTATION_REFUSED:".length).trim() };
      }
      // §28 P09D: retry only pre-closure contention. Once a caller
      // closure ran, propagate — exactly-once is preserved by the
      // operationId dedupe/recovery on the caller's retry, and the
      // closure's external side effects are never repeated here.
      if (attempt === 2 || closureInvoked) throw err;
      await sleep(10 * 2 ** attempt + Math.random() * 20);
    }
  }
  throw new Error("executeMutation: could not complete");
}

async function recordRejection(
  client: RawClient,
  operationId: string,
  reason: string,
  input: MutationInput & { operationId: string },
): Promise<void> {
  // §27 FIX-2 (F-R123-4): an unverified caller's refusal is NOT
  // recorded against the operationId — otherwise a no-proof caller
  // could poison a pending intent (pending->rejected) or pre-claim
  // a fresh operationId as rejected, destroying honest recovery.
  if (reason.startsWith("caller_unverified")) return;
  const now = Date.now();
  // Verified standalone write (R27-1): a trigger on
  // operation_intents must not smuggle a side effect in with the
  // rejection record. Only the intent insert / pending->rejected
  // transition may land.
  await verifiedStandaloneWrite(client, "rejection record", (diff) => {
    for (const [t, d] of diff) {
      if (t !== "operation_intents" || d.deleted.length > 0 ||
          d.inserted.length + d.updated.length > 1 ||
          d.updated.some((u) => u.changed.some((c) => !["state", "result_json", "updated_at"].includes(c)))) {
        return `changed ${t} (+${d.inserted.length}/-${d.deleted.length}/~${d.updated.length}); only the rejection intent may land`;
      }
    }
    return null;
  }, async (client) => {
    const existing = (
      await client.execute({
        sql: "SELECT state FROM operation_intents WHERE operation_id = ?",
        args: [operationId],
      })
    ).rows[0];
    if (!existing) {
      await client.execute({
        sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        args: [
          operationId,
          input.actor,
          input.action,
          `${input.entity}:${input.entityId ?? ""}`,
          JSON.stringify({ before: input.beforeJson, after: input.afterJson, inventoryId: input.inventoryId }),
          "rejected",
          JSON.stringify({ ok: false, reason }),
          operationId,
          null,
          now,
          now,
        ],
      });
    } else if ((existing as { state: string }).state === "pending") {
      await client.execute({
        sql: "UPDATE operation_intents SET state = 'rejected', result_json = ?, updated_at = ? WHERE operation_id = ?",
        args: [JSON.stringify({ ok: false, reason }), now, operationId],
      });
    }
  });
}

/** Insert one hash-chained audit row inside an already-open transaction. */
async function insertAuditRow(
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

/** Standalone audit insert for the protective class (own short transaction).
 * Callers MUST already hold the mutation lock (executeMutation does — the
 * post-commit audit runs inside its withMutationLock span). Acquiring the
 * lock here would deadlock against the outer hold. */
async function insertAuditRowStandalone(
  client: RawClient,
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
  // Verified standalone write (R27-1 chain E18): only the single
  // audit row may land; a pre-planted audit trigger's side effect
  // rolls back with it and the caller outboxes the event instead.
  const seq = await insertVerifiedStandaloneRow(client, "audit_events", e.eventId, async (tx) =>
    insertAuditRow(tx, e),
  );
  return seq as number;
}

/* ---------------- Risk intent baseline (§19 Task A) ---------------- */

export interface RiskIntentBaseline {
  server: string;
  riskPctPerTrade: number | null;
  dailyLossCapPct: number | null;
  maxDrawdownPct: number | null;
  maxPositionUsd: number | null;
  maxLotPerTrade: number | null;
  status: string;
}

export async function readRiskIntentBaseline(
  client: RawClient,
  server: "forex" | "meme",
): Promise<RiskIntentBaseline | null> {
  const row = (
    await client.execute({
      sql: "SELECT server, risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd, max_lot_per_trade, status FROM risk_intent_baseline WHERE server = ?",
      args: [server],
    })
  ).rows[0] as
    | {
        server: string;
        risk_pct_per_trade: number | null;
        daily_loss_cap_pct: number | null;
        max_drawdown_pct: number | null;
        max_position_usd: number | null;
        max_lot_per_trade: number | null;
        status: string;
      }
    | undefined;
  if (!row) return null;
  return {
    server: row.server,
    riskPctPerTrade: row.risk_pct_per_trade,
    dailyLossCapPct: row.daily_loss_cap_pct,
    maxDrawdownPct: row.max_drawdown_pct,
    maxPositionUsd: row.max_position_usd,
    maxLotPerTrade: row.max_lot_per_trade,
    status: row.status,
  };
}

/** Fields whose post-change value must not exceed the intent baseline. */
export function intentViolations(
  baseline: RiskIntentBaseline,
  after: Record<string, number>,
): { field: string; after: number; baseline: number }[] {
  const out: { field: string; after: number; baseline: number }[] = [];
  const pairs: [string, number | null][] = [
    ["riskPctPerTrade", baseline.riskPctPerTrade],
    ["dailyLossCapPct", baseline.dailyLossCapPct],
    ["maxDrawdownPct", baseline.maxDrawdownPct],
    ["maxPositionUsd", baseline.maxPositionUsd],
    ["maxLotPerTrade", baseline.maxLotPerTrade],
    ["sizingRiskPct", baseline.riskPctPerTrade],
  ];
  for (const [field, bound] of pairs) {
    const v = after[field];
    if (bound != null && v != null && Number.isFinite(v) && v > bound) {
      out.push({ field, after: v, baseline: bound });
    }
  }
  return out;
}

/**
 * Execute a risk-settings change through the MutationService with the
 * intent-baseline policy enforced. A write above the baseline is refused
 * unless `overrideReason` (>= 10 chars) is supplied; the override is
 * recorded in the intent payload and in the audit afterJson.
 */
export async function executeRiskChange(
  client: RawClient,
  opts: Parameters<typeof executeRiskChangeLocked>[1],
): Promise<MutationResult & { intentOverride: boolean; intentBaseline: "present" | "absent" }> {
  // §28 P09C: the dedupe pre-check and intent-refusal transaction
  // write on the client outside executeMutation; serialise the
  // whole call so they cannot join another mutation's transaction
  // on a shared connection.
  return withMutationLock(() => executeRiskChangeLocked(client, opts));
}

async function executeRiskChangeLocked(
  client: RawClient,
  opts: {
    operationId?: string;
    actor: string;
    /** §27 (R26-3): caller proof forwarded to executeMutation (the
     *  risk_settings_update inventoryId is owner-only at the service
     *  boundary — a call without a verified signed proof is refused
     *  there). The proof is the HMAC-signed envelope minted by
     *  `auth.callerProof(ctx)`; a plain viewer object is refused. */
    caller?: CallerProofInput;
    server: "forex" | "meme";
    action: string;
    entity: string;
    entityId: number;
    before: Record<string, unknown>;
    after: Record<string, unknown>;
    overrideReason?: string;
    authority?: AuthorityClient | null;
    /** SQL that applies the change; runs inside the transaction. */
    apply: (tx: TxClient) => Promise<void>;
    /** True when the change's effect is already present (crash recovery). */
    effectCheck?: (tx: TxClient) => Promise<boolean>;
    /** Extra in-transaction re-validation (e.g. trial lock). */
    revalidate?: (tx: TxClient) => Promise<void>;
  },
): Promise<MutationResult & { intentOverride: boolean; intentBaseline: "present" | "absent" }> {
  // Dedupe pre-check: a replayed operation id returns the stored result
  // without re-deciding (covers replays of intent refusals as well as
  // of committed writes; executeMutation re-checks inside its own txn).
  // §25 F-R2-1: the replay is only valid for the SAME operation
  // (action + target); a cross-operation reuse is a conflict, not a
  // replay — refuse it instead of returning the stored result.
  if (opts.operationId) {
    // §27 FIX-2 (F-R123-4): no replay return before caller
    // verification — risk_settings_update is owner-only, so the
    // replay caller must carry a verified owner-human proof.
    // D-02 ANSWERED (owner decision 2026-12-13): delegation is
    // disallowed entirely, so the delegate can never replay either.
    const replayCaller = verifyServiceCaller(opts.caller, {
      inventoryId: "risk_settings_update", client,
    });
    const replayOwner = replayCaller.cls === "owner_human";
    try {
      const prior = (
        await client.execute({
          sql: "SELECT state, action, target, result_json FROM operation_intents WHERE operation_id = ?",
          args: [opts.operationId],
        })
      ).rows[0] as { state: string; action: string | null; target: string | null; result_json: string | null } | undefined;
      if (prior && prior.action != null && prior.action !== opts.action) {
        return { ok: false, operationId: opts.operationId, replayed: false, reason: `operation_id_conflict: operationId ${opts.operationId} was already used for a different action (${prior.action}); an operationId identifies exactly one operation — generate a fresh operationId`, intentOverride: false, intentBaseline: "present" };
      }
      if (prior && prior.target != null && prior.target !== `${opts.entity}:${opts.entityId}`) {
        return { ok: false, operationId: opts.operationId, replayed: false, reason: `operation_id_conflict: operationId ${opts.operationId} was already used for a different target (${prior.target}); an operationId identifies exactly one operation — generate a fresh operationId`, intentOverride: false, intentBaseline: "present" };
      }
      if ((prior?.state === "committed" || prior?.state === "rejected") && !replayOwner) {
        return { ok: false, operationId: opts.operationId, replayed: false, reason: "caller_unverified — replay of a risk_settings_update operation requires a verified owner caller proof", intentOverride: false, intentBaseline: "present" };
      }
      if (prior?.state === "committed") {
        return { ok: true, operationId: opts.operationId, replayed: true, intentOverride: false, intentBaseline: "present" };
      }
      if (prior?.state === "rejected") {
        const stored = prior.result_json ? JSON.parse(prior.result_json) : {};
        return { ok: false, operationId: opts.operationId, replayed: true, reason: stored.reason ?? "rejected", intentOverride: false, intentBaseline: "present" };
      }
    } catch {
      /* intent table unreadable: proceed — executeMutation fails closed */
    }
  }
  const baseline = await readRiskIntentBaseline(client, opts.server);
  const numericAfter: Record<string, number> = {};
  for (const [k, v] of Object.entries(opts.after)) if (typeof v === "number") numericAfter[k] = v;
  const violations = baseline ? intentViolations(baseline, numericAfter) : [];
  let intentOverride = false;
  if (violations.length > 0) {
    if (!opts.overrideReason || opts.overrideReason.trim().length < 10) {
      const detail = violations.map((v) => `${v.field} ${v.after} > intent ${v.baseline}`).join("; ");
      const reason = `INTENT REFUSAL: ${detail} — supply overrideReason (>= 10 chars) to record an explicit override`;
      // Durable rejection: record the refusal so a replay of the same
      // operation id returns the stored refusal instead of re-deciding.
      const operationId = opts.operationId ?? randomUUID();
      try {
        const now = Date.now();
        await client.execute("BEGIN IMMEDIATE");
        try {
          await client.execute({
            sql: "INSERT OR IGNORE INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            args: [
              operationId,
              opts.actor,
              opts.action,
              `${opts.entity}:${opts.entityId}`,
              JSON.stringify({ before: opts.before, after: opts.after, violations, inventoryId: "risk_settings_update" }),
              "rejected",
              JSON.stringify({ ok: false, reason }),
              operationId,
              null,
              now,
              now,
            ],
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
      } catch {
        /* rejection recording failed; the refusal itself still stands */
      }
      return {
        ok: false,
        operationId,
        replayed: false,
        reason,
        intentOverride: false,
        intentBaseline: baseline ? "present" : "absent",
      };
    }
    intentOverride = true;
  }
  const afterJson = JSON.stringify({
    ...opts.after,
    ...(intentOverride
      ? { _intentOverride: { reason: opts.overrideReason, violations } }
      : {}),
  });
  const result = await executeMutationLocked(client, {
    operationId: opts.operationId,
    actor: opts.actor,
    caller: opts.caller,
    action: opts.action,
    entity: opts.entity,
    entityId: opts.entityId,
    beforeJson: JSON.stringify(opts.before),
    afterJson,
    mutationClass: "risk_increasing",
    // §23: risk-settings changes are freeze-gated in-transaction, on
    // their own server's scope (MUTATION_INVENTORY "risk_settings_update").
    freezeScope: opts.server,
    inventoryId: "risk_settings_update",
    revalidate: opts.revalidate,
    mutate: opts.apply,
    effectCheck: opts.effectCheck,
    authority: opts.authority ?? null,
  });
  return { ...result, intentOverride, intentBaseline: baseline ? "present" : "absent" };
}

/* ---------------- Drift detection (§19 Task A) ---------------- */

export interface DriftEntry {
  server: "forex" | "meme";
  field: string;
  live: number;
  intended: number;
  drifted: boolean;
}

export async function checkRiskDrift(client: RawClient): Promise<{
  checkedAt: string;
  drifted: boolean;
  entries: DriftEntry[];
  baselines: { server: string; status: string }[];
}> {
  const entries: DriftEntry[] = [];
  const baselines: { server: string; status: string }[] = [];
  const memeBaseline = await readRiskIntentBaseline(client, "meme");
  const forexBaseline = await readRiskIntentBaseline(client, "forex");
  if (memeBaseline) baselines.push({ server: "meme", status: memeBaseline.status });
  if (forexBaseline) baselines.push({ server: "forex", status: forexBaseline.status });
  const memeRow = (
    await client.execute(
      "SELECT risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd FROM meme_risk_settings WHERE id = 1",
    )
  ).rows[0] as
    | { risk_pct_per_trade: number; daily_loss_cap_pct: number; max_drawdown_pct: number; max_position_usd: number }
    | undefined;
  if (memeRow && memeBaseline) {
    const pairs: [string, number, number | null][] = [
      ["riskPctPerTrade", memeRow.risk_pct_per_trade, memeBaseline.riskPctPerTrade],
      ["dailyLossCapPct", memeRow.daily_loss_cap_pct, memeBaseline.dailyLossCapPct],
      ["maxDrawdownPct", memeRow.max_drawdown_pct, memeBaseline.maxDrawdownPct],
      ["maxPositionUsd", memeRow.max_position_usd, memeBaseline.maxPositionUsd],
    ];
    for (const [field, live, intended] of pairs) {
      if (intended != null) {
        entries.push({ server: "meme", field, live, intended, drifted: live !== intended });
      }
    }
  }
  const forexRow = (
    await client.execute(
      "SELECT sizing_risk_pct, daily_loss_cap_pct, max_drawdown_pct, max_lot_per_trade FROM risk_settings WHERE id = 1",
    )
  ).rows[0] as
    | { sizing_risk_pct: number; daily_loss_cap_pct: number; max_drawdown_pct: number; max_lot_per_trade: number }
    | undefined;
  if (forexRow && forexBaseline) {
    const pairs: [string, number, number | null][] = [
      ["sizingRiskPct", forexRow.sizing_risk_pct, forexBaseline.riskPctPerTrade],
      ["dailyLossCapPct", forexRow.daily_loss_cap_pct, forexBaseline.dailyLossCapPct],
      ["maxDrawdownPct", forexRow.max_drawdown_pct, forexBaseline.maxDrawdownPct],
      ["maxLotPerTrade", forexRow.max_lot_per_trade, forexBaseline.maxLotPerTrade],
    ];
    for (const [field, live, intended] of pairs) {
      if (intended != null) {
        entries.push({ server: "forex", field, live, intended, drifted: live !== intended });
      }
    }
  }
  return { checkedAt: new Date().toISOString(), drifted: entries.some((e) => e.drifted), entries, baselines };
}

/** Startup integrity check: detection only, never silent repair. */
export async function checkRiskDriftAtStartup(client: RawClient): Promise<{
  checkedAt: string;
  drifted: boolean;
  entries: DriftEntry[];
  baselines: { server: string; status: string }[];
}> {
  return checkRiskDrift(client);
}

/* ---------------- Reconciler ---------------- */

/**
 * Reconcile pending intents after a restart: link intents whose effect is
 * present to `committed` (and resubmit their event to the authority),
 * abandon intents whose effect never landed. Idempotent: re-running is a
 * no-op. Never re-drives a mutation blindly.
 */
export async function reconcilePendingIntents(
  client: RawClient,
  opts: {
    effectCheck: (operationId: string, payload: Record<string, unknown>) => Promise<boolean>;
    authority?: AuthorityClient | null;
  },
): Promise<{ linked: number; abandoned: number; resubmitted: number }> {
  let linked = 0;
  let abandoned = 0;
  let resubmitted = 0;
  const pending = (
    await client.execute("SELECT operation_id, payload_json FROM operation_intents WHERE state = 'pending'")
  ).rows as { operation_id: string; payload_json: string }[];
  for (const row of pending) {
    const payload = row.payload_json ? (JSON.parse(row.payload_json) as Record<string, unknown>) : {};
    const effectPresent = await opts.effectCheck(row.operation_id, payload);
    if (effectPresent) {
      await client.execute({
        sql: "UPDATE operation_intents SET state = 'committed', updated_at = ? WHERE operation_id = ? AND state = 'pending'",
        args: [Date.now(), row.operation_id],
      });
      linked++;
      if (opts.authority) {
        const audit = (
          await client.execute({
            sql: "SELECT seq, actor, action, entity, entity_id, before_json, after_json, hash FROM audit_events WHERE event_id = ?",
            args: [row.operation_id],
          })
        ).rows[0] as
          | { seq: number; actor: string; action: string; entity: string; entity_id: number | null; before_json: string; after_json: string; hash: string }
          | undefined;
        if (audit) {
          try {
            const receipt = await opts.authority.submit({
              eventId: row.operation_id,
              seq: audit.seq,
              actor: audit.actor,
              action: audit.action,
              entity: audit.entity,
              entityId: audit.entity_id,
              beforeJson: audit.before_json,
              afterJson: audit.after_json,
              hash: audit.hash,
            });
            await client.execute({
              sql: "UPDATE operation_intents SET authority_receipt_json = ?, updated_at = ? WHERE operation_id = ?",
              args: [JSON.stringify(receipt), Date.now(), row.operation_id],
            });
            resubmitted++;
          } catch {
            /* ack still missing; a later reconciliation retries */
          }
        }
      }
    } else {
      await client.execute({
        sql: "UPDATE operation_intents SET state = 'abandoned', updated_at = ? WHERE operation_id = ? AND state = 'pending'",
        args: [Date.now(), row.operation_id],
      });
      abandoned++;
    }
  }
  return { linked, abandoned, resubmitted };
}
