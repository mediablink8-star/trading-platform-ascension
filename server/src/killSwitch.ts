/**
 * Section 24 — Task 8: Forex kill-switch confirmation workflow
 * (server side, isolated implementation).
 *
 * The Dec-10 incident (§23-A): the owner tapped the Forex kill-switch
 * toggle at 15:37:49 EET intending to ENGAGE it and RELEASED it
 * instead (it was already ON), then toggled on 15:39:08 and off again
 * 15:39:10, letting the fleet start and open 5 positions (−$16.00).
 * The toggle's meaning depended on displayed state, the tap needed
 * no confirmation, and nothing on the server checked what the client
 * had seen. This module is the server half of the fix; the client
 * half is `client/src/killSwitchConfirm.tsx` (dialog) plus the pure
 * workflow helpers in `client/src/killSwitchConfirmLogic.ts`.
 *
 * Server contract for `setKillSwitch` (Forex only — Meme keeps its
 * own action and is out of scope for §24 Task 8):
 * 1. Explicit confirmation: `confirmed` must be literally true and
 *    `reason` at least 10 characters. A missing confirmation or a
 *    missing/short reason is refused BEFORE any DB write, with no
 *    state change.
 * 2. Stale-UI check: `expectedCurrent` is the kill-switch state the
 *    confirmation dialog showed the owner. A flip is applied only
 *    when the server's current state equals `expectedCurrent` — or
 *    when the server is ALREADY in the intended state (alreadyInState
 *    no-op: the Dec-10 shape, where the owner "engages" a switch that
 *    is already on, must be a harmless no-op, never a release).
 *    Otherwise the request is refused as stale and the caller must
 *    re-read the current state and confirm again.
 * 3. Duplicate / conflicting submissions: `operationId` is the
 *    idempotency key. A replay of a committed operationId returns
 *    the stored result (release: via the MutationService; engage:
 *    via the intent row recorded here). The same operationId used
 *    for a DIFFERENT action is a conflict and is refused. Concurrent
 *    submissions with distinct operationIds are serialised by the
 *    underlying conditional flips (engage: `engageProtectiveShutdown`;
 *    release: the MutationService's conditional UPDATE + effectCheck)
 *    and each is verified against the state it actually saw; the
 *    response carries the verified post-call state so the client can
 *    detect that another submission landed first.
 * 4. Fail-safe verification: the handler re-reads the account row
 *    after the transition and returns `verifiedState`; the client
 *    must ALSO re-read (dashboard) and compare before claiming
 *    success. A response that cannot be verified is presented as
 *    UNVERIFIED, never as success.
 * 5. Authorisation stays `requireOwner` (owner-human OR the owner's
 *    agent delegate) — the same as before §24. Tightening the kill
 *    switch to human-only is an OWNER DECISION that has not been
 *    taken; this module does not invent it. (The freeze, by contrast,
 *    is human-only by D-23-02.) Automatic protective engagement on a
 *    risk breach (`engageProtectiveShutdown` from the tick path) does
 *    NOT go through this confirmation: it is a protective action, not
 *    an owner-initiated toggle, and requiring a human confirmation
 *    there would leave a breached account trading.
 *
 * Residuals (recorded, not hidden):
 * - The stale check is check-then-act across two steps (read, then
 *   flip) with a serialisation window between them. The window is
 *   closed for the FLIP itself by the conditional UPDATEs (a flip
 *   that no longer applies becomes a verified no-op or a replay),
 *   but two opposite owner-confirmed submissions racing each other
 *   can both land in sequence; the audit trail records both, and
 *   the client's post-submit verification shows the final state.
 *   There is no server-side "hold" or lockout between the dialog
 *   opening and the submit — the dialog is a UX control, the
 *   expectedCurrent check is the server control.
 * - The engage intent row is written AFTER `engageProtectiveShutdown`
 *   flips (the flip must stay first — Class 1 protective, audit
 *   must never block it). A crash between flip and intent insert
 *   leaves the flip audited (via recordProtectiveEvent/outbox) but
 *   without an intent row; a retry with the same operationId then
 *   proceeds as a fresh attempt and lands on the alreadyInState
 *   no-op. The intent row is dedup sugar for engage, not the
 *   evidence — the audit/outbox event is.
 *
 * Isolated repo only. Nothing in this file touches production.
 */
import type { RawClient } from "./mutation-service";

/** Minimum reason length for a kill-switch transition (mirrors the
 * freeze rule: a state change without a stated reason is not a state
 * change). */
export const KILL_SWITCH_REASON_MIN = 10;
export const KILL_SWITCH_REASON_MAX = 500;

export interface KillSwitchConfirmationArgs {
  enabled: boolean;
  confirmed?: boolean;
  expectedCurrent?: boolean;
  reason?: string;
  operationId?: string;
}

export class KillSwitchConfirmationError extends Error {
  readonly code: "confirmation_required" | "reason_required" | "stale_state" | "conflicting_operation" | "replay";
  /** The server's actual kill-switch state at refusal time (when known). */
  readonly currentState: boolean | null;
  constructor(code: KillSwitchConfirmationError["code"], message: string, currentState: boolean | null = null) {
    super(message);
    this.name = "KillSwitchConfirmationError";
    this.code = code;
    this.currentState = currentState;
  }
}

/**
 * Validate the confirmation payload. Throws KillSwitchConfirmationError
 * before any DB access. `confirmed` must be literally true (not
 * truthy), `reason` must be 10–500 chars, `expectedCurrent` must be
 * a boolean (the dialog always knows what it showed).
 */
export function assertKillSwitchConfirmation(args: KillSwitchConfirmationArgs): { intended: boolean; expectedCurrent: boolean; reason: string } {
  if (args.confirmed !== true) {
    throw new KillSwitchConfirmationError(
      "confirmation_required",
      "Kill-switch change refused — explicit confirmation is required: open the confirmation dialog, review the current and intended state, and confirm. A bare toggle tap is never accepted.",
    );
  }
  if (typeof args.expectedCurrent !== "boolean") {
    throw new KillSwitchConfirmationError(
      "stale_state",
      "Kill-switch change refused — the request does not state which kill-switch state the confirmation dialog showed (expectedCurrent). Re-read the current state and confirm again.",
    );
  }
  if (typeof args.reason !== "string" || args.reason.trim().length < KILL_SWITCH_REASON_MIN) {
    throw new KillSwitchConfirmationError(
      "reason_required",
      `Kill-switch change refused — a reason of at least ${KILL_SWITCH_REASON_MIN} characters is required (got ${typeof args.reason === "string" ? args.reason.trim().length : 0}).`,
    );
  }
  if (args.reason.trim().length > KILL_SWITCH_REASON_MAX) {
    throw new KillSwitchConfirmationError(
      "reason_required",
      `Kill-switch change refused — the reason exceeds ${KILL_SWITCH_REASON_MAX} characters.`,
    );
  }
  return { intended: args.enabled, expectedCurrent: args.expectedCurrent, reason: args.reason.trim() };
}

/**
 * The stale-UI rule (the Dec-10 shape). Returns "flip" when the
 * server's current state differs from the intended state AND matches
 * what the dialog showed; "already" when the server is already in
 * the intended state (harmless no-op, never a reversal); otherwise
 * throws a stale-state refusal carrying the actual state.
 */
export function decideKillSwitchTransition(
  currentState: boolean,
  intended: boolean,
  expectedCurrent: boolean,
): "flip" | "already" {
  if (currentState === intended) return "already";
  if (expectedCurrent !== currentState) {
    throw new KillSwitchConfirmationError(
      "stale_state",
      `Kill-switch change refused — the state changed since the confirmation was shown (dialog showed ${expectedCurrent ? "ON" : "OFF"}, server now shows ${currentState ? "ON" : "OFF"}). Re-read the current state and confirm again; nothing was changed.`,
      currentState,
    );
  }
  return "flip";
}

export interface PriorKillSwitchIntent {
  state: string;
  action: string;
  resultJson: string | null;
}

/** Look up a prior intent for this operationId (engage dedup). */
export async function findKillSwitchIntent(
  client: RawClient,
  operationId: string,
): Promise<PriorKillSwitchIntent | null> {
  const row = (
    await client.execute({
      sql: "SELECT state, action, result_json FROM operation_intents WHERE operation_id = ?",
      args: [operationId],
    })
  ).rows[0] as { state: string; action: string; result_json: string | null } | undefined;
  return row ? { state: row.state, action: row.action, resultJson: row.result_json } : null;
}

/**
 * Refuse a replayed operationId that was used for a different action
 * (conflicting submission), or return the stored result for a
 * same-action committed intent. Returns null when there is no prior
 * intent. Throws on conflict; never writes.
 */
export function checkKillSwitchIntentReuse(
  prior: PriorKillSwitchIntent | null,
  operationId: string,
  action: string,
): { replayed: boolean; result: Record<string, unknown> } | null {
  if (!prior) return null;
  if (prior.action !== action) {
    throw new KillSwitchConfirmationError(
      "conflicting_operation",
      `Kill-switch change refused — operationId ${operationId} was already used for a different action (${prior.action}); an operationId identifies exactly one transition. Generate a fresh operationId and confirm again.`,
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
    throw new KillSwitchConfirmationError(
      "conflicting_operation",
      `Kill-switch change refused — operationId ${operationId} was already used and rejected (${typeof stored.reason === "string" ? stored.reason : "previously rejected"}). Generate a fresh operationId and confirm again.`,
    );
  }
  // A "pending" intent should not exist for engage (intents are
  // written committed/rejected only, after the flip) — treat it as a
  // conflict rather than guessing.
  throw new KillSwitchConfirmationError(
    "conflicting_operation",
    `Kill-switch change refused — operationId ${operationId} is already in use (state ${prior.state}). Generate a fresh operationId and confirm again.`,
  );
}

/**
 * Record the engage intent AFTER the flip (best-effort dedup sugar —
 * see module header). INSERT OR IGNORE: a concurrent same-operationId
 * engage that already recorded its intent wins; the loser learns it
 * lost from the row count. Returns true when this call recorded it.
 * §25: `action` defaults to "kill_switch_engaged" (Forex); the Meme
 * engage uses "meme_kill_switch_engaged" so a Forex operationId can
 * never replay as a Meme engage (and vice versa) — the intent reuse
 * check compares the recorded action.
 */
export async function recordKillSwitchEngageIntent(
  client: RawClient,
  opts: {
    operationId: string;
    actor: string;
    beforeOn: boolean;
    afterOn: boolean;
    reason: string;
    alreadyEngaged: boolean;
    action?: string;
  },
): Promise<boolean> {
  const now = Date.now();
  try {
    const res = await client.execute({
      sql: "INSERT OR IGNORE INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
      args: [
        opts.operationId, opts.actor, opts.action ?? "kill_switch_engaged", "account",
        JSON.stringify({ before: { enabled: opts.beforeOn }, after: { enabled: opts.afterOn }, reason: opts.reason }),
        "committed", JSON.stringify({ ok: true, alreadyEngaged: opts.alreadyEngaged }), opts.operationId, null, now, now,
      ],
    });
    return res.rowsAffected === 1;
  } catch {
    return false;
  }
}
