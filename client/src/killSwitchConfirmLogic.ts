/**
 * Section 24 — Task 8: Forex kill-switch confirmation workflow,
 * client-side pure helpers (no React, no DOM — unit-tested directly
 * in tests/section24-transitions.test.ts).
 *
 * The Dec-10 shape this closes: a single toggle tap whose meaning
 * depended on displayed state, with no confirmation and no check
 * that the displayed state was still true. The dialog in
 * killSwitchConfirm.tsx collects the confirmation; these helpers
 * build the server request and judge the verification result.
 *
 * The server is the enforcement point (see server/src/killSwitch.ts):
 * it refuses unconfirmed, stale, duplicate and conflicting
 * submissions. Nothing here is a security control — it is the UX
 * that makes the server contract usable and makes an unverified
 * result impossible to mistake for success.
 */

export const KILL_SWITCH_REASON_MIN = 10;

/** One fresh idempotency key per confirmation dialog opening. The
 * same id is reused for retries of THAT confirmation only; a new
 * dialog opening mints a new one. */
export function newKillSwitchOperationId(): string {
  try {
    const c = (globalThis as { crypto?: { randomUUID?: () => string } }).crypto;
    if (c?.randomUUID) return c.randomUUID();
  } catch {
    /* fall through to the fallback */
  }
  return `ks_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
}

export interface KillSwitchConfirmationPayload {
  enabled: boolean;
  confirmed: true;
  expectedCurrent: boolean;
  reason: string;
  operationId: string;
}

/**
 * Build the server request from what the dialog showed. `currentOn`
 * is the kill-switch state displayed when the dialog opened;
 * `enabled` is always its negation (a confirmation confirms a
 * TOGGLE from the displayed state — never an absolute target the
 * user did not see). The server re-checks expectedCurrent against
 * its own state before flipping.
 */
export function buildKillSwitchConfirmation(
  currentOn: boolean,
  reason: string,
  operationId: string,
): KillSwitchConfirmationPayload {
  return {
    enabled: !currentOn,
    confirmed: true,
    expectedCurrent: currentOn,
    reason: reason.trim(),
    operationId,
  };
}

/** Client-side validation for the dialog's confirm button (the
 * server re-validates everything; this only drives the disabled
 * state). Returns an error string, or null when submittable. */
export function validateKillSwitchConfirmationInput(
  reason: string,
  acknowledged: boolean,
): string | null {
  if (reason.trim().length < KILL_SWITCH_REASON_MIN) {
    return `Add a reason (at least ${KILL_SWITCH_REASON_MIN} characters) so the audit trail says why the switch changed.`;
  }
  if (!acknowledged) return "Tick the acknowledgement to confirm you mean this exact change.";
  return null;
}

/** Post-submit verification: the server state just re-read must
 * equal the intended state. Anything else is UNVERIFIED, never
 * success. */
export function isKillSwitchVerified(serverOn: boolean | null | undefined, intendedOn: boolean): boolean {
  return serverOn === intendedOn;
}

export type KillSwitchTone = "engage" | "release";

/** Display copy for the dialog. Engage and release are visually
 * distinct by design: different titles, different confirm labels,
 * different warning copy — a tap can never be mistaken for the
 * other direction. */
export function describeKillSwitchTransition(currentOn: boolean): {
  intendedOn: boolean;
  tone: KillSwitchTone;
  title: string;
  confirmLabel: string;
  body: string;
  releaseWarning: string | null;
} {
  if (currentOn) {
    return {
      intendedOn: false,
      tone: "release",
      title: "Release the kill switch?",
      confirmLabel: "RELEASE KILL SWITCH",
      body: "The kill switch is currently ON. Releasing it re-enables new trades: agents can be started again and the council can open positions. Agents stay paused until you start them — releasing does not start anything by itself.",
      releaseWarning: "Releasing re-enables trading. Make sure the freeze, risk settings and open positions are where you want them before you confirm.",
    };
  }
  return {
    intendedOn: true,
    tone: "engage",
    title: "Engage the kill switch?",
    confirmLabel: "ENGAGE KILL SWITCH",
    body: "The kill switch is currently OFF. Engaging it pauses every running agent immediately and blocks all new trades. Open positions stay open — they can still be closed.",
    releaseWarning: null,
  };
}
