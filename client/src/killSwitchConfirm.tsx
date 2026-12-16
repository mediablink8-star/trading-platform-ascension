/**
 * Section 24 — Task 8: Forex kill-switch confirmation dialog.
 *
 * Replaces the bare toggle button (§23-A Dec-10 shape: one tap,
 * meaning taken from displayed state, no confirmation). The dialog
 * shows the CURRENT state and the INTENDED state side by side,
 * uses visually distinct engage (red) vs release (amber) styling,
 * requires a reason (≥ 10 chars) plus an explicit acknowledgement,
 * mints one operationId per dialog opening (retries of the same
 * confirmation reuse it; a new opening mints a new one), disables
 * the confirm button while a request is in flight (double-click /
 * double-submit guard), and never reports success on an unverified
 * result: after the server answers, the parent re-reads the
 * dashboard and the dialog stays open in an UNVERIFIED state until
 * the re-read matches the intended state.
 *
 * No live-browser verification is available in this VM — the dialog
 * is verified by typecheck plus the workflow-logic tests in
 * tests/section24-transitions.test.ts (payload building, validation,
 * verification predicate). The live-browser gap is recorded in the
 * §24 evidence document.
 */
import { useEffect, useRef, useState } from "react";
import {
  buildKillSwitchConfirmation,
  describeKillSwitchTransition,
  newKillSwitchOperationId,
  validateKillSwitchConfirmationInput,
  type KillSwitchConfirmationPayload,
} from "./killSwitchConfirmLogic";

export type { KillSwitchConfirmationPayload };

export function KillSwitchConfirmDialog({
  currentOn,
  frozen,
  pending,
  error,
  unverified,
  onConfirm,
  onCancel,
  onRecheck,
}: {
  /** Kill-switch state displayed when the dialog opened. */
  currentOn: boolean;
  /** True while the Forex freeze is active/unknown: a release will be refused server-side. */
  frozen: boolean;
  pending: boolean;
  error: string | null;
  /** True when the server answered but the re-read state did not match the intended state. */
  unverified: boolean;
  onConfirm: (payload: KillSwitchConfirmationPayload) => void;
  onCancel: () => void;
  onRecheck: () => void;
}) {
  const desc = describeKillSwitchTransition(currentOn);
  const [reason, setReason] = useState("");
  const [acknowledged, setAcknowledged] = useState(false);
  // One operationId per dialog opening — stable across re-renders and
  // retries of this confirmation, never regenerated on retry (a retry
  // must replay the same operation, not mint a second transition).
  const operationIdRef = useRef<string | null>(null);
  if (operationIdRef.current === null) operationIdRef.current = newKillSwitchOperationId();
  const validationError = validateKillSwitchConfirmationInput(reason, acknowledged);
  const canConfirm = validationError === null && !pending;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !pending) onCancel();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onCancel, pending]);

  const submit = () => {
    if (!canConfirm || operationIdRef.current === null) return;
    onConfirm(buildKillSwitchConfirmation(currentOn, reason, operationIdRef.current));
  };

  return (
    <div className="modal-backdrop-p5 fixed inset-0 z-[80] flex items-end justify-center bg-black/70 p-0 backdrop-blur-sm sm:items-center sm:p-4" role="alertdialog" aria-modal="true" aria-label={desc.title} onClick={() => { if (!pending) onCancel(); }}>
      <div className="sheet modal-panel-p5 glass w-full max-w-md p-5 pb-safe" onClick={(e) => e.stopPropagation()}>
        <h2 className="text-lg font-extrabold">{desc.title}</h2>

        {/* Current vs intended — always both, so the direction is unmistakable. */}
        <div className="mt-3 grid grid-cols-2 gap-2 text-center font-mono text-xs font-bold">
          <div className="rounded-xl border border-[var(--border)] px-3 py-2.5">
            <p className="text-[10px] tracking-wider text-[var(--dim)]">CURRENT</p>
            <p className={currentOn ? "mt-1 text-[var(--red)]" : "mt-1 text-[#14F195]"}>{currentOn ? "ON — trading blocked" : "OFF — trading allowed"}</p>
          </div>
          <div className={`rounded-xl border px-3 py-2.5 ${desc.tone === "engage" ? "border-[var(--red)] bg-[var(--red)]/10" : "border-[var(--amber)] bg-[var(--amber)]/10"}`}>
            <p className="text-[10px] tracking-wider text-[var(--dim)]">INTENDED</p>
            <p className={desc.tone === "engage" ? "mt-1 text-[var(--red)]" : "mt-1 text-[var(--amber)]"}>{desc.intendedOn ? "ON — trading blocked" : "OFF — trading allowed"}</p>
          </div>
        </div>

        <p className="mt-3 text-sm leading-relaxed text-[var(--dim)]">{desc.body}</p>
        {desc.releaseWarning && (
          <p className="mt-2 rounded-xl border border-[var(--amber)]/50 bg-[var(--amber)]/10 px-3 py-2 text-sm font-bold text-[var(--amber)]">{desc.releaseWarning}</p>
        )}
        {desc.tone === "release" && frozen && (
          <p className="mt-2 rounded-xl border border-[var(--red)]/50 bg-[var(--red)]/10 px-3 py-2 text-sm font-bold text-[var(--red)]">The trading freeze is active: the server will refuse this release while frozen. Releasing the freeze is a separate, human-only step.</p>
        )}

        <label className="mt-4 block text-xs font-bold text-[var(--dim)]" htmlFor="ks-reason">
          Reason (recorded in the audit trail, at least 10 characters)
        </label>
        <textarea
          id="ks-reason"
          value={reason}
          disabled={pending}
          onChange={(e) => setReason(e.target.value)}
          rows={2}
          placeholder={desc.tone === "engage" ? "e.g. Stopping the fleet while I check the losing streak" : "e.g. Drawdown reviewed, resuming the fleet"}
          className="mt-1 w-full rounded-xl border border-[var(--border)] bg-transparent px-3 py-2 text-sm outline-none"
        />
        <label className="mt-3 flex items-start gap-2 text-sm text-[var(--dim)]">
          <input type="checkbox" checked={acknowledged} disabled={pending} onChange={(e) => setAcknowledged(e.target.checked)} className="mt-0.5" />
          <span>I understand this changes the kill switch from {currentOn ? "ON to OFF" : "OFF to ON"} — the opposite of what the button would do if the displayed state were stale.</span>
        </label>

        {validationError && !unverified && (
          <p className="mt-2 text-xs text-[var(--dim)]">{validationError}</p>
        )}
        {error && (
          <p className="mt-2 rounded-xl border border-[var(--red)]/50 bg-[var(--red)]/10 px-3 py-2 text-sm font-bold text-[var(--red)]">{error}</p>
        )}
        {unverified && (
          <div className="mt-2 rounded-xl border border-[var(--amber)]/50 bg-[var(--amber)]/10 px-3 py-2">
            <p className="text-sm font-bold text-[var(--amber)]">State UNVERIFIED — the server answered, but the re-read state does not match the intended state. Nothing is claimed here: the switch may or may not have changed.</p>
            <button type="button" onClick={onRecheck} className="mt-2 rounded-xl border border-[var(--amber)]/60 px-3 py-1.5 font-mono text-xs font-bold text-[var(--amber)]">Re-check current state</button>
          </div>
        )}

        <div className="mt-5 flex gap-2">
          <button
            type="button"
            disabled={!canConfirm}
            onClick={submit}
            className={`flex-1 rounded-xl px-4 py-2.5 font-mono text-sm font-bold text-white disabled:opacity-50 ${desc.tone === "engage" ? "bg-[var(--red)]" : "bg-[var(--amber)] !text-[#02131c]"}`}
          >
            {pending ? "Working…" : desc.confirmLabel}
          </button>
          <button type="button" disabled={pending} onClick={onCancel} className="rounded-xl border border-[var(--border)] px-4 py-2.5 font-mono text-sm text-[var(--dim)] disabled:opacity-50">Cancel</button>
        </div>
        <p className="mt-2 text-center font-mono text-[10px] text-[var(--dim)]">Operation {operationIdRef.current.slice(0, 13)}… — retries of this confirmation reuse the same operation, so a double-tap cannot flip the switch twice.</p>
      </div>
    </div>
  );
}
