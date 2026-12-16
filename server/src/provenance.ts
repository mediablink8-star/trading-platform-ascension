/**
 * Council direction + guard veto evaluation (T-06/T-08, C-6, C-8.3).
 *
 * The guard (Guardian / Vol Shield) must NEVER determine the direction
 * against which its own veto is evaluated. The council-approved direction
 * is therefore computed from NON-GUARD votes only:
 * - HOLD counts as abstention (not a directional vote, not an oppose).
 * - No confidence weighting.
 * - Tie, or fewer than the approved minimum directional votes, yields
 *   direction NONE and the veto is NOT evaluated.
 * - The guard's own vote is then evaluated against that direction under
 *   VP-1..VP-8.
 *
 * Minimum directional votes: PROPOSED 2 (Rev 2.2 §T-06) — PENDING OWNER
 * APPROVAL. The constant is the proposed value, recorded as proposed.
 *
 * VP rules (Rev 2.2 §AT-08, aligned with the code-confirmed conditions
 * in RC-13):
 * - VP-1 live AI opposing vote, confidence >= 60 → veto.
 * - VP-2 live AI opposing vote, confidence < 60 → no veto.
 * - VP-3 live AI HOLD, confidence >= 90 → veto.
 * - VP-4 live AI HOLD, confidence < 90 → no veto.
 * - VP-5 fallback-sourced opposing vote → never vetoes.
 * - VP-6 fallback-sourced HOLD → never vetoes.
 * - VP-7 rule-based risk veto (risk hot: daily-loss or drawdown usage
 *   at/above the approved veto threshold) → veto when a non-guard
 *   directional vote opposes the direction and risk is hot. Threshold
 *   value is owner-approved policy (guardianVetoPct in risk settings);
 *   the caller supplies `riskHot` already evaluated against it.
 * - VP-8 volatility-spike veto (last move > 4x ATR) → veto regardless
 *   of the guard's vote.
 *
 * Rules-only execution (AT-13, C-8.3): a council whose provenance is
 * pure fallback (no live AI vote) may execute ONLY when the owner has
 * explicitly authorised rules-only execution. The authorisation is
 * re-checked inside executeEntry immediately before position insertion
 * (see execution.ts) — a decision that began while permission was
 * enabled must not execute after revocation. The provenance threshold
 * (the numeric live-AI share that counts as "AI-backed") is defined in
 * the pre-registered trial protocol and is UNKNOWN / PENDING OWNER
 * APPROVAL — no value is invented here; until it is frozen, provenance
 * is classified as 'ai' (all votes live), 'mixed' (at least one live
 * AI vote), or 'fallback' (zero live AI votes), and only 'fallback'
 * requires the rules-only authorisation.
 */

export type VoteLike = {
  agent: string;
  vote: "buy" | "sell" | "hold";
  confidence: number;
  source: "nvidia" | "fallback" | "research";
};

export const PROPOSED_MIN_DIRECTIONAL_VOTES = 2; // PENDING OWNER APPROVAL

export type DirectionOutcome =
  | { direction: "buy" | "sell"; buyVotes: number; sellVotes: number; abstentions: number }
  | { direction: "none"; buyVotes: number; sellVotes: number; abstentions: number; reason: string };

/**
 * Weighted variant of computeDirection: the council's learning weights
 * (a reinforced pattern counts more, a proven loser less) break ties
 * and lean the direction, but the guard is still excluded entirely and
 * HOLD still abstains. Head counts are reported alongside the weights
 * so the circularity check (AT-08) can verify the guard's exclusion.
 */
export function computeDirectionWeighted(
  votes: VoteLike[],
  guardName: string,
  weights: number[],
  minDirectionalVotes: number = PROPOSED_MIN_DIRECTIONAL_VOTES,
): DirectionOutcome & { buyWeight: number; sellWeight: number } {
  const nonGuard = votes
    .map((v, i) => ({ v, w: weights[i] ?? 1 }))
    .filter(({ v }) => v.agent !== guardName);
  const buyVotes = nonGuard.filter(({ v }) => v.vote === "buy").length;
  const sellVotes = nonGuard.filter(({ v }) => v.vote === "sell").length;
  const abstentions = nonGuard.filter(({ v }) => v.vote === "hold").length;
  const buyWeight = nonGuard.reduce((a, { v, w }) => a + (v.vote === "buy" ? w : 0), 0);
  const sellWeight = nonGuard.reduce((a, { v, w }) => a + (v.vote === "sell" ? w : 0), 0);
  if (buyWeight === sellWeight) {
    return { direction: "none", buyVotes, sellVotes, abstentions, buyWeight, sellWeight, reason: `weighted tie ${buyWeight}–${sellWeight} among non-guard votes` };
  }
  const leading = Math.max(buyVotes, sellVotes);
  if (leading < minDirectionalVotes) {
    return { direction: "none", buyVotes, sellVotes, abstentions, buyWeight, sellWeight, reason: `insufficient directional votes: leading side ${leading} < minimum ${minDirectionalVotes}` };
  }
  return { direction: buyWeight > sellWeight ? "buy" : "sell", buyVotes, sellVotes, abstentions, buyWeight, sellWeight };
}

/**
 * Compute the council-approved direction from non-guard votes only.
 * `guardName` is excluded entirely. HOLD = abstention.
 */
export function computeDirection(
  votes: VoteLike[],
  guardName: string,
  minDirectionalVotes: number = PROPOSED_MIN_DIRECTIONAL_VOTES,
): DirectionOutcome {
  const nonGuard = votes.filter((v) => v.agent !== guardName);
  const buyVotes = nonGuard.filter((v) => v.vote === "buy").length;
  const sellVotes = nonGuard.filter((v) => v.vote === "sell").length;
  const abstentions = nonGuard.filter((v) => v.vote === "hold").length;
  if (buyVotes === sellVotes) {
    return { direction: "none", buyVotes, sellVotes, abstentions, reason: `tie ${buyVotes}–${sellVotes} among non-guard votes` };
  }
  const leading = Math.max(buyVotes, sellVotes);
  if (leading < minDirectionalVotes) {
    return {
      direction: "none",
      buyVotes,
      sellVotes,
      abstentions,
      reason: `insufficient directional votes: leading side ${leading} < minimum ${minDirectionalVotes}`,
    };
  }
  return { direction: buyVotes > sellVotes ? "buy" : "sell", buyVotes, sellVotes, abstentions };
}

export type VetoEvaluation =
  | { veto: true; rule: string; reason: string }
  | { veto: false; rule: string | null; reason: string };

/**
 * Evaluate the guard's veto against an already-computed direction.
 * Callers MUST pass a direction computed by computeDirection() — never
 * a direction that included the guard's vote (the circularity check in
 * AT-08 verifies this: re-running computeDirection with the guard
 * included must not change the outcome used for the veto).
 */
export function evaluateGuardVeto(opts: {
  direction: "buy" | "sell" | "none";
  guardVote: VoteLike | null | undefined;
  guardName: string;
  riskHot: boolean;
  volSpike: boolean;
}): VetoEvaluation {
  if (opts.direction === "none") {
    return { veto: false, rule: null, reason: "no council direction — veto not evaluated" };
  }
  const { guardVote } = opts;
  // VP-8: volatility spike vetoes regardless of the guard's vote.
  if (opts.volSpike) {
    return { veto: true, rule: "VP-8", reason: `${opts.guardName} vetoed ${opts.direction.toUpperCase()} — volatility spike (last move > 4x ATR). No chasing spikes.` };
  }
  if (!guardVote) {
    return { veto: false, rule: null, reason: "guard cast no vote — no AI veto; rule-based vetoes evaluated separately" };
  }
  const opposing = guardVote.vote !== "hold" && guardVote.vote !== opts.direction;
  const isHold = guardVote.vote === "hold";
  // VP-5 / VP-6: fallback-sourced votes never veto.
  if (guardVote.source === "fallback") {
    return { veto: false, rule: "VP-5/VP-6", reason: "guard vote is fallback-sourced — fallback votes never veto" };
  }
  if (guardVote.source === "nvidia") {
    // VP-1: live AI opposing vote, confidence >= 60.
    if (opposing && guardVote.confidence >= 60) {
      return { veto: true, rule: "VP-1", reason: `${opts.guardName} (AI, ${guardVote.confidence}% confident) vetoed ${opts.direction.toUpperCase()} — ${guardVote.vote.toUpperCase()} vote` };
    }
    // VP-2: live AI opposing vote below 60.
    if (opposing) {
      return { veto: false, rule: "VP-2", reason: `guard opposing vote at ${guardVote.confidence}% is below the 60% veto threshold` };
    }
    // VP-3: live AI HOLD at >= 90.
    if (isHold && guardVote.confidence >= 90) {
      return { veto: true, rule: "VP-3", reason: `${opts.guardName} (AI, ${guardVote.confidence}% confident) vetoed ${opts.direction.toUpperCase()} by HOLD` };
    }
    // VP-4: live AI HOLD below 90.
    if (isHold) {
      return { veto: false, rule: "VP-4", reason: `guard HOLD at ${guardVote.confidence}% is below the 90% veto threshold` };
    }
    return { veto: false, rule: null, reason: "guard AI vote agrees with the council direction" };
  }
  // Research-sourced votes (Hype Scout class): never veto.
  return { veto: false, rule: null, reason: "guard vote is research-sourced — never vetoes" };
}

/** VP-7: rule-based risk veto. Evaluated independently of the guard's
 *  own vote content: it fires when risk is hot AND a non-guard
 *  directional vote opposes the council direction. */
export function evaluateRiskVeto(opts: {
  direction: "buy" | "sell" | "none";
  riskHot: boolean;
  hasOpposingNonGuardVote: boolean;
  guardName: string;
  riskDetail: string;
}): VetoEvaluation {
  if (opts.direction === "none") return { veto: false, rule: null, reason: "no council direction — veto not evaluated" };
  if (opts.riskHot && opts.hasOpposingNonGuardVote) {
    return { veto: true, rule: "VP-7", reason: `${opts.guardName} vetoed ${opts.direction.toUpperCase()} — risk is hot (${opts.riskDetail})` };
  }
  return { veto: false, rule: "VP-7", reason: "risk veto not triggered (risk not hot or no opposing non-guard vote)" };
}

export type Provenance = "ai" | "mixed" | "fallback";

/** Classify council provenance from the votes' sources. The numeric
 *  provenance threshold is UNKNOWN / PENDING OWNER APPROVAL; until it
 *  is frozen, classification is: all live → 'ai'; at least one live
 *  → 'mixed'; zero live → 'fallback'. */
export function classifyProvenance(votes: VoteLike[]): Provenance {
  if (votes.length === 0) return "fallback";
  const live = votes.filter((v) => v.source === "nvidia").length;
  if (live === votes.length) return "ai";
  if (live > 0) return "mixed";
  return "fallback";
}
