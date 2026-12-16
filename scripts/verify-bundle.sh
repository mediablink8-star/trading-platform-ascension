#!/bin/bash
# Section 27/28 — deploy-step bundle check (A09 compensating control).
#
# Verifies that the server bundle the worker actually loads
# (server/dist/actions.js) contains the freeze-enforcement code.
# This is the check the §26 red team required in §13 condition 4:
# a deploy-step check that the loaded bundle enforces, failing the
# deploy if it does not.
#
# Usage:
#   scripts/verify-bundle.sh [path-to-bundle]
#   Default path: server/dist/actions.js (relative to the repo root,
#   resolved from this script's location).
#
# Exit 0: every enforcement marker is present in the bundle.
# Exit 1: the bundle is missing, unreadable, or any marker is absent.
# Exit 2: usage error.
#
# Markers (all 20 must be present):
#   §26/§27 A09 set:
#   MUTATION_REFUSED                 — the in-transaction refusal
#   effect_forbidden                 — MutationService effect check (§26 R25-1)
#   caller_unverified                — MutationService caller rules (§26 R25-2)
#   verifyTransitionReceiptHistory   — full-history receipt leg (§26 R25-6)
#   requireFreezeAuthorityAtStartup  — STRICT-OR-FAIL startup gate (§26 R25-3)
#   freeze_state_unverified_by_authority — authority-leg refusal reason
#   §28 set (R47-4: a §27-only marker set PASSes a bundle missing all
#   §28 enforcement; every §28 marker below is absent from the §27
#   dist 2ed82839… and from the 6d80338 baseline dist):
#   sealBridgeAuthentication         — sealed bridge mint (P07B)
#   verifyBridgeProofPayload         — bridge proof payload binding
#   consumeCallerProof               — proof single-use consumption
#   CONTENT_DIGEST_SHAPE             — ceremony content-digest binding
#                                      (mintCeremonyProof/ceremonyContentDigest
#                                      are tree-shaken out of this bundle:
#                                      freezeAuthority.ts is not in the
#                                      actions import graph)
#   captureSessions                  — capture-trigger write-set machinery
#   foreign trigger(s)               — foreign-trigger inventory refusal
#   DELEGATION_POLICY_REFUSAL        — D-02 delegation-disallowed policy
#   "backtest_run"                   — ungated inventory id 62 (quoted:
#   "backtest_delete"                  unquoted also matches the §27 audit
#   "optimizer_run"                    strings backtest_run_recorded etc.;
#                                      ids 62-64 as inventory ids)
#   balance: 0, startingBalance: 0, killSwitch: 1
#                                    — forex bootstrap zero + kill ON
#   killSwitch: 1, peakEquity: MEME_START_BALANCE
#                                    — meme bootstrap kill ON
#   §28 final set (source changed after the first §28 dist rebuild
#   553a13a4…; both markers below are absent from that dist, from
#   the §27 dist 2ed82839…, and from the 6d80338 baseline, so a
#   bundle built before these fixes FAILs):
#   isGenuineLegacy                  — 0016-backfilled legacy shape
#                                      recognition in ledgerVerify
#                                      (staging-rehearsal defect fix)
#   a captured sync proof may only land its own signed snapshot
#                                    — VAL-H18 bridge_sync_snapshot
#                                      payload binding (valfix)
#
# This script checks MARKER PRESENCE only. It does not prove the
# bundle was built from any particular source commit: pair it with
# the build record (exact command + source hash) in the section
# evidence.
#
# Publish-rebuild behaviour (determined-documentary, §28 W4,
# s28-publish-rebuild-determination.md): the artifact publish
# pipeline rebuilds server/dist/actions.js from source; it does not
# ship the committed dist as-is, and byte-identity with the
# committed dist is NOT guaranteed (bundler flags/Bun version may
# differ). The criterion after publish is therefore marker presence
# plus a recorded post-publish hash — not hash equality with the
# committed dist. This determination rests on the runtime's own
# pipeline documentation plus the production build record, not on
# an observed publish, so running this script against the
# production tree's server/dist/actions.js immediately after any
# publish (before any kill-switch/agent decision) remains
# MANDATORY, as does running it pre-publish on the tree being
# published. Fail the deploy on any missing marker.
set -u

MARKERS=(
  "MUTATION_REFUSED"
  "effect_forbidden"
  "caller_unverified"
  "verifyTransitionReceiptHistory"
  "requireFreezeAuthorityAtStartup"
  "freeze_state_unverified_by_authority"
  "sealBridgeAuthentication"
  "verifyBridgeProofPayload"
  "consumeCallerProof"
  "CONTENT_DIGEST_SHAPE"
  "captureSessions"
  "foreign trigger(s)"
  "DELEGATION_POLICY_REFUSAL"
  '"backtest_run"'
  '"backtest_delete"'
  '"optimizer_run"'
  "balance: 0, startingBalance: 0, killSwitch: 1"
  "killSwitch: 1, peakEquity: MEME_START_BALANCE"
  "isGenuineLegacy"
  "a captured sync proof may only land its own signed snapshot"
)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [ "$#" -gt 1 ]; then
  echo "usage: verify-bundle.sh [path-to-bundle]" >&2
  exit 2
fi

BUNDLE="${1:-${REPO_ROOT}/server/dist/actions.js}"

if [ ! -f "$BUNDLE" ]; then
  echo "FAIL: bundle not found: $BUNDLE" >&2
  exit 1
fi
if [ ! -r "$BUNDLE" ]; then
  echo "FAIL: bundle not readable: $BUNDLE" >&2
  exit 1
fi

missing=""
for marker in "${MARKERS[@]}"; do
  count="$(grep -c -F "$marker" "$BUNDLE" || true)"
  # grep -c prints 0 and exits 1 when there is no match; guard the
  # count so `set -u` + arithmetic stay safe.
  count="${count:-0}"
  if [ "$count" -lt 1 ]; then
    missing="$missing $marker"
    echo "MISSING marker: $marker (0 occurrences in $BUNDLE)"
  else
    echo "OK marker: $marker ($count occurrences)"
  fi
done

if [ -n "$missing" ]; then
  echo "FAIL: bundle $BUNDLE is missing enforcement markers:${missing} — refusing deploy (A09: stale bundle without freeze enforcement)" >&2
  exit 1
fi

sha="$(sha256sum "$BUNDLE" | awk '{print $1}')"
bytes="$(wc -c < "$BUNDLE" | tr -d ' ')"
echo "PASS: bundle $BUNDLE contains all ${#MARKERS[@]} enforcement markers (sha256=$sha, bytes=$bytes)"
exit 0
