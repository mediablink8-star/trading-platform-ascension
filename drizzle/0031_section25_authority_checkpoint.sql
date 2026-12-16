-- Section 25 (Priority-Zero Authority): durable authority checkpoint.
--
-- PROBLEM (R24-3 / L-AB-1 class): the §24 ledger replay proves the
-- freeze state is consistent with the transition ledger *as it
-- stands*. A raw-DB writer who rewinds BOTH the state and the ledger
-- to a consistent earlier prefix (delete the transitions, reset the
-- rows to v0/inactive with recomputed checksums, recreate the guard
-- trigger verbatim from public migration 0029) passes every local
-- check and executes an entry — the trigger-missing check was the
-- only barrier and it is forgeable with public text.
--
-- WHAT THIS TABLE IS: a second, independent record of the highest
-- authority-verified transition per scope. It advances ONLY when a
-- transition's authority receipt is stored (freeze.ts
-- submitTransitionReceipt / freezeAuthority.ts reconcile), i.e. only
-- for transitions the independent authority actually signed. The
-- in-transaction authority verification (freezeAuthority.ts
-- verifyFreezeAuthorityInTx) refuses any state whose ledger head is
-- BELOW this checkpoint: a rewind that deletes the receipted
-- transition leaves the checkpoint standing and is refused, and a
-- wipe-to-genesis leaves both the checkpoint and the orphan
-- freeze_engaged audit row standing.
--
-- WHAT IT IS NOT (honest limit): a raw-DB writer who ALSO deletes
-- this table's rows (and the orphan audit rows, and repairs the
-- audit hash chain, and restores the deleted triggers) produces a
-- state no local check can distinguish from genesis. That perfect
-- wipe is detectable ONLY by the deployed authority's full
-- cross-check (auditor read key), which is the L-AB-1 residual.
-- The checkpoint raises the forgery bar from "one consistent SQL
-- rewrite" to "a consistent rewrite of the state, the ledger, the
-- checkpoint, the audit chain AND the trigger inventory, with no
-- orphan behind" — and every one of those rewrites is itself
-- detectable by the independent authority.
--
-- Replay-safe: CREATE TABLE IF NOT EXISTS. No seed rows: a scope
-- with no receipted transition has no checkpoint row, which the
-- verifier reads as genesis (state must be v0/inactive with no
-- transitions and no orphan freeze audit rows).
CREATE TABLE IF NOT EXISTS `authority_checkpoint` (
  `scope`               text PRIMARY KEY NOT NULL
                        CHECK (`scope` IN ('global', 'forex', 'meme')),
  `last_transition_id`  text NOT NULL,
  `last_authority_seq`  integer NOT NULL CHECK (`last_authority_seq` >= 0),
  `updated_at`          integer NOT NULL
);
