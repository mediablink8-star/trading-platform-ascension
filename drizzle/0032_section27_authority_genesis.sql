-- Section 27 (R25-7 authority-config substitution / R24-3 rewind):
-- genesis ceremony + config integrity protection.
--
-- PROBLEM (R25-7, §26 red team J04, CONDITIONAL): the authority leg
-- verifies stored receipts against the PINNED public key — and the pin
-- comes from the runtime config (env / JSON file). An attacker who
-- writes the config BEFORE any victim-signed transition exists pins
-- their OWN key from the first transition: their authority signs the
-- forged release, the receipt pastes, the checkpoint is rewritten,
-- and the risk raise executes. The full-history leg (R25-6) cannot
-- trip, because there is no victim-signed history to contradict the
-- attacker key. J03 (victim-signed history present) is already
-- PREVENTED; J04 is the same attack on an attacker-born history.
--
-- WHAT THIS MIGRATION IS: the trust anchor the config alone cannot
-- be. `authority_genesis` records, per scope, the witnessed genesis
-- ceremony: the authority key (id + full public PEM + fingerprint)
-- that the OPERATOR ratified at deployment, pinned to the signed
-- authority head (seq + hash + signature) that was live at that
-- moment. The in-transaction leg (§27, freezeAuthority.ts) refuses
-- when (a) accepted transitions exist but no genesis row does — an
-- attacker-born history with no owner ratification; (b) the runtime
-- config key differs from the ratified fingerprint — a config/key
-- change after genesis, which fails closed until the owner
-- re-ratifies; (c) the genesis chain is broken. A genesis row is
-- created ONLY by the ceremony function (ratifyAuthorityGenesis);
-- the triggers below make the table append-only so a later DB writer
-- cannot silently replace the anchor.
--
-- KEY ROTATION (why versions + attestations, not UPDATE): a rotation
-- appends version N+1, and the new row must carry a rotation
-- attestation — the PREVIOUS key's signature over the canonical
-- rotation string (old keyId, new keyId, new fingerprint, new head
-- seq). Only the holder of the previous private key (the real
-- authority / KMS key owner) can mint it, so a DB writer cannot
-- forge a rotation to their own key: the leg verifies the attestation
-- against the previous version's stored public PEM. The FIRST row
-- (version 1) is the anchor and is never superseded except through
-- this chain. A rotation whose old key is lost or compromised cannot
-- be attested this way — that case needs a fresh witnessed genesis
-- (new deployment), not a local rewrite; see freezeAuthority.ts.
--
-- `authority_config_seen` is the config-write audit trail: every
-- config fingerprint the enforcement leg has run under, with
-- first/last seen timestamps. A key change after genesis leaves a
-- row here (forensic), and the leg's fingerprint-vs-genesis
-- comparison is the enforcement. The table is append-only except
-- for last-seen bookkeeping.
--
-- `authority_checkpoint` guard triggers (J02): the checkpoint table
-- had no guard at all — a direct UPDATE rewrote it to any transition
-- id and any seq. A checkpoint row may now only name a transition
-- that carries a stored authority receipt whose authoritySeq
-- matches, and may only move forward. A receipt-consistent rewrite
-- (the J04 shape: forged transition + attacker receipt + matching
-- seq) still passes this trigger — it is stopped by the genesis
-- check, not here; the trigger closes the ARBITRARY rewrite (J02).
--
-- HONEST LIMIT (unchanged, R24-3 perfect wipe): a DB writer who
-- ALSO drops these triggers (DDL), deletes the genesis rows and the
-- checkpoint rows and the orphan audit rows, and repairs the audit
-- hash chain produces a state no local check can distinguish from
-- genesis. That wipe is detectable ONLY by the auditor full
-- cross-check (verifyGenesisAgainstAuthority, read key), which
-- compares the local genesis record against the authority's own
-- log. The triggers raise the forgery bar from "one consistent SQL
-- rewrite" to "a consistent rewrite of the state, the ledger, the
-- checkpoint, the genesis chain AND the trigger inventory" — and
-- the trigger inventory itself is verified by verifyFullIntegrity
-- (EXPECTED_TRIGGERS), so a dropped trigger is a detected trigger.
--
-- Replay-safe: CREATE TABLE / TRIGGER IF NOT EXISTS. No seed rows:
-- a scope with no ceremony has no genesis row, which the leg reads
-- as "unratified history" when transitions exist, and as genuine
-- genesis (state must be v0/inactive) when none do.
CREATE TABLE IF NOT EXISTS `authority_genesis` (
  `scope`                    text NOT NULL
                             CHECK (`scope` IN ('global', 'forex', 'meme')),
  `version`                  integer NOT NULL CHECK (`version` >= 1),
  `key_id`                   text NOT NULL,
  `public_key_pem`           text NOT NULL,
  `public_key_fingerprint`   text NOT NULL CHECK (length(`public_key_fingerprint`) = 64),
  `genesis_authority_seq`    integer NOT NULL CHECK (`genesis_authority_seq` >= 0),
  `genesis_head_hash`        text NOT NULL,
  `genesis_head_authority_ts` text NOT NULL,
  `genesis_head_receipt_hash` text NOT NULL,
  `genesis_head_signature`   text NOT NULL,
  `rotation_attestation`     text,
  `ratified_by`              text NOT NULL,
  `ratified_at`              integer NOT NULL,
  PRIMARY KEY (`scope`, `version`)
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `authority_config_seen` (
  `fingerprint`  text PRIMARY KEY NOT NULL CHECK (length(`fingerprint`) = 64),
  `key_id`       text,
  `first_seen_at` integer NOT NULL,
  `last_seen_at`  integer NOT NULL,
  `seen_count`    integer NOT NULL CHECK (`seen_count` >= 1)
);
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS `gen_g_ins` BEFORE INSERT ON `authority_genesis` BEGIN
  SELECT RAISE(ABORT, 'authority_genesis: version must be exactly max+1 for the scope (genesis is append-only; the first row is version 1)')
  WHERE NEW.`version` <> COALESCE((SELECT MAX(`version`) FROM `authority_genesis` WHERE `scope` = NEW.`scope`), 0) + 1;
  SELECT RAISE(ABORT, 'authority_genesis: genesis_authority_seq must increase with each version (a re-ratification must pin a later authority head)')
  WHERE NEW.`genesis_authority_seq` <= COALESCE((SELECT `genesis_authority_seq` FROM `authority_genesis` WHERE `scope` = NEW.`scope` ORDER BY `version` DESC LIMIT 1), -1);
  SELECT RAISE(ABORT, 'authority_genesis: version 1 carries no rotation attestation; versions above 1 must carry one (signed by the previous key)')
  WHERE (NEW.`version` = 1 AND NEW.`rotation_attestation` IS NOT NULL) OR (NEW.`version` > 1 AND NEW.`rotation_attestation` IS NULL);
END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS `gen_g_upd` BEFORE UPDATE ON `authority_genesis` BEGIN
  SELECT RAISE(ABORT, 'authority_genesis: genesis rows are immutable - a key rotation appends a new version via the witnessed re-ratification ceremony, it never rewrites history');
END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS `gen_g_del` BEFORE DELETE ON `authority_genesis` BEGIN
  SELECT RAISE(ABORT, 'authority_genesis: genesis rows cannot be deleted - a wiped genesis is a rewind, not a repair');
END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS `ckpt_g_ins` BEFORE INSERT ON `authority_checkpoint` BEGIN
  SELECT RAISE(ABORT, 'authority_checkpoint: a checkpoint may only name a transition that carries a stored authority receipt whose authoritySeq matches')
  WHERE NOT EXISTS (SELECT 1 FROM `freeze_transitions` WHERE `transition_id` = NEW.`last_transition_id` AND `authority_receipt` IS NOT NULL AND CAST(json_extract(`authority_receipt`, '$.authoritySeq') AS INTEGER) = NEW.`last_authority_seq`);
END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS `ckpt_g_upd` BEFORE UPDATE ON `authority_checkpoint` BEGIN
  SELECT RAISE(ABORT, 'authority_checkpoint: checkpoint must advance forward-only to a receipted transition (direct rewrites are refused)')
  WHERE NEW.`last_authority_seq` <= OLD.`last_authority_seq` OR NOT EXISTS (SELECT 1 FROM `freeze_transitions` WHERE `transition_id` = NEW.`last_transition_id` AND `authority_receipt` IS NOT NULL AND CAST(json_extract(`authority_receipt`, '$.authoritySeq') AS INTEGER) = NEW.`last_authority_seq`);
END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS `ckpt_g_del` BEFORE DELETE ON `authority_checkpoint` BEGIN
  SELECT RAISE(ABORT, 'authority_checkpoint: checkpoint rows cannot be deleted - a wiped checkpoint is a rewind, not a repair');
END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS `cfgseen_g_upd` BEFORE UPDATE ON `authority_config_seen` BEGIN
  SELECT RAISE(ABORT, 'authority_config_seen: config audit rows are append-only except for last-seen bookkeeping')
  WHERE NEW.`fingerprint` <> OLD.`fingerprint` OR NEW.`key_id` IS NOT OLD.`key_id` OR NEW.`first_seen_at` <> OLD.`first_seen_at` OR NEW.`seen_count` < OLD.`seen_count`;
END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS `cfgseen_g_del` BEFORE DELETE ON `authority_config_seen` BEGIN
  SELECT RAISE(ABORT, 'authority_config_seen: config audit rows cannot be deleted');
END;
