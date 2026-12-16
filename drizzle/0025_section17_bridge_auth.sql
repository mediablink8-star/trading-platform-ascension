-- Migration 0025 — Section 17 Task A: bridge authorisation hardening (P0).
--
-- THREAT (F-16F-03 / F-16F-04, §16): the MT5 bridge authenticated with a
-- bare shared secret. `assertBridgeAuth` compared one string and never
-- looked at the caller, so a peer viewer — or nobody at all — holding the
-- bridge key could rewrite the "real" FundedNext snapshot ($424,242
-- synced by a peer in §16, with no audit row), poll live orders, and
-- report fills. The key itself was returned in full on every
-- `getBroker` poll and on every `saveBrokerConnection`, so any
-- holder of a poll response held the credential. Requests were
-- replayable without limit: no request identity, no nonce, no expiry,
-- no integrity binding between the signature (there was none) and the
-- payload.
--
-- MECHANISM (bridge protocol v2 — see server/src/bridgeAuth.ts):
-- 1. `bridge_requests` — one durable row per bridge request, keyed by
--    `request_id` (PRIMARY KEY, so a concurrent duplicate insert fails
--    instead of double-applying). The row is the per-request intent +
--    outcome record: `status` received -> accepted -> completed/failed,
--    `payload_hash` (SHA-256 of the canonical payload), `result_json`
--    (the stored outcome a safe retry is served from). A claim stuck at
--    `accepted` is the recoverable record of an operation that was
--    accepted and then interrupted; a `failed` claim is the record of
--    one refused after acceptance. Status and action vocabularies are
--    CHECK-bound, same pattern as migration 0024.
-- 2. `broker_connections.bridge_last_nonce` + `bridge_nonce_epoch` —
--    the server-side replay state. A request's nonce must be strictly
--    greater than `bridge_last_nonce` within the current epoch, and the
--    advance is a conditional UPDATE (`... WHERE bridge_last_nonce <
--    :nonce`, 0 rows = reused/out-of-order nonce), so two concurrent
--    requests cannot both consume one nonce. Both columns live in the
--    database, so the state survives process restarts (a replay after
--    a restart still fails). Key rotation bumps the epoch and resets
--    the nonce to 0 — the EA's counter restarts with the new key.
-- 3. The bridge key itself is NOT rotated or re-hashed here: it stays
--    the HMAC signing key (never transmitted again after provisioning)
--    and is still stored in `broker_connections.bridge_key`. Moving it
--    to a vault reference is the standing vault-choice owner decision
--    (OPEN); this migration only stops it leaking through polling.
--
-- BACKWARD COMPATIBILITY: none, deliberately. The v1.11 EA sends the
-- bare key with no envelope; every such request is now rejected
-- (fail-closed). The v1.12 EA (MT5_EA_CODE) signs each request. The
-- bridge is currently dormant (waiting_for_ea — MT5 WebRequest blocked,
-- no sync ever landed), so no live flow breaks.
--> statement-breakpoint
CREATE TABLE `bridge_requests` (
	`request_id` text PRIMARY KEY NOT NULL,
	`device_id` text DEFAULT '' NOT NULL,
	`action` text NOT NULL CHECK (`action` IN ('bridgeSync', 'bridgePollOrders', 'bridgeReportExecution')),
	`nonce` integer NOT NULL CHECK (`nonce` >= 1),
	`epoch` integer DEFAULT 1 NOT NULL CHECK (`epoch` >= 1),
	`payload_hash` text DEFAULT '' NOT NULL,
	`status` text DEFAULT 'received' NOT NULL CHECK (`status` IN ('received', 'accepted', 'completed', 'failed')),
	`result_json` text DEFAULT '' NOT NULL,
	`created_at` integer DEFAULT (cast((julianday('now') - 2440587.5)*86400000 as integer)) NOT NULL,
	`updated_at` integer DEFAULT (cast((julianday('now') - 2440587.5)*86400000 as integer)) NOT NULL
);
--> statement-breakpoint
ALTER TABLE `broker_connections` ADD COLUMN `bridge_last_nonce` integer DEFAULT 0 NOT NULL;
--> statement-breakpoint
ALTER TABLE `broker_connections` ADD COLUMN `bridge_nonce_epoch` integer DEFAULT 1 NOT NULL;
