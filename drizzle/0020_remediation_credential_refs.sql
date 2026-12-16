-- Migration 0020 — Remediation T-11 (credential separation), Rev 2.2.
-- ISOLATED ONLY. Never apply to the production database.
--
-- * agents.credential_ref: vault reference (vault://forex/<name>)
--   for the agent's NVIDIA API key. The legacy api_key column is
--   NOT dropped here: it stays readable only while no reference is
--   set for that row, as the migration path until the owner rotates
--   the chat-pasted key through the masked fields (Gate A11). Dropping
--   it is gated on that rotation.
-- * meme_agents.endpoint_url + credential_ref: Meme agents get their
--   OWN endpoint + credential reference and never borrow the Forex
--   key again (the v1.18 sharing is deleted in actions.ts).
--   Meme agents never had a plaintext key column, so there is no
--   legacy fallback: no endpoint/ref means fallback votes until the
--   owner configures them.
-- * broker_connections.credential_ref: vault reference for the MT5
--   password. The bridge key is NOT moved here: it is a
--   user-provisioned shared secret the owner must paste into the MT5
--   EA inputs (returned once at generation), and its vault handling
--   belongs to the T-12 broker work per the implementation plan.
--> statement-breakpoint

ALTER TABLE `agents` ADD COLUMN `credential_ref` text;
--> statement-breakpoint
ALTER TABLE `meme_agents` ADD COLUMN `endpoint_url` text NOT NULL DEFAULT '';
--> statement-breakpoint
ALTER TABLE `meme_agents` ADD COLUMN `credential_ref` text;
--> statement-breakpoint
ALTER TABLE `broker_connections` ADD COLUMN `credential_ref` text;
