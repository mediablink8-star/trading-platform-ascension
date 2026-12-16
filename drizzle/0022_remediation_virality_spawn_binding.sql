-- Migration 0022 — Section 12 Phase 2 (B-07 virality research binding), Rev 2.2 §11B.
-- ISOLATED ONLY. Never apply to the production database.
--
-- saveViralitySignals previously did a whole-table replace with nothing
-- binding the call to the Hype Scout research task (dedupeKey was
-- spawn-side only). The binding is now a server-recorded row:
--   virality_research_spawns: one row per recorded research spawn
--   (refreshVirality, or the tick's throttled maybeSpawnViralityResearch).
--   A save is accepted only while an unconsumed spawn younger than 2h
--   exists, and the save consumes it — one spawn authorises exactly one
--   save. No spawn row exists in a DB that has never run refreshVirality,
--   so writes fail closed there by design. A caller-supplied dedupeKey
--   is never trusted as authority (the SDK does not pass spawn metadata
--   into the action's args); it is only checked for equality when present.
--> statement-breakpoint

CREATE TABLE `virality_research_spawns` (
  `id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
  `dedupe_key` text NOT NULL DEFAULT 'meme-virality-research',
  `spawned_at` integer NOT NULL,
  `consumed_at` integer,
  `created_at` integer NOT NULL
);
