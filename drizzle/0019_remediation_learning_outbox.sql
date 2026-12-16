-- Migration 0019 — Remediation T-10 (learning hygiene), Rev 2.2 + C-8.5.
-- ISOLATED ONLY. Never apply to the production database.
--
-- * agent_lessons / meme_agent_lessons gain `superseded` (0/1).
--   Historical lesson rows are NOT rewritten in place: the
--   restatement marks every duplicate beyond the earliest row per
--   (decision_id, agent_id) as superseded, and the originals stay
--   visible as the inflated record beside the restated counts.
-- * decision_id backfill: lessons take the id of the decision that
--   produced their position (team_decisions / meme_decisions by
--   position_id). Solo trades have no council decision and keep
--   decision_id NULL (their exactly-once guard stays position-level);
--   manual trades never produced lessons.
-- * The 0016 UNIQUE(decision_id, agent_id) indexes are rebuilt as
--   partial indexes over superseded = 0, so superseded duplicates
--   can remain in the table without violating the constraint, while
--   the live writer can never insert a second live lesson for the
--   same (decision, agent). The writer treats a constraint hit as
--   already-done (see server/src/learning.ts).
--   Order matters: the old index is dropped BEFORE the backfill,
--   because populating decision_id on duplicate rows would violate
--   it before the duplicates can be marked superseded.
--> statement-breakpoint

ALTER TABLE `agent_lessons` ADD COLUMN `superseded` integer NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE `meme_agent_lessons` ADD COLUMN `superseded` integer NOT NULL DEFAULT 0;
--> statement-breakpoint
DROP INDEX IF EXISTS `agent_lessons_decision_agent_unique`;
--> statement-breakpoint
DROP INDEX IF EXISTS `meme_agent_lessons_decision_agent_unique`;
--> statement-breakpoint
UPDATE `agent_lessons` SET `decision_id` = (
  SELECT `id` FROM `team_decisions` WHERE `team_decisions`.`position_id` = `agent_lessons`.`position_id` LIMIT 1
) WHERE `decision_id` IS NULL AND EXISTS (
  SELECT 1 FROM `team_decisions` WHERE `team_decisions`.`position_id` = `agent_lessons`.`position_id`
);
--> statement-breakpoint
UPDATE `meme_agent_lessons` SET `decision_id` = (
  SELECT `id` FROM `meme_decisions` WHERE `meme_decisions`.`position_id` = `meme_agent_lessons`.`position_id` LIMIT 1
) WHERE `decision_id` IS NULL AND EXISTS (
  SELECT 1 FROM `meme_decisions` WHERE `meme_decisions`.`position_id` = `meme_agent_lessons`.`position_id`
);
--> statement-breakpoint
UPDATE `agent_lessons` SET `superseded` = 1 WHERE `decision_id` IS NOT NULL AND `id` NOT IN (
  SELECT MIN(`id`) FROM `agent_lessons` WHERE `decision_id` IS NOT NULL GROUP BY `decision_id`, `agent_id`
);
--> statement-breakpoint
UPDATE `meme_agent_lessons` SET `superseded` = 1 WHERE `decision_id` IS NOT NULL AND `id` NOT IN (
  SELECT MIN(`id`) FROM `meme_agent_lessons` WHERE `decision_id` IS NOT NULL GROUP BY `decision_id`, `agent_id`
);
--> statement-breakpoint
CREATE UNIQUE INDEX `agent_lessons_decision_agent_unique` ON `agent_lessons` (`decision_id`, `agent_id`) WHERE `decision_id` IS NOT NULL AND `superseded` = 0;
--> statement-breakpoint
CREATE UNIQUE INDEX `meme_agent_lessons_decision_agent_unique` ON `meme_agent_lessons` (`decision_id`, `agent_id`) WHERE `decision_id` IS NOT NULL AND `superseded` = 0;
