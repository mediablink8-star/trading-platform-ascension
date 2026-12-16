ALTER TABLE `team_decisions` ADD COLUMN `setup_json` text DEFAULT '' NOT NULL;
--> statement-breakpoint
ALTER TABLE `meme_decisions` ADD COLUMN `setup_json` text DEFAULT '' NOT NULL;
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `meme_virality_signals` (
  `id` integer PRIMARY KEY AUTOINCREMENT,
  `symbol` text NOT NULL DEFAULT '',
  `name` text NOT NULL DEFAULT '',
  `token_address` text NOT NULL DEFAULT '',
  `score` real NOT NULL DEFAULT 0,
  `summary` text NOT NULL DEFAULT '',
  `sources_json` text NOT NULL DEFAULT '[]',
  `created_at` integer NOT NULL
);
