CREATE TABLE `meme_ai_decisions` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`agent_id` integer,
	`agent_name` text DEFAULT '' NOT NULL,
	`role` text DEFAULT '' NOT NULL,
	`coin` text DEFAULT '' NOT NULL,
	`vote` text DEFAULT 'hold' NOT NULL,
	`confidence` real DEFAULT 0 NOT NULL,
	`reasoning` text DEFAULT '' NOT NULL,
	`model_name` text DEFAULT '' NOT NULL,
	`source` text DEFAULT 'nvidia' NOT NULL,
	`created_at` integer NOT NULL
);
