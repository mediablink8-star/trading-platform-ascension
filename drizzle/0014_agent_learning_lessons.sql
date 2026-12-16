CREATE TABLE `agent_lessons` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`agent_id` integer,
	`agent_name` text DEFAULT '' NOT NULL,
	`role` text DEFAULT '' NOT NULL,
	`strategy` text DEFAULT '' NOT NULL,
	`position_id` integer NOT NULL,
	`pair` text NOT NULL,
	`direction` text DEFAULT '' NOT NULL,
	`agent_vote` text DEFAULT '' NOT NULL,
	`confidence` real DEFAULT 0 NOT NULL,
	`reasoning` text DEFAULT '' NOT NULL,
	`source` text DEFAULT '' NOT NULL,
	`pattern_key` text DEFAULT '' NOT NULL,
	`pattern_label` text DEFAULT '' NOT NULL,
	`entry_price` real DEFAULT 0 NOT NULL,
	`close_price` real DEFAULT 0 NOT NULL,
	`market_move_pips` real DEFAULT 0 NOT NULL,
	`pnl` real DEFAULT 0 NOT NULL,
	`outcome` text DEFAULT 'flat' NOT NULL,
	`close_reason` text DEFAULT '' NOT NULL,
	`lesson` text DEFAULT '' NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `meme_agent_lessons` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`agent_id` integer,
	`agent_name` text DEFAULT '' NOT NULL,
	`role` text DEFAULT '' NOT NULL,
	`strategy` text DEFAULT '' NOT NULL,
	`position_id` integer NOT NULL,
	`coin` text NOT NULL,
	`token_address` text DEFAULT '' NOT NULL,
	`direction` text DEFAULT '' NOT NULL,
	`agent_vote` text DEFAULT '' NOT NULL,
	`confidence` real DEFAULT 0 NOT NULL,
	`reasoning` text DEFAULT '' NOT NULL,
	`source` text DEFAULT '' NOT NULL,
	`pattern_key` text DEFAULT '' NOT NULL,
	`pattern_label` text DEFAULT '' NOT NULL,
	`entry_price` real DEFAULT 0 NOT NULL,
	`close_price` real DEFAULT 0 NOT NULL,
	`market_move_pct` real DEFAULT 0 NOT NULL,
	`pnl` real DEFAULT 0 NOT NULL,
	`outcome` text DEFAULT 'flat' NOT NULL,
	`close_reason` text DEFAULT '' NOT NULL,
	`lesson` text DEFAULT '' NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `agent_lessons_agent_idx` ON `agent_lessons` (`agent_id`);
--> statement-breakpoint
CREATE INDEX `agent_lessons_position_idx` ON `agent_lessons` (`position_id`);
--> statement-breakpoint
CREATE INDEX `meme_agent_lessons_agent_idx` ON `meme_agent_lessons` (`agent_id`);
--> statement-breakpoint
CREATE INDEX `meme_agent_lessons_position_idx` ON `meme_agent_lessons` (`position_id`);
