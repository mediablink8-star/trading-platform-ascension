CREATE TABLE `chat_messages` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`sender_type` text DEFAULT 'agent' NOT NULL,
	`sender_name` text DEFAULT '' NOT NULL,
	`agent_id` integer,
	`role` text DEFAULT '' NOT NULL,
	`text` text DEFAULT '' NOT NULL,
	`kind` text DEFAULT 'chat' NOT NULL,
	`source_key` text DEFAULT '' NOT NULL,
	`created_at` integer DEFAULT (cast((julianday('now') - 2440587.5)*86400000 as integer)) NOT NULL
);
--> statement-breakpoint
CREATE INDEX `chat_messages_created_idx` ON `chat_messages` (`created_at`);
--> statement-breakpoint
CREATE INDEX `chat_messages_source_key_idx` ON `chat_messages` (`source_key`);
