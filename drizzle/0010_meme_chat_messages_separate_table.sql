CREATE TABLE `meme_chat_messages` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`sender_type` text DEFAULT 'agent' NOT NULL,
	`sender_name` text DEFAULT '' NOT NULL,
	`agent_id` integer,
	`role` text DEFAULT '' NOT NULL,
	`text` text DEFAULT '' NOT NULL,
	`kind` text DEFAULT 'chat' NOT NULL,
	`source_key` text DEFAULT '' NOT NULL,
	`created_at` integer NOT NULL
);
