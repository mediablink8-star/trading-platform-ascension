CREATE TABLE `widget_placements` (
	`instance_id` text PRIMARY KEY NOT NULL,
	`added_as` text DEFAULT '' NOT NULL,
	`server` text,
	`size` text DEFAULT '' NOT NULL,
	`created_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL
);
