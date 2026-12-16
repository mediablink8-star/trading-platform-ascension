CREATE TABLE `meme_account` (
	`id` integer PRIMARY KEY NOT NULL,
	`balance` real DEFAULT 1000 NOT NULL,
	`starting_balance` real DEFAULT 1000 NOT NULL,
	`kill_switch` integer DEFAULT 0 NOT NULL,
	`peak_equity` real DEFAULT 1000 NOT NULL,
	`day_start_equity` real DEFAULT 1000 NOT NULL,
	`day_anchor` text DEFAULT '' NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `meme_risk_settings` (
	`id` integer PRIMARY KEY NOT NULL,
	`risk_pct_per_trade` real DEFAULT 0.5 NOT NULL,
	`daily_loss_cap_pct` real DEFAULT 3 NOT NULL,
	`max_drawdown_pct` real DEFAULT 8 NOT NULL,
	`max_position_usd` real DEFAULT 100 NOT NULL,
	`max_open_positions` integer DEFAULT 3 NOT NULL,
	`stop_loss_pct` real DEFAULT 8 NOT NULL,
	`take_profit_pct` real DEFAULT 20 NOT NULL,
	`auto_kill` integer DEFAULT 1 NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `meme_agents` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`name` text NOT NULL,
	`role` text DEFAULT '' NOT NULL,
	`description` text DEFAULT '' NOT NULL,
	`strategy` text DEFAULT 'momentum_surge' NOT NULL,
	`coins` text DEFAULT 'DOGE,SHIB,PEPE,BONK,WIF,FLOKI' NOT NULL,
	`status` text DEFAULT 'running' NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `meme_positions` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`agent_id` integer,
	`agent_name` text DEFAULT 'Manual' NOT NULL,
	`coin` text NOT NULL,
	`direction` text NOT NULL,
	`notional_usd` real DEFAULT 0 NOT NULL,
	`quantity` real DEFAULT 0 NOT NULL,
	`entry_price` real NOT NULL,
	`close_price` real,
	`stop_loss_price` real,
	`take_profit_price` real,
	`pnl` real DEFAULT 0 NOT NULL,
	`status` text DEFAULT 'open' NOT NULL,
	`close_reason` text,
	`opened_at` integer NOT NULL,
	`closed_at` integer
);
--> statement-breakpoint
CREATE TABLE `meme_decisions` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`coin` text NOT NULL,
	`direction` text DEFAULT '' NOT NULL,
	`outcome` text DEFAULT 'no_consensus' NOT NULL,
	`reason` text DEFAULT '' NOT NULL,
	`votes_json` text DEFAULT '[]' NOT NULL,
	`position_id` integer,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `meme_trials` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`label` text DEFAULT '' NOT NULL,
	`status` text DEFAULT 'active' NOT NULL,
	`weeks` integer DEFAULT 4 NOT NULL,
	`started_at` integer NOT NULL,
	`ends_at` integer NOT NULL,
	`ended_at` integer,
	`start_balance` real DEFAULT 0 NOT NULL,
	`start_equity` real DEFAULT 0 NOT NULL,
	`start_closed_trades` integer DEFAULT 0 NOT NULL,
	`verdict` text DEFAULT '' NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `meme_market_state` (
	`id` integer PRIMARY KEY NOT NULL,
	`data` text DEFAULT '{}' NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `meme_positions_status_idx` ON `meme_positions` (`status`);
--> statement-breakpoint
CREATE INDEX `meme_positions_agent_idx` ON `meme_positions` (`agent_id`);
