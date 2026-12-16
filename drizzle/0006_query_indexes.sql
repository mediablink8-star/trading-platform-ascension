CREATE INDEX IF NOT EXISTS idx_positions_status ON positions (status);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_positions_agent ON positions (agent_id);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_positions_closed_at ON positions (closed_at);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_equity_snapshots_date ON equity_snapshots (snapshot_date);
