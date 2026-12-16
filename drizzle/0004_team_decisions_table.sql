CREATE TABLE team_decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  pair TEXT NOT NULL,
  direction TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT 'no_consensus',
  reason TEXT NOT NULL DEFAULT '',
  votes_json TEXT NOT NULL DEFAULT '[]',
  position_id INTEGER,
  created_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE INDEX idx_team_decisions_created ON team_decisions(created_at);
