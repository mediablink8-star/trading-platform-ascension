ALTER TABLE risk_settings ADD COLUMN vol_sizing INTEGER NOT NULL DEFAULT 1;
--> statement-breakpoint
ALTER TABLE risk_settings ADD COLUMN guardian_veto_pct REAL NOT NULL DEFAULT 50;
--> statement-breakpoint
CREATE TABLE ai_decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id INTEGER,
  agent_name TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT '',
  pair TEXT NOT NULL DEFAULT '',
  vote TEXT NOT NULL DEFAULT 'hold',
  confidence REAL NOT NULL DEFAULT 0,
  reasoning TEXT NOT NULL DEFAULT '',
  model_name TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'nvidia',
  created_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE INDEX idx_ai_decisions_created ON ai_decisions(created_at);
--> statement-breakpoint
CREATE TABLE optimizer_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  label TEXT NOT NULL DEFAULT '',
  range TEXT NOT NULL DEFAULT '1y',
  pairs TEXT NOT NULL DEFAULT '',
  combos_tested INTEGER NOT NULL DEFAULT 0,
  folds INTEGER NOT NULL DEFAULT 0,
  survivors_json TEXT NOT NULL DEFAULT '[]',
  results_json TEXT NOT NULL DEFAULT '[]',
  discarded INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE TABLE paper_trials (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  label TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  weeks INTEGER NOT NULL DEFAULT 4,
  started_at INTEGER NOT NULL,
  ends_at INTEGER NOT NULL,
  ended_at INTEGER,
  start_balance REAL NOT NULL DEFAULT 0,
  start_equity REAL NOT NULL DEFAULT 0,
  start_closed_trades INTEGER NOT NULL DEFAULT 0,
  verdict TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
