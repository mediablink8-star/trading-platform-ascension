DROP TABLE IF EXISTS entries;
--> statement-breakpoint
CREATE TABLE agents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  endpoint_url TEXT NOT NULL DEFAULT '',
  api_key TEXT NOT NULL DEFAULT '',
  model_name TEXT NOT NULL DEFAULT '',
  strategy TEXT NOT NULL DEFAULT 'trend',
  pairs TEXT NOT NULL DEFAULT 'EUR/USD',
  timeframe TEXT NOT NULL DEFAULT 'M15',
  risk_percent REAL NOT NULL DEFAULT 1,
  lot_size REAL NOT NULL DEFAULT 0.1,
  max_positions INTEGER NOT NULL DEFAULT 3,
  stop_loss_pips INTEGER NOT NULL DEFAULT 30,
  take_profit_pips INTEGER NOT NULL DEFAULT 60,
  status TEXT NOT NULL DEFAULT 'paused',
  created_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE TABLE account (
  id INTEGER PRIMARY KEY,
  balance REAL NOT NULL DEFAULT 100000,
  starting_balance REAL NOT NULL DEFAULT 100000,
  kill_switch INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE TABLE positions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id INTEGER,
  agent_name TEXT NOT NULL DEFAULT 'Manual',
  pair TEXT NOT NULL,
  direction TEXT NOT NULL,
  lot_size REAL NOT NULL DEFAULT 0.1,
  entry_price REAL NOT NULL,
  close_price REAL,
  stop_loss REAL,
  take_profit REAL,
  pnl REAL NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'open',
  close_reason TEXT,
  opened_at INTEGER NOT NULL,
  closed_at INTEGER
);
--> statement-breakpoint
CREATE TABLE logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id INTEGER,
  agent_name TEXT NOT NULL DEFAULT 'SYSTEM',
  level TEXT NOT NULL DEFAULT 'info',
  message TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE TABLE market_state (
  id INTEGER PRIMARY KEY,
  data TEXT NOT NULL DEFAULT '{}',
  updated_at INTEGER NOT NULL
);
