ALTER TABLE account ADD COLUMN peak_equity REAL NOT NULL DEFAULT 100000;
--> statement-breakpoint
ALTER TABLE account ADD COLUMN day_start_equity REAL NOT NULL DEFAULT 100000;
--> statement-breakpoint
ALTER TABLE account ADD COLUMN day_anchor TEXT NOT NULL DEFAULT '';
--> statement-breakpoint
CREATE TABLE risk_settings (
  id INTEGER PRIMARY KEY,
  daily_loss_cap_pct REAL NOT NULL DEFAULT 2,
  daily_loss_cap_usd REAL NOT NULL DEFAULT 2000,
  max_drawdown_pct REAL NOT NULL DEFAULT 10,
  max_drawdown_usd REAL NOT NULL DEFAULT 10000,
  max_lot_per_trade REAL NOT NULL DEFAULT 1,
  max_total_lots REAL NOT NULL DEFAULT 3,
  max_open_positions INTEGER NOT NULL DEFAULT 10,
  max_trades_per_day INTEGER NOT NULL DEFAULT 50,
  sizing_mode TEXT NOT NULL DEFAULT 'risk_percent',
  sizing_risk_pct REAL NOT NULL DEFAULT 0.5,
  auto_kill INTEGER NOT NULL DEFAULT 1,
  updated_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE TABLE backtest_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  label TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT 'agent',
  agent_id INTEGER,
  agent_name TEXT NOT NULL DEFAULT '',
  strategy TEXT NOT NULL DEFAULT '',
  pairs TEXT NOT NULL DEFAULT '',
  range TEXT NOT NULL DEFAULT '6mo',
  interval TEXT NOT NULL DEFAULT '1d',
  starting_balance REAL NOT NULL DEFAULT 100000,
  ending_balance REAL NOT NULL DEFAULT 100000,
  net_pnl REAL NOT NULL DEFAULT 0,
  total_trades INTEGER NOT NULL DEFAULT 0,
  wins INTEGER NOT NULL DEFAULT 0,
  losses INTEGER NOT NULL DEFAULT 0,
  win_rate REAL NOT NULL DEFAULT 0,
  profit_factor REAL NOT NULL DEFAULT 0,
  max_drawdown REAL NOT NULL DEFAULT 0,
  max_drawdown_pct REAL NOT NULL DEFAULT 0,
  sharpe REAL NOT NULL DEFAULT 0,
  sortino REAL NOT NULL DEFAULT 0,
  avg_win REAL NOT NULL DEFAULT 0,
  avg_loss REAL NOT NULL DEFAULT 0,
  largest_win REAL NOT NULL DEFAULT 0,
  largest_loss REAL NOT NULL DEFAULT 0,
  expectancy REAL NOT NULL DEFAULT 0,
  equity_curve TEXT NOT NULL DEFAULT '[]',
  trades_json TEXT NOT NULL DEFAULT '[]',
  bars_used INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE TABLE equity_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  snapshot_date TEXT NOT NULL,
  balance REAL NOT NULL DEFAULT 0,
  equity REAL NOT NULL DEFAULT 0,
  starting_balance REAL NOT NULL DEFAULT 0,
  total_pnl REAL NOT NULL DEFAULT 0,
  daily_pnl REAL NOT NULL DEFAULT 0,
  drawdown_pct REAL NOT NULL DEFAULT 0,
  open_positions INTEGER NOT NULL DEFAULT 0,
  closed_trades INTEGER NOT NULL DEFAULT 0,
  wins INTEGER NOT NULL DEFAULT 0,
  win_rate REAL NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE INDEX idx_snapshots_date ON equity_snapshots(snapshot_date);
--> statement-breakpoint
CREATE INDEX idx_backtests_created ON backtest_runs(created_at);
