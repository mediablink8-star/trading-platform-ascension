import { integer, real, sqliteTable, text } from "drizzle-orm/sqlite-core";

export const agents = sqliteTable("agents", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  name: text("name").notNull(),
  description: text("description").notNull().default(""),
  endpointUrl: text("endpoint_url").notNull().default(""),
  apiKey: text("api_key").notNull().default(""),
    credentialRef: text("credential_ref"),
modelName: text("model_name").notNull().default(""),
  strategy: text("strategy", { enum: ["trend", "mean_reversion", "breakout", "scalping", "grid", "momentum"] }).notNull().default("trend"),
  pairs: text("pairs").notNull().default("EUR/USD"),
  timeframe: text("timeframe").notNull().default("M15"),
  riskPercent: real("risk_percent").notNull().default(1),
  lotSize: real("lot_size").notNull().default(0.1),
  maxPositions: integer("max_positions").notNull().default(3),
  stopLossPips: integer("stop_loss_pips").notNull().default(30),
  takeProfitPips: integer("take_profit_pips").notNull().default(60),
  status: text("status", { enum: ["running", "paused", "stopped"] }).notNull().default("paused"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const account = sqliteTable("account", {
  id: integer("id").primaryKey(),
  balance: real("balance").notNull().default(100000),
  startingBalance: real("starting_balance").notNull().default(100000),
  killSwitch: integer("kill_switch").notNull().default(0),
  peakEquity: real("peak_equity").notNull().default(100000),
  dayStartEquity: real("day_start_equity").notNull().default(100000),
  dayAnchor: text("day_anchor").notNull().default(""),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const riskSettings = sqliteTable("risk_settings", {
  id: integer("id").primaryKey(),
  dailyLossCapPct: real("daily_loss_cap_pct").notNull().default(2),
  dailyLossCapUsd: real("daily_loss_cap_usd").notNull().default(2000),
  maxDrawdownPct: real("max_drawdown_pct").notNull().default(10),
  maxDrawdownUsd: real("max_drawdown_usd").notNull().default(10000),
  maxLotPerTrade: real("max_lot_per_trade").notNull().default(1),
  maxTotalLots: real("max_total_lots").notNull().default(3),
  maxOpenPositions: integer("max_open_positions").notNull().default(10),
  maxTradesPerDay: integer("max_trades_per_day").notNull().default(50),
  sizingMode: text("sizing_mode", { enum: ["fixed", "risk_percent"] }).notNull().default("risk_percent"),
  sizingRiskPct: real("sizing_risk_pct").notNull().default(0.5),
  volSizing: integer("vol_sizing").notNull().default(1),
  guardianVetoPct: real("guardian_veto_pct").notNull().default(50),
  autoKill: integer("auto_kill").notNull().default(1),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const backtestRuns = sqliteTable("backtest_runs", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  label: text("label").notNull().default(""),
  scope: text("scope", { enum: ["agent", "fleet", "custom"] }).notNull().default("agent"),
  agentId: integer("agent_id"),
  agentName: text("agent_name").notNull().default(""),
  strategy: text("strategy").notNull().default(""),
  pairs: text("pairs").notNull().default(""),
  range: text("range").notNull().default("6mo"),
  interval: text("interval").notNull().default("1d"),
  startingBalance: real("starting_balance").notNull().default(100000),
  endingBalance: real("ending_balance").notNull().default(100000),
  netPnl: real("net_pnl").notNull().default(0),
  totalTrades: integer("total_trades").notNull().default(0),
  wins: integer("wins").notNull().default(0),
  losses: integer("losses").notNull().default(0),
  winRate: real("win_rate").notNull().default(0),
  profitFactor: real("profit_factor").notNull().default(0),
  maxDrawdown: real("max_drawdown").notNull().default(0),
  maxDrawdownPct: real("max_drawdown_pct").notNull().default(0),
  sharpe: real("sharpe").notNull().default(0),
  sortino: real("sortino").notNull().default(0),
  avgWin: real("avg_win").notNull().default(0),
  avgLoss: real("avg_loss").notNull().default(0),
  largestWin: real("largest_win").notNull().default(0),
  largestLoss: real("largest_loss").notNull().default(0),
  expectancy: real("expectancy").notNull().default(0),
  equityCurve: text("equity_curve").notNull().default("[]"),
  tradesJson: text("trades_json").notNull().default("[]"),
  barsUsed: integer("bars_used").notNull().default(0),
  // Remediation 0018 (T-09): dataset-manifest columns. NULL manifest =
  // pre-rebuild run, labelled as such in reporting, never rewritten.
  // metricsJson holds the full AT-15 ValidatedMetrics (nulls preserved);
  // the legacy numeric profit_factor/sharpe/sortino columns are display
  // fallbacks only — gate decisions must read metrics_json.
  datasetManifestJson: text("dataset_manifest_json"),
  datasetHash: text("dataset_hash"),
  codeHash: text("code_hash"),
  costModelVersion: text("cost_model_version"),
  executionModelVersion: text("execution_model_version"),
  partitionJson: text("partition_json"),
  metricsJson: text("metrics_json"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const teamDecisions = sqliteTable("team_decisions", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  pair: text("pair").notNull(),
  direction: text("direction").notNull().default(""),
  outcome: text("outcome", { enum: ["executed", "vetoed", "no_consensus"] }).notNull().default("no_consensus"),
  reason: text("reason").notNull().default(""),
  votesJson: text("votes_json").notNull().default("[]"),
  // The analytics scorecard (trend / momentum / ATR regime / support-
  // resistance / activity / session / risk-reward) computed for this
  // deliberation, as JSON — the visible "why" behind an entry or a
  // rejection. "" for decisions recorded before scorecards existed.
  setupJson: text("setup_json").notNull().default(""),
  positionId: integer("position_id"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const equitySnapshots = sqliteTable("equity_snapshots", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  snapshotDate: text("snapshot_date").notNull(),
  balance: real("balance").notNull().default(0),
  equity: real("equity").notNull().default(0),
  startingBalance: real("starting_balance").notNull().default(0),
  totalPnl: real("total_pnl").notNull().default(0),
  dailyPnl: real("daily_pnl").notNull().default(0),
  drawdownPct: real("drawdown_pct").notNull().default(0),
  openPositions: integer("open_positions").notNull().default(0),
  closedTrades: integer("closed_trades").notNull().default(0),
  wins: integer("wins").notNull().default(0),
  winRate: real("win_rate").notNull().default(0),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const positions = sqliteTable("positions", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  agentId: integer("agent_id"),
  agentName: text("agent_name").notNull().default("Manual"),
  pair: text("pair").notNull(),
  direction: text("direction", { enum: ["buy", "sell"] }).notNull(),
  lotSize: real("lot_size").notNull().default(0.1),
  entryPrice: real("entry_price").notNull(),
  closePrice: real("close_price"),
  stopLoss: real("stop_loss"),
  takeProfit: real("take_profit"),
  pnl: real("pnl").notNull().default(0),
  status: text("status", { enum: ["open", "closed"] }).notNull().default("open"),
  closeReason: text("close_reason"),
  openedAt: integer("opened_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
  closedAt: integer("closed_at", { mode: "timestamp_ms" }),
  // Remediation 0016 (C-7/C-8.5): decision link (NULL for manual), globally
  // unique idempotency key, settlement claim id, execution origin.
  decisionId: integer("decision_id"),
  idempotencyKey: text("idempotency_key").notNull().default(""),
  settlementId: text("settlement_id"),
  origin: text("origin").notNull().default("council"),
  // Remediation 0017 (T-05/T-06/T-07): requested vs effective risk at
  // the stop (populated by sizeForRisk via executeEntry), conversion
  // record, entry-price provenance, and stop-close fill fields.
  requestedRiskUsd: real("requested_risk_usd"),
  effectiveRiskUsd: real("effective_risk_usd"),
  requestedRiskPct: real("requested_risk_pct"),
  effectiveRiskPct: real("effective_risk_pct"),
  monetaryRiskUsd: real("monetary_risk_usd"),
  conversionRate: real("conversion_rate"),
  conversionAt: integer("conversion_at", { mode: "timestamp_ms" }),
  priceSource: text("price_source"),
  priceAt: integer("price_at", { mode: "timestamp_ms" }),
  triggerPrice: real("trigger_price"),
  fillPrice: real("fill_price"),
  slippage: real("slippage"),
});

export const logs = sqliteTable("logs", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  agentId: integer("agent_id"),
  agentName: text("agent_name").notNull().default("SYSTEM"),
  level: text("level", { enum: ["info", "success", "warn", "error", "trade"] }).notNull().default("info"),
  message: text("message").notNull(),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const aiDecisions = sqliteTable("ai_decisions", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  agentId: integer("agent_id"),
  agentName: text("agent_name").notNull().default(""),
  role: text("role").notNull().default(""),
  pair: text("pair").notNull().default(""),
  vote: text("vote").notNull().default("hold"),
  confidence: real("confidence").notNull().default(0),
  reasoning: text("reasoning").notNull().default(""),
  modelName: text("model_name").notNull().default(""),
  source: text("source", { enum: ["nvidia", "fallback"] }).notNull().default("nvidia"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const optimizerRuns = sqliteTable("optimizer_runs", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  label: text("label").notNull().default(""),
  range: text("range").notNull().default("1y"),
  pairs: text("pairs").notNull().default(""),
  combosTested: integer("combos_tested").notNull().default(0),
  folds: integer("folds").notNull().default(0),
  survivorsJson: text("survivors_json").notNull().default("[]"),
  resultsJson: text("results_json").notNull().default("[]"),
  discarded: integer("discarded").notNull().default(0),
  // Remediation 0018 (T-09): same manifest columns as backtest_runs.
  datasetManifestJson: text("dataset_manifest_json"),
  datasetHash: text("dataset_hash"),
  codeHash: text("code_hash"),
  costModelVersion: text("cost_model_version"),
  executionModelVersion: text("execution_model_version"),
  partitionJson: text("partition_json"),
  metricsJson: text("metrics_json"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

/* Remediation 0018 (T-09 / C-8.7): frozen-manifest register. One row
 * per experiment identity (identity IS the complete manifest).
 * status 'sealed' = holdout not yet evaluated; 'evaluated' = the
 * single locked-variant evaluation has happened and no second
 * evaluation may be attached to this manifest. */
export const datasetManifests = sqliteTable("dataset_manifests", {
  manifestHash: text("manifest_hash").primaryKey(),
  manifestJson: text("manifest_json").notNull(),
  status: text("status", { enum: ["sealed", "evaluated"] }).notNull().default("sealed"),
  evaluatedVariantHash: text("evaluated_variant_hash"),
  evaluatedAt: integer("evaluated_at", { mode: "timestamp_ms" }),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const paperTrials = sqliteTable("paper_trials", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  label: text("label").notNull().default(""),
  status: text("status", { enum: ["active", "passed", "failed", "ended"] }).notNull().default("active"),
  weeks: integer("weeks").notNull().default(4),
  startedAt: integer("started_at", { mode: "timestamp_ms" }).notNull(),
  endsAt: integer("ends_at", { mode: "timestamp_ms" }).notNull(),
  endedAt: integer("ended_at", { mode: "timestamp_ms" }),
  startBalance: real("start_balance").notNull().default(0),
  startEquity: real("start_equity").notNull().default(0),
  startClosedTrades: integer("start_closed_trades").notNull().default(0),
  protocolHash: text("protocol_hash"),
  protocolJson: text("protocol_json"),
  minTrades: integer("min_trades"),
  minMonths: integer("min_months"),
  gateBStatus: text("gate_b_status", { enum: ["not_evaluated", "passed", "failed", "parameters_pending"] }).notNull().default("not_evaluated"),
  verdict: text("verdict").notNull().default(""),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const brokerConnections = sqliteTable("broker_connections", {
  id: integer("id").primaryKey(),
  broker: text("broker").notNull().default("FundedNext"),
  platform: text("platform").notNull().default("MT5"),
  plan: text("plan", { enum: ["stellar_2step", "stellar_1step", "stellar_lite", "other"] }).notNull().default("stellar_2step"),
  accountSize: real("account_size").notNull().default(15000),
  server: text("server").notNull().default(""),
  login: text("login").notNull().default(""),
  password: text("password").notNull().default(""),
  credentialRef: text("credential_ref"),
  eaAddonConfirmed: integer("ea_addon_confirmed").notNull().default(0),
  mode: text("mode", { enum: ["read_only", "live"] }).notNull().default("read_only"),
  executionEnabled: integer("execution_enabled").notNull().default(0),
  bridgeKey: text("bridge_key").notNull().default(""),
  // Section 17 Task A — bridge protocol v2 replay state (migration
  // 0025). bridge_last_nonce is the highest nonce accepted from the
  // registered bridge device within bridge_nonce_epoch; a request must
  // carry a strictly greater nonce in the current epoch. Key rotation
  // bumps the epoch and resets the nonce to 0. Both survive restarts
  // because they live in this row.
  bridgeLastNonce: integer("bridge_last_nonce").notNull().default(0),
  bridgeNonceEpoch: integer("bridge_nonce_epoch").notNull().default(1),
  safeRiskPct: real("safe_risk_pct").notNull().default(1),
  dailyGuardPct: real("daily_guard_pct").notNull().default(4),
  maxDrawdownGuardPct: real("max_drawdown_guard_pct").notNull().default(8),
  maxLotPerTrade: real("max_lot_per_trade").notNull().default(0.5),
  // Live snapshot — written ONLY by the MT5 EA bridge sync, never invented.
  liveBalance: real("live_balance"),
  liveEquity: real("live_equity"),
  liveMargin: real("live_margin"),
  liveFreeMargin: real("live_free_margin"),
  liveLeverage: integer("live_leverage"),
  livePositionsJson: text("live_positions_json").notNull().default("[]"),
  lastHeartbeatAt: integer("last_heartbeat_at", { mode: "timestamp_ms" }),
  verifiedAt: integer("verified_at", { mode: "timestamp_ms" }),
  dayStartEquity: real("day_start_equity").notNull().default(0),
  peakEquity: real("peak_equity").notNull().default(0),
  dayAnchor: text("day_anchor").notNull().default(""),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const brokerOrders = sqliteTable("broker_orders", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  paperPositionId: integer("paper_position_id"),
  agentName: text("agent_name").notNull().default(""),
  pair: text("pair").notNull(),
  direction: text("direction", { enum: ["buy", "sell"] }).notNull(),
  lotSize: real("lot_size").notNull().default(0.01),
  paperLotSize: real("paper_lot_size").notNull().default(0),
  stopLossPips: integer("stop_loss_pips").notNull().default(30),
  takeProfitPips: integer("take_profit_pips").notNull().default(60),
  stopLossPrice: real("stop_loss_price"),
  takeProfitPrice: real("take_profit_price"),
  // shadow = read-only mode: recorded, never sent to MT5.
  // pending = live mode, waiting for the EA to pick it up.
  status: text("status", { enum: ["shadow", "pending", "sent", "filled", "failed", "blocked"] }).notNull().default("shadow"),
  note: text("note").notNull().default(""),
  mt5Ticket: text("mt5_ticket").notNull().default(""),
  fillPrice: real("fill_price"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

/* Section 17 Task A — bridge request claims (migration 0025).
 * One durable row per bridge request, keyed by request_id (PRIMARY
 * KEY: a concurrent duplicate insert fails instead of double-applying).
 * The row is the per-request intent + outcome record the hash-chained
 * audit log cannot carry at a 5-second heartbeat cadence (a chain event
 * per sync would grow the chain ~17k rows/day and make every
 * assertAuditWritable chain verification in the programme O(chain)):
 *   received  — envelope verified, request claimed (intent recorded)
 *   accepted  — nonce advanced + audit gate passed, mutation authorised
 *   completed — mutation applied, result_json holds the stored outcome
 *               a safe retry is served from (idempotent replay)
 *   failed    — refused or failed after acceptance (recoverable record)
 * A claim stuck at `accepted` means the operation was accepted and then
 * interrupted (crash between acceptance and mutation); a retry uses a
 * fresh requestId + nonce, and the stale claim stays as the evidence.
 * No secret is ever stored here: payload_hash is a SHA-256, result_json
 * holds only the action's public response. */
export const bridgeRequests = sqliteTable("bridge_requests", {
  requestId: text("request_id").primaryKey(),
  deviceId: text("device_id").notNull().default(""),
  action: text("action", { enum: ["bridgeSync", "bridgePollOrders", "bridgeReportExecution"] }).notNull(),
  nonce: integer("nonce").notNull(),
  epoch: integer("epoch").notNull().default(1),
  payloadHash: text("payload_hash").notNull().default(""),
  status: text("status", { enum: ["received", "accepted", "completed", "failed"] }).notNull().default("received"),
  resultJson: text("result_json").notNull().default(""),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const chatMessages = sqliteTable("chat_messages", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  // user = the account owner; agent = one of the fleet; system = meeting /
  // group events (call started, call ended).
  senderType: text("sender_type", { enum: ["user", "agent", "system"] }).notNull().default("agent"),
  senderName: text("sender_name").notNull().default(""),
  agentId: integer("agent_id"),
  role: text("role").notNull().default(""),
  text: text("text").notNull().default(""),
  // chat = a normal message; vote = a real recorded council vote turned
  // into a message; council = a real council decision; meeting = a voice
  // meeting event / spoken briefing line.
  kind: text("kind", { enum: ["chat", "vote", "council", "meeting", "system"] }).notNull().default("chat"),
  // Dedupe key for messages materialised from real records
  // (e.g. "ai:123" for an ai_decisions row, "team:45" for a council
  // decision) so the group thread never repeats the same vote twice.
  sourceKey: text("source_key").notNull().default(""),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

/* ---------------- Meme portfolio — FULLY SEPARATE from Forex ----------------
   Own account, own agent team, own strategy set, own positions, own risk
   controls and own proof trial. Nothing in these tables is read or written
   by the Forex engine, and nothing here touches the Forex tables. */

export const memeAccount = sqliteTable("meme_account", {
  id: integer("id").primaryKey(),
  balance: real("balance").notNull().default(1000),
  startingBalance: real("starting_balance").notNull().default(1000),
  killSwitch: integer("kill_switch").notNull().default(0),
  peakEquity: real("peak_equity").notNull().default(1000),
  dayStartEquity: real("day_start_equity").notNull().default(1000),
  dayAnchor: text("day_anchor").notNull().default(""),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const memeRiskSettings = sqliteTable("meme_risk_settings", {
  id: integer("id").primaryKey(),
  // Tighter than Forex, sized for meme volatility: half a percent of the
  // meme equity at risk per trade, hard caps on position size and count.
  riskPctPerTrade: real("risk_pct_per_trade").notNull().default(0.5),
  dailyLossCapPct: real("daily_loss_cap_pct").notNull().default(3),
  maxDrawdownPct: real("max_drawdown_pct").notNull().default(8),
  maxPositionUsd: real("max_position_usd").notNull().default(100),
  maxOpenPositions: integer("max_open_positions").notNull().default(3),
  stopLossPct: real("stop_loss_pct").notNull().default(8),
  takeProfitPct: real("take_profit_pct").notNull().default(20),
  autoKill: integer("auto_kill").notNull().default(1),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const memeAgents = sqliteTable("meme_agents", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  name: text("name").notNull(),
  role: text("role").notNull().default(""),
  endpointUrl: text("endpoint_url").notNull().default(""),
  credentialRef: text("credential_ref"),
  description: text("description").notNull().default(""),
  strategy: text("strategy", { enum: ["momentum_surge", "breakout_chase", "dip_sniper", "volatility_guard", "virality_scout"] }).notNull().default("momentum_surge"),
  coins: text("coins").notNull().default("DOGE,SHIB,PEPE,BONK,WIF,FLOKI"),
  status: text("status", { enum: ["running", "paused", "stopped"] }).notNull().default("running"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const memePositions = sqliteTable("meme_positions", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  agentId: integer("agent_id"),
  agentName: text("agent_name").notNull().default("Manual"),
  coin: text("coin").notNull(),
  // Solana mint for positions opened on a fresh PumpFun launch ("" for the
  // six established coins) — lets the engine price the position by mint
  // long after the launch leaves the latest-profiles feed.
  tokenAddress: text("token_address").notNull().default(""),
  direction: text("direction", { enum: ["buy", "sell"] }).notNull(),
  notionalUsd: real("notional_usd").notNull().default(0),
  quantity: real("quantity").notNull().default(0),
  entryPrice: real("entry_price").notNull(),
  closePrice: real("close_price"),
  stopLossPrice: real("stop_loss_price"),
  takeProfitPrice: real("take_profit_price"),
  pnl: real("pnl").notNull().default(0),
  status: text("status", { enum: ["open", "closed"] }).notNull().default("open"),
  closeReason: text("close_reason"),
  openedAt: integer("opened_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
  closedAt: integer("closed_at", { mode: "timestamp_ms" }),
  // Remediation 0016 (C-7/C-8.5): see positions.
  decisionId: integer("decision_id"),
  idempotencyKey: text("idempotency_key").notNull().default(""),
  settlementId: text("settlement_id"),
  origin: text("origin").notNull().default("council"),
  // Remediation 0017 (T-05/T-06/T-07): as on positions.
  requestedRiskUsd: real("requested_risk_usd"),
  effectiveRiskUsd: real("effective_risk_usd"),
  requestedRiskPct: real("requested_risk_pct"),
  effectiveRiskPct: real("effective_risk_pct"),
  monetaryRiskUsd: real("monetary_risk_usd"),
  conversionRate: real("conversion_rate"),
  conversionAt: integer("conversion_at", { mode: "timestamp_ms" }),
  priceSource: text("price_source"),
  priceAt: integer("price_at", { mode: "timestamp_ms" }),
  triggerPrice: real("trigger_price"),
  fillPrice: real("fill_price"),
  slippage: real("slippage"),
});

export const memeDecisions = sqliteTable("meme_decisions", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  coin: text("coin").notNull(),
  direction: text("direction").notNull().default(""),
  outcome: text("outcome", { enum: ["executed", "vetoed", "no_consensus"] }).notNull().default("no_consensus"),
  reason: text("reason").notNull().default(""),
  votesJson: text("votes_json").notNull().default("[]"),
  // The meme analytics scorecard for this deliberation, as JSON (see
  // team_decisions.setupJson). "" for older decisions.
  setupJson: text("setup_json").notNull().default(""),
  positionId: integer("position_id"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

/* Virality research — written ONLY by the Hype Scout research task via
   saveViralitySignals, from real X / web sources it actually read. Each
   row is one token the research found going viral, with a 0–100 score,
   a plain summary and the source links as evidence. The meme council
   reads these rows (fresh ones only) as a confluence factor and as the
   Hype Scout agent's vote basis. Meme-server only; Forex never reads
   this table. */
export const memeViralitySignals = sqliteTable("meme_virality_signals", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  symbol: text("symbol").notNull().default(""),
  name: text("name").notNull().default(""),
  tokenAddress: text("token_address").notNull().default(""),
  score: real("score").notNull().default(0),
  summary: text("summary").notNull().default(""),
  sourcesJson: text("sources_json").notNull().default("[]"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

/* Remediation 0022 (Section 12 Phase 2, B-07): Hype Scout research
 * spawn records. One row per recorded research spawn (refreshVirality
 * or the tick's throttled spawn). saveViralitySignals accepts a write
 * ONLY while an unconsumed spawn younger than 2h exists, and consumes
 * it — one spawn authorises exactly one save. The dedupeKey is spawn
 * metadata the SDK does not pass into the action's args, so it is
 * stored here server-side rather than trusted from the caller. */
export const viralityResearchSpawns = sqliteTable("virality_research_spawns", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  dedupeKey: text("dedupe_key").notNull().default("meme-virality-research"),
  spawnedAt: integer("spawned_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
  consumedAt: integer("consumed_at", { mode: "timestamp_ms" }),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const memeTrials = sqliteTable("meme_trials", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  label: text("label").notNull().default(""),
  status: text("status", { enum: ["active", "passed", "failed", "ended"] }).notNull().default("active"),
  weeks: integer("weeks").notNull().default(4),
  startedAt: integer("started_at", { mode: "timestamp_ms" }).notNull(),
  endsAt: integer("ends_at", { mode: "timestamp_ms" }).notNull(),
  endedAt: integer("ended_at", { mode: "timestamp_ms" }),
  startBalance: real("start_balance").notNull().default(0),
  startEquity: real("start_equity").notNull().default(0),
  startClosedTrades: integer("start_closed_trades").notNull().default(0),
  protocolHash: text("protocol_hash"),
  protocolJson: text("protocol_json"),
  minTrades: integer("min_trades"),
  minMonths: integer("min_months"),
  gateBStatus: text("gate_b_status", { enum: ["not_evaluated", "passed", "failed", "parameters_pending"] }).notNull().default("not_evaluated"),
  verdict: text("verdict").notNull().default(""),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const memeAiDecisions = sqliteTable("meme_ai_decisions", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  agentId: integer("agent_id"),
  agentName: text("agent_name").notNull().default(""),
  role: text("role").notNull().default(""),
  coin: text("coin").notNull().default(""),
  vote: text("vote").notNull().default("hold"),
  confidence: real("confidence").notNull().default(0),
  reasoning: text("reasoning").notNull().default(""),
  modelName: text("model_name").notNull().default(""),
  source: text("source", { enum: ["nvidia", "fallback"] }).notNull().default("nvidia"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const memeChatMessages = sqliteTable("meme_chat_messages", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  senderType: text("sender_type", { enum: ["user", "agent", "system"] }).notNull().default("agent"),
  senderName: text("sender_name").notNull().default(""),
  agentId: integer("agent_id"),
  role: text("role").notNull().default(""),
  text: text("text").notNull().default(""),
  kind: text("kind", { enum: ["chat", "vote", "council", "meeting", "system"] }).notNull().default("chat"),
  sourceKey: text("source_key").notNull().default(""),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const memeMarketState = sqliteTable("meme_market_state", {
  id: integer("id").primaryKey(),
  data: text("data").notNull().default("{}"),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

/* ---------------- Home-screen widget placements ----------------
   One row per placed home-screen widget, keyed by the host's placement
   id (`hatch_instance`). The phone's widget picker offers ONE widget
   for this whole workspace (the "Trading Platform" / Forex entry) —
   there is no separate Meme Server entry to add — so every placed
   widget arrives as the Forex widget. The widget itself registers its
   placement here on each render; the user's per-placement server
   choice (`server`, null = follow the entry it was added as) is what
   lets one placed widget show the Meme Server instead. Display state
   only: no trading data lives in this table. */

export const widgetPlacements = sqliteTable("widget_placements", {
  instanceId: text("instance_id").primaryKey(),
  // The `hatch_widget` id the host sent for this placement ("account",
  // "meme", "default", …) — which picker entry it was added as.
  addedAs: text("added_as").notNull().default(""),
  // The user's saved choice for this placement; null = show the server
  // of the entry it was added as.
  server: text("server", { enum: ["forex", "meme"] }),
  size: text("size").notNull().default(""),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
  lastSeenAt: integer("last_seen_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const marketState = sqliteTable("market_state", {
  id: integer("id").primaryKey(),
  data: text("data").notNull().default("{}"),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

/* ---------------- Remediation 0016 (T-02/T-03/T-04) ----------------
   Exposure ledgers are maintained ONLY by position triggers (F-01/A2).
   Application code must never INSERT/UPDATE/DELETE exposure_ledger,
   currency_exposure_ledger or ledger_permit. Audit events are append-only;
   the hash chain is computed by the app (see server/src/execution.ts). */
export const exposureLedger = sqliteTable("exposure_ledger", {
  server: text("server").primaryKey(),
  openCount: integer("open_count").notNull().default(0),
  totalLots: real("total_lots").notNull().default(0),
  totalNotionalUsd: real("total_notional_usd").notNull().default(0),
});

export const currencyExposureLedger = sqliteTable("currency_exposure_ledger", {
  server: text("server").notNull(),
  currency: text("currency").notNull(),
  netUsd: real("net_usd").notNull().default(0),
  grossUsd: real("gross_usd").notNull().default(0),
});

export const ledgerPermit = sqliteTable("ledger_permit", {
  flag: integer("flag").primaryKey(),
});

/* Remediation 0024 (12A-35): permission-write permit. Single-row flag,
 * 0 at rest. SEPARATE from ledger_permit: a ledger maintenance window
 * must never be leverageable into a permission write. Raised ONLY by
 * setExecutionPermission (server/src/actions.ts) around the audit-first
 * permission write; the perm_g_ins / perm_g_upd guard triggers require
 * it AND a matching execution_permission_set audit event. It is a
 * REFCOUNT (trigger checks flag >= 1), not a boolean: the app flips it
 * across awaits, where concurrent legitimate owner changes can nest.
 * Application code must never INSERT/UPDATE/DELETE permission_permit
 * directly. */
export const permissionPermit = sqliteTable("permission_permit", {
  flag: integer("flag").primaryKey(),
});

export const executionRequests = sqliteTable("execution_requests", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  idempotencyKey: text("idempotency_key").notNull(),
  server: text("server").notNull(),
  decisionId: integer("decision_id"),
  asset: text("asset").notNull().default(""),
  direction: text("direction").notNull().default(""),
  origin: text("origin").notNull().default("council"),
  status: text("status", { enum: ["pending", "committed", "rejected"] }).notNull().default("pending"),
  positionId: integer("position_id"),
  rejectionReason: text("rejection_reason"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const settlementOutbox = sqliteTable("settlement_outbox", {
  settlementId: text("settlement_id").primaryKey(),
  server: text("server").notNull(),
  positionId: integer("position_id").notNull(),
  pnl: real("pnl").notNull().default(0),
  closePrice: real("close_price"),
  closeReason: text("close_reason"),
  status: text("status", { enum: ["pending", "processed"] }).notNull().default("pending"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
  processedAt: integer("processed_at", { mode: "timestamp_ms" }),
});

/* Remediation 0026 (Section 17 Task B): emergency audit outbox.
 * One row per protective (Class 1) audit event that could not be
 * written to audit_events when it happened because the audit
 * authority was unavailable. Append-only evidence: rows are never
 * deleted and their payload columns are never updated — only the
 * reconciliation bookkeeping columns (status / local_seq /
 * authority_seq / receipt / attempts / last_error / reconciled_at)
 * change, and only via reconcileEmergencyOutbox. See migration 0026
 * and server/src/emergencyOutbox.ts. */
export const emergencyOutbox = sqliteTable("emergency_outbox", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  eventId: text("event_id").notNull().unique(),
  actor: text("actor").notNull().default("system"),
  action: text("action").notNull(),
  entity: text("entity").notNull().default(""),
  entityId: integer("entity_id"),
  beforeJson: text("before_json").notNull().default(""),
  afterJson: text("after_json").notNull().default(""),
  prevHash: text("prev_hash").notNull().default(""),
  hash: text("hash").notNull().default(""),
  status: text("status", { enum: ["pending", "reconciled"] }).notNull().default("pending"),
  localSeq: integer("local_seq"),
  authoritySeq: integer("authority_seq"),
  receipt: text("receipt"),
  attempts: integer("attempts").notNull().default(0),
  lastError: text("last_error"),
  // §17 Task B (migration 0027): the exact authority-submission
  // parameters (prevHash + clientTs) recorded BEFORE the first submit
  // attempt, so a retry after a lost acknowledgement reproduces the
  // original submission byte-for-byte and the authority returns the
  // original receipt instead of a 409 "different content" conflict.
  submittedPrevHash: text("submitted_prev_hash"),
  submittedClientTs: text("submitted_client_ts"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
  reconciledAt: integer("reconciled_at", { mode: "timestamp_ms" }),
});

export const auditEvents = sqliteTable("audit_events", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  seq: integer("seq").notNull(),
  // §19 (migration 0028): stable event id = the MutationService operation
  // id, for intent↔audit linking and authority dedupe. Nullable: pre-0028
  // rows have NULL (no backfill — history is never rewritten).
  eventId: text("event_id").unique(),
  actor: text("actor").notNull().default("system"),
  action: text("action").notNull(),
  entity: text("entity").notNull().default(""),
  entityId: integer("entity_id"),
  beforeJson: text("before_json").notNull().default(""),
  afterJson: text("after_json").notNull().default(""),
  prevHash: text("prev_hash").notNull().default(""),
  hash: text("hash").notNull().default(""),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

/* Section 19 (Hybrid D, migration 0028): durable operation intents for
 * exactly-once effect, and the owner-intent risk baseline (REM-14).
 * Baseline rows are seeded 'proposed' — a proposal for owner ratification
 * (D-18.11), not ratified policy. */
export const operationIntents = sqliteTable("operation_intents", {
  operationId: text("operation_id").primaryKey(),
  actor: text("actor").notNull().default("system"),
  action: text("action").notNull(),
  target: text("target").notNull().default(""),
  payloadJson: text("payload_json").notNull().default(""),
  state: text("state").notNull().default("pending"),
  resultJson: text("result_json"),
  auditEventId: text("audit_event_id"),
  authorityReceiptJson: text("authority_receipt_json"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

/* Section 23 (freeze authority, migration 0029): the authoritative
 * freeze record — one row per scope (global / forex / meme) — and the
 * append-only ledger of every transition attempt. Seeded by the
 * migration only; runtime code never inserts a missing freeze row
 * (F-5). See server/src/freeze.ts. */
export const freezeState = sqliteTable("freeze_state", {
  scope: text("scope").primaryKey(), // 'global' | 'forex' | 'meme'
  active: integer("active").notNull().default(0), // 0 | 1
  version: integer("version").notNull().default(0),
  activatedAt: integer("activated_at", { mode: "timestamp_ms" }),
  activatedBy: text("activated_by"),
  activatedByClass: text("activated_by_class"),
  reason: text("reason").notNull().default(""),
  operationId: text("operation_id"),
  checksum: text("checksum").notNull().default(""),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const freezeTransitions = sqliteTable("freeze_transitions", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  transitionId: text("transition_id").notNull().unique(),
  scope: text("scope").notNull(),
  prevActive: integer("prev_active").notNull(),
  newActive: integer("new_active").notNull(),
  prevVersion: integer("prev_version").notNull(),
  newVersion: integer("new_version").notNull(),
  actor: text("actor").notNull(),
  actorId: text("actor_id"),
  callerClass: text("caller_class").notNull(),
  reason: text("reason").notNull().default(""),
  operationId: text("operation_id").notNull(),
  result: text("result").notNull(), // 'accepted' | 'refused' | 'replayed' | 'quarantined' (§27 R26-1 recovery)
  refusalReason: text("refusal_reason"),
  auditSeq: integer("audit_seq"),
  authorityReceipt: text("authority_receipt"),
  requestEvidenceJson: text("request_evidence_json").notNull().default("{}"),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const riskIntentBaseline = sqliteTable("risk_intent_baseline", {
  server: text("server").primaryKey(),
  riskPctPerTrade: real("risk_pct_per_trade"),
  dailyLossCapPct: real("daily_loss_cap_pct"),
  maxDrawdownPct: real("max_drawdown_pct"),
  maxPositionUsd: real("max_position_usd"),
  maxLotPerTrade: real("max_lot_per_trade"),
  status: text("status").notNull().default("proposed"),
  ratifiedBy: text("ratified_by"),
  ratifiedAt: integer("ratified_at", { mode: "timestamp_ms" }),
  notes: text("notes").notNull().default(""),
});

/* Remediation 0017 (T-07/T-08): overshoot circuit-breaker ledger.
 * breaker_trips is APPEND-ONLY — trip counts are derived from these
 * rows, never from a mutable counter a reset could clear. A reset
 * changes blocking state only (breaker_resets). */
export const breakerTrips = sqliteTable("breaker_trips", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  server: text("server").notNull(),
  asset: text("asset").notNull(),
  assetClass: text("asset_class").notNull(),
  scope: text("scope", { enum: ["asset", "class", "platform"] }).notNull(),
  overshootRatio: real("overshoot_ratio"),
  triggerPrice: real("trigger_price"),
  fillPrice: real("fill_price"),
  entryPrice: real("entry_price"),
  launchMovePct: real("launch_move_pct"),
  positionId: integer("position_id"),
  trippedAt: integer("tripped_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const breakerResets = sqliteTable("breaker_resets", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  scope: text("scope", { enum: ["asset", "class", "platform"] }).notNull(),
  server: text("server"),
  asset: text("asset"),
  assetClass: text("asset_class"),
  actor: text("actor").notNull(),
  reason: text("reason").notNull(),
  defectNotConfirmedAcknowledged: integer("defect_not_confirmed_acknowledged").notNull().default(0),
  evidenceReviewed: integer("evidence_reviewed").notNull().default(0),
  evidenceSummary: text("evidence_summary").notNull().default(""),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

/* Remediation 0017 (T-08/AT-13): rules-only execution authorisation.
 * Seeded DISABLED; only an owner-recorded authorisation enables it.
 * executeEntry re-checks it immediately before insertion (C-8.3).
 * Remediation 0024 (12A-35): DB-guarded — perm_g_ins/perm_g_upd require
 * the permission_permit flag AND a matching execution_permission_set
 * audit event; perm_g_del rejects deletes outright; CHECKs bound the key
 * vocabulary and enabled to 0/1. The sole writer is setExecutionPermission
 * (owner-only, audit-first). A direct SQL flip is rejected at the DB
 * boundary; verifyPermissionState (server/src/permissionVerify.ts)
 * replays the audit events to detect any flip that evades the triggers. */
export const executionPermissions = sqliteTable("execution_permissions", {
  key: text("key").primaryKey(),
  enabled: integer("enabled").notNull().default(0),
  actor: text("actor").notNull().default(""),
  reason: text("reason").notNull().default(""),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

/* ---------------- Learning / memory — Forex and Meme FULLY SEPARATE ----------------
   One lesson row per agent per closed trade, written ONLY when a real
   position settles (plus an idempotent backfill of real closed trades
   that settled before learning existed). A lesson records what that
   agent actually voted, why (its recorded reasoning), what the market
   did (entry → close, pips / %), and whether the trade won or lost.
   Pattern stats and council vote weights are DERIVED from these rows —
   never invented, never shared across servers: Forex lessons read only
   Forex positions/decisions, meme lessons only meme ones. */

export const agentLessons = sqliteTable("agent_lessons", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  agentId: integer("agent_id"),
  agentName: text("agent_name").notNull().default(""),
  role: text("role").notNull().default(""),
  strategy: text("strategy").notNull().default(""),
  positionId: integer("position_id").notNull(),
  // Remediation 0016 (C-8.5): canonical lesson uniqueness is
  // UNIQUE(decision_id, agent_id); positionId survives for settlement.
  decisionId: integer("decision_id"),
  pair: text("pair").notNull(),
  direction: text("direction").notNull().default(""),
  agentVote: text("agent_vote").notNull().default(""),
  confidence: real("confidence").notNull().default(0),
  reasoning: text("reasoning").notNull().default(""),
  source: text("source").notNull().default(""),
  patternKey: text("pattern_key").notNull().default(""),
  patternLabel: text("pattern_label").notNull().default(""),
  entryPrice: real("entry_price").notNull().default(0),
  closePrice: real("close_price").notNull().default(0),
  marketMovePips: real("market_move_pips").notNull().default(0),
  pnl: real("pnl").notNull().default(0),
  outcome: text("outcome", { enum: ["win", "loss", "flat"] }).notNull().default("flat"),
  closeReason: text("close_reason").notNull().default(""),
  lesson: text("lesson").notNull().default(""),
  // Remediation 0019 (T-10/C-8.5): 1 = duplicate beyond the earliest
  // row per (decision_id, agent_id), kept as the inflated historical
  // record; live rows are superseded = 0 and covered by the partial
  // UNIQUE(decision_id, agent_id) index.
  superseded: integer("superseded").notNull().default(0),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});

export const memeAgentLessons = sqliteTable("meme_agent_lessons", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  agentId: integer("agent_id"),
  agentName: text("agent_name").notNull().default(""),
  role: text("role").notNull().default(""),
  strategy: text("strategy").notNull().default(""),
  positionId: integer("position_id").notNull(),
  // Remediation 0016 (C-8.5): canonical lesson uniqueness is
  // UNIQUE(decision_id, agent_id); positionId survives for settlement.
  decisionId: integer("decision_id"),
  coin: text("coin").notNull(),
  tokenAddress: text("token_address").notNull().default(""),
  direction: text("direction").notNull().default(""),
  agentVote: text("agent_vote").notNull().default(""),
  confidence: real("confidence").notNull().default(0),
  reasoning: text("reasoning").notNull().default(""),
  source: text("source").notNull().default(""),
  patternKey: text("pattern_key").notNull().default(""),
  patternLabel: text("pattern_label").notNull().default(""),
  entryPrice: real("entry_price").notNull().default(0),
  closePrice: real("close_price").notNull().default(0),
  marketMovePct: real("market_move_pct").notNull().default(0),
  pnl: real("pnl").notNull().default(0),
  outcome: text("outcome", { enum: ["win", "loss", "flat"] }).notNull().default("flat"),
  closeReason: text("close_reason").notNull().default(""),
  lesson: text("lesson").notNull().default(""),
  superseded: integer("superseded").notNull().default(0),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull().$defaultFn(() => new Date()),
});
