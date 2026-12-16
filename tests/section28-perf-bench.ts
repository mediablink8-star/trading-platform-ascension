/**
 * Section 28 (condition 5) — write-set snapshot performance benchmark.
 *
 * Seeds disposable DBs (all migrations in drizzle/) with history-row
 * mixes at 0 / 20k / 100k / 500k total history rows and times honest
 * mutations through the REAL executeMutation path:
 *   - agent_pause_stop / agent_start_resume (protective/risk, owner)
 *   - terminal_log (administrative, schedule; appends one log row)
 * Each mutation runs the full verification stack (interim + profile +
 * final write-set verification). Reported: median + min + max of N reps.
 *
 * History mix (of total): logs 40%, audit_events 20%, team_decisions
 * 15%, ai_decisions 15%, agent_lessons 10% — the unbounded append-only
 * tables a long-running platform accumulates. Row shapes carry
 * realistic text payloads (~100-250 B/row).
 *
 * Run: bun tests/section28-perf-bench.ts [scale ...]
 * Disposable DBs under tests/.tmp-s28-bench-* (removed at end).
 * Never touches production.
 */
import { createClient } from "@libsql/client";
import { randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import { executeMutation } from "../server/src/mutation-service";
import { callerProof, requireOwner, requireOwnerOrSchedule } from "../server/src/auth";

process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1"; // local-only harness opt-in, as §27 suites
const WT = new URL("../", import.meta.url).pathname;
if (WT.includes("ts-spaces")) throw new Error("refusing to run inside production tree");
const TMP = mkdtempSync(join(WT, "tests/.tmp-s28-bench-"));
const MIG_FILES = readdirSync(join(WT, "drizzle")).filter((f) => f.endsWith(".sql")).sort();
const OWNER = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHEDULE = { ...OWNER, delegate: "schedule" };
// §28 fix-round (R89-F1): guard-admitted fixtures, as in the perf
// suite — unadmitted viewer consts mint no proof and every bench
// mutation refused caller_unverified. Assertions/methodology
// unchanged.
requireOwner({ viewer: OWNER as never });
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
type Client = ReturnType<typeof createClient>;

async function freshDb(tag: string): Promise<{ client: Client; path: string }> {
  const path = join(TMP, `bench-${tag}.db`);
  if (!path.startsWith(TMP) || path.includes("ts-spaces")) throw new Error(`unsafe bench path ${path}`);
  const client = createClient({ url: `file:${path}` });
  for (const f of MIG_FILES) {
    const stmts = readFileSync(join(WT, "drizzle", f), "utf8").split("--> statement-breakpoint")
      .map((s) => s.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
    for (const s of stmts) await client.execute(s);
  }
  await client.execute("INSERT INTO account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 500, 500, 500, 500, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 1000, 1000, 1000, 1000, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, sizing_risk_pct, daily_loss_cap_pct, max_drawdown_pct, max_lot_per_trade, updated_at) VALUES (1, 1.0, 25, 55, 0.3, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd, updated_at) VALUES (1, 0.625, 3.75, 8.8, 150, unixepoch('now')*1000)");
  await client.execute("INSERT INTO agents (name, status, created_at) VALUES ('Jarvis', 'running', unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_agents (name, status, created_at) VALUES ('Moonshot', 'running', unixepoch('now')*1000)");
  return { client, path };
}

async function seedHistory(c: Client, total: number): Promise<void> {
  if (total === 0) return;
  const n = (frac: number) => Math.max(1, Math.round(total * frac));
  const cte = (count: number) =>
    `WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r WHERE x<${count})`;
  await c.execute(`${cte(n(0.40))} INSERT INTO logs (agent_id, agent_name, level, message, created_at)
    SELECT 1, 'Jarvis', 'info', 'tick '||x||' EUR/USD mid 1.0850 spread 0.8 council hold, no entry signal this bar', 1700000000000+x*300000 FROM r`);
  await c.execute(`${cte(n(0.20))} INSERT INTO audit_events (seq, event_id, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at)
    SELECT x+1000000, 'bench-evt-'||x, 'schedule', 'tick_completed', 'engine', NULL, '{"open":0}', '{"open":0,"balance":500}', printf('%064x', x), printf('%064x', x+1), 1700000000000+x*300000 FROM r`);
  await c.execute(`${cte(n(0.15))} INSERT INTO team_decisions (pair, direction, outcome, reason, votes_json, setup_json, created_at)
    SELECT 'EUR/USD', '', 'no_consensus', 'council split 2-2-1, guardian veto on drawdown proximity', '[{"agent":"Jarvis","vote":"hold","confidence":0.55},{"agent":"Analyst","vote":"buy","confidence":0.61}]', '{"trend":"range","rsi":52.4}', 1700000000000+x*900000 FROM r`);
  await c.execute(`${cte(n(0.15))} INSERT INTO ai_decisions (agent_id, agent_name, role, pair, vote, confidence, reasoning, model_name, source, created_at)
    SELECT 1, 'Jarvis', 'general', 'EUR/USD', 'hold', 0.55, 'price mid-range, no breakout confirmation, waiting for London open volatility expansion', 'bench-model', 'fallback', 1700000000000+x*900000 FROM r`);
  await c.execute(`${cte(n(0.10))} INSERT INTO agent_lessons (agent_id, agent_name, role, strategy, position_id, pair, direction, agent_vote, confidence, reasoning, source, pattern_key, pattern_label, entry_price, created_at)
    SELECT 1, 'Jarvis', 'general', 'trend', x, 'EUR/USD', 'buy', 'buy', 0.6, 'stopped out at session low, entry too early', 'closed_trade', 'trend:buy:range', 'trend buy in range', 1.085, 1700000000000+x*3600000 FROM r`);
}

const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;
const fmt = (xs: number[]) =>
  `median ${median(xs).toFixed(1)} ms  min ${Math.min(...xs).toFixed(1)}  max ${Math.max(...xs).toFixed(1)}  reps ${xs.length}  [${xs.map((x) => x.toFixed(0)).join(", ")}]`;

async function benchScale(total: number, reps: number): Promise<void> {
  const { client, path } = await freshDb(String(total));
  const tSeed = performance.now();
  await seedHistory(client, total);
  const seedMs = performance.now() - tSeed;
  const sizeMb = (statSync(path).size / 1048576).toFixed(2);
  console.log(`\n=== history rows ${total} (db ${sizeMb} MB, seed ${(seedMs / 1000).toFixed(1)}s) ===`);
  // warm-up (also proves the honest path works at this scale)
  const pause = (status: string, inventoryId: string, cls: "protective" | "risk_increasing") =>
    executeMutation(client as never, {
      operationId: randomUUID(), actor: "owner", action: "agent_status", entity: "agents", entityId: 1,
      beforeJson: "{}", afterJson: "{}", mutationClass: cls, freezeScope: "forex", inventoryId,
      caller: callerProof({ viewer: OWNER as never }, { binding: { inventoryId, client } }),
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE agents SET status = ? WHERE id = 1", args: [status] }); },
    });
  const termLog = () =>
    executeMutation(client as never, {
      operationId: randomUUID(), actor: "schedule", action: "terminal_log", entity: "logs", entityId: null,
      beforeJson: "{}", afterJson: "{}", mutationClass: "administrative", freezeScope: "forex",
      inventoryId: "terminal_log", caller: callerProof({ viewer: SCHEDULE as never }, { binding: { inventoryId: "terminal_log", client } }),
      mutate: async (tx) => {
        await tx.execute({ sql: "INSERT INTO logs (agent_id, agent_name, level, message, created_at) VALUES (1,'Jarvis','info','bench terminal line',?)", args: [Date.now()] });
      },
    });
  const warm = await pause("paused", "agent_pause_stop", "protective");
  if (!warm.ok) throw new Error(`warm-up pause refused: ${warm.reason}`);
  await pause("running", "agent_start_resume", "risk_increasing");
  const pauseTimes: number[] = [];
  for (let i = 0; i < reps; i++) {
    const t0 = performance.now();
    const r = i % 2 === 0
      ? await pause("paused", "agent_pause_stop", "protective")
      : await pause("running", "agent_start_resume", "risk_increasing");
    pauseTimes.push(performance.now() - t0);
    if (!r.ok) throw new Error(`pause/resume rep ${i} refused: ${r.reason}`);
  }
  console.log(`agent pause/resume: ${fmt(pauseTimes)}`);
  const logTimes: number[] = [];
  for (let i = 0; i < reps; i++) {
    const t0 = performance.now();
    const r = await termLog();
    logTimes.push(performance.now() - t0);
    if (!r.ok) throw new Error(`terminal_log rep ${i} refused: ${r.reason}`);
  }
  console.log(`terminal_log append: ${fmt(logTimes)}`);
  client.close();
}

const scales = process.argv.slice(2).map(Number).filter((x) => Number.isFinite(x));
const plan: [number, number][] = scales.length
  ? scales.map((s) => [s, s >= 500000 ? 3 : s >= 100000 ? 5 : 7])
  : [[0, 9], [20000, 7], [100000, 5], [500000, 3]];
console.log(`section28-perf bench  bun ${Bun.version}  plan ${JSON.stringify(plan)}`);
for (const [total, reps] of plan) await benchScale(total, reps);
rmSync(TMP, { recursive: true, force: true });
console.log("\nbench done");
