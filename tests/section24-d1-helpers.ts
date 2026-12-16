/**
 * Section 24 Task D1 — shared helpers for tests/section24-d1-atomicity.test.ts
 * and tests/section24-d1-crash-child.ts. Test-only; never touches production.
 *
 * - applyMigrationsSql: split drizzle files on `--> statement-breakpoint`
 *   (same split as the local harness) and execute statement by statement.
 * - makeD1: miniflare local D1 (workerd) with optional file persistence.
 * - makeLibsqlAdapter: @libsql/client file DB behind the same
 *   D1DatabaseLike interface, so the identical atomic design runs on
 *   both backends as a control.
 * - applyRiskSetting: one concrete protected mutation (optimistic-version
 *   risk change on a scratch table) expressed through d1ExecuteAtomicMutation.
 */
import { Miniflare } from "miniflare";
import { createClient, type Client } from "@libsql/client";
import { readdirSync, readFileSync } from "node:fs";
import {
  d1ExecuteAtomicMutation,
  type D1AtomicResult,
  type D1BoundStatement,
  type D1DatabaseLike,
} from "../server/src/d1-atomic";

export const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;

export function migrationFiles(): string[] {
  return readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
}

export function splitMigrationStatements(sql: string): string[] {
  return sql
    .split("--> statement-breakpoint")
    .map((s) =>
      s
        .split("\n")
        .filter((line) => !line.trim().startsWith("--"))
        .join("\n")
        .trim(),
    )
    .filter(Boolean)
    // D1 binding exec() is LINE-oriented (observed: a multi-line statement
    // fails with "incomplete input" at line 1, and a `--` line fails with
    // "SQL code did not contain a statement"). Collapse each statement to
    // one line before executing through the binding. Trigger bodies keep
    // their inner semicolons (they stay on the one line). The wrangler
    // CLI migration runner does NOT need this (it parses statements
    // properly — see evidence) — this is binding-path-only.
    .map((s) => s.replace(/\s+/g, " ").trim());
}

export async function applyAllMigrations(
  execOne: (stmt: string) => Promise<unknown>,
): Promise<number> {
  let count = 0;
  for (const f of migrationFiles()) {
    const sql = readFileSync(MIG_DIR + f, "utf8");
    for (const stmt of splitMigrationStatements(sql)) {
      await execOne(stmt);
      count++;
    }
  }
  return count;
}

export function seedScratch(db: D1DatabaseLike): Promise<unknown> {
  return db
    .exec(
      "CREATE TABLE IF NOT EXISTS d1_probe_settings (id INTEGER PRIMARY KEY, risk_pct REAL NOT NULL, version INTEGER NOT NULL)",
    )
    .then(() =>
      db.prepare("INSERT OR IGNORE INTO d1_probe_settings (id, risk_pct, version) VALUES (1, 1.0, 0)").bind().run(),
    );
}

/** One protected risk-setting change through the D1-native atomic path. */
export async function applyRiskSetting(
  db: D1DatabaseLike,
  operationId: string,
  expectedVersion: number,
  newRisk: number,
): Promise<D1AtomicResult> {
  const newVersion = expectedVersion + 1;
  return d1ExecuteAtomicMutation(db, {
    operationId,
    actor: "owner_human",
    action: "risk_settings_update",
    entity: "d1_probe_settings",
    entityId: 1,
    beforeJson: JSON.stringify({ riskPct: null, version: expectedVersion }),
    afterJson: JSON.stringify({ riskPct: newRisk, version: newVersion }),
    mutationClass: "risk_increasing",
    freezeScope: "forex",
    inventoryId: "risk_settings_update",
    preconditionWhere: "EXISTS (SELECT 1 FROM d1_probe_settings WHERE id = 1 AND version = ?)",
    preconditionArgs: [expectedVersion],
    // Value-specific: a loser of a race must classify refused_concurrent,
    // not already_applied — another operation's value landing is not this
    // operation's effect.
    presentWhere: "EXISTS (SELECT 1 FROM d1_probe_settings WHERE id = 1 AND version = ? AND risk_pct = ?)",
    presentArgs: [newVersion, newRisk],
    buildEffect: () => [
      {
        sql: "UPDATE d1_probe_settings SET risk_pct = ?, version = ? WHERE id = 1 AND version = ?",
        args: [newRisk, newVersion, expectedVersion],
      },
    ],
  });
}

export async function probeRiskVersion(db: D1DatabaseLike): Promise<{ riskPct: number; version: number }> {
  const row = await db
    .prepare("SELECT risk_pct, version FROM d1_probe_settings WHERE id = 1")
    .bind()
    .first<{ risk_pct: number; version: number }>();
  if (!row) throw new Error("d1_probe_settings row missing");
  return { riskPct: row.risk_pct, version: row.version };
}

export async function countRows(db: D1DatabaseLike, table: string, where = ""): Promise<number> {
  const row = await db
    .prepare(`SELECT COUNT(*) AS c FROM ${table} ${where}`)
    .bind()
    .first<{ c: number }>();
  return row?.c ?? 0;
}

/* ---------------- backends ---------------- */

export interface Backend {
  name: "d1" | "libsql";
  db: D1DatabaseLike;
  execOne: (stmt: string) => Promise<unknown>;
  close: () => Promise<void>;
}

export async function makeD1Backend(persistDir: string): Promise<Backend> {
  const mf = new Miniflare({
    modules: true,
    script: `export default { async fetch() { return new Response("ok"); } }`,
    d1Databases: ["DB"],
    d1Persist: persistDir,
    // Newest compatibility date this workerd binary supports (observed:
    // "2026-12-10" is rejected: newest supported is "2026-08-06").
    compatibilityDate: "2026-08-06",
  });
  const raw = await mf.getD1Database("DB");
  const db = raw as unknown as D1DatabaseLike;
  return {
    name: "d1",
    db,
    execOne: (stmt) => db.exec(stmt),
    close: () => mf.dispose(),
  };
}

export async function makeLibsqlBackend(filePath: string): Promise<Backend> {
  const client: Client = createClient({ url: `file:${filePath}` });
  interface LibsqlBound extends D1BoundStatement {
    sql: string;
    args: unknown[];
  }
  const db: D1DatabaseLike = {
    prepare(sql: string) {
      const bound = (args: unknown[]): LibsqlBound => ({
        sql,
        args,
        async run() {
          const r = await client.execute({ sql, args });
          return { success: true, meta: { changes: r.rowsAffected } };
        },
        async first<T>() {
          const r = await client.execute({ sql, args });
          return (r.rows[0] as T | undefined) ?? null;
        },
        async all<T>() {
          const r = await client.execute({ sql, args });
          return { results: r.rows as T[] };
        },
      });
      return { bind: (...args: unknown[]) => bound(args) };
    },
    async batch(statements: D1BoundStatement[]) {
      const pairs = (statements as LibsqlBound[]).map((s) => ({ sql: s.sql, args: s.args }));
      const results = await client.batch(pairs);
      return results.map((r) => ({ success: true, meta: { changes: r.rowsAffected } }));
    },
    async exec(sql: string) {
      return client.execute(sql);
    },
  };
  return {
    name: "libsql",
    db,
    execOne: (stmt) => client.execute(stmt),
    close: async () => {
      client.close();
    },
  };
}
