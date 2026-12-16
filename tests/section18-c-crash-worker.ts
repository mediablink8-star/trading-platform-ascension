// Section 18 Task C — PoC crash worker (subprocess).
// Run as: bun tests/section18-c-crash-worker.ts --db <path> --mode <mode>
// Modes (each kills the process at a precise point; the parent suite
// then inspects the DB state):
//   before-commit   BEGIN IMMEDIATE, insert intent + mutation + audit row,
//                   SIGKILL before COMMIT — nothing must land.
//   after-commit    BEGIN IMMEDIATE, insert intent + mutation + audit row,
//                   COMMIT, SIGKILL before the intent status flip and
//                   before any authority submission — intent stays
//                   `pending` with its effect present; the reconciler
//                   must link it to `committed` and submit the event.
//   normal          same as after-commit but exits 0 after the status
//                   flip (control).
// Disposable temp DBs only; never production.
import { createHash } from "node:crypto";
import { createClient } from "@libsql/client";

const args = new Map<string, string>();
for (let i = 2; i < process.argv.length; i += 2) args.set(process.argv[i]!, process.argv[i + 1]!);
const DB_PATH = args.get("--db")!;
const MODE = args.get("--mode")!;
const OP_ID = args.get("--op") ?? "op-crash-1";
if (!DB_PATH || !MODE) {
  console.error(JSON.stringify({ error: "missing --db/--mode" }));
  process.exit(2);
}

const client = createClient({ url: `file:${DB_PATH}` });
await client.execute("PRAGMA busy_timeout = 5000");

function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

async function run(): Promise<void> {
  await client.execute("BEGIN IMMEDIATE");
  const now = Date.now();
  // Intent row (pending), exactly as the PoC MutationService writes it.
  await client.execute({
    sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    args: [OP_ID, "owner", "risk_settings_update", "risk_settings:1", JSON.stringify({ maxRiskPct: 7.5, version: 2 }), "pending", null, OP_ID, null, now, now],
  });
  // Mutation: conditional versioned update (version 1 -> 2).
  await client.execute({
    sql: "UPDATE risk_settings SET max_risk_pct = ?, version = version + 1, updated_at = ? WHERE id = 1 AND version = 1",
    args: [7.5, now],
  });
  // Audit row, hash-chained, content-keyed by the operation id.
  const last = (await client.execute("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")).rows[0] as
    | { seq: number; hash: string }
    | undefined;
  const seq = (last?.seq ?? 0) + 1;
  const prevHash = last?.hash ?? "";
  const beforeJson = JSON.stringify({ maxRiskPct: 5 });
  const afterJson = JSON.stringify({ maxRiskPct: 7.5 });
  const hash = sha256Hex(`${prevHash}|${seq}|owner|risk_settings_update|risk_settings|1|${beforeJson}|${afterJson}`);
  await client.execute({
    sql: "INSERT INTO audit_events (seq, event_id, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    args: [seq, OP_ID, "owner", "risk_settings_update", "risk_settings", 1, beforeJson, afterJson, prevHash, hash, now],
  });
  if (MODE === "before-commit") {
    process.kill(process.pid, "SIGKILL"); // no COMMIT: everything must roll back
  }
  await client.execute("COMMIT");
  if (MODE === "after-commit") {
    process.kill(process.pid, "SIGKILL"); // committed; status flip + authority submit never run
  }
  // normal: flip the intent to committed, exit 0.
  await client.execute({
    sql: "UPDATE operation_intents SET state = 'committed', result_json = ?, updated_at = ? WHERE operation_id = ?",
    args: [JSON.stringify({ maxRiskPct: 7.5, version: 2 }), Date.now(), OP_ID],
  });
  console.log(JSON.stringify({ ok: true, mode: MODE, op: OP_ID }));
  process.exit(0);
}

await run();
