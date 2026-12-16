/**
 * Section 23 — audit hash leaf module (no dependencies inside the repo).
 *
 * `sha256Hex` + `auditHash` used to live in `mutation-service.ts`.
 * `freeze.ts` needs them, and `mutation-service.ts` needs the freeze
 * check from `freeze.ts` — importing the hash helpers from
 * `mutation-service.ts` inside `freeze.ts` would create a real ESM
 * import cycle. The §23-D design (§11.3) resolves this with a leaf
 * module; this is it. `mutation-service.ts` re-exports both names so
 * existing import sites keep working unchanged.
 *
 * The audit hash formula MUST match `insertAuditEventRow` in
 * `execution.ts` (and `ledgerVerify.ts`'s `sha256Hex`): one formula,
 * in one place, per the §20 U-23 finding.
 */
import { createHash } from "node:crypto";

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/** Audit hash formula — MUST match insertAuditEventRow in execution.ts. */
export function auditHash(
  prevHash: string,
  seq: number,
  actor: string,
  action: string,
  entity: string,
  entityId: number | null,
  beforeJson: string,
  afterJson: string,
): string {
  return sha256Hex(
    `${prevHash}|${seq}|${actor}|${action}|${entity}|${entityId ?? ""}|${beforeJson}|${afterJson}`,
  );
}
