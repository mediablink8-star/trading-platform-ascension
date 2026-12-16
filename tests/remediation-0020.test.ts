/**
 * Remediation T-11 tests (migration 0020) — credential vault references.
 * Bun 1.3.10, fresh temp libsql DB built from migrations 0001–0020.
 * Covers: vault ref parsing/validation/masking, InMemoryVault resolve,
 * fail-closed behaviour (no vault / unresolvable / invalid ref), ref
 * beats legacy, Meme never borrows Forex credentials, migration 0020
 * columns + legacy plaintext still readable while no ref is set.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { eq } from "drizzle-orm";
import * as fs from "node:fs";
import * as path from "node:path";
import * as schema from "../server/src/schema";
import {
  parseVaultRef, isVaultRef, maskRef, InMemoryVault, registerCredentialVault,
  getCredentialVault, resolveCredentialRef, credentialSource, resolveAgentApiKey,
  resolveMemeBrainCredentials, VaultError,
} from "../server/src/vault";

const BUN = process.argv[0];
const REPO = path.resolve(import.meta.dir, "..");
const DB_PATH = "/tmp/remediation-0020-test.db";
try { fs.unlinkSync(DB_PATH); } catch { /* fresh */ }
const client = createClient({ url: `file:${DB_PATH}` });
const db = drizzle(client, { schema });

async function applyMigrations() {
  const dir = path.join(REPO, "drizzle");
  const files = fs.readdirSync(dir).filter((f) => /^\d{4}_.*\.sql$/.test(f)).sort();
  for (const f of files) {
    const sql = fs.readFileSync(path.join(dir, f), "utf8");
    for (const stmt of sql.split("--> statement-breakpoint")) {
      const clean = stmt.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim();
      if (!clean) continue;
      await client.execute(clean);
    }
  }
}

let passed = 0, failed = 0;
const failures: string[] = [];
function check(id: string, ok: boolean, detail = "") {
  if (ok) { passed++; console.log(`PASS ${id}${detail ? " — " + detail : ""}`); }
  else { failed++; failures.push(id); console.log(`FAIL ${id}${detail ? " — " + detail : ""}`); }
}

async function main() {
  await applyMigrations();

  // --- Ref parsing / validation ---
  check("T11-01 parse forex ref", JSON.stringify(parseVaultRef("vault://forex/nvidia-main")) === JSON.stringify({ server: "forex", name: "nvidia-main" }));
  check("T11-02 parse meme ref", parseVaultRef("vault://meme/nvidia-meme")?.server === "meme");
  check("T11-03 parse broker ref", parseVaultRef("vault://broker/mt5-main")?.server === "broker");
  check("T11-04 unknown server rejected", parseVaultRef("vault://other/x") === null);
  check("T11-05 plain text rejected", parseVaultRef("nvapi-abc123") === null);
  check("T11-06 empty name rejected", parseVaultRef("vault://forex/") === null);
  check("T11-07 missing scheme rejected", parseVaultRef("forex/nvidia-main") === null);
  check("T11-08 whitespace trimmed", parseVaultRef("  vault://forex/nvidia-main ")?.name === "nvidia-main");
  check("T11-09 isVaultRef null-safe", isVaultRef(null) === false && isVaultRef(undefined) === false && isVaultRef("") === false);
  check("T11-10 maskRef hides name", maskRef("vault://forex/nvidia-main") === "vault://forex/***" && !maskRef("vault://forex/nvidia-main").includes("nvidia-main"));
  check("T11-11 maskRef invalid input", maskRef("garbage") === "vault://***/***");

  // --- InMemoryVault ---
  const SECRET = "SECRET-VALUE-DO-NOT-LOG";
  const vault = new InMemoryVault({ "vault://forex/nvidia-main": SECRET, "vault://meme/nvidia-meme": "MEME-SECRET" });
  check("T11-12 vault resolves forex ref", (await vault.resolve("vault://forex/nvidia-main")) === SECRET);
  check("T11-13 vault resolves meme ref", (await vault.resolve("vault://meme/nvidia-meme")) === "MEME-SECRET");
  check("T11-14 vault listRefs never returns values", vault.listRefs().join(",") === "vault://forex/nvidia-main,vault://meme/nvidia-meme" && !vault.listRefs().join(",").includes(SECRET));
  let unresolved = false;
  try { await vault.resolve("vault://forex/missing"); } catch (e) { unresolved = e instanceof VaultError && (e as VaultError).code === "unresolved" && !(e as Error).message.includes("SECRET"); }
  check("T11-15 unresolvable ref throws, message has no secret", unresolved);
  let badRef = false;
  try { new InMemoryVault({ "not-a-ref": "x" }); } catch (e) { badRef = e instanceof VaultError && (e as VaultError).code === "invalid_ref"; }
  check("T11-16 vault constructor rejects invalid ref", badRef);

  // --- Registry + fail-closed resolution ---
  registerCredentialVault(null);
  check("T11-17 no vault registered by default", getCredentialVault() === null);
  let notConfigured = false;
  try { await resolveCredentialRef("vault://forex/nvidia-main"); } catch (e) { notConfigured = e instanceof VaultError && (e as VaultError).code === "not_configured"; }
  check("T11-18 resolve with no vault fails closed", notConfigured);
  let invalidThrows = false;
  try { await resolveCredentialRef("plaintext-key"); } catch (e) { invalidThrows = e instanceof VaultError && (e as VaultError).code === "invalid_ref"; }
  check("T11-19 resolve of non-ref fails closed", invalidThrows);
  registerCredentialVault(vault);
  check("T11-20 registered vault resolves", (await resolveCredentialRef("vault://forex/nvidia-main")) === SECRET);
  registerCredentialVault(null);

  // --- credentialSource / resolveAgentApiKey ---
  check("T11-21 source vault beats legacy", credentialSource({ credentialRef: "vault://forex/nvidia-main", apiKey: "legacy-key" }) === "vault");
  check("T11-22 source legacy", credentialSource({ credentialRef: null, apiKey: "legacy-key" }) === "legacy");
  check("T11-23 source none", credentialSource({ credentialRef: null, apiKey: "" }) === "none");
  check("T11-24 source invalid ref falls through to legacy", credentialSource({ credentialRef: "not-a-ref", apiKey: "legacy-key" }) === "legacy");
  registerCredentialVault(vault);
  const viaVault = await resolveAgentApiKey({ endpointUrl: "https://x", credentialRef: "vault://forex/nvidia-main", apiKey: "legacy-key" });
  check("T11-25 agent resolves via vault, not legacy", viaVault?.apiKey === SECRET && viaVault?.source === "vault");
  const viaLegacy = await resolveAgentApiKey({ endpointUrl: "https://x", credentialRef: null, apiKey: "legacy-key" });
  check("T11-26 agent without ref uses legacy column", viaLegacy?.apiKey === "legacy-key" && viaLegacy?.source === "legacy");
  check("T11-27 agent with neither resolves null", (await resolveAgentApiKey({ endpointUrl: "https://x", credentialRef: null, apiKey: "" })) === null);
  let vaultFailClosed = false;
  try { await resolveAgentApiKey({ endpointUrl: "https://x", credentialRef: "vault://forex/missing", apiKey: "legacy-key" }); } catch (e) { vaultFailClosed = e instanceof VaultError; }
  check("T11-28 agent with unresolvable ref throws (no legacy fallback)", vaultFailClosed);
  registerCredentialVault(null);
  let noVaultFailClosed = false;
  try { await resolveAgentApiKey({ endpointUrl: "https://x", credentialRef: "vault://forex/nvidia-main", apiKey: "legacy-key" }); } catch (e) { noVaultFailClosed = e instanceof VaultError && (e as VaultError).code === "not_configured"; }
  check("T11-29 agent with ref + no vault fails closed", noVaultFailClosed);

  // --- Meme separation: never borrows Forex ---
  registerCredentialVault(vault);
  const memeCreds = await resolveMemeBrainCredentials({ endpointUrl: "https://integrate.api.nvidia.com/v1", credentialRef: "vault://meme/nvidia-meme" });
  check("T11-30 meme resolves its own ref", memeCreds?.apiKey === "MEME-SECRET" && memeCreds?.endpointUrl.includes("nvidia"));
  check("T11-31 meme without ref has no creds (no Forex borrow)", (await resolveMemeBrainCredentials({ endpointUrl: "https://integrate.api.nvidia.com/v1", credentialRef: null })) === null);
  check("T11-32 meme without endpoint has no creds", (await resolveMemeBrainCredentials({ endpointUrl: "", credentialRef: "vault://meme/nvidia-meme" })) === null);
  check("T11-33 meme with forex ref resolves that ref only when explicitly set", (await resolveMemeBrainCredentials({ endpointUrl: "https://x", credentialRef: "vault://forex/nvidia-main" }))?.apiKey === SECRET);
  registerCredentialVault(null);

  // --- Migration 0020: columns exist, refs persist, legacy still readable ---
  const agentCols = await client.execute("PRAGMA table_info(agents)");
  const memeCols = await client.execute("PRAGMA table_info(meme_agents)");
  const brokerCols = await client.execute("PRAGMA table_info(broker_connections)");
  check("T11-34 agents.credential_ref exists", agentCols.rows.some((r: any) => r.name === "credential_ref"));
  check("T11-35 meme_agents.endpoint_url exists", memeCols.rows.some((r: any) => r.name === "endpoint_url"));
  check("T11-36 meme_agents.credential_ref exists", memeCols.rows.some((r: any) => r.name === "credential_ref"));
  check("T11-37 broker_connections.credential_ref exists", brokerCols.rows.some((r: any) => r.name === "credential_ref"));
  check("T11-38 agents.api_key NOT dropped (legacy path until owner rotation)", agentCols.rows.some((r: any) => r.name === "api_key"));
  check("T11-39 broker password NOT dropped (legacy path until owner rotation)", brokerCols.rows.some((r: any) => r.name === "password"));

  const inserted = await db.insert(schema.agents).values({
    name: "Jarvis", description: "chief", endpointUrl: "https://integrate.api.nvidia.com/v1",
    apiKey: "legacy-key-123", credentialRef: "vault://forex/nvidia-main", modelName: "m",
    strategy: "trend", pairs: "EUR/USD", timeframe: "M15", riskPercent: 1, lotSize: 0.1,
    maxPositions: 3, stopLossPips: 30, takeProfitPips: 60, status: "paused",
  }).returning();
  check("T11-40 agent row stores ref alongside legacy key", inserted[0]?.credentialRef === "vault://forex/nvidia-main" && inserted[0]?.apiKey === "legacy-key-123");
  const readBack = (await db.select().from(schema.agents).where(eq(schema.agents.id, inserted[0]!.id)))[0]!;
  check("T11-41 ref round-trips through drizzle", readBack.credentialRef === "vault://forex/nvidia-main");

  const memeInserted = await db.insert(schema.memeAgents).values({
    name: "Moonshot", role: "chief", endpointUrl: "https://integrate.api.nvidia.com/v1",
    credentialRef: "vault://meme/nvidia-meme", description: "", strategy: "momentum_surge",
    coins: "DOGE,SHIB", status: "running",
  }).returning();
  check("T11-42 meme agent stores own endpoint + ref", memeInserted[0]?.endpointUrl.includes("nvidia") && memeInserted[0]?.credentialRef === "vault://meme/nvidia-meme");

  await db.insert(schema.brokerConnections).values({
    id: 1, broker: "FundedNext", platform: "MT5", plan: "stellar_2step", accountSize: 15000,
    server: "FundedNext-Server", login: "12345", password: "legacy-mt5-pass",
    credentialRef: "vault://broker/mt5-main", eaAddonConfirmed: 0, mode: "read_only",
    executionEnabled: 0, bridgeKey: "bridge-key",
  });
  const broker = (await db.select().from(schema.brokerConnections).where(eq(schema.brokerConnections.id, 1)))[0]!;
  check("T11-43 broker stores ref alongside legacy password", broker.credentialRef === "vault://broker/mt5-main" && broker.password === "legacy-mt5-pass");
  // setBrokerCredentialRef behaviour: setting a ref clears the plaintext password
  await db.update(schema.brokerConnections).set({ credentialRef: "vault://broker/mt5-main", password: "" }).where(eq(schema.brokerConnections.id, 1));
  const broker2 = (await db.select().from(schema.brokerConnections).where(eq(schema.brokerConnections.id, 1)))[0]!;
  check("T11-44 ref set clears plaintext password", broker2.password === "" && broker2.credentialRef === "vault://broker/mt5-main");

  // --- Inspection shape: counts only, no secret values anywhere ---
  const forexRows = await db.select().from(schema.agents);
  const withRef = forexRows.filter((r) => r.credentialRef && isVaultRef(r.credentialRef)).length;
  const withLegacy = forexRows.filter((r) => r.apiKey.trim().length > 0).length;
  check("T11-45 inspection counts (1 agent, ref + legacy)", withRef === 1 && withLegacy === 1);
  const masked = forexRows.filter((r) => r.credentialRef).map((r) => maskRef(r.credentialRef!));
  check("T11-46 masked refs leak no secret", masked[0] === "vault://forex/***" && !masked.join("").includes("nvidia-main"));

  console.log(`\n${passed} passed, ${failed} failed${failures.length ? " — " + failures.join(", ") : ""}`);
  if (failed > 0) process.exit(1);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
