/**
 * Credential vault references — Remediation T-11 (REM-18).
 *
 * Rule: credentials are stored as VAULT REFERENCES, never as raw
 * values in code, the database, logs or audit payloads. A reference
 * looks like `vault://forex/nvidia-main` (server + name). The
 * reference itself is not a secret, but it is still masked in logs
 * (`vault://forex/***`).
 *
 * There is NO vault service inside the space runtime (checked: the
 * @hatch/space-sdk exposes no secrets API). Resolution therefore
 * goes through an injected CredentialVault: the platform (or the
 * harness, via InMemoryVault) registers one with
 * registerCredentialVault(). With no vault registered, any reference
 * FAILS CLOSED (VaultNotConfigured) — code never falls back to a
 * plaintext column for a reference that exists. The legacy plaintext
 * columns (agents.api_key, broker_connections.password) remain
 * readable ONLY while no reference is set for that row, as the
 * migration path until the owner rotates the key through the masked
 * fields (Gate A11); inspectCredentialStorage() reports exactly how
 * much plaintext remains. Dropping the plaintext columns is gated
 * on that rotation, not done here.
 *
 * Forex and Meme credentials are SEPARATE: a Meme agent resolves
 * only its own endpoint + credential_ref and never borrows the
 * Forex key (the v1.18 sharing via getForexBrainCredentials is
 * deleted). A Meme agent with no endpoint/ref votes fallback.
 *
 * This module never logs a secret value. Error messages carry the
 * masked reference only.
 */

export type VaultServer = "forex" | "meme" | "broker";

const VAULT_REF_PATTERN = /^vault:\/\/([a-z]+)\/([A-Za-z0-9][A-Za-z0-9._-]*)$/;

export class VaultError extends Error {
  code: "invalid_ref" | "not_configured" | "unresolved";
  constructor(code: VaultError["code"], message: string) {
    super(message);
    this.code = code;
  }
}

export function parseVaultRef(ref: string): { server: VaultServer; name: string } | null {
  if (typeof ref !== "string") return null;
  const m = VAULT_REF_PATTERN.exec(ref.trim());
  if (!m) return null;
  const server = m[1]!;
  if (server !== "forex" && server !== "meme" && server !== "broker") return null;
  return { server, name: m[2]! };
}

export function isVaultRef(value: string | null | undefined): boolean {
  return value != null && parseVaultRef(value) !== null;
}

/** Masked form for logs/audit: server visible, name hidden. */
export function maskRef(ref: string): string {
  const parsed = parseVaultRef(ref);
  return parsed ? `vault://${parsed.server}/***` : "vault://***/***";
}

export interface CredentialVault {
  resolve(ref: string): Promise<string>;
}

/** Test/harness vault: refs map to secrets in memory. listRefs()
 *  returns references only, never values. */
export class InMemoryVault implements CredentialVault {
  private store = new Map<string, string>();
  constructor(entries: Record<string, string> = {}) {
    for (const [ref, secret] of Object.entries(entries)) {
      if (!isVaultRef(ref)) throw new VaultError("invalid_ref", `Not a vault reference: ${maskRef(ref)}`);
      this.store.set(ref, secret);
    }
  }
  set(ref: string, secret: string): void {
    if (!isVaultRef(ref)) throw new VaultError("invalid_ref", `Not a vault reference: ${maskRef(ref)}`);
    this.store.set(ref, secret);
  }
  listRefs(): string[] {
    return [...this.store.keys()];
  }
  async resolve(ref: string): Promise<string> {
    const secret = this.store.get(ref);
    if (secret === undefined) throw new VaultError("unresolved", `Vault reference has no stored secret: ${maskRef(ref)}`);
    return secret;
  }
}

let registeredVault: CredentialVault | null = null;

export function registerCredentialVault(vault: CredentialVault | null): void {
  registeredVault = vault;
}

export function getCredentialVault(): CredentialVault | null {
  return registeredVault;
}

/** Resolve a vault reference to its secret. Fails closed: an
 *  invalid reference, a missing vault, or an unresolvable reference
 *  all throw — the caller must fall back to a rule vote / refuse
 *  authentication, never to a plaintext column. */
export async function resolveCredentialRef(ref: string): Promise<string> {
  const parsed = parseVaultRef(ref);
  if (!parsed) throw new VaultError("invalid_ref", `Not a valid vault reference: ${maskRef(ref)}`);
  const vault = registeredVault;
  if (!vault) throw new VaultError("not_configured", `No credential vault is registered — cannot resolve ${maskRef(ref)} (fail-closed)`);
  return vault.resolve(ref);
}

export type CredentialSource = "vault" | "legacy" | "none";

/** Which credential source a row would use. A set reference always
 *  wins over a legacy plaintext value; a row with neither has none. */
export function credentialSource(row: { credentialRef?: string | null; apiKey?: string | null }): CredentialSource {
  if (row.credentialRef && isVaultRef(row.credentialRef)) return "vault";
  if (row.apiKey && row.apiKey.trim().length > 0) return "legacy";
  return "none";
}

/** Resolve one agent's API key. Returns the secret plus its source.
 *  A set reference resolves through the vault (fail-closed); only a
 *  row with NO reference falls back to its legacy plaintext column.
 *  Callers must never log the returned secret. */
export async function resolveAgentApiKey(
  agent: { endpointUrl?: string; credentialRef?: string | null; apiKey?: string | null },
): Promise<{ apiKey: string; source: CredentialSource } | null> {
  if (agent.credentialRef && isVaultRef(agent.credentialRef)) {
    return { apiKey: await resolveCredentialRef(agent.credentialRef), source: "vault" };
  }
  if (agent.apiKey && agent.apiKey.trim().length > 0) return { apiKey: agent.apiKey, source: "legacy" };
  return null;
}

/** Resolve one Meme agent's brain credentials from ITS OWN endpoint
 *  + credential reference. There is deliberately no Forex fallback:
 *  a Meme agent without its own endpoint/ref has no brain
 *  credentials and votes fallback. */
export async function resolveMemeBrainCredentials(
  agent: { endpointUrl?: string | null; credentialRef?: string | null },
): Promise<{ endpointUrl: string; apiKey: string; source: CredentialSource } | null> {
  const endpointUrl = (agent.endpointUrl ?? "").trim();
  if (!endpointUrl) return null;
  if (agent.credentialRef && isVaultRef(agent.credentialRef)) {
    return { endpointUrl, apiKey: await resolveCredentialRef(agent.credentialRef), source: "vault" };
  }
  return null; // Meme agents never had a plaintext key column; no legacy fallback exists.
}
