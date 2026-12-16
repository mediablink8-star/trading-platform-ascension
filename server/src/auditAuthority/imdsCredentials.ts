/**
 * Section 24 Task AB — DRIFT-1 resolution: AWS credential chain for the
 * audit authority service.
 *
 * DRIFT-1 (§17 Task D implementation vs §18-B plan): service.ts
 * configFromEnv threw unless long-lived
 * AUDIT_AUTH_AWS_ACCESS_KEY_ID / _SECRET_ACCESS_KEY were present, while
 * the written deployment plan (Architecture 2, EC2 t4g.micro, §18-B
 * §B1.4) specifies an IAM instance profile with NO long-lived keys on
 * the host. The plan and the code disagreed, and the code's behaviour
 * would have forced the weaker Lightsail-style credential posture onto
 * the recommended architecture.
 *
 * Resolution (this module): the authority resolves AWS credentials in
 * this order, and fails closed with a message naming what was tried:
 *   1. Static credentials from the environment
 *      (AUDIT_AUTH_AWS_ACCESS_KEY_ID / AUDIT_AUTH_AWS_SECRET_ACCESS_KEY,
 *      falling back to the standard AWS_ACCESS_KEY_ID /
 *      AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN). Explicit and
 *      unchanged — local dev, mock-AWS tests, and any host where the
 *      owner deliberately supplies keys keep working.
 *   2. IAM instance profile via IMDSv2 (the EC2 Architecture 2 path):
 *      PUT http://169.254.169.254/latest/api/token (TTL 21600, IMDSv2
 *      token), GET .../iam/security-credentials/ (role name), GET
 *      .../iam/security-credentials/<role> (short-lived AccessKeyId /
 *      SecretAccessKey / Token). Credentials are short-lived and
 *      rotated by AWS; nothing long-lived is written to disk. IMDSv1
 *      is never attempted (no token-less metadata fetch).
 *   3. Otherwise: throw, naming both sources tried. The service
 *      refuses to start — an authority that cannot authenticate to its
 *      own S3/KMS backends is an outage, never a silent local fallback.
 *
 * The IMDS endpoint is overridable (AUDIT_AUTH_AWS_IMDS_ENDPOINT) so
 * the chain is testable against a local mock IMDS server; the default
 * is the link-local address. A custom fetch implementation may be
 * injected for tests. This module performs no network access except
 * the credential fetch itself, and never logs credential values.
 */
import type { AwsCredentialProvider, AwsCredentials } from "./sigv4";

export const IMDS_DEFAULT_ENDPOINT = "http://169.254.169.254";
export const IMDS_TOKEN_TTL_SECONDS = 21600;

export class AwsCredentialError extends Error {}

export type FetchLike = (url: string, init?: { method?: string; headers?: Record<string, string>; signal?: AbortSignal }) => Promise<{
  ok: boolean;
  status: number;
  text(): Promise<string>;
}>;

export async function fetchImdsCredentials(opts?: {
  endpoint?: string;
  fetchImpl?: FetchLike;
  timeoutMs?: number;
}): Promise<AwsCredentials> {
  const endpoint = (opts?.endpoint ?? process.env.AUDIT_AUTH_AWS_IMDS_ENDPOINT ?? IMDS_DEFAULT_ENDPOINT).replace(/\/$/, "");
  const fetchImpl = opts?.fetchImpl ?? (fetch as unknown as FetchLike);
  const timeoutMs = opts?.timeoutMs ?? 3000;
  const timed = (url: string, init?: { method?: string; headers?: Record<string, string> }) =>
    fetchImpl(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
  let token: string;
  try {
    const tokenRes = await timed(`${endpoint}/latest/api/token`, {
      method: "PUT",
      headers: { "x-aws-ec2-metadata-token-ttl-seconds": String(IMDS_TOKEN_TTL_SECONDS) },
    });
    if (!tokenRes.ok) {
      throw new AwsCredentialError(`IMDSv2 token request failed: HTTP ${tokenRes.status} — instance-profile credentials unavailable`);
    }
    token = (await tokenRes.text()).trim();
    if (!token) throw new AwsCredentialError("IMDSv2 returned an empty token — instance-profile credentials unavailable");
  } catch (e) {
    if (e instanceof AwsCredentialError) throw e;
    throw new AwsCredentialError(`IMDSv2 unreachable at ${endpoint}: ${e instanceof Error ? e.message : String(e)} — instance-profile credentials unavailable (is this host an EC2 instance with an instance profile?)`);
  }
  const headers = { "x-aws-ec2-metadata-token": token };
  let role: string;
  try {
    const roleRes = await timed(`${endpoint}/latest/meta-data/iam/security-credentials/`, { headers });
    if (!roleRes.ok) {
      throw new AwsCredentialError(`IMDSv2 role lookup failed: HTTP ${roleRes.status} — no IAM role attached to this instance (attach an instance profile with the audit-service role)`);
    }
    role = (await roleRes.text()).trim().split("\n")[0]!.trim();
    if (!role) throw new AwsCredentialError("IMDSv2 returned no IAM role — attach an instance profile with the audit-service role");
  } catch (e) {
    if (e instanceof AwsCredentialError) throw e;
    throw new AwsCredentialError(`IMDSv2 role lookup failed: ${e instanceof Error ? e.message : String(e)}`);
  }
  try {
    const credRes = await timed(`${endpoint}/latest/meta-data/iam/security-credentials/${encodeURIComponent(role)}`, { headers });
    if (!credRes.ok) {
      throw new AwsCredentialError(`IMDSv2 credential fetch for role ${role} failed: HTTP ${credRes.status}`);
    }
    const parsed = JSON.parse(await credRes.text()) as {
      AccessKeyId?: string;
      SecretAccessKey?: string;
      Token?: string;
      Expiration?: string;
    };
    if (!parsed.AccessKeyId || !parsed.SecretAccessKey) {
      throw new AwsCredentialError(`IMDSv2 returned incomplete credentials for role ${role}`);
    }
    const expiresAt = parsed.Expiration ? Date.parse(parsed.Expiration) : NaN;
    return {
      accessKeyId: parsed.AccessKeyId, secretAccessKey: parsed.SecretAccessKey,
      sessionToken: parsed.Token,
      ...(Number.isFinite(expiresAt) ? { expiresAt } : {}),
    };
  } catch (e) {
    if (e instanceof AwsCredentialError) throw e;
    throw new AwsCredentialError(`IMDSv2 credential fetch failed: ${e instanceof Error ? e.message : String(e)}`);
  }
}

export function staticAwsCredentials(env: NodeJS.ProcessEnv): AwsCredentials | null {
  const accessKeyId = env.AUDIT_AUTH_AWS_ACCESS_KEY_ID ?? env.AWS_ACCESS_KEY_ID;
  const secretAccessKey = env.AUDIT_AUTH_AWS_SECRET_ACCESS_KEY ?? env.AWS_SECRET_ACCESS_KEY;
  if (!accessKeyId || !secretAccessKey) return null;
  return { accessKeyId, secretAccessKey, sessionToken: env.AUDIT_AUTH_AWS_SESSION_TOKEN ?? env.AWS_SESSION_TOKEN };
}

/**
 * Resolve authority AWS credentials: static env keys first, then the
 * IAM instance profile via IMDSv2. Throws AwsCredentialError naming
 * both sources when neither works. Pass { imds: false } to forbid the
 * IMDS path (hosts where metadata access must never be attempted).
 */
export async function resolveAwsCredentials(
  env: NodeJS.ProcessEnv,
  opts?: { imds?: boolean; imdsEndpoint?: string; fetchImpl?: FetchLike; timeoutMs?: number },
): Promise<{ credentials: AwsCredentials; source: "static-env" | "imds-instance-profile" }> {
  const staticCreds = staticAwsCredentials(env);
  if (staticCreds) return { credentials: staticCreds, source: "static-env" };
  if (opts?.imds === false) {
    throw new AwsCredentialError(
      "audit authority AWS credentials: no static AUDIT_AUTH_AWS_ACCESS_KEY_ID/_SECRET_ACCESS_KEY (or AWS_*) in the environment, and the IMDS instance-profile path is disabled — supply static credentials or enable the instance profile",
    );
  }
  const credentials = await fetchImdsCredentials({ endpoint: opts?.imdsEndpoint ?? env.AUDIT_AUTH_AWS_IMDS_ENDPOINT, fetchImpl: opts?.fetchImpl, timeoutMs: opts?.timeoutMs }).catch((e) => {
    throw new AwsCredentialError(
      `audit authority AWS credentials: no static AUDIT_AUTH_AWS_ACCESS_KEY_ID/_SECRET_ACCESS_KEY (or AWS_*) in the environment, and the IAM instance-profile (IMDSv2) path failed — ${e instanceof Error ? e.message : String(e)}`,
    );
  });
  return { credentials, source: "imds-instance-profile" };
}

/**
 * §27 FIX-2 (F-R45-02): refreshing credential provider for the
 * IMDS instance-profile path. Previously credentials were resolved
 * once at startup and used forever — after the IMDS Expiration
 * (typically ~6h) every S3/KMS call would fail auth and the
 * authority would wedge. get() re-resolves when within
 * refreshMarginMs of expiry (default 5 min), deduping concurrent
 * refreshes. Mock-tested only; real EC2 remains unverified.
 */
export class RefreshingAwsCredentials implements AwsCredentialProvider {
  private creds: AwsCredentials;
  private inflight: Promise<AwsCredentials> | null = null;
  constructor(
    private readonly loader: () => Promise<AwsCredentials>,
    initial: AwsCredentials,
    private readonly refreshMarginMs: number = 5 * 60_000,
  ) { this.creds = initial; }
  get current(): AwsCredentials { return this.creds; }
  async get(nowMs: number = Date.now()): Promise<AwsCredentials> {
    const exp = this.creds.expiresAt;
    if (exp === undefined || nowMs < exp - this.refreshMarginMs) return this.creds;
    if (!this.inflight) {
      this.inflight = this.loader()
        .then((fresh) => { this.creds = fresh; return fresh; })
        .finally(() => { this.inflight = null; });
    }
    return this.inflight;
  }
}
