/**
 * AWS caller proof for spire-bridge (`SPIRE_BRIDGE_CALLER_AUTH=aws`).
 *
 * The proof is a SigV4 query-presigned `sts:GetCallerIdentity` GET URL,
 * sent as `Authorization: AWS-STS <base64url(url)>`. The bridge forwards
 * it to STS; STS names the caller only if the signature is valid. The
 * signed header `x-spire-bridge-audience` binds the proof to one bridge.
 *
 * Signing is done by the maintained `@smithy/signature-v4` package and
 * credentials come from the standard providers (env, ECS task role,
 * EC2 IMDSv2). Nothing here implements SigV4 itself.
 *
 * Replay rule: the bridge accepts each signature once and SigV4 is
 * deterministic per second and credentials. So a proof is never cached or
 * reused, mints are serialised, and two proofs are never signed in the
 * same wall-clock second. Any retry must call `fetchToken` again.
 */
import { Sha256 } from "@aws-crypto/sha256-js";
import { fromEnv } from "@aws-sdk/credential-provider-env";
import {
  fromContainerMetadata,
  fromInstanceMetadata,
} from "@smithy/credential-provider-imds";
import { createHash } from "node:crypto";
import { HttpRequest } from "@smithy/protocol-http";
import { SignatureV4 } from "@smithy/signature-v4";
import type { AwsCredentialIdentity, Provider } from "@smithy/types";

export type CallerAuth = "google" | "aws";

export type AwsCredentialsProvider = Provider<AwsCredentialIdentity>;

export const AUDIENCE_HEADER = "x-spire-bridge-audience";
export const DEFAULT_AWS_REGION = "us-east-1";
export const PROOF_EXPIRES_SECONDS = 300;
/** Refresh credentials this long before they expire. */
const CREDENTIAL_REFRESH_MS = 5 * 60 * 1000;

/**
 * Validate a caller-auth value. Unset or empty means `google`; anything
 * other than `google` / `aws` throws.
 */
export function resolveCallerAuth(value: string | undefined | null): CallerAuth {
  if (value === undefined || value === null || value === "") return "google";
  if (value === "google" || value === "aws") return value;
  throw new Error(
    `SPIRE_BRIDGE_CALLER_AUTH must be "google" or "aws"; got ${JSON.stringify(value)}`,
  );
}

/** Standard chain: environment keys, ECS task role, EC2 IMDSv2. */
export function defaultAwsCredentialsProvider(): AwsCredentialsProvider {
  return chainProviders(fromEnv(), whenContainerEnv(fromContainerMetadata()), fromInstanceMetadata());
}

/**
 * Try providers in order; move on only for errors the providers mark
 * `tryNextLink` (credentials not configured here), as the SDK chain does.
 * Kept local so the type graph does not pull in @smithy/core.
 */
function chainProviders(...providers: AwsCredentialsProvider[]): AwsCredentialsProvider {
  return async () => {
    let last: unknown;
    for (const provider of providers) {
      try {
        return await provider();
      } catch (err) {
        last = err;
        if (!(err as { tryNextLink?: boolean } | null)?.tryNextLink) throw err;
      }
    }
    throw last ?? new Error("no credential providers");
  };
}

/**
 * The container provider fails hard (no fall-through) when its env vars
 * are absent, so only try it when they are set, as the SDK's own default
 * chain does.
 */
function whenContainerEnv(inner: AwsCredentialsProvider): AwsCredentialsProvider {
  return async () => {
    if (
      !process.env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI &&
      !process.env.AWS_CONTAINER_CREDENTIALS_FULL_URI
    ) {
      throw Object.assign(new Error("no container credentials configured"), {
        tryNextLink: true,
      });
    }
    return inner();
  };
}

/** Printable ASCII without spaces: no whitespace or control characters. */
export function isValidAudience(audience: unknown): audience is string {
  return typeof audience === "string" && /^[\x21-\x7e]+$/.test(audience);
}

/**
 * Longest we will wait for the next wall-clock second. A normal wait is
 * under one second; more means the clock moved backwards, and we fail
 * closed rather than stall.
 */
const MAX_SECOND_WAIT_MS = 2000;

/**
 * Last second a proof was signed, per credential identity (sha256 of access
 * key id + session token; the raw values are never stored). Module-level
 * on purpose: two fetchers or clients in one process with the same
 * credentials must not sign in the same second either. Sharing the same
 * static keys across processes is not supported: the bridge would reject
 * the second one as a replay.
 */
const lastSignedSecond = new Map<string, number>();

function credentialKey(creds: AwsCredentialIdentity): string {
  return createHash("sha256")
    .update(creds.accessKeyId)
    .update("\0")
    .update(creds.sessionToken ?? "")
    .digest("hex");
}

/** Forget the per-credential guard (tests only). */
export function resetAwsProofState(): void {
  lastSignedSecond.clear();
}

export interface AwsTokenFetcherOptions {
  /** Value of the signed `x-spire-bridge-audience` header (the bridge audience). */
  audience: string;
  /** Defaults to `us-east-1`; the STS host is `sts.<region>.amazonaws.com`. */
  region?: string;
  /** Override the credential chain (tests, or a custom provider). */
  credentials?: AwsCredentialsProvider;
  /** Clock in ms since epoch (tests only). */
  now?: () => number;
  /** Sleep (tests only). */
  sleep?: (ms: number) => Promise<void>;
}

export class AwsTokenFetcher {
  private readonly audience: string;
  private readonly region: string;
  private readonly credentials: AwsCredentialsProvider;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;
  private cached: AwsCredentialIdentity | undefined;

  constructor(options: AwsTokenFetcherOptions) {
    if (!isValidAudience(options.audience)) {
      throw new Error(
        "AwsTokenFetcher: `audience` is required and must not contain whitespace or control characters",
      );
    }
    const region = options.region || DEFAULT_AWS_REGION;
    if (!/^[a-z0-9-]+$/.test(region)) {
      throw new Error(`AwsTokenFetcher: invalid region ${JSON.stringify(region)}`);
    }
    this.audience = options.audience;
    this.region = region;
    this.credentials = options.credentials ?? defaultAwsCredentialsProvider();
    this.now = options.now ?? Date.now;
    this.sleep =
      options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  }

  /**
   * Mint a fresh proof. Never cached or reused. Proofs for different SVID
   * audiences all carry the same bridge audience, so they are signed one
   * second apart; each is single use, so there is no batching.
   */
  async fetchToken(): Promise<string> {
    const creds = await this.getCredentials();
    const key = credentialKey(creds);
    // Wait for a second this credential has not signed in yet. The check
    // and the update below have no await between them, so concurrent
    // callers cannot both take the same second.
    for (;;) {
      const nowMs = this.now();
      const second = Math.floor(nowMs / 1000);
      const last = lastSignedSecond.get(key) ?? -1;
      if (second > last) {
        lastSignedSecond.set(key, second);
        if (lastSignedSecond.size > 1024) this.prune(second);
        return this.sign(creds, new Date(second * 1000));
      }
      const wait = (last + 1) * 1000 - nowMs + 1;
      if (wait > MAX_SECOND_WAIT_MS) {
        throw new Error("aws proof: clock moved backwards");
      }
      await this.sleep(wait);
    }
  }

  private prune(second: number): void {
    for (const [k, v] of lastSignedSecond) {
      if (v < second - 3600) lastSignedSecond.delete(k);
    }
  }

  private async getCredentials(): Promise<AwsCredentialIdentity> {
    const c = this.cached;
    if (c && c.expiration && c.expiration.getTime() - this.now() > CREDENTIAL_REFRESH_MS) {
      return c;
    }
    let fresh: AwsCredentialIdentity;
    try {
      fresh = await this.credentials();
    } catch {
      // Provider errors can carry response bodies; keep ours generic.
      throw new Error("aws proof: credentials unavailable");
    }
    if (fresh.expiration && fresh.expiration.getTime() <= this.now()) {
      throw new Error("aws proof: credentials expired");
    }
    // Static credentials (no expiry) are re-read each time: env may change.
    this.cached = fresh.expiration ? fresh : undefined;
    return fresh;
  }

  private async sign(creds: AwsCredentialIdentity, signingDate: Date): Promise<string> {
    const hostname = `sts.${this.region}.amazonaws.com`;
    const signer = new SignatureV4({
      service: "sts",
      region: this.region,
      credentials: creds,
      sha256: Sha256,
    });
    const request = new HttpRequest({
      method: "GET",
      protocol: "https:",
      hostname,
      path: "/",
      query: { Action: "GetCallerIdentity", Version: "2011-06-15" },
      headers: { host: hostname, [AUDIENCE_HEADER]: this.audience },
    });
    const signed = await signer.presign(request, {
      expiresIn: PROOF_EXPIRES_SECONDS,
      signingDate,
      signableHeaders: new Set(["host", AUDIENCE_HEADER]),
    });
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(signed.query ?? {})) {
      if (typeof v === "string") params.append(k, v);
    }
    const url = `https://${hostname}/?${params.toString()}`;
    return Buffer.from(url, "utf8").toString("base64url");
  }
}
