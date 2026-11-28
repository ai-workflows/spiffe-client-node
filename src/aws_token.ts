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
import { chain, CredentialsProviderError } from "@smithy/property-provider";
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
  return chain(fromEnv(), whenContainerEnv(fromContainerMetadata()), fromInstanceMetadata());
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
      throw new CredentialsProviderError("no container credentials configured", {
        tryNextLink: true,
      });
    }
    return inner();
  };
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
  private lastSignedSecond = -1;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(options: AwsTokenFetcherOptions) {
    if (!options.audience) {
      throw new Error("AwsTokenFetcher: `audience` is required");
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
   * Mint a fresh proof. Never cached; concurrent calls are serialised and
   * each lands in its own wall-clock second.
   */
  fetchToken(): Promise<string> {
    const run = this.queue.then(() => this.mint());
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async mint(): Promise<string> {
    const creds = await this.getCredentials();
    // Wait for a second we have not signed in yet.
    for (;;) {
      const nowMs = this.now();
      const second = Math.floor(nowMs / 1000);
      if (second > this.lastSignedSecond) {
        this.lastSignedSecond = second;
        return this.sign(creds, new Date(second * 1000));
      }
      await this.sleep((this.lastSignedSecond + 1) * 1000 - nowMs + 1);
    }
  }

  private async getCredentials(): Promise<AwsCredentialIdentity> {
    const c = this.cached;
    if (c && c.expiration && c.expiration.getTime() - this.now() > CREDENTIAL_REFRESH_MS) {
      return c;
    }
    const fresh = await this.credentials();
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
