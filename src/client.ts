import { jwtVerify, type JWTVerifyGetKey } from "jose";
import { SvidCache } from "./cache.js";
import {
  AwsTokenFetcher,
  isValidAudience,
  resolveCallerAuth,
  type CallerAuth,
} from "./aws_token.js";
import { GoogleTokenFetcher } from "./google_token.js";
import { buildBridgeJwks } from "./jwks.js";
import { isSpiffeId, type JwtSvid, type SpiffeId } from "./types.js";

export interface SpiffeClientOptions {
  /**
   * Base URL of the spire-bridge service (e.g.,
   * `https://spire-bridge-prod.fleet.internal`). The client posts to
   * `${bridgeUrl}/svid/jwt` to mint SVIDs.
   */
  bridgeUrl: string;

  /**
   * SPIFFE ID this service claims to be. Verified by spire-bridge against
   * the calling Google ID token's service-account email, so it can't lie.
   */
  selfId: SpiffeId;

  /**
   * Override the system fetch (mainly for tests).
   */
  fetchImpl?: typeof globalThis.fetch;

  /**
   * Override the GoogleTokenFetcher (tests only).
   */
  googleTokens?: GoogleTokenFetcher;

  /**
   * How this service proves who it is to spire-bridge. `google` (default,
   * also when unset) sends a GCE metadata identity token as a Bearer
   * header. `aws` sends a presigned sts:GetCallerIdentity proof as
   * `Authorization: AWS-STS ...`. Falls back to the
   * `SPIRE_BRIDGE_CALLER_AUTH` environment variable; any other value throws.
   */
  callerAuth?: CallerAuth;

  /**
   * Audience the bridge is configured with: the signed
   * `x-spire-bridge-audience` header in `aws` mode. Required in `aws` mode
   * (here or in `SPIRE_BRIDGE_AUDIENCE`); there is no default, because a
   * guessed audience would only fail at the bridge. No whitespace or
   * control characters. Ignored in `google` mode.
   */
  bridgeAudience?: string;

  /**
   * AWS region of the STS endpoint (`aws` mode). Defaults to
   * `SPIRE_BRIDGE_AWS_REGION`, then `us-east-1`.
   */
  awsRegion?: string;

  /**
   * Override the AwsTokenFetcher. Tests only: production code must let the
   * client build it from `bridgeAudience` / `awsRegion` so those are
   * validated.
   */
  awsTokens?: AwsTokenFetcher;

  /**
   * Override the SvidCache (tests only). Defaults to a fresh cache with
   * 30-minute refresh threshold.
   */
  cache?: SvidCache;

  /**
   * Override the JWKS resolver (tests only). Defaults to fetching from
   * `${bridgeUrl}/.well-known/jwks.json`.
   */
  jwks?: JWTVerifyGetKey;
}

export interface FetchOptions extends RequestInit {
  /** SPIFFE ID of the *target* service. Determines the SVID's audience claim. */
  audience: SpiffeId;
}

/**
 * SPIFFE workload-identity client.
 *
 * `tokenFor` mints (or returns cached) JWT-SVIDs.
 * `fetch` wraps `globalThis.fetch` with the SVID injected as Bearer.
 * `verify` parses + validates an inbound SVID's claims (signature
 * verification stub for B1.2; B1.3 wires real trust-bundle pinning).
 */
export class SpiffeClient {
  private readonly bridgeUrl: string;
  private readonly selfId: SpiffeId;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly google: GoogleTokenFetcher;
  private readonly aws: AwsTokenFetcher | undefined;
  private readonly inflight = new Map<SpiffeId, Promise<JwtSvid>>();
  private readonly cache: SvidCache;
  private readonly jwks: JWTVerifyGetKey;

  constructor(options: SpiffeClientOptions) {
    if (!options.bridgeUrl) {
      throw new Error("SpiffeClient: `bridgeUrl` is required");
    }
    if (!isSpiffeId(options.selfId)) {
      throw new Error(
        `SpiffeClient: \`selfId\` must be a SPIFFE ID; got ${JSON.stringify(options.selfId)}`,
      );
    }
    this.bridgeUrl = options.bridgeUrl.replace(/\/$/, "");
    this.selfId = options.selfId;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.google =
      options.googleTokens ?? new GoogleTokenFetcher({ fetchImpl: this.fetchImpl });
    const callerAuth = resolveCallerAuth(
      options.callerAuth ?? process.env.SPIRE_BRIDGE_CALLER_AUTH,
    );
    if (callerAuth === "aws") {
      const audience = options.bridgeAudience || process.env.SPIRE_BRIDGE_AUDIENCE;
      if (!options.awsTokens && !isValidAudience(audience)) {
        throw new Error(
          "SpiffeClient: aws caller auth requires `bridgeAudience` (or SPIRE_BRIDGE_AUDIENCE) without whitespace or control characters",
        );
      }
      this.aws =
        options.awsTokens ??
        new AwsTokenFetcher({
          audience: audience as string,
          region: options.awsRegion || process.env.SPIRE_BRIDGE_AWS_REGION,
        });
    }
    this.cache = options.cache ?? new SvidCache();
    this.jwks = options.jwks ?? buildBridgeJwks(this.bridgeUrl, { fetchImpl: this.fetchImpl });
  }

  /**
   * Mint or return a cached JWT-SVID for the given audience.
   */
  async tokenFor(audience: SpiffeId): Promise<JwtSvid> {
    const hit = this.cache.get(audience);
    if (hit && !hit.stale) {
      return hit.svid;
    }

    if (this.aws) {
      // Each proof is single-use at the bridge, so concurrent callers for
      // the same audience share one mint instead of each signing one.
      const pending = this.inflight.get(audience);
      if (pending) return pending;
      const p = this.mintSvid(audience, hit?.svid);
      this.inflight.set(audience, p);
      try {
        return await p;
      } finally {
        this.inflight.delete(audience);
      }
    }
    return this.mintSvid(audience, hit?.svid);
  }

  private async mintSvid(audience: SpiffeId, stale: JwtSvid | undefined): Promise<JwtSvid> {
    const authorization = this.aws
      ? `AWS-STS ${await this.aws.fetchToken()}`
      : `Bearer ${await this.google.fetchIdToken(this.bridgeUrl)}`;
    const res = await this.fetchImpl(`${this.bridgeUrl}/svid/jwt`, {
      method: "POST",
      headers: {
        Authorization: authorization,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ audience }),
    });

    if (!res.ok) {
      const body = await res.text().catch(() => "");
      // If we have a stale-but-valid token cached, return it rather
      // than throwing — caller's request can still go out, and the
      // next call has a fresh chance to refresh.
      if (stale) {
        return stale;
      }
      throw new Error(
        `spire-bridge /svid/jwt failed: ${res.status} ${res.statusText}: ${body.slice(0, 200)}`,
      );
    }

    const json = (await res.json()) as {
      jwt_svid: string;
      expires_at: string;
      spiffe_id: string;
    };
    if (!json.jwt_svid || !json.expires_at || !json.spiffe_id) {
      throw new Error(`spire-bridge /svid/jwt: malformed response`);
    }
    if (!isSpiffeId(json.spiffe_id)) {
      throw new Error(
        `spire-bridge returned non-SPIFFE id: ${JSON.stringify(json.spiffe_id)}`,
      );
    }
    if (json.spiffe_id !== this.selfId) {
      throw new Error(
        `spire-bridge issued SVID for ${json.spiffe_id} but we expected ${this.selfId}`,
      );
    }

    const svid: JwtSvid = {
      jwtSvid: json.jwt_svid,
      expiresAt: json.expires_at,
      spiffeId: json.spiffe_id,
    };
    this.cache.set(audience, svid);
    return svid;
  }

  /**
   * Wrapped fetch: derives target SPIFFE ID from `options.audience`,
   * mints/cache-hits a JWT-SVID, calls fetch with `Authorization:
   * Bearer <svid>`.
   */
  async fetch(input: string | URL, options: FetchOptions): Promise<Response> {
    if (!isSpiffeId(options.audience)) {
      throw new Error(
        `SpiffeClient.fetch: \`options.audience\` must be a SPIFFE ID; got ${JSON.stringify(options.audience)}`,
      );
    }

    const svid = await this.tokenFor(options.audience);
    const headers = new Headers(options.headers);
    headers.set("Authorization", `Bearer ${svid.jwtSvid}`);

    const { audience: _audience, ...rest } = options;
    void _audience;
    return this.fetchImpl(input, { ...rest, headers });
  }

  /**
   * Server-side verification of an inbound JWT-SVID. Verifies signature
   * (against the bridge's JWKS), expiration, audience, and that `sub`
   * is a valid SPIFFE ID. Returns the caller's SPIFFE ID on success.
   *
   * Phase 1 detail: in dev-signer mode the bridge signs SVIDs with its
   * local ECDSA P-256 key, exposed at `/.well-known/jwks.json`. B1.3
   * swaps the dev signer for real SPIRE-Server-issued SVIDs and the
   * verification source becomes the SPIFFE trust bundle — but the
   * caller-facing API on this method stays unchanged.
   */
  async verify(
    authHeader: string,
    opts: { expectedAudience: SpiffeId },
  ): Promise<{ sub: SpiffeId }> {
    void this.selfId;

    const prefix = "Bearer ";
    if (!authHeader || !authHeader.startsWith(prefix)) {
      throw new Error("SpiffeClient.verify: missing Bearer token");
    }
    const token = authHeader.slice(prefix.length).trim();
    if (!token) {
      throw new Error("SpiffeClient.verify: empty Bearer token");
    }

    let payload: { sub?: unknown; aud?: unknown; iss?: unknown };
    try {
      const result = await jwtVerify(token, this.jwks, {
        audience: opts.expectedAudience,
        algorithms: ["ES256"],
      });
      payload = result.payload;
    } catch (err) {
      throw new Error(
        `SpiffeClient.verify: signature/claims verification failed: ${(err as Error).message}`,
      );
    }

    if (typeof payload.sub !== "string" || !isSpiffeId(payload.sub)) {
      throw new Error(
        `SpiffeClient.verify: invalid sub claim: ${JSON.stringify(payload.sub)}`,
      );
    }
    return { sub: payload.sub };
  }
}
