import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SpiffeClient } from "../client.js";
import { SvidCache } from "../cache.js";
import { Sha256 } from "@aws-crypto/sha256-js";
import { HttpRequest } from "@smithy/protocol-http";
import { SignatureV4 } from "@smithy/signature-v4";
import { AwsTokenFetcher, resetAwsProofState, resolveCallerAuth } from "../aws_token.js";
import type { SpiffeId } from "../types.js";

const selfId = "spiffe://fleet.build/services/portal/staging" as SpiffeId;
const targetId = "spiffe://fleet.build/services/ais/staging" as SpiffeId;
const BRIDGE = "https://bridge.example.test";
const AUD = "https://bridge-audience.example.test";
const T0 = Date.parse("2026-11-01T00:00:00Z");

const staticCreds = {
  accessKeyId: "AKIDEXAMPLE",
  secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
  sessionToken: "session-token-example",
};

function decode(token: string): URL {
  expect(token).toMatch(/^[A-Za-z0-9_-]+$/); // base64url, no padding
  return new URL(Buffer.from(token, "base64url").toString("utf8"));
}

type Creds = { accessKeyId: string; secretAccessKey: string; sessionToken?: string };

/** The signature the library produces for exactly this audience and credentials. */
async function librarySignature(raw: URL, region: string, audience: string, creds: Creds) {
  const date = raw.searchParams.get("X-Amz-Date")!;
  const signingDate = new Date(
    `${date.slice(0, 4)}-${date.slice(4, 6)}-${date.slice(6, 8)}T${date.slice(9, 11)}:${date.slice(11, 13)}:${date.slice(13, 15)}Z`,
  );
  const hostname = `sts.${region}.amazonaws.com`;
  const signed = await new SignatureV4({ service: "sts", region, credentials: creds, sha256: Sha256 }).presign(
    new HttpRequest({
      method: "GET",
      protocol: "https:",
      hostname,
      path: "/",
      query: { Action: "GetCallerIdentity", Version: "2011-06-15" },
      headers: { host: hostname, "x-spire-bridge-audience": audience },
    }),
    { expiresIn: 300, signingDate, signableHeaders: new Set(["host", "x-spire-bridge-audience"]) },
  );
  return signed.query!["X-Amz-Signature"];
}

/**
 * The bridge's checkURL rules (internal/aws_id/validator.go), re-stated,
 * plus: the signature verifies for exactly this audience and credentials.
 */
async function expectBridgeAccepts(
  raw: URL,
  region = "us-east-1",
  audience = AUD,
  creds: Creds = staticCreds,
): Promise<void> {
  expect(raw.protocol).toBe("https:");
  expect(raw.host).toBe(`sts.${region}.amazonaws.com`);
  expect(raw.pathname).toBe("/");
  const keys = [...raw.searchParams.keys()];
  expect(new Set(keys).size).toBe(keys.length); // no duplicate params
  expect(raw.searchParams.getAll("Action")).toEqual(["GetCallerIdentity"]);
  expect(raw.searchParams.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256");
  const scope = raw.searchParams.get("X-Amz-Credential")!.split("/");
  expect(scope.slice(2).join("/")).toBe(`${region}/sts/aws4_request`);
  expect(Number(raw.searchParams.get("X-Amz-Expires"))).toBeLessThanOrEqual(300);
  expect(raw.searchParams.get("X-Amz-SignedHeaders")).toBe("host;x-spire-bridge-audience");
  expect(raw.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
  expect(raw.searchParams.get("X-Amz-Date")).toMatch(/^\d{8}T\d{6}Z$/);
  expect(raw.searchParams.has("x-amz-content-sha256")).toBe(false);
  expect(raw.searchParams.get("X-Amz-Signature")).toBe(await librarySignature(raw, region, audience, creds));
  // A different audience must not verify.
  expect(raw.searchParams.get("X-Amz-Signature")).not.toBe(
    await librarySignature(raw, region, `${audience}-other`, creds),
  );
}

beforeEach(() => resetAwsProofState());

function fetcher(over: Partial<ConstructorParameters<typeof AwsTokenFetcher>[0]> = {}) {
  let now = T0;
  const sleeps: number[] = [];
  const f = new AwsTokenFetcher({
    audience: AUD,
    credentials: async () => staticCreds,
    now: () => now,
    sleep: async (ms) => {
      sleeps.push(ms);
      now += ms;
    },
    ...over,
  });
  return { f, sleeps, advance: (ms: number) => (now += ms), clock: () => now };
}

describe("resolveCallerAuth", () => {
  it("defaults to google when unset or empty", () => {
    expect(resolveCallerAuth(undefined)).toBe("google");
    expect(resolveCallerAuth("")).toBe("google");
    expect(resolveCallerAuth("google")).toBe("google");
    expect(resolveCallerAuth("aws")).toBe("aws");
  });
  it("throws on any other value", () => {
    expect(() => resolveCallerAuth("AWS")).toThrow(/google.*aws/);
    expect(() => resolveCallerAuth("gcp")).toThrow();
  });
});

describe("AwsTokenFetcher proof", () => {
  it("produces a URL the bridge accepts", async () => {
    const { f } = fetcher();
    const url = decode(await f.fetchToken());
    await expectBridgeAccepts(url);
    expect(url.searchParams.get("Version")).toBe("2011-06-15");
    expect(url.searchParams.get("X-Amz-Security-Token")).toBe("session-token-example");
    expect(url.searchParams.get("X-Amz-Credential")).toBe(
      "AKIDEXAMPLE/20261101/us-east-1/sts/aws4_request",
    );
    expect(url.searchParams.get("X-Amz-Date")).toBe("20261101T000000Z");
  });

  it("omits the security token for long-lived keys", async () => {
    const { f } = fetcher({
      credentials: async () => ({ accessKeyId: "AKIDEXAMPLE", secretAccessKey: "s" }),
    });
    expect(decode(await f.fetchToken()).searchParams.has("X-Amz-Security-Token")).toBe(false);
  });

  it("golden vector: fixed credentials and time give a fixed library signature", async () => {
    const { f } = fetcher();
    const url = decode(await f.fetchToken());
    // Produced by @smithy/signature-v4 itself, not by this repo. If a
    // library upgrade changes it, re-check against the bridge before updating.
    expect(url.searchParams.get("X-Amz-Signature")).toBe(
      "b673887f677f7ed83a1ca00940ac51e2b8d8268c7373cea2abbf2706f059ef11",
    );
  });

  it("signs the audience: a different audience gives a different signature", async () => {
    const a = decode(await fetcher().f.fetchToken());
    const b = decode(await fetcher({ audience: "https://other" }).f.fetchToken());
    expect(a.searchParams.get("X-Amz-Signature")).not.toBe(
      b.searchParams.get("X-Amz-Signature"),
    );
  });

  it("supports a non-default region", async () => {
    const { f } = fetcher({ region: "eu-west-2" });
    const url = decode(await f.fetchToken());
    await expectBridgeAccepts(url, "eu-west-2");
  });

  it("rejects a malformed region", () => {
    expect(() => fetcher({ region: "us-east-1.evil.com/" })).toThrow(/region/);
  });

  it("never signs twice in the same second", async () => {
    const { f, sleeps } = fetcher();
    const [a, b, c] = await Promise.all([f.fetchToken(), f.fetchToken(), f.fetchToken()]);
    const sigs = [a, b, c].map((t) => decode(t).searchParams.get("X-Amz-Signature"));
    expect(new Set(sigs).size).toBe(3);
    const dates = [a, b, c].map((t) => decode(t).searchParams.get("X-Amz-Date"));
    expect(new Set(dates).size).toBe(3);
    expect(sleeps.length).toBeGreaterThanOrEqual(2);
  });

  it("two fetchers with the same credentials never sign in the same second", async () => {
    const a = fetcher().f;
    const b = fetcher().f; // same clock start, same credentials
    const [ta, tb] = await Promise.all([a.fetchToken(), b.fetchToken()]);
    expect(decode(ta).searchParams.get("X-Amz-Signature")).not.toBe(
      decode(tb).searchParams.get("X-Amz-Signature"),
    );
    expect(decode(ta).searchParams.get("X-Amz-Date")).not.toBe(
      decode(tb).searchParams.get("X-Amz-Date"),
    );
  });

  it("different credentials may sign in the same second", async () => {
    const a = fetcher().f;
    const b = fetcher({ credentials: async () => ({ ...staticCreds, accessKeyId: "AKIDOTHER" }) }).f;
    const [ta, tb] = await Promise.all([a.fetchToken(), b.fetchToken()]);
    expect(decode(ta).searchParams.get("X-Amz-Date")).toBe(decode(tb).searchParams.get("X-Amz-Date"));
  });

  it("fails closed when the clock moves backwards", async () => {
    const { f, advance } = fetcher();
    await f.fetchToken();
    advance(-30_000);
    await expect(f.fetchToken()).rejects.toThrow("aws proof: clock moved backwards");
  });

  it("rejects a bad audience at construction", () => {
    expect(() => fetcher({ audience: "" })).toThrow(/audience/);
    expect(() => fetcher({ audience: "a b" })).toThrow(/audience/);
    expect(() => fetcher({ audience: "a\u0000b" })).toThrow(/audience/);
  });

  it("does not wait when the clock has moved on", async () => {
    const { f, sleeps, advance } = fetcher();
    await f.fetchToken();
    advance(1500);
    await f.fetchToken();
    expect(sleeps).toEqual([]);
  });

  it("a failed mint does not poison later mints", async () => {
    let fail = true;
    const { f } = fetcher({
      credentials: async () => {
        if (fail) throw new Error("no creds");
        return staticCreds;
      },
    });
    await expect(f.fetchToken()).rejects.toThrow("aws proof: credentials unavailable");
    fail = false;
    await expectBridgeAccepts(decode(await f.fetchToken()));
  });
});

describe("AwsTokenFetcher credential errors", () => {
  it("rejects credentials that are already expired, without leaking them", async () => {
    const { f } = fetcher({
      credentials: async () => ({ ...staticCreds, expiration: new Date(T0 - 1000) }),
    });
    const err = await f.fetchToken().then(() => undefined, (e: Error) => e);
    expect(err?.message).toBe("aws proof: credentials expired");
  });

  it("hides provider error text", async () => {
    const { f } = fetcher({
      credentials: async () => {
        throw new Error(`boom ${staticCreds.secretAccessKey} ${staticCreds.sessionToken}`);
      },
    });
    const err = await f.fetchToken().then(() => undefined, (e: Error) => e);
    expect(err?.message).toBe("aws proof: credentials unavailable");
  });
});

describe("AwsTokenFetcher credentials", () => {
  it("reuses expiring credentials until 5 minutes before expiry, then refreshes", async () => {
    let calls = 0;
    // eslint-disable-next-line prefer-const
    let h: ReturnType<typeof fetcher>;
    h = fetcher({
      credentials: async () => {
        calls++;
        return { ...staticCreds, accessKeyId: `AKID${calls}`, expiration: new Date(h.clock() + 3_600_000) };
      },
    });
    const { f, advance } = h;
    let url = decode(await f.fetchToken());
    expect(calls).toBe(1);
    advance(10 * 60_000);
    url = decode(await f.fetchToken());
    expect(calls).toBe(1);
    expect(url.searchParams.get("X-Amz-Credential")).toMatch(/^AKID1\//);
    advance(50 * 60_000); // 0 minutes left, inside the refresh margin
    url = decode(await f.fetchToken());
    expect(calls).toBe(2);
    expect(url.searchParams.get("X-Amz-Credential")).toMatch(/^AKID2\//);
  });

  it("re-reads credentials without an expiry every time", async () => {
    let calls = 0;
    const { f, advance } = fetcher({
      credentials: async () => {
        calls++;
        return staticCreds;
      },
    });
    await f.fetchToken();
    advance(2000);
    await f.fetchToken();
    expect(calls).toBe(2);
  });
});

describe("default credential chain", () => {
  const saved = { ...process.env };
  const servers: http.Server[] = [];
  afterEach(async () => {
    vi.restoreAllMocks();
    for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
    Object.assign(process.env, saved);
    await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
  });

  function clean() {
    for (const k of [
      "AWS_ACCESS_KEY_ID",
      "AWS_SECRET_ACCESS_KEY",
      "AWS_SESSION_TOKEN",
      "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
      "AWS_CONTAINER_CREDENTIALS_FULL_URI",
      "AWS_EC2_METADATA_SERVICE_ENDPOINT",
      "AWS_EC2_METADATA_DISABLED",
    ]) {
      delete process.env[k];
    }
  }

  async function serve(handler: http.RequestListener): Promise<string> {
    const server = http.createServer(handler);
    servers.push(server);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }

  const future = () => new Date(Date.now() + 3_600_000).toISOString();

  it("uses environment keys first", async () => {
    clean();
    process.env.AWS_ACCESS_KEY_ID = "AKIDENV";
    process.env.AWS_SECRET_ACCESS_KEY = "envsecret";
    const f = new AwsTokenFetcher({ audience: AUD });
    const url = decode(await f.fetchToken());
    expect(url.searchParams.get("X-Amz-Credential")).toMatch(/^AKIDENV\//);
    await expectBridgeAccepts(url, "us-east-1", AUD, { accessKeyId: "AKIDENV", secretAccessKey: "envsecret" });
  });

  it("uses the ECS task role (relative URI)", async () => {
    clean();
    const base = await serve((req, res) => {
      expect(req.url).toBe("/v2/credentials/abc");
      res.end(
        JSON.stringify({
          AccessKeyId: "AKIDECS",
          SecretAccessKey: "ecssecret",
          Token: "ecs-token",
          Expiration: future(),
        }),
      );
    });
    process.env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI = "/v2/credentials/abc";
    // The relative URI always targets 169.254.170.2; send it to the stub.
    const realRequest = http.request;
    const target = new URL(base);
    vi.spyOn(http, "request").mockImplementation(((opts: any, cb: any) => {
      expect(opts.hostname ?? opts.host).toBe("169.254.170.2");
      return realRequest({ ...opts, hostname: target.hostname, host: target.hostname, port: target.port }, cb);
    }) as any);
    const f = new AwsTokenFetcher({ audience: AUD });
    const url = decode(await f.fetchToken());
    expect(url.searchParams.get("X-Amz-Credential")).toMatch(/^AKIDECS\//);
    expect(url.searchParams.get("X-Amz-Security-Token")).toBe("ecs-token");
    await expectBridgeAccepts(url, "us-east-1", AUD, { accessKeyId: "AKIDECS", secretAccessKey: "ecssecret", sessionToken: "ecs-token" });
  });

  it("uses EC2 IMDSv2 (token PUT, then role, then credentials)", async () => {
    clean();
    const seen: string[] = [];
    const base = await serve((req, res) => {
      seen.push(`${req.method} ${req.url}`);
      if (req.method === "PUT" && req.url === "/latest/api/token") {
        res.end("imds-session-token");
      } else if (req.url === "/latest/meta-data/iam/security-credentials/") {
        expect(req.headers["x-aws-ec2-metadata-token"]).toBe("imds-session-token");
        res.end("my-role");
      } else if (req.url === "/latest/meta-data/iam/security-credentials/my-role") {
        expect(req.headers["x-aws-ec2-metadata-token"]).toBe("imds-session-token");
        res.end(
          JSON.stringify({
            Code: "Success",
            AccessKeyId: "AKIDEC2",
            SecretAccessKey: "ec2secret",
            Token: "ec2-token",
            Expiration: future(),
          }),
        );
      } else {
        res.statusCode = 404;
        res.end();
      }
    });
    process.env.AWS_EC2_METADATA_SERVICE_ENDPOINT = base;
    const f = new AwsTokenFetcher({ audience: AUD });
    const url = decode(await f.fetchToken());
    expect(url.searchParams.get("X-Amz-Credential")).toMatch(/^AKIDEC2\//);
    expect(seen[0]).toBe("PUT /latest/api/token");
    await expectBridgeAccepts(url, "us-east-1", AUD, { accessKeyId: "AKIDEC2", secretAccessKey: "ec2secret", sessionToken: "ec2-token" });
  });
});

describe("SpiffeClient caller auth", () => {
  const jwks = (async () => {
    throw new Error("unused");
  }) as never;

  function bridge(over: { fail?: boolean } = {}) {
    const calls: Array<{ url: string; headers: Record<string, string>; body?: string }> = [];
    const fetchImpl: typeof globalThis.fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      calls.push({ url, headers: { ...(init?.headers as Record<string, string>) }, body: init?.body as string });
      if (url.startsWith("http://metadata.google.internal")) {
        return new Response("google-id-token", { status: 200 });
      }
      if (over.fail) return new Response("nope", { status: 401 });
      return new Response(
        JSON.stringify({
          jwt_svid: "svid",
          expires_at: "2099-01-01T00:00:00Z",
          spiffe_id: selfId,
        }),
        { status: 200 },
      );
    };
    return { fetchImpl, calls };
  }

  it("default mode: metadata call, Bearer header, same URL", async () => {
    const { fetchImpl, calls } = bridge();
    const c = new SpiffeClient({ bridgeUrl: BRIDGE, selfId, fetchImpl, jwks, cache: new SvidCache() });
    await c.tokenFor(targetId);
    expect(calls.map((x) => x.url)).toEqual([
      `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=${encodeURIComponent(BRIDGE)}&format=full`,
      `${BRIDGE}/svid/jwt`,
    ]);
    expect(calls[1]!.headers).toEqual({
      Authorization: "Bearer google-id-token",
      "Content-Type": "application/json",
    });
    expect(calls[1]!.body).toBe(JSON.stringify({ audience: targetId }));
  });

  it("explicit google mode is the same as default", async () => {
    const { fetchImpl, calls } = bridge();
    const c = new SpiffeClient({ bridgeUrl: BRIDGE, selfId, fetchImpl, jwks, callerAuth: "google" });
    await c.tokenFor(targetId);
    expect(calls[1]!.headers.Authorization).toBe("Bearer google-id-token");
  });

  it("throws at construction on an invalid value", () => {
    const { fetchImpl } = bridge();
    expect(
      () => new SpiffeClient({ bridgeUrl: BRIDGE, selfId, fetchImpl, jwks, callerAuth: "azure" as never }),
    ).toThrow(/SPIRE_BRIDGE_CALLER_AUTH/);
  });

  it("aws mode never calls the metadata server and sends AWS-STS", async () => {
    const { fetchImpl, calls } = bridge();
    const awsTokens = fetcher().f;
    const c = new SpiffeClient({
      bridgeUrl: BRIDGE, selfId, fetchImpl, jwks, callerAuth: "aws", awsTokens,
    });
    await c.tokenFor(targetId);
    expect(calls.map((x) => x.url)).toEqual([`${BRIDGE}/svid/jwt`]);
    const auth = calls[0]!.headers.Authorization!;
    expect(auth.startsWith("AWS-STS ")).toBe(true);
    await expectBridgeAccepts(decode(auth.slice("AWS-STS ".length)));
    expect(calls[0]!.body).toBe(JSON.stringify({ audience: targetId }));
  });

  it("aws mode requires an explicit, clean bridge audience (no default to bridgeUrl)", () => {
    const { fetchImpl } = bridge();
    delete process.env.SPIRE_BRIDGE_AUDIENCE;
    const mk = (bridgeAudience?: string) =>
      new SpiffeClient({ bridgeUrl: BRIDGE, selfId, fetchImpl, jwks, callerAuth: "aws", bridgeAudience });
    expect(() => mk()).toThrow(/bridgeAudience/);
    expect(() => mk("")).toThrow(/bridgeAudience/);
    expect(() => mk("has space")).toThrow(/bridgeAudience/);
    expect(() => mk("tab\there")).toThrow(/bridgeAudience/);
    expect(() => mk("line\nbreak")).toThrow(/bridgeAudience/);
    expect(() => mk(AUD)).not.toThrow();
    // google mode is unchanged: no audience needed.
    expect(() => new SpiffeClient({ bridgeUrl: BRIDGE, selfId, fetchImpl, jwks })).not.toThrow();
  });

  it("aws mode takes the audience from SPIRE_BRIDGE_AUDIENCE", () => {
    const { fetchImpl } = bridge();
    process.env.SPIRE_BRIDGE_AUDIENCE = AUD;
    try {
      expect(
        () => new SpiffeClient({ bridgeUrl: BRIDGE, selfId, fetchImpl, jwks, callerAuth: "aws" }),
      ).not.toThrow();
    } finally {
      delete process.env.SPIRE_BRIDGE_AUDIENCE;
    }
  });

  it("aws mode shares one mint among concurrent callers for the same audience", async () => {
    const { fetchImpl, calls } = bridge();
    const awsTokens = fetcher().f;
    const c = new SpiffeClient({
      bridgeUrl: BRIDGE, selfId, fetchImpl, jwks, callerAuth: "aws", awsTokens,
    });
    await Promise.all([c.tokenFor(targetId), c.tokenFor(targetId), c.tokenFor(targetId)]);
    expect(calls.length).toBe(1);
  });

  it("aws mode re-signs on retry after a failure", async () => {
    const { fetchImpl, calls } = bridge({ fail: true });
    const awsTokens = fetcher().f;
    const c = new SpiffeClient({
      bridgeUrl: BRIDGE, selfId, fetchImpl, jwks, callerAuth: "aws", awsTokens,
    });
    await expect(c.tokenFor(targetId)).rejects.toThrow(/401/);
    await expect(c.tokenFor(targetId)).rejects.toThrow(/401/);
    const sigs = calls.map((x) => decode(x.headers.Authorization!.slice(8)).searchParams.get("X-Amz-Signature"));
    expect(sigs[0]).not.toBe(sigs[1]);
  });

  it("reads SPIRE_BRIDGE_CALLER_AUTH from the environment", () => {
    const { fetchImpl } = bridge();
    process.env.SPIRE_BRIDGE_CALLER_AUTH = "bogus";
    try {
      expect(() => new SpiffeClient({ bridgeUrl: BRIDGE, selfId, fetchImpl, jwks })).toThrow();
    } finally {
      delete process.env.SPIRE_BRIDGE_CALLER_AUTH;
    }
  });

  it("credentials unavailable: no Google call, no stale SVID returned", async () => {
    const { fetchImpl, calls } = bridge();
    let now = Date.now();
    const cache = new SvidCache({ now: () => now });
    cache.set(targetId, {
      jwtSvid: "old-svid",
      expiresAt: new Date(now + 600_000).toISOString(),
      spiffeId: selfId,
    });
    now += 10 * 60_000 - 1000; // inside the stale window, still valid
    const awsTokens = fetcher({
      credentials: async () => {
        throw new Error("no creds");
      },
    }).f;
    const c = new SpiffeClient({ bridgeUrl: BRIDGE, selfId, fetchImpl, jwks, callerAuth: "aws", awsTokens, cache });
    await expect(c.tokenFor(targetId)).rejects.toThrow("aws proof: credentials unavailable");
    expect(calls).toEqual([]); // neither the metadata server nor the bridge
  });

  it("leaks nothing: no console output, no error text with the URL, key, token or signature", async () => {
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation(() => undefined),
    );
    const secrets: string[] = [];
    const { fetchImpl, calls } = bridge({ fail: true });
    const awsTokens = fetcher().f;
    const c = new SpiffeClient({ bridgeUrl: BRIDGE, selfId, fetchImpl, jwks, callerAuth: "aws", awsTokens });
    const err = await c.tokenFor(targetId).then(() => undefined, (e: Error) => e);
    const token = calls[0]!.headers.Authorization!.slice(8);
    const url = decode(token);
    secrets.push(token, url.href, url.searchParams.get("X-Amz-Signature")!, staticCreds.accessKeyId, staticCreds.sessionToken, staticCreds.secretAccessKey);
    const errors = [err?.message ?? "", String(err?.stack ?? "")];
    const bad = await fetcher({ credentials: async () => { throw new Error(staticCreds.secretAccessKey); } }).f
      .fetchToken().then(() => undefined, (e: Error) => e);
    errors.push(bad?.message ?? "", String(bad?.stack ?? ""));
    for (const text of errors) for (const secret of secrets) expect(text).not.toContain(secret);
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
    vi.restoreAllMocks();
  });
});

