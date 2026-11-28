import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SpiffeClient } from "../client.js";
import { SvidCache } from "../cache.js";
import { AwsTokenFetcher, resolveCallerAuth } from "../aws_token.js";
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

/** The bridge's checkURL rules (internal/aws_id/validator.go), re-stated. */
function expectBridgeAccepts(raw: URL, region = "us-east-1", audience?: string): void {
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
  expect(raw.searchParams.get("X-Amz-SignedHeaders")).toBe(
    "host;x-spire-bridge-audience",
  );
  expect(raw.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
  expect(raw.searchParams.get("X-Amz-Date")).toMatch(/^\d{8}T\d{6}Z$/);
  expect(raw.searchParams.has("x-amz-content-sha256")).toBe(false);
  void audience;
}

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
    expectBridgeAccepts(url);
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
    expectBridgeAccepts(url, "eu-west-2");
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
    expect(sleeps.length).toBe(2);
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
    await expect(f.fetchToken()).rejects.toThrow("no creds");
    fail = false;
    expectBridgeAccepts(decode(await f.fetchToken()));
  });
});

describe("AwsTokenFetcher credentials", () => {
  it("reuses expiring credentials until 5 minutes before expiry, then refreshes", async () => {
    let calls = 0;
    const { f, advance } = fetcher({
      credentials: async () => {
        calls++;
        return { ...staticCreds, accessKeyId: `AKID${calls}`, expiration: new Date(T0 + 3_600_000) };
      },
    });
    let url = decode(await f.fetchToken());
    expect(calls).toBe(1);
    advance(10 * 60_000);
    url = decode(await f.fetchToken());
    expect(calls).toBe(1);
    expect(url.searchParams.get("X-Amz-Credential")).toMatch(/^AKID1\//);
    advance(50 * 60_000); // 4 minutes left, inside the refresh margin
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
    expectBridgeAccepts(url);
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
    expectBridgeAccepts(url);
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
    expectBridgeAccepts(url);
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
    expectBridgeAccepts(decode(auth.slice("AWS-STS ".length)));
    expect(calls[0]!.body).toBe(JSON.stringify({ audience: targetId }));
  });

  it("aws mode signs the bridge audience, defaulting to bridgeUrl", async () => {
    clearEnv();
    const { fetchImpl, calls } = bridge();
    const seen: string[] = [];
    const creds = async () => staticCreds;
    const mk = (bridgeAudience?: string) =>
      new SpiffeClient({
        bridgeUrl: BRIDGE, selfId, fetchImpl, jwks, callerAuth: "aws", bridgeAudience,
        awsTokens: new AwsTokenFetcher({ audience: bridgeAudience ?? BRIDGE, credentials: creds, now: () => T0 }),
      });
    await mk().tokenFor(targetId);
    await mk(AUD).tokenFor(targetId);
    for (const c of calls) seen.push(decode(c.headers.Authorization!.slice(8)).searchParams.get("X-Amz-Signature")!);
    expect(seen[0]).not.toBe(seen[1]);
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
});

function clearEnv() {
  delete process.env.SPIRE_BRIDGE_AUDIENCE;
  delete process.env.SPIRE_BRIDGE_AWS_REGION;
}
