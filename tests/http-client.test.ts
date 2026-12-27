import type dns from "node:dns";
import { EventEmitter } from "node:events";
import type http from "node:http";
import type https from "node:https";
import { PassThrough } from "node:stream";
import zlib from "node:zlib";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  createBlockedIpList,
  createGuardedLookup,
  DEFAULT_ALLOWED_HOSTS,
  HardenedHttpClient,
  HttpClientError,
  validateTargetUrl,
  type DnsLookupAllFn,
  type HttpTransportFn,
} from "../src/adapters/http-client.js";

class MockIncomingMessage extends PassThrough {
  public statusCode: number;
  public headers: http.IncomingHttpHeaders;

  public constructor(statusCode: number, headers: http.IncomingHttpHeaders) {
    super();
    this.statusCode = statusCode;
    this.headers = headers;
  }
}

class MockClientRequest extends EventEmitter {
  public ended = false;
  public destroyed = false;
  public writtenChunks: string[] = [];

  public write(chunk: string): boolean {
    this.writtenChunks.push(chunk);
    return true;
  }

  public end(): this {
    this.ended = true;
    return this;
  }

  public destroy(err?: Error): this {
    this.destroyed = true;
    if (err !== undefined) {
      this.emit("error", err);
    }
    return this;
  }
}

function createMockTransport(
  handler: (
    options: https.RequestOptions,
    req: MockClientRequest,
    respond: (res: MockIncomingMessage) => void,
  ) => void,
): HttpTransportFn {
  return (options, callback) => {
    const req = new MockClientRequest();
    const respond = (res: MockIncomingMessage): void => {
      callback(res as unknown as http.IncomingMessage);
    };
    queueMicrotask(() => {
      if (options.signal?.aborted) {
        req.destroy(new HttpClientError("ABORTED", "Aborted"));
        return;
      }
      handler(options, req, respond);
    });
    return req as unknown as http.ClientRequest;
  };
}

function createStubDnsLookup(
  records: Record<string, dns.LookupAddress[]>,
): DnsLookupAllFn {
  return (hostname, _options, callback) => {
    const found = records[hostname];
    if (found === undefined) {
      const err: NodeJS.ErrnoException = new Error(`ENOTFOUND ${hostname}`);
      err.code = "ENOTFOUND";
      callback(err, []);
      return;
    }
    callback(null, found);
  };
}

async function expectHttpError(
  promise: Promise<unknown>,
  expectedCode: HttpClientError["code"],
): Promise<HttpClientError> {
  try {
    await promise;
    expect.fail(`Expected HttpClientError(${expectedCode}) but promise resolved`);
  } catch (err) {
    expect(err).toBeInstanceOf(HttpClientError);
    const httpErr = err as HttpClientError;
    expect(httpErr.code).toBe(expectedCode);
    return httpErr;
  }
}

describe("validateTargetUrl", () => {
  const allowed = new Set(DEFAULT_ALLOWED_HOSTS);

  it("rejects http:// URLs", () => {
    expect(() => validateTargetUrl("http://api.deps.dev/v3/systems", allowed)).toThrowError(
      HttpClientError,
    );
    try {
      validateTargetUrl("http://api.deps.dev/v3/systems", allowed);
    } catch (err) {
      expect((err as HttpClientError).code).toBe("INVALID_URL");
    }
  });

  it("rejects URLs with embedded credentials", () => {
    try {
      validateTargetUrl("https://user:pass@api.deps.dev/v3/systems", allowed);
      expect.fail("Should reject embedded credentials");
    } catch (err) {
      expect(err).toBeInstanceOf(HttpClientError);
      expect((err as HttpClientError).code).toBe("INVALID_URL");
    }
  });

  it("rejects non-allowlisted hosts", () => {
    try {
      validateTargetUrl("https://evil.example.com/data", allowed);
      expect.fail("Should reject non-allowlisted host");
    } catch (err) {
      expect(err).toBeInstanceOf(HttpClientError);
      expect((err as HttpClientError).code).toBe("HOST_NOT_ALLOWED");
    }
  });

  it("rejects IPv4 literal URLs", () => {
    try {
      validateTargetUrl("https://127.0.0.1/latest", allowed);
      expect.fail("Should reject IPv4 literal");
    } catch (err) {
      expect(err).toBeInstanceOf(HttpClientError);
      expect((err as HttpClientError).code).toBe("SSRF_BLOCKED");
    }
  });

  it("rejects bracketed IPv6 literal URLs", () => {
    try {
      validateTargetUrl("https://[::1]/latest", allowed);
      expect.fail("Should reject IPv6 literal");
    } catch (err) {
      expect(err).toBeInstanceOf(HttpClientError);
      expect((err as HttpClientError).code).toBe("SSRF_BLOCKED");
    }
  });

  it("accepts allowlisted HTTPS URLs and normalizes trailing dots", () => {
    const parsed = validateTargetUrl("https://api.deps.dev./v3/systems", allowed);
    expect(parsed.protocol).toBe("https:");
  });

  it("rejects explicit non-443 ports with URL_BLOCKED while accepting default and :443 (F-10)", () => {
    try {
      validateTargetUrl("https://api.deps.dev:8443/v3/systems", allowed);
      expect.fail("Should reject port 8443");
    } catch (err) {
      expect(err).toBeInstanceOf(HttpClientError);
      expect((err as HttpClientError).code).toBe("URL_BLOCKED");
    }

    const parsed443 = validateTargetUrl("https://api.deps.dev:443/v3/systems", allowed);
    expect(parsed443.hostname).toBe("api.deps.dev");
  });
});

describe("createGuardedLookup & SSRF BlockList", () => {
  const blockList = createBlockedIpList();

  const blockedIps: Array<[string, number]> = [
    ["127.0.0.1", 4],
    ["10.0.0.1", 4],
    ["192.168.1.1", 4],
    ["172.16.0.1", 4],
    ["100.64.0.1", 4],
    ["169.254.169.254", 4],
    ["::1", 6],
    ["::ffff:127.0.0.1", 6],
    ["::ffff:169.254.169.254", 6],
    ["64:ff9b::a9fe:a9fe", 6],
    ["fc00::1", 6],
    ["fe80::1", 6],
  ];

  it.each(blockedIps)("blocks non-public IP %s (family %i)", async (ip, family) => {
    const lookup = createGuardedLookup(
      blockList,
      createStubDnsLookup({
        "api.deps.dev": [{ address: ip, family }],
      }),
    );

    const err = await new Promise<NodeJS.ErrnoException | null>((resolve) => {
      lookup("api.deps.dev", { all: true }, (lookupErr) => {
        resolve(lookupErr);
      });
    });

    expect(err).toBeInstanceOf(HttpClientError);
    expect((err as HttpClientError).code).toBe("SSRF_BLOCKED");
  });

  it("fails entire lookup if DNS returns mixed public + private IPs", async () => {
    const lookup = createGuardedLookup(
      blockList,
      createStubDnsLookup({
        "api.deps.dev": [
          { address: "151.101.1.69", family: 4 },
          { address: "10.0.0.5", family: 4 },
        ],
      }),
    );

    const err = await new Promise<NodeJS.ErrnoException | null>((resolve) => {
      lookup("api.deps.dev", { all: true }, (lookupErr) => {
        resolve(lookupErr);
      });
    });

    expect(err).toBeInstanceOf(HttpClientError);
    expect((err as HttpClientError).code).toBe("SSRF_BLOCKED");
  });

  it("returns LookupAddress[] when options.all === true and single address when options.all !== true", async () => {
    const lookup = createGuardedLookup(
      blockList,
      createStubDnsLookup({
        "api.deps.dev": [
          { address: "151.101.1.69", family: 4 },
          { address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 },
        ],
      }),
    );

    const allResult = await new Promise<dns.LookupAddress[]>((resolve, reject) => {
      lookup("api.deps.dev", { all: true }, (err, addresses) => {
        if (err !== null) {
          reject(err);
          return;
        }
        resolve(addresses as dns.LookupAddress[]);
      });
    });
    expect(allResult).toHaveLength(2);
    expect(allResult[0]?.address).toBe("151.101.1.69");

    const singleResult = await new Promise<{ address: string; family: number | undefined }>(
      (resolve, reject) => {
        lookup("api.deps.dev", { all: false }, (err, address, family) => {
          if (err !== null) {
            reject(err);
            return;
          }
          resolve({ address: address as string, family });
        });
      },
    );
    expect(singleResult.address).toBe("151.101.1.69");
    expect(singleResult.family).toBe(4);
  });
});

describe("HardenedHttpClient", () => {
  const simpleSchema = z.object({ ok: z.boolean(), value: z.number() });

  it("sets agent: false and guarded lookup on every request", async () => {
    let capturedOptions: https.RequestOptions | undefined;
    const transport = createMockTransport((options, _req, respond) => {
      capturedOptions = options;
      const res = new MockIncomingMessage(200, { "content-type": "application/json; charset=utf-8" });
      respond(res);
      res.end(JSON.stringify({ ok: true, value: 42 }));
    });

    const client = new HardenedHttpClient({ transport });
    const data = await client.getJson("https://api.deps.dev/v3/test", simpleSchema);

    expect(data).toEqual({ ok: true, value: 42 });
    expect(capturedOptions?.agent).toBe(false);
    expect(typeof capturedOptions?.lookup).toBe("function");
  });

  it("blocks redirects to non-allowlisted hosts, http://, and >2 hops, while allowing valid redirects", async () => {
    const nonAllowlistedTransport = createMockTransport((_options, _req, respond) => {
      const res = new MockIncomingMessage(302, { location: "https://evil.example.com/steal" });
      respond(res);
      res.end();
    });
    const client1 = new HardenedHttpClient({ transport: nonAllowlistedTransport });
    await expectHttpError(client1.getJson("https://api.deps.dev/a", simpleSchema), "REDIRECT_BLOCKED");

    const httpRedirectTransport = createMockTransport((_options, _req, respond) => {
      const res = new MockIncomingMessage(301, { location: "http://api.deps.dev/insecure" });
      respond(res);
      res.end();
    });
    const client2 = new HardenedHttpClient({ transport: httpRedirectTransport });
    await expectHttpError(client2.getJson("https://api.deps.dev/a", simpleSchema), "REDIRECT_BLOCKED");

    let hopCount = 0;
    const tooManyHopsTransport = createMockTransport((_options, _req, respond) => {
      hopCount += 1;
      const res = new MockIncomingMessage(302, { location: `/hop-${hopCount}` });
      respond(res);
      res.end();
    });
    const client3 = new HardenedHttpClient({ transport: tooManyHopsTransport, maxRedirects: 2 });
    await expectHttpError(
      client3.getJson("https://api.deps.dev/start", simpleSchema),
      "TOO_MANY_REDIRECTS",
    );
    expect(hopCount).toBe(3);

    let validHop = 0;
    const validRedirectTransport = createMockTransport((options, _req, respond) => {
      validHop += 1;
      if (validHop === 1) {
        const res = new MockIncomingMessage(307, { location: "https://api.osv.dev/v1/query" });
        respond(res);
        res.end();
        return;
      }
      expect(options.hostname).toBe("api.osv.dev");
      const res = new MockIncomingMessage(200, { "content-type": "application/json" });
      respond(res);
      res.end(JSON.stringify({ ok: true, value: 7 }));
    });
    const client4 = new HardenedHttpClient({ transport: validRedirectTransport, maxRedirects: 2 });
    const result = await client4.getJson("https://api.deps.dev/start", simpleSchema);
    expect(result).toEqual({ ok: true, value: 7 });
  });

  it("strips sensitive headers on cross-origin redirect and body headers on 302/303 POST->GET downgrade (F-04)", async () => {
    let hop = 0;
    let hop2Method: string | undefined;
    let hop2Headers: http.OutgoingHttpHeaders | undefined;

    const transport = createMockTransport((options, _req, respond) => {
      hop += 1;
      if (hop === 1) {
        const res = new MockIncomingMessage(303, { location: "https://api.osv.dev/v1/query" });
        respond(res);
        res.end();
        return;
      }
      hop2Method = options.method;
      hop2Headers = options.headers;
      const res = new MockIncomingMessage(200, { "content-type": "application/json" });
      respond(res);
      res.end(JSON.stringify({ ok: true, value: 99 }));
    });

    const client = new HardenedHttpClient({ transport, maxRedirects: 2 });
    const result = await client.postJson(
      "https://api.deps.dev/v3/query",
      { hello: "world" },
      simpleSchema,
      {
        headers: {
          Authorization: "Bearer secret-token",
          Cookie: "session=abc",
          "Proxy-Authorization": "Basic xyz",
          "X-API-Key": "top-secret",
          "Content-Encoding": "gzip",
          "Content-Language": "en-US",
          "Content-Location": "/v3/query",
          "X-Custom-Safe": "keep-me",
        },
      },
    );

    expect(result).toEqual({ ok: true, value: 99 });
    expect(hop2Method).toBe("GET");
    expect(hop2Headers?.["authorization"]).toBeUndefined();
    expect(hop2Headers?.["cookie"]).toBeUndefined();
    expect(hop2Headers?.["proxy-authorization"]).toBeUndefined();
    expect(hop2Headers?.["x-api-key"]).toBeUndefined();
    expect(hop2Headers?.["content-type"]).toBeUndefined();
    expect(hop2Headers?.["content-length"]).toBeUndefined();
    expect(hop2Headers?.["content-encoding"]).toBeUndefined();
    expect(hop2Headers?.["content-language"]).toBeUndefined();
    expect(hop2Headers?.["content-location"]).toBeUndefined();
    expect(hop2Headers?.["x-custom-safe"]).toBe("keep-me");
  });

  it("aborts gzip bomb when small compressed payload exceeds maxDecodedBytes", async () => {
    const hugePayload = Buffer.from(
      JSON.stringify({ ok: true, value: 1, pad: "A".repeat(128 * 1024) }),
      "utf8",
    );
    const compressed = zlib.gzipSync(hugePayload);
    expect(compressed.byteLength).toBeLessThan(8192);

    const transport = createMockTransport((_options, _req, respond) => {
      const res = new MockIncomingMessage(200, {
        "content-type": "application/json",
        "content-encoding": "gzip",
      });
      respond(res);
      res.end(compressed);
    });

    const client = new HardenedHttpClient({
      transport,
      maxEncodedBytes: 16 * 1024,
      maxDecodedBytes: 16 * 1024,
    });

    await expectHttpError(
      client.getJson("https://api.deps.dev/bomb", simpleSchema),
      "DECODED_SIZE_EXCEEDED",
    );
  });

  it("aborts brotli bomb when small compressed payload exceeds maxDecodedBytes", async () => {
    const hugePayload = Buffer.from(
      JSON.stringify({ ok: true, value: 1, pad: "B".repeat(128 * 1024) }),
      "utf8",
    );
    const compressed = zlib.brotliCompressSync(hugePayload);
    expect(compressed.byteLength).toBeLessThan(8192);

    const transport = createMockTransport((_options, _req, respond) => {
      const res = new MockIncomingMessage(200, {
        "content-type": "application/json",
        "content-encoding": "br",
      });
      respond(res);
      res.end(compressed);
    });

    const client = new HardenedHttpClient({
      transport,
      maxEncodedBytes: 16 * 1024,
      maxDecodedBytes: 16 * 1024,
    });

    await expectHttpError(
      client.getJson("https://api.deps.dev/br-bomb", simpleSchema),
      "DECODED_SIZE_EXCEEDED",
    );
  });

  it("aborts zstd bomb when small compressed payload exceeds maxDecodedBytes (F-12)", async () => {
    const hugePayload = Buffer.from(
      JSON.stringify({ ok: true, value: 1, pad: "Z".repeat(128 * 1024) }),
      "utf8",
    );
    const compressed = zlib.zstdCompressSync(hugePayload);
    expect(compressed.byteLength).toBeLessThan(8192);

    const transport = createMockTransport((_options, _req, respond) => {
      const res = new MockIncomingMessage(200, {
        "content-type": "application/json",
        "content-encoding": "zstd",
      });
      respond(res);
      res.end(compressed);
    });

    const client = new HardenedHttpClient({
      transport,
      maxEncodedBytes: 16 * 1024,
      maxDecodedBytes: 16 * 1024,
    });

    await expectHttpError(
      client.getJson("https://api.deps.dev/zstd-bomb", simpleSchema),
      "DECODED_SIZE_EXCEEDED",
    );
  });

  it("aborts oversized raw wire stream exceeding maxEncodedBytes", async () => {
    const transport = createMockTransport((_options, _req, respond) => {
      const res = new MockIncomingMessage(200, { "content-type": "application/json" });
      respond(res);
      res.write(Buffer.alloc(1024, 65));
      res.write(Buffer.alloc(1024, 65));
      res.end();
    });

    const client = new HardenedHttpClient({
      transport,
      maxEncodedBytes: 1500,
      maxDecodedBytes: 64 * 1024,
    });

    await expectHttpError(
      client.getJson("https://api.deps.dev/raw-oversize", simpleSchema),
      "ENCODED_SIZE_EXCEEDED",
    );
  });

  it("rejects stacked Content-Encoding: gzip, gzip", async () => {
    const transport = createMockTransport((_options, _req, respond) => {
      const res = new MockIncomingMessage(200, {
        "content-type": "application/json",
        "content-encoding": "gzip, gzip",
      });
      respond(res);
      res.end();
    });

    const client = new HardenedHttpClient({ transport });
    await expectHttpError(
      client.getJson("https://api.deps.dev/stacked", simpleSchema),
      "UNSUPPORTED_ENCODING",
    );
  });

  it("rejects non-JSON Content-Type and Zod v4 schema mismatches", async () => {
    const htmlTransport = createMockTransport((_options, _req, respond) => {
      const res = new MockIncomingMessage(200, { "content-type": "text/html" });
      respond(res);
      res.end("<html></html>");
    });
    const client1 = new HardenedHttpClient({ transport: htmlTransport });
    await expectHttpError(
      client1.getJson("https://api.deps.dev/html", simpleSchema),
      "INVALID_CONTENT_TYPE",
    );

    const mismatchTransport = createMockTransport((_options, _req, respond) => {
      const res = new MockIncomingMessage(200, { "content-type": "application/json" });
      respond(res);
      res.end(JSON.stringify({ ok: "not-a-boolean", value: 1 }));
    });
    const client2 = new HardenedHttpClient({ transport: mismatchTransport });
    await expectHttpError(
      client2.getJson("https://api.deps.dev/mismatch", simpleSchema),
      "SCHEMA_VALIDATION_ERROR",
    );
  });

  it("enforces global concurrency cap across simultaneous requests", async () => {
    let active = 0;
    let peakActive = 0;

    const transport = createMockTransport((_options, _req, respond) => {
      active += 1;
      peakActive = Math.max(peakActive, active);
      const res = new MockIncomingMessage(200, { "content-type": "application/json" });
      respond(res);
      setTimeout(() => {
        active -= 1;
        res.end(JSON.stringify({ ok: true, value: 1 }));
      }, 25);
    });

    const client = new HardenedHttpClient({ transport, maxConcurrent: 3 });
    const results = await Promise.all(
      Array.from({ length: 10 }, () => client.getJson("https://api.deps.dev/slow", simpleSchema)),
    );

    expect(results).toHaveLength(10);
    expect(peakActive).toBeLessThanOrEqual(3);
    expect(peakActive).toBeGreaterThanOrEqual(2);
  });

  it("aborts slow-drip stream when single overall deadline expires without resetting per chunk", async () => {
    const timers: Array<ReturnType<typeof setInterval>> = [];
    const transport = createMockTransport((_options, _req, respond) => {
      const res = new MockIncomingMessage(200, { "content-type": "application/json" });
      respond(res);
      res.write('{"ok":true,"value":1,"pad":"');
      const interval = setInterval(() => {
        if (!res.destroyed) {
          res.write("a");
        } else {
          clearInterval(interval);
        }
      }, 20);
      timers.push(interval);
    });

    const client = new HardenedHttpClient({ transport, timeoutMs: 80 });
    try {
      await expectHttpError(client.getJson("https://api.deps.dev/drip", simpleSchema), "TIMEOUT");
    } finally {
      for (const t of timers) {
        clearInterval(t);
      }
    }
  });

  it("getText rejects leading HTML comments/XML prologs before HTML and non-UTF-8 charsets while accepting utf-8/us-ascii (P2-07)", async () => {
    const routes: Record<string, { contentType: string; body: string }> = {
      "/comment-html": {
        contentType: "text/plain; charset=utf-8",
        body: "<!-- proxy comment -->\n<!DOCTYPE html><html><body>Blocked</body></html>",
      },
      "/xml-html": {
        contentType: "text/plain; charset=utf-8",
        body: '<?xml version="1.0"?><html><body>Blocked</body></html>',
      },
      "/utf16": {
        contentType: "text/plain; charset=utf-16",
        body: "# Valid title\n",
      },
      "/latin1": {
        contentType: "text/markdown; charset=iso-8859-1",
        body: "# Valid title\n",
      },
      "/utf8": {
        contentType: "text/plain; charset=utf-8",
        body: "# UTF-8 OK\n",
      },
      "/ascii-quoted": {
        contentType: 'text/plain; charset="us-ascii"',
        body: "# ASCII OK\n",
      },
    };

    const transport = createMockTransport((options, _req, respond) => {
      const route = routes[String(options.path ?? "")];
      if (route === undefined) {
        const res = new MockIncomingMessage(404, { "content-type": "text/plain" });
        respond(res);
        res.end("Not Found");
        return;
      }
      const res = new MockIncomingMessage(200, { "content-type": route.contentType });
      respond(res);
      res.end(route.body);
    });

    const client = new HardenedHttpClient({
      transport,
      dnsLookup: createStubDnsLookup({
        "zod.dev": [{ address: "104.18.3.3", family: 4 }],
      }),
    });

    await expectHttpError(client.getText("https://zod.dev/comment-html"), "INVALID_CONTENT_TYPE");
    await expectHttpError(client.getText("https://zod.dev/xml-html"), "INVALID_CONTENT_TYPE");
    await expectHttpError(client.getText("https://zod.dev/utf16"), "INVALID_CONTENT_TYPE");
    await expectHttpError(client.getText("https://zod.dev/latin1"), "INVALID_CONTENT_TYPE");

    await expect(client.getText("https://zod.dev/utf8")).resolves.toBe("# UTF-8 OK\n");
    await expect(client.getText("https://zod.dev/ascii-quoted")).resolves.toBe("# ASCII OK\n");
  });
});
