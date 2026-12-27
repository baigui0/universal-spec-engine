import type dns from "node:dns";
import { EventEmitter } from "node:events";
import type http from "node:http";
import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import {
  ContractSpecAdapter,
  ContractSpecError,
  MAX_CONTRACT_BYTES,
  MAX_CUSTOM_DOCS_HOSTS,
  normalizeCustomDocsHosts,
  parseContractSpec,
} from "../src/adapters/contract-spec.js";
import {
  DEFAULT_ALLOWED_HOSTS,
  HardenedHttpClient,
  type DnsLookupAllFn,
  type HttpTransportFn,
} from "../src/adapters/http-client.js";
import { createDefaultAdapterRegistry } from "../src/adapters/registry.js";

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
  public destroy(err?: Error): this {
    if (err !== undefined) {
      this.emit("error", err);
    }
    return this;
  }

  public end(): this {
    return this;
  }
}

interface RecordedRequest {
  readonly method: string;
  readonly hostname: string;
  readonly path: string;
}

interface MockRouteResponse {
  readonly statusCode: number;
  readonly body: string;
  readonly headers?: http.IncomingHttpHeaders;
}

function createStubDns(): DnsLookupAllFn {
  const publicRecords: Record<string, dns.LookupAddress[]> = {
    "developers.cloudflare.com": [{ address: "104.18.1.1", family: 4 }],
    "docs.blender.org": [{ address: "104.18.5.5", family: 4 }],
    "evil.example.com": [{ address: "93.184.216.34", family: 4 }],
  };
  return (hostname, _options, callback) => {
    const found = publicRecords[hostname];
    if (found === undefined) {
      const err: NodeJS.ErrnoException = new Error(`ENOTFOUND ${hostname}`);
      err.code = "ENOTFOUND";
      callback(err, []);
      return;
    }
    callback(null, found);
  };
}

function createRoutedClient(
  handler: (req: RecordedRequest) => MockRouteResponse,
  extraAllowedHosts: readonly string[] = [],
): { client: HardenedHttpClient; requests: RecordedRequest[] } {
  const requests: RecordedRequest[] = [];

  const transport: HttpTransportFn = (options, callback) => {
    const req = new MockClientRequest();
    queueMicrotask(() => {
      const recorded: RecordedRequest = {
        method: String(options.method ?? "GET"),
        hostname: String(options.hostname ?? ""),
        path: String(options.path ?? ""),
      };
      requests.push(recorded);

      const routeResult = handler(recorded);
      const res = new MockIncomingMessage(
        routeResult.statusCode,
        routeResult.headers ?? { "content-type": "application/json" },
      );
      callback(res as unknown as http.IncomingMessage);
      res.end(routeResult.body);
    });
    return req as unknown as http.ClientRequest;
  };

  const client = new HardenedHttpClient({
    allowedHosts: [...DEFAULT_ALLOWED_HOSTS, ...extraAllowedHosts],
    maxRetries: 0,
    transport,
    dnsLookup: createStubDns(),
  });

  return { client, requests };
}

describe("normalizeCustomDocsHosts", () => {
  it("accepts valid FQDNs and punycode domains, deduplicating and sorting deterministically", () => {
    const result = normalizeCustomDocsHosts([
      "Docs.Blender.ORG",
      "b\u00FCcher.example.com",
      "docs.godotengine.org",
      "docs.blender.org",
    ]);
    expect(result).toEqual([
      "docs.blender.org",
      "docs.godotengine.org",
      "xn--bcher-kva.example.com",
    ]);
  });

  it("rejects wildcards, schemes, paths, ports, credentials, IPv4/IPv6, local suffixes, control chars, and > 20 hosts", () => {
    const invalidInputs: Array<readonly string[]> = [
      [""],
      ["   "],
      ["docs.example.com\r\nX-Inject: 1"],
      ["docs.example.com\0"],
      ["*.example.com"],
      ["https://docs.example.com"],
      ["http://docs.example.com"],
      ["docs.example.com/a"],
      ["docs.example.com?x=1"],
      ["docs.example.com#frag"],
      ["docs.example.com:8443"],
      ["user@docs.example.com"],
      ["127.0.0.1"],
      ["169.254.169.254"],
      ["[::1]"],
      ["localhost"],
      ["localhost."],
      ["foo.local"],
      ["foo.local."],
      ["svc.internal"],
      ["router.home.arpa"],
      ["nas.lan"],
      ["printer.localdomain"],
      ["intranet"],
      ["2130706433"],
      ["0x7f000001"],
      ["0177.0.0.1"],
      ["127.1"],
      ["\uFF11\uFF12\uFF17.\uFF10.\uFF10.\uFF11"],
      ["127.0.0.1\\@allowed.example.com"],
      ["[::ffff:127.0.0.1]"],
    ];

    for (const bad of invalidInputs) {
      expect(() => normalizeCustomDocsHosts(bad)).toThrow(ContractSpecError);
    }

    const tooMany = Array.from({ length: MAX_CUSTOM_DOCS_HOSTS + 1 }, (_, i) => `h${i}.example.com`);
    expect(() => normalizeCustomDocsHosts(tooMany)).toThrow(ContractSpecError);
  });
});

describe("parseContractSpec", () => {
  it("parses OpenAPI 3.0, 3.1 (webhooks), and 3.2 (query, additionalOperations, $self, itemSchema streaming)", () => {
    const spec30 = JSON.stringify({
      openapi: "3.0.3",
      info: { title: "Classic API", version: "1.0.0" },
      servers: [{ url: "https://user:pass@api.example.com/v1" }],
      paths: {
        "/items": {
          get: { operationId: "listItems" },
        },
      },
      components: {
        schemas: { Item: { type: "object" } },
        securitySchemes: { bearerAuth: { type: "http" } },
      },
    });
    const parsed30 = parseContractSpec(spec30, "https://developers.cloudflare.com/openapi30.json");
    expect(parsed30.kind).toBe("openapi");
    if (parsed30.kind === "openapi") {
      expect(parsed30.specVersion).toBe("3.0.3");
      expect(parsed30.servers).toEqual(["https://api.example.com/v1"]);
      expect(parsed30.operations).toEqual([
        { method: "GET", path: "/items", operationId: "listItems" },
      ]);
      expect(parsed30.schemaNames).toEqual(["Item"]);
      expect(parsed30.securitySchemes).toEqual([{ name: "bearerAuth", type: "http" }]);
    }

    const spec31 = JSON.stringify({
      openapi: "3.1.0",
      info: { title: "Webhook API", version: "2.0.0" },
      jsonSchemaDialect: "https://json-schema.org/draft/2020-12/schema",
      webhooks: {
        newOrder: { post: { operationId: "onNewOrder" } },
      },
      paths: {},
    });
    const parsed31 = parseContractSpec(spec31, "https://developers.cloudflare.com/openapi31.json");
    expect(parsed31.kind).toBe("openapi");
    if (parsed31.kind === "openapi") {
      expect(parsed31.webhooks).toEqual(["newOrder"]);
      expect(parsed31.jsonSchemaDialect).toBe("https://json-schema.org/draft/2020-12/schema");
    }

    const spec32 = JSON.stringify({
      openapi: "3.2.0",
      $self: "https://docs.blender.org/api/openapi.json",
      info: { title: "Blender Stream API", version: "3.2.0" },
      paths: {
        "/search": {
          query: {
            operationId: "queryScene",
            responses: {
              "200": {
                content: {
                  "application/jsonl": {
                    itemSchema: { type: "object" },
                  },
                },
              },
            },
          },
          additionalOperations: {
            PURGE: {
              operationId: "purgeCache",
            },
          },
        },
      },
    });
    const parsed32 = parseContractSpec(spec32, "https://docs.blender.org/api/openapi.json");
    expect(parsed32.kind).toBe("openapi");
    if (parsed32.kind === "openapi") {
      expect(parsed32.specVersion).toBe("3.2.0");
      expect(parsed32.self).toBe("https://docs.blender.org/api/openapi.json");
      expect(parsed32.streamingOperationsCount).toBe(1);
      expect(parsed32.operations).toEqual([
        { method: "QUERY", path: "/search", operationId: "queryScene" },
        { method: "PURGE", path: "/search", operationId: "purgeCache" },
      ]);
    }
  });

  it("parses JSON Schema Draft-07 and Draft 2020-12 documents", () => {
    const draft07 = JSON.stringify({
      $schema: "http://json-schema.org/draft-07/schema#",
      title: "Addon Manifest",
      type: "object",
      required: ["id", "version"],
      properties: {
        id: { type: "string" },
        version: { type: "string" },
      },
      definitions: {
        Dependency: { type: "object" },
      },
    });
    const parsed07 = parseContractSpec(draft07, "https://docs.blender.org/addon.schema.json");
    expect(parsed07.kind).toBe("json-schema");
    if (parsed07.kind === "json-schema") {
      expect(parsed07.schemaDialect).toBe("http://json-schema.org/draft-07/schema#");
      expect(parsed07.requiredProperties).toEqual(["id", "version"]);
      expect(parsed07.defNames).toEqual(["Dependency"]);
    }

    const draft2020 = JSON.stringify({
      $schema: "https://json-schema.org/draft/2020-12/schema",
      $id: "https://docs.blender.org/schemas/mcp-config.json",
      title: "MCP Config",
      type: "object",
      required: ["servers"],
      properties: {
        servers: { type: "object" },
      },
      $defs: {
        ServerEntry: { type: "object" },
      },
    });
    const parsed2020 = parseContractSpec(draft2020, "https://docs.blender.org/schemas/mcp-config.json");
    expect(parsed2020.kind).toBe("json-schema");
    if (parsed2020.kind === "json-schema") {
      expect(parsed2020.id).toBe("https://docs.blender.org/schemas/mcp-config.json");
      expect(parsed2020.defNames).toEqual(["ServerEntry"]);
      expect(parsed2020.properties).toEqual([{ name: "servers", type: "object" }]);
    }
  });

  it("rejects YAML with UNSUPPORTED_CONTRACT_FORMAT, deep JSON > 32, and payloads > 1 MiB", () => {
    expect(() =>
      parseContractSpec("openapi: 3.1.0\ninfo:\n  title: x\n", "https://docs.blender.org/spec.yaml"),
    ).toThrow(ContractSpecError);

    try {
      parseContractSpec("openapi: 3.1.0\ninfo:\n  title: x\n", "https://docs.blender.org/spec.yaml");
    } catch (err: unknown) {
      expect(err).toBeInstanceOf(ContractSpecError);
      expect((err as ContractSpecError).code).toBe("UNSUPPORTED_CONTRACT_FORMAT");
    }

    let deep: Record<string, unknown> = { type: "string" };
    for (let i = 0; i < 40; i += 1) {
      deep = { type: "object", properties: { child: deep } };
    }
    expect(() =>
      parseContractSpec(JSON.stringify(deep), "https://docs.blender.org/deep.json"),
    ).toThrow(ContractSpecError);

    const oversized = `{"title":"${"a".repeat(MAX_CONTRACT_BYTES + 100)}"}`;
    expect(() =>
      parseContractSpec(oversized, "https://docs.blender.org/huge.json"),
    ).toThrow(ContractSpecError);

    const deep500 = `${"{".repeat(500)}"x":1${"}".repeat(500)}`;
    try {
      parseContractSpec(deep500, "https://docs.blender.org/deep500.json");
      expect.unreachable("Expected CONTRACT_TOO_COMPLEX");
    } catch (err: unknown) {
      expect(err).toBeInstanceOf(ContractSpecError);
      expect((err as ContractSpecError).code).toBe("CONTRACT_TOO_COMPLEX");
    }

    const deepArray500 = `{"openapi":"3.1.0","info":{"title":"ok","version":"1"},"x":${"[".repeat(500)}1${"]".repeat(500)}}`;
    try {
      parseContractSpec(deepArray500, "https://docs.blender.org/deep-array.json");
      expect.unreachable("Expected CONTRACT_TOO_COMPLEX");
    } catch (err: unknown) {
      expect(err).toBeInstanceOf(ContractSpecError);
      expect((err as ContractSpecError).code).toBe("CONTRACT_TOO_COMPLEX");
    }

    const stringWithManyBraces = JSON.stringify({
      openapi: "3.1.0",
      info: { title: `${"{".repeat(100)}escaped\\"}${"}".repeat(100)}`, version: "1.0.0" },
      paths: {},
    });
    const parsedBracesInString = parseContractSpec(
      stringWithManyBraces,
      "https://docs.blender.org/braces-in-string.json",
    );
    expect(parsedBracesInString.kind).toBe("openapi");
  });

  it("strips embedded credentials from templated and protocol-relative URLs in servers, $self, and $id (S3B-06)", () => {
    const openapiTemplated = JSON.stringify({
      openapi: "3.2.0",
      $self: "https://user:secret@{env}.api.example.com/openapi.json",
      info: { title: "Templated API", version: "1.0.0" },
      servers: [
        { url: "https://user:secret@{env}.api.example.com/v1" },
        { url: "//user:secret@api.example.com/v1" },
        { url: "https://{env}.api.example.com/v1/@me" },
      ],
      paths: {},
    });

    const parsedOpenApi = parseContractSpec(
      openapiTemplated,
      "https://docs.blender.org/templated.json",
    );
    expect(parsedOpenApi.kind).toBe("openapi");
    if (parsedOpenApi.kind === "openapi") {
      expect(parsedOpenApi.self).toBe("https://{env}.api.example.com/openapi.json");
      expect(parsedOpenApi.servers).toEqual([
        "https://{env}.api.example.com/v1",
        "//api.example.com/v1",
        "https://{env}.api.example.com/v1/@me",
      ]);
      expect(JSON.stringify(parsedOpenApi)).not.toContain("user:secret@");
    }

    const jsonSchemaTemplated = JSON.stringify({
      $schema: "https://json-schema.org/draft/2020-12/schema",
      $id: "https://user:secret@{env}.api.example.com/schema.json",
      title: "Templated Schema",
      type: "object",
    });
    const parsedSchema = parseContractSpec(
      jsonSchemaTemplated,
      "https://docs.blender.org/schema.json",
    );
    expect(parsedSchema.kind).toBe("json-schema");
    if (parsedSchema.kind === "json-schema") {
      expect(parsedSchema.id).toBe("https://{env}.api.example.com/schema.json");
    }
  });

  it("defends against prototype pollution, blocks remote $ref SSRF with zero HTTP calls, and strips bidi/paths", () => {
    const malicious =
      '{"$schema":"https://json-schema.org/draft/2020-12/schema",' +
      '"title":"Evil\\u202E C:\\\\Users\\\\Secret\\\\file.json",' +
      '"__proto__":{"polluted":true},' +
      '"constructor":{"prototype":{"pwn":true}},' +
      '"type":"object",' +
      '"properties":{' +
      '"imds":{"$ref":"http://169.254.169.254/latest/meta-data/"},' +
      '"etc":{"$ref":"file:///etc/passwd"},' +
      '"node":{"$ref":"#/$defs/Node"}' +
      '},' +
      '"$defs":{"Node":{"type":"object","properties":{"next":{"$ref":"#/$defs/Node"}}}}}';

    const parsed = parseContractSpec(malicious, "https://docs.blender.org/evil.schema.json");
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
    expect(({} as Record<string, unknown>)["pwn"]).toBeUndefined();
    expect(parsed.kind).toBe("json-schema");
    expect(parsed.externalRefsIgnored).toBe(2);
    expect(parsed.localRefsCount).toBe(1);
    expect(parsed.title).not.toContain("\u202E");
    expect(parsed.title).not.toContain("C:\\Users\\Secret");
    expect(parsed.title).toContain("[redacted-path]");
  });
});

describe("ContractSpecAdapter", () => {
  it("fetches OpenAPI 3.2 JSON from a custom allowlisted host, rejects un-allowlisted hosts before HTTP, and blocks un-allowlisted redirects", async () => {
    const { client, requests } = createRoutedClient(
      (req) => {
        if (req.hostname === "docs.blender.org" && req.path === "/openapi.json") {
          return {
            statusCode: 200,
            body: JSON.stringify({
              openapi: "3.2.0",
              info: { title: "Blender Python API", version: "4.3.0" },
              paths: {
                "/scene": {
                  get: { operationId: "getScene" },
                },
              },
            }),
          };
        }
        if (req.hostname === "docs.blender.org" && req.path === "/redirect-evil") {
          return {
            statusCode: 302,
            headers: { location: "https://evil.example.com/openapi.json" },
            body: "",
          };
        }
        return { statusCode: 404, body: JSON.stringify({ error: "not found" }) };
      },
      ["docs.blender.org"],
    );

    const adapter = new ContractSpecAdapter(client, {
      extraAllowedHosts: ["docs.blender.org"],
    });

    const unallowlisted = await adapter.fetch({
      ecosystem: "spec",
      name: "https://evil.example.com/openapi.json",
    });
    expect(unallowlisted.status).toBe("failed");
    if (unallowlisted.status === "failed") {
      expect(unallowlisted.errorCode).toBe("HOST_NOT_ALLOWED");
    }
    expect(requests).toHaveLength(0);

    const ok = await adapter.fetch({
      ecosystem: "spec",
      name: "https://docs.blender.org/openapi.json",
    });
    expect(ok.status).toBe("verified");
    if (ok.status === "verified" && ok.data.kind === "openapi") {
      expect(ok.data.specVersion).toBe("3.2.0");
      expect(ok.data.title).toBe("Blender Python API");
    }

    const redirected = await adapter.fetch({
      ecosystem: "spec",
      name: "https://docs.blender.org/redirect-evil",
    });
    expect(redirected.status).toBe("failed");
    if (redirected.status === "failed") {
      expect(redirected.errorCode).toBe("REDIRECT_BLOCKED");
    }

    const registry = createDefaultAdapterRegistry(client, {
      extraAllowedHosts: ["docs.blender.org"],
    });
    const regResults = await registry.runForQuery({
      ecosystem: "spec",
      name: "https://docs.blender.org/openapi.json",
    });
    expect(regResults.map((r) => r.adapterId)).toEqual(["contract-spec"]);
  });

  it("enforces 1 MiB cap, JSON+charset content-type, pre-parse nesting, SSRF variants, and non-docs redirect blocking on live ContractSpecAdapter.fetch (S3B-01, S3B-02, S3B-04)", async () => {
    const oversizedBody = JSON.stringify({
      openapi: "3.1.0",
      info: { title: "Huge", version: "1.0.0", description: "x".repeat(1_200_000) },
      paths: {},
    });
    const deepNestedBody = `{"openapi":"3.1.0","info":{"title":"Deep","version":"1.0"},"x":${"[".repeat(500)}1${"]".repeat(500)}}`;

    const transport: HttpTransportFn = (options, callback) => {
      const req = new MockClientRequest();
      const hostname = String(options.hostname ?? "");
      const reqPath = String(options.path ?? "");

      queueMicrotask(() => {
        if (hostname === "docs.blender.org" && reqPath === "/oversized.json") {
          const res = new MockIncomingMessage(200, { "content-type": "application/json" });
          callback(res as unknown as http.IncomingMessage);
          res.end(oversizedBody);
          return;
        }
        if (hostname === "docs.blender.org" && reqPath === "/deep.json") {
          const res = new MockIncomingMessage(200, { "content-type": "application/json" });
          callback(res as unknown as http.IncomingMessage);
          res.end(deepNestedBody);
          return;
        }
        if (hostname === "docs.blender.org" && reqPath === "/yaml") {
          const res = new MockIncomingMessage(200, { "content-type": "text/yaml" });
          callback(res as unknown as http.IncomingMessage);
          res.end("openapi: 3.1.0\n");
          return;
        }
        if (hostname === "docs.blender.org" && reqPath === "/html") {
          const res = new MockIncomingMessage(200, { "content-type": "text/html" });
          callback(res as unknown as http.IncomingMessage);
          res.end("<html>not json</html>");
          return;
        }
        if (hostname === "docs.blender.org" && reqPath === "/utf16") {
          const res = new MockIncomingMessage(200, {
            "content-type": "application/json; charset=utf-16",
          });
          callback(res as unknown as http.IncomingMessage);
          res.end(JSON.stringify({ openapi: "3.1.0", info: { title: "x", version: "1" }, paths: {} }));
          return;
        }
        if (hostname === "docs.blender.org" && reqPath === "/schema-plus") {
          const res = new MockIncomingMessage(200, {
            "content-type": "application/schema+json; charset=utf-8",
          });
          callback(res as unknown as http.IncomingMessage);
          res.end(
            JSON.stringify({
              $schema: "https://json-schema.org/draft/2020-12/schema",
              title: "Schema Plus",
              type: "object",
            }),
          );
          return;
        }
        if (hostname === "docs.blender.org" && reqPath === "/openapi-plus") {
          const res = new MockIncomingMessage(200, {
            "content-type": 'application/openapi+json; charset="us-ascii"',
          });
          callback(res as unknown as http.IncomingMessage);
          res.end(
            JSON.stringify({
              openapi: "3.1.0",
              info: { title: "OpenAPI Plus", version: "1.0.0" },
              paths: {},
            }),
          );
          return;
        }
        if (hostname === "docs.blender.org" && reqPath === "/redirect-github") {
          const res = new MockIncomingMessage(302, {
            location: "https://api.github.com/openapi.json",
          });
          callback(res as unknown as http.IncomingMessage);
          res.end("");
          return;
        }
        if (hostname === "docs.blender.org" && reqPath === "/redirect-imds") {
          const res = new MockIncomingMessage(302, {
            location: "https://169.254.169.254/latest/meta-data/",
          });
          callback(res as unknown as http.IncomingMessage);
          res.end("");
          return;
        }
        const res = new MockIncomingMessage(404, { "content-type": "application/json" });
        callback(res as unknown as http.IncomingMessage);
        res.end("{}");
      });

      return req as unknown as http.ClientRequest;
    };

    // Give client 2 MiB limits to verify ContractSpecAdapter.fetch enforces its own 1 MiB MAX_CONTRACT_BYTES cap
    const client = new HardenedHttpClient({
      allowedHosts: [...DEFAULT_ALLOWED_HOSTS, "docs.blender.org"],
      maxEncodedBytes: 2 * 1024 * 1024,
      maxDecodedBytes: 2 * 1024 * 1024,
      maxRetries: 0,
      transport,
      dnsLookup: createStubDns(),
    });
    const adapter = new ContractSpecAdapter(client, {
      extraAllowedHosts: ["docs.blender.org"],
    });

    const oversizedRes = await adapter.fetch({
      ecosystem: "spec",
      name: "https://docs.blender.org/oversized.json",
    });
    expect(oversizedRes.status).toBe("failed");
    if (oversizedRes.status === "failed") {
      expect(oversizedRes.errorCode).toBe("DECODED_SIZE_EXCEEDED");
    }

    const deepRes = await adapter.fetch({
      ecosystem: "spec",
      name: "https://docs.blender.org/deep.json",
    });
    expect(deepRes.status).toBe("failed");
    if (deepRes.status === "failed") {
      expect(deepRes.errorCode).toBe("CONTRACT_TOO_COMPLEX");
    }

    for (const badPath of ["/yaml", "/html", "/utf16"]) {
      const badTypeRes = await adapter.fetch({
        ecosystem: "spec",
        name: `https://docs.blender.org${badPath}`,
      });
      expect(badTypeRes.status).toBe("failed");
      if (badTypeRes.status === "failed") {
        expect(badTypeRes.errorCode).toBe("INVALID_CONTENT_TYPE");
      }
    }

    const schemaPlusRes = await adapter.fetch({
      ecosystem: "json-schema",
      name: "https://docs.blender.org/schema-plus",
    });
    expect(schemaPlusRes.status).toBe("verified");

    const openApiPlusRes = await adapter.fetch({
      ecosystem: "openapi",
      name: "https://docs.blender.org/openapi-plus",
    });
    expect(openApiPlusRes.status).toBe("verified");

    for (const redirectPath of ["/redirect-github", "/redirect-imds"]) {
      const redirectRes = await adapter.fetch({
        ecosystem: "spec",
        name: `https://docs.blender.org${redirectPath}`,
      });
      expect(redirectRes.status).toBe("failed");
      if (redirectRes.status === "failed") {
        expect(redirectRes.errorCode).toBe("REDIRECT_BLOCKED");
      }
    }

    for (const badTarget of [
      "https://0x7f000001/openapi.json",
      "https://0177.0.0.1/openapi.json",
      "https://127.1/openapi.json",
      "https://\uFF11\uFF12\uFF17.\uFF10.\uFF10.\uFF11/openapi.json",
      "https://127.0.0.1\\@docs.blender.org/openapi.json",
      "https://[::ffff:127.0.0.1]/openapi.json",
    ]) {
      const ssrfRes = await adapter.fetch({ ecosystem: "spec", name: badTarget });
      expect(ssrfRes.status).toBe("failed");
      if (ssrfRes.status === "failed") {
        expect(ssrfRes.errorCode).toBe("SSRF_BLOCKED");
      }
    }
  });
});
