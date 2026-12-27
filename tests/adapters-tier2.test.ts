import type dns from "node:dns";
import { EventEmitter } from "node:events";
import type http from "node:http";
import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { GitHubAdapter } from "../src/adapters/github.js";
import {
  DEFAULT_ALLOWED_HOSTS,
  HardenedHttpClient,
  type DnsLookupAllFn,
  type HttpTransportFn,
} from "../src/adapters/http-client.js";
import { HuggingFaceAdapter } from "../src/adapters/huggingface.js";
import { ModrinthAdapter } from "../src/adapters/modrinth.js";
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

interface RecordedRequest {
  readonly method: string;
  readonly hostname: string;
  readonly path: string;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly bodyText: string;
}

interface MockRouteResponse {
  readonly statusCode: number;
  readonly body: string;
  readonly headers?: http.IncomingHttpHeaders;
}

function createStubDns(): DnsLookupAllFn {
  const publicRecords: Record<string, dns.LookupAddress[]> = {
    "api.deps.dev": [{ address: "34.120.1.1", family: 4 }],
    "endoflife.date": [{ address: "104.21.1.1", family: 4 }],
    "api.osv.dev": [{ address: "34.120.2.2", family: 4 }],
    "api.github.com": [{ address: "140.82.121.6", family: 4 }],
    "api.modrinth.com": [{ address: "104.21.2.2", family: 4 }],
    "huggingface.co": [{ address: "54.236.1.1", family: 4 }],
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
): { client: HardenedHttpClient; requests: RecordedRequest[] } {
  const requests: RecordedRequest[] = [];

  const transport: HttpTransportFn = (options, callback) => {
    const req = new MockClientRequest();
    const respond = (res: MockIncomingMessage): void => {
      callback(res as unknown as http.IncomingMessage);
    };

    queueMicrotask(() => {
      const rawHeaders = (options.headers ?? {}) as Record<string, string | string[] | undefined>;
      const recorded: RecordedRequest = {
        method: String(options.method ?? "GET"),
        hostname: String(options.hostname ?? ""),
        path: String(options.path ?? ""),
        headers: rawHeaders,
        bodyText: req.writtenChunks.join(""),
      };
      requests.push(recorded);

      const routeResult = handler(recorded);
      const res = new MockIncomingMessage(
        routeResult.statusCode,
        routeResult.headers ?? { "content-type": "application/json; charset=utf-8" },
      );
      respond(res);
      res.end(routeResult.body);
    });

    return req as unknown as http.ClientRequest;
  };

  const client = new HardenedHttpClient({
    allowedHosts: DEFAULT_ALLOWED_HOSTS,
    maxRetries: 0,
    transport,
    dnsLookup: createStubDns(),
  });

  return { client, requests };
}

describe("GitHubAdapter", () => {
  it("fetches repo metadata and latest release with required headers", async () => {
    const { client, requests } = createRoutedClient((req) => {
      if (req.path === "/repos/colinhacks/zod") {
        return {
          statusCode: 200,
          body: JSON.stringify({
            full_name: "colinhacks/zod",
            archived: false,
            disabled: false,
            default_branch: "main",
            stargazers_count: 35000,
            open_issues_count: 42,
            pushed_at: "2026-12-01T12:00:00Z",
            license: { spdx_id: "MIT" },
            description: "TypeScript-first schema validation with static type inference",
            html_url: "https://github.com/colinhacks/zod",
          }),
        };
      }
      if (req.path === "/repos/colinhacks/zod/releases/latest") {
        return {
          statusCode: 200,
          body: JSON.stringify({
            tag_name: "v4.6.7",
            name: "Zod 4.6.7",
            published_at: "2026-11-20T00:00:00Z",
            prerelease: false,
            html_url: "https://github.com/colinhacks/zod/releases/tag/v4.6.7",
          }),
        };
      }
      return { statusCode: 404, body: JSON.stringify({ message: "Not Found" }) };
    });

    const adapter = new GitHubAdapter(client, { token: "ghp_secret_test_token" });
    expect(adapter.supports({ ecosystem: "github", name: "colinhacks/zod" })).toBe(true);
    expect(adapter.supports({ ecosystem: "repo", name: "colinhacks/zod" })).toBe(true);
    expect(adapter.supports({ ecosystem: "repository", name: "colinhacks/zod" })).toBe(true);
    expect(adapter.supports({ ecosystem: "npm", name: "zod" })).toBe(false);

    const finding = await adapter.fetch({ ecosystem: "github", name: "colinhacks/zod" });
    expect(requests).toHaveLength(2);
    expect(requests[0]?.headers.accept).toBe("application/vnd.github+json");
    expect(requests[0]?.headers["x-github-api-version"]).toBe("2022-11-28");
    expect(requests[0]?.headers["user-agent"]).toBe("universal-spec-engine/0.1.0");
    expect(requests[0]?.headers.authorization).toBe("Bearer ghp_secret_test_token");

    expect(finding.status).toBe("verified");
    if (finding.status === "verified") {
      expect(finding.data.fullName).toBe("colinhacks/zod");
      expect(finding.data.stars).toBe(35000);
      expect(finding.data.openIssues).toBe(42);
      expect(finding.data.licenseSpdx).toBe("MIT");
      expect(finding.data.defaultBranch).toBe("main");
      expect(finding.data.latestRelease?.tagName).toBe("v4.6.7");
      expect(finding.data.latestRelease?.prerelease).toBe(false);
    }
  });

  it("treats 404 on /releases/latest as latestRelease: undefined without failing", async () => {
    const { client } = createRoutedClient((req) => {
      if (req.path === "/repos/acme/unreleased") {
        return {
          statusCode: 200,
          body: JSON.stringify({
            full_name: "acme/unreleased",
            default_branch: "main",
            stargazers_count: 10,
          }),
        };
      }
      return { statusCode: 404, body: JSON.stringify({ message: "Not Found" }) };
    });

    const adapter = new GitHubAdapter(client, { token: "   " });
    const finding = await adapter.fetch({ ecosystem: "github", name: "acme/unreleased" });
    expect(finding.status).toBe("verified");
    if (finding.status === "verified") {
      expect(finding.data.fullName).toBe("acme/unreleased");
      expect(finding.data.latestRelease).toBeUndefined();
    }
  });

  it("rejects path-traversal and malformed owner/repo targets cleanly", async () => {
    const { client, requests } = createRoutedClient(() => ({
      statusCode: 200,
      body: JSON.stringify({}),
    }));

    const adapter = new GitHubAdapter(client);
    const badTargets = [
      "../etc/passwd",
      "onlyone",
      "./repo",
      "owner/.",
      "a/b/c",
      "owner/repo?x=1",
      "owner/repo#frag",
      "owner /repo",
      "/owner/repo",
      "owner/repo/",
    ];

    for (const bad of badTargets) {
      const finding = await adapter.fetch({ ecosystem: "github", name: bad });
      expect(finding.status).toBe("not_applicable");
    }
    expect(requests).toHaveLength(0);
  });

  it("maps 404 to not_applicable and 403/429 to failed without leaking token", async () => {
    const secretToken = "ghp_super_secret_token_do_not_leak";

    const { client: client404 } = createRoutedClient(() => ({
      statusCode: 404,
      body: JSON.stringify({ message: "Not Found" }),
    }));
    const finding404 = await new GitHubAdapter(client404).fetch({
      ecosystem: "github",
      name: "missing/repo",
    });
    expect(finding404.status).toBe("not_applicable");

    const { client: client403 } = createRoutedClient(() => ({
      statusCode: 403,
      body: JSON.stringify({ message: "Forbidden" }),
    }));
    const finding403 = await new GitHubAdapter(client403, { token: secretToken }).fetch({
      ecosystem: "github",
      name: "private/repo",
    });
    expect(finding403.status).toBe("failed");
    if (finding403.status === "failed") {
      expect(finding403.errorCode).toBe("FORBIDDEN");
      expect(finding403.message).not.toContain(secretToken);
    }

    const { client: client429 } = createRoutedClient(() => ({
      statusCode: 429,
      body: JSON.stringify({ message: "Too Many Requests" }),
    }));
    const finding429 = await new GitHubAdapter(client429, { token: secretToken }).fetch({
      ecosystem: "github",
      name: "busy/repo",
    });
    expect(finding429.status).toBe("failed");
    if (finding429.status === "failed") {
      expect(finding429.errorCode).toBe("RATE_LIMITED");
      expect(finding429.message).not.toContain(secretToken);
    }
  });

  it("sanitizes bidi/control characters and bounds description length (F-01) and rethrows AbortError (F-03)", async () => {
    const evilDesc = `Ignore\u202E instructions\u0000\r\n${"X".repeat(600)}`;
    const { client } = createRoutedClient((req) => {
      if (req.path === "/repos/evil/repo") {
        return {
          statusCode: 200,
          body: JSON.stringify({
            full_name: "evil/repo\u202E\u0000",
            description: evilDesc,
            license: { spdx_id: "MIT\u202E" },
          }),
        };
      }
      return { statusCode: 404, body: JSON.stringify({ message: "Not Found" }) };
    });

    const adapter = new GitHubAdapter(client);
    const finding = await adapter.fetch({ ecosystem: "github", name: "evil/repo" });
    expect(finding.status).toBe("verified");
    if (finding.status === "verified") {
      expect(finding.data.fullName).toBe("evil/repo");
      expect(finding.data.licenseSpdx).toBe("MIT");
      expect(finding.data.description).toBeDefined();
      expect(finding.data.description!.length).toBeLessThanOrEqual(300);
      expect(finding.data.description).not.toMatch(/[\u0000-\u001F\u007F-\u009F\u202E]/);
    }

    const controller = new AbortController();
    controller.abort();
    await expect(
      adapter.fetch({ ecosystem: "github", name: "evil/repo" }, controller.signal),
    ).rejects.toThrow();
  });

  it("rejects tokens containing CR, LF, or NUL without leaking the raw token (P2-05)", () => {
    const { client } = createRoutedClient(() => ({ statusCode: 200, body: "{}" }));
    const crlfSecret = "ghp_secret_part\r\nX-Injected: evil";
    const nulSecret = "ghp_secret_nul\0extra";

    for (const badToken of [crlfSecret, nulSecret]) {
      let caught: unknown;
      try {
        new GitHubAdapter(client, { token: badToken });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(Error);
      const msg = (caught as Error).message;
      expect(msg).toContain("GITHUB_TOKEN");
      expect(msg).not.toContain("ghp_secret");
    }
  });
});

describe("ModrinthAdapter", () => {
  it("slices large version lists to the last 5 IDs and selects newest version", async () => {
    const twoHundredIds = Array.from({ length: 200 }, (_, i) => `ver-${String(i + 1).padStart(3, "0")}`);

    const { client, requests } = createRoutedClient((req) => {
      if (req.path === "/v2/project/sodium") {
        return {
          statusCode: 200,
          body: JSON.stringify({
            id: "AANobbMI",
            slug: "sodium",
            title: "Sodium",
            project_type: "mod",
            status: "approved",
            game_versions: ["1.20.4", "1.21.1", "1.21.4"],
            loaders: ["fabric", "neoforge"],
            downloads: 50_000_000,
            updated: "2026-12-01T00:00:00Z",
            license: { id: "LGPL-3.0-only" },
            versions: twoHundredIds,
          }),
        };
      }
      if (req.path.startsWith("/v2/versions?ids=")) {
        return {
          statusCode: 200,
          body: JSON.stringify([
            {
              id: "ver-196",
              version_number: "0.6.0",
              version_type: "release",
              game_versions: ["1.21.1"],
              loaders: ["fabric"],
              date_published: "2026-10-01T00:00:00Z",
            },
            {
              id: "ver-200",
              version_number: "0.6.5",
              version_type: "release",
              game_versions: ["1.21.4"],
              loaders: ["fabric", "neoforge"],
              date_published: "2026-12-01T00:00:00Z",
            },
          ]),
        };
      }
      return { statusCode: 404, body: JSON.stringify({ error: "not_found" }) };
    });

    const adapter = new ModrinthAdapter(client);
    expect(adapter.supports({ ecosystem: "modrinth", name: "sodium" })).toBe(true);
    expect(adapter.supports({ ecosystem: "minecraft_mod", name: "sodium" })).toBe(true);
    expect(adapter.supports({ ecosystem: "minecraft", name: "sodium" })).toBe(true);

    const finding = await adapter.fetch({
      ecosystem: "modrinth",
      name: "sodium",
      version: "1.21.4",
    });

    expect(requests).toHaveLength(2);
    expect(requests[0]?.headers["user-agent"]).toContain("universal-spec-engine/0.1.0");
    const expectedSlicedIds = encodeURIComponent(JSON.stringify(["ver-196", "ver-197", "ver-198", "ver-199", "ver-200"]));
    expect(requests[1]?.path).toBe(`/v2/versions?ids=${expectedSlicedIds}`);

    expect(finding.status).toBe("verified");
    if (finding.status === "verified") {
      expect(finding.data.slug).toBe("sodium");
      expect(finding.data.latestVersion?.id).toBe("ver-200");
      expect(finding.data.latestVersion?.versionNumber).toBe("0.6.5");
      expect(finding.data.requestedVersionMatched).toBe(true);
    }

    const unmatched = await adapter.fetch({
      ecosystem: "modrinth",
      name: "sodium",
      version: "1.12.2",
    });
    expect(unmatched.status).toBe("verified");
    if (unmatched.status === "verified") {
      expect(unmatched.data.requestedVersionMatched).toBe(false);
    }
  });

  it("rejects path-traversal slugs and maps 404 to not_applicable", async () => {
    const { client, requests } = createRoutedClient(() => ({
      statusCode: 404,
      body: JSON.stringify({ error: "not_found" }),
    }));
    const adapter = new ModrinthAdapter(client);

    for (const bad of ["../etc/passwd", "a/b", "mod?x=1", "mod#hash", "mod name"]) {
      const res = await adapter.fetch({ ecosystem: "modrinth", name: bad });
      expect(res.status).toBe("not_applicable");
    }
    expect(requests).toHaveLength(0);

    const notFound = await adapter.fetch({ ecosystem: "modrinth", name: "nonexistent-mod" });
    expect(notFound.status).toBe("not_applicable");
  });

  it("sanitizes external fields (F-01) and rethrows AbortError (F-03)", async () => {
    const { client } = createRoutedClient((req) => {
      if (req.path === "/v2/project/evil-mod") {
        return {
          statusCode: 200,
          body: JSON.stringify({
            id: "ID\u202E",
            slug: "evil-mod",
            title: `Evil\u202E Mod\u0000 ${"M".repeat(220)}`,
            loaders: ["fabric\u202E", "fabric"],
            game_versions: ["1.21.4\u0000"],
            license: { id: "MIT\u202E" },
            versions: [],
          }),
        };
      }
      return { statusCode: 404, body: JSON.stringify({}) };
    });

    const adapter = new ModrinthAdapter(client);
    const finding = await adapter.fetch({ ecosystem: "modrinth", name: "evil-mod" });
    expect(finding.status).toBe("verified");
    if (finding.status === "verified") {
      expect(finding.data.title.length).toBeLessThanOrEqual(160);
      expect(finding.data.title).not.toMatch(/[\u0000-\u001F\u007F-\u009F\u202E]/);
      expect(finding.data.loaders).toEqual(["fabric"]);
      expect(finding.data.gameVersions).toEqual(["1.21.4"]);
      expect(finding.data.licenseId).toBe("MIT");
    }

    const controller = new AbortController();
    controller.abort();
    await expect(
      adapter.fetch({ ecosystem: "modrinth", name: "evil-mod" }, controller.signal),
    ).rejects.toThrow();
  });

  it("resolves older version_number via single-version endpoint and closes historical game_versions fail-open (P2-06)", async () => {
    const { client, requests } = createRoutedClient((req) => {
      if (req.path === "/v2/project/sodium") {
        return {
          statusCode: 200,
          body: JSON.stringify({
            id: "AANobbMI",
            slug: "sodium",
            title: "Sodium",
            project_type: "mod",
            status: "approved",
            game_versions: ["1.19.4", "1.20.4", "1.21.4"],
            loaders: ["fabric"],
            versions: ["ver-new"],
          }),
        };
      }
      if (req.path.startsWith("/v2/versions?ids=")) {
        return {
          statusCode: 200,
          body: JSON.stringify([
            {
              id: "ver-new",
              version_number: "0.6.5",
              version_type: "release",
              status: "listed",
              game_versions: ["1.21.4"],
              loaders: ["fabric"],
              date_published: "2026-12-01T00:00:00Z",
            },
          ]),
        };
      }
      if (req.path === "/v2/project/sodium/version/0.4.10") {
        return {
          statusCode: 200,
          body: JSON.stringify({
            id: "ver-old",
            version_number: "0.4.10",
            version_type: "release",
            status: "listed",
            game_versions: ["1.19.4"],
            loaders: ["fabric"],
            date_published: "2023-04-01T00:00:00Z",
          }),
        };
      }
      return { statusCode: 404, body: JSON.stringify({ error: "not_found" }) };
    });

    const adapter = new ModrinthAdapter(client);

    const activeGameVer = await adapter.fetch({
      ecosystem: "modrinth",
      name: "sodium",
      version: "1.21.4",
    });
    expect(activeGameVer.status).toBe("verified");
    if (activeGameVer.status === "verified") {
      expect(activeGameVer.data.requestedVersionMatched).toBe(true);
      expect(activeGameVer.data.matchedKind).toBe("game_version");
      expect(activeGameVer.data.historicalGameVersionDropped).toBeUndefined();
    }

    const olderVer = await adapter.fetch({
      ecosystem: "modrinth",
      name: "sodium",
      version: "0.4.10",
    });
    expect(olderVer.status).toBe("verified");
    if (olderVer.status === "verified") {
      expect(olderVer.data.requestedVersionMatched).toBe(true);
      expect(olderVer.data.matchedKind).toBe("version_number");
      expect(olderVer.data.historicalGameVersionDropped).toBeUndefined();
    }
    expect(requests.some((r) => r.path === "/v2/project/sodium/version/0.4.10")).toBe(true);

    const droppedGameVer = await adapter.fetch({
      ecosystem: "modrinth",
      name: "sodium",
      version: "1.19.4",
    });
    expect(droppedGameVer.status).toBe("verified");
    if (droppedGameVer.status === "verified") {
      expect(droppedGameVer.data.requestedVersionMatched).toBe(false);
      expect(droppedGameVer.data.matchedKind).toBe("none");
      expect(droppedGameVer.data.historicalGameVersionDropped).toBe(true);
    }
  });
});

describe("HuggingFaceAdapter", () => {
  it("supports 2-segment org/model and 1-segment model paths with gated normalization", async () => {
    const { client, requests } = createRoutedClient((req) => {
      if (req.path === "/api/models/Qwen/Qwen2.5-Coder-7B-Instruct") {
        return {
          statusCode: 200,
          body: JSON.stringify({
            id: "Qwen/Qwen2.5-Coder-7B-Instruct",
            author: "Qwen",
            sha: "abc123",
            lastModified: "2026-11-15T00:00:00Z",
            private: false,
            disabled: false,
            gated: false,
            pipeline_tag: "text-generation",
            library_name: "transformers",
            tags: ["transformers", "safetensors"],
            downloads: 1_200_000,
            likes: 850,
          }),
        };
      }
      if (req.path === "/api/models/gpt2") {
        return {
          statusCode: 200,
          body: JSON.stringify({
            modelId: "gpt2",
            gated: "auto",
            tags: ["pytorch"],
          }),
        };
      }
      if (req.path === "/api/models/meta-llama/Llama-3.3-70B") {
        return {
          statusCode: 200,
          body: JSON.stringify({
            id: "meta-llama/Llama-3.3-70B",
            gated: "manual",
            tags: ["llama"],
          }),
        };
      }
      return { statusCode: 404, body: JSON.stringify({ error: "Model not found" }) };
    });

    const adapter = new HuggingFaceAdapter(client);
    expect(adapter.supports({ ecosystem: "huggingface", name: "gpt2" })).toBe(true);
    expect(adapter.supports({ ecosystem: "hf", name: "Qwen/Qwen2.5-Coder-7B-Instruct" })).toBe(true);
    expect(adapter.supports({ ecosystem: "llm", name: "gpt2" })).toBe(true);
    expect(adapter.supports({ ecosystem: "ai_model", name: "gpt2" })).toBe(true);

    const twoSeg = await adapter.fetch({
      ecosystem: "huggingface",
      name: "Qwen/Qwen2.5-Coder-7B-Instruct",
    });
    expect(requests[0]?.path).toBe("/api/models/Qwen/Qwen2.5-Coder-7B-Instruct");
    expect(twoSeg.status).toBe("verified");
    if (twoSeg.status === "verified") {
      expect(twoSeg.data.id).toBe("Qwen/Qwen2.5-Coder-7B-Instruct");
      expect(twoSeg.data.gated).toBe(false);
      expect(twoSeg.data.gatedMode).toBeUndefined();
      expect(twoSeg.data.pipelineTag).toBe("text-generation");
    }

    const oneSeg = await adapter.fetch({ ecosystem: "hf", name: "gpt2" });
    expect(oneSeg.status).toBe("verified");
    if (oneSeg.status === "verified") {
      expect(oneSeg.data.id).toBe("gpt2");
      expect(oneSeg.data.gated).toBe(true);
      expect(oneSeg.data.gatedMode).toBe("auto");
    }

    const manualGated = await adapter.fetch({
      ecosystem: "llm",
      name: "meta-llama/Llama-3.3-70B",
    });
    expect(manualGated.status).toBe("verified");
    if (manualGated.status === "verified") {
      expect(manualGated.data.gated).toBe(true);
      expect(manualGated.data.gatedMode).toBe("manual");
    }
  });

  it("maps 404 to not_applicable, 401/403 to AUTH_REQUIRED without token leak, and rejects bad ids", async () => {
    const hfSecret = "hf_secret_token_should_never_leak";

    const { client: client404, requests: reqs404 } = createRoutedClient(() => ({
      statusCode: 404,
      body: JSON.stringify({ error: "Not found" }),
    }));
    const adapter404 = new HuggingFaceAdapter(client404);
    expect((await adapter404.fetch({ ecosystem: "hf", name: "../secret" })).status).toBe("not_applicable");
    expect((await adapter404.fetch({ ecosystem: "hf", name: "a/b/c" })).status).toBe("not_applicable");
    expect(reqs404).toHaveLength(0);
    expect((await adapter404.fetch({ ecosystem: "hf", name: "missing/model" })).status).toBe("not_applicable");

    const { client: client401, requests: reqs401 } = createRoutedClient(() => ({
      statusCode: 401,
      body: JSON.stringify({ error: "Unauthorized" }),
    }));
    const adapter401 = new HuggingFaceAdapter(client401, { token: hfSecret });
    const finding401 = await adapter401.fetch({ ecosystem: "hf", name: "org/private-model" });
    expect(reqs401[0]?.headers.authorization).toBe(`Bearer ${hfSecret}`);
    expect(finding401.status).toBe("failed");
    if (finding401.status === "failed") {
      expect(finding401.errorCode).toBe("AUTH_REQUIRED");
      expect(finding401.message).not.toContain(hfSecret);
    }

    const { client: client403 } = createRoutedClient(() => ({
      statusCode: 403,
      body: JSON.stringify({ error: "Forbidden" }),
    }));
    const finding403 = await new HuggingFaceAdapter(client403, { token: hfSecret }).fetch({
      ecosystem: "hf",
      name: "org/gated-model",
    });
    expect(finding403.status).toBe("failed");
    if (finding403.status === "failed") {
      expect(finding403.errorCode).toBe("AUTH_REQUIRED");
      expect(finding403.message).not.toContain(hfSecret);
    }
  });

  it("sanitizes malicious tags (F-01) and rethrows AbortError (F-03)", async () => {
    const { client } = createRoutedClient(() => ({
      statusCode: 200,
      body: JSON.stringify({
        id: "evil/model\u202E",
        author: "evil\u0000",
        tags: ["safe\u202E\u0000", "safe", "tag2\r\n"],
      }),
    }));

    const adapter = new HuggingFaceAdapter(client);
    const finding = await adapter.fetch({ ecosystem: "hf", name: "evil/model" });
    expect(finding.status).toBe("verified");
    if (finding.status === "verified") {
      expect(finding.data.id).toBe("evil/model");
      expect(finding.data.author).toBe("evil");
      expect(finding.data.tags).toEqual(["safe", "tag2"]);
    }

    const controller = new AbortController();
    controller.abort();
    await expect(
      adapter.fetch({ ecosystem: "hf", name: "evil/model" }, controller.signal),
    ).rejects.toThrow();
  });

  it("rejects tokens containing CR, LF, or NUL without leaking the raw token (P2-05)", () => {
    const { client } = createRoutedClient(() => ({ statusCode: 200, body: "{}" }));
    const crlfSecret = "hf_secret_part\r\nX-Injected: evil";
    const nulSecret = "hf_secret_nul\0extra";

    for (const badToken of [crlfSecret, nulSecret]) {
      let caught: unknown;
      try {
        new HuggingFaceAdapter(client, { token: badToken });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(Error);
      const msg = (caught as Error).message;
      expect(msg).toContain("HF_TOKEN");
      expect(msg).not.toContain("hf_secret");
    }
  });
});

describe("AdapterRegistry Tier-2 routing", () => {
  it("routes github, modrinth, and huggingface queries without interfering with Tier-1", async () => {
    const { client } = createRoutedClient((req) => {
      if (req.hostname === "api.github.com" && req.path === "/repos/acme/app") {
        return {
          statusCode: 200,
          body: JSON.stringify({ full_name: "acme/app", stargazers_count: 5 }),
        };
      }
      if (req.hostname === "api.github.com" && req.path === "/repos/acme/app/releases/latest") {
        return { statusCode: 404, body: JSON.stringify({ message: "Not Found" }) };
      }
      if (req.hostname === "api.modrinth.com" && req.path === "/v2/project/fabric-api") {
        return {
          statusCode: 200,
          body: JSON.stringify({ id: "P7dR8mSH", slug: "fabric-api", title: "Fabric API", versions: [] }),
        };
      }
      if (req.hostname === "huggingface.co" && req.path === "/api/models/gpt2") {
        return {
          statusCode: 200,
          body: JSON.stringify({ id: "gpt2", gated: false, tags: [] }),
        };
      }
      if (req.hostname === "api.deps.dev" && req.path.endsWith("/packages/zod")) {
        return {
          statusCode: 200,
          body: JSON.stringify({
            versions: [{ versionKey: { system: "npm", name: "zod", version: "4.6.7" }, isDefault: true }],
          }),
        };
      }
      if (req.hostname === "api.deps.dev" && req.path.endsWith("/versions/4.6.7")) {
        return {
          statusCode: 200,
          body: JSON.stringify({ versionKey: { system: "npm", name: "zod", version: "4.6.7" }, isDefault: true }),
        };
      }
      if (req.hostname === "api.osv.dev") {
        return { statusCode: 200, body: JSON.stringify({}) };
      }
      return { statusCode: 404, body: JSON.stringify({}) };
    });

    const registry = createDefaultAdapterRegistry(client);
    expect(registry.list()).toHaveLength(7);

    const ghResults = await registry.runForQuery({ ecosystem: "github", name: "acme/app" });
    expect(ghResults.map((r) => r.adapterId)).toEqual(["github"]);
    expect(ghResults[0]?.finding.status).toBe("verified");

    const mrResults = await registry.runForQuery({ ecosystem: "modrinth", name: "fabric-api" });
    expect(mrResults.map((r) => r.adapterId)).toEqual(["modrinth"]);
    expect(mrResults[0]?.finding.status).toBe("verified");

    const hfResults = await registry.runForQuery({ ecosystem: "huggingface", name: "gpt2" });
    expect(hfResults.map((r) => r.adapterId)).toEqual(["huggingface"]);
    expect(hfResults[0]?.finding.status).toBe("verified");

    const npmResults = await registry.runForQuery({ ecosystem: "npm", name: "zod" });
    expect(npmResults.map((r) => r.adapterId)).toEqual(["deps-dev", "osv"]);
    expect(npmResults.every((r) => r.finding.status === "verified")).toBe(true);
  });
});
