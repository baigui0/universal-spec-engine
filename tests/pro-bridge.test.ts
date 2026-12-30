import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { InMemoryTransport, type JSONRPCMessage } from "@modelcontextprotocol/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ProCloudClient } from "../src/bridge/cloud-client.js";
import {
  DEFAULT_PRO_ENDPOINT,
  getSafeEndpointHost,
  isValidProApiKey,
  resolveProEntitlement
} from "../src/bridge/entitlement.js";
import { PRO_TOOL_NAMES } from "../src/bridge/unified-mcp-bridge.js";
import {
  buildQuickTasteDiscoveryPrompt,
  resolveQuickTastePreferences
} from "../src/core/quick-taste.js";
import { ProjectStateMachine } from "../src/core/state-machine.js";
import { createSpecEngineServer } from "../src/server.js";

interface JsonRpcResponseEnvelope {
  readonly jsonrpc: "2.0";
  readonly id?: string | number | null;
  readonly result?: Record<string, unknown>;
  readonly error?: { readonly code: number; readonly message: string; readonly data?: unknown };
}

class InProcessJsonRpcClient {
  private readonly clientTransport: InMemoryTransport;
  private readonly pending = new Map<
    number,
    { resolve: (value: JsonRpcResponseEnvelope) => void; reject: (err: Error) => void }
  >();
  private nextId = 1;

  public constructor(clientTransport: InMemoryTransport) {
    this.clientTransport = clientTransport;
    this.clientTransport.onmessage = (msg: JSONRPCMessage) => {
      if ("id" in msg && msg.id !== undefined && msg.id !== null) {
        const idNum = Number(msg.id);
        const waiter = this.pending.get(idNum);
        if (waiter !== undefined) {
          this.pending.delete(idNum);
          waiter.resolve(msg as unknown as JsonRpcResponseEnvelope);
        }
      }
    };
  }

  public async request(
    method: string,
    params?: Record<string, unknown>
  ): Promise<JsonRpcResponseEnvelope> {
    const id = this.nextId;
    this.nextId += 1;

    const promise = new Promise<JsonRpcResponseEnvelope>((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
    });

    await this.clientTransport.send({
      jsonrpc: "2.0",
      id,
      method,
      ...(params !== undefined ? { params } : {})
    });

    return promise;
  }

  public async notify(method: string, params?: Record<string, unknown>): Promise<void> {
    await this.clientTransport.send({
      jsonrpc: "2.0",
      method,
      ...(params !== undefined ? { params } : {})
    });
  }
}

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "use-pro-bridge-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      await rm(dir, { recursive: true, force: true });
    }
  }
});

describe("Pro Bridge entitlement & endpoint resolver", () => {
  it("defaults to free-local mode when USE_PRO_API_KEY is missing or malformed", () => {
    expect(resolveProEntitlement({})).toEqual({
      isProEnabled: false,
      endpoint: DEFAULT_PRO_ENDPOINT,
      mode: "free-local"
    });

    const malformedKeys = [
      "",
      "   ",
      "sk_live_1234567890abcdef",
      "use_pro_short",
      "use_pro_has whitespace_123456",
      "use_pro_newline\n1234567890"
    ];

    for (const badKey of malformedKeys) {
      expect(isValidProApiKey(badKey)).toBe(false);
      const resolved = resolveProEntitlement({ USE_PRO_API_KEY: badKey });
      expect(resolved.isProEnabled).toBe(false);
      expect(resolved.mode).toBe("free-local");
      expect(resolved.apiKey).toBeUndefined();
      expect(JSON.stringify(resolved)).not.toContain(badKey.trim() || "sk_live");
    }
  });

  it("enables pro-cloud mode for valid use_pro_ keys and supports custom USE_PRO_ENDPOINT", () => {
    const validKey = "use_pro_live_9876543210abcdef";
    const defaultResolved = resolveProEntitlement({ USE_PRO_API_KEY: validKey });
    expect(defaultResolved).toEqual({
      isProEnabled: true,
      apiKey: validKey,
      endpoint: DEFAULT_PRO_ENDPOINT,
      mode: "pro-cloud"
    });
    expect(getSafeEndpointHost(defaultResolved.endpoint)).toBe(
      "universal-spec-engine-pro.baiguibed.workers.dev"
    );

    const customEndpoint = "https://pro.custom-domain.example/api/mcp";
    const customResolved = resolveProEntitlement({
      USE_PRO_API_KEY: `  ${validKey}  `,
      USE_PRO_ENDPOINT: customEndpoint
    });
    expect(customResolved).toEqual({
      isProEnabled: true,
      apiKey: validKey,
      endpoint: customEndpoint,
      mode: "pro-cloud"
    });
    expect(getSafeEndpointHost(customResolved.endpoint)).toBe("pro.custom-domain.example");
  });

  it("rejects non-HTTPS or credential-bearing USE_PRO_ENDPOINT safely", () => {
    const validKey = "use_pro_live_9876543210abcdef";

    const httpEndpoint = resolveProEntitlement({
      USE_PRO_API_KEY: validKey,
      USE_PRO_ENDPOINT: "http://insecure.example.com/api/mcp"
    });
    expect(httpEndpoint.isProEnabled).toBe(false);
    expect(httpEndpoint.mode).toBe("free-local");
    expect(httpEndpoint.apiKey).toBeUndefined();

    const embeddedCreds = resolveProEntitlement({
      USE_PRO_API_KEY: validKey,
      USE_PRO_ENDPOINT: "https://user:pass@custom.example.com/api/mcp"
    });
    expect(embeddedCreds.isProEnabled).toBe(false);
    expect(embeddedCreds.mode).toBe("free-local");
  });
});

describe("ProCloudClient mocked fetch forwarding & error handling", () => {
  const apiKey = "use_pro_secret_key_alpha_123456";

  it("forwards JSON-RPC 2.0 POST with Bearer auth and returns 200 MCP tool result", async () => {
    const fetchMock = vi.fn<typeof fetch>(async (_input, init) => {
      const headers = init?.headers as Record<string, string>;
      expect(headers["Content-Type"]).toBe("application/json");
      expect(headers["Authorization"]).toBe(`Bearer ${apiKey}`);
      expect(init?.redirect).toBe("manual");

      const body = JSON.parse(String(init?.body)) as {
        jsonrpc: string;
        method: string;
        params: { name: string; arguments: Record<string, unknown> };
      };
      expect(body.jsonrpc).toBe("2.0");
      expect(body.method).toBe("tools/call");
      expect(body.params.name).toBe("pro_discover");
      expect(body.params.arguments).toEqual({ goal: "High-craft landing page" });

      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: "1",
          result: {
            content: [{ type: "text", text: "Cloud discovery complete" }],
            structuredContent: { ok: true, tier: "pro" }
          }
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    });

    const client = new ProCloudClient({
      endpoint: DEFAULT_PRO_ENDPOINT,
      apiKey,
      fetchImpl: fetchMock
    });

    const result = await client.callTool("pro_discover", { goal: "High-craft landing page" });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toEqual({ ok: true, tier: "pro" });
    expect((result.content[0] as { text: string }).text).toBe("Cloud discovery complete");
  });

  it("maps HTTP 401, 402, 503, and timeout cleanly without leaking the API key", async () => {
    const statusCases: ReadonlyArray<{
      status: number;
      expectedCode: string;
      expectedSnippet: string;
    }> = [
      {
        status: 401,
        expectedCode: "PRO_AUTH_INVALID",
        expectedSnippet: "regenerate your API key in the Universal Spec Engine Pro dashboard"
      },
      {
        status: 402,
        expectedCode: "PRO_INSUFFICIENT_CREDITS",
        expectedSnippet: "top up credits in the dashboard"
      },
      {
        status: 503,
        expectedCode: "PRO_CLOUD_UNAVAILABLE",
        expectedSnippet: "Layer 1 Free tools"
      }
    ];

    for (const testCase of statusCases) {
      const fetchMock = vi.fn<typeof fetch>(async () => {
        return new Response(
          JSON.stringify({ error: `Upstream failed for ${apiKey}` }),
          { status: testCase.status, headers: { "content-type": "application/json" } }
        );
      });

      const client = new ProCloudClient({
        endpoint: DEFAULT_PRO_ENDPOINT,
        apiKey,
        fetchImpl: fetchMock
      });

      const result = await client.callTool("pro_compile", { projectHandle: "abc" });
      expect(result.isError).toBe(true);
      const serialized = JSON.stringify(result);
      expect(serialized).not.toContain(apiKey);
      expect(serialized).not.toContain("Bearer ");

      const parsed = JSON.parse((result.content[0] as { text: string }).text) as {
        error: { code: string; message: string };
      };
      expect(parsed.error.code).toBe(testCase.expectedCode);
      expect(parsed.error.message).toContain(testCase.expectedSnippet);
    }

    // Timeout case (short timeoutMs triggers AbortController)
    const hangingFetch = vi.fn<typeof fetch>((_input, init) => {
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener(
          "abort",
          () => {
            const err = new Error("Aborted");
            err.name = "AbortError";
            reject(err);
          },
          { once: true }
        );
      });
    });

    const timeoutClient = new ProCloudClient({
      endpoint: DEFAULT_PRO_ENDPOINT,
      apiKey,
      fetchImpl: hangingFetch,
      timeoutMs: 25
    });

    const timeoutRes = await timeoutClient.callTool("pro_verify", {});
    expect(timeoutRes.isError).toBe(true);
    const timeoutText = JSON.stringify(timeoutRes);
    expect(timeoutText).not.toContain(apiKey);
    expect(timeoutText).toContain("PRO_CLOUD_TIMEOUT");
    expect(timeoutText).toContain("Layer 1 Free tools");
  });
});

describe("Unified MCP Bridge & Layer 1 Free fallback", () => {
  it("runs Layer 1 Free mode with zero outbound network calls and exposes spec_engine_status without pro_* tools", async () => {
    const dataDir = await makeTempDir();
    const fetchSpy = vi.fn<typeof fetch>(async () => {
      throw new Error("Network must never be called in free-local mode");
    });

    const server = createSpecEngineServer({
      dataDir,
      proBridge: {
        env: {},
        fetchImpl: fetchSpy
      }
    });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await clientTransport.start();
    const client = new InProcessJsonRpcClient(clientTransport);

    await client.request("initialize", {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "vitest-free-bridge", version: "1.0.0" }
    });
    await client.notify("notifications/initialized");

    const listResp = await client.request("tools/list", {});
    const toolNames = (listResp.result as { tools: Array<{ name: string }> }).tools.map(
      (t) => t.name
    );
    expect(toolNames).toContain("spec_engine_status");
    for (const proTool of PRO_TOOL_NAMES) {
      expect(toolNames).not.toContain(proTool);
    }

    const statusResp = await client.request("tools/call", {
      name: "spec_engine_status",
      arguments: {}
    });
    expect(statusResp.error).toBeUndefined();
    const statusSC = (
      statusResp.result as {
        structuredContent: {
          mode: string;
          isProEnabled: boolean;
          endpointHost: string;
          layer1ToolsCount: number;
          proToolsRegistered: string[];
          howToEnablePro?: string;
        };
      }
    ).structuredContent;
    expect(statusSC.mode).toBe("free-local");
    expect(statusSC.isProEnabled).toBe(false);
    expect(statusSC.endpointHost).toBe("universal-spec-engine-pro.baiguibed.workers.dev");
    expect(statusSC.layer1ToolsCount).toBe(11);
    expect(statusSC.proToolsRegistered).toEqual([]);
    expect(statusSC.howToEnablePro).toContain("USE_PRO_API_KEY");
    expect(fetchSpy).toHaveBeenCalledTimes(0);

    await server.close();
  });

  it("registers and proxies all 5 Layer 2 Pro tools in pro-cloud mode without leaking USE_PRO_API_KEY", async () => {
    const dataDir = await makeTempDir();
    const secretKey = "use_pro_live_bridge_token_99887766";
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      expect(String(input)).toBe("https://custom-pro.example.workers.dev/api/mcp");
      const body = JSON.parse(String(init?.body)) as {
        params: { name: string; arguments: Record<string, unknown> };
      };
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: "1",
          result: {
            content: [{ type: "text", text: `Executed ${body.params.name}` }],
            structuredContent: { tool: body.params.name, ok: true }
          }
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    });

    const server = createSpecEngineServer({
      dataDir,
      proBridge: {
        env: {
          USE_PRO_API_KEY: secretKey,
          USE_PRO_ENDPOINT: "https://custom-pro.example.workers.dev/api/mcp"
        },
        fetchImpl: fetchMock
      }
    });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await clientTransport.start();
    const client = new InProcessJsonRpcClient(clientTransport);

    await client.request("initialize", {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "vitest-pro-bridge", version: "1.0.0" }
    });
    await client.notify("notifications/initialized");

    const listResp = await client.request("tools/list", {});
    const toolNames = (listResp.result as { tools: Array<{ name: string }> }).tools.map(
      (t) => t.name
    );
    for (const proTool of PRO_TOOL_NAMES) {
      expect(toolNames).toContain(proTool);
    }

    const statusResp = await client.request("tools/call", {
      name: "spec_engine_status",
      arguments: {}
    });
    const statusText = JSON.stringify(statusResp);
    expect(statusText).not.toContain(secretKey);
    const statusSC = (
      statusResp.result as {
        structuredContent: {
          mode: string;
          isProEnabled: boolean;
          endpointHost: string;
          proToolsRegistered: string[];
        };
      }
    ).structuredContent;
    expect(statusSC.mode).toBe("pro-cloud");
    expect(statusSC.isProEnabled).toBe(true);
    expect(statusSC.endpointHost).toBe("custom-pro.example.workers.dev");
    expect(statusSC.proToolsRegistered).toEqual([...PRO_TOOL_NAMES]);

    const proxyResp = await client.request("tools/call", {
      name: "pro_assets",
      arguments: { archetype: "product-stage" }
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const proxySC = (proxyResp.result as { structuredContent: { tool: string; ok: boolean } })
      .structuredContent;
    expect(proxySC).toEqual({ tool: "pro_assets", ok: true });

    await server.close();
  });
});

describe("Layer 1 Quick Taste Discovery (Token Saver)", () => {
  it("builds a concise 3-question Quick Taste Discovery prompt with Auto-Pick Best defaults", () => {
    const prompt = buildQuickTasteDiscoveryPrompt({
      goal: "Build a high-craft AI developer platform site",
      domain: "web_app",
      targetPlatforms: ["web"],
      stackCandidates: [{ ecosystem: "npm", name: "next", version: "15.1.0" }]
    });

    expect(prompt.status).toBe("awaiting_taste_or_autopick");
    expect(prompt.questions).toHaveLength(3);
    expect(prompt.questions[0]?.id).toBe("app-type-and-goal");
    expect(prompt.questions[1]?.id).toBe("visual-theme");
    expect(prompt.questions[1]?.recommendedOptions).toEqual([
      "Dark Minimal",
      "Clean Light",
      "High-Contrast Brand",
      "Auto-Pick Best"
    ]);
    expect(prompt.questions[2]?.id).toBe("stack-or-reference-style");
    for (const q of prompt.questions) {
      expect(q.recommendedOptions.length).toBeGreaterThanOrEqual(3);
      expect(q.recommendedOptions.length).toBeLessThanOrEqual(4);
      expect(q.recommendedOptions).toContain("Auto-Pick Best");
      expect(q.defaultOption).toBe("Auto-Pick Best");
    }

    const autoLocked = resolveQuickTastePreferences(
      { autoPickBest: true },
      {
        goal: "Build a clean light documentation portal",
        domain: "web_app",
        targetPlatforms: ["web"],
        stackCandidates: []
      }
    );
    expect(autoLocked.usedAutoPick).toBe(true);
    expect(autoLocked.visualTheme).toBe("Clean Light");
    expect(autoLocked.confirmationSummary).toContain("Locked Taste Profile:");
  });

  it("surfaces Quick Taste Discovery when unspecified and locks Auto-Pick Best into interrogation & blueprint", async () => {
    const dataDir = await makeTempDir();
    const stateMachine = new ProjectStateMachine({ dataDir });
    const server = createSpecEngineServer({
      stateMachine,
      dataDir,
      proBridge: { env: {} }
    });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await clientTransport.start();
    const client = new InProcessJsonRpcClient(clientTransport);

    await client.request("initialize", {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "vitest-quick-taste", version: "1.0.0" }
    });
    await client.notify("notifications/initialized");

    // 1. init_project without tastePreferences presents 3-question Quick Taste Discovery
    const initResp = await client.request("tools/call", {
      name: "init_project",
      arguments: {
        goal: "Build a sleek SaaS launch landing page",
        domain: "web_app",
        targetPlatforms: ["web"],
        stackCandidates: [{ ecosystem: "npm", name: "next", version: "15.1.0" }],
        track: "quick"
      }
    });
    const initSC = (
      initResp.result as {
        structuredContent: {
          projectHandle: string;
          quickTasteDiscovery?: { questions: Array<{ defaultOption: string }> };
        };
      }
    ).structuredContent;
    expect(initSC.quickTasteDiscovery?.questions).toHaveLength(3);
    expect(initSC.quickTasteDiscovery?.questions[0]?.defaultOption).toBe("Auto-Pick Best");

    const handle = initSC.projectHandle;
    await stateMachine.recordResearch(handle, {
      manifestHash: "b".repeat(64),
      verifiedAt: "2026-12-30T00:00:00.000Z",
      adaptersRun: ["deps-dev"],
      blockingIssues: []
    });

    // 2. manual fallback on Round 1 also includes quickTasteDiscovery when unspecified
    const fallbackResp = await client.request("tools/call", {
      name: "run_interrogation_round",
      arguments: { projectHandle: handle, roundNumber: 1 }
    });
    const fallbackSC = (
      fallbackResp.result as {
        structuredContent: {
          mode: string;
          quickTasteDiscovery?: { questions: Array<{ id: string }> };
        };
      }
    ).structuredContent;
    expect(fallbackSC.mode).toBe("manual_tool_fallback");
    expect(fallbackSC.quickTasteDiscovery?.questions.map((q) => q.id)).toEqual([
      "app-type-and-goal",
      "visual-theme",
      "stack-or-reference-style"
    ]);

    // 3. quickTasteAutoPick: true + usePlaceholderCopy: true locks taste & confirms concisely
    const lockResp = await client.request("tools/call", {
      name: "run_interrogation_round",
      arguments: {
        projectHandle: handle,
        roundNumber: 1,
        quickTasteAutoPick: true,
        usePlaceholderCopy: true
      }
    });
    const lockSC = (
      lockResp.result as {
        structuredContent: {
          mode: string;
          readyForBlueprint: boolean;
          lockedTaste?: { visualTheme: string; usedAutoPick: boolean };
          lockedTasteConfirmation?: string;
        };
      }
    ).structuredContent;
    expect(lockSC.mode).toBe("submitted");
    expect(lockSC.readyForBlueprint).toBe(true);
    expect(lockSC.lockedTaste?.usedAutoPick).toBe(true);
    expect(lockSC.lockedTaste?.visualTheme).toBe("Dark Minimal");
    expect(lockSC.lockedTasteConfirmation).toContain("Locked Taste Profile:");

    // 4. compile_blueprint carries Locked Taste Profile into SPEC.md
    const bpResp = await client.request("tools/call", {
      name: "compile_blueprint",
      arguments: { handle }
    });
    const bpSC = (bpResp.result as { structuredContent: { specMarkdown: string } }).structuredContent;
    expect(bpSC.specMarkdown).toContain("## Locked Taste Profile");
    expect(bpSC.specMarkdown).toContain("Dark Minimal");

    await server.close();
  });
});
