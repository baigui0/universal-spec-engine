import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { ENGINE_NAME, ENGINE_VERSION } from "../core/contracts.js";
import { ProCloudClient } from "./cloud-client.js";
import {
  getSafeEndpointHost,
  resolveProEntitlement,
  type ProEntitlement,
  type ProEnvLike
} from "./entitlement.js";

export const PRO_TOOL_NAMES = [
  "pro_discover",
  "pro_research",
  "pro_compile",
  "pro_assets",
  "pro_verify",
  "pro_brain"
] as const;

export type ProToolName = (typeof PRO_TOOL_NAMES)[number];

interface ProToolDescriptor {
  readonly name: ProToolName;
  readonly title: string;
  readonly description: string;
}

const PRO_TOOL_DESCRIPTORS: readonly ProToolDescriptor[] = [
  {
    name: "pro_discover",
    title: "Pro Cloud Discovery",
    description:
      "Proxy Layer 2 cloud discovery to Universal Spec Engine Pro when USE_PRO_API_KEY is configured."
  },
  {
    name: "pro_research",
    title: "Pro Cloud Research",
    description:
      "Proxy Layer 2 cloud research to Universal Spec Engine Pro when USE_PRO_API_KEY is configured."
  },
  {
    name: "pro_compile",
    title: "Pro Cloud Spec & Task Compile",
    description:
      "Proxy Layer 2 cloud blueprint/task compilation to Universal Spec Engine Pro when USE_PRO_API_KEY is configured."
  },
  {
    name: "pro_assets",
    title: "Pro Cloud Asset Pipeline",
    description:
      "Proxy Layer 2 cloud visual asset generation to Universal Spec Engine Pro when USE_PRO_API_KEY is configured."
  },
  {
    name: "pro_verify",
    title: "Pro Cloud Verification",
    description:
      "Proxy Layer 2 cloud verification to Universal Spec Engine Pro when USE_PRO_API_KEY is configured."
  },
  {
    name: "pro_brain",
    title: "Pro Cloud Live Brain",
    description:
      "Proxy Layer 2 stateful architect guard and ecosystem router to Universal Spec Engine Pro when USE_PRO_API_KEY is configured."
  }
];

const SpecEngineStatusInputSchema = z.strictObject({});

const SpecEngineStatusOutputSchema = z.strictObject({
  engine: z.string(),
  version: z.string(),
  mode: z.enum(["free-local", "pro-cloud"]),
  isProEnabled: z.boolean(),
  endpointHost: z.string(),
  layer1ToolsCount: z.number().int().positive(),
  proToolsRegistered: z.array(z.string()),
  howToEnablePro: z.string().optional()
});

const ProProxyInputSchema = z.looseObject({});

export interface UnifiedBridgeOptions {
  readonly env?: ProEnvLike | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly timeoutMs?: number | undefined;
  readonly layer1ToolsCount: number;
}

export interface UnifiedBridgeRegistrationResult {
  readonly entitlement: ProEntitlement;
  readonly proToolsRegistered: readonly ProToolName[];
}

/**
 * Registers the always-available `spec_engine_status` tool and, only when a valid
 * `USE_PRO_API_KEY` is configured, registers and proxies Layer 2 Pro tools (`pro_*`)
 * to the remote Cloudflare MCP endpoint via `ProCloudClient`.
 *
 * When `isProEnabled` is false, zero outbound network clients or connections are created.
 */
export function registerUnifiedMcpBridge(
  server: McpServer,
  options: UnifiedBridgeOptions
): UnifiedBridgeRegistrationResult {
  const entitlement = resolveProEntitlement(options.env);
  const endpointHost = getSafeEndpointHost(entitlement.endpoint);
  const proToolsRegistered: ProToolName[] = entitlement.isProEnabled ? [...PRO_TOOL_NAMES] : [];

  server.registerTool(
    "spec_engine_status",
    {
      title: "Spec Engine Status",
      description:
        "Inspect current execution mode (free-local vs pro-cloud), configured Pro endpoint host (never exposing API keys), registered tool tiers, and how to enable Pro.",
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
        openWorldHint: false
      },
      inputSchema: SpecEngineStatusInputSchema,
      outputSchema: SpecEngineStatusOutputSchema
    },
    async () => {
      const payload = {
        engine: ENGINE_NAME,
        version: ENGINE_VERSION,
        mode: entitlement.mode,
        isProEnabled: entitlement.isProEnabled,
        endpointHost,
        layer1ToolsCount: options.layer1ToolsCount,
        proToolsRegistered: [...proToolsRegistered],
        ...(entitlement.isProEnabled
          ? {}
          : {
              howToEnablePro:
                "Set USE_PRO_API_KEY=use_pro_... in your MCP server env config (and optionally USE_PRO_ENDPOINT for a custom domain), then restart your MCP client."
            })
      };

      return {
        content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
        structuredContent: payload
      };
    }
  );

  if (!entitlement.isProEnabled || entitlement.apiKey === undefined) {
    return {
      entitlement,
      proToolsRegistered: []
    };
  }

  const cloudClient = new ProCloudClient({
    endpoint: entitlement.endpoint,
    apiKey: entitlement.apiKey,
    ...(options.fetchImpl !== undefined ? { fetchImpl: options.fetchImpl } : {}),
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {})
  });

  for (const descriptor of PRO_TOOL_DESCRIPTORS) {
    server.registerTool(
      descriptor.name,
      {
        title: descriptor.title,
        description: descriptor.description,
        inputSchema: ProProxyInputSchema
      },
      async (args, ctx) => {
        return cloudClient.callTool(descriptor.name, args as Record<string, unknown>, {
          signal: ctx.mcpReq.signal
        });
      }
    );
  }

  return {
    entitlement,
    proToolsRegistered
  };
}
