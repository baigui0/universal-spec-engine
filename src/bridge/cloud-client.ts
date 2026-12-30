import { randomUUID } from "node:crypto";
import type { CallToolResult } from "@modelcontextprotocol/server";
import { z } from "zod";
import { ENGINE_NAME } from "../core/contracts.js";
import { isAbortError, sanitizeExternalText, stripFilesystemPaths } from "../core/sanitize.js";

export const DEFAULT_CLOUD_TIMEOUT_MS = 60_000;
const MAX_CLOUD_RESPONSE_BYTES = 4 * 1024 * 1024;

export type CloudClientErrorCode =
  | "PRO_AUTH_INVALID"
  | "PRO_INSUFFICIENT_CREDITS"
  | "PRO_CLOUD_UNAVAILABLE"
  | "PRO_CLOUD_TIMEOUT"
  | "PRO_CLOUD_PROTOCOL_ERROR"
  | "REQUEST_CANCELLED";

export class CloudClientError extends Error {
  public readonly code: CloudClientErrorCode;
  public readonly statusCode?: number | undefined;

  public constructor(
    code: CloudClientErrorCode,
    message: string,
    statusCode?: number
  ) {
    super(message);
    this.name = "CloudClientError";
    this.code = code;
    if (statusCode !== undefined) {
      this.statusCode = statusCode;
    }
  }
}

export interface ProCloudClientOptions {
  readonly endpoint: string;
  readonly apiKey: string;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly timeoutMs?: number | undefined;
}

const JsonRpcErrorPayloadSchema = z.object({
  code: z.number(),
  message: z.string(),
  data: z.unknown().optional()
});

const JsonRpcResponseEnvelopeSchema = z.object({
  jsonrpc: z.literal("2.0"),
  id: z.union([z.string(), z.number(), z.null()]).optional(),
  result: z.unknown().optional(),
  error: JsonRpcErrorPayloadSchema.optional()
});

const McpContentBlockSchema = z.union([
  z.object({
    type: z.literal("text"),
    text: z.string()
  }),
  z.object({
    type: z.string(),
    text: z.string().optional()
  })
]);

const McpToolResultShapeSchema = z.object({
  content: z.array(McpContentBlockSchema).optional(),
  structuredContent: z.record(z.string(), z.unknown()).optional(),
  isError: z.boolean().optional()
});

function redactApiKey(text: string, apiKey: string): string {
  let cleaned = stripFilesystemPaths(text);
  if (apiKey.length > 0) {
    cleaned = cleaned.split(apiKey).join("[redacted-key]");
  }
  cleaned = cleaned.replace(/use_pro_[A-Za-z0-9._-]+/g, "[redacted-key]");
  cleaned = cleaned.replace(/Bearer\s+\S+/gi, "Bearer [redacted]");
  return sanitizeExternalText(cleaned, 512);
}

function buildErrorToolResult(
  code: CloudClientErrorCode,
  message: string
): CallToolResult & { isError: true } {
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify({ error: { code, message } })
      }
    ]
  };
}

function normalizeRemoteResult(rawResult: unknown, apiKey: string): CallToolResult {
  if (rawResult === undefined || rawResult === null) {
    return {
      content: [{ type: "text", text: "{}" }]
    };
  }

  const parsed = McpToolResultShapeSchema.safeParse(rawResult);
  if (parsed.success && parsed.data.content !== undefined && parsed.data.content.length > 0) {
    const normalizedContent: CallToolResult["content"] = parsed.data.content.map((block) => ({
      type: "text" as const,
      text:
        typeof block.text === "string"
          ? redactApiKey(block.text, apiKey)
          : redactApiKey(JSON.stringify(block), apiKey)
    }));

    return {
      content: normalizedContent,
      ...(parsed.data.structuredContent !== undefined
        ? { structuredContent: parsed.data.structuredContent }
        : {}),
      ...(parsed.data.isError !== undefined ? { isError: parsed.data.isError } : {})
    };
  }

  const serialized =
    typeof rawResult === "string" ? rawResult : JSON.stringify(rawResult, null, 2);
  return {
    content: [{ type: "text", text: redactApiKey(serialized, apiKey) }],
    ...(typeof rawResult === "object" && !Array.isArray(rawResult)
      ? { structuredContent: rawResult as Record<string, unknown> }
      : {})
  };
}

async function readBoundedResponseText(response: Response): Promise<string> {
  const text = await response.text();
  if (Buffer.byteLength(text, "utf8") > MAX_CLOUD_RESPONSE_BYTES) {
    throw new CloudClientError(
      "PRO_CLOUD_PROTOCOL_ERROR",
      "Cloud response exceeded maximum allowed payload size."
    );
  }
  return text;
}

/**
 * Lightweight JSON-RPC 2.0 HTTPS client forwarding authenticated Pro tool calls
 * to Cloudflare Workers /api/mcp using Node's built-in fetch().
 */
export class ProCloudClient {
  private readonly endpoint: string;
  private readonly apiKey: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;

  public constructor(options: ProCloudClientOptions) {
    if (!options.endpoint.startsWith("https://")) {
      throw new CloudClientError(
        "PRO_CLOUD_PROTOCOL_ERROR",
        "Pro cloud endpoint must use HTTPS."
      );
    }
    if (options.apiKey.trim().length === 0) {
      throw new CloudClientError(
        "PRO_AUTH_INVALID",
        "USE_PRO_API_KEY is missing. Please configure a valid key from the dashboard."
      );
    }
    this.endpoint = options.endpoint;
    this.apiKey = options.apiKey.trim();
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_CLOUD_TIMEOUT_MS;
  }

  public async callTool(
    toolName: string,
    args: Record<string, unknown>,
    options?: { readonly signal?: AbortSignal | undefined }
  ): Promise<CallToolResult> {
    const timeoutController = new AbortController();
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      timeoutController.abort(new Error("Cloud request timed out"));
    }, this.timeoutMs);

    const onCallerAbort = (): void => {
      timeoutController.abort(options?.signal?.reason);
    };

    if (options?.signal !== undefined) {
      if (options.signal.aborted) {
        clearTimeout(timer);
        return buildErrorToolResult("REQUEST_CANCELLED", "The request was cancelled.");
      }
      options.signal.addEventListener("abort", onCallerAbort, { once: true });
    }

    try {
      const requestBody = JSON.stringify({
        jsonrpc: "2.0",
        id: randomUUID(),
        method: "tools/call",
        params: {
          name: toolName,
          arguments: args
        }
      });

      const response = await this.fetchImpl(this.endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.apiKey}`
        },
        body: requestBody,
        redirect: "manual",
        signal: timeoutController.signal
      });

      if (response.status >= 300 && response.status < 400) {
        return buildErrorToolResult(
          "PRO_CLOUD_PROTOCOL_ERROR",
          "Pro cloud endpoint attempted an unexpected redirect; aborting without forwarding credentials."
        );
      }

      if (response.status === 401) {
        return buildErrorToolResult(
          "PRO_AUTH_INVALID",
          "Authentication failed (HTTP 401): Your USE_PRO_API_KEY is invalid or revoked. Please regenerate your API key in the Universal Spec Engine Pro dashboard and update your MCP configuration."
        );
      }

      if (response.status === 402) {
        return buildErrorToolResult(
          "PRO_INSUFFICIENT_CREDITS",
          "Insufficient credits (HTTP 402): Your Universal Spec Engine Pro credit balance is exhausted. Please top up credits in the dashboard, or continue with Layer 1 Free tools."
        );
      }

      if (response.status === 503 || response.status === 502 || response.status === 504) {
        return buildErrorToolResult(
          "PRO_CLOUD_UNAVAILABLE",
          `Universal Spec Engine Pro cloud engine is temporarily unavailable (HTTP ${response.status}). Please retry shortly or continue offline with Layer 1 Free tools.`
        );
      }

      const rawText = await readBoundedResponseText(response);

      if (!response.ok) {
        let detail = `Cloud request failed with HTTP ${response.status}.`;
        try {
          const parsedErr = JSON.parse(rawText) as { error?: { message?: unknown }; message?: unknown };
          const rawMsg =
            typeof parsedErr.error?.message === "string"
              ? parsedErr.error.message
              : typeof parsedErr.message === "string"
                ? parsedErr.message
                : "";
          if (rawMsg.length > 0) {
            detail = `${detail} ${redactApiKey(rawMsg, this.apiKey)}`;
          }
        } catch (parseErr: unknown) {
          const safeParseMsg = parseErr instanceof Error ? parseErr.message : String(parseErr);
          process.stderr.write(
            `[${ENGINE_NAME}] Non-JSON HTTP ${response.status} response from Pro cloud: ${safeParseMsg}\n`
          );
        }
        return buildErrorToolResult("PRO_CLOUD_UNAVAILABLE", redactApiKey(detail, this.apiKey));
      }

      let decodedJson: unknown;
      try {
        decodedJson = JSON.parse(rawText) as unknown;
      } catch (jsonErr: unknown) {
        const detail = jsonErr instanceof Error ? jsonErr.message : String(jsonErr);
        process.stderr.write(`[${ENGINE_NAME}] Invalid JSON from Pro cloud: ${detail}\n`);
        return buildErrorToolResult(
          "PRO_CLOUD_PROTOCOL_ERROR",
          "Received malformed JSON from Pro cloud engine. Please retry or continue with Layer 1 Free tools."
        );
      }

      const envelope = JsonRpcResponseEnvelopeSchema.safeParse(decodedJson);
      if (!envelope.success) {
        return buildErrorToolResult(
          "PRO_CLOUD_PROTOCOL_ERROR",
          "Pro cloud returned an invalid JSON-RPC 2.0 response envelope."
        );
      }

      if (envelope.data.error !== undefined) {
        const safeMessage = redactApiKey(envelope.data.error.message, this.apiKey);
        return buildErrorToolResult(
          "PRO_CLOUD_PROTOCOL_ERROR",
          safeMessage || "Pro cloud tool call returned an error."
        );
      }

      return normalizeRemoteResult(envelope.data.result, this.apiKey);
    } catch (err: unknown) {
      if (options?.signal?.aborted === true) {
        return buildErrorToolResult("REQUEST_CANCELLED", "The request was cancelled.");
      }

      if (timedOut || isAbortError(err, timeoutController.signal)) {
        return buildErrorToolResult(
          "PRO_CLOUD_TIMEOUT",
          "Universal Spec Engine Pro cloud engine timed out after 60s and is temporarily unavailable. Please retry or continue offline with Layer 1 Free tools."
        );
      }

      if (err instanceof CloudClientError) {
        return buildErrorToolResult(err.code, redactApiKey(err.message, this.apiKey));
      }

      const detail = err instanceof Error ? err.message : String(err);
      process.stderr.write(
        `[${ENGINE_NAME}] Pro cloud network error: ${redactApiKey(detail, this.apiKey)}\n`
      );
      return buildErrorToolResult(
        "PRO_CLOUD_UNAVAILABLE",
        "Universal Spec Engine Pro cloud engine is temporarily unreachable. Please retry or continue offline with Layer 1 Free tools."
      );
    } finally {
      clearTimeout(timer);
      if (options?.signal !== undefined) {
        options.signal.removeEventListener("abort", onCallerAbort);
      }
    }
  }
}
