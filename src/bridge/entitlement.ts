export const DEFAULT_PRO_ENDPOINT =
  "https://universal-spec-engine-pro.baiguibed.workers.dev/api/mcp";

export const PRO_API_KEY_PREFIX = "use_pro_";
export const MIN_PRO_API_KEY_LENGTH = 16;

const PRO_API_KEY_PATTERN = /^use_pro_[A-Za-z0-9._-]{8,256}$/;

export type ProBridgeMode = "pro-cloud" | "free-local";

export interface ProEntitlement {
  readonly isProEnabled: boolean;
  readonly apiKey?: string | undefined;
  readonly endpoint: string;
  readonly mode: ProBridgeMode;
}

export type ProEnvLike = Readonly<Record<string, string | undefined>>;

/**
 * Validates that a candidate Pro API key uses the `use_pro_` prefix,
 * meets minimum safe entropy length, and contains no whitespace or control characters.
 */
export function isValidProApiKey(rawKey: string | undefined): rawKey is string {
  if (typeof rawKey !== "string") {
    return false;
  }
  const trimmed = rawKey.trim();
  if (trimmed.length < MIN_PRO_API_KEY_LENGTH) {
    return false;
  }
  return PRO_API_KEY_PATTERN.test(trimmed);
}

/**
 * Validates and normalizes an optional custom Pro MCP endpoint URL.
 * Requires HTTPS and rejects embedded credentials or non-HTTPS schemes.
 */
export function resolveProEndpoint(rawEndpoint: string | undefined): {
  readonly endpoint: string;
  readonly valid: boolean;
} {
  if (typeof rawEndpoint !== "string" || rawEndpoint.trim().length === 0) {
    return { endpoint: DEFAULT_PRO_ENDPOINT, valid: true };
  }

  try {
    const parsed = new URL(rawEndpoint.trim());
    if (parsed.protocol !== "https:") {
      return { endpoint: DEFAULT_PRO_ENDPOINT, valid: false };
    }
    if (parsed.username !== "" || parsed.password !== "") {
      return { endpoint: DEFAULT_PRO_ENDPOINT, valid: false };
    }
    return { endpoint: parsed.toString(), valid: true };
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    process.stderr.write(
      `[universal-spec-engine] Invalid USE_PRO_ENDPOINT ignored (${detail}); falling back to free-local mode.\n`
    );
    return { endpoint: DEFAULT_PRO_ENDPOINT, valid: false };
  }
}

/**
 * Extracts only the hostname:port portion of the configured Pro endpoint for safe display.
 */
export function getSafeEndpointHost(endpoint: string): string {
  try {
    return new URL(endpoint).host;
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    process.stderr.write(`[universal-spec-engine] Failed to parse endpoint host: ${detail}\n`);
    return "universal-spec-engine-pro.baiguibed.workers.dev";
  }
}

/**
 * Resolves Pro entitlement and endpoint from environment variables without ever
 * logging or exposing raw API keys in errors or tool outputs.
 */
export function resolveProEntitlement(env: ProEnvLike = process.env): ProEntitlement {
  const endpointResult = resolveProEndpoint(env["USE_PRO_ENDPOINT"]);
  const rawKey = env["USE_PRO_API_KEY"];

  if (!endpointResult.valid) {
    return {
      isProEnabled: false,
      endpoint: endpointResult.endpoint,
      mode: "free-local"
    };
  }

  if (!isValidProApiKey(rawKey)) {
    return {
      isProEnabled: false,
      endpoint: endpointResult.endpoint,
      mode: "free-local"
    };
  }

  return {
    isProEnabled: true,
    apiKey: rawKey.trim(),
    endpoint: endpointResult.endpoint,
    mode: "pro-cloud"
  };
}
