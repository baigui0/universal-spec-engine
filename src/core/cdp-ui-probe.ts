import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { z } from "zod";
import {
  discoverExistingBrowser,
  type BrowserDiscoveryResult,
  type BrowserName,
  type BrowserSource,
  type DiscoverBrowserOptions
} from "./browser-discovery.js";
import { sanitizeExternalList, sanitizeExternalText, stripFilesystemPaths } from "./sanitize.js";

export const MAX_PROBE_ROUTES = 6;
export const DEFAULT_HYDRATION_TIMEOUT_MS = 3_000;
export const DEFAULT_LAUNCH_TIMEOUT_MS = 15_000;
export const DEFAULT_ROUTE_TIMEOUT_MS = 10_000;
export const MAX_INTERACTIVE_CONTROLS = 6;
const HYDRATION_POLL_INTERVAL_MS = 150;
const INTERACTIVE_SETTLE_MS = 120;
const TASKKILL_TIMEOUT_MS = 3_000;

export const SAFE_CHILD_ENV_KEYS = [
  "PATH",
  "PATHEXT",
  "SystemRoot",
  "ComSpec",
  "TEMP",
  "TMP",
  "TMPDIR",
  "HOME",
  "USERPROFILE",
  "APPDATA",
  "LOCALAPPDATA",
  "NODE_ENV",
  "CI"
] as const;

/** Builds a minimal, secret-stripped environment map for workspace and browser child processes. */
export function buildSafeChildEnv(
  baseEnv: NodeJS.ProcessEnv = process.env,
  extra?: Readonly<Record<string, string>>
): Record<string, string> {
  const safe: Record<string, string> = {};
  const entries = Object.entries(baseEnv);
  for (const allowedKey of SAFE_CHILD_ENV_KEYS) {
    const allowedLower = allowedKey.toLowerCase();
    for (const [rawKey, rawValue] of entries) {
      if (rawKey.toLowerCase() === allowedLower && typeof rawValue === "string" && rawValue !== "") {
        safe[allowedKey] = rawValue;
        break;
      }
    }
  }
  if (extra !== undefined) {
    for (const [key, value] of Object.entries(extra)) {
      if (key === "PORT" || key === "HOST" || key === "CI" || key === "NODE_ENV") {
        safe[key] = value;
      }
    }
  }
  return safe;
}

const LOOPBACK_HOSTNAMES = new Set(["127.0.0.1", "localhost", "[::1]"]);

const DESTRUCTIVE_CONTROL_REGEX =
  /\b(?:delete|remove|destroy|logout|log[\s_-]?out|sign[\s_-]?out|pay|checkout|reset|submit)\b/i;

export type CdpProbeErrorCode =
  | "INVALID_LOOPBACK_URL"
  | "INVALID_OPTIONS"
  | "BROWSER_NOT_FOUND"
  | "BROWSER_LAUNCH_FAILED"
  | "CDP_PROTOCOL_ERROR";

export class CdpProbeError extends Error {
  public readonly code: CdpProbeErrorCode;

  public constructor(code: CdpProbeErrorCode, message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "CdpProbeError";
    this.code = code;
  }
}

export interface CdpWebSocketLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (event: { readonly data: unknown }) => void): void;
  addEventListener(type: "error", listener: (event: unknown) => void): void;
  addEventListener(type: "close", listener: () => void): void;
}

export interface LaunchedBrowserHandle {
  readonly pid?: number | undefined;
  readonly devToolsBaseUrl?: string | undefined;
  readonly wsEndpointUrl?: string | undefined;
  readonly tempUserDataDir?: string | undefined;
  readonly kill?: (() => Promise<void> | void) | undefined;
}

export type CdpBrowserLauncher = (params: {
  readonly executablePath: string;
  readonly tempUserDataDir: string;
  readonly launchTimeoutMs: number;
  readonly env: Record<string, string>;
}) => Promise<LaunchedBrowserHandle>;

export interface CdpProbeOptions {
  readonly url: string;
  readonly routes?: readonly string[] | undefined;
  readonly interactiveSmoke?: boolean | undefined;
  readonly craftAudit?: boolean | undefined;
  readonly securityHeaderAudit?: boolean | undefined;
  readonly hydrationTimeoutMs?: number | undefined;
  readonly launchTimeoutMs?: number | undefined;
  readonly routeTimeoutMs?: number | undefined;
  readonly interactiveSettleMs?: number | undefined;
  readonly executablePath?: string | undefined;
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly discoverBrowser?: ((options?: DiscoverBrowserOptions) => BrowserDiscoveryResult) | undefined;
  readonly launchBrowser?: CdpBrowserLauncher | undefined;
  readonly createWebSocket?: ((wsUrl: string) => CdpWebSocketLike) | undefined;
  readonly fetchJson?: ((url: string, signal: AbortSignal) => Promise<unknown>) | undefined;
}

export type CdpProbeStatus = "PASS" | "WARN" | "FAIL";

export interface CdpFinding {
  readonly severity: "FAIL" | "WARN";
  readonly code: string;
  readonly message: string;
}

export interface CdpNetworkIssue {
  readonly url: string;
  readonly status: number;
  readonly resourceType: string;
}

export interface CdpSkippedControl {
  readonly label: string;
  readonly reason: string;
}

export interface CdpInteractiveSmokeResult {
  readonly enabled: boolean;
  readonly clickedCount: number;
  readonly clickedLabels: readonly string[];
  readonly skippedControls: readonly CdpSkippedControl[];
  readonly popupsClosed: number;
}

export interface CdpSecurityHeadersSnapshot {
  readonly xContentTypeOptions: string | null;
  readonly referrerPolicy: string | null;
  readonly contentSecurityPolicy: string | null;
  readonly xFrameOptions: string | null;
  readonly hasFrameProtection: boolean;
  readonly missingHeaders: readonly string[];
  readonly headerSource: "cdp" | "http" | "none";
}

export interface CdpScrollStepDelta {
  readonly targetRatio: number;
  readonly scrollY: number;
  readonly changedElementsCount: number;
}

export interface CdpCraftTelemetry {
  readonly enabled: boolean;
  readonly fontsStatus: string;
  readonly fontsLoaded: boolean;
  readonly h1FontSizePx: number | null;
  readonly bodyFontSizePx: number | null;
  readonly headingScaleRatio: number | null;
  readonly typographyHierarchyPassed: boolean;
  readonly scrollHeight: number;
  readonly innerHeight: number;
  readonly sufficientScrollDepth: boolean;
  readonly scrollSteps: readonly CdpScrollStepDelta[];
  readonly totalScrollDeltaElements: number;
  readonly hasScrollProgression: boolean;
  readonly reducedMotionEmulated: boolean;
  readonly reducedMotionStuckCount: number;
  readonly reducedMotionStuckSelectors: readonly string[];
  readonly reducedMotionPassed: boolean;
  readonly visibleImgCount: number;
  readonly brokenImgCount: number;
  readonly brokenImgSrcs: readonly string[];
  readonly mediaPassed: boolean;
}

export interface CdpRouteProbeResult {
  readonly route: string;
  readonly url: string;
  readonly finalUrl: string;
  readonly status: CdpProbeStatus;
  readonly documentStatus: number | null;
  readonly hydrated: boolean;
  readonly blankDom: boolean;
  readonly horizontalOverflow: boolean;
  readonly frameworkErrorOverlay: string | null;
  readonly externalRedirectUrl: string | null;
  readonly consoleErrors: readonly string[];
  readonly runtimeExceptions: readonly string[];
  readonly failedAssets: readonly CdpNetworkIssue[];
  readonly serverErrors: readonly CdpNetworkIssue[];
  readonly ignoredAuthOrFavicon: readonly CdpNetworkIssue[];
  readonly interactiveSmoke: CdpInteractiveSmokeResult;
  readonly securityHeaders?: CdpSecurityHeadersSnapshot | undefined;
  readonly craftTelemetry?: CdpCraftTelemetry | undefined;
  readonly findings: readonly CdpFinding[];
  readonly durationMs: number;
}

export interface CdpUiProbeResult {
  readonly status: CdpProbeStatus;
  readonly baseUrl: string;
  readonly browser: {
    readonly executablePath: string;
    readonly source: BrowserSource | "custom";
    readonly browserName: BrowserName;
  };
  readonly routes: readonly CdpRouteProbeResult[];
}

const CdpRoutesSchema = z
  .array(z.string().trim().min(1).max(240))
  .min(1, "At least one route is required.")
  .max(MAX_PROBE_ROUTES, `At most ${MAX_PROBE_ROUTES} routes may be probed.`);

const CdpTargetListItemSchema = z.object({
  id: z.string().min(1).optional(),
  type: z.string().min(1).optional(),
  url: z.string().optional(),
  webSocketDebuggerUrl: z.string().min(1).optional()
});

const CdpTargetListSchema = z.array(CdpTargetListItemSchema);

interface DomSnapshot {
  readonly readyState: string;
  readonly href: string;
  readonly textLength: number;
  readonly visibleElementCount: number;
  readonly scrollWidth: number;
  readonly innerWidth: number;
  readonly errorOverlayText: string | null;
  readonly isLoadingPlaceholder?: boolean | undefined;
}

const DomSnapshotSchema = z.object({
  readyState: z.string(),
  href: z.string(),
  textLength: z.number().nonnegative(),
  visibleElementCount: z.number().nonnegative(),
  scrollWidth: z.number().nonnegative(),
  innerWidth: z.number().nonnegative(),
  errorOverlayText: z.string().nullable(),
  isLoadingPlaceholder: z.boolean().optional()
});

interface InteractiveControlCandidate {
  readonly index: number;
  readonly label: string;
  readonly tag: string;
  readonly x: number;
  readonly y: number;
}

interface InteractiveScanResult {
  readonly safeControls: readonly InteractiveControlCandidate[];
  readonly skippedControls: readonly CdpSkippedControl[];
}

const InteractiveScanResultSchema = z.object({
  safeControls: z.array(
    z.object({
      index: z.number().int().nonnegative(),
      label: z.string(),
      tag: z.string(),
      x: z.number(),
      y: z.number()
    })
  ),
  skippedControls: z.array(
    z.object({
      label: z.string(),
      reason: z.string()
    })
  )
});

interface CraftTypographyMediaSnapshot {
  readonly fontsStatus: string;
  readonly h1FontSizePx: number | null;
  readonly bodyFontSizePx: number | null;
  readonly visibleImgCount: number;
  readonly brokenImgSrcs: readonly string[];
}

const CraftTypographyMediaSnapshotSchema = z.object({
  fontsStatus: z.string(),
  h1FontSizePx: z.number().nonnegative().nullable(),
  bodyFontSizePx: z.number().nonnegative().nullable(),
  visibleImgCount: z.number().int().nonnegative(),
  brokenImgSrcs: z.array(z.string())
});

interface CraftScrollChoreographySnapshot {
  readonly scrollHeight: number;
  readonly innerHeight: number;
  readonly steps: readonly CdpScrollStepDelta[];
  readonly totalDeltaElements: number;
}

const CraftScrollChoreographySnapshotSchema = z.object({
  scrollHeight: z.number().nonnegative(),
  innerHeight: z.number().nonnegative(),
  steps: z.array(
    z.object({
      targetRatio: z.number().nonnegative(),
      scrollY: z.number().nonnegative(),
      changedElementsCount: z.number().int().nonnegative()
    })
  ),
  totalDeltaElements: z.number().int().nonnegative()
});

interface CraftReducedMotionSnapshot {
  readonly stuckHiddenCount: number;
  readonly stuckElementSelectors: readonly string[];
}

const CraftReducedMotionSnapshotSchema = z.object({
  stuckHiddenCount: z.number().int().nonnegative(),
  stuckElementSelectors: z.array(z.string())
});

/**
 * Extracts and audits OWASP HTTP security headers from a case-insensitive header record.
 */
export function auditSecurityHeaders(
  rawHeaders: Readonly<Record<string, string | null | undefined>>,
  source: "cdp" | "http" | "none"
): CdpSecurityHeadersSnapshot {
  const lowered = new Map<string, string>();
  for (const [k, v] of Object.entries(rawHeaders)) {
    if (typeof v === "string") {
      const cleaned = sanitizeExternalText(v, 360).trim();
      if (cleaned !== "") {
        lowered.set(k.toLowerCase(), cleaned);
      }
    }
  }

  const xContentTypeOptions = lowered.get("x-content-type-options") ?? null;
  const referrerPolicy = lowered.get("referrer-policy") ?? null;
  const contentSecurityPolicy = lowered.get("content-security-policy") ?? null;
  const xFrameOptions = lowered.get("x-frame-options") ?? null;

  const missingHeaders: string[] = [];
  if (xContentTypeOptions === null || xContentTypeOptions.toLowerCase() !== "nosniff") {
    missingHeaders.push("X-Content-Type-Options: nosniff");
  }
  if (referrerPolicy === null || referrerPolicy === "") {
    missingHeaders.push("Referrer-Policy");
  }
  if (contentSecurityPolicy === null || contentSecurityPolicy === "") {
    missingHeaders.push("Content-Security-Policy");
  }
  const hasFrameProtection =
    (xFrameOptions !== null && xFrameOptions !== "") ||
    (contentSecurityPolicy !== null && /\bframe-ancestors\b/i.test(contentSecurityPolicy));
  if (!hasFrameProtection) {
    missingHeaders.push("X-Frame-Options or CSP frame-ancestors");
  }

  return {
    xContentTypeOptions,
    referrerPolicy,
    contentSecurityPolicy,
    xFrameOptions,
    hasFrameProtection,
    missingHeaders,
    headerSource: source
  };
}

/**
 * Validates that a URL uses http/https and resolves strictly to a loopback hostname
 * (`127.0.0.1`, `localhost`, or `[::1]`) without embedded credentials.
 */
export function assertLoopbackUrl(rawUrl: string): URL {
  if (typeof rawUrl !== "string" || rawUrl.trim() === "" || rawUrl.includes("\0")) {
    throw new CdpProbeError("INVALID_LOOPBACK_URL", "URL must be a non-empty string.");
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch (err: unknown) {
    throw new CdpProbeError("INVALID_LOOPBACK_URL", `Invalid URL: ${sanitizeExternalText(rawUrl, 120)}`, err);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new CdpProbeError(
      "INVALID_LOOPBACK_URL",
      `Unsupported protocol "${parsed.protocol}"; only http: and https: are allowed.`
    );
  }

  if (parsed.username !== "" || parsed.password !== "") {
    throw new CdpProbeError(
      "INVALID_LOOPBACK_URL",
      "URL must not contain embedded username or password credentials."
    );
  }

  const hostLower = parsed.hostname.toLowerCase();
  if (!LOOPBACK_HOSTNAMES.has(hostLower)) {
    throw new CdpProbeError(
      "INVALID_LOOPBACK_URL",
      `Non-loopback hostname "${sanitizeExternalText(parsed.hostname, 80)}" is blocked.`
    );
  }

  return parsed;
}

function assertLoopbackWsUrl(rawWsUrl: string): URL {
  if (typeof rawWsUrl !== "string" || rawWsUrl.trim() === "" || rawWsUrl.includes("\0")) {
    throw new CdpProbeError("CDP_PROTOCOL_ERROR", "Invalid CDP WebSocket URL.");
  }

  let parsed: URL;
  try {
    parsed = new URL(rawWsUrl.trim());
  } catch (err: unknown) {
    throw new CdpProbeError("CDP_PROTOCOL_ERROR", "Invalid CDP WebSocket URL.", err);
  }

  if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
    throw new CdpProbeError(
      "CDP_PROTOCOL_ERROR",
      `Invalid CDP WebSocket protocol "${parsed.protocol}".`
    );
  }

  if (parsed.username !== "" || parsed.password !== "") {
    throw new CdpProbeError(
      "CDP_PROTOCOL_ERROR",
      "CDP WebSocket URL must not contain embedded credentials."
    );
  }

  const hostLower = parsed.hostname.toLowerCase();
  if (!LOOPBACK_HOSTNAMES.has(hostLower)) {
    throw new CdpProbeError(
      "CDP_PROTOCOL_ERROR",
      `Refusing non-loopback CDP WebSocket host "${sanitizeExternalText(parsed.hostname, 80)}".`
    );
  }

  return parsed;
}

function isLoopbackHttpUrl(rawUrl: string): boolean {
  try {
    assertLoopbackUrl(rawUrl);
    return true;
  } catch (err: unknown) {
    void err;
    return false;
  }
}

function delayMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sanitizeUrlForOutput(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return sanitizeExternalText(stripFilesystemPaths(rawUrl), 240);
    }
    parsed.username = "";
    parsed.password = "";
    return sanitizeExternalText(parsed.toString(), 240);
  } catch (err: unknown) {
    void err;
    return sanitizeExternalText(stripFilesystemPaths(rawUrl), 240);
  }
}

function isFaviconPath(rawUrl: string): boolean {
  try {
    const pathname = new URL(rawUrl).pathname.toLowerCase();
    return pathname === "/favicon.ico" || pathname.endsWith("/favicon.ico");
  } catch (err: unknown) {
    void err;
    return rawUrl.toLowerCase().includes("/favicon.ico");
  }
}

function isScriptOrStylesheetAsset(resourceType: string, rawUrl: string): boolean {
  if (resourceType === "Script" || resourceType === "Stylesheet") {
    return true;
  }
  try {
    const pathname = new URL(rawUrl).pathname.toLowerCase();
    return pathname.endsWith(".js") || pathname.endsWith(".mjs") || pathname.endsWith(".css");
  } catch (err: unknown) {
    void err;
    return false;
  }
}

function parseDevToolsListeningWsUrl(text: string): URL | null {
  const match = /DevTools listening on (ws:\/\/[^\s]+)/i.exec(text);
  if (match === null || match[1] === undefined) {
    return null;
  }
  try {
    return assertLoopbackWsUrl(match[1]);
  } catch (err: unknown) {
    void err;
    return null;
  }
}

function readDevToolsActivePortFile(tempDir: string): { port: number; wsPath: string } | null {
  const activePortPath = path.join(tempDir, "DevToolsActivePort");
  try {
    const raw = fs.readFileSync(activePortPath, "utf8");
    const lines = raw
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line !== "");
    if (lines.length === 0) {
      return null;
    }
    const portNum = Number.parseInt(lines[0] ?? "", 10);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return null;
    }
    const wsPath = lines[1] !== undefined && lines[1].startsWith("/") ? lines[1] : "";
    return { port: portNum, wsPath };
  } catch (err: unknown) {
    void err;
    return null;
  }
}

export async function killProcessTree(pid: number): Promise<void> {
  if (!Number.isInteger(pid) || pid <= 0) {
    return;
  }

  if (process.platform === "win32") {
    await new Promise<void>((resolve) => {
      let settled = false;
      const done = (): void => {
        if (!settled) {
          settled = true;
          resolve();
        }
      };

      const timer = setTimeout(done, TASKKILL_TIMEOUT_MS);
      try {
        const killer = spawn("taskkill", ["/PID", String(pid), "/T", "/F"], {
          env: buildSafeChildEnv(process.env),
          shell: false,
          stdio: ["ignore", "pipe", "pipe"]
        });
        killer.stdout?.resume();
        killer.stderr?.resume();
        killer.once("close", () => {
          clearTimeout(timer);
          done();
        });
        killer.once("error", () => {
          clearTimeout(timer);
          try {
            process.kill(pid, "SIGKILL");
          } catch (killErr: unknown) {
            void killErr;
          }
          done();
        });
      } catch (spawnErr: unknown) {
        void spawnErr;
        clearTimeout(timer);
        done();
      }
    });
    return;
  }

  try {
    process.kill(-pid, "SIGKILL");
  } catch (groupErr: unknown) {
    void groupErr;
    try {
      process.kill(pid, "SIGKILL");
    } catch (pidErr: unknown) {
      void pidErr;
    }
  }
}

function removeTempDirSafe(tempDir: string): void {
  try {
    fs.rmSync(tempDir, {
      recursive: true,
      force: true,
      maxRetries: 5,
      retryDelay: 200
    });
  } catch (err: unknown) {
    process.stderr.write(
      `cdp-ui-probe: temp cleanup warning: ${sanitizeExternalText(
        stripFilesystemPaths(err instanceof Error ? err.message : String(err)),
        160
      )}\n`
    );
  }
}

async function launchChromiumWithHeadlessMode(params: {
  readonly executablePath: string;
  readonly tempUserDataDir: string;
  readonly headlessFlag: "--headless=new" | "--headless";
  readonly launchTimeoutMs: number;
  readonly env: Record<string, string>;
}): Promise<LaunchedBrowserHandle> {
  const args = [
    `--user-data-dir=${params.tempUserDataDir}`,
    params.headlessFlag,
    "--remote-debugging-port=0",
    "--no-first-run",
    "--disable-gpu",
    "--window-size=1280,800",
    "about:blank"
  ];

  const child: ChildProcess = spawn(params.executablePath, args, {
    env: params.env,
    shell: false,
    stdio: ["ignore", "pipe", "pipe"],
    detached: process.platform !== "win32"
  });

  child.stdout?.resume();

  return await new Promise<LaunchedBrowserHandle>((resolve, reject) => {
    let settled = false;
    let stderrBuffer = "";
    let pollTimer: NodeJS.Timeout | null = null;
    let timeoutTimer: NodeJS.Timeout | null = null;

    const cleanupTimers = (): void => {
      if (pollTimer !== null) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
      if (timeoutTimer !== null) {
        clearTimeout(timeoutTimer);
        timeoutTimer = null;
      }
    };

    const failAndKill = async (reason: string): Promise<void> => {
      if (settled) {
        return;
      }
      settled = true;
      cleanupTimers();
      const pid = child.pid;
      if (pid !== undefined) {
        await killProcessTree(pid);
      }
      reject(new CdpProbeError("BROWSER_LAUNCH_FAILED", reason));
    };

    const succeed = (wsEndpointUrl: string | undefined, port: number): void => {
      if (settled) {
        return;
      }
      settled = true;
      cleanupTimers();
      resolve({
        pid: child.pid,
        devToolsBaseUrl: `http://127.0.0.1:${port}`,
        wsEndpointUrl,
        tempUserDataDir: params.tempUserDataDir,
        kill: async () => {
          if (child.pid !== undefined) {
            await killProcessTree(child.pid);
          }
        }
      });
    };

    child.stderr?.on("data", (chunk: Buffer | string) => {
      const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      if (stderrBuffer.length < 8192) {
        stderrBuffer += text;
      }
      const wsUrl = parseDevToolsListeningWsUrl(stderrBuffer);
      if (wsUrl !== null) {
        const port = Number.parseInt(wsUrl.port, 10);
        if (Number.isInteger(port) && port > 0) {
          succeed(wsUrl.toString(), port);
        }
      }
    });

    child.once("error", (err: Error) => {
      void failAndKill(
        `Failed to spawn browser: ${sanitizeExternalText(stripFilesystemPaths(err.message), 160)}`
      );
    });

    child.once("exit", (code: number | null, signal: NodeJS.Signals | null) => {
      void failAndKill(
        `Browser exited before DevTools port became ready (code=${String(code)}, signal=${String(signal)}): ${sanitizeExternalText(stripFilesystemPaths(stderrBuffer), 240)}`
      );
    });

    pollTimer = setInterval(() => {
      const activePort = readDevToolsActivePortFile(params.tempUserDataDir);
      if (activePort !== null) {
        const wsEndpoint =
          activePort.wsPath !== ""
            ? `ws://127.0.0.1:${activePort.port}${activePort.wsPath}`
            : undefined;
        succeed(wsEndpoint, activePort.port);
      }
    }, 100);

    timeoutTimer = setTimeout(() => {
      void failAndKill(
        `Timed out after ${params.launchTimeoutMs}ms waiting for browser DevTools port.`
      );
    }, params.launchTimeoutMs);
  });
}

async function defaultLaunchBrowser(params: {
  readonly executablePath: string;
  readonly tempUserDataDir: string;
  readonly launchTimeoutMs: number;
  readonly env: Record<string, string>;
}): Promise<LaunchedBrowserHandle> {
  try {
    return await launchChromiumWithHeadlessMode({
      ...params,
      headlessFlag: "--headless=new"
    });
  } catch (firstErr: unknown) {
    try {
      fs.rmSync(path.join(params.tempUserDataDir, "DevToolsActivePort"), { force: true });
    } catch (rmErr: unknown) {
      void rmErr;
    }
    try {
      return await launchChromiumWithHeadlessMode({
        ...params,
        headlessFlag: "--headless"
      });
    } catch (secondErr: unknown) {
      const firstMsg = sanitizeExternalText(
        stripFilesystemPaths(firstErr instanceof Error ? firstErr.message : String(firstErr)),
        180
      );
      const secondMsg = sanitizeExternalText(
        stripFilesystemPaths(secondErr instanceof Error ? secondErr.message : String(secondErr)),
        180
      );
      throw new CdpProbeError(
        "BROWSER_LAUNCH_FAILED",
        `Browser launch failed (--headless=new: ${firstMsg}; --headless fallback: ${secondMsg})`,
        secondErr
      );
    }
  }
}

async function defaultFetchJson(url: string, signal: AbortSignal): Promise<unknown> {
  assertLoopbackUrl(url);
  const response = await fetch(url, {
    method: "GET",
    redirect: "manual",
    signal
  });
  if (!response.ok) {
    throw new CdpProbeError(
      "CDP_PROTOCOL_ERROR",
      `DevTools HTTP endpoint returned status ${response.status}.`
    );
  }
  return await response.json();
}

function defaultCreateWebSocket(wsUrl: string): CdpWebSocketLike {
  assertLoopbackWsUrl(wsUrl);
  return new WebSocket(wsUrl);
}

type CdpEventHandler = (method: string, params: Record<string, unknown>, sessionId?: string) => void;

class CdpClient {
  private readonly ws: CdpWebSocketLike;
  private nextId = 1;
  private readonly pending = new Map<
    number,
    {
      resolve: (result: Record<string, unknown>) => void;
      reject: (err: Error) => void;
      timer: NodeJS.Timeout;
    }
  >();
  private readonly eventHandlers = new Set<CdpEventHandler>();
  private closed = false;

  private constructor(ws: CdpWebSocketLike) {
    this.ws = ws;
    this.ws.addEventListener("message", (event) => {
      this.handleRawMessage(event.data);
    });
    this.ws.addEventListener("close", () => {
      this.closed = true;
      this.rejectAllPending(new CdpProbeError("CDP_PROTOCOL_ERROR", "CDP WebSocket closed."));
    });
    this.ws.addEventListener("error", () => {
      this.closed = true;
      this.rejectAllPending(new CdpProbeError("CDP_PROTOCOL_ERROR", "CDP WebSocket error."));
    });
  }

  public static async connect(
    wsUrl: string,
    createWebSocket: (url: string) => CdpWebSocketLike,
    timeoutMs: number
  ): Promise<CdpClient> {
    assertLoopbackWsUrl(wsUrl);
    const ws = createWebSocket(wsUrl);

    if (ws.readyState !== 1) {
      await new Promise<void>((resolve, reject) => {
        let settled = false;
        const timer = setTimeout(() => {
          if (!settled) {
            settled = true;
            try {
              ws.close();
            } catch (closeErr: unknown) {
              void closeErr;
            }
            reject(new CdpProbeError("CDP_PROTOCOL_ERROR", `CDP WebSocket open timed out after ${timeoutMs}ms.`));
          }
        }, timeoutMs);

        ws.addEventListener("open", () => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            resolve();
          }
        });
        ws.addEventListener("error", () => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            reject(new CdpProbeError("CDP_PROTOCOL_ERROR", "CDP WebSocket connection failed."));
          }
        });
        ws.addEventListener("close", () => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            reject(new CdpProbeError("CDP_PROTOCOL_ERROR", "CDP WebSocket closed during handshake."));
          }
        });
      });
    }

    return new CdpClient(ws);
  }

  public onEvent(handler: CdpEventHandler): () => void {
    this.eventHandlers.add(handler);
    return () => {
      this.eventHandlers.delete(handler);
    };
  }

  public async send(
    method: string,
    params: Record<string, unknown> = {},
    options?: { readonly sessionId?: string | undefined; readonly timeoutMs?: number | undefined }
  ): Promise<Record<string, unknown>> {
    if (this.closed) {
      throw new CdpProbeError("CDP_PROTOCOL_ERROR", `Cannot send ${method}; WebSocket is closed.`);
    }

    const id = this.nextId;
    this.nextId += 1;
    const timeoutMs = options?.timeoutMs ?? DEFAULT_ROUTE_TIMEOUT_MS;

    return await new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new CdpProbeError("CDP_PROTOCOL_ERROR", `CDP command ${method} timed out after ${timeoutMs}ms.`));
      }, timeoutMs);

      this.pending.set(id, { resolve, reject, timer });

      const payload: Record<string, unknown> = { id, method, params };
      if (options?.sessionId !== undefined) {
        payload["sessionId"] = options.sessionId;
      }

      try {
        this.ws.send(JSON.stringify(payload));
      } catch (err: unknown) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(
          new CdpProbeError(
            "CDP_PROTOCOL_ERROR",
            `Failed to send CDP command ${method}.`,
            err
          )
        );
      }
    });
  }

  public close(): void {
    this.closed = true;
    this.rejectAllPending(new CdpProbeError("CDP_PROTOCOL_ERROR", "CDP client closed."));
    try {
      if (this.ws.readyState === 0 || this.ws.readyState === 1) {
        this.ws.close();
      }
    } catch (err: unknown) {
      void err;
    }
  }

  private rejectAllPending(err: Error): void {
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(err);
      this.pending.delete(id);
    }
  }

  private handleRawMessage(rawData: unknown): void {
    let text: string;
    if (typeof rawData === "string") {
      text = rawData;
    } else if (rawData instanceof ArrayBuffer) {
      text = Buffer.from(rawData).toString("utf8");
    } else if (Buffer.isBuffer(rawData)) {
      text = rawData.toString("utf8");
    } else {
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch (err: unknown) {
      void err;
      return;
    }

    if (!isRecord(parsed)) {
      return;
    }

    const msgId = parsed["id"];
    if (typeof msgId === "number") {
      const pending = this.pending.get(msgId);
      if (pending === undefined) {
        return;
      }
      this.pending.delete(msgId);
      clearTimeout(pending.timer);

      const errorObj = parsed["error"];
      if (isRecord(errorObj)) {
        const errMsg =
          typeof errorObj["message"] === "string" ? errorObj["message"] : "Unknown CDP error";
        pending.reject(
          new CdpProbeError("CDP_PROTOCOL_ERROR", sanitizeExternalText(stripFilesystemPaths(errMsg), 240))
        );
        return;
      }

      const resultObj = parsed["result"];
      pending.resolve(isRecord(resultObj) ? resultObj : {});
      return;
    }

    const method = parsed["method"];
    if (typeof method === "string") {
      const paramsObj = isRecord(parsed["params"]) ? parsed["params"] : {};
      const sessionId = typeof parsed["sessionId"] === "string" ? parsed["sessionId"] : undefined;
      for (const handler of this.eventHandlers) {
        handler(method, paramsObj, sessionId);
      }
    }
  }
}

function formatRemoteObjectValue(arg: unknown): string {
  if (!isRecord(arg)) {
    return "";
  }
  if (typeof arg["value"] === "string" || typeof arg["value"] === "number" || typeof arg["value"] === "boolean") {
    return String(arg["value"]);
  }
  if (typeof arg["description"] === "string") {
    return arg["description"];
  }
  if (typeof arg["type"] === "string") {
    return `[${arg["type"]}]`;
  }
  return "";
}

function extractConsoleErrorMessage(params: Record<string, unknown>): string {
  const args = Array.isArray(params["args"]) ? params["args"] : [];
  const parts = args.map(formatRemoteObjectValue).filter((part) => part !== "");
  const raw = parts.length > 0 ? parts.join(" ") : "Console error";
  return sanitizeExternalText(stripFilesystemPaths(raw), 360);
}

function extractExceptionMessage(params: Record<string, unknown>): string {
  const details = isRecord(params["exceptionDetails"]) ? params["exceptionDetails"] : {};
  const text = typeof details["text"] === "string" ? details["text"] : "Uncaught exception";
  const exceptionObj = isRecord(details["exception"]) ? details["exception"] : null;
  const description =
    exceptionObj !== null && typeof exceptionObj["description"] === "string"
      ? exceptionObj["description"]
      : "";
  const combined =
    description !== "" && !description.includes(text) ? `${text}: ${description}` : description || text;
  return sanitizeExternalText(stripFilesystemPaths(combined), 360);
}

function isIgnorableNetworkLogEntry(params: Record<string, unknown>): boolean {
  const entry = isRecord(params["entry"]) ? params["entry"] : params;
  const source = typeof entry["source"] === "string" ? entry["source"] : "";
  const url = typeof entry["url"] === "string" ? entry["url"] : "";
  const text = typeof entry["text"] === "string" ? entry["text"] : "";
  if (source !== "network") {
    return false;
  }
  if (url !== "" && isFaviconPath(url) && text.includes("404")) {
    return true;
  }
  if (
    (text.includes("status of 401") || text.includes("status of 403")) &&
    !isScriptOrStylesheetAsset("", url)
  ) {
    return true;
  }
  return false;
}

const DOM_SNAPSHOT_EXPRESSION = `(() => {
  const body = document.body;
  const root = document.documentElement;
  const text = body && typeof body.innerText === "string" ? body.innerText.trim() : "";
  let visibleCount = 0;
  if (body) {
    const els = body.querySelectorAll("h1,h2,h3,h4,p,a,button,input,textarea,select,img,svg,canvas,video,main,section,article,ul,ol,table,[role]");
    for (let i = 0; i < els.length && i < 120; i += 1) {
      const el = els[i];
      const style = window.getComputedStyle(el);
      if (style.display === "none" || style.visibility === "hidden") continue;
      const rect = el.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        visibleCount += 1;
        if (visibleCount >= 1) break;
      }
    }
  }
  let overlayText = null;
  const viteOverlay = document.querySelector("vite-error-overlay");
  if (viteOverlay) {
    const shadowText = viteOverlay.shadowRoot ? (viteOverlay.shadowRoot.textContent || "") : (viteOverlay.textContent || "");
    overlayText = shadowText.trim() || "Vite error overlay detected";
  }
  if (!overlayText) {
    const webpackOverlay = document.querySelector("#webpack-dev-server-client-overlay, iframe#webpack-dev-server-client-overlay");
    if (webpackOverlay) {
      overlayText = (webpackOverlay.textContent || "").trim() || "Webpack dev server error overlay detected";
    }
  }
  if (!overlayText) {
    const nextDialog = document.querySelector("[data-nextjs-dialog], #__next_error__");
    if (nextDialog) {
      overlayText = (nextDialog.textContent || "").trim() || "Next.js error overlay detected";
    } else {
      const nextPortal = document.querySelector("nextjs-portal");
      const portalText = nextPortal && nextPortal.shadowRoot ? (nextPortal.shadowRoot.textContent || "").trim() : "";
      if (portalText && /unhandled runtime error|build error|failed to compile|application error/i.test(portalText)) {
        overlayText = portalText;
      }
    }
  }
  if (!overlayText && /application error: a client-side exception has occurred/i.test(text)) {
    overlayText = text.slice(0, 300);
  }
  const hasInteractiveOrHeading = body
    ? body.querySelectorAll("h1,h2,button,input,textarea,select,a[href],[role='button'],[role='tab'],table").length > 0
    : false;
  const isLoadingPlaceholder =
    !hasInteractiveOrHeading &&
    text.length > 0 &&
    text.length <= 80 &&
    /^(?:loading|initializing|starting|please wait|connecting|fetching)\b/i.test(text);
  return {
    readyState: document.readyState || "loading",
    href: window.location.href || "",
    textLength: text.length,
    visibleElementCount: visibleCount,
    scrollWidth: root ? root.scrollWidth : 0,
    innerWidth: window.innerWidth || 0,
    errorOverlayText: overlayText,
    isLoadingPlaceholder
  };
})()`;

const INTERACTIVE_SCAN_EXPRESSION = `(() => {
  const destructiveRe = ${DESTRUCTIVE_CONTROL_REGEX.toString()};
  const maxControls = ${MAX_INTERACTIVE_CONTROLS};
  const nodes = Array.from(document.querySelectorAll('button, [role="button"], [role="tab"], a[href]'));
  const safeControls = [];
  const skippedControls = [];
  const origin = window.location.origin;

  for (let i = 0; i < nodes.length; i += 1) {
    const el = nodes[i];
    const tag = (el.tagName || "").toLowerCase();
    const rawLabel = (
      el.innerText ||
      el.textContent ||
      el.getAttribute("aria-label") ||
      el.getAttribute("title") ||
      el.getAttribute("name") ||
      el.getAttribute("id") ||
      tag
    ).trim();
    const label = rawLabel.slice(0, 80) || tag;

    const style = window.getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    if (
      style.display === "none" ||
      style.visibility === "hidden" ||
      style.opacity === "0" ||
      rect.width <= 0 ||
      rect.height <= 0
    ) {
      continue;
    }

    if (el.hasAttribute("disabled") || el.getAttribute("aria-disabled") === "true") {
      skippedControls.push({ label, reason: "disabled" });
      continue;
    }

    const typeAttr = (el.getAttribute("type") || "").toLowerCase();
    if (typeAttr === "submit" || typeAttr === "reset") {
      skippedControls.push({ label, reason: "submit_or_reset_type" });
      continue;
    }

    const targetAttr = (el.getAttribute("target") || "").toLowerCase();
    const formTargetAttr = (el.getAttribute("formtarget") || "").toLowerCase();
    if (targetAttr === "_blank" || formTargetAttr === "_blank") {
      skippedControls.push({ label, reason: "target_blank" });
      continue;
    }

    if (tag === "a") {
      const rawHref = (el.getAttribute("href") || "").trim();
      if (!rawHref.startsWith("/") || rawHref.startsWith("//")) {
        skippedControls.push({ label, reason: "non_relative_or_external_link" });
        continue;
      }
      try {
        const resolved = new URL(rawHref, origin);
        if (resolved.origin !== origin) {
          skippedControls.push({ label, reason: "cross_origin_link" });
          continue;
        }
      } catch {
        skippedControls.push({ label, reason: "invalid_href" });
        continue;
      }
    }

    const combinedMeta = [
      rawLabel,
      el.getAttribute("aria-label") || "",
      el.getAttribute("title") || "",
      el.getAttribute("name") || "",
      el.getAttribute("id") || "",
      el.getAttribute("value") || "",
      el.getAttribute("data-testid") || ""
    ].join(" ");

    if (destructiveRe.test(combinedMeta)) {
      skippedControls.push({ label, reason: "destructive_or_auth_keyword" });
      continue;
    }

    if (safeControls.length < maxControls) {
      safeControls.push({
        index: i,
        label,
        tag,
        x: Math.round(rect.left + rect.width / 2),
        y: Math.round(rect.top + rect.height / 2)
      });
    }
  }

  return { safeControls, skippedControls };
})()`;

const CRAFT_TYPOGRAPHY_MEDIA_EXPRESSION = `(async () => {
  if (document.fonts && document.fonts.ready) {
    await Promise.race([document.fonts.ready, new Promise((r) => setTimeout(r, 1500))]);
  }
  const fontsStatus = document.fonts && typeof document.fonts.status === "string"
    ? document.fonts.status
    : "unavailable";
  const bodyStyle = document.body ? window.getComputedStyle(document.body) : null;
  const bodyFontSizePx = bodyStyle ? Number.parseFloat(bodyStyle.fontSize) : NaN;
  const h1 = document.querySelector("h1");
  const h1Style = h1 ? window.getComputedStyle(h1) : null;
  const h1FontSizePx = h1Style ? Number.parseFloat(h1Style.fontSize) : NaN;
  const imgs = Array.from(document.querySelectorAll("img"));
  let visibleImgCount = 0;
  const brokenImgSrcs = [];
  for (let i = 0; i < imgs.length && i < 100; i += 1) {
    const img = imgs[i];
    const style = window.getComputedStyle(img);
    const rect = img.getBoundingClientRect();
    if (style.display === "none" || style.visibility === "hidden" || rect.width <= 0 || rect.height <= 0) {
      continue;
    }
    visibleImgCount += 1;
    if (!img.complete || img.naturalWidth <= 0) {
      const src = img.currentSrc || img.getAttribute("src") || "(no src)";
      if (brokenImgSrcs.length < 10) {
        brokenImgSrcs.push(String(src).slice(0, 160));
      }
    }
  }
  return {
    fontsStatus,
    h1FontSizePx: Number.isFinite(h1FontSizePx) ? h1FontSizePx : null,
    bodyFontSizePx: Number.isFinite(bodyFontSizePx) ? bodyFontSizePx : null,
    visibleImgCount,
    brokenImgSrcs
  };
})()`;

const CRAFT_SCROLL_CHOREOGRAPHY_EXPRESSION = `(async () => {
  const root = document.documentElement;
  const scrollHeight = Math.max(
    root ? root.scrollHeight : 0,
    document.body ? document.body.scrollHeight : 0
  );
  const innerHeight = window.innerHeight || 0;
  const els = Array.from(
    document.querySelectorAll("section, main > div, article, [data-section], [data-animate], header, footer")
  ).slice(0, 40);
  const capture = () =>
    els.map((el) => {
      const rect = el.getBoundingClientRect();
      const st = window.getComputedStyle(el);
      return {
        docTop: Math.round(rect.top + window.scrollY),
        docLeft: Math.round(rect.left + window.scrollX),
        w: Math.round(rect.width),
        h: Math.round(rect.height),
        transform: st.transform || "none",
        opacity: st.opacity || "1"
      };
    });
  const nextFrames = () =>
    new Promise((resolve) =>
      requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(resolve, 40)))
    );
  window.scrollTo(0, 0);
  await nextFrames();
  let prev = capture();
  const ratios = [0.25, 0.5, 0.85];
  const steps = [];
  let totalDeltaElements = 0;
  for (const ratio of ratios) {
    const targetY = Math.round(scrollHeight * ratio);
    window.scrollTo(0, targetY);
    await nextFrames();
    const curr = capture();
    let changed = 0;
    for (let i = 0; i < curr.length; i += 1) {
      const a = prev[i];
      const b = curr[i];
      if (
        !a ||
        !b ||
        Math.abs(a.docTop - b.docTop) > 1 ||
        Math.abs(a.docLeft - b.docLeft) > 1 ||
        Math.abs(a.w - b.w) > 1 ||
        Math.abs(a.h - b.h) > 1 ||
        a.transform !== b.transform ||
        a.opacity !== b.opacity
      ) {
        changed += 1;
      }
    }
    totalDeltaElements += changed;
    steps.push({
      targetRatio: ratio,
      scrollY: Math.round(window.scrollY || targetY),
      changedElementsCount: changed
    });
    prev = curr;
  }
  window.scrollTo(0, 0);
  return { scrollHeight, innerHeight, steps, totalDeltaElements };
})()`;

const CRAFT_REDUCED_MOTION_EXPRESSION = `(async () => {
  await new Promise((resolve) =>
    requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(resolve, 60)))
  );
  const candidates = Array.from(
    document.querySelectorAll("main, h1, h2, h3, p, section, article, [data-section]")
  ).slice(0, 60);
  const stuckElementSelectors = [];
  for (const el of candidates) {
    if (el.getAttribute("aria-hidden") === "true") continue;
    const st = window.getComputedStyle(el);
    if (st.display === "none") continue;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 1 && rect.height <= 1) continue;
    const op = Number.parseFloat(st.opacity);
    if (st.visibility === "hidden" || op === 0) {
      const tag = (el.tagName || "el").toLowerCase();
      const idPart = el.id ? "#" + el.id : "";
      const cls = typeof el.className === "string" && el.className.trim() !== ""
        ? "." + el.className.trim().split(/\\s+/).slice(0, 2).join(".")
        : "";
      if (stuckElementSelectors.length < 10) {
        stuckElementSelectors.push((tag + idPart + cls).slice(0, 80));
      }
    }
  }
  return {
    stuckHiddenCount: stuckElementSelectors.length,
    stuckElementSelectors
  };
})()`;

async function evaluateJson<T>(
  client: CdpClient,
  expression: string,
  schema: z.ZodType<T>,
  sessionId: string | undefined,
  timeoutMs: number,
  awaitPromise = false
): Promise<T | null> {
  const result = await client.send(
    "Runtime.evaluate",
    {
      expression,
      returnByValue: true,
      awaitPromise
    },
    { sessionId, timeoutMs }
  );

  const exceptionDetails = result["exceptionDetails"];
  if (isRecord(exceptionDetails)) {
    return null;
  }

  const remoteObj = result["result"];
  if (!isRecord(remoteObj)) {
    return null;
  }

  const parsed = schema.safeParse(remoteObj["value"]);
  return parsed.success ? parsed.data : null;
}

async function resolvePageSession(params: {
  readonly handle: LaunchedBrowserHandle;
  readonly createWebSocket: (wsUrl: string) => CdpWebSocketLike;
  readonly fetchJson: (url: string, signal: AbortSignal) => Promise<unknown>;
  readonly timeoutMs: number;
}): Promise<{
  readonly client: CdpClient;
  readonly targetId: string | undefined;
  readonly sessionId: string | undefined;
}> {
  const { handle, createWebSocket, fetchJson, timeoutMs } = params;

  if (handle.devToolsBaseUrl !== undefined) {
    assertLoopbackUrl(handle.devToolsBaseUrl);
    try {
      const listUrl = new URL("/json/list", handle.devToolsBaseUrl).toString();
      const rawTargets = await fetchJson(listUrl, AbortSignal.timeout(timeoutMs));
      const parsedTargets = CdpTargetListSchema.safeParse(rawTargets);
      if (parsedTargets.success) {
        const pageTarget = parsedTargets.data.find(
          (item) =>
            (item.type === "page" || item.type === undefined) &&
            item.webSocketDebuggerUrl !== undefined
        );
        if (pageTarget?.webSocketDebuggerUrl !== undefined) {
          assertLoopbackWsUrl(pageTarget.webSocketDebuggerUrl);
          const client = await CdpClient.connect(
            pageTarget.webSocketDebuggerUrl,
            createWebSocket,
            timeoutMs
          );
          return {
            client,
            targetId: pageTarget.id,
            sessionId: undefined
          };
        }
      }
    } catch (err: unknown) {
      if (handle.wsEndpointUrl === undefined) {
        throw err;
      }
    }
  }

  if (handle.wsEndpointUrl !== undefined) {
    assertLoopbackWsUrl(handle.wsEndpointUrl);
    const client = await CdpClient.connect(handle.wsEndpointUrl, createWebSocket, timeoutMs);

    if (handle.wsEndpointUrl.includes("/devtools/page/")) {
      return {
        client,
        targetId: undefined,
        sessionId: undefined
      };
    }

    const created = await client.send(
      "Target.createTarget",
      { url: "about:blank" },
      { timeoutMs }
    );
    const targetId = typeof created["targetId"] === "string" ? created["targetId"] : undefined;

    if (targetId !== undefined && handle.devToolsBaseUrl !== undefined) {
      try {
        const listUrl = new URL("/json/list", handle.devToolsBaseUrl).toString();
        const rawTargets = await fetchJson(listUrl, AbortSignal.timeout(timeoutMs));
        const parsedTargets = CdpTargetListSchema.safeParse(rawTargets);
        const match = parsedTargets.success
          ? parsedTargets.data.find(
              (item) => item.id === targetId && item.webSocketDebuggerUrl !== undefined
            )
          : undefined;
        if (match?.webSocketDebuggerUrl !== undefined) {
          assertLoopbackWsUrl(match.webSocketDebuggerUrl);
          client.close();
          const pageClient = await CdpClient.connect(
            match.webSocketDebuggerUrl,
            createWebSocket,
            timeoutMs
          );
          return {
            client: pageClient,
            targetId,
            sessionId: undefined
          };
        }
      } catch (err: unknown) {
        void err;
      }
    }

    if (targetId !== undefined) {
      const attached = await client.send(
        "Target.attachToTarget",
        { targetId, flatten: true },
        { timeoutMs }
      );
      const sessionId =
        typeof attached["sessionId"] === "string" ? attached["sessionId"] : undefined;
      return { client, targetId, sessionId };
    }

    return { client, targetId: undefined, sessionId: undefined };
  }

  throw new CdpProbeError(
    "BROWSER_LAUNCH_FAILED",
    "Browser launched without a DevTools HTTP URL or WebSocket endpoint."
  );
}

/**
 * Probes one or more loopback HTTP routes using an existing Chromium-based browser over CDP
 * (Node 24 native WebSocket + fetch), enforcing strict loopback isolation, SPA hydration polling,
 * smart error classification, and safe interactive smoke testing.
 */
export async function runCdpUiProbe(options: CdpProbeOptions): Promise<CdpUiProbeResult> {
  const baseUrl = assertLoopbackUrl(options.url);

  const rawRoutes = options.routes ?? ["/"];
  const parsedRoutes = CdpRoutesSchema.safeParse(rawRoutes);
  if (!parsedRoutes.success) {
    throw new CdpProbeError(
      "INVALID_OPTIONS",
      parsedRoutes.error.issues[0]?.message ?? "Invalid routes option."
    );
  }

  const interactiveSmoke = options.interactiveSmoke ?? true;
  const craftAudit = options.craftAudit ?? false;
  const securityHeaderAudit = options.securityHeaderAudit ?? craftAudit;
  const hydrationTimeoutMs = options.hydrationTimeoutMs ?? DEFAULT_HYDRATION_TIMEOUT_MS;
  const launchTimeoutMs = options.launchTimeoutMs ?? DEFAULT_LAUNCH_TIMEOUT_MS;
  const routeTimeoutMs = options.routeTimeoutMs ?? DEFAULT_ROUTE_TIMEOUT_MS;
  const interactiveSettleMs = options.interactiveSettleMs ?? INTERACTIVE_SETTLE_MS;

  const createWebSocket = options.createWebSocket ?? defaultCreateWebSocket;
  const fetchJson = options.fetchJson ?? defaultFetchJson;

  let resolvedBrowserPath: string;
  let browserSource: BrowserSource | "custom";
  let browserName: BrowserName;

  if (options.executablePath !== undefined && options.executablePath.trim() !== "") {
    resolvedBrowserPath = options.executablePath.trim();
    browserSource = "custom";
    browserName = "unknown";
  } else if (options.launchBrowser !== undefined && options.discoverBrowser === undefined) {
    resolvedBrowserPath = "injected-browser";
    browserSource = "custom";
    browserName = "chromium";
  } else {
    const discover = options.discoverBrowser ?? discoverExistingBrowser;
    const discovery = discover();
    if (!discovery.found) {
      throw new CdpProbeError(
        "BROWSER_NOT_FOUND",
        `${discovery.reason} (searched ${discovery.searchedLocationsCount} locations)`
      );
    }
    resolvedBrowserPath = discovery.executablePath;
    browserSource = discovery.source;
    browserName = discovery.browserName;
  }

  const childEnv = buildSafeChildEnv(options.env ?? process.env);
  const tempUserDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "use-cdp-probe-"));
  let handle: LaunchedBrowserHandle | null = null;
  let client: CdpClient | null = null;

  try {
    const launcher = options.launchBrowser ?? defaultLaunchBrowser;
    handle = await launcher({
      executablePath: resolvedBrowserPath,
      tempUserDataDir,
      launchTimeoutMs,
      env: childEnv
    });

    const session = await resolvePageSession({
      handle,
      createWebSocket,
      fetchJson,
      timeoutMs: launchTimeoutMs
    });
    client = session.client;
    const activeTargetId = session.targetId;
    const sessionId = session.sessionId;

    const routeResults: CdpRouteProbeResult[] = [];

    for (const route of parsedRoutes.data) {
      const routeStartMs = Date.now();
      let routeUrl: URL;
      try {
        routeUrl = new URL(route, baseUrl);
        assertLoopbackUrl(routeUrl.toString());
        if (routeUrl.origin !== baseUrl.origin) {
          throw new CdpProbeError(
            "INVALID_LOOPBACK_URL",
            `Route "${sanitizeExternalText(route, 80)}" resolves outside target origin.`
          );
        }
      } catch (err: unknown) {
        if (err instanceof CdpProbeError) {
          throw err;
        }
        throw new CdpProbeError(
          "INVALID_LOOPBACK_URL",
          `Invalid route "${sanitizeExternalText(route, 80)}".`,
          err
        );
      }

      let documentStatus: number | null = null;
      let documentHeaders: Record<string, string> | null = null;
      let documentRequestId: string | null = null;
      let navigationError: string | null = null;
      let externalRedirectUrl: string | null = null;
      let popupsClosed = 0;

      const requestTypes = new Map<string, string>();
      const rawConsoleErrors: string[] = [];
      const rawRuntimeExceptions: string[] = [];
      const failedAssets: CdpNetworkIssue[] = [];
      const serverErrors: CdpNetworkIssue[] = [];
      const ignoredAuthOrFavicon: CdpNetworkIssue[] = [];
      const popupClosePromises: Array<Promise<void>> = [];

      const closePopupTarget = (popupTargetId: string): void => {
        if (client === null) {
          return;
        }
        const activeClient = client;
        const p = activeClient
          .send("Target.closeTarget", { targetId: popupTargetId }, { timeoutMs: routeTimeoutMs })
          .then(() => {
            popupsClosed += 1;
          })
          .catch((err: unknown) => {
            void err;
          });
        popupClosePromises.push(p);
      };

      const unsubscribe = client.onEvent((method, eventParams, eventSessionId) => {
        if (sessionId !== undefined && eventSessionId !== undefined && eventSessionId !== sessionId) {
          return;
        }

        if (method === "Network.requestWillBeSent") {
          const requestId =
            typeof eventParams["requestId"] === "string" ? eventParams["requestId"] : "";
          const type = typeof eventParams["type"] === "string" ? eventParams["type"] : "Other";
          if (requestId !== "") {
            requestTypes.set(requestId, type);
          }
          const reqObj = isRecord(eventParams["request"]) ? eventParams["request"] : null;
          const reqUrl = reqObj !== null && typeof reqObj["url"] === "string" ? reqObj["url"] : "";
          if (type === "Document") {
            if (documentRequestId === null && requestId !== "") {
              documentRequestId = requestId;
            }
            if (reqUrl !== "" && reqUrl !== "about:blank" && !isLoopbackHttpUrl(reqUrl)) {
              externalRedirectUrl = externalRedirectUrl ?? sanitizeUrlForOutput(reqUrl);
            }
          }
          return;
        }

        if (method === "Network.responseReceived") {
          const requestId =
            typeof eventParams["requestId"] === "string" ? eventParams["requestId"] : "";
          const type =
            typeof eventParams["type"] === "string"
              ? eventParams["type"]
              : requestTypes.get(requestId) ?? "Other";
          const responseObj = isRecord(eventParams["response"]) ? eventParams["response"] : null;
          if (responseObj === null) {
            return;
          }
          const responseUrl = typeof responseObj["url"] === "string" ? responseObj["url"] : "";
          const status = typeof responseObj["status"] === "number" ? responseObj["status"] : 0;

          const isDoc = type === "Document" || (documentRequestId !== null && requestId === documentRequestId);
          if (
            responseUrl === "" ||
            responseUrl === "about:blank" ||
            (!isDoc && (responseUrl.startsWith("data:") || responseUrl.startsWith("blob:")))
          ) {
            return;
          }
          const isFavicon = isFaviconPath(responseUrl);
          const isLoopback = isLoopbackHttpUrl(responseUrl);
          const isAsset = isScriptOrStylesheetAsset(type, responseUrl);
          const isBackgroundXhr = type === "XHR" || type === "Fetch";
          const cleanUrl = sanitizeUrlForOutput(responseUrl);

          if (isDoc) {
            documentStatus = status;
            if (isRecord(responseObj["headers"])) {
              const extracted: Record<string, string> = {};
              for (const [hk, hv] of Object.entries(responseObj["headers"])) {
                if (typeof hv === "string") {
                  extracted[hk] = hv;
                }
              }
              documentHeaders = extracted;
            }
            if (!isLoopback) {
              externalRedirectUrl = externalRedirectUrl ?? cleanUrl;
            }
            return;
          }

          if (isFavicon && status === 404) {
            ignoredAuthOrFavicon.push({ url: cleanUrl, status, resourceType: type });
            return;
          }

          if (isLoopback && status >= 500) {
            serverErrors.push({ url: cleanUrl, status, resourceType: type });
            return;
          }

          if (isAsset && status >= 400) {
            failedAssets.push({ url: cleanUrl, status, resourceType: type });
            return;
          }

          if (isBackgroundXhr && (status === 401 || status === 403)) {
            ignoredAuthOrFavicon.push({ url: cleanUrl, status, resourceType: type });
          }
          return;
        }

        if (method === "Network.loadingFailed") {
          const requestId =
            typeof eventParams["requestId"] === "string" ? eventParams["requestId"] : "";
          const type =
            typeof eventParams["type"] === "string"
              ? eventParams["type"]
              : requestTypes.get(requestId) ?? "Other";
          const canceled = eventParams["canceled"] === true;
          const errorText =
            typeof eventParams["errorText"] === "string" ? eventParams["errorText"] : "Load failed";
          if ((type === "Document" || requestId === documentRequestId) && !canceled && documentStatus === null) {
            navigationError = sanitizeExternalText(stripFilesystemPaths(errorText), 240);
          }
          return;
        }

        if (method === "Page.frameNavigated") {
          const frame = isRecord(eventParams["frame"]) ? eventParams["frame"] : null;
          if (frame !== null && frame["parentId"] === undefined) {
            const frameUrl = typeof frame["url"] === "string" ? frame["url"] : "";
            if (frameUrl !== "" && frameUrl !== "about:blank" && !isLoopbackHttpUrl(frameUrl)) {
              externalRedirectUrl = externalRedirectUrl ?? sanitizeUrlForOutput(frameUrl);
            }
          }
          return;
        }

        if (method === "Runtime.exceptionThrown") {
          rawRuntimeExceptions.push(extractExceptionMessage(eventParams));
          return;
        }

        if (method === "Runtime.consoleAPICalled") {
          const callType = typeof eventParams["type"] === "string" ? eventParams["type"] : "";
          if (callType === "error" || callType === "assert") {
            rawConsoleErrors.push(extractConsoleErrorMessage(eventParams));
          }
          return;
        }

        if (method === "Log.entryAdded") {
          const entry = isRecord(eventParams["entry"]) ? eventParams["entry"] : eventParams;
          const level = typeof entry["level"] === "string" ? entry["level"] : "";
          if (level === "error" && !isIgnorableNetworkLogEntry(eventParams)) {
            const text = typeof entry["text"] === "string" ? entry["text"] : "Browser log error";
            rawConsoleErrors.push(sanitizeExternalText(stripFilesystemPaths(text), 360));
          }
          return;
        }

        if (method === "Target.targetCreated") {
          const targetInfo = isRecord(eventParams["targetInfo"]) ? eventParams["targetInfo"] : null;
          const createdId =
            targetInfo !== null && typeof targetInfo["targetId"] === "string"
              ? targetInfo["targetId"]
              : "";
          const targetType =
            targetInfo !== null && typeof targetInfo["type"] === "string" ? targetInfo["type"] : "";
          if (createdId !== "" && createdId !== activeTargetId && targetType === "page") {
            closePopupTarget(createdId);
          }
        }
      });

      try {
        await client.send("Page.enable", {}, { sessionId, timeoutMs: routeTimeoutMs });
        await client.send("Runtime.enable", {}, { sessionId, timeoutMs: routeTimeoutMs });
        await client.send("Log.enable", {}, { sessionId, timeoutMs: routeTimeoutMs });
        await client.send("Network.enable", {}, { sessionId, timeoutMs: routeTimeoutMs });
        await client.send(
          "Target.setDiscoverTargets",
          { discover: true },
          { sessionId, timeoutMs: routeTimeoutMs }
        );

        const navResult = await client.send(
          "Page.navigate",
          { url: routeUrl.toString() },
          { sessionId, timeoutMs: routeTimeoutMs }
        );
        if (typeof navResult["errorText"] === "string" && navResult["errorText"] !== "") {
          navigationError = sanitizeExternalText(stripFilesystemPaths(navResult["errorText"]), 240);
        }

        // Poll SPA DOM hydration up to hydrationTimeoutMs (default 3,000ms)
        const hydrationDeadline = Date.now() + hydrationTimeoutMs;
        let snapshot: DomSnapshot | null = null;

        while (true) {
          const current = await evaluateJson(
            client,
            DOM_SNAPSHOT_EXPRESSION,
            DomSnapshotSchema,
            sessionId,
            routeTimeoutMs
          );
          if (current !== null) {
            snapshot = current;
            if (current.href !== "" && current.href !== "about:blank" && !isLoopbackHttpUrl(current.href)) {
              externalRedirectUrl = externalRedirectUrl ?? sanitizeUrlForOutput(current.href);
              break;
            }
            const hasDomContent = current.textLength > 0 || current.visibleElementCount > 0;
            if (current.errorOverlayText !== null) {
              break;
            }
            if (
              current.readyState === "complete" &&
              hasDomContent &&
              current.isLoadingPlaceholder !== true
            ) {
              break;
            }
          }

          if (Date.now() >= hydrationDeadline) {
            break;
          }
          await delayMs(HYDRATION_POLL_INTERVAL_MS);
        }

        const hydrated =
          snapshot !== null &&
          (snapshot.textLength > 0 || snapshot.visibleElementCount > 0);
        const blankDom =
          navigationError === null &&
          externalRedirectUrl === null &&
          (snapshot === null || (!hydrated && snapshot.errorOverlayText === null));
        const horizontalOverflow =
          snapshot !== null &&
          snapshot.innerWidth > 0 &&
          snapshot.scrollWidth > snapshot.innerWidth + 16;
        const frameworkErrorOverlay =
          snapshot?.errorOverlayText !== null && snapshot?.errorOverlayText !== undefined
            ? sanitizeExternalText(stripFilesystemPaths(snapshot.errorOverlayText), 360)
            : null;

        let finalUrl =
          snapshot !== null && snapshot.href !== ""
            ? sanitizeUrlForOutput(snapshot.href)
            : routeUrl.toString();

        const securityHeadersSnapshot =
          documentHeaders !== null || securityHeaderAudit
            ? auditSecurityHeaders(
                documentHeaders ?? {},
                documentHeaders !== null ? "cdp" : "none"
              )
            : undefined;

        let craftTelemetry: CdpCraftTelemetry | undefined;
        const craftFindings: CdpFinding[] = [];

        if (
          craftAudit &&
          navigationError === null &&
          externalRedirectUrl === null &&
          (documentStatus === null || documentStatus < 400)
        ) {
          const typoMedia = await evaluateJson(
            client,
            CRAFT_TYPOGRAPHY_MEDIA_EXPRESSION,
            CraftTypographyMediaSnapshotSchema,
            sessionId,
            routeTimeoutMs,
            true
          );
          const scrollChoreo = await evaluateJson(
            client,
            CRAFT_SCROLL_CHOREOGRAPHY_EXPRESSION,
            CraftScrollChoreographySnapshotSchema,
            sessionId,
            routeTimeoutMs,
            true
          );

          let reducedMotionSnap: CraftReducedMotionSnapshot | null = null;
          let reducedMotionEmulated = false;
          try {
            await client.send(
              "Emulation.setEmulatedMedia",
              { features: [{ name: "prefers-reduced-motion", value: "reduce" }] },
              { sessionId, timeoutMs: routeTimeoutMs }
            );
            reducedMotionEmulated = true;
            reducedMotionSnap = await evaluateJson(
              client,
              CRAFT_REDUCED_MOTION_EXPRESSION,
              CraftReducedMotionSnapshotSchema,
              sessionId,
              routeTimeoutMs,
              true
            );
          } finally {
            try {
              await client.send(
                "Emulation.setEmulatedMedia",
                { features: [] },
                { sessionId, timeoutMs: routeTimeoutMs }
              );
            } catch (emulationResetErr: unknown) {
              void emulationResetErr;
            }
          }

          if (typoMedia === null || scrollChoreo === null || reducedMotionSnap === null) {
            craftFindings.push({
              severity: "FAIL",
              code: "CRAFT_AUDIT_EVAL_FAILED",
              message: "Deep CDP craft audit failed to evaluate one or more browser telemetry probes."
            });
          } else {
            const fontsLoaded = typoMedia.fontsStatus === "loaded";
            const headingScaleRatio =
              typoMedia.h1FontSizePx !== null &&
              typoMedia.bodyFontSizePx !== null &&
              typoMedia.bodyFontSizePx > 0
                ? Math.round((typoMedia.h1FontSizePx / typoMedia.bodyFontSizePx) * 100) / 100
                : null;
            const typographyHierarchyPassed =
              headingScaleRatio !== null && headingScaleRatio >= 2.0;
            const sufficientScrollDepth =
              scrollChoreo.innerHeight > 0 &&
              scrollChoreo.scrollHeight >= scrollChoreo.innerHeight * 2.2;
            const hasScrollProgression = scrollChoreo.totalDeltaElements > 0;
            const reducedMotionPassed = reducedMotionSnap.stuckHiddenCount === 0;
            const brokenImgSrcs = sanitizeExternalList(typoMedia.brokenImgSrcs, 10, 160);
            const mediaPassed = brokenImgSrcs.length === 0;
            const stuckSelectors = sanitizeExternalList(
              reducedMotionSnap.stuckElementSelectors,
              10,
              80
            );

            craftTelemetry = {
              enabled: true,
              fontsStatus: sanitizeExternalText(typoMedia.fontsStatus, 32),
              fontsLoaded,
              h1FontSizePx: typoMedia.h1FontSizePx,
              bodyFontSizePx: typoMedia.bodyFontSizePx,
              headingScaleRatio,
              typographyHierarchyPassed,
              scrollHeight: scrollChoreo.scrollHeight,
              innerHeight: scrollChoreo.innerHeight,
              sufficientScrollDepth,
              scrollSteps: scrollChoreo.steps,
              totalScrollDeltaElements: scrollChoreo.totalDeltaElements,
              hasScrollProgression,
              reducedMotionEmulated,
              reducedMotionStuckCount: reducedMotionSnap.stuckHiddenCount,
              reducedMotionStuckSelectors: stuckSelectors,
              reducedMotionPassed,
              visibleImgCount: typoMedia.visibleImgCount,
              brokenImgCount: brokenImgSrcs.length,
              brokenImgSrcs,
              mediaPassed
            };

            if (!fontsLoaded) {
              craftFindings.push({
                severity: "FAIL",
                code: "FONTS_NOT_LOADED",
                message: `Web fonts did not reach loaded state (document.fonts.status="${craftTelemetry.fontsStatus}").`
              });
            }
            if (!typographyHierarchyPassed) {
              craftFindings.push({
                severity: "FAIL",
                code: "TYPOGRAPHY_HIERARCHY_WEAK",
                message:
                  headingScaleRatio === null
                    ? "Primary heading (<h1>) missing or computed fontSize unavailable for typography hierarchy check (>= 2.0x body)."
                    : `Primary heading (<h1>) fontSize scale ratio is ${headingScaleRatio}x body (${typoMedia.h1FontSizePx}px / ${typoMedia.bodyFontSizePx}px), below required >= 2.0x.`
              });
            }
            if (!sufficientScrollDepth) {
              craftFindings.push({
                severity: "FAIL",
                code: "SHALLOW_STATIC_PAGE",
                message: `Showcase page scrollHeight (${scrollChoreo.scrollHeight}px) is shallower than 2.2x innerHeight (${Math.round(scrollChoreo.innerHeight * 2.2)}px).`
              });
            }
            if (!hasScrollProgression) {
              craftFindings.push({
                severity: "FAIL",
                code: "ZERO_SCROLL_CHOREOGRAPHY",
                message:
                  "Zero bounding-box, transform, or opacity changes detected across 25%, 50%, and 85% scroll positions."
              });
            }
            if (!reducedMotionPassed) {
              craftFindings.push({
                severity: "FAIL",
                code: "REDUCED_MOTION_STUCK_HIDDEN",
                message: `${reducedMotionSnap.stuckHiddenCount} primary content element(s) remained stuck at opacity: 0 or visibility: hidden under prefers-reduced-motion: reduce (${stuckSelectors.join(", ") || "content"}).`
              });
            }
            if (!mediaPassed) {
              craftFindings.push({
                severity: "FAIL",
                code: "BROKEN_IMAGE_MEDIA",
                message: `${brokenImgSrcs.length} visible <img> element(s) failed to load cleanly: ${brokenImgSrcs.join(", ")}.`
              });
            }
          }
        }

        // Safe interactive smoke pass
        const clickedLabels: string[] = [];
        let skippedControls: CdpSkippedControl[] = [];

        if (
          interactiveSmoke &&
          navigationError === null &&
          externalRedirectUrl === null &&
          (documentStatus === null || documentStatus < 400)
        ) {
          const scanResult = await evaluateJson(
            client,
            INTERACTIVE_SCAN_EXPRESSION,
            InteractiveScanResultSchema,
            sessionId,
            routeTimeoutMs
          );

          if (scanResult !== null) {
            skippedControls = scanResult.skippedControls.map((item) => ({
              label: sanitizeExternalText(item.label, 80),
              reason: sanitizeExternalText(item.reason, 48)
            }));

            for (const control of scanResult.safeControls.slice(0, MAX_INTERACTIVE_CONTROLS)) {
              const cleanLabel = sanitizeExternalText(control.label, 80);
              let dispatched = false;
              if (control.x > 0 && control.y > 0) {
                try {
                  await client.send(
                    "Input.dispatchMouseEvent",
                    {
                      type: "mousePressed",
                      x: control.x,
                      y: control.y,
                      button: "left",
                      clickCount: 1
                    },
                    { sessionId, timeoutMs: routeTimeoutMs }
                  );
                  await client.send(
                    "Input.dispatchMouseEvent",
                    {
                      type: "mouseReleased",
                      x: control.x,
                      y: control.y,
                      button: "left",
                      clickCount: 1
                    },
                    { sessionId, timeoutMs: routeTimeoutMs }
                  );
                  dispatched = true;
                } catch (err: unknown) {
                  void err;
                }
              }

              if (!dispatched) {
                await client.send(
                  "Runtime.evaluate",
                  {
                    expression: `(() => {
                      const nodes = document.querySelectorAll('button, [role="button"], [role="tab"], a[href]');
                      const target = nodes[${control.index}];
                      if (target && typeof target.click === "function") { target.click(); }
                    })()`,
                    returnByValue: true
                  },
                  { sessionId, timeoutMs: routeTimeoutMs }
                );
              }

              clickedLabels.push(cleanLabel);
              await delayMs(interactiveSettleMs);

              if (popupClosePromises.length > 0) {
                await Promise.allSettled(popupClosePromises.splice(0, popupClosePromises.length));
              }

              const postClickHref = await evaluateJson(
                client,
                "window.location.href",
                z.string(),
                sessionId,
                routeTimeoutMs
              );
              if (postClickHref !== null && postClickHref !== "") {
                finalUrl = sanitizeUrlForOutput(postClickHref);
                if (postClickHref !== "about:blank" && !isLoopbackHttpUrl(postClickHref)) {
                  externalRedirectUrl = externalRedirectUrl ?? finalUrl;
                  break;
                }
              }
            }
          }
        }

        if (popupClosePromises.length > 0) {
          await Promise.allSettled(popupClosePromises.splice(0, popupClosePromises.length));
        }

        const consoleErrors = sanitizeExternalList(rawConsoleErrors, 25, 360);
        const runtimeExceptions = sanitizeExternalList(rawRuntimeExceptions, 25, 360);

        const findings: CdpFinding[] = [];
        if (navigationError !== null) {
          findings.push({
            severity: "FAIL",
            code: "NAVIGATION_FAILED",
            message: `Navigation failed: ${navigationError}`
          });
        }
        if (externalRedirectUrl !== null) {
          findings.push({
            severity: "FAIL",
            code: "EXTERNAL_REDIRECT",
            message: `Blocked non-loopback redirect to ${externalRedirectUrl}`
          });
        }
        if (documentStatus !== null && documentStatus >= 400) {
          findings.push({
            severity: "FAIL",
            code: "DOCUMENT_HTTP_ERROR",
            message: `Document responded with HTTP ${documentStatus}`
          });
        }
        for (const err of serverErrors) {
          findings.push({
            severity: "FAIL",
            code: "LOOPBACK_5XX",
            message: `Loopback request returned HTTP ${err.status}: ${err.url}`
          });
        }
        for (const asset of failedAssets) {
          findings.push({
            severity: "FAIL",
            code: "ASSET_HTTP_ERROR",
            message: `${asset.resourceType} asset failed with HTTP ${asset.status}: ${asset.url}`
          });
        }
        for (const exc of runtimeExceptions) {
          findings.push({
            severity: "FAIL",
            code: "RUNTIME_EXCEPTION",
            message: exc
          });
        }
        for (const conErr of consoleErrors) {
          findings.push({
            severity: "FAIL",
            code: "CONSOLE_ERROR",
            message: conErr
          });
        }
        if (frameworkErrorOverlay !== null) {
          findings.push({
            severity: "FAIL",
            code: "FRAMEWORK_ERROR_OVERLAY",
            message: `Framework error overlay detected: ${frameworkErrorOverlay}`
          });
        }
        if (blankDom) {
          findings.push({
            severity: "FAIL",
            code: "BLANK_DOM",
            message: `DOM remained blank after ${hydrationTimeoutMs}ms hydration wait.`
          });
        }
        if (horizontalOverflow) {
          findings.push({
            severity: "WARN",
            code: "HORIZONTAL_OVERFLOW",
            message: `Horizontal overflow detected (scrollWidth=${snapshot?.scrollWidth ?? 0} > innerWidth=${snapshot?.innerWidth ?? 0} + 16).`
          });
        }
        if (
          securityHeaderAudit &&
          securityHeadersSnapshot !== undefined &&
          securityHeadersSnapshot.missingHeaders.length > 0 &&
          navigationError === null &&
          externalRedirectUrl === null &&
          (documentStatus === null || documentStatus < 400)
        ) {
          findings.push({
            severity: "FAIL",
            code: "SECURITY_HEADER_MISSING",
            message: `Document response missing required OWASP security header(s): ${securityHeadersSnapshot.missingHeaders.join(", ")}.`
          });
        }
        for (const cf of craftFindings) {
          findings.push(cf);
        }

        const hasFail = findings.some((f) => f.severity === "FAIL");
        const hasWarn = findings.some((f) => f.severity === "WARN");
        const routeStatus: CdpProbeStatus = hasFail ? "FAIL" : hasWarn ? "WARN" : "PASS";

        routeResults.push({
          route,
          url: routeUrl.toString(),
          finalUrl,
          status: routeStatus,
          documentStatus,
          hydrated,
          blankDom,
          horizontalOverflow,
          frameworkErrorOverlay,
          externalRedirectUrl,
          consoleErrors,
          runtimeExceptions,
          failedAssets,
          serverErrors,
          ignoredAuthOrFavicon,
          interactiveSmoke: {
            enabled: interactiveSmoke,
            clickedCount: clickedLabels.length,
            clickedLabels,
            skippedControls,
            popupsClosed
          },
          ...(securityHeadersSnapshot !== undefined
            ? { securityHeaders: securityHeadersSnapshot }
            : {}),
          ...(craftTelemetry !== undefined ? { craftTelemetry } : {}),
          findings,
          durationMs: Date.now() - routeStartMs
        });
      } finally {
        unsubscribe();
      }
    }

    const overallStatus: CdpProbeStatus = routeResults.some((r) => r.status === "FAIL")
      ? "FAIL"
      : routeResults.some((r) => r.status === "WARN")
        ? "WARN"
        : "PASS";

    return {
      status: overallStatus,
      baseUrl: baseUrl.toString(),
      browser: {
        executablePath: resolvedBrowserPath,
        source: browserSource,
        browserName
      },
      routes: routeResults
    };
  } finally {
    try {
      client?.close();
    } catch (closeErr: unknown) {
      void closeErr;
    }

    try {
      if (handle?.kill !== undefined) {
        await handle.kill();
      } else if (handle?.pid !== undefined) {
        await killProcessTree(handle.pid);
      }
    } catch (killErr: unknown) {
      void killErr;
    }

    removeTempDirSafe(tempUserDataDir);
  }
}
