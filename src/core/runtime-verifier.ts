import { spawn } from "node:child_process";
import { existsSync, lstatSync, readdirSync, realpathSync, statSync } from "node:fs";
import net from "node:net";
import path from "node:path";
import { type z } from "zod";
import { discoverExistingBrowser, type BrowserDiscoveryResult, type DiscoverBrowserOptions } from "./browser-discovery.js";
import { sha256CanonicalJson } from "./canonical-json.js";
import {
  assertLoopbackUrl,
  auditSecurityHeaders,
  buildSafeChildEnv,
  CdpProbeError,
  killProcessTree,
  runCdpUiProbe,
  SAFE_CHILD_ENV_KEYS,
  type CdpProbeOptions,
  type CdpRouteProbeResult,
  type CdpSecurityHeadersSnapshot,
  type CdpUiProbeResult
} from "./cdp-ui-probe.js";
import {
  ALLOWLISTED_CHECK_TASKS,
  ALLOWLISTED_SERVER_SCRIPTS,
  ALLOWLISTED_TASKS,
  VerifyRuntimeExecutionInputSchema,
  type AllowlistedCheckTask,
  type AllowlistedTaskName,
  type BrowserStatus,
  type CraftTier,
  type EcosystemKind,
  type ManualChecklistItem,
  type ResolvedRuntimeMode,
  type RouteTelemetry,
  type RuntimeMode,
  type RuntimeVerdict,
  type SecurityHeadersAudit,
  type StartScriptName,
  type TaskRunRecord,
  type VerifyRuntimeExecutionReport,
  type VisualCraftRouteTelemetry,
  type VisualCraftTelemetry
} from "./contracts.js";
import { sanitizeExternalList, sanitizeExternalText, stripFilesystemPaths } from "./sanitize.js";
import { parseConstitutionPolicy } from "./web-craft.js";
import { inspectWorkspace, isWithinRoot, readBoundedTextFile, validateWorkspaceRootInput, type WorkspaceCategory } from "./workspace.js";

export {
  ALLOWLISTED_CHECK_TASKS,
  ALLOWLISTED_SERVER_SCRIPTS,
  ALLOWLISTED_TASKS,
  buildSafeChildEnv,
  killProcessTree,
  SAFE_CHILD_ENV_KEYS,
  type AllowlistedCheckTask,
  type AllowlistedTaskName,
  type BrowserStatus,
  type EcosystemKind,
  type ManualChecklistItem,
  type ResolvedRuntimeMode,
  type RouteTelemetry,
  type RuntimeMode,
  type RuntimeVerdict,
  type StartScriptName,
  type TaskRunRecord
};

const DEFAULT_COMMAND_TIMEOUT_MS = 60_000;
const DEFAULT_BOOT_TIMEOUT_MS = 20_000;
const DEFAULT_REQUEST_TIMEOUT_MS = 5_000;
const DEFAULT_SMOKE_TIMEOUT_MS = 8_000;
const POLL_INTERVAL_MS = 150;
const MAX_LOG_CHARS = 4_000;
const MAX_REDIRECT_HOPS = 5;

export type RuntimeVerifierErrorCode = "INVALID_INPUT" | "INVALID_WORKSPACE" | "DISALLOWED_COMMAND" | "COMMAND_RESOLUTION_FAILED";

export class RuntimeVerifierError extends Error {
  public readonly code: RuntimeVerifierErrorCode;
  public constructor(code: RuntimeVerifierErrorCode, message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "RuntimeVerifierError";
    this.code = code;
  }
}

export interface RuntimeProgressEvent { readonly stage: "validate" | "detect" | "tasks" | "server_boot" | "probe" | "cli_smoke" | "done"; readonly message: string; }
export interface CommandInvocation { readonly command: string; readonly args: readonly string[]; }
export interface CommandExecutionResult { readonly exitCode: number | null; readonly timedOut: boolean; readonly stdout: string; readonly stderr: string; readonly durationMs: number; }
export type CommandRunner = (params: { readonly task: AllowlistedTaskName | "cli_smoke"; readonly command: string; readonly args: readonly string[]; readonly cwd: string; readonly env: Record<string, string>; readonly timeoutMs: number }) => Promise<CommandExecutionResult>;
export interface SpawnedServerHandle {
  readonly pid?: number | undefined;
  readonly onStdout: (listener: (chunk: string) => void) => void;
  readonly onStderr: (listener: (chunk: string) => void) => void;
  readonly onExit: (listener: (code: number | null, signal: string | null) => void) => void;
  readonly kill: () => Promise<void>;
}
export type ServerSpawner = (params: { readonly script: StartScriptName; readonly command: string; readonly args: readonly string[]; readonly cwd: string; readonly env: Record<string, string> }) => SpawnedServerHandle;
export interface FetchResponseLike { readonly status: number; readonly headers: { get(name: string): string | null }; }
export type LoopbackFetchFn = (url: string, init: { readonly method: "GET"; readonly redirect: "manual"; readonly signal: AbortSignal }) => Promise<FetchResponseLike>;

export interface RuntimeVerifierDeps {
  readonly runCommand?: CommandRunner | undefined;
  readonly spawnServer?: ServerSpawner | undefined;
  readonly discoverBrowser?: ((options?: DiscoverBrowserOptions) => BrowserDiscoveryResult) | undefined;
  readonly probeUi?: ((options: CdpProbeOptions) => Promise<CdpUiProbeResult>) | undefined;
  readonly reservePort?: (() => Promise<number>) | undefined;
  readonly fetchFn?: LoopbackFetchFn | undefined;
  readonly platform?: NodeJS.Platform | undefined;
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly execPath?: string | undefined;
  readonly fileExists?: ((filePath: string) => boolean) | undefined;
  readonly timeouts?: { readonly commandMs?: number; readonly bootMs?: number; readonly requestMs?: number; readonly smokeMs?: number } | undefined;
}

type ExactOptionalInput<T> = {
  readonly [K in keyof T]: undefined extends T[K] ? T[K] | undefined : T[K];
};

export type VerifyRuntimeInput = ExactOptionalInput<z.input<typeof VerifyRuntimeExecutionInputSchema>> & {
  readonly onProgress?: ((event: RuntimeProgressEvent) => void) | undefined;
  readonly projectCraftTier?: CraftTier | undefined;
  readonly projectConstitutionMarkdown?: string | undefined;
};

export type RuntimeVerificationResult = VerifyRuntimeExecutionReport;

interface WorkspaceProfile {
  readonly canonicalRoot: string; readonly ecosystem: EcosystemKind; readonly categories: readonly WorkspaceCategory[];
  readonly scripts: Readonly<Record<string, string>>; readonly dependencies: readonly string[];
  readonly nodeBinEntry: string | null; readonly hasJavaMaven: boolean; readonly hasJavaGradle: boolean;
}

const ALLOWLISTED_TASK_SET = new Set<string>(ALLOWLISTED_TASKS);
const WEB_UI_DEPS = new Set(["react", "react-dom", "next", "vite", "vue", "svelte", "astro", "nuxt", "solid-js", "@angular/core"]);
const API_DEPS = new Set(["express", "fastify", "hono", "koa", "@nestjs/core", "@modelcontextprotocol/server"]);
const COMPILE_ONLY_CATEGORIES = new Set<WorkspaceCategory>(["game_engines_mods_ugc", "creative_dcc_plugins", "browser_ide_extensions", "hardware_embedded_iot"]);
const NATIVE_ECOSYSTEM_COMMANDS: Readonly<Record<string, Partial<Record<AllowlistedTaskName, CommandInvocation>>>> = {
  python: { test: { command: "pytest", args: ["-q"] }, "test:unit": { command: "pytest", args: ["-q"] } },
  rust: { build: { command: "cargo", args: ["build"] }, test: { command: "cargo", args: ["test"] }, "test:unit": { command: "cargo", args: ["test"] } },
  go: { build: { command: "go", args: ["build", "./..."] }, test: { command: "go", args: ["test", "./..."] }, "test:unit": { command: "go", args: ["test", "./..."] } },
  dotnet: { build: { command: "dotnet", args: ["build"] }, test: { command: "dotnet", args: ["test"] }, "test:unit": { command: "dotnet", args: ["test"] } }
};

function appendBoundedLog(current: string, chunk: string): string {
  const cleaned = sanitizeExternalText(stripFilesystemPaths(chunk), MAX_LOG_CHARS);
  if (cleaned === "") return current;
  const combined = current === "" ? cleaned : `${current} ${cleaned}`;
  return combined.length <= MAX_LOG_CHARS ? combined : combined.slice(combined.length - MAX_LOG_CHARS);
}

function emitProgressSafe(cb: ((event: RuntimeProgressEvent) => void) | undefined, event: RuntimeProgressEvent): void {
  if (cb === undefined) return;
  try { cb(event); } catch (err: unknown) {
    process.stderr.write(`[runtime-verifier] onProgress error: ${sanitizeExternalText(stripFilesystemPaths(String(err)), 160)}\n`);
  }
}

function resolveNpmCliJs(baseEnv: NodeJS.ProcessEnv, execPath: string, fileExists: (p: string) => boolean): string {
  const envExec = baseEnv.npm_execpath;
  if (typeof envExec === "string" && envExec.trim() !== "" && envExec.toLowerCase().endsWith("npm-cli.js") && fileExists(envExec)) return envExec;
  const execDir = path.dirname(execPath);
  for (const candidate of [path.join(execDir, "node_modules", "npm", "bin", "npm-cli.js"), path.join(execDir, "..", "node_modules", "npm", "bin", "npm-cli.js")]) {
    if (fileExists(candidate)) return candidate;
  }
  throw new RuntimeVerifierError("COMMAND_RESOLUTION_FAILED", "Unable to resolve npm-cli.js for Windows shell-free Node invocation.");
}

/** Resolves an allowlisted ecosystem task into a shell-free command & argument tuple. */
export function resolveAllowlistedCommand(params: {
  readonly ecosystem: EcosystemKind; readonly task: string; readonly platform?: NodeJS.Platform | undefined;
  readonly env?: NodeJS.ProcessEnv | undefined; readonly execPath?: string | undefined;
  readonly fileExists?: ((filePath: string) => boolean) | undefined; readonly hasJavaMaven?: boolean | undefined; readonly hasJavaGradle?: boolean | undefined;
}): CommandInvocation {
  if (!ALLOWLISTED_TASK_SET.has(params.task)) {
    throw new RuntimeVerifierError("DISALLOWED_COMMAND", `Task "${sanitizeExternalText(params.task, 64)}" is not in the execution allowlist.`);
  }
  const task = params.task as AllowlistedTaskName;
  const platform = params.platform ?? process.platform;
  const baseEnv = params.env ?? process.env;
  const execPath = params.execPath ?? process.execPath;
  const fileExists = params.fileExists ?? existsSync;

  if (params.ecosystem === "node") {
    return platform === "win32" ? { command: execPath, args: [resolveNpmCliJs(baseEnv, execPath, fileExists), "run", task] } : { command: "npm", args: ["run", task] };
  }
  if (params.ecosystem === "java" && (task === "build" || task === "test" || task === "test:unit")) {
    if (params.hasJavaMaven === true) return { command: "mvn", args: ["-B", task === "build" ? "compile" : "test"] };
    if (params.hasJavaGradle === true) return { command: "gradle", args: [task === "build" ? "compileJava" : "test"] };
  }
  const mapped = NATIVE_ECOSYSTEM_COMMANDS[params.ecosystem]?.[task];
  if (mapped !== undefined) return mapped;
  throw new RuntimeVerifierError("DISALLOWED_COMMAND", `Task "${task}" is not supported for ecosystem "${params.ecosystem}".`);
}

const defaultRunCommand: CommandRunner = async (params) => {
  const startedAt = Date.now();
  return new Promise<CommandExecutionResult>((resolve) => {
    let settled = false;
    let timedOut = false;
    let stdout = "";
    let stderr = "";
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(params.command, [...params.args], { cwd: params.cwd, env: params.env, shell: false, stdio: ["ignore", "pipe", "pipe"] });
    } catch (err: unknown) {
      resolve({ exitCode: null, timedOut: false, stdout: "", stderr: sanitizeExternalText(stripFilesystemPaths(String(err)), 500), durationMs: Date.now() - startedAt });
      return;
    }
    const timer = setTimeout(() => { timedOut = true; if (child.pid !== undefined) void killProcessTree(child.pid); }, params.timeoutMs);
    const finish = (exitCode: number | null): void => {
      if (!settled) { settled = true; clearTimeout(timer); resolve({ exitCode, timedOut, stdout, stderr, durationMs: Date.now() - startedAt }); }
    };
    child.stdout?.setEncoding("utf8");
    child.stderr?.setEncoding("utf8");
    child.stdout?.on("data", (c: string) => { stdout = appendBoundedLog(stdout, c); });
    child.stderr?.on("data", (c: string) => { stderr = appendBoundedLog(stderr, c); });
    child.once("error", (err: Error) => { stderr = appendBoundedLog(stderr, err.message); finish(null); });
    child.once("close", (code: number | null) => finish(code));
  });
};

const defaultSpawnServer: ServerSpawner = (params) => {
  const stdoutL: Array<(c: string) => void> = [];
  const stderrL: Array<(c: string) => void> = [];
  const exitL: Array<(code: number | null, signal: string | null) => void> = [];
  let exited = false;
  const child = spawn(params.command, [...params.args], { cwd: params.cwd, env: params.env, shell: false, detached: process.platform !== "win32", stdio: ["ignore", "pipe", "pipe"] });
  child.stdout?.setEncoding("utf8");
  child.stderr?.setEncoding("utf8");
  child.stdout?.on("data", (c: string) => stdoutL.forEach((l) => l(c)));
  child.stderr?.on("data", (c: string) => stderrL.forEach((l) => l(c)));
  child.once("error", (err: Error) => { stderrL.forEach((l) => l(err.message)); if (!exited) { exited = true; exitL.forEach((l) => l(null, null)); } });
  child.once("close", (code: number | null, signal: string | null) => { if (!exited) { exited = true; exitL.forEach((l) => l(code, signal)); } });
  return {
    pid: child.pid,
    onStdout: (l) => stdoutL.push(l),
    onStderr: (l) => stderrL.push(l),
    onExit: (l) => exitL.push(l),
    kill: async () => { if (!exited && child.pid !== undefined) await killProcessTree(child.pid); }
  };
};

async function defaultReservePort(): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr !== null ? addr.port : 0;
      srv.close((err) => (err !== undefined && err !== null ? reject(err) : resolve(port)));
    });
  });
}

function resolveContainedFile(canonicalRoot: string, relativePath: string, throwOnEscape: boolean): string | null {
  const candidate = path.resolve(canonicalRoot, relativePath);
  if (!isWithinRoot(canonicalRoot, candidate)) {
    if (throwOnEscape) throw new RuntimeVerifierError("INVALID_WORKSPACE", `Path "${relativePath}" escapes workspace containment.`);
    return null;
  }
  try {
    const real = realpathSync.native(candidate);
    if (!isWithinRoot(canonicalRoot, real)) {
      if (throwOnEscape) throw new RuntimeVerifierError("INVALID_WORKSPACE", `Path "${relativePath}" escapes workspace containment via symlink.`);
      return null;
    }
    return statSync(real).isFile() ? real : null;
  } catch (err: unknown) { void err; return null; }
}

function detectWorkspaceProfile(rawWorkspacePath: string): WorkspaceProfile {
  let canonicalRoot: string;
  let scan: ReturnType<typeof inspectWorkspace>;
  try {
    const validated = validateWorkspaceRootInput(rawWorkspacePath);
    lstatSync(validated);
    canonicalRoot = realpathSync.native(validated);
    if (!statSync(canonicalRoot).isDirectory()) throw new RuntimeVerifierError("INVALID_WORKSPACE", "Workspace path is not a directory.");
    scan = inspectWorkspace(canonicalRoot);
  } catch (err: unknown) {
    if (err instanceof RuntimeVerifierError) throw err;
    throw new RuntimeVerifierError("INVALID_WORKSPACE", err instanceof Error ? err.message : "Invalid workspace path.", err);
  }
  const pkgPath = resolveContainedFile(canonicalRoot, "package.json", true);
  const pkgRaw = pkgPath !== null ? readBoundedTextFile(pkgPath) : null;
  const scripts: Record<string, string> = {};
  const deps: string[] = [];
  let nodeBinEntry: string | null = null;

  if (pkgRaw !== null) {
    try {
      const parsed: unknown = JSON.parse(pkgRaw);
      if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
        const rec = parsed as Record<string, unknown>;
        if (typeof rec.scripts === "object" && rec.scripts !== null) {
          for (const [k, v] of Object.entries(rec.scripts as Record<string, unknown>)) if (typeof v === "string") scripts[k] = v;
        }
        for (const field of ["dependencies", "devDependencies"] as const) {
          const d = rec[field];
          if (typeof d === "object" && d !== null) deps.push(...Object.keys(d as Record<string, unknown>));
        }
        const rawBin = typeof rec.bin === "string" ? rec.bin
          : typeof rec.bin === "object" && rec.bin !== null
            ? Object.values(rec.bin as Record<string, unknown>).find((v): v is string => typeof v === "string")
            : undefined;
        if (rawBin !== undefined) nodeBinEntry = resolveContainedFile(canonicalRoot, rawBin, false);
      }
    } catch (err: unknown) {
      process.stderr.write(`[runtime-verifier] Invalid package.json ignored: ${sanitizeExternalText(stripFilesystemPaths(String(err)), 120)}\n`);
    }
  }

  const hasJavaMaven = existsSync(path.join(canonicalRoot, "pom.xml"));
  const hasJavaGradle = existsSync(path.join(canonicalRoot, "build.gradle")) || existsSync(path.join(canonicalRoot, "build.gradle.kts"));
  let hasDotnet = false;
  try {
    hasDotnet = readdirSync(canonicalRoot, { withFileTypes: true }).some((e) => e.isFile() && (e.name.endsWith(".csproj") || e.name.endsWith(".sln")));
  } catch (err: unknown) { void err; }

  const ecosystem: EcosystemKind = pkgRaw !== null ? "node"
    : existsSync(path.join(canonicalRoot, "Cargo.toml")) ? "rust"
    : existsSync(path.join(canonicalRoot, "go.mod")) ? "go"
    : (existsSync(path.join(canonicalRoot, "pyproject.toml")) || existsSync(path.join(canonicalRoot, "pytest.ini")) || existsSync(path.join(canonicalRoot, "requirements.txt"))) ? "python"
    : (hasJavaMaven || hasJavaGradle) ? "java"
    : hasDotnet ? "dotnet" : "unknown";

  return { canonicalRoot, ecosystem, categories: scan.categories, scripts, dependencies: deps, nodeBinEntry, hasJavaMaven, hasJavaGradle };
}

function resolveExecutionMode(requested: RuntimeMode, profile: WorkspaceProfile, hasServerUrl: boolean): ResolvedRuntimeMode {
  if (requested !== "auto") return requested;
  const depSet = new Set(profile.dependencies.map((d) => d.toLowerCase()));
  const hasWebUi = Array.from(WEB_UI_DEPS).some((d) => depSet.has(d));
  const hasApi = Array.from(API_DEPS).some((d) => depSet.has(d));
  const hasServerScript = ALLOWLISTED_SERVER_SCRIPTS.some((s) => profile.scripts[s] !== undefined);
  if (hasServerUrl) return hasWebUi ? "web-ui" : "api";
  if (profile.categories.some((c) => COMPILE_ONLY_CATEGORIES.has(c)) && !hasWebUi && !hasServerScript) return "compile-only";
  if (hasWebUi) return "web-ui";
  if (profile.nodeBinEntry !== null && !hasServerScript && !hasApi) return "cli";
  return hasApi || hasServerScript ? "api" : "compile-only";
}

function buildManualChecklist(categories: readonly WorkspaceCategory[], ecosystem: EcosystemKind): ManualChecklistItem[] {
  const host = categories.includes("game_engines_mods_ugc") ? "game engine / mod loader"
    : categories.includes("creative_dcc_plugins") ? "creative DCC host application"
    : categories.includes("browser_ide_extensions") ? "browser / IDE extension host"
    : categories.includes("hardware_embedded_iot") ? "target hardware / simulator" : `${ecosystem} host environment`;
  return [
    { id: "load-artifact", title: "Load compiled artifact", step: `Install or sideload the built artifact into the ${host}.` },
    { id: "verify-entrypoint", title: "Verify initialization hook", step: `Confirm the ${host} registers the entrypoint with zero startup exceptions.` },
    { id: "inspect-logs", title: "Inspect host console", step: "Exercise primary user action and verify clean host logs and teardown." }
  ];
}

function extractLoopbackUrlFromOutput(chunk: string): string | null {
  const matches = chunk.match(/https?:\/\/[^\s"'<>`]+/gi);
  if (matches === null) return null;
  for (const raw of matches) {
    try { return assertLoopbackUrl(raw.replace(/[.,;:)\]]+$/, "")).origin; } catch (err: unknown) { void err; }
  }
  return null;
}

async function fetchLoopbackRoute(baseUrl: string, route: string, fetchFn: LoopbackFetchFn, timeoutMs: number): Promise<{
  readonly url: string;
  readonly finalUrl: string;
  readonly httpStatus: number | null;
  readonly externalRedirectUrl: string | null;
  readonly securityHeaders: CdpSecurityHeadersSnapshot | null;
  readonly error: string | null;
  readonly durationMs: number;
}> {
  const startedAt = Date.now();
  const baseParsed = assertLoopbackUrl(baseUrl);
  if (route.includes("\0") || route.startsWith("//") || route.startsWith("/\\") || route.includes("\\")) {
    return { url: baseParsed.origin, finalUrl: baseParsed.origin, httpStatus: null, externalRedirectUrl: null, securityHeaders: null, error: `Blocked unsafe route "${sanitizeExternalText(route, 80)}".`, durationMs: Date.now() - startedAt };
  }
  const startUrlObj = new URL(route.startsWith("/") ? route : `/${route}`, baseParsed);
  if (startUrlObj.origin !== baseParsed.origin) {
    return { url: baseParsed.origin, finalUrl: baseParsed.origin, httpStatus: null, externalRedirectUrl: null, securityHeaders: null, error: `Blocked cross-origin route "${sanitizeExternalText(route, 80)}".`, durationMs: Date.now() - startedAt };
  }
  const startUrl = startUrlObj.toString();
  let currentUrl = startUrl;
  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop += 1) {
    try { assertLoopbackUrl(currentUrl); } catch (err: unknown) {
      return { url: startUrl, finalUrl: currentUrl, httpStatus: null, externalRedirectUrl: currentUrl, securityHeaders: null, error: err instanceof Error ? err.message : "Blocked non-loopback URL.", durationMs: Date.now() - startedAt };
    }
    try {
      const res = await fetchFn(currentUrl, { method: "GET", redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get("location");
        if (loc === null || loc.trim() === "") return { url: startUrl, finalUrl: currentUrl, httpStatus: res.status, externalRedirectUrl: null, securityHeaders: null, error: null, durationMs: Date.now() - startedAt };
        const nextUrl = new URL(loc, currentUrl).toString();
        try { assertLoopbackUrl(nextUrl); } catch (err: unknown) {
          void err;
          return { url: startUrl, finalUrl: currentUrl, httpStatus: res.status, externalRedirectUrl: sanitizeExternalText(nextUrl, 200), securityHeaders: null, error: `Blocked external redirect to ${sanitizeExternalText(nextUrl, 160)}.`, durationMs: Date.now() - startedAt };
        }
        currentUrl = nextUrl;
        continue;
      }
      const securityHeaders = auditSecurityHeaders(
        {
          "x-content-type-options": res.headers.get("x-content-type-options"),
          "referrer-policy": res.headers.get("referrer-policy"),
          "content-security-policy": res.headers.get("content-security-policy"),
          "x-frame-options": res.headers.get("x-frame-options")
        },
        "http"
      );
      return { url: startUrl, finalUrl: currentUrl, httpStatus: res.status, externalRedirectUrl: null, securityHeaders, error: null, durationMs: Date.now() - startedAt };
    } catch (err: unknown) {
      return { url: startUrl, finalUrl: currentUrl, httpStatus: null, externalRedirectUrl: null, securityHeaders: null, error: sanitizeExternalText(stripFilesystemPaths(String(err)), 200), durationMs: Date.now() - startedAt };
    }
  }
  return { url: startUrl, finalUrl: currentUrl, httpStatus: null, externalRedirectUrl: null, securityHeaders: null, error: `Exceeded maximum loopback redirect hops (${MAX_REDIRECT_HOPS}).`, durationMs: Date.now() - startedAt };
}

function collectTasksToRun(profile: WorkspaceProfile, skipBuild: boolean, skipTests: boolean): AllowlistedCheckTask[] {
  const tasks: AllowlistedCheckTask[] = [];
  if (profile.ecosystem === "node") {
    if (!skipBuild) for (const t of ["typecheck", "lint", "build"] as const) if (profile.scripts[t] !== undefined) tasks.push(t);
    if (!skipTests) for (const t of ["test", "test:unit", "test:e2e"] as const) if (profile.scripts[t] !== undefined) tasks.push(t);
  } else if (profile.ecosystem === "rust" || profile.ecosystem === "go" || profile.ecosystem === "dotnet" || (profile.ecosystem === "java" && (profile.hasJavaMaven || profile.hasJavaGradle))) {
    if (!skipBuild) tasks.push("build");
    if (!skipTests) tasks.push("test");
  } else if (profile.ecosystem === "python" && !skipTests) tasks.push("test");
  return tasks;
}

/**
 * Executes deterministic, allowlisted, loopback-contained runtime verification
 * across web-ui, api, cli, and compile-only software workspaces.
 */
export async function verifyRuntimeExecution(input: VerifyRuntimeInput, deps: RuntimeVerifierDeps = {}): Promise<RuntimeVerificationResult> {
  emitProgressSafe(input.onProgress, { stage: "validate", message: "Validating runtime verification input and workspace containment." });
  const { onProgress, projectCraftTier, projectConstitutionMarkdown, ...serializableInput } = input;
  const parsed = VerifyRuntimeExecutionInputSchema.safeParse(serializableInput);
  if (!parsed.success) throw new RuntimeVerifierError("INVALID_INPUT", parsed.error.issues[0]?.message ?? "Invalid runtime verification input.");
  const opts = parsed.data;

  let serverUrlUsed: string | null = null;
  if (opts.serverUrl !== undefined) {
    try { serverUrlUsed = assertLoopbackUrl(opts.serverUrl).origin; } catch (err: unknown) {
      throw new RuntimeVerifierError("INVALID_INPUT", err instanceof Error ? err.message : "Invalid loopback serverUrl.", err);
    }
  }

  const profile = detectWorkspaceProfile(opts.workspacePath);
  emitProgressSafe(onProgress, { stage: "detect", message: `Detected ecosystem "${profile.ecosystem}".` });
  const resolvedMode = resolveExecutionMode(opts.mode, profile, serverUrlUsed !== null);

  let diskConstitution: string | null = null;
  for (const cand of ["CONSTITUTION.md", "constitution.md"]) {
    const resolvedConst = resolveContainedFile(profile.canonicalRoot, cand, false);
    if (resolvedConst !== null) {
      diskConstitution = readBoundedTextFile(resolvedConst);
      if (diskConstitution !== null) {
        break;
      }
    }
  }

  const resolvedPolicy =
    diskConstitution !== null
      ? parseConstitutionPolicy(diskConstitution)
      : projectConstitutionMarkdown !== undefined
        ? parseConstitutionPolicy(projectConstitutionMarkdown)
        : projectCraftTier !== undefined
          ? {
              isWebUi: resolvedMode === "web-ui",
              craftTier: projectCraftTier,
              craftAudit: projectCraftTier === "high-craft",
              securityHeadersAudit: projectCraftTier !== "minimal"
            }
          : {
              isWebUi: false,
              craftTier: "minimal" as CraftTier,
              craftAudit: false,
              securityHeadersAudit: false
            };

  const craftAuditEnabled =
    resolvedMode === "web-ui" && (opts.craftAudit !== undefined ? opts.craftAudit : resolvedPolicy.craftAudit);
  const effectiveCraftTier: CraftTier =
    opts.craftAudit === true
      ? "high-craft"
      : opts.craftAudit === false && resolvedPolicy.craftTier === "high-craft"
        ? "functional"
        : resolvedPolicy.craftTier;
  const securityHeadersEnforced =
    (resolvedMode === "web-ui" || resolvedMode === "api") &&
    (opts.craftAudit === true || resolvedPolicy.securityHeadersAudit);

  const runCommand = deps.runCommand ?? defaultRunCommand;
  const spawnServer = deps.spawnServer ?? defaultSpawnServer;
  const discoverBrowser = deps.discoverBrowser ?? discoverExistingBrowser;
  const probeUi = deps.probeUi ?? runCdpUiProbe;
  const reservePort = deps.reservePort ?? defaultReservePort;
  const fetchFn: LoopbackFetchFn = deps.fetchFn ?? ((url, init) => fetch(url, init));
  const platform = deps.platform ?? process.platform;
  const baseEnv = deps.env ?? process.env;
  const execPath = deps.execPath ?? process.execPath;
  const fileExists = deps.fileExists ?? existsSync;
  const commandTimeoutMs = deps.timeouts?.commandMs ?? DEFAULT_COMMAND_TIMEOUT_MS;
  const bootTimeoutMs = deps.timeouts?.bootMs ?? DEFAULT_BOOT_TIMEOUT_MS;
  const requestTimeoutMs = deps.timeouts?.requestMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const smokeTimeoutMs = deps.timeouts?.smokeMs ?? DEFAULT_SMOKE_TIMEOUT_MS;

  const tasksToRun = collectTasksToRun(profile, opts.skipBuild, opts.skipTests);
  const taskRecords: TaskRunRecord[] = [];
  const blockingFailures: string[] = [];
  const warnings: string[] = [];
  const fixDirectives: string[] = [];
  const taskEnv = buildSafeChildEnv(baseEnv, { CI: "true" });

  emitProgressSafe(onProgress, { stage: "tasks", message: `Running ${tasksToRun.length} allowlisted build/test task(s).` });
  for (const task of tasksToRun) {
    const inv = resolveAllowlistedCommand({ ecosystem: profile.ecosystem, task, platform, env: baseEnv, execPath, fileExists, hasJavaMaven: profile.hasJavaMaven, hasJavaGradle: profile.hasJavaGradle });
    const res = await runCommand({ task, command: inv.command, args: inv.args, cwd: profile.canonicalRoot, env: taskEnv, timeoutMs: commandTimeoutMs });
    const logTail = appendBoundedLog(res.stdout, res.stderr);
    const passed = !res.timedOut && res.exitCode === 0;
    taskRecords.push({ task, status: passed ? "PASS" : "FAIL", exitCode: res.exitCode, timedOut: res.timedOut, durationMs: res.durationMs, logTail });
    if (!passed) {
      blockingFailures.push(res.timedOut ? `Allowlisted task "${task}" timed out after ${commandTimeoutMs}ms.` : `Allowlisted task "${task}" failed with exit code ${String(res.exitCode)}.`);
      fixDirectives.push(`Fix errors reported by "${task}"${logTail !== "" ? `: ${logTail}` : "."}`);
      break;
    }
  }

  let browserStatus: BrowserStatus = "skipped";
  let browserUsed: RuntimeVerificationResult["browserUsed"] = null;
  const routeTelemetry: RouteTelemetry[] = [];
  let visualCraftTelemetry: VisualCraftTelemetry | null = null;
  let securityHeadersAudit: SecurityHeadersAudit | null = null;
  const manualChecklist: ManualChecklistItem[] = resolvedMode === "compile-only" ? buildManualChecklist(profile.categories, profile.ecosystem) : [];

  if (blockingFailures.length === 0 && (resolvedMode === "web-ui" || resolvedMode === "api")) {
    let serverHandle: SpawnedServerHandle | null = null;
    let serverLogTail = "";
    try {
      if (serverUrlUsed === null) {
        const scriptName = opts.startScript !== undefined
          ? (profile.scripts[opts.startScript] !== undefined ? opts.startScript : null)
          : ALLOWLISTED_SERVER_SCRIPTS.find((s) => profile.scripts[s] !== undefined) ?? null;
        if (scriptName === null || profile.ecosystem !== "node") {
          blockingFailures.push(opts.startScript !== undefined ? `Requested startScript "${opts.startScript}" is missing or unsupported.` : "No allowlisted server script (preview, start, dev) found and no serverUrl provided.");
          fixDirectives.push("Add an allowlisted preview/start/dev script or supply a loopback serverUrl.");
        } else {
          emitProgressSafe(onProgress, { stage: "server_boot", message: `Booting local server via "${scriptName}" on loopback.` });
          const port = await reservePort();
          let activeBaseUrl = `http://127.0.0.1:${port}`;
          const inv = resolveAllowlistedCommand({ ecosystem: profile.ecosystem, task: scriptName, platform, env: baseEnv, execPath, fileExists });
          let exitedEarly = false;
          let exitCodeSeen: number | null = null;
          serverHandle = spawnServer({ script: scriptName, command: inv.command, args: inv.args, cwd: profile.canonicalRoot, env: buildSafeChildEnv(baseEnv, { PORT: String(port), HOST: "127.0.0.1" }) });
          const onOut = (chunk: string): void => {
            serverLogTail = appendBoundedLog(serverLogTail, chunk);
            const detected = extractLoopbackUrlFromOutput(chunk);
            if (detected !== null) activeBaseUrl = detected;
          };
          serverHandle.onStdout(onOut);
          serverHandle.onStderr(onOut);
          serverHandle.onExit((code) => { exitedEarly = true; exitCodeSeen = code; });

          const deadline = Date.now() + bootTimeoutMs;
          let ready = false;
          while (Date.now() < deadline) {
            if (exitedEarly) {
              blockingFailures.push(`Local server exited early (code ${String(exitCodeSeen)}) before becoming ready.`);
              fixDirectives.push(`Fix server startup error${serverLogTail !== "" ? `: ${serverLogTail}` : "."}`);
              break;
            }
            const health = await fetchLoopbackRoute(activeBaseUrl, opts.healthPath, fetchFn, Math.min(requestTimeoutMs, 2_000));
            if (health.externalRedirectUrl !== null) {
              blockingFailures.push(`Server health check triggered blocked external redirect to ${health.externalRedirectUrl}.`);
              fixDirectives.push("Keep local server health redirects strictly on loopback.");
              break;
            }
            if (health.httpStatus !== null && health.httpStatus < 500) { ready = true; serverUrlUsed = activeBaseUrl; break; }
            await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
          }
          if (!ready && blockingFailures.length === 0) {
            blockingFailures.push(`Local server did not become ready at ${activeBaseUrl} within ${bootTimeoutMs}ms.`);
            fixDirectives.push(`Check server port binding and startup logs${serverLogTail !== "" ? `: ${serverLogTail}` : "."}`);
          }
        }
      }

      if (blockingFailures.length === 0 && serverUrlUsed !== null) {
        emitProgressSafe(onProgress, { stage: "probe", message: `Probing ${opts.routes.length} route(s) at ${serverUrlUsed}.` });
        const httpResults = new Map<string, Awaited<ReturnType<typeof fetchLoopbackRoute>>>();
        for (const route of opts.routes) {
          const res = await fetchLoopbackRoute(serverUrlUsed, route, fetchFn, requestTimeoutMs);
          httpResults.set(route, res);
          if (res.externalRedirectUrl !== null) {
            blockingFailures.push(`Route "${route}" triggered blocked external redirect to ${res.externalRedirectUrl}.`);
            fixDirectives.push(`Remove external redirect on route "${route}".`);
          } else if (res.error !== null || res.httpStatus === null || res.httpStatus >= 400) {
            blockingFailures.push(`HTTP probe failed for "${route}" (status=${String(res.httpStatus)}, error=${res.error ?? "none"}).`);
            fixDirectives.push(`Ensure route "${route}" returns HTTP 2xx/3xx.`);
          }
        }

        let cdpByRoute = new Map<string, CdpRouteProbeResult>();
        if (resolvedMode === "web-ui") {
          const safeCdpRoutes = opts.routes.filter((r) => {
            const h = httpResults.get(r);
            return h !== undefined && h.externalRedirectUrl === null && h.error === null;
          });
          if (safeCdpRoutes.length > 0) {
            const discovery = discoverBrowser({ env: baseEnv, platform });
            if (!discovery.found) {
              browserStatus = "not_found";
              warnings.push(`${discovery.reason} (searched ${discovery.searchedLocationsCount} locations); HTTP probes still executed.`);
              fixDirectives.push("Install Chrome/Edge/Chromium locally or set CHROME_PATH to enable headless CDP UI verification.");
            } else {
              browserStatus = "found";
              browserUsed = { executablePath: discovery.executablePath, source: discovery.source, browserName: discovery.browserName };
              try {
                const cdpRes = await probeUi({
                  url: serverUrlUsed,
                  routes: safeCdpRoutes,
                  interactiveSmoke: opts.interactiveSmoke,
                  ...(craftAuditEnabled ? { craftAudit: true } : {}),
                  ...(securityHeadersEnforced ? { securityHeaderAudit: true } : {}),
                  env: baseEnv,
                  discoverBrowser: () => discovery
                });
                browserUsed = cdpRes.browser;
                cdpByRoute = new Map(cdpRes.routes.map((r) => [r.route, r]));
                for (const r of cdpRes.routes) {
                  for (const f of r.findings) {
                    if (f.severity === "FAIL") { blockingFailures.push(`[${r.route}] ${f.code}: ${f.message}`); fixDirectives.push(`Resolve ${f.code} on "${r.route}": ${f.message}`); }
                    else warnings.push(`[${r.route}] ${f.code}: ${f.message}`);
                  }
                }
                if (cdpRes.status === "FAIL" && !cdpRes.routes.some((r) => r.findings.some((f) => f.severity === "FAIL"))) {
                  blockingFailures.push("CDP UI probe reported FAIL.");
                  fixDirectives.push("Inspect route UI telemetry and fix reported failures.");
                }
              } catch (err: unknown) {
                const msg = sanitizeExternalText(stripFilesystemPaths(err instanceof CdpProbeError ? err.message : String(err)), 200);
                blockingFailures.push(`CDP UI probe failed: ${msg}`);
                fixDirectives.push(`Investigate headless CDP probe error: ${msg}`);
              }
            }
          }
        }

        const secHeaderRoutes: SecurityHeadersAudit["routes"][number][] = [];
        const craftRoutes: VisualCraftRouteTelemetry[] = [];

        for (const route of opts.routes) {
          const h = httpResults.get(route);
          const c = cdpByRoute.get(route);
          routeTelemetry.push({
            route, url: h?.url ?? new URL(route.startsWith("/") ? route : `/${route}`, serverUrlUsed).toString(), finalUrl: c?.finalUrl ?? h?.finalUrl ?? "",
            httpStatus: h?.httpStatus ?? c?.documentStatus ?? null, externalRedirectUrl: c?.externalRedirectUrl ?? h?.externalRedirectUrl ?? null,
            cdpStatus: c?.status ?? "SKIPPED", hydrated: c?.hydrated ?? null, blankDom: c?.blankDom ?? null, horizontalOverflow: c?.horizontalOverflow ?? null,
            frameworkErrorOverlay: c?.frameworkErrorOverlay ?? null, consoleErrors: [...(c?.consoleErrors ?? [])], runtimeExceptions: [...(c?.runtimeExceptions ?? [])],
            failedAssetsCount: c?.failedAssets.length ?? 0, serverErrorsCount: c?.serverErrors.length ?? 0,
            clickedControlsCount: c?.interactiveSmoke.clickedCount ?? 0, durationMs: (h?.durationMs ?? 0) + (c?.durationMs ?? 0)
          });

          const cdpSec = c?.securityHeaders;
          const httpSec = h?.securityHeaders ?? null;
          const hasCdpHeaders = cdpSec !== undefined && cdpSec.headerSource === "cdp";
          const mergedHeaderAudit = auditSecurityHeaders(
            {
              "x-content-type-options": (hasCdpHeaders ? cdpSec.xContentTypeOptions : null) ?? httpSec?.xContentTypeOptions,
              "referrer-policy": (hasCdpHeaders ? cdpSec.referrerPolicy : null) ?? httpSec?.referrerPolicy,
              "content-security-policy": (hasCdpHeaders ? cdpSec.contentSecurityPolicy : null) ?? httpSec?.contentSecurityPolicy,
              "x-frame-options": (hasCdpHeaders ? cdpSec.xFrameOptions : null) ?? httpSec?.xFrameOptions
            },
            hasCdpHeaders ? "cdp" : httpSec !== null ? "http" : "none"
          );
          const secPassed = !securityHeadersEnforced || mergedHeaderAudit.missingHeaders.length === 0;
          secHeaderRoutes.push({
            route,
            xContentTypeOptions: mergedHeaderAudit.xContentTypeOptions,
            referrerPolicy: mergedHeaderAudit.referrerPolicy,
            contentSecurityPolicy: mergedHeaderAudit.contentSecurityPolicy,
            xFrameOptions: mergedHeaderAudit.xFrameOptions,
            hasFrameProtection: mergedHeaderAudit.hasFrameProtection,
            missingHeaders: [...mergedHeaderAudit.missingHeaders],
            passed: secPassed
          });

          if (
            securityHeadersEnforced &&
            mergedHeaderAudit.missingHeaders.length > 0 &&
            (c === undefined || !c.findings.some((f) => f.code === "SECURITY_HEADER_MISSING"))
          ) {
            const msg = `Document response missing required OWASP security header(s): ${mergedHeaderAudit.missingHeaders.join(", ")}.`;
            blockingFailures.push(`[${route}] SECURITY_HEADER_MISSING: ${msg}`);
            fixDirectives.push(`Resolve SECURITY_HEADER_MISSING on "${route}": ${msg}`);
          }

          if (c?.craftTelemetry !== undefined) {
            craftRoutes.push({
              route,
              fontsStatus: c.craftTelemetry.fontsStatus,
              fontsLoaded: c.craftTelemetry.fontsLoaded,
              h1FontSizePx: c.craftTelemetry.h1FontSizePx,
              bodyFontSizePx: c.craftTelemetry.bodyFontSizePx,
              headingScaleRatio: c.craftTelemetry.headingScaleRatio,
              typographyHierarchyPassed: c.craftTelemetry.typographyHierarchyPassed,
              scrollHeight: c.craftTelemetry.scrollHeight,
              innerHeight: c.craftTelemetry.innerHeight,
              sufficientScrollDepth: c.craftTelemetry.sufficientScrollDepth,
              totalScrollDeltaElements: c.craftTelemetry.totalScrollDeltaElements,
              hasScrollProgression: c.craftTelemetry.hasScrollProgression,
              reducedMotionStuckCount: c.craftTelemetry.reducedMotionStuckCount,
              reducedMotionPassed: c.craftTelemetry.reducedMotionPassed,
              visibleImgCount: c.craftTelemetry.visibleImgCount,
              brokenImgCount: c.craftTelemetry.brokenImgCount,
              mediaPassed: c.craftTelemetry.mediaPassed
            });
          }
        }

        securityHeadersAudit = {
          enforced: securityHeadersEnforced,
          passed: !securityHeadersEnforced || secHeaderRoutes.every((r) => r.passed),
          routes: secHeaderRoutes
        };

        if (resolvedMode === "web-ui") {
          const craftPassed = !craftAuditEnabled
            ? true
            : craftRoutes.length > 0 &&
              craftRoutes.every(
                (r) =>
                  r.fontsLoaded &&
                  r.typographyHierarchyPassed &&
                  r.sufficientScrollDepth &&
                  r.hasScrollProgression &&
                  r.reducedMotionPassed &&
                  r.mediaPassed
              );
          visualCraftTelemetry = {
            enabled: craftAuditEnabled,
            craftTier: effectiveCraftTier,
            passed: craftPassed,
            routes: craftRoutes
          };
        }
      }
    } finally {
      if (serverHandle !== null) {
        try { await serverHandle.kill(); } catch (killErr: unknown) {
          process.stderr.write(`[runtime-verifier] Server cleanup warning: ${sanitizeExternalText(stripFilesystemPaths(String(killErr)), 160)}\n`);
        }
      }
    }
  } else if (blockingFailures.length === 0 && resolvedMode === "cli") {
    emitProgressSafe(onProgress, { stage: "cli_smoke", message: "Running safe CLI --help/--version smoke check." });
    if (profile.ecosystem === "node" && profile.nodeBinEntry === null) warnings.push("No CLI bin entrypoint found in package.json for --help/--version smoke.");
    else {
      const target = profile.ecosystem === "node" && profile.nodeBinEntry !== null ? { command: execPath, args: [profile.nodeBinEntry] }
        : profile.ecosystem === "rust" ? { command: "cargo", args: ["run", "--quiet", "--"] }
        : profile.ecosystem === "go" ? { command: "go", args: ["run", "."] } : null;
      if (target === null) warnings.push(`CLI smoke execution not configured for ecosystem "${profile.ecosystem}".`);
      else {
        let smokeRes = await runCommand({ task: "cli_smoke", command: target.command, args: [...target.args, "--help"], cwd: profile.canonicalRoot, env: taskEnv, timeoutMs: smokeTimeoutMs });
        if (smokeRes.timedOut || smokeRes.exitCode !== 0) {
          const verRes = await runCommand({ task: "cli_smoke", command: target.command, args: [...target.args, "--version"], cwd: profile.canonicalRoot, env: taskEnv, timeoutMs: smokeTimeoutMs });
          if (!verRes.timedOut && verRes.exitCode === 0) smokeRes = verRes;
        }
        const logTail = appendBoundedLog(smokeRes.stdout, smokeRes.stderr);
        const passed = !smokeRes.timedOut && smokeRes.exitCode === 0;
        taskRecords.push({ task: "cli_smoke", status: passed ? "PASS" : "FAIL", exitCode: smokeRes.exitCode, timedOut: smokeRes.timedOut, durationMs: smokeRes.durationMs, logTail });
        if (!passed) {
          blockingFailures.push(`CLI smoke (--help/--version) failed with exit code ${String(smokeRes.exitCode)}.`);
          fixDirectives.push(`Ensure CLI handles --help or --version cleanly${logTail !== "" ? `: ${logTail}` : "."}`);
        }
      }
    }
  } else if (blockingFailures.length === 0 && resolvedMode === "compile-only" && taskRecords.length === 0 && !opts.skipBuild) {
    warnings.push("No allowlisted build or test tasks detected; manual host-app checklist provided.");
  }

  let verdict: RuntimeVerdict = blockingFailures.length > 0 ? "FAIL" : warnings.length > 0 ? "WARN" : "PASS";
  if (opts.strict && verdict === "WARN") { verdict = "FAIL"; blockingFailures.push("Strict mode promoted warning(s) to failure."); }
  const readyToDeclareDone = verdict !== "FAIL";
  const cleanFailures = sanitizeExternalList(blockingFailures, 20, 300);
  const cleanWarnings = sanitizeExternalList(warnings, 20, 300);
  const cleanDirectives = sanitizeExternalList(fixDirectives, 20, 300);

  const runtimeCheckHash = sha256CanonicalJson({
    projectHandle: opts.projectHandle ?? null, ecosystem: profile.ecosystem, requestedMode: opts.mode, resolvedMode,
    verdict, readyToDeclareDone, browserStatus,
    tasks: taskRecords.map((t) => ({ task: t.task, status: t.status, exitCode: t.exitCode, timedOut: t.timedOut })),
    routes: routeTelemetry.map((r) => ({
      route: r.route, httpStatus: r.httpStatus, externalRedirectUrl: r.externalRedirectUrl, cdpStatus: r.cdpStatus,
      hydrated: r.hydrated, blankDom: r.blankDom, horizontalOverflow: r.horizontalOverflow,
      frameworkErrorOverlay: r.frameworkErrorOverlay, failedAssetsCount: r.failedAssetsCount, serverErrorsCount: r.serverErrorsCount
    })),
    visualCraftTelemetry: visualCraftTelemetry === null ? null : {
      enabled: visualCraftTelemetry.enabled,
      craftTier: visualCraftTelemetry.craftTier,
      passed: visualCraftTelemetry.passed
    },
    securityHeadersAudit: securityHeadersAudit === null ? null : {
      enforced: securityHeadersAudit.enforced,
      passed: securityHeadersAudit.passed,
      routes: securityHeadersAudit.routes.map((r) => ({ route: r.route, missingHeaders: r.missingHeaders, passed: r.passed }))
    },
    manualChecklist: manualChecklist.map((m) => m.id), blockingFailures: cleanFailures, warnings: cleanWarnings
  });

  emitProgressSafe(onProgress, { stage: "done", message: `Runtime verification finished with verdict ${verdict}.` });
  return {
    projectHandle: opts.projectHandle ?? null, ecosystem: profile.ecosystem, requestedMode: opts.mode, resolvedMode,
    verdict, readyToDeclareDone, browserStatus, browserUsed, serverUrlUsed,
    tasks: taskRecords, routes: routeTelemetry, visualCraftTelemetry, securityHeadersAudit, manualChecklist,
    blockingFailures: cleanFailures, warnings: cleanWarnings, fixDirectives: cleanDirectives, runtimeCheckHash
  };
}
