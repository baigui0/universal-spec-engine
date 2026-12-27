import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
  realpathSync,
  statSync
} from "node:fs";
import path from "node:path";
import { z } from "zod";
import { sha256CanonicalJson } from "./canonical-json.js";
import {
  DecodeDomainSchema,
  ProjectTrackSchema,
  SHA256_HEX_REGEX,
  StackCandidateSchema,
  type DecodeDomain,
  type ProjectTrack,
  type StackCandidate
} from "./contracts.js";
import { sanitizeExternalText, stripFilesystemPaths } from "./sanitize.js";

export const MAX_WORKSPACE_DEPTH = 3;
export const MAX_WORKSPACE_ENTRIES = 250;
export const MAX_DETECTED_MANIFESTS = 50;
export const MAX_STACK_CANDIDATES = 30;
const MAX_MANIFEST_READ_BYTES = 64 * 1024;

const IGNORED_DIRECTORY_NAMES = new Set([
  "node_modules",
  ".git",
  "dist",
  "target",
  "__pycache__",
  ".venv"
]);

const WINDOWS_DEVICE_NAMESPACE_RE = /^(?:\\\\|\\\/|\/\/)[.?](?:\\|\/)/;
const UNC_NETWORK_PATH_RE = /^(?:\\\\|\/\/)/;
const WINDOWS_DRIVE_PREFIX_RE = /^[A-Za-z]:$/;
const WINDOWS_RESERVED_DEVICE_NAME_RE =
  /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9\u00B9\u00B2\u00B3])$/iu;

export const WorkspaceCategorySchema = z.enum([
  "standalone_apps",
  "game_engines_mods_ugc",
  "creative_dcc_plugins",
  "browser_ide_extensions",
  "bots_automation",
  "ai_agents_ml",
  "cloud_infra_libraries",
  "hardware_embedded_iot"
]);
export type WorkspaceCategory = z.infer<typeof WorkspaceCategorySchema>;

export const DetectedManifestSchema = z.strictObject({
  relativePath: z.string().trim().min(1).max(200),
  kind: z.string().trim().min(1).max(64),
  category: WorkspaceCategorySchema,
  ecosystem: z.string().trim().min(1).max(48)
});
export type DetectedManifest = z.infer<typeof DetectedManifestSchema>;

export const WorkspaceScanSchema = z.strictObject({
  workspaceHash: z.string().regex(SHA256_HEX_REGEX),
  domain: DecodeDomainSchema,
  hostEnvironment: z.string().trim().min(1).max(80),
  categories: z.array(WorkspaceCategorySchema),
  detectedManifests: z.array(DetectedManifestSchema).max(MAX_DETECTED_MANIFESTS),
  stackCandidates: z.array(StackCandidateSchema).max(MAX_STACK_CANDIDATES),
  inspectedEntryCount: z.number().int().nonnegative(),
  truncated: z.boolean()
});
export type WorkspaceScanResult = z.infer<typeof WorkspaceScanSchema>;

export const TrackRecommendationSchema = z.strictObject({
  track: ProjectTrackSchema,
  rationale: z.string().trim().min(1).max(240)
});
export type TrackRecommendation = z.infer<typeof TrackRecommendationSchema>;

export type WorkspaceErrorCode =
  | "INVALID_WORKSPACE_PATH"
  | "NOT_FOUND"
  | "NOT_A_DIRECTORY"
  | "SYMLINK_ESCAPED"
  | "READ_FAILED";

export class WorkspaceError extends Error {
  public readonly code: WorkspaceErrorCode;

  public constructor(code: WorkspaceErrorCode, message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "WorkspaceError";
    this.code = code;
  }
}

function compareUtf16(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function normalizePathForComparison(p: string): string {
  return process.platform === "win32" ? p.toLowerCase() : p;
}

export function isWithinRoot(canonicalRoot: string, targetPath: string): boolean {
  const normRoot = normalizePathForComparison(canonicalRoot);
  const normTarget = normalizePathForComparison(targetPath);
  const rel = path.relative(normRoot, normTarget);
  return rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

export function validateWorkspaceRootInput(rawPath: string): string {
  if (typeof rawPath !== "string" || rawPath.includes("\0")) {
    throw new WorkspaceError(
      "INVALID_WORKSPACE_PATH",
      "Workspace root path must be a valid non-empty string without null bytes."
    );
  }

  const trimmed = rawPath.trim();
  if (trimmed.length === 0) {
    throw new WorkspaceError(
      "INVALID_WORKSPACE_PATH",
      "Workspace root path must not be empty or whitespace-only."
    );
  }

  if (WINDOWS_DEVICE_NAMESPACE_RE.test(trimmed)) {
    throw new WorkspaceError(
      "INVALID_WORKSPACE_PATH",
      "Workspace root path must not use a Windows device namespace prefix."
    );
  }

  if (UNC_NETWORK_PATH_RE.test(trimmed)) {
    throw new WorkspaceError(
      "INVALID_WORKSPACE_PATH",
      "Workspace root path must not be a UNC or network share path."
    );
  }

  if (!path.isAbsolute(trimmed)) {
    throw new WorkspaceError(
      "INVALID_WORKSPACE_PATH",
      "Workspace root path must be an absolute path."
    );
  }

  const segments = trimmed.split(/[\\/]+/);
  for (let i = 0; i < segments.length; i += 1) {
    const segment = segments[i];
    if (segment === undefined || segment === "" || segment === "." || segment === "..") {
      continue;
    }
    if (segment.includes(":") && !(i === 0 && WINDOWS_DRIVE_PREFIX_RE.test(segment))) {
      throw new WorkspaceError(
        "INVALID_WORKSPACE_PATH",
        "Workspace root path must not contain NTFS Alternate Data Streams or invalid colon segments."
      );
    }
    if (segment.endsWith(" ") || segment.endsWith(".")) {
      throw new WorkspaceError(
        "INVALID_WORKSPACE_PATH",
        "Workspace root path contains an unsafe trailing space or dot segment."
      );
    }
    const dotIdx = segment.indexOf(".");
    const baseName = dotIdx >= 0 ? segment.slice(0, dotIdx) : segment;
    if (WINDOWS_RESERVED_DEVICE_NAME_RE.test(baseName)) {
      throw new WorkspaceError(
        "INVALID_WORKSPACE_PATH",
        "Workspace root path contains a Windows reserved device name."
      );
    }
  }

  return trimmed;
}

export function readBoundedTextFile(filePath: string): string | null {
  const openFlags =
    constants.O_RDONLY |
    (typeof constants.O_NONBLOCK === "number" ? constants.O_NONBLOCK : 0) |
    (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);

  let fd: number | undefined;
  try {
    fd = openSync(filePath, openFlags);
    if (!fstatSync(fd).isFile()) {
      return null;
    }
    const buf = Buffer.allocUnsafe(MAX_MANIFEST_READ_BYTES);
    const bytesRead = readSync(fd, buf, 0, MAX_MANIFEST_READ_BYTES, 0);
    return buf.subarray(0, bytesRead).toString("utf8");
  } catch (err: unknown) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? String((err as { readonly code?: unknown }).code)
        : "";
    if (
      code === "ELOOP" ||
      code === "ENXIO" ||
      code === "EAGAIN" ||
      code === "EACCES" ||
      code === "ENOENT"
    ) {
      return null;
    }
    process.stderr.write(
      `[workspace] Unable to read manifest file: ${stripFilesystemPaths(String(err))}\n`
    );
    return null;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch (closeErr: unknown) {
        process.stderr.write(
          `[workspace] Unable to close manifest file descriptor: ${stripFilesystemPaths(String(closeErr))}\n`
        );
      }
    }
  }
}

function safeJsonParse(raw: string | null): Record<string, unknown> | null {
  if (raw === null) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch (err: unknown) {
    process.stderr.write(
      `[workspace] Skipping malformed JSON manifest: ${stripFilesystemPaths(String(err))}\n`
    );
    return null;
  }
}

function sanitizeLabel(value: string, maxLength: number): string {
  return sanitizeExternalText(stripFilesystemPaths(value), maxLength);
}

function addCandidate(
  candidates: StackCandidate[],
  seenKeys: Set<string>,
  ecosystem: string,
  name: string,
  version?: string
): void {
  if (candidates.length >= MAX_STACK_CANDIDATES) {
    return;
  }
  const cleanEco = sanitizeLabel(ecosystem, 32).toLowerCase();
  const cleanName = sanitizeLabel(name, 80);
  if (cleanEco.length === 0 || cleanName.length === 0) {
    return;
  }
  const cleanVersion =
    version !== undefined ? sanitizeLabel(version.replace(/^[\^~>=<\s]+/, ""), 32) : undefined;
  const key = `${cleanEco}:${cleanName}`;
  if (seenKeys.has(key)) {
    return;
  }
  seenKeys.add(key);
  candidates.push(
    cleanVersion !== undefined && cleanVersion.length > 0
      ? { ecosystem: cleanEco, name: cleanName, version: cleanVersion }
      : { ecosystem: cleanEco, name: cleanName }
  );
}

function extractNpmCandidates(
  pkg: Record<string, unknown>,
  candidates: StackCandidate[],
  seenKeys: Set<string>
): void {
  for (const field of ["dependencies", "devDependencies", "peerDependencies"] as const) {
    const deps = pkg[field];
    if (typeof deps !== "object" || deps === null || Array.isArray(deps)) {
      continue;
    }
    const entries = Object.entries(deps as Record<string, unknown>).sort(([a], [b]) =>
      compareUtf16(a, b)
    );
    for (const [depName, depVersion] of entries) {
      if (candidates.length >= MAX_STACK_CANDIDATES) {
        return;
      }
      addCandidate(
        candidates,
        seenKeys,
        "npm",
        depName,
        typeof depVersion === "string" ? depVersion : undefined
      );
    }
  }
}

function extractRequirementsCandidates(
  raw: string,
  candidates: StackCandidate[],
  seenKeys: Set<string>
): void {
  const lines = raw.split(/\r?\n/);
  for (const line of lines) {
    if (candidates.length >= MAX_STACK_CANDIDATES) {
      return;
    }
    const trimmed = line.split("#")[0]?.trim() ?? "";
    if (trimmed.length === 0 || trimmed.startsWith("-")) {
      continue;
    }
    const match = /^([A-Za-z0-9_.-]+)\s*(?:==|>=|<=|~=|>|<)?\s*([A-Za-z0-9_.-]+)?/.exec(trimmed);
    if (match?.[1] !== undefined) {
      addCandidate(candidates, seenKeys, "pypi", match[1], match[2]);
    }
  }
}

interface ClassificationState {
  readonly manifests: DetectedManifest[];
  readonly candidates: StackCandidate[];
  readonly candidateKeys: Set<string>;
  readonly categorySet: Set<WorkspaceCategory>;
  inferredDomain: DecodeDomain | null;
  inferredHost: string | null;
}

function setDomainIfUnset(
  state: ClassificationState,
  domain: DecodeDomain,
  host: string
): void {
  if (state.inferredDomain === null) {
    state.inferredDomain = domain;
  }
  if (state.inferredHost === null) {
    state.inferredHost = host;
  }
}

function recordManifest(
  state: ClassificationState,
  relPath: string,
  kind: string,
  category: WorkspaceCategory,
  ecosystem: string
): void {
  state.categorySet.add(category);
  if (state.manifests.length < MAX_DETECTED_MANIFESTS) {
    state.manifests.push({
      relativePath: sanitizeLabel(relPath, 200),
      kind: sanitizeLabel(kind, 64),
      category,
      ecosystem: sanitizeLabel(ecosystem, 48)
    });
  }
}

function inspectManifestFile(
  fileName: string,
  relPath: string,
  fullPath: string,
  state: ClassificationState
): void {
  const lowerName = fileName.toLowerCase();

  if (fileName === "package.json") {
    const pkg = safeJsonParse(readBoundedTextFile(fullPath));
    if (pkg !== null) {
      extractNpmCandidates(pkg, state.candidates, state.candidateKeys);
      const engines =
        typeof pkg["engines"] === "object" && pkg["engines"] !== null
          ? (pkg["engines"] as Record<string, unknown>)
          : null;
      const deps =
        typeof pkg["dependencies"] === "object" && pkg["dependencies"] !== null
          ? (pkg["dependencies"] as Record<string, unknown>)
          : {};
      const devDeps =
        typeof pkg["devDependencies"] === "object" && pkg["devDependencies"] !== null
          ? (pkg["devDependencies"] as Record<string, unknown>)
          : {};
      const allDepKeys = [...Object.keys(deps), ...Object.keys(devDeps)];

      if (engines !== null && typeof engines["vscode"] === "string") {
        recordManifest(state, relPath, "vscode-extension", "browser_ide_extensions", "npm");
        setDomainIfUnset(state, "other", "vscode-extension");
        return;
      }
      if (allDepKeys.some((k) => k === "remotion" || k.startsWith("@remotion/"))) {
        recordManifest(state, relPath, "remotion-project", "creative_dcc_plugins", "npm");
        setDomainIfUnset(state, "web_app", "remotion-video");
        return;
      }
      if (
        typeof pkg["uxp"] === "object" ||
        allDepKeys.some((k) => k.includes("uxp"))
      ) {
        recordManifest(state, relPath, "adobe-uxp-plugin", "creative_dcc_plugins", "npm");
        setDomainIfUnset(state, "other", "adobe-uxp-plugin");
        return;
      }
      if (allDepKeys.some((k) => k.startsWith("@modelcontextprotocol/"))) {
        recordManifest(state, relPath, "mcp-node-package", "ai_agents_ml", "npm");
        setDomainIfUnset(state, "ai_agent", "mcp-server");
        return;
      }

      recordManifest(state, relPath, "npm-package", "standalone_apps", "npm");
      if (pkg["bin"] !== undefined) {
        setDomainIfUnset(state, "cli_tool", "node-cli");
      } else if (
        allDepKeys.some((k) =>
          ["react", "next", "vite", "vue", "svelte", "astro"].includes(k)
        )
      ) {
        setDomainIfUnset(state, "web_app", "node-web");
      } else {
        setDomainIfUnset(state, "library", "node-js");
      }
      return;
    }

    recordManifest(state, relPath, "npm-package", "standalone_apps", "npm");
    setDomainIfUnset(state, "library", "node-js");
    return;
  }

  if (fileName === "manifest.json") {
    const json = safeJsonParse(readBoundedTextFile(fullPath));
    if (json !== null) {
      if (typeof json["manifest_version"] === "number") {
        recordManifest(state, relPath, "chrome-mv3-extension", "browser_ide_extensions", "webextension");
        setDomainIfUnset(state, "web_app", "chrome-mv3-extension");
        return;
      }
      if (typeof json["minAppVersion"] === "string" && typeof json["id"] === "string") {
        recordManifest(state, relPath, "obsidian-plugin", "browser_ide_extensions", "obsidian");
        setDomainIfUnset(state, "other", "obsidian-plugin");
        return;
      }
      if (
        typeof json["api"] === "string" &&
        (typeof json["main"] === "string" || Array.isArray(json["editorType"]))
      ) {
        recordManifest(state, relPath, "figma-plugin", "browser_ide_extensions", "figma");
        setDomainIfUnset(state, "other", "figma-plugin");
        return;
      }
      if (
        typeof json["domain"] === "string" &&
        (typeof json["config_flow"] === "boolean" ||
          typeof json["iot_class"] === "string" ||
          typeof json["documentation"] === "string")
      ) {
        recordManifest(state, relPath, "home-assistant-integration", "browser_ide_extensions", "home-assistant");
        setDomainIfUnset(state, "other", "home-assistant-integration");
        return;
      }
    }
    return;
  }

  if (fileName === "pubspec.yaml") {
    recordManifest(state, relPath, "flutter-pubspec", "standalone_apps", "pub");
    addCandidate(state.candidates, state.candidateKeys, "pub", "flutter");
    setDomainIfUnset(state, "mobile_app", "flutter");
    return;
  }

  if (fileName === "Cargo.toml") {
    recordManifest(state, relPath, "rust-cargo", "standalone_apps", "cargo");
    setDomainIfUnset(state, "cli_tool", "rust-cargo");
    return;
  }

  if (fileName === "go.mod") {
    recordManifest(state, relPath, "go-module", "standalone_apps", "go");
    setDomainIfUnset(state, "cli_tool", "go-module");
    return;
  }

  if (fileName === "build.gradle" || fileName === "build.gradle.kts") {
    recordManifest(state, relPath, "gradle-build", "standalone_apps", "gradle");
    setDomainIfUnset(state, "mobile_app", "gradle-jvm");
    return;
  }

  if (fileName === "tauri.conf.json") {
    recordManifest(state, relPath, "tauri-config", "standalone_apps", "tauri");
    addCandidate(state.candidates, state.candidateKeys, "cargo", "tauri");
    setDomainIfUnset(state, "desktop_app", "tauri-desktop");
    return;
  }

  if (fileName === "fabric.mod.json") {
    recordManifest(state, relPath, "fabric-mod", "game_engines_mods_ugc", "minecraft-fabric");
    addCandidate(state.candidates, state.candidateKeys, "maven", "fabric-loader");
    setDomainIfUnset(state, "game_mod", "minecraft-fabric");
    return;
  }

  if (fileName === "neoforge.mods.toml") {
    recordManifest(state, relPath, "neoforge-mod", "game_engines_mods_ugc", "minecraft-neoforge");
    addCandidate(state.candidates, state.candidateKeys, "maven", "neoforge");
    setDomainIfUnset(state, "game_mod", "minecraft-neoforge");
    return;
  }

  if (fileName === "mods.toml") {
    recordManifest(state, relPath, "forge-mod", "game_engines_mods_ugc", "minecraft-forge");
    addCandidate(state.candidates, state.candidateKeys, "maven", "forge");
    setDomainIfUnset(state, "game_mod", "minecraft-forge");
    return;
  }

  if (fileName === "project.godot") {
    recordManifest(state, relPath, "godot-project", "game_engines_mods_ugc", "godot");
    setDomainIfUnset(state, "game", "godot-engine");
    return;
  }

  if (fileName === "default.project.json") {
    recordManifest(state, relPath, "roblox-rojo-project", "game_engines_mods_ugc", "roblox");
    setDomainIfUnset(state, "game_mod", "roblox-studio");
    return;
  }

  if (lowerName.endsWith(".uproject")) {
    recordManifest(state, relPath, "unreal-project", "game_engines_mods_ugc", "unreal");
    setDomainIfUnset(state, "game", "unreal-engine");
    return;
  }

  if (fileName === "blender_manifest.toml") {
    recordManifest(state, relPath, "blender-extension", "creative_dcc_plugins", "blender");
    setDomainIfUnset(state, "other", "blender-extension");
    return;
  }

  if (fileName === "CMakeLists.txt") {
    const raw = readBoundedTextFile(fullPath) ?? "";
    const isJuceOrVst = /\b(?:JUCE|juce_add_plugin|VST3|vst3sdk)\b/i.test(raw);
    if (isJuceOrVst) {
      recordManifest(state, relPath, "juce-vst3-cmake", "creative_dcc_plugins", "cmake");
      addCandidate(state.candidates, state.candidateKeys, "cmake", "juce");
      setDomainIfUnset(state, "desktop_app", "juce-vst3-plugin");
    } else {
      recordManifest(state, relPath, "cmake-project", "standalone_apps", "cmake");
      setDomainIfUnset(state, "library", "cmake-cpp");
    }
    return;
  }

  if (fileName === "action.yml" || fileName === "action.yaml") {
    recordManifest(state, relPath, "github-action", "bots_automation", "github-actions");
    setDomainIfUnset(state, "cli_tool", "github-action");
    return;
  }

  if (fileName === "pyproject.toml") {
    recordManifest(state, relPath, "python-pyproject", "ai_agents_ml", "pypi");
    setDomainIfUnset(state, "ai_agent", "python");
    return;
  }

  if (fileName === "requirements.txt") {
    const raw = readBoundedTextFile(fullPath);
    if (raw !== null) {
      extractRequirementsCandidates(raw, state.candidates, state.candidateKeys);
    }
    recordManifest(state, relPath, "python-requirements", "ai_agents_ml", "pypi");
    setDomainIfUnset(state, "ai_agent", "python");
    return;
  }

  if (fileName === "mcp.json") {
    recordManifest(state, relPath, "mcp-config", "ai_agents_ml", "mcp");
    setDomainIfUnset(state, "ai_agent", "mcp-client");
    return;
  }

  if (fileName === "Dockerfile") {
    recordManifest(state, relPath, "dockerfile", "cloud_infra_libraries", "docker");
    setDomainIfUnset(state, "other", "docker-container");
    return;
  }

  if (fileName === "Chart.yaml") {
    recordManifest(state, relPath, "helm-chart", "cloud_infra_libraries", "helm");
    setDomainIfUnset(state, "other", "helm-kubernetes");
    return;
  }

  if (lowerName.endsWith(".tf")) {
    recordManifest(state, relPath, "terraform-config", "cloud_infra_libraries", "terraform");
    setDomainIfUnset(state, "other", "terraform-iac");
    return;
  }

  if (fileName === "platformio.ini") {
    recordManifest(state, relPath, "platformio-config", "hardware_embedded_iot", "platformio");
    setDomainIfUnset(state, "other", "platformio-embedded");
    return;
  }

  if (fileName === "sdkconfig") {
    recordManifest(state, relPath, "esp-idf-sdkconfig", "hardware_embedded_iot", "esp-idf");
    setDomainIfUnset(state, "other", "esp-idf-embedded");
  }
}

export interface WorkspaceFsHooks {
  readonly lstat?: typeof lstatSync | undefined;
  readonly realpath?: typeof realpathSync | undefined;
}

/**
 * Performs a deterministic, read-only, bounded, symlink/traversal-safe inspection
 * of the target workspace directory across all 8 universal software categories.
 */
export function inspectWorkspace(
  workspaceRoot: string,
  fsHooks?: WorkspaceFsHooks
): WorkspaceScanResult {
  const lstatFn = fsHooks?.lstat ?? lstatSync;
  const realpathFn = fsHooks?.realpath ?? realpathSync.native;
  const validatedPath = validateWorkspaceRootInput(workspaceRoot);

  let canonicalRoot: string;
  try {
    const rawStats = lstatFn(validatedPath);
    if (rawStats.isSymbolicLink()) {
      // Root itself is a symlink; resolve to canonical target and verify it is a directory below.
      canonicalRoot = realpathFn(validatedPath);
    } else {
      canonicalRoot = realpathFn(validatedPath);
    }
  } catch (err: unknown) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? String((err as { readonly code?: unknown }).code)
        : "";
    if (code === "ENOENT") {
      throw new WorkspaceError("NOT_FOUND", "Workspace root directory does not exist.", err);
    }
    throw new WorkspaceError(
      "READ_FAILED",
      "Failed to inspect workspace root directory.",
      err
    );
  }

  try {
    const rootStats = statSync(canonicalRoot);
    if (!rootStats.isDirectory()) {
      throw new WorkspaceError("NOT_A_DIRECTORY", "Workspace root path is not a directory.");
    }
  } catch (err: unknown) {
    if (err instanceof WorkspaceError) {
      throw err;
    }
    throw new WorkspaceError("READ_FAILED", "Failed to verify workspace root directory.", err);
  }

  const state: ClassificationState = {
    manifests: [],
    candidates: [],
    candidateKeys: new Set<string>(),
    categorySet: new Set<WorkspaceCategory>(),
    inferredDomain: null,
    inferredHost: null
  };

  let inspectedEntryCount = 0;
  let truncated = false;

  const queue: Array<{ readonly dirPath: string; readonly depth: number }> = [
    { dirPath: canonicalRoot, depth: 0 }
  ];
  let queueIndex = 0;

  while (queueIndex < queue.length && !truncated) {
    const current = queue[queueIndex];
    queueIndex += 1;
    if (current === undefined || current.depth > MAX_WORKSPACE_DEPTH) {
      continue;
    }

    let entries;
    try {
      entries = readdirSync(current.dirPath, { withFileTypes: true });
    } catch (err: unknown) {
      throw new WorkspaceError("READ_FAILED", "Failed to read workspace directory.", err);
    }

    entries.sort((a, b) => compareUtf16(a.name, b.name));

    for (const entry of entries) {
      if (inspectedEntryCount >= MAX_WORKSPACE_ENTRIES) {
        truncated = true;
        break;
      }

      if (IGNORED_DIRECTORY_NAMES.has(entry.name)) {
        continue;
      }

      inspectedEntryCount += 1;
      const entryPath = path.join(current.dirPath, entry.name);

      let isSymlink = entry.isSymbolicLink();
      if (!isSymlink) {
        try {
          isSymlink = lstatFn(entryPath).isSymbolicLink();
        } catch (err: unknown) {
          throw new WorkspaceError("READ_FAILED", "Failed to inspect workspace entry.", err);
        }
      }

      if (isSymlink) {
        let resolvedEntry: string;
        try {
          resolvedEntry = realpathFn(entryPath);
        } catch (err: unknown) {
          throw new WorkspaceError(
            "SYMLINK_ESCAPED",
            "Refused symbolic link or reparse point that cannot be safely resolved.",
            err
          );
        }
        if (!isWithinRoot(canonicalRoot, resolvedEntry)) {
          throw new WorkspaceError(
            "SYMLINK_ESCAPED",
            "Refused symbolic link or reparse point that escapes workspace root."
          );
        }
        continue;
      }

      const relPath = path.relative(canonicalRoot, entryPath).replaceAll("\\", "/");

      if (entry.isDirectory()) {
        if (current.depth < MAX_WORKSPACE_DEPTH) {
          queue.push({ dirPath: entryPath, depth: current.depth + 1 });
        }
        continue;
      }

      if (entry.isFile()) {
        inspectManifestFile(entry.name, relPath, entryPath, state);
      }
    }
  }

  const categories = Array.from(state.categorySet).sort(compareUtf16);
  const domain: DecodeDomain = state.inferredDomain ?? "other";
  const hostEnvironment = sanitizeLabel(state.inferredHost ?? "generic-workspace", 80);

  const payloadWithoutHash = {
    domain,
    hostEnvironment,
    categories,
    detectedManifests: state.manifests,
    stackCandidates: state.candidates,
    inspectedEntryCount,
    truncated
  };

  const workspaceHash = sha256CanonicalJson(payloadWithoutHash);

  return WorkspaceScanSchema.parse({
    workspaceHash,
    ...payloadWithoutHash
  });
}

/**
 * Recommends an adaptive interrogation/spec track ("quick", "standard", or "enterprise")
 * based on workspace complexity, category breadth, and scan truncation.
 */
export function recommendTrack(scan: WorkspaceScanResult): TrackRecommendation {
  const hasInfra = scan.categories.includes("cloud_infra_libraries");
  const isComplex =
    scan.truncated ||
    scan.categories.length >= 3 ||
    scan.detectedManifests.length >= 5 ||
    (hasInfra && scan.categories.length >= 2);

  if (isComplex) {
    return TrackRecommendationSchema.parse({
      track: "enterprise",
      rationale: sanitizeLabel(
        `Detected ${scan.detectedManifests.length} manifest(s) across ${scan.categories.length} category/categories${scan.truncated ? " (scan truncated at cap)" : ""}; enterprise track enforces full 3-round interrogation and strict blocker gates.`,
        240
      )
    });
  }

  if (scan.detectedManifests.length <= 1 && scan.stackCandidates.length <= 4) {
    return TrackRecommendationSchema.parse({
      track: "quick",
      rationale: sanitizeLabel(
        `Focused single-manifest workspace (${scan.stackCandidates.length} stack candidate(s)); quick track allows advancing after round 1.`,
        240
      )
    });
  }

  return TrackRecommendationSchema.parse({
    track: "standard",
    rationale: sanitizeLabel(
      `Moderate workspace scope (${scan.detectedManifests.length} manifest(s), ${scan.stackCandidates.length} stack candidate(s)); standard 3-round interrogation recommended.`,
      240
    )
  });
}
