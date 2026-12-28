import { readdirSync, realpathSync, statSync, type Dirent, type Stats } from "node:fs";
import os from "node:os";
import path from "node:path";

export type BrowserSource =
  | "env_override"
  | "os_standard"
  | "playwright_cache"
  | "puppeteer_cache";

export type BrowserName = "chrome" | "edge" | "chromium" | "brave" | "unknown";

export type BrowserDiscoveryResult =
  | {
      readonly found: true;
      readonly executablePath: string;
      readonly source: BrowserSource;
      readonly browserName: BrowserName;
    }
  | {
      readonly found: false;
      readonly searchedLocationsCount: number;
      readonly reason: string;
    };

export interface BrowserDiscoveryFsHooks {
  readonly realpathSync: (targetPath: string) => string;
  readonly statSync: (targetPath: string) => Pick<Stats, "isFile">;
  readonly readdirSync: (targetPath: string) => readonly Dirent[];
}

export interface DiscoverBrowserOptions {
  readonly platform?: NodeJS.Platform | undefined;
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly homedir?: string | undefined;
  readonly fsHooks?: Partial<BrowserDiscoveryFsHooks> | undefined;
}

const ENV_OVERRIDE_KEYS = [
  "SPEC_ENGINE_BROWSER_PATH",
  "CHROME_PATH",
  "CHROMIUM_PATH"
] as const;

const MAX_CACHE_SCAN_DEPTH = 5;
const MAX_CACHE_SCAN_ENTRIES = 250;
const MAX_PATH_DIRS = 24;

interface CandidateEntry {
  readonly path: string;
  readonly browserName: BrowserName;
}

function defaultReaddirDirents(targetPath: string): readonly Dirent[] {
  return readdirSync(targetPath, { withFileTypes: true });
}

function resolveFsHooks(partial?: Partial<BrowserDiscoveryFsHooks>): BrowserDiscoveryFsHooks {
  return {
    realpathSync: partial?.realpathSync ?? realpathSync,
    statSync: partial?.statSync ?? statSync,
    readdirSync: partial?.readdirSync ?? defaultReaddirDirents
  };
}

export function inferBrowserNameFromPath(executablePath: string): BrowserName {
  const lower = path.basename(executablePath).toLowerCase();
  const fullLower = executablePath.toLowerCase();
  if (lower.includes("msedge") || fullLower.includes("microsoft edge") || fullLower.includes("microsoft-edge")) {
    return "edge";
  }
  if (lower.includes("brave") || fullLower.includes("bravesoftware")) {
    return "brave";
  }
  if (
    lower.includes("chromium") ||
    fullLower.includes("chromium") ||
    lower.includes("headless_shell") ||
    lower.includes("headless-shell")
  ) {
    return "chromium";
  }
  if (lower.includes("chrome")) {
    return "chrome";
  }
  return "unknown";
}

function validateRegularFile(
  candidatePath: string,
  fsHooks: BrowserDiscoveryFsHooks
): string | null {
  const trimmed = candidatePath.trim();
  if (trimmed === "" || trimmed.includes("\0")) {
    return null;
  }

  try {
    const resolved = fsHooks.realpathSync(trimmed);
    const stats = fsHooks.statSync(resolved);
    if (!stats.isFile()) {
      return null;
    }
    return resolved;
  } catch (err: unknown) {
    void err;
    return null;
  }
}

function addCandidate(
  list: CandidateEntry[],
  seen: Set<string>,
  candidatePath: string | undefined,
  browserName: BrowserName,
  platform: NodeJS.Platform
): void {
  if (candidatePath === undefined || candidatePath.trim() === "") {
    return;
  }
  const key = platform === "win32" ? candidatePath.toLowerCase() : candidatePath;
  if (seen.has(key)) {
    return;
  }
  seen.add(key);
  list.push({ path: candidatePath, browserName });
}

function buildStandardOsCandidates(
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
  homedir: string
): CandidateEntry[] {
  const candidates: CandidateEntry[] = [];
  const seen = new Set<string>();

  if (platform === "win32") {
    const winPath = path.win32;
    const programFiles = env["PROGRAMFILES"] || env["ProgramFiles"] || "C:\\Program Files";
    const programFilesX86 =
      env["PROGRAMFILES(X86)"] || env["ProgramFiles(x86)"] || "C:\\Program Files (x86)";
    const localAppData =
      env["LOCALAPPDATA"] || winPath.join(homedir, "AppData", "Local");

    const chromeRoots = [programFiles, programFilesX86, localAppData];
    for (const root of chromeRoots) {
      addCandidate(
        candidates,
        seen,
        winPath.join(root, "Google", "Chrome", "Application", "chrome.exe"),
        "chrome",
        platform
      );
    }

    const edgeRoots = [programFilesX86, programFiles, localAppData];
    for (const root of edgeRoots) {
      addCandidate(
        candidates,
        seen,
        winPath.join(root, "Microsoft", "Edge", "Application", "msedge.exe"),
        "edge",
        platform
      );
    }

    const braveRoots = [programFiles, programFilesX86, localAppData];
    for (const root of braveRoots) {
      addCandidate(
        candidates,
        seen,
        winPath.join(root, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
        "brave",
        platform
      );
    }

    addCandidate(
      candidates,
      seen,
      winPath.join(localAppData, "Chromium", "Application", "chrome.exe"),
      "chromium",
      platform
    );
    addCandidate(
      candidates,
      seen,
      winPath.join(programFiles, "Chromium", "Application", "chrome.exe"),
      "chromium",
      platform
    );

    return candidates;
  }

  if (platform === "darwin") {
    const macAppPaths: Array<readonly [string, BrowserName]> = [
      ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "chrome"],
      [
        path.posix.join(homedir, "Applications", "Google Chrome.app", "Contents", "MacOS", "Google Chrome"),
        "chrome"
      ],
      ["/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", "edge"],
      [
        path.posix.join(homedir, "Applications", "Microsoft Edge.app", "Contents", "MacOS", "Microsoft Edge"),
        "edge"
      ],
      ["/Applications/Chromium.app/Contents/MacOS/Chromium", "chromium"],
      [
        path.posix.join(homedir, "Applications", "Chromium.app", "Contents", "MacOS", "Chromium"),
        "chromium"
      ],
      ["/Applications/Brave Browser.app/Contents/MacOS/Brave Browser", "brave"],
      [
        path.posix.join(homedir, "Applications", "Brave Browser.app", "Contents", "MacOS", "Brave Browser"),
        "brave"
      ]
    ];

    for (const [appPath, browserName] of macAppPaths) {
      addCandidate(candidates, seen, appPath, browserName, platform);
    }
    return candidates;
  }

  const linuxPaths: Array<readonly [string, BrowserName]> = [
    ["/usr/bin/google-chrome", "chrome"],
    ["/usr/bin/google-chrome-stable", "chrome"],
    ["/usr/local/bin/google-chrome", "chrome"],
    ["/opt/google/chrome/chrome", "chrome"],
    ["/usr/bin/microsoft-edge", "edge"],
    ["/usr/bin/microsoft-edge-stable", "edge"],
    ["/opt/microsoft/msedge/msedge", "edge"],
    ["/usr/bin/chromium", "chromium"],
    ["/usr/bin/chromium-browser", "chromium"],
    ["/snap/bin/chromium", "chromium"],
    ["/usr/local/bin/chromium", "chromium"],
    ["/usr/bin/brave-browser", "brave"],
    ["/usr/bin/brave", "brave"],
    ["/opt/brave.com/brave/brave", "brave"]
  ];

  for (const [binPath, browserName] of linuxPaths) {
    addCandidate(candidates, seen, binPath, browserName, platform);
  }

  const rawPathEnv = env["PATH"] ?? "";
  if (rawPathEnv !== "") {
    const pathBinaries: Array<readonly [string, BrowserName]> = [
      ["google-chrome", "chrome"],
      ["google-chrome-stable", "chrome"],
      ["microsoft-edge", "edge"],
      ["chromium", "chromium"],
      ["chromium-browser", "chromium"],
      ["brave-browser", "brave"]
    ];
    const dirs = rawPathEnv.split(":").filter((d) => d.trim() !== "").slice(0, MAX_PATH_DIRS);
    for (const dir of dirs) {
      for (const [binName, browserName] of pathBinaries) {
        addCandidate(candidates, seen, path.posix.join(dir, binName), browserName, platform);
      }
    }
  }

  return candidates;
}

function getCacheExecutableFileNames(platform: NodeJS.Platform): ReadonlySet<string> {
  if (platform === "win32") {
    return new Set(["chrome.exe", "headless_shell.exe", "chrome-headless-shell.exe"]);
  }
  if (platform === "darwin") {
    return new Set([
      "Google Chrome for Testing",
      "Chromium",
      "chrome-headless-shell",
      "headless_shell",
      "chrome"
    ]);
  }
  return new Set(["chrome", "chromium", "chrome-headless-shell", "headless_shell"]);
}

function getPlaywrightCacheRoots(
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
  homedir: string
): string[] {
  const roots: string[] = [];
  const seen = new Set<string>();
  const pushRoot = (candidate: string | undefined): void => {
    if (candidate === undefined) {
      return;
    }
    const trimmed = candidate.trim();
    if (trimmed === "" || trimmed === "0") {
      return;
    }
    const key = platform === "win32" ? trimmed.toLowerCase() : trimmed;
    if (!seen.has(key)) {
      seen.add(key);
      roots.push(trimmed);
    }
  };

  pushRoot(env["PLAYWRIGHT_BROWSERS_PATH"]);

  if (platform === "win32") {
    const winPath = path.win32;
    const localAppData = env["LOCALAPPDATA"] || winPath.join(homedir, "AppData", "Local");
    pushRoot(winPath.join(localAppData, "ms-playwright"));
  } else if (platform === "darwin") {
    pushRoot(path.posix.join(homedir, "Library", "Caches", "ms-playwright"));
  } else {
    const xdgCache = env["XDG_CACHE_HOME"] || path.posix.join(homedir, ".cache");
    pushRoot(path.posix.join(xdgCache, "ms-playwright"));
  }

  return roots;
}

function getPuppeteerCacheRoots(
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
  homedir: string
): string[] {
  const roots: string[] = [];
  const seen = new Set<string>();
  const pushRoot = (candidate: string | undefined): void => {
    if (candidate === undefined) {
      return;
    }
    const trimmed = candidate.trim();
    if (trimmed === "") {
      return;
    }
    const key = platform === "win32" ? trimmed.toLowerCase() : trimmed;
    if (!seen.has(key)) {
      seen.add(key);
      roots.push(trimmed);
    }
  };

  pushRoot(env["PUPPETEER_CACHE_DIR"]);

  if (platform === "win32") {
    const winPath = path.win32;
    const userHome = env["USERPROFILE"] || homedir;
    pushRoot(winPath.join(userHome, ".cache", "puppeteer"));
    const localAppData = env["LOCALAPPDATA"] || winPath.join(userHome, "AppData", "Local");
    pushRoot(winPath.join(localAppData, "puppeteer"));
  } else {
    const xdgCache = env["XDG_CACHE_HOME"] || path.posix.join(homedir, ".cache");
    pushRoot(path.posix.join(xdgCache, "puppeteer"));
    pushRoot(path.posix.join(homedir, ".cache", "puppeteer"));
  }

  return roots;
}

function isPlaywrightBrowserTopDir(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    lower.startsWith("chromium-") ||
    lower.startsWith("chromium_headless_shell-") ||
    lower.startsWith("chrome-")
  );
}

function scoreEntryForSorting(name: string): number {
  const lower = name.toLowerCase();
  if (lower.startsWith("chromium-") || lower.startsWith("chrome-")) {
    return 2;
  }
  if (lower.startsWith("chromium_headless_shell-")) {
    return 1;
  }
  return 0;
}

function scanCacheRootBounded(
  rootDir: string,
  platform: NodeJS.Platform,
  fsHooks: BrowserDiscoveryFsHooks,
  filterTopLevelPlaywright: boolean,
  counter: { count: number }
): string | null {
  const pathApi = platform === "win32" ? path.win32 : path.posix;
  const targetNames = getCacheExecutableFileNames(platform);
  let visitedEntries = 0;

  const queue: Array<{ dir: string; depth: number }> = [{ dir: rootDir, depth: 0 }];
  while (queue.length > 0 && visitedEntries < MAX_CACHE_SCAN_ENTRIES) {
    const current = queue.shift();
    if (current === undefined) {
      break;
    }

    let entries: readonly Dirent[];
    try {
      entries = fsHooks.readdirSync(current.dir);
    } catch (err: unknown) {
      void err;
      continue;
    }

    const sorted = [...entries].sort((a, b) => {
      if (current.depth === 0 && filterTopLevelPlaywright) {
        const scoreDiff = scoreEntryForSorting(b.name) - scoreEntryForSorting(a.name);
        if (scoreDiff !== 0) {
          return scoreDiff;
        }
      }
      return b.name.localeCompare(a.name);
    });

    for (const entry of sorted) {
      if (visitedEntries >= MAX_CACHE_SCAN_ENTRIES) {
        break;
      }
      visitedEntries += 1;

      if (current.depth === 0 && filterTopLevelPlaywright && entry.isDirectory()) {
        if (!isPlaywrightBrowserTopDir(entry.name)) {
          continue;
        }
      }

      const fullPath = pathApi.join(current.dir, entry.name);
      if (entry.isFile() || entry.isSymbolicLink()) {
        if (targetNames.has(entry.name)) {
          counter.count += 1;
          const resolved = validateRegularFile(fullPath, fsHooks);
          if (resolved !== null) {
            return resolved;
          }
        }
      } else if (entry.isDirectory() && current.depth < MAX_CACHE_SCAN_DEPTH) {
        queue.push({ dir: fullPath, depth: current.depth + 1 });
      }
    }
  }

  return null;
}

/**
 * Discovers an existing Chromium-based browser executable on the local machine
 * without downloading binaries. Checks env overrides, standard OS install paths,
 * and existing Playwright / Puppeteer caches in strict priority order.
 */
export function discoverExistingBrowser(
  options?: DiscoverBrowserOptions
): BrowserDiscoveryResult {
  const platform = options?.platform ?? process.platform;
  const env = options?.env ?? process.env;
  const homedir = options?.homedir ?? os.homedir();
  const fsHooks = resolveFsHooks(options?.fsHooks);
  const counter = { count: 0 };

  // 1. Environment overrides (highest priority)
  for (const key of ENV_OVERRIDE_KEYS) {
    const rawValue = env[key];
    if (rawValue === undefined || rawValue.trim() === "") {
      continue;
    }
    counter.count += 1;
    const resolved = validateRegularFile(rawValue, fsHooks);
    if (resolved !== null) {
      return {
        found: true,
        executablePath: resolved,
        source: "env_override",
        browserName: inferBrowserNameFromPath(resolved)
      };
    }
  }

  // 2. Standard OS Chrome / Edge / Chromium / Brave locations
  const osCandidates = buildStandardOsCandidates(platform, env, homedir);
  for (const candidate of osCandidates) {
    counter.count += 1;
    const resolved = validateRegularFile(candidate.path, fsHooks);
    if (resolved !== null) {
      return {
        found: true,
        executablePath: resolved,
        source: "os_standard",
        browserName: candidate.browserName
      };
    }
  }

  // 3a. Existing Playwright browser cache
  const playwrightRoots = getPlaywrightCacheRoots(platform, env, homedir);
  for (const root of playwrightRoots) {
    counter.count += 1;
    const foundPath = scanCacheRootBounded(root, platform, fsHooks, true, counter);
    if (foundPath !== null) {
      return {
        found: true,
        executablePath: foundPath,
        source: "playwright_cache",
        browserName: inferBrowserNameFromPath(foundPath)
      };
    }
  }

  // 3b. Existing Puppeteer browser cache
  const puppeteerRoots = getPuppeteerCacheRoots(platform, env, homedir);
  for (const root of puppeteerRoots) {
    counter.count += 1;
    const foundPath = scanCacheRootBounded(root, platform, fsHooks, false, counter);
    if (foundPath !== null) {
      return {
        found: true,
        executablePath: foundPath,
        source: "puppeteer_cache",
        browserName: inferBrowserNameFromPath(foundPath)
      };
    }
  }

  return {
    found: false,
    searchedLocationsCount: counter.count,
    reason:
      "No existing Chromium-based browser found in environment overrides, standard OS paths, or Playwright/Puppeteer caches."
  };
}
