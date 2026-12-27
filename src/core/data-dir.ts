import os from "node:os";
import path from "node:path";
import { ENGINE_NAME } from "./contracts.js";
import { StateMachineError, assertSafeDataDirPath } from "./state-machine.js";

const UNC_OR_DEVICE_PREFIX_RE = /^(?:\\\\|\/\/|\\\/|\/\\)/;
const WINDOWS_DRIVE_PREFIX_RE = /^[A-Za-z]:/;

export interface CliEnvLike {
  readonly [key: string]: string | undefined;
}

export function validateDataDirPath(rawPath: string, targetPlatform: NodeJS.Platform): string {
  if (rawPath.includes("\0")) {
    throw new StateMachineError(
      "PATH_TRAVERSAL_BLOCKED",
      "Data directory path must not contain null bytes."
    );
  }

  const trimmed = rawPath.trim();
  if (trimmed.length === 0) {
    throw new StateMachineError(
      "PATH_TRAVERSAL_BLOCKED",
      "Data directory path must not be empty or whitespace-only."
    );
  }

  if (UNC_OR_DEVICE_PREFIX_RE.test(trimmed)) {
    throw new StateMachineError(
      "PATH_TRAVERSAL_BLOCKED",
      "Data directory path must not use a UNC or Windows device namespace prefix."
    );
  }

  const hasDrivePrefix = WINDOWS_DRIVE_PREFIX_RE.test(trimmed);
  if (hasDrivePrefix) {
    if (trimmed.slice(2).includes(":")) {
      throw new StateMachineError(
        "PATH_TRAVERSAL_BLOCKED",
        "Data directory path must not contain an NTFS alternate data stream colon."
      );
    }
  } else if (targetPlatform === "win32" && trimmed.includes(":")) {
    throw new StateMachineError(
      "PATH_TRAVERSAL_BLOCKED",
      "Data directory path must not contain a colon outside a Windows drive prefix."
    );
  }

  assertSafeDataDirPath(trimmed);
  return trimmed;
}

function resolveAbsoluteForPlatform(targetPath: string, targetPlatform: NodeJS.Platform): string {
  if (targetPlatform === process.platform) {
    return path.resolve(targetPath);
  }
  if (targetPlatform === "win32") {
    return path.win32.isAbsolute(targetPath)
      ? path.win32.normalize(targetPath)
      : path.win32.resolve(targetPath);
  }
  return path.posix.isAbsolute(targetPath)
    ? path.posix.normalize(targetPath)
    : path.posix.resolve(targetPath);
}

/**
 * Resolves project storage directory using strict precedence:
 * --data-dir > SPEC_ENGINE_DATA_DIR (> legacy USE_DATA_DIR) > OS user data directory.
 */
export function resolveDefaultDataDir(options?: {
  readonly cliDataDir?: string | undefined;
  readonly env?: CliEnvLike | undefined;
  readonly platform?: NodeJS.Platform | undefined;
  readonly homedir?: string | undefined;
}): string {
  const env = options?.env ?? process.env;
  const targetPlatform = options?.platform ?? process.platform;

  if (options?.cliDataDir !== undefined) {
    const validated = validateDataDirPath(options.cliDataDir, targetPlatform);
    return resolveAbsoluteForPlatform(validated, targetPlatform);
  }

  const rawEnvDir = env["SPEC_ENGINE_DATA_DIR"];
  if (rawEnvDir !== undefined && rawEnvDir.trim().length > 0) {
    const validated = validateDataDirPath(rawEnvDir, targetPlatform);
    return resolveAbsoluteForPlatform(validated, targetPlatform);
  }

  const rawLegacyEnvDir = env["USE_DATA_DIR"];
  if (rawLegacyEnvDir !== undefined && rawLegacyEnvDir.trim().length > 0) {
    const validated = validateDataDirPath(rawLegacyEnvDir, targetPlatform);
    return resolveAbsoluteForPlatform(validated, targetPlatform);
  }

  const home = (options?.homedir ?? os.homedir()).trim();
  if (home.length === 0) {
    throw new StateMachineError(
      "PATH_TRAVERSAL_BLOCKED",
      "Unable to resolve user home directory for default data storage."
    );
  }

  if (targetPlatform === "win32") {
    const localAppData = env["LOCALAPPDATA"]?.trim();
    const baseDir =
      localAppData !== undefined && localAppData.length > 0
        ? path.win32.join(validateDataDirPath(localAppData, "win32"), ENGINE_NAME)
        : path.win32.join(validateDataDirPath(home, "win32"), `.${ENGINE_NAME}`);
    return targetPlatform === process.platform ? path.resolve(baseDir) : baseDir;
  }

  if (targetPlatform === "darwin") {
    const baseDir = path.posix.join(
      validateDataDirPath(home, "darwin"),
      "Library",
      "Application Support",
      ENGINE_NAME
    );
    return targetPlatform === process.platform ? path.resolve(baseDir) : baseDir;
  }

  const xdgDataHome = env["XDG_DATA_HOME"]?.trim();
  const baseDir =
    xdgDataHome !== undefined && xdgDataHome.length > 0 && xdgDataHome.startsWith("/")
      ? path.posix.join(validateDataDirPath(xdgDataHome, targetPlatform), ENGINE_NAME)
      : path.posix.join(
          validateDataDirPath(home, targetPlatform),
          ".local",
          "share",
          ENGINE_NAME
        );
  return targetPlatform === process.platform ? path.resolve(baseDir) : baseDir;
}

export function resolveDataDirFromEnv(env: CliEnvLike = process.env): string {
  const rawLegacy = env["USE_DATA_DIR"];
  if (rawLegacy !== undefined && rawLegacy.trim().length === 0) {
    assertSafeDataDirPath(rawLegacy);
  }
  return resolveDefaultDataDir({ env });
}
