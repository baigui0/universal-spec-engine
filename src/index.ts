#!/usr/bin/env node
import { realpathSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";
import { ENGINE_NAME, ENGINE_VERSION } from "./core/contracts.js";
import {
  resolveDataDirFromEnv,
  resolveDefaultDataDir,
  type CliEnvLike
} from "./core/data-dir.js";
import { createSpecEngineServer } from "./server.js";

const DEFAULT_STDIO_MAX_BUFFER_BYTES = 10 * 1024 * 1024;

export { resolveDataDirFromEnv, resolveDefaultDataDir, type CliEnvLike };

export type CliParseResult =
  | { readonly kind: "run"; readonly dataDirOverride?: string }
  | { readonly kind: "help" }
  | { readonly kind: "version" }
  | { readonly kind: "error"; readonly message: string; readonly exitCode: 2 };

/**
 * Parses CLI flags strictly (fail-closed on unknown flags or positional args).
 */
export function parseCliArgs(argv: readonly string[]): CliParseResult {
  let dataDirOverride: string | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === undefined) {
      continue;
    }

    if (arg === "--help" || arg === "-h") {
      return { kind: "help" };
    }

    if (arg === "--version" || arg === "-v") {
      return { kind: "version" };
    }

    if (arg === "--data-dir") {
      if (dataDirOverride !== undefined) {
        return {
          kind: "error",
          message: "Duplicate --data-dir option provided.",
          exitCode: 2
        };
      }
      const nextValue = argv[i + 1];
      if (nextValue === undefined) {
        return {
          kind: "error",
          message: "Missing path argument after --data-dir.",
          exitCode: 2
        };
      }
      if (nextValue.startsWith("-")) {
        return {
          kind: "error",
          message: `Invalid --data-dir value "${nextValue}": expected a path, not a flag (use --data-dir=<path> if intentional).`,
          exitCode: 2
        };
      }
      if (nextValue.includes("\0") || nextValue.trim().length === 0) {
        return {
          kind: "error",
          message: "Invalid --data-dir value: path must be non-empty and contain no null bytes.",
          exitCode: 2
        };
      }
      dataDirOverride = nextValue;
      i += 1;
      continue;
    }

    if (arg.startsWith("--data-dir=")) {
      if (dataDirOverride !== undefined) {
        return {
          kind: "error",
          message: "Duplicate --data-dir option provided.",
          exitCode: 2
        };
      }
      const value = arg.slice("--data-dir=".length);
      if (value.includes("\0") || value.trim().length === 0) {
        return {
          kind: "error",
          message: "Invalid --data-dir= value: path must be non-empty and contain no null bytes.",
          exitCode: 2
        };
      }
      dataDirOverride = value;
      continue;
    }

    if (arg.startsWith("-")) {
      return {
        kind: "error",
        message: `Unknown CLI flag: ${arg}. Run with --help for usage.`,
        exitCode: 2
      };
    }

    return {
      kind: "error",
      message: `Unexpected positional argument: ${arg}. Run with --help for usage.`,
      exitCode: 2
    };
  }

  return dataDirOverride !== undefined
    ? { kind: "run", dataDirOverride }
    : { kind: "run" };
}

function formatHelpText(): string {
  return [
    `${ENGINE_NAME} ${ENGINE_VERSION}`,
    "Deterministic MCP architecture & spec-driven verification engine (stdio transport).",
    "",
    "Usage:",
    `  ${ENGINE_NAME} [options]`,
    "",
    "Options:",
    "  --data-dir <path>   Override project state storage directory",
    "  --data-dir=<path>   Override project state storage directory",
    "  -h, --help          Show this help message and exit",
    "  -v, --version       Print version and exit",
    "",
    "Environment:",
    "  SPEC_ENGINE_DATA_DIR  Project state directory (overridden by --data-dir)",
    "",
    "Default Data Directory (when --data-dir and SPEC_ENGINE_DATA_DIR are unset):",
    "  Windows: %LOCALAPPDATA%\\universal-spec-engine (fallback: %USERPROFILE%\\.universal-spec-engine)",
    "  macOS:   ~/Library/Application Support/universal-spec-engine",
    "  Linux:   $XDG_DATA_HOME/universal-spec-engine (fallback: ~/.local/share/universal-spec-engine)",
    "",
    "Note: stdout is strictly reserved for MCP JSON-RPC 2.0 framing; CLI output goes to stderr.",
    ""
  ].join("\n");
}

async function main(): Promise<void> {
  const parsed = parseCliArgs(process.argv.slice(2));
  if (parsed.kind === "version") {
    process.stderr.write(`${ENGINE_NAME} ${ENGINE_VERSION}\n`);
    process.exitCode = 0;
    return;
  }
  if (parsed.kind === "help") {
    process.stderr.write(formatHelpText());
    process.exitCode = 0;
    return;
  }
  if (parsed.kind === "error") {
    process.stderr.write(`[${ENGINE_NAME}] ${parsed.message}\n`);
    process.exitCode = parsed.exitCode;
    return;
  }

  let dataDir: string;
  try {
    dataDir = resolveDefaultDataDir({
      ...(parsed.dataDirOverride !== undefined ? { cliDataDir: parsed.dataDirOverride } : {}),
      env: process.env
    });
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    process.stderr.write(`[${ENGINE_NAME}] Invalid data directory: ${detail}\n`);
    process.exitCode = 2;
    return;
  }

  const server = createSpecEngineServer({ dataDir });
  const transport = new StdioServerTransport(process.stdin, process.stdout, {
    maxBufferSize: DEFAULT_STDIO_MAX_BUFFER_BYTES
  });

  server.server.onerror = (err: Error) => {
    process.stderr.write(`[${ENGINE_NAME}] Server error: ${err.message}\n`);
  };

  let shuttingDown = false;
  const shutdown = async (exitCode: number): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;

    try {
      await server.close();
    } catch (err: unknown) {
      const detail = err instanceof Error ? err.message : String(err);
      process.stderr.write(`[${ENGINE_NAME}] Error during shutdown: ${detail}\n`);
    }

    process.exit(exitCode);
  };

  process.once("SIGINT", () => {
    void shutdown(0);
  });
  process.once("SIGTERM", () => {
    void shutdown(0);
  });
  process.stdin.once("end", () => {
    void shutdown(0);
  });
  process.stdin.once("close", () => {
    void shutdown(0);
  });

  await server.connect(transport);
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (entry === undefined || entry.trim().length === 0) {
    return false;
  }

  try {
    const resolvedEntry = realpathSync.native(path.resolve(entry));
    const resolvedSelf = realpathSync.native(fileURLToPath(import.meta.url));
    return pathToFileURL(resolvedEntry).href === pathToFileURL(resolvedSelf).href;
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    process.stderr.write(`[${ENGINE_NAME}] Main-module resolution fallback: ${detail}\n`);
    return pathToFileURL(path.resolve(entry)).href === import.meta.url;
  }
}

if (isMainModule()) {
  main().catch((err: unknown) => {
    const detail = err instanceof Error ? err.message : String(err);
    process.stderr.write(`[${ENGINE_NAME}] Fatal startup error: ${detail}\n`);
    process.exit(1);
  });
}
