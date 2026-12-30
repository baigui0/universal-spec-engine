import { spawn } from "node:child_process";
import { access, mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ENGINE_NAME, ENGINE_VERSION } from "../src/core/contracts.js";
import { parseCliArgs, resolveDefaultDataDir } from "../src/index.js";

const REPO_ROOT = process.cwd();
const DIST_ENTRY = path.resolve(REPO_ROOT, "dist", "index.js");

const EXPECTED_TOOLS = [
  "init_project",
  "run_stack_research",
  "get_project_state",
  "get_role_panel",
  "resolve_blocking_issue",
  "run_interrogation_round",
  "inspect_workspace",
  "compile_blueprint",
  "compile_tasks",
  "verify_build_conformance",
  "verify_runtime_execution",
  "spec_engine_status"
] as const;

const createdTempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), prefix));
  createdTempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (createdTempDirs.length > 0) {
    const dir = createdTempDirs.pop();
    if (dir !== undefined) {
      await rm(dir, { recursive: true, force: true });
    }
  }
});

interface SpawnResult {
  readonly code: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

function runCliOnce(args: readonly string[], options?: { cwd?: string; env?: NodeJS.ProcessEnv }): Promise<SpawnResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [DIST_ENTRY, ...args], {
      cwd: options?.cwd ?? REPO_ROOT,
      env: options?.env ?? process.env,
      stdio: ["ignore", "pipe", "pipe"],
      shell: false
    });

    const stdoutChunks: string[] = [];
    const stderrChunks: string[] = [];
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => stdoutChunks.push(chunk));
    child.stderr.on("data", (chunk: string) => stderrChunks.push(chunk));

    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`Timed out running CLI with args: ${args.join(" ")}`));
    }, 5000);

    child.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });

    child.once("exit", (code) => {
      clearTimeout(timer);
      resolve({
        code,
        stdout: stdoutChunks.join(""),
        stderr: stderrChunks.join("")
      });
    });
  });
}

describe("Phase 6 CLI packaging & release smoke tests", () => {
  describe("parseCliArgs", () => {
    it("parses empty args, --help/-h, --version/-v, and --data-dir forms", () => {
      expect(parseCliArgs([])).toEqual({ kind: "run" });
      expect(parseCliArgs(["--help"])).toEqual({ kind: "help" });
      expect(parseCliArgs(["-h"])).toEqual({ kind: "help" });
      expect(parseCliArgs(["--version"])).toEqual({ kind: "version" });
      expect(parseCliArgs(["-v"])).toEqual({ kind: "version" });
      expect(parseCliArgs(["--data-dir", "/tmp/spec"])).toEqual({
        kind: "run",
        dataDirOverride: "/tmp/spec"
      });
      expect(parseCliArgs(["--data-dir=/tmp/spec"])).toEqual({
        kind: "run",
        dataDirOverride: "/tmp/spec"
      });
    });

    it("rejects malformed flags, missing values, duplicates, null bytes, unknown flags, and positional args", () => {
      const invalidCases: readonly (readonly string[])[] = [
        ["--data-dir"],
        ["--data-dir", "--version"],
        ["--data-dir="],
        ["--data-dir=   "],
        ["--data-dir", "/tmp/a", "--data-dir", "/tmp/b"],
        ["--data-dir", "/tmp/a", "--data-dir=/tmp/b"],
        ["--data-dir", "/tmp/a\0b"],
        ["--data-dir=/tmp/a\0b"],
        ["--bogus"],
        ["unexpected-positional"]
      ];

      for (const argv of invalidCases) {
        const res = parseCliArgs(argv);
        expect(res.kind, `Expected error for argv: ${argv.join(" ")}`).toBe("error");
        if (res.kind === "error") {
          expect(res.exitCode).toBe(2);
          expect(res.message.length).toBeGreaterThan(0);
        }
      }
    });
  });

  describe("resolveDefaultDataDir", () => {
    it("enforces strict precedence: --data-dir > SPEC_ENGINE_DATA_DIR > OS default", () => {
      const cliWins = resolveDefaultDataDir({
        cliDataDir: "/custom/cli-dir",
        env: {
          SPEC_ENGINE_DATA_DIR: "/custom/env-dir",
          XDG_DATA_HOME: "/home/alice/.xdg"
        },
        platform: "linux",
        homedir: "/home/alice"
      });
      expect(cliWins).toBe("/custom/cli-dir");

      const envWins = resolveDefaultDataDir({
        env: {
          SPEC_ENGINE_DATA_DIR: "/custom/env-dir",
          XDG_DATA_HOME: "/home/alice/.xdg"
        },
        platform: "linux",
        homedir: "/home/alice"
      });
      expect(envWins).toBe("/custom/env-dir");
    });

    it("resolves OS-standard user data directories for win32, darwin, and linux without using cwd", () => {
      expect(
        resolveDefaultDataDir({
          platform: "win32",
          homedir: "C:\\Users\\Alice",
          env: { LOCALAPPDATA: "C:\\Users\\Alice\\AppData\\Local" }
        })
      ).toBe(path.win32.join("C:\\Users\\Alice\\AppData\\Local", "universal-spec-engine"));

      expect(
        resolveDefaultDataDir({
          platform: "win32",
          homedir: "C:\\Users\\Alice",
          env: {}
        })
      ).toBe(path.win32.join("C:\\Users\\Alice", ".universal-spec-engine"));

      expect(
        resolveDefaultDataDir({
          platform: "darwin",
          homedir: "/Users/alice",
          env: {}
        })
      ).toBe("/Users/alice/Library/Application Support/universal-spec-engine");

      expect(
        resolveDefaultDataDir({
          platform: "linux",
          homedir: "/home/alice",
          env: { XDG_DATA_HOME: "/home/alice/.xdg-data" }
        })
      ).toBe("/home/alice/.xdg-data/universal-spec-engine");

      expect(
        resolveDefaultDataDir({
          platform: "linux",
          homedir: "/home/alice",
          env: { XDG_DATA_HOME: "relative/xdg-dir" }
        })
      ).toBe("/home/alice/.local/share/universal-spec-engine");

      expect(
        resolveDefaultDataDir({
          platform: "linux",
          homedir: "/home/alice",
          env: {}
        })
      ).toBe("/home/alice/.local/share/universal-spec-engine");
    });

    it("rejects UNC paths and NTFS alternate data stream paths cleanly", () => {
      expect(() =>
        resolveDefaultDataDir({
          cliDataDir: "\\\\evil\\share",
          platform: "win32"
        })
      ).toThrow();

      expect(() =>
        resolveDefaultDataDir({
          cliDataDir: "C:\\data:stream",
          platform: "win32"
        })
      ).toThrow();

      expect(() =>
        resolveDefaultDataDir({
          env: { SPEC_ENGINE_DATA_DIR: "\\\\evil\\share" },
          platform: "win32"
        })
      ).toThrow();

      expect(() =>
        resolveDefaultDataDir({
          env: { SPEC_ENGINE_DATA_DIR: "C:\\data:stream" },
          platform: "win32"
        })
      ).toThrow();
    });
  });

  describe("package & single-source version parity", () => {
    it("matches package.json, LICENSE, README.md, dist/index.js, and ENGINE_VERSION", async () => {
      const pkgRaw = await readFile(path.resolve(REPO_ROOT, "package.json"), "utf8");
      const pkg = JSON.parse(pkgRaw) as {
        name: string;
        version: string;
        license: string;
        private?: boolean;
        bin?: Record<string, string>;
        files?: string[];
        dependencies?: Record<string, string>;
      };

      expect(pkg.name).toBe("universal-spec-engine");
      expect(ENGINE_NAME).toBe("universal-spec-engine");
      expect(pkg.version).toBe("1.2.0");
      expect(ENGINE_VERSION).toBe("1.2.0");
      expect(pkg.license).toBe("MIT");
      expect(pkg.private).toBeUndefined();
      expect(pkg.bin?.["universal-spec-engine"]).toBe("./dist/index.js");
      expect(pkg.files).toEqual(expect.arrayContaining(["dist", "README.md", "LICENSE"]));
      expect(Object.keys(pkg.dependencies ?? {}).sort()).toEqual([
        "@modelcontextprotocol/server",
        "zod"
      ]);

      const distEntry = await readFile(DIST_ENTRY, "utf8");
      expect(distEntry.startsWith("#!/usr/bin/env node")).toBe(true);

      const licenseText = await readFile(path.resolve(REPO_ROOT, "LICENSE"), "utf8");
      expect(licenseText).toContain("MIT License");

      const readmeText = await readFile(path.resolve(REPO_ROOT, "README.md"), "utf8");
      for (const toolName of EXPECTED_TOOLS) {
        expect(readmeText).toContain(toolName);
      }

      const serverSrc = await readFile(path.resolve(REPO_ROOT, "src", "server.ts"), "utf8");
      expect(serverSrc).not.toMatch(/from\s+["']\.\/index\.js["']/);
      expect(serverSrc).toMatch(/from\s+["']\.\/core\/data-dir\.js["']/);

      await expect(access(path.resolve(REPO_ROOT, "src", "version.ts"))).rejects.toThrow();
      await expect(access(path.resolve(REPO_ROOT, "dist", "version.js"))).rejects.toThrow();
    });
  });

  describe("spawned isolated-cwd release smoke test", () => {
    it("handles --version, --help, invalid flags, and full MCP stdio handshake without touching cwd", async () => {
      const isolatedCwd = await makeTempDir("use-isolated-cwd-");
      const isolatedDataDir = await makeTempDir("use-isolated-data-");

      const [versionRes, helpRes, badFlagRes] = await Promise.all([
        runCliOnce(["--version"], { cwd: isolatedCwd }),
        runCliOnce(["--help"], { cwd: isolatedCwd }),
        runCliOnce(["--unknown-flag"], { cwd: isolatedCwd })
      ]);

      expect(versionRes.code).toBe(0);
      expect(versionRes.stdout).toBe("");
      expect(versionRes.stderr).toContain("universal-spec-engine 1.2.0");

      expect(helpRes.code).toBe(0);
      expect(helpRes.stdout).toBe("");
      expect(helpRes.stderr).toContain("--data-dir");
      expect(helpRes.stderr).toContain("SPEC_ENGINE_DATA_DIR");

      expect(badFlagRes.code).toBe(2);
      expect(badFlagRes.stdout).toBe("");

      const child = spawn(process.execPath, [DIST_ENTRY, "--data-dir", isolatedDataDir], {
        cwd: isolatedCwd,
        stdio: ["pipe", "pipe", "pipe"],
        shell: false,
        env: process.env
      });

      const waiters = new Map<
        number,
        {
          resolve: (msg: {
            jsonrpc: string;
            id?: number;
            result?: Record<string, unknown>;
            error?: unknown;
          }) => void;
          reject: (err: Error) => void;
        }
      >();
      let stdoutRemainder = "";
      const stderrChunks: string[] = [];

      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (chunk: string) => {
        stdoutRemainder += chunk;
        const lines = stdoutRemainder.split(/\r?\n/);
        stdoutRemainder = lines.pop() ?? "";
        for (const line of lines) {
          const trimmed = line.trim();
          if (trimmed.length === 0) {
            continue;
          }
          const parsed = JSON.parse(trimmed) as {
            jsonrpc: string;
            id?: number;
            result?: Record<string, unknown>;
            error?: unknown;
          };
          expect(parsed.jsonrpc).toBe("2.0");
          if (parsed.id !== undefined) {
            const waiter = waiters.get(parsed.id);
            if (waiter !== undefined) {
              waiters.delete(parsed.id);
              waiter.resolve(parsed);
            }
          }
        }
      });

      child.stderr.setEncoding("utf8");
      child.stderr.on("data", (chunk: string) => stderrChunks.push(chunk));

      const sendRequest = (
        id: number,
        method: string,
        params?: Record<string, unknown>
      ): Promise<{
        jsonrpc: string;
        id?: number;
        result?: Record<string, unknown>;
        error?: unknown;
      }> => {
        return new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            waiters.delete(id);
            reject(
              new Error(`Timed out waiting for ${method}. stderr: ${stderrChunks.join("")}`)
            );
          }, 5000);
          waiters.set(id, {
            resolve: (msg) => {
              clearTimeout(timer);
              resolve(msg);
            },
            reject: (err) => {
              clearTimeout(timer);
              reject(err);
            }
          });
          child.stdin.write(
            `${JSON.stringify({
              jsonrpc: "2.0",
              id,
              method,
              ...(params !== undefined ? { params } : {})
            })}\n`
          );
        });
      };

      try {
        const initResp = await sendRequest(1, "initialize", {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "phase6-smoke-client", version: "1.0.0" }
        });
        expect(initResp.error).toBeUndefined();
        const serverInfo = (
          initResp.result as { serverInfo?: { name?: string; version?: string } }
        ).serverInfo;
        expect(serverInfo?.name).toBe("universal-spec-engine");
        expect(serverInfo?.version).toBe("1.2.0");

        child.stdin.write(
          `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`
        );

        const listResp = await sendRequest(2, "tools/list", {});
        expect(listResp.error).toBeUndefined();
        const tools = (listResp.result as { tools: Array<{ name: string }> }).tools.map(
          (t) => t.name
        );
        expect(tools).toEqual([...EXPECTED_TOOLS]);

        const exitPromise = new Promise<number | null>((resolve, reject) => {
          const timer = setTimeout(() => {
            child.kill();
            reject(new Error("Child did not exit after stdin close"));
          }, 5000);
          child.once("exit", (code) => {
            clearTimeout(timer);
            resolve(code);
          });
        });

        child.stdin.end();
        const exitCode = await exitPromise;
        expect(exitCode).toBe(0);
      } finally {
        if (!child.killed && child.exitCode === null) {
          child.kill();
        }
      }

      const cwdEntries = await readdir(isolatedCwd);
      expect(cwdEntries).toEqual([]);
    }, 15_000);
  });
});
