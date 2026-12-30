import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildSafeChildEnv,
  resolveAllowlistedCommand,
  RuntimeVerifierError,
  verifyRuntimeExecution,
  type CommandRunner,
  type LoopbackFetchFn,
  type RuntimeProgressEvent,
  type ServerSpawner
} from "../src/core/runtime-verifier.js";

const tempDirs: string[] = [];

function makeTempWorkspace(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "use-runtime-test-"));
  tempDirs.push(dir);
  for (const [relPath, content] of Object.entries(files)) {
    const full = path.join(dir, relPath);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, "utf8");
  }
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

function okRunner(recorded?: Array<{ task: string; command: string; args: readonly string[]; env: Record<string, string> }>): CommandRunner {
  return async (params) => {
    recorded?.push({
      task: params.task,
      command: params.command,
      args: params.args,
      env: params.env
    });
    return {
      exitCode: 0,
      timedOut: false,
      stdout: `${params.task} ok`,
      stderr: "",
      durationMs: 12
    };
  };
}

describe("runtime-verifier security & allowlist", () => {
  it("rejects arbitrary or non-allowlisted command strings", () => {
    for (const bad of ["rm -rf /", "node -e process.exit(1)", "install", "deploy", "curl"]) {
      expect(() =>
        resolveAllowlistedCommand({ ecosystem: "node", task: bad })
      ).toThrowError(RuntimeVerifierError);
    }
  });

  it("resolves allowlisted commands without shell and avoids npm.cmd on win32", () => {
    const winNode = resolveAllowlistedCommand({
      ecosystem: "node",
      task: "build",
      platform: "win32",
      execPath: "C:\\Program Files\\nodejs\\node.exe",
      env: { npm_execpath: "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js" },
      fileExists: () => true
    });
    expect(winNode.command).toBe("C:\\Program Files\\nodejs\\node.exe");
    expect(winNode.args[0]?.toLowerCase()).toMatch(/npm-cli\.js$/);
    expect(winNode.args.slice(1)).toEqual(["run", "build"]);

    const posixNode = resolveAllowlistedCommand({
      ecosystem: "node",
      task: "test",
      platform: "linux"
    });
    expect(posixNode).toEqual({ command: "npm", args: ["run", "test"] });

    expect(resolveAllowlistedCommand({ ecosystem: "python", task: "test" })).toEqual({
      command: "pytest",
      args: ["-q"]
    });
    expect(resolveAllowlistedCommand({ ecosystem: "rust", task: "build" })).toEqual({
      command: "cargo",
      args: ["build"]
    });
    expect(resolveAllowlistedCommand({ ecosystem: "go", task: "test" })).toEqual({
      command: "go",
      args: ["test", "./..."]
    });
    expect(
      resolveAllowlistedCommand({ ecosystem: "java", task: "build", hasJavaMaven: true })
    ).toEqual({ command: "mvn", args: ["-B", "compile"] });
    expect(resolveAllowlistedCommand({ ecosystem: "dotnet", task: "test" })).toEqual({
      command: "dotnet",
      args: ["test"]
    });
  });

  it("strips sensitive env secrets and passes only safe allowlisted keys", () => {
    const dirtyEnv: NodeJS.ProcessEnv = {
      PATH: "/usr/bin",
      TEMP: "/tmp",
      HOME: "/home/dev",
      GITHUB_TOKEN: "ghp_secret",
      NPM_TOKEN: "npm_secret",
      OPENAI_API_KEY: "sk-secret",
      TELEGRAM_BOT_TOKEN: "123:abc",
      AWS_SECRET_ACCESS_KEY: "aws-secret"
    };

    const safe = buildSafeChildEnv(dirtyEnv, { PORT: "4123", HOST: "127.0.0.1" });
    expect(safe).toEqual({
      PATH: "/usr/bin",
      TEMP: "/tmp",
      HOME: "/home/dev",
      PORT: "4123",
      HOST: "127.0.0.1"
    });
    expect(safe.GITHUB_TOKEN).toBeUndefined();
    expect(safe.OPENAI_API_KEY).toBeUndefined();
    expect(safe.TELEGRAM_BOT_TOKEN).toBeUndefined();
  });

  it("blocks non-loopback serverUrl and symlinked package.json escaping workspace", async () => {
    const ws = makeTempWorkspace({
      "package.json": JSON.stringify({ name: "app", scripts: { test: "vitest" } })
    });

    await expect(
      verifyRuntimeExecution({
        workspacePath: ws,
        mode: "api",
        serverUrl: "https://example.com"
      })
    ).rejects.toThrowError(RuntimeVerifierError);

    const outsideDir = makeTempWorkspace({
      "secret.json": JSON.stringify({ name: "outside", scripts: { test: "echo hi" } })
    });
    const symlinkWs = makeTempWorkspace({});
    let symlinkCreated = false;
    try {
      fs.symlinkSync(path.join(outsideDir, "secret.json"), path.join(symlinkWs, "package.json"));
      symlinkCreated = true;
    } catch {
      symlinkCreated = false;
    }

    if (symlinkCreated) {
      await expect(
        verifyRuntimeExecution({ workspacePath: symlinkWs, mode: "compile-only" })
      ).rejects.toThrowError(RuntimeVerifierError);
    }
  });
});

describe("runtime-verifier server lifecycle & redirect safety", () => {
  it("boots server with preview>start>dev priority, detects stdout loopback URL override, and kills server in finally", async () => {
    const ws = makeTempWorkspace({
      "package.json": JSON.stringify({
        name: "web-app",
        dependencies: { react: "^19.0.0", vite: "^6.0.0" },
        scripts: {
          typecheck: "tsc --noEmit",
          build: "vite build",
          test: "vitest run",
          dev: "vite",
          start: "node server.js",
          preview: "vite preview"
        }
      })
    });

    const recordedRuns: Array<{ task: string; command: string; args: readonly string[]; env: Record<string, string> }> = [];
    const killSpy = vi.fn(async () => undefined);
    let spawnedScript = "";
    let spawnedEnv: Record<string, string> = {};
    const probedUrls: string[] = [];

    const spawnServer: ServerSpawner = (params) => {
      spawnedScript = params.script;
      spawnedEnv = params.env;
      const stdoutListeners: Array<(chunk: string) => void> = [];
      return {
        pid: 4242,
        onStdout: (cb) => {
          stdoutListeners.push(cb);
          setTimeout(() => {
            cb("Network: http://192.168.1.25:5173/\nLocal: http://localhost:5173/\n");
          }, 10);
        },
        onStderr: () => undefined,
        onExit: () => undefined,
        kill: killSpy
      };
    };

    const fetchFn: LoopbackFetchFn = async (url) => {
      probedUrls.push(url);
      if (!url.startsWith("http://localhost:5173")) {
        throw new Error("ECONNREFUSED");
      }
      return {
        status: 200,
        headers: { get: () => null }
      };
    };

    const events: RuntimeProgressEvent[] = [];
    const result = await verifyRuntimeExecution(
      {
        projectHandle: "11111111-1111-4111-8111-111111111111",
        workspacePath: ws,
        mode: "auto",
        routes: ["/", "/dashboard"],
        onProgress: (ev) => events.push(ev)
      },
      {
        env: {
          PATH: process.env.PATH ?? "",
          GITHUB_TOKEN: "ghp_leak",
          OPENAI_API_KEY: "sk_leak",
          TELEGRAM_BOT_TOKEN: "tg_leak",
          npm_execpath: process.env.npm_execpath
        },
        runCommand: okRunner(recordedRuns),
        spawnServer,
        reservePort: async () => 45123,
        fetchFn,
        discoverBrowser: () => ({
          found: true,
          executablePath: "/usr/bin/chromium",
          source: "os_standard",
          browserName: "chromium"
        }),
        probeUi: async (opts) => ({
          status: "PASS",
          baseUrl: opts.url,
          browser: {
            executablePath: "/usr/bin/chromium",
            source: "os_standard",
            browserName: "chromium"
          },
          routes: (opts.routes ?? ["/"]).map((route) => ({
            route,
            url: `${opts.url}${route}`,
            finalUrl: `${opts.url}${route}`,
            status: "PASS",
            documentStatus: 200,
            hydrated: true,
            blankDom: false,
            horizontalOverflow: false,
            frameworkErrorOverlay: null,
            externalRedirectUrl: null,
            consoleErrors: [],
            runtimeExceptions: [],
            failedAssets: [],
            serverErrors: [],
            ignoredAuthOrFavicon: [],
            interactiveSmoke: {
              enabled: true,
              clickedCount: 2,
              clickedLabels: ["Save", "Next"],
              skippedControls: [],
              popupsClosed: 0
            },
            findings: [],
            durationMs: 25
          }))
        })
      }
    );

    expect(result.resolvedMode).toBe("web-ui");
    expect(result.verdict).toBe("PASS");
    expect(result.readyToDeclareDone).toBe(true);
    expect(spawnedScript).toBe("preview");
    expect(spawnedEnv.PORT).toBe("45123");
    expect(spawnedEnv.HOST).toBe("127.0.0.1");
    expect(spawnedEnv.GITHUB_TOKEN).toBeUndefined();
    expect(recordedRuns.every((r) => r.env.OPENAI_API_KEY === undefined)).toBe(true);
    expect(result.serverUrlUsed).toBe("http://localhost:5173");
    expect(probedUrls).toContain("http://localhost:5173/dashboard");
    expect(result.routes).toHaveLength(2);
    expect(result.routes[0]?.clickedControlsCount).toBe(2);
    expect(killSpy).toHaveBeenCalledTimes(1);
    expect(events.map((e) => e.stage)).toContain("done");
  });

  it("blocks external redirects with redirect:manual and guarantees server kill on error", async () => {
    const ws = makeTempWorkspace({
      "package.json": JSON.stringify({
        name: "api-app",
        dependencies: { fastify: "^5.0.0" },
        scripts: { start: "node index.js" }
      })
    });

    const killSpy = vi.fn(async () => undefined);
    const server = http.createServer((req, res) => {
      if (req.url === "/health") {
        res.writeHead(200);
        res.end("ok");
        return;
      }
      res.writeHead(302, { Location: "https://evil.example/phish" });
      res.end();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;

    try {
      const res = await verifyRuntimeExecution(
        {
          workspacePath: ws,
          mode: "api",
          healthPath: "/health",
          routes: ["/login"]
        },
        {
          reservePort: async () => port,
          spawnServer: () => ({
            pid: 9999,
            onStdout: () => undefined,
            onStderr: () => undefined,
            onExit: () => undefined,
            kill: killSpy
          })
        }
      );

      expect(res.verdict).toBe("FAIL");
      expect(res.readyToDeclareDone).toBe(false);
      expect(res.routes[0]?.externalRedirectUrl).toBe("https://evil.example/phish");
      expect(res.blockingFailures.some((f) => f.includes("external redirect"))).toBe(true);
      expect(killSpy).toHaveBeenCalledTimes(1);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe("runtime-verifier modes & determinism", () => {
  it("returns WARN in web-ui mode when browser is missing without failing HTTP probe, and FAIL under strict", async () => {
    const ws = makeTempWorkspace({
      "package.json": JSON.stringify({
        name: "ui-no-browser",
        dependencies: { vite: "^6.0.0" },
        scripts: { build: "vite build", preview: "vite preview" }
      })
    });

    const commonDeps = {
      runCommand: okRunner(),
      reservePort: async () => 45124,
      spawnServer: () => ({
        pid: 1001,
        onStdout: () => undefined,
        onStderr: () => undefined,
        onExit: () => undefined,
        kill: async () => undefined
      }),
      fetchFn: async () => ({ status: 200, headers: { get: () => null } }),
      discoverBrowser: () => ({
        found: false as const,
        searchedLocationsCount: 12,
        reason: "No Chromium browser found."
      })
    };

    const warnRes = await verifyRuntimeExecution(
      { workspacePath: ws, mode: "web-ui" },
      commonDeps
    );
    expect(warnRes.verdict).toBe("WARN");
    expect(warnRes.browserStatus).toBe("not_found");
    expect(warnRes.readyToDeclareDone).toBe(true);
    expect(warnRes.routes[0]?.httpStatus).toBe(200);
    expect(warnRes.routes[0]?.cdpStatus).toBe("SKIPPED");

    const strictRes = await verifyRuntimeExecution(
      { workspacePath: ws, mode: "web-ui", strict: true },
      commonDeps
    );
    expect(strictRes.verdict).toBe("FAIL");
    expect(strictRes.readyToDeclareDone).toBe(false);
  });

  it("supports cli mode (--help/--version smoke) and compile-only mode with deterministic runtimeCheckHash", async () => {
    const cliWs = makeTempWorkspace({
      "package.json": JSON.stringify({
        name: "my-cli",
        bin: { "my-cli": "dist/cli.js" },
        scripts: { build: "tsc", test: "vitest run" }
      }),
      "dist/cli.js": "console.log('ok');\n"
    });

    const cliCommands: string[] = [];
    const cliRes = await verifyRuntimeExecution(
      { workspacePath: cliWs, mode: "auto" },
      {
        runCommand: async (params) => {
          cliCommands.push(`${params.task}:${params.args.join(" ")}`);
          if (params.task === "cli_smoke" && params.args.includes("--help")) {
            return { exitCode: 1, timedOut: false, stdout: "", stderr: "unknown flag", durationMs: 5 };
          }
          return { exitCode: 0, timedOut: false, stdout: "v1.0.0", stderr: "", durationMs: 5 };
        }
      }
    );

    expect(cliRes.resolvedMode).toBe("cli");
    expect(cliRes.verdict).toBe("PASS");
    expect(cliCommands.some((c) => c.includes("--help"))).toBe(true);
    expect(cliCommands.some((c) => c.includes("--version"))).toBe(true);

    const modWs = makeTempWorkspace({
      "Cargo.toml": '[package]\nname = "dcc-plugin"\nversion = "0.1.0"\n',
      "fabric.mod.json": '{"id":"sample-mod"}'
    });

    const runA = await verifyRuntimeExecution(
      { workspacePath: modWs, mode: "auto" },
      {
        runCommand: async (p) => ({
          exitCode: 0,
          timedOut: false,
          stdout: `${p.task} ok`,
          stderr: "",
          durationMs: 10
        })
      }
    );
    const runB = await verifyRuntimeExecution(
      { workspacePath: modWs, mode: "auto" },
      {
        runCommand: async (p) => ({
          exitCode: 0,
          timedOut: false,
          stdout: `${p.task} ok`,
          stderr: "",
          durationMs: 999
        })
      }
    );

    expect(runA.resolvedMode).toBe("compile-only");
    expect(runA.verdict).toBe("PASS");
    expect(runA.manualChecklist.length).toBeGreaterThanOrEqual(3);
    expect(runA.runtimeCheckHash).toMatch(/^[0-9a-f]{64}$/);
    expect(runA.runtimeCheckHash).toBe(runB.runtimeCheckHash);
  });

  it("blocks protocol-relative routes and skips CDP on routes that return external 302 redirects", async () => {
    const ws = makeTempWorkspace({
      "package.json": JSON.stringify({
        name: "web-redirect-app",
        dependencies: { vite: "^6.0.0" },
        scripts: { preview: "vite preview" }
      })
    });

    const fetchedUrls: string[] = [];
    const cdpProbedRoutes: string[] = [];

    const res = await verifyRuntimeExecution(
      {
        workspacePath: ws,
        mode: "web-ui",
        serverUrl: "http://127.0.0.1:4173",
        routes: ["/", "//localhost:9999/steal"],
        skipBuild: true,
        skipTests: true
      },
      {
        fetchFn: async (url) => {
          fetchedUrls.push(url);
          return {
            status: 302,
            headers: { get: () => "https://evil.example/oauth" }
          };
        },
        discoverBrowser: () => ({
          found: true,
          executablePath: "/usr/bin/chromium",
          source: "os_standard",
          browserName: "chromium"
        }),
        probeUi: async (opts) => {
          cdpProbedRoutes.push(...(opts.routes ?? []));
          return {
            status: "PASS",
            baseUrl: opts.url,
            browser: {
              executablePath: "/usr/bin/chromium",
              source: "os_standard",
              browserName: "chromium"
            },
            routes: []
          };
        }
      }
    );

    expect(res.verdict).toBe("FAIL");
    expect(fetchedUrls).toEqual(["http://127.0.0.1:4173/"]);
    expect(cdpProbedRoutes).toEqual([]);
    expect(res.blockingFailures.some((f) => f.includes("external redirect"))).toBe(true);
    expect(res.blockingFailures.some((f) => f.includes("Blocked unsafe route"))).toBe(true);
  });

  it("auto-enables craftAudit from CONSTITUTION.md High-Craft web-ui lock and exposes visualCraftTelemetry + securityHeadersAudit", async () => {
    const ws = makeTempWorkspace({
      "package.json": JSON.stringify({
        name: "high-craft-site",
        dependencies: { next: "^15.1.0", react: "^19.0.0", gsap: "^3.12.7" },
        scripts: { build: "next build", start: "next start" }
      }),
      "CONSTITUTION.md": [
        "# Project Constitution",
        "",
        "| Field | Value |",
        "| --- | --- |",
        "| Domain | `web_app` |",
        "| Craft Tier | `high-craft` |",
        "| Visual Archetype | `product-stage` |"
      ].join("\n")
    });

    let capturedCraftAudit: boolean | undefined;
    let capturedSecAudit: boolean | undefined;

    const passRes = await verifyRuntimeExecution(
      {
        workspacePath: ws,
        mode: "web-ui",
        serverUrl: "http://127.0.0.1:4300",
        skipBuild: true,
        skipTests: true
      },
      {
        fetchFn: async () => ({
          status: 200,
          headers: {
            get: (name: string) => {
              const map: Record<string, string> = {
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
                "content-security-policy": "default-src 'self'; frame-ancestors 'none'"
              };
              return map[name.toLowerCase()] ?? null;
            }
          }
        }),
        discoverBrowser: () => ({
          found: true,
          executablePath: "/usr/bin/chromium",
          source: "os_standard",
          browserName: "chromium"
        }),
        probeUi: async (opts) => {
          capturedCraftAudit = opts.craftAudit;
          capturedSecAudit = opts.securityHeaderAudit;
          return {
            status: "PASS",
            baseUrl: opts.url,
            browser: {
              executablePath: "/usr/bin/chromium",
              source: "os_standard",
              browserName: "chromium"
            },
            routes: [
              {
                route: "/",
                url: `${opts.url}/`,
                finalUrl: `${opts.url}/`,
                status: "PASS",
                documentStatus: 200,
                hydrated: true,
                blankDom: false,
                horizontalOverflow: false,
                frameworkErrorOverlay: null,
                externalRedirectUrl: null,
                consoleErrors: [],
                runtimeExceptions: [],
                failedAssets: [],
                serverErrors: [],
                ignoredAuthOrFavicon: [],
                interactiveSmoke: {
                  enabled: true,
                  clickedCount: 1,
                  clickedLabels: ["Explore"],
                  skippedControls: [],
                  popupsClosed: 0
                },
                securityHeaders: {
                  xContentTypeOptions: "nosniff",
                  referrerPolicy: "strict-origin-when-cross-origin",
                  contentSecurityPolicy: "default-src 'self'; frame-ancestors 'none'",
                  xFrameOptions: null,
                  hasFrameProtection: true,
                  missingHeaders: [],
                  headerSource: "cdp"
                },
                craftTelemetry: {
                  enabled: true,
                  fontsStatus: "loaded",
                  fontsLoaded: true,
                  h1FontSizePx: 56,
                  bodyFontSizePx: 16,
                  headingScaleRatio: 3.5,
                  typographyHierarchyPassed: true,
                  scrollHeight: 2600,
                  innerHeight: 800,
                  sufficientScrollDepth: true,
                  scrollSteps: [
                    { targetRatio: 0.25, scrollY: 650, changedElementsCount: 2 },
                    { targetRatio: 0.5, scrollY: 1300, changedElementsCount: 2 },
                    { targetRatio: 0.85, scrollY: 2210, changedElementsCount: 1 }
                  ],
                  totalScrollDeltaElements: 5,
                  hasScrollProgression: true,
                  reducedMotionEmulated: true,
                  reducedMotionStuckCount: 0,
                  reducedMotionStuckSelectors: [],
                  reducedMotionPassed: true,
                  visibleImgCount: 3,
                  brokenImgCount: 0,
                  brokenImgSrcs: [],
                  mediaPassed: true
                },
                findings: [],
                durationMs: 42
              }
            ]
          };
        }
      }
    );

    expect(capturedCraftAudit).toBe(true);
    expect(capturedSecAudit).toBe(true);
    expect(passRes.verdict).toBe("PASS");
    expect(passRes.visualCraftTelemetry).toMatchObject({
      enabled: true,
      craftTier: "high-craft",
      passed: true
    });
    expect(passRes.securityHeadersAudit).toMatchObject({
      enforced: true,
      passed: true
    });
  });

  it("prevents false blocks on functional/minimal CONSTITUTION.md tiers while enforcing OWASP headers on functional", async () => {
    const functionalWs = makeTempWorkspace({
      "package.json": JSON.stringify({
        name: "saas-dashboard",
        dependencies: { next: "^15.1.0", react: "^19.0.0" },
        scripts: { start: "next start" }
      }),
      "CONSTITUTION.md": [
        "# Project Constitution",
        "| Domain | `web_app` |",
        "| Craft Tier | `functional` |"
      ].join("\n")
    });

    let funcCraftAudit: boolean | undefined;
    let funcSecAudit: boolean | undefined;

    const missingHeaderFunctional = await verifyRuntimeExecution(
      {
        workspacePath: functionalWs,
        mode: "web-ui",
        serverUrl: "http://127.0.0.1:4301",
        skipBuild: true,
        skipTests: true
      },
      {
        fetchFn: async () => ({ status: 200, headers: { get: () => null } }),
        discoverBrowser: () => ({
          found: true,
          executablePath: "/usr/bin/chromium",
          source: "os_standard",
          browserName: "chromium"
        }),
        probeUi: async (opts) => {
          funcCraftAudit = opts.craftAudit;
          funcSecAudit = opts.securityHeaderAudit;
          return {
            status: "FAIL",
            baseUrl: opts.url,
            browser: {
              executablePath: "/usr/bin/chromium",
              source: "os_standard",
              browserName: "chromium"
            },
            routes: [
              {
                route: "/",
                url: `${opts.url}/`,
                finalUrl: `${opts.url}/`,
                status: "FAIL",
                documentStatus: 200,
                hydrated: true,
                blankDom: false,
                horizontalOverflow: false,
                frameworkErrorOverlay: null,
                externalRedirectUrl: null,
                consoleErrors: [],
                runtimeExceptions: [],
                failedAssets: [],
                serverErrors: [],
                ignoredAuthOrFavicon: [],
                interactiveSmoke: {
                  enabled: true,
                  clickedCount: 0,
                  clickedLabels: [],
                  skippedControls: [],
                  popupsClosed: 0
                },
                findings: [
                  {
                    severity: "FAIL",
                    code: "SECURITY_HEADER_MISSING",
                    message: "Missing X-Content-Type-Options: nosniff, Referrer-Policy, Content-Security-Policy"
                  }
                ],
                durationMs: 10
              }
            ]
          };
        }
      }
    );

    expect(funcCraftAudit).toBeUndefined();
    expect(funcSecAudit).toBe(true);
    expect(missingHeaderFunctional.verdict).toBe("FAIL");
    expect(missingHeaderFunctional.visualCraftTelemetry).toMatchObject({
      enabled: false,
      craftTier: "functional",
      passed: true
    });
    expect(missingHeaderFunctional.securityHeadersAudit?.enforced).toBe(true);
    expect(missingHeaderFunctional.securityHeadersAudit?.passed).toBe(false);
  });
});
