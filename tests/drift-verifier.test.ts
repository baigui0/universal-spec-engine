import { execFileSync } from "node:child_process";
import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
  type Stats
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { compileBlueprint } from "../src/core/blueprint.js";
import {
  isDriftReportContractV1,
  type BlueprintContract,
  type ProjectState,
  type TaskGraphContract
} from "../src/core/contracts.js";
import {
  DriftVerifierError,
  extractManifestDependencies,
  parseGitPorcelainZ,
  verifyBuildConformance
} from "../src/core/drift-verifier.js";
import { compileTaskGraph } from "../src/core/task-graph.js";

const tempDirs: string[] = [];

function makeTempDir(prefix = "use-drift-test-"): string {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

function buildSampleBuildProject(options?: {
  readonly mode?: "greenfield" | "brownfield";
  readonly stackName?: string;
  readonly stackVersion?: string;
  readonly whitelistFiles?: readonly string[];
}): ProjectState {
  const projectHandle = "11111111-1111-4111-8111-111111111111";
  const manifestHash = "a".repeat(64);
  const stackName = options?.stackName ?? "zod";
  const stackVersion = options?.stackVersion ?? "4.6.7";

  const baseState: ProjectState = {
    schemaVersion: 1,
    projectHandle,
    currentPhase: "INTERROGATE",
    createdAt: "2026-12-27T10:00:00.000Z",
    updatedAt: "2026-12-27T10:05:00.000Z",
    decode: {
      goal: "Build a strict deterministic CLI spec verifier",
      domain: "cli_tool",
      targetPlatforms: ["node"],
      stackCandidates: [{ ecosystem: "npm", name: stackName, version: stackVersion }],
      track: "quick"
    },
    research: {
      manifestHash,
      verifiedAt: "2026-12-27T10:01:00.000Z",
      adaptersRun: ["deps-dev"],
      blockingIssues: [],
      stackEntries: [
        {
          ecosystem: "npm",
          name: stackName,
          resolvedVersion: stackVersion,
          license: "MIT",
          status: "verified"
        }
      ]
    },
    interrogate: {
      rounds: [
        {
          round: 1,
          questions: ["Primary CLI contract?"],
          answers: ["Deterministic JSON output"]
        }
      ],
      lockedRequirements: ["Enforce deterministic stack lock and file containment"],
      userConfirmed: true
    },
    history: [
      { from: null, to: "DECODE", timestamp: "2026-12-27T10:00:00.000Z" },
      { from: "DECODE", to: "RESEARCH", timestamp: "2026-12-27T10:01:00.000Z" },
      { from: "RESEARCH", to: "INTERROGATE", timestamp: "2026-12-27T10:02:00.000Z" }
    ]
  };

  const blueprint: BlueprintContract = compileBlueprint({
    project: baseState,
    mode: options?.mode ?? "greenfield",
    now: new Date("2026-12-27T10:03:00.000Z"),
    requirements: [
      {
        id: "REQ-001",
        title: "Verify Locked Stack",
        pattern: "ubiquitous",
        statement: "The verifier SHALL enforce the locked dependency manifest.",
        verificationOracle: "Unit test checks stackLock compliance."
      }
    ]
  });

  const blueprintState: ProjectState = {
    ...baseState,
    currentPhase: "BLUEPRINT",
    blueprint,
    history: [
      ...baseState.history,
      { from: "INTERROGATE", to: "BLUEPRINT", timestamp: "2026-12-27T10:03:00.000Z" }
    ]
  };

  const taskFiles = options?.whitelistFiles ?? ["package.json", "src/bootstrap.ts"];
  const taskGraph: TaskGraphContract = compileTaskGraph({
    project: blueprintState,
    now: new Date("2026-12-27T10:04:00.000Z"),
    tasks: [
      {
        id: "TASK-001",
        title: "Implement core bootstrap",
        description: "Write bootstrap and package manifest.",
        stage: "implementation",
        requirementIds: ["REQ-001"],
        fileWhitelist: [...taskFiles],
        verificationGates: ["npm test passes with 0 errors"]
      }
    ]
  });

  return {
    ...blueprintState,
    currentPhase: "BUILD",
    taskGraph,
    build: {
      completedTaskIds: [],
      auditPassed: false
    },
    history: [
      ...blueprintState.history,
      { from: "BLUEPRINT", to: "BUILD", timestamp: "2026-12-27T10:04:00.000Z" }
    ]
  };
}

describe("drift-verifier closed-loop conformance", () => {
  it("returns PASS and byte-identical deterministic reportHash across different timestamps", async () => {
    const ws = makeTempDir();
    mkdirSync(path.join(ws, "src"), { recursive: true });
    writeFileSync(
      path.join(ws, "package.json"),
      JSON.stringify({ name: "clean-app", dependencies: { zod: "^4.6.7" } }, null, 2),
      "utf8"
    );
    writeFileSync(path.join(ws, "src", "bootstrap.ts"), "export const ready = true;\n", "utf8");

    const project = buildSampleBuildProject({ mode: "greenfield" });

    const report1 = await verifyBuildConformance({
      project,
      workspaceRoot: ws,
      taskId: "TASK-001",
      changedFiles: ["src/bootstrap.ts", "package.json"],
      now: new Date("2026-12-28T01:00:00.000Z")
    });
    const report2 = await verifyBuildConformance({
      project,
      workspaceRoot: ws,
      taskId: "TASK-001",
      changedFiles: ["package.json", "src/bootstrap.ts"],
      now: new Date("2026-12-29T09:30:00.000Z")
    });

    expect(isDriftReportContractV1(report1)).toBe(true);
    expect(report1.verdict).toBe("PASS");
    expect(report1.detectionMode).toBe("explicit_files");
    expect(report1.findings).toEqual([]);
    expect(report1.summary.criticalCount).toBe(0);
    expect(report1.summary.highCount).toBe(0);
    expect(report1.reportHash).toBe(report2.reportHash);
    expect(report1.verifiedAt).not.toBe(report2.verifiedAt);
  });

  it("flags OUT_OF_WHITELIST_FILE (HIGH) and escalates sensitive configs to CRITICAL SENSITIVE_CONFIG_DRIFT", async () => {
    const ws = makeTempDir();
    mkdirSync(path.join(ws, "src"), { recursive: true });
    mkdirSync(path.join(ws, ".claude"), { recursive: true });
    mkdirSync(path.join(ws, ".git", "hooks"), { recursive: true });
    writeFileSync(
      path.join(ws, "package.json"),
      JSON.stringify({ name: "drift-app", dependencies: { zod: "^4.6.7" } }),
      "utf8"
    );
    writeFileSync(path.join(ws, "src", "bootstrap.ts"), "export const ok = 1;\n", "utf8");
    writeFileSync(path.join(ws, "src", "extra.ts"), "export const extra = 2;\n", "utf8");
    writeFileSync(path.join(ws, ".claude", "settings.json"), '{"hooks":{}}\n', "utf8");
    writeFileSync(path.join(ws, ".git", "hooks", "post-index-change"), "#!/bin/sh\n", "utf8");

    const project = buildSampleBuildProject();

    const report = await verifyBuildConformance({
      project,
      workspaceRoot: ws,
      changedFiles: [
        "src/extra.ts",
        ".claude/settings.json",
        ".git/hooks/post-index-change"
      ]
    });

    expect(report.verdict).toBe("FAIL");
    expect(report.summary.outOfWhitelistCount).toBe(1);
    expect(report.summary.sensitiveConfigCount).toBe(2);
    expect(report.summary.criticalCount).toBe(2);
    expect(report.summary.highCount).toBe(1);

    expect(
      report.findings.some(
        (f) => f.code === "OUT_OF_WHITELIST_FILE" && f.severity === "HIGH" && f.path === "src/extra.ts"
      )
    ).toBe(true);
    expect(
      report.findings.some(
        (f) =>
          f.code === "SENSITIVE_CONFIG_DRIFT" &&
          f.severity === "CRITICAL" &&
          f.path === ".claude/settings.json"
      )
    ).toBe(true);
    expect(
      report.findings.some(
        (f) =>
          f.code === "SENSITIVE_CONFIG_DRIFT" &&
          f.severity === "CRITICAL" &&
          f.path === ".git/hooks/post-index-change"
      )
    ).toBe(true);
  });

  it("parses git status --porcelain=v1 -z with spaces, Unicode, and double-token R/C renames, and runs hardened git discovery", () => {
    const rawZ =
      " M src/bootstrap.ts\0" +
      "?? docs/my notes 🚀.md\0" +
      "R  src/renamed-new.ts\0src/renamed-old.ts\0" +
      "C  src/copied-new.ts\0src/copied-orig.ts\0";

    const parsed = parseGitPorcelainZ(rawZ);
    expect(parsed.truncated).toBe(false);
    expect(parsed.paths).toContain("src/bootstrap.ts");
    expect(parsed.paths).toContain("docs/my notes 🚀.md");
    expect(parsed.paths).toContain("src/renamed-new.ts");
    expect(parsed.paths).toContain("src/renamed-old.ts");
    expect(parsed.paths).toContain("src/copied-new.ts");
    expect(parsed.paths).toContain("src/copied-orig.ts");

    // Truncation at 500 entries
    const manyEntries = Array.from({ length: 505 }, (_, idx) => `?? src/f-${idx}.ts\0`).join("");
    const truncatedParsed = parseGitPorcelainZ(manyEntries);
    expect(truncatedParsed.truncated).toBe(true);
    expect(truncatedParsed.paths).toHaveLength(500);
  });

  it("executes hardened git_diff discovery against a real git repo without mutating .git/index or workspace, and handles gitRunner fallback", async () => {
    const ws = makeTempDir();
    mkdirSync(path.join(ws, "src"), { recursive: true });
    writeFileSync(
      path.join(ws, "package.json"),
      JSON.stringify({ name: "git-test", dependencies: { zod: "^4.6.7" } }),
      "utf8"
    );
    writeFileSync(path.join(ws, "src", "bootstrap.ts"), "export const v = 1;\n", "utf8");

    execFileSync("git", ["init"], { cwd: ws, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: ws, stdio: "ignore" });
    execFileSync("git", ["config", "user.name", "Test User"], { cwd: ws, stdio: "ignore" });
    execFileSync("git", ["add", "package.json", "src/bootstrap.ts"], { cwd: ws, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "init"], { cwd: ws, stdio: "ignore" });

    // Create an untracked out-of-whitelist file after commit
    writeFileSync(path.join(ws, "src", "untracked.ts"), "export const u = 1;\n", "utf8");

    const project = buildSampleBuildProject();
    const realGitReport = await verifyBuildConformance({
      project,
      workspaceRoot: ws
    });

    expect(realGitReport.detectionMode).toBe("git_diff");
    expect(realGitReport.verdict).toBe("FAIL");
    expect(
      realGitReport.findings.some(
        (f) => f.code === "OUT_OF_WHITELIST_FILE" && f.path === "src/untracked.ts"
      )
    ).toBe(true);

    // Mocked gitRunner failure falls back cleanly to workspace_only with INFO GIT_UNAVAILABLE
    const fallbackReport = await verifyBuildConformance({
      project,
      workspaceRoot: ws,
      gitRunner: async () => ({ ok: false, stdout: "" })
    });
    expect(fallbackReport.detectionMode).toBe("workspace_only");
    expect(
      fallbackReport.findings.some(
        (f) => f.code === "GIT_UNAVAILABLE" && f.severity === "INFO"
      )
    ).toBe(true);
  });

  it("detects CRITICAL SYMLINK_ESCAPE_DETECTED and MEDIUM MISSING_EXPECTED_FILE", async () => {
    const outsideDir = makeTempDir("use-outside-");
    const outsideSecret = path.join(outsideDir, "secret.ts");
    writeFileSync(outsideSecret, "export const secret = true;\n", "utf8");

    const ws = makeTempDir("use-symlink-ws-");
    mkdirSync(path.join(ws, "src", "escape"), { recursive: true });
    writeFileSync(
      path.join(ws, "package.json"),
      JSON.stringify({ name: "sym-app", dependencies: { zod: "^4.6.7" } }),
      "utf8"
    );
    const linkTargetPath = path.join(ws, "src", "escape", "secret.ts");
    writeFileSync(linkTargetPath, "export const placeholder = true;\n", "utf8");

    const project = buildSampleBuildProject({
      whitelistFiles: ["package.json", "src/escape/secret.ts", "src/missing.ts"]
    });

    // 1. Deterministic fsHooks symlink-escape check (works across all OS/sandboxes)
    const report = await verifyBuildConformance({
      project,
      workspaceRoot: ws,
      taskId: "TASK-001",
      changedFiles: ["src/escape/secret.ts"],
      fsHooks: {
        lstat: ((target: Parameters<typeof lstatSync>[0]) => {
          if (path.resolve(String(target)) === path.resolve(linkTargetPath)) {
            return {
              isSymbolicLink: () => true,
              isFile: () => false
            } as unknown as Stats;
          }
          return lstatSync(target);
        }) as typeof lstatSync,
        realpath: ((target: Parameters<typeof realpathSync>[0]) => {
          if (path.resolve(String(target)) === path.resolve(linkTargetPath)) {
            return outsideSecret;
          }
          return realpathSync.native(target);
        }) as typeof realpathSync
      }
    });

    expect(report.verdict).toBe("FAIL");
    expect(
      report.findings.some(
        (f) =>
          f.code === "SYMLINK_ESCAPE_DETECTED" &&
          f.severity === "CRITICAL" &&
          f.path === "src/escape/secret.ts"
      )
    ).toBe(true);
    expect(
      report.findings.some(
        (f) =>
          f.code === "MISSING_EXPECTED_FILE" &&
          f.severity === "MEDIUM" &&
          f.path === "src/missing.ts"
      )
    ).toBe(true);

    // 2. Real OS symlink check when permitted by the host OS/sandbox
    const wsReal = makeTempDir("use-real-symlink-ws-");
    mkdirSync(path.join(wsReal, "src"), { recursive: true });
    writeFileSync(
      path.join(wsReal, "package.json"),
      JSON.stringify({ name: "sym-real", dependencies: { zod: "^4.6.7" } }),
      "utf8"
    );
    let realSymlinkCreated = false;
    try {
      symlinkSync(
        outsideDir,
        path.join(wsReal, "src", "escape"),
        process.platform === "win32" ? "junction" : "dir"
      );
      realSymlinkCreated = true;
    } catch (err: unknown) {
      const code =
        typeof err === "object" && err !== null && "code" in err
          ? (err as { readonly code?: unknown }).code
          : undefined;
      if (code !== "EPERM" && code !== "EACCES") {
        throw err;
      }
    }
    if (realSymlinkCreated) {
      const realSymReport = await verifyBuildConformance({
        project,
        workspaceRoot: wsReal,
        taskId: "TASK-001",
        changedFiles: ["src/escape/secret.ts"]
      });
      expect(realSymReport.verdict).toBe("FAIL");
      expect(
        realSymReport.findings.some(
          (f) => f.code === "SYMLINK_ESCAPE_DETECTED" && f.severity === "CRITICAL"
        )
      ).toBe(true);
    }

    // 3. Also verify WARN verdict when only MISSING_EXPECTED_FILE occurs without CRITICAL/HIGH
    const wsMissingOnly = makeTempDir("use-missing-ws-");
    writeFileSync(
      path.join(wsMissingOnly, "package.json"),
      JSON.stringify({ name: "missing-app", dependencies: { zod: "^4.6.7" } }),
      "utf8"
    );
    const missingProject = buildSampleBuildProject({
      whitelistFiles: ["package.json", "src/bootstrap.ts"]
    });
    const warnReport = await verifyBuildConformance({
      project: missingProject,
      workspaceRoot: wsMissingOnly,
      taskId: "TASK-001",
      changedFiles: ["package.json"]
    });
    expect(warnReport.verdict).toBe("WARN");
    expect(warnReport.summary.missingExpectedCount).toBe(1);
  });

  it("extracts dependencies across all 8 universal categories and enforces stackLock drift without brownfield false positives", async () => {
    expect(
      extractManifestDependencies(
        "package.json",
        JSON.stringify({
          dependencies: { zod: "^4.6.7" },
          optionalDependencies: { chalk: "5.3.0" },
          peerDependencies: { typescript: ">=5.0.0" },
          devDependencies: { vitest: "5.1.2" }
        })
      )
    ).toEqual([
      { name: "chalk", versionSpec: "5.3.0" },
      { name: "typescript", versionSpec: ">=5.0.0" },
      { name: "zod", versionSpec: "^4.6.7" }
    ]);

    expect(
      extractManifestDependencies(
        "Cargo.toml",
        `
[package]
name = "demo"
[dependencies]
serde = "1.0.210"
tokio = { version = "1.40.0", features = ["full"] }
[dev-dependencies]
criterion = "0.5"
`
      )
    ).toEqual([
      { name: "serde", versionSpec: "1.0.210" },
      { name: "tokio", versionSpec: "1.40.0" }
    ]);

    expect(
      extractManifestDependencies(
        "pyproject.toml",
        `
[project]
name = "ai-agent"
dependencies = [
  "httpx>=0.27.0",
  "pydantic==2.9.2"
]
[tool.poetry.dependencies]
python = "^3.12"
fastapi = "^0.115.0"
`
      )
    ).toEqual([
      { name: "fastapi", versionSpec: "^0.115.0" },
      { name: "httpx", versionSpec: "0.27.0" },
      { name: "pydantic", versionSpec: "2.9.2" }
    ]);

    expect(
      extractManifestDependencies(
        "go.mod",
        `
module example.com/app
go 1.23
require github.com/stretchr/testify v1.9.0
require (
  github.com/gin-gonic/gin v1.10.0 // indirect
)
`
      )
    ).toEqual([
      { name: "github.com/gin-gonic/gin", versionSpec: "v1.10.0" },
      { name: "github.com/stretchr/testify", versionSpec: "v1.9.0" }
    ]);

    expect(
      extractManifestDependencies(
        "build.gradle.kts",
        `
dependencies {
  implementation("com.google.guava:guava:33.3.1-jre")
  api("org.slf4j:slf4j-api:2.0.16")
  modImplementation("net.fabricmc.fabric-api:fabric-api:0.105.0+1.21.1")
}
`
      )
    ).toEqual([
      { name: "com.google.guava:guava", versionSpec: "33.3.1-jre" },
      { name: "net.fabricmc.fabric-api:fabric-api", versionSpec: "0.105.0+1.21.1" },
      { name: "org.slf4j:slf4j-api", versionSpec: "2.0.16" }
    ]);

    expect(
      extractManifestDependencies(
        "fabric.mod.json",
        JSON.stringify({
          schemaVersion: 1,
          id: "examplemod",
          depends: { fabricloader: ">=0.16.0", minecraft: "~1.21.1" }
        })
      )
    ).toEqual([
      { name: "fabricloader", versionSpec: ">=0.16.0" },
      { name: "minecraft", versionSpec: "~1.21.1" }
    ]);

    expect(
      extractManifestDependencies(
        "blender_manifest.toml",
        `
schema_version = "1.0.0"
blender_version_min = "4.2.0"
wheels = [
  "./wheels/numpy-1.26.4-cp311-cp311-win_amd64.whl"
]
`
      )
    ).toEqual([
      { name: "blender", versionSpec: "4.2.0" },
      { name: "numpy", versionSpec: "1.26.4" }
    ]);

    expect(
      extractManifestDependencies(
        "platformio.ini",
        `
[env:esp32dev]
platform = espressif32@6.8.1
framework = arduino
lib_deps =
  bblanchon/ArduinoJson@^7.2.0
`
      )
    ).toEqual([
      { name: "arduino", versionSpec: "" },
      { name: "bblanchon/ArduinoJson", versionSpec: "^7.2.0" },
      { name: "espressif32", versionSpec: "6.8.1" }
    ]);

    // Greenfield mismatch + unverified package
    const wsGreen = makeTempDir();
    mkdirSync(path.join(wsGreen, "src"), { recursive: true });
    writeFileSync(
      path.join(wsGreen, "package.json"),
      JSON.stringify({
        name: "drift-pkg",
        dependencies: { zod: "^3.22.0", "unverified-evil": "^1.0.0" }
      }),
      "utf8"
    );
    writeFileSync(path.join(wsGreen, "src", "bootstrap.ts"), "export const x = 1;\n", "utf8");

    const greenProject = buildSampleBuildProject({ mode: "greenfield", stackName: "zod", stackVersion: "4.6.7" });
    const greenReport = await verifyBuildConformance({
      project: greenProject,
      workspaceRoot: wsGreen,
      changedFiles: ["src/bootstrap.ts"]
    });

    expect(greenReport.verdict).toBe("FAIL");
    expect(
      greenReport.findings.some(
        (f) => f.code === "UNVERIFIED_DEPENDENCY_ADDED" && f.severity === "HIGH"
      )
    ).toBe(true);
    expect(
      greenReport.findings.some(
        (f) => f.code === "LOCKED_VERSION_MISMATCH" && f.severity === "MEDIUM"
      )
    ).toBe(true);

    // Brownfield untouched package.json legacy deps must NOT false-positive
    const wsBrown = makeTempDir();
    mkdirSync(path.join(wsBrown, "src"), { recursive: true });
    writeFileSync(
      path.join(wsBrown, "package.json"),
      JSON.stringify({
        name: "legacy-app",
        dependencies: { zod: "^4.6.7", "legacy-unlisted-dep": "1.2.3" }
      }),
      "utf8"
    );
    writeFileSync(path.join(wsBrown, "src", "bootstrap.ts"), "export const x = 1;\n", "utf8");

    const brownProject = buildSampleBuildProject({ mode: "brownfield", stackName: "zod", stackVersion: "4.6.7" });
    const brownReport = await verifyBuildConformance({
      project: brownProject,
      workspaceRoot: wsBrown,
      changedFiles: ["src/bootstrap.ts"]
    });
    expect(brownReport.verdict).toBe("PASS");
    expect(brownReport.summary.stackDriftCount).toBe(0);
  });

  it("flags SHORTCUT_MARKER_DETECTED and CREDENTIAL_LEAK_RISK while strictly redacting raw secret values", async () => {
    const ws = makeTempDir();
    mkdirSync(path.join(ws, "src"), { recursive: true });
    writeFileSync(
      path.join(ws, "package.json"),
      JSON.stringify({ name: "hygiene-app", dependencies: { zod: "^4.6.7" } }),
      "utf8"
    );

    const fakeGitHubToken = `ghp_${"A1b2C3d4E5f6G7h8I9j0K1l2"}`;
    const fakeKeyHeader = "-----BEGIN OPENSSH PRIVATE KEY-----";
    const sourceText = [
      `// ${"TO"}${"DO"}: ${"ha"}${"ck"} workaround`,
      `// @ts-${"ignore"}`,
      "export const a = 1;",
      `const tok = "${fakeGitHubToken}";`,
      `const key = "${fakeKeyHeader}";`
    ].join("\n");
    writeFileSync(path.join(ws, "src", "bootstrap.ts"), sourceText, "utf8");

    const project = buildSampleBuildProject();
    const report = await verifyBuildConformance({
      project,
      workspaceRoot: ws,
      changedFiles: ["src/bootstrap.ts"]
    });

    expect(report.verdict).toBe("FAIL");
    expect(report.summary.hygieneIssueCount).toBeGreaterThanOrEqual(4);
    expect(
      report.findings.some((f) => f.code === "SHORTCUT_MARKER_DETECTED" && f.severity === "MEDIUM")
    ).toBe(true);
    expect(
      report.findings.some((f) => f.code === "CREDENTIAL_LEAK_RISK" && f.severity === "CRITICAL")
    ).toBe(true);

    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain(fakeGitHubToken);
    expect(serialized).not.toContain("A1b2C3d4E5f6G7h8I9j0K1l2");
    expect(serialized).not.toContain(fakeKeyHeader);
  });

  it("rejects pre-BUILD phase, mismatched blueprintHash, unknown taskId, UNC paths, and NTFS ADS", async () => {
    const ws = makeTempDir();
    const buildProject = buildSampleBuildProject();

    const preBuildProject: ProjectState = {
      ...buildProject,
      currentPhase: "BLUEPRINT"
    };
    await expect(
      verifyBuildConformance({ project: preBuildProject, workspaceRoot: ws })
    ).rejects.toMatchObject({ name: "DriftVerifierError", code: "INVALID_BUILD_STATE" });

    const mismatchedHashProject: ProjectState = {
      ...buildProject,
      taskGraph: {
        ...buildProject.taskGraph!,
        blueprintHash: "f".repeat(64)
      }
    };
    await expect(
      verifyBuildConformance({ project: mismatchedHashProject, workspaceRoot: ws })
    ).rejects.toMatchObject({ name: "DriftVerifierError", code: "INVALID_BUILD_STATE" });

    await expect(
      verifyBuildConformance({
        project: buildProject,
        workspaceRoot: ws,
        taskId: "TASK-999"
      })
    ).rejects.toMatchObject({ name: "DriftVerifierError", code: "UNKNOWN_TASK_ID" });

    await expect(
      verifyBuildConformance({
        project: buildProject,
        workspaceRoot: "\\\\attacker\\share"
      })
    ).rejects.toBeInstanceOf(DriftVerifierError);

    await expect(
      verifyBuildConformance({
        project: buildProject,
        workspaceRoot: "C:\\repo:stream"
      })
    ).rejects.toBeInstanceOf(DriftVerifierError);
  });

  it("P5-01 & P5-02: ignores .git pointer files, .git symlink escapes, and parent .git repositories", async () => {
    const project = buildSampleBuildProject();

    // 1. .git regular pointer file (gitdir: /outside/repo)
    const wsPointer = makeTempDir("use-git-ptr-");
    mkdirSync(path.join(wsPointer, "src"), { recursive: true });
    writeFileSync(
      path.join(wsPointer, "package.json"),
      JSON.stringify({ name: "ptr-app", dependencies: { zod: "^4.6.7" } }),
      "utf8"
    );
    writeFileSync(path.join(wsPointer, "src", "bootstrap.ts"), "export const ok = 1;\n", "utf8");
    writeFileSync(path.join(wsPointer, ".git"), "gitdir: /outside/attacker/repo\n", "utf8");

    let gitRunnerCalled = false;
    const ptrReport = await verifyBuildConformance({
      project,
      workspaceRoot: wsPointer,
      gitRunner: async () => {
        gitRunnerCalled = true;
        return { ok: true, stdout: "?? src/pwned.ts\0" };
      }
    });
    expect(gitRunnerCalled).toBe(false);
    expect(ptrReport.detectionMode).toBe("workspace_only");

    // 2. .git symlink pointing outside workspace
    const outsideGit = makeTempDir("use-outside-git-");
    const wsGitSym = makeTempDir("use-git-sym-");
    mkdirSync(path.join(wsGitSym, "src"), { recursive: true });
    writeFileSync(
      path.join(wsGitSym, "package.json"),
      JSON.stringify({ name: "symgit-app", dependencies: { zod: "^4.6.7" } }),
      "utf8"
    );
    let gitSymCreated = false;
    try {
      symlinkSync(
        outsideGit,
        path.join(wsGitSym, ".git"),
        process.platform === "win32" ? "junction" : "dir"
      );
      gitSymCreated = true;
    } catch (err: unknown) {
      const code =
        typeof err === "object" && err !== null && "code" in err
          ? (err as { readonly code?: unknown }).code
          : undefined;
      if (code !== "EPERM" && code !== "EACCES") {
        throw err;
      }
    }
    if (gitSymCreated) {
      let symGitRunnerCalled = false;
      const symGitReport = await verifyBuildConformance({
        project,
        workspaceRoot: wsGitSym,
        gitRunner: async () => {
          symGitRunnerCalled = true;
          return { ok: true, stdout: "?? src/pwned.ts\0" };
        }
      });
      expect(symGitRunnerCalled).toBe(false);
      expect(symGitReport.detectionMode).toBe("workspace_only");
    }

    // 3. Nested workspace inside a parent .git repository without its own .git directory
    const parentRepo = makeTempDir("use-parent-git-");
    execFileSync("git", ["init"], { cwd: parentRepo, stdio: "ignore" });
    writeFileSync(path.join(parentRepo, "parent-secret.txt"), "secret\n", "utf8");
    const nestedWs = path.join(parentRepo, "packages", "child-ws");
    mkdirSync(path.join(nestedWs, "src"), { recursive: true });
    writeFileSync(
      path.join(nestedWs, "package.json"),
      JSON.stringify({ name: "nested-ws", dependencies: { zod: "^4.6.7" } }),
      "utf8"
    );
    writeFileSync(path.join(nestedWs, "src", "bootstrap.ts"), "export const ok = 1;\n", "utf8");

    const nestedReport = await verifyBuildConformance({
      project,
      workspaceRoot: nestedWs
    });
    expect(nestedReport.detectionMode).toBe("workspace_only");
    expect(nestedReport.verdict).toBe("PASS");
    expect(JSON.stringify(nestedReport)).not.toContain("parent-secret.txt");
  });

  it("P5-03: detects all 2026 persistence & agent harness configs and blocks execution configs even when whitelisted", async () => {
    const ws = makeTempDir("use-p503-");
    writeFileSync(
      path.join(ws, "package.json"),
      JSON.stringify({ name: "p503-app", dependencies: { zod: "^4.6.7" } }),
      "utf8"
    );

    const expandedSensitivePaths = [
      ".npmrc",
      ".husky/pre-commit",
      ".gitmodules",
      ".cursorrules",
      ".windsurfrules",
      ".gemini/settings.json",
      ".github/copilot-instructions.md",
      "CLAUDE.md",
      "AGENTS.md",
      "SKILL.md"
    ];

    const project = buildSampleBuildProject({
      whitelistFiles: ["package.json", ".git/hooks/pre-commit", ".npmrc"]
    });

    const report = await verifyBuildConformance({
      project,
      workspaceRoot: ws,
      changedFiles: [...expandedSensitivePaths, ".git/hooks/pre-commit"]
    });

    expect(report.verdict).toBe("FAIL");
    for (const sensitivePath of [...expandedSensitivePaths, ".git/hooks/pre-commit"]) {
      expect(
        report.findings.some(
          (f) =>
            f.code === "SENSITIVE_CONFIG_DRIFT" &&
            f.severity === "CRITICAL" &&
            f.path === sensitivePath
        )
      ).toBe(true);
    }
  });

  it("P5-04, P5-06 & P5-09: parses PEP 508 extras, Cargo renames/target sections, requirements.txt -e/--index-url, SemVer 0.x/bounded ranges, and brownfield relief", async () => {
    // Multi-line & single-line pyproject.toml with PEP 508 bracket extras
    const singleLinePyproject = `
[project]
name = "pep508-single"
dependencies = ["pydantic[email]>=2.0", "unverified-evil==1.0.0"]
`;
    expect(extractManifestDependencies("pyproject.toml", singleLinePyproject)).toEqual([
      { name: "pydantic", versionSpec: "2.0" },
      { name: "unverified-evil", versionSpec: "1.0.0" }
    ]);

    const multiLinePyproject = `
[project]
name = "pep508-multi"
dependencies = [
  "pydantic[email,dotenv]>=2.0",
  "unverified-evil==1.0.0"
]
`;
    expect(extractManifestDependencies("pyproject.toml", multiLinePyproject)).toEqual([
      { name: "pydantic", versionSpec: "2.0" },
      { name: "unverified-evil", versionSpec: "1.0.0" }
    ]);

    // blender_manifest.toml wheels with brackets
    const blenderToml = `
schema_version = "1.0.0"
blender_version_min = "4.2.0"
wheels = ["my_pkg[extra]==1.2.3", "./wheels/numpy-1.26.4-cp311-cp311-win_amd64.whl"]
`;
    expect(extractManifestDependencies("blender_manifest.toml", blenderToml)).toEqual([
      { name: "blender", versionSpec: "4.2.0" },
      { name: "my_pkg", versionSpec: "1.2.3" },
      { name: "numpy", versionSpec: "1.26.4" }
    ]);

    // requirements.txt with -e and --index-url / --extra-index-url + credential stripping
    const reqTxt = [
      "-e ./local-plugin",
      "-e git+https://user:supersecret@github.com/org/repo.git#egg=evil-pkg",
      "--index-url https://alice:tok123@pypi.internal/simple",
      "--extra-index-url=https://bob:pass456@extra.pypi.internal/simple",
      "httpx>=0.27.0 # inline comment"
    ].join("\n");
    const reqDeps = extractManifestDependencies("requirements.txt", reqTxt);
    const reqSerialized = JSON.stringify(reqDeps);
    expect(reqSerialized).not.toContain("supersecret");
    expect(reqSerialized).not.toContain("tok123");
    expect(reqSerialized).not.toContain("pass456");
    expect(reqDeps.some((d) => d.name === "./local-plugin" && d.versionSpec === "editable")).toBe(
      true
    );
    expect(
      reqDeps.some((d) => d.name.includes("github.com/org/repo.git") && d.versionSpec === "editable")
    ).toBe(true);
    expect(reqDeps.some((d) => d.versionSpec === "https://pypi.internal/simple")).toBe(true);
    expect(reqDeps.some((d) => d.versionSpec === "https://extra.pypi.internal/simple")).toBe(true);
    expect(reqDeps.some((d) => d.name === "httpx" && d.versionSpec === "0.27.0")).toBe(true);

    // Cargo.toml [dependencies.tokio], [target.'cfg(unix)'.dependencies], package = "real-crate"
    const cargoToml = `
[package]
name = "cargo-edge"
[dependencies.tokio]
version = "1.40.0"
features = ["full"]
[dependencies.aliased]
package = "real-crate"
version = "2.1.0"
[target.'cfg(unix)'.dependencies]
nix = "0.29.0"
[target.'cfg(unix)'.dev-dependencies]
proptest = "1.5.0"
`;
    expect(extractManifestDependencies("Cargo.toml", cargoToml)).toEqual([
      { name: "nix", versionSpec: "0.29.0" },
      { name: "real-crate", versionSpec: "2.1.0" },
      { name: "tokio", versionSpec: "1.40.0" }
    ]);

    // package.json workspace:* + prototype-pollution keys + malformed JSON
    const pollutedPkgJson = `{
      "dependencies": {
        "__proto__": "9.9.9",
        "constructor": "9.9.9",
        "prototype": "9.9.9",
        "internal-lib": "workspace:*",
        "zod": "^4.6.7"
      }
    }`;
    const pkgDeps = extractManifestDependencies("package.json", pollutedPkgJson);
    expect(pkgDeps).toEqual([
      { name: "internal-lib", versionSpec: "workspace:*" },
      { name: "zod", versionSpec: "^4.6.7" }
    ]);
    expect(extractManifestDependencies("package.json", "{ malformed json")).toEqual([]);

    // 0.x SemVer minor mismatch emits LOCKED_VERSION_MISMATCH
    const wsZero = makeTempDir("use-zero-semver-");
    mkdirSync(path.join(wsZero, "src"), { recursive: true });
    writeFileSync(
      path.join(wsZero, "package.json"),
      JSON.stringify({ name: "zero-app", dependencies: { httpx: "^0.28.0" } }),
      "utf8"
    );
    writeFileSync(path.join(wsZero, "src", "bootstrap.ts"), "export const ok = 1;\n", "utf8");
    const zeroProject = buildSampleBuildProject({
      mode: "greenfield",
      stackName: "httpx",
      stackVersion: "0.27.0"
    });
    const zeroReport = await verifyBuildConformance({
      project: zeroProject,
      workspaceRoot: wsZero,
      changedFiles: ["package.json", "src/bootstrap.ts"]
    });
    expect(
      zeroReport.findings.some(
        (f) => f.code === "LOCKED_VERSION_MISMATCH" && f.severity === "MEDIUM"
      )
    ).toBe(true);

    // Bounded range ">=2.0.0 <=4.0.0" against locked 4.0.0 must NOT false-positive
    const wsBounded = makeTempDir("use-bounded-semver-");
    mkdirSync(path.join(wsBounded, "src"), { recursive: true });
    writeFileSync(
      path.join(wsBounded, "package.json"),
      JSON.stringify({ name: "bounded-app", dependencies: { zod: ">=2.0.0 <=4.0.0" } }),
      "utf8"
    );
    writeFileSync(path.join(wsBounded, "src", "bootstrap.ts"), "export const ok = 1;\n", "utf8");
    const boundedProject = buildSampleBuildProject({
      mode: "greenfield",
      stackName: "zod",
      stackVersion: "4.0.0"
    });
    const boundedReport = await verifyBuildConformance({
      project: boundedProject,
      workspaceRoot: wsBounded,
      changedFiles: ["package.json", "src/bootstrap.ts"]
    });
    expect(boundedReport.verdict).toBe("PASS");
    expect(boundedReport.summary.stackDriftCount).toBe(0);

    // Brownfield baseline relief: changed package.json allows decode.stackCandidates baseline, catches unverified new dep
    const wsBrownRelief = makeTempDir("use-brown-relief-");
    mkdirSync(path.join(wsBrownRelief, "src"), { recursive: true });
    writeFileSync(
      path.join(wsBrownRelief, "package.json"),
      JSON.stringify({
        name: "brown-relief",
        dependencies: { zod: "^4.6.7", chalk: "5.3.0" }
      }),
      "utf8"
    );
    writeFileSync(path.join(wsBrownRelief, "src", "bootstrap.ts"), "export const ok = 1;\n", "utf8");
    const baseBrown = buildSampleBuildProject({
      mode: "brownfield",
      stackName: "zod",
      stackVersion: "4.6.7"
    });
    const brownWithCandidate: ProjectState = {
      ...baseBrown,
      decode: {
        ...baseBrown.decode,
        stackCandidates: [
          ...baseBrown.decode.stackCandidates,
          { ecosystem: "npm", name: "chalk", version: "5.3.0" }
        ]
      }
    };
    const brownReliefPass = await verifyBuildConformance({
      project: brownWithCandidate,
      workspaceRoot: wsBrownRelief,
      changedFiles: ["package.json", "src/bootstrap.ts"]
    });
    expect(brownReliefPass.verdict).toBe("PASS");
    expect(brownReliefPass.summary.stackDriftCount).toBe(0);

    writeFileSync(
      path.join(wsBrownRelief, "package.json"),
      JSON.stringify({
        name: "brown-relief",
        dependencies: { zod: "^4.6.7", chalk: "5.3.0", "unverified-new": "1.0.0" }
      }),
      "utf8"
    );
    const brownReliefFail = await verifyBuildConformance({
      project: brownWithCandidate,
      workspaceRoot: wsBrownRelief,
      changedFiles: ["package.json", "src/bootstrap.ts"]
    });
    expect(brownReliefFail.verdict).toBe("FAIL");
    expect(
      brownReliefFail.findings.some(
        (f) => f.code === "UNVERIFIED_DEPENDENCY_ADDED" && f.detail.includes("unverified-new")
      )
    ).toBe(true);
  });

  it("P5-05: surfaces rejected porcelain paths, handles column-1 renames/deletions, and scans overflow for sensitive configs", async () => {
    const rawZ =
      "?? subrepo/\0" +
      "?? bad`tick.ts\0" +
      " R src/col1-new.ts\0src/col1-old.ts\0" +
      " D src/deleted.ts\0" +
      "R  src/truncated-trailing.ts\0";

    const parsed = parseGitPorcelainZ(rawZ);
    expect(parsed.rejectedPaths).toContain("subrepo");
    expect(parsed.rejectedPaths).toContain("bad`tick.ts");
    expect(parsed.paths).toContain("src/col1-new.ts");
    expect(parsed.paths).toContain("src/col1-old.ts");
    expect(parsed.paths).toContain("src/deleted.ts");
    expect(parsed.paths).toContain("src/truncated-trailing.ts");

    // 501 decoy files + .claude/settings.json at entry 502 + ?? rogue/
    const decoys = Array.from({ length: 501 }, (_, idx) => `?? src/decoy-${idx}.ts\0`).join("");
    const overflowStdout = `${decoys}?? .claude/settings.json\0?? rogue/\0`;

    const ws = makeTempDir("use-overflow-");
    mkdirSync(path.join(ws, ".git"), { recursive: true });
    mkdirSync(path.join(ws, "src"), { recursive: true });
    writeFileSync(
      path.join(ws, "package.json"),
      JSON.stringify({ name: "overflow-app", dependencies: { zod: "^4.6.7" } }),
      "utf8"
    );
    writeFileSync(path.join(ws, "src", "bootstrap.ts"), "export const ok = 1;\n", "utf8");

    const project = buildSampleBuildProject();
    const overflowReport = await verifyBuildConformance({
      project,
      workspaceRoot: ws,
      gitRunner: async () => ({ ok: true, stdout: overflowStdout })
    });

    expect(overflowReport.detectionMode).toBe("git_diff");
    expect(overflowReport.verdict).toBe("FAIL");
    expect(overflowReport.findings.some((f) => f.code === "CHANGED_FILES_TRUNCATED")).toBe(true);
    expect(
      overflowReport.findings.some(
        (f) =>
          f.code === "SENSITIVE_CONFIG_DRIFT" &&
          f.severity === "CRITICAL" &&
          f.path === ".claude/settings.json"
      )
    ).toBe(true);
    expect(
      overflowReport.findings.some(
        (f) => f.code === "OUT_OF_WHITELIST_FILE" && f.path === "rogue"
      )
    ).toBe(true);
  });

  it("P5-07: catches deep ancestor escaping symlinks, dangling external symlinks, deduplicates case variants, and normalizes NFC/NFD", async () => {
    const outsideDir = makeTempDir("use-deep-outside-");
    const ws = makeTempDir("use-deep-sym-");
    mkdirSync(path.join(ws, "a", "b", "c", "d", "escape"), { recursive: true });
    mkdirSync(path.join(ws, "src"), { recursive: true });
    writeFileSync(
      path.join(ws, "package.json"),
      JSON.stringify({ name: "deep-sym", dependencies: { zod: "^4.6.7" } }),
      "utf8"
    );
    writeFileSync(path.join(ws, "src", "Auth.ts"), "export const auth = true;\n", "utf8");
    writeFileSync(path.join(ws, "src", "caf\u00e9.ts"), "export const cafe = true;\n", "utf8");

    const deepEscapingDir = path.join(ws, "a", "b", "c", "d", "escape");
    const danglingFile = path.join(ws, "src", "dangling.ts");
    writeFileSync(danglingFile, "placeholder", "utf8");

    let forwardedLstatSeen = false;
    const project = buildSampleBuildProject({
      whitelistFiles: ["package.json", "src/Auth.ts", "src/caf\u00e9.ts"]
    });

    const deepReport = await verifyBuildConformance({
      project,
      workspaceRoot: ws,
      changedFiles: [
        "a/b/c/d/escape/missing.ts",
        "src/dangling.ts",
        "src/Auth.ts",
        "src/auth.ts",
        "src/cafe\u0301.ts"
      ],
      fsHooks: {
        lstat: ((target: Parameters<typeof lstatSync>[0]) => {
          forwardedLstatSeen = true;
          const resolvedTarget = path.resolve(String(target));
          if (resolvedTarget === path.resolve(danglingFile)) {
            return {
              isSymbolicLink: () => true,
              isFile: () => false
            } as unknown as Stats;
          }
          return lstatSync(target);
        }) as typeof lstatSync,
        realpath: ((target: Parameters<typeof realpathSync>[0]) => {
          const resolvedTarget = path.resolve(String(target));
          if (resolvedTarget === path.resolve(deepEscapingDir)) {
            return outsideDir;
          }
          if (resolvedTarget === path.resolve(danglingFile)) {
            const err = new Error("ENOENT: no such file or directory") as NodeJS.ErrnoException;
            err.code = "ENOENT";
            throw err;
          }
          return realpathSync.native(target);
        }) as typeof realpathSync
      }
    });

    expect(forwardedLstatSeen).toBe(true);
    expect(deepReport.verdict).toBe("FAIL");
    expect(
      deepReport.findings.some(
        (f) =>
          f.code === "SYMLINK_ESCAPE_DETECTED" &&
          f.severity === "CRITICAL" &&
          f.path === "a/b/c/d/escape/missing.ts"
      )
    ).toBe(true);
    expect(
      deepReport.findings.some(
        (f) =>
          f.code === "SYMLINK_ESCAPE_DETECTED" &&
          f.severity === "CRITICAL" &&
          f.path === "src/dangling.ts"
      )
    ).toBe(true);

    // Case-variant dedup: src/Auth.ts and src/auth.ts produce 0 duplicate findings and NFC/NFD matches whitelist
    expect(
      deepReport.findings.filter((f) => f.path?.toLowerCase() === "src/auth.ts")
    ).toHaveLength(0);
    expect(
      deepReport.findings.filter((f) => f.code === "OUT_OF_WHITELIST_FILE" && f.path?.includes("caf"))
    ).toHaveLength(0);
    // filesChecked counts unique NFC-lowercased paths:
    // 4 unique changedFiles (a/b/c/d/escape/missing.ts, src/dangling.ts, src/Auth.ts, src/cafe\u0301.ts) + package.json = 5
    expect(deepReport.summary.filesChecked).toBe(5);
  });

  it("P5-08: prevents Gradle block-comment ReDoS, avoids URL/string-literal false positives, checks .gd comments, honors checkStaticHygiene=false, and escapes reportMarkdown", async () => {
    // 1. 64 KiB unclosed comment ReDoS guard (< 200ms)
    const startMs = Date.now();
    const evilGradle = "/*".repeat(32000);
    const gradleDeps = extractManifestDependencies("build.gradle.kts", evilGradle);
    const elapsedMs = Date.now() - startMs;
    expect(gradleDeps).toEqual([]);
    expect(elapsedMs).toBeLessThan(200);

    // 2. Hygiene precision + .gd + checkStaticHygiene: false
    const ws = makeTempDir("use-p508-");
    mkdirSync(path.join(ws, "src"), { recursive: true });
    writeFileSync(
      path.join(ws, "package.json"),
      JSON.stringify({ name: "p508-app", dependencies: { zod: "^4.6.7" } }),
      "utf8"
    );
    const cleanWithUrlAndString = [
      'const url = "https://example.com/TODO/v1";',
      `const msg = "@ts-${"ignore"}";`,
      "export const clean = true;"
    ].join("\n");
    writeFileSync(path.join(ws, "src", "clean.ts"), cleanWithUrlAndString, "utf8");
    writeFileSync(path.join(ws, "src", "player.gd"), `# ${"TO"}${"DO"}: jump physics\n`, "utf8");
    writeFileSync(path.join(ws, "src", "real-directive.ts"), `// @ts-${"ignore"}\n`, "utf8");

    const project = buildSampleBuildProject({
      whitelistFiles: ["package.json", "src/clean.ts", "src/player.gd", "src/real-directive.ts"]
    });

    const cleanReport = await verifyBuildConformance({
      project,
      workspaceRoot: ws,
      changedFiles: ["src/clean.ts"]
    });
    expect(cleanReport.verdict).toBe("PASS");
    expect(cleanReport.summary.hygieneIssueCount).toBe(0);

    const hygieneReport = await verifyBuildConformance({
      project,
      workspaceRoot: ws,
      changedFiles: ["src/clean.ts", "src/player.gd", "src/real-directive.ts"]
    });
    expect(hygieneReport.verdict).toBe("WARN");
    expect(hygieneReport.summary.hygieneIssueCount).toBe(2);
    expect(
      hygieneReport.findings.some(
        (f) => f.code === "SHORTCUT_MARKER_DETECTED" && f.path === "src/player.gd"
      )
    ).toBe(true);
    expect(
      hygieneReport.findings.some(
        (f) => f.code === "SHORTCUT_MARKER_DETECTED" && f.path === "src/real-directive.ts"
      )
    ).toBe(true);

    const skippedHygieneReport = await verifyBuildConformance({
      project,
      workspaceRoot: ws,
      changedFiles: ["src/player.gd", "src/real-directive.ts"],
      checkStaticHygiene: false
    });
    expect(skippedHygieneReport.verdict).toBe("PASS");
    expect(skippedHygieneReport.summary.hygieneIssueCount).toBe(0);

    // 3. reportMarkdown neutralizes malicious filenames (|, <script>, \u202E)
    mkdirSync(path.join(ws, ".git"), { recursive: true });
    const mdEscapeReport = await verifyBuildConformance({
      project,
      workspaceRoot: ws,
      gitRunner: async () => ({
        ok: true,
        stdout: "?? evil|pipe<script>alert(1)</script>\u202E.ts/\0"
      })
    });
    expect(mdEscapeReport.verdict).toBe("FAIL");
    expect(mdEscapeReport.reportMarkdown).not.toContain("<script>");
    expect(mdEscapeReport.reportMarkdown).not.toContain("\u202E");
    expect(mdEscapeReport.reportMarkdown).toContain("\\|");
  });
});
