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
import {
  generateInterrogationRound,
  validateAndMergeInterrogationAnswers
} from "../src/core/interrogation.js";
import { selectRolePanel } from "../src/core/roles.js";
import { ProjectStateMachine, StateMachineError } from "../src/core/state-machine.js";
import {
  MAX_WORKSPACE_ENTRIES,
  WorkspaceError,
  inspectWorkspace,
  recommendTrack
} from "../src/core/workspace.js";

const tempDirs: string[] = [];

function makeTempDir(prefix = "use-ws-test-"): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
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

describe("workspace introspector (Step 3A)", () => {
  it("detects all 8 universal software categories and disambiguates manifest.json/package.json variants", () => {
    const ws = makeTempDir();

    // 1. Standalone Apps
    writeFileSync(path.join(ws, "tauri.conf.json"), JSON.stringify({ productName: "Demo" }));
    writeFileSync(path.join(ws, "Cargo.toml"), "[package]\nname = \"demo\"\n");
    writeFileSync(path.join(ws, "go.mod"), "module example.com/demo\n");
    writeFileSync(path.join(ws, "pubspec.yaml"), "name: demo_app\n");
    writeFileSync(path.join(ws, "build.gradle.kts"), "plugins {}\n");

    // 2. Game Engines/Mods/UGC
    mkdirSync(path.join(ws, "game-mod"), { recursive: true });
    writeFileSync(path.join(ws, "game-mod", "fabric.mod.json"), JSON.stringify({ id: "mymod" }));
    writeFileSync(path.join(ws, "game-mod", "neoforge.mods.toml"), "modLoader=\"javafml\"\n");
    writeFileSync(path.join(ws, "game-mod", "mods.toml"), "modLoader=\"javafml\"\n");
    writeFileSync(path.join(ws, "game-mod", "project.godot"), "[application]\n");
    writeFileSync(path.join(ws, "game-mod", "default.project.json"), JSON.stringify({ name: "Rojo" }));
    writeFileSync(path.join(ws, "game-mod", "Demo.uproject"), "{}");

    // 3. Creative/DCC Plugins
    mkdirSync(path.join(ws, "dcc"), { recursive: true });
    writeFileSync(path.join(ws, "dcc", "blender_manifest.toml"), "id = \"addon\"\n");
    writeFileSync(path.join(ws, "dcc", "CMakeLists.txt"), "cmake_minimum_required(VERSION 3.22)\njuce_add_plugin(Demo)\n");
    mkdirSync(path.join(ws, "dcc", "remotion"), { recursive: true });
    writeFileSync(
      path.join(ws, "dcc", "remotion", "package.json"),
      JSON.stringify({ dependencies: { remotion: "4.0.0" } })
    );

    // 4. Browser/IDE/Productivity Extensions
    mkdirSync(path.join(ws, "ext-chrome"), { recursive: true });
    writeFileSync(
      path.join(ws, "ext-chrome", "manifest.json"),
      JSON.stringify({ manifest_version: 3, name: "Ext" })
    );
    mkdirSync(path.join(ws, "ext-obsidian"), { recursive: true });
    writeFileSync(
      path.join(ws, "ext-obsidian", "manifest.json"),
      JSON.stringify({ id: "obs-plugin", minAppVersion: "1.5.0" })
    );
    mkdirSync(path.join(ws, "ext-figma"), { recursive: true });
    writeFileSync(
      path.join(ws, "ext-figma", "manifest.json"),
      JSON.stringify({ api: "1.0.0", main: "code.js", editorType: ["figma"] })
    );
    mkdirSync(path.join(ws, "ext-ha"), { recursive: true });
    writeFileSync(
      path.join(ws, "ext-ha", "manifest.json"),
      JSON.stringify({ domain: "my_sensor", config_flow: true, iot_class: "local_polling" })
    );
    mkdirSync(path.join(ws, "ext-vscode"), { recursive: true });
    writeFileSync(
      path.join(ws, "ext-vscode", "package.json"),
      JSON.stringify({ engines: { vscode: "^1.90.0" } })
    );

    // 5. Bots/Automation
    mkdirSync(path.join(ws, "bot"), { recursive: true });
    writeFileSync(path.join(ws, "bot", "action.yml"), "name: My Action\n");

    // 6. AI/Agents/ML
    mkdirSync(path.join(ws, "ai"), { recursive: true });
    writeFileSync(path.join(ws, "ai", "pyproject.toml"), "[project]\nname = \"agent\"\n");
    writeFileSync(path.join(ws, "ai", "requirements.txt"), "pydantic==2.9.0\n# comment\n");
    writeFileSync(path.join(ws, "ai", "mcp.json"), "{}");

    // 7. Cloud/Infra/Libraries
    mkdirSync(path.join(ws, "infra"), { recursive: true });
    writeFileSync(path.join(ws, "infra", "Dockerfile"), "FROM node:22-alpine\n");
    writeFileSync(path.join(ws, "infra", "Chart.yaml"), "apiVersion: v2\nname: demo\n");
    writeFileSync(path.join(ws, "infra", "main.tf"), "terraform {}\n");

    // 8. Hardware/Embedded/IoT
    mkdirSync(path.join(ws, "hw"), { recursive: true });
    writeFileSync(path.join(ws, "hw", "platformio.ini"), "[env:esp32]\n");
    writeFileSync(path.join(ws, "hw", "sdkconfig"), "CONFIG_IDF_TARGET=\"esp32\"\n");

    const scan1 = inspectWorkspace(ws);
    const scan2 = inspectWorkspace(ws);

    expect(scan1.workspaceHash).toBe(scan2.workspaceHash);
    expect(scan1.categories).toEqual([
      "ai_agents_ml",
      "bots_automation",
      "browser_ide_extensions",
      "cloud_infra_libraries",
      "creative_dcc_plugins",
      "game_engines_mods_ugc",
      "hardware_embedded_iot",
      "standalone_apps"
    ]);

    const kinds = new Set(scan1.detectedManifests.map((m) => m.kind));
    expect(kinds.has("chrome-mv3-extension")).toBe(true);
    expect(kinds.has("obsidian-plugin")).toBe(true);
    expect(kinds.has("figma-plugin")).toBe(true);
    expect(kinds.has("home-assistant-integration")).toBe(true);
    expect(kinds.has("vscode-extension")).toBe(true);
    expect(kinds.has("remotion-project")).toBe(true);
    expect(kinds.has("juce-vst3-cmake")).toBe(true);
    expect(kinds.has("fabric-mod")).toBe(true);
    expect(kinds.has("github-action")).toBe(true);
    expect(kinds.has("terraform-config")).toBe(true);
    expect(kinds.has("platformio-config")).toBe(true);

    expect(scan1.stackCandidates.some((c) => c.ecosystem === "pypi" && c.name === "pydantic")).toBe(
      true
    );

    const rec = recommendTrack(scan1);
    expect(rec.track).toBe("enterprise");
  });

  it("ignores node_modules/.git/dist, enforces depth 3 and 250-entry cap, and recommends quick/standard tracks", () => {
    const ws = makeTempDir();

    writeFileSync(
      path.join(ws, "package.json"),
      JSON.stringify({ name: "small-cli", bin: { cli: "dist/cli.js" }, dependencies: { zod: "^4.6.7" } })
    );

    // Ignored directories should not be scanned
    mkdirSync(path.join(ws, "node_modules", "evil"), { recursive: true });
    writeFileSync(path.join(ws, "node_modules", "evil", "package.json"), JSON.stringify({ name: "evil" }));
    mkdirSync(path.join(ws, ".git"), { recursive: true });
    writeFileSync(path.join(ws, ".git", "Dockerfile"), "FROM scratch\n");
    mkdirSync(path.join(ws, "dist"), { recursive: true });
    writeFileSync(path.join(ws, "dist", "Chart.yaml"), "name: ignored\n");

    // Depth 4 should be ignored (0: root -> 1: a -> 2: b -> 3: c -> 4: d)
    mkdirSync(path.join(ws, "a", "b", "c", "d"), { recursive: true });
    writeFileSync(path.join(ws, "a", "b", "c", "d", "Dockerfile"), "FROM scratch\n");

    const quickScan = inspectWorkspace(ws);
    expect(quickScan.domain).toBe("cli_tool");
    expect(quickScan.detectedManifests).toHaveLength(1);
    expect(quickScan.truncated).toBe(false);
    expect(recommendTrack(quickScan).track).toBe("quick");

    // Add 260 files to trigger MAX_WORKSPACE_ENTRIES cap
    mkdirSync(path.join(ws, "many"), { recursive: true });
    for (let i = 0; i < MAX_WORKSPACE_ENTRIES + 10; i += 1) {
      writeFileSync(path.join(ws, "many", `file-${String(i).padStart(3, "0")}.txt`), "x");
    }

    const cappedScan = inspectWorkspace(ws);
    expect(cappedScan.inspectedEntryCount).toBe(MAX_WORKSPACE_ENTRIES);
    expect(cappedScan.truncated).toBe(true);
    expect(cappedScan.detectedManifests.some((m) => m.relativePath === "package.json")).toBe(true);
    expect(recommendTrack(cappedScan).track).toBe("enterprise");
  });

  it("rejects relative, non-existent, non-directory, and symlink-escaping paths", () => {
    expect(() => inspectWorkspace("relative/workspace")).toThrow(WorkspaceError);
    expect(() => inspectWorkspace(path.join(tmpdir(), "nonexistent-dir-xyz-9999"))).toThrow(
      WorkspaceError
    );

    const ws = makeTempDir();
    const filePath = path.join(ws, "single-file.txt");
    writeFileSync(filePath, "hello");
    expect(() => inspectWorkspace(filePath)).toThrow(WorkspaceError);

    const outside = makeTempDir("use-ws-outside-");
    const linkTarget = path.join(ws, "escape-entry");
    writeFileSync(linkTarget, "placeholder");

    // 1. Deterministic symlink-escape test via fsHooks (works across all OS/sandboxes)
    expect(() =>
      inspectWorkspace(ws, {
        lstat: ((target: Parameters<typeof lstatSync>[0]) => {
          if (path.resolve(String(target)) === path.resolve(linkTarget)) {
            return { isSymbolicLink: () => true } as unknown as Stats;
          }
          return lstatSync(target);
        }) as typeof lstatSync,
        realpath: ((target: Parameters<typeof realpathSync>[0]) => {
          if (path.resolve(String(target)) === path.resolve(linkTarget)) {
            return outside;
          }
          return realpathSync(target);
        }) as typeof realpathSync
      })
    ).toThrow(WorkspaceError);

    // 2. Real OS symlink check when permitted by the host OS
    const realLinkPath = path.join(ws, "escape-link");
    let symlinkCreated = false;
    try {
      symlinkSync(outside, realLinkPath, process.platform === "win32" ? "junction" : "dir");
      symlinkCreated = true;
    } catch (err: unknown) {
      const code =
        typeof err === "object" && err !== null && "code" in err
          ? (err as { readonly code?: unknown }).code
          : undefined;
      if (code !== "EPERM" && code !== "EACCES") {
        throw err;
      }
    }
    if (symlinkCreated) {
      expect(() => inspectWorkspace(ws)).toThrow(WorkspaceError);
    }
  });

  it("enforces Adaptive Track Sizing (quick vs standard vs enterprise) in interrogation and state machine", async () => {
    const dataDirQuick = makeTempDir("use-sm-quick-");
    const smQuick = new ProjectStateMachine({ dataDir: dataDirQuick });

    // Quick track: 1 round satisfies readyForBlueprint and advancePhase("BLUEPRINT")
    const quickProject = await smQuick.createProject({
      goal: "Build a quick CLI helper tool",
      domain: "cli_tool",
      targetPlatforms: ["node"],
      stackCandidates: [{ ecosystem: "npm", name: "zod", version: "4.6.7" }],
      track: "quick"
    });
    await smQuick.recordResearch(quickProject.projectHandle, {
      manifestHash: "a".repeat(64),
      verifiedAt: "2026-12-27T12:00:00.000Z",
      adaptersRun: ["npm-registry"],
      blockingIssues: []
    });

    const quickState = await smQuick.getProject(quickProject.projectHandle);
    const panel = selectRolePanel(quickState, { detailLevel: "full" });
    const round1 = generateInterrogationRound(quickState, panel, 1);
    const mergedQuick = validateAndMergeInterrogationAnswers(
      quickState.interrogate,
      round1,
      {
        "cli-output-contract": "json-stdout-stderr-logs",
        "primary-scope-non-goals": "Single CLI binary, no daemon",
        "stack-version-pinning": true
      },
      "quick"
    );
    expect(mergedQuick.readyForBlueprint).toBe(true);

    await smQuick.recordInterrogation(quickProject.projectHandle, mergedQuick.updatedContract);
    const quickGate = await smQuick.getGateStatus(quickProject.projectHandle);
    expect(quickGate.canAdvance).toBe(true);

    const bpQuick = await smQuick.advancePhase(quickProject.projectHandle, "BLUEPRINT", {
      architectureSummary: "Quick CLI architecture",
      artifacts: {
        requirementsPath: "reqs.md",
        designPath: "design.md",
        tasksPath: "tasks.md"
      },
      userSignedOff: true
    });
    expect(bpQuick.currentPhase).toBe("BLUEPRINT");

    // Standard track (omitted track defaults to standard): 1 round is not enough
    const dataDirStd = makeTempDir("use-sm-std-");
    const smStd = new ProjectStateMachine({ dataDir: dataDirStd });
    const stdProject = await smStd.createProject({
      goal: "Build a standard web application",
      domain: "web_app",
      targetPlatforms: ["node"],
      stackCandidates: [{ ecosystem: "npm", name: "zod", version: "4.6.7" }]
    });
    await smStd.recordResearch(stdProject.projectHandle, {
      manifestHash: "b".repeat(64),
      verifiedAt: "2026-12-27T12:00:00.000Z",
      adaptersRun: ["npm-registry"],
      blockingIssues: []
    });
    await smStd.recordInterrogation(stdProject.projectHandle, {
      rounds: [{ round: 1, questions: ["Q1?"], answers: ["A1"] }],
      lockedRequirements: ["Req 1"],
      userConfirmed: true
    });
    const stdGate = await smStd.getGateStatus(stdProject.projectHandle);
    expect(stdGate.canAdvance).toBe(false);
    await expect(
      smStd.advancePhase(stdProject.projectHandle, "BLUEPRINT", {
        architectureSummary: "Should block",
        artifacts: { requirementsPath: "r.md", designPath: "d.md", tasksPath: "t.md" },
        userSignedOff: true
      })
    ).rejects.toThrow(StateMachineError);

    // Enterprise track: 3 rounds required + unresolved blockingIssues strictly blocked
    const dataDirEnt = makeTempDir("use-sm-ent-");
    const smEnt = new ProjectStateMachine({ dataDir: dataDirEnt });
    const entProject = await smEnt.createProject({
      goal: "Build an enterprise multi-service platform",
      domain: "ai_agent",
      targetPlatforms: ["node"],
      stackCandidates: [{ ecosystem: "npm", name: "zod", version: "4.6.7" }],
      track: "enterprise"
    });
    await smEnt.recordResearch(entProject.projectHandle, {
      manifestHash: "c".repeat(64),
      verifiedAt: "2026-12-27T12:00:00.000Z",
      adaptersRun: ["npm-registry"],
      blockingIssues: []
    });
    await smEnt.recordInterrogation(entProject.projectHandle, {
      rounds: [
        { round: 1, questions: ["Q1?"], answers: ["A1"] },
        { round: 2, questions: ["Q2?"], answers: ["A2"] },
        { round: 3, questions: ["Q3?"], answers: ["A3"] }
      ],
      lockedRequirements: ["Req 1", "Req 2", "Req 3"],
      userConfirmed: true
    });
    const entGate = await smEnt.getGateStatus(entProject.projectHandle);
    expect(entGate.canAdvance).toBe(true);
  });

  it("blocks sibling-prefix containment trap (<tmp>/ws -> <tmp>/ws-secret) without leaking outside manifests or paths", () => {
    const parent = makeTempDir("use-ws-sibling-");
    const ws = path.join(parent, "ws");
    const wsSecret = path.join(parent, "ws-secret");
    mkdirSync(ws, { recursive: true });
    mkdirSync(wsSecret, { recursive: true });
    writeFileSync(
      path.join(wsSecret, "package.json"),
      JSON.stringify({ name: "secret-pkg", dependencies: { secret: "1.0.0" } })
    );

    const linkPlaceholder = path.join(ws, "link-to-secret");
    writeFileSync(linkPlaceholder, "placeholder");

    let thrown: unknown;
    try {
      inspectWorkspace(ws, {
        lstat: ((target: Parameters<typeof lstatSync>[0]) => {
          if (path.resolve(String(target)) === path.resolve(linkPlaceholder)) {
            return { isSymbolicLink: () => true } as unknown as Stats;
          }
          return lstatSync(target);
        }) as typeof lstatSync,
        realpath: ((target: Parameters<typeof realpathSync>[0]) => {
          if (path.resolve(String(target)) === path.resolve(linkPlaceholder)) {
            return wsSecret;
          }
          return realpathSync(target);
        }) as typeof realpathSync
      });
    } catch (err: unknown) {
      thrown = err;
    }

    expect(thrown).toBeInstanceOf(WorkspaceError);
    expect((thrown as WorkspaceError).code).toBe("SYMLINK_ESCAPED");
    expect((thrown as WorkspaceError).message).not.toContain("ws-secret");

    const realLink = path.join(ws, "real-secret-link");
    let symlinkCreated = false;
    try {
      symlinkSync(wsSecret, realLink, process.platform === "win32" ? "junction" : "dir");
      symlinkCreated = true;
    } catch (err: unknown) {
      const code =
        typeof err === "object" && err !== null && "code" in err
          ? (err as { readonly code?: unknown }).code
          : undefined;
      if (code !== "EPERM" && code !== "EACCES") {
        throw err;
      }
    }
    if (symlinkCreated) {
      expect(() => inspectWorkspace(ws)).toThrow(WorkspaceError);
    }
  });

  it("preserves root-level manifests under MAX_WORKSPACE_ENTRIES cap via BFS even when earlier subdir has 260 files", () => {
    const ws = makeTempDir("use-ws-bfs-");
    mkdirSync(path.join(ws, "assets"), { recursive: true });
    for (let i = 0; i < MAX_WORKSPACE_ENTRIES + 10; i += 1) {
      writeFileSync(path.join(ws, "assets", `asset-${String(i).padStart(3, "0")}.bin`), "data");
    }
    writeFileSync(
      path.join(ws, "package.json"),
      JSON.stringify({ name: "root-app", dependencies: { zod: "^4.6.7" } })
    );

    const scan = inspectWorkspace(ws);
    expect(scan.truncated).toBe(true);
    expect(scan.inspectedEntryCount).toBe(MAX_WORKSPACE_ENTRIES);
    expect(scan.detectedManifests.some((m) => m.relativePath === "package.json")).toBe(true);
    expect(scan.stackCandidates.some((c) => c.ecosystem === "npm" && c.name === "zod")).toBe(true);
  });

  it("handles oversized (> 64 KiB) manifests and malformed JSON manifests gracefully without throwing", () => {
    const wsOversized = makeTempDir("use-ws-oversized-");
    const bigPadding = "A".repeat(82 * 1024);
    writeFileSync(
      path.join(wsOversized, "package.json"),
      `{"name":"oversized","description":"${bigPadding}"}`
    );
    writeFileSync(
      path.join(wsOversized, "CMakeLists.txt"),
      `cmake_minimum_required(VERSION 3.22)\n# ${bigPadding}\n`
    );

    const oversizedScan = inspectWorkspace(wsOversized);
    expect(oversizedScan.detectedManifests.some((m) => m.relativePath === "package.json")).toBe(true);
    expect(oversizedScan.detectedManifests.some((m) => m.relativePath === "CMakeLists.txt")).toBe(
      true
    );

    const wsMalformed = makeTempDir("use-ws-malformed-");
    writeFileSync(path.join(wsMalformed, "package.json"), "{ invalid json syntax !!!");
    writeFileSync(path.join(wsMalformed, "manifest.json"), "{ also broken: [1, 2");

    const malformedScan = inspectWorkspace(wsMalformed);
    expect(malformedScan.detectedManifests.some((m) => m.relativePath === "package.json")).toBe(true);
    expect(malformedScan.detectedManifests.some((m) => m.relativePath === "manifest.json")).toBe(
      false
    );
  });

  it("rejects UNC, NT device namespace, NTFS ADS, reserved DOS device, and null-byte paths with INVALID_WORKSPACE_PATH", () => {
    const invalidPaths = [
      "\\\\attacker-server\\share",
      "//attacker-server/share",
      "\\\\?\\C:\\repo",
      "C:\\repo:stream",
      "C:\\repo\\sub:ads",
      "C:\\repo\\CON",
      "C:\\repo\\NUL",
      "C:\\repo\\foo\0bar"
    ];

    for (const badPath of invalidPaths) {
      let caught: unknown;
      try {
        inspectWorkspace(badPath);
      } catch (err: unknown) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(WorkspaceError);
      expect((caught as WorkspaceError).code).toBe("INVALID_WORKSPACE_PATH");
    }
  });

  it("strips bidi/tag prompt-injection characters and redacts Windows host paths from package.json candidates", () => {
    const ws = makeTempDir("use-ws-sanitize-");
    const tagChars = "\u{E0001}\u{E0020}";
    writeFileSync(
      path.join(ws, "package.json"),
      JSON.stringify({
        name: "inject-test",
        dependencies: {
          [`evil\u202E${tagChars}C:\\Users\\SecretUser\\private`]: `1.0.0\u202E${tagChars}C:\\Users\\SecretUser\\private`
        }
      })
    );

    const scan = inspectWorkspace(ws);
    const serialized = JSON.stringify(scan);
    expect(serialized).not.toContain("\u202E");
    expect(serialized).not.toContain("\u{E0001}");
    expect(serialized).not.toContain("\u{E0020}");
    expect(serialized).not.toContain("SecretUser");
    expect(serialized).not.toContain("C:\\Users");
  });

  it("enforces unresolved-blocker gates on quick track until resolveBlockingIssue is completed", async () => {
    const dataDir = makeTempDir("use-sm-quick-block-");
    const sm = new ProjectStateMachine({ dataDir });
    const project = await sm.createProject({
      goal: "Quick track blocker enforcement test",
      domain: "cli_tool",
      targetPlatforms: ["node"],
      stackCandidates: [{ ecosystem: "npm", name: "zod", version: "4.6.7" }],
      track: "quick"
    });

    await sm.recordResearch(project.projectHandle, {
      manifestHash: "d".repeat(64),
      verifiedAt: "2026-12-27T12:00:00.000Z",
      adaptersRun: ["npm-registry"],
      blockingIssues: [
        {
          id: "vuln-quick-1",
          category: "vulnerable",
          severity: "high",
          target: "npm:zod@4.6.7",
          message: "Critical advisory must be resolved even on quick track",
          resolved: false
        }
      ]
    });

    await expect(
      sm.advancePhase(project.projectHandle, "INTERROGATE", {
        rounds: [{ round: 1, questions: ["Q1?"], answers: ["A1"] }],
        lockedRequirements: ["Req 1"],
        userConfirmed: true
      })
    ).rejects.toMatchObject({ code: "BLOCKING_ISSUES_UNRESOLVED" });

    await sm.resolveBlockingIssue(project.projectHandle, {
      issueId: "vuln-quick-1",
      resolutionNote: "Upgraded dependency to patched release 4.6.8"
    });

    await sm.recordInterrogation(project.projectHandle, {
      rounds: [{ round: 1, questions: ["Q1?"], answers: ["A1"] }],
      lockedRequirements: ["Req 1"],
      userConfirmed: true
    });

    const gate = await sm.getGateStatus(project.projectHandle);
    expect(gate.canAdvance).toBe(true);
    const bp = await sm.advancePhase(project.projectHandle, "BLUEPRINT", {
      architectureSummary: "Quick CLI after blocker resolution",
      artifacts: { requirementsPath: "r.md", designPath: "d.md", tasksPath: "t.md" },
      userSignedOff: true
    });
    expect(bp.currentPhase).toBe("BLUEPRINT");
  });

  it("enforces enterprise track 3-round gate and blocks unresolved blockingIssues at BLUEPRINT", async () => {
    const dataDir = makeTempDir("use-sm-ent-gate-");
    const sm = new ProjectStateMachine({ dataDir });
    const project = await sm.createProject({
      goal: "Enterprise gate enforcement test",
      domain: "ai_agent",
      targetPlatforms: ["node"],
      stackCandidates: [{ ecosystem: "npm", name: "zod", version: "4.6.7" }],
      track: "enterprise"
    });

    await sm.recordResearch(project.projectHandle, {
      manifestHash: "e".repeat(64),
      verifiedAt: "2026-12-27T12:00:00.000Z",
      adaptersRun: ["npm-registry"],
      blockingIssues: []
    });

    await sm.recordInterrogation(project.projectHandle, {
      rounds: [{ round: 1, questions: ["Q1?"], answers: ["A1"] }],
      lockedRequirements: ["Req 1"],
      userConfirmed: true
    });

    await expect(
      sm.advancePhase(project.projectHandle, "BLUEPRINT", {
        architectureSummary: "Premature blueprint after round 1",
        artifacts: { requirementsPath: "r.md", designPath: "d.md", tasksPath: "t.md" },
        userSignedOff: true
      })
    ).rejects.toMatchObject({ code: "GATE_BLOCKED" });

    // Also verify unresolved blockingIssues block BLUEPRINT on enterprise track
    const blockedProject = await sm.createProject({
      goal: "Enterprise blocker at blueprint test",
      domain: "ai_agent",
      targetPlatforms: ["node"],
      stackCandidates: [{ ecosystem: "npm", name: "zod", version: "4.6.7" }],
      track: "enterprise"
    });
    await sm.recordResearch(blockedProject.projectHandle, {
      manifestHash: "f".repeat(64),
      verifiedAt: "2026-12-27T12:00:00.000Z",
      adaptersRun: ["npm-registry"],
      blockingIssues: [
        {
          id: "ent-block-1",
          category: "eol",
          severity: "critical",
          target: "node:18",
          message: "Runtime is EOL",
          resolved: false
        }
      ]
    });

    await expect(
      sm.advancePhase(blockedProject.projectHandle, "INTERROGATE", {
        rounds: [{ round: 1, questions: ["Q1?"], answers: ["A1"] }],
        lockedRequirements: ["Req 1"],
        userConfirmed: true
      })
    ).rejects.toMatchObject({ code: "BLOCKING_ISSUES_UNRESOLVED" });
    const blockedGate = await sm.getGateStatus(blockedProject.projectHandle);
    expect(blockedGate.canAdvance).toBe(false);
  });

  it("loads legacy persisted state without decode.track and defaults cleanly to standard", async () => {
    const dataDir = makeTempDir("use-sm-legacy-");
    const legacyHandle = "11111111-2222-4333-8444-555555555555";
    const legacyState = {
      schemaVersion: 1,
      projectHandle: legacyHandle,
      createdAt: "2026-12-27T10:00:00.000Z",
      updatedAt: "2026-12-27T10:05:00.000Z",
      currentPhase: "INTERROGATE",
      decode: {
        goal: "Legacy project without track property",
        domain: "library",
        targetPlatforms: ["node"],
        stackCandidates: [{ ecosystem: "npm", name: "zod", version: "4.6.7" }]
      },
      research: {
        manifestHash: "a".repeat(64),
        verifiedAt: "2026-12-27T10:02:00.000Z",
        adaptersRun: ["npm-registry"],
        blockingIssues: []
      },
      interrogate: {
        rounds: [{ round: 1, questions: ["Q1?"], answers: ["A1"] }],
        lockedRequirements: ["Req 1"],
        userConfirmed: true
      },
      history: []
    };
    writeFileSync(path.join(dataDir, `${legacyHandle}.json`), JSON.stringify(legacyState, null, 2));

    const sm = new ProjectStateMachine({ dataDir });
    const loaded = await sm.getProject(legacyHandle);
    expect(loaded.decode.track ?? "standard").toBe("standard");

    const gate = await sm.getGateStatus(legacyHandle);
    expect(gate.canAdvance).toBe(false);
    expect(gate.blockingReasons.some((r) => r.includes("3"))).toBe(true);
    await expect(
      sm.advancePhase(legacyHandle, "BLUEPRINT", {
        architectureSummary: "Should require 3 rounds for legacy standard default",
        artifacts: { requirementsPath: "r.md", designPath: "d.md", tasksPath: "t.md" },
        userSignedOff: true
      })
    ).rejects.toMatchObject({ code: "GATE_BLOCKED" });
  });
});
