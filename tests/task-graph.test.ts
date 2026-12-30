import { describe, expect, it } from "vitest";
import { compileBlueprint, type EarsRequirementInput } from "../src/core/blueprint.js";
import {
  isTaskGraphContractV1,
  type ProjectState,
  type TaskGraphContract
} from "../src/core/contracts.js";
import {
  compileTaskGraph,
  normalizeRepoRelativePath,
  TaskGraphError,
  type MicroTaskInput
} from "../src/core/task-graph.js";

const VALID_HANDLE = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const VALID_MANIFEST_HASH = "b".repeat(64);

function makeBlueprintProject(options?: {
  readonly domain?: ProjectState["decode"]["domain"];
  readonly targetPlatforms?: string[];
  readonly stackCandidates?: Array<{ ecosystem: string; name: string; version?: string }>;
  readonly mode?: "greenfield" | "brownfield";
  readonly requirements?: readonly EarsRequirementInput[];
}): ProjectState {
  const baseProject: ProjectState = {
    schemaVersion: 1,
    projectHandle: VALID_HANDLE,
    currentPhase: "INTERROGATE",
    createdAt: "2026-12-27T10:00:00.000Z",
    updatedAt: "2026-12-27T10:05:00.000Z",
    decode: {
      goal: "Build a verified universal spec engine workflow",
      domain: options?.domain ?? "cli_tool",
      targetPlatforms: options?.targetPlatforms ?? ["node"],
      stackCandidates: options?.stackCandidates ?? [
        { ecosystem: "npm", name: "zod", version: "4.6.7" }
      ],
      track: "quick"
    },
    research: {
      manifestHash: VALID_MANIFEST_HASH,
      verifiedAt: "2026-12-27T10:01:00.000Z",
      adaptersRun: ["deps-dev", "osv-dev"],
      blockingIssues: []
    },
    interrogate: {
      rounds: [
        {
          round: 1,
          questions: ["What persistence guarantee is required?"],
          answers: ["Atomic temp-file-and-rename JSON persistence."]
        }
      ],
      lockedRequirements: ["Atomic persistence", "Strict schema validation"],
      userConfirmed: true
    },
    history: []
  };

  const blueprint = compileBlueprint({
    project: baseProject,
    ...(options?.mode !== undefined ? { mode: options.mode } : {}),
    ...(options?.requirements !== undefined ? { requirements: options.requirements } : {})
  });

  return {
    ...baseProject,
    currentPhase: "BLUEPRINT",
    blueprint
  };
}

function expectTaskGraphError(fn: () => unknown, code: TaskGraphError["code"]): TaskGraphError {
  try {
    fn();
    expect.fail(`Expected TaskGraphError(${code}), but function succeeded.`);
  } catch (err: unknown) {
    expect(err).toBeInstanceOf(TaskGraphError);
    const tgErr = err as TaskGraphError;
    expect(tgErr.code).toBe(code);
    return tgErr;
  }
}

describe("compileTaskGraph (Phase 4B Executable Micro-Task DAG Compiler)", () => {
  it("auto-synthesizes deterministic [P] wave DAGs and 100% bidirectional RTM across universal categories and greenfield/brownfield modes", () => {
    // 1. Standalone Web/CLI App (greenfield)
    const cliProject = makeBlueprintProject({
      domain: "cli_tool",
      targetPlatforms: ["node"],
      stackCandidates: [{ ecosystem: "npm", name: "zod", version: "4.6.7" }]
    });
    const cliGraph = compileTaskGraph({ project: cliProject });
    expect(isTaskGraphContractV1(cliGraph)).toBe(true);
    expect(cliGraph.categories).toContain("standalone_apps");
    expect(cliGraph.waves.length).toBe(3);
    expect(cliGraph.waves[0]?.parallelSafe).toBe(false);
    expect(cliGraph.waves[1]?.parallelSafe).toBe(true);
    expect(cliGraph.waves[2]?.parallelSafe).toBe(false);
    expect(cliGraph.tasksMarkdown).toContain("[P] [implementation]");
    expect(cliGraph.tasksMarkdown).toContain("## Requirements Traceability Matrix");
    expect(cliGraph.traceabilityMatrix.map((r) => r.requirementId)).toEqual(
      cliProject.blueprint && "requirements" in cliProject.blueprint
        ? [...cliProject.blueprint.requirements.map((r) => r.id)].sort()
        : []
    );

    // 2. Game Engines / Mods / UGC (Fabric mod)
    const modProject = makeBlueprintProject({
      domain: "game_mod",
      targetPlatforms: ["java", "minecraft"],
      stackCandidates: [{ ecosystem: "modrinth", name: "fabric-api", version: "0.100.0" }]
    });
    const modGraph = compileTaskGraph({ project: modProject });
    expect(modGraph.categories).toContain("game_engines_mods_ugc");
    expect(modGraph.tasks[0]?.fileWhitelist).toContain("fabric.mod.json");
    expect(modGraph.tasks[1]?.fileWhitelist.some((p) => p.endsWith(".java"))).toBe(true);

    // 3. Hardware / Embedded / IoT (ESP32 PlatformIO) + Brownfield ADDED/MODIFIED/REMOVED deltas
    const embeddedProject = makeBlueprintProject({
      domain: "other",
      targetPlatforms: ["esp32", "platformio"],
      stackCandidates: [{ ecosystem: "github", name: "espressif/esp-idf", version: "5.3.0" }],
      mode: "brownfield",
      requirements: [
        {
          id: "REQ-001",
          title: "Watchdog Timer Boot Guard",
          pattern: "ubiquitous",
          delta: "ADDED",
          statement: "The firmware SHALL arm the hardware watchdog timer within 50ms of reset.",
          verificationOracle: "Host HAL test verifies watchdog register bit is set before loop."
        },
        {
          id: "REQ-002",
          title: "Telemetry Frame Encoding",
          pattern: "event_driven",
          delta: "MODIFIED",
          previousBehavior: "Unbounded JSON heap string allocation.",
          statement: "WHEN sampling sensors, the firmware SHALL encode fixed-size CBOR frames.",
          verificationOracle: "Unit test confirms zero heap allocations during frame encoding."
        },
        {
          id: "REQ-003",
          title: "Legacy Serial Debug Backdoor",
          pattern: "unwanted",
          delta: "REMOVED",
          removalReason: "Unauthenticated UART shell poses physical security risk.",
          migrationPath: "Use signed SWD bootloader diagnostics.",
          statement: "IF UART debug magic bytes arrive, THEN the firmware SHALL ignore them.",
          verificationOracle: "Regression test asserts UART shell commands return no response."
        }
      ]
    });
    const embeddedGraph = compileTaskGraph({ project: embeddedProject });
    expect(embeddedGraph.mode).toBe("brownfield");
    expect(embeddedGraph.categories).toContain("hardware_embedded_iot");
    expect(embeddedGraph.tasks[0]?.fileWhitelist).toContain("platformio.ini");
    expect(embeddedGraph.traceabilityMatrix.map((r) => r.delta)).toEqual([
      "ADDED",
      "MODIFIED",
      "REMOVED"
    ]);
    expect(embeddedGraph.tasksMarkdown).toContain("| REQ-002 | `MODIFIED` |");
    expect(embeddedGraph.tasksMarkdown).toContain("| REQ-003 | `REMOVED` |");

    // 4. Creative / DCC Plugins (Blender)
    const blenderProject = makeBlueprintProject({
      domain: "desktop_app",
      targetPlatforms: ["blender", "windows"],
      stackCandidates: [{ ecosystem: "pypi", name: "bpy", version: "4.3.0" }]
    });
    const blenderGraph = compileTaskGraph({ project: blenderProject });
    expect(blenderGraph.categories).toContain("creative_dcc_plugins");
    expect(blenderGraph.tasks[0]?.fileWhitelist).toContain("blender_manifest.toml");
  });

  it("produces identical topologicalOrder, waves, tasksJson, tasksMarkdown, and tasksHash regardless of input task shuffling or compiledAt timestamps", () => {
    const project = makeBlueprintProject({
      requirements: [
        {
          id: "REQ-001",
          title: "Auth Token Validator",
          pattern: "ubiquitous",
          statement: "The service SHALL validate JWT signatures before routing requests.",
          verificationOracle: "Unit test rejects forged signatures with HTTP 401."
        },
        {
          id: "REQ-002",
          title: "Audit Log Writer",
          pattern: "event_driven",
          statement: "WHEN a request completes, the service SHALL append an audit entry.",
          verificationOracle: "Integration test reads persisted audit line."
        }
      ]
    });

    const orderedTasks: MicroTaskInput[] = [
      {
        id: "TASK-001",
        title: "Bootstrap Core Config",
        description: "Initialize config schema and core entrypoint.",
        stage: "setup",
        requirementIds: ["REQ-001", "REQ-002"],
        dependsOn: [],
        fileWhitelist: ["src/config.ts"],
        verificationGates: ["npm run typecheck passes with 0 errors"],
        estimatedMinutes: 10
      },
      {
        id: "TASK-002",
        title: "Implement JWT Validator",
        description: "Add JWT verification module.",
        stage: "implementation",
        requirementIds: ["REQ-001"],
        dependsOn: ["TASK-001"],
        fileWhitelist: ["src/auth.ts", "tests/auth.test.ts"],
        verificationGates: ["npx vitest run tests/auth.test.ts passes"],
        estimatedMinutes: 15
      },
      {
        id: "TASK-003",
        title: "Implement Audit Logger",
        description: "Add structured audit logger module.",
        stage: "implementation",
        requirementIds: ["REQ-002"],
        dependsOn: ["TASK-001"],
        fileWhitelist: ["src/audit.ts", "tests/audit.test.ts"],
        verificationGates: ["npx vitest run tests/audit.test.ts passes"],
        estimatedMinutes: 15
      }
    ];

    const reversedTasks = [...orderedTasks].reverse();

    const graphA = compileTaskGraph({
      project,
      tasks: orderedTasks,
      now: new Date("2026-12-27T01:00:00.000Z")
    });
    const graphB = compileTaskGraph({
      project,
      tasks: reversedTasks,
      now: new Date("2026-12-28T23:59:59.000Z")
    });

    expect(graphA.tasksHash).toMatch(/^[0-9a-f]{64}$/);
    expect(graphA.tasksHash).toBe(graphB.tasksHash);
    expect(graphA.topologicalOrder).toEqual(["TASK-001", "TASK-002", "TASK-003"]);
    expect(graphA.topologicalOrder).toEqual(graphB.topologicalOrder);
    expect(graphA.waves).toEqual(graphB.waves);
    expect(graphA.tasksJson).toBe(graphB.tasksJson);
    expect(graphA.tasksMarkdown).toBe(graphB.tasksMarkdown);
    expect(graphA.compiledAt).not.toBe(graphB.compiledAt);
  });

  it("rejects 2-node cycles, 3-node cycles, and self-dependencies with CYCLIC_DEPENDENCY", () => {
    const project = makeBlueprintProject({
      requirements: [
        {
          id: "REQ-001",
          title: "Single Requirement",
          pattern: "ubiquitous",
          statement: "The system SHALL execute tasks deterministically.",
          verificationOracle: "Unit test passes deterministically."
        }
      ]
    });

    // Self-dependency
    expectTaskGraphError(
      () =>
        compileTaskGraph({
          project,
          tasks: [
            {
              id: "TASK-001",
              title: "Self Loop",
              description: "Depends on itself.",
              requirementIds: ["REQ-001"],
              dependsOn: ["TASK-001"],
              fileWhitelist: ["src/a.ts"],
              verificationGates: ["npm test"]
            }
          ]
        }),
      "CYCLIC_DEPENDENCY"
    );

    // 2-node cycle
    expectTaskGraphError(
      () =>
        compileTaskGraph({
          project,
          tasks: [
            {
              id: "TASK-001",
              title: "Task A",
              description: "Depends on B.",
              requirementIds: ["REQ-001"],
              dependsOn: ["TASK-002"],
              fileWhitelist: ["src/a.ts"],
              verificationGates: ["npm test"]
            },
            {
              id: "TASK-002",
              title: "Task B",
              description: "Depends on A.",
              requirementIds: ["REQ-001"],
              dependsOn: ["TASK-001"],
              fileWhitelist: ["src/b.ts"],
              verificationGates: ["npm test"]
            }
          ]
        }),
      "CYCLIC_DEPENDENCY"
    );

    // 3-node cycle
    const err3 = expectTaskGraphError(
      () =>
        compileTaskGraph({
          project,
          tasks: [
            {
              id: "TASK-001",
              title: "Task 1",
              description: "Depends on 3.",
              requirementIds: ["REQ-001"],
              dependsOn: ["TASK-003"],
              fileWhitelist: ["src/a.ts"],
              verificationGates: ["npm test"]
            },
            {
              id: "TASK-002",
              title: "Task 2",
              description: "Depends on 1.",
              requirementIds: ["REQ-001"],
              dependsOn: ["TASK-001"],
              fileWhitelist: ["src/b.ts"],
              verificationGates: ["npm test"]
            },
            {
              id: "TASK-003",
              title: "Task 3",
              description: "Depends on 2.",
              requirementIds: ["REQ-001"],
              dependsOn: ["TASK-002"],
              fileWhitelist: ["src/c.ts"],
              verificationGates: ["npm test"]
            }
          ]
        }),
      "CYCLIC_DEPENDENCY"
    );
    expect(err3.message).toContain("TASK-001");
    expect(err3.message).toContain("TASK-002");
    expect(err3.message).toContain("TASK-003");
  });

  it("rejects same-wave file-ownership conflicts (including case-insensitive overlaps) and succeeds once serialized via dependsOn", () => {
    const project = makeBlueprintProject({
      requirements: [
        {
          id: "REQ-001",
          title: "Auth Module",
          pattern: "ubiquitous",
          statement: "The system SHALL enforce authentication checks.",
          verificationOracle: "Auth tests pass."
        }
      ]
    });

    // Exact overlap in wave 0
    expectTaskGraphError(
      () =>
        compileTaskGraph({
          project,
          tasks: [
            {
              id: "TASK-001",
              title: "Write Auth Part 1",
              description: "Edit auth.ts first.",
              requirementIds: ["REQ-001"],
              fileWhitelist: ["src/auth.ts"],
              verificationGates: ["npm test"]
            },
            {
              id: "TASK-002",
              title: "Write Auth Part 2",
              description: "Edit auth.ts concurrently.",
              requirementIds: ["REQ-001"],
              fileWhitelist: ["src/auth.ts"],
              verificationGates: ["npm test"]
            }
          ]
        }),
      "FILE_OWNERSHIP_CONFLICT"
    );

    // Case-insensitive overlap (Windows/macOS safety)
    expectTaskGraphError(
      () =>
        compileTaskGraph({
          project,
          tasks: [
            {
              id: "TASK-001",
              title: "Write Auth Uppercase",
              description: "Edit Auth.ts.",
              requirementIds: ["REQ-001"],
              fileWhitelist: ["src/Auth.ts"],
              verificationGates: ["npm test"]
            },
            {
              id: "TASK-002",
              title: "Write Auth Lowercase",
              description: "Edit auth.ts.",
              requirementIds: ["REQ-001"],
              fileWhitelist: ["src/auth.ts"],
              verificationGates: ["npm test"]
            }
          ]
        }),
      "FILE_OWNERSHIP_CONFLICT"
    );

    // Serializing via dependsOn moves TASK-002 to Wave 1 and succeeds
    const serialized = compileTaskGraph({
      project,
      tasks: [
        {
          id: "TASK-001",
          title: "Write Auth Base",
          description: "Edit auth.ts in wave 0.",
          requirementIds: ["REQ-001"],
          fileWhitelist: ["src/auth.ts"],
          verificationGates: ["npm test"]
        },
        {
          id: "TASK-002",
          title: "Extend Auth",
          description: "Edit auth.ts in wave 1.",
          requirementIds: ["REQ-001"],
          dependsOn: ["TASK-001"],
          fileWhitelist: ["src/auth.ts"],
          verificationGates: ["npm test"]
        }
      ]
    });
    expect(serialized.waves.map((w) => w.taskIds)).toEqual([["TASK-001"], ["TASK-002"]]);
    expect(serialized.tasks.every((t) => t.parallelSafe === false)).toBe(true);
  });

  it("enforces strict relative file whitelist security and rejects traversal, UNC, drives, ADS, DOS device names, globs, and null bytes", () => {
    expect(normalizeRepoRelativePath("./src\\core\\auth.ts")).toBe("src/core/auth.ts");
    expect(normalizeRepoRelativePath(".gitignore")).toBe(".gitignore");

    const unsafePaths = [
      "../outside.ts",
      "src/../../outside.ts",
      "/etc/passwd",
      "C:\\repo\\a.ts",
      "C:a.ts",
      "\\\\server\\share\\a.ts",
      "//server/share/a.ts",
      "\\\\?\\C:\\a.ts",
      "src/a.ts:ads",
      "src/CON.ts",
      "src/NUL",
      "src/com1.txt",
      "src/*.ts",
      "src/file?.ts",
      "src/[a].ts",
      "src/a\0b.ts",
      "src/a//b.ts",
      "src/",
      "   ",
      "src/trailing-dot."
    ];

    for (const badPath of unsafePaths) {
      expectTaskGraphError(() => normalizeRepoRelativePath(badPath), "INVALID_WHITELIST_PATH");
    }

    const project = makeBlueprintProject({
      requirements: [
        {
          id: "REQ-001",
          title: "Safe Paths",
          pattern: "ubiquitous",
          statement: "The compiler SHALL reject unsafe file paths.",
          verificationOracle: "Unit test confirms rejection."
        }
      ]
    });

    expectTaskGraphError(
      () =>
        compileTaskGraph({
          project,
          tasks: [
            {
              id: "TASK-001",
              title: "Unsafe Whitelist",
              description: "Attempts traversal.",
              requirementIds: ["REQ-001"],
              fileWhitelist: ["../outside.ts"],
              verificationGates: ["npm test"]
            }
          ]
        }),
      "INVALID_WHITELIST_PATH"
    );
  });

  it("enforces bidirectional RTM coverage, rejecting unknown REQ refs and uncovered requirements", () => {
    const project = makeBlueprintProject({
      requirements: [
        {
          id: "REQ-001",
          title: "First Requirement",
          pattern: "ubiquitous",
          statement: "The system SHALL enforce rule one.",
          verificationOracle: "Rule one test passes."
        },
        {
          id: "REQ-002",
          title: "Second Requirement",
          pattern: "ubiquitous",
          statement: "The system SHALL enforce rule two.",
          verificationOracle: "Rule two test passes."
        }
      ]
    });

    // Unknown REQ-999
    expectTaskGraphError(
      () =>
        compileTaskGraph({
          project,
          tasks: [
            {
              id: "TASK-001",
              title: "Unknown Ref Task",
              description: "References missing REQ-999.",
              requirementIds: ["REQ-999"],
              fileWhitelist: ["src/a.ts"],
              verificationGates: ["npm test"]
            }
          ]
        }),
      "UNKNOWN_REQUIREMENT_REF"
    );

    // Uncovered REQ-002
    const uncoveredErr = expectTaskGraphError(
      () =>
        compileTaskGraph({
          project,
          tasks: [
            {
              id: "TASK-001",
              title: "Partial Coverage",
              description: "Covers only REQ-001.",
              requirementIds: ["REQ-001"],
              fileWhitelist: ["src/a.ts"],
              verificationGates: ["npm test"]
            }
          ]
        }),
      "UNCOVERED_REQUIREMENTS"
    );
    expect(uncoveredErr.message).toContain("REQ-002");
  });

  it("rejects template injection and newlines in verificationGates and neutralizes markdown/XSS/path/credential payloads in tasksMarkdown", () => {
    const project = makeBlueprintProject({
      requirements: [
        {
          id: "REQ-001",
          title: "Safe Output",
          pattern: "ubiquitous",
          statement: "The system SHALL sanitize untrusted markdown text.",
          verificationOracle: "Sanitization unit tests pass."
        }
      ]
    });

    for (const unsafeGate of [
      "echo {{ evil }}",
      "echo }}",
      "npm test\nrm -rf /",
      "npm test\r\necho hi",
      "npm test\0",
      "   "
    ]) {
      expectTaskGraphError(
        () =>
          compileTaskGraph({
            project,
            tasks: [
              {
                id: "TASK-001",
                title: "Unsafe Gate",
                description: "Contains unsafe verification gate.",
                requirementIds: ["REQ-001"],
                fileWhitelist: ["src/a.ts"],
                verificationGates: [unsafeGate]
              }
            ]
          }),
        "UNSAFE_VERIFICATION_GATE"
      );
    }

    const sanitizedGraph: TaskGraphContract = compileTaskGraph({
      project,
      tasks: [
        {
          id: "TASK-001",
          title: "Sanitize ![exfil](https://evil.com) and pkg|pipe \u202E",
          description:
            "Check [x](javascript:alert(1)) <!-- hidden --> postgres://user:pass@host/db C:\\Users\\Secret\\file.ts",
          requirementIds: ["REQ-001"],
          fileWhitelist: ["src/a.ts"],
          verificationGates: ["Run unit test against postgres://admin:secret@db.internal/app"]
        }
      ]
    });

    expect(sanitizedGraph.tasksMarkdown).not.toContain("![exfil]");
    expect(sanitizedGraph.tasksMarkdown).toContain("[image: exfil]");
    expect(sanitizedGraph.tasksMarkdown).not.toContain("javascript:alert(1)");
    expect(sanitizedGraph.tasksMarkdown).toContain("x [blocked-uri]");
    expect(sanitizedGraph.tasksMarkdown).not.toContain("<!-- hidden -->");
    expect(sanitizedGraph.tasksMarkdown).toContain("pkg\\|pipe");
    expect(sanitizedGraph.tasksMarkdown).not.toContain("user:pass@");
    expect(sanitizedGraph.tasksMarkdown).not.toContain("admin:secret@");
    expect(sanitizedGraph.tasksMarkdown).not.toContain("C:\\Users\\Secret");
    expect(sanitizedGraph.tasksMarkdown).not.toContain("\u202E");
  });

  it("rejects duplicate task IDs, unknown dependencies, and legacy or missing blueprints", () => {
    const project = makeBlueprintProject({
      requirements: [
        {
          id: "REQ-001",
          title: "Requirement 1",
          pattern: "ubiquitous",
          statement: "The system SHALL validate task graphs.",
          verificationOracle: "Unit test passes."
        }
      ]
    });

    expectTaskGraphError(
      () =>
        compileTaskGraph({
          project,
          tasks: [
            {
              id: "TASK-001",
              title: "Dup 1",
              description: "First.",
              requirementIds: ["REQ-001"],
              fileWhitelist: ["src/a.ts"],
              verificationGates: ["npm test"]
            },
            {
              id: "TASK-001",
              title: "Dup 2",
              description: "Second.",
              requirementIds: ["REQ-001"],
              fileWhitelist: ["src/b.ts"],
              verificationGates: ["npm test"]
            }
          ]
        }),
      "DUPLICATE_TASK_ID"
    );

    expectTaskGraphError(
      () =>
        compileTaskGraph({
          project,
          tasks: [
            {
              id: "TASK-001",
              title: "Missing Dep",
              description: "Depends on unknown task.",
              requirementIds: ["REQ-001"],
              dependsOn: ["TASK-999"],
              fileWhitelist: ["src/a.ts"],
              verificationGates: ["npm test"]
            }
          ]
        }),
      "UNKNOWN_DEPENDENCY"
    );

    const legacyProject: ProjectState = {
      ...project,
      blueprint: {
        architectureSummary: "Legacy",
        artifacts: {
          requirementsPath: "specs/requirements.md",
          designPath: "specs/design.md",
          tasksPath: "specs/tasks.md"
        },
        userSignedOff: true
      }
    };
    expectTaskGraphError(
      () => compileTaskGraph({ project: legacyProject }),
      "LEGACY_BLUEPRINT_UNSUPPORTED"
    );
  });

  it("batches fan-in verification checkpoints for 20 and 50 blueprint requirements within MAX_TASK_DEPS and MAX_DAG_TASKS (P4B-01)", () => {
    const makeReqs = (count: number): EarsRequirementInput[] =>
      Array.from({ length: count }, (_, idx) => {
        const num = String(idx + 1).padStart(3, "0");
        return {
          id: `REQ-${num}`,
          title: `Requirement Feature ${num}`,
          pattern: "ubiquitous" as const,
          statement: `The system SHALL enforce deterministic rule ${num}.`,
          verificationOracle: `Unit test suite verifies rule ${num} passes with exit status 0.`
        };
      });

    for (const count of [20, 50] as const) {
      const project = makeBlueprintProject({ requirements: makeReqs(count) });
      const graph = compileTaskGraph({ project });

      expect(graph.tasks.length).toBeLessThanOrEqual(80);
      expect(graph.waves.length).toBe(4);
      expect(graph.tasks.every((t) => t.dependsOn.length <= 15)).toBe(true);

      const wave2Ids = graph.waves[2]?.taskIds ?? [];
      expect(wave2Ids.length).toBe(Math.ceil(count / 15));
      const wave2Files = wave2Ids.flatMap(
        (id) => graph.tasks.find((t) => t.id === id)?.fileWhitelist ?? []
      );
      expect(new Set(wave2Files).size).toBe(wave2Files.length);

      expect(graph.traceabilityMatrix).toHaveLength(count);
      expect(graph.traceabilityMatrix.map((r) => r.requirementId)).toEqual(
        Array.from({ length: count }, (_, i) => `REQ-${String(i + 1).padStart(3, "0")}`)
      );
    }
  });

  it("blocks Unicode NFC/NFD equivalents and same-wave or intra-task file-vs-directory ancestor collisions while allowing siblings (P4B-02, P4B-03)", () => {
    const project = makeBlueprintProject({
      requirements: [
        {
          id: "REQ-001",
          title: "Path Ownership Hardening",
          pattern: "ubiquitous",
          statement: "The compiler SHALL prevent concurrent overlapping file writes.",
          verificationOracle: "Collision tests confirm rejection."
        }
      ]
    });

    // NFC vs NFD collision in same wave
    expectTaskGraphError(
      () =>
        compileTaskGraph({
          project,
          tasks: [
            {
              id: "TASK-001",
              title: "Write NFC",
              description: "Writes NFC path.",
              requirementIds: ["REQ-001"],
              fileWhitelist: ["src/caf\u00E9.ts"],
              verificationGates: ["npm test"]
            },
            {
              id: "TASK-002",
              title: "Write NFD",
              description: "Writes NFD path.",
              requirementIds: ["REQ-001"],
              fileWhitelist: ["src/cafe\u0301.ts"],
              verificationGates: ["npm test"]
            }
          ]
        }),
      "FILE_OWNERSHIP_CONFLICT"
    );

    // Same-wave ancestor collisions (both orders + mixed case)
    const sameWaveAncestorPairs: Array<[string, string]> = [
      ["src/auth", "src/auth/index.ts"],
      ["src/auth/index.ts", "src/auth"],
      ["src/Auth", "src/auth/index.ts"]
    ];
    for (const [pathA, pathB] of sameWaveAncestorPairs) {
      expectTaskGraphError(
        () =>
          compileTaskGraph({
            project,
            tasks: [
              {
                id: "TASK-001",
                title: "Task A",
                description: "Owns pathA.",
                requirementIds: ["REQ-001"],
                fileWhitelist: [pathA],
                verificationGates: ["npm test"]
              },
              {
                id: "TASK-002",
                title: "Task B",
                description: "Owns pathB.",
                requirementIds: ["REQ-001"],
                fileWhitelist: [pathB],
                verificationGates: ["npm test"]
              }
            ]
          }),
        "FILE_OWNERSHIP_CONFLICT"
      );
    }

    // Sibling files in the same directory succeed in the same wave
    const siblingGraph = compileTaskGraph({
      project,
      tasks: [
        {
          id: "TASK-001",
          title: "Sibling A",
          description: "Writes a.ts.",
          requirementIds: ["REQ-001"],
          fileWhitelist: ["src/auth/a.ts"],
          verificationGates: ["npm test"]
        },
        {
          id: "TASK-002",
          title: "Sibling B",
          description: "Writes b.ts.",
          requirementIds: ["REQ-001"],
          fileWhitelist: ["src/auth/b.ts"],
          verificationGates: ["npm test"]
        }
      ]
    });
    expect(siblingGraph.waves).toHaveLength(1);
    expect(siblingGraph.waves[0]?.parallelSafe).toBe(true);

    // Intra-task directory-vs-file collision rejected with INVALID_WHITELIST_PATH
    expectTaskGraphError(
      () =>
        compileTaskGraph({
          project,
          tasks: [
            {
              id: "TASK-001",
              title: "Intra-task Ancestor Collision",
              description: "Owns both dir and nested file.",
              requirementIds: ["REQ-001"],
              fileWhitelist: ["src/auth", "src/auth/index.ts"],
              verificationGates: ["npm test"]
            }
          ]
        }),
      "INVALID_WHITELIST_PATH"
    );
  });

  it("rejects Markdown/HTML metacharacters, outer whitespace, percent-encoded traversal in fileWhitelist, and shell/line-separator gates (P4B-04, P4B-06, P4B-07)", () => {
    const unsafePaths = [
      "src/`<script>alert(1)</script>`.ts",
      "src/<tag>.ts",
      "src/auth.ts ",
      " src/auth.ts",
      "src/%2e%2e/outside.ts"
    ];
    for (const badPath of unsafePaths) {
      expectTaskGraphError(() => normalizeRepoRelativePath(badPath), "INVALID_WHITELIST_PATH");
    }

    const project = makeBlueprintProject({
      requirements: [
        {
          id: "REQ-001",
          title: "Gate Safety",
          pattern: "ubiquitous",
          statement: "The compiler SHALL reject shell expansion in gates.",
          verificationOracle: "Gate unit test passes."
        }
      ]
    });

    for (const unsafeGate of [
      "npm test && $(cat /etc/passwd)",
      "Verify ${SECRET_TOKEN}",
      "npm test\u2028echo evil"
    ]) {
      expectTaskGraphError(
        () =>
          compileTaskGraph({
            project,
            tasks: [
              {
                id: "TASK-001",
                title: "Unsafe Gate",
                description: "Contains shell expansion or separator.",
                requirementIds: ["REQ-001"],
                fileWhitelist: ["src/a.ts"],
                verificationGates: [unsafeGate]
              }
            ]
          }),
        "UNSAFE_VERIFICATION_GATE"
      );
    }
  });

  it("covers remaining universal categories, multi-root DAGs, mixed acyclic+cyclic reporting, and wave exclusive alignment (P4B-08, P4B-09)", () => {
    // Remaining 4 universal categories
    const extGraph = compileTaskGraph({
      project: makeBlueprintProject({
        domain: "other",
        targetPlatforms: ["vscode"],
        stackCandidates: [{ ecosystem: "npm", name: "vscode", version: "1.95.0" }]
      })
    });
    expect(extGraph.categories).toContain("browser_ide_extensions");
    expect(extGraph.tasks[0]?.fileWhitelist).toContain("manifest.json");

    const botGraph = compileTaskGraph({
      project: makeBlueprintProject({
        domain: "other",
        targetPlatforms: ["github-actions"],
        stackCandidates: [{ ecosystem: "npm", name: "playwright", version: "1.49.0" }]
      })
    });
    expect(botGraph.categories).toContain("bots_automation");
    expect(botGraph.tasks[0]?.fileWhitelist).toContain("src/bot.ts");

    const aiGraph = compileTaskGraph({
      project: makeBlueprintProject({
        domain: "ai_agent",
        targetPlatforms: ["node"],
        stackCandidates: [{ ecosystem: "npm", name: "@modelcontextprotocol/server", version: "2.6.0" }]
      })
    });
    expect(aiGraph.categories).toContain("ai_agents_ml");
    expect(aiGraph.tasks[0]?.fileWhitelist).toContain("src/agent.ts");

    const cloudGraph = compileTaskGraph({
      project: makeBlueprintProject({
        domain: "library",
        targetPlatforms: ["terraform"],
        stackCandidates: [{ ecosystem: "npm", name: "zod", version: "4.6.7" }]
      })
    });
    expect(cloudGraph.categories).toContain("cloud_infra_libraries");
    expect(cloudGraph.tasks[0]?.fileWhitelist).toContain("infra/main.tf");

    const reqProject = makeBlueprintProject({
      requirements: [
        {
          id: "REQ-001",
          title: "DAG Topology",
          pattern: "ubiquitous",
          statement: "The scheduler SHALL handle disconnected roots and exclusive waves.",
          verificationOracle: "Topology tests pass."
        }
      ]
    });

    // Multi-root disconnected DAG scheduling + exclusive wave alignment
    const multiRoot = compileTaskGraph({
      project: reqProject,
      tasks: [
        {
          id: "TASK-001",
          title: "Root A",
          description: "Independent root A.",
          requirementIds: ["REQ-001"],
          fileWhitelist: ["src/root-a.ts"],
          verificationGates: ["npm test"],
          exclusive: true
        },
        {
          id: "TASK-002",
          title: "Root B",
          description: "Independent root B.",
          requirementIds: ["REQ-001"],
          fileWhitelist: ["src/root-b.ts"],
          verificationGates: ["npm test"]
        }
      ]
    });
    expect(multiRoot.waves[0]?.taskIds).toEqual(["TASK-001", "TASK-002"]);
    expect(multiRoot.waves[0]?.parallelSafe).toBe(false);
    expect(multiRoot.tasks.every((t) => t.parallelSafe === false)).toBe(true);

    // Mixed acyclic + cyclic DAG reports only the 3 cyclic nodes and NOT TASK-001
    const mixedCycleErr = expectTaskGraphError(
      () =>
        compileTaskGraph({
          project: reqProject,
          tasks: [
            {
              id: "TASK-001",
              title: "Valid Root",
              description: "Acyclic root.",
              requirementIds: ["REQ-001"],
              fileWhitelist: ["src/root.ts"],
              verificationGates: ["npm test"]
            },
            {
              id: "TASK-002",
              title: "Cycle 2",
              description: "Depends on 4.",
              requirementIds: ["REQ-001"],
              dependsOn: ["TASK-004"],
              fileWhitelist: ["src/c2.ts"],
              verificationGates: ["npm test"]
            },
            {
              id: "TASK-003",
              title: "Cycle 3",
              description: "Depends on 2.",
              requirementIds: ["REQ-001"],
              dependsOn: ["TASK-002"],
              fileWhitelist: ["src/c3.ts"],
              verificationGates: ["npm test"]
            },
            {
              id: "TASK-004",
              title: "Cycle 4",
              description: "Depends on 3.",
              requirementIds: ["REQ-001"],
              dependsOn: ["TASK-003"],
              fileWhitelist: ["src/c4.ts"],
              verificationGates: ["npm test"]
            }
          ]
        }),
      "CYCLIC_DEPENDENCY"
    );
    expect(mixedCycleErr.message).not.toContain("TASK-001");
    expect(mixedCycleErr.message).toContain("TASK-002");
    expect(mixedCycleErr.message).toContain("TASK-003");
    expect(mixedCycleErr.message).toContain("TASK-004");
  });

  it("enforces 4 decomposed vertical-slice milestones for standard/high-craft web builds and rejects shallow stubs", () => {
    const baseWebProject: ProjectState = {
      schemaVersion: 1,
      projectHandle: VALID_HANDLE,
      currentPhase: "INTERROGATE",
      createdAt: "2026-12-27T10:00:00.000Z",
      updatedAt: "2026-12-27T10:05:00.000Z",
      decode: {
        goal: "Build a high-craft Product Stage showcase web app",
        domain: "web_app",
        targetPlatforms: ["web"],
        stackCandidates: [{ ecosystem: "npm", name: "next", version: "15.1.0" }],
        track: "standard"
      },
      research: {
        manifestHash: VALID_MANIFEST_HASH,
        verifiedAt: "2026-12-27T10:01:00.000Z",
        adaptersRun: ["deps-dev", "osv-dev"],
        blockingIssues: []
      },
      interrogate: {
        rounds: [
          { round: 1, questions: ["Archetype?"], answers: ["product-stage"] },
          { round: 2, questions: ["Motion?"], answers: ["cinematic-pinned-chapters"] },
          { round: 3, questions: ["Checks?"], answers: ["true"] }
        ],
        lockedRequirements: [
          "[round-1:visual-archetype] product-stage",
          "[round-1:use-placeholder-copy] true"
        ],
        userConfirmed: true,
        visualArchetype: "product-stage",
        usePlaceholderCopy: true,
        highCraftSecurityDefaultsLocked: true
      },
      history: []
    };

    const webBlueprint = compileBlueprint({ project: baseWebProject });
    const webProject: ProjectState = {
      ...baseWebProject,
      currentPhase: "BLUEPRINT",
      blueprint: webBlueprint
    };

    // 1. Auto-synthesis produces >= 4 waves & 4 decomposed vertical-slice milestones in TASKS.md
    const synthesizedGraph = compileTaskGraph({ project: webProject });
    expect(synthesizedGraph.waves.length).toBeGreaterThanOrEqual(4);
    expect(synthesizedGraph.tasks.length).toBeGreaterThanOrEqual(6);
    expect(synthesizedGraph.tasksMarkdown).toContain("## Vertical-Slice Milestones");
    expect(synthesizedGraph.tasksMarkdown).toContain("Milestone 1 (Design System & public/ Assets)");
    expect(synthesizedGraph.tasksMarkdown).toContain(
      "Milestone 2 (Pinned/Interactive Hero Choreography)"
    );
    expect(synthesizedGraph.tasksMarkdown).toContain(
      "Milestone 3 (Deep Case-Study / Interactive Views)"
    );
    expect(synthesizedGraph.tasksMarkdown).toContain("Milestone 4 (Security Hardening & Tests)");

    // 2. Rejects shallow single-pass stub (SHALLOW_BUILD_REJECTED)
    const allReqIds = webBlueprint.requirements.map((r) => r.id);
    expectTaskGraphError(
      () =>
        compileTaskGraph({
          project: webProject,
          tasks: [
            {
              id: "TASK-001",
              title: "Build entire website in one pass",
              description: "Create design system, hero, case-study, and security tests.",
              stage: "implementation",
              requirementIds: allReqIds,
              fileWhitelist: ["src/app/page.tsx"],
              verificationGates: ["npm run build passes"]
            }
          ]
        }),
      "SHALLOW_BUILD_REJECTED"
    );

    // 3. Rejects 4 tasks collapsed into only 2 waves (missing sequential milestone waves)
    expectTaskGraphError(
      () =>
        compileTaskGraph({
          project: webProject,
          tasks: [
            {
              id: "TASK-001",
              title: "Design System & public/ Assets",
              description: "Tokens and SVG assets.",
              stage: "setup",
              requirementIds: [allReqIds[0] ?? "REQ-001"],
              fileWhitelist: ["src/styles/tokens.css"],
              verificationGates: ["npm run typecheck passes"]
            },
            {
              id: "TASK-002",
              title: "Hero Choreography",
              description: "Pinned hero stage.",
              stage: "implementation",
              dependsOn: ["TASK-001"],
              requirementIds: [allReqIds[1] ?? "REQ-001"],
              fileWhitelist: ["src/hero.tsx"],
              verificationGates: ["Hero test passes"]
            },
            {
              id: "TASK-003",
              title: "Deep Case-Study Views",
              description: "Case-study view.",
              stage: "implementation",
              dependsOn: ["TASK-001"],
              requirementIds: [allReqIds[2] ?? "REQ-001"],
              fileWhitelist: ["src/case-study.tsx"],
              verificationGates: ["Case study test passes"]
            },
            {
              id: "TASK-004",
              title: "Security Hardening & Tests",
              description: "OWASP headers and tests.",
              stage: "verification",
              dependsOn: ["TASK-001"],
              requirementIds: allReqIds,
              fileWhitelist: ["tests/security.test.ts"],
              verificationGates: ["Security tests pass"]
            }
          ]
        }),
      "SHALLOW_BUILD_REJECTED"
    );

    // 4. Accepts properly decomposed 4-milestone explicit task graph across 4 sequential waves
    const validDecomposed = compileTaskGraph({
      project: webProject,
      tasks: [
        {
          id: "TASK-001",
          title: "Design System & public/ Assets",
          description: "Tokens, layout shell, and public/ SVG assets.",
          stage: "setup",
          requirementIds: [allReqIds[0] ?? "REQ-001"],
          fileWhitelist: ["src/styles/tokens.css", "public/svg/brand.svg"],
          verificationGates: ["npm run typecheck passes"]
        },
        {
          id: "TASK-002",
          title: "Pinned Hero Choreography",
          description: "GSAP and Lenis hero stage motion.",
          stage: "implementation",
          dependsOn: ["TASK-001"],
          requirementIds: [allReqIds[1] ?? "REQ-001"],
          fileWhitelist: ["src/components/HeroStage.tsx"],
          verificationGates: ["Hero choreography test passes"]
        },
        {
          id: "TASK-003",
          title: "Deep Case-Study Interactive Views",
          description: "Interactive case-study detail pages.",
          stage: "implementation",
          dependsOn: ["TASK-002"],
          requirementIds: [allReqIds[2] ?? "REQ-001"],
          fileWhitelist: ["src/components/CaseStudyView.tsx"],
          verificationGates: ["Case study view test passes"]
        },
        {
          id: "TASK-004",
          title: "OWASP Security Hardening & Tests",
          description: "Security headers, schema validation, and E2E tests.",
          stage: "verification",
          dependsOn: ["TASK-003"],
          requirementIds: allReqIds,
          fileWhitelist: ["src/security/headers.ts", "tests/security.test.ts"],
          verificationGates: ["OWASP security tests pass"]
        }
      ]
    });
    expect(validDecomposed.waves).toHaveLength(4);
    expect(validDecomposed.tasksMarkdown).toContain("## Vertical-Slice Milestones");
  });
});
