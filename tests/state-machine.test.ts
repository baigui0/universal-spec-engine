import type { Stats } from "node:fs";
import { lstat, mkdtemp, mkdir, readdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { compileBlueprint } from "../src/core/blueprint.js";
import {
  isBlueprintContractV1,
  isTaskGraphContractV1,
  PHASE_ORDER,
  type Phase
} from "../src/core/contracts.js";
import {
  atomicWriteJson,
  MAX_STATE_FILE_BYTES,
  ProjectStateMachine,
  resolveSafeStatePath,
  StateMachineError
} from "../src/core/state-machine.js";
import { compileTaskGraph } from "../src/core/task-graph.js";

const VALID_MANIFEST_HASH = "a".repeat(64);

function makeValidDecodeInput() {
  return {
    goal: "Build a deterministic universal spec engine",
    domain: "cli_tool" as const,
    targetPlatforms: ["node", "windows"],
    stackCandidates: [
      { ecosystem: "npm", name: "zod", version: "4.6.7" },
      { ecosystem: "npm", name: "typescript" }
    ]
  };
}

function makeValidResearchInput(resolved = true) {
  return {
    manifestHash: VALID_MANIFEST_HASH,
    verifiedAt: "2026-12-27T12:00:00.000Z",
    adaptersRun: ["npm-registry", "osv-dev"],
    blockingIssues: [
      {
        id: "CVE-2026-0001",
        severity: "critical" as const,
        category: "vulnerable" as const,
        target: "zod@4.6.7",
        message: "Example vulnerability requiring upgrade",
        resolved
      }
    ]
  };
}

function makeValidInterrogateInput(roundsCount: 1 | 2 | 3 = 3) {
  const allRounds = [
    {
      round: 1,
      questions: ["Should state files be stored per project handle?"],
      answers: ["Yes, one atomic JSON file per UUIDv4 handle."]
    },
    {
      round: 2,
      questions: ["How should validation failures behave?"],
      answers: ["Fail closed with structured error codes."]
    },
    {
      round: 3,
      questions: ["What automated verification gates are required?"],
      answers: ["Typecheck, build, static audit, and offline Vitest suite."]
    }
  ];
  return {
    rounds: allRounds.slice(0, roundsCount),
    lockedRequirements: ["Atomic JSON persistence", "Strict sequential phase gates"],
    userConfirmed: true as const
  };
}

function makeValidBlueprintInput() {
  return {
    architectureSummary: "Layered core state machine with strict Zod v4 contracts.",
    artifacts: {
      requirementsPath: "specs/requirements.md",
      designPath: "specs/design.md",
      tasksPath: "specs/tasks.md"
    },
    userSignedOff: true as const
  };
}

function makeValidBuildInput() {
  return {
    completedTaskIds: ["TASK-1", "TASK-2"],
    auditPassed: true
  };
}

async function expectStateMachineError(
  promise: Promise<unknown>,
  expectedCode: StateMachineError["code"]
): Promise<StateMachineError> {
  try {
    await promise;
    expect.fail(`Expected StateMachineError(${expectedCode}), but promise resolved.`);
  } catch (err: unknown) {
    expect(err).toBeInstanceOf(StateMachineError);
    const smErr = err as StateMachineError;
    expect(smErr.code).toBe(expectedCode);
    return smErr;
  }
}

describe("ProjectStateMachine", () => {
  let tempDir: string;
  let machine: ProjectStateMachine;

  beforeEach(async () => {
    tempDir = await mkdtemp(path.join(os.tmpdir(), "use-sm-test-"));
    machine = new ProjectStateMachine({ dataDir: tempDir });
  });

  afterEach(async () => {
    await rm(tempDir, { recursive: true, force: true });
  });

  it("creates a project in DECODE, persists to disk, and reloads cleanly", async () => {
    const created = await machine.createProject(makeValidDecodeInput());

    expect(created.schemaVersion).toBe(1);
    expect(created.currentPhase).toBe("DECODE");
    expect(created.history).toHaveLength(1);
    expect(created.history[0]?.from).toBeNull();
    expect(created.history[0]?.to).toBe("DECODE");

    const reloaded = await machine.getProject(created.projectHandle);
    expect(reloaded).toEqual(created);

    const files = await readdir(tempDir);
    expect(files).toEqual([`${created.projectHandle}.json`]);
  });

  it("enforces the full sequential lifecycle DECODE -> RESEARCH -> INTERROGATE -> BLUEPRINT -> BUILD", async () => {
    const created = await machine.createProject(makeValidDecodeInput());
    const handle = created.projectHandle;

    const gate0 = await machine.getGateStatus(handle);
    expect(gate0.currentPhase).toBe("DECODE");
    expect(gate0.nextPhase).toBe("RESEARCH");
    expect(gate0.canAdvance).toBe(true);

    const afterResearch = await machine.recordResearch(handle, makeValidResearchInput(true));
    expect(afterResearch.currentPhase).toBe("RESEARCH");
    expect(afterResearch.research?.manifestHash).toBe(VALID_MANIFEST_HASH);

    const afterInterrogate = await machine.advancePhase(
      handle,
      "INTERROGATE",
      makeValidInterrogateInput()
    );
    expect(afterInterrogate.currentPhase).toBe("INTERROGATE");
    expect(afterInterrogate.interrogate?.userConfirmed).toBe(true);

    const compiledBlueprint = compileBlueprint({ project: afterInterrogate });
    const afterBlueprint = await machine.advancePhase(
      handle,
      "BLUEPRINT",
      compiledBlueprint
    );
    expect(afterBlueprint.currentPhase).toBe("BLUEPRINT");
    expect(isBlueprintContractV1(afterBlueprint.blueprint)).toBe(true);
    if (isBlueprintContractV1(afterBlueprint.blueprint)) {
      expect(afterBlueprint.blueprint.blueprintHash).toBe(compiledBlueprint.blueprintHash);
    } else {
      expect.fail("Expected v1 blueprint contract in lifecycle smoke test.");
    }

    const afterBuild = await machine.advancePhase(handle, "BUILD", makeValidBuildInput());
    expect(afterBuild.currentPhase).toBe("BUILD");
    expect(afterBuild.build?.auditPassed).toBe(true);

    expect(afterBuild.history.map((entry) => entry.to)).toEqual([...PHASE_ORDER]);
    expect(afterBuild.history.map((entry) => entry.from)).toEqual([
      null,
      "DECODE",
      "RESEARCH",
      "INTERROGATE",
      "BLUEPRINT"
    ]);

    const finalGate = await machine.getGateStatus(handle);
    expect(finalGate.nextPhase).toBeNull();
    expect(finalGate.canAdvance).toBe(false);
    expect(finalGate.blockingReasons.length).toBeGreaterThan(0);
  });

  it("blocks every illegal phase skip with PHASE_SKIP_BLOCKED", async () => {
    const created = await machine.createProject(makeValidDecodeInput());
    const handle = created.projectHandle;

    const decodeSkips: readonly Phase[] = ["INTERROGATE", "BLUEPRINT", "BUILD"];
    for (const target of decodeSkips) {
      await expectStateMachineError(
        machine.advancePhase(handle, target, {}),
        "PHASE_SKIP_BLOCKED"
      );
    }

    await machine.recordResearch(handle, makeValidResearchInput(true));
    const researchSkips: readonly Phase[] = ["BLUEPRINT", "BUILD"];
    for (const target of researchSkips) {
      await expectStateMachineError(
        machine.advancePhase(handle, target, {}),
        "PHASE_SKIP_BLOCKED"
      );
    }

    await machine.advancePhase(handle, "INTERROGATE", makeValidInterrogateInput());
    await expectStateMachineError(
      machine.advancePhase(handle, "BUILD", {}),
      "PHASE_SKIP_BLOCKED"
    );
  });

  it("blocks backward and duplicate transitions with INVALID_TRANSITION", async () => {
    const created = await machine.createProject(makeValidDecodeInput());
    const handle = created.projectHandle;

    await expectStateMachineError(
      machine.advancePhase(handle, "DECODE", makeValidDecodeInput()),
      "INVALID_TRANSITION"
    );

    await machine.recordResearch(handle, makeValidResearchInput(true));
    await expectStateMachineError(
      machine.advancePhase(handle, "RESEARCH", makeValidResearchInput(true)),
      "INVALID_TRANSITION"
    );
    await expectStateMachineError(
      machine.advancePhase(handle, "DECODE", makeValidDecodeInput()),
      "INVALID_TRANSITION"
    );

    await machine.advancePhase(handle, "INTERROGATE", makeValidInterrogateInput());
    await expectStateMachineError(
      machine.recordResearch(handle, makeValidResearchInput(true)),
      "INVALID_TRANSITION"
    );
    await expectStateMachineError(
      machine.advancePhase(handle, "RESEARCH", makeValidResearchInput(true)),
      "INVALID_TRANSITION"
    );
  });

  it("enforces anti-shortcut gate: blocks RESEARCH -> INTERROGATE when blocking issues are unresolved", async () => {
    const created = await machine.createProject(makeValidDecodeInput());
    const handle = created.projectHandle;

    await machine.recordResearch(handle, makeValidResearchInput(false));

    const blockedGate = await machine.getGateStatus(handle);
    expect(blockedGate.canAdvance).toBe(false);
    expect(blockedGate.blockingReasons[0]).toContain("CVE-2026-0001");

    await expectStateMachineError(
      machine.advancePhase(handle, "INTERROGATE", makeValidInterrogateInput()),
      "BLOCKING_ISSUES_UNRESOLVED"
    );

    const updatedResearch = await machine.recordResearch(handle, makeValidResearchInput(true));
    expect(updatedResearch.currentPhase).toBe("RESEARCH");
    expect(updatedResearch.history).toHaveLength(2);

    const unblockedGate = await machine.getGateStatus(handle);
    expect(unblockedGate.canAdvance).toBe(true);
    expect(unblockedGate.blockingReasons).toEqual([]);

    const interrogated = await machine.advancePhase(
      handle,
      "INTERROGATE",
      makeValidInterrogateInput()
    );
    expect(interrogated.currentPhase).toBe("INTERROGATE");
  });

  it("rejects invalid contracts with CONTRACT_VALIDATION_FAILED", async () => {
    await expectStateMachineError(
      machine.createProject({ ...makeValidDecodeInput(), goal: "abc" }),
      "CONTRACT_VALIDATION_FAILED"
    );

    await expectStateMachineError(
      machine.createProject({ ...makeValidDecodeInput(), extraField: true }),
      "CONTRACT_VALIDATION_FAILED"
    );

    const created = await machine.createProject(makeValidDecodeInput());
    const handle = created.projectHandle;

    await expectStateMachineError(
      machine.recordResearch(handle, {
        ...makeValidResearchInput(true),
        manifestHash: "not-a-sha256"
      }),
      "CONTRACT_VALIDATION_FAILED"
    );

    await machine.recordResearch(handle, makeValidResearchInput(true));

    await expectStateMachineError(
      machine.advancePhase(handle, "INTERROGATE", {
        ...makeValidInterrogateInput(),
        userConfirmed: false
      }),
      "CONTRACT_VALIDATION_FAILED"
    );

    await machine.advancePhase(handle, "INTERROGATE", makeValidInterrogateInput());

    await expectStateMachineError(
      machine.advancePhase(handle, "BLUEPRINT", {
        ...makeValidBlueprintInput(),
        userSignedOff: false
      }),
      "CONTRACT_VALIDATION_FAILED"
    );
  });

  it("rejects path traversal and malformed handles with INVALID_HANDLE", async () => {
    const badHandles: unknown[] = [
      "../evil",
      "..\\evil",
      "handle\0.json",
      "12345678-1234-1234-8234-1234567890ab",
      "12345678-1234-4234-8234-1234567890AB",
      "not-a-uuid",
      "",
      123,
      null
    ];

    for (const badHandle of badHandles) {
      await expectStateMachineError(resolveSafeStatePath(tempDir, badHandle), "INVALID_HANDLE");
      await expectStateMachineError(machine.getProject(badHandle), "INVALID_HANDLE");
    }
  });

  it("rejects missing and corrupted state files", async () => {
    const missingHandle = "11111111-1111-4111-8111-111111111111";
    await expectStateMachineError(machine.getProject(missingHandle), "PROJECT_NOT_FOUND");

    const badJsonHandle = "22222222-2222-4222-8222-222222222222";
    await writeFile(path.join(tempDir, `${badJsonHandle}.json`), "{not-json", "utf8");
    await expectStateMachineError(machine.getProject(badJsonHandle), "CORRUPTED_STATE");

    const tamperedHandle = "33333333-3333-4333-8333-333333333333";
    await writeFile(
      path.join(tempDir, `${tamperedHandle}.json`),
      JSON.stringify({ schemaVersion: 1, projectHandle: tamperedHandle, currentPhase: "UNKNOWN" }),
      "utf8"
    );
    await expectStateMachineError(machine.getProject(tamperedHandle), "CORRUPTED_STATE");
  });

  it("rejects symlinked leaf state files and symlinked dataDir parents deterministically on all platforms (F-06)", async () => {
    const created = await machine.createProject(makeValidDecodeInput());
    const realFile = path.join(tempDir, `${created.projectHandle}.json`);

    // 1. Deterministic leaf-file symlink test via fsHooks.lstat
    const leafSymlinkMachine = new ProjectStateMachine({
      dataDir: tempDir,
      fsHooks: {
        lstat: async (target) => {
          if (path.resolve(String(target)) === path.resolve(realFile)) {
            return { isSymbolicLink: () => true } as unknown as Stats;
          }
          return lstat(target);
        }
      }
    });
    await expectStateMachineError(
      leafSymlinkMachine.getProject(created.projectHandle),
      "SYMLINK_REJECTED"
    );

    // 2. Deterministic parent dataDir symlink test via fsHooks.lstat
    const parentSymlinkMachine = new ProjectStateMachine({
      dataDir: tempDir,
      fsHooks: {
        lstat: async (target) => {
          if (path.resolve(String(target)) === path.resolve(tempDir)) {
            return { isSymbolicLink: () => true } as unknown as Stats;
          }
          return lstat(target);
        }
      }
    });
    await expectStateMachineError(
      parentSymlinkMachine.getProject(created.projectHandle),
      "SYMLINK_REJECTED"
    );

    // 3. Real OS symlink check when permitted by the host OS
    const symlinkHandle = "44444444-4444-4444-8444-444444444444";
    const symlinkPath = path.join(tempDir, `${symlinkHandle}.json`);
    let symlinkCreated = false;
    try {
      await symlink(realFile, symlinkPath, "file");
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
      await expectStateMachineError(machine.getProject(symlinkHandle), "SYMLINK_REJECTED");
      await expectStateMachineError(
        machine.recordResearch(symlinkHandle, makeValidResearchInput(true)),
        "SYMLINK_REJECTED"
      );
    }
  });

  it("rejects oversized state files (> 4 MiB) with CORRUPTED_STATE without OOM (F-05)", async () => {
    const hugeHandle = "66666666-6666-4666-8666-666666666666";
    const hugePath = path.join(tempDir, `${hugeHandle}.json`);
    await writeFile(hugePath, Buffer.alloc(MAX_STATE_FILE_BYTES + 1, 0x20));

    await expectStateMachineError(machine.getProject(hugeHandle), "CORRUPTED_STATE");
  });

  it("rejects Windows reserved device names and device namespaces in dataDir (F-07)", () => {
    const unsafeDirs = [
      "NUL",
      "CON",
      "COM1",
      path.join(tempDir, "LPT1.json"),
      path.join(tempDir, "CONIN$"),
      "\\\\.\\NUL",
      path.join(tempDir, "trailing-dot.")
    ];

    for (const unsafeDir of unsafeDirs) {
      expect(() => new ProjectStateMachine({ dataDir: unsafeDir })).toThrowError(StateMachineError);
      try {
        new ProjectStateMachine({ dataDir: unsafeDir });
      } catch (err: unknown) {
        expect((err as StateMachineError).code).toBe("PATH_TRAVERSAL_BLOCKED");
      }
    }
  });

  it("serializes concurrent mutations via per-handle mutex without corruption or leftover .tmp files", async () => {
    const created = await machine.createProject(makeValidDecodeInput());
    const handle = created.projectHandle;

    const results = await Promise.all(
      Array.from({ length: 10 }, (_, idx) =>
        machine.recordResearch(handle, {
          ...makeValidResearchInput(true),
          manifestHash: idx.toString(16).repeat(64).slice(0, 64),
          adaptersRun: [`adapter-${idx}`]
        })
      )
    );

    expect(results).toHaveLength(10);
    const finalState = await machine.getProject(handle);
    expect(finalState.currentPhase).toBe("RESEARCH");
    expect(finalState.history).toHaveLength(2);

    const files = await readdir(tempDir);
    expect(files).toEqual([`${handle}.json`]);
    const raw = await readFile(path.join(tempDir, `${handle}.json`), "utf8");
    expect(() => JSON.parse(raw)).not.toThrow();
  });

  it("leaves zero .tmp files on simulated atomicWriteJson failure", async () => {
    const collisionPath = path.join(tempDir, "55555555-5555-4555-8555-555555555555.json");
    await mkdir(collisionPath);

    await expectStateMachineError(
      atomicWriteJson(collisionPath, { test: true }),
      "PERSISTENCE_FAILED"
    );

    const files = await readdir(tempDir);
    expect(files.filter((name) => name.endsWith(".tmp"))).toEqual([]);
  });

  it("resolveBlockingIssue validates note length, resolves one blocker at a time, and unblocks recordInterrogation", async () => {
    const created = await machine.createProject(makeValidDecodeInput());
    const handle = created.projectHandle;

    await machine.recordResearch(handle, {
      manifestHash: VALID_MANIFEST_HASH,
      verifiedAt: "2026-12-27T12:00:00.000Z",
      adaptersRun: ["deps-dev", "osv-dev"],
      blockingIssues: [
        {
          id: "ISSUE-1",
          severity: "critical",
          category: "vulnerable",
          target: "pkg-a@1.0.0",
          message: "Critical vulnerability in pkg-a",
          resolved: false
        },
        {
          id: "ISSUE-2",
          severity: "high",
          category: "deprecated",
          target: "pkg-b@2.0.0",
          message: "Deprecated pkg-b",
          resolved: false
        }
      ]
    });

    // Rejects short/rubber-stamp resolutionNote
    await expectStateMachineError(
      machine.resolveBlockingIssue(handle, { issueId: "ISSUE-1", resolutionNote: "ok" }),
      "INVALID_INPUT"
    );

    // Rejects unknown issueId
    await expectStateMachineError(
      machine.resolveBlockingIssue(handle, {
        issueId: "ISSUE-999",
        resolutionNote: "Upgraded to patched version 1.2.3."
      }),
      "NOT_FOUND"
    );

    // Resolve ISSUE-1 only -> ISSUE-2 remains unresolved and gate stays blocked
    const afterFirst = await machine.resolveBlockingIssue(handle, {
      issueId: "ISSUE-1",
      resolutionNote: "Upgraded pkg-a to patched version 1.0.5."
    });
    expect(afterFirst.research?.blockingIssues[0]?.resolved).toBe(true);
    expect(afterFirst.research?.blockingIssues[0]?.resolutionNote).toBe(
      "Upgraded pkg-a to patched version 1.0.5."
    );
    expect(afterFirst.research?.blockingIssues[1]?.resolved).toBe(false);

    await expectStateMachineError(
      machine.recordInterrogation(handle, makeValidInterrogateInput()),
      "GATE_BLOCKED"
    );

    // Resolve ISSUE-2 -> unblocks RESEARCH -> INTERROGATE
    const afterSecond = await machine.resolveBlockingIssue(handle, {
      issueId: "ISSUE-2",
      resolutionNote: "Replaced pkg-b with actively maintained native module."
    });
    expect(afterSecond.research?.blockingIssues.every((i) => i.resolved)).toBe(true);

    const round1State = await machine.recordInterrogation(handle, makeValidInterrogateInput(1));
    expect(round1State.currentPhase).toBe("INTERROGATE");
    expect(round1State.history.at(-1)?.from).toBe("RESEARCH");
    expect(round1State.history.at(-1)?.to).toBe("INTERROGATE");

    // Multi-round layering while already in INTERROGATE
    const round2State = await machine.recordInterrogation(handle, {
      rounds: [
        ...makeValidInterrogateInput(1).rounds,
        {
          round: 2,
          questions: ["Fail-closed error policy?"],
          answers: ["Return structured error codes without stack traces."]
        }
      ],
      lockedRequirements: [
        ...makeValidInterrogateInput(1).lockedRequirements,
        "Structured fail-closed errors"
      ],
      userConfirmed: true
    });
    expect(round2State.currentPhase).toBe("INTERROGATE");
    expect(round2State.interrogate?.rounds).toHaveLength(2);
    expect(round2State.history).toHaveLength(3);
  });

  it("blocks BLUEPRINT until all 3 interrogation rounds are completed and enforces sequential rounds (P2-01)", async () => {
    const created = await machine.createProject(makeValidDecodeInput());
    const handle = created.projectHandle;
    await machine.recordResearch(handle, makeValidResearchInput(true));

    // Cannot persist Round 2 without Round 1, or Round 3 without Rounds 1 & 2
    await expectStateMachineError(
      machine.recordInterrogation(handle, {
        rounds: [{ round: 2, questions: ["Q2?"], answers: ["A2"] }],
        lockedRequirements: ["Req 2"],
        userConfirmed: true
      }),
      "GATE_BLOCKED"
    );
    await expectStateMachineError(
      machine.recordInterrogation(handle, {
        rounds: [
          { round: 1, questions: ["Q1?"], answers: ["A1"] },
          { round: 3, questions: ["Q3?"], answers: ["A3"] }
        ],
        lockedRequirements: ["Req 1", "Req 3"],
        userConfirmed: true
      }),
      "GATE_BLOCKED"
    );

    // Only Round 1 -> INTERROGATE gate blocks BLUEPRINT
    await machine.recordInterrogation(handle, makeValidInterrogateInput(1));
    const gateAfterR1 = await machine.getGateStatus(handle);
    expect(gateAfterR1.currentPhase).toBe("INTERROGATE");
    expect(gateAfterR1.nextPhase).toBe("BLUEPRINT");
    expect(gateAfterR1.canAdvance).toBe(false);
    expect(gateAfterR1.blockingReasons[0]).toContain("2, 3");

    await expectStateMachineError(
      machine.advancePhase(handle, "BLUEPRINT", makeValidBlueprintInput()),
      "GATE_BLOCKED"
    );

    // Rounds 1 & 2 -> still blocks BLUEPRINT (missing round 3)
    await machine.recordInterrogation(handle, makeValidInterrogateInput(2));
    const gateAfterR2 = await machine.getGateStatus(handle);
    expect(gateAfterR2.canAdvance).toBe(false);
    expect(gateAfterR2.blockingReasons[0]).toContain("3");

    await expectStateMachineError(
      machine.advancePhase(handle, "BLUEPRINT", makeValidBlueprintInput()),
      "GATE_BLOCKED"
    );

    // Rounds 1, 2, 3 -> unblocks BLUEPRINT
    await machine.recordInterrogation(handle, makeValidInterrogateInput(3));
    const gateAfterR3 = await machine.getGateStatus(handle);
    expect(gateAfterR3.canAdvance).toBe(true);
    expect(gateAfterR3.blockingReasons).toEqual([]);

    const blueprintState = await machine.advancePhase(
      handle,
      "BLUEPRINT",
      makeValidBlueprintInput()
    );
    expect(blueprintState.currentPhase).toBe("BLUEPRINT");
  });

  it("rejects invisible Unicode, trivial punctuation, and re-resolving an already-resolved blocker (P2-09)", async () => {
    const created = await machine.createProject(makeValidDecodeInput());
    const handle = created.projectHandle;
    await machine.recordResearch(handle, makeValidResearchInput(false));

    await expectStateMachineError(
      machine.resolveBlockingIssue(handle, {
        issueId: "CVE-2026-0001",
        resolutionNote: "          " + "\u200B".repeat(10)
      }),
      "INVALID_INPUT"
    );

    await expectStateMachineError(
      machine.resolveBlockingIssue(handle, {
        issueId: "CVE-2026-0001",
        resolutionNote: ".........."
      }),
      "INVALID_INPUT"
    );

    await machine.resolveBlockingIssue(handle, {
      issueId: "CVE-2026-0001",
      resolutionNote: "Upgraded zod to patched release 4.6.8."
    });

    await expectStateMachineError(
      machine.resolveBlockingIssue(handle, {
        issueId: "CVE-2026-0001",
        resolutionNote: "Attempted overwrite of already-resolved audit note."
      }),
      "INVALID_INPUT"
    );
  });

  it("aborts recordResearch inside withHandleLock without mutating disk state in DECODE (P2-02)", async () => {
    const created = await machine.createProject(makeValidDecodeInput());
    const handle = created.projectHandle;

    const controller = new AbortController();
    controller.abort(new Error("Cancelled before disk write"));

    await expect(
      machine.recordResearch(handle, makeValidResearchInput(true), {
        signal: controller.signal
      })
    ).rejects.toThrow("Cancelled before disk write");

    const reloaded = await machine.getProject(handle);
    expect(reloaded.currentPhase).toBe("DECODE");
    expect(reloaded.research).toBeUndefined();
  });

  it("recordBlueprint enforces strict INTERROGATE -> BLUEPRINT gates across tracks, blockers, and stale manifestHash", async () => {
    // 1. Blocks when research is missing or project is still in DECODE
    const decodeProject = await machine.createProject(makeValidDecodeInput());
    const dummyBlueprint = compileBlueprint({
      project: {
        ...decodeProject,
        research: makeValidResearchInput(true)
      }
    });
    await expectStateMachineError(
      machine.recordBlueprint(decodeProject.projectHandle, dummyBlueprint),
      "GATE_BLOCKED"
    );

    // 2. Blocks when unresolved blockingIssues remain even if project is in INTERROGATE
    const unresolvedHandle = "77777777-7777-4777-8777-777777777777";
    await writeFile(
      path.join(tempDir, `${unresolvedHandle}.json`),
      JSON.stringify({
        schemaVersion: 1,
        projectHandle: unresolvedHandle,
        currentPhase: "INTERROGATE",
        createdAt: "2026-12-27T10:00:00.000Z",
        updatedAt: "2026-12-27T10:05:00.000Z",
        decode: makeValidDecodeInput(),
        research: makeValidResearchInput(false),
        interrogate: makeValidInterrogateInput(3),
        history: []
      }),
      "utf8"
    );
    const unresolvedState = await machine.getProject(unresolvedHandle);
    const unresolvedBp = compileBlueprint({ project: unresolvedState });
    await expectStateMachineError(
      machine.recordBlueprint(unresolvedHandle, unresolvedBp),
      "GATE_BLOCKED"
    );

    // 3. Blocks standard/enterprise when only Round 1 is completed
    const stdProject = await machine.createProject({
      ...makeValidDecodeInput(),
      track: "standard"
    });
    await machine.recordResearch(stdProject.projectHandle, makeValidResearchInput(true));
    const stdR1 = await machine.recordInterrogation(
      stdProject.projectHandle,
      makeValidInterrogateInput(1)
    );
    const stdBp = compileBlueprint({ project: stdR1 });
    await expectStateMachineError(
      machine.recordBlueprint(stdProject.projectHandle, stdBp),
      "GATE_BLOCKED"
    );

    // 4. Blocks stale blueprint whose manifestHash mismatches state.research.manifestHash
    const stdR3 = await machine.recordInterrogation(
      stdProject.projectHandle,
      makeValidInterrogateInput(3)
    );
    const staleBp = {
      ...compileBlueprint({ project: stdR3 }),
      manifestHash: "f".repeat(64)
    };
    await expectStateMachineError(
      machine.recordBlueprint(stdProject.projectHandle, staleBp),
      "GATE_BLOCKED"
    );

    // 5. Succeeds on standard after Rounds 1-3 and allows idempotent re-compile in BLUEPRINT
    const freshBp = compileBlueprint({ project: stdR3 });
    const stdAfterBp = await machine.recordBlueprint(stdProject.projectHandle, freshBp);
    expect(stdAfterBp.currentPhase).toBe("BLUEPRINT");
    expect(stdAfterBp.history.at(-1)).toMatchObject({ from: "INTERROGATE", to: "BLUEPRINT" });
    if (stdAfterBp.blueprint !== undefined && "blueprintHash" in stdAfterBp.blueprint) {
      expect(stdAfterBp.blueprint.blueprintHash).toBe(freshBp.blueprintHash);
    } else {
      expect.fail("Expected compiled BlueprintContract on project state.");
    }

    const recompiled = await machine.recordBlueprint(stdProject.projectHandle, freshBp);
    expect(recompiled.currentPhase).toBe("BLUEPRINT");
    expect(recompiled.history).toHaveLength(stdAfterBp.history.length);

    // 6. Succeeds on quick track after Round 1 only
    const quickProject = await machine.createProject({
      ...makeValidDecodeInput(),
      track: "quick"
    });
    await machine.recordResearch(quickProject.projectHandle, makeValidResearchInput(true));
    const quickR1 = await machine.recordInterrogation(
      quickProject.projectHandle,
      makeValidInterrogateInput(1)
    );
    const quickBp = compileBlueprint({ project: quickR1 });
    const quickAfterBp = await machine.recordBlueprint(quickProject.projectHandle, quickBp);
    expect(quickAfterBp.currentPhase).toBe("BLUEPRINT");

    // 7. Legacy persisted <handle>.json without blueprint field loads cleanly
    const legacyHandle = "88888888-8888-4888-8888-888888888888";
    await writeFile(
      path.join(tempDir, `${legacyHandle}.json`),
      JSON.stringify({
        schemaVersion: 1,
        projectHandle: legacyHandle,
        currentPhase: "INTERROGATE",
        createdAt: "2026-12-27T10:00:00.000Z",
        updatedAt: "2026-12-27T10:05:00.000Z",
        decode: makeValidDecodeInput(),
        research: makeValidResearchInput(true),
        interrogate: makeValidInterrogateInput(3),
        history: []
      }),
      "utf8"
    );
    const legacyLoaded = await machine.getProject(legacyHandle);
    expect(legacyLoaded.blueprint).toBeUndefined();
    expect(legacyLoaded.currentPhase).toBe("INTERROGATE");
    expect(isBlueprintContractV1(legacyLoaded.blueprint)).toBe(false);
  });

  it("enforces recordBlueprint phase guards, advancePhase BLUEPRINT gate parity across quick/standard tracks, and isBlueprintContractV1 (P4A-07, P4A-08, P4A-10)", async () => {
    // 1. recordBlueprint rejects RESEARCH and BUILD phases with GATE_BLOCKED
    const researchProj = await machine.createProject({
      ...makeValidDecodeInput(),
      track: "quick"
    });
    const researched = await machine.recordResearch(
      researchProj.projectHandle,
      makeValidResearchInput(true)
    );
    const dummyBp = compileBlueprint({
      project: { ...researched, interrogate: makeValidInterrogateInput(1) }
    });
    await expectStateMachineError(
      machine.recordBlueprint(researchProj.projectHandle, dummyBp),
      "GATE_BLOCKED"
    );

    const interrogated = await machine.recordInterrogation(
      researchProj.projectHandle,
      makeValidInterrogateInput(1)
    );
    const validQuickBp = compileBlueprint({ project: interrogated });
    expect(isBlueprintContractV1(validQuickBp)).toBe(true);
    expect(isBlueprintContractV1(makeValidBlueprintInput())).toBe(false);
    expect(isBlueprintContractV1(undefined)).toBe(false);

    await machine.recordBlueprint(researchProj.projectHandle, validQuickBp);
    await machine.advancePhase(researchProj.projectHandle, "BUILD", makeValidBuildInput());
    await expectStateMachineError(
      machine.recordBlueprint(researchProj.projectHandle, validQuickBp),
      "GATE_BLOCKED"
    );

    // 2. advancePhase("BLUEPRINT") blocks unresolved blockingIssues on BOTH quick and standard tracks (P4A-07)
    for (const track of ["quick", "standard"] as const) {
      const blockedHandle =
        track === "quick"
          ? "99999999-1111-4999-8999-999999999991"
          : "99999999-2222-4999-8999-999999999992";
      await writeFile(
        path.join(tempDir, `${blockedHandle}.json`),
        JSON.stringify({
          schemaVersion: 1,
          projectHandle: blockedHandle,
          currentPhase: "INTERROGATE",
          createdAt: "2026-12-27T10:00:00.000Z",
          updatedAt: "2026-12-27T10:05:00.000Z",
          decode: { ...makeValidDecodeInput(), track },
          research: makeValidResearchInput(false),
          interrogate: makeValidInterrogateInput(track === "quick" ? 1 : 3),
          history: []
        }),
        "utf8"
      );

      await expectStateMachineError(
        machine.advancePhase(blockedHandle, "BLUEPRINT", makeValidBlueprintInput()),
        "GATE_BLOCKED"
      );
    }

    // 3. advancePhase("BLUEPRINT") rejects stale manifestHash for v1 BlueprintContract on quick & standard tracks
    const stdProj = await machine.createProject({
      ...makeValidDecodeInput(),
      track: "standard"
    });
    await machine.recordResearch(stdProj.projectHandle, makeValidResearchInput(true));
    const stdR3 = await machine.recordInterrogation(
      stdProj.projectHandle,
      makeValidInterrogateInput(3)
    );
    const staleV1Bp = {
      ...compileBlueprint({ project: stdR3 }),
      manifestHash: "e".repeat(64)
    };
    await expectStateMachineError(
      machine.advancePhase(stdProj.projectHandle, "BLUEPRINT", staleV1Bp),
      "GATE_BLOCKED"
    );
  });

  it("enforces strict BLUEPRINT -> BUILD gate via recordTaskGraph and advancePhase('BUILD'), rejects legacy/stale contracts, and supports idempotent BUILD re-compile", async () => {
    // 1. Build a valid BLUEPRINT project on quick track to produce a real TaskGraphContract
    const validProj = await machine.createProject({
      ...makeValidDecodeInput(),
      track: "quick"
    });
    await machine.recordResearch(validProj.projectHandle, makeValidResearchInput(true));
    await machine.recordInterrogation(validProj.projectHandle, makeValidInterrogateInput(1));
    const readyState = await machine.recordBlueprint(
      validProj.projectHandle,
      compileBlueprint({ project: await machine.getProject(validProj.projectHandle) })
    );
    const validTaskGraph = compileTaskGraph({ project: readyState });
    expect(isTaskGraphContractV1(validTaskGraph)).toBe(true);
    expect(isTaskGraphContractV1(undefined)).toBe(false);
    expect(isTaskGraphContractV1(makeValidBuildInput())).toBe(false);

    // 2. Rejects DECODE, RESEARCH, and INTERROGATE phases
    const decodeProj = await machine.createProject({ ...makeValidDecodeInput(), track: "quick" });
    await expectStateMachineError(
      machine.recordTaskGraph(decodeProj.projectHandle, validTaskGraph),
      "GATE_BLOCKED"
    );
    await expectStateMachineError(
      machine.advancePhase(decodeProj.projectHandle, "BUILD", validTaskGraph),
      "PHASE_SKIP_BLOCKED"
    );

    await machine.recordResearch(decodeProj.projectHandle, makeValidResearchInput(true));
    await expectStateMachineError(
      machine.recordTaskGraph(decodeProj.projectHandle, validTaskGraph),
      "GATE_BLOCKED"
    );
    await expectStateMachineError(
      machine.advancePhase(decodeProj.projectHandle, "BUILD", validTaskGraph),
      "PHASE_SKIP_BLOCKED"
    );

    await machine.recordInterrogation(decodeProj.projectHandle, makeValidInterrogateInput(1));
    await expectStateMachineError(
      machine.recordTaskGraph(decodeProj.projectHandle, validTaskGraph),
      "GATE_BLOCKED"
    );
    await expectStateMachineError(
      machine.advancePhase(decodeProj.projectHandle, "BUILD", validTaskGraph),
      "PHASE_SKIP_BLOCKED"
    );

    // 3. Rejects legacy blueprint in BLUEPRINT phase on both recordTaskGraph and advancePhase("BUILD")
    const legacyBpProj = await machine.createProject({ ...makeValidDecodeInput(), track: "quick" });
    await machine.recordResearch(legacyBpProj.projectHandle, makeValidResearchInput(true));
    await machine.recordInterrogation(legacyBpProj.projectHandle, makeValidInterrogateInput(1));
    await machine.advancePhase(legacyBpProj.projectHandle, "BLUEPRINT", makeValidBlueprintInput());
    await expectStateMachineError(
      machine.recordTaskGraph(legacyBpProj.projectHandle, {
        ...validTaskGraph,
        projectHandle: legacyBpProj.projectHandle
      }),
      "GATE_BLOCKED"
    );
    await expectStateMachineError(
      machine.advancePhase(legacyBpProj.projectHandle, "BUILD", makeValidBuildInput()),
      "GATE_BLOCKED"
    );

    // 4. Rejects unresolved blockingIssues even when persisted state is in BLUEPRINT
    const unresolvedBpHandle = "aaaaaaaa-1111-4aaa-8aaa-111111111111";
    await writeFile(
      path.join(tempDir, `${unresolvedBpHandle}.json`),
      JSON.stringify({
        schemaVersion: 1,
        projectHandle: unresolvedBpHandle,
        currentPhase: "BLUEPRINT",
        createdAt: "2026-12-27T10:00:00.000Z",
        updatedAt: "2026-12-27T10:05:00.000Z",
        decode: { ...makeValidDecodeInput(), track: "quick" },
        research: makeValidResearchInput(false),
        interrogate: makeValidInterrogateInput(1),
        blueprint: readyState.blueprint,
        history: []
      }),
      "utf8"
    );
    await expectStateMachineError(
      machine.recordTaskGraph(unresolvedBpHandle, {
        ...validTaskGraph,
        projectHandle: unresolvedBpHandle
      }),
      "GATE_BLOCKED"
    );
    await expectStateMachineError(
      machine.advancePhase(unresolvedBpHandle, "BUILD", makeValidBuildInput()),
      "GATE_BLOCKED"
    );

    // 5. Rejects stale blueprintHash, stale manifestHash, and mismatched projectHandle
    await expectStateMachineError(
      machine.recordTaskGraph(validProj.projectHandle, {
        ...validTaskGraph,
        blueprintHash: "0".repeat(64)
      }),
      "GATE_BLOCKED"
    );
    await expectStateMachineError(
      machine.recordTaskGraph(validProj.projectHandle, {
        ...validTaskGraph,
        manifestHash: "1".repeat(64)
      }),
      "GATE_BLOCKED"
    );
    await expectStateMachineError(
      machine.recordTaskGraph(validProj.projectHandle, {
        ...validTaskGraph,
        projectHandle: decodeProj.projectHandle
      }),
      "GATE_BLOCKED"
    );
    await expectStateMachineError(
      machine.advancePhase(validProj.projectHandle, "BUILD", {
        ...validTaskGraph,
        blueprintHash: "2".repeat(64)
      }),
      "GATE_BLOCKED"
    );

    // 6. Succeeds BLUEPRINT -> BUILD via recordTaskGraph and supports idempotent re-compile in BUILD
    const afterBuild = await machine.recordTaskGraph(validProj.projectHandle, validTaskGraph);
    expect(afterBuild.currentPhase).toBe("BUILD");
    expect(afterBuild.history.at(-1)).toMatchObject({ from: "BLUEPRINT", to: "BUILD" });
    expect(isTaskGraphContractV1(afterBuild.taskGraph)).toBe(true);
    expect(afterBuild.taskGraph?.tasksHash).toBe(validTaskGraph.tasksHash);

    const recompiledBuild = await machine.recordTaskGraph(validProj.projectHandle, validTaskGraph);
    expect(recompiledBuild.currentPhase).toBe("BUILD");
    expect(recompiledBuild.history).toHaveLength(afterBuild.history.length);

    // 7. Legacy persisted <handle>.json without taskGraph loads cleanly
    const legacyNoTgHandle = "bbbbbbbb-2222-4bbb-8bbb-222222222222";
    await writeFile(
      path.join(tempDir, `${legacyNoTgHandle}.json`),
      JSON.stringify({
        schemaVersion: 1,
        projectHandle: legacyNoTgHandle,
        currentPhase: "BLUEPRINT",
        createdAt: "2026-12-27T10:00:00.000Z",
        updatedAt: "2026-12-27T10:05:00.000Z",
        decode: makeValidDecodeInput(),
        research: makeValidResearchInput(true),
        interrogate: makeValidInterrogateInput(3),
        blueprint: readyState.blueprint,
        history: []
      }),
      "utf8"
    );
    const loadedNoTg = await machine.getProject(legacyNoTgHandle);
    expect(loadedNoTg.taskGraph).toBeUndefined();
    expect(isTaskGraphContractV1(loadedNoTg.taskGraph)).toBe(false);
  });

  it("clears stale taskGraph/build when blueprint changes and enforces manifestHash/projectHandle parity in getGateStatus and advancePhase('BUILD') (P4B-05, P4B-08)", async () => {
    const proj = await machine.createProject({
      ...makeValidDecodeInput(),
      track: "quick"
    });
    await machine.recordResearch(proj.projectHandle, makeValidResearchInput(true));
    const interrogated = await machine.recordInterrogation(
      proj.projectHandle,
      makeValidInterrogateInput(1)
    );

    const bp1 = compileBlueprint({
      project: interrogated,
      requirements: [
        {
          title: "Initial Requirement",
          pattern: "ubiquitous",
          statement: "The system SHALL enforce initial rule.",
          verificationOracle: "Initial unit test passes."
        }
      ]
    });
    const bpState1 = await machine.recordBlueprint(proj.projectHandle, bp1);
    const tg1 = compileTaskGraph({ project: bpState1 });

    // Simulate a persisted state in BLUEPRINT phase that still has a stale taskGraph from an earlier run
    const stateFilePath = path.join(tempDir, `${proj.projectHandle}.json`);
    const persisted = JSON.parse(await readFile(stateFilePath, "utf8")) as Record<string, unknown>;
    persisted["taskGraph"] = tg1;
    persisted["build"] = { completedTaskIds: ["TASK-001"], auditPassed: true };
    await writeFile(stateFilePath, JSON.stringify(persisted, null, 2), "utf8");

    // Re-compiling blueprint with a new blueprintHash clears stale taskGraph and build
    const bp2 = compileBlueprint({
      project: interrogated,
      requirements: [
        {
          title: "Updated Requirement",
          pattern: "ubiquitous",
          statement: "The system SHALL enforce updated rule.",
          verificationOracle: "Updated unit test passes."
        }
      ]
    });
    expect(bp2.blueprintHash).not.toBe(bp1.blueprintHash);
    const bpState2 = await machine.recordBlueprint(proj.projectHandle, bp2);
    expect(bpState2.taskGraph).toBeUndefined();
    expect(bpState2.build).toBeUndefined();

    // advancePhase("BLUEPRINT") also clears any stale taskGraph/build attached prior to transition
    const advHandle = "eeeeeeee-5555-4eee-8eee-555555555555";
    await writeFile(
      path.join(tempDir, `${advHandle}.json`),
      JSON.stringify({
        schemaVersion: 1,
        projectHandle: advHandle,
        currentPhase: "INTERROGATE",
        createdAt: "2026-12-27T10:00:00.000Z",
        updatedAt: "2026-12-27T10:05:00.000Z",
        decode: { ...makeValidDecodeInput(), track: "quick" },
        research: makeValidResearchInput(true),
        interrogate: makeValidInterrogateInput(1),
        taskGraph: { ...tg1, projectHandle: advHandle },
        build: { completedTaskIds: ["TASK-001"], auditPassed: true },
        history: []
      }),
      "utf8"
    );
    const advState = await machine.getProject(advHandle);
    const advBp = compileBlueprint({ project: advState });
    const afterAdvBp = await machine.advancePhase(advHandle, "BLUEPRINT", advBp);
    expect(afterAdvBp.taskGraph).toBeUndefined();
    expect(afterAdvBp.build).toBeUndefined();

    // Mismatched blueprint.manifestHash or blueprint.projectHandle makes getGateStatus return canAdvance: false and blocks advancePhase("BUILD")
    const mismatchManifestHandle = "cccccccc-3333-4ccc-8ccc-333333333333";
    await writeFile(
      path.join(tempDir, `${mismatchManifestHandle}.json`),
      JSON.stringify({
        schemaVersion: 1,
        projectHandle: mismatchManifestHandle,
        currentPhase: "BLUEPRINT",
        createdAt: "2026-12-27T10:00:00.000Z",
        updatedAt: "2026-12-27T10:05:00.000Z",
        decode: { ...makeValidDecodeInput(), track: "quick" },
        research: makeValidResearchInput(true),
        interrogate: makeValidInterrogateInput(1),
        blueprint: { ...bp2, projectHandle: mismatchManifestHandle, manifestHash: "f".repeat(64) },
        history: []
      }),
      "utf8"
    );
    const gateBadManifest = await machine.getGateStatus(mismatchManifestHandle);
    expect(gateBadManifest.canAdvance).toBe(false);
    expect(gateBadManifest.blockingReasons.some((r) => r.includes("manifestHash"))).toBe(true);
    await expectStateMachineError(
      machine.advancePhase(mismatchManifestHandle, "BUILD", makeValidBuildInput()),
      "GATE_BLOCKED"
    );

    const mismatchHandleProj = "dddddddd-4444-4ddd-8ddd-444444444444";
    await writeFile(
      path.join(tempDir, `${mismatchHandleProj}.json`),
      JSON.stringify({
        schemaVersion: 1,
        projectHandle: mismatchHandleProj,
        currentPhase: "BLUEPRINT",
        createdAt: "2026-12-27T10:00:00.000Z",
        updatedAt: "2026-12-27T10:05:00.000Z",
        decode: { ...makeValidDecodeInput(), track: "quick" },
        research: makeValidResearchInput(true),
        interrogate: makeValidInterrogateInput(1),
        blueprint: bp2,
        history: []
      }),
      "utf8"
    );
    const gateBadHandle = await machine.getGateStatus(mismatchHandleProj);
    expect(gateBadHandle.canAdvance).toBe(false);
    expect(gateBadHandle.blockingReasons.some((r) => r.includes("projectHandle"))).toBe(true);
    await expectStateMachineError(
      machine.advancePhase(mismatchHandleProj, "BUILD", makeValidBuildInput()),
      "GATE_BLOCKED"
    );
  });
});
