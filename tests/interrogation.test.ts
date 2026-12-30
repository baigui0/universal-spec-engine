import { describe, expect, it } from "vitest";
import {
  DecodeDomainSchema,
  type DecodeDomain,
  type ProjectState
} from "../src/core/contracts.js";
import {
  buildElicitationFormSchema,
  generateInterrogationRound,
  InterrogationError,
  validateAndMergeInterrogationAnswers
} from "../src/core/interrogation.js";
import { selectRolePanel } from "../src/core/roles.js";

function makeProjectState(domain: DecodeDomain): ProjectState {
  return {
    schemaVersion: 1,
    projectHandle: "11111111-1111-4111-8111-111111111111",
    currentPhase: "RESEARCH",
    createdAt: "2026-12-27T12:00:00.000Z",
    updatedAt: "2026-12-27T12:05:00.000Z",
    decode: {
      goal: `Build a deterministic ${domain} with verified dependencies`,
      domain,
      targetPlatforms: ["node", "windows"],
      stackCandidates: [{ ecosystem: "npm", name: "zod", version: "4.6.7" }]
    },
    research: {
      manifestHash: "a".repeat(64),
      verifiedAt: "2026-12-27T12:05:00.000Z",
      adaptersRun: ["deps-dev", "osv-dev"],
      blockingIssues: [
        {
          id: "CVE-2026-9999",
          severity: "high",
          category: "vulnerable",
          target: "example@1.0.0",
          message: "Example resolved issue",
          resolved: true,
          resolutionNote: "Upgraded dependency to patched version 1.0.1."
        }
      ]
    },
    history: [
      { from: null, to: "DECODE", timestamp: "2026-12-27T12:00:00.000Z" },
      { from: "DECODE", to: "RESEARCH", timestamp: "2026-12-27T12:05:00.000Z" }
    ]
  };
}

function buildValidAnswersForRound(
  round: ReturnType<typeof generateInterrogationRound>
): Record<string, string | boolean> {
  const answers: Record<string, string | boolean> = {};
  for (const question of round.questions) {
    if (question.type === "boolean") {
      answers[question.id] = question.defaultValue === false ? false : true;
    } else if (question.type === "enum") {
      answers[question.id] = question.options?.[0] ?? "default";
    } else {
      answers[question.id] = `Deterministic specification answer for ${question.id}`;
    }
  }
  return answers;
}

describe("Layered Interrogation Engine", () => {
  it("generates 3-5 domain-adaptive questions per round (1-3) with deterministic roundHash and zero credential prompts", () => {
    const forbiddenCredentialRegex =
      /\b(password|passwd|api[ _-]?key|secret|access[ _-]?token|private[ _-]?key|credit[ _-]?card|cvv)\b/i;

    for (const domain of DecodeDomainSchema.options) {
      let state = makeProjectState(domain);
      const panel = selectRolePanel(state, { detailLevel: "full" });
      let existingContract = state.interrogate;

      for (const roundNumber of [1, 2, 3] as const) {
        const roundA = generateInterrogationRound(state, panel, roundNumber);
        const roundB = generateInterrogationRound(state, panel, roundNumber);

        expect(roundA).toEqual(roundB);
        expect(roundA.roundNumber).toBe(roundNumber);
        expect(roundA.questions.length).toBeGreaterThanOrEqual(3);
        expect(roundA.questions.length).toBeLessThanOrEqual(5);
        expect(roundA.roundHash).toMatch(/^[0-9a-f]{64}$/);

        for (const q of roundA.questions) {
          expect(forbiddenCredentialRegex.test(q.title)).toBe(false);
          expect(forbiddenCredentialRegex.test(q.prompt)).toBe(false);
        }

        const merged = validateAndMergeInterrogationAnswers(
          existingContract,
          roundA,
          buildValidAnswersForRound(roundA)
        );
        existingContract = merged.updatedContract;
        state = { ...state, currentPhase: "INTERROGATE", interrogate: existingContract };
      }
    }
  });

  it("rejects invalid or out-of-sequence round numbers with InterrogationError(INVALID_ROUND) (P2-01)", () => {
    const state = makeProjectState("cli_tool");
    const panel = selectRolePanel(state, { detailLevel: "full" });

    expect(() => generateInterrogationRound(state, panel, 0)).toThrowError(InterrogationError);
    expect(() => generateInterrogationRound(state, panel, 4)).toThrowError(InterrogationError);

    // Skipping directly to Round 2 or Round 3 from RESEARCH is forbidden
    expect(() => generateInterrogationRound(state, panel, 2)).toThrowError(InterrogationError);
    expect(() => generateInterrogationRound(state, panel, 3)).toThrowError(InterrogationError);

    // Completing Round 1 allows revising Round 1 and advancing to Round 2, but still blocks Round 3
    const round1 = generateInterrogationRound(state, panel, 1);
    const merged1 = validateAndMergeInterrogationAnswers(
      undefined,
      round1,
      buildValidAnswersForRound(round1)
    );
    const afterRound1: ProjectState = {
      ...state,
      currentPhase: "INTERROGATE",
      interrogate: merged1.updatedContract
    };

    expect(generateInterrogationRound(afterRound1, panel, 1).roundNumber).toBe(1);
    expect(generateInterrogationRound(afterRound1, panel, 2).roundNumber).toBe(2);
    expect(() => generateInterrogationRound(afterRound1, panel, 3)).toThrowError(
      InterrogationError
    );
  });

  it("buildElicitationFormSchema produces strictly flat MCP Form Mode JSON Schema", () => {
    let state = makeProjectState("ai_agent");
    const panel = selectRolePanel(state, { detailLevel: "full" });

    for (const roundNumber of [1, 2, 3] as const) {
      const round = generateInterrogationRound(state, panel, roundNumber);
      const schema = buildElicitationFormSchema(round);

      expect(schema.type).toBe("object");
      expect(Object.keys(schema.properties)).toEqual(round.questions.map((q) => q.id));

      for (const q of round.questions) {
        const prop = schema.properties[q.id];
        expect(prop).toBeDefined();
        if (q.type === "boolean") {
          expect(prop?.type).toBe("boolean");
        } else if (q.type === "enum") {
          expect(prop?.type).toBe("string");
          expect((prop as { enum?: string[] }).enum).toEqual(q.options);
        } else {
          expect(prop?.type).toBe("string");
          expect((prop as { maxLength?: number }).maxLength).toBe(600);
        }
      }

      const merged = validateAndMergeInterrogationAnswers(
        state.interrogate,
        round,
        buildValidAnswersForRound(round)
      );
      state = { ...state, currentPhase: "INTERROGATE", interrogate: merged.updatedContract };
    }
  });

  it("sanitizes bidi/control/invisible Unicode, enforces validation, and merges multi-round answers cleanly", () => {
    const state = makeProjectState("web_app");
    const panel = selectRolePanel(state, { detailLevel: "full" });

    const round1 = generateInterrogationRound(state, panel, 1);
    const round1Answers = buildValidAnswersForRound(round1);
    round1Answers["primary-scope-non-goals"] =
      "Core\u202E SSR\u0000 portal\u200B without\r\n legacy XML exports";

    const merged1 = validateAndMergeInterrogationAnswers(undefined, round1, round1Answers);
    expect(merged1.completedRounds).toBe(1);
    expect(merged1.readyForBlueprint).toBe(false);
    expect(merged1.sanitizedAnswers["primary-scope-non-goals"]).toBe(
      "Core SSR portal without legacy XML exports"
    );

    const round2 = generateInterrogationRound(
      { ...state, interrogate: merged1.updatedContract },
      panel,
      2
    );
    const round2Answers = buildValidAnswersForRound(round2);
    const merged2 = validateAndMergeInterrogationAnswers(
      merged1.updatedContract,
      round2,
      round2Answers
    );
    expect(merged2.completedRounds).toBe(2);
    expect(merged2.readyForBlueprint).toBe(false);

    const round3 = generateInterrogationRound(
      { ...state, interrogate: merged2.updatedContract },
      panel,
      3
    );
    const round3Answers = buildValidAnswersForRound(round3);
    const merged3 = validateAndMergeInterrogationAnswers(
      merged2.updatedContract,
      round3,
      round3Answers
    );
    expect(merged3.completedRounds).toBe(3);
    expect(merged3.readyForBlueprint).toBe(true);
    expect(merged3.updatedContract.rounds.map((r) => r.round)).toEqual([1, 2, 3]);
    expect(
      merged3.updatedContract.lockedRequirements.some((req) =>
        req.includes("[round-1:primary-scope-non-goals]")
      )
    ).toBe(true);
  });

  it("rejects invalid enum options, missing required answers, unknown keys, and prototype keys", () => {
    const state = makeProjectState("cli_tool");
    const panel = selectRolePanel(state, { detailLevel: "full" });
    const round1 = generateInterrogationRound(state, panel, 1);
    const valid = buildValidAnswersForRound(round1);

    // Invalid enum option
    expect(() =>
      validateAndMergeInterrogationAnswers(undefined, round1, {
        ...valid,
        "cli-output-contract": "not-an-option"
      })
    ).toThrowError(InterrogationError);

    // Missing required answer
    const missing = { ...valid };
    delete missing["primary-scope-non-goals"];
    expect(() =>
      validateAndMergeInterrogationAnswers(undefined, round1, missing)
    ).toThrowError(InterrogationError);

    // Unknown key
    expect(() =>
      validateAndMergeInterrogationAnswers(undefined, round1, {
        ...valid,
        "extraneous-key": "value"
      })
    ).toThrowError(InterrogationError);

    // Prototype pollution key via JSON.parse
    const protoPayload = JSON.parse(
      '{"__proto__": {"polluted": true}, "cli-output-contract": "json-stdout-stderr-logs"}'
    ) as Record<string, unknown>;
    expect(() =>
      validateAndMergeInterrogationAnswers(undefined, round1, protoPayload)
    ).toThrowError(InterrogationError);

    // constructor key
    expect(() =>
      validateAndMergeInterrogationAnswers(undefined, round1, {
        ...valid,
        constructor: "evil"
      })
    ).toThrowError(InterrogationError);
  });

  it("asks non-dev visual archetype questions for web_app, enforces real content or usePlaceholderCopy, and locks high-craft defaults", async () => {
    const { hasRealUserContent, hasUiContentOrExplicitPlaceholder } = await import(
      "../src/core/web-craft.js"
    );
    const { buildBestDefaultAnswersForRound } = await import("../src/core/interrogation.js");

    const state = makeProjectState("web_app");
    const panel = selectRolePanel(state, { detailLevel: "full" });
    const round1 = generateInterrogationRound(state, panel, 1);

    const combinedPromptText = round1.questions.map((q) => `${q.title} ${q.prompt}`).join(" ");
    expect(combinedPromptText).not.toMatch(/\b(?:SSR|CSR|BFF|session boundary)\b/i);
    const archetypeQ = round1.questions.find((q) => q.id === "visual-archetype");
    expect(archetypeQ?.options).toEqual([
      "product-stage",
      "editorial-studio",
      "interactive-engineering-lab"
    ]);
    expect(archetypeQ?.prompt).toContain("product-stage");
    expect(archetypeQ?.prompt).toContain("editorial-studio");
    expect(archetypeQ?.prompt).toContain("interactive-engineering-lab");

    // Asking for "best defaults" locks High-Craft & Top-Grade Security Defaults automatically,
    // yet STILL blocks readyForBlueprint until real content or usePlaceholderCopy: true is provided.
    const quickState: ProjectState = {
      ...state,
      decode: { ...state.decode, track: "quick" }
    };
    const defaultAnswers = buildBestDefaultAnswersForRound(quickState, round1);
    const mergedWithoutContent = validateAndMergeInterrogationAnswers(
      undefined,
      round1,
      defaultAnswers,
      "quick",
      { useBestDefaults: true, isWebUi: true }
    );
    expect(mergedWithoutContent.updatedContract.highCraftSecurityDefaultsLocked).toBe(true);
    expect(mergedWithoutContent.updatedContract.visualArchetype).toBe("product-stage");
    expect(mergedWithoutContent.readyForBlueprint).toBe(false);
    expect(
      hasUiContentOrExplicitPlaceholder({
        ...quickState,
        interrogate: mergedWithoutContent.updatedContract
      })
    ).toBe(false);

    // Explicit usePlaceholderCopy: true unlocks BLUEPRINT
    const mergedPlaceholder = validateAndMergeInterrogationAnswers(
      undefined,
      round1,
      defaultAnswers,
      "quick",
      { useBestDefaults: true, usePlaceholderCopy: true, isWebUi: true }
    );
    expect(mergedPlaceholder.updatedContract.usePlaceholderCopy).toBe(true);
    expect(mergedPlaceholder.readyForBlueprint).toBe(true);
    expect(
      hasUiContentOrExplicitPlaceholder({
        ...quickState,
        interrogate: mergedPlaceholder.updatedContract
      })
    ).toBe(true);

    // Real user content (name, projects, contact destination) also unlocks BLUEPRINT without usePlaceholderCopy
    const realContent = "Maya Lin Studio; Projects: Orbital Stage & Atlas Docs; Contact: maya@lin.studio";
    expect(hasRealUserContent(realContent)).toBe(true);
    expect(hasRealUserContent("best defaults")).toBe(false);
    expect(hasRealUserContent("TBD")).toBe(false);

    const mergedRealContent = validateAndMergeInterrogationAnswers(
      undefined,
      round1,
      {
        ...defaultAnswers,
        "visual-archetype": "editorial-studio",
        "content-brand-projects-contact": realContent
      },
      "quick",
      { isWebUi: true }
    );
    expect(mergedRealContent.updatedContract.visualArchetype).toBe("editorial-studio");
    expect(mergedRealContent.updatedContract.contentVerified).toBe(true);
    expect(mergedRealContent.readyForBlueprint).toBe(true);
  });
});
