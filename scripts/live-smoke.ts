import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { HardenedHttpClient } from "../src/adapters/http-client.js";
import { createDefaultAdapterRegistry } from "../src/adapters/registry.js";
import { buildVerifiedStackManifest, toResearchContract } from "../src/core/manifest.js";
import { ProjectStateMachine, StateMachineError } from "../src/core/state-machine.js";

async function main(): Promise<void> {
  const tempDir = await mkdtemp(path.join(tmpdir(), "use-live-smoke-"));

  try {
    const httpClient = new HardenedHttpClient();
    const registry = createDefaultAdapterRegistry(httpClient);

    const candidates = [
      { ecosystem: "npm", name: "zod" },
      { ecosystem: "runtime", name: "nodejs", version: "24" },
      { ecosystem: "runtime", name: "nodejs", version: "20" }
    ] as const;

    const manifest = await buildVerifiedStackManifest(candidates, registry);

    const verificationFailures = manifest.blockingIssues.filter(
      (issue) => issue.category === "verification_failed"
    );
    assert.equal(
      verificationFailures.length,
      0,
      `Expected zero verification_failed blockers, got: ${JSON.stringify(verificationFailures)}`
    );

    const zodEntry = manifest.entries.find(
      (entry) => entry.ecosystem === "npm" && entry.name === "zod"
    );
    assert.ok(zodEntry !== undefined, "Expected manifest entry for npm:zod.");
    assert.equal(zodEntry.status, "verified", "Expected npm:zod to be verified.");
    assert.ok(
      zodEntry.resolvedVersion !== undefined && zodEntry.resolvedVersion.length > 0,
      "Expected npm:zod to resolve a real version from deps.dev."
    );
    assert.ok(
      zodEntry.licenses.length > 0,
      "Expected npm:zod to resolve at least one license from deps.dev."
    );
    assert.ok(
      zodEntry.adaptersRun.includes("deps-dev") &&
        zodEntry.adaptersRun.includes("osv") &&
        !zodEntry.adaptersRun.includes("endoflife"),
      `Expected npm:zod adaptersRun to include deps-dev and osv without endoflife, got: ${JSON.stringify(zodEntry.adaptersRun)}`
    );
    const zodVulnBlockers = manifest.blockingIssues.filter(
      (issue) => issue.target === "npm:zod" && issue.category === "vulnerable"
    );
    assert.equal(
      zodVulnBlockers.length,
      0,
      `Expected npm:zod@${zodEntry.resolvedVersion} to have 0 live vulnerabilities, got: ${JSON.stringify(zodVulnBlockers)}`
    );

    const node24Entry = manifest.entries.find(
      (entry) =>
        entry.ecosystem === "runtime" &&
        entry.name === "nodejs" &&
        entry.requestedVersion === "24"
    );
    assert.ok(node24Entry !== undefined, "Expected manifest entry for runtime:nodejs@24.");
    assert.equal(node24Entry.status, "verified", "Expected runtime:nodejs@24 to be verified.");
    assert.equal(node24Entry.flags.eol, false, "Expected runtime:nodejs@24 NOT to be EOL.");
    assert.deepEqual(
      node24Entry.adaptersRun,
      ["endoflife"],
      `Expected runtime:nodejs@24 adaptersRun to equal ["endoflife"], got: ${JSON.stringify(node24Entry.adaptersRun)}`
    );

    const node20Entry = manifest.entries.find(
      (entry) =>
        entry.ecosystem === "runtime" &&
        entry.name === "nodejs" &&
        entry.requestedVersion === "20"
    );
    assert.ok(node20Entry !== undefined, "Expected manifest entry for runtime:nodejs@20.");
    assert.equal(node20Entry.status, "verified", "Expected runtime:nodejs@20 to be verified.");
    assert.equal(node20Entry.flags.eol, true, "Expected runtime:nodejs@20 to be flagged as EOL.");
    assert.deepEqual(
      node20Entry.adaptersRun,
      ["endoflife"],
      `Expected runtime:nodejs@20 adaptersRun to equal ["endoflife"], got: ${JSON.stringify(node20Entry.adaptersRun)}`
    );

    const node20EolBlocker = manifest.blockingIssues.find(
      (issue) => issue.category === "eol" && issue.target === "runtime:nodejs@20"
    );
    assert.ok(
      node20EolBlocker !== undefined,
      "Expected blockingIssues to include EOL blocker for runtime:nodejs@20."
    );

    const stateMachine = new ProjectStateMachine({ dataDir: tempDir });
    const project = await stateMachine.createProject({
      goal: "Live Tier-1 verification smoke test",
      domain: "cli_tool",
      targetPlatforms: ["node"],
      stackCandidates: [...candidates]
    });

    const researchContract = toResearchContract(manifest);
    const recordedState = await stateMachine.recordResearch(
      project.projectHandle,
      researchContract
    );
    assert.equal(recordedState.currentPhase, "RESEARCH");

    let blockedError: unknown;
    try {
      await stateMachine.advancePhase(project.projectHandle, "INTERROGATE", {
        rounds: [{ round: 1, questions: ["Proceed?"], answers: ["Yes"] }],
        lockedRequirements: ["Use supported runtime"],
        userConfirmed: true
      });
    } catch (err: unknown) {
      blockedError = err;
    }

    assert.ok(
      blockedError instanceof StateMachineError &&
        blockedError.code === "BLOCKING_ISSUES_UNRESOLVED",
      "Expected RESEARCH -> INTERROGATE to block with BLOCKING_ISSUES_UNRESOLVED due to nodejs@20 EOL."
    );

    process.stdout.write(`${JSON.stringify(manifest, null, 2)}\n`);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
}

await main();
