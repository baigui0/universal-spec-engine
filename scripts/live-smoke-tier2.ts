import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { HardenedHttpClient } from "../src/adapters/http-client.js";
import { createDefaultAdapterRegistry } from "../src/adapters/registry.js";
import { buildVerifiedStackManifest, toResearchContract } from "../src/core/manifest.js";
import { ProjectStateMachine } from "../src/core/state-machine.js";

async function main(): Promise<void> {
  const tempDir = await mkdtemp(path.join(tmpdir(), "use-live-tier2-"));

  try {
    const httpClient = new HardenedHttpClient();
    const registry = createDefaultAdapterRegistry(httpClient);

    const candidates = [
      { ecosystem: "github", name: "colinhacks/zod" },
      { ecosystem: "modrinth", name: "fabric-api" },
      { ecosystem: "huggingface", name: "Qwen/Qwen2.5-0.5B" }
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

    const githubEntry = manifest.entries.find(
      (entry) => entry.ecosystem === "github" && entry.name === "colinhacks/zod"
    );
    assert.ok(githubEntry !== undefined, "Expected manifest entry for github:colinhacks/zod.");
    assert.equal(githubEntry.status, "verified", "Expected github:colinhacks/zod to be verified.");
    assert.deepEqual(
      githubEntry.adaptersRun,
      ["github"],
      `Expected github:colinhacks/zod adaptersRun to equal ["github"], got: ${JSON.stringify(githubEntry.adaptersRun)}`
    );
    assert.equal(githubEntry.flags.deprecated, false, "Expected github:colinhacks/zod not deprecated.");

    const modrinthEntry = manifest.entries.find(
      (entry) => entry.ecosystem === "modrinth" && entry.name === "fabric-api"
    );
    assert.ok(modrinthEntry !== undefined, "Expected manifest entry for modrinth:fabric-api.");
    assert.equal(modrinthEntry.status, "verified", "Expected modrinth:fabric-api to be verified.");
    assert.deepEqual(
      modrinthEntry.adaptersRun,
      ["modrinth"],
      `Expected modrinth:fabric-api adaptersRun to equal ["modrinth"], got: ${JSON.stringify(modrinthEntry.adaptersRun)}`
    );
    assert.ok(
      modrinthEntry.resolvedVersion !== undefined && modrinthEntry.resolvedVersion.length > 0,
      "Expected modrinth:fabric-api resolvedVersion to be non-empty."
    );
    assert.equal(modrinthEntry.flags.deprecated, false, "Expected modrinth:fabric-api not deprecated.");

    const hfEntry = manifest.entries.find(
      (entry) => entry.ecosystem === "huggingface" && entry.name === "Qwen/Qwen2.5-0.5B"
    );
    assert.ok(hfEntry !== undefined, "Expected manifest entry for huggingface:Qwen/Qwen2.5-0.5B.");
    assert.equal(hfEntry.status, "verified", "Expected huggingface:Qwen/Qwen2.5-0.5B to be verified.");
    assert.deepEqual(
      hfEntry.adaptersRun,
      ["huggingface"],
      `Expected huggingface:Qwen/Qwen2.5-0.5B adaptersRun to equal ["huggingface"], got: ${JSON.stringify(hfEntry.adaptersRun)}`
    );
    assert.equal(hfEntry.flags.deprecated, false, "Expected huggingface:Qwen/Qwen2.5-0.5B not deprecated.");

    const stateMachine = new ProjectStateMachine({ dataDir: tempDir });
    const project = await stateMachine.createProject({
      goal: "Live Tier-2 verification smoke test",
      domain: "ai_agent",
      targetPlatforms: ["node"],
      stackCandidates: [...candidates]
    });

    const researchContract = toResearchContract(manifest);
    const recordedState = await stateMachine.recordResearch(
      project.projectHandle,
      researchContract
    );
    assert.equal(recordedState.currentPhase, "RESEARCH");

    const gateStatus = await stateMachine.getGateStatus(project.projectHandle);
    assert.equal(
      gateStatus.canAdvance,
      true,
      `Expected getGateStatus().canAdvance to be true, got blockers: ${JSON.stringify(gateStatus.unresolvedBlockers)}`
    );

    process.stdout.write(`${JSON.stringify(manifest, null, 2)}\n`);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
}

await main();
