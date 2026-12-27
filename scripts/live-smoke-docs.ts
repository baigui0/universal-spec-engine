import assert from "node:assert/strict";
import { HardenedHttpClient } from "../src/adapters/http-client.js";
import { createDefaultAdapterRegistry } from "../src/adapters/registry.js";
import { buildVerifiedStackManifest } from "../src/core/manifest.js";

async function main(): Promise<void> {
  const httpClient = new HardenedHttpClient();
  const registry = createDefaultAdapterRegistry(httpClient);

  const candidates = [
    { ecosystem: "docs", name: "cloudflare" },
    { ecosystem: "docs", name: "mcp" },
  ] as const;

  const manifest = await buildVerifiedStackManifest(candidates, registry);

  assert.equal(
    manifest.blockingIssues.length,
    0,
    `Expected zero blockingIssues, got: ${JSON.stringify(manifest.blockingIssues)}`,
  );
  assert.deepEqual(
    manifest.adaptersRun,
    ["docs-llms-txt"],
    `Expected adaptersRun to equal ["docs-llms-txt"], got: ${JSON.stringify(manifest.adaptersRun)}`,
  );

  for (const name of ["cloudflare", "mcp"] as const) {
    const entry = manifest.entries.find(
      (item) => item.ecosystem === "docs" && item.name === name,
    );
    assert.ok(entry !== undefined, `Expected manifest entry for docs:${name}.`);
    assert.equal(entry.status, "verified", `Expected docs:${name} to be verified.`);
    assert.deepEqual(
      entry.adaptersRun,
      ["docs-llms-txt"],
      `Expected docs:${name} adaptersRun to equal ["docs-llms-txt"], got: ${JSON.stringify(entry.adaptersRun)}`,
    );
    assert.match(
      entry.resolvedVersion ?? "",
      /^llms\.txt:[1-9]\d*links$/,
      `Expected docs:${name} resolvedVersion to show non-zero links, got: ${String(entry.resolvedVersion)}`,
    );
  }

  const emptyWarnings = manifest.warnings.filter((w) => w.id.startsWith("docs-empty:"));
  assert.equal(
    emptyWarnings.length,
    0,
    `Expected zero docs-empty warnings, got: ${JSON.stringify(emptyWarnings)}`,
  );

  process.stdout.write(`${JSON.stringify(manifest, null, 2)}\n`);
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? (err.stack ?? err.message) : String(err));
  process.exitCode = 1;
});
