import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import type { ParsedContractSpec } from "../src/adapters/contract-spec.js";
import type { DepsDevData } from "../src/adapters/deps-dev.js";
import type { EndOfLifeData } from "../src/adapters/endoflife.js";
import type { GitHubRepoData } from "../src/adapters/github.js";
import type { HuggingFaceModelData } from "../src/adapters/huggingface.js";
import type { DocsLlmsTxtData } from "../src/adapters/llms-txt.js";
import type { ModrinthProjectData } from "../src/adapters/modrinth.js";
import type { OsvData } from "../src/adapters/osv.js";
import { AdapterRegistry } from "../src/adapters/registry.js";
import type { AdapterFinding, AdapterQuery, ResearchAdapter } from "../src/adapters/types.js";
import {
  CanonicalJsonError,
  canonicalizeJson,
  sha256CanonicalJson
} from "../src/core/canonical-json.js";
import { buildVerifiedStackManifest, toResearchContract } from "../src/core/manifest.js";
import { ProjectStateMachine, StateMachineError } from "../src/core/state-machine.js";

function createStubAdapter<TData>(
  id: string,
  supportedEcosystems: readonly string[],
  handler: (query: AdapterQuery) => AdapterFinding<TData>
): ResearchAdapter<TData> {
  return {
    id,
    supportedEcosystems,
    supports(query: AdapterQuery): boolean {
      return supportedEcosystems.includes(query.ecosystem.trim().toLowerCase());
    },
    async fetch(query: AdapterQuery): Promise<AdapterFinding<TData>> {
      return handler(query);
    }
  };
}

describe("canonical-json (RFC 8785)", () => {
  it("produces identical canonical JSON and SHA-256 across different key insertion orders", () => {
    const objA = {
      z: 1,
      a: { y: true, x: [3, 1, 2] },
      m: "hello"
    };
    const objB = {
      m: "hello",
      a: { x: [3, 1, 2], y: true },
      z: 1
    };

    expect(canonicalizeJson(objA)).toBe('{"a":{"x":[3,1,2],"y":true},"m":"hello","z":1}');
    expect(canonicalizeJson(objA)).toBe(canonicalizeJson(objB));
    expect(sha256CanonicalJson(objA)).toBe(sha256CanonicalJson(objB));
    expect(sha256CanonicalJson(objA)).toMatch(/^[0-9a-f]{64}$/);
  });

  it("sorts keys by raw UTF-16 code units rather than locale order", () => {
    // UTF-16: "B" (66) < "a" (97) < "\u00e9" (233) < "\u2603" (9731)
    const input = {
      "\u2603": 4,
      a: 2,
      "\u00e9": 3,
      B: 1
    };
    expect(canonicalizeJson(input)).toBe('{"B":1,"a":2,"\\u00e9":3,"☃":4}'.replace("\\u00e9", "é"));
  });

  it("normalizes -0 to 0 and preserves array element order", () => {
    expect(canonicalizeJson({ negZero: -0, arr: [-0, 2, 1, undefined] })).toBe(
      '{"arr":[0,2,1,null],"negZero":0}'
    );
    expect(sha256CanonicalJson(-0)).toBe(sha256CanonicalJson(0));
    expect(sha256CanonicalJson([1, 2])).not.toBe(sha256CanonicalJson([2, 1]));
  });

  it("strips undefined object properties while rejecting non-finite numbers and circular refs", () => {
    expect(canonicalizeJson({ keep: "ok", drop: undefined })).toBe('{"keep":"ok"}');

    expect(() => canonicalizeJson(Number.NaN)).toThrow(CanonicalJsonError);
    expect(() => canonicalizeJson(Number.POSITIVE_INFINITY)).toThrow(CanonicalJsonError);
    expect(() => canonicalizeJson(Number.NEGATIVE_INFINITY)).toThrow(CanonicalJsonError);
    expect(() => canonicalizeJson(undefined)).toThrow(CanonicalJsonError);

    const circular: Record<string, unknown> = { name: "loop" };
    circular["self"] = circular;
    expect(() => canonicalizeJson(circular)).toThrow(CanonicalJsonError);
  });
});

describe("buildVerifiedStackManifest & toResearchContract", () => {
  it("keeps manifestHash invariant across different now timestamps when findings are identical", async () => {
    const registry = new AdapterRegistry()
      .register(
        createStubAdapter<DepsDevData>("deps-dev", ["npm"], (q) => ({
          status: "verified",
          fetchedAt: "2026-01-01T00:00:00.000Z",
          sourceUrl: "https://api.deps.dev/v3/systems/npm/packages/zod",
          data: {
            system: "npm",
            name: q.name,
            version: "3.24.0",
            latestDefaultVersion: "3.24.0",
            isDefault: true,
            isDeprecated: false,
            deprecatedReason: undefined,
            publishedAt: "2025-12-01T00:00:00.000Z",
            licenses: ["MIT"],
            advisoryIds: []
          }
        }))
      )
      .register(
        createStubAdapter<OsvData>("osv", ["npm"], (q) => ({
          status: "verified",
          fetchedAt: "2026-01-01T00:00:00.000Z",
          sourceUrl: "https://api.osv.dev/v1/query",
          data: {
            ecosystem: "npm",
            name: q.name,
            version: q.version,
            vulnerabilities: [],
            pagesFetched: 1,
            truncated: false
          }
        }))
      );

    const manifest1 = await buildVerifiedStackManifest(
      [{ ecosystem: "npm", name: "zod" }],
      registry,
      { now: new Date("2026-01-01T00:00:00.000Z") }
    );
    const manifest2 = await buildVerifiedStackManifest(
      [{ ecosystem: "npm", name: "zod" }],
      registry,
      { now: new Date("2026-06-15T12:30:00.000Z") }
    );

    expect(manifest1.generatedAt).not.toBe(manifest2.generatedAt);
    expect(manifest1.manifestHash).toBe(manifest2.manifestHash);
    expect(manifest1.blockingIssues).toHaveLength(0);
    expect(manifest1.entries[0]?.status).toBe("verified");
  });

  it("maps deprecated, eol, eol_soon, vulnerable, truncated, failed, and not_applicable accurately", async () => {
    const registry = new AdapterRegistry()
      .register(
        createStubAdapter<DepsDevData>("deps-dev", ["npm"], (q) => {
          if (q.name === "legacy-pkg") {
            return {
              status: "verified",
              fetchedAt: "2026-06-01T00:00:00.000Z",
              sourceUrl: "https://api.deps.dev/v3/systems/npm/packages/legacy-pkg",
              data: {
                system: "npm",
                name: "legacy-pkg",
                version: "1.0.0",
                latestDefaultVersion: "1.0.0",
                isDefault: true,
                isDeprecated: true,
                deprecatedReason: "Use modern-pkg instead",
                publishedAt: "2020-01-01T00:00:00.000Z",
                licenses: ["MIT"],
                advisoryIds: ["GHSA-1111-2222-3333"]
              }
            };
          }
          if (q.name === "vuln-pkg") {
            return {
              status: "verified",
              fetchedAt: "2026-06-01T00:00:00.000Z",
              sourceUrl: "https://api.deps.dev/v3/systems/npm/packages/vuln-pkg",
              data: {
                system: "npm",
                name: "vuln-pkg",
                version: "2.0.0",
                latestDefaultVersion: "2.0.0",
                isDefault: true,
                isDeprecated: false,
                deprecatedReason: undefined,
                publishedAt: "2025-01-01T00:00:00.000Z",
                licenses: ["Apache-2.0"],
                advisoryIds: []
              }
            };
          }
          return {
            status: "failed",
            errorCode: "NETWORK_ERROR",
            message: "Upstream timeout"
          };
        })
      )
      .register(
        createStubAdapter<OsvData>("osv", ["npm"], (q) => {
          if (q.name === "legacy-pkg") {
            return {
              status: "verified",
              fetchedAt: "2026-06-01T00:00:00.000Z",
              sourceUrl: "https://api.osv.dev/v1/query",
              data: {
                ecosystem: "npm",
                name: "legacy-pkg",
                version: "1.0.0",
                vulnerabilities: [
                  {
                    id: "GHSA-1111-2222-3333",
                    summary: "Duplicate advisory from OSV",
                    aliases: [],
                    severity: [],
                    modified: undefined
                  },
                  {
                    id: "CVE-2025-9999",
                    summary: "Critical flaw",
                    aliases: [],
                    severity: [],
                    modified: undefined
                  }
                ],
                pagesFetched: 1,
                truncated: false
              }
            };
          }
          if (q.name === "vuln-pkg") {
            return {
              status: "verified",
              fetchedAt: "2026-06-01T00:00:00.000Z",
              sourceUrl: "https://api.osv.dev/v1/query",
              data: {
                ecosystem: "npm",
                name: "vuln-pkg",
                version: "2.0.0",
                vulnerabilities: [],
                pagesFetched: 5,
                truncated: true
              }
            };
          }
          return {
            status: "verified",
            fetchedAt: "2026-06-01T00:00:00.000Z",
            sourceUrl: "https://api.osv.dev/v1/query",
            data: {
              ecosystem: "npm",
              name: q.name,
              version: q.version,
              vulnerabilities: [],
              pagesFetched: 1,
              truncated: false
            }
          };
        })
      )
      .register(
        createStubAdapter<EndOfLifeData>("endoflife", ["runtime"], (q) => {
          const release =
            q.version === "20"
              ? {
                  name: "20",
                  label: "20 LTS",
                  releaseDate: "2023-04-18",
                  isLts: true,
                  isEoas: true,
                  eoasFrom: "2024-10-22",
                  isEol: false,
                  eolFrom: "2026-04-30",
                  isMaintained: false,
                  latestVersion: "20.20.0",
                  latestDate: "2026-04-01"
                }
              : {
                  name: "22",
                  label: "22 LTS",
                  releaseDate: "2024-04-24",
                  isLts: true,
                  isEoas: false,
                  eoasFrom: "2025-10-21",
                  isEol: false,
                  eolFrom: "2026-08-15",
                  isMaintained: true,
                  latestVersion: "22.15.0",
                  latestDate: "2026-05-01"
                };

          return {
            status: "verified",
            fetchedAt: "2026-06-01T00:00:00.000Z",
            sourceUrl: "https://endoflife.date/api/v1/products/nodejs",
            data: {
              product: "nodejs",
              label: "Node.js",
              matchedRelease: release,
              latestMaintainedRelease: release,
              releases: [release]
            }
          };
        })
      );

    const manifest = await buildVerifiedStackManifest(
      [
        { ecosystem: "npm", name: "legacy-pkg" },
        { ecosystem: "npm", name: "vuln-pkg" },
        { ecosystem: "npm", name: "flaky-pkg" },
        { ecosystem: "runtime", name: "nodejs", version: "20" },
        { ecosystem: "runtime", name: "nodejs", version: "22" },
        { ecosystem: "custom", name: "internal-tool" }
      ],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z"), eolSoonDays: 180 }
    );

    const legacyEntry = manifest.entries.find((e) => e.name === "legacy-pkg");
    expect(legacyEntry?.flags.deprecated).toBe(true);
    expect(legacyEntry?.flags.vulnerable).toBe(true);
    expect(legacyEntry?.vulnerabilityIds).toEqual(["CVE-2025-9999", "GHSA-1111-2222-3333"]);

    const vulnEntry = manifest.entries.find((e) => e.name === "vuln-pkg");
    expect(vulnEntry?.status).toBe("partial");
    expect(vulnEntry?.flags.truncatedVulnScan).toBe(true);
    expect(vulnEntry?.flags.verificationFailed).toBe(true);

    const flakyEntry = manifest.entries.find((e) => e.name === "flaky-pkg");
    expect(flakyEntry?.status).toBe("failed");
    expect(flakyEntry?.flags.verificationFailed).toBe(true);

    const node20 = manifest.entries.find((e) => e.name === "nodejs" && e.requestedVersion === "20");
    expect(node20?.flags.eol).toBe(true);
    expect(node20?.flags.eolSoon).toBe(false);

    const node22 = manifest.entries.find((e) => e.name === "nodejs" && e.requestedVersion === "22");
    expect(node22?.flags.eol).toBe(false);
    expect(node22?.flags.eolSoon).toBe(true);

    const customEntry = manifest.entries.find((e) => e.name === "internal-tool");
    expect(customEntry?.status).toBe("not_applicable");

    expect(manifest.blockingIssues.some((b) => b.category === "deprecated")).toBe(true);
    expect(manifest.blockingIssues.some((b) => b.category === "vulnerable" && b.severity === "critical")).toBe(
      true
    );
    expect(manifest.blockingIssues.some((b) => b.category === "eol" && b.target === "runtime:nodejs@20")).toBe(
      true
    );
    expect(
      manifest.blockingIssues.some((b) => b.id === "verification-failed:npm:vuln-pkg:osv-truncated")
    ).toBe(true);
    expect(
      manifest.blockingIssues.some((b) => b.id === "verification-failed:npm:flaky-pkg:deps-dev")
    ).toBe(true);

    expect(manifest.warnings.some((w) => w.category === "eol_soon" && w.target === "runtime:nodejs@22")).toBe(
      true
    );
    expect(
      manifest.warnings.some((w) => w.category === "not_applicable" && w.target === "custom:internal-tool")
    ).toBe(true);
  });

  it("bridges into ProjectStateMachine.recordResearch and blocks INTERROGATE when issues exist", async () => {
    const tempDir = await mkdtemp(path.join(tmpdir(), "use-manifest-test-"));
    try {
      const sm = new ProjectStateMachine({ dataDir: tempDir });
      const project = await sm.createProject({
        goal: "Build a verified CLI application",
        domain: "cli_tool",
        targetPlatforms: ["node"],
        stackCandidates: [{ ecosystem: "runtime", name: "nodejs", version: "20" }]
      });

      const blockingRegistry = new AdapterRegistry().register(
        createStubAdapter<EndOfLifeData>("endoflife", ["runtime"], () => ({
          status: "verified",
          fetchedAt: "2026-06-01T00:00:00.000Z",
          sourceUrl: "https://endoflife.date/api/v1/products/nodejs",
          data: {
            product: "nodejs",
            label: "Node.js",
            matchedRelease: {
              name: "20",
              label: "20 LTS",
              releaseDate: "2023-04-18",
              isLts: true,
              isEoas: true,
              eoasFrom: "2024-10-22",
              isEol: true,
              eolFrom: "2026-04-30",
              isMaintained: false,
              latestVersion: "20.20.0",
              latestDate: "2026-04-01"
            },
            latestMaintainedRelease: undefined,
            releases: []
          }
        }))
      );

      const blockedManifest = await buildVerifiedStackManifest(
        [{ ecosystem: "runtime", name: "nodejs", version: "20" }],
        blockingRegistry,
        { now: new Date("2026-06-01T00:00:00.000Z") }
      );
      const blockedResearch = toResearchContract(blockedManifest);
      await sm.recordResearch(project.projectHandle, blockedResearch);

      let thrown: unknown;
      try {
        await sm.advancePhase(project.projectHandle, "INTERROGATE", {
          rounds: [{ round: 1, questions: ["Ready?"], answers: ["Yes"] }],
          lockedRequirements: ["Use Node.js"],
          userConfirmed: true
        });
      } catch (err: unknown) {
        thrown = err;
      }

      expect(thrown).toBeInstanceOf(StateMachineError);
      assert(thrown instanceof StateMachineError);
      expect(thrown.code).toBe("BLOCKING_ISSUES_UNRESOLVED");

      const cleanRegistry = new AdapterRegistry().register(
        createStubAdapter<EndOfLifeData>("endoflife", ["runtime"], () => ({
          status: "verified",
          fetchedAt: "2026-06-01T00:00:00.000Z",
          sourceUrl: "https://endoflife.date/api/v1/products/nodejs",
          data: {
            product: "nodejs",
            label: "Node.js",
            matchedRelease: {
              name: "24",
              label: "24 LTS",
              releaseDate: "2025-05-06",
              isLts: true,
              isEoas: false,
              eoasFrom: "2026-10-20",
              isEol: false,
              eolFrom: "2028-04-30",
              isMaintained: true,
              latestVersion: "24.2.0",
              latestDate: "2026-05-15"
            },
            latestMaintainedRelease: undefined,
            releases: []
          }
        }))
      );

      const cleanManifest = await buildVerifiedStackManifest(
        [{ ecosystem: "runtime", name: "nodejs", version: "24" }],
        cleanRegistry,
        { now: new Date("2026-06-01T00:00:00.000Z") }
      );
      await sm.recordResearch(project.projectHandle, toResearchContract(cleanManifest));
      const advanced = await sm.advancePhase(project.projectHandle, "INTERROGATE", {
        rounds: [{ round: 1, questions: ["Ready?"], answers: ["Yes"] }],
        lockedRequirements: ["Use Node.js 24"],
        userConfirmed: true
      });
      expect(advanced.currentPhase).toBe("INTERROGATE");
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  it("runs 2-stage resolution for unversioned packages so OSV receives the resolved version and excludes not_applicable from entry.adaptersRun", async () => {
    const callOrder: string[] = [];
    const osvQueries: AdapterQuery[] = [];

    const registry = new AdapterRegistry()
      .register(
        createStubAdapter<DepsDevData>("deps-dev", ["npm"], (q) => {
          callOrder.push(`deps-dev:${q.name}:${q.version ?? "none"}`);
          return {
            status: "verified",
            fetchedAt: "2026-06-01T00:00:00.000Z",
            sourceUrl: "https://api.deps.dev/v3/systems/npm/packages/zod",
            data: {
              system: "npm",
              name: q.name,
              version: "4.6.7",
              latestDefaultVersion: "4.6.7",
              isDefault: true,
              isDeprecated: false,
              deprecatedReason: undefined,
              publishedAt: "2026-05-01T00:00:00.000Z",
              licenses: ["MIT"],
              advisoryIds: []
            }
          };
        })
      )
      .register(
        createStubAdapter<EndOfLifeData>("endoflife", ["runtime"], (q) => {
          callOrder.push(`endoflife:${q.name}:${q.version ?? "none"}`);
          return {
            status: "verified",
            fetchedAt: "2026-06-01T00:00:00.000Z",
            sourceUrl: "https://endoflife.date/api/v1/products/nodejs",
            data: {
              product: "nodejs",
              label: "Node.js",
              matchedRelease: {
                name: "24",
                label: "24 LTS",
                releaseDate: "2025-05-06",
                isLts: true,
                isEoas: false,
                eoasFrom: "2026-10-20",
                isEol: false,
                eolFrom: "2028-04-30",
                isMaintained: true,
                latestVersion: "24.24.0",
                latestDate: "2026-05-15"
              },
              latestMaintainedRelease: undefined,
              releases: []
            }
          };
        })
      )
      .register(
        createStubAdapter<OsvData>("osv", ["npm"], (q) => {
          callOrder.push(`osv:${q.name}:${q.version ?? "none"}`);
          osvQueries.push(q);
          return {
            status: "verified",
            fetchedAt: "2026-06-01T00:00:00.000Z",
            sourceUrl: "https://api.osv.dev/v1/query",
            data: {
              ecosystem: "npm",
              name: q.name,
              version: q.version,
              vulnerabilities: [],
              pagesFetched: 1,
              truncated: false
            }
          };
        })
      );

    const manifest = await buildVerifiedStackManifest(
      [
        { ecosystem: "npm", name: "zod" },
        { ecosystem: "runtime", name: "nodejs", version: "24" }
      ],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );

    expect(callOrder[0]).toBe("deps-dev:zod:none");
    expect(osvQueries).toEqual([{ ecosystem: "npm", name: "zod", version: "4.6.7" }]);

    const zodEntry = manifest.entries.find((e) => e.ecosystem === "npm" && e.name === "zod");
    expect(zodEntry?.resolvedVersion).toBe("4.6.7");
    expect(zodEntry?.adaptersRun).toEqual(["deps-dev", "osv"]);

    const nodeEntry = manifest.entries.find((e) => e.ecosystem === "runtime" && e.name === "nodejs");
    expect(nodeEntry?.adaptersRun).toEqual(["endoflife"]);
  });

  it("does not query OSV unscoped when deps-dev fails to resolve an unversioned package", async () => {
    let osvCalled = false;

    const registry = new AdapterRegistry()
      .register(
        createStubAdapter<DepsDevData>("deps-dev", ["npm"], () => ({
          status: "failed",
          errorCode: "NETWORK_ERROR",
          message: "deps.dev unreachable"
        }))
      )
      .register(
        createStubAdapter<OsvData>("osv", ["npm"], (q) => {
          osvCalled = true;
          return {
            status: "verified",
            fetchedAt: "2026-06-01T00:00:00.000Z",
            sourceUrl: "https://api.osv.dev/v1/query",
            data: {
              ecosystem: "npm",
              name: q.name,
              version: q.version,
              vulnerabilities: [
                {
                  id: "GHSA-old-unscoped",
                  summary: "Should not be queried",
                  aliases: [],
                  severity: [],
                  modified: undefined
                }
              ],
              pagesFetched: 1,
              truncated: false
            }
          };
        })
      );

    const manifest = await buildVerifiedStackManifest(
      [{ ecosystem: "npm", name: "zod" }],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );

    expect(osvCalled).toBe(false);
    expect(manifest.blockingIssues.some((b) => b.category === "vulnerable")).toBe(false);
    expect(manifest.blockingIssues.some((b) => b.category === "verification_failed")).toBe(true);
  });

  it("emits verification_failed blockingIssues for not_applicable 404 packages and unrecognized ecosystems (F-02)", async () => {
    const registry = new AdapterRegistry()
      .register(
        createStubAdapter<DepsDevData>("deps-dev", ["npm"], () => ({
          status: "not_applicable",
          reason: "Package or version not indexed on deps.dev"
        }))
      )
      .register(
        createStubAdapter<OsvData>("osv", ["npm"], () => ({
          status: "verified",
          fetchedAt: "2026-06-01T00:00:00.000Z",
          sourceUrl: "https://api.osv.dev/v1/query",
          data: {
            ecosystem: "npm",
            name: "nonexistent-pkg",
            version: undefined,
            vulnerabilities: [],
            pagesFetched: 1,
            truncated: false
          }
        }))
      );

    const manifest = await buildVerifiedStackManifest(
      [
        { ecosystem: "npm", name: "nonexistent-pkg" },
        { ecosystem: "custom", name: "foo" }
      ],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );

    const npmEntry = manifest.entries.find((e) => e.ecosystem === "npm" && e.name === "nonexistent-pkg");
    expect(npmEntry?.status).toBe("not_applicable");
    expect(npmEntry?.flags.verificationFailed).toBe(true);

    const customEntry = manifest.entries.find((e) => e.ecosystem === "custom" && e.name === "foo");
    expect(customEntry?.status).toBe("not_applicable");
    expect(customEntry?.flags.verificationFailed).toBe(true);

    expect(
      manifest.blockingIssues.some(
        (b) => b.category === "verification_failed" && b.target === "npm:nonexistent-pkg"
      )
    ).toBe(true);
    expect(
      manifest.blockingIssues.some(
        (b) => b.category === "verification_failed" && b.target === "custom:foo"
      )
    ).toBe(true);
  });

  it("emits verification_failed when requested endoflife release cycle cannot be matched (F-02)", async () => {
    const registry = new AdapterRegistry().register(
      createStubAdapter<EndOfLifeData>("endoflife", ["runtime"], () => ({
        status: "verified",
        fetchedAt: "2026-06-01T00:00:00.000Z",
        sourceUrl: "https://endoflife.date/api/v1/products/nodejs",
        data: {
          product: "nodejs",
          label: "Node.js",
          matchedRelease: undefined,
          latestMaintainedRelease: undefined,
          releases: []
        }
      }))
    );

    const manifest = await buildVerifiedStackManifest(
      [{ ecosystem: "runtime", name: "nodejs", version: "0.10.48" }],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );

    const nodeEntry = manifest.entries[0];
    expect(nodeEntry?.status).toBe("failed");
    expect(nodeEntry?.flags.verificationFailed).toBe(true);
    expect(
      manifest.blockingIssues.some(
        (b) =>
          b.category === "verification_failed" &&
          b.severity === "high" &&
          b.target === "runtime:nodejs@0.10.48" &&
          b.resolved === false
      )
    ).toBe(true);
  });

  it("produces byte-identical manifestHash for case-colliding duplicate candidates in either order (F-09)", async () => {
    const registry = new AdapterRegistry().register(
      createStubAdapter<DepsDevData>("deps-dev", ["npm"], (q) => ({
        status: "verified",
        fetchedAt: "2026-06-01T00:00:00.000Z",
        sourceUrl: "https://api.deps.dev/v3/systems/npm/packages/lodash",
        data: {
          system: "npm",
          name: q.name,
          version: "4.17.21",
          latestDefaultVersion: "4.17.21",
          isDefault: true,
          isDeprecated: false,
          deprecatedReason: undefined,
          publishedAt: "2021-02-20T00:00:00.000Z",
          licenses: ["MIT"],
          advisoryIds: []
        }
      }))
    );

    const manifestA = await buildVerifiedStackManifest(
      [
        { ecosystem: "npm", name: "Lodash" },
        { ecosystem: "npm", name: "lodash" }
      ],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );

    const manifestB = await buildVerifiedStackManifest(
      [
        { ecosystem: "npm", name: "lodash" },
        { ecosystem: "npm", name: "Lodash" }
      ],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );

    expect(manifestA.entries).toHaveLength(1);
    expect(manifestB.entries).toHaveLength(1);
    expect(manifestA.entries[0]?.name).toBe("lodash");
    expect(manifestA.manifestHash).toBe(manifestB.manifestHash);
  });

  it("rejects cleanly without returning a partial manifest when AbortSignal is aborted (F-03)", async () => {
    const registry = new AdapterRegistry().register(
      createStubAdapter<DepsDevData>("deps-dev", ["npm"], () => ({
        status: "verified",
        fetchedAt: "2026-06-01T00:00:00.000Z",
        sourceUrl: "https://api.deps.dev/v3/systems/npm/packages/zod",
        data: {
          system: "npm",
          name: "zod",
          version: "4.6.7",
          latestDefaultVersion: "4.6.7",
          isDefault: true,
          isDeprecated: false,
          deprecatedReason: undefined,
          publishedAt: "2026-05-01T00:00:00.000Z",
          licenses: ["MIT"],
          advisoryIds: []
        }
      }))
    );

    const controller = new AbortController();
    controller.abort();

    await expect(
      buildVerifiedStackManifest([{ ecosystem: "npm", name: "zod" }], registry, {
        signal: controller.signal
      })
    ).rejects.toThrow();
  });

  it("maps active and archived/disabled GitHub repos and blocks RESEARCH -> INTERROGATE when deprecated", async () => {
    const registry = new AdapterRegistry().register(
      createStubAdapter<GitHubRepoData>("github", ["github", "repo", "repository"], (q) => {
        if (q.name === "colinhacks/zod") {
          return {
            status: "verified",
            fetchedAt: "2026-06-01T00:00:00.000Z",
            sourceUrl: "https://api.github.com/repos/colinhacks/zod",
            data: {
              fullName: "colinhacks/zod",
              archived: false,
              disabled: false,
              defaultBranch: "main",
              stars: 35000,
              openIssues: 25,
              pushedAt: "2026-05-30T00:00:00.000Z",
              licenseSpdx: "MIT",
              description: "TypeScript-first schema validation",
              htmlUrl: "https://github.com/colinhacks/zod",
              latestRelease: {
                tagName: "v4.6.7",
                name: "v4.6.7",
                publishedAt: "2026-05-29T00:00:00.000Z",
                prerelease: false,
                htmlUrl: "https://github.com/colinhacks/zod/releases/tag/v4.6.7"
              }
            }
          };
        }

        return {
          status: "verified",
          fetchedAt: "2026-06-01T00:00:00.000Z",
          sourceUrl: "https://api.github.com/repos/legacy/old-repo",
          data: {
            fullName: "legacy/old-repo",
            archived: true,
            disabled: false,
            defaultBranch: "master",
            stars: 10,
            openIssues: 0,
            pushedAt: "2020-01-01T00:00:00.000Z",
            licenseSpdx: "NOASSERTION",
            description: "Old archived repo",
            htmlUrl: "https://github.com/legacy/old-repo",
            latestRelease: undefined
          }
        };
      })
    );

    const activeManifest = await buildVerifiedStackManifest(
      [{ ecosystem: "github", name: "colinhacks/zod" }],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );
    expect(activeManifest.entries).toHaveLength(1);
    expect(activeManifest.entries[0]?.status).toBe("verified");
    expect(activeManifest.entries[0]?.resolvedVersion).toBe("v4.6.7");
    expect(activeManifest.entries[0]?.licenses).toEqual(["MIT"]);
    expect(activeManifest.entries[0]?.flags.deprecated).toBe(false);
    expect(activeManifest.blockingIssues).toHaveLength(0);

    const archivedManifest = await buildVerifiedStackManifest(
      [{ ecosystem: "github", name: "legacy/old-repo" }],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );
    expect(archivedManifest.entries[0]?.flags.deprecated).toBe(true);
    expect(archivedManifest.entries[0]?.licenses).toEqual([]);
    expect(archivedManifest.blockingIssues).toHaveLength(1);
    expect(archivedManifest.blockingIssues[0]).toMatchObject({
      id: "deprecated:github:legacy/old-repo",
      category: "deprecated",
      severity: "high",
      resolved: false
    });

    const tempDir = await mkdtemp(path.join(tmpdir(), "use-gh-gate-"));
    try {
      const sm = new ProjectStateMachine({ dataDir: tempDir });
      const project = await sm.createProject({
        goal: "Verify archived GitHub repo blocks RESEARCH -> INTERROGATE",
        domain: "library",
        targetPlatforms: ["node"],
        stackCandidates: [{ ecosystem: "github", name: "legacy/old-repo" }]
      });
      await sm.recordResearch(project.projectHandle, toResearchContract(archivedManifest));
      await expect(
        sm.advancePhase(project.projectHandle, "INTERROGATE", {
          rounds: [{ round: 1, questions: ["Continue?"], answers: ["Yes"] }],
          lockedRequirements: ["Use maintained repo"],
          userConfirmed: true
        })
      ).rejects.toThrow(StateMachineError);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  it("maps Modrinth active, archived, and unmatched requested version findings accurately", async () => {
    const registry = new AdapterRegistry().register(
      createStubAdapter<ModrinthProjectData>(
        "modrinth",
        ["modrinth", "minecraft_mod", "minecraft"],
        (q) => {
          if (q.name === "fabric-api") {
            return {
              status: "verified",
              fetchedAt: "2026-06-01T00:00:00.000Z",
              sourceUrl: "https://api.modrinth.com/v2/project/fabric-api",
              data: {
                id: "P7dR8mSH",
                slug: "fabric-api",
                title: "Fabric API",
                projectType: "mod",
                status: "approved",
                gameVersions: ["1.21.4"],
                loaders: ["fabric"],
                downloads: 50000000,
                updated: "2026-05-20T00:00:00.000Z",
                licenseId: "Apache-2.0",
                latestVersion: {
                  id: "ver-1",
                  versionNumber: "0.115.0+1.21.4",
                  versionType: "release",
                  gameVersions: ["1.21.4"],
                  loaders: ["fabric"],
                  datePublished: "2026-05-20T00:00:00.000Z"
                },
                requestedVersionMatched: q.version === "1.21.4"
              }
            };
          }

          return {
            status: "verified",
            fetchedAt: "2026-06-01T00:00:00.000Z",
            sourceUrl: "https://api.modrinth.com/v2/project/old-mod",
            data: {
              id: "OLD12345",
              slug: "old-mod",
              title: "Old Mod",
              projectType: "mod",
              status: "archived",
              gameVersions: ["1.16.5"],
              loaders: ["fabric"],
              downloads: 100,
              updated: "2022-01-01T00:00:00.000Z",
              licenseId: "MIT",
              latestVersion: undefined,
              requestedVersionMatched: undefined
            }
          };
        }
      )
    );

    const matchedManifest = await buildVerifiedStackManifest(
      [{ ecosystem: "modrinth", name: "fabric-api", version: "1.21.4" }],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );
    expect(matchedManifest.entries[0]?.status).toBe("verified");
    expect(matchedManifest.entries[0]?.resolvedVersion).toBe("0.115.0+1.21.4");
    expect(matchedManifest.entries[0]?.licenses).toEqual(["Apache-2.0"]);
    expect(matchedManifest.blockingIssues).toHaveLength(0);

    const unmatchedManifest = await buildVerifiedStackManifest(
      [{ ecosystem: "modrinth", name: "fabric-api", version: "1.99.9" }],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );
    expect(unmatchedManifest.entries[0]?.status).toBe("failed");
    expect(unmatchedManifest.entries[0]?.flags.verificationFailed).toBe(true);
    expect(unmatchedManifest.blockingIssues).toHaveLength(1);
    expect(unmatchedManifest.blockingIssues[0]).toMatchObject({
      category: "verification_failed",
      severity: "high",
      resolved: false
    });

    const archivedManifest = await buildVerifiedStackManifest(
      [{ ecosystem: "modrinth", name: "old-mod" }],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );
    expect(archivedManifest.entries[0]?.flags.deprecated).toBe(true);
    expect(archivedManifest.blockingIssues).toHaveLength(1);
    expect(archivedManifest.blockingIssues[0]).toMatchObject({
      id: "deprecated:modrinth:old-mod",
      category: "deprecated",
      severity: "high",
      resolved: false
    });
  });

  it("maps Hugging Face open, gated, and disabled models accurately", async () => {
    const registry = new AdapterRegistry().register(
      createStubAdapter<HuggingFaceModelData>(
        "huggingface",
        ["huggingface", "hf", "ai_model", "llm"],
        (q) => {
          if (q.name === "Qwen/Qwen2.5-0.5B") {
            return {
              status: "verified",
              fetchedAt: "2026-06-01T00:00:00.000Z",
              sourceUrl: "https://huggingface.co/api/models/Qwen/Qwen2.5-0.5B",
              data: {
                id: "Qwen/Qwen2.5-0.5B",
                author: "Qwen",
                sha: "abc123def456",
                lastModified: "2026-05-01T00:00:00.000Z",
                private: false,
                disabled: false,
                gated: false,
                gatedMode: undefined,
                pipelineTag: "text-generation",
                libraryName: "transformers",
                tags: ["transformers"],
                downloads: 100000,
                likes: 500
              }
            };
          }
          if (q.name === "meta-llama/Llama-3.1-8B") {
            return {
              status: "verified",
              fetchedAt: "2026-06-01T00:00:00.000Z",
              sourceUrl: "https://huggingface.co/api/models/meta-llama/Llama-3.1-8B",
              data: {
                id: "meta-llama/Llama-3.1-8B",
                author: "meta-llama",
                sha: "999888777",
                lastModified: "2026-05-01T00:00:00.000Z",
                private: false,
                disabled: false,
                gated: true,
                gatedMode: "manual",
                pipelineTag: "text-generation",
                libraryName: "transformers",
                tags: ["transformers"],
                downloads: 500000,
                likes: 2000
              }
            };
          }
          return {
            status: "verified",
            fetchedAt: "2026-06-01T00:00:00.000Z",
            sourceUrl: "https://huggingface.co/api/models/org/disabled-model",
            data: {
              id: "org/disabled-model",
              author: "org",
              sha: "000111222",
              lastModified: "2025-01-01T00:00:00.000Z",
              private: false,
              disabled: true,
              gated: false,
              gatedMode: undefined,
              pipelineTag: undefined,
              libraryName: undefined,
              tags: [],
              downloads: 0,
              likes: 0
            }
          };
        }
      )
    );

    const openManifest = await buildVerifiedStackManifest(
      [{ ecosystem: "huggingface", name: "Qwen/Qwen2.5-0.5B" }],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );
    expect(openManifest.entries[0]?.status).toBe("verified");
    expect(openManifest.entries[0]?.resolvedVersion).toBe("abc123def456");
    expect(openManifest.blockingIssues).toHaveLength(0);
    expect(openManifest.warnings).toHaveLength(0);

    const gatedManifest = await buildVerifiedStackManifest(
      [{ ecosystem: "huggingface", name: "meta-llama/Llama-3.1-8B" }],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );
    expect(gatedManifest.entries[0]?.status).toBe("verified");
    expect(gatedManifest.blockingIssues).toHaveLength(0);
    expect(gatedManifest.warnings).toHaveLength(1);
    expect(gatedManifest.warnings[0]?.category).toBe("advisory_info");
    expect(gatedManifest.warnings[0]?.message).toContain("HF_TOKEN");
    expect(gatedManifest.warnings[0]?.message).toContain("manual");

    const disabledManifest = await buildVerifiedStackManifest(
      [{ ecosystem: "huggingface", name: "org/disabled-model" }],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );
    expect(disabledManifest.entries[0]?.flags.deprecated).toBe(true);
    expect(disabledManifest.blockingIssues).toHaveLength(1);
    expect(disabledManifest.blockingIssues[0]).toMatchObject({
      id: "deprecated:huggingface:org/disabled-model",
      category: "deprecated",
      severity: "high",
      resolved: false
    });
  });

  it("deduplicates GitHub/Modrinth case-insensitively and keeps Hugging Face case-preserving and order-deterministic", async () => {
    const queriedHfNames: string[] = [];
    const registry = new AdapterRegistry()
      .register(
        createStubAdapter<GitHubRepoData>("github", ["github"], (q) => ({
          status: "verified",
          fetchedAt: "2026-06-01T00:00:00.000Z",
          sourceUrl: `https://api.github.com/repos/${q.name}`,
          data: {
            fullName: q.name,
            archived: false,
            disabled: false,
            defaultBranch: "main",
            stars: 100,
            openIssues: 1,
            pushedAt: "2026-06-01T00:00:00.000Z",
            licenseSpdx: "MIT",
            description: "Repo",
            htmlUrl: `https://github.com/${q.name}`,
            latestRelease: undefined
          }
        }))
      )
      .register(
        createStubAdapter<ModrinthProjectData>("modrinth", ["modrinth"], (q) => ({
          status: "verified",
          fetchedAt: "2026-06-01T00:00:00.000Z",
          sourceUrl: `https://api.modrinth.com/v2/project/${q.name}`,
          data: {
            id: "ID1",
            slug: q.name,
            title: "Fabric API",
            projectType: "mod",
            status: "approved",
            gameVersions: ["1.21.4"],
            loaders: ["fabric"],
            downloads: 100,
            updated: "2026-06-01T00:00:00.000Z",
            licenseId: "MIT",
            latestVersion: undefined,
            requestedVersionMatched: undefined
          }
        }))
      )
      .register(
        createStubAdapter<HuggingFaceModelData>("huggingface", ["huggingface"], (q) => {
          queriedHfNames.push(q.name);
          return {
            status: "verified",
            fetchedAt: "2026-06-01T00:00:00.000Z",
            sourceUrl: `https://huggingface.co/api/models/${q.name}`,
            data: {
              id: q.name,
              author: "Qwen",
              sha: "sha1",
              lastModified: "2026-06-01T00:00:00.000Z",
              private: false,
              disabled: false,
              gated: false,
              gatedMode: undefined,
              pipelineTag: "text-generation",
              libraryName: "transformers",
              tags: [],
              downloads: 100,
              likes: 10
            }
          };
        })
      );

    const manifestA = await buildVerifiedStackManifest(
      [
        { ecosystem: "github", name: "ColinHacks/Zod" },
        { ecosystem: "github", name: "colinhacks/zod" },
        { ecosystem: "modrinth", name: "Fabric-API" },
        { ecosystem: "modrinth", name: "fabric-api" },
        { ecosystem: "huggingface", name: "Qwen/Qwen2.5-0.5B" }
      ],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );

    const manifestB = await buildVerifiedStackManifest(
      [
        { ecosystem: "huggingface", name: "Qwen/Qwen2.5-0.5B" },
        { ecosystem: "modrinth", name: "fabric-api" },
        { ecosystem: "modrinth", name: "Fabric-API" },
        { ecosystem: "github", name: "colinhacks/zod" },
        { ecosystem: "github", name: "ColinHacks/Zod" }
      ],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );

    expect(manifestA.entries).toHaveLength(3);
    expect(manifestB.entries).toHaveLength(3);
    expect(manifestA.entries.find((e) => e.ecosystem === "github")?.name).toBe("colinhacks/zod");
    expect(manifestA.entries.find((e) => e.ecosystem === "modrinth")?.name).toBe("fabric-api");
    expect(manifestA.entries.find((e) => e.ecosystem === "huggingface")?.name).toBe(
      "Qwen/Qwen2.5-0.5B"
    );
    expect(queriedHfNames).toEqual(["Qwen/Qwen2.5-0.5B", "Qwen/Qwen2.5-0.5B"]);
    expect(manifestA.manifestHash).toBe(manifestB.manifestHash);
  });

  it("maps docs-llms-txt findings, deduplicates aliases/URLs, and emits advisory warning when truncated", async () => {
    const registry = new AdapterRegistry().register(
      createStubAdapter<DocsLlmsTxtData>(
        "docs-llms-txt",
        ["docs", "documentation", "llms_txt", "llms-txt"],
        (query) => ({
          status: "verified",
          fetchedAt: "2026-06-01T00:00:00.000Z",
          sourceUrl: "https://developers.cloudflare.com/llms.txt",
          data: {
            title: `Cloudflare Docs (${query.name})`,
            sourceUrl: "https://developers.cloudflare.com/llms.txt",
            sections: [
              {
                name: "Docs",
                isOptional: false,
                links: [
                  {
                    title: "Workers",
                    url: "https://developers.cloudflare.com/workers/",
                    sameOrigin: true
                  }
                ]
              }
            ],
            linkCount: 100,
            truncated: true
          }
        })
      )
    );

    const manifest = await buildVerifiedStackManifest(
      [
        { ecosystem: "docs", name: "Cloudflare" },
        { ecosystem: "docs", name: "cloudflare" },
        { ecosystem: "docs", name: "HTTPS://Developers.Cloudflare.com/Workers/llms.txt" }
      ],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );

    expect(manifest.blockingIssues).toEqual([]);
    expect(manifest.adaptersRun).toEqual(["docs-llms-txt"]);
    expect(manifest.entries).toHaveLength(2);

    const aliasEntry = manifest.entries.find((e) => e.name === "cloudflare");
    expect(aliasEntry?.status).toBe("verified");
    expect(aliasEntry?.resolvedVersion).toBe("llms.txt:100links");
    expect(aliasEntry?.adaptersRun).toEqual(["docs-llms-txt"]);

    const urlEntry = manifest.entries.find(
      (e) => e.name === "https://developers.cloudflare.com/Workers/llms.txt"
    );
    expect(urlEntry?.status).toBe("verified");

    const truncWarnings = manifest.warnings.filter((w) => w.id.startsWith("docs-truncated:"));
    expect(truncWarnings).toHaveLength(2);
    expect(truncWarnings[0]?.category).toBe("advisory_info");
  });

  it("invokes onProgress per candidate monotonically, tolerates benign callback errors, and propagates AbortSignal", async () => {
    const registry = new AdapterRegistry().register(
      createStubAdapter<DepsDevData>("deps-dev", ["npm"], (q) => ({
        status: "verified",
        fetchedAt: "2026-06-01T00:00:00.000Z",
        sourceUrl: `https://api.deps.dev/v3/systems/npm/packages/${q.name}`,
        data: {
          system: "npm",
          name: q.name,
          version: "1.0.0",
          latestDefaultVersion: "1.0.0",
          isDefault: true,
          isDeprecated: false,
          deprecatedReason: undefined,
          publishedAt: "2026-05-01T00:00:00.000Z",
          licenses: ["MIT"],
          advisoryIds: []
        }
      }))
    );

    const events: Array<{ completed: number; total: number; target: string }> = [];
    const manifest = await buildVerifiedStackManifest(
      [
        { ecosystem: "npm", name: "zod", version: "4.6.7" },
        { ecosystem: "npm", name: "alpha" }
      ],
      registry,
      {
        now: new Date("2026-06-01T00:00:00.000Z"),
        onProgress: (event) => {
          events.push(event);
          if (event.completed === 1) {
            throw new Error("Benign progress sink failure");
          }
        }
      }
    );

    expect(manifest.entries).toHaveLength(2);
    expect(events).toEqual([
      { completed: 1, total: 2, target: "npm:alpha" },
      { completed: 2, total: 2, target: "npm:zod@4.6.7" }
    ]);

    const controller = new AbortController();
    await expect(
      buildVerifiedStackManifest(
        [
          { ecosystem: "npm", name: "alpha" },
          { ecosystem: "npm", name: "zod", version: "4.6.7" }
        ],
        registry,
        {
          signal: controller.signal,
          onProgress: (event) => {
            if (event.completed === 1) {
              controller.abort(new Error("cancelled during progress"));
              throw new DOMException("Aborted", "AbortError");
            }
          }
        }
      )
    ).rejects.toThrow();
  });

  it("redacts filesystem paths in onProgress stderr error logs (P2-10)", async () => {
    const registry = new AdapterRegistry().register(
      createStubAdapter<DepsDevData>("deps-dev", ["npm"], (q) => ({
        status: "verified",
        fetchedAt: "2026-06-01T00:00:00.000Z",
        sourceUrl: `https://api.deps.dev/v3/systems/npm/packages/${q.name}`,
        data: {
          system: "npm",
          name: q.name,
          version: "1.0.0",
          latestDefaultVersion: "1.0.0",
          isDefault: true,
          isDeprecated: false,
          deprecatedReason: undefined,
          publishedAt: "2026-05-01T00:00:00.000Z",
          licenses: ["MIT"],
          advisoryIds: []
        }
      }))
    );

    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    try {
      await buildVerifiedStackManifest([{ ecosystem: "npm", name: "zod" }], registry, {
        now: new Date("2026-06-01T00:00:00.000Z"),
        onProgress: () => {
          throw new Error("Failed reading C:\\Users\\My Name\\secret.json");
        }
      });

      const logged = stderrSpy.mock.calls.map((call) => String(call[0])).join("");
      expect(logged).toContain("[redacted-path]");
      expect(logged).not.toContain("C:\\Users\\My Name\\secret.json");
    } finally {
      stderrSpy.mockRestore();
    }
  });

  it("emits verification_failed blocker for Modrinth historicalGameVersionDropped (P2-06)", async () => {
    const registry = new AdapterRegistry().register(
      createStubAdapter<ModrinthProjectData>("modrinth", ["modrinth"], () => ({
        status: "verified",
        fetchedAt: "2026-06-01T00:00:00.000Z",
        sourceUrl: "https://api.modrinth.com/v2/project/sodium",
        data: {
          id: "AANobbMI",
          slug: "sodium",
          title: "Sodium",
          projectType: "mod",
          status: "approved",
          gameVersions: ["1.19.4", "1.21.4"],
          loaders: ["fabric"],
          downloads: 50000000,
          updated: "2026-05-20T00:00:00.000Z",
          licenseId: "LGPL-3.0-only",
          latestVersion: undefined,
          requestedVersionMatched: false,
          matchedKind: "none",
          historicalGameVersionDropped: true
        }
      }))
    );

    const manifest = await buildVerifiedStackManifest(
      [{ ecosystem: "modrinth", name: "sodium", version: "1.19.4" }],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );

    expect(manifest.entries[0]?.status).toBe("failed");
    expect(manifest.entries[0]?.flags.verificationFailed).toBe(true);
    expect(manifest.blockingIssues).toHaveLength(1);
    expect(manifest.blockingIssues[0]).toMatchObject({
      id: "verification-failed:modrinth:sodium@1.19.4:modrinth-unmatched",
      category: "verification_failed",
      severity: "high",
      resolved: false
    });
    expect(manifest.blockingIssues[0]?.message).toContain("no longer supported by recent active releases");
  });

  it("maps spec/openapi/json-schema entries, handles 245-char URL warnings without ZodError (S3B-03), and emits verification_failed on spec failure", async () => {
    const longSpecUrl = `https://docs.blender.org/specs/${"a".repeat(201)}/openapi.json`;
    expect(longSpecUrl.length).toBe(245);

    const registry = new AdapterRegistry().register(
      createStubAdapter<ParsedContractSpec>(
        "contract-spec",
        ["spec", "openapi", "json-schema", "json_schema"],
        (q) => {
          if (q.name === longSpecUrl) {
            return {
              status: "verified",
              fetchedAt: "2026-06-01T00:00:00.000Z",
              sourceUrl: longSpecUrl,
              data: {
                kind: "openapi",
                sourceUrl: longSpecUrl,
                specVersion: "3.2.0",
                title: "Blender OpenAPI",
                version: "1.0.0",
                servers: ["https://docs.blender.org/api"],
                operations: [
                  { method: "GET", path: "/scene", operationId: "getScene" },
                  { method: "QUERY", path: "/search", operationId: "queryScene" }
                ],
                webhooks: [],
                streamingOperationsCount: 0,
                schemaNames: ["Scene"],
                securitySchemes: [],
                localRefsCount: 1,
                externalRefsIgnored: 2,
                truncated: true
              }
            };
          }
          if (q.name === "https://docs.blender.org/config.schema.json") {
            return {
              status: "verified",
              fetchedAt: "2026-06-01T00:00:00.000Z",
              sourceUrl: q.name,
              data: {
                kind: "json-schema",
                sourceUrl: q.name,
                schemaDialect: "https://json-schema.org/draft/2020-12/schema",
                title: "Blender Config",
                rootType: "object",
                requiredProperties: ["version"],
                properties: [
                  { name: "version", type: "string" },
                  { name: "enabled", type: "boolean" }
                ],
                defNames: [],
                localRefsCount: 0,
                externalRefsIgnored: 0,
                truncated: false
              }
            };
          }
          return {
            status: "failed",
            errorCode: "UNSUPPORTED_CONTRACT_FORMAT",
            message: "Only bounded JSON OpenAPI 3.x and JSON Schema documents are supported."
          };
        }
      )
    );

    const manifest = await buildVerifiedStackManifest(
      [
        { ecosystem: "spec", name: longSpecUrl },
        { ecosystem: "json-schema", name: "https://docs.blender.org/config.schema.json" },
        { ecosystem: "openapi", name: "https://evil.example.com/spec.yaml" }
      ],
      registry,
      { now: new Date("2026-06-01T00:00:00.000Z") }
    );

    expect(manifest.entries).toHaveLength(3);

    const openApiEntry = manifest.entries.find((e) => e.ecosystem === "spec");
    expect(openApiEntry?.status).toBe("verified");
    expect(openApiEntry?.resolvedVersion).toBe("openapi:3.2.0:2ops");
    expect(openApiEntry?.adaptersRun).toEqual(["contract-spec"]);

    const schemaEntry = manifest.entries.find((e) => e.ecosystem === "json-schema");
    expect(schemaEntry?.status).toBe("verified");
    expect(schemaEntry?.resolvedVersion).toBe("json-schema:2020-12:2props");

    const failedEntry = manifest.entries.find((e) => e.ecosystem === "openapi");
    expect(failedEntry?.status).toBe("failed");
    expect(failedEntry?.flags.verificationFailed).toBe(true);
    expect(
      manifest.blockingIssues.some(
        (b) =>
          b.category === "verification_failed" &&
          b.target === "openapi:https://evil.example.com/spec.yaml"
      )
    ).toBe(true);

    const truncWarning = manifest.warnings.find((w) => w.id.startsWith("spec-truncated:"));
    const extRefWarning = manifest.warnings.find((w) => w.id.startsWith("spec-external-refs:"));
    expect(truncWarning?.category).toBe("advisory_info");
    expect(truncWarning?.id.length).toBeLessThanOrEqual(256);
    expect(extRefWarning?.category).toBe("advisory_info");
    expect(extRefWarning?.id.length).toBeLessThanOrEqual(256);
  });
});
