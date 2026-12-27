import { z } from "zod";
import {
  stripUrlCredentials,
  type ParsedContractSpec,
} from "../adapters/contract-spec.js";
import type { DepsDevData } from "../adapters/deps-dev.js";
import type { EndOfLifeData } from "../adapters/endoflife.js";
import type { GitHubRepoData } from "../adapters/github.js";
import type { HuggingFaceModelData } from "../adapters/huggingface.js";
import type { DocsLlmsTxtData } from "../adapters/llms-txt.js";
import type { ModrinthProjectData } from "../adapters/modrinth.js";
import type { OsvData } from "../adapters/osv.js";
import type { AdapterRegistry, AdapterRunResult } from "../adapters/registry.js";
import type { AdapterQuery, ResearchAdapter } from "../adapters/types.js";
import { sha256CanonicalJson } from "./canonical-json.js";
import {
  BlockingIssueSchema,
  ResearchContractSchema,
  SHA256_HEX_REGEX,
  type BlockingIssue,
  type ResearchContract,
  type StackCandidate
} from "./contracts.js";
import {
  isAbortError,
  sanitizeExternalList,
  sanitizeExternalText,
  stripFilesystemPaths
} from "./sanitize.js";

const MS_PER_DAY = 86_400_000;
const DEFAULT_EOL_SOON_DAYS = 180;
const CASE_INSENSITIVE_ECOSYSTEMS = new Set([
  "npm",
  "pypi",
  "maven",
  "cargo",
  "crates.io",
  "go",
  "nuget",
  "rubygems",
  "pub",
  "packagist",
  "runtime",
  "database",
  "os",
  "framework",
  "language",
  "platform",
  "github",
  "repo",
  "repository",
  "modrinth",
  "minecraft_mod",
  "minecraft"
]);
const DOCS_ECOSYSTEMS = new Set(["docs", "documentation", "llms_txt", "llms-txt"]);
const SPEC_ECOSYSTEMS = new Set(["spec", "openapi", "json-schema", "json_schema"]);

export const ManifestWarningSchema = z.strictObject({
  id: z.string().trim().min(1).max(256),
  category: z.enum(["eol_soon", "not_applicable", "advisory_info"]),
  target: z.string().trim().min(1).max(256),
  message: z.string().trim().min(1).max(512)
});
export type ManifestWarning = z.infer<typeof ManifestWarningSchema>;

export const ManifestTargetEntrySchema = z.strictObject({
  ecosystem: z.string().trim().min(1).max(64),
  name: z.string().trim().min(1).max(256),
  requestedVersion: z.string().trim().min(1).max(128).optional(),
  resolvedVersion: z.string().trim().min(1).max(128).optional(),
  status: z.enum(["verified", "partial", "not_applicable", "failed"]),
  licenses: z.array(z.string().trim().min(1).max(64)).max(50),
  flags: z.strictObject({
    deprecated: z.boolean(),
    eol: z.boolean(),
    eolSoon: z.boolean(),
    vulnerable: z.boolean(),
    truncatedVulnScan: z.boolean(),
    verificationFailed: z.boolean()
  }),
  vulnerabilityIds: z.array(z.string().trim().min(1).max(64)).max(300),
  adaptersRun: z.array(z.string().trim().min(1).max(64)).max(20)
});
export type ManifestTargetEntry = z.infer<typeof ManifestTargetEntrySchema>;

export const VerifiedStackManifestSchema = z.strictObject({
  schemaVersion: z.literal(1),
  generatedAt: z.iso.datetime(),
  manifestHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "manifestHash must be a 64-character lowercase hex SHA-256."),
  adaptersRun: z.array(z.string().trim().min(1).max(64)).max(20),
  entries: z.array(ManifestTargetEntrySchema).max(200),
  blockingIssues: z.array(BlockingIssueSchema).max(500),
  warnings: z.array(ManifestWarningSchema).max(500)
});
export type VerifiedStackManifest = z.infer<typeof VerifiedStackManifestSchema>;

export interface BuildManifestProgressEvent {
  readonly completed: number;
  readonly total: number;
  readonly target: string;
}

export interface BuildManifestOptions {
  readonly now?: Date | undefined;
  readonly eolSoonDays?: number | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly onProgress?:
    | ((event: BuildManifestProgressEvent) => void | Promise<void>)
    | undefined;
}

interface NormalizedCandidate {
  readonly ecosystem: string;
  readonly name: string;
  readonly version?: string;
}

function compareUtf16(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function formatTarget(candidate: NormalizedCandidate): string {
  return candidate.version !== undefined
    ? `${candidate.ecosystem}:${candidate.name}@${candidate.version}`
    : `${candidate.ecosystem}:${candidate.name}`;
}

function normalizeDocsCandidateName(rawName: string): string {
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(rawName) || rawName.startsWith("//")) {
    return sanitizeExternalText(stripUrlCredentials(rawName), 256);
  }
  return rawName.toLowerCase();
}

function deduplicateAndSortCandidates(
  candidates: readonly StackCandidate[]
): readonly NormalizedCandidate[] {
  const normalizedRaw = candidates.map((raw): NormalizedCandidate => {
    const ecosystem = sanitizeExternalText(raw.ecosystem, 64).toLowerCase();
    const rawName = sanitizeExternalText(raw.name, 256);
    const name =
      DOCS_ECOSYSTEMS.has(ecosystem) || SPEC_ECOSYSTEMS.has(ecosystem)
        ? normalizeDocsCandidateName(rawName)
        : CASE_INSENSITIVE_ECOSYSTEMS.has(ecosystem)
          ? rawName.toLowerCase()
          : rawName;
    const trimmedVersion =
      raw.version !== undefined ? sanitizeExternalText(raw.version, 128) : undefined;
    const version =
      trimmedVersion !== undefined && trimmedVersion.length > 0 ? trimmedVersion : undefined;
    return version !== undefined ? { ecosystem, name, version } : { ecosystem, name };
  });

  const sortedRaw = [...normalizedRaw].sort((a, b) => {
    const ecoCmp = compareUtf16(a.ecosystem, b.ecosystem);
    if (ecoCmp !== 0) {
      return ecoCmp;
    }
    const lowerNameCmp = compareUtf16(a.name.toLowerCase(), b.name.toLowerCase());
    if (lowerNameCmp !== 0) {
      return lowerNameCmp;
    }
    const rawNameCmp = compareUtf16(a.name, b.name);
    if (rawNameCmp !== 0) {
      return rawNameCmp;
    }
    return compareUtf16(a.version ?? "", b.version ?? "");
  });

  const seen = new Map<string, NormalizedCandidate>();
  for (const candidate of sortedRaw) {
    const key = `${candidate.ecosystem}::${candidate.name.toLowerCase()}::${candidate.version ?? ""}`;
    if (!seen.has(key)) {
      seen.set(key, candidate);
    }
  }

  return Array.from(seen.values());
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isDepsDevData(value: unknown): value is DepsDevData {
  return (
    isRecord(value) &&
    typeof value["system"] === "string" &&
    typeof value["name"] === "string" &&
    typeof value["version"] === "string" &&
    typeof value["isDeprecated"] === "boolean" &&
    Array.isArray(value["licenses"]) &&
    Array.isArray(value["advisoryIds"])
  );
}

function isEndOfLifeData(value: unknown): value is EndOfLifeData {
  return (
    isRecord(value) &&
    typeof value["product"] === "string" &&
    Array.isArray(value["releases"])
  );
}

function isOsvData(value: unknown): value is OsvData {
  return (
    isRecord(value) &&
    typeof value["ecosystem"] === "string" &&
    typeof value["name"] === "string" &&
    Array.isArray(value["vulnerabilities"]) &&
    typeof value["truncated"] === "boolean"
  );
}

function isGitHubRepoData(value: unknown): value is GitHubRepoData {
  return (
    isRecord(value) &&
    typeof value["fullName"] === "string" &&
    typeof value["archived"] === "boolean" &&
    typeof value["disabled"] === "boolean"
  );
}

function isModrinthProjectData(value: unknown): value is ModrinthProjectData {
  return (
    isRecord(value) &&
    typeof value["id"] === "string" &&
    typeof value["slug"] === "string" &&
    typeof value["title"] === "string" &&
    Array.isArray(value["gameVersions"]) &&
    Array.isArray(value["loaders"])
  );
}

function isHuggingFaceModelData(value: unknown): value is HuggingFaceModelData {
  return (
    isRecord(value) &&
    typeof value["id"] === "string" &&
    typeof value["private"] === "boolean" &&
    typeof value["disabled"] === "boolean" &&
    typeof value["gated"] === "boolean" &&
    Array.isArray(value["tags"])
  );
}

function isDocsLlmsTxtData(value: unknown): value is DocsLlmsTxtData {
  return (
    isRecord(value) &&
    typeof value["title"] === "string" &&
    typeof value["sourceUrl"] === "string" &&
    typeof value["linkCount"] === "number" &&
    typeof value["truncated"] === "boolean" &&
    Array.isArray(value["sections"])
  );
}

function isContractSpecData(value: unknown): value is ParsedContractSpec {
  return (
    isRecord(value) &&
    (value["kind"] === "openapi" || value["kind"] === "json-schema") &&
    typeof value["sourceUrl"] === "string" &&
    typeof value["title"] === "string" &&
    typeof value["externalRefsIgnored"] === "number" &&
    typeof value["truncated"] === "boolean"
  );
}

function parseDateMs(dateStr: string | null | undefined): number | undefined {
  if (dateStr === undefined || dateStr === null || dateStr.trim() === "") {
    return undefined;
  }
  const parsed = Date.parse(dateStr);
  return Number.isNaN(parsed) ? undefined : parsed;
}

function uniqueSorted(values: readonly string[]): string[] {
  const set = new Set<string>();
  for (const val of values) {
    const trimmed = val.trim();
    if (trimmed.length > 0) {
      set.add(trimmed);
    }
  }
  return Array.from(set).sort(compareUtf16);
}

async function runSingleAdapter(
  adapter: ResearchAdapter,
  query: AdapterQuery,
  signal: AbortSignal | undefined
): Promise<AdapterRunResult> {
  signal?.throwIfAborted();
  let supported: boolean;
  try {
    supported = adapter.supports(query);
  } catch (err: unknown) {
    if (isAbortError(err, signal)) {
      throw err;
    }
    return {
      adapterId: adapter.id,
      finding: {
        status: "failed",
        errorCode: "ADAPTER_SUPPORTS_ERROR",
        message: err instanceof Error ? err.message : String(err)
      }
    };
  }

  if (!supported) {
    return {
      adapterId: adapter.id,
      finding: {
        status: "not_applicable",
        reason: `Adapter "${adapter.id}" does not support ecosystem "${query.ecosystem}"`
      }
    };
  }

  try {
    const finding = await adapter.fetch(query, signal);
    return {
      adapterId: adapter.id,
      finding
    };
  } catch (err: unknown) {
    if (isAbortError(err, signal)) {
      throw err;
    }
    return {
      adapterId: adapter.id,
      finding: {
        status: "failed",
        errorCode: "ADAPTER_UNEXPECTED_ERROR",
        message: err instanceof Error ? err.message : String(err)
      }
    };
  }
}

async function resolveCandidateAdapters(
  candidate: NormalizedCandidate,
  registry: AdapterRegistry,
  signal: AbortSignal | undefined
): Promise<readonly AdapterRunResult[]> {
  signal?.throwIfAborted();
  const baseQuery: AdapterQuery =
    candidate.version !== undefined
      ? { ecosystem: candidate.ecosystem, name: candidate.name, version: candidate.version }
      : { ecosystem: candidate.ecosystem, name: candidate.name };

  if (candidate.version !== undefined) {
    return registry.runForQuery(baseQuery, signal, { includeNotApplicable: true });
  }

  const adapters = registry.list();
  const depsDevAdapter = adapters.find((adapter) => adapter.id === "deps-dev");
  const results: AdapterRunResult[] = [];

  let resolvedVersion: string | undefined;
  let depsDevChecked = false;

  if (depsDevAdapter !== undefined) {
    let supportsBase = false;
    try {
      supportsBase = depsDevAdapter.supports(baseQuery);
    } catch (err: unknown) {
      if (isAbortError(err, signal)) {
        throw err;
      }
      supportsBase = true;
    }

    if (supportsBase) {
      depsDevChecked = true;
      const depsDevResult = await runSingleAdapter(depsDevAdapter, baseQuery, signal);
      results.push(depsDevResult);
      if (
        depsDevResult.finding.status === "verified" &&
        isDepsDevData(depsDevResult.finding.data) &&
        depsDevResult.finding.data.version.trim().length > 0
      ) {
        resolvedVersion = depsDevResult.finding.data.version.trim();
      }
    }
  }

  const effectiveVersion = candidate.version ?? resolvedVersion;
  const effectiveQuery: AdapterQuery =
    effectiveVersion !== undefined
      ? { ecosystem: candidate.ecosystem, name: candidate.name, version: effectiveVersion }
      : baseQuery;

  const remainingAdapters = adapters.filter((adapter) => {
    if (depsDevChecked && adapter.id === "deps-dev") {
      return false;
    }
    if (depsDevChecked && effectiveVersion === undefined && adapter.id === "osv") {
      return false;
    }
    return true;
  });

  const stage2Results = await Promise.all(
    remainingAdapters.map((adapter) => runSingleAdapter(adapter, effectiveQuery, signal))
  );
  results.push(...stage2Results);

  return results;
}

/**
 * Evaluates stack candidates against registered verification adapters and produces
 * a deterministic, schema-validated VerifiedStackManifest with an RFC 8785 SHA-256 hash.
 */
export async function buildVerifiedStackManifest(
  candidates: readonly StackCandidate[],
  registry: AdapterRegistry,
  options?: BuildManifestOptions
): Promise<VerifiedStackManifest> {
  const now = options?.now ?? new Date();
  const eolSoonDays = options?.eolSoonDays ?? DEFAULT_EOL_SOON_DAYS;
  const nowMs = now.getTime();
  const eolSoonHorizonMs = nowMs + eolSoonDays * MS_PER_DAY;

  const normalizedCandidates = deduplicateAndSortCandidates(candidates);
  const totalCandidates = normalizedCandidates.length;
  let completedCandidates = 0;
  const allAdapterIds = new Set<string>();
  const entries: ManifestTargetEntry[] = [];
  const blockingIssues: BlockingIssue[] = [];
  const warnings: ManifestWarning[] = [];

  for (const candidate of normalizedCandidates) {
    options?.signal?.throwIfAborted();
    const results = await resolveCandidateAdapters(candidate, registry, options?.signal);

    const target = sanitizeExternalText(formatTarget(candidate), 256);
    const entryAdapterIds: string[] = [];
    const licenses: string[] = [];
    const vulnerabilityIds: string[] = [];

    let resolvedVersion: string | undefined;
    let deprecated = false;
    let eol = false;
    let eolSoon = false;
    let truncatedVulnScan = false;
    let verificationFailed = false;
    let unmatchedEndOfLife = false;
    let unmatchedModrinth = false;
    let verifiedCount = 0;
    let failedCount = 0;

    for (const result of results) {
      const { finding } = result;
      if (finding.status === "not_applicable") {
        continue;
      }

      allAdapterIds.add(result.adapterId);
      entryAdapterIds.push(result.adapterId);

      if (finding.status === "failed") {
        failedCount += 1;
        verificationFailed = true;
        const safeErrorCode = sanitizeExternalText(finding.errorCode, 64);
        const safeMessage = sanitizeExternalText(finding.message, 300);
        blockingIssues.push({
          id: `verification-failed:${target}:${result.adapterId}`,
          severity: "high",
          category: "verification_failed",
          target,
          message: sanitizeExternalText(
            `Adapter "${result.adapterId}" failed for ${target} (${safeErrorCode}): ${safeMessage}`,
            512
          ),
          resolved: false
        });
        continue;
      }

      verifiedCount += 1;

      if (result.adapterId === "deps-dev" && isDepsDevData(finding.data)) {
        const data = finding.data;
        const safeVersion = sanitizeExternalText(data.version, 128);
        if (safeVersion.length > 0) {
          resolvedVersion = safeVersion;
        }
        for (const license of sanitizeExternalList(data.licenses, 50, 64)) {
          licenses.push(license);
        }
        for (const advisoryId of sanitizeExternalList(data.advisoryIds, 300, 64)) {
          vulnerabilityIds.push(advisoryId);
        }
        if (data.isDeprecated) {
          deprecated = true;
          const safeReason =
            data.deprecatedReason !== undefined
              ? sanitizeExternalText(data.deprecatedReason, 300)
              : "";
          blockingIssues.push({
            id: `deprecated:${target}`,
            severity: "high",
            category: "deprecated",
            target,
            message: sanitizeExternalText(
              safeReason.length > 0
                ? `Package ${target} is deprecated: ${safeReason}`
                : `Package ${target} is marked deprecated on deps.dev.`,
              512
            ),
            resolved: false
          });
        }
      } else if (result.adapterId === "endoflife" && isEndOfLifeData(finding.data)) {
        const data = finding.data;
        const release = data.matchedRelease;
        const safeProduct = sanitizeExternalText(data.product, 128);

        if (release === undefined) {
          if (candidate.version !== undefined) {
            unmatchedEndOfLife = true;
            verificationFailed = true;
            blockingIssues.push({
              id: `verification-failed:${target}:endoflife-unmatched`,
              severity: "high",
              category: "verification_failed",
              target,
              message: sanitizeExternalText(
                `Requested release cycle "${candidate.version}" for ${safeProduct} could not be matched against endoflife.date.`,
                512
              ),
              resolved: false
            });
          }
        } else {
          const safeReleaseName = sanitizeExternalText(release.name, 128);
          const safeEolFrom =
            release.eolFrom !== undefined && release.eolFrom !== null
              ? sanitizeExternalText(release.eolFrom, 128)
              : undefined;

          if (resolvedVersion === undefined) {
            const candidateResolved = sanitizeExternalText(
              release.latestVersion ?? release.name,
              128
            );
            if (candidateResolved.length > 0) {
              resolvedVersion = candidateResolved;
            }
          }

          const eolMs = parseDateMs(safeEolFrom);
          const isAlreadyEol = release.isEol === true || (eolMs !== undefined && eolMs <= nowMs);

          if (isAlreadyEol) {
            eol = true;
            blockingIssues.push({
              id: `eol:${target}`,
              severity: "high",
              category: "eol",
              target,
              message: sanitizeExternalText(
                `Release ${safeReleaseName} of ${safeProduct} reached end-of-life${
                  safeEolFrom !== undefined && safeEolFrom.length > 0 ? ` on ${safeEolFrom}` : ""
                }.`,
                512
              ),
              resolved: false
            });
          } else if (eolMs !== undefined && eolMs <= eolSoonHorizonMs) {
            eolSoon = true;
            warnings.push({
              id: sanitizeExternalText(`eol-soon:${target}`, 256),
              category: "eol_soon",
              target,
              message: sanitizeExternalText(
                `Release ${safeReleaseName} of ${safeProduct} reaches end-of-life on ${String(
                  safeEolFrom
                )} (within ${eolSoonDays} days).`,
                512
              )
            });
          }
        }
      } else if (result.adapterId === "osv" && isOsvData(finding.data)) {
        const data = finding.data;
        for (const vuln of data.vulnerabilities) {
          const safeId = sanitizeExternalText(vuln.id, 64);
          if (safeId.length > 0) {
            vulnerabilityIds.push(safeId);
          }
        }
        if (data.truncated) {
          truncatedVulnScan = true;
          verificationFailed = true;
          blockingIssues.push({
            id: `verification-failed:${target}:osv-truncated`,
            severity: "high",
            category: "verification_failed",
            target,
            message: sanitizeExternalText(
              `OSV vulnerability scan for ${target} was truncated after ${data.pagesFetched} page(s); complete security verification could not be guaranteed.`,
              512
            ),
            resolved: false
          });
        }
      } else if (result.adapterId === "github" && isGitHubRepoData(finding.data)) {
        const data = finding.data;
        if (data.latestRelease !== undefined) {
          const safeTag = sanitizeExternalText(data.latestRelease.tagName, 128);
          if (safeTag.length > 0 && resolvedVersion === undefined) {
            resolvedVersion = safeTag;
          }
        }
        if (data.licenseSpdx !== undefined) {
          const safeLicense = sanitizeExternalText(data.licenseSpdx, 64);
          if (safeLicense.length > 0 && safeLicense !== "NOASSERTION") {
            licenses.push(safeLicense);
          }
        }
        if (data.archived || data.disabled) {
          deprecated = true;
          const safeRepo = sanitizeExternalText(data.fullName, 128);
          const reason = data.disabled ? "disabled" : "archived";
          blockingIssues.push({
            id: `deprecated:${target}`,
            severity: "high",
            category: "deprecated",
            target,
            message: sanitizeExternalText(
              `GitHub repository ${safeRepo} is ${reason} and cannot be used as an active dependency.`,
              512
            ),
            resolved: false
          });
        }
      } else if (result.adapterId === "modrinth" && isModrinthProjectData(finding.data)) {
        const data = finding.data;
        if (data.latestVersion !== undefined) {
          const safeVersion = sanitizeExternalText(data.latestVersion.versionNumber, 128);
          if (safeVersion.length > 0 && resolvedVersion === undefined) {
            resolvedVersion = safeVersion;
          }
        }
        if (data.licenseId !== undefined) {
          const safeLicense = sanitizeExternalText(data.licenseId, 64);
          if (safeLicense.length > 0) {
            licenses.push(safeLicense);
          }
        }
        if (data.status === "archived" || data.status === "rejected") {
          deprecated = true;
          const safeSlug = sanitizeExternalText(data.slug, 64);
          const safeStatus = sanitizeExternalText(data.status, 32);
          blockingIssues.push({
            id: `deprecated:${target}`,
            severity: "high",
            category: "deprecated",
            target,
            message: sanitizeExternalText(
              `Modrinth project ${safeSlug} has status "${safeStatus}" and cannot be used.`,
              512
            ),
            resolved: false
          });
        }
        if (candidate.version !== undefined && data.requestedVersionMatched === false) {
          unmatchedModrinth = true;
          verificationFailed = true;
          const safeSlug = sanitizeExternalText(data.slug, 64);
          const issueMessage =
            data.historicalGameVersionDropped === true
              ? `Requested game version "${candidate.version}" for Modrinth project ${safeSlug} is listed historically on the project, but is no longer supported by recent active releases.`
              : `Requested version "${candidate.version}" for Modrinth project ${safeSlug} could not be matched.`;
          blockingIssues.push({
            id: `verification-failed:${target}:modrinth-unmatched`,
            severity: "high",
            category: "verification_failed",
            target,
            message: sanitizeExternalText(issueMessage, 512),
            resolved: false
          });
        }
      } else if (result.adapterId === "huggingface" && isHuggingFaceModelData(finding.data)) {
        const data = finding.data;
        if (data.sha !== undefined) {
          const safeSha = sanitizeExternalText(data.sha, 128);
          if (safeSha.length > 0 && resolvedVersion === undefined) {
            resolvedVersion = safeSha;
          }
        }
        const safeModelId = sanitizeExternalText(data.id, 160);
        if (data.disabled) {
          deprecated = true;
          blockingIssues.push({
            id: `deprecated:${target}`,
            severity: "high",
            category: "deprecated",
            target,
            message: sanitizeExternalText(
              `Hugging Face model ${safeModelId} is disabled and cannot be used.`,
              512
            ),
            resolved: false
          });
        }
        if (data.gated) {
          const safeGatedMode =
            data.gatedMode !== undefined ? sanitizeExternalText(data.gatedMode, 32) : "";
          const modeDetail = safeGatedMode.length > 0 ? ` (mode: ${safeGatedMode})` : "";
          warnings.push({
            id: sanitizeExternalText(`gated:${target}`, 256),
            category: "advisory_info",
            target,
            message: sanitizeExternalText(
              `Hugging Face model ${safeModelId} is gated${modeDetail}; HF_TOKEN and license acceptance are required for access.`,
              512
            )
          });
        }
        if (data.private) {
          warnings.push({
            id: sanitizeExternalText(`private:${target}`, 256),
            category: "advisory_info",
            target,
            message: sanitizeExternalText(
              `Hugging Face model ${safeModelId} is private; access requires an authorized HF_TOKEN.`,
              512
            )
          });
        }
      } else if (result.adapterId === "docs-llms-txt" && isDocsLlmsTxtData(finding.data)) {
        const data = finding.data;
        const safeTitle = sanitizeExternalText(data.title, 128);
        if (resolvedVersion === undefined) {
          resolvedVersion = sanitizeExternalText(`llms.txt:${data.linkCount}links`, 128);
        }
        if (data.truncated) {
          warnings.push({
            id: sanitizeExternalText(`docs-truncated:${target}`, 256),
            category: "advisory_info",
            target,
            message: sanitizeExternalText(
              `Documentation index "${safeTitle}" was capped at ${data.linkCount} links for context safety.`,
              512
            )
          });
        }
        if (data.linkCount === 0) {
          warnings.push({
            id: sanitizeExternalText(`docs-empty:${target}`, 256),
            category: "advisory_info",
            target,
            message: sanitizeExternalText(
              `Documentation index "${safeTitle}" contained zero valid HTTPS links.`,
              512
            )
          });
        }
      } else if (result.adapterId === "contract-spec" && isContractSpecData(finding.data)) {
        const data = finding.data;
        const safeTitle = sanitizeExternalText(data.title, 128);
        if (resolvedVersion === undefined) {
          if (data.kind === "openapi") {
            resolvedVersion = sanitizeExternalText(
              `openapi:${data.specVersion}:${data.operations.length}ops`,
              128
            );
          } else {
            const dialectLower = data.schemaDialect.toLowerCase();
            const dialectShort = dialectLower.includes("2020-12")
              ? "2020-12"
              : dialectLower.includes("2019-09")
                ? "2019-09"
                : dialectLower.includes("draft-07")
                  ? "draft-07"
                  : "unspecified";
            resolvedVersion = sanitizeExternalText(
              `json-schema:${dialectShort}:${data.properties.length}props`,
              128
            );
          }
        }
        if (data.truncated) {
          warnings.push({
            id: sanitizeExternalText(`spec-truncated:${target}`, 256),
            category: "advisory_info",
            target,
            message: sanitizeExternalText(
              `Contract specification "${safeTitle}" exceeded extraction caps and was truncated for context safety.`,
              512
            )
          });
        }
        if (data.externalRefsIgnored > 0) {
          warnings.push({
            id: sanitizeExternalText(`spec-external-refs:${target}`, 256),
            category: "advisory_info",
            target,
            message: sanitizeExternalText(
              `Contract specification "${safeTitle}" contained ${data.externalRefsIgnored} external $ref/$dynamicRef reference(s) that were ignored for SSRF safety.`,
              512
            )
          });
        }
      }
    }

    const sortedVulnIds = uniqueSorted(vulnerabilityIds).slice(0, 300);
    const vulnerable = sortedVulnIds.length > 0;
    if (vulnerable) {
      blockingIssues.push({
        id: `vulnerable:${target}`,
        severity: "critical",
        category: "vulnerable",
        target,
        message: sanitizeExternalText(
          `Known vulnerabilities/advisories detected for ${target}: ${sortedVulnIds.join(", ")}.`,
          512
        ),
        resolved: false
      });
    }

    let entryStatus: ManifestTargetEntry["status"];
    if (verifiedCount === 0 && failedCount > 0) {
      entryStatus = "failed";
    } else if (unmatchedEndOfLife || unmatchedModrinth) {
      entryStatus = verifiedCount > 1 ? "partial" : "failed";
    } else if (verifiedCount > 0 && (failedCount > 0 || truncatedVulnScan)) {
      entryStatus = "partial";
    } else if (verifiedCount > 0) {
      entryStatus = "verified";
    } else {
      entryStatus = "not_applicable";
      verificationFailed = true;
      blockingIssues.push({
        id: `verification-failed:${target}:not-applicable`,
        severity: "high",
        category: "verification_failed",
        target,
        message: sanitizeExternalText(`No registered adapter could verify ${target}.`, 512),
        resolved: false
      });
      warnings.push({
        id: sanitizeExternalText(`not-applicable:${target}`, 256),
        category: "not_applicable",
        target,
        message: sanitizeExternalText(`No registered adapter could verify ${target}.`, 512)
      });
    }

    entries.push({
      ecosystem: candidate.ecosystem,
      name: candidate.name,
      ...(candidate.version !== undefined ? { requestedVersion: candidate.version } : {}),
      ...(resolvedVersion !== undefined ? { resolvedVersion } : {}),
      status: entryStatus,
      licenses: uniqueSorted(licenses).slice(0, 50),
      flags: {
        deprecated,
        eol,
        eolSoon,
        vulnerable,
        truncatedVulnScan,
        verificationFailed
      },
      vulnerabilityIds: sortedVulnIds,
      adaptersRun: uniqueSorted(entryAdapterIds).slice(0, 20)
    });

    completedCandidates += 1;
    options?.signal?.throwIfAborted();
    if (options?.onProgress !== undefined) {
      try {
        await options.onProgress({
          completed: completedCandidates,
          total: totalCandidates,
          target
        });
      } catch (err: unknown) {
        if (isAbortError(err, options.signal) || options.signal?.aborted === true) {
          throw err;
        }
        const rawErrMessage = err instanceof Error ? err.message : String(err);
        const safeErrMessage = sanitizeExternalText(stripFilesystemPaths(rawErrMessage), 256);
        process.stderr.write(
          `[universal-spec-engine] Progress callback error for ${target}: ${safeErrMessage}\n`
        );
      }
    }
  }

  options?.signal?.throwIfAborted();

  if (allAdapterIds.size === 0) {
    for (const adapter of registry.list()) {
      allAdapterIds.add(adapter.id);
    }
  }

  const adaptersRun = Array.from(allAdapterIds).sort(compareUtf16);
  const sortedBlockingIssues = [...blockingIssues].sort((a, b) => {
    const idCmp = compareUtf16(a.id, b.id);
    return idCmp !== 0 ? idCmp : compareUtf16(a.target, b.target);
  });
  const sortedWarnings = [...warnings].sort((a, b) => {
    const idCmp = compareUtf16(a.id, b.id);
    return idCmp !== 0 ? idCmp : compareUtf16(a.target, b.target);
  });

  const semanticPayload = {
    schemaVersion: 1 as const,
    adaptersRun,
    entries,
    blockingIssues: sortedBlockingIssues,
    warnings: sortedWarnings
  };

  const manifestHash = sha256CanonicalJson(semanticPayload);

  return VerifiedStackManifestSchema.parse({
    schemaVersion: 1,
    generatedAt: now.toISOString(),
    manifestHash,
    adaptersRun,
    entries,
    blockingIssues: sortedBlockingIssues,
    warnings: sortedWarnings
  });
}

/**
 * Bridges a VerifiedStackManifest into a Step 1C ResearchContract ready for
 * ProjectStateMachine.recordResearch(...).
 */
export function toResearchContract(manifest: VerifiedStackManifest): ResearchContract {
  const stackEntries = manifest.entries.slice(0, 200).map((entry) => ({
    ecosystem: sanitizeExternalText(entry.ecosystem, 64) || "unknown",
    name: sanitizeExternalText(entry.name, 256) || "unknown",
    resolvedVersion:
      sanitizeExternalText(
        entry.resolvedVersion ?? entry.requestedVersion ?? "verified-unversioned",
        128
      ) || "verified-unversioned",
    license:
      sanitizeExternalText(
        entry.licenses.length > 0 ? entry.licenses.join(", ") : "unspecified",
        128
      ) || "unspecified",
    status: entry.status
  }));

  return ResearchContractSchema.parse({
    manifestHash: manifest.manifestHash,
    verifiedAt: manifest.generatedAt,
    adaptersRun: manifest.adaptersRun,
    blockingIssues: manifest.blockingIssues,
    stackEntries
  });
}
