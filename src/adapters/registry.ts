import { isAbortError } from "../core/sanitize.js";
import { ContractSpecAdapter } from "./contract-spec.js";
import { DepsDevAdapter } from "./deps-dev.js";
import { EndOfLifeAdapter } from "./endoflife.js";
import { GitHubAdapter } from "./github.js";
import type { HardenedHttpClient } from "./http-client.js";
import { HuggingFaceAdapter } from "./huggingface.js";
import { DocsLlmsTxtAdapter } from "./llms-txt.js";
import { ModrinthAdapter } from "./modrinth.js";
import { OsvAdapter } from "./osv.js";
import type { AdapterFinding, AdapterQuery, ResearchAdapter } from "./types.js";

export interface AdapterRunResult {
  readonly adapterId: string;
  readonly finding: AdapterFinding<unknown>;
}

export interface AdapterRunOptions {
  readonly includeNotApplicable?: boolean | undefined;
}

export class AdapterRegistry {
  private readonly adapters = new Map<string, ResearchAdapter>();

  public register(adapter: ResearchAdapter): this {
    if (this.adapters.has(adapter.id)) {
      throw new Error(`Duplicate adapter id "${adapter.id}"`);
    }
    this.adapters.set(adapter.id, adapter);
    return this;
  }

  public list(): readonly ResearchAdapter[] {
    return Array.from(this.adapters.values());
  }

  public async runForQuery(
    query: AdapterQuery,
    signal?: AbortSignal,
    options?: AdapterRunOptions,
  ): Promise<readonly AdapterRunResult[]> {
    signal?.throwIfAborted();
    const includeNotApplicable = options?.includeNotApplicable ?? false;
    const tasks: Array<Promise<AdapterRunResult | undefined>> = [];

    for (const adapter of this.adapters.values()) {
      tasks.push(this.executeAdapter(adapter, query, signal, includeNotApplicable));
    }

    const settled = await Promise.all(tasks);
    const results: AdapterRunResult[] = [];
    for (const item of settled) {
      if (item !== undefined) {
        results.push(item);
      }
    }
    return results;
  }

  private async executeAdapter(
    adapter: ResearchAdapter,
    query: AdapterQuery,
    signal: AbortSignal | undefined,
    includeNotApplicable: boolean,
  ): Promise<AdapterRunResult | undefined> {
    signal?.throwIfAborted();
    let supported: boolean;
    try {
      supported = adapter.supports(query);
    } catch (err) {
      if (isAbortError(err, signal)) {
        throw err;
      }
      return {
        adapterId: adapter.id,
        finding: {
          status: "failed",
          errorCode: "ADAPTER_SUPPORTS_ERROR",
          message: err instanceof Error ? err.message : String(err),
        },
      };
    }

    if (!supported) {
      if (!includeNotApplicable) {
        return undefined;
      }
      return {
        adapterId: adapter.id,
        finding: {
          status: "not_applicable",
          reason: `Adapter "${adapter.id}" does not support ecosystem "${query.ecosystem}"`,
        },
      };
    }

    try {
      const finding = await adapter.fetch(query, signal);
      return {
        adapterId: adapter.id,
        finding,
      };
    } catch (err) {
      if (isAbortError(err, signal)) {
        throw err;
      }
      return {
        adapterId: adapter.id,
        finding: {
          status: "failed",
          errorCode: "ADAPTER_UNEXPECTED_ERROR",
          message: err instanceof Error ? err.message : String(err),
        },
      };
    }
  }
}

export interface DefaultAdapterRegistryOptions {
  readonly extraAllowedHosts?: readonly string[] | undefined;
  readonly includeContractSpec?: boolean | undefined;
}

export function createDefaultAdapterRegistry(
  httpClient: HardenedHttpClient,
  options?: DefaultAdapterRegistryOptions,
): AdapterRegistry {
  const registry = new AdapterRegistry()
    .register(new DepsDevAdapter(httpClient))
    .register(new EndOfLifeAdapter(httpClient))
    .register(new OsvAdapter(httpClient))
    .register(new GitHubAdapter(httpClient))
    .register(new ModrinthAdapter(httpClient))
    .register(new HuggingFaceAdapter(httpClient))
    .register(new DocsLlmsTxtAdapter(httpClient, options));

  if (options?.includeContractSpec === true || options?.extraAllowedHosts !== undefined) {
    registry.register(new ContractSpecAdapter(httpClient, options));
  }

  return registry;
}
