import net from "node:net";
import {
  isAbortError,
  sanitizeExternalText,
  stripFilesystemPaths,
} from "../core/sanitize.js";
import {
  DEFAULT_DOCS_HOSTS,
  HttpClientError,
  validateTargetUrl,
  type HardenedHttpClient,
} from "./http-client.js";
import type { AdapterFinding, AdapterQuery, ResearchAdapter } from "./types.js";

export const MAX_CUSTOM_DOCS_HOSTS = 20;
export const MAX_CONTRACT_BYTES = 1 * 1024 * 1024;
export const MAX_JSON_DEPTH = 32;
export const MAX_JSON_NODES = 10_000;

const MAX_SERVERS = 10;
const MAX_OPERATIONS = 100;
const MAX_WEBHOOKS = 50;
const MAX_SCHEMA_NAMES = 100;
const MAX_SECURITY_SCHEMES = 20;
const MAX_PROPERTIES = 100;
const MAX_REQUIRED_PROPERTIES = 100;
const MAX_DEF_NAMES = 100;
const MAX_LOCAL_REFS = 500;

const OPENAPI_VERSION_REGEX = /^3\.(0|1|2)\.\d+$/;
const STANDARD_HTTP_METHODS = [
  "get",
  "post",
  "put",
  "patch",
  "delete",
  "head",
  "options",
  "trace",
  "query",
] as const;

const STREAMING_MEDIA_TYPES = new Set([
  "text/event-stream",
  "application/jsonl",
  "application/json-seq",
]);

const RESERVED_LOCAL_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".lan",
  ".localdomain",
] as const;

const DANGEROUS_OBJECT_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const SPEC_SUPPORTED_ECOSYSTEMS = new Set([
  "spec",
  "openapi",
  "json-schema",
  "json_schema",
]);

const CONTRACT_ACCEPT_HEADER =
  "application/json, application/openapi+json;q=0.9, application/schema+json;q=0.9, application/vnd.oai.openapi+json;q=0.9";

export type ContractSpecErrorCode =
  | "INVALID_CUSTOM_HOST"
  | "TOO_MANY_CUSTOM_HOSTS"
  | "UNSUPPORTED_CONTRACT_FORMAT"
  | "CONTRACT_TOO_LARGE"
  | "CONTRACT_TOO_COMPLEX"
  | "INVALID_CONTRACT_SCHEMA"
  | "HOST_NOT_ALLOWED"
  | "INVALID_URL"
  | "SSRF_BLOCKED";

export class ContractSpecError extends Error {
  public readonly code: ContractSpecErrorCode;

  public constructor(
    code: ContractSpecErrorCode,
    message: string,
    options?: { readonly cause?: unknown },
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "ContractSpecError";
    this.code = code;
  }
}

export interface OpenApiOperationSummary {
  readonly method: string;
  readonly path: string;
  readonly operationId?: string | undefined;
}

export interface OpenApiSecuritySchemeSummary {
  readonly name: string;
  readonly type: string;
}

export interface ParsedOpenApiSpec {
  readonly kind: "openapi";
  readonly sourceUrl: string;
  readonly specVersion: string;
  readonly title: string;
  readonly version: string;
  readonly jsonSchemaDialect?: string | undefined;
  readonly self?: string | undefined;
  readonly servers: readonly string[];
  readonly operations: readonly OpenApiOperationSummary[];
  readonly webhooks: readonly string[];
  readonly streamingOperationsCount: number;
  readonly schemaNames: readonly string[];
  readonly securitySchemes: readonly OpenApiSecuritySchemeSummary[];
  readonly localRefsCount: number;
  readonly externalRefsIgnored: number;
  readonly truncated: boolean;
}

export interface JsonSchemaPropertySummary {
  readonly name: string;
  readonly type: string;
}

export interface ParsedJsonSchemaSpec {
  readonly kind: "json-schema";
  readonly sourceUrl: string;
  readonly schemaDialect: string;
  readonly title: string;
  readonly id?: string | undefined;
  readonly rootType: string;
  readonly requiredProperties: readonly string[];
  readonly properties: readonly JsonSchemaPropertySummary[];
  readonly defNames: readonly string[];
  readonly localRefsCount: number;
  readonly externalRefsIgnored: number;
  readonly truncated: boolean;
}

export type ParsedContractSpec = ParsedOpenApiSpec | ParsedJsonSchemaSpec;

export interface ContractSpecAdapterOptions {
  readonly extraAllowedHosts?: readonly string[] | undefined;
}

function compareUtf16(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sanitizeContractText(value: string, maxLength: number): string {
  return sanitizeExternalText(stripFilesystemPaths(value), maxLength);
}

function sanitizeUrlText(value: string, maxLength: number): string {
  return sanitizeExternalText(value, maxLength);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function safeOwnGet(obj: Record<string, unknown>, key: string): unknown {
  if (DANGEROUS_OBJECT_KEYS.has(key) || !Object.hasOwn(obj, key)) {
    return undefined;
  }
  return obj[key];
}

function safeOwnKeys(obj: Record<string, unknown>): string[] {
  return Object.keys(obj).filter((key) => !DANGEROUS_OBJECT_KEYS.has(key));
}

/**
 * Validates and canonicalizes user-configured custom HTTPS documentation hosts.
 * Rejects wildcards, schemes, paths, ports, credentials, IP literals, single-label hosts,
 * and reserved local/internal suffixes.
 */
export function normalizeCustomDocsHosts(hosts: readonly string[]): string[] {
  if (hosts.length > MAX_CUSTOM_DOCS_HOSTS) {
    throw new ContractSpecError(
      "TOO_MANY_CUSTOM_HOSTS",
      `At most ${MAX_CUSTOM_DOCS_HOSTS} custom documentation hosts are allowed, received ${hosts.length}.`,
    );
  }

  const normalizedSet = new Set<string>();

  for (const rawEntry of hosts) {
    if (typeof rawEntry !== "string") {
      throw new ContractSpecError("INVALID_CUSTOM_HOST", "Custom documentation host must be a string.");
    }

    if (/[\u0000-\u001F\u007F]/.test(rawEntry)) {
      throw new ContractSpecError(
        "INVALID_CUSTOM_HOST",
        "Custom documentation host must not contain control characters.",
      );
    }

    const trimmed = rawEntry.trim();
    if (trimmed === "") {
      throw new ContractSpecError(
        "INVALID_CUSTOM_HOST",
        "Custom documentation host must not be empty.",
      );
    }

    if (/\s/.test(trimmed)) {
      throw new ContractSpecError(
        "INVALID_CUSTOM_HOST",
        `Custom documentation host "${sanitizeContractText(trimmed, 80)}" must not contain whitespace.`,
      );
    }

    if (
      trimmed.includes("*") ||
      trimmed.includes("://") ||
      trimmed.includes("/") ||
      trimmed.includes("\\") ||
      trimmed.includes("?") ||
      trimmed.includes("#") ||
      trimmed.includes("@") ||
      trimmed.includes(":")
    ) {
      throw new ContractSpecError(
        "INVALID_CUSTOM_HOST",
        `Invalid custom documentation host "${sanitizeContractText(trimmed, 80)}": only bare HTTPS FQDNs are allowed.`,
      );
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(`https://${trimmed}`);
    } catch (err: unknown) {
      throw new ContractSpecError(
        "INVALID_CUSTOM_HOST",
        `Malformed custom documentation host "${sanitizeContractText(trimmed, 80)}".`,
        { cause: err },
      );
    }

    if (
      parsedUrl.port !== "" ||
      parsedUrl.username !== "" ||
      parsedUrl.password !== "" ||
      parsedUrl.pathname !== "/" ||
      parsedUrl.search !== "" ||
      parsedUrl.hash !== ""
    ) {
      throw new ContractSpecError(
        "INVALID_CUSTOM_HOST",
        `Invalid custom documentation host "${sanitizeContractText(trimmed, 80)}": ports, credentials, and paths are forbidden.`,
      );
    }

    const canonical = parsedUrl.hostname.toLowerCase().replace(/\.+$/, "");
    if (canonical === "" || canonical.includes("*")) {
      throw new ContractSpecError(
        "INVALID_CUSTOM_HOST",
        `Invalid custom documentation host "${sanitizeContractText(trimmed, 80)}".`,
      );
    }

    const bareHost = canonical.replace(/^\[|\]$/g, "");
    if (net.isIP(bareHost) !== 0) {
      throw new ContractSpecError(
        "SSRF_BLOCKED",
        `IP literal hosts are forbidden in customDocsHosts: "${bareHost}".`,
      );
    }

    const labels = canonical.split(".");
    if (labels.length < 2 || labels.some((label) => label.length === 0)) {
      throw new ContractSpecError(
        "INVALID_CUSTOM_HOST",
        `Custom documentation host "${canonical}" must be a multi-label FQDN.`,
      );
    }

    const lastLabel = labels[labels.length - 1] ?? "";
    if (/^\d+$/.test(lastLabel) || /^0x[0-9a-f]+$/i.test(lastLabel)) {
      throw new ContractSpecError(
        "SSRF_BLOCKED",
        `Numeric TLD or IP-like host "${canonical}" is forbidden.`,
      );
    }

    if (
      canonical === "localhost" ||
      RESERVED_LOCAL_SUFFIXES.some((suffix) => canonical.endsWith(suffix))
    ) {
      throw new ContractSpecError(
        "SSRF_BLOCKED",
        `Reserved local/internal host "${canonical}" is forbidden in customDocsHosts.`,
      );
    }

    normalizedSet.add(canonical);
  }

  return Array.from(normalizedSet).sort(compareUtf16);
}

interface RefScanSummary {
  readonly localRefsCount: number;
  readonly externalRefsIgnored: number;
}

function scanJsonGraphAndRefs(root: Record<string, unknown>): RefScanSummary {
  const stack: Array<{ readonly value: unknown; readonly depth: number }> = [
    { value: root, depth: 0 },
  ];
  const localRefs = new Set<string>();
  let nodeCount = 0;
  let externalRefsIgnored = 0;

  while (stack.length > 0) {
    const current = stack.pop();
    if (current === undefined) {
      break;
    }

    if (current.depth > MAX_JSON_DEPTH) {
      throw new ContractSpecError(
        "CONTRACT_TOO_COMPLEX",
        `Contract JSON exceeds maximum nesting depth of ${MAX_JSON_DEPTH}.`,
      );
    }

    nodeCount += 1;
    if (nodeCount > MAX_JSON_NODES) {
      throw new ContractSpecError(
        "CONTRACT_TOO_COMPLEX",
        `Contract JSON exceeds maximum node count of ${MAX_JSON_NODES}.`,
      );
    }

    if (Array.isArray(current.value)) {
      for (let i = current.value.length - 1; i >= 0; i -= 1) {
        stack.push({ value: current.value[i], depth: current.depth + 1 });
      }
      continue;
    }

    if (isPlainRecord(current.value)) {
      const keys = safeOwnKeys(current.value);
      for (let i = keys.length - 1; i >= 0; i -= 1) {
        const key = keys[i];
        if (key === undefined) {
          continue;
        }
        const child = safeOwnGet(current.value, key);
        if ((key === "$ref" || key === "$dynamicRef") && typeof child === "string") {
          const trimmedRef = child.trim();
          if (trimmedRef.startsWith("#")) {
            if (localRefs.size < MAX_LOCAL_REFS) {
              localRefs.add(trimmedRef);
            }
          } else if (trimmedRef.length > 0) {
            externalRefsIgnored += 1;
          }
        }
        stack.push({ value: child, depth: current.depth + 1 });
      }
    }
  }

  return {
    localRefsCount: localRefs.size,
    externalRefsIgnored,
  };
}

/**
 * Strips embedded username/password credentials from absolute URLs as well as
 * templated or protocol-relative URLs.
 */
export function stripUrlCredentials(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (trimmed === "") {
    return "";
  }
  try {
    const parsed = new URL(trimmed);
    parsed.username = "";
    parsed.password = "";
    return parsed.toString();
  } catch {
    return trimmed.replace(/(^|\/\/)[^/?#\s]+@/g, "$1");
  }
}

function sanitizeServerUrl(rawServerUrl: string): string {
  const stripped = stripUrlCredentials(rawServerUrl);
  if (stripped === "") {
    return "";
  }
  return sanitizeUrlText(stripped, 240);
}

function hasStreamingMedia(contentObj: unknown): boolean {
  if (!isPlainRecord(contentObj)) {
    return false;
  }
  for (const mediaKey of safeOwnKeys(contentObj)) {
    const normalizedMedia = mediaKey.split(";", 1)[0]?.trim().toLowerCase() ?? "";
    if (STREAMING_MEDIA_TYPES.has(normalizedMedia)) {
      return true;
    }
    const mediaSpec = safeOwnGet(contentObj, mediaKey);
    if (isPlainRecord(mediaSpec) && safeOwnGet(mediaSpec, "itemSchema") !== undefined) {
      return true;
    }
  }
  return false;
}

function isStreamingOperation(operationObj: Record<string, unknown>): boolean {
  const requestBody = safeOwnGet(operationObj, "requestBody");
  if (isPlainRecord(requestBody) && hasStreamingMedia(safeOwnGet(requestBody, "content"))) {
    return true;
  }

  const responses = safeOwnGet(operationObj, "responses");
  if (isPlainRecord(responses)) {
    for (const statusKey of safeOwnKeys(responses)) {
      const responseObj = safeOwnGet(responses, statusKey);
      if (isPlainRecord(responseObj) && hasStreamingMedia(safeOwnGet(responseObj, "content"))) {
        return true;
      }
    }
  }

  return false;
}

function extractOpenApiSpec(
  root: Record<string, unknown>,
  sourceUrl: string,
  refSummary: RefScanSummary,
): ParsedOpenApiSpec {
  const rawOpenapi = safeOwnGet(root, "openapi");
  const rawInfo = safeOwnGet(root, "info");
  if (typeof rawOpenapi !== "string" || !isPlainRecord(rawInfo)) {
    throw new ContractSpecError(
      "INVALID_CONTRACT_SCHEMA",
      "OpenAPI document must contain string 'openapi' and object 'info'.",
    );
  }

  let truncated = false;
  const specVersion = sanitizeContractText(rawOpenapi, 32);
  const rawTitle = safeOwnGet(rawInfo, "title");
  const title =
    typeof rawTitle === "string" && sanitizeContractText(rawTitle, 160).length > 0
      ? sanitizeContractText(rawTitle, 160)
      : "Untitled OpenAPI Spec";
  const rawVersion = safeOwnGet(rawInfo, "version");
  const version =
    typeof rawVersion === "string" && sanitizeContractText(rawVersion, 64).length > 0
      ? sanitizeContractText(rawVersion, 64)
      : "0.0.0";

  const rawDialect = safeOwnGet(root, "jsonSchemaDialect");
  const jsonSchemaDialect =
    typeof rawDialect === "string" && sanitizeUrlText(rawDialect, 200).length > 0
      ? sanitizeUrlText(rawDialect, 200)
      : undefined;

  const rawSelf = safeOwnGet(root, "$self");
  const sanitizedSelf =
    typeof rawSelf === "string" ? sanitizeUrlText(stripUrlCredentials(rawSelf), 200) : "";
  const self = sanitizedSelf.length > 0 ? sanitizedSelf : undefined;

  const servers: string[] = [];
  const rawServers = safeOwnGet(root, "servers");
  if (Array.isArray(rawServers)) {
    for (const serverEntry of rawServers) {
      if (servers.length >= MAX_SERVERS) {
        truncated = true;
        break;
      }
      if (isPlainRecord(serverEntry)) {
        const rawUrl = safeOwnGet(serverEntry, "url");
        if (typeof rawUrl === "string") {
          const safeUrl = sanitizeServerUrl(rawUrl);
          if (safeUrl.length > 0) {
            servers.push(safeUrl);
          }
        }
      }
    }
  }

  const operations: OpenApiOperationSummary[] = [];
  let streamingOperationsCount = 0;

  const recordOperation = (
    methodName: string,
    pathKey: string,
    opCandidate: unknown,
  ): void => {
    if (!isPlainRecord(opCandidate)) {
      return;
    }
    if (isStreamingOperation(opCandidate)) {
      streamingOperationsCount += 1;
    }
    if (operations.length >= MAX_OPERATIONS) {
      truncated = true;
      return;
    }
    const safeMethod = sanitizeContractText(methodName.toUpperCase(), 32);
    const safePath = sanitizeExternalText(pathKey, 200);
    if (safeMethod.length === 0 || safePath.length === 0) {
      return;
    }
    const rawOpId = safeOwnGet(opCandidate, "operationId");
    const safeOpId =
      typeof rawOpId === "string" ? sanitizeContractText(rawOpId, 120) : "";

    operations.push({
      method: safeMethod,
      path: safePath,
      ...(safeOpId.length > 0 ? { operationId: safeOpId } : {}),
    });
  };

  const rawPaths = safeOwnGet(root, "paths");
  if (isPlainRecord(rawPaths)) {
    for (const pathKey of safeOwnKeys(rawPaths)) {
      const pathItem = safeOwnGet(rawPaths, pathKey);
      if (!isPlainRecord(pathItem)) {
        continue;
      }
      for (const method of STANDARD_HTTP_METHODS) {
        const opObj = safeOwnGet(pathItem, method);
        if (opObj !== undefined) {
          recordOperation(method, pathKey, opObj);
        }
      }
      const additionalOps = safeOwnGet(pathItem, "additionalOperations");
      if (isPlainRecord(additionalOps)) {
        for (const customMethod of safeOwnKeys(additionalOps)) {
          recordOperation(customMethod, pathKey, safeOwnGet(additionalOps, customMethod));
        }
      }
    }
  }

  const webhooks: string[] = [];
  const rawWebhooks = safeOwnGet(root, "webhooks");
  if (isPlainRecord(rawWebhooks)) {
    for (const webhookName of safeOwnKeys(rawWebhooks)) {
      if (webhooks.length >= MAX_WEBHOOKS) {
        truncated = true;
        break;
      }
      const safeName = sanitizeContractText(webhookName, 120);
      if (safeName.length > 0) {
        webhooks.push(safeName);
      }
    }
  }

  const schemaNames: string[] = [];
  const securitySchemes: OpenApiSecuritySchemeSummary[] = [];
  const rawComponents = safeOwnGet(root, "components");
  if (isPlainRecord(rawComponents)) {
    const rawSchemas = safeOwnGet(rawComponents, "schemas");
    if (isPlainRecord(rawSchemas)) {
      for (const schemaName of safeOwnKeys(rawSchemas)) {
        if (schemaNames.length >= MAX_SCHEMA_NAMES) {
          truncated = true;
          break;
        }
        const safeName = sanitizeContractText(schemaName, 120);
        if (safeName.length > 0) {
          schemaNames.push(safeName);
        }
      }
    }

    const rawSecSchemes = safeOwnGet(rawComponents, "securitySchemes");
    if (isPlainRecord(rawSecSchemes)) {
      for (const schemeName of safeOwnKeys(rawSecSchemes)) {
        if (securitySchemes.length >= MAX_SECURITY_SCHEMES) {
          truncated = true;
          break;
        }
        const schemeObj = safeOwnGet(rawSecSchemes, schemeName);
        const rawType = isPlainRecord(schemeObj) ? safeOwnGet(schemeObj, "type") : undefined;
        const safeName = sanitizeContractText(schemeName, 120);
        const safeType =
          typeof rawType === "string" && sanitizeContractText(rawType, 48).length > 0
            ? sanitizeContractText(rawType, 48)
            : "unknown";
        if (safeName.length > 0) {
          securitySchemes.push({ name: safeName, type: safeType });
        }
      }
    }
  }

  return {
    kind: "openapi",
    sourceUrl: sanitizeUrlText(stripUrlCredentials(sourceUrl), 300),
    specVersion,
    title,
    version,
    ...(jsonSchemaDialect !== undefined ? { jsonSchemaDialect } : {}),
    ...(self !== undefined ? { self } : {}),
    servers,
    operations,
    webhooks,
    streamingOperationsCount,
    schemaNames,
    securitySchemes,
    localRefsCount: refSummary.localRefsCount,
    externalRefsIgnored: refSummary.externalRefsIgnored,
    truncated,
  };
}

function summarizePropertyType(propValue: unknown): string {
  if (!isPlainRecord(propValue)) {
    return typeof propValue === "boolean" ? "boolean-schema" : "any";
  }
  const rawType = safeOwnGet(propValue, "type");
  if (typeof rawType === "string") {
    const safeType = sanitizeContractText(rawType, 48);
    if (safeType.length > 0) {
      return safeType;
    }
  }
  if (Array.isArray(rawType)) {
    const parts = rawType
      .filter((item): item is string => typeof item === "string")
      .map((item) => sanitizeContractText(item, 24))
      .filter((item) => item.length > 0);
    if (parts.length > 0) {
      return sanitizeContractText(parts.join("|"), 64);
    }
  }
  if (typeof safeOwnGet(propValue, "$ref") === "string") {
    return "ref";
  }
  if (Array.isArray(safeOwnGet(propValue, "enum"))) {
    return "enum";
  }
  return "any";
}

function isJsonSchemaDocument(root: Record<string, unknown>): boolean {
  return (
    typeof safeOwnGet(root, "$schema") === "string" ||
    safeOwnGet(root, "type") !== undefined ||
    isPlainRecord(safeOwnGet(root, "properties")) ||
    isPlainRecord(safeOwnGet(root, "$defs")) ||
    isPlainRecord(safeOwnGet(root, "definitions")) ||
    Array.isArray(safeOwnGet(root, "oneOf")) ||
    Array.isArray(safeOwnGet(root, "anyOf")) ||
    Array.isArray(safeOwnGet(root, "allOf"))
  );
}

function extractJsonSchemaSpec(
  root: Record<string, unknown>,
  sourceUrl: string,
  refSummary: RefScanSummary,
): ParsedJsonSchemaSpec {
  let truncated = false;

  const rawSchema = safeOwnGet(root, "$schema");
  const schemaDialect =
    typeof rawSchema === "string" && sanitizeUrlText(rawSchema, 200).length > 0
      ? sanitizeUrlText(rawSchema, 200)
      : "unspecified";

  const rawTitle = safeOwnGet(root, "title");
  const title =
    typeof rawTitle === "string" && sanitizeContractText(rawTitle, 160).length > 0
      ? sanitizeContractText(rawTitle, 160)
      : "Untitled JSON Schema";

  const rawId = safeOwnGet(root, "$id") ?? safeOwnGet(root, "id");
  const sanitizedId =
    typeof rawId === "string" ? sanitizeUrlText(stripUrlCredentials(rawId), 240) : "";
  const id = sanitizedId.length > 0 ? sanitizedId : undefined;

  const rawType = safeOwnGet(root, "type");
  let rootType = "unspecified";
  if (typeof rawType === "string") {
    const safeType = sanitizeContractText(rawType, 48);
    if (safeType.length > 0) {
      rootType = safeType;
    }
  } else if (Array.isArray(rawType)) {
    const joined = rawType
      .filter((t): t is string => typeof t === "string")
      .map((t) => sanitizeContractText(t, 24))
      .filter((t) => t.length > 0)
      .join("|");
    if (joined.length > 0) {
      rootType = sanitizeContractText(joined, 64);
    }
  }

  const requiredProperties: string[] = [];
  const rawRequired = safeOwnGet(root, "required");
  if (Array.isArray(rawRequired)) {
    for (const item of rawRequired) {
      if (requiredProperties.length >= MAX_REQUIRED_PROPERTIES) {
        truncated = true;
        break;
      }
      if (typeof item === "string") {
        const safeName = sanitizeContractText(item, 120);
        if (safeName.length > 0) {
          requiredProperties.push(safeName);
        }
      }
    }
  }

  const properties: JsonSchemaPropertySummary[] = [];
  const rawProperties = safeOwnGet(root, "properties");
  if (isPlainRecord(rawProperties)) {
    for (const propName of safeOwnKeys(rawProperties)) {
      if (properties.length >= MAX_PROPERTIES) {
        truncated = true;
        break;
      }
      const safeName = sanitizeContractText(propName, 120);
      if (safeName.length > 0) {
        properties.push({
          name: safeName,
          type: summarizePropertyType(safeOwnGet(rawProperties, propName)),
        });
      }
    }
  }

  const defNames: string[] = [];
  const defsObj = safeOwnGet(root, "$defs");
  const definitionsObj = safeOwnGet(root, "definitions");
  const activeDefs = isPlainRecord(defsObj)
    ? defsObj
    : isPlainRecord(definitionsObj)
      ? definitionsObj
      : undefined;

  if (activeDefs !== undefined) {
    for (const defName of safeOwnKeys(activeDefs)) {
      if (defNames.length >= MAX_DEF_NAMES) {
        truncated = true;
        break;
      }
      const safeName = sanitizeContractText(defName, 120);
      if (safeName.length > 0) {
        defNames.push(safeName);
      }
    }
  }

  return {
    kind: "json-schema",
    sourceUrl: sanitizeUrlText(stripUrlCredentials(sourceUrl), 300),
    schemaDialect,
    title,
    ...(id !== undefined ? { id } : {}),
    rootType,
    requiredProperties,
    properties,
    defNames,
    localRefsCount: refSummary.localRefsCount,
    externalRefsIgnored: refSummary.externalRefsIgnored,
    truncated,
  };
}

function summarizeParsedContractValue(
  parsedValue: unknown,
  sourceUrl: string,
): ParsedContractSpec {
  if (!isPlainRecord(parsedValue)) {
    throw new ContractSpecError(
      "UNSUPPORTED_CONTRACT_FORMAT",
      "Only bounded JSON OpenAPI 3.x and JSON Schema documents are supported (YAML is rejected for parser safety).",
    );
  }

  const refSummary = scanJsonGraphAndRefs(parsedValue);
  const rawOpenapi = safeOwnGet(parsedValue, "openapi");

  if (typeof rawOpenapi === "string" && OPENAPI_VERSION_REGEX.test(rawOpenapi.trim())) {
    return extractOpenApiSpec(parsedValue, sourceUrl, refSummary);
  }

  if (isJsonSchemaDocument(parsedValue)) {
    return extractJsonSchemaSpec(parsedValue, sourceUrl, refSummary);
  }

  throw new ContractSpecError(
    "INVALID_CONTRACT_SCHEMA",
    "JSON document is neither an OpenAPI 3.x specification nor a JSON Schema document.",
  );
}

function assertBoundedJsonNesting(rawJson: string, maxDepth: number): void {
  let depth = 0;
  let inString = false;
  let escaped = false;
  const len = rawJson.length;

  for (let i = 0; i < len; i += 1) {
    const ch = rawJson.charCodeAt(i);
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === 92) {
        escaped = true;
      } else if (ch === 34) {
        inString = false;
      }
      continue;
    }

    if (ch === 34) {
      inString = true;
    } else if (ch === 123 || ch === 91) {
      depth += 1;
      if (depth > maxDepth) {
        throw new ContractSpecError(
          "CONTRACT_TOO_COMPLEX",
          `Contract JSON exceeds maximum nesting depth of ${maxDepth}.`,
        );
      }
    } else if (ch === 125 || ch === 93) {
      if (depth > 0) {
        depth -= 1;
      }
    }
  }
}

/**
 * Pure, bounded, prototype-pollution-safe JSON contract parser for OpenAPI 3.0/3.1/3.2
 * and JSON Schema (Draft-07 / 2019-09 / 2020-12). Rejects YAML and performs zero remote $ref fetches.
 */
export function parseContractSpec(rawJson: string, sourceUrl: string): ParsedContractSpec {
  if (Buffer.byteLength(rawJson, "utf8") > MAX_CONTRACT_BYTES) {
    throw new ContractSpecError(
      "CONTRACT_TOO_LARGE",
      `Contract payload exceeds maximum allowed size of ${MAX_CONTRACT_BYTES} bytes.`,
    );
  }

  const trimmed = rawJson.replace(/^\uFEFF/, "").trim();
  if (!trimmed.startsWith("{")) {
    throw new ContractSpecError(
      "UNSUPPORTED_CONTRACT_FORMAT",
      "Only bounded JSON OpenAPI 3.x and JSON Schema documents are supported (YAML is rejected for parser safety).",
    );
  }

  assertBoundedJsonNesting(trimmed, MAX_JSON_DEPTH);

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err: unknown) {
    if (err instanceof RangeError) {
      throw new ContractSpecError(
        "CONTRACT_TOO_COMPLEX",
        "Contract JSON exceeds maximum parser nesting depth.",
        { cause: err },
      );
    }
    throw new ContractSpecError(
      "UNSUPPORTED_CONTRACT_FORMAT",
      "Only bounded JSON OpenAPI 3.x and JSON Schema documents are supported (YAML is rejected for parser safety).",
      { cause: err },
    );
  }

  return summarizeParsedContractValue(parsed, sourceUrl);
}

function isSpecEcosystem(ecosystem: string): boolean {
  return SPEC_SUPPORTED_ECOSYSTEMS.has(ecosystem.trim().toLowerCase());
}

function toSpecFailure(err: unknown): AdapterFinding<ParsedContractSpec> {
  if (err instanceof ContractSpecError) {
    return {
      status: "failed",
      errorCode: err.code,
      message: sanitizeContractText(stripUrlCredentials(err.message), 512),
    };
  }
  if (err instanceof HttpClientError) {
    const errorCode =
      err.code === "INVALID_JSON" ? "UNSUPPORTED_CONTRACT_FORMAT" : err.code;
    return {
      status: "failed",
      errorCode,
      message: sanitizeContractText(stripUrlCredentials(err.message), 512),
    };
  }
  return {
    status: "failed",
    errorCode: "CONTRACT_FETCH_ERROR",
    message: sanitizeContractText(
      stripUrlCredentials(err instanceof Error ? err.message : String(err)),
      512,
    ),
  };
}

export class ContractSpecAdapter implements ResearchAdapter<ParsedContractSpec> {
  public readonly id = "contract-spec";
  public readonly supportedEcosystems: readonly string[] = [
    "spec",
    "openapi",
    "json-schema",
    "json_schema",
  ];

  private readonly httpClient: HardenedHttpClient;
  private readonly allowedHosts: ReadonlySet<string>;

  public constructor(
    httpClient: HardenedHttpClient,
    options?: ContractSpecAdapterOptions,
  ) {
    this.httpClient = httpClient;
    const extraHosts =
      options?.extraAllowedHosts !== undefined
        ? normalizeCustomDocsHosts(options.extraAllowedHosts)
        : [];
    this.allowedHosts = new Set([...DEFAULT_DOCS_HOSTS, ...extraHosts]);
  }

  public supports(query: AdapterQuery): boolean {
    return isSpecEcosystem(query.ecosystem);
  }

  public async fetch(
    query: AdapterQuery,
    signal?: AbortSignal,
  ): Promise<AdapterFinding<ParsedContractSpec>> {
    signal?.throwIfAborted();
    if (!this.supports(query)) {
      return {
        status: "not_applicable",
        reason: `Unsupported ecosystem "${query.ecosystem}" for contract-spec adapter`,
      };
    }

    const trimmedTarget = query.name.trim();
    if (trimmedTarget === "") {
      return {
        status: "not_applicable",
        reason: "Contract spec target URL must not be empty",
      };
    }

    let validatedUrl: URL;
    try {
      validatedUrl = validateTargetUrl(trimmedTarget, this.allowedHosts);
    } catch (err: unknown) {
      return toSpecFailure(err);
    }

    try {
      const rawJson = await this.httpClient.getJsonText(validatedUrl, {
        signal,
        headers: {
          accept: CONTRACT_ACCEPT_HEADER,
        },
        allowedHosts: this.allowedHosts,
        maxDecodedBytes: MAX_CONTRACT_BYTES,
      });
      const summarized = parseContractSpec(rawJson, validatedUrl.toString());

      return {
        status: "verified",
        fetchedAt: new Date().toISOString(),
        sourceUrl: validatedUrl.toString(),
        data: summarized,
      };
    } catch (err: unknown) {
      if (isAbortError(err, signal)) {
        throw err;
      }
      return toSpecFailure(err);
    }
  }
}
