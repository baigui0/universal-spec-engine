import dns from "node:dns";
import type http from "node:http";
import https from "node:https";
import net from "node:net";
import { Transform, Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import zlib from "node:zlib";
import type { z } from "zod";

export const DEFAULT_DOCS_HOSTS: readonly string[] = Object.freeze([
  "developers.cloudflare.com",
  "modelcontextprotocol.io",
  "llmstxt.org",
  "zod.dev",
  "vitest.dev",
  "docs.anthropic.com",
  "docs.fabricmc.net",
]);

export const DEFAULT_ALLOWED_HOSTS: readonly string[] = Object.freeze([
  "api.deps.dev",
  "endoflife.date",
  "api.osv.dev",
  "api.github.com",
  "api.modrinth.com",
  "huggingface.co",
  ...DEFAULT_DOCS_HOSTS,
]);

export const DEFAULT_TIMEOUT_MS = 10_000;
export const DEFAULT_MAX_ENCODED_BYTES = 1 * 1024 * 1024;
export const DEFAULT_MAX_DECODED_BYTES = 2 * 1024 * 1024;
export const DEFAULT_MAX_TEXT_DECODED_BYTES = 512 * 1024;
export const DEFAULT_MAX_CONCURRENT = 6;
export const DEFAULT_MAX_REDIRECTS = 2;
export const DEFAULT_MAX_RETRIES = 1;

export type HttpClientErrorCode =
  | "INVALID_URL"
  | "URL_BLOCKED"
  | "HOST_NOT_ALLOWED"
  | "SSRF_BLOCKED"
  | "REDIRECT_BLOCKED"
  | "TOO_MANY_REDIRECTS"
  | "UNSUPPORTED_ENCODING"
  | "ENCODED_SIZE_EXCEEDED"
  | "DECODED_SIZE_EXCEEDED"
  | "TIMEOUT"
  | "ABORTED"
  | "HTTP_ERROR"
  | "INVALID_CONTENT_TYPE"
  | "INVALID_JSON"
  | "SCHEMA_VALIDATION_ERROR"
  | "NETWORK_ERROR";

export interface HttpClientErrorDetails {
  readonly statusCode?: number | undefined;
  readonly url?: string | undefined;
  readonly cause?: unknown;
}

export class HttpClientError extends Error {
  public readonly code: HttpClientErrorCode;
  public readonly statusCode: number | undefined;
  public readonly url: string | undefined;

  public constructor(
    code: HttpClientErrorCode,
    message: string,
    details?: HttpClientErrorDetails,
  ) {
    super(message, details?.cause !== undefined ? { cause: details.cause } : undefined);
    this.name = "HttpClientError";
    this.code = code;
    this.statusCode = details?.statusCode;
    this.url = details?.url;
  }
}

export type DnsLookupAllFn = (
  hostname: string,
  options: dns.LookupAllOptions,
  callback: (err: NodeJS.ErrnoException | null, addresses: dns.LookupAddress[]) => void,
) => void;

export type HttpTransportFn = (
  options: https.RequestOptions,
  callback: (res: http.IncomingMessage) => void,
) => http.ClientRequest;

export interface HardenedHttpClientOptions {
  readonly allowedHosts?: readonly string[] | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxEncodedBytes?: number | undefined;
  readonly maxDecodedBytes?: number | undefined;
  readonly maxConcurrent?: number | undefined;
  readonly maxRedirects?: number | undefined;
  readonly maxRetries?: number | undefined;
  readonly transport?: HttpTransportFn | undefined;
  readonly dnsLookup?: DnsLookupAllFn | undefined;
}

export interface HttpRequestOptions {
  readonly headers?: Readonly<Record<string, string>> | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly timeoutMs?: number | undefined;
  readonly allowedHosts?: ReadonlySet<string> | undefined;
  readonly maxDecodedBytes?: number | undefined;
}

export interface HttpTextRequestOptions extends HttpRequestOptions {
  readonly maxDecodedBytes?: number | undefined;
}

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);
const RETRYABLE_STATUS_CODES = new Set([429, 503]);
const ALLOWED_ENCODINGS = new Set(["identity", "gzip", "deflate", "br", "zstd"]);
const SENSITIVE_REDIRECT_HEADERS = new Set([
  "authorization",
  "cookie",
  "proxy-authorization",
  "x-api-key",
]);
const BODY_REDIRECT_HEADERS = new Set([
  "content-length",
  "content-type",
  "content-encoding",
  "content-language",
  "content-location",
]);

function stripHeadersCaseInsensitive(
  headers: Record<string, string> | undefined,
  blocked: ReadonlySet<string>,
): Record<string, string> | undefined {
  if (headers === undefined) {
    return undefined;
  }
  const next: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (!blocked.has(key.toLowerCase())) {
      next[key] = value;
    }
  }
  return next;
}

export function createBlockedIpList(): net.BlockList {
  const blockList = new net.BlockList();

  // IPv4 non-public / reserved ranges
  blockList.addSubnet("0.0.0.0", 8, "ipv4");
  blockList.addSubnet("10.0.0.0", 8, "ipv4");
  blockList.addSubnet("100.64.0.0", 10, "ipv4"); // CGNAT
  blockList.addSubnet("127.0.0.0", 8, "ipv4"); // Loopback
  blockList.addSubnet("169.254.0.0", 16, "ipv4"); // Link-local / IMDS
  blockList.addSubnet("172.16.0.0", 12, "ipv4"); // RFC1918
  blockList.addSubnet("192.0.0.0", 24, "ipv4");
  blockList.addSubnet("192.168.0.0", 16, "ipv4"); // RFC1918
  blockList.addSubnet("198.18.0.0", 15, "ipv4"); // Benchmarking
  blockList.addSubnet("224.0.0.0", 4, "ipv4"); // Multicast
  blockList.addSubnet("240.0.0.0", 4, "ipv4"); // Reserved

  // IPv6 non-public / reserved / transition ranges
  // Note: ::ffff:0:0/96 is checked separately for IPv6 addresses in isIpBlocked()
  // because Node's net.BlockList treats IPv4 lookups as IPv4-mapped IPv6 internally.
  blockList.addSubnet("::", 96, "ipv6"); // IPv4-compatible IPv6 (deprecated)
  blockList.addSubnet("::", 128, "ipv6"); // Unspecified
  blockList.addSubnet("::1", 128, "ipv6"); // Loopback
  blockList.addSubnet("64:ff9b::", 96, "ipv6"); // NAT64 well-known prefix
  blockList.addSubnet("64:ff9b:1::", 48, "ipv6"); // NAT64 local-use
  blockList.addSubnet("100::", 64, "ipv6"); // Discard-only
  blockList.addSubnet("2001::", 32, "ipv6"); // Teredo
  blockList.addSubnet("2002::", 16, "ipv6"); // 6to4
  blockList.addSubnet("fc00::", 7, "ipv6"); // ULA
  blockList.addSubnet("fec0::", 10, "ipv6"); // IPv6 site-local (deprecated)
  blockList.addSubnet("fe80::", 10, "ipv6"); // Link-local
  blockList.addSubnet("ff00::", 8, "ipv6"); // Multicast

  return blockList;
}

function unwrapIpv4Mapped(address: string): string | undefined {
  const lower = address.toLowerCase();
  const dottedMatch = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(lower);
  if (dottedMatch?.[1] !== undefined && net.isIPv4(dottedMatch[1])) {
    return dottedMatch[1];
  }
  const hexMatch = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(lower);
  if (hexMatch?.[1] !== undefined && hexMatch[2] !== undefined) {
    const hi = Number.parseInt(hexMatch[1], 16);
    const lo = Number.parseInt(hexMatch[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return undefined;
}

const IPV4_MAPPED_BLOCK_LIST = (() => {
  const list = new net.BlockList();
  list.addSubnet("::ffff:0:0", 96, "ipv6");
  return list;
})();

export function isIpBlocked(address: string, blockList: net.BlockList): boolean {
  const zoneIndex = address.indexOf("%");
  const cleanAddress = zoneIndex >= 0 ? address.slice(0, zoneIndex) : address;
  const family = net.isIP(cleanAddress);

  if (family === 4) {
    return blockList.check(cleanAddress, "ipv4");
  }
  if (family === 6) {
    if (IPV4_MAPPED_BLOCK_LIST.check(cleanAddress, "ipv6") || blockList.check(cleanAddress, "ipv6")) {
      return true;
    }
    const unwrapped = unwrapIpv4Mapped(cleanAddress);
    if (unwrapped !== undefined) {
      return blockList.check(unwrapped, "ipv4");
    }
    return false;
  }
  return true;
}

export function createGuardedLookup(
  blockList: net.BlockList,
  dnsLookup: DnsLookupAllFn = dns.lookup,
): net.LookupFunction {
  return (hostname, options, callback) => {
    dnsLookup(hostname, { all: true }, (err, addresses) => {
      if (err !== null) {
        callback(err, "");
        return;
      }

      if (!Array.isArray(addresses) || addresses.length === 0) {
        callback(
          new HttpClientError("SSRF_BLOCKED", `DNS lookup returned no addresses for "${hostname}"`),
          "",
        );
        return;
      }

      for (const entry of addresses) {
        if (isIpBlocked(entry.address, blockList)) {
          callback(
            new HttpClientError(
              "SSRF_BLOCKED",
              `Blocked non-public IP address "${entry.address}" resolved for "${hostname}"`,
            ),
            "",
          );
          return;
        }
      }

      if (options.all === true) {
        callback(null, addresses);
        return;
      }

      const requestedFamily = options.family;
      const selected =
        requestedFamily === 4 || requestedFamily === 6
          ? addresses.find((entry) => entry.family === requestedFamily)
          : addresses[0];

      if (selected === undefined) {
        const notFoundError: NodeJS.ErrnoException = new Error(
          `No DNS address matching family ${String(requestedFamily)} for "${hostname}"`,
        );
        notFoundError.code = "ENOTFOUND";
        callback(notFoundError, "");
        return;
      }

      callback(null, selected.address, selected.family);
    });
  };
}

export function normalizeHostname(hostname: string): string {
  return hostname.trim().toLowerCase().replace(/\.+$/, "");
}

export function validateTargetUrl(
  rawUrl: string | URL,
  allowedHosts: ReadonlySet<string>,
): URL {
  if (allowedHosts.size === 0) {
    throw new HttpClientError("HOST_NOT_ALLOWED", "Hostname allowlist must not be empty");
  }

  let parsed: URL;
  try {
    parsed = rawUrl instanceof URL ? new URL(rawUrl.toString()) : new URL(rawUrl);
  } catch (err) {
    throw new HttpClientError("INVALID_URL", "Malformed target URL", {
      url: String(rawUrl),
      cause: err,
    });
  }

  if (parsed.protocol !== "https:") {
    throw new HttpClientError(
      "INVALID_URL",
      `Only https: protocol is allowed, received "${parsed.protocol}"`,
      { url: parsed.toString() },
    );
  }

  if (parsed.port !== "" && parsed.port !== "443") {
    throw new HttpClientError(
      "URL_BLOCKED",
      `Non-443 port "${parsed.port}" is not allowed`,
      { url: parsed.toString() },
    );
  }

  if (parsed.username !== "" || parsed.password !== "") {
    throw new HttpClientError("INVALID_URL", "Embedded credentials in URL are not allowed", {
      url: parsed.toString(),
    });
  }

  const normalizedHost = normalizeHostname(parsed.hostname);
  if (normalizedHost === "") {
    throw new HttpClientError("INVALID_URL", "Target URL hostname must not be empty", {
      url: parsed.toString(),
    });
  }

  const bareHost = normalizedHost.replace(/^\[|\]$/g, "");
  if (net.isIP(bareHost) !== 0) {
    throw new HttpClientError("SSRF_BLOCKED", `IP literal hosts are not allowed: "${bareHost}"`, {
      url: parsed.toString(),
    });
  }

  if (!allowedHosts.has(normalizedHost)) {
    throw new HttpClientError(
      "HOST_NOT_ALLOWED",
      `Hostname "${normalizedHost}" is not in the allowlist`,
      { url: parsed.toString() },
    );
  }

  return parsed;
}

function buildAllowedHostSet(hosts: readonly string[]): ReadonlySet<string> {
  if (hosts.length === 0) {
    throw new HttpClientError("HOST_NOT_ALLOWED", "Hostname allowlist must not be empty");
  }
  const set = new Set<string>();
  for (const host of hosts) {
    const normalized = normalizeHostname(host);
    if (normalized === "" || normalized.includes("*")) {
      throw new HttpClientError(
        "HOST_NOT_ALLOWED",
        `Invalid allowlist hostname "${host}": wildcards and empty hosts are forbidden`,
      );
    }
    const bare = normalized.replace(/^\[|\]$/g, "");
    if (net.isIP(bare) !== 0) {
      throw new HttpClientError(
        "SSRF_BLOCKED",
        `Invalid allowlist hostname "${host}": IP literals are forbidden`,
      );
    }
    set.add(normalized);
  }
  return set;
}

interface SemaphoreWaiter {
  readonly resolve: () => void;
  readonly reject: (err: unknown) => void;
  readonly cleanup: () => void;
}

class ConcurrencySemaphore {
  private readonly maxConcurrent: number;
  private active = 0;
  private readonly queue: SemaphoreWaiter[] = [];

  public constructor(maxConcurrent: number) {
    if (!Number.isInteger(maxConcurrent) || maxConcurrent < 1) {
      throw new RangeError(`maxConcurrent must be a positive integer, got ${String(maxConcurrent)}`);
    }
    this.maxConcurrent = maxConcurrent;
  }

  public acquire(signal: AbortSignal, isTimedOut: () => boolean): Promise<void> {
    if (signal.aborted) {
      return Promise.reject(
        new HttpClientError(
          isTimedOut() ? "TIMEOUT" : "ABORTED",
          isTimedOut() ? "Request timed out while waiting for concurrency slot" : "Request aborted",
        ),
      );
    }

    if (this.active < this.maxConcurrent) {
      this.active += 1;
      return Promise.resolve();
    }

    return new Promise<void>((resolve, reject) => {
      const onAbort = (): void => {
        const idx = this.queue.indexOf(waiter);
        if (idx >= 0) {
          this.queue.splice(idx, 1);
        }
        cleanup();
        reject(
          new HttpClientError(
            isTimedOut() ? "TIMEOUT" : "ABORTED",
            isTimedOut() ? "Request timed out while waiting for concurrency slot" : "Request aborted",
          ),
        );
      };

      const cleanup = (): void => {
        signal.removeEventListener("abort", onAbort);
      };

      const waiter: SemaphoreWaiter = { resolve, reject, cleanup };
      signal.addEventListener("abort", onAbort, { once: true });
      this.queue.push(waiter);
    });
  }

  public release(): void {
    this.active = Math.max(0, this.active - 1);
    const next = this.queue.shift();
    if (next !== undefined) {
      next.cleanup();
      this.active += 1;
      next.resolve();
    }
  }
}

function createByteCapTransform(
  maxBytes: number,
  errorCode: "ENCODED_SIZE_EXCEEDED" | "DECODED_SIZE_EXCEEDED",
  url: string,
  onLimitExceeded: () => void,
): Transform {
  let totalBytes = 0;
  return new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      totalBytes += chunk.byteLength;
      if (totalBytes > maxBytes) {
        onLimitExceeded();
        callback(
          new HttpClientError(
            errorCode,
            `Response exceeded maximum ${errorCode === "ENCODED_SIZE_EXCEEDED" ? "encoded" : "decoded"} size of ${maxBytes} bytes`,
            { url },
          ),
        );
        return;
      }
      callback(null, chunk);
    },
  });
}

function createDecompressor(encoding: string, url: string): Transform | undefined {
  switch (encoding) {
    case "identity":
      return undefined;
    case "gzip":
      return zlib.createGunzip();
    case "deflate":
      return zlib.createInflate();
    case "br":
      return zlib.createBrotliDecompress();
    case "zstd":
      return zlib.createZstdDecompress();
    default:
      throw new HttpClientError("UNSUPPORTED_ENCODING", `Unsupported Content-Encoding: "${encoding}"`, {
        url,
      });
  }
}

function parseContentEncoding(
  headerValue: string | string[] | undefined,
  url: string,
): string {
  if (headerValue === undefined) {
    return "identity";
  }
  if (Array.isArray(headerValue)) {
    if (headerValue.length === 0) {
      return "identity";
    }
    if (headerValue.length > 1) {
      throw new HttpClientError(
        "UNSUPPORTED_ENCODING",
        `Multiple Content-Encoding headers are not allowed: "${headerValue.join(", ")}"`,
        { url },
      );
    }
    return parseContentEncoding(headerValue[0], url);
  }

  const normalized = headerValue.trim().toLowerCase();
  if (normalized === "") {
    return "identity";
  }
  if (normalized.includes(",")) {
    throw new HttpClientError(
      "UNSUPPORTED_ENCODING",
      `Chained Content-Encoding is not allowed: "${headerValue}"`,
      { url },
    );
  }
  if (!ALLOWED_ENCODINGS.has(normalized)) {
    throw new HttpClientError(
      "UNSUPPORTED_ENCODING",
      `Unsupported Content-Encoding: "${headerValue}"`,
      { url },
    );
  }
  return normalized;
}

const ALLOWED_UTF8_CHARSETS = new Set(["utf-8", "utf8", "us-ascii"]);

function assertAllowedUtf8Charset(
  rawContentType: string,
  url: string,
  statusCode: number,
): void {
  const parts = rawContentType.split(";");
  for (let i = 1; i < parts.length; i += 1) {
    const param = parts[i]?.trim();
    if (param === undefined || param === "") {
      continue;
    }
    const eqIdx = param.indexOf("=");
    if (eqIdx === -1) {
      continue;
    }
    const key = param.slice(0, eqIdx).trim().toLowerCase();
    if (key !== "charset") {
      continue;
    }
    let val = param.slice(eqIdx + 1).trim();
    if (val.length >= 2 && val.startsWith('"') && val.endsWith('"')) {
      val = val.slice(1, -1).trim();
    }
    const normalizedCharset = val.toLowerCase();
    if (!ALLOWED_UTF8_CHARSETS.has(normalizedCharset)) {
      throw new HttpClientError(
        "INVALID_CONTENT_TYPE",
        `Unsupported charset "${val}" in Content-Type "${rawContentType}"; expected utf-8 or us-ascii`,
        { url, statusCode },
      );
    }
  }
}

function assertJsonContentType(
  headerValue: string | string[] | undefined,
  url: string,
  statusCode: number,
): void {
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (raw === undefined) {
    throw new HttpClientError("INVALID_CONTENT_TYPE", "Missing Content-Type header", {
      url,
      statusCode,
    });
  }
  const mediaType = raw.split(";", 1)[0]?.trim().toLowerCase() ?? "";
  if (mediaType !== "application/json" && !mediaType.endsWith("+json")) {
    throw new HttpClientError(
      "INVALID_CONTENT_TYPE",
      `Expected JSON Content-Type, received "${raw}"`,
      { url, statusCode },
    );
  }
  assertAllowedUtf8Charset(raw, url, statusCode);
}

const ALLOWED_TEXT_MEDIA_TYPES = new Set([
  "text/plain",
  "text/markdown",
  "text/x-markdown",
]);

function assertTextContentType(
  headerValue: string | string[] | undefined,
  url: string,
  statusCode: number,
): void {
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (raw === undefined) {
    throw new HttpClientError("INVALID_CONTENT_TYPE", "Missing Content-Type header", {
      url,
      statusCode,
    });
  }
  const parts = raw.split(";");
  const mediaType = parts[0]?.trim().toLowerCase() ?? "";
  if (!ALLOWED_TEXT_MEDIA_TYPES.has(mediaType)) {
    throw new HttpClientError(
      "INVALID_CONTENT_TYPE",
      `Expected text/plain or text/markdown Content-Type, received "${raw}"`,
      { url, statusCode },
    );
  }
  assertAllowedUtf8Charset(raw, url, statusCode);
}

function assertNotHtmlBody(body: string, url: string, statusCode: number): void {
  let pos = body.startsWith("\uFEFF") ? 1 : 0;
  const len = body.length;

  const skipWhitespace = (): void => {
    while (pos < len) {
      const ch = body.charCodeAt(pos);
      if (ch === 32 || ch === 9 || ch === 10 || ch === 13 || ch === 12) {
        pos += 1;
      } else {
        break;
      }
    }
  };

  skipWhitespace();

  if (body.slice(pos, pos + 5).toLowerCase() === "<?xml") {
    const endProlog = body.indexOf("?>", pos + 5);
    if (endProlog === -1) {
      return;
    }
    pos = endProlog + 2;
    skipWhitespace();
  }

  while (body.startsWith("<!--", pos)) {
    const endComment = body.indexOf("-->", pos + 4);
    if (endComment === -1) {
      return;
    }
    pos = endComment + 3;
    skipWhitespace();
  }

  const remainingStart = body.slice(pos, pos + 16).toLowerCase();
  if (remainingStart.startsWith("<!doctype html") || remainingStart.startsWith("<html")) {
    throw new HttpClientError(
      "INVALID_CONTENT_TYPE",
      "Response body appears to be HTML disguised as plain text",
      { url, statusCode },
    );
  }
}

function sleepWithSignal(ms: number, signal: AbortSignal, isTimedOut: () => boolean): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  if (signal.aborted) {
    return Promise.reject(
      new HttpClientError(
        isTimedOut() ? "TIMEOUT" : "ABORTED",
        isTimedOut() ? "Request timed out" : "Request aborted",
      ),
    );
  }
  return new Promise<void>((resolve, reject) => {
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(
        new HttpClientError(
          isTimedOut() ? "TIMEOUT" : "ABORTED",
          isTimedOut() ? "Request timed out" : "Request aborted",
        ),
      );
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

function isPositiveInteger(value: number): boolean {
  return Number.isInteger(value) && value > 0;
}

export class HardenedHttpClient {
  private readonly optionsSnapshot: HardenedHttpClientOptions;
  private readonly allowedHosts: ReadonlySet<string>;
  private readonly timeoutMs: number;
  private readonly maxEncodedBytes: number;
  private readonly maxDecodedBytes: number;
  private readonly maxRedirects: number;
  private readonly maxRetries: number;
  private readonly transport: HttpTransportFn;
  private readonly guardedLookup: net.LookupFunction;
  private readonly semaphore: ConcurrencySemaphore;

  public constructor(options: HardenedHttpClientOptions = {}) {
    this.optionsSnapshot = { ...options };
    this.allowedHosts = buildAllowedHostSet(options.allowedHosts ?? DEFAULT_ALLOWED_HOSTS);
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxEncodedBytes = options.maxEncodedBytes ?? DEFAULT_MAX_ENCODED_BYTES;
    this.maxDecodedBytes = options.maxDecodedBytes ?? DEFAULT_MAX_DECODED_BYTES;
    this.maxRedirects = options.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
    this.maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;

    if (!isPositiveInteger(this.timeoutMs)) {
      throw new RangeError(`timeoutMs must be a positive integer, got ${String(this.timeoutMs)}`);
    }
    if (!isPositiveInteger(this.maxEncodedBytes)) {
      throw new RangeError(
        `maxEncodedBytes must be a positive integer, got ${String(this.maxEncodedBytes)}`,
      );
    }
    if (!isPositiveInteger(this.maxDecodedBytes)) {
      throw new RangeError(
        `maxDecodedBytes must be a positive integer, got ${String(this.maxDecodedBytes)}`,
      );
    }
    if (!Number.isInteger(this.maxRedirects) || this.maxRedirects < 0) {
      throw new RangeError(
        `maxRedirects must be a non-negative integer, got ${String(this.maxRedirects)}`,
      );
    }
    if (!Number.isInteger(this.maxRetries) || this.maxRetries < 0) {
      throw new RangeError(
        `maxRetries must be a non-negative integer, got ${String(this.maxRetries)}`,
      );
    }

    this.transport = options.transport ?? https.request;
    const blockList = createBlockedIpList();
    this.guardedLookup = createGuardedLookup(blockList, options.dnsLookup ?? dns.lookup);
    this.semaphore = new ConcurrencySemaphore(options.maxConcurrent ?? DEFAULT_MAX_CONCURRENT);
  }

  public withExtraAllowedHosts(extraHosts: readonly string[]): HardenedHttpClient {
    const merged = new Set(this.allowedHosts);
    for (const host of extraHosts) {
      const normalized = normalizeHostname(host);
      if (normalized !== "") {
        merged.add(normalized);
      }
    }
    return new HardenedHttpClient({
      ...this.optionsSnapshot,
      allowedHosts: Array.from(merged),
    });
  }

  private resolveEffectiveMaxDecodedBytes(
    requestedCap: number | undefined,
    defaultCap: number,
  ): number {
    if (requestedCap !== undefined && !isPositiveInteger(requestedCap)) {
      throw new RangeError(
        `maxDecodedBytes must be a positive integer, got ${String(requestedCap)}`,
      );
    }
    return Math.min(this.maxDecodedBytes, defaultCap, requestedCap ?? defaultCap);
  }

  private resolveEffectiveAllowedHosts(
    requestedAllowedHosts: ReadonlySet<string> | undefined,
  ): ReadonlySet<string> {
    if (requestedAllowedHosts === undefined) {
      return this.allowedHosts;
    }
    const intersection = new Set<string>();
    for (const host of requestedAllowedHosts) {
      const normalized = normalizeHostname(host);
      if (normalized !== "" && this.allowedHosts.has(normalized)) {
        intersection.add(normalized);
      }
    }
    return intersection;
  }

  public async getJson<T>(
    url: string | URL,
    schema: z.ZodType<T>,
    options?: HttpRequestOptions,
  ): Promise<T> {
    return this.requestJson("GET", url, undefined, schema, options);
  }

  public async getJsonText(
    url: string | URL,
    options?: HttpRequestOptions,
  ): Promise<string> {
    const effectiveMaxDecodedBytes = this.resolveEffectiveMaxDecodedBytes(
      options?.maxDecodedBytes,
      this.maxDecodedBytes,
    );
    const result = await this.executeRequest(
      "GET",
      url,
      undefined,
      options,
      "application/json",
      effectiveMaxDecodedBytes,
      assertJsonContentType,
    );
    return result.body;
  }

  public async getText(
    url: string | URL,
    options?: HttpTextRequestOptions,
  ): Promise<string> {
    const effectiveMaxDecodedBytes = this.resolveEffectiveMaxDecodedBytes(
      options?.maxDecodedBytes,
      DEFAULT_MAX_TEXT_DECODED_BYTES,
    );

    const result = await this.executeRequest(
      "GET",
      url,
      undefined,
      options,
      "text/markdown, text/plain;q=0.9",
      effectiveMaxDecodedBytes,
      assertTextContentType,
    );
    assertNotHtmlBody(result.body, result.finalUrl, result.statusCode);
    return result.body;
  }

  public async postJson<T>(
    url: string | URL,
    body: unknown,
    schema: z.ZodType<T>,
    options?: HttpRequestOptions,
  ): Promise<T> {
    const serializedBody = JSON.stringify(body);
    return this.requestJson("POST", url, serializedBody, schema, options);
  }

  private async requestJson<T>(
    method: "GET" | "POST",
    rawUrl: string | URL,
    serializedBody: string | undefined,
    schema: z.ZodType<T>,
    options?: HttpRequestOptions,
  ): Promise<T> {
    const effectiveMaxDecodedBytes = this.resolveEffectiveMaxDecodedBytes(
      options?.maxDecodedBytes,
      this.maxDecodedBytes,
    );
    const result = await this.executeRequest(
      method,
      rawUrl,
      serializedBody,
      options,
      "application/json",
      effectiveMaxDecodedBytes,
      assertJsonContentType,
    );

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(result.body);
    } catch (err) {
      throw new HttpClientError("INVALID_JSON", "Response body is not valid JSON", {
        url: result.finalUrl,
        cause: err,
      });
    }

    const validation = schema.safeParse(parsedJson);
    if (!validation.success) {
      throw new HttpClientError(
        "SCHEMA_VALIDATION_ERROR",
        `Response JSON failed schema validation: ${validation.error.message}`,
        { url: result.finalUrl, cause: validation.error },
      );
    }

    return validation.data;
  }

  private async executeRequest(
    method: "GET" | "POST",
    rawUrl: string | URL,
    serializedBody: string | undefined,
    options: HttpRequestOptions | undefined,
    defaultAccept: string,
    maxDecodedBytes: number,
    validateContentType: (
      headerValue: string | string[] | undefined,
      url: string,
      statusCode: number,
    ) => void,
  ): Promise<{ readonly body: string; readonly finalUrl: string; readonly statusCode: number }> {
    const effectiveAllowedHosts = this.resolveEffectiveAllowedHosts(options?.allowedHosts);
    const initialUrl = validateTargetUrl(rawUrl, effectiveAllowedHosts);
    const effectiveTimeoutMs = options?.timeoutMs ?? this.timeoutMs;
    if (!isPositiveInteger(effectiveTimeoutMs)) {
      throw new RangeError(`timeoutMs must be a positive integer, got ${String(effectiveTimeoutMs)}`);
    }

    const deadlineAt = Date.now() + effectiveTimeoutMs;
    const timeoutController = new AbortController();
    let timedOut = false;

    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      timeoutController.abort(new HttpClientError("TIMEOUT", `Request timed out after ${effectiveTimeoutMs}ms`));
    }, effectiveTimeoutMs);

    const combinedSignal =
      options?.signal !== undefined
        ? AbortSignal.any([options.signal, timeoutController.signal])
        : timeoutController.signal;

    const isTimedOut = (): boolean => timedOut;

    try {
      await this.semaphore.acquire(combinedSignal, isTimedOut);
      try {
        return await this.executeWithRedirectsAndRetries(
          method,
          initialUrl,
          serializedBody,
          options?.headers,
          effectiveAllowedHosts,
          defaultAccept,
          maxDecodedBytes,
          validateContentType,
          combinedSignal,
          isTimedOut,
          deadlineAt,
        );
      } finally {
        this.semaphore.release();
      }
    } finally {
      clearTimeout(timeoutTimer);
    }
  }

  private async executeWithRedirectsAndRetries(
    initialMethod: "GET" | "POST",
    initialUrl: URL,
    initialBody: string | undefined,
    callerHeaders: Readonly<Record<string, string>> | undefined,
    effectiveAllowedHosts: ReadonlySet<string>,
    defaultAccept: string,
    maxDecodedBytes: number,
    validateContentType: (
      headerValue: string | string[] | undefined,
      url: string,
      statusCode: number,
    ) => void,
    signal: AbortSignal,
    isTimedOut: () => boolean,
    deadlineAt: number,
  ): Promise<{ readonly body: string; readonly finalUrl: string; readonly statusCode: number }> {
    let currentMethod = initialMethod;
    let currentUrl = initialUrl;
    let currentBody = initialBody;
    let currentHeaders: Record<string, string> | undefined =
      callerHeaders !== undefined ? { ...callerHeaders } : undefined;
    let redirectCount = 0;
    let retryCount = 0;

    while (true) {
      if (signal.aborted) {
        throw new HttpClientError(
          isTimedOut() ? "TIMEOUT" : "ABORTED",
          isTimedOut() ? "Request timed out" : "Request aborted",
          { url: currentUrl.toString() },
        );
      }

      const response = await this.dispatchSingleRequest(
        currentMethod,
        currentUrl,
        currentBody,
        currentHeaders,
        defaultAccept,
        signal,
        isTimedOut,
      );

      const statusCode = response.statusCode ?? 0;

      if (REDIRECT_STATUS_CODES.has(statusCode)) {
        response.destroy();
        if (redirectCount >= this.maxRedirects) {
          throw new HttpClientError(
            "TOO_MANY_REDIRECTS",
            `Exceeded maximum redirects (${this.maxRedirects})`,
            { statusCode, url: currentUrl.toString() },
          );
        }

        const locationHeader = response.headers.location;
        if (typeof locationHeader !== "string" || locationHeader.trim() === "") {
          throw new HttpClientError("REDIRECT_BLOCKED", "Redirect response missing Location header", {
            statusCode,
            url: currentUrl.toString(),
          });
        }

        let resolvedUrl: URL;
        try {
          const candidate = new URL(locationHeader, currentUrl);
          resolvedUrl = validateTargetUrl(candidate, effectiveAllowedHosts);
        } catch (err) {
          if (err instanceof HttpClientError) {
            throw new HttpClientError("REDIRECT_BLOCKED", err.message, {
              statusCode,
              url: locationHeader,
              cause: err,
            });
          }
          throw new HttpClientError("REDIRECT_BLOCKED", `Invalid redirect location "${locationHeader}"`, {
            statusCode,
            url: locationHeader,
            cause: err,
          });
        }

        if (resolvedUrl.origin !== currentUrl.origin) {
          currentHeaders = stripHeadersCaseInsensitive(
            currentHeaders,
            SENSITIVE_REDIRECT_HEADERS,
          );
        }
        if (statusCode === 301 || statusCode === 302 || statusCode === 303) {
          currentMethod = "GET";
          currentBody = undefined;
          currentHeaders = stripHeadersCaseInsensitive(currentHeaders, BODY_REDIRECT_HEADERS);
        }
        currentUrl = resolvedUrl;
        redirectCount += 1;
        continue;
      }

      if (RETRYABLE_STATUS_CODES.has(statusCode) && retryCount < this.maxRetries) {
        response.destroy();
        const remainingMs = deadlineAt - Date.now();
        const backoffMs = Math.min(250 * (retryCount + 1), Math.max(0, remainingMs - 50));
        if (remainingMs <= 50 || backoffMs <= 0) {
          throw new HttpClientError("HTTP_ERROR", `HTTP ${statusCode} (no time left for retry)`, {
            statusCode,
            url: currentUrl.toString(),
          });
        }
        retryCount += 1;
        await sleepWithSignal(backoffMs, signal, isTimedOut);
        continue;
      }

      if (statusCode < 200 || statusCode >= 300) {
        response.destroy();
        throw new HttpClientError("HTTP_ERROR", `HTTP request failed with status ${statusCode}`, {
          statusCode,
          url: currentUrl.toString(),
        });
      }

      validateContentType(response.headers["content-type"], currentUrl.toString(), statusCode);
      const body = await this.readDoubleCappedBody(
        response,
        currentUrl.toString(),
        maxDecodedBytes,
        signal,
        isTimedOut,
      );
      return { body, finalUrl: currentUrl.toString(), statusCode };
    }
  }

  private dispatchSingleRequest(
    method: "GET" | "POST",
    targetUrl: URL,
    serializedBody: string | undefined,
    callerHeaders: Readonly<Record<string, string>> | undefined,
    defaultAccept: string,
    signal: AbortSignal,
    isTimedOut: () => boolean,
  ): Promise<http.IncomingMessage> {
    const normalizedHost = normalizeHostname(targetUrl.hostname);
    const headers: Record<string, string> = {};

    if (callerHeaders !== undefined) {
      for (const [key, value] of Object.entries(callerHeaders)) {
        headers[key.toLowerCase()] = value;
      }
    }

    headers["accept-encoding"] = "gzip, br, deflate";
    if (headers["accept"] === undefined) {
      headers["accept"] = defaultAccept;
    }
    if (method === "POST" && serializedBody !== undefined) {
      headers["content-type"] = "application/json";
      headers["content-length"] = String(Buffer.byteLength(serializedBody, "utf8"));
    }

    const requestOptions: https.RequestOptions = {
      protocol: "https:",
      hostname: normalizedHost,
      port: targetUrl.port !== "" ? Number(targetUrl.port) : 443,
      path: `${targetUrl.pathname}${targetUrl.search}`,
      method,
      headers,
      agent: false,
      lookup: this.guardedLookup,
      signal,
    };

    return new Promise<http.IncomingMessage>((resolve, reject) => {
      let settled = false;
      const req = this.transport(requestOptions, (res) => {
        if (settled) {
          res.destroy();
          return;
        }
        settled = true;
        resolve(res);
      });

      req.on("error", (err) => {
        if (settled) {
          return;
        }
        settled = true;
        if (err instanceof HttpClientError) {
          reject(err);
          return;
        }
        if (signal.aborted) {
          reject(
            new HttpClientError(
              isTimedOut() ? "TIMEOUT" : "ABORTED",
              isTimedOut() ? "Request timed out" : "Request aborted",
              { url: targetUrl.toString(), cause: err },
            ),
          );
          return;
        }
        reject(
          new HttpClientError("NETWORK_ERROR", err.message, {
            url: targetUrl.toString(),
            cause: err,
          }),
        );
      });

      if (method === "POST" && serializedBody !== undefined) {
        req.write(serializedBody, "utf8");
      }
      req.end();
    });
  }

  private async readDoubleCappedBody(
    response: http.IncomingMessage,
    url: string,
    maxDecodedBytes: number,
    signal: AbortSignal,
    isTimedOut: () => boolean,
  ): Promise<string> {
    const encoding = parseContentEncoding(response.headers["content-encoding"], url);
    const decompressor = createDecompressor(encoding, url);

    const abortSource = (): void => {
      response.destroy();
    };

    const encodedCap = createByteCapTransform(
      this.maxEncodedBytes,
      "ENCODED_SIZE_EXCEEDED",
      url,
      abortSource,
    );
    const decodedCap = createByteCapTransform(
      maxDecodedBytes,
      "DECODED_SIZE_EXCEEDED",
      url,
      abortSource,
    );

    const chunks: Buffer[] = [];
    const collector = new Writable({
      write(chunk: Buffer, _encoding, callback) {
        chunks.push(chunk);
        callback();
      },
    });

    try {
      if (decompressor !== undefined) {
        await pipeline(response, encodedCap, decompressor, decodedCap, collector, { signal });
      } else {
        await pipeline(response, encodedCap, decodedCap, collector, { signal });
      }
      return Buffer.concat(chunks).toString("utf8");
    } catch (err) {
      response.destroy();
      if (err instanceof HttpClientError) {
        throw err;
      }
      if (signal.aborted) {
        throw new HttpClientError(
          isTimedOut() ? "TIMEOUT" : "ABORTED",
          isTimedOut() ? "Request timed out while reading response body" : "Request aborted",
          { url, cause: err },
        );
      }
      throw new HttpClientError(
        "NETWORK_ERROR",
        err instanceof Error ? err.message : "Stream pipeline failed",
        { url, cause: err },
      );
    }
  }
}
