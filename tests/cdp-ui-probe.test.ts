import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import type { Duplex } from "node:stream";
import { afterEach, describe, expect, it } from "vitest";
import {
  discoverExistingBrowser,
  type BrowserDiscoveryFsHooks
} from "../src/core/browser-discovery.js";
import {
  assertLoopbackUrl,
  CdpProbeError,
  runCdpUiProbe
} from "../src/core/cdp-ui-probe.js";

const tempDirsToCleanup: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirsToCleanup.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirsToCleanup.length > 0) {
    const dir = tempDirsToCleanup.pop();
    if (dir !== undefined) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

interface MockCdpRequest {
  readonly id: number;
  readonly method: string;
  readonly params: Record<string, unknown>;
  readonly sessionId?: string | undefined;
}

interface MockCdpServer {
  readonly baseUrl: string;
  readonly wsPageUrl: string;
  readonly recordedMethods: string[];
  readonly recordedRequests: MockCdpRequest[];
  emitEvent(method: string, params?: Record<string, unknown>, sessionId?: string): void;
  close(): Promise<void>;
}

function encodeWsTextFrame(text: string): Buffer {
  const payload = Buffer.from(text, "utf8");
  const len = payload.length;
  if (len < 126) {
    return Buffer.concat([Buffer.from([0x81, len]), payload]);
  }
  if (len < 65536) {
    const header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
    return Buffer.concat([header, payload]);
  }
  const header = Buffer.alloc(10);
  header[0] = 0x81;
  header[1] = 127;
  header.writeBigUInt64BE(BigInt(len), 2);
  return Buffer.concat([header, payload]);
}

function decodeWsFrames(
  buffer: Buffer
): { readonly frames: Array<{ opcode: number; payload: Buffer }>; readonly remainder: Buffer } {
  const frames: Array<{ opcode: number; payload: Buffer }> = [];
  let offset = 0;

  while (offset + 2 <= buffer.length) {
    const firstByte = buffer[offset] ?? 0;
    const secondByte = buffer[offset + 1] ?? 0;
    const opcode = firstByte & 0x0f;
    const masked = (secondByte & 0x80) !== 0;
    let payloadLength = secondByte & 0x7f;
    let cursor = offset + 2;

    if (payloadLength === 126) {
      if (cursor + 2 > buffer.length) {
        break;
      }
      payloadLength = buffer.readUInt16BE(cursor);
      cursor += 2;
    } else if (payloadLength === 127) {
      if (cursor + 8 > buffer.length) {
        break;
      }
      const bigLen = buffer.readBigUInt64BE(cursor);
      payloadLength = Number(bigLen);
      cursor += 8;
    }

    const maskLen = masked ? 4 : 0;
    if (cursor + maskLen + payloadLength > buffer.length) {
      break;
    }

    let payload: Buffer;
    if (masked) {
      const maskKey = buffer.subarray(cursor, cursor + 4);
      cursor += 4;
      const raw = Buffer.from(buffer.subarray(cursor, cursor + payloadLength));
      for (let i = 0; i < raw.length; i += 1) {
        raw[i] = (raw[i] ?? 0) ^ (maskKey[i % 4] ?? 0);
      }
      payload = raw;
    } else {
      payload = Buffer.from(buffer.subarray(cursor, cursor + payloadLength));
    }

    cursor += payloadLength;
    frames.push({ opcode, payload });
    offset = cursor;
  }

  return {
    frames,
    remainder: buffer.subarray(offset)
  };
}

async function startMockCdpServer(
  handler: (
    req: MockCdpRequest,
    emit: (method: string, params?: Record<string, unknown>, sessionId?: string) => void
  ) => Record<string, unknown> | Promise<Record<string, unknown>>,
  options?: { readonly omitInitialPageTarget?: boolean }
): Promise<MockCdpServer> {
  const sockets = new Set<Duplex>();
  const recordedMethods: string[] = [];
  const recordedRequests: MockCdpRequest[] = [];
  let createdTargetRequested = false;

  const emitEvent = (
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string
  ): void => {
    const payload: Record<string, unknown> = { method, params };
    if (sessionId !== undefined) {
      payload["sessionId"] = sessionId;
    }
    const frame = encodeWsTextFrame(JSON.stringify(payload));
    for (const sock of sockets) {
      if (!sock.destroyed) {
        sock.write(frame);
      }
    }
  };

  let baseUrl = "";
  let wsPageUrl = "";

  const server = http.createServer((req, res) => {
    if (req.url === "/json/list") {
      const list =
        options?.omitInitialPageTarget === true && !createdTargetRequested
          ? []
          : [
              {
                id: "page-1",
                type: "page",
                url: "about:blank",
                webSocketDebuggerUrl: wsPageUrl
              }
            ];
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(list));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket) => {
    const keyHeader = req.headers["sec-websocket-key"];
    const wsKey = typeof keyHeader === "string" ? keyHeader : "";
    const accept = crypto
      .createHash("sha1")
      .update(`${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");

    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        "",
        ""
      ].join("\r\n")
    );

    sockets.add(socket);
    let rxBuffer = Buffer.alloc(0);

    socket.on("data", (chunk: Buffer) => {
      rxBuffer = Buffer.concat([rxBuffer, chunk]);
      const decoded = decodeWsFrames(rxBuffer);
      rxBuffer = Buffer.from(decoded.remainder);

      for (const frame of decoded.frames) {
        if (frame.opcode === 0x8) {
          socket.end(Buffer.from([0x88, 0x00]));
          continue;
        }
        if (frame.opcode === 0x9) {
          socket.write(Buffer.concat([Buffer.from([0x8a, frame.payload.length]), frame.payload]));
          continue;
        }
        if (frame.opcode === 0x1) {
          const parsed = JSON.parse(frame.payload.toString("utf8")) as {
            id: number;
            method: string;
            params?: Record<string, unknown>;
            sessionId?: string;
          };
          const reqObj: MockCdpRequest = {
            id: parsed.id,
            method: parsed.method,
            params: parsed.params ?? {},
            sessionId: parsed.sessionId
          };
          recordedMethods.push(reqObj.method);
          recordedRequests.push(reqObj);
          if (reqObj.method === "Target.createTarget") {
            createdTargetRequested = true;
          }

          Promise.resolve(handler(reqObj, emitEvent))
            .then((result) => {
              if (!socket.destroyed) {
                socket.write(
                  encodeWsTextFrame(JSON.stringify({ id: reqObj.id, result }))
                );
              }
            })
            .catch((err: unknown) => {
              if (!socket.destroyed) {
                socket.write(
                  encodeWsTextFrame(
                    JSON.stringify({
                      id: reqObj.id,
                      error: {
                        code: -32000,
                        message: err instanceof Error ? err.message : String(err)
                      }
                    })
                  )
                );
              }
            });
        }
      }
    });

    socket.on("close", () => {
      sockets.delete(socket);
    });
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });

  const addr = server.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${addr.port}`;
  wsPageUrl = `ws://127.0.0.1:${addr.port}/devtools/page/page-1`;

  return {
    baseUrl,
    wsPageUrl,
    recordedMethods,
    recordedRequests,
    emitEvent,
    close: async () => {
      for (const sock of sockets) {
        sock.destroy();
      }
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    }
  };
}

function createVirtualFsHooks(existingFiles: ReadonlySet<string>, directories?: ReadonlyMap<string, Array<{ name: string; kind: "file" | "dir" }>>): Partial<BrowserDiscoveryFsHooks> {
  const normalizedSet = new Set([...existingFiles].map((p) => p.toLowerCase()));
  return {
    realpathSync: (targetPath: string) => {
      if (normalizedSet.has(targetPath.toLowerCase()) || directories?.has(targetPath) === true) {
        return targetPath;
      }
      throw new Error(`ENOENT: ${targetPath}`);
    },
    statSync: (targetPath: string) => {
      if (normalizedSet.has(targetPath.toLowerCase())) {
        return { isFile: () => true };
      }
      if (directories?.has(targetPath) === true) {
        return { isFile: () => false };
      }
      throw new Error(`ENOENT: ${targetPath}`);
    },
    readdirSync: (targetPath: string) => {
      const entries = directories?.get(targetPath);
      if (entries === undefined) {
        throw new Error(`ENOENT: ${targetPath}`);
      }
      return entries.map((entry) => ({
        name: entry.name,
        parentPath: targetPath,
        path: targetPath,
        isFile: () => entry.kind === "file",
        isDirectory: () => entry.kind === "dir",
        isBlockDevice: () => false,
        isCharacterDevice: () => false,
        isSymbolicLink: () => false,
        isFIFO: () => false,
        isSocket: () => false
      })) as unknown as ReturnType<BrowserDiscoveryFsHooks["readdirSync"]>;
    }
  };
}

describe("discoverExistingBrowser", () => {
  it("prioritizes env overrides (SPEC_ENGINE_BROWSER_PATH > CHROME_PATH > CHROMIUM_PATH) over OS and caches", () => {
    const dir = makeTempDir("browser-disc-env-");
    const specBrowser = path.join(dir, "spec-chrome.exe");
    const chromeEnvBrowser = path.join(dir, "env-chrome.exe");
    const chromiumEnvBrowser = path.join(dir, "env-chromium.exe");
    fs.writeFileSync(specBrowser, "bin");
    fs.writeFileSync(chromeEnvBrowser, "bin");
    fs.writeFileSync(chromiumEnvBrowser, "bin");

    const first = discoverExistingBrowser({
      platform: "linux",
      homedir: dir,
      env: {
        SPEC_ENGINE_BROWSER_PATH: specBrowser,
        CHROME_PATH: chromeEnvBrowser,
        CHROMIUM_PATH: chromiumEnvBrowser
      }
    });
    expect(first).toEqual({
      found: true,
      executablePath: fs.realpathSync(specBrowser),
      source: "env_override",
      browserName: "chrome"
    });

    const second = discoverExistingBrowser({
      platform: "linux",
      homedir: dir,
      env: {
        SPEC_ENGINE_BROWSER_PATH: path.join(dir, "missing-browser"),
        CHROME_PATH: chromeEnvBrowser,
        CHROMIUM_PATH: chromiumEnvBrowser
      }
    });
    expect(second).toEqual({
      found: true,
      executablePath: fs.realpathSync(chromeEnvBrowser),
      source: "env_override",
      browserName: "chrome"
    });

    const third = discoverExistingBrowser({
      platform: "linux",
      homedir: dir,
      env: {
        SPEC_ENGINE_BROWSER_PATH: dir,
        CHROMIUM_PATH: chromiumEnvBrowser
      }
    });
    expect(third).toEqual({
      found: true,
      executablePath: fs.realpathSync(chromiumEnvBrowser),
      source: "env_override",
      browserName: "chromium"
    });
  });

  it("discovers standard OS browser paths on Windows, macOS, and Linux", () => {
    const winEdge = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
    const winRes = discoverExistingBrowser({
      platform: "win32",
      homedir: "C:\\Users\\Tester",
      env: {},
      fsHooks: createVirtualFsHooks(new Set([winEdge]))
    });
    expect(winRes).toEqual({
      found: true,
      executablePath: winEdge,
      source: "os_standard",
      browserName: "edge"
    });

    const macChrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
    const macRes = discoverExistingBrowser({
      platform: "darwin",
      homedir: "/Users/tester",
      env: {},
      fsHooks: createVirtualFsHooks(new Set([macChrome]))
    });
    expect(macRes).toEqual({
      found: true,
      executablePath: macChrome,
      source: "os_standard",
      browserName: "chrome"
    });

    const linuxBrave = "/usr/bin/brave-browser";
    const linuxRes = discoverExistingBrowser({
      platform: "linux",
      homedir: "/home/tester",
      env: {},
      fsHooks: createVirtualFsHooks(new Set([linuxBrave]))
    });
    expect(linuxRes).toEqual({
      found: true,
      executablePath: linuxBrave,
      source: "os_standard",
      browserName: "brave"
    });
  });

  it("falls back to bounded Playwright and Puppeteer caches in priority order", () => {
    const root = makeTempDir("browser-disc-cache-");
    const pwRoot = path.join(root, "ms-playwright");
    const pwBin = path.join(pwRoot, "chromium-1140", "chrome-linux", "chrome");
    fs.mkdirSync(path.dirname(pwBin), { recursive: true });
    fs.writeFileSync(pwBin, "pw-chrome");

    const pupRoot = path.join(root, "puppeteer-cache");
    const pupBin = path.join(pupRoot, "chrome", "linux-130", "chrome-linux64", "chrome");
    fs.mkdirSync(path.dirname(pupBin), { recursive: true });
    fs.writeFileSync(pupBin, "pup-chrome");

    const realRoot = fs.realpathSync(root);
    const scopedFsHooks = {
      realpathSync: (targetPath: string) => {
        const resolved = fs.realpathSync(targetPath);
        if (resolved !== realRoot && !resolved.startsWith(`${realRoot}${path.sep}`)) {
          throw new Error(`ENOENT: path outside scoped test root: ${targetPath}`);
        }
        return resolved;
      },
      statSync: fs.statSync,
      readdirSync: (d: string) => fs.readdirSync(d, { withFileTypes: true })
    };

    const pwResult = discoverExistingBrowser({
      platform: "linux",
      homedir: root,
      env: {
        PLAYWRIGHT_BROWSERS_PATH: pwRoot,
        PUPPETEER_CACHE_DIR: pupRoot
      },
      fsHooks: scopedFsHooks
    });
    expect(pwResult).toEqual({
      found: true,
      executablePath: fs.realpathSync(pwBin),
      source: "playwright_cache",
      browserName: "chromium"
    });

    const pupOnlyResult = discoverExistingBrowser({
      platform: "linux",
      homedir: root,
      env: {
        PLAYWRIGHT_BROWSERS_PATH: path.join(root, "empty-pw"),
        PUPPETEER_CACHE_DIR: pupRoot
      },
      fsHooks: scopedFsHooks
    });
    expect(pupOnlyResult).toEqual({
      found: true,
      executablePath: fs.realpathSync(pupBin),
      source: "puppeteer_cache",
      browserName: "chrome"
    });
  });

  it("returns structured not_found when no browser exists anywhere", () => {
    const emptyDir = makeTempDir("browser-disc-none-");
    const res = discoverExistingBrowser({
      platform: "linux",
      homedir: emptyDir,
      env: {},
      fsHooks: createVirtualFsHooks(new Set())
    });

    expect(res.found).toBe(false);
    if (!res.found) {
      expect(res.searchedLocationsCount).toBeGreaterThan(0);
      expect(res.reason).toContain("No existing Chromium-based browser");
    }
  });
});

describe("assertLoopbackUrl", () => {
  it("allows http and https loopback hostnames", () => {
    expect(assertLoopbackUrl("http://127.0.0.1:3000/").hostname).toBe("127.0.0.1");
    expect(assertLoopbackUrl("https://localhost:8443/app").hostname).toBe("localhost");
    expect(assertLoopbackUrl("http://[::1]:5173/dashboard").hostname).toBe("[::1]");
  });

  it("rejects file://, javascript:, data:, external domains, localhost lookalikes, metadata IPs, LAN IPs, and credentials", () => {
    const blockedUrls = [
      "file:///etc/passwd",
      "javascript:alert(1)",
      "data:text/html,<h1>hi</h1>",
      "https://example.com",
      "http://localhost.evil.com",
      "http://169.254.169.254/latest/meta-data",
      "http://192.168.1.1",
      "http://10.0.0.5:8080",
      "http://user:pass@127.0.0.1:3000/"
    ];

    for (const candidate of blockedUrls) {
      expect(() => assertLoopbackUrl(candidate)).toThrowError(CdpProbeError);
    }
  });
});

describe("runCdpUiProbe (mocked loopback CDP WebSocket server)", () => {
  it("passes hydrated SPA after initial loading state and cleans up temp dir & browser process", async () => {
    let snapshotCalls = 0;
    let killCalled = false;
    let capturedTempDir = "";

    const server = await startMockCdpServer((req, emit) => {
      if (req.method === "Page.navigate") {
        emit("Network.requestWillBeSent", {
          requestId: "doc-1",
          type: "Document",
          request: { url: "http://127.0.0.1:4173/" }
        });
        emit("Network.responseReceived", {
          requestId: "doc-1",
          type: "Document",
          response: { url: "http://127.0.0.1:4173/", status: 200 }
        });
        return { frameId: "frame-1" };
      }
      if (req.method === "Runtime.evaluate") {
        const expr = String(req.params["expression"] ?? "");
        if (expr.includes("readyState")) {
          snapshotCalls += 1;
          if (snapshotCalls === 1) {
            return {
              result: {
                value: {
                  readyState: "interactive",
                  href: "http://127.0.0.1:4173/",
                  textLength: 0,
                  visibleElementCount: 0,
                  scrollWidth: 1280,
                  innerWidth: 1280,
                  errorOverlayText: null
                }
              }
            };
          }
          return {
            result: {
              value: {
                readyState: "complete",
                href: "http://127.0.0.1:4173/",
                textLength: 64,
                visibleElementCount: 2,
                scrollWidth: 1280,
                innerWidth: 1280,
                errorOverlayText: null
              }
            }
          };
        }
        if (expr.includes("safeControls")) {
          return {
            result: {
              value: {
                safeControls: [{ index: 0, label: "Overview", tag: "button", x: 100, y: 50 }],
                skippedControls: []
              }
            }
          };
        }
        if (expr === "window.location.href") {
          return { result: { value: "http://127.0.0.1:4173/" } };
        }
      }
      return {};
    });

    try {
      const result = await runCdpUiProbe({
        url: "http://127.0.0.1:4173",
        hydrationTimeoutMs: 1_500,
        interactiveSettleMs: 10,
        launchBrowser: async ({ tempUserDataDir }) => {
          capturedTempDir = tempUserDataDir;
          return {
            devToolsBaseUrl: server.baseUrl,
            tempUserDataDir,
            kill: () => {
              killCalled = true;
            }
          };
        }
      });

      expect(result.status).toBe("PASS");
      expect(result.routes).toHaveLength(1);
      const route = result.routes[0];
      expect(route?.status).toBe("PASS");
      expect(route?.hydrated).toBe(true);
      expect(route?.blankDom).toBe(false);
      expect(route?.interactiveSmoke.clickedLabels).toEqual(["Overview"]);
      expect(snapshotCalls).toBeGreaterThanOrEqual(2);
      expect(server.recordedMethods).toContain("Page.enable");
      expect(server.recordedMethods).toContain("Runtime.enable");
      expect(server.recordedMethods).toContain("Log.enable");
      expect(server.recordedMethods).toContain("Network.enable");
      expect(server.recordedMethods).toContain("Target.setDiscoverTargets");
      expect(killCalled).toBe(true);
      expect(capturedTempDir).not.toBe("");
      expect(fs.existsSync(capturedTempDir)).toBe(false);
    } finally {
      await server.close();
    }
  });

  it("ignores /favicon.ico 404 and background XHR 401/403 so auth apps still PASS", async () => {
    const server = await startMockCdpServer((req, emit) => {
      if (req.method === "Page.navigate") {
        emit("Network.responseReceived", {
          requestId: "doc-1",
          type: "Document",
          response: { url: "http://127.0.0.1:3000/login", status: 200 }
        });
        emit("Network.responseReceived", {
          requestId: "fav-1",
          type: "Other",
          response: { url: "http://127.0.0.1:3000/favicon.ico", status: 404 }
        });
        emit("Network.responseReceived", {
          requestId: "xhr-1",
          type: "XHR",
          response: { url: "http://127.0.0.1:3000/api/me", status: 401 }
        });
        emit("Network.responseReceived", {
          requestId: "fetch-1",
          type: "Fetch",
          response: { url: "http://127.0.0.1:3000/api/admin", status: 403 }
        });
        emit("Log.entryAdded", {
          entry: {
            source: "network",
            level: "error",
            url: "http://127.0.0.1:3000/api/me",
            text: "Failed to load resource: the server responded with a status of 401 (Unauthorized)"
          }
        });
        emit("Log.entryAdded", {
          entry: {
            source: "network",
            level: "error",
            url: "http://127.0.0.1:3000/favicon.ico",
            text: "Failed to load resource: the server responded with a status of 404 (Not Found)"
          }
        });
        return { frameId: "frame-1" };
      }
      if (req.method === "Runtime.evaluate") {
        const expr = String(req.params["expression"] ?? "");
        if (expr.includes("readyState")) {
          return {
            result: {
              value: {
                readyState: "complete",
                href: "http://127.0.0.1:3000/login",
                textLength: 24,
                visibleElementCount: 1,
                scrollWidth: 1280,
                innerWidth: 1280,
                errorOverlayText: null
              }
            }
          };
        }
        if (expr.includes("safeControls")) {
          return { result: { value: { safeControls: [], skippedControls: [] } } };
        }
      }
      return {};
    });

    try {
      const result = await runCdpUiProbe({
        url: "http://127.0.0.1:3000",
        routes: ["/login"],
        interactiveSmoke: false,
        launchBrowser: async ({ tempUserDataDir }) => ({
          devToolsBaseUrl: server.baseUrl,
          tempUserDataDir
        })
      });

      expect(result.status).toBe("PASS");
      expect(result.routes[0]?.ignoredAuthOrFavicon).toHaveLength(3);
      expect(result.routes[0]?.consoleErrors).toEqual([]);
    } finally {
      await server.close();
    }
  });

  it("fails on blank DOM after hydration timeout", async () => {
    const server = await startMockCdpServer((req, emit) => {
      if (req.method === "Page.navigate") {
        emit("Network.responseReceived", {
          requestId: "doc-1",
          type: "Document",
          response: { url: "http://127.0.0.1:3000/", status: 200 }
        });
        return { frameId: "frame-1" };
      }
      if (req.method === "Runtime.evaluate") {
        const expr = String(req.params["expression"] ?? "");
        if (expr.includes("readyState")) {
          return {
            result: {
              value: {
                readyState: "complete",
                href: "http://127.0.0.1:3000/",
                textLength: 0,
                visibleElementCount: 0,
                scrollWidth: 1280,
                innerWidth: 1280,
                errorOverlayText: null
              }
            }
          };
        }
      }
      return {};
    });

    try {
      const result = await runCdpUiProbe({
        url: "http://127.0.0.1:3000",
        hydrationTimeoutMs: 120,
        interactiveSmoke: false,
        launchBrowser: async ({ tempUserDataDir }) => ({
          devToolsBaseUrl: server.baseUrl,
          tempUserDataDir
        })
      });

      expect(result.status).toBe("FAIL");
      expect(result.routes[0]?.blankDom).toBe(true);
      expect(result.routes[0]?.findings.some((f) => f.code === "BLANK_DOM")).toBe(true);
    } finally {
      await server.close();
    }
  });

  it("fails on uncaught JS exceptions and loopback 500 responses, and sanitizes console output", async () => {
    const dirtyConsole = "\u0000\u202EError:\tboom\r\n   extra\u0007";
    const server = await startMockCdpServer((req, emit) => {
      if (req.method === "Page.navigate") {
        emit("Network.responseReceived", {
          requestId: "doc-1",
          type: "Document",
          response: { url: "http://127.0.0.1:3000/", status: 200 }
        });
        emit("Network.responseReceived", {
          requestId: "api-1",
          type: "Fetch",
          response: { url: "http://127.0.0.1:3000/api/data", status: 500 }
        });
        emit("Runtime.exceptionThrown", {
          exceptionDetails: {
            text: "Uncaught",
            exception: { description: "TypeError: Cannot read properties of null\u0000\u202E" }
          }
        });
        emit("Runtime.consoleAPICalled", {
          type: "error",
          args: [{ type: "string", value: dirtyConsole }]
        });
        return { frameId: "frame-1" };
      }
      if (req.method === "Runtime.evaluate") {
        const expr = String(req.params["expression"] ?? "");
        if (expr.includes("readyState")) {
          return {
            result: {
              value: {
                readyState: "complete",
                href: "http://127.0.0.1:3000/",
                textLength: 30,
                visibleElementCount: 1,
                scrollWidth: 1280,
                innerWidth: 1280,
                errorOverlayText: null
              }
            }
          };
        }
      }
      return {};
    });

    try {
      const result = await runCdpUiProbe({
        url: "http://127.0.0.1:3000",
        interactiveSmoke: false,
        launchBrowser: async ({ tempUserDataDir }) => ({
          devToolsBaseUrl: server.baseUrl,
          tempUserDataDir
        })
      });

      expect(result.status).toBe("FAIL");
      const route = result.routes[0];
      expect(route?.serverErrors).toHaveLength(1);
      expect(route?.runtimeExceptions).toEqual(["Uncaught: TypeError: Cannot read properties of null"]);
      expect(route?.consoleErrors).toEqual(["Error: boom extra"]);
      expect(route?.findings.map((f) => f.code)).toEqual(
        expect.arrayContaining(["LOOPBACK_5XX", "RUNTIME_EXCEPTION", "CONSOLE_ERROR"])
      );
    } finally {
      await server.close();
    }
  });

  it("skips destructive controls, clicks only safe controls, and immediately closes spawned popups", async () => {
    const server = await startMockCdpServer((req, emit) => {
      if (req.method === "Page.navigate") {
        emit("Network.responseReceived", {
          requestId: "doc-1",
          type: "Document",
          response: { url: "http://127.0.0.1:3000/", status: 200 }
        });
        return { frameId: "frame-1" };
      }
      if (req.method === "Runtime.evaluate") {
        const expr = String(req.params["expression"] ?? "");
        if (expr.includes("readyState")) {
          return {
            result: {
              value: {
                readyState: "complete",
                href: "http://127.0.0.1:3000/",
                textLength: 50,
                visibleElementCount: 2,
                scrollWidth: 1280,
                innerWidth: 1280,
                errorOverlayText: null
              }
            }
          };
        }
        if (expr.includes("safeControls")) {
          return {
            result: {
              value: {
                safeControls: [
                  { index: 0, label: "Filter Tab", tag: "button", x: 120, y: 200 }
                ],
                skippedControls: [
                  { label: "Delete Project", reason: "destructive_or_auth_keyword" },
                  { label: "Sign Out", reason: "destructive_or_auth_keyword" },
                  { label: "Checkout", reason: "destructive_or_auth_keyword" },
                  { label: "Submit", reason: "submit_or_reset_type" },
                  { label: "External Help", reason: "target_blank" }
                ]
              }
            }
          };
        }
        if (expr === "window.location.href") {
          return { result: { value: "http://127.0.0.1:3000/" } };
        }
      }
      if (req.method === "Input.dispatchMouseEvent" && req.params["type"] === "mouseReleased") {
        emit("Target.targetCreated", {
          targetInfo: {
            targetId: "popup-target-99",
            type: "page",
            url: "http://127.0.0.1:3000/popup"
          }
        });
      }
      return {};
    });

    try {
      const result = await runCdpUiProbe({
        url: "http://127.0.0.1:3000",
        interactiveSettleMs: 15,
        launchBrowser: async ({ tempUserDataDir }) => ({
          devToolsBaseUrl: server.baseUrl,
          tempUserDataDir
        })
      });

      expect(result.status).toBe("PASS");
      const route = result.routes[0];
      expect(route?.interactiveSmoke.clickedLabels).toEqual(["Filter Tab"]);
      expect(route?.interactiveSmoke.skippedControls).toHaveLength(5);
      expect(route?.interactiveSmoke.popupsClosed).toBe(1);

      const closeTargetReqs = server.recordedRequests.filter(
        (r) => r.method === "Target.closeTarget"
      );
      expect(closeTargetReqs).toHaveLength(1);
      expect(closeTargetReqs[0]?.params).toEqual({ targetId: "popup-target-99" });
    } finally {
      await server.close();
    }
  });

  it("fails when the page redirects to an external non-loopback origin", async () => {
    const server = await startMockCdpServer((req, emit) => {
      if (req.method === "Page.navigate") {
        emit("Page.frameNavigated", {
          frame: {
            id: "frame-1",
            url: "https://external.example.com/oauth"
          }
        });
        return { frameId: "frame-1" };
      }
      if (req.method === "Runtime.evaluate") {
        const expr = String(req.params["expression"] ?? "");
        if (expr.includes("readyState")) {
          return {
            result: {
              value: {
                readyState: "complete",
                href: "https://external.example.com/oauth",
                textLength: 40,
                visibleElementCount: 1,
                scrollWidth: 1280,
                innerWidth: 1280,
                errorOverlayText: null
              }
            }
          };
        }
      }
      return {};
    });

    try {
      const result = await runCdpUiProbe({
        url: "http://127.0.0.1:3000",
        launchBrowser: async ({ tempUserDataDir }) => ({
          devToolsBaseUrl: server.baseUrl,
          tempUserDataDir
        })
      });

      expect(result.status).toBe("FAIL");
      const route = result.routes[0];
      expect(route?.externalRedirectUrl).toBe("https://external.example.com/oauth");
      expect(route?.findings.some((f) => f.code === "EXTERNAL_REDIRECT")).toBe(true);
      expect(route?.interactiveSmoke.clickedCount).toBe(0);
    } finally {
      await server.close();
    }
  });

  it("flags horizontal overflow as WARN without failing, and creates target when /json/list is empty", async () => {
    const server = await startMockCdpServer(
      (req, emit) => {
        if (req.method === "Target.createTarget") {
          return { targetId: "page-1" };
        }
        if (req.method === "Page.navigate") {
          emit("Network.responseReceived", {
            requestId: "doc-1",
            type: "Document",
            response: { url: "http://127.0.0.1:3000/", status: 200 }
          });
          return { frameId: "frame-1" };
        }
        if (req.method === "Runtime.evaluate") {
          const expr = String(req.params["expression"] ?? "");
          if (expr.includes("readyState")) {
            return {
              result: {
                value: {
                  readyState: "complete",
                  href: "http://127.0.0.1:3000/",
                  textLength: 80,
                  visibleElementCount: 3,
                  scrollWidth: 1500,
                  innerWidth: 1280,
                  errorOverlayText: null
                }
              }
            };
          }
          if (expr.includes("safeControls")) {
            return { result: { value: { safeControls: [], skippedControls: [] } } };
          }
        }
        return {};
      },
      { omitInitialPageTarget: true }
    );

    try {
      const result = await runCdpUiProbe({
        url: "http://127.0.0.1:3000",
        launchBrowser: async ({ tempUserDataDir }) => ({
          devToolsBaseUrl: server.baseUrl,
          wsEndpointUrl: `${server.wsPageUrl.replace("/devtools/page/page-1", "/devtools/browser/b-1")}`,
          tempUserDataDir
        })
      });

      expect(result.status).toBe("WARN");
      expect(result.routes[0]?.horizontalOverflow).toBe(true);
      expect(result.routes[0]?.findings[0]?.code).toBe("HORIZONTAL_OVERFLOW");
      expect(server.recordedMethods).toContain("Target.createTarget");
    } finally {
      await server.close();
    }
  });

  it("strips env secrets, rejects ws credentials, redacts Windows/UNC/POSIX paths, and flags data: Document navigations", async () => {
    let capturedLauncherEnv: Record<string, string> = {};
    const server = await startMockCdpServer((req, emit) => {
      if (req.method === "Page.navigate") {
        emit("Network.responseReceived", {
          requestId: "doc-1",
          type: "Document",
          response: { url: "http://127.0.0.1:3000/", status: 200 }
        });
        emit("Runtime.exceptionThrown", {
          exceptionDetails: {
            text: "Uncaught",
            exception: { description: "Error at C:\\Users\\Alice\\repo\\src\\App.tsx:12" }
          }
        });
        emit("Runtime.consoleAPICalled", {
          type: "error",
          args: [{ type: "string", value: "Failed reading \\\\fileserver\\private\\secret.json and /home/alice/key" }]
        });
        return { frameId: "frame-1" };
      }
      if (req.method === "Runtime.evaluate") {
        const expr = String(req.params["expression"] ?? "");
        if (expr.includes("readyState")) {
          return {
            result: {
              value: {
                readyState: "complete",
                href: "http://127.0.0.1:3000/",
                textLength: 40,
                visibleElementCount: 1,
                scrollWidth: 1280,
                innerWidth: 1280,
                errorOverlayText: "Vite error in C:\\Users\\Alice\\repo\\src\\main.tsx"
              }
            }
          };
        }
      }
      return {};
    });

    try {
      const result = await runCdpUiProbe({
        url: "http://127.0.0.1:3000",
        interactiveSmoke: false,
        env: {
          PATH: process.env.PATH ?? "",
          GITHUB_TOKEN: "ghp_secret",
          NPM_TOKEN: "npm_secret",
          OPENAI_API_KEY: "sk-secret",
          ANTHROPIC_API_KEY: "sk-ant-secret",
          TELEGRAM_BOT_TOKEN: "tg-secret",
          AWS_SECRET_ACCESS_KEY: "aws-secret"
        },
        launchBrowser: async ({ tempUserDataDir, env }) => {
          capturedLauncherEnv = env;
          return {
            devToolsBaseUrl: server.baseUrl,
            tempUserDataDir
          };
        }
      });

      expect(capturedLauncherEnv["GITHUB_TOKEN"]).toBeUndefined();
      expect(capturedLauncherEnv["NPM_TOKEN"]).toBeUndefined();
      expect(capturedLauncherEnv["OPENAI_API_KEY"]).toBeUndefined();
      expect(capturedLauncherEnv["ANTHROPIC_API_KEY"]).toBeUndefined();
      expect(capturedLauncherEnv["TELEGRAM_BOT_TOKEN"]).toBeUndefined();
      expect(capturedLauncherEnv["AWS_SECRET_ACCESS_KEY"]).toBeUndefined();

      const route = result.routes[0];
      expect(route?.runtimeExceptions[0]).toContain("[redacted-path]");
      expect(route?.runtimeExceptions[0]).not.toContain("C:\\Users\\Alice");
      expect(route?.consoleErrors[0]).toContain("[redacted-path]");
      expect(route?.consoleErrors[0]).not.toContain("fileserver");
      expect(route?.consoleErrors[0]).not.toContain("/home/alice");
      expect(route?.frameworkErrorOverlay).toContain("[redacted-path]");
      expect(route?.frameworkErrorOverlay).not.toContain("C:\\Users\\Alice");

      await expect(
        runCdpUiProbe({
          url: "http://127.0.0.1:3000",
          launchBrowser: async ({ tempUserDataDir }) => ({
            wsEndpointUrl: "ws://user:pass@127.0.0.1:9222/devtools/browser/b-1",
            tempUserDataDir
          })
        })
      ).rejects.toThrowError(CdpProbeError);
    } finally {
      await server.close();
    }
  });

  it("spawns default browser launcher with stripped env under os.tmpdir() and cleans up on failure", async () => {
    const prevGithub = process.env["GITHUB_TOKEN"];
    const prevAnthropic = process.env["ANTHROPIC_API_KEY"];
    process.env["GITHUB_TOKEN"] = "ghp_should_never_leak";
    process.env["ANTHROPIC_API_KEY"] = "sk_ant_should_never_leak";
    const beforeProbeDirs = fs
      .readdirSync(os.tmpdir())
      .filter((name) => name.startsWith("use-cdp-probe-"));

    try {
      let caughtError: unknown;
      try {
        await runCdpUiProbe({
          url: "http://127.0.0.1:3000",
          executablePath: process.execPath,
          launchTimeoutMs: 2_000
        });
      } catch (err: unknown) {
        caughtError = err;
      }

      expect(caughtError).toBeInstanceOf(CdpProbeError);
      const msg = (caughtError as Error).message;
      expect(msg).toContain("Browser launch failed");
      expect(msg).not.toContain("ghp_should_never_leak");
      expect(msg).not.toContain("sk_ant_should_never_leak");
      expect(msg).not.toContain(os.tmpdir());

      const afterProbeDirs = fs
        .readdirSync(os.tmpdir())
        .filter((name) => name.startsWith("use-cdp-probe-"));
      expect(afterProbeDirs.length).toBeLessThanOrEqual(beforeProbeDirs.length);
    } finally {
      if (prevGithub === undefined) delete process.env["GITHUB_TOKEN"];
      else process.env["GITHUB_TOKEN"] = prevGithub;
      if (prevAnthropic === undefined) delete process.env["ANTHROPIC_API_KEY"];
      else process.env["ANTHROPIC_API_KEY"] = prevAnthropic;
    }
  });

  it("waits past interactive SSR loading placeholders until readyState is complete and SPA UI hydrates", async () => {
    let snapshotCalls = 0;
    const server = await startMockCdpServer((req, emit) => {
      if (req.method === "Page.navigate") {
        emit("Network.responseReceived", {
          requestId: "doc-1",
          type: "Document",
          response: { url: "http://127.0.0.1:3000/", status: 200 }
        });
        return { frameId: "frame-1" };
      }
      if (req.method === "Runtime.evaluate") {
        const expr = String(req.params["expression"] ?? "");
        if (expr.includes("readyState")) {
          snapshotCalls += 1;
          if (snapshotCalls === 1) {
            return {
              result: {
                value: {
                  readyState: "interactive",
                  href: "http://127.0.0.1:3000/",
                  textLength: 24,
                  visibleElementCount: 0,
                  scrollWidth: 1280,
                  innerWidth: 1280,
                  errorOverlayText: null,
                  isLoadingPlaceholder: true
                }
              }
            };
          }
          if (snapshotCalls === 2) {
            return {
              result: {
                value: {
                  readyState: "complete",
                  href: "http://127.0.0.1:3000/",
                  textLength: 24,
                  visibleElementCount: 0,
                  scrollWidth: 1280,
                  innerWidth: 1280,
                  errorOverlayText: null,
                  isLoadingPlaceholder: true
                }
              }
            };
          }
          return {
            result: {
              value: {
                readyState: "complete",
                href: "http://127.0.0.1:3000/",
                textLength: 96,
                visibleElementCount: 2,
                scrollWidth: 1280,
                innerWidth: 1280,
                errorOverlayText: null,
                isLoadingPlaceholder: false
              }
            }
          };
        }
        if (expr.includes("safeControls")) {
          return {
            result: {
              value: {
                safeControls: [
                  { index: 1, label: "Register", tag: "button", x: 200, y: 300 }
                ],
                skippedControls: [
                  { label: "Log In", reason: "submit_or_reset_type" }
                ]
              }
            }
          };
        }
        if (expr === "window.location.href") {
          return { result: { value: "http://127.0.0.1:3000/" } };
        }
      }
      return {};
    });

    try {
      const result = await runCdpUiProbe({
        url: "http://127.0.0.1:3000",
        hydrationTimeoutMs: 1_500,
        interactiveSettleMs: 10,
        launchBrowser: async ({ tempUserDataDir }) => ({
          devToolsBaseUrl: server.baseUrl,
          tempUserDataDir
        })
      });

      expect(result.status).toBe("PASS");
      expect(snapshotCalls).toBe(3);
      const route = result.routes[0];
      expect(route?.hydrated).toBe(true);
      expect(route?.interactiveSmoke.clickedLabels).toEqual(["Register"]);
      expect(route?.interactiveSmoke.skippedControls).toEqual([
        { label: "Log In", reason: "submit_or_reset_type" }
      ]);
    } finally {
      await server.close();
    }
  });

  it("passes deep craftAudit with font readiness, >=2.0x h1 scale, scroll choreography delta, reduced-motion safety, media, and OWASP headers", async () => {
    const emulationCalls: Array<Record<string, unknown>> = [];
    const server = await startMockCdpServer((req, emit) => {
      if (req.method === "Page.navigate") {
        emit("Network.responseReceived", {
          requestId: "doc-1",
          type: "Document",
          response: {
            url: "http://127.0.0.1:3000/",
            status: 200,
            headers: {
              "X-Content-Type-Options": "nosniff",
              "Referrer-Policy": "strict-origin-when-cross-origin",
              "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"
            }
          }
        });
        return { frameId: "frame-1" };
      }
      if (req.method === "Emulation.setEmulatedMedia") {
        emulationCalls.push(req.params);
        return {};
      }
      if (req.method === "Runtime.evaluate") {
        const expr = String(req.params["expression"] ?? "");
        if (expr.includes("readyState")) {
          return {
            result: {
              value: {
                readyState: "complete",
                href: "http://127.0.0.1:3000/",
                textLength: 420,
                visibleElementCount: 8,
                scrollWidth: 1280,
                innerWidth: 1280,
                errorOverlayText: null
              }
            }
          };
        }
        if (expr.includes("document.fonts")) {
          return {
            result: {
              value: {
                fontsStatus: "loaded",
                h1FontSizePx: 64,
                bodyFontSizePx: 16,
                visibleImgCount: 2,
                brokenImgSrcs: []
              }
            }
          };
        }
        if (expr.includes("scrollHeight") && expr.includes("0.85")) {
          return {
            result: {
              value: {
                scrollHeight: 2800,
                innerHeight: 800,
                steps: [
                  { targetRatio: 0.25, scrollY: 700, changedElementsCount: 2 },
                  { targetRatio: 0.5, scrollY: 1400, changedElementsCount: 3 },
                  { targetRatio: 0.85, scrollY: 2380, changedElementsCount: 2 }
                ],
                totalDeltaElements: 7
              }
            }
          };
        }
        if (expr.includes("stuckElementSelectors")) {
          return {
            result: {
              value: {
                stuckHiddenCount: 0,
                stuckElementSelectors: []
              }
            }
          };
        }
      }
      return {};
    });

    try {
      const result = await runCdpUiProbe({
        url: "http://127.0.0.1:3000",
        interactiveSmoke: false,
        craftAudit: true,
        launchBrowser: async ({ tempUserDataDir }) => ({
          devToolsBaseUrl: server.baseUrl,
          tempUserDataDir
        })
      });

      expect(result.status).toBe("PASS");
      const route = result.routes[0];
      expect(route?.findings).toEqual([]);
      expect(route?.craftTelemetry).toMatchObject({
        enabled: true,
        fontsLoaded: true,
        headingScaleRatio: 4,
        typographyHierarchyPassed: true,
        sufficientScrollDepth: true,
        totalScrollDeltaElements: 7,
        hasScrollProgression: true,
        reducedMotionEmulated: true,
        reducedMotionStuckCount: 0,
        reducedMotionPassed: true,
        visibleImgCount: 2,
        brokenImgCount: 0,
        mediaPassed: true
      });
      expect(route?.securityHeaders).toMatchObject({
        xContentTypeOptions: "nosniff",
        referrerPolicy: "strict-origin-when-cross-origin",
        hasFrameProtection: true,
        missingHeaders: [],
        headerSource: "cdp"
      });
      expect(emulationCalls).toEqual([
        { features: [{ name: "prefers-reduced-motion", value: "reduce" }] },
        { features: [] }
      ]);
    } finally {
      await server.close();
    }
  });

  it("fails when elements remain stuck at opacity: 0 under prefers-reduced-motion: reduce", async () => {
    const server = await startMockCdpServer((req, emit) => {
      if (req.method === "Page.navigate") {
        emit("Network.responseReceived", {
          requestId: "doc-1",
          type: "Document",
          response: {
            url: "http://127.0.0.1:3000/",
            status: 200,
            headers: {
              "x-content-type-options": "nosniff",
              "referrer-policy": "no-referrer",
              "content-security-policy": "default-src 'self'",
              "x-frame-options": "DENY"
            }
          }
        });
        return { frameId: "frame-1" };
      }
      if (req.method === "Runtime.evaluate") {
        const expr = String(req.params["expression"] ?? "");
        if (expr.includes("readyState")) {
          return {
            result: {
              value: {
                readyState: "complete",
                href: "http://127.0.0.1:3000/",
                textLength: 300,
                visibleElementCount: 4,
                scrollWidth: 1280,
                innerWidth: 1280,
                errorOverlayText: null
              }
            }
          };
        }
        if (expr.includes("document.fonts")) {
          return {
            result: {
              value: {
                fontsStatus: "loaded",
                h1FontSizePx: 48,
                bodyFontSizePx: 16,
                visibleImgCount: 1,
                brokenImgSrcs: []
              }
            }
          };
        }
        if (expr.includes("scrollHeight") && expr.includes("0.85")) {
          return {
            result: {
              value: {
                scrollHeight: 2400,
                innerHeight: 800,
                steps: [
                  { targetRatio: 0.25, scrollY: 600, changedElementsCount: 1 },
                  { targetRatio: 0.5, scrollY: 1200, changedElementsCount: 1 },
                  { targetRatio: 0.85, scrollY: 2040, changedElementsCount: 1 }
                ],
                totalDeltaElements: 3
              }
            }
          };
        }
        if (expr.includes("stuckElementSelectors")) {
          return {
            result: {
              value: {
                stuckHiddenCount: 2,
                stuckElementSelectors: ["section#hero.fade-in", "h1.reveal"]
              }
            }
          };
        }
      }
      return {};
    });

    try {
      const result = await runCdpUiProbe({
        url: "http://127.0.0.1:3000",
        interactiveSmoke: false,
        craftAudit: true,
        launchBrowser: async ({ tempUserDataDir }) => ({
          devToolsBaseUrl: server.baseUrl,
          tempUserDataDir
        })
      });

      expect(result.status).toBe("FAIL");
      const route = result.routes[0];
      expect(route?.craftTelemetry?.reducedMotionPassed).toBe(false);
      expect(route?.craftTelemetry?.reducedMotionStuckCount).toBe(2);
      expect(route?.findings.some((f) => f.code === "REDUCED_MOTION_STUCK_HIDDEN")).toBe(true);
    } finally {
      await server.close();
    }
  });

  it("rejects shallow static pages, zero scroll choreography, weak typography, broken images, and missing OWASP headers", async () => {
    const server = await startMockCdpServer((req, emit) => {
      if (req.method === "Page.navigate") {
        emit("Network.responseReceived", {
          requestId: "doc-1",
          type: "Document",
          response: {
            url: "http://127.0.0.1:3000/",
            status: 200,
            headers: {
              "content-type": "text/html"
            }
          }
        });
        return { frameId: "frame-1" };
      }
      if (req.method === "Runtime.evaluate") {
        const expr = String(req.params["expression"] ?? "");
        if (expr.includes("readyState")) {
          return {
            result: {
              value: {
                readyState: "complete",
                href: "http://127.0.0.1:3000/",
                textLength: 100,
                visibleElementCount: 2,
                scrollWidth: 1280,
                innerWidth: 1280,
                errorOverlayText: null
              }
            }
          };
        }
        if (expr.includes("document.fonts")) {
          return {
            result: {
              value: {
                fontsStatus: "loading",
                h1FontSizePx: 20,
                bodyFontSizePx: 16,
                visibleImgCount: 1,
                brokenImgSrcs: ["/assets/broken-hero.webp"]
              }
            }
          };
        }
        if (expr.includes("scrollHeight") && expr.includes("0.85")) {
          return {
            result: {
              value: {
                scrollHeight: 900,
                innerHeight: 800,
                steps: [
                  { targetRatio: 0.25, scrollY: 100, changedElementsCount: 0 },
                  { targetRatio: 0.5, scrollY: 100, changedElementsCount: 0 },
                  { targetRatio: 0.85, scrollY: 100, changedElementsCount: 0 }
                ],
                totalDeltaElements: 0
              }
            }
          };
        }
        if (expr.includes("stuckElementSelectors")) {
          return {
            result: {
              value: {
                stuckHiddenCount: 0,
                stuckElementSelectors: []
              }
            }
          };
        }
      }
      return {};
    });

    try {
      const result = await runCdpUiProbe({
        url: "http://127.0.0.1:3000",
        interactiveSmoke: false,
        craftAudit: true,
        launchBrowser: async ({ tempUserDataDir }) => ({
          devToolsBaseUrl: server.baseUrl,
          tempUserDataDir
        })
      });

      expect(result.status).toBe("FAIL");
      const codes = result.routes[0]?.findings.map((f) => f.code) ?? [];
      expect(codes).toEqual(
        expect.arrayContaining([
          "FONTS_NOT_LOADED",
          "TYPOGRAPHY_HIERARCHY_WEAK",
          "SHALLOW_STATIC_PAGE",
          "ZERO_SCROLL_CHOREOGRAPHY",
          "BROKEN_IMAGE_MEDIA",
          "SECURITY_HEADER_MISSING"
        ])
      );
      expect(result.routes[0]?.securityHeaders?.missingHeaders).toEqual([
        "X-Content-Type-Options: nosniff",
        "Referrer-Policy",
        "Content-Security-Policy",
        "X-Frame-Options or CSP frame-ancestors"
      ]);
    } finally {
      await server.close();
    }
  });
});
