# AGENTS.md — `universal-spec-engine` Repository Contract

This document is the permanent engineering contract for all steps (1A, 1B, 1C, 1D, 1E, 2, 3, 4) of `universal-spec-engine`. Every future session must follow these rules without exception.

---

## 1. Single-Repo Architecture Map

All code lives inside this single unified repository root. Never create nested duplicate project folders, side projects, or scattered helper files.

```text
universal-spec-engine/
├── package.json              # Node >=22.0.0 ESM package manifest & scripts
├── tsconfig.json             # Strict NodeNext TypeScript configuration
├── AGENTS.md                 # This permanent repository contract
├── scripts/
│   └── static-audit.mjs      # Zero-dependency static hygiene gate
├── src/
│   ├── index.ts              # MCP server entrypoint (stdio transport)
│   ├── server.ts             # 11-tool MCP server registration & handlers
│   ├── core/                 # Domain models (contracts.ts), state machine, security & runtime verifiers
│   └── adapters/             # External API / HTTPS allowlisted clients
├── tests/                    # Vitest test suites
└── dist/                     # Compiled JS output (gitignored / build artifact)
```

---

## 2. Hard Anti-Shortcut Bans

The following are strictly prohibited in `src/` and enforced by `npm run audit:static` and `npm run typecheck`:

1. **No `any` types:** never use `: any`, `as any`, `<any>`, or `, any>` anywhere in `src/`.
2. **No type-suppression comments:** never use `@ts-ignore` or `@ts-expect-error`.
3. **No deferred work markers:** never leave `TODO`, `FIXME`, or `HACK` in `src/`.
4. **No `console.log` in `src/`:** MCP stdio transport uses `stdout` exclusively for JSON-RPC frames. All diagnostic output must go to `stderr` (`process.stderr.write` or `console.error`).
5. **No mock or fake data in `src/`:** production source code must never return stubbed, hardcoded, or simulated data in place of real logic.
6. **No empty `catch` blocks:** every `catch` block must handle, wrap, log to `stderr`, or rethrow the error explicitly.
7. **No unapproved dependencies:** only `@modelcontextprotocol/server` and `zod` in `dependencies`, and `typescript`, `tsx`, `@types/node`, `vitest` in `devDependencies`. Never install legacy `@modelcontextprotocol/sdk` v1 or `@modelcontextprotocol/server-legacy`.

---

## 3. Mandatory Security Rubric

All future modules must enforce these security invariants:

1. **Schema Validation (Zod v4):** validate every MCP tool input, persisted JSON read from disk, and external API response using `zod` v4 schemas (`z.object(...)`, `.safeParse()` / `.parse()`).
2. **SSRF-Safe HTTPS Client:**
   - HTTPS-only (`https:`), rejecting `http:`, `file:`, private/loopback/link-local IPs, and non-allowlisted hostnames.
   - Manual redirect handling (`redirect: "manual"`), re-validating any redirect target against the allowlist.
   - Double-capped response streams: enforce both raw encoded byte limits and decoded byte limits.
   - Overall request deadline (`AbortSignal.timeout` / `AbortController`) and bounded concurrency cap.
3. **Filesystem & Identifier Guards:**
   - Strict UUIDv4 validation for all entity/session/spec IDs before path construction.
   - Resolved-path traversal guard (`path.resolve` + prefix check against base directory) on every filesystem read/write.
4. **Stdio Hygiene:**
   - Never write non-JSON-RPC bytes to `stdout`; all diagnostics go to `stderr`.
5. **11-Tool Lifecycle & Closed-Loop Verification Gate (`verify_build_conformance` -> `verify_runtime_execution`):**
   - `verify_runtime_execution` is the 11th MCP tool and mandatory final gate after `verify_build_conformance` passes: it uses a secret-stripped allowlisted runner, loopback-only HTTP/server probing with manual redirects, and zero-download Chromium/Chrome/Edge auto-discovery over raw CDP (with `401`/`403` auth and `/favicon.ico` tolerance), persisting `lastRuntimeVerification` atomically without mutating `stackLock`, `manifestHash`, or `blueprintHash`.
6. **5-Layer Zero-Bypass Craft, OWASP Security & Deep CDP Verification Gates (with Craft-Tier Routing):**
   - Web UI builds are classified into `craftTier` (`high-craft` | `functional` | `minimal`) from user intent and track (`quick` / `standard` / `enterprise`) to prevent false blocks on utility/minimal apps:
     - **Layer 1 (`run_interrogation_round`):** Non-dev visual archetype selection (`product-stage`, `editorial-studio`, `interactive-engineering-lab`) and real-content / explicit `usePlaceholderCopy` lock.
     - **Layer 2 (`compile_blueprint`):** Compiles `SPEC.md` (`Motion Choreography Table`, `public/` Visual Asset Plan, anti-slop bans) and `CONSTITUTION.md` (`Craft Tier` lock, `Mandatory OWASP & Web Security Constitution`).
     - **Layer 3 (`compile_tasks`):** Enforces 4 sequential vertical-slice milestone waves for `high-craft` web builds and rejects single-pass stubs (`SHALLOW_BUILD_REJECTED`).
     - **Layer 4 (`verify_build_conformance`):** Audits ESM/TS/CJS import-graph reachability, non-empty `public/` assets, milestone depth, anti-slop particle/static UI checks, and OWASP security controls (`file:line` `fixDirectives`).
     - **Layer 5 (`verify_runtime_execution` + `cdp-ui-probe.ts`):** Auto-enables `craftAudit` when `CONSTITUTION.md` locks High-Craft `web-ui` (and audits OWASP headers for `high-craft` & `functional`), verifying `document.fonts.status === "loaded"` & `h1 >= 2.0x` body font scale, `25%/50%/85%` scroll choreography delta & `>= 2.2x` scroll depth, `Emulation.setEmulatedMedia` `prefers-reduced-motion: reduce` visibility, visible `<img>` readiness, and main-document security headers (`X-Content-Type-Options`, `Referrer-Policy`, `Content-Security-Policy` / frame protection), surfacing `visualCraftTelemetry` and `securityHeadersAudit`.

---

## 4. Stop Condition

If any install, `typecheck`, `build`, `test`, or `audit:static` command fails **3 consecutive times** on the same issue:
- **STOP immediately.**
- Report the exact root cause and verbatim terminal output.
- **NEVER** weaken `tsconfig.json` strictness, disable `static-audit.mjs` rules, or bypass verification checks.

---

## 5. Verified SDK Signatures (Phase 0)

Verified directly against installed `node_modules/@modelcontextprotocol/server` (`v2.6.0`) and `node_modules/zod` (`v4.6.7`):

### `@modelcontextprotocol/server` (`2.6.0`)
- **Server class import:**
  ```ts
  import {
    McpServer,
    type McpServerOptions,
    type CallToolResult,
    type RegisteredTool,
    type ToolCallback,
    type ServerContext,
    type McpServerFactory
  } from "@modelcontextprotocol/server";
  ```
- **Constructor:**
  ```ts
  new McpServer(serverInfo: Implementation, options?: McpServerOptions)
  // Example: new McpServer({ name: ENGINE_NAME, version: ENGINE_VERSION }, { capabilities: { tools: {} } })
  ```
- **Stdio transport imports (`@modelcontextprotocol/server/stdio`):**
  ```ts
  import {
    StdioServerTransport,
    serveStdio,
    type ServeStdioOptions,
    type StdioServerHandle
  } from "@modelcontextprotocol/server/stdio";
  ```
  - `new StdioServerTransport(_stdin?: Readable, _stdout?: Writable, options?: { maxBufferSize?: number })`
  - `await server.connect(transport)`
  - `serveStdio(factory: McpServerFactory, options?: ServeStdioOptions): StdioServerHandle`
- **Tool registration (`McpServer.prototype.registerTool`):**
  - Preferred `StandardSchemaWithJSON` overload (raw `ZodRawShape` overload is `@deprecated` — always wrap with `z.object({...})`):
    ```ts
    server.registerTool<
      OutputArgs extends StandardSchemaWithJSON,
      InputArgs extends StandardSchemaWithJSON | undefined = undefined
    >(
      name: string,
      config: {
        title?: string;
        description?: string;
        inputSchema?: InputArgs;
        outputSchema?: OutputArgs;
        annotations?: ToolAnnotations;
        icons?: Icon[];
        scopeChallenge?: ScopeChallengeHandler;
        _meta?: Record<string, unknown>;
      },
      cb: ToolCallback<InputArgs> | ToolCallback<InputArgs, OutputArgs>
    ): RegisteredTool
    ```

### `zod` (`4.6.7`)
- **Import:**
  ```ts
  import { z } from "zod";
  // or: import * as z from "zod/v4";
  ```
- `zod` v4 implements `StandardSchemaWithJSON` natively, so `z.object({...})` schemas pass directly to `McpServer.prototype.registerTool` without wrappers.
