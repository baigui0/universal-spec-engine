# `universal-spec-engine`

**Hardened, deterministic Model Context Protocol (MCP) architecture & spec-driven verification engine across 8 software categories.**

`universal-spec-engine` enforces a gated 6-stage engineering lifecycle before and during code generation so AI coding agents never build against hallucinated APIs, vague requirements, or drifting files:

```text
DECODE ──▶ RESEARCH ──▶ INTERROGATE ──▶ BLUEPRINT ──▶ BUILD ──▶ VERIFY
```

- **8 Universal Software Categories:** Standalone Apps (`standalone_apps`), Game Engines / Mods / UGC (`game_engines_mods_ugc`), Creative / DCC Plugins (`creative_dcc_plugins`), Browser / IDE / Productivity Extensions (`browser_ide_extensions`), Bots / Automation (`bots_automation`), AI / Agents / ML (`ai_agents_ml`), Cloud / Infra / Libraries (`cloud_infra_libraries`), and Hardware / Embedded / IoT (`hardware_embedded_iot`).
- **Node.js `>=24.0.0` | ESM | Strict Zod v4 Contracts | Stdio MCP Transport**

---

## 60-Second Quickstart (`npx`)

Run directly with zero global installation:

```bash
npx -y universal-spec-engine --help
```

Add the MCP server to your client in under a minute:

### Claude Code

```bash
claude mcp add universal-spec-engine -- npx -y universal-spec-engine
```

Or project `.mcp.json`:

```json
{
  "mcpServers": {
    "universal-spec-engine": {
      "command": "npx",
      "args": ["-y", "universal-spec-engine"]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "universal-spec-engine": {
      "command": "npx",
      "args": ["-y", "universal-spec-engine"]
    }
  }
}
```

### Windsurf (`~/.codeium/windsurf/mcp_config.json`)

```json
{
  "mcpServers": {
    "universal-spec-engine": {
      "command": "npx",
      "args": ["-y", "universal-spec-engine"]
    }
  }
}
```

### VS Code Copilot MCP (`.vscode/mcp.json`)

```json
{
  "servers": {
    "universal-spec-engine": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "universal-spec-engine"]
    }
  }
}
```

### Gemini CLI (`~/.gemini/settings.json`)

```json
{
  "mcpServers": {
    "universal-spec-engine": {
      "command": "npx",
      "args": ["-y", "universal-spec-engine"]
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "universal-spec-engine": {
      "command": "npx",
      "args": ["-y", "universal-spec-engine"]
    }
  }
}
```

---

## CLI Options & State Storage

```text
universal-spec-engine [--data-dir <path> | --data-dir=<path>] [--help | -h] [--version | -v]
```

| Flag / Env Var | Description |
| --- | --- |
| `--data-dir <path>`, `--data-dir=<path>` | Explicit override for persisted project state directory |
| `SPEC_ENGINE_DATA_DIR` | Environment override (used when `--data-dir` is not supplied) |
| `-h`, `--help` | Print CLI usage, environment variables, and default OS storage paths |
| `-v`, `--version` | Print `universal-spec-engine 1.2.0` and exit |

**Data Directory Precedence** (never defaults to `process.cwd()`):
1. `--data-dir` CLI flag
2. `SPEC_ENGINE_DATA_DIR` environment variable
3. OS-standard user data directory:
   - **Windows:** `%LOCALAPPDATA%\universal-spec-engine` (fallback: `%USERPROFILE%\.universal-spec-engine`)
   - **macOS:** `~/Library/Application Support/universal-spec-engine`
   - **Linux / POSIX:** `$XDG_DATA_HOME/universal-spec-engine` (fallback: `~/.local/share/universal-spec-engine`)

> **Stdio Framing Guarantee:** `stdout` is strictly reserved for MCP JSON-RPC 2.0 frames. All CLI banners, help output, diagnostics, and errors are written exclusively to `stderr`.

---

## 11-Tool MCP Surface (`[0..10]`)

| # | Tool Name | Lifecycle Phase | Behavior | Purpose |
| --- | --- | --- | --- | --- |
| 0 | `init_project` | `DECODE` | Mutating | Create a project from a `DecodeContract` and return its UUIDv4 handle and gate status |
| 1 | `run_stack_research` | `DECODE -> RESEARCH` | Mutating | Verify stack candidates against live/docs/contract adapters and persist `VerifiedStackManifest` |
| 2 | `get_project_state` | Any | Read-only | Inspect persisted project state, hashes, `lastRuntimeVerification`, and current phase gate blockers |
| 3 | `get_role_panel` | Any | Read-only | Select a deterministic domain- & stack-adaptive senior engineering role panel |
| 4 | `resolve_blocking_issue` | `RESEARCH` | Mutating | Record an auditable resolution note (`>=10` chars) for a specific research blocker |
| 5 | `run_interrogation_round` | `RESEARCH -> INTERROGATE` | Mutating | Execute adaptive clarification rounds (1–3) via MCP Form Elicitation or manual fallback |
| 6 | `inspect_workspace` | Any (Brownfield) | Read-only | Traversal-safe scan across all 8 categories to detect manifests and recommend track |
| 7 | `compile_blueprint` | `INTERROGATE -> BLUEPRINT` | Mutating | Compile strict EARS requirements, OpenSpec deltas, `SPEC.md`, and `CONSTITUTION.md` |
| 8 | `compile_tasks` | `BLUEPRINT -> BUILD` | Mutating | Compile a cycle-free, wave-scheduled Kahn DAG (`TASKS.json` & `tasks.md`) with file ownership |
| 9 | `verify_build_conformance` | `VERIFY` | Read-only | Audit Git diff/files, symlinks, sensitive configs, root deps, and hygiene against locked contracts |
| 10 | `verify_runtime_execution` | `VERIFY` (Final Gate) | Mutating (Loopback) | Run allowlisted build/tests, boot on loopback, and verify Web UIs via zero-download Chromium/Chrome/Edge CDP |
| 11 | `spec_engine_status` | Any | Read-only | Report current tier mode (`free-local` vs `pro-cloud`), endpoint host, registered tools, and Pro setup |

> **Troubleshooting (`verify_runtime_execution`):** Launching headless Chrome/Edge inside an OS-restricted shell sandbox can fail with a Crashpad exit error. Run `universal-spec-engine` as a normal unsandboxed MCP server process.

---

## Optional Pro Cloud Tier

Layer 1 (`free-local`) works **100% offline with zero API keys**. If you have a Universal Spec Engine Pro subscription, add `USE_PRO_API_KEY` to your MCP client `env` block to unlock the remote Layer 2 Pro cloud tools (`pro_discover`, `pro_research`, `pro_compile`, `pro_assets`, `pro_verify`):

```json
{
  "mcpServers": {
    "universal-spec-engine": {
      "command": "npx",
      "args": ["-y", "universal-spec-engine"],
      "env": {
        "USE_PRO_API_KEY": "use_pro_your_api_key_here"
      }
    }
  }
}
```

- Optional `USE_PRO_ENDPOINT` overrides the default Pro cloud URL (`https://universal-spec-engine-pro.baiguibed.workers.dev/api/mcp`) for custom domains.
- Call `spec_engine_status` at any time to confirm `mode` (`free-local` vs `pro-cloud`) and registered tools without exposing your API key.

---

## Security & Determinism Guarantees

- **Minimal Supply Chain:** Strictly 2 runtime dependencies (`@modelcontextprotocol/server` and `zod`), zero unapproved transitive bloat.
- **SSRF & DNS-Rebinding Hardened HTTP Client:** HTTPS-only, strict host allowlists, DNS resolution IP filtering, manual redirect re-validation, bounded raw + decoded response streams, and per-request timeouts.
- **Pre-`JSON.parse()` Bounded OpenAPI / JSON Schema Parser:** Supports OpenAPI 3.0–3.2 and JSON Schema 2020-12 with structural depth/size/byte limits prior to parsing untrusted specs.
- **EARS & Markdown Injection Defense:** Validates all 6 EARS patterns, rejects vague qualifiers, strips dangerous HTML/URI schemes and host paths before compiling `SPEC.md` / `CONSTITUTION.md`.
- **Wave-Level Kahn DAG File Ownership:** Enforces cycle-free dependency ordering and non-overlapping file whitelists within parallel waves.
- **Lock-Free Read-Only Git Drift Verification:** Inspects workspace changes via `git` / filesystem checks without mutating the repository or creating lock files.
- **Closed-Loop Static + Live Runtime/UI Gate (`verify_build_conformance` -> `verify_runtime_execution`):** After static conformance passes, `verify_runtime_execution` runs a secret-stripped allowlisted build/test runner (`build`, `typecheck`, `lint`, `test`), boots the app strictly on loopback, and inspects Web UIs over raw CDP using zero-download Chromium/Chrome/Edge auto-discovery (with `401/403` auth and `/favicon.ico` tolerance), persisting `lastRuntimeVerification` in project state.

---

## 5-Layer Zero-Bypass Craft, OWASP Security & Deep CDP Verification Gates

For Web UI projects, `universal-spec-engine` automatically classifies a `craftTier` (`high-craft` | `functional` | `minimal`) from user intent and track so showcase/agency/landing builds receive full craft enforcement while dashboards/SaaS tools (`functional`) and simple/quick utility apps (`minimal`) are never falsely blocked:

1. **Layer 1 — Craft-Tier Routing & Non-Dev Interrogation (`run_interrogation_round`):** Selects visual archetypes (`product-stage`, `editorial-studio`, `interactive-engineering-lab`), enforces real user content or explicit `usePlaceholderCopy`, and locks craft/OWASP defaults.
2. **Layer 2 — Blueprint Craft, Asset & OWASP Security Lock (`compile_blueprint`):** Compiles `SPEC.md` (`Motion Choreography Table`, `public/` Visual Asset Plan, banned-cliché guards) and `CONSTITUTION.md` (`Craft Tier` lock + `Mandatory OWASP & Web Security Constitution`).
3. **Layer 3 — Multi-Milestone Vertical-Slice Task DAG (`compile_tasks`):** Enforces 4 sequential milestone waves for `high-craft` web builds and rejects single-pass stubs (`SHALLOW_BUILD_REJECTED`).
4. **Layer 4 — Static Import-Graph, Asset & OWASP Conformance (`verify_build_conformance`):** Audits dead/unimported packages (`DEAD_DEPENDENCY_UNIMPORTED`), real non-empty `public/` assets (`MISSING_VISUAL_ASSETS`), milestone task depth (`SHALLOW_MILESTONE_STUB`), anti-slop structures (`ANTI_SLOP_PARTICLE_CANVAS`, `ANTI_SLOP_STATIC_UI`), and OWASP violations (`OWASP_SECURITY_VIOLATION`) with exact `file:line` `fixDirectives`.
5. **Layer 5 — Live Deep CDP Craft, Reduced-Motion & Security-Header Probe (`verify_runtime_execution`):** Automatically activates `craftAudit` when `CONSTITUTION.md` locks High-Craft `web-ui` (and enforces OWASP security headers for `high-craft` & `functional` tiers), verifying:
   - **Typography & Font Readiness:** `document.fonts.status === "loaded"` and `h1` computed `fontSize >= 2.0x` body size.
   - **Multi-Step Scroll Choreography Delta:** Scrolls to `25%`, `50%`, and `85%` of `scrollHeight` awaiting animation frames, rejecting shallow static pages (`scrollHeight < innerHeight * 2.2`) or zero bounding-box/`transform`/`opacity` progression.
   - **Reduced-Motion Safety (`Emulation.setEmulatedMedia`):** Emulates `prefers-reduced-motion: reduce` and fails if primary content elements remain stuck at `opacity: 0` or `visibility: hidden`.
   - **Media & OWASP Security Header Audit:** Confirms visible `<img>` elements load cleanly (`complete && naturalWidth > 0`) and inspects main-document headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Content-Security-Policy`, and frame protection), exposing structured `visualCraftTelemetry` and `securityHeadersAudit`.

---

## Development & Release Verification

```bash
npm run typecheck
npm run build
npm run audit:static
npm test
npm pack --dry-run
```
