import { describe, expect, it } from "vitest";
import {
  DecodeDomainSchema,
  type DecodeDomain,
  type ProjectState
} from "../src/core/contracts.js";
import {
  RolePanelError,
  getBuiltInRoleById,
  listBuiltInRoleIndex,
  selectRolePanel,
  type RoleSummary,
  type SelectedRoleFull
} from "../src/core/roles.js";

function makeProjectState(overrides?: Partial<ProjectState>): ProjectState {
  return {
    schemaVersion: 1,
    projectHandle: "11111111-1111-4111-8111-111111111111",
    currentPhase: "DECODE",
    createdAt: "2026-12-27T12:00:00.000Z",
    updatedAt: "2026-12-27T12:00:00.000Z",
    decode: {
      goal: "Build a reliable engineering specification",
      domain: "web_app",
      targetPlatforms: ["node"],
      stackCandidates: [{ ecosystem: "npm", name: "zod", version: "4.6.7" }]
    },
    history: [
      {
        from: null,
        to: "DECODE",
        timestamp: "2026-12-27T12:00:00.000Z"
      }
    ],
    ...overrides
  };
}

describe("Built-in Role Catalog & Progressive Disclosure", () => {
  it("lists all 10 built-in roles deterministically sorted by id", () => {
    const index = listBuiltInRoleIndex();
    expect(index.schemaVersion).toBe(1);
    expect(index.totalRoles).toBe(10);
    expect(index.roles).toHaveLength(10);

    const ids = index.roles.map((r) => r.id);
    const sortedIds = [...ids].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    expect(ids).toEqual(sortedIds);

    for (const entry of index.roles) {
      expect(entry.antiPatternCount).toBeGreaterThan(0);
      expect(entry.mustAskDomainCount).toBeGreaterThan(0);
      expect(entry.verificationGateCount).toBeGreaterThan(0);
    }
  });

  it("maps every DecodeDomain exhaustively to 3-5 concrete roles including adversarial-qa-lead", () => {
    const domains: readonly DecodeDomain[] = DecodeDomainSchema.options;
    expect(domains.length).toBe(9);

    for (const domain of domains) {
      const state = makeProjectState({
        decode: {
          goal: `Build a ${domain} project`,
          domain,
          targetPlatforms: ["node"],
          stackCandidates: [{ ecosystem: "npm", name: "zod", version: "4.6.7" }]
        }
      });

      const panel = selectRolePanel(state, { detailLevel: "full" });
      expect(panel.domain).toBe(domain);
      expect(panel.totalAvailableRoles).toBe(10);
      expect(panel.roles.length).toBeGreaterThanOrEqual(3);
      expect(panel.roles.length).toBeLessThanOrEqual(5);

      const roleIds = panel.roles.map((r) => r.id);
      expect(roleIds).toContain("adversarial-qa-lead");

      for (const role of panel.roles as SelectedRoleFull[]) {
        expect(role.mission.length).toBeGreaterThan(0);
        expect(role.antiPatterns.length).toBeGreaterThan(0);
        expect(role.mustAskDomains.length).toBeGreaterThan(0);
        expect(role.verificationGates.length).toBeGreaterThan(0);
      }
    }
  });

  it("applies stack overlays for modrinth and huggingface candidates", () => {
    const modState = makeProjectState({
      decode: {
        goal: "Build a CLI helper for Fabric mods",
        domain: "cli_tool",
        targetPlatforms: ["node"],
        stackCandidates: [{ ecosystem: "modrinth", name: "fabric-api" }]
      }
    });
    const modPanel = selectRolePanel(modState, { detailLevel: "index" });
    expect(modPanel.roles.map((r) => r.id)).toContain("game-mod-engineer");

    const hfState = makeProjectState({
      decode: {
        goal: "Build a local model runner",
        domain: "other",
        targetPlatforms: ["linux"],
        stackCandidates: [{ ecosystem: "huggingface", name: "Qwen/Qwen2.5-0.5B" }]
      }
    });
    const hfPanel = selectRolePanel(hfState, { detailLevel: "index" });
    expect(hfPanel.roles.map((r) => r.id)).toContain("ai-agent-security-architect");
    expect(hfPanel.roles.map((r) => r.id)).toContain("desktop-native-engineer");
  });

  it("elevates supply-chain-appsec-auditor to critical when research is pending or has unresolved blockers", () => {
    const pendingState = makeProjectState();
    const pendingPanel = selectRolePanel(pendingState, { detailLevel: "index" });
    const pendingAuditor = pendingPanel.roles.find((r) => r.id === "supply-chain-appsec-auditor");
    expect(pendingAuditor).toBeDefined();
    expect(pendingAuditor?.priority).toBe("critical");
    expect(pendingAuditor?.whySelected).toContain("live research pending");

    const blockedState = makeProjectState({
      currentPhase: "RESEARCH",
      research: {
        manifestHash: "a".repeat(64),
        verifiedAt: "2026-12-27T12:05:00.000Z",
        adaptersRun: ["deps-dev", "osv", "endoflife"],
        blockingIssues: [
          {
            id: "vulnerable:npm:lodash@4.17.20",
            severity: "critical",
            category: "vulnerable",
            target: "npm:lodash@4.17.20",
            message: "Known vulnerability",
            resolved: false
          },
          {
            id: "eol:runtime:nodejs@18",
            severity: "high",
            category: "eol",
            target: "runtime:nodejs@18",
            message: "Reached EOL",
            resolved: false
          }
        ]
      }
    });
    const blockedPanel = selectRolePanel(blockedState, { detailLevel: "index" });
    const blockedAuditor = blockedPanel.roles.find((r) => r.id === "supply-chain-appsec-auditor");
    expect(blockedAuditor).toBeDefined();
    expect(blockedAuditor?.priority).toBe("critical");
    expect(blockedAuditor?.whySelected).toContain("eol");
    expect(blockedAuditor?.whySelected).toContain("vulnerable");
  });

  it("supports progressive disclosure (index vs full) and deterministic panelHash", () => {
    const state = makeProjectState();
    const indexPanel = selectRolePanel(state, { detailLevel: "index" });
    const fullPanel = selectRolePanel(state, { detailLevel: "full" });

    expect(indexPanel.detailLevel).toBe("index");
    expect(fullPanel.detailLevel).toBe("full");

    const firstSummary = indexPanel.roles[0] as RoleSummary & Record<string, unknown>;
    expect(firstSummary["antiPatterns"]).toBeUndefined();
    expect(firstSummary["verificationGates"]).toBeUndefined();
    expect(firstSummary.antiPatternCount).toBeGreaterThan(0);

    const firstFull = fullPanel.roles[0] as SelectedRoleFull;
    expect(firstFull.antiPatterns.length).toBeGreaterThan(0);
    expect(firstFull.verificationGates.length).toBeGreaterThan(0);

    // Determinism across repeated calls and reordered roleIds
    const filterA = selectRolePanel(state, {
      detailLevel: "full",
      roleIds: ["adversarial-qa-lead", "web-systems-architect"]
    });
    const filterB = selectRolePanel(state, {
      detailLevel: "full",
      roleIds: ["web-systems-architect", "adversarial-qa-lead", "web-systems-architect"]
    });
    expect(filterA.panelHash).toBe(filterB.panelHash);
    expect(filterA.roles).toEqual(filterB.roles);
  });

  it("rejects prototype keys and unknown roleIds cleanly without mutating catalog", () => {
    expect(getBuiltInRoleById("__proto__")).toBeUndefined();
    expect(getBuiltInRoleById("constructor")).toBeUndefined();
    expect(getBuiltInRoleById("toString")).toBeUndefined();
    expect(getBuiltInRoleById("../evil")).toBeUndefined();

    const spec = getBuiltInRoleById("game-mod-engineer");
    expect(spec).toBeDefined();
    spec?.antiPatterns.push("mutated-entry");
    const specAgain = getBuiltInRoleById("game-mod-engineer");
    expect(specAgain?.antiPatterns).not.toContain("mutated-entry");

    const state = makeProjectState();
    expect(() =>
      selectRolePanel(state, { roleIds: ["nonexistent-role"] })
    ).toThrowError(RolePanelError);

    try {
      selectRolePanel(state, { roleIds: ["__proto__"] });
    } catch (err: unknown) {
      expect(err).toBeInstanceOf(RolePanelError);
      expect((err as RolePanelError).code).toBe("UNKNOWN_ROLE");
    }
  });
});
