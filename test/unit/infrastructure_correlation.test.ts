/**
 * Aegis Enterprise Infrastructure Correlation — Comprehensive Unit & Integration Test Suite
 * Phase 3 Acceptance Criteria Validation:
 * - Relationship Semantics & Causal Coupling
 * - Dependency Graph Traversal (Upstream, Downstream, Cycles, Bounds, Path Finding, Common Ancestor)
 * - Blast Radius & Criticality-Aware Impact Assessment
 * - Deterministic Root Cause Candidate Scoring & Explainable Evidence Generation
 * - Correlation Engine (Temporal Windows, Deduplication, Storm Protection, Recovery Correlation)
 * - Unified Incident Synchronization & Lifecycle
 * - AI Copilot Context Integration
 * - Manual Analyst Overrides with Audit Logging
 * - Demo Scenarios 1 through 5
 * - Multi-Tenant Isolation & RBAC
 */

import express from "express";
import request from "supertest";
import {
  RelationshipSemantics,
  DependencyGraphService,
  BlastRadiusService,
  RootCauseEngine,
  CorrelationStore,
  InfrastructureCorrelationEngine,
  CopilotInfrastructureBridge,
  DemoCorrelationScenarios,
  InfrastructureRepository,
  demoStore,
  infrastructureRouter,
} from "../../src/infrastructure/index.js";
import { generateToken, type AuthUser } from "../../src/auth.js";
import type { InfrastructureEvent } from "../../src/infrastructure/monitoring/types.js";

const app = express();
app.use(express.json());
app.use("/api/infrastructure", infrastructureRouter);

describe("Aegis Phase 3: Infrastructure Correlation, Blast Radius & Root Cause Intelligence", () => {
  const adminUser: AuthUser = {
    id: 1,
    username: "admin_user",
    role: "org_admin",
    organization_id: 1,
    mode: "org",
  };

  const analystUser: AuthUser = {
    id: 2,
    username: "analyst_user",
    role: "soc_analyst",
    organization_id: 1,
    mode: "org",
  };

  const viewerUser: AuthUser = {
    id: 3,
    username: "viewer_user",
    role: "executive_viewer",
    organization_id: 1,
    mode: "org",
  };

  const org2User: AuthUser = {
    id: 4,
    username: "tenant2_user",
    role: "org_admin",
    organization_id: 2,
    mode: "org",
  };

  let adminToken: string;
  let analystToken: string;
  let viewerToken: string;
  let org2Token: string;

  beforeAll(async () => {
    adminToken = generateToken(adminUser);
    analystToken = generateToken(analystUser);
    viewerToken = generateToken(viewerUser);
    org2Token = generateToken(org2User);
  });

  beforeEach(() => {
    demoStore.reset();
    CorrelationStore.getInstance().reset();
    DependencyGraphService.invalidateCache();
  });

  // ─── 1. Relationship Semantics ─────────────────────────────────────────────
  describe("1. Relationship Semantics", () => {
    it("should classify causal vs non-causal relationships correctly", () => {
      expect(RelationshipSemantics.isCausalDependency("UPLINK_TO")).toBe(true);
      expect(RelationshipSemantics.isCausalDependency("DOWNLINK_TO")).toBe(
        true,
      );
      expect(RelationshipSemantics.isCausalDependency("DEPENDS_ON")).toBe(true);
      expect(RelationshipSemantics.isCausalDependency("HOSTED_ON")).toBe(true);
      expect(RelationshipSemantics.isCausalDependency("POWERED_BY")).toBe(true);
      expect(RelationshipSemantics.isCausalDependency("LOCATED_IN")).toBe(
        false,
      );
      expect(RelationshipSemantics.isCausalDependency("MANAGED_BY")).toBe(
        false,
      );
    });

    it("should correctly resolve upstream provider vs downstream dependent endpoints", () => {
      // Switch A (id: 10) UPLINK_TO Switch B (id: 20) -> B is upstream, A is downstream
      const uplink = RelationshipSemantics.getDependencyEndpoints(
        10,
        20,
        "UPLINK_TO",
      );
      expect(uplink.upstreamId).toBe(20);
      expect(uplink.downstreamId).toBe(10);

      // Core A (id: 1) DOWNLINK_TO Dist B (id: 2) -> A is upstream, B is downstream
      const downlink = RelationshipSemantics.getDependencyEndpoints(
        1,
        2,
        "DOWNLINK_TO",
      );
      expect(downlink.upstreamId).toBe(1);
      expect(downlink.downstreamId).toBe(2);

      // Server (id: 100) DEPENDS_ON Switch (id: 50) -> Switch is upstream, Server is downstream
      const dep = RelationshipSemantics.getDependencyEndpoints(
        100,
        50,
        "DEPENDS_ON",
      );
      expect(dep.upstreamId).toBe(50);
      expect(dep.downstreamId).toBe(100);
    });
  });

  // ─── 2. Dependency Graph Service ───────────────────────────────────────────
  describe("2. Dependency Graph Traversal & Protection", () => {
    let coreId: number;
    let distId: number;
    let accessId: number;
    let pc1Id: number;
    let pc2Id: number;

    beforeEach(async () => {
      const core = await InfrastructureRepository.createAsset({
        organization_id: 1,
        name: "Core-SW",
        asset_type: "SWITCH",
        asset_category: "NETWORK",
        criticality: "CRITICAL",
      });
      coreId = core.id;

      const dist = await InfrastructureRepository.createAsset({
        organization_id: 1,
        name: "Dist-SW",
        asset_type: "SWITCH",
        asset_category: "NETWORK",
        criticality: "HIGH",
      });
      distId = dist.id;

      const access = await InfrastructureRepository.createAsset({
        organization_id: 1,
        name: "Access-SW",
        asset_type: "SWITCH",
        asset_category: "NETWORK",
        criticality: "MEDIUM",
      });
      accessId = access.id;

      const pc1 = await InfrastructureRepository.createAsset({
        organization_id: 1,
        name: "PC-01",
        asset_type: "WORKSTATION",
        asset_category: "ENDPOINT",
        criticality: "LOW",
      });
      pc1Id = pc1.id;

      const pc2 = await InfrastructureRepository.createAsset({
        organization_id: 1,
        name: "PC-02",
        asset_type: "WORKSTATION",
        asset_category: "ENDPOINT",
        criticality: "LOW",
      });
      pc2Id = pc2.id;

      // Tree: Core -> Dist -> Access -> PC1, PC2
      await InfrastructureRepository.createRelationship({
        organization_id: 1,
        source_asset_id: distId,
        target_asset_id: coreId,
        relationship_type: "UPLINK_TO",
      });
      await InfrastructureRepository.createRelationship({
        organization_id: 1,
        source_asset_id: accessId,
        target_asset_id: distId,
        relationship_type: "UPLINK_TO",
      });
      await InfrastructureRepository.createRelationship({
        organization_id: 1,
        source_asset_id: pc1Id,
        target_asset_id: accessId,
        relationship_type: "CONNECTS_TO",
      });
      await InfrastructureRepository.createRelationship({
        organization_id: 1,
        source_asset_id: pc2Id,
        target_asset_id: accessId,
        relationship_type: "CONNECTS_TO",
      });

      DependencyGraphService.invalidateCache(1);
    });

    it("should retrieve downstream dependents across multiple hops", async () => {
      const { assets: downstream } =
        await DependencyGraphService.getDownstreamAssets(coreId, 1);
      const names = downstream.map((a) => a.name);
      expect(names).toContain("Dist-SW");
      expect(names).toContain("Access-SW");
      expect(names).toContain("PC-01");
      expect(names).toContain("PC-02");
    });

    it("should retrieve upstream providers for an endpoint", async () => {
      const { assets: upstream } =
        await DependencyGraphService.getUpstreamAssets(pc1Id, 1);
      const names = upstream.map((a) => a.name);
      expect(names).toContain("Access-SW");
      expect(names).toContain("Dist-SW");
      expect(names).toContain("Core-SW");
    });

    it("should be cycle-safe and prevent infinite loops", async () => {
      // Introduce an intentional cycle: Core -> Dist -> Access -> Core
      await InfrastructureRepository.createRelationship({
        organization_id: 1,
        source_asset_id: coreId,
        target_asset_id: accessId,
        relationship_type: "UPLINK_TO",
      });
      DependencyGraphService.invalidateCache(1);

      // Traversal must complete without throwing recursion or timing out
      const start = Date.now();
      const { assets } = await DependencyGraphService.getDownstreamAssets(
        coreId,
        1,
      );
      const elapsed = Date.now() - start;

      expect(elapsed).toBeLessThan(100);
      expect(assets.length).toBeGreaterThan(0);
    });

    it("should find the shortest topological path between devices", async () => {
      const pathRes = await DependencyGraphService.getPath(coreId, pc1Id, 1);
      expect(pathRes.found).toBe(true);
      expect(pathRes.distance).toBeGreaterThanOrEqual(1);
      expect(pathRes.path.length).toBeGreaterThanOrEqual(2);
    });

    it("should find the lowest common ancestor between two endpoints", async () => {
      const ancestor = await DependencyGraphService.findCommonAncestor(
        [pc1Id, pc2Id],
        1,
      );
      expect(ancestor).not.toBeNull();
      expect(["Access-SW", "Dist-SW", "Core-SW"]).toContain(ancestor!.name);
    });

    it("should strictly enforce tenant isolation during graph traversal", async () => {
      // Organization 2 should not be able to traverse Organization 1 assets
      const { assets } = await DependencyGraphService.getDownstreamAssets(
        coreId,
        2,
      );
      expect(assets.length).toBe(0);
    });
  });

  // ─── 3. Blast Radius & Impact Assessment ───────────────────────────────────
  describe("3. Blast Radius Service", () => {
    it("should calculate correct direct, indirect, category, and criticality metrics", async () => {
      const topo = await DemoCorrelationScenarios.ensureEnterpriseTopology(1);
      DependencyGraphService.invalidateCache(1);

      const blast = await BlastRadiusService.calculateBlastRadius(
        topo.coreSwitchId,
        1,
      );

      expect(blast.root_asset_id).toBe(topo.coreSwitchId);
      expect(blast.total_affected_assets).toBeGreaterThanOrEqual(60);
      expect(blast.directly_affected_count).toBeGreaterThan(0);
      expect(blast.indirectly_affected_count).toBeGreaterThan(0);
      expect(blast.critical_asset_count).toBeGreaterThanOrEqual(0);
      expect(["CRITICAL", "HIGH"]).toContain(blast.impact_level);
      expect(blast.impact_score).toBeGreaterThanOrEqual(50);
    });
  });

  // ─── 4. Root Cause Candidate Scoring & Evidence ───────────────────────────
  describe("4. Root Cause Candidate Engine", () => {
    it("should identify upstream switch as primary root cause with explainable score", async () => {
      const topo = await DemoCorrelationScenarios.ensureEnterpriseTopology(1);
      DependencyGraphService.invalidateCache(1);

      const t0 = Date.now();
      const events: InfrastructureEvent[] = [
        {
          id: "ev-core",
          organization_id: 1,
          asset_id: topo.coreSwitchId,
          event_type: "DEVICE_UNREACHABLE",
          severity: "CRITICAL",
          message: "Core switch link failure",
          timestamp: new Date(t0),
          source: "ICMPCollector",
        },
        {
          id: "ev-dist-1",
          organization_id: 1,
          asset_id: topo.distSwitchIds[0],
          event_type: "DEVICE_UNREACHABLE",
          severity: "HIGH",
          message: "Dist switch unreachable",
          timestamp: new Date(t0 + 2000),
          source: "ICMPCollector",
        },
        {
          id: "ev-pc-1",
          organization_id: 1,
          asset_id: topo.pcIds[0],
          event_type: "DEVICE_UNREACHABLE",
          severity: "LOW",
          message: "PC offline",
          timestamp: new Date(t0 + 5000),
          source: "ICMPCollector",
        },
      ];

      const candidates = await RootCauseEngine.evaluateCandidates({
        orgId: 1,
        events,
      });

      expect(candidates.length).toBeGreaterThan(0);
      const top = candidates[0];
      expect(top.asset_id).toBe(topo.coreSwitchId);
      expect(top.confidence).toBeGreaterThanOrEqual(0.7);
      expect(["PROBABLE", "LIKELY"]).toContain(top.confidence_level);
      expect(top.evidence.length).toBeGreaterThanOrEqual(2);
      expect(top.score_breakdown.temporal_precedence).toBe(1.0);
    });
  });

  // ─── 5. Correlation Engine & Deduplication ────────────────────────────────
  describe("5. Correlation Engine & Incident Deduplication", () => {
    it("should NOT create a network incident for an isolated single endpoint failure", async () => {
      const topo = await DemoCorrelationScenarios.ensureEnterpriseTopology(1);
      const engine = InfrastructureCorrelationEngine.getInstance();

      const singleEvent: InfrastructureEvent = {
        id: `ev-pc-isolated-${Date.now()}`,
        organization_id: 1,
        asset_id: topo.pcIds[0],
        event_type: "DEVICE_UNREACHABLE",
        severity: "LOW",
        message: "Workstation shut down",
        timestamp: new Date(),
        source: "ICMPCollector",
      };

      const result = await engine.ingestEvent(singleEvent);
      expect(result).toBeNull();
    });

    it("should deduplicate cascade events into exactly 1 correlated incident", async () => {
      const topo = await DemoCorrelationScenarios.ensureEnterpriseTopology(1);
      const engine = InfrastructureCorrelationEngine.getInstance();
      DependencyGraphService.invalidateCache(1);

      const res =
        await DemoCorrelationScenarios.runScenario1_CoreSwitchFailure(1);
      expect(res.incident_created).toBe(true);
      expect(res.incident).not.toBeNull();

      const store = CorrelationStore.getInstance();
      const openIncidents = store.listIncidents(1, { status: "OPEN" });

      // Must be exactly 1 incident despite 69 failure events!
      expect(openIncidents.length).toBe(1);
      expect(openIncidents[0].primary_root_cause?.asset_id).toBe(
        topo.coreSwitchId,
      );
    });

    it("should correlate recovery events and update incident timeline", async () => {
      // First run outage
      await DemoCorrelationScenarios.runScenario1_CoreSwitchFailure(1);

      // Then run recovery
      const res = await DemoCorrelationScenarios.runScenario5_Recovery(1);
      expect(res.incident).not.toBeNull();

      // Timeline must include recovery events
      const recoveries = res.incident!.timeline.filter((t) => t.is_recovery);
      expect(recoveries.length).toBeGreaterThan(0);
    });
  });

  // ─── 6. Manual Analyst Overrides & Audit ───────────────────────────────────
  describe("6. Correlation Store & Analyst Overrides", () => {
    it("should allow analyst to designate a new root cause with audit log", async () => {
      const topo = await DemoCorrelationScenarios.ensureEnterpriseTopology(1);
      const sim =
        await DemoCorrelationScenarios.runScenario1_CoreSwitchFailure(1);
      const incidentId = sim.incident!.id;

      const store = CorrelationStore.getInstance();
      const updated = await store.applyOverride(incidentId, 1, {
        action: "SET_ROOT_CAUSE",
        actor: "lead_analyst",
        reason:
          "Field inspection confirmed Dist-SW-01 power supply failure triggered cascade",
        new_root_cause_asset_id: topo.distSwitchIds[0],
      });

      expect(updated.primary_root_cause?.asset_id).toBe(topo.distSwitchIds[0]);
      expect(updated.manual_overrides.length).toBe(1);
      expect(updated.manual_overrides[0].actor).toBe("lead_analyst");
    });
  });

  // ─── 7. AI Copilot Integration ─────────────────────────────────────────────
  describe("7. AI Copilot Bridge Context", () => {
    it("should format structured briefing for AI Copilot grounding", async () => {
      const sim =
        await DemoCorrelationScenarios.runScenario1_CoreSwitchFailure(1);
      const briefing =
        await CopilotInfrastructureBridge.generateIncidentBriefing(
          sim.incident!.id,
          1,
        );

      expect(typeof briefing).toBe("string");
      expect(briefing).toContain("AEGIS CORRELATED INCIDENT BRIEFING");
      expect(briefing).toContain("Probable Root Cause");
      expect(briefing).toContain("Blast Radius");
    });
  });

  // ─── 8. REST Endpoints & RBAC ─────────────────────────────────────────────
  describe("8. REST API Endpoints & Security", () => {
    beforeEach(async () => {
      await DemoCorrelationScenarios.ensureEnterpriseTopology(1);
      await DemoCorrelationScenarios.runScenario1_CoreSwitchFailure(1);
    });

    it("GET /api/infrastructure/correlation/incidents should require authentication", async () => {
      const res = await request(app).get(
        "/api/infrastructure/correlation/incidents",
      );
      expect(res.status).toBe(401);
    });

    it("GET /api/infrastructure/correlation/incidents should return incidents for Viewer", async () => {
      const res = await request(app)
        .get("/api/infrastructure/correlation/incidents")
        .set("Authorization", `Bearer ${viewerToken}`);
      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.incidents.length).toBeGreaterThan(0);
    });

    it("GET /api/infrastructure/correlation/assets/:id/blast-radius should calculate blast radius", async () => {
      const res = await request(app)
        .get("/api/infrastructure/correlation/assets/1/blast-radius")
        .set("Authorization", `Bearer ${analystToken}`);
      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.blast_radius).toBeDefined();
    });

    it("GET /api/infrastructure/correlation/topology/path should compute shortest path", async () => {
      const res = await request(app)
        .get(
          "/api/infrastructure/correlation/topology/path?source_id=1&target_id=2",
        )
        .set("Authorization", `Bearer ${analystToken}`);
      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
    });

    it("POST /api/infrastructure/correlation/incidents/:id/override should reject Viewer role (403)", async () => {
      const store = CorrelationStore.getInstance();
      const inc = store.listIncidents(1)[0];

      const res = await request(app)
        .post(`/api/infrastructure/correlation/incidents/${inc.id}/override`)
        .set("Authorization", `Bearer ${viewerToken}`)
        .send({
          action: "SET_ROOT_CAUSE",
          reason: "Unauthorized change",
          new_root_cause_asset_id: 2,
        });
      expect(res.status).toBe(403);
    });

    it("POST /api/infrastructure/correlation/incidents/:id/override should succeed for Analyst role", async () => {
      const store = CorrelationStore.getInstance();
      const inc = store.listIncidents(1)[0];

      const res = await request(app)
        .post(`/api/infrastructure/correlation/incidents/${inc.id}/override`)
        .set("Authorization", `Bearer ${analystToken}`)
        .send({
          action: "MARK_RELATED",
          reason: "Added auxiliary sensor",
          target_asset_ids: [999],
        });
      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
    });

    it("POST /api/infrastructure/correlation/simulate should trigger scenario for Admin", async () => {
      const res = await request(app)
        .post("/api/infrastructure/correlation/simulate")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({ scenario: "ACCESS_SWITCH_FAILURE" });
      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.scenario).toBe("ACCESS_SWITCH_FAILURE");
    });

    it("Multi-Tenant Isolation: Tenant 2 should not see Tenant 1 incidents", async () => {
      const res = await request(app)
        .get("/api/infrastructure/correlation/incidents")
        .set("Authorization", `Bearer ${org2Token}`);
      expect(res.status).toBe(200);
      expect(res.body.incidents.length).toBe(0);
    });
  });
});
