/**
 * Aegis Phase 5 — Network Intelligence REST API & RBAC Integration Tests
 */

import express from "express";
import request from "supertest";
import { networkRouter } from "../../src/network/routes/network_routes.js";
import { generateToken, type AuthUser } from "../../src/auth.js";
import { demoStore } from "../../src/infrastructure/repositories/infrastructure_repository.js";
import { FlowAnalyticsEngine } from "../../src/network/analytics/flow_analytics_engine.js";
import { FlowNormalizer } from "../../src/network/decoders/flow_normalizer.js";
import { TrafficBaselineService } from "../../src/network/analytics/traffic_baseline_service.js";
import { NetworkSimulator } from "../../src/network/demo/network_simulator.js";

const app = express();
app.use(express.json());
app.use("/api/network", networkRouter);

describe("Network REST API & RBAC Verification", () => {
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
    role: "demo_viewer",
    organization_id: 1,
    mode: "demo",
  };

  const otherOrgUser: AuthUser = {
    id: 4,
    username: "other_org_user",
    role: "org_admin",
    organization_id: 999,
    mode: "org",
  };

  const adminToken = generateToken(adminUser);
  const analystToken = generateToken(analystUser);
  const viewerToken = generateToken(viewerUser);
  const otherOrgToken = generateToken(otherOrgUser);

  beforeEach(() => {
    demoStore.reset();
    FlowAnalyticsEngine.reset();
    TrafficBaselineService.reset();
    NetworkSimulator.reset();
  });

  describe("Authentication & RBAC Enforcement", () => {
    it("should return 401 Unauthorized when no token is provided", async () => {
      const res = await request(app).get("/api/network/flows");
      expect(res.status).toBe(401);
    });

    it("should allow analyst and viewer to read flows and top talkers", async () => {
      // Ingest a test flow for Org 1
      const flow = FlowNormalizer.normalizeRawRecord(
        1,
        "exp-1",
        "col-1",
        "10.0.0.1",
        "10.0.0.2",
        80,
        80,
        6,
        1000,
        1,
        100,
        1,
      );
      if (flow) FlowAnalyticsEngine.ingestFlows([flow]);

      const res = await request(app)
        .get("/api/network/flows")
        .set("Authorization", `Bearer ${analystToken}`);

      expect(res.status).toBe(200);
      expect(res.body.flows.length).toBeGreaterThanOrEqual(1);

      const topRes = await request(app)
        .get("/api/network/flows/top-talkers")
        .set("Authorization", `Bearer ${viewerToken}`);

      expect(topRes.status).toBe(200);
      expect(topRes.body.top_sources).toBeDefined();
    });

    it("should allow org_admin to create flow exporters and deny viewer", async () => {
      // Viewer should be denied (403 Forbidden)
      const resDenied = await request(app)
        .post("/api/network/exporters")
        .set("Authorization", `Bearer ${viewerToken}`)
        .send({
          exporter_id: "test-exp",
          management_ip: "10.0.0.1",
          protocol: "NETFLOW_V9",
        });

      expect(resDenied.status).toBe(403);

      // Admin should be allowed (201 Created)
      const resAdmin = await request(app)
        .post("/api/network/exporters")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({
          exporter_id: "test-exp",
          management_ip: "10.0.0.1",
          protocol: "NETFLOW_V9",
        });

      expect(resAdmin.status).toBe(201);
      expect(resAdmin.body.exporter_id).toBe("test-exp");
    });
  });

  describe("Tenant Isolation", () => {
    it("should not return Org 1 flows to Org 999", async () => {
      const flow1 = FlowNormalizer.normalizeRawRecord(
        1,
        "exp-1",
        "col-1",
        "10.1.1.1",
        "10.1.1.2",
        80,
        80,
        6,
        1000,
        1,
        100,
        1,
      );
      if (flow1) FlowAnalyticsEngine.ingestFlows([flow1]);

      const resOrg999 = await request(app)
        .get("/api/network/flows")
        .set("Authorization", `Bearer ${otherOrgToken}`);

      expect(resOrg999.status).toBe(200);
      expect(resOrg999.body.flows).toHaveLength(0);
    });
  });

  describe("Deterministic Demo Scenarios Endpoint", () => {
    it("should execute Scenario 1 (Traffic Spike) via POST /api/network/demo/scenario/1", async () => {
      const res = await request(app)
        .post("/api/network/demo/scenario/1")
        .set("Authorization", `Bearer ${analystToken}`);

      expect(res.status).toBe(200);
      expect(res.body.scenario).toContain("Traffic Spike");
      expect(res.body.success).toBe(true);
    });

    it("should execute Scenario 2 (Interface Saturation) via POST /api/network/demo/scenario/2", async () => {
      const res = await request(app)
        .post("/api/network/demo/scenario/2")
        .set("Authorization", `Bearer ${analystToken}`);

      expect(res.status).toBe(200);
      expect(res.body.scenario).toContain("Interface Saturation");
      expect(res.body.success).toBe(true);
    });

    it("should execute Scenario 3 (New Communication) via POST /api/network/demo/scenario/3", async () => {
      const res = await request(app)
        .post("/api/network/demo/scenario/3")
        .set("Authorization", `Bearer ${analystToken}`);

      expect(res.status).toBe(200);
      expect(res.body.scenario).toContain("New Communication");
      expect(res.body.success).toBe(true);
    });

    it("should execute Scenario 4 (Core Switch Failure Cascade) via POST /api/network/demo/scenario/4", async () => {
      const res = await request(app)
        .post("/api/network/demo/scenario/4")
        .set("Authorization", `Bearer ${analystToken}`);

      expect(res.status).toBe(200);
      expect(res.body.scenario).toContain("Core Switch Failure");
      expect(res.body.success).toBe(true);
      expect(res.body.details.affected_count).toBeGreaterThanOrEqual(35);
    });

    it("should execute Scenario 5 (Topology Change) via POST /api/network/demo/scenario/5", async () => {
      const res = await request(app)
        .post("/api/network/demo/scenario/5")
        .set("Authorization", `Bearer ${analystToken}`);

      expect(res.status).toBe(200);
      expect(res.body.scenario).toContain("Topology Change");
      expect(res.body.success).toBe(true);
    });

    it("should execute Scenario 6 (Recovery) via POST /api/network/demo/scenario/6", async () => {
      // First ensure Scenario 4 was run to establish the failure incident
      await request(app)
        .post("/api/network/demo/scenario/4")
        .set("Authorization", `Bearer ${analystToken}`);

      const res = await request(app)
        .post("/api/network/demo/scenario/6")
        .set("Authorization", `Bearer ${analystToken}`);

      expect(res.status).toBe(200);
      expect(res.body.scenario).toContain("Recovery");
      expect(res.body.success).toBe(true);
    });
  });
});
