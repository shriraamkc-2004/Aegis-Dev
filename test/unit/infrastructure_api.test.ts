/**
 * Aegis Enterprise Infrastructure Foundation — REST API & RBAC Integration Tests
 * Validates HTTP status codes, JWT authentication, RBAC role gating,
 * tenant isolation, and API payload schemas.
 */

import express from "express";
import request from "supertest";
import { infrastructureRouter } from "../../src/infrastructure/routes/infrastructure_routes.js";
import { demoStore } from "../../src/infrastructure/repositories/infrastructure_repository.js";
import { generateToken, type AuthUser } from "../../src/auth.js";

const app = express();
app.use(express.json());
app.use("/api/infrastructure", infrastructureRouter);

describe("Infrastructure REST API & RBAC Verification", () => {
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
  });

  describe("Authentication & RBAC Enforcement", () => {
    it("should return 401 Unauthorized when no Bearer token is provided", async () => {
      const res = await request(app).get("/api/infrastructure/sites");
      expect(res.status).toBe(401);
      expect(res.body.error).toMatch(/Authentication required/);
    });

    it("should allow soc_analyst and demo_viewer to read sites (GET)", async () => {
      // Seed a site
      demoStore.sites.push({
        id: demoStore.nextSiteId(),
        organization_id: 1,
        name: "Test Site",
        code: "SITE-01",
        site_type: "OFFICE",
        status: "ACTIVE",
        created_at: new Date(),
        updated_at: new Date(),
      });

      const resAnalyst = await request(app)
        .get("/api/infrastructure/sites")
        .set("Authorization", `Bearer ${analystToken}`);
      expect(resAnalyst.status).toBe(200);
      expect(resAnalyst.body).toHaveLength(1);

      const resViewer = await request(app)
        .get("/api/infrastructure/sites")
        .set("Authorization", `Bearer ${viewerToken}`);
      expect(resViewer.status).toBe(200);
      expect(resViewer.body).toHaveLength(1);
    });

    it("should deny demo_viewer from creating assets (POST) with 403 Forbidden", async () => {
      const res = await request(app)
        .post("/api/infrastructure/assets")
        .set("Authorization", `Bearer ${viewerToken}`)
        .send({
          name: "Unauthorized-Server",
          asset_type: "SERVER",
        });

      expect(res.status).toBe(403);
      expect(res.body.error).toMatch(/Access denied/);
    });

    it("should allow org_admin to create sites and assets", async () => {
      const siteRes = await request(app)
        .post("/api/infrastructure/sites")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({
          name: "Frankfurt Hub",
          code: "FRA-01",
          site_type: "DATACENTER",
        });

      expect(siteRes.status).toBe(201);
      expect(siteRes.body.name).toBe("Frankfurt Hub");
      expect(siteRes.body.organization_id).toBe(1);

      const assetRes = await request(app)
        .post("/api/infrastructure/assets")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({
          name: "Firewall-Primary",
          asset_type: "FIREWALL",
          asset_category: "FIREWALL",
          criticality: "CRITICAL",
          primary_ip: "10.100.0.1",
        });

      expect(assetRes.status).toBe(201);
      expect(assetRes.body.name).toBe("Firewall-Primary");
      expect(assetRes.body.criticality).toBe("CRITICAL");
    });
  });

  describe("API Data Validation", () => {
    it("should return 400 Bad Request on invalid IP format", async () => {
      const res = await request(app)
        .post("/api/infrastructure/assets")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({
          name: "Invalid-IP-Device",
          primary_ip: "not-an-ip",
        });

      expect(res.status).toBe(400);
      expect(res.body.error).toMatch(/Invalid primary IP address format/);
    });

    it("should return 400 Bad Request when creating a self-referential relationship", async () => {
      // Create an asset
      const assetRes = await request(app)
        .post("/api/infrastructure/assets")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({ name: "Single-Host", asset_type: "SERVER" });

      const assetId = assetRes.body.id;

      const relRes = await request(app)
        .post("/api/infrastructure/relationships")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({
          source_asset_id: assetId,
          target_asset_id: assetId,
          relationship_type: "CONNECTS_TO",
        });

      expect(relRes.status).toBe(400);
      expect(relRes.body.error).toMatch(
        /Self-referential asset relationships are not allowed/,
      );
    });
  });

  describe("Server-Side Tenant Isolation", () => {
    it("should not return Organization 1 assets when requested by Organization 999", async () => {
      // Admin in Org 1 creates an asset
      await request(app)
        .post("/api/infrastructure/assets")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({ name: "Org1-Confidential-Server", asset_type: "SERVER" });

      // Admin in Org 999 lists assets
      const resOther = await request(app)
        .get("/api/infrastructure/assets")
        .set("Authorization", `Bearer ${otherOrgToken}`);

      expect(resOther.status).toBe(200);
      expect(resOther.body.assets).toHaveLength(0);
      expect(resOther.body.total).toBe(0);
    });
  });

  describe("Topology Graph Endpoint", () => {
    it("should return graph nodes and edges via GET /api/infrastructure/topology", async () => {
      const a1 = await request(app)
        .post("/api/infrastructure/assets")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({ name: "Node-A", asset_type: "SWITCH" });

      const a2 = await request(app)
        .post("/api/infrastructure/assets")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({ name: "Node-B", asset_type: "SERVER" });

      await request(app)
        .post("/api/infrastructure/relationships")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({
          source_asset_id: a1.body.id,
          target_asset_id: a2.body.id,
          relationship_type: "CONNECTS_TO",
        });

      const topoRes = await request(app)
        .get("/api/infrastructure/topology")
        .set("Authorization", `Bearer ${analystToken}`);

      expect(topoRes.status).toBe(200);
      expect(topoRes.body.nodes).toHaveLength(2);
      expect(topoRes.body.edges).toHaveLength(1);
      expect(topoRes.body.metadata.total_nodes).toBe(2);
      expect(topoRes.body.metadata.total_edges).toBe(1);
    });
  });
});
