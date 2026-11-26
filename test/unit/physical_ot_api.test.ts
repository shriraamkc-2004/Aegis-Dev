/**
 * Phase 6 Test Suite: Physical Security & OT/SCADA REST API & Tenant Isolation
 */

import express from "express";
import request from "supertest";
import { infrastructureRouter } from "../../src/infrastructure/routes/infrastructure_routes.js";
import { generateToken, type AuthUser } from "../../src/auth.js";

const app = express();
app.use(express.json());
app.use("/api/infrastructure", infrastructureRouter);

describe("Phase 6: Physical Security & OT/SCADA REST APIs", () => {
  const adminOrg1: AuthUser = {
    id: 1,
    username: "admin_org1",
    role: "org_admin",
    organization_id: 1,
    mode: "org",
  };

  const adminOrg2: AuthUser = {
    id: 2,
    username: "admin_org2",
    role: "org_admin",
    organization_id: 2,
    mode: "org",
  };

  const tokenOrg1 = generateToken(adminOrg1);
  const tokenOrg2 = generateToken(adminOrg2);

  describe("Physical Security Endpoints", () => {
    it("GET /api/infrastructure/physical-security/overview should return overview counts", async () => {
      const res = await request(app)
        .get("/api/infrastructure/physical-security/overview")
        .set("Authorization", `Bearer ${tokenOrg1}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.totalCameras).toBeGreaterThanOrEqual(35);
      expect(res.body.data.totalNVRs).toBeGreaterThanOrEqual(1);
    });

    it("GET /api/infrastructure/physical-security/cameras should return camera list with credentials redacted", async () => {
      const res = await request(app)
        .get("/api/infrastructure/physical-security/cameras")
        .set("Authorization", `Bearer ${tokenOrg1}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(Array.isArray(res.body.data)).toBe(true);
      expect(res.body.data.length).toBeGreaterThanOrEqual(35);

      // Verify no credential secret is exposed
      const firstCam = res.body.data[0];
      expect(firstCam.credential_ref).toBeUndefined();
      expect(firstCam.rtsp_endpoint_ref).toBeDefined();
    });

    it("POST /api/infrastructure/physical-security/cameras/:id/check should run health check", async () => {
      const res = await request(app)
        .post("/api/infrastructure/physical-security/cameras/201/check")
        .set("Authorization", `Bearer ${tokenOrg1}`)
        .send({ forceLowFPS: true });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.health_state).toBe("DEGRADED");
    });

    it("GET /api/infrastructure/physical-security/nvrs should return NVR storage list", async () => {
      const res = await request(app)
        .get("/api/infrastructure/physical-security/nvrs")
        .set("Authorization", `Bearer ${tokenOrg1}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data[0].nvr_identity).toBe("NVR-01");
      expect(res.body.data[0].storage_capacity_gb).toBe(16000);
    });

    it("GET /api/infrastructure/physical-security/access-controllers should return access controllers", async () => {
      const res = await request(app)
        .get("/api/infrastructure/physical-security/access-controllers")
        .set("Authorization", `Bearer ${tokenOrg1}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.length).toBeGreaterThanOrEqual(2);
    });
  });

  describe("OT / SCADA Endpoints", () => {
    it("GET /api/infrastructure/ot-scada/overview should enforce read-only visibility", async () => {
      const res = await request(app)
        .get("/api/infrastructure/ot-scada/overview")
        .set("Authorization", `Bearer ${tokenOrg1}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.readOnlyEnforced).toBe(true);
      expect(res.body.data.totalOTAssets).toBeGreaterThanOrEqual(5);
    });

    it("GET /api/infrastructure/ot-scada/plant-hierarchy should return plant and zone hierarchy", async () => {
      const res = await request(app)
        .get("/api/infrastructure/ot-scada/plant-hierarchy")
        .set("Authorization", `Bearer ${tokenOrg1}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.plant_id).toBe("PLANT-01");
      expect(res.body.data.areas[0].cells[0].zones.length).toBeGreaterThan(0);
    });

    it("POST /api/infrastructure/ot-scada/assets/:id/poll should perform safe read-only poll", async () => {
      const res = await request(app)
        .post("/api/infrastructure/ot-scada/assets/302/poll")
        .set("Authorization", `Bearer ${tokenOrg1}`)
        .send({});

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.health.read_only_verified).toBe(true);
      expect(res.body.data.points.length).toBeGreaterThanOrEqual(1);
    });

    it("CRITICAL ITEM 67 REST TEST: POST /api/infrastructure/ot-scada/write-attempt MUST RETURN 403 FORBIDDEN", async () => {
      const res = await request(app)
        .post("/api/infrastructure/ot-scada/write-attempt")
        .set("Authorization", `Bearer ${tokenOrg1}`)
        .send({
          operation: "WRITE_HOLDING_REGISTER",
          target: "192.168.10.10:502/HR:100",
          details: "Unauthorized setpoint write attempt",
        });

      expect(res.status).toBe(403);
      expect(res.body.success).toBe(false);
      expect(res.body.violation_type).toBe("UNAUTHORIZED_WRITE_ATTEMPT");
      expect(res.body.error).toContain(
        "strictly READ-ONLY observation and monitoring",
      );
    });
  });

  describe("Multi-Tenant Isolation", () => {
    it("Org 2 must not see or access Org 1's physical security cameras", async () => {
      const res = await request(app)
        .get("/api/infrastructure/physical-security/cameras")
        .set("Authorization", `Bearer ${tokenOrg2}`);

      expect(res.status).toBe(200);
      expect(res.body.data.length).toBe(0); // Org 2 has no cameras in inventory
    });

    it("Org 2 must not see Org 1's plant hierarchy", async () => {
      const res = await request(app)
        .get("/api/infrastructure/ot-scada/plant-hierarchy")
        .set("Authorization", `Bearer ${tokenOrg2}`);

      expect(res.status).toBe(200);
      expect(res.body.data).toBeUndefined();
    });
  });
});
