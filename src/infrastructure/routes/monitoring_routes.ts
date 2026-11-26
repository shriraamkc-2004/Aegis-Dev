/**
 * Aegis Enterprise Infrastructure Monitoring — API Routes
 * Endpoints for:
 * - Collector status & health overview
 * - Asset telemetry inspection & event history
 * - Manual connectivity probes (ICMP, SNMP, TCP)
 * - Monitoring configuration & credentials (zero-leakage)
 * - Demo Mode simulator controls
 */

import { Router, Request, Response } from "express";
import {
  authenticateToken,
  requireRole,
  tenantIsolation,
  getOrgId,
} from "../../auth.js";
import { collectorManager } from "../monitoring/collector_manager.js";
import { configStore } from "../monitoring/config_store.js";
import { eventBridge } from "../monitoring/event_bridge.js";
import { InfrastructureRepository } from "../repositories/infrastructure_repository.js";
import type { DemoScenario } from "../monitoring/collectors/demo_simulator.js";

export const monitoringRouter = Router();

// Apply auth and tenant isolation
monitoringRouter.use(authenticateToken);
monitoringRouter.use(tenantIsolation);

const VIEW_ROLES = [
  "super_admin",
  "org_admin",
  "soc_analyst",
  "executive_viewer",
  "demo_admin",
  "demo_analyst",
  "demo_viewer",
];

const ANALYST_ROLES = [
  "super_admin",
  "org_admin",
  "soc_analyst",
  "demo_admin",
  "demo_analyst",
];

const ADMIN_ROLES = ["super_admin", "org_admin", "demo_admin"];

// ─── Status & Overview ────────────────────────────────────────────────────────

// GET /api/infrastructure/monitoring/status
monitoringRouter.get(
  "/status",
  requireRole(...VIEW_ROLES),
  async (req: Request, res: Response) => {
    try {
      const collectors = collectorManager.getCollectorStatuses();
      res.json({
        engine: "RUNNING",
        timestamp: new Date().toISOString(),
        collectors,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// GET /api/infrastructure/monitoring/overview
monitoringRouter.get(
  "/overview",
  requireRole(...VIEW_ROLES),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const overview = await collectorManager.getHealthOverview(orgId);
      res.json(overview);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ─── Telemetry & Events ───────────────────────────────────────────────────────

// GET /api/infrastructure/monitoring/assets/:id/telemetry
monitoringRouter.get(
  "/assets/:id/telemetry",
  requireRole(...VIEW_ROLES),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.id, 10);
      if (isNaN(assetId)) {
        res.status(400).json({ error: "Invalid asset ID." });
        return;
      }

      const asset = await InfrastructureRepository.findAssetById(
        assetId,
        orgId,
      );
      if (!asset) {
        res.status(404).json({ error: "Asset not found or access denied." });
        return;
      }

      const limit = parseInt(req.query.limit as string, 10) || 50;
      const telemetry = collectorManager.getTelemetry(assetId, limit);
      res.json({
        asset_id: assetId,
        asset_name: asset.name,
        count: telemetry.length,
        telemetry,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// GET /api/infrastructure/monitoring/assets/:id/events
monitoringRouter.get(
  "/assets/:id/events",
  requireRole(...VIEW_ROLES),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.id, 10);
      if (isNaN(assetId)) {
        res.status(400).json({ error: "Invalid asset ID." });
        return;
      }

      const limit = parseInt(req.query.limit as string, 10) || 50;
      const events = eventBridge.getRecentEvents({ orgId, assetId, limit });
      res.json({ asset_id: assetId, count: events.length, events });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// GET /api/infrastructure/monitoring/events
monitoringRouter.get(
  "/events",
  requireRole(...VIEW_ROLES),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const eventType = req.query.eventType as string | undefined;
      const severity = req.query.severity as string | undefined;
      const limit = parseInt(req.query.limit as string, 10) || 100;

      const events = eventBridge.getRecentEvents({
        orgId,
        eventType,
        severity,
        limit,
      });
      res.json({ count: events.length, events });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ─── Monitoring Configuration (Per-Asset) ───────────────────────────────────

// GET /api/infrastructure/monitoring/assets/:id/config
monitoringRouter.get(
  "/assets/:id/config",
  requireRole(...VIEW_ROLES),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.id, 10);
      if (isNaN(assetId)) {
        res.status(400).json({ error: "Invalid asset ID." });
        return;
      }

      const asset = await InfrastructureRepository.findAssetById(
        assetId,
        orgId,
      );
      if (!asset) {
        res.status(404).json({ error: "Asset not found or access denied." });
        return;
      }

      let config = configStore.getConfigByAssetId(assetId, orgId);
      if (!config) {
        config = configStore.createDefaultConfig(
          assetId,
          orgId,
          asset.asset_category,
        );
      }

      res.json(config);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// PUT /api/infrastructure/monitoring/assets/:id/config
monitoringRouter.put(
  "/assets/:id/config",
  requireRole(...ADMIN_ROLES),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.id, 10);
      if (isNaN(assetId)) {
        res.status(400).json({ error: "Invalid asset ID." });
        return;
      }

      const asset = await InfrastructureRepository.findAssetById(
        assetId,
        orgId,
      );
      if (!asset) {
        res.status(404).json({ error: "Asset not found or access denied." });
        return;
      }

      const updated = configStore.upsertConfig(assetId, orgId, req.body);
      res.json(updated);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ─── Manual Poll & Connectivity Probe ────────────────────────────────────────

// POST /api/infrastructure/monitoring/assets/:id/poll
monitoringRouter.post(
  "/assets/:id/poll",
  requireRole(...ANALYST_ROLES),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.id, 10);
      if (isNaN(assetId)) {
        res.status(400).json({ error: "Invalid asset ID." });
        return;
      }

      const result = await collectorManager.pollAsset(assetId, orgId);
      res.json(result);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// POST /api/infrastructure/monitoring/assets/:id/test
monitoringRouter.post(
  "/assets/:id/test",
  requireRole(...ANALYST_ROLES),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.id, 10);
      if (isNaN(assetId)) {
        res.status(400).json({ error: "Invalid asset ID." });
        return;
      }

      const protocol = (req.body.protocol || "ICMP").toUpperCase();
      if (!["ICMP", "SNMP", "TCP"].includes(protocol)) {
        res.status(400).json({ error: "Protocol must be ICMP, SNMP, or TCP." });
        return;
      }

      const probeResult = await collectorManager.testConnectivity(
        assetId,
        orgId,
        protocol as any,
      );
      res.json(probeResult);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ─── Monitoring Credentials (Zero-Leakage) ───────────────────────────────────

// GET /api/infrastructure/monitoring/credentials
monitoringRouter.get(
  "/credentials",
  requireRole(...VIEW_ROLES),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const credentials = configStore.listCredentials(orgId);
      res.json(credentials);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// POST /api/infrastructure/monitoring/credentials
monitoringRouter.post(
  "/credentials",
  requireRole(...ADMIN_ROLES),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const { name, credential_type } = req.body;
      if (!name || !credential_type) {
        res
          .status(400)
          .json({ error: "Name and credential_type are required." });
        return;
      }

      const created = configStore.createCredential(orgId, req.body);
      // Return sanitized object — NEVER plaintext secrets
      res.status(201).json(configStore.sanitizeCredential(created));
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// DELETE /api/infrastructure/monitoring/credentials/:id
monitoringRouter.delete(
  "/credentials/:id",
  requireRole(...ADMIN_ROLES),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const id = parseInt(req.params.id, 10);
      if (isNaN(id)) {
        res.status(400).json({ error: "Invalid credential ID." });
        return;
      }

      const deleted = configStore.deleteCredential(id, orgId);
      if (!deleted) {
        res
          .status(404)
          .json({ error: "Credential not found or access denied." });
        return;
      }
      res.json({ message: "Credential deleted successfully." });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ─── Demo Mode Simulator Controls ───────────────────────────────────────────

// POST /api/infrastructure/monitoring/simulate
monitoringRouter.post(
  "/simulate",
  requireRole(...ANALYST_ROLES),
  async (req: Request, res: Response) => {
    try {
      const { scenario, assetId } = req.body;
      const validScenarios: DemoScenario[] = [
        "NORMAL",
        "CORE_SWITCH_OFFLINE",
        "SERVER_OFFLINE",
        "HIGH_CPU",
        "HIGH_MEMORY",
        "SERVICE_DOWN",
        "INTERFACE_DOWN",
        "HIGH_LATENCY",
        "RECOVERY",
      ];

      if (!validScenarios.includes(scenario)) {
        res.status(400).json({
          error: `Invalid scenario. Allowed: ${validScenarios.join(", ")}`,
        });
        return;
      }

      collectorManager.setDemoScenario(scenario, assetId);
      res.json({
        message: `Simulator scenario set to ${scenario}`,
        active_scenario: scenario,
        asset_id: assetId ?? null,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);
