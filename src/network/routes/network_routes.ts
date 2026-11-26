/**
 * Aegis Advanced Network Intelligence & Flow Analytics — REST API Routes
 * Endpoints for Flow Telemetry, Top Talkers, Interface Utilization, LLDP/CDP Neighbors,
 * Topology Changes, Network Paths, Network Anomalies, Exporters, and Demo Scenarios.
 */

import { Router, Request, Response } from "express";
import {
  authenticateToken,
  requireRole,
  tenantIsolation,
  getOrgId,
} from "../../auth.js";
import { FlowAnalyticsEngine } from "../analytics/flow_analytics_engine.js";
import { TrafficBaselineService } from "../analytics/traffic_baseline_service.js";
import { InterfaceUtilizationEngine } from "../interfaces/interface_utilization_engine.js";
import { LldpCdpDiscoveryService } from "../discovery/lldp_cdp_discovery_service.js";
import { NetworkPathService } from "../path/network_path_service.js";
import { UnknownEndpointService } from "../path/unknown_endpoint_service.js";
import { ExporterRegistry } from "../exporters/exporter_registry.js";
import { NetworkSimulator } from "../demo/network_simulator.js";

export const networkRouter = Router();

// Apply authentication and tenant isolation across network routes
networkRouter.use(authenticateToken);
networkRouter.use(tenantIsolation);

function getReqOrgId(req: Request): number {
  return req.user ? getOrgId(req.user) : 1;
}

// ─── Flows & Top Talkers ────────────────────────────────────────────────────

/**
 * GET /api/network/flows
 * Query ingested flow records with filtering and pagination
 */
networkRouter.get("/flows", async (req: Request, res: Response) => {
  try {
    const orgId = getReqOrgId(req);
    const limit = parseInt(req.query.limit as string, 10) || 50;
    const flows = FlowAnalyticsEngine.queryFlows({
      organizationId: orgId,
      sourceIp: req.query.source_ip as string,
      destinationIp: req.query.destination_ip as string,
      protocol: req.query.protocol as string,
      application: req.query.application as string,
      limit,
    });

    res.json({
      organization_id: orgId,
      count: flows.length,
      flows,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * GET /api/network/flows/top-talkers
 * Retrieve top talkers by source, destination, conversation, and protocol
 */
networkRouter.get("/flows/top-talkers", async (req: Request, res: Response) => {
  try {
    const orgId = getReqOrgId(req);
    const topN = parseInt(req.query.top_n as string, 10) || 10;
    const result = FlowAnalyticsEngine.getTopTalkers(
      { organizationId: orgId },
      topN,
    );
    res.json({
      organization_id: orgId,
      ...result,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * GET /api/network/flows/summary
 * Bandwidth summary, averages, peak, and 95th percentile
 */
networkRouter.get("/flows/summary", async (req: Request, res: Response) => {
  try {
    const orgId = getReqOrgId(req);
    const summary = FlowAnalyticsEngine.getAggregationSummary({
      organizationId: orgId,
    });
    res.json(summary);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// ─── Network Anomalies ──────────────────────────────────────────────────────

/**
 * GET /api/network/anomalies
 * Retrieve detected traffic and interface saturation anomalies
 */
networkRouter.get("/anomalies", async (req: Request, res: Response) => {
  try {
    const orgId = getReqOrgId(req);
    const limit = parseInt(req.query.limit as string, 10) || 50;
    const anomalies = TrafficBaselineService.getAnomalies(orgId, limit);
    res.json({
      organization_id: orgId,
      count: anomalies.length,
      anomalies,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// ─── LLDP / CDP Discovery & Topology ────────────────────────────────────────

/**
 * GET /api/network/neighbors
 * Discovered LLDP and CDP neighbor relationships
 */
networkRouter.get("/neighbors", async (req: Request, res: Response) => {
  try {
    const orgId = getReqOrgId(req);
    const neighbors = LldpCdpDiscoveryService.listNeighbors(orgId);
    res.json({
      organization_id: orgId,
      count: neighbors.length,
      neighbors,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * GET /api/network/topology/changes
 * Dynamic topology change event history
 */
networkRouter.get("/topology/changes", async (req: Request, res: Response) => {
  try {
    const orgId = getReqOrgId(req);
    const changes = LldpCdpDiscoveryService.getTopologyChanges(orgId);
    res.json({
      organization_id: orgId,
      count: changes.length,
      changes,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// ─── Network Path Analysis ──────────────────────────────────────────────────

/**
 * GET /api/network/path
 * Analyze end-to-end hop health and bottleneck between two assets
 */
networkRouter.get("/path", async (req: Request, res: Response) => {
  try {
    const orgId = getReqOrgId(req);
    const sourceAssetId = parseInt(req.query.source_asset_id as string, 10);
    const destinationAssetId = parseInt(
      req.query.destination_asset_id as string,
      10,
    );

    if (isNaN(sourceAssetId) || isNaN(destinationAssetId)) {
      return res
        .status(400)
        .json({
          error:
            "source_asset_id and destination_asset_id are required integers",
        });
    }

    const path = await NetworkPathService.analyzePath(
      orgId,
      sourceAssetId,
      destinationAssetId,
    );
    res.json(path);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// ─── Flow Exporters ─────────────────────────────────────────────────────────

/**
 * GET /api/network/exporters
 * List configured flow exporters for this organization
 */
networkRouter.get("/exporters", async (req: Request, res: Response) => {
  try {
    const orgId = getReqOrgId(req);
    const exporters = ExporterRegistry.listExporters(orgId);
    res.json({
      organization_id: orgId,
      count: exporters.length,
      exporters,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * POST /api/network/exporters
 * Register or update a network flow exporter
 */
networkRouter.post(
  "/exporters",
  requireRole("org_admin", "network_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getReqOrgId(req);
      const {
        exporter_id,
        management_ip,
        source_address,
        protocol,
        sampling_rate,
        allowlist_subnets,
      } = req.body;

      if (!exporter_id || !management_ip || !protocol) {
        return res
          .status(400)
          .json({
            error: "exporter_id, management_ip, and protocol are required",
          });
      }

      const exporter = ExporterRegistry.registerExporter({
        exporter_id,
        organization_id: orgId,
        management_ip,
        source_address: source_address || management_ip,
        protocol,
        sampling_rate,
        allowlist_subnets,
      });

      res.status(201).json(exporter);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ─── Unknown Endpoints ──────────────────────────────────────────────────────

/**
 * GET /api/network/unknown-endpoints
 */
networkRouter.get("/unknown-endpoints", async (req: Request, res: Response) => {
  try {
    const orgId = getReqOrgId(req);
    const endpoints = UnknownEndpointService.listUnknownEndpoints(orgId);
    res.json({
      organization_id: orgId,
      count: endpoints.length,
      endpoints,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * POST /api/network/unknown-endpoints/associate
 */
networkRouter.post(
  "/unknown-endpoints/associate",
  requireRole("org_admin", "network_admin", "soc_analyst"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getReqOrgId(req);
      const { ip, asset_id } = req.body;

      if (!ip || !asset_id) {
        return res.status(400).json({ error: "ip and asset_id are required" });
      }

      const success = UnknownEndpointService.associateEndpoint(
        orgId,
        ip,
        asset_id,
      );
      res.json({
        success,
        message: success
          ? `Associated ${ip} to Asset #${asset_id}`
          : "Endpoint not found",
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ─── Demo Scenarios ─────────────────────────────────────────────────────────

/**
 * POST /api/network/demo/scenario/:id
 * Deterministically triggers one of the 6 Phase 5 scenarios
 */
networkRouter.post(
  "/demo/scenario/:id",
  async (req: Request, res: Response) => {
    try {
      const orgId = getReqOrgId(req);
      const scenarioId = parseInt(req.params.id, 10);

      let result;
      switch (scenarioId) {
        case 1:
          result = await NetworkSimulator.runTrafficSpikeScenario(orgId);
          break;
        case 2:
          result = await NetworkSimulator.runInterfaceSaturationScenario(orgId);
          break;
        case 3:
          result = await NetworkSimulator.runNewCommunicationScenario(orgId);
          break;
        case 4:
          result = await NetworkSimulator.runCoreSwitchFailureScenario(orgId);
          break;
        case 5:
          result = await NetworkSimulator.runTopologyChangeScenario(orgId);
          break;
        case 6:
          result = await NetworkSimulator.runRecoveryScenario(orgId);
          break;
        default:
          return res
            .status(400)
            .json({
              error: `Invalid scenario ID: ${scenarioId}. Supported: 1 to 6.`,
            });
      }

      res.json(result);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);
