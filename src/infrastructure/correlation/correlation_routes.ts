/**
 * Aegis Enterprise Infrastructure Correlation — REST API Routes
 * Exposes endpoints for correlated incidents, root cause candidates, blast radius analysis,
 * topology dependencies, manual analyst overrides, and demo correlation scenario triggers.
 *
 * Security: Enforces JWT authentication, multi-tenant isolation, and RBAC permissions.
 */

import { Router, Request, Response } from "express";
import { authenticateToken, requireRole } from "../../auth.js";
import { tenantGuard } from "../../middleware/tenant_guard.js";
import { CorrelationStore } from "./correlation_store.js";
import { DependencyGraphService } from "./dependency_graph_service.js";
import { BlastRadiusService } from "./blast_radius_service.js";
import { TopologyService } from "../services/topology_service.js";
import { CopilotInfrastructureBridge } from "./copilot_integration.js";
import { DemoCorrelationScenarios } from "./demo_scenarios.js";

const router = Router();
router.use(authenticateToken);
router.use(tenantGuard);

function getOrgId(req: Request): number {
  return (req as any).user?.organization_id ?? 1;
}

// ─── Correlated Incidents ───────────────────────────────────────────────────

/**
 * GET /api/v1/infrastructure/correlation/incidents
 * List correlated infrastructure incidents for the organization
 */
router.get("/incidents", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const status = req.query.status as any;
    const severity = req.query.severity as string | undefined;
    const limit = req.query.limit
      ? parseInt(req.query.limit as string, 10)
      : 50;

    const store = CorrelationStore.getInstance();
    const incidents = store.listIncidents(orgId, { status, severity, limit });
    res.json({ success: true, count: incidents.length, incidents });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * GET /api/v1/infrastructure/correlation/incidents/:id
 * Get details of a single correlated infrastructure incident
 */
router.get("/incidents/:id", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const store = CorrelationStore.getInstance();
    const incident = store.getIncident(req.params.id, orgId);

    if (!incident) {
      res
        .status(404)
        .json({ error: `Correlated incident #${req.params.id} not found.` });
      return;
    }
    res.json({ success: true, incident });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * GET /api/v1/infrastructure/correlation/incidents/:id/briefing
 * Get AI Copilot structured summary and triage briefing
 */
router.get("/incidents/:id/briefing", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const context = await CopilotInfrastructureBridge.getIncidentContext(
      req.params.id,
      orgId,
    );
    if (!context) {
      res.status(404).json({ error: `Incident #${req.params.id} not found.` });
      return;
    }
    const briefingText =
      await CopilotInfrastructureBridge.generateIncidentBriefing(
        req.params.id,
        orgId,
      );
    res.json({ success: true, context, briefing: briefingText });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * POST /api/v1/infrastructure/correlation/incidents/:id/override
 * Manual analyst override: change root cause, mark related/unrelated (Analyst/Admin only)
 */
router.post(
  "/incidents/:id/override",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "demo_admin",
    "demo_analyst",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req);
      const { action, reason, new_root_cause_asset_id, target_asset_ids } =
        req.body;

      if (!action || !reason) {
        res
          .status(400)
          .json({ error: "Missing required fields: action, reason" });
        return;
      }

      const store = CorrelationStore.getInstance();
      const actor = (req as any).user?.username || "analyst";
      const updated = await store.applyOverride(req.params.id, orgId, {
        action,
        actor,
        reason,
        new_root_cause_asset_id,
        target_asset_ids,
      });

      res.json({ success: true, incident: updated });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// ─── Dependency Graph & Blast Radius ────────────────────────────────────────

/**
 * GET /api/v1/infrastructure/correlation/assets/:id/dependencies
 * Upstream dependencies for an asset
 */
router.get("/assets/:id/dependencies", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const assetId = parseInt(req.params.id, 10);
    const { assets, depthMap } = await DependencyGraphService.getUpstreamAssets(
      assetId,
      orgId,
    );

    res.json({
      success: true,
      asset_id: assetId,
      count: assets.length,
      dependencies: assets.map((a) => ({
        ...a,
        depth: depthMap.get(a.id) || 1,
      })),
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * GET /api/v1/infrastructure/correlation/assets/:id/dependents
 * Downstream dependents for an asset
 */
router.get("/assets/:id/dependents", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const assetId = parseInt(req.params.id, 10);
    const { assets, depthMap } =
      await DependencyGraphService.getDownstreamAssets(assetId, orgId);

    res.json({
      success: true,
      asset_id: assetId,
      count: assets.length,
      dependents: assets.map((a) => ({
        ...a,
        depth: depthMap.get(a.id) || 1,
      })),
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * GET /api/v1/infrastructure/correlation/assets/:id/blast-radius
 * Calculated blast radius and impact assessment for an asset
 */
router.get("/assets/:id/blast-radius", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const assetId = parseInt(req.params.id, 10);
    const blastRadius = await BlastRadiusService.calculateBlastRadius(
      assetId,
      orgId,
    );

    res.json({ success: true, blast_radius: blastRadius });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * GET /api/v1/infrastructure/correlation/topology/path
 * Find shortest dependency path between two assets
 */
router.get("/topology/path", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const sourceId = parseInt(req.query.source_id as string, 10);
    const targetId = parseInt(req.query.target_id as string, 10);

    if (isNaN(sourceId) || isNaN(targetId)) {
      res
        .status(400)
        .json({ error: "Missing source_id or target_id query parameters." });
      return;
    }

    const pathResult = await DependencyGraphService.getPath(
      sourceId,
      targetId,
      orgId,
    );
    res.json({ success: true, ...pathResult });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * GET /api/v1/infrastructure/correlation/topology
 * Topology graph with real-time health and correlation flags for visual display
 */
router.get("/topology", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const rootAssetId = req.query.root_asset_id
      ? parseInt(req.query.root_asset_id as string, 10)
      : undefined;
    const siteId = req.query.site_id
      ? parseInt(req.query.site_id as string, 10)
      : undefined;

    const graph = await TopologyService.getTopologyGraph(orgId, {
      rootAssetId,
      siteId,
      maxDepth: 10,
    });

    // Annotate nodes with active correlation status if affected
    const store = CorrelationStore.getInstance();
    const activeIncidents = store.listIncidents(orgId, { status: "OPEN" });

    const affectedSet = new Set<number>();
    const rootCandidateSet = new Set<number>();

    for (const inc of activeIncidents) {
      if (inc.primary_root_cause) {
        rootCandidateSet.add(inc.primary_root_cause.asset_id);
      }
      for (const id of inc.affected_asset_ids) {
        affectedSet.add(id);
      }
    }

    const enrichedNodes = graph.nodes.map((n) => ({
      ...n,
      is_correlated_outage: affectedSet.has(n.id),
      is_root_cause_candidate: rootCandidateSet.has(n.id),
    }));

    res.json({
      success: true,
      nodes: enrichedNodes,
      edges: graph.edges,
      metadata: graph.metadata,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// ─── Demo Scenarios ─────────────────────────────────────────────────────────

/**
 * POST /api/v1/infrastructure/correlation/simulate
 * Run deterministic Phase 3 demo correlation scenarios
 */
router.post(
  "/simulate",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "demo_admin",
    "demo_analyst",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req);
      const scenario = (
        req.body.scenario || "CORE_SWITCH_FAILURE"
      ).toUpperCase();

      let result;
      switch (scenario) {
        case "CORE_SWITCH_FAILURE":
          result =
            await DemoCorrelationScenarios.runScenario1_CoreSwitchFailure(
              orgId,
            );
          break;
        case "SINGLE_ENDPOINT_FAILURE":
          result =
            await DemoCorrelationScenarios.runScenario2_SingleEndpoint(orgId);
          break;
        case "SERVER_SERVICE_FAILURE":
          result =
            await DemoCorrelationScenarios.runScenario3_ServiceFailure(orgId);
          break;
        case "ACCESS_SWITCH_FAILURE":
          result =
            await DemoCorrelationScenarios.runScenario4_AccessSwitchFailure(
              orgId,
            );
          break;
        case "RECOVERY":
          result = await DemoCorrelationScenarios.runScenario5_Recovery(orgId);
          break;
        default:
          res.status(400).json({
            error: `Unknown scenario: ${scenario}. Valid options: CORE_SWITCH_FAILURE, SINGLE_ENDPOINT_FAILURE, SERVER_SERVICE_FAILURE, ACCESS_SWITCH_FAILURE, RECOVERY`,
          });
          return;
      }

      res.json({ success: true, ...result });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

export default router;
