/**
 * Aegis Enterprise Infrastructure Foundation — REST API Routes
 * Endpoints for CMDB Asset Inventory, Locations (Site/Building/Floor/Room/Rack),
 * Interfaces, Relationships, Health, and Topology Graph.
 */

import { Router, Request, Response } from "express";
import {
  authenticateToken,
  requireRole,
  tenantIsolation,
  getOrgId,
} from "../../auth.js";
import { InfrastructureService } from "../services/infrastructure_service.js";
import { TopologyService } from "../services/topology_service.js";
import { monitoringRouter } from "./monitoring_routes.js";
import correlationRouter from "../correlation/correlation_routes.js";
import { networkRouter } from "../../network/routes/network_routes.js";
import {
  physicalSecurityRouter,
  otScadaRouter,
  industrialDemoRouter,
} from "../../industrial/index.js";

export const infrastructureRouter = Router();

// Phase 2 Monitoring Router (mounted under /monitoring and root for convenience)
infrastructureRouter.use("/monitoring", monitoringRouter);
infrastructureRouter.use(monitoringRouter);

// Phase 3 Correlation & Root Cause Intelligence Router
infrastructureRouter.use("/correlation", correlationRouter);

// Phase 5 Network Intelligence Router
infrastructureRouter.use("/network", networkRouter);

// Phase 6 Physical Security & OT / SCADA Visibility Routers
infrastructureRouter.use("/physical-security", physicalSecurityRouter);
infrastructureRouter.use("/ot-scada", otScadaRouter);
infrastructureRouter.use("/industrial/demo", industrialDemoRouter);

// Apply authentication and tenant isolation globally across all infrastructure routes
infrastructureRouter.use(authenticateToken);
infrastructureRouter.use(tenantIsolation);

// Helper for extracting user context for audit logs
function getUserCtx(req: Request) {
  return {
    id: req.user?.id || 1,
    username: req.user?.username || "unknown",
    ip: req.ip || "",
  };
}

// ─── Sites ───────────────────────────────────────────────────────────────────

// GET /api/infrastructure/sites
infrastructureRouter.get(
  "/sites",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "executive_viewer",
    "demo_admin",
    "demo_analyst",
    "demo_viewer",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const status = req.query.status as string | undefined;
      const sites = await InfrastructureService.listSites(orgId, status);
      res.json(sites);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// POST /api/infrastructure/sites
infrastructureRouter.post(
  "/sites",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const site = await InfrastructureService.createSite(
        orgId,
        req.body,
        getUserCtx(req),
      );
      res.status(201).json(site);
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// GET /api/infrastructure/sites/:id
infrastructureRouter.get(
  "/sites/:id",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "executive_viewer",
    "demo_admin",
    "demo_analyst",
    "demo_viewer",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const siteId = parseInt(req.params.id);
      const site = await InfrastructureService.getSite(siteId, orgId);
      res.json(site);
    } catch (err: any) {
      res.status(404).json({ error: err.message });
    }
  },
);

// PUT /api/infrastructure/sites/:id
infrastructureRouter.put(
  "/sites/:id",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const siteId = parseInt(req.params.id);
      const site = await InfrastructureService.updateSite(
        siteId,
        orgId,
        req.body,
        getUserCtx(req),
      );
      res.json(site);
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// DELETE /api/infrastructure/sites/:id
infrastructureRouter.delete(
  "/sites/:id",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const siteId = parseInt(req.params.id);
      await InfrastructureService.deleteSite(siteId, orgId, getUserCtx(req));
      res.json({ success: true, message: `Site ${siteId} deleted.` });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// ─── Buildings, Floors, Rooms, Racks ─────────────────────────────────────────

// GET /api/infrastructure/buildings
infrastructureRouter.get("/buildings", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req.user!);
    const siteId = req.query.site_id
      ? parseInt(req.query.site_id as string)
      : undefined;
    const buildings = await InfrastructureService.listBuildings(siteId, orgId);
    res.json(buildings);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/infrastructure/buildings
infrastructureRouter.post(
  "/buildings",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const building = await InfrastructureService.createBuilding(
        orgId,
        req.body,
      );
      res.status(201).json(building);
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// GET /api/infrastructure/floors
infrastructureRouter.get("/floors", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req.user!);
    const buildingId = req.query.building_id
      ? parseInt(req.query.building_id as string)
      : undefined;
    const floors = await InfrastructureService.listFloors(buildingId, orgId);
    res.json(floors);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/infrastructure/floors
infrastructureRouter.post(
  "/floors",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const floor = await InfrastructureService.createFloor(orgId, req.body);
      res.status(201).json(floor);
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// GET /api/infrastructure/rooms
infrastructureRouter.get("/rooms", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req.user!);
    const floorId = req.query.floor_id
      ? parseInt(req.query.floor_id as string)
      : undefined;
    const rooms = await InfrastructureService.listRooms(floorId, orgId);
    res.json(rooms);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/infrastructure/rooms
infrastructureRouter.post(
  "/rooms",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const room = await InfrastructureService.createRoom(orgId, req.body);
      res.status(201).json(room);
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// GET /api/infrastructure/racks
infrastructureRouter.get("/racks", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req.user!);
    const roomId = req.query.room_id
      ? parseInt(req.query.room_id as string)
      : undefined;
    const racks = await InfrastructureService.listRacks(roomId, orgId);
    res.json(racks);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/infrastructure/racks
infrastructureRouter.post(
  "/racks",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const rack = await InfrastructureService.createRack(
        orgId,
        req.body,
        getUserCtx(req),
      );
      res.status(201).json(rack);
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// ─── Assets (Enterprise CMDB Core) ─────────────────────────────────────────

// GET /api/infrastructure/assets
infrastructureRouter.get(
  "/assets",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "executive_viewer",
    "demo_admin",
    "demo_analyst",
    "demo_viewer",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const siteId = req.query.site_id
        ? parseInt(req.query.site_id as string)
        : undefined;
      const rackId = req.query.rack_id
        ? parseInt(req.query.rack_id as string)
        : undefined;
      const category = req.query.category as string | undefined;
      const status = req.query.status as string | undefined;
      const criticality = req.query.criticality as string | undefined;
      const search = req.query.search as string | undefined;
      const page = req.query.page ? parseInt(req.query.page as string) : 1;
      const limit = req.query.limit ? parseInt(req.query.limit as string) : 50;

      const result = await InfrastructureService.listAssets({
        orgId,
        siteId,
        rackId,
        category,
        status,
        criticality,
        search,
        page,
        limit,
      });

      res.json(result);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// POST /api/infrastructure/assets
infrastructureRouter.post(
  "/assets",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const asset = await InfrastructureService.createAsset(
        orgId,
        req.body,
        getUserCtx(req),
      );
      res.status(201).json(asset);
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// GET /api/infrastructure/assets/:id
infrastructureRouter.get(
  "/assets/:id",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "executive_viewer",
    "demo_admin",
    "demo_analyst",
    "demo_viewer",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.id);
      const asset = await InfrastructureService.getAsset(assetId, orgId);
      res.json(asset);
    } catch (err: any) {
      res.status(404).json({ error: err.message });
    }
  },
);

// PUT /api/infrastructure/assets/:id
infrastructureRouter.put(
  "/assets/:id",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.id);
      const asset = await InfrastructureService.updateAsset(
        assetId,
        orgId,
        req.body,
        getUserCtx(req),
      );
      res.json(asset);
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// DELETE /api/infrastructure/assets/:id
infrastructureRouter.delete(
  "/assets/:id",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.id);
      await InfrastructureService.deleteAsset(assetId, orgId, getUserCtx(req));
      res.json({ success: true, message: `Asset ${assetId} deleted.` });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// ─── Asset Interfaces ────────────────────────────────────────────────────────

// GET /api/infrastructure/assets/:id/interfaces
infrastructureRouter.get(
  "/assets/:id/interfaces",
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.id);
      const ifaces = await InfrastructureService.listInterfaces(assetId, orgId);
      res.json(ifaces);
    } catch (err: any) {
      res.status(404).json({ error: err.message });
    }
  },
);

// POST /api/infrastructure/assets/:id/interfaces
infrastructureRouter.post(
  "/assets/:id/interfaces",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.id);
      const iface = await InfrastructureService.addInterface(
        orgId,
        assetId,
        req.body,
      );
      res.status(201).json(iface);
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// DELETE /api/infrastructure/assets/:id/interfaces/:interfaceId
infrastructureRouter.delete(
  "/assets/:id/interfaces/:interfaceId",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const interfaceId = parseInt(req.params.interfaceId);
      await InfrastructureService.deleteInterface(interfaceId, orgId);
      res.json({ success: true, message: `Interface ${interfaceId} deleted.` });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// ─── Relationships (Graph Edges) ───────────────────────────────────────────

// GET /api/infrastructure/relationships
infrastructureRouter.get(
  "/relationships",
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const sourceAssetId = req.query.source_asset_id
        ? parseInt(req.query.source_asset_id as string)
        : undefined;
      const targetAssetId = req.query.target_asset_id
        ? parseInt(req.query.target_asset_id as string)
        : undefined;
      const assetId = req.query.asset_id
        ? parseInt(req.query.asset_id as string)
        : undefined;

      const rels = await InfrastructureService.listRelationships({
        orgId,
        sourceAssetId,
        targetAssetId,
        assetId,
      });
      res.json(rels);
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// POST /api/infrastructure/relationships
infrastructureRouter.post(
  "/relationships",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const relationship = await InfrastructureService.createRelationship(
        orgId,
        req.body,
        getUserCtx(req),
      );
      res.status(201).json(relationship);
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// DELETE /api/infrastructure/relationships/:id
infrastructureRouter.delete(
  "/relationships/:id",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const relId = parseInt(req.params.id);
      await InfrastructureService.deleteRelationship(
        relId,
        orgId,
        getUserCtx(req),
      );
      res.json({ success: true, message: `Relationship ${relId} deleted.` });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// ─── Health ──────────────────────────────────────────────────────────────────

// GET /api/infrastructure/health/:assetId
infrastructureRouter.get(
  "/health/:assetId",
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.assetId);
      const health = await InfrastructureService.getHealth(assetId, orgId);
      res.json(
        health || {
          asset_id: assetId,
          health_state: "UNKNOWN",
          health_score: 100.0,
        },
      );
    } catch (err: any) {
      res.status(404).json({ error: err.message });
    }
  },
);

// POST /api/infrastructure/health/:assetId
infrastructureRouter.post(
  "/health/:assetId",
  requireRole("super_admin", "org_admin", "demo_admin"),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.assetId);
      const health = await InfrastructureService.recordHealth(
        orgId,
        assetId,
        req.body,
      );
      res.status(201).json(health);
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  },
);

// ─── Topology Graph & Traversal ─────────────────────────────────────────────

// GET /api/infrastructure/topology
infrastructureRouter.get("/topology", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req.user!);
    const siteId = req.query.site_id
      ? parseInt(req.query.site_id as string)
      : undefined;
    const category = req.query.category as string | undefined;
    const rootAssetId = req.query.root_asset_id
      ? parseInt(req.query.root_asset_id as string)
      : undefined;
    const maxDepth = req.query.depth ? parseInt(req.query.depth as string) : 5;

    const graph = await TopologyService.getTopologyGraph(orgId, {
      siteId,
      category,
      rootAssetId,
      maxDepth,
    });
    res.json(graph);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/infrastructure/topology/downstream/:assetId
infrastructureRouter.get(
  "/topology/downstream/:assetId",
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.assetId);
      const depth = req.query.depth ? parseInt(req.query.depth as string) : 10;
      const result = await TopologyService.getDownstreamDependencies(
        assetId,
        orgId,
        depth,
      );
      res.json(result);
    } catch (err: any) {
      res.status(404).json({ error: err.message });
    }
  },
);

// GET /api/infrastructure/topology/upstream/:assetId
infrastructureRouter.get(
  "/topology/upstream/:assetId",
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req.user!);
      const assetId = parseInt(req.params.assetId);
      const depth = req.query.depth ? parseInt(req.query.depth as string) : 10;
      const result = await TopologyService.getUpstreamProviders(
        assetId,
        orgId,
        depth,
      );
      res.json(result);
    } catch (err: any) {
      res.status(404).json({ error: err.message });
    }
  },
);
