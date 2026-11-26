/**
 * Aegis Industrial OT / SCADA API Routes
 * Phase 6: Plant hierarchy, assets, allowlists, and safe read-only polling
 */

import { Router, Request, Response } from "express";
import { OTScadaService } from "../../ot_scada/service.js";

export const otScadaRouter = Router();

function getOrgId(req: Request): number {
  return (req as any).user?.organization_id || 1;
}

/**
 * GET /api/ot-scada/overview
 */
otScadaRouter.get("/overview", (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const overview = OTScadaService.getInstance().getDashboardOverview(orgId);
    res.json({ success: true, data: overview });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

/**
 * GET /api/ot-scada/plant-hierarchy
 */
otScadaRouter.get("/plant-hierarchy", (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const hierarchy = OTScadaService.getInstance().getPlantHierarchy(orgId);
    res.json({ success: true, data: hierarchy });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

/**
 * GET /api/ot-scada/zones
 */
otScadaRouter.get("/zones", (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const zones = OTScadaService.getInstance().getZones(orgId);
    res.json({ success: true, count: zones.length, data: zones });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

/**
 * GET /api/ot-scada/assets
 */
otScadaRouter.get("/assets", (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const service = OTScadaService.getInstance();
    const assets = service.getOTAssets(orgId);
    const data = assets.map((a) => {
      const health = service.getOTHealth(orgId, a.asset_id);
      return { ...a, health };
    });
    res.json({ success: true, count: data.length, data });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

/**
 * GET /api/ot-scada/assets/:id
 */
otScadaRouter.get("/assets/:id", (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const assetId = Number(req.params.id);
    const service = OTScadaService.getInstance();
    const asset = service.getOTAsset(orgId, assetId);
    if (!asset) {
      return res
        .status(404)
        .json({ success: false, error: `OT Asset #${assetId} not found` });
    }
    const health = service.getOTHealth(orgId, assetId);
    const allowlist = service.getAllowlist(orgId, assetId);
    res.json({ success: true, data: { ...asset, health, allowlist } });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

/**
 * POST /api/ot-scada/assets/:id/poll
 */
otScadaRouter.post("/assets/:id/poll", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const assetId = Number(req.params.id);
    const result = await OTScadaService.getInstance().pollAsset(
      orgId,
      assetId,
      req.body,
    );
    res.json({
      success: true,
      data: {
        health: result.health,
        points: result.points,
        events: result.events,
      },
    });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err.message });
  }
});

/**
 * GET /api/ot-scada/allowlists
 */
otScadaRouter.get("/allowlists", (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const allowlists = OTScadaService.getInstance().getAllowlists(orgId);
    res.json({ success: true, count: allowlists.length, data: allowlists });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});

/**
 * POST /api/ot-scada/write-attempt
 * Explicit endpoint demonstrating that write operations are rejected by OTSafetyGuard
 */
otScadaRouter.post("/write-attempt", (req: Request, res: Response) => {
  try {
    const { operation, target, details } = req.body;
    OTScadaService.getInstance().attemptWriteOperation(
      operation || "WRITE_HOLDING_REGISTER",
      target || "192.168.10.10:502/HR:100",
      details,
    );
    // Unreachable
    res.status(200).json({ success: true });
  } catch (err: any) {
    res.status(403).json({
      success: false,
      error: err.message,
      violation_type: err.violation_type || "SAFETY_GUARD_REJECTION",
    });
  }
});
