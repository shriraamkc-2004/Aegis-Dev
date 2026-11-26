/**
 * Aegis Physical Security & Industrial Demo Routes
 * Phase 6: Interactive deterministic demo triggers and recovery
 */

import { Router, Request, Response } from "express";
import { IndustrialDemoScenarios } from "../demo_scenarios.js";

export const industrialDemoRouter = Router();

function getOrgId(req: Request): number {
  return (req as any).user?.organization_id || 1;
}

industrialDemoRouter.get("/status", (req: Request, res: Response) => {
  const current = IndustrialDemoScenarios.getInstance().getCurrentScenario();
  res.json({ success: true, activeScenario: current });
});

industrialDemoRouter.post(
  "/cctv-stream-fail",
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req);
      const result =
        await IndustrialDemoScenarios.getInstance().triggerCCTVStreamFailure(
          orgId,
        );
      res.json({ success: true, ...result });
    } catch (err: any) {
      res.status(500).json({ success: false, error: err.message });
    }
  },
);

industrialDemoRouter.post(
  "/nvr-storage-warning",
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req);
      const result =
        await IndustrialDemoScenarios.getInstance().triggerNVRStorageWarning(
          orgId,
        );
      res.json({ success: true, ...result });
    } catch (err: any) {
      res.status(500).json({ success: false, error: err.message });
    }
  },
);

industrialDemoRouter.post(
  "/switch-camera-cascade",
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req);
      const result =
        await IndustrialDemoScenarios.getInstance().triggerSwitchCameraCascade(
          orgId,
        );
      res.json({ success: true, ...result });
    } catch (err: any) {
      res.status(500).json({ success: false, error: err.message });
    }
  },
);

industrialDemoRouter.post(
  "/plc-communication-fail",
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req);
      const result =
        await IndustrialDemoScenarios.getInstance().triggerPLCCommunicationFailure(
          orgId,
        );
      res.json({ success: true, ...result });
    } catch (err: any) {
      res.status(500).json({ success: false, error: err.message });
    }
  },
);

industrialDemoRouter.post(
  "/industrial-switch-cascade",
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId(req);
      const result =
        await IndustrialDemoScenarios.getInstance().triggerIndustrialSwitchCascade(
          orgId,
        );
      res.json({ success: true, ...result });
    } catch (err: any) {
      res.status(500).json({ success: false, error: err.message });
    }
  },
);

industrialDemoRouter.post("/recovery", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId(req);
    const result =
      await IndustrialDemoScenarios.getInstance().triggerRecovery(orgId);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err.message });
  }
});
