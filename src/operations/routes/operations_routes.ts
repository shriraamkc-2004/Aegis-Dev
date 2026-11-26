/**
 * Aegis Enterprise Operations — REST API Routes
 * Exposes operations endpoints with strict RBAC, tenant isolation, and credential protection.
 */

import { Router, type Request, type Response } from "express";
import {
  authenticateToken,
  requireRole,
  getOrgId,
  logAudit,
} from "../../auth.js";
import { IncidentOperationsService } from "../incident_operations_service.js";
import { TeamService } from "../teams/team_service.js";
import { AlertRoutingEngine } from "../routing/alert_routing_engine.js";
import { SlaEngine } from "../sla/sla_engine.js";
import { EscalationEngine } from "../escalation/escalation_engine.js";
import { MaintenanceService } from "../maintenance/maintenance_service.js";
import { ITSMSyncService } from "../itsm/itsm_sync_service.js";
import { NotificationDispatcher } from "../notifications/notification_dispatcher.js";

export const operationsRouter = Router();

// Middleware: All routes require authentication
operationsRouter.use(authenticateToken);

// ─── 1. Incidents Queue & Details ─────────────────────────────────────────────

operationsRouter.get("/incidents", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId((req as any).user!);
    const { status, priority, severity, source_type, team_id, limit, offset } =
      req.query;

    const result = IncidentOperationsService.getInstance().listIncidents(
      orgId,
      {
        status: status as any,
        priority: priority as any,
        severity: severity as any,
        source_type: source_type as any,
        team_id: team_id ? Number(team_id) : undefined,
        limit: limit ? Number(limit) : undefined,
        offset: offset ? Number(offset) : undefined,
      },
    );

    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

operationsRouter.get("/incidents/:id", async (req: Request, res: Response) => {
  try {
    const orgId = getOrgId((req as any).user!);
    const id = Number(req.params.id);
    const incident = IncidentOperationsService.getInstance().getIncidentById(
      id,
      orgId,
    );

    if (!incident) {
      res.status(404).json({ error: `Incident #${id} not found` });
      return;
    }

    res.json({ success: true, incident });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

operationsRouter.post(
  "/incidents",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "demo_admin",
    "demo_analyst",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId((req as any).user!);
      const { title, description, source_type, severity, affected_asset_ids } =
        req.body;

      if (!title || !source_type || !severity) {
        res
          .status(400)
          .json({ error: "title, source_type, and severity are required" });
        return;
      }

      const incident =
        await IncidentOperationsService.getInstance().createIncident(orgId, {
          title,
          description,
          source_type,
          severity,
          affected_asset_ids,
          created_by: (req as any).user?.id,
        });

      await logAudit(
        (req as any).user?.id,
        (req as any).user?.username,
        "OPERATIONS_CREATE_INCIDENT",
        `incident:${incident.id}`,
        `Created operational incident: ${title}`,
        req.ip || "",
        orgId,
      );

      res.status(201).json({ success: true, incident });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ─── 2. Analyst Actions: Acknowledge, Assign, Resolve, Reopen ──────────────────

operationsRouter.post(
  "/incidents/:id/acknowledge",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "demo_admin",
    "demo_analyst",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId((req as any).user!);
      const id = Number(req.params.id);
      const username = (req as any).user?.username || "analyst";

      const incident =
        await IncidentOperationsService.getInstance().acknowledgeIncident(
          id,
          username,
          orgId,
        );
      if (!incident) {
        res.status(404).json({ error: `Incident #${id} not found` });
        return;
      }

      await logAudit(
        (req as any).user?.id,
        username,
        "OPERATIONS_ACKNOWLEDGE_INCIDENT",
        `incident:${id}`,
        "Acknowledged incident",
        req.ip || "",
        orgId,
      );

      res.json({ success: true, incident });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

operationsRouter.post(
  "/incidents/:id/assign",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "demo_admin",
    "demo_analyst",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId((req as any).user!);
      const id = Number(req.params.id);
      const { user_id, username, team_id, team_name } = req.body;
      const actor = (req as any).user?.username || "analyst";

      const incident =
        await IncidentOperationsService.getInstance().assignIncident(
          id,
          orgId,
          { user_id, username, team_id, team_name },
          actor,
        );

      if (!incident) {
        res.status(404).json({ error: `Incident #${id} not found` });
        return;
      }

      await logAudit(
        (req as any).user?.id,
        actor,
        "OPERATIONS_ASSIGN_INCIDENT",
        `incident:${id}`,
        `Assigned incident to user:${username || user_id} team:${team_name || team_id}`,
        req.ip || "",
        orgId,
      );

      res.json({ success: true, incident });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

operationsRouter.post(
  "/incidents/:id/resolve",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "demo_admin",
    "demo_analyst",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId((req as any).user!);
      const id = Number(req.params.id);
      const { resolution } = req.body;
      const username = (req as any).user?.username || "analyst";

      if (!resolution) {
        res.status(400).json({ error: "resolution description is required" });
        return;
      }

      const incident =
        await IncidentOperationsService.getInstance().resolveIncident(
          id,
          resolution,
          username,
          orgId,
        );
      if (!incident) {
        res.status(404).json({ error: `Incident #${id} not found` });
        return;
      }

      await logAudit(
        (req as any).user?.id,
        username,
        "OPERATIONS_RESOLVE_INCIDENT",
        `incident:${id}`,
        `Resolved incident: ${resolution}`,
        req.ip || "",
        orgId,
      );

      res.json({ success: true, incident });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

operationsRouter.post(
  "/incidents/:id/reopen",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "demo_admin",
    "demo_analyst",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId((req as any).user!);
      const id = Number(req.params.id);
      const { reason } = req.body;
      const username = (req as any).user?.username || "analyst";

      const incident =
        await IncidentOperationsService.getInstance().reopenIncident(
          id,
          reason || "Reopened",
          username,
          orgId,
        );
      if (!incident) {
        res.status(404).json({ error: `Incident #${id} not found` });
        return;
      }

      await logAudit(
        (req as any).user?.id,
        username,
        "OPERATIONS_REOPEN_INCIDENT",
        `incident:${id}`,
        `Reopened incident: ${reason}`,
        req.ip || "",
        orgId,
      );

      res.json({ success: true, incident });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ─── 3. SLA Control: Pause & Resume ───────────────────────────────────────────

operationsRouter.post(
  "/incidents/:id/sla/pause",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "demo_admin",
    "demo_analyst",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId((req as any).user!);
      const id = Number(req.params.id);
      const { reason } = req.body;
      const username = (req as any).user?.username || "analyst";

      const validReasons = [
        "WAITING_FOR_VENDOR",
        "WAITING_FOR_CUSTOMER",
        "MAINTENANCE",
        "DEPENDENCY",
      ];
      if (!validReasons.includes(reason)) {
        res
          .status(400)
          .json({
            error: `Invalid pause reason. Must be one of: ${validReasons.join(", ")}`,
          });
        return;
      }

      const incident = await IncidentOperationsService.getInstance().pauseSla(
        id,
        reason,
        username,
        orgId,
      );
      if (!incident) {
        res
          .status(404)
          .json({ error: `Incident #${id} not found or has no SLA` });
        return;
      }

      await logAudit(
        (req as any).user?.id,
        username,
        "OPERATIONS_PAUSE_SLA",
        `incident:${id}`,
        `Paused SLA timer: ${reason}`,
        req.ip || "",
        orgId,
      );

      res.json({ success: true, incident });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

operationsRouter.post(
  "/incidents/:id/sla/resume",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "demo_admin",
    "demo_analyst",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId((req as any).user!);
      const id = Number(req.params.id);
      const username = (req as any).user?.username || "analyst";

      const incident = await IncidentOperationsService.getInstance().resumeSla(
        id,
        username,
        orgId,
      );
      if (!incident) {
        res
          .status(404)
          .json({ error: `Incident #${id} not found or was not paused` });
        return;
      }

      await logAudit(
        (req as any).user?.id,
        username,
        "OPERATIONS_RESUME_SLA",
        `incident:${id}`,
        "Resumed SLA timer",
        req.ip || "",
        orgId,
      );

      res.json({ success: true, incident });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ─── 4. Notes, Merge & Split ──────────────────────────────────────────────────

operationsRouter.post(
  "/incidents/:id/notes",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "demo_admin",
    "demo_analyst",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId((req as any).user!);
      const id = Number(req.params.id);
      const { content } = req.body;
      const username = (req as any).user?.username || "analyst";

      if (!content || typeof content !== "string") {
        res.status(400).json({ error: "content string is required" });
        return;
      }

      const note = await IncidentOperationsService.getInstance().addNote(
        id,
        content,
        username,
        orgId,
      );
      if (!note) {
        res.status(404).json({ error: `Incident #${id} not found` });
        return;
      }

      res.status(201).json({ success: true, note });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

operationsRouter.post(
  "/incidents/:id/merge",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "demo_admin",
    "demo_analyst",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId((req as any).user!);
      const primaryId = Number(req.params.id);
      const { secondary_id } = req.body;
      const username = (req as any).user?.username || "analyst";

      if (!secondary_id) {
        res.status(400).json({ error: "secondary_id is required" });
        return;
      }

      const merged =
        await IncidentOperationsService.getInstance().mergeIncidents(
          primaryId,
          Number(secondary_id),
          username,
          orgId,
        );
      if (!merged) {
        res.status(404).json({ error: "One or both incidents not found" });
        return;
      }

      await logAudit(
        (req as any).user?.id,
        username,
        "OPERATIONS_MERGE_INCIDENT",
        `incident:${primaryId}`,
        `Merged incident #${secondary_id} into #${primaryId}`,
        req.ip || "",
        orgId,
      );

      res.json({ success: true, incident: merged });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

operationsRouter.post(
  "/incidents/:id/split",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "demo_admin",
    "demo_analyst",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId((req as any).user!);
      const originalId = Number(req.params.id);
      const { split_asset_ids, new_title } = req.body;
      const username = (req as any).user?.username || "analyst";

      if (
        !split_asset_ids ||
        !Array.isArray(split_asset_ids) ||
        split_asset_ids.length === 0
      ) {
        res.status(400).json({ error: "split_asset_ids array is required" });
        return;
      }

      const newIncident =
        await IncidentOperationsService.getInstance().splitIncident(
          originalId,
          split_asset_ids,
          new_title,
          username,
          orgId,
        );

      if (!newIncident) {
        res
          .status(404)
          .json({ error: `Original incident #${originalId} not found` });
        return;
      }

      await logAudit(
        (req as any).user?.id,
        username,
        "OPERATIONS_SPLIT_INCIDENT",
        `incident:${originalId}`,
        `Split into new incident #${newIncident.id}`,
        req.ip || "",
        orgId,
      );

      res.status(201).json({ success: true, new_incident: newIncident });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ─── 5. ITSM Ticket Operations ────────────────────────────────────────────────

operationsRouter.post(
  "/incidents/:id/itsm/sync",
  requireRole(
    "super_admin",
    "org_admin",
    "soc_analyst",
    "demo_admin",
    "demo_analyst",
  ),
  async (req: Request, res: Response) => {
    try {
      const orgId = getOrgId((req as any).user!);
      const id = Number(req.params.id);
      const incident = IncidentOperationsService.getInstance().getIncidentById(
        id,
        orgId,
      );

      if (!incident) {
        res.status(404).json({ error: `Incident #${id} not found` });
        return;
      }

      if (!incident.itsm_ticket) {
        // Create ticket
        await ITSMSyncService.getInstance().createTicketForIncident(incident);
      } else {
        // Poll status
        await ITSMSyncService.getInstance().pollAndSyncFromITSM(incident);
      }

      res.json({ success: true, itsm_ticket: incident.itsm_ticket });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ─── 6. Teams Management ──────────────────────────────────────────────────────

operationsRouter.get("/teams", (req: Request, res: Response) => {
  const orgId = getOrgId((req as any).user!);
  const teams = TeamService.getInstance().listTeams(orgId);
  res.json({ success: true, count: teams.length, teams });
});

operationsRouter.post(
  "/teams",
  requireRole("super_admin", "org_admin", "demo_admin"),
  (req: Request, res: Response) => {
    const orgId = getOrgId((req as any).user!);
    const team = TeamService.getInstance().createTeam(orgId, req.body);
    res.status(201).json({ success: true, team });
  },
);

// ─── 7. Alert Routing Rules ───────────────────────────────────────────────────

operationsRouter.get("/routing-rules", (req: Request, res: Response) => {
  const orgId = getOrgId((req as any).user!);
  const rules = AlertRoutingEngine.getInstance().listRules(orgId);
  res.json({ success: true, count: rules.length, rules });
});

operationsRouter.post(
  "/routing-rules",
  requireRole("super_admin", "org_admin", "demo_admin"),
  (req: Request, res: Response) => {
    const orgId = getOrgId((req as any).user!);
    const rule = AlertRoutingEngine.getInstance().createRule(orgId, req.body);
    res.status(201).json({ success: true, rule });
  },
);

// ─── 8. SLA Policies ──────────────────────────────────────────────────────────

operationsRouter.get("/sla-policies", (req: Request, res: Response) => {
  const orgId = getOrgId((req as any).user!);
  const policies = SlaEngine.getInstance().listPolicies(orgId);
  res.json({ success: true, count: policies.length, policies });
});

operationsRouter.post(
  "/sla-policies",
  requireRole("super_admin", "org_admin", "demo_admin"),
  (req: Request, res: Response) => {
    const orgId = getOrgId((req as any).user!);
    const policy = SlaEngine.getInstance().createPolicy(orgId, req.body);
    res.status(201).json({ success: true, policy });
  },
);

// ─── 9. Maintenance Windows ───────────────────────────────────────────────────

operationsRouter.get("/maintenance-windows", (req: Request, res: Response) => {
  const orgId = getOrgId((req as any).user!);
  const windows = MaintenanceService.getInstance().listWindows(orgId);
  res.json({ success: true, count: windows.length, windows });
});

operationsRouter.post(
  "/maintenance-windows",
  requireRole("super_admin", "org_admin", "demo_admin"),
  (req: Request, res: Response) => {
    const orgId = getOrgId((req as any).user!);
    const win = MaintenanceService.getInstance().createWindow(orgId, req.body);
    res.status(201).json({ success: true, window: win });
  },
);

// ─── 10. ITSM Configurations (Credentials Redacted) ───────────────────────────

operationsRouter.get("/itsm/configs", (req: Request, res: Response) => {
  const orgId = getOrgId((req as any).user!);
  const configs = ITSMSyncService.getInstance()
    .listConfigs(orgId)
    .map((c) => ({
      ...c,
      auth_credentials: {
        username: c.auth_credentials.username,
        api_token: c.auth_credentials.api_token ? "••••••••" : undefined,
        client_secret: c.auth_credentials.client_secret
          ? "••••••••"
          : undefined,
      },
    }));
  res.json({ success: true, configs });
});

// ─── 11. Notification History / Operations Center ─────────────────────────────

operationsRouter.get(
  "/notifications/history",
  (req: Request, res: Response) => {
    const history = NotificationDispatcher.getInstance().getDeliveryHistory();
    res.json({ success: true, count: history.length, history });
  },
);
