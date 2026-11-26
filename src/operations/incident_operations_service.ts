/**
 * Aegis Enterprise Operations — Incident Operations Service
 * Master coordinator for enterprise incident lifecycle, priority triage,
 * routing, notifications, SLA tracking, escalations, analyst operations, and ITSM sync.
 */

import type {
  EnrichedOperationalIncident,
  IncidentNote,
  IncidentPriority,
  IncidentSeverity,
  IncidentSourceType,
  IncidentStatus,
  SlaPauseReason,
} from "./types.js";
import { PriorityCalculator } from "./priority_calculator.js";
import { TeamService } from "./teams/team_service.js";
import { AlertRoutingEngine } from "./routing/alert_routing_engine.js";
import { NotificationDispatcher } from "./notifications/notification_dispatcher.js";
import { SlaEngine } from "./sla/sla_engine.js";
import { EscalationEngine } from "./escalation/escalation_engine.js";
import { MaintenanceService } from "./maintenance/maintenance_service.js";
import { ITSMSyncService } from "./itsm/itsm_sync_service.js";
import { dbRun, dbGet, dbAll } from "../server_db.js";
import { shouldUsePrisma } from "../infrastructure/repositories/infrastructure_repository.js";
import { getPrismaClient } from "../saas/prisma_client.js";

export class IncidentOperationsService {
  private static instance: IncidentOperationsService;
  // Map<orgId, Map<incidentId, EnrichedOperationalIncident>>
  private incidents: Map<number, Map<number, EnrichedOperationalIncident>> =
    new Map();
  private nextId = 100;

  private constructor() {
    this.seedDemoIncident();
  }

  static getInstance(): IncidentOperationsService {
    if (!IncidentOperationsService.instance) {
      IncidentOperationsService.instance = new IncidentOperationsService();
    }
    return IncidentOperationsService.instance;
  }

  reset(): void {
    this.incidents.clear();
    this.nextId = 100;
    TeamService.getInstance().reset();
    AlertRoutingEngine.getInstance().reset();
    NotificationDispatcher.getInstance().resetCooldowns();
    SlaEngine.getInstance().reset();
    EscalationEngine.getInstance().reset();
    MaintenanceService.getInstance().reset();
    ITSMSyncService.getInstance().reset();
    this.seedDemoIncident();
  }

  private seedDemoIncident(): void {
    const now = new Date();
    const sla = SlaEngine.getInstance().initializeTracker("P1", 1, now);
    const escalation = EscalationEngine.getInstance().initializeTracker(1, now);

    const demoIncident: EnrichedOperationalIncident = {
      id: 1,
      organization_id: 1,
      title: "Core Backbone Switch Failure Cascade",
      description:
        "Root Core-SW-01 failure causing link drop across 2 distribution switches, 4 access switches, 32 PCs, and 35 security cameras.",
      status: "OPEN",
      severity: "CRITICAL",
      priority: "P1",
      source_type: "NETWORK",
      detection_time: now,
      root_cause: "Core-SW-01",
      root_cause_confidence: 0.88,
      root_cause_evidence: [
        "First failure detected at 16:32:01 (+30 pts)",
        "Upstream provider covering 100% of 68 cascade failures (+20 pts)",
        "Critical infrastructure device (+10 pts)",
      ],
      blast_radius_score: 100,
      affected_asset_count: 75,
      affected_asset_ids: [1, 2, 3, 4, 5, 6, 7],
      assigned_team_id: 1,
      assigned_team_name: "Network Operations Center (NOC)",
      sla,
      escalation,
      in_maintenance_window: false,
      itsm_ticket: {
        provider: "MOCK",
        external_ticket_id: "AEGIS-1001",
        external_ticket_url: "https://jira.demo.aegis.corp/browse/AEGIS-1001",
        external_status: "OPEN",
        last_synced_at: now,
        sync_status: "SYNCED",
        retry_count: 0,
      },
      timeline: [
        {
          timestamp: now,
          event: "Incident created via Correlation Engine",
          source: "Aegis Correlation",
        },
        {
          timestamp: now,
          event: "Routed to Network Operations Center (NOC)",
          source: "Routing Engine",
        },
        {
          timestamp: now,
          event: "P1 SLA Policy initialized (15m Ack, 60m Resolve)",
          source: "SLA Engine",
        },
        {
          timestamp: now,
          event: "Dispatched notifications to NOC on-call and PagerDuty",
          source: "Notification Dispatcher",
        },
        {
          timestamp: now,
          event: "Synchronized to external ITSM ticket AEGIS-1001",
          source: "ITSM Sync",
        },
      ],
      notes: [
        {
          id: "note-1",
          incident_id: 1,
          author_username: "system",
          content:
            "Automated topological correlation designated Core-SW-01 as single point of failure.",
          created_at: now,
          is_system: true,
        },
      ],
      created_at: now,
      updated_at: now,
    };

    if (!this.incidents.has(1)) {
      this.incidents.set(1, new Map());
    }
    this.incidents.get(1)!.set(1, demoIncident);
  }

  /**
   * Create or ingest an operational incident with full enrichment, routing, SLA, and ITSM
   */
  async createIncident(
    orgIdOrData: number | any,
    dataIfFirstIsOrgId?: any,
  ): Promise<EnrichedOperationalIncident> {
    let orgId: number;
    let data: any;

    if (typeof orgIdOrData === "number") {
      orgId = orgIdOrData;
      data = dataIfFirstIsOrgId;
    } else {
      orgId = orgIdOrData.organization_id || 1;
      data = orgIdOrData;
    }

    const id = this.nextId++;
    const now = data.detection_time || new Date();

    // 1. Calculate Priority
    const priorityResult = PriorityCalculator.calculate({
      severity: data.severity,
      source_type: data.source_type,
      blast_radius_score: data.blast_radius_score ?? 0,
      total_affected_assets:
        data.affected_asset_count ?? (data.affected_asset_ids?.length || 1),
      critical_asset_count: (data.blast_radius_score ?? 0) >= 80 ? 1 : 0,
    });

    // 2. Check Maintenance Windows
    const maintCheck = MaintenanceService.getInstance().checkMaintenance(
      orgId,
      data.affected_asset_ids,
      data.site || data.affected_site_ids?.[0],
      now,
    );

    // 3. Initialize SLA & Escalation
    const sla = SlaEngine.getInstance().initializeTracker(
      priorityResult.priority,
      orgId,
      now,
    );
    const escalation = EscalationEngine.getInstance().initializeTracker(1, now);

    const incident: EnrichedOperationalIncident = {
      id,
      organization_id: orgId,
      title: data.title,
      description: data.description,
      status: "OPEN",
      severity: data.severity,
      priority: priorityResult.priority,
      source_type: data.source_type,
      detection_time: now,
      root_cause: data.root_cause,
      root_cause_confidence: data.root_cause_confidence,
      root_cause_evidence: data.root_cause_evidence,
      blast_radius_score: data.blast_radius_score,
      affected_asset_count:
        data.affected_asset_count ?? (data.affected_asset_ids?.length || 1),
      affected_asset_ids: data.affected_asset_ids || [],
      affected_site_ids: data.affected_site_ids,
      sla,
      escalation,
      in_maintenance_window: maintCheck.inMaintenance,
      maintenance_window_id: maintCheck.window?.id,
      timeline: [
        {
          timestamp: now,
          event: `Incident created (${priorityResult.priority})`,
          details: priorityResult.rationale,
          source: "Aegis Operations",
        },
      ],
      notes: [],
      created_at: now,
      updated_at: now,
    };

    // 4. Alert Routing
    const routingAction =
      AlertRoutingEngine.getInstance().routeIncident(incident);
    if (routingAction.assigned_team_id) {
      const team = TeamService.getInstance().getTeamById(
        routingAction.assigned_team_id,
        orgId,
      );
      if (team) {
        incident.assigned_team_id = team.id;
        incident.assigned_team_name = team.name;
        incident.timeline.push({
          timestamp: new Date(),
          event: `Assigned to team ${team.name}`,
          source: "Routing Engine",
        });
      }
    }

    // 5. Store Incident in Memory
    if (!this.incidents.has(orgId)) {
      this.incidents.set(orgId, new Map());
    }
    this.incidents.get(orgId)!.set(id, incident);

    // 6. Dispatch Notifications (unless suppressed by maintenance window)
    if (!maintCheck.suppressNotifications) {
      const dispatcher = NotificationDispatcher.getInstance();
      for (const ch of routingAction.notification_channels) {
        dispatcher.dispatch(ch.type, ch.target, {
          incident_id: id,
          organization_id: orgId,
          title: incident.title,
          source_type: incident.source_type,
          severity: incident.severity,
          priority: incident.priority,
          root_cause: incident.root_cause,
          root_cause_confidence: incident.root_cause_confidence,
          affected_asset_count: incident.affected_asset_count,
          assigned_team: incident.assigned_team_name || undefined,
          first_seen: incident.detection_time,
          status: incident.status,
          event_type: "INCIDENT_CREATED",
        });
      }
    } else {
      incident.timeline.push({
        timestamp: new Date(),
        event: "Notifications suppressed by active Maintenance Window",
        details: `Window #${maintCheck.window?.id}: ${maintCheck.window?.title}`,
        source: "Maintenance Service",
      });
    }

    // 7. ITSM Integration (if rule specifies ticket creation)
    if (routingAction.create_itsm_ticket) {
      await ITSMSyncService.getInstance().createTicketForIncident(incident);
      if (incident.itsm_ticket?.external_ticket_id) {
        incident.timeline.push({
          timestamp: new Date(),
          event: `Created external ITSM ticket ${incident.itsm_ticket.external_ticket_id}`,
          details: incident.itsm_ticket.external_ticket_url,
          source: "ITSM Integration",
        });
      }
    }

    // 8. Persist to Aegis Incidents Table
    await this.syncToDatabase(incident);

    return incident;
  }

  /**
   * Fast in-memory creation for high throughput scale benchmarks
   */
  createIncidentInMemoryOnly(
    orgIdOrData: number | any,
    dataIfFirstIsOrgId?: any,
  ): EnrichedOperationalIncident {
    let orgId: number;
    let data: any;
    if (typeof orgIdOrData === "number") {
      orgId = orgIdOrData;
      data = dataIfFirstIsOrgId;
    } else {
      orgId = orgIdOrData.organization_id || 1;
      data = orgIdOrData;
    }
    const id = this.nextId++;
    const now = data.detection_time || new Date();
    const priorityResult = PriorityCalculator.calculate({
      severity: data.severity || "MEDIUM",
      source_type: data.source_type || "SYSTEM",
      blast_radius_score: data.blast_radius_score ?? 0,
      total_affected_assets: data.affected_asset_count ?? 1,
    });
    const sla = SlaEngine.getInstance().initializeTracker(
      priorityResult.priority,
      orgId,
      now,
    );
    const escalation = EscalationEngine.getInstance().initializeTracker(1, now);
    const incident: EnrichedOperationalIncident = {
      id,
      organization_id: orgId,
      title: data.title,
      description: data.description,
      status: "OPEN",
      severity: data.severity || "MEDIUM",
      priority: priorityResult.priority,
      source_type: data.source_type || "SYSTEM",
      detection_time: now,
      blast_radius_score: data.blast_radius_score,
      affected_asset_count: data.affected_asset_count ?? 1,
      affected_asset_ids: data.affected_asset_ids || [],
      sla,
      escalation,
      in_maintenance_window: false,
      timeline: [
        { timestamp: now, event: "Created", source: "Memory Benchmark" },
      ],
      notes: [],
      created_at: now,
      updated_at: now,
    };
    if (!this.incidents.has(orgId)) {
      this.incidents.set(orgId, new Map());
    }
    this.incidents.get(orgId)!.set(id, incident);
    return incident;
  }

  getIncident(
    orgIdOrId: number,
    idIfFirstIsOrg?: number,
  ): EnrichedOperationalIncident | null {
    if (idIfFirstIsOrg !== undefined) {
      return this.getIncidentById(idIfFirstIsOrg, orgIdOrId);
    }
    for (const orgMap of this.incidents.values()) {
      const match = orgMap.get(orgIdOrId);
      if (match) return match;
    }
    return null;
  }

  getIncidentById(
    id: number,
    orgId: number,
  ): EnrichedOperationalIncident | null {
    const orgMap = this.incidents.get(orgId);
    if (!orgMap) return null;
    return orgMap.get(id) || null;
  }

  listIncidents(
    orgId: number,
    filters: {
      status?: IncidentStatus;
      priority?: IncidentPriority;
      severity?: IncidentSeverity;
      source_type?: IncidentSourceType;
      team_id?: number;
      limit?: number;
      offset?: number;
    } = {},
  ): EnrichedOperationalIncident[] & {
    incidents: EnrichedOperationalIncident[];
    total: number;
  } {
    const orgMap = this.incidents.get(orgId);
    if (!orgMap) {
      const empty: any = [];
      empty.incidents = [];
      empty.total = 0;
      return empty;
    }

    let list = Array.from(orgMap.values());

    if (filters.status) list = list.filter((i) => i.status === filters.status);
    if (filters.priority)
      list = list.filter((i) => i.priority === filters.priority);
    if (filters.severity)
      list = list.filter((i) => i.severity === filters.severity);
    if (filters.source_type)
      list = list.filter((i) => i.source_type === filters.source_type);
    if (filters.team_id)
      list = list.filter((i) => i.assigned_team_id === filters.team_id);

    // Sort descending by detection_time
    list.sort(
      (a, b) => b.detection_time.getTime() - a.detection_time.getTime(),
    );

    const total = list.length;
    const offset = filters.offset || 0;
    const limit = filters.limit || 5000;
    const paginated = list.slice(offset, offset + limit);

    const result: any = paginated;
    result.incidents = paginated;
    result.total = total;
    return result;
  }

  /**
   * Operator Acknowledge
   */
  async acknowledgeIncident(
    arg1: number,
    arg2: string | number,
    arg3?: number | string,
  ): Promise<EnrichedOperationalIncident> {
    let id: number;
    let username: string;
    let orgId: number;

    if (typeof arg2 === "number") {
      orgId = arg1;
      id = arg2;
      username = (arg3 as string) || "analyst";
    } else {
      id = arg1;
      username = arg2;
      orgId = (arg3 as number) || 1;
    }

    const incident = this.getIncident(orgId, id);
    if (!incident)
      throw new Error(`Incident #${id} not found in org #${orgId}`);

    const now = new Date();
    incident.status = "ACKNOWLEDGED";
    incident.acknowledged_at = now;
    incident.acknowledged_by = username;
    incident.updated_at = now;

    if (incident.sla) {
      incident.sla = SlaEngine.getInstance().recordAcknowledgement(
        incident.sla,
        now,
      );
    }

    incident.timeline.push({
      timestamp: now,
      event: `Acknowledged by ${username}`,
      source: "SOC Operator",
    });

    await this.syncToDatabase(incident);
    return incident;
  }

  /**
   * Operator Assignment
   */
  async assignIncident(
    arg1: number,
    arg2: number | any,
    arg3?: any,
    arg4?: string,
  ): Promise<EnrichedOperationalIncident> {
    let id: number;
    let orgId: number;
    let assignee: any;
    let actor: string;

    if (typeof arg2 === "number") {
      orgId = arg1;
      id = arg2;
      assignee = arg3;
      actor = arg4 || "system";
    } else {
      id = arg1;
      orgId = 1;
      assignee = arg2;
      actor = (arg3 as string) || "system";
    }

    const incident = this.getIncident(orgId, id);
    if (!incident)
      throw new Error(`Incident #${id} not found in org #${orgId}`);

    if (assignee.assigned_user || assignee.username) {
      incident.assigned_to_username =
        assignee.assigned_user || assignee.username;
      (incident as any).assigned_user = incident.assigned_to_username;
    }
    if (
      assignee.assigned_team_id !== undefined ||
      assignee.team_id !== undefined
    ) {
      incident.assigned_team_id = assignee.assigned_team_id ?? assignee.team_id;
    }
    if (assignee.assigned_team_name || assignee.team_name) {
      incident.assigned_team_name =
        assignee.assigned_team_name || assignee.team_name;
    }

    incident.status = "ASSIGNED";
    incident.updated_at = new Date();

    const targetDesc = incident.assigned_to_username
      ? `user ${incident.assigned_to_username}`
      : incident.assigned_team_name
        ? `team ${incident.assigned_team_name}`
        : "updated assignee";

    incident.timeline.push({
      timestamp: new Date(),
      event: `Assigned to ${targetDesc} by ${actor}`,
      source: "SOC Operations",
    });

    await this.syncToDatabase(incident);
    return incident;
  }

  /**
   * Status change
   */
  async updateIncidentStatus(
    arg1: number,
    arg2: number | IncidentStatus,
    arg3?: string | IncidentStatus,
    arg4?: string | number,
  ): Promise<EnrichedOperationalIncident> {
    let orgId: number;
    let id: number;
    let status: IncidentStatus;
    let username: string;

    if (typeof arg2 === "number") {
      orgId = arg1;
      id = arg2;
      status = arg3 as IncidentStatus;
      username = (arg4 as string) || "operator";
    } else {
      id = arg1;
      status = arg2 as IncidentStatus;
      username = (arg3 as string) || "operator";
      orgId = (arg4 as number) || 1;
    }

    const incident = this.getIncident(orgId, id);
    if (!incident) throw new Error(`Incident #${id} not found`);

    incident.status = status;
    incident.updated_at = new Date();
    incident.timeline.push({
      timestamp: new Date(),
      event: `Status changed to ${status} by ${username}`,
      source: "SOC Operator",
    });

    await this.syncToDatabase(incident);
    return incident;
  }

  /**
   * Pause SLA Clock
   */
  async pauseSla(
    id: number,
    reason: SlaPauseReason,
    username: string,
    orgId: number,
  ): Promise<EnrichedOperationalIncident | null> {
    const incident = this.getIncidentById(id, orgId);
    if (!incident || !incident.sla) return null;

    const now = new Date();
    incident.sla = SlaEngine.getInstance().pauseSla(incident.sla, reason, now);
    incident.updated_at = now;

    incident.timeline.push({
      timestamp: now,
      event: `SLA paused by ${username} (Reason: ${reason})`,
      source: "SLA Engine",
    });

    await this.syncToDatabase(incident);
    return incident;
  }

  /**
   * Resume SLA Clock
   */
  async resumeSla(
    id: number,
    username: string,
    orgId: number,
  ): Promise<EnrichedOperationalIncident | null> {
    const incident = this.getIncidentById(id, orgId);
    if (!incident || !incident.sla) return null;

    const now = new Date();
    incident.sla = SlaEngine.getInstance().resumeSla(incident.sla, now);
    incident.updated_at = now;

    incident.timeline.push({
      timestamp: now,
      event: `SLA resumed by ${username}`,
      source: "SLA Engine",
    });

    await this.syncToDatabase(incident);
    return incident;
  }

  /**
   * Resolve Incident
   */
  async resolveIncident(
    arg1: number,
    arg2: string | number,
    arg3?: string,
    arg4?: string | number,
  ): Promise<EnrichedOperationalIncident> {
    let id: number;
    let orgId: number;
    let username: string;
    let resolution: string;

    if (typeof arg2 === "number") {
      orgId = arg1;
      id = arg2;
      username = arg3 || "analyst";
      resolution = (arg4 as string) || "Resolved";
    } else {
      id = arg1;
      orgId = (arg4 as number) || 1;
      resolution = arg2;
      username = arg3 || "analyst";
    }

    const incident = this.getIncident(orgId, id);
    if (!incident)
      throw new Error(`Incident #${id} not found in org #${orgId}`);

    const now = new Date();
    incident.status = "RESOLVED";
    incident.resolution = resolution;
    (incident as any).resolution_notes = resolution;
    (incident as any).resolved_by = username;
    incident.resolved_at = now;
    incident.updated_at = now;

    if (incident.sla) {
      incident.sla = SlaEngine.getInstance().recordResolution(
        incident.sla,
        now,
      );
    }

    incident.timeline.push({
      timestamp: now,
      event: `Resolved by ${username}: ${resolution}`,
      source: "SOC Operator",
    });

    // Sync resolution to external ITSM ticket
    await ITSMSyncService.getInstance().syncResolutionToITSM(
      incident,
      resolution,
    );

    await this.syncToDatabase(incident);

    // Notify resolution immediately bypassing cooldown
    NotificationDispatcher.getInstance().dispatchIncidentEvent(
      incident,
      "INCIDENT_RESOLVED",
    );

    return incident;
  }

  /**
   * Reopen Incident
   */
  async reopenIncident(
    arg1: number,
    arg2: string | number,
    arg3?: string,
    arg4?: string | number,
  ): Promise<EnrichedOperationalIncident> {
    let id: number;
    let orgId: number;
    let username: string;
    let reason: string;

    if (typeof arg2 === "number") {
      orgId = arg1;
      id = arg2;
      username = arg3 || "analyst";
      reason = (arg4 as string) || "Reopened";
    } else {
      id = arg1;
      orgId = (arg4 as number) || 1;
      reason = arg2;
      username = arg3 || "analyst";
    }

    const incident = this.getIncident(orgId, id);
    if (!incident)
      throw new Error(`Incident #${id} not found in org #${orgId}`);

    const now = new Date();
    incident.status = "OPEN";
    incident.resolved_at = null;
    incident.updated_at = now;

    // Reset SLA clock
    incident.sla = SlaEngine.getInstance().initializeTracker(
      incident.priority,
      orgId,
      now,
    );

    incident.timeline.push({
      timestamp: now,
      event: `Incident reopened by ${username}: ${reason}`,
      source: username,
    });

    await this.syncToDatabase(incident);
    return incident;
  }

  /**
   * Add Note to Incident
   */
  async addNote(
    id: number,
    content: string,
    username: string,
    orgId: number,
  ): Promise<IncidentNote | null> {
    const incident = this.getIncident(orgId, id);
    if (!incident) return null;

    const note: IncidentNote = {
      id: `note-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      incident_id: id,
      author_username: username,
      author: username,
      content,
      created_at: new Date(),
    };

    incident.notes.push(note);
    incident.updated_at = new Date();

    incident.timeline.push({
      timestamp: new Date(),
      event: `Note added by ${username}`,
      details: content.length > 80 ? content.slice(0, 77) + "..." : content,
      source: "Analyst Notes",
    });

    await this.syncToDatabase(incident);
    return note;
  }

  /**
   * Helper alias to add note and return the updated incident
   */
  async addIncidentNote(
    arg1: number,
    arg2: string | number,
    arg3?: string,
    arg4?: string | number,
  ): Promise<EnrichedOperationalIncident> {
    let id: number;
    let orgId: number;
    let username: string;
    let content: string;

    if (typeof arg2 === "number") {
      orgId = arg1;
      id = arg2;
      username = arg3 || "analyst";
      content = (arg4 as string) || "";
    } else {
      id = arg1;
      orgId = (arg4 as number) || 1;
      content = arg2;
      username = arg3 || "analyst";
    }

    const incident = this.getIncident(orgId, id);
    if (!incident)
      throw new Error(`Incident #${id} not found in org #${orgId}`);

    await this.addNote(id, content, username, orgId);
    return incident;
  }

  /**
   * Merge Incident: merges secondary incident into primary incident
   */
  async mergeIncidents(
    arg1: number,
    arg2: number,
    arg3?: string | number,
    arg4?: string | number,
  ): Promise<EnrichedOperationalIncident> {
    let orgId: number;
    let primaryId: number;
    let secondaryId: number;
    let username: string;

    if (typeof arg4 === "number") {
      primaryId = arg1;
      secondaryId = arg2;
      username = (arg3 as string) || "analyst";
      orgId = arg4;
    } else if (typeof arg3 === "number") {
      orgId = arg1;
      primaryId = arg2;
      secondaryId = arg3;
      username = (arg4 as string) || "analyst";
    } else {
      orgId = 1;
      primaryId = arg1;
      secondaryId = arg2;
      username = (arg3 as string) || "analyst";
    }

    const primary = this.getIncident(orgId, primaryId);
    const secondary = this.getIncident(orgId, secondaryId);
    if (!primary || !secondary)
      throw new Error("Could not find incidents to merge");

    // Union affected assets
    const mergedAssetIds = Array.from(
      new Set([...primary.affected_asset_ids, ...secondary.affected_asset_ids]),
    );
    primary.affected_asset_ids = mergedAssetIds;
    primary.affected_asset_count = mergedAssetIds.length;

    // Merge notes & timeline
    primary.notes.push(...secondary.notes);
    primary.timeline.push({
      timestamp: new Date(),
      event: `Merged Incident #${secondary.id} into Incident #${primary.id} by ${username}`,
      source: "SOC Operator",
    });

    // Close secondary
    secondary.status = "RESOLVED";
    secondary.resolution = `Merged into Incident #${primary.id}`;
    (secondary as any).resolution_notes = `Merged into Incident #${primary.id}`;
    secondary.resolved_at = new Date();
    secondary.updated_at = new Date();

    await this.syncToDatabase(primary);
    await this.syncToDatabase(secondary);
    return primary;
  }

  /**
   * Split Incident: separates a subset of assets into a new incident
   */
  async splitIncident(
    arg1: number,
    arg2: number | any,
    arg3?: any,
    arg4?: string,
    arg5?: number,
  ): Promise<EnrichedOperationalIncident> {
    let orgId: number;
    let originalId: number;
    let splitAssetIds: number[];
    let newTitle: string;
    let username: string;
    let source_type: IncidentSourceType | undefined;
    let severity: IncidentSeverity | undefined;

    if (typeof arg2 === "number") {
      orgId = arg1;
      originalId = arg2;
      if (typeof arg3 === "object" && !Array.isArray(arg3)) {
        splitAssetIds = arg3.affected_asset_ids || [];
        newTitle = arg3.title || "Split Incident";
        username = arg3.split_by || "analyst";
        source_type = arg3.source_type;
        severity = arg3.severity;
      } else {
        splitAssetIds = arg3 || [];
        newTitle = arg4 || "Split Incident";
        username = (arg5 as any) || "analyst";
      }
    } else {
      orgId = 1;
      originalId = arg1;
      splitAssetIds = arg2.affected_asset_ids || [];
      newTitle = arg2.title || "Split Incident";
      username = arg2.split_by || "analyst";
      source_type = arg2.source_type;
      severity = arg2.severity;
    }

    const original = this.getIncident(orgId, originalId);
    if (!original)
      throw new Error(`Original incident #${originalId} not found`);

    // Remove split assets from original
    original.affected_asset_ids = original.affected_asset_ids.filter(
      (id) => !splitAssetIds.includes(id),
    );
    original.affected_asset_count = original.affected_asset_ids.length;
    original.timeline.push({
      timestamp: new Date(),
      event: `Split ${splitAssetIds.length} assets into new incident by ${username}`,
      source: "SOC Operator",
    });

    // Create new incident for split assets
    const newIncident = await this.createIncident(orgId, {
      title: newTitle,
      description: `Separated from Incident #${original.id} by ${username}`,
      source_type: source_type || original.source_type,
      severity: severity || original.severity,
      affected_asset_ids: splitAssetIds,
      affected_asset_count: splitAssetIds.length,
    });

    await this.syncToDatabase(original);
    return newIncident;
  }

  /**
   * Database Synchronization (Dual-mode: PostgreSQL & SQLite)
   */
  private async syncToDatabase(
    incident: EnrichedOperationalIncident,
  ): Promise<void> {
    try {
      if (await shouldUsePrisma()) {
        const prisma = getPrismaClient();
        await prisma.incident.upsert({
          where: { id: BigInt(incident.id) },
          update: {
            title: incident.title,
            description: incident.description,
            status: incident.status,
            severity: incident.severity,
            root_cause: incident.root_cause,
            resolution: incident.resolution,
          },
          create: {
            id: BigInt(incident.id),
            organization_id: incident.organization_id,
            title: incident.title,
            description: incident.description,
            status: incident.status,
            severity: incident.severity,
            detection_time: incident.detection_time,
            root_cause: incident.root_cause,
          },
        });
      } else {
        // SQLite Demo Mode — Map status safely to legacy CHECK constraint ('OPEN','INVESTIGATING','MITIGATED','CLOSED')
        const legacyStatus = this.toLegacyStatus(incident.status);
        await dbRun(
          `INSERT INTO incidents (id, title, description, severity, status, detection_time, root_cause, resolution, organization_id)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             title=excluded.title,
             description=excluded.description,
             severity=excluded.severity,
             status=excluded.status,
             root_cause=excluded.root_cause,
             resolution=excluded.resolution,
             updated_at=strftime('%s','now')`,
          [
            incident.id,
            incident.title,
            incident.description || "",
            incident.severity,
            legacyStatus,
            incident.detection_time.getTime() / 1000,
            incident.root_cause || "",
            incident.resolution || "",
            incident.organization_id,
          ],
        );
      }
    } catch (err: any) {
      // Non-blocking persistence warning
      console.warn(
        `[IncidentOperationsService] DB sync notice: ${err.message}`,
      );
    }
  }

  private toLegacyStatus(status: IncidentStatus): string {
    switch (status) {
      case "RESOLVED":
        return "MITIGATED";
      case "ACKNOWLEDGED":
      case "ASSIGNED":
      case "MITIGATING":
        return "INVESTIGATING";
      case "CLOSED":
        return "CLOSED";
      case "OPEN":
      default:
        return "OPEN";
    }
  }
}
