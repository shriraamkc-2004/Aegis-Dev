/**
 * Aegis Phase 4: Enterprise Incident Operations & Alert Routing Test Suite
 * Comprehensive tests for:
 * - Incident operations (create, update, acknowledge, assign, resolve, reopen, merge, split, notes)
 * - Priority calculation (P1–P4)
 * - Teams & Alert routing engine
 * - Notification providers, multi-channel dispatch, cooldowns, deduplication, storm control
 * - SLA tracking (clock, pause, resume, warning, breach)
 * - Escalation engine (tiered progression, duplicate prevention, SLA-driven)
 * - Maintenance windows (alert suppression, event retention)
 * - ITSM integration (Mock provider, Jira/ServiceNow abstractions, idempotency, retries, failure isolation)
 * - Multi-tenancy & credential protection
 */

import {
  IncidentOperationsService,
  PriorityCalculator,
  TeamService,
  AlertRoutingEngine,
  NotificationDispatcher,
  MockNotificationProvider,
  SlaEngine,
  EscalationEngine,
  MaintenanceService,
  ITSMSyncService,
  MockITSMProvider,
} from "../../src/operations/index.js";
import type {
  IncidentPriority,
  IncidentSeverity,
} from "../../src/operations/types.js";

describe("Phase 4: Enterprise Incident Operations & Alert Routing", () => {
  let operationsService: IncidentOperationsService;
  let mockNotification: MockNotificationProvider;
  let mockITSM: MockITSMProvider;

  beforeEach(() => {
    operationsService = IncidentOperationsService.getInstance();
    operationsService.reset();

    mockNotification = new MockNotificationProvider();
    mockITSM = new MockITSMProvider();

    const dispatcher = NotificationDispatcher.getInstance();
    dispatcher.registerProvider(mockNotification);

    const itsmService = ITSMSyncService.getInstance();
    itsmService.registerProvider(mockITSM);
  });

  // ==========================================
  // 1. INCIDENT OPERATIONS & LIFECYCLE
  // ==========================================
  describe("1. Incident Operations & Lifecycle", () => {
    it("creates an enriched operational incident with auto-calculated priority and SLA", async () => {
      const incident = await operationsService.createIncident({
        organization_id: 1,
        title: "Database Cluster Primary Node Failure",
        description:
          "Primary PostgreSQL node stopped responding to health checks",
        severity: "CRITICAL",
        source_type: "DATABASE",
        root_cause: "db-primary-01",
        root_cause_confidence: 0.95,
        blast_radius_score: 85,
        affected_asset_count: 12,
        affected_asset_ids: [101, 102, 103],
        site: "DC-North",
      });

      expect(incident.id).toBeDefined();
      expect(incident.organization_id).toBe(1);
      expect(incident.status).toBe("OPEN");
      expect(incident.priority).toBe("P1");
      expect(incident.sla).toBeDefined();
      expect(incident.sla.policy.priority).toBe("P1");
      expect(incident.sla.status).toBe("ON_TRACK");
      expect(incident.escalation).toBeDefined();
      expect(incident.escalation.current_level).toBe(1);
      expect(incident.timeline.length).toBeGreaterThan(0);
    });

    it("transitions through standard operational lifecycle: ACKNOWLEDGED -> INVESTIGATING -> MITIGATING -> RESOLVED -> CLOSED", async () => {
      const inc = await operationsService.createIncident({
        organization_id: 1,
        title: "Edge Gateway Degraded",
        description: "High packet loss on WAN port",
        severity: "HIGH",
        source_type: "NETWORK",
      });

      // Acknowledge
      const ack = await operationsService.acknowledgeIncident(
        1,
        inc.id,
        "analyst_alice",
      );
      expect(ack.status).toBe("ACKNOWLEDGED");
      expect(ack.acknowledged_by).toBe("analyst_alice");
      expect(ack.sla.acknowledged_at).toBeDefined();

      // Update to INVESTIGATING
      const inv = await operationsService.updateIncidentStatus(
        1,
        inc.id,
        "INVESTIGATING",
        "analyst_alice",
      );
      expect(inv.status).toBe("INVESTIGATING");

      // Update to MITIGATING
      const mit = await operationsService.updateIncidentStatus(
        1,
        inc.id,
        "MITIGATING",
        "analyst_alice",
      );
      expect(mit.status).toBe("MITIGATING");

      // Resolve
      const res = await operationsService.resolveIncident(
        1,
        inc.id,
        "analyst_alice",
        "Replaced faulty SFP module",
      );
      expect(res.status).toBe("RESOLVED");
      expect(res.resolution_notes).toContain("Replaced faulty SFP module");
      expect(res.resolved_by).toBe("analyst_alice");
      expect(res.sla.resolved_at).toBeDefined();

      // Close
      const closed = await operationsService.updateIncidentStatus(
        1,
        inc.id,
        "CLOSED",
        "manager_bob",
      );
      expect(closed.status).toBe("CLOSED");
    });

    it("allows reopening a resolved incident with full audit trail", async () => {
      const inc = await operationsService.createIncident({
        organization_id: 1,
        title: "Intermittent VPN Tunnel Drops",
        description: "IPsec tunnel flapping",
        severity: "MEDIUM",
        source_type: "NETWORK",
      });

      await operationsService.resolveIncident(
        1,
        inc.id,
        "analyst_alice",
        "Flushed SA cache",
      );
      const reopened = await operationsService.reopenIncident(
        1,
        inc.id,
        "analyst_alice",
        "Tunnel dropped again after 10 mins",
      );

      expect(reopened.status).toBe("OPEN");
      const reopenEvent = reopened.timeline.find((t) =>
        t.event.includes("reopened"),
      );
      expect(reopenEvent).toBeDefined();
      expect(reopenEvent?.source).toBe("analyst_alice");
    });

    it("supports incident assignment to users and operational teams", async () => {
      const inc = await operationsService.createIncident({
        organization_id: 1,
        title: "ESXi Host 03 PSOD",
        description: "Kernel panic on ESXi node",
        severity: "HIGH",
        source_type: "SERVER",
      });

      const assigned = await operationsService.assignIncident(1, inc.id, {
        assigned_user: "sysadmin_carol",
        assigned_team_id: 2,
        assigned_team_name: "Systems & Cloud Team",
      });

      expect(assigned.assigned_user).toBe("sysadmin_carol");
      expect(assigned.assigned_team_id).toBe(2);
      expect(assigned.assigned_team_name).toBe("Systems & Cloud Team");
      expect(assigned.status).toBe("ASSIGNED");
    });

    it("supports adding immutable chronological analyst notes", async () => {
      const inc = await operationsService.createIncident({
        organization_id: 1,
        title: "Suspicious Kerberos TGS Requests",
        description: "Potential Kerberoasting activity detected",
        severity: "HIGH",
        source_type: "SECURITY",
      });

      await operationsService.addIncidentNote(
        1,
        inc.id,
        "soc_analyst",
        "Extracted SPN list from Event ID 4769.",
      );
      const updated = await operationsService.addIncidentNote(
        1,
        inc.id,
        "soc_lead",
        "User account disabled in AD as precaution.",
      );

      expect(updated.notes.length).toBe(2);
      expect(updated.notes[0].author).toBe("soc_analyst");
      expect(updated.notes[1].content).toContain("User account disabled");
    });

    it("supports merging child incident into parent with history and affected asset transfer", async () => {
      const parent = await operationsService.createIncident({
        organization_id: 1,
        title: "Parent: Switch Fabric Flap",
        description: "Spine switch 1 fabric down",
        severity: "CRITICAL",
        source_type: "NETWORK",
        affected_asset_ids: [1, 2],
        affected_asset_count: 2,
      });

      const child = await operationsService.createIncident({
        organization_id: 1,
        title: "Child: Leaf Switch 04 Isolated",
        description: "Leaf 4 lost uplink",
        severity: "HIGH",
        source_type: "NETWORK",
        affected_asset_ids: [3, 4, 5],
        affected_asset_count: 3,
      });

      const mergedParent = await operationsService.mergeIncidents(
        1,
        parent.id,
        child.id,
        "soc_lead",
      );
      expect(mergedParent.affected_asset_ids).toContain(3);
      expect(mergedParent.affected_asset_ids).toContain(4);
      expect(mergedParent.affected_asset_count).toBe(5);

      const childAfter = operationsService.getIncident(1, child.id);
      expect(childAfter?.status).toBe("RESOLVED");
      expect(childAfter?.resolution_notes).toContain(
        `Merged into Incident #${parent.id}`,
      );
    });

    it("supports splitting an incident into a new secondary incident", async () => {
      const parent = await operationsService.createIncident({
        organization_id: 1,
        title: "Combined Incident: Ransomware & Switch Offline",
        description:
          "Suspicious lateral movement and access switch unreachability",
        severity: "CRITICAL",
        source_type: "SECURITY",
        affected_asset_ids: [10, 20, 30],
        affected_asset_count: 3,
      });

      const secondary = await operationsService.splitIncident(1, parent.id, {
        title: "Split Off: Access Switch Offline Inspection",
        description: "Hardware diagnostics on switch 30",
        source_type: "NETWORK",
        severity: "MEDIUM",
        affected_asset_ids: [30],
        split_by: "soc_lead",
      });

      expect(secondary.id).toBeDefined();
      expect(secondary.id).not.toBe(parent.id);
      expect(secondary.source_type).toBe("NETWORK");
      expect(secondary.affected_asset_ids).toEqual([30]);

      const parentAfter = operationsService.getIncident(1, parent.id);
      expect(parentAfter?.affected_asset_ids).toEqual([10, 20]);
    });
  });

  // ==========================================
  // 2. PRIORITY CALCULATION
  // ==========================================
  describe("2. Deterministic Priority Calculation", () => {
    it("calculates P1 for CRITICAL severity with massive blast radius or critical asset", () => {
      const priority = PriorityCalculator.calculatePriority({
        severity: "CRITICAL",
        blast_radius_score: 90,
        affected_asset_count: 40,
        critical_assets_affected: 2,
        business_impact_score: 80,
      });
      expect(priority).toBe("P1");
    });

    it("calculates P2 for HIGH severity or moderate blast radius", () => {
      const priority = PriorityCalculator.calculatePriority({
        severity: "HIGH",
        blast_radius_score: 60,
        affected_asset_count: 10,
        critical_assets_affected: 0,
      });
      expect(priority).toBe("P2");
    });

    it("calculates P3 for MEDIUM severity with limited blast radius", () => {
      const priority = PriorityCalculator.calculatePriority({
        severity: "MEDIUM",
        blast_radius_score: 25,
        affected_asset_count: 2,
      });
      expect(priority).toBe("P3");
    });

    it("calculates P4 for LOW or INFORMATIONAL incidents", () => {
      const priority = PriorityCalculator.calculatePriority({
        severity: "LOW",
        blast_radius_score: 5,
        affected_asset_count: 1,
      });
      expect(priority).toBe("P4");
    });
  });

  // ==========================================
  // 3. ALERT ROUTING ENGINE & TEAMS
  // ==========================================
  describe("3. Alert Routing Engine & Teams", () => {
    it("routes NETWORK incidents to Network Operations Center (NOC)", async () => {
      const route = await AlertRoutingEngine.getInstance().evaluateRoute({
        organization_id: 1,
        source_type: "NETWORK",
        severity: "HIGH",
        priority: "P2",
      });

      expect(route.target_team?.name).toContain("NOC");
      expect(route.notification_channels).toContain("SLACK");
      expect(route.notification_channels).toContain("EMAIL");
    });

    it("routes SECURITY incidents to Security Operations Center (SOC)", async () => {
      const route = await AlertRoutingEngine.getInstance().evaluateRoute({
        organization_id: 1,
        source_type: "SECURITY",
        severity: "CRITICAL",
        priority: "P1",
      });

      expect(route.target_team?.name).toContain("SOC");
      expect(route.notification_channels).toContain("PAGERDUTY");
      expect(route.notification_channels).toContain("DISCORD");
    });

    it("routes SERVER incidents to Systems & Cloud Team", async () => {
      const route = await AlertRoutingEngine.getInstance().evaluateRoute({
        organization_id: 1,
        source_type: "SERVER",
        severity: "MEDIUM",
        priority: "P3",
      });

      expect(route.target_team?.name).toContain("Systems");
    });

    it("allows adding custom organization-scoped routing rules", async () => {
      const customRule = AlertRoutingEngine.getInstance().addRule({
        organization_id: 1,
        name: "CCTV Failure Rule",
        priority_order: 1,
        is_active: true,
        conditions: {
          source_type: ["CCTV"],
        },
        actions: {
          target_team_id: 1,
          notification_channels: ["WEBHOOK"],
          sla_priority: "P3",
        },
      });

      const route = await AlertRoutingEngine.getInstance().evaluateRoute({
        organization_id: 1,
        source_type: "CCTV",
        severity: "HIGH",
        priority: "P2",
      });

      expect(route.rule_matched?.name).toBe("CCTV Failure Rule");
      expect(route.notification_channels).toContain("WEBHOOK");
    });
  });

  // ==========================================
  // 4. NOTIFICATION ENGINE, DEDUP & COOLDOWNS
  // ==========================================
  describe("4. Notifications, Deduplication & Storm Protection", () => {
    it("dispatches notifications to registered providers", async () => {
      const inc = await operationsService.createIncident({
        organization_id: 1,
        title: "Core Firewall High CPU",
        description: "CPU utilization sustained at 98%",
        severity: "CRITICAL",
        source_type: "NETWORK",
      });

      const sent = mockNotification.getSentPayloads();
      expect(sent.length).toBeGreaterThan(0);
      expect(sent[0].incident_id).toBe(inc.id);
      expect(sent[0].title).toContain("Core Firewall High CPU");
    });

    it("enforces priority cooldowns to suppress duplicate notifications", async () => {
      const dispatcher = NotificationDispatcher.getInstance();
      mockNotification.clear();

      const inc = await operationsService.createIncident({
        organization_id: 1,
        title: "App Server Memory Alert",
        description: "Memory above 90%",
        severity: "LOW",
        source_type: "APPLICATION",
      }); // P4: 30-min cooldown

      mockNotification.clear();

      // Dispatch identical update within cooldown window
      const dispatchResults = await dispatcher.dispatchIncidentEvent(
        inc,
        "INCIDENT_UPDATED",
        ["MOCK"],
      );
      expect(dispatchResults[0].success).toBe(true);
      expect(mockNotification.getSentPayloads().length).toBe(0); // Suppressed by cooldown
    });

    it("bypasses cooldowns on critical state transitions like RESOLUTION", async () => {
      const inc = await operationsService.createIncident({
        organization_id: 1,
        title: "Switch Port Flap",
        description: "Gi0/1 flapping",
        severity: "HIGH",
        source_type: "NETWORK",
      });

      mockNotification.clear();
      // Even if within cooldown, resolution should notify immediately
      await operationsService.resolveIncident(
        1,
        inc.id,
        "analyst_alice",
        "Port replaced",
      );

      const sent = mockNotification.getSentPayloads();
      expect(sent.some((p) => p.event_type === "INCIDENT_RESOLVED")).toBe(true);
    });

    it("isolates provider failures without crashing the notification dispatcher", async () => {
      mockNotification.setSimulateFailure(true);
      const dispatcher = NotificationDispatcher.getInstance();

      const inc = await operationsService.createIncident({
        organization_id: 1,
        title: "Storage Array Warning",
        description: "Disk enclosure temperature high",
        severity: "MEDIUM",
        source_type: "INFRASTRUCTURE",
      });

      // Dispatch should return failure result gracefully without throwing
      const results = await dispatcher.dispatchIncidentEvent(
        inc,
        "INCIDENT_UPDATED",
        ["MOCK"],
      );
      expect(results[0].success).toBe(false);
      expect(results[0].error).toContain("Simulated mock provider");
      mockNotification.setSimulateFailure(false);
    });
  });

  // ==========================================
  // 5. SLA ENGINE
  // ==========================================
  describe("5. SLA Engine (Tracking, Pause, Resume, Warning, Breach)", () => {
    it("initializes correct SLA policies per priority", () => {
      const slaEngine = SlaEngine.getInstance();
      const p1Tracker = slaEngine.initializeTracker("P1", 1);
      const p2Tracker = slaEngine.initializeTracker("P2", 2);

      expect(p1Tracker.policy.acknowledge_minutes).toBe(15);
      expect(p1Tracker.policy.resolve_minutes).toBe(60);
      expect(p2Tracker.policy.acknowledge_minutes).toBe(30);
      expect(p2Tracker.policy.resolve_minutes).toBe(240);
    });

    it("tracks acknowledgment clock and stops acknowledge timer", () => {
      const slaEngine = SlaEngine.getInstance();
      const tracker = slaEngine.initializeTracker("P1", 10);

      const ackTime = new Date(Date.now() + 5 * 60 * 1000); // 5 mins later
      const updated = slaEngine.recordAcknowledgment(tracker, ackTime);

      expect(updated.acknowledged_at).toEqual(ackTime);
      expect(updated.elapsed_acknowledge_seconds).toBe(300);
      expect(updated.status).toBe("ON_TRACK");
    });

    it("supports pausing and resuming SLA clocks with valid operational reasons", () => {
      const slaEngine = SlaEngine.getInstance();
      const start = new Date(Date.now() - 30 * 60 * 1000);
      const tracker = slaEngine.initializeTracker("P1", 11, start);

      const pauseTime = new Date(start.getTime() + 10 * 60 * 1000);
      const paused = slaEngine.pauseSla(
        tracker,
        "WAITING_FOR_VENDOR",
        pauseTime,
      );
      expect(paused.status).toBe("PAUSED");
      expect(paused.pause_reason).toBe("WAITING_FOR_VENDOR");
      expect(paused.paused_at).toEqual(pauseTime);

      // Resume 20 mins later
      const resumeTime = new Date(pauseTime.getTime() + 20 * 60 * 1000);
      const resumed = slaEngine.resumeSla(paused, resumeTime);
      expect(resumed.status).toBe("ON_TRACK");
      expect(resumed.total_paused_seconds).toBe(1200);
    });

    it("detects SLA warnings (75% elapsed) and breaches (100% elapsed)", () => {
      const slaEngine = SlaEngine.getInstance();
      // P1: 60m resolve target
      const now = Date.now();
      const start = new Date(now - 50 * 60 * 1000); // 50 mins elapsed (83% of 60m)
      const tracker = slaEngine.initializeTracker("P1", 12, start);

      const evaluatedWarning = slaEngine.evaluateSla(tracker, new Date(now));
      expect(evaluatedWarning.status).toBe("WARNING");

      // 65 mins elapsed (> 60m)
      const breachTime = new Date(start.getTime() + 65 * 60 * 1000);
      const evaluatedBreach = slaEngine.evaluateSla(tracker, breachTime);
      expect(evaluatedBreach.status).toBe("BREACHED");
      expect(evaluatedBreach.resolve_breached).toBe(true);
    });
  });

  // ==========================================
  // 6. ESCALATION ENGINE
  // ==========================================
  describe("6. Escalation Engine (Tiered Progression & Duplicate Prevention)", () => {
    it("progresses escalation levels upon SLA breach or time threshold", () => {
      const escalationEngine = EscalationEngine.getInstance();
      const start = new Date();
      const tracker = escalationEngine.initializeTracker(20, start);

      expect(tracker.current_level).toBe(1);

      // Escalate to level 2
      const level2Time = new Date(start.getTime() + 15 * 60 * 1000);
      const level2 = escalationEngine.escalate(
        tracker,
        "P1 SLA Acknowledge breach threshold",
        level2Time,
      );
      expect(level2.current_level).toBe(2);
      expect(level2.history.length).toBe(1);
      expect(level2.history[0].to_level).toBe(2);

      // Escalate to level 3
      const level3 = escalationEngine.escalate(
        level2,
        "P1 SLA Resolve breach threshold",
        new Date(),
      );
      expect(level3.current_level).toBe(3);
    });

    it("prevents duplicate escalation past maximum configured tier (Level 3)", () => {
      const escalationEngine = EscalationEngine.getInstance();
      let tracker = escalationEngine.initializeTracker(21);
      tracker = escalationEngine.escalate(tracker, "Step 1"); // -> Level 2
      tracker = escalationEngine.escalate(tracker, "Step 2"); // -> Level 3

      // Attempting to escalate past max level should remain at max level safely
      const capped = escalationEngine.escalate(tracker, "Step 3");
      expect(capped.current_level).toBe(3);
    });
  });

  // ==========================================
  // 7. MAINTENANCE WINDOWS
  // ==========================================
  describe("7. Maintenance Windows & Alert Suppression", () => {
    it("identifies active maintenance windows for site and assets", () => {
      const maintService = MaintenanceService.getInstance();
      const now = new Date();
      const window = maintService.createWindow({
        organization_id: 1,
        title: "Core Switch Firmware Upgrade",
        site: "DC-North",
        asset_ids: [10, 11],
        start_time: new Date(now.getTime() - 10 * 60 * 1000), // Started 10m ago
        end_time: new Date(now.getTime() + 50 * 60 * 1000), // Ends in 50m
        suppress_notifications: true,
        suppress_incidents: false,
        created_by: "netops_lead",
      });

      expect(maintService.isUnderMaintenance(1, [10], "DC-North", now)).toBe(
        true,
      );
      expect(maintService.isUnderMaintenance(1, [99], "DC-South", now)).toBe(
        false,
      );
    });

    it("suppresses notifications during maintenance window while retaining incident and events", async () => {
      const maintService = MaintenanceService.getInstance();
      const now = new Date();
      maintService.createWindow({
        organization_id: 1,
        title: "Scheduled SAN Maintenance",
        site: "HQ-Main",
        asset_ids: [201],
        start_time: new Date(now.getTime() - 5 * 60 * 1000),
        end_time: new Date(now.getTime() + 60 * 60 * 1000),
        suppress_notifications: true,
        suppress_incidents: false,
        created_by: "storage_admin",
      });

      mockNotification.clear();

      const inc = await operationsService.createIncident({
        organization_id: 1,
        title: "SAN Controller Offline",
        description: "Rebooting for controller firmware patch",
        severity: "CRITICAL",
        source_type: "INFRASTRUCTURE",
        affected_asset_ids: [201],
        site: "HQ-Main",
      });

      expect(inc.in_maintenance_window).toBe(true);
      // Notification suppressed by policy
      expect(mockNotification.getSentPayloads().length).toBe(0);
    });
  });

  // ==========================================
  // 8. ITSM INTEGRATION (JIRA, SERVICENOW, MOCK)
  // ==========================================
  describe("8. ITSM Integration (Idempotency, Retries & Failure Isolation)", () => {
    it("creates external ITSM ticket idempotently without creating duplicates on retries", async () => {
      const itsmService = ITSMSyncService.getInstance();
      const inc = await operationsService.createIncident({
        organization_id: 1,
        title: "Critical Database Corruption Warning",
        description: "RAID volume 2 degraded",
        severity: "CRITICAL",
        source_type: "DATABASE",
      });

      // First sync
      const ticket1 = await itsmService.syncIncidentToITSM(inc, "MOCK");
      expect(ticket1.external_ticket_id).toBeDefined();
      expect(ticket1.sync_status).toBe("SYNCED");

      // Repeated sync attempt (e.g. network retry)
      const ticket2 = await itsmService.syncIncidentToITSM(inc, "MOCK");
      // Must return identical ticket ID due to idempotency key
      expect(ticket2.external_ticket_id).toBe(ticket1.external_ticket_id);
      expect(ticket2.retry_count).toBe(0);
    });

    it("synchronizes status and bidirectional resolution to external ITSM ticket", async () => {
      const itsmService = ITSMSyncService.getInstance();
      const inc = await operationsService.createIncident({
        organization_id: 1,
        title: "Core Routing Flap",
        description: "BGP peer teardown",
        severity: "HIGH",
        source_type: "NETWORK",
      });

      await itsmService.syncIncidentToITSM(inc, "MOCK");
      await operationsService.resolveIncident(
        1,
        inc.id,
        "analyst_alice",
        "Reestablished BGP session",
      );

      const synced = await itsmService.syncIncidentToITSM(inc, "MOCK");
      expect(synced.external_status).toBe("RESOLVED");
    });

    it("isolates ITSM provider failure so Aegis incident creation is never blocked", async () => {
      mockITSM.setSimulateFailure(true);
      const itsmService = ITSMSyncService.getInstance();

      const inc = await operationsService.createIncident({
        organization_id: 1,
        title: "Branch WAN Down",
        description: "Primary ISP fiber cut",
        severity: "CRITICAL",
        source_type: "NETWORK",
      });

      // Incident was created in Aegis successfully
      expect(inc.id).toBeDefined();

      // ITSM sync fails gracefully with error recorded
      const ticket = await itsmService.syncIncidentToITSM(inc, "MOCK");
      expect(ticket.sync_status).toBe("FAILED");
      expect(ticket.last_sync_error).toContain("Simulated mock ITSM failure");

      mockITSM.setSimulateFailure(false);
    });
  });

  // ==========================================
  // 9. MULTI-TENANCY & CREDENTIAL SECURITY
  // ==========================================
  describe("9. Multi-Tenancy & Credential Security", () => {
    it("enforces strict organization boundary across incident queues", async () => {
      // Create incident in Org 1
      await operationsService.createIncident({
        organization_id: 1,
        title: "Org 1 Incident",
        description: "Tenant 1 event",
        severity: "LOW",
        source_type: "APPLICATION",
      });

      // Create incident in Org 2
      await operationsService.createIncident({
        organization_id: 2,
        title: "Org 2 Incident",
        description: "Tenant 2 event",
        severity: "CRITICAL",
        source_type: "SECURITY",
      });

      const org1Incidents = operationsService.listIncidents(1);
      const org2Incidents = operationsService.listIncidents(2);

      expect(org1Incidents.every((i) => i.organization_id === 1)).toBe(true);
      expect(org2Incidents.every((i) => i.organization_id === 2)).toBe(true);
      expect(org1Incidents.some((i) => i.title === "Org 2 Incident")).toBe(
        false,
      );
    });

    it("prevents cross-tenant access to incidents", () => {
      const incOrg1 = operationsService.listIncidents(1)[0];
      expect(incOrg1).toBeDefined();

      // Tenant 2 attempts to fetch Tenant 1's incident
      const crossTenantFetch = operationsService.getIncident(2, incOrg1.id);
      expect(crossTenantFetch).toBeNull();
    });
  });
});
