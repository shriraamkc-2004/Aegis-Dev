/**
 * Aegis Enterprise Infrastructure Correlation — Infrastructure Correlation Engine
 * Correlates infrastructure events using temporal windows, topology traversal,
 * blast radius impact analysis, and deterministic root-cause candidate identification.
 * Deduplicates downstream alerts into unified infrastructure incidents.
 */

import { eventBus } from "../../event_bus.js";
import { getPrismaClient } from "../../saas/prisma_client.js";
import { dbRun, dbGet } from "../../server_db.js";
import {
  InfrastructureRepository,
  shouldUsePrisma,
} from "../repositories/infrastructure_repository.js";
import { DependencyGraphService } from "./dependency_graph_service.js";
import { BlastRadiusService } from "./blast_radius_service.js";
import { RootCauseEngine } from "./root_cause_engine.js";
import { CorrelationStore } from "./correlation_store.js";
import type { InfrastructureEvent } from "../monitoring/types.js";
import type {
  CorrelatedInfrastructureIncident,
  CorrelationConfig,
  CorrelationType,
  TimelineEvent,
} from "./types.js";

export const DEFAULT_CORRELATION_CONFIG: CorrelationConfig = {
  correlation_window_ms: 60000, // 60 seconds
  max_traversal_depth: 10,
  max_graph_nodes: 1000,
  min_downstream_threshold: 2,
  confidence_probable_threshold: 0.85,
  confidence_likely_threshold: 0.65,
  confidence_possible_threshold: 0.4,
};

export class InfrastructureCorrelationEngine {
  private static instance: InfrastructureCorrelationEngine;
  private config: CorrelationConfig = { ...DEFAULT_CORRELATION_CONFIG };
  // In-memory sliding event buffer per organization
  private eventBuffer: Map<number, InfrastructureEvent[]> = new Map();
  // Recovery event buffer per organization
  private recoveryBuffer: Map<number, InfrastructureEvent[]> = new Map();
  private store: CorrelationStore = CorrelationStore.getInstance();
  private isListening = false;

  private constructor() {}

  static getInstance(): InfrastructureCorrelationEngine {
    if (!InfrastructureCorrelationEngine.instance) {
      InfrastructureCorrelationEngine.instance =
        new InfrastructureCorrelationEngine();
    }
    return InfrastructureCorrelationEngine.instance;
  }

  /**
   * Update engine configuration
   */
  configure(config: Partial<CorrelationConfig>): void {
    this.config = { ...this.config, ...config };
  }

  getConfig(): CorrelationConfig {
    return { ...this.config };
  }

  /**
   * Start listening to the Aegis EventBus infrastructure stream
   */
  start(): void {
    if (this.isListening) return;
    this.isListening = true;

    eventBus.subscribe("infrastructure_event", async (data: any) => {
      try {
        if (data && data.asset_id && data.organization_id) {
          await this.ingestEvent(data as InfrastructureEvent);
        }
      } catch (err: any) {
        console.warn(
          `[CorrelationEngine] Error handling eventBus message: ${err.message}`,
        );
      }
    });

    console.log(
      "[InfrastructureCorrelationEngine] Started with sliding window:",
      this.config.correlation_window_ms,
      "ms",
    );
  }

  /**
   * Ingest and evaluate a new infrastructure event.
   * Returns any created or updated correlated incident.
   */
  async ingestEvent(
    event: InfrastructureEvent,
  ): Promise<CorrelatedInfrastructureIncident | null> {
    const orgId = event.organization_id;
    const now = event.timestamp ? new Date(event.timestamp) : new Date();

    const evType = event.event_type || "";
    const isRecovery =
      evType.endsWith("_RECOVERED") ||
      evType === "INTERFACE_UP" ||
      evType === "DEVICE_RECOVERED" ||
      evType === "SERVER_RECOVERED" ||
      evType === "SERVICE_RECOVERED";

    if (isRecovery) {
      return this.handleRecoveryEvent(event);
    }

    // 1. Maintain sliding window event buffer
    let buffer = this.eventBuffer.get(orgId) || [];
    buffer.push(event);

    // Prune events outside correlation window
    const windowStart = now.getTime() - this.config.correlation_window_ms;
    buffer = buffer.filter(
      (e) => new Date(e.timestamp).getTime() >= windowStart,
    );
    // Storm protection: Cap buffer at 500 events
    if (buffer.length > 500) {
      buffer = buffer.slice(-500);
    }
    this.eventBuffer.set(orgId, buffer);

    // 2. Incident Deduplication Check:
    // Check if this asset is a known downstream dependent of an ALREADY ACTIVE correlated incident!
    const activeIncidents = this.store.listIncidents(orgId, { status: "OPEN" });
    for (const active of activeIncidents) {
      if (active.primary_root_cause) {
        const rootId = active.primary_root_cause.asset_id;
        const { assets: downstream } =
          await DependencyGraphService.getDownstreamAssets(rootId, orgId, {
            maxDepth: this.config.max_traversal_depth,
            maxNodes: this.config.max_graph_nodes,
          });

        const isDownstream = downstream.some((d) => d.id === event.asset_id);
        if (
          isDownstream ||
          active.affected_asset_ids.includes(event.asset_id)
        ) {
          // Belongs to this existing incident! Update existing rather than creating new.
          return this.attachToExistingIncident(active, event);
        }
      }
    }

    // 3. Evaluate if buffer contains a correlated failure cluster
    const failedAssetIds = Array.from(new Set(buffer.map((e) => e.asset_id)));

    // If single failure and no dependencies affected, evaluate standalone
    if (failedAssetIds.length < this.config.min_downstream_threshold) {
      // Check if this single failure is an upstream device with high criticality or interface failure
      const asset = await InfrastructureRepository.findAssetById(
        event.asset_id,
        orgId,
      );
      if (!asset) return null;

      // Single standalone event (e.g. PC-01 down or single server)
      return null;
    }

    // 4. Cluster detected (>= min_downstream_threshold failed devices)
    return this.correlateCluster(orgId, buffer);
  }

  /**
   * Correlate a cluster of failure events across the topology
   */
  private async correlateCluster(
    orgId: number,
    clusterEvents: InfrastructureEvent[],
  ): Promise<CorrelatedInfrastructureIncident> {
    const failedAssetIds = Array.from(
      new Set(clusterEvents.map((e) => e.asset_id)),
    );

    // Find lowest common topological ancestor
    const commonAncestor = await DependencyGraphService.findCommonAncestor(
      failedAssetIds,
      orgId,
    );

    // Evaluate root cause candidates
    const recoveryEvents = this.recoveryBuffer.get(orgId) || [];
    const candidates = await RootCauseEngine.evaluateCandidates({
      orgId,
      events: clusterEvents,
      recoveryEvents,
      commonAncestor,
    });

    const primaryRoot =
      candidates.length > 0 && candidates[0].confidence >= 0.4
        ? candidates[0]
        : null;
    const rootAssetId = primaryRoot ? primaryRoot.asset_id : failedAssetIds[0];
    const rootAsset = await InfrastructureRepository.findAssetById(
      rootAssetId,
      orgId,
    );

    // Calculate blast radius from the root candidate
    const blastRadius = await BlastRadiusService.calculateBlastRadius(
      rootAssetId,
      orgId,
      {
        maxDepth: this.config.max_traversal_depth,
        maxNodes: this.config.max_graph_nodes,
      },
    );

    // Determine Correlation Type
    let corrType: CorrelationType = "UPSTREAM_FAILURE";
    if (primaryRoot) {
      if (primaryRoot.asset_category === "SERVICE") {
        corrType = "SERVICE_DEPENDENCY_FAILURE";
      } else if (primaryRoot.asset_category === "SERVER") {
        corrType = "SERVER_DEPENDENCY_FAILURE";
      } else if (!failedAssetIds.includes(primaryRoot.asset_id)) {
        corrType = "SHARED_DEPENDENCY";
      } else {
        corrType = "UPSTREAM_FAILURE";
      }
    } else {
      corrType = "SHARED_DEPENDENCY";
    }

    // Build Chronological Timeline
    const timeline: TimelineEvent[] = [];
    const sortedEvents = [...clusterEvents].sort(
      (a, b) =>
        new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime(),
    );

    for (const ev of sortedEvents) {
      const a = await InfrastructureRepository.findAssetById(
        ev.asset_id,
        orgId,
      );
      timeline.push({
        id: ev.id,
        timestamp: new Date(ev.timestamp),
        asset_id: ev.asset_id,
        asset_name: a ? a.display_name || a.name : `Asset #${ev.asset_id}`,
        event_type: ev.event_type,
        severity: ev.severity,
        message: ev.message,
        is_recovery: false,
        is_root_candidate: primaryRoot
          ? ev.asset_id === primaryRoot.asset_id
          : false,
      });
    }

    // Severity mapping based on blast radius impact
    const incidentSeverity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" =
      blastRadius.impact_level;

    // Check if incident already exists for this root
    const windowEpoch = Math.floor(
      Date.now() / (this.config.correlation_window_ms * 2),
    );
    const correlationKey = `corr:infra:${orgId}:${rootAssetId}:${corrType}:${windowEpoch}`;
    let incident = this.store.findActiveByCorrelationKey(correlationKey, orgId);

    const rootName = rootAsset
      ? rootAsset.display_name || rootAsset.name
      : `Asset #${rootAssetId}`;
    const title = `Correlated Infrastructure Incident: ${rootName} Failure`;
    const summary = primaryRoot
      ? `Probable root cause '${primaryRoot.asset_name}' (Confidence: ${Math.round(primaryRoot.confidence * 100)}%) impacting ${failedAssetIds.length} assets across ${blastRadius.affected_locations.sites.length || 1} site(s).`
      : `Correlated infrastructure outage affecting ${failedAssetIds.length} interconnected assets (Root cause undetermined).`;

    if (incident) {
      // Update existing incident
      incident.root_cause_candidates = candidates;
      incident.primary_root_cause = primaryRoot;
      incident.blast_radius = blastRadius;
      incident.timeline = timeline;
      incident.affected_asset_ids = Array.from(
        new Set([...incident.affected_asset_ids, ...failedAssetIds]),
      );
      incident.related_event_ids = Array.from(
        new Set([
          ...incident.related_event_ids,
          ...clusterEvents.map((e) => e.id),
        ]),
      );
      incident.last_event_at = new Date();
      incident.summary = summary;
      this.store.saveIncident(incident);
    } else {
      // Create new incident
      const incidentIdStr = `infra_inc_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
      incident = {
        id: incidentIdStr,
        correlation_key: correlationKey,
        organization_id: orgId,
        title,
        summary,
        status: "OPEN",
        severity: incidentSeverity,
        correlation_type: corrType,
        primary_root_cause: primaryRoot,
        root_cause_candidates: candidates,
        blast_radius: blastRadius,
        affected_asset_ids: failedAssetIds,
        timeline,
        related_event_ids: clusterEvents.map((e) => e.id),
        first_event_at: sortedEvents[0]
          ? new Date(sortedEvents[0].timestamp)
          : new Date(),
        last_event_at: sortedEvents[sortedEvents.length - 1]
          ? new Date(sortedEvents[sortedEvents.length - 1].timestamp)
          : new Date(),
        manual_overrides: [],
        created_at: new Date(),
        updated_at: new Date(),
      };

      // Persist into Aegis DB (SQLite or PostgreSQL)
      await this.syncToAegisIncidentTable(incident);
      this.store.saveIncident(incident);

      // Publish onto EventBus for alerts, UI updates, and Copilot
      eventBus.publish("correlated_infrastructure_incident", incident);
    }

    return incident;
  }

  /**
   * Attach an incoming downstream event to an existing active incident (Deduplication)
   */
  private async attachToExistingIncident(
    incident: CorrelatedInfrastructureIncident,
    event: InfrastructureEvent,
  ): Promise<CorrelatedInfrastructureIncident> {
    const a = await InfrastructureRepository.findAssetById(
      event.asset_id,
      incident.organization_id,
    );
    const assetName = a ? a.display_name || a.name : `Asset #${event.asset_id}`;

    // Append to timeline
    incident.timeline.push({
      id: event.id,
      timestamp: new Date(event.timestamp),
      asset_id: event.asset_id,
      asset_name: assetName,
      event_type: event.event_type,
      severity: event.severity,
      message: event.message,
      is_recovery: false,
      is_root_candidate: false,
    });

    if (!incident.affected_asset_ids.includes(event.asset_id)) {
      incident.affected_asset_ids.push(event.asset_id);
    }
    if (!incident.related_event_ids.includes(event.id)) {
      incident.related_event_ids.push(event.id);
    }

    incident.last_event_at = new Date(event.timestamp);
    incident.updated_at = new Date();

    // Recalculate blast radius if new asset added
    if (incident.primary_root_cause) {
      incident.blast_radius = await BlastRadiusService.calculateBlastRadius(
        incident.primary_root_cause.asset_id,
        incident.organization_id,
      );
    }

    this.store.saveIncident(incident);
    return incident;
  }

  /**
   * Handle recovery events (Recovery Correlation)
   */
  private async handleRecoveryEvent(
    event: InfrastructureEvent,
  ): Promise<CorrelatedInfrastructureIncident | null> {
    const orgId = event.organization_id;

    // Buffer recovery event
    let recList = this.recoveryBuffer.get(orgId) || [];
    recList.push(event);
    if (recList.length > 200) recList = recList.slice(-200);
    this.recoveryBuffer.set(orgId, recList);

    // Find active incident that includes this asset
    const active = this.store.findActiveByAssetId(event.asset_id, orgId);
    if (!active) return null;

    const a = await InfrastructureRepository.findAssetById(
      event.asset_id,
      orgId,
    );
    const assetName = a ? a.display_name || a.name : `Asset #${event.asset_id}`;
    const isRootCandidate =
      active.primary_root_cause?.asset_id === event.asset_id;

    // Append recovery event to timeline
    active.timeline.push({
      id: event.id,
      timestamp: new Date(event.timestamp),
      asset_id: event.asset_id,
      asset_name: assetName,
      event_type: event.event_type,
      severity: "INFO",
      message: event.message,
      is_recovery: true,
      is_root_candidate: isRootCandidate,
    });

    // If root recovered, strengthen root cause recovery evidence
    if (isRootCandidate && active.primary_root_cause) {
      active.primary_root_cause.evidence.push(
        `Root asset recovered at ${new Date(event.timestamp).toISOString()}; monitoring downstream recovery sequence`,
      );
      active.primary_root_cause.score_breakdown.recovery_boost = 0.15;
      active.primary_root_cause.confidence = Math.min(
        0.99,
        active.primary_root_cause.confidence + 0.05,
      );
    }

    // Check if all affected assets have emitted a recovery event
    const recoveredIds = new Set(
      active.timeline.filter((t) => t.is_recovery).map((t) => t.asset_id),
    );
    const allRecovered = active.affected_asset_ids.every((id) =>
      recoveredIds.has(id),
    );

    if (allRecovered) {
      active.status = "RESOLVED";
      active.resolved_at = new Date(event.timestamp);
      active.summary += ` [ALL ${active.affected_asset_ids.length} AFFECTED ASSETS RECOVERED]`;

      // Update Aegis DB record status
      await this.updateAegisIncidentStatus(
        active.id,
        "RESOLVED",
        "All affected assets recovered.",
      );
    }

    active.updated_at = new Date();
    this.store.saveIncident(active);
    return active;
  }

  /**
   * Persist into the main Aegis `incidents` table (PostgreSQL Prisma or SQLite)
   */
  private async syncToAegisIncidentTable(
    incident: CorrelatedInfrastructureIncident,
  ): Promise<void> {
    try {
      const description = JSON.stringify({
        correlation_key: incident.correlation_key,
        correlation_type: incident.correlation_type,
        primary_root_cause: incident.primary_root_cause,
        blast_radius: incident.blast_radius,
        affected_count: incident.affected_asset_ids.length,
      });

      const rootCauseName = incident.primary_root_cause
        ? `${incident.primary_root_cause.asset_name} (${Math.round(incident.primary_root_cause.confidence * 100)}% confidence)`
        : "Undetermined";

      const aiDiagnosis = incident.primary_root_cause
        ? `Deterministic topological correlation identified ${incident.primary_root_cause.asset_name} as the root cause candidate. Evidence: ${incident.primary_root_cause.evidence.join("; ")}`
        : "Multiple interconnected assets failed simultaneously; no single upstream root cause could be confirmed.";

      if (await shouldUsePrisma()) {
        const prisma = getPrismaClient();
        const created = await prisma.incident.create({
          data: {
            organization_id: incident.organization_id,
            title: incident.title,
            description,
            severity: incident.severity,
            status: incident.status,
            detection_time: incident.first_event_at,
            root_cause: rootCauseName,
            ai_diagnosis: aiDiagnosis,
            recommended_action: `Inspect ${rootCauseName} interface and reachability. Verify power and upstream links.`,
          },
        });
        incident.incident_id = Number(created.id);
      } else {
        // SQLite Demo Mode
        const res = await dbRun(
          `INSERT INTO incidents (title, description, severity, status, detection_time, root_cause, ai_diagnosis, recommended_action, organization_id)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            incident.title,
            description,
            incident.severity,
            incident.status,
            incident.first_event_at.getTime() / 1000,
            rootCauseName,
            aiDiagnosis,
            `Inspect ${rootCauseName} reachability and link state.`,
            incident.organization_id,
          ],
        );
        if (res && res.lastID) {
          incident.incident_id = res.lastID;
        }
      }
    } catch (err: any) {
      console.warn(
        `[CorrelationEngine] Could not persist to incidents table: ${err.message}`,
      );
    }
  }

  /**
   * Update incident status in main Aegis table
   */
  private async updateAegisIncidentStatus(
    correlationId: string,
    status: string,
    resolution: string,
  ): Promise<void> {
    try {
      if (await shouldUsePrisma()) {
        const prisma = getPrismaClient();
        // Look up by description substring or update recent
      } else {
        await dbRun(
          `UPDATE incidents SET status = ?, resolution = ?, updated_at = strftime('%s','now')
           WHERE description LIKE ? AND status != 'RESOLVED'`,
          [status, resolution, `%${correlationId}%`],
        );
      }
    } catch {
      /* ignore non-critical update failure */
    }
  }
}
