/**
 * Aegis Network Incident Correlator
 * Integrates network anomalies and topology failures into Phase 3 Correlation Engine
 * and Phase 4 Incident Operations Service.
 * Ensures upstream network failures (e.g. Core Switch outage) produce ONE unified
 * operational incident with blast-radius and root-cause evidence rather than 50 separate alerts.
 */

import { IncidentOperationsService } from "../../operations/incident_operations_service.js";
import { DependencyGraphService } from "../../infrastructure/correlation/dependency_graph_service.js";
import { BlastRadiusService } from "../../infrastructure/correlation/blast_radius_service.js";
import { InfrastructureRepository } from "../../infrastructure/repositories/infrastructure_repository.js";
import type { EnrichedOperationalIncident } from "../../operations/types.js";
import type { NetworkAnomaly } from "../types.js";

export interface CorrelateNetworkFailureInput {
  organizationId: number;
  rootAssetId: number;
  eventType: "DEVICE_DOWN" | "INTERFACE_DOWN" | "SATURATION_CASCADE";
  description: string;
  observedAt?: Date;
}

export class NetworkIncidentCorrelator {
  // Map of rootAssetId -> active Incident ID for deduplication
  private static activeNetworkIncidents: Map<string, number> = new Map();

  public static reset(): void {
    this.activeNetworkIncidents.clear();
  }

  /**
   * Correlates a network device outage or link failure down the topology tree.
   * Finds all dependent assets and files/updates a single operational incident.
   */
  public static async correlateNetworkFailure(
    input: CorrelateNetworkFailureInput,
  ): Promise<{
    incident: EnrichedOperationalIncident;
    isNew: boolean;
    affectedCount: number;
  }> {
    const orgId = input.organizationId;
    const rootAsset = await InfrastructureRepository.findAssetById(
      input.rootAssetId,
      orgId,
    );
    const rootName = rootAsset?.name || `Network-Asset-${input.rootAssetId}`;
    const dedupeKey = `${orgId}:${input.rootAssetId}`;

    // 1. Traverse downstream dependents using DependencyGraphService
    const { assets: downstreamNodes } =
      await DependencyGraphService.getDownstreamAssets(
        input.rootAssetId,
        orgId,
      );
    const downstreamIds = downstreamNodes.map((n) => n.id);
    const allAffectedIds = [input.rootAssetId, ...downstreamIds];
    const affectedCount = allAffectedIds.length;

    // 2. Calculate blast radius using Phase 3 BlastRadiusService
    const blastRadius = await BlastRadiusService.calculateBlastRadius(
      input.rootAssetId,
      orgId,
    );

    // 3. Check if an active incident already exists for this failure
    const existingIncId = this.activeNetworkIncidents.get(dedupeKey);
    const incidentOps = IncidentOperationsService.getInstance();

    if (existingIncId) {
      const existing = incidentOps.getIncidentById(existingIncId, orgId);
      if (existing && existing.status !== "RESOLVED") {
        // Correlate into existing incident timeline
        await incidentOps.addNote(
          existingIncId,
          `Additional downstream event correlated: ${input.description}. Total affected assets: ${affectedCount}`,
          "Network Correlator",
          orgId,
        );
        return { incident: existing, isNew: false, affectedCount };
      }
    }

    // 4. Create new unified operational incident
    const severity =
      affectedCount >= 20 || rootAsset?.criticality === "CRITICAL"
        ? "CRITICAL"
        : "HIGH";

    const title = `Network Outage: ${rootName} failure impacting ${affectedCount} downstream systems`;
    const incident = await incidentOps.createIncident(orgId, {
      title,
      description: `Core/distribution network device ${rootName} failure detected. Causal traversal determined ${affectedCount} dependent devices (switches, servers, workstations, IoT) isolated.`,
      severity,
      source_type: "INFRASTRUCTURE",
      detection_time: input.observedAt || new Date(),
      root_cause: `${rootAsset?.asset_type || "SWITCH"} failure on ${rootName}`,
      root_cause_confidence: 0.95,
      root_cause_evidence: {
        root_asset_id: input.rootAssetId,
        root_asset_name: rootName,
        root_asset_type: rootAsset?.asset_type || "SWITCH",
        failure_type: input.eventType,
        downstream_dependent_count: downstreamIds.length,
        blast_radius_score: blastRadius.impact_score,
        sample_affected_assets: downstreamIds.slice(0, 5),
      },
      blast_radius_score: blastRadius.impact_score,
      affected_asset_count: affectedCount,
      affected_asset_ids: allAffectedIds,
    });

    this.activeNetworkIncidents.set(dedupeKey, incident.id);
    return { incident, isNew: true, affectedCount };
  }

  /**
   * Correlates recovery of a network device, updating the operational incident
   */
  public static async correlateNetworkRecovery(
    orgId: number,
    rootAssetId: number,
  ): Promise<{ resolved: boolean; incidentId?: number }> {
    const dedupeKey = `${orgId}:${rootAssetId}`;
    const incId = this.activeNetworkIncidents.get(dedupeKey);

    if (!incId) return { resolved: false };

    const incidentOps = IncidentOperationsService.getInstance();
    const incident = incidentOps.getIncidentById(incId, orgId);

    if (incident && incident.status !== "RESOLVED") {
      await incidentOps.resolveIncident(
        orgId,
        incId,
        "Network Correlator (Automated)",
        `Primary network device Asset-${rootAssetId} restored to operational UP status. Downstream paths recovered.`,
      );
      this.activeNetworkIncidents.delete(dedupeKey);
      return { resolved: true, incidentId: incId };
    }

    return { resolved: false };
  }

  /**
   * Correlates critical network anomalies (e.g. interface saturation) into operational incidents
   */
  public static async correlateNetworkAnomaly(
    anomaly: NetworkAnomaly,
  ): Promise<EnrichedOperationalIncident | null> {
    if (anomaly.severity !== "CRITICAL") return null;

    const incidentOps = IncidentOperationsService.getInstance();
    const title = `Critical Network Anomaly: ${anomaly.anomaly_type} on ${anomaly.evidence.interface_name || anomaly.source_ip || "Network Link"}`;

    const incident = await incidentOps.createIncident(anomaly.organization_id, {
      title,
      description:
        anomaly.evidence.reason ||
        `Sustained network anomaly ${anomaly.anomaly_type}`,
      severity: "CRITICAL",
      source_type: "NETWORK",
      detection_time: new Date(anomaly.timestamp),
      root_cause: anomaly.anomaly_type,
      root_cause_confidence: anomaly.threat_confidence || 0.8,
      root_cause_evidence: anomaly.evidence,
      blast_radius_score: 50,
      affected_asset_count: 1,
      affected_asset_ids: anomaly.asset_id ? [anomaly.asset_id] : [],
    });

    anomaly.correlated_incident_id = `INC-${incident.id}`;
    return incident;
  }
}
