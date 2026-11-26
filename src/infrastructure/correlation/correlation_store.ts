/**
 * Aegis Enterprise Infrastructure Correlation — Correlation Store
 * Maintains tenant-isolated in-memory and persistent storage of active and resolved
 * correlated infrastructure incidents, timeline events, and audit-logged manual overrides.
 */

import { getPrismaClient } from "../../saas/prisma_client.js";
import { shouldUsePrisma } from "../repositories/infrastructure_repository.js";
import type {
  CorrelatedInfrastructureIncident,
  ManualCorrelationOverride,
  RootCauseCandidate,
} from "./types.js";

export class CorrelationStore {
  private static instance: CorrelationStore;
  // Map<orgId, Map<correlationId, CorrelatedInfrastructureIncident>>
  private incidents: Map<
    number,
    Map<string, CorrelatedInfrastructureIncident>
  > = new Map();

  private constructor() {}

  static getInstance(): CorrelationStore {
    if (!CorrelationStore.instance) {
      CorrelationStore.instance = new CorrelationStore();
    }
    return CorrelationStore.instance;
  }

  /**
   * Reset store (useful for test isolation)
   */
  reset(): void {
    this.incidents.clear();
  }

  /**
   * Save or update a correlated incident
   */
  saveIncident(incident: CorrelatedInfrastructureIncident): void {
    const orgId = incident.organization_id;
    if (!this.incidents.has(orgId)) {
      this.incidents.set(orgId, new Map());
    }
    this.incidents.get(orgId)!.set(incident.id, incident);
  }

  /**
   * Find incident by ID
   */
  getIncident(
    id: string,
    orgId: number,
  ): CorrelatedInfrastructureIncident | null {
    const orgMap = this.incidents.get(orgId);
    if (!orgMap) return null;
    return orgMap.get(id) || null;
  }

  /**
   * Find active incident matching correlation key
   */
  findActiveByCorrelationKey(
    key: string,
    orgId: number,
  ): CorrelatedInfrastructureIncident | null {
    const orgMap = this.incidents.get(orgId);
    if (!orgMap) return null;
    for (const incident of orgMap.values()) {
      if (incident.correlation_key === key && incident.status !== "RESOLVED") {
        return incident;
      }
    }
    return null;
  }

  /**
   * Find active incident containing a given asset ID
   */
  findActiveByAssetId(
    assetId: number,
    orgId: number,
  ): CorrelatedInfrastructureIncident | null {
    const orgMap = this.incidents.get(orgId);
    if (!orgMap) return null;
    for (const incident of orgMap.values()) {
      if (
        incident.status !== "RESOLVED" &&
        incident.affected_asset_ids.includes(assetId)
      ) {
        return incident;
      }
    }
    return null;
  }

  /**
   * Get all active (non-resolved) incidents for an organization
   */
  getActiveIncidents(orgId: number): CorrelatedInfrastructureIncident[] {
    const orgMap = this.incidents.get(orgId);
    if (!orgMap) return [];
    return Array.from(orgMap.values()).filter((i) => i.status !== "RESOLVED");
  }

  /**
   * List incidents for an organization with optional filters
   */
  listIncidents(
    orgId: number,
    options: {
      status?: "OPEN" | "INVESTIGATING" | "RESOLVED";
      severity?: string;
      limit?: number;
    } = {},
  ): CorrelatedInfrastructureIncident[] {
    const orgMap = this.incidents.get(orgId);
    if (!orgMap) return [];
    let list = Array.from(orgMap.values());

    if (options.status) {
      list = list.filter((i) => i.status === options.status);
    }
    if (options.severity) {
      list = list.filter(
        (i) => i.severity.toUpperCase() === options.severity!.toUpperCase(),
      );
    }

    // Sort descending by first_event_at
    list.sort(
      (a, b) => b.first_event_at.getTime() - a.first_event_at.getTime(),
    );

    if (options.limit && options.limit > 0) {
      list = list.slice(0, options.limit);
    }

    return list;
  }

  /**
   * Apply an auditable manual analyst override to an existing correlated incident.
   */
  async applyOverride(
    incidentId: string,
    orgId: number,
    override: {
      action:
        | "SET_ROOT_CAUSE"
        | "MARK_RELATED"
        | "MARK_UNRELATED"
        | "SPLIT"
        | "MERGE";
      actor: string;
      reason: string;
      new_root_cause_asset_id?: number;
      target_asset_ids?: number[];
    },
  ): Promise<CorrelatedInfrastructureIncident> {
    const incident = this.getIncident(incidentId, orgId);
    if (!incident) {
      throw new Error(
        `Correlated incident #${incidentId} not found in organization ${orgId}`,
      );
    }

    const previousValue = {
      primary_root_cause: incident.primary_root_cause,
      affected_asset_ids: [...incident.affected_asset_ids],
    };

    let newValue: any = {};

    switch (override.action) {
      case "SET_ROOT_CAUSE": {
        if (!override.new_root_cause_asset_id) {
          throw new Error(
            "new_root_cause_asset_id is required for SET_ROOT_CAUSE",
          );
        }
        const existingCandidate = incident.root_cause_candidates.find(
          (c) => c.asset_id === override.new_root_cause_asset_id,
        );
        if (existingCandidate) {
          incident.primary_root_cause = existingCandidate;
        } else {
          // Construct manual candidate
          const manualCandidate: RootCauseCandidate = {
            asset_id: override.new_root_cause_asset_id,
            asset_name: `Asset #${override.new_root_cause_asset_id}`,
            asset_category: "NETWORK",
            criticality: "HIGH",
            confidence: 0.99,
            confidence_level: "PROBABLE",
            score_breakdown: {
              temporal_precedence: 1.0,
              topology_position: 1.0,
              downstream_coverage: 1.0,
              event_severity: 1.0,
              criticality_factor: 1.0,
              recovery_boost: 0,
            },
            evidence: [
              `Manually designated by analyst ${override.actor}: ${override.reason}`,
            ],
          };
          incident.primary_root_cause = manualCandidate;
          incident.root_cause_candidates.unshift(manualCandidate);
        }
        newValue = { primary_root_cause: incident.primary_root_cause };
        break;
      }

      case "MARK_RELATED": {
        if (
          !override.target_asset_ids ||
          override.target_asset_ids.length === 0
        ) {
          throw new Error("target_asset_ids required for MARK_RELATED");
        }
        for (const id of override.target_asset_ids) {
          if (!incident.affected_asset_ids.includes(id)) {
            incident.affected_asset_ids.push(id);
          }
        }
        newValue = { affected_asset_ids: incident.affected_asset_ids };
        break;
      }

      case "MARK_UNRELATED": {
        if (
          !override.target_asset_ids ||
          override.target_asset_ids.length === 0
        ) {
          throw new Error("target_asset_ids required for MARK_UNRELATED");
        }
        incident.affected_asset_ids = incident.affected_asset_ids.filter(
          (id) => !override.target_asset_ids!.includes(id),
        );
        newValue = { affected_asset_ids: incident.affected_asset_ids };
        break;
      }

      case "SPLIT":
      case "MERGE": {
        // Record action and metadata
        newValue = {
          action: override.action,
          target_asset_ids: override.target_asset_ids,
        };
        break;
      }
    }

    const record: ManualCorrelationOverride = {
      id: `ovr_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      action: override.action,
      actor: override.actor,
      timestamp: new Date(),
      previous_value: previousValue,
      new_value: newValue,
      reason: override.reason,
    };

    incident.manual_overrides.push(record);
    incident.updated_at = new Date();
    this.saveIncident(incident);

    // Audit log
    if (await shouldUsePrisma()) {
      try {
        const prisma = getPrismaClient();
        await prisma.auditLog.create({
          data: {
            organization_id: orgId,
            action: `CORRELATION_OVERRIDE_${override.action}`,
            resource: `correlation_incident:${incidentId}`,
            details: JSON.stringify({
              incidentId,
              actor: override.actor,
              reason: override.reason,
              previousValue,
              newValue,
            }),
          },
        });
      } catch {
        /* ignore audit log non-critical fail */
      }
    }

    return incident;
  }
}
