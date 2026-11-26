/**
 * Aegis Enterprise Infrastructure Correlation — Root Cause Candidate Engine
 * Implements transparent, deterministic, multi-factor root cause scoring and evidence generation.
 *
 * Scoring Model:
 * Score = w_temporal * S_temporal + w_topology * S_topology + w_coverage * S_coverage +
 *         w_event_type * S_event_type + w_criticality * S_criticality + S_recovery
 *
 * Weights:
 * - Temporal Precedence: 0.25 (did this asset fail first or near the beginning?)
 * - Topology Position:   0.25 (is this asset upstream or high in the hierarchy?)
 * - Downstream Coverage: 0.30 (fraction of cluster failures downstream of candidate)
 * - Event Severity:      0.10 (is the failure a hard reachability or link-down event?)
 * - Asset Criticality:   0.10 (core infrastructure vs edge device)
 * - Recovery Bonus:      0.15 (boost if downstream recovered after candidate recovered)
 */

import { InfrastructureRepository } from "../repositories/infrastructure_repository.js";
import { DependencyGraphService } from "./dependency_graph_service.js";
import type { InfrastructureEvent } from "../monitoring/types.js";
import type { Asset } from "../types.js";
import type {
  RootCauseCandidate,
  RootCauseConfidenceLevel,
  RootCauseScoreBreakdown,
} from "./types.js";

export interface CandidateEvaluationContext {
  orgId: number;
  events: InfrastructureEvent[];
  recoveryEvents?: InfrastructureEvent[];
  commonAncestor?: Asset | null;
}

export class RootCauseEngine {
  /**
   * Evaluates all assets involved in a failure cluster and produces ranked root-cause candidates
   * with complete evidence trails and explainable score breakdowns.
   */
  static async evaluateCandidates(
    context: CandidateEvaluationContext,
  ): Promise<RootCauseCandidate[]> {
    const { orgId, events, recoveryEvents = [], commonAncestor } = context;
    if (!events || events.length === 0) return [];

    // Filter to failure/degradation events
    const failureEvents = events.filter(
      (e) =>
        !e.event_type.endsWith("_RECOVERED") && e.event_type !== "INTERFACE_UP",
    );
    if (failureEvents.length === 0) return [];

    // Map unique failed asset IDs
    const failedAssetIds = Array.from(
      new Set(failureEvents.map((e) => e.asset_id)),
    );
    const assetEventMap = new Map<number, InfrastructureEvent[]>();
    for (const ev of failureEvents) {
      const list = assetEventMap.get(ev.asset_id) || [];
      list.push(ev);
      assetEventMap.set(ev.asset_id, list);
    }

    // Include common ancestor if identified, even if it didn't emit a direct telemetry event
    const candidateAssetIds = new Set<number>(failedAssetIds);
    if (commonAncestor && !candidateAssetIds.has(commonAncestor.id)) {
      candidateAssetIds.add(commonAncestor.id);
    }

    // Precalculate time bounds
    const timestamps = failureEvents.map((e) => e.timestamp.getTime());
    const minTimestamp = Math.min(...timestamps);
    const maxTimestamp = Math.max(...timestamps);
    const timeSpan = maxTimestamp - minTimestamp;

    const candidates: RootCauseCandidate[] = [];

    for (const assetId of candidateAssetIds) {
      const asset = await InfrastructureRepository.findAssetById(
        assetId,
        orgId,
      );
      if (!asset) continue;

      const assetEvents = assetEventMap.get(assetId) || [];
      const primaryEvent = assetEvents[0];

      // 1. Temporal Precedence (0.0 to 1.0)
      let sTemporal = 0.5;
      if (primaryEvent) {
        if (timeSpan === 0) {
          sTemporal = 1.0;
        } else {
          const delta = primaryEvent.timestamp.getTime() - minTimestamp;
          // Scale from 1.0 down to 0.4 based on how quickly it failed after the first event
          sTemporal = Math.max(0.4, 1.0 - (delta / timeSpan) * 0.6);
        }
      } else if (commonAncestor && assetId === commonAncestor.id) {
        // Common ancestor inferred parent: given neutral temporal precedence
        sTemporal = 0.85;
      }

      // 2. Topology Position (0.0 to 1.0)
      const { assets: upstreamAssets } =
        await DependencyGraphService.getUpstreamAssets(assetId, orgId, {
          maxDepth: 5,
        });
      const { assets: downstreamAssets } =
        await DependencyGraphService.getDownstreamAssets(assetId, orgId, {
          maxDepth: 10,
        });

      // Upstream nodes with zero or few upstream dependencies score higher
      let sTopology = 0.5;
      if (upstreamAssets.length === 0) {
        sTopology = 1.0; // Root node in topology
      } else if (upstreamAssets.length <= 2) {
        sTopology = 0.8;
      } else {
        sTopology = Math.max(0.1, 1.0 - upstreamAssets.length / 10);
      }

      // 3. Downstream Failure Coverage (0.0 to 1.0)
      // What fraction of the OTHER failed assets in the cluster are downstream dependents of this candidate?
      let sCoverage = 0.0;
      const otherFailedCount = failedAssetIds.filter(
        (id) => id !== assetId,
      ).length;
      if (otherFailedCount === 0) {
        sCoverage = 1.0; // Single isolated failure
      } else {
        const downstreamIds = new Set(downstreamAssets.map((a) => a.id));
        const explainedCount = failedAssetIds.filter(
          (id) => id !== assetId && downstreamIds.has(id),
        ).length;
        sCoverage = explainedCount / otherFailedCount;
      }

      // 4. Event Severity (0.0 to 1.0)
      let sEventType = 0.5;
      if (primaryEvent) {
        switch (primaryEvent.event_type) {
          case "DEVICE_UNREACHABLE":
          case "INTERFACE_DOWN":
            sEventType = 1.0;
            break;
          case "SERVER_UNREACHABLE":
          case "TCP_PORT_UNAVAILABLE":
          case "SERVICE_DOWN":
            sEventType = 0.8;
            break;
          case "PACKET_LOSS":
          case "HIGH_LATENCY":
            sEventType = 0.6;
            break;
          case "HIGH_CPU":
          case "HIGH_MEMORY":
          case "HIGH_DISK":
            sEventType = 0.5;
            break;
          default:
            sEventType = 0.4;
        }
      } else if (commonAncestor && assetId === commonAncestor.id) {
        sEventType = 0.85; // Inferred shared dependency
      }

      // 5. Asset Criticality (0.0 to 1.0)
      let sCriticality = 0.5;
      const crit = (asset.criticality || "MEDIUM").toUpperCase();
      switch (crit) {
        case "CRITICAL":
          sCriticality = 1.0;
          break;
        case "HIGH":
          sCriticality = 0.75;
          break;
        case "MEDIUM":
          sCriticality = 0.5;
          break;
        case "LOW":
          sCriticality = 0.25;
          break;
      }

      // 6. Recovery Bonus (0.0 to 0.15)
      let sRecovery = 0.0;
      const assetRecovery = recoveryEvents.find((e) => e.asset_id === assetId);
      if (assetRecovery) {
        // Check if downstream recoveries occurred at or after this asset's recovery
        const subsequentRecoveries = recoveryEvents.filter(
          (e) =>
            e.asset_id !== assetId &&
            e.timestamp.getTime() >= assetRecovery.timestamp.getTime(),
        );
        if (subsequentRecoveries.length > 0) {
          sRecovery = 0.15;
        } else {
          sRecovery = 0.08;
        }
      }

      // Calculate Total Confidence Score
      // Weights: temporal(0.25) + topology(0.25) + coverage(0.30) + event_type(0.10) + criticality(0.10) = 1.0
      let totalConfidence =
        0.25 * sTemporal +
        0.25 * sTopology +
        0.3 * sCoverage +
        0.1 * sEventType +
        0.1 * sCriticality +
        sRecovery;

      // Bound between 0.0 and 0.99
      totalConfidence = Math.min(
        0.99,
        Math.max(0.05, Math.round(totalConfidence * 100) / 100),
      );

      // Qualitative Level
      let level: RootCauseConfidenceLevel = "UNDETERMINED";
      if (totalConfidence >= 0.85) {
        level = "PROBABLE";
      } else if (totalConfidence >= 0.65) {
        level = "LIKELY";
      } else if (totalConfidence >= 0.4) {
        level = "POSSIBLE";
      }

      // Evidence Trail Generation
      const evidence: string[] = [];

      if (primaryEvent && primaryEvent.timestamp.getTime() === minTimestamp) {
        evidence.push(
          `Failed first at ${primaryEvent.timestamp.toISOString()} (earliest detected failure in cluster)`,
        );
      } else if (primaryEvent) {
        evidence.push(
          `Observed failure event '${primaryEvent.event_type}' at ${primaryEvent.timestamp.toISOString()}`,
        );
      } else if (commonAncestor && assetId === commonAncestor.id) {
        evidence.push(
          `Identified as common upstream topological ancestor for ${failedAssetIds.length} failed assets`,
        );
      }

      if (upstreamAssets.length === 0) {
        evidence.push(
          `Top-level root asset in dependency graph (0 upstream dependencies)`,
        );
      } else {
        evidence.push(
          `Upstream hierarchy position: ${upstreamAssets.length} upstream provider(s), ${downstreamAssets.length} downstream dependent(s)`,
        );
      }

      const downstreamExplained = failedAssetIds.filter((id) =>
        downstreamAssets.some((d) => d.id === id),
      ).length;
      if (downstreamExplained > 0) {
        const pct = Math.round(
          (downstreamExplained / Math.max(1, failedAssetIds.length)) * 100,
        );
        evidence.push(
          `Dependency coverage: Downstream topology directly accounts for ${downstreamExplained}/${failedAssetIds.length} (${pct}%) failed assets`,
        );
      }

      if (sRecovery > 0) {
        evidence.push(
          `Recovery sequence corroboration: Downstream assets recovered after ${asset.name} recovery`,
        );
      }

      const scoreBreakdown: RootCauseScoreBreakdown = {
        temporal_precedence: Math.round(sTemporal * 100) / 100,
        topology_position: Math.round(sTopology * 100) / 100,
        downstream_coverage: Math.round(sCoverage * 100) / 100,
        event_severity: Math.round(sEventType * 100) / 100,
        criticality_factor: Math.round(sCriticality * 100) / 100,
        recovery_boost: Math.round(sRecovery * 100) / 100,
      };

      candidates.push({
        asset_id: asset.id,
        asset_name: asset.display_name || asset.name,
        asset_category: asset.asset_category,
        criticality: asset.criticality,
        confidence: totalConfidence,
        confidence_level: level,
        score_breakdown: scoreBreakdown,
        evidence,
      });
    }

    // Sort descending by confidence
    candidates.sort((a, b) => b.confidence - a.confidence);

    return candidates;
  }
}
