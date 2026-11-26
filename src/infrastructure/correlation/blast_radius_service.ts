/**
 * Aegis Enterprise Infrastructure Correlation — Blast Radius Service
 * Analyzes failure propagation, counts direct and indirect dependents, aggregates
 * spatial impact (sites/buildings/rooms/racks), and computes criticality-weighted impact scores.
 */

import { InfrastructureRepository } from "../repositories/infrastructure_repository.js";
import { DependencyGraphService } from "./dependency_graph_service.js";
import type { Asset } from "../types.js";
import type { BlastRadiusImpact, LocationImpactSummary } from "./types.js";

export class BlastRadiusService {
  /**
   * Calculate blast radius and impact metrics for a target root asset.
   */
  static async calculateBlastRadius(
    rootAssetId: number,
    orgId: number,
    options: { maxDepth?: number; maxNodes?: number } = {},
  ): Promise<BlastRadiusImpact> {
    const root = await InfrastructureRepository.findAssetById(
      rootAssetId,
      orgId,
    );
    if (!root) {
      throw new Error(
        `Asset #${rootAssetId} not found in organization ${orgId}`,
      );
    }

    // Traverse downstream dependents
    const { assets: downstreamAssets, depthMap } =
      await DependencyGraphService.getDownstreamAssets(
        rootAssetId,
        orgId,
        options,
      );

    let directlyAffectedCount = 0;
    let indirectlyAffectedCount = 0;
    let criticalAssetCount = 0;

    const affectedByCategory: Record<string, number> = {};
    const affectedByCriticality: Record<string, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
    };

    const siteCounts = new Map<number, number>();
    const buildingCounts = new Map<number, number>();
    const floorCounts = new Map<number, number>();
    const roomCounts = new Map<number, number>();
    const rackCounts = new Map<number, number>();

    // Also include root itself in category and location tally if evaluated as part of outage
    const allAffected = [root, ...downstreamAssets];

    for (const asset of downstreamAssets) {
      const depth = depthMap.get(asset.id) || 1;
      if (depth === 1) {
        directlyAffectedCount++;
      } else {
        indirectlyAffectedCount++;
      }

      const crit = (asset.criticality || "MEDIUM").toUpperCase();
      affectedByCriticality[crit] = (affectedByCriticality[crit] || 0) + 1;
      if (crit === "CRITICAL") {
        criticalAssetCount++;
      }

      const cat = (asset.asset_category || "OTHER").toUpperCase();
      affectedByCategory[cat] = (affectedByCategory[cat] || 0) + 1;

      if (asset.site_id)
        siteCounts.set(asset.site_id, (siteCounts.get(asset.site_id) || 0) + 1);
      if (asset.building_id)
        buildingCounts.set(
          asset.building_id,
          (buildingCounts.get(asset.building_id) || 0) + 1,
        );
      if (asset.floor_id)
        floorCounts.set(
          asset.floor_id,
          (floorCounts.get(asset.floor_id) || 0) + 1,
        );
      if (asset.room_id)
        roomCounts.set(asset.room_id, (roomCounts.get(asset.room_id) || 0) + 1);
      if (asset.rack_id)
        rackCounts.set(asset.rack_id, (rackCounts.get(asset.rack_id) || 0) + 1);
    }

    // Resolve location names
    const sitesList: LocationImpactSummary[] = [];
    for (const [siteId, count] of siteCounts.entries()) {
      const s = await InfrastructureRepository.findSiteById(siteId, orgId);
      sitesList.push({
        id: siteId,
        name: s ? s.name : `Site-${siteId}`,
        affected_count: count,
      });
    }

    const buildingsList: LocationImpactSummary[] = [];
    for (const [bId, count] of buildingCounts.entries()) {
      const b = await InfrastructureRepository.findBuildingById(bId, orgId);
      buildingsList.push({
        id: bId,
        name: b ? b.name : `Building-${bId}`,
        affected_count: count,
      });
    }

    const floorsList: LocationImpactSummary[] = [];
    for (const [fId, count] of floorCounts.entries()) {
      const f = await InfrastructureRepository.findFloorById(fId, orgId);
      floorsList.push({
        id: fId,
        name: f ? f.name : `Floor-${fId}`,
        affected_count: count,
      });
    }

    const roomsList: LocationImpactSummary[] = [];
    for (const [rId, count] of roomCounts.entries()) {
      const r = await InfrastructureRepository.findRoomById(rId, orgId);
      roomsList.push({
        id: rId,
        name: r ? r.name : `Room-${rId}`,
        affected_count: count,
      });
    }

    const racksList: LocationImpactSummary[] = [];
    for (const [rkId, count] of rackCounts.entries()) {
      const rk = await InfrastructureRepository.findRackById(rkId, orgId);
      racksList.push({
        id: rkId,
        name: rk ? rk.name : `Rack-${rkId}`,
        affected_count: count,
      });
    }

    // Compute Criticality-Aware Impact Score
    // Weightings: CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1
    const rawWeight =
      (affectedByCriticality.CRITICAL || 0) * 4 +
      (affectedByCriticality.HIGH || 0) * 3 +
      (affectedByCriticality.MEDIUM || 0) * 2 +
      (affectedByCriticality.LOW || 0) * 1;

    // Normalization to 0-100 scale: e.g. 10 high-crit or 25 medium-crit maxes to 100
    const impactScore = Math.min(100, Math.round(rawWeight * 2.5));

    let impactLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" = "LOW";
    if (impactScore >= 70 || criticalAssetCount >= 2) {
      impactLevel = "CRITICAL";
    } else if (impactScore >= 40 || criticalAssetCount >= 1) {
      impactLevel = "HIGH";
    } else if (impactScore >= 15 || downstreamAssets.length >= 3) {
      impactLevel = "MEDIUM";
    }

    return {
      root_asset_id: root.id,
      root_asset_name: root.display_name || root.name,
      total_affected_assets: downstreamAssets.length,
      directly_affected_count: directlyAffectedCount,
      indirectly_affected_count: indirectlyAffectedCount,
      critical_asset_count: criticalAssetCount,
      affected_by_category: affectedByCategory,
      affected_by_criticality: affectedByCriticality,
      affected_locations: {
        sites: sitesList,
        buildings: buildingsList,
        floors: floorsList,
        rooms: roomsList,
        racks: racksList,
      },
      impact_level: impactLevel,
      impact_score: impactScore,
    };
  }
}
