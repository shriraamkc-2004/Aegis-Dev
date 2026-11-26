/**
 * Aegis Enterprise Infrastructure Foundation — Topology Service
 * Constructs topology graph structures, performs upstream/downstream dependency
 * traversals, and ensures cycle-safe relationship navigation.
 */

import { InfrastructureRepository } from "../repositories/infrastructure_repository.js";
import type {
  TopologyGraph,
  TopologyNode,
  TopologyEdge,
  Asset,
} from "../types.js";

export class TopologyService {
  /**
   * Build the complete or filtered topology graph for an organization.
   */
  static async getTopologyGraph(
    orgId: number,
    options: {
      siteId?: number;
      category?: string;
      rootAssetId?: number;
      maxDepth?: number;
    } = {},
  ): Promise<TopologyGraph> {
    const { siteId, category, rootAssetId, maxDepth = 5 } = options;

    if (rootAssetId !== undefined) {
      return this.getSubgraphFromRoot(rootAssetId, orgId, maxDepth);
    }

    // Fetch assets for organization
    const { assets } = await InfrastructureRepository.listAssets({
      orgId,
      siteId,
      category,
      limit: 1000,
    });

    const assetMap = new Map<number, Asset>();
    for (const a of assets) {
      assetMap.set(a.id, a);
    }

    // Fetch relationships
    const relationships = await InfrastructureRepository.listRelationships({
      orgId,
    });

    const nodes: TopologyNode[] = [];
    for (const a of assets) {
      nodes.push({
        id: a.id,
        name: a.name,
        label: a.display_name || a.name,
        category: a.asset_category,
        type: a.asset_type,
        status: a.status,
        criticality: a.criticality,
        health_state: a.health?.health_state || "UNKNOWN",
        health_score: a.health?.health_score ?? 100.0,
        ip: a.primary_ip || a.management_ip || null,
        site_id: a.site_id || null,
        rack_id: a.rack_id || null,
      });
    }

    const edges: TopologyEdge[] = [];
    for (const r of relationships) {
      // Only include edge if both endpoints are within the filtered node set (or in org)
      if (assetMap.has(r.source_asset_id) && assetMap.has(r.target_asset_id)) {
        edges.push({
          id: r.id,
          source: r.source_asset_id,
          target: r.target_asset_id,
          relationship_type: r.relationship_type,
          direction: r.direction,
          source_interface: r.source_interface || null,
          target_interface: r.target_interface || null,
          status: r.status,
        });
      }
    }

    return {
      nodes,
      edges,
      metadata: {
        total_nodes: nodes.length,
        total_edges: edges.length,
        organization_id: orgId,
        generated_at: new Date().toISOString(),
      },
    };
  }

  /**
   * Traverse downstream dependents (blast radius) from a root asset.
   * Cycle-safe using a Visited set.
   */
  static async getDownstreamDependencies(
    rootAssetId: number,
    orgId: number,
    maxDepth = 10,
  ): Promise<{ root: Asset; dependents: Asset[]; edges: TopologyEdge[] }> {
    const root = await InfrastructureRepository.findAssetById(
      rootAssetId,
      orgId,
    );
    if (!root) throw new Error("Root asset not found or access denied.");

    const visited = new Set<number>([rootAssetId]);
    const queue: { assetId: number; depth: number }[] = [
      { assetId: rootAssetId, depth: 0 },
    ];
    const dependentNodes: Asset[] = [];
    const collectedEdges: TopologyEdge[] = [];

    while (queue.length > 0) {
      const { assetId, depth } = queue.shift()!;
      if (depth >= maxDepth) continue;

      const outgoing = await InfrastructureRepository.listRelationships({
        orgId,
        sourceAssetId: assetId,
      });

      for (const rel of outgoing) {
        collectedEdges.push({
          id: rel.id,
          source: rel.source_asset_id,
          target: rel.target_asset_id,
          relationship_type: rel.relationship_type,
          direction: rel.direction,
          source_interface: rel.source_interface || null,
          target_interface: rel.target_interface || null,
          status: rel.status,
        });

        if (!visited.has(rel.target_asset_id)) {
          visited.add(rel.target_asset_id);
          const targetAsset = await InfrastructureRepository.findAssetById(
            rel.target_asset_id,
            orgId,
          );
          if (targetAsset) {
            dependentNodes.push(targetAsset);
            queue.push({ assetId: rel.target_asset_id, depth: depth + 1 });
          }
        }
      }
    }

    return { root, dependents: dependentNodes, edges: collectedEdges };
  }

  /**
   * Traverse upstream dependencies (e.g. what does this asset rely on?)
   * Cycle-safe using a Visited set.
   */
  static async getUpstreamProviders(
    assetId: number,
    orgId: number,
    maxDepth = 10,
  ): Promise<{ asset: Asset; upstream: Asset[]; edges: TopologyEdge[] }> {
    const asset = await InfrastructureRepository.findAssetById(assetId, orgId);
    if (!asset) throw new Error("Asset not found or access denied.");

    const visited = new Set<number>([assetId]);
    const queue: { assetId: number; depth: number }[] = [{ assetId, depth: 0 }];
    const upstreamNodes: Asset[] = [];
    const collectedEdges: TopologyEdge[] = [];

    while (queue.length > 0) {
      const current = queue.shift()!;
      if (current.depth >= maxDepth) continue;

      // Find incoming edges where current is target
      const incoming = await InfrastructureRepository.listRelationships({
        orgId,
        targetAssetId: current.assetId,
      });

      for (const rel of incoming) {
        collectedEdges.push({
          id: rel.id,
          source: rel.source_asset_id,
          target: rel.target_asset_id,
          relationship_type: rel.relationship_type,
          direction: rel.direction,
          source_interface: rel.source_interface || null,
          target_interface: rel.target_interface || null,
          status: rel.status,
        });

        if (!visited.has(rel.source_asset_id)) {
          visited.add(rel.source_asset_id);
          const sourceAsset = await InfrastructureRepository.findAssetById(
            rel.source_asset_id,
            orgId,
          );
          if (sourceAsset) {
            upstreamNodes.push(sourceAsset);
            queue.push({
              assetId: rel.source_asset_id,
              depth: current.depth + 1,
            });
          }
        }
      }
    }

    return { asset, upstream: upstreamNodes, edges: collectedEdges };
  }

  private static async getSubgraphFromRoot(
    rootAssetId: number,
    orgId: number,
    maxDepth = 5,
  ): Promise<TopologyGraph> {
    const { root, dependents, edges } = await this.getDownstreamDependencies(
      rootAssetId,
      orgId,
      maxDepth,
    );

    const allAssets = [root, ...dependents];
    const nodes: TopologyNode[] = allAssets.map((a) => ({
      id: a.id,
      name: a.name,
      label: a.display_name || a.name,
      category: a.asset_category,
      type: a.asset_type,
      status: a.status,
      criticality: a.criticality,
      health_state: a.health?.health_state || "UNKNOWN",
      health_score: a.health?.health_score ?? 100.0,
      ip: a.primary_ip || a.management_ip || null,
      site_id: a.site_id || null,
      rack_id: a.rack_id || null,
    }));

    return {
      nodes,
      edges,
      metadata: {
        total_nodes: nodes.length,
        total_edges: edges.length,
        organization_id: orgId,
        generated_at: new Date().toISOString(),
      },
    };
  }
}
