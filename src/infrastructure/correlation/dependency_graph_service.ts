/**
 * Aegis Enterprise Infrastructure Correlation — Dependency Graph Service
 * Provides cycle-safe, bounded, tenant-isolated traversal of the asset dependency graph.
 * Supports upstream providers, downstream dependents, shortest path finding, and common ancestor discovery.
 */

import { InfrastructureRepository } from "../repositories/infrastructure_repository.js";
import { RelationshipSemantics } from "./relationship_semantics.js";
import type { Asset, AssetRelationship } from "../types.js";
import type { DependencyPathNode, TopologyPathResult } from "./types.js";

export interface GraphTraversalOptions {
  maxDepth?: number; // default 10
  maxNodes?: number; // default 500
}

interface AdjacencyMap {
  downstream: Map<
    number,
    { targetId: number; relType: string; relId: number }[]
  >;
  upstream: Map<number, { targetId: number; relType: string; relId: number }[]>;
  timestamp: number;
}

export class DependencyGraphService {
  // In-memory cache for organization adjacency lists (TTL 30 seconds)
  private static cache: Map<number, AdjacencyMap> = new Map();
  private static CACHE_TTL_MS = 30000;

  /**
   * Invalidate adjacency cache for an organization (e.g. after relationship mutations)
   */
  static invalidateCache(orgId?: number): void {
    if (orgId !== undefined) {
      this.cache.delete(orgId);
    } else {
      this.cache.clear();
    }
  }

  /**
   * Build or retrieve cached tenant-scoped adjacency lists
   */
  private static async getAdjacency(orgId: number): Promise<AdjacencyMap> {
    const now = Date.now();
    const cached = this.cache.get(orgId);
    if (cached && now - cached.timestamp < this.CACHE_TTL_MS) {
      return cached;
    }

    const relationships = await InfrastructureRepository.listRelationships({
      orgId,
    });
    const downstream = new Map<
      number,
      { targetId: number; relType: string; relId: number }[]
    >();
    const upstream = new Map<
      number,
      { targetId: number; relType: string; relId: number }[]
    >();

    for (const r of relationships) {
      if (!RelationshipSemantics.isCausalDependency(r.relationship_type)) {
        continue;
      }

      const { upstreamId, downstreamId } =
        RelationshipSemantics.getDependencyEndpoints(
          r.source_asset_id,
          r.target_asset_id,
          r.relationship_type,
        );

      // Downstream: upstreamId -> downstreamId
      const dsList = downstream.get(upstreamId) || [];
      dsList.push({
        targetId: downstreamId,
        relType: r.relationship_type,
        relId: r.id,
      });
      downstream.set(upstreamId, dsList);

      // Upstream: downstreamId -> upstreamId
      const usList = upstream.get(downstreamId) || [];
      usList.push({
        targetId: upstreamId,
        relType: r.relationship_type,
        relId: r.id,
      });
      upstream.set(downstreamId, usList);
    }

    const map: AdjacencyMap = { downstream, upstream, timestamp: now };
    this.cache.set(orgId, map);
    return map;
  }

  /**
   * Get direct 1-hop dependencies (what does this asset directly rely on?)
   */
  static async getDependencies(
    assetId: number,
    orgId: number,
  ): Promise<Asset[]> {
    const adj = await this.getAdjacency(orgId);
    const edges = adj.upstream.get(assetId) || [];
    const assets: Asset[] = [];

    for (const edge of edges) {
      const a = await InfrastructureRepository.findAssetById(
        edge.targetId,
        orgId,
      );
      if (a) assets.push(a);
    }
    return assets;
  }

  /**
   * Get direct 1-hop dependents (what directly relies on this asset?)
   */
  static async getDependents(assetId: number, orgId: number): Promise<Asset[]> {
    const adj = await this.getAdjacency(orgId);
    const edges = adj.downstream.get(assetId) || [];
    const assets: Asset[] = [];

    for (const edge of edges) {
      const a = await InfrastructureRepository.findAssetById(
        edge.targetId,
        orgId,
      );
      if (a) assets.push(a);
    }
    return assets;
  }

  /**
   * Transitive downstream traversal: All assets that depend on this asset directly or indirectly.
   * Cycle-safe using a Visited set; bounded by maxDepth and maxNodes.
   */
  static async getDownstreamAssets(
    assetId: number,
    orgId: number,
    options: GraphTraversalOptions = {},
  ): Promise<{ assets: Asset[]; depthMap: Map<number, number> }> {
    const maxDepth = options.maxDepth ?? 10;
    const maxNodes = options.maxNodes ?? 500;

    const adj = await this.getAdjacency(orgId);
    const visited = new Set<number>([assetId]);
    const depthMap = new Map<number, number>([[assetId, 0]]);
    const queue: { id: number; depth: number }[] = [{ id: assetId, depth: 0 }];
    const resultAssets: Asset[] = [];

    while (queue.length > 0 && resultAssets.length < maxNodes) {
      const current = queue.shift()!;
      if (current.depth >= maxDepth) continue;

      const outgoing = adj.downstream.get(current.id) || [];
      for (const edge of outgoing) {
        if (!visited.has(edge.targetId)) {
          visited.add(edge.targetId);
          depthMap.set(edge.targetId, current.depth + 1);

          const asset = await InfrastructureRepository.findAssetById(
            edge.targetId,
            orgId,
          );
          if (asset) {
            resultAssets.push(asset);
            queue.push({ id: edge.targetId, depth: current.depth + 1 });
            if (resultAssets.length >= maxNodes) break;
          }
        }
      }
    }

    return { assets: resultAssets, depthMap };
  }

  /**
   * Transitive upstream traversal: All assets that this asset relies upon (upstream providers).
   * Cycle-safe and bounded.
   */
  static async getUpstreamAssets(
    assetId: number,
    orgId: number,
    options: GraphTraversalOptions = {},
  ): Promise<{ assets: Asset[]; depthMap: Map<number, number> }> {
    const maxDepth = options.maxDepth ?? 10;
    const maxNodes = options.maxNodes ?? 500;

    const adj = await this.getAdjacency(orgId);
    const visited = new Set<number>([assetId]);
    const depthMap = new Map<number, number>([[assetId, 0]]);
    const queue: { id: number; depth: number }[] = [{ id: assetId, depth: 0 }];
    const resultAssets: Asset[] = [];

    while (queue.length > 0 && resultAssets.length < maxNodes) {
      const current = queue.shift()!;
      if (current.depth >= maxDepth) continue;

      const incoming = adj.upstream.get(current.id) || [];
      for (const edge of incoming) {
        if (!visited.has(edge.targetId)) {
          visited.add(edge.targetId);
          depthMap.set(edge.targetId, current.depth + 1);

          const asset = await InfrastructureRepository.findAssetById(
            edge.targetId,
            orgId,
          );
          if (asset) {
            resultAssets.push(asset);
            queue.push({ id: edge.targetId, depth: current.depth + 1 });
            if (resultAssets.length >= maxNodes) break;
          }
        }
      }
    }

    return { assets: resultAssets, depthMap };
  }

  /**
   * Returns all affected downstream assets from a failure point.
   */
  static async getAffectedAssets(
    assetId: number,
    orgId: number,
  ): Promise<Asset[]> {
    const { assets } = await this.getDownstreamAssets(assetId, orgId);
    return assets;
  }

  /**
   * Find shortest causal path from source to target using BFS.
   */
  static async getPath(
    sourceAssetId: number,
    targetAssetId: number,
    orgId: number,
    maxDepth = 15,
  ): Promise<TopologyPathResult> {
    if (sourceAssetId === targetAssetId) {
      const asset = await InfrastructureRepository.findAssetById(
        sourceAssetId,
        orgId,
      );
      return {
        source_asset_id: sourceAssetId,
        target_asset_id: targetAssetId,
        found: true,
        distance: 0,
        path: asset
          ? [
              {
                asset_id: asset.id,
                asset_name: asset.name,
                asset_category: asset.asset_category,
                hop: 0,
              },
            ]
          : [],
      };
    }

    const adj = await this.getAdjacency(orgId);
    const visited = new Set<number>([sourceAssetId]);
    const queue: { id: number; path: { id: number; relType?: string }[] }[] = [
      { id: sourceAssetId, path: [{ id: sourceAssetId }] },
    ];

    while (queue.length > 0) {
      const { id, path } = queue.shift()!;
      if (path.length > maxDepth) continue;

      // Check both downstream and upstream directions for topological connectivity
      const downstreamEdges = adj.downstream.get(id) || [];
      const upstreamEdges = adj.upstream.get(id) || [];
      const allNeighbors = [
        ...downstreamEdges.map((e) => ({
          targetId: e.targetId,
          relType: e.relType,
        })),
        ...upstreamEdges.map((e) => ({
          targetId: e.targetId,
          relType: `${e.relType}_REVERSE`,
        })),
      ];

      for (const neighbor of allNeighbors) {
        if (neighbor.targetId === targetAssetId) {
          const finalPath = [
            ...path,
            { id: neighbor.targetId, relType: neighbor.relType },
          ];
          const resolvedPath: DependencyPathNode[] = [];

          for (let hop = 0; hop < finalPath.length; hop++) {
            const node = finalPath[hop];
            const a = await InfrastructureRepository.findAssetById(
              node.id,
              orgId,
            );
            resolvedPath.push({
              asset_id: node.id,
              asset_name: a ? a.name : `Asset-${node.id}`,
              asset_category: a ? a.asset_category : "UNKNOWN",
              hop,
              relationship_type: node.relType,
            });
          }

          return {
            source_asset_id: sourceAssetId,
            target_asset_id: targetAssetId,
            found: true,
            distance: resolvedPath.length - 1,
            path: resolvedPath,
          };
        }

        if (!visited.has(neighbor.targetId)) {
          visited.add(neighbor.targetId);
          queue.push({
            id: neighbor.targetId,
            path: [
              ...path,
              { id: neighbor.targetId, relType: neighbor.relType },
            ],
          });
        }
      }
    }

    return {
      source_asset_id: sourceAssetId,
      target_asset_id: targetAssetId,
      found: false,
      distance: -1,
      path: [],
    };
  }

  /**
   * Find lowest common upstream ancestor for a set of failed assets.
   * Useful for identifying shared dependency failures when parent switch itself didn't report event.
   */
  static async findCommonAncestor(
    assetIds: number[],
    orgId: number,
  ): Promise<Asset | null> {
    if (!assetIds || assetIds.length === 0) return null;
    if (assetIds.length === 1) {
      return (
        (await InfrastructureRepository.findAssetById(assetIds[0], orgId)) ||
        null
      );
    }

    // For each asset, collect its full upstream ancestor set
    const ancestorSets: Set<number>[] = [];
    for (const id of assetIds) {
      const { assets } = await this.getUpstreamAssets(id, orgId);
      const set = new Set<number>(assets.map((a) => a.id));
      set.add(id); // Self can be ancestor of others
      ancestorSets.push(set);
    }

    // Intersection of all ancestor sets
    const commonIds = Array.from(ancestorSets[0]).filter((id) =>
      ancestorSets.every((set) => set.has(id)),
    );

    if (commonIds.length === 0) return null;

    // Pick the "closest" common ancestor (the one with the largest depth from true roots, or max downstream coverage)
    let bestCandidate: Asset | null = null;
    let minMaxDistance = Infinity;

    for (const candidateId of commonIds) {
      const candidate = await InfrastructureRepository.findAssetById(
        candidateId,
        orgId,
      );
      if (!candidate) continue;

      // Calculate max hop distance to any of the target assets
      let maxDist = 0;
      for (const targetId of assetIds) {
        if (targetId === candidateId) continue;
        const path = await this.getPath(candidateId, targetId, orgId);
        if (path.found && path.distance > maxDist) {
          maxDist = path.distance;
        }
      }

      if (maxDist < minMaxDistance) {
        minMaxDistance = maxDist;
        bestCandidate = candidate;
      }
    }

    return bestCandidate;
  }
}
