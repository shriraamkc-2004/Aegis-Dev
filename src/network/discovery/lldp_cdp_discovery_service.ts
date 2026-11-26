/**
 * Aegis LLDP & CDP Discovery Service
 * Ingests Link Layer Discovery Protocol (LLDP) and Cisco Discovery Protocol (CDP)
 * neighbor tables, normalizes topology relationships, and detects topology changes.
 */

import { v4 as uuidv4 } from "uuid";
import type {
  NetworkNeighbor,
  NetworkTopologyChange,
  NetworkTopologyChangeType,
} from "../types.js";
import { InfrastructureRepository } from "../../infrastructure/repositories/infrastructure_repository.js";
import { DependencyGraphService } from "../../infrastructure/correlation/dependency_graph_service.js";

export interface NeighborDiscoveryInput {
  organizationId: number;
  localAssetId: number;
  localInterfaceName: string;
  localInterfaceId?: number | null;
  remoteChassisId: string;
  remotePortId: string;
  remoteSystemName: string;
  remoteManagementIp?: string | null;
  protocol: "LLDP" | "CDP";
  remoteAssetId?: number | null;
}

export class LldpCdpDiscoveryService {
  // Key: `${orgId}:${localAssetId}:${localInterfaceName}`
  private static neighbors: Map<string, NetworkNeighbor> = new Map();
  private static topologyChanges: NetworkTopologyChange[] = [];

  public static reset(): void {
    this.neighbors.clear();
    this.topologyChanges = [];
  }

  public static listNeighbors(orgId: number): NetworkNeighbor[] {
    const list: NetworkNeighbor[] = [];
    for (const n of this.neighbors.values()) {
      if (n.organization_id === orgId) {
        list.push({ ...n });
      }
    }
    return list;
  }

  public static getTopologyChanges(
    orgId: number,
    limit: number = 50,
  ): NetworkTopologyChange[] {
    return this.topologyChanges
      .filter((c) => c.organization_id === orgId)
      .slice(-limit)
      .reverse();
  }

  /**
   * Ingests a discovered neighbor from SNMP LLDP/CDP MIB or telemetry.
   * Performs reconciliation and change detection.
   */
  public static async ingestNeighbor(input: NeighborDiscoveryInput): Promise<{
    neighbor: NetworkNeighbor;
    change?: NetworkTopologyChange;
  }> {
    const key = `${input.organizationId}:${input.localAssetId}:${input.localInterfaceName}`;
    const existing = this.neighbors.get(key);
    const now = new Date().toISOString();

    let change: NetworkTopologyChange | undefined;

    // Detect if remote system or port changed on this interface
    if (existing) {
      if (
        existing.remote_system_name !== input.remoteSystemName ||
        existing.remote_port_id !== input.remotePortId
      ) {
        change = {
          change_id: uuidv4(),
          organization_id: input.organizationId,
          change_type: "NETWORK_INTERFACE_CHANGED",
          timestamp: now,
          asset_id: input.localAssetId,
          details: {
            local_interface: input.localInterfaceName,
            previous_remote_system: existing.remote_system_name,
            new_remote_system: input.remoteSystemName,
            previous_remote_port: existing.remote_port_id,
            new_remote_port: input.remotePortId,
            protocol: input.protocol,
          },
          severity: "MEDIUM",
        };
        this.topologyChanges.push(change);
      }
    } else {
      // Newly added neighbor
      change = {
        change_id: uuidv4(),
        organization_id: input.organizationId,
        change_type: "NETWORK_NEIGHBOR_ADDED",
        timestamp: now,
        asset_id: input.localAssetId,
        details: {
          local_interface: input.localInterfaceName,
          remote_system: input.remoteSystemName,
          remote_port: input.remotePortId,
          protocol: input.protocol,
        },
        severity: "INFO",
      };
      this.topologyChanges.push(change);
    }

    const neighbor: NetworkNeighbor = {
      id: existing ? existing.id : uuidv4(),
      organization_id: input.organizationId,
      local_asset_id: input.localAssetId,
      local_interface_id: input.localInterfaceId ?? null,
      local_interface_name: input.localInterfaceName,
      remote_asset_id: input.remoteAssetId ?? existing?.remote_asset_id ?? null,
      remote_interface_name: input.remotePortId,
      remote_chassis_id: input.remoteChassisId,
      remote_port_id: input.remotePortId,
      remote_system_name: input.remoteSystemName,
      remote_management_ip: input.remoteManagementIp ?? null,
      protocol: input.protocol,
      relationship_type: "UPLINK_TO",
      status: "ACTIVE",
      confidence: 0.95,
      discovered_at: existing ? existing.discovered_at : now,
      last_confirmed_at: now,
      observation_count: (existing?.observation_count || 0) + 1,
    };

    this.neighbors.set(key, neighbor);

    // If both endpoints are resolved to assets, reconcile with AssetRelationship in repository
    if (
      neighbor.remote_asset_id &&
      neighbor.local_asset_id !== neighbor.remote_asset_id
    ) {
      await this.reconcileRelationship(neighbor);
    }

    return { neighbor, change };
  }

  /**
   * Reconciles a discovered neighbor into the CMDB AssetRelationship model
   * and invalidates the dependency graph cache so correlation immediately reflects it.
   */
  private static async reconcileRelationship(
    neighbor: NetworkNeighbor,
  ): Promise<void> {
    try {
      const existingRels = await InfrastructureRepository.listRelationships({
        orgId: neighbor.organization_id,
        sourceAssetId: neighbor.local_asset_id,
        targetAssetId: neighbor.remote_asset_id!,
      });

      if (existingRels.length === 0) {
        await InfrastructureRepository.createRelationship({
          organization_id: neighbor.organization_id,
          source_asset_id: neighbor.local_asset_id,
          target_asset_id: neighbor.remote_asset_id!,
          relationship_type: neighbor.relationship_type,
          metadata: {
            description: `Auto-discovered via ${neighbor.protocol} on ${neighbor.local_interface_name} -> ${neighbor.remote_port_id}`,
          },
        });

        // Invalidate dependency graph cache for this organization
        DependencyGraphService.invalidateCache(neighbor.organization_id);
      }
    } catch {
      // Reconcile gracefully
    }
  }

  /**
   * Scans for stale neighbors that haven't been confirmed within timeout threshold.
   */
  public static pruneStaleNeighbors(
    orgId: number,
    staleTimeoutMs: number = 300000,
  ): NetworkTopologyChange[] {
    const now = Date.now();
    const changes: NetworkTopologyChange[] = [];

    for (const [key, n] of this.neighbors.entries()) {
      if (n.organization_id !== orgId) continue;
      const lastSeenMs = new Date(n.last_confirmed_at).getTime();

      if (now - lastSeenMs > staleTimeoutMs && n.status === "ACTIVE") {
        n.status = "STALE";
        const change: NetworkTopologyChange = {
          change_id: uuidv4(),
          organization_id: orgId,
          change_type: "NETWORK_NEIGHBOR_REMOVED",
          timestamp: new Date().toISOString(),
          asset_id: n.local_asset_id,
          details: {
            local_interface: n.local_interface_name,
            remote_system: n.remote_system_name,
            reason: `Neighbor not confirmed in ${Math.round(staleTimeoutMs / 1000)}s`,
          },
          severity: "MEDIUM",
        };
        changes.push(change);
        this.topologyChanges.push(change);
      }
    }

    return changes;
  }
}
