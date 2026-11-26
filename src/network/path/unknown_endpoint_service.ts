/**
 * Aegis Unknown Network Endpoint Service
 * Tracks unmapped IP endpoints observed in flow telemetry and provides
 * manual/automatic asset association.
 */

import type { UnknownNetworkEndpoint } from "../types.js";

export class UnknownEndpointService {
  // Key: `${orgId}:${ip}`
  private static endpoints: Map<string, UnknownNetworkEndpoint> = new Map();

  public static reset(): void {
    this.endpoints.clear();
  }

  public static recordObservedEndpoint(
    orgId: number,
    ip: string,
    observerAssetId: number,
    bytes: number,
    packets: number,
    vlan?: number | null,
    mac?: string | null,
  ): UnknownNetworkEndpoint {
    const key = `${orgId}:${ip}`;
    const now = new Date().toISOString();
    let entry = this.endpoints.get(key);

    if (!entry) {
      entry = {
        ip,
        organization_id: orgId,
        mac: mac ?? null,
        vlan: vlan ?? null,
        first_seen: now,
        last_seen: now,
        observed_by_asset_ids: [observerAssetId],
        traffic_bytes: bytes,
        traffic_packets: packets,
        associated_asset_id: null,
      };
      this.endpoints.set(key, entry);
      return entry;
    }

    entry.last_seen = now;
    entry.traffic_bytes += bytes;
    entry.traffic_packets += packets;
    if (vlan !== undefined && vlan !== null) entry.vlan = vlan;
    if (mac) entry.mac = mac;
    if (!entry.observed_by_asset_ids.includes(observerAssetId)) {
      entry.observed_by_asset_ids.push(observerAssetId);
    }

    return entry;
  }

  public static listUnknownEndpoints(orgId: number): UnknownNetworkEndpoint[] {
    const results: UnknownNetworkEndpoint[] = [];
    for (const ep of this.endpoints.values()) {
      if (ep.organization_id === orgId && ep.associated_asset_id === null) {
        results.push({ ...ep });
      }
    }
    return results;
  }

  public static associateEndpoint(
    orgId: number,
    ip: string,
    assetId: number,
  ): boolean {
    const key = `${orgId}:${ip}`;
    const entry = this.endpoints.get(key);
    if (entry) {
      entry.associated_asset_id = assetId;
      return true;
    }
    return false;
  }
}
