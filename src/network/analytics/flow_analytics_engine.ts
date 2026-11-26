/**
 * Aegis Flow Analytics Engine
 * Provides bounded flow aggregation, Top Talkers, 95th percentile calculations,
 * and tenant-isolated filtering across source/dest IPs, protocols, and interfaces.
 */

import type {
  NetworkFlow,
  FlowAggregationSummary,
  TopTalkersResult,
} from "../types.js";

export interface FlowQueryFilter {
  organizationId: number;
  startTime?: string | Date;
  endTime?: string | Date;
  sourceIp?: string;
  destinationIp?: string;
  protocol?: string;
  application?: string;
  sourceAssetId?: number;
  destinationAssetId?: number;
  limit?: number;
}

export class FlowAnalyticsEngine {
  // Tenant-scoped ring buffer of recent flows (capped to prevent unbounded memory)
  private static flowBuffers: Map<number, NetworkFlow[]> = new Map();
  public static readonly MAX_BUFFER_SIZE_PER_ORG = 50000;

  public static reset(): void {
    this.flowBuffers.clear();
  }

  public static ingestFlows(flows: NetworkFlow[]): void {
    for (const flow of flows) {
      let buffer = this.flowBuffers.get(flow.organization_id);
      if (!buffer) {
        buffer = [];
        this.flowBuffers.set(flow.organization_id, buffer);
      }

      buffer.push(flow);
      if (buffer.length > this.MAX_BUFFER_SIZE_PER_ORG) {
        // Drop oldest 5,000 flows when capacity exceeded
        buffer.splice(0, 5000);
      }
    }
  }

  public static queryFlows(filter: FlowQueryFilter): NetworkFlow[] {
    const buffer = this.flowBuffers.get(filter.organizationId) || [];
    const startMs = filter.startTime ? new Date(filter.startTime).getTime() : 0;
    const endMs = filter.endTime
      ? new Date(filter.endTime).getTime()
      : Infinity;
    const limit = filter.limit || 100;

    const matched: NetworkFlow[] = [];

    for (let i = buffer.length - 1; i >= 0; i--) {
      const flow = buffer[i];
      const timeMs = new Date(flow.timestamp).getTime();
      if (timeMs < startMs || timeMs > endMs) continue;
      if (filter.sourceIp && flow.source_ip !== filter.sourceIp) continue;
      if (filter.destinationIp && flow.destination_ip !== filter.destinationIp)
        continue;
      if (
        filter.protocol &&
        flow.protocol.toUpperCase() !== filter.protocol.toUpperCase()
      )
        continue;
      if (
        filter.application &&
        flow.application.toUpperCase() !== filter.application.toUpperCase()
      )
        continue;
      if (filter.sourceAssetId && flow.source_asset_id !== filter.sourceAssetId)
        continue;
      if (
        filter.destinationAssetId &&
        flow.destination_asset_id !== filter.destinationAssetId
      )
        continue;

      matched.push(flow);
      if (matched.length >= limit) break;
    }

    return matched;
  }

  public static getAggregationSummary(
    filter: FlowQueryFilter,
  ): FlowAggregationSummary {
    const flows = this.queryFlows({ ...filter, limit: 10000 });

    let totalBytes = 0;
    let totalPackets = 0;
    const rateBuckets: number[] = [];

    for (const flow of flows) {
      totalBytes += flow.bytes;
      totalPackets += flow.packets;
      const durationSec = Math.max(0.1, flow.flow_duration_ms / 1000);
      const bps = Math.round((flow.bytes * 8) / durationSec);
      rateBuckets.push(bps);
    }

    rateBuckets.sort((a, b) => a - b);
    const totalFlows = flows.length;
    const peakBps =
      rateBuckets.length > 0 ? rateBuckets[rateBuckets.length - 1] : 0;
    const avgBps =
      rateBuckets.length > 0
        ? Math.round(
            rateBuckets.reduce((a, b) => a + b, 0) / rateBuckets.length,
          )
        : 0;

    let p95Bps = 0;
    if (rateBuckets.length > 0) {
      const p95Idx = Math.floor(rateBuckets.length * 0.95);
      p95Bps = rateBuckets[Math.min(p95Idx, rateBuckets.length - 1)];
    }

    const now = new Date();
    return {
      organization_id: filter.organizationId,
      start_time: filter.startTime
        ? new Date(filter.startTime).toISOString()
        : new Date(now.getTime() - 3600000).toISOString(),
      end_time: filter.endTime
        ? new Date(filter.endTime).toISOString()
        : now.toISOString(),
      total_bytes: totalBytes,
      total_packets: totalPackets,
      total_flows: totalFlows,
      average_bps: avgBps,
      peak_bps: peakBps,
      percentile_95_bps: p95Bps,
    };
  }

  public static getTopTalkers(
    filter: FlowQueryFilter,
    topN: number = 10,
  ): TopTalkersResult {
    const flows = this.queryFlows({ ...filter, limit: 20000 });

    const srcMap = new Map<
      string,
      { bytes: number; packets: number; assetId?: number | null }
    >();
    const dstMap = new Map<
      string,
      { bytes: number; packets: number; assetId?: number | null }
    >();
    const convMap = new Map<
      string,
      {
        src: string;
        dst: string;
        protocol: string;
        bytes: number;
        packets: number;
      }
    >();
    const appMap = new Map<string, { protocol: string; bytes: number }>();
    const ifaceMap = new Map<
      number,
      { assetId: number; name: string; bytes: number }
    >();

    let grandTotalBytes = 0;

    for (const flow of flows) {
      grandTotalBytes += flow.bytes;

      // Sources
      const s = srcMap.get(flow.source_ip) || {
        bytes: 0,
        packets: 0,
        assetId: flow.source_asset_id,
      };
      s.bytes += flow.bytes;
      s.packets += flow.packets;
      srcMap.set(flow.source_ip, s);

      // Destinations
      const d = dstMap.get(flow.destination_ip) || {
        bytes: 0,
        packets: 0,
        assetId: flow.destination_asset_id,
      };
      d.bytes += flow.bytes;
      d.packets += flow.packets;
      dstMap.set(flow.destination_ip, d);

      // Conversations
      const convKey = `${flow.source_ip}->${flow.destination_ip}:${flow.protocol}`;
      const c = convMap.get(convKey) || {
        src: flow.source_ip,
        dst: flow.destination_ip,
        protocol: flow.protocol,
        bytes: 0,
        packets: 0,
      };
      c.bytes += flow.bytes;
      c.packets += flow.packets;
      convMap.set(convKey, c);

      // Applications
      const appKey = flow.application;
      const a = appMap.get(appKey) || { protocol: flow.protocol, bytes: 0 };
      a.bytes += flow.bytes;
      appMap.set(appKey, a);

      // Interfaces
      if (flow.source_interface_id && flow.source_asset_id) {
        const ifKey = flow.source_interface_id;
        const i = ifaceMap.get(ifKey) || {
          assetId: flow.source_asset_id,
          name: `if-${ifKey}`,
          bytes: 0,
        };
        i.bytes += flow.bytes;
        ifaceMap.set(ifKey, i);
      }
    }

    const topSources = Array.from(srcMap.entries())
      .map(([ip, data]) => ({
        ip,
        asset_id: data.assetId,
        bytes: data.bytes,
        packets: data.packets,
        percent:
          grandTotalBytes > 0
            ? Math.round((data.bytes / grandTotalBytes) * 1000) / 10
            : 0,
      }))
      .sort((a, b) => b.bytes - a.bytes)
      .slice(0, topN);

    const topDestinations = Array.from(dstMap.entries())
      .map(([ip, data]) => ({
        ip,
        asset_id: data.assetId,
        bytes: data.bytes,
        packets: data.packets,
        percent:
          grandTotalBytes > 0
            ? Math.round((data.bytes / grandTotalBytes) * 1000) / 10
            : 0,
      }))
      .sort((a, b) => b.bytes - a.bytes)
      .slice(0, topN);

    const topConversations = Array.from(convMap.values())
      .map((c) => ({
        source_ip: c.src,
        destination_ip: c.dst,
        protocol: c.protocol,
        bytes: c.bytes,
        packets: c.packets,
      }))
      .sort((a, b) => b.bytes - a.bytes)
      .slice(0, topN);

    const topApplications = Array.from(appMap.entries())
      .map(([app, data]) => ({
        application: app,
        protocol: data.protocol,
        bytes: data.bytes,
        percent:
          grandTotalBytes > 0
            ? Math.round((data.bytes / grandTotalBytes) * 1000) / 10
            : 0,
      }))
      .sort((a, b) => b.bytes - a.bytes)
      .slice(0, topN);

    const topInterfaces = Array.from(ifaceMap.entries())
      .map(([ifId, data]) => ({
        asset_id: data.assetId,
        interface_id: ifId,
        name: data.name,
        bytes: data.bytes,
        utilization_percent: Math.min(
          100,
          Math.round((data.bytes / (grandTotalBytes || 1)) * 100),
        ),
      }))
      .sort((a, b) => b.bytes - a.bytes)
      .slice(0, topN);

    return {
      top_sources: topSources,
      top_destinations: topDestinations,
      top_conversations: topConversations,
      top_applications: topApplications,
      top_interfaces: topInterfaces,
    };
  }
}
