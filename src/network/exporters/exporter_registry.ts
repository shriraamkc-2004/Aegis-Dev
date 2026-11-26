/**
 * Aegis Exporter Registry & Transport Security
 * Manages tenant-scoped flow exporters, allowlists, rate limiting,
 * transport security enforcement, and exporter health metrics.
 */

import type { NetworkExporter, FlowProtocol } from "../types.js";

export interface RegisterExporterInput {
  exporter_id: string;
  organization_id: number;
  asset_id?: number | null;
  management_ip: string;
  source_address: string;
  protocol: FlowProtocol;
  version?: string;
  sampling_rate?: number;
  rate_limit_per_sec?: number;
  allowlist_subnets?: string[];
  enabled?: boolean;
}

export interface SecurityCheckResult {
  allowed: boolean;
  reason?: string;
}

export class ExporterRegistry {
  private static exporters: Map<string, NetworkExporter> = new Map();
  private static rateLimitBuckets: Map<
    string,
    { count: number; windowStart: number }
  > = new Map();
  public static readonly MAX_PACKET_SIZE = 65535;

  public static reset(): void {
    this.exporters.clear();
    this.rateLimitBuckets.clear();
  }

  public static registerExporter(
    input: RegisterExporterInput,
  ): NetworkExporter {
    const existing = this.exporters.get(input.exporter_id);
    const now = new Date().toISOString();

    const exporter: NetworkExporter = {
      exporter_id: input.exporter_id,
      organization_id: input.organization_id,
      asset_id: input.asset_id ?? null,
      management_ip: input.management_ip,
      source_address: input.source_address,
      protocol: input.protocol,
      version: input.version || "1.0",
      enabled: input.enabled ?? true,
      last_seen: existing ? existing.last_seen : now,
      status: existing ? existing.status : "ONLINE",
      sampling_rate: input.sampling_rate || 1,
      packets_received: existing ? existing.packets_received : 0,
      records_received: existing ? existing.records_received : 0,
      malformed_packets: existing ? existing.malformed_packets : 0,
      rate_limit_per_sec: input.rate_limit_per_sec || 5000,
      allowlist_subnets: input.allowlist_subnets || [],
      created_at: existing ? existing.created_at : now,
      updated_at: now,
    };

    this.exporters.set(input.exporter_id, exporter);
    return exporter;
  }

  public static getExporter(exporterId: string): NetworkExporter | undefined {
    return this.exporters.get(exporterId);
  }

  public static listExporters(orgId: number): NetworkExporter[] {
    const result: NetworkExporter[] = [];
    for (const exp of this.exporters.values()) {
      if (exp.organization_id === orgId) {
        result.push({ ...exp });
      }
    }
    return result;
  }

  public static updateStatus(
    exporterId: string,
    status: "ONLINE" | "OFFLINE" | "DEGRADED",
  ): void {
    const exp = this.exporters.get(exporterId);
    if (exp) {
      exp.status = status;
      exp.updated_at = new Date().toISOString();
    }
  }

  /**
   * Transport security check: Validates source address, allowlists, enabled state, and rate limits.
   */
  public static checkTransportSecurity(
    exporterId: string,
    sourceAddress: string,
    packetSize: number,
  ): SecurityCheckResult {
    // 1. Packet size guard
    if (packetSize > this.MAX_PACKET_SIZE) {
      return {
        allowed: false,
        reason: `PACKET_TOO_LARGE: size ${packetSize} exceeds maximum ${this.MAX_PACKET_SIZE}`,
      };
    }

    // 2. Exporter existence and enabled check
    const exp = this.exporters.get(exporterId);
    if (!exp) {
      return { allowed: false, reason: `UNREGISTERED_EXPORTER: ${exporterId}` };
    }

    if (!exp.enabled) {
      return { allowed: false, reason: `EXPORTER_DISABLED: ${exporterId}` };
    }

    // 3. Subnet allowlist check
    if (exp.allowlist_subnets && exp.allowlist_subnets.length > 0) {
      const match = exp.allowlist_subnets.some((allowed) => {
        if (allowed === sourceAddress) return true;
        if (
          allowed.endsWith("/24") &&
          sourceAddress.startsWith(allowed.replace("/24", "").slice(0, -1))
        ) {
          return true;
        }
        return false;
      });
      if (!match) {
        return {
          allowed: false,
          reason: `SOURCE_IP_NOT_ALLOWLISTED: ${sourceAddress}`,
        };
      }
    }

    // 4. Rate limiting check (sliding window per 1 sec)
    const now = Date.now();
    let bucket = this.rateLimitBuckets.get(exporterId);
    if (!bucket || now - bucket.windowStart >= 1000) {
      bucket = { count: 1, windowStart: now };
      this.rateLimitBuckets.set(exporterId, bucket);
    } else {
      bucket.count++;
      if (bucket.count > exp.rate_limit_per_sec) {
        return {
          allowed: false,
          reason: `RATE_LIMIT_EXCEEDED: ${bucket.count} pkts/sec > ${exp.rate_limit_per_sec}`,
        };
      }
    }

    // Update exporter activity
    exp.last_seen = new Date().toISOString();
    exp.packets_received++;
    exp.status = "ONLINE";

    return { allowed: true };
  }

  public static recordRecordCount(exporterId: string, count: number): void {
    const exp = this.exporters.get(exporterId);
    if (exp) {
      exp.records_received += count;
    }
  }

  public static recordMalformed(exporterId: string): void {
    const exp = this.exporters.get(exporterId);
    if (exp) {
      exp.malformed_packets++;
    }
  }
}
