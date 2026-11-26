/**
 * Aegis Flow Normalizer
 * Normalizes all flow telemetry protocols (NetFlow v5, NetFlow v9, IPFIX, sFlow)
 * into a single unified `NetworkFlow` model with asset/interface resolution.
 */

import { v4 as uuidv4 } from "uuid";
import type { NetworkFlow, FlowDirection, FlowProtocol } from "../types.js";
import { NetFlowV5Decoder } from "./netflow_v5_decoder.js";
import {
  NetFlowV9Decoder,
  type DecodedFlowRecord,
} from "./netflow_v9_decoder.js";
import { IPFIXDecoder } from "./ipfix_decoder.js";
import { SFlowDecoder } from "./sflow_decoder.js";

export interface NormalizerMetrics {
  totalPacketsReceived: number;
  totalRecordsNormalized: number;
  totalRecordsRejected: number;
  malformedPackets: number;
  rejectionReasons: Record<string, number>;
}

export interface EndpointResolver {
  resolveIp(
    orgId: number,
    ip: string,
  ): { assetId?: number | null; interfaceId?: number | null };
}

export class FlowNormalizer {
  private static metrics: NormalizerMetrics = {
    totalPacketsReceived: 0,
    totalRecordsNormalized: 0,
    totalRecordsRejected: 0,
    malformedPackets: 0,
    rejectionReasons: {},
  };

  private static resolver?: EndpointResolver;

  public static setEndpointResolver(resolver: EndpointResolver): void {
    this.resolver = resolver;
  }

  public static getMetrics(): NormalizerMetrics {
    return {
      ...this.metrics,
      rejectionReasons: { ...this.metrics.rejectionReasons },
    };
  }

  public static resetMetrics(): void {
    this.metrics = {
      totalPacketsReceived: 0,
      totalRecordsNormalized: 0,
      totalRecordsRejected: 0,
      malformedPackets: 0,
      rejectionReasons: {},
    };
  }

  private static recordRejection(reason: string): void {
    this.metrics.totalRecordsRejected++;
    this.metrics.rejectionReasons[reason] =
      (this.metrics.rejectionReasons[reason] || 0) + 1;
  }

  /**
   * Main entrypoint: Decodes a raw datagram buffer from an exporter and returns normalized flows.
   */
  public static normalizePacket(
    buffer: Buffer,
    protocol: FlowProtocol,
    orgId: number,
    exporterId: string,
    collectorId: string = "col-primary",
    samplingRate: number = 1,
  ): NetworkFlow[] {
    this.metrics.totalPacketsReceived++;

    const results: NetworkFlow[] = [];

    try {
      if (protocol === "NETFLOW_V5") {
        const packet = NetFlowV5Decoder.decode(buffer);
        const rate =
          packet.samplingInterval > 0 ? packet.samplingInterval : samplingRate;
        for (const rec of packet.records) {
          const flow = this.normalizeRawRecord(
            orgId,
            exporterId,
            collectorId,
            rec.srcIp,
            rec.dstIp,
            rec.srcPort,
            rec.dstPort,
            rec.protocol,
            rec.bytes,
            rec.packets,
            rec.lastSwitchedMs - rec.firstSwitchedMs,
            rate,
            rec.tcpFlags,
            rec.tos,
            null,
          );
          if (flow) results.push(flow);
        }
      } else if (protocol === "NETFLOW_V9") {
        const packet = NetFlowV9Decoder.decode(buffer, exporterId);
        for (const rec of packet.records) {
          const flow = this.mapDecodedRecord(
            rec,
            orgId,
            exporterId,
            collectorId,
            samplingRate,
          );
          if (flow) results.push(flow);
        }
      } else if (protocol === "IPFIX") {
        const packet = IPFIXDecoder.decode(buffer, exporterId);
        for (const rec of packet.records) {
          const flow = this.mapDecodedRecord(
            rec,
            orgId,
            exporterId,
            collectorId,
            samplingRate,
          );
          if (flow) results.push(flow);
        }
      } else if (protocol === "SFLOW") {
        const packet = SFlowDecoder.decode(buffer);
        for (const sample of packet.samples) {
          if (sample.sampleType === "FLOW" && sample.flowRecord) {
            const rate = sample.samplingRate || samplingRate;
            const flow = this.mapDecodedRecord(
              sample.flowRecord,
              orgId,
              exporterId,
              collectorId,
              rate,
            );
            if (flow) results.push(flow);
          }
        }
      }
    } catch (err: any) {
      this.metrics.malformedPackets++;
      this.recordRejection(`MALFORMED_PACKET: ${err.message}`);
      return [];
    }

    this.metrics.totalRecordsNormalized += results.length;
    return results;
  }

  private static mapDecodedRecord(
    rec: DecodedFlowRecord,
    orgId: number,
    exporterId: string,
    collectorId: string,
    samplingRate: number,
  ): NetworkFlow | null {
    if (!rec.srcIp || !rec.dstIp) {
      this.recordRejection("MISSING_ENDPOINT_IPS");
      return null;
    }

    const duration =
      rec.lastSwitchedMs &&
      rec.firstSwitchedMs &&
      rec.lastSwitchedMs >= rec.firstSwitchedMs
        ? rec.lastSwitchedMs - rec.firstSwitchedMs
        : 1000;

    return this.normalizeRawRecord(
      orgId,
      exporterId,
      collectorId,
      rec.srcIp,
      rec.dstIp,
      rec.srcPort || 0,
      rec.dstPort || 0,
      rec.protocol || 6,
      rec.bytes || 0,
      rec.packets || 1,
      duration,
      samplingRate,
      rec.tcpFlags,
      rec.tos,
      rec.vlan ?? null,
    );
  }

  public static normalizeRawRecord(
    orgId: number,
    exporterId: string,
    collectorId: string,
    srcIp: string,
    dstIp: string,
    srcPort: number,
    dstPort: number,
    protocolNum: number,
    rawBytes: number,
    rawPackets: number,
    durationMs: number,
    samplingRate: number,
    tcpFlags?: number,
    tos?: number,
    vlan?: number | null,
  ): NetworkFlow | null {
    // Basic IP validation
    if (!this.isValidIPv4(srcIp) || !this.isValidIPv4(dstIp)) {
      this.recordRejection("INVALID_IP_FORMAT");
      return null;
    }

    // Port validation
    if (srcPort < 0 || srcPort > 65535 || dstPort < 0 || dstPort > 65535) {
      this.recordRejection("INVALID_PORT");
      return null;
    }

    const rate = Math.max(1, samplingRate);
    const bytes = Math.max(0, rawBytes * rate);
    const packets = Math.max(1, rawPackets * rate);

    const protocolName = this.resolveProtocolName(protocolNum);
    const application = this.resolveApplication(srcPort, dstPort, protocolName);
    const direction = this.determineDirection(srcIp, dstIp);

    // Resolve Asset & Interface IDs if resolver configured
    let srcAssetId: number | null = null;
    let srcInterfaceId: number | null = null;
    let dstAssetId: number | null = null;
    let dstInterfaceId: number | null = null;

    if (this.resolver) {
      const srcRes = this.resolver.resolveIp(orgId, srcIp);
      srcAssetId = srcRes.assetId ?? null;
      srcInterfaceId = srcRes.interfaceId ?? null;

      const dstRes = this.resolver.resolveIp(orgId, dstIp);
      dstAssetId = dstRes.assetId ?? null;
      dstInterfaceId = dstRes.interfaceId ?? null;
    }

    const dscp = tos !== undefined ? (tos >>> 2) & 0x3f : null;

    return {
      id: uuidv4(),
      organization_id: orgId,
      timestamp: new Date().toISOString(),
      source_ip: srcIp,
      destination_ip: dstIp,
      source_port: srcPort,
      destination_port: dstPort,
      protocol: protocolName,
      protocol_number: protocolNum,
      bytes,
      packets,
      flow_duration_ms: Math.max(0, durationMs),
      direction,
      application,
      vlan: vlan ?? null,
      dscp,
      tcp_flags: tcpFlags,
      sampling_rate: rate,
      collector_id: collectorId,
      exporter_id: exporterId,
      source_asset_id: srcAssetId,
      destination_asset_id: dstAssetId,
      source_interface_id: srcInterfaceId,
      destination_interface_id: dstInterfaceId,
    };
  }

  private static isValidIPv4(ip: string): boolean {
    const parts = ip.split(".");
    if (parts.length !== 4) return false;
    for (const p of parts) {
      const num = parseInt(p, 10);
      if (isNaN(num) || num < 0 || num > 255 || num.toString() !== p) {
        return false;
      }
    }
    return true;
  }

  public static resolveProtocolName(protocolNum: number): string {
    switch (protocolNum) {
      case 1:
        return "ICMP";
      case 2:
        return "IGMP";
      case 6:
        return "TCP";
      case 17:
        return "UDP";
      case 47:
        return "GRE";
      case 50:
        return "ESP";
      case 51:
        return "AH";
      case 58:
        return "ICMPv6";
      case 89:
        return "OSPF";
      case 132:
        return "SCTP";
      default:
        return `PROTO-${protocolNum}`;
    }
  }

  public static resolveApplication(
    srcPort: number,
    dstPort: number,
    protocol: string,
  ): string {
    const port =
      Math.min(srcPort, dstPort) > 1024
        ? Math.max(srcPort, dstPort)
        : Math.min(srcPort, dstPort);
    const lookupPort = (srcPort <= 1024 ? srcPort : dstPort) || dstPort;

    if (lookupPort === 80) return "HTTP";
    if (lookupPort === 443) return "HTTPS";
    if (lookupPort === 53) return "DNS";
    if (lookupPort === 22) return "SSH";
    if (lookupPort === 21) return "FTP";
    if (lookupPort === 23) return "Telnet";
    if (lookupPort === 25) return "SMTP";
    if (lookupPort === 123) return "NTP";
    if (lookupPort === 161 || lookupPort === 162) return "SNMP";
    if (lookupPort === 389 || lookupPort === 636) return "LDAP";
    if (lookupPort === 445) return "SMB";
    if (lookupPort === 1433) return "MSSQL";
    if (lookupPort === 1521) return "Oracle";
    if (lookupPort === 3306) return "MySQL";
    if (lookupPort === 5432) return "PostgreSQL";
    if (lookupPort === 6379) return "Redis";
    if (lookupPort === 27017) return "MongoDB";
    if (lookupPort === 3389) return "RDP";
    if (lookupPort === 8080 || lookupPort === 8443) return "HTTP-ALT";

    if (protocol === "ICMP") return "ICMP-Ping";
    return `${protocol}/${lookupPort}`;
  }

  public static determineDirection(
    srcIp: string,
    dstIp: string,
  ): FlowDirection {
    const srcPrivate = this.isPrivateIp(srcIp);
    const dstPrivate = this.isPrivateIp(dstIp);

    if (srcPrivate && dstPrivate) return "INTERNAL";
    if (srcPrivate && !dstPrivate) return "EGRESS";
    return "INGRESS";
  }

  private static isPrivateIp(ip: string): boolean {
    if (ip.startsWith("10.")) return true;
    if (ip.startsWith("192.168.")) return true;
    if (ip.startsWith("127.")) return true;
    if (ip.startsWith("172.")) {
      const parts = ip.split(".");
      const secondOctet = parseInt(parts[1], 10);
      if (secondOctet >= 16 && secondOctet <= 31) return true;
    }
    return false;
  }
}
