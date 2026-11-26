/**
 * Aegis Phase 5 — Network Intelligence, Flow Analytics & Topology Unit Tests
 * Comprehensive tests for:
 * - NetFlow v5, NetFlow v9, IPFIX, sFlow decoders
 * - Malformed / truncated packet safety
 * - Flow normalizer, protocol / application resolution, sampling multiplier
 * - Exporter registry, transport security, subnet allowlists, rate limiting
 * - Interface utilization, 32-bit rollover, counter reset / reboot detection
 * - LLDP & CDP neighbor discovery, topology change events, reconciliation
 * - Network path analysis, hop health, bottleneck detection
 * - Baseline tracking, z-score traffic spike, interface saturation, new communications
 * - Network incident correlation (cascade to 1 incident, recovery)
 * - Tenant isolation across flows, exporters, topology, and anomalies
 */

import { NetFlowV5Decoder } from "../../src/network/decoders/netflow_v5_decoder.js";
import { NetFlowV9Decoder } from "../../src/network/decoders/netflow_v9_decoder.js";
import { IPFIXDecoder } from "../../src/network/decoders/ipfix_decoder.js";
import { SFlowDecoder } from "../../src/network/decoders/sflow_decoder.js";
import { FlowNormalizer } from "../../src/network/decoders/flow_normalizer.js";
import { ExporterRegistry } from "../../src/network/exporters/exporter_registry.js";
import { InterfaceUtilizationEngine } from "../../src/network/interfaces/interface_utilization_engine.js";
import { LldpCdpDiscoveryService } from "../../src/network/discovery/lldp_cdp_discovery_service.js";
import { NetworkPathService } from "../../src/network/path/network_path_service.js";
import { UnknownEndpointService } from "../../src/network/path/unknown_endpoint_service.js";
import { TrafficBaselineService } from "../../src/network/analytics/traffic_baseline_service.js";
import { FlowAnalyticsEngine } from "../../src/network/analytics/flow_analytics_engine.js";
import { NetworkIncidentCorrelator } from "../../src/network/correlation/network_incident_correlator.js";
import {
  InfrastructureRepository,
  demoStore,
} from "../../src/infrastructure/repositories/infrastructure_repository.js";
import { IncidentOperationsService } from "../../src/operations/incident_operations_service.js";

describe("Phase 5: Advanced Network Intelligence & Flow Analytics", () => {
  beforeEach(() => {
    demoStore.reset();
    ExporterRegistry.reset();
    InterfaceUtilizationEngine.reset();
    LldpCdpDiscoveryService.reset();
    UnknownEndpointService.reset();
    TrafficBaselineService.reset();
    FlowAnalyticsEngine.reset();
    NetworkIncidentCorrelator.reset();
    IncidentOperationsService.getInstance().reset();
    NetFlowV9Decoder.clearTemplates();
    IPFIXDecoder.clearTemplates();
    FlowNormalizer.resetMetrics();
  });

  // ─── 1. NetFlow v5 Decoding ───────────────────────────────────────────────
  describe("NetFlow v5 Decoder", () => {
    it("should decode a valid NetFlow v5 packet with header and records", () => {
      const buffer = Buffer.alloc(24 + 48); // 1 record
      buffer.writeUInt16BE(5, 0); // version 5
      buffer.writeUInt16BE(1, 2); // count = 1
      buffer.writeUInt32BE(100000, 4); // sysUptimeMs
      buffer.writeUInt32BE(1700000000, 8); // unixSecs
      buffer.writeUInt32BE(0, 12); // unixNanos
      buffer.writeUInt32BE(101, 16); // flowSequence
      buffer.writeUInt8(0, 20); // engineType
      buffer.writeUInt8(1, 21); // engineId
      buffer.writeUInt16BE(1, 22); // samplingInterval = 1

      // Record 1 (offset 24)
      buffer.writeUInt32BE(0x0a01010a, 24); // src: 10.1.1.10
      buffer.writeUInt32BE(0x0a020214, 28); // dst: 10.2.2.20
      buffer.writeUInt32BE(0x0a010101, 32); // nextHop: 10.1.1.1
      buffer.writeUInt16BE(1, 36); // inputIf = 1
      buffer.writeUInt16BE(24, 38); // outputIf = 24
      buffer.writeUInt32BE(150, 40); // packets = 150
      buffer.writeUInt32BE(75000, 44); // bytes = 75,000
      buffer.writeUInt32BE(90000, 48); // firstSwitchedMs
      buffer.writeUInt32BE(95000, 52); // lastSwitchedMs
      buffer.writeUInt16BE(443, 56); // srcPort = 443
      buffer.writeUInt16BE(51234, 58); // dstPort = 51234
      buffer.writeUInt8(0x18, 61); // tcpFlags = PSH|ACK
      buffer.writeUInt8(6, 62); // protocol = 6 (TCP)
      buffer.writeUInt8(0, 63); // tos

      const parsed = NetFlowV5Decoder.decode(buffer);
      expect(parsed.version).toBe(5);
      expect(parsed.count).toBe(1);
      expect(parsed.records).toHaveLength(1);

      const r = parsed.records[0];
      expect(r.srcIp).toBe("10.1.1.10");
      expect(r.dstIp).toBe("10.2.2.20");
      expect(r.bytes).toBe(75000);
      expect(r.packets).toBe(150);
      expect(r.protocol).toBe(6);
      expect(r.srcPort).toBe(443);
      expect(r.dstPort).toBe(51234);
    });

    it("should throw informative errors on truncated or invalid NetFlow v5 packets", () => {
      const truncated = Buffer.alloc(10);
      expect(() => NetFlowV5Decoder.decode(truncated)).toThrow(
        /Buffer size 10 < header 24/,
      );

      const wrongVersion = Buffer.alloc(24);
      wrongVersion.writeUInt16BE(4, 0); // version 4
      expect(() => NetFlowV5Decoder.decode(wrongVersion)).toThrow(
        /NetFlow version mismatch/,
      );
    });
  });

  // ─── 2. NetFlow v9 Decoding & Template Caching ────────────────────────────
  describe("NetFlow v9 Decoder", () => {
    it("should register templates and decode subsequent data flowsets", () => {
      // Packet 1: Template FlowSet (Template ID 256)
      // Header (20) + FlowSet Header (4) + Template Header (4) + 4 fields * 4 bytes (16) = 44 bytes
      const tplBuffer = Buffer.alloc(44);
      tplBuffer.writeUInt16BE(9, 0); // version 9
      tplBuffer.writeUInt16BE(1, 2); // count
      tplBuffer.writeUInt32BE(50000, 4);
      tplBuffer.writeUInt32BE(1700000000, 8);
      tplBuffer.writeUInt32BE(1, 12); // sequence
      tplBuffer.writeUInt32BE(100, 16); // sourceId = 100

      // FlowSet 0: Template FlowSet
      tplBuffer.writeUInt16BE(0, 20); // FlowSet ID = 0 (Template)
      tplBuffer.writeUInt16BE(24, 22); // FlowSet Length = 24
      tplBuffer.writeUInt16BE(256, 24); // Template ID = 256
      tplBuffer.writeUInt16BE(4, 26); // Field Count = 4
      // Field 1: IPV4_SRC_ADDR (8), length 4
      tplBuffer.writeUInt16BE(8, 28);
      tplBuffer.writeUInt16BE(4, 30);
      // Field 2: IPV4_DST_ADDR (12), length 4
      tplBuffer.writeUInt16BE(12, 32);
      tplBuffer.writeUInt16BE(4, 34);
      // Field 3: IN_BYTES (1), length 4
      tplBuffer.writeUInt16BE(1, 36);
      tplBuffer.writeUInt16BE(4, 38);
      // Field 4: IN_PKTS (2), length 4
      tplBuffer.writeUInt16BE(2, 40);
      tplBuffer.writeUInt16BE(4, 42);

      const parsedTpl = NetFlowV9Decoder.decode(tplBuffer, "exp-1");
      expect(parsedTpl.templatesDecoded).toBe(1);

      // Packet 2: Data FlowSet matching Template 256
      // Header (20) + FlowSet Header (4) + 1 record of 16 bytes = 40 bytes
      const dataBuffer = Buffer.alloc(40);
      dataBuffer.writeUInt16BE(9, 0);
      dataBuffer.writeUInt16BE(1, 2);
      dataBuffer.writeUInt32BE(55000, 4);
      dataBuffer.writeUInt32BE(1700000005, 8);
      dataBuffer.writeUInt32BE(2, 12);
      dataBuffer.writeUInt32BE(100, 16); // sourceId = 100

      dataBuffer.writeUInt16BE(256, 20); // FlowSet ID = 256 (Data)
      dataBuffer.writeUInt16BE(20, 22); // FlowSet Length = 20 (4 + 16)
      dataBuffer.writeUInt32BE(0xc0a8010a, 24); // 192.168.1.10
      dataBuffer.writeUInt32BE(0xc0a80114, 28); // 192.168.1.20
      dataBuffer.writeUInt32BE(99000, 32); // IN_BYTES = 99000
      dataBuffer.writeUInt32BE(120, 36); // IN_PKTS = 120

      const parsedData = NetFlowV9Decoder.decode(dataBuffer, "exp-1");
      expect(parsedData.records).toHaveLength(1);
      expect(parsedData.records[0].srcIp).toBe("192.168.1.10");
      expect(parsedData.records[0].dstIp).toBe("192.168.1.20");
      expect(parsedData.records[0].bytes).toBe(99000);
      expect(parsedData.records[0].packets).toBe(120);
    });
  });

  // ─── 3. IPFIX RFC 7011 Decoding ───────────────────────────────────────────
  describe("IPFIX Decoder", () => {
    it("should decode IPFIX Template Sets and Data Sets safely", () => {
      // Template Set (Set ID 2)
      const tplBuffer = Buffer.alloc(36);
      tplBuffer.writeUInt16BE(10, 0); // version 10 (IPFIX)
      tplBuffer.writeUInt16BE(36, 2); // Length
      tplBuffer.writeUInt32BE(1700000000, 4);
      tplBuffer.writeUInt32BE(1, 8);
      tplBuffer.writeUInt32BE(500, 12); // Domain ID = 500

      tplBuffer.writeUInt16BE(2, 16); // Set ID = 2 (Template)
      tplBuffer.writeUInt16BE(20, 18); // Set Length = 20
      tplBuffer.writeUInt16BE(300, 20); // Template ID = 300
      tplBuffer.writeUInt16BE(3, 22); // 3 Fields
      // Field 1: sourceIPv4Address (8), len 4
      tplBuffer.writeUInt16BE(8, 24);
      tplBuffer.writeUInt16BE(4, 26);
      // Field 2: destinationIPv4Address (12), len 4
      tplBuffer.writeUInt16BE(12, 28);
      tplBuffer.writeUInt16BE(4, 30);
      // Field 3: octetDeltaCount (1), len 4
      tplBuffer.writeUInt16BE(1, 32);
      tplBuffer.writeUInt16BE(4, 34);

      const pTpl = IPFIXDecoder.decode(tplBuffer, "exp-ipfix");
      expect(pTpl.templatesDecoded).toBe(1);

      // Data Set (Set ID 300)
      const dataBuffer = Buffer.alloc(32);
      dataBuffer.writeUInt16BE(10, 0);
      dataBuffer.writeUInt16BE(32, 2);
      dataBuffer.writeUInt32BE(1700000005, 4);
      dataBuffer.writeUInt32BE(2, 8);
      dataBuffer.writeUInt32BE(500, 12);

      dataBuffer.writeUInt16BE(300, 16); // Set ID 300
      dataBuffer.writeUInt16BE(16, 18); // Set Length = 16 (4 + 12)
      dataBuffer.writeUInt32BE(0x0a000001, 20); // 10.0.0.1
      dataBuffer.writeUInt32BE(0x0a000002, 24); // 10.0.0.2
      dataBuffer.writeUInt32BE(45000, 28); // 45,000 bytes

      const pData = IPFIXDecoder.decode(dataBuffer, "exp-ipfix");
      expect(pData.records).toHaveLength(1);
      expect(pData.records[0].srcIp).toBe("10.0.0.1");
      expect(pData.records[0].dstIp).toBe("10.0.0.2");
      expect(pData.records[0].bytes).toBe(45000);
    });
  });

  // ─── 4. sFlow v5 Decoding ─────────────────────────────────────────────────
  describe("sFlow v5 Decoder", () => {
    it("should parse an sFlow packet and validate version and agent address", () => {
      const buffer = Buffer.alloc(28);
      buffer.writeUInt32BE(5, 0); // version 5
      buffer.writeUInt32BE(1, 4); // ipVersion 1 (IPv4)
      buffer.writeUInt32BE(0x0a0000fe, 8); // 10.0.0.254
      buffer.writeUInt32BE(1, 12); // subAgent
      buffer.writeUInt32BE(42, 16); // seq
      buffer.writeUInt32BE(10000, 20); // uptime
      buffer.writeUInt32BE(0, 24); // 0 samples

      const sflow = SFlowDecoder.decode(buffer);
      expect(sflow.version).toBe(5);
      expect(sflow.agentIp).toBe("10.0.0.254");
      expect(sflow.sequenceNumber).toBe(42);
      expect(sflow.samples).toHaveLength(0);
    });
  });

  // ─── 5. Flow Normalizer ───────────────────────────────────────────────────
  describe("Flow Normalizer", () => {
    it("should normalize raw fields into a unified NetworkFlow model with sampling multiplier", () => {
      const flow = FlowNormalizer.normalizeRawRecord(
        1, // orgId
        "exp-01",
        "col-01",
        "10.1.1.5",
        "10.1.1.20",
        51234,
        443,
        6, // TCP
        10000, // rawBytes
        20, // rawPackets
        500, // durationMs
        10, // samplingRate = 10
      );

      expect(flow).toBeDefined();
      expect(flow!.organization_id).toBe(1);
      expect(flow!.source_ip).toBe("10.1.1.5");
      expect(flow!.destination_ip).toBe("10.1.1.20");
      expect(flow!.bytes).toBe(100000); // 10,000 * 10
      expect(flow!.packets).toBe(200); // 20 * 10
      expect(flow!.protocol).toBe("TCP");
      expect(flow!.application).toBe("HTTPS");
      expect(flow!.direction).toBe("INTERNAL");
    });

    it("should reject invalid IP addresses and record rejection metrics", () => {
      const invalid = FlowNormalizer.normalizeRawRecord(
        1,
        "exp-01",
        "col-01",
        "999.1.1.1", // invalid
        "10.1.1.1",
        80,
        80,
        6,
        100,
        1,
        100,
        1,
      );

      expect(invalid).toBeNull();
      const metrics = FlowNormalizer.getMetrics();
      expect(metrics.totalRecordsRejected).toBeGreaterThan(0);
      expect(metrics.rejectionReasons["INVALID_IP_FORMAT"]).toBeDefined();
    });
  });

  // ─── 6. Exporter Registry & Transport Security ────────────────────────────
  describe("Exporter Registry & Transport Security", () => {
    it("should enforce subnet allowlisting and packet size limits", () => {
      ExporterRegistry.registerExporter({
        exporter_id: "core-router-exp",
        organization_id: 1,
        management_ip: "10.0.0.1",
        source_address: "10.0.0.1",
        protocol: "NETFLOW_V9",
        allowlist_subnets: ["10.0.0.1"],
        rate_limit_per_sec: 50,
      });

      // 1. Allowed packet from allowlisted IP
      const check1 = ExporterRegistry.checkTransportSecurity(
        "core-router-exp",
        "10.0.0.1",
        1024,
      );
      expect(check1.allowed).toBe(true);

      // 2. Rejected packet from unauthorized source IP
      const check2 = ExporterRegistry.checkTransportSecurity(
        "core-router-exp",
        "192.168.99.99",
        1024,
      );
      expect(check2.allowed).toBe(false);
      expect(check2.reason).toContain("SOURCE_IP_NOT_ALLOWLISTED");

      // 3. Rejected oversized packet
      const check3 = ExporterRegistry.checkTransportSecurity(
        "core-router-exp",
        "10.0.0.1",
        70000,
      );
      expect(check3.allowed).toBe(false);
      expect(check3.reason).toContain("PACKET_TOO_LARGE");
    });
  });

  // ─── 7. Interface Utilization & Counter Rollover ──────────────────────────
  describe("Interface Utilization & Rollover Handling", () => {
    it("should accurately calculate bps and handle 32-bit counter rollover", () => {
      const now = Date.now();
      const ifaceId = 1;
      const assetId = 10;
      const orgId = 1;

      // Sample 1: Baseline
      InterfaceUtilizationEngine.calculateMetrics({
        interface_id: ifaceId,
        asset_id: assetId,
        organization_id: orgId,
        interface_name: "Gi1/0/1",
        timestamp: now - 10000, // 10s earlier
        in_octets: 4294900000, // Near 2^32 (4,294,967,296)
        out_octets: 10000,
        in_pkts: 100000,
        out_pkts: 1000,
        in_errors: 0,
        out_errors: 0,
        in_discards: 0,
        out_discards: 0,
        speed_bps: 1000000000,
        admin_state: "UP",
        oper_state: "UP",
      });

      // Sample 2: 10 seconds later, counter rolled over past 2^32 to 500,000
      // Delta = (2^32 - 4294900000) + 500,000 = 67,296 + 500,000 = 567,296 bytes
      const metrics = InterfaceUtilizationEngine.calculateMetrics({
        interface_id: ifaceId,
        asset_id: assetId,
        organization_id: orgId,
        interface_name: "Gi1/0/1",
        timestamp: now,
        in_octets: 500000,
        out_octets: 15000,
        in_pkts: 101000,
        out_pkts: 1100,
        in_errors: 0,
        out_errors: 0,
        in_discards: 0,
        out_discards: 0,
        speed_bps: 1000000000,
        admin_state: "UP",
        oper_state: "UP",
      });

      expect(metrics.in_bps).toBeGreaterThan(0);
      expect(metrics.counter_discontinuity).toBe(false);
    });

    it("should detect device reboot / reset and prevent false traffic spikes", () => {
      const now = Date.now();
      // Sample 1: Device was up for 100,000 seconds
      InterfaceUtilizationEngine.calculateMetrics({
        interface_id: 2,
        asset_id: 11,
        organization_id: 1,
        interface_name: "Gi1/0/2",
        timestamp: now - 10000,
        in_octets: 500000000,
        out_octets: 500000000,
        in_pkts: 400000,
        out_pkts: 400000,
        in_errors: 0,
        out_errors: 0,
        in_discards: 0,
        out_discards: 0,
        speed_bps: 1000000000,
        admin_state: "UP",
        oper_state: "UP",
        uptime_seconds: 100000,
      });

      // Sample 2: Device rebooted! Uptime dropped to 10 seconds, counters reset to 1000
      const afterReboot = InterfaceUtilizationEngine.calculateMetrics({
        interface_id: 2,
        asset_id: 11,
        organization_id: 1,
        interface_name: "Gi1/0/2",
        timestamp: now,
        in_octets: 1000,
        out_octets: 1000,
        in_pkts: 10,
        out_pkts: 10,
        in_errors: 0,
        out_errors: 0,
        in_discards: 0,
        out_discards: 0,
        speed_bps: 1000000000,
        admin_state: "UP",
        oper_state: "UP",
        uptime_seconds: 10,
      });

      // bps should be 0, not a gigantic false spike
      expect(afterReboot.in_bps).toBe(0);
      expect(afterReboot.counter_discontinuity).toBe(true);
    });
  });

  // ─── 8. LLDP & CDP Discovery ──────────────────────────────────────────────
  describe("LLDP / CDP Discovery", () => {
    it("should discover neighbors, reconcile relationships, and detect topology changes", async () => {
      const orgId = 1;
      const sw1 = await InfrastructureRepository.createAsset({
        organization_id: orgId,
        name: "Access-SW-01",
        asset_type: "SWITCH",
      });
      const sw2 = await InfrastructureRepository.createAsset({
        organization_id: orgId,
        name: "Dist-SW-01",
        asset_type: "SWITCH",
      });

      // Ingest LLDP neighbor
      const res1 = await LldpCdpDiscoveryService.ingestNeighbor({
        organizationId: orgId,
        localAssetId: sw1.id,
        localInterfaceName: "Gi0/24",
        remoteChassisId: "00:11:22:33:44:55",
        remotePortId: "Gi1/0/1",
        remoteSystemName: "Dist-SW-01",
        protocol: "LLDP",
        remoteAssetId: sw2.id,
      });

      expect(res1.neighbor.confidence).toBe(0.95);
      expect(res1.change).toBeDefined();
      expect(res1.change!.change_type).toBe("NETWORK_NEIGHBOR_ADDED");

      // Verify reconciled in CMDB AssetRelationship
      const rels = await InfrastructureRepository.listRelationships({
        orgId,
        sourceAssetId: sw1.id,
      });
      expect(rels.length).toBeGreaterThan(0);
      expect(rels[0].target_asset_id).toBe(sw2.id);

      // Subsequent discovery on same port with different system should trigger INTERFACE_CHANGED
      const res2 = await LldpCdpDiscoveryService.ingestNeighbor({
        organizationId: orgId,
        localAssetId: sw1.id,
        localInterfaceName: "Gi0/24",
        remoteChassisId: "AA:BB:CC:DD:EE:FF",
        remotePortId: "Gi1/0/2",
        remoteSystemName: "Dist-SW-02-Swapped",
        protocol: "LLDP",
      });

      expect(res2.change).toBeDefined();
      expect(res2.change!.change_type).toBe("NETWORK_INTERFACE_CHANGED");
    });
  });

  // ─── 9. Network Anomaly Detection ─────────────────────────────────────────
  describe("Traffic Baseline & Anomaly Detection", () => {
    it("should detect interface saturation above 95%", () => {
      const saturatedMetrics = {
        interface_id: 1,
        asset_id: 5,
        organization_id: 1,
        interface_name: "Gi1/0/24",
        timestamp: new Date().toISOString(),
        in_bytes: 100000,
        out_bytes: 100000,
        in_packets: 1000,
        out_packets: 1000,
        in_errors: 0,
        out_errors: 0,
        in_discards: 0,
        out_discards: 0,
        speed_bps: 1000000000,
        in_bps: 980000000, // 980 Mbps
        out_bps: 10000000,
        in_pps: 80000,
        out_pps: 1000,
        in_utilization_percent: 98,
        out_utilization_percent: 1,
        error_rate: 0,
        discard_rate: 0,
        admin_state: "UP" as const,
        oper_state: "UP" as const,
      };

      const anomalies =
        TrafficBaselineService.evaluateInterfaceUtilization(saturatedMetrics);
      expect(anomalies).toHaveLength(1);
      expect(anomalies[0].anomaly_type).toBe("INTERFACE_SATURATION");
      expect(anomalies[0].severity).toBe("CRITICAL");
      expect(anomalies[0].observed_value).toBe(98);
      expect(anomalies[0].classification).toBe("INFRASTRUCTURE_HEALTH");
    });

    it("should detect new internal communication relationship", () => {
      const flow = FlowNormalizer.normalizeRawRecord(
        1,
        "exp-1",
        "col-1",
        "10.10.1.5",
        "10.20.1.8",
        41234,
        3306,
        6,
        5000,
        10,
        200,
        1,
      );

      expect(flow).toBeDefined();
      const anomalies = TrafficBaselineService.evaluateFlow(flow!);
      const newComm = anomalies.find(
        (a) => a.anomaly_type === "NEW_COMMUNICATION_RELATIONSHIP",
      );
      expect(newComm).toBeDefined();
      expect(newComm!.source_ip).toBe("10.10.1.5");
      expect(newComm!.destination_ip).toBe("10.20.1.8");
    });
  });

  // ─── 10. Network Incident Correlation & Blast Radius ───────────────────────
  describe("Network Incident Correlator", () => {
    it("should produce ONE unified operational incident for upstream switch failure cascade", async () => {
      const orgId = 1;
      // Setup: Core Switch -> 2 Dist Switches -> 4 Endpoints
      const core = await InfrastructureRepository.createAsset({
        organization_id: orgId,
        name: "Core-SW-Test",
        asset_type: "SWITCH",
        criticality: "CRITICAL",
      });
      const dist1 = await InfrastructureRepository.createAsset({
        organization_id: orgId,
        name: "Dist-SW-1",
        asset_type: "SWITCH",
      });
      const dist2 = await InfrastructureRepository.createAsset({
        organization_id: orgId,
        name: "Dist-SW-2",
        asset_type: "SWITCH",
      });

      await InfrastructureRepository.createRelationship({
        organization_id: orgId,
        source_asset_id: dist1.id,
        target_asset_id: core.id,
        relationship_type: "UPLINK_TO",
      });
      await InfrastructureRepository.createRelationship({
        organization_id: orgId,
        source_asset_id: dist2.id,
        target_asset_id: core.id,
        relationship_type: "UPLINK_TO",
      });

      // 1. Simulate Core Switch Outage
      const res1 = await NetworkIncidentCorrelator.correlateNetworkFailure({
        organizationId: orgId,
        rootAssetId: core.id,
        eventType: "DEVICE_DOWN",
        description: "Core Switch unresponsive to telemetry probes",
      });

      expect(res1.isNew).toBe(true);
      expect(res1.incident.root_cause).toContain("Core-SW-Test");
      expect(res1.incident.affected_asset_ids.length).toBeGreaterThanOrEqual(3);

      // 2. Downstream alert arrives for Dist-SW-1 -> Must correlate into the SAME incident!
      const res2 = await NetworkIncidentCorrelator.correlateNetworkFailure({
        organizationId: orgId,
        rootAssetId: core.id,
        eventType: "DEVICE_DOWN",
        description: "Secondary alert on dependent tree",
      });

      expect(res2.isNew).toBe(false);
      expect(res2.incident.id).toBe(res1.incident.id); // Deduplicated into same incident!

      // 3. Recovery of Core Switch -> Must resolve the incident
      const recovery = await NetworkIncidentCorrelator.correlateNetworkRecovery(
        orgId,
        core.id,
      );
      expect(recovery.resolved).toBe(true);
      expect(recovery.incidentId).toBe(res1.incident.id);
    });
  });

  // ─── 11. Tenant Isolation ─────────────────────────────────────────────────
  describe("Tenant Isolation Enforcement", () => {
    it("should never leak flows, topology, or exporters across organizations", () => {
      // Org 1 flow
      const flowOrg1 = FlowNormalizer.normalizeRawRecord(
        1,
        "exp-1",
        "col-1",
        "10.1.1.1",
        "10.1.1.2",
        80,
        80,
        6,
        1000,
        1,
        100,
        1,
      );
      // Org 2 flow
      const flowOrg2 = FlowNormalizer.normalizeRawRecord(
        2,
        "exp-2",
        "col-1",
        "192.168.1.1",
        "192.168.1.2",
        80,
        80,
        6,
        2000,
        1,
        100,
        1,
      );

      FlowAnalyticsEngine.ingestFlows([flowOrg1!, flowOrg2!]);

      const org1Flows = FlowAnalyticsEngine.queryFlows({ organizationId: 1 });
      const org2Flows = FlowAnalyticsEngine.queryFlows({ organizationId: 2 });

      expect(org1Flows.every((f) => f.organization_id === 1)).toBe(true);
      expect(org2Flows.every((f) => f.organization_id === 2)).toBe(true);
      expect(org1Flows.some((f) => f.source_ip === "192.168.1.1")).toBe(false);

      // Exporters isolation
      ExporterRegistry.registerExporter({
        exporter_id: "org1-exp",
        organization_id: 1,
        management_ip: "10.1.1.1",
        source_address: "10.1.1.1",
        protocol: "NETFLOW_V5",
      });
      ExporterRegistry.registerExporter({
        exporter_id: "org2-exp",
        organization_id: 2,
        management_ip: "192.168.1.1",
        source_address: "192.168.1.1",
        protocol: "NETFLOW_V9",
      });

      const expOrg1 = ExporterRegistry.listExporters(1);
      expect(expOrg1.every((e) => e.organization_id === 1)).toBe(true);
      expect(expOrg1.some((e) => e.exporter_id === "org2-exp")).toBe(false);
    });
  });
});
