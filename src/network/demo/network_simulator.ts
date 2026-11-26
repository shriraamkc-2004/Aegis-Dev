/**
 * Aegis Deterministic Network Scenario Simulator
 * Implements the 6 required Phase 5 scenarios using the identical normalized processing pipeline:
 * 1. Traffic Spike (40 Mbps -> 950 Mbps)
 * 2. Interface Saturation (Gi1/0/24 at 98%)
 * 3. New Communication (Server-A -> unseen Server-B)
 * 4. Core Switch Failure Cascade (Core-SW-01 failure -> 1 Correlated Incident)
 * 5. Topology Change (Neighbor changed on switch interface)
 * 6. Recovery (Core-SW-01 restored -> downstream recovery)
 */

import { FlowNormalizer } from "../decoders/flow_normalizer.js";
import { FlowAnalyticsEngine } from "../analytics/flow_analytics_engine.js";
import { TrafficBaselineService } from "../analytics/traffic_baseline_service.js";
import { InterfaceUtilizationEngine } from "../interfaces/interface_utilization_engine.js";
import { LldpCdpDiscoveryService } from "../discovery/lldp_cdp_discovery_service.js";
import { NetworkIncidentCorrelator } from "../correlation/network_incident_correlator.js";
import { ExporterRegistry } from "../exporters/exporter_registry.js";
import {
  InfrastructureRepository,
  demoStore,
} from "../../infrastructure/repositories/infrastructure_repository.js";
import { DependencyGraphService } from "../../infrastructure/correlation/dependency_graph_service.js";
import type {
  NetworkAnomaly,
  NetworkFlow,
  InterfaceUtilizationMetrics,
} from "../types.js";

export interface DemoScenarioResult {
  scenario: string;
  success: boolean;
  summary: string;
  details: Record<string, any>;
}

export class NetworkSimulator {
  private static seeded = false;

  public static reset(): void {
    this.seeded = false;
  }

  /**
   * Initializes baseline network topology and exporter in demo mode.
   */
  public static async seedDemoNetwork(orgId: number = 1): Promise<void> {
    const existingAssets = await InfrastructureRepository.listAssets({ orgId });
    if (existingAssets.assets.some((a) => a.name === "Core-SW-01")) {
      return;
    }
    this.seeded = true;

    // 1. Register NetFlow/IPFIX Exporter
    ExporterRegistry.registerExporter({
      exporter_id: "core-exp-01",
      organization_id: orgId,
      management_ip: "10.0.0.1",
      source_address: "10.0.0.1",
      protocol: "NETFLOW_V9",
      version: "9.0",
      sampling_rate: 1,
      enabled: true,
      rate_limit_per_sec: 10000,
    });

    // 2. Ensure Core-SW-01, Dist-SW-01, Dist-SW-02, and downstream assets exist in Demo Store
    const coreSwitch = await InfrastructureRepository.createAsset({
      organization_id: orgId,
      name: "Core-SW-01",
      asset_type: "SWITCH",
      asset_category: "NETWORK",
      criticality: "CRITICAL",
      management_ip: "10.0.0.1",
      description: "Primary Campus Core Switch",
    });

    const distSwitch1 = await InfrastructureRepository.createAsset({
      organization_id: orgId,
      name: "Dist-SW-01",
      asset_type: "SWITCH",
      asset_category: "NETWORK",
      criticality: "HIGH",
      management_ip: "10.0.1.1",
      description: "Distribution Switch Floor 1 & 2",
    });

    const distSwitch2 = await InfrastructureRepository.createAsset({
      organization_id: orgId,
      name: "Dist-SW-02",
      asset_type: "SWITCH",
      asset_category: "NETWORK",
      criticality: "HIGH",
      management_ip: "10.0.2.1",
      description: "Distribution Switch Datacenter & Operations",
    });

    const serverA = await InfrastructureRepository.createAsset({
      organization_id: orgId,
      name: "App-Server-01",
      asset_type: "SERVER",
      asset_category: "COMPUTE",
      criticality: "HIGH",
      management_ip: "10.1.10.50",
      description: "Main Application Server",
    });

    const serverB = await InfrastructureRepository.createAsset({
      organization_id: orgId,
      name: "DB-Server-01",
      asset_type: "SERVER",
      asset_category: "DATABASE",
      criticality: "CRITICAL",
      management_ip: "10.2.20.100",
      description: "Core PostgreSQL Database Server",
    });

    // Link Core to Dist Switches (UPLINK_TO)
    await InfrastructureRepository.createRelationship({
      organization_id: orgId,
      source_asset_id: distSwitch1.id,
      target_asset_id: coreSwitch.id,
      relationship_type: "UPLINK_TO",
      metadata: { description: "Dist-SW-01 Uplink to Core-SW-01" },
    });

    await InfrastructureRepository.createRelationship({
      organization_id: orgId,
      source_asset_id: distSwitch2.id,
      target_asset_id: coreSwitch.id,
      relationship_type: "UPLINK_TO",
      metadata: { description: "Dist-SW-02 Uplink to Core-SW-01" },
    });

    // Link Servers to Dist Switches
    await InfrastructureRepository.createRelationship({
      organization_id: orgId,
      source_asset_id: serverA.id,
      target_asset_id: distSwitch1.id,
      relationship_type: "CONNECTS_TO",
      metadata: { description: "App-Server-01 Connected to Dist-SW-01" },
    });

    await InfrastructureRepository.createRelationship({
      organization_id: orgId,
      source_asset_id: serverB.id,
      target_asset_id: distSwitch2.id,
      relationship_type: "CONNECTS_TO",
      metadata: { description: "DB-Server-01 Connected to Dist-SW-02" },
    });

    // Create 35 simulated endpoints downstream of Dist-SW-01 (20 PCs + 15 Cameras)
    for (let i = 1; i <= 35; i++) {
      const isCam = i > 20;
      const endpoint = await InfrastructureRepository.createAsset({
        organization_id: orgId,
        name: isCam ? `CCTV-Cam-${i - 20}` : `Workstation-${i}`,
        asset_type: isCam ? "CCTV_CAMERA" : "WORKSTATION",
        asset_category: isCam ? "CCTV" : "ENDPOINT",
        criticality: "LOW",
        management_ip: `10.1.10.${100 + i}`,
      });
      await InfrastructureRepository.createRelationship({
        organization_id: orgId,
        source_asset_id: endpoint.id,
        target_asset_id: distSwitch1.id,
        relationship_type: "CONNECTS_TO",
      });
    }

    DependencyGraphService.invalidateCache(orgId);

    // Ingest some initial baseline flows (40 Mbps average)
    for (let i = 0; i < 10; i++) {
      const normalFlow = FlowNormalizer.normalizeRawRecord(
        orgId,
        "core-exp-01",
        "col-01",
        "10.1.10.50",
        "10.2.20.100",
        45000 + i,
        5432,
        6,
        500000, // 500 KB per 100ms ~ 40 Mbps
        350,
        100,
        1,
      );
      if (normalFlow) {
        FlowAnalyticsEngine.ingestFlows([normalFlow]);
        TrafficBaselineService.evaluateFlow(normalFlow);
      }
    }
  }

  /**
   * Scenario 1: Traffic Spike (40 Mbps normal -> 950 Mbps spike)
   */
  public static async runTrafficSpikeScenario(
    orgId: number = 1,
  ): Promise<DemoScenarioResult> {
    await this.seedDemoNetwork(orgId);

    const baselineKey = "flow:10.2.20.100:bps";
    const currentBaseline = TrafficBaselineService.getBaseline(
      orgId,
      baselineKey,
    );
    if (!currentBaseline || currentBaseline.count < 5) {
      for (let i = 0; i < 6; i++) {
        const normalFlow = FlowNormalizer.normalizeRawRecord(
          orgId,
          "core-exp-01",
          "col-01",
          "10.1.10.50",
          "10.2.20.100",
          45000 + i,
          5432,
          6,
          500000,
          350,
          100,
          1,
        );
        if (normalFlow) {
          FlowAnalyticsEngine.ingestFlows([normalFlow]);
          TrafficBaselineService.evaluateFlow(normalFlow);
        }
      }
    }

    // Generate volumetric traffic spike: 11.875 MB in 100ms = 950 Mbps
    const spikeFlow = FlowNormalizer.normalizeRawRecord(
      orgId,
      "core-exp-01",
      "col-01",
      "10.1.10.50",
      "10.2.20.100",
      49120,
      5432,
      6,
      11875000, // ~950 Mbps
      8200,
      100,
      1,
    );

    let anomalies: NetworkAnomaly[] = [];
    if (spikeFlow) {
      FlowAnalyticsEngine.ingestFlows([spikeFlow]);
      anomalies = TrafficBaselineService.evaluateFlow(spikeFlow);
    }

    const spikeAnomaly = anomalies.find(
      (a) => a.anomaly_type === "TRAFFIC_SPIKE",
    );

    return {
      scenario: "Scenario 1 — Traffic Spike",
      success: !!spikeAnomaly,
      summary: spikeAnomaly
        ? `Traffic Spike successfully detected: Observed ${Math.round(spikeAnomaly.observed_value / 1000000)} Mbps (+${spikeAnomaly.deviation_percent}% above baseline).`
        : "Failed to detect traffic spike.",
      details: {
        anomaly: spikeAnomaly,
        source_ip: "10.1.10.50",
        destination_ip: "10.2.20.100",
        observed_bps: spikeAnomaly?.observed_value,
        baseline_bps: spikeAnomaly?.baseline_value,
      },
    };
  }

  /**
   * Scenario 2: Interface Saturation (Core-SW-01 Gi1/0/24 at 98% utilization)
   */
  public static async runInterfaceSaturationScenario(
    orgId: number = 1,
  ): Promise<DemoScenarioResult> {
    await this.seedDemoNetwork(orgId);

    const now = Date.now();
    // Sample 1: Baseline
    InterfaceUtilizationEngine.calculateMetrics({
      interface_id: 24,
      asset_id: 1,
      organization_id: orgId,
      interface_name: "Core-SW-01 Gi1/0/24",
      timestamp: now - 10000,
      in_octets: 100000000,
      out_octets: 100000000,
      in_pkts: 70000,
      out_pkts: 70000,
      in_errors: 0,
      out_errors: 0,
      in_discards: 0,
      out_discards: 0,
      speed_bps: 1000000000, // 1 Gbps
      admin_state: "UP",
      oper_state: "UP",
    });

    // Sample 2: 10 seconds later, 1.225 GB transferred (~980 Mbps = 98% utilization)
    const saturatedMetrics = InterfaceUtilizationEngine.calculateMetrics({
      interface_id: 24,
      asset_id: 1,
      organization_id: orgId,
      interface_name: "Core-SW-01 Gi1/0/24",
      timestamp: now,
      in_octets: 100000000 + 1225000000,
      out_octets: 100000000 + 10000000,
      in_pkts: 70000 + 850000,
      out_pkts: 70000 + 7000,
      in_errors: 0,
      out_errors: 0,
      in_discards: 250,
      out_discards: 0,
      speed_bps: 1000000000,
      admin_state: "UP",
      oper_state: "UP",
    });

    const anomalies =
      TrafficBaselineService.evaluateInterfaceUtilization(saturatedMetrics);
    const satAnomaly = anomalies.find(
      (a) => a.anomaly_type === "INTERFACE_SATURATION",
    );

    return {
      scenario: "Scenario 2 — Interface Saturation",
      success: !!satAnomaly,
      summary: satAnomaly
        ? `Interface Saturation detected: ${saturatedMetrics.interface_name} reached ${satAnomaly.observed_value}% utilization (${Math.round(saturatedMetrics.in_bps / 1000000)} Mbps on 1 Gbps link).`
        : "Interface saturation not triggered.",
      details: {
        interface_name: saturatedMetrics.interface_name,
        in_utilization_percent: saturatedMetrics.in_utilization_percent,
        in_bps: saturatedMetrics.in_bps,
        speed_bps: saturatedMetrics.speed_bps,
        anomaly: satAnomaly,
      },
    };
  }

  /**
   * Scenario 3: New Communication Relationship (Server-A -> Unseen Server-B)
   */
  public static async runNewCommunicationScenario(
    orgId: number = 1,
  ): Promise<DemoScenarioResult> {
    await this.seedDemoNetwork(orgId);

    const unseenSrc = "10.50.1.15";
    const unseenDst = "10.99.88.77";

    const newFlow = FlowNormalizer.normalizeRawRecord(
      orgId,
      "core-exp-01",
      "col-01",
      unseenSrc,
      unseenDst,
      52140,
      3306, // MySQL
      6,
      25000,
      18,
      250,
      1,
    );

    let anomalies: NetworkAnomaly[] = [];
    if (newFlow) {
      FlowAnalyticsEngine.ingestFlows([newFlow]);
      anomalies = TrafficBaselineService.evaluateFlow(newFlow);
    }

    const relAnomaly = anomalies.find(
      (a) => a.anomaly_type === "NEW_COMMUNICATION_RELATIONSHIP",
    );

    return {
      scenario: "Scenario 3 — New Communication",
      success: !!relAnomaly,
      summary: relAnomaly
        ? `New Communication Relationship detected: Host ${unseenSrc} initiated connection to ${unseenDst} via MySQL/3306.`
        : "New communication anomaly not triggered.",
      details: {
        source_ip: unseenSrc,
        destination_ip: unseenDst,
        application: "MySQL",
        anomaly: relAnomaly,
      },
    };
  }

  /**
   * Scenario 4: Core Switch Failure Cascade (Core-SW-01 failure -> 1 Correlated Incident)
   */
  public static async runCoreSwitchFailureScenario(
    orgId: number = 1,
  ): Promise<DemoScenarioResult> {
    await this.seedDemoNetwork(orgId);

    const { assets } = await InfrastructureRepository.listAssets({ orgId });
    const core = assets.find((a) => a.name === "Core-SW-01") || assets[0];

    const result = await NetworkIncidentCorrelator.correlateNetworkFailure({
      organizationId: orgId,
      rootAssetId: core.id,
      eventType: "DEVICE_DOWN",
      description: "Heartbeat failure / SNMP unresponsive on Core-SW-01",
    });

    return {
      scenario: "Scenario 4 — Core Switch Failure Cascade",
      success: result.isNew && result.affectedCount >= 35,
      summary: `Core Switch Failure Correlated: 1 unified Incident #${result.incident.id} generated for ${result.affectedCount} impacted systems (Switches, Cameras, PCs, Servers).`,
      details: {
        incident_id: result.incident.id,
        priority: result.incident.priority,
        severity: result.incident.severity,
        root_cause: result.incident.root_cause,
        affected_count: result.affectedCount,
        assigned_team: result.incident.assigned_team_name,
      },
    };
  }

  /**
   * Scenario 5: Topology Change (Dist-SW-01 neighbor changed on interface)
   */
  public static async runTopologyChangeScenario(
    orgId: number = 1,
  ): Promise<DemoScenarioResult> {
    await this.seedDemoNetwork(orgId);

    const { assets } = await InfrastructureRepository.listAssets({ orgId });
    const dist1 = assets.find((a) => a.name === "Dist-SW-01") || assets[1];

    // Discovery 1: Initial neighbor
    await LldpCdpDiscoveryService.ingestNeighbor({
      organizationId: orgId,
      localAssetId: dist1.id,
      localInterfaceName: "Gi0/24",
      remoteChassisId: "00:1A:2B:3C:4D:01",
      remotePortId: "Gi1/0/1",
      remoteSystemName: "Core-SW-01",
      protocol: "LLDP",
    });

    // Discovery 2: Modified neighbor (swapped uplink port to Core-SW-02)
    const discovery2 = await LldpCdpDiscoveryService.ingestNeighbor({
      organizationId: orgId,
      localAssetId: dist1.id,
      localInterfaceName: "Gi0/24",
      remoteChassisId: "00:1A:2B:3C:4D:02",
      remotePortId: "Gi1/0/2",
      remoteSystemName: "Core-SW-02-Backup",
      protocol: "LLDP",
    });

    return {
      scenario: "Scenario 5 — Topology Change",
      success: !!discovery2.change,
      summary: discovery2.change
        ? `Topology Change detected on ${dist1.name} Gi0/24: Remote neighbor swapped to ${discovery2.neighbor.remote_system_name}.`
        : "Topology change not triggered.",
      details: {
        change: discovery2.change,
        neighbor: discovery2.neighbor,
      },
    };
  }

  /**
   * Scenario 6: Recovery (Core-SW-01 restored to UP status)
   */
  public static async runRecoveryScenario(
    orgId: number = 1,
  ): Promise<DemoScenarioResult> {
    await this.seedDemoNetwork(orgId);

    const { assets } = await InfrastructureRepository.listAssets({ orgId });
    const core = assets.find((a) => a.name === "Core-SW-01") || assets[0];

    const recovery = await NetworkIncidentCorrelator.correlateNetworkRecovery(
      orgId,
      core.id,
    );

    return {
      scenario: "Scenario 6 — Recovery",
      success: recovery.resolved,
      summary: recovery.resolved
        ? `Core Switch Recovery successfully processed: Incident #${recovery.incidentId} marked RESOLVED with downstream links restored.`
        : "No active incident to resolve (run Scenario 4 first).",
      details: {
        recovered_asset: core.name,
        incident_id: recovery.incidentId,
        resolved: recovery.resolved,
      },
    };
  }
}
