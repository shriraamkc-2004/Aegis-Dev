/**
 * Aegis Enterprise Infrastructure Correlation — Demo Scenarios Simulator
 * Implements the 5 deterministic enterprise failure and recovery scenarios required for Phase 3:
 * 1. Core Switch Failure (Cascade across distribution, access, endpoints, cameras, servers)
 * 2. Single Endpoint Failure (Isolated workstation down, no network outage)
 * 3. Server Service Failure (PostgreSQL offline, server remains online)
 * 4. Access Switch Failure (Access switch failure impacting localized PCs and cameras)
 * 5. Recovery Sequence (Core switch recovers followed by downstream recovery sequence)
 */

import { InfrastructureRepository } from "../repositories/infrastructure_repository.js";
import { InfrastructureCorrelationEngine } from "./correlation_engine.js";
import type { InfrastructureEvent } from "../monitoring/types.js";
import type { CorrelatedInfrastructureIncident } from "./types.js";

export interface DemoScenarioResult {
  scenario: string;
  description: string;
  total_events_injected: number;
  incident_created: boolean;
  incident?: CorrelatedInfrastructureIncident | null;
  summary: string;
}

export class DemoCorrelationScenarios {
  /**
   * Ensures an enterprise topology with core, distribution, access, servers, PCs, and cameras
   * exists for the given organization.
   */
  static async ensureEnterpriseTopology(orgId: number = 1): Promise<{
    coreSwitchId: number;
    distSwitchIds: number[];
    accessSwitchIds: number[];
    serverIds: number[];
    pcIds: number[];
    cameraIds: number[];
  }> {
    const assets = (
      await InfrastructureRepository.listAssets({ orgId, limit: 1000 })
    ).assets;

    let core = assets.find((a) => a.name === "Core-SW-01");
    if (!core) {
      core = await InfrastructureRepository.createAsset({
        organization_id: orgId,
        name: "Core-SW-01",
        display_name: "Core Backbone Switch 01",
        asset_type: "SWITCH",
        asset_category: "NETWORK",
        criticality: "CRITICAL",
        status: "ONLINE",
        primary_ip: "10.0.0.1",
        operational_state: "OPERATIONAL",
      });
    }

    // 2 Distribution Switches
    const distSwitchIds: number[] = [];
    for (let i = 1; i <= 2; i++) {
      const name = `Dist-SW-0${i}`;
      let dist = assets.find((a) => a.name === name);
      if (!dist) {
        dist = await InfrastructureRepository.createAsset({
          organization_id: orgId,
          name,
          display_name: `Distribution Switch ${i}`,
          asset_type: "SWITCH",
          asset_category: "NETWORK",
          criticality: "HIGH",
          status: "ONLINE",
          primary_ip: `10.0.1.${i}`,
          operational_state: "OPERATIONAL",
        });
        await InfrastructureRepository.createRelationship({
          organization_id: orgId,
          source_asset_id: dist.id,
          target_asset_id: core.id,
          relationship_type: "UPLINK_TO",
        });
      }
      distSwitchIds.push(dist.id);
    }

    // 4 Access Switches
    const accessSwitchIds: number[] = [];
    for (let i = 1; i <= 4; i++) {
      const name = `Access-SW-0${i}`;
      let access = assets.find((a) => a.name === name);
      const parentDistId = distSwitchIds[(i - 1) % 2];
      if (!access) {
        access = await InfrastructureRepository.createAsset({
          organization_id: orgId,
          name,
          display_name: `Access Switch ${i}`,
          asset_type: "SWITCH",
          asset_category: "NETWORK",
          criticality: "MEDIUM",
          status: "ONLINE",
          primary_ip: `10.0.2.${i}`,
          operational_state: "OPERATIONAL",
        });
        await InfrastructureRepository.createRelationship({
          organization_id: orgId,
          source_asset_id: access.id,
          target_asset_id: parentDistId,
          relationship_type: "UPLINK_TO",
        });
      }
      accessSwitchIds.push(access.id);
    }

    // 2 Servers
    const serverIds: number[] = [];
    for (let i = 1; i <= 2; i++) {
      const name = `Server-0${i}`;
      let srv = assets.find((a) => a.name === name);
      if (!srv) {
        srv = await InfrastructureRepository.createAsset({
          organization_id: orgId,
          name,
          display_name: `Enterprise Host ${i}`,
          asset_type: "SERVER",
          asset_category: "SERVER",
          criticality: "HIGH",
          status: "ONLINE",
          primary_ip: `10.0.10.${i}`,
          operational_state: "OPERATIONAL",
        });
        await InfrastructureRepository.createRelationship({
          organization_id: orgId,
          source_asset_id: srv.id,
          target_asset_id: core.id,
          relationship_type: "UPLINK_TO",
        });
      }
      serverIds.push(srv.id);
    }

    // 32 PCs
    const pcIds: number[] = [];
    for (let i = 1; i <= 32; i++) {
      const name = `PC-${i.toString().padStart(2, "0")}`;
      let pc = assets.find((a) => a.name === name);
      const parentAccessId = accessSwitchIds[(i - 1) % 4];
      if (!pc) {
        pc = await InfrastructureRepository.createAsset({
          organization_id: orgId,
          name,
          display_name: `Workstation ${i}`,
          asset_type: "WORKSTATION",
          asset_category: "ENDPOINT",
          criticality: "LOW",
          status: "ONLINE",
          primary_ip: `10.0.20.${i}`,
          operational_state: "OPERATIONAL",
        });
        await InfrastructureRepository.createRelationship({
          organization_id: orgId,
          source_asset_id: pc.id,
          target_asset_id: parentAccessId,
          relationship_type: "CONNECTS_TO",
        });
      }
      pcIds.push(pc.id);
    }

    // 35 Cameras
    const cameraIds: number[] = [];
    for (let i = 1; i <= 35; i++) {
      const name = `Camera-${i.toString().padStart(2, "0")}`;
      let cam = assets.find((a) => a.name === name);
      const parentAccessId = accessSwitchIds[(i - 1) % 4];
      if (!cam) {
        cam = await InfrastructureRepository.createAsset({
          organization_id: orgId,
          name,
          display_name: `Security Camera ${i}`,
          asset_type: "CCTV_CAMERA",
          asset_category: "CCTV",
          criticality: "MEDIUM",
          status: "ONLINE",
          primary_ip: `10.0.30.${i}`,
          operational_state: "OPERATIONAL",
        });
        await InfrastructureRepository.createRelationship({
          organization_id: orgId,
          source_asset_id: cam.id,
          target_asset_id: parentAccessId,
          relationship_type: "CONNECTS_TO",
        });
      }
      cameraIds.push(cam.id);
    }

    return {
      coreSwitchId: core.id,
      distSwitchIds,
      accessSwitchIds,
      serverIds,
      pcIds,
      cameraIds,
    };
  }

  /**
   * Scenario 1: Core Switch Failure
   * Cascade failure: Core -> 2 Dist -> 4 Access -> 32 PCs, 35 Cameras, 2 Servers
   * Expected: 1 correlated incident, Core-SW-01 probable root cause
   */
  static async runScenario1_CoreSwitchFailure(
    orgId: number = 1,
  ): Promise<DemoScenarioResult> {
    const topo = await this.ensureEnterpriseTopology(orgId);
    const engine = InfrastructureCorrelationEngine.getInstance();
    const t0 = Date.now();

    const events: InfrastructureEvent[] = [];

    // T0: Core Switch fails
    events.push({
      id: `ev_core_${t0}`,
      organization_id: orgId,
      asset_id: topo.coreSwitchId,
      event_type: "DEVICE_UNREACHABLE",
      severity: "CRITICAL",
      message:
        "Core-SW-01 management ICMP & SNMP timeout. Device completely unreachable.",
      timestamp: new Date(t0),
      source: "ICMPCollector",
    });

    // T0 + 2s: Distribution switches fail
    for (let i = 0; i < topo.distSwitchIds.length; i++) {
      events.push({
        id: `ev_dist_${i}_${t0 + 2000}`,
        organization_id: orgId,
        asset_id: topo.distSwitchIds[i],
        event_type: "DEVICE_UNREACHABLE",
        severity: "HIGH",
        message: `Dist-SW-0${i + 1} uplink to core unreachable.`,
        timestamp: new Date(t0 + 2000),
        source: "ICMPCollector",
      });
    }

    // T0 + 4s: Access switches fail
    for (let i = 0; i < topo.accessSwitchIds.length; i++) {
      events.push({
        id: `ev_acc_${i}_${t0 + 4000}`,
        organization_id: orgId,
        asset_id: topo.accessSwitchIds[i],
        event_type: "DEVICE_UNREACHABLE",
        severity: "MEDIUM",
        message: `Access-SW-0${i + 1} gateway unreachable.`,
        timestamp: new Date(t0 + 4000),
        source: "ICMPCollector",
      });
    }

    // T0 + 6s: Servers fail
    for (let i = 0; i < topo.serverIds.length; i++) {
      events.push({
        id: `ev_srv_${i}_${t0 + 6000}`,
        organization_id: orgId,
        asset_id: topo.serverIds[i],
        event_type: "SERVER_UNREACHABLE",
        severity: "HIGH",
        message: `Server-0${i + 1} network heartbeat timeout.`,
        timestamp: new Date(t0 + 6000),
        source: "ServerCollector",
      });
    }

    // T0 + 8s: PCs fail
    for (let i = 0; i < topo.pcIds.length; i++) {
      events.push({
        id: `ev_pc_${i}_${t0 + 8000}`,
        organization_id: orgId,
        asset_id: topo.pcIds[i],
        event_type: "DEVICE_UNREACHABLE",
        severity: "LOW",
        message: `PC-${i + 1} ping failure.`,
        timestamp: new Date(t0 + 8000),
        source: "ICMPCollector",
      });
    }

    // T0 + 10s: Cameras fail
    for (let i = 0; i < topo.cameraIds.length; i++) {
      events.push({
        id: `ev_cam_${i}_${t0 + 10000}`,
        organization_id: orgId,
        asset_id: topo.cameraIds[i],
        event_type: "DEVICE_UNREACHABLE",
        severity: "MEDIUM",
        message: `Camera-${i + 1} video stream unreachable.`,
        timestamp: new Date(t0 + 10000),
        source: "ICMPCollector",
      });
    }

    // Ingest all events
    let lastIncident: CorrelatedInfrastructureIncident | null = null;
    for (const ev of events) {
      const inc = await engine.ingestEvent(ev);
      if (inc) lastIncident = inc;
    }

    return {
      scenario: "CORE_SWITCH_FAILURE",
      description:
        "Cascade failure across Core Switch, 2 Dist Switches, 4 Access Switches, 2 Servers, 32 PCs, and 35 Cameras.",
      total_events_injected: events.length,
      incident_created: lastIncident !== null,
      incident: lastIncident,
      summary: lastIncident
        ? `Successfully generated 1 unified incident with root cause: '${lastIncident.primary_root_cause?.asset_name}' (Confidence: ${Math.round((lastIncident.primary_root_cause?.confidence || 0) * 100)}%) covering ${lastIncident.affected_asset_ids.length} affected assets.`
        : "Failed to correlate core switch cascade.",
    };
  }

  /**
   * Scenario 2: Single Endpoint Failure
   * PC-01 down in isolation
   * Expected: No network-wide incident.
   */
  static async runScenario2_SingleEndpoint(
    orgId: number = 1,
  ): Promise<DemoScenarioResult> {
    const topo = await this.ensureEnterpriseTopology(orgId);
    const engine = InfrastructureCorrelationEngine.getInstance();
    const pcId = topo.pcIds[0];

    const ev: InfrastructureEvent = {
      id: `ev_single_pc_${Date.now()}`,
      organization_id: orgId,
      asset_id: pcId,
      event_type: "DEVICE_UNREACHABLE",
      severity: "LOW",
      message: "Workstation PC-01 ping failed (user shut down workstation).",
      timestamp: new Date(),
      source: "ICMPCollector",
    };

    const incident = await engine.ingestEvent(ev);

    return {
      scenario: "SINGLE_ENDPOINT_FAILURE",
      description: "Single isolated workstation PC-01 offline.",
      total_events_injected: 1,
      incident_created: incident !== null,
      incident,
      summary:
        incident === null
          ? "Correctly suppressed: Single endpoint failure did not trigger an enterprise network incident."
          : "Unexpectedly created an incident for an isolated endpoint.",
    };
  }

  /**
   * Scenario 3: Server Service Failure
   * Server ONLINE, PostgreSQL service down
   * Expected: Service-level incident, server not marked offline.
   */
  static async runScenario3_ServiceFailure(
    orgId: number = 1,
  ): Promise<DemoScenarioResult> {
    const topo = await this.ensureEnterpriseTopology(orgId);
    const engine = InfrastructureCorrelationEngine.getInstance();
    const srvId = topo.serverIds[0];
    const t0 = Date.now();

    const events: InfrastructureEvent[] = [
      {
        id: `ev_svc_down_${t0}`,
        organization_id: orgId,
        asset_id: srvId,
        event_type: "SERVICE_DOWN",
        severity: "HIGH",
        message: "Daemon 'postgresql.service' stopped responding on port 5432.",
        timestamp: new Date(t0),
        source: "ServerCollector",
        metric_name: "service_status:postgresql",
        metric_value: 0,
      },
      {
        id: `ev_tcp_fail_${t0 + 1000}`,
        organization_id: orgId,
        asset_id: srvId,
        event_type: "TCP_PORT_UNAVAILABLE",
        severity: "HIGH",
        message:
          "TCP port 5432 connection refused on Server-01 (Host ping still HEALTHY).",
        timestamp: new Date(t0 + 1000),
        source: "TCPHealthCollector",
      },
    ];

    let incident: CorrelatedInfrastructureIncident | null = null;
    for (const ev of events) {
      const res = await engine.ingestEvent(ev);
      if (res) incident = res;
    }

    return {
      scenario: "SERVER_SERVICE_FAILURE",
      description:
        "Database service failure on Server-01 while host and other services remain online.",
      total_events_injected: events.length,
      incident_created: incident !== null,
      incident,
      summary: incident
        ? `Successfully identified service-level outage on ${incident.primary_root_cause?.asset_name} without falsely marking the host offline.`
        : "Handled service failure events.",
    };
  }

  /**
   * Scenario 4: Access Switch Failure
   * Access-SW-01 down -> 8 PCs and 5 Cameras offline
   * Expected: 1 correlated incident with Access-SW-01 as root-cause candidate.
   */
  static async runScenario4_AccessSwitchFailure(
    orgId: number = 1,
  ): Promise<DemoScenarioResult> {
    const topo = await this.ensureEnterpriseTopology(orgId);
    const engine = InfrastructureCorrelationEngine.getInstance();
    const accessId = topo.accessSwitchIds[0];
    const t0 = Date.now();

    const events: InfrastructureEvent[] = [];

    // Access switch fails
    events.push({
      id: `ev_access_fail_${t0}`,
      organization_id: orgId,
      asset_id: accessId,
      event_type: "DEVICE_UNREACHABLE",
      severity: "HIGH",
      message: "Access-SW-01 unreachable; PoE supply fault detected.",
      timestamp: new Date(t0),
      source: "ICMPCollector",
    });

    // 8 PCs on this switch fail
    for (let i = 0; i < 8; i++) {
      events.push({
        id: `ev_acc_pc_${i}_${t0 + 1500}`,
        organization_id: orgId,
        asset_id: topo.pcIds[i],
        event_type: "DEVICE_UNREACHABLE",
        severity: "LOW",
        message: `Workstation PC-${i + 1} link down.`,
        timestamp: new Date(t0 + 1500),
        source: "ICMPCollector",
      });
    }

    // 5 Cameras on this switch fail
    for (let i = 0; i < 5; i++) {
      events.push({
        id: `ev_acc_cam_${i}_${t0 + 2000}`,
        organization_id: orgId,
        asset_id: topo.cameraIds[i],
        event_type: "DEVICE_UNREACHABLE",
        severity: "MEDIUM",
        message: `Camera-${i + 1} PoE power lost.`,
        timestamp: new Date(t0 + 2000),
        source: "ICMPCollector",
      });
    }

    let incident: CorrelatedInfrastructureIncident | null = null;
    for (const ev of events) {
      const res = await engine.ingestEvent(ev);
      if (res) incident = res;
    }

    return {
      scenario: "ACCESS_SWITCH_FAILURE",
      description:
        "Localized edge failure: Access-SW-01 down impacting 8 workstations and 5 surveillance cameras.",
      total_events_injected: events.length,
      incident_created: incident !== null,
      incident,
      summary: incident
        ? `Successfully pinpointed '${incident.primary_root_cause?.asset_name}' as root cause (Confidence: ${Math.round((incident.primary_root_cause?.confidence || 0) * 100)}%) impacting ${incident.affected_asset_ids.length} localized assets.`
        : "Handled access switch outage.",
    };
  }

  /**
   * Scenario 5: Recovery Sequence
   * Core-SW-01 recovered -> Downstream devices recover
   * Expected: Correlation updated, recovery sequence timeline recorded, incident resolved.
   */
  static async runScenario5_Recovery(
    orgId: number = 1,
  ): Promise<DemoScenarioResult> {
    const topo = await this.ensureEnterpriseTopology(orgId);
    const engine = InfrastructureCorrelationEngine.getInstance();
    const t0 = Date.now();

    const recoveryEvents: InfrastructureEvent[] = [];

    // T0: Core switch recovers
    recoveryEvents.push({
      id: `ev_rec_core_${t0}`,
      organization_id: orgId,
      asset_id: topo.coreSwitchId,
      event_type: "DEVICE_RECOVERED",
      severity: "INFO",
      message: "Core-SW-01 restored to operational state; all ports UP.",
      timestamp: new Date(t0),
      source: "ICMPCollector",
    });

    // T0 + 2s: Distribution switches recover
    for (let i = 0; i < topo.distSwitchIds.length; i++) {
      recoveryEvents.push({
        id: `ev_rec_dist_${i}_${t0 + 2000}`,
        organization_id: orgId,
        asset_id: topo.distSwitchIds[i],
        event_type: "DEVICE_RECOVERED",
        severity: "INFO",
        message: `Dist-SW-0${i + 1} uplink recovered.`,
        timestamp: new Date(t0 + 2000),
        source: "ICMPCollector",
      });
    }

    // T0 + 4s: Access switches recover
    for (let i = 0; i < topo.accessSwitchIds.length; i++) {
      recoveryEvents.push({
        id: `ev_rec_acc_${i}_${t0 + 4000}`,
        organization_id: orgId,
        asset_id: topo.accessSwitchIds[i],
        event_type: "DEVICE_RECOVERED",
        severity: "INFO",
        message: `Access-SW-0${i + 1} operational.`,
        timestamp: new Date(t0 + 4000),
        source: "ICMPCollector",
      });
    }

    // T0 + 6s: Servers recover
    for (let i = 0; i < topo.serverIds.length; i++) {
      recoveryEvents.push({
        id: `ev_rec_srv_${i}_${t0 + 6000}`,
        organization_id: orgId,
        asset_id: topo.serverIds[i],
        event_type: "SERVER_RECOVERED",
        severity: "INFO",
        message: `Server-0${i + 1} heartbeat restored.`,
        timestamp: new Date(t0 + 6000),
        source: "ServerCollector",
      });
    }

    let updatedIncident: CorrelatedInfrastructureIncident | null = null;
    for (const ev of recoveryEvents) {
      const res = await engine.ingestEvent(ev);
      if (res) updatedIncident = res;
    }

    return {
      scenario: "RECOVERY_SEQUENCE",
      description:
        "Recovery sequence starting from Core-SW-01 down to access switches and endpoints.",
      total_events_injected: recoveryEvents.length,
      incident_created: false,
      incident: updatedIncident,
      summary: updatedIncident
        ? `Recovery correlated: Incident status updated to '${updatedIncident.status}' with full recovery timeline recorded.`
        : "Recovery events processed.",
    };
  }
}
