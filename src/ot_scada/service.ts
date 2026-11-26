/**
 * Aegis Industrial OT / SCADA Domain Service
 * Phase 6: Plant hierarchy, allowlist management, safe read-only polling, and health tracking
 */

import {
  InfrastructureEvent,
  InfrastructureTelemetry,
} from "../infrastructure/monitoring/types.js";
import { OTCollector } from "./ot_collector.js";
import { OTSafetyGuard } from "./ot_safety_guard.js";
import {
  OTAllowlistEntry,
  OTAssetMetadata,
  OTCommunicationHealth,
  OTPlantHierarchy,
  OTPointValue,
  OTZoneHierarchy,
} from "./types.js";

export class OTScadaService {
  private static instance: OTScadaService | null = null;

  private plants: Map<string, OTPlantHierarchy> = new Map();
  private zones: Map<string, OTZoneHierarchy> = new Map();
  private assets: Map<number, OTAssetMetadata> = new Map();
  private allowlists: Map<number, OTAllowlistEntry> = new Map();
  private healthMap: Map<number, OTCommunicationHealth> = new Map();

  private eventListeners: ((event: InfrastructureEvent) => void)[] = [];

  private constructor() {
    this.seedDefaultDemoPlant();
  }

  public static getInstance(): OTScadaService {
    if (!OTScadaService.instance) {
      OTScadaService.instance = new OTScadaService();
    }
    return OTScadaService.instance;
  }

  public onEvent(listener: (event: InfrastructureEvent) => void): void {
    this.eventListeners.push(listener);
  }

  private dispatchEvents(events: InfrastructureEvent[]): void {
    for (const ev of events) {
      for (const listener of this.eventListeners) {
        try {
          listener(ev);
        } catch (err) {
          console.error(`[OTScadaService] Error in event listener:`, err);
        }
      }
    }
  }

  public getPlantHierarchy(
    organizationId: number,
  ): OTPlantHierarchy | undefined {
    return Array.from(this.plants.values()).find(
      (p) => p.organization_id === organizationId,
    );
  }

  public getZones(organizationId: number): OTZoneHierarchy[] {
    const plant = this.getPlantHierarchy(organizationId);
    if (!plant) return [];
    return Array.from(this.zones.values()).filter(
      (z) => z.plant_id === plant.plant_id,
    );
  }

  public getOTAssets(organizationId: number): OTAssetMetadata[] {
    return Array.from(this.assets.values()).filter(
      (a) => a.organization_id === organizationId,
    );
  }

  public getOTAsset(
    organizationId: number,
    assetId: number,
  ): OTAssetMetadata | undefined {
    const a = this.assets.get(assetId);
    if (a && a.organization_id === organizationId) return a;
    return undefined;
  }

  public getAllowlist(
    organizationId: number,
    assetId: number,
  ): OTAllowlistEntry | undefined {
    const entry = this.allowlists.get(assetId);
    if (entry && entry.organization_id === organizationId) return entry;
    return undefined;
  }

  public getAllowlists(organizationId: number): OTAllowlistEntry[] {
    return Array.from(this.allowlists.values()).filter(
      (al) => al.organization_id === organizationId,
    );
  }

  public updateAllowlist(
    organizationId: number,
    entry: OTAllowlistEntry,
  ): void {
    if (entry.organization_id !== organizationId) {
      throw new Error(
        `Tenant mismatch: Cannot update allowlist across organizations.`,
      );
    }
    this.allowlists.set(entry.asset_id, entry);
  }

  public getOTHealth(
    organizationId: number,
    assetId: number,
  ): OTCommunicationHealth | undefined {
    const h = this.healthMap.get(assetId);
    if (h && h.organization_id === organizationId) return h;
    return undefined;
  }

  /**
   * Safe read-only polling execution for an OT asset
   */
  public async pollAsset(
    organizationId: number,
    assetId: number,
    options?: {
      forceUnreachable?: boolean;
      forcePacketError?: boolean;
      simulatedLatencyMs?: number;
      simulatedBadQuality?: boolean;
    },
  ): Promise<{
    health: OTCommunicationHealth;
    points: OTPointValue[];
    events: InfrastructureEvent[];
    telemetry: InfrastructureTelemetry[];
  }> {
    const asset = this.getOTAsset(organizationId, assetId);
    if (!asset) {
      throw new Error(
        `OT Asset #${assetId} not found for org #${organizationId}`,
      );
    }

    const allowlist = this.getAllowlist(organizationId, assetId);
    if (!allowlist || !allowlist.is_enabled) {
      throw new Error(
        `OT Asset #${assetId} is not allowlisted for monitoring. Polling blocked.`,
      );
    }

    const collector = new OTCollector(asset, allowlist);
    const result = await collector.pollAsset(options);
    this.healthMap.set(assetId, result.health);
    this.dispatchEvents(result.events);
    return result;
  }

  /**
   * SAFETY GUARD INTERFACE: Explicit write request attempt handler
   * Always rejects any write/command operations!
   */
  public attemptWriteOperation(
    operation: string,
    target: string,
    details?: string,
  ): never {
    OTSafetyGuard.assertReadOnly(operation, target, details);
    throw new Error(
      "Unreachable: Safety guard should have blocked write operation.",
    );
  }

  public getDashboardOverview(organizationId: number): {
    totalOTAssets: number;
    healthyAssets: number;
    degradedAssets: number;
    downAssets: number;
    totalZones: number;
    allowlistedCount: number;
    readOnlyEnforced: boolean;
  } {
    const otAssets = this.getOTAssets(organizationId);
    let healthy = 0;
    let degraded = 0;
    let down = 0;

    for (const a of otAssets) {
      const h = this.healthMap.get(a.asset_id);
      if (!h || h.status === "HEALTHY") {
        healthy++;
      } else if (h.status === "DEGRADED") {
        degraded++;
      } else if (h.status === "DOWN") {
        down++;
      }
    }

    const zones = this.getZones(organizationId);
    const allowlists = this.getAllowlists(organizationId).filter(
      (al) => al.is_enabled,
    );

    return {
      totalOTAssets: otAssets.length,
      healthyAssets: healthy,
      degradedAssets: degraded,
      downAssets: down,
      totalZones: zones.length,
      allowlistedCount: allowlists.length,
      readOnlyEnforced: true, // STRICT READ ONLY
    };
  }

  private seedDefaultDemoPlant(): void {
    const orgId = 1;

    // Plant 1
    const plantId = "PLANT-01";
    this.plants.set(plantId, {
      plant_id: plantId,
      plant_name: "Austin Advanced Manufacturing Facility (Plant A)",
      organization_id: orgId,
      areas: [
        {
          area_id: "AREA-A",
          area_name: "Assembly & Robotics Area A",
          cells: [
            {
              cell_id: "CELL-01",
              cell_name: "High-Speed Packaging Cell",
              zones: [
                {
                  zone_id: "ZONE-1",
                  zone_name: "Primary Automation Zone 1",
                  asset_ids: [301, 302, 303, 304, 305],
                },
              ],
            },
          ],
        },
      ],
    });

    this.zones.set("ZONE-1", {
      zone_id: "ZONE-1",
      zone_name: "Primary Automation Zone 1",
      cell_id: "CELL-01",
      area_id: "AREA-A",
      plant_id: plantId,
      asset_ids: [301, 302, 303, 304, 305],
      criticality: "CRITICAL",
    });

    // 1 Industrial Switch (Industrial-SW-01)
    const indSwitch: OTAssetMetadata = {
      asset_id: 301,
      organization_id: orgId,
      plc_identifier: "Industrial-SW-01",
      vendor: "Cisco Industrial Ethernet",
      model: "IE-4000-8GS4G-E",
      management_ip: "192.168.10.1",
      industrial_network: "192.168.10.0/24",
      zone_id: "ZONE-1",
      cell_id: "CELL-01",
      area_id: "AREA-A",
      plant_id: plantId,
      protocol: "MODBUS_TCP",
      controller_role: "GATEWAY",
      criticality: "CRITICAL",
    };

    // PLC-01 (Primary Automation PLC - Modbus TCP)
    const plc1: OTAssetMetadata = {
      asset_id: 302,
      organization_id: orgId,
      plc_identifier: "PLC-01",
      vendor: "Schneider Electric",
      model: "Modicon M580",
      management_ip: "192.168.10.10",
      industrial_network: "192.168.10.0/24",
      rack: "Rack-A01",
      zone_id: "ZONE-1",
      cell_id: "CELL-01",
      area_id: "AREA-A",
      plant_id: plantId,
      protocol: "MODBUS_TCP",
      controller_role: "PRIMARY_PLC",
      criticality: "CRITICAL",
      switch_asset_id: 301,
    };

    // HMI-01 (Touch Operator Panel - OPC-UA)
    const hmi1: OTAssetMetadata = {
      asset_id: 303,
      organization_id: orgId,
      plc_identifier: "HMI-01",
      vendor: "Siemens",
      model: "SIMATIC Comfort Panel TP1500",
      management_ip: "192.168.10.20",
      zone_id: "ZONE-1",
      cell_id: "CELL-01",
      area_id: "AREA-A",
      plant_id: plantId,
      protocol: "OPC_UA",
      controller_role: "HMI",
      criticality: "HIGH",
      switch_asset_id: 301,
    };

    // SCADA-01 (SCADA Supervisory Gateway - DNP3)
    const scada1: OTAssetMetadata = {
      asset_id: 304,
      organization_id: orgId,
      plc_identifier: "SCADA-01",
      vendor: "GE Digital",
      model: "iFIX SCADA Server",
      management_ip: "192.168.10.30",
      zone_id: "ZONE-1",
      cell_id: "CELL-01",
      area_id: "AREA-A",
      plant_id: plantId,
      protocol: "DNP3",
      controller_role: "SCADA_SERVER",
      criticality: "CRITICAL",
      switch_asset_id: 301,
    };

    // PLC-02 (Safety Controller - Modbus TCP)
    const plc2: OTAssetMetadata = {
      asset_id: 305,
      organization_id: orgId,
      plc_identifier: "PLC-02-Safety",
      vendor: "Rockwell GuardLogix",
      model: "1756-L83ES",
      management_ip: "192.168.10.12",
      zone_id: "ZONE-1",
      cell_id: "CELL-01",
      area_id: "AREA-A",
      plant_id: plantId,
      protocol: "MODBUS_TCP",
      controller_role: "SAFETY_CONTROLLER",
      criticality: "CRITICAL",
      switch_asset_id: 301,
    };

    this.assets.set(301, indSwitch);
    this.assets.set(302, plc1);
    this.assets.set(303, hmi1);
    this.assets.set(304, scada1);
    this.assets.set(305, plc2);

    // Explicit allowlists
    this.allowlists.set(301, {
      id: "al-301",
      asset_id: 301,
      organization_id: orgId,
      protocol: "MODBUS_TCP",
      endpoint_ip: "192.168.10.1",
      port: 502,
      allowed_read_points: ["HR:100", "HR:101", "COIL:1"],
      poll_interval_sec: 10,
      timeout_ms: 1500,
      max_requests_per_batch: 5,
      is_enabled: true,
    });

    this.allowlists.set(302, {
      id: "al-302",
      asset_id: 302,
      organization_id: orgId,
      protocol: "MODBUS_TCP",
      endpoint_ip: "192.168.10.10",
      port: 502,
      allowed_read_points: ["HR:100-110", "COIL:1-16", "DI:1-8"],
      poll_interval_sec: 5,
      timeout_ms: 1000,
      max_requests_per_batch: 10,
      is_enabled: true,
    });

    this.allowlists.set(303, {
      id: "al-303",
      asset_id: 303,
      organization_id: orgId,
      protocol: "OPC_UA",
      endpoint_ip: "192.168.10.20",
      port: 4840,
      allowed_read_points: [
        "ns=2;s=TurbineSpeed",
        "ns=2;s=ReactorPressure",
        "ns=2;s=LineStatus",
      ],
      poll_interval_sec: 5,
      timeout_ms: 1500,
      max_requests_per_batch: 5,
      is_enabled: true,
    });

    this.allowlists.set(304, {
      id: "al-304",
      asset_id: 304,
      organization_id: orgId,
      protocol: "DNP3",
      endpoint_ip: "192.168.10.30",
      port: 20000,
      allowed_read_points: ["DNP3:G30V1I0", "DNP3:G30V1I1", "DNP3:G1V2I0"],
      poll_interval_sec: 10,
      timeout_ms: 2000,
      max_requests_per_batch: 5,
      is_enabled: true,
    });

    this.allowlists.set(305, {
      id: "al-305",
      asset_id: 305,
      organization_id: orgId,
      protocol: "MODBUS_TCP",
      endpoint_ip: "192.168.10.12",
      port: 502,
      allowed_read_points: ["HR:200-205", "COIL:1-4"],
      poll_interval_sec: 5,
      timeout_ms: 1000,
      max_requests_per_batch: 5,
      is_enabled: true,
    });

    // Default healthy status
    for (const a of [indSwitch, plc1, hmi1, scada1, plc2]) {
      this.healthMap.set(a.asset_id, {
        asset_id: a.asset_id,
        organization_id: orgId,
        asset_name: a.plc_identifier,
        reachable: true,
        latency_ms: 12.0,
        protocol: a.protocol,
        packet_error_count: 0,
        connection_drops_count: 0,
        last_successful_poll: new Date(),
        status: "HEALTHY",
        read_only_verified: true,
        active_points_count: 3,
        bad_quality_points_count: 0,
        zone_id: a.zone_id,
        plant_id: a.plant_id,
      });
    }
  }
}
