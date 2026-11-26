/**
 * Aegis Physical Security Domain Service
 * Phase 6: Unified management of CCTV Cameras, NVR/DVR storage, and Access Control visibility
 */

import {
  InfrastructureEvent,
  InfrastructureTelemetry,
} from "../infrastructure/monitoring/types.js";
import { AccessControlCollector } from "./access_control_collector.js";
import { CCTVCollector } from "./cctv_collector.js";
import { NVRCollector } from "./nvr_collector.js";
import {
  AccessControllerMetadata,
  CameraHealthSummary,
  CameraMetadata,
  NVRHealthSummary,
  NVRMetadata,
} from "./types.js";

export class PhysicalSecurityService {
  private static instance: PhysicalSecurityService | null = null;

  // In-memory tenant-isolated repositories
  private cameras: Map<number, CameraMetadata> = new Map();
  private cameraHealthMap: Map<number, CameraHealthSummary> = new Map();
  private nvrs: Map<number, NVRMetadata> = new Map();
  private nvrHealthMap: Map<number, NVRHealthSummary> = new Map();
  private controllers: Map<number, AccessControllerMetadata> = new Map();

  // Listeners for published events
  private eventListeners: ((event: InfrastructureEvent) => void)[] = [];

  private constructor() {
    this.seedDefaultDemoInventory();
  }

  public static getInstance(): PhysicalSecurityService {
    if (!PhysicalSecurityService.instance) {
      PhysicalSecurityService.instance = new PhysicalSecurityService();
    }
    return PhysicalSecurityService.instance;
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
          console.error(
            `[PhysicalSecurityService] Error in event listener:`,
            err,
          );
        }
      }
    }
  }

  public registerCamera(camera: CameraMetadata): void {
    this.cameras.set(camera.asset_id, camera);
  }

  public registerNVR(nvr: NVRMetadata): void {
    this.nvrs.set(nvr.asset_id, nvr);
  }

  public registerController(ctrl: AccessControllerMetadata): void {
    this.controllers.set(ctrl.asset_id, ctrl);
  }

  public getCameras(organizationId: number): CameraMetadata[] {
    return Array.from(this.cameras.values()).filter(
      (c) => c.organization_id === organizationId,
    );
  }

  public getCamera(
    organizationId: number,
    assetId: number,
  ): CameraMetadata | undefined {
    const cam = this.cameras.get(assetId);
    if (cam && cam.organization_id === organizationId) return cam;
    return undefined;
  }

  public getCameraHealth(
    organizationId: number,
    assetId: number,
  ): CameraHealthSummary | undefined {
    const summary = this.cameraHealthMap.get(assetId);
    if (summary && summary.organization_id === organizationId) return summary;
    return undefined;
  }

  public getNVRs(organizationId: number): NVRMetadata[] {
    return Array.from(this.nvrs.values()).filter(
      (n) => n.organization_id === organizationId,
    );
  }

  public getNVR(
    organizationId: number,
    assetId: number,
  ): NVRMetadata | undefined {
    const n = this.nvrs.get(assetId);
    if (n && n.organization_id === organizationId) return n;
    return undefined;
  }

  public getNVRHealth(
    organizationId: number,
    assetId: number,
  ): NVRHealthSummary | undefined {
    const h = this.nvrHealthMap.get(assetId);
    if (h && h.organization_id === organizationId) return h;
    return undefined;
  }

  public getAccessControllers(
    organizationId: number,
  ): AccessControllerMetadata[] {
    return Array.from(this.controllers.values()).filter(
      (c) => c.organization_id === organizationId,
    );
  }

  public async evaluateCameraHealth(
    organizationId: number,
    assetId: number,
    options?: {
      forceNetworkUnreachable?: boolean;
      forceStreamStatus?: any;
      forceLowFPS?: boolean;
    },
  ): Promise<{
    summary: CameraHealthSummary;
    events: InfrastructureEvent[];
    telemetry: InfrastructureTelemetry[];
  }> {
    const camera = this.getCamera(organizationId, assetId);
    if (!camera) {
      throw new Error(
        `Camera with asset ID #${assetId} not found for org #${organizationId}`,
      );
    }

    const collector = new CCTVCollector(camera);
    const result = await collector.evaluateHealth(options);
    this.cameraHealthMap.set(assetId, result.summary);
    this.dispatchEvents(result.events);
    return result;
  }

  public async evaluateNVRHealth(
    organizationId: number,
    assetId: number,
    options?: {
      forceUnreachable?: boolean;
      simulatedStorageUsedGb?: number;
      simulatedRecordingStatus?: "RUNNING" | "DEGRADED" | "STOPPED";
      simulatedOfflineChannels?: number;
    },
  ): Promise<{
    summary: NVRHealthSummary;
    events: InfrastructureEvent[];
    telemetry: InfrastructureTelemetry[];
  }> {
    const nvr = this.getNVR(organizationId, assetId);
    if (!nvr) {
      throw new Error(
        `NVR with asset ID #${assetId} not found for org #${organizationId}`,
      );
    }

    const collector = new NVRCollector(nvr);
    const result = await collector.evaluateHealth(options);
    this.nvrHealthMap.set(assetId, result.summary);
    this.dispatchEvents(result.events);
    return result;
  }

  public getDashboardOverview(organizationId: number): {
    totalCameras: number;
    onlineCameras: number;
    degradedCameras: number;
    offlineCameras: number;
    streamFailures: number;
    totalNVRs: number;
    nvrStorageWarnings: number;
    nvrStorageCritical: number;
    accessControllersCount: number;
    accessControllersOnline: number;
  } {
    const cams = this.getCameras(organizationId);
    let online = 0;
    let degraded = 0;
    let offline = 0;
    let streamFailures = 0;

    for (const c of cams) {
      const h = this.cameraHealthMap.get(c.asset_id);
      if (!h || h.health_state === "ONLINE") {
        online++;
      } else if (h.health_state === "DEGRADED") {
        degraded++;
      } else if (h.health_state === "OFFLINE") {
        offline++;
      } else if (h.health_state === "STREAM_FAILURE") {
        streamFailures++;
      }
    }

    const nvrs = this.getNVRs(organizationId);
    let nvrWarn = 0;
    let nvrCrit = 0;
    for (const n of nvrs) {
      const h = this.nvrHealthMap.get(n.asset_id);
      if (h) {
        if (h.storage_health === "WARNING") nvrWarn++;
        if (h.storage_health === "CRITICAL") nvrCrit++;
      }
    }

    const ctrls = this.getAccessControllers(organizationId);
    const ctrlsOnline = ctrls.filter((c) => c.status === "ONLINE").length;

    return {
      totalCameras: cams.length,
      onlineCameras: online,
      degradedCameras: degraded,
      offlineCameras: offline,
      streamFailures,
      totalNVRs: nvrs.length,
      nvrStorageWarnings: nvrWarn,
      nvrStorageCritical: nvrCrit,
      accessControllersCount: ctrls.length,
      accessControllersOnline: ctrlsOnline,
    };
  }

  private seedDefaultDemoInventory(): void {
    // Org #1 demo physical security assets
    const orgId = 1;

    // 1 NVR
    const demoNvr: NVRMetadata = {
      asset_id: 110,
      organization_id: orgId,
      nvr_identity: "NVR-01",
      management_ip: "10.20.10.15",
      vendor: "Hikvision",
      model: "DS-9664NI-I8",
      firmware: "V4.61.025",
      channel_capacity: 64,
      configured_channels: 35,
      active_channels: 35,
      storage_capacity_gb: 16000,
      storage_used_gb: 11200, // 70% used initially
      storage_health: "NORMAL",
      recording_service_status: "RUNNING",
      camera_asset_ids: [],
    };

    // 35 CCTV Cameras connected to Access Switch #101 (Access-SW-07) and reporting to NVR-01
    const cameraIds: number[] = [];
    for (let i = 1; i <= 35; i++) {
      const camId = 200 + i;
      cameraIds.push(camId);
      const camName = `Camera-${String(i).padStart(3, "0")}`;
      const camType = i % 5 === 0 ? "PTZ" : i % 3 === 0 ? "DOME" : "BULLET";

      const cam: CameraMetadata = {
        asset_id: camId,
        organization_id: orgId,
        camera_name: camName,
        camera_type: camType as any,
        manufacturer: "Axis Communications",
        model: "P3245-V",
        management_ip: `10.20.10.${100 + i}`,
        rtsp_endpoint_ref: `rtsp://cam-${String(i).padStart(3, "0")}.corp:554/live/ch0`,
        onvif_endpoint_ref: `http://10.20.10.${100 + i}/onvif/device_service`,
        location: `Building 1, Zone ${(i % 4) + 1}`,
        mount_location: `Ceiling Mount #${i}`,
        field_of_view_description: `Hallway corridor / perimeter sector ${i}`,
        nvr_asset_id: 110,
        channel_number: i,
        switch_asset_id: 101, // Access-SW-07
        enabled: true,
      };

      this.cameras.set(camId, cam);
      this.cameraHealthMap.set(camId, {
        asset_id: camId,
        organization_id: orgId,
        camera_name: camName,
        reachable: true,
        onvif_state: "RESPONDING",
        stream_state: "STREAM_AVAILABLE",
        health_state: "ONLINE",
        latency_ms: 3.5,
        stream_metrics: {
          codec: "H.265",
          resolution: "1920x1080",
          fps: 30,
          bitrate_kbps: 4096,
          packet_loss_pct: 0,
          jitter_ms: 1.0,
        },
        last_seen: new Date(),
        last_successful_check: new Date(),
        failure_count: 0,
        recovery_count: 0,
        switch_asset_id: 101,
        nvr_asset_id: 110,
      });
    }

    demoNvr.camera_asset_ids = cameraIds;
    this.nvrs.set(110, demoNvr);
    this.nvrHealthMap.set(110, {
      asset_id: 110,
      organization_id: orgId,
      nvr_identity: "NVR-01",
      reachable: true,
      storage_utilization_pct: 70,
      storage_health: "NORMAL",
      active_channels: 35,
      offline_channels_count: 0,
      recording_service_status: "RUNNING",
      last_checked_at: new Date(),
    });

    // 2 Access Controllers
    const ctrl1: AccessControllerMetadata = {
      asset_id: 120,
      organization_id: orgId,
      controller_name: "AC-MainEntrance",
      management_ip: "10.20.10.20",
      vendor: "HID Global",
      model: "Aero X1100",
      doors_count: 4,
      readers_count: 8,
      status: "ONLINE",
      tamper_status: "NORMAL",
      battery_status: "NORMAL",
      switch_asset_id: 101,
    };
    const ctrl2: AccessControllerMetadata = {
      asset_id: 121,
      organization_id: orgId,
      controller_name: "AC-ServerRoom",
      management_ip: "10.20.10.21",
      vendor: "HID Global",
      model: "Aero X1100",
      doors_count: 2,
      readers_count: 4,
      status: "ONLINE",
      tamper_status: "NORMAL",
      battery_status: "NORMAL",
      switch_asset_id: 101,
    };
    this.controllers.set(120, ctrl1);
    this.controllers.set(121, ctrl2);
  }
}
