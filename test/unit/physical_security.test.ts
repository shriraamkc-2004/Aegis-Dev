/**
 * Phase 6 Test Suite: Physical Security, CCTV & NVR/DVR Monitoring
 */

import { CCTVCollector } from "../../src/physical_security/cctv_collector.js";
import { NVRCollector } from "../../src/physical_security/nvr_collector.js";
import { AccessControlCollector } from "../../src/physical_security/access_control_collector.js";
import { PhysicalSecurityService } from "../../src/physical_security/service.js";
import {
  CameraMetadata,
  NVRMetadata,
  AccessControllerMetadata,
} from "../../src/physical_security/types.js";

describe("Phase 6: Physical Security & CCTV/NVR Monitoring", () => {
  const mockCamera: CameraMetadata = {
    asset_id: 201,
    organization_id: 1,
    camera_name: "Camera-001",
    camera_type: "BULLET",
    manufacturer: "Axis Communications",
    model: "P3245-V",
    management_ip: "10.20.10.101",
    rtsp_endpoint_ref: "rtsp://cam-001.corp:554/live/ch0",
    onvif_endpoint_ref: "http://10.20.10.101/onvif/device_service",
    credential_ref: "vault-sec-01",
    location: "Building 1, Zone 1",
    nvr_asset_id: 110,
    channel_number: 1,
    switch_asset_id: 101,
    enabled: true,
  };

  const mockNVR: NVRMetadata = {
    asset_id: 110,
    organization_id: 1,
    nvr_identity: "NVR-01",
    management_ip: "10.20.10.15",
    vendor: "Hikvision",
    model: "DS-9664NI-I8",
    firmware: "V4.61.025",
    channel_capacity: 64,
    configured_channels: 35,
    active_channels: 35,
    storage_capacity_gb: 16000,
    storage_used_gb: 11200,
    storage_health: "NORMAL",
    recording_service_status: "RUNNING",
    camera_asset_ids: [201],
  };

  const mockController: AccessControllerMetadata = {
    asset_id: 120,
    organization_id: 1,
    controller_name: "AC-MainEntrance",
    management_ip: "10.20.10.20",
    vendor: "HID Global",
    model: "Aero X1100",
    doors_count: 4,
    readers_count: 8,
    status: "ONLINE",
    tamper_status: "NORMAL",
    battery_status: "NORMAL",
  };

  describe("CCTV Camera Collector & Multi-Stage Health", () => {
    it("should evaluate healthy camera when network, ONVIF, and RTSP stream succeed", async () => {
      const collector = new CCTVCollector(mockCamera);
      const { summary, events, telemetry } = await collector.evaluateHealth();

      expect(summary.reachable).toBe(true);
      expect(summary.onvif_state).toBe("RESPONDING");
      expect(summary.stream_state).toBe("STREAM_AVAILABLE");
      expect(summary.health_state).toBe("ONLINE");
      expect(summary.stream_metrics?.fps).toBe(30);
      expect(summary.stream_metrics?.codec).toBe("H.265");

      // Verify telemetry normalization
      expect(telemetry.length).toBeGreaterThanOrEqual(2);
      expect(
        telemetry.find((t) => t.metric_type === "REACHABILITY")?.status,
      ).toBe("OK");
      expect(
        telemetry.find((t) => t.metric_type === "CCTV_STREAM")?.status,
      ).toBe("OK");
    });

    it("should distinguish network unreachable from stream failure", async () => {
      const collector = new CCTVCollector(mockCamera);

      // 1. Network Unreachable
      const netDown = await collector.evaluateHealth({
        forceNetworkUnreachable: true,
      });
      expect(netDown.summary.reachable).toBe(false);
      expect(netDown.summary.health_state).toBe("OFFLINE");
      expect(
        netDown.events.some((e) => e.event_type === "CAMERA_UNREACHABLE"),
      ).toBe(true);

      // 2. Network reachable but RTSP stream handshake timeout
      const streamDown = await collector.evaluateHealth({
        forceNetworkUnreachable: false,
        forceStreamStatus: "STREAM_TIMEOUT",
      });
      expect(streamDown.summary.reachable).toBe(true);
      expect(streamDown.summary.health_state).toBe("STREAM_FAILURE");
      expect(
        streamDown.events.some((e) => e.event_type === "CAMERA_STREAM_FAILED"),
      ).toBe(true);
      expect(
        streamDown.events.some((e) => e.event_type === "CAMERA_UNREACHABLE"),
      ).toBe(false);
    });

    it("should detect degraded stream when FPS drops or packet loss occurs", async () => {
      const collector = new CCTVCollector(mockCamera);
      const res = await collector.evaluateHealth({ forceLowFPS: true });

      expect(res.summary.health_state).toBe("DEGRADED");
      expect(res.summary.stream_state).toBe("STREAM_DEGRADED");
      expect(
        res.events.some((e) => e.event_type === "CAMERA_STREAM_DEGRADED"),
      ).toBe(true);
    });

    it("should emit CAMERA_RECOVERED when camera returns to online from offline", async () => {
      const collector = new CCTVCollector(mockCamera);
      await collector.evaluateHealth({ forceNetworkUnreachable: true });
      const recovery = await collector.evaluateHealth({
        forceNetworkUnreachable: false,
      });

      expect(recovery.summary.health_state).toBe("ONLINE");
      expect(
        recovery.events.some((e) => e.event_type === "CAMERA_RECOVERED"),
      ).toBe(true);
      expect(recovery.summary.recovery_count).toBe(1);
    });
  });

  describe("NVR / DVR Storage & Channel Monitoring", () => {
    it("should report NORMAL storage when utilization is under 85%", async () => {
      const collector = new NVRCollector(mockNVR);
      const res = await collector.evaluateHealth();

      expect(res.summary.reachable).toBe(true);
      expect(res.summary.storage_health).toBe("NORMAL");
      expect(res.summary.storage_utilization_pct).toBe(70);
      expect(res.events.length).toBe(0);
    });

    it("should trigger NVR_STORAGE_WARNING when utilization reaches 85%", async () => {
      const collector = new NVRCollector(mockNVR);
      const res = await collector.evaluateHealth({
        simulatedStorageUsedGb: 14000,
      }); // 14000/16000 = 87.5% -> 88%

      expect(res.summary.storage_health).toBe("WARNING");
      expect(
        res.events.some((e) => e.event_type === "NVR_STORAGE_WARNING"),
      ).toBe(true);
      expect(
        res.events.find((e) => e.event_type === "NVR_STORAGE_WARNING")
          ?.severity,
      ).toBe("HIGH");
    });

    it("should trigger NVR_STORAGE_CRITICAL when utilization exceeds 95%", async () => {
      const collector = new NVRCollector(mockNVR);
      const res = await collector.evaluateHealth({
        simulatedStorageUsedGb: 15600,
      }); // 15600/16000 = 97.5% -> 98%

      expect(res.summary.storage_health).toBe("CRITICAL");
      expect(
        res.events.some((e) => e.event_type === "NVR_STORAGE_CRITICAL"),
      ).toBe(true);
      expect(
        res.events.find((e) => e.event_type === "NVR_STORAGE_CRITICAL")
          ?.severity,
      ).toBe("CRITICAL");
    });

    it("should detect stopped recording service and offline channels", async () => {
      const collector = new NVRCollector(mockNVR);
      const res = await collector.evaluateHealth({
        simulatedRecordingStatus: "STOPPED",
        simulatedOfflineChannels: 5,
      });

      expect(res.summary.recording_service_status).toBe("STOPPED");
      expect(res.summary.offline_channels_count).toBe(5);
      expect(
        res.events.some((e) => e.event_type === "NVR_RECORDING_SERVICE_DOWN"),
      ).toBe(true);
      expect(res.events.some((e) => e.event_type === "NVR_CHANNEL_DOWN")).toBe(
        true,
      );
    });
  });

  describe("Access Control Visibility", () => {
    it("should monitor controller health and detect tamper alarms", async () => {
      const collector = new AccessControlCollector(mockController);

      const healthy = await collector.evaluateHealth();
      expect(healthy.status).toBe("ONLINE");
      expect(healthy.events.length).toBe(0);

      const tamper = await collector.evaluateHealth({ tamperDetected: true });
      expect(tamper.status).toBe("DEGRADED");
      expect(tamper.events.some((e) => e.event_type === "TAMPER_EVENT")).toBe(
        true,
      );
      expect(
        tamper.events.find((e) => e.event_type === "TAMPER_EVENT")?.severity,
      ).toBe("CRITICAL");
    });

    it("should normalize external badge access events into Aegis event bus", () => {
      const collector = new AccessControlCollector(mockController);
      const event = collector.normalizeAccessEvent({
        id: "evt-badge-99",
        organization_id: 1,
        asset_id: 120,
        door_id: "DOOR-01",
        door_name: "Server Room Entrance",
        event_type: "ACCESS_DENIED",
        badge_id_hash: "sha256:abc12345",
        granted: false,
        timestamp: new Date(),
        reason: "Unauthorized access tier",
      });

      expect(event.event_type).toBe("ACCESS_DENIED");
      expect(event.source).toBe("ACCESS_CONTROL_EVENT_INGESTION");
      expect(event.severity).toBe("LOW");
    });
  });

  describe("PhysicalSecurityService Tenant Isolation & Credential Security", () => {
    it("should isolate physical security inventory across tenants", () => {
      const service = PhysicalSecurityService.getInstance();
      const org1Cameras = service.getCameras(1);
      const org2Cameras = service.getCameras(2);

      expect(org1Cameras.length).toBeGreaterThanOrEqual(35);
      expect(org2Cameras.length).toBe(0); // Org 2 has no access to Org 1's cameras
    });

    it("should never leak credential secrets in public camera getters", () => {
      const service = PhysicalSecurityService.getInstance();
      const cam = service.getCamera(1, 201);

      expect(cam).toBeDefined();
      // Verify no plaintext passwords or tokens exist
      expect((cam as any).password).toBeUndefined();
      expect((cam as any).rtsp_password).toBeUndefined();
      expect((cam as any).onvif_password).toBeUndefined();
    });
  });
});
