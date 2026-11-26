/**
 * Phase 6 Performance Benchmark Test Suite
 * Measures camera health checks/sec, RTSP verification latency, NVR health latency,
 * OT poll latency, and incident correlation latency.
 */

import { CCTVCollector } from "../../src/physical_security/cctv_collector.js";
import { NVRCollector } from "../../src/physical_security/nvr_collector.js";
import { OTCollector } from "../../src/ot_scada/ot_collector.js";
import { PhysicalOTCorrelator } from "../../src/industrial/correlator.js";
import {
  CameraMetadata,
  NVRMetadata,
} from "../../src/physical_security/types.js";
import { OTAllowlistEntry, OTAssetMetadata } from "../../src/ot_scada/types.js";

describe("Phase 6: Physical Security & OT Performance Benchmarks", () => {
  const cameraMock: CameraMetadata = {
    asset_id: 201,
    organization_id: 1,
    camera_name: "Perf-Camera",
    camera_type: "BULLET",
    manufacturer: "Axis",
    model: "P3245",
    management_ip: "10.20.10.101",
    rtsp_endpoint_ref: "rtsp://cam.local:554/live",
    onvif_endpoint_ref: "http://cam.local/onvif",
    enabled: true,
  };

  const nvrMock: NVRMetadata = {
    asset_id: 110,
    organization_id: 1,
    nvr_identity: "NVR-Perf",
    management_ip: "10.20.10.15",
    vendor: "Hikvision",
    model: "DS-9664",
    channel_capacity: 64,
    configured_channels: 35,
    active_channels: 35,
    storage_capacity_gb: 16000,
    storage_used_gb: 11200,
    storage_health: "NORMAL",
    recording_service_status: "RUNNING",
    camera_asset_ids: [201],
  };

  const otMock: OTAssetMetadata = {
    asset_id: 302,
    organization_id: 1,
    plc_identifier: "PLC-Perf",
    vendor: "Schneider",
    model: "M580",
    management_ip: "192.168.10.10",
    zone_id: "ZONE-1",
    cell_id: "CELL-01",
    area_id: "AREA-A",
    plant_id: "PLANT-01",
    protocol: "MODBUS_TCP",
    controller_role: "PRIMARY_PLC",
    criticality: "CRITICAL",
  };

  const allowlistMock: OTAllowlistEntry = {
    id: "al-perf",
    asset_id: 302,
    organization_id: 1,
    protocol: "MODBUS_TCP",
    endpoint_ip: "192.168.10.10",
    port: 502,
    allowed_read_points: ["HR:100-110"],
    poll_interval_sec: 5,
    timeout_ms: 1000,
    max_requests_per_batch: 10,
    is_enabled: true,
  };

  it("should benchmark camera health check throughput and latency", async () => {
    const collector = new CCTVCollector(cameraMock);

    // Warm-up
    await collector.evaluateHealth();

    const iterations = 500;
    const start = Date.now();
    for (let i = 0; i < iterations; i++) {
      await collector.evaluateHealth();
    }
    const elapsedMs = Date.now() - start;
    const throughput = Math.round((iterations / elapsedMs) * 1000);
    const avgLatencyMs = Number((elapsedMs / iterations).toFixed(2));

    console.log(`\n=== AEGIS PHASE 6 PERFORMANCE BENCHMARKS ===`);
    console.log(`CCTV Health Check Latency:      ${avgLatencyMs} ms`);
    console.log(
      `CCTV Health Check Throughput:   ${throughput.toLocaleString()} checks/sec`,
    );

    expect(throughput).toBeGreaterThan(100); // Must exceed 100 checks/sec
    expect(avgLatencyMs).toBeLessThan(10); // Sub-10ms evaluation
  });

  it("should benchmark NVR and OT poll evaluation latencies", async () => {
    const nvrCollector = new NVRCollector(nvrMock);
    const nvrStart = Date.now();
    for (let i = 0; i < 200; i++) {
      await nvrCollector.evaluateHealth();
    }
    const nvrElapsed = Date.now() - nvrStart;
    const nvrAvgMs = Number((nvrElapsed / 200).toFixed(2));

    const otCollector = new OTCollector(otMock, allowlistMock);
    const otStart = Date.now();
    for (let i = 0; i < 200; i++) {
      await otCollector.pollAsset();
    }
    const otElapsed = Date.now() - otStart;
    const otAvgMs = Number((otElapsed / 200).toFixed(2));

    const correlator = PhysicalOTCorrelator.getInstance();
    const corrStart = Date.now();
    await correlator.correlateSwitchToCCTVOutage(1, 101, "Access-SW-07");
    const corrElapsedMs = Date.now() - corrStart;

    const memUsageMB = Math.round(
      process.memoryUsage().heapUsed / (1024 * 1024),
    );

    console.log(`NVR Health Latency:             ${nvrAvgMs} ms`);
    console.log(`OT Poll Latency:                ${otAvgMs} ms`);
    console.log(`Switch->CCTV Incident Latency:  ${corrElapsedMs} ms`);
    console.log(`Heap Memory Used:               ${memUsageMB} MB\n`);

    expect(nvrAvgMs).toBeLessThan(5);
    expect(otAvgMs).toBeLessThan(10);
    expect(corrElapsedMs).toBeLessThan(100); // Sub-100ms cascade correlation
  });
});
