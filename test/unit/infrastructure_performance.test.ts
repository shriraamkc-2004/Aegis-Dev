/**
 * Aegis Enterprise Infrastructure Monitoring — Scale & Performance Benchmarks
 * Evaluates performance with simulated enterprise inventories of:
 * - 100 assets
 * - 500 assets
 * - 1,000 assets
 * Measures: Polling completion time (ms), throughput (assets/sec), peak memory,
 * event generation rate, and bounded concurrency stability.
 */

import {
  demoStore,
  demoSimulator,
  HealthEngine,
  BoundedScheduler,
  MonitoringConfigStore,
  InfrastructureEventBridge,
  type MonitoringConfiguration,
  type InfrastructureTelemetry,
} from "../../src/infrastructure/index.js";

describe("Aegis Phase 2: Infrastructure Scale & Performance Benchmarks", () => {
  beforeEach(() => {
    demoStore.reset();
    MonitoringConfigStore.getInstance().reset();
    HealthEngine.getInstance().reset();
    InfrastructureEventBridge.getInstance().reset();
  });

  const generateMockInventory = (count: number) => {
    const categories = ["SWITCH", "ROUTER", "SERVER", "FIREWALL", "DATABASE"];
    const assets = [];

    for (let i = 1; i <= count; i++) {
      const cat = categories[i % categories.length];
      assets.push({
        id: i,
        organization_id: 1,
        name: `${cat}-Node-${i.toString().padStart(4, "0")}`,
        hostname: `${cat.toLowerCase()}-${i}.internal.corp`,
        asset_type: cat,
        asset_category: cat,
        criticality:
          i % 10 === 0 ? "CRITICAL" : i % 3 === 0 ? "HIGH" : "MEDIUM",
        status: i === 37 ? "OFFLINE" : "ONLINE",
        primary_ip: `10.${Math.floor(i / 254)}.${i % 254}.10`,
        management_ip: `192.168.${Math.floor(i / 254)}.${i % 254}`,
        interfaces: [
          { id: i * 2 - 1, name: "eth0" },
          { id: i * 2, name: "eth1" },
        ],
        created_at: new Date(),
        updated_at: new Date(),
      });
    }

    return assets;
  };

  // ─── BENCHMARK 1: 100 ASSETS ──────────────────────────────────────────────
  it("Benchmark 1: 100 simulated assets polling & health evaluation", async () => {
    const assetCount = 100;
    const inventory = generateMockInventory(assetCount);
    const store = MonitoringConfigStore.getInstance();
    const healthEngine = HealthEngine.getInstance();
    const eventBridge = InfrastructureEventBridge.getInstance();

    const memBefore = process.memoryUsage().heapUsed;
    const startTime = performance.now();

    let totalTelemetry = 0;
    let totalEvents = 0;

    for (const asset of inventory) {
      const config = store.createDefaultConfig(
        asset.id,
        1,
        asset.asset_category,
      );
      const telemetry = demoSimulator.generateTelemetry(config, asset);
      totalTelemetry += telemetry.length;

      const evalResult = healthEngine.evaluateAssetHealth(
        asset,
        config,
        telemetry,
      );
      if (evalResult.events.length > 0) {
        await eventBridge.publishEvents(evalResult.events);
        totalEvents += evalResult.events.length;
      }
    }

    const durationMs = performance.now() - startTime;
    const memDeltaMb =
      (process.memoryUsage().heapUsed - memBefore) / (1024 * 1024);
    const throughput = (assetCount / (durationMs / 1000)).toFixed(1);

    console.log(`\n=== 100 ASSETS BENCHMARK RESULTS ===`);
    console.log(`Completion Time: ${durationMs.toFixed(2)} ms`);
    console.log(`Throughput:      ${throughput} assets/sec`);
    console.log(`Telemetry Count: ${totalTelemetry} metrics`);
    console.log(`Events Created:  ${totalEvents} events`);
    console.log(`Heap Delta:      ${memDeltaMb.toFixed(2)} MB\n`);

    expect(durationMs).toBeLessThan(5000); // 100 assets in < 5 seconds
    expect(totalTelemetry).toBeGreaterThanOrEqual(100);
  });

  // ─── BENCHMARK 2: 500 ASSETS ──────────────────────────────────────────────
  it("Benchmark 2: 500 simulated assets polling & bounded queue execution", async () => {
    const assetCount = 500;
    const inventory = generateMockInventory(assetCount);
    const store = MonitoringConfigStore.getInstance();
    const healthEngine = HealthEngine.getInstance();
    const eventBridge = InfrastructureEventBridge.getInstance();
    const scheduler = new BoundedScheduler(25); // 25 worker pool

    const memBefore = process.memoryUsage().heapUsed;
    const startTime = performance.now();

    let totalTelemetry = 0;
    let totalEvents = 0;
    let completedCount = 0;

    const taskPromises = inventory.map((asset) => {
      return new Promise<void>((resolve) => {
        const config = store.createDefaultConfig(
          asset.id,
          1,
          asset.asset_category,
        );
        scheduler.enqueue({
          id: `task-${asset.id}`,
          assetId: asset.id,
          orgId: 1,
          collectorType: "ICMP",
          execute: async () => {
            const telemetry = demoSimulator.generateTelemetry(config, asset);
            totalTelemetry += telemetry.length;

            const evalResult = healthEngine.evaluateAssetHealth(
              asset,
              config,
              telemetry,
            );
            if (evalResult.events.length > 0) {
              await eventBridge.publishEvents(evalResult.events);
              totalEvents += evalResult.events.length;
            }
            completedCount++;
            resolve();
          },
        });
      });
    });

    await Promise.all(taskPromises);
    await scheduler.stop();

    const durationMs = performance.now() - startTime;
    const memDeltaMb =
      (process.memoryUsage().heapUsed - memBefore) / (1024 * 1024);
    const throughput = (assetCount / (durationMs / 1000)).toFixed(1);

    console.log(`\n=== 500 ASSETS BENCHMARK RESULTS ===`);
    console.log(`Completion Time: ${durationMs.toFixed(2)} ms`);
    console.log(`Throughput:      ${throughput} assets/sec`);
    console.log(`Completed Tasks: ${completedCount} / ${assetCount}`);
    console.log(`Telemetry Count: ${totalTelemetry} metrics`);
    console.log(`Events Created:  ${totalEvents} events`);
    console.log(`Heap Delta:      ${memDeltaMb.toFixed(2)} MB\n`);

    expect(completedCount).toBe(500);
    expect(durationMs).toBeLessThan(15000); // 500 assets processed under 15s
  });

  // ─── BENCHMARK 3: 1,000 ASSETS ────────────────────────────────────────────
  it("Benchmark 3: 1,000 simulated assets full enterprise inventory scale", async () => {
    const assetCount = 1000;
    const inventory = generateMockInventory(assetCount);
    const store = MonitoringConfigStore.getInstance();
    const healthEngine = HealthEngine.getInstance();
    const eventBridge = InfrastructureEventBridge.getInstance();

    const memBefore = process.memoryUsage().heapUsed;
    const startTime = performance.now();

    let totalTelemetry = 0;
    let totalEvents = 0;

    for (let i = 0; i < inventory.length; i++) {
      const asset = inventory[i];
      const config = store.createDefaultConfig(
        asset.id,
        1,
        asset.asset_category,
      );
      const telemetry = demoSimulator.generateTelemetry(config, asset);
      totalTelemetry += telemetry.length;

      const evalResult = healthEngine.evaluateAssetHealth(
        asset,
        config,
        telemetry,
      );
      if (evalResult.events.length > 0) {
        await eventBridge.publishEvents(evalResult.events);
        totalEvents += evalResult.events.length;
      }
    }

    const durationMs = performance.now() - startTime;
    const memDeltaMb =
      (process.memoryUsage().heapUsed - memBefore) / (1024 * 1024);
    const throughput = (assetCount / (durationMs / 1000)).toFixed(1);

    console.log(`\n=== 1,000 ASSETS ENTERPRISE BENCHMARK RESULTS ===`);
    console.log(`Completion Time: ${durationMs.toFixed(2)} ms`);
    console.log(`Throughput:      ${throughput} assets/sec`);
    console.log(`Telemetry Count: ${totalTelemetry} normalized metrics`);
    console.log(`Events Created:  ${totalEvents} infrastructure events`);
    console.log(`Heap Delta:      ${memDeltaMb.toFixed(2)} MB\n`);

    expect(durationMs).toBeLessThan(25000); // 1,000 assets under 25s
    expect(totalTelemetry).toBeGreaterThanOrEqual(1000);
  });
});
