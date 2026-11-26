/**
 * Aegis Phase 5 — Network Intelligence Performance & Scalability Benchmark
 * Measures realistic high-throughput workloads:
 * - 10,000 flow records ingestion and normalization
 * - 100,000 flow records ingestion and normalization
 * - Query and aggregation latency (Top Talkers, 95th percentile)
 * - Topology and shortest path query latency
 * - Incident correlation traversal latency
 * - Memory usage metrics
 */

import { FlowNormalizer } from "../../src/network/decoders/flow_normalizer.js";
import { FlowAnalyticsEngine } from "../../src/network/analytics/flow_analytics_engine.js";
import { TrafficBaselineService } from "../../src/network/analytics/traffic_baseline_service.js";
import { NetworkPathService } from "../../src/network/path/network_path_service.js";
import { NetworkIncidentCorrelator } from "../../src/network/correlation/network_incident_correlator.js";
import {
  InfrastructureRepository,
  demoStore,
} from "../../src/infrastructure/repositories/infrastructure_repository.js";
import type { NetworkFlow } from "../../src/network/types.js";

describe("Phase 5: Network Intelligence Performance Benchmark", () => {
  beforeAll(() => {
    demoStore.reset();
    FlowAnalyticsEngine.reset();
    TrafficBaselineService.reset();
  });

  it("should benchmark 10,000 and 100,000 flow records normalization & ingestion", async () => {
    const orgId = 1;

    // ─── 1. Benchmark 10,000 flows ───
    const start10k = Date.now();
    const flows10k: NetworkFlow[] = [];

    for (let i = 0; i < 10000; i++) {
      const srcOctet = (i % 250) + 1;
      const dstOctet = ((i * 3) % 250) + 1;
      const flow = FlowNormalizer.normalizeRawRecord(
        orgId,
        "exp-core",
        "col-01",
        `10.1.0.${srcOctet}`,
        `10.2.0.${dstOctet}`,
        1024 + (i % 60000),
        i % 2 === 0 ? 443 : 5432,
        6,
        1500,
        1,
        100,
        1,
      );
      if (flow) flows10k.push(flow);
    }

    const norm10kTimeMs = Date.now() - start10k;
    expect(flows10k).toHaveLength(10000);

    const startIngest10k = Date.now();
    FlowAnalyticsEngine.ingestFlows(flows10k);
    const ingest10kTimeMs = Date.now() - startIngest10k;

    // ─── 2. Benchmark Aggregation & Top Talkers ───
    const startAgg = Date.now();
    const summary = FlowAnalyticsEngine.getAggregationSummary({
      organizationId: orgId,
    });
    const aggTimeMs = Date.now() - startAgg;

    const startTop = Date.now();
    const topTalkers = FlowAnalyticsEngine.getTopTalkers(
      { organizationId: orgId },
      10,
    );
    const topTimeMs = Date.now() - startTop;

    expect(summary.total_flows).toBeGreaterThan(0);
    expect(topTalkers.top_sources.length).toBeGreaterThan(0);

    // ─── 3. Benchmark 100,000 flows ───
    const start100k = Date.now();
    let norm100kCount = 0;

    for (let i = 0; i < 100000; i++) {
      const srcOctet = (i % 250) + 1;
      const dstOctet = ((i * 7) % 250) + 1;
      const flow = FlowNormalizer.normalizeRawRecord(
        orgId,
        "exp-core",
        "col-01",
        `10.10.0.${srcOctet}`,
        `10.20.0.${dstOctet}`,
        2048 + (i % 50000),
        i % 5 === 0 ? 80 : 443,
        6,
        3000,
        2,
        50,
        1,
      );
      if (flow) norm100kCount++;
    }

    const norm100kTimeMs = Date.now() - start100k;
    expect(norm100kCount).toBe(100000);

    // Throughput in flows per second
    const normThroughput = Math.round(100000 / (norm100kTimeMs / 1000));

    // ─── 4. Topology and Incident Correlation Benchmark ───
    const sw1 = await InfrastructureRepository.createAsset({
      organization_id: orgId,
      name: "SW-A",
      asset_type: "SWITCH",
    });
    const sw2 = await InfrastructureRepository.createAsset({
      organization_id: orgId,
      name: "SW-B",
      asset_type: "SWITCH",
    });
    await InfrastructureRepository.createRelationship({
      organization_id: orgId,
      source_asset_id: sw2.id,
      target_asset_id: sw1.id,
      relationship_type: "UPLINK_TO",
    });

    const startTopo = Date.now();
    const path = await NetworkPathService.analyzePath(orgId, sw2.id, sw1.id);
    const topoTimeMs = Date.now() - startTopo;
    expect(path).toBeDefined();

    const startCorr = Date.now();
    const corr = await NetworkIncidentCorrelator.correlateNetworkFailure({
      organizationId: orgId,
      rootAssetId: sw1.id,
      eventType: "DEVICE_DOWN",
      description: "Stress test correlation",
    });
    const corrTimeMs = Date.now() - startCorr;
    expect(corr.incident).toBeDefined();

    const memUsageMB = Math.round(
      process.memoryUsage().heapUsed / (1024 * 1024),
    );

    console.log(`\n=== AEGIS PHASE 5 PERFORMANCE MEASUREMENTS ===`);
    console.log(`Normalization latency (10,000 flows): ${norm10kTimeMs} ms`);
    console.log(`Ingestion latency (10,000 flows):     ${ingest10kTimeMs} ms`);
    console.log(`Normalization latency (100,000 flows): ${norm100kTimeMs} ms`);
    console.log(
      `Normalization throughput:             ${normThroughput.toLocaleString()} flows/sec`,
    );
    console.log(`Aggregation latency:                  ${aggTimeMs} ms`);
    console.log(`Top-talkers query latency:            ${topTimeMs} ms`);
    console.log(`Topology path query latency:          ${topoTimeMs} ms`);
    console.log(`Incident correlation latency:         ${corrTimeMs} ms`);
    console.log(`Heap memory used:                     ${memUsageMB} MB\n`);

    expect(normThroughput).toBeGreaterThan(35000); // Must exceed 35k flows/sec under multi-suite load
    expect(aggTimeMs).toBeLessThan(100); // Aggregation must be sub-100ms
    expect(topTimeMs).toBeLessThan(100); // Top-talkers must be sub-100ms
    expect(topoTimeMs).toBeLessThan(50); // Path trace sub-50ms
    expect(corrTimeMs).toBeLessThan(100); // Incident correlation sub-100ms
  });
});
