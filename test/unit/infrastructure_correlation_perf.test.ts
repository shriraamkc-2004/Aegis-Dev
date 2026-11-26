/**
 * Aegis Phase 3: Infrastructure Correlation Performance & Scale Benchmarks
 * Evaluates graph traversal, blast radius computation, and correlation engine
 * performance at 100 and 1,000 asset scale.
 */

import {
  DependencyGraphService,
  BlastRadiusService,
  InfrastructureCorrelationEngine,
  CorrelationStore,
  InfrastructureRepository,
  demoStore,
} from "../../src/infrastructure/index.js";
import type { InfrastructureEvent } from "../../src/infrastructure/monitoring/types.js";

describe("Phase 3: Scale & Performance Benchmarks (100 & 1,000 Assets)", () => {
  beforeEach(() => {
    demoStore.reset();
    CorrelationStore.getInstance().reset();
    DependencyGraphService.invalidateCache();
  });

  async function generateTreeTopology(
    orgId: number,
    totalAssets: number,
  ): Promise<{ rootId: number; leafIds: number[]; allIds: number[] }> {
    // Topology structure:
    // 1 Core Root -> 4 Distribution -> N Access -> Rest are endpoints (PCs/Servers)
    const allIds: number[] = [];
    const root = await InfrastructureRepository.createAsset({
      organization_id: orgId,
      name: `Core-Root-${orgId}`,
      asset_type: "SWITCH",
      asset_category: "NETWORK",
      criticality: "CRITICAL",
    });
    rootId = root.id;
    allIds.push(root.id);

    const distCount = 4;
    const distIds: number[] = [];
    for (let i = 0; i < distCount; i++) {
      const dist = await InfrastructureRepository.createAsset({
        organization_id: orgId,
        name: `Dist-${i}`,
        asset_type: "SWITCH",
        asset_category: "NETWORK",
        criticality: "HIGH",
      });
      distIds.push(dist.id);
      allIds.push(dist.id);
      await InfrastructureRepository.createRelationship({
        organization_id: orgId,
        source_asset_id: dist.id,
        target_asset_id: root.id,
        relationship_type: "UPLINK_TO",
      });
    }

    const accessCount = Math.min(16, Math.floor(totalAssets * 0.1));
    const accessIds: number[] = [];
    for (let i = 0; i < accessCount; i++) {
      const parentDist = distIds[i % distCount];
      const acc = await InfrastructureRepository.createAsset({
        organization_id: orgId,
        name: `Access-${i}`,
        asset_type: "SWITCH",
        asset_category: "NETWORK",
        criticality: "MEDIUM",
      });
      accessIds.push(acc.id);
      allIds.push(acc.id);
      await InfrastructureRepository.createRelationship({
        organization_id: orgId,
        source_asset_id: acc.id,
        target_asset_id: parentDist,
        relationship_type: "UPLINK_TO",
      });
    }

    const leafIds: number[] = [];
    const remaining = totalAssets - allIds.length;
    for (let i = 0; i < remaining; i++) {
      const parentAcc = accessIds[i % accessIds.length];
      const leaf = await InfrastructureRepository.createAsset({
        organization_id: orgId,
        name: `Endpoint-${i}`,
        asset_type: i % 5 === 0 ? "SERVER" : "WORKSTATION",
        asset_category: i % 5 === 0 ? "SERVER" : "ENDPOINT",
        criticality: i % 10 === 0 ? "HIGH" : "LOW",
      });
      leafIds.push(leaf.id);
      allIds.push(leaf.id);
      await InfrastructureRepository.createRelationship({
        organization_id: orgId,
        source_asset_id: leaf.id,
        target_asset_id: parentAcc,
        relationship_type: "CONNECTS_TO",
      });
    }

    DependencyGraphService.invalidateCache(orgId);
    return { rootId: root.id, leafIds, allIds };
  }

  let rootId: number;

  it("100 Assets Scale Benchmark: Traversal, Blast Radius, Correlation Latency", async () => {
    const orgId = 101;
    const { rootId, leafIds } = await generateTreeTopology(orgId, 100);

    const memBefore = process.memoryUsage().heapUsed;

    // 1. Benchmark Graph Traversal
    const t0 = performance.now();
    const { assets: downstream } =
      await DependencyGraphService.getDownstreamAssets(rootId, orgId);
    const traversalMs = performance.now() - t0;

    expect(downstream.length).toBe(99);
    expect(traversalMs).toBeLessThan(100); // Target <100ms

    // 2. Benchmark Shortest Path (Root to Leaf)
    const t1 = performance.now();
    const pathRes = await DependencyGraphService.getPath(
      rootId,
      leafIds[0],
      orgId,
    );
    const pathMs = performance.now() - t1;

    expect(pathRes.found).toBe(true);
    expect(pathRes.path.length).toBeGreaterThanOrEqual(3);
    expect(pathMs).toBeLessThan(50);

    // 3. Benchmark Blast Radius Computation
    const t2 = performance.now();
    const blast = await BlastRadiusService.calculateBlastRadius(rootId, orgId);
    const blastMs = performance.now() - t2;

    expect(blast.total_affected_assets).toBe(99);
    expect(blastMs).toBeLessThan(100); // Target <100ms

    // 4. Benchmark Correlation Engine Processing 50 concurrent failure events
    const engine = InfrastructureCorrelationEngine.getInstance();
    const events: InfrastructureEvent[] = [
      {
        id: `ev-root-${Date.now()}`,
        organization_id: orgId,
        asset_id: rootId,
        event_type: "PACKET_LOSS",
        severity: "CRITICAL",
        message: "Root core failure",
        timestamp: new Date(),
        source: "ICMP",
        metric_name: "packet_loss",
        metric_value: 100,
      },
    ];

    for (let i = 0; i < 49; i++) {
      events.push({
        id: `ev-leaf-${i}-${Date.now()}`,
        organization_id: orgId,
        asset_id: leafIds[i % leafIds.length],
        event_type: "PACKET_LOSS",
        severity: "CRITICAL",
        message: "Endpoint unreachable",
        timestamp: new Date(Date.now() + i * 10),
        source: "ICMP",
        metric_name: "packet_loss",
        metric_value: 100,
      });
    }

    const t3 = performance.now();
    for (const ev of events) {
      await engine.ingestEvent(ev);
    }
    const correlationMs = performance.now() - t3;

    const memAfter = process.memoryUsage().heapUsed;
    const memDeltaMb = (memAfter - memBefore) / (1024 * 1024);

    const incidents = CorrelationStore.getInstance().getActiveIncidents(orgId);
    expect(incidents.length).toBe(1); // Deduplicated into 1 incident
    expect(incidents[0].primary_root_cause?.asset_id).toBe(rootId);

    console.log(
      `[Benchmark 100 Assets] Traversal: ${traversalMs.toFixed(2)}ms, Blast: ${blastMs.toFixed(2)}ms, Path: ${pathMs.toFixed(2)}ms, Correlation (50 ev): ${correlationMs.toFixed(2)}ms, Memory: ${memDeltaMb.toFixed(2)}MB`,
    );
  });

  it("1,000 Assets Scale Benchmark: Traversal, Blast Radius, Correlation Latency", async () => {
    const orgId = 102;
    const { rootId, leafIds } = await generateTreeTopology(orgId, 1000);

    const memBefore = process.memoryUsage().heapUsed;

    // 1. Benchmark Graph Traversal
    const t0 = performance.now();
    const { assets: downstream } =
      await DependencyGraphService.getDownstreamAssets(rootId, orgId, {
        maxNodes: 1500,
      });
    const traversalMs = performance.now() - t0;

    expect(downstream.length).toBe(999);
    expect(traversalMs).toBeLessThan(500); // Target <500ms

    // 2. Benchmark Shortest Path
    const t1 = performance.now();
    const pathRes = await DependencyGraphService.getPath(
      rootId,
      leafIds[leafIds.length - 1],
      orgId,
    );
    const pathMs = performance.now() - t1;

    expect(pathRes.found).toBe(true);
    expect(pathRes.path.length).toBeGreaterThanOrEqual(3);
    expect(pathMs).toBeLessThan(150);

    // 3. Benchmark Blast Radius Computation
    const t2 = performance.now();
    const blast = await BlastRadiusService.calculateBlastRadius(rootId, orgId, {
      maxNodes: 1500,
    });
    const blastMs = performance.now() - t2;

    expect(blast.total_affected_assets).toBe(999);
    expect(blastMs).toBeLessThan(500); // Target <500ms

    // 4. Benchmark Correlation Engine Clustering 100 simultaneous events
    const engine = InfrastructureCorrelationEngine.getInstance();
    engine.configure({ max_graph_nodes: 1500 });
    const events: InfrastructureEvent[] = [
      {
        id: `ev-1000-root-${Date.now()}`,
        organization_id: orgId,
        asset_id: rootId,
        event_type: "PACKET_LOSS",
        severity: "CRITICAL",
        message: "Backbone core loss",
        timestamp: new Date(),
        source: "ICMP",
        metric_name: "packet_loss",
        metric_value: 100,
      },
    ];

    for (let i = 0; i < 99; i++) {
      events.push({
        id: `ev-1000-leaf-${i}-${Date.now()}`,
        organization_id: orgId,
        asset_id: leafIds[i % leafIds.length],
        event_type: "PACKET_LOSS",
        severity: "CRITICAL",
        message: "Endpoint unreachable",
        timestamp: new Date(Date.now() + i * 20),
        source: "ICMP",
        metric_name: "packet_loss",
        metric_value: 100,
      });
    }

    const t3 = performance.now();
    for (const ev of events) {
      await engine.ingestEvent(ev);
    }
    const correlationMs = performance.now() - t3;

    const memAfter = process.memoryUsage().heapUsed;
    const memDeltaMb = (memAfter - memBefore) / (1024 * 1024);

    const incidents = CorrelationStore.getInstance().getActiveIncidents(orgId);
    expect(incidents.length).toBe(1); // Deduplicated into 1 incident
    expect(incidents[0].primary_root_cause?.asset_id).toBe(rootId);

    console.log(
      `[Benchmark 1000 Assets] Traversal: ${traversalMs.toFixed(2)}ms, Blast: ${blastMs.toFixed(2)}ms, Path: ${pathMs.toFixed(2)}ms, Correlation (100 ev): ${correlationMs.toFixed(2)}ms, Memory: ${memDeltaMb.toFixed(2)}MB`,
    );
  });
});
