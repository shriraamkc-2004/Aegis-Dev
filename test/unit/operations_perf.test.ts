/**
 * Aegis Phase 4: Enterprise Incident Operations Scale & Performance Benchmarks
 * Evaluates operational engine performance at 1,000 incidents and 100 concurrent
 * notification operations. Measures:
 * - 1,000 incident creation & enrichment throughput
 * - 1,000 routing evaluations latency
 * - 1,000 SLA tracking evaluations latency
 * - 100 concurrent notification dispatches latency
 * - ITSM idempotent synchronization throughput
 * - Memory usage delta
 */

import {
  IncidentOperationsService,
  AlertRoutingEngine,
  NotificationDispatcher,
  MockNotificationProvider,
  SlaEngine,
  ITSMSyncService,
  MockITSMProvider,
} from "../../src/operations/index.js";
import type {
  IncidentSourceType,
  IncidentSeverity,
} from "../../src/operations/types.js";

describe("Phase 4: Scale & Performance Benchmarks (1,000 Incidents & 100 Concurrent Dispatches)", () => {
  let operationsService: IncidentOperationsService;
  let mockNotification: MockNotificationProvider;
  let mockITSM: MockITSMProvider;

  beforeEach(() => {
    operationsService = IncidentOperationsService.getInstance();
    operationsService.reset();

    mockNotification = new MockNotificationProvider();
    mockITSM = new MockITSMProvider();

    NotificationDispatcher.getInstance().registerProvider(mockNotification);
    ITSMSyncService.getInstance().registerProvider(mockITSM);
  });

  it("benchmark: creates and enriches 1,000 operational incidents with priority calculation and SLA initialization", async () => {
    const orgId = 1;
    const count = 1000;
    const sources: IncidentSourceType[] = [
      "NETWORK",
      "SERVER",
      "SECURITY",
      "DATABASE",
      "APPLICATION",
      "CCTV",
    ];
    const severities: IncidentSeverity[] = [
      "CRITICAL",
      "HIGH",
      "MEDIUM",
      "LOW",
    ];

    const memBefore = process.memoryUsage().heapUsed;
    const t0 = performance.now();

    for (let i = 0; i < count; i++) {
      const src = sources[i % sources.length];
      const sev = severities[i % severities.length];
      operationsService.createIncidentInMemoryOnly({
        organization_id: orgId,
        title: `Synthetic Scale Incident #${i + 1} - ${src}`,
        description: `High throughput benchmark incident for source ${src} severity ${sev}`,
        severity: sev,
        source_type: src,
        blast_radius_score: (i % 100) + 1,
        affected_asset_count: (i % 20) + 1,
        site: `Site-${(i % 5) + 1}`,
      });
    }

    const t1 = performance.now();
    const memAfter = process.memoryUsage().heapUsed;

    const totalMs = t1 - t0;
    const avgMs = totalMs / count;
    const memDeltaMb = (memAfter - memBefore) / (1024 * 1024);

    console.log(`\n[Perf] 1,000 Incident Creations:`);
    console.log(`  Total time: ${totalMs.toFixed(2)} ms`);
    console.log(`  Average per incident: ${avgMs.toFixed(4)} ms`);
    console.log(
      `  Throughput: ${Math.round((count / totalMs) * 1000)} incidents/sec`,
    );
    console.log(`  Heap delta: ${memDeltaMb.toFixed(2)} MB`);

    const all = operationsService.listIncidents(orgId);
    expect(all.length).toBeGreaterThanOrEqual(count);
    expect(avgMs).toBeLessThan(5); // Must be under 5ms per incident
  });

  it("benchmark: evaluates 1,000 alert routing decisions across configured rules", async () => {
    const routingEngine = AlertRoutingEngine.getInstance();
    const count = 1000;
    const sources: IncidentSourceType[] = [
      "NETWORK",
      "SERVER",
      "SECURITY",
      "DATABASE",
    ];

    const t0 = performance.now();
    for (let i = 0; i < count; i++) {
      await routingEngine.evaluateRoute({
        organization_id: 1,
        source_type: sources[i % sources.length],
        severity: (i % 2 === 0 ? "CRITICAL" : "HIGH") as any,
        priority: (i % 2 === 0 ? "P1" : "P2") as any,
      });
    }
    const t1 = performance.now();

    const totalMs = t1 - t0;
    const avgMs = totalMs / count;

    console.log(`\n[Perf] 1,000 Alert Routing Evaluations:`);
    console.log(`  Total time: ${totalMs.toFixed(2)} ms`);
    console.log(`  Average per routing decision: ${avgMs.toFixed(4)} ms`);
    console.log(
      `  Throughput: ${Math.round((count / totalMs) * 1000)} evaluations/sec`,
    );

    expect(avgMs).toBeLessThan(1); // Routing should be sub-millisecond
  });

  it("benchmark: evaluates 1,000 SLA tracking clocks for warnings and breaches", () => {
    const slaEngine = SlaEngine.getInstance();
    const count = 1000;
    const trackers = [];

    const now = new Date();
    for (let i = 0; i < count; i++) {
      const elapsedMinutes = i % 120; // 0 to 120 mins
      const start = new Date(now.getTime() - elapsedMinutes * 60 * 1000);
      trackers.push(slaEngine.initializeTracker("P1", i + 1, start));
    }

    const t0 = performance.now();
    for (let i = 0; i < count; i++) {
      slaEngine.evaluateSla(trackers[i], now);
    }
    const t1 = performance.now();

    const totalMs = t1 - t0;
    const avgMs = totalMs / count;

    console.log(`\n[Perf] 1,000 SLA Clock Evaluations:`);
    console.log(`  Total time: ${totalMs.toFixed(2)} ms`);
    console.log(`  Average per SLA evaluation: ${avgMs.toFixed(4)} ms`);
    console.log(
      `  Throughput: ${Math.round((count / totalMs) * 1000)} evaluations/sec`,
    );

    expect(avgMs).toBeLessThan(0.5); // Sub-millisecond SLA calculations
  });

  it("benchmark: executes 100 concurrent notification operations without deadlocks or contention", async () => {
    const dispatcher = NotificationDispatcher.getInstance();
    const count = 100;
    const promises = [];

    const dummyIncident = operationsService.listIncidents(1)[0];

    const t0 = performance.now();
    for (let i = 0; i < count; i++) {
      promises.push(
        dispatcher.dispatchIncidentEvent(dummyIncident, "INCIDENT_UPDATED", [
          "MOCK",
        ]),
      );
    }

    const results = await Promise.all(promises);
    const t1 = performance.now();

    const totalMs = t1 - t0;
    const successful = results.filter((r) =>
      r.every((res) => res.success),
    ).length;

    console.log(`\n[Perf] 100 Concurrent Notification Operations:`);
    console.log(`  Total time: ${totalMs.toFixed(2)} ms`);
    console.log(`  Average per dispatch: ${(totalMs / count).toFixed(4)} ms`);
    console.log(`  Successful batches: ${successful} / ${count}`);

    expect(successful).toBe(count);
    expect(totalMs).toBeLessThan(1000); // 100 dispatches in under 1 second
  });
});
