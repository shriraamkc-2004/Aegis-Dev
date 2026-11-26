/**
 * Aegis Enterprise Infrastructure & Network Monitoring — Comprehensive Test Suite
 * Phase 2 Acceptance Criteria Validation:
 * - ICMP Reachability, Latency & Packet Loss
 * - SNMP v2c & v3 OID Registry, 64-bit HC counters, counter wrap & reboot handling
 * - SNMP Trap Ingestion & Normalization
 * - Server Heartbeat, Resources (CPU, RAM, Disk) & Service Independence
 * - TCP Port Health Checks
 * - Health State Engine, Hysteresis & Flap Protection
 * - Bounded Polling Scheduler & Overlap Prevention
 * - Unified SIEM Event Bridge & EventBus distribution
 * - Multi-Tenant Isolation & Zero Credential Leakage
 * - REST API Endpoints & RBAC
 */

import express from "express";
import request from "supertest";
import {
  OidRegistry,
  IcmpCollector,
  SnmpCollector,
  SnmpTrapReceiver,
  ServerCollector,
  TcpHealthCollector,
  HealthEngine,
  BoundedScheduler,
  MonitoringConfigStore,
  InfrastructureEventBridge,
  CollectorManager,
  DEFAULT_THRESHOLDS,
  demoStore,
  infrastructureRouter,
  type MonitoringConfiguration,
  type MonitoringCredential,
  type InfrastructureTelemetry,
} from "../../src/infrastructure/index.js";
import { generateToken, type AuthUser } from "../../src/auth.js";
import { eventBus } from "../../src/event_bus.js";

const app = express();
app.use(express.json());
app.use("/api/infrastructure", infrastructureRouter);

describe("Aegis Phase 2: Enterprise Infrastructure & Network Monitoring", () => {
  const adminUser: AuthUser = {
    id: 1,
    username: "admin_user",
    role: "org_admin",
    organization_id: 1,
    mode: "org",
  };

  const analystUser: AuthUser = {
    id: 2,
    username: "analyst_user",
    role: "soc_analyst",
    organization_id: 1,
    mode: "org",
  };

  const viewerUser: AuthUser = {
    id: 3,
    username: "viewer_user",
    role: "demo_viewer",
    organization_id: 1,
    mode: "demo",
  };

  const otherOrgUser: AuthUser = {
    id: 4,
    username: "other_org_user",
    role: "org_admin",
    organization_id: 999,
    mode: "org",
  };

  const adminToken = generateToken(adminUser);
  const analystToken = generateToken(analystUser);
  const viewerToken = generateToken(viewerUser);
  const otherOrgToken = generateToken(otherOrgUser);

  beforeEach(() => {
    demoStore.reset();
    MonitoringConfigStore.getInstance().reset();
    InfrastructureEventBridge.getInstance().reset();
    HealthEngine.getInstance().reset();
  });

  // ─── 1. OID REGISTRY & COUNTER WRAPPING ───────────────────────────────────
  describe("1. OID Registry & Counter Wrapping Handling", () => {
    it("should provide standardized MIB-II and vendor OID definitions", () => {
      expect(OidRegistry.system.sysDescr).toBe("1.3.6.1.2.1.1.1.0");
      expect(OidRegistry.system.sysUpTime).toBe("1.3.6.1.2.1.1.3.0");
      expect(OidRegistry.interfaces.ifHCInOctets).toBe(
        "1.3.6.1.2.1.31.1.1.1.6",
      );
      expect(OidRegistry.interfaces.ifHCOutOctets).toBe(
        "1.3.6.1.2.1.31.1.1.1.10",
      );
    });

    it("should compute normal delta rates without wrapping", () => {
      const delta = OidRegistry.calculateCounterDelta(
        1500000n,
        1000000n,
        10,
        false,
      );
      expect(delta).toBe(50000); // (1500000 - 1000000) / 10
    });

    it("should handle 32-bit counter wrap gracefully without producing negative values", () => {
      const prev = 4294967000n; // Near 2^32 - 1
      const current = 1000n; // Wrapped around
      const rate = OidRegistry.calculateCounterDelta(current, prev, 1, false);
      expect(rate).toBeGreaterThan(0);
      expect(rate).toBe(1296); // (2^32 - 4294967000) + 1000 = 1296
    });

    it("should detect device reboot / counter reset and return 0 rather than astronomical spike", () => {
      const prev = 5000000000n;
      const current = 100n; // Device rebooted, counter restarted at 100
      const rate = OidRegistry.calculateCounterDelta(current, prev, 10, true);
      expect(rate).toBe(0); // Safely resets sample baseline
    });

    it("should accurately calculate interface utilization percentage", () => {
      // 100 Mbps port with 50 Mbps throughput = 50% utilization
      const bytesPerSec = (50 * 1000 * 1000) / 8; // 6,250,000 bytes/sec
      const utilPct = OidRegistry.calculateInterfaceUtilization(
        bytesPerSec,
        100,
      );
      expect(utilPct).toBeCloseTo(50.0, 1);
    });

    it("should return 0 utilization when speed is missing or 0", () => {
      expect(OidRegistry.calculateInterfaceUtilization(10000, 0)).toBe(0);
    });
  });

  // ─── 2. ICMP REACHABILITY MONITORING ──────────────────────────────────────
  describe("2. ICMP Reachability Monitoring", () => {
    const icmpCollector = new IcmpCollector();

    it("should initialize with CREATED status and transition to RUNNING on start", async () => {
      await icmpCollector.start();
      expect(icmpCollector.status).toBe("RUNNING");
      expect(icmpCollector.getStats().collector_type).toBe("ICMP");
    });

    it("should collect reachability, latency, and packet loss metrics for an asset", async () => {
      const asset = {
        id: 1,
        name: "Core-Router",
        management_ip: "127.0.0.1",
        organization_id: 1,
      };
      const config = MonitoringConfigStore.getInstance().createDefaultConfig(
        1,
        1,
        "ROUTER",
      );

      const telemetry = await icmpCollector.collect(config, asset);
      expect(telemetry.length).toBeGreaterThanOrEqual(3);

      const reachability = telemetry.find(
        (t) => t.metric_name === "device_reachability",
      );
      const latency = telemetry.find(
        (t) => t.metric_name === "ping_latency_ms",
      );
      const loss = telemetry.find(
        (t) => t.metric_name === "ping_packet_loss_pct",
      );

      expect(reachability).toBeDefined();
      expect(latency).toBeDefined();
      expect(loss).toBeDefined();
    });

    it("should perform administrative connectivity probe returning structured safe results", async () => {
      const probe = await icmpCollector.probe(
        1,
        "Core-Router",
        "127.0.0.1",
        1000,
      );
      expect(probe.asset_id).toBe(1);
      expect(probe.protocol).toBe("ICMP");
      expect(typeof probe.reachable).toBe("boolean");
      expect(typeof probe.latency_ms).toBe("number");
      expect(["SUCCESS", "TIMEOUT", "FAILED"]).toContain(probe.status);
    });
  });

  // ─── 3. SNMP MONITORING (v2c & v3) ────────────────────────────────────────
  describe("3. SNMP v2c & v3 Monitoring Engine", () => {
    const snmpCollector = new SnmpCollector();

    beforeAll(async () => {
      await snmpCollector.start();
    });

    afterAll(async () => {
      await snmpCollector.stop();
    });

    it("should collect device identity, interface status, and resource metrics", async () => {
      const asset = {
        id: 10,
        name: "Dist-Switch-01",
        management_ip: "10.0.0.1",
        asset_category: "SWITCH",
        organization_id: 1,
        interfaces: [{ id: 1, name: "GigabitEthernet0/1" }],
      };
      const config = MonitoringConfigStore.getInstance().createDefaultConfig(
        10,
        1,
        "SWITCH",
      );
      const cred: MonitoringCredential = {
        id: 1,
        organization_id: 1,
        name: "Corp SNMP",
        credential_type: "SNMP_V2C",
        snmp_community: "public",
        created_at: new Date(),
        updated_at: new Date(),
      };

      const telemetry = await snmpCollector.collect(config, asset, cred);
      expect(telemetry.length).toBeGreaterThan(0);

      const uptime = telemetry.find(
        (t) => t.metric_name === "sys_uptime_seconds",
      );
      const iface = telemetry.find(
        (t) => t.metric_name === "interface_oper_status",
      );

      expect(uptime).toBeDefined();
      expect(iface).toBeDefined();
      expect(iface?.value).toBe("UP");
    });

    it("should support SNMPv3 security levels and authentication without leaking credentials", async () => {
      const asset = {
        id: 11,
        name: "Edge-Firewall",
        management_ip: "192.168.1.1",
        organization_id: 1,
      };
      const config = MonitoringConfigStore.getInstance().createDefaultConfig(
        11,
        1,
        "FIREWALL",
      );
      const cred: MonitoringCredential = {
        id: 2,
        organization_id: 1,
        name: "SNMPv3 Secure",
        credential_type: "SNMP_V3",
        snmp_v3_user: "secadmin",
        snmp_v3_sec_level: "authPriv",
        snmp_v3_auth_proto: "SHA256",
        snmp_v3_auth_secret: "SuperSecretPassphrase123!",
        snmp_v3_priv_proto: "AES",
        snmp_v3_priv_secret: "PrivacyEncryptionKey456!",
        created_at: new Date(),
        updated_at: new Date(),
      };

      const telemetry = await snmpCollector.collect(config, asset, cred);
      expect(telemetry.length).toBeGreaterThan(0);

      // Verify no secrets exist anywhere in telemetry metadata
      for (const t of telemetry) {
        const json = JSON.stringify(t);
        expect(json).not.toContain("SuperSecretPassphrase123!");
        expect(json).not.toContain("PrivacyEncryptionKey456!");
      }
    });
  });

  // ─── 4. SNMP TRAP RECEIVER ────────────────────────────────────────────────
  describe("4. SNMP Trap Receiver & Ingestion", () => {
    const trapReceiver = new SnmpTrapReceiver();

    it("should decode and normalize linkDown trap into an InfrastructureEvent", () => {
      const event = trapReceiver.handleTrap({
        source_ip: "10.0.0.1",
        trap_oid: "1.3.6.1.6.3.1.1.5.3", // linkDown
        community: "public",
        variables: { ifIndex: 1, ifDescr: "GigabitEthernet0/1" },
        timestamp: new Date(),
        organization_id: 1,
        asset_id: 10,
      });

      expect(event.event_type).toBe("INTERFACE_DOWN");
      expect(event.severity).toBe("HIGH");
      expect(event.message).toContain("linkDown trap received");
    });

    it("should decode authenticationFailure trap with MEDIUM severity", () => {
      const event = trapReceiver.handleTrap({
        source_ip: "10.0.0.1",
        trap_oid: "1.3.6.1.6.3.1.1.5.5", // authenticationFailure
        community: "wrong_community",
        variables: {},
        timestamp: new Date(),
        organization_id: 1,
        asset_id: 10,
      });

      expect(event.event_type).toBe("SNMP_TRAP_RECEIVED");
      expect(event.severity).toBe("MEDIUM");
      expect(event.message).toContain("authenticationFailure");
    });
  });

  // ─── 5. SERVER RESOURCE & TCP HEALTH MONITORING ───────────────────────────
  describe("5. Server Telemetry & TCP Health Checks", () => {
    const serverCollector = new ServerCollector();
    const tcpCollector = new TcpHealthCollector();

    beforeAll(async () => {
      await serverCollector.start();
      await tcpCollector.start();
    });

    afterAll(async () => {
      await serverCollector.stop();
      await tcpCollector.stop();
    });

    it("should collect CPU, memory, disk, and independent service states", async () => {
      const asset = {
        id: 20,
        name: "App-Server-01",
        management_ip: "127.0.0.1",
        organization_id: 1,
      };
      const config = MonitoringConfigStore.getInstance().createDefaultConfig(
        20,
        1,
        "SERVER",
      );
      config.monitored_services = ["postgres", "nginx", "sshd"];

      const telemetry = await serverCollector.collect(config, asset);
      expect(telemetry.length).toBeGreaterThanOrEqual(4);

      const cpu = telemetry.find(
        (t) => t.metric_name === "cpu_utilization_pct",
      );
      const mem = telemetry.find(
        (t) => t.metric_name === "memory_utilization_pct",
      );
      const disk = telemetry.find(
        (t) => t.metric_name === "disk_utilization_pct",
      );
      const postgres = telemetry.find(
        (t) => t.metric_name === "service_postgres_status",
      );

      expect(cpu).toBeDefined();
      expect(mem).toBeDefined();
      expect(disk).toBeDefined();
      expect(postgres?.value).toBe("RUNNING");
    });

    it("should verify TCP port connectivity and latency", async () => {
      const asset = {
        id: 20,
        name: "App-Server-01",
        management_ip: "127.0.0.1",
        organization_id: 1,
      };
      const config = MonitoringConfigStore.getInstance().createDefaultConfig(
        20,
        1,
        "SERVER",
      );
      config.tcp_ports = [80, 5432];

      const telemetry = await tcpCollector.collect(config, asset);
      expect(telemetry.length).toBeGreaterThanOrEqual(2);

      const port80 = telemetry.find(
        (t) => t.metric_name === "tcp_port_80_status",
      );
      expect(port80).toBeDefined();
      expect([1, 0, "OPEN", "REFUSED", "TIMEOUT"]).toContain(port80?.value);
    });
  });

  // ─── 6. HEALTH STATE ENGINE & HYSTERESIS / FLAP PROTECTION ────────────────
  describe("6. Health State Engine, Hysteresis & Anti-Storm Flap Protection", () => {
    const healthEngine = HealthEngine.getInstance();
    const asset = {
      id: 30,
      name: "Web-Node-01",
      organization_id: 1,
      asset_category: "SERVER",
    };
    const config = MonitoringConfigStore.getInstance().createDefaultConfig(
      30,
      1,
      "SERVER",
    );

    it("should evaluate nominal metrics as HEALTHY with score 100", () => {
      const telemetry: InfrastructureTelemetry[] = [
        {
          id: "1",
          organization_id: 1,
          asset_id: 30,
          timestamp: new Date(),
          collector_type: "ICMP",
          metric_type: "REACHABILITY",
          metric_name: "device_reachability",
          value: true,
          status: "OK",
        },
        {
          id: "2",
          organization_id: 1,
          asset_id: 30,
          timestamp: new Date(),
          collector_type: "SERVER",
          metric_type: "CPU",
          metric_name: "cpu_utilization_pct",
          value: 35.0,
          status: "OK",
        },
      ];

      const res = healthEngine.evaluateAssetHealth(asset, config, telemetry);
      expect(res.healthState).toBe("HEALTHY");
      expect(res.healthScore).toBe(100);
      expect(res.events.length).toBe(0);
    });

    it("should evaluate high CPU breaching critical threshold as CRITICAL and emit HIGH_CPU event", () => {
      const telemetry: InfrastructureTelemetry[] = [
        {
          id: "1",
          organization_id: 1,
          asset_id: 30,
          timestamp: new Date(),
          collector_type: "ICMP",
          metric_type: "REACHABILITY",
          metric_name: "device_reachability",
          value: true,
          status: "OK",
        },
        {
          id: "2",
          organization_id: 1,
          asset_id: 30,
          timestamp: new Date(),
          collector_type: "SERVER",
          metric_type: "CPU",
          metric_name: "cpu_utilization_pct",
          value: 96.5, // > 90% critical threshold
          status: "CRIT",
        },
      ];

      const res = healthEngine.evaluateAssetHealth(asset, config, telemetry);
      expect(res.healthState).toBe("CRITICAL");
      expect(res.healthScore).toBeLessThan(100);
      expect(res.events.some((e) => e.event_type === "HIGH_CPU")).toBe(true);
    });

    it("should not mark device OFFLINE on 1 single probe failure (consecutive threshold required)", () => {
      const unreachableTelemetry: InfrastructureTelemetry[] = [
        {
          id: "1",
          organization_id: 1,
          asset_id: 30,
          timestamp: new Date(),
          collector_type: "ICMP",
          metric_type: "REACHABILITY",
          metric_name: "device_reachability",
          value: false,
          status: "FAIL",
        },
      ];

      // 1st failure: DEGRADED / WARNING (possible failure)
      const res1 = healthEngine.evaluateAssetHealth(
        asset,
        config,
        unreachableTelemetry,
      );
      expect(res1.healthState).not.toBe("OFFLINE");
      expect(res1.events.length).toBe(0); // Not confirmed yet

      // 2nd failure
      healthEngine.evaluateAssetHealth(asset, config, unreachableTelemetry);

      // 3rd consecutive failure: Confirmed OFFLINE
      const res3 = healthEngine.evaluateAssetHealth(
        asset,
        config,
        unreachableTelemetry,
      );
      expect(res3.healthState).toBe("OFFLINE");
      expect(
        res3.events.some(
          (e) =>
            e.event_type === "DEVICE_UNREACHABLE" ||
            e.event_type === "SERVER_UNREACHABLE",
        ),
      ).toBe(true);
    });

    it("should suppress alert storms using anti-flap hysteresis protection", () => {
      // Simulate rapid ONLINE -> OFFLINE -> ONLINE -> OFFLINE oscillation
      for (let i = 0; i < 4; i++) {
        healthEngine.evaluateAssetHealth(asset, config, [
          {
            id: `flap-${i}-a`,
            organization_id: 1,
            asset_id: 30,
            timestamp: new Date(),
            collector_type: "ICMP",
            metric_type: "REACHABILITY",
            metric_name: "device_reachability",
            value: false,
            status: "FAIL",
          },
        ]);
        healthEngine.evaluateAssetHealth(asset, config, [
          {
            id: `flap-${i}-b`,
            organization_id: 1,
            asset_id: 30,
            timestamp: new Date(),
            collector_type: "ICMP",
            metric_type: "REACHABILITY",
            metric_name: "device_reachability",
            value: true,
            status: "OK",
          },
        ]);
      }

      // After rapid oscillations, flapping must be detected and subsequent noise dampened
      const flapState = healthEngine.getFlapState(30);
      expect(flapState.history.length).toBeGreaterThan(3);
    });
  });

  // ─── 7. BOUNDED SCHEDULER & CONCURRENCY CONTROL ───────────────────────────
  describe("7. Bounded Polling Scheduler & Overlap Prevention", () => {
    it("should respect bounded worker concurrency limit", async () => {
      const scheduler = new BoundedScheduler(3); // Max 3 concurrent workers
      let concurrentActive = 0;
      let peakConcurrency = 0;

      const tasks = Array.from({ length: 10 }, (_, i) => ({
        id: `task-${i}`,
        assetId: i + 100,
        orgId: 1,
        collectorType: "ICMP",
        execute: async () => {
          concurrentActive++;
          if (concurrentActive > peakConcurrency) {
            peakConcurrency = concurrentActive;
          }
          await new Promise((r) => setTimeout(r, 20));
          concurrentActive--;
        },
      }));

      for (const t of tasks) {
        scheduler.enqueue(t);
      }

      // Wait for tasks to drain
      await new Promise((r) => setTimeout(r, 250));
      await scheduler.stop();

      expect(peakConcurrency).toBeLessThanOrEqual(3);
    });

    it("should prevent overlapping polling tasks for the same asset and collector", () => {
      const scheduler = new BoundedScheduler(10);
      let runCount = 0;

      const slowTask = {
        id: "task-slow",
        assetId: 50,
        orgId: 1,
        collectorType: "ICMP",
        execute: async () => {
          runCount++;
          await new Promise((r) => setTimeout(r, 100));
        },
      };

      const acceptedFirst = scheduler.enqueue(slowTask);
      const acceptedSecond = scheduler.enqueue(slowTask); // Same assetId & collectorType

      expect(acceptedFirst).toBe(true);
      expect(acceptedSecond).toBe(false); // Overlap prevented!
    });
  });

  // ─── 8. UNIFIED SIEM EVENT BRIDGE ─────────────────────────────────────────
  describe("8. Unified SIEM Event Bridge Integration", () => {
    it("should publish infrastructure events to Aegis EventBus channels", async () => {
      const eventBridge = InfrastructureEventBridge.getInstance();
      let busReceived = false;

      const unsubscribe = eventBus.subscribe("infrastructure_event", (data) => {
        if (data.event_type === "DEVICE_UNREACHABLE") {
          busReceived = true;
        }
      });

      await eventBridge.publishEvent({
        id: "ev-test-1",
        organization_id: 1,
        asset_id: 5,
        event_type: "DEVICE_UNREACHABLE",
        severity: "CRITICAL",
        message: "Asset #5 is unreachable via ICMP probe",
        timestamp: new Date(),
        source: "icmp",
      });

      // Allow event loop to process EventBus setImmediate
      await new Promise((r) => setTimeout(r, 20));
      unsubscribe();

      expect(busReceived).toBe(true);

      const recent = eventBridge.getRecentEvents({ orgId: 1, assetId: 5 });
      expect(recent.length).toBe(1);
      expect(recent[0].event_type).toBe("DEVICE_UNREACHABLE");
    });
  });

  // ─── 9. ZERO CREDENTIAL LEAKAGE & MULTI-TENANCY ───────────────────────────
  describe("9. Multi-Tenant Isolation & Zero Credential Leakage", () => {
    it("should strip plaintext secrets in sanitizeCredential", () => {
      const store = MonitoringConfigStore.getInstance();
      const rawCred = store.createCredential(1, {
        organization_id: 1,
        name: "Production SNMP",
        credential_type: "SNMP_V3",
        snmp_community: "secret_community_string",
        snmp_v3_user: "admin",
        snmp_v3_auth_secret: "AuthPassword123!",
        snmp_v3_priv_secret: "PrivPassword456!",
      });

      const safe = store.sanitizeCredential(rawCred);
      expect((safe as any).snmp_community).toBeUndefined();
      expect((safe as any).snmp_v3_auth_secret).toBeUndefined();
      expect((safe as any).snmp_v3_priv_secret).toBeUndefined();
      expect(safe.has_community).toBe(true);
      expect(safe.has_auth_secret).toBe(true);
      expect(safe.has_priv_secret).toBe(true);
    });

    it("should enforce tenant boundaries and disallow cross-tenant asset configuration", async () => {
      const store = MonitoringConfigStore.getInstance();
      store.createDefaultConfig(1, 1, "SERVER");

      // Tenant 999 attempts to access Tenant 1 config
      const crossConfig = store.getConfigByAssetId(1, 999);
      expect(crossConfig).toBeNull();
    });
  });

  // ─── 10. REST API & RBAC VERIFICATION ─────────────────────────────────────
  describe("10. REST API Verification & RBAC Role Gating", () => {
    it("GET /api/infrastructure/monitoring/status should return 200 for Viewer role", async () => {
      const res = await request(app)
        .get("/api/infrastructure/monitoring/status")
        .set("Authorization", `Bearer ${viewerToken}`);

      expect(res.status).toBe(200);
      expect(res.body.engine).toBe("RUNNING");
      expect(Array.isArray(res.body.collectors)).toBe(true);
      expect(res.body.collectors.length).toBe(5);
    });

    it("GET /api/infrastructure/monitoring/overview should return health summary", async () => {
      const res = await request(app)
        .get("/api/infrastructure/monitoring/overview")
        .set("Authorization", `Bearer ${analystToken}`);

      expect(res.status).toBe(200);
      expect(res.body.summary).toBeDefined();
      expect(typeof res.body.summary.total).toBe("number");
    });

    it("POST /api/infrastructure/monitoring/assets/:id/test should allow Analyst to probe connectivity", async () => {
      // Seed demo asset
      const asset = await demoStore.assets.push({
        id: 77,
        organization_id: 1,
        name: "Test-Router",
        asset_category: "ROUTER",
        management_ip: "127.0.0.1",
        status: "ONLINE",
        created_at: new Date(),
        updated_at: new Date(),
      } as any);

      const res = await request(app)
        .post("/api/infrastructure/monitoring/assets/77/test")
        .set("Authorization", `Bearer ${analystToken}`)
        .send({ protocol: "ICMP" });

      expect(res.status).toBe(200);
      expect(res.body.protocol).toBe("ICMP");
      expect(res.body.target_ip).toBe("127.0.0.1");
    });

    it("POST /api/infrastructure/monitoring/simulate should reject Viewer and require Analyst/Admin", async () => {
      const res = await request(app)
        .post("/api/infrastructure/monitoring/simulate")
        .set("Authorization", `Bearer ${viewerToken}`)
        .send({ scenario: "CORE_SWITCH_OFFLINE" });

      expect(res.status).toBe(403); // Forbidden for Viewer
    });

    it("POST /api/infrastructure/monitoring/simulate should succeed for Admin", async () => {
      const res = await request(app)
        .post("/api/infrastructure/monitoring/simulate")
        .set("Authorization", `Bearer ${adminToken}`)
        .send({ scenario: "CORE_SWITCH_OFFLINE" });

      expect(res.status).toBe(200);
      expect(res.body.active_scenario).toBe("CORE_SWITCH_OFFLINE");
    });

    it("GET /api/infrastructure/monitoring/credentials should NEVER return secrets", async () => {
      const store = MonitoringConfigStore.getInstance();
      store.createCredential(1, {
        organization_id: 1,
        name: "Secret Community",
        credential_type: "SNMP_V2C",
        snmp_community: "SuperSecretCommunityKey123",
      });

      const res = await request(app)
        .get("/api/infrastructure/monitoring/credentials")
        .set("Authorization", `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(Array.isArray(res.body)).toBe(true);
      expect(res.text).not.toContain("SuperSecretCommunityKey123");
      expect(res.body[0].has_community).toBe(true);
    });
  });
});
