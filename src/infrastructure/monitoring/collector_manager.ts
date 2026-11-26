/**
 * Aegis Enterprise Infrastructure Monitoring — Collector Manager
 * Central orchestrator for all infrastructure monitoring:
 * - Coordinates ICMP, SNMP v2c/v3, SNMP Trap Receiver, Server Agent, and TCP collectors
 * - Drives the BoundedScheduler and HealthEngine
 * - Dual-mode operation (Demo Mode simulator & Real physical collectors)
 * - Updates asset operational states and health records in database
 * - Feeds infrastructure events into the unified Aegis event layer
 */

import { InfrastructureRepository } from "../repositories/infrastructure_repository.js";
import { configStore } from "./config_store.js";
import { eventBridge } from "./event_bridge.js";
import { healthEngine } from "./health_engine.js";
import { BoundedScheduler } from "./scheduler.js";
import { IcmpCollector } from "./collectors/icmp_collector.js";
import { SnmpCollector } from "./collectors/snmp_collector.js";
import { SnmpTrapReceiver } from "./collectors/snmp_trap_receiver.js";
import { ServerCollector } from "./collectors/server_collector.js";
import { TcpHealthCollector } from "./collectors/tcp_health_collector.js";
import {
  demoSimulator,
  type DemoScenario,
} from "./collectors/demo_simulator.js";
import type {
  CollectorStats,
  ConnectivityProbeResult,
  InfrastructureTelemetry,
  MonitoringConfiguration,
} from "./types.js";

const MAX_TELEMETRY_PER_ASSET = 100;

export class CollectorManager {
  private static instance: CollectorManager;

  private scheduler: BoundedScheduler;
  private icmpCollector: IcmpCollector;
  private snmpCollector: SnmpCollector;
  private trapReceiver: SnmpTrapReceiver;
  private serverCollector: ServerCollector;
  private tcpCollector: TcpHealthCollector;

  // Real-time telemetry buffer keyed by assetId
  private telemetryBuffer: Map<number, InfrastructureTelemetry[]> = new Map();
  private isRunning = false;

  private constructor() {
    this.scheduler = new BoundedScheduler(25); // Bounded to 25 concurrent tasks
    this.icmpCollector = new IcmpCollector();
    this.snmpCollector = new SnmpCollector();
    this.trapReceiver = new SnmpTrapReceiver();
    this.serverCollector = new ServerCollector();
    this.tcpCollector = new TcpHealthCollector();
  }

  public static getInstance(): CollectorManager {
    if (!CollectorManager.instance) {
      CollectorManager.instance = new CollectorManager();
    }
    return CollectorManager.instance;
  }

  /**
   * Starts all collectors and polling scheduler
   */
  async start(): Promise<void> {
    if (this.isRunning) return;
    this.isRunning = true;

    await Promise.all([
      this.icmpCollector.start(),
      this.snmpCollector.start(),
      this.trapReceiver.start(),
      this.serverCollector.start(),
      this.tcpCollector.start(),
    ]);

    this.scheduler.start();

    // Hook Trap Receiver to eventBridge
    this.trapReceiver.onTrap(async (event) => {
      await eventBridge.publishEvent(event);
    });

    console.log("[CollectorManager] Infrastructure Monitoring Engine started.");
  }

  /**
   * Graceful shutdown of scheduler and collectors
   */
  async stop(): Promise<void> {
    if (!this.isRunning) return;
    this.isRunning = false;

    await this.scheduler.stop();
    await Promise.all([
      this.icmpCollector.stop(),
      this.snmpCollector.stop(),
      this.trapReceiver.stop(),
      this.serverCollector.stop(),
      this.tcpCollector.stop(),
    ]);

    console.log("[CollectorManager] Infrastructure Monitoring Engine stopped.");
  }

  /**
   * Performs an immediate polling cycle for a specific asset
   */
  async pollAsset(
    assetId: number,
    orgId: number,
  ): Promise<{
    telemetry: InfrastructureTelemetry[];
    healthState: string;
    eventsGenerated: number;
  }> {
    const asset = await InfrastructureRepository.findAssetById(assetId, orgId);
    if (!asset) {
      throw new Error(`Asset ${assetId} not found or access denied.`);
    }

    let config = configStore.getConfigByAssetId(assetId, orgId);
    if (!config) {
      config = configStore.createDefaultConfig(
        assetId,
        orgId,
        asset.asset_category,
      );
    }

    if (!config.enabled) {
      return {
        telemetry: [],
        healthState: asset.status || "UNKNOWN",
        eventsGenerated: 0,
      };
    }

    const telemetry: InfrastructureTelemetry[] = [];
    const isDemoMode =
      process.env.MODE === "demo" || process.env.NODE_ENV === "test";

    if (isDemoMode) {
      // Common pipeline: Demo Mode simulator produces standard normalized telemetry
      const simTelemetry = demoSimulator.generateTelemetry(config, asset);
      telemetry.push(...simTelemetry);
    } else {
      // Real physical collectors execution with failure isolation
      const credential = config.snmp_credential_id
        ? configStore.getCredentialById(config.snmp_credential_id, orgId)
        : null;

      if (config.icmp_enabled) {
        try {
          const icmpData = await this.icmpCollector.collect(config, asset);
          telemetry.push(...icmpData);
        } catch (err: any) {
          console.warn(
            `[CollectorManager] ICMP failed for asset ${assetId}: ${err.message}`,
          );
        }
      }

      if (config.snmp_enabled) {
        try {
          const snmpData = await this.snmpCollector.collect(
            config,
            asset,
            credential,
          );
          telemetry.push(...snmpData);
        } catch (err: any) {
          console.warn(
            `[CollectorManager] SNMP failed for asset ${assetId}: ${err.message}`,
          );
        }
      }

      if (config.server_monitoring_enabled) {
        try {
          const srvData = await this.serverCollector.collect(config, asset);
          telemetry.push(...srvData);
        } catch (err: any) {
          console.warn(
            `[CollectorManager] Server collect failed for asset ${assetId}: ${err.message}`,
          );
        }
      }

      if (config.tcp_checks_enabled) {
        try {
          const tcpData = await this.tcpCollector.collect(config, asset);
          telemetry.push(...tcpData);
        } catch (err: any) {
          console.warn(
            `[CollectorManager] TCP collect failed for asset ${assetId}: ${err.message}`,
          );
        }
      }
    }

    // Buffer latest telemetry samples
    this.bufferTelemetry(assetId, telemetry);

    // Evaluate health state through the HealthEngine
    const evaluation = healthEngine.evaluateAssetHealth(
      asset,
      config,
      telemetry,
    );

    // Record health in database / demo store
    await InfrastructureRepository.recordHealth({
      organization_id: orgId,
      asset_id: assetId,
      health_state: evaluation.healthState,
      health_score: evaluation.healthScore,
      reason: evaluation.reason,
      source: "MONITORING_COLLECTOR",
      metadata: {
        evaluation_timestamp: new Date().toISOString(),
      },
    });

    // Update asset status and last seen
    await InfrastructureRepository.updateAsset(
      assetId,
      {
        status: evaluation.healthState,
        last_seen_at: new Date(),
      },
      orgId,
    );

    // Bridge events to the Aegis unified event layer
    if (evaluation.events.length > 0) {
      await eventBridge.publishEvents(evaluation.events);
    }

    return {
      telemetry,
      healthState: evaluation.healthState,
      eventsGenerated: evaluation.events.length,
    };
  }

  /**
   * Diagnostic manual test/probe requested by an administrator
   */
  async testConnectivity(
    assetId: number,
    orgId: number,
    protocol: "ICMP" | "SNMP" | "TCP" = "ICMP",
  ): Promise<ConnectivityProbeResult> {
    const asset = await InfrastructureRepository.findAssetById(assetId, orgId);
    if (!asset) {
      throw new Error(`Asset ${assetId} not found or access denied.`);
    }

    const targetIp = asset.management_ip || asset.primary_ip || "127.0.0.1";
    const config =
      configStore.getConfigByAssetId(assetId, orgId) ||
      configStore.createDefaultConfig(assetId, orgId, asset.asset_category);

    if (protocol === "ICMP") {
      return await this.icmpCollector.probe(
        assetId,
        asset.name,
        targetIp,
        config.timeout_ms,
      );
    }

    if (protocol === "SNMP") {
      const cred = config.snmp_credential_id
        ? configStore.getCredentialById(config.snmp_credential_id, orgId)
        : null;
      return await this.snmpCollector.probe(
        assetId,
        asset.name,
        targetIp,
        cred?.snmp_community || "public",
        config.timeout_ms,
      );
    }

    if (protocol === "TCP") {
      const port = config.tcp_ports[0] || 80;
      return await this.tcpCollector.probe(
        assetId,
        asset.name,
        targetIp,
        port,
        config.timeout_ms,
      );
    }

    throw new Error(`Unsupported probe protocol: ${protocol}`);
  }

  /**
   * Sets Demo Mode scenario for demonstration & testing
   */
  setDemoScenario(scenario: DemoScenario, assetId?: number): void {
    if (assetId) {
      demoSimulator.setAssetScenario(assetId, scenario);
    } else {
      demoSimulator.setGlobalScenario(scenario);
    }
  }

  getDemoScenario(assetId?: number): DemoScenario {
    return demoSimulator.getScenario(assetId);
  }

  /**
   * In-memory telemetry buffer helper
   */
  private bufferTelemetry(
    assetId: number,
    records: InfrastructureTelemetry[],
  ): void {
    if (!this.telemetryBuffer.has(assetId)) {
      this.telemetryBuffer.set(assetId, []);
    }
    const buf = this.telemetryBuffer.get(assetId)!;
    buf.unshift(...records);
    if (buf.length > MAX_TELEMETRY_PER_ASSET) {
      buf.length = MAX_TELEMETRY_PER_ASSET;
    }
  }

  getTelemetry(assetId: number, limit = 50): InfrastructureTelemetry[] {
    const list = this.telemetryBuffer.get(assetId) || [];
    return list.slice(0, limit);
  }

  /**
   * Infrastructure Health Dashboard overview metrics
   */
  async getHealthOverview(orgId: number) {
    const { assets } = await InfrastructureRepository.listAssets({
      orgId,
      limit: 1000,
    });

    const counts = {
      total: assets.length,
      healthy: 0,
      degraded: 0,
      warning: 0,
      critical: 0,
      offline: 0,
      unknown: 0,
    };

    const categories: Record<string, { total: number; healthy: number }> = {
      NETWORK: { total: 0, healthy: 0 },
      SERVER: { total: 0, healthy: 0 },
      FIREWALL: { total: 0, healthy: 0 },
      ROUTER: { total: 0, healthy: 0 },
      ENDPOINT: { total: 0, healthy: 0 },
    };

    for (const asset of assets) {
      const state = (asset.status || "UNKNOWN").toUpperCase();
      if (state === "HEALTHY" || state === "ONLINE") counts.healthy++;
      else if (state === "DEGRADED") counts.degraded++;
      else if (state === "WARNING") counts.warning++;
      else if (state === "CRITICAL") counts.critical++;
      else if (state === "OFFLINE") counts.offline++;
      else counts.unknown++;

      const cat = asset.asset_category.toUpperCase();
      if (categories[cat]) {
        categories[cat].total++;
        if (state === "HEALTHY" || state === "ONLINE") {
          categories[cat].healthy++;
        }
      }
    }

    return {
      summary: counts,
      categories,
      collectors: this.getCollectorStatuses(),
      scheduler: this.scheduler.getStats(),
    };
  }

  /**
   * Collector lifecycle states and operational metrics
   */
  getCollectorStatuses(): CollectorStats[] {
    return [
      this.icmpCollector.getStats(),
      this.snmpCollector.getStats(),
      this.trapReceiver.getStats(),
      this.serverCollector.getStats(),
      this.tcpCollector.getStats(),
    ];
  }

  reset(): void {
    this.telemetryBuffer.clear();
    healthEngine.reset();
    eventBridge.reset();
    demoSimulator.reset();
  }
}

export const collectorManager = CollectorManager.getInstance();
