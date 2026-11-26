/**
 * Aegis Enterprise Infrastructure Monitoring — Demo Mode Simulator
 * Simulates realistic enterprise infrastructure telemetry and failure scenarios
 * feeding through the EXACT SAME normalized pipeline, health engine, and event bus
 * as real physical collectors.
 */

import { v4 as uuidv4 } from "uuid";
import type {
  InfrastructureTelemetry,
  MonitoringConfiguration,
} from "../types.js";

export type DemoScenario =
  | "NORMAL"
  | "CORE_SWITCH_OFFLINE"
  | "SERVER_OFFLINE"
  | "HIGH_CPU"
  | "HIGH_MEMORY"
  | "SERVICE_DOWN"
  | "INTERFACE_DOWN"
  | "HIGH_LATENCY"
  | "RECOVERY";

export class DemoMonitoringSimulator {
  private activeScenario: DemoScenario = "NORMAL";
  private scenarioOverrides: Map<number, DemoScenario> = new Map();

  setGlobalScenario(scenario: DemoScenario): void {
    this.activeScenario = scenario;
  }

  setAssetScenario(assetId: number, scenario: DemoScenario): void {
    this.scenarioOverrides.set(assetId, scenario);
  }

  getScenario(assetId?: number): DemoScenario {
    if (assetId && this.scenarioOverrides.has(assetId)) {
      return this.scenarioOverrides.get(assetId)!;
    }
    return this.activeScenario;
  }

  reset(): void {
    this.activeScenario = "NORMAL";
    this.scenarioOverrides.clear();
  }

  /**
   * Generates normalized telemetry records conforming strictly to InfrastructureTelemetry.
   * Feeds directly into HealthEngine without bypassing any validation.
   */
  generateTelemetry(
    config: MonitoringConfiguration,
    asset: {
      id: number;
      name: string;
      asset_type: string;
      asset_category: string;
      management_ip?: string | null;
      primary_ip?: string | null;
      organization_id: number;
      interfaces?: Array<{ id: number; name: string }>;
    },
  ): InfrastructureTelemetry[] {
    const scenario = this.getScenario(asset.id);
    const telemetry: InfrastructureTelemetry[] = [];
    const now = new Date();
    const isNetwork = ["SWITCH", "ROUTER", "FIREWALL", "NETWORK"].includes(
      asset.asset_category.toUpperCase(),
    );
    const isServer = ["SERVER", "COMPUTE", "DATABASE", "APPLICATION"].includes(
      asset.asset_category.toUpperCase(),
    );

    // ─── 1. Reachability & Latency (ICMP / Base) ───────────────────────────
    const isOffline =
      scenario === "CORE_SWITCH_OFFLINE" || scenario === "SERVER_OFFLINE";
    const isHighLatency = scenario === "HIGH_LATENCY";

    telemetry.push({
      id: uuidv4(),
      organization_id: asset.organization_id,
      asset_id: asset.id,
      timestamp: now,
      collector_type: "ICMP",
      metric_type: "REACHABILITY",
      metric_name: "device_reachability",
      value: !isOffline,
      unit: "boolean",
      status: isOffline ? "CRIT" : "OK",
    });

    telemetry.push({
      id: uuidv4(),
      organization_id: asset.organization_id,
      asset_id: asset.id,
      timestamp: now,
      collector_type: "ICMP",
      metric_type: "LATENCY",
      metric_name: "ping_latency_ms",
      value: isOffline ? 0 : isHighLatency ? 385 : 4.5,
      unit: "ms",
      status: isOffline ? "FAIL" : isHighLatency ? "CRIT" : "OK",
    });

    telemetry.push({
      id: uuidv4(),
      organization_id: asset.organization_id,
      asset_id: asset.id,
      timestamp: now,
      collector_type: "ICMP",
      metric_type: "PACKET_LOSS",
      metric_name: "ping_packet_loss_pct",
      value: isOffline ? 100 : isHighLatency ? 25 : 0,
      unit: "%",
      status: isOffline ? "CRIT" : isHighLatency ? "WARN" : "OK",
    });

    if (isOffline) {
      // Offline device doesn't respond to SNMP or agent queries
      return telemetry;
    }

    // ─── 2. Network Device Metrics (SNMP) ──────────────────────────────────
    if (isNetwork && config.snmp_enabled) {
      telemetry.push({
        id: uuidv4(),
        organization_id: asset.organization_id,
        asset_id: asset.id,
        timestamp: now,
        collector_type: "SNMP",
        metric_type: "UPTIME",
        metric_name: "sys_uptime_seconds",
        value: 1245000,
        unit: "seconds",
        status: "OK",
      });

      // Interfaces
      const ifaces = asset.interfaces?.length
        ? asset.interfaces
        : [
            { id: 1, name: "GigabitEthernet0/1" },
            { id: 2, name: "TenGigabitEthernet0/1" },
          ];

      for (let i = 0; i < ifaces.length; i++) {
        const iface = ifaces[i];
        const isDown = scenario === "INTERFACE_DOWN" && i === 0;

        telemetry.push({
          id: uuidv4(),
          organization_id: asset.organization_id,
          asset_id: asset.id,
          interface_id: iface.id,
          timestamp: now,
          collector_type: "SNMP",
          metric_type: "INTERFACE",
          metric_name: "interface_oper_status",
          value: isDown ? "DOWN" : "UP",
          status: isDown ? "CRIT" : "OK",
          metadata: { interface_name: iface.name },
        });

        telemetry.push({
          id: uuidv4(),
          organization_id: asset.organization_id,
          asset_id: asset.id,
          interface_id: iface.id,
          timestamp: now,
          collector_type: "SNMP",
          metric_type: "INTERFACE",
          metric_name: "interface_utilization_pct",
          value: isDown ? 0 : 34.2,
          unit: "%",
          status: "OK",
          metadata: { interface_name: iface.name },
        });
      }
    }

    // ─── 3. Server Metrics (Heartbeat, CPU, Memory, Disk, Services) ────────
    if (isServer && config.server_monitoring_enabled) {
      const isHighCpu = scenario === "HIGH_CPU";
      const isHighMem = scenario === "HIGH_MEMORY";
      const isServiceDown = scenario === "SERVICE_DOWN";

      telemetry.push({
        id: uuidv4(),
        organization_id: asset.organization_id,
        asset_id: asset.id,
        timestamp: now,
        collector_type: "SERVER",
        metric_type: "CPU",
        metric_name: "cpu_utilization_pct",
        value: isHighCpu ? 96.5 : 28.4,
        unit: "%",
        status: isHighCpu ? "CRIT" : "OK",
      });

      telemetry.push({
        id: uuidv4(),
        organization_id: asset.organization_id,
        asset_id: asset.id,
        timestamp: now,
        collector_type: "SERVER",
        metric_type: "MEMORY",
        metric_name: "memory_utilization_pct",
        value: isHighMem ? 94.8 : 42.1,
        unit: "%",
        status: isHighMem ? "CRIT" : "OK",
      });

      telemetry.push({
        id: uuidv4(),
        organization_id: asset.organization_id,
        asset_id: asset.id,
        timestamp: now,
        collector_type: "SERVER",
        metric_type: "DISK",
        metric_name: "disk_utilization_pct",
        value: 58.0,
        unit: "%",
        status: "OK",
      });

      // Monitored Services
      const services = config.monitored_services.length
        ? config.monitored_services
        : ["postgres", "nginx", "sshd"];

      for (const svc of services) {
        const isSvcDown = isServiceDown && svc === "postgres";
        telemetry.push({
          id: uuidv4(),
          organization_id: asset.organization_id,
          asset_id: asset.id,
          timestamp: now,
          collector_type: "SERVER",
          metric_type: "SERVICE",
          metric_name: `service_${svc}_status`,
          value: isSvcDown ? "STOPPED" : "RUNNING",
          status: isSvcDown ? "CRIT" : "OK",
          metadata: { service_name: svc },
        });
      }

      // TCP Ports
      const tcpPorts = config.tcp_ports.length
        ? config.tcp_ports
        : [22, 80, 5432];
      for (const port of tcpPorts) {
        const isPortDown = isServiceDown && port === 5432;
        telemetry.push({
          id: uuidv4(),
          organization_id: asset.organization_id,
          asset_id: asset.id,
          timestamp: now,
          collector_type: "TCP",
          metric_type: "TCP_PORT",
          metric_name: `tcp_port_${port}_status`,
          value: isPortDown ? "REFUSED" : "OPEN",
          status: isPortDown ? "CRIT" : "OK",
          metadata: { port, latency_ms: isPortDown ? 0 : 2.1 },
        });
      }
    }

    return telemetry;
  }
}

export const demoSimulator = new DemoMonitoringSimulator();
