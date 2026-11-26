/**
 * Aegis Enterprise Infrastructure & Network Monitoring — SNMP Trap Receiver
 * Ingests, decodes, and normalizes incoming SNMP traps (linkDown, linkUp, coldStart, warmStart).
 */

import { BaseCollector } from "./base_collector.js";
import type {
  MonitoringConfiguration,
  MonitoringCredential,
  InfrastructureTelemetry,
  InfrastructureEvent,
} from "../types.js";

export interface InboundTrapPayload {
  source_ip: string;
  trap_oid: string;
  enterprise_oid?: string;
  generic_trap?: number; // 0=coldStart, 1=warmStart, 2=linkDown, 3=linkUp, 4=authFailure
  specific_trap?: number;
  variable_bindings?: Record<string, any>;
  timestamp?: Date;
}

export class SNMPTrapReceiver extends BaseCollector {
  private eventListeners: ((event: InfrastructureEvent) => Promise<void>)[] =
    [];

  constructor(id = "collector-snmp-trap-default") {
    super(id, "SNMP_TRAP");
  }

  protected async onStart(): Promise<void> {}
  protected async onStop(): Promise<void> {
    this.eventListeners = [];
  }

  onTrapEvent(handler: (event: InfrastructureEvent) => Promise<void>): void {
    this.eventListeners.push(handler);
  }

  onTrap(handler: (event: InfrastructureEvent) => Promise<void> | void): void {
    this.eventListeners.push(handler as any);
  }

  handleTrap(trapData: {
    source_ip: string;
    trap_oid: string;
    community?: string;
    variables?: Record<string, any>;
    timestamp?: Date;
    organization_id?: number;
    asset_id?: number;
  }): InfrastructureEvent {
    let genericTrap: number | undefined;
    if (trapData.trap_oid.includes("1.3.6.1.6.3.1.1.5.3")) genericTrap = 2;
    else if (trapData.trap_oid.includes("1.3.6.1.6.3.1.1.5.4")) genericTrap = 3;
    else if (trapData.trap_oid.includes("1.3.6.1.6.3.1.1.5.1")) genericTrap = 0;
    else if (trapData.trap_oid.includes("1.3.6.1.6.3.1.1.5.2")) genericTrap = 1;
    else if (trapData.trap_oid.includes("1.3.6.1.6.3.1.1.5.5")) genericTrap = 4;

    let eventType: any = "SNMP_TRAP_RECEIVED";
    let severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" = "INFO";
    let message = `SNMP trap received from ${trapData.source_ip} (OID: ${trapData.trap_oid})`;

    if (genericTrap === 2) {
      eventType = "INTERFACE_DOWN";
      severity = "HIGH";
      message = `Interface linkDown trap received from ${trapData.source_ip}`;
    } else if (genericTrap === 3) {
      eventType = "INTERFACE_UP";
      severity = "LOW";
      message = `Interface linkUp trap received from ${trapData.source_ip}`;
    } else if (genericTrap === 4) {
      eventType = "SNMP_TRAP_RECEIVED";
      severity = "MEDIUM";
      message = `SNMP authenticationFailure trap received from ${trapData.source_ip}`;
    }

    return {
      id: `trap-sync-${Date.now()}`,
      organization_id: trapData.organization_id || 1,
      asset_id: trapData.asset_id || 0,
      event_type: eventType,
      severity,
      message,
      timestamp: trapData.timestamp || new Date(),
      source: "SNMP_TRAP_RECEIVER",
    };
  }

  /**
   * Ingest an inbound SNMP trap and normalize it into an InfrastructureEvent.
   */
  async processInboundTrap(
    trap: InboundTrapPayload,
    asset?: any,
  ): Promise<InfrastructureEvent> {
    const now = trap.timestamp || new Date();
    const assetId = asset?.id || 0;
    const orgId = asset?.organization_id || 1;

    let eventType: any = "SNMP_TRAP_RECEIVED";
    let severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" = "INFO";
    let message = `SNMP trap received from ${trap.source_ip} (OID: ${trap.trap_oid})`;

    const ifIndex =
      trap.variable_bindings?.["1.3.6.1.2.1.2.2.1.1"] ||
      trap.variable_bindings?.ifIndex;
    const ifName =
      trap.variable_bindings?.ifName ||
      (ifIndex ? `port-${ifIndex}` : undefined);

    // Standard RFC Generic Trap Decodes
    if (
      trap.trap_oid.includes(".1.3.6.1.6.3.1.1.5.3") ||
      trap.generic_trap === 2
    ) {
      eventType = "INTERFACE_DOWN";
      severity = "HIGH";
      message = `Interface linkDown trap: ${ifName || "Interface"} on ${asset?.name || trap.source_ip} went DOWN`;
    } else if (
      trap.trap_oid.includes(".1.3.6.1.6.3.1.1.5.4") ||
      trap.generic_trap === 3
    ) {
      eventType = "INTERFACE_UP";
      severity = "LOW";
      message = `Interface linkUp trap: ${ifName || "Interface"} on ${asset?.name || trap.source_ip} restored to UP`;
    } else if (
      trap.trap_oid.includes(".1.3.6.1.6.3.1.1.5.1") ||
      trap.generic_trap === 0
    ) {
      eventType = "DEVICE_RECOVERED";
      severity = "MEDIUM";
      message = `Device coldStart trap: ${asset?.name || trap.source_ip} rebooted / cold-started`;
    } else if (
      trap.trap_oid.includes(".1.3.6.1.6.3.1.1.5.2") ||
      trap.generic_trap === 1
    ) {
      eventType = "DEVICE_RECOVERED";
      severity = "INFO";
      message = `Device warmStart trap: ${asset?.name || trap.source_ip} warm-started`;
    } else if (
      trap.trap_oid.includes(".1.3.6.1.6.3.1.1.5.5") ||
      trap.generic_trap === 4
    ) {
      severity = "MEDIUM";
      message = `SNMP authenticationFailure trap detected from ${trap.source_ip}`;
    }

    const event: InfrastructureEvent = {
      id: `trap-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`,
      organization_id: orgId,
      asset_id: assetId,
      site_id: asset?.site_id || null,
      event_type: eventType,
      severity,
      message,
      timestamp: now,
      source: "SNMP_TRAP_RECEIVER",
      raw_data: {
        source_ip: trap.source_ip,
        trap_oid: trap.trap_oid,
        generic_trap: trap.generic_trap,
        variable_bindings: trap.variable_bindings,
      },
    };

    // Dispatch to listeners (event bridge)
    for (const listener of this.eventListeners) {
      try {
        await listener(event);
      } catch (err) {
        console.error("[SNMPTrapReceiver] Listener dispatch error:", err);
      }
    }

    return event;
  }

  protected async doCollect(
    _config: MonitoringConfiguration,
    _asset: any,
    _credential?: MonitoringCredential | null,
  ): Promise<InfrastructureTelemetry[]> {
    // Traps are push-based / inbound
    return [];
  }
}

export { SNMPTrapReceiver as SnmpTrapReceiver };
