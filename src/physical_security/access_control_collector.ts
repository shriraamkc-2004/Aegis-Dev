/**
 * Aegis Access Control Visibility Collector
 * Phase 6: Safe read-only controller health and access event ingestion (NO AUTONOMOUS CONTROL)
 */

import {
  InfrastructureEvent,
  InfrastructureTelemetry,
} from "../infrastructure/monitoring/types.js";
import { AccessControllerMetadata, AccessEvent } from "./types.js";

export class AccessControlCollector {
  private controller: AccessControllerMetadata;

  constructor(controller: AccessControllerMetadata) {
    this.controller = controller;
  }

  public async evaluateHealth(options?: {
    forceUnreachable?: boolean;
    tamperDetected?: boolean;
  }): Promise<{
    status: string;
    events: InfrastructureEvent[];
    telemetry: InfrastructureTelemetry[];
  }> {
    const events: InfrastructureEvent[] = [];
    const telemetry: InfrastructureTelemetry[] = [];
    const now = new Date();

    const reachable = !options?.forceUnreachable;
    const isTamper =
      options?.tamperDetected ??
      this.controller.tamper_status === "TAMPER_DETECTED";

    if (!reachable) {
      events.push({
        id: `acc-ev-${this.controller.asset_id}-${Date.now()}-unreachable`,
        organization_id: this.controller.organization_id,
        asset_id: this.controller.asset_id,
        event_type: "ACCESS_CONTROLLER_UNREACHABLE",
        severity: "HIGH",
        message: `Access Controller '${this.controller.controller_name}' (${this.controller.management_ip}) is network unreachable`,
        timestamp: now,
        source: "ACCESS_CONTROL_MONITOR",
        metric_name: "REACHABILITY",
        metric_value: false,
      });
    }

    if (reachable && isTamper) {
      events.push({
        id: `acc-ev-${this.controller.asset_id}-${Date.now()}-tamper`,
        organization_id: this.controller.organization_id,
        asset_id: this.controller.asset_id,
        event_type: "TAMPER_EVENT",
        severity: "CRITICAL",
        message: `Tamper alarm triggered on Access Controller '${this.controller.controller_name}' cabinet enclosure`,
        timestamp: now,
        source: "ACCESS_CONTROL_MONITOR",
        metric_name: "TAMPER",
        metric_value: true,
      });
    }

    telemetry.push({
      id: `acc-tel-${this.controller.asset_id}-${Date.now()}-reach`,
      organization_id: this.controller.organization_id,
      asset_id: this.controller.asset_id,
      timestamp: now,
      collector_type: "ACCESS_CONTROL",
      metric_type: "REACHABILITY",
      metric_name: "controller_reachable",
      value: reachable,
      status: reachable ? "OK" : "CRIT",
    });

    return {
      status: reachable ? (isTamper ? "DEGRADED" : "ONLINE") : "OFFLINE",
      events,
      telemetry,
    };
  }

  /**
   * Ingests and normalizes an external access badge/door event into Aegis event bus
   */
  public normalizeAccessEvent(rawEvent: AccessEvent): InfrastructureEvent {
    let severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" = "INFO";
    if (rawEvent.event_type === "TAMPER_EVENT") severity = "CRITICAL";
    else if (rawEvent.event_type === "ACCESS_DENIED") severity = "LOW";
    else if (rawEvent.event_type === "CONTROLLER_OFFLINE") severity = "HIGH";

    return {
      id: `acc-log-${rawEvent.id}`,
      organization_id: rawEvent.organization_id,
      asset_id: rawEvent.asset_id,
      event_type: rawEvent.event_type,
      severity,
      message: `Access Control event '${rawEvent.event_type}' at door '${rawEvent.door_name}' (Granted: ${rawEvent.granted})`,
      timestamp: rawEvent.timestamp,
      source: "ACCESS_CONTROL_EVENT_INGESTION",
      raw_data: {
        door_id: rawEvent.door_id,
        reader_id: rawEvent.reader_id,
        granted: rawEvent.granted,
        badge_hash: rawEvent.badge_id_hash,
      },
    };
  }
}
