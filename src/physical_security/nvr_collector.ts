/**
 * Aegis NVR / DVR Collector & Storage Health Evaluator
 * Phase 6: NVR reachability, storage utilization, active channels, and recording service health
 */

import {
  InfrastructureEvent,
  InfrastructureTelemetry,
} from "../infrastructure/monitoring/types.js";
import { NVRHealthSummary, NVRMetadata, NVRStorageHealth } from "./types.js";

export class NVRCollector {
  private nvr: NVRMetadata;

  constructor(nvr: NVRMetadata) {
    this.nvr = nvr;
  }

  public async evaluateHealth(options?: {
    forceUnreachable?: boolean;
    simulatedStorageUsedGb?: number;
    simulatedRecordingStatus?: "RUNNING" | "DEGRADED" | "STOPPED";
    simulatedOfflineChannels?: number;
  }): Promise<{
    summary: NVRHealthSummary;
    events: InfrastructureEvent[];
    telemetry: InfrastructureTelemetry[];
  }> {
    const events: InfrastructureEvent[] = [];
    const telemetry: InfrastructureTelemetry[] = [];
    const now = new Date();

    const reachable = !options?.forceUnreachable;
    const storageUsed =
      options?.simulatedStorageUsedGb ?? this.nvr.storage_used_gb;
    const storageCapacity = this.nvr.storage_capacity_gb;
    const storageUtilPct = Math.min(
      100,
      Math.round((storageUsed / storageCapacity) * 100),
    );

    let storageHealth: NVRStorageHealth = "NORMAL";
    if (storageUtilPct >= 95) {
      storageHealth = "CRITICAL";
    } else if (storageUtilPct >= 85) {
      storageHealth = "WARNING";
    }

    const recordingStatus =
      options?.simulatedRecordingStatus ?? this.nvr.recording_service_status;
    const offlineChannels = options?.simulatedOfflineChannels ?? 0;
    const activeChannels = Math.max(
      0,
      this.nvr.configured_channels - offlineChannels,
    );

    // Event generation
    if (!reachable) {
      events.push({
        id: `nvr-ev-${this.nvr.asset_id}-${Date.now()}-unreachable`,
        organization_id: this.nvr.organization_id,
        asset_id: this.nvr.asset_id,
        event_type: "NVR_UNREACHABLE",
        severity: "CRITICAL",
        message: `NVR '${this.nvr.nvr_identity}' (${this.nvr.management_ip}) is network unreachable`,
        timestamp: now,
        source: "NVR_MONITOR",
        metric_name: "REACHABILITY",
        metric_value: false,
      });
    }

    if (reachable && storageHealth === "CRITICAL") {
      events.push({
        id: `nvr-ev-${this.nvr.asset_id}-${Date.now()}-stor-crit`,
        organization_id: this.nvr.organization_id,
        asset_id: this.nvr.asset_id,
        event_type: "NVR_STORAGE_CRITICAL",
        severity: "CRITICAL",
        message: `NVR '${this.nvr.nvr_identity}' storage critically exhausted: ${storageUtilPct}% used (${storageUsed}GB / ${storageCapacity}GB)`,
        timestamp: now,
        source: "NVR_MONITOR",
        metric_name: "STORAGE_UTILIZATION",
        metric_value: storageUtilPct,
      });
    } else if (reachable && storageHealth === "WARNING") {
      events.push({
        id: `nvr-ev-${this.nvr.asset_id}-${Date.now()}-stor-warn`,
        organization_id: this.nvr.organization_id,
        asset_id: this.nvr.asset_id,
        event_type: "NVR_STORAGE_WARNING",
        severity: "HIGH",
        message: `NVR '${this.nvr.nvr_identity}' storage utilization warning: ${storageUtilPct}% used (${storageUsed}GB / ${storageCapacity}GB)`,
        timestamp: now,
        source: "NVR_MONITOR",
        metric_name: "STORAGE_UTILIZATION",
        metric_value: storageUtilPct,
      });
    }

    if (reachable && recordingStatus === "STOPPED") {
      events.push({
        id: `nvr-ev-${this.nvr.asset_id}-${Date.now()}-rec-down`,
        organization_id: this.nvr.organization_id,
        asset_id: this.nvr.asset_id,
        event_type: "NVR_RECORDING_SERVICE_DOWN",
        severity: "HIGH",
        message: `NVR '${this.nvr.nvr_identity}' recording service has terminated unexpectedly`,
        timestamp: now,
        source: "NVR_MONITOR",
        metric_name: "RECORDING_SERVICE",
        metric_value: "STOPPED",
      });
    }

    if (reachable && offlineChannels > 0) {
      events.push({
        id: `nvr-ev-${this.nvr.asset_id}-${Date.now()}-chan-down`,
        organization_id: this.nvr.organization_id,
        asset_id: this.nvr.asset_id,
        event_type: "NVR_CHANNEL_DOWN",
        severity: "MEDIUM",
        message: `NVR '${this.nvr.nvr_identity}' has ${offlineChannels} camera channels offline`,
        timestamp: now,
        source: "NVR_MONITOR",
        metric_name: "OFFLINE_CHANNELS",
        metric_value: offlineChannels,
      });
    }

    // Telemetry metrics
    telemetry.push({
      id: `nvr-tel-${this.nvr.asset_id}-${Date.now()}-reach`,
      organization_id: this.nvr.organization_id,
      asset_id: this.nvr.asset_id,
      timestamp: now,
      collector_type: "NVR",
      metric_type: "REACHABILITY",
      metric_name: "nvr_reachable",
      value: reachable,
      status: reachable ? "OK" : "CRIT",
    });

    telemetry.push({
      id: `nvr-tel-${this.nvr.asset_id}-${Date.now()}-stor`,
      organization_id: this.nvr.organization_id,
      asset_id: this.nvr.asset_id,
      timestamp: now,
      collector_type: "NVR",
      metric_type: "NVR_STORAGE",
      metric_name: "nvr_storage_utilization_pct",
      value: storageUtilPct,
      status:
        storageHealth === "CRITICAL"
          ? "CRIT"
          : storageHealth === "WARNING"
            ? "WARN"
            : "OK",
      metadata: {
        capacity_gb: storageCapacity,
        used_gb: storageUsed,
      },
    });

    const summary: NVRHealthSummary = {
      asset_id: this.nvr.asset_id,
      organization_id: this.nvr.organization_id,
      nvr_identity: this.nvr.nvr_identity,
      reachable,
      storage_utilization_pct: storageUtilPct,
      storage_health: storageHealth,
      active_channels: activeChannels,
      offline_channels_count: offlineChannels,
      recording_service_status: recordingStatus,
      last_checked_at: now,
    };

    return { summary, events, telemetry };
  }
}
