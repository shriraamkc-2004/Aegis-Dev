/**
 * Aegis Enterprise Infrastructure & Network Monitoring — Health State Engine
 * Evaluates telemetry against thresholds, computes dynamic health scores,
 * enforces hysteresis (consecutive failure/recovery counters), and provides
 * anti-storm flap protection.
 */

import type {
  InfrastructureTelemetry,
  InfrastructureEvent,
  MonitoringConfiguration,
  FlapState,
} from "./types.js";

export type HealthEvaluationResult = {
  health_state:
    "HEALTHY" | "DEGRADED" | "WARNING" | "CRITICAL" | "OFFLINE" | "UNKNOWN";
  health_score: number;
  reason: string;
  events_generated: InfrastructureEvent[];
  is_flapping: boolean;
};

interface AssetStateTracker {
  consecutive_failures: number;
  consecutive_successes: number;
  last_evaluated_state: string;
  flap_state: FlapState;
  active_alerts: Set<string>; // Dedup active alerts like "HIGH_CPU"
}

export class HealthStateEngine {
  private static instance: HealthStateEngine;
  private assetTrackers: Map<number, AssetStateTracker> = new Map();

  // Flap detection settings: max 3 state flips within 5 minutes (300,000 ms)
  private readonly FLAP_WINDOW_MS = 300_000;
  private readonly FLAP_THRESHOLD = 3;

  public static getInstance(): HealthStateEngine {
    if (!HealthStateEngine.instance) {
      HealthStateEngine.instance = new HealthStateEngine();
    }
    return HealthStateEngine.instance;
  }

  getFlapState(assetId: number) {
    return this.getTracker(assetId).flap_state;
  }

  private getTracker(assetId: number): AssetStateTracker {
    let tracker = this.assetTrackers.get(assetId);
    if (!tracker) {
      tracker = {
        consecutive_failures: 0,
        consecutive_successes: 0,
        last_evaluated_state: "UNKNOWN",
        flap_state: {
          asset_id: assetId,
          history: [],
          is_flapping: false,
          last_transition_time: 0,
        },
        active_alerts: new Set(),
      };
      this.assetTrackers.set(assetId, tracker);
    }
    return tracker;
  }

  /**
   * Reset tracking state (useful for test isolation)
   */
  reset(): void {
    this.assetTrackers.clear();
  }

  /**
   * Evaluates latest telemetry batch for an asset against configuration thresholds.
   */
  evaluateAssetHealth(
    arg1: any,
    arg2: any,
    telemetryBatch: InfrastructureTelemetry[],
  ): HealthEvaluationResult & {
    healthState: string;
    healthScore: number;
    events: InfrastructureEvent[];
  } {
    let config: MonitoringConfiguration;
    let asset: any;
    if (arg1.thresholds || arg1.icmp_interval_sec !== undefined) {
      config = arg1;
      asset = arg2;
    } else {
      asset = arg1;
      config = arg2;
    }
    const tracker = this.getTracker(asset.id);
    const now = Date.now();
    const generatedEvents: InfrastructureEvent[] = [];

    // Trackers for current sample batch
    let isReachable: boolean | null = null;
    let maxCpu: number | null = null;
    let maxMemory: number | null = null;
    let maxDisk: number | null = null;
    let maxLatency: number | null = null;
    let maxLoss: number | null = null;
    const downedInterfaces: string[] = [];
    const unavailablePorts: number[] = [];
    const failedServices: string[] = [];

    for (const t of telemetryBatch) {
      if (
        t.metric_type === "REACHABILITY" &&
        (t.metric_name === "device_reachability" ||
          t.metric_name === "server_heartbeat")
      ) {
        isReachable = t.value === 1 || t.value === true;
      } else if (t.metric_type === "CPU" && typeof t.value === "number") {
        maxCpu = maxCpu === null ? t.value : Math.max(maxCpu, t.value);
      } else if (t.metric_type === "MEMORY" && typeof t.value === "number") {
        maxMemory = maxMemory === null ? t.value : Math.max(maxMemory, t.value);
      } else if (t.metric_type === "DISK" && typeof t.value === "number") {
        maxDisk = maxDisk === null ? t.value : Math.max(maxDisk, t.value);
      } else if (t.metric_type === "LATENCY" && typeof t.value === "number") {
        maxLatency =
          maxLatency === null ? t.value : Math.max(maxLatency, t.value);
      } else if (
        t.metric_type === "PACKET_LOSS" &&
        typeof t.value === "number"
      ) {
        maxLoss = maxLoss === null ? t.value : Math.max(maxLoss, t.value);
      } else if (
        t.metric_type === "INTERFACE" &&
        t.metric_name.startsWith("interface_oper_status")
      ) {
        if (t.value === 0 || t.status === "CRIT") {
          downedInterfaces.push(t.metadata?.interface_name || t.metric_name);
        }
      } else if (t.metric_type === "TCP_PORT" && t.value === 0) {
        if (t.metadata?.port) unavailablePorts.push(t.metadata.port);
      } else if (t.metric_type === "SERVICE" && t.value === 0) {
        if (t.metadata?.service_name)
          failedServices.push(t.metadata.service_name);
      }
    }

    // ─── 1. Reachability & Hysteresis Evaluation ──────────────────────────────
    const failThresh = config.consecutive_failure_threshold || 3;
    const recovThresh = config.consecutive_recovery_threshold || 2;

    let computedState:
      "HEALTHY" | "DEGRADED" | "WARNING" | "CRITICAL" | "OFFLINE" | "UNKNOWN" =
      "HEALTHY";
    let score = 100.0;
    const reasons: string[] = [];

    if (isReachable === false) {
      tracker.consecutive_failures++;
      tracker.consecutive_successes = 0;

      if (tracker.consecutive_failures >= failThresh) {
        computedState = "OFFLINE";
        score = 0.0;
        reasons.push(
          `Device unreachable (${tracker.consecutive_failures} consecutive missed probes)`,
        );

        // Check if transition to OFFLINE warrants event
        if (
          tracker.last_evaluated_state !== "OFFLINE" &&
          !tracker.flap_state.is_flapping
        ) {
          generatedEvents.push({
            id: `evt-unreach-${asset.id}-${now}`,
            organization_id: config.organization_id,
            asset_id: asset.id,
            site_id: asset.site_id || null,
            event_type:
              asset.asset_category === "SERVER"
                ? "SERVER_UNREACHABLE"
                : "DEVICE_UNREACHABLE",
            severity: asset.criticality === "CRITICAL" ? "CRITICAL" : "HIGH",
            message: `${asset.name} is confirmed UNREACHABLE after ${tracker.consecutive_failures} failed probes`,
            timestamp: new Date(),
            source: "HEALTH_ENGINE",
            metric_name: "reachability",
            metric_value: 0,
            threshold_value: failThresh,
          });
        }
      } else {
        // Not yet confirmed outage: transient warning
        computedState = "WARNING";
        score = 50.0;
        reasons.push(
          `Missed probe (${tracker.consecutive_failures}/${failThresh} required for confirmed outage)`,
        );
      }
    } else if (isReachable === true) {
      tracker.consecutive_successes++;
      tracker.consecutive_failures = 0;

      if (tracker.last_evaluated_state === "OFFLINE") {
        if (tracker.consecutive_successes >= recovThresh) {
          computedState = "HEALTHY";
          score = 95.0;
          reasons.push("Device recovered and responding to probes");

          if (!tracker.flap_state.is_flapping) {
            generatedEvents.push({
              id: `evt-recov-${asset.id}-${now}`,
              organization_id: config.organization_id,
              asset_id: asset.id,
              site_id: asset.site_id || null,
              event_type:
                asset.asset_category === "SERVER"
                  ? "SERVER_RECOVERED"
                  : "DEVICE_RECOVERED",
              severity: "LOW",
              message: `${asset.name} has RECOVERED and is responding normally`,
              timestamp: new Date(),
              source: "HEALTH_ENGINE",
              metric_name: "reachability",
              metric_value: 1,
            });
          }
        } else {
          // Still in recovery confirmation
          computedState = "DEGRADED";
          score = 60.0;
          reasons.push(
            `Recovering (${tracker.consecutive_successes}/${recovThresh} confirmations)`,
          );
        }
      }
    }

    // ─── 2. Threshold Evaluation (when online) ───────────────────────────────
    if (computedState !== "OFFLINE" && isReachable !== false) {
      const thresholds = config.thresholds || {
        latency_warn_ms: 100,
        latency_crit_ms: 300,
        packet_loss_warn_pct: 10,
        packet_loss_crit_pct: 50,
        cpu_warn_pct: 80,
        cpu_crit_pct: 90,
        memory_warn_pct: 85,
        memory_crit_pct: 95,
        disk_warn_pct: 85,
        disk_crit_pct: 95,
      };

      // CPU check
      if (maxCpu !== null) {
        if (maxCpu >= thresholds.cpu_crit_pct) {
          computedState = "CRITICAL";
          score -= 30;
          reasons.push(
            `CPU critical at ${maxCpu.toFixed(1)}% (>= ${thresholds.cpu_crit_pct}%)`,
          );

          if (
            !tracker.active_alerts.has("HIGH_CPU") &&
            !tracker.flap_state.is_flapping
          ) {
            tracker.active_alerts.add("HIGH_CPU");
            generatedEvents.push({
              id: `evt-cpu-${asset.id}-${now}`,
              organization_id: config.organization_id,
              asset_id: asset.id,
              site_id: asset.site_id || null,
              event_type: "HIGH_CPU",
              severity: "HIGH",
              message: `High CPU utilization on ${asset.name}: ${maxCpu.toFixed(1)}%`,
              timestamp: new Date(),
              source: "HEALTH_ENGINE",
              metric_name: "cpu_utilization_pct",
              metric_value: maxCpu,
              threshold_value: thresholds.cpu_crit_pct,
            });
          }
        } else if (maxCpu >= thresholds.cpu_warn_pct) {
          if (computedState === "HEALTHY") computedState = "WARNING";
          score -= 15;
          reasons.push(`CPU warning at ${maxCpu.toFixed(1)}%`);
        } else {
          tracker.active_alerts.delete("HIGH_CPU");
        }
      }

      // Memory check
      if (maxMemory !== null) {
        if (maxMemory >= thresholds.memory_crit_pct) {
          computedState = "CRITICAL";
          score -= 30;
          reasons.push(`Memory critical at ${maxMemory.toFixed(1)}%`);

          if (
            !tracker.active_alerts.has("HIGH_MEMORY") &&
            !tracker.flap_state.is_flapping
          ) {
            tracker.active_alerts.add("HIGH_MEMORY");
            generatedEvents.push({
              id: `evt-mem-${asset.id}-${now}`,
              organization_id: config.organization_id,
              asset_id: asset.id,
              site_id: asset.site_id || null,
              event_type: "HIGH_MEMORY",
              severity: "HIGH",
              message: `High Memory utilization on ${asset.name}: ${maxMemory.toFixed(1)}%`,
              timestamp: new Date(),
              source: "HEALTH_ENGINE",
              metric_name: "memory_utilization_pct",
              metric_value: maxMemory,
              threshold_value: thresholds.memory_crit_pct,
            });
          }
        } else if (maxMemory >= thresholds.memory_warn_pct) {
          if (computedState === "HEALTHY") computedState = "WARNING";
          score -= 15;
          reasons.push(`Memory warning at ${maxMemory.toFixed(1)}%`);
        } else {
          tracker.active_alerts.delete("HIGH_MEMORY");
        }
      }

      // Disk check
      if (maxDisk !== null) {
        if (maxDisk >= thresholds.disk_crit_pct) {
          computedState = "CRITICAL";
          score -= 25;
          reasons.push(`Disk critical at ${maxDisk.toFixed(1)}%`);
          if (!tracker.active_alerts.has("HIGH_DISK")) {
            tracker.active_alerts.add("HIGH_DISK");
            generatedEvents.push({
              id: `evt-disk-${asset.id}-${now}`,
              organization_id: config.organization_id,
              asset_id: asset.id,
              site_id: asset.site_id || null,
              event_type: "HIGH_DISK",
              severity: "HIGH",
              message: `Disk storage exhausted on ${asset.name}: ${maxDisk.toFixed(1)}%`,
              timestamp: new Date(),
              source: "HEALTH_ENGINE",
              metric_name: "disk_utilization_pct",
              metric_value: maxDisk,
              threshold_value: thresholds.disk_crit_pct,
            });
          }
        }
      }

      // Latency & Packet loss check
      if (maxLatency !== null && maxLatency >= thresholds.latency_crit_ms) {
        if (computedState === "HEALTHY") computedState = "WARNING";
        score -= 20;
        reasons.push(`High latency (${maxLatency.toFixed(0)}ms)`);
      }
      if (maxLoss !== null && maxLoss >= thresholds.packet_loss_warn_pct) {
        if (computedState === "HEALTHY") computedState = "DEGRADED";
        score -= 25;
        reasons.push(`Packet loss (${maxLoss.toFixed(0)}%)`);
      }

      // Interfaces Down
      if (downedInterfaces.length > 0) {
        if (computedState === "HEALTHY") computedState = "WARNING";
        score -= 20 * downedInterfaces.length;
        reasons.push(`Interfaces down: ${downedInterfaces.join(", ")}`);

        for (const ifName of downedInterfaces) {
          const alertKey = `IF_DOWN_${ifName}`;
          if (!tracker.active_alerts.has(alertKey)) {
            tracker.active_alerts.add(alertKey);
            generatedEvents.push({
              id: `evt-ifdown-${asset.id}-${ifName}-${now}`,
              organization_id: config.organization_id,
              asset_id: asset.id,
              site_id: asset.site_id || null,
              event_type: "INTERFACE_DOWN",
              severity: "MEDIUM",
              message: `Interface ${ifName} on ${asset.name} is DOWN`,
              timestamp: new Date(),
              source: "HEALTH_ENGINE",
              metric_name: "interface_oper_status",
              metric_value: 0,
            });
          }
        }
      }

      // Services / TCP Ports Down
      if (failedServices.length > 0) {
        if (computedState === "HEALTHY") computedState = "DEGRADED";
        score -= 15 * failedServices.length;
        reasons.push(`Services failed: ${failedServices.join(", ")}`);
        for (const svc of failedServices) {
          if (!tracker.active_alerts.has(`SVC_${svc}`)) {
            tracker.active_alerts.add(`SVC_${svc}`);
            generatedEvents.push({
              id: `evt-svc-${asset.id}-${svc}-${now}`,
              organization_id: config.organization_id,
              asset_id: asset.id,
              site_id: asset.site_id || null,
              event_type: "SERVICE_DOWN",
              severity: "HIGH",
              message: `Service ${svc} on ${asset.name} is DOWN / FAILED`,
              timestamp: new Date(),
              source: "HEALTH_ENGINE",
              metric_name: "service_status",
              metric_value: 0,
            });
          }
        }
      }

      if (unavailablePorts.length > 0) {
        if (computedState === "HEALTHY") computedState = "DEGRADED";
        score -= 10 * unavailablePorts.length;
        reasons.push(`TCP ports closed: ${unavailablePorts.join(", ")}`);
      }
    }

    // ─── 3. Flap Detection & Hysteresis ──────────────────────────────────────
    if (
      computedState !== tracker.last_evaluated_state &&
      tracker.last_evaluated_state !== "UNKNOWN"
    ) {
      tracker.flap_state.history.push({ state: computedState, timestamp: now });
      tracker.flap_state.last_transition_time = now;

      // Filter history within sliding window
      const cutoff = now - this.FLAP_WINDOW_MS;
      tracker.flap_state.history = tracker.flap_state.history.filter(
        (h) => h.timestamp >= cutoff,
      );

      if (
        tracker.flap_state.history.length >= this.FLAP_THRESHOLD &&
        !tracker.flap_state.is_flapping
      ) {
        tracker.flap_state.is_flapping = true;
        generatedEvents.push({
          id: `evt-flap-${asset.id}-${now}`,
          organization_id: config.organization_id,
          asset_id: asset.id,
          site_id: asset.site_id || null,
          event_type: "DEVICE_FLAPPING",
          severity: "MEDIUM",
          message: `Flap detection triggered for ${asset.name}: ${tracker.flap_state.history.length} state flips detected in 5 minutes. Event alerts dampened.`,
          timestamp: new Date(),
          source: "HEALTH_ENGINE",
          metric_name: "flap_count",
          metric_value: tracker.flap_state.history.length,
        });
      }
    } else if (
      tracker.flap_state.is_flapping &&
      now - tracker.flap_state.last_transition_time > this.FLAP_WINDOW_MS
    ) {
      // Stabilized
      tracker.flap_state.is_flapping = false;
      tracker.flap_state.history = [];
    }

    tracker.last_evaluated_state = computedState;
    const finalScore = Math.max(0, Math.min(100, Math.round(score)));
    const finalReason =
      reasons.length > 0
        ? reasons.join("; ")
        : "All operational telemetry within nominal thresholds";

    return {
      health_state: computedState,
      health_score: finalScore,
      reason: finalReason,
      events_generated: generatedEvents,
      is_flapping: tracker.flap_state.is_flapping,
      healthState: computedState,
      healthScore: finalScore,
      events: generatedEvents,
    };
  }
}

export const healthStateEngine = HealthStateEngine.getInstance();
export const healthEngine = healthStateEngine;
export { HealthStateEngine as HealthEngine };
