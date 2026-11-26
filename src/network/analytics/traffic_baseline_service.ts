/**
 * Aegis Network Baseline & Traffic Anomaly Detection Service
 * Evaluates deterministic statistical baselines (mean, variance, z-score)
 * and generates structured evidence for network anomalies.
 */

import { v4 as uuidv4 } from "uuid";
import type {
  NetworkAnomaly,
  NetworkFlow,
  InterfaceUtilizationMetrics,
  NetworkAnomalyType,
  NetworkAnomalyClassification,
} from "../types.js";

export interface BaselineEntry {
  key: string;
  count: number;
  mean: number;
  variance: number;
  min: number;
  max: number;
  lastUpdated: number;
}

export class TrafficBaselineService {
  // Key format: `${orgId}:${metricKey}`
  private static baselines: Map<string, BaselineEntry> = new Map();
  // Set of known (seen) IP pairs to detect new communication relationships
  private static observedPairs: Set<string> = new Set();
  private static anomalyHistory: NetworkAnomaly[] = [];

  public static reset(): void {
    this.baselines.clear();
    this.observedPairs.clear();
    this.anomalyHistory = [];
  }

  public static getAnomalies(
    orgId: number,
    limit: number = 50,
  ): NetworkAnomaly[] {
    return this.anomalyHistory
      .filter((a) => a.organization_id === orgId)
      .slice(-limit)
      .reverse();
  }

  /**
   * Updates statistical baseline using Welford's algorithm for online mean/variance.
   */
  public static recordMetricValue(
    orgId: number,
    metricKey: string,
    value: number,
  ): BaselineEntry {
    const key = `${orgId}:${metricKey}`;
    let entry = this.baselines.get(key);

    if (!entry) {
      entry = {
        key,
        count: 1,
        mean: value,
        variance: 0,
        min: value,
        max: value,
        lastUpdated: Date.now(),
      };
      this.baselines.set(key, entry);
      return entry;
    }

    entry.count++;
    const delta = value - entry.mean;
    entry.mean += delta / entry.count;
    const delta2 = value - entry.mean;
    entry.variance += (delta * delta2 - entry.variance) / entry.count;
    entry.min = Math.min(entry.min, value);
    entry.max = Math.max(entry.max, value);
    entry.lastUpdated = Date.now();

    return entry;
  }

  public static getBaseline(
    orgId: number,
    metricKey: string,
  ): BaselineEntry | undefined {
    return this.baselines.get(`${orgId}:${metricKey}`);
  }

  /**
   * Analyzes an interface sample for saturation or error anomalies.
   */
  public static evaluateInterfaceUtilization(
    metrics: InterfaceUtilizationMetrics,
  ): NetworkAnomaly[] {
    const anomalies: NetworkAnomaly[] = [];
    const baselineKey = `iface:${metrics.asset_id}:${metrics.interface_id}:util`;

    // 1. Interface Saturation Check (Utilization >= 95%)
    const maxUtil = Math.max(
      metrics.in_utilization_percent,
      metrics.out_utilization_percent,
    );
    this.recordMetricValue(metrics.organization_id, baselineKey, maxUtil);

    if (maxUtil >= 95) {
      const anomaly: NetworkAnomaly = {
        id: uuidv4(),
        organization_id: metrics.organization_id,
        anomaly_type: "INTERFACE_SATURATION",
        severity: maxUtil >= 98 ? "CRITICAL" : "HIGH",
        classification: "INFRASTRUCTURE_HEALTH",
        asset_id: metrics.asset_id,
        interface_id: metrics.interface_id,
        timestamp: metrics.timestamp,
        observed_value: maxUtil,
        baseline_value: 40,
        deviation_percent: Math.round(((maxUtil - 40) / 40) * 100),
        duration_seconds: 60,
        evidence: {
          interface_name: metrics.interface_name,
          in_bps: metrics.in_bps,
          out_bps: metrics.out_bps,
          speed_bps: metrics.speed_bps,
          in_utilization_percent: metrics.in_utilization_percent,
          out_utilization_percent: metrics.out_utilization_percent,
          reason: `Interface ${metrics.interface_name} reached ${maxUtil}% utilization, exceeding saturation threshold of 95%`,
        },
        possible_threat: "BANDWIDTH_EXHAUSTION",
        threat_confidence: 0.65,
      };
      anomalies.push(anomaly);
      this.anomalyHistory.push(anomaly);
    }

    // 2. High Error Rate Check (> 20 errors/sec)
    if (metrics.error_rate > 20) {
      const anomaly: NetworkAnomaly = {
        id: uuidv4(),
        organization_id: metrics.organization_id,
        anomaly_type: "HIGH_ERROR_RATE",
        severity: metrics.error_rate > 100 ? "CRITICAL" : "HIGH",
        classification: "INFRASTRUCTURE_HEALTH",
        asset_id: metrics.asset_id,
        interface_id: metrics.interface_id,
        timestamp: metrics.timestamp,
        observed_value: metrics.error_rate,
        baseline_value: 0,
        deviation_percent: 100,
        duration_seconds: 30,
        evidence: {
          interface_name: metrics.interface_name,
          error_rate: metrics.error_rate,
          in_errors: metrics.in_errors,
          out_errors: metrics.out_errors,
          reason: `Interface ${metrics.interface_name} experiencing excessive frame/packet errors (${metrics.error_rate} errors/sec)`,
        },
      };
      anomalies.push(anomaly);
      this.anomalyHistory.push(anomaly);
    }

    return anomalies;
  }

  /**
   * Analyzes an ingested flow or flow batch for traffic spikes and new relationships.
   */
  public static evaluateFlow(flow: NetworkFlow): NetworkAnomaly[] {
    const anomalies: NetworkAnomaly[] = [];
    const flowPairKey = `${flow.organization_id}:${flow.source_ip}->${flow.destination_ip}`;

    // 1. New Communication Relationship Detection
    if (!this.observedPairs.has(flowPairKey)) {
      this.observedPairs.add(flowPairKey);

      // Only flag if both are internal and haven't communicated before
      if (flow.direction === "INTERNAL") {
        const anomaly: NetworkAnomaly = {
          id: uuidv4(),
          organization_id: flow.organization_id,
          anomaly_type: "NEW_COMMUNICATION_RELATIONSHIP",
          severity: "MEDIUM",
          classification: "OPERATIONAL",
          source_ip: flow.source_ip,
          destination_ip: flow.destination_ip,
          asset_id: flow.source_asset_id ?? null,
          timestamp: flow.timestamp,
          observed_value: flow.bytes,
          baseline_value: 0,
          deviation_percent: 100,
          duration_seconds: Math.round(flow.flow_duration_ms / 1000) || 1,
          evidence: {
            source_ip: flow.source_ip,
            destination_ip: flow.destination_ip,
            protocol: flow.protocol,
            port: flow.destination_port,
            application: flow.application,
            reason: `First observed communication session between internal hosts ${flow.source_ip} and ${flow.destination_ip}`,
          },
        };
        anomalies.push(anomaly);
        this.anomalyHistory.push(anomaly);
      }
    }

    // 2. Traffic Spike Detection on Destination IP or Service
    const bps = Math.round(
      (flow.bytes * 8) / Math.max(0.1, flow.flow_duration_ms / 1000),
    );
    const baselineKey = `flow:${flow.destination_ip}:bps`;
    const baseline = this.getBaseline(flow.organization_id, baselineKey);

    if (baseline && baseline.count >= 5) {
      const stdDev = Math.sqrt(baseline.variance);
      // Spike condition: observed rate > mean + 3*stdDev (or stdDev 0) and deviation > 150%
      if (
        (stdDev === 0 || bps > baseline.mean + 3 * stdDev) &&
        bps > baseline.mean * 2.5
      ) {
        const deviationPct = Math.round(
          ((bps - baseline.mean) / (baseline.mean || 1)) * 100,
        );
        const anomaly: NetworkAnomaly = {
          id: uuidv4(),
          organization_id: flow.organization_id,
          anomaly_type: "TRAFFIC_SPIKE",
          severity: deviationPct > 500 ? "CRITICAL" : "HIGH",
          classification: "INFRASTRUCTURE_HEALTH",
          source_ip: flow.source_ip,
          destination_ip: flow.destination_ip,
          asset_id: flow.destination_asset_id ?? null,
          timestamp: flow.timestamp,
          observed_value: bps,
          baseline_value: Math.round(baseline.mean),
          deviation_percent: deviationPct,
          duration_seconds: Math.round(flow.flow_duration_ms / 1000) || 1,
          evidence: {
            destination_ip: flow.destination_ip,
            source_ip: flow.source_ip,
            observed_bps: bps,
            baseline_mean_bps: Math.round(baseline.mean),
            z_score: Math.round(((bps - baseline.mean) / stdDev) * 10) / 10,
            application: flow.application,
            reason: `Traffic to ${flow.destination_ip} spiked to ${Math.round(bps / 1000000)} Mbps (+${deviationPct}% over baseline)`,
          },
          possible_threat: "VOLUMETRIC_TRAFFIC_ANOMALY",
          threat_confidence: 0.7,
        };
        anomalies.push(anomaly);
        this.anomalyHistory.push(anomaly);
      }
    }

    this.recordMetricValue(flow.organization_id, baselineKey, bps);
    return anomalies;
  }
}
