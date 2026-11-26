/**
 * Aegis Enterprise SIEM — UEBA Longitudinal Behavioral Profiler
 *
 * Maintains historical behavioral baselines for users and host entities.
 * Modulates raw anomaly scores by comparing current telemetry against longitudinal
 * normal envelopes (operating hours, event velocity, typical source subnets).
 *
 * Dampens routine administrative actions and escalates uncharacteristic off-hours activity.
 */

import { getPrismaClient, isPostgresConnected } from "../saas/prisma_client.js";

export interface EntityMetrics {
  event_count: number;
  mean_rate: number;
  variance: number;
  typical_hours: number[]; // 0 - 23 UTC hours
  known_sources: string[];
  last_updated: string;
}

export interface BehavioralEvaluation {
  entity_identifier: string;
  is_anomalous: boolean;
  modulation_factor: number; // 0.3 (highly expected) to 2.5 (severe deviation)
  risk_score: number;
  reasons: string[];
}

export class UebaProfiler {
  private static entityCache = new Map<string, EntityMetrics>();

  /**
   * Evaluates incoming entity behavior against established longitudinal baseline.
   */
  public static evaluateEntity(
    organizationId: number,
    entityIdentifier: string,
    eventTime: Date = new Date(),
    sourceIp: string = "",
  ): BehavioralEvaluation {
    const key = `${organizationId}:${entityIdentifier.toLowerCase().trim()}`;
    const metrics = this.entityCache.get(key);
    const currentHour = eventTime.getUTCHours();
    const reasons: string[] = [];
    let modulationFactor = 1.0;
    let riskScore = 0.1;

    if (!metrics || metrics.event_count < 5) {
      // Warm-up period / newly observed entity
      return {
        entity_identifier: entityIdentifier,
        is_anomalous: false,
        modulation_factor: 1.0,
        risk_score: 0.2,
        reasons: ["Entity in baseline calibration period"],
      };
    }

    // 1. Check temporal operating hours
    const operatesInHour = metrics.typical_hours.includes(currentHour);
    if (!operatesInHour) {
      modulationFactor *= 1.8;
      riskScore += 0.35;
      reasons.push(
        `Activity outside normal operating window (${currentHour}:00 UTC)`,
      );
    } else {
      modulationFactor *= 0.7; // Routine expected hour dampens score
    }

    // 2. Check source subnet familiarity
    if (sourceIp && metrics.known_sources.length > 0) {
      const sourceSubnet = sourceIp.split(".").slice(0, 3).join(".");
      const subnetMatched = metrics.known_sources.some((s) =>
        s.startsWith(sourceSubnet),
      );
      if (!subnetMatched) {
        modulationFactor *= 1.5;
        riskScore += 0.3;
        reasons.push(`Unrecognized source subnet (${sourceIp})`);
      }
    }

    // Cap boundaries
    modulationFactor = Math.min(Math.max(modulationFactor, 0.3), 2.5);
    riskScore = Math.min(Math.max(riskScore, 0.0), 1.0);

    return {
      entity_identifier: entityIdentifier,
      is_anomalous: riskScore >= 0.6,
      modulation_factor: parseFloat(modulationFactor.toFixed(2)),
      risk_score: parseFloat(riskScore.toFixed(2)),
      reasons,
    };
  }

  /**
   * Ingests observed normal activity into entity profile.
   */
  public static recordEntityActivity(
    organizationId: number,
    entityIdentifier: string,
    eventTime: Date = new Date(),
    sourceIp?: string,
  ): void {
    const key = `${organizationId}:${entityIdentifier.toLowerCase().trim()}`;
    const current = this.entityCache.get(key) || {
      event_count: 0,
      mean_rate: 1.0,
      variance: 0.1,
      typical_hours: [8, 9, 10, 11, 12, 13, 14, 15, 16, 17], // default workday baseline
      known_sources: [],
      last_updated: new Date().toISOString(),
    };

    current.event_count += 1;
    const hour = eventTime.getUTCHours();
    if (!current.typical_hours.includes(hour)) {
      current.typical_hours.push(hour);
      current.typical_hours.sort((a, b) => a - b);
    }

    if (sourceIp && !current.known_sources.includes(sourceIp)) {
      current.known_sources.push(sourceIp);
      if (current.known_sources.length > 20) {
        current.known_sources.shift();
      }
    }

    current.last_updated = new Date().toISOString();
    this.entityCache.set(key, current);
  }

  /**
   * Synchronize entity baseline state to database asynchronously.
   */
  public static async flushToDatabase(
    organizationId: number,
    entityIdentifier: string,
  ): Promise<void> {
    const key = `${organizationId}:${entityIdentifier.toLowerCase().trim()}`;
    const metrics = this.entityCache.get(key);
    if (!metrics) return;

    if (await isPostgresConnected()) {
      try {
        const prisma = getPrismaClient();
        await prisma.entityProfile.upsert({
          where: {
            organization_id_entity_identifier: {
              organization_id: organizationId,
              entity_identifier: entityIdentifier.trim(),
            },
          },
          create: {
            organization_id: organizationId,
            entity_identifier: entityIdentifier.trim(),
            entity_type: "USER",
            baseline_metrics: JSON.stringify(metrics),
            risk_score: 0.1,
            last_active: new Date(),
          },
          update: {
            baseline_metrics: JSON.stringify(metrics),
            last_active: new Date(),
          },
        });
      } catch (err: any) {
        console.warn(`[UebaProfiler] Flush error: ${err.message}`);
      }
    }
  }
}
