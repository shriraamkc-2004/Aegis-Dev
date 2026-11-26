/**
 * Aegis Enterprise Operations — Deterministic Priority Calculator
 * Calculates incident priority (P1, P2, P3, P4) based on observable factors:
 * - Asset Criticality
 * - Affected Asset Count
 * - Blast Radius Impact Score (0–100)
 * - Security Severity
 * - Infrastructure Category (Network Core, Datacenter, Endpoint)
 */

import type {
  IncidentPriority,
  IncidentSeverity,
  IncidentSourceType,
} from "./types.js";

export interface PriorityEvaluationContext {
  severity: IncidentSeverity;
  source_type: IncidentSourceType;
  blast_radius_score?: number;
  total_affected_assets: number;
  critical_asset_count?: number;
  high_asset_count?: number;
  is_root_critical?: boolean;
}

export class PriorityCalculator {
  /**
   * Deterministically calculates priority:
   * - P1 (Critical Outage):
   *     - Severity CRITICAL AND (Blast Radius >= 75 OR critical assets >= 1 OR affected assets >= 25)
   *     - Root Core Backbone failure
   * - P2 (Major Incident):
   *     - Severity HIGH AND (Blast Radius >= 40 OR affected assets >= 10 OR high asset count >= 1)
   *     - Severity CRITICAL with localized blast radius (< 25)
   * - P3 (Moderate Impact):
   *     - Severity MEDIUM OR Blast Radius 15–39 OR affected assets 2–9
   * - P4 (Minor / Informational):
   *     - Severity LOW or INFO, single isolated asset with low/medium criticality
   */
  static calculate(ctx: PriorityEvaluationContext): {
    priority: IncidentPriority;
    score: number; // 0 - 100
    rationale: string;
  } {
    const sev = ctx.severity.toUpperCase() as IncidentSeverity;
    const blastScore = ctx.blast_radius_score ?? 0;
    const affectedCount = ctx.total_affected_assets;
    const critCount = ctx.critical_asset_count ?? 0;
    const highCount = ctx.high_asset_count ?? 0;

    // Numerical base points
    let points = 0;

    // 1. Severity weight (0–35)
    switch (sev) {
      case "CRITICAL":
        points += 35;
        break;
      case "HIGH":
        points += 25;
        break;
      case "MEDIUM":
        points += 15;
        break;
      case "LOW":
        points += 5;
        break;
      default:
        points += 2;
    }

    // 2. Blast Radius weight (0–30)
    // Scales linearly with blast radius impact score (0–100)
    points += Math.min(30, Math.round(blastScore * 0.3));

    // 3. Asset Count weight (0–20)
    if (affectedCount >= 50) points += 20;
    else if (affectedCount >= 20) points += 15;
    else if (affectedCount >= 10) points += 10;
    else if (affectedCount >= 2) points += 5;
    else points += 1;

    // 4. Critical Asset count weight (0–15)
    if (ctx.is_root_critical) points += 10;
    if (critCount > 0) points += Math.min(10, critCount * 5);
    else if (highCount > 0) points += Math.min(5, highCount * 2);

    // Final priority classification
    let priority: IncidentPriority;
    let rationale = "";

    if (
      points >= 75 ||
      (sev === "CRITICAL" &&
        (critCount > 0 || affectedCount >= 25 || blastScore >= 70))
    ) {
      priority = "P1";
      rationale = `P1 Critical Outage: Score ${points}/100. Severity: ${sev}, Affected Assets: ${affectedCount}, Critical Assets: ${critCount}, Blast Score: ${blastScore}`;
    } else if (
      points >= 50 ||
      (sev === "HIGH" && (affectedCount >= 5 || blastScore >= 35)) ||
      sev === "CRITICAL"
    ) {
      priority = "P2";
      rationale = `P2 Major Incident: Score ${points}/100. Severity: ${sev}, Affected Assets: ${affectedCount}, Blast Score: ${blastScore}`;
    } else if (points >= 25 || affectedCount >= 2) {
      priority = "P3";
      rationale = `P3 Moderate Incident: Score ${points}/100. Severity: ${sev}, Affected Assets: ${affectedCount}`;
    } else {
      priority = "P4";
      rationale = `P4 Low Impact / Informational: Score ${points}/100. Severity: ${sev}, Affected Assets: ${affectedCount}`;
    }

    return { priority, score: Math.min(100, points), rationale };
  }

  /**
   * Convenience alias returning just the calculated priority
   */
  static calculatePriority(ctx: any): IncidentPriority {
    const evaluationCtx: PriorityEvaluationContext = {
      severity: ctx.severity || "MEDIUM",
      source_type: ctx.source_type || "SYSTEM",
      blast_radius_score: ctx.blast_radius_score,
      total_affected_assets:
        ctx.affected_asset_count ?? ctx.total_affected_assets ?? 1,
      critical_asset_count:
        ctx.critical_assets_affected ?? ctx.critical_asset_count ?? 0,
      high_asset_count: ctx.high_asset_count ?? 0,
      is_root_critical: ctx.is_root_critical,
    };
    return PriorityCalculator.calculate(evaluationCtx).priority;
  }
}
