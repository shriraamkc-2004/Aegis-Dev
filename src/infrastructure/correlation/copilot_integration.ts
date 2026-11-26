/**
 * Aegis Enterprise Infrastructure Correlation — AI Copilot Integration
 * Formats deterministic correlation outputs, blast radius assessments, and root cause
 * evidence trails into structured context consumable by the Aegis AI Copilot and ReAct agents.
 *
 * NOTE: Adheres strictly to Responsible AI controls. The deterministic correlation engine
 * provides observable ground truth; the AI explains and assists human analysts.
 */

import { CorrelationStore } from "./correlation_store.js";
import { DependencyGraphService } from "./dependency_graph_service.js";
import { BlastRadiusService } from "./blast_radius_service.js";
import type { CorrelatedInfrastructureIncident } from "./types.js";

export interface CopilotInfrastructureContext {
  incident_id: string;
  title: string;
  status: string;
  severity: string;
  probable_root_cause: {
    name: string;
    category: string;
    confidence_pct: number;
    confidence_level: string;
    evidence: string[];
  } | null;
  blast_radius: {
    total_affected_assets: number;
    critical_assets_affected: number;
    impact_level: string;
    categories_breakdown: Record<string, number>;
    affected_sites: string[];
  };
  failure_sequence_summary: string[];
  recovery_state: string;
  recommended_actions: string[];
}

export class CopilotInfrastructureBridge {
  /**
   * Retrieves structured context for an active or resolved correlated incident
   * to enrich AI Copilot prompt grounding.
   */
  static async getIncidentContext(
    incidentId: string,
    orgId: number,
  ): Promise<CopilotInfrastructureContext | null> {
    const store = CorrelationStore.getInstance();
    const incident = store.getIncident(incidentId, orgId);
    if (!incident) return null;

    const root = incident.primary_root_cause;
    const sites = incident.blast_radius.affected_locations.sites.map(
      (s) => s.name,
    );

    // Format failure sequence (first 5 and last 2 for brevity in LLM context)
    const failureTimeline = incident.timeline.filter((t) => !t.is_recovery);
    const recoveryTimeline = incident.timeline.filter((t) => t.is_recovery);

    const sequenceSummary: string[] = [];
    for (let i = 0; i < Math.min(6, failureTimeline.length); i++) {
      const item = failureTimeline[i];
      sequenceSummary.push(
        `[${item.timestamp.toISOString().slice(11, 19)}] ${item.asset_name}: ${item.event_type} (${item.message})`,
      );
    }
    if (failureTimeline.length > 6) {
      sequenceSummary.push(
        `... and ${failureTimeline.length - 6} more downstream asset failures.`,
      );
    }

    // Recommended Actions based on root cause type
    const actions: string[] = [];
    if (root) {
      if (
        root.asset_category === "SWITCH" ||
        root.asset_category === "NETWORK"
      ) {
        actions.push(
          `1. Verify physical power status and redundant PSU LEDs on ${root.asset_name}.`,
        );
        actions.push(
          `2. Check core optical transceivers and uplink interface status via out-of-band console.`,
        );
        actions.push(
          `3. Confirm spanning-tree protocol (STP) state and link aggregation groups (LAG).`,
        );
      } else if (root.asset_category === "SERVER") {
        actions.push(
          `1. Check out-of-band management (iDRAC/iLO) console for hardware alarms on ${root.asset_name}.`,
        );
        actions.push(
          `2. Inspect system load, memory pressure, and kernel watchdog logs.`,
        );
      } else {
        actions.push(
          `1. Test direct management reachability to ${root.asset_name}.`,
        );
      }
    } else {
      actions.push(
        "1. Investigate common distribution network paths between affected assets.",
      );
    }

    return {
      incident_id: incident.id,
      title: incident.title,
      status: incident.status,
      severity: incident.severity,
      probable_root_cause: root
        ? {
            name: root.asset_name,
            category: root.asset_category,
            confidence_pct: Math.round(root.confidence * 100),
            confidence_level: root.confidence_level,
            evidence: root.evidence,
          }
        : null,
      blast_radius: {
        total_affected_assets: incident.blast_radius.total_affected_assets,
        critical_assets_affected: incident.blast_radius.critical_asset_count,
        impact_level: incident.blast_radius.impact_level,
        categories_breakdown: incident.blast_radius.affected_by_category,
        affected_sites: sites.length > 0 ? sites : ["Default Site"],
      },
      failure_sequence_summary: sequenceSummary,
      recovery_state:
        recoveryTimeline.length > 0
          ? `${recoveryTimeline.length} asset(s) have confirmed recovery.`
          : "No recovery events observed.",
      recommended_actions: actions,
    };
  }

  /**
   * Generates a concise human-readable briefing for SecOps / NetOps chat summaries
   */
  static async generateIncidentBriefing(
    incidentId: string,
    orgId: number,
  ): Promise<string> {
    const ctx = await this.getIncidentContext(incidentId, orgId);
    if (!ctx) return "Incident not found.";

    const rootStr = ctx.probable_root_cause
      ? `${ctx.probable_root_cause.name} (${ctx.probable_root_cause.confidence_pct}% confidence, ${ctx.probable_root_cause.confidence_level})`
      : "Undetermined";

    return `
### AEGIS CORRELATED INCIDENT BRIEFING
**Title:** ${ctx.title}
**Status:** ${ctx.status} | **Severity:** ${ctx.severity}
**Probable Root Cause:** ${rootStr}
**Blast Radius:** ${ctx.blast_radius.total_affected_assets} total assets affected (${ctx.blast_radius.critical_assets_affected} CRITICAL).
**Impact Level:** ${ctx.blast_radius.impact_level}

**Evidence Highlights:**
${ctx.probable_root_cause?.evidence.map((e) => `- ${e}`).join("\n") || "- Multi-device correlation in progress."}

**Triage Recommendations:**
${ctx.recommended_actions.join("\n")}
    `.trim();
  }
}
