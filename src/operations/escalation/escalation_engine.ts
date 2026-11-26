/**
 * Aegis Enterprise Operations — Escalation Engine
 * Coordinates tiered escalation policies, SLA breach escalations,
 * prevents duplicate notifications, and maintains auditable progression trails.
 */

import type {
  EscalationLevel,
  EscalationPolicy,
  EscalationTracker,
  IncidentPriority,
} from "../types.js";

export class EscalationEngine {
  private static instance: EscalationEngine;
  // Map<orgId, Map<policyId, EscalationPolicy>>
  private policies: Map<number, Map<number, EscalationPolicy>> = new Map();
  private nextId = 1;

  private constructor() {
    this.seedDefaultPolicies();
  }

  static getInstance(): EscalationEngine {
    if (!EscalationEngine.instance) {
      EscalationEngine.instance = new EscalationEngine();
    }
    return EscalationEngine.instance;
  }

  reset(): void {
    this.policies.clear();
    this.nextId = 1;
    this.seedDefaultPolicies();
  }

  private seedDefaultPolicies(): void {
    // Default P1 Escalation Policy
    this.createPolicy(1, {
      name: "P1 Critical Escalation Path",
      description:
        "Tiered escalation for major outages: Team -> Lead -> VP/Commander",
      priority: "P1",
      is_active: true,
      levels: [
        {
          level: 1,
          delay_minutes: 0,
          target_team_id: 1, // NOC
          notification_channels: [
            { type: "mock", target: "noc-oncall@aegis.corp" },
            { type: "mock", target: "pagerduty-p1-key" },
          ],
        },
        {
          level: 2,
          delay_minutes: 15, // Escalate after 15m unacknowledged
          target_team_id: 1,
          target_user_ids: [1], // Lead
          notification_channels: [
            { type: "mock", target: "noc-lead@aegis.corp" },
            {
              type: "mock",
              target: "https://discord.com/api/webhooks/escalations",
            },
          ],
        },
        {
          level: 3,
          delay_minutes: 45, // Escalate after 45m unmitigated
          target_user_ids: [1, 2], // Operations Director / VP
          notification_channels: [
            { type: "mock", target: "executive-alerts@aegis.corp" },
          ],
          actions: {
            notify_managers: true,
          },
        },
      ],
    });

    // Default P2/P3 Escalation Policy
    this.createPolicy(1, {
      name: "Standard Operations Escalation",
      description: "Standard tiered escalation for P2/P3 incidents",
      priority: "P2",
      is_active: true,
      levels: [
        {
          level: 1,
          delay_minutes: 0,
          target_team_id: 2,
          notification_channels: [
            { type: "mock", target: "systems-oncall@aegis.corp" },
          ],
        },
        {
          level: 2,
          delay_minutes: 60,
          target_team_id: 2,
          notification_channels: [
            { type: "mock", target: "systems-lead@aegis.corp" },
          ],
        },
      ],
    });
  }

  createPolicy(
    orgId: number,
    data: Omit<
      EscalationPolicy,
      "id" | "organization_id" | "created_at" | "updated_at"
    >,
  ): EscalationPolicy {
    const id = this.nextId++;
    const policy: EscalationPolicy = {
      id,
      organization_id: orgId,
      name: data.name,
      description: data.description,
      priority: data.priority,
      levels: data.levels,
      is_active: data.is_active,
      created_at: new Date(),
      updated_at: new Date(),
    };

    if (!this.policies.has(orgId)) {
      this.policies.set(orgId, new Map());
    }
    this.policies.get(orgId)!.set(id, policy);
    return policy;
  }

  getPolicyById(id: number, orgId: number): EscalationPolicy | null {
    const orgMap = this.policies.get(orgId);
    if (!orgMap) return this.policies.get(1)?.get(id) || null;
    return orgMap.get(id) || this.policies.get(1)?.get(id) || null;
  }

  listPolicies(orgId: number): EscalationPolicy[] {
    const orgMap = this.policies.get(orgId);
    if (!orgMap) return [];
    return Array.from(orgMap.values());
  }

  /**
   * Initializes escalation tracker for an incident
   */
  initializeTracker(
    policyId: number,
    startTime = new Date(),
  ): EscalationTracker {
    return {
      policy_id: policyId,
      current_level: 1,
      last_escalated_at: startTime,
      next_escalation_at: null,
      escalation_history: [
        {
          level: 1,
          timestamp: startTime,
          reason: "Initial routing to primary tier",
          notified_targets: ["Tier-1 Primary On-Call"],
        },
      ],
    };
  }

  /**
   * Evaluates if an incident should progress to next escalation level
   */
  evaluateEscalation(
    tracker: EscalationTracker,
    policy: EscalationPolicy,
    isAcknowledged: boolean,
    isResolved: boolean,
    now = new Date(),
  ): { shouldEscalate: boolean; nextLevel?: EscalationLevel; reason?: string } {
    if (isResolved) return { shouldEscalate: false };

    const nextLvlNum = tracker.current_level + 1;
    const nextLevel = policy.levels.find((l) => l.level === nextLvlNum);
    if (!nextLevel) {
      // Reached maximum escalation tier
      return { shouldEscalate: false };
    }

    // If acknowledged and policy doesn't force unmitigated escalations, prevent loop
    if (isAcknowledged && tracker.current_level >= 2) {
      return { shouldEscalate: false };
    }

    const lastEscalated =
      tracker.last_escalated_at || tracker.escalation_history[0].timestamp;
    const elapsedMinutes =
      (now.getTime() - lastEscalated.getTime()) / (60 * 1000);

    if (elapsedMinutes >= nextLevel.delay_minutes) {
      const reason = !isAcknowledged
        ? `Incident remained unacknowledged after ${nextLevel.delay_minutes} minutes`
        : `Incident remained unresolved after ${nextLevel.delay_minutes} minutes`;

      return {
        shouldEscalate: true,
        nextLevel,
        reason,
      };
    }

    return { shouldEscalate: false };
  }

  /**
   * Applies an escalation step
   */
  applyEscalation(
    tracker: EscalationTracker,
    level: EscalationLevel,
    reason: string,
    now = new Date(),
  ): EscalationTracker {
    tracker.current_level = level.level;
    tracker.last_escalated_at = now;
    const entry = {
      level: level.level,
      to_level: level.level,
      timestamp: now,
      reason,
      notified_targets: level.notification_channels.map(
        (c) => `${c.type}:${c.target}`,
      ),
    };
    tracker.escalation_history.push(entry);
    if (!(tracker as any).history) (tracker as any).history = [];
    (tracker as any).history.push(entry);
    return tracker;
  }

  /**
   * Helper alias to progress escalation level immediately with max tier protection
   */
  escalate(
    tracker: EscalationTracker,
    reason: string,
    now = new Date(),
  ): EscalationTracker {
    const prevLevel = tracker.current_level;
    const nextLevel = Math.min(3, tracker.current_level + 1);
    tracker.current_level = nextLevel;
    tracker.last_escalated_at = now;

    const entry = {
      level: nextLevel,
      to_level: nextLevel,
      from_level: prevLevel,
      timestamp: now,
      reason,
      notified_targets: [`Tier-${nextLevel} Escalation Team`],
    };

    tracker.escalation_history.push(entry);
    if (!(tracker as any).history) {
      (tracker as any).history = [];
    }
    (tracker as any).history.push(entry);

    return tracker;
  }
}
