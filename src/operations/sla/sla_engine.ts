/**
 * Aegis Enterprise Operations — SLA Engine
 * Manages configurable SLA policies, tracks Time to Acknowledge & Time to Resolve,
 * supports authorized pausing (with audited reasons), and emits SLA warnings/breaches.
 */

import type {
  IncidentPriority,
  SlaPauseReason,
  SlaPolicy,
  SlaTracker,
} from "../types.js";

export class SlaEngine {
  private static instance: SlaEngine;
  // Map<orgId, Map<priority, SlaPolicy>>
  private policies: Map<number, Map<IncidentPriority, SlaPolicy>> = new Map();
  private nextId = 1;

  private constructor() {
    this.seedDefaultPolicies();
  }

  static getInstance(): SlaEngine {
    if (!SlaEngine.instance) {
      SlaEngine.instance = new SlaEngine();
    }
    return SlaEngine.instance;
  }

  reset(): void {
    this.policies.clear();
    this.nextId = 1;
    this.seedDefaultPolicies();
  }

  private seedDefaultPolicies(): void {
    const defaults: {
      priority: IncidentPriority;
      ackMin: number;
      resMin: number;
      warnPct: number;
    }[] = [
      { priority: "P1", ackMin: 15, resMin: 60, warnPct: 75 },
      { priority: "P2", ackMin: 30, resMin: 240, warnPct: 75 },
      { priority: "P3", ackMin: 60, resMin: 480, warnPct: 75 },
      { priority: "P4", ackMin: 240, resMin: 1440, warnPct: 80 },
    ];

    for (const d of defaults) {
      this.createPolicy(1, {
        name: `Default ${d.priority} SLA Policy`,
        priority: d.priority,
        acknowledge_target_minutes: d.ackMin,
        resolve_target_minutes: d.resMin,
        warning_threshold_pct: d.warnPct,
        is_active: true,
      });
    }
  }

  createPolicy(
    orgId: number,
    data: Omit<
      SlaPolicy,
      "id" | "organization_id" | "created_at" | "updated_at"
    >,
  ): SlaPolicy {
    const id = this.nextId++;
    const policy: SlaPolicy = {
      id,
      organization_id: orgId,
      name: data.name,
      description: data.description,
      priority: data.priority,
      acknowledge_target_minutes: data.acknowledge_target_minutes,
      resolve_target_minutes: data.resolve_target_minutes,
      warning_threshold_pct: data.warning_threshold_pct,
      is_active: data.is_active,
      created_at: new Date(),
      updated_at: new Date(),
    };

    if (!this.policies.has(orgId)) {
      this.policies.set(orgId, new Map());
    }
    this.policies.get(orgId)!.set(data.priority, policy);
    return policy;
  }

  getPolicyForPriority(
    priority: IncidentPriority,
    orgId: number,
  ): SlaPolicy | null {
    const orgMap = this.policies.get(orgId);
    if (!orgMap) {
      // Fallback to Org 1 defaults
      return this.policies.get(1)?.get(priority) || null;
    }
    return orgMap.get(priority) || this.policies.get(1)?.get(priority) || null;
  }

  listPolicies(orgId: number): SlaPolicy[] {
    const orgMap = this.policies.get(orgId);
    if (!orgMap) return [];
    return Array.from(orgMap.values());
  }

  /**
   * Initializes a new SLA tracker for an incident
   */
  initializeTracker(
    priority: IncidentPriority,
    orgId: number,
    startTime = new Date(),
  ): SlaTracker {
    const policy = this.getPolicyForPriority(priority, orgId);
    const ackMin = policy ? policy.acknowledge_target_minutes : 30;
    const resMin = policy ? policy.resolve_target_minutes : 240;

    const targetAck = new Date(startTime.getTime() + ackMin * 60 * 1000);
    const targetResolve = new Date(startTime.getTime() + resMin * 60 * 1000);

    const tracker: SlaTracker = {
      policy_id: policy?.id,
      state: "RUNNING",
      started_at: startTime,
      acknowledged_at: null,
      resolved_at: null,
      paused_at: null,
      total_paused_ms: 0,
      pause_reason: null,
      target_ack_at: targetAck,
      target_resolve_at: targetResolve,
      ack_breached: false,
      resolve_breached: false,
      warning_sent: false,
    };

    // Attach convenience getters/properties for tests and UI
    (tracker as any).status = "ON_TRACK";
    (tracker as any).policy = {
      priority,
      acknowledge_minutes: ackMin,
      resolve_minutes: resMin,
      acknowledge_target_minutes: ackMin,
      resolve_target_minutes: resMin,
    };

    return tracker;
  }

  /**
   * Record operator acknowledgement
   */
  recordAcknowledgement(tracker: SlaTracker, ackTime = new Date()): SlaTracker {
    tracker.acknowledged_at = ackTime;
    if (ackTime > tracker.target_ack_at) {
      tracker.ack_breached = true;
    }
    if (tracker.state === "RUNNING") {
      tracker.state = "ACKNOWLEDGED";
    }
    (tracker as any).status =
      tracker.state === "ACKNOWLEDGED" ? "ON_TRACK" : tracker.state;
    (tracker as any).elapsed_acknowledge_seconds = Math.round(
      (ackTime.getTime() - tracker.started_at.getTime()) / 1000,
    );
    return tracker;
  }

  /**
   * Alias with alternate spelling
   */
  recordAcknowledgment(tracker: SlaTracker, ackTime = new Date()): SlaTracker {
    return this.recordAcknowledgement(tracker, ackTime);
  }

  /**
   * Record incident resolution
   */
  recordResolution(tracker: SlaTracker, resolveTime = new Date()): SlaTracker {
    tracker.resolved_at = resolveTime;
    if (resolveTime > tracker.target_resolve_at) {
      tracker.resolve_breached = true;
    }
    tracker.state = "RESOLVED";
    return tracker;
  }

  /**
   * Pause SLA clock with valid authorized reason
   */
  pauseSla(
    tracker: SlaTracker,
    reason: SlaPauseReason,
    pauseTime = new Date(),
  ): SlaTracker {
    if (tracker.state === "RESOLVED" || tracker.state === "PAUSED") {
      return tracker;
    }
    tracker.paused_at = pauseTime;
    tracker.pause_reason = reason;
    tracker.state = "PAUSED";
    (tracker as any).status = "PAUSED";
    return tracker;
  }

  /**
   * Resume paused SLA clock, extending target deadlines by the paused duration
   */
  resumeSla(tracker: SlaTracker, resumeTime = new Date()): SlaTracker {
    if (tracker.state !== "PAUSED" || !tracker.paused_at) {
      return tracker;
    }

    const pausedDuration = resumeTime.getTime() - tracker.paused_at.getTime();
    tracker.total_paused_ms += pausedDuration;
    tracker.paused_at = null;
    tracker.pause_reason = null;

    // Extend resolve deadline by paused duration
    tracker.target_resolve_at = new Date(
      tracker.target_resolve_at.getTime() + pausedDuration,
    );
    if (!tracker.acknowledged_at) {
      tracker.target_ack_at = new Date(
        tracker.target_ack_at.getTime() + pausedDuration,
      );
    }

    tracker.state = tracker.acknowledged_at ? "ACKNOWLEDGED" : "RUNNING";
    (tracker as any).status = "ON_TRACK";
    (tracker as any).total_paused_seconds = Math.round(
      tracker.total_paused_ms / 1000,
    );
    return tracker;
  }

  /**
   * Check status of SLA tracker at current timestamp
   */
  evaluateSla(
    tracker: SlaTracker,
    now = new Date(),
  ): {
    status: string;
    state: SlaTracker["state"];
    time_to_ack_remaining_ms: number;
    time_to_resolve_remaining_ms: number;
    is_warning: boolean;
    is_breached: boolean;
    resolve_breached: boolean;
    ack_breached: boolean;
  } {
    if (tracker.state === "RESOLVED") {
      return {
        status: "RESOLVED",
        state: "RESOLVED",
        time_to_ack_remaining_ms: 0,
        time_to_resolve_remaining_ms: 0,
        is_warning: false,
        is_breached: tracker.ack_breached || tracker.resolve_breached,
        resolve_breached: tracker.resolve_breached,
        ack_breached: tracker.ack_breached,
      };
    }

    // Freeze evaluation time if currently paused
    const effectiveNow =
      tracker.state === "PAUSED" && tracker.paused_at ? tracker.paused_at : now;

    // Time calculations
    const timeToAckRemaining = Math.max(
      0,
      tracker.target_ack_at.getTime() - effectiveNow.getTime(),
    );
    const timeToResolveRemaining = Math.max(
      0,
      tracker.target_resolve_at.getTime() - effectiveNow.getTime(),
    );

    // Check Ack breach
    if (!tracker.acknowledged_at && effectiveNow > tracker.target_ack_at) {
      tracker.ack_breached = true;
    }

    // Check Resolve breach
    if (!tracker.resolved_at && effectiveNow > tracker.target_resolve_at) {
      tracker.resolve_breached = true;
      tracker.state = "BREACHED";
    }

    // Warning evaluation: total duration vs remaining
    const totalDuration =
      tracker.target_resolve_at.getTime() - tracker.started_at.getTime();
    const elapsed =
      effectiveNow.getTime() -
      tracker.started_at.getTime() -
      tracker.total_paused_ms;
    const elapsedPct = totalDuration > 0 ? (elapsed / totalDuration) * 100 : 0;
    const isWarning = elapsedPct >= 75 && !tracker.resolve_breached;

    if (isWarning) {
      tracker.warning_sent = true;
    }

    const calculatedStatus = tracker.resolve_breached
      ? "BREACHED"
      : isWarning
        ? "WARNING"
        : tracker.state === "PAUSED"
          ? "PAUSED"
          : "ON_TRACK";

    (tracker as any).status = calculatedStatus;

    return {
      status: calculatedStatus,
      state: tracker.state,
      time_to_ack_remaining_ms: timeToAckRemaining,
      time_to_resolve_remaining_ms: timeToResolveRemaining,
      is_warning: isWarning,
      is_breached: tracker.ack_breached || tracker.resolve_breached,
      resolve_breached: tracker.resolve_breached,
      ack_breached: tracker.ack_breached,
    };
  }
}
