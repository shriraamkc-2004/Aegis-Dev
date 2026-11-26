/**
 * Aegis Enterprise Operations — PagerDuty Notification Provider
 * Integrates with PagerDuty Events API v2 for on-call alerting and escalation.
 */

import type {
  NotificationProvider,
  NotificationPayload,
  NotificationResult,
} from "./provider_interface.js";

export class PagerDutyProvider implements NotificationProvider {
  readonly type = "pagerduty";

  validate(config: Record<string, any>): { valid: boolean; error?: string } {
    if (!config.routing_key || typeof config.routing_key !== "string") {
      return { valid: false, error: "PagerDuty routing_key is required" };
    }
    return { valid: true };
  }

  async healthCheck(): Promise<boolean> {
    return true;
  }

  async send(
    target: string,
    payload: NotificationPayload,
  ): Promise<NotificationResult> {
    const result: NotificationResult = {
      channel_type: "pagerduty",
      target,
      success: false,
      sent_at: new Date(),
    };

    try {
      // Map Aegis event to PagerDuty action
      let eventAction = "trigger";
      if (payload.event_type === "INCIDENT_RESOLVED") {
        eventAction = "resolve";
      } else if (payload.event_type === "INCIDENT_ACKNOWLEDGED") {
        eventAction = "acknowledge";
      }

      const pdSeverity =
        payload.priority === "P1"
          ? "critical"
          : payload.priority === "P2"
            ? "error"
            : payload.priority === "P3"
              ? "warning"
              : "info";

      const body = {
        routing_key: target,
        event_action: eventAction,
        dedup_key: `aegis-incident-${payload.incident_id}`,
        payload: {
          summary: `[${payload.priority}] ${payload.title}`,
          source: `aegis-org-${payload.organization_id}`,
          severity: pdSeverity,
          component: payload.source_type,
          custom_details: {
            incident_id: payload.incident_id,
            priority: payload.priority,
            severity: payload.severity,
            status: payload.status,
            affected_assets: payload.affected_asset_count,
            root_cause: payload.root_cause,
            root_cause_confidence: payload.root_cause_confidence,
          },
        },
      };

      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 6000);
      try {
        const resp = await fetch("https://events.pagerduty.com/v2/enqueue", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
          signal: controller.signal,
        });

        if (!resp.ok) {
          throw new Error(`PagerDuty API returned HTTP ${resp.status}`);
        }
        result.success = true;
        result.message_id = `pd-${payload.incident_id}-${Date.now()}`;
      } finally {
        clearTimeout(timeout);
      }
    } catch (err: any) {
      result.error = err.message || "Failed to trigger PagerDuty event";
    }

    return result;
  }
}
