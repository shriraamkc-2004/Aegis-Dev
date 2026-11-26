/**
 * Aegis Enterprise Operations — Discord Notification Provider
 */

import type {
  NotificationProvider,
  NotificationPayload,
  NotificationResult,
} from "./provider_interface.js";
import { NotificationTemplates } from "./templates.js";

export class DiscordProvider implements NotificationProvider {
  readonly type = "discord";

  validate(config: Record<string, any>): { valid: boolean; error?: string } {
    if (
      !config.webhook_url ||
      typeof config.webhook_url !== "string" ||
      !config.webhook_url.startsWith("http")
    ) {
      return { valid: false, error: "Valid Discord webhook URL is required" };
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
      channel_type: "discord",
      target,
      success: false,
      sent_at: new Date(),
    };

    try {
      const color =
        payload.priority === "P1"
          ? 0xe11d48 // Red
          : payload.priority === "P2"
            ? 0xf97316 // Orange
            : payload.priority === "P3"
              ? 0x3b82f6 // Blue
              : 0x10b981; // Green

      const title = NotificationTemplates.getTitle(payload);

      const fields = [
        { name: "Status", value: payload.status, inline: true },
        { name: "Priority", value: payload.priority, inline: true },
        { name: "Severity", value: payload.severity, inline: true },
        { name: "Source", value: payload.source_type, inline: true },
        {
          name: "Affected Assets",
          value: String(payload.affected_asset_count),
          inline: true,
        },
      ];

      if (payload.assigned_team) {
        fields.push({
          name: "Assigned Team",
          value: payload.assigned_team,
          inline: true,
        });
      }

      if (payload.root_cause) {
        const conf = payload.root_cause_confidence
          ? ` (${Math.round(payload.root_cause_confidence * 100)}%)`
          : "";
        fields.push({
          name: "Probable Root Cause",
          value: `${payload.root_cause}${conf}`,
          inline: false,
        });
      }

      const body = {
        embeds: [
          {
            title,
            description:
              payload.impact_summary ||
              "Operational incident notification from Aegis SOC platform.",
            color,
            fields,
            timestamp: payload.first_seen.toISOString(),
            footer: {
              text: `Aegis Incident Operations • Org #${payload.organization_id}`,
            },
          },
        ],
      };

      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 6000);
      try {
        const resp = await fetch(target, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
          signal: controller.signal,
        });

        if (!resp.ok) {
          throw new Error(
            `Discord returned HTTP ${resp.status} ${resp.statusText}`,
          );
        }
        result.success = true;
        result.message_id = `discord-${payload.incident_id}-${Date.now()}`;
      } finally {
        clearTimeout(timeout);
      }
    } catch (err: any) {
      result.error = err.message || "Failed to dispatch Discord webhook";
    }

    return result;
  }
}
