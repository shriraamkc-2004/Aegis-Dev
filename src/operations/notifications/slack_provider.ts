/**
 * Aegis Enterprise Operations — Slack Notification Provider
 */

import type {
  NotificationProvider,
  NotificationPayload,
  NotificationResult,
} from "./provider_interface.js";
import { NotificationTemplates } from "./templates.js";

export class SlackProvider implements NotificationProvider {
  readonly type = "slack";

  validate(config: Record<string, any>): { valid: boolean; error?: string } {
    if (
      !config.webhook_url ||
      typeof config.webhook_url !== "string" ||
      !config.webhook_url.startsWith("http")
    ) {
      return { valid: false, error: "Valid Slack webhook URL is required" };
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
      channel_type: "slack",
      target,
      success: false,
      sent_at: new Date(),
    };

    try {
      const title = NotificationTemplates.getTitle(payload);
      const text = NotificationTemplates.getPlainText(payload);

      const body = {
        text: `*${title}*`,
        blocks: [
          {
            type: "section",
            text: {
              type: "mrkdwn",
              text: `*${title}*\n\`\`\`\n${text}\n\`\`\``,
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
            `Slack returned HTTP ${resp.status} ${resp.statusText}`,
          );
        }
        result.success = true;
        result.message_id = `slack-${payload.incident_id}-${Date.now()}`;
      } finally {
        clearTimeout(timeout);
      }
    } catch (err: any) {
      result.error = err.message || "Failed to dispatch Slack webhook";
    }

    return result;
  }
}
