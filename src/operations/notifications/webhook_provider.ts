/**
 * Aegis Enterprise Operations — Generic Webhook Notification Provider
 */

import type {
  NotificationProvider,
  NotificationPayload,
  NotificationResult,
} from "./provider_interface.js";

export class WebhookProvider implements NotificationProvider {
  readonly type = "webhook";

  validate(config: Record<string, any>): { valid: boolean; error?: string } {
    if (
      !config.webhook_url ||
      typeof config.webhook_url !== "string" ||
      !config.webhook_url.startsWith("http")
    ) {
      return { valid: false, error: "Valid HTTP(S) webhook URL is required" };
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
      channel_type: "webhook",
      target,
      success: false,
      sent_at: new Date(),
    };

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 6000);
      try {
        const resp = await fetch(target, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "User-Agent": "Aegis-SOC-Webhook/1.0",
          },
          body: JSON.stringify(payload),
          signal: controller.signal,
        });

        if (!resp.ok) {
          throw new Error(`Webhook target returned HTTP ${resp.status}`);
        }
        result.success = true;
        result.message_id = `webhook-${payload.incident_id}-${Date.now()}`;
      } finally {
        clearTimeout(timeout);
      }
    } catch (err: any) {
      result.error = err.message || "Failed to dispatch webhook payload";
    }

    return result;
  }
}
