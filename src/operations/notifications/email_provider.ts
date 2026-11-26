/**
 * Aegis Enterprise Operations — Email Notification Provider
 */

import type {
  NotificationProvider,
  NotificationPayload,
  NotificationResult,
} from "./provider_interface.js";
import { NotificationTemplates } from "./templates.js";
import { sendAlertEmail } from "../../services/email_service.js";

export class EmailProvider implements NotificationProvider {
  readonly type = "email";

  validate(config: Record<string, any>): { valid: boolean; error?: string } {
    if (
      !config.email_recipients ||
      !Array.isArray(config.email_recipients) ||
      config.email_recipients.length === 0
    ) {
      return {
        valid: false,
        error: "At least one recipient email address is required",
      };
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
      channel_type: "email",
      target,
      success: false,
      sent_at: new Date(),
    };

    try {
      const title = NotificationTemplates.getTitle(payload);
      const text = NotificationTemplates.getPlainText(payload);

      await sendAlertEmail({
        to: target,
        orgName: `Organization #${payload.organization_id}`,
        severity: payload.severity,
        title,
        diagnosis: text,
        incidentId: payload.incident_id,
      });

      result.success = true;
      result.message_id = `email-${payload.incident_id}-${Date.now()}`;
    } catch (err: any) {
      result.error = err.message || "Failed to send email alert";
    }

    return result;
  }
}
