/**
 * Aegis Enterprise Operations — Notification Templates
 * Unified template generators for all operational events across channels.
 */

import type { NotificationPayload } from "./provider_interface.js";

export class NotificationTemplates {
  static getTitle(payload: NotificationPayload): string {
    const icon =
      payload.priority === "P1"
        ? "🚨"
        : payload.priority === "P2"
          ? "⚠️"
          : "ℹ️";
    switch (payload.event_type) {
      case "INCIDENT_CREATED":
        return `${icon} [${payload.priority}] Incident #${payload.incident_id}: ${payload.title}`;
      case "INCIDENT_ACKNOWLEDGED":
        return `👀 [${payload.priority}] Incident #${payload.incident_id} Acknowledged`;
      case "SLA_WARNING":
        return `⏳ [SLA WARNING] [${payload.priority}] Incident #${payload.incident_id} Approaching Breach`;
      case "SLA_BREACHED":
        return `🔥 [SLA BREACHED] [${payload.priority}] Incident #${payload.incident_id} Breached SLA Target`;
      case "ESCALATED":
        return `⚡ [ESCALATION] [${payload.priority}] Incident #${payload.incident_id} Escalated`;
      case "INCIDENT_RESOLVED":
        return `✅ [RESOLVED] [${payload.priority}] Incident #${payload.incident_id}: ${payload.title}`;
      case "INCIDENT_REOPENED":
        return `🔄 [REOPENED] [${payload.priority}] Incident #${payload.incident_id}: ${payload.title}`;
      default:
        return `[${payload.priority}] Incident #${payload.incident_id}: ${payload.title}`;
    }
  }

  static getPlainText(payload: NotificationPayload): string {
    const lines = [
      NotificationTemplates.getTitle(payload),
      "──────────────────────────────────────────────",
      `Status:       ${payload.status}`,
      `Priority:     ${payload.priority} | Severity: ${payload.severity}`,
      `Source:       ${payload.source_type}`,
      `Affected:     ${payload.affected_asset_count} assets`,
    ];

    if (payload.assigned_team) {
      lines.push(`Assigned:     ${payload.assigned_team}`);
    }

    if (payload.root_cause) {
      const conf = payload.root_cause_confidence
        ? ` (${Math.round(payload.root_cause_confidence * 100)}% confidence)`
        : "";
      lines.push(`Root Cause:   ${payload.root_cause}${conf}`);
    }

    if (payload.impact_summary) {
      lines.push(`Impact:       ${payload.impact_summary}`);
    }

    lines.push(`First Seen:   ${new Date(payload.first_seen).toISOString()}`);
    if (payload.action_url) {
      lines.push(`View in SOC:  ${payload.action_url}`);
    }

    return lines.join("\n");
  }

  static getHtml(payload: NotificationPayload): string {
    const title = NotificationTemplates.getTitle(payload);
    const badgeColor =
      payload.priority === "P1"
        ? "#e11d48"
        : payload.priority === "P2"
          ? "#f97316"
          : "#3b82f6";

    return `
      <div style="font-family: Arial, sans-serif; background-color: #0f172a; color: #f8fafc; padding: 20px; border-radius: 8px;">
        <div style="display: flex; align-items: center; margin-bottom: 12px;">
          <span style="background-color: ${badgeColor}; color: white; padding: 4px 8px; border-radius: 4px; font-weight: bold; margin-right: 8px;">
            ${payload.priority}
          </span>
          <h2 style="margin: 0; font-size: 18px; color: #ffffff;">${title}</h2>
        </div>
        <table style="width: 100%; border-collapse: collapse; margin-top: 15px; color: #94a3b8;">
          <tr><td style="padding: 6px 0; width: 140px;">Status:</td><td style="color: #f8fafc;">${payload.status}</td></tr>
          <tr><td style="padding: 6px 0;">Severity:</td><td style="color: #f8fafc;">${payload.severity}</td></tr>
          <tr><td style="padding: 6px 0;">Source Type:</td><td style="color: #f8fafc;">${payload.source_type}</td></tr>
          <tr><td style="padding: 6px 0;">Affected Assets:</td><td style="color: #f8fafc;">${payload.affected_asset_count}</td></tr>
          ${payload.root_cause ? `<tr><td style="padding: 6px 0;">Root Cause:</td><td style="color: #38bdf8;">${payload.root_cause}</td></tr>` : ""}
          ${payload.assigned_team ? `<tr><td style="padding: 6px 0;">Assigned Team:</td><td style="color: #f8fafc;">${payload.assigned_team}</td></tr>` : ""}
        </table>
        ${payload.action_url ? `<div style="margin-top: 20px;"><a href="${payload.action_url}" style="background-color: #2563eb; color: white; padding: 8px 16px; text-decoration: none; border-radius: 4px; font-weight: bold;">Open in Aegis SOC</a></div>` : ""}
      </div>
    `;
  }
}
