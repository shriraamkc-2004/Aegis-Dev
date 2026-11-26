/**
 * Aegis Enterprise Operations — Notification Provider Abstraction
 * Common contract for all notification channels (Email, Discord, Slack, PagerDuty, Webhook, Mock).
 * Guarantees provider isolation so failure of one channel never affects other channels or Aegis.
 */

import type {
  IncidentPriority,
  IncidentSeverity,
  IncidentSourceType,
} from "../types.js";

export type NotificationChannelType =
  "email" | "discord" | "slack" | "pagerduty" | "webhook" | "mock";

export interface NotificationPayload {
  incident_id: number;
  organization_id: number;
  title: string;
  source_type: IncidentSourceType;
  severity: IncidentSeverity;
  priority: IncidentPriority;
  root_cause?: string;
  root_cause_confidence?: number;
  impact_summary?: string;
  affected_asset_count: number;
  assigned_team?: string;
  first_seen: Date;
  status: string;
  event_type:
    | "INCIDENT_CREATED"
    | "INCIDENT_UPDATED"
    | "INCIDENT_ACKNOWLEDGED"
    | "SLA_WARNING"
    | "SLA_BREACHED"
    | "ESCALATED"
    | "INCIDENT_RESOLVED"
    | "INCIDENT_REOPENED";
  action_url?: string;
  metadata?: Record<string, any>;
}

export interface NotificationResult {
  channel_type: NotificationChannelType;
  target: string;
  success: boolean;
  message_id?: string;
  error?: string;
  sent_at: Date;
}

export interface NotificationProvider {
  readonly type: NotificationChannelType;
  send(
    target: string,
    payload: NotificationPayload,
  ): Promise<NotificationResult>;
  validate(config: Record<string, any>): { valid: boolean; error?: string };
  healthCheck(): Promise<boolean>;
}
