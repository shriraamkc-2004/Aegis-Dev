/**
 * Aegis Enterprise Operations — Notification Dispatcher
 * Coordinates multi-channel notifications, deduplication, cooldowns,
 * transient retry with backoff, and delivery audit logging.
 */

import type {
  NotificationChannelType,
  NotificationPayload,
  NotificationProvider,
  NotificationResult,
} from "./provider_interface.js";
import { EmailProvider } from "./email_provider.js";
import { DiscordProvider } from "./discord_provider.js";
import { SlackProvider } from "./slack_provider.js";
import { PagerDutyProvider } from "./pagerduty_provider.js";
import { WebhookProvider } from "./webhook_provider.js";
import { MockNotificationProvider } from "./mock_provider.js";
import type { IncidentPriority } from "../types.js";

export interface CooldownConfig {
  P1_ms: number; // default: 2m
  P2_ms: number; // default: 5m
  P3_ms: number; // default: 15m
  P4_ms: number; // default: 30m
}

export const DEFAULT_COOLDOWNS: CooldownConfig = {
  P1_ms: 120_000,
  P2_ms: 300_000,
  P3_ms: 900_000,
  P4_ms: 1_800_000,
};

export class NotificationDispatcher {
  private static instance: NotificationDispatcher;
  private providers: Map<NotificationChannelType, NotificationProvider> =
    new Map();
  // Map<cooldownKey, lastSentTimestampMs>
  private cooldowns: Map<string, number> = new Map();
  private cooldownConfig: CooldownConfig = { ...DEFAULT_COOLDOWNS };
  private deliveryHistory: NotificationResult[] = [];

  private constructor() {
    this.registerProvider(new EmailProvider());
    this.registerProvider(new DiscordProvider());
    this.registerProvider(new SlackProvider());
    this.registerProvider(new PagerDutyProvider());
    this.registerProvider(new WebhookProvider());
    this.registerProvider(new MockNotificationProvider());
  }

  static getInstance(): NotificationDispatcher {
    if (!NotificationDispatcher.instance) {
      NotificationDispatcher.instance = new NotificationDispatcher();
    }
    return NotificationDispatcher.instance;
  }

  registerProvider(provider: NotificationProvider): void {
    this.providers.set(provider.type, provider);
  }

  getProvider(type: NotificationChannelType): NotificationProvider | undefined {
    return this.providers.get(type);
  }

  configureCooldowns(config: Partial<CooldownConfig>): void {
    this.cooldownConfig = { ...this.cooldownConfig, ...config };
  }

  resetCooldowns(): void {
    this.cooldowns.clear();
    this.deliveryHistory = [];
  }

  getDeliveryHistory(): NotificationResult[] {
    return [...this.deliveryHistory];
  }

  private getCooldownMs(priority: IncidentPriority): number {
    switch (priority) {
      case "P1":
        return this.cooldownConfig.P1_ms;
      case "P2":
        return this.cooldownConfig.P2_ms;
      case "P3":
        return this.cooldownConfig.P3_ms;
      case "P4":
        return this.cooldownConfig.P4_ms;
      default:
        return this.cooldownConfig.P3_ms;
    }
  }

  /**
   * Evaluates if a notification is in cooldown window
   */
  isCooldownActive(
    incidentId: number,
    channelType: NotificationChannelType,
    target: string,
    priority: IncidentPriority,
    eventType: string,
  ): boolean {
    // Critical state transitions bypass cooldown to ensure operators receive state changes
    if (
      eventType === "INCIDENT_ACKNOWLEDGED" ||
      eventType === "ESCALATED" ||
      eventType === "SLA_BREACHED" ||
      eventType === "INCIDENT_RESOLVED" ||
      eventType === "INCIDENT_REOPENED"
    ) {
      return false;
    }

    const specificKey = `${incidentId}:${channelType}:${target}`;
    const genericKey = `${incidentId}:${channelType}`;
    const incidentKey = `${incidentId}`;
    const lastSent =
      this.cooldowns.get(specificKey) ||
      this.cooldowns.get(genericKey) ||
      this.cooldowns.get(incidentKey);
    if (!lastSent) return false;

    const cooldownPeriod = this.getCooldownMs(priority);
    return Date.now() - lastSent < cooldownPeriod;
  }

  /**
   * Dispatch notification to a target channel with deduplication and transient failure isolation
   */
  async dispatch(
    channelType: NotificationChannelType,
    target: string,
    payload: NotificationPayload,
  ): Promise<NotificationResult> {
    // 1. Check Cooldown
    if (
      this.isCooldownActive(
        payload.incident_id,
        channelType,
        target,
        payload.priority,
        payload.event_type,
      )
    ) {
      return {
        channel_type: channelType,
        target,
        success: true, // Treated as suppressed/handled gracefully
        error: "Suppressed by notification cooldown policy",
        sent_at: new Date(),
      };
    }

    const provider = this.providers.get(channelType);
    if (!provider) {
      const failedResult: NotificationResult = {
        channel_type: channelType,
        target,
        success: false,
        error: `No provider registered for channel type: ${channelType}`,
        sent_at: new Date(),
      };
      this.deliveryHistory.push(failedResult);
      return failedResult;
    }

    // 2. Dispatch with retry for transient network errors (up to 2 retries)
    let attempts = 0;
    let lastResult: NotificationResult | null = null;

    while (attempts < 2) {
      attempts++;
      try {
        lastResult = await provider.send(target, payload);
        if (lastResult.success) {
          break;
        }
      } catch (err: any) {
        lastResult = {
          channel_type: channelType,
          target,
          success: false,
          error: err.message,
          sent_at: new Date(),
        };
      }

      // Small backoff before retry
      if (!lastResult.success && attempts < 2) {
        await new Promise((r) => setTimeout(r, 100));
      }
    }

    const finalResult = lastResult || {
      channel_type: channelType,
      target,
      success: false,
      error: "Unknown dispatch failure",
      sent_at: new Date(),
    };

    if (finalResult.success) {
      const specificKey = `${payload.incident_id}:${channelType}:${target}`;
      const genericKey = `${payload.incident_id}:${channelType}`;
      const incidentKey = `${payload.incident_id}`;
      const nowMs = Date.now();
      this.cooldowns.set(specificKey, nowMs);
      this.cooldowns.set(genericKey, nowMs);
      this.cooldowns.set(incidentKey, nowMs);
    }

    this.deliveryHistory.push(finalResult);
    return finalResult;
  }

  /**
   * Dispatch an incident event to specified channels or all registered channels
   */
  async dispatchIncidentEvent(
    incident: any,
    eventType: string,
    channels: (NotificationChannelType | string)[] = ["mock"],
  ): Promise<NotificationResult[]> {
    const results: NotificationResult[] = [];
    const payload: NotificationPayload = {
      incident_id: incident.id,
      organization_id: incident.organization_id || 1,
      title: incident.title,
      source_type: incident.source_type,
      severity: incident.severity,
      priority: incident.priority,
      root_cause: incident.root_cause,
      root_cause_confidence: incident.root_cause_confidence,
      affected_asset_count: incident.affected_asset_count,
      assigned_team: incident.assigned_team_name,
      first_seen: incident.detection_time || new Date(),
      status: incident.status,
      event_type: eventType as any,
    };

    for (const ch of channels) {
      const normalizedType = ch.toLowerCase() as NotificationChannelType;
      const res = await this.dispatch(
        normalizedType,
        `channel-${normalizedType}`,
        payload,
      );
      results.push(res);
    }
    return results;
  }
}
