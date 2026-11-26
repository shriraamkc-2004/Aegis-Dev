/**
 * Aegis Enterprise Operations — Mock Notification Provider
 * Used for Demo Mode, integration testing, and offline operations verification.
 */

import type {
  NotificationProvider,
  NotificationPayload,
  NotificationResult,
} from "./provider_interface.js";

export class MockNotificationProvider implements NotificationProvider {
  readonly type = "mock";
  private sentNotifications: {
    target: string;
    payload: NotificationPayload;
    timestamp: Date;
  }[] = [];
  private shouldFail = false;
  private failErrorMessage = "Simulated mock provider network failure";

  validate(_config: Record<string, any>): { valid: boolean; error?: string } {
    return { valid: true };
  }

  async healthCheck(): Promise<boolean> {
    return !this.shouldFail;
  }

  setSimulatedFailure(fail: boolean, message?: string): void {
    this.shouldFail = fail;
    if (message) this.failErrorMessage = message;
  }

  setSimulateFailure(fail: boolean, message?: string): void {
    this.setSimulatedFailure(fail, message);
  }

  getSentNotifications(): {
    target: string;
    payload: NotificationPayload;
    timestamp: Date;
  }[] {
    return [...this.sentNotifications];
  }

  getSentPayloads(): NotificationPayload[] {
    return this.sentNotifications.map((n) => n.payload);
  }

  clear(): void {
    this.sentNotifications = [];
    this.shouldFail = false;
  }

  async send(
    target: string,
    payload: NotificationPayload,
  ): Promise<NotificationResult> {
    const sentAt = new Date();

    if (this.shouldFail) {
      return {
        channel_type: "mock",
        target,
        success: false,
        error: this.failErrorMessage,
        sent_at: sentAt,
      };
    }

    this.sentNotifications.push({ target, payload, timestamp: sentAt });

    return {
      channel_type: "mock",
      target,
      success: true,
      message_id: `mock-${payload.incident_id}-${this.sentNotifications.length}`,
      sent_at: sentAt,
    };
  }
}
