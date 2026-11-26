/**
 * Aegis Enterprise Infrastructure Monitoring — Event Bridge
 * Bridges Infrastructure Events into the existing Aegis Event Pipeline:
 * 1. Persists events to TelemetryEvent table (PostgreSQL or Demo In-Memory)
 * 2. Emits events onto the global Aegis EventBus ("infrastructure_event" & "telemetry_ingress")
 * 3. Maintains a bounded in-memory event buffer for fast API queries and SOC displays
 */

import { eventBus } from "../../event_bus.js";
import {
  getPrismaClient,
  isPostgresConnected,
} from "../../saas/prisma_client.js";
import type { InfrastructureEvent } from "./types.js";

// Bounded in-memory buffer for recent infrastructure events (per org)
const MAX_BUFFERED_EVENTS = 500;

export class InfrastructureEventBridge {
  private static instance: InfrastructureEventBridge;
  private recentEvents: Map<number, InfrastructureEvent[]> = new Map();

  private constructor() {}

  public static getInstance(): InfrastructureEventBridge {
    if (!InfrastructureEventBridge.instance) {
      InfrastructureEventBridge.instance = new InfrastructureEventBridge();
    }
    return InfrastructureEventBridge.instance;
  }

  /**
   * Publishes an infrastructure event to the Aegis event layer:
   * - Stores in local ring buffer
   * - Emits onto eventBus
   * - Persists into PostgreSQL telemetry_events (if connected)
   */
  async publishEvent(event: InfrastructureEvent): Promise<void> {
    const orgId = event.organization_id;

    // 1. In-memory buffer management (O(1) prepend, trim to capacity)
    if (!this.recentEvents.has(orgId)) {
      this.recentEvents.set(orgId, []);
    }
    const buffer = this.recentEvents.get(orgId)!;
    buffer.unshift(event);
    if (buffer.length > MAX_BUFFERED_EVENTS) {
      buffer.length = MAX_BUFFERED_EVENTS;
    }

    // 2. Publish to Aegis EventBus for real-time subscribers & Copilot
    eventBus.publish("infrastructure_event", event);
    eventBus.publish("telemetry_ingress", {
      event_type: event.event_type,
      source: `infrastructure:${event.source}`,
      severity: event.severity.toLowerCase(),
      category: "INFRASTRUCTURE",
      timestamp: Math.floor(event.timestamp.getTime() / 1000),
      organization_id: event.organization_id,
      asset_id: event.asset_id,
      message: event.message,
      raw_data: event.raw_data || {},
    });

    // 3. Persist to PostgreSQL telemetry_events if connected
    try {
      const connected = await isPostgresConnected();
      if (connected) {
        const prisma = getPrismaClient();
        await prisma.telemetryEvent.create({
          data: {
            organization_id: event.organization_id,
            asset_id: event.asset_id,
            interface_id: event.interface_id ?? null,
            site_id: event.site_id ?? null,
            event_type: event.event_type.slice(0, 100),
            source: `infrastructure:${event.source.slice(0, 240)}`,
            severity: event.severity.toLowerCase(),
            category: "INFRASTRUCTURE",
            message: event.message,
            timestamp: event.timestamp,
            raw_data: {
              ...(event.raw_data || {}),
              metric_name: event.metric_name,
              metric_value: event.metric_value,
              threshold_value: event.threshold_value,
            },
          },
        });
      }
    } catch (err: any) {
      // Never crash on persistence failure; log warning and degrade gracefully
      console.warn(
        `[InfrastructureEventBridge] Failed to persist event to DB: ${err.message}`,
      );
    }
  }

  /**
   * Publish multiple events in batch
   */
  async publishEvents(events: InfrastructureEvent[]): Promise<void> {
    for (const ev of events) {
      await this.publishEvent(ev);
    }
  }

  /**
   * Retrieves recent buffered infrastructure events for an organization
   */
  getRecentEvents(options: {
    orgId: number;
    assetId?: number;
    eventType?: string;
    severity?: string;
    limit?: number;
  }): InfrastructureEvent[] {
    const { orgId, assetId, eventType, severity, limit = 50 } = options;
    const buffer = this.recentEvents.get(orgId) || [];

    let filtered = buffer;
    if (assetId !== undefined) {
      filtered = filtered.filter((e) => e.asset_id === assetId);
    }
    if (eventType) {
      filtered = filtered.filter((e) => e.event_type === eventType);
    }
    if (severity) {
      filtered = filtered.filter((e) => e.severity === severity.toUpperCase());
    }

    return filtered.slice(0, limit);
  }

  /**
   * Reset buffers (useful for test isolation)
   */
  reset(): void {
    this.recentEvents.clear();
  }
}

export const eventBridge = InfrastructureEventBridge.getInstance();
