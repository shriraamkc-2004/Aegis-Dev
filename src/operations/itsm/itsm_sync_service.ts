/**
 * Aegis Enterprise Operations — ITSM Synchronization Service
 * Manages tenant-scoped ITSM configurations, enforces idempotency keys,
 * handles bounded retries, and maintains bidirectional status synchronization.
 */

import type {
  EnrichedOperationalIncident,
  ExternalITSMTicket,
  ITSMIntegrationConfig,
  ITSMProviderType,
} from "../types.js";
import type { ITSMProvider } from "./itsm_provider.js";
import { JiraProvider } from "./jira_provider.js";
import { ServiceNowProvider } from "./servicenow_provider.js";
import { MockITSMProvider } from "./mock_itsm_provider.js";

export class ITSMSyncService {
  private static instance: ITSMSyncService;
  private providers: Map<ITSMProviderType, ITSMProvider> = new Map();
  // Map<orgId, ITSMIntegrationConfig[]>
  private configs: Map<number, ITSMIntegrationConfig[]> = new Map();
  // Idempotency cache: Map<idempotencyKey, ExternalITSMTicket>
  private idempotencyStore: Map<string, ExternalITSMTicket> = new Map();
  private nextConfigId = 1;

  private constructor() {
    this.registerProvider(new JiraProvider());
    this.registerProvider(new ServiceNowProvider());
    this.registerProvider(new MockITSMProvider());
    this.seedDefaultConfig();
  }

  static getInstance(): ITSMSyncService {
    if (!ITSMSyncService.instance) {
      ITSMSyncService.instance = new ITSMSyncService();
    }
    return ITSMSyncService.instance;
  }

  registerProvider(provider: ITSMProvider): void {
    this.providers.set(provider.providerType, provider);
  }

  getProvider(type: ITSMProviderType): ITSMProvider | undefined {
    return this.providers.get(type);
  }

  reset(): void {
    this.configs.clear();
    this.idempotencyStore.clear();
    this.nextConfigId = 1;
    const mock = this.providers.get("MOCK") as MockITSMProvider;
    if (mock) mock.clear();
    this.seedDefaultConfig();
  }

  private seedDefaultConfig(): void {
    // Org 1 Demo Mock ITSM configuration
    this.saveConfig(1, {
      provider: "MOCK",
      is_enabled: true,
      base_url: "https://jira.demo.aegis.corp",
      project_key: "AEGIS",
      issue_type: "Incident",
      auth_credentials: {
        username: "demo-analyst",
        api_token: "mock-token-demo",
      },
      field_mappings: {},
    });
  }

  saveConfig(
    orgId: number,
    data: Omit<
      ITSMIntegrationConfig,
      "id" | "organization_id" | "created_at" | "updated_at"
    >,
  ): ITSMIntegrationConfig {
    const id = this.nextConfigId++;
    const cfg: ITSMIntegrationConfig = {
      id,
      organization_id: orgId,
      provider: data.provider,
      is_enabled: data.is_enabled,
      base_url: data.base_url,
      project_key: data.project_key,
      issue_type: data.issue_type,
      auth_credentials: data.auth_credentials || {},
      field_mappings: data.field_mappings || {},
      created_at: new Date(),
      updated_at: new Date(),
    };

    const list = this.configs.get(orgId) || [];
    list.push(cfg);
    this.configs.set(orgId, list);
    return cfg;
  }

  listConfigs(orgId: number): ITSMIntegrationConfig[] {
    return [...(this.configs.get(orgId) || [])];
  }

  getActiveConfig(
    orgId: number,
    provider?: ITSMProviderType,
  ): ITSMIntegrationConfig | null {
    const list = this.configs.get(orgId) || this.configs.get(1) || [];
    if (provider) {
      return list.find((c) => c.provider === provider && c.is_enabled) || null;
    }
    return list.find((c) => c.is_enabled) || null;
  }

  /**
   * Idempotent Ticket Creation: Prevents creating duplicate tickets upon retries
   */
  async createTicketForIncident(
    incident: EnrichedOperationalIncident,
    providerType?: ITSMProviderType,
  ): Promise<ExternalITSMTicket | null> {
    const config = this.getActiveConfig(incident.organization_id, providerType);
    if (!config) return null;

    const provider = this.providers.get(config.provider);
    if (!provider) return null;

    // 1. Idempotency Check
    const idempotencyKey = `${incident.organization_id}:${incident.id}:${config.provider}:create`;
    const existing = this.idempotencyStore.get(idempotencyKey);
    if (existing && existing.sync_status === "SYNCED") {
      return existing;
    }

    // 2. Execute creation with bounded retry
    let attempts = 0;
    let createRes: any = null;

    while (attempts < 2) {
      attempts++;
      createRes = await provider.createTicket(incident, config);
      if (createRes.success) break;
      if (attempts < 2) {
        await new Promise((r) => setTimeout(r, 100));
      }
    }

    if (createRes.success && createRes.ticket_id) {
      const ticket: ExternalITSMTicket = {
        provider: config.provider,
        external_ticket_id: createRes.ticket_id,
        external_ticket_url: createRes.ticket_url || "",
        external_status: createRes.external_status || "OPEN",
        last_synced_at: new Date(),
        sync_status: "SYNCED",
        retry_count: attempts - 1,
        last_error: null,
      };

      this.idempotencyStore.set(idempotencyKey, ticket);
      incident.itsm_ticket = ticket;
      return ticket;
    } else {
      const failedTicket: ExternalITSMTicket = {
        provider: config.provider,
        external_ticket_id: "",
        external_ticket_url: "",
        external_status: "FAILED",
        last_synced_at: new Date(),
        sync_status: "FAILED",
        retry_count: attempts,
        last_error: createRes.error || "Failed to create ITSM ticket",
        last_sync_error: createRes.error || "Failed to create ITSM ticket",
      };

      incident.itsm_ticket = failedTicket;
      return failedTicket;
    }
  }

  /**
   * Synchronize resolution from Aegis to ITSM ticket
   */
  async syncResolutionToITSM(
    incident: EnrichedOperationalIncident,
    resolutionNote: string,
  ): Promise<boolean> {
    if (!incident.itsm_ticket || !incident.itsm_ticket.external_ticket_id) {
      return false;
    }

    const config = this.getActiveConfig(
      incident.organization_id,
      incident.itsm_ticket.provider,
    );
    if (!config) return false;

    const provider = this.providers.get(incident.itsm_ticket.provider);
    if (!provider) return false;

    try {
      const res = await provider.updateTicket(
        incident.itsm_ticket.external_ticket_id,
        {
          status: "RESOLVED",
          resolution: resolutionNote,
          work_notes: `Incident resolved in Aegis SOC: ${resolutionNote}`,
        },
        config,
      );

      if (res.success) {
        incident.itsm_ticket.external_status = "RESOLVED";
        incident.itsm_ticket.last_synced_at = new Date();
        incident.itsm_ticket.sync_status = "SYNCED";
        return true;
      } else {
        incident.itsm_ticket.sync_status = "FAILED";
        incident.itsm_ticket.last_error = res.error;
        return false;
      }
    } catch (err: any) {
      incident.itsm_ticket.sync_status = "FAILED";
      incident.itsm_ticket.last_error = err.message;
      return false;
    }
  }

  /**
   * Check external ticket status and synchronize back to Aegis
   */
  async pollAndSyncFromITSM(
    incident: EnrichedOperationalIncident,
  ): Promise<boolean> {
    if (!incident.itsm_ticket || !incident.itsm_ticket.external_ticket_id) {
      return false;
    }

    const config = this.getActiveConfig(
      incident.organization_id,
      incident.itsm_ticket.provider,
    );
    if (!config) return false;

    const provider = this.providers.get(incident.itsm_ticket.provider);
    if (!provider) return false;

    try {
      const statusRes = await provider.getTicketStatus(
        incident.itsm_ticket.external_ticket_id,
        config,
      );

      if (!statusRes.error) {
        incident.itsm_ticket.external_status = statusRes.status;
        incident.itsm_ticket.last_synced_at = new Date();
        incident.itsm_ticket.sync_status = "SYNCED";

        // If external ticket was marked resolved, mark Aegis incident resolved if not already
        if (
          statusRes.resolved &&
          incident.status !== "RESOLVED" &&
          incident.status !== "CLOSED"
        ) {
          incident.status = "RESOLVED";
          incident.resolved_at = new Date();
          incident.resolution = `Resolved via external ITSM ticket ${incident.itsm_ticket.external_ticket_id}`;
          return true;
        }
      }
      return false;
    } catch {
      return false;
    }
  }

  /**
   * Helper alias to sync incident to ITSM (creating or updating status)
   */
  async syncIncidentToITSM(
    incident: EnrichedOperationalIncident,
    providerType: ITSMProviderType = "MOCK",
  ): Promise<ExternalITSMTicket> {
    if (
      incident.status === "RESOLVED" &&
      incident.itsm_ticket?.external_ticket_id
    ) {
      await this.syncResolutionToITSM(
        incident,
        incident.resolution || "Resolved in Aegis",
      );
      return incident.itsm_ticket;
    }
    const ticket = await this.createTicketForIncident(incident, providerType);
    return (
      ticket || {
        provider: providerType,
        external_ticket_id: "",
        external_ticket_url: "",
        external_status: "FAILED",
        last_synced_at: new Date(),
        sync_status: "FAILED",
        retry_count: 0,
        last_error: "Could not create or retrieve ITSM ticket",
      }
    );
  }
}
