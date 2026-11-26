/**
 * Aegis Enterprise Operations — ITSM Provider Interface
 * Abstraction for enterprise service desk and ticketing systems (Jira, ServiceNow, Mock).
 */

import type {
  EnrichedOperationalIncident,
  ExternalITSMTicket,
  ITSMIntegrationConfig,
  ITSMProviderType,
} from "../types.js";

export interface ITSMTicketCreateResult {
  success: boolean;
  ticket_id?: string;
  ticket_url?: string;
  external_status?: string;
  error?: string;
}

export interface ITSMTicketUpdateResult {
  success: boolean;
  external_status?: string;
  error?: string;
}

export interface ITSMProvider {
  readonly providerType: ITSMProviderType;

  healthCheck(config: ITSMIntegrationConfig): Promise<boolean>;

  createTicket(
    incident: EnrichedOperationalIncident,
    config: ITSMIntegrationConfig,
  ): Promise<ITSMTicketCreateResult>;

  updateTicket(
    ticketId: string,
    updates: {
      status?: string;
      priority?: string;
      resolution?: string;
      work_notes?: string;
    },
    config: ITSMIntegrationConfig,
  ): Promise<ITSMTicketUpdateResult>;

  addComment(
    ticketId: string,
    comment: string,
    config: ITSMIntegrationConfig,
  ): Promise<boolean>;

  getTicketStatus(
    ticketId: string,
    config: ITSMIntegrationConfig,
  ): Promise<{ status: string; resolved: boolean; error?: string }>;
}
