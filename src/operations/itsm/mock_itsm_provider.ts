/**
 * Aegis Enterprise Operations — Mock ITSM Provider
 * Simulates Jira & ServiceNow for Demo Mode, unit testing, and failure scenarios.
 */

import type {
  EnrichedOperationalIncident,
  ITSMIntegrationConfig,
  ITSMProviderType,
} from "../types.js";
import type {
  ITSMProvider,
  ITSMTicketCreateResult,
  ITSMTicketUpdateResult,
} from "./itsm_provider.js";

interface MockTicket {
  ticket_id: string;
  incident_id: number;
  title: string;
  priority: string;
  status: string;
  comments: string[];
  resolved: boolean;
  created_at: Date;
  updated_at: Date;
}

export class MockITSMProvider implements ITSMProvider {
  readonly providerType: ITSMProviderType = "MOCK";
  private tickets: Map<string, MockTicket> = new Map();
  private nextId = 1001;
  private shouldFail = false;
  private failErrorMessage = "Simulated mock ITSM failure (HTTP 503)";

  clear(): void {
    this.tickets.clear();
    this.nextId = 1001;
    this.shouldFail = false;
  }

  setSimulatedFailure(fail: boolean, message?: string): void {
    this.shouldFail = fail;
    if (message) this.failErrorMessage = message;
  }

  setSimulateFailure(fail: boolean, message?: string): void {
    this.setSimulatedFailure(fail, message);
  }

  getCreatedTickets(): MockTicket[] {
    return Array.from(this.tickets.values());
  }

  getTicketById(id: string): MockTicket | undefined {
    return this.tickets.get(id);
  }

  async healthCheck(_config: ITSMIntegrationConfig): Promise<boolean> {
    return !this.shouldFail;
  }

  async createTicket(
    incident: EnrichedOperationalIncident,
    _config: ITSMIntegrationConfig,
  ): Promise<ITSMTicketCreateResult> {
    if (this.shouldFail) {
      return { success: false, error: this.failErrorMessage };
    }

    const ticketId = `AEGIS-${this.nextId++}`;
    const ticketUrl = `https://jira.demo.aegis.corp/browse/${ticketId}`;

    const mockTicket: MockTicket = {
      ticket_id: ticketId,
      incident_id: incident.id,
      title: incident.title,
      priority: incident.priority,
      status: "OPEN",
      comments: [],
      resolved: false,
      created_at: new Date(),
      updated_at: new Date(),
    };

    this.tickets.set(ticketId, mockTicket);

    return {
      success: true,
      ticket_id: ticketId,
      ticket_url: ticketUrl,
      external_status: "OPEN",
    };
  }

  async updateTicket(
    ticketId: string,
    updates: {
      status?: string;
      priority?: string;
      resolution?: string;
      work_notes?: string;
    },
    _config: ITSMIntegrationConfig,
  ): Promise<ITSMTicketUpdateResult> {
    if (this.shouldFail) {
      return { success: false, error: this.failErrorMessage };
    }

    const ticket = this.tickets.get(ticketId);
    if (!ticket) {
      return {
        success: false,
        error: `Ticket ${ticketId} not found in mock store`,
      };
    }

    if (updates.status) ticket.status = updates.status;
    if (updates.priority) ticket.priority = updates.priority;
    if (updates.work_notes) ticket.comments.push(updates.work_notes);
    if (updates.resolution) {
      ticket.resolved = true;
      ticket.status = "RESOLVED";
      ticket.comments.push(`Resolved: ${updates.resolution}`);
    }
    ticket.updated_at = new Date();

    return { success: true, external_status: ticket.status };
  }

  async addComment(
    ticketId: string,
    comment: string,
    _config: ITSMIntegrationConfig,
  ): Promise<boolean> {
    if (this.shouldFail) return false;
    const ticket = this.tickets.get(ticketId);
    if (!ticket) return false;
    ticket.comments.push(comment);
    ticket.updated_at = new Date();
    return true;
  }

  async getTicketStatus(
    ticketId: string,
    _config: ITSMIntegrationConfig,
  ): Promise<{ status: string; resolved: boolean; error?: string }> {
    if (this.shouldFail) {
      return {
        status: "Unknown",
        resolved: false,
        error: this.failErrorMessage,
      };
    }

    const ticket = this.tickets.get(ticketId);
    if (!ticket) {
      return {
        status: "Unknown",
        resolved: false,
        error: `Ticket ${ticketId} not found`,
      };
    }

    return { status: ticket.status, resolved: ticket.resolved };
  }
}
