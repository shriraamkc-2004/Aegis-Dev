/**
 * Aegis Enterprise Operations — ServiceNow ITSM Provider
 * Integrates with ServiceNow Table API (/api/now/table/incident).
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

export class ServiceNowProvider implements ITSMProvider {
  readonly providerType: ITSMProviderType = "SERVICENOW";

  private getAuthHeader(config: ITSMIntegrationConfig): string {
    const username = config.auth_credentials.username || "";
    const password =
      config.auth_credentials.api_token ||
      config.auth_credentials.client_secret ||
      "";
    const creds = Buffer.from(`${username}:${password}`).toString("base64");
    return `Basic ${creds}`;
  }

  async healthCheck(config: ITSMIntegrationConfig): Promise<boolean> {
    try {
      const url = `${config.base_url.replace(/\/+$/, "")}/api/now/table/incident?sysparm_limit=1`;
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 5000);
      try {
        const resp = await fetch(url, {
          headers: {
            Authorization: this.getAuthHeader(config),
            Accept: "application/json",
          },
          signal: controller.signal,
        });
        return resp.ok;
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      return false;
    }
  }

  async createTicket(
    incident: EnrichedOperationalIncident,
    config: ITSMIntegrationConfig,
  ): Promise<ITSMTicketCreateResult> {
    try {
      const baseUrl = config.base_url.replace(/\/+$/, "");

      // Map Aegis Priority to ServiceNow Urgency/Impact (1=High, 2=Medium, 3=Low)
      const urgency =
        incident.priority === "P1"
          ? "1"
          : incident.priority === "P2"
            ? "2"
            : "3";
      const impact =
        incident.priority === "P1"
          ? "1"
          : incident.priority === "P2"
            ? "2"
            : "3";

      const shortDesc = `[Aegis ${incident.priority}] Incident #${incident.id}: ${incident.title}`;
      const desc = [
        `Incident ID: ${incident.id}`,
        `Severity: ${incident.severity} | Priority: ${incident.priority}`,
        `Source: ${incident.source_type}`,
        `Affected Assets: ${incident.affected_asset_count}`,
        incident.root_cause ? `Root Cause: ${incident.root_cause}` : "",
        `Detection Time: ${new Date(incident.detection_time).toISOString()}`,
        `Description: ${incident.description || "N/A"}`,
      ]
        .filter(Boolean)
        .join("\n");

      const body = {
        short_description: shortDesc.slice(0, 160),
        description: desc,
        urgency,
        impact,
        category: incident.source_type.toLowerCase(),
        contact_type: "monitoring",
      };

      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 8000);
      try {
        const resp = await fetch(`${baseUrl}/api/now/table/incident`, {
          method: "POST",
          headers: {
            Authorization: this.getAuthHeader(config),
            "Content-Type": "application/json",
            Accept: "application/json",
          },
          body: JSON.stringify(body),
          signal: controller.signal,
        });

        if (!resp.ok) {
          const errText = await resp.text();
          throw new Error(
            `ServiceNow API returned HTTP ${resp.status}: ${errText}`,
          );
        }

        const data: any = await resp.json();
        const sysId = data.result?.sys_id;
        const number = data.result?.number || sysId;
        const ticketUrl = `${baseUrl}/nav_to.do?uri=incident.do?sys_id=${sysId}`;

        return {
          success: true,
          ticket_id: number,
          ticket_url: ticketUrl,
          external_status: "New",
        };
      } finally {
        clearTimeout(timeout);
      }
    } catch (err: any) {
      return {
        success: false,
        error: err.message || "Failed to create ServiceNow incident",
      };
    }
  }

  async updateTicket(
    ticketId: string,
    updates: {
      status?: string;
      priority?: string;
      resolution?: string;
      work_notes?: string;
    },
    config: ITSMIntegrationConfig,
  ): Promise<ITSMTicketUpdateResult> {
    try {
      if (updates.work_notes) {
        await this.addComment(ticketId, updates.work_notes, config);
      }
      return { success: true, external_status: updates.status || "Updated" };
    } catch (err: any) {
      return { success: false, error: err.message };
    }
  }

  async addComment(
    ticketId: string,
    comment: string,
    config: ITSMIntegrationConfig,
  ): Promise<boolean> {
    try {
      const baseUrl = config.base_url.replace(/\/+$/, "");
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 6000);
      try {
        const resp = await fetch(
          `${baseUrl}/api/now/table/incident/${ticketId}`,
          {
            method: "PATCH",
            headers: {
              Authorization: this.getAuthHeader(config),
              "Content-Type": "application/json",
              Accept: "application/json",
            },
            body: JSON.stringify({ work_notes: comment }),
            signal: controller.signal,
          },
        );
        return resp.ok;
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      return false;
    }
  }

  async getTicketStatus(
    ticketId: string,
    config: ITSMIntegrationConfig,
  ): Promise<{ status: string; resolved: boolean; error?: string }> {
    try {
      const baseUrl = config.base_url.replace(/\/+$/, "");
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 6000);
      try {
        const resp = await fetch(
          `${baseUrl}/api/now/table/incident/${ticketId}?sysparm_fields=incident_state`,
          {
            headers: {
              Authorization: this.getAuthHeader(config),
              Accept: "application/json",
            },
            signal: controller.signal,
          },
        );

        if (!resp.ok) {
          throw new Error(`ServiceNow returned HTTP ${resp.status}`);
        }

        const data: any = await resp.json();
        const state = data.result?.incident_state;
        // 6 = Resolved, 7 = Closed
        const isResolved = state === "6" || state === "7";

        return { status: state || "Active", resolved: isResolved };
      } finally {
        clearTimeout(timeout);
      }
    } catch (err: any) {
      return { status: "Unknown", resolved: false, error: err.message };
    }
  }
}
