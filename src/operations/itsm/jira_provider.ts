/**
 * Aegis Enterprise Operations — Atlassian Jira ITSM Provider
 * Integrates with Jira Cloud / Jira Data Center REST API v2/v3.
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

export class JiraProvider implements ITSMProvider {
  readonly providerType: ITSMProviderType = "JIRA";

  private getAuthHeader(config: ITSMIntegrationConfig): string {
    const username = config.auth_credentials.username || "";
    const token = config.auth_credentials.api_token || "";
    const creds = Buffer.from(`${username}:${token}`).toString("base64");
    return `Basic ${creds}`;
  }

  async healthCheck(config: ITSMIntegrationConfig): Promise<boolean> {
    try {
      const url = `${config.base_url.replace(/\/+$/, "")}/rest/api/2/myself`;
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
      const projectKey = config.project_key || "SEC";
      const issueType = config.issue_type || "Incident";

      // Map Aegis priority to Jira priority
      const priorityName =
        incident.priority === "P1"
          ? "Highest"
          : incident.priority === "P2"
            ? "High"
            : incident.priority === "P3"
              ? "Medium"
              : "Low";

      const summary = `[Aegis ${incident.priority}] Incident #${incident.id}: ${incident.title}`;
      const description = [
        `*Incident ID:* ${incident.id}`,
        `*Severity:* ${incident.severity} | *Priority:* ${incident.priority}`,
        `*Source:* ${incident.source_type}`,
        `*Affected Assets:* ${incident.affected_asset_count}`,
        incident.root_cause ? `*Root Cause:* ${incident.root_cause}` : "",
        incident.assigned_team_name
          ? `*Assigned Team:* ${incident.assigned_team_name}`
          : "",
        `*Detection Time:* ${new Date(incident.detection_time).toISOString()}`,
        `*Details:* ${incident.description || "N/A"}`,
      ]
        .filter(Boolean)
        .join("\n");

      const body = {
        fields: {
          project: { key: projectKey },
          summary: summary.slice(0, 255),
          description,
          issuetype: { name: issueType },
          priority: { name: priorityName },
          labels: [
            "aegis-incident",
            `priority-${incident.priority.toLowerCase()}`,
            incident.source_type.toLowerCase(),
          ],
        },
      };

      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 8000);
      try {
        const resp = await fetch(`${baseUrl}/rest/api/2/issue`, {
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
          throw new Error(`Jira API returned HTTP ${resp.status}: ${errText}`);
        }

        const data: any = await resp.json();
        const ticketKey = data.key;
        const ticketUrl = `${baseUrl}/browse/${ticketKey}`;

        return {
          success: true,
          ticket_id: ticketKey,
          ticket_url: ticketUrl,
          external_status: "Open",
        };
      } finally {
        clearTimeout(timeout);
      }
    } catch (err: any) {
      return {
        success: false,
        error: err.message || "Failed to create Jira issue",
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
      const baseUrl = config.base_url.replace(/\/+$/, "");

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
          `${baseUrl}/rest/api/2/issue/${ticketId}/comment`,
          {
            method: "POST",
            headers: {
              Authorization: this.getAuthHeader(config),
              "Content-Type": "application/json",
              Accept: "application/json",
            },
            body: JSON.stringify({ body: comment }),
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
          `${baseUrl}/rest/api/2/issue/${ticketId}?fields=status`,
          {
            headers: {
              Authorization: this.getAuthHeader(config),
              Accept: "application/json",
            },
            signal: controller.signal,
          },
        );

        if (!resp.ok) {
          throw new Error(`Jira returned HTTP ${resp.status}`);
        }

        const data: any = await resp.json();
        const statusName = data.fields?.status?.name || "Unknown";
        const isResolved =
          statusName.toLowerCase() === "done" ||
          statusName.toLowerCase() === "resolved" ||
          statusName.toLowerCase() === "closed";

        return { status: statusName, resolved: isResolved };
      } finally {
        clearTimeout(timeout);
      }
    } catch (err: any) {
      return { status: "Unknown", resolved: false, error: err.message };
    }
  }
}
