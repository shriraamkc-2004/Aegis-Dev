/**
 * Aegis Enterprise Operations — Team Service
 * Manages tenant-scoped operational teams, memberships, and technical capabilities
 * for incident ownership and automated alert routing.
 */

import type { OperationalTeam, TeamCapability } from "../types.js";

export class TeamService {
  private static instance: TeamService;
  // Map<orgId, Map<teamId, OperationalTeam>>
  private teams: Map<number, Map<number, OperationalTeam>> = new Map();
  private nextId = 1;

  private constructor() {
    this.seedDefaultTeams();
  }

  static getInstance(): TeamService {
    if (!TeamService.instance) {
      TeamService.instance = new TeamService();
    }
    return TeamService.instance;
  }

  reset(): void {
    this.teams.clear();
    this.nextId = 1;
    this.seedDefaultTeams();
  }

  private seedDefaultTeams(): void {
    // Default teams for Org 1 (Demo & Primary)
    this.createTeam(1, {
      name: "Network Operations Center (NOC)",
      description:
        "Primary network engineering team responsible for switches, routers, and uplinks.",
      capabilities: ["NETWORK", "INFRASTRUCTURE"],
      member_user_ids: [1, 2],
      lead_user_id: 1,
      notification_channel_ids: [],
    });

    this.createTeam(1, {
      name: "Infrastructure & Systems",
      description:
        "Server hardware, virtualization, hypervisors, and storage administration.",
      capabilities: ["SERVER", "INFRASTRUCTURE", "DATABASE"],
      member_user_ids: [1, 2],
      lead_user_id: 1,
      notification_channel_ids: [],
    });

    this.createTeam(1, {
      name: "Security Operations Center (SOC)",
      description:
        "Cybersecurity monitoring, anomaly investigation, and incident response.",
      capabilities: ["SECURITY", "CCTV"],
      member_user_ids: [1, 2],
      lead_user_id: 1,
      notification_channel_ids: [],
    });
  }

  createTeam(
    orgId: number,
    data: Omit<
      OperationalTeam,
      "id" | "organization_id" | "created_at" | "updated_at"
    >,
  ): OperationalTeam {
    const id = this.nextId++;
    const team: OperationalTeam = {
      id,
      organization_id: orgId,
      name: data.name,
      description: data.description || "",
      capabilities: data.capabilities || [],
      member_user_ids: data.member_user_ids || [],
      lead_user_id: data.lead_user_id ?? null,
      notification_channel_ids: data.notification_channel_ids || [],
      created_at: new Date(),
      updated_at: new Date(),
    };

    if (!this.teams.has(orgId)) {
      this.teams.set(orgId, new Map());
    }
    this.teams.get(orgId)!.set(id, team);
    return team;
  }

  getTeamById(id: number, orgId: number): OperationalTeam | null {
    const orgMap = this.teams.get(orgId);
    if (!orgMap) return null;
    return orgMap.get(id) || null;
  }

  listTeams(orgId: number): OperationalTeam[] {
    const orgMap = this.teams.get(orgId);
    if (!orgMap) return [];
    return Array.from(orgMap.values());
  }

  updateTeam(
    id: number,
    orgId: number,
    updates: Partial<
      Omit<
        OperationalTeam,
        "id" | "organization_id" | "created_at" | "updated_at"
      >
    >,
  ): OperationalTeam | null {
    const team = this.getTeamById(id, orgId);
    if (!team) return null;

    Object.assign(team, updates, { updated_at: new Date() });
    return team;
  }

  deleteTeam(id: number, orgId: number): boolean {
    const orgMap = this.teams.get(orgId);
    if (!orgMap) return false;
    return orgMap.delete(id);
  }

  /**
   * Find the most appropriate team for an incident given its source/capability
   */
  findTeamByCapability(
    capability: TeamCapability,
    orgId: number,
  ): OperationalTeam | null {
    const teams = this.listTeams(orgId);
    return (
      teams.find((t) => t.capabilities.includes(capability)) || teams[0] || null
    );
  }
}
