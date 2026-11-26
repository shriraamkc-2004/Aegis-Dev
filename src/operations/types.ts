/**
 * Aegis Enterprise Operations — Core Types & Contracts
 * Phase 4: Incident Operations, Alert Routing, SLA, Escalation & ITSM Integration
 */

export type IncidentStatus =
  | "OPEN"
  | "ACKNOWLEDGED"
  | "INVESTIGATING"
  | "ASSIGNED"
  | "MITIGATING"
  | "RESOLVED"
  | "CLOSED";

export type IncidentPriority = "P1" | "P2" | "P3" | "P4";

export type IncidentSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type IncidentSourceType =
  | "SECURITY"
  | "NETWORK"
  | "SERVER"
  | "APPLICATION"
  | "DATABASE"
  | "CCTV"
  | "PHYSICAL_SECURITY"
  | "ACCESS_CONTROL"
  | "OT"
  | "SCADA"
  | "PLC"
  | "INFRASTRUCTURE"
  | "SYSTEM"
  | "OTHER";

export type TeamCapability =
  | "NETWORK"
  | "SERVER"
  | "SECURITY"
  | "DATABASE"
  | "APPLICATION"
  | "CCTV"
  | "PHYSICAL_SECURITY"
  | "ACCESS_CONTROL"
  | "OT"
  | "SCADA"
  | "PLANT_ENGINEERING"
  | "FACILITIES"
  | "INFRASTRUCTURE";

export interface OperationalTeam {
  id: number;
  organization_id: number;
  name: string;
  description?: string;
  capabilities: TeamCapability[];
  member_user_ids: number[];
  lead_user_id?: number | null;
  notification_channel_ids: number[];
  created_at: Date;
  updated_at: Date;
}

export interface RoutingCondition {
  source_types?: IncidentSourceType[];
  severities?: IncidentSeverity[];
  priorities?: IncidentPriority[];
  asset_categories?: string[];
  site_ids?: number[];
  min_affected_assets?: number;
}

export interface RoutingAction {
  assigned_team_id?: number;
  notification_channels: {
    type: "email" | "slack" | "discord" | "pagerduty" | "webhook" | "mock";
    target: string;
    channel_id?: number;
  }[];
  escalation_policy_id?: number;
  sla_policy_id?: number;
  create_itsm_ticket?: boolean;
}

export interface AlertRoutingRule {
  id: number;
  organization_id: number;
  name: string;
  is_enabled: boolean;
  order: number;
  conditions: RoutingCondition;
  actions: RoutingAction;
  created_at: Date;
  updated_at: Date;
}

export type SlaState =
  "RUNNING" | "PAUSED" | "ACKNOWLEDGED" | "RESOLVED" | "BREACHED";

export type SlaPauseReason =
  "WAITING_FOR_VENDOR" | "WAITING_FOR_CUSTOMER" | "MAINTENANCE" | "DEPENDENCY";

export interface SlaPolicy {
  id: number;
  organization_id: number;
  name: string;
  description?: string;
  priority: IncidentPriority;
  acknowledge_target_minutes: number; // e.g. P1 = 15m, P2 = 30m, P3 = 60m, P4 = 240m
  resolve_target_minutes: number; // e.g. P1 = 60m, P2 = 240m, P3 = 480m, P4 = 1440m
  warning_threshold_pct: number; // e.g. 75% -> alert approaching breach
  is_active: boolean;
  created_at: Date;
  updated_at: Date;
}

export interface SlaTracker {
  policy_id?: number;
  policy?: any;
  state: SlaState;
  status?: SlaState | string;
  started_at: Date;
  acknowledged_at?: Date | null;
  resolved_at?: Date | null;
  paused_at?: Date | null;
  total_paused_ms: number;
  total_paused_seconds?: number;
  elapsed_acknowledge_seconds?: number;
  pause_reason?: SlaPauseReason | null;
  target_ack_at: Date;
  target_resolve_at: Date;
  ack_breached: boolean;
  resolve_breached: boolean;
  warning_sent: boolean;
}

export interface EscalationLevel {
  level: number;
  delay_minutes: number;
  target_team_id?: number;
  target_user_ids?: number[];
  notification_channels: {
    type: "email" | "slack" | "discord" | "pagerduty" | "webhook" | "mock";
    target: string;
  }[];
  actions?: {
    bump_priority?: IncidentPriority;
    notify_managers?: boolean;
  };
}

export interface EscalationPolicy {
  id: number;
  organization_id: number;
  name: string;
  description?: string;
  priority?: IncidentPriority;
  levels: EscalationLevel[];
  is_active: boolean;
  created_at: Date;
  updated_at: Date;
}

export interface EscalationTracker {
  policy_id: number;
  current_level: number;
  last_escalated_at?: Date | null;
  next_escalation_at?: Date | null;
  history?: any[];
  escalation_history: {
    level: number;
    to_level?: number;
    from_level?: number;
    timestamp: Date;
    reason: string;
    notified_targets: string[];
  }[];
}

export type MaintenanceScopeType =
  "SITE" | "ASSET" | "ASSET_CATEGORY" | "GLOBAL";

export interface MaintenanceWindow {
  id: number;
  organization_id: number;
  title: string;
  description?: string;
  scope_type: MaintenanceScopeType;
  scope_ids: number[]; // site_ids, asset_ids, etc.
  start_time: Date;
  end_time: Date;
  is_active: boolean;
  suppress_notifications: boolean;
  suppress_incidents: boolean;
  created_by?: number;
  created_at: Date;
  updated_at: Date;
}

export type ITSMProviderType = "JIRA" | "SERVICENOW" | "MOCK";

export type ITSMSyncStatus = "SYNCED" | "PENDING" | "FAILED" | "CONFLICT";

export interface ITSMIntegrationConfig {
  id: number;
  organization_id: number;
  provider: ITSMProviderType;
  is_enabled: boolean;
  base_url: string;
  project_key?: string; // Jira project or ServiceNow instance
  issue_type?: string; // e.g. "Incident" / "Task"
  auth_credentials: {
    username?: string;
    api_token?: string; // REDACTED in logs/APIs
    client_secret?: string; // REDACTED
  };
  field_mappings: Record<string, string>;
  created_at: Date;
  updated_at: Date;
}

export interface ExternalITSMTicket {
  provider: ITSMProviderType;
  external_ticket_id: string;
  external_ticket_url: string;
  external_status: string;
  last_synced_at: Date;
  sync_status: ITSMSyncStatus;
  retry_count: number;
  last_error?: string | null;
  last_sync_error?: string | null;
}

export interface IncidentNote {
  id: string;
  incident_id: number;
  author_id?: number;
  author_username: string;
  author?: string;
  content: string;
  created_at: Date;
  is_system?: boolean;
}

export interface EnrichedOperationalIncident {
  id: number;
  organization_id: number;
  title: string;
  description?: string;
  status: IncidentStatus;
  severity: IncidentSeverity;
  priority: IncidentPriority;
  source_type: IncidentSourceType;
  detection_time: Date;

  // Root cause & topology enrichment (Phase 3 connection)
  root_cause?: string;
  root_cause_confidence?: number;
  root_cause_evidence?: string[];
  blast_radius_score?: number;
  affected_asset_count: number;
  affected_asset_ids: number[];
  affected_site_ids?: number[];

  // Assignment
  assigned_to_user_id?: number | null;
  assigned_to_username?: string | null;
  assigned_user?: string | null;
  assigned_team_id?: number | null;
  assigned_team_name?: string | null;

  // Acknowledged
  acknowledged_at?: Date | null;
  acknowledged_by?: string | null;

  // SLA & Escalation
  sla?: SlaTracker;
  escalation?: EscalationTracker;

  // Maintenance suppression indicator
  in_maintenance_window?: boolean;
  maintenance_window_id?: number | null;

  // ITSM Ticket Linking
  itsm_ticket?: ExternalITSMTicket | null;

  // Operational Metadata
  timeline: {
    timestamp: Date;
    event: string;
    details?: string;
    source?: string;
  }[];
  notes: IncidentNote[];

  // Resolution
  resolution?: string | null;
  resolution_notes?: string | null;
  resolved_at?: Date | null;
  resolved_by?: string | null;

  created_at: Date;
  updated_at: Date;
}
