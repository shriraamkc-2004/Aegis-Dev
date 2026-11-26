/**
 * Aegis Enterprise Infrastructure Correlation — Types & Domain Models
 * Phase 3: Infrastructure Event Correlation, Dependency Analysis, Blast Radius & Root Cause Intelligence
 */

import type {
  Asset,
  AssetCriticality,
  AssetCategory,
  HealthState,
} from "../types.js";
import type {
  InfrastructureEvent,
  InfrastructureEventType,
} from "../monitoring/types.js";

export type CorrelationType =
  | "UPSTREAM_FAILURE"
  | "DOWNSTREAM_FAILURE"
  | "SHARED_DEPENDENCY"
  | "SITE_OUTAGE"
  | "NETWORK_SEGMENT_OUTAGE"
  | "SERVER_DEPENDENCY_FAILURE"
  | "SERVICE_DEPENDENCY_FAILURE"
  | "RECOVERY_CORRELATION"
  | "FLAPPING"
  | "STANDALONE_FAILURE";

export type RootCauseConfidenceLevel =
  | "PROBABLE" // >= 0.85
  | "LIKELY" // >= 0.65
  | "POSSIBLE" // >= 0.40
  | "UNDETERMINED"; // < 0.40

export interface RootCauseScoreBreakdown {
  temporal_precedence: number; // 0.0 - 1.0
  topology_position: number; // 0.0 - 1.0 (upstream depth/rootness)
  downstream_coverage: number; // 0.0 - 1.0 (fraction of cluster explained)
  event_severity: number; // 0.0 - 1.0
  criticality_factor: number; // 0.0 - 1.0
  recovery_boost: number; // 0.0 - 0.15 (bonus if downstream recovered after this)
}

export interface RootCauseCandidate {
  asset_id: number;
  asset_name: string;
  asset_category: AssetCategory | string;
  criticality: AssetCriticality | string;
  confidence: number; // 0.0 to 1.0
  confidence_level: RootCauseConfidenceLevel;
  score_breakdown: RootCauseScoreBreakdown;
  evidence: string[];
}

export interface TimelineEvent {
  id: string;
  timestamp: Date;
  asset_id: number;
  asset_name: string;
  event_type: InfrastructureEventType | string;
  severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  message: string;
  is_recovery: boolean;
  is_root_candidate: boolean;
}

export interface LocationImpactSummary {
  id: number;
  name: string;
  affected_count: number;
}

export interface BlastRadiusImpact {
  root_asset_id: number;
  root_asset_name: string;
  total_affected_assets: number;
  directly_affected_count: number;
  indirectly_affected_count: number;
  critical_asset_count: number;
  affected_by_category: Record<string, number>;
  affected_by_criticality: Record<string, number>;
  affected_locations: {
    sites: LocationImpactSummary[];
    buildings: LocationImpactSummary[];
    floors: LocationImpactSummary[];
    rooms: LocationImpactSummary[];
    racks: LocationImpactSummary[];
  };
  impact_level: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  impact_score: number; // 0 to 100
}

export interface ManualCorrelationOverride {
  id: string;
  action:
    "SET_ROOT_CAUSE" | "MARK_RELATED" | "MARK_UNRELATED" | "SPLIT" | "MERGE";
  actor: string;
  timestamp: Date;
  previous_value?: any;
  new_value?: any;
  reason: string;
}

export interface CorrelatedInfrastructureIncident {
  id: string;
  correlation_key: string;
  organization_id: number;
  title: string;
  summary: string;
  status: "OPEN" | "INVESTIGATING" | "RESOLVED";
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  correlation_type: CorrelationType;
  primary_root_cause: RootCauseCandidate | null;
  root_cause_candidates: RootCauseCandidate[];
  blast_radius: BlastRadiusImpact;
  affected_asset_ids: number[];
  timeline: TimelineEvent[];
  related_event_ids: string[];
  first_event_at: Date;
  last_event_at: Date;
  resolved_at?: Date | null;
  manual_overrides: ManualCorrelationOverride[];
  incident_id?: number | null; // ID in main Aegis incidents table
  created_at: Date;
  updated_at: Date;
}

export interface CorrelationConfig {
  correlation_window_ms: number; // default: 60,000 (1 minute)
  max_traversal_depth: number; // default: 10
  max_graph_nodes: number; // default: 1000
  min_downstream_threshold: number; // default: 2 (>= 2 downstream failures triggers correlation cluster)
  confidence_probable_threshold: number; // default: 0.85
  confidence_likely_threshold: number; // default: 0.65
  confidence_possible_threshold: number; // default: 0.40
}

export interface DependencyPathNode {
  asset_id: number;
  asset_name: string;
  asset_category: string;
  hop: number;
  relationship_type?: string;
}

export interface TopologyPathResult {
  source_asset_id: number;
  target_asset_id: number;
  found: boolean;
  distance: number;
  path: DependencyPathNode[];
}
