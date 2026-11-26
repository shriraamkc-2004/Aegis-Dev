/**
 * Aegis Advanced Network Intelligence & Flow Analytics — Domain Types
 * Phase 5: NetFlow/IPFIX/sFlow Ingestion, Interface Analytics, LLDP/CDP Discovery,
 * Dynamic Topology, Network Path Analysis, Baselines & Network Traffic Anomalies.
 */

export type FlowProtocol = "NETFLOW_V5" | "NETFLOW_V9" | "IPFIX" | "SFLOW";

export type FlowDirection = "INGRESS" | "EGRESS" | "INTERNAL";

export interface NetworkFlow {
  id: string;
  organization_id: number;
  timestamp: string; // ISO 8601
  source_ip: string;
  destination_ip: string;
  source_port: number;
  destination_port: number;
  protocol: string; // e.g., "TCP", "UDP", "ICMP", or numeric string
  protocol_number: number;
  bytes: number;
  packets: number;
  flow_duration_ms: number;
  direction: FlowDirection;
  application: string;
  vlan: number | null;
  dscp: number | null;
  tcp_flags?: number;
  sampling_rate: number;
  collector_id: string;
  exporter_id: string;
  source_asset_id?: number | null;
  destination_asset_id?: number | null;
  source_interface_id?: number | null;
  destination_interface_id?: number | null;
  metadata?: Record<string, any>;
}

export interface NetworkExporter {
  exporter_id: string;
  organization_id: number;
  asset_id?: number | null;
  management_ip: string;
  source_address: string;
  protocol: FlowProtocol;
  version?: string;
  enabled: boolean;
  last_seen: string;
  status: "ONLINE" | "OFFLINE" | "DEGRADED";
  sampling_rate: number;
  packets_received: number;
  records_received: number;
  malformed_packets: number;
  rate_limit_per_sec: number;
  allowlist_subnets: string[];
  created_at: string;
  updated_at: string;
}

export interface RawFlowPacket {
  exporter_id: string;
  source_address: string;
  packet_buffer: Buffer;
  received_at: Date;
  protocol_hint?: FlowProtocol;
}

export interface InterfaceUtilizationMetrics {
  interface_id: number;
  asset_id: number;
  organization_id: number;
  interface_name: string;
  timestamp: string;
  in_bytes: number;
  out_bytes: number;
  in_packets: number;
  out_packets: number;
  in_errors: number;
  out_errors: number;
  in_discards: number;
  out_discards: number;
  speed_bps: number;
  in_bps: number;
  out_bps: number;
  in_pps: number;
  out_pps: number;
  in_utilization_percent: number;
  out_utilization_percent: number;
  error_rate: number;
  discard_rate: number;
  admin_state: "UP" | "DOWN" | "TESTING";
  oper_state: "UP" | "DOWN" | "TESTING" | "UNKNOWN";
  counter_discontinuity?: boolean; // Set true if reboot/reset was detected
}

export interface InterfaceCounterSample {
  interface_id: number;
  asset_id: number;
  organization_id: number;
  interface_name: string;
  timestamp: Date | number;
  in_octets: number;
  out_octets: number;
  in_pkts: number;
  out_pkts: number;
  in_errors: number;
  out_errors: number;
  in_discards: number;
  out_discards: number;
  speed_bps: number;
  admin_state: "UP" | "DOWN" | "TESTING";
  oper_state: "UP" | "DOWN" | "TESTING" | "UNKNOWN";
  uptime_seconds?: number;
}

export interface NetworkNeighbor {
  id: string;
  organization_id: number;
  local_asset_id: number;
  local_interface_id?: number | null;
  local_interface_name: string;
  remote_asset_id?: number | null;
  remote_interface_name: string;
  remote_chassis_id: string;
  remote_port_id: string;
  remote_system_name: string;
  remote_management_ip?: string | null;
  protocol: "LLDP" | "CDP";
  relationship_type: "UPLINK_TO" | "DOWNLINK_TO" | "CONNECTS_TO";
  status: "ACTIVE" | "STALE" | "DISCONNECTED";
  confidence: number; // 0.0 to 1.0 (LLDP/CDP typically 0.95)
  discovered_at: string;
  last_confirmed_at: string;
  observation_count: number;
  metadata?: Record<string, any>;
}

export type NetworkTopologyChangeType =
  | "NETWORK_NEIGHBOR_ADDED"
  | "NETWORK_NEIGHBOR_REMOVED"
  | "NETWORK_INTERFACE_CHANGED"
  | "NETWORK_PATH_CHANGED"
  | "NETWORK_DEVICE_UNREACHABLE"
  | "NETWORK_EXPORTER_UNAVAILABLE";

export interface NetworkTopologyChange {
  change_id: string;
  organization_id: number;
  change_type: NetworkTopologyChangeType;
  timestamp: string;
  asset_id: number;
  details: Record<string, any>;
  severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
}

export interface NetworkPathHop {
  hop_number: number;
  asset_id: number;
  asset_name: string;
  asset_type: string;
  in_interface?: string;
  out_interface?: string;
  reachability: "REACHABLE" | "UNREACHABLE" | "DEGRADED";
  interface_utilization_percent: number;
  errors_per_sec: number;
  latency_ms?: number;
  packet_loss_percent?: number;
  has_flow_anomaly: boolean;
  status: "HEALTHY" | "DEGRADED" | "CRITICAL";
}

export interface NetworkPath {
  path_id: string;
  organization_id: number;
  source_asset_id: number;
  destination_asset_id: number;
  source_name: string;
  destination_name: string;
  hops: NetworkPathHop[];
  status: "HEALTHY" | "DEGRADED" | "BROKEN" | "UNKNOWN";
  health_score: number; // 0 - 100
  bottleneck_hop?: NetworkPathHop;
  updated_at: string;
}

export type NetworkAnomalyType =
  | "TRAFFIC_SPIKE"
  | "INTERFACE_SATURATION"
  | "SUDDEN_TRAFFIC_DROP"
  | "ABNORMAL_CONNECTION_VOLUME"
  | "NEW_COMMUNICATION_RELATIONSHIP"
  | "HIGH_ERROR_RATE"
  | "HIGH_DISCARD_RATE"
  | "PORT_PROTOCOL_ANOMALY";

export type NetworkAnomalyClassification =
  "INFRASTRUCTURE_HEALTH" | "SECURITY_THREAT" | "OPERATIONAL";

export interface NetworkAnomaly {
  id: string;
  organization_id: number;
  anomaly_type: NetworkAnomalyType;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  classification: NetworkAnomalyClassification;
  asset_id?: number | null;
  interface_id?: number | null;
  source_ip?: string;
  destination_ip?: string;
  timestamp: string;
  observed_value: number;
  baseline_value: number;
  deviation_percent: number;
  duration_seconds: number;
  evidence: Record<string, any>;
  possible_threat?: string;
  threat_confidence?: number;
  correlated_incident_id?: string | null;
}

export interface UnknownNetworkEndpoint {
  ip: string;
  organization_id: number;
  mac?: string | null;
  vlan?: number | null;
  first_seen: string;
  last_seen: string;
  observed_by_asset_ids: number[];
  traffic_bytes: number;
  traffic_packets: number;
  associated_asset_id?: number | null;
}

export interface FlowAggregationSummary {
  organization_id: number;
  start_time: string;
  end_time: string;
  total_bytes: number;
  total_packets: number;
  total_flows: number;
  average_bps: number;
  peak_bps: number;
  percentile_95_bps: number;
}

export interface TopTalkersResult {
  top_sources: Array<{
    ip: string;
    asset_id?: number | null;
    bytes: number;
    packets: number;
    percent: number;
  }>;
  top_destinations: Array<{
    ip: string;
    asset_id?: number | null;
    bytes: number;
    packets: number;
    percent: number;
  }>;
  top_conversations: Array<{
    source_ip: string;
    destination_ip: string;
    protocol: string;
    bytes: number;
    packets: number;
  }>;
  top_applications: Array<{
    application: string;
    protocol: string;
    bytes: number;
    percent: number;
  }>;
  top_interfaces: Array<{
    asset_id: number;
    interface_id?: number | null;
    name: string;
    bytes: number;
    utilization_percent: number;
  }>;
}

export interface ObservedServiceDependency {
  source_asset_id: number;
  destination_asset_id: number;
  protocol: string;
  port: number;
  first_seen: string;
  last_seen: string;
  flow_count: number;
  bytes_total: number;
  dependency_class: "OBSERVED_DEPENDENCY";
  confidence: number;
}
