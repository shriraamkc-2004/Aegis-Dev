/**
 * Aegis Enterprise Infrastructure & Network Monitoring — Types & Contracts
 * Phase 2: Collectors, Metrics, Telemetry Normalization, Health Evaluation, and Event Schema
 */

export type { AssetCategory } from "../types.js";

export type CollectorType =
  | "ICMP"
  | "SNMP"
  | "SERVER"
  | "TCP"
  | "SNMP_TRAP"
  | "SIMULATOR"
  | "ONVIF"
  | "RTSP"
  | "NVR"
  | "ACCESS_CONTROL"
  | "MODBUS_TCP"
  | "OPC_UA"
  | "DNP3";

export type CollectorStatus =
  | "CREATED"
  | "STARTING"
  | "RUNNING"
  | "DEGRADED"
  | "STOPPING"
  | "STOPPED"
  | "ERROR";

export interface CollectorStats {
  collector_id: string;
  collector_type: CollectorType;
  status: CollectorStatus;
  started_at: Date | null;
  last_successful_run: Date | null;
  last_failure: Date | null;
  run_count: number;
  error_count: number;
  last_error: string | null;
}

export type MetricType =
  | "REACHABILITY"
  | "LATENCY"
  | "PACKET_LOSS"
  | "INTERFACE"
  | "CPU"
  | "MEMORY"
  | "DISK"
  | "SERVICE"
  | "TCP_PORT"
  | "UPTIME"
  | "TEMPERATURE"
  | "CCTV_STREAM"
  | "CCTV_ONVIF"
  | "NVR_STORAGE"
  | "NVR_CHANNEL"
  | "ACCESS_DOOR"
  | "OT_COMMUNICATION"
  | "OT_REGISTER"
  | "OT_NODE";

export interface InfrastructureTelemetry {
  id: string;
  organization_id: number;
  asset_id: number;
  interface_id?: number | null;
  timestamp: Date;
  collector_type: CollectorType;
  metric_type: MetricType;
  metric_name: string;
  value: number | string | boolean;
  unit?: string;
  status: "OK" | "WARN" | "CRIT" | "FAIL";
  metadata?: Record<string, any>;
}

export type InfrastructureEventType =
  | "DEVICE_UNREACHABLE"
  | "DEVICE_RECOVERED"
  | "INTERFACE_DOWN"
  | "INTERFACE_UP"
  | "HIGH_LATENCY"
  | "PACKET_LOSS"
  | "HIGH_INTERFACE_UTILIZATION"
  | "INTERFACE_ERRORS"
  | "SERVER_UNREACHABLE"
  | "SERVER_RECOVERED"
  | "HIGH_CPU"
  | "HIGH_MEMORY"
  | "HIGH_DISK"
  | "SERVICE_DOWN"
  | "SERVICE_RECOVERED"
  | "TCP_PORT_UNAVAILABLE"
  | "TCP_PORT_RECOVERED"
  | "DEVICE_FLAPPING"
  | "SNMP_TRAP_RECEIVED"
  // Physical Security - CCTV
  | "CAMERA_UNREACHABLE"
  | "CAMERA_RECOVERED"
  | "CAMERA_STREAM_FAILED"
  | "CAMERA_STREAM_RECOVERED"
  | "CAMERA_STREAM_DEGRADED"
  | "CAMERA_ONVIF_UNAVAILABLE"
  // Physical Security - NVR/DVR
  | "NVR_UNREACHABLE"
  | "NVR_RECOVERED"
  | "NVR_STORAGE_WARNING"
  | "NVR_STORAGE_CRITICAL"
  | "NVR_CHANNEL_DOWN"
  | "NVR_RECORDING_SERVICE_DOWN"
  // Physical Security - Access Control
  | "ACCESS_CONTROLLER_UNREACHABLE"
  | "ACCESS_CONTROLLER_RECOVERED"
  | "DOOR_OPEN"
  | "DOOR_CLOSED"
  | "ACCESS_GRANTED"
  | "ACCESS_DENIED"
  | "CONTROLLER_OFFLINE"
  | "READER_OFFLINE"
  | "TAMPER_EVENT"
  // OT / SCADA
  | "OT_DEVICE_UNREACHABLE"
  | "OT_DEVICE_RECOVERED"
  | "OT_COMMUNICATION_FAILURE"
  | "OT_COMMUNICATION_RECOVERED"
  | "OT_RESPONSE_LATENCY_HIGH"
  | "OT_PROTOCOL_ERROR"
  | "OT_POINT_QUALITY_BAD"
  | "OT_CONNECTION_DROPPED"
  // OT Security
  | "NEW_OT_COMMUNICATION"
  | "UNAUTHORIZED_OT_SOURCE"
  | "UNEXPECTED_OT_DESTINATION"
  | "UNEXPECTED_PROTOCOL"
  | "UNEXPECTED_PORT"
  | "OT_DEVICE_NEW_PEER";

export interface InfrastructureEvent {
  id: string;
  organization_id: number;
  asset_id: number;
  interface_id?: number | null;
  site_id?: number | null;
  event_type: InfrastructureEventType;
  severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  message: string;
  timestamp: Date;
  source: string;
  metric_name?: string;
  metric_value?: any;
  threshold_value?: any;
  raw_data?: Record<string, any>;
}

export interface MonitoringThresholds {
  latency_warn_ms: number; // default: 100
  latency_crit_ms: number; // default: 300
  packet_loss_warn_pct: number; // default: 10
  packet_loss_crit_pct: number; // default: 50
  cpu_warn_pct: number; // default: 80
  cpu_crit_pct: number; // default: 90
  memory_warn_pct: number; // default: 85
  memory_crit_pct: number; // default: 95
  disk_warn_pct: number; // default: 85
  disk_crit_pct: number; // default: 95
  interface_util_warn_pct: number; // default: 80
}

export interface MonitoringConfiguration {
  id: number;
  asset_id: number;
  organization_id: number;
  enabled: boolean;
  icmp_enabled: boolean;
  snmp_enabled: boolean;
  server_monitoring_enabled: boolean;
  tcp_checks_enabled: boolean;
  icmp_interval_sec: number; // default: 30
  snmp_interval_sec: number; // default: 60
  server_interval_sec: number; // default: 60
  tcp_interval_sec: number; // default: 60
  timeout_ms: number; // default: 3000
  retry_count: number; // default: 2
  consecutive_failure_threshold: number; // default: 3
  consecutive_recovery_threshold: number; // default: 2
  snmp_credential_id?: number | null;
  tcp_ports: number[]; // e.g. [22, 80, 443, 5432]
  monitored_services: string[]; // e.g. ["postgres", "nginx", "sshd"]
  thresholds: MonitoringThresholds;
  created_at: Date;
  updated_at: Date;
}

export type SnmpVersion = "v2c" | "v3";
export type SnmpV3AuthProto = "MD5" | "SHA" | "SHA256" | "NONE";
export type SnmpV3PrivProto = "DES" | "AES" | "AES256" | "NONE";
export type SnmpV3SecLevel = "noAuthNoPriv" | "authNoPriv" | "authPriv";

export interface MonitoringCredential {
  id: number;
  organization_id: number;
  name: string;
  credential_type: "SNMP_V2C" | "SNMP_V3" | "SERVER_AGENT" | "API_TOKEN";
  snmp_community?: string; // REDACTED in API/logs
  snmp_v3_user?: string;
  snmp_v3_auth_proto?: SnmpV3AuthProto;
  snmp_v3_auth_secret?: string; // REDACTED
  snmp_v3_priv_proto?: SnmpV3PrivProto;
  snmp_v3_priv_secret?: string; // REDACTED
  snmp_v3_sec_level?: SnmpV3SecLevel;
  metadata?: any;
  created_at: Date;
  updated_at: Date;
}

export interface FlapState {
  asset_id: number;
  history: { state: string; timestamp: number }[];
  is_flapping: boolean;
  last_transition_time: number;
}

export interface ConnectivityProbeResult {
  asset_id: number;
  asset_name: string;
  target_ip: string;
  protocol: "ICMP" | "SNMP" | "TCP";
  reachable: boolean;
  latency_ms: number;
  packet_loss_pct?: number;
  status: "SUCCESS" | "FAILED" | "TIMEOUT" | "REFUSED";
  details?: Record<string, any>;
  timestamp: string;
}

export interface ICollector {
  readonly id: string;
  readonly type: CollectorType;
  readonly status: CollectorStatus;
  start(): Promise<void>;
  stop(): Promise<void>;
  collect(
    config: MonitoringConfiguration,
    asset: any,
    credential?: MonitoringCredential | null,
  ): Promise<InfrastructureTelemetry[]>;
  healthCheck(): Promise<boolean>;
  getStats(): CollectorStats;
}
