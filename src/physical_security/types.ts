/**
 * Aegis Physical Security & CCTV/NVR Monitoring — Domain Types & Contracts
 * Phase 6: CCTV, NVR/DVR, Access Control, Stream Verification, and Health Models
 */

export type CameraType =
  "FIXED" | "PTZ" | "DOME" | "BULLET" | "THERMAL" | "PANORAMIC_360";

export type CameraHealthState =
  | "UNKNOWN"
  | "ONLINE"
  | "DEGRADED"
  | "OFFLINE"
  | "STREAM_FAILURE"
  | "MAINTENANCE";

export type RTSPStreamStatus =
  | "STREAM_AVAILABLE"
  | "STREAM_UNAVAILABLE"
  | "STREAM_AUTH_FAILURE"
  | "STREAM_TIMEOUT"
  | "STREAM_PROTOCOL_ERROR"
  | "STREAM_DEGRADED";

export type ONVIFDeviceState =
  "RESPONDING" | "UNRESPONSIVE" | "AUTH_FAILED" | "NOT_CONFIGURED";

export interface CameraStreamMetrics {
  codec: string; // e.g. "H.264", "H.265"
  resolution: string; // e.g. "1920x1080", "3840x2160"
  fps: number; // e.g. 25, 30, 60
  bitrate_kbps: number; // e.g. 4096
  packet_loss_pct: number;
  jitter_ms: number;
}

export interface CameraMetadata {
  asset_id: number;
  organization_id: number;
  camera_name: string;
  camera_type: CameraType;
  manufacturer: string;
  model: string;
  serial_number?: string;
  firmware_version?: string;
  management_ip: string;
  mac_address?: string;
  rtsp_endpoint_ref: string; // Endpoint URI reference (no plaintext credentials)
  onvif_endpoint_ref?: string;
  credential_ref?: string; // Reference ID in secure credential store
  location?: string;
  mount_location?: string;
  field_of_view_description?: string;
  nvr_asset_id?: number;
  channel_number?: number;
  switch_asset_id?: number;
  enabled: boolean;
}

export interface CameraHealthSummary {
  asset_id: number;
  organization_id: number;
  camera_name: string;
  reachable: boolean;
  onvif_state: ONVIFDeviceState;
  stream_state: RTSPStreamStatus;
  health_state: CameraHealthState;
  latency_ms: number;
  stream_metrics?: CameraStreamMetrics;
  last_seen: Date;
  last_successful_check: Date;
  failure_count: number;
  recovery_count: number;
  switch_asset_id?: number;
  nvr_asset_id?: number;
}

export type NVRStorageHealth = "NORMAL" | "WARNING" | "CRITICAL" | "DEGRADED";

export interface NVRMetadata {
  asset_id: number;
  organization_id: number;
  nvr_identity: string;
  management_ip: string;
  vendor: string;
  model: string;
  firmware?: string;
  channel_capacity: number;
  configured_channels: number;
  active_channels: number;
  storage_capacity_gb: number;
  storage_used_gb: number;
  storage_health: NVRStorageHealth;
  recording_service_status: "RUNNING" | "DEGRADED" | "STOPPED";
  camera_asset_ids: number[];
  credential_ref?: string;
}

export interface NVRHealthSummary {
  asset_id: number;
  organization_id: number;
  nvr_identity: string;
  reachable: boolean;
  storage_utilization_pct: number;
  storage_health: NVRStorageHealth;
  active_channels: number;
  offline_channels_count: number;
  recording_service_status: "RUNNING" | "DEGRADED" | "STOPPED";
  last_checked_at: Date;
}

export type AccessControllerStatus =
  "ONLINE" | "OFFLINE" | "DEGRADED" | "MAINTENANCE";

export type AccessEventType =
  | "DOOR_OPEN"
  | "DOOR_CLOSED"
  | "ACCESS_GRANTED"
  | "ACCESS_DENIED"
  | "CONTROLLER_OFFLINE"
  | "READER_OFFLINE"
  | "TAMPER_EVENT";

export interface AccessControllerMetadata {
  asset_id: number;
  organization_id: number;
  controller_name: string;
  management_ip: string;
  vendor: string;
  model: string;
  firmware?: string;
  doors_count: number;
  readers_count: number;
  status: AccessControllerStatus;
  tamper_status: "NORMAL" | "TAMPER_DETECTED";
  battery_status: "NORMAL" | "LOW" | "ON_BATTERY";
  switch_asset_id?: number;
}

export interface AccessEvent {
  id: string;
  organization_id: number;
  asset_id: number;
  door_id: string;
  door_name: string;
  reader_id?: string;
  event_type: AccessEventType;
  badge_id_hash?: string;
  user_identifier?: string;
  granted: boolean;
  timestamp: Date;
  reason?: string;
}

export interface ONVIFDiscoveryResult {
  device_ip: string;
  device_service_url: string;
  manufacturer: string;
  model: string;
  firmware_version: string;
  serial_number: string;
  mac_address: string;
  media_profiles: {
    profile_name: string;
    token: string;
    video_encoding: string;
    resolution: string;
    rtsp_uri: string;
  }[];
}
