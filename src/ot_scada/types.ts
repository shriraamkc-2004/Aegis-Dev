/**
 * Aegis Industrial & OT/SCADA Visibility — Domain Types & Safety Contracts
 * Phase 6: PLC, HMI, SCADA, Plant Hierarchy, Protocol Specifications, and Read-Only Enforcement
 */

export type OTProtocol =
  "MODBUS_TCP" | "OPC_UA" | "DNP3" | "PROFINET" | "ETHERNET_IP";

export type OTControllerRole =
  | "SAFETY_CONTROLLER"
  | "PRIMARY_PLC"
  | "STANDBY_PLC"
  | "REMOTE_IO"
  | "GATEWAY"
  | "SCADA_SERVER"
  | "HMI"
  | "HISTORIAN";

export type OTPointQuality = "GOOD" | "BAD" | "UNCERTAIN";

export type OTPointType =
  | "COIL"
  | "DISCRETE_INPUT"
  | "HOLDING_REGISTER"
  | "INPUT_REGISTER"
  | "OPC_NODE"
  | "DNP3_POINT";

export interface ModbusReadConfig {
  slave_id: number;
  register_type:
    "COIL" | "DISCRETE_INPUT" | "HOLDING_REGISTER" | "INPUT_REGISTER";
  start_address: number;
  count: number;
}

export interface OPCUAReadConfig {
  node_id: string;
  namespace_index: number;
  identifier: string;
  display_name?: string;
}

export interface DNP3ReadConfig {
  group: number;
  variation: number;
  index: number;
  point_name?: string;
}

export interface OTAllowlistEntry {
  id: string;
  asset_id: number;
  organization_id: number;
  protocol: OTProtocol;
  endpoint_ip: string;
  port: number;
  allowed_read_points: string[]; // Explicit list of allowed register ranges or node IDs
  poll_interval_sec: number; // e.g. 5s - 60s (conservative, bounded)
  timeout_ms: number; // e.g. 1000ms
  max_requests_per_batch: number; // e.g. 20
  is_enabled: boolean;
}

export interface OTPointValue {
  point_name: string;
  point_type: OTPointType;
  address_or_node: string;
  value: number | boolean | string;
  raw_value?: any;
  unit?: string;
  quality: OTPointQuality;
  timestamp: Date;
}

export interface OTCommunicationHealth {
  asset_id: number;
  organization_id: number;
  asset_name: string;
  reachable: boolean;
  latency_ms: number;
  protocol: OTProtocol;
  packet_error_count: number;
  connection_drops_count: number;
  last_successful_poll: Date | null;
  status: "HEALTHY" | "DEGRADED" | "DOWN";
  read_only_verified: boolean; // Always true in Aegis Phase 6
  active_points_count: number;
  bad_quality_points_count: number;
  zone_id?: string;
  plant_id?: string;
}

export interface OTZoneHierarchy {
  zone_id: string;
  zone_name: string;
  cell_id: string;
  area_id: string;
  plant_id: string;
  asset_ids: number[];
  criticality: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
}

export interface OTPlantHierarchy {
  plant_id: string;
  plant_name: string;
  organization_id: number;
  areas: {
    area_id: string;
    area_name: string;
    cells: {
      cell_id: string;
      cell_name: string;
      zones: {
        zone_id: string;
        zone_name: string;
        asset_ids: number[];
      }[];
    }[];
  }[];
}

export interface OTAssetMetadata {
  asset_id: number;
  organization_id: number;
  plc_identifier: string;
  vendor: string;
  model: string;
  firmware?: string;
  management_ip: string;
  industrial_network?: string;
  subnet?: string;
  rack?: string;
  zone_id: string;
  cell_id: string;
  area_id: string;
  plant_id: string;
  protocol: OTProtocol;
  controller_role: OTControllerRole;
  criticality: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  switch_asset_id?: number;
  gateway_asset_id?: number;
  scada_asset_id?: number;
}

/**
 * Thrown whenever an unauthorized write, setpoint change, or command execution
 * is attempted on industrial/OT equipment.
 */
export class OTWriteOperationRejectedError extends Error {
  public readonly violation_type: string;
  public readonly attempted_operation: string;
  public readonly target: string;
  public readonly timestamp: Date;

  constructor(operation: string, target: string, details?: string) {
    const msg =
      `[AEGIS OT SAFETY GUARD VIOLATION] Write/control operation '${operation}' on target '${target}' REJECTED. ` +
      `Aegis Phase 6 is strictly READ-ONLY observation and monitoring. Industrial control actions are strictly forbidden. ` +
      `${details ? "(" + details + ")" : ""}`;
    super(msg);
    this.name = "OTWriteOperationRejectedError";
    this.violation_type = "UNAUTHORIZED_WRITE_ATTEMPT";
    this.attempted_operation = operation;
    this.target = target;
    this.timestamp = new Date();
  }
}
