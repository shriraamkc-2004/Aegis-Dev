/**
 * Aegis Enterprise Infrastructure Foundation — Types & Domain Models
 * Phase 1: CMDB, Location Hierarchy, Asset Inventory, Interfaces, Relationships, Health & Topology
 */

export type SiteType =
  | "HEADQUARTERS"
  | "OFFICE"
  | "PLANT"
  | "WAREHOUSE"
  | "DATACENTER"
  | "BRANCH"
  | "REMOTE"
  | "OTHER";

export type SiteStatus =
  "ACTIVE" | "INACTIVE" | "MAINTENANCE" | "DECOMMISSIONED";

export type RoomType =
  | "SERVER_ROOM"
  | "NETWORK_ROOM"
  | "CONTROL_ROOM"
  | "OFFICE"
  | "SECURITY_ROOM"
  | "STORAGE"
  | "OTHER";

export type AssetType =
  | "SERVER"
  | "SWITCH"
  | "ROUTER"
  | "FIREWALL"
  | "CCTV_CAMERA"
  | "NVR"
  | "DVR"
  | "ACCESS_CONTROL"
  | "SECURITY_DEVICE"
  | "WORKSTATION"
  | "ENDPOINT"
  | "IOT"
  | "OT_PLC"
  | "SCADA"
  | "RTU"
  | "HMI"
  | "HISTORIAN"
  | "INDUSTRIAL_SWITCH"
  | "INDUSTRIAL_ROUTER"
  | "INDUSTRIAL_GATEWAY"
  | "SENSOR"
  | "ACTUATOR"
  | "STORAGE"
  | "VIRTUAL_MACHINE"
  | "LOAD_BALANCER"
  | "ACCESS_POINT"
  | "OTHER";

export type AssetCategory =
  | "NETWORK"
  | "COMPUTE"
  | "SERVER"
  | "ENDPOINT"
  | "DATABASE"
  | "APPLICATION"
  | "WIRELESS"
  | "SECURITY"
  | "PHYSICAL_SECURITY"
  | "ACCESS_CONTROL"
  | "CCTV"
  | "NVR"
  | "DVR"
  | "FIREWALL"
  | "ROUTER"
  | "SWITCH"
  | "IOT"
  | "OT"
  | "PLC"
  | "SCADA"
  | "INDUSTRIAL"
  | "STORAGE"
  | "VIRTUAL_MACHINE"
  | "OTHER";

export type AssetCriticality = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type AssetStatus =
  | "UNKNOWN"
  | "ONLINE"
  | "OFFLINE"
  | "DEGRADED"
  | "WARNING"
  | "MAINTENANCE"
  | "DECOMMISSIONED";

export type OperationalState =
  "OPERATIONAL" | "NON_OPERATIONAL" | "TESTING" | "STANDBY" | "DECOMMISSIONED";

export type InterfaceType =
  | "ETHERNET"
  | "FIBER"
  | "MANAGEMENT"
  | "WIRELESS"
  | "VIRTUAL"
  | "LOOPBACK"
  | "SFP"
  | "OTHER";

export type AdminState = "UP" | "DOWN" | "TESTING";
export type InterfaceOperationalState = "UP" | "DOWN" | "TESTING" | "UNKNOWN";

export type RelationshipType =
  | "CONNECTS_TO"
  | "DEPENDS_ON"
  | "HOSTED_ON"
  | "LOCATED_IN"
  | "MANAGED_BY"
  | "PROTECTS"
  | "SERVES"
  | "MEMBER_OF"
  | "UPLINK_TO"
  | "DOWNLINK_TO";

export type HealthState =
  | "UNKNOWN"
  | "HEALTHY"
  | "DEGRADED"
  | "WARNING"
  | "CRITICAL"
  | "OFFLINE"
  | "MAINTENANCE";

// Domain Entities
export interface Site {
  id: number;
  organization_id: number;
  name: string;
  code: string;
  description?: string | null;
  site_type: SiteType | string;
  address?: string | null;
  city?: string | null;
  state?: string | null;
  country?: string | null;
  postal_code?: string | null;
  timezone?: string | null;
  latitude?: number | null;
  longitude?: number | null;
  status: SiteStatus | string;
  created_at: Date;
  updated_at: Date;
}

export interface Building {
  id: number;
  organization_id: number;
  site_id: number;
  name: string;
  code: string;
  description?: string | null;
  status: string;
  created_at: Date;
  updated_at: Date;
}

export interface Floor {
  id: number;
  organization_id: number;
  building_id: number;
  name: string;
  floor_number: number;
  description?: string | null;
  status: string;
  created_at: Date;
  updated_at: Date;
}

export interface Room {
  id: number;
  organization_id: number;
  floor_id: number;
  name: string;
  code: string;
  room_type: RoomType | string;
  description?: string | null;
  status: string;
  created_at: Date;
  updated_at: Date;
}

export interface Rack {
  id: number;
  organization_id: number;
  room_id: number;
  name: string;
  rack_number: string;
  height_u: number;
  description?: string | null;
  status: string;
  created_at: Date;
  updated_at: Date;
}

export interface Asset {
  id: number;
  organization_id: number;
  site_id?: number | null;
  building_id?: number | null;
  floor_id?: number | null;
  room_id?: number | null;
  rack_id?: number | null;
  rack_unit_position?: number | null;

  name: string;
  hostname?: string | null;
  display_name?: string | null;
  description?: string | null;

  asset_type: AssetType | string;
  asset_category: AssetCategory | string;

  manufacturer?: string | null;
  model?: string | null;
  serial_number?: string | null;
  firmware_version?: string | null;

  status: AssetStatus | string;
  operational_state: OperationalState | string;

  management_ip?: string | null;
  primary_ip?: string | null;
  mac_address?: string | null;

  owner?: string | null;
  department?: string | null;
  criticality: AssetCriticality | string;

  latitude?: number | null;
  longitude?: number | null;
  metadata?: any;

  last_seen_at?: Date | null;
  created_at: Date;
  updated_at: Date;

  interfaces?: AssetInterface[];
  relationships?: AssetRelationship[];
  health?: AssetHealth | null;
}

export interface AssetInterface {
  id: number;
  organization_id: number;
  asset_id: number;
  name: string;
  interface_type: InterfaceType | string;
  mac_address?: string | null;
  ip_address?: string | null;
  subnet_mask?: string | null;
  vlan?: number | null;
  speed_mbps?: number | null;
  duplex?: string | null;
  admin_state: AdminState | string;
  operational_state: InterfaceOperationalState | string;
  description?: string | null;
  metadata?: any;
  created_at: Date;
  updated_at: Date;
}

export interface AssetRelationship {
  id: number;
  organization_id: number;
  source_asset_id: number;
  target_asset_id: number;
  relationship_type: RelationshipType | string;
  direction: "OUTBOUND" | "BIDIRECTIONAL" | string;
  source_interface?: string | null;
  target_interface?: string | null;
  status: string;
  metadata?: any;
  created_at: Date;
  updated_at: Date;

  source_asset?: Partial<Asset>;
  target_asset?: Partial<Asset>;
}

export interface AssetHealth {
  id: number;
  organization_id: number;
  asset_id: number;
  health_state: HealthState | string;
  health_score: number;
  last_checked_at: Date;
  last_changed_at: Date;
  reason?: string | null;
  source: string;
  metadata?: any;
  created_at: Date;
  updated_at: Date;
}

// Topology Graph Types
export interface TopologyNode {
  id: number;
  name: string;
  label: string;
  category: string;
  type: string;
  status: string;
  criticality: string;
  health_state: string;
  health_score: number;
  ip?: string | null;
  site_id?: number | null;
  rack_id?: number | null;
}

export interface TopologyEdge {
  id: number;
  source: number;
  target: number;
  relationship_type: string;
  direction: string;
  source_interface?: string | null;
  target_interface?: string | null;
  status: string;
}

export interface TopologyGraph {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  metadata: {
    total_nodes: number;
    total_edges: number;
    organization_id: number;
    generated_at: string;
  };
}
