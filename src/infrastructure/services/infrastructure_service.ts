/**
 * Aegis Enterprise Infrastructure Foundation — Business Logic & Validation Service
 * Enforces business rules, strict multi-tenant boundaries, cross-tenant relationship
 * prevention, hierarchy integrity, and audit logging.
 */

import { InfrastructureRepository } from "../repositories/infrastructure_repository.js";
import { logAudit } from "../../auth.js";
import type {
  Site,
  Building,
  Floor,
  Room,
  Rack,
  Asset,
  AssetInterface,
  AssetRelationship,
  AssetHealth,
} from "../types.js";

const VALID_ASSET_CATEGORIES = new Set([
  "NETWORK",
  "COMPUTE",
  "SERVER",
  "ENDPOINT",
  "DATABASE",
  "APPLICATION",
  "WIRELESS",
  "SECURITY",
  "CCTV",
  "NVR",
  "DVR",
  "FIREWALL",
  "ROUTER",
  "SWITCH",
  "IOT",
  "OT",
  "PLC",
  "SCADA",
  "STORAGE",
  "VIRTUAL_MACHINE",
  "OTHER",
]);

const VALID_CRITICALITIES = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);

const VALID_RELATIONSHIPS = new Set([
  "CONNECTS_TO",
  "DEPENDS_ON",
  "HOSTED_ON",
  "LOCATED_IN",
  "MANAGED_BY",
  "PROTECTS",
  "SERVES",
  "MEMBER_OF",
  "UPLINK_TO",
  "DOWNLINK_TO",
]);

const VALID_HEALTH_STATES = new Set([
  "UNKNOWN",
  "HEALTHY",
  "DEGRADED",
  "WARNING",
  "CRITICAL",
  "OFFLINE",
  "MAINTENANCE",
]);

const IPV4_REGEX =
  /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
const MAC_REGEX = /^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$/;

export class InfrastructureService {
  // ─── Sites ─────────────────────────────────────────────────────────────────

  static async createSite(
    orgId: number,
    data: {
      name: string;
      code: string;
      description?: string | null;
      site_type?: string;
      address?: string | null;
      city?: string | null;
      state?: string | null;
      country?: string | null;
      postal_code?: string | null;
      timezone?: string | null;
      latitude?: number | null;
      longitude?: number | null;
      status?: string;
    },
    userContext?: { id: number; username: string; ip?: string },
  ): Promise<Site> {
    if (!data.name || !data.name.trim())
      throw new Error("Site name is required.");
    if (!data.code || !data.code.trim())
      throw new Error("Site code is required.");

    const site = await InfrastructureRepository.createSite({
      ...data,
      organization_id: orgId,
    });

    if (userContext) {
      await logAudit(
        userContext.id,
        userContext.username,
        "SITE_CREATED",
        "infrastructure/site",
        `Created site "${site.name}" (Code: ${site.code})`,
        userContext.ip || "",
        orgId,
      );
    }
    return site;
  }

  static async listSites(orgId: number, status?: string): Promise<Site[]> {
    return InfrastructureRepository.listSites(orgId, status);
  }

  static async getSite(id: number, orgId: number): Promise<Site> {
    const site = await InfrastructureRepository.findSiteById(id, orgId);
    if (!site) throw new Error("Site not found or access denied.");
    return site;
  }

  static async updateSite(
    id: number,
    orgId: number,
    data: Partial<Site>,
    userContext?: { id: number; username: string; ip?: string },
  ): Promise<Site> {
    const site = await InfrastructureRepository.updateSite(id, data, orgId);
    if (userContext) {
      await logAudit(
        userContext.id,
        userContext.username,
        "SITE_UPDATED",
        "infrastructure/site",
        `Updated site ID ${id} (${site.name})`,
        userContext.ip || "",
        orgId,
      );
    }
    return site;
  }

  static async deleteSite(
    id: number,
    orgId: number,
    userContext?: { id: number; username: string; ip?: string },
  ): Promise<boolean> {
    const existing = await InfrastructureRepository.findSiteById(id, orgId);
    if (!existing) throw new Error("Site not found or access denied.");

    await InfrastructureRepository.deleteSite(id, orgId);
    if (userContext) {
      await logAudit(
        userContext.id,
        userContext.username,
        "SITE_DELETED",
        "infrastructure/site",
        `Deleted site ID ${id} (${existing.name})`,
        userContext.ip || "",
        orgId,
      );
    }
    return true;
  }

  // ─── Buildings ─────────────────────────────────────────────────────────────

  static async createBuilding(
    orgId: number,
    data: {
      site_id: number;
      name: string;
      code: string;
      description?: string | null;
      status?: string;
    },
  ): Promise<Building> {
    if (!data.name || !data.name.trim())
      throw new Error("Building name is required.");
    if (!data.code || !data.code.trim())
      throw new Error("Building code is required.");

    // Validate parent site ownership
    const site = await InfrastructureRepository.findSiteById(
      data.site_id,
      orgId,
    );
    if (!site) {
      throw new Error(
        `Referenced site ID ${data.site_id} not found in this organization.`,
      );
    }

    return InfrastructureRepository.createBuilding({
      ...data,
      organization_id: orgId,
    });
  }

  static async listBuildings(
    siteId?: number,
    orgId?: number,
  ): Promise<Building[]> {
    return InfrastructureRepository.listBuildings(siteId, orgId);
  }

  // ─── Floors ────────────────────────────────────────────────────────────────

  static async createFloor(
    orgId: number,
    data: {
      building_id: number;
      name: string;
      floor_number?: number;
      description?: string | null;
      status?: string;
    },
  ): Promise<Floor> {
    if (!data.name || !data.name.trim())
      throw new Error("Floor name is required.");

    // Validate parent building ownership
    const building = await InfrastructureRepository.findBuildingById(
      data.building_id,
      orgId,
    );
    if (!building) {
      throw new Error(
        `Referenced building ID ${data.building_id} not found in this organization.`,
      );
    }

    return InfrastructureRepository.createFloor({
      ...data,
      organization_id: orgId,
    });
  }

  static async listFloors(
    buildingId?: number,
    orgId?: number,
  ): Promise<Floor[]> {
    return InfrastructureRepository.listFloors(buildingId, orgId);
  }

  // ─── Rooms ─────────────────────────────────────────────────────────────────

  static async createRoom(
    orgId: number,
    data: {
      floor_id: number;
      name: string;
      code: string;
      room_type?: string;
      description?: string | null;
      status?: string;
    },
  ): Promise<Room> {
    if (!data.name || !data.name.trim())
      throw new Error("Room name is required.");
    if (!data.code || !data.code.trim())
      throw new Error("Room code is required.");

    return InfrastructureRepository.createRoom({
      ...data,
      organization_id: orgId,
    });
  }

  static async listRooms(floorId?: number, orgId?: number): Promise<Room[]> {
    return InfrastructureRepository.listRooms(floorId, orgId);
  }

  // ─── Racks ─────────────────────────────────────────────────────────────────

  static async createRack(
    orgId: number,
    data: {
      room_id: number;
      name: string;
      rack_number: string;
      height_u?: number;
      description?: string | null;
      status?: string;
    },
    userContext?: { id: number; username: string; ip?: string },
  ): Promise<Rack> {
    if (!data.name || !data.name.trim())
      throw new Error("Rack name is required.");
    if (!data.rack_number || !data.rack_number.trim())
      throw new Error("Rack number is required.");

    const rack = await InfrastructureRepository.createRack({
      ...data,
      organization_id: orgId,
    });

    if (userContext) {
      await logAudit(
        userContext.id,
        userContext.username,
        "RACK_CREATED",
        "infrastructure/rack",
        `Created rack "${rack.name}" (#${rack.rack_number})`,
        userContext.ip || "",
        orgId,
      );
    }
    return rack;
  }

  static async listRacks(roomId?: number, orgId?: number): Promise<Rack[]> {
    return InfrastructureRepository.listRacks(roomId, orgId);
  }

  // ─── Assets (Enterprise CMDB Core) ─────────────────────────────────────────

  static async createAsset(
    orgId: number,
    data: {
      name: string;
      hostname?: string | null;
      display_name?: string | null;
      description?: string | null;
      asset_type?: string;
      asset_category?: string;
      site_id?: number | null;
      building_id?: number | null;
      floor_id?: number | null;
      room_id?: number | null;
      rack_id?: number | null;
      rack_unit_position?: number | null;
      manufacturer?: string | null;
      model?: string | null;
      serial_number?: string | null;
      firmware_version?: string | null;
      status?: string;
      operational_state?: string;
      management_ip?: string | null;
      primary_ip?: string | null;
      mac_address?: string | null;
      owner?: string | null;
      department?: string | null;
      criticality?: string;
      latitude?: number | null;
      longitude?: number | null;
      metadata?: any;
    },
    userContext?: { id: number; username: string; ip?: string },
  ): Promise<Asset> {
    if (!data.name || !data.name.trim())
      throw new Error("Asset name is required.");

    // Validate category & criticality
    if (
      data.asset_category &&
      !VALID_ASSET_CATEGORIES.has(data.asset_category.toUpperCase())
    ) {
      throw new Error(`Invalid asset category "${data.asset_category}".`);
    }
    if (
      data.criticality &&
      !VALID_CRITICALITIES.has(data.criticality.toUpperCase())
    ) {
      throw new Error(
        `Invalid criticality "${data.criticality}". Must be LOW, MEDIUM, HIGH, or CRITICAL.`,
      );
    }

    // Validate IPs and MAC if provided
    if (data.primary_ip && !IPV4_REGEX.test(data.primary_ip)) {
      throw new Error(
        `Invalid primary IP address format: "${data.primary_ip}"`,
      );
    }
    if (data.management_ip && !IPV4_REGEX.test(data.management_ip)) {
      throw new Error(
        `Invalid management IP address format: "${data.management_ip}"`,
      );
    }
    if (data.mac_address && !MAC_REGEX.test(data.mac_address)) {
      throw new Error(`Invalid MAC address format: "${data.mac_address}"`);
    }

    // Validate hierarchy parent ownership if specified
    if (data.site_id) {
      const site = await InfrastructureRepository.findSiteById(
        data.site_id,
        orgId,
      );
      if (!site)
        throw new Error(
          `Referenced site ID ${data.site_id} does not belong to this organization.`,
        );
    }
    if (data.rack_id) {
      const rack = await InfrastructureRepository.findRackById(
        data.rack_id,
        orgId,
      );
      if (!rack)
        throw new Error(
          `Referenced rack ID ${data.rack_id} does not belong to this organization.`,
        );
    }

    const asset = await InfrastructureRepository.createAsset({
      ...data,
      organization_id: orgId,
      asset_category: (data.asset_category || "COMPUTE").toUpperCase(),
      criticality: (data.criticality || "MEDIUM").toUpperCase(),
    });

    if (userContext) {
      await logAudit(
        userContext.id,
        userContext.username,
        "ASSET_CREATED",
        "infrastructure/asset",
        `Created asset "${asset.name}" (Type: ${asset.asset_type}, Criticality: ${asset.criticality})`,
        userContext.ip || "",
        orgId,
      );
    }
    return asset;
  }

  static async getAsset(id: number, orgId: number): Promise<Asset> {
    const asset = await InfrastructureRepository.findAssetById(id, orgId);
    if (!asset) throw new Error("Asset not found or access denied.");
    return asset;
  }

  static async listAssets(options: {
    orgId: number;
    siteId?: number;
    rackId?: number;
    category?: string;
    status?: string;
    criticality?: string;
    search?: string;
    page?: number;
    limit?: number;
  }): Promise<{ assets: Asset[]; total: number; page: number; limit: number }> {
    return InfrastructureRepository.listAssets(options);
  }

  static async updateAsset(
    id: number,
    orgId: number,
    data: Partial<Asset>,
    userContext?: { id: number; username: string; ip?: string },
  ): Promise<Asset> {
    const existing = await InfrastructureRepository.findAssetById(id, orgId);
    if (!existing) throw new Error("Asset not found or access denied.");

    if (data.primary_ip && !IPV4_REGEX.test(data.primary_ip)) {
      throw new Error(
        `Invalid primary IP address format: "${data.primary_ip}"`,
      );
    }
    if (data.management_ip && !IPV4_REGEX.test(data.management_ip)) {
      throw new Error(
        `Invalid management IP address format: "${data.management_ip}"`,
      );
    }
    if (data.mac_address && !MAC_REGEX.test(data.mac_address)) {
      throw new Error(`Invalid MAC address format: "${data.mac_address}"`);
    }

    const updated = await InfrastructureRepository.updateAsset(id, data, orgId);

    if (userContext) {
      await logAudit(
        userContext.id,
        userContext.username,
        "ASSET_UPDATED",
        "infrastructure/asset",
        `Updated asset ID ${id} (${updated.name})`,
        userContext.ip || "",
        orgId,
      );
    }
    return updated;
  }

  static async deleteAsset(
    id: number,
    orgId: number,
    userContext?: { id: number; username: string; ip?: string },
  ): Promise<boolean> {
    const existing = await InfrastructureRepository.findAssetById(id, orgId);
    if (!existing) throw new Error("Asset not found or access denied.");

    await InfrastructureRepository.deleteAsset(id, orgId);

    if (userContext) {
      await logAudit(
        userContext.id,
        userContext.username,
        "ASSET_DELETED",
        "infrastructure/asset",
        `Deleted asset ID ${id} (${existing.name})`,
        userContext.ip || "",
        orgId,
      );
    }
    return true;
  }

  // ─── Interfaces ────────────────────────────────────────────────────────────

  static async addInterface(
    orgId: number,
    assetId: number,
    data: {
      name: string;
      interface_type?: string;
      mac_address?: string | null;
      ip_address?: string | null;
      subnet_mask?: string | null;
      vlan?: number | null;
      speed_mbps?: number | null;
      duplex?: string | null;
      admin_state?: string;
      operational_state?: string;
      description?: string | null;
      metadata?: any;
    },
  ): Promise<AssetInterface> {
    // Validate parent asset ownership
    const asset = await InfrastructureRepository.findAssetById(assetId, orgId);
    if (!asset) throw new Error("Asset not found or access denied.");

    if (data.ip_address && !IPV4_REGEX.test(data.ip_address)) {
      throw new Error(`Invalid IP address format: "${data.ip_address}"`);
    }
    if (data.mac_address && !MAC_REGEX.test(data.mac_address)) {
      throw new Error(`Invalid MAC address format: "${data.mac_address}"`);
    }

    return InfrastructureRepository.createInterface({
      ...data,
      asset_id: assetId,
      organization_id: orgId,
    });
  }

  static async listInterfaces(
    assetId: number,
    orgId: number,
  ): Promise<AssetInterface[]> {
    const asset = await InfrastructureRepository.findAssetById(assetId, orgId);
    if (!asset) throw new Error("Asset not found or access denied.");
    return InfrastructureRepository.listInterfacesByAssetId(assetId, orgId);
  }

  static async deleteInterface(
    interfaceId: number,
    orgId: number,
  ): Promise<boolean> {
    return InfrastructureRepository.deleteInterface(interfaceId, orgId);
  }

  // ─── Relationships (Graph Edges & Cross-Tenant Boundary Enforcement) ───────

  static async createRelationship(
    orgId: number,
    data: {
      source_asset_id: number;
      target_asset_id: number;
      relationship_type: string;
      direction?: string;
      source_interface?: string | null;
      target_interface?: string | null;
      status?: string;
      metadata?: any;
    },
    userContext?: { id: number; username: string; ip?: string },
  ): Promise<AssetRelationship> {
    const { source_asset_id, target_asset_id, relationship_type } = data;

    if (source_asset_id === target_asset_id) {
      throw new Error("Self-referential asset relationships are not allowed.");
    }

    const relTypeUpper = relationship_type.toUpperCase();
    if (!VALID_RELATIONSHIPS.has(relTypeUpper)) {
      throw new Error(
        `Invalid relationship type "${relationship_type}". Valid types: ${Array.from(VALID_RELATIONSHIPS).join(", ")}`,
      );
    }

    // MANDATORY TENANT ISOLATION:
    // Verify BOTH source and target assets exist and belong to the SAME organization.
    const sourceAsset = await InfrastructureRepository.findAssetById(
      source_asset_id,
      orgId,
    );
    if (!sourceAsset) {
      throw new Error(
        `Source asset ID ${source_asset_id} does not exist in this organization.`,
      );
    }

    const targetAsset = await InfrastructureRepository.findAssetById(
      target_asset_id,
      orgId,
    );
    if (!targetAsset) {
      throw new Error(
        `Target asset ID ${target_asset_id} does not exist in this organization.`,
      );
    }

    // Re-verify explicit organization match
    if (
      sourceAsset.organization_id !== orgId ||
      targetAsset.organization_id !== orgId
    ) {
      throw new Error("Cross-tenant relationships are strictly forbidden.");
    }

    const relationship = await InfrastructureRepository.createRelationship({
      ...data,
      organization_id: orgId,
      relationship_type: relTypeUpper,
    });

    if (userContext) {
      await logAudit(
        userContext.id,
        userContext.username,
        "RELATIONSHIP_CREATED",
        "infrastructure/relationship",
        `Created relationship: Asset ${source_asset_id} ${relTypeUpper} Asset ${target_asset_id}`,
        userContext.ip || "",
        orgId,
      );
    }

    return relationship;
  }

  static async listRelationships(options: {
    orgId: number;
    sourceAssetId?: number;
    targetAssetId?: number;
    assetId?: number;
  }): Promise<AssetRelationship[]> {
    return InfrastructureRepository.listRelationships(options);
  }

  static async deleteRelationship(
    id: number,
    orgId: number,
    userContext?: { id: number; username: string; ip?: string },
  ): Promise<boolean> {
    await InfrastructureRepository.deleteRelationship(id, orgId);
    if (userContext) {
      await logAudit(
        userContext.id,
        userContext.username,
        "RELATIONSHIP_DELETED",
        "infrastructure/relationship",
        `Deleted relationship ID ${id}`,
        userContext.ip || "",
        orgId,
      );
    }
    return true;
  }

  // ─── Health ────────────────────────────────────────────────────────────────

  static async recordHealth(
    orgId: number,
    assetId: number,
    data: {
      health_state: string;
      health_score?: number;
      reason?: string | null;
      source?: string;
      metadata?: any;
    },
  ): Promise<AssetHealth> {
    const asset = await InfrastructureRepository.findAssetById(assetId, orgId);
    if (!asset) throw new Error("Asset not found or access denied.");

    const healthStateUpper = data.health_state.toUpperCase();
    if (!VALID_HEALTH_STATES.has(healthStateUpper)) {
      throw new Error(`Invalid health state "${data.health_state}".`);
    }

    return InfrastructureRepository.recordHealth({
      ...data,
      health_state: healthStateUpper,
      asset_id: assetId,
      organization_id: orgId,
    });
  }

  static async getHealth(
    assetId: number,
    orgId: number,
  ): Promise<AssetHealth | null> {
    const asset = await InfrastructureRepository.findAssetById(assetId, orgId);
    if (!asset) throw new Error("Asset not found or access denied.");
    return InfrastructureRepository.getLatestHealthByAssetId(assetId, orgId);
  }
}
