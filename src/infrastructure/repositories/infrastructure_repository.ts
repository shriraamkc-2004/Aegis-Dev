/**
 * Aegis Enterprise Infrastructure Foundation — Repository Layer
 * Implements persistent data access for Sites, Buildings, Floors, Rooms, Racks, Assets,
 * Interfaces, Relationships, and Health records.
 * Supports PostgreSQL via Prisma with transparent fallback for SQLite Demo Mode.
 */

import {
  getPrismaClient,
  isPostgresConnected,
} from "../../saas/prisma_client.js";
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

function db() {
  return getPrismaClient();
}

// In-Memory fallback store for Demo Mode / offline tests
class DemoInfrastructureStore {
  sites: Site[] = [];
  buildings: Building[] = [];
  floors: Floor[] = [];
  rooms: Room[] = [];
  racks: Rack[] = [];
  assets: Asset[] = [];
  interfaces: AssetInterface[] = [];
  relationships: AssetRelationship[] = [];
  healthRecords: AssetHealth[] = [];

  private nextId = {
    site: 1,
    building: 1,
    floor: 1,
    room: 1,
    rack: 1,
    asset: 1,
    interface: 1,
    relationship: 1,
    health: 1,
  };

  reset() {
    this.sites = [];
    this.buildings = [];
    this.floors = [];
    this.rooms = [];
    this.racks = [];
    this.assets = [];
    this.interfaces = [];
    this.relationships = [];
    this.healthRecords = [];
    this.nextId = {
      site: 1,
      building: 1,
      floor: 1,
      room: 1,
      rack: 1,
      asset: 1,
      interface: 1,
      relationship: 1,
      health: 1,
    };
  }

  nextSiteId() {
    return this.nextId.site++;
  }
  nextBuildingId() {
    return this.nextId.building++;
  }
  nextFloorId() {
    return this.nextId.floor++;
  }
  nextRoomId() {
    return this.nextId.room++;
  }
  nextRackId() {
    return this.nextId.rack++;
  }
  nextAssetId() {
    return this.nextId.asset++;
  }
  nextInterfaceId() {
    return this.nextId.interface++;
  }
  nextRelationshipId() {
    return this.nextId.relationship++;
  }
  nextHealthId() {
    return this.nextId.health++;
  }
}

export const demoStore = new DemoInfrastructureStore();

let forcePrismaMode: boolean | null = null;

export function setForcePrismaMode(val: boolean | null) {
  forcePrismaMode = val;
}

export async function shouldUsePrisma(): Promise<boolean> {
  if (forcePrismaMode !== null) return forcePrismaMode;
  if (process.env.MODE === "demo" || process.env.NODE_ENV === "test") {
    return false;
  }
  return isPostgresConnected();
}

export class InfrastructureRepository {
  // ─── Sites ─────────────────────────────────────────────────────────────────

  static async createSite(data: {
    organization_id: number;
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
  }): Promise<Site> {
    if (await shouldUsePrisma()) {
      return (await db().site.create({ data: data as any })) as unknown as Site;
    }
    const existing = demoStore.sites.find(
      (s) =>
        s.organization_id === data.organization_id &&
        s.code.toLowerCase() === data.code.toLowerCase(),
    );
    if (existing) {
      throw new Error(
        `Site code "${data.code}" already exists in this organization.`,
      );
    }
    const site: Site = {
      id: demoStore.nextSiteId(),
      organization_id: data.organization_id,
      name: data.name,
      code: data.code,
      description: data.description ?? null,
      site_type: data.site_type || "OFFICE",
      address: data.address ?? null,
      city: data.city ?? null,
      state: data.state ?? null,
      country: data.country ?? null,
      postal_code: data.postal_code ?? null,
      timezone: data.timezone ?? null,
      latitude: data.latitude ?? null,
      longitude: data.longitude ?? null,
      status: data.status || "ACTIVE",
      created_at: new Date(),
      updated_at: new Date(),
    };
    demoStore.sites.push(site);
    return site;
  }

  static async findSiteById(id: number, orgId?: number): Promise<Site | null> {
    if (await shouldUsePrisma()) {
      return (await db().site.findFirst({
        where: {
          id,
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
        },
      })) as unknown as Site | null;
    }
    const site = demoStore.sites.find((s) => s.id === id);
    if (!site) return null;
    if (orgId !== undefined && orgId !== 0 && site.organization_id !== orgId)
      return null;
    return site;
  }

  static async listSites(orgId?: number, status?: string): Promise<Site[]> {
    if (await shouldUsePrisma()) {
      return (await db().site.findMany({
        where: {
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
          ...(status && { status }),
        },
        orderBy: { name: "asc" },
      })) as unknown as Site[];
    }
    return demoStore.sites.filter((s) => {
      if (orgId !== undefined && orgId !== 0 && s.organization_id !== orgId)
        return false;
      if (status && s.status !== status) return false;
      return true;
    });
  }

  static async updateSite(
    id: number,
    data: Partial<Site>,
    orgId?: number,
  ): Promise<Site> {
    if (await shouldUsePrisma()) {
      const site = await this.findSiteById(id, orgId);
      if (!site) throw new Error("Site not found or access denied.");
      return (await db().site.update({
        where: { id },
        data: { ...data, updated_at: new Date() } as any,
      })) as unknown as Site;
    }
    const site = await this.findSiteById(id, orgId);
    if (!site) throw new Error("Site not found or access denied.");
    Object.assign(site, data, { updated_at: new Date() });
    return site;
  }

  static async deleteSite(id: number, orgId?: number): Promise<boolean> {
    if (await shouldUsePrisma()) {
      const site = await this.findSiteById(id, orgId);
      if (!site) throw new Error("Site not found or access denied.");
      await db().site.delete({ where: { id } });
      return true;
    }
    const idx = demoStore.sites.findIndex(
      (s) =>
        s.id === id &&
        (orgId === undefined || orgId === 0 || s.organization_id === orgId),
    );
    if (idx === -1) throw new Error("Site not found or access denied.");
    demoStore.sites.splice(idx, 1);
    return true;
  }

  // ─── Buildings ─────────────────────────────────────────────────────────────

  static async createBuilding(data: {
    organization_id: number;
    site_id: number;
    name: string;
    code: string;
    description?: string | null;
    status?: string;
  }): Promise<Building> {
    if (await shouldUsePrisma()) {
      return (await db().building.create({
        data: data as any,
      })) as unknown as Building;
    }
    const building: Building = {
      id: demoStore.nextBuildingId(),
      organization_id: data.organization_id,
      site_id: data.site_id,
      name: data.name,
      code: data.code,
      description: data.description ?? null,
      status: data.status || "ACTIVE",
      created_at: new Date(),
      updated_at: new Date(),
    };
    demoStore.buildings.push(building);
    return building;
  }

  static async findBuildingById(
    id: number,
    orgId?: number,
  ): Promise<Building | null> {
    if (await shouldUsePrisma()) {
      return (await db().building.findFirst({
        where: {
          id,
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
        },
      })) as unknown as Building | null;
    }
    const b = demoStore.buildings.find((x) => x.id === id);
    if (!b) return null;
    if (orgId !== undefined && orgId !== 0 && b.organization_id !== orgId)
      return null;
    return b;
  }

  static async listBuildings(
    siteId?: number,
    orgId?: number,
  ): Promise<Building[]> {
    if (await shouldUsePrisma()) {
      return (await db().building.findMany({
        where: {
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
          ...(siteId !== undefined && { site_id: siteId }),
        },
        orderBy: { name: "asc" },
      })) as unknown as Building[];
    }
    return demoStore.buildings.filter((b) => {
      if (orgId !== undefined && orgId !== 0 && b.organization_id !== orgId)
        return false;
      if (siteId !== undefined && b.site_id !== siteId) return false;
      return true;
    });
  }

  // ─── Floors ────────────────────────────────────────────────────────────────

  static async createFloor(data: {
    organization_id: number;
    building_id: number;
    name: string;
    floor_number?: number;
    description?: string | null;
    status?: string;
  }): Promise<Floor> {
    if (await shouldUsePrisma()) {
      return (await db().floor.create({
        data: data as any,
      })) as unknown as Floor;
    }
    const floor: Floor = {
      id: demoStore.nextFloorId(),
      organization_id: data.organization_id,
      building_id: data.building_id,
      name: data.name,
      floor_number: data.floor_number ?? 1,
      description: data.description ?? null,
      status: data.status || "ACTIVE",
      created_at: new Date(),
      updated_at: new Date(),
    };
    demoStore.floors.push(floor);
    return floor;
  }

  static async listFloors(
    buildingId?: number,
    orgId?: number,
  ): Promise<Floor[]> {
    if (await shouldUsePrisma()) {
      return (await db().floor.findMany({
        where: {
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
          ...(buildingId !== undefined && { building_id: buildingId }),
        },
        orderBy: { floor_number: "asc" },
      })) as unknown as Floor[];
    }
    return demoStore.floors.filter((f) => {
      if (orgId !== undefined && orgId !== 0 && f.organization_id !== orgId)
        return false;
      if (buildingId !== undefined && f.building_id !== buildingId)
        return false;
      return true;
    });
  }

  static async findFloorById(
    id: number,
    orgId?: number,
  ): Promise<Floor | null> {
    if (await shouldUsePrisma()) {
      return (await db().floor.findFirst({
        where: {
          id,
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
        },
      })) as unknown as Floor | null;
    }
    const f = demoStore.floors.find((x) => x.id === id);
    if (!f) return null;
    if (orgId !== undefined && orgId !== 0 && f.organization_id !== orgId)
      return null;
    return f;
  }

  // ─── Rooms ─────────────────────────────────────────────────────────────────

  static async createRoom(data: {
    organization_id: number;
    floor_id: number;
    name: string;
    code: string;
    room_type?: string;
    description?: string | null;
    status?: string;
  }): Promise<Room> {
    if (await shouldUsePrisma()) {
      return (await db().room.create({ data: data as any })) as unknown as Room;
    }
    const room: Room = {
      id: demoStore.nextRoomId(),
      organization_id: data.organization_id,
      floor_id: data.floor_id,
      name: data.name,
      code: data.code,
      room_type: data.room_type || "SERVER_ROOM",
      description: data.description ?? null,
      status: data.status || "ACTIVE",
      created_at: new Date(),
      updated_at: new Date(),
    };
    demoStore.rooms.push(room);
    return room;
  }

  static async listRooms(floorId?: number, orgId?: number): Promise<Room[]> {
    if (await shouldUsePrisma()) {
      return (await db().room.findMany({
        where: {
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
          ...(floorId !== undefined && { floor_id: floorId }),
        },
        orderBy: { name: "asc" },
      })) as unknown as Room[];
    }
    return demoStore.rooms.filter((r) => {
      if (orgId !== undefined && orgId !== 0 && r.organization_id !== orgId)
        return false;
      if (floorId !== undefined && r.floor_id !== floorId) return false;
      return true;
    });
  }

  static async findRoomById(id: number, orgId?: number): Promise<Room | null> {
    if (await shouldUsePrisma()) {
      return (await db().room.findFirst({
        where: {
          id,
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
        },
      })) as unknown as Room | null;
    }
    const r = demoStore.rooms.find((x) => x.id === id);
    if (!r) return null;
    if (orgId !== undefined && orgId !== 0 && r.organization_id !== orgId)
      return null;
    return r;
  }

  // ─── Racks ─────────────────────────────────────────────────────────────────

  static async createRack(data: {
    organization_id: number;
    room_id: number;
    name: string;
    rack_number: string;
    height_u?: number;
    description?: string | null;
    status?: string;
  }): Promise<Rack> {
    if (await shouldUsePrisma()) {
      return (await db().rack.create({ data: data as any })) as unknown as Rack;
    }
    const rack: Rack = {
      id: demoStore.nextRackId(),
      organization_id: data.organization_id,
      room_id: data.room_id,
      name: data.name,
      rack_number: data.rack_number,
      height_u: data.height_u ?? 42,
      description: data.description ?? null,
      status: data.status || "ACTIVE",
      created_at: new Date(),
      updated_at: new Date(),
    };
    demoStore.racks.push(rack);
    return rack;
  }

  static async findRackById(id: number, orgId?: number): Promise<Rack | null> {
    if (await shouldUsePrisma()) {
      return (await db().rack.findFirst({
        where: {
          id,
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
        },
      })) as unknown as Rack | null;
    }
    const r = demoStore.racks.find((x) => x.id === id);
    if (!r) return null;
    if (orgId !== undefined && orgId !== 0 && r.organization_id !== orgId)
      return null;
    return r;
  }

  static async listRacks(roomId?: number, orgId?: number): Promise<Rack[]> {
    if (await shouldUsePrisma()) {
      return (await db().rack.findMany({
        where: {
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
          ...(roomId !== undefined && { room_id: roomId }),
        },
        orderBy: { rack_number: "asc" },
      })) as unknown as Rack[];
    }
    return demoStore.racks.filter((r) => {
      if (orgId !== undefined && orgId !== 0 && r.organization_id !== orgId)
        return false;
      if (roomId !== undefined && r.room_id !== roomId) return false;
      return true;
    });
  }

  // ─── Assets (Enterprise CMDB) ──────────────────────────────────────────────

  static async createAsset(data: {
    organization_id: number;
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
  }): Promise<Asset> {
    if (await shouldUsePrisma()) {
      return (await db().asset.create({
        data: data as any,
      })) as unknown as Asset;
    }
    const existing = demoStore.assets.find(
      (a) =>
        a.organization_id === data.organization_id &&
        a.name.toLowerCase() === data.name.toLowerCase(),
    );
    if (existing) {
      throw new Error(
        `Asset with name "${data.name}" already exists in this organization.`,
      );
    }

    const asset: Asset = {
      id: demoStore.nextAssetId(),
      organization_id: data.organization_id,
      site_id: data.site_id ?? null,
      building_id: data.building_id ?? null,
      floor_id: data.floor_id ?? null,
      room_id: data.room_id ?? null,
      rack_id: data.rack_id ?? null,
      rack_unit_position: data.rack_unit_position ?? null,
      name: data.name,
      hostname: data.hostname ?? null,
      display_name: data.display_name ?? data.name,
      description: data.description ?? null,
      asset_type: data.asset_type || "SERVER",
      asset_category: data.asset_category || "COMPUTE",
      manufacturer: data.manufacturer ?? null,
      model: data.model ?? null,
      serial_number: data.serial_number ?? null,
      firmware_version: data.firmware_version ?? null,
      status: data.status || "UNKNOWN",
      operational_state: data.operational_state || "OPERATIONAL",
      management_ip: data.management_ip ?? null,
      primary_ip: data.primary_ip ?? null,
      mac_address: data.mac_address ?? null,
      owner: data.owner ?? null,
      department: data.department ?? null,
      criticality: data.criticality || "MEDIUM",
      latitude: data.latitude ?? null,
      longitude: data.longitude ?? null,
      metadata: data.metadata ?? null,
      last_seen_at: null,
      created_at: new Date(),
      updated_at: new Date(),
    };
    demoStore.assets.push(asset);
    return asset;
  }

  static async findAssetById(
    id: number,
    orgId?: number,
  ): Promise<Asset | null> {
    if (await shouldUsePrisma()) {
      const record = await db().asset.findFirst({
        where: {
          id,
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
        },
        include: {
          interfaces: true,
          health_records: {
            orderBy: { last_checked_at: "desc" },
            take: 1,
          },
          source_relations: {
            include: { target_asset: true },
          },
          target_relations: {
            include: { source_asset: true },
          },
        },
      });
      if (!record) return null;
      const res = record as any;
      res.health = res.health_records?.[0] || null;
      res.relationships = [
        ...(res.source_relations || []),
        ...(res.target_relations || []),
      ];
      return res as Asset;
    }

    const a = demoStore.assets.find((x) => x.id === id);
    if (!a) return null;
    if (orgId !== undefined && orgId !== 0 && a.organization_id !== orgId)
      return null;

    const copy = { ...a };
    copy.interfaces = demoStore.interfaces.filter((i) => i.asset_id === id);
    const health = demoStore.healthRecords
      .filter((h) => h.asset_id === id)
      .sort(
        (x, y) => y.last_checked_at.getTime() - x.last_checked_at.getTime(),
      )[0];
    copy.health = health || null;
    copy.relationships = demoStore.relationships.filter(
      (r) => r.source_asset_id === id || r.target_asset_id === id,
    );
    return copy;
  }

  static async listAssets(options: {
    orgId?: number;
    siteId?: number;
    rackId?: number;
    category?: string;
    status?: string;
    criticality?: string;
    search?: string;
    page?: number;
    limit?: number;
  }): Promise<{ assets: Asset[]; total: number; page: number; limit: number }> {
    const {
      orgId,
      siteId,
      rackId,
      category,
      status,
      criticality,
      search,
      page = 1,
      limit = 50,
    } = options;

    if (await shouldUsePrisma()) {
      const where: any = {
        ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
        ...(siteId !== undefined && { site_id: siteId }),
        ...(rackId !== undefined && { rack_id: rackId }),
        ...(category && { asset_category: category }),
        ...(status && { status }),
        ...(criticality && { criticality }),
      };

      if (search && search.trim()) {
        const q = search.trim();
        where.OR = [
          { name: { contains: q, mode: "insensitive" } },
          { hostname: { contains: q, mode: "insensitive" } },
          { primary_ip: { contains: q, mode: "insensitive" } },
          { management_ip: { contains: q, mode: "insensitive" } },
          { serial_number: { contains: q, mode: "insensitive" } },
        ];
      }

      const [total, records] = await Promise.all([
        db().asset.count({ where }),
        db().asset.findMany({
          where,
          include: {
            interfaces: true,
            health_records: {
              orderBy: { last_checked_at: "desc" },
              take: 1,
            },
          },
          orderBy: { name: "asc" },
          skip: (page - 1) * limit,
          take: limit,
        }),
      ]);

      const formatted = records.map((r: any) => ({
        ...r,
        health: r.health_records?.[0] || null,
      })) as Asset[];

      return { assets: formatted, total, page, limit };
    }

    // SQLite / Demo In-Memory filtering
    let filtered = demoStore.assets.filter((a) => {
      if (orgId !== undefined && orgId !== 0 && a.organization_id !== orgId)
        return false;
      if (siteId !== undefined && a.site_id !== siteId) return false;
      if (rackId !== undefined && a.rack_id !== rackId) return false;
      if (category && a.asset_category !== category) return false;
      if (status && a.status !== status) return false;
      if (criticality && a.criticality !== criticality) return false;
      if (search && search.trim()) {
        const q = search.toLowerCase().trim();
        const matches =
          a.name.toLowerCase().includes(q) ||
          (a.hostname && a.hostname.toLowerCase().includes(q)) ||
          (a.primary_ip && a.primary_ip.toLowerCase().includes(q)) ||
          (a.management_ip && a.management_ip.toLowerCase().includes(q)) ||
          (a.serial_number && a.serial_number.toLowerCase().includes(q));
        if (!matches) return false;
      }
      return true;
    });

    const total = filtered.length;
    const paginated = filtered
      .slice((page - 1) * limit, page * limit)
      .map((a) => {
        const copy = { ...a };
        copy.interfaces = demoStore.interfaces.filter(
          (i) => i.asset_id === a.id,
        );
        const health = demoStore.healthRecords
          .filter((h) => h.asset_id === a.id)
          .sort(
            (x, y) => y.last_checked_at.getTime() - x.last_checked_at.getTime(),
          )[0];
        copy.health = health || null;
        return copy;
      });

    return { assets: paginated, total, page, limit };
  }

  static async updateAsset(
    id: number,
    data: Partial<Asset>,
    orgId?: number,
  ): Promise<Asset> {
    if (await shouldUsePrisma()) {
      const asset = await this.findAssetById(id, orgId);
      if (!asset) throw new Error("Asset not found or access denied.");
      return (await db().asset.update({
        where: { id },
        data: { ...data, updated_at: new Date() } as any,
      })) as unknown as Asset;
    }

    const asset = await this.findAssetById(id, orgId);
    if (!asset) throw new Error("Asset not found or access denied.");
    const target = demoStore.assets.find((x) => x.id === id)!;
    Object.assign(target, data, { updated_at: new Date() });
    return target;
  }

  static async deleteAsset(id: number, orgId?: number): Promise<boolean> {
    if (await shouldUsePrisma()) {
      const asset = await this.findAssetById(id, orgId);
      if (!asset) throw new Error("Asset not found or access denied.");
      await db().asset.delete({ where: { id } });
      return true;
    }

    const idx = demoStore.assets.findIndex(
      (a) =>
        a.id === id &&
        (orgId === undefined || orgId === 0 || a.organization_id === orgId),
    );
    if (idx === -1) throw new Error("Asset not found or access denied.");
    demoStore.assets.splice(idx, 1);
    // Cascade cleanup in demo store
    demoStore.interfaces = demoStore.interfaces.filter(
      (i) => i.asset_id !== id,
    );
    demoStore.relationships = demoStore.relationships.filter(
      (r) => r.source_asset_id !== id && r.target_asset_id !== id,
    );
    demoStore.healthRecords = demoStore.healthRecords.filter(
      (h) => h.asset_id !== id,
    );
    return true;
  }

  // ─── Asset Interfaces ──────────────────────────────────────────────────────

  static async createInterface(data: {
    organization_id: number;
    asset_id: number;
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
  }): Promise<AssetInterface> {
    if (await shouldUsePrisma()) {
      return (await db().assetInterface.create({
        data: data as any,
      })) as unknown as AssetInterface;
    }

    const iface: AssetInterface = {
      id: demoStore.nextInterfaceId(),
      organization_id: data.organization_id,
      asset_id: data.asset_id,
      name: data.name,
      interface_type: data.interface_type || "ETHERNET",
      mac_address: data.mac_address ?? null,
      ip_address: data.ip_address ?? null,
      subnet_mask: data.subnet_mask ?? null,
      vlan: data.vlan ?? null,
      speed_mbps: data.speed_mbps ?? null,
      duplex: data.duplex ?? "FULL",
      admin_state: data.admin_state || "UP",
      operational_state: data.operational_state || "UP",
      description: data.description ?? null,
      metadata: data.metadata ?? null,
      created_at: new Date(),
      updated_at: new Date(),
    };
    demoStore.interfaces.push(iface);
    return iface;
  }

  static async listInterfacesByAssetId(
    assetId: number,
    orgId?: number,
  ): Promise<AssetInterface[]> {
    if (await shouldUsePrisma()) {
      return (await db().assetInterface.findMany({
        where: {
          asset_id: assetId,
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
        },
        orderBy: { name: "asc" },
      })) as unknown as AssetInterface[];
    }
    return demoStore.interfaces.filter(
      (i) =>
        i.asset_id === assetId &&
        (orgId === undefined || orgId === 0 || i.organization_id === orgId),
    );
  }

  static async deleteInterface(
    interfaceId: number,
    orgId?: number,
  ): Promise<boolean> {
    if (await shouldUsePrisma()) {
      const iface = await db().assetInterface.findFirst({
        where: {
          id: interfaceId,
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
        },
      });
      if (!iface) throw new Error("Interface not found or access denied.");
      await db().assetInterface.delete({ where: { id: interfaceId } });
      return true;
    }
    const idx = demoStore.interfaces.findIndex(
      (i) =>
        i.id === interfaceId &&
        (orgId === undefined || orgId === 0 || i.organization_id === orgId),
    );
    if (idx === -1) throw new Error("Interface not found or access denied.");
    demoStore.interfaces.splice(idx, 1);
    return true;
  }

  // ─── Asset Relationships ───────────────────────────────────────────────────

  static async createRelationship(data: {
    organization_id: number;
    source_asset_id: number;
    target_asset_id: number;
    relationship_type: string;
    direction?: string;
    source_interface?: string | null;
    target_interface?: string | null;
    status?: string;
    metadata?: any;
  }): Promise<AssetRelationship> {
    if (await shouldUsePrisma()) {
      return (await db().assetRelationship.create({
        data: data as any,
        include: {
          source_asset: true,
          target_asset: true,
        },
      })) as unknown as AssetRelationship;
    }

    const rel: AssetRelationship = {
      id: demoStore.nextRelationshipId(),
      organization_id: data.organization_id,
      source_asset_id: data.source_asset_id,
      target_asset_id: data.target_asset_id,
      relationship_type: data.relationship_type,
      direction: data.direction || "OUTBOUND",
      source_interface: data.source_interface ?? null,
      target_interface: data.target_interface ?? null,
      status: data.status || "ACTIVE",
      metadata: data.metadata ?? null,
      created_at: new Date(),
      updated_at: new Date(),
      source_asset: demoStore.assets.find((a) => a.id === data.source_asset_id),
      target_asset: demoStore.assets.find((a) => a.id === data.target_asset_id),
    };
    demoStore.relationships.push(rel);
    return rel;
  }

  static async listRelationships(options: {
    orgId?: number;
    sourceAssetId?: number;
    targetAssetId?: number;
    assetId?: number;
  }): Promise<AssetRelationship[]> {
    const { orgId, sourceAssetId, targetAssetId, assetId } = options;
    if (await shouldUsePrisma()) {
      const where: any = {
        ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
        ...(sourceAssetId !== undefined && { source_asset_id: sourceAssetId }),
        ...(targetAssetId !== undefined && { target_asset_id: targetAssetId }),
      };
      if (assetId !== undefined) {
        where.OR = [{ source_asset_id: assetId }, { target_asset_id: assetId }];
      }
      return (await db().assetRelationship.findMany({
        where,
        include: {
          source_asset: true,
          target_asset: true,
        },
        orderBy: { id: "asc" },
      })) as unknown as AssetRelationship[];
    }

    return demoStore.relationships.filter((r) => {
      if (orgId !== undefined && orgId !== 0 && r.organization_id !== orgId)
        return false;
      if (sourceAssetId !== undefined && r.source_asset_id !== sourceAssetId)
        return false;
      if (targetAssetId !== undefined && r.target_asset_id !== targetAssetId)
        return false;
      if (
        assetId !== undefined &&
        r.source_asset_id !== assetId &&
        r.target_asset_id !== assetId
      )
        return false;
      return true;
    });
  }

  static async deleteRelationship(
    id: number,
    orgId?: number,
  ): Promise<boolean> {
    if (await shouldUsePrisma()) {
      const rel = await db().assetRelationship.findFirst({
        where: {
          id,
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
        },
      });
      if (!rel) throw new Error("Relationship not found or access denied.");
      await db().assetRelationship.delete({ where: { id } });
      return true;
    }

    const idx = demoStore.relationships.findIndex(
      (r) =>
        r.id === id &&
        (orgId === undefined || orgId === 0 || r.organization_id === orgId),
    );
    if (idx === -1) throw new Error("Relationship not found or access denied.");
    demoStore.relationships.splice(idx, 1);
    return true;
  }

  // ─── Asset Health ──────────────────────────────────────────────────────────

  static async recordHealth(data: {
    organization_id: number;
    asset_id: number;
    health_state: string;
    health_score?: number;
    reason?: string | null;
    source?: string;
    metadata?: any;
  }): Promise<AssetHealth> {
    if (await shouldUsePrisma()) {
      return (await db().assetHealth.create({
        data: {
          ...data,
          health_score: data.health_score ?? 100.0,
          source: data.source || "MANUAL",
          last_checked_at: new Date(),
          last_changed_at: new Date(),
        } as any,
      })) as unknown as AssetHealth;
    }

    const health: AssetHealth = {
      id: demoStore.nextHealthId(),
      organization_id: data.organization_id,
      asset_id: data.asset_id,
      health_state: data.health_state,
      health_score: data.health_score ?? 100.0,
      reason: data.reason ?? null,
      source: data.source || "MANUAL",
      metadata: data.metadata ?? null,
      last_checked_at: new Date(),
      last_changed_at: new Date(),
      created_at: new Date(),
      updated_at: new Date(),
    };
    demoStore.healthRecords.push(health);
    return health;
  }

  static async getLatestHealthByAssetId(
    assetId: number,
    orgId?: number,
  ): Promise<AssetHealth | null> {
    if (await shouldUsePrisma()) {
      return (await db().assetHealth.findFirst({
        where: {
          asset_id: assetId,
          ...(orgId !== undefined && orgId !== 0 && { organization_id: orgId }),
        },
        orderBy: { last_checked_at: "desc" },
      })) as unknown as AssetHealth | null;
    }

    const records = demoStore.healthRecords.filter(
      (h) =>
        h.asset_id === assetId &&
        (orgId === undefined || orgId === 0 || h.organization_id === orgId),
    );
    if (records.length === 0) return null;
    return records.sort(
      (a, b) => b.last_checked_at.getTime() - a.last_checked_at.getTime(),
    )[0];
  }
}
