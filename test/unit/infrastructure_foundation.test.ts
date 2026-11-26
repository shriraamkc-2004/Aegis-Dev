/**
 * Aegis Enterprise Infrastructure Foundation — Comprehensive Test Suite
 * Phase 1: Location Hierarchy, CMDB Asset Inventory, Interfaces,
 * Relationships, Health Model, Topology Traversal, RBAC & Tenant Isolation.
 */

import {
  InfrastructureRepository,
  demoStore,
} from "../../src/infrastructure/repositories/infrastructure_repository.js";
import { InfrastructureService } from "../../src/infrastructure/services/infrastructure_service.js";
import { TopologyService } from "../../src/infrastructure/services/topology_service.js";
import { seedDemoInfrastructure } from "../../src/infrastructure/seed_demo.js";

describe("Enterprise Infrastructure Foundation (Phase 1)", () => {
  const ORG_A = 101;
  const ORG_B = 202;

  beforeEach(() => {
    demoStore.reset();
  });

  describe("1. Location Hierarchy (Site → Building → Floor → Room → Rack)", () => {
    it("should create a complete 5-tier location hierarchy", async () => {
      // 1. Site
      const site = await InfrastructureService.createSite(ORG_A, {
        name: "London Primary Datacenter",
        code: "DC-LON-01",
        site_type: "DATACENTER",
        city: "London",
        country: "UK",
        status: "ACTIVE",
      });
      expect(site.id).toBeDefined();
      expect(site.organization_id).toBe(ORG_A);
      expect(site.code).toBe("DC-LON-01");

      // 2. Building
      const bldg = await InfrastructureService.createBuilding(ORG_A, {
        site_id: site.id,
        name: "Datacenter Hall Alpha",
        code: "HALL-A",
        status: "ACTIVE",
      });
      expect(bldg.site_id).toBe(site.id);
      expect(bldg.organization_id).toBe(ORG_A);

      // 3. Floor
      const floor = await InfrastructureService.createFloor(ORG_A, {
        building_id: bldg.id,
        name: "Floor 1 Raised Floor",
        floor_number: 1,
        status: "ACTIVE",
      });
      expect(floor.building_id).toBe(bldg.id);
      expect(floor.floor_number).toBe(1);

      // 4. Room
      const room = await InfrastructureService.createRoom(ORG_A, {
        floor_id: floor.id,
        name: "Cage 04 Core Suite",
        code: "CAGE-04",
        room_type: "SERVER_ROOM",
        status: "ACTIVE",
      });
      expect(room.floor_id).toBe(floor.id);
      expect(room.room_type).toBe("SERVER_ROOM");

      // 5. Rack
      const rack = await InfrastructureService.createRack(ORG_A, {
        room_id: room.id,
        name: "Rack A-01",
        rack_number: "RACK-A01",
        height_u: 48,
        status: "ACTIVE",
      });
      expect(rack.room_id).toBe(room.id);
      expect(rack.height_u).toBe(48);

      // Verify list queries
      const siteList = await InfrastructureService.listSites(ORG_A);
      expect(siteList).toHaveLength(1);
      expect(siteList[0].name).toBe("London Primary Datacenter");

      const bldgList = await InfrastructureService.listBuildings(
        site.id,
        ORG_A,
      );
      expect(bldgList).toHaveLength(1);

      const rackList = await InfrastructureService.listRacks(room.id, ORG_A);
      expect(rackList).toHaveLength(1);
    });

    it("should prevent creating a building under a site from a different organization", async () => {
      const siteA = await InfrastructureService.createSite(ORG_A, {
        name: "Org A Site",
        code: "SITE-A",
      });

      // Org B tries to create a building referencing Org A's site
      await expect(
        InfrastructureService.createBuilding(ORG_B, {
          site_id: siteA.id,
          name: "Intruder Building",
          code: "BLDG-X",
        }),
      ).rejects.toThrow(/not found in this organization/);
    });
  });

  describe("2. Asset Inventory (Enterprise CMDB)", () => {
    it("should create, read, update, and delete infrastructure assets", async () => {
      const asset = await InfrastructureService.createAsset(ORG_A, {
        name: "Core-Switch-01",
        hostname: "coresw01.corp",
        asset_type: "SWITCH",
        asset_category: "SWITCH",
        criticality: "CRITICAL",
        status: "ONLINE",
        operational_state: "OPERATIONAL",
        primary_ip: "192.168.1.1",
        management_ip: "10.254.0.1",
        mac_address: "00:1A:2B:3C:4D:5E",
        manufacturer: "Cisco Systems",
        model: "Nexus 9300",
        serial_number: "FOC2219001",
      });

      expect(asset.id).toBeDefined();
      expect(asset.name).toBe("Core-Switch-01");
      expect(asset.criticality).toBe("CRITICAL");
      expect(asset.primary_ip).toBe("192.168.1.1");

      // Read by ID
      const fetched = await InfrastructureService.getAsset(asset.id, ORG_A);
      expect(fetched.id).toBe(asset.id);
      expect(fetched.manufacturer).toBe("Cisco Systems");

      // Update
      const updated = await InfrastructureService.updateAsset(asset.id, ORG_A, {
        status: "MAINTENANCE",
        operational_state: "TESTING",
      });
      expect(updated.status).toBe("MAINTENANCE");
      expect(updated.operational_state).toBe("TESTING");

      // List with filters
      const list = await InfrastructureService.listAssets({
        orgId: ORG_A,
        category: "SWITCH",
      });
      expect(list.assets).toHaveLength(1);
      expect(list.total).toBe(1);

      // Search filter
      const searchResult = await InfrastructureService.listAssets({
        orgId: ORG_A,
        search: "coresw01",
      });
      expect(searchResult.assets).toHaveLength(1);

      // Delete
      const deleted = await InfrastructureService.deleteAsset(asset.id, ORG_A);
      expect(deleted).toBe(true);

      await expect(
        InfrastructureService.getAsset(asset.id, ORG_A),
      ).rejects.toThrow(/not found/);
    });

    it("should reject duplicate asset names within the same organization", async () => {
      await InfrastructureService.createAsset(ORG_A, {
        name: "Web-Server-01",
        asset_type: "SERVER",
        asset_category: "SERVER",
      });

      await expect(
        InfrastructureService.createAsset(ORG_A, {
          name: "Web-Server-01",
          asset_type: "SERVER",
          asset_category: "SERVER",
        }),
      ).rejects.toThrow(/already exists in this organization/);
    });

    it("should reject invalid IP addresses and MAC formats", async () => {
      await expect(
        InfrastructureService.createAsset(ORG_A, {
          name: "Invalid-IP-Host",
          primary_ip: "999.999.999.999",
        }),
      ).rejects.toThrow(/Invalid primary IP address format/);

      await expect(
        InfrastructureService.createAsset(ORG_A, {
          name: "Invalid-MAC-Host",
          mac_address: "not-a-mac",
        }),
      ).rejects.toThrow(/Invalid MAC address format/);
    });
  });

  describe("3. Asset Interfaces", () => {
    it("should manage network interfaces on an asset", async () => {
      const server = await InfrastructureService.createAsset(ORG_A, {
        name: "Compute-Host-01",
        asset_type: "SERVER",
        asset_category: "COMPUTE",
      });

      const iface = await InfrastructureService.addInterface(ORG_A, server.id, {
        name: "eth0",
        interface_type: "ETHERNET",
        ip_address: "10.10.10.50",
        mac_address: "00:50:56:A1:B2:C3",
        speed_mbps: 10000,
        admin_state: "UP",
        operational_state: "UP",
      });

      expect(iface.id).toBeDefined();
      expect(iface.name).toBe("eth0");
      expect(iface.speed_mbps).toBe(10000);

      const ifaces = await InfrastructureService.listInterfaces(
        server.id,
        ORG_A,
      );
      expect(ifaces).toHaveLength(1);
      expect(ifaces[0].ip_address).toBe("10.10.10.50");

      await InfrastructureService.deleteInterface(iface.id, ORG_A);
      const remaining = await InfrastructureService.listInterfaces(
        server.id,
        ORG_A,
      );
      expect(remaining).toHaveLength(0);
    });
  });

  describe("4. Asset Relationships & Directional Traversal", () => {
    it("should create relationships and traverse downstream dependencies", async () => {
      // Create topology chain: Firewall -> Core Switch -> App Server -> Database
      const fw = await InfrastructureService.createAsset(ORG_A, {
        name: "FW-01",
        asset_type: "FIREWALL",
        asset_category: "FIREWALL",
      });
      const sw = await InfrastructureService.createAsset(ORG_A, {
        name: "SW-01",
        asset_type: "SWITCH",
        asset_category: "SWITCH",
      });
      const app = await InfrastructureService.createAsset(ORG_A, {
        name: "APP-01",
        asset_type: "SERVER",
        asset_category: "SERVER",
      });

      // Relationships
      await InfrastructureService.createRelationship(ORG_A, {
        source_asset_id: fw.id,
        target_asset_id: sw.id,
        relationship_type: "PROTECTS",
      });

      await InfrastructureService.createRelationship(ORG_A, {
        source_asset_id: sw.id,
        target_asset_id: app.id,
        relationship_type: "CONNECTS_TO",
      });

      // Downstream from FW-01 should reach SW-01 and APP-01
      const downstream = await TopologyService.getDownstreamDependencies(
        fw.id,
        ORG_A,
      );
      expect(downstream.root.id).toBe(fw.id);
      expect(downstream.dependents.map((d) => d.id)).toEqual(
        expect.arrayContaining([sw.id, app.id]),
      );
      expect(downstream.edges).toHaveLength(2);

      // Upstream from APP-01 should trace back to SW-01 and FW-01
      const upstream = await TopologyService.getUpstreamProviders(
        app.id,
        ORG_A,
      );
      expect(upstream.asset.id).toBe(app.id);
      expect(upstream.upstream.map((u) => u.id)).toEqual(
        expect.arrayContaining([sw.id, fw.id]),
      );
    });

    it("should prevent self-referential relationships", async () => {
      const server = await InfrastructureService.createAsset(ORG_A, {
        name: "Self-Loop-Host",
        asset_type: "SERVER",
      });

      await expect(
        InfrastructureService.createRelationship(ORG_A, {
          source_asset_id: server.id,
          target_asset_id: server.id,
          relationship_type: "CONNECTS_TO",
        }),
      ).rejects.toThrow(/Self-referential asset relationships are not allowed/);
    });
  });

  describe("5. Strict Tenant Isolation (Cross-Tenant Boundary Protection)", () => {
    it("should prevent Organization A from viewing or modifying Organization B assets", async () => {
      const assetA = await InfrastructureService.createAsset(ORG_A, {
        name: "Asset-Org-A",
        asset_type: "SERVER",
      });

      const assetB = await InfrastructureService.createAsset(ORG_B, {
        name: "Asset-Org-B",
        asset_type: "SERVER",
      });

      // Org A listing should never include Org B
      const listA = await InfrastructureService.listAssets({ orgId: ORG_A });
      expect(listA.assets.map((a) => a.id)).toContain(assetA.id);
      expect(listA.assets.map((a) => a.id)).not.toContain(assetB.id);

      // Org A accessing Org B by ID should be rejected
      await expect(
        InfrastructureService.getAsset(assetB.id, ORG_A),
      ).rejects.toThrow(/not found or access denied/);

      // Org A updating Org B should be rejected
      await expect(
        InfrastructureService.updateAsset(assetB.id, ORG_A, {
          status: "OFFLINE",
        }),
      ).rejects.toThrow(/not found or access denied/);

      // Org A deleting Org B should be rejected
      await expect(
        InfrastructureService.deleteAsset(assetB.id, ORG_A),
      ).rejects.toThrow(/not found or access denied/);
    });

    it("should strictly reject cross-tenant relationship creation", async () => {
      const assetA = await InfrastructureService.createAsset(ORG_A, {
        name: "Internal-Switch-OrgA",
        asset_type: "SWITCH",
      });

      const assetB = await InfrastructureService.createAsset(ORG_B, {
        name: "Foreign-Switch-OrgB",
        asset_type: "SWITCH",
      });

      // Org A attempts to connect its switch to Org B's switch
      await expect(
        InfrastructureService.createRelationship(ORG_A, {
          source_asset_id: assetA.id,
          target_asset_id: assetB.id,
          relationship_type: "CONNECTS_TO",
        }),
      ).rejects.toThrow(/does not exist in this organization/);

      // Attempting with Org B
      await expect(
        InfrastructureService.createRelationship(ORG_B, {
          source_asset_id: assetA.id,
          target_asset_id: assetB.id,
          relationship_type: "CONNECTS_TO",
        }),
      ).rejects.toThrow(/does not exist in this organization/);
    });
  });

  describe("6. Infrastructure Health Model", () => {
    it("should record and retrieve health state and scores", async () => {
      const asset = await InfrastructureService.createAsset(ORG_A, {
        name: "Production-DB-01",
        asset_type: "SERVER",
        asset_category: "DATABASE",
      });

      const health = await InfrastructureService.recordHealth(ORG_A, asset.id, {
        health_state: "HEALTHY",
        health_score: 98.5,
        reason: "Replication lag under 2ms, zero query drops",
        source: "TELEMETRY_ENGINE",
      });

      expect(health.health_state).toBe("HEALTHY");
      expect(health.health_score).toBe(98.5);

      const latest = await InfrastructureService.getHealth(asset.id, ORG_A);
      expect(latest?.health_state).toBe("HEALTHY");
      expect(latest?.health_score).toBe(98.5);
    });

    it("should reject invalid health state values", async () => {
      const asset = await InfrastructureService.createAsset(ORG_A, {
        name: "Test-Host",
      });

      await expect(
        InfrastructureService.recordHealth(ORG_A, asset.id, {
          health_state: "INVALID_STATE",
        }),
      ).rejects.toThrow(/Invalid health state/);
    });
  });

  describe("7. Demo Mode Seed & Topology Graph", () => {
    it("should seed demo topology and construct a valid graph", async () => {
      await seedDemoInfrastructure(1);

      const sites = await InfrastructureService.listSites(1);
      expect(sites.length).toBeGreaterThan(0);
      expect(sites[0].code).toBe("HQ-NYC");

      const { assets } = await InfrastructureService.listAssets({ orgId: 1 });
      expect(assets.length).toBeGreaterThanOrEqual(5);

      const firewall = assets.find((a) => a.name === "Firewall-01");
      const coreSw = assets.find((a) => a.name === "Core-SW-01");
      expect(firewall).toBeDefined();
      expect(coreSw).toBeDefined();

      const graph = await TopologyService.getTopologyGraph(1);
      expect(graph.nodes.length).toBeGreaterThanOrEqual(5);
      expect(graph.edges.length).toBeGreaterThanOrEqual(6);
      expect(graph.metadata.organization_id).toBe(1);
    });
  });
});
