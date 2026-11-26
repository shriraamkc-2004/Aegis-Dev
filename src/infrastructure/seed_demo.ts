/**
 * Aegis Enterprise Infrastructure Foundation — Demo Mode Seed
 * Automatically initializes demo topology hierarchy in Demo Mode or when requested.
 *
 * Topology:
 *   Demo Site (HQ-NYC)
 *    └── Main Building (BLDG-01)
 *         └── Server Floor (Floor 2)
 *              └── Network Room (ROOM-201)
 *                   └── Rack-01 (42U)
 *                        ├── Firewall-01 (10.0.0.1)
 *                        ├── Core-SW-01 (10.0.0.2)
 *                        ├── Server-01 (10.0.1.10)
 *                        ├── NVR-01 (10.0.2.5)
 *                        └── Camera-01 (10.0.2.101)
 */

import {
  InfrastructureRepository,
  demoStore,
} from "./repositories/infrastructure_repository.js";
import { InfrastructureService } from "./services/infrastructure_service.js";

export async function seedDemoInfrastructure(orgId: number = 1): Promise<void> {
  const existingSites = await InfrastructureRepository.listSites(orgId);
  if (existingSites.length > 0) {
    return; // Already seeded
  }

  console.log(
    `[Infrastructure] Seeding demo infrastructure for organization ${orgId}...`,
  );

  // 1. Site
  const site = await InfrastructureService.createSite(orgId, {
    name: "Corporate Headquarters",
    code: "HQ-NYC",
    site_type: "HEADQUARTERS",
    city: "New York",
    state: "NY",
    country: "USA",
    timezone: "America/New_York",
    latitude: 40.7128,
    longitude: -74.006,
    status: "ACTIVE",
    description: "Primary enterprise headquarters and operations center",
  });

  // 2. Building
  const building = await InfrastructureService.createBuilding(orgId, {
    site_id: site.id,
    name: "Main Operations Tower",
    code: "BLDG-01",
    status: "ACTIVE",
    description: "Main commercial operations building",
  });

  // 3. Floor
  const floor = await InfrastructureService.createFloor(orgId, {
    building_id: building.id,
    name: "Level 2 Infrastructure Floor",
    floor_number: 2,
    status: "ACTIVE",
    description: "Secure datacenter and network operations floor",
  });

  // 4. Room
  const room = await InfrastructureService.createRoom(orgId, {
    floor_id: floor.id,
    name: "Network & Server Operations Room",
    code: "ROOM-201",
    room_type: "SERVER_ROOM",
    status: "ACTIVE",
    description: "Primary distribution frame and enterprise server room",
  });

  // 5. Rack
  const rack = await InfrastructureService.createRack(orgId, {
    room_id: room.id,
    name: "Core Infrastructure Rack",
    rack_number: "RACK-01",
    height_u: 42,
    status: "ACTIVE",
    description: "Core switching, edge firewalls, and application servers",
  });

  // 6. Assets
  const firewall = await InfrastructureService.createAsset(orgId, {
    site_id: site.id,
    building_id: building.id,
    floor_id: floor.id,
    room_id: room.id,
    rack_id: rack.id,
    rack_unit_position: 40,
    name: "Firewall-01",
    hostname: "fw-01.aegis.corp",
    display_name: "Edge Perimeter Firewall",
    asset_type: "FIREWALL",
    asset_category: "FIREWALL",
    manufacturer: "Palo Alto Networks",
    model: "PA-3260",
    serial_number: "PAN-FW-99214",
    firmware_version: "11.1.2-h3",
    status: "ONLINE",
    operational_state: "OPERATIONAL",
    management_ip: "10.0.0.1",
    primary_ip: "10.0.0.1",
    mac_address: "00:1B:17:00:01:01",
    criticality: "CRITICAL",
    owner: "SecOps Team",
    department: "Information Security",
  });

  const coreSwitch = await InfrastructureService.createAsset(orgId, {
    site_id: site.id,
    building_id: building.id,
    floor_id: floor.id,
    room_id: room.id,
    rack_id: rack.id,
    rack_unit_position: 38,
    name: "Core-SW-01",
    hostname: "coresw-01.aegis.corp",
    display_name: "Core Distribution Switch",
    asset_type: "SWITCH",
    asset_category: "SWITCH",
    manufacturer: "Cisco Systems",
    model: "Catalyst 9500-48Y4C",
    serial_number: "CSCO-CAT-88123",
    firmware_version: "IOS-XE 17.9.4",
    status: "ONLINE",
    operational_state: "OPERATIONAL",
    management_ip: "10.0.0.2",
    primary_ip: "10.0.0.2",
    mac_address: "00:1B:17:00:01:02",
    criticality: "CRITICAL",
    owner: "NetOps Team",
    department: "Enterprise Infrastructure",
  });

  const appServer = await InfrastructureService.createAsset(orgId, {
    site_id: site.id,
    building_id: building.id,
    floor_id: floor.id,
    room_id: room.id,
    rack_id: rack.id,
    rack_unit_position: 24,
    name: "Server-01",
    hostname: "app-srv-01.aegis.corp",
    display_name: "Production App Server 01",
    asset_type: "SERVER",
    asset_category: "SERVER",
    manufacturer: "Dell Technologies",
    model: "PowerEdge R750",
    serial_number: "DELL-PE-44910",
    firmware_version: "BIOS 2.12.0",
    status: "ONLINE",
    operational_state: "OPERATIONAL",
    management_ip: "10.0.1.10",
    primary_ip: "10.0.1.10",
    mac_address: "00:1B:17:00:02:10",
    criticality: "HIGH",
    owner: "DevOps Team",
    department: "Platform Engineering",
  });

  const nvr = await InfrastructureService.createAsset(orgId, {
    site_id: site.id,
    building_id: building.id,
    floor_id: floor.id,
    room_id: room.id,
    rack_id: rack.id,
    rack_unit_position: 18,
    name: "NVR-01",
    hostname: "nvr-sec-01.aegis.corp",
    display_name: "Security Surveillance NVR",
    asset_type: "NVR",
    asset_category: "NVR",
    manufacturer: "Axis Communications",
    model: "Camera Station S1148",
    serial_number: "AXIS-NVR-3301",
    firmware_version: "v5.42",
    status: "ONLINE",
    operational_state: "OPERATIONAL",
    management_ip: "10.0.2.5",
    primary_ip: "10.0.2.5",
    mac_address: "00:1B:17:00:03:05",
    criticality: "MEDIUM",
    owner: "Physical Security",
    department: "Corporate Security",
  });

  const camera = await InfrastructureService.createAsset(orgId, {
    site_id: site.id,
    building_id: building.id,
    floor_id: floor.id,
    room_id: room.id,
    name: "Camera-01",
    hostname: "cam-lobby-01.aegis.corp",
    display_name: "Main Lobby Entrance CCTV",
    asset_type: "CCTV_CAMERA",
    asset_category: "CCTV",
    manufacturer: "Hanwha Vision",
    model: "XNV-6080R",
    serial_number: "HAN-CAM-1109",
    firmware_version: "v2.20_210928",
    status: "ONLINE",
    operational_state: "OPERATIONAL",
    management_ip: "10.0.2.101",
    primary_ip: "10.0.2.101",
    mac_address: "00:1B:17:00:04:01",
    criticality: "MEDIUM",
    owner: "Physical Security",
    department: "Corporate Security",
  });

  // 7. Interfaces
  await InfrastructureService.addInterface(orgId, firewall.id, {
    name: "eth0/internal",
    interface_type: "ETHERNET",
    ip_address: "10.0.0.1",
    mac_address: "00:1B:17:00:01:01",
    speed_mbps: 10000,
    admin_state: "UP",
    operational_state: "UP",
  });

  await InfrastructureService.addInterface(orgId, coreSwitch.id, {
    name: "ge-0/0/1",
    interface_type: "FIBER",
    ip_address: "10.0.0.2",
    mac_address: "00:1B:17:00:01:02",
    speed_mbps: 10000,
    admin_state: "UP",
    operational_state: "UP",
  });

  await InfrastructureService.addInterface(orgId, appServer.id, {
    name: "eth0",
    interface_type: "ETHERNET",
    ip_address: "10.0.1.10",
    mac_address: "00:1B:17:00:02:10",
    speed_mbps: 1000,
    admin_state: "UP",
    operational_state: "UP",
  });

  // 8. Relationships
  await InfrastructureService.createRelationship(orgId, {
    source_asset_id: firewall.id,
    target_asset_id: coreSwitch.id,
    relationship_type: "PROTECTS",
    direction: "OUTBOUND",
    status: "ACTIVE",
  });

  await InfrastructureService.createRelationship(orgId, {
    source_asset_id: coreSwitch.id,
    target_asset_id: firewall.id,
    relationship_type: "UPLINK_TO",
    direction: "OUTBOUND",
    status: "ACTIVE",
  });

  await InfrastructureService.createRelationship(orgId, {
    source_asset_id: appServer.id,
    target_asset_id: coreSwitch.id,
    relationship_type: "CONNECTS_TO",
    direction: "OUTBOUND",
    status: "ACTIVE",
  });

  await InfrastructureService.createRelationship(orgId, {
    source_asset_id: appServer.id,
    target_asset_id: coreSwitch.id,
    relationship_type: "DEPENDS_ON",
    direction: "OUTBOUND",
    status: "ACTIVE",
  });

  await InfrastructureService.createRelationship(orgId, {
    source_asset_id: nvr.id,
    target_asset_id: coreSwitch.id,
    relationship_type: "CONNECTS_TO",
    direction: "OUTBOUND",
    status: "ACTIVE",
  });

  await InfrastructureService.createRelationship(orgId, {
    source_asset_id: camera.id,
    target_asset_id: coreSwitch.id,
    relationship_type: "CONNECTS_TO",
    direction: "OUTBOUND",
    status: "ACTIVE",
  });

  await InfrastructureService.createRelationship(orgId, {
    source_asset_id: camera.id,
    target_asset_id: nvr.id,
    relationship_type: "DEPENDS_ON",
    direction: "OUTBOUND",
    status: "ACTIVE",
  });

  // 9. Initial Health State records
  await InfrastructureService.recordHealth(orgId, firewall.id, {
    health_state: "HEALTHY",
    health_score: 99.0,
    reason: "All security profiles active, interfaces nominal",
    source: "INITIAL_SEED",
  });

  await InfrastructureService.recordHealth(orgId, coreSwitch.id, {
    health_state: "HEALTHY",
    health_score: 98.5,
    reason: "Spanning-tree stable, zero CRC errors",
    source: "INITIAL_SEED",
  });

  await InfrastructureService.recordHealth(orgId, appServer.id, {
    health_state: "HEALTHY",
    health_score: 97.0,
    reason: "Host OS operational, CPU/Mem baseline normal",
    source: "INITIAL_SEED",
  });

  await InfrastructureService.recordHealth(orgId, nvr.id, {
    health_state: "HEALTHY",
    health_score: 95.0,
    reason: "Storage pool healthy, recording active",
    source: "INITIAL_SEED",
  });

  await InfrastructureService.recordHealth(orgId, camera.id, {
    health_state: "HEALTHY",
    health_score: 94.0,
    reason: "RTSP stream ready, video analytics nominal",
    source: "INITIAL_SEED",
  });

  console.log(
    `[Infrastructure] Demo infrastructure seeded successfully for organization ${orgId}.`,
  );
}
