/**
 * Phase 6 Test Suite: OT / SCADA Safe Read-Only Visibility & Critical Write-Rejection Verification
 */

import { DNP3Reader } from "../../src/ot_scada/dnp3_reader.js";
import { ModbusTCPReader } from "../../src/ot_scada/modbus_reader.js";
import { OPCUAReader } from "../../src/ot_scada/opcua_reader.js";
import { OTSafetyGuard } from "../../src/ot_scada/ot_safety_guard.js";
import { OTScadaService } from "../../src/ot_scada/service.js";
import {
  OTAllowlistEntry,
  OTAssetMetadata,
  OTWriteOperationRejectedError,
} from "../../src/ot_scada/types.js";

describe("Phase 6: Safe OT/SCADA Visibility & Write-Rejection Enforcement", () => {
  const mockAllowlist: OTAllowlistEntry = {
    id: "al-test-302",
    asset_id: 302,
    organization_id: 1,
    protocol: "MODBUS_TCP",
    endpoint_ip: "192.168.10.10",
    port: 502,
    allowed_read_points: ["HR:100-110", "COIL:1-8", "DI:1-4", "IR:1-4"],
    poll_interval_sec: 5,
    timeout_ms: 1000,
    max_requests_per_batch: 10,
    is_enabled: true,
  };

  const mockOpcuaAllowlist: OTAllowlistEntry = {
    id: "al-test-303",
    asset_id: 303,
    organization_id: 1,
    protocol: "OPC_UA",
    endpoint_ip: "192.168.10.20",
    port: 4840,
    allowed_read_points: ["ns=2;s=TurbineSpeed", "ns=2;s=ReactorPressure"],
    poll_interval_sec: 5,
    timeout_ms: 1500,
    max_requests_per_batch: 5,
    is_enabled: true,
  };

  const mockDnp3Allowlist: OTAllowlistEntry = {
    id: "al-test-304",
    asset_id: 304,
    organization_id: 1,
    protocol: "DNP3",
    endpoint_ip: "192.168.10.30",
    port: 20000,
    allowed_read_points: ["DNP3:G30V1I0", "DNP3:G30V1I1", "DNP3:G1V2I0"],
    poll_interval_sec: 10,
    timeout_ms: 2000,
    max_requests_per_batch: 5,
    is_enabled: true,
  };

  describe("Safe Read-Only Protocol Readers", () => {
    it("should allow safe read-only Modbus holding register & coil reads", async () => {
      const reader = new ModbusTCPReader("192.168.10.10", 502, mockAllowlist);

      // Read holding registers
      const hrResult = await reader.readHoldingRegisters(1, 100, 2);
      expect(hrResult.values.length).toBe(2);
      expect(hrResult.values[0].quality).toBe("GOOD");
      expect(hrResult.values[0].point_type).toBe("HOLDING_REGISTER");
      expect(hrResult.latencyMs).toBeGreaterThanOrEqual(1);

      // Read coils
      const coilResult = await reader.readCoils(1, 1, 4);
      expect(coilResult.values.length).toBe(4);
      expect(coilResult.values[0].point_type).toBe("COIL");
    });

    it("should allow safe read-only OPC-UA node value reads and browsing", async () => {
      const reader = new OPCUAReader(
        "opc.tcp://192.168.10.20:4840",
        mockOpcuaAllowlist,
      );

      const nodeResult = await reader.readNodeValue("ns=2;s=TurbineSpeed");
      expect(nodeResult.point.point_type).toBe("OPC_NODE");
      expect(nodeResult.point.quality).toBe("GOOD");
      expect(nodeResult.point.value).toBe(142.8);

      const browseResult = await reader.browseNodes("ns=2;s=TurbineGroup");
      expect(browseResult.length).toBeGreaterThan(0);
    });

    it("should allow safe read-only DNP3 class polling and point reads", async () => {
      const reader = new DNP3Reader("192.168.10.30", 20000, mockDnp3Allowlist);

      const pollResult = await reader.pollClass(0);
      expect(pollResult.points.length).toBeGreaterThanOrEqual(2);
      expect(pollResult.points[0].quality).toBe("GOOD");

      const pointResult = await reader.readPoint(30, 1, 0);
      expect(pointResult.point.address_or_node).toBe("DNP3:G30V1I0");
      expect(pointResult.point.quality).toBe("GOOD");
    });
  });

  describe("Allowlist Enforcement & Bounded Polling", () => {
    it("should reject reading a point not in the explicit allowlist", async () => {
      const reader = new ModbusTCPReader("192.168.10.10", 502, mockAllowlist);

      // HR:999 is not in HR:100-110 allowlist range
      await expect(reader.readHoldingRegisters(1, 999, 1)).rejects.toThrow(
        /Point 'HR:999' is not in the explicit allowlist/,
      );
    });

    it("should reject reading when allowlist configuration is disabled", async () => {
      const disabledAllowlist = { ...mockAllowlist, is_enabled: false };
      const reader = new ModbusTCPReader(
        "192.168.10.10",
        502,
        disabledAllowlist,
      );

      await expect(reader.readHoldingRegisters(1, 100, 1)).rejects.toThrow(
        /Allowlist configuration for asset #302 is disabled/,
      );
    });
  });

  describe("CRITICAL ITEM 67 SAFETY TEST: Write Operation Rejection", () => {
    it("MUST REJECT Modbus WRITE (FC 5, 6, 15, 16) with OTWriteOperationRejectedError", async () => {
      const reader = new ModbusTCPReader("192.168.10.10", 502, mockAllowlist);

      // Attempt Write Single Register (FC 6)
      await expect(reader.writeRegister(1, 100, 9999)).rejects.toThrow(
        OTWriteOperationRejectedError,
      );

      // Attempt Write Single Coil (FC 5)
      await expect(reader.writeCoil(1, 1, true)).rejects.toThrow(
        OTWriteOperationRejectedError,
      );

      // Direct assert on OTSafetyGuard with FC16
      expect(() => {
        OTSafetyGuard.assertReadOnly(
          "WRITE_MULTIPLE_REGISTERS",
          "192.168.10.10:502/HR:100-105",
        );
      }).toThrow(OTWriteOperationRejectedError);
    });

    it("MUST REJECT OPC-UA WRITE and CALL_METHOD with OTWriteOperationRejectedError", async () => {
      const reader = new OPCUAReader(
        "opc.tcp://192.168.10.20:4840",
        mockOpcuaAllowlist,
      );

      // Attempt Write Node Value
      await expect(
        reader.writeNodeValue("ns=2;s=TurbineSpeed", 5000),
      ).rejects.toThrow(OTWriteOperationRejectedError);

      // Attempt Call Method
      await expect(
        reader.callMethod("ns=2;s=TurbineController", "EmergencyStop", []),
      ).rejects.toThrow(OTWriteOperationRejectedError);
    });

    it("MUST REJECT DNP3 CONTROL COMMANDS (Direct Operate, SBO, CROB) with OTWriteOperationRejectedError", async () => {
      const reader = new DNP3Reader("192.168.10.30", 20000, mockDnp3Allowlist);

      // Attempt Direct Operate
      await expect(reader.directOperate(0, "PULSE_ON")).rejects.toThrow(
        OTWriteOperationRejectedError,
      );

      // Attempt Select-Before-Operate
      await expect(reader.selectBeforeOperate(0, "LATCH_ON")).rejects.toThrow(
        OTWriteOperationRejectedError,
      );

      // Direct CROB assert
      expect(() => {
        OTSafetyGuard.assertReadOnly("CROB", "192.168.10.30:20000/CROB:0");
      }).toThrow(OTWriteOperationRejectedError);
    });

    it("should verify that OTWriteOperationRejectedError contains violation metadata", () => {
      try {
        OTSafetyGuard.assertReadOnly(
          "MODIFY_SETPOINT",
          "192.168.10.10:502/HR:100",
          "Attempted setpoint modification",
        );
        fail("Expected error to be thrown");
      } catch (err: any) {
        expect(err.name).toBe("OTWriteOperationRejectedError");
        expect(err.violation_type).toBe("UNAUTHORIZED_WRITE_ATTEMPT");
        expect(err.attempted_operation).toBe("MODIFY_SETPOINT");
        expect(err.target).toBe("192.168.10.10:502/HR:100");
      }
    });
  });

  describe("OTScadaService Integration & Tenant Isolation", () => {
    it("should provide plant hierarchy and industrial zones", () => {
      const service = OTScadaService.getInstance();
      const plant = service.getPlantHierarchy(1);
      const zones = service.getZones(1);

      expect(plant).toBeDefined();
      expect(plant?.plant_id).toBe("PLANT-01");
      expect(zones.length).toBeGreaterThan(0);
      expect(zones[0].criticality).toBe("CRITICAL");
    });

    it("should isolate OT assets across organizations", () => {
      const service = OTScadaService.getInstance();
      const org1Assets = service.getOTAssets(1);
      const org2Assets = service.getOTAssets(2);

      expect(org1Assets.length).toBeGreaterThanOrEqual(5);
      expect(org2Assets.length).toBe(0);
    });

    it("should reject service-level attemptWriteOperation unconditionally", () => {
      const service = OTScadaService.getInstance();

      expect(() => {
        service.attemptWriteOperation("WRITE_COIL", "192.168.10.10:502/COIL:1");
      }).toThrow(OTWriteOperationRejectedError);
    });
  });
});
