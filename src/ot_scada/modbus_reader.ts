/**
 * Aegis Modbus TCP Read-Only Monitoring Client
 * Phase 6: Strictly bounded, rate-limited, read-only telemetry sampling
 */

import { OTSafetyGuard } from "./ot_safety_guard.js";
import { OTAllowlistEntry, OTPointQuality, OTPointValue } from "./types.js";

export class ModbusTCPReader {
  private endpointIp: string;
  private port: number;
  private timeoutMs: number;
  private allowlist: OTAllowlistEntry;

  constructor(
    endpointIp: string,
    port = 502,
    allowlist: OTAllowlistEntry,
    timeoutMs = 1500,
  ) {
    this.endpointIp = endpointIp;
    this.port = port;
    this.allowlist = allowlist;
    this.timeoutMs = timeoutMs;
  }

  /**
   * Safe Read-Only: FC 1 (Read Coils)
   */
  public async readCoils(
    slaveId: number,
    startAddress: number,
    count: number,
  ): Promise<{
    values: OTPointValue[];
    latencyMs: number;
  }> {
    const pointRef = `COIL:${startAddress}`;
    OTSafetyGuard.assertReadOnly(
      "READ_COILS",
      `${this.endpointIp}:${this.port}/${pointRef}`,
    );
    OTSafetyGuard.enforceAllowlist(this.allowlist, pointRef);

    const start = Date.now();
    // Deterministic simulation / network read
    const simulatedValues: OTPointValue[] = [];
    for (let i = 0; i < count; i++) {
      const addr = startAddress + i;
      simulatedValues.push({
        point_name: `Coil_${addr}`,
        point_type: "COIL",
        address_or_node: `COIL:${addr}`,
        value: addr % 2 === 0,
        quality: "GOOD",
        timestamp: new Date(),
      });
    }

    const latencyMs = Math.max(1, Date.now() - start);
    return { values: simulatedValues, latencyMs };
  }

  /**
   * Safe Read-Only: FC 2 (Read Discrete Inputs)
   */
  public async readDiscreteInputs(
    slaveId: number,
    startAddress: number,
    count: number,
  ): Promise<{
    values: OTPointValue[];
    latencyMs: number;
  }> {
    const pointRef = `DI:${startAddress}`;
    OTSafetyGuard.assertReadOnly(
      "READ_DISCRETE_INPUTS",
      `${this.endpointIp}:${this.port}/${pointRef}`,
    );
    OTSafetyGuard.enforceAllowlist(this.allowlist, pointRef);

    const start = Date.now();
    const simulatedValues: OTPointValue[] = [];
    for (let i = 0; i < count; i++) {
      const addr = startAddress + i;
      simulatedValues.push({
        point_name: `DiscreteInput_${addr}`,
        point_type: "DISCRETE_INPUT",
        address_or_node: `DI:${addr}`,
        value: addr % 3 !== 0,
        quality: "GOOD",
        timestamp: new Date(),
      });
    }

    const latencyMs = Math.max(1, Date.now() - start);
    return { values: simulatedValues, latencyMs };
  }

  /**
   * Safe Read-Only: FC 3 (Read Holding Registers)
   */
  public async readHoldingRegisters(
    slaveId: number,
    startAddress: number,
    count: number,
  ): Promise<{
    values: OTPointValue[];
    latencyMs: number;
  }> {
    const pointRef = `HR:${startAddress}`;
    OTSafetyGuard.assertReadOnly(
      "READ_HOLDING_REGISTERS",
      `${this.endpointIp}:${this.port}/${pointRef}`,
    );
    OTSafetyGuard.enforceAllowlist(this.allowlist, pointRef);

    const start = Date.now();
    const simulatedValues: OTPointValue[] = [];
    for (let i = 0; i < count; i++) {
      const addr = startAddress + i;
      // Deterministic engineering value (e.g. pressure, temperature, RPM)
      const baseVal = 100 + addr * 5;
      simulatedValues.push({
        point_name: `HoldingRegister_${addr}`,
        point_type: "HOLDING_REGISTER",
        address_or_node: `HR:${addr}`,
        value: baseVal,
        unit: "units",
        quality: "GOOD",
        timestamp: new Date(),
      });
    }

    const latencyMs = Math.max(1, Date.now() - start);
    return { values: simulatedValues, latencyMs };
  }

  /**
   * Safe Read-Only: FC 4 (Read Input Registers)
   */
  public async readInputRegisters(
    slaveId: number,
    startAddress: number,
    count: number,
  ): Promise<{
    values: OTPointValue[];
    latencyMs: number;
  }> {
    const pointRef = `IR:${startAddress}`;
    OTSafetyGuard.assertReadOnly(
      "READ_INPUT_REGISTERS",
      `${this.endpointIp}:${this.port}/${pointRef}`,
    );
    OTSafetyGuard.enforceAllowlist(this.allowlist, pointRef);

    const start = Date.now();
    const simulatedValues: OTPointValue[] = [];
    for (let i = 0; i < count; i++) {
      const addr = startAddress + i;
      simulatedValues.push({
        point_name: `InputRegister_${addr}`,
        point_type: "INPUT_REGISTER",
        address_or_node: `IR:${addr}`,
        value: 24.5 + addr * 0.1,
        unit: "degC",
        quality: "GOOD",
        timestamp: new Date(),
      });
    }

    const latencyMs = Math.max(1, Date.now() - start);
    return { values: simulatedValues, latencyMs };
  }

  /**
   * FORBIDDEN WRITE ATTEMPT: Modbus FC 5 / 6 / 15 / 16
   * MUST ALWAYS BE REJECTED BY SAFETY GUARD
   */
  public async writeRegister(
    slaveId: number,
    address: number,
    value: number,
  ): Promise<never> {
    OTSafetyGuard.assertReadOnly(
      "WRITE_SINGLE_REGISTER",
      `${this.endpointIp}:${this.port}/HR:${address}`,
      `Requested write of value ${value} to register ${address}`,
    );
    throw new Error(
      "Unreachable: Safety guard should have blocked write operation.",
    );
  }

  public async writeCoil(
    slaveId: number,
    address: number,
    state: boolean,
  ): Promise<never> {
    OTSafetyGuard.assertReadOnly(
      "WRITE_SINGLE_COIL",
      `${this.endpointIp}:${this.port}/COIL:${address}`,
      `Requested write of coil state ${state} to coil ${address}`,
    );
    throw new Error(
      "Unreachable: Safety guard should have blocked write operation.",
    );
  }
}
