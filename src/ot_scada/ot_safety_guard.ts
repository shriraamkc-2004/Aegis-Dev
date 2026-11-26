/**
 * Aegis Industrial OT/SCADA Safety Guard
 * Strict enforcement of Phase 6 Read-Only Boundary and Explicit Allowlisting
 */

import { OTAllowlistEntry, OTWriteOperationRejectedError } from "./types.js";

export class OTSafetyGuard {
  // Prohibited Modbus write operations and function codes
  private static readonly FORBIDDEN_MODBUS_OPERATIONS = new Set([
    "WRITE_SINGLE_COIL",
    "WRITE_COIL",
    "FC5",
    "WRITE_SINGLE_REGISTER",
    "WRITE_REGISTER",
    "FC6",
    "WRITE_MULTIPLE_COILS",
    "FC15",
    "WRITE_MULTIPLE_REGISTERS",
    "FC16",
    "MASK_WRITE_REGISTER",
    "FC22",
    "READ_WRITE_MULTIPLE_REGISTERS",
    "FC23",
  ]);

  // Prohibited OPC-UA write and invocation methods
  private static readonly FORBIDDEN_OPCUA_OPERATIONS = new Set([
    "WRITE",
    "WRITE_VALUE",
    "WRITE_VALUES",
    "CALL_METHOD",
    "EXECUTE_METHOD",
    "SET_POINT",
    "MODIFY_SUBSCRIPTION",
    "SET_MONITORING_MODE",
  ]);

  // Prohibited DNP3 control operations
  private static readonly FORBIDDEN_DNP3_OPERATIONS = new Set([
    "DIRECT_OPERATE",
    "SELECT_BEFORE_OPERATE",
    "DIRECT_OPERATE_NO_ACK",
    "CROB", // Control Relay Output Block
    "ANALOG_OUTPUT_COMMAND",
    "COLD_RESTART",
    "WARM_RESTART",
    "INITIALIZE_DATA",
  ]);

  /**
   * Asserts that an operation is strictly read-only.
   * If any write or control operation is requested, throws OTWriteOperationRejectedError.
   */
  public static assertReadOnly(
    operation: string,
    target: string,
    details?: string,
  ): void {
    const opNorm = operation
      .trim()
      .toUpperCase()
      .replace(/[\s-]+/g, "_");

    if (
      this.FORBIDDEN_MODBUS_OPERATIONS.has(opNorm) ||
      opNorm.includes("WRITE") ||
      opNorm.includes("SETPOINT") ||
      opNorm.includes("MODIFY") ||
      opNorm.includes("SET_POINT")
    ) {
      throw new OTWriteOperationRejectedError(
        operation,
        target,
        details ?? "Modbus/Industrial write detected",
      );
    }

    if (
      this.FORBIDDEN_OPCUA_OPERATIONS.has(opNorm) ||
      opNorm.includes("CALL") ||
      opNorm.includes("METHOD")
    ) {
      throw new OTWriteOperationRejectedError(
        operation,
        target,
        details ?? "OPC-UA node write / method call detected",
      );
    }

    if (
      this.FORBIDDEN_DNP3_OPERATIONS.has(opNorm) ||
      opNorm.includes("OPERATE") ||
      opNorm.includes("CONTROL") ||
      opNorm.includes("RESTART")
    ) {
      throw new OTWriteOperationRejectedError(
        operation,
        target,
        details ?? "DNP3 control command detected",
      );
    }
  }

  /**
   * Verifies if a read request point is explicitly allowlisted.
   */
  public static isPointAllowlisted(
    entry: OTAllowlistEntry | undefined,
    requestedPoint: string,
  ): boolean {
    if (!entry || !entry.is_enabled) {
      return false;
    }

    const normTarget = requestedPoint.trim().toUpperCase();
    return entry.allowed_read_points.some((p) => {
      const normP = p.trim().toUpperCase();
      if (normP === normTarget) return true;
      // Support address range matching (e.g. HR:100-110)
      if (normP.includes("-") && normP.startsWith(normTarget.split(":")[0])) {
        const [, range] = normP.split(":");
        const [start, end] = range.split("-").map(Number);
        const targetAddr = Number(normTarget.split(":")[1]);
        if (!isNaN(start) && !isNaN(end) && !isNaN(targetAddr)) {
          return targetAddr >= start && targetAddr <= end;
        }
      }
      return false;
    });
  }

  /**
   * Enforces allowlist before any poll operation is initiated.
   */
  public static enforceAllowlist(
    entry: OTAllowlistEntry | undefined,
    requestedPoint: string,
  ): void {
    if (!entry) {
      throw new Error(
        `[AEGIS OT SAFETY] Device is not allowlisted for monitoring. Polling blocked.`,
      );
    }
    if (!entry.is_enabled) {
      throw new Error(
        `[AEGIS OT SAFETY] Allowlist configuration for asset #${entry.asset_id} is disabled. Polling blocked.`,
      );
    }
    if (!this.isPointAllowlisted(entry, requestedPoint)) {
      throw new Error(
        `[AEGIS OT SAFETY] Point '${requestedPoint}' is not in the explicit allowlist for asset #${entry.asset_id}. Polling blocked.`,
      );
    }
  }
}
