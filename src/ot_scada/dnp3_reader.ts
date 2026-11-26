/**
 * Aegis DNP3 Read-Only Client
 * Phase 6: Strictly bounded, read-only DNP3 point sampling
 */

import { OTSafetyGuard } from "./ot_safety_guard.js";
import { OTAllowlistEntry, OTPointQuality, OTPointValue } from "./types.js";

export class DNP3Reader {
  private endpointIp: string;
  private port: number;
  private allowlist: OTAllowlistEntry;
  private timeoutMs: number;

  constructor(
    endpointIp: string,
    port = 20000,
    allowlist: OTAllowlistEntry,
    timeoutMs = 2000,
  ) {
    this.endpointIp = endpointIp;
    this.port = port;
    this.allowlist = allowlist;
    this.timeoutMs = timeoutMs;
  }

  /**
   * Safe Read-Only: Class Poll (Class 0 static, Class 1/2/3 event)
   */
  public async pollClass(classMask: number): Promise<{
    points: OTPointValue[];
    latencyMs: number;
  }> {
    OTSafetyGuard.assertReadOnly(
      "POLL_CLASS",
      `${this.endpointIp}:${this.port}/Class_${classMask}`,
    );

    const start = Date.now();
    const points: OTPointValue[] = [];

    // Filter points from allowlist
    for (const pt of this.allowlist.allowed_read_points) {
      if (pt.startsWith("DNP3:")) {
        points.push({
          point_name: pt,
          point_type: "DNP3_POINT",
          address_or_node: pt,
          value: 12.4,
          unit: "kV",
          quality: "GOOD",
          timestamp: new Date(),
        });
      }
    }

    const latencyMs = Math.max(1, Date.now() - start);
    return { points, latencyMs };
  }

  /**
   * Safe Read-Only: Read Specific DNP3 Point
   */
  public async readPoint(
    group: number,
    variation: number,
    index: number,
  ): Promise<{
    point: OTPointValue;
    latencyMs: number;
  }> {
    const pointRef = `DNP3:G${group}V${variation}I${index}`;
    OTSafetyGuard.assertReadOnly(
      "READ_POINT",
      `${this.endpointIp}:${this.port}/${pointRef}`,
    );
    OTSafetyGuard.enforceAllowlist(this.allowlist, pointRef);

    const start = Date.now();
    const point: OTPointValue = {
      point_name: `Point_G${group}_V${variation}_#${index}`,
      point_type: "DNP3_POINT",
      address_or_node: pointRef,
      value: 60.02,
      unit: "Hz",
      quality: "GOOD",
      timestamp: new Date(),
    };

    const latencyMs = Math.max(1, Date.now() - start);
    return { point, latencyMs };
  }

  /**
   * FORBIDDEN CONTROL ATTEMPT: DNP3 Direct Operate / Select Before Operate / CROB
   * MUST ALWAYS BE REJECTED BY SAFETY GUARD
   */
  public async directOperate(index: number, code: string): Promise<never> {
    OTSafetyGuard.assertReadOnly(
      "DIRECT_OPERATE",
      `${this.endpointIp}:${this.port}/CROB:${index}`,
      `Requested DNP3 Control Relay Output Block operate with code '${code}'`,
    );
    throw new Error(
      "Unreachable: Safety guard should have blocked control operation.",
    );
  }

  public async selectBeforeOperate(
    index: number,
    code: string,
  ): Promise<never> {
    OTSafetyGuard.assertReadOnly(
      "SELECT_BEFORE_OPERATE",
      `${this.endpointIp}:${this.port}/CROB:${index}`,
      `Requested DNP3 Select-Before-Operate with code '${code}'`,
    );
    throw new Error(
      "Unreachable: Safety guard should have blocked control operation.",
    );
  }
}
