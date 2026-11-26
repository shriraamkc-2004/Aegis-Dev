/**
 * Aegis OPC-UA Read-Only Client
 * Phase 6: Strictly bounded, read-only tag and node polling
 */

import { OTSafetyGuard } from "./ot_safety_guard.js";
import { OTAllowlistEntry, OTPointQuality, OTPointValue } from "./types.js";

export class OPCUAReader {
  private endpointUrl: string;
  private allowlist: OTAllowlistEntry;
  private timeoutMs: number;

  constructor(
    endpointUrl: string,
    allowlist: OTAllowlistEntry,
    timeoutMs = 2000,
  ) {
    this.endpointUrl = endpointUrl;
    this.allowlist = allowlist;
    this.timeoutMs = timeoutMs;
  }

  /**
   * Safe Read-Only: Read Node Value
   */
  public async readNodeValue(nodeId: string): Promise<{
    point: OTPointValue;
    latencyMs: number;
  }> {
    OTSafetyGuard.assertReadOnly("READ_NODE", `${this.endpointUrl}/${nodeId}`);
    OTSafetyGuard.enforceAllowlist(this.allowlist, nodeId);

    const start = Date.now();
    // Simulate reading telemetry tag (e.g. "ns=2;s=ReactorPressure", "ns=2;s=TurbineSpeed")
    const point: OTPointValue = {
      point_name: nodeId.split(";s=")[1] || nodeId,
      point_type: "OPC_NODE",
      address_or_node: nodeId,
      value: 142.8,
      unit: "psi",
      quality: "GOOD",
      timestamp: new Date(),
    };

    const latencyMs = Math.max(1, Date.now() - start);
    return { point, latencyMs };
  }

  /**
   * Safe Read-Only: Browse Nodes
   */
  public async browseNodes(parentNodeId: string): Promise<string[]> {
    OTSafetyGuard.assertReadOnly(
      "BROWSE_NODES",
      `${this.endpointUrl}/${parentNodeId}`,
    );
    return [
      `${parentNodeId}.Temperature`,
      `${parentNodeId}.Pressure`,
      `${parentNodeId}.FlowRate`,
    ];
  }

  /**
   * FORBIDDEN WRITE ATTEMPT: OPC-UA Write / SetPoint
   * MUST ALWAYS BE REJECTED BY SAFETY GUARD
   */
  public async writeNodeValue(nodeId: string, value: any): Promise<never> {
    OTSafetyGuard.assertReadOnly(
      "WRITE_VALUE",
      `${this.endpointUrl}/${nodeId}`,
      `Requested OPC-UA write of value '${JSON.stringify(value)}' to node ${nodeId}`,
    );
    throw new Error(
      "Unreachable: Safety guard should have blocked write operation.",
    );
  }

  /**
   * FORBIDDEN METHOD CALL: OPC-UA CallMethod
   * MUST ALWAYS BE REJECTED BY SAFETY GUARD
   */
  public async callMethod(
    objectId: string,
    methodId: string,
    args: any[],
  ): Promise<never> {
    OTSafetyGuard.assertReadOnly(
      "CALL_METHOD",
      `${this.endpointUrl}/${objectId}.${methodId}`,
      `Requested OPC-UA method call with args: ${JSON.stringify(args)}`,
    );
    throw new Error(
      "Unreachable: Safety guard should have blocked method execution.",
    );
  }
}
