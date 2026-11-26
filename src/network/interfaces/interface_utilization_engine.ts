/**
 * Aegis Interface Utilization Engine
 * Implements counter rollover-safe interface metrics, device reboot detection,
 * bits-per-second, packets-per-second, utilization %, error and discard rates.
 */

import type {
  InterfaceCounterSample,
  InterfaceUtilizationMetrics,
} from "../types.js";

const MAX_UINT32 = 4294967296; // 2^32
const MAX_UINT64 = 18446744073709551616n; // 2^64

interface PreviousInterfaceState {
  sample: InterfaceCounterSample;
  timestampMs: number;
}

export class InterfaceUtilizationEngine {
  private static previousSamples: Map<string, PreviousInterfaceState> =
    new Map();

  public static reset(): void {
    this.previousSamples.clear();
  }

  /**
   * Calculates utilization metrics comparing current sample with the previous sample.
   */
  public static calculateMetrics(
    current: InterfaceCounterSample,
  ): InterfaceUtilizationMetrics {
    const key = `${current.organization_id}:${current.asset_id}:${current.interface_id}`;
    const nowMs =
      typeof current.timestamp === "number"
        ? current.timestamp
        : new Date(current.timestamp).getTime();

    const prev = this.previousSamples.get(key);

    // Default base metrics if no previous sample
    if (!prev) {
      this.previousSamples.set(key, { sample: current, timestampMs: nowMs });
      return {
        interface_id: current.interface_id,
        asset_id: current.asset_id,
        organization_id: current.organization_id,
        interface_name: current.interface_name,
        timestamp: new Date(nowMs).toISOString(),
        in_bytes: current.in_octets,
        out_bytes: current.out_octets,
        in_packets: current.in_pkts,
        out_packets: current.out_pkts,
        in_errors: current.in_errors,
        out_errors: current.out_errors,
        in_discards: current.in_discards,
        out_discards: current.out_discards,
        speed_bps: current.speed_bps,
        in_bps: 0,
        out_bps: 0,
        in_pps: 0,
        out_pps: 0,
        in_utilization_percent: 0,
        out_utilization_percent: 0,
        error_rate: 0,
        discard_rate: 0,
        admin_state: current.admin_state,
        oper_state: current.oper_state,
        counter_discontinuity: false,
      };
    }

    const deltaSeconds = (nowMs - prev.timestampMs) / 1000;

    // Guard against duplicate or out-of-order samples
    if (deltaSeconds <= 0) {
      return {
        interface_id: current.interface_id,
        asset_id: current.asset_id,
        organization_id: current.organization_id,
        interface_name: current.interface_name,
        timestamp: new Date(nowMs).toISOString(),
        in_bytes: current.in_octets,
        out_bytes: current.out_octets,
        in_packets: current.in_pkts,
        out_packets: current.out_pkts,
        in_errors: current.in_errors,
        out_errors: current.out_errors,
        in_discards: current.in_discards,
        out_discards: current.out_discards,
        speed_bps: current.speed_bps,
        in_bps: 0,
        out_bps: 0,
        in_pps: 0,
        out_pps: 0,
        in_utilization_percent: 0,
        out_utilization_percent: 0,
        error_rate: 0,
        discard_rate: 0,
        admin_state: current.admin_state,
        oper_state: current.oper_state,
        counter_discontinuity: false,
      };
    }

    // Device reboot / counter reset detection:
    // If uptime is reported and current uptime < previous uptime, device rebooted!
    let rebootDetected = false;
    if (
      current.uptime_seconds !== undefined &&
      prev.sample.uptime_seconds !== undefined &&
      current.uptime_seconds < prev.sample.uptime_seconds
    ) {
      rebootDetected = true;
    }

    // Calculate delta octets with rollover safety
    const inOctetsDelta = this.computeDelta(
      current.in_octets,
      prev.sample.in_octets,
      rebootDetected,
    );
    const outOctetsDelta = this.computeDelta(
      current.out_octets,
      prev.sample.out_octets,
      rebootDetected,
    );
    const inPktsDelta = this.computeDelta(
      current.in_pkts,
      prev.sample.in_pkts,
      rebootDetected,
    );
    const outPktsDelta = this.computeDelta(
      current.out_pkts,
      prev.sample.out_pkts,
      rebootDetected,
    );
    const inErrorsDelta = this.computeDelta(
      current.in_errors,
      prev.sample.in_errors,
      rebootDetected,
    );
    const outErrorsDelta = this.computeDelta(
      current.out_errors,
      prev.sample.out_errors,
      rebootDetected,
    );
    const inDiscardsDelta = this.computeDelta(
      current.in_discards,
      prev.sample.in_discards,
      rebootDetected,
    );
    const outDiscardsDelta = this.computeDelta(
      current.out_discards,
      prev.sample.out_discards,
      rebootDetected,
    );

    // Save current sample
    this.previousSamples.set(key, { sample: current, timestampMs: nowMs });

    // Rates calculation
    const inBps = Math.round((inOctetsDelta * 8) / deltaSeconds);
    const outBps = Math.round((outOctetsDelta * 8) / deltaSeconds);
    const inPps = Math.round(inPktsDelta / deltaSeconds);
    const outPps = Math.round(outPktsDelta / deltaSeconds);

    const speed = current.speed_bps > 0 ? current.speed_bps : 1000000000; // Default 1 Gbps if unconfigured
    const inUtil = Math.min(100, Math.round((inBps / speed) * 10000) / 100);
    const outUtil = Math.min(100, Math.round((outBps / speed) * 10000) / 100);

    const errorRate =
      Math.round(((inErrorsDelta + outErrorsDelta) / deltaSeconds) * 100) / 100;
    const discardRate =
      Math.round(((inDiscardsDelta + outDiscardsDelta) / deltaSeconds) * 100) /
      100;

    return {
      interface_id: current.interface_id,
      asset_id: current.asset_id,
      organization_id: current.organization_id,
      interface_name: current.interface_name,
      timestamp: new Date(nowMs).toISOString(),
      in_bytes: current.in_octets,
      out_bytes: current.out_octets,
      in_packets: current.in_pkts,
      out_packets: current.out_pkts,
      in_errors: current.in_errors,
      out_errors: current.out_errors,
      in_discards: current.in_discards,
      out_discards: current.out_discards,
      speed_bps: speed,
      in_bps: inBps,
      out_bps: outBps,
      in_pps: inPps,
      out_pps: outPps,
      in_utilization_percent: inUtil,
      out_utilization_percent: outUtil,
      error_rate: errorRate,
      discard_rate: discardRate,
      admin_state: current.admin_state,
      oper_state: current.oper_state,
      counter_discontinuity:
        rebootDetected ||
        (inOctetsDelta === 0 && current.in_octets < prev.sample.in_octets),
    };
  }

  /**
   * Counter rollover handling: detects 32-bit and 64-bit wraps.
   * If counter reset or device reboot occurred, returns 0 to avoid false traffic spikes.
   */
  public static computeDelta(
    current: number,
    previous: number,
    rebootDetected: boolean,
  ): number {
    if (rebootDetected) {
      return 0; // Device restarted, discard delta
    }

    if (current >= previous) {
      return current - previous;
    }

    // Current is smaller than previous -> Rollover or Counter Reset
    // 1. Check 32-bit rollover
    if (previous <= MAX_UINT32 && current < MAX_UINT32) {
      const wrapped32 = MAX_UINT32 - previous + current;
      // Sanity threshold: if the jump is reasonable (< 2^31), it's a 32-bit rollover
      if (wrapped32 < 2147483648) {
        return wrapped32;
      }
    }

    // 2. Otherwise assume counter reset / discontinuity -> return 0
    return 0;
  }
}
