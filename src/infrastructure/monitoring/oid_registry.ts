/**
 * Aegis Enterprise Infrastructure & Network Monitoring — OID Registry
 * Structured SNMP OID catalog, vendor mappings, and 32/64-bit counter wrap handling.
 */

export interface OIDDefinition {
  oid: string;
  name: string;
  description: string;
  type:
    "string" | "integer" | "counter32" | "counter64" | "timeticks" | "gauge";
  unit?: string;
}

export const STANDARD_OIDS = {
  // RFC 1213 / MIB-II System Group
  system: {
    sysDescr: {
      oid: "1.3.6.1.2.1.1.1.0",
      name: "sysDescr",
      description: "Hardware / software description of the network device",
      type: "string" as const,
    },
    sysObjectID: {
      oid: "1.3.6.1.2.1.1.2.0",
      name: "sysObjectID",
      description: "Vendor authoritative identification of network entity",
      type: "string" as const,
    },
    sysUpTime: {
      oid: "1.3.6.1.2.1.1.3.0",
      name: "sysUpTime",
      description:
        "Time in hundredths of a second since device was last initialized",
      type: "timeticks" as const,
      unit: "centiseconds",
    },
    sysName: {
      oid: "1.3.6.1.2.1.1.5.0",
      name: "sysName",
      description: "Administratively assigned system name / hostname",
      type: "string" as const,
    },
  },

  // RFC 2863 / IF-MIB Interfaces Group
  interfaces: {
    ifNumber: {
      oid: "1.3.6.1.2.1.2.1.0",
      name: "ifNumber",
      description: "Total number of network interfaces present on device",
      type: "integer" as const,
    },
    ifTable: {
      ifIndex: "1.3.6.1.2.1.2.2.1.1",
      ifDescr: "1.3.6.1.2.1.2.2.1.2",
      ifType: "1.3.6.1.2.1.2.2.1.3",
      ifSpeed: "1.3.6.1.2.1.2.2.1.5", // bits per second
      ifPhysAddress: "1.3.6.1.2.1.2.2.1.6", // MAC
      ifAdminStatus: "1.3.6.1.2.1.2.2.1.7", // 1=up, 2=down, 3=testing
      ifOperStatus: "1.3.6.1.2.1.2.2.1.8", // 1=up, 2=down, 3=testing, 4=unknown
      ifInOctets: "1.3.6.1.2.1.2.2.1.10",
      ifInErrors: "1.3.6.1.2.1.2.2.1.14",
      ifInDiscards: "1.3.6.1.2.1.2.2.1.13",
      ifOutOctets: "1.3.6.1.2.1.2.2.1.16",
      ifOutErrors: "1.3.6.1.2.1.2.2.1.20",
      ifOutDiscards: "1.3.6.1.2.1.2.2.1.19",
    },
    // High-Capacity 64-bit counters (ifXTable)
    ifXTable: {
      ifName: "1.3.6.1.2.1.31.1.1.1.1",
      ifHCInOctets: "1.3.6.1.2.1.31.1.1.1.6",
      ifHCOutOctets: "1.3.6.1.2.1.31.1.1.1.10",
      ifHighSpeed: "1.3.6.1.2.1.31.1.1.1.15", // speed in megabits (Mbps)
    },
  },

  // Common Hardware Metrics across Vendors
  hardware: {
    // HOST-RESOURCES-MIB (RFC 2790 - standard for servers & Linux hosts)
    hrProcessorLoad: "1.3.6.1.2.1.25.3.3.1.2",
    hrStorageUsed: "1.3.6.1.2.1.25.2.3.1.6",
    hrStorageSize: "1.3.6.1.2.1.25.2.3.1.5",
  },
};

// Vendor-specific OID extensions
export const VENDOR_OIDS = {
  cisco: {
    // CISCO-PROCESS-MIB
    cpu5Min: {
      oid: "1.3.6.1.4.1.9.9.109.1.1.1.1.8.1",
      name: "cpmCPUTotal5minRev",
      description: "Cisco CPU utilization average over 5 minutes",
      type: "gauge" as const,
      unit: "%",
    },
    // CISCO-ENHANCED-MEMPOOL-MIB
    memUsed: {
      oid: "1.3.6.1.4.1.9.9.221.1.1.1.1.18.1",
      name: "cempMemPoolUsed",
      description: "Cisco used memory in bytes",
      type: "gauge" as const,
      unit: "bytes",
    },
    memFree: {
      oid: "1.3.6.1.4.1.9.9.221.1.1.1.1.20.1",
      name: "cempMemPoolFree",
      description: "Cisco free memory in bytes",
      type: "gauge" as const,
      unit: "bytes",
    },
  },
  paloAlto: {
    // PAN-COMMON-MIB
    cpuUtil: {
      oid: "1.3.6.1.4.1.25461.2.1.2.3.1.0",
      name: "panSysCpuUtil",
      description: "Palo Alto Management CPU Utilization",
      type: "gauge" as const,
      unit: "%",
    },
    memUtil: {
      oid: "1.3.6.1.4.1.25461.2.1.2.3.2.0",
      name: "panSysMemUtil",
      description: "Palo Alto Management Memory Utilization",
      type: "gauge" as const,
      unit: "%",
    },
  },
  netSnmp: {
    // UCD-SNMP-MIB (Linux servers)
    cpuIdle: "1.3.6.1.4.1.2021.11.11.0",
    memTotalReal: "1.3.6.1.4.1.2021.4.5.0",
    memAvailReal: "1.3.6.1.4.1.2021.4.6.0",
  },
};

const MAX_COUNTER_32 = 4294967295;
const MAX_COUNTER_64 = 18446744073709551615n;

export interface CounterSample {
  value: number | bigint;
  timestamp: number; // milliseconds
}

/**
 * Calculates accurate transfer rate (bytes/sec) handling 32-bit and 64-bit
 * counter wrapping, device reboots, and counter resets.
 */
export function calculateCounterDelta(
  current: CounterSample,
  previous: CounterSample,
  is64Bit: boolean = false,
): {
  deltaValue: number;
  deltaTimeSec: number;
  ratePerSec: number;
  resetDetected: boolean;
} {
  const deltaTimeSec = Math.max(
    (current.timestamp - previous.timestamp) / 1000,
    0.001,
  );

  let curVal =
    typeof current.value === "bigint"
      ? current.value
      : BigInt(Math.max(0, Math.floor(Number(current.value))));
  let prevVal =
    typeof previous.value === "bigint"
      ? previous.value
      : BigInt(Math.max(0, Math.floor(Number(previous.value))));

  // Normal monotonic increase
  if (curVal >= prevVal) {
    const delta = Number(curVal - prevVal);
    return {
      deltaValue: delta,
      deltaTimeSec,
      ratePerSec: delta / deltaTimeSec,
      resetDetected: false,
    };
  }

  // Counter rolled backwards (wrap or reset)
  const maxVal = is64Bit ? MAX_COUNTER_64 : BigInt(MAX_COUNTER_32);
  const potentialWrapDelta = curVal + (maxVal - prevVal) + 1n;

  // If the wrap delta is reasonable (less than 100Gbps bandwidth equivalent over 5 minutes)
  const reasonableThreshold = BigInt((100_000_000_000 / 8) * 300); // 100Gbps * 300s
  if (potentialWrapDelta < reasonableThreshold) {
    const delta = Number(potentialWrapDelta);
    return {
      deltaValue: delta,
      deltaTimeSec,
      ratePerSec: delta / deltaTimeSec,
      resetDetected: false,
    };
  }

  // Device reboot or counter clear detected: treat current value as baseline, report 0 rate safely
  return {
    deltaValue: 0,
    deltaTimeSec,
    ratePerSec: 0,
    resetDetected: true,
  };
}

/**
 * Calculate interface bandwidth utilization percentage:
 * Utilization % = ((inBytesPerSec + outBytesPerSec) * 8 * 100) / speedBps
 */
export function calculateInterfaceUtilization(
  inBytesRate: number,
  outBytesRate: number,
  ifSpeedBps: number,
): number {
  if (!ifSpeedBps || ifSpeedBps <= 0) return 0;
  // Total bps across full-duplex maximum
  const totalBps = (inBytesRate + outBytesRate) * 8;
  const util = (totalBps / ifSpeedBps) * 100;
  return Math.min(Math.max(Number(util.toFixed(2)), 0), 100);
}

export class OidRegistry {
  static system = {
    sysDescr: STANDARD_OIDS.system.sysDescr.oid,
    sysObjectID: STANDARD_OIDS.system.sysObjectID.oid,
    sysUpTime: STANDARD_OIDS.system.sysUpTime.oid,
    sysName: STANDARD_OIDS.system.sysName.oid,
  };
  static interfaces = {
    ifTable: "1.3.6.1.2.1.2.2.1",
    ifHCInOctets: STANDARD_OIDS.interfaces.ifXTable.ifHCInOctets,
    ifHCOutOctets: STANDARD_OIDS.interfaces.ifXTable.ifHCOutOctets,
  };
  static calculateCounterDelta(
    currentValue: bigint | number,
    previousValue: bigint | number,
    deltaTimeSec: number,
    is64Bit: boolean = false,
  ): number {
    const now = Date.now();
    const curSample: CounterSample = { value: currentValue, timestamp: now };
    const prevSample: CounterSample = {
      value: previousValue,
      timestamp: now - deltaTimeSec * 1000,
    };
    const res = calculateCounterDelta(curSample, prevSample, is64Bit);
    return res.ratePerSec;
  }
  static calculateInterfaceUtilization(
    inBytesRate: number,
    speedMbps: number,
  ): number {
    if (!speedMbps || speedMbps <= 0) return 0;
    const speedBps = speedMbps * 1000 * 1000;
    return calculateInterfaceUtilization(inBytesRate, 0, speedBps);
  }
}

export { OidRegistry as OIDRegistry };
