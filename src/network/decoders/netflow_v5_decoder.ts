/**
 * Aegis NetFlow v5 Protocol Decoder
 * Implements Cisco NetFlow v5 standard 24-byte header and 48-byte fixed records.
 */

export interface NetFlowV5Record {
  srcIp: string;
  dstIp: string;
  nextHop: string;
  inputIf: number;
  outputIf: number;
  packets: number;
  bytes: number;
  firstSwitchedMs: number;
  lastSwitchedMs: number;
  srcPort: number;
  dstPort: number;
  tcpFlags: number;
  protocol: number;
  tos: number;
  srcAs: number;
  dstAs: number;
  srcMask: number;
  dstMask: number;
}

export interface NetFlowV5Packet {
  version: 5;
  count: number;
  sysUptimeMs: number;
  unixSecs: number;
  unixNanos: number;
  flowSequence: number;
  engineType: number;
  engineId: number;
  samplingInterval: number;
  records: NetFlowV5Record[];
}

function intToIPv4(ipInt: number): string {
  return [
    (ipInt >>> 24) & 255,
    (ipInt >>> 16) & 255,
    (ipInt >>> 8) & 255,
    ipInt & 255,
  ].join(".");
}

export class NetFlowV5Decoder {
  public static readonly HEADER_SIZE = 24;
  public static readonly RECORD_SIZE = 48;

  /**
   * Decodes a binary NetFlow v5 datagram. Throws informative errors on malformed payloads.
   */
  public static decode(buffer: Buffer): NetFlowV5Packet {
    if (buffer.length < this.HEADER_SIZE) {
      throw new Error(
        `Invalid NetFlow v5 packet: Buffer size ${buffer.length} < header ${this.HEADER_SIZE}`,
      );
    }

    const version = buffer.readUInt16BE(0);
    if (version !== 5) {
      throw new Error(
        `NetFlow version mismatch: expected 5, received ${version}`,
      );
    }

    const count = buffer.readUInt16BE(2);
    if (count < 0 || count > 30) {
      throw new Error(
        `Invalid NetFlow v5 record count: ${count} (expected 0-30)`,
      );
    }

    const expectedLength = this.HEADER_SIZE + count * this.RECORD_SIZE;
    if (buffer.length < expectedLength) {
      throw new Error(
        `Truncated NetFlow v5 payload: expected at least ${expectedLength} bytes, got ${buffer.length}`,
      );
    }

    const sysUptimeMs = buffer.readUInt32BE(4);
    const unixSecs = buffer.readUInt32BE(8);
    const unixNanos = buffer.readUInt32BE(12);
    const flowSequence = buffer.readUInt32BE(16);
    const engineType = buffer.readUInt8(20);
    const engineId = buffer.readUInt8(21);
    const samplingField = buffer.readUInt16BE(22);
    const samplingInterval = samplingField & 0x3fff || 1;

    const records: NetFlowV5Record[] = [];

    for (let i = 0; i < count; i++) {
      const offset = this.HEADER_SIZE + i * this.RECORD_SIZE;

      const srcIpInt = buffer.readUInt32BE(offset);
      const dstIpInt = buffer.readUInt32BE(offset + 4);
      const nextHopInt = buffer.readUInt32BE(offset + 8);
      const inputIf = buffer.readUInt16BE(offset + 12);
      const outputIf = buffer.readUInt16BE(offset + 14);
      const packets = buffer.readUInt32BE(offset + 16);
      const bytes = buffer.readUInt32BE(offset + 20);
      const firstSwitchedMs = buffer.readUInt32BE(offset + 24);
      const lastSwitchedMs = buffer.readUInt32BE(offset + 28);
      const srcPort = buffer.readUInt16BE(offset + 32);
      const dstPort = buffer.readUInt16BE(offset + 34);
      // offset + 36: pad1
      const tcpFlags = buffer.readUInt8(offset + 37);
      const protocol = buffer.readUInt8(offset + 38);
      const tos = buffer.readUInt8(offset + 39);
      const srcAs = buffer.readUInt16BE(offset + 40);
      const dstAs = buffer.readUInt16BE(offset + 42);
      const srcMask = buffer.readUInt8(offset + 44);
      const dstMask = buffer.readUInt8(offset + 45);

      records.push({
        srcIp: intToIPv4(srcIpInt),
        dstIp: intToIPv4(dstIpInt),
        nextHop: intToIPv4(nextHopInt),
        inputIf,
        outputIf,
        packets,
        bytes,
        firstSwitchedMs,
        lastSwitchedMs,
        srcPort,
        dstPort,
        tcpFlags,
        protocol,
        tos,
        srcAs,
        dstAs,
        srcMask,
        dstMask,
      });
    }

    return {
      version: 5,
      count,
      sysUptimeMs,
      unixSecs,
      unixNanos,
      flowSequence,
      engineType,
      engineId,
      samplingInterval,
      records,
    };
  }
}
