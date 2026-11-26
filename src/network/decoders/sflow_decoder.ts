/**
 * Aegis sFlow v5 Protocol Decoder (RFC 3176)
 * Decodes sFlow v5 datagrams, Flow Samples (format 1), Raw Packet Headers,
 * and Generic Interface Counter Samples (format 2).
 */

import type { DecodedFlowRecord } from "./netflow_v9_decoder.js";

export interface SFlowInterfaceCounters {
  ifIndex: number;
  ifType: number;
  ifSpeedBps: number;
  ifDirection: number;
  ifAdminStatus: number;
  ifOperStatus: number;
  inOctets: number;
  inPkts: number;
  inErrors: number;
  inDiscards: number;
  outOctets: number;
  outPkts: number;
  outErrors: number;
  outDiscards: number;
}

export interface SFlowSample {
  sampleType: "FLOW" | "COUNTER";
  sampleSequence: number;
  sourceId: number;
  samplingRate?: number;
  inputIf?: number;
  outputIf?: number;
  flowRecord?: DecodedFlowRecord;
  counters?: SFlowInterfaceCounters;
}

export interface SFlowPacket {
  version: 5;
  agentIp: string;
  subAgentId: number;
  sequenceNumber: number;
  uptimeMs: number;
  numSamples: number;
  samples: SFlowSample[];
}

function intToIPv4(ipInt: number): string {
  return [
    (ipInt >>> 24) & 255,
    (ipInt >>> 16) & 255,
    (ipInt >>> 8) & 255,
    ipInt & 255,
  ].join(".");
}

export class SFlowDecoder {
  public static decode(buffer: Buffer): SFlowPacket {
    if (buffer.length < 28) {
      throw new Error(
        `Invalid sFlow packet: Buffer size ${buffer.length} < minimum header 28`,
      );
    }

    const version = buffer.readUInt32BE(0);
    if (version !== 5) {
      throw new Error(
        `sFlow version mismatch: expected 5, received ${version}`,
      );
    }

    const ipVersion = buffer.readUInt32BE(4);
    let offset = 8;
    let agentIp = "0.0.0.0";

    if (ipVersion === 1) {
      // IPv4
      if (buffer.length < offset + 4)
        throw new Error("Truncated sFlow IPv4 agent address");
      agentIp = intToIPv4(buffer.readUInt32BE(offset));
      offset += 4;
    } else if (ipVersion === 2) {
      // IPv6 (16 bytes)
      offset += 16;
      agentIp = "::1";
    }

    const subAgentId = buffer.readUInt32BE(offset);
    const sequenceNumber = buffer.readUInt32BE(offset + 4);
    const uptimeMs = buffer.readUInt32BE(offset + 8);
    const numSamples = buffer.readUInt32BE(offset + 12);
    offset += 16;

    const samples: SFlowSample[] = [];

    for (let s = 0; s < numSamples && offset + 8 <= buffer.length; s++) {
      const sampleFormatRaw = buffer.readUInt32BE(offset);
      const sampleLength = buffer.readUInt32BE(offset + 4);
      offset += 8;

      if (sampleLength < 0 || offset + sampleLength > buffer.length) {
        break; // Guard against corrupted sample length
      }

      const sampleEnd = offset + sampleLength;
      const format = sampleFormatRaw & 0x0fff; // Lower 12 bits

      if (format === 1) {
        // Flow Sample
        if (offset + 28 <= sampleEnd) {
          const sampleSeq = buffer.readUInt32BE(offset);
          const sourceId = buffer.readUInt32BE(offset + 4);
          const samplingRate = buffer.readUInt32BE(offset + 8);
          // samplePool (offset+12), drops (offset+16)
          const inputIf = buffer.readUInt32BE(offset + 20);
          const outputIf = buffer.readUInt32BE(offset + 24);
          const numRecords = buffer.readUInt32BE(offset + 28);
          let recOffset = offset + 32;

          let decodedRecord: DecodedFlowRecord | undefined;

          for (let r = 0; r < numRecords && recOffset + 8 <= sampleEnd; r++) {
            const recFormatRaw = buffer.readUInt32BE(recOffset);
            const recLength = buffer.readUInt32BE(recOffset + 4);
            recOffset += 8;

            const recEnd = Math.min(recOffset + recLength, sampleEnd);
            const recFormat = recFormatRaw & 0x0fff;

            if (recFormat === 1) {
              // Raw Packet Header
              if (recOffset + 16 <= recEnd) {
                const headerProtocol = buffer.readUInt32BE(recOffset); // 1 = Ethernet-ISO88023
                const frameLength = buffer.readUInt32BE(recOffset + 4);
                // stripped: recOffset + 8
                const headerSize = buffer.readUInt32BE(recOffset + 12);
                const rawHeader = buffer.subarray(
                  recOffset + 16,
                  Math.min(recOffset + 16 + headerSize, recEnd),
                );

                decodedRecord = this.parseEthernetIP(
                  rawHeader,
                  frameLength,
                  inputIf,
                  outputIf,
                );
              }
            } else if (recFormat === 1001 && decodedRecord) {
              // Extended Switch Data
              if (recOffset + 8 <= recEnd) {
                decodedRecord.vlan = buffer.readUInt32BE(recOffset);
              }
            }

            recOffset = recEnd + ((4 - (recLength % 4)) % 4); // sFlow XDR padding
          }

          if (decodedRecord) {
            samples.push({
              sampleType: "FLOW",
              sampleSequence: sampleSeq,
              sourceId,
              samplingRate,
              inputIf,
              outputIf,
              flowRecord: decodedRecord,
            });
          }
        }
      } else if (format === 2) {
        // Counter Sample
        if (offset + 12 <= sampleEnd) {
          const sampleSeq = buffer.readUInt32BE(offset);
          const sourceId = buffer.readUInt32BE(offset + 4);
          const numRecords = buffer.readUInt32BE(offset + 8);
          let recOffset = offset + 12;

          for (let r = 0; r < numRecords && recOffset + 8 <= sampleEnd; r++) {
            const recFormatRaw = buffer.readUInt32BE(recOffset);
            const recLength = buffer.readUInt32BE(recOffset + 4);
            recOffset += 8;

            const recEnd = Math.min(recOffset + recLength, sampleEnd);
            const recFormat = recFormatRaw & 0x0fff;

            if (recFormat === 1 && recOffset + 88 <= recEnd) {
              // Generic Interface Counters
              const ifIndex = buffer.readUInt32BE(recOffset);
              const ifType = buffer.readUInt32BE(recOffset + 4);
              const ifSpeedBps = Number(buffer.readBigUInt64BE(recOffset + 8));
              const ifDirection = buffer.readUInt32BE(recOffset + 16);
              const ifAdminStatus = buffer.readUInt32BE(recOffset + 20);
              const ifOperStatus = buffer.readUInt32BE(recOffset + 24);
              const inOctets = Number(buffer.readBigUInt64BE(recOffset + 28));
              const inPkts = buffer.readUInt32BE(recOffset + 36);
              // multicast (offset+40), broadcast (offset+44)
              const inDiscards = buffer.readUInt32BE(recOffset + 48);
              const inErrors = buffer.readUInt32BE(recOffset + 52);
              // unknownProto (offset+56)
              const outOctets = Number(buffer.readBigUInt64BE(recOffset + 60));
              const outPkts = buffer.readUInt32BE(recOffset + 68);
              const outDiscards = buffer.readUInt32BE(recOffset + 80);
              const outErrors = buffer.readUInt32BE(recOffset + 84);

              samples.push({
                sampleType: "COUNTER",
                sampleSequence: sampleSeq,
                sourceId,
                counters: {
                  ifIndex,
                  ifType,
                  ifSpeedBps,
                  ifDirection,
                  ifAdminStatus,
                  ifOperStatus,
                  inOctets,
                  inPkts,
                  inErrors,
                  inDiscards,
                  outOctets,
                  outPkts,
                  outErrors,
                  outDiscards,
                },
              });
            }

            recOffset = recEnd + ((4 - (recLength % 4)) % 4);
          }
        }
      }

      offset = sampleEnd;
    }

    return {
      version: 5,
      agentIp,
      subAgentId,
      sequenceNumber,
      uptimeMs,
      numSamples,
      samples,
    };
  }

  /**
   * Helper parser for Ethernet + IPv4 + TCP/UDP header
   */
  private static parseEthernetIP(
    raw: Buffer,
    frameLength: number,
    inputIf: number,
    outputIf: number,
  ): DecodedFlowRecord {
    const record: DecodedFlowRecord = {
      bytes: frameLength,
      packets: 1,
      inputIf,
      outputIf,
    };

    if (raw.length < 14) return record; // Less than Ethernet frame

    let ipOffset = 14;
    let etherType = raw.readUInt16BE(12);

    // VLAN Tag 802.1Q
    if (etherType === 0x8100 && raw.length >= 18) {
      const vlanTag = raw.readUInt16BE(14);
      record.vlan = vlanTag & 0x0fff;
      etherType = raw.readUInt16BE(16);
      ipOffset = 18;
    }

    // IPv4 check
    if (etherType === 0x0800 && raw.length >= ipOffset + 20) {
      const verIhl = raw.readUInt8(ipOffset);
      const ihl = (verIhl & 0x0f) * 4;
      record.tos = raw.readUInt8(ipOffset + 1);
      record.protocol = raw.readUInt8(ipOffset + 9);
      record.srcIp = intToIPv4(raw.readUInt32BE(ipOffset + 12));
      record.dstIp = intToIPv4(raw.readUInt32BE(ipOffset + 16));

      const l4Offset = ipOffset + ihl;
      if (raw.length >= l4Offset + 4) {
        record.srcPort = raw.readUInt16BE(l4Offset);
        record.dstPort = raw.readUInt16BE(l4Offset + 2);
      }
      if (record.protocol === 6 && raw.length >= l4Offset + 14) {
        // TCP Flags
        record.tcpFlags = raw.readUInt8(l4Offset + 13);
      }
    }

    return record;
  }
}
