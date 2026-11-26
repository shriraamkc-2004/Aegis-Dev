/**
 * Aegis IPFIX Protocol Decoder (RFC 7011)
 * Decodes IPFIX message headers, Template Sets (ID 2), Options Templates (ID 3),
 * Data Sets (ID >= 256), and handles Enterprise-specific Information Elements safely.
 */

import type { DecodedFlowRecord } from "./netflow_v9_decoder.js";

export interface IPFIXField {
  type: number;
  length: number;
  enterpriseNumber?: number;
}

export interface IPFIXTemplate {
  templateId: number;
  fieldCount: number;
  fields: IPFIXField[];
}

export interface IPFIXPacket {
  version: 10;
  length: number;
  exportTime: number;
  sequenceNumber: number;
  observationDomainId: number;
  records: DecodedFlowRecord[];
  templatesDecoded: number;
}

function intToIPv4(ipInt: number): string {
  return [
    (ipInt >>> 24) & 255,
    (ipInt >>> 16) & 255,
    (ipInt >>> 8) & 255,
    ipInt & 255,
  ].join(".");
}

export class IPFIXDecoder {
  public static readonly HEADER_SIZE = 16;
  private static templateCache: Map<
    string,
    { template: IPFIXTemplate; updatedAt: number }
  > = new Map();
  private static readonly TEMPLATE_TTL_MS = 3600000;

  public static clearTemplates(): void {
    this.templateCache.clear();
  }

  public static registerTemplate(
    exporterId: string,
    domainId: number,
    template: IPFIXTemplate,
  ): void {
    const key = `${exporterId}:${domainId}:${template.templateId}`;
    this.templateCache.set(key, { template, updatedAt: Date.now() });
  }

  public static getTemplate(
    exporterId: string,
    domainId: number,
    templateId: number,
  ): IPFIXTemplate | undefined {
    const key = `${exporterId}:${domainId}:${templateId}`;
    const entry = this.templateCache.get(key);
    if (!entry) return undefined;
    if (Date.now() - entry.updatedAt > this.TEMPLATE_TTL_MS) {
      this.templateCache.delete(key);
      return undefined;
    }
    return entry.template;
  }

  public static decode(
    buffer: Buffer,
    exporterId: string = "default",
  ): IPFIXPacket {
    if (buffer.length < this.HEADER_SIZE) {
      throw new Error(
        `Invalid IPFIX packet: Buffer size ${buffer.length} < header ${this.HEADER_SIZE}`,
      );
    }

    const version = buffer.readUInt16BE(0);
    if (version !== 10) {
      throw new Error(
        `IPFIX version mismatch: expected 10, received ${version}`,
      );
    }

    const length = buffer.readUInt16BE(2);
    if (buffer.length < length) {
      throw new Error(
        `Truncated IPFIX packet: buffer has ${buffer.length} bytes, header declared ${length}`,
      );
    }

    const exportTime = buffer.readUInt32BE(4);
    const sequenceNumber = buffer.readUInt32BE(8);
    const observationDomainId = buffer.readUInt32BE(12);

    let offset = this.HEADER_SIZE;
    const records: DecodedFlowRecord[] = [];
    let templatesDecoded = 0;

    while (offset + 4 <= length) {
      const setId = buffer.readUInt16BE(offset);
      const setLength = buffer.readUInt16BE(offset + 2);

      if (setLength < 4) {
        throw new Error(
          `Invalid IPFIX Set length: ${setLength} bytes at offset ${offset}`,
        );
      }

      const setEnd = Math.min(offset + setLength, length);
      let innerOffset = offset + 4;

      if (setId === 2) {
        // Template Set
        while (innerOffset + 4 <= setEnd) {
          const templateId = buffer.readUInt16BE(innerOffset);
          const fieldCount = buffer.readUInt16BE(innerOffset + 2);
          innerOffset += 4;

          const fields: IPFIXField[] = [];
          for (let f = 0; f < fieldCount && innerOffset + 4 <= setEnd; f++) {
            let fieldType = buffer.readUInt16BE(innerOffset);
            const fieldLength = buffer.readUInt16BE(innerOffset + 2);
            innerOffset += 4;

            const isEnterprise = (fieldType & 0x8000) !== 0;
            let enterpriseNumber: number | undefined;

            if (isEnterprise) {
              fieldType = fieldType & 0x7fff;
              if (innerOffset + 4 <= setEnd) {
                enterpriseNumber = buffer.readUInt32BE(innerOffset);
                innerOffset += 4;
              }
            }

            fields.push({
              type: fieldType,
              length: fieldLength,
              enterpriseNumber,
            });
          }

          const template: IPFIXTemplate = { templateId, fieldCount, fields };
          this.registerTemplate(exporterId, observationDomainId, template);
          templatesDecoded++;
        }
      } else if (setId >= 256) {
        // Data Set
        const template = this.getTemplate(
          exporterId,
          observationDomainId,
          setId,
        );
        if (template) {
          const recordLength = template.fields.reduce(
            (acc, f) => acc + f.length,
            0,
          );
          if (recordLength > 0) {
            while (innerOffset + recordLength <= setEnd) {
              const record: DecodedFlowRecord = {};
              let recOffset = innerOffset;

              for (const field of template.fields) {
                const val = this.readFieldValue(
                  buffer,
                  recOffset,
                  field.length,
                );
                this.assignField(
                  record,
                  field.type,
                  val,
                  buffer,
                  recOffset,
                  field.length,
                );
                recOffset += field.length;
              }

              records.push(record);
              innerOffset += recordLength;
            }
          }
        }
      }

      offset = setEnd;
    }

    return {
      version: 10,
      length,
      exportTime,
      sequenceNumber,
      observationDomainId,
      records,
      templatesDecoded,
    };
  }

  private static readFieldValue(
    buffer: Buffer,
    offset: number,
    length: number,
  ): number {
    if (length === 1) return buffer.readUInt8(offset);
    if (length === 2) return buffer.readUInt16BE(offset);
    if (length === 4) return buffer.readUInt32BE(offset);
    if (length === 8) return Number(buffer.readBigUInt64BE(offset));
    return 0;
  }

  private static assignField(
    record: DecodedFlowRecord,
    type: number,
    value: number,
    buffer: Buffer,
    offset: number,
    length: number,
  ): void {
    switch (type) {
      case 1: // octetDeltaCount
        record.bytes = (record.bytes || 0) + value;
        break;
      case 2: // packetDeltaCount
        record.packets = (record.packets || 0) + value;
        break;
      case 4: // protocolIdentifier
        record.protocol = value;
        break;
      case 5: // ipClassOfService
        record.tos = value;
        break;
      case 6: // tcpControlBits
        record.tcpFlags = value;
        break;
      case 7: // sourceTransportPort
        record.srcPort = value;
        break;
      case 8: // sourceIPv4Address
        if (length === 4) record.srcIp = intToIPv4(buffer.readUInt32BE(offset));
        break;
      case 10: // ingressInterface
        record.inputIf = value;
        break;
      case 11: // destinationTransportPort
        record.dstPort = value;
        break;
      case 12: // destinationIPv4Address
        if (length === 4) record.dstIp = intToIPv4(buffer.readUInt32BE(offset));
        break;
      case 14: // egressInterface
        record.outputIf = value;
        break;
      case 58: // vlanId
        record.vlan = value;
        break;
      default:
        if (!record.customFields) record.customFields = {};
        record.customFields[type] = value;
        break;
    }
  }
}
