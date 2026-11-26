/**
 * Aegis NetFlow v9 Protocol Decoder
 * Implements RFC 3954 Template FlowSets, Data FlowSets, and caching of exporter template definitions.
 */

export interface FieldDefinition {
  type: number;
  length: number;
}

export interface NetFlowV9Template {
  templateId: number;
  fieldCount: number;
  fields: FieldDefinition[];
}

export interface DecodedFlowRecord {
  srcIp?: string;
  dstIp?: string;
  srcPort?: number;
  dstPort?: number;
  protocol?: number;
  bytes?: number;
  packets?: number;
  tcpFlags?: number;
  tos?: number;
  vlan?: number;
  inputIf?: number;
  outputIf?: number;
  firstSwitchedMs?: number;
  lastSwitchedMs?: number;
  customFields?: Record<number, any>;
}

export interface NetFlowV9Packet {
  version: 9;
  count: number;
  sysUptimeMs: number;
  unixSecs: number;
  sequenceNumber: number;
  sourceId: number;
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

export class NetFlowV9Decoder {
  public static readonly HEADER_SIZE = 20;

  // Template cache: key is `${exporterId}:${sourceId}:${templateId}`
  private static templateCache: Map<
    string,
    { template: NetFlowV9Template; updatedAt: number }
  > = new Map();
  private static readonly TEMPLATE_TTL_MS = 3600000; // 1 hour

  public static clearTemplates(): void {
    this.templateCache.clear();
  }

  public static registerTemplate(
    exporterId: string,
    sourceId: number,
    template: NetFlowV9Template,
  ): void {
    const key = `${exporterId}:${sourceId}:${template.templateId}`;
    this.templateCache.set(key, { template, updatedAt: Date.now() });
  }

  public static getTemplate(
    exporterId: string,
    sourceId: number,
    templateId: number,
  ): NetFlowV9Template | undefined {
    const key = `${exporterId}:${sourceId}:${templateId}`;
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
  ): NetFlowV9Packet {
    if (buffer.length < this.HEADER_SIZE) {
      throw new Error(
        `Invalid NetFlow v9 packet: Buffer size ${buffer.length} < header ${this.HEADER_SIZE}`,
      );
    }

    const version = buffer.readUInt16BE(0);
    if (version !== 9) {
      throw new Error(
        `NetFlow version mismatch: expected 9, received ${version}`,
      );
    }

    const count = buffer.readUInt16BE(2);
    const sysUptimeMs = buffer.readUInt32BE(4);
    const unixSecs = buffer.readUInt32BE(8);
    const sequenceNumber = buffer.readUInt32BE(12);
    const sourceId = buffer.readUInt32BE(16);

    let offset = this.HEADER_SIZE;
    const records: DecodedFlowRecord[] = [];
    let templatesDecoded = 0;

    while (offset + 4 <= buffer.length) {
      const flowSetId = buffer.readUInt16BE(offset);
      const flowSetLength = buffer.readUInt16BE(offset + 2);

      if (flowSetLength < 4) {
        throw new Error(
          `Corrupted FlowSet length: ${flowSetLength} bytes at offset ${offset}`,
        );
      }

      if (offset + flowSetLength > buffer.length) {
        // Truncated packet or padding issue
        break;
      }

      const flowSetEnd = offset + flowSetLength;
      let innerOffset = offset + 4;

      if (flowSetId === 0) {
        // Template FlowSet
        while (innerOffset + 4 <= flowSetEnd) {
          const templateId = buffer.readUInt16BE(innerOffset);
          const fieldCount = buffer.readUInt16BE(innerOffset + 2);
          innerOffset += 4;

          const fields: FieldDefinition[] = [];
          for (
            let f = 0;
            f < fieldCount && innerOffset + 4 <= flowSetEnd;
            f++
          ) {
            const fieldType = buffer.readUInt16BE(innerOffset);
            const fieldLength = buffer.readUInt16BE(innerOffset + 2);
            fields.push({ type: fieldType, length: fieldLength });
            innerOffset += 4;
          }

          const template: NetFlowV9Template = {
            templateId,
            fieldCount,
            fields,
          };
          this.registerTemplate(exporterId, sourceId, template);
          templatesDecoded++;
        }
      } else if (flowSetId >= 256) {
        // Data FlowSet
        const template = this.getTemplate(exporterId, sourceId, flowSetId);
        if (template) {
          const recordLength = template.fields.reduce(
            (acc, f) => acc + f.length,
            0,
          );
          if (recordLength > 0) {
            while (innerOffset + recordLength <= flowSetEnd) {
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

      offset = flowSetEnd;
    }

    return {
      version: 9,
      count,
      sysUptimeMs,
      unixSecs,
      sequenceNumber,
      sourceId,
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
    if (length === 8) {
      // Return 32-bit approximate or safe BigInt convert
      return Number(buffer.readBigUInt64BE(offset));
    }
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
      case 1: // IN_BYTES
        record.bytes = (record.bytes || 0) + value;
        break;
      case 2: // IN_PKTS
        record.packets = (record.packets || 0) + value;
        break;
      case 4: // PROTOCOL
        record.protocol = value;
        break;
      case 5: // SRC_TOS
        record.tos = value;
        break;
      case 6: // TCP_FLAGS
        record.tcpFlags = value;
        break;
      case 7: // L4_SRC_PORT
        record.srcPort = value;
        break;
      case 8: // IPV4_SRC_ADDR
        if (length === 4) record.srcIp = intToIPv4(buffer.readUInt32BE(offset));
        break;
      case 10: // INPUT_SNMP
        record.inputIf = value;
        break;
      case 11: // L4_DST_PORT
        record.dstPort = value;
        break;
      case 12: // IPV4_DST_ADDR
        if (length === 4) record.dstIp = intToIPv4(buffer.readUInt32BE(offset));
        break;
      case 14: // OUTPUT_SNMP
        record.outputIf = value;
        break;
      case 21: // LAST_SWITCHED
        record.lastSwitchedMs = value;
        break;
      case 22: // FIRST_SWITCHED
        record.firstSwitchedMs = value;
        break;
      case 23: // OUT_BYTES
        record.bytes = (record.bytes || 0) + value;
        break;
      case 24: // OUT_PKTS
        record.packets = (record.packets || 0) + value;
        break;
      case 58: // SRC_VLAN
      case 59: // DST_VLAN
        record.vlan = value;
        break;
      default:
        if (!record.customFields) record.customFields = {};
        record.customFields[type] = value;
        break;
    }
  }
}
