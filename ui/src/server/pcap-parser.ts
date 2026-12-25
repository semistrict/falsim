import fs from "node:fs";
import type { PcapPacket } from "@/lib/types";

function formatMac(buf: Buffer, offset: number): string {
  const parts: string[] = [];
  for (let i = 0; i < 6; i++) {
    parts.push(buf[offset + i]!.toString(16).padStart(2, "0"));
  }
  return parts.join(":");
}

function formatIp(buf: Buffer, offset: number): string {
  return `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
}

function formatIpv6(buf: Buffer, offset: number): string {
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(buf.readUInt16BE(offset + i).toString(16));
  }
  return groups.join(":").replace(/(^|:)0(:0)+(:|$)/, "::");
}

function tcpFlagsStr(flags: number): string {
  const names: string[] = [];
  if (flags & 0x02) names.push("SYN");
  if (flags & 0x10) names.push("ACK");
  if (flags & 0x08) names.push("PSH");
  if (flags & 0x01) names.push("FIN");
  if (flags & 0x04) names.push("RST");
  return names.join(",") || "NONE";
}

export function parsePcapFile(filePath: string, limit = 500): PcapPacket[] {
  const buf = fs.readFileSync(filePath);
  if (buf.length < 24) return [];

  const magicLE = buf.readUInt32LE(0);
  const magicBE = buf.readUInt32BE(0);
  let littleEndian = true;
  let nano = false;

  if (magicLE === 0xa1b2c3d4) {
    littleEndian = true;
    nano = false;
  } else if (magicLE === 0xa1b23c4d) {
    littleEndian = true;
    nano = true;
  } else if (magicBE === 0xa1b2c3d4) {
    littleEndian = false;
    nano = false;
  } else if (magicBE === 0xa1b23c4d) {
    littleEndian = false;
    nano = true;
  } else {
    return [];
  }

  const readU32 = (off: number) => (littleEndian ? buf.readUInt32LE(off) : buf.readUInt32BE(off));
  const packets: PcapPacket[] = [];
  let offset = 24;
  let firstTsMs: number | null = null;
  let index = 0;

  while (offset + 16 <= buf.length && packets.length < limit) {
    const tsSec = readU32(offset);
    const tsSub = readU32(offset + 4);
    const inclLen = readU32(offset + 8);
    const origLen = readU32(offset + 12);
    offset += 16;

    if (offset + inclLen > buf.length) break;
    const frame = buf.subarray(offset, offset + inclLen);
    offset += inclLen;

    const absMs = tsSec * 1000 + (nano ? tsSub / 1_000_000 : tsSub / 1_000);
    if (firstTsMs === null) firstTsMs = absMs;
    const relMs = Number((absMs - firstTsMs).toFixed(3));

    let srcMac = "-";
    let dstMac = "-";
    let etherType = "RAW";
    let protocol = "ETH";
    let srcIp = "-";
    let dstIp = "-";
    let srcPort: number | null = null;
    let dstPort: number | null = null;
    let summary = `${origLen} bytes`;

    if (frame.length >= 14) {
      dstMac = formatMac(frame, 0);
      srcMac = formatMac(frame, 6);
      const et = frame.readUInt16BE(12);
      etherType = `0x${et.toString(16).padStart(4, "0")}`;

      if (et === 0x0806 && frame.length >= 42) {
        protocol = "ARP";
        const op = frame.readUInt16BE(20);
        srcIp = formatIp(frame, 28);
        dstIp = formatIp(frame, 38);
        summary = op === 1 ? `Who has ${dstIp}? Tell ${srcIp}` : `${srcIp} is at ${srcMac}`;
      } else if (et === 0x86dd && frame.length >= 54) {
        const nextHdr = frame[20]!;
        srcIp = formatIpv6(frame, 22);
        dstIp = formatIpv6(frame, 38);
        const l4 = 54;
        if (nextHdr === 58 && frame.length >= l4 + 2) {
          protocol = "ICMPv6";
          const t = frame[l4]!;
          const typeName =
            t === 133
              ? "Router Solicitation"
              : t === 134
                ? "Router Advertisement"
                : t === 135
                  ? "Neighbor Solicitation"
                  : t === 136
                    ? "Neighbor Advertisement"
                    : t === 143
                      ? "MLDv2 Report"
                      : `type=${t}`;
          summary = `${typeName} (${origLen} B)`;
        } else if (nextHdr === 6 && frame.length >= l4 + 20) {
          protocol = "TCP6";
          srcPort = frame.readUInt16BE(l4);
          dstPort = frame.readUInt16BE(l4 + 2);
          summary = `${srcPort} -> ${dstPort} [${tcpFlagsStr(frame[l4 + 13]!)}]`;
        } else if (nextHdr === 17 && frame.length >= l4 + 8) {
          protocol = "UDP6";
          srcPort = frame.readUInt16BE(l4);
          dstPort = frame.readUInt16BE(l4 + 2);
          summary = `${srcPort} -> ${dstPort} len=${Math.max(0, frame.length - (l4 + 8))}`;
        } else {
          protocol = `IPv6(${nextHdr})`;
          summary = `${srcIp} -> ${dstIp} (${origLen} B)`;
        }
      } else if (et === 0x0800 && frame.length >= 34) {
        const ihl = (frame[14]! & 0x0f) * 4;
        const proto = frame[23]!;
        srcIp = formatIp(frame, 26);
        dstIp = formatIp(frame, 30);
        const l4 = 14 + ihl;

        if (proto === 6 && frame.length >= l4 + 20) {
          protocol = "TCP";
          srcPort = frame.readUInt16BE(l4);
          dstPort = frame.readUInt16BE(l4 + 2);
          const dataOff = ((frame[l4 + 12]! >> 4) & 0x0f) * 4;
          const flags = frame[l4 + 13]!;
          const payloadLen = Math.max(0, frame.length - (l4 + dataOff));
          summary = `${srcPort} -> ${dstPort} [${tcpFlagsStr(flags)}] len=${payloadLen}`;
        } else if (proto === 17 && frame.length >= l4 + 8) {
          protocol = "UDP";
          srcPort = frame.readUInt16BE(l4);
          dstPort = frame.readUInt16BE(l4 + 2);
          const payloadLen = Math.max(0, frame.length - (l4 + 8));
          summary = `${srcPort} -> ${dstPort} len=${payloadLen}`;
        } else if (proto === 1 && frame.length >= l4 + 4) {
          protocol = "ICMP";
          const icmpType = frame[l4]!;
          const icmpCode = frame[l4 + 1]!;
          summary =
            icmpType === 8
              ? "Echo (ping) request"
              : icmpType === 0
                ? "Echo (ping) reply"
                : `type=${icmpType} code=${icmpCode}`;
        } else {
          protocol = `IP(${proto})`;
          summary = `${srcIp} -> ${dstIp} (${origLen} B)`;
        }
      }
    }

    const previewBytes = frame.subarray(0, Math.min(frame.length, 96));
    const hexPreview = Array.from(previewBytes)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ");
    const asciiPreview = Array.from(previewBytes)
      .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : "."))
      .join("");

    packets.push({
      index: ++index,
      tsMs: relMs,
      length: origLen,
      capturedLength: inclLen,
      srcMac,
      dstMac,
      etherType,
      protocol,
      srcIp,
      dstIp,
      srcPort,
      dstPort,
      summary,
      hexPreview,
      asciiPreview,
    });
  }

  return packets;
}
