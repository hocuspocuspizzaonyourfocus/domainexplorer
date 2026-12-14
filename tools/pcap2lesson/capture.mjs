// Reads pcapng (as written by `pktmon etl2pcap`) or classic pcap into frames.
// Frame numbers are 1-based record positions in the file, the same numbers Wireshark shows.

export function readCapture(buf) {
  const magic = buf.readUInt32LE(0);
  if (magic === 0x0a0d0d0a) return readPcapng(buf);
  if (magic === 0xa1b2c3d4 || magic === 0xa1b23c4d) return readPcap(buf, magic === 0xa1b23c4d ? 1e9 : 1e6);
  throw new Error(`Not a pcap/pcapng file (magic 0x${magic.toString(16)})`);
}

function readPcap(buf, div) {
  const linkType = buf.readUInt32LE(20);
  const frames = [];
  for (let p = 24, no = 1; p + 16 <= buf.length; no++) {
    const sec = buf.readUInt32LE(p), frac = buf.readUInt32LE(p + 4), cap = buf.readUInt32LE(p + 8);
    frames.push({ no, ts: sec + frac / div, linkType, data: buf.subarray(p + 16, p + 16 + cap) });
    p += 16 + cap;
  }
  return frames;
}

function readPcapng(buf) {
  const frames = [];
  const ifaces = [];
  let p = 0, no = 0;
  while (p + 12 <= buf.length) {
    const type = buf.readUInt32LE(p), len = buf.readUInt32LE(p + 4);
    if (len < 12 || p + len > buf.length) break;
    if (type === 0x0a0d0d0a) {
      if (buf.readUInt32LE(p + 8) !== 0x1a2b3c4d) throw new Error('Big-endian pcapng is not supported');
      ifaces.length = 0;
    } else if (type === 1) {
      const iface = { linkType: buf.readUInt16LE(p + 8), tsDiv: 1e6 };
      for (let o = p + 16; o + 4 <= p + len - 4;) {
        const code = buf.readUInt16LE(o), olen = buf.readUInt16LE(o + 2);
        if (code === 0) break;
        if (code === 9) { const r = buf[o + 4]; iface.tsDiv = r & 0x80 ? 2 ** (r & 0x7f) : 10 ** r; }
        o += 4 + Math.ceil(olen / 4) * 4;
      }
      ifaces.push(iface);
    } else if (type === 6) {
      no++;
      const ifc = ifaces[buf.readUInt32LE(p + 8)] ?? { linkType: 1, tsDiv: 1e6 };
      const ts = (buf.readUInt32LE(p + 12) * 2 ** 32 + buf.readUInt32LE(p + 16)) / ifc.tsDiv;
      const cap = buf.readUInt32LE(p + 20);
      frames.push({ no, ts, linkType: ifc.linkType, data: buf.subarray(p + 28, p + 28 + cap) });
    } else if (type === 3) {
      no++;
      const orig = buf.readUInt32LE(p + 8);
      frames.push({ no, ts: 0, linkType: ifaces[0]?.linkType ?? 1, data: buf.subarray(p + 12, p + 12 + Math.min(orig, len - 16)) });
    }
    p += len;
  }
  return frames;
}

// pktmon can record one packet at several points in the stack. Mark exact repeats seen
// within 5 ms as duplicates so each packet is used once (original numbering is kept).
export function markDuplicates(frames) {
  const recent = [];
  for (const f of frames) {
    const key = f.data.toString('base64');
    f.duplicateOf = recent.find((r) => r.key === key && Math.abs(r.ts - f.ts) < 0.005)?.no;
    if (!f.duplicateOf) recent.push({ key, ts: f.ts, no: f.no });
    while (recent.length > 64) recent.shift();
  }
  return frames;
}
