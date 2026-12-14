// Ethernet / IPv4 / TCP / UDP decoding with field maps, and TCP stream reassembly.
import { field } from './fields.mjs';

const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const mac = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join(':');
const ip4 = (b) => [...b].join('.');
const IPPROTO = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' };

export function decodeFrame(data) {
  const f = [];
  const out = { fields: f, layers: [] };
  if (data.length < 14) return out;
  const etherType = data.readUInt16BE(12);
  f.push(field('eth', 'Ethernet II', 0, 14, `${mac(data.subarray(6, 12))} → ${mac(data.subarray(0, 6))}`, 'Link layer: the frame as it crossed the virtual switch.', 0));
  f.push(field('eth.dst', 'Destination MAC', 0, 6, mac(data.subarray(0, 6)), 'Hardware address of the next hop. 00:15:5d is the Hyper-V prefix.', 1));
  f.push(field('eth.src', 'Source MAC', 6, 6, mac(data.subarray(6, 12)), 'Hardware address of the sender\'s virtual NIC.', 1));
  f.push(field('eth.type', 'EtherType', 12, 2, `0x${etherType.toString(16).padStart(4, '0')}`, '0x0800 means an IPv4 packet follows.', 1));
  out.layers.push({ name: 'Ethernet', length: 14 });
  if (etherType !== 0x0800) return out;

  const ipOff = 14;
  const ihl = (data[ipOff] & 0x0f) * 4;
  const rawLen = data.readUInt16BE(ipOff + 2);
  // Large send offload: Windows hands the NIC one big packet with total length 0, and the NIC splits it
  // into wire-sized segments and fills in the lengths. pktmon records it before that split.
  const lso = rawLen === 0 && data.length > 1514;
  const totalLen = lso ? data.length - ipOff : rawLen;
  const proto = data[ipOff + 9];
  const src = ip4(data.subarray(ipOff + 12, ipOff + 16)), dst = ip4(data.subarray(ipOff + 16, ipOff + 20));
  out.ip = { src, dst, proto, totalLen, ihl, lso };
  f.push(field('ip', 'Internet Protocol v4', ipOff, ihl, `${src} → ${dst}`, 'Network layer: which host sent it and which host it is for.', 0));
  f.push(field('ip.len', 'Total length', ipOff + 2, 2, lso ? `0 (large send offload; ${totalLen} bytes)` : String(totalLen),
    lso ? 'Zero here because Windows used large send offload: it gave the virtual NIC one big packet, and the NIC splits it into normal-sized segments and fills in each length. The capture saw it before the split.' : 'Bytes in this IP packet, header included.', 1));
  f.push(field('ip.ttl', 'Time to live', ipOff + 8, 1, String(data[ipOff + 8]), 'Hop limit. Windows starts at 128.', 1));
  f.push(field('ip.proto', 'Protocol', ipOff + 9, 1, `${proto} (${IPPROTO[proto] ?? '?'})`, 'Which transport protocol is inside.', 1));
  f.push(field('ip.src', 'Source address', ipOff + 12, 4, src, 'Lab address of the sender.', 1));
  f.push(field('ip.dst', 'Destination address', ipOff + 16, 4, dst, 'Lab address of the receiver.', 1));
  out.layers.push({ name: 'IPv4', length: ihl });

  const l4 = ipOff + ihl;
  const ipEnd = Math.min(data.length, ipOff + totalLen);
  if (proto === 17) {
    const sport = data.readUInt16BE(l4), dport = data.readUInt16BE(l4 + 2), ulen = data.readUInt16BE(l4 + 4);
    out.udp = { sport, dport };
    f.push(field('udp', 'User Datagram Protocol', l4, 8, `${sport} → ${dport}`, 'Transport layer: one datagram, no connection, no retransmission.', 0));
    f.push(field('udp.srcport', 'Source port', l4, 2, String(sport), sport === 88 ? 'Port 88 is Kerberos (the KDC).' : 'Ephemeral port chosen by the sender.', 1));
    f.push(field('udp.dstport', 'Destination port', l4 + 2, 2, String(dport), dport === 88 ? 'Port 88 is Kerberos (the KDC).' : 'Ephemeral port chosen by the sender.', 1));
    f.push(field('udp.length', 'Length', l4 + 4, 2, String(ulen), 'UDP header plus payload, in bytes.', 1));
    out.layers.push({ name: 'UDP', length: 8 });
    out.payloadOffset = l4 + 8; out.payloadEnd = ipEnd;
  } else if (proto === 6) {
    const sport = data.readUInt16BE(l4), dport = data.readUInt16BE(l4 + 2);
    const seq = data.readUInt32BE(l4 + 4), ack = data.readUInt32BE(l4 + 8);
    const doff = (data[l4 + 12] >> 4) * 4, flags = data[l4 + 13];
    const names = ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG'].filter((_, i) => flags & (1 << i));
    out.tcp = { sport, dport, seq, ack, flags, doff };
    const portNote = (p) => (p === 88 ? 'Port 88 is Kerberos (the KDC).' : p === 445 ? 'Port 445 is SMB (file sharing).' : p === 389 ? 'Port 389 is LDAP.' : 'Ephemeral port chosen by the client.');
    f.push(field('tcp', 'Transmission Control Protocol', l4, doff, `${sport} → ${dport} [${names.join(', ')}]`, 'Transport layer: a reliable, ordered byte stream.', 0));
    f.push(field('tcp.srcport', 'Source port', l4, 2, String(sport), portNote(sport), 1));
    f.push(field('tcp.dstport', 'Destination port', l4 + 2, 2, String(dport), portNote(dport), 1));
    f.push(field('tcp.seq', 'Sequence number', l4 + 4, 4, String(seq), 'Position of this data in the stream. Random start, so it differs in every capture.', 1, { example: true }));
    f.push(field('tcp.ack', 'Acknowledgment number', l4 + 8, 4, String(ack), 'Next byte expected from the other side.', 1, { example: true }));
    f.push(field('tcp.flags', 'Flags', l4 + 13, 1, names.join(', '), 'PSH: hand the data to the application now. ACK: the acknowledgment number is valid.', 1));
    out.layers.push({ name: 'TCP', length: doff });
    out.payloadOffset = l4 + doff; out.payloadEnd = ipEnd;
  }
  return out;
}

// Rebuilds each direction of each TCP connection and cuts it into records.
// recordLength(buf, pos) returns the full record length (header + body) or null if incomplete.
export function reassemble(frames, decoded, recordLength) {
  const streams = new Map();
  for (const fr of frames) {
    const d = decoded.get(fr.no);
    if (!d?.tcp || fr.duplicateOf) continue;
    const len = d.payloadEnd - d.payloadOffset;
    if (len <= 0) continue;
    const key = `${d.ip.src}:${d.tcp.sport}>${d.ip.dst}:${d.tcp.dport}`;
    if (!streams.has(key)) streams.set(key, []);
    streams.get(key).push({ no: fr.no, seq: d.tcp.seq, data: fr.data.subarray(d.payloadOffset, d.payloadEnd) });
  }
  const records = [];
  for (const [key, segs] of streams) {
    const base = segs[0].seq;
    const rel = (s) => (s - base + 2 ** 32) % 2 ** 32;
    segs.sort((a, b) => rel(a.seq) - rel(b.seq));
    const chunks = []; const owners = []; let next = 0;
    for (const s of segs) {
      const r = rel(s.seq);
      if (r + s.data.length <= next) continue;      // retransmission
      const skip = Math.max(0, next - r);
      chunks.push(s.data.subarray(skip)); owners.push({ no: s.no, from: next, to: r + s.data.length });
      next = r + s.data.length;
    }
    const buf = Buffer.concat(chunks);
    for (let p = 0; p < buf.length;) {
      const n = recordLength(buf, p, key);
      if (!n || p + n > buf.length) break;
      const frameNos = owners.filter((o) => o.to > p && o.from < p + n).map((o) => o.no);
      records.push({ stream: key, bytes: buf.subarray(p, p + n), frames: frameNos, lastFrame: frameNos[frameNos.length - 1] });
      p += n;
    }
  }
  return records;
}

export { hex };
