// Turns a capture into application messages (Kerberos over UDP/TCP 88, SMB2 over TCP 445),
// each with the frame(s) it came from and a complete field map over its packet bytes.
import { readFileSync } from 'node:fs';
import { readCapture, markDuplicates } from './capture.mjs';
import { decodeFrame, reassemble } from './net.mjs';
import { decodeKerberos } from './kerberos.mjs';
import { decodeSmb2, nbssLength } from './smb2.mjs';
import { decodeDcerpc, dcerpcLength, looksLikeDcerpc } from './dcerpc.mjs';
import { shiftFields, field } from './fields.mjs';

const krbTcpLength = (buf, p) => (p + 4 > buf.length ? null : 4 + (buf.readUInt32BE(p) & 0x7fffffff));

export function analyze(file) {
  const frames = markDuplicates(readCapture(readFileSync(file)));
  const decoded = new Map(frames.map((f) => [f.no, decodeFrame(f.data)]));
  const byNo = new Map(frames.map((f) => [f.no, f]));
  const t0 = frames[0]?.ts ?? 0;
  const messages = [];

  for (const f of frames) {
    const d = decoded.get(f.no);
    if (f.duplicateOf || !d.udp || (d.udp.sport !== 88 && d.udp.dport !== 88)) continue;
    const payload = f.data.subarray(d.payloadOffset, d.payloadEnd);
    try {
      const k = decodeKerberos(payload);
      messages.push(build(f, d, [f.no], payload, 'KRB5', k.info.summary, shiftFields(k.fields, d.payloadOffset), { kerberos: k.info, transport: 'UDP' }, t0));
    } catch (e) { messages.push({ frame: f.no, error: `Kerberos/UDP: ${e.message}` }); }
  }

  const isKrb = (k) => /:88>|>[\d.]+:88$/.test(k);
  const isSmb = (k) => /:445>|>[\d.]+:445$/.test(k);
  const recs = reassemble(frames, decoded, (buf, p, key) =>
    isKrb(key) ? krbTcpLength(buf, p) : isSmb(key) ? nbssLength(buf, p) : looksLikeDcerpc(buf, p) ? dcerpcLength(buf, p) : null);
  const rpcRecs = [];
  for (const r of recs) {
    const f = byNo.get(r.lastFrame); const d = decoded.get(r.lastFrame);
    const hdr = d.payloadOffset;
    const conn = r.stream.split('>').sort().join('|');
    const extra = { transport: 'TCP', conn, reassembledFrom: r.frames.length > 1 ? r.frames : undefined };
    try {
      if (isKrb(r.stream)) {
        const k = decodeKerberos(r.bytes, 4);
        // decodeKerberos offsets are relative to the message, which starts after the 4-byte record mark.
        const fields = [field('kerberos.record-mark', 'Record mark', hdr, 4, String(r.bytes.readUInt32BE(0) & 0x7fffffff), 'Over TCP, each Kerberos message starts with its length in 4 bytes.', 0), ...shiftFields(k.fields, hdr + 4)];
        messages.push(build(f, d, r.frames, r.bytes, 'KRB5', k.info.summary, fields, { ...extra, kerberos: k.info }, t0));
      } else if (isSmb(r.stream)) {
        const s = decodeSmb2(r.bytes);
        if (!s.info.commands.length) continue;
        const k = s.info.commands.find((c) => c.kerberos)?.kerberos;
        const proto = s.info.commands[0].smb1 ? 'SMB' : 'SMB2';
        messages.push(build(f, d, r.frames, r.bytes, proto, s.info.summary, shiftFields(s.fields, hdr), { ...extra, smb2: s.info.commands, kerberos: k }, t0));
      } else if (looksLikeDcerpc(r.bytes)) {
        rpcRecs.push({ r, f, d, hdr, conn, extra });   // decoded below, in frame order, so each Bind sets its connection's hint first
      }
    } catch (e) { messages.push({ frame: r.lastFrame, error: `${r.stream}: ${e.message}` }); }
  }

  // DCERPC: a Request PDU does not name its interface, so carry the interface each connection bound.
  const hints = new Map();
  rpcRecs.sort((a, b) => a.r.lastFrame - b.r.lastFrame);
  for (const { r, f, d, hdr, conn, extra } of rpcRecs) {
    const hint = hints.get(conn) ?? (/:135>|>[\d.]+:135$/.test(r.stream) ? 'ept' : undefined);
    try {
      const dc = decodeDcerpc(r.bytes, hint);
      if (dc.info.ptype === 11 && dc.info.interfaces?.[0]) {
        const lbl = dc.info.interfaces[0].label;
        hints.set(conn, lbl.includes('DRSUAPI') ? 'drs' : lbl.includes('Endpoint Mapper') ? 'ept' : hint);
      }
      const proto = (hints.get(conn) ?? hint) === 'drs' ? 'DRSUAPI' : (hints.get(conn) ?? hint) === 'ept' ? 'EPM' : 'DCERPC';
      messages.push(build(f, d, r.frames, r.bytes, proto, dc.info.summary, shiftFields(dc.fields, hdr), { ...extra, dcerpc: dc.info, kerberos: dc.info.gss?.kerberos }, t0));
    } catch (e) { messages.push({ frame: r.lastFrame, error: `${r.stream}: ${e.message}` }); }
  }

  messages.sort((a, b) => a.frame - b.frame || (a.order ?? 0) - (b.order ?? 0));
  return { frames, messages, decoded };
}

function build(f, d, frameNos, appBytes, proto, info, appFields, extra, t0) {
  // Packet bytes = this frame's Ethernet/IP/transport headers + the whole application message.
  const head = f.data.subarray(0, d.payloadOffset);
  const bytes = Buffer.concat([head, appBytes]);
  const headFields = d.fields;
  const layers = [...d.layers, { name: proto === 'KRB5' ? 'Kerberos' : proto, length: appBytes.length }];
  return {
    frame: f.no, frames: frameNos, time: +(f.ts - t0).toFixed(6), src: d.ip.src, dst: d.ip.dst,
    proto, info, len: bytes.length, wireLen: f.data.length, bytes, fields: [...headFields, ...appFields], layers, ...extra,
  };
}
