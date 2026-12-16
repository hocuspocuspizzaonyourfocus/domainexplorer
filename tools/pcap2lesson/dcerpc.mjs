// DCE/RPC connection-oriented PDUs over TCP (MS-RPCE), with just enough MS-DRSR (DRSUAPI) and the
// endpoint mapper (ept) to teach Active Directory replication between two domain controllers.
//
// What this decodes, and what it does NOT:
//   - The DCERPC framing is in the clear: version, PDU type, the interface being bound (DRSUAPI / EPM),
//     the operation number (DsBind, DsGetNCChanges, ...), and the authentication type and level.
//   - The endpoint-mapper ept_map response is unauthenticated, so we read its tower and pull out the
//     dynamic TCP port that replication then uses.
//   - The DsGetNCChanges stub (the actual directory changes) is sealed with RPC packet privacy, so it is
//     genuinely encrypted on the wire. We mark it opaque (··), exactly like a Kerberos enc-part.
import { field } from './fields.mjs';
import { spnego } from './smb2.mjs';

const PTYPE = {
  0: 'Request', 2: 'Response', 3: 'Fault', 11: 'Bind', 12: 'Bind Ack', 13: 'Bind Nak',
  14: 'Alter Context', 15: 'Alter Context Resp', 16: 'Auth3', 17: 'Shutdown', 18: 'Co Cancel', 19: 'Orphaned',
};
// RPC_C_AUTHN_* (the authentication service) and RPC_C_AUTHN_LEVEL_* (how much it protects).
const AUTHN = { 0: 'none', 9: 'SPNEGO', 10: 'NTLM', 14: 'SChannel', 16: 'Kerberos' };
const AUTH_LEVEL = { 0: 'default', 1: 'none', 2: 'connect', 3: 'call', 4: 'packet', 5: 'integrity', 6: 'privacy' };

const IFACE = {
  'e3514235-4b06-11d1-ab04-00c04fc2dcd2': 'DRSUAPI (AD replication, MS-DRSR)',
  'e1af8308-5d1f-11c9-91a4-08002b14a0fa': 'Endpoint Mapper (ept, MS-RPCE)',
  '8a885d04-1ceb-11c9-9fe8-08002b104860': 'NDR transfer syntax 2.0',
  '71710533-beba-4937-8319-b5dbef9ccc36': 'NDR64 transfer syntax',
};
// MS-DRSR 4.1: the DRSUAPI operation numbers that show up in replication.
const DRS_OP = {
  0: 'IDL_DRSBind', 1: 'IDL_DRSUnbind', 2: 'IDL_DRSReplicaSync', 3: 'IDL_DRSGetNCChanges',
  4: 'IDL_DRSUpdateRefs', 5: 'IDL_DRSReplicaAdd', 12: 'IDL_DRSCrackNames', 16: 'IDL_DRSDomainControllerInfo',
};
const EPT_OP = { 1: 'ept_insert', 2: 'ept_delete', 3: 'ept_map', 4: 'ept_lookup_handle_free' };

const uuidLE = (b, o) =>
  [b.readUInt32LE(o).toString(16).padStart(8, '0'),
   b.readUInt16LE(o + 4).toString(16).padStart(4, '0'),
   b.readUInt16LE(o + 6).toString(16).padStart(4, '0'),
   [...b.subarray(o + 8, o + 10)].map((x) => x.toString(16).padStart(2, '0')).join(''),
   [...b.subarray(o + 10, o + 16)].map((x) => x.toString(16).padStart(2, '0')).join('')].join('-');

// A connection-oriented PDU is at least a 16-byte common header. frag_length tells reassembly how long it is.
export function dcerpcLength(buf, p) {
  if (p + 16 > buf.length) return null;
  if (buf[p] !== 5 || buf[p + 1] !== 0) return null;                 // rpc_vers 5.0 only
  if (!(buf[p + 2] in PTYPE)) return null;
  const le = (buf[p + 4] >> 4) === 1;                                // packed_drep: 1 = little-endian
  const frag = le ? buf.readUInt16LE(p + 8) : buf.readUInt16BE(p + 8);
  return frag >= 16 ? frag : null;
}

export function looksLikeDcerpc(buf, p = 0) {
  return p + 2 <= buf.length && buf[p] === 5 && buf[p + 1] === 0 && buf[p + 2] in PTYPE;
}

// Decodes one PDU whose bytes are rec[0 .. frag_length]. Offsets in the returned fields are relative to rec.
// hint ('ept' | 'drs') says which interface was bound earlier on this connection, so a Request PDU (which
// does not name the interface) can label its opnum and read an ept_map tower.
export function decodeDcerpc(rec, hint) {
  const F = [];
  const ptype = rec[2];
  const name = PTYPE[ptype] ?? `type ${ptype}`;
  const le = (rec[4] >> 4) === 1;
  const u16 = (o) => (le ? rec.readUInt16LE(o) : rec.readUInt16BE(o));
  const u32 = (o) => (le ? rec.readUInt32LE(o) : rec.readUInt32BE(o));
  const frag = u16(8), authLen = u16(10), callId = u32(12);
  const flags = rec[3];
  const fragNames = [flags & 0x01 && 'first', flags & 0x02 && 'last'].filter(Boolean).join('+') || 'middle';
  const info = { ptype, name, callId, authLen, ifaceHint: hint };

  F.push(field('dcerpc', `DCERPC ${name}`, 0, frag, `${name}, call ${callId}`, 'DCE/RPC: the remote-procedure-call framing Windows uses for directory replication.', 0));
  F.push(field('dcerpc.ver', 'Version', 0, 2, `${rec[0]}.${rec[1]}`, 'Connection-oriented DCE/RPC is version 5.0.', 1));
  F.push(field('dcerpc.ptype', 'PDU type', 2, 1, `${ptype} (${name})`, 'Which kind of RPC message this is.', 1));
  F.push(field('dcerpc.pfc', 'Flags', 3, 1, fragNames, 'first/last fragment markers. A big reply is split across several PDUs.', 1));
  F.push(field('dcerpc.drep', 'Data representation', 4, 4, le ? 'little-endian, ASCII, IEEE' : 'big-endian', 'How integers and characters are encoded, negotiated per connection.', 1));
  F.push(field('dcerpc.frag-len', 'Fragment length', 8, 2, String(frag), 'Total length of this PDU.', 1));
  F.push(field('dcerpc.auth-len', 'Auth length', 10, 2, String(authLen), authLen ? 'Length of the authentication trailer at the end of the PDU.' : 'No authentication trailer on this PDU.', 1));
  F.push(field('dcerpc.call-id', 'Call ID', 12, 4, String(callId), 'Ties a response back to its request on the connection.', 1));

  let body = 16;
  if (ptype === 11 || ptype === 14) {                               // Bind / Alter Context
    info.maxXmit = u16(body); info.maxRecv = u16(body + 2); info.assocGroup = u32(body + 4);
    F.push(field('dcerpc.max-xmit', 'Max xmit frag', body, 2, String(info.maxXmit), 'Largest PDU each side will send.', 1));
    const nctx = rec[body + 8];
    F.push(field('dcerpc.num-ctx', 'Context items', body + 8, 1, String(nctx), 'Each context proposes one interface and a transfer syntax.', 1));
    let q = body + 12;
    info.interfaces = [];
    for (let i = 0; i < nctx && q + 24 <= rec.length; i++) {
      const nTs = rec[q + 2];
      const ifUuid = uuidLE(rec, q + 4);
      const ifVer = `${u16(q + 20)}.${u16(q + 22)}`;
      const label = IFACE[ifUuid] ?? ifUuid;
      info.interfaces.push({ uuid: ifUuid, ver: ifVer, label });
      F.push(field(`dcerpc.ctx${i}.interface`, 'Abstract syntax (interface)', q + 4, 20, `${label} v${ifVer}`, i === 0 ? 'The interface being requested. This is what names the service: DRSUAPI is replication.' : 'An additional proposed interface.', 1, IFACE[ifUuid] ? {} : { example: true }));
      q += 24 + nTs * 20;
    }
    if (ptype === 11 && info.interfaces[0]) info.iface = info.interfaces[0].label;
  } else if (ptype === 12 || ptype === 15) {                        // Bind Ack / Alter Context Resp
    const slen = u16(body + 8);
    const sec = slen ? rec.toString('latin1', body + 10, body + 10 + slen).replace(/\0+$/, '') : '';
    if (sec) { info.secondaryAddr = sec; F.push(field('dcerpc.sec-addr', 'Secondary address', body + 10, slen, sec, 'The port the server actually bound the interface to.', 1)); }
  } else if (ptype === 0) {                                         // Request
    const allocHint = u32(body), ctxId = u16(body + 4), opnum = u16(body + 6);
    info.opnum = opnum; info.ctxId = ctxId;
    const opName = (info.ifaceHint === 'ept' ? EPT_OP : DRS_OP)[opnum];
    info.op = opName;
    F.push(field('dcerpc.alloc-hint', 'Alloc hint', body, 4, String(allocHint), 'Hint for the total size of the arguments, across all fragments.', 1));
    F.push(field('dcerpc.opnum', 'Operation', body + 6, 2, opName ? `${opnum} (${opName})` : String(opnum), opName ? 'Which method on the interface is being called.' : 'Operation number on the interface.', 1, opName ? {} : { example: true }));
    body += (flags & 0x80) ? 32 : 8;                                // object UUID present?
    markStub(rec, F, info, body, frag, authLen, le, 'request');
  } else if (ptype === 2) {                                         // Response
    F.push(field('dcerpc.alloc-hint', 'Alloc hint', body, 4, String(u32(body)), 'Hint for the total size of the results, across all fragments.', 1));
    markStub(rec, F, info, body + 8, frag, authLen, le, 'response');
  }

  if (authLen) decodeAuthTrailer(rec, F, info, frag, authLen);
  info.summary = summarize(info);
  return { fields: F, info };
}

// The stub is the NDR-marshalled arguments/results. Under packet privacy it is encrypted, so we mask it.
function markStub(rec, F, info, start, frag, authLen, le, kind) {
  const end = authLen ? frag - authLen - 8 : frag;
  const len = Math.max(0, end - start);
  if (len <= 0) return;
  // The ept_map stub is unauthenticated, so its tower is readable: pull the mapped TCP port out of it.
  if (info.ifaceHint === 'ept' && !authLen) { eptTower(rec, F, info, start, end, le, kind); return; }
  info.sealed = true;
  F.push(field(`dcerpc.stub`, 'Stub data (sealed)', start, len, `${len} bytes`,
    'The actual directory changes (DsGetNCChanges). Replication runs with RPC packet privacy, so the payload is encrypted on the wire and shown here as ··.', 1, { opaque: true }));
}

// Endpoint-mapper tower (MS-RPCE Appendix L / C706): a list of floors. Floor with protocol id 0x07 is the
// TCP port (big-endian); floor 0 (protocol 0x0d) carries the interface UUID being mapped.
function eptTower(rec, F, info, start, end, le, kind) {
  F.push(field('dcerpc.ept', `Endpoint map ${kind === 'request' ? 'query' : 'result'}`, start, end - start, kind === 'request' ? 'which port is this interface on?' : 'bindings for the interface', 'The endpoint mapper on TCP 135 turns an interface UUID into the dynamic port it listens on.', 1));
  // Scan the whole stub for a TCP-port floor (0x07 + 1-byte id with a 2-byte big-endian port rhs) and a
  // DRSUAPI interface-UUID floor. Scanning is robust to the surrounding NDR pointer wrapping.
  for (let p = start; p + 5 <= end; p++) {
    if (rec[p] === 1 && rec[p + 1] === 0 && rec[p + 2] === 0x07 && rec[p + 3] === 2 && rec[p + 4] === 0) {
      const port = rec.readUInt16BE(p + 5);
      if (port > 1024) { info.mappedPort = port; F.push(field('dcerpc.ept.port', 'TCP port', p + 5, 2, String(port), 'The dynamic port where the DRSUAPI interface is listening. Replication connects here next.', 2)); break; }
    }
  }
  for (let p = start; p + 19 <= end; p++) {
    if (rec[p] === 0x13 && rec[p + 1] === 0 && rec[p + 2] === 0x0d) {   // lhs_len 19, protocol 0x0d (uuid)
      const uuid = uuidLE(rec, p + 3);
      // The tower also has a UUID floor for the NDR transfer syntax; the interface is the service one.
      if (IFACE[uuid] && !IFACE[uuid].includes('transfer syntax')) { info.mappedIface = IFACE[uuid]; F.push(field('dcerpc.ept.interface', 'Interface asked for', p + 3, 16, IFACE[uuid], 'The service the client wants a port for.', 2)); break; }
    }
  }
}

function decodeAuthTrailer(rec, F, info, frag, authLen) {
  const t = frag - authLen - 8;                                     // sec_trailer is 8 bytes before auth_value
  if (t < 16) return;
  const authType = rec[t], authLevel = rec[t + 1];
  info.authType = AUTHN[authType] ?? authType; info.authLevel = AUTH_LEVEL[authLevel] ?? authLevel;
  F.push(field('dcerpc.auth', 'Auth trailer', t, authLen + 8, `${info.authType}, ${info.authLevel}`, 'Who the caller is and how strongly the call is protected.', 1));
  F.push(field('dcerpc.auth.type', 'Auth type', t, 1, `${authType} (${info.authType})`, 'The authentication service. SPNEGO negotiates Kerberos between the two DCs.', 2));
  F.push(field('dcerpc.auth.level', 'Auth level', t + 1, 1, `${authLevel} (${info.authLevel})`, authLevel === 6 ? 'Packet privacy: every argument and result is encrypted, not just signed.' : 'How much of the call is protected.', 2));
  const vStart = t + 8;
  if (info.ptype === 11 || info.ptype === 12) {                     // Bind/Bind Ack carry a GSS token (AP-REQ/AP-REP)
    const c = {};
    try { spnego(rec, vStart, vStart + authLen, F, c, 'dcerpc.auth.token'); info.gss = c; }
    catch { F.push(field('dcerpc.auth.value', 'Auth token', vStart, authLen, `${authLen} bytes`, 'GSS-API authentication token.', 2)); }
  } else {
    F.push(field('dcerpc.auth.value', 'Auth verifier', vStart, authLen, `${authLen} bytes`, 'Per-PDU signature or seal produced from the Kerberos session key; shown as ··.', 2, { opaque: true }));
  }
}

function summarize(info) {
  if (info.ptype === 11 || info.ptype === 14) return `${info.name}: ${info.iface ?? info.interfaces?.[0]?.label ?? '?'}`;
  if (info.ptype === 12 || info.ptype === 15) return `${info.name}${info.secondaryAddr ? ` (port ${info.secondaryAddr})` : ''}`;
  if (info.ptype === 0) return `${info.name}: ${info.op ?? `opnum ${info.opnum}`}`;
  if (info.ptype === 2) return `${info.name}${info.mappedPort ? ` (port ${info.mappedPort})` : info.sealed ? ' (sealed)' : ''}`;
  return info.name;
}
