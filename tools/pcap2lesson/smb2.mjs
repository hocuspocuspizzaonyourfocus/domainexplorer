// SMB2 (MS-SMB2) over NetBIOS session service, with SPNEGO/GSS-API unwrapping down to Kerberos AP-REQ/AP-REP.
// Offsets are relative to the start of the NetBIOS record.
import { tlv, kids, members, oid, int } from './der.mjs';
import { field, shiftFields } from './fields.mjs';
import { decodeKerberos } from './kerberos.mjs';

const CMD = { 0: 'NEGOTIATE', 1: 'SESSION_SETUP', 2: 'LOGOFF', 3: 'TREE_CONNECT', 4: 'TREE_DISCONNECT', 5: 'CREATE', 6: 'CLOSE', 8: 'READ', 9: 'WRITE', 11: 'IOCTL', 14: 'QUERY_DIRECTORY', 16: 'QUERY_INFO' };
const STATUS = { 0: 'STATUS_SUCCESS', 0xc0000016: 'STATUS_MORE_PROCESSING_REQUIRED', 0xc0000022: 'STATUS_ACCESS_DENIED', 0xc000006d: 'STATUS_LOGON_FAILURE', 0xc0000034: 'STATUS_OBJECT_NAME_NOT_FOUND', 0x80000006: 'STATUS_NO_MORE_FILES', 0xc0000225: 'STATUS_NOT_FOUND' };
const DIALECT = { 0x0202: 'SMB 2.0.2', 0x0210: 'SMB 2.1', 0x0300: 'SMB 3.0', 0x0302: 'SMB 3.0.2', 0x0311: 'SMB 3.1.1', 0x02ff: 'SMB2 wildcard' };
const MECH = { '1.2.840.113554.1.2.2': 'Kerberos 5', '1.2.840.48018.1.2.2': 'Kerberos 5 (Microsoft OID)', '1.3.6.1.4.1.311.2.2.10': 'NTLMSSP', '1.3.6.1.4.1.311.2.2.30': 'NEGOEX', '1.2.840.113554.1.2.2.3': 'Kerberos user-to-user', '1.3.6.1.5.5.2': 'SPNEGO' };

export function nbssLength(buf, p) {
  if (p + 4 > buf.length) return null;
  if (buf[p] !== 0) return 4; // non-session-message NetBIOS packet: header only
  return 4 + ((buf[p + 1] << 16) | buf.readUInt16BE(p + 2));
}

export function decodeSmb2(rec) {
  const F = [];
  const info = { commands: [] };
  F.push(field('nbss', 'NetBIOS Session Service', 0, 4, `length ${rec.length - 4}`, 'A 4-byte length header in front of each SMB message on TCP 445.', 0));
  if (rec.length >= 36 && rec.readUInt32BE(4) === 0xff534d42) return smb1(rec, F, info);
  let p = 4;
  while (p + 64 <= rec.length && rec.readUInt32BE(p) === 0xfe534d42) {
    const h = p;
    const cmd = rec.readUInt16LE(h + 12), flags = rec.readUInt32LE(h + 16), next = rec.readUInt32LE(h + 20);
    const status = rec.readUInt32LE(h + 8), isResp = (flags & 1) !== 0, signed = (flags & 8) !== 0;
    const mid = rec.readBigUInt64LE(h + 24), sid = rec.readBigUInt64LE(h + 40);
    const end = next ? h + next : rec.length;
    const cname = CMD[cmd] ?? `command ${cmd}`;
    const c = { cmd, name: cname, isResp, status, signed };
    info.commands.push(c);
    F.push(field('smb2', `SMB2 ${cname} ${isResp ? 'Response' : 'Request'}`, h, end - h, `${cname} ${isResp ? 'Response' : 'Request'}`, 'Server Message Block version 2/3: Windows file sharing.', 0));
    F.push(field('smb2.header', 'SMB2 header', h, 64, '64 bytes', 'Fixed-size header on every SMB2 message.', 1));
    F.push(field('smb2.protocol', 'ProtocolId', h, 4, '\\xFESMB', 'Magic bytes that mark SMB2 and later.', 2));
    F.push(field('smb2.status', 'Status', h + 8, 4, `0x${status.toString(16).padStart(8, '0')} (${STATUS[status] ?? '?'})`, status === 0xc0000016 ? 'More processing required: authentication needs another round.' : 'NT status code of the result.', 2));
    F.push(field('smb2.command', 'Command', h + 12, 2, `${cmd} (${cname})`, 'Which SMB operation this is.', 2));
    F.push(field('smb2.flags', 'Flags', h + 16, 4, [isResp && 'response', signed && 'signed'].filter(Boolean).join(', ') || 'none', signed ? 'Signed: the Signature field is an HMAC made with a key derived from the Kerberos session key.' : 'Header flags.', 2));
    F.push(field('smb2.message-id', 'MessageId', h + 24, 8, String(mid), 'Matches a response to its request.', 2));
    F.push(field('smb2.session-id', 'SessionId', h + 40, 8, `0x${sid.toString(16).padStart(16, '0')}`, 'Identifies the authenticated session. Chosen by the server, so it differs every time.', 2, { example: true }));
    const sig = rec.subarray(h + 48, h + 64);
    if (signed) F.push(field('smb2.signature', 'Signature', h + 48, 16, '16 bytes', 'Message signature. It depends on the session key, so the lesson shows it as ··.', 2, { opaque: true, lockedWith: 'session-key-2' }));
    else F.push(field('smb2.signature', 'Signature', h + 48, 16, sig.every((b) => b === 0) ? 'zero (unsigned)' : '16 bytes', 'Not signed yet: there is no session key until authentication finishes.', 2));

    const b = h + 64;
    if (cmd === 0) {
      if (!isResp) {
        const n = rec.readUInt16LE(b + 2);
        const ds = Array.from({ length: n }, (_, i) => rec.readUInt16LE(b + 36 + i * 2));
        c.dialects = ds;
        F.push(field('smb2.negotiate.dialects', 'Dialects', b + 36, n * 2, ds.map((d) => DIALECT[d] ?? `0x${d.toString(16)}`).join(', '), 'SMB versions the client can speak.', 1));
      } else {
        const d = rec.readUInt16LE(b + 4);
        c.dialect = d;
        F.push(field('smb2.negotiate.dialect', 'DialectRevision', b + 4, 2, DIALECT[d] ?? `0x${d.toString(16)}`, 'The version the server picked: the newest both sides support.', 1));
        const so = rec.readUInt16LE(b + 56), sl = rec.readUInt16LE(b + 58);
        if (sl) spnego(rec, h + so, h + so + sl, F, c, 'smb2.negotiate.security-blob');
      }
    } else if (cmd === 1) {
      const so = rec.readUInt16LE(b + (isResp ? 4 : 12)), sl = rec.readUInt16LE(b + (isResp ? 6 : 14));
      if (sl) spnego(rec, h + so, h + so + sl, F, c, 'smb2.session-setup.security-blob');
    } else if (cmd === 3 && !isResp) {
      const po = rec.readUInt16LE(b + 4), pl = rec.readUInt16LE(b + 6);
      const path = rec.toString('utf16le', h + po, h + po + pl);
      c.path = path;
      F.push(field('smb2.tree-connect.path', 'Path', h + po, pl, path, 'The share being opened, as \\\\server\\share.', 1));
    } else if (cmd === 3 && isResp) {
      F.push(field('smb2.tree-connect.share-type', 'ShareType', b + 2, 1, ({ 1: 'disk', 2: 'pipe', 3: 'print' })[rec[b + 2]] ?? String(rec[b + 2]), 'Kind of share.', 1));
    }
    if (!next) break;
    p = h + next;
  }
  info.summary = info.commands.map((c) => `${c.name} ${c.isResp ? 'Response' : 'Request'}${c.kerberos ? ` (${c.kerberos.name})` : ''}${c.path ? ` ${c.path}` : ''}`).join('; ');
  return { fields: F, info };
}

// Legacy SMB1 header: Windows still opens a new connection with a multi-protocol NEGOTIATE that lists
// SMB2 dialect strings, so an SMB2 server can answer in SMB2 straight away.
function smb1(rec, F, info) {
  const h = 4, cmd = rec[h + 4];
  const c = { cmd: -1, smb1: true, name: cmd === 0x72 ? 'SMB1 NEGOTIATE' : `SMB1 command 0x${cmd.toString(16)}`, isResp: (rec[h + 9] & 0x80) !== 0 };
  info.commands.push(c);
  F.push(field('smb', `SMB1 ${c.name.replace('SMB1 ', '')} ${c.isResp ? 'Response' : 'Request'}`, h, rec.length - h, c.name, 'Old SMB1 framing, used here only as an opening handshake. The SMB1 protocol itself is not installed.', 0));
  F.push(field('smb.protocol', 'Protocol', h, 4, '\\xFFSMB', 'Magic bytes of SMB1.', 1));
  F.push(field('smb.command', 'Command', h + 4, 1, `0x${cmd.toString(16)}${cmd === 0x72 ? ' (NEGOTIATE)' : ''}`, 'Which SMB1 operation.', 1));
  if (cmd === 0x72 && !c.isResp) {
    const bc = rec.readUInt16LE(h + 33), start = h + 35;
    const names = rec.toString('latin1', start, start + bc).split('\x02').filter(Boolean).map((s) => s.replace(/\0+$/, ''));
    c.dialects = names;
    F.push(field('smb.negotiate.dialects', 'Dialects', start, bc, names.join(', '), 'Dialect names offered. "SMB 2.002" and "SMB 2.???" tell an SMB2 server to reply in SMB2.', 1));
  }
  info.summary = `${c.name} ${c.isResp ? 'Response' : 'Request'}`;
  return { fields: F, info };
}

export function spnego(buf, start, end, F, c, path) {
  F.push(field(path, 'Security blob', start, end - start, 'SPNEGO / GSS-API', 'Authentication token carried inside SMB. SPNEGO lets the two sides pick Kerberos or NTLM.', 1));
  try {
    const top = tlv(buf, start, end);
    if (top.cls === 1 && top.tag === 0) {           // [APPLICATION 0] GSS initial token: SPNEGO OID + NegTokenInit
      const [mech, inner] = kids(buf, top);
      F.push(field(`${path}.oid`, 'GSS mechanism', mech.start, mech.end - mech.start, `${oid(buf, mech)} (${MECH[oid(buf, mech)] ?? '?'})`, 'Says the token is SPNEGO.', 2));
      const init = members(buf, kids(buf, inner)[0]);
      if (init.get(0)) {
        const mechs = kids(buf, init.get(0).inner).map((o) => MECH[oid(buf, o)] ?? oid(buf, o));
        c.mechTypes = mechs;
        F.push(field(`${path}.mechTypes`, 'mechTypes', init.get(0).wrap.start, init.get(0).wrap.end - init.get(0).wrap.start, mechs.join(', '), 'Mechanisms offered, best first. Kerberos first means NTLM is only a fallback.', 2));
      }
      if (init.get(2)) gssKrb(buf, init.get(2).inner, F, c, `${path}.mechToken`);
    } else if (top.cls === 2 && top.tag === 1) {     // [1] NegTokenResp
      const resp = members(buf, kids(buf, top)[0]);
      if (resp.get(0)) {
        const st = Number(int(buf, resp.get(0).inner));
        F.push(field(`${path}.negState`, 'negState', resp.get(0).wrap.start, resp.get(0).wrap.end - resp.get(0).wrap.start, ['accept-completed', 'accept-incomplete', 'reject', 'request-mic'][st] ?? String(st), 'accept-completed: authentication finished successfully.', 2));
      }
      if (resp.get(1)) F.push(field(`${path}.supportedMech`, 'supportedMech', resp.get(1).wrap.start, resp.get(1).wrap.end - resp.get(1).wrap.start, MECH[oid(buf, resp.get(1).inner)] ?? oid(buf, resp.get(1).inner), 'The mechanism the server chose.', 2));
      if (resp.get(2)) gssKrb(buf, resp.get(2).inner, F, c, `${path}.responseToken`);
      if (resp.get(3)) F.push(field(`${path}.mechListMIC`, 'mechListMIC', resp.get(3).inner.valStart, resp.get(3).inner.len, `${resp.get(3).inner.len} bytes`, 'Integrity check over the mechanism list, so no one can downgrade the choice. Keyed, so shown as ··.', 2, { opaque: true, lockedWith: 'session-key-2' }));
    }
  } catch (e) { c.spnegoError = e.message; }
}

function gssKrb(buf, octets, F, c, path) {
  // OCTET STRING holding a GSS Kerberos token: [APPLICATION 0] { OID, 2-byte TOK_ID, Kerberos message }
  const g = tlv(buf, octets.valStart, octets.end);
  if (!(g.cls === 1 && g.tag === 0)) return;
  const mech = tlv(buf, g.valStart, g.end);
  const tokId = buf.readUInt16BE(mech.end);
  F.push(field(path, 'Kerberos GSS token', g.start, g.end - g.start, MECH[oid(buf, mech)] ?? oid(buf, mech), 'GSS-API wrapper around a Kerberos message.', 2));
  F.push(field(`${path}.tok-id`, 'TOK_ID', mech.end, 2, `0x${tokId.toString(16).padStart(4, '0')} (${tokId === 0x0100 ? 'KRB_AP_REQ' : tokId === 0x0200 ? 'KRB_AP_REP' : tokId === 0x0300 ? 'KRB_ERROR' : '?'})`, 'Which Kerberos message follows.', 3));
  const k = decodeKerberos(buf, mech.end + 2, g.end);
  c.kerberos = k.info;
  F.push(...shiftFields(k.fields, mech.end + 2, 3));
}
