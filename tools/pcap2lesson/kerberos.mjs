// Kerberos (RFC 4120) decoder producing the app's field map.
// Offsets are relative to the start of the Kerberos message; callers shift them into the packet.
import { tlv, kids, members, int, str, time, bits } from './der.mjs';
import { field } from './fields.mjs';

export const MSG = { 10: 'AS-REQ', 11: 'AS-REP', 12: 'TGS-REQ', 13: 'TGS-REP', 14: 'AP-REQ', 15: 'AP-REP', 30: 'KRB-ERROR' };
export const ETYPE = { 1: 'des-cbc-crc', 3: 'des-cbc-md5', 17: 'aes128-cts-hmac-sha1-96', 18: 'aes256-cts-hmac-sha1-96', 19: 'aes128-cts-hmac-sha256-128', 20: 'aes256-cts-hmac-sha384-192', 23: 'rc4-hmac', 24: 'rc4-hmac-exp', '-135': 'rc4-hmac-old-exp' };
const PADATA = { 1: 'PA-TGS-REQ', 2: 'PA-ENC-TIMESTAMP', 3: 'PA-PW-SALT', 11: 'PA-ETYPE-INFO', 16: 'PA-PK-AS-REQ', 17: 'PA-PK-AS-REP', 19: 'PA-ETYPE-INFO2', 128: 'PA-PAC-REQUEST', 129: 'PA-FOR-USER', 133: 'PA-FX-COOKIE', 136: 'PA-FX-FAST', 137: 'PA-FX-ERROR', 138: 'PA-ENCRYPTED-CHALLENGE', 149: 'PA-REQ-ENC-PA-REP', 150: 'PA-AS-FRESHNESS', 165: 'PA-SUPPORTED-ENCTYPES', 167: 'PA-PAC-OPTIONS' };
const ERR = { 6: 'KDC_ERR_C_PRINCIPAL_UNKNOWN', 7: 'KDC_ERR_S_PRINCIPAL_UNKNOWN', 14: 'KDC_ERR_ETYPE_NOSUPP', 18: 'KDC_ERR_CLIENT_REVOKED', 24: 'KDC_ERR_PREAUTH_FAILED', 25: 'KDC_ERR_PREAUTH_REQUIRED', 37: 'KRB_AP_ERR_SKEW', 52: 'KRB_ERR_RESPONSE_TOO_BIG', 68: 'KDC_ERR_WRONG_REALM' };
const NAMETYPE = { 1: 'NT-PRINCIPAL', 2: 'NT-SRV-INST', 3: 'NT-SRV-HST', 10: 'NT-ENTERPRISE' };
const KDCOPT = { 1: 'forwardable', 2: 'forwarded', 3: 'proxiable', 4: 'proxy', 8: 'renewable', 15: 'canonicalize', 16: 'request-anonymous', 26: 'disable-transited-check', 27: 'renewable-ok', 28: 'enc-tkt-in-skey', 30: 'renew', 31: 'validate' };
const APOPT = { 1: 'use-session-key', 2: 'mutual-required' };

const KEYNAME = { 'user-key': "alice's key (from her password)", 'krbtgt-key': "the krbtgt account's key", 'service-key': "the service account's key", 'session-key-1': 'session key 1 (logon session key)', 'session-key-2': 'session key 2 (service session key)' };

export function decodeKerberos(buf, off = 0, end = buf.length) {
  const F = [];
  const top = tlv(buf, off, end);
  const msgType = top.tag;
  const name = MSG[msgType] ?? `Kerberos [APPLICATION ${msgType}]`;
  const seq = kids(buf, top)[0];
  const m = members(buf, seq);
  const info = { msgType, name };
  const at = (n) => n.start - off;
  const span = (n) => n.end - n.start;
  const add = (path, label, n, value, note, depth, extra) => F.push(field(path, label, at(n), span(n), value, note, depth, extra));

  add('kerberos', `Kerberos ${name}`, top, name, describe(msgType), 0);

  const principal = (path, label, w, depth, note) => {
    const pm = members(buf, w.inner);
    const parts = kids(buf, pm.get(1).inner).map((s) => str(buf, s));
    const nt = Number(int(buf, pm.get(0).inner));
    add(path, label, w.wrap, parts.join('/'), note, depth);
    add(`${path}.name-type`, 'name-type', pm.get(0).wrap, `${nt} (${NAMETYPE[nt] ?? '?'})`, nt === 2 ? 'A service instance: service/host.' : nt === 1 ? 'An ordinary user or account name.' : 'How to read the name parts.', depth + 1);
    add(`${path}.name-string`, 'name-string', pm.get(1).wrap, parts.join('/'), 'The name parts, joined with "/".', depth + 1);
    return parts.join('/');
  };

  const encData = (path, label, w, depth, lockedWith, what) => {
    const em = members(buf, w.inner);
    const et = Number(int(buf, em.get(0).inner));
    const kv = em.get(1) ? String(int(buf, em.get(1).inner)) : null;
    const cipher = em.get(2);
    add(path, label, w.wrap, `${ETYPE[et] ?? et}${kv ? `, kvno ${kv}` : ''}`, `${what} Locked with ${KEYNAME[lockedWith]}.`, depth, { lockedWith });
    add(`${path}.etype`, 'etype', em.get(0).wrap, `${et} (${ETYPE[et] ?? '?'})`, et === 18 ? 'AES-256: the strong default in a modern domain.' : et === 23 ? 'RC4: legacy and weak; Kerberoasting targets it.' : 'Encryption type used for this blob.', depth + 1);
    if (kv) add(`${path}.kvno`, 'kvno', em.get(1).wrap, kv, 'Key version number: which version of the key was used. It goes up each time the password changes.', depth + 1);
    F.push(field(`${path}.cipher`, 'cipher', cipher.inner.valStart - off, cipher.inner.len, `${cipher.inner.len} bytes`, `Ciphertext. Only the holder of ${KEYNAME[lockedWith]} can open it, so the lesson shows it as ··.`, depth + 1, { opaque: true, lockedWith }));
    info.etypes = [...(info.etypes ?? []), et];
    return et;
  };

  const ticket = (path, w, depth, lockedWith, whose) => {
    const t = kids(buf, w.inner)[0]; // [APPLICATION 1] Ticket -> SEQUENCE
    const tm = members(buf, t);
    add(path, 'ticket', w.wrap, `for ${principalString(buf, tm.get(2).inner)}`, `A ticket ${whose}. The client carries it but cannot read it.`, depth);
    add(`${path}.realm`, 'realm', tm.get(1).wrap, str(buf, tm.get(1).inner), 'Realm that issued the ticket (the AD domain in capitals).', depth + 1);
    const sn = principal(`${path}.sname`, 'sname', tm.get(2), depth + 1, 'Who the ticket is for.');
    encData(`${path}.enc-part`, 'enc-part', tm.get(3), depth + 1, lockedWith, 'The ticket body: client name, times, the session key and the PAC.');
    return sn;
  };

  const apReq = (prefix, n, depth, ticketKey, authKey, ticketWhose, authNote) => {
    const am = members(buf, kids(buf, n)[0]);
    const opts = bits(buf, am.get(2).inner).map((b) => APOPT[b] ?? `bit ${b}`);
    add(`${prefix}.ap-options`, 'ap-options', am.get(2).wrap, opts.join(', ') || 'none', opts.includes('mutual-required') ? 'mutual-required: the client wants the server to prove itself in an AP-REP.' : 'Options for this authentication.', depth);
    const sn = ticket(`${prefix}.ticket`, am.get(3), depth, ticketKey, ticketWhose);
    encData(`${prefix}.authenticator`, 'authenticator', am.get(4), depth, authKey, authNote);
    return sn;
  };

  if (msgType === 10 || msgType === 12) {
    add('kerberos.pvno', 'pvno', m.get(1).wrap, String(int(buf, m.get(1).inner)), 'Protocol version: always 5.', 1);
    add('kerberos.msg-type', 'msg-type', m.get(2).wrap, `${msgType} (${name})`, msgType === 10 ? '10 = AS-REQ: asking the KDC for a TGT.' : '12 = TGS-REQ: asking the KDC for a service ticket.', 1);
    if (m.get(3)) {
      const pas = kids(buf, m.get(3).inner);
      add('kerberos.padata', 'padata', m.get(3).wrap, pas.map((p) => PADATA[paType(buf, p)] ?? paType(buf, p)).join(', '), 'Pre-authentication data sent with the request.', 1);
      info.padata = [];
      pas.forEach((p, i) => {
        const t = paType(buf, p); const pm = members(buf, p); info.padata.push(t);
        const path = `kerberos.padata.${PADATA[t] ?? t}`;
        add(path, PADATA[t] ?? `padata-type ${t}`, p, `type ${t}`, paNote(t), 2);
        const val = pm.get(2).inner; // OCTET STRING
        if (t === 2) encData(`${path}.value`, 'encrypted timestamp', { wrap: pm.get(2).wrap, inner: tlv(buf, val.valStart, val.end) }, 3, 'user-key', 'The current time, so the KDC knows the client has the password.');
        else if (t === 1) {
          const ap = tlv(buf, val.valStart, val.end); // AP-REQ [APPLICATION 14]
          add(`${path}.ap-req`, 'AP-REQ', ap, 'TGT + authenticator', 'The TGT from the AS exchange, plus a fresh authenticator.', 3);
          apReq(`${path}.ap-req`, ap, 4, 'krbtgt-key', 'session-key-1', 'granting tickets (the TGT)', 'Client name and time, proving the client knows session key 1.');
        } else if (t === 128) {
          const pac = members(buf, tlv(buf, val.valStart, val.end));
          add(`${path}.include-pac`, 'include-pac', pm.get(2).wrap, String(buf[pac.get(0).inner.valStart] !== 0), 'Asks the KDC to put a PAC (group memberships) in the ticket.', 3);
        } else add(`${path}.value`, 'value', pm.get(2).wrap, `${val.len} bytes`, 'Value for this pre-authentication type.', 3);
      });
    }
    const body = members(buf, m.get(4).inner);
    add('kerberos.req-body', 'req-body', m.get(4).wrap, 'request body', 'What is being asked for.', 1);
    const ko = bits(buf, body.get(0).inner).map((b) => KDCOPT[b] ?? `bit ${b}`);
    add('kerberos.req-body.kdc-options', 'kdc-options', body.get(0).wrap, ko.join(', '), 'Flags requested for the ticket, such as forwardable and renewable.', 2);
    if (body.get(1)) info.cname = principal('kerberos.req-body.cname', 'cname', body.get(1), 2, 'The client asking.');
    add('kerberos.req-body.realm', 'realm', body.get(2).wrap, str(buf, body.get(2).inner), 'The realm (AD domain) being asked.', 2);
    if (body.get(3)) info.sname = principal('kerberos.req-body.sname', 'sname', body.get(3), 2, msgType === 10 ? 'krbtgt/REALM: asking for a ticket-granting ticket.' : 'The service the client wants a ticket for.');
    if (body.get(5)) add('kerberos.req-body.till', 'till', body.get(5).wrap, time(buf, body.get(5).inner), 'Requested expiry. Windows asks for a far-future time and the KDC caps it (10 hours by default).', 2);
    if (body.get(6)) add('kerberos.req-body.rtime', 'rtime', body.get(6).wrap, time(buf, body.get(6).inner), 'Requested renewal limit.', 2);
    add('kerberos.req-body.nonce', 'nonce', body.get(7).wrap, String(int(buf, body.get(7).inner)), 'Random number the KDC must echo back inside the encrypted reply. Differs every time.', 2, { example: true });
    const ets = kids(buf, body.get(8).inner).map((e) => Number(int(buf, e)));
    add('kerberos.req-body.etype', 'etype', body.get(8).wrap, ets.map((e) => `${e} (${ETYPE[e] ?? '?'})`).join(', '), 'Encryption types the client supports, most preferred first.', 2);
    if (body.get(9)) add('kerberos.req-body.addresses', 'addresses', body.get(9).wrap, 'present', 'Client addresses (NetBIOS name).', 2);
  } else if (msgType === 11 || msgType === 13) {
    add('kerberos.pvno', 'pvno', m.get(0).wrap, String(int(buf, m.get(0).inner)), 'Protocol version: always 5.', 1);
    add('kerberos.msg-type', 'msg-type', m.get(1).wrap, `${msgType} (${name})`, msgType === 11 ? '11 = AS-REP: the KDC issues a TGT.' : '13 = TGS-REP: the KDC issues a service ticket.', 1);
    if (m.get(2)) {
      const pas = kids(buf, m.get(2).inner);
      add('kerberos.padata', 'padata', m.get(2).wrap, pas.map((p) => PADATA[paType(buf, p)] ?? paType(buf, p)).join(', '), 'Data from the KDC, such as the salt it used.', 1);
      pas.forEach((p) => {
        const t = paType(buf, p);
        add(`kerberos.padata.${PADATA[t] ?? t}`, PADATA[t] ?? `padata-type ${t}`, p, `type ${t}`, paNote(t), 2);
        if (t === 19) etypeInfo2(buf, members(buf, p).get(2).inner, `kerberos.padata.${PADATA[t]}`, 3, add);
      });
    }
    add('kerberos.crealm', 'crealm', m.get(3).wrap, str(buf, m.get(3).inner), "The client's realm.", 1);
    info.cname = principal('kerberos.cname', 'cname', m.get(4), 1, 'Who the ticket was issued to.');
    info.sname = ticket('kerberos.ticket', m.get(5), 1, msgType === 11 ? 'krbtgt-key' : 'service-key', msgType === 11 ? 'granting tickets (the TGT)' : 'for the file server');
    encData('kerberos.enc-part', 'enc-part', m.get(6), 1, msgType === 11 ? 'user-key' : 'session-key-1',
      msgType === 11 ? 'For the client: session key 1, the nonce and the ticket times.' : 'For the client: session key 2 for talking to the service.');
  } else if (msgType === 14) {
    add('kerberos.pvno', 'pvno', m.get(0).wrap, String(int(buf, m.get(0).inner)), 'Protocol version: always 5.', 1);
    add('kerberos.msg-type', 'msg-type', m.get(1).wrap, '14 (AP-REQ)', '14 = AP-REQ: presenting a ticket to a service.', 1);
    const ap = members(buf, seq);
    const opts = bits(buf, ap.get(2).inner).map((b) => APOPT[b] ?? `bit ${b}`);
    add('kerberos.ap-options', 'ap-options', ap.get(2).wrap, opts.join(', ') || 'none', opts.includes('mutual-required') ? 'mutual-required: the client wants the server to prove itself in an AP-REP.' : 'Options for this authentication.', 1);
    info.sname = ticket('kerberos.ticket', ap.get(3), 1, 'service-key', 'for the file server');
    encData('kerberos.authenticator', 'authenticator', ap.get(4), 1, 'session-key-2', 'Client name and time, proving the client knows session key 2.');
  } else if (msgType === 15) {
    add('kerberos.pvno', 'pvno', m.get(0).wrap, String(int(buf, m.get(0).inner)), 'Protocol version: always 5.', 1);
    add('kerberos.msg-type', 'msg-type', m.get(1).wrap, '15 (AP-REP)', '15 = AP-REP: the service proves it could open the ticket.', 1);
    encData('kerberos.enc-part', 'enc-part', m.get(2), 1, 'session-key-2', "The client's timestamp sent back, which only the real server could decrypt.");
  } else if (msgType === 30) {
    add('kerberos.pvno', 'pvno', m.get(0).wrap, String(int(buf, m.get(0).inner)), 'Protocol version: always 5.', 1);
    add('kerberos.msg-type', 'msg-type', m.get(1).wrap, '30 (KRB-ERROR)', '30 = KRB-ERROR.', 1);
    if (m.get(4)) add('kerberos.stime', 'stime', m.get(4).wrap, time(buf, m.get(4).inner), "The KDC's clock. Kerberos needs clocks within 5 minutes.", 1, { example: true });
    const code = Number(int(buf, m.get(6).inner)); info.errorCode = code; info.errorName = ERR[code] ?? `error ${code}`;
    add('kerberos.error-code', 'error-code', m.get(6).wrap, `${code} (${ERR[code] ?? '?'})`, errNote(code), 1);
    if (m.get(7)) add('kerberos.crealm', 'crealm', m.get(7).wrap, str(buf, m.get(7).inner), "The client's realm.", 1);
    if (m.get(8)) info.cname = principal('kerberos.cname', 'cname', m.get(8), 1, 'The client the error is about.');
    add('kerberos.realm', 'realm', m.get(9).wrap, str(buf, m.get(9).inner), 'Realm of the KDC.', 1);
    info.sname = principal('kerberos.sname', 'sname', m.get(10), 1, 'The service that was asked for.');
    if (m.get(12)) {
      const ed = m.get(12).inner;
      add('kerberos.e-data', 'e-data', m.get(12).wrap, 'METHOD-DATA', 'Hints for the retry: which pre-authentication to use and the salt.', 1);
      try {
        for (const p of kids(buf, tlv(buf, ed.valStart, ed.end))) {
          const t = paType(buf, p);
          add(`kerberos.e-data.${PADATA[t] ?? t}`, PADATA[t] ?? `padata-type ${t}`, p, `type ${t}`, paNote(t), 2);
          if (t === 19) etypeInfo2(buf, members(buf, p).get(2).inner, `kerberos.e-data.${PADATA[t]}`, 3, add);
        }
      } catch { /* e-data that is not METHOD-DATA */ }
    }
  }

  info.summary = summarize(info);
  return { fields: F, info, length: top.end - off };
}

function principalString(buf, n) {
  const pm = members(buf, n);
  return kids(buf, pm.get(1).inner).map((s) => str(buf, s)).join('/');
}
function paType(buf, p) { return Number(int(buf, members(buf, p).get(1).inner)); }

function etypeInfo2(buf, octets, path, depth, add) {
  const list = tlv(buf, octets.valStart, octets.end);
  kids(buf, list).forEach((entry, i) => {
    const em = members(buf, entry);
    const et = Number(int(buf, em.get(0).inner));
    add(`${path}.entry${i}`, `ETYPE-INFO2 entry`, entry, `${ETYPE[et] ?? et}`, 'An encryption type the KDC will accept, and how to make the key.', depth);
    add(`${path}.entry${i}.etype`, 'etype', em.get(0).wrap, `${et} (${ETYPE[et] ?? '?'})`, 'Encryption type.', depth + 1);
    if (em.get(1)) add(`${path}.entry${i}.salt`, 'salt', em.get(1).wrap, str(buf, em.get(1).inner), 'Salt for turning the password into a key: realm in capitals + user name. Same password, different salt, different key.', depth + 1);
  });
}

function describe(t) {
  return {
    10: 'Authentication Service request: the client asks the KDC for a ticket-granting ticket (TGT).',
    11: 'Authentication Service reply: a TGT locked with the krbtgt key, and session key 1 locked with the user\'s key.',
    12: 'Ticket-Granting Service request: the client shows its TGT and asks for a ticket to one service.',
    13: 'Ticket-Granting Service reply: a service ticket locked with the service\'s key, and session key 2 locked with session key 1.',
    14: 'Application request: the client presents the service ticket and an authenticator to the server.',
    15: 'Application reply: the server proves it opened the ticket (mutual authentication).',
    30: 'Kerberos error from the KDC.',
  }[t] ?? 'Kerberos message.';
}
function paNote(t) {
  return {
    1: 'Carries the TGT and an authenticator, as an AP-REQ.',
    2: 'The current time encrypted with the user\'s key: proof the client knows the password before the KDC replies.',
    19: 'Which encryption types and salts the KDC expects.',
    128: 'Asks for a PAC (group memberships) in the ticket.',
    133: 'A cookie the client must send back in its retry.',
    136: 'FAST armoring (protects the exchange with another ticket).',
    138: 'Encrypted challenge (FAST-based pre-authentication).',
    149: 'Asks the KDC to protect the padata in its reply.',
    150: 'A freshness token from the KDC.',
    165: 'Encryption types the account supports.',
    167: 'Options for the PAC, such as claims and resource-based delegation support.',
  }[t] ?? 'Pre-authentication data.';
}
function errNote(c) {
  return {
    25: 'Pre-authentication required: the KDC will not answer until the client proves it knows the password. Windows expects this and retries with an encrypted timestamp.',
    52: 'The reply would be too big for UDP, so the client should retry over TCP.',
    24: 'Pre-authentication failed: wrong password.',
    37: 'Clock skew too great between client and KDC.',
  }[c] ?? 'Kerberos error code.';
}
function summarize(i) {
  if (i.msgType === 30) return `KRB-ERROR ${i.errorName}`;
  return [i.name, i.cname && `cname ${i.cname}`, i.sname && `sname ${i.sname}`].filter(Boolean).join(', ');
}
