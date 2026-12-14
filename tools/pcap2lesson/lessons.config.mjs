// Lesson definitions for plan lessons 2-4. Each select() picks real messages from the capture for each step.
// Text uses {{eN:path}} to quote decoded values (event N of the step), never typed-in values.

const krb = (m) => m.kerberos;
const isAlice = (m) => krb(m)?.cname === 'alice';
const hasPa = (m, t) => (krb(m)?.padata ?? []).includes(t);
const isCifs = (m) => krb(m)?.sname?.toLowerCase().startsWith('cifs/fs01');
const smb = (m, cmd, resp) => (m.smb2 ?? []).some((c) => c.cmd === cmd && c.isResp === resp);
const after = (list, m) => list.filter((x) => x.frame > (m?.frame ?? -1) || (x.frame === m?.frame && x !== m && list.indexOf(x) > list.indexOf(m)));

const KRB_LEGEND = [['amber', 'Requests from WS01'], ['violet', 'Replies from the KDC'], ['red', 'Kerberos errors']];

export const LESSONS = [
  {
    id: 'kerb-as', name: 'Kerberos AS', title: 'Getting a TGT',
    legend: KRB_LEGEND,
    overview: {
      full: 'Kerberos Authentication Service exchange (RFC 4120 §3.1)',
      description: 'Before alice can use anything in the domain, WS01 must get her a ticket-granting ticket (TGT) from the KDC on DC01. Her password never crosses the wire: it only turns into a key that locks a timestamp.',
      facts: [['Port', 'TCP 88 (UDP 88 also allowed)'], ['Transport', 'TCP from the first message in this capture'], ['Format', 'ASN.1 DER'], ['Messages', 'AS-REQ, KRB-ERROR, AS-REP'], ['RFC', '4120, 6113 (FAST)'], ['DC event', '4768: a TGT was requested']],
    },
    steps: [
      { title: 'Ask without proof', desc: 'WS01 asks for a TGT for {{e0:kerberos.req-body.cname}} in {{e0:kerberos.req-body.realm}}.',
        detail: 'The first AS-REQ names the client ({{e0:kerberos.req-body.cname}}) and the service {{e0:kerberos.req-body.sname}}, and lists the encryption types WS01 can use: {{e0:kerberos.req-body.etype}}. Windows uses the short realm name {{e0:kerberos.req-body.realm}} and sets the options {{e0:kerberos.req-body.kdc-options}}; canonicalize lets the KDC answer with the full name. There is no proof of the password yet, because WS01 does not know which salt the KDC wants.',
        facts: [['Client', '{{e0:kerberos.req-body.cname}}'], ['Asks for', '{{e0:kerberos.req-body.sname}}'], ['Options', '{{e0:kerberos.req-body.kdc-options}}'], ['Pre-auth', 'none yet']],
        events: [{ color: 'amber', label: 'AS-REQ', lines: ['alice wants a TGT', 'no password proof yet'] }] },
      { title: 'KDC demands pre-authentication', desc: 'DC01 refuses with {{e0:kerberos.error-code}}.',
        detail: 'This error is normal and expected. Without pre-authentication anyone could ask for alice\'s AS-REP and try to crack it offline (AS-REP roasting). The e-data tells WS01 how to build her key: etype {{e0:kerberos.e-data.PA-ETYPE-INFO2.entry0.etype}} with salt {{e0:kerberos.e-data.PA-ETYPE-INFO2.entry0.salt}}.',
        facts: [['Error', '{{e0:kerberos.error-code}}'], ['Salt', '{{e0:kerberos.e-data.PA-ETYPE-INFO2.entry0.salt}}'], ['Key type', '{{e0:kerberos.e-data.PA-ETYPE-INFO2.entry0.etype}}']],
        events: [{ color: 'red', label: 'KRB-ERROR', lines: ['pre-authentication required', 'here is the salt to use'] }] },
      { title: 'Prove the password', desc: 'WS01 retries with the current time locked with alice\'s key.',
        detail: 'WS01 turns alice\'s password and the salt into an AES key and encrypts a timestamp with it (etype {{e0:kerberos.padata.PA-ENC-TIMESTAMP.value.etype}}). Only someone who knows the password can make a timestamp the KDC can decrypt, and an old timestamp is useless to an eavesdropper because the KDC only accepts times within 5 minutes.',
        facts: [['Pre-auth', '{{e0:kerberos.padata}}'], ['Locked with', "alice's key"]],
        events: [{ color: 'amber', label: 'AS-REQ + timestamp', lines: ['here is proof: a timestamp', "locked with alice's key"] }, { color: 'red', label: 'KRB-ERROR', lines: ['reply too big for UDP', 'retry over TCP'] }, { color: 'amber', label: 'AS-REQ (TCP)', lines: ['same request', 'over TCP this time'] }] },
      { title: 'The TGT arrives', desc: 'DC01 returns a TGT for {{e0:kerberos.cname}}.',
        detail: 'The AS-REP has two locked parts. The ticket ({{e0:kerberos.ticket.sname}}) is locked with the krbtgt key, which never leaves DC01, so WS01 carries it without being able to read it. The enc-part is locked with alice\'s key and holds session key 1, which WS01 will use for every later request.',
        facts: [['Ticket for', '{{e0:kerberos.ticket.sname}}'], ['Ticket etype', '{{e0:kerberos.ticket.enc-part.etype}}'], ['enc-part etype', '{{e0:kerberos.enc-part.etype}}'], ['DC01 log', '{{event:4768}}']],
        events: [{ color: 'violet', label: 'AS-REP', lines: ['TGT: locked with krbtgt key', "session key 1: locked with alice's key"] }] },
    ],
    select(ms) {
      const as = ms.filter((m) => [10, 11, 30].includes(krb(m)?.msgType) && (isAlice(m) || (krb(m)?.msgType === 30 && krb(m)?.sname?.startsWith('krbtgt/'))));
      const first = as.find((m) => krb(m).msgType === 10 && !hasPa(m, 2));
      const err = after(as, first).find((m) => krb(m).errorCode === 25);
      const rep = after(as, err).find((m) => krb(m).msgType === 11);
      const prove = after(as, err).filter((m) => m.frame < rep.frame && (krb(m).msgType === 10 || krb(m).errorCode === 52));
      return [[first], [err], prove, [rep]];
    },
    outro: { title: 'alice has a TGT', desc: 'One password, turned into a key, used once.', text: 'From now on WS01 never needs alice\'s password to reach a service: it shows the TGT and proves it knows session key 1. Next: asking for a ticket to the file server.' },
  },

  {
    id: 'kerb-tgs', name: 'Kerberos TGS', title: 'Service ticket',
    legend: KRB_LEGEND,
    overview: {
      full: 'Kerberos Ticket-Granting Service exchange (RFC 4120 §3.3)',
      description: 'To open \\\\fs01.corp.lab\\share, WS01 needs a ticket for the file server\'s cifs service. It shows the TGT to the KDC and gets a service ticket locked with FS01\'s own key.',
      facts: [['Port', 'UDP/TCP 88'], ['Messages', 'TGS-REQ, TGS-REP'], ['SPN', 'cifs/fs01.corp.lab'], ['RFC', '4120'], ['DC event', '4769: a service ticket was requested']],
    },
    steps: [
      { title: 'Show the TGT, name the service', desc: 'WS01 asks for {{e0:kerberos.req-body.sname}}.',
        detail: 'The TGS-REQ carries the TGT inside PA-TGS-REQ (still locked with the krbtgt key) plus a fresh authenticator locked with session key 1. The KDC opens the TGT with its krbtgt key, takes session key 1 out of it and uses that to check the authenticator. WS01 never sends alice\'s password or her key here.',
        facts: [['Service', '{{e0:kerberos.req-body.sname}}'], ['TGT for', '{{e0:kerberos.padata.PA-TGS-REQ.ap-req.ticket.sname}}'], ['Authenticator', 'locked with session key 1']],
        events: [{ color: 'amber', label: 'TGS-REQ', lines: ['TGT + authenticator', 'please: cifs/fs01.corp.lab'] }] },
      { title: 'Ticket for the file server', desc: 'DC01 returns a ticket for {{e0:kerberos.ticket.sname}}.',
        detail: 'The service ticket is locked with FS01\'s computer-account key (kvno {{e0:kerberos.ticket.enc-part.kvno}}), so only FS01 can open it. The enc-part, locked with session key 1, gives WS01 session key 2, which WS01 and FS01 will share.',
        facts: [['Ticket for', '{{e0:kerberos.ticket.sname}}'], ['Ticket etype', '{{e0:kerberos.ticket.enc-part.etype}}'], ['Client', '{{e0:kerberos.cname}}'], ['DC01 log', '{{event:4769}}']],
        events: [{ color: 'violet', label: 'TGS-REP', lines: ['ticket: locked with FS01$ key', 'session key 2: locked with session key 1'] }] },
    ],
    select(ms) {
      // A TGS-REQ hides the client name inside its encrypted authenticator, so anchor on alice's AS-REP:
      // the first cifs/fs01 request after it is hers, and its reply names her (cname alice).
      const asRep = ms.find((m) => krb(m)?.msgType === 11 && isAlice(m));
      const req = ms.find((m) => m.frame > asRep.frame && krb(m)?.msgType === 12 && isCifs(m));
      const rep = ms.find((m) => m.frame > req.frame && krb(m)?.msgType === 13 && isCifs(m) && isAlice(m));
      return [[req], [rep]];
    },
    outro: { title: 'WS01 holds a ticket it cannot read', desc: 'The KDC has done its part.', text: 'The KDC is not involved in the next step at all: WS01 takes the ticket straight to FS01.' },
  },

  {
    id: 'kerb-ap-smb', name: 'Kerberos AP in SMB', title: 'Using the ticket',
    legend: [['teal', 'SMB2 requests from WS01'], ['violet', 'SMB2 responses from FS01']],
    overview: {
      full: 'Kerberos AP exchange inside SMB2 SESSION_SETUP (RFC 4120 §3.2, RFC 4178 SPNEGO, MS-SMB2)',
      description: 'WS01 connects to FS01 over SMB, presents the service ticket inside SPNEGO, and FS01 proves it could open it. From then on SMB messages are signed with a key derived from session key 2.',
      facts: [['Port', 'TCP 445'], ['Messages', 'NEGOTIATE, SESSION_SETUP (AP-REQ/AP-REP), TREE_CONNECT'], ['Security', 'SPNEGO → Kerberos'], ['Spec', 'MS-SMB2, RFC 4178, RFC 4120'], ['Target event', '4624 logon on FS01 (package: Kerberos)']],
    },
    steps: [
      { title: 'Agree on a version', desc: 'WS01 and FS01 settle on {{e3:smb2.negotiate.dialect}}.',
        detail: 'A new connection still opens with an old SMB1-style hello offering {{e0:smb.negotiate.dialects}}. FS01 answers in SMB2 ({{e1:smb2.negotiate.dialect}}), and WS01 sends a real SMB2 NEGOTIATE listing {{e2:smb2.negotiate.dialects}}. FS01 picks the newest both support, and its response carries a SPNEGO hint: {{e3:smb2.negotiate.security-blob.mechTypes}}. (In this capture the connection was first used briefly by the administrator session that ran the test, then alice signed in on it.)',
        facts: [['Offered', '{{e2:smb2.negotiate.dialects}}'], ['Chosen', '{{e3:smb2.negotiate.dialect}}'], ['Auth offered', '{{e3:smb2.negotiate.security-blob.mechTypes}}']],
        events: [{ color: 'teal', label: 'SMB1 hello', lines: ['old-style hello', 'offering SMB 2.x'] }, { color: 'violet', label: 'NEGOTIATE resp', lines: ['reply in SMB2', 'wildcard 2.??'] }, { color: 'teal', label: 'NEGOTIATE', lines: ['which SMB versions', 'do you speak?'] }, { color: 'violet', label: 'NEGOTIATE resp', lines: ['SMB 3.1.1', 'Kerberos accepted'] }] },
      { title: 'Present the ticket (AP-REQ)', desc: 'SESSION_SETUP carries the ticket for {{e0:kerberos.ticket.sname}}.',
        detail: 'Inside the SMB security blob is SPNEGO offering {{e0:smb2.session-setup.security-blob.mechTypes}}, and inside that a Kerberos AP-REQ: the service ticket (locked with FS01\'s key) and an authenticator locked with session key 2. The ap-options say {{e0:kerberos.ap-options}}.',
        facts: [['Ticket for', '{{e0:kerberos.ticket.sname}}'], ['ap-options', '{{e0:kerberos.ap-options}}'], ['Authenticator', 'locked with session key 2']],
        events: [{ color: 'teal', label: 'SESSION_SETUP', lines: ['here is my ticket', 'and an authenticator'] }] },
      { title: 'FS01 proves itself (AP-REP)', desc: 'FS01 answers {{e0:smb2.session-setup.security-blob.negState}} with an AP-REP.',
        detail: 'FS01 opened the ticket with its own key, found session key 2 inside, and checked the authenticator. Its AP-REP is locked with session key 2, which proves to WS01 that this really is FS01 (mutual authentication). No one asked the DC: the ticket alone was enough.',
        facts: [['Result', '{{e0:smb2.status}}'], ['negState', '{{e0:smb2.session-setup.security-blob.negState}}']],
        events: [{ color: 'violet', label: 'SESSION_SETUP resp', lines: ['AP-REP: I opened it', 'session established'] }] },
      { title: 'Signed from here on', desc: 'WS01 opens {{e0:smb2.tree-connect.path}}, and the message is signed.',
        detail: 'Now both sides hold session key 2, so they derive SMB signing keys from it. The TREE_CONNECT header flags show {{e0:smb2.flags}}: the 16-byte signature proves the message was not tampered with on the way.',
        facts: [['Share', '{{e0:smb2.tree-connect.path}}'], ['Flags', '{{e0:smb2.flags}}']],
        events: [{ color: 'teal', label: 'TREE_CONNECT', lines: ['open \\\\fs01.corp.lab\\share', 'signed'] }, { color: 'violet', label: 'TREE_CONNECT resp', lines: ['share opened', 'signed'] }] },
    ],
    select(ms) {
      // alice's SESSION_SETUP is the first AP-REQ for cifs/fs01 after her TGS-REP.
      const tgsRep = ms.find((m) => krb(m)?.msgType === 13 && isCifs(m) && isAlice(m));
      const s = ms.filter((m) => m.proto.startsWith('SMB') && (m.dst === '192.168.50.20' || m.src === '192.168.50.20'));
      const ssReq = s.find((m) => m.frame > tgsRep.frame && smb(m, 1, false) && m.kerberos?.msgType === 14 && isCifs(m));
      const ssResp = after(s, ssReq).find((m) => m.conn === ssReq.conn && smb(m, 1, true));
      const opening = s.filter((m) => m.conn === ssReq.conn && m.frame < ssReq.frame && (m.smb2 ?? []).some((c) => c.cmd === 0 || c.smb1));
      const tcReq = after(s, ssResp).find((m) => (m.smb2 ?? []).some((c) => c.cmd === 3 && !c.isResp && /\\share$/i.test(c.path ?? '')));
      const tcResp = after(s, tcReq).find((m) => smb(m, 3, true));
      return [opening.slice(0, 4), [ssReq], [ssResp], [tcReq, tcResp]];
    },
    outro: { title: 'alice is in', desc: 'Three secrets, five messages, one file share.', text: 'alice\'s password was used once, to make the key that locked a timestamp. The krbtgt key locked the TGT, FS01\'s key locked the service ticket, and the two session keys carried trust from one step to the next.' },
  },
];
