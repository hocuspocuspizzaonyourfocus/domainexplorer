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
        // This Windows build uses TCP 88 from the first message, so there is no UDP RESPONSE_TOO_BIG
        // fallback here; the selector picks the single retry AS-REQ, so only this event is needed.
        events: [{ color: 'amber', label: 'AS-REQ + timestamp', lines: ['here is proof: a timestamp', "locked with alice's key"] }] },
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

  {
    id: 'dc-replication', name: 'AD Replication', title: 'How two DCs stay in sync',
    source: {
      name: 'replication', pcap: 'dc02.pcapng',
      nodes: [
        { id: 'dc01', kind: 'dc', label: 'DC01', ip: '192.168.50.10' },
        { id: 'dc02', kind: 'dc', label: 'DC02', ip: '192.168.50.11' },
      ],
      nodeByIp: { '192.168.50.10': 'dc01', '192.168.50.11': 'dc02' },
      osBuild: (m) => `DC01 ${m.dc01}; DC02 ${m.dc02}`,
      sanitised: ['the DsGetNCChanges stub (zeroed, shown as ··): replication runs with RPC packet privacy, so the directory data is encrypted on the wire', 'per-PDU RPC auth verifiers (zeroed)'],
    },
    legend: [['amber', 'Requests from DC02'], ['violet', 'Replies from DC01'], ['teal', 'Endpoint mapper']],
    overview: {
      full: 'Directory Replication Service Remote Protocol (MS-DRSR / DRSUAPI) over DCE/RPC',
      description: 'A domain usually has more than one domain controller, so none is a single point of failure. Each holds a full, writable copy of the directory, and when something changes on one, the others pull it. Here DC01 gained a new user; DC02 authenticates to the domain as a machine, asks the endpoint mapper which port replication lives on, binds the DRSUAPI interface, and calls DsGetNCChanges to pull what it is missing. The directory data itself is sealed on the wire.',
      facts: [['Protocol', 'DRSUAPI (MS-DRSR) over DCE/RPC'], ['Transport', 'TCP 135 (endpoint mapper), then a dynamic RPC port'], ['Auth', 'Kerberos; RPC packet privacy (sealed)'], ['Key calls', 'DsBind, DsGetNCChanges'], ['Interface', 'E3514235-4B06-11D1-AB04-00C04FC2DCD2'], ['DC event', '4932/4933: replica sync began/ended']],
    },
    steps: [
      { title: 'Authenticate as a machine', desc: 'DC02 gets a Kerberos TGT as {{e1:kerberos.cname}}.',
        detail: 'Replication is not anonymous. A domain controller has a computer account, and it signs in just like a user: DC02 asks the KDC for a ticket-granting ticket as {{e0:kerberos.req-body.cname}}. That account\'s membership (Domain Controllers, and so Enterprise Domain Controllers) is what later lets it replicate. DC01 returns a TGT locked with the krbtgt key ({{e1:kerberos.ticket.enc-part.etype}}); every ticket DC02 uses to reach DC01\'s services comes from it.',
        facts: [['Machine', '{{e1:kerberos.cname}}'], ['TGT for', '{{e1:kerberos.ticket.sname}}'], ['Ticket etype', '{{e1:kerberos.ticket.enc-part.etype}}']],
        events: [{ color: 'amber', label: 'AS-REQ', lines: ['DC02 signs in', 'as a machine'] }, { color: 'violet', label: 'AS-REP', lines: ['a TGT for dc02$', 'locked with krbtgt'] }] },
      { title: 'Find the replication port', desc: 'DC02 asks DC01\'s endpoint mapper, and is told port {{e1:dcerpc.ept.port}}.',
        detail: 'DRSUAPI does not sit on a fixed port. DC02 connects to the endpoint mapper on TCP 135 and calls {{e0:dcerpc.opnum}}, naming the interface it wants. DC01 replies with the dynamic port the DRSUAPI interface is actually listening on right now: {{e1:dcerpc.ept.port}}. The next connection goes straight there.',
        facts: [['Endpoint mapper', 'TCP 135'], ['Call', '{{e0:dcerpc.opnum}}'], ['Mapped port', '{{e1:dcerpc.ept.port}}']],
        events: [{ color: 'teal', label: 'ept_map', lines: ['where is the', 'DRSUAPI interface?'] }, { color: 'teal', label: 'ept_map resp', lines: ['it is on', 'port {{e1:dcerpc.ept.port}}'] }] },
      { title: 'Bind the interface, sealed', desc: 'DC02 binds {{e0:dcerpc.ctx0.interface}} at auth level {{e0:dcerpc.auth.level}}.',
        detail: 'On that port DC02 binds the DRSUAPI interface and, inside the bind, presents a Kerberos token (auth type {{e0:dcerpc.auth.type}}). It asks for the strongest protection, auth level {{e0:dcerpc.auth.level}}, which encrypts every argument and result rather than only signing it. The first call on the interface is {{e1:dcerpc.opnum}}, which opens a replication session and agrees on capabilities.',
        facts: [['Interface', '{{e0:dcerpc.ctx0.interface}}'], ['Auth type', '{{e0:dcerpc.auth.type}}'], ['Auth level', '{{e0:dcerpc.auth.level}}'], ['First call', '{{e1:dcerpc.opnum}}']],
        events: [{ color: 'amber', label: 'DCERPC Bind', lines: ['bind DRSUAPI', 'seal everything'] }, { color: 'amber', label: 'DsBind', lines: ['open the', 'replication session'] }] },
      { title: 'Pull the changes', desc: 'DC02 calls {{e0:dcerpc.opnum}}; the directory data comes back sealed.',
        detail: 'Moments later, on its own sealed DRSUAPI connection, DC02 calls {{e0:dcerpc.opnum}} with a watermark (an up-to-dateness vector) describing what it already has. DC01 returns everything DC02 is missing — the new user and its attributes. Because that connection also runs with RPC packet privacy, the payload is encrypted on the wire: the response stub is {{e1:dcerpc.stub}} we cannot read, shown as ··. The framing is public; the directory it carries is not. On DC02\'s log (the puller records inbound replication) this is {{event:4932}}.',
        facts: [['Call', '{{e0:dcerpc.opnum}}'], ['Reply payload', '{{e1:dcerpc.stub}}, sealed'], ['DC event', '{{event:4932}}']],
        events: [{ color: 'amber', label: 'DsGetNCChanges', lines: ['give me what', 'I am missing'] }, { color: 'violet', label: 'response (sealed)', lines: ['here are the changes', 'encrypted'] }] },
    ],
    select(ms) {
      const krb2 = (m) => m.kerberos;
      const dc = (m) => m.dcerpc;
      const fromDc02 = (m) => m.src === '192.168.50.11';
      const fromDc01 = (m) => m.src === '192.168.50.10';
      const isDc02 = (m) => krb2(m)?.cname?.toLowerCase().startsWith('dc02');
      // Step 1: DC02's machine sign-in (the AS-REQ that carries a pre-auth timestamp, then its AS-REP).
      const asReq = ms.find((m) => krb2(m)?.msgType === 10 && isDc02(m) && (krb2(m)?.padata ?? []).includes(2));
      const asRep = ms.find((m) => m.frame > (asReq?.frame ?? -1) && krb2(m)?.msgType === 11 && isDc02(m));
      // Step 3: the DRSUAPI bind DC02 opens to DC01, and the DsBind on that same connection.
      const drsBind = ms.find((m) => m.proto === 'DRSUAPI' && dc(m)?.ptype === 11 && fromDc02(m));
      const dsBind = ms.find((m) => m.frame > (drsBind?.frame ?? -1) && dc(m)?.op === 'IDL_DRSBind' && dc(m)?.ptype === 0 && m.conn === drsBind?.conn);
      // Step 2: the endpoint-mapper lookup that returned that interface's port, just before the bind.
      const eptResp = [...ms].reverse().find((m) => m.proto === 'EPM' && fromDc01(m) && dc(m)?.mappedPort && m.frame < (drsBind?.frame ?? Infinity));
      const eptReq = [...ms].reverse().find((m) => m.proto === 'EPM' && fromDc02(m) && dc(m)?.op === 'ept_map' && m.conn === eptResp?.conn && m.frame < (eptResp?.frame ?? Infinity));
      // Step 4: DC02 pulls the naming context; the response stub is sealed.
      const getReq = ms.find((m) => dc(m)?.op === 'IDL_DRSGetNCChanges' && dc(m)?.ptype === 0 && fromDc02(m));
      const getResp = ms.find((m) => m.frame > (getReq?.frame ?? -1) && dc(m)?.ptype === 2 && dc(m)?.sealed && m.conn === getReq?.conn);
      return [[asReq, asRep], [eptReq, eptResp], [drsBind, dsBind], [getReq, getResp]];
    },
    outro: { title: 'DC02 is caught up', desc: 'Authenticate, locate, bind, pull.', text: 'Every DC runs this against its partners on a schedule and whenever it is nudged, so a change made on one DC reaches them all. The protocol is in the open; the directory it carries is sealed with a key that only the two domain controllers share.' },
  },

  {
    id: 'asrep-roast', name: 'AS-REP Roasting', title: 'A ticket you can crack', flavor: 'red-team',
    source: {
      name: 'asrep-roast', pcap: 'ws01.pcapng',
      nodes: [
        { id: 'ws01', kind: 'workstation', label: 'WS01', ip: '192.168.50.50' },
        { id: 'dc01', kind: 'dc', label: 'DC01 (KDC)', ip: '192.168.50.10' },
      ],
      nodeByIp: { '192.168.50.50': 'ws01', '192.168.50.10': 'dc01' },
      osBuild: (m) => `WS01 ${m.ws01}; DC01 ${m.dc01}`,
      sanitised: ["the AS-REP enc-part ciphertext (zeroed, shown as ··): it is the attacker's $krb5asrep$ hash, carried away and cracked offline", 'all other EncryptedData ciphertext and SMB2 signatures (zeroed)'],
    },
    legend: [['red', 'Attacker requests from WS01'], ['violet', 'KDC replies'], ['amber', 'A normal pre-auth challenge']],
    overview: {
      full: 'AS-REP Roasting: abusing Kerberos pre-authentication (RFC 4120 §3.1)',
      description: 'Kerberos normally makes a client prove its password (pre-authentication) before the KDC will answer an AS-REQ. An account flagged "Do not require Kerberos pre-authentication" skips that check, so anyone who knows the account name can ask for its AS-REP and crack the enc-part offline. This target is RC4-enabled, which makes the crack fast.',
      facts: [['Attack', 'AS-REP Roasting (hashcat 18200)'], ['Needs', 'only the account name; no credential'], ['Target', 'accounts with pre-auth disabled'], ['Weakness', 'RC4 (etype 23) key from the password'], ['Port', 'TCP 88 (Kerberos)'], ['DC event', '4768 with pre-auth type 0']],
    },
    steps: [
      { title: 'Pre-auth normally blocks this', desc: 'A normal account must prove its password before the KDC answers.',
        detail: 'When {{e0:kerberos.req-body.cname}} asks for a TGT with no proof, DC01 refuses: {{e1:kerberos.error-code}}. That pre-authentication (an encrypted timestamp only the password holder can make) is exactly what stops anyone from harvesting a crackable reply, unless an account is told not to require it.',
        facts: [['Account', '{{e0:kerberos.req-body.cname}}'], ['KDC says', '{{e1:kerberos.error-code}}'], ['Why', 'pre-auth proves the password up front']],
        events: [{ color: 'amber', label: 'AS-REQ', lines: ['a normal account', 'no proof yet'] }, { color: 'violet', label: 'KRB-ERROR', lines: ['pre-authentication', 'required'] }] },
      { title: 'A target with pre-auth off', desc: 'WS01 asks for a TGT for {{e0:kerberos.req-body.cname}}, and sends no proof at all.',
        detail: 'svc-asrep has "Do not require Kerberos pre-authentication" set, so the attacker needs only the account name. This AS-REQ carries no PA-ENC-TIMESTAMP: it just names {{e0:kerberos.req-body.cname}}, asks for {{e0:kerberos.req-body.sname}}, and offers a single weak cipher, {{e0:kerberos.req-body.etype}}.',
        facts: [['Target', '{{e0:kerberos.req-body.cname}}'], ['Pre-auth', 'none sent'], ['Cipher asked', '{{e0:kerberos.req-body.etype}}']],
        events: [{ color: 'red', label: 'AS-REQ', lines: ['svc-asrep', 'no pre-auth'] }] },
      { title: 'A hash falls out, cracked offline', desc: 'DC01 returns an AS-REP for {{e0:kerberos.cname}}; its enc-part is a crackable hash.',
        detail: "The reply's enc-part is locked with svc-asrep's own key ({{e0:kerberos.enc-part.etype}}), derived straight from its password. That blob is the attacker's hash (hashcat {{crack:format}}). Taken offline, a {{crack:wordlistSize}}-word dictionary recovered the password in {{crack:guesses}} guesses ({{crack:ms}} ms): no further traffic, nothing for the DC to notice. DC01 only logged a normal ticket request, {{event:4768}} (note pre-auth type 0).",
        facts: [['Reply for', '{{e0:kerberos.cname}}'], ['enc-part', "{{e0:kerberos.enc-part.etype}}, locked with svc-asrep's key"], ['Hash', '{{crack:format}}'], ['Offline crack', '{{crack:guesses}}/{{crack:wordlistSize}} guesses, {{crack:ms}} ms'], ['DC01 log', '{{event:4768}}']],
        events: [{ color: 'violet', label: 'AS-REP', lines: ['roastable enc-part', 'cracked offline'] }] },
    ],
    select(ms) {
      const krb = (m) => m.kerberos;
      const normReq = ms.find((m) => krb(m)?.msgType === 10 && !(krb(m)?.padata ?? []).includes(2) && krb(m)?.cname !== 'svc-asrep');
      const err = ms.find((m) => m.frame > (normReq?.frame ?? -1) && krb(m)?.msgType === 30 && krb(m)?.errorCode === 25);
      const roastReq = ms.find((m) => krb(m)?.msgType === 10 && krb(m)?.cname === 'svc-asrep');
      const roastRep = ms.find((m) => krb(m)?.msgType === 11 && krb(m)?.cname === 'svc-asrep');
      return [[normReq, err], [roastReq], [roastRep]];
    },
    outro: { title: 'One flag, one crackable hash', desc: 'No password was ever sent.', text: "AS-REP roasting costs the attacker nothing but a username, and the only trace is a normal-looking 4768. The fixes: don't disable pre-authentication, disable RC4, and give service accounts long random passwords. Next: Kerberoasting, which needs no special flag at all, just a domain account." },
  },

  {
    id: 'kerberoast', name: 'Kerberoasting', title: 'Roasting a service account', flavor: 'red-team',
    source: {
      name: 'kerberoast', pcap: 'ws01.pcapng',
      nodes: [
        { id: 'ws01', kind: 'workstation', label: 'WS01', ip: '192.168.50.50' },
        { id: 'dc01', kind: 'dc', label: 'DC01 (KDC)', ip: '192.168.50.10' },
      ],
      nodeByIp: { '192.168.50.50': 'ws01', '192.168.50.10': 'dc01' },
      osBuild: (m) => `WS01 ${m.ws01}; DC01 ${m.dc01}`,
      sanitised: ["the service ticket enc-part ciphertext (zeroed, shown as ··): it is the attacker's $krb5tgs$ hash, cracked offline", 'all other EncryptedData ciphertext and SMB2 signatures (zeroed)'],
    },
    legend: [['red', 'Attacker requests from WS01'], ['violet', 'KDC replies'], ['amber', 'alice signing in']],
    overview: {
      full: 'Kerberoasting: service tickets as offline hashes (RFC 4120 §3.3)',
      description: "Any domain user can ask the KDC for a ticket to any service account (one with an SPN). The ticket is encrypted with the service account's own key, so the user who requested it can crack that key offline, recovering the service account's password without ever touching the service. RC4-enabled service accounts crack fastest.",
      facts: [['Attack', 'Kerberoasting (hashcat 13100)'], ['Needs', 'any domain logon; no admin'], ['Target', 'accounts with an SPN'], ['Weakness', 'RC4 (etype 23) ticket from the password'], ['Port', 'TCP 88 (Kerberos)'], ['DC event', '4769 for the SPN']],
    },
    steps: [
      { title: 'Any domain user will do', desc: 'alice, an ordinary user with no admin rights, signs in and gets a TGT.',
        detail: 'Kerberoasting needs nothing special: any authenticated domain account can do it. Here the foothold user alice completes a normal AS exchange and holds a TGT for {{e0:kerberos.ticket.sname}}. From there she can ask the KDC for a ticket to any service in the domain.',
        facts: [['Who', '{{e0:kerberos.cname}} (ordinary user)'], ['Holds', '{{e0:kerberos.ticket.sname}}'], ['Rights needed', 'none beyond a domain logon']],
        events: [{ color: 'amber', label: 'AS-REP', lines: ['alice gets', 'a TGT'] }] },
      { title: 'Ask the KDC for the service ticket', desc: 'alice asks for a ticket to {{e0:kerberos.req-body.sname}}.',
        detail: 'She names the target SPN and shows her TGT. The attacker never touches the service itself, so a kerberoast is invisible to the service and the host it runs on: the KDC will hand a ticket to any SPN alice names, whether or not she could ever use it.',
        facts: [['Service asked', '{{e0:kerberos.req-body.sname}}'], ['Shown', "alice's TGT"], ['Service contacted', 'never']],
        events: [{ color: 'red', label: 'TGS-REQ', lines: ['give me a ticket', 'for svc-sql'] }] },
      { title: 'A crackable ticket, cracked offline', desc: 'DC01 returns a ticket for {{e0:kerberos.ticket.sname}}, locked with svc-sql\'s key.',
        detail: "The service ticket's enc-part is encrypted with svc-sql's own key ({{e0:kerberos.ticket.enc-part.etype}}), derived from its password, and alice never needs to open it. That blob is the attacker's hash (hashcat {{crack:format}}). Offline, a {{crack:wordlistSize}}-word dictionary recovered svc-sql's password in {{crack:guesses}} guesses ({{crack:ms}} ms). To the KDC it was just one more service-ticket request, {{event:4769}} (ticket etype 0x17, RC4, the weak type that makes the crack fast).",
        facts: [['Ticket for', '{{e0:kerberos.ticket.sname}}'], ['enc-part', "{{e0:kerberos.ticket.enc-part.etype}}, locked with svc-sql's key"], ['Hash', '{{crack:format}}'], ['Offline crack', '{{crack:guesses}}/{{crack:wordlistSize}} guesses, {{crack:ms}} ms'], ['DC01 log', '{{event:4769}}']],
        events: [{ color: 'violet', label: 'TGS-REP', lines: ['ticket locked with', "svc-sql's key"] }] },
    ],
    select(ms) {
      const krb = (m) => m.kerberos;
      const isSvc = (m) => (krb(m)?.sname ?? '').toLowerCase().includes('svc-sql');
      const asRep = ms.find((m) => krb(m)?.msgType === 11 && krb(m)?.cname === 'alice');
      const tgsReq = ms.find((m) => krb(m)?.msgType === 12 && isSvc(m));
      const tgsRep = ms.find((m) => krb(m)?.msgType === 13 && isSvc(m));
      return [[asRep], [tgsReq], [tgsRep]];
    },
    outro: { title: "The service account's password, offline", desc: 'The attacker never touched the service.', text: 'Kerberoasting turns any domain logon into an offline attack on every service account in the domain. The fixes are the same shape: long random (gMSA) passwords, disable RC4, and alert on one account requesting many SPNs. Both red-team lessons pull the same lever: a password-derived key, encrypted on the wire, crackable at leisure.' },
  },
];
