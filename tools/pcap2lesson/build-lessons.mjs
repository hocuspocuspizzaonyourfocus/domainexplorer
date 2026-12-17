// pcap2lesson: captures/<name>/<pcap> -> src/lessons/windows-domain/*.json
//
// Every packet comes from a real frame. Lesson text quotes values as {{eN:path}} (event N of the step,
// field path) or {{event:ID}} (a DC Security-log entry); the build fails if a quoted path is missing, so
// the text cannot drift from the capture. Sanitising: bytes of every opaque field (ciphertext, signatures,
// MICs, sealed RPC stubs) are zeroed and shown as ··.
//
// Each lesson uses one capture. A lesson may declare `source` (capture name, pcap, nodes, nodeByIp);
// lessons that do not default to the sign-in capture (captures/<arg|signin>/ws01.pcapng, the Kerberos lab).
//
//   node tools/pcap2lesson/build-lessons.mjs [defaultCaptureName=signin]
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyze } from './analyze.mjs';
import { LESSONS } from './lessons.config.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const defaultName = process.argv[2] ?? 'signin';

// The lab's three Kerberos machines; lessons without their own `source` capture alice's sign-in on them.
const DEFAULT_SOURCE = {
  name: defaultName, pcap: 'ws01.pcapng',
  nodes: [
    { id: 'ws01', kind: 'workstation', label: 'WS01', ip: '192.168.50.50' },
    { id: 'dc01', kind: 'dc', label: 'DC01 (KDC)', ip: '192.168.50.10' },
    { id: 'fs01', kind: 'member-server', label: 'FS01', ip: '192.168.50.20' },
  ],
  nodeByIp: { '192.168.50.50': 'ws01', '192.168.50.10': 'dc01', '192.168.50.20': 'fs01' },
  osBuild: (m) => `WS01 ${m.ws01}; DC01 ${m.dc01}`,
  sanitised: ['ciphertext of every EncryptedData (zeroed, shown as ··)', 'SMB2 signatures and SPNEGO mechListMIC (zeroed)'],
};

const caches = new Map();
function loadCapture(src) {
  const key = `${src.name}/${src.pcap}`;
  if (caches.has(key)) return caches.get(key);
  const capDir = join(root, 'captures', src.name);
  const pcap = join(capDir, src.pcap);
  if (!existsSync(pcap)) { console.error(`No capture at ${pcap}. Run the matching lab\\Capture-*.ps1 first.`); process.exit(1); }
  const meta = JSON.parse(readFileSync(join(capDir, 'capture.json'), 'utf8').replace(/^﻿/, ''));
  const { messages } = analyze(pcap);
  for (const m of messages.filter((x) => x.error)) console.warn(`warning: ${key} frame ${m.frame}: ${m.error}`);
  const ok = messages.filter((m) => !m.error);

  // Second witness: what a DC's Security log recorded for the same action (the Capture script exports it).
  const evFile = existsSync(join(capDir, 'dc01-events.xml')) ? 'dc01-events.xml' : existsSync(join(capDir, 'dc02-events.xml')) ? 'dc02-events.xml' : null;
  const evXml = evFile ? readFileSync(join(capDir, evFile), 'utf8') : '';
  const dcEvents = [...evXml.matchAll(/<Event [\s\S]*?<\/Event>/g)].map(([e]) => {
    const data = Object.fromEntries([...e.matchAll(/<Data Name='(\w+)'>([^<]*)<\/Data>/g)].map((m) => [m[1], m[2]]));
    return { id: Number(/<EventID>(\d+)</.exec(e)?.[1]), data };
  }).sort((a, b) => a.id - b.id);
  const evText = (id) => {
    const matches = dcEvents.filter((x) => x.id === id);
    if (!matches.length) return `${id} not found in the exported log`;
    if (id === 4932 || id === 4933) {
      // A sync run logs one event per naming context. Prefer the domain partition
      // (DC=...,DC=... but not the DnsZones app partitions), because that is where
      // user accounts live, so the quoted event matches a user-level change rather
      // than a Configuration/Schema/DNS-zone sync. Fall back to the first entry.
      const isDns = (nc) => /^DC=(Domain|Forest)DnsZones\b/i.test(nc);
      const e = matches.find((x) => /^DC=/i.test(x.data.NamingContext ?? '') && !isDns(x.data.NamingContext ?? '')) ?? matches[0];
      return `${id} logged: ${id === 4932 ? 'replication began' : 'replication ended'} for naming context ${e.data.NamingContext ?? '?'}`;
    }
    const d = matches[0].data;
    return `${id} logged: ${d.TargetUserName}, service ${d.ServiceName}, ticket etype ${d.TicketEncryptionType}${d.PreAuthType ? `, pre-auth type ${d.PreAuthType}` : ''}, status ${d.Status}`;
  };
  // Stored on the lesson for the record, in the schema's (optional) shape.
  const storedEvents = dcEvents.map((e) => ({ id: e.id, user: e.data.TargetUserName || undefined, service: e.data.ServiceName || undefined, etype: e.data.TicketEncryptionType || undefined, status: e.data.Status || undefined, preAuthType: e.data.PreAuthType || undefined }));
  // Offline-crack result, if the capture dir has one (written by crack.mjs). Non-secret facts only.
  const crack = existsSync(join(capDir, 'crack.json')) ? JSON.parse(readFileSync(join(capDir, 'crack.json'), 'utf8')) : null;
  const out = { ok, meta, evText, storedEvents, crack };
  caches.set(key, out);
  return out;
}

const outDir = join(root, 'src', 'lessons', 'windows-domain');
mkdirSync(outDir, { recursive: true });
const used = {};

for (const spec of LESSONS) {
  const src = { ...DEFAULT_SOURCE, ...(spec.source ?? {}) };
  const cap = loadCapture(src);
  const nodeName = (ip) => src.nodeByIp[ip] ?? ip;

  const picked = spec.select(cap.ok);           // array of steps, each an array of messages
  const steps = picked.map((msgs, si) => {
    const s = spec.steps[si];
    if (!msgs.length) throw new Error(`${spec.id} step ${si + 1} (${s.title}): no matching message in the capture`);
    const events = msgs.map((m, ei) => toPacket(m, s.events?.[ei] ?? s.events?.at(-1) ?? {}, nodeName, src.pcap));
    const fill = (text) => text.replace(/\{\{event:(\d+)\}\}/g, (_, id) => cap.evText(+id)).replace(/\{\{crack:(\w+)\}\}/g, (_, k) => {
      if (!cap.crack || cap.crack[k] === undefined) throw new Error(`${spec.id} step ${si + 1}: quoted {{crack:${k}}} but captures/${src.name}/crack.json has no "${k}" (run tools/pcap2lesson/crack.mjs)`);
      return String(cap.crack[k]);
    }).replace(/\{\{e(\d+):([^}]+)\}\}/g, (_, n, path) => {
      const f = events[+n]?.fields.find((x) => x.path === path);
      if (!f) throw new Error(`${spec.id} step ${si + 1}: quoted field e${n}:${path} not found`);
      return f.value;
    });
    return { title: s.title, desc: fill(s.desc), detail: fill(s.detail), facts: (s.facts ?? []).map(([k, v]) => [k, fill(v)]), events };
  });

  const lesson = {
    id: spec.id, category: 'windows-domain', ...(spec.flavor ? { flavor: spec.flavor } : {}), name: spec.name, title: spec.title, layer: 7,
    nodes: src.nodes,
    legend: spec.legend, overview: spec.overview, steps, outro: spec.outro,
    osBuild: src.osBuild(cap.meta),
    capture: { pcap: `${src.name}/${src.pcap}`, capturedUtc: cap.meta.capturedUtc, trigger: cap.meta.trigger, dcEvents: cap.storedEvents, sanitised: src.sanitised },
  };
  writeFileSync(join(outDir, `${spec.id}.json`), JSON.stringify(lesson, null, 1) + '\n');
  used[spec.id] = steps.map((s) => ({ step: s.title, frames: s.events.map((e) => e.source.frame) }));
  console.log(`${spec.id}: ${steps.length} steps, ${steps.reduce((n, s) => n + s.events.length, 0)} packets -> ${spec.id}.json`);
}

// The map of frames each step used, for review against Wireshark (plan §6 step 2).
writeFileSync(join(outDir, 'frames.map.txt'), Object.entries(used).map(([id, st]) => `${id}\n${st.map((s) => `  ${s.step}: frames ${s.frames.join(', ')}`).join('\n')}`).join('\n') + '\n');

function toPacket(m, look, nodeName, pcapFile) {
  const bytes = Buffer.from(m.bytes);
  for (const f of m.fields) if (f.opaque) bytes.fill(0, f.offset, f.offset + f.length);
  return {
    from: nodeName(m.src), to: nodeName(m.dst),
    color: look.color ?? 'amber', label: look.label ?? m.info.split(',')[0], lines: look.lines ?? [],
    time: m.time, src: m.src, dst: m.dst, proto: m.proto, info: m.info, len: m.len,
    bytes: bytes.toString('hex'), fields: m.fields, layers: m.layers, transport: m.transport,
    source: { pcap: pcapFile, frame: m.frame, ...(m.reassembledFrom ? { frames: m.reassembledFrom } : {}) },
  };
}
