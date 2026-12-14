// pcap2lesson: captures/<name>/ws01.pcapng -> src/lessons/windows-domain/*.json
//
// Every packet comes from a real frame. Lesson text quotes values as {{eN:path}} (event N of the step,
// field path); the build fails if a quoted path is missing, so the text cannot drift from the capture.
// Sanitising: bytes of every opaque field (ciphertext, signatures, MICs) are zeroed and shown as ··.
//
//   node tools/pcap2lesson/build-lessons.mjs [captureName=signin]
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyze } from './analyze.mjs';
import { LESSONS } from './lessons.config.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const name = process.argv[2] ?? 'signin';
const capDir = join(root, 'captures', name);
const pcap = join(capDir, 'ws01.pcapng');
if (!existsSync(pcap)) { console.error(`No capture at ${pcap}. Run lab\\Capture-Signin.ps1 first.`); process.exit(1); }
const meta = JSON.parse(readFileSync(join(capDir, 'capture.json'), 'utf8').replace(/^﻿/, ''));
const { messages } = analyze(pcap);

// Second witness: what DC01's Security log recorded for the same sign-in (Capture-Signin.ps1 exports it).
const evXml = existsSync(join(capDir, 'dc01-events.xml')) ? readFileSync(join(capDir, 'dc01-events.xml'), 'utf8') : '';
const dcEvents = [...evXml.matchAll(/<Event [\s\S]*?<\/Event>/g)].map(([e]) => {
  const data = Object.fromEntries([...e.matchAll(/<Data Name='(\w+)'>([^<]*)<\/Data>/g)].map((m) => [m[1], m[2]]));
  return { id: Number(/<EventID>(\d+)</.exec(e)?.[1]), user: data.TargetUserName, service: data.ServiceName, etype: data.TicketEncryptionType, status: data.Status, preAuthType: data.PreAuthType };
}).sort((a, b) => a.id - b.id);
const evText = (id) => {
  const e = dcEvents.find((x) => x.id === id);
  return e ? `${id} logged: ${e.user}, service ${e.service}, ticket etype ${e.etype}${e.preAuthType ? `, pre-auth type ${e.preAuthType}` : ''}, status ${e.status}` : `${id} not found in the exported log`;
};
const ok = messages.filter((m) => !m.error);
for (const m of messages.filter((x) => x.error)) console.warn(`warning: frame ${m.frame}: ${m.error}`);

const NODE_BY_IP = { '192.168.50.50': 'ws01', '192.168.50.10': 'dc01', '192.168.50.20': 'fs01' };
const outDir = join(root, 'src', 'lessons', 'windows-domain');
mkdirSync(outDir, { recursive: true });

const used = {};
for (const spec of LESSONS) {
  const picked = spec.select(ok);           // array of steps, each an array of messages
  const steps = picked.map((msgs, si) => {
    const s = spec.steps[si];
    if (!msgs.length) throw new Error(`${spec.id} step ${si + 1} (${s.title}): no matching message in the capture`);
    const events = msgs.map((m, ei) => toPacket(m, s.events?.[ei] ?? s.events?.at(-1) ?? {}));
    const fill = (text) => text.replace(/\{\{event:(\d+)\}\}/g, (_, id) => evText(+id)).replace(/\{\{e(\d+):([^}]+)\}\}/g, (_, n, path) => {
      const f = events[+n]?.fields.find((x) => x.path === path);
      if (!f) throw new Error(`${spec.id} step ${si + 1}: quoted field e${n}:${path} not found`);
      return f.value;
    });
    return { title: s.title, desc: fill(s.desc), detail: fill(s.detail), facts: (s.facts ?? []).map(([k, v]) => [k, fill(v)]), events };
  });
  const lesson = {
    id: spec.id, category: 'windows-domain', name: spec.name, title: spec.title, layer: 7,
    nodes: [
      { id: 'ws01', kind: 'workstation', label: 'WS01', ip: '192.168.50.50' },
      { id: 'dc01', kind: 'dc', label: 'DC01 (KDC)', ip: '192.168.50.10' },
      { id: 'fs01', kind: 'member-server', label: 'FS01', ip: '192.168.50.20' },
    ],
    legend: spec.legend, overview: spec.overview, steps, outro: spec.outro,
    osBuild: `WS01 ${meta.ws01}; DC01 ${meta.dc01}`,
    capture: { pcap: `${name}/ws01.pcapng`, capturedUtc: meta.capturedUtc, trigger: meta.trigger, dcEvents, sanitised:['ciphertext of every EncryptedData (zeroed, shown as ··)', 'SMB2 signatures and SPNEGO mechListMIC (zeroed)'] },
  };
  writeFileSync(join(outDir, `${spec.id}.json`), JSON.stringify(lesson, null, 1) + '\n');
  used[spec.id] = steps.map((s) => ({ step: s.title, frames: s.events.map((e) => e.source.frame) }));
  console.log(`${spec.id}: ${steps.length} steps, ${steps.reduce((n, s) => n + s.events.length, 0)} packets -> ${spec.id}.json`);
}
// The map of frames each step used, for review against Wireshark (plan §6 step 2).
writeFileSync(join(outDir, 'frames.map.txt'), Object.entries(used).map(([id, st]) => `${id}\n${st.map((s) => `  ${s.step}: frames ${s.frames.join(', ')}`).join('\n')}`).join('\n') + '\n');

function toPacket(m, look) {
  const bytes = Buffer.from(m.bytes);
  for (const f of m.fields) if (f.opaque) bytes.fill(0, f.offset, f.offset + f.length);
  return {
    from: NODE_BY_IP[m.src] ?? m.src, to: NODE_BY_IP[m.dst] ?? m.dst,
    color: look.color ?? 'amber', label: look.label ?? m.info.split(',')[0], lines: look.lines ?? [],
    time: m.time, src: m.src, dst: m.dst, proto: m.proto, info: m.info, len: m.len,
    bytes: bytes.toString('hex'), fields: m.fields, layers: m.layers, transport: m.transport,
    source: { pcap: 'ws01.pcapng', frame: m.frame, ...(m.reassembledFrom ? { frames: m.reassembledFrom } : {}) },
  };
}
