// Golden tests (plan §6): lessons must match the bytes they claim to show, and the capture they came from.
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { Lesson, type Packet } from '../../src/schema/lesson';
import { decodeKerberos } from '../../tools/pcap2lesson/kerberos.mjs';
import { decodeSmb2 } from '../../tools/pcap2lesson/smb2.mjs';
import { decodeDcerpc } from '../../tools/pcap2lesson/dcerpc.mjs';
import { analyze } from '../../tools/pcap2lesson/analyze.mjs';

const dir = join(__dirname, '..', '..', 'src', 'lessons', 'windows-domain');
const files = readdirSync(dir).filter((f) => f.endsWith('.json'));
const lessons = files.map((f) => Lesson.parse(JSON.parse(readFileSync(join(dir, f), 'utf8'))));
const packets = lessons.flatMap((l) => l.steps.flatMap((s) => s.events.map((p) => ({ lesson: l.id, p }))));

const appOffset = (p: Packet) => p.layers.slice(0, -1).reduce((n, l) => n + l.length, 0);
const bytesOf = (p: Packet) => Buffer.from(p.bytes, 'hex');

describe('lesson files', () => {
  it('include the AS, TGS, AP, replication and red-team lessons', () => {
    expect(lessons.map((l) => l.id).sort()).toEqual(['asrep-roast', 'dc-replication', 'kerb-ap-smb', 'kerb-as', 'kerb-tgs', 'kerberoast']);
  });
  it('every packet names its source frame', () => {
    for (const { p } of packets) expect(p.source.frame).toBeGreaterThan(0);
  });
  it('packets appear in capture order within each lesson', () => {
    for (const l of lessons) {
      const frames = l.steps.flatMap((s) => s.events.map((e) => e.source.frame));
      expect(frames).toEqual([...frames].sort((a, b) => a - b));
    }
  });
});

describe.each(packets.map(({ lesson, p }) => [`${lesson} frame ${p.source.frame} ${p.info}`, p] as const))('%s', (_, p) => {
  const buf = bytesOf(p);
  it('length and layers add up to the bytes', () => {
    expect(buf.length).toBe(p.len);
    expect(p.layers.reduce((n, l) => n + l.length, 0)).toBe(buf.length);
  });
  it('every field lies inside the packet', () => {
    for (const f of p.fields) expect(f.offset + f.length, f.path).toBeLessThanOrEqual(buf.length);
  });
  it('opaque bytes are masked (sanitised)', () => {
    for (const f of p.fields.filter((x) => x.opaque)) expect(buf.subarray(f.offset, f.offset + f.length).every((b) => b === 0), f.path).toBe(true);
  });
  it('every field re-decodes to the same value from these bytes', () => {
    const off = appOffset(p);
    const app = buf.subarray(off);
    // Kerberos over TCP: the message starts after the 4-byte record mark, and decodeKerberos measures from there.
    const mark = p.proto === 'KRB5' && p.transport === 'TCP' ? 4 : 0;
    // DCERPC-based protocols carry the bound interface in the connection, not the PDU; the proto records it.
    const rpc = p.proto === 'EPM' || p.proto === 'DRSUAPI' || p.proto === 'DCERPC';
    const hint = p.proto === 'EPM' ? 'ept' : p.proto === 'DRSUAPI' ? 'drs' : undefined;
    const again = p.proto === 'KRB5' ? decodeKerberos(app, mark).fields : rpc ? decodeDcerpc(app, hint).fields : decodeSmb2(app).fields;
    const base = off + (p.proto === 'KRB5' ? mark : 0);
    const want = p.fields.filter((f) => f.offset >= off + mark && !f.path.startsWith('kerberos.record-mark'));
    const got = new Map<string, { value: string; offset: number }>(again.map((f: { path: string; value: string; offset: number }) => [`${f.path}@${f.offset + base}`, f]));
    for (const f of want) {
      const g = got.get(`${f.path}@${f.offset}`);
      expect(g, `${f.path} at ${f.offset}`).toBeDefined();
      if (!f.opaque) expect(g!.value, f.path).toBe(f.value);
    }
  });
});

// Each lesson is checked against its own capture (captures/ is gitignored, so a lesson is skipped when its
// capture is absent). A lesson names its capture in capture.pcap, e.g. "signin/ws01.pcapng".
describe('against the raw captures', () => {
  for (const l of lessons) {
    const rel = l.capture?.pcap;
    const cp = rel ? join(__dirname, '..', '..', 'captures', rel) : '';
    it.skipIf(!cp || !existsSync(cp))(`${l.id}: every packet equals its capture message, except masked bytes`, () => {
      const { messages } = analyze(cp);
      for (const s of l.steps) for (const p of s.events) {
        const m = messages.find((x: { frame: number; info: string }) => x.frame === p.source.frame && x.info === p.info);
        expect(m, `frame ${p.source.frame}`).toBeDefined();
        const raw: Buffer = m.bytes, lesson = bytesOf(p);
        expect(lesson.length).toBe(raw.length);
        const masked = new Set<number>();
        for (const f of p.fields.filter((x) => x.opaque)) for (let i = f.offset; i < f.offset + f.length; i++) masked.add(i);
        const diff = [...lesson.keys()].filter((i) => !masked.has(i) && lesson[i] !== raw[i]);
        expect(diff, `frame ${p.source.frame} differs outside masked ranges`).toEqual([]);
      }
    });
  }
  const asPcap = join(__dirname, '..', '..', 'captures', 'signin', 'ws01.pcapng');
  it.skipIf(!existsSync(asPcap))('the AS exchange in the lesson is the order seen on the wire', () => {
    const as = lessons.find((l) => l.id === 'kerb-as')!;
    expect(as.steps.map((s) => s.events[0].info.split(',')[0])).toEqual(['AS-REQ', 'KRB-ERROR KDC_ERR_PREAUTH_REQUIRED', 'AS-REQ', 'AS-REP']);
  });
});
