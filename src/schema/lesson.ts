import { z } from 'zod';

export const KeyName = z.enum(['user-key', 'krbtgt-key', 'service-key', 'session-key-1', 'session-key-2']);
export type KeyName = z.infer<typeof KeyName>;

export const Field = z.object({
  path: z.string(),          // e.g. "kerberos.ticket.enc-part.etype"
  label: z.string(),
  offset: z.number().int().nonnegative(),
  length: z.number().int().nonnegative(),
  value: z.string(),
  note: z.string(),          // plain-English explanation
  depth: z.number().int().nonnegative(),
  example: z.boolean().optional(),   // E.G. badge: differs in every capture
  opaque: z.boolean().optional(),    // bytes masked, shown as ··
  lockedWith: KeyName.optional(),    // which secret encrypts this field
});
export type Field = z.infer<typeof Field>;

export const Packet = z.object({
  from: z.string(), to: z.string(), color: z.string(), label: z.string(), lines: z.array(z.string()),
  time: z.number(), src: z.string(), dst: z.string(), proto: z.string(), info: z.string(), len: z.number().int(),
  bytes: z.string().regex(/^([0-9a-f]{2})*$/),   // hex, sanitised capture bytes
  fields: z.array(Field),
  layers: z.array(z.object({ name: z.string(), length: z.number().int() })),
  source: z.object({ pcap: z.string(), frame: z.number().int(), frames: z.array(z.number().int()).optional() }),
  transport: z.enum(['UDP', 'TCP']),
});
export type Packet = z.infer<typeof Packet>;

export const NodeKind = z.enum(['client', 'router', 'dns', 'server', 'internet', 'dc', 'member-server', 'workstation', 'service-account', 'krbtgt']);

export const Step = z.object({
  title: z.string(), desc: z.string(), detail: z.string(),
  facts: z.array(z.tuple([z.string(), z.string()])),
  events: z.array(Packet),
});
export type Step = z.infer<typeof Step>;

export const Lesson = z.object({
  id: z.string(),
  category: z.enum(['core', 'application', 'security', 'windows-domain']),
  flavor: z.enum(['red-team']).optional(),   // marks an offensive lesson: red-team theme and badges
  name: z.string(), title: z.string(),
  layer: z.number().int().min(1).max(7),
  nodes: z.array(z.object({ id: z.string(), kind: NodeKind, label: z.string(), ip: z.string().optional() })),
  legend: z.array(z.tuple([z.string(), z.string()])),
  overview: z.object({ full: z.string(), description: z.string(), facts: z.array(z.tuple([z.string(), z.string()])) }),
  steps: z.array(Step).min(1),
  outro: z.object({ title: z.string(), desc: z.string(), text: z.string() }),
  osBuild: z.string().optional(),
  capture: z.object({
    pcap: z.string(), capturedUtc: z.string(), trigger: z.string(), sanitised: z.array(z.string()),
    dcEvents: z.array(z.object({ id: z.number(), user: z.string().optional(), service: z.string().optional(), etype: z.string().optional(), status: z.string().optional(), preAuthType: z.string().optional() })).optional(),
  }).optional(),
});
export type Lesson = z.infer<typeof Lesson>;
