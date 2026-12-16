<script lang="ts">
  import type { Lesson, Packet } from '../schema/lesson';
  import { KEYS, keysIn } from '../lib/keys';
  import Device from './Device.svelte';

  let { lesson, packet, animate }: { lesson: Lesson; packet: (Packet & { step: number }) | null; animate: boolean } = $props();

  const W = 900, H = 560, SCALE = 1.6;
  // Screen positions (ground centre of each device) and where its label sits.
  const LAYOUT: Record<string, { at: [number, number]; label: [number, number]; anchor: 'start' | 'end' | 'middle'; port: [number, number] }> = {
    ws01: { at: [200, 400], label: [95, 470], anchor: 'start', port: [0, -30] },
    dc01: { at: [610, 215], label: [545, 92], anchor: 'end', port: [0, -24] },
    dc02: { at: [240, 215], label: [150, 92], anchor: 'start', port: [0, -24] },
    fs01: { at: [755, 410], label: [815, 470], anchor: 'start', port: [0, -24] },
    sw: { at: [450, 330], label: [450, 395], anchor: 'middle', port: [0, -10] },
  };
  const at = (id: string) => LAYOUT[id]?.at ?? [W / 2, H / 2];
  const port = (id: string): [number, number] => { const l = LAYOUT[id]; return l ? [l.at[0] + l.port[0], l.at[1] + l.port[1]] : [W / 2, H / 2]; };

  const hosts = $derived(lesson.nodes.filter((n) => LAYOUT[n.id]));

  // Every frame crosses the DomainExplorer switch: from -> switch -> to.
  let t = $state(1);
  $effect(() => {
    packet; // restart on every new packet
    if (!animate) { t = 1; return; }
    t = 0;
    const start = performance.now();
    let raf = 0;
    const tick = (now: number) => { t = Math.min(1, (now - start) / 1100); if (t < 1) raf = requestAnimationFrame(tick); };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  });

  const dot = $derived.by(() => {
    if (!packet) return null;
    const a = port(packet.from), m = port('sw'), b = port(packet.to);
    const e = t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2;
    const l1 = Math.hypot(m[0] - a[0], m[1] - a[1]), l2 = Math.hypot(b[0] - m[0], b[1] - m[1]);
    const d = e * (l1 + l2);
    if (d <= l1) { const k = d / l1; return { x: a[0] + (m[0] - a[0]) * k, y: a[1] + (m[1] - a[1]) * k }; }
    const k = (d - l1) / l2; return { x: m[0] + (b[0] - m[0]) * k, y: m[1] + (b[1] - m[1]) * k };
  });
  const keys = $derived(packet ? keysIn(packet.fields) : []);
  const onPath = (id: string) => !!packet && (packet.from === id || packet.to === id);
  const chipW = $derived(packet ? Math.max(70, packet.label.length * 7.4 + 22) : 0);

  // Isometric lattice for the backdrop.
  const lattice = (() => {
    const out: string[] = [], step = 34, k = Math.tan(Math.PI / 6);
    for (let c = -H; c < W + H; c += step) {
      out.push(`M${c} 0 L${c + H / k} ${H}`);
      out.push(`M${c} 0 L${c - H / k} ${H}`);
    }
    return out.join(' ');
  })();
</script>

<svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="xMidYMid meet" role="img" aria-label="Lab network: WS01, DC01 and FS01 on the DomainExplorer switch">
  <defs>
    <radialGradient id="fade" cx="50%" cy="50%" r="65%">
      <stop offset="55%" stop-color="var(--panel)" stop-opacity="0" />
      <stop offset="100%" stop-color="var(--panel)" stop-opacity="1" />
    </radialGradient>
    <marker id="arr" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0.5 7 4 0 7.5" fill="none" stroke="var(--line)" stroke-width="1.2" />
    </marker>
    <marker id="arr-on" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0.5 7 4 0 7.5" fill="none" stroke="var(--accent)" stroke-width="1.4" />
    </marker>
  </defs>

  <path d={lattice} class="lattice" />
  <rect width={W} height={H} fill="url(#fade)" />

  <text x={W - 18} y="30" text-anchor="end" class="zone">CORP.LAB · 192.168.50.0/24</text>

  <!-- cabling: each host to the switch, two dashed lanes (one each way) -->
  {#each hosts as n}
    {@const a = port(n.id)}
    {@const b = port('sw')}
    {@const len = Math.hypot(b[0] - a[0], b[1] - a[1])}
    {@const nx = -(b[1] - a[1]) / len * 4}
    {@const ny = (b[0] - a[0]) / len * 4}
    {@const sh = 58 / len}
    {@const on = onPath(n.id)}
    {#each [1, -1] as s}
      <line class="lane" class:on
        x1={a[0] + (b[0] - a[0]) * sh + nx * s} y1={a[1] + (b[1] - a[1]) * sh + ny * s}
        x2={b[0] - (b[0] - a[0]) * sh + nx * s} y2={b[1] - (b[1] - a[1]) * sh + ny * s}
        marker-end={s === 1 ? `url(#${on ? 'arr-on' : 'arr'})` : undefined}
        marker-start={s === -1 ? `url(#${on ? 'arr-on' : 'arr'})` : undefined} />
    {/each}
  {/each}

  <!-- switch -->
  <g transform={`translate(${at('sw')[0]} ${at('sw')[1]})`}><g transform={`scale(${SCALE})`}><Device kind="switch" hot={!!packet} /></g></g>
  <text x={LAYOUT.sw.label[0]} y={LAYOUT.sw.label[1]} text-anchor="middle" class="name">Switch</text>
  <text x={LAYOUT.sw.label[0]} y={LAYOUT.sw.label[1] + 15} text-anchor="middle" class="ip">DomainExplorer</text>

  <!-- hosts -->
  {#each hosts as n}
    {@const L = LAYOUT[n.id]}
    <g transform={`translate(${L.at[0]} ${L.at[1]})`}><g transform={`scale(${SCALE})`}><Device kind={n.kind} hot={onPath(n.id)} vaultColor={KEYS['krbtgt-key'].color} /></g></g>
    <text x={L.label[0]} y={L.label[1]} text-anchor={L.anchor} class="name">{n.label}</text>
    <text x={L.label[0]} y={L.label[1] + 15} text-anchor={L.anchor} class="ip">{n.ip}</text>
    {#if n.kind === 'dc'}
      <text x={L.label[0]} y={L.label[1] + 30} text-anchor={L.anchor} class="tag" style={`fill: ${KEYS['krbtgt-key'].color}`}>KDC · krbtgt vault</text>
    {/if}
  {/each}

  <!-- the packet in flight -->
  {#if packet && dot}
    <g transform={`translate(${dot.x} ${dot.y - 30})`} class="pkt" style={`--c: var(--c-${packet.color})`}>
      <line x1="0" y1="14" x2="0" y2="28" class="stem" />
      <rect x={-chipW / 2} y="-13" width={chipW} height="26" rx="2" class="chip" />
      <text y="4.5" text-anchor="middle" class="chip-t">{packet.label}</text>
      {#each keys as k, i}
        <g transform={`translate(${-7 * keys.length + i * 14 + 7} -22)`}>
          <path d="M-3.5 0V-3a3.5 3.5 0 0 1 7 0V0" fill="none" stroke={KEYS[k].color} stroke-width="1.6" />
          <rect x="-5" y="-0.5" width="10" height="8" rx="1.5" fill={KEYS[k].color} />
        </g>
      {/each}
    </g>
  {/if}
</svg>

{#if packet && t >= 1}
  <div class="callout" style={`--c: var(--c-${packet.color})`}>
    <div class="ch"><span class="dot"></span>{packet.label}<span class="route">{packet.src} → {packet.dst}</span></div>
    {#each packet.lines as l}<div class="cl">{l}</div>{/each}
  </div>
{/if}

<style>
  svg { width: 100%; height: 100%; display: block; }
  .lattice { stroke: var(--grid); stroke-width: 1; fill: none; }
  .zone { font: 800 10.5px var(--mono); letter-spacing: .08em; fill: var(--ink-muted); }
  .lane { stroke: var(--line-mid); stroke-width: 1.3; stroke-dasharray: 5 5; }
  :root[data-theme='dark'] .lane { stroke: var(--line); }
  .lane.on { stroke: var(--accent); stroke-width: 1.6; animation: flow .6s linear infinite; }
  @keyframes flow { to { stroke-dashoffset: -10; } }
  .name { font: 800 13px var(--mono); fill: var(--ink-strong); letter-spacing: .02em; }
  .ip { font: 600 11px var(--mono); fill: var(--ink-2); }
  .tag { font: 700 10px var(--mono); letter-spacing: .03em; }
  .chip { fill: var(--c); }
  .chip-t { font: 800 11.5px var(--mono); fill: #fff; letter-spacing: .03em; }
  .stem { stroke: var(--c); stroke-width: 1.4; stroke-dasharray: 2 2; }
  .callout {
    position: absolute; bottom: 44px; left: 50%; transform: translateX(-50%); z-index: 2; max-width: 40%; min-width: 260px;
    background: var(--panel); border: .8px solid var(--line-mid); border-top: 3px solid var(--c); padding: 7px 12px 8px;
    font: 500 11.5px/1.5 var(--mono); color: var(--ink-2); animation: pop .25s var(--ease-out);
  }
  .ch { display: flex; align-items: center; gap: 7px; font-weight: 800; color: var(--ink-strong); margin-bottom: 2px; flex-wrap: wrap; }
  .ch .dot { width: 8px; height: 8px; }
  .route { font-weight: 600; color: var(--ink-muted); font-size: 10.5px; }
  @keyframes pop { from { opacity: 0; transform: translate(-50%, 4px); } }
</style>
