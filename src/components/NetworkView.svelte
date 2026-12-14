<script lang="ts">
  import type { Lesson, Packet } from '../schema/lesson';
  import { KEYS, keysIn } from '../lib/keys';

  let { lesson, packet, animate }: { lesson: Lesson; packet: (Packet & { step: number }) | null; animate: boolean } = $props();

  const POS: Record<string, [number, number]> = { ws01: [150, 215], dc01: [560, 95], fs01: [560, 330] };
  const pos = (id: string) => POS[id] ?? [350, 215];

  let t = $state(1);
  $effect(() => {
    packet; // restart on every new packet
    if (!animate) { t = 1; return; }
    t = 0;
    const start = performance.now();
    let raf = 0;
    const tick = (now: number) => { t = Math.min(1, (now - start) / 900); if (t < 1) raf = requestAnimationFrame(tick); };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  });

  const dot = $derived.by(() => {
    if (!packet) return null;
    const [x1, y1] = pos(packet.from), [x2, y2] = pos(packet.to);
    const e = t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2;
    return { x: x1 + (x2 - x1) * e, y: y1 + (y2 - y1) * e };
  });
  const keys = $derived(packet ? keysIn(packet.fields) : []);
  const color = (c: string) => `var(--c-${c})`;
</script>

<svg viewBox="0 0 720 420" role="img" aria-label="Lab network: WS01, DC01 and FS01 on the DomainExplorer switch">
  <defs>
    <pattern id="grid" width="24" height="24" patternUnits="userSpaceOnUse"><path d="M24 0H0V24" fill="none" stroke="var(--line)" stroke-width=".5" /></pattern>
  </defs>
  <rect width="720" height="420" fill="url(#grid)" opacity=".6" />
  <text x="14" y="22" class="cap">corp.lab · DomainExplorer switch 192.168.50.0/24</text>

  <!-- links -->
  {#each [['ws01', 'dc01'], ['ws01', 'fs01'], ['fs01', 'dc01']] as [a, b]}
    {@const active = packet && ((packet.from === a && packet.to === b) || (packet.from === b && packet.to === a))}
    <line x1={pos(a)[0]} y1={pos(a)[1]} x2={pos(b)[0]} y2={pos(b)[1]} class="link" class:active />
  {/each}

  <!-- nodes -->
  {#each lesson.nodes as n}
    {@const [x, y] = pos(n.id)}
    <g transform={`translate(${x} ${y})`} class="node" class:hot={packet && (packet.from === n.id || packet.to === n.id)}>
      {#if n.kind === 'workstation'}
        <rect x="-34" y="-30" width="68" height="44" rx="5" class="body" />
        <rect x="-28" y="-24" width="56" height="32" rx="2" class="screen" />
        <path d="M-10 14 L-14 24 H14 L10 14" class="body" />
      {:else}
        <rect x="-26" y="-38" width="52" height="68" rx="5" class="body" />
        {#each [-26, -14, -2] as yy}<rect x="-18" y={yy} width="36" height="7" rx="2" class="slot" />{/each}
        <circle cx="12" cy="18" r="3" class="led" />
      {/if}
      {#if n.kind === 'dc'}
        <!-- krbtgt vault: the key that locks every TGT never leaves DC01 -->
        <g transform="translate(46 -6)">
          <rect x="-16" y="-16" width="32" height="32" rx="4" class="vault" style={`stroke: ${KEYS['krbtgt-key'].color}`} />
          <circle r="8" fill="none" style={`stroke: ${KEYS['krbtgt-key'].color}`} stroke-width="2" />
          <path d="M0 -8V-3M0 3V8M-8 0H-3M3 0H8" style={`stroke: ${KEYS['krbtgt-key'].color}`} stroke-width="2" />
          <text y="30" text-anchor="middle" class="small">krbtgt</text>
        </g>
      {/if}
      <text y={n.kind === 'workstation' ? 44 : 50} text-anchor="middle" class="label">{n.label}</text>
      <text y={n.kind === 'workstation' ? 60 : 66} text-anchor="middle" class="small mono">{n.ip}</text>
    </g>
  {/each}

  <!-- the packet in flight -->
  {#if packet && dot}
    <g transform={`translate(${dot.x} ${dot.y})`}>
      <rect x="-56" y="-15" width="112" height="30" rx="15" fill={color(packet.color)} />
      <text y="5" text-anchor="middle" class="pkt">{packet.label}</text>
      {#each keys as k, i}
        <g transform={`translate(${-6 * keys.length + i * 13 + 4} -27)`}>
          <path d="M-3.5 0V-3a3.5 3.5 0 0 1 7 0V0" fill="none" stroke={KEYS[k].color} stroke-width="1.6" />
          <rect x="-5" y="-0.5" width="10" height="8" rx="1.5" fill={KEYS[k].color} />
        </g>
      {/each}
    </g>
    {#if t >= 1}
      <foreignObject x="200" y="360" width="320" height="56">
        <div class="lines">{#each packet.lines as l}<div>{l}</div>{/each}</div>
      </foreignObject>
    {/if}
  {/if}
</svg>

<style>
  svg { width: 100%; max-height: 430px; display: block; }
  .cap { font-size: 12px; fill: var(--ink-2); }
  .link { stroke: var(--line); stroke-width: 2.5; stroke-dasharray: 6 6; }
  .link.active { stroke: var(--accent); }
  .body { fill: var(--panel-2); stroke: var(--ink-2); stroke-width: 1.5; }
  .screen { fill: var(--panel); stroke: var(--ink-2); stroke-width: 1; }
  .slot { fill: var(--panel); stroke: var(--line); }
  .led { fill: var(--c-green); }
  .vault { fill: var(--panel); stroke-width: 2; }
  .node.hot .body { stroke: var(--accent); stroke-width: 2.5; }
  .label { font-size: 14px; font-weight: 600; fill: var(--ink); }
  .small { font-size: 11px; fill: var(--ink-2); }
  .pkt { font-size: 12px; font-weight: 600; fill: #fff; }
  .lines { font-size: 12px; text-align: center; color: var(--ink-2); }
</style>
