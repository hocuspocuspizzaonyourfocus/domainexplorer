<script lang="ts">
  import type { Lesson, Packet } from '../schema/lesson';
  import { KEYS, keysIn } from '../lib/keys';

  let { lesson, events, selected, onselect }: {
    lesson: Lesson; events: (Packet & { step: number })[]; selected: number | null; onselect: (i: number) => void;
  } = $props();

  const order = ['ws01', 'dc01', 'fs01'];
  const cols = $derived(order.filter((id) => lesson.nodes.some((n) => n.id === id)));
  const W = 720, top = 50, row = 46;
  const x = (id: string) => 110 + cols.indexOf(id) * ((W - 220) / Math.max(1, cols.length - 1));
  const H = $derived(top + events.length * row + 20);
</script>

<svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Message sequence">
  {#each cols as id}
    {@const n = lesson.nodes.find((m) => m.id === id)}
    <text x={x(id)} y="22" text-anchor="middle" class="head">{n?.label}</text>
    <text x={x(id)} y="38" text-anchor="middle" class="sub mono">{n?.ip}</text>
    <line x1={x(id)} y1={top - 6} x2={x(id)} y2={H - 6} class="life" />
  {/each}
  {#each events as e, i}
    {@const y = top + i * row + 24}
    {@const x1 = x(e.from)}
    {@const x2 = x(e.to)}
    {@const dir = x2 > x1 ? 1 : -1}
    <g class="msg" class:sel={i === selected} onclick={() => onselect(i)} role="button" tabindex="0" onkeydown={(ev) => ev.key === 'Enter' && onselect(i)}>
      <rect x="0" y={y - 26} width={W} height={row} class="hit" />
      <line x1={x1} y1={y} x2={x2 - dir * 8} y2={y} stroke={`var(--c-${e.color})`} stroke-width="2.2" />
      <path d={`M${x2} ${y} l${-dir * 10} -5 v10 z`} fill={`var(--c-${e.color})`} />
      <text x={(x1 + x2) / 2} y={y - 7} text-anchor="middle" class="lbl">{e.label}</text>
      <text x="8" y={y + 4} class="no mono">#{e.source.frame}</text>
      {#each keysIn(e.fields) as k, j}
        <rect x={(x1 + x2) / 2 - 22 + j * 11} y={y + 5} width="9" height="7" rx="1.5" fill={KEYS[k].color} />
      {/each}
    </g>
  {/each}
</svg>

<style>
  svg { width: 100%; display: block; }
  .head { font-weight: 600; font-size: 14px; fill: var(--ink); }
  .sub { font-size: 11px; fill: var(--ink-2); }
  .life { stroke: var(--line); stroke-width: 2; }
  .hit { fill: transparent; }
  .msg { cursor: pointer; }
  .msg:hover .hit { fill: var(--panel-2); }
  .msg.sel .hit { fill: var(--sel); }
  .lbl { font-size: 12px; font-weight: 600; fill: var(--ink); }
  .no { font-size: 11px; fill: var(--ink-2); }
</style>
