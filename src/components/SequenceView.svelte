<script lang="ts">
  import type { Lesson, Packet } from '../schema/lesson';
  import { KEYS, keysIn } from '../lib/keys';

  let { lesson, events, selected, onselect }: {
    lesson: Lesson; events: (Packet & { step: number })[]; selected: number | null; onselect: (i: number) => void;
  } = $props();

  const order = ['ws01', 'dc01', 'dc02', 'fs01'];
  const cols = $derived(order.filter((id) => lesson.nodes.some((n) => n.id === id)));
  const W = 900, top = 112, row = 40, gap = 30, left = 230, right = 70, drop = 16;
  const x = (id: string) => left + cols.indexOf(id) * ((W - left - right) / Math.max(1, cols.length - 1));

  // Lay rows out top to bottom, with extra room before each new step for its heading.
  const rows = $derived.by(() => {
    let y = top;
    return events.map((e, i) => {
      const first = i === 0 || events[i - 1].step !== e.step;
      if (first && i > 0) y += gap;
      const r = { e, i, y, first };
      y += row;
      return r;
    });
  });
  const H = $derived((rows.at(-1)?.y ?? top) + row + 24);
</script>

<svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Message sequence" style={`min-height: ${H * 0.62}px`}>
  {#each cols as id}
    {@const n = lesson.nodes.find((m) => m.id === id)}
    <text x={x(id)} y="64" text-anchor="middle" class="head">{n?.label}</text>
    <text x={x(id)} y="80" text-anchor="middle" class="sub">{n?.ip}</text>
    <line x1={x(id)} y1="92" x2={x(id)} y2={H - 8} class="life" />
  {/each}

  {#each rows as { e, i, y, first }}
    {@const x1 = x(e.from)}
    {@const x2 = x(e.to)}
    {@const dir = x2 > x1 ? 1 : -1}
    {@const ang = (Math.atan2(drop, x2 - x1) * 180) / Math.PI}
    {@const flip = dir < 0 ? 180 : 0}
    {#if first}
      <text x="18" y={y - 10} class="steplbl">STEP {e.step + 1} · {lesson.steps[e.step].title.toUpperCase()}</text>
    {/if}
    <g class="msg" class:sel={i === selected} onclick={() => onselect(i)} role="button" tabindex="0" aria-label={`${e.label}, frame ${e.source.frame}`}
      onkeydown={(ev) => ev.key === 'Enter' && onselect(i)} style={`--c: var(--c-${e.color})`}>
      <rect x="10" y={y - 4} width={W - 20} height={row - 4} class="hit" />
      <text x="18" y={y + 12} class="time">{e.time.toFixed(3)}s</text>
      <text x="92" y={y + 12} class="frame">#{e.source.frame}</text>
      <circle cx={x1} cy={y + 4} r="2.6" class="end" />
      <line x1={x1} y1={y + 4} x2={x2 - dir * 7} y2={y + 4 + drop - drop * 7 / Math.abs(x2 - x1)} class="arrow" />
      <path d="M0 0 L-10 -4.5 L-10 4.5 Z" transform={`translate(${x2} ${y + 4 + drop}) rotate(${ang})`} class="head-arr" />
      <g transform={`translate(${(x1 + x2) / 2} ${y + 4 + drop / 2 - 6}) rotate(${ang + flip})`}>
        <text text-anchor="middle" class="lbl">{e.label}</text>
        {#each keysIn(e.fields) as k, j}
          <g transform={`translate(${e.label.length * 3.6 + 10 + j * 12} -8)`}>
            <path d="M-3 0V-2.5a3 3 0 0 1 6 0V0" fill="none" stroke={KEYS[k].color} stroke-width="1.4" />
            <rect x="-4.2" y="-0.5" width="8.4" height="6.6" rx="1.2" fill={KEYS[k].color} />
          </g>
        {/each}
      </g>
    </g>
  {/each}
</svg>

<style>
  svg { width: 100%; display: block; }
  .head { font: 800 13px var(--mono); fill: var(--ink-strong); }
  .sub { font: 600 11px var(--mono); fill: var(--ink-2); }
  .life { stroke: var(--line-mid); stroke-width: 1.2; stroke-dasharray: 4 4; }
  :root[data-theme='dark'] .life { stroke: var(--line); }
  .steplbl { font: 800 10.5px var(--mono); letter-spacing: .06em; fill: var(--ink-muted); }
  .time, .frame { font: 600 10.5px var(--mono); fill: var(--ink-muted); }
  .hit { fill: transparent; }
  .msg { cursor: pointer; }
  .msg:hover .hit { fill: var(--panel-2); }
  .msg.sel .hit { fill: var(--sel); }
  .msg.sel .time, .msg.sel .frame { fill: var(--ink-strong); }
  .arrow { stroke: var(--c); stroke-width: 1.6; }
  .head-arr { fill: var(--c); }
  .end { fill: var(--c); }
  .lbl { font: 800 11px var(--mono); letter-spacing: .04em; fill: var(--c); }
</style>
