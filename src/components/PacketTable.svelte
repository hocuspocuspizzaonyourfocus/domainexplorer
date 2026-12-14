<script lang="ts">
  import type { Packet } from '../schema/lesson';

  let { events, cursor, selected, onselect }: {
    events: (Packet & { step: number })[]; cursor: number; selected: number | null; onselect: (i: number) => void;
  } = $props();

  let wrap: HTMLDivElement | undefined = $state();
  // Keep the newest played row in view while playing.
  $effect(() => {
    const i = selected;
    if (i === null || !wrap) return;
    wrap.querySelector<HTMLElement>(`tr[data-i="${i}"]`)?.scrollIntoView({ block: 'nearest' });
  });
</script>

<div class="wrap" bind:this={wrap}>
  <table>
    <thead><tr><th>NO.</th><th>TIME</th><th>SOURCE</th><th>DESTINATION</th><th>PROTOCOL</th><th>INFO</th><th class="r">SIZE</th><th class="r">FRAME</th></tr></thead>
    <tbody>
      {#each events as e, i}
        <tr data-i={i} class:sel={i === selected} class:future={i >= cursor} onclick={() => onselect(i)} style={`--c: var(--c-${e.color})`}
          tabindex="0" onkeydown={(ev) => ev.key === 'Enter' && onselect(i)}>
          <td><span class="num">{i + 1}</span></td>
          <td>{e.time.toFixed(3)}s</td>
          <td>{e.src}</td>
          <td>{e.dst}</td>
          <td>{e.proto} <span class="tr">{e.transport}</span></td>
          <td class="info">{e.info}</td>
          <td class="r">{e.len} B</td>
          <td class="r fr">#{e.source.frame}</td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>

<style>
  .wrap { overflow: auto; flex: 1; min-height: 0; }
  table { width: 100%; border-collapse: collapse; font: 600 11px/1.2 var(--mono); }
  th { text-align: left; font: 800 11px/1 var(--mono); letter-spacing: .04em; color: var(--ink-head); padding: 7px 8px 7px 10px; position: sticky; top: 0; background: var(--panel); box-shadow: inset 0 -1px 0 var(--line-soft); z-index: 1; }
  td { padding: 4px 8px 4px 10px; white-space: nowrap; color: var(--ink); }
  .info { white-space: normal; min-width: 240px; }
  .r { text-align: right; }
  tr { cursor: pointer; transition: opacity .3s, background .15s; }
  tbody tr:hover td { background: var(--panel-2); }
  tr.future { opacity: .32; }
  tr.sel td { background: var(--sel); color: var(--sel-ink); }
  tr.sel td:first-child { box-shadow: inset 3px 0 0 var(--c); }
  .tr { color: var(--ink-muted); font-weight: 500; font-size: 10px; }
  .fr { color: var(--ink-muted); }
</style>
