<script lang="ts">
  import type { Packet } from '../schema/lesson';

  let { events, cursor, selected, onselect }: {
    events: (Packet & { step: number })[]; cursor: number; selected: number | null; onselect: (i: number) => void;
  } = $props();
</script>

<div class="wrap">
  <table>
    <thead><tr><th>No.</th><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Info</th><th>Size</th></tr></thead>
    <tbody>
      {#each events as e, i}
        <tr class:sel={i === selected} class:future={i >= cursor} onclick={() => onselect(i)} style={`--c: var(--c-${e.color})`}>
          <td class="mono">{e.source.frame}</td>
          <td class="mono">{e.time.toFixed(3)}</td>
          <td class="mono">{e.src}</td>
          <td class="mono">{e.dst}</td>
          <td><span class="proto">{e.proto}</span> <span class="muted small">{e.transport}</span></td>
          <td>{e.info}</td>
          <td class="mono">{e.len}</td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>

<style>
  .wrap { overflow: auto; max-height: 260px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { text-align: left; font-weight: 600; color: var(--ink-2); border-bottom: 1px solid var(--line); padding: 4px 8px; position: sticky; top: 0; background: var(--panel); }
  td { padding: 4px 8px; border-bottom: 1px solid var(--line); white-space: nowrap; }
  td:nth-child(6) { white-space: normal; }
  tr { cursor: pointer; box-shadow: inset 4px 0 0 var(--c); }
  tr.future { opacity: .35; }
  tr.sel td { background: var(--sel); color: var(--sel-ink); }
  .proto { font-weight: 600; color: var(--c); }
  .small { font-size: 11px; }
</style>
