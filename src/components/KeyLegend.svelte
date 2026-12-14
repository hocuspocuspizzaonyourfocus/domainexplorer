<script lang="ts">
  import { KEYS } from '../lib/keys';
  import type { KeyName } from '../schema/lesson';
  import Padlock from './Padlock.svelte';

  let { active }: { active: KeyName[] } = $props();
</script>

<div class="legend" aria-label="Key legend">
  <span class="cap">KEYS</span>
  {#each Object.entries(KEYS) as [k, v]}
    <span class="key" class:dim={active.length && !active.includes(k as KeyName)} title={`${v.label}: held by ${v.holder}. ${v.desc}`}>
      <Padlock color={v.color} size={12} /> {v.label}
    </span>
  {/each}
</div>

<style>
  .legend { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; font: 600 10.5px/1 var(--mono); color: var(--ink-2); padding: 5px 8px; background: color-mix(in srgb, var(--panel) 92%, transparent); border: .8px solid var(--line-mid); }
  .cap { font-weight: 800; letter-spacing: .06em; color: var(--ink-head); }
  .key { display: inline-flex; align-items: center; gap: 4px; transition: opacity .2s; cursor: help; }
  .dim { opacity: .3; }
</style>
