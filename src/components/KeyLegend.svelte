<script lang="ts">
  import { KEYS } from '../lib/keys';
  import type { KeyName } from '../schema/lesson';
  import Padlock from './Padlock.svelte';

  let { active }: { active: KeyName[] } = $props();
</script>

<div class="legend" aria-label="Key legend">
  {#each Object.entries(KEYS) as [k, v]}
    <span class="key" class:dim={active.length && !active.includes(k as KeyName)} title={`${v.label}: held by ${v.holder}. ${v.desc}`}>
      <Padlock color={v.color} size={14} /> {v.label}
    </span>
  {/each}
</div>

<style>
  .legend { display: flex; gap: 10px; flex-wrap: wrap; font-size: 12px; }
  .key { display: inline-flex; align-items: center; gap: 4px; transition: opacity .2s; cursor: help; }
  .dim { opacity: .3; }
</style>
