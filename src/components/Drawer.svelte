<script lang="ts">
  import type { Lesson } from '../schema/lesson';
  import { CATEGORIES } from '../lessons';

  let { lessons, current, stepIndex, onselect, onstep }: {
    lessons: Lesson[]; current: string; stepIndex: number;
    onselect: (id: string) => void; onstep: (i: number) => void;
  } = $props();
</script>

<nav>
  {#each CATEGORIES as cat}
    <div class="cat">{cat.label} <span class="count">{lessons.filter((l) => l.category === cat.id).length}</span></div>
    {#each lessons.filter((l) => l.category === cat.id) as l, n}
      <button class="lesson" class:active={l.id === current} onclick={() => onselect(l.id)}>
        <span class="idx">{n + 2}</span>
        <span><strong>{l.name}</strong><br /><span class="muted">{l.title}</span></span>
      </button>
      {#if l.id === current}
        <ol>
          {#each l.steps as s, i}
            <li><button class="stepbtn" class:active={i === stepIndex} onclick={() => onstep(i)}>{s.title}</button></li>
          {/each}
        </ol>
      {/if}
    {/each}
  {/each}
  <p class="note muted">Lesson numbers follow the plan: 1 is finding a DC, still to come. Every packet here is from a real capture of this lab.</p>
</nav>

<style>
  nav { border-right: 1px solid var(--line); background: var(--panel); overflow: auto; padding: 12px 10px; }
  .cat { font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color: var(--ink-2); margin: 4px 6px 8px; display: flex; justify-content: space-between; }
  .count { background: var(--panel-2); border-radius: 8px; padding: 0 6px; }
  .lesson { display: flex; gap: 10px; width: 100%; text-align: left; border: 1px solid transparent; background: none; padding: 8px; margin-bottom: 2px; }
  .lesson.active { background: var(--panel-2); border-color: var(--line); }
  .idx { width: 22px; height: 22px; border-radius: 50%; background: var(--accent); color: #fff; display: grid; place-items: center; font-size: 12px; flex: none; }
  ol { margin: 2px 0 8px 18px; padding-left: 16px; }
  li { margin: 2px 0; }
  .stepbtn { border: none; background: none; padding: 2px 4px; text-align: left; color: var(--ink-2); }
  .stepbtn.active { color: var(--ink); font-weight: 600; }
  .note { font-size: 12px; margin: 16px 6px; }
</style>
