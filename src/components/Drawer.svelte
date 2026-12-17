<script lang="ts">
  import type { Lesson } from '../schema/lesson';
  import { CATEGORIES } from '../lessons';

  let { lessons, current, stepIndex, query = '', onselect, onstep }: {
    lessons: Lesson[]; current: string; stepIndex: number; query?: string;
    onselect: (id: string) => void; onstep: (i: number) => void;
  } = $props();

  let filter = $state<string>('all');
  const q = $derived(query.trim().toLowerCase());
  const shown = $derived(lessons.filter((l) =>
    (filter === 'all' || l.category === filter) &&
    (!q || `${l.name} ${l.title} ${l.overview.full}`.toLowerCase().includes(q))));
  const count = (cat: string) => lessons.filter((l) => l.category === cat).length;
  // Plan numbering: lesson 1 (finding a DC) is still to come, so Kerberos AS is 2.
  const planNo = (l: Lesson) => lessons.indexOf(l) + 2;
</script>

<nav class="panel" aria-label="Lessons">
  <div class="head">
    <h2 class="panel-title">DOMAIN PROTOCOLS</h2>
    <div class="filters" role="tablist" aria-label="Filter lessons">
      <button role="tab" aria-selected={filter === 'all'} class:on={filter === 'all'} onclick={() => (filter = 'all')}>ALL <span class="n">{lessons.length}</span></button>
      {#each CATEGORIES as cat}
        <button role="tab" aria-selected={filter === cat.id} class:on={filter === cat.id} onclick={() => (filter = cat.id)}>{cat.short} <span class="n">{count(cat.id)}</span></button>
      {/each}
    </div>
  </div>

  <div class="list">
    {#each shown as l (l.id)}
      {@const on = l.id === current}
      <button class="lesson" class:on class:rt={l.flavor === 'red-team'} onclick={() => onselect(l.id)} aria-expanded={on}>
        <span class="radio" class:on></span>
        <span class="txt">
          <span class="nm">{l.name}{#if l.flavor === 'red-team'}<span class="rt-badge" title="Offensive / red-team lesson">RED TEAM</span>{/if}</span>
          <span class="sub">{l.title}</span>
        </span>
        <span class="no">L{planNo(l)}</span>
        <svg class="chev" class:open={on} viewBox="0 0 8 12" width="7" height="11" aria-hidden="true"><path d="M1 1l5 5-5 5" fill="none" stroke="currentColor" stroke-width="1.6" /></svg>
      </button>
      {#if on}
        <ol class="steps">
          {#each l.steps as s, i}
            <li>
              <button class="step" class:on={i === stepIndex} class:done={i < stepIndex} onclick={() => onstep(i)}>
                <span class="sn">{i + 1}</span>
                <span class="txt">
                  <span class="st">{s.title.toUpperCase()}</span>
                  <span class="sd">{s.desc}</span>
                </span>
              </button>
            </li>
          {/each}
        </ol>
      {/if}
    {:else}
      <p class="empty">No protocol matches “{query}”.</p>
    {/each}

    <p class="note">Every packet here comes from a real capture in the corp.lab Hyper-V lab. Lesson 1 (finding a DC) is still to come. Original work, inspired by Protocol Explorer.</p>
  </div>
</nav>

<style>
  nav { grid-area: side; display: flex; flex-direction: column; overflow: hidden; }
  .head { padding: 12px 12px 10px; border-bottom: .8px solid var(--line-mid); }
  .filters { display: flex; gap: 4px; margin-top: 10px; flex-wrap: wrap; }
  .filters button { height: 22px; padding: 0 6px; font-size: 10px; letter-spacing: .03em; color: var(--ink-2); }
  .filters button.on { background: var(--panel); color: var(--ink-strong); border-color: var(--line); }
  .n { display: inline-grid; place-items: center; min-width: 18px; height: 14px; padding: 0 3px; font-size: 9px; background: var(--panel-3); color: var(--ink-2); border-radius: 2px; }
  .filters button.on .n { background: var(--ink-strong); color: #fff; }
  :root[data-theme='dark'] .filters button.on .n { background: var(--accent); }

  .list { overflow: auto; flex: 1; padding: 6px; }
  .lesson {
    display: flex; align-items: center; gap: 10px; width: 100%; height: auto; padding: 7px 8px; margin: 0 0 2px;
    text-align: left; border: .8px solid transparent; border-bottom-color: var(--line-soft); background: none; letter-spacing: 0;
  }
  .lesson:hover { background: var(--panel-2); border-color: transparent; border-bottom-color: var(--line-soft); }
  .lesson.on { background: var(--hot); border-color: var(--hot-line); }
  .radio { width: 11px; height: 11px; border-radius: 50%; border: 1.4px solid var(--ink-muted); flex: none; }
  .radio.on { border-color: var(--hot-line); box-shadow: inset 0 0 0 2px var(--panel), inset 0 0 0 6px var(--hot-line); }
  .txt { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
  .nm { font: 800 12.5px/1.2 var(--mono); color: var(--ink-strong); letter-spacing: .02em; }
  .sub { font: 500 10.5px/1.3 var(--mono); color: var(--ink-2); }
  .no { font: 700 9.5px/1 var(--mono); color: var(--ink-muted); }
  .nm { display: inline-flex; align-items: center; }
  .rt-badge { margin-left: 7px; padding: 0 4px; font: 800 8px/13px var(--mono); letter-spacing: .09em; color: #fff; background: var(--c-red); border-radius: 2px; }
  .lesson.rt { border-left: 2px solid var(--c-red); }
  .chev { color: var(--ink-strong); flex: none; transition: transform .2s var(--ease-out); }
  .chev.open { transform: rotate(90deg); color: var(--hot-line); }

  .steps { list-style: none; margin: 2px 0 8px; padding: 0 0 0 14px; position: relative; }
  .steps::before { content: ''; position: absolute; left: 22px; top: 12px; bottom: 12px; border-left: .8px dashed var(--line-mid); }
  .step { display: flex; align-items: flex-start; gap: 10px; width: 100%; height: auto; padding: 5px 6px; border: 0; background: none; text-align: left; letter-spacing: 0; }
  .step:hover { background: var(--panel-2); }
  .sn { position: relative; display: grid; place-items: center; width: 18px; height: 18px; border-radius: 50%; flex: none; font: 800 10px/1 var(--mono); background: var(--accent-soft); color: var(--ink-2); }
  .step.done .sn { background: var(--line-mid); color: var(--ink-strong); }
  .step.on .sn { background: var(--ink-strong); color: #fff; }
  :root[data-theme='dark'] .step.on .sn { background: var(--accent); }
  .st { font: 800 10.5px/1.3 var(--mono); letter-spacing: .03em; color: var(--ink-2); }
  .step.on .st { color: var(--ink-strong); }
  .sd { font: 500 10.5px/1.35 var(--mono); color: var(--ink-muted); }
  .step.on .sd { color: var(--ink-2); }
  .empty { padding: 14px 8px; color: var(--ink-2); }
  .note { margin: 14px 8px 6px; font-size: 10.5px; line-height: 1.6; color: var(--ink-muted); }
</style>
