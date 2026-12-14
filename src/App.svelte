<script lang="ts">
  import { lessons, lessonErrors } from './lessons';
  import Drawer from './components/Drawer.svelte';
  import NetworkView from './components/NetworkView.svelte';
  import SequenceView from './components/SequenceView.svelte';
  import PacketTable from './components/PacketTable.svelte';
  import PacketDetail from './components/PacketDetail.svelte';
  import KeyLegend from './components/KeyLegend.svelte';
  import { keysIn } from './lib/keys';

  let lessonId = $state(lessons[0]?.id ?? '');
  let cursor = $state(0);            // events played so far
  let picked = $state<number | null>(null);   // row the user clicked
  let playing = $state(false);
  let speed = $state(1);
  let view = $state<'network' | 'sequence'>('network');
  let theme = $state<'light' | 'dark'>((localStorage.getItem('de-theme') as 'light' | 'dark') ?? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));

  const lesson = $derived(lessons.find((l) => l.id === lessonId));
  const events = $derived(lesson ? lesson.steps.flatMap((s, si) => s.events.map((e) => ({ ...e, step: si }))) : []);
  const selected = $derived(picked ?? (cursor > 0 ? cursor - 1 : null));
  const packet = $derived(selected !== null ? events[selected] : null);
  const stepIndex = $derived(packet ? packet.step : 0);
  const step = $derived(lesson?.steps[stepIndex]);
  const activeKeys = $derived(packet ? keysIn(packet.fields) : []);

  $effect(() => { document.documentElement.dataset.theme = theme; localStorage.setItem('de-theme', theme); });

  $effect(() => {
    if (!playing) return;
    const t = setInterval(() => {
      if (cursor >= events.length) { playing = false; return; }
      picked = null; cursor += 1;
    }, 1400 / speed);
    return () => clearInterval(t);
  });

  function selectLesson(id: string) { lessonId = id; cursor = 0; picked = null; playing = false; }
  function gotoStep(i: number) {
    if (!lesson) return;
    const first = lesson.steps.slice(0, i).reduce((n, s) => n + s.events.length, 0);
    picked = null; playing = false; cursor = first + 1;
  }
  const next = () => { picked = null; cursor = Math.min(events.length, (selected ?? -1) + 2); };
  const back = () => { picked = null; cursor = Math.max(0, (selected ?? 0)); };
  const reset = () => { picked = null; playing = false; cursor = 0; };
  function togglePlay() { if (cursor >= events.length) cursor = 0; picked = null; playing = !playing; }

  function onKey(e: KeyboardEvent) {
    if ((e.target as HTMLElement).closest('input,textarea,select')) return;
    if (e.key === ' ') { e.preventDefault(); togglePlay(); }
    else if (e.key === 'ArrowRight') next();
    else if (e.key === 'ArrowLeft') back();
    else if (e.key === 'r' || e.key === 'R') reset();
  }
</script>

<svelte:window onkeydown={onKey} />

<div class="app">
  <header>
    <div class="brand">
      <svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true"><rect x="3" y="10" width="18" height="11" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><path d="M7 10V7a5 5 0 0 1 10 0v3" fill="none" stroke="currentColor" stroke-width="2"/><circle cx="12" cy="15.5" r="1.8" fill="currentColor"/></svg>
      <h1>Domain Explorer</h1>
      <span class="muted">how a Windows domain sign-in really travels, from lab captures</span>
    </div>
    <button onclick={() => (theme = theme === 'dark' ? 'light' : 'dark')} aria-label="Toggle theme">{theme === 'dark' ? 'Light' : 'Dark'}</button>
  </header>

  <Drawer {lessons} current={lessonId} {stepIndex} onselect={selectLesson} onstep={gotoStep} />

  <main>
    {#if lessonErrors.length}
      <div class="panel error">{#each lessonErrors as e}<div>Lesson failed validation: {e}</div>{/each}</div>
    {/if}
    {#if !lesson}
      <div class="panel empty">No lessons yet. Run <code>npm run lessons</code> after a lab capture.</div>
    {:else}
      <section class="panel overview">
        <div>
          <h2>{lesson.name}: {lesson.title}</h2>
          <p>{lesson.overview.description}</p>
          {#if step}
            <div class="step"><span class="num">Step {stepIndex + 1}</span> <strong>{step.title}</strong> <span class="muted">— {step.desc}</span></div>
            <p class="detail">{step.detail}</p>
          {/if}
        </div>
        <table class="facts">
          <tbody>
            {#each (step?.facts.length ? step.facts : lesson.overview.facts) as [k, v]}<tr><th>{k}</th><td>{v}</td></tr>{/each}
          </tbody>
        </table>
      </section>

      <section class="panel stage">
        <div class="tabs">
          <button class:on={view === 'network'} onclick={() => (view = 'network')}>Network</button>
          <button class:on={view === 'sequence'} onclick={() => (view = 'sequence')}>Sequence</button>
          <span class="spacer"></span>
          <KeyLegend active={activeKeys} />
        </div>
        {#if view === 'network'}
          <NetworkView {lesson} packet={packet} animate={playing || picked === null} />
        {:else}
          <SequenceView {lesson} {events} {selected} onselect={(i) => { picked = i; playing = false; }} />
        {/if}
      </section>

      <section class="panel flow">
        <div class="controls">
          <button onclick={togglePlay}>{playing ? 'Pause' : 'Play'}</button>
          <button onclick={back} disabled={(selected ?? -1) < 0}>Back</button>
          <button onclick={next} disabled={(selected ?? -1) >= events.length - 1}>Step</button>
          <button onclick={reset}>Reset</button>
          <label class="muted">Speed
            <select bind:value={speed}><option value={0.5}>0.5×</option><option value={1}>1×</option><option value={2}>2×</option><option value={4}>4×</option></select>
          </label>
          <span class="muted keys">Space play · ← → step · R reset</span>
        </div>
        <PacketTable {events} {cursor} {selected} onselect={(i) => { picked = i; playing = false; if (i >= cursor) cursor = i + 1; }} />
      </section>

      {#if packet}
        <PacketDetail {packet} />
      {/if}

      <footer class="muted">
        {#if lesson.capture}Captured {lesson.capture.capturedUtc.slice(0, 16).replace('T', ' ')} UTC in the Hyper-V lab ({lesson.osBuild}). Trigger: {lesson.capture.trigger}.{/if}
        Original work, inspired by Protocol Explorer.
      </footer>
    {/if}
  </main>
</div>

<style>
  .app { display: grid; grid-template-columns: 270px 1fr; grid-template-rows: auto 1fr; height: 100vh; }
  header { grid-column: 1 / -1; display: flex; align-items: center; justify-content: space-between; padding: 10px 16px; border-bottom: 1px solid var(--line); background: var(--panel); }
  .brand { display: flex; align-items: center; gap: 10px; }
  .brand h1 { font-size: 18px; }
  main { overflow: auto; padding: 14px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
  .overview { display: grid; grid-template-columns: 1fr 300px; gap: 16px; padding: 14px 16px; }
  .overview p { margin: 6px 0; }
  .step { margin-top: 8px; }
  .num { background: var(--accent); color: #fff; border-radius: 4px; padding: 1px 6px; font-size: 12px; }
  .detail { color: var(--ink-2); }
  .facts { border-collapse: collapse; font-size: 13px; align-self: start; width: 100%; }
  .facts th { text-align: left; color: var(--ink-2); font-weight: 500; padding: 3px 8px 3px 0; white-space: nowrap; vertical-align: top; }
  .facts td { padding: 3px 0; }
  .stage { padding: 10px 12px; }
  .tabs { display: flex; gap: 6px; align-items: center; margin-bottom: 6px; flex-wrap: wrap; }
  .spacer { flex: 1; }
  .flow { padding: 10px 12px; }
  .controls { display: flex; gap: 6px; align-items: center; margin-bottom: 8px; flex-wrap: wrap; }
  .controls select { margin-left: 4px; }
  .keys { margin-left: auto; font-size: 12px; }
  .empty, .error { padding: 20px; }
  .error { border-color: var(--c-red); color: var(--c-red); }
  footer { font-size: 12px; padding: 4px 2px 12px; }
  @media (max-width: 900px) { .app { grid-template-columns: 1fr; } .overview { grid-template-columns: 1fr; } }
</style>
