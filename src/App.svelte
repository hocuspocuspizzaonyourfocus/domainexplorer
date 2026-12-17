<script lang="ts">
  import { lessons, lessonErrors } from './lessons';
  import Drawer from './components/Drawer.svelte';
  import NetworkView from './components/NetworkView.svelte';
  import SequenceView from './components/SequenceView.svelte';
  import PacketTable from './components/PacketTable.svelte';
  import PacketDetail from './components/PacketDetail.svelte';
  import KeyLegend from './components/KeyLegend.svelte';
  import BrandMark from './components/BrandMark.svelte';
  import { keysIn } from './lib/keys';
  import { FLIGHT_MS, DWELL_MS } from './lib/timing';

  const LAYERS = ['Physical', 'Data Link', 'Network', 'Transport', 'Session', 'Presentation', 'Application'];
  const SPEEDS = [0.5, 1, 2, 4];

  let lessonId = $state(lessons[0]?.id ?? '');
  let cursor = $state(0);            // events played so far
  let picked = $state<number | null>(null);   // row the user clicked
  let detailOpen = $state(false);
  let playing = $state(false);
  let speed = $state(1);
  let view = $state<'network' | 'sequence'>('network');
  let query = $state('');
  let showKeys = $state(false);
  let searchEl: HTMLInputElement | undefined = $state();
  let theme = $state<'light' | 'dark'>((localStorage.getItem('de-theme') as 'light' | 'dark') ?? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));

  const lesson = $derived(lessons.find((l) => l.id === lessonId));
  const events = $derived(lesson ? lesson.steps.flatMap((s, si) => s.events.map((e) => ({ ...e, step: si }))) : []);
  const selected = $derived(picked ?? (cursor > 0 ? cursor - 1 : null));
  const packet = $derived(selected !== null ? events[selected] : null);
  const stepIndex = $derived(packet ? packet.step : 0);
  const step = $derived(lesson?.steps[stepIndex]);
  const activeKeys = $derived(packet ? keysIn(packet.fields) : []);
  const layer = $derived(lesson?.layer ?? 7);

  $effect(() => { document.documentElement.dataset.theme = theme; localStorage.setItem('de-theme', theme); });

  $effect(() => {
    if (!playing) return;
    const t = setInterval(() => {
      if (cursor >= events.length) { playing = false; return; }
      picked = null; cursor += 1;
    }, (FLIGHT_MS + DWELL_MS) / speed); // the flight finishes, then the callout stays up for DWELL_MS
    return () => clearInterval(t);
  });

  function selectLesson(id: string) { lessonId = id; cursor = 0; picked = null; playing = false; detailOpen = false; }
  function gotoStep(i: number) {
    if (!lesson) return;
    const first = lesson.steps.slice(0, i).reduce((n, s) => n + s.events.length, 0);
    picked = null; playing = false; cursor = first + 1;
  }
  function pick(i: number) { picked = i; playing = false; if (i >= cursor) cursor = i + 1; detailOpen = true; }
  const next = () => { picked = null; cursor = Math.min(events.length, (selected ?? -1) + 2); };
  const back = () => { picked = null; cursor = Math.max(0, (selected ?? 0)); };
  const reset = () => { picked = null; playing = false; cursor = 0; detailOpen = false; };
  function togglePlay() { if (cursor >= events.length) cursor = 0; picked = null; detailOpen = false; playing = !playing; }
  const cycleSpeed = () => { speed = SPEEDS[(SPEEDS.indexOf(speed) + 1) % SPEEDS.length]; };

  function onKey(e: KeyboardEvent) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); searchEl?.focus(); return; }
    if ((e.target as HTMLElement).closest('input,textarea,select')) { if (e.key === 'Escape') (e.target as HTMLElement).blur(); return; }
    if (e.key === ' ') { e.preventDefault(); togglePlay(); }
    else if (e.key === 'ArrowRight') next();
    else if (e.key === 'ArrowLeft') back();
    else if (e.key === 's' || e.key === 'S') next();
    else if (e.key === 'r' || e.key === 'R') reset();
    else if (e.key === 'Escape') { detailOpen = false; showKeys = false; }
    else if (e.key === '?') showKeys = !showKeys;
  }
</script>

<svelte:window onkeydown={onKey} />

<div class="app">
  <header>
    <div class="brand">
      <BrandMark />
      <div>
        <h1>DOMAIN <em>EXPLORER</em></h1>
        <div class="tag">LEARN HOW A WINDOWS DOMAIN SIGNS YOU IN</div>
      </div>
    </div>

    <div class="osi" aria-label={`OSI layer ${layer}: ${LAYERS[layer - 1]}`}>
      <div class="osi-head"><span>OSI LAYER</span><span>{LAYERS[layer - 1].toUpperCase()}</span></div>
      <div class="osi-boxes">
        {#each LAYERS as name, i}<span class="osi-box" class:on={i + 1 === layer} title={`Layer ${i + 1}: ${name}`}>{i + 1}</span>{/each}
      </div>
    </div>

    <label class="search">
      <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><circle cx="7" cy="7" r="4.5" fill="none" stroke="currentColor" stroke-width="1.6" /><path d="M10.5 10.5 14 14" stroke="currentColor" stroke-width="1.6" /></svg>
      <input bind:this={searchEl} bind:value={query} placeholder="Search protocols" aria-label="Search protocols" />
      <kbd>Ctrl K</kbd>
    </label>

    <div class="spacer"></div>

    <div class="pop-wrap">
      <button class="icon" aria-label="Keyboard shortcuts" aria-expanded={showKeys} onclick={() => (showKeys = !showKeys)}>
        <svg viewBox="0 0 20 14" width="18" height="13" aria-hidden="true"><rect x="1" y="1" width="18" height="12" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.4" /><path d="M4 4.5h1.5M7.5 4.5H9M11 4.5h1.5M14.5 4.5H16M4 7h1.5M7.5 7H9M11 7h1.5M14.5 7H16M6 9.8h8" stroke="currentColor" stroke-width="1.4" /></svg>
      </button>
      {#if showKeys}
        <div class="pop panel" role="dialog" aria-label="Keyboard shortcuts">
          <div class="pop-title">SHORTCUTS</div>
          {#each [['Space', 'Play / pause'], ['→ / S', 'Next packet'], ['←', 'Previous packet'], ['R', 'Reset'], ['Esc', 'Close packet detail'], ['Ctrl K', 'Search'], ['?', 'This list']] as [k, v]}
            <div class="pop-row"><kbd>{k}</kbd><span>{v}</span></div>
          {/each}
        </div>
      {/if}
    </div>

    <div class="credit"><span>BUILT FROM</span><strong>corp.lab captures</strong></div>

    <div class="seg" role="group" aria-label="Theme">
      <button class="icon" class:on={theme === 'light'} aria-label="Light mode" onclick={() => (theme = 'light')}>
        <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><circle cx="8" cy="8" r="3" fill="currentColor" /><path d="M8 1v2M8 13v2M1 8h2M13 8h2M3 3l1.4 1.4M11.6 11.6 13 13M3 13l1.4-1.4M11.6 4.4 13 3" stroke="currentColor" stroke-width="1.5" /></svg>
      </button>
      <button class="icon" class:on={theme === 'dark'} aria-label="Dark mode" onclick={() => (theme = 'dark')}>
        <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M13 10.5A5.5 5.5 0 0 1 5.5 3a5.5 5.5 0 1 0 7.5 7.5Z" fill="currentColor" /></svg>
      </button>
    </div>
  </header>

  <Drawer {lessons} current={lessonId} {stepIndex} {query} onselect={selectLesson} onstep={gotoStep} />

  {#if lessonErrors.length || !lesson}
    <main class="panel message">
      {#each lessonErrors as e}<div class="error">Lesson failed validation: {e}</div>{/each}
      {#if !lesson}<div>No lessons yet. Run <code>npm run lessons</code> after a lab capture.</div>{/if}
    </main>
  {/if}

  {#if lesson}
    <section class="panel stage" aria-label="Lesson view">
      <div class="tabs" role="tablist" aria-label="View">
        <button role="tab" aria-selected={view === 'network'} class:on={view === 'network'} onclick={() => (view = 'network')}>
          <svg viewBox="0 0 16 16" width="13" height="13" aria-hidden="true"><path d="M8 1.5 14 4.5 8 7.5 2 4.5Z M2 8l6 3 6-3 M2 11.5l6 3 6-3" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round" /></svg>
          NETWORK
        </button>
        <button role="tab" aria-selected={view === 'sequence'} class:on={view === 'sequence'} onclick={() => (view = 'sequence')}>
          <svg viewBox="0 0 16 16" width="13" height="13" aria-hidden="true"><path d="M2 4h10l-2-2M14 8H4l2 2M2 12h10l-2-2" fill="none" stroke="currentColor" stroke-width="1.4" /></svg>
          SEQUENCE
        </button>
      </div>

      <div class="canvas">
        {#if view === 'network'}
          <NetworkView {lesson} packet={packet} animate={playing || picked === null} {speed} />
        {:else}
          <SequenceView {lesson} {events} {selected} onselect={pick} />
        {/if}
      </div>

      <div class="legend-wrap"><KeyLegend active={activeKeys} /></div>

      {#if packet && detailOpen}
        <PacketDetail {packet} index={selected ?? 0} total={events.length}
          onprev={() => selected !== null && selected > 0 && pick(selected - 1)}
          onnext={() => selected !== null && selected < events.length - 1 && pick(selected + 1)}
          onclose={() => (detailOpen = false)} />
      {/if}
    </section>

    <aside class="panel overview" aria-label="Protocol overview">
      <div class="head"><h2 class="panel-title">PROTOCOL OVERVIEW</h2></div>
      <div class="body">
        <div class="name-row">
          <h3 class="pname">{lesson.name}</h3>
          {#if lesson.flavor === 'red-team'}
            <span class="redteam" title="Offensive / red-team lesson"><span class="dot" style="--c: var(--c-red)"></span>RED TEAM</span>
          {:else}
            <span class="active"><span class="dot" style="--c: var(--ok)"></span>ACTIVE</span>
          {/if}
        </div>
        <div class="full">{lesson.overview.full}</div>
        <p class="desc">{lesson.overview.description}</p>

        {#if step}
          <div class="step">
            <div class="step-head"><span class="num">{stepIndex + 1}</span><span>STEP {stepIndex + 1} · {step.title.toUpperCase()}</span></div>
            <div class="step-desc">{step.desc}</div>
            <p class="step-detail">{step.detail}</p>
          </div>
        {/if}

        <table class="facts">
          <tbody>
            {#each (step?.facts.length ? step.facts : lesson.overview.facts) as [k, v]}<tr><th>{k.toUpperCase()}</th><td>{v}</td></tr>{/each}
            {#if lesson.capture}
              <tr><th>CAPTURED</th><td>{lesson.capture.capturedUtc.slice(0, 16).replace('T', ' ')} UTC{#if lesson.osBuild} · {lesson.osBuild}{/if}</td></tr>
            {/if}
          </tbody>
        </table>
      </div>
    </aside>

    <section class="panel flow" aria-label="Packet flow">
      <div class="flow-head">
        <h2 class="panel-title big">PACKET FLOW</h2>
        <div class="colour-key" aria-label="Colour key">
          {#each lesson.legend as [c, label]}<span><span class="dot" style={`--c: var(--c-${c})`}></span>{label}</span>{/each}
        </div>
        <div class="spacer"></div>
        <div class="controls">
          <button class="speed" onclick={cycleSpeed} aria-label="Playback speed">{speed}×
            <svg viewBox="0 0 10 6" width="9" height="6" aria-hidden="true"><path d="M1 1l4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.4" /></svg>
          </button>
          <button class="icon" onclick={back} disabled={(selected ?? -1) < 0} aria-label="Previous step">
            <svg viewBox="0 0 8 12" width="7" height="11" aria-hidden="true"><path d="M7 1 2 6l5 5" fill="none" stroke="currentColor" stroke-width="1.6" /></svg>
          </button>
          <button class="primary play" onclick={togglePlay} aria-label="Play / pause (Space)">
            {#if playing}
              <svg viewBox="0 0 12 12" width="11" height="11" aria-hidden="true"><path d="M2 1h3v10H2zM7 1h3v10H7z" fill="currentColor" /></svg>PAUSE
            {:else}
              <svg viewBox="0 0 12 12" width="11" height="11" aria-hidden="true"><path d="M2 1l9 5-9 5z" fill="currentColor" /></svg>PLAY
            {/if}
          </button>
          <button class="stepbtn" onclick={next} disabled={(selected ?? -1) >= events.length - 1} aria-label="One packet at a time (S)">STEP</button>
          <button class="icon" onclick={reset} aria-label="Reset">
            <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M13 8a5 5 0 1 1-1.5-3.6M13 2v3h-3" fill="none" stroke="currentColor" stroke-width="1.6" /></svg>
          </button>
        </div>
      </div>
      <PacketTable {events} {cursor} {selected} onselect={pick} />
    </section>
  {/if}
</div>

<style>
  .app {
    display: grid; height: 100vh; gap: 10px; padding: 0 12px 12px;
    grid-template-columns: 300px minmax(0, 1fr) 340px;
    grid-template-rows: auto minmax(0, 1fr) minmax(170px, 27vh);
    grid-template-areas: 'head head head' 'side stage over' 'side flow flow';
  }
  header { grid-area: head; display: flex; align-items: center; gap: 18px; padding: 10px 0 2px; min-width: 0; }
  .brand { display: flex; align-items: center; gap: 12px; padding-right: 18px; border-right: .8px solid var(--line-mid); }
  h1 { font: 800 20px/1.1 var(--mono); letter-spacing: .085em; color: var(--ink); white-space: nowrap; }
  h1 em { font-style: normal; display: inline-block; transform: skewX(-12deg); }
  .tag { font: 400 11px/1.4 var(--mono); letter-spacing: .12em; color: var(--ink-muted); white-space: nowrap; }

  .osi { display: flex; flex-direction: column; gap: 4px; }
  .osi-head { display: flex; justify-content: space-between; gap: 18px; font: 800 11px/1 var(--mono); letter-spacing: .045em; color: var(--ink-head); }
  .osi-boxes { display: flex; gap: 4px; }
  .osi-box { width: 20px; height: 20px; display: grid; place-items: center; border: .8px solid var(--line-mid); border-radius: 2px; font: 700 11px/1 var(--mono); color: var(--ink-muted); }
  .osi-box.on { background: var(--ink-strong); border-color: var(--ink-strong); color: #fff; }
  :root[data-theme='dark'] .osi-box.on { background: var(--accent); border-color: var(--accent); }

  .search { display: flex; align-items: center; gap: 8px; height: 32px; padding: 0 6px 0 10px; border: .8px solid var(--line-mid); border-radius: 2px; color: var(--ink-2); background: var(--panel); width: 250px; }
  .search:focus-within { border-color: var(--line); }
  .search input { flex: 1; min-width: 0; border: 0; outline: 0; background: none; font: 500 12px var(--mono); color: var(--ink); }
  .search input::placeholder { color: var(--ink-2); }
  kbd { font: 700 10px/1 var(--mono); border: .8px solid var(--line-mid); border-radius: 2px; padding: 3px 5px; color: var(--ink-strong); background: var(--panel); white-space: nowrap; }
  .spacer { flex: 1; }
  .credit { display: flex; flex-direction: column; font: 800 10px/1.4 var(--mono); letter-spacing: .06em; color: var(--ink-head); }
  .credit strong { font-weight: 700; letter-spacing: 0; color: var(--ink); }
  .seg { display: flex; }
  .seg button + button { margin-left: -1px; }

  .pop-wrap { position: relative; }
  .pop { position: absolute; right: 0; top: 36px; z-index: 30; width: 240px; padding: 10px 12px; box-shadow: 0 8px 24px rgba(0, 35, 138, .12); }
  .pop-title { font: 800 12px/1 var(--mono); letter-spacing: .06em; margin-bottom: 8px; }
  .pop-row { display: flex; align-items: center; gap: 10px; padding: 3px 0; color: var(--ink-2); }
  .pop-row kbd { min-width: 54px; text-align: center; }

  .message { grid-area: stage; padding: 20px; }
  .error { color: var(--c-red); }

  /* stage */
  .stage { grid-area: stage; position: relative; overflow: hidden; display: flex; flex-direction: column; }
  .tabs { position: absolute; top: 10px; left: 10px; z-index: 2; display: flex; padding: 2px; border: .8px solid var(--line-mid); background: var(--panel); }
  .tabs button { height: 24px; border: 0; background: none; color: var(--ink-2); font-size: 11px; padding: 0 10px 0 8px; }
  .tabs button.on { background: var(--ink-strong); color: #fff; }
  :root[data-theme='dark'] .tabs button.on { background: var(--accent); }
  .canvas { flex: 1; min-height: 0; overflow: auto; }
  .legend-wrap { position: absolute; left: 10px; bottom: 8px; z-index: 2; }

  /* overview */
  .overview { grid-area: over; display: flex; flex-direction: column; }
  .head { padding: 12px 14px 10px; border-bottom: .8px solid var(--line-mid); }
  .body { padding: 12px 14px; overflow: auto; flex: 1; }
  .name-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .pname { font: 800 22px/1.1 var(--mono); letter-spacing: .03em; color: var(--ink-strong); }
  .active { display: inline-flex; align-items: center; gap: 6px; height: 20px; padding: 0 9px 0 8px; border-radius: 2px; background: var(--ok-bg); color: var(--ok); font: 600 11px/1 var(--mono); letter-spacing: .06em; }
  .active .dot { width: 7px; height: 7px; }
  .redteam { display: inline-flex; align-items: center; gap: 6px; height: 20px; padding: 0 9px 0 8px; border-radius: 2px; background: color-mix(in srgb, var(--c-red) 16%, transparent); color: var(--c-red); font: 800 11px/1 var(--mono); letter-spacing: .08em; }
  .redteam .dot { width: 7px; height: 7px; }
  .full { margin-top: 6px; color: var(--ink-2); font-weight: 500; }
  .desc { margin-top: 10px; line-height: 1.7; color: var(--ink); }
  .step { margin-top: 12px; padding: 10px 10px 10px 12px; border: .8px solid var(--line-mid); border-left: 3px solid var(--accent); background: var(--panel-2); }
  .step-head { display: flex; align-items: center; gap: 8px; font: 800 11.5px/1.3 var(--mono); letter-spacing: .04em; color: var(--ink-strong); }
  .step-desc { margin-top: 4px; color: var(--ink-2); }
  .step-detail { margin-top: 6px; line-height: 1.65; }
  .facts { width: 100%; margin-top: 12px; border-collapse: collapse; }
  .facts th, .facts td { border-top: .8px solid var(--line-soft); vertical-align: top; text-align: left; padding: 6px 0; }
  .facts th { font: 800 11px/1.4 var(--mono); letter-spacing: .03em; color: var(--ink-strong); padding-right: 12px; white-space: nowrap; width: 1%; }
  .facts td { color: var(--ink-2); line-height: 1.45; }

  /* packet flow */
  .flow { grid-area: flow; display: flex; flex-direction: column; overflow: hidden; }
  .flow-head { display: flex; align-items: center; gap: 18px; padding: 8px 10px 8px 14px; border-bottom: .8px solid var(--line-soft); flex-wrap: wrap; }
  .panel-title.big { font-size: 20px; letter-spacing: .07em; }
  .colour-key { display: flex; gap: 14px; flex-wrap: wrap; font: 500 11px/1 var(--mono); color: var(--ink-2); }
  .colour-key > span { display: inline-flex; align-items: center; gap: 5px; }
  .controls { display: flex; gap: 6px; align-items: center; }
  .speed { min-width: 52px; }
  .play { min-width: 92px; }
  .stepbtn { min-width: 60px; }

  @media (max-width: 1180px) {
    .app { grid-template-columns: 260px minmax(0, 1fr); grid-template-rows: auto minmax(420px, 1fr) auto minmax(220px, auto); grid-template-areas: 'head head' 'side stage' 'side over' 'side flow'; height: auto; min-height: 100vh; }
    .credit, .osi { display: none; }
  }
  @media (max-width: 760px) {
    .app { grid-template-columns: 1fr; grid-template-areas: 'head' 'side' 'stage' 'over' 'flow'; }
    header { flex-wrap: wrap; }
    .search { width: 100%; }
  }
</style>
