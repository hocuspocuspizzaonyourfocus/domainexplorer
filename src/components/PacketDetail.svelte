<script lang="ts">
  import type { Packet, Field } from '../schema/lesson';
  import { KEYS } from '../lib/keys';
  import Padlock from './Padlock.svelte';

  let { packet, index, total, onprev, onnext, onclose }: {
    packet: Packet; index: number; total: number; onprev: () => void; onnext: () => void; onclose: () => void;
  } = $props();

  const bytes = $derived(Uint8Array.from(packet.bytes.match(/../g) ?? [], (h) => parseInt(h, 16)));
  const opaque = $derived.by(() => {
    const s = new Set<number>();
    for (const f of packet.fields) if (f.opaque) for (let i = f.offset; i < f.offset + f.length; i++) s.add(i);
    return s;
  });

  let sel = $state<number | null>(null);
  let collapsed = $state(new Set<number>());
  $effect.pre(() => {
    packet;
    sel = null;
    // Start with the lower layers folded so the protocol of interest is in view.
    collapsed = new Set(packet.fields.flatMap((f, i) => (f.depth === 0 && /^(eth|ip|udp|tcp|nbss)$/.test(f.path) ? [i] : [])));
  });
  const field = $derived(sel !== null ? packet.fields[sel] : null);

  const visible = $derived.by(() => {
    const out: { f: Field; i: number; hasKids: boolean }[] = [];
    let hideBelow = Infinity;
    packet.fields.forEach((f, i) => {
      if (f.depth > hideBelow) return;
      hideBelow = Infinity;
      const hasKids = (packet.fields[i + 1]?.depth ?? -1) > f.depth;
      out.push({ f, i, hasKids });
      if (hasKids && collapsed.has(i)) hideBelow = f.depth;
    });
    return out;
  });
  function toggle(i: number) { const c = new Set(collapsed); c.has(i) ? c.delete(i) : c.add(i); collapsed = c; }

  const rows = $derived(Array.from({ length: Math.ceil(bytes.length / 16) }, (_, r) => r * 16));
  const inSel = (i: number) => field !== null && i >= field.offset && i < field.offset + field.length;
  const hx = (b: number) => b.toString(16).padStart(2, '0');
  const asc = (b: number) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.');
  function pickByte(i: number) {
    // Select the deepest field containing this byte, unfolding its layer if needed.
    let best: number | null = null;
    packet.fields.forEach((f, n) => { if (i >= f.offset && i < f.offset + f.length && (best === null || f.depth >= packet.fields[best].depth)) best = n; });
    if (best !== null) {
      const c = new Set(collapsed);
      for (let n = best - 1, d = packet.fields[best].depth; n >= 0 && d > 0; n--) if (packet.fields[n].depth < d) { c.delete(n); d = packet.fields[n].depth; }
      collapsed = c;
    }
    sel = best;
  }
  const layerColors = ['var(--ink-muted)', 'var(--c-blue)', 'var(--c-green)', 'var(--c-amber)', 'var(--c-violet)', 'var(--c-teal)'];
  const lockLabel = (k: keyof typeof KEYS) => `Locked with ${KEYS[k].label}, held by ${KEYS[k].holder}`;
</script>

<section class="detail" style={`--c: var(--c-${packet.color})`} aria-label="Packet detail">
  <div class="top">
    <span class="num big">{index + 1}</span>
    <div class="ttl">
      <div class="lbl">{packet.label}</div>
      <div class="meta">{packet.time.toFixed(3)}s · {packet.src} → {packet.dst} · {packet.proto} · {packet.len} B</div>
    </div>
    <div class="spacer"></div>
    <button class="icon" onclick={onprev} disabled={index <= 0} aria-label="Previous packet">
      <svg viewBox="0 0 8 12" width="7" height="11" aria-hidden="true"><path d="M7 1 2 6l5 5" fill="none" stroke="currentColor" stroke-width="1.6" /></svg>
    </button>
    <button class="icon" onclick={onnext} disabled={index >= total - 1} aria-label="Next packet">
      <svg viewBox="0 0 8 12" width="7" height="11" aria-hidden="true"><path d="M1 1l5 5-5 5" fill="none" stroke="currentColor" stroke-width="1.6" /></svg>
    </button>
    <button class="icon" onclick={onclose} aria-label="Close packet detail (Esc)">
      <svg viewBox="0 0 12 12" width="11" height="11" aria-hidden="true"><path d="M1.5 1.5l9 9M10.5 1.5l-9 9" stroke="currentColor" stroke-width="1.6" /></svg>
    </button>
  </div>

  <div class="prov">
    {packet.lines.join(' · ')} — from lab capture <span class="strong">{packet.source.pcap}</span>, frame {packet.source.frame}{#if packet.source.frames && packet.source.frames.length > 1}
      (TCP payload reassembled from frames {packet.source.frames.join(', ')}){/if}.
  </div>

  <div class="layers">
    {#each packet.layers as l, i}
      <div class="layer" style={`flex: ${l.length} 1 0; --lc: ${layerColors[i % layerColors.length]}`} title={`${l.name}: ${l.length} bytes`}>
        <div class="bar"></div>
        <div class="ln">{l.name}</div>
        <div class="ll">{l.length}</div>
      </div>
    {/each}
  </div>

  <div class="grid">
    <div class="tree" role="tree">
      {#each visible as { f, i, hasKids } (i)}
        {#if f.depth === 0}
          <div class="sec" class:sel={i === sel} role="treeitem" aria-selected={i === sel} aria-expanded={hasKids ? !collapsed.has(i) : undefined} tabindex="0"
            onclick={() => { sel = i; if (hasKids) toggle(i); }} onkeydown={(e) => e.key === 'Enter' && hasKids && toggle(i)}>
            <span class="tw">{hasKids ? (collapsed.has(i) ? '▸' : '▾') : ''}</span>
            <span class="sl">{f.label} · {f.length} bytes</span>
            <span class="sv">{f.opaque ? '··' : f.value}</span>
          </div>
        {:else}
          <div class="row" class:sel={i === sel} style={`padding-left: ${(f.depth - 1) * 14 + 10}px`} role="treeitem" aria-selected={i === sel} tabindex="0"
            onclick={() => (sel = i)} onkeydown={(e) => e.key === 'Enter' && (sel = i)}>
            <div class="k">
              {#if hasKids}<button class="tw" onclick={(e) => { e.stopPropagation(); toggle(i); }} aria-label="Expand or collapse">{collapsed.has(i) ? '▸' : '▾'}</button>{/if}
              {f.label}
            </div>
            <div class="v">
              <div class="vv">
                <span class="val">{f.opaque ? '··' : f.value}</span>
                {#if f.example}<span class="badge eg" title="Example value: differs in every real capture">E.G.</span>{/if}
                {#if f.opaque}<span class="badge opaque" title="Bytes masked: encrypted or keyed">··</span>{/if}
                {#if f.lockedWith}<span title={lockLabel(f.lockedWith)}><Padlock color={KEYS[f.lockedWith].color} /></span>{/if}
              </div>
              {#if f.note}<div class="note">{f.note}</div>{/if}
              {#if i === sel}
                <div class="where">bytes {f.offset}–{f.offset + f.length - 1} · {f.length} B · <span class="path">{f.path}</span></div>
                {#if f.lockedWith}<div class="where lock"><Padlock color={KEYS[f.lockedWith].color} size={12} /> {lockLabel(f.lockedWith)}.</div>{/if}
              {/if}
            </div>
          </div>
        {/if}
      {/each}
    </div>

    <div class="hex">
      <div class="hh"><span class="strong">BYTES</span> <span>{bytes.length} in this frame</span></div>
      {#each rows as r}
        <div class="hrow">
          <span class="off">{r.toString(16).padStart(4, '0')}</span>
          <span class="hb">{#each bytes.slice(r, r + 16) as b, j}<span class="b" class:hl={inSel(r + j)} class:op={opaque.has(r + j)} onclick={() => pickByte(r + j)} role="presentation">{opaque.has(r + j) ? '··' : hx(b)}</span>{/each}</span>
          <span class="ha">{#each bytes.slice(r, r + 16) as b, j}<span class:hl={inSel(r + j)} class:op={opaque.has(r + j)}>{opaque.has(r + j) ? '·' : asc(b)}</span>{/each}</span>
        </div>
      {/each}
    </div>
  </div>

  <div class="foot">
    <span><span class="badge eg">E.G.</span> an example value: it differs in every real capture</span>
    <span><span class="badge opaque">··</span> bytes the lesson can't show: encrypted or keyed, masked at build time</span>
  </div>
</section>

<style>
  .detail {
    position: absolute; inset: 0; z-index: 5; display: flex; flex-direction: column;
    background: color-mix(in srgb, var(--panel) 96%, transparent); backdrop-filter: blur(2px);
    animation: in .22s var(--ease-out);
  }
  @keyframes in { from { opacity: 0; transform: translateY(6px); } }
  .top { display: flex; align-items: center; gap: 10px; padding: 10px 12px 6px; }
  .num.big { width: 24px; height: 24px; font-size: 11px; }
  .lbl { font: 800 14px/1.2 var(--mono); color: var(--ink-strong); letter-spacing: .03em; }
  .meta { font: 600 11px/1.3 var(--mono); color: var(--ink-2); }
  .spacer { flex: 1; }
  .prov { padding: 0 12px 8px; font: 500 11px/1.5 var(--mono); color: var(--ink-2); border-bottom: .8px solid var(--line-soft); }
  .strong { color: var(--ink-strong); font-weight: 800; }

  .layers { display: flex; gap: 2px; padding: 8px 12px; border-bottom: .8px solid var(--line-mid); }
  .layer { min-width: 52px; }
  .bar { height: 6px; background: var(--lc); }
  .ln { font: 800 10.5px/1.2 var(--mono); color: var(--ink-strong); margin-top: 4px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .ll { font: 600 10px/1.2 var(--mono); color: var(--ink-muted); }

  .grid { flex: 1; min-height: 0; display: grid; grid-template-columns: minmax(0, 1.25fr) minmax(0, 1fr); }
  .tree { overflow: auto; padding: 8px 10px 10px 12px; border-right: .8px solid var(--line-mid); }
  .sec { display: flex; align-items: baseline; gap: 6px; padding: 6px 8px; margin: 8px 0 4px; border: .8px solid var(--line-mid); border-left: 3px solid var(--ink-strong); background: var(--panel-2); cursor: pointer; }
  .sec:first-child { margin-top: 0; }
  .sec.sel { border-color: var(--accent); }
  .sl { font: 800 11.5px/1.3 var(--mono); color: var(--ink-strong); white-space: nowrap; }
  .sv { font: 600 10.5px/1.3 var(--mono); color: var(--ink-2); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .row { display: grid; grid-template-columns: minmax(130px, 38%) 1fr; gap: 10px; padding: 5px 6px; border-bottom: .8px solid var(--line-soft); cursor: pointer; }
  .row:hover { background: var(--panel-2); }
  .row.sel { background: var(--sel); box-shadow: inset 3px 0 0 var(--c); }
  .k { font: 800 11px/1.4 var(--mono); color: var(--ink-strong); display: flex; gap: 4px; align-items: flex-start; }
  .tw { width: 14px; height: 16px; border: 0; background: none; padding: 0; color: var(--ink-2); flex: none; font-size: 10px; }
  .vv { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .val { font: 600 11px/1.4 var(--mono); color: var(--ink); word-break: break-all; }
  .note { font: 500 10.5px/1.5 var(--mono); color: var(--ink-2); margin-top: 2px; }
  .where { font: 600 10px/1.5 var(--mono); color: var(--ink-muted); margin-top: 3px; }
  .where.lock { display: flex; gap: 5px; align-items: center; color: var(--ink-2); }
  .path { color: var(--ink-2); }

  .hex { overflow: auto; padding: 8px 12px; font: 600 11px/1.75 var(--mono); }
  .hh { font-size: 10.5px; color: var(--ink-muted); margin-bottom: 4px; letter-spacing: .02em; }
  .hrow { display: flex; gap: 12px; white-space: nowrap; }
  .off { color: var(--ink-muted); }
  .hb { display: inline-grid; grid-template-columns: repeat(16, 2.1ch); column-gap: .55ch; color: var(--c-teal); }
  :root:not([data-theme='dark']) .hb { color: var(--ink); }
  .b { cursor: pointer; text-align: center; }
  .b:hover { outline: .8px solid var(--line); }
  .ha { white-space: pre; color: var(--ink-2); }
  .hl { background: var(--accent); color: #fff; }
  .op { color: var(--ink-muted); }
  .hl.op { color: #fff; }

  .foot { display: flex; gap: 18px; flex-wrap: wrap; padding: 7px 12px; border-top: .8px solid var(--line-mid); font: 500 10.5px/1.4 var(--mono); color: var(--ink-2); }
  @media (max-width: 1100px) { .grid { grid-template-columns: 1fr; } .tree { border-right: 0; border-bottom: .8px solid var(--line-mid); } }
</style>
