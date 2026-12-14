<script lang="ts">
  import type { Packet, Field } from '../schema/lesson';
  import { KEYS } from '../lib/keys';
  import Padlock from './Padlock.svelte';

  let { packet }: { packet: Packet } = $props();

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
    // Select the deepest field containing this byte.
    let best: number | null = null;
    packet.fields.forEach((f, n) => { if (i >= f.offset && i < f.offset + f.length && (best === null || f.depth >= packet.fields[best].depth)) best = n; });
    sel = best;
  }
  const layerColors = ['#8a8f9c', '#5b7fbf', '#3f9a8f', '#c98a12', '#7b4fc4'];
</script>

<section class="panel detail">
  <div class="top">
    <h3>Packet detail</h3>
    <span class="muted">
      From lab capture <span class="mono">{packet.source.pcap}</span>, frame {packet.source.frame}{#if packet.source.frames && packet.source.frames.length > 1}
        (TCP payload reassembled from frames {packet.source.frames.join(', ')}, as Wireshark does){/if}.
    </span>
  </div>

  <div class="layers">
    {#each packet.layers as l, i}
      <div class="layer" style={`flex: ${l.length} 1 0; background: ${layerColors[i % layerColors.length]}`} title={`${l.name}: ${l.length} bytes`}>{l.name} <span>{l.length}</span></div>
    {/each}
  </div>

  <div class="grid">
    <div class="tree" role="tree">
      {#each visible as { f, i, hasKids } (i)}
        <div class="row" class:sel={i === sel} style={`padding-left: ${f.depth * 14 + 4}px`} role="treeitem" aria-selected={i === sel} tabindex="0"
          onclick={() => (sel = i)} onkeydown={(e) => e.key === 'Enter' && (sel = i)}>
          {#if hasKids}<button class="tw" onclick={(e) => { e.stopPropagation(); toggle(i); }} aria-label="Expand or collapse">{collapsed.has(i) ? '▸' : '▾'}</button>{:else}<span class="tw"></span>{/if}
          <span class="lab">{f.label}:</span>
          <span class="val">{f.opaque ? '··' : f.value}</span>
          {#if f.example}<span class="badge eg" title="Example value: differs in every real capture">E.G.</span>{/if}
          {#if f.opaque}<span class="badge opaque" title="Bytes masked: encrypted or keyed">··</span>{/if}
          {#if f.lockedWith}<span title={`Locked with ${KEYS[f.lockedWith].label}`}><Padlock color={KEYS[f.lockedWith].color} /></span>{/if}
        </div>
      {/each}
    </div>

    <div class="side">
      {#if field}
        <div class="explain">
          <div><strong>{field.label}</strong> <span class="mono muted">{field.path}</span></div>
          <div class="mono">{field.opaque ? `${field.value} (masked)` : field.value}</div>
          <p>{field.note}</p>
          <div class="muted small">Bytes {field.offset}–{field.offset + field.length - 1} ({field.length} bytes)</div>
          {#if field.lockedWith}
            <div class="lock"><Padlock color={KEYS[field.lockedWith].color} size={16} /> Locked with <strong>{KEYS[field.lockedWith].label}</strong>, held by {KEYS[field.lockedWith].holder}.</div>
          {/if}
        </div>
      {:else}
        <p class="muted">Select a field to see what it means and where its bytes are.</p>
      {/if}
      <div class="hex mono">
        {#each rows as r}
          <div class="hrow">
            <span class="off">{r.toString(16).padStart(4, '0')}</span>
            <span class="hb">{#each bytes.slice(r, r + 16) as b, j}<span class="b" class:hl={inSel(r + j)} class:op={opaque.has(r + j)} onclick={() => pickByte(r + j)} role="presentation">{opaque.has(r + j) ? '··' : hx(b)}</span>{/each}</span>
            <span class="ha">{#each bytes.slice(r, r + 16) as b, j}<span class:hl={inSel(r + j)} class:op={opaque.has(r + j)}>{opaque.has(r + j) ? '·' : asc(b)}</span>{/each}</span>
          </div>
        {/each}
      </div>
    </div>
  </div>
</section>

<style>
  .detail { padding: 12px 14px; }
  .top { display: flex; gap: 12px; align-items: baseline; flex-wrap: wrap; margin-bottom: 8px; }
  .top .muted { font-size: 12px; }
  .layers { display: flex; height: 26px; border-radius: 6px; overflow: hidden; margin-bottom: 10px; }
  .layer { min-width: 76px; color: #fff; font-size: 12px; font-weight: 600; display: flex; align-items: center; justify-content: center; gap: 4px; white-space: nowrap; overflow: hidden; padding: 0 6px; }
  .layer span { opacity: .8; font-weight: 400; }
  .grid { display: grid; grid-template-columns: minmax(320px, 1fr) minmax(380px, 1fr); gap: 14px; }
  .tree { font-size: 13px; max-height: 460px; overflow: auto; border: 1px solid var(--line); border-radius: 6px; padding: 4px 0; }
  .row { display: flex; align-items: center; gap: 5px; padding: 1px 6px; cursor: pointer; white-space: nowrap; }
  .row:hover { background: var(--panel-2); }
  .row.sel { background: var(--sel); color: var(--sel-ink); }
  .tw { width: 14px; border: none; background: none; padding: 0; color: var(--ink-2); flex: none; }
  .lab { color: var(--ink-2); }
  .val { font-family: var(--mono); overflow: hidden; text-overflow: ellipsis; }
  .explain { border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; margin-bottom: 10px; font-size: 13px; }
  .explain p { margin: 6px 0; }
  .lock { margin-top: 6px; display: flex; gap: 6px; align-items: center; }
  .small { font-size: 12px; }
  .hex { font-size: 12px; max-height: 340px; overflow: auto; border: 1px solid var(--line); border-radius: 6px; padding: 6px; }
  .hrow { display: flex; gap: 12px; }
  .off { color: var(--ink-2); }
  .hb { display: inline-grid; grid-template-columns: repeat(16, 2.2ch); column-gap: .6ch; }
  .b { cursor: pointer; text-align: center; }
  .ha { white-space: pre; }
  .hl { background: var(--accent); color: #fff; border-radius: 2px; }
  .op { color: var(--ink-2); }
  .hl.op { color: #fff; }
  @media (max-width: 1100px) { .grid { grid-template-columns: 1fr; } }
</style>
