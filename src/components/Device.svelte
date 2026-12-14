<script lang="ts">
  // Original isometric line-art devices for the lab topology.
  import { box, faceX, faceY, faceZ, P } from '../lib/iso';

  let { kind, hot = false, vaultColor = 'var(--key-krbtgt)' }: { kind: string; hot?: boolean; vaultColor?: string } = $props();

  // workstation
  const base = box(-12, -6, 0, 24, 14, 2);
  const stand = box(-3, -1, 2, 6, 4, 14);
  const monitor = box(-26, -2, 14, 52, 5, 34);
  const kb = box(-20, 16, 0, 40, 11, 2.5);
  const tower = box(34, -14, 0, 15, 30, 38);
  // server tower
  const srv = box(-18, -18, 0, 36, 36, 62);
  const plinth = box(-20, -20, 0, 40, 40, 3);
  const vault = box(-10, -10, 62, 20, 20, 14);
  // switch
  const sw = box(-36, -16, 0, 72, 32, 11);
</script>

<g class="dev" class:hot>
  <!-- soft ground shadow -->
  <polygon points={faceZ(0, -40, 40, -40, 40)} class="shadow" />

  {#if kind === 'workstation'}
    <polygon points={tower.top} class="t" /><polygon points={tower.left} class="l" /><polygon points={tower.right} class="r" />
    {#each [30, 25, 20] as z}<polygon points={faceY(16, 37, 46, z, z + 2.4)} class="slot" />{/each}
    <circle cx={P(41.5, 16, 8)[0]} cy={P(41.5, 16, 8)[1]} r="1.6" class="led" />
    <polygon points={base.top} class="t" /><polygon points={base.left} class="l" /><polygon points={base.right} class="r" />
    <polygon points={stand.left} class="l" /><polygon points={stand.right} class="r" />
    <polygon points={monitor.top} class="t" /><polygon points={monitor.left} class="r" /><polygon points={monitor.right} class="l" />
    <polygon points={faceY(3, -23, 23, 17, 45)} class="screen" />
    {#each [40, 35, 30, 25] as z, i}<line x1={P(-19, 3, z)[0]} y1={P(-19, 3, z)[1]} x2={P(i % 2 ? 6 : 14, 3, z)[0]} y2={P(i % 2 ? 6 : 14, 3, z)[1]} class="code" />{/each}
    <polygon points={kb.top} class="t" /><polygon points={kb.left} class="l" /><polygon points={kb.right} class="r" />
    {#each [19, 22, 25] as y}<line x1={P(-17, y, 2.5)[0]} y1={P(-17, y, 2.5)[1]} x2={P(17, y, 2.5)[0]} y2={P(17, y, 2.5)[1]} class="keys" />{/each}
  {:else if kind === 'switch'}
    <polygon points={sw.top} class="t" /><polygon points={sw.left} class="l" /><polygon points={sw.right} class="r" />
    {#each Array.from({ length: 8 }, (_, i) => -30 + i * 7) as x}<polygon points={faceY(16, x, x + 4.5, 3, 7.5)} class="port" />{/each}
    {#each [-8, 0, 8] as y}<polygon points={faceX(36, y - 2.5, y + 2.5, 4, 7)} class="port" />{/each}
    <line x1={P(-30, -8, 11)[0]} y1={P(-30, -8, 11)[1]} x2={P(10, -8, 11)[0]} y2={P(10, -8, 11)[1]} class="keys" />
  {:else}
    <polygon points={plinth.top} class="t" /><polygon points={plinth.left} class="l" /><polygon points={plinth.right} class="r" />
    <polygon points={srv.top} class="t" /><polygon points={srv.left} class="l" /><polygon points={srv.right} class="r" />
    <!-- rack units on the front (+y) face, vents on the side (+x) face -->
    {#each [52, 42, 32, 22] as z}
      <polygon points={faceY(18, -14, 14, z, z + 7)} class="bay" />
      <circle cx={P(10, 18, z + 3.5)[0]} cy={P(10, 18, z + 3.5)[1]} r="1.4" class="led" />
    {/each}
    {#each [56, 50, 44, 38, 32, 26, 20, 14] as z}<line x1={P(18, -12, z)[0]} y1={P(18, -12, z)[1]} x2={P(18, 12, z)[0]} y2={P(18, 12, z)[1]} class="vent" />{/each}
    {#if kind === 'member-server'}
      <!-- folder on the front face: this one serves the share -->
      <polygon points={faceY(18, -11, 11, 6, 16)} class="folder" />
      <polygon points={faceY(18, -11, -3, 16, 18.5)} class="folder" />
    {:else}
      <polygon points={faceY(18, -14, 14, 6, 15)} class="bay" />
    {/if}
    {#if kind === 'dc'}
      <!-- krbtgt vault: the key that locks every TGT never leaves DC01 -->
      <g style={`--vault: ${vaultColor}`}>
        <polygon points={vault.top} class="vt" /><polygon points={vault.left} class="vl" /><polygon points={vault.right} class="vr" />
        <circle cx={P(0, 10, 69)[0]} cy={P(0, 10, 69)[1] - 1} r="2.6" class="kh" />
        <polygon points={faceY(10, -1.2, 1.2, 64, 68)} class="kh" />
        <ellipse cx={P(10, 0, 69)[0]} cy={P(10, 0, 69)[1]} rx="3.6" ry="4.4" class="dial" />
      </g>
    {/if}
  {/if}
</g>

<style>
  polygon, line, circle, ellipse { vector-effect: non-scaling-stroke; }
  .shadow { fill: var(--dev-line); opacity: .05; }
  .t, .l, .r, .vt, .vl, .vr { stroke: var(--dev-line); stroke-width: 1.3; stroke-linejoin: round; transition: stroke .2s; }
  .t { fill: var(--dev-top); }
  .l { fill: var(--dev-left); }
  .r { fill: var(--dev-right); }
  .screen { fill: var(--dev-right); stroke: var(--dev-line); stroke-width: 1.1; }
  .code { stroke: var(--dev-detail); stroke-width: 1.6; stroke-linecap: round; opacity: .7; }
  .keys, .vent { stroke: var(--dev-detail); stroke-width: 1; opacity: .8; }
  .slot, .bay, .port { fill: var(--dev-right); stroke: var(--dev-line); stroke-width: .9; }
  .folder { fill: var(--c-amber); stroke: var(--dev-line); stroke-width: .9; }
  .led { fill: var(--c-green); }
  .vt { fill: color-mix(in srgb, var(--vault) 35%, var(--dev-top)); stroke: var(--vault); }
  .vl { fill: color-mix(in srgb, var(--vault) 70%, var(--dev-left)); stroke: var(--vault); }
  .vr { fill: color-mix(in srgb, var(--vault) 20%, var(--dev-right)); stroke: var(--vault); }
  .kh { fill: var(--dev-right); }
  .dial { fill: none; stroke: var(--vault); stroke-width: 1.4; }
  .dev.hot .t, .dev.hot .l, .dev.hot .r { stroke: var(--accent); stroke-width: 1.8; }
</style>
