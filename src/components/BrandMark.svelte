<!-- Original mark: an isometric padlock inside viewfinder corners. -->
<svg viewBox="0 0 48 40" width="48" height="40" aria-hidden="true" class="mark">
  <g class="corner" fill="none" stroke-width="1.6">
    <path d="M1 9V1h8M39 1h8v8M47 31v8h-8M9 39H1v-8" />
  </g>
  <g stroke-linejoin="round" stroke-width="1.4">
    <!-- shackle -->
    <path d="M17.5 17.5v-5a6.5 4 0 0 1 13 0v5" fill="none" class="ln" stroke-width="2.4" />
    <!-- body: top, left, right faces -->
    <path d="M24 13.5 33.5 18.5 24 23.5 14.5 18.5Z" class="top" />
    <path d="M14.5 18.5 24 23.5V34L14.5 29Z" class="left" />
    <path d="M24 23.5 33.5 18.5V29L24 34Z" class="right" />
    <!-- keyhole on the right face -->
    <path d="M28.6 24.2a1.5 1.5 0 1 1 0.01 0Z M28.7 25.6l-.5 3.2 1.6-.8-.4-2.6" class="hole" stroke="none" />
  </g>
</svg>

<style>
  .mark { flex: none; }
  .corner { stroke: var(--ink-strong); }
  .ln { stroke: var(--ink-strong); }
  .top { fill: var(--dev-top); stroke: var(--ink-strong); }
  .left { fill: var(--ink-strong); stroke: var(--ink-strong); }
  .right { fill: var(--dev-left); stroke: var(--ink-strong); }
  .hole { fill: var(--ink-strong); }
  :root[data-theme='dark'] .corner, :root[data-theme='dark'] .ln { stroke: var(--ink); }
</style>
