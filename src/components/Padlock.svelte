<script lang="ts">
  let { color, size = 12 }: { color: string; size?: number } = $props();
</script>

<svg width={size} height={size} viewBox="0 0 16 16" aria-hidden="true" style="vertical-align: -2px">
  <path d="M4.5 7V5a3.5 3.5 0 0 1 7 0v2" fill="none" stroke={color} stroke-width="1.8" />
  <rect x="2.5" y="7" width="11" height="8" rx="1.6" fill={color} />
  <circle cx="8" cy="11" r="1.3" fill="var(--panel)" />
</svg>
