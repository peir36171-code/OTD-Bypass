<script lang="ts">
  import { app, statusLabel } from "../store.svelte";

  let { compact = false }: { compact?: boolean } = $props();

  const colors: Record<string, string> = {
    offline: "border-slate-600/50 bg-slate-700/30 text-slate-300",
    stopped: "border-slate-600/50 bg-slate-700/30 text-slate-300",
    running: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
    paused: "border-amber-500/40 bg-amber-500/10 text-amber-300",
    testing: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  };

  const dots: Record<string, string> = {
    offline: "bg-slate-500",
    stopped: "bg-slate-500",
    running: "bg-emerald-400",
    paused: "bg-amber-400",
    testing: "bg-sky-400",
  };
</script>

<span
  class="inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium {colors[
    app.status
  ]}"
>
  <span
    class="h-1.5 w-1.5 rounded-full {dots[app.status]} {app.status === 'running' ||
    app.status === 'testing'
      ? 'animate-pulse'
      : ''}"
  ></span>
  {#if !compact}{statusLabel(app.status)}{/if}
</span>
