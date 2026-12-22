<script lang="ts">
  import { AlertTriangle, Network } from "@lucide/svelte";
</script>

<div class="space-y-5">
  <section class="rounded-2xl border border-white/5 bg-slate-900/60 p-5">
    <div class="flex items-center gap-2">
      <Network size={18} class="text-indigo-400" />
      <h1 class="text-lg font-semibold text-slate-100">Split tunneling</h1>
    </div>
    <p class="mt-1 text-sm text-slate-400">
      Выбор процессов для обхода сейчас недоступен.
    </p>
  </section>

  <div class="flex items-start gap-3 rounded-xl border border-amber-500/20 bg-amber-500/[0.05] p-4">
    <AlertTriangle size={17} class="mt-0.5 shrink-0 text-amber-400" />
    <div>
      <p class="text-sm font-medium text-amber-200">Ограничение текущего ядра</p>
      <p class="mt-0.5 text-xs leading-relaxed text-amber-200/60">
        WinDivert-фильтр zapret не умеет выбирать трафик по процессу: в языке
        фильтров нет PID. Поэтому список процессов не сохраняется и не
        применяется, а обход действует на весь трафик. Per-process режим
        потребует отдельного WFP-callout ядра.
      </p>
    </div>
  </div>
</div>
