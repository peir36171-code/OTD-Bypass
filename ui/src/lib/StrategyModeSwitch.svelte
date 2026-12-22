<script lang="ts">
  import { Check } from "@lucide/svelte";
  import {
    app,
    operationBusyReason,
    setDesiredStrategyMode,
  } from "../store.svelte";
  import type { StrategyMode } from "../types";

  let busyReason = $derived(operationBusyReason());
  let commonDisabled = $derived(
    !app.online ||
      app.status === "offline" ||
      app.status === "testing" ||
      busyReason !== null,
  );
  let adaptiveUnsupported = $derived(app.online && app.protocolVersion < 19);
  let commonDisabledTitle = $derived(
    !app.online || app.status === "offline"
      ? "Служба недоступна"
      : app.status === "testing"
        ? "Сначала дождитесь завершения теста"
        : (busyReason ?? undefined),
  );

  function isActual(mode: StrategyMode): boolean {
    return (
      app.online &&
      app.actualStateKnown &&
      (app.status === "running" || app.status === "paused") &&
      app.strategyMode === mode &&
      (mode !== "adaptive_mix" || app.protocolVersion >= 19)
    );
  }

  function choose(mode: StrategyMode): void {
    // Клик меняет только желаемый режим и сам по себе обход не перезапускает.
    // Если служба откатилась ниже протокола 19, уже выбранный микс здесь не
    // переписывается молча в единый режим.
    if (commonDisabled) return;
    if (mode === "adaptive_mix" && app.protocolVersion < 19) return;
    setDesiredStrategyMode(mode);
  }
</script>

<div>
  <div
    class="inline-flex flex-wrap gap-1 rounded-xl border border-white/5 bg-black/20 p-1"
    role="group"
    aria-label="Режим обхода"
  >
    <button
      type="button"
      class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 {app.desiredStrategyMode ===
      'single'
        ? 'bg-indigo-500/20 text-indigo-100'
        : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'}"
      aria-pressed={app.desiredStrategyMode === "single"}
      disabled={commonDisabled}
      title={commonDisabledTitle}
      onclick={() => choose("single")}
    >
      Единая стратегия
      {#if isActual("single")}
        <span
          class="inline-flex items-center gap-0.5 rounded border border-emerald-500/30 bg-emerald-500/10 px-1 py-px text-[10px] font-medium text-emerald-300"
        >
          <Check size={10} /> активна
        </span>
      {/if}
    </button>
    <button
      type="button"
      class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 {app.desiredStrategyMode ===
      'adaptive_mix'
        ? 'bg-indigo-500/20 text-indigo-100'
        : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'}"
      aria-pressed={app.desiredStrategyMode === "adaptive_mix"}
      disabled={commonDisabled || app.protocolVersion < 19}
      title={adaptiveUnsupported
        ? "Адаптивный микс появится после перезапуска OTD-Bypass.exe с новой службой протокола 19"
        : commonDisabledTitle}
      onclick={() => choose("adaptive_mix")}
    >
      Адаптивный микс
      {#if isActual("adaptive_mix")}
        <span
          class="inline-flex items-center gap-0.5 rounded border border-emerald-500/30 bg-emerald-500/10 px-1 py-px text-[10px] font-medium text-emerald-300"
        >
          <Check size={10} /> активен
        </span>
      {/if}
    </button>
  </div>
  {#if adaptiveUnsupported}
    <p class="mt-1.5 text-[11px] leading-relaxed text-amber-300/80">
      Адаптивный микс появится после перезапуска OTD-Bypass.exe с новой службой
      протокола 19.
    </p>
  {/if}
</div>
