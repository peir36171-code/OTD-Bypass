<script lang="ts">
  import { Play } from "@lucide/svelte";
  import {
    adaptiveMixCandidate,
    adaptiveMixMissingGroups,
    app,
    candidateMatchesActualMix,
    findStrategy,
    groupResultText,
    groupWinners,
    isActualAdaptiveMix,
    mixGroupLabel,
    operationBusyReason,
    startAdaptiveMix,
  } from "../store.svelte";
  import type { TestGroup } from "../types";

  let winners = $derived(groupWinners());
  let hasGroupResults = $derived(
    (app.manifest?.strategies ?? []).some(
      (preset) => (app.results[preset.id]?.groups?.length ?? 0) > 0,
    ),
  );
  let desiredAdaptive = $derived(app.desiredStrategyMode === "adaptive_mix");
  let candidate = $derived(adaptiveMixCandidate());
  let missing = $derived(adaptiveMixMissingGroups());
  let candidateIsActual = $derived(candidateMatchesActualMix(candidate));

  function actualStrategyId(group: TestGroup): string | null {
    return isActualAdaptiveMix() ? (app.mixSelection?.[group] ?? null) : null;
  }

  function actualStrategyTitle(group: TestGroup): string | null {
    const id = actualStrategyId(group);
    return id ? (findStrategy(id)?.title ?? id) : null;
  }

  let cta = $derived.by((): { label: string; disabled: boolean; reason?: string } => {
    if (!app.online || app.status === "offline") {
      return {
        label: "Служба недоступна",
        disabled: true,
        reason: "Запустите службу OTD-Bypass, чтобы включить адаптивный микс.",
      };
    }
    if (app.protocolVersion < 19) {
      return {
        label: "Нужна служба протокола 19",
        disabled: true,
        reason:
          "Адаптивный микс появится после перезапуска OTD-Bypass.exe с новой службой протокола 19.",
      };
    }
    if (!candidate) {
      const names = missing.map(mixGroupLabel).join(", ");
      return {
        label: `Не хватает группы: ${names}`,
        disabled: true,
        reason: `Нет названной стратегии для групп: ${names}. Запустите тест стратегий — он измерит все группы.`,
      };
    }
    const busyReason =
      app.status === "testing"
        ? "Сначала дождитесь завершения теста."
        : (operationBusyReason() ?? undefined);
    if (candidateIsActual && app.status === "running") {
      return { label: "Адаптивный микс уже активен", disabled: true };
    }
    if (candidateIsActual && app.status === "paused") {
      return {
        label: "Продолжить микс с паузы",
        disabled: Boolean(busyReason),
        reason: busyReason,
      };
    }
    if (
      isActualAdaptiveMix() &&
      (app.status === "running" || app.status === "paused")
    ) {
      return {
        label: "Обновить микс по победителям",
        disabled: Boolean(busyReason),
        reason: busyReason,
      };
    }
    if (app.status === "running" || app.status === "paused") {
      return {
        label: "Переключить на адаптивный микс",
        disabled: Boolean(busyReason),
        reason: busyReason,
      };
    }
    return {
      label: "Запустить адаптивный микс",
      disabled: Boolean(busyReason),
      reason: busyReason,
    };
  });
</script>

{#if hasGroupResults || desiredAdaptive}
  <section class="rounded-xl border border-indigo-500/20 bg-indigo-500/[0.04] p-4">
    <p class="text-[11px] font-medium uppercase tracking-wide text-indigo-300/70">
      {desiredAdaptive ? "Состав адаптивного микса" : "Лучшие по группам"}
    </p>
    <p class="mt-1 text-xs leading-relaxed text-slate-400">
      {#if desiredAdaptive}
        Победители групп образуют состав микса: отдельная стратегия для
        YouTube/Google, Discord и общих ресурсов. Группа без названной
        стратегии блокирует весь микс — стратегия общих ресурсов вместо неё не
        подставляется.
      {:else}
        Кандидаты для адаптивного микса по тем же пробам теста. Единый режим и
        автоподбор от этого не меняются.
      {/if}
      Для Discord измерены TCP/HTTPS-пробы; голосовой UDP этот тест не
      доказывает. Неподтверждённые и degraded результаты остаются кандидатами
      неполного измерения, а не подтверждёнными проходами.
    </p>

    {#if desiredAdaptive && !hasGroupResults}
      <p class="mt-2 text-xs leading-relaxed text-amber-300/80">
        {#if candidate}
          Групповых результатов ещё нет, но сохранённый состав микса можно
          запустить. Чтобы обновить состав по победителям, запустите тест
          стратегий — он измерит все группы.
        {:else}
          Групповых результатов ещё нет. Запустите тест стратегий — он измерит
          все группы, и здесь появится состав микса.
        {/if}
      </p>
    {/if}

    <div class="mt-3 grid gap-2 sm:grid-cols-3">
      {#each winners as winner (winner.group)}
        {@const actualId = actualStrategyId(winner.group)}
        {@const actualTitle = actualStrategyTitle(winner.group)}
        {@const alreadyInMix =
          Boolean(winner.strategy) && actualId === winner.strategy?.id}
        {@const mixStateLabel =
          app.status === "running"
            ? "уже в миксе"
            : app.status === "paused"
              ? "в миксе на паузе"
              : "в сохранённом миксе"}
        <div class="rounded-lg border border-white/5 bg-black/20 p-3">
          <div class="flex items-center justify-between gap-2">
            <p class="text-[11px] font-medium text-slate-400">{winner.label}</p>
            {#if alreadyInMix}
              <span
                class="shrink-0 rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300"
              >
                {mixStateLabel}
              </span>
            {/if}
          </div>
          <p
            class="mt-1 truncate text-sm font-semibold text-slate-100"
            title={winner.strategy?.title}
          >
            {winner.strategy?.title ??
              (winner.verdict === "failed"
                ? "Прошедшей нет"
                : winner.verdict === "unconfirmed"
                  ? "Кандидата нет"
                  : "Нет данных")}
          </p>
          <p
            class="mt-0.5 text-[11px] {winner.verdict === 'confirmed'
              ? 'text-emerald-300'
              : winner.verdict === 'degraded' || winner.verdict === 'unconfirmed'
                ? 'text-amber-300'
                : winner.verdict === 'failed'
                  ? 'text-red-300'
                  : 'text-slate-500'}"
          >
            {winner.outcome
              ? groupResultText(winner.outcome, true)
              : "нет достоверных проб"}
          </p>
          {#if actualTitle && actualId !== winner.strategy?.id}
            <p class="mt-1 truncate text-[11px] text-slate-500" title={actualTitle}>
              {app.status === "running" || app.status === "paused"
                ? "Сейчас в миксе"
                : "В сохранённом составе"}: {actualTitle}
            </p>
          {/if}
        </div>
      {/each}
    </div>

    {#if desiredAdaptive}
      <div class="mt-3 flex flex-wrap items-center gap-2">
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
          onclick={() => void startAdaptiveMix()}
          disabled={cta.disabled}
          title={cta.reason ?? cta.label}
        >
          <Play size={13} /> {cta.label}
        </button>
        {#if cta.reason}
          <p class="text-[11px] leading-relaxed text-amber-300/80">{cta.reason}</p>
        {/if}
      </div>
    {/if}
  </section>
{/if}
