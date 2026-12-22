<script lang="ts">
  import {
    FlaskConical,
    CheckCircle2,
    XCircle,
    CircleDashed,
    Play,
    Loader2,
    Timer,
    Zap,
    ChevronDown,
    Sparkles,
    Trophy,
    Square,
    ListChecks,
  } from "@lucide/svelte";
  import AdaptiveMixPanel from "./AdaptiveMixPanel.svelte";
  import StrategyModeSwitch from "./StrategyModeSwitch.svelte";
  import {
    app,
    cancelTest,
    degradedStrategies,
    groupOutcomeFor,
    groupResultText,
    isActualAdaptiveMix,
    isRecommended,
    mixGroupsForStrategy,
    operationBusyReason,
    outcomeIsConfirmed,
    outcomeIsDegraded,
    outcomeIsFailed,
    outcomeIsUnconfirmed,
    outcomeVerdict,
    resultReason,
    runTest,
    startBypass,
    strategyVerdict,
    TEST_GROUPS,
    unconfirmedStrategies,
    workingStrategies,
  } from "../store.svelte";

  let strategies = $derived(
    [...(app.manifest?.strategies ?? [])].sort((a, b) => {
      const recommended =
        Number(isRecommended(b)) - Number(isRecommended(a));
      return recommended || a.priority - b.priority;
    }),
  );

  let manifestResults = $derived(
    strategies.flatMap((preset) => {
      const result = app.results[preset.id];
      return result ? [result] : [];
    }),
  );
  let passed = $derived(manifestResults.filter(outcomeIsConfirmed).length);
  let degraded = $derived(manifestResults.filter(outcomeIsDegraded).length);
  let unconfirmed = $derived(
    manifestResults.filter(outcomeIsUnconfirmed).length,
  );
  let invalid = $derived(
    manifestResults.filter((result) => result.invalid_reason).length,
  );
  let tested = $derived(manifestResults.length);
  let measured = $derived(tested - invalid);

  let verdict = $derived(strategyVerdict());
  let working = $derived(workingStrategies());
  let degradedList = $derived(degradedStrategies());
  let unconfirmedList = $derived(unconfirmedStrategies());
  let failed = $derived(
    strategies.filter(
      (preset) =>
        outcomeIsFailed(app.results[preset.id]) &&
        !app.results[preset.id]?.invalid_reason,
    ),
  );
  let invalidStrategies = $derived(
    strategies.filter((preset) => app.results[preset.id]?.invalid_reason),
  );
  let verdictGroupCount = $derived(
    2 +
      (degradedList.length ? 1 : 0) +
      (unconfirmedList.length ? 1 : 0) +
      (invalid ? 1 : 0),
  );

  // Раскрытые строки: в свёрнутом виде видно только «прошла / не прошла».
  let expanded = $state<Record<string, boolean>>({});

  function toggle(id: string): void {
    expanded[id] = !expanded[id];
  }

  // Выбор для выборочной проверки живёт только на этом экране: daemon всё
  // равно проверяет id по манифесту и приводит их к порядку манифеста.
  let selected = $state<Record<string, boolean>>({});
  let selectedIds = $derived(
    strategies.filter((preset) => selected[preset.id]).map((preset) => preset.id),
  );
  let selectedCount = $derived(selectedIds.length);
  // Кнопка отмены опирается на подтверждённое UI-состояние теста, а не на
  // возможно устаревший статус testing при уже завершённом прогоне.
  let testRunning = $derived(app.testing);
  let testingStrategyCount = $derived(
    app.testingStrategyIds
      ? strategies.filter((preset) => app.testingStrategyIds?.includes(preset.id))
          .length
      : null,
  );
  let testControlsDisabled = $derived(
    app.status === "offline" ||
      app.status === "testing" ||
      app.testWinwsUnconfirmed ||
      testRunning ||
      app.launchingTest ||
      app.testLaunchUncertain ||
      app.stoppingTest ||
      app.busy ||
      app.openingLink ||
      app.domainBusy ||
      app.userListsBusy ||
      app.togglingService !== null ||
      app.sniffing ||
      app.failedBusy ||
      app.rulesUpdateBusy ||
      app.updateBusy ||
      app.uninstallBusy ||
      app.uninstallPreparing,
  );
  let selectiveUnsupported = $derived(app.protocolVersion < 14);
  let fullCheckUnsupported = $derived(app.protocolVersion < 15);
  let quickCheckUnsupported = $derived(app.protocolVersion < 17);
  let selectiveProtocolUnknown = $derived(app.protocolVersion === 0);

  let selectedRulesVersion = $state<string | null>(null);

  $effect(() => {
    const rulesVersion = app.manifest?.rules_version ?? null;
    if (rulesVersion !== selectedRulesVersion) {
      // Выбор относится к конкретным правилам: при их смене галочки не
      // переносим молча, даже если идентификаторы стратегий сохранились.
      // Временно отсутствующий манифест выбор не уничтожает.
      if (selectedRulesVersion !== null && rulesVersion !== null) {
        selected = {};
      }
      selectedRulesVersion = rulesVersion;
      return;
    }
    if (strategies.length === 0) return;
    const ids = new Set(strategies.map((preset) => preset.id));
    const nextSelected = Object.fromEntries(
      Object.entries(selected).filter(([id, checked]) => checked && ids.has(id)),
    );
    const currentCount = Object.values(selected).filter(Boolean).length;
    if (Object.keys(nextSelected).length !== currentCount) {
      selected = nextSelected;
    }
  });

  function toggleSelected(id: string, checked: boolean): void {
    selected[id] = checked;
  }

  function selectAll(): void {
    selected = Object.fromEntries(strategies.map((preset) => [preset.id, true]));
  }

  function clearSelected(): void {
    selected = {};
  }

  function isTestingStrategy(id: string): boolean {
    // null означает неизвестный состав: чужие стратегии не подписываем.
    return testRunning && Boolean(app.testingStrategyIds?.includes(id));
  }
</script>

<div class="space-y-5">
  <section
    class="space-y-4 rounded-2xl border border-white/5 bg-slate-900/60 p-5"
  >
    <div>
      <div class="flex items-center gap-2">
        <FlaskConical size={18} class="text-emerald-400" />
        <h1 class="text-lg font-semibold text-slate-100">Тест стратегий</h1>
      </div>
      <p class="mt-1 text-sm leading-relaxed text-slate-400">
        «Быстрая проверка» — короткий скрининг всех стратегий, когда обход
        нужен прямо сейчас: кандидаты остаются неподтверждёнными, прежние
        подтверждённые результаты сохраняются, стратегия сама не
        переключается, а watchdog после проверки продолжает следить за
        текущей и использует кандидатов как резерв. Обычный тест проверяет
        стратегии группами по четыре, сравнивает результат с контрольным
        прогоном без обхода и полностью подтверждает лидеров. «Полная
        проверка всех» идёт дольше: каждая стратегия по очереди проходит
        полный тест, без быстрого отбора и отсева. Можно отметить галочками
        отдельные стратегии и проверить только их: результаты остальных
        сохранятся.
      </p>
      <div class="mt-4 space-y-2">
        <StrategyModeSwitch />
        <p class="text-xs leading-relaxed text-slate-500">
          Переключатель выбирает только то, как запускать обход после теста:
          одной стратегией или адаптивным миксом по группам. Сам тест от этого
          не меняется и по-прежнему измеряет все группы — YouTube/Google,
          Discord и общие ресурсы.
        </p>
      </div>
    </div>
    {#if app.testing}
      {#if app.testProgress && (app.testRunId === null || app.testProgressRunId === app.testRunId)}
        <div class="w-full space-y-1.5" aria-live="polite">
          <div class="flex items-center justify-between gap-3 text-sm">
            <span class="text-slate-300">
              {app.testProgress.stage === "preparing"
                ? "Подготовка теста"
                : app.testProgress.stage === "baseline"
                  ? "Контрольный прогон без обхода"
                  : app.testProgress.stage === "screening"
                    ? "Быстрый отбор стратегий"
                    : app.testProgress.stage === "recheck"
                      ? "Перепроверка группы стратегий"
                      : app.testProgress.stage === "full"
                        ? "Полная проверка стратегий"
                        : app.testProgress.stage === "confirmation"
                          ? "Подтверждение лидеров"
                          : app.testProgress.stage === "finishing"
                            ? "Завершение теста"
                            : "Идёт тест"}
            </span>
            <span class="shrink-0 font-medium text-emerald-300">
              {Math.min(100, Math.max(0, app.testProgress.percent))}%
            </span>
          </div>
          <div
            class="h-2 overflow-hidden rounded-full bg-white/10"
            role="progressbar"
            aria-label="Выполнение теста"
            aria-valuemin="0"
            aria-valuemax="100"
            aria-valuenow={Math.min(100, Math.max(0, app.testProgress.percent))}
          >
            <div
              class="h-full rounded-full bg-emerald-400 transition-[width] duration-500"
              style={`width: ${Math.min(100, Math.max(0, app.testProgress.percent))}%`}
            ></div>
          </div>
          {#if app.testProgress.total > 0}
            <p class="text-xs text-slate-500">
              Стратегий на этапе: {app.testProgress.completed} из {app.testProgress.total}
            </p>
          {/if}
        </div>
      {/if}
      <button
        type="button"
        class="inline-flex shrink-0 cursor-pointer items-center gap-2 rounded-lg bg-red-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-red-500 disabled:cursor-not-allowed disabled:opacity-50"
        onclick={() => void cancelTest()}
        disabled={app.busy || app.stoppingTest || app.status === "offline"}
        title={app.stoppingTest
          ? "Останавливаем тест…"
          : app.busy
            ? "Сначала завершится текущая операция"
            : "Остановить тест и обход"}
      >
        <Loader2 size={16} class="animate-spin" /> Идет тест...
        <Square size={14} />
        {app.stoppingTest
          ? "Останавливаем тест…"
          : app.busy
            ? "Завершается другая операция…"
            : "Остановить тест и обход"}
      </button>
    {:else}
      <div class="flex flex-wrap gap-2">
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
          onclick={() => void runTest(undefined, false, true)}
          disabled={testControlsDisabled || quickCheckUnsupported}
          title={quickCheckUnsupported
            ? "Быстрая проверка появится после перезапуска OTD-Bypass.exe с новой службой"
            : "Только короткий скрининг всех стратегий без полного подтверждения лидеров. Кандидаты останутся неподтверждёнными, прежние подтверждённые результаты сохранятся, а watchdog сможет использовать кандидатов как резерв"}
        >
          <Zap size={16} /> Быстрая проверка
        </button>
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-50"
          onclick={() => void runTest()}
          disabled={testControlsDisabled}
          title="Обычный тест: быстрый отбор, затем полное подтверждение лидеров"
        >
          <FlaskConical size={16} /> Тестировать все
        </button>
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-50"
          onclick={() => void runTest(undefined, true)}
          disabled={testControlsDisabled || fullCheckUnsupported}
          title={fullCheckUnsupported
            ? "Полная проверка появится после перезапуска OTD-Bypass.exe с новой службой"
            : "Каждая стратегия по очереди пройдёт полный тест, без быстрого отбора и отсева. Займёт заметно больше времени"}
        >
          <ListChecks size={16} /> Полная проверка всех
        </button>
      </div>
    {/if}
  </section>

  {#if tested}
    <div
      class="flex items-center gap-3 rounded-xl border border-white/5 bg-slate-900/40 px-4 py-3"
    >
      <div class="flex-1">
        <div class="flex items-center justify-between text-xs">
          <span class="text-slate-400">Сохранённые результаты</span>
          <span class="font-medium text-slate-200">
            {passed} / {measured}{degraded ? ` · неполно ${degraded}` : ""}{unconfirmed ? ` · не подтверждено ${unconfirmed}` : ""}{invalid ? ` · не измерено ${invalid}` : ""}
          </span>
        </div>
        <div class="mt-2 h-1.5 overflow-hidden rounded-full bg-slate-800">
          <div
            class="h-full rounded-full bg-gradient-to-r from-emerald-500 to-sky-400 transition-all duration-500"
            style="width: {(passed / Math.max(measured, 1)) * 100}%"
          ></div>
        </div>
      </div>
      <Timer size={16} class="text-slate-500" />
    </div>
  {/if}

  {#if tested}
    <section
      class="rounded-xl border border-indigo-500/20 bg-indigo-500/[0.04] p-4"
    >
      <div class="flex items-start justify-between gap-4">
        <div class="flex min-w-0 items-start gap-3">
          <div
            class="grid h-9 w-9 shrink-0 place-items-center rounded-lg bg-indigo-500/15 text-indigo-300"
          >
            <Trophy size={18} />
          </div>
          <div class="min-w-0">
            <p class="text-[11px] font-medium uppercase tracking-wide text-indigo-300/70">
              Итог по результатам
            </p>
            <p class="mt-0.5 truncate text-sm font-semibold text-slate-100">
              {verdict?.strategy?.title ??
                (verdict?.source === "invalid"
                  ? "Тест не дал достоверного результата"
                  : verdict?.source === "degraded" ||
                      verdict?.source === "unconfirmed"
                    ? "Нет подтверждённой рабочей стратегии"
                    : "Рабочих стратегий нет")}
            </p>
            <p class="mt-1 text-xs leading-relaxed text-slate-300/80">
              {verdict?.reason ?? ""}
            </p>
          </div>
        </div>
        {#if verdict?.strategy}
          <button
            type="button"
            class="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
            onclick={() => void startBypass(verdict.strategy?.id ?? "")}
            disabled={testControlsDisabled || operationBusyReason() !== null}
            title={operationBusyReason() ??
              (isActualAdaptiveMix() ||
              app.desiredStrategyMode === "adaptive_mix"
                ? "Запустить эту стратегию как единую"
                : "Запустить единую стратегию")}
          >
            <Play size={13} /> {isActualAdaptiveMix() ||
            app.desiredStrategyMode === "adaptive_mix"
              ? "Переключить на единую стратегию"
              : verdict.source === "degraded" ||
                  verdict.source === "unconfirmed"
                ? "Запустить кандидата"
                : "Запустить лучшую"}
          </button>
        {/if}
      </div>

      <div
        class="mt-4 grid gap-2 {verdictGroupCount >= 5
          ? 'sm:grid-cols-5'
          : verdictGroupCount === 4
            ? 'sm:grid-cols-4'
            : verdictGroupCount === 3
              ? 'sm:grid-cols-3'
              : 'sm:grid-cols-2'}"
      >
        <div class="rounded-lg border border-emerald-500/15 bg-emerald-500/[0.05] p-3">
          <p class="text-[11px] font-medium text-emerald-300">
            Прошли · {working.length}
          </p>
          <div class="mt-1.5 flex flex-wrap gap-1">
            {#each working as preset (preset.id)}
              <span
                class="rounded-md border border-emerald-500/20 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-200"
              >
                {preset.title}
              </span>
            {:else}
              <span class="text-[11px] text-slate-500">
                {invalid && !measured
                  ? "не измерено"
                  : degradedList.length || unconfirmedList.length
                    ? "подтверждённых нет"
                    : "никто не прошел"}
              </span>
            {/each}
          </div>
        </div>
        {#if degradedList.length}
          <div class="rounded-lg border border-amber-500/15 bg-amber-500/[0.05] p-3">
            <p class="text-[11px] font-medium text-amber-300">
              Кандидаты неполного измерения · {degradedList.length}
            </p>
            <div class="mt-1.5 flex flex-wrap gap-1">
              {#each degradedList as preset (preset.id)}
                <span
                  class="rounded-md border border-amber-500/20 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200"
                >
                  {preset.title}
                </span>
              {/each}
            </div>
          </div>
        {/if}
        {#if unconfirmedList.length}
          <div class="rounded-lg border border-amber-500/15 bg-amber-500/[0.05] p-3">
            <p class="text-[11px] font-medium text-amber-300">
              Не подтверждены · {unconfirmedList.length}
            </p>
            <div class="mt-1.5 flex flex-wrap gap-1">
              {#each unconfirmedList as preset (preset.id)}
                <span
                  class="rounded-md border border-amber-500/20 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200"
                >
                  {preset.title}
                </span>
              {/each}
            </div>
          </div>
        {/if}
        <div class="rounded-lg border border-red-500/15 bg-red-500/[0.05] p-3">
          <p class="text-[11px] font-medium text-red-300">Не прошли · {failed.length}</p>
          <div class="mt-1.5 flex flex-wrap gap-1">
            {#each failed as preset (preset.id)}
              <span
                class="rounded-md border border-red-500/20 bg-red-500/10 px-1.5 py-0.5 text-[10px] text-red-200"
              >
                {preset.title}
              </span>
            {:else}
              <span class="text-[11px] text-slate-500">
                {invalid || degradedList.length || unconfirmedList.length
                  ? "измеренных провалов не было"
                  : "ошибок не было"}
              </span>
            {/each}
          </div>
        </div>
        {#if invalid}
          <div class="rounded-lg border border-amber-500/15 bg-amber-500/[0.05] p-3">
            <p class="text-[11px] font-medium text-amber-300">Не измерены · {invalid}</p>
            <div class="mt-1.5 flex flex-wrap gap-1">
              {#each invalidStrategies as preset (preset.id)}
                <span
                  class="rounded-md border border-amber-500/20 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200"
                >
                  {preset.title}
                </span>
              {/each}
            </div>
          </div>
        {/if}
      </div>

    </section>
  {/if}

  <AdaptiveMixPanel />

  {#if strategies.length === 0}
    <p
      class="rounded-xl border border-white/5 bg-slate-900/50 p-5 text-sm text-slate-400"
    >
      Стратегии появятся после загрузки manifest.json службой.
    </p>
  {:else}
    <section
      class="flex flex-wrap items-center gap-3 rounded-xl border border-indigo-500/20 bg-indigo-500/[0.04] p-4"
    >
      <div class="min-w-0 flex-1">
        <p class="flex items-center gap-2 text-sm font-medium text-slate-100">
          <ListChecks size={16} class="shrink-0 text-indigo-300" />
          Выборочная проверка
        </p>
        <p class="mt-1 text-xs leading-relaxed text-slate-400">
          {#if testRunning && testingStrategyCount !== null && testingStrategyCount > 0 && testingStrategyCount < strategies.length}
            Идёт выборочная проверка: {testingStrategyCount} из
            {strategies.length}. Итоги остальных стратегий — прежние.
          {:else if testRunning && (testingStrategyCount === null || testingStrategyCount === 0)}
            Идёт проверка стратегий; состав уточняется у службы. Итоги
            остальных стратегий — прежние.
          {:else if testRunning}
            Идёт проверка всех стратегий: {strategies.length} из
            {strategies.length}.
          {:else if app.testWinwsUnconfirmed}
            Предыдущий тест завершён, но смерть тестового winws2 не
            подтверждена. Новые тесты запрещены, пока оставшийся winws2 не
            остановится.
          {:else if selectiveProtocolUnknown}
            Служба ещё не ответила. Выборочная проверка станет доступна после
            подключения.
          {:else if selectiveUnsupported}
            Служба старой версии не умеет выборочную проверку. Перезапустите
            OTD-Bypass.exe, чтобы обновить службу.
          {:else if selectedCount === 0}
            Отметьте галочками стратегии, которые нужно перепроверить.
          {:else if selectedCount <= 5}
            Выбрано стратегий: {selectedCount}. Каждая сразу пройдёт полную
            проверку по очереди, без быстрого отбора.
          {:else}
            Выбрано стратегий: {selectedCount}. Сначала быстрый отбор только
            среди выбранных, затем полное подтверждение лидеров.
          {/if}
          Результаты остальных стратегий не пропадут.
        </p>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <button
          type="button"
          class="inline-flex cursor-pointer items-center rounded-lg bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-40"
          onclick={selectAll}
          disabled={testControlsDisabled ||
            selectiveUnsupported ||
            selectedCount === strategies.length}
        >
          Выбрать все
        </button>
        <button
          type="button"
          class="inline-flex cursor-pointer items-center rounded-lg bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-40"
          onclick={clearSelected}
          disabled={testRunning ||
            app.status === "testing" ||
            app.launchingTest ||
            app.testLaunchUncertain ||
            selectedCount === 0}
        >
          Сбросить
        </button>
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-40"
          onclick={() => void runTest(selectedIds)}
          disabled={testControlsDisabled ||
            selectiveUnsupported ||
            selectedCount === 0}
        >
          <FlaskConical size={13} />
          Проверить выбранные{selectedCount ? ` (${selectedCount})` : ""}
        </button>
      </div>
    </section>

    <div class="space-y-1.5">
      {#each strategies as preset (preset.id)}
        {@const result = app.results[preset.id]}
        {@const active = app.activeStrategy === preset.id}
        {@const recommended = isRecommended(preset)}
        {@const open = Boolean(expanded[preset.id])}
        {@const selectedForTest = Boolean(selected[preset.id])}
        {@const checking = isTestingStrategy(preset.id)}
        {@const mixGroups = mixGroupsForStrategy(preset.id)}
        {@const mixState = mixGroups[0]?.state ?? null}
        {@const singleActive =
          app.online &&
          app.actualStateKnown &&
          app.strategyMode === "single" &&
          active &&
          (app.status === "running" || app.status === "paused")}
        {@const inMix = mixGroups.length > 0}
        <article
          class="overflow-hidden rounded-xl border transition-colors {(singleActive &&
            app.status === 'running') ||
          mixState === 'running'
            ? 'border-emerald-500/30 bg-emerald-500/[0.04]'
            : singleActive || inMix
              ? 'border-indigo-500/30 bg-indigo-500/[0.04]'
              : selectedForTest
              ? 'border-indigo-500/30 bg-indigo-500/[0.04]'
              : 'border-white/5 bg-slate-900/60'}"
        >
          <div class="flex items-center gap-1 py-1 pr-2 pl-1.5">
            <label
              class="grid h-8 w-8 shrink-0 place-items-center rounded-lg transition-colors hover:bg-white/[0.03] {testRunning ||
              app.status === 'testing' ||
              app.launchingTest ||
              app.testLaunchUncertain ||
              selectiveUnsupported
                ? 'cursor-not-allowed'
                : 'cursor-pointer'}"
              title={selectedForTest
                ? "Убрать из выборочной проверки"
                : "Добавить в выборочную проверку"}
            >
              <input
                type="checkbox"
                class="h-4 w-4 cursor-pointer accent-indigo-500 disabled:cursor-not-allowed"
                checked={selectedForTest}
                onchange={(event) =>
                  toggleSelected(preset.id, event.currentTarget.checked)}
                disabled={testRunning ||
                  app.status === "testing" ||
                  app.launchingTest ||
                  app.testLaunchUncertain ||
                  selectiveUnsupported}
                aria-label={`Выбрать ${preset.title} для выборочной проверки`}
              />
            </label>
            <button
              type="button"
              class="flex min-w-0 flex-1 cursor-pointer items-center gap-2 rounded-lg px-1.5 py-1.5 text-left transition-colors hover:bg-white/[0.03]"
              onclick={() => toggle(preset.id)}
              aria-expanded={open}
              aria-controls={open ? `strategy-${preset.id}` : undefined}
              title={open ? "Свернуть подробности" : "Подробности стратегии"}
            >
              <ChevronDown
                size={14}
                class="shrink-0 text-slate-500 transition-transform {open
                  ? ''
                  : '-rotate-90'}"
              />
              <span class="truncate text-sm font-medium text-slate-100">
                {preset.title}
              </span>
              {#if singleActive}
                <span
                  class="shrink-0 rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300"
                >
                  {app.status === "paused" ? "на паузе" : "активна"}
                </span>
              {:else if inMix}
                <span
                  class="max-w-56 shrink-0 truncate rounded border border-indigo-500/30 bg-indigo-500/10 px-1.5 py-0.5 text-[10px] font-medium text-indigo-200"
                  title={`${mixState === "running" ? "В адаптивном миксе обслуживает" : mixState === "paused" ? "В адаптивном миксе на паузе обслуживает" : "В сохранённом составе адаптивного микса обслуживает"}: ${mixGroups.map((item) => item.label).join(", ")}`}
                >
                  {mixState === "running"
                    ? "в миксе"
                    : mixState === "paused"
                      ? "в миксе на паузе"
                      : "в сохранённом миксе"}: {mixGroups
                    .map((item) => item.label)
                    .join(", ")}
                </span>
              {/if}
              {#if recommended}
                <Sparkles size={12} class="shrink-0 text-indigo-400" />
              {/if}
              <span
                class="ml-auto flex shrink-0 items-center gap-1 text-[11px] font-medium {checking ||
                result?.invalid_reason ||
                outcomeIsDegraded(result) ||
                outcomeIsUnconfirmed(result)
                  ? 'text-amber-300'
                  : outcomeIsConfirmed(result)
                    ? 'text-emerald-400'
                    : result
                      ? 'text-red-400'
                      : 'text-slate-400'}"
              >
                {#if checking}
                  <Loader2 size={13} class="animate-spin" /> проверка
                {:else if result}
                  {#if result.invalid_reason}
                    <CircleDashed size={13} /> не измерена
                  {:else if outcomeIsDegraded(result) || outcomeIsUnconfirmed(result)}
                    <CircleDashed size={13} /> не подтверждена
                  {:else if outcomeIsConfirmed(result)}
                    <CheckCircle2 size={13} /> прошла
                  {:else}
                    <XCircle size={13} /> не прошла
                  {/if}
                {:else}
                  <CircleDashed size={13} /> не проверялась
                {/if}
              </span>
            </button>
            <button
              type="button"
              class="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40 {singleActive
                ? 'bg-emerald-500/10 text-emerald-300'
                : 'bg-slate-800 text-slate-200 hover:bg-slate-700'}"
              onclick={() => void startBypass(preset.id)}
              disabled={singleActive ||
                testControlsDisabled ||
                operationBusyReason() !== null}
              title={singleActive
                ? app.status === "paused"
                  ? "Эта единая стратегия сейчас на паузе"
                  : "Эта стратегия уже активна как единая"
                : (operationBusyReason() ??
                  (isActualAdaptiveMix()
                    ? "Запустить эту стратегию как единую вместо адаптивного микса"
                    : app.desiredStrategyMode === "adaptive_mix"
                      ? "Запустить эту стратегию как единую вместо выбранного адаптивного микса"
                      : "Запустить эту стратегию как единую"))}
            >
              <Play size={12} />
              {singleActive
                ? app.status === "paused"
                  ? "На паузе"
                  : "Активна"
                : isActualAdaptiveMix() ||
                    app.desiredStrategyMode === "adaptive_mix"
                  ? "Как единую"
                  : "Запустить"}
            </button>
          </div>

          {#if open}
            <div
              id={`strategy-${preset.id}`}
              role="region"
              aria-label={`Подробности стратегии ${preset.title}`}
              class="space-y-2 border-t border-white/5 px-3 py-2.5"
            >
              {#if preset.description}
                <p class="text-xs leading-relaxed text-slate-400">
                  {preset.description}
                </p>
              {/if}

              {#if preset.provider_asns.length}
                <div class="flex flex-wrap gap-1">
                  {#each preset.provider_asns as asn (asn)}
                    <span
                      class="rounded border border-white/5 bg-white/[0.03] px-1.5 py-0.5 font-mono text-[10px] text-slate-400"
                    >
                      {asn}
                    </span>
                  {/each}
                </div>
              {/if}

              {#if result}
                <div class="rounded-lg border border-white/5 bg-black/20 px-2.5 py-2">
                  <p
                    class="inline-flex items-center gap-1.5 text-[11px] font-medium {result.invalid_reason ||
                    outcomeIsDegraded(result) ||
                    outcomeIsUnconfirmed(result)
                      ? 'text-amber-300'
                      : outcomeIsConfirmed(result)
                        ? 'text-emerald-400'
                        : 'text-red-400'}"
                  >
                    {#if result.invalid_reason}
                      <CircleDashed size={13} /> Не измерена
                    {:else if outcomeIsDegraded(result)}
                      <CircleDashed size={13} /> Кандидат неполного измерения
                    {:else if outcomeIsUnconfirmed(result)}
                      <CircleDashed size={13} /> Не подтверждена
                    {:else if outcomeIsConfirmed(result)}
                      <CheckCircle2 size={13} /> Прошла
                    {:else}
                      <XCircle size={13} /> Не прошла
                    {/if}
                  </p>
                  <p class="mt-0.5 text-[11px] leading-relaxed text-slate-400">
                    {resultReason(result)}
                  </p>
                  {#if result.groups?.length}
                    <div class="mt-2 grid gap-1.5 sm:grid-cols-3">
                      {#each TEST_GROUPS as item (item.group)}
                        {@const groupResult = groupOutcomeFor(
                          result,
                          item.group,
                        )}
                        <div
                          class="rounded-md border border-white/5 bg-white/[0.03] px-2 py-1.5"
                        >
                          <p class="text-[10px] font-medium text-slate-400">
                            {item.label}
                          </p>
                          <p
                            class="mt-0.5 text-[11px] {outcomeVerdict(
                              groupResult,
                            ) === 'confirmed'
                              ? 'text-emerald-300'
                              : outcomeVerdict(groupResult) === 'degraded' ||
                                  outcomeVerdict(groupResult) ===
                                    'unconfirmed'
                                ? 'text-amber-300'
                                : outcomeVerdict(groupResult) === 'failed'
                                  ? 'text-red-300'
                                  : 'text-slate-500'}"
                          >
                            {groupResultText(groupResult)}
                          </p>
                        </div>
                      {/each}
                    </div>
                  {/if}
                </div>
              {/if}

              {#if preset.args.length}
                <details class="group">
                  <summary
                    class="flex cursor-pointer list-none items-center gap-1 text-[11px] text-slate-500 transition-colors hover:text-slate-300"
                  >
                    <ChevronDown
                      size={12}
                      class="transition-transform group-open:rotate-180"
                    />
                    Аргументы winws2.exe ({preset.args.length})
                  </summary>
                  <pre
                    class="mt-2 max-h-40 overflow-auto rounded-lg border border-white/5 bg-black/30 p-2.5 font-mono text-[10px] leading-relaxed whitespace-pre-wrap text-slate-400">{preset.args.join(
                      " ",
                    )}</pre>
                </details>
              {/if}
            </div>
          {/if}
        </article>
      {/each}
    </div>
  {/if}
</div>
