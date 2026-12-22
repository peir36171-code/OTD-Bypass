<script lang="ts">
  import { untrack } from "svelte";
  import {
    Power,
    Play,
    Pause,
    Square,
    FlaskConical,
    Radar,
    Clock3,
    Globe,
    ShieldCheck,
    ChevronRight,
    Activity,
    Zap,
    Loader2,
    AlertTriangle,
    Trophy,
    RefreshCw,
    ListPlus,
    Undo2,
  } from "@lucide/svelte";
  import StatusBadge from "./StatusBadge.svelte";
  import ServiceIcon from "./ServiceIcon.svelte";
  import StrategyModeSwitch from "./StrategyModeSwitch.svelte";
  import {
    app,
    activeMixGroups,
    activeStrategyTitle,
    adaptiveMixCandidate,
    adaptiveMixMissingGroups,
    formatUptime,
    isActualAdaptiveMix,
    mixGroupLabel,
    operationBusyReason,
    runTest,
    sniffDomains,
    sniffAndRefresh,
    openThroughBypass,
    addDomainNow,
    addDetectedDomains,
    previewDomains,
    applyDomains,
    rollbackDomains,
    startAdaptiveMix,
    startBypass,
    stopBypass,
    pauseBypass,
    resumeBypass,
    toggleBypass,
    outcomeIsConfirmed,
    outcomeIsDegraded,
    outcomeIsInvalid,
    outcomeIsUnconfirmed,
    strategyVerdict,
  } from "../store.svelte";
  import type { DomainSkip } from "../types";

  let { onNavigate }: { onNavigate?: (tab: string) => void } = $props();

  let selectedDomains = $state<string[]>([]);
  let manualDomain = $state("");

  // Фоновые фильтры меняют app.sniffed; сохраняем снятые пользователем галочки.
  const deselectedDomains = new Set<string>();
  $effect(() => {
    const current = [...app.sniffed];
    // Новый запуск сниффера начинается с пустого списка — старый выбор не актуален.
    if (!current.length) deselectedDomains.clear();
    const previous = untrack(() => selectedDomains);
    const next = previous.filter(
      (domain) => current.includes(domain) && !deselectedDomains.has(domain),
    );
    for (const domain of current) {
      if (!deselectedDomains.has(domain) && !next.includes(domain)) next.push(domain);
    }
    if (
      next.length !== previous.length ||
      next.some((domain, index) => domain !== previous[index])
    ) {
      selectedDomains = next;
    }
  });

  function toggleDomain(domain: string): void {
    if (selectedDomains.includes(domain)) {
      deselectedDomains.add(domain);
      selectedDomains = selectedDomains.filter((item) => item !== domain);
    } else {
      deselectedDomains.delete(domain);
      selectedDomains = [...selectedDomains, domain];
    }
  }

  function skipLabel(skip: DomainSkip): string {
    switch (skip.reason) {
      case "invalid":
        return `${skip.domain || "(пусто)"}: ${skip.detail}`;
      case "already_added":
        return `${skip.domain}: уже в списке`;
      case "too_many":
        return `ещё ${skip.count} домен(ов) сверх лимита`;
    }
  }

  const statusTitle: Record<string, string> = {
    offline: "Служба недоступна",
    stopped: "Обход выключен",
    running: "Обход включен",
    paused: "Обход на паузе",
    testing: "Проверяем стратегии",
  };

  // Home не рекомендует провайдерскую стратегию поверх измеренного вердикта:
  // confirmed выше degraded, degraded выше неизмеренной, а unconfirmed не
  // поднимается выше неизмеренной и показывается кандидатом только с
  // оговоркой вердикта при успешных пробах.
  let recommended = $derived(strategyVerdict()?.strategy ?? null);
  let mixGroups = $derived(activeMixGroups());
  let mixCandidate = $derived(adaptiveMixCandidate());
  let mixMissing = $derived(adaptiveMixMissingGroups());
  // Причина, по которой включение при остановленном обходе недоступно именно
  // в желаемом адаптивном режиме. Пауза, продолжение и остановка от смены
  // режима не зависят и этой причиной не блокируются.
  let operationReason = $derived(operationBusyReason());
  let adaptiveStartBlockedReason = $derived.by((): string | null => {
    if (app.desiredStrategyMode !== "adaptive_mix" || app.status !== "stopped") {
      return null;
    }
    if (operationReason) return operationReason;
    if (app.protocolVersion < 19) {
      return "Адаптивный микс появится после перезапуска OTD-Bypass.exe с новой службой протокола 19.";
    }
    if (!mixCandidate) {
      return `Не хватает стратегии для групп: ${mixMissing.map(mixGroupLabel).join(", ")}. Запустите тест стратегий — он измерит все группы.`;
    }
    return null;
  });
  let powerBlockedReason = $derived.by((): string | null => {
    if (!app.online || app.status === "offline") return "Служба недоступна.";
    if (app.status === "running" || app.status === "testing") {
      return operationBusyReason(false, true);
    }
    return adaptiveStartBlockedReason ?? operationReason;
  });
  let powerDisabled = $derived(powerBlockedReason !== null);
  let powerLabel = $derived(
    app.status === "running"
      ? "Остановить обход"
      : app.status === "paused"
        ? "Продолжить обход"
        : app.desiredStrategyMode === "adaptive_mix"
          ? "Включить адаптивный микс"
          : "Включить обход",
  );

  let subtitle = $derived.by(() => {
    switch (app.status) {
      case "running":
        if (isActualAdaptiveMix()) {
          return app.pauseReason === "anticheat" && app.pauseMode === "udp"
            ? "Адаптивный микс · из-за античита сняты UDP-блоки; TCP-обход продолжает работать."
            : `Адаптивный микс · работает ${formatUptime(app.uptime)}`;
        }
        return app.pauseReason === "anticheat" && app.pauseMode === "udp"
          ? "Из-за античита сняты UDP-блоки; TCP-обход продолжает работать."
          : `${activeStrategyTitle() ?? "Стратегия активна"} · работает ${formatUptime(app.uptime)}`;
      case "paused":
        if (isActualAdaptiveMix()) {
          return app.pauseReason === "anticheat"
            ? "Адаптивный микс приостановлен из-за запущенного античита."
            : "Адаптивный микс приостановлен вручную.";
        }
        return app.pauseReason === "anticheat"
          ? "Обход приостановлен из-за запущенного античита."
          : "Обход приостановлен вручную.";
      case "testing":
        return "Проверяем доступность YouTube, Discord и медиа-целей.";
      case "stopped":
        return isActualAdaptiveMix()
          ? "Сохранённый адаптивный микс можно запустить снова."
          : "Включите обход, чтобы вернуть YouTube, Discord и другие сервисы.";
      default:
        return "Запустите службу OTD-Bypass, чтобы управлять обходом.";
    }
  });

  let verdict = $derived(strategyVerdict());
  // Счётчики описывают только текущий манифест: stale-результат удалённой
  // стратегии не должен создавать пройденные/degraded/invalid итоги.
  let manifestResults = $derived(
    (app.manifest?.strategies ?? []).flatMap((preset) => {
      const result = app.results[preset.id];
      return result ? [result] : [];
    }),
  );
  let tested = $derived(manifestResults.length);
  let passed = $derived(manifestResults.filter(outcomeIsConfirmed).length);
  let degraded = $derived(manifestResults.filter(outcomeIsDegraded).length);
  let unconfirmed = $derived(
    manifestResults.filter(outcomeIsUnconfirmed).length,
  );
  let invalid = $derived(manifestResults.filter(outcomeIsInvalid).length);
  let measured = $derived(tested - invalid);
  let services = $derived(app.manifest?.services ?? []);
</script>

<div class="space-y-5">
  <section
    class="relative overflow-hidden rounded-2xl border border-white/5 bg-gradient-to-br from-slate-900 via-slate-900 to-indigo-950/50 p-6"
  >
    <div
      class="pointer-events-none absolute -top-24 -right-20 h-64 w-64 rounded-full bg-indigo-500/10 blur-3xl"
    ></div>
    <div
      class="pointer-events-none absolute -bottom-24 left-1/3 h-48 w-48 rounded-full bg-emerald-500/5 blur-3xl"
    ></div>

    <div class="relative flex items-center justify-between gap-6">
      <div class="min-w-0">
        <StatusBadge />
        <h1 class="mt-3 text-2xl font-semibold tracking-tight text-slate-100">
          {statusTitle[app.testing ? "testing" : app.status]}
        </h1>
        <p class="mt-1.5 max-w-md text-sm leading-relaxed text-slate-400">
          {app.testing
            ? "Проверяем доступность YouTube, Discord и медиа-целей."
            : subtitle}
        </p>

        <div class="mt-4">
          <StrategyModeSwitch />
        </div>

        {#if isActualAdaptiveMix()}
          <div class="mt-3 flex flex-wrap items-center gap-1.5 text-[11px]">
            {#if app.mixSelection}
              {#each mixGroups as item (item.group)}
                <span
                  class="inline-flex max-w-full items-center gap-1 rounded-lg border border-indigo-500/20 bg-indigo-500/[0.07] px-2 py-1 text-indigo-200"
                  title={`${item.label}: ${item.strategyTitle ?? "состав уточняется"}`}
                >
                  <span class="shrink-0 text-indigo-300/70">{item.label}:</span>
                  <span class="truncate font-medium">
                    {item.strategyTitle ?? "состав уточняется"}
                  </span>
                </span>
              {/each}
            {:else}
              <span
                class="inline-flex items-center rounded-lg border border-amber-500/20 bg-amber-500/[0.07] px-2 py-1 text-amber-200"
              >
                Адаптивный микс: состав уточняется у службы
              </span>
            {/if}
          </div>
        {/if}

        <div class="mt-4 flex flex-wrap items-center gap-2 text-xs">
          {#if app.provider}
            <span
              class="inline-flex items-center gap-1.5 rounded-lg border border-white/5 bg-white/[0.03] px-2.5 py-1.5 text-slate-300"
            >
              <Globe size={13} class="text-indigo-400" />
              {app.provider.name}
              <span class="text-slate-500">{app.provider.asn}</span>
            </span>
          {/if}
          {#if app.region}
            <span
              class="inline-flex items-center gap-1.5 rounded-lg border border-white/5 bg-white/[0.03] px-2.5 py-1.5 text-slate-300"
            >
              <Activity size={13} class="text-sky-400" />
              {app.region}
            </span>
          {/if}
          {#if app.rulesVersion}
            <span
              class="inline-flex items-center gap-1.5 rounded-lg border border-white/5 bg-white/[0.03] px-2.5 py-1.5 text-slate-300"
            >
              <ShieldCheck size={13} class="text-emerald-400" />
              правила {app.rulesVersion}
            </span>
          {/if}
        </div>
      </div>

      <button
        type="button"
        class="group relative grid h-28 w-28 shrink-0 cursor-pointer place-items-center rounded-full border transition-all duration-300 disabled:cursor-not-allowed disabled:opacity-60 {app.status ===
        'running'
          ? 'border-emerald-400/30 bg-emerald-500/10 hover:bg-emerald-500/15'
          : app.status === 'paused'
            ? 'border-amber-400/30 bg-amber-500/10 hover:bg-amber-500/15'
            : 'border-white/10 bg-white/[0.03] hover:bg-white/[0.06]'}"
        onclick={() => void toggleBypass()}
        disabled={powerDisabled}
        aria-label={powerLabel}
        title={powerBlockedReason ?? powerLabel}
      >
        <span
          class="absolute inset-2 rounded-full border border-dashed transition-colors {app.status ===
          'running'
            ? 'border-emerald-400/20'
            : 'border-white/5'}"
        ></span>
        {#if app.busy}
          <Loader2 size={34} class="animate-spin text-slate-300" />
        {:else}
          <Power
            size={36}
            class={app.status === "running"
              ? "text-emerald-400"
              : app.status === "paused"
                ? "text-amber-400"
                : "text-slate-300"}
          />
        {/if}
      </button>
    </div>

    <div class="relative mt-5 flex flex-wrap gap-2">
      {#if app.testing || app.status === "testing"}
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-slate-800 px-3 py-2 text-sm text-slate-200 transition-colors hover:bg-slate-700 disabled:opacity-50"
          onclick={() => void stopBypass()}
          disabled={app.busy || app.status === "offline"}
          title={app.stoppingTest
            ? "Останавливаем тест…"
            : app.status === "offline"
              ? "Служба недоступна"
              : app.busy
                ? "Сначала завершится текущая операция"
                : "Остановить тест и обход"}
        >
          <Square size={15} />
          {app.stoppingTest
            ? "Останавливаем тест…"
            : app.busy
              ? "Завершается другая операция…"
              : "Остановить тест и обход"}
        </button>
      {:else if app.status === "running"}
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-slate-800 px-3 py-2 text-sm text-slate-200 transition-colors hover:bg-slate-700"
          onclick={() => void pauseBypass()}
          disabled={operationReason !== null}
          title={operationReason ?? "Пауза"}
        >
          <Pause size={15} /> Пауза
        </button>
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-slate-800 px-3 py-2 text-sm text-slate-200 transition-colors hover:bg-slate-700"
          onclick={() => void stopBypass()}
          disabled={operationBusyReason(false, true) !== null}
          title={operationBusyReason(false, true) ?? "Остановить"}
        >
          <Square size={15} /> Остановить
        </button>
      {:else if app.status === "paused"}
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-sm font-medium text-white transition-colors hover:bg-emerald-500"
          onclick={() => void resumeBypass()}
          disabled={operationReason !== null}
          title={operationReason ?? "Продолжить"}
        >
          <Play size={15} /> Продолжить
        </button>
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-slate-800 px-3 py-2 text-sm text-slate-200 transition-colors hover:bg-slate-700"
          onclick={() => void stopBypass()}
          disabled={operationBusyReason(false, true) !== null}
          title={operationBusyReason(false, true) ?? "Остановить"}
        >
          <Square size={15} /> Остановить
        </button>
      {:else if app.status !== "offline"}
        {#if app.desiredStrategyMode === "adaptive_mix"}
          <button
            type="button"
            class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-sm font-medium text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-50"
            onclick={() => void startAdaptiveMix()}
            disabled={adaptiveStartBlockedReason !== null}
            title={adaptiveStartBlockedReason ?? "Включить адаптивный микс"}
          >
            <Zap size={15} />
            Включить адаптивный микс
          </button>
        {:else}
          <button
            type="button"
            class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-sm font-medium text-white transition-colors hover:bg-emerald-500 disabled:opacity-50"
            onclick={() => recommended && void startBypass(recommended.id)}
            disabled={operationReason !== null || !recommended}
            title={operationReason ??
              (isActualAdaptiveMix()
                ? "Переключить на единую стратегию"
                : "Включить единую стратегию")}
          >
            <Zap size={15} />
            {isActualAdaptiveMix() ? "Переключить на единую" : "Включить единую"}{recommended
              ? `: ${recommended.title}`
              : ""}
          </button>
        {/if}
      {/if}

      {#if adaptiveStartBlockedReason}
        <p class="w-full text-xs leading-relaxed text-amber-300/80">
          {adaptiveStartBlockedReason}
        </p>
      {/if}

      <button
        type="button"
        class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/5 bg-white/[0.03] px-3 py-2 text-sm text-slate-300 transition-colors hover:bg-white/[0.06] disabled:opacity-50"
        onclick={() => void runTest()}
        disabled={app.testing ||
          app.status === "testing" ||
          app.status === "offline" ||
          app.busy ||
          app.openingLink ||
          app.domainBusy ||
          app.userListsBusy ||
          app.togglingService !== null ||
          app.sniffing}
      >
        {#if app.testing}
          <Loader2 size={15} class="animate-spin" /> Тестируем...
        {:else}
          <FlaskConical size={15} /> Тест стратегий
        {/if}
      </button>

      <button
        type="button"
        class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/5 bg-white/[0.03] px-3 py-2 text-sm text-slate-300 transition-colors hover:bg-white/[0.06] disabled:opacity-50"
        onclick={() => void sniffDomains()}
        disabled={app.sniffing || app.testing || app.status === "offline" || app.status === "testing"}
      >
        {#if app.sniffing}
          <Loader2 size={15} class="animate-spin" /> Слушаем 10 с...
        {:else}
          <Radar size={15} /> Сбойные домены
        {/if}
      </button>
    </div>

    <div class="mt-4 flex flex-wrap items-center gap-2 border-t border-white/5 pt-4">
      <label class="flex min-w-[240px] flex-1 items-center gap-2">
        <Globe size={15} class="shrink-0 text-slate-500" />
        <input
          type="url"
          bind:value={app.pageUrl}
          aria-label="Адрес проблемной страницы"
          placeholder="https://example.com — адрес проблемной страницы"
          class="w-full rounded-lg border border-white/5 bg-slate-900/70 px-3 py-2 text-sm text-slate-200 outline-none placeholder:text-slate-600 focus:border-emerald-500/40"
        />
      </label>
      <button
        type="button"
        class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-emerald-500/20 bg-emerald-500/10 px-3 py-2 text-sm text-emerald-200 transition-colors hover:bg-emerald-500/15 disabled:opacity-50"
        onclick={() => void sniffAndRefresh(app.pageUrl)}
        disabled={app.sniffing ||
          app.openingLink ||
          app.domainBusy ||
          app.testing ||
          app.status === "offline"}
      >
        <RefreshCw size={15} /> Обновить и найти
      </button>
      {#if app.pageUrl.trim()}
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/5 bg-white/[0.03] px-3 py-2 text-sm text-slate-300 transition-colors hover:bg-white/[0.06]"
          onclick={() => void openThroughBypass(app.pageUrl)}
        disabled={app.openingLink ||
          app.domainBusy ||
          app.testing ||
          app.status === "offline"}
      >
        {#if app.openingLink}
          <Loader2 size={15} class="animate-spin" /> Открываем...
        {:else}
          <Globe size={15} /> Открыть через обход
        {/if}
      </button>
      {/if}
    </div>
    <p class="mt-2 text-xs text-slate-500">
      «Обновить и найти» и «Открыть через обход» включают обход, добавляют хост ссылки в
      список и открывают страницу. Сниффер слушает 10 с и предлагает дополнительные домены.
    </p>
  </section>

  {#if verdict}
    <section
      class="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-indigo-500/20 bg-indigo-500/[0.04] p-4"
    >
      <div class="flex min-w-0 items-start gap-3">
        <div
          class="grid h-9 w-9 shrink-0 place-items-center rounded-lg bg-indigo-500/15 text-indigo-300"
        >
          <Trophy size={18} />
        </div>
        <div class="min-w-0">
          <p class="text-[11px] uppercase tracking-wide text-indigo-300/70">
            Какую стратегию выбрать
          </p>
          <p class="mt-0.5 text-sm font-semibold text-slate-100">
            {verdict.strategy?.title ??
              (verdict.source === "invalid"
                ? "Тест не дал достоверного результата"
                : verdict.source === "degraded" ||
                    verdict.source === "unconfirmed"
                  ? "Нет подтверждённой рабочей стратегии"
                  : "Нет рабочей стратегии")}
          </p>
          <p class="mt-1 max-w-xl text-xs leading-relaxed text-slate-400">
            {verdict.reason}
          </p>
        </div>
      </div>
      {#if verdict.strategy}
        <button
          type="button"
          class="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
          onclick={() => void startBypass(verdict.strategy?.id ?? "")}
          disabled={operationReason !== null || app.status === "offline"}
          title={operationReason ??
            (app.status === "offline"
              ? "Служба недоступна"
              : isActualAdaptiveMix() ||
                  app.desiredStrategyMode === "adaptive_mix"
                ? "Запустить эту стратегию как единую"
                : "Включить единую стратегию")}
        >
          <Zap size={14} /> {isActualAdaptiveMix() ||
          app.desiredStrategyMode === "adaptive_mix"
            ? "Переключить на единую стратегию"
            : verdict.source === "degraded" || verdict.source === "unconfirmed"
              ? "Включить кандидата"
              : "Включить"}
        </button>
      {/if}
    </section>
  {/if}

  {#if app.pauseReason === "anticheat" && app.status !== "offline"}
    <div
      class="flex items-start gap-3 rounded-xl border border-amber-500/20 bg-amber-500/[0.06] p-4"
    >
      <AlertTriangle size={18} class="mt-0.5 shrink-0 text-amber-400" />
      <div>
        <p class="text-sm font-medium text-amber-200">
          {app.pauseMode === "udp"
            ? "Античит: UDP-блоки сняты"
            : "Обход приостановлен из-за античита"}
        </p>
        <p class="mt-0.5 text-xs leading-relaxed text-amber-200/60">
          {app.pauseMode === "udp"
            ? "TCP-обход продолжает работать, UDP/QUIC-блоки стратегии отключены. После закрытия античита вернётся полная стратегия."
            : "Так игра не примет изменения трафика за читерство. После закрытия античита обход включится автоматически."}
        </p>
      </div>
    </div>
  {/if}

  <div class="grid grid-cols-3 gap-3">
    <div class="rounded-xl border border-white/5 bg-slate-900/60 p-4">
      <div class="flex items-center gap-2 text-slate-400">
        <Globe size={15} class="text-indigo-400" />
        <span class="text-xs font-medium">Провайдер</span>
      </div>
      <p class="mt-2 truncate text-sm font-medium text-slate-100">
        {app.provider?.name ?? "Определяется"}
      </p>
      <p class="text-xs text-slate-500">{app.provider?.asn ?? "ASN не найден"}</p>
    </div>

    <div class="rounded-xl border border-white/5 bg-slate-900/60 p-4">
      <div class="flex items-center gap-2 text-slate-400">
        <Clock3 size={15} class="text-sky-400" />
        <span class="text-xs font-medium">Аптайм службы</span>
      </div>
      <p class="mt-2 text-sm font-medium text-slate-100">
        {app.online ? formatUptime(app.uptime) : "—"}
      </p>
      <p class="text-xs text-slate-500">
        Watchdog каждые {app.watchdog?.check_interval_secs ?? 2} с
      </p>
    </div>

    <button
      type="button"
      class="cursor-pointer rounded-xl border border-white/5 bg-slate-900/60 p-4 text-left transition-colors hover:border-indigo-500/20 hover:bg-slate-900"
      onclick={() => onNavigate?.("test")}
    >
      <div class="flex items-center gap-2 text-slate-400">
        <FlaskConical size={15} class="text-emerald-400" />
        <span class="text-xs font-medium">Тест стратегий</span>
      </div>
      <p class="mt-2 text-sm font-medium text-slate-100">
        {tested
          ? measured
            ? `подтверждено ${passed} из ${measured} измеренных${degraded ? `; ${degraded} неполно` : ""}${unconfirmed ? `; ${unconfirmed} не подтверждены` : ""}${invalid ? `; ${invalid} не измерены` : ""}`
            : `Не измерено ${invalid} из ${tested}`
          : "Еще не запускался"}
      </p>
      <p class="flex items-center gap-0.5 text-xs text-slate-500">
        Открыть результаты <ChevronRight size={12} />
      </p>
    </button>
  </div>

  {#if services.length}
    <section>
      <div class="mb-2 flex items-center justify-between">
        <h2 class="text-sm font-semibold text-slate-200">Сервисы под обходом</h2>
        <button
          type="button"
          class="flex cursor-pointer items-center gap-0.5 text-xs text-indigo-400 transition-colors hover:text-indigo-300"
          onclick={() => onNavigate?.("services")}
        >
          Все сервисы <ChevronRight size={13} />
        </button>
      </div>
      <div class="grid grid-cols-3 gap-2">
        {#each services.slice(0, 6) as service (service.id)}
          <div
            class="flex items-center gap-2.5 rounded-xl border border-white/5 bg-slate-900/60 p-3"
          >
            <div
              class="grid h-8 w-8 shrink-0 place-items-center rounded-lg bg-indigo-500/10 text-indigo-300"
            >
              <ServiceIcon name={service.icon} size={16} />
            </div>
            <div class="min-w-0">
              <p class="truncate text-xs font-medium text-slate-200">
                {service.title}
              </p>
              <p class="truncate text-[11px] text-slate-500">
                {service.domains.length} доменов
              </p>
            </div>
          </div>
        {/each}
        {#if app.userDomains.length}
          <button
            type="button"
            class="flex items-center gap-2.5 rounded-xl border border-emerald-500/20 bg-emerald-500/[0.06] p-3 text-left transition-colors hover:bg-emerald-500/10"
            onclick={() => onNavigate?.("services")}
          >
            <div
              class="grid h-8 w-8 shrink-0 place-items-center rounded-lg bg-emerald-500/10 text-emerald-300"
            >
              <Globe size={16} />
            </div>
            <div class="min-w-0">
              <p class="truncate text-xs font-medium text-emerald-200">
                Ваши домены
              </p>
              <p class="truncate text-[11px] text-emerald-200/60">
                {app.userDomains.length} в обходе
              </p>
            </div>
          </button>
        {/if}
      </div>
    </section>
  {/if}

  {#if app.sniffed.length || app.domainPlan || app.domainApplied || app.userDomains.length}
    <section
      class="rounded-xl border border-amber-500/20 bg-amber-500/[0.04] p-4"
    >
      <div class="flex flex-wrap items-center gap-2">
        <Radar size={15} class="text-amber-400" />
        <h2 class="text-sm font-semibold text-amber-200">
          {app.sniffed.length ? "Найденные домены" : "Домены в обходе"}
        </h2>
        <button
          type="button"
          class="ml-auto cursor-pointer text-[11px] text-amber-200/60 underline-offset-2 transition-colors hover:text-amber-200 hover:underline"
          onclick={() => onNavigate?.("failed")}
        >
          Журнал сбоев →
        </button>
      </div>

      {#if app.userDomains.length}
        <div
          class="mt-3 rounded-lg border border-white/5 bg-slate-900/40 p-3 text-xs text-slate-300"
        >
          <p class="font-medium text-slate-200">
            Сейчас в списке обхода: {app.userDomains.length}
          </p>
          <div class="mt-1 flex flex-wrap gap-1">
            {#each app.userDomains.slice(0, 12) as domain (domain)}
              <span
                class="rounded border border-emerald-400/20 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[11px] text-emerald-200"
              >
                {domain.replace(/^\^/, "")}
              </span>
            {/each}
            {#if app.userDomains.length > 12}
              <span class="text-slate-500">и ещё {app.userDomains.length - 12}</span>
            {/if}
          </div>
        </div>
      {/if}

      {#if app.sniffed.length}
        <p class="mt-2 text-xs text-amber-200/60">
          Отметьте домены для обхода — обычно достаточно всех.
        </p>
        <div class="mt-2 flex flex-wrap gap-1.5">
          {#each app.sniffed as domain (domain)}
            <button
              type="button"
              onclick={() => toggleDomain(domain)}
              aria-pressed={selectedDomains.includes(domain)}
              class={`rounded-md border px-2 py-0.5 font-mono text-[11px] transition-colors ${
                selectedDomains.includes(domain)
                  ? "border-emerald-400/40 bg-emerald-500/15 text-emerald-200"
                  : "border-amber-500/20 bg-amber-500/10 text-amber-200/60"
              }`}
            >
              {domain}
            </button>
          {/each}
        </div>
        <div class="mt-2 flex flex-wrap gap-2">
          <button
            type="button"
            class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-600 px-2.5 py-1.5 text-xs font-medium text-white transition-colors hover:bg-emerald-500 disabled:opacity-50"
            onclick={() => void addDetectedDomains(app.sniffed)}
            disabled={app.testing || app.domainBusy || app.openingLink || app.busy || app.status === "offline"}
          >
            <ListPlus size={13} /> Добавить все найденные
          </button>
        </div>
      {/if}

      {#if app.domainPlan}
        <div
          class="mt-3 rounded-lg border border-white/5 bg-slate-900/40 p-3 text-xs text-slate-300"
        >
          <p class="font-medium text-amber-200">План добавления</p>
          {#if app.domainPlan.to_add.length}
            <p class="mt-1">
              Будут добавлены: {app.domainPlan.to_add.join(", ")}
            </p>
          {:else}
            <p class="mt-1">Добавлять нечего — домены уже в списке.</p>
          {/if}
          {#if app.domainPlan.to_remove_from_exclude.length}
            <p class="mt-1">
              Убраны из исключений:
              {app.domainPlan.to_remove_from_exclude.join(", ")}
            </p>
          {/if}
          {#each app.domainPlan.skipped as skip, index (`${skip.reason}:${index}`)}
            <p class="mt-1 text-slate-500">Пропущено: {skipLabel(skip)}</p>
          {/each}
          {#each app.domainPlan.warnings as warning, index (`${warning}:${index}`)}
            <p class="mt-1 text-amber-300">{warning}</p>
          {/each}
        </div>
      {/if}

      {#if app.domainApplied}
        <div
          class="mt-3 rounded-lg border border-emerald-500/20 bg-emerald-500/[0.06] p-3 text-xs text-emerald-200"
        >
          {app.domainApplied.added.length
            ? `Добавлено ${app.domainApplied.added.length} домен(ов).`
            : "Правка пользовательских списков сохранена."}
          {app.domainApplied.restarted
            ? "Обход перезапущен."
            : "Обход не был запущен — список подхватится при старте."}
        </div>
      {/if}

      <div class="mt-3 flex flex-wrap gap-2">
        {#if !app.domainPlan}
          <button
            type="button"
            class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-sm font-medium text-white transition-colors hover:bg-emerald-500 disabled:opacity-50"
            onclick={() => void previewDomains(selectedDomains)}
            disabled={!selectedDomains.length || app.testing || app.domainBusy || app.openingLink || app.busy || app.status === "offline"}
          >
            <ListPlus size={15} /> Добавить в обход
          </button>
        {:else if app.domainPlan}
          <button
            type="button"
            class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-sm font-medium text-white transition-colors hover:bg-emerald-500 disabled:opacity-50"
            onclick={() => void applyDomains()}
            disabled={!app.domainPlan.to_add.length || app.testing || app.domainBusy || app.openingLink || app.busy}
          >
            <ShieldCheck size={15} /> Подтвердить
          </button>
        {/if}
        {#if app.domainApplied}
          <button
            type="button"
            class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/5 bg-white/[0.03] px-3 py-2 text-sm text-slate-300 transition-colors hover:bg-white/[0.06] disabled:opacity-50"
            onclick={() => void rollbackDomains()}
            disabled={app.testing || app.domainBusy || app.openingLink || app.busy || app.userListsDirty}
            title={app.userListsDirty ? "Сначала сохраните правку списков" : undefined}
          >
            <Undo2 size={15} /> Откатить
          </button>
        {/if}
      </div>
      <div class="mt-4 flex flex-wrap items-center gap-2 border-t border-white/5 pt-3">
        <input
          type="text"
          bind:value={manualDomain}
          aria-label="Домен или ссылка для добавления в обход"
          placeholder=" example.com или https://site.ru/path"
          class="min-w-[220px] flex-1 rounded-lg border border-white/5 bg-slate-900/70 px-3 py-2 text-sm text-slate-200 outline-none placeholder:text-slate-600 focus:border-emerald-500/40"
        />
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-sm font-medium text-white transition-colors hover:bg-emerald-500 disabled:opacity-50"
          onclick={() => {
            void addDomainNow(manualDomain).then((result) => {
              if (result !== "failed") manualDomain = "";
            });
          }}
          disabled={!manualDomain.trim() || app.testing || app.launchingTest || app.status === "testing" || app.domainBusy || app.openingLink || app.busy || app.status === "offline"}
        >
          <ListPlus size={15} /> Добавить сразу
        </button>
      </div>
      <p class="mt-2 text-xs text-amber-200/50">
        Можно вставить ссылку целиком — хост из неё добавится в обход. Если домен не помог —
        выберите другую стратегию; «Откатить» вернёт списки.
      </p>
    </section>
  {/if}
</div>
