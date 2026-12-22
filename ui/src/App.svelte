<script lang="ts">
  import {
    House,
    FlaskConical,
    Layers,
    Send,
    Settings,
    WifiOff,
    RefreshCw,
    Loader2,
    Download,
    Link2,
    X,
    TriangleAlert,
  } from "@lucide/svelte";
  import logo from "./assets/logo.png";
  import Home from "./lib/Home.svelte";
  import TestView from "./lib/TestView.svelte";
  import ServicesView from "./lib/ServicesView.svelte";
  import FailedDomainsView from "./lib/FailedDomainsView.svelte";
  import SettingsView from "./lib/SettingsView.svelte";
  import TelegramProxySettings from "./lib/TelegramProxySettings.svelte";
  import Toasts from "./lib/Toasts.svelte";
  import StatusBadge from "./lib/StatusBadge.svelte";
  import {
    app,
    dismissClipboardHint,
    init,
    openClipboardLink,
    refreshAll,
    statusLabel,
  } from "./store.svelte";

  type Tab = "home" | "test" | "services" | "failed" | "telegram" | "settings";

  const nav: Array<{
    id: Tab;
    label: string;
    hint: string;
    icon: typeof House;
  }> = [
    { id: "home", label: "Главная", hint: "Статус и запуск", icon: House },
    { id: "test", label: "Тест", hint: "Проверка стратегий", icon: FlaskConical },
    { id: "services", label: "Сервисы", hint: "Что в обходе", icon: Layers },
    {
      id: "failed",
      label: "Сбойные домены",
      hint: "Журнал ошибок",
      icon: TriangleAlert,
    },
    { id: "telegram", label: "Telegram", hint: "Прокси для Desktop", icon: Send },
    { id: "settings", label: "Настройки", hint: "Основные параметры", icon: Settings },
  ];

  type SettingsTab = "main" | "bypass" | "interface" | "app";

  let tab = $state<Tab>("home");
  let settingsTab = $state<SettingsTab>("main");
  let retrying = $state(false);

  async function retry(): Promise<void> {
    retrying = true;
    try {
      await refreshAll();
    } finally {
      retrying = false;
    }
  }

  $effect(() => {
    void init();
  });
</script>

<div class="flex h-screen overflow-hidden bg-[#11141c] text-slate-200">
  <aside
    class="flex w-56 shrink-0 flex-col border-r border-white/5 bg-[#0d1017]"
  >
    <div class="flex items-center gap-2.5 px-4 pt-5 pb-4">
      <img
        src={logo}
        alt="OTD-Bypass"
        class="h-9 w-9 shrink-0 rounded-xl object-cover shadow-lg shadow-indigo-500/20"
      />
      <div class="min-w-0">
        <p class="truncate text-sm font-semibold tracking-tight text-slate-100">
          OTD-Bypass
        </p>
        <p class="text-[11px] text-slate-500">обход блокировок</p>
      </div>
    </div>

    <nav class="flex-1 space-y-0.5 px-2">
      {#each nav as item (item.id)}
        {@const active = tab === item.id}
        {@const Icon = item.icon}
        <button
          type="button"
          class="group flex w-full cursor-pointer items-center gap-2.5 rounded-lg px-3 py-2.5 text-left transition-colors {active
            ? 'bg-indigo-500/10 text-indigo-200'
            : 'text-slate-400 hover:bg-white/[0.03] hover:text-slate-200'}"
          onclick={() => (tab = item.id)}
        >
          <Icon
            size={17}
            class={active ? "text-indigo-400" : "text-slate-500 group-hover:text-slate-300"}
          />
          <span class="min-w-0 flex-1">
            <span class="block truncate text-[13px] font-medium">
              {item.label}
            </span>
            <span class="block truncate text-[10px] text-slate-600">
              {#if item.id === "failed" && app.failedDomains.length}
                {app.failedDomains.length} в журнале
              {:else}
                {item.hint}
              {/if}
            </span>
          </span>
          {#if item.id === "test" && app.testing}
            {#if app.testProgress && (app.testRunId === null || app.testProgressRunId === app.testRunId)}
              <span class="shrink-0 text-[11px] font-medium text-emerald-400">
                {Math.min(100, Math.max(0, app.testProgress.percent))}%
              </span>
            {:else}
              <Loader2 size={13} class="shrink-0 animate-spin text-emerald-400" />
            {/if}
          {/if}
        </button>
      {/each}

      {#if app.update?.release || app.update?.rules_update}
        {@const rules = app.update.rules_update}
        {@const release = app.update.release}
        <button
          type="button"
          class="mt-2 flex w-full cursor-pointer items-start gap-2.5 rounded-lg border border-emerald-500/20 bg-emerald-500/[0.07] px-3 py-2.5 text-left transition-colors hover:bg-emerald-500/[0.12]"
          onclick={() => {
            settingsTab = "main";
            tab = "settings";
          }}
          title="Открыть раздел обновлений"
        >
          <Download size={15} class="mt-0.5 shrink-0 text-emerald-400" />
          <span class="min-w-0 flex-1">
            <span class="block text-[12px] font-medium text-emerald-200">
              Есть обновление
            </span>
            <span class="block truncate text-[10px] text-emerald-200/60">
              {#if release}
                OTD-Bypass {release.version}
              {/if}
              {#if release && rules}
                ·
              {/if}
              {#if rules}
                правила {rules.rules_version}
              {/if}
            </span>
          </span>
        </button>
      {/if}
    </nav>

    <div class="border-t border-white/5 p-3">
      <div class="rounded-lg border border-white/5 bg-white/[0.02] p-2.5">
        <div class="flex items-center justify-between gap-2">
          <span class="text-[11px] text-slate-500">Состояние</span>
          <StatusBadge compact />
        </div>
        <p class="mt-1.5 truncate text-xs font-medium text-slate-300">
          {statusLabel(app.testing ? "testing" : app.status)}
        </p>
        {#if app.provider}
          <p class="mt-0.5 truncate text-[10px] text-slate-500">
            {app.provider.name} · {app.provider.asn}
          </p>
        {/if}
        {#if app.rulesVersion}
          <p class="mt-0.5 truncate font-mono text-[10px] text-slate-600">
            правила {app.rulesVersion}
          </p>
        {/if}
      </div>
    </div>
  </aside>

  <div class="flex min-w-0 flex-1 flex-col">
    {#if !app.online}
      <div
        class="flex shrink-0 items-center gap-3 border-b border-amber-500/20 bg-amber-500/[0.07] px-5 py-2.5"
      >
        <WifiOff size={16} class="shrink-0 text-amber-400" />
        <div class="min-w-0 flex-1">
          <p class="text-xs font-medium text-amber-200">Служба недоступна</p>
          <p class="truncate text-[11px] text-amber-200/60">
            Запустите службу OTD-Bypass: services.msc → «OTD-Bypass (service)»
            (имя службы — OTDZapretFrame).
          </p>
        </div>
        <button
          type="button"
          class="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border border-amber-500/20 bg-amber-500/10 px-2.5 py-1.5 text-[11px] font-medium text-amber-200 transition-colors hover:bg-amber-500/15 disabled:opacity-50"
          onclick={() => void retry()}
          disabled={retrying}
        >
          {#if retrying}
            <Loader2 size={12} class="animate-spin" /> Проверяем...
          {:else}
            <RefreshCw size={12} /> Подключиться
          {/if}
        </button>
      </div>
    {/if}

    {#if app.clipboardUrl}
      <div
        class="flex shrink-0 items-center gap-3 border-b border-sky-500/20 bg-sky-500/[0.07] px-5 py-2.5"
      >
        <Link2 size={16} class="shrink-0 text-sky-400" />
        <div class="min-w-0 flex-1">
          <p class="text-xs font-medium text-sky-200">Ссылка в буфере</p>
          <p class="truncate font-mono text-[11px] text-sky-200/60">
            {app.clipboardUrl}
          </p>
        </div>
        <button
          type="button"
          class="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg bg-sky-500/15 px-3 py-1.5 text-[11px] font-medium text-sky-200 transition-colors hover:bg-sky-500/25 disabled:opacity-50"
          onclick={() => void openClipboardLink()}
          disabled={app.testing || app.launchingTest || app.status === "testing" || app.openingLink || app.status === "offline"}
        >
          Открыть через обход
        </button>
        <button
          type="button"
          class="inline-flex shrink-0 cursor-pointer rounded-lg p-1.5 text-slate-500 transition-colors hover:bg-white/5 hover:text-slate-300"
          title="Скрыть подсказку"
          aria-label="Скрыть подсказку"
          onclick={dismissClipboardHint}
        >
          <X size={14} />
        </button>
      </div>
    {/if}

    <main class="min-h-0 flex-1 overflow-y-auto">
      <div class="mx-auto max-w-4xl p-5">
        {#if tab === "home"}
          <Home onNavigate={(next) => (tab = next as Tab)} />
        {:else if tab === "test"}
          <TestView />
        {:else if tab === "services"}
          <ServicesView />
        {:else if tab === "failed"}
          <FailedDomainsView />
        {:else if tab === "telegram"}
          <TelegramProxySettings />
        {:else}
          <SettingsView bind:settingsTab />
        {/if}
      </div>
    </main>
  </div>
</div>

<Toasts />
