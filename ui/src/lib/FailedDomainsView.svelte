<script lang="ts">
  import {
    AlertTriangle,
    RefreshCw,
    Trash2,
    Link2,
    ListPlus,
    Loader2,
    Info,
  } from "@lucide/svelte";
  import {
    addDomainNow,
    app,
    clearFailedDomains,
    inBypass,
    openThroughBypass,
    refreshFailedDomains,
    removeFailedDomain,
  } from "../store.svelte";
  import type { FailedDomain } from "../types";

  const REASONS: Record<string, string> = {
    sniffer: "сниффер",
    timeout: "таймаут",
    dns: "DNS блокирует",
    dns_pollution: "подмена DNS",
    probe_failed: "проверка не ответила",
    add_failed: "не добавлен в список",
    strategies_tried: "перебор стратегий не помог",
    no_response: "сайт не ответил",
    unknown: "неизвестно",
  };

  function reasonLabel(reason: string): string {
    return REASONS[reason] ?? reason;
  }

  function seenAt(ms: number): string {
    if (!ms) return "—";
    return new Date(ms).toLocaleString("ru-RU", {
      day: "2-digit",
      month: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  async function clear(): Promise<void> {
    if (!window.confirm("Очистить всю историю сбойных доменов?")) return;
    await clearFailedDomains();
  }

  async function add(entry: FailedDomain): Promise<void> {
    await addDomainNow(entry.host);
  }
</script>

<div class="space-y-5">
  <section class="rounded-xl border border-white/5 bg-white/[0.02] p-4">
    <div class="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h2 class="flex items-center gap-2 text-sm font-semibold text-slate-100">
          <AlertTriangle size={16} class="text-amber-400" /> Сбойные домены
        </h2>
        <p class="mt-1 max-w-2xl text-xs leading-relaxed text-slate-400">
          Сюда попадают домены, найденные сниффером, и адреса, которые не открылись через обход.
          Журнал хранится в службе и не стирается при обновлении правил. Можно повторить открытие
          после смены стратегии или удалить запись вручную.
        </p>
      </div>
      <div class="flex shrink-0 gap-2">
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/5 bg-white/[0.03] px-2.5 py-1.5 text-[11px] text-slate-300 transition-colors hover:bg-white/[0.06] disabled:opacity-50"
          onclick={() => void refreshFailedDomains()}
          disabled={app.failedBusy || app.protocolVersion < 11}
        >
          <RefreshCw size={13} class={app.failedBusy ? "animate-spin" : ""} /> Обновить
        </button>
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-rose-500/20 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-200 transition-colors hover:bg-rose-500/20 disabled:opacity-50"
          onclick={() => void clear()}
          disabled={app.testing || app.launchingTest || app.status === "testing" || app.failedBusy || !app.failedDomains.length || app.protocolVersion < 11}
        >
          <Trash2 size={13} /> Очистить
        </button>
      </div>
    </div>

    {#if app.protocolVersion < 11}
      <p class="mt-3 flex items-center gap-1.5 text-xs text-amber-300/80">
        <Info size={13} /> Для журнала сбоев нужна служба версии 1.0.2 или новее — перезапустите
        OTD-Bypass.exe.
      </p>
    {:else if app.failedDomainsError}
      <p class="mt-3 text-xs text-rose-300">Не удалось прочитать журнал: {app.failedDomainsError}</p>
    {/if}
  </section>

  {#if app.failedDomains.length}
    <section class="space-y-2">
      {#each app.failedDomains as entry (entry.host)}
        <article
          class="flex flex-wrap items-center gap-3 rounded-xl border border-white/5 bg-white/[0.02] p-3"
        >
          <div class="min-w-0 flex-1">
            <p class="truncate font-mono text-xs text-slate-200">{entry.host}</p>
            <p class="mt-0.5 flex flex-wrap items-center gap-x-2 text-[11px] text-slate-500">
              <span>{reasonLabel(entry.reason)}</span>
              <span>· сбоев: {entry.count}</span>
              <span>· последний: {seenAt(entry.last_seen_ms)}</span>
              {#if inBypass(entry.host)}
                <span class="text-emerald-300/70">· уже в обходе</span>
              {/if}
            </p>
          </div>
          <div class="flex shrink-0 flex-wrap gap-1.5">
            <button
              type="button"
              class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-sky-500/15 px-2.5 py-1.5 text-[11px] font-medium text-sky-200 transition-colors hover:bg-sky-500/25 disabled:opacity-50"
              onclick={() => void openThroughBypass(entry.host)}
              disabled={app.testing || app.launchingTest || app.status === "testing" || app.openingLink || app.status === "offline"}
              title="Повторить через обход и подобрать стратегию"
            >
              {#if app.openingLink}
                <Loader2 size={12} class="animate-spin" />
              {:else}
                <Link2 size={12} />
              {/if}
              Открыть через обход
            </button>
            {#if !inBypass(entry.host)}
              <button
                type="button"
                class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-500/15 px-2.5 py-1.5 text-[11px] font-medium text-emerald-200 transition-colors hover:bg-emerald-500/25 disabled:opacity-50"
                onclick={() => void add(entry)}
                disabled={app.testing || app.launchingTest || app.status === "testing" || app.domainBusy || app.openingLink || app.busy || app.status === "offline"}
              >
                <ListPlus size={12} /> В обход
              </button>
            {/if}
            <button
              type="button"
              class="inline-flex cursor-pointer rounded-lg p-1.5 text-slate-500 transition-colors hover:bg-white/5 hover:text-slate-200 disabled:opacity-50"
              title="Убрать из журнала"
              aria-label="Убрать {entry.host} из журнала"
              onclick={() => void removeFailedDomain(entry.host)}
              disabled={app.testing || app.launchingTest || app.status === "testing" || app.failedBusy || app.protocolVersion < 11}
            >
              <Trash2 size={13} />
            </button>
          </div>
        </article>
      {/each}
    </section>
  {:else if app.protocolVersion >= 11 && !app.failedBusy}
    <section
      class="rounded-xl border border-emerald-500/15 bg-emerald-500/[0.04] p-6 text-center text-xs text-emerald-200/70"
    >
      Сбойных доменов нет. Запустите сниффер на проблемном сайте или попробуйте «Открыть через
      обход» — неудачные адреса появятся здесь.
    </section>
  {/if}
</div>
