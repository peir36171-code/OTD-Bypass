<script lang="ts">
  import {
    Search,
    Globe,
    Layers,
    CheckCircle2,
    AlertTriangle,
    Power,
    Loader2,
    RefreshCw,
    ChevronDown,
  } from "@lucide/svelte";
  import ServiceIcon from "./ServiceIcon.svelte";
  import UserListsEditor from "./UserListsEditor.svelte";
  import {
    app,
    excludedByBase,
    excludedByUser,
    refreshZapretLists,
    setServiceEnabled,
  } from "../store.svelte";

  let query = $state("");

  let services = $derived(
    (app.manifest?.services ?? []).filter((service) => {
      const q = query.trim().toLowerCase();
      if (!q) return true;
      return (
        service.title.toLowerCase().includes(q) ||
        service.domains.some((domain) => domain.toLowerCase().includes(q))
      );
    }),
  );

  // Запись `^host` в zapret означает точное совпадение, без `^` — хост и все
  // его поддомены. Метки «ваш домен» должны учитывать это же правило.
  function userEntry(entry: string): { host: string; exact: boolean } {
    const exact = entry.startsWith("^");
    return {
      host: (exact ? entry.slice(1) : entry).toLowerCase(),
      exact,
    };
  }

  function covers(domain: string, entry: string): boolean {
    const { host, exact } = userEntry(entry);
    const value = domain.toLowerCase();
    return exact ? value === host : value === host || value.endsWith(`.${host}`);
  }

  function isUserDomain(domain: string): boolean {
    return app.userDomains.some((entry) => covers(domain, entry));
  }

  // Домен карточки тоже считаем «своим», если пользователь добавил его поддомен
  // (например, www.youtube.com при карточке youtube.com).
  function serviceHasUserDomain(domains: string[]): boolean {
    return domains.some((domain) => {
      if (isUserDomain(domain)) return true;
      return app.userDomains.some((entry) => {
        const { host, exact } = userEntry(entry);
        return !exact && host.endsWith(`.${domain.toLowerCase()}`);
      });
    });
  }

  let userCount = $derived(
    new Set(app.userDomains.map((entry) => userEntry(entry).host)).size,
  );

  function toggleBusy(domains: string[]): boolean {
    return app.togglingService === (domains[0] ?? "");
  }

  function serviceToggleDisabled(domains: string[]): boolean {
    return (
      app.togglingService !== null ||
      app.domainBusy ||
      app.busy ||
      app.openingLink ||
      app.testing ||
      app.userListsDirty ||
      app.status === "offline" ||
      app.protocolVersion < 7
    );
  }

  let zapretEntries = $derived(
    app.zapretLists.reduce((sum, list) => sum + list.total, 0),
  );

  // Предел чипов на файл: в ipset-списках бывают десятки тысяч строк.
  const MAX_SHOWN = 400;

  // Поиск работает и по файлам списков: при пустом запросе показываем всё.
  let filteredLists = $derived.by(() => {
    const q = query.trim().toLowerCase();
    return app.zapretLists
      .map((list) => {
        const unique = Array.from(new Set(list.entries));
        const matched = q
          ? unique.filter((entry) => entry.toLowerCase().includes(q))
          : unique;
        return { ...list, shown: matched.slice(0, MAX_SHOWN), matched: matched.length };
      })
      .filter((list) => list.shown.length > 0);
  });

  let totalDomains = $derived(
    (app.manifest?.services ?? []).reduce(
      (sum, service) => sum + service.domains.length,
      0,
    ),
  );
</script>

<div class="space-y-5">
  <section
    class="flex items-center justify-between gap-4 rounded-2xl border border-white/5 bg-slate-900/60 p-5"
  >
    <div>
      <div class="flex items-center gap-2">
        <Layers size={18} class="text-indigo-400" />
        <h1 class="text-lg font-semibold text-slate-100">Сервисы</h1>
      </div>
      <p class="mt-1 text-sm text-slate-400">
        {app.manifest?.services.length ?? 0} сервисов ·
        {totalDomains} доменов в списках обхода
      </p>
    </div>
    <div class="relative w-56 shrink-0">
      <Search
        size={15}
        class="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-slate-500"
      />
      <input
        type="text"
        bind:value={query}
        placeholder="Поиск сервиса или домена"
        aria-label="Поиск сервиса или домена"
        class="w-full rounded-lg border border-white/5 bg-slate-950/60 py-2 pr-3 pl-9 text-sm text-slate-200 placeholder:text-slate-600 outline-none focus-visible:border-indigo-500/40 focus-visible:ring-2 focus-visible:ring-indigo-500/50"
      />
    </div>
  </section>

  {#if services.length === 0}
    <p
      class="rounded-xl border border-white/5 bg-slate-900/50 p-5 text-sm text-slate-400"
    >
      {query
        ? "Ничего не найдено. Попробуйте другой запрос."
        : "Список сервисов появится после загрузки manifest.json."}
    </p>
  {:else}
    <div class="grid grid-cols-1 gap-3 md:grid-cols-2">
      {#each services as service (service.id)}
        {@const mine = serviceHasUserDomain(service.domains)}
        {@const excluded = excludedByUser(service.domains)}
        {@const enabled = excluded.length === 0}
        {@const baseExcluded = excludedByBase(service.domains)}
        {@const busy = toggleBusy(service.domains)}
        <article
          class="rounded-xl border p-4 transition-colors {enabled
            ? mine
              ? 'border-emerald-500/25 bg-emerald-500/[0.04]'
              : 'border-white/5 bg-slate-900/60 hover:border-indigo-500/20'
            : 'border-amber-500/20 bg-amber-500/[0.02]'}"
        >
          <div class="flex items-center gap-3">
            <div
              class="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-indigo-500/10 text-indigo-300 {enabled
                ? ''
                : 'opacity-50'}"
            >
              <ServiceIcon name={service.icon} size={19} />
            </div>
            <div class="min-w-0 flex-1">
              <h2 class="truncate text-sm font-semibold text-slate-100">
                {service.title}
              </h2>
              <p
                class="flex items-center gap-1 text-[11px] {enabled
                  ? 'text-emerald-400/80'
                  : 'text-amber-300/80'}"
              >
                {#if enabled}
                  <CheckCircle2 size={11} /> в обходе
                {:else}
                  <Power size={11} /> выключен
                {/if}
                {#if mine}
                  <span
                    class="ml-1 rounded border border-emerald-400/30 bg-emerald-500/10 px-1 py-0.5 text-[10px] font-medium whitespace-nowrap text-emerald-300"
                  >
                    ваш домен
                  </span>
                {/if}
              </p>
            </div>
            <span
              class="rounded-md border border-white/5 bg-white/[0.03] px-1.5 py-0.5 text-[10px] text-slate-400"
            >
              {service.domains.length}
            </span>
            <button
              type="button"
              role="switch"
              aria-checked={enabled}
              aria-label={enabled
                ? `Выключить ${service.title}`
                : `Включить ${service.title}`}
              title={app.protocolVersion < 7
                ? "Перезапустите OTD-Bypass.exe: служба старой версии"
                : app.userListsDirty
                  ? "Сначала сохраните или отмените правку списков"
                  : app.openingLink || app.busy || app.testing || app.domainBusy
                    ? "Дождитесь завершения текущей операции"
                    : enabled
                      ? "Выключить сервис: домены будут исключены из обхода"
                      : "Включить сервис в обход"}
              class="relative h-6 w-11 shrink-0 cursor-pointer rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-40 {enabled
                ? 'bg-emerald-500/70'
                : 'bg-slate-700'}"
              onclick={() => void setServiceEnabled(service.domains, !enabled)}
              disabled={serviceToggleDisabled(service.domains)}
            >
              <span
                class="absolute top-0.5 left-0.5 grid h-5 w-5 place-items-center rounded-full bg-white text-slate-700 shadow transition-transform {enabled
                  ? 'translate-x-5'
                  : 'translate-x-0'}"
              >
                {#if busy}
                  <Loader2 size={11} class="animate-spin" />
                {/if}
              </span>
            </button>
          </div>

          {#if baseExcluded.length}
            <p class="mt-2 flex items-start gap-1 text-[10px] leading-relaxed text-amber-300/70">
              <AlertTriangle size={11} class="mt-0.5 shrink-0" />
              <span>
                Базовые правила (<span class="font-mono">list-exclude.txt</span>)
                уже исключают {baseExcluded.length}
                {baseExcluded.length === 1 ? "домен" : "домена"} этого сервиса —
                переключатель управляет только вашими исключениями.
              </span>
            </p>
          {/if}

          <div class="mt-3 flex max-h-28 flex-wrap gap-1 overflow-y-auto">
            {#each service.domains as domain (domain)}
              {@const own = isUserDomain(domain)}
              {@const off = excluded.includes(domain)}
              <span
                class="inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] {off
                  ? 'border-amber-500/20 bg-amber-500/[0.04] text-slate-500 line-through'
                  : own
                    ? 'border-emerald-400/30 bg-emerald-500/10 text-emerald-200'
                    : 'border-white/5 bg-white/[0.02] text-slate-400'}"
              >
                <Globe
                  size={9}
                  class={off ? "text-amber-500/60" : own ? "text-emerald-400/70" : "text-slate-600"}
                />
                {own ? domain.replace(/^\^/, "") : domain}
              </span>
            {/each}
          </div>
        </article>
      {/each}
    </div>
  {/if}
  <section>
    <div class="mb-2 flex flex-wrap items-center justify-between gap-2">
      <h2 class="flex items-center gap-2 text-sm font-semibold text-slate-200">
        <Layers size={15} class="text-indigo-400" /> Все домены в обходе
      </h2>
      <div class="flex items-center gap-2">
        <span class="text-[11px] text-slate-400">
          {#if app.zapretLists.length}
            {zapretEntries} строк в {app.zapretLists.length}
            {app.zapretLists.length === 1 ? "файле" : "файлах"}
          {:else if app.zapretBusy}
            читаем списки...
          {:else}
            списки не прочитаны
          {/if}
        </span>
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-white/5 bg-white/[0.03] px-2 py-1 text-[11px] text-slate-300 transition-colors hover:bg-white/[0.06] disabled:opacity-40"
          onclick={() => void refreshZapretLists(true)}
          disabled={app.protocolVersion < 6 || !app.online || app.zapretBusy}
        >
          {#if app.zapretBusy}
            <Loader2 size={11} class="animate-spin" />
          {:else}
            <RefreshCw size={11} />
          {/if}
          Перечитать
        </button>
      </div>
    </div>
    <p class="mb-2 text-[11px] leading-relaxed text-slate-500">
      Это содержимое папки <span class="font-mono">zapret\lists</span> — ровно
      те файлы, которые читает winws2.exe. Сюда попадают и правила из манифеста,
      и всё, что вы добавили.
    </p>

    {#if app.zapretListsError && app.zapretLists.length}
      <p class="mb-2 text-[11px] text-amber-300/80">
        Не удалось перечитать списки — ниже данные последнего успешного чтения.
        {app.zapretListsError}
      </p>
    {/if}

    {#if app.zapretListsError && !app.zapretLists.length}
      <p
        class="rounded-xl border border-amber-500/20 bg-amber-500/[0.04] p-4 text-xs text-amber-200/80"
      >
        Не удалось прочитать списки: {app.zapretListsError}
      </p>
    {:else if app.protocolVersion < 6}
      <p class="rounded-xl border border-white/5 bg-slate-900/50 p-4 text-xs text-slate-400">
        Служба старой версии не умеет отдавать списки — перезапустите
        OTD-Bypass.exe.
      </p>
    {:else if !filteredLists.length}
      <p class="rounded-xl border border-white/5 bg-slate-900/50 p-4 text-xs text-slate-400">
        {query
          ? "Ничего не найдено по запросу."
          : app.zapretBusy
            ? "Читаем списки..."
            : "Списки пусты."}
      </p>
    {:else}
      <div class="space-y-1.5">
        {#each filteredLists as list (list.file)}
          {@const own = list.entries.some((value) => isUserDomain(value))}
          <details
            class="overflow-hidden rounded-xl border border-white/5 bg-slate-900/60"
            open={list.file.includes("-user") || Boolean(query)}
          >
            <summary
              class="flex cursor-pointer list-none items-center gap-2 px-3 py-2 text-xs text-slate-300"
            >
              <ChevronDown size={13} class="text-slate-500" />
              <span class="font-mono text-slate-200">{list.file}</span>
              <span
                class="rounded border border-white/5 bg-white/[0.03] px-1.5 py-0.5 text-[10px] text-slate-400"
              >
                {list.total}
              </span>
              {#if own}
                <span
                  class="rounded border border-emerald-400/30 bg-emerald-500/10 px-1 py-0.5 text-[10px] text-emerald-300"
                >
                  с вашими доменами
                </span>
              {/if}
              <span class="ml-auto text-[10px] text-slate-400">
                {list.file.startsWith("ipset") ? "IP-адреса" : "домены"}
              </span>
            </summary>
            <div class="flex max-h-56 flex-wrap gap-1 overflow-y-auto px-3 pb-3">
              {#each list.shown as entry, index (index)}
                <span
                  class="inline-flex items-center gap-1 rounded border border-white/5 bg-white/[0.02] px-1.5 py-0.5 font-mono text-[10px] text-slate-400"
                >
                  {entry}
                </span>
              {/each}
              {#if list.matched > list.shown.length}
                <span class="text-[10px] text-slate-400">
                  показано {list.shown.length} из {list.matched}
                </span>
              {/if}
            </div>
          </details>
        {/each}
      </div>
    {/if}
  </section>

  {#if app.userDomains.length || app.userDomainsError}
    <section>
      <div class="mb-2 flex items-center justify-between">
        <h2 class="flex items-center gap-2 text-sm font-semibold text-slate-200">
          <Globe size={15} class="text-emerald-400" /> Ваши домены
        </h2>
        {#if app.userDomains.length}
          <span
            class="rounded-md border border-emerald-400/20 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-200"
          >
            {userCount} в обходе
          </span>
        {/if}
      </div>
      {#if app.userDomainsError}
        <div
          class="mb-2 flex items-center gap-1.5 text-[11px] text-amber-300/80"
        >
          <AlertTriangle size={12} />
          не удалось прочитать список — данные могут быть устаревшими
        </div>
      {:else}
        <div class="mb-2 flex items-center gap-1.5 text-[11px] text-emerald-300/70">
          <CheckCircle2 size={12} /> сохранены на диск
        </div>
      {/if}
      <article class="rounded-xl border border-emerald-500/20 bg-emerald-500/[0.04] p-4">
        <p class="text-xs text-emerald-200/70">
          Добавлены вручную или через "Открыть через обход" и сохранены в
          list-general-user.txt — переживают перезапуск службы и компьютера.
          Читаются выбранной стратегией, поэтому помечены «ваш домен» в
          карточках сервисов выше.
        </p>
        {#if app.userDomains.length}
          <div class="mt-3 flex max-h-56 flex-wrap gap-1 overflow-y-auto">
            {#each app.userDomains as domain (domain)}
              <span
                class="inline-flex items-center gap-1 rounded border border-emerald-400/20 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-200"
              >
                <Globe size={9} class="text-emerald-400/60" />
                {domain.replace(/^\^/, "")}
              </span>
            {/each}
          </div>
        {/if}
      </article>
    </section>
  {/if}

  <UserListsEditor />
</div>
