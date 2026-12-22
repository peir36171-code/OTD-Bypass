<script lang="ts">
  import {
    Pencil,
    Save,
    Trash2,
    Loader2,
    RefreshCw,
    Info,
    SquareStack,
    Undo2,
  } from "@lucide/svelte";
  import {
    app,
    clearUserList,
    refreshUserLists,
    removeUserDomains,
    revertUserLists,
    saveUserList,
    setUserListDraft,
  } from "../store.svelte";
  import type { UserListKind } from "../types";

  const lists: Array<{
    id: UserListKind;
    title: string;
    file: string;
    hint: string;
  }> = [
    {
      id: "general",
      title: "Домены в обходе",
      file: "list-general-user.txt",
      hint: "Одна строка — один домен; ^ перед доменом означает точное совпадение.",
    },
    {
      id: "exclude",
      title: "Исключения из обхода",
      file: "list-exclude-user.txt",
      hint: "Эти домены winws не трогает, даже если они есть в базовых списках.",
    },
  ];

  function domainsFor(kind: UserListKind): string[] {
    if (kind === "general") return app.userDomains.map((entry) => entry.replace(/^\^/, ""));
    return (
      app.zapretLists.find((list) => list.file === "list-exclude-user.txt")?.entries ?? []
    );
  }

  function setText(kind: UserListKind, value: string): void {
    // Несохранённый текст не должен исчезать при фоновой перечитке списков.
    setUserListDraft(kind, value);
  }

  async function clearAll(): Promise<void> {
    if (!window.confirm("Очистить оба пользовательских списка? Действие можно откатить в журнале служб.")) {
      return;
    }
    // Бэкап первой реально изменившей очистки — снимок обоих исходных
    // списков. Второй вызов не должен его перетирать, иначе «Откатить»
    // вернёт только exclude.
    const first = await clearUserList("general");
    const keepFirst = Boolean(first?.changed && first.backup_id);
    await clearUserList("exclude", !keepFirst);
    await refreshUserLists(true);
  }
</script>

<section class="space-y-3">
  <div class="flex flex-wrap items-start justify-between gap-3">
    <div>
      <h2 class="flex items-center gap-2 text-sm font-semibold text-slate-100">
        <Pencil size={15} class="text-indigo-400" /> Редактор пользовательских списков
      </h2>
      <p class="mt-1 max-w-2xl text-xs leading-relaxed text-slate-400">
        Списки лежат в <code class="font-mono text-slate-300">zapret\lists</code> и не перезаписываются
        при обновлении правил Flowseal. Перед каждой правкой служба сохраняет бэкап для отката.
      </p>
    </div>
    <div class="flex shrink-0 gap-2">
      <button
        type="button"
        class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/5 bg-white/[0.03] px-2.5 py-1.5 text-[11px] text-slate-300 transition-colors hover:bg-white/[0.06] disabled:opacity-50"
        onclick={() => void refreshUserLists(true)}
        disabled={app.userListsBusy || app.protocolVersion < 11}
      >
        <RefreshCw size={13} class={app.userListsBusy ? "animate-spin" : ""} /> Перечитать
      </button>
      {#if app.userListsDirty}
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-amber-500/20 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-200 transition-colors hover:bg-amber-500/20 disabled:opacity-50"
          onclick={revertUserLists}
          disabled={app.userListsBusy}
          title="Вернуть оба списка к сохранённому состоянию"
        >
          <Undo2 size={13} /> Отменить правку
        </button>
      {/if}
      <button
        type="button"
        class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-rose-500/20 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-200 transition-colors hover:bg-rose-500/20 disabled:opacity-50"
        onclick={() => void clearAll()}
        disabled={app.testing || app.launchingTest || app.status === "testing" || app.userListsBusy || app.openingLink || app.busy || app.userListsDirty || app.protocolVersion < 11}
        title={app.userListsDirty ? "Сначала сохраните или отмените правку текста" : undefined}
      >
        <SquareStack size={13} /> Очистить оба
      </button>
    </div>
  </div>

  {#if app.protocolVersion < 11}
    <p class="flex items-center gap-1.5 text-xs text-amber-300/80">
      <Info size={13} /> Правка списков требует службу версии 1.0.2 или новее — перезапустите
      OTD-Bypass.exe.
    </p>
  {:else if app.userListsError}
    <p class="text-xs text-rose-300">Не удалось прочитать списки: {app.userListsError}</p>
  {/if}
  {#if app.userListsDirty}
    <p class="text-[11px] text-amber-300/80">
      Есть несохранённый текст. Очистка, удаление доменов и откат доступны после «Сохранить» или «Отменить правку».
    </p>
  {/if}

  {#each lists as list (list.id)}
    {@const entries = domainsFor(list.id)}
    <article class="rounded-xl border border-white/5 bg-white/[0.02] p-3">
      <div class="flex flex-wrap items-center gap-2">
        <h3 class="text-xs font-medium text-slate-200">{list.title}</h3>
        <code class="truncate text-[10px] text-slate-500">{list.file}</code>
        <span class="rounded border border-white/5 bg-white/[0.03] px-1.5 py-0.5 text-[10px] text-slate-400">
          {entries.length}
        </span>
        <div class="ml-auto flex gap-1.5">
          <button
            type="button"
            class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-indigo-500/15 px-2.5 py-1.5 text-[11px] font-medium text-indigo-200 transition-colors hover:bg-indigo-500/25 disabled:opacity-50"
            onclick={() => void saveUserList(list.id, app.userLists[list.id])}
            disabled={app.testing || app.launchingTest || app.status === "testing" || app.userListsBusy || app.openingLink || app.busy || app.status === "offline" || app.protocolVersion < 11}
          >
            {#if app.userListsBusy}
              <Loader2 size={12} class="animate-spin" />
            {:else}
              <Save size={12} />
            {/if}
            Сохранить
          </button>
          <button
            type="button"
            class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-rose-500/20 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-200 transition-colors hover:bg-rose-500/20 disabled:opacity-50"
            onclick={() => {
              if (window.confirm(`Очистить ${list.file}?`)) void clearUserList(list.id);
            }}
            disabled={app.testing || app.launchingTest || app.status === "testing" || app.userListsBusy || app.openingLink || app.busy || app.userListsDirty || !entries.length || app.protocolVersion < 11}
            title={app.userListsDirty ? "Сначала сохраните или отмените правку текста" : undefined}
          >
            <Trash2 size={12} /> Очистить
          </button>
        </div>
      </div>

      <p class="mt-1 text-[11px] text-slate-500">{list.hint}</p>
      <textarea
        aria-label="Редактор {list.file}"
        spellcheck="false"
        rows="5"
        value={app.userLists[list.id]}
        readonly={app.protocolVersion < 11}
        oninput={(event) => setText(list.id, event.currentTarget.value)}
        placeholder="# по одному домену на строку"
        class="mt-2 w-full resize-y rounded-lg border border-white/5 bg-slate-900/70 px-3 py-2 font-mono text-[11px] leading-relaxed text-slate-200 outline-none placeholder:text-slate-600 focus:border-indigo-500/40"
      ></textarea>

      {#if entries.length}
        <div class="mt-2 flex max-h-32 flex-wrap gap-1 overflow-y-auto">
          {#each entries as domain, i (domain + "#" + i)}
            <button
              type="button"
              class="inline-flex cursor-pointer items-center gap-1 rounded border border-emerald-400/20 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-200 transition-colors hover:bg-rose-500/15 hover:text-rose-200 disabled:opacity-50"
              title={app.userListsDirty
                ? "Сначала сохраните или отмените правку текста"
                : "Удалить домен из обоих пользовательских списков"}
              onclick={() => void removeUserDomains([domain])}
              disabled={app.testing || app.launchingTest || app.status === "testing" || app.userListsBusy || app.openingLink || app.busy || app.userListsDirty || app.protocolVersion < 11}
            >
              {domain} ×
            </button>
          {/each}
        </div>
      {/if}
    </article>
  {/each}
</section>
