<script lang="ts">
  import { onMount, untrack } from "svelte";
  import {
    CheckCircle2,
    Copy,
    ExternalLink,
    Eye,
    EyeOff,
    Loader2,
    RefreshCw,
    Send,
    XCircle,
  } from "@lucide/svelte";
  import {
    app,
    refreshTelegramProxy,
    regenerateTelegramProxySecret,
    runTelegramProxyAction,
    saveTelegramProxy,
    toast,
  } from "../store.svelte";
  import {
    copyTelegramProxyLink,
    copyTelegramProxySecret,
    openTelegramProxyLink,
  } from "../tauri";
  import type { TelegramProxyState } from "../types";

  // Черновик порта храним текстом: невалидный ввод должен остаться видимым,
  // а не исчезать из-за приведения типа в number-input. baseline — последний
  // подтверждённый службой порт; грязный черновик внешнее состояние не затирает.
  let portDraft = $state(app.telegramProxyPortDraft);
  let portBaseline = $state<number | null>(app.telegramProxyPortBaseline);
  let portDirty = $state(app.telegramProxyPortDirty);
  let portInput = $state<HTMLInputElement | null>(null);
  let showSecret = $state(false);
  let showLink = $state(false);
  let confirmRegenerate = $state(false);

  // Черновик порта хранится в store и переживает уход из раздела; показ
  // секрета и ссылки при этом по-прежнему сбрасывается при размонтировании.
  $effect(() => {
    app.telegramProxyPortDraft = portDraft;
    app.telegramProxyPortBaseline = portBaseline;
    app.telegramProxyPortDirty = portDirty;
  });

  const supported = $derived(app.online && app.protocolVersion >= 16);
  const unsupported = $derived(
    app.online && app.protocolVersion > 0 && app.protocolVersion < 16,
  );
  // Показываем только подтверждённое состояние: до загрузки, при offline,
  // после события и после ошибки чтения старое состояние не выдаём за факт.
  const proxy = $derived(
    supported && app.telegramProxyLoaded && !app.telegramProxyStale
      ? app.telegramProxy
      : null,
  );
  const busy = $derived(app.telegramProxyBusy || app.telegramProxyActionBusy);
  const controlsDisabled = $derived(
    !supported ||
      !app.telegramProxyLoaded ||
      app.telegramProxyStale ||
      !proxy ||
      busy ||
      app.telegramProxyRefreshing ||
      app.updateBusy ||
      app.rulesUpdateBusy ||
      app.uninstallBusy ||
      app.uninstallPreparing,
  );
  // Показ секрета/ссылки недоступен и сразу скрывается при потере
  // подтверждённого состояния, обновлении и удалении.
  const revealUnsafe = $derived(
    !proxy ||
      app.telegramProxyBusy ||
      app.telegramProxyActionBusy ||
      app.telegramProxyRefreshing ||
      app.updateBusy ||
      app.rulesUpdateBusy ||
      app.uninstallBusy ||
      app.uninstallPreparing,
  );
  const parsedPort = $derived(parsePort(portDraft));
  const portValid = $derived(parsedPort !== null);
  const portError = $derived(
    portDirty && !portValid ? "Укажите целый порт от 1 до 65535." : null,
  );
  const portChanged = $derived(
    proxy !== null &&
      portDirty &&
      parsedPort !== null &&
      parsedPort !== proxy.port,
  );
  const statusText = $derived.by(() => {
    if (!app.online) return "Служба недоступна — состояние прокси неизвестно";
    if (app.protocolVersion === 0) return "Загружаем состояние…";
    if (unsupported) return "Нужна обновлённая служба";
    if (app.telegramProxyBusy) return "Сохраняем настройки прокси…";
    if (app.telegramProxyRefreshing && app.telegramProxyStale) {
      return "Состояние изменилось — перечитываем…";
    }
    if (app.telegramProxyRefreshing) return "Загружаем состояние…";
    if (app.telegramProxyError || !app.telegramProxyLoaded || !proxy) {
      return "Состояние прокси неизвестно";
    }
    if (proxy.running) return `Работает на 127.0.0.1:${proxy.port}`;
    if (proxy.enabled) return "Включён в настройках, но не запустился";
    return "Выключен";
  });

  function parsePort(value: string): number | null {
    const trimmed = value.trim();
    if (!/^\d+$/.test(trimmed)) return null;
    const port = Number(trimmed);
    return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
  }

  // Чистый черновик следует за подтверждённым портом, грязный сохраняется.
  // При потере подтверждённого состояния чистый черновик очищаем, чтобы не
  // показывать старый порт как текущий; ввод пользователя не трогаем.
  $effect(() => {
    const current = proxy;
    if (current) {
      const wasDirty = untrack(() => portDirty);
      const draft = untrack(() => portDraft);
      portBaseline = current.port;
      if (!wasDirty) {
        portDraft = String(current.port);
      } else if (draft.trim() === String(current.port)) {
        portDraft = String(current.port);
        portDirty = false;
      }
    } else if (!untrack(() => portDirty)) {
      portDraft = "";
      portBaseline = null;
    }
  });

  $effect(() => {
    if (revealUnsafe) {
      showSecret = false;
      showLink = false;
    }
    if (controlsDisabled) confirmRegenerate = false;
  });

  // Внешняя смена секрета/ссылки сбрасывает показ: новый секрет пользователь
  // должен открыть явным действием.
  let seenSecret: string | null | undefined = undefined;
  let seenLink: string | null | undefined = undefined;
  $effect(() => {
    const secret = proxy?.secret ?? null;
    const link = proxy?.proxy_link ?? null;
    if (seenSecret !== undefined && secret !== seenSecret) {
      showSecret = false;
      showLink = false;
    }
    if (seenLink !== undefined && link !== seenLink) showLink = false;
    seenSecret = secret;
    seenLink = link;
  });

  onMount(() => {
    if (supported && (!app.telegramProxyLoaded || app.telegramProxyStale)) {
      void refreshTelegramProxy();
    }
  });

  function errorText(e: unknown): string {
    return e instanceof Error ? e.message : String(e);
  }

  function acceptConfirmedPort(state: TelegramProxyState): void {
    portBaseline = state.port;
    portDraft = String(state.port);
    portDirty = false;
  }

  type ProxyToastContext = "toggle-on" | "toggle-off" | "port" | "regenerate";

  /** Тост только по фактическому перечитанному состоянию службы. */
  function toastProxyState(
    state: TelegramProxyState,
    context: ProxyToastContext,
    requestedPort?: number,
  ): void {
    if (state.enabled && !state.running) {
      const prefix =
        context === "regenerate"
          ? "Новый секрет создан, но прокси не запустился"
          : context === "port"
            ? `Порт ${state.port} сохранён, но прокси не запустился`
            : "Прокси включён в настройках, но не запустился";
      toast(
        "Telegram-прокси",
        state.error ? `${prefix}: ${state.error}` : `${prefix}.`,
        "warning",
      );
      return;
    }
    if (context === "toggle-on") {
      if (state.running) {
        toast(
          "Telegram-прокси",
          "Прокси работает. Откройте ссылку подключения в Telegram Desktop.",
          "success",
        );
      } else {
        toast(
          "Telegram-прокси",
          "Состояние изменилось: прокси сейчас выключен.",
          "warning",
        );
      }
      return;
    }
    if (context === "toggle-off") {
      if (!state.enabled) {
        toast("Telegram-прокси", "Прокси выключен.", "success");
      } else {
        toast(
          "Telegram-прокси",
          "Состояние изменилось: прокси сейчас работает.",
          "warning",
        );
      }
      return;
    }
    if (context === "port") {
      if (requestedPort !== undefined && state.port !== requestedPort) {
        toast(
          "Telegram-прокси",
          `Состояние изменилось: сейчас сохранён порт ${state.port}.`,
          "warning",
        );
      } else if (state.running) {
        toast(
          "Telegram-прокси",
          `Прокси перезапущен на порту ${state.port}. Ссылку подключения нужно открыть заново.`,
          "success",
        );
      } else {
        toast(
          "Telegram-прокси",
          `Порт ${state.port} сохранён. Прокси выключен.`,
          "success",
        );
      }
      return;
    }
    if (state.running) {
      toast(
        "Telegram-прокси",
        "Новый секрет создан. Прежняя ссылка больше не работает — откройте новую в Telegram Desktop.",
        "success",
      );
    } else {
      toast(
        "Telegram-прокси",
        "Новый секрет создан. Ссылка подключения появится после включения прокси.",
        "success",
      );
    }
  }

  function toastProxyError(e: unknown): void {
    const current =
      app.telegramProxyLoaded && !app.telegramProxyStale
        ? app.telegramProxy
        : null;
    if (current?.enabled && !current.running) {
      toast(
        "Telegram-прокси",
        current.error
          ? `Прокси включён в настройках, но не запустился: ${current.error}`
          : "Прокси включён в настройках, но не запустился.",
        "warning",
      );
    } else if (!current) {
      toast(
        "Telegram-прокси",
        `Состояние прокси неизвестно. ${errorText(e)}`,
        "error",
      );
    } else {
      toast("Telegram-прокси", errorText(e), "error");
    }
  }

  async function toggle(): Promise<void> {
    if (!proxy || controlsDisabled) return;
    const turningOn = !proxy.enabled;
    // Включение использует изменённый валидный черновик; выключение грязный
    // или невалидный черновик не блокирует.
    if (turningOn && portDirty && !portValid) {
      toast("Telegram-прокси", "Укажите порт от 1 до 65535.", "error");
      portInput?.focus();
      return;
    }
    const port =
      turningOn && portDirty && parsedPort !== null ? parsedPort : proxy.port;
    confirmRegenerate = false;
    try {
      const state = await saveTelegramProxy(turningOn, port);
      // Выключение не использовало черновик, поэтому грязный или невалидный
      // ввод остаётся на месте; подтверждённое сохранение порта dirty чистит.
      if (turningOn || !portDirty) acceptConfirmedPort(state);
      toastProxyState(state, turningOn ? "toggle-on" : "toggle-off");
    } catch (e) {
      toastProxyError(e);
    }
  }

  async function savePort(): Promise<void> {
    if (!proxy || controlsDisabled || !portChanged || parsedPort === null) return;
    const requestedPort = parsedPort;
    confirmRegenerate = false;
    try {
      const state = await saveTelegramProxy(proxy.enabled, requestedPort);
      acceptConfirmedPort(state);
      toastProxyState(state, "port", requestedPort);
    } catch (e) {
      toastProxyError(e);
    }
  }

  async function regenerate(): Promise<void> {
    if (!proxy?.secret || controlsDisabled) return;
    if (!confirmRegenerate) {
      confirmRegenerate = true;
      return;
    }
    const previousSecret = proxy.secret;
    confirmRegenerate = false;
    showSecret = false;
    showLink = false;
    try {
      const state = await regenerateTelegramProxySecret();
      if (state.secret === previousSecret) {
        toast(
          "Telegram-прокси",
          "Состояние изменилось во время операции — секрет не изменился. Проверьте актуальные данные.",
          "warning",
        );
      } else {
        toastProxyState(state, "regenerate");
      }
    } catch (e) {
      toastProxyError(e);
    }
  }

  async function runAction(
    action: () => Promise<void>,
    success: string,
  ): Promise<void> {
    if (controlsDisabled) return;
    try {
      const stateChanged = await runTelegramProxyAction(action);
      if (stateChanged) {
        toast(
          "Telegram-прокси",
          "Состояние прокси изменилось во время действия. Проверьте актуальные данные и при необходимости повторите.",
          "warning",
        );
      } else {
        toast("Telegram-прокси", success, "success");
      }
    } catch (e) {
      toastProxyError(e);
    }
  }

  function onPortInput(event: Event & { currentTarget: HTMLInputElement }): void {
    const value = event.currentTarget.value;
    portDraft = value;
    portDirty =
      portBaseline === null
        ? value.trim() !== ""
        : value.trim() !== String(portBaseline);
  }

  function onPortKeydown(event: KeyboardEvent): void {
    if (event.key !== "Enter") return;
    event.preventDefault();
    if (!portError) void savePort();
  }
</script>

<div class="space-y-5">
  <section
    class="flex items-center justify-between gap-4 rounded-2xl border border-white/5 bg-slate-900/60 p-5"
  >
    <div>
      <div class="flex items-center gap-2">
        <Send size={18} class="text-sky-400" />
        <h1 class="text-lg font-semibold text-slate-100">Telegram</h1>
      </div>
      <p class="mt-1 text-sm text-slate-400">
        Встроенный прокси для Telegram Desktop и ссылка подключения.
      </p>
    </div>
  </section>

  <section class="rounded-xl border border-white/5 bg-slate-900/60">
    <div class="flex items-center gap-2 border-b border-white/5 px-4 py-3">
      <Send size={15} class="text-sky-400" />
      <h2 class="text-sm font-semibold text-slate-200">Telegram Desktop</h2>
    </div>

  <div class="space-y-3 px-4 py-3.5">
    <div class="flex items-center justify-between gap-4">
      <div>
        <p class="text-sm text-slate-200">Встроенный MTProto-прокси</p>
        <p class="mt-0.5 text-xs leading-relaxed text-slate-500">
          Работает независимо от стратегии обхода и запускается вместе со службой.
          Подключение — только с этого компьютера, через 127.0.0.1.
        </p>
      </div>
      <button
        type="button"
        class="relative h-6 w-11 shrink-0 cursor-pointer rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-40 {proxy?.enabled
          ? 'bg-emerald-500'
          : 'bg-slate-700'}"
        onclick={() => void toggle()}
        disabled={controlsDisabled}
        role="switch"
        aria-checked={proxy?.enabled ?? false}
        aria-label={proxy?.enabled
          ? "Выключить Telegram-прокси"
          : "Включить Telegram-прокси"}
      >
        <span
          class="absolute top-0.5 left-0.5 h-5 w-5 rounded-full bg-white shadow transition-transform {proxy?.enabled
            ? 'translate-x-5'
            : ''}"
        ></span>
      </button>
    </div>

    <div
      class="flex items-center gap-2 rounded-lg border border-white/5 bg-slate-950/40 px-3 py-2 text-xs"
      role="status"
      aria-live="polite"
      aria-atomic="true"
    >
      {#if busy || app.telegramProxyRefreshing}
        <Loader2 size={14} class="animate-spin text-sky-400" />
      {:else if proxy?.running}
        <CheckCircle2 size={14} class="text-emerald-400" />
      {:else}
        <XCircle size={14} class="text-slate-500" />
      {/if}
      <span class="text-slate-300">{statusText}</span>
      {#if proxy?.running}
        <span class="ml-auto text-slate-500">
          Соединений: {proxy.active_connections}
        </span>
      {/if}
    </div>

    {#if unsupported}
      <p
        class="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs leading-relaxed text-amber-200"
        role="status"
        aria-live="polite"
      >
        Служба старой версии не поддерживает встроенный Telegram-прокси. Обновите
        приложение и перезапустите службу.
      </p>
    {:else if supported && app.telegramProxyError}
      <p
        class="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs leading-relaxed text-red-200"
        role="alert"
      >
        Не удалось прочитать состояние прокси: {app.telegramProxyError}
      </p>
    {:else if proxy?.error}
      <p
        class="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs leading-relaxed text-red-200"
        role="alert"
      >
        {proxy.error}
      </p>
    {/if}

    <div>
      <div class="flex items-end gap-2">
        <label class="block w-36" for="telegram-proxy-port">
          <span class="text-[11px] text-slate-500">Порт</span>
          <input
            id="telegram-proxy-port"
            type="text"
            inputmode="numeric"
            autocomplete="off"
            value={portDraft}
            placeholder={proxy ? "" : "Неизвестно"}
            bind:this={portInput}
            oninput={onPortInput}
            onkeydown={onPortKeydown}
            disabled={controlsDisabled}
            aria-invalid={portError ? true : undefined}
            aria-describedby={portError ? "telegram-proxy-port-error" : undefined}
            class="mt-1 w-full rounded-lg border bg-slate-900 px-2 py-1.5 font-mono text-xs text-slate-200 disabled:opacity-50 {portError
              ? 'border-red-500/50'
              : 'border-white/10'}"
          />
        </label>
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
          onclick={() => void savePort()}
          disabled={controlsDisabled || !portChanged}
        >
          Применить порт
        </button>
      </div>
      {#if portError}
        <p
          id="telegram-proxy-port-error"
          class="mt-1 text-[11px] leading-relaxed text-red-300"
          role="alert"
        >
          {portError}
        </p>
      {/if}
    </div>

    <label class="block">
      <span class="text-[11px] text-slate-500">Секрет</span>
      <span class="mt-1 flex gap-2">
        <input
          type="text"
          readonly
          value={proxy?.secret
            ? showSecret
              ? proxy.secret
              : "••••••••••••••••••••••••••••••••"
            : proxy
              ? "Создастся при первом включении"
              : unsupported
                ? "Недоступно в старой службе"
                : "Неизвестно"}
          aria-label="Секрет Telegram-прокси"
          class="min-w-0 flex-1 rounded-lg border border-white/10 bg-slate-950/40 px-2 py-1.5 font-mono text-xs text-slate-200"
        />
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
          onclick={() => (showSecret = !showSecret)}
          disabled={controlsDisabled || !proxy?.secret}
          aria-label={showSecret ? "Скрыть секрет" : "Показать секрет"}
          aria-pressed={showSecret}
        >
          {#if showSecret}<EyeOff size={14} />{:else}<Eye size={14} />{/if}
          {showSecret ? "Скрыть" : "Показать"}
        </button>
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
          onclick={() =>
            void runAction(copyTelegramProxySecret, "Секрет скопирован.")}
          disabled={controlsDisabled || !proxy?.secret}
        >
          <Copy size={14} /> Копировать
        </button>
      </span>
    </label>

    <label class="block">
      <span class="text-[11px] text-slate-500">Ссылка подключения</span>
      <span class="mt-1 flex gap-2">
        <input
          type="text"
          readonly
          value={proxy?.running && proxy.proxy_link
            ? showLink
              ? proxy.proxy_link
              : "••••••••••••••••••••••••••••••••"
            : proxy
              ? "Появится, когда прокси заработает"
              : unsupported
                ? "Недоступно в старой службе"
                : "Неизвестно"}
          aria-label="Ссылка подключения Telegram-прокси"
          class="min-w-0 flex-1 truncate rounded-lg border border-white/10 bg-slate-950/40 px-2 py-1.5 font-mono text-xs text-slate-200"
        />
        <button
          type="button"
          class="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
          onclick={() => (showLink = !showLink)}
          disabled={controlsDisabled || !proxy?.running || !proxy.proxy_link}
          aria-label={showLink
            ? "Скрыть ссылку подключения"
            : "Показать ссылку подключения"}
          aria-pressed={showLink}
        >
          {#if showLink}<EyeOff size={14} />{:else}<Eye size={14} />{/if}
          {showLink ? "Скрыть" : "Показать"}
        </button>
      </span>
    </label>

    {#if confirmRegenerate}
      <p
        class="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs leading-relaxed text-amber-200"
        role="status"
        aria-live="polite"
        aria-atomic="true"
      >
        Нажмите «Точно создать новый секрет?» ещё раз, чтобы подтвердить. Прежняя
        ссылка после этого перестанет работать.
      </p>
    {/if}

    <div class="flex flex-wrap gap-2">
      <button
        type="button"
        class="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-sky-600 px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
        onclick={() =>
          void runAction(
            openTelegramProxyLink,
            "Ссылка передана в Telegram Desktop. Подтвердите подключение в нём.",
          )}
        disabled={controlsDisabled || !proxy?.running || !proxy.proxy_link}
      >
        <ExternalLink size={14} /> Открыть в Telegram
      </button>
      <button
        type="button"
        class="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
        onclick={() =>
          void runAction(copyTelegramProxyLink, "Ссылка подключения скопирована.")}
        disabled={controlsDisabled || !proxy?.running || !proxy.proxy_link}
      >
        <Copy size={14} /> Копировать ссылку
      </button>
      <button
        type="button"
        class="inline-flex cursor-pointer items-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 {confirmRegenerate
          ? 'border-red-500/40 bg-red-500/10 text-red-200 hover:bg-red-500/20'
          : 'border-white/10 bg-slate-800 text-slate-200 hover:bg-slate-700'}"
        onclick={() => void regenerate()}
        disabled={controlsDisabled || !proxy?.secret}
      >
        <RefreshCw size={14} />
        {confirmRegenerate ? "Точно создать новый секрет?" : "Новый секрет"}
      </button>
    </div>

    <p class="text-[11px] leading-relaxed text-slate-500">
      После открытия ссылки Telegram Desktop сам предложит добавить прокси.
      Вручную то же самое находится в настройках Telegram: «Продвинутые» →
      «Тип соединения» → MTProto-прокси, сервер 127.0.0.1 и порт выше. Секрет и
      ссылка подключения содержат секрет: не публикуйте их и не вставляйте в
      чужие чаты. После копирования секрет остаётся в буфере обмена — очистите
      буфер, когда закончите. Любой, кто получит секрет или ссылку, сможет
      пользоваться вашим локальным прокси, пока он включён.
      </p>
    </div>
  </section>
</div>
