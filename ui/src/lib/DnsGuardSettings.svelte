<script lang="ts">
  import { onMount } from "svelte";
  import { ShieldCheck, RotateCcw, Loader2 } from "@lucide/svelte";
  import {
    getDnsGuard,
    setDnsGuard,
    dnsGuardApply,
    dnsGuardRestore,
    dnsGuardRepairBackup,
    dnsGuardDiagnose,
  } from "../tauri";
  import {
    app,
    applyDnsGuardSnapshot,
    beginDnsGuardStateRead,
    isCurrentDnsGuardStateRead,
    markDnsGuardStateUnknown,
    toast,
  } from "../store.svelte";
  import {
    dnsGuardEnableOutcome,
    isDnsGuardSnapshotUnknown,
  } from "./dnsGuardOutcome.js";

  type Mode = "auto" | "always" | "off";
  type Provider = "google" | "comss" | "yandex" | { kind: "custom"; url: string };

  let mode = $state<Mode>("auto");
  let providerKind = $state<string>("google");
  let customUrl = $state("");
  let userConsent = $state(false);
  // Busy живёт в store: уход с подвкладки размонтирует форму, но операция
  // службы продолжается, и запустить вторую поверх неё нельзя.
  const busy = $derived(app.dnsGuardBusy);
  function setBusy(value: boolean): void {
    app.dnsGuardBusy = value;
  }
  let loaded = $state(false);
  let loadedRevision = $state(-1);
  let loadedCasRevision = $state<string | null>(null);
  let settingsUnknown = $state(false);
  const effectiveApplied = $derived(app.dnsGuardApplied === true);
  const effectiveStateUnknown = $derived(
    app.dnsGuardApplied === null || app.dnsGuardStateUnknown !== false,
  );
  const effectiveLoopbackOriginUnknown = $derived(
    app.dnsGuardLoopbackOriginUnknown === true,
  );
  const effectiveBackupUnknown = $derived(app.dnsGuardBackupUnknown === true);
  const canRepairCorruptBackup = $derived(
    effectiveBackupUnknown && !effectiveApplied && !effectiveStateUnknown,
  );
  const effectiveProxyHealth = $derived(app.dnsGuardProxyHealth ?? "unknown");
  const effectiveSpoofed = $derived(app.dnsGuardSpoofed);
  const recommendDoh = $derived(app.dnsGuardRecommendDoh === true);
  const formStale = $derived(
    loaded && loadedRevision !== app.dnsGuardSettingsRevision,
  );
  const settingsDiverged = $derived(app.dnsGuardSettingsDiverged === true);
  const formReady = $derived(
    loaded &&
      !formStale &&
      !settingsUnknown &&
      app.dnsGuardSettingsUnknown === false &&
      loadedCasRevision !== null &&
      loadedCasRevision === app.dnsGuardSettingsCasRevision,
  );

  function currentDnsGuardSnapshot() {
    return {
      applied: app.dnsGuardApplied,
      state_unknown: app.dnsGuardStateUnknown,
      settings_unknown: app.dnsGuardSettingsUnknown,
      settings_diverged: app.dnsGuardSettingsDiverged,
      proxy_health: effectiveProxyHealth,
    };
  }

  // Форма провайдера в нашем плоском виде -> сериализуем как daemon ожидает.
  function providerValue(): unknown {
    if (providerKind === "custom") return { kind: "custom", url: customUrl };
    return { kind: providerKind };
  }

  function applyProvider(p: unknown): boolean {
    if (!p || typeof p !== "object") return false;
    const record = p as Record<string, unknown>;
    const k = record.kind;
    if (k === "custom") {
      if (typeof record.url !== "string" || !/^https:\/\/\S+$/.test(record.url)) {
        return false;
      }
      providerKind = "custom";
      customUrl = record.url;
      return true;
    }
    if (k === "google" || k === "comss" || k === "yandex") {
      providerKind = k;
      customUrl = "";
      return true;
    }
    return false;
  }

  async function load(showErrorToast = true, attempt = 0): Promise<boolean> {
    const seq = beginDnsGuardStateRead();
    try {
      const s = (await getDnsGuard()) as Record<string, unknown> | null;
      if (!applyDnsGuardSnapshot(seq, s)) {
        // Снимок вытеснен более свежим событием или чтением: это не ошибка
        // загрузки, но форму надо один раз перечитать авторитетно.
        if (!isCurrentDnsGuardStateRead(seq)) {
          return attempt < 1 ? load(showErrorToast, attempt + 1) : false;
        }
        loaded = false;
        loadedRevision = -1;
        loadedCasRevision = null;
        if (showErrorToast) {
          toast(
            "DNS Guard",
            "daemon вернул неполное состояние; состояние неизвестно",
            "error",
          );
        }
        return false;
      }
      if (s?.settings_unknown === true) {
        settingsUnknown = true;
        loaded = false;
        loadedRevision = -1;
        loadedCasRevision = null;
        if (showErrorToast) {
          toast(
            "DNS Guard",
            "файл настроек повреждён или недоступен; форма не будет перезаписывать его значениями по умолчанию",
            "error",
          );
        }
        // Снимок получен, но намерение неизвестно: load/check/enable не
        // имеют права отчитываться успехом поверх settings_unknown.
        return false;
      }
      const loadedMode = s?.mode;
      const loadedConsent = s?.user_consent;
      if (
        s?.settings_unknown !== false ||
        typeof s?.settings_diverged !== "boolean" ||
        typeof s?.settings_revision !== "string" ||
        !s.settings_revision ||
        (loadedMode !== "auto" && loadedMode !== "always" && loadedMode !== "off") ||
        typeof loadedConsent !== "boolean" ||
        !applyProvider(s?.provider)
      ) {
        // Неполный снимок не дополняется прежними или default-значениями
        // формы: намерение пользователя неизвестно, сохранение запрещено.
        settingsUnknown = true;
        loaded = false;
        loadedRevision = -1;
        loadedCasRevision = null;
        if (showErrorToast) {
          toast(
            "DNS Guard",
            "daemon не подтвердил полные настройки; форма отключена до повторной загрузки",
            "error",
          );
        }
        return false;
      }
      settingsUnknown = false;
      mode = loadedMode;
      userConsent = loadedConsent;
      loadedRevision = app.dnsGuardSettingsRevision;
      loadedCasRevision = s.settings_revision as string;
      loaded = true;
      return true;
    } catch (e) {
      if (!isCurrentDnsGuardStateRead(seq)) {
        return attempt < 1 ? load(showErrorToast, attempt + 1) : false;
      }
      markDnsGuardStateUnknown(seq);
      loaded = false;
      loadedRevision = -1;
      loadedCasRevision = null;
      if (showErrorToast) {
        toast(
          "DNS Guard",
          `не удалось загрузить, состояние неизвестно: ${String(e)}`,
          "error",
        );
      }
      return false;
    }
  }

  async function persist(): Promise<void> {
    if (busy) return;
    if (!formReady) {
      toast(
        "DNS Guard",
        formStale
          ? "форма устарела после внешнего изменения состояния; значения перечитаны у daemon и не были сохранены"
          : "настройки не подтверждены daemon; сохранение запрещено до повторной загрузки",
        "warning",
      );
      await load(false);
      return;
    }
    setBusy(true);
    try {
      await setDnsGuard(
        {
          mode,
          provider: providerValue(),
          user_consent: userConsent,
        },
        loadedCasRevision,
      );
      const refreshed = await load(false);
      if (!refreshed) {
        toast(
          "DNS Guard",
          "настройки отправлены, но фактическое состояние подтвердить не удалось",
          "warning",
        );
      } else if (isDnsGuardSnapshotUnknown(currentDnsGuardSnapshot())) {
        toast(
          "DNS Guard",
          "настройки отправлены, но состояние DNS Guard неизвестно (fail-closed); успех не подтверждён",
          "warning",
        );
      } else if (settingsDiverged) {
        toast(
          "DNS Guard",
          "файл настроек не описывает живое состояние; проверьте предупреждение выше",
          "warning",
        );
      }
    } catch (e) {
      await load(false);
      toast("DNS Guard", `не удалось сохранить: ${String(e)}`, "error");
    } finally {
      setBusy(false);
    }
  }

  async function enable(): Promise<void> {
    if (busy) return;
    if (!formReady || mode === "off") {
      toast(
        "Защита DNS",
        "форма настроек устарела или не подтверждена; значения перечитаны у daemon",
        "warning",
      );
      await load(false);
      return;
    }
    setBusy(true);
    try {
      await setDnsGuard(
        {
          mode,
          provider: providerValue(),
          user_consent: userConsent,
        },
        loadedCasRevision,
      );
      await dnsGuardApply();
      const refreshed = await load(false);
      if (!refreshed) {
        toast(
          "Защита DNS",
          "включение выполнено, но фактическое состояние подтвердить не удалось",
          "warning",
        );
      } else if (dnsGuardEnableOutcome(currentDnsGuardSnapshot()) === "success") {
        toast("Защита DNS", "включён локальный DoH (127.0.0.1)", "success");
      } else if (dnsGuardEnableOutcome(currentDnsGuardSnapshot()) === "unknown") {
        toast(
          "Защита DNS",
          "состояние DNS Guard неизвестно (fail-closed); включение не считается успешным, даже если proxy выглядит здоровым",
          "warning",
        );
      } else {
        toast(
          "Защита DNS",
          "состояние после включения не подтверждено как здоровое; проверьте предупреждение выше",
          "warning",
        );
      }
    } catch (e) {
      await load(false);
      toast("Защита DNS", `не удалось включить: ${String(e)}`, "error");
    } finally {
      setBusy(false);
    }
  }

  async function repairBackup(): Promise<void> {
    if (busy) return;
    setBusy(true);
    try {
      await dnsGuardRepairBackup();
      const refreshed = await load(false);
      if (!refreshed) {
        toast(
          "Защита DNS",
          "повреждённый backup сброшен, но фактическое состояние подтвердить не удалось; DNS не менялся и автоматический DHCP не выполнялся",
          "warning",
        );
      } else if (
        app.dnsGuardApplied === false &&
        app.dnsGuardBackupUnknown === false &&
        app.dnsGuardSettingsUnknown === false &&
        !effectiveStateUnknown
      ) {
        toast(
          "Защита DNS",
          "DNS не менялся: повреждённый dns_backup.json удалён. Исходные статические серверы остались неизвестны; автоматический DNS (DHCP) не выполнялся.",
          "warning",
        );
      } else {
        toast(
          "Защита DNS",
          "состояние после сброса повреждённого backup не подтверждено как выключенное; DNS не менялся",
          "warning",
        );
      }
    } catch (e) {
      await load(false);
      toast(
        "Защита DNS",
        `не удалось сбросить повреждённый backup; DNS не менялся: ${String(e)}`,
        "error",
      );
    } finally {
      setBusy(false);
    }
  }

  async function disable(): Promise<void> {
    if (busy) return;
    setBusy(true);
    const wasBackupUnknown = effectiveBackupUnknown;
    const wasApplied = effectiveApplied;
    try {
      await dnsGuardRestore();
      const refreshed = await load(false);
      if (!refreshed) {
        toast(
          "Защита DNS",
          "откат выполнен, но фактическое состояние подтвердить не удалось",
          "warning",
        );
      } else if (
        app.dnsGuardApplied === false &&
        app.dnsGuardSettingsUnknown === false &&
        !effectiveStateUnknown
      ) {
        toast(
          "Защита DNS",
          wasBackupUnknown && wasApplied
            ? "DNS переведён на автоматический (DHCP); исходные статические серверы были неизвестны"
            : wasBackupUnknown
              ? "DNS не менялся: guard не был применён, а исходные статические серверы неизвестны из-за повреждённого backup"
              : "настройки DNS восстановлены",
          wasBackupUnknown ? "warning" : "success",
        );
      } else {
        toast(
          "Защита DNS",
          "состояние после отката всё ещё не подтверждено как выключенное",
          "warning",
        );
      }
    } catch (e) {
      await load(false);
      toast(
        "Защита DNS",
        wasBackupUnknown && !wasApplied
          ? `DNS не менялся и автоматический DHCP не выполнялся: ${String(e)}`
          : `не удалось откатить: ${String(e)}`,
        "error",
      );
    } finally {
      setBusy(false);
    }
  }

  async function checkState(): Promise<void> {
    if (busy) return;
    setBusy(true);
    try {
      const refreshed = await load(false);
      if (!refreshed) {
        toast(
          "Защита DNS",
          "не удалось подтвердить состояние; оно считается неизвестным",
          "error",
        );
      } else if (isDnsGuardSnapshotUnknown(currentDnsGuardSnapshot())) {
        toast(
          "Защита DNS",
          "Состояние DNS Guard неизвестно (fail-closed); здоровое или успешное состояние не подтверждено.",
          "warning",
        );
      } else if (effectiveLoopbackOriginUnknown) {
        toast(
          "Защита DNS",
          "Loopback DNS всё ещё имеет неизвестное происхождение.",
          "warning",
        );
      } else if (effectiveBackupUnknown) {
        toast(
          "Защита DNS",
          canRepairCorruptBackup
            ? "Guard не применён, но dns_backup.json повреждён и исходные статические DNS неизвестны. Сброс backup не изменит DNS и не выполнит автоматический DHCP."
            : "Исходные статические DNS неизвестны: откат применённого guard ведёт на автоматический DNS (DHCP).",
          "warning",
        );
      } else if (settingsDiverged) {
        toast(
          "Защита DNS",
          "Файл настроек не описывает живое состояние DNS Guard.",
          "warning",
        );
      } else if (effectiveApplied && effectiveProxyHealth !== "healthy") {
        toast(
          "Защита DNS",
          "Локальный DoH-прокси не подтверждён как здоровый.",
          "warning",
        );
      } else {
        toast("Защита DNS", "Состояние DNS Guard обновлено.", "info");
      }
    } finally {
      setBusy(false);
    }
  }

  async function check(): Promise<void> {
    if (busy) return;
    if (!formReady || mode === "off") {
      toast(
        "Диагностика DNS",
        "форма настроек устарела или не подтверждена; значения перечитаны у daemon",
        "warning",
      );
      await load(false);
      return;
    }
    setBusy(true);
    try {
      const d = (await dnsGuardDiagnose()) as {
        spoofed?: boolean | null;
        recommend_doh?: boolean | null;
      } | null;
      if (!d || (typeof d.spoofed !== "boolean" && d.spoofed !== null)) {
        toast(
          "Диагностика DNS",
          "daemon вернул неполный результат; прежний вердикт сохранён",
          "error",
        );
        return;
      }
      const spoofed = d.spoofed;
      if (typeof spoofed === "boolean") {
        app.dnsGuardSpoofed = spoofed;
        app.dnsGuardRecommendDoh =
          typeof d.recommend_doh === "boolean" ? d.recommend_doh : null;
      }
      const refreshed = await load(false);
      if (spoofed === null) {
        toast(
          "Диагностика DNS",
          "вердикт неизвестен: измерение неполное или системный DNS уже идёт через guard; прежний результат не заменён чистым",
          "warning",
        );
      } else {
        const snapshotUnknown = isDnsGuardSnapshotUnknown(
          currentDnsGuardSnapshot(),
        );
        toast(
          "Диагностика DNS",
          `${spoofed ? "обнаружена подмена DNS провайдером" : "подмены не обнаружено"}${snapshotUnknown ? "; состояние DNS Guard неизвестно (fail-closed)" : refreshed ? "" : "; фактическое состояние подтвердить не удалось"}`,
          spoofed || !refreshed ? "error" : snapshotUnknown ? "warning" : "success",
        );
      }
    } catch (e) {
      await load(false);
      toast(
        "Диагностика DNS",
        `ошибка: ${String(e)}; прежний вердикт не заменён чистым`,
        "error",
      );
    } finally {
      setBusy(false);
    }
  }

  onMount(() => void load());
</script>

<section class="rounded-2xl border border-white/5 bg-slate-900/60 p-5 space-y-4">
  <div class="flex items-center gap-2">
    <ShieldCheck size={18} class="text-indigo-400" />
    <h2 class="text-sm font-semibold text-slate-100">Защита DNS (DoH)</h2>
  </div>
  <p class="text-xs text-slate-400">
    Автоматически обнаруживать подмену DNS провайдером, чистить кэш и переводить
    систему на зашифрованный DNS (DoH) с откатом при выключении обхода.
  </p>
  {#if settingsUnknown}
    <p class="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
      Файл настроек DNS Guard повреждён, недоступен или daemon не подтвердил
      его состояние. Режим, провайдер и согласие неизвестны, поэтому форма
      отключена и не перезапишет файл значениями по умолчанию. Откат DNS
      остаётся доступен; для ремонта исправьте или удалите dns_guard.json в
      каталоге данных службы и обновите состояние.
    </p>
  {:else if formStale}
    <p class="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
      Форма настроек устарела после внешнего изменения состояния DNS Guard и
      отключена, чтобы не перезаписать daemon старыми значениями.
      <button type="button" class="underline" onclick={() => void load()}>
        Обновить форму
      </button>
    </p>
  {:else if settingsDiverged}
    <p class="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
      Файл настроек не описывает живое состояние DNS Guard. Обновите форму и
      повторно примените настройки либо откатите DNS; до этого форма не
      считается описанием работающей защиты.
      <button type="button" class="underline" onclick={() => void load()}>
        Обновить форму
      </button>
    </p>
  {/if}
  {#if effectiveLoopbackOriginUnknown}
    <p class="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
      Адаптер уже использует loopback DNS, но происхождение неизвестно. Исходный
      backup сохранён; daemon не занимает порт 53 заново и не перехватывает этот
      DNS, пока происхождение не доказано или вы не исправите настройки вручную.
      Новый proxy для suspicious loopback не запускается. После исправления
      нажмите «Откатить DNS», чтобы daemon повторно проверил адаптер и снял
      fail-closed состояние.
    </p>
  {:else if effectiveStateUnknown}
    <p class="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
      Состояние DNS Guard неизвестно: фактические настройки адаптера не
      подтверждены. Защита считается включённой fail-closed до повторной проверки.
    </p>
  {/if}
  {#if effectiveBackupUnknown && effectiveApplied}
    <p class="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
      Исходный backup DNS отсутствует или повреждён, поэтому прежние статические
      серверы неизвестны. Откат переведёт этот адаптер на автоматический DNS
      (DHCP), а не восстановит прежние серверы.
    </p>
  {:else if canRepairCorruptBackup}
    <p class="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
      Guard не применён и релевантного loopback DNS нет, но dns_backup.json
      повреждён, поэтому исходные статические серверы неизвестны. Сброс
      повреждённого backup только удалит этот файл: DNS не изменится и
      автоматический DNS (DHCP) не будет выполнен.
    </p>
  {/if}
  {#if effectiveApplied && effectiveProxyHealth !== "healthy"}
    <p class="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
      {effectiveProxyHealth === "unhealthy"
        ? "Локальный DoH-прокси не обслуживает DNS. Daemon автоматически пытается восстановить listener-ы с ограниченной частотой; до восстановления защита не считается здоровой."
        : effectiveProxyHealth === "degraded"
          ? "Listener-ы локального DoH-прокси живы, но пересылка через DoH или шлюз не подтверждена либо завершается ошибкой. Daemon периодически повторяет проверку; защита не считается здоровой."
          : "Здоровье локального DoH-прокси неизвестно или прокси не запущен; защита не считается здоровой до подтверждения."}
    </p>
  {/if}
  {#if effectiveSpoofed === true && !effectiveStateUnknown}
    <p class="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
      Обнаружена подмена DNS провайдером.
      {effectiveApplied
        ? "Защита DNS включена."
        : recommendDoh
          ? "Рекомендуется включить защиту DNS."
          : "Проверьте настройки DNS Guard."}
    </p>
  {:else if app.dnsGuardApplied !== null && !effectiveStateUnknown}
    <p class="text-xs text-slate-400">
      Состояние защиты DNS: {effectiveApplied
        ? `включена, прокси ${effectiveProxyHealth === "healthy" ? "здоров" : "не подтверждён как здоровый"}`
        : "выключена"}.
    </p>
  {/if}

  <fieldset class="space-y-2" disabled={!formReady || busy}>
    <legend class="text-xs text-slate-300">Режим</legend>
    <label class="flex items-center gap-2 text-sm text-slate-200">
      <input type="radio" bind:group={mode} value="auto" disabled={!formReady || busy} onchange={() => void persist()} />
      Автоматически (при обнаружении подмены)
    </label>
    <label class="flex items-center gap-2 text-sm text-slate-200">
      <input type="radio" bind:group={mode} value="always" disabled={!formReady || busy} onchange={() => void persist()} />
      Всегда включать вместе с обходом
    </label>
    <label class="flex items-center gap-2 text-sm text-slate-200">
      <input type="radio" bind:group={mode} value="off" disabled={!formReady || busy} onchange={() => void persist()} />
      Выключено
    </label>
  </fieldset>

  <div class="flex items-center gap-2">
    <label class="text-xs text-slate-300" for="dns-provider">Провайдер DoH</label>
    <select
      id="dns-provider"
      class="rounded-lg bg-slate-800/50 px-2 py-1 text-sm text-slate-200"
      bind:value={providerKind}
      onchange={() => void persist()}
      disabled={!formReady || busy || mode === "off"}
    >
      <option value="google">Google</option>
      <option value="comss">Comss</option>
      <option value="yandex">Яндекс</option>
      <option value="custom">Свой URL</option>
    </select>
    {#if providerKind === "custom"}
      <input
        class="flex-1 rounded-lg bg-slate-800/50 px-2 py-1 text-sm text-slate-200"
        placeholder="https://…/dns-query"
        bind:value={customUrl}
        onchange={() => void persist()}
        disabled={!formReady || busy || mode === "off"}
      />
    {/if}
  </div>

  <label class="flex items-center gap-2 text-xs text-slate-300">
    <input type="checkbox" bind:checked={userConsent} disabled={!formReady || busy} onchange={() => void persist()} />
    Разрешить авто-включение DoH при обнаружении подмены (без вопроса)
  </label>

  <div class="flex flex-wrap gap-2">
    <button type="button" class="rounded-lg bg-emerald-600 px-3 py-1.5 text-sm text-white disabled:opacity-50"
      disabled={!formReady || busy || mode === "off"} onclick={() => void check()}>
      Проверить DNS
    </button>
    <button type="button" class="inline-flex items-center gap-1 rounded-lg bg-indigo-600 px-3 py-1.5 text-sm text-white disabled:opacity-50"
      disabled={busy || (!effectiveStateUnknown && !effectiveApplied && (!formReady || mode === "off"))} onclick={() => void (effectiveStateUnknown ? checkState() : effectiveApplied ? disable() : enable())}>
      {#if busy}<Loader2 size={14} class="animate-spin" />{/if}{effectiveStateUnknown ? "Обновить состояние" : effectiveApplied ? "Выключить защиту" : "Включить защиту"}
    </button>
    <button type="button" class="inline-flex items-center gap-1 rounded-lg bg-slate-700 px-3 py-1.5 text-sm text-slate-200 disabled:opacity-50"
      disabled={busy} onclick={() => void (canRepairCorruptBackup ? repairBackup() : disable())}>
      <RotateCcw size={14} />{canRepairCorruptBackup ? "Сбросить повреждённый backup" : effectiveBackupUnknown ? "Перевести DNS на автоматический" : "Откатить DNS"}
    </button>
  </div>
</section>
