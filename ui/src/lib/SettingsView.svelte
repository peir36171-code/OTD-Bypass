<script lang="ts">
  import DnsGuardSettings from "./DnsGuardSettings.svelte";
  import { onMount, tick, untrack } from "svelte";
  import {
    Settings,
    RefreshCw,
    FolderOpen,
    Power,
    ShieldAlert,
    Keyboard,
    Info,
    Loader2,
    CheckCircle2,
    XCircle,
    ExternalLink,
    Activity,
    Plus,
    Trash2,
    RotateCcw,
    Download,
    History,
  } from "@lucide/svelte";
  import {
    app,
    beginUninstallPreparation,
    checkUpdates,
    completeUninstallFlow,
    destructiveOperationBusy,
    formatMegabytes,
    installSelectedVersion,
    installUpdate,
    loadAutostart,
    loadReleases,
    setAutostartEnabled,
    toggleAutostart,
    uninstallApplication,
    updateRules,
    toast,
    refreshWatchdog,
    saveWatchdog,
    refreshAnticheat,
    saveAnticheat,
    refreshUiSettings,
    saveUiSettings,
  } from "../store.svelte";
  import { openLogs, quitApp } from "../tauri";
  import {
    ANTICHEAT_LIMITS,
    UI_SETTINGS_LIMITS,
    WATCHDOG_RECOMMENDED,
    type HoverTipScope,
    type HoverUrlStyle,
    type AnticheatConfig,
    type AnticheatPauseMode,
    type AnticheatRule,
    type UiSettingsConfig,
    type WatchdogConfig,
  } from "../types";

  // Локальная защита этого экземпляра экрана; владение потоком, состояние
  // автозапуска и busy для пересозданного экрана держит store.
  type SettingsTab = "main" | "bypass" | "interface" | "app";

  const settingsTabs: Array<{
    id: SettingsTab;
    label: string;
    icon: typeof Settings;
  }> = [
    { id: "main", label: "Основные", icon: Settings },
    { id: "bypass", label: "Обход", icon: Activity },
    { id: "interface", label: "Интерфейс", icon: Keyboard },
    { id: "app", label: "Приложение", icon: Info },
  ];
  let { settingsTab = $bindable("main") }: { settingsTab?: SettingsTab } =
    $props();

  async function onSettingsTabKeydown(
    event: KeyboardEvent,
    index: number,
  ): Promise<void> {
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight") {
      nextIndex = (index + 1) % settingsTabs.length;
    } else if (event.key === "ArrowLeft") {
      nextIndex = (index - 1 + settingsTabs.length) % settingsTabs.length;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = settingsTabs.length - 1;
    } else {
      return;
    }
    event.preventDefault();
    const next = settingsTabs[nextIndex];
    settingsTab = next.id;
    await tick();
    document.getElementById(`settings-tab-${next.id}`)?.focus();
  }

  let uninstallFlowBusy = $state(false);
  // Индикатор опирается на фактическое состояние store: отклонённое по
  // блокировке обновление правил спиннер не показывает и не держит таймером.
  let updating = $derived(app.rulesUpdateBusy);
  let appVersion = $state("");
  let selectedVersion = $state("");
  let removeDataOnUninstall = $state(false);
  let watchdogBusy = $state(false);
  let intervalDraft = $state<number>(WATCHDOG_RECOMMENDED.intervalSecs);
  let thresholdDraft = $state<number>(WATCHDOG_RECOMMENDED.failThreshold);
  let acInitialized: AnticheatConfig | null = null;
  let acBaseline = $state<AnticheatConfig | null>(null);
  let ruleSeq = 0;
  const nextRuleId = (): string => `ac-${++ruleSeq}`;
  let wdInitialized: WatchdogConfig | null = null;
  let wdBaseline = $state<WatchdogConfig | null>(null);
  let anticheatBusy = $state(false);
  let anticheatReady = $derived(
    app.online &&
      app.anticheatLoaded &&
      !app.anticheatRefreshing &&
      acBaseline !== null,
  );
  let acEnabled = $state(false);
  let acIntervalDraft = $state<number>(ANTICHEAT_LIMITS.recommendedIntervalSecs);
  let acRules = $state<AnticheatRule[]>([]);
  let newProcess = $state("");
  let hotkeyDraft = $state<string>(UI_SETTINGS_LIMITS.hotkeyDefault);
  let linkOpenDraft = $state<boolean>(true);
  let clipboardHintDraft = $state<boolean>(true);
  let updateIntervalDraft = $state<number>(UI_SETTINGS_LIMITS.updateCheckDefaultSecs);
  let hoverTipDraft = $state<boolean>(false);
  let hoverScopeDraft = $state<HoverTipScope>("browser");
  let hoverExperimentalDraft = $state<boolean>(false);
  let hoverDelayDraft = $state<number>(UI_SETTINGS_LIMITS.hoverDelayDefaultMs);
  let hoverUrlStyleDraft = $state<HoverUrlStyle>("host");
  let hoverAutoHideDraft = $state<number>(UI_SETTINGS_LIMITS.hoverAutoHideDefaultSecs);
  let hoverExcludedDraft = $state<string>("");
  let uiInitialized: UiSettingsConfig | null = null;
  let savingUiSettings = $state(false);
  let notifiedUiSettings: UiSettingsConfig | null = null;

  // Старая служба не знает нового поля — не даём чекбоксу выглядеть рабочим.
  // Проверяем только после загрузки конфига: дефолт store не должен включать
  // контролы, которые служба затем проигнорирует.
  let hoverExperimentalSupported = $derived(
    app.uiSettingsLoaded && app.protocolVersion >= 11,
  );
  // Настройки 1.0.5+: протокол 12. Старая служба их не поймёт, поэтому
  // контролы выключены, пока протокол не подтверждён статусом.
  let hoverTuningSupported = $derived(
    app.uiSettingsLoaded && app.protocolVersion >= 12,
  );
  // Кнопки используют тот же предикат, что и store: тест во всех состояниях,
  // неподтверждённый winws и чужие мутации не должны расходиться с логикой.
  let rulesOperationBusy = $derived(destructiveOperationBusy("rules"));
  let installOperationBusy = $derived(destructiveOperationBusy("install"));
  let uninstallOperationBusy = $derived(destructiveOperationBusy("uninstall"));
  let removeDataDisabled = $derived(
    app.autostartBusy ||
      uninstallFlowBusy ||
      app.uninstallBusy ||
      app.uninstallPreparing ||
      app.updateBusy,
  );
  let linkSettingsDisabled = $derived(app.protocolVersion < 10);
  let hoverExperimentalDisabled = $derived(
    !hoverTipDraft || !hoverExperimentalSupported || app.protocolVersion < 10,
  );

  function parseExcluded(text: string): string[] {
    return text
      .split(/[\n,;]+/)
      .map((item) => item.trim().replace(/^"|"$/g, "").toLowerCase())
      .filter(Boolean)
      .slice(0, UI_SETTINGS_LIMITS.hoverExcludedMax);
  }

  // Сравниваем смысл, а не форматирование: запятая, точка с запятой и
  // перевод строки дают один и тот же список.
  function sameExcluded(a: string[], b: string[] | undefined): boolean {
    const left = a.map((item) => item.toLowerCase());
    const right = (b ?? []).map((item) => item.trim().toLowerCase());
    return (
      left.length === right.length && left.every((item, index) => item === right[index])
    );
  }

  function formatExcluded(list: string[] | undefined): string {
    return (list ?? []).join(", ");
  }

  // Внешняя смена настроек из трея не должна молча стирать несохранённую форму.
  let uiSettingsDirty = $derived.by(() => {
    const cfg = app.uiSettings;
    if (!cfg || !uiInitialized) return false;
    return (
      hotkeyDraft !== cfg.hotkey ||
      linkOpenDraft !== cfg.link_open_enabled ||
      clipboardHintDraft !== cfg.clipboard_hint ||
      updateIntervalDraft !== cfg.update_check_interval_secs ||
      hoverTipDraft !== cfg.hover_tip ||
      hoverScopeDraft !== cfg.hover_scope ||
      hoverExperimentalDraft !== (cfg.hover_experimental_scan ?? false) ||
      hoverDelayDraft !== (cfg.hover_delay_ms ?? UI_SETTINGS_LIMITS.hoverDelayDefaultMs) ||
      hoverUrlStyleDraft !== (cfg.hover_url_style ?? "host") ||
      hoverAutoHideDraft !==
        (cfg.hover_auto_hide_secs ?? UI_SETTINGS_LIMITS.hoverAutoHideDefaultSecs) ||
      !sameExcluded(parseExcluded(hoverExcludedDraft), cfg.hover_excluded_processes)
    );
  });

  function sameAnticheatDraft(a: AnticheatConfig, b: AnticheatConfig): boolean {
    if (
      a.enabled !== b.enabled ||
      a.scan_interval_secs !== b.scan_interval_secs ||
      a.rules.length !== b.rules.length
    ) {
      return false;
    }
    return a.rules.every((rule, index) => {
      const other = b.rules[index];
      return (
        rule.process === other.process &&
        rule.enabled === other.enabled &&
        rule.mode === other.mode &&
        rule.delay_secs === other.delay_secs
      );
    });
  }

  let anticheatDirty = $derived.by(() => {
    const baseline = acBaseline;
    if (!baseline) return false;
    return !sameAnticheatDraft(baseline, {
      ...baseline,
      enabled: acEnabled,
      scan_interval_secs: acIntervalDraft,
      rules: acRules.map((rule) => ({ ...rule })),
    });
  });
  let watchdogDirty = $derived(
    wdBaseline !== null &&
      (intervalDraft !== wdBaseline.check_interval_secs ||
        thresholdDraft !== wdBaseline.fail_threshold),
  );

  async function loadVersion(): Promise<void> {
    try {
      const { getVersion } = await import("@tauri-apps/api/app");
      appVersion = await getVersion();
    } catch {
      // Вне Tauri (браузер/preview) оставляем версию из package.json.
    }
  }

  async function doUpdate(): Promise<void> {
    if (updating) return;
    // Спиннер — производное от app.rulesUpdateBusy, поэтому сразу
    // отклонённый по блокировке вызов его не включает.
    await updateRules();
  }

  async function doOpenLogs(): Promise<void> {
    try {
      await openLogs();
    } catch (e) {
      toast("Не удалось открыть логи", String(e), "error");
    }
  }

  async function doQuit(): Promise<void> {
    try {
      await quitApp();
    } catch (e) {
      toast("Ошибка выхода", String(e), "error");
    }
  }

  onMount(() => {
    void loadAutostart();
    void loadVersion();
    void refreshWatchdog();
    void refreshAnticheat();
    // Единственный инициатор загрузки — init() в store; здесь только догрузка
    // настроек для уже открытого окна (без self-invalidation эффекта).
    void refreshUiSettings();
  });

  // Не затираем черновик во время сохранения, но подхватываем значения,
  // пришедшие из службы (в том числе после перезапуска GUI).
  // Новая загрузка (старт, появление службы, смена протокола) — это смена
  // источника правды: применяем конфиг целиком, даже если черновик отличается,
  // иначе после перезапуска службы форма осталась бы со старыми значениями.
  let uiForceApply = false;
  let uiLoadedSeen = app.uiSettingsLoaded;
  $effect(() => {
    const loaded = app.uiSettingsLoaded;
    if (loaded && !uiLoadedSeen) uiForceApply = true;
    uiLoadedSeen = loaded;

    const cfg = app.uiSettings;
    if (!cfg || app.uiSettingsBusy) return;
    if (cfg === uiInitialized && !uiForceApply) return;
    if (!uiForceApply && untrack(() => uiSettingsDirty) && !savingUiSettings) {
      // Данные службы обновились (например, из трея), но форму трогать нельзя.
      // Один конфиг — одно уведомление, даже если событий пришло несколько.
      if (notifiedUiSettings !== cfg) {
        toast(
          "Настройки изменены вне окна",
          "Сохранённые значения обновлены; ваши несохранённые правки остались в форме.",
          "info",
        );
        notifiedUiSettings = cfg;
      }
      uiInitialized = cfg;
      return;
    }
    uiForceApply = false;
    applyUiConfig(cfg);
  });

  // Применяем каждый пришедший из daemon конфиг (в том числе новые дефолты
  // после UpdateRules), но не затираем черновик во время сохранения.
  $effect(() => {
    const cfg = app.anticheat;
    if (!cfg || anticheatBusy || cfg === acInitialized || anticheatDirty) return;
    acEnabled = cfg.enabled;
    acIntervalDraft = cfg.scan_interval_secs;
    acRules = cfg.rules.map((rule) => ({ ...rule, id: nextRuleId() }));
    acBaseline = { ...cfg, rules: cfg.rules.map((rule) => ({ ...rule })) };
    acInitialized = cfg;
  });

  let latestUpdate = $derived(app.update?.release ?? null);
  let latestRules = $derived(app.update?.rules_update ?? null);
  let currentVersion = $derived(app.appVersion || appVersion);
  let releasesList = $derived(app.releases?.releases ?? []);
  let releasesCurrent = $derived(app.releases?.current_version || currentVersion);
  let selectedRelease = $derived(
    releasesList.find((release) => release.version === selectedVersion) ?? releasesList[0] ?? null,
  );
  let selectedRelation = $derived(
    selectedRelease ? compareVersions(selectedRelease.version, releasesCurrent) : 0,
  );
  let watchdog = $derived(app.watchdog);
  let reactionSecs = $derived(
    (watchdog?.check_interval_secs ?? 0) * (watchdog?.fail_threshold ?? 0),
  );

  $effect(() => {
    const cfg = watchdog;
    if (!cfg || watchdogBusy || cfg === wdInitialized || watchdogDirty) return;
    intervalDraft = cfg.check_interval_secs;
    thresholdDraft = cfg.fail_threshold;
    wdBaseline = { ...cfg };
    wdInitialized = cfg;
  });

  $effect(() => {
    const list = app.releases;
    if (!list || list.releases.length === 0) return;
    if (!list.releases.some((release) => release.version === selectedVersion)) {
      selectedVersion = list.releases.some((release) => release.version === list.current_version)
        ? list.current_version
        : list.releases[0].version;
    }
  });

  function compareVersions(a: string, b: string): number {
    const core = (value: string): number[] =>
      value.split("-")[0].split(".").map((part) => Number(part) || 0);
    const left = core(a);
    const right = core(b);
    for (let index = 0; index < 3; index += 1) {
      const diff = (left[index] ?? 0) - (right[index] ?? 0);
      if (diff !== 0) return diff;
    }
    if (a === b) return 0;
    const leftPre = a.includes("-");
    const rightPre = b.includes("-");
    if (leftPre !== rightPre) return leftPre ? -1 : 1;
    return a < b ? -1 : 1;
  }

  async function chooseVersion(): Promise<void> {
    if (!selectedRelease) return;
    const target = selectedRelease.version;
    const message =
      selectedRelation < 0
        ? `Откатиться с ${releasesCurrent} на ${target}? Настройки и списки сохранятся, но старая версия может не понимать новые настройки.`
        : selectedRelation === 0
          ? `Переустановить версию ${target}? Настройки и списки сохранятся.`
          : `Установить версию ${target} вместо ${releasesCurrent}? Настройки и списки сохранятся.`;
    if (!window.confirm(message)) return;
    await installSelectedVersion(selectedRelease);
  }

  async function removeApplication(): Promise<void> {
    // Подготовку не начинаем поверх идущего переключения автозапуска:
    // wasAutostart мог быть захвачен как false, а позднее завершение toggle
    // включило бы автозапуск поверх удаления.
    if (
      app.autostartBusy ||
      uninstallFlowBusy ||
      app.uninstallBusy ||
      app.uninstallPreparing
    ) {
      return;
    }
    uninstallFlowBusy = true;
    let uninstallToken: number | null = null;
    try {
      // Состояние автозапуска должно быть известно до подтверждения. Если
      // первая загрузка ещё идёт, дожидаемся её; если она завершилась
      // ошибкой, повторяем загрузку и при повторной ошибке честно отказываем,
      // а не удаляем вслепую с wasAutostart=false.
      const autostartKnown = await loadAutostart();
      if (!autostartKnown || app.autostart === null) {
        toast(
          "Удаление недоступно",
          "Не удалось определить состояние автозапуска GUI. Попробуйте ещё раз.",
          "warning",
        );
        return;
      }
      const removeData = removeDataOnUninstall;
      const dataNote = removeData
        ? "Настройки, списки и правила тоже будут удалены без восстановления."
        : "Настройки и списки останутся для будущей установки.";
      const message = `Удалить OTD-Bypass? Обход остановится, DNS вернётся как был, служба, файлы приложения и исходный OTD-Bypass.exe будут удалены. Автозапуск окна выключится. ${dataNote}`;
      if (!window.confirm(message)) return;

      // Резерв в store до отключения автозапуска: подготовительная фаза внутри
      // общей блокировки, двойной клик и пересозданный экран вторую подготовку
      // не запустят, а тумблер не переключится поверх потока.
      uninstallToken = beginUninstallPreparation();
      if (uninstallToken === null) {
        toast(
          "Удаление недоступно",
          "Сначала остановите тест или дождитесь завершения другой операции.",
          "warning",
        );
        return;
      }
      // Переключение могло начаться, пока шло подтверждение, в прежнем
      // экземпляре экрана. Поверх него удаление не начинаем.
      if (app.autostartBusy) {
        toast(
          "Удаление недоступно",
          "Дождитесь завершения переключения автозапуска и попробуйте ещё раз.",
          "warning",
        );
        return;
      }
      // После резерва перечитываем автозапуск и только теперь захватываем
      // wasAutostart: переключение, успевшее завершиться до резерва, уже
      // отражено, а новое переключение блокирует резерв store.
      const autostartRechecked = await loadAutostart();
      if (!autostartRechecked || app.autostart === null || app.autostartBusy) {
        toast(
          "Удаление недоступно",
          "Не удалось определить состояние автозапуска GUI. Попробуйте ещё раз.",
          "warning",
        );
        return;
      }
      const wasAutostart = app.autostart;
      let autostartDisabled = false;
      let uninstallStarted = false;
      try {
        if (wasAutostart) {
          await setAutostartEnabled(false);
          autostartDisabled = true;
        }
        uninstallStarted = await uninstallApplication(removeData, uninstallToken);
      } catch (e) {
        toast("Не удалось выключить автозапуск", String(e), "error");
      }
      // Восстанавливаем автозапуск, только если именно эта операция его
      // отключила и удаление не началось. Резерв и busy в store держим до
      // полного завершения восстановления: пересозданный экран не начнёт
      // второе удаление и не переключит автозапуск поверх восстановления.
      if (!uninstallStarted && autostartDisabled) {
        try {
          await setAutostartEnabled(true);
        } catch (e) {
          toast(
            "Приложение не удалено",
            `Автозапуск GUI восстановить не удалось: ${String(e)}. Включите его тумблером выше при необходимости.`,
            "warning",
          );
        }
      }
    } finally {
      if (uninstallToken !== null) completeUninstallFlow(uninstallToken);
      uninstallFlowBusy = false;
    }
  }

  function clamp(value: number, min: number, max: number): number {
    if (!Number.isFinite(value)) return min;
    return Math.min(max, Math.max(min, Math.round(value)));
  }

  function applyUiConfig(cfg: UiSettingsConfig): void {
    hotkeyDraft = cfg.hotkey;
    linkOpenDraft = cfg.link_open_enabled;
    clipboardHintDraft = cfg.clipboard_hint;
    updateIntervalDraft = cfg.update_check_interval_secs;
    hoverTipDraft = cfg.hover_tip;
    hoverScopeDraft = cfg.hover_scope;
    hoverExperimentalDraft = cfg.hover_experimental_scan ?? false;
    hoverDelayDraft = cfg.hover_delay_ms ?? UI_SETTINGS_LIMITS.hoverDelayDefaultMs;
    hoverUrlStyleDraft = cfg.hover_url_style ?? "host";
    hoverAutoHideDraft =
      cfg.hover_auto_hide_secs ?? UI_SETTINGS_LIMITS.hoverAutoHideDefaultSecs;
    hoverExcludedDraft = formatExcluded(cfg.hover_excluded_processes);
    uiInitialized = cfg;
    notifiedUiSettings = null;
  }

  async function saveInterfaceSettings(): Promise<void> {
    if (app.uiSettingsBusy) return;
    const next: UiSettingsConfig = {
      hotkey: hotkeyDraft.trim() || UI_SETTINGS_LIMITS.hotkeyDefault,
      link_open_enabled: linkOpenDraft,
      clipboard_hint: clipboardHintDraft,
      update_check_interval_secs: clamp(
        updateIntervalDraft,
        UI_SETTINGS_LIMITS.updateCheckMinSecs,
        UI_SETTINGS_LIMITS.updateCheckMaxSecs,
      ),
      hover_tip: hoverTipDraft,
      hover_scope: hoverScopeDraft,
      // Выключенная подсказка не должна оставлять «застрявший» режим.
      hover_experimental_scan: hoverTipDraft && hoverExperimentalDraft,
      hover_delay_ms: clamp(
        hoverDelayDraft,
        UI_SETTINGS_LIMITS.hoverDelayMinMs,
        UI_SETTINGS_LIMITS.hoverDelayMaxMs,
      ),
      hover_url_style: hoverUrlStyleDraft,
      hover_auto_hide_secs: clamp(
        hoverAutoHideDraft,
        0,
        UI_SETTINGS_LIMITS.hoverAutoHideMaxSecs,
      ),
      hover_excluded_processes: parseExcluded(hoverExcludedDraft),
    };
    savingUiSettings = true;
    try {
      const saved = await saveUiSettings(next);
      // Только подтверждённый ответ службы можно переносить в черновики:
      // при ошибке/устаревшем ответе правки пользователя остаются на месте.
      if (saved) {
        const confirmed = app.uiSettings;
        if (confirmed) applyUiConfig(confirmed);
      }
    } finally {
      savingUiSettings = false;
    }
  }

  async function toggleWatchdog(): Promise<void> {
    if (!watchdog || watchdogBusy) return;
    watchdogBusy = true;
    try {
      const next = { ...watchdog, enabled: !watchdog.enabled };
      await saveWatchdog(next);
      wdBaseline = { ...next };
      toast(
        next.enabled ? "Самолечение включено" : "Самолечение выключено",
        next.enabled
          ? `Служба будет проверять обход каждые ${next.check_interval_secs} с.`
          : "Служба больше не будет переключать стратегии сама.",
        next.enabled ? "success" : "info",
      );
    } catch (e) {
      toast("Не удалось сохранить настройку", String(e), "error");
    } finally {
      watchdogBusy = false;
    }
  }

  async function saveAdvanced(): Promise<void> {
    if (!watchdog || watchdogBusy) return;
    watchdogBusy = true;
    try {
      const next: WatchdogConfig = {
        ...watchdog,
        check_interval_secs: clamp(
          intervalDraft,
          WATCHDOG_RECOMMENDED.minIntervalSecs,
          WATCHDOG_RECOMMENDED.maxIntervalSecs,
        ),
        fail_threshold: clamp(
          thresholdDraft,
          WATCHDOG_RECOMMENDED.minFailThreshold,
          WATCHDOG_RECOMMENDED.maxFailThreshold,
        ),
      };
      intervalDraft = next.check_interval_secs;
      thresholdDraft = next.fail_threshold;
      await saveWatchdog(next);
      wdBaseline = { ...next };
      toast(
        "Настройки самолечения сохранены",
        `Проверка каждые ${next.check_interval_secs} с, переключение после ${next.fail_threshold} провалов (~${next.check_interval_secs * next.fail_threshold} с).`,
        "success",
      );
    } catch (e) {
      toast("Не удалось сохранить настройки", String(e), "error");
    } finally {
      watchdogBusy = false;
    }
  }

  function addAnticheatRule(): void {
    const process = newProcess.trim();
    if (!process) return;
    if (acRules.length >= ANTICHEAT_LIMITS.maxRules) {
      toast("Лимит правил", `Максимум ${ANTICHEAT_LIMITS.maxRules} правил.`, "warning");
      return;
    }
    if (acRules.some((rule) => rule.process.toLowerCase() === process.toLowerCase())) {
      toast("Такое правило уже есть", process, "warning");
      return;
    }
    acRules = [
      ...acRules,
      { process, enabled: true, mode: "full", delay_secs: 0, id: nextRuleId() },
    ];
    newProcess = "";
  }

  function currentAnticheatConfig(customRules: boolean): AnticheatConfig {
    return {
      enabled: acEnabled,
      scan_interval_secs: clamp(
        acIntervalDraft,
        ANTICHEAT_LIMITS.minIntervalSecs,
        ANTICHEAT_LIMITS.maxIntervalSecs,
      ),
      rules: acRules.map((rule) => ({
        process: rule.process.trim(),
        enabled: rule.enabled,
        mode: rule.mode,
        delay_secs: clamp(rule.delay_secs, 0, ANTICHEAT_LIMITS.maxDelaySecs),
      })),
      custom_rules: customRules,
    };
  }

  async function saveAnticheatRules(): Promise<void> {
    if (anticheatBusy || !anticheatReady) return;
    anticheatBusy = true;
    try {
      const config = currentAnticheatConfig(true);
      await saveAnticheat(config);
      acBaseline = { ...config, rules: config.rules.map((rule) => ({ ...rule })) };
      toast(
        "Правила паузы сохранены",
        `Сканирование каждые ${config.scan_interval_secs} с, правил: ${config.rules.length}. Служба применила их сразу.`,
        "success",
      );
    } catch (e) {
      toast("Не удалось сохранить правила", String(e), "error");
    } finally {
      anticheatBusy = false;
    }
  }

  async function resetAnticheatRules(): Promise<void> {
    if (anticheatBusy || !anticheatReady) return;
    anticheatBusy = true;
    try {
      const fromManifest = (app.manifest?.anticheat_processes ?? [])
        .filter((name) => name.trim().toLowerCase().endsWith(".exe"))
        .map((name) => ({
          process: name.trim(),
          enabled: true,
          mode: "full" as AnticheatPauseMode,
          delay_secs: 0,
        }));
      const config: AnticheatConfig = {
        enabled: acEnabled,
        scan_interval_secs: ANTICHEAT_LIMITS.recommendedIntervalSecs,
        rules: fromManifest,
        custom_rules: false,
      };
      await saveAnticheat(config);
      acBaseline = { ...config, rules: config.rules.map((rule) => ({ ...rule })) };
      acIntervalDraft = config.scan_interval_secs;
      acRules = config.rules.map((rule) => ({ ...rule, id: nextRuleId() }));
      toast(
        "Вернулись к правилам манифеста",
        "Новый список античитов будет приходить вместе с обновлением правил.",
        "success",
      );
    } catch (e) {
      toast("Не удалось сбросить правила", String(e), "error");
    } finally {
      anticheatBusy = false;
    }
  }
</script>

<div class="space-y-5">
  <section
    class="flex items-center justify-between gap-4 rounded-2xl border border-white/5 bg-slate-900/60 p-5"
  >
    <div>
      <div class="flex items-center gap-2">
        <Settings size={18} class="text-slate-300" />
        <h1 class="text-lg font-semibold text-slate-100">Настройки</h1>
      </div>
      <p class="mt-1 text-sm text-slate-400">
        Основные параметры, обход, интерфейс и служебная информация.
      </p>
    </div>
  </section>

  <div
    class="flex flex-wrap gap-1 rounded-xl border border-white/5 bg-slate-900/60 p-1"
    role="tablist"
    aria-label="Подвкладки настроек"
  >
    {#each settingsTabs as item, index (item.id)}
      {@const Icon = item.icon}
      <button
        type="button"
        id={`settings-tab-${item.id}`}
        role="tab"
        aria-selected={settingsTab === item.id}
        aria-controls={`settings-panel-${item.id}`}
        tabindex={settingsTab === item.id ? 0 : -1}
        class="inline-flex flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium whitespace-nowrap transition-colors {settingsTab ===
        item.id
          ? 'bg-indigo-500/15 text-indigo-200'
          : 'text-slate-400 hover:bg-white/[0.03] hover:text-slate-200'}"
        onclick={() => (settingsTab = item.id)}
        onkeydown={(event) => void onSettingsTabKeydown(event, index)}
      >
        <Icon size={14} />
        {item.label}
      </button>
    {/each}
  </div>

  <div
    id={`settings-panel-${settingsTab}`}
    role="tabpanel"
    aria-labelledby={`settings-tab-${settingsTab}`}
    tabindex="0"
    class="space-y-5 outline-none"
  >
  {#if settingsTab === "main"}
  <section class="rounded-xl border border-white/5 bg-slate-900/60">
    <div class="flex items-center gap-2 border-b border-white/5 px-4 py-3">
      <Power size={15} class="text-indigo-400" />
      <h2 class="text-sm font-semibold text-slate-200">Запуск</h2>
    </div>
    <div class="flex items-center justify-between gap-4 px-4 py-3.5">
      <div>
        <p class="text-sm text-slate-200">Запускать GUI при входе в Windows</p>
        <p class="mt-0.5 text-xs text-slate-500">
          Служба обхода запускается автоматически всегда; здесь — только окно
          управления.
        </p>
      </div>
      <button
        type="button"
        class="relative h-6 w-11 shrink-0 cursor-pointer rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-40 {app.autostart
          ? 'bg-emerald-500'
          : 'bg-slate-700'}"
        onclick={() => void toggleAutostart()}
        disabled={app.autostart === null ||
          app.autostartLoading ||
          app.autostartBusy ||
          uninstallFlowBusy ||
          app.uninstallBusy ||
          app.uninstallPreparing}
        role="switch"
        aria-label="Запускать GUI при входе в Windows"
        aria-checked={app.autostart ?? false}
        title={app.autostartLoading
          ? "Определяем состояние автозапуска"
          : app.autostart === null
            ? "Не удалось определить состояние автозапуска"
            : ""}
      >
        <span
          class="absolute top-0.5 left-0.5 h-5 w-5 rounded-full bg-white shadow transition-transform {app.autostart
            ? 'translate-x-5'
            : ''}"
        ></span>
      </button>
    </div>
    {#if app.autostartLoadFailed}
      <div class="flex items-center justify-between gap-4 border-t border-white/5 px-4 py-3">
        <p class="text-xs leading-relaxed text-amber-300/80">
          Не удалось определить состояние автозапуска.
        </p>
        <button
          type="button"
          class="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
          onclick={() => void loadAutostart()}
          disabled={app.autostartLoading ||
            app.autostartBusy ||
            uninstallFlowBusy ||
            app.uninstallBusy ||
            app.uninstallPreparing}
        >
          {#if app.autostartLoading}
            <Loader2 size={13} class="animate-spin" /> Загружаем...
          {:else}
            <RefreshCw size={13} /> Повторить
          {/if}
        </button>
      </div>
    {/if}
  </section>

  <section class="rounded-xl border border-white/5 bg-slate-900/60">
    <div class="flex items-center gap-2 border-b border-white/5 px-4 py-3">
      <RefreshCw size={15} class="text-emerald-400" />
      <h2 class="text-sm font-semibold text-slate-200">Правила обхода</h2>
    </div>
    <div class="space-y-3 px-4 py-3.5">
      <div class="flex items-center justify-between gap-4">
        <div>
          <p class="text-sm text-slate-200">Версия правил</p>
          <p class="mt-0.5 font-mono text-xs text-slate-500">
            {app.rulesVersion ?? "не загружена"}
          </p>
        </div>
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-slate-800 px-3.5 py-2 text-sm font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
          onclick={() => void doUpdate()}
          disabled={updating || rulesOperationBusy || app.status === "offline"}
          title={app.testing ||
          app.status === "testing" ||
          app.launchingTest ||
          app.testLaunchUncertain
            ? "Сначала остановите тест стратегий"
            : app.testWinwsUnconfirmed
              ? "Смерть тестового winws2 ещё не подтверждена"
              : ""}
        >
          {#if updating}
            <Loader2 size={15} class="animate-spin" /> Обновляем...
          {:else}
            <RefreshCw size={15} /> Обновить правила
          {/if}
        </button>
      </div>
      <p class="rounded-lg border border-white/5 bg-slate-950/40 px-3 py-2 text-[11px] leading-relaxed text-slate-500">
        Служба скачивает манифест и проверяет подпись Ed25519 вкомпилированным
        ключом. Неподписанные правила не применяются.
      </p>
    </div>
  </section>

  <section class="rounded-xl border border-white/5 bg-slate-900/60">
    <div class="flex items-center gap-2 border-b border-white/5 px-4 py-3">
      <Download size={15} class="text-sky-400" />
      <h2 class="text-sm font-semibold text-slate-200">Обновления OTD-Bypass</h2>
    </div>
    <div class="space-y-3 px-4 py-3.5">
      <div class="flex items-center justify-between gap-4">
        <div>
          <p class="text-sm text-slate-200">Версия приложения</p>
          <p class="mt-0.5 font-mono text-xs text-slate-500">{currentVersion || "неизвестна"}</p>
        </div>
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-slate-800 px-3.5 py-2 text-sm font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
          onclick={() => void checkUpdates(true)}
          disabled={app.updateBusy ||
            app.uninstallBusy ||
            app.uninstallPreparing ||
            app.rulesUpdateBusy ||
            app.telegramProxyBusy ||
            app.telegramProxyActionBusy ||
            !app.online ||
            app.protocolVersion < 8}
        >
          {#if app.updateOperation === "check"}
            <Loader2 size={15} class="animate-spin" /> Проверяем...
          {:else}
            <RefreshCw size={15} /> Проверить обновление
          {/if}
        </button>
      </div>

      {#if app.online && app.protocolVersion < 8}
        <p class="rounded-lg border border-amber-500/20 bg-amber-500/[0.04] px-3 py-2 text-[11px] leading-relaxed text-amber-300/80">
          Служба старой версии. Перезапустите OTD-Bypass.exe, чтобы включить
          проверку и установку обновлений.
        </p>
      {:else if latestUpdate}
        <div class="rounded-lg border border-sky-500/20 bg-sky-500/[0.04] p-3">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <p class="text-sm font-medium text-sky-200">
              Доступна версия {latestUpdate.version}
            </p>
            <span class="font-mono text-[11px] text-slate-400">
              {formatMegabytes(latestUpdate.size)}
            </span>
          </div>
          {#if latestUpdate.notes}
            <pre class="mt-2 max-h-40 overflow-auto whitespace-pre-wrap rounded-md border border-white/5 bg-slate-950/50 p-2 font-sans text-[11px] leading-relaxed text-slate-300">{latestUpdate.notes}</pre>
          {/if}
          <p class="mt-2 text-[11px] leading-relaxed text-slate-500">
            Подпись Ed25519 и SHA-256 проверяются до установки. Ваши домены и
            настройки сохранятся; после замены файлов обход поднимется сам.
          </p>
          <button
            type="button"
            class="mt-2 inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border border-sky-500/25 bg-sky-500/10 px-3 py-2 text-xs font-medium text-sky-200 transition-colors hover:bg-sky-500/15 disabled:cursor-not-allowed disabled:opacity-50"
            onclick={() => void installUpdate()}
            disabled={installOperationBusy || app.status === "offline"}
          >
            {#if app.updateOperation === "install"}
              <Loader2 size={14} class="animate-spin" /> Скачиваем и проверяем...
            {:else}
              <Download size={14} /> Скачать и установить
            {/if}
          </button>
        </div>
      {:else if app.update}
        <p class="flex items-center gap-1.5 rounded-lg border border-emerald-500/20 bg-emerald-500/[0.04] px-3 py-2 text-[11px] text-emerald-300/80">
          <CheckCircle2 size={13} /> Установлена последняя версия.
        </p>
      {/if}

      <div class="rounded-lg border border-white/5 bg-slate-950/40 p-3">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <p class="flex items-center gap-1.5 text-sm font-medium text-slate-200">
            <History size={14} class="text-slate-400" /> Выбор версии
          </p>
          <button
            type="button"
            class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
            onclick={() => void loadReleases()}
            disabled={app.releasesBusy ||
              app.updateBusy ||
              app.uninstallBusy ||
              app.uninstallPreparing ||
              !app.online ||
              app.protocolVersion < 13}
          >
            {#if app.releasesBusy}
              <Loader2 size={13} class="animate-spin" /> Загружаем...
            {:else}
              <RefreshCw size={13} /> {app.releases ? "Обновить список" : "Показать версии"}
            {/if}
          </button>
        </div>
        <p class="mt-1.5 text-[11px] leading-relaxed text-slate-500">
          Показываются только релизы с проверенной подписью. Откат на старую версию возможен только вручную здесь; обычное обновление по-прежнему ставит только более новую версию.
        </p>
        {#if app.online && app.protocolVersion < 13}
          <p class="mt-2 rounded-lg border border-amber-500/20 bg-amber-500/[0.04] px-3 py-2 text-[11px] leading-relaxed text-amber-300/80">
            Служба старой версии. Перезапустите OTD-Bypass.exe, чтобы включить выбор версии.
          </p>
        {:else if app.releases}
          {#if releasesList.length > 0}
            <select
              class="mt-2 w-full cursor-pointer rounded-lg border border-white/10 bg-slate-900 px-3 py-2 text-sm text-slate-200 disabled:cursor-not-allowed disabled:opacity-50"
              bind:value={selectedVersion}
              disabled={installOperationBusy}
              aria-label="Версия приложения"
            >
              {#each releasesList as release (release.version)}
                <option value={release.version}>
                  {release.version}{release.version === releasesCurrent ? " — установлена" : ""} · {formatMegabytes(release.size)}
                </option>
              {/each}
            </select>
            {#if selectedRelease}
              <p class="mt-1.5 font-mono text-[11px] text-slate-500">
                {selectedRelation < 0 ? "откат" : selectedRelation > 0 ? "обновление" : "установлена"} · {formatMegabytes(selectedRelease.size)}{selectedRelease.published_at ? ` · ${selectedRelease.published_at.slice(0, 10)}` : ""}
              </p>
              {#if selectedRelease.notes}
                <pre class="mt-2 max-h-32 overflow-auto whitespace-pre-wrap rounded-md border border-white/5 bg-slate-950/50 p-2 font-sans text-[11px] leading-relaxed text-slate-300">{selectedRelease.notes}</pre>
              {/if}
              <button
                type="button"
                class="mt-2 inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border border-sky-500/25 bg-sky-500/10 px-3 py-2 text-xs font-medium text-sky-200 transition-colors hover:bg-sky-500/15 disabled:cursor-not-allowed disabled:opacity-50"
                onclick={() => void chooseVersion()}
                disabled={installOperationBusy || app.status === "offline"}
              >
                {#if app.updateOperation === "selected-install"}
                  <Loader2 size={14} class="animate-spin" /> Скачиваем и проверяем...
                {:else}
                  <Download size={14} /> {selectedRelation < 0 ? `Откатиться на ${selectedRelease.version}` : selectedRelation === 0 ? `Переустановить ${selectedRelease.version}` : `Установить ${selectedRelease.version}`}
                {/if}
              </button>
            {/if}
          {:else}
            <p class="mt-2 text-[11px] leading-relaxed text-slate-500">Подписанных релизов пока нет.</p>
          {/if}
        {/if}
        {#if app.releasesError}
          <p class="mt-2 rounded-lg border border-red-500/20 bg-red-500/[0.06] px-3 py-2 text-[11px] leading-relaxed text-red-300/90">{app.releasesError}</p>
        {/if}
      </div>

      {#if latestRules}
        <div class="rounded-lg border border-emerald-500/20 bg-emerald-500/[0.04] p-3">
          <p class="text-sm font-medium text-emerald-200">
            Новые правила Flowseal: {latestRules.rules_version}
          </p>
          <p class="mt-1 truncate font-mono text-[11px] text-slate-400">
            {latestRules.upstream_ref} · файлов: {latestRules.file_count}
          </p>
          {#if latestRules.notes}
            <pre class="mt-2 max-h-32 overflow-auto whitespace-pre-wrap rounded-md border border-white/5 bg-slate-950/50 p-2 font-sans text-[11px] leading-relaxed text-slate-300">{latestRules.notes}</pre>
          {/if}
          <button
            type="button"
            class="mt-2 inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-200 transition-colors hover:bg-emerald-500/15 disabled:cursor-not-allowed disabled:opacity-50"
            onclick={() => void doUpdate()}
            disabled={updating || rulesOperationBusy || app.status === "offline"}
            title={app.testing ||
            app.status === "testing" ||
            app.launchingTest ||
            app.testLaunchUncertain
              ? "Сначала остановите тест стратегий"
              : app.testWinwsUnconfirmed
                ? "Смерть тестового winws2 ещё не подтверждена"
                : ""}
          >
            <Download size={14} /> Обновить списки и правила
          </button>
        </div>
      {/if}

      {#if app.updateError}
        <p class="rounded-lg border border-red-500/20 bg-red-500/[0.06] px-3 py-2 text-[11px] leading-relaxed text-red-300/90">
          {app.updateError}
        </p>
      {/if}

      <p class="text-[11px] leading-relaxed text-slate-500">
        Источник — GitHub Releases (публичный репозиторий). Программа не хранит
        токены и принимает только релиз, подписанный вкомпилированным ключом.
      </p>
    </div>
  </section>
  {/if}

  {#if settingsTab === "app"}
  <section class="rounded-xl border border-red-500/15 bg-slate-900/60">
    <div class="flex items-center gap-2 border-b border-white/5 px-4 py-3">
      <Trash2 size={15} class="text-red-400" />
      <h2 class="text-sm font-semibold text-slate-200">Удаление приложения</h2>
    </div>
    <div class="space-y-3 px-4 py-3.5">
      <p class="text-[11px] leading-relaxed text-slate-500">
        Обход остановится, DNS вернётся как был до Smart DNS Guard, затем удалятся служба, файлы приложения и исходный OTD-Bypass.exe. Если отмените запрос UAC, приложение останется, но обход и автозапуск окна будут выключены.
      </p>
      <label
        class="flex {removeDataDisabled
          ? 'cursor-not-allowed'
          : 'cursor-pointer'} items-start gap-2 text-xs leading-relaxed text-slate-300"
      >
        <input
          type="checkbox"
          class="mt-0.5 accent-red-500 disabled:cursor-not-allowed"
          bind:checked={removeDataOnUninstall}
          disabled={removeDataDisabled}
        />
        <span>Удалить также настройки, списки и правила. Без галочки они сохранятся для будущей установки.</span>
      </label>
      {#if app.online && app.protocolVersion < 13}
        <p class="rounded-lg border border-amber-500/20 bg-amber-500/[0.04] px-3 py-2 text-[11px] leading-relaxed text-amber-300/80">
          Служба старой версии. Перезапустите OTD-Bypass.exe, чтобы удалить приложение из настроек.
        </p>
      {/if}
      <button
        type="button"
        class="inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border border-red-500/25 bg-red-500/10 px-3 py-2 text-xs font-medium text-red-200 transition-colors hover:bg-red-500/15 disabled:cursor-not-allowed disabled:opacity-50"
        onclick={() => void removeApplication()}
        disabled={uninstallOperationBusy ||
          app.autostartLoading ||
          app.autostartBusy ||
          uninstallFlowBusy ||
          app.uninstallPreparing ||
          !app.online ||
          app.protocolVersion < 13}
        title={app.autostartLoading
          ? "Определяем состояние автозапуска"
          : app.autostartLoadFailed
            ? "Состояние автозапуска неизвестно: удаление повторит загрузку"
            : ""}
      >
        {#if app.uninstallBusy}
          <Loader2 size={14} class="animate-spin" /> Удаляем...
        {:else if app.uninstallPreparing || uninstallFlowBusy}
          <Loader2 size={14} class="animate-spin" /> Готовим удаление...
        {:else}
          <Trash2 size={14} /> Удалить OTD-Bypass
        {/if}
      </button>
    </div>
  </section>
  {/if}

  {#if settingsTab === "bypass"}
  <section class="rounded-xl border border-white/5 bg-slate-900/60">
    <div class="flex items-center gap-2 border-b border-white/5 px-4 py-3">
      <Activity size={15} class="text-emerald-400" />
      <h2 class="text-sm font-semibold text-slate-200">Самолечение (Watchdog)</h2>
    </div>
    <div class="space-y-3 px-4 py-3.5">
      <div class="flex items-center justify-between gap-4">
        <div>
          <p class="text-sm text-slate-200">Следить за обходом и переключать стратегию</p>
          <p class="mt-0.5 text-xs text-slate-500">
            {#if watchdog?.enabled}
              Проверка каждые {watchdog.check_interval_secs} с; после {watchdog.fail_threshold}
              провалов — автоматическое переключение (≈{reactionSecs} с).
            {:else}
              Автопереключение выключено.
            {/if}
          </p>
        </div>
        <button
          type="button"
          class="relative h-6 w-11 shrink-0 cursor-pointer rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-40 {watchdog?.enabled
            ? 'bg-emerald-500'
            : 'bg-slate-700'}"
          onclick={() => void toggleWatchdog()}
          disabled={!watchdog || watchdogBusy}
          role="switch"
          aria-checked={watchdog?.enabled ?? false}
          aria-label="Включить самолечение Watchdog"
        >
          <span
            class="absolute top-0.5 left-0.5 h-5 w-5 rounded-full bg-white shadow transition-transform {watchdog?.enabled
              ? 'translate-x-5'
              : ''}"
          ></span>
        </button>
      </div>

      <details class="rounded-lg border border-white/5 bg-slate-950/40">
        <summary class="cursor-pointer px-3 py-2 text-xs text-slate-300">
          Расширенные настройки
        </summary>
        <div class="space-y-3 border-t border-white/5 px-3 py-3">
          <div class="grid grid-cols-2 gap-3">
            <label class="block">
              <span class="text-[11px] text-slate-500">Проверять каждые, с</span>
              <input
                type="number"
                min={WATCHDOG_RECOMMENDED.minIntervalSecs}
                max={WATCHDOG_RECOMMENDED.maxIntervalSecs}
                step="1"
                bind:value={intervalDraft}
                class="mt-1 w-full rounded-lg border border-white/10 bg-slate-900 px-2 py-1.5 font-mono text-xs text-slate-200"
              />
            </label>
            <label class="block">
              <span class="text-[11px] text-slate-500">Провалов до смены</span>
              <input
                type="number"
                min={WATCHDOG_RECOMMENDED.minFailThreshold}
                max={WATCHDOG_RECOMMENDED.maxFailThreshold}
                step="1"
                bind:value={thresholdDraft}
                class="mt-1 w-full rounded-lg border border-white/10 bg-slate-900 px-2 py-1.5 font-mono text-xs text-slate-200"
              />
            </label>
          </div>
          <p class="text-[11px] leading-relaxed text-slate-500">
            Рекомендуем {WATCHDOG_RECOMMENDED.intervalSecs} с и
            {WATCHDOG_RECOMMENDED.failThreshold} провала — реакция около {WATCHDOG_RECOMMENDED.intervalSecs * WATCHDOG_RECOMMENDED.failThreshold} с
            плюс до 2 с на саму проверку. Изменения применяются сразу, без перезапуска службы.
          </p>
          <button
            type="button"
            class="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
            onclick={() => void saveAdvanced()}
            disabled={!watchdog || watchdogBusy}
          >
            <Activity size={14} /> Сохранить и применить
          </button>
        </div>
      </details>
    </div>
  </section>

  <section class="rounded-xl border border-white/5 bg-slate-900/60">
    <div class="flex items-center gap-2 border-b border-white/5 px-4 py-3">
      <ShieldAlert size={15} class="text-amber-400" />
      <h2 class="text-sm font-semibold text-slate-200">
        Автопауза античитов
      </h2>
    </div>
    <div class="space-y-3 px-4 py-3.5">
      {#if !anticheatReady}
        <div
          class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2"
          role="status"
          aria-live="polite"
        >
          <p class="min-w-0 flex-1 text-xs leading-relaxed text-amber-200">
            {app.anticheatRefreshing
              ? "Загружаем сохранённые настройки античита…"
              : app.anticheatError
                ? `Не удалось загрузить сохранённые настройки: ${app.anticheatError}`
                : !app.online
                  ? "Служба недоступна — сохранённые настройки античита неизвестны."
                  : "Загружаем сохранённые настройки античита…"}
            Редактирование отключено, чтобы не перезаписать службу значениями по умолчанию.
          </p>
          <button
            type="button"
            class="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
            onclick={() => void refreshAnticheat()}
            disabled={!app.online || app.anticheatRefreshing}
          >
            {#if app.anticheatRefreshing}
              <Loader2 size={14} class="animate-spin" />
            {:else}
              <RefreshCw size={14} />
            {/if}
            Повторить загрузку
          </button>
        </div>
      {/if}
      <fieldset
        class="min-w-0 space-y-3"
        disabled={!anticheatReady || anticheatBusy}
      >
      <div class="flex items-center justify-between gap-4">
        <div>
          <p class="text-sm text-slate-200">Следить за античитами</p>
          <p class="mt-0.5 text-xs text-slate-500">
            По умолчанию выключено. Если включить, процессы будут проверяться
            каждые {acIntervalDraft} с опросом, а не мгновенным событием запуска.
          </p>
        </div>
        <button
          type="button"
          class="relative h-6 w-11 shrink-0 cursor-pointer rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-40 {acEnabled
            ? 'bg-emerald-500'
            : 'bg-slate-700'}"
          onclick={() => (acEnabled = !acEnabled)}
          disabled={anticheatBusy}
          role="switch"
          aria-checked={acEnabled}
          aria-label="Включить автопаузу для игр"
        >
          <span
            class="absolute top-0.5 left-0.5 h-5 w-5 rounded-full bg-white shadow transition-transform {acEnabled
              ? 'translate-x-5'
              : ''}"
          ></span>
        </button>
      </div>

      <div class="grid grid-cols-2 gap-3">
        <label class="block">
          <span class="text-[11px] text-slate-500">Интервал проверки, с</span>
          <input
            type="number"
            min={ANTICHEAT_LIMITS.minIntervalSecs}
            max={ANTICHEAT_LIMITS.maxIntervalSecs}
            step="1"
            bind:value={acIntervalDraft}
            class="mt-1 w-full rounded-lg border border-white/10 bg-slate-900 px-2 py-1.5 font-mono text-xs text-slate-200"
          />
        </label>
        <div class="flex items-end">
          <button
            type="button"
            class="inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
            onclick={() => void resetAnticheatRules()}
            disabled={anticheatBusy}
          >
            <RotateCcw size={14} /> Из манифеста
          </button>
        </div>
      </div>

      {#if acRules.length}
        <div class="space-y-1.5">
          {#each acRules as rule, index (rule.id ?? `${index}-${rule.process}`)}
            <div class="flex flex-wrap items-center gap-1.5 rounded-lg border border-white/5 bg-slate-950/40 p-2">
              <input
                type="checkbox"
                bind:checked={rule.enabled}
                title="Правило активно"
                class="h-3.5 w-3.5 cursor-pointer accent-emerald-500"
              />
              <input
                type="text"
                bind:value={rule.process}
                placeholder="vgc.exe или \\EasyAntiCheat\\"
                class="min-w-0 flex-1 rounded-md border border-white/10 bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-200"
              />
              <select
                bind:value={rule.mode}
                title="Режим паузы"
                class="cursor-pointer rounded-md border border-white/10 bg-slate-900 px-2 py-1 text-[11px] text-slate-200"
              >
                <option value="full">Полная пауза</option>
                <option value="udp">Только UDP</option>
              </select>
              <label class="flex items-center gap-1 text-[11px] text-slate-500">
                задержка
                <input
                  type="number"
                  min="0"
                  max={ANTICHEAT_LIMITS.maxDelaySecs}
                  step="1"
                  bind:value={rule.delay_secs}
                  class="w-14 rounded-md border border-white/10 bg-slate-900 px-1 py-1 font-mono text-[11px] text-slate-200"
                />
                с
              </label>
              <button
                type="button"
                class="cursor-pointer rounded-md p-1 text-slate-500 transition-colors hover:bg-red-500/10 hover:text-red-300"
                onclick={() => (acRules = acRules.filter((_, i) => i !== index))}
                disabled={anticheatBusy}
                title="Удалить правило"
              >
                <Trash2 size={14} />
              </button>
            </div>
          {/each}
        </div>
      {:else}
        <p class="text-xs text-slate-500">Правил пока нет — после сохранения список будет пустым.</p>
      {/if}

      <div class="flex gap-1.5">
        <input
          type="text"
          bind:value={newProcess}
          onkeydown={(event) => {
            if (event.key === "Enter") addAnticheatRule();
          }}
          placeholder="Имя .exe или часть пути"
          class="min-w-0 flex-1 rounded-lg border border-white/10 bg-slate-900 px-2 py-1.5 font-mono text-xs text-slate-200"
        />
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
          onclick={addAnticheatRule}
          disabled={anticheatBusy}
        >
          <Plus size={14} /> Добавить
        </button>
      </div>

      <p class="text-[11px] leading-relaxed text-slate-500">
        «Полная пауза» останавливает обход. «Только UDP» оставляет TCP-обход и
        убирает UDP/QUIC-блоки стратегии; если у стратегии нет TCP-фильтра,
        daemon делает полную паузу. Задержка откладывает паузу, пока процесс
        остаётся запущенным. После нажатия «Сохранить и применить» изменения
        вступают в силу сразу, без перезапуска службы; один лишь тумблер ничего
        не сохраняет. Пока вы не сохранили свои правила, список античитов
        обновляется вместе с манифестом.
      </p>

      <button
        type="button"
        class="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
        onclick={() => void saveAnticheatRules()}
        disabled={anticheatBusy}
      >
        <ShieldAlert size={14} /> Сохранить и применить
      </button>
      </fieldset>
    </div>
  </section>
  {/if}

  {#if settingsTab === "interface"}
  <section class="rounded-xl border border-white/5 bg-slate-900/60">
    <div class="flex items-center gap-2 border-b border-white/5 px-4 py-3">
      <Keyboard size={15} class="text-sky-400" />
      <h2 class="text-sm font-semibold text-slate-200">Открытие ссылок и проверка обновлений</h2>
    </div>
    <div class="space-y-3 px-4 py-3.5">
      <div class="grid gap-3 sm:grid-cols-2">
        <label class="block">
          <span class="text-xs text-slate-400">Горячая клавиша для ссылки из буфера</span>
          <input
            type="text"
            bind:value={hotkeyDraft}
            maxlength="64"
            placeholder={UI_SETTINGS_LIMITS.hotkeyDefault}
            disabled={app.protocolVersion < 10}
            class="mt-1 w-full rounded-lg border border-white/10 bg-slate-950/60 px-3 py-2 font-mono text-xs text-slate-200 outline-none focus:border-sky-500/40 disabled:opacity-50"
          />
          <span class="mt-1 block text-[10px] text-slate-500">
            Формат Tauri: ctrl+alt+KeyV, ctrl+shift+V. Работает, когда окно скрыто.
          </span>
        </label>
        <label class="block">
          <span class="text-xs text-slate-400">Период проверки обновлений, секунд</span>
          <input
            type="number"
            bind:value={updateIntervalDraft}
            min={UI_SETTINGS_LIMITS.updateCheckMinSecs}
            max={UI_SETTINGS_LIMITS.updateCheckMaxSecs}
            step="60"
            disabled={app.protocolVersion < 10}
            class="mt-1 w-full rounded-lg border border-white/10 bg-slate-950/60 px-3 py-2 font-mono text-xs text-slate-200 outline-none focus:border-sky-500/40 disabled:opacity-50"
          />
          <span class="mt-1 block text-[10px] text-slate-500">
            От {UI_SETTINGS_LIMITS.updateCheckMinSecs} до {UI_SETTINGS_LIMITS.updateCheckMaxSecs} с, по умолчанию {UI_SETTINGS_LIMITS.updateCheckDefaultSecs} с.
          </span>
        </label>
      </div>
      <label
        class="flex {linkSettingsDisabled
          ? 'cursor-not-allowed'
          : 'cursor-pointer'} items-center gap-2 text-xs text-slate-300"
      >
        <input
          type="checkbox"
          bind:checked={linkOpenDraft}
          disabled={linkSettingsDisabled}
          class="accent-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
        />
        Открытие ссылок включено (то же самое можно переключить в меню трея)
      </label>
      <p class="text-[11px] leading-relaxed text-slate-500">
        Выключение снимает хоткей и все подсказки, но сохраняет настройки:
        повторное включение вернёт прежний режим.
      </p>
      <label
        class="flex {linkSettingsDisabled
          ? 'cursor-not-allowed'
          : 'cursor-pointer'} items-center gap-2 text-xs text-slate-300"
      >
        <input
          type="checkbox"
          bind:checked={clipboardHintDraft}
          disabled={linkSettingsDisabled}
          class="accent-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
        />
        Показывать подсказку, когда в буфер скопирована ссылка
      </label>
      <p class="text-[11px] leading-relaxed text-slate-500">
        Подсказка появляется только для свежескопированной ссылки; нажатие
        «Открыть через обход» добавляет домен, подбирает стратегию и открывает
        сайт. Горячая клавиша делает то же без окна, прочитав буфер напрямую.
      </p>

      <div class="border-t border-white/5 pt-3">
        <label
          class="flex {linkSettingsDisabled
            ? 'cursor-not-allowed'
            : 'cursor-pointer'} items-center gap-2 text-xs text-slate-300"
        >
          <input
            type="checkbox"
            bind:checked={hoverTipDraft}
            disabled={linkSettingsDisabled}
            class="accent-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
          />
          Мини-подсказка при наведении на ссылку
        </label>
        <label class="mt-2 block">
          <span class="text-xs text-slate-400">Где показывать подсказку</span>
          <select
            bind:value={hoverScopeDraft}
            disabled={!hoverTipDraft || app.protocolVersion < 10}
            class="mt-1 w-full rounded-lg border border-white/10 bg-slate-950/60 px-3 py-2 text-xs text-slate-200 outline-none focus:border-sky-500/40 disabled:opacity-50"
          >
            <option value="browser">Только в браузере</option>
            <option value="everywhere">Везде, где есть ссылка</option>
          </select>
        </label>
        <p class="mt-1.5 text-[11px] leading-relaxed text-slate-500">
          Обычный режим реагирует только на настоящую гиперссылку, которую
          публикует Windows через UI Automation, — без расширения браузера.
          Рядом с ней появится маленькое окно с кнопкой «Открыть через обход».
          На обычном тексте подсказки не будет; режим «Только в браузере»
          отфильтровывает остальные окна.
        </p>
        <div class="mt-2 grid gap-2 sm:grid-cols-2">
          <label class="block">
            <span class="text-xs text-slate-400">Задержка появления, мс</span>
            <input
              type="number"
              min={UI_SETTINGS_LIMITS.hoverDelayMinMs}
              max={UI_SETTINGS_LIMITS.hoverDelayMaxMs}
              step="20"
              bind:value={hoverDelayDraft}
              disabled={!hoverTipDraft || !hoverTuningSupported}
              class="mt-1 w-full rounded-lg border border-white/10 bg-slate-950/60 px-3 py-2 text-xs text-slate-200 outline-none focus:border-sky-500/40 disabled:opacity-50"
            />
            <span class="mt-1 block text-[10px] text-slate-500">
              От {UI_SETTINGS_LIMITS.hoverDelayMinMs} до {UI_SETTINGS_LIMITS.hoverDelayMaxMs} мс:
              больше — меньше ложных срабатываний при проезде мышью.
            </span>
          </label>
          <label class="block">
            <span class="text-xs text-slate-400">Скрывать через, с</span>
            <input
              type="number"
              min="0"
              max={UI_SETTINGS_LIMITS.hoverAutoHideMaxSecs}
              step="1"
              bind:value={hoverAutoHideDraft}
              disabled={!hoverTipDraft || !hoverTuningSupported}
              class="mt-1 w-full rounded-lg border border-white/10 bg-slate-950/60 px-3 py-2 text-xs text-slate-200 outline-none focus:border-sky-500/40 disabled:opacity-50"
            />
            <span class="mt-1 block text-[10px] text-slate-500">
              0 — не скрывать автоматически, пока курсор на ссылке.
            </span>
          </label>
        </div>
        <label class="mt-2 block">
          <span class="text-xs text-slate-400">Вторая строка подсказки</span>
          <select
            bind:value={hoverUrlStyleDraft}
            disabled={!hoverTipDraft || !hoverTuningSupported}
            class="mt-1 w-full rounded-lg border border-white/10 bg-slate-950/60 px-3 py-2 text-xs text-slate-200 outline-none focus:border-sky-500/40 disabled:opacity-50"
          >
            <option value="host">Только домен</option>
            <option value="full">Полный адрес</option>
          </select>
        </label>
        <label class="mt-2 block">
          <span class="text-xs text-slate-400">Не показывать в приложениях</span>
          <textarea
            rows="2"
            bind:value={hoverExcludedDraft}
            placeholder="game.exe, chrome, steam"
            disabled={!hoverTipDraft || !hoverTuningSupported}
            class="mt-1 w-full resize-y rounded-lg border border-white/10 bg-slate-950/60 px-3 py-2 font-mono text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-sky-500/40 disabled:opacity-50"
          ></textarea>
          <span class="mt-1 block text-[10px] text-slate-500">
            Имена процессов через запятую или с новой строки, до
            {UI_SETTINGS_LIMITS.hoverExcludedMax}. Подходит и «chrome.exe», и «chrome».
          </span>
        </label>
        {#if !hoverTuningSupported}
          <p class="mt-1 text-[11px] text-amber-300/80">
            Новые настройки подсказки появятся после обновления службы до 1.0.5 —
            перезапустите OTD-Bypass.exe.
          </p>
        {/if}
        <label
          class="mt-2 flex {hoverExperimentalDisabled
            ? 'cursor-not-allowed'
            : 'cursor-pointer'} items-start gap-2 text-xs text-slate-300"
        >
          <input
            type="checkbox"
            bind:checked={hoverExperimentalDraft}
            disabled={hoverExperimentalDisabled}
            class="mt-0.5 accent-amber-500 disabled:cursor-not-allowed disabled:opacity-50"
          />
          <span>Эксперимент: искать ссылки в тексте и рядом</span>
        </label>
        <p class="mt-1.5 text-[11px] leading-relaxed text-amber-300/80">
          Широкий поиск по тексту под курсором, подсказкам и соседним элементам.
          Может срабатывать на обычный текст со ссылкой — включайте, только если
          обычного режима недостаточно.
        </p>
        {#if !hoverExperimentalSupported}
          <p class="mt-1 text-[11px] text-amber-300/80">
            Для этого переключателя нужна служба версии 1.0.4 или новее —
            перезапустите OTD-Bypass.exe.
          </p>
        {/if}
      </div>
      <button
        type="button"
        class="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
        onclick={() => void saveInterfaceSettings()}
        disabled={app.uiSettingsBusy || !app.uiSettingsLoaded || app.protocolVersion < 10}
      >
        <Keyboard size={14} /> Сохранить настройки
      </button>
      {#if app.protocolVersion < 10}
        <p class="text-[11px] text-amber-300/80">
          Для настройки хоткея и периода перезапустите OTD-Bypass.exe (нужен протокол 10).
        </p>
      {/if}
    </div>
  </section>

  <section class="rounded-xl border border-white/5 bg-slate-900/60">
    <div class="flex items-center gap-2 border-b border-white/5 px-4 py-3">
      <Keyboard size={15} class="text-sky-400" />
      <h2 class="text-sm font-semibold text-slate-200">Горячие клавиши</h2>
    </div>
    <div class="space-y-1 px-4 py-3.5 text-sm">
      <div class="flex items-center justify-between py-1">
        <span class="text-slate-300">Включить / остановить обход</span>
        <kbd class="rounded border border-white/10 bg-slate-950/60 px-2 py-0.5 font-mono text-[11px] text-slate-300">
          Ctrl + Shift + Z
        </kbd>
      </div>
      <div class="flex items-center justify-between py-1">
        <span class="text-slate-300">Показать окно</span>
        <kbd class="rounded border border-white/10 bg-slate-950/60 px-2 py-0.5 font-mono text-[11px] text-slate-300">
          Ctrl + Shift + O
        </kbd>
      </div>
      <div class="flex items-center justify-between py-1">
        <span class="text-slate-300">Открыть ссылку из буфера</span>
        <kbd class="rounded border border-white/10 bg-slate-950/60 px-2 py-0.5 font-mono text-[11px] text-slate-300">
          {app.uiSettings.hotkey}
        </kbd>
      </div>
    </div>
  </section>
  {/if}

  {#if settingsTab === "app"}
  <section class="rounded-xl border border-white/5 bg-slate-900/60">
    <div class="flex items-center gap-2 border-b border-white/5 px-4 py-3">
      <Info size={15} class="text-slate-400" />
      <h2 class="text-sm font-semibold text-slate-200">Служебное</h2>
    </div>
    <div class="space-y-3 px-4 py-3.5">
      <div class="grid grid-cols-2 gap-3 text-xs">
        <div class="rounded-lg border border-white/5 bg-slate-950/40 px-3 py-2">
          <p class="text-slate-500">Версия GUI</p>
          <p class="mt-0.5 font-mono text-slate-200">{appVersion}</p>
        </div>
        <div class="rounded-lg border border-white/5 bg-slate-950/40 px-3 py-2">
          <p class="text-slate-500">Протокол службы</p>
          <p class="mt-0.5 font-mono text-slate-200">
            {app.protocolVersion || "—"}
          </p>
        </div>
      </div>

      <div class="flex items-center gap-2 rounded-lg border border-white/5 bg-slate-950/40 px-3 py-2 text-xs">
        {#if app.online}
          <CheckCircle2 size={14} class="text-emerald-400" />
          <span class="text-slate-300">Служба на связи</span>
        {:else}
          <XCircle size={14} class="text-red-400" />
          <span class="text-slate-300">Служба недоступна</span>
        {/if}
      </div>

      <div class="flex flex-wrap gap-2">
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700"
          onclick={() => void doOpenLogs()}
        >
          <FolderOpen size={14} /> Открыть журналы
        </button>
        <button
          type="button"
          class="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700"
          onclick={() =>
            toast(
              "Эталонные стратегии",
              "github.com/Flowseal/zapret-discord-youtube",
              "info",
            )}
        >
          <ExternalLink size={14} /> Стратегии Flowseal
        </button>
      </div>

      <p class="text-[11px] leading-relaxed text-slate-500">
        Закрытие окна сворачивает GUI в трей — обход продолжает работать.
        Полный выход: это меню или пункт «Выход» в трее.
      </p>

      <button
        type="button"
        class="inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border border-red-500/20 bg-red-500/[0.06] px-3 py-2 text-xs font-medium text-red-300 transition-colors hover:bg-red-500/10"
        onclick={() => void doQuit()}
      >
        <Power size={14} /> Завершить GUI
      </button>
    </div>
  </section>
  {/if}
  {#if settingsTab === "bypass"}
    <DnsGuardSettings />
  {/if}
  </div>
</div>
