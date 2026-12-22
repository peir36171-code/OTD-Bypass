// Обертка над tauri invoke (динамический импорт, чтобы vite не резолвил вне tauri).

import type {
  AnticheatConfig,
  AppliedDomainChange,
  DomainChangePlan,
  FailedDomain,
  HostProbe,
  Manifest,
  MixStrategySelection,
  ReleaseListResult,
  ServiceToggleResult,
  StagedUpdate,
  StatusSnapshot,
  TelegramProxyState,
  TestStartResult,
  UiSettingsConfig,
  UserListChanged,
  UserListKind,
  UpdateCheckResult,
  WatchdogConfig,
  ZapretListFile,
} from "./types";

export async function callDaemon<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke(cmd, args);
}

export async function getStatus(): Promise<StatusSnapshot> {
  return callDaemon<StatusSnapshot>("get_status");
}

export async function getManifest(): Promise<Manifest> {
  return callDaemon<Manifest>("get_manifest");
}

export async function startBypass(strategyId: string): Promise<void> {
  await callDaemon("start_bypass", { strategyId });
}

export async function startMix(selection: MixStrategySelection): Promise<void> {
  await callDaemon("start_mix", {
    selection: {
      youtube_google: selection.youtube_google,
      discord: selection.discord,
      general: selection.general,
    },
  });
}

export async function stopBypass(): Promise<void> {
  await callDaemon("stop_bypass");
}

/**
 * Точечная отмена одного прогона теста, а не обхода целиком.
 *
 * `true` — отмена реально отправлена совпадающему активному прогону;
 * `false` — совпадающего активного прогона в daemon нет (уже завершился,
 * отменён или идёт другой). Чужие и поздние прогоны закрываем только так:
 * общий `stop_bypass` выключил бы ещё и обход, которого пользователь не трогал.
 */
export async function cancelTest(testRunId: number | null): Promise<boolean> {
  return callDaemon<boolean>("cancel_test", { testRunId });
}

export async function pauseBypass(): Promise<void> {
  await callDaemon("pause_bypass");
}

export async function resumeBypass(): Promise<void> {
  await callDaemon("resume_bypass");
}

/**
 * Таймаут ожидания ответа, а не отказ службы: `invoke` он не отменяет,
 * поэтому команда ещё может быть принята daemon после этого исключения.
 * Вызывающий обязан считать запуск неопределённым, а не несостоявшимся.
 */
export class LaunchTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LaunchTimeoutError";
  }
}

export function isLaunchTimeout(error: unknown): boolean {
  return error instanceof LaunchTimeoutError;
}

async function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  message: string,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new LaunchTimeoutError(message)), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function testStrategies(
  strategyIds?: string[],
  fullCheck = false,
  quickCheck = false,
): Promise<TestStartResult> {
  const response = await withTimeout(
    callDaemon<unknown>("test_strategies", {
      strategyIds: strategyIds ?? null,
      fullCheck,
      quickCheck,
    }),
    55_000,
    "Служба не ответила на запуск теста за 55 секунд. Проверьте статус службы и повторите.",
  );
  // Старая служба могла ответить обычным Ack без тела результата. Для
  // полного теста это совместимо, для выборочного — нет: такой ответ не
  // доказывает, что служба поняла выбранный набор.
  if (response == null) {
    if (strategyIds || fullCheck || quickCheck) {
      throw new Error(
        quickCheck
          ? "Служба старой версии не подтвердила быструю проверку. Перезапустите OTD-Bypass.exe и повторите."
          : fullCheck
            ? "Служба старой версии не подтвердила полную проверку. Перезапустите OTD-Bypass.exe и повторите."
            : "Служба старой версии не подтвердила выборочную проверку. Перезапустите OTD-Bypass.exe и повторите.",
      );
    }
    return {
      test_run_id: null,
      selected_strategy_ids: null,
      full_check: false,
      quick_check: false,
    };
  }
  if (typeof response !== "object") {
    throw new Error("Служба вернула некорректный ответ запуска теста.");
  }
  const raw = response as Record<string, unknown>;
  const testRunId = raw.test_run_id ?? null;
  const selectedStrategyIds = raw.selected_strategy_ids ?? null;
  const startedFullCheck = raw.full_check ?? null;
  const startedQuickCheck = raw.quick_check ?? null;
  if (
    (startedFullCheck !== null && typeof startedFullCheck !== "boolean") ||
    (startedQuickCheck !== null && typeof startedQuickCheck !== "boolean")
  ) {
    throw new Error("Служба вернула некорректный режим теста.");
  }
  if (fullCheck && startedFullCheck !== true) {
    throw new Error(
      "Служба не подтвердила полную проверку без быстрого отбора. Перезапустите OTD-Bypass.exe и повторите.",
    );
  }
  if (quickCheck && startedQuickCheck !== true) {
    throw new Error(
      "Служба не подтвердила быструю проверку. Перезапустите OTD-Bypass.exe и повторите.",
    );
  }
  if (!quickCheck && startedQuickCheck === true) {
    throw new Error(
      "Служба запустила быструю проверку вместо запрошенного теста. Перезапустите OTD-Bypass.exe и повторите.",
    );
  }
  if (
    testRunId !== null &&
    (typeof testRunId !== "number" ||
      !Number.isSafeInteger(testRunId) ||
      testRunId < 0)
  ) {
    throw new Error("Служба вернула некорректный идентификатор теста.");
  }
  if (
    selectedStrategyIds !== null &&
    (!Array.isArray(selectedStrategyIds) ||
      selectedStrategyIds.some((id) => typeof id !== "string" || id.length === 0))
  ) {
    throw new Error("Служба вернула некорректный состав теста.");
  }
  const normalizedSelected = selectedStrategyIds
    ? [...new Set(selectedStrategyIds as string[])]
    : null;
  if (strategyIds) {
    const expected = new Set(strategyIds);
    if (
      testRunId === null ||
      normalizedSelected === null ||
      normalizedSelected.length !== expected.size ||
      normalizedSelected.some((id) => !expected.has(id))
    ) {
      throw new Error(
        "Служба не подтвердила именно выбранный набор стратегий. Перезапустите OTD-Bypass.exe и повторите.",
      );
    }
  }
  return {
    test_run_id: testRunId,
    selected_strategy_ids: normalizedSelected,
    full_check: startedFullCheck === true,
    quick_check: startedQuickCheck === true,
  };
}

export async function sniffDomains(): Promise<void> {
  await callDaemon("sniff_domains");
}

export async function refreshPage(url: string): Promise<void> {
  await callDaemon("refresh_page", { url });
}

export async function previewDomainChange(domains: string[]): Promise<DomainChangePlan> {
  return callDaemon<DomainChangePlan>("preview_domain_change", { domains });
}

export async function applyDomainChange(token: string): Promise<AppliedDomainChange> {
  return callDaemon<AppliedDomainChange>("apply_domain_change", { token });
}

export async function rollbackDomainChange(backupId: string): Promise<void> {
  await callDaemon("rollback_domain_change", { backupId });
}

export async function getDomainBackups(): Promise<AppliedDomainChange[]> {
  return callDaemon<AppliedDomainChange[]>("get_domain_backups");
}

export async function getUserDomains(): Promise<string[]> {
  return callDaemon<string[]>("get_user_domains");
}

export async function getUserList(list: UserListKind): Promise<string> {
  return callDaemon<string>("get_user_list", { list });
}

export async function setUserList(
  list: UserListKind,
  content: string,
): Promise<UserListChanged> {
  return callDaemon<UserListChanged>("set_user_list", { list, content });
}

export async function clearUserList(list: UserListKind): Promise<UserListChanged> {
  return callDaemon<UserListChanged>("clear_user_list", { list });
}

export async function removeUserDomains(domains: string[]): Promise<UserListChanged> {
  return callDaemon<UserListChanged>("remove_user_domains", { domains });
}

export async function getFailedDomains(): Promise<FailedDomain[]> {
  return callDaemon<FailedDomain[]>("get_failed_domains");
}

export async function recordFailedDomain(
  host: string,
  reason: string,
): Promise<FailedDomain[]> {
  return callDaemon<FailedDomain[]>("record_failed_domain", { host, reason });
}

export async function removeFailedDomain(host: string): Promise<FailedDomain[]> {
  return callDaemon<FailedDomain[]>("remove_failed_domain", { host });
}

export async function clearFailedDomains(): Promise<FailedDomain[]> {
  return callDaemon<FailedDomain[]>("clear_failed_domains");
}

export async function setServiceEnabled(
  domains: string[],
  enabled: boolean,
): Promise<ServiceToggleResult> {
  return callDaemon<ServiceToggleResult>("set_service_enabled", { domains, enabled });
}

export async function checkUpdate(): Promise<UpdateCheckResult> {
  return callDaemon<UpdateCheckResult>("check_update");
}

export async function getUiSettings(): Promise<UiSettingsConfig> {
  return callDaemon<UiSettingsConfig>("get_ui_settings");
}

export async function saveUiSettings(
  config: UiSettingsConfig,
): Promise<UiSettingsConfig> {
  return callDaemon<UiSettingsConfig>("save_ui_settings", { config });
}

export async function readClipboardText(): Promise<string> {
  return callDaemon<string>("read_clipboard_text");
}

export async function stageUpdate(): Promise<StagedUpdate> {
  return callDaemon<StagedUpdate>("stage_update");
}

export async function listReleases(): Promise<ReleaseListResult> {
  return callDaemon<ReleaseListResult>("list_releases");
}

export async function stageSelectedUpdate(version: string): Promise<StagedUpdate> {
  return callDaemon<StagedUpdate>("stage_selected_update", { version });
}

export async function applyUpdate(): Promise<void> {
  await callDaemon("apply_update");
}

export async function uninstallApp(removeData: boolean): Promise<void> {
  await callDaemon("uninstall_app", { removeData });
}

export async function getZapretLists(): Promise<ZapretListFile[]> {
  return callDaemon<ZapretListFile[]>("list_zapret_lists");
}

export async function probeHost(host: string): Promise<HostProbe> {
  return callDaemon<HostProbe>("probe_host", { host });
}

export async function updateRules(): Promise<void> {
  await callDaemon("update_rules");
}

export async function getWatchdog(): Promise<WatchdogConfig> {
  return callDaemon<WatchdogConfig>("get_watchdog");
}

export async function setWatchdog(config: WatchdogConfig): Promise<void> {
  await callDaemon("set_watchdog", { config });
}

export async function getAnticheat(): Promise<AnticheatConfig> {
  return callDaemon<AnticheatConfig>("get_anticheat");
}

export async function setAnticheat(config: AnticheatConfig): Promise<void> {
  await callDaemon("set_anticheat", { config });
}


export async function getDnsGuard(): Promise<unknown> {
  const res = await callDaemon("get_dns_guard");
  return res;
}

export async function setDnsGuard(
  config: unknown,
  expectedSettingsRevision: string | null,
): Promise<unknown> {
  const res = await callDaemon("set_dns_guard", {
    config,
    expectedSettingsRevision,
  });
  return res;
}

export async function dnsGuardDiagnose(): Promise<unknown> {
  return callDaemon("dns_guard_diagnose");
}

export async function dnsGuardApply(): Promise<void> {
  await callDaemon("dns_guard_apply");
}

export async function dnsGuardRestore(): Promise<void> {
  await callDaemon("dns_guard_restore");
}

export async function dnsGuardRepairBackup(): Promise<void> {
  await callDaemon("dns_guard_repair_backup");
}

export async function getTelegramProxy(): Promise<TelegramProxyState> {
  return callDaemon<TelegramProxyState>("get_telegram_proxy");
}

export async function setTelegramProxy(
  enabled: boolean,
  port: number,
): Promise<TelegramProxyState> {
  return callDaemon<TelegramProxyState>("set_telegram_proxy", { enabled, port });
}

export async function regenerateTelegramProxySecret(): Promise<TelegramProxyState> {
  return callDaemon<TelegramProxyState>("regenerate_telegram_proxy_secret");
}

export async function copyTelegramProxySecret(): Promise<void> {
  await callDaemon("copy_telegram_proxy_secret");
}

export async function copyTelegramProxyLink(): Promise<void> {
  await callDaemon("copy_telegram_proxy_link");
}

export async function openTelegramProxyLink(): Promise<void> {
  await callDaemon("open_telegram_proxy_link");
}

export async function openLogs(): Promise<void> {
  await callDaemon("open_logs");
}

export async function quitApp(): Promise<void> {
  await callDaemon("quit_app");
}
