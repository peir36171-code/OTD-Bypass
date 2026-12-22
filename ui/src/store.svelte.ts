// Глобальное состояние UI на рунах Svelte 5.

import { listen } from "@tauri-apps/api/event";
import * as api from "./tauri";
import type {
  AnticheatConfig,
  AnticheatPauseMode,
  AppliedDomainChange,
  DaemonEvent,
  DomainChangePlan,
  FailedDomain,
  GroupTestOutcome,
  HostProbe,
  Manifest,
  MixStrategySelection,
  ProviderInfo,
  PauseReason,
  ReleaseListResult,
  ReleaseManifest,
  StatusSnapshot,
  StrategyMode,
  StrategyPreset,
  StagedUpdate,
  TelegramProxyState,
  TestGroup,
  TestOutcome,
  TestProgress,
  UiSettingsConfig,
  UiStatus,
  UpdateCheckResult,
  UserListChanged,
  UserListKind,
  WatchdogConfig,
  ZapretListFile,
} from "./types";
import { UI_SETTINGS_LIMITS } from "./types";
import { dnsGuardStateEventOutcome } from "./lib/dnsGuardOutcome.js";
import {
  adoptCompletedTestResults,
  bestGroupStrategy,
  bestUnconfirmedStrategy,
  groupOutcome,
  groupWinnerPresentation,
  mergeTestResults,
  missingMixGroups,
  mixCandidateFromWinnersOrSaved,
  normalizeMixSnapshot,
  outcomeVerdict as classifyOutcomeVerdict,
  runResultSummary,
  sameMixSelection,
  sameTestResultRecord,
} from "./lib/testResults.js";
export { groupResultText } from "./lib/testResults.js";
import {
  acknowledgeBarrierSnapshot,
  buildSupersededLaunchExcludedRunIds,
  carryDeferredAppliedRevision,
  classifyLaunchErrorTestingSnapshot,
  classifyPendingResultsForLaunchErrorMismatch,
  classifyPendingResultsForSupersededLaunch,
  classifyTestResults,
  confirmTestRun,
  createTestResultsBarrier,
  exactKnownStrategyCompositionMatch,
  invalidateTestRun,
  isDaemonRestartSnapshot,
  isDeferredBlockedByLaunch,
  isTestRunInvalidated,
  knownStrategyCompositionIds,
  raiseBarrier,
  reevaluateDeferredTestResults,
  rememberTestRunId,
  resetTestRunIdentity,
  retainCurrentDeferredTestResults,
  selectCurrentExternalDeferredTestResults,
  shouldClearTestPendingForTerminalLaunch,
  shouldResolveSupersededLaunch,
  shouldShowLaunchErrorAfterPendingAdoption,
} from "./lib/testBarrier.js";
import {
  canCancelLateLaunchWithoutRunId,
  classifyDetachedLaunchSnapshot,
  classifyHardInvalidatedLaunchSnapshot,
  classifyLaunchResultsOwnership,
  classifyUncertainLaunchSnapshot,
  canAcceptUncertainLaunchSnapshot,
  captureDaemonEventContextTokens,
  hasAmbiguousHardLaunchCandidate,
  isDeferredEntryBlockedByLaunchEvidence,
  pruneUnprocessedDaemonEvidence,
  removeDaemonEvidenceAfter,
  selectCancelledSnapshotComposition,
  hasOwnOrIndistinguishableLaunchResults,
  hasUnprocessedDaemonEventForRunId,
  hasStrictLaunchSnapshotOwnershipProof,
  hasUnprocessedHardLaunchInvalidation,
  hasUnprocessedLaunchCancellation,
  isInvalidLaunchResponseError,
  launchErrorMismatchCancelRunId,
  launchInvokeOutcomeFlags,
  markTargetedCancelSettled,
  MAX_TARGETED_CANCEL_ATTEMPTS,
  noteLaunchResultsReceivedDescriptor,
  pruneTargetedCancelAttempts,
  shouldClearTestingAfterLaunchClosure,
  shouldPreserveTestingOnRulesChange,
} from "./lib/targetedCancel.js";
import {
  acquireUninstallFlow,
  cancelUninstallFlowPreparation,
  createUninstallFlowGate,
  finishUninstallFlow as finishUninstallFlowGate,
  isUninstallFlowOwner,
  markUninstallFlowStarted,
} from "./lib/uninstallFlow.js";

export type ToastKind = "info" | "success" | "warning" | "error";
export type AddDomainResult = "added" | "existing" | "failed";

export interface Toast {
  id: number;
  title: string;
  body: string;
  kind: ToastKind;
}

/** Принимаем и ссылку, и просто домен — пользователь вставляет что есть. */
export function normalizeUrl(raw: string): string | null {
  const value = raw.trim();
  if (!value) return null;
  try {
    const url = new URL(value.includes("://") ? value : `https://${value}`);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    return url.toString();
  } catch {
    return null;
  }
}

/** Хост из ссылки: добавляем именно его, поддомены zapret учтёт сам. */
export function hostFromInput(raw: string): string | null {
  const url = normalizeUrl(raw);
  if (!url) return null;
  try {
    // `www` сохраняем: zapret-список без '^' покрывает хост и его поддомены,
    // но не родительский домен.
    const host = new URL(url).hostname.toLowerCase().replace(/\.$/, "");
    return host.includes(".") && host.length <= 253 ? host : null;
  } catch {
    return null;
  }
}

export const app = $state({
  online: false,
  status: "offline" as UiStatus,
  provider: null as ProviderInfo | null,
  region: null as string | null,
  rulesVersion: null as string | null,
  protocolVersion: 0,
  appVersion: "",
  activeStrategy: null as string | null,
  /** Фактический режим из снимка службы; до первого снимка — единый. */
  strategyMode: "single" as StrategyMode,
  /** Фактический состав микса; null — служба его не сообщила. */
  mixSelection: null as MixStrategySelection | null,
  /**
   * Локальный выбор переключателя. Инициализируется первым успешным снимком,
   * дальше внешние изменения фактического режима его не перетирают.
   */
  desiredStrategyMode: "single" as StrategyMode,
  /**
   * Фактический режим/состав подтверждён успешным снимком и служба сейчас
   * online. До первого снимка и после offline устаревший микс текущим не
   * показывается; событие status_changed этот признак не выставляет.
   */
  actualStateKnown: false,
  pauseReason: null as PauseReason | null,
  pauseMode: null as AnticheatPauseMode | null,
  uptime: 0,
  manifest: null as Manifest | null,
  results: {} as Record<string, TestOutcome>,
  testing: false,
  /** Фактически проверяемые стратегии; null — состав неизвестен. */
  testingStrategyIds: null as string[] | null,
  /** Идентификатор идущего теста; null — неизвестен или тест не идёт. */
  testRunId: null as number | null,
  /** Прогресс идущего теста; null — служба его не сообщила или тест не идёт. */
  testProgress: null as TestProgress | null,
  /** Прогон, к которому относится testProgress. */
  testProgressRunId: null as number | null,
  /** Тест завершён, но смерть тестового winws2 ещё не подтверждена. */
  testWinwsUnconfirmed: false,
  sniffing: false,
  sniffed: [] as string[],
  pageUrl: "",
  domainPlan: null as DomainChangePlan | null,
  domainApplied: null as AppliedDomainChange | null,
  userDomains: [] as string[],
  domainBusy: false,
  watchdog: null as WatchdogConfig | null,
  anticheat: null as AnticheatConfig | null,
  /** Конфиг античита подтверждён службой; до этого форма не редактируется. */
  anticheatLoaded: false,
  anticheatRefreshing: false,
  anticheatError: null as string | null,
  /** Последнее состояние Smart DNS Guard из daemon; null — ещё не приходило. */
  dnsGuardApplied: null as boolean | null,
  dnsGuardStateUnknown: null as boolean | null,
  dnsGuardLoopbackOriginUnknown: null as boolean | null,
  dnsGuardBackupUnknown: null as boolean | null,
  dnsGuardSettingsUnknown: null as boolean | null,
  dnsGuardSettingsDiverged: null as boolean | null,
  /** Растёт на каждое внешнее событие состояния: форма настроек, загруженная
   * до него, считается устаревшей и не перезаписывает daemon вслепую. */
  dnsGuardSettingsRevision: 0,
  dnsGuardSettingsCasRevision: null as string | null,
  dnsGuardProxyHealth: null as
    | "healthy"
    | "degraded"
    | "unhealthy"
    | "unknown"
    | "not_running"
    | null,
  dnsGuardSpoofed: null as boolean | null,
  dnsGuardRecommendDoh: null as boolean | null,
  /** Операция DNS Guard продолжается и после размонтирования формы. */
  dnsGuardBusy: false,
  /** Фактическое состояние Telegram-прокси; null — ещё не загружено. */
  telegramProxy: null as TelegramProxyState | null,
  telegramProxyBusy: false,
  telegramProxyRefreshing: false,
  telegramProxyActionBusy: false,
  telegramProxyLoaded: false,
  /** Событие, перезапуск или offline сделали снимок устаревшим до перечитывания. */
  telegramProxyStale: false,
  telegramProxyError: null as string | null,
  /** Несохранённый черновик порта переживает уход из раздела Telegram. */
  telegramProxyPortDraft: "",
  telegramProxyPortBaseline: null as number | null,
  telegramProxyPortDirty: false,
  toasts: [] as Toast[],
  busy: false,
  stoppingTest: false,
  launchingTest: false,
  /** Ответ запуска потерян по таймауту: прогон ещё может стартовать в daemon. */
  testLaunchUncertain: false,
  openingLink: false,
  userDomainsError: null as string | null,
  zapretLists: [] as ZapretListFile[],
  zapretListsError: null as string | null,
  zapretBusy: false,
  togglingService: null as string | null,
  update: null as UpdateCheckResult | null,
  updateBusy: false,
  /** Какая именно операция держит общий updateBusy: индикаторы не должны
   * называть проверку установкой и наоборот. */
  updateOperation: null as "check" | "install" | "selected-install" | null,
  /** Обновление правил идёт отдельно от проверки/установки обновлений. */
  rulesUpdateBusy: false,
  updateChecked: false,
  updateError: null as string | null,
  releases: null as ReleaseListResult | null,
  releasesBusy: false,
  releasesError: null as string | null,
  /** Состояние автозапуска GUI живёт в store: пересозданный экран настроек
   * не должен захватывать устаревшее локальное значение. null — неизвестно. */
  autostart: null as boolean | null,
  autostartLoading: true,
  autostartLoadFailed: false,
  autostartBusy: false,
  /** Удаление началось, но поток ещё не завершён владельцем, включая
   * восстановление автозапуска после неудачного удаления. */
  uninstallBusy: false,
  /** Удаление зарезервировано и готовится (например, выключается
   * автозапуск), но сама деинсталляция ещё не началась. Блокирует операции
   * наравне с uninstallBusy, иначе второй клик запустил бы вторую подготовку. */
  uninstallPreparing: false,
  uiSettings: {
    hotkey: UI_SETTINGS_LIMITS.hotkeyDefault,
    link_open_enabled: true,
    clipboard_hint: true,
    update_check_interval_secs: UI_SETTINGS_LIMITS.updateCheckDefaultSecs,
    hover_tip: false,
    hover_scope: "browser",
    hover_experimental_scan: false,
  } as UiSettingsConfig,
  uiSettingsBusy: false,
  /** Пока не прочитан конфиг из службы, хоткей не должен ничего открывать. */
  uiSettingsLoaded: false,
  /** Ссылка, найденная в буфере; показывает подсказку «Открыть через обход». */
  clipboardUrl: null as string | null,
  /** Журнал доменов, которые не удалось открыть через обход. */
  failedDomains: [] as FailedDomain[],
  failedDomainsError: null as string | null,
  failedDomainsLoaded: false,
  failedBusy: false,
  /** Редактор пользовательских списков: сырое содержимое `*-user.txt`. */
  userLists: {
    general: "",
    exclude: "",
  } as Record<UserListKind, string>,
  userListsError: null as string | null,
  userListsLoaded: false,
  userListsBusy: false,
  /** Несохранённый текст в редакторе: чипы/очистка/откат опасны в этот момент. */
  userListsDirty: false,
});

// Владение потоком удаления живёт в store, а не в экземпляре экрана
// настроек: резерв выдаётся с токеном и держится до завершения потока
// владельцем, включая восстановление автозапуска.
const uninstallFlowGate = createUninstallFlowGate();

function syncUninstallFlowState(): void {
  app.uninstallPreparing = uninstallFlowGate.phase === "preparing";
  app.uninstallBusy = uninstallFlowGate.phase === "uninstalling";
}

const STATUS_LABELS: Record<UiStatus, string> = {
  offline: "Служба недоступна",
  stopped: "Обход выключен",
  running: "Обход работает",
  paused: "Пауза",
  testing: "Идет тест стратегий",
};

export function statusLabel(status: UiStatus): string {
  return STATUS_LABELS[status] ?? status;
}

/** Приводит «Москва», «MOW» и «Moscow» к одному ключу для сравнения регионов. */
function regionKey(raw: string | null | undefined): string {
  if (!raw) return "";
  const value = raw.trim().toLowerCase().replace(/[^a-zа-я0-9]+/gi, " ");
  const first = value.split(" ").find(Boolean) ?? "";
  const synonyms: Record<string, string> = {
    mow: "mow",
    msk: "mow",
    moscow: "mow",
    москва: "mow",
    spb: "spb",
    питер: "spb",
    петербург: "spb",
    saint: "spb",
  };
  return synonyms[first] ?? first;
}

function sameRegion(a: string | null | undefined, b: string | null | undefined): boolean {
  const left = regionKey(a);
  const right = regionKey(b);
  return !!left && !!right && left === right;
}

/** Как в daemon: «12389», «as12389» и «AS12389» — один и тот же ASN. */
function normalizeAsn(value: string | null | undefined): string {
  if (!value) return "";
  const trimmed = value.trim();
  const digits = trimmed.replace(/\D/g, "");
  return digits ? `AS${digits}` : trimmed.toUpperCase();
}

function sameAsn(a: string | null | undefined, b: string | null | undefined): boolean {
  const left = normalizeAsn(a);
  return !!left && left === normalizeAsn(b);
}

/**
 * Регион из ASN-тега провайдера. Бонус получает только пресет, связанный с этим
 * ASN или проверенный в регионах провайдера: иначе «подходящими» стали бы все
 * стратегии сразу и сортировка потеряла бы смысл.
 */
function providerRegionMatches(preset: StrategyPreset): boolean {
  const asn = app.provider?.asn;
  if (!asn) return false;
  return (app.manifest?.providers ?? []).some((tag) => {
    if (!sameAsn(tag.asn, asn)) return false;
    const tagMatchesRegion = !!app.region && tag.regions.some((item) => sameRegion(item, app.region));
    if (!tagMatchesRegion) return false;
    return (
      preset.provider_asns.some((item) => sameAsn(item, asn)) ||
      (preset.regions ?? []).some((item) => tag.regions.some((region) => sameRegion(item, region)))
    );
  });
}

export function regionMatches(preset: StrategyPreset): boolean {
  if ((preset.regions ?? []).some((item) => sameRegion(item, app.region))) return true;
  return providerRegionMatches(preset);
}

export function isRecommended(preset: StrategyPreset): boolean {
  const asn = app.provider?.asn;
  return (
    (!!asn && preset.provider_asns.some((item) => sameAsn(item, asn))) ||
    regionMatches(preset)
  );
}

/** Вес для сортировки: ASN важнее региона, регион важнее просто порядка. */
function autoScore(preset: StrategyPreset): number {
  const asn = app.provider?.asn;
  const asnMatch = !!asn && preset.provider_asns.some((item) => sameAsn(item, asn));
  return (asnMatch ? 2 : 0) + (regionMatches(preset) ? 1 : 0);
}

function httpRate(result: TestOutcome | undefined): number {
  // Неизмеренный результат не участвует в ранжировании как измеренный.
  if (!result || result.invalid_reason) return 0;
  const total = result.http_total ?? 0;
  return total > 0 ? (result.http_ok ?? 0) / total : 0;
}

/**
 * Единый отображаемый вердикт достоверности: `ok` без `degraded_reason` —
 * подтверждённый проход; `ok=true` с `degraded_reason` — degraded-кандидат
 * неполного измерения; `ok=false` с `degraded_reason` — `unconfirmed`, а не
 * окончательный провал (например, быстрый отбор не подтверждён полной
 * проверкой). Настоящий `failed` — только `ok=false` без `degraded_reason`,
 * а invalid не становится ни успехом, ни обычным провалом.
 */
export type OutcomeVerdict =
  | "confirmed"
  | "degraded"
  | "unconfirmed"
  | "failed"
  | "invalid"
  | "unmeasured";

export function outcomeVerdict(
  result:
    | {
        ok?: boolean;
        invalid_reason?: string | null;
        degraded_reason?: string | null;
      }
    | undefined,
): OutcomeVerdict {
  return classifyOutcomeVerdict(result);
}

export function outcomeIsConfirmed(result: TestOutcome | undefined): boolean {
  return outcomeVerdict(result) === "confirmed";
}

export function outcomeIsDegraded(result: TestOutcome | undefined): boolean {
  return outcomeVerdict(result) === "degraded";
}

export function outcomeIsUnconfirmed(result: TestOutcome | undefined): boolean {
  return outcomeVerdict(result) === "unconfirmed";
}

export function outcomeIsFailed(result: TestOutcome | undefined): boolean {
  return outcomeVerdict(result) === "failed";
}

export function outcomeIsInvalid(result: TestOutcome | undefined): boolean {
  return outcomeVerdict(result) === "invalid";
}

/**
 * Подтверждённый успех выше degraded, degraded выше неизмеренной.
 * Неподтверждённый отрицательный скрининг не поднимаем выше неизмеренной
 * стратегии: он остаётся на нижнем уровне вместе с failed/invalid, чтобы
 * семантика автоподбора не менялась от одного лишь отображения.
 */
export function outcomeTier(result: TestOutcome | undefined): number {
  switch (outcomeVerdict(result)) {
    case "confirmed":
      return 3;
    case "degraded":
      return 2;
    case "unmeasured":
      return 1;
    case "unconfirmed":
    case "failed":
    case "invalid":
      return 0;
  }
}

/**
 * Тот же порядок, что в daemon: измеренная сила шагами по 5 процентных
 * пунктов, внутри близкого результата — провайдер и регион, дальше точная
 * доля проб, счёт, приоритет и задержка.
 */
function compareByTest(a: StrategyPreset, b: StrategyPreset): number {
  const tierDiff = outcomeTier(app.results[b.id]) - outcomeTier(app.results[a.id]);
  if (tierDiff) return tierDiff;
  const ra = app.results[a.id]?.invalid_reason ? undefined : app.results[a.id];
  const rb = app.results[b.id]?.invalid_reason ? undefined : app.results[b.id];
  return (
    Math.floor(httpRate(rb) * 20) - Math.floor(httpRate(ra) * 20) ||
    autoScore(b) - autoScore(a) ||
    httpRate(rb) - httpRate(ra) ||
    (rb?.score ?? 0) - (ra?.score ?? 0) ||
    a.priority - b.priority ||
    (ra?.latency_ms ?? Number.MAX_SAFE_INTEGER) - (rb?.latency_ms ?? Number.MAX_SAFE_INTEGER)
  );
}

export function formatBytes(bytes: number): string {
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} КБ`;
  return `${bytes} Б`;
}

export interface StrategyVerdict {
  strategy: StrategyPreset | null;
  reason: string;
  source:
    | "test"
    | "degraded"
    | "unconfirmed"
    | "failed"
    | "invalid"
    | "provider"
    | "default";
}

function invalidReasonText(reason: string): string {
  const r = reason.toLowerCase();
  if (r.includes("cancelled")) {
    return "Не измерена: тест был остановлен до завершения проверки.";
  }
  if (r.includes("winws")) {
    return `Не измерена: winws2 не запустился, завершился во время теста или его готовность не подтвердилась (${reason}). Проверьте службу и драйвер WinDivert.`;
  }
  if (r.includes("isolation") || r.includes("filter") || r.includes("port")) {
    return `Не измерена: параллельную изоляцию не удалось подтвердить (${reason}); такой счёт нельзя считать результатом стратегии.`;
  }
  if (r.includes("ipset")) {
    return `Не измерена: временный IPSet для теста не применился (${reason}).`;
  }
  if (r.includes("parse strategy") || r.includes("already contains")) {
    return `Не измерена: пресет стратегии нельзя безопасно запустить в тестере (${reason}).`;
  }
  return `Не измерена: тест не дал достоверного результата (${reason}).`;
}

function degradedReasonText(reason: string): string {
  const r = reason.toLowerCase();
  if (r.includes("screening") && r.includes("not sequentially confirmed")) {
    return "быстрый отбор не подтверждён полной проверкой";
  }
  if (r.includes("capture ready")) {
    return "готовность winws2 к захвату трафика не подтвердилась";
  }
  if (r.includes("baseline")) {
    return "контрольный прогон без обхода не измерен";
  }
  return reason;
}

/** Человекочитаемая причина результата теста. */
export function resultReason(result: TestOutcome | undefined): string {
  if (!result) return "Еще не тестировалась. Запустите тест, чтобы проверить.";

  // Невалидный результат нельзя показывать как прошедший, даже если daemon
  // когда-нибудь пришлёт противоречивые ok и invalid_reason одновременно.
  if (result.invalid_reason) return invalidReasonText(result.invalid_reason);

  if (result.degraded_reason) {
    const measured = result.http_total
      ? `успешных HTTP-проб ${result.http_ok ?? 0} из ${result.http_total}, счёт ${result.score ?? 0}`
      : "HTTP-пробы не дали полного измерения";
    const reason = degradedReasonText(result.degraded_reason);
    return result.ok
      ? `Похоже, прошла, но результат не подтверждён полностью: ${reason}. Измерено: ${measured}.`
      : `Результат не подтверждён: ${reason}. Измерено: ${measured}. Это не окончательный провал — нужна полная выборочная проверка.`;
  }

  if (result.ok) {
    const quic =
      result.quic_ok === null
        ? ""
        : result.quic_ok
          ? " QUIC/UDP тоже прошел."
          : " QUIC/UDP не подтвердился, но HTTPS работает.";
    const measured = result.http_total
      ? `успешных HTTP-проб ${result.http_ok ?? 0} из ${result.http_total}, счёт ${result.score ?? 0}`
      : "HTTP-пробы прошли";
    const latency = result.latency_ms ? `, средняя задержка ${result.latency_ms} мс` : "";
    return `Прошла: ${measured}${latency}.${quic}`;
  }

  const note = (result.note ?? "").toLowerCase();
  if (note.includes("winws start") || note.includes("winws exited")) {
    return `winws не запустился или сразу завершился (${result.note ?? "без деталей"}). Проверьте службу и драйвер WinDivert.`;
  }
  if (note.includes("no test targets")) {
    return "Не удалось определить тестовые цели — проблема с DNS. Проверьте соединение.";
  }
  if (note.includes("cancelled")) return "Тест был остановлен до завершения проверки.";
  if (result.http_total) {
    const baseline =
      note.includes("заметного прироста") || note.includes("не лучше")
        ? " Заметного прироста к результату без обхода нет."
        : "";
    return `Не прошла: успешных HTTP-проб ${result.http_ok ?? 0} из ${result.http_total}, счёт ${result.score ?? 0}.${baseline}`;
  }
  if (note.includes("rst after clienthello")) {
    return "ТСПУ сбросил соединение сразу после ClientHello: стратегия не скрывает TLS-handshake.";
  }
  if (note.includes("stream stalled") || note.includes("tspu")) {
    return `Медиа-поток застрял после ${formatBytes(result.bytes_received)}: похоже на дросселирование ТСПУ.`;
  }
  if (note.includes("tls handshake timeout") || note.includes("handshake")) {
    return "TLS-handshake не завершился за отведенное время — сервер отвечает слишком поздно или соединение режется.";
  }
  if (
    note.includes("timeout") ||
    note.includes("connect") ||
    note.includes("read error")
  ) {
    return `Соединение не дало ответ вовремя (${result.note ?? "таймаут"}).`;
  }
  return `Причина: ${result.note ?? "неизвестная ошибка"}.`;
}

/** Подтверждённо рабочие стратегии: degraded сюда не входит. */
export function workingStrategies(): StrategyPreset[] {
  const strategies = app.manifest?.strategies ?? [];
  return strategies
    .filter((s) => outcomeIsConfirmed(app.results[s.id]))
    .sort(compareByTest);
}

/** Стратегии, похожие на рабочие только по degraded-измерению. */
export function degradedStrategies(): StrategyPreset[] {
  const strategies = app.manifest?.strategies ?? [];
  return strategies
    .filter((s) => outcomeIsDegraded(app.results[s.id]))
    .sort(compareByTest);
}

/**
 * Неподтверждённые отрицательные результаты неполного измерения. Это не
 * рабочие стратегии и не degraded-кандидаты: им нужна полная проверка.
 */
export function unconfirmedStrategies(): StrategyPreset[] {
  const strategies = app.manifest?.strategies ?? [];
  return strategies
    .filter((s) => outcomeIsUnconfirmed(app.results[s.id]))
    .sort(compareByTest);
}

/** Группы адаптивного микса в порядке отображения. */
export const TEST_GROUPS: { group: TestGroup; label: string }[] = [
  { group: "youtube_google", label: "YouTube / Google" },
  { group: "discord", label: "Discord" },
  { group: "general", label: "Общие ресурсы" },
];

/** Групповой результат одной стратегии; отсутствие — не провал, а нет проб. */
export function groupOutcomeFor(
  result: TestOutcome | undefined,
  group: TestGroup,
): GroupTestOutcome | undefined {
  return groupOutcome(result, group);
}

export interface GroupWinner {
  group: TestGroup;
  label: string;
  strategy: StrategyPreset | null;
  outcome: GroupTestOutcome | null;
  verdict: OutcomeVerdict;
}

/**
 * Лучшая стратегия каждой группы по уже измеренным групповым пробам.
 * Измеренный провал и неподтверждённый результат без успешных проб
 * победителем не называются: стратегия остаётся null, а outcome и verdict
 * честно показывают лучший измеренный результат группы.
 */
export function groupWinners(): GroupWinner[] {
  const strategies = app.manifest?.strategies ?? [];
  return TEST_GROUPS.map(({ group, label }) => {
    const best = bestGroupStrategy(strategies, app.results, group);
    return { group, label, ...groupWinnerPresentation(best) };
  });
}

let desiredStrategyModeInitialized = false;

/**
 * Меняет только локальный желаемый режим. Сам по себе клик переключателя
 * обход не перезапускает и фактический режим службы не подменяет.
 */
export function setDesiredStrategyMode(mode: StrategyMode): void {
  app.desiredStrategyMode = mode;
  desiredStrategyModeInitialized = true;
}

export function mixGroupLabel(group: TestGroup): string {
  return TEST_GROUPS.find((item) => item.group === group)?.label ?? group;
}

/**
 * Кандидат адаптивного микса: полный набор победителей групп, иначе
 * сохранённый фактический состав микса, иначе кандидата нет. Отсутствующая
 * группа не заменяется стратегией общих ресурсов или единым вердиктом.
 */
export function adaptiveMixCandidate(): MixStrategySelection | null {
  const savedSelection =
    app.online && app.actualStateKnown && app.strategyMode === "adaptive_mix"
      ? app.mixSelection
      : null;
  return mixCandidateFromWinnersOrSaved(groupWinners(), savedSelection);
}

/** Фактический адаптивный микс известен из текущего снимка online-службы. */
export function isActualAdaptiveMix(): boolean {
  return (
    app.online &&
    app.actualStateKnown &&
    app.protocolVersion >= 19 &&
    app.strategyMode === "adaptive_mix"
  );
}

/** Группы, которых не хватает кандидату микса; пустой список — состав полон. */
export function adaptiveMixMissingGroups(): TestGroup[] {
  return adaptiveMixCandidate() ? [] : missingMixGroups(groupWinners());
}

export interface MixGroupDisplay {
  group: TestGroup;
  label: string;
  strategyId: string | null;
  strategyTitle: string | null;
  /** running/paused — микс сейчас действует; saved — сохранённый состав. */
  state: "running" | "paused" | "saved";
}

/**
 * Три группы фактического микса для отображения. Если служба режим сообщила,
 * а состав — нет, id и названия остаются null: состав не выдумывается из
 * `active_strategy`, которая в миксе означает только общие ресурсы/fallback.
 */
export function activeMixGroups(): MixGroupDisplay[] {
  if (!isActualAdaptiveMix()) return [];
  const state =
    app.status === "running"
      ? "running"
      : app.status === "paused"
        ? "paused"
        : "saved";
  return TEST_GROUPS.map(({ group, label }) => {
    const strategyId = app.mixSelection?.[group] ?? null;
    return {
      group,
      label,
      strategyId,
      strategyTitle: strategyId
        ? (findStrategy(strategyId)?.title ?? strategyId)
        : null,
      state,
    };
  });
}

/** Группы фактического микса, которые обслуживает стратегия. */
export function mixGroupsForStrategy(
  strategyId: string,
): { group: TestGroup; label: string; state: MixGroupDisplay["state"] }[] {
  return activeMixGroups()
    .filter((item) => item.strategyId === strategyId)
    .map(({ group, label, state }) => ({ group, label, state }));
}

/** Совпадает ли кандидат с фактическим составом микса службы. */
export function candidateMatchesActualMix(
  candidate: MixStrategySelection | null,
): boolean {
  return isActualAdaptiveMix() && sameMixSelection(candidate, app.mixSelection);
}

/** Рекомендация для main screen: сначала реально рабочие, потом ASN, потом порядок. */
export function strategyVerdict(): StrategyVerdict | null {
  const strategies = app.manifest?.strategies ?? [];
  const working = workingStrategies();
  if (working.length) {
    const best = working[0];
    const hint = autoScore(best)
      ? ` Подходит для ${app.provider?.asn ?? "вашего провайдера"}${regionMatches(best) ? " и вашего региона" : ""}.`
      : "";
    const invalidCount = strategies.filter(
      (s) => app.results[s.id]?.invalid_reason,
    ).length;
    const invalidHint = invalidCount
      ? ` Ещё ${invalidCount} не ${invalidCount === 1 ? "измерена и могла" : "измерены и могли"} бы работать.`
      : "";
    return {
      strategy: best,
      reason: resultReason(app.results[best.id]) + hint + invalidHint,
      source: "test",
    };
  }

  const degraded = degradedStrategies();
  if (degraded.length) {
    const best = degraded[0];
    const invalidCount = strategies.filter(
      (s) => app.results[s.id]?.invalid_reason,
    ).length;
    const invalidHint = invalidCount
      ? ` Ещё ${invalidCount} не ${invalidCount === 1 ? "измерена и могла" : "измерены и могли"} бы работать.`
      : "";
    return {
      strategy: best,
      reason:
        `Подтверждённо рабочих стратегий нет. Лучший кандидат измерен неполно: ${resultReason(app.results[best.id])}` +
        invalidHint,
      source: "degraded",
    };
  }

  // Stale-результат удалённой стратегии не создаёт вердикт текущего манифеста.
  const manifestResults = strategies.filter((s) => app.results[s.id]);
  const unmeasured = strategies.filter((s) => !app.results[s.id]);
  if (manifestResults.length && unmeasured.length) {
    // Как в daemon auto-pick: неизмеренная стратегия выше measured failed/invalid,
    // поэтому Home не рекомендует провалившуюся провайдерскую стратегию.
    const best = [...unmeasured].sort(
      (a, b) => autoScore(b) - autoScore(a) || a.priority - b.priority,
    )[0];
    const unconfirmedCount = manifestResults.filter((s) =>
      outcomeIsUnconfirmed(app.results[s.id]),
    ).length;
    const unconfirmedHint = unconfirmedCount
      ? ` Неподтверждённых результатов: ${unconfirmedCount}; они не считаются окончательными провалами и требуют полной выборочной проверки.`
      : "";
    return {
      strategy: best,
      reason:
        `Подтверждённо рабочей стратегии среди измеренных нет. Следующий кандидат ещё не измерен: ${best.title}. Запустите тест, чтобы подтвердить.` +
        unconfirmedHint,
      source: autoScore(best) ? "provider" : "default",
    };
  }
  if (manifestResults.length) {
    const measured = manifestResults.filter(
      (s) => !app.results[s.id].invalid_reason,
    );
    if (!measured.length) {
      const invalid = strategies.find((s) => app.results[s.id]?.invalid_reason);
      return {
        strategy: null,
        reason: invalid
          ? `Тест не дал достоверного результата. ${resultReason(app.results[invalid.id])}`
          : "Тест не дал достоверного результата — посмотрите детали на вкладке «Тест».",
        source: "invalid",
      };
    }
    if (measured.every((s) => outcomeIsDegraded(app.results[s.id]))) {
      return {
        strategy: null,
        reason: `Подтверждённых рабочих стратегий нет: все измеренные результаты degraded. ${resultReason(app.results[measured[0].id])}`,
        source: "degraded",
      };
    }
    const unconfirmed = strategies.filter((s) =>
      outcomeIsUnconfirmed(app.results[s.id]),
    );
    if (unconfirmed.length) {
      // Неподтверждённый скрининг нельзя объявлять окончательным провалом
      // всех стратегий. Кандидата показываем только при успешных пробах и
      // только с явной оговоркой о полной выборочной проверке.
      const best = bestUnconfirmedStrategy(strategies, app.results);
      const invalidCount = strategies.filter(
        (s) => app.results[s.id]?.invalid_reason,
      ).length;
      const invalidHint = invalidCount
        ? ` Ещё ${invalidCount} не измерены и могли бы работать.`
        : "";
      if (best && (app.results[best.id]?.http_ok ?? 0) > 0) {
        return {
          strategy: best,
          reason:
            `Подтверждённо рабочей стратегии нет: неподтверждённых результатов — ${unconfirmed.length}. ` +
            `Лучший неподтверждённый кандидат — ${best.title}, но запускать его стоит только с этой оговоркой: ${resultReason(app.results[best.id])}` +
            invalidHint,
          source: "unconfirmed",
        };
      }
      return {
        strategy: null,
        reason:
          `Подтверждённо рабочей стратегии нет: неподтверждённых результатов — ${unconfirmed.length}, ` +
          "но успешных HTTP-проб ни у одного нет, поэтому кандидата для запуска нет. Нужна полная выборочная проверка." +
          invalidHint,
        source: "unconfirmed",
      };
    }
    const failed =
      measured.find((s) => outcomeIsFailed(app.results[s.id])) ?? measured[0];
    const invalidCount = strategies.filter(
      (s) => app.results[s.id]?.invalid_reason,
    ).length;
    return {
      strategy: null,
      reason: invalidCount
        ? `Среди измеренных рабочих нет; ещё ${invalidCount} не измерены и могли бы работать. ${resultReason(app.results[failed.id])}`
        : `Рабочих стратегий нет. ${resultReason(app.results[failed.id])}`,
      source: invalidCount ? "invalid" : "failed",
    };
  }

  const recommended = [...strategies].sort((a, b) => a.priority - b.priority).find(isRecommended);
  if (recommended) {
    return {
      strategy: recommended,
      reason: `Для провайдера ${app.provider?.asn ?? "вашего ASN"} в правилах отмечена эта стратегия. Запустите тест, чтобы подтвердить.`,
      source: "provider",
    };
  }

  const first = [...strategies].sort((a, b) => a.priority - b.priority)[0];
  return first
    ? {
        strategy: first,
        reason: "Еще нет данных теста и ASN-подсказки — это стратегия по умолчанию.",
        source: "default",
      }
    : null;
}

export function findStrategy(id: string | null): StrategyPreset | null {
  if (!id || !app.manifest) return null;
  return app.manifest.strategies.find((s) => s.id === id) ?? null;
}

export function activeStrategyTitle(): string | null {
  return findStrategy(app.activeStrategy)?.title ?? app.activeStrategy;
}

export function formatUptime(seconds: number): string {
  if (seconds < 60) return `${seconds} с`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} мин`;
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return rest ? `${hours} ч ${rest} мин` : `${hours} ч`;
}

let initialized = false;
let toastSeq = 0;
let refreshing = false;
// Владелец флага refreshing отделён от поколения снимка: барьер инвалидирует
// поколение во время getStatus, но завершающийся вызов всё равно обязан
// снять флаг, если владение не перехватил более новый force-refresh.
let statusRefreshOwner = 0;
let statusRefreshSeq = 0;
let statusGeneration = 0;
// Один getStatus ограничен по времени: по таймауту его поколение
// инвалидируется и владение refreshing освобождается, а поздний ответ уже
// никто не применяет. Invoke при этом не отменяется, поэтому число реально
// висящих запросов ограничено отдельно. Если лимит исчерпан зависшими
// вызовами, редкий probe после длительного периода без завершённых
// запросов не даёт опросу умереть навсегда; повторные зависшие probe
// разрежаются экспоненциальным backoff с потолком.
const STATUS_REQUEST_TIMEOUT_MS = 3_000;
const MAX_STATUS_REQUESTS_IN_FLIGHT = 2;
const STATUS_PROBE_AFTER_MS = 30_000;
const STATUS_PROBE_INITIAL_BACKOFF_MS = 30_000;
const STATUS_PROBE_MAX_BACKOFF_MS = 300_000;
let statusRequestsInFlight = 0;
let lastStatusRequestCompletedAt = Date.now();
let statusProbeNextAllowedAt = 0;
let statusProbeBackoffMs = STATUS_PROBE_INITIAL_BACKOFF_MS;
// Последний успешный снимок переживает временную ошибку опроса: только
// сравнение двух успешных снимков доказывает перезапуск службы.
let lastSuccessfulStatusSnapshot: StatusSnapshot | null = null;
// Эпоха наблюдения новой версии правил в статусе: проверка обновлений,
// начавшаяся до неё, не применяет устаревший rules_update, даже если
// манифест ещё не перечитан и rulesEpoch не успел измениться.
let rulesObservationEpoch = 0;
let updateCheckGeneration = 0;
let rulesGeneration = 0;
let releasesGeneration = 0;
// События daemon обрабатываются строго по очереди: обработчик с ожиданием
// снимка статуса не должен пропускать вперёд следующее событие.
let daemonEventQueue: Promise<void> = Promise.resolve();
// Доказательства событий, уже полученных слушателем, но ещё не обработанных
// очередью. Контексты фиксируются в момент получения: запуск, созданный
// позже, старым событием не инвалидируется и его итог не наследует.
type UnprocessedDaemonEvidence = {
  kind: "results" | "cancelled" | "hard" | "status";
  receivedSeq?: number;
  testRunId?: number | null;
  selectedStrategyIds?: string[] | null;
  reason?: "anticheat" | "rules";
  status?: UiStatus;
  rulesEpoch?: number;
  contextTokens: Set<number>;
};
let unprocessedDaemonEvidence: UnprocessedDaemonEvidence[] = [];
// Evidence смены правил удерживается до фактического завершения фонового
// refresh, а не до bounded-ожидания обработчика очереди.
const heldDaemonEvidenceCompletions = new Map<
  UnprocessedDaemonEvidence,
  Promise<void>
>();
let uiSettingsGeneration = 0;
let failedGeneration = 0;
let userListsGeneration = 0;
/** Пользователь печатает в редакторе — фоновое чтение не должно рвать текст. */
const dirtyUserLists = new Set<UserListKind>();
/** Последнее состояние списков, подтверждённое службой (для «Отменить правку»). */
const loadedUserLists: Record<UserListKind, string> = { general: "", exclude: "" };
/** Защита от двойной записи одного хоста сниффером и пробой за одну операцию. */
const recentFailures = new Map<string, number>();
/** Очередь записи: пачка сниффера не должна терять домены из-за busy. */
const pendingFailures: Array<{ host: string; reason: string }> = [];
const queuedFailureHosts = new Set<string>();
let failureRecording = false;
let sniffTimer: ReturnType<typeof setTimeout> | null = null;
let updateCheckTimer: ReturnType<typeof setInterval> | null = null;
let clipboardTimer: ReturnType<typeof setInterval> | null = null;
let statusTimer: ReturnType<typeof setInterval> | null = null;
let listsTimer: ReturnType<typeof setInterval> | null = null;
let unlistenDaemon: (() => void) | null = null;
let unlistenClipboard: (() => void) | null = null;
let lastClipboardText = "";

export function toast(
  title: string,
  body: string,
  kind: ToastKind = "info",
): void {
  const id = ++toastSeq;
  app.toasts = [...app.toasts, { id, title, body, kind }];
  setTimeout(() => dismissToast(id), kind === "error" ? 8000 : 5000);
}

export function dismissToast(id: number): void {
  app.toasts = app.toasts.filter((t) => t.id !== id);
}

export async function init(): Promise<void> {
  if (initialized) return;
  initialized = true;

  try {
    unlistenDaemon = await listen<DaemonEvent>("daemon-event", (event) => {
      const payload = event.payload;
      // Дескриптор итога и доказательства отмены/античита/правил фиксируем
      // при получении, а не при обработке: очередь может ждать refresh, а
      // параллельное решение о владении уже обязано их учитывать.
      const evidence = captureDaemonEventEvidence(payload);
      // Строгая очередь: обработчик, ждущий подтверждённый снимок статуса,
      // не пропускает вперёд следующее событие daemon.
      daemonEventQueue = daemonEventQueue
        .then(() => handleEvent(payload, evidence))
        .catch((e) => console.error("daemon event handler failed", e))
        .finally(() => {
          void removeDaemonEvidenceAfter(
            evidence,
            evidence ? heldDaemonEvidenceCompletions.get(evidence) : undefined,
            removeUnprocessedDaemonEvidence,
          ).then(() => {
            if (evidence) heldDaemonEvidenceCompletions.delete(evidence);
          });
        });
    });
    // Горячая клавиша работает при скрытом окне: Rust читает буфер и шлёт
    // ссылку сюда, чтобы прошёл полный путь добавления домена и проверки.
    unlistenClipboard = await listen<string>("otd-open-clipboard-link", (event) => {
      // Трей мог выключить функцию раньше, чем настройки прочитались из службы.
      if (app.uiSettingsLoaded && app.uiSettings.link_open_enabled) {
        void openThroughBypass(event.payload);
      }
    });
  } catch (e) {
    console.error("event listener failed", e);
  }

  await refreshAll();
  statusTimer = setInterval(() => void refreshStatus(), 5000);
  // Домены лежат на диске; служба может перезапуститься, поэтому список
  // перечитываем периодически, а не только при старте GUI.
  listsTimer = setInterval(() => {
    if (app.online && app.protocolVersion >= 4) void refreshUserDomains();
    // Списки и журнал сбоев тоже лежат на диске: если разовая перечитка
    // сорвалась (например, pipe был занят), ошибка не должна висеть в UI
    // до следующего ручного нажатия.
    if (app.online && app.protocolVersion >= 11) {
      void refreshZapretLists();
      void refreshUserLists();
      void refreshFailedDomains();
    }
  }, 30_000);
  void refreshUiSettings();
}

/** Освобождает слушатели и таймеры (используется при перезапуске GUI в тестах). */
export function shutdown(): void {
  unlistenDaemon?.();
  unlistenClipboard?.();
  unlistenDaemon = null;
  unlistenClipboard = null;
  for (const timer of [statusTimer, listsTimer, updateCheckTimer, clipboardTimer]) {
    if (timer !== null) clearInterval(timer);
  }
  if (sniffTimer !== null) clearTimeout(sniffTimer);
  statusTimer = null;
  listsTimer = null;
  updateCheckTimer = null;
  clipboardTimer = null;
  sniffTimer = null;
  initialized = false;
}

/** Применяет конфиг из службы (в том числе присланный событием из трея). */
function applyUiSettings(config: UiSettingsConfig): void {
  const previous = app.uiSettings;
  const firstLoad = !app.uiSettingsLoaded;
  const clipboardChanged =
    firstLoad ||
    previous.link_open_enabled !== config.link_open_enabled ||
    previous.clipboard_hint !== config.clipboard_hint;
  app.uiSettings = config;
  restartUpdateCheckTimer();
  // Смена только интервала проверки не должна заново показывать старую ссылку.
  if (clipboardChanged) restartClipboardTimer();
}

/** Загружает настройки GUI и запускает периодическую проверку обновлений. */
export async function refreshUiSettings(force = false): Promise<void> {
  if (app.protocolVersion < 10 || (app.uiSettingsBusy && !force)) return;
  const generation = ++uiSettingsGeneration;
  app.uiSettingsBusy = true;
  try {
    const config = await api.getUiSettings();
    if (generation !== uiSettingsGeneration) return; // ответ устарел
    applyUiSettings(config);
    app.uiSettingsLoaded = true;
  } catch (e) {
    if (generation === uiSettingsGeneration) console.error("ui settings refresh failed", e);
  } finally {
    if (generation === uiSettingsGeneration) app.uiSettingsBusy = false;
  }
}

/** Опрашиваем буфер только если функция и подсказка включены. */
function restartClipboardTimer(): void {
  if (clipboardTimer) clearInterval(clipboardTimer);
  clipboardTimer = null;
  // После повторного включения подсказки уже скопированная ссылка должна
  // появиться снова, даже если буфер с тех пор не менялся.
  lastClipboardText = "";
  if (
    app.protocolVersion < 10 ||
    !app.uiSettings.link_open_enabled ||
    !app.uiSettings.clipboard_hint
  ) {
    app.clipboardUrl = null;
    return;
  }
  clipboardTimer = setInterval(() => void pollClipboard(), 1500);
}

/** Сохраняет настройки; daemon возвращает клипуемые значения. `false` — запись не подтверждена. */
export async function saveUiSettings(config: UiSettingsConfig): Promise<boolean> {
  if (app.protocolVersion < 10 || app.uiSettingsBusy) return false;
  const generation = ++uiSettingsGeneration;
  app.uiSettingsBusy = true;
  try {
    const persisted = await api.saveUiSettings(config);
    if (generation !== uiSettingsGeneration) return false; // ответ устарел
    applyUiSettings(persisted);
    app.uiSettingsLoaded = true;
    toast("Настройки интерфейса сохранены", "Хоткей и интервал проверки применены.", "success");
    return true;
  } catch (e) {
    // Служба могла сохранить значения, а регистрация хоткея — не пройти.
    // Перечитываем реальное состояние; черновик caller оставляет нетронутым.
    if (generation === uiSettingsGeneration) {
      toast("Не удалось применить настройки", String(e), "error");
      void refreshUiSettings(true);
    }
    return false;
  } finally {
    if (generation === uiSettingsGeneration) app.uiSettingsBusy = false;
  }
}

/** Перезапускает опрос GitHub Releases с периодом из настроек. */
function restartUpdateCheckTimer(): void {
  if (updateCheckTimer) clearInterval(updateCheckTimer);
  const secs = Math.min(
    UI_SETTINGS_LIMITS.updateCheckMaxSecs,
    Math.max(UI_SETTINGS_LIMITS.updateCheckMinSecs, app.uiSettings.update_check_interval_secs),
  );
  updateCheckTimer = setInterval(() => {
    if (app.online && app.protocolVersion >= 8) void checkUpdates(false);
  }, secs * 1000);
}

/** Ищет свежескопированную ссылку — без расширения браузера доступен только буфер. */
async function pollClipboard(): Promise<void> {
  if (
    app.protocolVersion < 10 ||
    !app.uiSettings.link_open_enabled ||
    !app.uiSettings.clipboard_hint
  ) {
    app.clipboardUrl = null;
    return;
  }
  let text: string;
  try {
    text = await api.readClipboardText();
  } catch {
    return;
  }
  if (!text || text === lastClipboardText) return;
  lastClipboardText = text;
  const url = normalizeUrl(text);
  app.clipboardUrl = url && hostFromInput(url) ? url : null;
}

/** Пользователь скрыл подсказку — не показываем её для того же текста снова. */
export function dismissClipboardHint(): void {
  app.clipboardUrl = null;
}

/** Открывает ссылку из подсказки полным путём (домен + стратегия + проверка). */
export async function openClipboardLink(): Promise<void> {
  const url = app.clipboardUrl;
  if (!url) return;
  app.clipboardUrl = null;
  await openThroughBypass(url);
}

export async function refreshAll(): Promise<void> {
  await refreshStatus();
  if (!app.online) return;
  await Promise.all([refreshManifest(), refreshAnticheat()]);
  // После перезапуска GUI кнопка отката должна оставаться доступной.
  if (!app.domainApplied) await refreshDomainBackups();
  await refreshUserDomains();
  await refreshZapretLists();
  if (supportsUserTools()) {
    await Promise.all([refreshFailedDomains(), refreshUserLists()]);
  }
}

/** Перечитывает все файлы списков zapret (что реально видит winws). */
export async function refreshZapretLists(force = false): Promise<void> {
  // Команда появилась в протоколе 6: старый daemon ответил бы «unknown command».
  if (app.protocolVersion < 6) return;
  // Фоновый опрос не должен обгонять явное «Перечитать», но явный вызов
  // после apply обязан пройти даже поверх идущего запроса — его ответ свежее.
  if (app.zapretBusy && !force) return;
  app.zapretBusy = true;
  const generation = ++zapretGeneration;
  try {
    const lists = await api.getZapretLists();
    if (generation !== zapretGeneration) return; // ответ устарел
    app.zapretLists = lists;
    app.zapretListsError = null;
    zapretLoaded = true;
  } catch (e) {
    if (generation === zapretGeneration) {
      app.zapretListsError = app.online
        ? String(e)
        : "Служба недоступна — перезапустите OTD-Bypass.exe.";
    }
  } finally {
    if (generation === zapretGeneration) app.zapretBusy = false;
  }
}

let warnedOldProtocol = false;
let domainsLoaded = false;
let domainsGeneration = 0;
// Поколение и флаг загрузки списков zapret: защищают от устаревших ответов и
// позволяют догрузить списки, если GUI стартовал раньше службы.
let zapretGeneration = 0;
let zapretLoaded = false;
let manifestGeneration = 0;
let manifestRefreshRulesVersion: string | null = null;
// Тест запущен локально, но статус службы ещё не успел обновиться: без этого
// флага ответ getStatus, отправленный до запуска, гасит кнопки и «проверку».
let testPending: boolean = false;
// Локальный запуск ещё не подтверждён статусом testing. Пока флаг стоит,
// снимок статуса без testing не гасит тест: он мог быть снят до принятия
// команды daemon. Ожидание ограничено дедлайном и смертью службы: иначе
// внешняя отмена до подтверждения оставила бы вечный фантомный тест.
let testPendingAwaitingDaemon = false;
// Владелец ожидания подтверждения: терминальная ветка старого запуска не
// снимает ожидание более нового локального теста, но закрывает своё даже
// поверх внешнего теста, у которого локального токена ожидания нет.
let testPendingOwnerToken: number | null = null;
let testPendingSawOffline = false;
let testPendingDeadlineTimer: ReturnType<typeof setTimeout> | null = null;
let testPendingDeadlineAttempts = 0;
// Собственное поколение дедлайна: старый обработчик после await не должен
// перевооружать или досрочно истекать ожидание более нового запуска.
let testPendingDeadlineGeneration = 0;
// Контекст одного запуска живёт до ответа invoke, а при таймауте — до конца
// grace-периода. Причина и эпоха инвалидации хранятся в самом контексте:
// глобальные флаги более новый запуск перезаписал бы, и поздний ответ старого
// invoke принял бы чужую остановку или, наоборот, пропустил свою.
type LaunchInvalidationReason =
  | "stop"
  | "anticheat"
  | "results"
  | "cancelled"
  | "deadline"
  | "rules"
  | "destructive";

type TestLaunchContext = {
  token: number;
  barrierEpoch: number;
  destructiveEpoch: number;
  rulesEpoch: number;
  rulesVersion: string | null;
  selectedStrategyIds: string[] | null;
  previousResults: Record<string, TestOutcome>;
  interimResults: Record<string, TestOutcome>;
  interimRevision: number;
  // testRunId может быть привязан reconcile по снимку статуса и потому не
  // является независимым доказательством владения. Независимый id даёт
  // только успешный ответ именно этого invoke запуска.
  testRunId: number | null;
  independentTestRunId: number | null;
  // Фактически известный состав запуска: выбранный набор либо манифест
  // полного теста в момент запуска. Null — состав неизвестен.
  launchCompositionIds: string[] | null;
  resultsReceiptSeqAtLaunch: number;
  // Все итоги, полученные после запуска, включая deferred, hard-drop и
  // принятые во время refresh: их удаление из pending/deferred не должно
  // стирать факт возможного завершения собственного прогона.
  receivedResults: Array<{
    testRunId: number | null;
    selectedStrategyIds: string[] | null;
    receivedSeq: number;
  }>;
  invalidations: Map<LaunchInvalidationReason, number>;
  cancelledRunId: number | null;
  pendingResults: PendingLaunchResults | null;
  explicitStopPending: boolean;
  explicitStopSucceeded: boolean;
  confirmedBarrierEpoch: number | null;
  uncertain: boolean;
  uncertainSince: number;
  uncertainUntil: number;
  monitorStarted: boolean;
  resolved: boolean;
  // invokeWaitEnded — UI перестал ждать ответ, в том числе по таймауту.
  // invokeSettled — служба фактически ответила успехом или обычной
  // ошибкой. Таймаут invoke не отменяет и invokeSettled не выставляет.
  invokeWaitEnded: boolean;
  invokeSettled: boolean;
  accepted: boolean;
  resultsApplied: boolean;
  uiRestored: boolean;
};

const pendingLaunchContexts = new Set<TestLaunchContext>();
let currentLaunchContext: TestLaunchContext | null = null;
// Эпохи разрушающих операций и правил: операция, начавшаяся после запуска,
// видна позднему ответу даже если к моменту ответа она уже завершилась.
let destructiveOperationEpoch = 0;
let activeDestructiveOperations = 0;
// Точечная отмена тоже ограничена по времени: зависший invoke не должен
// навсегда держать монитор, обработку ошибки запуска и finally runTest.
// Повтор той же отмены разрешён только после cooldown; для повторно
// зависших попыток cooldown растёт с потолком, а не превращается в вечный
// запрет после первой зависшей попытки.
const TARGETED_CANCEL_TIMEOUT_MS = 3_000;
const TARGETED_CANCEL_COOLDOWN_MS = 10_000;
const TARGETED_CANCEL_SETTLED_COOLDOWN_MS = 5_000;
const TARGETED_CANCEL_MAX_COOLDOWN_MS = 60_000;
const TARGETED_CANCEL_SETTLED_RETENTION_MS = 600_000;
type TargetedCancelAttempt = {
  startedAt: number;
  nextAllowedAt: number;
  settled: boolean;
  timeoutStreak: number;
};
type TargetedCancelOutcome =
  | { kind: "value"; value: boolean }
  | { kind: "error"; error: unknown }
  | { kind: "timeout" };
const targetedCancelAttempts = new Map<number | null, TargetedCancelAttempt>();
let rulesEpoch = 0;
let testResultsRevision = 0;
let testResultsAppliedRevision = 0;
const finishedTestRunIds = new Set<number>();
// Монотонный порядок получения итогов отделяет итоги до запуска от итогов,
// которые могли завершить именно этот запуск.
let testResultsReceiptSeq = 0;

// Результаты, пришедшие во время полёта команды запуска. Новый daemon
// помечает их test_run_id; у старого принадлежность уточняет статус.
type PendingLaunchResults = {
  results: TestOutcome[];
  selectedStrategyIds: string[] | null;
  testRunId: number | null;
  /** Итоги быстрой проверки: кандидаты неподтверждены, подтверждённые итоги сохранены daemon. */
  quickCheck: boolean;
  receivedSeq: number;
};
let pendingLaunchResults: PendingLaunchResults | null = null;

// Неизвестные итоги при активном барьере ждут подтверждённого снимка статуса
// и переоцениваются по id, а не теряются окончательно.
type DeferredTestResults = PendingLaunchResults & {
  barrierEpoch: number;
  appliedRevision: number;
};
let deferredTestResults: DeferredTestResults[] = [];

// Снимок прежних итогов текущего прогона живёт на уровне модуля: отмена,
// античит и внешняя остановка не присылают test_results_ready, но прежние
// результаты при этом пропадать не должны.
type ActiveTestSnapshot = {
  previousResults: Record<string, TestOutcome>;
  selectedStrategyIds: string[] | null;
  testRunId: number | null;
  launchToken: number | null;
  barrierEpoch: number;
};
let activeTestSnapshot: ActiveTestSnapshot | null = null;
// Барьер хранит эпоху, инвалидированные id и прогоны, подтверждённо
// начавшиеся уже в текущей эпохе; одного boolean для этих различий мало.
const testBarrier = createTestResultsBarrier();
// Токен владения флагом launchingTest: зависший invoke после восстановления
// по дедлайну не должен снимать флаг более нового запуска.
let activeTestLaunchToken = 0;
let lastConfirmedStatusSnapshot: StatusSnapshot | null = null;

function setTestResults(results: Record<string, TestOutcome>): void {
  app.results = results;
  testResultsRevision += 1;
}

// Общее известное имя текущего прогона, а не доказательство владения:
// app.testRunId может называть внешний тест. Используется только для широкой
// явной остановки и защитных исключений; точечная инвалидация берёт
// provenOwnActiveRunId().
function knownActiveRunId(): number | null {
  return (
    activeTestSnapshot?.testRunId ??
    currentLaunchContext?.testRunId ??
    app.testRunId ??
    null
  );
}

function knownActiveRunIds(): number[] {
  return [
    ...new Set(
      [
        activeTestSnapshot?.testRunId,
        currentLaunchContext?.testRunId,
        app.testRunId,
      ].filter((id): id is number => id !== null && id !== undefined),
    ),
  ];
}

function invalidateOtherKnownTestRuns(primaryRunId: number | null): void {
  // «Прочие известные» — только доказанно свои: независимые id ответов
  // запуска и принятый снимок с известным совпавшим составом. app.testRunId
  // и привязанный reconcile id могли назвать внешний прогон, его итоги
  // остановка, античит, правила и destructive-операция не инвалидируют.
  for (const runId of provenOwnRunIds()) {
    if (runId !== primaryRunId) invalidateKnownTestRun(runId);
  }
}

function knownForeignRunIdsForContext(
  context: TestLaunchContext,
): number[] {
  // Чужим владельцем доказанно является только другой контекст с
  // независимым id из ответа его запуска. Привязанный reconcile id и
  // app.testRunId сами по себе чужого владельца не доказывают.
  return [...pendingLaunchContexts]
    .filter(
      (candidate) =>
        candidate !== context && candidate.independentTestRunId !== null,
    )
    .map((candidate) => candidate.independentTestRunId as number);
}

function launchContextsForEventScope(): TestLaunchContext[] {
  const contexts = [...pendingLaunchContexts].filter(
    (context) => !context.resolved,
  );
  const add = (context: TestLaunchContext | null): void => {
    if (context && !contexts.includes(context)) contexts.push(context);
  };
  add(
    activeTestSnapshot
      ? findLaunchContext(activeTestSnapshot.launchToken)
      : null,
  );
  add(
    currentLaunchContext && !currentLaunchContext.resolved
      ? currentLaunchContext
      : null,
  );
  return contexts;
}

function noteLaunchResultsReceived(entry: PendingLaunchResults): void {
  noteLaunchResultsReceivedDescriptor(launchContextsForEventScope(), entry);
}

function captureDaemonEventEvidence(
  event: DaemonEvent,
): UnprocessedDaemonEvidence | null {
  const contexts = launchContextsForEventScope();
  // Scope включает токены активного снимка и текущего запуска независимо от
  // resolved-состояния: терминальное событие активного прогона не должно
  // считаться чужим только из-за раннего разрешения контекста.
  const contextTokens = captureDaemonEventContextTokens(
    contexts,
    activeTestSnapshot?.launchToken ?? null,
    currentLaunchContext?.token ?? null,
  );
  if (event.kind === "test_results_ready") {
    const receivedSeq = ++testResultsReceiptSeq;
    const entry = {
      testRunId: event.test_run_id ?? null,
      selectedStrategyIds: event.selected_strategy_ids ?? null,
      receivedSeq,
    };
    noteLaunchResultsReceivedDescriptor(contexts, entry);
    const evidence: UnprocessedDaemonEvidence = {
      kind: "results",
      ...entry,
      rulesEpoch,
      contextTokens,
    };
    pushUnprocessedDaemonEvidence(evidence);
    return evidence;
  }
  if (event.kind === "test_cancelled") {
    const snapshot =
      lastConfirmedStatusSnapshot?.status === "testing" &&
      lastConfirmedStatusSnapshot.test_run_id === event.test_run_id
        ? lastConfirmedStatusSnapshot
        : null;
    const evidence: UnprocessedDaemonEvidence = {
      kind: "cancelled",
      testRunId: event.test_run_id,
      // Состав фиксируем при получении: снимок активного прогона или известный
      // состав активного теста в этот момент, а не будущий снимок обработчика.
      selectedStrategyIds: selectCancelledSnapshotComposition(
        snapshot ? snapshotCompositionIds(snapshot) : null,
        event.test_run_id === knownActiveRunId()
          ? app.testingStrategyIds
          : null,
      ),
      contextTokens,
    };
    pushUnprocessedDaemonEvidence(evidence);
    return evidence;
  }
  if (event.kind === "anticheat_detected") {
    const evidence: UnprocessedDaemonEvidence = {
      kind: "hard",
      reason: "anticheat",
      contextTokens,
    };
    pushUnprocessedDaemonEvidence(evidence);
    return evidence;
  }
  if (
    event.kind === "notification" &&
    (event.code === "rules_updated" ||
      (event.code == null && event.title.includes("Правила")))
  ) {
    const evidence: UnprocessedDaemonEvidence = {
      kind: "hard",
      reason: "rules",
      contextTokens,
    };
    pushUnprocessedDaemonEvidence(evidence);
    return evidence;
  }
  if (event.kind === "status_changed") {
    const evidence: UnprocessedDaemonEvidence = {
      kind: "status",
      status: event.status,
      contextTokens,
    };
    pushUnprocessedDaemonEvidence(evidence);
    return evidence;
  }
  return null;
}

function pushUnprocessedDaemonEvidence(
  evidence: UnprocessedDaemonEvidence,
): void {
  unprocessedDaemonEvidence.push(evidence);
  unprocessedDaemonEvidence = pruneUnprocessedDaemonEvidence(
    unprocessedDaemonEvidence,
  );
}

function removeUnprocessedDaemonEvidence(
  evidence: UnprocessedDaemonEvidence | null,
): void {
  if (!evidence) return;
  unprocessedDaemonEvidence = unprocessedDaemonEvidence.filter(
    (candidate) => candidate !== evidence,
  );
}

function contextHasUnprocessedResults(context: TestLaunchContext): boolean {
  return unprocessedDaemonEvidence.some(
    (evidence) =>
      evidence.kind === "results" &&
      (evidence.contextTokens.has(context.token) ||
        (evidence.testRunId != null &&
          evidence.testRunId === context.independentTestRunId)) &&
      classifyLaunchResultsOwnership({
        entryRunId: evidence.testRunId ?? null,
        entrySelectedStrategyIds: evidence.selectedStrategyIds ?? null,
        independentRunId: context.independentTestRunId,
        launchCompositionIds: context.launchCompositionIds,
        knownForeignRunIds: knownForeignRunIdsForContext(context),
      }) !== "foreign",
  );
}

function contextHasUnprocessedCancellation(
  context: TestLaunchContext,
): boolean {
  const cancelledEvidence = unprocessedDaemonEvidence.filter(
    (evidence) => evidence.kind === "cancelled",
  );
  return (
    hasUnprocessedDaemonEventForRunId(
      cancelledEvidence,
      context.independentTestRunId,
    ) ||
    hasUnprocessedLaunchCancellation(cancelledEvidence, {
      contextToken: context.token,
      independentRunId: context.independentTestRunId,
      launchCompositionIds: context.launchCompositionIds,
      knownForeignRunIds: knownForeignRunIdsForContext(context),
    })
  );
}

function hasGlobalUnprocessedHardInvalidation(
  reason?: "anticheat" | "rules",
): boolean {
  return unprocessedDaemonEvidence.some(
    (evidence) =>
      evidence.kind === "hard" && (!reason || evidence.reason === reason),
  );
}

function contextHasUnprocessedHardInvalidation(
  context: TestLaunchContext,
  reason?: "anticheat" | "rules",
): boolean {
  // Античит и правила до обработки действуют как глобальный барьер, включая
  // запуск, созданный пока событие ждало очереди.
  return (
    hasGlobalUnprocessedHardInvalidation(reason) ||
    hasUnprocessedHardLaunchInvalidation(
      unprocessedDaemonEvidence.filter((evidence) => evidence.kind === "hard"),
      context.token,
      reason,
    )
  );
}

function contextHasUnprocessedDaemonEvidence(
  context: TestLaunchContext,
): boolean {
  return (
    contextHasUnprocessedResults(context) ||
    contextHasUnprocessedCancellation(context) ||
    contextHasUnprocessedHardInvalidation(context)
  );
}

/**
 * Откладывает разрешение контекста до обработки уже полученного события.
 * Монитор ждёт очередь и только потом принимает, отменяет или разрешает
 * запуск по свежему снимку; порядок эпох и дедупликация не ломаются.
 */
function deferLaunchForUnprocessedDaemonEvidence(
  context: TestLaunchContext,
  launchToken = context.token,
): boolean {
  if (context.resolved || !contextHasUnprocessedDaemonEvidence(context)) {
    return false;
  }
  context.uncertain = true;
  context.uncertainSince = Date.now();
  context.uncertainUntil = context.uncertainSince + 30_000;
  syncTestLaunchUncertain();
  clearTestPendingForLaunchContext(context);
  if (launchToken === activeTestLaunchToken) app.launchingTest = false;
  void monitorUncertainLaunch(context);
  return true;
}

function contextOwnOrIndistinguishableResultsReceived(
  context: TestLaunchContext,
  extraEntries: Array<PendingLaunchResults | null | undefined> = [],
): boolean {
  // Дескрипторы полученных итогов переживают принятие, откладывание и
  // hard-drop. Pending/deferred проверяются дополнительно на случай записи,
  // созданной до появления дескриптора у этого контекста.
  return hasOwnOrIndistinguishableLaunchResults(
    [
      ...context.receivedResults,
      context.pendingResults,
      pendingLaunchResults,
      ...deferredTestResults,
      ...extraEntries,
    ],
    {
      launchReceiptSeq: context.resultsReceiptSeqAtLaunch,
      independentRunId: context.independentTestRunId,
      launchCompositionIds: context.launchCompositionIds,
      knownForeignRunIds: knownForeignRunIdsForContext(context),
    },
  );
}

function snapshotCompositionIds(
  snapshot: StatusSnapshot,
): string[] | null {
  const ids = snapshot.testing_strategy_ids ?? null;
  return ids?.length ? [...ids] : null;
}

function strictSnapshotOwnershipProof(
  context: TestLaunchContext,
  snapshot: StatusSnapshot,
  options: {
    freshSnapshot?: boolean;
    contextLinked?: boolean;
    newerTestActive?: boolean;
  } = {},
): boolean {
  const snapshotRunId = snapshot.test_run_id ?? null;
  return hasStrictLaunchSnapshotOwnershipProof({
    independentRunId: context.independentTestRunId,
    snapshotRunId,
    launchCompositionIds: context.launchCompositionIds,
    snapshotCompositionIds: snapshotCompositionIds(snapshot),
    ownOrIndistinguishableResultsReceived:
      contextOwnOrIndistinguishableResultsReceived(context) ||
      contextHasUnprocessedCancellation(context) ||
      hasUnprocessedDaemonEventForRunId(
        unprocessedDaemonEvidence,
        snapshotRunId,
      ),
    newerTestActive:
      options.newerTestActive ??
      isNewerTestActive(context, snapshotRunId, context.token),
    snapshotTesting: snapshot.status === "testing",
    snapshotInvalidated: isInvalidatedRunId(snapshotRunId),
    freshSnapshot: options.freshSnapshot ?? true,
    contextLinked:
      options.contextLinked ??
      (activeTestSnapshot?.launchToken === context.token ||
        currentLaunchContext === context),
    knownForeignRunIds: knownForeignRunIdsForContext(context),
  });
}

function hasAmbiguousHardCandidateFor(
  context: TestLaunchContext,
  snapshot: StatusSnapshot,
): boolean {
  return hasAmbiguousHardLaunchCandidate(
    [...pendingLaunchContexts].map((candidate) => ({
      token: candidate.token,
      resolved: candidate.resolved,
      invokeSettled: candidate.invokeSettled,
      hardInvalidated: Boolean(
        hardLaunchInvalidation(candidate, snapshot.test_run_id ?? null),
      ),
      independentRunId: candidate.independentTestRunId,
      launchCompositionIds: candidate.launchCompositionIds,
      ownOrIndistinguishableResultsReceived:
        contextOwnOrIndistinguishableResultsReceived(candidate) ||
        contextHasUnprocessedCancellation(candidate),
    })),
    {
      contextToken: context.token,
      independentRunId: context.independentTestRunId,
      snapshotRunId: snapshot.test_run_id ?? null,
      snapshotCompositionIds: snapshotCompositionIds(snapshot),
    },
  );
}

function provenOwnRunIds(): number[] {
  const ids = new Set<number>();
  for (const context of pendingLaunchContexts) {
    if (context.independentTestRunId !== null) {
      ids.add(context.independentTestRunId);
    }
  }
  const snapshotContext = activeTestSnapshot
    ? findLaunchContext(activeTestSnapshot.launchToken)
    : null;
  if (
    activeTestSnapshot?.testRunId != null &&
    snapshotContext?.accepted &&
    exactKnownStrategyCompositionMatch(
      snapshotContext.launchCompositionIds,
      app.testingStrategyIds,
    )
  ) {
    ids.add(activeTestSnapshot.testRunId);
  }
  return [...ids];
}

function provenOwnActiveRunId(): number | null {
  const snapshotContext = activeTestSnapshot
    ? findLaunchContext(activeTestSnapshot.launchToken)
    : null;
  if (snapshotContext?.independentTestRunId != null) {
    return snapshotContext.independentTestRunId;
  }
  if (currentLaunchContext?.independentTestRunId != null) {
    return currentLaunchContext.independentTestRunId;
  }
  if (
    activeTestSnapshot?.testRunId != null &&
    snapshotContext?.accepted &&
    exactKnownStrategyCompositionMatch(
      snapshotContext.launchCompositionIds,
      app.testingStrategyIds,
    )
  ) {
    return activeTestSnapshot.testRunId;
  }
  return null;
}

function launchResultsOwnership(
  context: TestLaunchContext,
  entry: PendingLaunchResults,
): "own" | "foreign" | "indistinguishable" {
  return classifyLaunchResultsOwnership({
    entryRunId: entry.testRunId,
    entrySelectedStrategyIds: entry.selectedStrategyIds,
    independentRunId: context.independentTestRunId,
    launchCompositionIds: context.launchCompositionIds,
    knownForeignRunIds: knownForeignRunIdsForContext(context),
  });
}

/**
 * Закрывает UI этого запуска, не гася внешний или более новый testing.
 * При сомнении снимок сохраняется как внешний и переоценивается refresh-ом
 * вызывающего; прежний снимок контекста и привязанный reconcile id сами по
 * себе права погасить текущий прогон не дают.
 */
function restoreLaunchWithoutExtinguishingExternal(
  context: TestLaunchContext,
  closingRunId: number | null = context.independentTestRunId,
): void {
  const snapshot = lastConfirmedStatusSnapshot;
  if (
    snapshot?.status === "testing" &&
    !shouldClearTestingAfterLaunchClosure({
      newerTestActive: isNewerTestActive(context, closingRunId, context.token),
      activeSnapshotBelongsToOtherContext: Boolean(
        activeTestSnapshot && activeTestSnapshot.launchToken !== context.token,
      ),
      confirmedSnapshotTesting: true,
      confirmedSnapshotRunId: snapshot.test_run_id ?? null,
      closingRunId,
      confirmedSnapshotInvalidated: isInvalidatedRunId(snapshot.test_run_id ?? null),
      confirmedSnapshotCompositionKnownMatch:
        exactKnownStrategyCompositionMatch(
          context.launchCompositionIds,
          snapshotCompositionIds(snapshot),
        ),
      confirmedSnapshotBelongsToClosingContext:
        activeTestSnapshot?.launchToken === context.token ||
        currentLaunchContext === context,
    })
  ) {
    restoreLaunchAndKeepExternalTesting(context, snapshot);
    return;
  }
  restoreLaunchPreviousResults(context);
  if (!activeTestSnapshot) app.testing = false;
}

function removeDeferredTestResults(runId: number | null): void {
  if (runId === null) return;
  deferredTestResults = deferredTestResults.filter(
    (entry) => entry.testRunId !== runId,
  );
}

function markTestRunFinished(runId: number | null): void {
  if (runId === null) return;
  // Временная ошибка статуса идентичность больше не сбрасывает, поэтому
  // множество завершённых id ограничено тем же механизмом, что и барьер.
  rememberTestRunId(finishedTestRunIds, runId);
  invalidateTestRun(testBarrier, runId);
  removeDeferredTestResults(runId);
}

function invalidateKnownTestRun(runId: number | null): void {
  if (runId === null) return;
  invalidateTestRun(testBarrier, runId);
  removeDeferredTestResults(runId);
}

function deferTestResults(
  entry: PendingLaunchResults,
  barrierEpoch = testBarrier.epoch,
): boolean {
  if (
    entry.testRunId === null ||
    finishedTestRunIds.has(entry.testRunId) ||
    isTestRunInvalidated(testBarrier, entry.testRunId)
  ) {
    return false;
  }
  removeDeferredTestResults(entry.testRunId);
  deferredTestResults = [
    ...deferredTestResults,
    { ...entry, barrierEpoch, appliedRevision: testResultsAppliedRevision },
  ];
  return true;
}

function pruneDeferredTestResults(): void {
  deferredTestResults = deferredTestResults.filter(
    (entry) =>
      entry.testRunId !== null &&
      entry.barrierEpoch >= testBarrier.deferredCutoffEpoch &&
      !finishedTestRunIds.has(entry.testRunId) &&
      !isTestRunInvalidated(testBarrier, entry.testRunId),
  );
}

function deferredEntryBlocked(entry: DeferredTestResults): boolean {
  // Итоги старых правил не применяются до завершения refresh манифеста.
  if (hasGlobalUnprocessedHardInvalidation("rules")) return true;
  return isDeferredEntryBlockedByLaunchEvidence(
    entry,
    [...pendingLaunchContexts].map((context) => ({
      token: context.token,
      resolved: context.resolved,
      uncertain: context.uncertain,
      uncertainUntil: context.uncertainUntil,
      invokeSettled: context.invokeSettled,
      barrierEpoch: context.barrierEpoch,
      resultsReceiptSeqAtLaunch: context.resultsReceiptSeqAtLaunch,
      independentRunId: context.independentTestRunId,
      launchCompositionIds: context.launchCompositionIds,
      knownForeignRunIds: knownForeignRunIdsForContext(context),
    })),
    unprocessedDaemonEvidence,
  );
}

/**
 * Переоценивает отложенные итоги по подтверждённому снимку статуса.
 *
 * Известный чужой завершённый прогон во время активного локального теста
 * принимается как прежний сразу: иначе завершение нашего теста изменило бы
 * ревизию применённых результатов и отложенный чужой итог стал бы
 * «устаревшим» и потерялся. Остальные итоги поверх промежуточных результатов
 * не применяются: снимок после завершения прогона рассудит их по id.
 */
function processDeferredTestResults(snapshot: StatusSnapshot): void {
  if (!deferredTestResults.length) return;
  pruneDeferredTestResults();
  if (activeTestSnapshot || app.launchingTest || testPendingAwaitingDaemon) {
    // app.testRunId мог назвать внешний прогон: без доказанно собственного
    // активного id отложенные итоги не классифицируем как чужие по одному
    // несовпадению с внешним именем, а сохраняем до снимка статуса.
    const activeRunId = provenOwnActiveRunId();
    if (!activeTestSnapshot || activeRunId === null) {
      // Уже устаревшая по ревизии запись не должна навсегда оставаться в
      // отложенных только потому, что активный прогон ещё не разрешён.
      deferredTestResults = retainCurrentDeferredTestResults(
        deferredTestResults,
        testResultsAppliedRevision,
      );
      return;
    }
    const initialRevision = testResultsAppliedRevision;
    const currentEntries = retainCurrentDeferredTestResults(
      deferredTestResults,
      initialRevision,
    );
    const remaining: DeferredTestResults[] = [];
    const adopted: DeferredTestResults[] = [];
    for (const entry of currentEntries) {
      // Guard живёт внутри processDeferredTestResults: прямые вызовы из
      // монитора, superseded, detached и error-путей не обходят защиту от
      // pending-контекста владельца и необработанного терминального события.
      if (deferredEntryBlocked(entry)) {
        remaining.push(entry);
      } else if (entry.testRunId !== null && entry.testRunId !== activeRunId) {
        adopted.push(entry);
      } else {
        remaining.push(entry);
      }
    }
    deferredTestResults = remaining;
    for (const entry of adopted) adoptCompletedResults(entry);
    // Принятие чужого итога не должно делать остальные отложенные итоги
    // устаревшими: их ревизию переносим через это принятие.
    carryDeferredAppliedRevision(
      remaining,
      initialRevision,
      testResultsAppliedRevision,
    );
    return;
  }
  const initialRevision = testResultsAppliedRevision;
  const remaining: DeferredTestResults[] = [];
  const accepted: DeferredTestResults[] = [];
  for (const entry of deferredTestResults) {
    if (entry.appliedRevision !== initialRevision) continue;
    // Итог блокируют pending-контекст, которому он может принадлежать,
    // необработанное терминальное событие по его id и смена правил.
    // После grace-периода зависший invoke итог навсегда не держит.
    if (deferredEntryBlocked(entry)) {
      remaining.push(entry);
      continue;
    }
    const decision = reevaluateDeferredTestResults(testBarrier, entry, {
      testing: snapshot.status === "testing",
      testRunId: snapshot.test_run_id ?? null,
    });
    if (decision === "defer") remaining.push(entry);
    else if (decision === "accept") accepted.push(entry);
  }
  deferredTestResults = remaining;
  for (const entry of accepted) {
    if (
      entry.testRunId !== null &&
      (finishedTestRunIds.has(entry.testRunId) ||
        isTestRunInvalidated(testBarrier, entry.testRunId))
    ) {
      continue;
    }
    applyResults(entry.results, entry.selectedStrategyIds);
    markTestRunFinished(entry.testRunId);
    notifyTestResults(entry.results, entry.selectedStrategyIds, entry.quickCheck);
  }
  // Временная блокировка grace-периодом или снимком testing не должна
  // превращаться в устаревание из-за принятия соседнего итога.
  carryDeferredAppliedRevision(
    remaining,
    initialRevision,
    testResultsAppliedRevision,
  );
  if (
    accepted.length &&
    (snapshot.status !== "testing" ||
      accepted.some((entry) => entry.testRunId === snapshot.test_run_id))
  ) {
    app.testing = false;
    clearActiveTestIdentity();
  }
}

function takePendingLaunchResults(): PendingLaunchResults | null {
  const results = pendingLaunchResults;
  pendingLaunchResults = null;
  return results;
}

function contextHasInvalidation(
  context: TestLaunchContext,
  reason: LaunchInvalidationReason,
): boolean {
  return context.invalidations.has(reason);
}

/** Записанные инвалидации, при которых поздний ответ нельзя принимать как новый тест. */
function recordedHardLaunchInvalidation(
  context: TestLaunchContext,
  startedRunId?: number | null,
): LaunchInvalidationReason | null {
  for (const reason of ["stop", "anticheat", "rules", "destructive"] as const) {
    if (contextHasInvalidation(context, reason)) return reason;
  }
  if (
    contextHasInvalidation(context, "cancelled") &&
    context.cancelledRunId !== null &&
    (startedRunId === undefined ||
      startedRunId === null ||
      context.cancelledRunId === startedRunId)
  ) {
    return "cancelled";
  }
  return null;
}

function hardLaunchInvalidation(
  context: TestLaunchContext,
  startedRunId?: number | null,
): LaunchInvalidationReason | null {
  const recorded = recordedHardLaunchInvalidation(context, startedRunId);
  if (recorded) return recorded;
  // Античит и уведомление о правилах уже получены слушателем, хотя очередь
  // ещё ждёт refresh: принимать запуск поверх них нельзя. Отменять снимок
  // только по такому доказательству reconcile не станет до обработки.
  if (contextHasUnprocessedHardInvalidation(context, "anticheat")) {
    return "anticheat";
  }
  if (contextHasUnprocessedHardInvalidation(context, "rules")) {
    return "rules";
  }
  // Статус уже показал новую версию правил, а манифест ещё перечитывается:
  // итоги и решения по старому манифесту до завершения refresh не принимаем.
  if (
    context.rulesVersion &&
    app.rulesVersion &&
    app.manifest &&
    context.rulesVersion !== app.rulesVersion &&
    app.rulesVersion !== app.manifest.rules_version
  ) {
    return "rules";
  }
  return null;
}

function syncTestLaunchUncertain(): void {
  app.testLaunchUncertain = [...pendingLaunchContexts].some(
    (context) => context.uncertain && !context.resolved,
  );
}

function resolveLaunchContext(context: TestLaunchContext): void {
  context.resolved = true;
  context.uncertain = false;
  pendingLaunchContexts.delete(context);
  if (currentLaunchContext === context) currentLaunchContext = null;
  syncTestLaunchUncertain();
}

function markExplicitStopResult(success: boolean): void {
  for (const context of pendingLaunchContexts) {
    if (!context.explicitStopPending) continue;
    context.explicitStopPending = false;
    context.explicitStopSucceeded = success;
  }
}

function findLaunchContext(token: number | null): TestLaunchContext | null {
  if (token === null) return null;
  for (const context of pendingLaunchContexts) {
    if (context.token === token) return context;
  }
  return null;
}

function manifestStrategyIds(): string[] | null {
  return app.manifest?.strategies.map((preset) => preset.id) ?? null;
}

function filterResultsByManifest(
  results: Record<string, TestOutcome>,
): Record<string, TestOutcome> {
  const ids = manifestStrategyIds();
  if (!ids) return { ...results };
  const allowed = new Set(ids);
  return Object.fromEntries(
    Object.entries(results).filter(([id]) => allowed.has(id)),
  );
}

function clearActiveTestIdentity(): void {
  app.testRunId = null;
  app.testingStrategyIds = null;
  app.testProgress = null;
  app.testProgressRunId = null;
}

function clearTestProgress(runId?: number | null): void {
  if (runId !== undefined && runId !== null && app.testProgressRunId !== runId) return;
  app.testProgress = null;
  app.testProgressRunId = null;
}

function applyTestProgress(runId: number | null, progress: TestProgress | null | undefined): void {
  if (!progress || !Number.isFinite(progress.percent)) return;
  if (runId !== null && isInvalidatedRunId(runId)) return;
  if (
    runId !== null &&
    app.testRunId !== null &&
    app.testRunId !== runId &&
    !isInvalidatedRunId(app.testRunId)
  ) {
    return;
  }
  const percent = Math.min(99, Math.max(1, Math.floor(progress.percent)));
  const previousPercent =
    app.testProgress && app.testProgressRunId === runId ? app.testProgress.percent : 1;
  app.testProgress = {
    percent: Math.max(previousPercent, percent),
    stage: typeof progress.stage === "string" && progress.stage ? progress.stage : "preparing",
    completed: Number.isFinite(progress.completed)
      ? Math.max(0, Math.floor(progress.completed))
      : 0,
    total: Number.isFinite(progress.total) ? Math.max(0, Math.floor(progress.total)) : 0,
  };
  app.testProgressRunId = runId;
}

function restorePreviousTestResults(): void {
  if (activeTestSnapshot) {
    setTestResults(filterResultsByManifest(activeTestSnapshot.previousResults));
    activeTestSnapshot = null;
  }
  clearActiveTestIdentity();
}

function finishActiveTestResults(): void {
  // Завершённый прогон инвалидируем целиком: дубликат его результатов и
  // устаревший снимок testing не должны воскрешать тест.
  // app.testRunId мог назвать внешний прогон при пустом id снимка:
  // завершённым помечаем только снимок или доказанно собственный id.
  markTestRunFinished(activeTestSnapshot?.testRunId ?? provenOwnActiveRunId());
  activeTestSnapshot = null;
  clearActiveTestIdentity();
}

function raiseTestResultsBarrier(
  runId: number | null = provenOwnActiveRunId(),
  dropDeferred = false,
): number {
  const epoch = raiseBarrier(testBarrier, runId, dropDeferred);
  if (runId !== null) removeDeferredTestResults(runId);
  pruneDeferredTestResults();
  // Снимки статуса, запрошенные до барьера, не должны подтверждать старый
  // прогон и снимать барьер. Владелец refreshing при этом не меняется:
  // завершающийся опрос всё равно обязан снять флаг.
  statusGeneration++;
  return epoch;
}
/**
 * Точечная отмена чужого или позднего прогона без остановки обхода целиком.
 *
 * Ожидание ограничено: зависший invoke не держит монитор неопределённого
 * запуска, обработку ошибки запуска и finally в runTest. Инвалидацию прогона
 * таймаут не снимает — её ставит вызывающий до отмены. Параллельный и слишком
 * частый повтор того же id запрещён cooldown; после зависшей попытки повтор
 * разрешён по истечении cooldown, а серия зависших попыток разрежается
 * растущим cooldown с потолком, а не вечным запретом.
 */
async function cancelTestRunTargeted(runId: number | null): Promise<boolean> {
  const now = Date.now();
  // Активный повтор того же id защищён от вытеснения: его cooldown не
  // ломается чисткой старых и навсегда зависших попыток по другим id.
  pruneTargetedCancelAttempts(
    targetedCancelAttempts,
    now,
    TARGETED_CANCEL_SETTLED_RETENTION_MS,
    MAX_TARGETED_CANCEL_ATTEMPTS,
    runId,
  );
  const existing = targetedCancelAttempts.get(runId);
  if (existing && now < existing.nextAllowedAt) return false;
  const attempt: TargetedCancelAttempt = {
    startedAt: now,
    nextAllowedAt: now + TARGETED_CANCEL_TIMEOUT_MS + TARGETED_CANCEL_COOLDOWN_MS,
    settled: false,
    timeoutStreak: existing?.timeoutStreak ?? 0,
  };
  targetedCancelAttempts.set(runId, attempt);
  pruneTargetedCancelAttempts(
    targetedCancelAttempts,
    now,
    TARGETED_CANCEL_SETTLED_RETENTION_MS,
    MAX_TARGETED_CANCEL_ATTEMPTS,
    runId,
  );
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const request = api.cancelTest(runId);
    const markSettled = () => {
      // Позднее завершение старой попытки не трогает более новый повтор.
      // Фактическое завершение до повтора сбрасывает серию таймаутов, но
      // ещё не истёкший cooldown не укорачивает.
      if (targetedCancelAttempts.get(runId) !== attempt) return;
      markTargetedCancelSettled(
        attempt,
        Date.now(),
        TARGETED_CANCEL_SETTLED_COOLDOWN_MS,
      );
    };
    request.then(markSettled, markSettled);
    const outcome = await Promise.race([
      request.then(
        (value): TargetedCancelOutcome => ({ kind: "value", value }),
        (error): TargetedCancelOutcome => ({ kind: "error", error }),
      ),
      new Promise<TargetedCancelOutcome>((resolve) => {
        timer = setTimeout(
          () => resolve({ kind: "timeout" }),
          TARGETED_CANCEL_TIMEOUT_MS,
        );
      }),
    ]);
    if (outcome.kind === "timeout") {
      attempt.timeoutStreak += 1;
      const cooldown = Math.min(
        TARGETED_CANCEL_MAX_COOLDOWN_MS,
        TARGETED_CANCEL_COOLDOWN_MS * 2 ** (attempt.timeoutStreak - 1),
      );
      attempt.nextAllowedAt = Date.now() + cooldown;
      console.error("targeted test cancel timed out", runId);
      return false;
    }
    attempt.settled = true;
    attempt.timeoutStreak = 0;
    attempt.nextAllowedAt = Date.now() + TARGETED_CANCEL_SETTLED_COOLDOWN_MS;
    if (outcome.kind === "error") {
      console.error("targeted test cancel failed", outcome.error);
      return false;
    }
    return outcome.value;
  } catch (e) {
    attempt.settled = true;
    attempt.timeoutStreak = 0;
    attempt.nextAllowedAt = Date.now() + TARGETED_CANCEL_SETTLED_COOLDOWN_MS;
    console.error("targeted test cancel failed", e);
    return false;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Восстанавливает прежние итоги именно этого запуска, если поверх его
 * промежуточных результатов ещё ничего не применилось. Чужие результаты,
 * новый тест и итоги старых правил не перезаписываются.
 */
function restoreLaunchPreviousResults(context: TestLaunchContext): boolean {
  if (context.uiRestored || context.resultsApplied) return false;
  if (activeTestSnapshot && activeTestSnapshot.launchToken !== context.token) {
    return false;
  }
  if (testResultsRevision !== context.interimRevision) return false;
  if (rulesEpoch !== context.rulesEpoch) {
    if (activeTestSnapshot?.launchToken === context.token) {
      finishActiveTestResults();
    }
    context.uiRestored = true;
    return false;
  }
  const snapshotWasContext = activeTestSnapshot?.launchToken === context.token;
  setTestResults(filterResultsByManifest(context.previousResults));
  if (snapshotWasContext) activeTestSnapshot = null;
  // Привязанный reconcile id мог назвать внешний прогон: его идентичность
  // не стираем при восстановлении UI локального запуска.
  if (
    snapshotWasContext ||
    (context.independentTestRunId !== null &&
      app.testRunId === context.independentTestRunId)
  ) {
    clearActiveTestIdentity();
  }
  if (!activeTestSnapshot && !app.launchingTest && !app.testLaunchUncertain) {
    app.testing = false;
  }
  context.uiRestored = true;
  return true;
}

function statusSnapshotMatchesLaunch(
  context: TestLaunchContext,
  snapshot: StatusSnapshot,
): boolean {
  const runId = snapshot.test_run_id ?? null;
  // Привязанный reconcile context.testRunId не доказывает совпадение:
  // независимым является только id успешного ответа этого запуска.
  if (context.independentTestRunId !== null && runId !== null) {
    return context.independentTestRunId === runId;
  }
  // Неизвестный состав запуска или снимка — отсутствие доказательства, а не
  // vacuous match. Для полного теста состав запуска захвачен из манифеста
  // в момент запуска, а не перечитывается из возможно нового манифеста.
  return exactKnownStrategyCompositionMatch(
    context.launchCompositionIds,
    snapshotCompositionIds(snapshot),
  );
}

function acceptUncertainLaunch(
  context: TestLaunchContext,
  snapshot: StatusSnapshot,
): boolean {
  // Принятие снимка как собственного теста требует того же строгого
  // доказательства, что и отмена: ошибка, таймаут, прежний снимок,
  // неизвестный состав и привязанный reconcile id его не заменяют.
  // Совпадение независимого id не разрешает перезаписать более новый тест
  // или снимок при неоднозначном hard-кандидате.
  const snapshotRunId = snapshot.test_run_id ?? null;
  if (
    !canAcceptUncertainLaunchSnapshot({
      strictOwnershipProof: strictSnapshotOwnershipProof(context, snapshot),
      ownOrIndistinguishableResultsReceived:
        contextOwnOrIndistinguishableResultsReceived(context),
      unprocessedCancellation: contextHasUnprocessedCancellation(context),
      hardInvalidated: Boolean(hardLaunchInvalidation(context, snapshotRunId)),
      newerTestActive: isNewerTestActive(context, snapshotRunId, context.token),
      ambiguousHardCandidate: hasAmbiguousHardCandidateFor(context, snapshot),
      activeSnapshotBelongsToOtherContext: Boolean(
        activeTestSnapshot && activeTestSnapshot.launchToken !== context.token,
      ),
    })
  ) {
    return false;
  }
  const runId = snapshot.test_run_id ?? null;
  context.testRunId = runId;
  if (runId !== null && confirmTestRun(testBarrier, runId)) {
    context.confirmedBarrierEpoch = testBarrier.epoch;
    acknowledgeBarrierSnapshot(testBarrier);
  }
  activeTestSnapshot = {
    previousResults: context.previousResults,
    selectedStrategyIds: context.selectedStrategyIds,
    testRunId: runId,
    launchToken: context.token,
    barrierEpoch: testBarrier.epoch,
  };
  setTestResults(filterResultsByManifest(context.interimResults));
  context.interimRevision = testResultsRevision;
  app.testRunId = runId;
  app.testingStrategyIds = snapshot.testing_strategy_ids
    ? [...snapshot.testing_strategy_ids]
    : context.selectedStrategyIds
      ? [...context.selectedStrategyIds]
      : manifestStrategyIds();
  app.testing = true;
  clearTestPendingForLaunchContext(context);
  context.uncertain = false;
  const wasAccepted = context.accepted;
  context.accepted = true;
  context.uiRestored = false;
  syncTestLaunchUncertain();
  if (!wasAccepted) {
    toast("Тест запущен", "Ответ службы потерян, но тест фактически идёт.", "info");
  }
  return true;
}

/**
 * Grace-период после таймаута или дедлайна: invoke не отменён, поэтому
 * разрушающие операции остаются заблокированы, пока статус подтверждённо
 * не покажет отсутствие теста или период не истечёт. Поздно стартовавший
 * прогон при остановке, античите или конфликте отменяется точечно.
 */
async function monitorUncertainLaunch(context: TestLaunchContext): Promise<void> {
  if (context.monitorStarted || context.resolved) return;
  context.monitorStarted = true;
  try {
    while (context.uncertain && !context.resolved) {
      // Уже полученное событие обрабатывается раньше решения монитора:
      // итог, отмена, античит и правила не теряются из доказательств даже
      // если grace-период истёк, пока очередь ждала refresh.
      if (contextHasUnprocessedDaemonEvidence(context)) {
        await delay(500);
        continue;
      }
      if (Date.now() >= context.uncertainUntil) break;
      // Ограниченное ожидание: зависший getStatus не держит монитор дольше
      // grace-периода и не оставляет за собой владение refreshing.
      const confirmed = await refreshStatusConfirmedBounded(3, 3_000);
      if (!context.uncertain || context.resolved) break;
      const snapshot = confirmed && app.online ? lastConfirmedStatusSnapshot : null;
      if (snapshot?.status === "testing") {
        const statusRunId = snapshot.test_run_id ?? null;
        // Тот же guard, что у позднего успеха и ошибки: принятый или
        // неопределённый более новый контекст тоже владеет снимком, даже
        // если его activeTestSnapshot уже снят дедлайном.
        const newerTestActive = isNewerTestActive(
          context,
          statusRunId,
          context.token,
        );
        const hard = hardLaunchInvalidation(
          context,
          context.independentTestRunId,
        );
        const conflict = Boolean(
          hard ||
            destructiveOperationEpoch !== context.destructiveEpoch ||
            rulesEpoch !== context.rulesEpoch ||
            activeDestructiveOperations > 0 ||
            app.uninstallBusy ||
            app.uninstallPreparing ||
            app.rulesUpdateBusy ||
            (statusRunId !== null &&
              (finishedTestRunIds.has(statusRunId) ||
                isTestRunInvalidated(testBarrier, statusRunId))),
        );
        // Таймаут и потеря ответа владение не доказывают. При конфликте
        // монитор отменяет только независимо известный собственный id либо
        // снимок со строгим доказательством; внешний и сомнительный снимок
        // он не отменяет, не инвалидирует и не принимает как собственный.
        const decision = classifyUncertainLaunchSnapshot({
          snapshotTesting: true,
          conflict,
          independentRunId: context.independentTestRunId,
          snapshotRunId: statusRunId,
          launchCompositionIds: context.launchCompositionIds,
          snapshotCompositionIds: snapshotCompositionIds(snapshot),
          ownOrIndistinguishableResultsReceived:
            contextOwnOrIndistinguishableResultsReceived(context) ||
            contextHasUnprocessedCancellation(context),
          unprocessedOwnOrIndistinguishableResultsReceived:
            contextHasUnprocessedResults(context) ||
            contextHasUnprocessedCancellation(context),
          newerTestActive,
          ambiguousHardCandidate: hasAmbiguousHardCandidateFor(
            context,
            snapshot,
          ),
          snapshotInvalidated: isInvalidatedRunId(statusRunId),
          freshSnapshot: true,
          contextLinked:
            activeTestSnapshot?.launchToken === context.token ||
            currentLaunchContext === context,
          knownForeignRunIds: knownForeignRunIdsForContext(context),
        });
        if (
          decision === "cancel-independent" ||
          decision === "cancel-snapshot"
        ) {
          const cancelRunId =
            decision === "cancel-independent"
              ? context.independentTestRunId
              : statusRunId;
          if (cancelRunId !== null) invalidateKnownTestRun(cancelRunId);
          await cancelTestRunTargeted(cancelRunId);
          // Событие, пришедшее во время отмены, обрабатывается раньше
          // restore/resolve: монитор возвращается к ожиданию очереди.
          if (contextHasUnprocessedDaemonEvidence(context)) {
            continue;
          }
          if (decision === "cancel-independent" && statusRunId !== cancelRunId) {
            // Отменён только независимый собственный id. Снимок без id или
            // с другим id сомнителен/внешний и не гасится до свежего refresh.
            restoreLaunchAndKeepExternalTesting(context, snapshot);
          } else {
            restoreLaunchWithoutExtinguishingExternal(context, cancelRunId);
          }
          context.uncertain = false;
          syncTestLaunchUncertain();
          void refreshStatus(true);
          break;
        }
        if (
          decision === "accept" &&
          acceptUncertainLaunch(context, snapshot)
        ) {
          break;
        }
      } else if (
        snapshot &&
        Date.now() - context.uncertainSince >= 10_000 &&
        !contextHasUnprocessedDaemonEvidence(context)
      ) {
        // Подтверждённое отсутствие теста снимает блокировку раньше конца
        // grace-периода, но контекст остаётся до ответа invoke: поздний
        // старт всё равно будет отменён по эпохам инвалидации.
        context.uncertain = false;
        syncTestLaunchUncertain();
        if (context.invokeSettled) {
          const revisionBeforeDeferred = testResultsAppliedRevision;
          resolveLaunchContext(context);
          processDeferredTestResults(snapshot);
          if (testResultsAppliedRevision !== revisionBeforeDeferred) break;
        }
        if (
          !context.explicitStopSucceeded &&
          !context.resultsApplied &&
          !hardLaunchInvalidation(context) &&
          activeTestSnapshot?.launchToken === context.token
        ) {
          restoreLaunchPreviousResults(context);
          clearTestPendingForLaunchContext(context);
          if (!activeTestSnapshot) app.testing = false;
          toast(
            "Запуск теста не подтверждён",
            "Служба подтвердила отсутствие теста; прежние результаты восстановлены.",
            "warning",
          );
        }
        break;
      }
      await delay(2_000);
    }
  } finally {
    context.monitorStarted = false;
    if (context.uncertain && Date.now() >= context.uncertainUntil) {
      if (contextHasUnprocessedDaemonEvidence(context)) {
        // Grace не истекает раньше уже полученного события: монитор ждёт
        // обработку очереди и только потом разрешает контекст.
        context.uncertainUntil = Date.now() + 30_000;
        syncTestLaunchUncertain();
        void monitorUncertainLaunch(context);
        return;
      }
      context.uncertain = false;
      syncTestLaunchUncertain();
      if (context.invokeSettled) resolveLaunchContext(context);
      // Grace истёк: отложенные итоги переоцениваются по последнему
      // подтверждённому снимку, даже если invoke так и не ответил. Сам
      // контекст при этом сохраняется для позднего ответа и точечной отмены.
      if (lastConfirmedStatusSnapshot) {
        processDeferredTestResults(lastConfirmedStatusSnapshot);
      }
      // Явная успешная остановка уже всё объяснила пользователю:
      // предупреждение о неподтверждённом запуске поверх неё не показываем.
      // Поверх более нового активного теста оно тоже только запутает:
      // снимком и ожиданием владеет уже новый контекст.
      const newerTestActive = isNewerTestActive(
        context,
        lastConfirmedStatusSnapshot?.test_run_id ??
          context.independentTestRunId,
        context.token,
      );
      const externalTesting = Boolean(
        lastConfirmedStatusSnapshot?.status === "testing" &&
          !strictSnapshotOwnershipProof(
            context,
            lastConfirmedStatusSnapshot,
            { newerTestActive },
          ),
      );
      if (
        !context.explicitStopSucceeded &&
        !context.resultsApplied &&
        !hardLaunchInvalidation(context) &&
        !newerTestActive &&
        !externalTesting
      ) {
        toast(
          "Запуск теста не подтверждён",
          "Служба так и не показала тест; если прогон всё же стартует позже, он будет отменён точечно.",
          "warning",
        );
      }
    }
  }
}

const TEST_PENDING_CONFIRM_TIMEOUT_MS = 15_000;

function clearTestPending(): void {
  testPending = false;
  testPendingAwaitingDaemon = false;
  testPendingOwnerToken = null;
  testPendingSawOffline = false;
  testPendingDeadlineAttempts = 0;
  // Очистка ожидания инвалидирует уже работающий обработчик дедлайна:
  // после своего await он не должен трогать следующее ожидание.
  testPendingDeadlineGeneration++;
  if (testPendingDeadlineTimer) clearTimeout(testPendingDeadlineTimer);
  testPendingDeadlineTimer = null;
}

/**
 * Закрывает ожидание подтверждения в терминальной ветке только если оно всё
 * ещё принадлежит этому контексту. Проверка владения токеном точнее одного
 * guard более нового теста: внешний тест не владеет локальным ожиданием, а
 * более новый локальный запуск владеет им по своему токену.
 */
function clearTestPendingForLaunchContext(context: TestLaunchContext): void {
  if (
    shouldClearTestPendingForTerminalLaunch({
      pendingOwnerToken: testPendingOwnerToken,
      contextToken: context.token,
    })
  ) {
    clearTestPending();
  }
}

function armTestPendingDeadline(resetAttempts = false): void {
  if (resetAttempts) testPendingDeadlineAttempts = 0;
  if (testPendingDeadlineTimer) clearTimeout(testPendingDeadlineTimer);
  // Каждый новый запуск и каждое перевооружение получают своё поколение;
  // таймер захватывает именно его, а не общее состояние на момент срабатывания.
  const generation = ++testPendingDeadlineGeneration;
  testPendingDeadlineTimer = setTimeout(() => {
    if (generation !== testPendingDeadlineGeneration) return;
    testPendingDeadlineTimer = null;
    void handleTestPendingDeadline(generation);
  }, TEST_PENDING_CONFIRM_TIMEOUT_MS);
}

function expireTestPending(message: string): void {
  const context =
    currentLaunchContext && !currentLaunchContext.resolved
      ? currentLaunchContext
      : null;
  const deferredResults = context?.pendingResults ?? takePendingLaunchResults();
  if (context) context.pendingResults = null;
  pendingLaunchResults = null;
  if (app.launchingTest) {
    // Invoke запуска мог зависнуть: UI восстанавливаем по дедлайну, а поздний
    // ответ обработает контекст запуска, не трогая более новый тест.
    activeTestLaunchToken++;
    app.launchingTest = false;
  }
  // Барьер без инвалидации известного id: уже пришедшие итоги этого прогона
  // ещё можно применить, а неизвестные поздние итоги уйдут в отложенные.
  const barrierEpoch = raiseTestResultsBarrier(null, false);
  if (context) {
    context.invalidations.set("deadline", barrierEpoch);
    context.uncertain = true;
    context.uncertainSince = Date.now();
    context.uncertainUntil = context.uncertainSince + 30_000;
    syncTestLaunchUncertain();
  }
  clearTestPending();
  const hard = context
    ? hardLaunchInvalidation(
        context,
        deferredResults?.testRunId ?? context.testRunId,
      )
    : null;
  const deferredMatches = Boolean(
    deferredResults &&
      !hard &&
      (deferredResults.testRunId === null ||
        activeTestSnapshot?.testRunId == null ||
        deferredResults.testRunId === activeTestSnapshot.testRunId) &&
      !(
        deferredResults.testRunId !== null &&
        (finishedTestRunIds.has(deferredResults.testRunId) ||
          isTestRunInvalidated(testBarrier, deferredResults.testRunId))
      ),
  );
  if (deferredResults && deferredMatches) {
    app.testing = false;
    // Дедлайн применяет pending R1 напрямую: актуальный внешний R2 сначала
    // становится прежним набором, иначе рост ревизии сделает его устаревшим.
    adoptCurrentExternalDeferredTestResults([
      deferredResults.testRunId,
      context?.testRunId ?? null,
      activeTestSnapshot?.testRunId ?? null,
    ]);
    applyResults(deferredResults.results, deferredResults.selectedStrategyIds);
    markTestRunFinished(deferredResults.testRunId);
    finishActiveTestResults();
    notifyTestResults(
      deferredResults.results,
      deferredResults.selectedStrategyIds,
      deferredResults.quickCheck,
    );
    if (context) {
      context.resultsApplied = true;
      context.uncertain = false;
      syncTestLaunchUncertain();
    }
  } else {
    if (deferredResults?.testRunId != null && !hard) {
      deferTestResults(deferredResults, barrierEpoch);
    }
    if (context && hard) {
      // Остановка, античит и отмена уже имеют приоритет: обычное сообщение
      // о неподтверждённом тесте поверх них не показываем. Для правил
      // restoreLaunchPreviousResults сам откажется воскрешать старые итоги.
      restoreLaunchPreviousResults(context);
    } else if (!hard) {
      if (
        activeTestSnapshot &&
        (!context || activeTestSnapshot.launchToken === context.token)
      ) {
        restorePreviousTestResults();
      } else if (!activeTestSnapshot && context) {
        restoreLaunchPreviousResults(context);
      }
      toast("Тест не подтвердился", message, "warning");
    }
    if (!activeTestSnapshot) app.testing = false;
  }
  if (context?.uncertain) void monitorUncertainLaunch(context);
  void refreshStatus(true);
}

async function handleTestPendingDeadline(generation: number): Promise<void> {
  if (generation !== testPendingDeadlineGeneration || !testPendingAwaitingDaemon) {
    return;
  }
  testPendingDeadlineAttempts += 1;
  // Суммарный бюджет, а не число попыток по зависшему getStatus каждая.
  const confirmed = await refreshStatusConfirmedBounded(10, 5_000);
  // После каждого await поколение проверяется заново: очистка ожидания или
  // новый запуск могли произойти, пока снимок статуса был в полёте.
  if (generation !== testPendingDeadlineGeneration || !testPendingAwaitingDaemon) {
    return;
  }
  const deadlineContext =
    currentLaunchContext && !currentLaunchContext.resolved
      ? currentLaunchContext
      : activeTestSnapshot
        ? findLaunchContext(activeTestSnapshot.launchToken)
        : null;
  if (
    (deadlineContext &&
      contextHasUnprocessedDaemonEvidence(deadlineContext)) ||
    hasGlobalUnprocessedHardInvalidation()
  ) {
    // Дедлайн не истекает раньше уже полученного события: очередь и refresh
    // обработчика переоценит ожидание, а таймер остаётся страховкой.
    armTestPendingDeadline(false);
    return;
  }
  if (!confirmed || !app.online || app.status === "offline") {
    // Offline после повторных попыток — авторитетный признак, что прежний
    // прогон не живёт: фантомный тест не держим вечно. Позднее подтверждение
    // запуска runTest обработает как новый подтверждённый прогон.
    if (app.status === "offline" || testPendingDeadlineAttempts >= 4) {
      if (app.launchingTest) invalidateTestLaunch("deadline");
      expireTestPending(
        app.status === "offline"
          ? "Служба недоступна; прежние результаты восстановлены."
          : "Служба не подтвердила тест; прежние результаты восстановлены.",
      );
    } else {
      armTestPendingDeadline(false);
    }
    return;
  }
  if (app.launchingTest) {
    if (daemonReportsTesting()) {
      // Daemon подтвердил тест; отложенные результаты закроет runTest после
      // ответа команды, чтобы не применить их дважды.
      clearTestPending();
      app.testing = true;
      return;
    }
    if (testPendingDeadlineAttempts >= 4) {
      invalidateTestLaunch("deadline");
      expireTestPending(
        "Команда запуска не подтвердилась; прежние результаты восстановлены.",
      );
    } else {
      armTestPendingDeadline(false);
    }
    return;
  }
  if (daemonReportsTesting()) {
    clearTestPending();
    app.testing = true;
    const deferredResults = pendingLaunchResults;
    if (
      deferredResults &&
      deferredResults.testRunId !== null &&
      deferredResults.testRunId === activeTestSnapshot?.testRunId
    ) {
      pendingLaunchResults = null;
      applyResults(deferredResults.results, deferredResults.selectedStrategyIds);
      markTestRunFinished(deferredResults.testRunId);
      finishActiveTestResults();
      notifyTestResults(
      deferredResults.results,
      deferredResults.selectedStrategyIds,
      deferredResults.quickCheck,
    );
      app.testing = false;
      void refreshStatus(true);
    }
    return;
  }
  expireTestPending(
    "Служба не показала запущенный тест; прежние результаты восстановлены. Проверьте статус и повторите запуск при необходимости.",
  );
}

function markLaunchInvalidation(
  context: TestLaunchContext,
  reason: LaunchInvalidationReason,
  epoch = testBarrier.epoch,
): void {
  if (!context.invalidations.has(reason)) {
    context.invalidations.set(reason, epoch);
  }
}

function invalidatePendingLaunches(
  reason: LaunchInvalidationReason,
  epoch = testBarrier.epoch,
  runId: number | null = null,
  contextTokens: Set<number> | null = null,
): void {
  for (const context of pendingLaunchContexts) {
    if (context.resolved) continue;
    if (contextTokens && !contextTokens.has(context.token)) continue;
    if (
      reason === "cancelled" &&
      !(
        // Привязанный reconcile id мог назвать внешний прогон: контекст
        // связывает с отменой только независимый id ответа запуска.
        context.independentTestRunId === runId ||
        (context === currentLaunchContext && context.testRunId === null)
      )
    ) {
      continue;
    }
    if (reason === "deadline" && context !== currentLaunchContext) continue;
    markLaunchInvalidation(context, reason, epoch);
    if (reason === "cancelled") context.cancelledRunId = runId;
  }
}

function clearPendingResultsForInvalidation(
  reason: LaunchInvalidationReason,
  runId: number | null,
  contextTokens: Set<number> | null = null,
): void {
  // Остановка, античит или отмена закрывают только итоги соответствующего
  // либо ещё не идентифицированного собственного прогона. Известный чужой
  // прогон завершился независимо от нашей операции: его итог принимаем как
  // прежний для активного теста, а не теряем в отложенных.
  const handle = (entry: PendingLaunchResults | null): void => {
    if (!entry) return;
    if (reason === "rules") {
      // Итоги по старым правилам не переносим в новый манифест даже для
      // чужого прогона: отсечка отложенных здесь обязательна.
      invalidateKnownTestRun(entry.testRunId);
      return;
    }
    if (entry.testRunId === null || entry.testRunId === runId) {
      invalidateKnownTestRun(entry.testRunId);
      return;
    }
    if (isInvalidatedRunId(entry.testRunId)) return;
    const decision = classifyTestResults(testBarrier, {
      runId: entry.testRunId,
      activeRunId: runId,
    });
    if (decision === "adopt" || decision === "accept") {
      adoptCompletedResults(entry);
    } else if (decision === "defer") deferTestResults(entry);
  };
  if (
    !contextTokens ||
    pendingLaunchResults?.testRunId === runId ||
    (currentLaunchContext && contextTokens.has(currentLaunchContext.token)) ||
    (activeTestSnapshot?.launchToken != null &&
      contextTokens.has(activeTestSnapshot.launchToken))
  ) {
    handle(pendingLaunchResults);
    pendingLaunchResults = null;
  }
  for (const context of pendingLaunchContexts) {
    if (contextTokens && !contextTokens.has(context.token)) continue;
    handle(context.pendingResults);
    context.pendingResults = null;
  }
}

/**
 * Инвалидация записывается в контекст каждого ещё не отвеченного запуска
 * вместе с эпохой барьера и до первого await вызывающего. Доказанно
 * собственный активный id инвалидируется здесь же, поэтому его поздние
 * результаты не пройдут по совпадению с активным id. Широкая явная
 * остановка передаёт общий известный id явно.
 */
function invalidateTestLaunch(
  reason: LaunchInvalidationReason,
  runId: number | null = provenOwnActiveRunId(),
  explicitStop = false,
  contextTokens: Set<number> | null = null,
): void {
  if (reason === "stop" || reason === "anticheat") {
    const epoch = raiseTestResultsBarrier(runId, false);
    invalidateOtherKnownTestRuns(runId);
    invalidatePendingLaunches(reason, epoch, runId);
    if (explicitStop) {
      for (const context of pendingLaunchContexts) {
        if (!context.resolved) context.explicitStopPending = true;
      }
    }
    clearPendingResultsForInvalidation(reason, runId);
    return;
  }
  if (reason === "rules") {
    rulesEpoch++;
    // Смена правил — единственная отсечка отложенных итогов: они относятся
    // к старому манифесту и не должны примениться к новому.
    const epoch = raiseTestResultsBarrier(runId, true);
    invalidateOtherKnownTestRuns(runId);
    invalidatePendingLaunches(reason, epoch, runId);
    clearPendingResultsForInvalidation(reason, runId);
    return;
  }
  if (reason === "destructive") {
    const epoch = raiseTestResultsBarrier(runId, false);
    invalidateOtherKnownTestRuns(runId);
    invalidatePendingLaunches(reason, epoch, runId);
    clearPendingResultsForInvalidation(reason, runId);
    return;
  }
  if (reason === "cancelled") {
    invalidateKnownTestRun(runId);
    invalidatePendingLaunches(reason, testBarrier.epoch, runId, contextTokens);
    clearPendingResultsForInvalidation(reason, runId, contextTokens);
    return;
  }
  invalidatePendingLaunches(reason, testBarrier.epoch, runId);
}

function reconcileTestPending(status: UiStatus, snapshot?: StatusSnapshot): void {
  if (status === "testing") {
    const statusRunId = snapshot?.test_run_id ?? null;
    const statusStrategyIds = snapshot?.testing_strategy_ids ?? null;
    const snapshotContext = activeTestSnapshot
      ? findLaunchContext(activeTestSnapshot.launchToken)
      : null;
    const currentContext =
      currentLaunchContext && !currentLaunchContext.resolved
        ? currentLaunchContext
        : null;
    const hard = snapshotContext
      ? hardLaunchInvalidation(snapshotContext, statusRunId)
      : null;
    // После grace активный снимок мог уже сняться, а неотвеченный контекст
    // остаться текущим. Его hard-инвалидация проверяется так же, как у
    // контекста активного снимка, иначе поздно стартовавший прогон
    // привязался бы к нему как обычный тест.
    const snapshotHard = snapshotContext
      ? hardLaunchInvalidation(snapshotContext, statusRunId)
      : null;
    const currentHard = currentContext
      ? hardLaunchInvalidation(currentContext, statusRunId)
      : null;
    let hardLaunchCandidate: TestLaunchContext | null = null;
    if (
      currentContext &&
      snapshotContext &&
      currentContext !== snapshotContext &&
      snapshot
    ) {
      // Разные контексты активного снимка и текущего запуска не смешиваем:
      // hard-кандидат выбирается по независимому id или неоднозначности
      // именно для другого контекста, иначе снимок обрабатывается обычно.
      if (
        currentHard &&
        statusRunId !== null &&
        currentContext.independentTestRunId === statusRunId
      ) {
        hardLaunchCandidate = currentContext;
      } else if (
        snapshotHard &&
        statusRunId !== null &&
        snapshotContext.independentTestRunId === statusRunId
      ) {
        hardLaunchCandidate = snapshotContext;
      } else if (
        snapshotHard &&
        hasAmbiguousHardCandidateFor(currentContext, snapshot)
      ) {
        hardLaunchCandidate = snapshotContext;
      } else if (
        currentHard &&
        hasAmbiguousHardCandidateFor(snapshotContext, snapshot)
      ) {
        hardLaunchCandidate = currentContext;
      }
    } else if (currentHard) {
      hardLaunchCandidate = currentContext;
    } else if (
      snapshotHard &&
      (!currentContext ||
        !snapshot ||
        hasAmbiguousHardCandidateFor(currentContext, snapshot))
    ) {
      hardLaunchCandidate = snapshotContext;
    }
    const ambiguousForSnapshotContext = Boolean(
      snapshot &&
        snapshotContext &&
        hasAmbiguousHardCandidateFor(snapshotContext, snapshot),
    );
    const ambiguousForCurrentContext = Boolean(
      snapshot &&
        currentContext &&
        hasAmbiguousHardCandidateFor(currentContext, snapshot),
    );
    const evidenceContextEarly = [snapshotContext, currentContext].find(
      (candidate) =>
        candidate && contextHasUnprocessedDaemonEvidence(candidate),
    );
    if (
      evidenceContextEarly ||
      hasUnprocessedDaemonEventForRunId(unprocessedDaemonEvidence, statusRunId) ||
      hasGlobalUnprocessedHardInvalidation()
    ) {
      // Evidence, hard-барьер и терминальное событие проверяются до отмены,
      // гашения testing, очистки ожидания и подтверждения барьера.
      app.testing = true;
      if (snapshot) {
        app.testRunId = statusRunId;
        app.testingStrategyIds = statusStrategyIds?.length
          ? [...statusStrategyIds]
          : null;
      }
      return;
    }
    // Hard-инвалидация локального контекста сама по себе не доказывает, что
    // текущий снимок — тот же прогон: внешний тест другого или неизвестного
    // состава не отменяется и не гасится. Отменяем инвалидированный id либо
    // снимок со строгим доказательством владения и записанной инвалидацией.
    const hardOwnRun = Boolean(
      hard &&
        snapshot &&
        snapshotContext &&
        !ambiguousForSnapshotContext &&
        recordedHardLaunchInvalidation(snapshotContext, statusRunId) &&
        strictSnapshotOwnershipProof(snapshotContext, snapshot),
    );
    if (
      statusRunId !== null &&
      (finishedTestRunIds.has(statusRunId) ||
        isTestRunInvalidated(testBarrier, statusRunId) ||
        hardOwnRun)
    ) {
      // Устаревший или уже инвалидированный прогон не воскрешает тест.
      // Если daemon всё ещё показывает его активным, закрываем именно его,
      // а не обход целиком.
      if (!finishedTestRunIds.has(statusRunId)) {
        void cancelTestRunTargeted(statusRunId);
      }
      app.testing = false;
      if (!app.launchingTest) {
        const pendingOwner = snapshotContext ?? currentContext;
        if (pendingOwner) clearTestPendingForLaunchContext(pendingOwner);
        else if (testPendingOwnerToken === null) clearTestPending();
      }
      if (
        activeTestSnapshot &&
        (activeTestSnapshot.testRunId === statusRunId || hardOwnRun)
      ) {
        restorePreviousTestResults();
      } else {
        clearActiveTestIdentity();
      }
      return;
    }
    if (snapshot && hardLaunchCandidate) {
      const evidenceOnlyHard = !recordedHardLaunchInvalidation(
        hardLaunchCandidate,
        statusRunId,
      );
      const newerTestActive = isNewerTestActive(
        hardLaunchCandidate,
        statusRunId,
        hardLaunchCandidate.token,
      );
      const decision = evidenceOnlyHard
        ? "preserve"
        : classifyHardInvalidatedLaunchSnapshot({
            hardInvalidated: true,
            snapshotTesting: true,
            strictOwnershipProof: strictSnapshotOwnershipProof(
              hardLaunchCandidate,
              snapshot,
              { newerTestActive },
            ),
            snapshotInvalidated: isInvalidatedRunId(statusRunId),
            newerTestActive,
            ambiguousHardCandidate: hasAmbiguousHardCandidateFor(
              hardLaunchCandidate,
              snapshot,
            ),
          });
      if (decision === "cancel") {
        if (statusRunId !== null) invalidateKnownTestRun(statusRunId);
        void cancelTestRunTargeted(statusRunId);
        app.testing = false;
        if (!app.launchingTest) {
          clearTestPendingForLaunchContext(hardLaunchCandidate);
        }
        if (activeTestSnapshot?.launchToken === hardLaunchCandidate.token) {
          restorePreviousTestResults();
        } else {
          clearActiveTestIdentity();
        }
        return;
      }
      // Сомнительный или внешний снимок сохраняем как внешний: id старому
      // контексту не привязываем, ожидание и контекст не разрешаем.
      app.testing = true;
      app.testRunId = statusRunId;
      app.testingStrategyIds = statusStrategyIds?.length
        ? [...statusStrategyIds]
        : null;
      if (
        !app.launchingTest &&
        pendingLaunchResults?.testRunId != null &&
        pendingLaunchResults.testRunId !== statusRunId &&
        pendingLaunchResults.testRunId !== activeTestSnapshot?.testRunId
      ) {
        deferTestResults(pendingLaunchResults);
        pendingLaunchResults = null;
      }
      return;
    }
    const evidenceContext = [snapshotContext, currentContext].find(
      (candidate) =>
        candidate && contextHasUnprocessedDaemonEvidence(candidate),
    );
    if (
      evidenceContext ||
      hasUnprocessedDaemonEventForRunId(unprocessedDaemonEvidence, statusRunId)
    ) {
      // Итог, отмена, античит или правила уже получены: снимок не привязываем,
      // барьер не подтверждаем и контекст не разрешаем до обработки очереди.
      app.testing = true;
      if (snapshot) {
        app.testRunId = statusRunId;
        app.testingStrategyIds = statusStrategyIds?.length
          ? [...statusStrategyIds]
          : null;
      }
      return;
    }
    if (ambiguousForSnapshotContext || ambiguousForCurrentContext) {
      // Неоднозначный hard-кандидат блокирует подтверждение барьера и
      // привязку снимка до разрешения владения свежим снимком.
      app.testing = true;
      app.testRunId = statusRunId;
      app.testingStrategyIds = statusStrategyIds?.length
        ? [...statusStrategyIds]
        : null;
      return;
    }
    if (snapshot && statusRunId !== null && confirmTestRun(testBarrier, statusRunId)) {
      // Свежий снимок, запрошенный после барьера, подтверждает идущий тест
      // именно в текущей эпохе. Событие status_changed без снимка барьер не
      // снимает, оно лишь запускает force-refresh.
      acknowledgeBarrierSnapshot(testBarrier);
      if (snapshotContext) {
        snapshotContext.confirmedBarrierEpoch = testBarrier.epoch;
      }
      if (currentLaunchContext?.testRunId === statusRunId) {
        currentLaunchContext.confirmedBarrierEpoch = testBarrier.epoch;
      }
    }
    app.testing = true;
    if (
      !app.launchingTest &&
      activeTestSnapshot?.testRunId != null &&
      statusRunId !== null &&
      statusRunId !== activeTestSnapshot.testRunId
    ) {
      // Локальный прогон уже закончился или отменён, а теперь идёт другой.
      const deferredResults = pendingLaunchResults;
      pendingLaunchResults = null;
      if (
        deferredResults &&
        deferredResults.testRunId === activeTestSnapshot.testRunId
      ) {
        // Статус уже показывает другой прогон, но pending R1 применяется до
        // processDeferredTestResults: актуальный внешний R2 принимаем раньше,
        // иначе рост ревизии сделает его устаревшим. Текущий statusRunId не
        // принимаем как прежний: его судьба решается снимком статуса.
        adoptCurrentExternalDeferredTestResults([
          deferredResults.testRunId,
          activeTestSnapshot.testRunId,
          statusRunId,
        ]);
        const revisionBeforeOwnApply = testResultsAppliedRevision;
        applyResults(deferredResults.results, deferredResults.selectedStrategyIds);
        // Итог текущего statusRunId применит processDeferredTestResults после
        // reconcile: переносим только его актуальную ревизию через R1.
        carryDeferredAppliedRevision(
          deferredTestResults.filter(
            (entry) =>
              entry.testRunId === statusRunId &&
              entry.barrierEpoch >= testBarrier.deferredCutoffEpoch &&
              !isInvalidatedRunId(entry.testRunId),
          ),
          revisionBeforeOwnApply,
          testResultsAppliedRevision,
        );
        markTestRunFinished(deferredResults.testRunId);
        activeTestSnapshot = null;
        notifyTestResults(
      deferredResults.results,
      deferredResults.selectedStrategyIds,
      deferredResults.quickCheck,
    );
      } else {
        if (deferredResults) deferTestResults(deferredResults);
        restorePreviousTestResults();
      }
    } else if (
      !app.launchingTest &&
      pendingLaunchResults &&
      pendingLaunchResults.testRunId !== null &&
      pendingLaunchResults.testRunId !== statusRunId &&
      pendingLaunchResults.testRunId !== activeTestSnapshot?.testRunId
    ) {
      // Отложенный итог текущего прогона устаревший статус testing не стирает:
      // его применит переход статуса из testing или дедлайн.
      deferTestResults(pendingLaunchResults);
      pendingLaunchResults = null;
    }
    const foreignRun = Boolean(
      app.launchingTest &&
        currentLaunchContext &&
        snapshot &&
        !statusSnapshotMatchesLaunch(currentLaunchContext, snapshot),
    );
    if (statusRunId !== null) {
      app.testRunId = statusRunId;
      // Привязка id к локальному контексту требует фактически известного
      // совпавшего состава (или независимого id) и отсутствия собственных
      // либо неотличимых итогов — и во время запуска, и после него. Иначе
      // внешний прогон другого или неизвестного состава стал бы «своим» по
      // одному факту активного снимка. Сама привязка при этом остаётся
      // только именем снимка, а не доказательством владения.
      const canBindSnapshot = Boolean(
        !foreignRun &&
          snapshot &&
          snapshotContext &&
          statusSnapshotMatchesLaunch(snapshotContext, snapshot) &&
          !contextOwnOrIndistinguishableResultsReceived(snapshotContext) &&
          !contextHasUnprocessedCancellation(snapshotContext) &&
          !hardLaunchInvalidation(snapshotContext, statusRunId) &&
          !hasAmbiguousHardCandidateFor(snapshotContext, snapshot),
      );
      if (canBindSnapshot && activeTestSnapshot && activeTestSnapshot.testRunId === null) {
        activeTestSnapshot.testRunId = statusRunId;
      }
      const canBindCurrent = Boolean(
        !foreignRun &&
          snapshot &&
          currentLaunchContext &&
          statusSnapshotMatchesLaunch(currentLaunchContext, snapshot) &&
          !contextOwnOrIndistinguishableResultsReceived(currentLaunchContext) &&
          !contextHasUnprocessedCancellation(currentLaunchContext) &&
          !hardLaunchInvalidation(currentLaunchContext, statusRunId) &&
          !hasAmbiguousHardCandidateFor(currentLaunchContext, snapshot),
      );
      if (
        canBindCurrent &&
        currentLaunchContext &&
        currentLaunchContext.testRunId === null
      ) {
        currentLaunchContext.testRunId = statusRunId;
      }
    }
    if (statusStrategyIds) {
      app.testingStrategyIds = [...statusStrategyIds];
    } else if (snapshot && !activeTestSnapshot && !app.launchingTest) {
      // Старая служба состав не сообщает: не подписываем все стратегии.
      // Событие status_changed состава не несёт и известный состав не стирает.
      app.testingStrategyIds = null;
    }
    const ownershipDoubtful = Boolean(
      hardLaunchCandidate ||
        (snapshot &&
          ((snapshotContext &&
            hasAmbiguousHardCandidateFor(snapshotContext, snapshot)) ||
            (currentContext &&
              hasAmbiguousHardCandidateFor(currentContext, snapshot)))),
    );
    if (!foreignRun && !ownershipDoubtful) {
      const context = activeTestSnapshot
        ? findLaunchContext(activeTestSnapshot.launchToken)
        : currentLaunchContext;
      // Ожидание очищается только по токену владельца, а принятый контекст
      // активного прогона не разрешается до терминального события.
      if (context) clearTestPendingForLaunchContext(context);
      else if (testPendingOwnerToken === null) clearTestPending();
      if (
        context?.invokeSettled &&
        context.accepted &&
        activeTestSnapshot?.launchToken !== context.token
      ) {
        resolveLaunchContext(context);
      }
    }
    return;
  }
  if (app.launchingTest) {
    const hard = currentLaunchContext
      ? hardLaunchInvalidation(currentLaunchContext)
      : null;
    app.testing = !hard;
    return;
  }
  if (testPendingAwaitingDaemon && !testPendingSawOffline) {
    app.testing = true;
    return;
  }
  const pendingDiedOffline = testPendingAwaitingDaemon && testPendingSawOffline;
  const context = activeTestSnapshot
    ? findLaunchContext(activeTestSnapshot.launchToken)
    : currentLaunchContext;
  if (
    hasGlobalUnprocessedHardInvalidation() ||
    (context && contextHasUnprocessedDaemonEvidence(context)) ||
    (currentLaunchContext &&
      !currentLaunchContext.resolved &&
      contextHasUnprocessedDaemonEvidence(currentLaunchContext))
  ) {
    // Снимок без testing не разрешает контекст раньше уже полученного итога,
    // отмены, античита или смены правил: обработчик события и refresh
    // переоценит состояние в правильном порядке.
    return;
  }
  const deferredResults = context?.pendingResults ?? pendingLaunchResults;
  if (context) context.pendingResults = null;
  pendingLaunchResults = null;
  clearTestPending();
  app.testing = false;
  const hard = context
    ? hardLaunchInvalidation(
        context,
        deferredResults?.testRunId ?? context.testRunId,
      )
    : null;
  const deferredMatches = Boolean(
    deferredResults &&
      !hard &&
      (deferredResults.testRunId === null ||
        activeTestSnapshot?.testRunId == null ||
        deferredResults.testRunId === activeTestSnapshot.testRunId ||
        deferredResults.testRunId === context?.testRunId) &&
      !(
        deferredResults.testRunId !== null &&
        (finishedTestRunIds.has(deferredResults.testRunId) ||
          isTestRunInvalidated(testBarrier, deferredResults.testRunId))
      ),
  );
  if (deferredResults && deferredMatches) {
    // Снимок статуса применяет pending R1 до processDeferredTestResults:
    // актуальный внешний R2 принимаем раньше, чтобы он не потерялся по ревизии.
    const adoptedExternal = adoptCurrentExternalDeferredTestResults([
      deferredResults.testRunId,
      context?.testRunId ?? null,
      activeTestSnapshot?.testRunId ?? null,
    ]);
    if (adoptedExternal && !activeTestSnapshot && context) {
      // Без активного снимка принятие обновило видимый набор; явный previous
      // для R1 обязан включать R2, иначе выборочное слияние его потеряет.
      context.previousResults = filterResultsByManifest(app.results);
    }
    applyResults(
      deferredResults.results,
      deferredResults.selectedStrategyIds,
      activeTestSnapshot?.previousResults ?? context?.previousResults ?? app.results,
    );
    markTestRunFinished(deferredResults.testRunId);
    finishActiveTestResults();
    notifyTestResults(
      deferredResults.results,
      deferredResults.selectedStrategyIds,
      deferredResults.quickCheck,
    );
    if (context) context.resultsApplied = true;
  } else if (activeTestSnapshot) {
    if (deferredResults && !hard) deferTestResults(deferredResults);
    // Внешняя остановка, античит или завершение до события результатов:
    // прежние итоги возвращаем, а позднее событие применится поверх них.
    restorePreviousTestResults();
    if (context) context.uiRestored = true;
  } else {
    if (deferredResults && !hard) deferTestResults(deferredResults);
    clearActiveTestIdentity();
  }
  if (context?.invokeSettled) resolveLaunchContext(context);
  if (pendingDiedOffline && !deferredResults) {
    toast(
      "Тест не подтвердился",
      "Служба перезапустилась до подтверждения теста; прежние результаты восстановлены.",
      "warning",
    );
  }
}

function clearTestingUiUnlessLaunching(restorePrevious = false): void {
  // Команда запуска ещё в полёте: guard launchingTest не снимаем, иначе
  // доменные операции стартуют поверх будущего теста. Поздний ответ закроет
  // контекст точечной отменой, если запуск уже инвалидирован.
  if (app.launchingTest) return;
  app.testing = false;
  clearTestProgress();
  pendingLaunchResults = null;
  clearTestPending();
  const context = activeTestSnapshot
    ? findLaunchContext(activeTestSnapshot.launchToken)
    : currentLaunchContext;
  if (context) context.pendingResults = null;
  if (restorePrevious) {
    restorePreviousTestResults();
    if (context) context.uiRestored = true;
  } else {
    finishActiveTestResults();
    if (context) context.resultsApplied = true;
  }
  if (context?.invokeSettled) resolveLaunchContext(context);
}

function cleanupInvalidatedLaunchUi(): void {
  const context = currentLaunchContext;
  if (!context || !hardLaunchInvalidation(context)) return;
  // Hard-инвалидация локального контекста не гасит внешний или более новый
  // testing, который daemon показывает сейчас.
  restoreLaunchWithoutExtinguishingExternal(context);
}

/**
 * Общая защита от параллельных мутирующих операций.
 *
 * `openingLink` держит `startBypass`/`addDomainNow` внутри себя, поэтому
 * внутренние вызовы минуют проверку через параметр `internal` вызывающей функции.
 */
/**
 * Причина, по которой мутирующая операция сейчас недоступна, или null.
 * Кнопки используют тот же helper, что и store-действия, чтобы включённая
 * на вид кнопка не отклонялась только тостом.
 */
export function operationBusyReason(
  includeSniffer = false,
  allowTesting = false,
): string | null {
  // Аварийная остановка теста не должна блокироваться открытием ссылки,
  // доменной операцией или правкой списков: её блокирует только уже идущая
  // мутация guard, и кнопка в этом случае показывает причину.
  if (
    allowTesting &&
    (app.testing ||
      testPending ||
      app.launchingTest ||
      app.testLaunchUncertain ||
      daemonReportsTesting())
  ) {
    return app.busy ? "Сначала завершится текущая операция." : null;
  }
  if (app.busy) return "Сначала завершится текущая операция.";
  if (app.openingLink) return "Сначала завершится открытие ссылки.";
  if (app.testing || app.launchingTest || app.testLaunchUncertain || testPending) {
    return "Сначала дождитесь завершения теста.";
  }
  if (app.domainBusy) return "Сначала завершится изменение доменов.";
  if (app.userListsBusy) return "Сначала завершится сохранение списков.";
  if (app.togglingService !== null) {
    return "Сначала завершится переключение сервиса.";
  }
  if (app.updateBusy) return "Сначала завершится обновление.";
  if (app.uninstallBusy || app.uninstallPreparing) {
    return "Сначала завершится удаление приложения.";
  }
  if (includeSniffer && app.sniffing) {
    return "Сначала дождитесь завершения поиска сбойных доменов.";
  }
  return null;
}

function operationBusy(includeSniffer = false, allowTesting = false): boolean {
  return operationBusyReason(includeSniffer, allowTesting) !== null;
}

/** Тест идёт, запускается, останавливается или подтверждён статусом daemon. */
function testOperationActive(): boolean {
  return (
    app.testing ||
    app.launchingTest ||
    app.testLaunchUncertain ||
    testPending ||
    app.stoppingTest ||
    daemonReportsTesting()
  );
}

type DestructiveOperationKind = "install" | "uninstall" | "rules";

/**
 * Единый предикат разрушающих операций для store и кнопок. Собственный флаг
 * операции на входе ещё не выставлен, поэтому самоблокировки нет; повторный
 * вызов той же операции блокируется уже выставленным флагом.
 */
export function destructiveOperationBusy(
  kind: DestructiveOperationKind,
): boolean {
  return (
    testOperationActive() ||
    app.testWinwsUnconfirmed ||
    app.busy ||
    app.openingLink ||
    app.domainBusy ||
    app.userListsBusy ||
    app.togglingService !== null ||
    app.sniffing ||
    app.failedBusy ||
    app.telegramProxyBusy ||
    app.telegramProxyActionBusy ||
    app.updateBusy ||
    app.uninstallBusy ||
    app.uninstallPreparing ||
    app.rulesUpdateBusy ||
    (kind !== "rules" && app.releasesBusy)
  );
}

function beginDestructiveOperation(kind: DestructiveOperationKind): void {
  destructiveOperationEpoch++;
  activeDestructiveOperations++;
  // Эпоха операции видна позднему ответу запуска даже после её завершения.
  invalidateTestLaunch(
    kind === "rules" ? "rules" : "destructive",
    provenOwnActiveRunId(),
  );
}

function endDestructiveOperation(): void {
  activeDestructiveOperations = Math.max(0, activeDestructiveOperations - 1);
}

export async function refreshUserDomains(force = false): Promise<void> {
  // Во время записи списка не читаем его: ответ может прийти после apply
  // и вернуть снимок без только что добавленного домена.
  if (!force && (app.domainBusy || app.sniffing)) return;
  // Команда появилась в протоколе 4: старый daemon ответил бы «unknown command»,
  // и список молча выглядел бы пустым.
  if (app.protocolVersion < 4) {
    if (app.online && !warnedOldProtocol) {
      warnedOldProtocol = true;
      toast(
        "Список доменов недоступен",
        "Служба старой версии — перезапустите OTD-Bypass.exe.",
        "warning",
      );
    }
    return;
  }
  const generation = ++domainsGeneration;
  try {
    const domains = await api.getUserDomains();
    if (generation !== domainsGeneration) return; // ответ устарел
    if (
      domains.length !== app.userDomains.length ||
      domains.some((domain, index) => domain !== app.userDomains[index])
    ) {
      app.userDomains = domains;
    }
    app.userDomainsError = null;
    domainsLoaded = true;
  } catch (e) {
    // daemon ещё не поднялся — повторим при следующем refreshAll.
    if (generation === domainsGeneration) app.userDomainsError = String(e);
  }
}

export async function refreshDomainBackups(): Promise<void> {
  try {
    const backups = await api.getDomainBackups();
    if (!app.domainApplied && backups.length) {
      app.domainApplied = backups[0];
    }
  } catch {
    // daemon ещё не поднялся — повторим при следующем refreshAll.
  }
}

/** Протокол 11 добавил журнал сбоев и прямую правку пользовательских списков. */
function supportsUserTools(): boolean {
  return app.online && app.protocolVersion >= 11;
}

/** Читает журнал сбойных доменов из daemon (файл не затирается обновлением правил). */
export async function refreshFailedDomains(): Promise<void> {
  if (!supportsUserTools() || app.failedBusy) return;
  const generation = ++failedGeneration;
  app.failedBusy = true;
  try {
    const entries = await api.getFailedDomains();
    if (generation !== failedGeneration) return; // ответ устарел
    app.failedDomains = entries;
    app.failedDomainsError = null;
    app.failedDomainsLoaded = true;
  } catch (e) {
    if (generation === failedGeneration && app.online) app.failedDomainsError = String(e);
  } finally {
    if (generation === failedGeneration) app.failedBusy = false;
  }
}

/** Запоминает домен, который не удалось открыть через обход. */
export async function recordFailedDomain(rawHost: string, reason: string): Promise<void> {
  if (!supportsUserTools()) return;
  const host = hostFromInput(rawHost);
  if (!host) return;
  const now = Date.now();
  // Сниффер и проба могут сообщить об одном и том же хосте в рамках одной
  // операции: без подавления счётчик сбоев завышается в два раза. Метку
  // ставим только после успешной записи — иначе ошибка блокировала бы повтор.
  for (const [key, time] of recentFailures) {
    if (now - time > 60_000) recentFailures.delete(key);
  }
  const last = recentFailures.get(host);
  if (last && now - last < 30_000) return;
  if (queuedFailureHosts.has(host)) return;
  queuedFailureHosts.add(host);
  pendingFailures.push({ host, reason });
  await drainFailedDomains();
}

/** Пишет сбои по одному: пачка сниффера не должна терять записи. */
async function drainFailedDomains(): Promise<void> {
  if (failureRecording) return;
  failureRecording = true;
  try {
    while (pendingFailures.length) {
      const next = pendingFailures.shift();
      if (next) await recordFailedDomainNow(next.host, next.reason);
    }
  } finally {
    failureRecording = false;
  }
}

/** Одна запись в журнал с защитой от устаревшего ответа. */
async function recordFailedDomainNow(host: string, reason: string): Promise<void> {
  const generation = ++failedGeneration;
  app.failedBusy = true;
  try {
    const entries = await api.recordFailedDomain(host, reason);
    if (generation === failedGeneration) {
      recentFailures.set(host, Date.now());
      app.failedDomains = entries;
      app.failedDomainsError = null;
      app.failedDomainsLoaded = true;
    }
  } catch (e) {
    recentFailures.delete(host);
    if (generation === failedGeneration) {
      toast("Не записан сбойный домен", `${host}: ${String(e)}`, "warning");
    }
  } finally {
    queuedFailureHosts.delete(host);
    if (generation === failedGeneration) app.failedBusy = false;
  }
}

export async function removeFailedDomain(host: string): Promise<void> {
  if (app.testing || app.launchingTest || testPending || daemonReportsTesting()) {
    toast("Журнал недоступен во время теста", "Дождитесь окончания теста стратегий и повторите.", "warning");
    return;
  }
  if (!supportsUserTools() || app.failedBusy) return;
  const generation = ++failedGeneration;
  app.failedBusy = true;
  try {
    const entries = await api.removeFailedDomain(host);
    if (generation !== failedGeneration) return;
    app.failedDomains = entries;
    app.failedDomainsError = null;
  } catch (e) {
    if (generation === failedGeneration) toast("Не удалось удалить домен", String(e), "error");
  } finally {
    if (generation === failedGeneration) app.failedBusy = false;
  }
}

export async function clearFailedDomains(): Promise<void> {
  if (app.testing || app.launchingTest || testPending || daemonReportsTesting()) {
    toast("Журнал недоступен во время теста", "Дождитесь окончания теста стратегий и повторите.", "warning");
    return;
  }
  if (!supportsUserTools() || app.failedBusy) return;
  const generation = ++failedGeneration;
  app.failedBusy = true;
  try {
    const entries = await api.clearFailedDomains();
    if (generation !== failedGeneration) return;
    app.failedDomains = entries;
    app.failedDomainsError = null;
    toast("Журнал очищен", "История сбойных доменов удалена.", "success");
  } catch (e) {
    if (generation === failedGeneration) toast("Не удалось очистить журнал", String(e), "error");
  } finally {
    if (generation === failedGeneration) app.failedBusy = false;
  }
}

/** Пока пользователь редактирует список, фоновое чтение его не перетирает. */
export function markUserListDirty(kind: UserListKind, dirty: boolean): void {
  if (dirty) dirtyUserLists.add(kind);
  else dirtyUserLists.delete(kind);
  app.userListsDirty = dirtyUserLists.size > 0;
}

/** Возвращает оба черновика к последнему состоянию, подтверждённому службой. */
export function revertUserLists(): void {
  app.userLists = { ...loadedUserLists };
  dirtyUserLists.clear();
  app.userListsDirty = false;
}

/** Редактирование текста: dirty сбрасывается, если текст снова сохранённый. */
export function setUserListDraft(kind: UserListKind, value: string): void {
  app.userLists = { ...app.userLists, [kind]: value };
  markUserListDirty(kind, value !== loadedUserLists[kind]);
}

/** Читает оба пользовательских списка для текстового редактора. */
export async function refreshUserLists(force = false): Promise<void> {
  if (!supportsUserTools() || (app.userListsBusy && !force)) return;
  app.userListsBusy = true;
  const generation = ++userListsGeneration;
  try {
    const [general, exclude] = await Promise.all([
      api.getUserList("general"),
      api.getUserList("exclude"),
    ]);
    if (generation !== userListsGeneration) return; // ответ устарел
    if (!dirtyUserLists.has("general")) loadedUserLists.general = general;
    if (!dirtyUserLists.has("exclude")) loadedUserLists.exclude = exclude;
    app.userLists = {
      general: dirtyUserLists.has("general") ? app.userLists.general : general,
      exclude: dirtyUserLists.has("exclude") ? app.userLists.exclude : exclude,
    };
    app.userListsError = null;
    app.userListsLoaded = true;
  } catch (e) {
    if (generation === userListsGeneration && app.online) app.userListsError = String(e);
  } finally {
    if (generation === userListsGeneration) app.userListsBusy = false;
  }
}

function afterUserListChange(changed: UserListChanged, applyBackup = true): void {
  if (changed.changed) {
    if (changed.backup_id && applyBackup) {
      // Тот же двухфазный бэкап, что и у добавления доменов: откат доступен
      // из главной вкладки даже после очистки/правки списка целиком.
      app.domainApplied = {
        backup_id: changed.backup_id,
        added: [],
        restarted: changed.restarted,
      };
    }
    toast(
      "Списки обновлены",
      `Затронуто ${changed.count} домен(ов).${changed.restarted ? " Обход перезапущен." : ""} Откат — на главной.`,
      "success",
    );
  } else {
    toast("Изменений нет", "Список уже был в таком состоянии.", "info");
  }
}

/** Полностью заменяет один пользовательский список проверенным текстом. */
export async function saveUserList(list: UserListKind, content: string): Promise<boolean> {
  if (!supportsUserTools()) {
    toast(
      "Правка недоступна",
      "Нужна служба версии 1.0.2 или новее — перезапустите OTD-Bypass.exe.",
      "warning",
    );
    return false;
  }
  if (app.testing || app.launchingTest || testPending) {
    toast(
      "Идёт тест стратегий",
      "Дождитесь окончания теста: правка списков перезапускает winws2 и испортит измерение.",
      "warning",
    );
    return false;
  }
  if (app.userListsBusy || app.openingLink || app.busy) return false;
  app.userListsBusy = true;
  try {
    const changed = await api.setUserList(list, content);
    app.userLists = { ...app.userLists, [list]: content };
    loadedUserLists[list] = content;
    markUserListDirty(list, false);
    afterUserListChange(changed);
    await refreshUserDomains(true);
    await refreshZapretLists(true);
    await refreshStatus(true);
    await refreshUserLists(true);
    return true;
  } catch (e) {
    toast("Не удалось сохранить список", String(e), "error");
    return false;
  } finally {
    app.userListsBusy = false;
  }
}

/**
 * Очищает один пользовательский список (с бэкапом для отката в daemon).
 * Возвращает ответ службы: «Очистить оба» использует бэкап первой реально
 * изменившей очистки — он содержит оба исходных списка.
 */
export async function clearUserList(
  list: UserListKind,
  applyBackup = true,
): Promise<UserListChanged | null> {
  if (app.testing || app.launchingTest || testPending) {
    toast(
      "Идёт тест стратегий",
      "Дождитесь окончания теста: правка списков перезапускает winws2 и испортит измерение.",
      "warning",
    );
    return null;
  }
  if (!supportsUserTools() || app.userListsBusy || app.openingLink || app.busy) return null;
  if (dirtyUserLists.has(list)) {
    toast(
      "Есть несохранённый текст",
      `Сначала сохраните или отмените правку ${list === "general" ? "list-general-user.txt" : "list-exclude-user.txt"}.`,
      "warning",
    );
    return null;
  }
  app.userListsBusy = true;
  try {
    const changed = await api.clearUserList(list);
    afterUserListChange(changed, applyBackup);
    markUserListDirty(list, false);
    loadedUserLists[list] = "";
    app.userLists = { ...app.userLists, [list]: "" };
    await refreshUserDomains(true);
    await refreshZapretLists(true);
    await refreshStatus(true);
    return changed;
  } catch (e) {
    toast("Не удалось очистить список", String(e), "error");
    return null;
  } finally {
    app.userListsBusy = false;
  }
}

/** Удаляет конкретные домены из обоих пользовательских списков. */
export async function removeUserDomains(domains: string[]): Promise<void> {
  if (app.testing || app.launchingTest || testPending) {
    toast(
      "Идёт тест стратегий",
      "Дождитесь окончания теста: правка списков перезапускает winws2 и испортит измерение.",
      "warning",
    );
    return;
  }
  if (!supportsUserTools() || app.userListsBusy || app.openingLink || app.busy || !domains.length) {
    return;
  }
  if (app.userListsDirty) {
    toast(
      "Есть несохранённый текст",
      "Сначала сохраните или отмените правку списков — удаление домена перезаписало бы черновик.",
      "warning",
    );
    return;
  }
  app.userListsBusy = true;
  try {
    const changed = await api.removeUserDomains(domains);
    markUserListDirty("general", false);
    markUserListDirty("exclude", false);
    afterUserListChange(changed);
    app.userDomains = app.userDomains.filter(
      (entry) => !domains.some((domain) => listCovers(entry, domain)),
    );
    await refreshUserDomains(true);
    await refreshZapretLists(true);
    await refreshStatus(true);
    await refreshUserLists(true);
  } catch (e) {
    toast("Не удалось удалить домены", String(e), "error");
  } finally {
    app.userListsBusy = false;
  }
}

type StatusRequestOutcome =
  | { kind: "ok"; snapshot: StatusSnapshot }
  | { kind: "error"; error: unknown }
  | { kind: "timeout" };

/**
 * Один getStatus с реальным таймаутом. Invoke по таймауту не отменяется,
 * поэтому висящий вызов учитывается до фактического завершения, а лимит
 * одновременных запросов не даёт повторным таймаутам копить их.
 */
async function requestStatusBounded(timeoutMs: number): Promise<StatusRequestOutcome> {
  statusRequestsInFlight += 1;
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    statusRequestsInFlight = Math.max(0, statusRequestsInFlight - 1);
    // Фактическое завершение invoke — единственное доказательство, что
    // зависший запрос отпустил службу: probe-backoff сбрасываем здесь, а не
    // по таймауту ожидания.
    lastStatusRequestCompletedAt = Date.now();
    statusProbeNextAllowedAt = 0;
    statusProbeBackoffMs = STATUS_PROBE_INITIAL_BACKOFF_MS;
  };
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const request = api.getStatus();
    // Поздний отказ уже никого не ждёт: не оставляем unhandled rejection.
    request.then(release, release);
    return await Promise.race([
      request.then(
        (snapshot): StatusRequestOutcome => ({ kind: "ok", snapshot }),
        (error): StatusRequestOutcome => ({ kind: "error", error }),
      ),
      new Promise<StatusRequestOutcome>((resolve) => {
        timer = setTimeout(() => resolve({ kind: "timeout" }), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** `true` только если свежий снимок службы реально применён. */
export async function refreshStatus(force = false): Promise<boolean> {
  if (refreshing && !force) return false;
  // Зависшие getStatus не копим: пока лимит исчерпан, обычные запросы не
  // запускаем. Но если ни один invoke давно не завершался, редкий probe не
  // даёт опросу умереть навсегда, если оба зависших вызова не ответят никогда:
  // UI снова увидит восстановление службы и снятие testWinwsUnconfirmed.
  // Зависший probe разрежается экспоненциальным backoff с потолком, а его
  // поздний ответ по-прежнему отсекается поколением ниже.
  if (statusRequestsInFlight >= MAX_STATUS_REQUESTS_IN_FLIGHT) {
    const now = Date.now();
    if (
      now - lastStatusRequestCompletedAt < STATUS_PROBE_AFTER_MS ||
      now < statusProbeNextAllowedAt
    ) {
      return false;
    }
    statusProbeNextAllowedAt = now + statusProbeBackoffMs;
    statusProbeBackoffMs = Math.min(
      STATUS_PROBE_MAX_BACKOFF_MS,
      statusProbeBackoffMs * 2,
    );
  }
  // Владение флагом отдельно от поколения снимка: барьер может инвалидировать
  // поколение во время getStatus, но завершающийся вызов всё равно снимает
  // флаг, если владение не перехватил более новый force-refresh.
  const owner = ++statusRefreshSeq;
  statusRefreshOwner = owner;
  refreshing = true;
  const generation = ++statusGeneration;
  const releaseOwnership = () => {
    if (statusRefreshOwner === owner) {
      refreshing = false;
      statusRefreshOwner = 0;
    }
  };
  try {
    const outcome = await requestStatusBounded(STATUS_REQUEST_TIMEOUT_MS);
    if (outcome.kind === "timeout") {
      // Поздний ответ зависшего вызова не должен примениться поверх нового
      // состояния: его поколение инвалидируется здесь же, а владение
      // refreshing освобождается, чтобы периодический опрос продолжался.
      if (generation === statusGeneration) statusGeneration++;
      releaseOwnership();
      return false;
    }
    if (outcome.kind === "error") throw outcome.error;
    const snapshot = outcome.snapshot;
    if (generation !== statusGeneration) return false; // ответ устарел
    lastConfirmedStatusSnapshot = snapshot;
    applyStatus(snapshot);
    // Служба могла подняться позже GUI: догружаем манифест.
    if (!app.manifest) void refreshManifest();
    if (!app.watchdog) void refreshWatchdog();
    if (!app.anticheat) void refreshAnticheat();
    // daemon может подняться позже GUI: догружаем список доменов, как только
    // станет доступна команда протокола 4.
    if (app.online && app.protocolVersion >= 4 && !domainsLoaded) {
      void refreshUserDomains();
    }
    // Служба могла подняться позже GUI или перезапуститься: списки нужны сразу.
    if (app.online && app.protocolVersion >= 6 && !zapretLoaded) {
      void refreshZapretLists();
    }
    if (supportsUserTools()) {
      if (!app.failedDomainsLoaded) void refreshFailedDomains();
      if (!app.userListsLoaded) void refreshUserLists();
    }
    return true;
  } catch {
    if (generation === statusGeneration) {
      // Ошибка опроса (временный сбой pipe) не доказывает перезапуск службы:
      // инвалидированный прогон не должен снова стать неизвестным, а
      // отложенные итоги — потеряться. Идентичность сбрасывает только
      // подтверждённая новая жизнь службы по двум успешным снимкам в applyStatus.
      lastConfirmedStatusSnapshot = null;
      app.online = false;
      app.status = "offline";
      app.actualStateKnown = false;
      // Снимок Telegram-прокси больше не подтверждён: поздний ответ чтения
      // или мутации не должен вернуть ссылку и статус «работает» в offline.
      invalidateTelegramProxyState(true);
      // testWinwsUnconfirmed снимает только успешный снимок статуса: ошибка
      // опроса не доказывает смерть тестового winws2.
      zapretLoaded = false;
      if (testPendingAwaitingDaemon) testPendingSawOffline = true;
      if (!app.launchingTest && !testPendingAwaitingDaemon) {
        // Подтверждённый тест при смерти службы не остаётся вечным фантомом:
        // снимок прежних результатов сохраняем для сверки после возвращения
        // службы, а UI переводим в честное offline-состояние.
        app.testing = false;
        clearActiveTestIdentity();
      }
    }
    return false;
  } finally {
    releaseOwnership();
  }
}

/** Повторяет проверку, если снимок вытеснил более новый force-refresh. */
async function refreshStatusConfirmed(
  attempts = 10,
  deadline?: number,
): Promise<boolean> {
  for (let attempt = 0; attempt < attempts; attempt++) {
    if (deadline !== undefined && Date.now() >= deadline) return false;
    if (await refreshStatus(true)) return true;
    // После исчерпания общего бюджета незавершённая попытка не запускает
    // следующие: иначе зависший getStatus порождал бы новые вызовы в фоне.
    if (deadline !== undefined && Date.now() >= deadline) return false;
    if (attempt + 1 < attempts) await delay(100);
  }
  return false;
}

/**
 * Подтверждённый снимок с ограниченной задержкой для очереди событий,
 * монитора, дедлайна и обработки ошибки запуска: зависший getStatus не
 * должен навсегда останавливать вызывающего. Сам getStatus ограничен
 * собственным таймаутом в refreshStatus; общий бюджет здесь не даёт
 * повторным попыткам выйти за отведённое время.
 */
async function refreshStatusConfirmedBounded(
  attempts = 3,
  timeoutMs = 3000,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  return Promise.race([
    refreshStatusConfirmed(attempts, deadline),
    delay(timeoutMs).then(() => false),
  ]);
}

/**
 * Ожидание фонового обновления в строгой очереди событий daemon. Само
 * обновление продолжается в фоне (его ответ защищён поколением и не
 * применится поверх более нового), но зависший запрос не останавливает
 * следующие события.
 */
async function waitBounded(work: Promise<unknown>, timeoutMs = 3000): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      work.then(
        () => true,
        () => false,
      ),
      new Promise<boolean>((resolve) => {
        timer = setTimeout(() => resolve(false), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function refreshManifest(): Promise<void> {
  const generation = ++manifestGeneration;
  try {
    const manifest = await api.getManifest();
    if (generation !== manifestGeneration) return;
    const previousManifest = app.manifest;
    const rulesChanged =
      previousManifest !== null &&
      previousManifest.rules_version !== manifest.rules_version;
    app.manifest = manifest;
    app.rulesVersion = manifest.rules_version;
    if (rulesChanged) {
      // Манифест уже новый: прежний rules_update устарел, а проверка,
      // начавшаяся до перечитки, не должна вернуть его поверх.
      rulesObservationEpoch += 1;
      if (app.update?.rules_update) {
        app.update = { ...app.update, rules_update: null };
        app.updateChecked = false;
      }
      // Итоги и идущий прогон по старым правилам изолируем от нового
      // манифеста: поздние результаты отменённого daemon теста не применятся,
      // а отложенные итоги старых правил отсекаются барьером.
      const launchContext =
        (activeTestSnapshot
          ? findLaunchContext(activeTestSnapshot.launchToken)
          : null) ?? currentLaunchContext;
      const rulesSnapshot = lastConfirmedStatusSnapshot;
      const rulesSnapshotComposition = rulesSnapshot
        ? snapshotCompositionIds(rulesSnapshot)
        : null;
      const ambiguousRulesCandidate = Boolean(
        rulesSnapshot?.status === "testing" &&
          launchContext &&
          hasAmbiguousHardCandidateFor(launchContext, rulesSnapshot),
      );
      const provenOwnRulesSnapshot = Boolean(
        !ambiguousRulesCandidate &&
          rulesSnapshot?.status === "testing" &&
          launchContext &&
          ((launchContext.independentTestRunId !== null &&
            rulesSnapshot.test_run_id === launchContext.independentTestRunId) ||
            (launchContext.accepted &&
              launchContext.invokeSettled &&
              activeTestSnapshot?.launchToken === launchContext.token &&
              strictSnapshotOwnershipProof(launchContext, rulesSnapshot))),
      );
      // Снимок без test_run_id и сомнительный снимок с привязанным id не
      // гасятся: принадлежность закрываемому прогону доказывает только
      // независимый id или принятый активный снимок со строгим составом.
      const preserveRulesTesting = shouldPreserveTestingOnRulesChange({
        snapshotTesting: rulesSnapshot?.status === "testing",
        snapshotRunId: rulesSnapshot?.test_run_id ?? null,
        closingRunId: launchContext?.independentTestRunId ?? null,
        provenOwnSnapshot: provenOwnRulesSnapshot,
        ambiguousHardCandidate: ambiguousRulesCandidate,
        snapshotInvalidated: isInvalidatedRunId(
          rulesSnapshot?.test_run_id ?? null,
        ),
        launchCompositionIds: launchContext?.launchCompositionIds ?? null,
        snapshotCompositionIds: rulesSnapshotComposition,
      });
      const hadVisibleTesting =
        app.testing || rulesSnapshot?.status === "testing";
      // Первичный id — только доказанно собственный: внешний прогон, который
      // ниже сохраняется по снимку, смена правил не инвалидирует.
      invalidateTestLaunch("rules", provenOwnActiveRunId());
      setTestResults({});
      activeTestSnapshot = null;
      pendingLaunchResults = null;
      clearActiveTestIdentity();
      // Ответ запуска уже получен, а прогон по старым правилам закрыт:
      // ожидание этого контекста не должно воскрешать тест на снимке без
      // testing. Ещё не отвеченному invoke ожидание и дедлайн оставляем:
      // поздний ответ или дедлайн закроют контекст.
      if (launchContext?.invokeSettled) {
        clearTestPendingForLaunchContext(launchContext);
      }
      // Внешний или сомнительный текущий прогон сохраняем по его снимку и
      // без локального контекста до свежего refresh: иначе testing без id
      // временно гас, а инвалидация могла закрыть чужой тест.
      if (preserveRulesTesting && rulesSnapshot) {
        app.testRunId = rulesSnapshot.test_run_id ?? null;
        app.testingStrategyIds = rulesSnapshotComposition
          ? [...rulesSnapshotComposition]
          : null;
        app.testing = true;
      } else {
        // Инвалидированный или доказанно собственный снимок не оставляет
        // фантомный testing: свежий статус ниже подтвердит итог.
        app.testing = false;
      }
      if (hadVisibleTesting || launchContext?.invokeSettled || preserveRulesTesting) {
        void refreshStatus(true);
      }
    } else {
      // Обновление манифеста без смены правил не должно ломать ревизию
      // промежуточных результатов идущего теста: запись меняем, только
      // если отфильтрованный набор фактически отличается.
      const filteredResults = filterResultsByManifest(app.results);
      if (!sameTestResultRecord(filteredResults, app.results)) {
        setTestResults(filteredResults);
      }
      if (activeTestSnapshot) {
        activeTestSnapshot.previousResults = filterResultsByManifest(
          activeTestSnapshot.previousResults,
        );
      }
    }
  } catch (e) {
    // Следующий снимок статуса должен повторить загрузку манифеста.
    manifestRefreshRulesVersion = null;
    console.error("manifest refresh failed", e);
  }
}

export async function refreshWatchdog(): Promise<void> {
  try {
    app.watchdog = await api.getWatchdog();
  } catch (e) {
    console.error("watchdog refresh failed", e);
  }
}

/** Сохраняет настройки самолечения; служба применяет их сразу. */
export async function saveWatchdog(config: WatchdogConfig): Promise<void> {
  await api.setWatchdog(config);
  app.watchdog = config;
}

let anticheatGeneration = 0;

export async function refreshAnticheat(): Promise<void> {
  const generation = ++anticheatGeneration;
  app.anticheatRefreshing = true;
  try {
    const config = await api.getAnticheat();
    // Поздний ответ зависшего чтения не перезаписывает более свежий конфиг.
    if (generation !== anticheatGeneration) return;
    app.anticheat = config;
    app.anticheatLoaded = true;
    app.anticheatError = null;
  } catch (e) {
    if (generation !== anticheatGeneration) return;
    // Ошибка чтения не подтверждает прежние или default-значения формы:
    // редактирование и сохранение остаются запрещены до успешной загрузки.
    app.anticheatLoaded = false;
    app.anticheatError = String(e);
    console.error("anticheat config refresh failed", e);
  } finally {
    if (generation === anticheatGeneration) {
      app.anticheatRefreshing = false;
    }
  }
}

/** Сохраняет правила паузы; служба применяет их сразу. */
export async function saveAnticheat(config: AnticheatConfig): Promise<void> {
  if (!app.anticheatLoaded || app.anticheatRefreshing) {
    throw new Error("Настройки античита ещё не загружены из службы");
  }
  await api.setAnticheat(config);
  // daemon клипует значения и убирает невалидные правила — показываем то,
  // что реально сохранено, а не черновик.
  await refreshAnticheat();
}

let telegramProxyGeneration = 0;
let telegramProxyEventRevision = 0;
let telegramProxyMutationSeq = 0;
let telegramProxyActionSeq = 0;
let telegramProxyLoadedRevision = -1;
let telegramProxyRefreshPromise: Promise<boolean> | null = null;
let telegramProxyRefreshPending = false;
let telegramProxyRefreshAttemptRevision = -1;

/**
 * Offline, смена протокола и подтверждённый перезапуск daemon отменяют
 * прежний снимок и поздние ответы мутаций/действий. Идущее чтение не
 * отменяется физически, но его ответ отсекается поколением, а цикл чтения
 * перечитает состояние новой службы.
 */
function invalidateTelegramProxyState(clearState: boolean): void {
  telegramProxyGeneration += 1;
  telegramProxyEventRevision += 1;
  telegramProxyMutationSeq += 1;
  telegramProxyActionSeq += 1;
  telegramProxyRefreshPending = false;
  telegramProxyLoadedRevision = -1;
  // Busy идущей мутации или copy/open не снимаем: сам invoke ещё выполняется,
  // и обновление, правила или удаление не должны начаться поверх него.
  // Флаг снимет finally самой операции, он же запустит перечитывание.
  app.telegramProxyLoaded = false;
  app.telegramProxyStale = true;
  app.telegramProxyError = null;
  if (clearState) app.telegramProxy = null;
}

/** Мутации и copy/open не пересекаются с обновлением, правилами и удалением. */
function telegramProxyOperationBlocked(): boolean {
  return (
    !app.online ||
    app.protocolVersion < 16 ||
    !app.telegramProxyLoaded ||
    app.telegramProxyStale ||
    telegramProxyLoadedRevision !== telegramProxyEventRevision ||
    !app.telegramProxy ||
    app.telegramProxyBusy ||
    app.telegramProxyActionBusy ||
    app.telegramProxyRefreshing ||
    app.updateBusy ||
    app.rulesUpdateBusy ||
    app.uninstallBusy ||
    app.uninstallPreparing
  );
}

/**
 * Перечитывает фактическое состояние Telegram-прокси у службы протокола 16+.
 * Чтение одиночное: опрос статуса и повторные вызовы не плодят invoke.
 * Повтор ставится только если во время чтения пришло событие или служба
 * перезапустилась; иначе завершённое чтение не запускает само себя снова.
 */
function refreshTelegramProxyInternal(): Promise<boolean> {
  if (telegramProxyRefreshPromise) {
    if (telegramProxyEventRevision !== telegramProxyRefreshAttemptRevision) {
      telegramProxyRefreshPending = true;
    }
    return telegramProxyRefreshPromise;
  }
  let promise!: Promise<boolean>;
  promise = (async (): Promise<boolean> => {
    let result = false;
    try {
      do {
        telegramProxyRefreshPending = false;
        const generation = ++telegramProxyGeneration;
        const revision = telegramProxyEventRevision;
        telegramProxyRefreshAttemptRevision = revision;
        app.telegramProxyRefreshing = true;
        try {
          const state = await api.getTelegramProxy();
          if (
            generation === telegramProxyGeneration &&
            revision === telegramProxyEventRevision &&
            app.online &&
            app.protocolVersion >= 16
          ) {
            app.telegramProxy = state;
            app.telegramProxyLoaded = true;
            app.telegramProxyStale = false;
            app.telegramProxyError = null;
            telegramProxyLoadedRevision = revision;
            result = true;
          } else {
            result = false;
          }
        } catch (e) {
          if (
            generation === telegramProxyGeneration &&
            revision === telegramProxyEventRevision &&
            app.online &&
            app.protocolVersion >= 16
          ) {
            // Временная ошибка чтения: прежние секрет и ссылку не показываем.
            app.telegramProxy = null;
            app.telegramProxyLoaded = false;
            app.telegramProxyStale = true;
            app.telegramProxyError = e instanceof Error ? e.message : String(e);
            telegramProxyLoadedRevision = -1;
          }
          result = false;
          console.error("telegram proxy refresh failed", e);
        }
      } while (
        telegramProxyRefreshPending &&
        app.online &&
        app.protocolVersion >= 16
      );
      return result;
    } finally {
      if (telegramProxyRefreshPromise === promise) {
        telegramProxyRefreshPromise = null;
      }
      app.telegramProxyRefreshing = false;
    }
  })();
  telegramProxyRefreshPromise = promise;
  return promise;
}

export function refreshTelegramProxy(): Promise<boolean> {
  if (!app.online || app.protocolVersion < 16) return Promise.resolve(false);
  if (app.telegramProxyBusy && !telegramProxyRefreshPromise) {
    // Мутация сама перечитает состояние до возврата результата вызывающему.
    telegramProxyRefreshPending = true;
    return Promise.resolve(false);
  }
  return refreshTelegramProxyInternal();
}

async function runTelegramProxyMutation(
  operation: () => Promise<TelegramProxyState>,
): Promise<TelegramProxyState> {
  if (app.protocolVersion < 16) {
    throw new Error("Служба старой версии не поддерживает Telegram-прокси");
  }
  if (telegramProxyOperationBlocked()) {
    throw new Error(
      "Telegram-прокси сейчас недоступен: дождитесь загрузки состояния и завершения другой операции.",
    );
  }
  const mutationSeq = ++telegramProxyMutationSeq;
  const eventRevisionAtStart = telegramProxyEventRevision;
  telegramProxyGeneration += 1;
  telegramProxyRefreshPending = false;
  app.telegramProxyBusy = true;
  try {
    let operationState: TelegramProxyState | null = null;
    let operationError: unknown = null;
    let hasOperationError = false;
    try {
      operationState = await operation();
    } catch (e) {
      hasOperationError = true;
      operationError = e;
    }
    if (mutationSeq !== telegramProxyMutationSeq) {
      throw new Error(
        "Состояние Telegram-прокси неизвестно: служба перезапустилась или недоступна.",
      );
    }
    if (
      !hasOperationError &&
      operationState &&
      eventRevisionAtStart === telegramProxyEventRevision
    ) {
      app.telegramProxy = operationState;
      app.telegramProxyLoaded = true;
      app.telegramProxyStale = false;
      app.telegramProxyError = null;
      telegramProxyLoadedRevision = telegramProxyEventRevision;
      telegramProxyRefreshPending = false;
      return operationState;
    }
    // Событие во время мутации или ошибка команды: ответ мог устареть, а
    // ошибка bind могла всё равно сохранить enabled/port. До возврата
    // вызывающему перечитываем фактическое состояние, busy при этом держим,
    // чтобы обновление, правила и удаление не пересеклись с мутацией.
    app.telegramProxy = null;
    app.telegramProxyLoaded = false;
    app.telegramProxyStale = true;
    telegramProxyLoadedRevision = -1;
    let refreshed = false;
    do {
      refreshed = await refreshTelegramProxyInternal();
      if (mutationSeq !== telegramProxyMutationSeq) {
        throw new Error(
          "Состояние Telegram-прокси неизвестно: служба перезапустилась или недоступна.",
        );
      }
    } while (
      refreshed &&
      (app.telegramProxyStale ||
        !app.telegramProxyLoaded ||
        telegramProxyLoadedRevision !== telegramProxyEventRevision) &&
      app.online &&
      app.protocolVersion >= 16
    );
    if (hasOperationError) throw operationError;
    if (
      refreshed &&
      app.telegramProxy &&
      app.telegramProxyLoaded &&
      !app.telegramProxyStale
    ) {
      return app.telegramProxy;
    }
    throw new Error("Не удалось подтвердить состояние Telegram-прокси после изменения.");
  } finally {
    // Другая мутация не могла перехватить флаг, пока он стоял, поэтому
    // снимаем его и после инвалидации перезапуском или offline. Если
    // состояние осталось неизвестным, отложенное перечитывание запускаем
    // здесь: опрос статуса во время busy его пропустил.
    const invalidated = mutationSeq !== telegramProxyMutationSeq;
    app.telegramProxyBusy = false;
    if (
      invalidated &&
      app.online &&
      app.protocolVersion >= 16 &&
      (!app.telegramProxyLoaded || app.telegramProxyStale)
    ) {
      void refreshTelegramProxy();
    }
  }
}

/**
 * Copy/open в store: busy переживает пересоздание компонента и блокирует
 * разрушающие операции. `true` — во время действия пришло событие и
 * состояние перечитано; вызывающий не должен показывать обычный success.
 */
export async function runTelegramProxyAction(
  action: () => Promise<void>,
): Promise<boolean> {
  if (app.protocolVersion < 16) {
    throw new Error("Служба старой версии не поддерживает Telegram-прокси");
  }
  if (telegramProxyOperationBlocked()) {
    throw new Error(
      "Telegram-прокси сейчас недоступен: дождитесь загрузки состояния и завершения другой операции.",
    );
  }
  const actionSeq = ++telegramProxyActionSeq;
  const eventRevisionAtStart = telegramProxyEventRevision;
  app.telegramProxyActionBusy = true;
  try {
    let actionError: unknown = null;
    let hasActionError = false;
    try {
      await action();
    } catch (e) {
      hasActionError = true;
      actionError = e;
    }
    if (actionSeq !== telegramProxyActionSeq) {
      throw new Error(
        "Состояние Telegram-прокси неизвестно: служба перезапустилась или недоступна.",
      );
    }
    if (eventRevisionAtStart === telegramProxyEventRevision) {
      telegramProxyRefreshPending = false;
      if (hasActionError) throw actionError;
      return false;
    }
    let refreshed =
      app.telegramProxyLoaded &&
      !app.telegramProxyStale &&
      telegramProxyLoadedRevision === telegramProxyEventRevision;
    if (!refreshed) {
      do {
        refreshed = await refreshTelegramProxyInternal();
        if (actionSeq !== telegramProxyActionSeq) {
          throw new Error(
            "Состояние Telegram-прокси неизвестно: служба перезапустилась или недоступна.",
          );
        }
      } while (
        refreshed &&
        (app.telegramProxyStale ||
          !app.telegramProxyLoaded ||
          telegramProxyLoadedRevision !== telegramProxyEventRevision) &&
        app.online &&
        app.protocolVersion >= 16
      );
    }
    if (hasActionError) throw actionError;
    if (
      refreshed &&
      app.telegramProxy &&
      app.telegramProxyLoaded &&
      !app.telegramProxyStale
    ) {
      return true;
    }
    throw new Error("Не удалось подтвердить состояние Telegram-прокси после действия.");
  } finally {
    const invalidated = actionSeq !== telegramProxyActionSeq;
    app.telegramProxyActionBusy = false;
    if (
      invalidated &&
      app.online &&
      app.protocolVersion >= 16 &&
      (!app.telegramProxyLoaded || app.telegramProxyStale)
    ) {
      void refreshTelegramProxy();
    }
  }
}

/** Включает/выключает Telegram-прокси и задаёт порт; ответ службы авторитетен. */
export async function saveTelegramProxy(
  enabled: boolean,
  port: number,
): Promise<TelegramProxyState> {
  return runTelegramProxyMutation(() => api.setTelegramProxy(enabled, port));
}

/** Генерирует новый секрет; прежняя ссылка после этого перестанет работать. */
export async function regenerateTelegramProxySecret(): Promise<TelegramProxyState> {
  return runTelegramProxyMutation(() => api.regenerateTelegramProxySecret());
}

function applyStatus(s: StatusSnapshot): void {
  const previousSnapshot = lastSuccessfulStatusSnapshot;
  lastSuccessfulStatusSnapshot = s;
  if (previousSnapshot && isDaemonRestartSnapshot(previousSnapshot, s)) {
    // Новая жизнь службы подтверждена двумя успешными снимками: при наличии
    // daemon_boot_id в обоих он авторитетен, у старой службы без поля
    // работает эвристика протокола/версии/uptime. Идентификаторы прогонов
    // прежней службы не сравниваем. Ошибка опроса сюда не попадает и
    // идентичность не сбрасывает.
    finishedTestRunIds.clear();
    deferredTestResults = [];
    clearTestProgress();
    resetTestRunIdentity(testBarrier);
    manifestRefreshRulesVersion = null;
    // Перезапуск с тем же протоколом: прежний снимок прокси и поздние ответы
    // мутаций/действий больше не подтверждены, состояние перечитаем ниже.
    invalidateTelegramProxyState(true);
  }
  app.online = true;
  app.status = s.status;
  app.provider = s.provider;
  app.region = s.region;
  const previousRulesVersion = app.rulesVersion;
  app.rulesVersion = s.rules_version ?? app.rulesVersion;
  if (
    s.rules_version &&
    s.rules_version !== previousRulesVersion &&
    (app.manifest === null || s.rules_version !== app.manifest.rules_version)
  ) {
    // Статус показал новую версию правил раньше, чем перечитан манифест:
    // проверка обновлений, начавшаяся до этого наблюдения, не должна вернуть
    // устаревший rules_update поверх новой версии.
    rulesObservationEpoch += 1;
  }
  if (
    s.rules_version &&
    app.manifest &&
    s.rules_version !== app.manifest.rules_version &&
    s.rules_version !== manifestRefreshRulesVersion
  ) {
    manifestRefreshRulesVersion = s.rules_version;
    void refreshManifest();
  }
  if (app.protocolVersion !== s.protocol_version) {
    // Протокол 0 — первый ответ после старта GUI: настройки загрузит onMount.
    const restarted = app.protocolVersion !== 0;
    app.protocolVersion = s.protocol_version;
    // Служба могла перезапуститься со старым протоколом: снимаем опрос буфера
    // и сбрасываем флаги загрузки новых разделов — данные надо перечитать.
    restartClipboardTimer();
    app.failedDomainsLoaded = false;
    app.userListsLoaded = false;
    invalidateTelegramProxyState(true);
    // Первый ответ после старта — это загрузка, а не устаревшее состояние.
    // Перечитывание в обоих случаях запустит общая проверка ниже.
    if (!restarted) app.telegramProxyStale = false;
    // Поддержка новых полей настроек определяется протоколом, поэтому после
    // замены службы конфиг перечитываем, иначе контролы включатся с дефолтами.
    // force нужен, чтобы ответ старой службы не перезаписал новый конфиг.
    if (restarted) {
      // Идентичность прогонов уже сброшена подтверждённым перезапуском выше.
      app.uiSettingsLoaded = false;
      if (s.protocol_version >= 10) void refreshUiSettings(true);
    }
  }
  app.appVersion = s.app_version ?? app.appVersion;
  app.activeStrategy = s.active_strategy;
  // Нормализация снимка: отсутствие режима у старой службы — единый режим;
  // при протоколе ниже 19 поля микса игнорируются как фактический режим и
  // не инициализируют desired adaptive. Уже выбранный пользователем
  // desired adaptive при откате службы здесь не переписывается в single.
  // При едином режиме состав всегда отсутствует, а при миксе без полного
  // состава он не выдумывается из active_strategy.
  const normalizedMix = normalizeMixSnapshot(
    s.protocol_version,
    s.strategy_mode,
    s.mix_selection,
  );
  app.strategyMode = normalizedMix.strategyMode;
  app.mixSelection = normalizedMix.mixSelection;
  app.actualStateKnown = true;
  if (!desiredStrategyModeInitialized) {
    app.desiredStrategyMode = normalizedMix.strategyMode;
    desiredStrategyModeInitialized = true;
  }
  app.pauseReason = s.pause_reason;
  app.pauseMode = s.pause_mode ?? null;
  app.testWinwsUnconfirmed = s.test_winws_unconfirmed ?? false;
  app.uptime = Number(s.uptime_secs);
  // Тест может быть запущен из трея или уже идти после перезапуска GUI.
  // Пока локальный запуск не подтверждён статусом testing, снимок без
  // testing не доказывает завершение: он мог быть снят до принятия команды
  // daemon, даже если сам опрос начался после клика. Границу ожидания
  // задают дедлайн подтверждения и перезапуск службы.
  reconcileTestPending(s.status, s);
  if (s.status === "testing") {
    if (s.test_progress) {
      applyTestProgress(s.test_run_id ?? app.testRunId, s.test_progress);
    } else if (
      // Служба протокола 18 всегда отдаёт прогресс идущего теста. Если
      // статус ещё testing, а прогресса нет, сам тестер уже завершился
      // или был отменён, но смерть winws2 не подтверждена: замороженный
      // процент показывать нельзя.
      s.protocol_version >= 18 ||
      (s.test_run_id != null &&
        app.testProgressRunId !== null &&
        app.testProgressRunId !== s.test_run_id)
    ) {
      clearTestProgress();
    }
  } else if (!app.launchingTest) {
    clearTestProgress();
  }
  if (s.status !== "testing") acknowledgeBarrierSnapshot(testBarrier);
  const evidenceContext = [
    activeTestSnapshot
      ? findLaunchContext(activeTestSnapshot.launchToken)
      : null,
    currentLaunchContext,
  ].find(
    (candidate) =>
      candidate && contextHasUnprocessedDaemonEvidence(candidate),
  );
  if (!evidenceContext) processDeferredTestResults(s);

  // Настройки могли не загрузиться: GUI стартовал раньше службы или ответ
  // сорвался. Пока протокол позволяет и флаг не выставлен — повторяем.
  // Повтор безопасен: гонку ответов защищает generation в refreshUiSettings.
  if (app.online && app.protocolVersion >= 10 && !app.uiSettingsLoaded && !app.uiSettingsBusy) {
    void refreshUiSettings();
  }
  if (
    app.online &&
    app.protocolVersion >= 16 &&
    (!app.telegramProxyLoaded || app.telegramProxyStale) &&
    !app.telegramProxyBusy
  ) {
    void refreshTelegramProxy();
  }

  // Тихая проверка обновлений один раз за запуск: плашку увидит вкладка
  // «Настройки», повторных запросов при каждом опросе статуса не будет.
  if (app.online && s.protocol_version >= 8 && !app.updateChecked && !app.updateBusy) {
    void checkUpdates(false);
  }
}

/** Форматирует размер релиза в мегабайтах. */
export function formatMegabytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "—";
  return `${(bytes / (1024 * 1024)).toFixed(1)} МБ`;
}

/** Проверяет GitHub Releases. `report` — показывать ли тост при отсутствии обновления. */
export async function checkUpdates(report = true): Promise<void> {
  // Проверка не перекрывается с удалением и обновлением правил; обратное
  // направление закрывает updateBusy в предикате разрушающих операций.
  if (
    app.updateBusy ||
    app.uninstallBusy ||
    app.uninstallPreparing ||
    app.rulesUpdateBusy ||
    app.telegramProxyBusy ||
    app.telegramProxyActionBusy
  ) {
    return;
  }
  if (!app.online || app.protocolVersion < 8) {
    if (report) {
      toast(
        "Служба старой версии",
        "Перезапустите OTD-Bypass.exe, чтобы включить автопроверку обновлений.",
        "warning",
      );
    }
    return;
  }
  const generation = ++updateCheckGeneration;
  const checkedRulesEpoch = rulesEpoch;
  const checkedRulesObservation = rulesObservationEpoch;
  app.updateBusy = true;
  app.updateOperation = "check";
  app.updateChecked = true;
  app.updateError = null;
  const isStale = (): boolean =>
    generation !== updateCheckGeneration ||
    checkedRulesEpoch !== rulesEpoch ||
    checkedRulesObservation !== rulesObservationEpoch ||
    app.uninstallBusy ||
    app.uninstallPreparing ||
    app.rulesUpdateBusy ||
    app.telegramProxyBusy ||
    app.telegramProxyActionBusy;
  try {
    const result = await api.checkUpdate();
    if (isStale()) {
      // Правила сменились во время проверки или статус уже показал новую
      // версию до перечитки манифеста: устаревший rules_update не возвращаем
      // поверх новых правил, а проверку разрешаем повторить.
      if (generation === updateCheckGeneration) app.updateChecked = false;
      return;
    }
    app.update = result;
    if (report) {
      if (result.release) {
        toast(
          "Доступно обновление",
          `Версия ${result.release.version} (установлена ${result.current_version}).`,
          "info",
        );
      } else {
        toast("Обновлений нет", `Установлена последняя версия ${result.current_version}.`, "success");
      }
    }
  } catch (e) {
    if (isStale()) {
      // Устаревшая ошибка не записывается поверх нового состояния, не
      // показывает тост и не оставляет updateChecked поверх сменившихся
      // правил или резерва удаления.
      if (generation === updateCheckGeneration) app.updateChecked = false;
      return;
    }
    app.updateError = String(e);
    if (report) toast("Не удалось проверить обновления", String(e), "error");
  } finally {
    if (generation === updateCheckGeneration) {
      app.updateBusy = false;
      app.updateOperation = null;
    }
  }
}

/**
 * Скачивает проверенный релиз и запускает установщик.
 *
 * Лаунчер сам запросит UAC, остановит службу, сохранит бэкап и перезапустит
 * приложение. Обход поднимется из `run_state.json`.
 */
export async function installUpdate(): Promise<void> {
  if (!app.update?.release) return;
  if (destructiveOperationBusy("install")) {
    toast(
      "Установка недоступна",
      "Сначала остановите тест или дождитесь завершения другой операции.",
      "warning",
    );
    return;
  }
  if (!app.online || app.status === "offline" || app.protocolVersion < 8) {
    toast("Служба старой версии", "Перезапустите OTD-Bypass.exe, чтобы установить обновление.", "warning");
    return;
  }
  app.updateBusy = true;
  app.updateOperation = "install";
  beginDestructiveOperation("install");
  app.updateError = null;
  try {
    const staged: StagedUpdate = await api.stageUpdate();
    await api.applyUpdate();
    toast(
      "Установка обновления",
      `Подтвердите запрос UAC. Версия ${staged.version} установится, приложение перезапустится.`,
      "success",
    );
  } catch (e) {
    app.updateError = String(e);
    toast("Не удалось установить обновление", String(e), "error");
  } finally {
    app.updateBusy = false;
    app.updateOperation = null;
    endDestructiveOperation();
  }
}

/**
 * Загружает только подписанные релизы для выбора версии.
 *
 * Решение явное: это читающая операция, поэтому во время теста и обновления
 * правил она разрешена, но не во время удаления или установки. Обратное
 * направление закрывает releasesBusy в предикате разрушающих операций.
 */
export async function loadReleases(): Promise<boolean> {
  if (app.releasesBusy || app.updateBusy || app.uninstallBusy || app.uninstallPreparing) {
    return false;
  }
  if (!app.online || app.protocolVersion < 13) {
    app.releasesError = "Служба старой версии. Перезапустите OTD-Bypass.exe, чтобы выбрать версию.";
    return false;
  }
  const generation = ++releasesGeneration;
  app.releasesBusy = true;
  app.releasesError = null;
  try {
    const releases = await api.listReleases();
    if (generation !== releasesGeneration || app.uninstallBusy) return false;
    app.releases = releases;
    return true;
  } catch (e) {
    if (generation === releasesGeneration) {
      app.releasesError = String(e);
      toast("Не удалось получить список версий", String(e), "error");
    }
    return false;
  } finally {
    if (generation === releasesGeneration) app.releasesBusy = false;
  }
}

/**
 * Устанавливает явно выбранную версию, включая откат и переустановку.
 * Подтверждение отката показывает интерфейс до вызова этой функции.
 */
export async function installSelectedVersion(release: ReleaseManifest): Promise<boolean> {
  if (destructiveOperationBusy("install")) {
    app.updateError = "Сначала остановите тест или дождитесь завершения другой операции.";
    toast("Установка недоступна", app.updateError, "warning");
    return false;
  }
  if (!app.online || app.status === "offline" || app.protocolVersion < 13) {
    app.updateError = "Служба старой версии. Перезапустите OTD-Bypass.exe, чтобы выбрать версию.";
    return false;
  }
  app.updateBusy = true;
  app.updateOperation = "selected-install";
  beginDestructiveOperation("install");
  app.updateError = null;
  try {
    const staged: StagedUpdate = await api.stageSelectedUpdate(release.version);
    await api.applyUpdate();
    toast(
      staged.downgrade ? "Установка выбранной версии" : "Установка обновления",
      `Подтвердите запрос UAC. Версия ${staged.version} установится, приложение перезапустится.`,
      "success",
    );
    return true;
  } catch (e) {
    app.updateError = String(e);
    toast("Не удалось установить выбранную версию", String(e), "error");
    return false;
  } finally {
    app.updateBusy = false;
    app.updateOperation = null;
    endDestructiveOperation();
  }
}

let autostartLoadSeq = 0;
let autostartLoadPromise: Promise<boolean> | null = null;

/**
 * Читает фактическое состояние автозапуска GUI. Параллельные читатели ждут
 * одну загрузку; ошибка означает неизвестное состояние, а не выключенный
 * автозапуск.
 */
export function loadAutostart(): Promise<boolean> {
  if (autostartLoadPromise) return autostartLoadPromise;
  const seq = ++autostartLoadSeq;
  app.autostartLoading = true;
  autostartLoadPromise = (async (): Promise<boolean> => {
    try {
      const { isEnabled } = await import("@tauri-apps/plugin-autostart");
      const enabled = await isEnabled();
      if (seq !== autostartLoadSeq) {
        return app.autostart !== null && !app.autostartLoadFailed;
      }
      app.autostart = enabled;
      app.autostartLoadFailed = false;
      return true;
    } catch {
      if (seq === autostartLoadSeq) {
        app.autostart = null;
        app.autostartLoadFailed = true;
      }
      return false;
    } finally {
      if (seq === autostartLoadSeq) app.autostartLoading = false;
      autostartLoadPromise = null;
    }
  })();
  return autostartLoadPromise;
}

/** Меняет автозапуск и фиксирует фактическое состояние в store. */
export async function setAutostartEnabled(enabled: boolean): Promise<void> {
  const plugin = await import("@tauri-apps/plugin-autostart");
  if (enabled) {
    await plugin.enable();
  } else {
    await plugin.disable();
  }
  // Загрузка, начавшаяся до изменения, не должна перезаписать это состояние.
  autostartLoadSeq += 1;
  app.autostart = enabled;
  app.autostartLoadFailed = false;
  app.autostartLoading = false;
}

export async function toggleAutostart(): Promise<void> {
  // Во время подготовки, самого удаления и восстановления автозапуска после
  // неудачного удаления автозапуск не переключаем.
  if (
    app.autostart === null ||
    app.autostartLoading ||
    app.autostartBusy ||
    app.uninstallBusy ||
    app.uninstallPreparing
  ) {
    return;
  }
  app.autostartBusy = true;
  try {
    const enabled = !app.autostart;
    await setAutostartEnabled(enabled);
    if (enabled) {
      toast("Автозапуск включен", "GUI будет запускаться при входе в Windows.", "success");
    } else {
      toast("Автозапуск выключен", "GUI больше не стартует вместе с Windows.", "info");
    }
  } catch (e) {
    toast("Ошибка автозапуска", String(e), "error");
  } finally {
    app.autostartBusy = false;
  }
}

/**
 * Резервирует удаление до подготовки (например, выключения автозапуска).
 * Пока резерв стоит, второй клик и другие разрушающие операции видят
 * подготовку через общий предикат и не начинают её повторно. Возвращает
 * токен владельца: только он может продолжить, отменить или завершить поток.
 */
export function beginUninstallPreparation(): number | null {
  if (destructiveOperationBusy("uninstall")) return null;
  const token = acquireUninstallFlow(uninstallFlowGate);
  if (token === null) return null;
  syncUninstallFlowState();
  return token;
}

/** Подготовка не дошла до запуска деинсталляции — владелец снимает резерв. */
export function cancelUninstallPreparation(token: number | null): boolean {
  const cancelled = cancelUninstallFlowPreparation(uninstallFlowGate, token);
  if (cancelled) syncUninstallFlowState();
  return cancelled;
}

/**
 * Завершает поток удаления владельцем после самого удаления и полного
 * восстановления автозапуска. Чужой токен резерв и busy не снимает.
 */
export function completeUninstallFlow(token: number | null): boolean {
  const finished = finishUninstallFlowGate(uninstallFlowGate, token);
  if (!finished) return false;
  syncUninstallFlowState();
  if (finished.endDestructive) endDestructiveOperation();
  return true;
}

/**
 * Запускает деинсталляцию: служба сначала остановит обход и вернёт DNS,
 * затем исходный exe запросит UAC и удалит службу и файлы. С токеном
 * подготовку продолжает именно владелец потока, и busy держится до его
 * completeUninstallFlow после восстановления автозапуска; без токена поток
 * открывается и завершается внутри этого вызова.
 */
export async function uninstallApplication(
  removeData: boolean,
  token: number | null = null,
): Promise<boolean> {
  const reserved = token !== null;
  if (reserved) {
    if (
      !isUninstallFlowOwner(uninstallFlowGate, token) ||
      uninstallFlowGate.phase !== "preparing"
    ) {
      return false;
    }
  } else if (destructiveOperationBusy("uninstall")) {
    toast(
      "Удаление недоступно",
      "Сначала остановите тест или дождитесь завершения другой операции.",
      "warning",
    );
    return false;
  }
  if (!app.online || app.status === "offline" || app.protocolVersion < 13) {
    toast("Служба старой версии", "Перезапустите OTD-Bypass.exe, чтобы удалить приложение из настроек.", "warning");
    return false;
  }
  let flowToken = token;
  if (flowToken === null) {
    flowToken = acquireUninstallFlow(uninstallFlowGate);
    if (flowToken === null) return false;
  }
  if (!markUninstallFlowStarted(uninstallFlowGate, flowToken)) {
    if (!reserved) completeUninstallFlow(flowToken);
    return false;
  }
  syncUninstallFlowState();
  beginDestructiveOperation("uninstall");
  try {
    await api.uninstallApp(removeData);
    toast(
      "Удаление приложения",
      "Подтвердите запрос UAC. Служба, файлы приложения и исходный OTD-Bypass.exe будут удалены, окно закроется.",
      "success",
    );
    return true;
  } catch (e) {
    toast("Не удалось удалить приложение", String(e), "error");
    return false;
  } finally {
    // Резервный поток здесь не завершаем: владелец сначала восстановит
    // автозапуск при неудаче и только потом снимет busy своим токеном.
    if (!reserved) completeUninstallFlow(flowToken);
  }
}

let dnsGuardStateSeq = 0;

type DnsProxyHealth =
  | "healthy"
  | "degraded"
  | "unhealthy"
  | "unknown"
  | "not_running";

function dnsProxyHealth(value: unknown): DnsProxyHealth {
  return value === "healthy" ||
    value === "degraded" ||
    value === "unhealthy" ||
    value === "not_running"
    ? value
    : "unknown";
}

/** Номер чтения состояния: устаревший ответ не перезаписывает более свежий. */
export function beginDnsGuardStateRead(): number {
  return ++dnsGuardStateSeq;
}

export function isCurrentDnsGuardStateRead(seq: number): boolean {
  return seq === dnsGuardStateSeq;
}

/**
 * Ошибка `GetDnsGuard` означает неизвестное состояние, а не прежнее
 * достоверное applied/not-applied. Диагностика подмены хранится отдельно:
 * её снимают только чистая диагностика или успешный restore, а banner
 * неизвестности в настройках имеет приоритет.
 */
export function markDnsGuardStateUnknown(seq: number): boolean {
  if (seq !== dnsGuardStateSeq) return false;
  app.dnsGuardApplied = null;
  app.dnsGuardStateUnknown = null;
  app.dnsGuardLoopbackOriginUnknown = null;
  app.dnsGuardBackupUnknown = null;
  app.dnsGuardSettingsUnknown = null;
  app.dnsGuardSettingsDiverged = null;
  app.dnsGuardSettingsCasRevision = null;
  app.dnsGuardProxyHealth = "unknown";
  return true;
}

export function applyDnsGuardSnapshot(
  seq: number,
  state: Record<string, unknown> | null,
): boolean {
  if (seq !== dnsGuardStateSeq) return false;
  const complete =
    !!state &&
    typeof state.applied === "boolean" &&
    typeof state.state_unknown === "boolean" &&
    typeof state.loopback_origin_unknown === "boolean" &&
    typeof state.backup_unknown === "boolean" &&
    typeof state.settings_unknown === "boolean" &&
    typeof state.settings_diverged === "boolean" &&
    typeof state.settings_revision === "string" &&
    state.settings_revision.length > 0 &&
    (state.proxy_health === "healthy" ||
      state.proxy_health === "degraded" ||
      state.proxy_health === "unhealthy" ||
      state.proxy_health === "unknown" ||
      state.proxy_health === "not_running") &&
    (typeof state.spoofed === "boolean" || state.spoofed === null) &&
    (typeof state.recommend_doh === "boolean" || state.recommend_doh === null);
  if (!complete || !state) {
    // Неполный снимок не дополняется прежними значениями и не считается
    // успешной загрузкой: состояние неизвестно до авторитетного перечитывания.
    markDnsGuardStateUnknown(seq);
    return false;
  }
  app.dnsGuardApplied = state.applied as boolean;
  app.dnsGuardStateUnknown =
    typeof state.state_unknown === "boolean" ? state.state_unknown : null;
  app.dnsGuardLoopbackOriginUnknown =
    typeof state.loopback_origin_unknown === "boolean"
      ? state.loopback_origin_unknown
      : null;
  app.dnsGuardBackupUnknown =
    typeof state.backup_unknown === "boolean" ? state.backup_unknown : null;
  app.dnsGuardSettingsUnknown =
    typeof state.settings_unknown === "boolean" ? state.settings_unknown : null;
  app.dnsGuardSettingsDiverged =
    typeof state.settings_diverged === "boolean" ? state.settings_diverged : null;
  app.dnsGuardSettingsCasRevision =
    typeof state.settings_revision === "string" ? state.settings_revision : null;
  app.dnsGuardProxyHealth = dnsProxyHealth(state.proxy_health);
  app.dnsGuardSpoofed =
    typeof state.spoofed === "boolean" || state.spoofed === null
      ? state.spoofed
      : null;
  app.dnsGuardRecommendDoh =
    typeof state.recommend_doh === "boolean" || state.recommend_doh === null
      ? state.recommend_doh
      : null;
  return true;
}

async function refreshDnsGuardState(): Promise<boolean> {
  const seq = beginDnsGuardStateRead();
  try {
    const state = (await api.getDnsGuard()) as Record<string, unknown> | null;
    return applyDnsGuardSnapshot(seq, state);
  } catch {
    markDnsGuardStateUnknown(seq);
    return false;
  }
}

async function handleEvent(
  event: DaemonEvent,
  evidence: UnprocessedDaemonEvidence | null = null,
): Promise<void> {
  switch (event.kind) {
    case "status_changed": {
      app.online = true;
      // Событие не несёт режим/состав и не является успешным снимком:
      // actualStateKnown и desiredStrategyMode здесь не инициализируются,
      // фактический режим подтвердит только refreshStatus ниже.
      const statusContextStale = Boolean(
        evidence &&
          ((currentLaunchContext &&
            !evidence.contextTokens.has(currentLaunchContext.token)) ||
            (activeTestSnapshot?.launchToken != null &&
              !evidence.contextTokens.has(activeTestSnapshot.launchToken))),
      );
      if (!statusContextStale) {
        app.status = event.status;
        // Событие, сформированное до локального запуска, тоже не отменяет тест,
        // пока daemon не подтвердил testing или ожидание не истекло.
        reconcileTestPending(event.status);
      }
      // Событие новее уже идущего опроса: устаревший снимок не должен
      // применяться поверх него и воскрешать завершённый тест. Для запуска,
      // созданного после получения события, состояние даёт только refresh.
      await refreshStatusConfirmedBounded(1, 3000);
      break;
    }
    case "test_progress":
      applyTestProgress(event.test_run_id, event.progress);
      break;
    case "strategy_switched":
      if (event.reason.startsWith("full ")) {
        toast(
          "Полная проверка",
          `Проверяем стратегию ${event.reason.slice(5)} полным тестом, без быстрого отбора.`,
          "info",
        );
      } else if (event.reason.startsWith("test ")) {
        toast("Тест стратегий", `Проверяем группу ${event.reason.slice(5)}.`, "info");
      } else {
        toast(
          "Стратегия переключена",
          `${event.from} → ${event.to}. ${event.reason}`,
          "warning",
        );
      }
      void refreshStatus();
      break;
    case "anticheat_detected": {
      // Доказанно собственный id инвалидируется до первого await, а очистка
      // теста не зависит от успешного снимка статуса. Внешний прогон по
      // app.testRunId античит локального контекста не инвалидирует.
      invalidateTestLaunch("anticheat", provenOwnActiveRunId());
      const context = currentLaunchContext;
      if (context && hardLaunchInvalidation(context) === "anticheat") {
        restoreLaunchPreviousResults(context);
        // Принятый, но ещё не подтверждённый статусом тест античит уже
        // закрыл: своё ожидание снимаем, иначе снимок без testing снова
        // покажет фантомный тест. Не отвеченному invoke дедлайн оставляем.
        if (context.invokeSettled) clearTestPendingForLaunchContext(context);
        if (!activeTestSnapshot) app.testing = false;
      } else if (activeTestSnapshot || provenOwnActiveRunId() !== null) {
        clearTestingUiUnlessLaunching(true);
      }
      // Только внешний testing не гасим и его pending не стираем: снимок ниже
      // переоценит состояние после античита.
      app.online = true;
      const confirmed = await refreshStatusConfirmedBounded(3, 3000);
      const snapshot = confirmed && app.online ? lastConfirmedStatusSnapshot : null;
      if (!snapshot) {
        toast(
          "Обнаружен античит",
          `${event.process}: тест остановлен, состояние обхода не подтверждено.`,
          "warning",
        );
      } else if (snapshot.pause_reason === "anticheat") {
        const mode = snapshot.pause_mode ?? event.mode;
        toast(
          "Обнаружен античит",
          mode === "udp"
            ? `${event.process}: UDP/QUIC-блоки сняты, TCP-обход продолжает работать.`
            : `${event.process}: обход приостановлен, чтобы не мешать игре.`,
          "warning",
        );
      } else {
        toast(
          "Обнаружен античит",
          `${event.process}: обход не запущен, пауза не требуется.`,
          "warning",
        );
      }
      break;
    }
    case "anticheat_closed": {
      const confirmed = await refreshStatusConfirmedBounded(3, 3000);
      const snapshot = confirmed && app.online ? lastConfirmedStatusSnapshot : null;
      if (!snapshot) {
        toast(
          "Античит закрыт",
          "Состояние обхода не подтверждено; возобновление не заявляется.",
          "warning",
        );
      } else if (snapshot.status === "paused" && snapshot.pause_reason === "manual") {
        toast("Античит закрыт", "Обход остался на ручной паузе.", "info");
      } else if (snapshot.status === "paused") {
        toast("Античит закрыт", "Обход всё ещё на паузе.", "info");
      } else if (snapshot.status === "running") {
        toast("Античит закрыт", "Обход возобновлен.", "success");
      } else if (snapshot.status === "testing") {
        toast("Античит закрыт", "Идёт тест стратегий; обход пока не возобновлён.", "info");
      } else {
        toast("Античит закрыт", "Обход выключен.", "info");
      }
      break;
    }
    case "sniffer_done":
      app.sniffing = false;
      if (sniffTimer) clearTimeout(sniffTimer);
      app.sniffed = event.domains;
      // Сниффер нашёл домены, которые сайт пытался открыть, — это и есть сбойные.
      // Журнал хранится в daemon, поэтому результаты переживают перезапуск GUI.
      // Последний ответ пачки содержит уже все записи — отдельный опрос здесь
      // мог бы прочитать журнал до окончания записи и показать старый снимок.
      for (const domain of event.domains) void recordFailedDomain(domain, "sniffer");
      // Новые результаты делают старый план неактуальным, но backup живёт в daemon —
      // кнопка отката должна оставаться доступной.
      app.domainPlan = null;
      toast(
        "Сниффер завершил работу",
        event.domains.length
          ? `Найдено доменов: ${event.domains.length}.`
          : "Сбойных доменов не найдено.",
        event.domains.length ? "warning" : "success",
      );
      break;
    case "test_results_ready": {
      const eventRunId = event.test_run_id ?? null;
      const entry: PendingLaunchResults = {
        results: event.results,
        selectedStrategyIds: event.selected_strategy_ids ?? null,
        testRunId: eventRunId,
        quickCheck: event.quick_check === true,
        // Seq присвоен слушателем при получении; обработчик его не меняет,
        // иначе контекст, созданный после получения, унаследовал бы итог.
        receivedSeq: evidence?.receivedSeq ?? ++testResultsReceiptSeq,
      };
      // Дескриптор уже записан при получении; повторная запись здесь только
      // страхует прямой вызов обработчика и дедуплицируется по seq.
      noteLaunchResultsReceived(entry);
      const evidenceEligible = (token: number | null): boolean =>
        !evidence || token === null || evidence.contextTokens.has(token);
      if (
        evidence?.rulesEpoch !== undefined &&
        evidence.rulesEpoch !== rulesEpoch
      ) {
        // Итог получен до смены правил и не переносится в новый манифест,
        // даже если его контекст уже разрешён или заменён более новым.
        invalidateKnownTestRun(eventRunId);
        break;
      }
      const contextByRunId =
        eventRunId === null
          ? null
          : ([...pendingLaunchContexts].find(
              // Только независимый id ответа запуска связывает событие с
              // контекстом для hard-drop: привязанный reconcile id мог
              // назвать внешний прогон. Контекст, созданный после получения
              // события, его итог не наследует.
              (candidate) =>
                !candidate.resolved &&
                evidenceEligible(candidate.token) &&
                candidate.independentTestRunId === eventRunId,
            ) ?? null);
      const context =
        contextByRunId ??
        (currentLaunchContext && evidenceEligible(currentLaunchContext.token)
          ? currentLaunchContext
          : null);
      if (
        evidence &&
        !context &&
        ((currentLaunchContext &&
          !evidenceEligible(currentLaunchContext.token)) ||
          (activeTestSnapshot &&
            !evidenceEligible(activeTestSnapshot.launchToken)))
      ) {
        // Завершённый до нового запуска прогон становится только прежним
        // набором нового теста и не закрывает его testing или ожидание.
        adoptCompletedResults(entry);
        break;
      }
      const hard = context ? hardLaunchInvalidation(context, eventRunId) : null;
      if (
        context &&
        !contextByRunId &&
        launchResultsOwnership(context, entry) === "foreign"
      ) {
        // Доказанно чужой итог не становится pending собственного запуска и
        // не инвалидируется его hard-конфликтом. Исключение — смена правил:
        // итоги старого манифеста в новый не переносим.
        if (hard === "rules") invalidateKnownTestRun(eventRunId);
        else adoptCompletedResults(entry);
        break;
      }
      if (
        hard &&
        (contextByRunId || context?.testRunId === null || eventRunId === null)
      ) {
        // Остановка, античит, отмена и смена правил имеют приоритет над
        // результатами того же или ещё не известного UI прогона.
        invalidateKnownTestRun(eventRunId);
        if (context) context.pendingResults = null;
        pendingLaunchResults = null;
        break;
      }
      const launchingForResults =
        app.launchingTest ||
        Boolean(context && !context.resolved && !context.invokeSettled);
      let decision = classifyTestResults(testBarrier, {
        runId: eventRunId,
        activeRunId: knownActiveRunId(),
        launching: launchingForResults,
        launchEpoch: context?.barrierEpoch ?? null,
      });
      if (
        !hard &&
        context?.accepted &&
        activeTestSnapshot?.launchToken === context.token &&
        (eventRunId === null || context.independentTestRunId === eventRunId)
      ) {
        // Ответ запуска уже доказал принадлежность прогона; барьер дедлайна
        // не должен терять его итоги.
        decision = "accept";
      }
      if (decision === "drop") {
        if (contextByRunId && deferTestResults(entry)) {
          markLaunchInvalidation(contextByRunId, "results");
        }
        break;
      }
      if (decision === "adopt") {
        // Известный чужой прогон завершился во время нашего активного теста:
        // принимаем его итоги как прежние, не закрывая активный прогон и не
        // помечая собственный контекст запуска завершённым.
        adoptCompletedResults(entry);
        break;
      }
      if (decision === "defer") {
        // Неизвестный прогон при барьере не теряем: ближайший подтверждённый
        // снимок статуса переоценит его по id.
        deferTestResults(entry);
        if (contextByRunId) markLaunchInvalidation(contextByRunId, "results");
        break;
      }
      if (decision === "pending-launch") {
        if (context) {
          context.pendingResults = entry;
          markLaunchInvalidation(context, "results");
        } else {
          pendingLaunchResults = entry;
        }
        break;
      }
      if (
        eventRunId === null &&
        knownActiveRunId() !== null &&
        !activeTestSnapshot &&
        !context?.accepted
      ) {
        break;
      }
      if (
        context &&
        (contextByRunId || eventRunId === null || context.testRunId === eventRunId)
      ) {
        markLaunchInvalidation(context, "results");
      }
      pendingLaunchResults = null;
      if (context) context.pendingResults = null;
      // Свежий accept тоже поднимает ревизию напрямую: актуальный чужой
      // deferred сначала становится прежним набором для этого прогона.
      // app.testRunId мог назвать именно этот внешний deferred, поэтому из
      // принятия исключаем только событие и доказанно собственный id.
      const adoptedExternal = adoptCurrentExternalDeferredTestResults([
        eventRunId,
        provenOwnActiveRunId(),
      ]);
      if (adoptedExternal && !activeTestSnapshot && context) {
        context.previousResults = filterResultsByManifest(app.results);
      }
      applyResults(
        entry.results,
        entry.selectedStrategyIds,
        activeTestSnapshot?.previousResults ?? context?.previousResults ?? app.results,
      );
      markTestRunFinished(eventRunId);
      if (
        context &&
        (contextByRunId || eventRunId === null || context.testRunId === eventRunId)
      ) {
        context.resultsApplied = true;
        if (context.invokeSettled) resolveLaunchContext(context);
      }
      clearTestProgress(eventRunId);
      clearTestingUiUnlessLaunching();
      notifyTestResults(entry.results, entry.selectedStrategyIds, entry.quickCheck);
      void refreshStatus(true);
      break;
    }
    case "test_cancelled": {
      const cancelledRunId = event.test_run_id;
      clearTestProgress(cancelledRunId);
      if (finishedTestRunIds.has(cancelledRunId)) break;
      const activeRunId = knownActiveRunId();
      const evidenceEligible = (token: number | null): boolean =>
        !evidence || token === null || evidence.contextTokens.has(token);
      const contextByRunId =
        [...pendingLaunchContexts].find(
          // Только независимый id ответа запуска связывает отмену с контекстом:
          // привязанный reconcile id мог назвать внешний прогон. Запуск,
          // созданный после получения отмены, ею не инвалидируется.
          (candidate) =>
            !candidate.resolved &&
            evidenceEligible(candidate.token) &&
            candidate.independentTestRunId === cancelledRunId,
        ) ?? null;
      const cancelledSnapshot =
        lastConfirmedStatusSnapshot?.status === "testing" &&
        lastConfirmedStatusSnapshot.test_run_id === cancelledRunId
          ? lastConfirmedStatusSnapshot
          : null;
      // Состав, зафиксированный при получении события, важнее пересчёта по
      // текущему снимку: чужая отмена с известным несовпадающим составом не
      // инвалидирует локальный запуск из-за смены снимка в очереди.
      const cancelledSnapshotComposition = selectCancelledSnapshotComposition(
        evidence?.kind === "cancelled"
          ? (evidence.selectedStrategyIds ?? null)
          : null,
        cancelledSnapshot ? snapshotCompositionIds(cancelledSnapshot) : null,
      );
      const hasEligibleLaunchContext = Boolean(
        [...pendingLaunchContexts].some(
          (candidate) =>
            !candidate.resolved && evidenceEligible(candidate.token),
        ) ||
          (activeTestSnapshot &&
            evidenceEligible(activeTestSnapshot.launchToken)),
      );
      const cancelledKnownForeign = Boolean(
        !contextByRunId &&
          currentLaunchContext &&
          ((!evidenceEligible(currentLaunchContext.token) &&
            !hasEligibleLaunchContext) ||
            (evidenceEligible(currentLaunchContext.token) &&
              ((currentLaunchContext.independentTestRunId !== null &&
                currentLaunchContext.independentTestRunId !== cancelledRunId) ||
                (currentLaunchContext.launchCompositionIds &&
                  cancelledSnapshotComposition &&
                  !exactKnownStrategyCompositionMatch(
                    currentLaunchContext.launchCompositionIds,
                    cancelledSnapshotComposition,
                  ))))),
      );
      if (cancelledKnownForeign) {
        // Отмена доказанно внешнего прогона не инвалидирует локальный запуск
        // только потому, что его id ещё не известен: поздний ответ может
        // стартовать уже после освобождения daemon.
        invalidateKnownTestRun(cancelledRunId);
        if (app.testRunId === cancelledRunId && !activeTestSnapshot) {
          clearActiveTestIdentity();
        }
        void refreshStatus(true);
        break;
      }
      const matchingContext =
        contextByRunId ??
        (currentLaunchContext &&
        evidenceEligible(currentLaunchContext.token) &&
        currentLaunchContext.testRunId === null &&
        (app.launchingTest ||
          app.testLaunchUncertain ||
          activeTestSnapshot?.launchToken === currentLaunchContext.token)
          ? currentLaunchContext
          : null);
      const matchesActive = Boolean(
        (activeRunId === cancelledRunId ||
          activeTestSnapshot?.testRunId === cancelledRunId) &&
          (!activeTestSnapshot ||
            evidenceEligible(activeTestSnapshot.launchToken)),
      );
      if (!matchesActive && !matchingContext && activeRunId !== null) {
        invalidateKnownTestRun(cancelledRunId);
        break;
      }
      if (
        !matchesActive &&
        !matchingContext &&
        !app.testing &&
        !app.launchingTest &&
        !daemonReportsTesting()
      ) {
        // Поздняя отмена уже закрытого прогона не должна стирать состояние
        // нового внешнего теста или восстановленные результаты.
        invalidateKnownTestRun(cancelledRunId);
        break;
      }
      invalidateTestLaunch(
        "cancelled",
        cancelledRunId,
        false,
        evidence?.contextTokens ?? null,
      );
      raiseTestResultsBarrier(cancelledRunId, false);
      if (matchingContext) matchingContext.pendingResults = null;
      const newerContextActive = Boolean(
        (currentLaunchContext &&
          !evidenceEligible(currentLaunchContext.token)) ||
          (activeTestSnapshot &&
            !evidenceEligible(activeTestSnapshot.launchToken)),
      );
      if (
        !newerContextActive ||
        pendingLaunchResults?.testRunId === cancelledRunId
      ) {
        pendingLaunchResults = null;
      }
      if (app.launchingTest && matchingContext && !matchingContext.invokeSettled) {
        restoreLaunchPreviousResults(matchingContext);
        if (!activeTestSnapshot) app.testing = false;
      } else if (!newerContextActive) {
        clearTestingUiUnlessLaunching(true);
        if (matchingContext?.invokeSettled) {
          resolveLaunchContext(matchingContext);
        }
      } else if (matchingContext?.invokeSettled) {
        // Отмена старого прогона не гасит UI более нового запуска.
        resolveLaunchContext(matchingContext);
      }
      void refreshStatus(true);
      break;
    }
    case "ui_settings_changed":
      // Трей меняет настройку, когда окно закрыто. Берём свежий конфиг из службы:
      // само событие может быть устаревшим относительно нашей записи.
      // Во время своей записи уже ждём ответа от службы; событие приходит
      // раньше ответа и не должно съесть generation нашей же saveUiSettings.
      if (app.uiSettingsLoaded && !app.uiSettingsBusy) void refreshUiSettings(true);
      break;
    case "telegram_proxy_state_changed": {
      // Событие намеренно без секрета и ссылки: прежний снимок сразу считаем
      // устаревшим и прячем, мутации по нему блокируются до перечитывания.
      // Во время мутации/copy/open перечитывание делает сама операция до
      // возврата результата; в остальных случаях читаем здесь.
      telegramProxyGeneration += 1;
      telegramProxyEventRevision += 1;
      app.telegramProxy = null;
      app.telegramProxyLoaded = false;
      app.telegramProxyStale = true;
      telegramProxyLoadedRevision = -1;
      if (app.telegramProxyBusy || app.telegramProxyActionBusy) {
        telegramProxyRefreshPending = true;
      } else {
        void refreshTelegramProxy();
      }
      break;
    }
    case "dns_guard_spoofed": {
      const wasSpoofed = app.dnsGuardSpoofed;
      // Старый daemon слал это событие только при подмене и без поля
      // spoofed; новый различает true, false и null (неизвестно).
      const spoofed = event.spoofed === undefined ? true : event.spoofed;
      // Unknown-диагностика не затирает прежний доказанный вердикт.
      if (spoofed !== null) {
        app.dnsGuardSpoofed = spoofed;
        app.dnsGuardRecommendDoh = event.recommend_doh ?? null;
      }
      // Чтение, начатое до диагностики, не должно вернуть старый banner.
      dnsGuardStateSeq += 1;
      if (spoofed === true && wasSpoofed !== true) {
        toast(
          "Обнаружена подмена DNS",
          event.recommend_doh === true
            ? "Рекомендуется включить защиту DNS (DoH)."
            : "Проверьте настройки DNS Guard.",
          "warning",
        );
      }
      // Bounded-ожидание: событие уже применено выше, а зависшее чтение
      // состояния не останавливает строгую очередь; поздний ответ отсечёт
      // поколение чтения, если придёт более новое событие.
      await waitBounded(refreshDnsGuardState());
      break;
    }
    case "dns_guard_state_changed": {
      const previousSnapshot = {
        applied: app.dnsGuardApplied,
        state_unknown: app.dnsGuardStateUnknown,
        settings_unknown: app.dnsGuardSettingsUnknown,
        settings_diverged: app.dnsGuardSettingsDiverged,
        backup_unknown: app.dnsGuardBackupUnknown,
        loopback_origin_unknown: app.dnsGuardLoopbackOriginUnknown,
        proxy_health: app.dnsGuardProxyHealth,
      };
      // Событие новее любого уже начатого чтения; затем всё равно
      // перечитываем фактическое состояние у daemon.
      dnsGuardStateSeq += 1;
      app.dnsGuardSettingsRevision += 1;
      app.dnsGuardApplied = event.applied;
      app.dnsGuardStateUnknown =
        typeof event.state_unknown === "boolean" ? event.state_unknown : null;
      app.dnsGuardLoopbackOriginUnknown =
        typeof event.loopback_origin_unknown === "boolean"
          ? event.loopback_origin_unknown
          : null;
      app.dnsGuardBackupUnknown =
        typeof event.backup_unknown === "boolean" ? event.backup_unknown : null;
      app.dnsGuardSettingsUnknown =
        typeof event.settings_unknown === "boolean" ? event.settings_unknown : null;
      app.dnsGuardSettingsDiverged =
        typeof event.settings_diverged === "boolean" ? event.settings_diverged : null;
      app.dnsGuardProxyHealth = dnsProxyHealth(event.proxy_health);
      // Null в событии не отличает unknown-диагностику от сброшенной после
      // restore: прежний вердикт сохраняет до авторитетного снимка, а если
      // перечитывание упадёт, он не превратится в ложный clean.
      if (typeof event.spoofed === "boolean") app.dnsGuardSpoofed = event.spoofed;
      if (typeof event.recommend_doh === "boolean") {
        app.dnsGuardRecommendDoh = event.recommend_doh;
      }
      await waitBounded(refreshDnsGuardState());
      // Чистое решение учитывает не только переход в diverged, но и уже
      // известное расхождение: healthy/applied transition при
      // settings_unknown или сохраняющемся settings_diverged не success.
      const outcome = dnsGuardStateEventOutcome(previousSnapshot, {
        applied: app.dnsGuardApplied,
        state_unknown: app.dnsGuardStateUnknown,
        settings_unknown: app.dnsGuardSettingsUnknown,
        settings_diverged: app.dnsGuardSettingsDiverged,
        backup_unknown: app.dnsGuardBackupUnknown,
        loopback_origin_unknown: app.dnsGuardLoopbackOriginUnknown,
        proxy_health: app.dnsGuardProxyHealth,
      });
      if (outcome.kind !== "none") {
        const body =
          outcome.reason === "unknown"
            ? app.dnsGuardLoopbackOriginUnknown
              ? "Адаптер уже использует loopback DNS, но его происхождение неизвестно."
              : "Состояние DNS Guard не подтверждено и считается включённым fail-closed."
            : outcome.reason === "settings_diverged"
              ? "Файл настроек DNS Guard не описывает живое состояние; обновите форму и повторно примените настройки."
              : outcome.reason === "backup_unknown"
                ? "Исходные статические DNS неизвестны: откат переведёт адаптер на автоматический DNS (DHCP)."
                : outcome.reason === "proxy_warning"
                  ? app.dnsGuardProxyHealth === "degraded"
                    ? "Listener-ы DoH-прокси живы, но пересылка через DoH или шлюз не подтверждена; daemon повторяет проверку."
                    : "Локальный DoH-прокси не обслуживает DNS; daemon пытается восстановить его автоматически."
                  : outcome.reason === "proxy_recovered"
                    ? "Локальный DoH-прокси снова работает."
                    : outcome.reason === "applied"
                      ? "Локальный DoH включён."
                      : outcome.reason === "applied_unhealthy"
                        ? "Локальный DoH включён, но здоровье proxy не подтверждено; успешное состояние не заявляется."
                        : "Локальный DoH выключен.";
        toast("Защита DNS", body, outcome.kind);
      }
      break;
    }
    case "notification":
      toast(event.title, event.body, "info");
      if (event.code === "rules_updated" || (event.code == null && event.title.includes("Правила"))) {
        // Обновление продолжается в фоне при зависшем чтении, но очередь
        // событий не стоит: поколения манифеста, списков и античита не дают
        // позднему ответу примениться поверх более нового.
        const refresh = (async () => {
          await refreshManifest();
          await refreshZapretLists(true);
          // Пока custom_rules == false, daemon обновил список античитов вместе
          // с манифестом — подтягиваем его и в редактор настроек.
          await refreshAnticheat();
        })().catch((e) => console.error("rules refresh failed", e));
        // Evidence не снимается по истечении bounded-ожидания: hard-барьер
        // живёт до фактического завершения refresh манифеста.
        if (evidence) heldDaemonEvidenceCompletions.set(evidence, refresh);
        await waitBounded(refresh, 5_000);
      }
      break;
  }
}

function applyResults(
  results: TestOutcome[],
  selectedStrategyIds: string[] | null = null,
  previousResults: Record<string, TestOutcome> =
    activeTestSnapshot?.previousResults ?? app.results,
): void {
  // Полный тест заменяет набор целиком. При выборочной проверке daemon обычно
  // уже присылает слитый набор, но GUI дополнительно сохраняет итоги
  // невыбранных: если служба перезапустилась, у неё прежнего набора может не
  // быть. Слияние фильтруется текущим манифестом, поэтому удалённые из него
  // стратегии не воскресают. Снимок активного теста здесь не закрываем:
  // это делает вызывающий, который знает принадлежность прогона.
  setTestResults(
    mergeTestResults(
      previousResults,
      results,
      selectedStrategyIds,
      manifestStrategyIds(),
    ),
  );
  testResultsAppliedRevision += 1;
}

function notifyTestResults(
  results: TestOutcome[],
  selectedStrategyIds: string[] | null,
  quickCheck = false,
): void {
  const summary = runResultSummary(
    results,
    selectedStrategyIds,
    manifestStrategyIds(),
  );
  const invalidResults = summary.results.filter((r) => r.invalid_reason).length;
  const invalid = invalidResults + summary.missingIds.length;
  const measured = summary.results.length - invalidResults;
  const passed = summary.results.filter((r) => outcomeIsConfirmed(r)).length;
  const degraded = summary.results.filter((r) => outcomeIsDegraded(r)).length;
  const unconfirmed = summary.results.filter((r) =>
    outcomeIsUnconfirmed(r),
  ).length;
  if (quickCheck) {
    const candidates = summary.results.filter(
      (r) => outcomeIsUnconfirmed(r) && (r.http_ok ?? 0) > 0,
    ).length;
    toast(
      "Быстрая проверка завершена",
      `Кандидатов с успешными пробами в итоговом наборе: ${candidates}. ` +
        "Они не подтверждены полной проверкой, а прежние подтверждённые результаты сохранены. " +
        "Сама быстрая проверка стратегию не переключала: лучшего кандидата можно включить вручную, " +
        "а watchdog продолжит следить за текущей стратегией и при её отказе сможет использовать кандидатов как резерв после подтверждённых и неполно измеренных." +
        (invalid ? ` Не измерено: ${invalid}.` : ""),
      candidates || passed || degraded ? "warning" : "error",
    );
    return;
  }
  if (!measured) {
    toast(
      selectedStrategyIds
        ? "Выборочная проверка не дала достоверного результата"
        : "Тест не дал достоверного результата",
      `Не измерено ${invalid} из ${summary.expectedIds.length} стратегий; о работоспособности вывод делать нельзя.`,
      "warning",
    );
    return;
  }
  toast(
    selectedStrategyIds ? "Выборочная проверка завершена" : "Тест завершен",
    `Подтверждено ${passed} из ${measured} измеренных` +
      (degraded ? `; ${degraded} измерены неполно (degraded)` : "") +
      (unconfirmed
        ? `; ${unconfirmed} не подтверждены полной проверкой и не считаются окончательными провалами`
        : "") +
      (invalid ? `; ещё ${invalid} не измерены` : "") +
      ".",
    passed ? "success" : degraded || unconfirmed ? "warning" : "error",
  );
}

async function guard(
  action: () => Promise<void>,
  success?: string,
  internal = false,
  allowTesting = false,
): Promise<boolean> {
  if (!internal && operationBusy(false, allowTesting)) return false;
  app.busy = true;
  try {
    await action();
    if (success) toast("Готово", success, "success");
    return true;
  } catch (e) {
    toast("Ошибка", String(e), "error");
    return false;
  } finally {
    app.busy = false;
  }
}

/** Возвращает `false`, если запуск не удался: вызывающий не должен продолжать. */
export async function startBypass(id: string, internal = false): Promise<boolean> {
  // Отклонённый guard-ом запуск не должен превращаться в остановку теста.
  if (!internal && operationBusy()) return false;
  invalidateTestLaunch("stop");
  const started = await guard(async () => {
    await api.startBypass(id);
    clearTestingUiUnlessLaunching(true);
    await refreshStatus(true);
  }, "Обход запущен.", internal);
  // Явный запуск единой стратегии синхронизирует переключатель. Фактический
  // режим при этом по-прежнему берётся только из снимка службы.
  if (started && !internal) setDesiredStrategyMode("single");
  return started;
}

/**
 * Запускает адаптивный микс по кандидату из победителей групп либо по
 * сохранённому фактическому составу. Fallback на единую стратегию нет:
 * любой отказ показывается пользователю, а фактический режим после команды
 * берётся только из нового снимка службы. Success показывается только
 * после подтверждения снимком того же состава; принятая, но не
 * подтверждённая команда успехом не называется.
 *
 * `internal` — вызов из openThroughBypass, который уже проверил
 * operationBusy и сам держит openingLink. `preservedSelection` сохраняет
 * фактический состав микса вместо обновления по победителям групп.
 */
export async function startAdaptiveMix(
  internal = false,
  preservedSelection: MixStrategySelection | null = null,
): Promise<boolean> {
  const busyReason = internal ? null : operationBusyReason();
  if (busyReason || app.status === "testing") {
    toast(
      "Адаптивный микс недоступен",
      busyReason ?? "Сначала дождитесь завершения теста.",
      "warning",
    );
    return false;
  }
  if (!app.online || app.status === "offline") {
    toast(
      "Служба недоступна",
      "Запустите службу OTD-Bypass и повторите запуск адаптивного микса.",
      "warning",
    );
    return false;
  }
  if (app.protocolVersion < 19) {
    toast(
      "Нужна служба протокола 19",
      "Адаптивный микс появится после перезапуска OTD-Bypass.exe с новой службой протокола 19.",
      "warning",
    );
    return false;
  }
  const candidate = preservedSelection ?? adaptiveMixCandidate();
  const missing = candidate
    ? missingMixGroups(candidate)
    : adaptiveMixMissingGroups();
  if (!candidate || missing.length) {
    toast(
      "Не хватает стратегии для адаптивного микса",
      `Нет названной стратегии для групп: ${missing.map(mixGroupLabel).join(", ")}. Запустите тест стратегий — он измерит все группы.`,
      "warning",
    );
    return false;
  }

  const sameActualMix = candidateMatchesActualMix(candidate);
  if (sameActualMix && app.status === "running") {
    toast(
      "Адаптивный микс уже активен",
      "Тот же состав уже работает, повторный запуск не нужен.",
      "info",
    );
    return true;
  }
  const resumeSameMix = sameActualMix && app.status === "paused";

  // Только после всех отказов выше запуск вправе инвалидировать тест.
  invalidateTestLaunch("stop");
  let confirmed = false;
  let confirmedAnticheatPause = false;
  const accepted = await guard(
    async () => {
      if (resumeSameMix) {
        await api.resumeBypass();
      } else {
        await api.startMix(candidate);
      }
      clearTestingUiUnlessLaunching(true);
      const refreshed = await refreshStatusConfirmed(3);
      confirmedAnticheatPause =
        app.status === "paused" && app.pauseReason === "anticheat";
      confirmed =
        refreshed &&
        isActualAdaptiveMix() &&
        sameMixSelection(candidate, app.mixSelection) &&
        (app.status === "running" || confirmedAnticheatPause);
    },
    undefined,
    internal,
  );
  if (!accepted) return false;
  if (!confirmed) {
    toast(
      "Состояние микса не подтверждено",
      "Команда принята, но снимок службы пока не подтвердил адаптивный микс с этим составом. Фактический режим оптимистично не изменён; проверьте статус ещё раз.",
      "warning",
    );
    return false;
  }
  toast(
    "Готово",
    resumeSameMix
      ? "Адаптивный микс продолжен."
      : confirmedAnticheatPause
        ? "Адаптивный микс включён, но сейчас на паузе из-за античита."
        : "Адаптивный микс запущен.",
    "success",
  );
  return true;
}

export async function stopBypass(): Promise<boolean> {
  if (app.stoppingTest) return false;
  // Отклонённая из-за busy остановка не инвалидирует прогон заранее: сначала
  // тот же предикат, что применит guard, и только при реально доступной
  // операции — инвалидация и stoppingTest. Иначе reconcile потом точечно
  // отменил бы тест, который пользователь фактически не смог остановить.
  if (operationBusy(false, true)) return false;
  // Stop обязан работать и во время теста: daemon сначала отменяет тест и
  // дожидается его задачи, а уже потом останавливает обход. Явная остановка
  // пользователя остаётся широкой и не заменяется точечной отменой теста.
  invalidateTestLaunch("stop", knownActiveRunId(), true);
  app.stoppingTest = true;
  try {
    const stopped = await guard(
      async () => {
        const stoppedRunIds = knownActiveRunIds();
        await api.stopBypass();
        markExplicitStopResult(true);
        for (const runId of stoppedRunIds) markTestRunFinished(runId);
        pendingLaunchResults = null;
        if (currentLaunchContext) currentLaunchContext.pendingResults = null;
        clearTestingUiUnlessLaunching(true);
        cleanupInvalidatedLaunchUi();
        await refreshStatus(true);
      },
      "Обход остановлен.",
      false,
      true,
    );
    if (!stopped) markExplicitStopResult(false);
    return stopped;
  } finally {
    app.stoppingTest = false;
  }
}

/** Явная остановка теста с экрана теста. Обход при этом тоже выключается. */
export async function cancelTest(): Promise<boolean> {
  if (app.stoppingTest) return false;
  // Отклонённая из-за busy остановка не инвалидирует прогон заранее: сначала
  // тот же предикат, что применит guard, и только при реально доступной
  // операции — инвалидация. Иначе reconcile потом точечно отменил бы тест,
  // который пользователь фактически не смог остановить.
  if (operationBusy(false, true)) return false;
  // Кнопка на экране теста явно останавливает и тест, и обход, поэтому её
  // семантика шире точечной отмены одного прогона.
  invalidateTestLaunch("stop", knownActiveRunId(), true);
  app.stoppingTest = true;
  try {
    const stopped = await guard(
      async () => {
        const stoppedRunIds = knownActiveRunIds();
        await api.stopBypass();
        markExplicitStopResult(true);
        for (const runId of stoppedRunIds) markTestRunFinished(runId);
        pendingLaunchResults = null;
        if (currentLaunchContext) currentLaunchContext.pendingResults = null;
        clearTestingUiUnlessLaunching(true);
        cleanupInvalidatedLaunchUi();
        await refreshStatus(true);
      },
      "Тест остановлен. Обход тоже выключен.",
      false,
      true,
    );
    if (!stopped) markExplicitStopResult(false);
    return stopped;
  } finally {
    app.stoppingTest = false;
  }
}

export async function pauseBypass(): Promise<void> {
  // Пауза, отклонённая из-за идущего теста или запуска, не превращается в
  // полную остановку обхода.
  if (operationBusy()) {
    toast("Пауза недоступна", "Сначала дождитесь завершения теста или остановите его.", "warning");
    return;
  }
  invalidateTestLaunch("stop");
  await guard(async () => {
    await api.pauseBypass();
    clearTestingUiUnlessLaunching(true);
    await refreshStatus();
  });
}

export async function resumeBypass(): Promise<void> {
  await guard(async () => {
    await api.resumeBypass();
    await refreshStatus();
  });
}

export async function toggleBypass(): Promise<void> {
  if (app.status === "running" || daemonReportsTesting()) {
    await stopBypass();
  } else if (app.status === "paused") {
    await resumeBypass();
  } else if (app.desiredStrategyMode === "adaptive_mix") {
    // Желаемый микс не заменяется единой стратегией даже при неполном
    // составе или старой службе: startAdaptiveMix честно покажет отказ.
    await startAdaptiveMix();
  } else {
    // Включение с Home использует тот же единый вердикт, что рекомендация:
    // провайдерская стратегия не запускается поверх confirmed/degraded и не
    // рекомендуется, если все измеренные стратегии failed/invalid.
    // Неподтверждённый кандидат попадает сюда только с успешными пробами и
    // с оговоркой в тексте вердикта.
    const recommended = strategyVerdict()?.strategy ?? null;
    if (!recommended) {
      toast(
        "Нет подтверждённой стратегии",
        app.manifest?.strategies?.length
          ? "Измеренные стратегии не дали подтверждённого результата; запустите тест или выберите стратегию вручную."
          : "Манифест еще не загружен.",
        "error",
      );
      return;
    }
    await startBypass(recommended.id);
  }
}

function daemonReportsTesting(): boolean {
  return (app.status as UiStatus) === "testing";
}

function isInvalidatedRunId(runId: number | null): boolean {
  return (
    runId !== null &&
    (finishedTestRunIds.has(runId) || isTestRunInvalidated(testBarrier, runId))
  );
}

function takeOwnLaunchResults(
  context: TestLaunchContext,
  runId: number | null,
): PendingLaunchResults | null {
  // runId вызывающего учитываем только если это независимый id ответа
  // запуска. Status/reconcile id не даёт забирать deferred внешнего прогона;
  // доказанно чужой pending (другой независимый id, известный владелец или
  // известный несовпадающий состав) собственным не становится.
  const independentRunId =
    runId !== null && runId === context.independentTestRunId
      ? runId
      : context.independentTestRunId;
  const usable = (entry: PendingLaunchResults): boolean =>
    entry.receivedSeq > context.resultsReceiptSeqAtLaunch &&
    launchResultsOwnership(context, entry) !== "foreign" &&
    (independentRunId === null ||
      entry.testRunId === null ||
      entry.testRunId === independentRunId);
  const pending = context.pendingResults;
  if (pending && usable(pending)) {
    context.pendingResults = null;
    return pending;
  }
  if (!pending && pendingLaunchResults && usable(pendingLaunchResults)) {
    return takePendingLaunchResults();
  }
  if (independentRunId !== null) {
    const deferred = deferredTestResults.find(
      (entry) => entry.testRunId === independentRunId,
    );
    if (deferred) {
      removeDeferredTestResults(independentRunId);
      return deferred;
    }
  }
  return null;
}

/**
 * Применяет завершённые итоги как прежние для уже идущего теста.
 *
 * Внешний прогон мог завершиться, пока команда нашего запуска была в полёте:
 * его итоги не должны пропасть из-за снимка прежних результатов, снятого до
 * их прихода. Если тест уже идёт, обновляем именно его прежний набор и
 * промежуточный вид, а не заменяем идущий прогон чужим.
 */
function adoptCompletedResults(entry: PendingLaunchResults): void {
  if (isInvalidatedRunId(entry.testRunId)) return;
  // Ревизию захватываем до принятия: отложенный чужой итог, актуальный до
  // этого принятия (pending в handleStartedLaunch, cancelLateLaunch и
  // похожих путях перед processDeferredTestResults), не должен стать
  // устаревшим только из-за порядка обработки завершённых прогонов.
  const revisionBeforeAdoption = testResultsAppliedRevision;
  // Для выборочного активного теста итоги вне выбранного набора обновляются
  // сразу, а итоги выбранных стратегий живут в снимке прежних результатов:
  // отмена нашего теста восстановит актуальные чужие итоги, успешное
  // завершение supersede-нет выбранные стратегии своими свежими.
  const adopted = adoptCompletedTestResults(
    activeTestSnapshot?.previousResults ?? app.results,
    entry.results,
    entry.selectedStrategyIds,
    activeTestSnapshot ? activeTestSnapshot.selectedStrategyIds : undefined,
    manifestStrategyIds(),
  );
  if (activeTestSnapshot) {
    activeTestSnapshot.previousResults = adopted.previousResults;
    const context = findLaunchContext(activeTestSnapshot.launchToken);
    if (context) context.previousResults = adopted.previousResults;
    setTestResults(filterResultsByManifest(adopted.interimResults));
    if (context) {
      context.interimResults = adopted.interimResults;
      context.interimRevision = testResultsRevision;
    }
  } else {
    setTestResults(adopted.previousResults);
  }
  testResultsAppliedRevision += 1;
  markTestRunFinished(entry.testRunId);
  // Переносим ревизию оставшихся актуальных отложенных записей через это
  // принятие. Уже устаревшие по ревизии записи carry не трогает,
  // инвалидированные прогоны и итоги старых правил не воскресаем.
  carryDeferredAppliedRevision(
    deferredTestResults.filter(
      (deferred) =>
        deferred.barrierEpoch >= testBarrier.deferredCutoffEpoch &&
        !isInvalidatedRunId(deferred.testRunId),
    ),
    revisionBeforeAdoption,
    testResultsAppliedRevision,
  );
  notifyTestResults(entry.results, entry.selectedStrategyIds, entry.quickCheck);
}

/**
 * Принимает актуальные внешние deferred как прежние перед прямым применением
 * результатов собственного прогона. Без этого applyResults поднял бы ревизию,
 * а следующий processDeferredTestResults удалил бы чужой завершённый итог как
 * устаревший, хотя он должен сохраниться для невыбранных стратегий.
 */
function adoptCurrentExternalDeferredTestResults(
  excludedRunIds: Array<number | null>,
): number {
  const externalDeferred = selectCurrentExternalDeferredTestResults(
    deferredTestResults,
    {
      excludedRunIds,
      appliedRevision: testResultsAppliedRevision,
      deferredCutoffEpoch: testBarrier.deferredCutoffEpoch,
      isInvalidatedRunId,
    },
  );
  const adoptable = externalDeferred.filter(
    (entry) => !deferredEntryBlocked(entry),
  );
  for (const entry of adoptable) adoptCompletedResults(entry);
  return adoptable.length;
}

function applyOwnLaunchResults(
  context: TestLaunchContext,
  entry: PendingLaunchResults,
  runId: number | null,
): void {
  const finishedRunId = runId ?? entry.testRunId;
  if (activeTestSnapshot && activeTestSnapshot.launchToken !== context.token) {
    // Снимком владеет более новый тест: завершённые итоги становятся только
    // его прежним набором, testing и идентичность не трогаем.
    adoptCompletedResults(entry);
    context.resultsApplied = true;
    context.pendingResults = null;
    clearTestPendingForLaunchContext(context);
    resolveLaunchContext(context);
    void refreshStatus(true);
    return;
  }
  const snapshotIsContext = activeTestSnapshot?.launchToken === context.token;
  const confirmedSnapshot = lastConfirmedStatusSnapshot;
  const clearTesting = shouldClearTestingAfterLaunchClosure({
    newerTestActive: isNewerTestActive(context, finishedRunId, context.token),
    activeSnapshotBelongsToOtherContext: false,
    confirmedSnapshotTesting: confirmedSnapshot?.status === "testing",
    confirmedSnapshotRunId: confirmedSnapshot?.test_run_id ?? null,
    closingRunId: finishedRunId,
    confirmedSnapshotInvalidated: isInvalidatedRunId(
      confirmedSnapshot?.test_run_id ?? null,
    ),
    confirmedSnapshotCompositionKnownMatch: confirmedSnapshot
      ? exactKnownStrategyCompositionMatch(
          context.launchCompositionIds,
          snapshotCompositionIds(confirmedSnapshot),
        )
      : false,
    confirmedSnapshotBelongsToClosingContext:
      snapshotIsContext || currentLaunchContext === context,
  });
  if (snapshotIsContext && activeTestSnapshot) {
    activeTestSnapshot.testRunId = finishedRunId;
  }
  // Ошибка запуска может применить собственные итоги без handleStartedLaunch:
  // актуальный внешний deferred сначала принимаем как прежний набор, иначе
  // рост ревизии сделает его устаревшим до следующего снимка статуса.
  const adoptedExternal = adoptCurrentExternalDeferredTestResults([
    finishedRunId,
    entry.testRunId,
    context.testRunId,
    activeTestSnapshot?.testRunId ?? null,
  ]);
  if (adoptedExternal && !snapshotIsContext && !context.uiRestored) {
    // Явный previous для выборочного слияния обязан включать принятый R2:
    // без снимка этого контекста он живёт в видимом наборе или в снимке
    // прежних результатов активного теста.
    context.previousResults = filterResultsByManifest(
      activeTestSnapshot?.previousResults ?? app.results,
    );
  }
  applyResults(
    entry.results,
    entry.selectedStrategyIds,
    snapshotIsContext && activeTestSnapshot
      ? activeTestSnapshot.previousResults
      : context.uiRestored
        ? filterResultsByManifest(app.results)
        : context.previousResults,
  );
  markTestRunFinished(finishedRunId);
  if (snapshotIsContext) finishActiveTestResults();
  else if (app.testRunId === finishedRunId) clearActiveTestIdentity();
  context.resultsApplied = true;
  context.testRunId = finishedRunId;
  context.pendingResults = null;
  clearTestPendingForLaunchContext(context);
  if (clearTesting) {
    app.testing = false;
  } else if (confirmedSnapshot?.status === "testing") {
    // Чужой, более новый или сомнительный testing не гасим: сохраняем его
    // идентичность и переоцениваем свежим снимком ниже.
    app.testRunId = confirmedSnapshot.test_run_id ?? null;
    app.testingStrategyIds = confirmedSnapshot.testing_strategy_ids?.length
      ? [...confirmedSnapshot.testing_strategy_ids]
      : null;
    app.testing = true;
  }
  resolveLaunchContext(context);
  notifyTestResults(entry.results, entry.selectedStrategyIds, entry.quickCheck);
  void refreshStatus(true);
}

function isNewerTestActive(
  context: TestLaunchContext,
  startedRunId: number | null,
  launchToken: number,
): boolean {
  const snapshotIsContext = activeTestSnapshot?.launchToken === context.token;
  if (activeTestSnapshot && !snapshotIsContext) return true;
  if (app.launchingTest && launchToken !== activeTestLaunchToken) return true;
  if (
    currentLaunchContext &&
    currentLaunchContext !== context &&
    !currentLaunchContext.resolved &&
    (app.launchingTest || app.testing || app.testLaunchUncertain)
  ) {
    return true;
  }
  const snapshot = lastConfirmedStatusSnapshot;
  if (!snapshotIsContext && snapshot?.status === 'testing') {
    const statusRunId = snapshot.test_run_id ?? null;
    if (statusRunId !== null && startedRunId !== null && statusRunId !== startedRunId) {
      return true;
    }
    if (statusRunId === null && !statusSnapshotMatchesLaunch(context, snapshot)) {
      return true;
    }
  }
  return false;
}

function adoptPendingResultsForSupersededLaunch(
  context: TestLaunchContext,
  snapshot: StatusSnapshot | null,
): ReturnType<typeof classifyPendingResultsForSupersededLaunch> | null {
  const pending = context.pendingResults;
  context.pendingResults = null;
  const disposition = classifyPendingResultsForSupersededLaunch(pending, {
    excludedRunIds: buildSupersededLaunchExcludedRunIds({
      snapshotTesting: snapshot?.status === "testing",
      snapshotRunId: snapshot?.test_run_id ?? null,
      // Привязанный reconcile id не делает текущий внешний прогон своим.
      contextRunId: context.independentTestRunId,
      activeSnapshot: activeTestSnapshot
        ? {
            runId: activeTestSnapshot.testRunId,
            belongsToContext: activeTestSnapshot.launchToken === context.token,
          }
        : null,
      currentContext: currentLaunchContext
        ? {
            runId: currentLaunchContext.testRunId,
            isContext: currentLaunchContext === context,
          }
        : null,
      appRunId: app.testRunId,
    }),
    contextRunId: context.testRunId,
    independentContextRunId: context.independentTestRunId,
    knownForeignRunIds: knownForeignRunIdsForContext(context),
    contextCompositionIds: context.launchCompositionIds,
    contextSelectedStrategyIds: context.selectedStrategyIds,
    manifestStrategyIds: manifestStrategyIds(),
    rulesCurrent: rulesEpoch === context.rulesEpoch,
    isInvalidatedRunId,
  });
  if (disposition.action === "defer") {
    // Pending мог оказаться итогом более нового теста: за старый его не
    // принимаем и не теряем, а откладываем до переоценки по статусу.
    deferTestResults(disposition.pending);
    return null;
  }
  if (disposition.action !== "adopt") return null;
  // Существующий механизм чужих завершённых итогов обновляет прежний набор
  // активного теста, но не идентичность его снимка, ожидание или testing.
  adoptCompletedResults(disposition.pending);
  return disposition;
}

/**
 * Разрешает только старый контекст, когда снимком и ожиданием уже владеет
 * более новый тест. Результаты по statusRunId нового теста не забираются:
 * принимается лишь pending, хранящийся в старом контексте, после чего
 * deferred переоцениваются по снимку и статус перечитывается.
 */
function resolveSupersededLaunchContext(
  context: TestLaunchContext,
  snapshot: StatusSnapshot | null,
  onlyIfOwnPendingAdopted = false,
): boolean {
  if (deferLaunchForUnprocessedDaemonEvidence(context)) return true;
  const adoptedPending = adoptPendingResultsForSupersededLaunch(
    context,
    snapshot,
  );
  // Таймаут invoke не отменяет: чужой завершённый pending не доказывает,
  // что старый запуск уже не стартует поздно, поэтому в этом режиме
  // контекст разрешает только собственный pending.
  if (!shouldResolveSupersededLaunch(adoptedPending, onlyIfOwnPendingAdopted)) {
    return false;
  }
  resolveLaunchContext(context);
  if (snapshot) processDeferredTestResults(snapshot);
  void refreshStatus(true);
  return true;
}

function launchConflict(
  context: TestLaunchContext,
  startedRunId: number | null,
): boolean {
  return Boolean(
    hardLaunchInvalidation(context, startedRunId) ||
      isInvalidatedRunId(startedRunId) ||
      destructiveOperationEpoch !== context.destructiveEpoch ||
      rulesEpoch !== context.rulesEpoch ||
      activeDestructiveOperations > 0,
  );
}

/**
 * Поздний ответ запуска не воскрешает тест поверх остановки, античита,
 * отмены, разрушающей операции или более нового теста. Завершившийся внешний
 * прогон сохраняется, а именно этот прогон отменяется точечно. Без id
 * отменяется только запуск, принятый daemon по успешному ответу и подтверждённый
 * свежим снимком после ответа при связи с контекстом; ошибка запуска и одно
 * совпадение состава владение текущим прогоном не доказывают.
 */
async function cancelLateLaunch(
  context: TestLaunchContext,
  startedRunId: number | null,
  launchToken: number,
  launchAccepted = false,
): Promise<void> {
  // Уже полученный итог или отмена обрабатываются раньше разрешения
  // контекста: иначе инвалидация независимого id потеряла бы итог, а
  // отмена без id могла закрыть следующий внешний прогон.
  if (
    contextHasUnprocessedResults(context) ||
    contextHasUnprocessedCancellation(context) ||
    (hasGlobalUnprocessedHardInvalidation() &&
      !recordedHardLaunchInvalidation(context, startedRunId))
  ) {
    deferLaunchForUnprocessedDaemonEvidence(context, launchToken);
    return;
  }
  const hard = hardLaunchInvalidation(context, startedRunId);
  let newer = isNewerTestActive(context, startedRunId, launchToken);
  const ownResults = takeOwnLaunchResults(context, startedRunId);
  if (!hard && ownResults && !isInvalidatedRunId(ownResults.testRunId)) {
    adoptCompletedResults(ownResults);
    clearTestPendingForLaunchContext(context);
    resolveLaunchContext(context);
    void refreshStatus(true);
    return;
  }
  if (ownResults) {
    // Инвалидируем только доказанно свой итог. Неотличимый pending при hard
    // мог быть внешним завершённым прогоном: сохраняем его как прежний, а не
    // стираем по ошибке, таймауту или привязанному id.
    if (launchResultsOwnership(context, ownResults) === "own") {
      invalidateKnownTestRun(ownResults.testRunId);
    } else if (rulesEpoch === context.rulesEpoch && !isInvalidatedRunId(ownResults.testRunId)) {
      adoptCompletedResults(ownResults);
    }
  }
  const pending = context.pendingResults;
  context.pendingResults = null;
  if (
    pending &&
    pending.testRunId !== startedRunId &&
    rulesEpoch === context.rulesEpoch &&
    !isInvalidatedRunId(pending.testRunId)
  ) {
    adoptCompletedResults(pending);
  }
  if (startedRunId !== null) {
    invalidateKnownTestRun(startedRunId);
    await cancelTestRunTargeted(startedRunId);
    newer = isNewerTestActive(context, startedRunId, launchToken);
  } else if (
    launchAccepted &&
    context.invokeSettled &&
    !newer &&
    !ownResults &&
    launchToken === activeTestLaunchToken &&
    (activeTestSnapshot?.launchToken === context.token ||
      currentLaunchContext === context)
  ) {
    // Снимок запрашиваем уже после успешного ответа запуска: прежний снимок
    // мог показывать внешний прогон того же состава до принятия команды.
    // После refresh все связи и guard более нового теста проверяем заново,
    // потому что сам снимок мог изменить active snapshot и текущий контекст.
    const confirmed = await refreshStatusConfirmedBounded(3, 3_000);
    const snapshot = confirmed && app.online ? lastConfirmedStatusSnapshot : null;
    newer = isNewerTestActive(context, startedRunId, launchToken);
    if (contextHasUnprocessedDaemonEvidence(context)) {
      // Hard-событие или терминальное событие во время refresh не
      // используется для отмены снимка до обработки и записи инвалидации.
      deferLaunchForUnprocessedDaemonEvidence(context, launchToken);
      return;
    }
    // Дескрипторы контекста фиксируют pending, deferred, hard-drop и итоги,
    // принятые или отброшенные во время этого refresh, даже если самих
    // записей уже нет. Id, привязанный reconcile во время refresh, в
    // доказательство владения не входит.
    const resultsReceived =
      context.resultsApplied ||
      contextOwnOrIndistinguishableResultsReceived(context, [pending]) ||
      contextHasUnprocessedCancellation(context);
    if (
      snapshot &&
      canCancelLateLaunchWithoutRunId({
        startedRunId,
        launchAccepted,
        invokeSettled: context.invokeSettled,
        freshSnapshotAfterLaunchResponse: true,
        snapshotTesting: snapshot.status === 'testing',
        launchCompositionIds: context.launchCompositionIds,
        snapshotCompositionIds: snapshotCompositionIds(snapshot),
        snapshotInvalidated: isInvalidatedRunId(snapshot.test_run_id ?? null),
        newerTestActive: newer,
        ownOrIndistinguishableResultsReceived: resultsReceived,
        knownForeignRunIds: knownForeignRunIdsForContext(context),
        launchTokenIsActive: launchToken === activeTestLaunchToken,
        activeSnapshotBelongsToContext:
          activeTestSnapshot?.launchToken === context.token,
        currentContextIsContext: currentLaunchContext === context,
        contextRunId: context.testRunId,
        snapshotRunId: snapshot.test_run_id ?? null,
      })
    ) {
      // Свежий снимок мог сообщить id текущего прогона даже при ответе без id:
      // тогда отменяем именно его, а не текущий прогон вслепую по null.
      const snapshotRunId = snapshot.test_run_id ?? null;
      if (snapshotRunId !== null) invalidateKnownTestRun(snapshotRunId);
      await cancelTestRunTargeted(snapshotRunId);
    }
  }
  if (contextHasUnprocessedDaemonEvidence(context)) {
    // Событие могло прийти во время refresh или точечной отмены: контекст
    // не разрешаем до его обработки, монитор переоценит снимок после очереди.
    deferLaunchForUnprocessedDaemonEvidence(context, launchToken);
    return;
  }
  if (!newer) restoreLaunchWithoutExtinguishingExternal(context, startedRunId);
  clearTestPendingForLaunchContext(context);
  resolveLaunchContext(context);
  if (launchToken === activeTestLaunchToken) app.launchingTest = false;
  if (lastConfirmedStatusSnapshot) processDeferredTestResults(lastConfirmedStatusSnapshot);
  void refreshStatus(true);
}

async function handleStartedLaunch(
  context: TestLaunchContext,
  started: Awaited<ReturnType<typeof api.testStrategies>>,
  launchToken: number,
  launchToastBody: string,
): Promise<void> {
  const invokeFlags = launchInvokeOutcomeFlags("success");
  context.invokeWaitEnded = invokeFlags.invokeWaitEnded;
  context.invokeSettled = invokeFlags.invokeSettled;
  const startedRunId = started.test_run_id;
  if (startedRunId !== null) {
    context.independentTestRunId = startedRunId;
    context.testRunId = startedRunId;
  }
  if (started.selected_strategy_ids?.length) {
    context.launchCompositionIds = [...new Set(started.selected_strategy_ids)];
  }
  const appliedRunId = context.resultsApplied ? context.testRunId : null;
  if (
    context.resultsApplied &&
    (appliedRunId === null || startedRunId === null || appliedRunId === startedRunId)
  ) {
    markTestRunFinished(startedRunId);
    context.pendingResults = null;
    clearTestPendingForLaunchContext(context);
    resolveLaunchContext(context);
    void refreshStatus(true);
    return;
  }
  if (context.resultsApplied) {
    // Применились итоги другого прогона: для этого запуска они теперь прежние.
    context.resultsApplied = false;
    context.previousResults = filterResultsByManifest(app.results);
    context.uiRestored = false;
  }
  if (
    launchConflict(context, startedRunId) ||
    isNewerTestActive(context, startedRunId, launchToken)
  ) {
    await cancelLateLaunch(context, startedRunId, launchToken, true);
    return;
  }
  const ownResults = takeOwnLaunchResults(context, startedRunId);
  const pending = context.pendingResults;
  context.pendingResults = null;
  if (pending && !isInvalidatedRunId(pending.testRunId)) adoptCompletedResults(pending);
  adoptCurrentExternalDeferredTestResults([startedRunId]);
  if (contextHasUnprocessedDaemonEvidence(context)) {
    if (ownResults && !context.pendingResults) {
      context.pendingResults = ownResults;
    }
    deferLaunchForUnprocessedDaemonEvidence(context, launchToken);
    return;
  }
  if (ownResults) {
    applyOwnLaunchResults(context, ownResults, startedRunId);
    return;
  }
  const lateDetached =
    context.uiRestored || context.uncertain || launchToken !== activeTestLaunchToken;
  if (lateDetached) {
    const confirmed = await refreshStatusConfirmedBounded(3, 3_000);
    if (
      launchConflict(context, startedRunId) ||
      isNewerTestActive(context, startedRunId, launchToken)
    ) {
      await cancelLateLaunch(context, startedRunId, launchToken, true);
      return;
    }
    const lateOwnResults = takeOwnLaunchResults(context, startedRunId);
    if (contextHasUnprocessedDaemonEvidence(context)) {
      if (lateOwnResults && !context.pendingResults) {
        context.pendingResults = lateOwnResults;
      }
      deferLaunchForUnprocessedDaemonEvidence(context, launchToken);
      return;
    }
    if (lateOwnResults) {
      applyOwnLaunchResults(context, lateOwnResults, startedRunId);
      return;
    }
    const snapshot = confirmed && app.online ? lastConfirmedStatusSnapshot : null;
    if (contextHasUnprocessedDaemonEvidence(context)) {
      // Событие могло прийти во время refresh: detached-снимок не принимаем
      // и контекст не разрешаем до обработки очереди.
      if (snapshot?.status === "testing") {
        restoreLaunchAndKeepExternalTesting(context, snapshot);
      }
      deferLaunchForUnprocessedDaemonEvidence(context, launchToken);
      return;
    }
    // Detached late success: известный id снимка при ответе без id принимаем
    // только при известном совпавшем составе и отсутствии собственных или
    // неотличимых итогов. Внешний снимок сохраняем, при сомнении не принимаем
    // его и не перевооружаем ожидание поверх него.
    const detachedDecision = classifyDetachedLaunchSnapshot({
      snapshotConfirmed: Boolean(snapshot),
      snapshotTesting: snapshot?.status === 'testing',
      startedRunId,
      independentRunId: context.independentTestRunId,
      snapshotRunId: snapshot?.test_run_id ?? null,
      launchCompositionIds: context.launchCompositionIds,
      snapshotCompositionIds: snapshot ? snapshotCompositionIds(snapshot) : null,
      ownOrIndistinguishableResultsReceived:
        context.resultsApplied ||
        contextOwnOrIndistinguishableResultsReceived(context) ||
        contextHasUnprocessedCancellation(context),
      newerTestActive: isNewerTestActive(context, startedRunId, launchToken),
      snapshotInvalidated: isInvalidatedRunId(snapshot?.test_run_id ?? null),
      freshSnapshot: Boolean(snapshot),
      contextLinked: true,
      knownForeignRunIds: knownForeignRunIdsForContext(context),
    });
    if (detachedDecision === "keep-external" && snapshot) {
      if (startedRunId !== null) {
        await cancelLateLaunch(context, startedRunId, launchToken, true);
      } else {
        restoreLaunchAndKeepExternalTesting(context, snapshot);
        clearTestPendingForLaunchContext(context);
        resolveLaunchContext(context);
        if (launchToken === activeTestLaunchToken) app.launchingTest = false;
        processDeferredTestResults(snapshot);
        void refreshStatus(true);
      }
      return;
    }
    if (detachedDecision === "uncertain") {
      if (snapshot?.status === 'testing') {
        restoreLaunchAndKeepExternalTesting(context, snapshot);
      }
      context.uncertain = true;
      context.uncertainSince = Date.now();
      context.uncertainUntil = context.uncertainSince + 30_000;
      syncTestLaunchUncertain();
      clearTestPendingForLaunchContext(context);
      if (launchToken === activeTestLaunchToken) app.launchingTest = false;
      void monitorUncertainLaunch(context);
      return;
    }
    if (detachedDecision === "not-testing" && snapshot) {
      restoreLaunchPreviousResults(context);
      if (!activeTestSnapshot) app.testing = false;
      clearTestPendingForLaunchContext(context);
      resolveLaunchContext(context);
      if (launchToken === activeTestLaunchToken) app.launchingTest = false;
      processDeferredTestResults(snapshot);
      toast(
        'Тест не подтвердился',
        'Служба подтвердила запуск, но тест уже не идёт; прежние результаты восстановлены.',
        'warning',
      );
      void refreshStatus(true);
      return;
    }
  }
  const wasAccepted = context.accepted;
  const acceptedSelectedIds = started.selected_strategy_ids ?? context.selectedStrategyIds;
  context.selectedStrategyIds = acceptedSelectedIds ? [...acceptedSelectedIds] : null;
  context.accepted = true;
  context.uncertain = false;
  syncTestLaunchUncertain();
  if (startedRunId !== null && confirmTestRun(testBarrier, startedRunId)) {
    context.confirmedBarrierEpoch = testBarrier.epoch;
  }
  const selectedIdsForInterim = context.selectedStrategyIds;
  const snapshotIsContext = activeTestSnapshot?.launchToken === context.token;
  if (!snapshotIsContext) {
    const basePrevious = filterResultsByManifest(app.results);
    context.previousResults = basePrevious;
    context.interimResults = selectedIdsForInterim
      ? Object.fromEntries(
          Object.entries(basePrevious).filter(([id]) => !selectedIdsForInterim.includes(id)),
        )
      : {};
    activeTestSnapshot = {
      previousResults: context.previousResults,
      selectedStrategyIds: context.selectedStrategyIds,
      testRunId: startedRunId,
      launchToken: context.token,
      barrierEpoch: testBarrier.epoch,
    };
    setTestResults(filterResultsByManifest(context.interimResults));
    context.interimRevision = testResultsRevision;
    context.uiRestored = false;
  } else if (activeTestSnapshot) {
    activeTestSnapshot.testRunId = startedRunId;
    activeTestSnapshot.selectedStrategyIds = context.selectedStrategyIds;
    activeTestSnapshot.barrierEpoch = testBarrier.epoch;
    activeTestSnapshot.previousResults = context.previousResults;
    context.interimResults = selectedIdsForInterim
      ? Object.fromEntries(
          Object.entries(context.previousResults).filter(
            ([id]) => !selectedIdsForInterim.includes(id),
          ),
        )
      : {};
    setTestResults(filterResultsByManifest(context.interimResults));
    context.interimRevision = testResultsRevision;
  }
  app.testRunId = startedRunId;
  app.testingStrategyIds = context.selectedStrategyIds
    ? [...context.selectedStrategyIds]
    : (manifestStrategyIds() ?? app.testingStrategyIds);
  app.testing = true;
  testPending = true;
  testPendingAwaitingDaemon = true;
  testPendingOwnerToken = context.token;
  testPendingSawOffline = false;
  armTestPendingDeadline(true);
  statusGeneration++;
  void refreshStatus(true);
  if (!wasAccepted) toast('Тест запущен', launchToastBody, 'info');
}

function restoreLaunchAndKeepExternalTesting(
  context: TestLaunchContext,
  snapshot: StatusSnapshot,
): void {
  // Более новый локальный тест владеет снимком и промежуточными итогами:
  // старый контекст его не перезаписывает и идентичность не меняет.
  if (
    activeTestSnapshot &&
    activeTestSnapshot.launchToken !== context.token
  ) {
    context.uiRestored = true;
    return;
  }
  if (
    activeTestSnapshot?.launchToken === context.token ||
    testResultsRevision === context.interimRevision
  ) {
    setTestResults(filterResultsByManifest(context.previousResults));
  }
  if (activeTestSnapshot?.launchToken === context.token) {
    activeTestSnapshot = null;
  }
  app.testRunId = snapshot.test_run_id ?? null;
  app.testingStrategyIds = snapshot.testing_strategy_ids?.length
    ? [...snapshot.testing_strategy_ids]
    : null;
  app.testing = true;
  context.uiRestored = true;
}

async function handleLaunchError(
  context: TestLaunchContext,
  error: unknown,
  launchToken: number,
): Promise<void> {
  const launchTimeout = api.isLaunchTimeout(error);
  const invokeFlags = launchInvokeOutcomeFlags(
    launchTimeout ? "timeout" : "error",
  );
  context.invokeWaitEnded = invokeFlags.invokeWaitEnded;
  // Таймаут завершает только ожидание UI. Invoke не отменён, поэтому
  // контекст сохраняется для монитора позднего старта и точечного закрытия
  // по stop, anticheat, rules и destructive-конфликту.
  if (invokeFlags.invokeSettled) context.invokeSettled = true;
  if (context.resultsApplied && !launchTimeout) {
    context.pendingResults = null;
    clearTestPendingForLaunchContext(context);
    resolveLaunchContext(context);
    void refreshStatus(true);
    return;
  }
  if (api.isLaunchTimeout(error)) {
    if (isNewerTestActive(context, context.independentTestRunId, launchToken)) {
      // Более новый тест уже владеет ожиданием и снимком: старый таймаут не
      // очищает его pending и не выставляет testing. Собственный
      // завершённый pending принимаем как чужой; иначе контекст остаётся
      // только для монитора позднего старта и его точечной отмены при
      // конфликте, потому что таймаут invoke не отменяет. Своё ожидание при
      // внешнем более новом тесте закрываем по токену; ожидание более нового
      // локального запуска helper не трогает.
      clearTestPendingForLaunchContext(context);
      if (
        resolveSupersededLaunchContext(
          context,
          lastConfirmedStatusSnapshot,
          true,
        )
      ) {
        return;
      }
      context.uncertain = true;
      context.uncertainSince = Date.now();
      context.uncertainUntil = context.uncertainSince + 30_000;
      syncTestLaunchUncertain();
      void monitorUncertainLaunch(context);
      return;
    }
    // Таймаут не отменяет invoke: запуск неопределённый до подтверждённого
    // отсутствия теста или конца grace-периода. Монитор точечно отменит
    // поздно стартовавший прогон при остановке, античите или конфликте.
    context.uncertain = true;
    context.uncertainSince = Date.now();
    context.uncertainUntil = context.uncertainSince + 30_000;
    syncTestLaunchUncertain();
    clearTestPendingForLaunchContext(context);
    if (
      hardLaunchInvalidation(context, context.independentTestRunId) ||
      context.resultsApplied
    ) {
      restoreLaunchPreviousResults(context);
      if (!activeTestSnapshot) app.testing = false;
    } else {
      app.testing = true;
    }
    void monitorUncertainLaunch(context);
    return;
  }
  if (hardLaunchInvalidation(context, context.independentTestRunId)) {
    // Ошибка не дала независимого id: привязанный reconcile testRunId не
    // отменяем и не инвалидируем.
    await cancelLateLaunch(context, context.independentTestRunId, launchToken);
    return;
  }
  // Обработка ошибки запуска завершается по ограниченному ожиданию даже
  // при зависшем getStatus: дальше работает путь неподтверждённого запуска.
  const confirmed = await refreshStatusConfirmedBounded(10, 5_000);
  const snapshot = confirmed && app.online ? lastConfirmedStatusSnapshot : null;
  if (
    isNewerTestActive(
      context,
      snapshot?.test_run_id ?? context.independentTestRunId,
      launchToken,
    )
  ) {
    // Снимок testing с тем же составом мог принадлежать уже более новому
    // тесту: совпадение стратегий не доказывает принадлежность старому
    // контексту. Старый запуск только разрешаем, не забирая результаты по
    // statusRunId и не трогая снимок или testing нового теста. Ожидание
    // закрываем только по владению токеном: у внешнего теста локального
    // ожидания нет, а более новый локальный запуск владеет своим.
    if (deferLaunchForUnprocessedDaemonEvidence(context, launchToken)) {
      return;
    }
    clearTestPendingForLaunchContext(context);
    resolveSupersededLaunchContext(context, snapshot);
    return;
  }
  if (hardLaunchInvalidation(context, context.independentTestRunId)) {
    await cancelLateLaunch(context, context.independentTestRunId, launchToken);
    return;
  }
  const message = String(error);
  const lowerMessage = message.toLowerCase();
  const alreadyRunning =
    lowerMessage.includes('already running') ||
    lowerMessage.includes('уже идёт') ||
    lowerMessage.includes('уже выполняется') ||
    lowerMessage.includes('уже запущен');
  const invalidResponse = isInvalidLaunchResponseError(message);
  if (snapshot?.status === 'testing') {
    if (contextHasUnprocessedDaemonEvidence(context)) {
      restoreLaunchAndKeepExternalTesting(context, snapshot);
      deferLaunchForUnprocessedDaemonEvidence(context, launchToken);
      return;
    }
    const statusRunId = snapshot.test_run_id ?? null;
    const matchesLaunch = statusSnapshotMatchesLaunch(context, snapshot) && !alreadyRunning;
    const snapshotDecision = classifyLaunchErrorTestingSnapshot({
      statusRunId,
      matchesLaunch,
      isInvalidatedRunId,
    });
    if (snapshotDecision === "stale") {
      // Daemon ещё может показывать завершённый или инвалидированный прогон
      // на cleanup. Совпадение состава не подтверждает старый запуск: по
      // statusRunId не забираем pending/deferred и не принимаем снимок как
      // собственный тест. Pending самого контекста superseded-путь примет
      // как завершённый, исключённый отложит, а finished/invalidated и
      // итоги старых правил отбросит.
      const adoptedPending = adoptPendingResultsForSupersededLaunch(
        context,
        snapshot,
      );
      const restored = restoreLaunchPreviousResults(context);
      if (
        !restored &&
        adoptedPending &&
        activeTestSnapshot?.launchToken === context.token &&
        rulesEpoch === context.rulesEpoch
      ) {
        // Принятие pending обновило прежний набор активного снимка и ревизию
        // промежуточного вида, поэтому обычный restore отказался бы
        // перезаписывать видимые итоги. Показываем именно обновлённый
        // прежний набор и закрываем снимок старого запуска.
        restorePreviousTestResults();
      }
      if (!activeTestSnapshot) app.testing = false;
      clearTestPendingForLaunchContext(context);
      resolveLaunchContext(context);
      if (launchToken === activeTestLaunchToken) app.launchingTest = false;
      processDeferredTestResults(snapshot);
      if (shouldShowLaunchErrorAfterPendingAdoption(adoptedPending)) {
        toast('Ошибка теста', message, 'error');
      }
      void refreshStatus(true);
      return;
    }
    if (snapshotDecision === "mismatch") {
      // Mismatch доказывает, что statusRunId — не этот запуск, даже если
      // activeTestSnapshot ещё локальный и ответ был invalid-response.
      // Внешний прогон и его итоги не отменяем и не инвалидируем; точечно
      // закрываем только независимо известный собственный id.
      void invalidResponse;
      const cancelRunId = launchErrorMismatchCancelRunId({
        statusRunId,
        independentRunId: context.independentTestRunId,
      });
      if (cancelRunId !== null) {
        invalidateKnownTestRun(cancelRunId);
        await cancelTestRunTargeted(cancelRunId);
      }
      if (contextHasUnprocessedDaemonEvidence(context)) {
        restoreLaunchAndKeepExternalTesting(context, snapshot);
        deferLaunchForUnprocessedDaemonEvidence(context, launchToken);
        return;
      }
      restoreLaunchAndKeepExternalTesting(context, snapshot);
      const pending = context.pendingResults;
      context.pendingResults = null;
      const pendingDisposition = classifyPendingResultsForLaunchErrorMismatch(
        pending,
        {
          statusRunId,
          rulesCurrent: rulesEpoch === context.rulesEpoch,
          isInvalidatedRunId,
        },
      );
      if (pendingDisposition.action === "adopt") {
        adoptCompletedResults(pendingDisposition.pending);
      } else if (pendingDisposition.action === "defer") {
        // Pending уже пришедшего результата текущего внешнего прогона не
        // теряем из-за несовпадения со старым запуском: refresh ниже
        // переоценит deferred по новому подтверждённому снимку.
        deferTestResults(pendingDisposition.pending);
      }
      clearTestPendingForLaunchContext(context);
      resolveLaunchContext(context);
      if (launchToken === activeTestLaunchToken) app.launchingTest = false;
      toast('Ошибка теста', message, 'error');
      void refreshStatus(true);
      return;
    }
    // Совпавший известный состав ещё не привязывает statusRunId к контексту:
    // deferred по нему не забираем, а снимок принимаем только по строгому
    // доказательству и без собственных/неотличимых итогов.
    const ownResults = takeOwnLaunchResults(context, context.independentTestRunId);
    const pending = context.pendingResults;
    context.pendingResults = null;
    if (pending && !isInvalidatedRunId(pending.testRunId)) adoptCompletedResults(pending);
    if (ownResults) {
      applyOwnLaunchResults(context, ownResults, context.independentTestRunId);
      return;
    }
    if (acceptUncertainLaunch(context, snapshot)) {
      void refreshStatus(true);
      return;
    }
    restoreLaunchAndKeepExternalTesting(context, snapshot);
    clearTestPendingForLaunchContext(context);
    resolveLaunchContext(context);
    if (launchToken === activeTestLaunchToken) app.launchingTest = false;
    processDeferredTestResults(snapshot);
    toast('Ошибка теста', message, 'error');
    void refreshStatus(true);
    return;
  }
  if (snapshot) {
    if (deferLaunchForUnprocessedDaemonEvidence(context, launchToken)) {
      return;
    }
    const ownResults = takeOwnLaunchResults(context, context.independentTestRunId);
    const pending = context.pendingResults;
    context.pendingResults = null;
    if (ownResults) {
      if (pending && !isInvalidatedRunId(pending.testRunId)) adoptCompletedResults(pending);
      applyOwnLaunchResults(context, ownResults, context.independentTestRunId);
      return;
    }
    restoreLaunchPreviousResults(context);
    if (!activeTestSnapshot) app.testing = false;
    if (pending && !isInvalidatedRunId(pending.testRunId)) adoptCompletedResults(pending);
    clearTestPendingForLaunchContext(context);
    resolveLaunchContext(context);
    if (launchToken === activeTestLaunchToken) app.launchingTest = false;
    processDeferredTestResults(snapshot);
    toast('Ошибка теста', message, 'error');
    void refreshStatus(true);
    return;
  }
  // Статус не подтверждён: ответ мог потеряться после принятия команды.
  context.uncertain = true;
  context.uncertainSince = Date.now();
  context.uncertainUntil = context.uncertainSince + 30_000;
  syncTestLaunchUncertain();
  clearTestPendingForLaunchContext(context);
  app.testing = true;
  void monitorUncertainLaunch(context);
}

export async function runTest(
  selectedStrategyIds?: string[],
  fullCheck = false,
  quickCheck = false,
): Promise<void> {
  if (selectedStrategyIds !== undefined && selectedStrategyIds.length === 0) {
    toast(
      "Тест не запущен",
      "Отметьте галочками хотя бы одну стратегию для выборочной проверки.",
      "warning",
    );
    return;
  }
  if (quickCheck && (selectedStrategyIds !== undefined || fullCheck)) {
    toast(
      "Тест не запущен",
      "Быстрая проверка запускается только для всех стратегий и не сочетается с выборочной или полной проверкой.",
      "warning",
    );
    return;
  }
  // Offline запрещён на уровне store, а не только кнопкой: вызов из другого
  // экрана или горячая клавиша не должны создавать фантомный запуск.
  if (!app.online || app.status === "offline") {
    toast("Тест не запущен", "Служба недоступна — перезапустите OTD-Bypass.exe.", "warning");
    return;
  }
  if (selectedStrategyIds !== undefined && app.protocolVersion < 14) {
    toast(
      app.protocolVersion === 0 ? "Служба ещё не ответила" : "Служба старой версии",
      app.protocolVersion === 0
        ? "Дождитесь подключения службы и повторите выборочную проверку."
        : "Выборочная проверка появится после перезапуска OTD-Bypass.exe с новой службой.",
      "warning",
    );
    return;
  }
  if (fullCheck && app.protocolVersion < 15) {
    toast(
      app.protocolVersion === 0 ? "Служба ещё не ответила" : "Служба старой версии",
      app.protocolVersion === 0
        ? "Дождитесь подключения службы и повторите полную проверку."
        : "Полная проверка без быстрого отбора появится после перезапуска OTD-Bypass.exe с новой службой.",
      "warning",
    );
    return;
  }
  if (quickCheck && app.protocolVersion < 17) {
    toast(
      app.protocolVersion === 0 ? "Служба ещё не ответила" : "Служба старой версии",
      app.protocolVersion === 0
        ? "Дождитесь подключения службы и повторите быструю проверку."
        : "Быстрая проверка появится после перезапуска OTD-Bypass.exe с новой службой.",
      "warning",
    );
    return;
  }
  if (app.testWinwsUnconfirmed) {
    toast(
      "Тест не запущен",
      "Предыдущий тест завершён, но смерть тестового winws2 не подтверждена. Остановите оставшийся winws2 и повторите.",
      "warning",
    );
    return;
  }
  // Мутация журнала сбоев и обновление правил не входят в operationBusy,
  // поэтому проверяются отдельно вместе с остальными блокировками.
  if (
    operationBusy(true) ||
    app.failedBusy ||
    app.rulesUpdateBusy ||
    app.stoppingTest ||
    daemonReportsTesting()
  ) {
    toast("Тест не запущен", "Идёт другая операция или тест уже выполняется.", "warning");
    return;
  }
  if (pendingLaunchResults && !activeTestSnapshot) {
    const pending = takePendingLaunchResults();
    if (pending && !isInvalidatedRunId(pending.testRunId)) {
      adoptCompletedResults(pending);
    }
  }
  const selectedIds = selectedStrategyIds ? [...selectedStrategyIds] : null;
  const previousResults = filterResultsByManifest(app.results);
  // Во время выборочного прогона старые итоги выбранных не должны выглядеть
  // свежими, а итоги остальных сохраняются и остаются видимыми.
  const interimResults: Record<string, TestOutcome> = selectedIds
    ? Object.fromEntries(
        Object.entries(previousResults).filter(([id]) => !selectedIds.includes(id)),
      )
    : quickCheck
      ? Object.fromEntries(
          Object.entries(previousResults).filter(
            ([, result]) => outcomeIsConfirmed(result) || outcomeIsDegraded(result),
          ),
        )
      : {};
  const launchToastBody = quickCheck
    ? "Быстрая проверка всех стратегий: только короткий скрининг без полного подтверждения лидеров. Прежние подтверждённые результаты сохранятся, стратегия сама не переключится; после проверки watchdog продолжит следить за текущей и сможет использовать лучших кандидатов как резерв."
    : fullCheck && !selectedIds
      ? "Полная проверка всех стратегий: каждая по очереди пройдёт полный тест без быстрого отбора и отсева. Это займёт заметно больше времени."
    : selectedIds
      ? selectedIds.length === 1
      ? "Проверяем выбранную стратегию сразу полной проверкой; результаты остальных сохранятся."
      : selectedIds.length <= 5
        ? `Проверяем выбранные стратегии (${selectedIds.length}) по очереди полной проверкой; результаты остальных сохранятся.`
        : `Проверяем выбранные стратегии (${selectedIds.length}): сначала быстрый отбор только среди них, затем полное подтверждение лидеров. Результаты остальных сохранятся.`
    : "Проверяем стратегии группами по четыре; это может занять несколько минут.";
  const launchToken = ++activeTestLaunchToken;
  // Эпохи захватываются до invoke: остановка, античит, смена правил или
  // разрушающая операция во время полёта команды запишутся именно в этот
  // контекст и будут видны позднему ответу, даже если к тому моменту в UI
  // уже другой тест или операция завершилась.
  const context: TestLaunchContext = {
    token: launchToken,
    barrierEpoch: testBarrier.epoch,
    destructiveEpoch: destructiveOperationEpoch,
    rulesEpoch,
    rulesVersion: app.manifest?.rules_version ?? app.rulesVersion,
    selectedStrategyIds: selectedIds ? [...selectedIds] : null,
    previousResults,
    interimResults,
    interimRevision: 0,
    testRunId: null,
    independentTestRunId: null,
    launchCompositionIds: knownStrategyCompositionIds(
      selectedIds,
      manifestStrategyIds(),
    ),
    resultsReceiptSeqAtLaunch: testResultsReceiptSeq,
    receivedResults: [],
    invalidations: new Map<LaunchInvalidationReason, number>(),
    cancelledRunId: null,
    pendingResults: null,
    explicitStopPending: false,
    explicitStopSucceeded: false,
    confirmedBarrierEpoch: null,
    uncertain: false,
    uncertainSince: 0,
    uncertainUntil: 0,
    monitorStarted: false,
    resolved: false,
    invokeWaitEnded: false,
    invokeSettled: false,
    accepted: false,
    resultsApplied: false,
    uiRestored: false,
  };
  pendingLaunchContexts.add(context);
  currentLaunchContext = context;
  app.testingStrategyIds = selectedIds ? [...selectedIds] : manifestStrategyIds();
  app.testRunId = null;
  app.testProgress =
    app.protocolVersion >= 18
      ? {
          percent: 1,
          stage: "preparing",
          completed: 0,
          total: app.testingStrategyIds?.length ?? 0,
        }
      : null;
  app.testProgressRunId = null;
  activeTestSnapshot = {
    previousResults,
    selectedStrategyIds: selectedIds,
    testRunId: null,
    launchToken,
    barrierEpoch: testBarrier.epoch,
  };
  app.launchingTest = true;
  app.testing = true;
  testPending = true;
  testPendingAwaitingDaemon = true;
  testPendingOwnerToken = launchToken;
  testPendingSawOffline = false;
  armTestPendingDeadline(true);
  setTestResults(interimResults);
  context.interimRevision = testResultsRevision;
  // Ответы статуса, запрошенные до запуска, больше не актуальны.
  statusGeneration++;
  try {
    const started = await api.testStrategies(
      selectedIds ?? undefined,
      fullCheck,
      quickCheck,
    );
    await handleStartedLaunch(context, started, launchToken, launchToastBody);
  } catch (e) {
    await handleLaunchError(context, e, launchToken);
  } finally {
    if (launchToken === activeTestLaunchToken) app.launchingTest = false;
  }
}

export async function sniffDomains(): Promise<void> {
  if (operationBusy(true)) return;
  app.sniffing = true;
  app.sniffed = [];
  try {
    await api.sniffDomains();
    toast(
      "Сниффер запущен",
      "Откройте сайт или игру на 10 секунд — найдем сбойные домены.",
      "info",
    );
    if (sniffTimer) clearTimeout(sniffTimer);
    sniffTimer = setTimeout(() => {
      if (app.sniffing) {
        app.sniffing = false;
        toast("Сниффер не ответил", "Проверьте журнал службы.", "error");
      }
    }, 20_000);
  } catch (e) {
    app.sniffing = false;
    toast("Ошибка сниффера", String(e), "error");
  }
}

/** Открывает страницу в браузере, чтобы сниффер увидел трафик. */
export async function refreshPage(url: string, quiet = false): Promise<void> {
  await api.refreshPage(url);
  if (!quiet) {
    toast(
      "Страница открыта",
      "Если вкладка уже была открыта — обновите её (Ctrl+R), чтобы поймать сбойные домены.",
      "info",
    );
  }
}

/** Одна кнопка: запустить сниффер, открыть страницу и добавить её хост в обход. */
export async function sniffAndRefresh(url: string): Promise<void> {
  await sniffDomains();
  if (url.trim()) await openThroughBypass(url);
}

/** Небольшая пауза: winws должен перечитать user-списки после рестарта. */
function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Покрывает ли запись списка домен.
 *
 * Семантика zapret: `^host` — только точное совпадение, `host` — сам хост и
 * все его поддомены.
 */
export function listCovers(entry: string, domain: string): boolean {
  const exact = entry.startsWith("^");
  const host = (exact ? entry.slice(1) : entry).trim().toLowerCase();
  const value = domain.trim().toLowerCase();
  return exact ? value === host : value === host || value.endsWith(`.${host}`);
}

/** Домен исключён из обхода — пользовательским или базовым списком. */
function isExcluded(domain: string): boolean {
  return app.zapretLists.some(
    (list) =>
      (list.file === "list-exclude-user.txt" || list.file === "list-exclude.txt") &&
      list.entries.some((entry) => listCovers(entry, domain)),
  );
}

/**
 * Домен реально в обходе: покрыт пользовательским списком и не исключён.
 * Исключение сильнее включения — так же считает winws.
 */
export function inBypass(domain: string): boolean {
  if (isExcluded(domain)) return false;
  return app.userDomains.some((entry) => listCovers(entry, domain));
}

/** Домены сервиса, попавшие в пользовательский список исключений. */
export function excludedByUser(domains: string[]): string[] {
  const list = app.zapretLists.find((item) => item.file === "list-exclude-user.txt");
  if (!list) return [];
  return domains.filter((domain) =>
    list.entries.some((entry) => listCovers(entry, domain)),
  );
}

/** Домены сервиса, исключённые базовыми правилами (list-exclude.txt). */
export function excludedByBase(domains: string[]): string[] {
  const list = app.zapretLists.find((item) => item.file === "list-exclude.txt");
  if (!list) return [];
  return domains.filter((domain) =>
    list.entries.some((entry) => listCovers(entry, domain)),
  );
}

/** Стратегии, которые читают `list-general-user.txt`, по приоритету. */
function userListStrategies(): StrategyPreset[] {
  return [...(app.manifest?.strategies ?? [])]
    .filter((strategy) =>
      strategy.args.some((arg) => arg.includes("list-general-user.txt")),
    )
    .sort((a, b) => a.priority - b.priority);
}

/**
 * Порядок перебора при «открыть через обход»: как в `strategyVerdict`, но для
 * ВСЕГО списка. Прошедшие тест (`app.results.ok`) вперёд, затем измеренная
 * сила, провайдер/регион, счёт, стоковый `priority` и задержка.
 * Рандома нет — только `app.results`, `app.provider`/`app.region`, `priority`.
 */
function orderedUserListStrategies(): StrategyPreset[] {
  return userListStrategies().sort((a, b) => {
    // Порядок достоверности общий с daemon: confirmed выше degraded,
    // degraded выше неизмеренной, unconfirmed/invalid/failed ниже всех.
    const tierDiff = outcomeTier(app.results[b.id]) - outcomeTier(app.results[a.id]);
    if (tierDiff) return tierDiff;
    return compareByTest(a, b);
  });
}

/** Проверка домена реальным TLS-handshake через текущий обход. */
export async function probeHost(host: string): Promise<HostProbe | null> {
  try {
    return await api.probeHost(host);
  } catch {
    return null;
  }
}

/**
 * Открывает ссылку через обход: запускает его, добавляет хост в список,
 * проверяет, что сайт реально отвечает, и при необходимости перебирает
 * следующие стратегии. Это закрывает случай «домен добавлен, а сайт не грузится».
 */
export async function openThroughBypass(raw: string): Promise<void> {
  if (app.openingLink) return;
  const url = normalizeUrl(raw);
  if (!url) {
    toast("Некорректная ссылка", "Вставьте адрес вида https://example.com.", "error");
    return;
  }
  if (app.status === "offline") {
    toast("Служба недоступна", "Перезапустите OTD-Bypass.exe.", "error");
    return;
  }
  if (operationBusy()) {
    toast(
      "Идёт другая операция",
      app.testing
        ? "Дождитесь окончания теста стратегий и повторите."
        : "Дождитесь завершения текущего действия и повторите.",
      "warning",
    );
    return;
  }
  const host = hostFromInput(url);
  if (!host) {
    toast("Некорректная ссылка", "Не удалось выделить домен из адреса.", "error");
    return;
  }
  const candidates = orderedUserListStrategies();
  // Desired или фактический adaptive нельзя молча заменять единой
  // стратегией. Фактический состав при этом сохраняется, а не обновляется
  // по победителям групп только ради открытия ссылки.
  const adaptiveIntent =
    app.desiredStrategyMode === "adaptive_mix" || isActualAdaptiveMix();
  const preservedMixSelection = isActualAdaptiveMix()
    ? app.mixSelection
    : null;
  if (!candidates.length && !adaptiveIntent) {
    toast(
      "Нет подходящей стратегии",
      "Ни одна стратегия не читает list-general-user.txt — пользовательский список не применится.",
      "error",
    );
    return;
  }
  app.openingLink = true;
  try {
    const actualMixRunning =
      isActualAdaptiveMix() && app.status === "running";
    if (adaptiveIntent && !actualMixRunning) {
      if (isActualAdaptiveMix() && !preservedMixSelection) {
        toast(
          "Состав адаптивного микса неизвестен",
          "Служба сообщила адаптивный микс, но не сообщила его состав. Единая стратегия вместо микса не запущена; запустите тест стратегий или явно переключите режим.",
          "warning",
        );
        return;
      }
      if (!(await startAdaptiveMix(true, preservedMixSelection))) return;
      await refreshStatus(true);
      if (app.status === "paused" && app.pauseReason === "anticheat") {
        toast(
          "Адаптивный микс на паузе",
          "Микс сохранён, но сейчас приостановлен из-за античита, поэтому ссылка через обход не открыта.",
          "warning",
        );
        return;
      }
      if (app.status === "stopped" || app.status === "paused") {
        toast("Обход не запустился", "Повторите попытку из главной вкладки.", "error");
        return;
      }
    } else if (app.status === "stopped" || app.status === "paused") {
      if (!(await startBypass(candidates[0].id, true))) return;
      await refreshStatus(true);
      if (app.status === "stopped" || app.status === "paused") {
        toast("Обход не запустился", "Повторите попытку из главной вкладки.", "error");
        return;
      }
    }
    const previousStrategy = app.activeStrategy;
    const preserveAdaptiveMix = adaptiveIntent || isActualAdaptiveMix();

    const result = await addDomainNow(url, true, true);
    if (result === "failed") {
      void recordFailedDomain(host, "add_failed");
      toast("Не удалось добавить домен", `${host}: смотрите журнал службы.`, "error");
      return;
    }

    if (app.protocolVersion < 5) {
      await refreshPage(url, false);
      toast(
        "Служба старой версии",
        "Проверка домена требует протокол 5. Перезапустите OTD-Bypass.exe и повторите.",
        "warning",
      );
      return;
    }

    await delay(300);
    let probe = await probeHost(host);
    let switched: string | null = null;
    if (
      probe &&
      probe.resolved &&
      !probe.ok &&
      (preserveAdaptiveMix || isActualAdaptiveMix())
    ) {
      await refreshPage(url, true);
      toast(
        "Адаптивный микс сохранён",
        `${host} добавлен в обход, но проверка не прошла. Автоматический перебор единых стратегий в адаптивном миксе не выполняется, а general-стратегия как единая не восстанавливается. Если нужен перебор, явно переключите режим на единую стратегию.`,
        "warning",
      );
      return;
    }
    // Текущая единая стратегия добавила домен, но сайт не ответил — пробуем следующие.
    if (probe && probe.resolved && !probe.ok && !preserveAdaptiveMix) {
      let attempts = 0;
      for (const strategy of candidates) {
        if (strategy.id === app.activeStrategy || attempts >= candidates.length) continue;
        attempts += 1;
        try {
          await api.startBypass(strategy.id);
        } catch {
          await refreshStatus(true);
          continue;
        }
        // Обычный опрос может быть в полёте и вернуть статус до переключения —
        // здесь нужен свежий снимок, иначе рабочая стратегия будет пропущена.
        await refreshStatus(true);
        if (app.activeStrategy !== strategy.id) continue;
        await delay(700);
        const next = await probeHost(host);
        if (next?.ok) {
          probe = next;
          switched = strategy.id;
          break;
        }
      }
      // Ни одна из перебранных стратегий не открыла сайт — возвращаем прежнюю,
      // чтобы пользователь не остался на заведомо неудачной.
      if (!probe?.ok && previousStrategy && previousStrategy !== app.activeStrategy) {
        try {
          await api.startBypass(previousStrategy);
          await refreshStatus(true);
        } catch {
          await refreshStatus(true);
        }
        await refreshPage(url, true);
        void recordFailedDomain(host, "strategies_tried");
        toast(
          "Стратегия восстановлена",
          `Проверено ${attempts} стратегий, ${host} не отвечает. Вернул ${previousStrategy}.`,
          "warning",
        );
        return;
      }
    }

    await refreshPage(url, true);

    if (probe?.ok) {
      if (!probe.bypass_active) {
        toast(
          "Сайт доступен напрямую",
          `${host} отвечает, но обход был выключен — включите его, если сайт снова перестанет грузиться.`,
          "info",
        );
      } else {
        toast(
          "Открыто через обход",
          switched
            ? `${host} отвечает. Подобрана стратегия ${switched}.`
            : `${host} отвечает за ${probe.latency_ms} мс.`,
          "success",
        );
      }
    } else if (probe?.timed_out) {
      void recordFailedDomain(host, "timeout");
      toast(
        "Проверка не успела",
        `${host} добавлен в обход, но проба не уложилась в бюджет. Открыл страницу — проверьте её вручную.`,
        "warning",
      );
    } else if (probe && !probe.resolved) {
      void recordFailedDomain(host, "dns");
      toast(
        "DNS блокирует домен",
        `${host} не разрешается даже через DoH. Обход тут не поможет — включите DNS-over-HTTPS в браузере.`,
        "error",
      );
    } else if (probe && probe.resolved_via === "system") {
      void recordFailedDomain(host, "dns_pollution");
      toast(
        "Похоже, DNS отравлен",
        `${host} разрешается только через системный DNS и не отвечает. Включите DNS-over-HTTPS в браузере.`,
        "warning",
      );
    } else if (!probe) {
      void recordFailedDomain(host, "probe_failed");
      toast(
        "Проверка не удалась",
        "Служба не ответила на проверку домена — смотрите журнал службы.",
        "warning",
      );
    } else {
      void recordFailedDomain(host, "no_response");
      toast(
        "Сайт не ответил",
        `${host} добавлен в обход, но ${probe.note}. Попробуйте другую стратегию.`,
        "warning",
      );
    }
  } catch (e) {
    toast("Ошибка", String(e), "error");
  } finally {
    app.openingLink = false;
  }
}

export async function previewDomains(domains: string[]): Promise<void> {
  if (operationBusy(true) || !domains.length) return;
  app.domainBusy = true;
  app.domainPlan = null;
  try {
    app.domainPlan = await api.previewDomainChange(domains);
  } catch (e) {
    toast("Не удалось построить план", String(e), "error");
  } finally {
    app.domainBusy = false;
  }
}

export async function applyDomains(): Promise<void> {
  const plan = app.domainPlan;
  if (!plan || operationBusy(true) || !plan.to_add.length) return;
  app.domainBusy = true;
  try {
    const applied = await api.applyDomainChange(plan.token);
    app.domainApplied = applied;
    app.domainPlan = null;
    toast(
      "Домены добавлены в обход",
      `${applied.added.join(", ") || "0 домен(ов)"}.${applied.restarted ? " Обход перезапущен." : ""}`,
      "success",
    );
    await refreshUserDomains(true);
    await refreshZapretLists(true);
    await refreshStatus(true);
  } catch (e) {
    toast("Не удалось добавить домены", String(e), "error");
  } finally {
    app.domainBusy = false;
  }
}

/**
 * Добавляет один домен сразу, без второго нажатия «Подтвердить».
 * Внутри тот же безопасный путь preview → apply с бэкапом и откатом.
 */
export async function addDomainNow(
  raw: string,
  quiet = false,
  internal = false,
): Promise<AddDomainResult> {
  const host = hostFromInput(raw);
  if (!host) {
    if (!quiet) toast("Некорректный домен", "Вставьте ссылку или адрес вида example.com.", "error");
    return "failed";
  }
  // `internal` — вызов из openThroughBypass, который сам держит openingLink.
  if (app.domainBusy || (!internal && operationBusy(true))) return "failed";
  const previousPlan = app.domainPlan;
  app.domainBusy = true;
  try {
    const plan = await api.previewDomainChange([host]);
    app.domainPlan = plan;
    if (!plan.to_add.length) {
      // Не перетираем план, который пользователь уже посмотрел для нескольких доменов.
      app.domainPlan = previousPlan;
      app.sniffed = app.sniffed.filter((domain) => domain !== host);
      if (!quiet) toast("Уже в обходе", `${host} уже есть в списке.`, "info");
      return "existing";
    }
    const applied = await api.applyDomainChange(plan.token);
    app.domainApplied = applied;
    app.domainPlan = null;
    app.sniffed = app.sniffed.filter((domain) => domain !== host);
    await refreshUserDomains(true);
    await refreshZapretLists(true);
    // Фоновый опрос мог уйти до применения домена: здесь нужен свежий снимок,
    // иначе проба будет идти со старой активной стратегией.
    await refreshStatus(true);
    if (!quiet) {
      toast(
        "Домен добавлен",
        `${host}${applied.restarted ? " — обход перезапущен." : " — подхватится при старте обхода."}`,
        "success",
      );
    }
    return "added";
  } catch (e) {
    // daemon уже удалил токен плана — возвращаем прежний, иначе «Подтвердить» даст unknown token.
    app.domainPlan = previousPlan;
    if (!quiet) toast("Не удалось добавить домен", String(e), "error");
    return "failed";
  } finally {
    app.domainBusy = false;
  }
}

/**
 * Добавляет сразу все найденные сбойные домены одним планом с бэкапом.
 */
export async function addDetectedDomains(domains: string[]): Promise<void> {
  const fresh = domains.filter((domain) => !inBypass(domain));
  if (operationBusy(true) || !fresh.length) return;
  app.domainBusy = true;
  const previousPlan = app.domainPlan;
  try {
    const plan = await api.previewDomainChange(fresh);
    app.domainPlan = plan;
    if (!plan.to_add.length) {
      app.domainPlan = previousPlan;
      toast("Уже в обходе", "Все найденные домены уже есть в списке.", "info");
      return;
    }
    const applied = await api.applyDomainChange(plan.token);
    app.domainApplied = applied;
    app.domainPlan = null;
    // Сравниваем с нормализованным списком службы, а не с `applied.added`.
    await refreshUserDomains(true);
    await refreshZapretLists(true);
    app.sniffed = app.sniffed.filter((domain) => !inBypass(domain));
    await refreshStatus(true);
    toast(
      "Домены добавлены",
      `${applied.added.length} домен(ов) в обходе${applied.restarted ? ", обход перезапущен" : ""}.`,
      "success",
    );
  } catch (e) {
    app.domainPlan = previousPlan;
    toast("Не удалось добавить домены", String(e), "error");
  } finally {
    app.domainBusy = false;
  }
}

/**
 * Включает или выключает сервис целиком.
 *
 * Выключение пишет домены в `list-exclude-user.txt` — winws исключает их, даже
 * если они есть в базовых списках. Включение снимает исключения и добавляет
 * в user-лист то, чего базовые правила не покрывают.
 */
export async function setServiceEnabled(
  domains: string[],
  enabled: boolean,
): Promise<void> {
  if (
    app.togglingService ||
    operationBusy(true) ||
    app.userListsDirty ||
    app.status === "offline"
  ) {
    return;
  }
  const key = domains[0] ?? "";
  app.togglingService = key;
  try {
    const result = await api.setServiceEnabled(domains, enabled);
    await refreshUserDomains(true);
    await refreshZapretLists(true);
    // Тумблер меняет оба user-списка; редактор должен показать новое состояние,
    // иначе следующий «Сохранить» затрёт изменение daemon старым текстом.
    await refreshUserLists(true);
    await refreshStatus();
    if (enabled) {
      toast(
        "Сервис включён",
        `${result.added} домен(ов) добавлено${result.restarted ? ", обход перезапущен" : ""}.`,
        "success",
      );
    } else {
      toast(
        "Сервис выключен",
        `${result.excluded} домен(ов) исключено из обхода. Включить можно тем же переключателем.`,
        "info",
      );
    }
  } catch (e) {
    toast(
      enabled ? "Не удалось включить сервис" : "Не удалось выключить сервис",
      String(e),
      "error",
    );
  } finally {
    app.togglingService = null;
  }
}

export async function rollbackDomains(): Promise<void> {
  const applied = app.domainApplied;
  if (!applied || operationBusy(true)) return;
  if (app.userListsDirty) {
    toast(
      "Есть несохранённый текст",
      "Сначала сохраните или отмените правку списков — откат перезаписал бы черновик.",
      "warning",
    );
    return;
  }
  app.domainBusy = true;
  try {
    await api.rollbackDomainChange(applied.backup_id);
    app.domainApplied = null;
    app.sniffed = [];
    markUserListDirty("general", false);
    markUserListDirty("exclude", false);
    toast("Откат выполнен", "Списки доменов возвращены к прежнему состоянию.", "info");
    await refreshUserDomains(true);
    await refreshZapretLists(true);
    await refreshStatus(true);
    await refreshUserLists(true);
  } catch (e) {
    toast("Не удалось откатить", String(e), "error");
  } finally {
    app.domainBusy = false;
  }
}

/** `false` — обновление сразу отклонено блокировкой или не удалось. */
export async function updateRules(): Promise<boolean> {
  if (destructiveOperationBusy("rules")) {
    toast(
      "Обновление правил недоступно",
      "Сначала остановите тест или дождитесь завершения другой операции.",
      "warning",
    );
    return false;
  }
  if (!app.online || app.status === "offline") {
    toast(
      "Обновление правил недоступно",
      "Служба недоступна — перезапустите OTD-Bypass.exe и повторите.",
      "warning",
    );
    return false;
  }
  app.rulesUpdateBusy = true;
  beginDestructiveOperation("rules");
  let updated = false;
  const rulesVersionBefore = app.rulesVersion;
  try {
    // Предикат выше и собственный флаг выставлены синхронно, поэтому guard
    // не должен повторно блокировать операцию её же состоянием.
    updated = await guard(async () => {
      await api.updateRules();
      // Daemon уже записал подписанный бандл или подтвердил, что версия та же;
      // перечитываем состояние и снимаем плашку, иначе она висит до следующего
      // фонового опроса (30 минут).
      await refreshManifest();
      await refreshZapretLists(true);
      await refreshAnticheat();
      await refreshStatus();
      const rulesVersionAfter = app.rulesVersion;
      if (rulesVersionBefore && rulesVersionAfter && rulesVersionBefore !== rulesVersionAfter) {
        toast("Правила обновлены", `Установлена версия ${rulesVersionAfter}.`, "success");
      } else {
        toast(
          "Правила уже актуальны",
          `Установлена версия ${rulesVersionAfter ?? rulesVersionBefore ?? "неизвестна"}; подпись бандла проверена.`,
          "info",
        );
      }
    }, undefined, true);
  } finally {
    app.rulesUpdateBusy = false;
    endDestructiveOperation();
  }
  void checkUpdates(false);
  return updated;
}
