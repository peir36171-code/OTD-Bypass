// Типы протокола daemon <-> gui (синхронизированы с crates/shared).

export type StrategyStatus = "stopped" | "running" | "paused" | "testing";
export type PauseReason = "manual" | "anticheat";
export type UiStatus = StrategyStatus | "offline";

/** Режим обхода из протокола 19; отсутствие поля у старой службы — `single`. */
export type StrategyMode = "single" | "adaptive_mix";

/** Фактический состав адаптивного микса по группам ресурсов. */
export interface MixStrategySelection {
  youtube_google: string;
  discord: string;
  general: string;
}

export interface ProviderInfo {
  asn: string;
  name: string;
}

/** Прогресс идущего теста стратегий, посчитанный службой по этапам работы. */
export interface TestProgress {
  /** Выполненная доля работы, 0..99 во время теста. */
  percent: number;
  /** Код этапа: preparing, baseline, screening, recheck, full, confirmation или finishing. */
  stage: string;
  /** Сколько стратегий текущего этапа уже завершено. */
  completed: number;
  /** Сколько стратегий в текущем этапе; 0 — этап без стратегий. */
  total: number;
}

export interface StatusSnapshot {
  protocol_version: number;
  /** Версия установленного приложения (payload службы). */
  app_version: string;
  status: StrategyStatus;
  /**
   * Единая стратегия, а в адаптивном миксе — стратегия общих ресурсов и
   * fallback. Весь состав микса описывают только поля ниже.
   */
  active_strategy: string | null;
  /** Фактический режим; нет/null — старая служба, то есть `single`. */
  strategy_mode?: StrategyMode | null;
  /** Фактический состав микса; нет/null — состав службой не сообщён. */
  mix_selection?: MixStrategySelection | null;
  provider: ProviderInfo | null;
  region: string | null;
  rules_version: string | null;
  uptime_secs: number;
  pause_reason: PauseReason | null;
  pause_mode: AnticheatPauseMode | null;
  /** Идентификатор идущего теста; null/нет — тест не идёт или служба старая. */
  test_run_id?: number | null;
  /** Фактически проверяемые стратегии; null/нет — состав неизвестен. */
  testing_strategy_ids?: string[] | null;
  /** Прогресс идущего теста; null/нет — тест не идёт или служба старая. */
  test_progress?: TestProgress | null;
  /** Тест завершён, но смерть тестового winws2 не подтверждена. */
  test_winws_unconfirmed?: boolean;
  /** Идентификатор процесса службы; нет/null — старая служба его не сообщает. */
  daemon_boot_id?: string | null;
}

/** Ответ daemon на принятый запуск теста стратегий. */
export interface TestStartResult {
  /** Идентификатор прогона; null — старая служба его не сообщила. */
  test_run_id: number | null;
  /** Фактически выбранные стратегии; null — проверяются все. */
  selected_strategy_ids: string[] | null;
  /** Подтвердила ли служба полную проверку без скрининга. */
  full_check?: boolean | null;
  /** Подтвердила ли служба быструю проверку только скринингом. */
  quick_check?: boolean | null;
}

export interface ServiceCard {
  id: string;
  title: string;
  domains: string[];
  icon: string;
}

export interface ServiceToggleResult {
  enabled: boolean;
  added: number;
  excluded: number;
  restarted: boolean;
}

/** Подписанное описание релиза из GitHub Releases. */
export interface ReleaseManifest {
  version: string;
  url: string;
  size: number;
  sha256: string;
  min_protocol: number;
  notes: string;
  published_at: string | null;
  key_id: string | null;
}

export interface RulesBundleSummary {
  rules_version: string;
  upstream_ref: string;
  published_at: string | null;
  notes: string;
  file_count: number;
}

export interface UpdateCheckResult {
  current_version: string;
  release: ReleaseManifest | null;
  rules_update: RulesBundleSummary | null;
}

/** Подписанные релизы, доступные для выбора версии. */
export interface ReleaseListResult {
  current_version: string;
  releases: ReleaseManifest[];
}

export type HoverTipScope = "browser" | "everywhere";
/** Вторая строка подсказки: короткий домен или полный адрес. */
export type HoverUrlStyle = "host" | "full";

export interface UiSettingsConfig {
  hotkey: string;
  /** Общий выключатель хоткея, плашки и hover-подсказки (меню трея). */
  link_open_enabled: boolean;
  clipboard_hint: boolean;
  update_check_interval_secs: number;
  hover_tip: boolean;
  hover_scope: HoverTipScope;
  /**
   * Экспериментальный широкий поиск ссылки в тексте/соседних элементах.
   * По умолчанию выключен: обычный режим реагирует только на реальную ссылку.
   */
  hover_experimental_scan: boolean;
  /** Задержка появления подсказки в миллисекундах. */
  hover_delay_ms?: number;
  /** Что писать во второй строке: домен или полный адрес. */
  hover_url_style?: HoverUrlStyle;
  /** Автоскрытие подсказки в секундах; 0 — не скрывать. */
  hover_auto_hide_secs?: number;
  /** Приложения, в которых подсказка не показывается (имена процессов). */
  hover_excluded_processes?: string[];
}

/** Сведения о ссылке под курсором, пришедшие из Rust (UI Automation). */
export interface HoverLink {
  url: string;
  /** Видимое имя элемента (например, «Twitch») или хост из url. */
  label: string;
  /** Стиль второй строки, выбранный в настройках. */
  url_style?: HoverUrlStyle;
  /** Левый верхний угол мини-подсказки в физических пикселях экрана. */
  x: number;
  y: number;
}

export const UI_SETTINGS_LIMITS = {
  hotkeyDefault: "ctrl+alt+KeyV",
  updateCheckDefaultSecs: 1800,
  updateCheckMinSecs: 60,
  updateCheckMaxSecs: 86400,
  hoverDelayDefaultMs: 240,
  hoverDelayMinMs: 100,
  hoverDelayMaxMs: 1500,
  hoverAutoHideDefaultSecs: 0,
  hoverAutoHideMaxSecs: 30,
  hoverExcludedMax: 32,
} as const;

export interface StagedUpdate {
  version: string;
  path: string;
  /** true при явном откате или переустановке выбранной версии. */
  downgrade: boolean;
}

export interface ZapretListFile {
  file: string;
  entries: string[];
  total: number;
}

export interface StrategyPreset {
  id: string;
  title: string;
  description: string;
  args: string[];
  provider_asns: string[];
  /** Регионы, где пресет проверен (например, MOW, SPB). */
  regions: string[];
  priority: number;
}

export interface ProviderTag {
  asn: string;
  name: string;
  /** Регионы, характерные для провайдера. */
  regions: string[];
}

export type UiControl =
  | { type: "slider"; key: string; label: string; min: number; max: number; default: number; step: number }
  | { type: "toggle"; key: string; label: string; default: boolean }
  | { type: "input"; key: string; label: string; default: string };

export interface Manifest {
  version: number;
  rules_version: string;
  services: ServiceCard[];
  strategies: StrategyPreset[];
  providers: ProviderTag[];
  anticheat_processes: string[];
  ui_controls: UiControl[];
  public_key: string;
}

/** Группа целей адаптивного микса; значения синхронизированы с crates/shared. */
export type TestGroup = "youtube_google" | "discord" | "general";

/** HTTP-результат одной группы целей внутри измерения стратегии. */
export interface GroupTestOutcome {
  group: TestGroup;
  ok: boolean;
  http_ok?: number;
  http_total?: number;
  score?: number;
  better_than_baseline?: boolean | null;
  invalid_reason?: string | null;
  degraded_reason?: string | null;
}

export interface TestOutcome {
  strategy_id: string;
  ok: boolean;
  latency_ms: number;
  bytes_received: number;
  http_ok?: number;
  http_total?: number;
  score?: number;
  quic_ok: boolean | null;
  note: string | null;
  invalid_reason?: string | null;
  degraded_reason?: string | null;
  /** Разбивка тех же HTTP-проб по группам; отсутствует у старых результатов. */
  groups?: GroupTestOutcome[];
}

/** Настройки фонового самолечения (watchdog). */
export interface WatchdogConfig {
  enabled: boolean;
  check_interval_secs: number;
  fail_threshold: number;
}

/** Что делает обход при запуске игры с античитом. */
export type AnticheatPauseMode = "full" | "udp";

/** Одно правило вариативной паузы. */
export interface AnticheatRule {
  process: string;
  enabled: boolean;
  mode: AnticheatPauseMode;
  delay_secs: number;
  /** Локальный ключ строки редактора; в daemon не отправляется. */
  id?: string;
}

/** Пользовательская конфигурация паузы для игр. */
export interface AnticheatConfig {
  enabled: boolean;
  scan_interval_secs: number;
  rules: AnticheatRule[];
  custom_rules: boolean;
}

/** Ограничения — синхронизированы с crates/shared. */
export const ANTICHEAT_LIMITS = {
  recommendedIntervalSecs: 3,
  minIntervalSecs: 1,
  maxIntervalSecs: 30,
  maxDelaySecs: 60,
  maxRules: 64,
} as const;

/** Почему найденный домен не попал в обход. */
export type DomainSkip =
  | { reason: "invalid"; domain: string; detail: string }
  | { reason: "already_added"; domain: string }
  | { reason: "too_many"; count: number };

/** Что daemon собирается записать в пользовательские списки. */
export interface DomainChangePlan {
  token: string;
  to_add: string[];
  to_remove_from_exclude: string[];
  skipped: DomainSkip[];
  warnings: string[];
}

/** Вердикт проверки одного домена через активный обход. */
export interface HostProbe {
  host: string;
  resolved: boolean;
  /** Каким резолвером получен ответ: `doh`, `system` или `none`. */
  resolved_via: string;
  /** Проба не уложилась в бюджет — вердикт неизвестен, а не отрицательный. */
  timed_out: boolean;
  /** Работал ли обход в момент проверки. */
  bypass_active: boolean;
  ok: boolean;
  latency_ms: number;
  note: string;
}

export interface AppliedDomainChange {
  backup_id: string;
  added: string[];
  restarted: boolean;
}

/** Какой `*-user.txt` редактируется в интерфейсе. */
export type UserListKind = "general" | "exclude";

/** Итог очистки/правки/удаления доменов в пользовательских списках. */
export interface UserListChanged {
  changed: boolean;
  count: number;
  backup_id: string | null;
  restarted: boolean;
}

/** Запись журнала сбойных доменов. */
export interface FailedDomain {
  host: string;
  reason: string;
  count: number;
  first_seen_ms: number;
  last_seen_ms: number;
}

/** Состояние встроенного Telegram MTProto WS-прокси из daemon. */
export interface TelegramProxyState {
  enabled: boolean;
  port: number;
  /** Hex-секрет без префикса `dd`; отсутствует, пока прокси ни разу не включали. */
  secret?: string | null;
  running: boolean;
  error?: string | null;
  active_connections: number;
  /** Готовая ссылка подключения; есть только при работающем прокси. */
  proxy_link?: string | null;
}

/** Рекомендованные значения — синхронизированы с crates/shared. */
export const WATCHDOG_RECOMMENDED = {
  intervalSecs: 2,
  failThreshold: 2,
  minIntervalSecs: 1,
  maxIntervalSecs: 60,
  minFailThreshold: 1,
  maxFailThreshold: 5,
} as const;

export type DaemonEvent =
  | { kind: "status_changed"; status: StrategyStatus }
  | { kind: "strategy_switched"; from: string; to: string; reason: string }
  | { kind: "anticheat_detected"; process: string; mode: AnticheatPauseMode }
  | { kind: "anticheat_closed" }
  | { kind: "sniffer_done"; domains: string[] }
  | {
      kind: "test_results_ready";
      results: TestOutcome[];
      /** Стратегии именно этого прогона; null/нет — проверялись все. */
      selected_strategy_ids?: string[] | null;
      /** Идентификатор завершённого прогона; нет у старой службы. */
      test_run_id?: number | null;
      /** True — завершилась быстрая проверка; нет/null — обычный тест. */
      quick_check?: boolean | null;
    }
  | { kind: "test_cancelled"; test_run_id: number }
  | { kind: "test_progress"; test_run_id: number; progress: TestProgress }
  | { kind: "notification"; title: string; body: string; code?: string | null }
  | { kind: "ui_settings_changed"; config: UiSettingsConfig }
  | {
      kind: "telegram_proxy_state_changed";
      enabled: boolean;
      running: boolean;
      port: number;
      error?: string | null;
    }
  | {
      kind: "dns_guard_spoofed";
      spoofed?: boolean | null;
      recommend_doh?: boolean | null;
    }
  | {
      kind: "dns_guard_state_changed";
      applied: boolean;
      state_unknown?: boolean;
      loopback_origin_unknown?: boolean;
      backup_unknown?: boolean;
      settings_unknown?: boolean | null;
      settings_diverged?: boolean | null;
      proxy_health?: "healthy" | "degraded" | "unhealthy" | "unknown" | "not_running";
      spoofed?: boolean | null;
      recommend_doh?: boolean | null;
    };
