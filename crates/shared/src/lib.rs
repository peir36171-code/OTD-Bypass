//! Общие типы данных (DTO) для протокола daemon <-> gui поверх Windows Named Pipe,
//! схема удаленного `manifest.json` и константы протокола.
//!
//! Помимо DTO есть только безопасные обёртки над системными путями Windows.

pub mod manifest;
pub mod pipe_protocol;
pub mod rules_bundle;
pub mod security;
pub mod strategy;
pub mod update;
pub mod windows_paths;

pub use manifest::{Manifest, ProviderTag, ServiceCard, StrategyPreset, UiControl, UiSlider};
pub use pipe_protocol::{
    ANTICHEAT_MAX_DELAY_SECS, ANTICHEAT_MAX_INTERVAL_SECS, ANTICHEAT_MAX_RULES,
    ANTICHEAT_MIN_INTERVAL_SECS, ANTICHEAT_RECOMMENDED_INTERVAL_SECS, AnticheatConfig,
    AnticheatPauseMode, AnticheatRule, AppliedDomainChange, DaemonEvent, DomainChangePlan,
    DomainSkip, ExperimentalBypassConfig, FailedDomain, GuiCommand, HostProbe, HoverTipScope,
    HoverUrlStyle,
    MAX_DOMAIN_CHANGE_DOMAINS, MixStrategySelection, PauseReason, PipeResponse, ProviderInfo,
    ResponseData, RulesBundleSummary, StatusSnapshot, StrategyMode, TelegramProxyState,
    TestProgress, UI_HOTKEY_DEFAULT, UI_HOVER_AUTO_HIDE_DEFAULT_SECS, UI_HOVER_AUTO_HIDE_MAX_SECS,
    UI_HOVER_DELAY_DEFAULT_MS, UI_HOVER_DELAY_MAX_MS, UI_HOVER_DELAY_MIN_MS, UI_HOVER_EXCLUDED_MAX,
    UI_HOVER_EXCLUDED_NAME_MAX, UI_UPDATE_CHECK_DEFAULT_SECS, UI_UPDATE_CHECK_MAX_SECS,
    UI_UPDATE_CHECK_MIN_SECS, UiSettingsConfig, UserListChanged, UserListKind,
    WATCHDOG_MAX_FAIL_THRESHOLD, WATCHDOG_MAX_INTERVAL_SECS, WATCHDOG_MIN_FAIL_THRESHOLD,
    WATCHDOG_MIN_INTERVAL_SECS, WATCHDOG_RECOMMENDED_FAIL_THRESHOLD,
    WATCHDOG_RECOMMENDED_INTERVAL_SECS, WatchdogConfig, ZapretListFile,
};
pub use strategy::{
    GroupTestOutcome, OutcomeVerdict, PortRange, Strategy, StrategyId, StrategyStatus, TestGroup,
    TestOutcome,
};
pub use update::{ReleaseManifest, Version};

/// Имя Named Pipe для связи gui <-> daemon.
pub const PIPE_NAME: &str = r"\\.\pipe\otd-zapret-frame";
/// Версия протокола pipe (обновления приложения/правил и настройки GUI).
/// Протокол 20 добавил экспериментальные функции обхода: команды
/// `GetExperimentalBypass`/`SetExperimentalBypass` и applied-флаги в
/// `StatusSnapshot`. Обе функции по умолчанию выключены.
pub const PROTOCOL_VERSION: u32 = 20;
